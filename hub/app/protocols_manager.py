from __future__ import annotations

import base64
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALL_PROTOCOLS: tuple[str, ...] = (
    "wireguard",
    "openvpn",
    "softether",
    "strongswan",
    "ocserv",
    "headscale",
    "nebula",
    "zerotier",
    "tinc",
)

PROTOCOL_INTERFACES: dict[str, str] = {
    "wireguard": "wg0",
    "openvpn": "tun0",
    "softether": "tap_se",
    "strongswan": "ipsec",  # matched via iptables -m policy --pol ipsec
    "ocserv": "vpns+",
    "headscale": "tailscale0",
    "nebula": "nebula1",
    "zerotier": "zt+",
    "tinc": "tinc0",
}


def _run(cmd: list[str], input_text: str | None = None, timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)


def _find_openssl() -> str | None:
    for cand in ("/usr/local/ssl/bin/openssl", shutil.which("openssl")):
        if cand and Path(cand).exists():
            return cand
    return None


def _all_routed_cidrs(state: dict[str, Any], exclude_proto: str | None = None) -> tuple[list[str], list[str]]:
    """Collect all active IPv4 & IPv6 CIDRs across Hub, Spokes, Gateways & Multi-Protocol VPNs."""
    v4: list[str] = []
    v6: list[str] = []

    def _add(cidr: str | None) -> None:
        if not cidr:
            return
        try:
            net = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            return
        s = str(net)
        if net.version == 4 and s not in v4:
            v4.append(s)
        elif net.version == 6 and s not in v6:
            v6.append(s)

    hub = state.get("hub", {})
    if exclude_proto != "wireguard":
        _add(hub.get("tunnel_cidr_v4"))
        _add(hub.get("tunnel_cidr_v6"))
    for sp in state.get("spokes", []):
        if not sp.get("enabled", True):
            continue
        for c in sp.get("lan_subnets", []):
            _add(c)

    gws = state.get("gateways", {})
    if exclude_proto != "openvpn" and (gws.get("openvpn") or {}).get("enabled"):
        _add(gws["openvpn"].get("subnet_v4"))
        _add(gws["openvpn"].get("subnet_v6"))
    if exclude_proto != "softether" and (gws.get("softether") or {}).get("enabled"):
        _add(gws["softether"].get("subnet_v4"))
        _add(gws["softether"].get("subnet_v6"))

    protos = state.get("protocols", {})
    for pname in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
        if pname == exclude_proto:
            continue
        p = protos.get(pname) or {}
        if p.get("enabled"):
            _add(p.get("subnet_v4"))
            _add(p.get("subnet_v6"))

    return v4, v6


class MultiProtocolManager:
    """
    Real OS-level manager for:
      - strongSwan (IKEv2/IPsec, charon + swanctl + pki)
      - ocserv (OpenConnect / AnyConnect SSL VPN, ocserv + ocpasswd)
      - Headscale (Tailscale control plane, headscale serve + CLI)
      - Nebula VPN (nebula + nebula-cert)
      - ZeroTier (zerotier-one + zerotier-cli)
      - Tinc VPN (tincd)
    Plus real process supervision (PID, start/stop/restart, log tail) and kernel
    iptables/ip6tables cross-protocol interaccess matrix.
    """

    def __init__(self, base_dir: str | Path = "/data/protocols", log_dir: str | Path = "/data/logs") -> None:
        self.base_dir = Path(base_dir)
        self.log_dir = Path(log_dir)
        self._lock = threading.RLock()
        self._procs: dict[str, subprocess.Popen[str]] = {}
        self._errors: dict[str, str | None] = {}
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)

    # -----------------------------------------------------------------------
    # Real Process Supervisor Helpers
    # -----------------------------------------------------------------------
    def _log_path(self, name: str) -> Path:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        return self.log_dir / f"{name}.log"

    def _spawn(self, name: str, cmd: list[str], cwd: Path | None = None) -> bool:
        with self._lock:
            self._stop_proc(name)
            log_file = self._log_path(name)
            try:
                fh = log_file.open("a", encoding="utf-8")
                fh.write(f"\n--- [{datetime.now(timezone.utc).isoformat()}] START: {' '.join(cmd)} ---\n")
                fh.flush()
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(cwd) if cwd else None,
                    stdout=fh,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                self._procs[name] = proc
                self._errors[name] = None
                return True
            except Exception as exc:
                self._errors[name] = str(exc)
                return False

    def _stop_proc(self, name: str) -> None:
        with self._lock:
            proc = self._procs.pop(name, None)
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def _is_running(self, name: str) -> tuple[bool, int | None]:
        with self._lock:
            proc = self._procs.get(name)
            if proc is not None and proc.poll() is None:
                return True, proc.pid
        return False, None

    def read_logs(self, name: str, tail_lines: int = 80) -> str:
        lp = self._log_path(name)
        if not lp.exists():
            return f"No logs yet for '{name}'."
        lines = lp.read_text(encoding="utf-8", errors="ignore").splitlines()
        return "\n".join(lines[-max(1, min(tail_lines, 500)) :])

    def stop_all(self) -> None:
        for name in list(self._procs.keys()):
            self._stop_proc(name)

    # -----------------------------------------------------------------------
    # 1. strongSwan (IKEv2 / IPsec — charon + swanctl + ECDSA P-384 PKI)
    # -----------------------------------------------------------------------
    def _ensure_strongswan_pki(self, endpoint: str) -> Path:
        pki = self.base_dir / "strongswan" / "pki"
        pki.mkdir(parents=True, exist_ok=True)
        openssl = _find_openssl()
        if not openssl:
            raise RuntimeError("OpenSSL binary is required to generate strongSwan ECDSA P-384 PKI.")

        ca_key = pki / "ca.key"
        ca_crt = pki / "ca.crt"
        srv_key = pki / "server.key"
        srv_crt = pki / "server.crt"

        if not ca_crt.exists():
            _run([
                openssl, "req", "-x509", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:secp384r1",
                "-keyout", str(ca_key), "-out", str(ca_crt),
                "-days", "3650", "-nodes", "-subj", "/CN=VardNet-IKEv2-Root-CA",
            ])
        if not srv_crt.exists():
            ext_file = pki / "server.ext"
            san = f"DNS:{endpoint}" if not self._is_ip(endpoint) else f"IP:{endpoint}"
            ext_file.write_text(
                f"subjectAltName={san}\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.8.2.2\n",
                encoding="utf-8",
            )
            srv_csr = pki / "server.csr"
            _run([
                openssl, "req", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:secp384r1",
                "-keyout", str(srv_key), "-out", str(srv_csr),
                "-nodes", "-subj", f"/CN={endpoint}",
            ])
            _run([
                openssl, "x509", "-req", "-in", str(srv_csr),
                "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
                "-out", str(srv_crt), "-days", "1825", "-extfile", str(ext_file),
            ])
        return pki

    @staticmethod
    def _is_ip(val: str) -> bool:
        try:
            ipaddress.ip_address(val)
            return True
        except ValueError:
            return False

    def render_swanctl_conf(self, state: dict[str, Any]) -> str:
        hub = state["hub"]
        ss = state["protocols"]["strongswan"]
        endpoint = hub.get("public_endpoint", "hub.example.com").split(":")[0]
        v4_routes, v6_routes = _all_routed_cidrs(state, exclude_proto="strongswan")
        local_ts = ", ".join(v4_routes + v6_routes) or "0.0.0.0/0, ::/0"
        pools_list = ["vardnet_v4", "vardnet_v6"]

        secrets_blocks = []
        for u in ss.get("users", []):
            uid = "".join(c if c.isalnum() or c in "-_" else "_" for c in u["username"])
            secrets_blocks.append(
                f"  eap-{uid} {{\n    id = {u['username']}\n    secret = \"{u['password']}\"\n  }}"
            )

        return (
            "# Generated by VardNet MultiProtocolManager (strongSwan IKEv2/IPsec)\n"
            "connections {\n"
            "  vardnet-ikev2 {\n"
            "    version = 2\n"
            "    proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048\n"
            "    encap = yes\n"
            f"    pools = {', '.join(pools_list)}\n"
            "    local {\n"
            "      auth = pubkey\n"
            "      certs = server.crt\n"
            f"      id = {endpoint}\n"
            "    }\n"
            "    remote {\n"
            "      auth = eap-mschapv2\n"
            "      eap_id = %any\n"
            "    }\n"
            "    children {\n"
            "      vardnet-net {\n"
            f"        local_ts = {local_ts}\n"
            "        esp_proposals = aes256gcm16-ecp384,aes256-sha256\n"
            "        dpd_action = clear\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
            "pools {\n"
            "  vardnet_v4 {\n"
            f"    addrs = {ss['subnet_v4']}\n"
            f"    dns = {hub.get('tunnel_ip_v4', '10.100.0.1')}\n"
            "  }\n"
            "  vardnet_v6 {\n"
            f"    addrs = {ss['subnet_v6']}\n"
            f"    dns = {hub.get('tunnel_ip_v6', 'fd10:100::1')}\n"
            "  }\n"
            "}\n"
            "secrets {\n"
            + "\n".join(secrets_blocks)
            + "\n}\n"
        )

    def apply_strongswan(self, state: dict[str, Any], is_hub_active: bool) -> None:
        ss = state["protocols"]["strongswan"]
        ss_dir = self.base_dir / "strongswan"
        ss_dir.mkdir(parents=True, exist_ok=True)
        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        conf_text = self.render_swanctl_conf(state)
        (ss_dir / "vardnet.conf").write_text(conf_text, encoding="utf-8")

        if not is_hub_active or not ss.get("enabled"):
            self._stop_proc("strongswan")
            return

        charon = (
            shutil.which("charon")
            or ("/usr/lib/ipsec/charon" if Path("/usr/lib/ipsec/charon").exists() else None)
            or shutil.which("charon-systemd")
            or ("/usr/sbin/charon-systemd" if Path("/usr/sbin/charon-systemd").exists() else None)
        )
        if not charon:
            self._errors["strongswan"] = "strongSwan charon binary not installed on this host."
            return

        pki = self._ensure_strongswan_pki(endpoint)
        # Copy PKI and config into /etc/swanctl for charon
        for sub, src, dst in (
            ("x509ca", pki / "ca.crt", Path("/etc/swanctl/x509ca/ca.crt")),
            ("x509", pki / "server.crt", Path("/etc/swanctl/x509/server.crt")),
            ("private", pki / "server.key", Path("/etc/swanctl/private/server.key")),
        ):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        Path("/etc/swanctl/conf.d").mkdir(parents=True, exist_ok=True)
        Path("/etc/swanctl/conf.d/vardnet.conf").write_text(conf_text, encoding="utf-8")

        running, _ = self._is_running("strongswan")
        if not running:
            self._spawn("strongswan", [charon])
        if shutil.which("swanctl"):
            _run(["swanctl", "--load-all"])

    def render_strongswan_client_bundle(self, state: dict[str, Any], username: str, password: str, fmt: str = "mobileconfig") -> tuple[str, str]:
        hub = state["hub"]
        endpoint = hub.get("public_endpoint", "hub.example.com").split(":")[0]
        pki = self._ensure_strongswan_pki(endpoint)
        ca_b64 = base64.b64encode((pki / "ca.crt").read_bytes()).decode("ascii")
        ca_pem = (pki / "ca.crt").read_text(encoding="utf-8")

        if fmt == "sswan":
            doc = {
                "uuid": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"vardnet-ikev2-{username}")),
                "name": f"VardNet IKEv2 ({endpoint})",
                "type": "ikev2-eap",
                "remote": {"addr": endpoint},
                "local": {"eap_id": username},
                "certificate": ca_b64,
                "mtu": 1400,
            }
            return f"vardnet-ikev2-{username}.sswan", json.dumps(doc, indent=2)

        if fmt == "windows":
            ps1 = (
                f"# VardNet strongSwan IKEv2/IPsec Setup (Windows 10/11 PowerShell — Run as Administrator)\n"
                f"$caPem = @\"\n{ca_pem.strip()}\n\"@\n"
                f"$caPath = \"$env:TEMP\\vardnet-ikev2-ca.crt\"\n"
                f"Set-Content -Path $caPath -Value $caPem -Encoding Ascii\n"
                f"Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\\LocalMachine\\Root\n"
                f"Add-VpnConnection -Name \"VardNet-IKEv2\" -ServerAddress \"{endpoint}\" -TunnelType IKEv2 "
                f"-AuthenticationMethod EAP -EncryptionLevel Required -SplitTunneling -PassThru\n"
                f"Set-VpnConnectionIPsecConfiguration -ConnectionName \"VardNet-IKEv2\" "
                f"-AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 "
                f"-EncryptionMethod GCMAES256 -IntegrityCheckMethod SHA384 -PfsGroup ECP384 -DHGroup ECP384 -Force\n"
                f"# Connect with Username: {username}\n"
            )
            return f"vardnet-ikev2-{username}.ps1", ps1

        # Apple iOS / macOS .mobileconfig
        u1, u2, u3 = str(uuid.uuid4()).upper(), str(uuid.uuid4()).upper(), str(uuid.uuid4()).upper()
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>vardnet-ikev2-ca.crt</string>
      <key>PayloadContent</key><data>{ca_b64}</data>
      <key>PayloadDisplayName</key><string>VardNet IKEv2 Root CA</string>
      <key>PayloadIdentifier</key><string>net.vardnet.ikev2.ca</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>{u1}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
    <dict>
      <key>IKEv2</key>
      <dict>
        <key>AuthenticationMethod</key><string>None</string>
        <key>ExtendedAuthEnabled</key><integer>1</integer>
        <key>AuthName</key><string>{username}</string>
        <key>AuthPassword</key><string>{password}</string>
        <key>RemoteAddress</key><string>{endpoint}</string>
        <key>RemoteIdentifier</key><string>{endpoint}</string>
        <key>LocalIdentifier</key><string>{username}</string>
        <key>ServerCertificateCommonName</key><string>{endpoint}</string>
        <key>IKESecurityAssociationParameters</key>
        <dict>
          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>
          <key>IntegrityAlgorithm</key><string>SHA2-384</string>
          <key>DiffieHellmanGroup</key><integer>20</integer>
        </dict>
      </dict>
      <key>PayloadDisplayName</key><string>VardNet IKEv2 ({endpoint})</string>
      <key>PayloadIdentifier</key><string>net.vardnet.ikev2.vpn</string>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadUUID</key><string>{u2}</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>UserDefinedName</key><string>VardNet IKEv2</string>
      <key>VPNType</key><string>IKEv2</string>
    </dict>
  </array>
  <key>PayloadDisplayName</key><string>VardNet IKEv2 VPN ({username})</string>
  <key>PayloadIdentifier</key><string>net.vardnet.ikev2.profile</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{u3}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
"""
        return f"vardnet-ikev2-{username}.mobileconfig", xml

    # -----------------------------------------------------------------------
    # 2. ocserv (OpenConnect / AnyConnect SSL VPN)
    # -----------------------------------------------------------------------
    def _ensure_ocserv_certs(self, endpoint: str) -> tuple[Path, Path]:
        odir = self.base_dir / "ocserv"
        odir.mkdir(parents=True, exist_ok=True)
        crt = odir / "server.crt"
        key = odir / "server.key"
        if not crt.exists() or not key.exists():
            openssl = _find_openssl()
            if not openssl:
                raise RuntimeError("OpenSSL binary is required for ocserv TLS certificate.")
            _run([
                openssl, "req", "-x509", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:secp384r1",
                "-keyout", str(key), "-out", str(crt),
                "-days", "1825", "-nodes", "-subj", f"/CN={endpoint}",
            ])
        return crt, key

    def render_ocserv_conf(self, state: dict[str, Any]) -> str:
        hub = state["hub"]
        oc = state["protocols"]["ocserv"]
        odir = self.base_dir / "ocserv"
        passwd_file = odir / "ocpasswd"
        v4_routes, v6_routes = _all_routed_cidrs(state, exclude_proto="ocserv")
        route_lines = [f"route = {c}" for c in (v4_routes + v6_routes)]
        net6 = ipaddress.IPv6Network(oc["subnet_v6"], strict=False)
        return (
            "# Generated by VardNet MultiProtocolManager (ocserv OpenConnect)\n"
            f"auth = \"plain[passwd={passwd_file}]\"\n"
            f"tcp-port = {oc['port']}\n"
            f"udp-port = {oc['port']}\n"
            "run-as-user = nobody\n"
            "run-as-group = nogroup\n"
            f"socket-file = {odir / 'ocserv.sock'}\n"
            f"server-cert = {odir / 'server.crt'}\n"
            f"server-key = {odir / 'server.key'}\n"
            "isolate-workers = false\n"
            "max-clients = 128\n"
            "max-same-clients = 4\n"
            "keepalive = 30\n"
            "dpd = 90\n"
            "mobile-dpd = 1800\n"
            "try-mtu-discovery = true\n"
            "tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1\"\n"
            "device = vpns\n"
            "predictable-ips = true\n"
            f"ipv4-network = {oc['subnet_v4']}\n"
            f"ipv6-network = {net6}\n"
            "ipv6-subnet-prefix = 128\n"
            f"dns = {hub.get('tunnel_ip_v4', '10.100.0.1')}\n"
            + "\n".join(route_lines)
            + "\n"
        )

    def apply_ocserv(self, state: dict[str, Any], is_hub_active: bool) -> None:
        oc = state["protocols"]["ocserv"]
        odir = self.base_dir / "ocserv"
        odir.mkdir(parents=True, exist_ok=True)
        conf_path = odir / "ocserv.conf"
        conf_path.write_text(self.render_ocserv_conf(state), encoding="utf-8")

        passwd_file = odir / "ocpasswd"
        if not passwd_file.exists():
            passwd_file.write_text("", encoding="utf-8")

        if shutil.which("ocpasswd"):
            passwd_file.write_text("", encoding="utf-8")
            for u in oc.get("users", []):
                _run(["ocpasswd", "-c", str(passwd_file), u["username"]], input_text=f"{u['password']}\n{u['password']}\n")

        if not is_hub_active or not oc.get("enabled"):
            self._stop_proc("ocserv")
            return

        oc_bin = shutil.which("ocserv")
        if not oc_bin:
            self._errors["ocserv"] = "ocserv binary not installed on this host."
            return

        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        self._ensure_ocserv_certs(endpoint)
        self._spawn("ocserv", [oc_bin, "-f", "-c", str(conf_path)])

    def render_ocserv_client_profile(self, state: dict[str, Any], username: str) -> tuple[str, str]:
        hub = state["hub"]
        oc = state["protocols"]["ocserv"]
        endpoint = hub.get("public_endpoint", "hub.example.com").split(":")[0]
        port = oc["port"]
        hosts = [f"{endpoint}:{port}"] + [f"{h.split(':')[0]}:{port}" for h in hub.get("failover_endpoints", [])]
        conf = (
            f"# VardNet OpenConnect (ocserv) Client Configuration\n"
            f"# Usage: sudo openconnect --config=vardnet-openconnect-{username}.conf {endpoint}:{port}\n"
            f"# Failover Hubs: {', '.join(hosts)}\n"
            f"user={username}\n"
            f"protocol=anyconnect\n"
            f"reconnect-timeout=30\n"
        )
        return f"vardnet-openconnect-{username}.conf", conf

    # -----------------------------------------------------------------------
    # 3. Headscale (Tailscale-compatible Coordination Server)
    # -----------------------------------------------------------------------
    def render_headscale_conf(self, state: dict[str, Any]) -> str:
        hs = state["protocols"]["headscale"]
        hdir = self.base_dir / "headscale"
        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        server_url = hs.get("server_url") or f"http://{endpoint}:{hs['port']}"
        base_dom = hs.get("magic_dns_domain") or "vardnet.internal"
        return (
            "# Generated by VardNet MultiProtocolManager (Headscale)\n"
            f"server_url: {server_url}\n"
            f"listen_addr: 0.0.0.0:{hs['port']}\n"
            "metrics_listen_addr: 127.0.0.1:9095\n"
            "grpc_listen_addr: 127.0.0.1:50443\n"
            "grpc_allow_insecure: true\n"
            "noise:\n"
            f"  private_key_path: {hdir / 'noise_private.key'}\n"
            "prefixes:\n"
            f"  v4: {hs['subnet_v4']}\n"
            f"  v6: {hs['subnet_v6']}\n"
            "  allocation: sequential\n"
            "derp:\n"
            "  server:\n"
            "    enabled: false\n"
            "  urls:\n"
            "    - https://controlplane.tailscale.com/derpmap/default\n"
            "  auto_update_enabled: true\n"
            "  update_frequency: 24h\n"
            "database:\n"
            "  type: sqlite\n"
            "  sqlite:\n"
            f"    path: {hdir / 'db.sqlite'}\n"
            f"unix_socket: {hdir / 'headscale.sock'}\n"
            "dns:\n"
            "  magic_dns: true\n"
            f"  base_domain: {base_dom}\n"
            "  nameservers:\n"
            "    global:\n"
            f"      - {state['hub'].get('tunnel_ip_v4', '10.100.0.1')}\n"
            "log:\n"
            "  level: info\n"
        )

    def apply_headscale(self, state: dict[str, Any], is_hub_active: bool) -> None:
        hs = state["protocols"]["headscale"]
        hdir = self.base_dir / "headscale"
        hdir.mkdir(parents=True, exist_ok=True)
        conf_path = hdir / "config.yaml"
        conf_path.write_text(self.render_headscale_conf(state), encoding="utf-8")

        if not is_hub_active or not hs.get("enabled"):
            self._stop_proc("headscale")
            return

        hs_bin = shutil.which("headscale")
        if not hs_bin:
            self._errors["headscale"] = "headscale binary not installed on this host."
            return
        self._spawn("headscale", [hs_bin, "serve", "-c", str(conf_path)])

    def headscale_cli(self, args: list[str]) -> dict[str, Any]:
        hs_bin = shutil.which("headscale")
        conf_path = self.base_dir / "headscale" / "config.yaml"
        if not hs_bin:
            raise RuntimeError("headscale binary is not installed.")
        if not conf_path.exists():
            raise RuntimeError("Headscale config not initialized yet. Enable Headscale first.")
        res = _run([hs_bin, "-c", str(conf_path), *args])
        if res.returncode != 0:
            raise RuntimeError((res.stderr or res.stdout or "headscale command failed").strip())
        out = res.stdout.strip()
        try:
            return {"ok": True, "data": json.loads(out), "raw": out}
        except json.JSONDecodeError:
            return {"ok": True, "data": None, "raw": out}

    def render_headscale_client_script(self, state: dict[str, Any], auth_key: str = "<PREAUTH_KEY>") -> tuple[str, str]:
        hs = state["protocols"]["headscale"]
        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        url = hs.get("server_url") or f"http://{endpoint}:{hs['port']}"
        script = (
            "#!/usr/bin/env bash\n"
            "# VardNet Headscale (Tailscale) Client Onboarding Script\n"
            "set -euo pipefail\n"
            f"tailscale up --login-server=\"{url}\" --authkey=\"{auth_key}\" --accept-routes\n"
        )
        return "vardnet-headscale-join.sh", script

    # -----------------------------------------------------------------------
    # 4. Nebula VPN (Lighthouse + Hub + nebula-cert CA/Node Signing)
    # -----------------------------------------------------------------------
    def _ensure_nebula_ca_and_hub(self, state: dict[str, Any]) -> Path:
        ndir = self.base_dir / "nebula"
        ndir.mkdir(parents=True, exist_ok=True)
        cert_bin = shutil.which("nebula-cert")
        if not cert_bin:
            raise RuntimeError("nebula-cert binary not installed on this host.")
        ca_crt = ndir / "ca.crt"
        ca_key = ndir / "ca.key"
        if not ca_crt.exists():
            _run([cert_bin, "ca", "-name", "VardNet-Nebula-CA", "-out-crt", str(ca_crt), "-out-key", str(ca_key)])
        hub_crt = ndir / "hub.crt"
        hub_key = ndir / "hub.key"
        if not hub_crt.exists():
            net4 = ipaddress.IPv4Network(state["protocols"]["nebula"]["subnet_v4"], strict=False)
            hub_ip = f"{net4.network_address + 1}/{net4.prefixlen}"
            _run([
                cert_bin, "sign", "-ca-crt", str(ca_crt), "-ca-key", str(ca_key),
                "-name", "vardnet-hub", "-ip", hub_ip, "-groups", "hub,lighthouse",
                "-out-crt", str(hub_crt), "-out-key", str(hub_key),
            ])
        return ndir

    def render_nebula_hub_conf(self, state: dict[str, Any]) -> str:
        nb = state["protocols"]["nebula"]
        ndir = self.base_dir / "nebula"
        return (
            "# Generated by VardNet MultiProtocolManager (Nebula VPN Lighthouse/Hub)\n"
            "pki:\n"
            f"  ca: {ndir / 'ca.crt'}\n"
            f"  cert: {ndir / 'hub.crt'}\n"
            f"  key: {ndir / 'hub.key'}\n"
            "static_host_map: {}\n"
            "lighthouse:\n"
            "  am_lighthouse: true\n"
            "  interval: 60\n"
            "listen:\n"
            "  host: '::'\n"
            f"  port: {nb['port']}\n"
            "punchy:\n"
            "  punch: true\n"
            "  respond: true\n"
            "tun:\n"
            "  disabled: false\n"
            "  dev: nebula1\n"
            "  drop_local_broadcast: false\n"
            "  drop_multicast: false\n"
            "  tx_queue: 500\n"
            "  mtu: 1300\n"
            "firewall:\n"
            "  outbound:\n"
            "    - port: any\n"
            "      proto: any\n"
            "      host: any\n"
            "  inbound:\n"
            "    - port: any\n"
            "      proto: any\n"
            "      host: any\n"
        )

    def apply_nebula(self, state: dict[str, Any], is_hub_active: bool) -> None:
        nb = state["protocols"]["nebula"]
        ndir = self.base_dir / "nebula"
        ndir.mkdir(parents=True, exist_ok=True)
        conf_path = ndir / "config.yml"
        conf_path.write_text(self.render_nebula_hub_conf(state), encoding="utf-8")

        if not is_hub_active or not nb.get("enabled"):
            self._stop_proc("nebula")
            return

        nb_bin = shutil.which("nebula")
        if not nb_bin:
            self._errors["nebula"] = "nebula binary not installed on this host."
            return
        self._ensure_nebula_ca_and_hub(state)
        self._spawn("nebula", [nb_bin, "-config", str(conf_path)])

    def render_nebula_node_bundle(self, state: dict[str, Any], node: dict[str, Any]) -> tuple[str, str]:
        ndir = self._ensure_nebula_ca_and_hub(state)
        cert_bin = shutil.which("nebula-cert")
        nb = state["protocols"]["nebula"]
        net4 = ipaddress.IPv4Network(nb["subnet_v4"], strict=False)
        hub_overlay_ip = str(net4.network_address + 1)
        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in node["name"].lower())
        c_crt = ndir / f"node-{safe}.crt"
        c_key = ndir / f"node-{safe}.key"
        if not c_crt.exists():
            _run([
                cert_bin, "sign", "-ca-crt", str(ndir / "ca.crt"), "-ca-key", str(ndir / "ca.key"),
                "-name", safe, "-ip", f"{node['overlay_ip']}/{net4.prefixlen}",
                "-groups", node.get("groups") or "clients",
                "-out-crt", str(c_crt), "-out-key", str(c_key),
            ])
        ca_pem = (ndir / "ca.crt").read_text(encoding="utf-8").strip().replace("\n", "\n    ")
        crt_pem = c_crt.read_text(encoding="utf-8").strip().replace("\n", "\n    ")
        key_pem = c_key.read_text(encoding="utf-8").strip().replace("\n", "\n    ")
        v4_routes, _ = _all_routed_cidrs(state, exclude_proto="nebula")
        unsafe_block = "\n".join(f"    - route: {r}\n      via: {hub_overlay_ip}" for r in v4_routes)
        yml = (
            f"# VardNet Nebula VPN Node Config ({node['name']})\n"
            "pki:\n"
            f"  ca: |\n    {ca_pem}\n"
            f"  cert: |\n    {crt_pem}\n"
            f"  key: |\n    {key_pem}\n"
            "static_host_map:\n"
            f"  \"{hub_overlay_ip}\": [\"{endpoint}:{nb['port']}\"]\n"
            "lighthouse:\n"
            "  am_lighthouse: false\n"
            "  interval: 60\n"
            "  hosts:\n"
            f"    - \"{hub_overlay_ip}\"\n"
            "listen:\n"
            "  host: '0.0.0.0'\n"
            "  port: 0\n"
            "tun:\n"
            "  disabled: false\n"
            "  dev: nebula1\n"
            "  mtu: 1300\n"
            + (f"  unsafe_routes:\n{unsafe_block}\n" if unsafe_block else "")
            + "firewall:\n  outbound:\n    - { port: any, proto: any, host: any }\n"
            + "  inbound:\n    - { port: any, proto: any, host: any }\n"
        )
        return f"vardnet-nebula-{safe}.yml", yml

    # -----------------------------------------------------------------------
    # 5. ZeroTier (zerotier-one + zerotier-cli)
    # -----------------------------------------------------------------------
    def apply_zerotier(self, state: dict[str, Any], is_hub_active: bool) -> None:
        zt = state["protocols"]["zerotier"]
        zdir = self.base_dir / "zerotier"
        zdir.mkdir(parents=True, exist_ok=True)

        if not is_hub_active or not zt.get("enabled"):
            self._stop_proc("zerotier")
            return

        zt_bin = shutil.which("zerotier-one") or ("/usr/sbin/zerotier-one" if Path("/usr/sbin/zerotier-one").exists() else None)
        if not zt_bin:
            self._errors["zerotier"] = "zerotier-one binary not installed on this host."
            return
        running, _ = self._is_running("zerotier")
        if not running:
            self._spawn("zerotier", [zt_bin, f"-p{zt['port']}", str(zdir)])

        cli_bin = shutil.which("zerotier-cli") or ("/usr/sbin/zerotier-cli" if Path("/usr/sbin/zerotier-cli").exists() else None)
        if cli_bin:
            for nwid in zt.get("network_ids", []):
                if nwid:
                    _run([cli_bin, f"-D{zdir}", "join", str(nwid).strip()])

    def zerotier_live_info(self) -> dict[str, Any]:
        zdir = self.base_dir / "zerotier"
        cli_bin = shutil.which("zerotier-cli") or ("/usr/sbin/zerotier-cli" if Path("/usr/sbin/zerotier-cli").exists() else None)
        if not cli_bin:
            return {"node_id": None, "networks": []}
        st = _run([cli_bin, f"-D{zdir}", "status"])
        node_id = st.stdout.split()[2] if st.returncode == 0 and len(st.stdout.split()) >= 3 else None
        nets_res = _run([cli_bin, f"-D{zdir}", "listnetworks", "-j"])
        nets = []
        if nets_res.returncode == 0:
            try:
                nets = json.loads(nets_res.stdout)
            except json.JSONDecodeError:
                nets = []
        return {"node_id": node_id, "networks": nets}

    def render_zerotier_client_script(self, state: dict[str, Any]) -> tuple[str, str]:
        zt = state["protocols"]["zerotier"]
        nwids = zt.get("network_ids") or ["<YOUR_16_HEX_NETWORK_ID>"]
        joins = "\n".join(f"sudo zerotier-cli join {n}" for n in nwids)
        v4, v6 = _all_routed_cidrs(state, exclude_proto="zerotier")
        routes_comment = "\n".join(f"# Managed Route in ZeroTier Central -> {r} via <Hub ZeroTier IP>" for r in (v4 + v6))
        script = f"#!/usr/bin/env bash\n# VardNet ZeroTier Client Join Script\nset -euo pipefail\n{joins}\n\n{routes_comment}\n"
        return "vardnet-zerotier-join.sh", script

    # -----------------------------------------------------------------------
    # 6. Tinc VPN (tincd)
    # -----------------------------------------------------------------------
    def _ensure_tinc_hub_keys(self, state: dict[str, Any]) -> Path:
        tdir = self.base_dir / "tinc" / "vardnet"
        hdir = tdir / "hosts"
        hdir.mkdir(parents=True, exist_ok=True)
        tc = state["protocols"]["tinc"]
        endpoint = state["hub"].get("public_endpoint", "hub.example.com").split(":")[0]
        net4 = ipaddress.IPv4Network(tc["subnet_v4"], strict=False)
        net6 = ipaddress.IPv6Network(tc["subnet_v6"], strict=False)
        hub_v4 = f"{net4.network_address + 1}/32"
        hub_v6 = f"{net6.network_address + 1}/128"

        tinc_conf = tdir / "tinc.conf"
        tinc_conf.write_text(
            f"Name = hub\nAddressFamily = any\nInterface = tinc0\nPort = {tc['port']}\n",
            encoding="utf-8",
        )
        tinc_up = tdir / "tinc-up"
        v4_routes, v6_routes = _all_routed_cidrs(state, exclude_proto="tinc")
        tinc_up.write_text(
            "#!/bin/sh\n"
            f"ip link set $INTERFACE up\n"
            f"ip -4 addr replace {net4.network_address + 1}/{net4.prefixlen} dev $INTERFACE\n"
            f"ip -6 addr replace {net6.network_address + 1}/{net6.prefixlen} dev $INTERFACE\n",
            encoding="utf-8",
        )
        tinc_up.chmod(0o755)
        tinc_down = tdir / "tinc-down"
        tinc_down.write_text("#!/bin/sh\nip link set $INTERFACE down\n", encoding="utf-8")
        tinc_down.chmod(0o755)

        hub_host = hdir / "hub"
        priv_key = tdir / "rsa_key.priv"
        if not priv_key.exists():
            openssl = _find_openssl()
            if not openssl:
                raise RuntimeError("OpenSSL binary is required to generate Tinc RSA-4096 keys.")
            _run([openssl, "genrsa", "-out", str(priv_key), "4096"])
            pub_res = _run([openssl, "rsa", "-in", str(priv_key), "-pubout"])
            hub_host.write_text(
                f"Address = {endpoint}\nPort = {tc['port']}\nSubnet = {hub_v4}\nSubnet = {hub_v6}\n"
                + "".join(f"Subnet = {r}\n" for r in (v4_routes + v6_routes))
                + "\n"
                + pub_res.stdout,
                encoding="utf-8",
            )
        return tdir

    def apply_tinc(self, state: dict[str, Any], is_hub_active: bool) -> None:
        tc = state["protocols"]["tinc"]
        tdir = self.base_dir / "tinc" / "vardnet"
        tdir.mkdir(parents=True, exist_ok=True)

        if not is_hub_active or not tc.get("enabled"):
            self._stop_proc("tinc")
            return

        tinc_bin = shutil.which("tincd")
        if not tinc_bin:
            self._errors["tinc"] = "tincd binary not installed on this host."
            return
        self._ensure_tinc_hub_keys(state)
        self._spawn("tinc", [tinc_bin, "-D", "-c", str(tdir)])

    def render_tinc_node_bundle(self, state: dict[str, Any], node: dict[str, Any]) -> tuple[str, str]:
        tdir = self._ensure_tinc_hub_keys(state)
        tc = state["protocols"]["tinc"]
        safe = "".join(c if c.isalnum() or c in "_" else "_" for c in node["name"].lower())
        net4 = ipaddress.IPv4Network(tc["subnet_v4"], strict=False)
        net6 = ipaddress.IPv6Network(tc["subnet_v6"], strict=False)
        hub_host_txt = (tdir / "hosts" / "hub").read_text(encoding="utf-8")

        # Generate client RSA-4096 keypair and register client public host on Hub!
        c_priv = tdir / f"client_{safe}.priv"
        c_host = tdir / "hosts" / safe
        if not c_priv.exists():
            openssl = _find_openssl()
            if not openssl:
                raise RuntimeError("OpenSSL required for Tinc client key generation.")
            _run([openssl, "genrsa", "-out", str(c_priv), "4096"])
            pub_res = _run([openssl, "rsa", "-in", str(c_priv), "-pubout"])
            c_host.write_text(
                f"Subnet = {node['overlay_ip_v4']}/32\nSubnet = {node['overlay_ip_v6']}/128\n\n{pub_res.stdout}",
                encoding="utf-8",
            )
        c_priv_txt = c_priv.read_text(encoding="utf-8")
        c_host_txt = c_host.read_text(encoding="utf-8")

        script = (
            "#!/usr/bin/env bash\n"
            f"# VardNet Tinc VPN Client Bundle ({safe})\n"
            "set -euo pipefail\n"
            "mkdir -p /etc/tinc/vardnet/hosts\n"
            f"cat <<'EOF' > /etc/tinc/vardnet/tinc.conf\nName = {safe}\nAddressFamily = any\nInterface = tinc0\nConnectTo = hub\nEOF\n"
            f"cat <<'EOF' > /etc/tinc/vardnet/tinc-up\n#!/bin/sh\nip link set $INTERFACE up\n"
            f"ip -4 addr replace {node['overlay_ip_v4']}/{net4.prefixlen} dev $INTERFACE\n"
            f"ip -6 addr replace {node['overlay_ip_v6']}/{net6.prefixlen} dev $INTERFACE\nEOF\n"
            "chmod +x /etc/tinc/vardnet/tinc-up\n"
            f"cat <<'EOF' > /etc/tinc/vardnet/rsa_key.priv\n{c_priv_txt.strip()}\nEOF\nchmod 600 /etc/tinc/vardnet/rsa_key.priv\n"
            f"cat <<'EOF' > /etc/tinc/vardnet/hosts/hub\n{hub_host_txt.strip()}\nEOF\n"
            f"cat <<'EOF' > /etc/tinc/vardnet/hosts/{safe}\n{c_host_txt.strip()}\nEOF\n"
            "echo 'Tinc configured in /etc/tinc/vardnet — start with: sudo tincd -D -n vardnet'\n"
        )
        return f"vardnet-tinc-{safe}.sh", script

    # -----------------------------------------------------------------------
    # 7. Cross-Protocol Interaccess Kernel Firewall (Dual-Stack)
    # -----------------------------------------------------------------------
    def apply_inter_protocol_firewall(self, state: dict[str, Any], is_hub_active: bool) -> None:
        if not is_hub_active:
            return
        ip_cfg = state.get("inter_protocol") or {"enabled": True, "allow_all": True, "allowed_pairs": []}
        enabled = bool(ip_cfg.get("enabled", True))
        allow_all = bool(ip_cfg.get("allow_all", True))
        allowed_pairs: set[tuple[str, str]] = set()
        for pair in ip_cfg.get("allowed_pairs") or []:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                allowed_pairs.add((str(pair[0]), str(pair[1])))
                allowed_pairs.add((str(pair[1]), str(pair[0])))

        # Determine which protocol interfaces are active
        active_protos = ["wireguard"]
        gws = state.get("gateways") or {}
        if (gws.get("openvpn") or {}).get("enabled"):
            active_protos.append("openvpn")
        if (gws.get("softether") or {}).get("enabled"):
            active_protos.append("softether")
        protos = state.get("protocols") or {}
        for p in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
            if (protos.get(p) or {}).get("enabled"):
                active_protos.append(p)

        for tool in ("iptables", "ip6tables"):
            if not shutil.which(tool):
                continue
            chain = "VARDNET_XPROTO_FWD"
            _run([tool, "-N", chain])
            if _run([tool, "-C", "FORWARD", "-j", chain]).returncode != 0:
                _run([tool, "-I", "FORWARD", "2", "-j", chain])
            _run([tool, "-F", chain])
            if not enabled:
                continue

            for src in active_protos:
                for dst in active_protos:
                    if src == dst and src == "wireguard":
                        continue  # wg0 <-> wg0 is enforced by WG_SPOKE_FWD
                    if not allow_all and (src, dst) not in allowed_pairs:
                        continue
                    src_if = PROTOCOL_INTERFACES[src]
                    dst_if = PROTOCOL_INTERFACES[dst]
                    rule = [tool, "-A", chain]
                    if src_if == "ipsec":
                        rule += ["-m", "policy", "--dir", "in", "--pol", "ipsec"]
                    else:
                        rule += ["-i", src_if]
                    if dst_if == "ipsec":
                        rule += ["-m", "policy", "--dir", "out", "--pol", "ipsec"]
                    else:
                        rule += ["-o", dst_if]
                    rule += ["-j", "ACCEPT"]
                    _run(rule)

    # -----------------------------------------------------------------------
    # Master Apply, Status & Process Action Dispatch
    # -----------------------------------------------------------------------
    def apply_all(self, state: dict[str, Any], is_hub_active: bool = True) -> None:
        self.apply_strongswan(state, is_hub_active)
        self.apply_ocserv(state, is_hub_active)
        self.apply_headscale(state, is_hub_active)
        self.apply_nebula(state, is_hub_active)
        self.apply_zerotier(state, is_hub_active)
        self.apply_tinc(state, is_hub_active)
        self.apply_inter_protocol_firewall(state, is_hub_active)

    def control_process(self, name: str, action: str, state: dict[str, Any], is_hub_active: bool) -> dict[str, Any]:
        dispatch = {
            "strongswan": self.apply_strongswan,
            "ocserv": self.apply_ocserv,
            "headscale": self.apply_headscale,
            "nebula": self.apply_nebula,
            "zerotier": self.apply_zerotier,
            "tinc": self.apply_tinc,
        }
        if name not in dispatch:
            raise ValueError(f"Unknown protocol daemon '{name}'.")
        if action == "stop":
            self._stop_proc(name)
        elif action in ("start", "restart"):
            if action == "restart":
                self._stop_proc(name)
            dispatch[name](state, is_hub_active)
        else:
            raise ValueError("Action must be start, stop, or restart.")
        running, pid = self._is_running(name)
        return {"name": name, "action": action, "running": running, "pid": pid, "error": self._errors.get(name)}

    def status(self, state: dict[str, Any]) -> dict[str, Any]:
        protos = state.get("protocols") or {}
        bins = {
            "strongswan": bool(
                shutil.which("charon")
                or Path("/usr/lib/ipsec/charon").exists()
                or shutil.which("charon-systemd")
                or Path("/usr/sbin/charon-systemd").exists()
            ),
            "ocserv": bool(shutil.which("ocserv")),
            "headscale": bool(shutil.which("headscale")),
            "nebula": bool(shutil.which("nebula")),
            "zerotier": bool(shutil.which("zerotier-one") or Path("/usr/sbin/zerotier-one").exists()),
            "tinc": bool(shutil.which("tincd")),
        }
        out: dict[str, Any] = {}
        for name in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
            running, pid = self._is_running(name)
            cfg = dict(protos.get(name) or {})
            out[name] = {
                **cfg,
                "installed": bins[name],
                "running": running,
                "pid": pid,
                "interface": PROTOCOL_INTERFACES[name],
                "error": self._errors.get(name),
            }
        if out["zerotier"]["running"]:
            out["zerotier"]["live"] = self.zerotier_live_info()
        return out
