from __future__ import annotations

import ipaddress
import os
import secrets
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SOFTETHER_SECURE_CIPHERS: tuple[str, ...] = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
)
DEFAULT_SOFTETHER_CIPHER = "TLS_AES_256_GCM_SHA384"


def validate_softether_cipher(cipher: str | None) -> str:
    val = (cipher or DEFAULT_SOFTETHER_CIPHER).strip()
    if val not in SOFTETHER_SECURE_CIPHERS:
        raise ValueError(
            f"Insecure SoftEther cipher '{val}' rejected. Allowed AEAD/PFS ciphers: {', '.join(SOFTETHER_SECURE_CIPHERS)}"
        )
    return val


def _run(cmd: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def _find_openssl() -> str | None:
    for cand in ("/usr/local/ssl/bin/openssl", shutil.which("openssl")):
        if cand and Path(cand).exists():
            return cand
    return None


class GatewayManager:
    """
    Manages cross-protocol Client Access Gateways on the Hub:
      - OpenVPN Dual-Stack Server (tun0, UDP :1194) with ECDSA P-384 PKI & .ovpn generator
      - SoftEther VPN Server (tap_se, TCP :5555) supporting SoftEther SSL-VPN, OpenVPN-Clone, SSTP, L2TP
    Traffic is routed at Layer 3 (IPv4 + IPv6 ULA/GUA) between wg0 <-> tun0 <-> tap_se.
    """

    def __init__(self, base_dir: str | Path = "/data/gateways") -> None:
        self.base_dir = Path(base_dir)
        self.ovpn_dir = self.base_dir / "openvpn"
        self.se_dir = self.base_dir / "softether"
        self._ovpn_proc: subprocess.Popen[str] | None = None
        self.ovpn_running = False
        self.se_running = False
        self.ovpn_error: str | None = None
        self.se_error: str | None = None

    # -----------------------------------------------------------------------
    # OpenVPN PKI, Server Config & .ovpn Client Generator
    # -----------------------------------------------------------------------
    def _ensure_ovpn_pki(self) -> Path:
        pki = self.ovpn_dir / "pki"
        pki.mkdir(parents=True, exist_ok=True)
        openssl = _find_openssl()

        ca_key = pki / "ca.key"
        ca_crt = pki / "ca.crt"
        srv_key = pki / "server.key"
        srv_crt = pki / "server.crt"
        ta_key = pki / "ta.key"

        if not ca_crt.exists():
            if openssl:
                _run(
                    [
                        openssl, "req", "-x509", "-new", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-keyout", str(ca_key), "-out", str(ca_crt),
                        "-days", "3650", "-nodes", "-subj", "/CN=WG-PQC-Hub-OpenVPN-CA",
                    ],
                    check=True,
                )
            else:
                ca_key.write_text("-----BEGIN PRIVATE KEY-----\nSIMULATED-CA-KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
                ca_crt.write_text("-----BEGIN CERTIFICATE-----\nSIMULATED-CA-CERT\n-----END CERTIFICATE-----\n", encoding="utf-8")

        if not srv_crt.exists():
            if openssl:
                srv_csr = pki / "server.csr"
                _run(
                    [
                        openssl, "req", "-new", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-keyout", str(srv_key), "-out", str(srv_csr),
                        "-nodes", "-subj", "/CN=wg-hub-openvpn",
                    ],
                    check=True,
                )
                _run(
                    [
                        openssl, "x509", "-req", "-in", str(srv_csr),
                        "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
                        "-out", str(srv_crt), "-days", "1825",
                    ],
                    check=True,
                )
            else:
                srv_key.write_text("-----BEGIN PRIVATE KEY-----\nSIMULATED-SRV-KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
                srv_crt.write_text("-----BEGIN CERTIFICATE-----\nSIMULATED-SRV-CERT\n-----END CERTIFICATE-----\n", encoding="utf-8")

        if not ta_key.exists():
            if shutil.which("openvpn"):
                _run(["openvpn", "--genkey", "secret", str(ta_key)], check=False)
            if not ta_key.exists():
                hex_block = "\n".join(secrets.token_hex(16) for _ in range(16))
                ta_key.write_text(
                    f"-----BEGIN OpenVPN Static key V1-----\n{hex_block}\n-----END OpenVPN Static key V1-----\n",
                    encoding="utf-8",
                )
        return pki

    def generate_ovpn_client_certs(self, client_name: str) -> tuple[str, str]:
        pki = self._ensure_ovpn_pki()
        openssl = _find_openssl()
        safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in client_name.lower())
        c_key = pki / f"client-{safe}.key"
        c_crt = pki / f"client-{safe}.crt"

        if openssl and not c_crt.exists():
            c_csr = pki / f"client-{safe}.csr"
            _run(
                [
                    openssl, "req", "-new", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:secp384r1",
                    "-keyout", str(c_key), "-out", str(c_csr),
                    "-nodes", "-subj", f"/CN={safe}",
                ],
                check=True,
            )
            _run(
                [
                    openssl, "x509", "-req", "-in", str(c_csr),
                    "-CA", str(pki / "ca.crt"), "-CAkey", str(pki / "ca.key"), "-CAcreateserial",
                    "-out", str(c_crt), "-days", "1095",
                ],
                check=True,
            )
        elif not c_crt.exists():
            c_key.write_text(f"-----BEGIN PRIVATE KEY-----\nSIMULATED-KEY-{safe}\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            c_crt.write_text(f"-----BEGIN CERTIFICATE-----\nSIMULATED-CERT-{safe}\n-----END CERTIFICATE-----\n", encoding="utf-8")

        return c_crt.read_text(encoding="utf-8"), c_key.read_text(encoding="utf-8")

    def render_ovpn_server_config(self, state: dict[str, Any]) -> str:
        ovpn = state["gateways"]["openvpn"]
        se = state["gateways"]["softether"]
        hub = state["hub"]
        pki = self._ensure_ovpn_pki()

        net4 = ipaddress.IPv4Network(ovpn["subnet_v4"], strict=False)
        net6 = ipaddress.IPv6Network(ovpn["subnet_v6"], strict=False)
        proto = ovpn.get("protocol", "udp")

        lines = [
            f"port {ovpn['port']}",
            f"proto {proto}6" if proto in ("udp", "tcp") else "proto udp6",
            "dev tun0",
            "topology subnet",
            f"server {net4.network_address} {net4.netmask}",
            f"server-ipv6 {net6}",
            f"ca {pki / 'ca.crt'}",
            f"cert {pki / 'server.crt'}",
            f"key {pki / 'server.key'}",
            "dh none",
            "ecdh-curve secp384r1",
            f"tls-crypt {pki / 'ta.key'}",
            "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
            "tls-version-min 1.3",
            "keepalive 10 60",
            "persist-key",
            "persist-tun",
            "status /run/openvpn-status.log 5",
            "verb 3",
            "",
            "# Push WireGuard Hub Tunnel + All Spoke LANs (IPv4 + IPv6 ULA/GUA)",
        ]

        hub_v4 = ipaddress.IPv4Network(hub["tunnel_cidr_v4"], strict=False)
        lines.append(f'push "route {hub_v4.network_address} {hub_v4.netmask}"')
        lines.append(f'push "route-ipv6 {hub["tunnel_cidr_v6"]}"')

        for spoke in state.get("spokes", []):
            if not spoke.get("enabled", True):
                continue
            for cidr in spoke.get("lan_subnets", []):
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4:
                    lines.append(f'push "route {net.network_address} {net.netmask}"')
                else:
                    lines.append(f'push "route-ipv6 {net}"')

        if se.get("enabled"):
            se4 = ipaddress.IPv4Network(se["subnet_v4"], strict=False)
            lines.append(f'push "route {se4.network_address} {se4.netmask}"')
            lines.append(f'push "route-ipv6 {se["subnet_v6"]}"')

        return "\n".join(lines) + "\n"

    def render_ovpn_client_profile(self, state: dict[str, Any], client_name: str) -> str:
        hub = state["hub"]
        ovpn = state["gateways"]["openvpn"]
        pki = self._ensure_ovpn_pki()
        c_crt, c_key = self.generate_ovpn_client_certs(client_name)
        ca_crt = (pki / "ca.crt").read_text(encoding="utf-8")
        ta_key = (pki / "ta.key").read_text(encoding="utf-8")

        remotes = [f"remote {hub['public_endpoint']} {ovpn['port']}"]
        for fep in hub.get("failover_endpoints", []):
            host = fep.split(":")[0]
            remotes.append(f"remote {host} {ovpn['port']}")

        lines = [
            f"# WireGuard PQC Hub — OpenVPN Dual-Stack Client Profile ({client_name})",
            "client",
            "dev tun",
            f"proto {ovpn.get('protocol', 'udp')}",
            *remotes,
            "resolv-retry infinite",
            "nobind",
            "persist-key",
            "persist-tun",
            "remote-cert-tls server",
            "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
            "tls-version-min 1.3",
            "verb 3",
            "<ca>",
            ca_crt.strip(),
            "</ca>",
            "<cert>",
            c_crt.strip(),
            "</cert>",
            "<key>",
            c_key.strip(),
            "</key>",
            "<tls-crypt>",
            ta_key.strip(),
            "</tls-crypt>",
            "",
        ]
        return "\n".join(lines)

    # -----------------------------------------------------------------------
    # SoftEther VPN Server Config & Profile Export
    # -----------------------------------------------------------------------
    def render_softether_client_guide(self, state: dict[str, Any], username: str, password: str) -> str:
        hub = state["hub"]
        se = state["gateways"]["softether"]
        hosts = [hub["public_endpoint"]] + [x.split(":")[0] for x in hub.get("failover_endpoints", [])]
        ha_mode = se.get("ha_failover_mode", "active-standby")
        se_port = se["port"]
        failover_str = ", ".join(f"{h}:{se_port}" for h in hosts[1:]) or "None configured"
        return (
            f"# VardNet SoftEther VPN & SSTP Client Connection Profile\n"
            f"Virtual Hub     : {se['virtual_hub']}\n"
            f"Primary Hub     : {hosts[0]}:{se_port}\n"
            f"Failover Hubs   : {failover_str}\n"
            f"Multi-Hub HA    : {ha_mode.upper()} (synced over wg-ha)\n"
            f"Username        : {username}\n"
            f"Password        : {password}\n"
            f"Client Pool     : {se['subnet_v4']} / {se['subnet_v6']}\n"
            f"Cipher Suite    : {validate_softether_cipher(se.get('cipher'))} (TLS 1.2/1.3 AEAD/PFS only)\n"
            f"SSTP Enabled    : {'YES' if se.get('enable_sstp') else 'NO'} (Host: {se.get('sstp_hostname') or hosts[0]})\n"
            f"OpenVPN-Clone   : {'YES' if se.get('enable_openvpn_clone') else 'NO'}\n"
            f"L2TP/IPsec      : {'YES' if se.get('enable_l2tp') else 'NO'}\n"
        )

    def render_sstp_client_script(self, state: dict[str, Any], username: str, fmt: str = "windows") -> tuple[str, str]:
        hub = state["hub"]
        se = state["gateways"]["softether"]
        hosts = [hub["public_endpoint"].split(":")[0]] + [x.split(":")[0] for x in hub.get("failover_endpoints", [])]
        sstp_host = (se.get("sstp_hostname") or hosts[0]).strip()
        port = se["port"]
        if fmt == "linux":
            script = (
                "#!/usr/bin/env bash\n"
                f"# VardNet SSTP Client via SoftEther (Linux sstpc) — Primary: {sstp_host}:{port}\n"
                f"# Failover Hubs: {', '.join(hosts[1:]) or 'None'}\n"
                "set -euo pipefail\n"
                f"sudo sstpc --log-stderr --user \"{username}\" --password \"<YOUR_PASSWORD>\" "
                f"\"{sstp_host}:{port}\" usepeerdns require-mschap-v2 noauth noipdefault defaultroute\n"
            )
            return f"vardnet-sstp-{username}.sh", script

        # Windows PowerShell SSTP setup with Primary + Failover Hub profiles
        lines = [
            "# VardNet SSTP VPN Client Setup (Windows PowerShell — powered by SoftEther Multi-Hub HA)",
            f"# Primary Hub: {sstp_host}:{port} | Failover Hubs: {', '.join(hosts[1:]) or 'None'}",
            f'Add-VpnConnection -Name "VardNet-SSTP-Primary" -ServerAddress "{sstp_host}:{port}" -TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required -SplitTunneling -PassThru',
        ]
        for idx, fh in enumerate(hosts[1:], start=1):
            lines.append(
                f'Add-VpnConnection -Name "VardNet-SSTP-Failover-{idx}" -ServerAddress "{fh}:{port}" -TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required -SplitTunneling -PassThru'
            )
        lines.append(f'# Connect via Windows VPN Settings using Username: {username}')
        return f"vardnet-sstp-{username}.ps1", "\n".join(lines) + "\n"

    # -----------------------------------------------------------------------
    # Live Lifecycle & Cross-Protocol Forwarding (wg0 <-> tun0 <-> tap_se)
    # -----------------------------------------------------------------------
    def apply_gateways(self, state: dict[str, Any], is_hub_active: bool = True) -> None:
        self.ovpn_dir.mkdir(parents=True, exist_ok=True)
        self.se_dir.mkdir(parents=True, exist_ok=True)

        ovpn = state["gateways"]["openvpn"]
        se = state["gateways"]["softether"]

        # Always render config file for inspection/backup
        server_conf = self.ovpn_dir / "server.conf"
        server_conf.write_text(self.render_ovpn_server_config(state), encoding="utf-8")

        # 1. OpenVPN Daemon lifecycle
        if not is_hub_active or not ovpn.get("enabled"):
            self._stop_openvpn()
        else:
            self._start_openvpn(server_conf)

        # 2. SoftEther Daemon lifecycle (supports Multi-Hub Failover: active-standby & active-active)
        se_ha_mode = se.get("ha_failover_mode", "active-standby")
        should_run_se = bool(se.get("enabled")) and (is_hub_active or se_ha_mode == "active-active")
        if not should_run_se:
            self._stop_softether()
        else:
            self._sync_softether(se)

        # 3. Cross-Protocol Firewall & TCP MSS Clamping (wg0 <-> tun0 <-> tap_se)
        if is_hub_active:
            self._sync_cross_protocol_firewall(
                wg_iface=state["hub"].get("interface", "wg0"),
                ovpn_enabled=bool(ovpn.get("enabled")),
                se_enabled=bool(se.get("enabled")),
            )

    def _start_openvpn(self, conf_path: Path) -> None:
        if not shutil.which("openvpn"):
            self.ovpn_running = False
            self.ovpn_error = "OpenVPN Binary nicht installiert (Simulationsmodus)."
            return
        self._stop_openvpn()
        try:
            self._ovpn_proc = subprocess.Popen(
                ["openvpn", "--config", str(conf_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.ovpn_running = True
            self.ovpn_error = None
        except Exception as exc:
            self.ovpn_running = False
            self.ovpn_error = str(exc)

    def _stop_openvpn(self) -> None:
        if self._ovpn_proc and self._ovpn_proc.poll() is None:
            self._ovpn_proc.terminate()
            try:
                self._ovpn_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._ovpn_proc.kill()
        self._ovpn_proc = None
        self.ovpn_running = False

    def _sync_softether(self, se: dict[str, Any]) -> None:
        if not shutil.which("vpnserver") and not shutil.which("softether-vpnserver"):
            self.se_running = False
            self.se_error = "SoftEther Binary nicht installiert (Simulationsmodus)."
            return
        srv_bin = shutil.which("vpnserver") or shutil.which("softether-vpnserver")
        _run([srv_bin, "start"])
        self.se_running = True
        self.se_error = None

        vpncmd = shutil.which("vpncmd") or shutil.which("softether-vpncmd")
        if not vpncmd:
            return
        vhub = se["virtual_hub"]
        cipher = validate_softether_cipher(se.get("cipher"))
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ServerCipherSet", cipher])
        # Enforce TLS 1.2 / 1.3 only (disable SSLv3, TLS 1.0, TLS 1.1)
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_0", "/VALUE:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_1", "/VALUE:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "HubCreate", vhub, "/PASSWORD:hubpass"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "BridgeCreate", vhub, "/DEVICE:se", "/TAP:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "OpenVpnEnable", "yes" if se.get("enable_openvpn_clone") else "no", f"/PORTS:{se['port']}"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "SstpEnable", "yes" if se.get("enable_sstp") else "no"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "IPsecEnable", f"/L2TP:{'yes' if se.get('enable_l2tp') else 'no'}", "/L2TPRAW:no", "/ETHERIP:no", f"/PSK:{os.getenv('SOFTETHER_L2TP_PSK', 'vardnet-l2tp-change-me')}", f"/DEFAULTHUB:{vhub}"])
        for user in se.get("users", []):
            uname = user["username"]
            upass = user["password"]
            _run([vpncmd, "localhost", "/SERVER", f"/HUB:{vhub}", "/CMD", "UserCreate", uname, "/GROUP:none", "/REALNAME:none", "/NOTE:managed"])
            _run([vpncmd, "localhost", "/SERVER", f"/HUB:{vhub}", "/CMD", "UserPasswordSet", uname, f"/PASSWORD:{upass}"])

        # Configure tap_se L3 gateway IPv4 + IPv6 if bridge exists
        if shutil.which("ip") and _run(["ip", "link", "show", "dev", "tap_se"]).returncode == 0:
            net4 = ipaddress.IPv4Network(se["subnet_v4"], strict=False)
            net6 = ipaddress.IPv6Network(se["subnet_v6"], strict=False)
            _run(["ip", "-4", "address", "replace", f"{net4.network_address + 1}/{net4.prefixlen}", "dev", "tap_se"])
            _run(["ip", "-6", "address", "replace", f"{net6.network_address + 1}/{net6.prefixlen}", "dev", "tap_se"])
            _run(["ip", "link", "set", "up", "dev", "tap_se"])

    def _stop_softether(self) -> None:
        srv_bin = shutil.which("vpnserver") or shutil.which("softether-vpnserver")
        if srv_bin:
            _run([srv_bin, "stop"])
        self.se_running = False

    def _sync_cross_protocol_firewall(
        self, wg_iface: str, ovpn_enabled: bool, se_enabled: bool
    ) -> None:
        ifaces = [wg_iface]
        if ovpn_enabled:
            ifaces.append("tun0")
        if se_enabled:
            ifaces.append("tap_se")

        for tool in ("iptables", "ip6tables"):
            if not shutil.which(tool):
                continue
            chain = "WG_XPROTO_FWD"
            _run([tool, "-N", chain])
            if _run([tool, "-C", "FORWARD", "-j", chain]).returncode != 0:
                _run([tool, "-I", "FORWARD", "2", "-j", chain])
            _run([tool, "-F", chain])

            # Allow cross-protocol forwarding between wg0, tun0 (OpenVPN), and tap_se (SoftEther)
            for a in ifaces:
                for b in ifaces:
                    if a == b and a == wg_iface:
                        continue  # wg0 <-> wg0 is handled by WG_SPOKE_FWD matrix
                    _run([tool, "-A", chain, "-i", a, "-o", b, "-j", "ACCEPT"])

            # TCP MSS clamping to prevent fragmentation across nested VPN MTUs
            for iface in ifaces:
                mss_rule = ["-t", "mangle", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]
                if _run([tool, "-C", "FORWARD"] + mss_rule).returncode != 0:
                    _run([tool, "-A", "FORWARD"] + mss_rule)

    def get_ovpn_connected_count(self) -> int:
        status_file = Path("/run/openvpn-status.log")
        if not self.ovpn_running or not status_file.exists():
            return 0
        count = 0
        for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("CLIENT_LIST,"):
                count += 1
        return count

    def parse_openvpn_import(self, raw_text: str) -> dict[str, Any]:
        """Parse an existing OpenVPN server.conf or .ovpn file into Retkerno OpenVPN settings."""
        parsed: dict[str, Any] = {"enabled": True}
        for line in raw_text.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#") or clean.startswith(";"):
                continue
            parts = clean.split()
            key = parts[0].lower()
            if key == "port" and len(parts) >= 2 and parts[1].isdigit():
                parsed["port"] = int(parts[1])
            elif key == "proto" and len(parts) >= 2:
                parsed["protocol"] = "tcp" if "tcp" in parts[1].lower() else "udp"
            elif key == "server" and len(parts) >= 3:
                net4 = ipaddress.IPv4Network(f"{parts[1]}/{parts[2]}", strict=False)
                parsed["subnet_v4"] = str(net4)
            elif key == "server-ipv6" and len(parts) >= 2:
                net6 = ipaddress.IPv6Network(parts[1], strict=False)
                parsed["subnet_v6"] = str(net6)
        return parsed

    def parse_softether_import(self, raw_text: str) -> dict[str, Any]:
        """Parse SoftEther JSON or vpn_server.config / profile text into Retkerno SoftEther settings."""
        text = raw_text.strip()
        if text.startswith("{"):
            import json as _json
            data = _json.loads(text)
            if "softether" in data and isinstance(data["softether"], dict):
                return data["softether"]
            return data

        parsed: dict[str, Any] = {"enabled": True}
        for line in text.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            low = clean.lower()
            if low.startswith("virtual hub"):
                val = clean.split(":", 1)[1].strip() if ":" in clean else ""
                if val:
                    parsed["virtual_hub"] = val
            elif low.startswith("port"):
                val = clean.split(":", 1)[1].strip() if ":" in clean else ""
                if val.isdigit():
                    parsed["port"] = int(val)
            elif "declare" in low and "hub" in low:
                parts = clean.split()
                if len(parts) >= 2:
                    parsed["virtual_hub"] = parts[1]
            elif "uint openvpn_udp_port" in low or "uint port" in low:
                parts = clean.split()
                if parts and parts[-1].isdigit():
                    parsed["port"] = int(parts[-1])
            elif "bool enableopenvpn" in low:
                parsed["enable_openvpn_clone"] = "true" in low
            elif "bool enablesstp" in low:
                parsed["enable_sstp"] = "true" in low
            elif "bool enablel2tp" in low:
                parsed["enable_l2tp"] = "true" in low
        return parsed

    def status(self, state: dict[str, Any]) -> dict[str, Any]:
        ovpn = state["gateways"]["openvpn"]
        se = state["gateways"]["softether"]
        return {
            "openvpn": {
                **ovpn,
                "installed": bool(shutil.which("openvpn")),
                "running": self.ovpn_running,
                "pid": self._ovpn_proc.pid if (self._ovpn_proc and self._ovpn_proc.poll() is None) else None,
                "connected_clients": self.get_ovpn_connected_count(),
                "error": self.ovpn_error,
                "interface": "tun0",
            },
            "softether": {
                **se,
                "installed": bool(shutil.which("vpnserver") or shutil.which("softether-vpnserver")),
                "running": self.se_running,
                "ha_failover_mode": se.get("ha_failover_mode", "active-standby"),
                "sstp_hostname": se.get("sstp_hostname", ""),
                "error": self.se_error,
                "interface": "tap_se",
            },
        }
