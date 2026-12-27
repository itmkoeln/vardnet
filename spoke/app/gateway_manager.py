from __future__ import annotations

import ipaddress
import json
import secrets
import shutil
import subprocess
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


class SpokeGatewayManager:
    """
    Cross-Protocol Client Access Gateways running directly on a Retkerno Spoke Container:
      - OpenVPN Dual-Stack Server (tun0, UDP :1194) with ECDSA P-384 PKI & .ovpn generator
      - SoftEther VPN Server (tap_se, TCP :5555) with SSL-VPN, OpenVPN-Clone, SSTP, L2TP
    Routes Layer-3 traffic (IPv4 + IPv6 ULA/GUA) across tun0 <-> tap_se <-> wg0 <-> LAN.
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

    def _ensure_ovpn_pki(self) -> Path:
        pki = self.ovpn_dir / "pki"
        pki.mkdir(parents=True, exist_ok=True)
        openssl = _find_openssl()

        ca_key, ca_crt = pki / "ca.key", pki / "ca.crt"
        srv_key, srv_crt = pki / "server.key", pki / "server.crt"
        ta_key = pki / "ta.key"

        if not ca_crt.exists():
            if openssl:
                _run(
                    [
                        openssl, "req", "-x509", "-new", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-keyout", str(ca_key), "-out", str(ca_crt),
                        "-days", "3650", "-nodes", "-subj", "/CN=Retkerno-Spoke-OpenVPN-CA",
                    ],
                    check=True,
                )
            else:
                ca_key.write_text("-----BEGIN PRIVATE KEY-----\nSIM-CA-KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
                ca_crt.write_text("-----BEGIN CERTIFICATE-----\nSIM-CA-CERT\n-----END CERTIFICATE-----\n", encoding="utf-8")

        if not srv_crt.exists():
            if openssl:
                srv_csr = pki / "server.csr"
                _run(
                    [
                        openssl, "req", "-new", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:secp384r1",
                        "-keyout", str(srv_key), "-out", str(srv_csr),
                        "-nodes", "-subj", "/CN=retkerno-spoke-openvpn",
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
                srv_key.write_text("-----BEGIN PRIVATE KEY-----\nSIM-SRV-KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
                srv_crt.write_text("-----BEGIN CERTIFICATE-----\nSIM-SRV-CERT\n-----END CERTIFICATE-----\n", encoding="utf-8")

        if not ta_key.exists():
            if shutil.which("openvpn"):
                _run(["openvpn", "--genkey", "secret", str(ta_key)])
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
        c_key, c_crt = pki / f"client-{safe}.key", pki / f"client-{safe}.crt"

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
            c_key.write_text(f"-----BEGIN PRIVATE KEY-----\nSIM-KEY-{safe}\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            c_crt.write_text(f"-----BEGIN CERTIFICATE-----\nSIM-CERT-{safe}\n-----END CERTIFICATE-----\n", encoding="utf-8")

        return c_crt.read_text(encoding="utf-8"), c_key.read_text(encoding="utf-8")

    def render_ovpn_server_config(self, gateways: dict[str, Any], push_cidrs: list[str]) -> str:
        ovpn = gateways["openvpn"]
        se = gateways["softether"]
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
            "status /run/spoke-openvpn-status.log 5",
            "verb 3",
            "",
            "# Push WireGuard Hub/Spoke Remote LANs + Local Site LANs (IPv4 + IPv6 ULA/GUA)",
        ]
        all_push = list(push_cidrs)
        if se.get("enabled"):
            all_push.extend([se["subnet_v4"], se["subnet_v6"]])

        seen: set[str] = set()
        for cidr in all_push:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            canon = str(net)
            if canon in seen:
                continue
            seen.add(canon)
            if net.version == 4:
                lines.append(f'push "route {net.network_address} {net.netmask}"')
            else:
                lines.append(f'push "route-ipv6 {net}"')

        return "\n".join(lines) + "\n"

    def render_ovpn_client_profile(
        self, gateways: dict[str, Any], spoke_host: str, client_name: str
    ) -> str:
        ovpn = gateways["openvpn"]
        pki = self._ensure_ovpn_pki()
        c_crt, c_key = self.generate_ovpn_client_certs(client_name)
        ca_crt = (pki / "ca.crt").read_text(encoding="utf-8")
        ta_key = (pki / "ta.key").read_text(encoding="utf-8")

        return "\n".join(
            [
                f"# Retkerno Spoke — OpenVPN Dual-Stack Client Profile ({client_name})",
                "client",
                "dev tun",
                f"proto {ovpn.get('protocol', 'udp')}",
                f"remote {spoke_host} {ovpn['port']}",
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
        )

    def render_softether_guide(
        self, gateways: dict[str, Any], spoke_host: str, username: str, password: str
    ) -> str:
        se = gateways["softether"]
        return (
            f"# VardNet Spoke — SoftEther VPN Client Profile\n"
            f"Virtual Hub : {se['virtual_hub']}\n"
            f"Server Host : {spoke_host}\n"
            f"Port (TCP)  : {se['port']}\n"
            f"Username    : {username}\n"
            f"Password    : {password}\n"
            f"Client Pool : {se['subnet_v4']} / {se['subnet_v6']}\n"
            f"Cipher Suite: {validate_softether_cipher(se.get('cipher'))} (TLS 1.2/1.3 AEAD/PFS only)\n"
            f"Protocols   : SoftEther SSL-VPN, OpenVPN-Clone ({'ON' if se.get('enable_openvpn_clone') else 'OFF'}), "
            f"SSTP ({'ON' if se.get('enable_sstp') else 'OFF'}), L2TP/IPsec ({'ON' if se.get('enable_l2tp') else 'OFF'})\n"
        )

    def parse_openvpn_import(self, raw_text: str) -> dict[str, Any]:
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
                parsed["subnet_v4"] = str(ipaddress.IPv4Network(f"{parts[1]}/{parts[2]}", strict=False))
            elif key == "server-ipv6" and len(parts) >= 2:
                parsed["subnet_v6"] = str(ipaddress.IPv6Network(parts[1], strict=False))
        return parsed

    def parse_softether_import(self, raw_text: str) -> dict[str, Any]:
        text = raw_text.strip()
        if text.startswith("{"):
            data = json.loads(text)
            return data.get("softether", data) if isinstance(data, dict) else {}
        parsed: dict[str, Any] = {"enabled": True}
        for line in text.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            low = clean.lower()
            if low.startswith("virtual hub") and ":" in clean:
                parsed["virtual_hub"] = clean.split(":", 1)[1].strip()
            elif low.startswith("port") and ":" in clean:
                val = clean.split(":", 1)[1].strip()
                if val.isdigit():
                    parsed["port"] = int(val)
        return parsed

    def apply(
        self,
        gateways: dict[str, Any],
        wg_iface: str,
        lan_iface: str,
        push_cidrs: list[str],
    ) -> None:
        self.ovpn_dir.mkdir(parents=True, exist_ok=True)
        self.se_dir.mkdir(parents=True, exist_ok=True)

        ovpn = gateways["openvpn"]
        se = gateways["softether"]

        conf_path = self.ovpn_dir / "server.conf"
        conf_path.write_text(self.render_ovpn_server_config(gateways, push_cidrs), encoding="utf-8")

        if not ovpn.get("enabled"):
            self._stop_openvpn()
        else:
            self._start_openvpn(conf_path)

        if not se.get("enabled"):
            self._stop_softether()
        else:
            self._sync_softether(se)

        self._sync_cross_protocol_firewall(
            wg_iface=wg_iface,
            lan_iface=lan_iface,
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
        srv_bin = shutil.which("vpnserver") or shutil.which("softether-vpnserver")
        if not srv_bin:
            self.se_running = False
            self.se_error = "SoftEther Binary nicht installiert (Simulationsmodus)."
            return
        _run([srv_bin, "start"])
        self.se_running = True
        self.se_error = None

        vpncmd = shutil.which("vpncmd") or shutil.which("softether-vpncmd")
        if not vpncmd:
            return
        vhub = se["virtual_hub"]
        cipher = validate_softether_cipher(se.get("cipher"))
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ServerCipherSet", cipher])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_0", "/VALUE:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_1", "/VALUE:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "HubCreate", vhub, "/PASSWORD:hubpass"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "BridgeCreate", vhub, "/DEVICE:se", "/TAP:yes"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "OpenVpnEnable", "yes" if se.get("enable_openvpn_clone") else "no", f"/PORTS:{se['port']}"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "SstpEnable", "yes" if se.get("enable_sstp") else "no"])
        _run([vpncmd, "localhost", "/SERVER", "/CMD", "IPsecEnable", f"/L2TP:{'yes' if se.get('enable_l2tp') else 'no'}", "/L2TPRAW:no", "/ETHERIP:no", f"/PSK:{os.getenv('SOFTETHER_L2TP_PSK', 'vardnet-l2tp-change-me')}", f"/DEFAULTHUB:{vhub}"])
        for user in se.get("users", []):
            _run([vpncmd, "localhost", "/SERVER", f"/HUB:{vhub}", "/CMD", "UserCreate", user["username"], "/GROUP:none", "/REALNAME:none", "/NOTE:spoke"])
            _run([vpncmd, "localhost", "/SERVER", f"/HUB:{vhub}", "/CMD", "UserPasswordSet", user["username"], f"/PASSWORD:{user['password']}"])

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
        self, wg_iface: str, lan_iface: str, ovpn_enabled: bool, se_enabled: bool
    ) -> None:
        ifaces = [wg_iface, lan_iface]
        if ovpn_enabled:
            ifaces.append("tun0")
        if se_enabled:
            ifaces.append("tap_se")

        for tool in ("iptables", "ip6tables"):
            if not shutil.which(tool):
                continue
            chain = "SPOKE_XPROTO_FWD"
            _run([tool, "-N", chain])
            if _run([tool, "-C", "FORWARD", "-j", chain]).returncode != 0:
                _run([tool, "-I", "FORWARD", "1", "-j", chain])
            _run([tool, "-F", chain])
            for a in ifaces:
                for b in ifaces:
                    if a != b:
                        _run([tool, "-A", chain, "-i", a, "-o", b, "-j", "ACCEPT"])
            # TCP MSS clamping
            for iface in ifaces:
                mss = ["-t", "mangle", "-o", iface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]
                if _run([tool, "-C", "FORWARD"] + mss).returncode != 0:
                    _run([tool, "-A", "FORWARD"] + mss)

    def status(self, gateways: dict[str, Any]) -> dict[str, Any]:
        return {
            "openvpn": {**gateways["openvpn"], "running": self.ovpn_running, "error": self.ovpn_error, "interface": "tun0"},
            "softether": {**gateways["softether"], "running": self.se_running, "error": self.se_error, "interface": "tap_se"},
        }
