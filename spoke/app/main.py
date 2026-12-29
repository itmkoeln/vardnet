from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field

from gateway_manager import SpokeGatewayManager, validate_softether_cipher
from install_env import SPOKE_EDITABLE_ENV_KEYS, InstallAndEnvManager
from sso_manager import SpokeSSOVerifier
from tcp_relay import SpokeTCPObfuscationClient

DATA_DIR = Path(os.getenv("SPOKE_DATA_DIR", "/data"))
env_mgr = InstallAndEnvManager(DATA_DIR, SPOKE_EDITABLE_ENV_KEYS, component="spoke")
WG_CONF_PATH = DATA_DIR / "wg0.conf"
SETTINGS_PATH = DATA_DIR / "spoke-settings.json"
WG_IFACE = os.getenv("WG_INTERFACE", "wg0")
WG_DIRECT_IFACE = os.getenv("WG_DIRECT_INTERFACE", "wg-direct")
SPOKE_NAME = os.getenv("SPOKE_NAME", "spoke-node")
ADMIN_USER = os.getenv("SPOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("SPOKE_ADMIN_PASSWORD", "ChangeMeSpoke2026!")
SESSION_SECRET = hashlib.sha256((ADMIN_PASSWORD + ":wg-pqc-spoke").encode("utf-8")).hexdigest()
SESSION_COOKIE = "wg_spoke_session"

serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="wg-spoke-auth")
sso_verifier = SpokeSSOVerifier()
tcp_relay = SpokeTCPObfuscationClient()


def _run(cmd: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def _initial_endpoints_from_env() -> list[str]:
    raw_list = os.getenv("HUB_ENDPOINTS", "").strip()
    if raw_list:
        return [e.strip() for e in raw_list.split(",") if e.strip()]
    eps: list[str] = []
    for key in ("HUB_PRIMARY_ENDPOINT", "HUB_FAILOVER_ENDPOINT"):
        val = os.getenv(key, "").strip()
        if val and val not in eps:
            eps.append(val)
    return eps


def _default_gateways() -> dict[str, Any]:
    return {
        "openvpn": {
            "enabled": os.getenv("SPOKE_OPENVPN_ENABLED", "false").lower() == "true",
            "port": int(os.getenv("SPOKE_OPENVPN_PORT", "1194")),
            "protocol": os.getenv("SPOKE_OPENVPN_PROTO", "udp"),
            "subnet_v4": os.getenv("SPOKE_OPENVPN_SUBNET_V4", "10.200.0.0/24"),
            "subnet_v6": os.getenv("SPOKE_OPENVPN_SUBNET_V6", "fd20:100::/64"),
            "clients": [],
        },
        "softether": {
            "enabled": os.getenv("SPOKE_SOFTETHER_ENABLED", "false").lower() == "true",
            "port": int(os.getenv("SPOKE_SOFTETHER_PORT", "5555")),
            "virtual_hub": os.getenv("SPOKE_SOFTETHER_HUB", f"SPOKE_{SPOKE_NAME.upper().replace('-', '_')}"),
            "subnet_v4": os.getenv("SPOKE_SOFTETHER_SUBNET_V4", "10.210.0.0/24"),
            "subnet_v6": os.getenv("SPOKE_SOFTETHER_SUBNET_V6", "fd20:200::/64"),
            "cipher": os.getenv("SPOKE_SOFTETHER_CIPHER", "TLS_AES_256_GCM_SHA384"),
            "enable_openvpn_clone": True,
            "enable_sstp": True,
            "enable_l2tp": False,
            "users": [],
        },
    }


def _default_sso() -> dict[str, Any]:
    return {
        "enabled": os.getenv("SPOKE_SSO_ENABLED", "true").lower() == "true",
        "hub_url": os.getenv("SSO_HUB_URL", "https://localhost:8443"),
        "spoke_id": os.getenv("SPOKE_ID", SPOKE_NAME),
        "shared_key": os.getenv("SPOKE_SSO_KEY", ""),
    }


def _load_settings() -> dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SETTINGS_PATH.exists():
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        changed = False
        if "hub_endpoints" not in data:
            eps = []
            for key in ("primary_endpoint", "failover_endpoint"):
                val = (data.get(key) or "").strip()
                if val and val not in eps:
                    eps.append(val)
            data["hub_endpoints"] = eps
            changed = True
        if "gateways" not in data:
            data["gateways"] = _default_gateways()
            changed = True
        if "sso" not in data:
            data["sso"] = _default_sso()
            changed = True
        if "direct_links" not in data:
            data["direct_links"] = []
            changed = True
        if changed:
            _save_settings(data)
        return data

    settings = {
        "spoke_name": SPOKE_NAME,
        "public_host": os.getenv("SPOKE_PUBLIC_HOST", SPOKE_NAME),
        "lan_interface": os.getenv("LAN_INTERFACE", "eth0"),
        "nat_masquerade": os.getenv("ENABLE_NAT", "false").lower() == "true",
        "hub_endpoints": _initial_endpoints_from_env(),
        "probe_ip_v4": os.getenv("HUB_PROBE_IP_V4", "10.100.0.1"),
        "probe_ip_v6": os.getenv("HUB_PROBE_IP_V6", "fd10:100::1"),
        "auto_failover": os.getenv("AUTO_FAILOVER", "true").lower() == "true",
        "failover_threshold": int(os.getenv("FAILOVER_THRESHOLD", "3")),
        "auto_gua_sync": os.getenv("AUTO_GUA_SYNC", "false").lower() == "true",
        "gateways": _default_gateways(),
        "sso": _default_sso(),
        "direct_links": [],
    }
    _save_settings(settings)
    return settings


def _save_settings(settings: dict[str, Any]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")


class SpokeController:
    def __init__(self) -> None:
        self.settings = _load_settings()
        self.gw_mgr = SpokeGatewayManager(base_dir=DATA_DIR / "gateways")
        self.active_hub_index: int = 0
        self.hub_public_key: str = ""
        self.local_private_key: str = ""
        self.allowed_push_cidrs: list[str] = []
        self.live_mode: bool = False
        self.direct_live: bool = False
        self.direct_link_state: dict[str, dict[str, Any]] = {}
        self.last_error: str | None = None
        self.consecutive_failures: int = 0
        self.last_reported_gua: str = ""
        self.events: list[dict[str, Any]] = []
        self._task: asyncio.Task[None] | None = None

    @property
    def active_endpoint(self) -> str:
        eps = self.settings.get("hub_endpoints") or []
        if not eps:
            return ""
        return eps[self.active_hub_index % len(eps)]

    def _log(self, event: str, detail: str) -> None:
        self.events.insert(0, {"ts": int(time.time()), "event": event, "detail": detail})
        self.events = self.events[:40]

    def _apply_bundle_metadata(self, bundle: dict[str, Any]) -> None:
        eps = bundle.get("hub_endpoints") or []
        if eps and not self.settings.get("hub_endpoints"):
            self.settings["hub_endpoints"] = eps
        if bundle.get("hub_tunnel_ip_v4"):
            self.settings["probe_ip_v4"] = bundle["hub_tunnel_ip_v4"]
        if bundle.get("hub_tunnel_ip_v6"):
            self.settings["probe_ip_v6"] = bundle["hub_tunnel_ip_v6"]
        if isinstance(bundle.get("sso"), dict):
            self.settings["sso"].update(bundle["sso"])
        if isinstance(bundle.get("direct_links"), list):
            self.settings["direct_links"] = bundle["direct_links"]
        _save_settings(self.settings)

    def _try_bootstrap_from_shared(self) -> bool:
        bootstrap_dir = Path(os.getenv("SPOKE_BOOTSTRAP_DIR", "/spoke-bootstrap"))
        safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in SPOKE_NAME.lower())
        conf_src = bootstrap_dir / f"{safe}.conf"
        json_src = bootstrap_dir / f"{safe}.json"
        if conf_src.exists():
            WG_CONF_PATH.write_text(conf_src.read_text(encoding="utf-8"), encoding="utf-8")
            if json_src.exists():
                self._apply_bundle_metadata(json.loads(json_src.read_text(encoding="utf-8")))
            self._log("BOOTSTRAP", f"Konfiguration + SpokeSSO aus {conf_src} geladen")
            return True
        return False

    def parse_wg_conf(self, text: str) -> dict[str, Any]:
        addresses: list[str] = []
        allowed_ips: list[str] = []
        mtu = 1420
        priv_key = pub_key = psk = endpoint = ""
        keepalive = 15

        section = ""
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line.lower()
                continue
            if "=" not in line:
                continue
            k, v = [p.strip() for p in line.split("=", 1)]
            kl = k.lower()
            if section == "[interface]":
                if kl == "address":
                    addresses.extend([x.strip() for x in v.split(",") if x.strip()])
                elif kl == "privatekey":
                    priv_key = v
                elif kl == "mtu" and v.isdigit():
                    mtu = int(v)
            elif section == "[peer]":
                if kl == "publickey":
                    pub_key = v
                elif kl == "presharedkey":
                    psk = v
                elif kl == "endpoint":
                    endpoint = v
                elif kl == "allowedips":
                    allowed_ips.extend([x.strip() for x in v.split(",") if x.strip()])
                elif kl == "persistentkeepalive" and v.isdigit():
                    keepalive = int(v)

        return {
            "addresses": addresses,
            "allowed_ips": allowed_ips,
            "mtu": mtu,
            "private_key": priv_key,
            "public_key": pub_key,
            "preshared_key": psk,
            "endpoint": endpoint,
            "keepalive": keepalive,
        }

    def sync_gateways(self) -> None:
        self.gw_mgr.apply(
            gateways=self.settings["gateways"],
            wg_iface=WG_IFACE,
            lan_iface=self.settings.get("lan_interface") or "eth0",
            push_cidrs=self.allowed_push_cidrs,
        )

    def apply_wg_conf(self, conf_text: str | None = None) -> None:
        if conf_text is not None:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            WG_CONF_PATH.write_text(conf_text, encoding="utf-8")

        if not WG_CONF_PATH.exists():
            self.last_error = "Keine wg0.conf vorhanden. Bitte im Web-UI einfügen."
            self.live_mode = False
            self.sync_gateways()
            return

        parsed = self.parse_wg_conf(WG_CONF_PATH.read_text(encoding="utf-8"))
        self.hub_public_key = parsed["public_key"]
        self.local_private_key = parsed["private_key"]
        self.allowed_push_cidrs = list(parsed["allowed_ips"])

        if parsed["endpoint"] and not self.settings.get("hub_endpoints"):
            self.settings["hub_endpoints"] = [parsed["endpoint"]]
            _save_settings(self.settings)

        target_ep = self.active_endpoint or parsed["endpoint"]
        stripped_lines = [
            "[Interface]",
            f"PrivateKey = {parsed['private_key']}",
            "",
            "[Peer]",
            f"PublicKey = {parsed['public_key']}",
        ]
        if parsed["preshared_key"]:
            stripped_lines.append(f"PresharedKey = {parsed['preshared_key']}")
        if target_ep:
            stripped_lines.append(f"Endpoint = {target_ep}")
        if parsed["allowed_ips"]:
            stripped_lines.append(f"AllowedIPs = {', '.join(parsed['allowed_ips'])}")
        stripped_lines.append(f"PersistentKeepalive = {parsed['keepalive']}")
        stripped_lines.append("")

        stripped_path = Path(f"/etc/wireguard/{WG_IFACE}-stripped.conf")
        stripped_path.parent.mkdir(parents=True, exist_ok=True)
        stripped_path.write_text("\n".join(stripped_lines), encoding="utf-8")

        if not (shutil.which("wg") and shutil.which("ip")):
            self.live_mode = False
            self.last_error = "WireGuard/iproute2 nicht gefunden (Simulationsmodus)."
            self.sync_gateways()
            return

        try:
            if _run(["ip", "link", "show", "dev", WG_IFACE]).returncode != 0:
                _run(["ip", "link", "add", "dev", WG_IFACE, "type", "wireguard"], check=True)
            for addr in parsed["addresses"]:
                fam = "-6" if ":" in addr else "-4"
                _run(["ip", fam, "address", "replace", addr, "dev", WG_IFACE], check=True)
            _run(["ip", "link", "set", "mtu", str(parsed["mtu"]), "dev", WG_IFACE], check=True)
            _run(["wg", "syncconf", WG_IFACE, str(stripped_path)], check=True)
            _run(["ip", "link", "set", "up", "dev", WG_IFACE], check=True)

            for cidr in parsed["allowed_ips"]:
                net = ipaddress.ip_network(cidr, strict=False)
                fam = "-6" if net.version == 6 else "-4"
                _run(["ip", fam, "route", "replace", str(net), "dev", WG_IFACE, "metric", "200"], check=False)

            lan_if = self.settings.get("lan_interface") or "eth0"
            for tool in ("iptables", "ip6tables"):
                if not shutil.which(tool):
                    continue
                for rule in (
                    ["-i", WG_IFACE, "-o", lan_if, "-j", "ACCEPT"],
                    ["-i", lan_if, "-o", WG_IFACE, "-j", "ACCEPT"],
                ):
                    if _run([tool, "-C", "FORWARD"] + rule).returncode != 0:
                        _run([tool, "-I", "FORWARD", "1"] + rule)

            if shutil.which("iptables"):
                has_nat = (
                    _run(["iptables", "-t", "nat", "-C", "POSTROUTING", "-o", lan_if, "-j", "MASQUERADE"]).returncode
                    == 0
                )
                if self.settings.get("nat_masquerade") and not has_nat:
                    _run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", lan_if, "-j", "MASQUERADE"])
                elif not self.settings.get("nat_masquerade") and has_nat:
                    _run(["iptables", "-t", "nat", "-D", "POSTROUTING", "-o", lan_if, "-j", "MASQUERADE"])

            self.live_mode = True
            self.last_error = None
            self._log("WG_APPLIED", f"wg0 aktiv → HUB #{self.active_hub_index + 1} ({target_ep})")
        except subprocess.CalledProcessError as exc:
            self.live_mode = False
            self.last_error = (exc.stderr or exc.stdout or str(exc)).strip()

        self.sync_gateways()
        self.sync_direct_links()

    def sync_direct_links(self) -> None:
        """Configure optional wg-direct WireGuard interface for co-located Spoke-to-Spoke links."""
        links = [dl for dl in (self.settings.get("direct_links") or []) if dl.get("enabled", True)]
        if not links or not self.local_private_key:
            if shutil.which("ip") and _run(["ip", "link", "show", "dev", WG_DIRECT_IFACE]).returncode == 0:
                _run(["ip", "link", "set", "down", "dev", WG_DIRECT_IFACE], check=False)
            self.direct_live = False
            for dl in self.settings.get("direct_links") or []:
                self.direct_link_state[dl["id"]] = {
                    "state": "DISABLED",
                    "active_path": "HUB (wg0)" if dl.get("failover_via_hub", True) else "NONE",
                    "rtt_ms": None,
                }
            return

        listen_port = int(links[0].get("listen_port", 51822))
        lines = [
            "[Interface]",
            f"ListenPort = {listen_port}",
            f"PrivateKey = {self.local_private_key}",
            "",
        ]
        for dl in links:
            pub = (dl.get("partner_public_key") or "").strip()
            if not pub:
                continue
            allowed = []
            if dl.get("partner_direct_ip_v4"):
                allowed.append(f"{dl['partner_direct_ip_v4']}/32")
            if dl.get("partner_direct_ip_v6"):
                allowed.append(f"{dl['partner_direct_ip_v6']}/128")
            allowed.extend(dl.get("partner_lan_subnets") or [])
            lines.append("[Peer]")
            lines.append(f"PublicKey = {pub}")
            if dl.get("psk"):
                lines.append(f"PresharedKey = {dl['psk']}")
            if dl.get("partner_endpoint"):
                lines.append(f"Endpoint = {dl['partner_endpoint']}")
            if allowed:
                lines.append(f"AllowedIPs = {', '.join(allowed)}")
            lines.append("PersistentKeepalive = 5")
            lines.append("")

        conf_path = Path(f"/etc/wireguard/{WG_DIRECT_IFACE}-stripped.conf")
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        conf_path.write_text("\n".join(lines), encoding="utf-8")

        if not (shutil.which("wg") and shutil.which("ip")):
            self.direct_live = False
            return

        try:
            if _run(["ip", "link", "show", "dev", WG_DIRECT_IFACE]).returncode != 0:
                _run(["ip", "link", "add", "dev", WG_DIRECT_IFACE, "type", "wireguard"], check=True)
            for dl in links:
                if dl.get("local_direct_ip_v4"):
                    _run(["ip", "-4", "address", "replace", f"{dl['local_direct_ip_v4']}/30", "dev", WG_DIRECT_IFACE], check=False)
                if dl.get("local_direct_ip_v6"):
                    _run(["ip", "-6", "address", "replace", f"{dl['local_direct_ip_v6']}/64", "dev", WG_DIRECT_IFACE], check=False)
            _run(["wg", "syncconf", WG_DIRECT_IFACE, str(conf_path)], check=True)
            _run(["ip", "link", "set", "up", "dev", WG_DIRECT_IFACE], check=True)

            lan_if = self.settings.get("lan_interface") or "eth0"
            for tool in ("iptables", "ip6tables"):
                if not shutil.which(tool):
                    continue
                for rule in (
                    ["-i", WG_DIRECT_IFACE, "-o", lan_if, "-j", "ACCEPT"],
                    ["-i", lan_if, "-o", WG_DIRECT_IFACE, "-j", "ACCEPT"],
                ):
                    if _run([tool, "-C", "FORWARD"] + rule).returncode != 0:
                        _run([tool, "-I", "FORWARD", "1"] + rule)

            self.direct_live = True
            self._log("WG_DIRECT_SYNC", f"wg-direct aktiv mit {len(links)} optionalem Direct-Link(s)")
        except subprocess.CalledProcessError as exc:
            self.direct_live = False
            self._log("WG_DIRECT_ERR", (exc.stderr or exc.stdout or str(exc)).strip())

    def _apply_direct_link_routes(self, dl: dict[str, Any], direct_up: bool) -> None:
        if not shutil.which("ip"):
            return
        metric = str(int(dl.get("metric_direct", 50)))
        for cidr in dl.get("partner_lan_subnets") or []:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            fam = "-6" if net.version == 6 else "-4"
            gw = dl.get("partner_direct_ip_v6") if net.version == 6 else dl.get("partner_direct_ip_v4")
            if direct_up and gw:
                _run(["ip", fam, "route", "replace", str(net), "via", gw, "dev", WG_DIRECT_IFACE, "metric", metric], check=False)
            else:
                _run(["ip", fam, "route", "del", str(net), "dev", WG_DIRECT_IFACE], check=False)

    async def _probe_direct_links(self) -> None:
        links = self.settings.get("direct_links") or []
        for dl in links:
            lid = dl["id"]
            if not dl.get("enabled", True):
                self._apply_direct_link_routes(dl, False)
                self.direct_link_state[lid] = {
                    "state": "DISABLED",
                    "active_path": "HUB (wg0)" if dl.get("failover_via_hub", True) else "NONE",
                    "rtt_ms": None,
                }
                continue
            probe_ip = dl.get("partner_direct_ip_v4")
            if not (self.direct_live and probe_ip):
                self._apply_direct_link_routes(dl, False)
                self.direct_link_state[lid] = {
                    "state": "FAILOVER_HUB" if dl.get("failover_via_hub", True) else "DOWN",
                    "active_path": "HUB (wg0)" if dl.get("failover_via_hub", True) else "DOWN",
                    "rtt_ms": None,
                }
                continue
            res = await asyncio.to_thread(_run, ["ping", "-c", "1", "-W", "1", probe_ip])
            prev_state = (self.direct_link_state.get(lid) or {}).get("state")
            if res.returncode == 0:
                m = re.search(r"time=([0-9.]+)\s*ms", res.stdout)
                rtt = round(float(m.group(1)), 2) if m else None
                self._apply_direct_link_routes(dl, True)
                self.direct_link_state[lid] = {
                    "state": "DIRECT_ACTIVE",
                    "active_path": f"DIRECT ({WG_DIRECT_IFACE}, M:{dl.get('metric_direct', 50)})",
                    "rtt_ms": rtt,
                }
                if prev_state != "DIRECT_ACTIVE":
                    self._log("DIRECT_LINK_UP", f"Direct-Link '{dl.get('name', lid)}' aktiv ({rtt} ms) -> wg-direct bevorzugt")
            else:
                self._apply_direct_link_routes(dl, False)
                fb = bool(dl.get("failover_via_hub", True))
                new_st = "FAILOVER_HUB" if fb else "DOWN"
                self.direct_link_state[lid] = {
                    "state": new_st,
                    "active_path": "HUB FAILOVER (wg0)" if fb else "DOWN",
                    "rtt_ms": None,
                }
                if prev_state != new_st:
                    self._log(
                        "DIRECT_FAILOVER",
                        f"Direct-Link '{dl.get('name', lid)}' nicht erreichbar -> Failover über HA-Hubs (wg0)",
                    )

    def switch_hub_index(self, idx: int, reason: str) -> None:
        eps = self.settings.get("hub_endpoints") or []
        if not eps:
            raise ValueError("Keine Hub-Endpoints konfiguriert.")
        if not (0 <= idx < len(eps)):
            raise ValueError(f"Ungültiger Hub-Index {idx}.")
        self.active_hub_index = idx
        self.consecutive_failures = 0
        ep = eps[idx]
        if self.live_mode and self.hub_public_key and shutil.which("wg"):
            # Clear stale ephemeral Noise session key so kernel handshakes immediately with the new Hub
            _run(["wg", "set", WG_IFACE, "peer", self.hub_public_key, "remove"])
            self.apply_wg_conf()
        self._log(f"HUB_SWITCH_#{idx + 1}", f"{reason} -> {ep}")

    def start(self) -> None:
        self._task = asyncio.create_task(self._watchdog_loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _watchdog_loop(self) -> None:
        for _ in range(20):
            if WG_CONF_PATH.exists():
                break
            if self._try_bootstrap_from_shared():
                break
            await asyncio.sleep(1.5)

        self.apply_wg_conf()

        while True:
            await asyncio.sleep(3.0)
            if self.settings.get("direct_links"):
                await self._probe_direct_links()
            if self.settings.get("auto_gua_sync") and self.live_mode:
                await self._check_and_push_gua_prefix()
            eps = self.settings.get("hub_endpoints") or []
            if not self.live_mode or not self.settings.get("auto_failover", True) or len(eps) < 2:
                continue
            probe_ip = self.settings.get("probe_ip_v4", "10.100.0.1")
            res = await asyncio.to_thread(_run, ["ping", "-c", "1", "-W", "2", probe_ip])
            if res.returncode == 0:
                self.consecutive_failures = 0
            else:
                self.consecutive_failures += 1
                if self.consecutive_failures >= int(self.settings.get("failover_threshold", 3)):
                    next_idx = (self.active_hub_index + 1) % len(eps)
                    try:
                        self.switch_hub_index(next_idx, f"Probe {probe_ip} fehlgeschlagen")
                    except ValueError:
                        pass

    async def _check_and_push_gua_prefix(self) -> None:
        """Detect dynamic ISP/FRITZ!Box IPv6 GUA /64 prefix changes on LAN and push signed update to Hub."""
        if not shutil.which("ip"):
            return
        lan_if = self.settings.get("lan_interface") or "eth0"
        res = await asyncio.to_thread(_run, ["ip", "-6", "-o", "addr", "show", "dev", lan_if, "scope", "global"])
        if res.returncode != 0:
            return
        gua_net_range = ipaddress.IPv6Network("2000::/3")
        detected = ""
        for line in res.stdout.splitlines():
            m = re.search(r"inet6\s+([0-9a-fA-F:]+/\d+)", line)
            if not m:
                continue
            try:
                iface_ip = ipaddress.IPv6Interface(m.group(1))
                if iface_ip.ip in gua_net_range:
                    detected = str(ipaddress.IPv6Network(f"{iface_ip.ip}/64", strict=False))
                    break
            except ValueError:
                continue
        if not detected or detected == self.last_reported_gua:
            return
        sso = self.settings.get("sso") or {}
        shared_key = sso.get("shared_key") or ""
        spoke_id = sso.get("spoke_id") or SPOKE_NAME
        hub_ip = self.settings.get("probe_ip_v4", "10.100.0.1")
        if not shared_key:
            return
        body = json.dumps({"gua_prefix": detected}, separators=(",", ":")).encode("utf-8")
        ts = str(int(time.time()))
        sig = hmac.new(shared_key.encode("utf-8"), ts.encode("utf-8") + b"." + body, hashlib.sha256).hexdigest()
        try:
            import ssl, urllib.request
            ctx = ssl._create_unverified_context()
            req = urllib.request.Request(
                f"https://{hub_ip}:8443/api/internal/spoke-gua-update",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-VardNet-Spoke-Id": spoke_id,
                    "X-VardNet-Timestamp": ts,
                    "X-VardNet-Signature": sig,
                },
                method="POST",
            )
            await asyncio.to_thread(urllib.request.urlopen, req, timeout=4, context=ctx)
            self.last_reported_gua = detected
            self._log("GUA_PREFIX_SYNC", f"Dynamic IPv6 GUA prefix updated at Hub -> {detected}")
        except Exception:
            pass

    def sanitized_sso(self) -> dict[str, Any]:
        sso = self.settings.get("sso") or {}
        key = sso.get("shared_key") or ""
        return {
            "enabled": bool(sso.get("enabled", True)),
            "hub_url": sso.get("hub_url", ""),
            "spoke_id": sso.get("spoke_id", SPOKE_NAME),
            "has_shared_key": bool(key),
            "key_fingerprint": hashlib.sha256(key.encode("utf-8")).hexdigest()[:12] if key else "",
        }

    def status(self, request: Request) -> dict[str, Any]:
        wg_out = _run(["wg", "show", WG_IFACE]).stdout.strip() if self.live_mode else ""
        r4 = _run(["ip", "-4", "route", "show", "dev", WG_IFACE]).stdout.strip() if self.live_mode else ""
        r6 = _run(["ip", "-6", "route", "show", "dev", WG_IFACE]).stdout.strip() if self.live_mode else ""
        safe_settings = {k: v for k, v in self.settings.items() if k != "sso"}
        direct_view = []
        for dl in self.settings.get("direct_links") or []:
            rt = self.direct_link_state.get(dl["id"], {"state": "PENDING", "active_path": "HUB (wg0)", "rtt_ms": None})
            direct_view.append({**dl, "runtime": rt})
        return {
            "spoke_name": self.settings.get("spoke_name", SPOKE_NAME),
            "interface": WG_IFACE,
            "direct_interface": WG_DIRECT_IFACE,
            "live_mode": self.live_mode,
            "direct_live": self.direct_live,
            "active_hub_index": self.active_hub_index,
            "active_endpoint": self.active_endpoint,
            "last_error": self.last_error,
            "settings": safe_settings,
            "direct_links": direct_view,
            "obfs": tcp_relay.status(),
            "sso": self.sanitized_sso(),
            "gateways": self.gw_mgr.status(self.settings["gateways"]),
            "has_wg_conf": WG_CONF_PATH.exists(),
            "wg_conf": WG_CONF_PATH.read_text(encoding="utf-8") if WG_CONF_PATH.exists() else "",
            "wg_show": wg_out,
            "routes_v4": r4,
            "routes_v6": r6,
            "events": self.events,
            "pqc": {
                "mode": os.getenv("PQC_MODE", "pqc-full"),
                "cert_algo": os.getenv("PQC_CERT_ALGO", "ecdsa-p384"),
                "configured_groups": os.getenv(
                    "PQC_TLS_GROUPS", "MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768"
                ),
                "negotiated_protocol": request.headers.get("X-TLS-Protocol", "TLSv1.3"),
                "negotiated_kem": request.headers.get("X-TLS-Curve", ""),
            },
        }


controller = SpokeController()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    controller.start()
    if tcp_relay.enabled and tcp_relay.remote_host:
        await tcp_relay.apply(enabled=True)
    yield
    await tcp_relay.stop()
    await controller.stop()


app = FastAPI(title="Vard网 (VardNet) — Dual-Stack Spoke PQC Console", version="2026.11.0.0", lifespan=lifespan)


def _set_cookie(response: Response, username: str, role: str = "admin") -> None:
    token = serializer.dumps({"user": username, "role": role, "nonce": secrets.token_hex(8)})
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=os.getenv("COOKIE_SECURE", "true").lower() == "true",
        max_age=43200,
    )


def _verify_session(request: Request) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Nicht angemeldet.")
    try:
        data = serializer.loads(token, max_age=43200)
        return str(data.get("user", ADMIN_USER))
    except (BadSignature, SignatureExpired) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung abgelaufen.") from exc


class LoginReq(BaseModel):
    username: str
    password: str


class ConfigUpdateReq(BaseModel):
    wg_conf: str


class SettingsUpdateReq(BaseModel):
    spoke_name: str | None = None
    public_host: str | None = None
    lan_interface: str | None = None
    nat_masquerade: bool | None = None
    hub_endpoints: list[str] | None = None
    probe_ip_v4: str | None = None
    probe_ip_v6: str | None = None
    auto_failover: bool | None = None
    failover_threshold: int | None = None


class SpokeSSOUpdateReq(BaseModel):
    enabled: bool | None = None
    hub_url: str | None = None
    spoke_id: str | None = None
    shared_key: str | None = None


class OpenVPNUpdateReq(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    protocol: str | None = None
    subnet_v4: str | None = None
    subnet_v6: str | None = None


class OpenVPNClientReq(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)


class SoftEtherUpdateReq(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    virtual_hub: str | None = None
    subnet_v4: str | None = None
    subnet_v6: str | None = None
    cipher: str | None = None
    enable_openvpn_clone: bool | None = None
    enable_sstp: bool | None = None
    enable_l2tp: bool | None = None


class SoftEtherUserReq(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class RawTextReq(BaseModel):
    content: str = Field(..., min_length=1)


class PingReq(BaseModel):
    target: str
    count: int = 2


class SpokeImportReq(BaseModel):
    bundle: dict[str, Any] | None = None
    wg_conf: str | None = None


# ---------------------------------------------------------------------------
# Auth & Spoke SSO Endpoints
# ---------------------------------------------------------------------------
class SpokeSetupCompleteReq(BaseModel):
    install_key: str = Field(..., min_length=8)
    username: str = Field(default="admin", min_length=1, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    spoke_name: str = ""


class SpokeEnvUpdateReq(BaseModel):
    values: dict[str, Any] = Field(default_factory=dict)


@app.post("/api/setup/complete")
def complete_spoke_setup(body: SpokeSetupCompleteReq, response: Response) -> dict[str, Any]:
    global ADMIN_USER, ADMIN_PASSWORD
    if not env_mgr.is_setup_required():
        raise HTTPException(status_code=409, detail="First-boot install wizard already completed.")
    if not env_mgr.verify_and_burn_install_key(body.install_key):
        raise HTTPException(status_code=403, detail="Invalid or already used One-Time Install Key.")
    uname = body.username.strip() or "admin"
    ADMIN_USER = uname
    ADMIN_PASSWORD = body.password
    updates: dict[str, Any] = {"SPOKE_ADMIN_USER": uname, "SPOKE_ADMIN_PASSWORD": body.password}
    if body.spoke_name.strip():
        updates["SPOKE_NAME"] = body.spoke_name.strip()
        controller.settings["spoke_name"] = body.spoke_name.strip()
        _save_settings(controller.settings)
    env_mgr.save_env_updates(updates)
    _set_cookie(response, uname, "admin")
    return {"ok": True, "user": uname, "setup_completed": True}


@app.get("/api/env")
def get_spoke_env(_u: str = Depends(_verify_session)) -> dict[str, Any]:
    return {"items": env_mgr.list_env_view()}


@app.put("/api/env")
async def update_spoke_env(body: SpokeEnvUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    global ADMIN_USER, ADMIN_PASSWORD
    applied = env_mgr.save_env_updates(body.values)
    if "SPOKE_ADMIN_USER" in applied:
        ADMIN_USER = applied["SPOKE_ADMIN_USER"]
    if "SPOKE_ADMIN_PASSWORD" in applied:
        ADMIN_PASSWORD = applied["SPOKE_ADMIN_PASSWORD"]
    if "SPOKE_NAME" in applied:
        controller.settings["spoke_name"] = applied["SPOKE_NAME"]
    if "SPOKE_PUBLIC_HOST" in applied:
        controller.settings["public_host"] = applied["SPOKE_PUBLIC_HOST"]
    if "LAN_INTERFACE" in applied:
        controller.settings["lan_interface"] = applied["LAN_INTERFACE"]
    if "ENABLE_NAT" in applied:
        controller.settings["nat_masquerade"] = applied["ENABLE_NAT"].lower() == "true"
    if "HUB_ENDPOINTS" in applied:
        controller.settings["hub_endpoints"] = [x.strip() for x in applied["HUB_ENDPOINTS"].split(",") if x.strip()]
    if "HUB_PROBE_IP_V4" in applied:
        controller.settings["probe_ip_v4"] = applied["HUB_PROBE_IP_V4"]
    if "HUB_PROBE_IP_V6" in applied:
        controller.settings["probe_ip_v6"] = applied["HUB_PROBE_IP_V6"]
    if "AUTO_FAILOVER" in applied:
        controller.settings["auto_failover"] = applied["AUTO_FAILOVER"].lower() == "true"
    if "FAILOVER_THRESHOLD" in applied and applied["FAILOVER_THRESHOLD"].isdigit():
        controller.settings["failover_threshold"] = int(applied["FAILOVER_THRESHOLD"])
    if "SSO_HUB_URL" in applied:
        controller.settings["sso"]["hub_url"] = applied["SSO_HUB_URL"]
    if "SPOKE_SSO_ENABLED" in applied:
        controller.settings["sso"]["enabled"] = applied["SPOKE_SSO_ENABLED"].lower() == "true"
    _save_settings(controller.settings)
    if any(k in applied for k in ("WG_TCP_OBFS_ENABLED", "WG_TCP_OBFS_HOST", "WG_TCP_OBFS_PORT", "WG_TCP_OBFS_KEY")):
        await tcp_relay.apply(
            enabled=(applied["WG_TCP_OBFS_ENABLED"].lower() == "true") if "WG_TCP_OBFS_ENABLED" in applied else None,
            remote_host=applied.get("WG_TCP_OBFS_HOST"),
            remote_port=int(applied["WG_TCP_OBFS_PORT"]) if applied.get("WG_TCP_OBFS_PORT", "").isdigit() else None,
            secret=applied.get("WG_TCP_OBFS_KEY"),
        )
    controller.apply_wg_conf()
    return {"ok": True, "applied_keys": sorted(applied.keys()), "items": env_mgr.list_env_view()}


@app.post("/api/auth/login")
def login(body: LoginReq, response: Response) -> dict[str, Any]:
    if not (hmac.compare_digest(body.username, ADMIN_USER) and hmac.compare_digest(body.password, ADMIN_PASSWORD)):
        raise HTTPException(status_code=401, detail="Ungültige Zugangsdaten.")
    _set_cookie(response, ADMIN_USER, "admin")
    return {"ok": True}


@app.get("/api/auth/sso/callback")
def spoke_sso_callback(token: str = Query(...)) -> RedirectResponse:
    sso = controller.settings.get("sso") or {}
    if not sso.get("enabled", True):
        raise HTTPException(status_code=403, detail="Spoke-SSO ist deaktiviert.")
    try:
        payload = sso_verifier.verify_token(
            token=token,
            shared_key=sso.get("shared_key") or "",
            expected_audiences=(
                str(sso.get("spoke_id") or ""),
                str(controller.settings.get("spoke_name") or ""),
            ),
            consume=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    controller._log("SSO_LOGIN", f"Benutzer '{payload['sub']}' über Hub '{payload.get('iss')}' angemeldet")
    resp = RedirectResponse(url="/", status_code=302)
    _set_cookie(resp, str(payload["sub"]), str(payload.get("role", "admin")))
    return resp


@app.post("/api/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@app.get("/api/auth/me")
def me(request: Request) -> dict[str, Any]:
    sso_pub = controller.sanitized_sso()
    try:
        user = _verify_session(request)
        return {"authenticated": True, "setup_required": env_mgr.is_setup_required(), "user": user, "sso": sso_pub}
    except HTTPException:
        return {"authenticated": False, "setup_required": env_mgr.is_setup_required(), "user": None, "sso": sso_pub}


@app.put("/api/sso")
def update_spoke_sso(body: SpokeSSOUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    sso = controller.settings.setdefault("sso", _default_sso())
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "shared_key" and not v.strip():
            continue
        sso[k] = v.strip() if isinstance(v, str) else v
    _save_settings(controller.settings)
    return controller.sanitized_sso()


# ---------------------------------------------------------------------------
# Status, Config Export/Import & Failover
# ---------------------------------------------------------------------------
@app.get("/api/status")
def get_status(request: Request, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    return controller.status(request)


@app.put("/api/config")
def update_wg_conf(body: ConfigUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    controller.apply_wg_conf(body.wg_conf)
    return {"ok": controller.live_mode, "error": controller.last_error}


@app.get("/api/config/export")
def export_spoke_config(_u: str = Depends(_verify_session)) -> dict[str, Any]:
    return {
        "app": "retkerno-spoke",
        "spoke_name": controller.settings.get("spoke_name", SPOKE_NAME),
        "settings": controller.settings,
        "wg_conf": WG_CONF_PATH.read_text(encoding="utf-8") if WG_CONF_PATH.exists() else "",
    }


@app.post("/api/config/import")
def import_spoke_config(body: SpokeImportReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    if body.bundle and isinstance(body.bundle, dict):
        b = body.bundle
        if isinstance(b.get("settings"), dict):
            controller.settings.update(b["settings"])
        else:
            if b.get("spoke_name"):
                controller.settings["spoke_name"] = b["spoke_name"]
            if isinstance(b.get("hub_endpoints"), list) and b["hub_endpoints"]:
                controller.settings["hub_endpoints"] = b["hub_endpoints"]
            if b.get("lan_interface"):
                controller.settings["lan_interface"] = b["lan_interface"]
            if "nat_masquerade" in b:
                controller.settings["nat_masquerade"] = bool(b["nat_masquerade"])
            if b.get("hub_tunnel_ip_v4"):
                controller.settings["probe_ip_v4"] = b["hub_tunnel_ip_v4"]
            if b.get("hub_tunnel_ip_v6"):
                controller.settings["probe_ip_v6"] = b["hub_tunnel_ip_v6"]
            if isinstance(b.get("sso"), dict):
                controller.settings["sso"].update(b["sso"])
            if isinstance(b.get("gateways"), dict):
                controller.settings["gateways"].update(b["gateways"])
        _save_settings(controller.settings)
        if b.get("wg_conf"):
            controller.apply_wg_conf(b["wg_conf"])
        else:
            controller.apply_wg_conf()
        return {"ok": True, "imported": "json_bundle"}
    if body.wg_conf:
        controller.apply_wg_conf(body.wg_conf)
        return {"ok": True, "imported": "wg_conf"}
    raise HTTPException(status_code=400, detail="Weder JSON-Bundle noch wg0.conf übergeben.")


@app.put("/api/settings")
def update_settings(body: SettingsUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "hub_endpoints":
            controller.settings[k] = [x.strip() for x in v if x and x.strip()]
        else:
            controller.settings[k] = v
    if controller.active_hub_index >= len(controller.settings.get("hub_endpoints") or [1]):
        controller.active_hub_index = 0
    _save_settings(controller.settings)
    controller.apply_wg_conf()
    return controller.settings


@app.post("/api/failover/{idx}")
def switch_hub(idx: int, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        controller.switch_hub_index(idx, "Manuelle Umschaltung im Spoke Web-UI")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "active_hub_index": controller.active_hub_index, "active_endpoint": controller.active_endpoint}


# ---------------------------------------------------------------------------
# Spoke OpenVPN & SoftEther Cross-Protocol Gateway Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/gateways")
def get_gateways(_u: str = Depends(_verify_session)) -> dict[str, Any]:
    return controller.gw_mgr.status(controller.settings["gateways"])


@app.put("/api/gateways/openvpn")
def update_openvpn(body: OpenVPNUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    ovpn = controller.settings["gateways"]["openvpn"]
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "subnet_v4":
            ovpn[k] = str(ipaddress.IPv4Network(v.strip(), strict=False))
        elif k == "subnet_v6":
            ovpn[k] = str(ipaddress.IPv6Network(v.strip(), strict=False))
        else:
            ovpn[k] = v
    _save_settings(controller.settings)
    controller.sync_gateways()
    return controller.gw_mgr.status(controller.settings["gateways"])["openvpn"]


@app.post("/api/gateways/openvpn/clients", status_code=201)
def add_ovpn_client(body: OpenVPNClientReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    clients = controller.settings["gateways"]["openvpn"]["clients"]
    name = body.name.strip()
    if any(c["name"].lower() == name.lower() for c in clients):
        raise HTTPException(status_code=400, detail=f"Client '{name}' existiert bereits.")
    entry = {"id": uuid.uuid4().hex[:8], "name": name, "created_at": datetime.now(timezone.utc).isoformat()}
    clients.append(entry)
    _save_settings(controller.settings)
    controller.gw_mgr.generate_ovpn_client_certs(name)
    return entry


@app.delete("/api/gateways/openvpn/clients/{client_id}")
def del_ovpn_client(client_id: str, _u: str = Depends(_verify_session)) -> dict[str, bool]:
    clients = controller.settings["gateways"]["openvpn"]["clients"]
    controller.settings["gateways"]["openvpn"]["clients"] = [c for c in clients if c["id"] != client_id]
    _save_settings(controller.settings)
    return {"ok": True}


@app.get("/api/gateways/openvpn/clients/{client_id}/ovpn")
def dl_ovpn_client(client_id: str, _u: str = Depends(_verify_session)) -> PlainTextResponse:
    clients = controller.settings["gateways"]["openvpn"]["clients"]
    c = next((x for x in clients if x["id"] == client_id), None)
    if not c:
        raise HTTPException(status_code=404, detail="Client nicht gefunden.")
    host = controller.settings.get("public_host") or controller.settings.get("spoke_name") or SPOKE_NAME
    content = controller.gw_mgr.render_ovpn_client_profile(controller.settings["gateways"], host, c["name"])
    return PlainTextResponse(content, headers={"Content-Disposition": f'attachment; filename="{c["name"]}.ovpn"'})


@app.post("/api/gateways/openvpn/import")
def import_ovpn(body: RawTextReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    parsed = controller.gw_mgr.parse_openvpn_import(body.content)
    controller.settings["gateways"]["openvpn"].update(parsed)
    _save_settings(controller.settings)
    controller.sync_gateways()
    return controller.gw_mgr.status(controller.settings["gateways"])["openvpn"]


@app.put("/api/gateways/softether")
def update_softether(body: SoftEtherUpdateReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    se = controller.settings["gateways"]["softether"]
    for k, v in body.model_dump(exclude_none=True).items():
        if k == "subnet_v4":
            se[k] = str(ipaddress.IPv4Network(v.strip(), strict=False))
        elif k == "subnet_v6":
            se[k] = str(ipaddress.IPv6Network(v.strip(), strict=False))
        elif k == "cipher":
            try:
                se[k] = validate_softether_cipher(v)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            se[k] = v
    _save_settings(controller.settings)
    controller.sync_gateways()
    return controller.gw_mgr.status(controller.settings["gateways"])["softether"]


@app.post("/api/gateways/softether/users", status_code=201)
def add_se_user(body: SoftEtherUserReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    users = controller.settings["gateways"]["softether"]["users"]
    uname = body.username.strip()
    if any(u["username"].lower() == uname.lower() for u in users):
        raise HTTPException(status_code=400, detail=f"User '{uname}' existiert bereits.")
    entry = {"id": uuid.uuid4().hex[:8], "username": uname, "password": body.password, "created_at": datetime.now(timezone.utc).isoformat()}
    users.append(entry)
    _save_settings(controller.settings)
    controller.sync_gateways()
    return entry


@app.delete("/api/gateways/softether/users/{user_id}")
def del_se_user(user_id: str, _u: str = Depends(_verify_session)) -> dict[str, bool]:
    users = controller.settings["gateways"]["softether"]["users"]
    controller.settings["gateways"]["softether"]["users"] = [u for u in users if u["id"] != user_id]
    _save_settings(controller.settings)
    controller.sync_gateways()
    return {"ok": True}


@app.get("/api/gateways/softether/users/{user_id}/profile")
def dl_se_profile(user_id: str, _u: str = Depends(_verify_session)) -> PlainTextResponse:
    users = controller.settings["gateways"]["softether"]["users"]
    u = next((x for x in users if x["id"] == user_id), None)
    if not u:
        raise HTTPException(status_code=404, detail="User nicht gefunden.")
    host = controller.settings.get("public_host") or controller.settings.get("spoke_name") or SPOKE_NAME
    content = controller.gw_mgr.render_softether_guide(controller.settings["gateways"], host, u["username"], u["password"])
    return PlainTextResponse(content, headers={"Content-Disposition": f'attachment; filename="softether-{u["username"]}.txt"'})


@app.post("/api/gateways/softether/import")
def import_se(body: RawTextReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    parsed = controller.gw_mgr.parse_softether_import(body.content)
    controller.settings["gateways"]["softether"].update(parsed)
    _save_settings(controller.settings)
    controller.sync_gateways()
    return controller.gw_mgr.status(controller.settings["gateways"])["softether"]


class SpokeDirectLinkReq(BaseModel):
    name: str = ""
    site_label: str = ""
    partner_spoke_name: str = ""
    partner_public_key: str
    partner_endpoint: str
    psk: str = ""
    local_direct_ip_v4: str = "10.220.0.1"
    partner_direct_ip_v4: str = "10.220.0.2"
    local_direct_ip_v6: str = "fd10:220:1::1"
    partner_direct_ip_v6: str = "fd10:220:1::2"
    partner_lan_subnets: list[str] = Field(default_factory=list)
    listen_port: int = 51822
    metric_direct: int = 50
    metric_hub_failover: int = 200
    failover_via_hub: bool = True
    enabled: bool = True


class SpokeDirectLinkUpdateReq(BaseModel):
    name: str | None = None
    site_label: str | None = None
    partner_endpoint: str | None = None
    partner_lan_subnets: list[str] | None = None
    metric_direct: int | None = None
    failover_via_hub: bool | None = None
    enabled: bool | None = None


@app.get("/api/direct-links")
def list_spoke_direct_links(_u: str = Depends(_verify_session)) -> list[dict[str, Any]]:
    out = []
    for dl in controller.settings.get("direct_links") or []:
        rt = controller.direct_link_state.get(dl["id"], {"state": "PENDING", "active_path": "HUB (wg0)", "rtt_ms": None})
        out.append({**dl, "runtime": rt})
    return out


@app.post("/api/direct-links", status_code=201)
def create_spoke_direct_link(body: SpokeDirectLinkReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    entry = {
        "id": f"dl-{uuid.uuid4().hex[:8]}",
        **body.model_dump(),
    }
    if not entry["name"]:
        entry["name"] = f"{SPOKE_NAME} <-> {entry['partner_spoke_name'] or 'peer'}"
    controller.settings.setdefault("direct_links", []).append(entry)
    _save_settings(controller.settings)
    controller.sync_direct_links()
    return entry


@app.put("/api/direct-links/{link_id}")
def update_spoke_direct_link(
    link_id: str,
    body: SpokeDirectLinkUpdateReq,
    _u: str = Depends(_verify_session),
) -> dict[str, Any]:
    links = controller.settings.get("direct_links") or []
    target = next((x for x in links if x["id"] == link_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Direct-Link nicht gefunden.")
    for k, v in body.model_dump(exclude_none=True).items():
        target[k] = v
    _save_settings(controller.settings)
    controller.sync_direct_links()
    return target


@app.delete("/api/direct-links/{link_id}")
def delete_spoke_direct_link(link_id: str, _u: str = Depends(_verify_session)) -> dict[str, bool]:
    links = controller.settings.get("direct_links") or []
    target = next((x for x in links if x["id"] == link_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Direct-Link nicht gefunden.")
    controller._apply_direct_link_routes(target, False)
    controller.settings["direct_links"] = [x for x in links if x["id"] != link_id]
    controller.direct_link_state.pop(link_id, None)
    _save_settings(controller.settings)
    controller.sync_direct_links()
    return {"ok": True}


class SpokeObfsReq(BaseModel):
    enabled: bool | None = None
    remote_host: str | None = None
    remote_port: int | None = None
    secret: str | None = None


@app.post("/api/internal/config-push")
async def receive_signed_config_push(
    request: Request,
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    """Receive an HMAC-SHA256 signed live configuration bundle pushed from a Hub over wg0."""
    shared_key = (controller.settings.get("sso") or {}).get("shared_key") or ""
    if not shared_key:
        raise HTTPException(status_code=503, detail="Spoke shared signing key not configured.")
    try:
        ts_int = int(x_vardnet_timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid X-VardNet-Timestamp header.") from exc
    if abs(int(time.time()) - ts_int) > 90:
        raise HTTPException(status_code=401, detail="Config push timestamp expired.")
    raw_body = await request.body()
    expected = hmac.new(
        shared_key.encode("utf-8"),
        x_vardnet_timestamp.encode("utf-8") + b"." + raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, x_vardnet_signature):
        raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 config push signature.")

    bundle = json.loads(raw_body.decode("utf-8"))
    controller._apply_bundle_metadata(bundle)
    apply_delay_ms = int(bundle.get("apply_delay_ms") or 0)
    if bundle.get("wg_conf"):
        if apply_delay_ms > 0:
            delay_sec = min(apply_delay_ms, 5000) / 1000.0
            conf_text = bundle["wg_conf"]

            async def _deferred_apply() -> None:
                await asyncio.sleep(delay_sec)
                controller.apply_wg_conf(conf_text)

            asyncio.create_task(_deferred_apply())
        else:
            controller.apply_wg_conf(bundle["wg_conf"])
    else:
        controller.sync_direct_links()
    controller._log("LIVE_CONFIG_PUSH", "Signed live config bundle applied from Hub over wg0")
    return {
        "ok": True,
        "spoke_name": SPOKE_NAME,
        "direct_links": len(controller.settings.get("direct_links") or []),
        "deferred_apply_ms": apply_delay_ms,
    }


def _verify_spoke_speedtest_auth(x_vardnet_timestamp: str, x_vardnet_signature: str, scope: str) -> None:
    shared_key = (controller.settings.get("sso") or {}).get("shared_key") or ""
    if not shared_key:
        raise HTTPException(status_code=503, detail="Spoke shared signing key not configured.")
    try:
        ts_int = int(x_vardnet_timestamp)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid X-VardNet-Timestamp header.") from exc
    if abs(int(time.time()) - ts_int) > 90:
        raise HTTPException(status_code=401, detail="Speedtest request timestamp expired.")
    expected = hmac.new(
        shared_key.encode("utf-8"),
        f"{ts_int}.{scope}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, x_vardnet_signature or ""):
        raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 speedtest signature.")


@app.get("/api/internal/speedtest/ping")
def internal_speedtest_ping(
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    _verify_spoke_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, "ping")
    return {"pong": True, "spoke": SPOKE_NAME, "ts": time.time()}


@app.get("/api/internal/speedtest/download")
def internal_speedtest_download(
    size_mb: int = Query(4, ge=1, le=32),
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> StreamingResponse:
    _verify_spoke_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, f"download:{size_mb}")
    total_bytes = size_mb * 1024 * 1024
    chunk_64k = b"\xa5" * 65536

    def _gen():
        rem = total_bytes
        while rem > 0:
            n = min(rem, 65536)
            yield chunk_64k if n == 65536 else chunk_64k[:n]
            rem -= n

    return StreamingResponse(_gen(), media_type="application/octet-stream", headers={"Content-Length": str(total_bytes)})


@app.post("/api/internal/speedtest/upload")
async def internal_speedtest_upload(
    request: Request,
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    _verify_spoke_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, "upload")
    t0 = time.perf_counter()
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {"ok": True, "received_bytes": total, "elapsed_ms": elapsed_ms}


@app.get("/api/obfs")
def get_spoke_obfs(_u: str = Depends(_verify_session)) -> dict[str, Any]:
    return tcp_relay.status()


@app.put("/api/obfs")
async def update_spoke_obfs(body: SpokeObfsReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    st = await tcp_relay.apply(
        enabled=body.enabled,
        remote_host=body.remote_host,
        remote_port=body.remote_port,
        secret=body.secret,
    )
    if controller.live_mode and controller.hub_public_key and shutil.which("wg"):
        ep = tcp_relay.local_endpoint if (st["enabled"] and st["remote_host"]) else controller.active_endpoint
        if ep:
            _run(["wg", "set", WG_IFACE, "peer", controller.hub_public_key, "endpoint", ep])
            controller._log("WG_OBFS_SWITCH", f"wg0 endpoint -> {ep} (TCP obfs={'ON' if st['enabled'] else 'OFF'})")
    return st


@app.post("/api/ping")
def run_ping(body: PingReq, _u: str = Depends(_verify_session)) -> dict[str, Any]:
    target = body.target.strip()
    if not re.fullmatch(r"[0-9a-fA-F:.a-zA-Z0-9_-]{1,128}", target):
        raise HTTPException(status_code=400, detail="Ungültiges Ping-Ziel.")
    count = max(1, min(body.count, 5))
    cmd = ["ping", "-6" if ":" in target else "-4", "-c", str(count), "-W", "2", target]
    res = _run(cmd)
    return {"ok": res.returncode == 0, "target": target, "output": (res.stdout + "\n" + res.stderr).strip()}


STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/api/update-check")
async def spoke_update_check(_u: str = Depends(_verify_session)) -> dict[str, Any]:
    import urllib.request
    cur = "2026.11.0.0"
    out = {"current_version": cur, "latest_version": cur, "update_available": False, "release_url": "https://github.com/itmkoeln/vardnet/releases"}
    try:
        req = urllib.request.Request("https://api.github.com/repos/itmkoeln/vardnet/releases/latest", headers={"Accept": "application/vnd.github+json", "User-Agent": "VardNet"})
        raw = await asyncio.to_thread(lambda: urllib.request.urlopen(req, timeout=3).read().decode())
        rel = json.loads(raw)
        tag = str(rel.get("tag_name") or "").lstrip("v")
        if tag:
            out["latest_version"] = tag
            out["release_url"] = rel.get("html_url") or out["release_url"]
            out["update_available"] = tag > cur
    except Exception:
        pass
    return out


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {"ok": True, "app": "vardnet-spoke", "version": "2026.11.0.0", "spoke_name": SPOKE_NAME, "live": controller.live_mode, "setup_required": env_mgr.is_setup_required()}


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
