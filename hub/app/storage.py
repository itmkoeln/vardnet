from __future__ import annotations

import ipaddress
import json
import os
import secrets
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from sso_manager import hash_password


class StateError(ValueError):
    """Raised when configuration or dual-stack CIDR validation fails."""


def classify_cidr(cidr: str) -> str:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == 4:
        return "ipv4"
    # IPv6: ULA is fc00::/7 (commonly fd00::/8), GUA is 2000::/3
    if net.subnet_of(ipaddress.IPv6Network("fc00::/7")):
        return "ipv6-ula"
    if net.subnet_of(ipaddress.IPv6Network("2000::/3")):
        return "ipv6-gua"
    return "ipv6-other"


def normalize_cidrs(cidrs: list[str]) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in cidrs:
        item = raw.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise StateError(f"Ungültiges IPv4/IPv6-Subnetz: '{item}'") from exc
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            normalized.append(canon)
    return normalized


class StateStore:
    def __init__(
        self,
        data_path: str | Path,
        keypair_fn: Callable[[], tuple[str, str]],
        psk_fn: Callable[[], str],
    ) -> None:
        self.data_path = Path(data_path)
        self.keypair_fn = keypair_fn
        self.psk_fn = psk_fn
        self._lock = threading.RLock()
        self._state: dict[str, Any] = {}
        self._load_or_init()

    def _load_or_init(self) -> None:
        with self._lock:
            self.data_path.parent.mkdir(parents=True, exist_ok=True)
            if self.data_path.exists():
                self._state = json.loads(self.data_path.read_text(encoding="utf-8"))
                self._migrate_if_needed()
                return

            priv, pub = self.keypair_fn()
            v4_cidr = os.getenv("WG_HUB_SUBNET_V4", os.getenv("WG_HUB_SUBNET", "10.100.0.0/24"))
            v6_cidr = os.getenv("WG_HUB_SUBNET_V6", "fd10:100::/64")

            net_v4 = ipaddress.IPv4Network(v4_cidr, strict=False)
            net_v6 = ipaddress.IPv6Network(v6_cidr, strict=False)
            hub_ip_v4 = str(next(net_v4.hosts()))
            hub_ip_v6 = str(net_v6.network_address + 1)

            raw_failovers = os.getenv(
                "WG_HUB_FAILOVER_ENDPOINTS", os.getenv("WG_HUB_FAILOVER_ENDPOINT", "")
            )
            failover_list = [x.strip() for x in raw_failovers.split(",") if x.strip()]

            self._state = {
                "revision": 1,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "hub": {
                    "interface": os.getenv("WG_INTERFACE", "wg0"),
                    "public_endpoint": os.getenv("WG_HUB_ENDPOINT", "hub-primary.example.com"),
                    "failover_endpoints": failover_list,
                    "failover_endpoint": failover_list[0] if failover_list else "",
                    "listen_port": int(os.getenv("WG_LISTEN_PORT", "51820")),
                    "tunnel_cidr_v4": str(net_v4),
                    "tunnel_ip_v4": hub_ip_v4,
                    "tunnel_cidr_v6": str(net_v6),
                    "tunnel_ip_v6": hub_ip_v6,
                    "private_key": priv,
                    "public_key": pub,
                    "mtu": int(os.getenv("WG_MTU", "1420")),
                    "dns": os.getenv("WG_DEFAULT_DNS", ""),
                    "base_domain": os.getenv("VARDNET_BASE_DOMAIN", ""),
                    "acme_email": os.getenv("VARDNET_ACME_EMAIL", ""),
                    "npm_enabled": os.getenv("VARDNET_NPM_ENABLED", "false").lower() == "true",
                    "keys_rotated_at": datetime.now(timezone.utc).isoformat(),
                },
                "spokes": [],
                "spoke_failover_pins": {},
                "roaming_clients": [],
                "roaming_defaults": {
                    "client_isolation": True,
                    "default_dns": os.getenv("WG_DEFAULT_DNS", "10.100.0.1, fd10:100::1"),
                    "default_search_domains": "",
                },
                "direct_links": [],
                "gateways": self._default_gateways(),
                "protocols": self._default_protocols(),
                "inter_protocol": self._default_inter_protocol(),
                "sso": self._default_sso(),
                "monitoring": self._default_monitoring(),
                "speedtest": self._default_speedtest(),
                "managed_routes_v4": [],
                "managed_routes_v6": [],
            }
            self._save()

    @staticmethod
    def _default_sso() -> dict[str, Any]:
        admin_user = os.getenv("ADMIN_USER", "admin")
        admin_pass = os.getenv("ADMIN_PASSWORD", "ChangeMePQC2026!")
        return {
            "enabled": os.getenv("SSO_ENABLED", "true").lower() == "true",
            "allow_hub_sso": True,
            "allow_spoke_sso": True,
            "token_ttl_sec": int(os.getenv("SSO_TOKEN_TTL", "60")),
            "signing_key": os.getenv("SSO_SIGNING_KEY") or secrets.token_hex(32),
            "hub_webui_urls": {
                "hub-1": os.getenv("SSO_HUB1_URL", "https://localhost:8443"),
                "hub-2": os.getenv("SSO_HUB2_URL", "https://localhost:8445"),
                "hub-3": os.getenv("SSO_HUB3_URL", "https://localhost:8448"),
            },
            "users": [
                {
                    "id": "usr-admin",
                    "username": admin_user,
                    "role": "admin",
                    "password_hash": hash_password(admin_pass),
                    "enabled": True,
                    "mfa_enabled": False,
                    "mfa_secret": None,
                    "mfa_pending_secret": None,
                    "mfa_recovery_hashes": [],
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }

    @staticmethod
    def _default_monitoring() -> dict[str, Any]:
        return {
            "metrics_enabled": os.getenv("METRICS_ENABLED", "true").lower() == "true",
            "metrics_token": os.getenv("METRICS_BEARER_TOKEN") or secrets.token_hex(24),
            "metrics_allowlist": [
                c.strip()
                for c in os.getenv("METRICS_ALLOWLIST", "").split(",")
                if c.strip()
            ],
            "webhooks": [],
            "key_rotation_reminder_days": int(os.getenv("KEY_ROTATION_REMINDER_DAYS", "90")),
        }

    @staticmethod
    def _default_speedtest() -> dict[str, Any]:
        return {
            "enabled": os.getenv("SPEEDTEST_ENABLED", "true").lower() == "true",
            "interval_minutes": int(os.getenv("SPEEDTEST_INTERVAL_MIN", "60")),
            "payload_mb": int(os.getenv("SPEEDTEST_PAYLOAD_MB", "4")),
            "test_hub_to_hub": True,
            "test_hub_to_spoke": True,
            "retention_limit": 200,
        }

    @staticmethod
    def _default_gateways() -> dict[str, Any]:
        return {
            "openvpn": {
                "enabled": os.getenv("OPENVPN_ENABLED", "false").lower() == "true",
                "port": int(os.getenv("OPENVPN_PORT", "1194")),
                "protocol": os.getenv("OPENVPN_PROTO", "udp"),
                "subnet_v4": os.getenv("OPENVPN_SUBNET_V4", "10.110.0.0/24"),
                "subnet_v6": os.getenv("OPENVPN_SUBNET_V6", "fd10:110::/64"),
                "clients": [],
            },
            "softether": {
                "enabled": os.getenv("SOFTETHER_ENABLED", "false").lower() == "true",
                "port": int(os.getenv("SOFTETHER_PORT", "5555")),
                "virtual_hub": os.getenv("SOFTETHER_HUB", "WG_PQC_HUB"),
                "subnet_v4": os.getenv("SOFTETHER_SUBNET_V4", "10.120.0.0/24"),
                "subnet_v6": os.getenv("SOFTETHER_SUBNET_V6", "fd10:120::/64"),
                "cipher": os.getenv("SOFTETHER_CIPHER", "TLS_AES_256_GCM_SHA384"),
                "ha_failover_mode": os.getenv("SOFTETHER_HA_MODE", "active-standby"),
                "sstp_hostname": os.getenv("SOFTETHER_SSTP_HOSTNAME", ""),
                "enable_openvpn_clone": True,
                "enable_sstp": True,
                "enable_l2tp": False,
                "users": [],
            },
        }

    @staticmethod
    def _default_protocols() -> dict[str, Any]:
        return {
            "strongswan": {
                "enabled": False,
                "subnet_v4": "10.130.0.0/24",
                "subnet_v6": "fd10:130::/64",
                "users": [],
            },
            "ocserv": {
                "enabled": False,
                "port": 4443,
                "subnet_v4": "10.135.0.0/24",
                "subnet_v6": "fd10:135::/64",
                "users": [],
            },
            "headscale": {
                "enabled": False,
                "port": 8085,
                "server_url": "",
                "magic_dns_domain": "vardnet.internal",
                "subnet_v4": "100.64.0.0/10",
                "subnet_v6": "fd7a:115c:a1e0::/48",
            },
            "nebula": {
                "enabled": False,
                "port": 4242,
                "subnet_v4": "10.140.0.0/24",
                "subnet_v6": "",
                "nodes": [],
            },
            "zerotier": {
                "enabled": False,
                "port": 9993,
                "network_ids": [],
                "subnet_v4": "",
                "subnet_v6": "",
            },
            "tinc": {
                "enabled": False,
                "port": 655,
                "subnet_v4": "10.145.0.0/24",
                "subnet_v6": "fd10:145::/64",
                "nodes": [],
            },
        }

    @staticmethod
    def _default_inter_protocol() -> dict[str, Any]:
        return {
            "enabled": True,
            "allow_all": True,
            "allowed_pairs": [],
        }

    def _migrate_if_needed(self) -> None:
        """Ensure older state files are upgraded cleanly to dual-stack schema."""
        hub = self._state.setdefault("hub", {})
        changed = False
        if "tunnel_cidr" in hub and "tunnel_cidr_v4" not in hub:
            hub["tunnel_cidr_v4"] = hub.pop("tunnel_cidr")
            hub["tunnel_ip_v4"] = hub.pop("tunnel_ip", "10.100.0.1")
            changed = True
        if "tunnel_cidr_v6" not in hub:
            net_v6 = ipaddress.IPv6Network(os.getenv("WG_HUB_SUBNET_V6", "fd10:100::/64"), strict=False)
            hub["tunnel_cidr_v6"] = str(net_v6)
            hub["tunnel_ip_v6"] = str(net_v6.network_address + 1)
            changed = True
        if "failover_endpoints" not in hub:
            raw = hub.get("failover_endpoint") or os.getenv("WG_HUB_FAILOVER_ENDPOINTS", "")
            hub["failover_endpoints"] = [x.strip() for x in raw.split(",") if x.strip()]
            hub["failover_endpoint"] = hub["failover_endpoints"][0] if hub["failover_endpoints"] else ""
            changed = True
        if "revision" not in self._state:
            self._state["revision"] = 1
            changed = True
        if "managed_routes_v4" not in self._state:
            self._state["managed_routes_v4"] = self._state.pop("managed_routes", [])
            self._state["managed_routes_v6"] = []
            changed = True
        for spoke in self._state.get("spokes", []):
            if "tunnel_ip" in spoke and "tunnel_ip_v4" not in spoke:
                spoke["tunnel_ip_v4"] = spoke.pop("tunnel_ip")
                changed = True
            if "tunnel_ip_v6" not in spoke:
                spoke["tunnel_ip_v6"] = self._allocate_tunnel_ip_v6(exclude_id=spoke["id"])
                changed = True
        if "gateways" not in self._state:
            self._state["gateways"] = self._default_gateways()
            changed = True
        if "sso" not in self._state:
            self._state["sso"] = self._default_sso()
            changed = True
        if "direct_links" not in self._state:
            self._state["direct_links"] = []
            changed = True
        if "spoke_failover_pins" not in self._state:
            self._state["spoke_failover_pins"] = {}
            changed = True
        if "roaming_clients" not in self._state:
            self._state["roaming_clients"] = []
            changed = True
        if "roaming_defaults" not in self._state:
            self._state["roaming_defaults"] = {
                "client_isolation": True,
                "default_dns": self._state["hub"].get("dns") or "10.100.0.1, fd10:100::1",
                "default_search_domains": "",
            }
            changed = True
        if "base_domain" not in hub:
            hub["base_domain"] = os.getenv("VARDNET_BASE_DOMAIN", "")
            hub["acme_email"] = os.getenv("VARDNET_ACME_EMAIL", "")
            hub["npm_enabled"] = os.getenv("VARDNET_NPM_ENABLED", "false").lower() == "true"
            changed = True
        if "keys_rotated_at" not in hub:
            hub["keys_rotated_at"] = self._state.get("updated_at") or datetime.now(timezone.utc).isoformat()
            changed = True
        for spoke in self._state.get("spokes", []):
            if "keys_rotated_at" not in spoke:
                spoke["keys_rotated_at"] = spoke.get("created_at") or datetime.now(timezone.utc).isoformat()
                changed = True
        for usr in self._state.get("sso", {}).get("users", []):
            if "mfa_enabled" not in usr:
                usr["mfa_enabled"] = False
                usr["mfa_secret"] = None
                usr["mfa_pending_secret"] = None
                usr["mfa_recovery_hashes"] = []
                changed = True
        if "monitoring" not in self._state:
            self._state["monitoring"] = self._default_monitoring()
            changed = True
        if "protocols" not in self._state:
            self._state["protocols"] = self._default_protocols()
            changed = True
        if "inter_protocol" not in self._state:
            self._state["inter_protocol"] = self._default_inter_protocol()
            changed = True
        if "speedtest" not in self._state:
            self._state["speedtest"] = self._default_speedtest()
            changed = True
        se = self._state.get("gateways", {}).get("softether", {})
        if "ha_failover_mode" not in se:
            se["ha_failover_mode"] = "active-standby"
            se["sstp_hostname"] = ""
            changed = True
        if changed:
            self._save()

    def _bump_revision(self) -> None:
        self._state["revision"] = int(self._state.get("revision", 0)) + 1
        self._state["updated_at"] = datetime.now(timezone.utc).isoformat()

    def _save(self) -> None:
        tmp = self.data_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        tmp.replace(self.data_path)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state))

    def replace_from_sync(self, incoming_state: dict[str, Any]) -> bool:
        """Apply a synced state snapshot from Primary Hub if its revision is newer."""
        with self._lock:
            incoming_rev = int(incoming_state.get("revision", 0))
            local_rev = int(self._state.get("revision", 0))
            if incoming_rev <= local_rev and self._state.get("hub", {}).get("public_key") == incoming_state.get("hub", {}).get("public_key"):
                return False
            preserved_v4 = self._state.get("managed_routes_v4", [])
            preserved_v6 = self._state.get("managed_routes_v6", [])
            self._state = json.loads(json.dumps(incoming_state))
            self._state["managed_routes_v4"] = preserved_v4
            self._state["managed_routes_v6"] = preserved_v6
            self._save()
            return True

    def get_hub(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state["hub"])

    def update_hub(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            hub = self._state["hub"]
            if "public_endpoint" in updates and updates["public_endpoint"] is not None:
                ep = updates["public_endpoint"].strip()
                if not ep:
                    raise StateError("Public Endpoint darf nicht leer sein.")
                hub["public_endpoint"] = ep
            if "failover_endpoints" in updates and updates["failover_endpoints"] is not None:
                flist = [x.strip() for x in updates["failover_endpoints"] if x and x.strip()]
                hub["failover_endpoints"] = flist
                hub["failover_endpoint"] = flist[0] if flist else ""
            elif "failover_endpoint" in updates and updates["failover_endpoint"] is not None:
                flist = [x.strip() for x in updates["failover_endpoint"].split(",") if x.strip()]
                hub["failover_endpoints"] = flist
                hub["failover_endpoint"] = flist[0] if flist else ""
            if "listen_port" in updates and updates["listen_port"] is not None:
                port = int(updates["listen_port"])
                if not (1 <= port <= 65535):
                    raise StateError("Listen Port muss zwischen 1 und 65535 liegen.")
                hub["listen_port"] = port
            if "mtu" in updates and updates["mtu"] is not None:
                mtu = int(updates["mtu"])
                if not (1280 <= mtu <= 1500):
                    raise StateError("MTU muss zwischen 1280 und 1500 liegen.")
                hub["mtu"] = mtu
            if "dns" in updates and updates["dns"] is not None:
                hub["dns"] = updates["dns"].strip()
            if "base_domain" in updates and updates["base_domain"] is not None:
                bd = updates["base_domain"].strip().lower().lstrip(".")
                hub["base_domain"] = bd
                if bd:
                    # Auto-populate Hub & Spoke subdomain Web-UI URLs when base_domain is configured
                    sso = self._state.setdefault("sso", self._default_sso())
                    urls = sso.setdefault("hub_webui_urls", {})
                    for hid in ("hub-1", "hub-2", "hub-3"):
                        if not urls.get(hid) or "localhost" in str(urls.get(hid, "")):
                            urls[hid] = f"https://{hid}.{bd}"
                    for sp in self._state.get("spokes", []):
                        sub = (sp.get("subdomain") or sp["name"]).strip().lower()
                        sp["subdomain"] = sub
                        if not sp.get("webui_url") or "localhost" in str(sp.get("webui_url", "")):
                            sp["webui_url"] = f"https://{sub}.{bd}"
            if "acme_email" in updates and updates["acme_email"] is not None:
                hub["acme_email"] = updates["acme_email"].strip()
            if "npm_enabled" in updates and updates["npm_enabled"] is not None:
                hub["npm_enabled"] = bool(updates["npm_enabled"])
            self._bump_revision()
            self._save()
            return dict(hub)

    def _allocate_tunnel_ip_v4(
        self, requested_ip: str | None = None, exclude_id: str | None = None
    ) -> str:
        hub = self._state["hub"]
        net = ipaddress.IPv4Network(hub["tunnel_cidr_v4"], strict=False)
        used = {hub["tunnel_ip_v4"]}
        for spoke in self._state["spokes"]:
            if spoke["id"] != exclude_id and spoke.get("tunnel_ip_v4"):
                used.add(spoke["tunnel_ip_v4"])
        for cli in self._state.get("roaming_clients", []):
            if cli["id"] != exclude_id and cli.get("tunnel_ip_v4"):
                used.add(cli["tunnel_ip_v4"])

        if requested_ip:
            ip_str = requested_ip.strip().split("/")[0]
            try:
                addr = ipaddress.IPv4Address(ip_str)
            except ValueError as exc:
                raise StateError(f"Ungültige IPv4-Tunnel-IP: '{requested_ip}'") from exc
            if addr not in net or addr == net.network_address or addr == net.broadcast_address:
                raise StateError(f"IPv4-Tunnel-IP {addr} liegt nicht im Hub-Subnetz {net}.")
            if str(addr) in used:
                raise StateError(f"IPv4-Tunnel-IP {addr} ist bereits vergeben.")
            return str(addr)

        for host in net.hosts():
            cand = str(host)
            if cand not in used:
                return cand
        raise StateError(f"Keine freien IPv4-Tunnel-IPs im Hub-Subnetz {net} verfügbar.")

    def _allocate_tunnel_ip_v6(
        self, requested_ip: str | None = None, exclude_id: str | None = None
    ) -> str:
        hub = self._state["hub"]
        net = ipaddress.IPv6Network(hub["tunnel_cidr_v6"], strict=False)
        used = {str(ipaddress.IPv6Address(hub["tunnel_ip_v6"]))}
        for spoke in self._state["spokes"]:
            if spoke["id"] != exclude_id and spoke.get("tunnel_ip_v6"):
                used.add(str(ipaddress.IPv6Address(spoke["tunnel_ip_v6"])))
        for cli in self._state.get("roaming_clients", []):
            if cli["id"] != exclude_id and cli.get("tunnel_ip_v6"):
                used.add(str(ipaddress.IPv6Address(cli["tunnel_ip_v6"])))

        if requested_ip:
            ip_str = requested_ip.strip().split("/")[0]
            try:
                addr = ipaddress.IPv6Address(ip_str)
            except ValueError as exc:
                raise StateError(f"Ungültige IPv6-Tunnel-IP: '{requested_ip}'") from exc
            if addr not in net or addr == net.network_address:
                raise StateError(f"IPv6-Tunnel-IP {addr} liegt nicht im Hub-Subnetz {net}.")
            if str(addr) in used:
                raise StateError(f"IPv6-Tunnel-IP {addr} ist bereits vergeben.")
            return str(addr)

        offset = 2
        while offset < 65535:
            cand = str(net.network_address + offset)
            if cand not in used:
                return cand
            offset += 1
        raise StateError(f"Keine freien IPv6-Tunnel-IPs im Hub-Subnetz {net} verfügbar.")

    def _validate_subnets(
        self, lan_subnets: list[str], exclude_id: str | None = None, failover_group: str = ""
    ) -> list[str]:
        normalized = normalize_cidrs(lan_subnets)
        hub_v4 = ipaddress.IPv4Network(self._state["hub"]["tunnel_cidr_v4"], strict=False)
        hub_v6 = ipaddress.IPv6Network(self._state["hub"]["tunnel_cidr_v6"], strict=False)

        parsed = [ipaddress.ip_network(c, strict=False) for c in normalized]

        for net in parsed:
            if net.version == 4 and net.overlaps(hub_v4):
                raise StateError(
                    f"LAN subnet {net} overlaps with IPv4 tunnel network {hub_v4}."
                )
            if net.version == 6 and net.overlaps(hub_v6):
                raise StateError(
                    f"LAN subnet {net} overlaps with IPv6 tunnel network {hub_v6}."
                )

        # Overlap within same spoke
        for i, net_a in enumerate(parsed):
            for net_b in parsed[i + 1 :]:
                if net_a.version == net_b.version and net_a.overlaps(net_b):
                    raise StateError(f"LAN subnets {net_a} and {net_b} overlap.")

        # Overlap against other spokes (permitted ONLY within the same Spoke A/B Failover Group!)
        fg = failover_group.strip().lower()
        for spoke in self._state["spokes"]:
            if spoke["id"] == exclude_id:
                continue
            other_fg = (spoke.get("failover_group") or "").strip().lower()
            if fg and other_fg == fg:
                continue
            other_nets = [ipaddress.ip_network(c, strict=False) for c in spoke.get("lan_subnets", [])]
            for net in parsed:
                for other_net in other_nets:
                    if net.version == other_net.version and net.overlaps(other_net):
                        raise StateError(
                            f"LAN subnet {net} overlaps with Spoke '{spoke['name']}' ({other_net}). Set identical failover_group for A/B Spoke HA."
                        )
        return normalized

    def list_spokes(self) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(json.dumps(s)) for s in self._state["spokes"]]

    def get_spoke(self, spoke_id: str) -> dict[str, Any] | None:
        with self._lock:
            for spoke in self._state["spokes"]:
                if spoke["id"] == spoke_id:
                    return json.loads(json.dumps(spoke))
            return None

    def create_spoke(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            name = (payload.get("name") or "").strip()
            if not name:
                raise StateError("Spoke-Name darf nicht leer sein.")
            if any(s["name"].lower() == name.lower() for s in self._state["spokes"]):
                raise StateError(f"Ein Spoke mit dem Namen '{name}' existiert bereits.")

            req_v4 = payload.get("tunnel_ip_v4") or payload.get("tunnel_ip")
            req_v6 = payload.get("tunnel_ip_v6")
            failover_group = str(payload.get("failover_group") or "").strip().lower()
            failover_role = str(payload.get("failover_role") or "").strip().upper()
            if failover_role not in ("", "A", "B"):
                raise StateError("failover_role must be '', 'A', or 'B'.")
            default_prio = 100 if failover_role == "A" else (90 if failover_role == "B" else 100)
            failover_priority = int(payload.get("failover_priority") or default_prio)
            tunnel_ip_v4 = self._allocate_tunnel_ip_v4(req_v4)
            tunnel_ip_v6 = self._allocate_tunnel_ip_v6(req_v6)
            lan_subnets = self._validate_subnets(
                payload.get("lan_subnets") or [], failover_group=failover_group
            )

            priv, pub = self.keypair_fn()
            psk = self.psk_fn()

            spoke = {
                "id": payload.get("id") or uuid.uuid4().hex[:10],
                "name": name,
                "description": (payload.get("description") or "").strip(),
                "tunnel_ip_v4": tunnel_ip_v4,
                "tunnel_ip_v6": tunnel_ip_v6,
                "lan_subnets": lan_subnets,
                "private_key": priv,
                "public_key": pub,
                "preshared_key": psk,
                "enabled": bool(payload.get("enabled", True)),
                "route_to_all": bool(payload.get("route_to_all", True)),
                "allowed_spokes": list(payload.get("allowed_spokes") or []),
                "nat_masquerade": bool(payload.get("nat_masquerade", False)),
                "lan_interface": (payload.get("lan_interface") or "eth0").strip() or "eth0",
                "persistent_keepalive": int(payload.get("persistent_keepalive", 25)),
                "webui_url": (payload.get("webui_url") or "").strip(),
                "failover_group": failover_group,
                "failover_role": failover_role,
                "failover_priority": failover_priority,
                "keys_rotated_at": datetime.now(timezone.utc).isoformat(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._state["spokes"].append(spoke)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(spoke))

    def update_spoke(self, spoke_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            target = next((s for s in self._state["spokes"] if s["id"] == spoke_id), None)
            if target is None:
                raise StateError(f"Spoke '{spoke_id}' nicht gefunden.")

            if "name" in payload and payload["name"] is not None:
                name = payload["name"].strip()
                if not name:
                    raise StateError("Spoke-Name darf nicht leer sein.")
                if any(
                    s["id"] != spoke_id and s["name"].lower() == name.lower()
                    for s in self._state["spokes"]
                ):
                    raise StateError(f"Ein Spoke mit dem Namen '{name}' existiert bereits.")
                target["name"] = name

            if "description" in payload and payload["description"] is not None:
                target["description"] = payload["description"].strip()

            req_v4 = payload.get("tunnel_ip_v4") or payload.get("tunnel_ip")
            if req_v4:
                target["tunnel_ip_v4"] = self._allocate_tunnel_ip_v4(req_v4, exclude_id=spoke_id)

            if payload.get("tunnel_ip_v6"):
                target["tunnel_ip_v6"] = self._allocate_tunnel_ip_v6(
                    payload["tunnel_ip_v6"], exclude_id=spoke_id
                )

            if "failover_group" in payload and payload["failover_group"] is not None:
                target["failover_group"] = str(payload["failover_group"]).strip().lower()
            if "failover_role" in payload and payload["failover_role"] is not None:
                role = str(payload["failover_role"]).strip().upper()
                if role not in ("", "A", "B"):
                    raise StateError("failover_role must be '', 'A', or 'B'.")
                target["failover_role"] = role
            if "failover_priority" in payload and payload["failover_priority"] is not None:
                target["failover_priority"] = int(payload["failover_priority"])

            if "lan_subnets" in payload and payload["lan_subnets"] is not None:
                target["lan_subnets"] = self._validate_subnets(
                    payload["lan_subnets"],
                    exclude_id=spoke_id,
                    failover_group=target.get("failover_group") or "",
                )

            if "enabled" in payload and payload["enabled"] is not None:
                target["enabled"] = bool(payload["enabled"])

            if "route_to_all" in payload and payload["route_to_all"] is not None:
                target["route_to_all"] = bool(payload["route_to_all"])

            if "allowed_spokes" in payload and payload["allowed_spokes"] is not None:
                valid_ids = {s["id"] for s in self._state["spokes"] if s["id"] != spoke_id}
                target["allowed_spokes"] = [
                    sid for sid in payload["allowed_spokes"] if sid in valid_ids
                ]

            if "nat_masquerade" in payload and payload["nat_masquerade"] is not None:
                target["nat_masquerade"] = bool(payload["nat_masquerade"])

            if "lan_interface" in payload and payload["lan_interface"] is not None:
                target["lan_interface"] = payload["lan_interface"].strip() or "eth0"

            if "persistent_keepalive" in payload and payload["persistent_keepalive"] is not None:
                ka = int(payload["persistent_keepalive"])
                if not (0 <= ka <= 65535):
                    raise StateError("PersistentKeepalive muss zwischen 0 und 65535 liegen.")
                target["persistent_keepalive"] = ka

            if "webui_url" in payload and payload["webui_url"] is not None:
                target["webui_url"] = payload["webui_url"].strip()

            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def delete_spoke(self, spoke_id: str) -> bool:
        with self._lock:
            before = len(self._state["spokes"])
            self._state["spokes"] = [s for s in self._state["spokes"] if s["id"] != spoke_id]
            if len(self._state["spokes"]) == before:
                return False
            for s in self._state["spokes"]:
                if spoke_id in s.get("allowed_spokes", []):
                    s["allowed_spokes"] = [x for x in s["allowed_spokes"] if x != spoke_id]
            self._state["direct_links"] = [
                dl for dl in self._state.get("direct_links", [])
                if dl.get("spoke_a_id") != spoke_id and dl.get("spoke_b_id") != spoke_id
            ]
            self._bump_revision()
            self._save()
            return True

    # ------------------------------------------------------------------
    # Optional Direct Spoke-to-Spoke Links (Same-Site Mesh + Hub Failover)
    # ------------------------------------------------------------------
    def list_direct_links(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state.get("direct_links", [])))

    def get_direct_link(self, link_id: str) -> dict[str, Any] | None:
        with self._lock:
            for dl in self._state.get("direct_links", []):
                if dl["id"] == link_id:
                    return json.loads(json.dumps(dl))
            return None

    def _allocate_direct_link_ips(self) -> tuple[str, str, str, str]:
        used_v4 = set()
        for dl in self._state.get("direct_links", []):
            used_v4.add(dl.get("direct_ip_a_v4", ""))
            used_v4.add(dl.get("direct_ip_b_v4", ""))
        for idx in range(0, 62):
            ip_a_v4 = f"10.220.0.{idx * 4 + 1}"
            ip_b_v4 = f"10.220.0.{idx * 4 + 2}"
            if ip_a_v4 not in used_v4 and ip_b_v4 not in used_v4:
                ip_a_v6 = f"fd10:220:{idx + 1}::1"
                ip_b_v6 = f"fd10:220:{idx + 1}::2"
                return ip_a_v4, ip_b_v4, ip_a_v6, ip_b_v6
        raise StateError("Keine freien Direct-Link Tunnel-IPs in 10.220.0.0/24 verfügbar.")

    def create_direct_link(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            spoke_a_id = str(payload.get("spoke_a_id") or "").strip()
            spoke_b_id = str(payload.get("spoke_b_id") or "").strip()
            if not spoke_a_id or not spoke_b_id:
                raise StateError("Beide Spokes (Spoke A und Spoke B) müssen ausgewählt werden.")
            if spoke_a_id == spoke_b_id:
                raise StateError("Ein Spoke kann keinen Direct-Link zu sich selbst herstellen.")
            spokes_by_id = {s["id"]: s for s in self._state["spokes"]}
            if spoke_a_id not in spokes_by_id or spoke_b_id not in spokes_by_id:
                raise StateError("Mindestens einer der gewählten Spokes existiert nicht.")
            pair = {spoke_a_id, spoke_b_id}
            for existing in self._state.get("direct_links", []):
                if {existing["spoke_a_id"], existing["spoke_b_id"]} == pair:
                    raise StateError("Zwischen diesen beiden Spokes existiert bereits ein Direct-Link.")

            endpoint_a = str(payload.get("endpoint_a") or "").strip()
            endpoint_b = str(payload.get("endpoint_b") or "").strip()
            if not endpoint_a or not endpoint_b:
                raise StateError("Beide lokalen Endpoints (z.B. 192.168.10.11:51822) müssen angegeben werden.")

            listen_port = int(payload.get("listen_port", 51822))
            if not (1 <= listen_port <= 65535):
                raise StateError("Direct-Link Listen Port muss zwischen 1 und 65535 liegen.")
            metric_direct = int(payload.get("metric_direct", 50))
            metric_hub = int(payload.get("metric_hub_failover", 200))
            if metric_direct >= metric_hub:
                raise StateError("Direct-Metric muss kleiner sein als die Hub-Failover-Metric.")

            ip_a_v4, ip_b_v4, ip_a_v6, ip_b_v6 = self._allocate_direct_link_ips()
            name = (payload.get("name") or "").strip() or (
                f"{spokes_by_id[spoke_a_id]['name']} <-> {spokes_by_id[spoke_b_id]['name']}"
            )
            entry = {
                "id": f"dl-{uuid.uuid4().hex[:8]}",
                "name": name,
                "site_label": str(payload.get("site_label") or "").strip(),
                "spoke_a_id": spoke_a_id,
                "spoke_b_id": spoke_b_id,
                "endpoint_a": endpoint_a if ":" in endpoint_a else f"{endpoint_a}:{listen_port}",
                "endpoint_b": endpoint_b if ":" in endpoint_b else f"{endpoint_b}:{listen_port}",
                "direct_ip_a_v4": ip_a_v4,
                "direct_ip_b_v4": ip_b_v4,
                "direct_ip_a_v6": ip_a_v6,
                "direct_ip_b_v6": ip_b_v6,
                "psk": self.psk_fn(),
                "listen_port": listen_port,
                "metric_direct": metric_direct,
                "metric_hub_failover": metric_hub,
                "failover_via_hub": bool(payload.get("failover_via_hub", True)),
                "enabled": bool(payload.get("enabled", True)),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._state.setdefault("direct_links", []).append(entry)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(entry))

    def update_direct_link(self, link_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            target = next(
                (dl for dl in self._state.get("direct_links", []) if dl["id"] == link_id),
                None,
            )
            if target is None:
                raise StateError(f"Direct-Link '{link_id}' nicht gefunden.")
            if "name" in payload and payload["name"] is not None:
                target["name"] = str(payload["name"]).strip() or target["name"]
            if "site_label" in payload and payload["site_label"] is not None:
                target["site_label"] = str(payload["site_label"]).strip()
            if "endpoint_a" in payload and payload["endpoint_a"] is not None:
                ep = str(payload["endpoint_a"]).strip()
                if ep:
                    target["endpoint_a"] = ep if ":" in ep else f"{ep}:{target['listen_port']}"
            if "endpoint_b" in payload and payload["endpoint_b"] is not None:
                ep = str(payload["endpoint_b"]).strip()
                if ep:
                    target["endpoint_b"] = ep if ":" in ep else f"{ep}:{target['listen_port']}"
            if "listen_port" in payload and payload["listen_port"] is not None:
                port = int(payload["listen_port"])
                if not (1 <= port <= 65535):
                    raise StateError("Direct-Link Listen Port muss zwischen 1 und 65535 liegen.")
                target["listen_port"] = port
            if "metric_direct" in payload and payload["metric_direct"] is not None:
                target["metric_direct"] = int(payload["metric_direct"])
            if "metric_hub_failover" in payload and payload["metric_hub_failover"] is not None:
                target["metric_hub_failover"] = int(payload["metric_hub_failover"])
            if target["metric_direct"] >= target["metric_hub_failover"]:
                raise StateError("Direct-Metric muss kleiner sein als die Hub-Failover-Metric.")
            if "failover_via_hub" in payload and payload["failover_via_hub"] is not None:
                target["failover_via_hub"] = bool(payload["failover_via_hub"])
            if "enabled" in payload and payload["enabled"] is not None:
                target["enabled"] = bool(payload["enabled"])
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def delete_direct_link(self, link_id: str) -> bool:
        with self._lock:
            links = self._state.get("direct_links", [])
            before = len(links)
            self._state["direct_links"] = [dl for dl in links if dl["id"] != link_id]
            if len(self._state["direct_links"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    # ------------------------------------------------------------------
    # Roaming Clients (Mobile / Desktop, L3/L4 Policies, Expiry, Key Burn)
    # ------------------------------------------------------------------
    def get_roaming_defaults(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state.get("roaming_defaults") or {})

    def update_roaming_defaults(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rd = self._state.setdefault(
                "roaming_defaults",
                {"client_isolation": True, "default_dns": "", "default_search_domains": ""},
            )
            if "client_isolation" in updates and updates["client_isolation"] is not None:
                rd["client_isolation"] = bool(updates["client_isolation"])
            if "default_dns" in updates and updates["default_dns"] is not None:
                rd["default_dns"] = str(updates["default_dns"]).strip()
            if "default_search_domains" in updates and updates["default_search_domains"] is not None:
                rd["default_search_domains"] = str(updates["default_search_domains"]).strip()
            self._bump_revision()
            self._save()
            return dict(rd)

    def list_roaming_clients(self) -> list[dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._state.get("roaming_clients", [])))

    def get_roaming_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock:
            for c in self._state.get("roaming_clients", []):
                if c["id"] == client_id:
                    return json.loads(json.dumps(c))
            return None

    @staticmethod
    def _validate_resource_rules(rules: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        clean: list[dict[str, Any]] = []
        for r in rules or []:
            if not isinstance(r, dict):
                continue
            cidr_raw = str(r.get("cidr") or "").strip()
            if not cidr_raw:
                continue
            try:
                net = ipaddress.ip_network(cidr_raw, strict=False)
            except ValueError as exc:
                raise StateError(f"Invalid resource CIDR: '{cidr_raw}'") from exc
            proto = str(r.get("proto") or "any").strip().lower()
            if proto not in ("any", "tcp", "udp", "icmp"):
                raise StateError("Resource rule proto must be any, tcp, udp, or icmp.")
            ports = str(r.get("ports") or "").strip()
            clean.append({"cidr": str(net), "proto": proto, "ports": ports})
        return clean

    @staticmethod
    def is_client_expired(client: dict[str, Any], now: float | None = None) -> bool:
        exp = (client.get("expires_at") or "").strip()
        if not exp:
            return False
        try:
            dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            now_ts = now if now is not None else datetime.now(timezone.utc).timestamp()
            return dt.timestamp() <= now_ts
        except ValueError:
            return False

    def create_roaming_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            name = str(payload.get("name") or "").strip()
            if not name:
                raise StateError("Client name cannot be empty.")
            clients = self._state.setdefault("roaming_clients", [])
            if any(c["name"].lower() == name.lower() for c in clients):
                raise StateError(f"Roaming client '{name}' already exists.")
            tunnel_mode = str(payload.get("tunnel_mode") or "split").strip().lower()
            if tunnel_mode not in ("split", "full"):
                raise StateError("tunnel_mode must be 'split' or 'full'.")
            exit_mode = str(payload.get("exit_mode") or "hub-wan").strip().lower()
            if exit_mode not in ("hub-wan", "spoke"):
                raise StateError("exit_mode must be 'hub-wan' or 'spoke'.")

            ip_v4 = self._allocate_tunnel_ip_v4(payload.get("tunnel_ip_v4"))
            ip_v6 = self._allocate_tunnel_ip_v6(payload.get("tunnel_ip_v6"))
            priv, pub = self.keypair_fn()
            psk = self.psk_fn()
            rd = self._state.get("roaming_defaults") or {}
            rules = self._validate_resource_rules(payload.get("resource_rules"))

            entry = {
                "id": f"rc-{uuid.uuid4().hex[:8]}",
                "name": name,
                "description": str(payload.get("description") or "").strip(),
                "tunnel_ip_v4": ip_v4,
                "tunnel_ip_v6": ip_v6,
                "private_key": priv,
                "public_key": pub,
                "preshared_key": psk,
                "key_reset_done": False,
                "enabled": bool(payload.get("enabled", True)),
                "tunnel_mode": tunnel_mode,
                "exit_mode": exit_mode,
                "exit_spoke_id": str(payload.get("exit_spoke_id") or "").strip(),
                "endpoint_override": str(payload.get("endpoint_override") or "").strip(),
                "dns": str(payload.get("dns") or "").strip(),
                "search_domains": str(payload.get("search_domains") or "").strip(),
                "allow_client_to_client": bool(
                    payload.get("allow_client_to_client", not bool(rd.get("client_isolation", True)))
                ),
                "resource_rules": rules,
                "expires_at": str(payload.get("expires_at") or "").strip(),
                "share_token": None,
                "share_expires_at": None,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            clients.append(entry)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(entry))

    def update_roaming_client(self, client_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            target = next(
                (c for c in self._state.get("roaming_clients", []) if c["id"] == client_id),
                None,
            )
            if not target:
                raise StateError(f"Roaming client '{client_id}' not found.")
            if "name" in payload and payload["name"] is not None:
                nm = str(payload["name"]).strip()
                if nm:
                    target["name"] = nm
            for field in ("description", "exit_spoke_id", "endpoint_override", "dns", "search_domains", "expires_at"):
                if field in payload and payload[field] is not None:
                    target[field] = str(payload[field]).strip()
            for bfield in ("enabled", "allow_client_to_client"):
                if bfield in payload and payload[bfield] is not None:
                    target[bfield] = bool(payload[bfield])
            if "tunnel_mode" in payload and payload["tunnel_mode"] in ("split", "full"):
                target["tunnel_mode"] = payload["tunnel_mode"]
            if "exit_mode" in payload and payload["exit_mode"] in ("hub-wan", "spoke"):
                target["exit_mode"] = payload["exit_mode"]
            if "resource_rules" in payload and payload["resource_rules"] is not None:
                target["resource_rules"] = self._validate_resource_rules(payload["resource_rules"])
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def burn_roaming_client_private_key(self, client_id: str) -> dict[str, Any]:
        """Reset/delete the client's private key from Hub storage after QR/config save (Zero-Knowledge hygiene)."""
        with self._lock:
            target = next(
                (c for c in self._state.get("roaming_clients", []) if c["id"] == client_id),
                None,
            )
            if not target:
                raise StateError(f"Roaming client '{client_id}' not found.")
            target["private_key"] = None
            target["key_reset_done"] = True
            target["share_token"] = None
            target["share_expires_at"] = None
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def reissue_roaming_client_key(self, client_id: str) -> dict[str, Any]:
        """Generate a fresh keypair + PSK for a lost device (re-enables QR/config retrieval once)."""
        with self._lock:
            target = next(
                (c for c in self._state.get("roaming_clients", []) if c["id"] == client_id),
                None,
            )
            if not target:
                raise StateError(f"Roaming client '{client_id}' not found.")
            priv, pub = self.keypair_fn()
            target["private_key"] = priv
            target["public_key"] = pub
            target["preshared_key"] = self.psk_fn()
            target["key_reset_done"] = False
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def create_client_share_token(self, client_id: str, ttl_sec: int = 900) -> dict[str, Any]:
        with self._lock:
            target = next(
                (c for c in self._state.get("roaming_clients", []) if c["id"] == client_id),
                None,
            )
            if not target:
                raise StateError(f"Roaming client '{client_id}' not found.")
            if not target.get("private_key"):
                raise StateError("Private key already reset. Click 'Re-Issue Key' first.")
            tok = secrets.token_urlsafe(24)
            exp = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() + max(60, min(ttl_sec, 86400)), tz=timezone.utc).isoformat()
            target["share_token"] = tok
            target["share_expires_at"] = exp
            self._bump_revision()
            self._save()
            return {"token": tok, "expires_at": exp}

    def consume_client_share_token(self, token: str) -> dict[str, Any] | None:
        with self._lock:
            now_ts = datetime.now(timezone.utc).timestamp()
            for c in self._state.get("roaming_clients", []):
                st = c.get("share_token")
                if st and secrets.compare_digest(st, token):
                    exp_s = c.get("share_expires_at") or ""
                    try:
                        exp_ts = datetime.fromisoformat(exp_s.replace("Z", "+00:00")).timestamp()
                    except ValueError:
                        exp_ts = 0
                    if exp_ts < now_ts:
                        c["share_token"] = None
                        self._save()
                        return None
                    snap_client = json.loads(json.dumps(c))
                    # Burn share token + private key immediately after one-time retrieval
                    c["private_key"] = None
                    c["key_reset_done"] = True
                    c["share_token"] = None
                    c["share_expires_at"] = None
                    self._bump_revision()
                    self._save()
                    return snap_client
            return None

    def delete_roaming_client(self, client_id: str) -> bool:
        with self._lock:
            clients = self._state.get("roaming_clients", [])
            before = len(clients)
            self._state["roaming_clients"] = [c for c in clients if c["id"] != client_id]
            if len(self._state["roaming_clients"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    def update_spoke_gua_prefix(self, spoke_id: str, new_gua_cidr: str) -> dict[str, Any]:
        """Replace dynamic IPv6 GUA prefix on a Spoke while preserving IPv4 and IPv6 ULA subnets."""
        with self._lock:
            target = next((s for s in self._state["spokes"] if s["id"] == spoke_id), None)
            if not target:
                raise StateError(f"Spoke '{spoke_id}' not found.")
            net = ipaddress.IPv6Network(new_gua_cidr.strip(), strict=False)
            if classify_cidr(str(net)) != "ipv6-gua":
                raise StateError(f"Prefix '{new_gua_cidr}' is not an IPv6 GUA (2000::/3).")
            kept = [c for c in target.get("lan_subnets", []) if classify_cidr(c) != "ipv6-gua"]
            updated = kept + [str(net)]
            target["lan_subnets"] = self._validate_subnets(
                updated, exclude_id=spoke_id, failover_group=target.get("failover_group") or ""
            )
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    def set_spoke_failover_pin(self, group: str, spoke_id: str | None) -> dict[str, str]:
        with self._lock:
            grp = group.strip().lower()
            pins = self._state.setdefault("spoke_failover_pins", {})
            if not spoke_id:
                pins.pop(grp, None)
            else:
                member = next(
                    (
                        s for s in self._state["spokes"]
                        if s["id"] == spoke_id and (s.get("failover_group") or "").strip().lower() == grp
                    ),
                    None,
                )
                if not member:
                    raise StateError(f"Spoke '{spoke_id}' is not a member of failover group '{grp}'.")
                pins[grp] = spoke_id
            self._bump_revision()
            self._save()
            return dict(pins)

    def get_managed_routes(self) -> tuple[list[str], list[str]]:
        with self._lock:
            return (
                list(self._state.get("managed_routes_v4", [])),
                list(self._state.get("managed_routes_v6", [])),
            )

    def set_managed_routes(self, routes_v4: list[str], routes_v6: list[str]) -> None:
        with self._lock:
            self._state["managed_routes_v4"] = sorted(set(routes_v4))
            self._state["managed_routes_v6"] = sorted(set(routes_v6))
            self._save()

    # -----------------------------------------------------------------------
    # Cross-Protocol Gateways (OpenVPN & SoftEther) CRUD
    # -----------------------------------------------------------------------
    def get_gateways(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state["gateways"]))

    def update_openvpn(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            ovpn = self._state["gateways"]["openvpn"]
            if "enabled" in updates and updates["enabled"] is not None:
                ovpn["enabled"] = bool(updates["enabled"])
            if "port" in updates and updates["port"] is not None:
                ovpn["port"] = int(updates["port"])
            if "protocol" in updates and updates["protocol"]:
                ovpn["protocol"] = updates["protocol"].strip().lower()
            if "subnet_v4" in updates and updates["subnet_v4"]:
                ovpn["subnet_v4"] = str(ipaddress.IPv4Network(updates["subnet_v4"].strip(), strict=False))
            if "subnet_v6" in updates and updates["subnet_v6"]:
                ovpn["subnet_v6"] = str(ipaddress.IPv6Network(updates["subnet_v6"].strip(), strict=False))
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(ovpn))

    def add_openvpn_client(self, name: str) -> dict[str, Any]:
        with self._lock:
            clean = name.strip()
            if not clean:
                raise StateError("Client-Name darf nicht leer sein.")
            clients = self._state["gateways"]["openvpn"]["clients"]
            if any(c["name"].lower() == clean.lower() for c in clients):
                raise StateError(f"OpenVPN-Client '{clean}' existiert bereits.")
            entry = {
                "id": uuid.uuid4().hex[:8],
                "name": clean,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            clients.append(entry)
            self._bump_revision()
            self._save()
            return dict(entry)

    def delete_openvpn_client(self, client_id: str) -> bool:
        with self._lock:
            clients = self._state["gateways"]["openvpn"]["clients"]
            before = len(clients)
            self._state["gateways"]["openvpn"]["clients"] = [c for c in clients if c["id"] != client_id]
            if len(self._state["gateways"]["openvpn"]["clients"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    def update_softether(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            se = self._state["gateways"]["softether"]
            for field in ("enabled", "enable_openvpn_clone", "enable_sstp", "enable_l2tp"):
                if field in updates and updates[field] is not None:
                    se[field] = bool(updates[field])
            if "port" in updates and updates["port"] is not None:
                se["port"] = int(updates["port"])
            if "virtual_hub" in updates and updates["virtual_hub"]:
                se["virtual_hub"] = updates["virtual_hub"].strip()
            if "subnet_v4" in updates and updates["subnet_v4"]:
                se["subnet_v4"] = str(ipaddress.IPv4Network(updates["subnet_v4"].strip(), strict=False))
            if "subnet_v6" in updates and updates["subnet_v6"]:
                se["subnet_v6"] = str(ipaddress.IPv6Network(updates["subnet_v6"].strip(), strict=False))
            if "cipher" in updates and updates["cipher"]:
                from gateway_manager import validate_softether_cipher
                se["cipher"] = validate_softether_cipher(updates["cipher"])
            if "ha_failover_mode" in updates and updates["ha_failover_mode"]:
                mode = str(updates["ha_failover_mode"]).strip().lower()
                if mode not in ("active-standby", "active-active"):
                    raise StateError("SoftEther ha_failover_mode must be 'active-standby' or 'active-active'.")
                se["ha_failover_mode"] = mode
            if "sstp_hostname" in updates and updates["sstp_hostname"] is not None:
                se["sstp_hostname"] = str(updates["sstp_hostname"]).strip()
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(se))

    def add_softether_user(self, username: str, password: str) -> dict[str, Any]:
        with self._lock:
            uname = username.strip()
            if not uname or not password.strip():
                raise StateError("Benutzername und Passwort dürfen nicht leer sein.")
            users = self._state["gateways"]["softether"]["users"]
            if any(u["username"].lower() == uname.lower() for u in users):
                raise StateError(f"SoftEther-Benutzer '{uname}' existiert bereits.")
            entry = {
                "id": uuid.uuid4().hex[:8],
                "username": uname,
                "password": password.strip(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            users.append(entry)
            self._bump_revision()
            self._save()
            return dict(entry)

    def delete_softether_user(self, user_id: str) -> bool:
        with self._lock:
            users = self._state["gateways"]["softether"]["users"]
            before = len(users)
            self._state["gateways"]["softether"]["users"] = [u for u in users if u["id"] != user_id]
            if len(self._state["gateways"]["softether"]["users"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    # -----------------------------------------------------------------------
    # SSO Config & Synced Cluster User Store
    # -----------------------------------------------------------------------
    def get_sso(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state["sso"]))

    def update_sso(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            sso = self._state["sso"]
            for field in ("enabled", "allow_hub_sso", "allow_spoke_sso"):
                if field in updates and updates[field] is not None:
                    sso[field] = bool(updates[field])
            if "token_ttl_sec" in updates and updates["token_ttl_sec"] is not None:
                ttl = int(updates["token_ttl_sec"])
                if not (10 <= ttl <= 300):
                    raise StateError("SSO Token TTL muss zwischen 10 und 300 Sekunden liegen.")
                sso["token_ttl_sec"] = ttl
            if "hub_webui_urls" in updates and isinstance(updates["hub_webui_urls"], dict):
                sso["hub_webui_urls"] = {
                    str(k).strip(): str(v).strip()
                    for k, v in updates["hub_webui_urls"].items()
                    if str(k).strip()
                }
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(sso))

    def rotate_sso_key(self) -> str:
        with self._lock:
            new_key = secrets.token_hex(32)
            self._state["sso"]["signing_key"] = new_key
            self._bump_revision()
            self._save()
            return new_key

    def add_sso_user(self, username: str, password: str, role: str = "operator") -> dict[str, Any]:
        with self._lock:
            uname = username.strip()
            if not uname or len(password) < 4:
                raise StateError("Benutzername darf nicht leer sein und Passwort braucht mind. 4 Zeichen.")
            role_l = role.strip().lower()
            if role_l not in ("admin", "operator", "viewer"):
                raise StateError("Rolle muss admin, operator oder viewer sein.")
            users = self._state["sso"]["users"]
            if any(u["username"].lower() == uname.lower() for u in users):
                raise StateError(f"Benutzer '{uname}' existiert bereits.")
            entry = {
                "id": f"usr-{uuid.uuid4().hex[:8]}",
                "username": uname,
                "role": role_l,
                "password_hash": hash_password(password),
                "enabled": True,
                "mfa_enabled": False,
                "mfa_secret": None,
                "mfa_pending_secret": None,
                "mfa_recovery_hashes": [],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            users.append(entry)
            self._bump_revision()
            self._save()
            return {k: v for k, v in entry.items() if k not in ("password_hash", "mfa_secret", "mfa_pending_secret", "mfa_recovery_hashes")}

    # -----------------------------------------------------------------------
    # TOTP-MFA Management (per SSO User)
    # -----------------------------------------------------------------------
    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            for u in self._state.get("sso", {}).get("users", []):
                if u.get("username") == username:
                    return json.loads(json.dumps(u))
            return None

    def begin_user_mfa_enrollment(self, username: str, pending_secret: str) -> dict[str, Any]:
        with self._lock:
            user = next(
                (u for u in self._state.get("sso", {}).get("users", []) if u["username"] == username),
                None,
            )
            if not user:
                raise StateError(f"User '{username}' not found.")
            user["mfa_pending_secret"] = pending_secret
            self._bump_revision()
            self._save()
            return {"username": user["username"], "mfa_enabled": bool(user.get("mfa_enabled", False))}

    def confirm_user_mfa_enrollment(
        self, username: str, secret: str, recovery_hashes: list[str]
    ) -> dict[str, Any]:
        with self._lock:
            user = next(
                (u for u in self._state.get("sso", {}).get("users", []) if u["username"] == username),
                None,
            )
            if not user:
                raise StateError(f"User '{username}' not found.")
            user["mfa_enabled"] = True
            user["mfa_secret"] = secret
            user["mfa_pending_secret"] = None
            user["mfa_recovery_hashes"] = list(recovery_hashes)
            self._bump_revision()
            self._save()
            return {
                "username": user["username"],
                "mfa_enabled": True,
                "recovery_codes_remaining": len(recovery_hashes),
            }

    def disable_user_mfa(self, username: str) -> dict[str, Any]:
        with self._lock:
            user = next(
                (u for u in self._state.get("sso", {}).get("users", []) if u["username"] == username),
                None,
            )
            if not user:
                raise StateError(f"User '{username}' not found.")
            user["mfa_enabled"] = False
            user["mfa_secret"] = None
            user["mfa_pending_secret"] = None
            user["mfa_recovery_hashes"] = []
            self._bump_revision()
            self._save()
            return {"username": user["username"], "mfa_enabled": False}

    def update_user_recovery_hashes(self, username: str, remaining_hashes: list[str]) -> None:
        with self._lock:
            user = next(
                (u for u in self._state.get("sso", {}).get("users", []) if u["username"] == username),
                None,
            )
            if user:
                user["mfa_recovery_hashes"] = list(remaining_hashes)
                self._bump_revision()
                self._save()

    # -----------------------------------------------------------------------
    # WireGuard Key / PSK Rotation
    # -----------------------------------------------------------------------
    def rotate_spoke_keys(
        self,
        spoke_id: str,
        rotate_psk: bool = True,
        rotate_keypair: bool = False,
        new_psk: str | None = None,
        new_keypair: tuple[str, str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            target = next((s for s in self._state["spokes"] if s["id"] == spoke_id), None)
            if not target:
                raise StateError(f"Spoke '{spoke_id}' not found.")
            if not rotate_psk and not rotate_keypair:
                raise StateError("Select at least one of rotate_psk or rotate_keypair.")
            if rotate_psk:
                target["preshared_key"] = new_psk or self.psk_fn()
            if rotate_keypair:
                priv, pub = new_keypair or self.keypair_fn()
                target["private_key"] = priv
                target["public_key"] = pub
            target["keys_rotated_at"] = datetime.now(timezone.utc).isoformat()
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(target))

    # -----------------------------------------------------------------------
    # Monitoring (Prometheus /metrics Token & Allowlist + Webhook Alerting)
    # -----------------------------------------------------------------------
    def get_monitoring(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state.setdefault("monitoring", self._default_monitoring())))

    def update_monitoring(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            mon = self._state.setdefault("monitoring", self._default_monitoring())
            if "metrics_enabled" in updates and updates["metrics_enabled"] is not None:
                mon["metrics_enabled"] = bool(updates["metrics_enabled"])
            if "metrics_allowlist" in updates and updates["metrics_allowlist"] is not None:
                clean_cidrs: list[str] = []
                for raw in updates["metrics_allowlist"]:
                    c = str(raw).strip()
                    if not c:
                        continue
                    try:
                        net = ipaddress.ip_network(c, strict=False)
                    except ValueError as exc:
                        raise StateError(f"Invalid metrics allowlist CIDR: '{c}'") from exc
                    clean_cidrs.append(str(net))
                mon["metrics_allowlist"] = clean_cidrs
            if "key_rotation_reminder_days" in updates and updates["key_rotation_reminder_days"] is not None:
                days = int(updates["key_rotation_reminder_days"])
                if not (0 <= days <= 3650):
                    raise StateError("key_rotation_reminder_days must be between 0 and 3650.")
                mon["key_rotation_reminder_days"] = days
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(mon))

    def rotate_metrics_token(self) -> str:
        with self._lock:
            mon = self._state.setdefault("monitoring", self._default_monitoring())
            tok = secrets.token_hex(24)
            mon["metrics_token"] = tok
            self._bump_revision()
            self._save()
            return tok

    def add_webhook(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            from security_ops import SUPPORTED_ALERT_EVENTS, SUPPORTED_WEBHOOK_PROVIDERS

            mon = self._state.setdefault("monitoring", self._default_monitoring())
            name = str(payload.get("name") or "").strip()
            if not name:
                raise StateError("Webhook name cannot be empty.")
            provider = str(payload.get("provider") or "generic").strip().lower()
            if provider not in SUPPORTED_WEBHOOK_PROVIDERS:
                raise StateError(f"Unsupported webhook provider: '{provider}'.")
            url = str(payload.get("url") or "").strip()
            bot_token = str(payload.get("bot_token") or "").strip()
            chat_id = str(payload.get("chat_id") or "").strip()
            app_token = str(payload.get("app_token") or "").strip()
            if provider == "telegram":
                if not (url or (bot_token and chat_id)):
                    raise StateError("Telegram webhook requires bot_token + chat_id (or custom URL).")
            elif not url:
                raise StateError("Webhook URL cannot be empty.")
            events = [
                e for e in (payload.get("events") or list(SUPPORTED_ALERT_EVENTS))
                if e in SUPPORTED_ALERT_EVENTS
            ]
            if not events:
                events = list(SUPPORTED_ALERT_EVENTS)
            entry = {
                "id": f"wh-{uuid.uuid4().hex[:8]}",
                "name": name,
                "provider": provider,
                "url": url,
                "bot_token": bot_token,
                "chat_id": chat_id,
                "app_token": app_token,
                "events": events,
                "enabled": bool(payload.get("enabled", True)),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            mon.setdefault("webhooks", []).append(entry)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(entry))

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._lock:
            mon = self._state.setdefault("monitoring", self._default_monitoring())
            hooks = mon.get("webhooks", [])
            before = len(hooks)
            mon["webhooks"] = [h for h in hooks if h["id"] != webhook_id]
            if len(mon["webhooks"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    # -----------------------------------------------------------------------
    # Multi-Protocol VPN Engine CRUD & Inter-Protocol Access Matrix
    # -----------------------------------------------------------------------
    def get_protocols(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state.setdefault("protocols", self._default_protocols())))

    def update_protocol(self, proto: str, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            protos = self._state.setdefault("protocols", self._default_protocols())
            if proto not in protos:
                raise StateError(f"Unknown protocol '{proto}'.")
            cfg = protos[proto]
            if "enabled" in updates and updates["enabled"] is not None:
                cfg["enabled"] = bool(updates["enabled"])
            if "port" in updates and updates["port"] is not None:
                port = int(updates["port"])
                if not (1 <= port <= 65535):
                    raise StateError("Port must be between 1 and 65535.")
                cfg["port"] = port
            if "subnet_v4" in updates and updates["subnet_v4"] is not None:
                val = str(updates["subnet_v4"]).strip()
                cfg["subnet_v4"] = str(ipaddress.IPv4Network(val, strict=False)) if val else ""
            if "subnet_v6" in updates and updates["subnet_v6"] is not None:
                val = str(updates["subnet_v6"]).strip()
                cfg["subnet_v6"] = str(ipaddress.IPv6Network(val, strict=False)) if val else ""
            if proto == "headscale":
                if "server_url" in updates and updates["server_url"] is not None:
                    cfg["server_url"] = str(updates["server_url"]).strip()
                if "magic_dns_domain" in updates and updates["magic_dns_domain"] is not None:
                    cfg["magic_dns_domain"] = str(updates["magic_dns_domain"]).strip() or "vardnet.internal"
            if proto == "zerotier" and "network_ids" in updates and updates["network_ids"] is not None:
                cfg["network_ids"] = [str(n).strip() for n in updates["network_ids"] if str(n).strip()]
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(cfg))

    def add_protocol_user(self, proto: str, username: str, password: str) -> dict[str, Any]:
        with self._lock:
            if proto not in ("strongswan", "ocserv"):
                raise StateError(f"Protocol '{proto}' does not use username/password users.")
            uname = username.strip()
            if not uname or len(password.strip()) < 4:
                raise StateError("Username required and password must be at least 4 characters.")
            users = self._state.setdefault("protocols", self._default_protocols())[proto].setdefault("users", [])
            if any(u["username"].lower() == uname.lower() for u in users):
                raise StateError(f"User '{uname}' already exists for {proto}.")
            entry = {
                "id": f"{proto[:2]}-{uuid.uuid4().hex[:8]}",
                "username": uname,
                "password": password.strip(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            users.append(entry)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(entry))

    def delete_protocol_user(self, proto: str, user_id: str) -> bool:
        with self._lock:
            if proto not in ("strongswan", "ocserv"):
                return False
            users = self._state.setdefault("protocols", self._default_protocols())[proto].setdefault("users", [])
            before = len(users)
            self._state["protocols"][proto]["users"] = [u for u in users if u["id"] != user_id]
            if len(self._state["protocols"][proto]["users"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    def add_protocol_node(self, proto: str, name: str, groups: str = "clients") -> dict[str, Any]:
        with self._lock:
            if proto not in ("nebula", "tinc"):
                raise StateError(f"Protocol '{proto}' does not use overlay nodes.")
            clean = name.strip()
            if not clean:
                raise StateError("Node name cannot be empty.")
            cfg = self._state.setdefault("protocols", self._default_protocols())[proto]
            nodes = cfg.setdefault("nodes", [])
            if any(n["name"].lower() == clean.lower() for n in nodes):
                raise StateError(f"Node '{clean}' already exists for {proto}.")
            net4 = ipaddress.IPv4Network(cfg["subnet_v4"], strict=False)
            used_v4 = {str(net4.network_address + 1)} | {n.get("overlay_ip") or n.get("overlay_ip_v4") for n in nodes}
            alloc_v4 = next((str(h) for h in net4.hosts() if str(h) not in used_v4), None)
            if not alloc_v4:
                raise StateError(f"No free IPv4 overlay addresses in {net4}.")
            entry: dict[str, Any] = {
                "id": f"{proto[:2]}-{uuid.uuid4().hex[:8]}",
                "name": clean,
                "groups": groups.strip() or "clients",
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            if proto == "nebula":
                entry["overlay_ip"] = alloc_v4
            else:
                net6 = ipaddress.IPv6Network(cfg["subnet_v6"], strict=False)
                idx = len(nodes) + 2
                entry["overlay_ip_v4"] = alloc_v4
                entry["overlay_ip_v6"] = str(net6.network_address + idx)
            nodes.append(entry)
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(entry))

    def delete_protocol_node(self, proto: str, node_id: str) -> bool:
        with self._lock:
            if proto not in ("nebula", "tinc"):
                return False
            nodes = self._state.setdefault("protocols", self._default_protocols())[proto].setdefault("nodes", [])
            before = len(nodes)
            self._state["protocols"][proto]["nodes"] = [n for n in nodes if n["id"] != node_id]
            if len(self._state["protocols"][proto]["nodes"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    def get_inter_protocol(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state.setdefault("inter_protocol", self._default_inter_protocol())))

    def update_inter_protocol(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            ip_cfg = self._state.setdefault("inter_protocol", self._default_inter_protocol())
            if "enabled" in updates and updates["enabled"] is not None:
                ip_cfg["enabled"] = bool(updates["enabled"])
            if "allow_all" in updates and updates["allow_all"] is not None:
                ip_cfg["allow_all"] = bool(updates["allow_all"])
            if "allowed_pairs" in updates and updates["allowed_pairs"] is not None:
                ip_cfg["allowed_pairs"] = [
                    [str(p[0]), str(p[1])]
                    for p in updates["allowed_pairs"]
                    if isinstance(p, (list, tuple)) and len(p) == 2
                ]
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(ip_cfg))

    def get_speedtest(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state.setdefault("speedtest", self._default_speedtest())))

    def update_speedtest(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            st = self._state.setdefault("speedtest", self._default_speedtest())
            for bf in ("enabled", "test_hub_to_hub", "test_hub_to_spoke"):
                if bf in updates and updates[bf] is not None:
                    st[bf] = bool(updates[bf])
            if "interval_minutes" in updates and updates["interval_minutes"] is not None:
                iv = int(updates["interval_minutes"])
                if not (5 <= iv <= 1440):
                    raise StateError("interval_minutes must be between 5 and 1440.")
                st["interval_minutes"] = iv
            if "payload_mb" in updates and updates["payload_mb"] is not None:
                mb = int(updates["payload_mb"])
                if not (1 <= mb <= 32):
                    raise StateError("payload_mb must be between 1 and 32 MB.")
                st["payload_mb"] = mb
            if "retention_limit" in updates and updates["retention_limit"] is not None:
                ret = int(updates["retention_limit"])
                if not (20 <= ret <= 2000):
                    raise StateError("retention_limit must be between 20 and 2000.")
                st["retention_limit"] = ret
            self._bump_revision()
            self._save()
            return json.loads(json.dumps(st))

    def delete_sso_user(self, user_id: str) -> bool:
        with self._lock:
            users = self._state["sso"]["users"]
            if len(users) <= 1:
                raise StateError("Der letzte verbleibende Benutzer kann nicht gelöscht werden.")
            before = len(users)
            self._state["sso"]["users"] = [u for u in users if u["id"] != user_id]
            if len(self._state["sso"]["users"]) == before:
                return False
            self._bump_revision()
            self._save()
            return True

    def import_bundle(
        self,
        bundle: dict[str, Any],
        include_hub: bool = True,
        include_spokes: bool = True,
        include_openvpn: bool = True,
        include_softether: bool = True,
        include_sso: bool = True,
    ) -> dict[str, Any]:
        """Validate and import a full or partial Retkerno Hub JSON configuration bundle."""
        with self._lock:
            if not isinstance(bundle, dict):
                raise StateError("Ungültiges Konfigurationsformat (JSON-Objekt erwartet).")

            imported_sections: list[str] = []

            if include_hub and isinstance(bundle.get("hub"), dict):
                inc_hub = bundle["hub"]
                for key in (
                    "interface",
                    "public_endpoint",
                    "failover_endpoint",
                    "failover_endpoints",
                    "listen_port",
                    "tunnel_cidr_v4",
                    "tunnel_ip_v4",
                    "tunnel_cidr_v6",
                    "tunnel_ip_v6",
                    "private_key",
                    "public_key",
                    "mtu",
                    "dns",
                ):
                    if key in inc_hub and inc_hub[key] is not None:
                        self._state["hub"][key] = inc_hub[key]
                # Validate CIDRs
                ipaddress.IPv4Network(self._state["hub"]["tunnel_cidr_v4"], strict=False)
                ipaddress.IPv6Network(self._state["hub"]["tunnel_cidr_v6"], strict=False)
                imported_sections.append("hub")

            if include_spokes and isinstance(bundle.get("spokes"), list):
                # Validate each spoke before replacing
                old_spokes = self._state["spokes"]
                self._state["spokes"] = []
                try:
                    for raw_s in bundle["spokes"]:
                        if not isinstance(raw_s, dict) or not raw_s.get("name"):
                            raise StateError("Ungültiger Spoke-Eintrag im Import.")
                        lan_subnets = self._validate_subnets(raw_s.get("lan_subnets") or [])
                        ip_v4 = self._allocate_tunnel_ip_v4(raw_s.get("tunnel_ip_v4") or raw_s.get("tunnel_ip"))
                        ip_v6 = self._allocate_tunnel_ip_v6(raw_s.get("tunnel_ip_v6"))
                        priv = raw_s.get("private_key")
                        pub = raw_s.get("public_key")
                        if not (priv and pub):
                            priv, pub = self.keypair_fn()
                        self._state["spokes"].append(
                            {
                                "id": raw_s.get("id") or uuid.uuid4().hex[:10],
                                "name": raw_s["name"].strip(),
                                "description": (raw_s.get("description") or "").strip(),
                                "tunnel_ip_v4": ip_v4,
                                "tunnel_ip_v6": ip_v6,
                                "lan_subnets": lan_subnets,
                                "private_key": priv,
                                "public_key": pub,
                                "preshared_key": raw_s.get("preshared_key") or self.psk_fn(),
                                "enabled": bool(raw_s.get("enabled", True)),
                                "route_to_all": bool(raw_s.get("route_to_all", True)),
                                "allowed_spokes": list(raw_s.get("allowed_spokes") or []),
                                "nat_masquerade": bool(raw_s.get("nat_masquerade", False)),
                                "lan_interface": (raw_s.get("lan_interface") or "eth0").strip() or "eth0",
                                "persistent_keepalive": int(raw_s.get("persistent_keepalive", 15)),
                                "created_at": raw_s.get("created_at") or datetime.now(timezone.utc).isoformat(),
                            }
                        )
                except Exception:
                    self._state["spokes"] = old_spokes
                    raise
                imported_sections.append("spokes")
                if isinstance(bundle.get("direct_links"), list):
                    valid_ids = {s["id"] for s in self._state["spokes"]}
                    self._state["direct_links"] = [
                        dl for dl in bundle["direct_links"]
                        if isinstance(dl, dict)
                        and dl.get("spoke_a_id") in valid_ids
                        and dl.get("spoke_b_id") in valid_ids
                        and dl.get("spoke_a_id") != dl.get("spoke_b_id")
                    ]
                    imported_sections.append("direct_links")

            gws = bundle.get("gateways") if isinstance(bundle.get("gateways"), dict) else {}
            ovpn_src = gws.get("openvpn") if isinstance(gws.get("openvpn"), dict) else bundle.get("openvpn")
            if include_openvpn and isinstance(ovpn_src, dict):
                ovpn = self._state["gateways"]["openvpn"]
                for k in ("enabled", "port", "protocol", "subnet_v4", "subnet_v6"):
                    if k in ovpn_src and ovpn_src[k] is not None:
                        ovpn[k] = ovpn_src[k]
                ipaddress.IPv4Network(ovpn["subnet_v4"], strict=False)
                ipaddress.IPv6Network(ovpn["subnet_v6"], strict=False)
                if isinstance(ovpn_src.get("clients"), list):
                    ovpn["clients"] = [
                        {
                            "id": c.get("id") or uuid.uuid4().hex[:8],
                            "name": str(c["name"]).strip(),
                            "created_at": c.get("created_at") or datetime.now(timezone.utc).isoformat(),
                        }
                        for c in ovpn_src["clients"]
                        if isinstance(c, dict) and c.get("name")
                    ]
                imported_sections.append("openvpn")

            se_src = gws.get("softether") if isinstance(gws.get("softether"), dict) else bundle.get("softether")
            if include_softether and isinstance(se_src, dict):
                se = self._state["gateways"]["softether"]
                for k in (
                    "enabled",
                    "port",
                    "virtual_hub",
                    "subnet_v4",
                    "subnet_v6",
                    "enable_openvpn_clone",
                    "enable_sstp",
                    "enable_l2tp",
                ):
                    if k in se_src and se_src[k] is not None:
                        se[k] = se_src[k]
                ipaddress.IPv4Network(se["subnet_v4"], strict=False)
                ipaddress.IPv6Network(se["subnet_v6"], strict=False)
                if isinstance(se_src.get("users"), list):
                    se["users"] = [
                        {
                            "id": u.get("id") or uuid.uuid4().hex[:8],
                            "username": str(u["username"]).strip(),
                            "password": str(u.get("password") or "ChangeMe2026!"),
                            "created_at": u.get("created_at") or datetime.now(timezone.utc).isoformat(),
                        }
                        for u in se_src["users"]
                        if isinstance(u, dict) and u.get("username")
                    ]
                imported_sections.append("softether")

            if include_sso and isinstance(bundle.get("sso"), dict):
                inc_sso = bundle["sso"]
                sso = self._state["sso"]
                for k in (
                    "enabled",
                    "allow_hub_sso",
                    "allow_spoke_sso",
                    "token_ttl_sec",
                    "signing_key",
                    "hub_webui_urls",
                ):
                    if k in inc_sso and inc_sso[k] is not None:
                        sso[k] = inc_sso[k]
                if isinstance(inc_sso.get("users"), list) and inc_sso["users"]:
                    sso["users"] = inc_sso["users"]
                imported_sections.append("sso")

            if not imported_sections:
                raise StateError("Keine importierbaren Konfigurationsabschnitte im JSON gefunden.")

            self._bump_revision()
            self._save()
            return {"ok": True, "imported_sections": imported_sections, "revision": self._state["revision"]}
