from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from sso_manager import derive_spoke_sso_key
from storage import StateStore


def _run(
    cmd: list[str], stdin_data: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        check=check,
    )


def generate_keypair() -> tuple[str, str]:
    """Generate a WireGuard Curve25519 keypair via `wg`, with safe fallback for unit tests."""
    if shutil.which("wg"):
        priv = _run(["wg", "genkey"]).stdout.strip()
        pub = _run(["wg", "pubkey"], stdin_data=priv + "\n").stdout.strip()
        return priv, pub
    priv = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    pub = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    return priv, pub


def generate_psk() -> str:
    """Generate a 256-bit WireGuard PresharedKey (adds quantum resistance to Curve25519)."""
    if shutil.which("wg"):
        return _run(["wg", "genpsk"]).stdout.strip()
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def spokes_can_communicate(spoke_a: dict[str, Any], spoke_b: dict[str, Any]) -> bool:
    if not spoke_a.get("enabled") or not spoke_b.get("enabled"):
        return False
    if spoke_a["id"] == spoke_b["id"]:
        return False
    fg_a = (spoke_a.get("failover_group") or "").strip().lower()
    fg_b = (spoke_b.get("failover_group") or "").strip().lower()
    if fg_a and fg_a == fg_b:
        return False
    a_allows_b = spoke_a.get("route_to_all", True) or spoke_b["id"] in spoke_a.get(
        "allowed_spokes", []
    )
    b_allows_a = spoke_b.get("route_to_all", True) or spoke_a["id"] in spoke_b.get(
        "allowed_spokes", []
    )
    return a_allows_b and b_allows_a


def elect_spoke_failover_winners(
    state: dict[str, Any], online_spoke_ids: set[str] | None = None
) -> dict[str, str]:
    """
    For each Spoke A/B Failover Group, elect the single ACTIVE Spoke that owns the shared Site LAN subnets.
    - Respects manual pin (`spoke_failover_pins`) if the pinned member is enabled & online (or no member is online).
    - Otherwise picks highest `failover_priority` among online members (tie-break: role 'A' before 'B').
    - Falls back to highest `failover_priority` enabled member if none are online yet.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for s in state.get("spokes", []):
        if not s.get("enabled", True):
            continue
        grp = (s.get("failover_group") or "").strip().lower()
        if grp:
            groups.setdefault(grp, []).append(s)

    pins = state.get("spoke_failover_pins") or {}
    online = online_spoke_ids if online_spoke_ids is not None else set()
    winners: dict[str, str] = {}

    def _rank(sp: dict[str, Any]) -> tuple[int, int, str]:
        prio = int(sp.get("failover_priority", 100 if sp.get("failover_role") == "A" else 90))
        role_bonus = 1 if (sp.get("failover_role") or "").upper() == "A" else 0
        return (-prio, -role_bonus, sp["id"])

    for grp, members in groups.items():
        online_members = [m for m in members if m["id"] in online]
        pinned_id = pins.get(grp)
        if pinned_id:
            pinned_online = next((m for m in online_members if m["id"] == pinned_id), None)
            if pinned_online:
                winners[grp] = pinned_online["id"]
                continue
            if not online_members:
                pinned_any = next((m for m in members if m["id"] == pinned_id), None)
                if pinned_any:
                    winners[grp] = pinned_any["id"]
                    continue
        pool = online_members if online_members else members
        pool.sort(key=_rank)
        winners[grp] = pool[0]["id"]
    return winners


def split_subnets_by_family(cidrs: list[str]) -> tuple[list[str], list[str]]:
    v4: list[str] = []
    v6: list[str] = []
    for c in cidrs:
        net = ipaddress.ip_network(c, strict=False)
        if net.version == 4:
            v4.append(str(net))
        else:
            v6.append(str(net))
    return v4, v6


def compute_link_metric(
    status: str, rx_mbps: float, tx_mbps: float, rtt_ms: float | None = None
) -> dict[str, Any]:
    """
    Calculate a composite routing metric (lower = better, OSPF/EIGRP-style)
    and a 0-100 link quality score from measured throughput & RTT.
    """
    if status == "offline":
        return {"metric": 999, "quality": 0, "tier": "DOWN"}
    total_mbps = max(0.0, rx_mbps + tx_mbps)
    eff_rtt = rtt_ms if rtt_ms is not None else (12.0 if status == "online" else 120.0)
    bw_cost = 100.0 / (total_mbps + 10.0)
    stale_penalty = 80.0 if status == "stale" else 0.0
    metric = int(round(10.0 + eff_rtt * 1.5 + bw_cost * 8.0 + stale_penalty))
    quality = max(5, min(100, int(round(100 - (metric - 15) * 0.55))))
    tier = "OPTIMAL" if metric <= 45 else ("DEGRADED" if metric <= 120 else "POOR")
    return {"metric": metric, "quality": quality, "tier": tier}


class WireGuardManager:
    def __init__(self, config_dir: str | Path = "/etc/wireguard") -> None:
        self.config_dir = Path(config_dir)
        self.live_mode = False
        self.interface_active = False
        self.last_error: str | None = None
        self._prev_samples: dict[str, tuple[float, int, int]] = {}
        self._rtt_cache: dict[str, tuple[float, float | None]] = {}

    @staticmethod
    def parse_ping_rtt_ms(output: str) -> float | None:
        m = re.search(r"time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms", output, re.I)
        return round(float(m.group(1)), 2) if m else None

    def probe_peer_rtt_ms(self, ip_addr: str | None, ttl_sec: float = 15.0) -> float | None:
        """Measure live ICMP RTT to an online Spoke tunnel IP with a 15s cache."""
        if not ip_addr or not shutil.which("ping"):
            return None
        now = time.time()
        cached = self._rtt_cache.get(ip_addr)
        if cached and (now - cached[0]) < ttl_sec:
            return cached[1]
        res = _run(["ping", "-4", "-c", "1", "-W", "1", ip_addr], check=False)
        rtt = self.parse_ping_rtt_ms(res.stdout) if res.returncode == 0 else None
        self._rtt_cache[ip_addr] = (now, rtt)
        return rtt

    def render_hub_config(
        self,
        state: dict[str, Any],
        stripped: bool = False,
        active_failover_winners: dict[str, str] | None = None,
    ) -> str:
        hub = state["hub"]
        net_v4 = ipaddress.IPv4Network(hub["tunnel_cidr_v4"], strict=False)
        net_v6 = ipaddress.IPv6Network(hub["tunnel_cidr_v6"], strict=False)
        winners = (
            active_failover_winners
            if active_failover_winners is not None
            else elect_spoke_failover_winners(state)
        )

        lines = ["[Interface]"]
        if not stripped:
            lines.append(
                f"Address = {hub['tunnel_ip_v4']}/{net_v4.prefixlen}, "
                f"{hub['tunnel_ip_v6']}/{net_v6.prefixlen}"
            )
            lines.append(f"MTU = {hub.get('mtu', 1420)}")
        lines.append(f"ListenPort = {hub['listen_port']}")
        lines.append(f"PrivateKey = {hub['private_key']}")
        lines.append("")

        for spoke in state["spokes"]:
            if not spoke.get("enabled", True):
                continue
            grp = (spoke.get("failover_group") or "").strip().lower()
            owns_lan = (not grp) or (winners.get(grp) == spoke["id"])
            allowed = [
                f"{spoke['tunnel_ip_v4']}/32",
                f"{spoke['tunnel_ip_v6']}/128",
            ]
            if owns_lan:
                allowed.extend(spoke.get("lan_subnets", []))
            if not stripped:
                role_note = f" [{grp}:{spoke.get('failover_role') or 'A/B'} {'ACTIVE' if owns_lan else 'STANDBY'}]" if grp else ""
                lines.append(f"# Spoke: {spoke['name']} ({spoke['id']}){role_note}")
            lines.append("[Peer]")
            lines.append(f"PublicKey = {spoke['public_key']}")
            if spoke.get("preshared_key"):
                lines.append(f"PresharedKey = {spoke['preshared_key']}")
            lines.append(f"AllowedIPs = {', '.join(allowed)}")
            lines.append("")

        for cli in state.get("roaming_clients", []):
            if not cli.get("enabled", True) or StateStore.is_client_expired(cli):
                continue
            if not stripped:
                lines.append(f"# Roaming Client: {cli['name']} ({cli['id']})")
            lines.append("[Peer]")
            lines.append(f"PublicKey = {cli['public_key']}")
            if cli.get("preshared_key"):
                lines.append(f"PresharedKey = {cli['preshared_key']}")
            lines.append(f"AllowedIPs = {cli['tunnel_ip_v4']}/32, {cli['tunnel_ip_v6']}/128")
            lines.append("")

        return "\n".join(lines)

    def render_roaming_client_configs(
        self, state: dict[str, Any], client: dict[str, Any]
    ) -> dict[str, Any]:
        """Render Primary + Backup Hub WireGuard configs for a Roaming Client (for QR codes & .conf)."""
        hub = state["hub"]
        rd = state.get("roaming_defaults") or {}
        priv = client.get("private_key")
        if not priv:
            return {"key_reset_done": True, "profiles": []}

        # AllowedIPs: full tunnel (0.0.0.0/0, ::/0) or split tunnel (Hub + resource_rules / Spoke LANs)
        if client.get("tunnel_mode") == "full":
            allowed_ips = ["0.0.0.0/0", "::/0"]
        else:
            allowed_ips = [hub["tunnel_cidr_v4"], hub["tunnel_cidr_v6"]]
            rules = client.get("resource_rules") or []
            if rules:
                for r in rules:
                    if r.get("cidr") and r["cidr"] not in allowed_ips:
                        allowed_ips.append(r["cidr"])
            else:
                for sp in state.get("spokes", []):
                    if not sp.get("enabled", True):
                        continue
                    for c in sp.get("lan_subnets", []):
                        if c not in allowed_ips:
                            allowed_ips.append(c)

        dns_raw = (client.get("dns") or rd.get("default_dns") or hub.get("dns") or "").strip()
        search_raw = (client.get("search_domains") or rd.get("default_search_domains") or "").strip()
        dns_parts = [x.strip() for x in dns_raw.split(",") if x.strip()]
        if search_raw:
            dns_parts.extend([x.strip() for x in search_raw.split(",") if x.strip()])

        port = hub["listen_port"]
        primary_ep = (client.get("endpoint_override") or "").strip() or f"{hub['public_endpoint']}:{port}"
        if ":" not in primary_ep:
            primary_ep = f"{primary_ep}:{port}"

        failover_eps = hub.get("failover_endpoints") or (
            [hub["failover_endpoint"]] if hub.get("failover_endpoint") else []
        )
        endpoints: list[tuple[str, str]] = [("Primary Hub", primary_ep)]
        for idx, fep in enumerate(failover_eps, start=1):
            ep_fmt = fep if ":" in fep else f"{fep}:{port}"
            if ep_fmt != primary_ep:
                endpoints.append((f"Backup Hub #{idx}", ep_fmt))

        profiles = []
        for label, ep in endpoints:
            lines = [
                f"# VardNet Roaming Client: {client['name']} ({label})",
                "[Interface]",
                f"PrivateKey = {priv}",
                f"Address = {client['tunnel_ip_v4']}/32, {client['tunnel_ip_v6']}/128",
                f"MTU = {hub.get('mtu', 1420)}",
            ]
            if dns_parts:
                lines.append(f"DNS = {', '.join(dns_parts)}")
            lines.extend(
                [
                    "",
                    "[Peer]",
                    f"PublicKey = {hub['public_key']}",
                ]
            )
            if client.get("preshared_key"):
                lines.append(f"PresharedKey = {client['preshared_key']}")
            lines.extend(
                [
                    f"Endpoint = {ep}",
                    f"AllowedIPs = {', '.join(allowed_ips)}",
                    "PersistentKeepalive = 25",
                    "",
                ]
            )
            wg_conf_txt = "\n".join(lines)
            qr_svg = ""
            try:
                import segno
                qr_svg = segno.make(wg_conf_txt).svg_inline(scale=4, border=2, dark="#05080F", light="#FFFFFF")
            except Exception:
                qr_svg = ""
            profiles.append({"label": label, "endpoint": ep, "wg_conf": wg_conf_txt, "qr_svg": qr_svg})

        return {"key_reset_done": False, "profiles": profiles}

    def render_spoke_config(self, state: dict[str, Any], spoke_id: str) -> str:
        hub = state["hub"]
        spokes = state["spokes"]
        spoke = next((s for s in spokes if s["id"] == spoke_id), None)
        if spoke is None:
            raise ValueError(f"Spoke '{spoke_id}' nicht gefunden.")

        net_v4 = ipaddress.IPv4Network(hub["tunnel_cidr_v4"], strict=False)
        net_v6 = ipaddress.IPv6Network(hub["tunnel_cidr_v6"], strict=False)
        lan_iface = spoke.get("lan_interface") or "eth0"

        # AllowedIPs: Hub IPv4 + IPv6 tunnel subnets + peer spoke LANs + enabled OpenVPN/SoftEther pools
        allowed_ips: list[str] = [hub["tunnel_cidr_v4"], hub["tunnel_cidr_v6"]]
        gateways = state.get("gateways") or {}
        for gw_key in ("openvpn", "softether"):
            gw = gateways.get(gw_key) or {}
            if gw.get("enabled"):
                for cidr in (gw.get("subnet_v4"), gw.get("subnet_v6")):
                    if cidr and cidr not in allowed_ips:
                        allowed_ips.append(cidr)
        protocols = state.get("protocols") or {}
        for p_key in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
            p_cfg = protocols.get(p_key) or {}
            if p_cfg.get("enabled"):
                for cidr in (p_cfg.get("subnet_v4"), p_cfg.get("subnet_v6")):
                    if cidr and cidr not in allowed_ips:
                        allowed_ips.append(cidr)
        for peer in spokes:
            if spokes_can_communicate(spoke, peer):
                for cidr in peer.get("lan_subnets", []):
                    if cidr not in allowed_ips:
                        allowed_ips.append(cidr)

        lines = [
            f"# WireGuard Dual-Stack Spoke Configuration: {spoke['name']}",
            f"# Local LAN Subnets (IPv4 + IPv6 ULA/GUA): {', '.join(spoke.get('lan_subnets') or ['(keine)'])}",
        ]
        failover_eps = hub.get("failover_endpoints") or (
            [hub["failover_endpoint"]] if hub.get("failover_endpoint") else []
        )
        for idx, fep in enumerate(failover_eps, start=1):
            ep_fmt = fep if ":" in fep else f"{fep}:{hub['listen_port']}"
            lines.append(f"# Failover Hub #{idx} Endpoint: {ep_fmt}")
        lines.extend(
            [
                "[Interface]",
                f"Address = {spoke['tunnel_ip_v4']}/{net_v4.prefixlen}, {spoke['tunnel_ip_v6']}/{net_v6.prefixlen}",
                f"PrivateKey = {spoke['private_key']}",
                f"MTU = {hub.get('mtu', 1420)}",
            ]
        )
        if hub.get("dns"):
            lines.append(f"DNS = {hub['dns']}")

        # Dual-stack IPv4 + IPv6 (ULA & GUA) forwarding rules on the Spoke
        post_up = [
            "sysctl -w net.ipv4.ip_forward=1",
            "sysctl -w net.ipv6.conf.all.forwarding=1",
            f"iptables -A FORWARD -i %i -o {lan_iface} -j ACCEPT",
            f"iptables -A FORWARD -i {lan_iface} -o %i -j ACCEPT",
            f"ip6tables -A FORWARD -i %i -o {lan_iface} -j ACCEPT",
            f"ip6tables -A FORWARD -i {lan_iface} -o %i -j ACCEPT",
        ]
        post_down = [
            f"iptables -D FORWARD -i %i -o {lan_iface} -j ACCEPT",
            f"iptables -D FORWARD -i {lan_iface} -o %i -j ACCEPT",
            f"ip6tables -D FORWARD -i %i -o {lan_iface} -j ACCEPT",
            f"ip6tables -D FORWARD -i {lan_iface} -o %i -j ACCEPT",
        ]
        if spoke.get("nat_masquerade"):
            # Only masquerade IPv4 when explicitly requested; IPv6 ULA/GUA stays pure routed
            post_up.append(f"iptables -t nat -A POSTROUTING -o {lan_iface} -j MASQUERADE")
            post_down.append(f"iptables -t nat -D POSTROUTING -o {lan_iface} -j MASQUERADE")

        lines.append(f"PostUp = {'; '.join(post_up)}")
        lines.append(f"PostDown = {'; '.join(post_down)}")
        lines.append("")
        lines.extend(
            [
                "[Peer]",
                f"# Primary Hub ({hub['public_endpoint']})",
                f"PublicKey = {hub['public_key']}",
                f"PresharedKey = {spoke['preshared_key']}",
                f"Endpoint = {hub['public_endpoint']}:{hub['listen_port']}",
                f"AllowedIPs = {', '.join(allowed_ips)}",
                f"PersistentKeepalive = {spoke.get('persistent_keepalive', 25)}",
                "",
            ]
        )
        return "\n".join(lines)

    def render_spoke_bundle(self, state: dict[str, Any], spoke_id: str) -> dict[str, Any]:
        """Structured JSON bundle consumed by the Ubuntu 26.04 Spoke Web UI / Failover Watchdog."""
        hub = state["hub"]
        spoke = next((s for s in state["spokes"] if s["id"] == spoke_id), None)
        if spoke is None:
            raise ValueError(f"Spoke '{spoke_id}' nicht gefunden.")

        endpoints = [f"{hub['public_endpoint']}:{hub['listen_port']}"]
        failover_eps = hub.get("failover_endpoints") or (
            [hub["failover_endpoint"]] if hub.get("failover_endpoint") else []
        )
        for fep in failover_eps:
            ep_fmt = fep if ":" in fep else f"{fep}:{hub['listen_port']}"
            if ep_fmt not in endpoints:
                endpoints.append(ep_fmt)

        sso = state.get("sso") or {}
        signing_key = sso.get("signing_key") or ""
        spoke_sso_key = derive_spoke_sso_key(signing_key, spoke["id"]) if signing_key else ""
        hub_urls = sso.get("hub_webui_urls") or {}
        primary_hub_url = next(iter(hub_urls.values()), f"https://{hub['public_endpoint']}:8443")

        spokes_by_id = {s["id"]: s for s in state.get("spokes", [])}
        spoke_direct_links: list[dict[str, Any]] = []
        for dl in state.get("direct_links", []):
            if dl.get("spoke_a_id") == spoke["id"]:
                partner = spokes_by_id.get(dl.get("spoke_b_id", ""))
                if not partner:
                    continue
                spoke_direct_links.append(
                    {
                        "id": dl["id"],
                        "name": dl["name"],
                        "site_label": dl.get("site_label", ""),
                        "enabled": bool(dl.get("enabled", True)),
                        "failover_via_hub": bool(dl.get("failover_via_hub", True)),
                        "listen_port": int(dl.get("listen_port", 51822)),
                        "metric_direct": int(dl.get("metric_direct", 50)),
                        "metric_hub_failover": int(dl.get("metric_hub_failover", 200)),
                        "local_direct_ip_v4": dl["direct_ip_a_v4"],
                        "local_direct_ip_v6": dl["direct_ip_a_v6"],
                        "partner_direct_ip_v4": dl["direct_ip_b_v4"],
                        "partner_direct_ip_v6": dl["direct_ip_b_v6"],
                        "partner_spoke_id": partner["id"],
                        "partner_spoke_name": partner["name"],
                        "partner_public_key": partner["public_key"],
                        "partner_endpoint": dl["endpoint_b"],
                        "psk": dl["psk"],
                        "partner_lan_subnets": list(partner.get("lan_subnets", [])),
                    }
                )
            elif dl.get("spoke_b_id") == spoke["id"]:
                partner = spokes_by_id.get(dl.get("spoke_a_id", ""))
                if not partner:
                    continue
                spoke_direct_links.append(
                    {
                        "id": dl["id"],
                        "name": dl["name"],
                        "site_label": dl.get("site_label", ""),
                        "enabled": bool(dl.get("enabled", True)),
                        "failover_via_hub": bool(dl.get("failover_via_hub", True)),
                        "listen_port": int(dl.get("listen_port", 51822)),
                        "metric_direct": int(dl.get("metric_direct", 50)),
                        "metric_hub_failover": int(dl.get("metric_hub_failover", 200)),
                        "local_direct_ip_v4": dl["direct_ip_b_v4"],
                        "local_direct_ip_v6": dl["direct_ip_b_v6"],
                        "partner_direct_ip_v4": dl["direct_ip_a_v4"],
                        "partner_direct_ip_v6": dl["direct_ip_a_v6"],
                        "partner_spoke_id": partner["id"],
                        "partner_spoke_name": partner["name"],
                        "partner_public_key": partner["public_key"],
                        "partner_endpoint": dl["endpoint_a"],
                        "psk": dl["psk"],
                        "partner_lan_subnets": list(partner.get("lan_subnets", [])),
                    }
                )

        return {
            "spoke_id": spoke["id"],
            "spoke_name": spoke["name"],
            "tunnel_ip_v4": spoke["tunnel_ip_v4"],
            "tunnel_ip_v6": spoke["tunnel_ip_v6"],
            "hub_tunnel_ip_v4": hub["tunnel_ip_v4"],
            "hub_tunnel_ip_v6": hub["tunnel_ip_v6"],
            "hub_public_key": hub["public_key"],
            "hub_endpoints": endpoints,
            "lan_subnets": spoke.get("lan_subnets", []),
            "lan_interface": spoke.get("lan_interface") or "eth0",
            "nat_masquerade": bool(spoke.get("nat_masquerade", False)),
            "failover_group": spoke.get("failover_group") or "",
            "failover_role": spoke.get("failover_role") or "",
            "failover_priority": int(spoke.get("failover_priority", 100)),
            "direct_links": spoke_direct_links,
            "sso": {
                "enabled": bool(sso.get("enabled", True) and sso.get("allow_spoke_sso", True)),
                "hub_url": primary_hub_url,
                "spoke_id": spoke["id"],
                "shared_key": spoke_sso_key,
            },
            "wg_conf": self.render_spoke_config(state, spoke_id),
        }

    def render_spoke_compose(self, state: dict[str, Any], spoke_id: str) -> str:
        spoke = next((s for s in state["spokes"] if s["id"] == spoke_id), None)
        if spoke is None:
            raise ValueError(f"Spoke '{spoke_id}' nicht gefunden.")
        hub = state["hub"]
        safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in spoke["name"].lower())
        failover_eps = hub.get("failover_endpoints") or (
            [hub["failover_endpoint"]] if hub.get("failover_endpoint") else []
        )
        all_eps = [f"{hub['public_endpoint']}:{hub['listen_port']}"] + [
            (fep if ":" in fep else f"{fep}:{hub['listen_port']}") for fep in failover_eps
        ]
        all_eps_csv = ",".join(all_eps)
        return f"""services:
  wg-spoke-{safe_name}:
    image: wg-hub-spoke-pqc-spoke:latest
    container_name: wg-spoke-{safe_name}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=0
      - net.ipv6.conf.all.forwarding=1
      - net.ipv6.conf.default.forwarding=1
    environment:
      - SPOKE_NAME={spoke['name']}
      - SPOKE_ADMIN_PASSWORD=ChangeMeSpoke2026!
      - PQC_MODE=pqc-full
      - PQC_CERT_ALGO=ecdsa-p384
      - LAN_INTERFACE={spoke.get('lan_interface') or 'eth0'}
      - ENABLE_NAT={'true' if spoke.get('nat_masquerade') else 'false'}
      - HUB_ENDPOINTS={all_eps_csv}
      - HUB_PROBE_IP_V4={hub['tunnel_ip_v4']}
      - HUB_PROBE_IP_V6={hub['tunnel_ip_v6']}
    ports:
      - "8444:8444"
    volumes:
      - ./wg0.conf:/data/wg0.conf
      - ./spoke-data:/data
    network_mode: host
"""

    def bring_down_interface(self, iface: str = "wg0") -> None:
        """Used when a Standby Hub steps down so it does not compete with Active Primary."""
        if not shutil.which("ip"):
            self.interface_active = False
            return
        _run(["ip", "link", "set", "down", "dev", iface], check=False)
        self.interface_active = False

    def apply_state(
        self,
        state: dict[str, Any],
        previous_routes_v4: list[str],
        previous_routes_v6: list[str],
        activate_interface: bool = True,
        remote_transit_map: dict[str, dict[str, str]] | None = None,
        active_failover_winners: dict[str, str] | None = None,
    ) -> tuple[list[str], list[str]]:
        """Write dual-stack wg0.conf and apply live interface, IPv4+IPv6 routes, and iptables/ip6tables."""
        hub = state["hub"]
        iface = hub.get("interface", "wg0")
        net_v4 = ipaddress.IPv4Network(hub["tunnel_cidr_v4"], strict=False)
        net_v6 = ipaddress.IPv6Network(hub["tunnel_cidr_v6"], strict=False)
        winners = (
            active_failover_winners
            if active_failover_winners is not None
            else elect_spoke_failover_winners(state)
        )

        self.config_dir.mkdir(parents=True, exist_ok=True)
        full_conf_path = self.config_dir / f"{iface}.conf"
        stripped_conf_path = self.config_dir / f"{iface}-stripped.conf"

        full_conf_path.write_text(
            self.render_hub_config(state, stripped=False, active_failover_winners=winners),
            encoding="utf-8",
        )
        stripped_conf_path.write_text(
            self.render_hub_config(state, stripped=True, active_failover_winners=winners),
            encoding="utf-8",
        )
        try:
            os.chmod(full_conf_path, 0o600)
            os.chmod(stripped_conf_path, 0o600)
        except OSError:
            pass

        # Export spoke configs & bundles to shared /data/spoke-configs for demo/automation
        if os.getenv("EXPORT_SPOKE_CONFIGS", "true").lower() == "true":
            export_dir = Path(os.getenv("SPOKE_EXPORT_DIR", "/data/spoke-configs"))
            export_dir.mkdir(parents=True, exist_ok=True)
            for spoke in state["spokes"]:
                safe = "".join(
                    c if c.isalnum() or c in "-_" else "-" for c in spoke["name"].lower()
                )
                cfg_file = export_dir / f"{safe}.conf"
                cfg_file.write_text(
                    self.render_spoke_config(state, spoke["id"]), encoding="utf-8"
                )
                bundle_file = export_dir / f"{safe}.json"
                bundle_file.write_text(
                    json.dumps(self.render_spoke_bundle(state, spoke["id"]), indent=2),
                    encoding="utf-8",
                )
                try:
                    os.chmod(cfg_file, 0o600)
                    os.chmod(bundle_file, 0o600)
                except OSError:
                    pass

        desired_v4: list[str] = []
        desired_v6: list[str] = []
        for spoke in state["spokes"]:
            if spoke.get("enabled", True):
                s_v4, s_v6 = split_subnets_by_family(spoke.get("lan_subnets", []))
                desired_v4.extend(s_v4)
                desired_v6.extend(s_v6)

        if not (shutil.which("wg") and shutil.which("ip") and shutil.which("iptables")):
            self.live_mode = False
            self.interface_active = False
            self.last_error = "WireGuard/iproute2/iptables nicht gefunden (Simulationsmodus)."
            return desired_v4, desired_v6

        if not activate_interface:
            self.bring_down_interface(iface)
            self.live_mode = True
            self.last_error = None
            return desired_v4, desired_v6

        try:
            # 1. Ensure WireGuard interface exists
            link_check = _run(["ip", "link", "show", "dev", iface], check=False)
            if link_check.returncode != 0:
                _run(["ip", "link", "add", "dev", iface, "type", "wireguard"])

            _run(
                [
                    "ip",
                    "-4",
                    "address",
                    "replace",
                    f"{hub['tunnel_ip_v4']}/{net_v4.prefixlen}",
                    "dev",
                    iface,
                ]
            )
            _run(
                [
                    "ip",
                    "-6",
                    "address",
                    "replace",
                    f"{hub['tunnel_ip_v6']}/{net_v6.prefixlen}",
                    "dev",
                    iface,
                ]
            )
            _run(["ip", "link", "set", "mtu", str(hub.get("mtu", 1420)), "dev", iface])

            # 2. Apply peers zero-downtime via syncconf
            _run(["wg", "syncconf", iface, str(stripped_conf_path)])
            _run(["ip", "link", "set", "up", "dev", iface])

            # 3. Sync IPv4 & IPv6 kernel routes (local wg0 OR Active/Active transit via wg-ha)
            ha_iface = os.getenv("HA_WG_INTERFACE", "wg-ha")
            transit = remote_transit_map or {}
            for route in set(previous_routes_v4) - set(desired_v4):
                _run(["ip", "-4", "route", "del", route], check=False)
            for route in set(previous_routes_v6) - set(desired_v6):
                _run(["ip", "-6", "route", "del", route], check=False)

            for spoke in state["spokes"]:
                if not spoke.get("enabled", True):
                    continue
                grp = (spoke.get("failover_group") or "").strip().lower()
                if grp and winners.get(grp) != spoke["id"]:
                    continue
                s_v4, s_v6 = split_subnets_by_family(spoke.get("lan_subnets", []))
                hop = transit.get(spoke["id"])
                if hop and hop.get("via_v4"):
                    # Active/Active Cross-Hub Transit over wg-ha!
                    for route in [f"{spoke['tunnel_ip_v4']}/32"] + s_v4:
                        _run(["ip", "-4", "route", "replace", route, "via", hop["via_v4"], "dev", ha_iface], check=False)
                    if hop.get("via_v6"):
                        for route in [f"{spoke['tunnel_ip_v6']}/128"] + s_v6:
                            _run(["ip", "-6", "route", "replace", route, "via", hop["via_v6"], "dev", ha_iface], check=False)
                else:
                    _run(["ip", "-4", "route", "del", f"{spoke['tunnel_ip_v4']}/32", "dev", ha_iface], check=False)
                    _run(["ip", "-6", "route", "del", f"{spoke['tunnel_ip_v6']}/128", "dev", ha_iface], check=False)
                    for route in s_v4:
                        _run(["ip", "-4", "route", "replace", route, "dev", iface])
                    for route in s_v6:
                        _run(["ip", "-6", "route", "replace", route, "dev", iface])

            # 4. Allow Active/Active wg0 <-> wg-ha forwarding
            for tool in ("iptables", "ip6tables"):
                if not shutil.which(tool):
                    continue
                for rule in (
                    ["-i", iface, "-o", ha_iface, "-j", "ACCEPT"],
                    ["-i", ha_iface, "-o", iface, "-j", "ACCEPT"],
                ):
                    if _run([tool, "-C", "FORWARD"] + rule, check=False).returncode != 0:
                        _run([tool, "-I", "FORWARD", "1"] + rule, check=False)

            # 5. Sync iptables (IPv4) & ip6tables (IPv6 ULA + GUA) forwarding matrices
            self._sync_firewall(state, iface, family=4)
            if shutil.which("ip6tables"):
                self._sync_firewall(state, iface, family=6)

            self.live_mode = True
            self.interface_active = True
            self.last_error = None
        except subprocess.CalledProcessError as exc:
            self.live_mode = False
            self.interface_active = False
            self.last_error = (exc.stderr or exc.stdout or str(exc)).strip()

        return desired_v4, desired_v6

    def _sync_firewall(self, state: dict[str, Any], iface: str, family: int) -> None:
        tool = "iptables" if family == 4 else "ip6tables"
        chain = "WG_SPOKE_FWD" if family == 4 else "WG_SPOKE_FWD6"

        _run([tool, "-N", chain], check=False)
        check_jump = _run(
            [tool, "-C", "FORWARD", "-i", iface, "-o", iface, "-j", chain],
            check=False,
        )
        if check_jump.returncode != 0:
            _run([tool, "-I", "FORWARD", "1", "-i", iface, "-o", iface, "-j", chain])

        _run([tool, "-F", chain])
        _run(
            [
                tool,
                "-A",
                chain,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ]
        )

        spokes = [s for s in state["spokes"] if s.get("enabled", True)]
        for i, spoke_a in enumerate(spokes):
            v4_a, v6_a = split_subnets_by_family(spoke_a.get("lan_subnets", []))
            srcs_a = (
                [f"{spoke_a['tunnel_ip_v4']}/32"] + v4_a
                if family == 4
                else [f"{spoke_a['tunnel_ip_v6']}/128"] + v6_a
            )
            for spoke_b in spokes[i + 1 :]:
                if not spokes_can_communicate(spoke_a, spoke_b):
                    continue
                v4_b, v6_b = split_subnets_by_family(spoke_b.get("lan_subnets", []))
                srcs_b = (
                    [f"{spoke_b['tunnel_ip_v4']}/32"] + v4_b
                    if family == 4
                    else [f"{spoke_b['tunnel_ip_v6']}/128"] + v6_b
                )
                for net_a in srcs_a:
                    for net_b in srcs_b:
                        _run([tool, "-A", chain, "-s", net_a, "-d", net_b, "-j", "ACCEPT"])
                        _run([tool, "-A", chain, "-s", net_b, "-d", net_a, "-j", "ACCEPT"])

        # Roaming Clients: Zero-Trust L3/L4 resource policies, client isolation & full-tunnel Hub WAN exit
        rd = state.get("roaming_defaults") or {}
        global_iso = bool(rd.get("client_isolation", True))
        active_clients = [
            c for c in state.get("roaming_clients", [])
            if c.get("enabled", True) and not StateStore.is_client_expired(c)
        ]
        all_spoke_nets = []
        for sp in spokes:
            v4s, v6s = split_subnets_by_family(sp.get("lan_subnets", []))
            all_spoke_nets.extend(v4s if family == 4 else v6s)

        for cli in active_clients:
            src_ip = f"{cli['tunnel_ip_v4']}/32" if family == 4 else f"{cli['tunnel_ip_v6']}/128"
            rules = cli.get("resource_rules") or []
            if rules:
                for r in rules:
                    try:
                        net = ipaddress.ip_network(r["cidr"], strict=False)
                    except ValueError:
                        continue
                    if (family == 4 and net.version != 4) or (family == 6 and net.version != 6):
                        continue
                    proto = r.get("proto", "any")
                    ports = (r.get("ports") or "").strip()
                    cmd = [tool, "-A", chain, "-s", src_ip, "-d", str(net)]
                    if proto in ("tcp", "udp"):
                        cmd.extend(["-p", proto])
                        if ports:
                            cmd.extend(["-m", "multiport", "--dports", ports])
                    elif proto == "icmp":
                        cmd.extend(["-p", "icmp" if family == 4 else "icmpv6"])
                    cmd.extend(["-j", "ACCEPT"])
                    _run(cmd, check=False)
            else:
                for dnet in all_spoke_nets:
                    _run([tool, "-A", chain, "-s", src_ip, "-d", dnet, "-j", "ACCEPT"], check=False)

            # Client-to-client isolation (allow only if explicitly permitted for both clients)
            if not global_iso or cli.get("allow_client_to_client"):
                for other in active_clients:
                    if other["id"] == cli["id"]:
                        continue
                    if not global_iso or (cli.get("allow_client_to_client") and other.get("allow_client_to_client")):
                        dst_ip = f"{other['tunnel_ip_v4']}/32" if family == 4 else f"{other['tunnel_ip_v6']}/128"
                        _run([tool, "-A", chain, "-s", src_ip, "-d", dst_ip, "-j", "ACCEPT"], check=False)

            # Full-tunnel Hub WAN exit NAT (IPv4) + forwarding
            if cli.get("tunnel_mode") == "full" and cli.get("exit_mode", "hub-wan") == "hub-wan":
                if _run([tool, "-C", "FORWARD", "-i", iface, "-o", "eth0", "-s", src_ip, "-j", "ACCEPT"], check=False).returncode != 0:
                    _run([tool, "-A", "FORWARD", "-i", iface, "-o", "eth0", "-s", src_ip, "-j", "ACCEPT"], check=False)
                if family == 4:
                    if _run(["iptables", "-t", "nat", "-C", "POSTROUTING", "-s", src_ip, "-o", "eth0", "-j", "MASQUERADE"], check=False).returncode != 0:
                        _run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-s", src_ip, "-o", "eth0", "-j", "MASQUERADE"], check=False)

        _run([tool, "-A", chain, "-j", "DROP"])

    def get_peer_telemetry(
        self, iface: str = "wg0", spoke_ip_by_pubkey: dict[str, str] | None = None
    ) -> dict[str, dict[str, Any]]:
        if not self.live_mode or not self.interface_active or not shutil.which("wg"):
            return {}
        res = _run(["wg", "show", iface, "dump"], check=False)
        if res.returncode != 0:
            return {}

        now_f = time.time()
        now = int(now_f)
        telemetry: dict[str, dict[str, Any]] = {}
        lines = [line for line in res.stdout.splitlines() if line.strip()]
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 8:
                continue
            pub_key = parts[0]
            endpoint = None if parts[2] == "(none)" else parts[2]
            latest_handshake = int(parts[4]) if parts[4].isdigit() else 0
            rx_bytes = int(parts[5]) if parts[5].isdigit() else 0
            tx_bytes = int(parts[6]) if parts[6].isdigit() else 0

            age = (now - latest_handshake) if latest_handshake > 0 else None
            if age is not None and age <= 180:
                status = "online"
            elif age is not None:
                status = "stale"
            else:
                status = "offline"

            # Compute live RX/TX throughput in Mbps from byte deltas
            rx_mbps = 0.0
            tx_mbps = 0.0
            prev = self._prev_samples.get(pub_key)
            if prev is not None:
                dt = now_f - prev[0]
                if dt > 0.2:
                    rx_mbps = round(max(0, rx_bytes - prev[1]) * 8.0 / (dt * 1_000_000), 2)
                    tx_mbps = round(max(0, tx_bytes - prev[2]) * 8.0 / (dt * 1_000_000), 2)
            self._prev_samples[pub_key] = (now_f, rx_bytes, tx_bytes)

            rtt_ms = (
                self.probe_peer_rtt_ms((spoke_ip_by_pubkey or {}).get(pub_key))
                if status == "online"
                else None
            )
            m = compute_link_metric(status, rx_mbps, tx_mbps, rtt_ms=rtt_ms)
            telemetry[pub_key] = {
                "endpoint": endpoint,
                "latest_handshake": latest_handshake,
                "handshake_age_sec": age,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_mbps": rx_mbps,
                "tx_mbps": tx_mbps,
                "rtt_ms": rtt_ms,
                "metric": m["metric"],
                "quality": m["quality"],
                "tier": m["tier"],
                "status": status,
            }
        return telemetry

    def get_diagnostics(self, iface: str = "wg0") -> dict[str, str]:
        if not self.live_mode:
            return {
                "wg_show": self.last_error or "Simulationsmodus aktiv (kein Live-Kernel-Interface).",
                "ip_route_v4": "",
                "ip_route_v6": "",
                "iptables_v4": "",
                "iptables_v6": "",
                "wg_ha": "",
            }
        wg_out = _run(["wg", "show", iface], check=False).stdout
        r4_out = _run(["ip", "-4", "route", "show", "dev", iface], check=False).stdout
        r6_out = _run(["ip", "-6", "route", "show", "dev", iface], check=False).stdout
        ipt4 = _run(["iptables", "-L", "WG_SPOKE_FWD", "-n", "-v"], check=False).stdout
        ipt6 = (
            _run(["ip6tables", "-L", "WG_SPOKE_FWD6", "-n", "-v"], check=False).stdout
            if shutil.which("ip6tables")
            else ""
        )
        ha_iface = os.getenv("HA_WG_INTERFACE", "wg-ha")
        wg_ha = _run(["wg", "show", ha_iface], check=False).stdout
        return {
            "wg_show": wg_out.strip(),
            "ip_route_v4": r4_out.strip(),
            "ip_route_v6": r6_out.strip(),
            "iptables_v4": ipt4.strip(),
            "iptables_v6": ipt6.strip(),
            "wg_ha": wg_ha.strip() or "(wg-ha nicht aktiv)",
        }
