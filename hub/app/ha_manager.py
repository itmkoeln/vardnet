from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

try:
    import httpx
except ImportError:  # pragma: no cover - optional when running offline unit tests
    httpx = None  # type: ignore[assignment]


def _run(cmd: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


class HAManager:
    """
    N-Node Hub-to-Hub Failover Manager (supports 2, 3, 4, ... N Hub containers
    on the same host or across separate physical hosts/datacenters) over an
    internal WireGuard full-mesh sync network (`wg-ha`).

    Election rule (deterministic, split-brain resistant):
    - Each Hub has a unique `HA_NODE_ID` and integer `HA_PRIORITY` (higher wins, e.g. 100 > 90 > 80).
    - The currently ACTIVE Hub replicates `state.json` + heartbeat to ALL peer Hubs over `wg-ha`.
    - Any STANDBY Hub monitors all higher-priority peers; if none have been heard from within
      `HA_FAILOVER_TIMEOUT`, the highest-priority surviving node promotes itself to ACTIVE.
      Lower-priority standby nodes stagger their election slightly based on priority rank so
      the next-highest node takes over cleanly without race conditions.
    - When a higher-priority node recovers and sends a sync/heartbeat (with `HA_AUTO_FAILBACK=true`),
      lower-priority nodes gracefully step down to STANDBY.
    """

    def __init__(
        self,
        get_state_fn: Callable[[], dict[str, Any]],
        apply_sync_fn: Callable[[dict[str, Any]], None],
        on_role_change_fn: Callable[[bool], None],
        get_online_spokes_fn: Callable[[], list[str]] | None = None,
        on_transit_change_fn: Callable[[], None] | None = None,
        peers_override: list[dict[str, Any]] | None = None,
        role_override: str | None = None,
        priority_override: int | None = None,
        node_id_override: str | None = None,
    ) -> None:
        self.get_state_fn = get_state_fn
        self.apply_sync_fn = apply_sync_fn
        self.on_role_change_fn = on_role_change_fn
        self.get_online_spokes_fn = get_online_spokes_fn
        self.on_transit_change_fn = on_transit_change_fn

        self.configured_role = (role_override or os.getenv("HA_ROLE", "standalone")).lower()
        self.ha_mode = os.getenv("HA_MODE", "active-active").lower()  # active-active | active-standby
        self.node_id = node_id_override or os.getenv("HA_NODE_ID", f"hub-{self.configured_role}")
        default_prio = 100 if self.configured_role == "primary" else 90
        self.priority = (
            priority_override
            if priority_override is not None
            else int(os.getenv("HA_PRIORITY", str(default_prio)))
        )

        self.ha_iface = os.getenv("HA_WG_INTERFACE", "wg-ha")
        self.ha_port = int(os.getenv("HA_WG_LISTEN_PORT", "51821"))
        self.ha_local_v4 = os.getenv("HA_WG_LOCAL_IP_V4", "10.250.0.1/24")
        self.ha_local_v6 = os.getenv("HA_WG_LOCAL_IP_V6", "fd10:250::1/64")
        self.ha_private_key = os.getenv("HA_WG_PRIVATE_KEY", "")
        self.ha_psk = os.getenv("HA_WG_PSK", "")

        self.sync_token = os.getenv("HA_SYNC_TOKEN", "change-me-ha-sync-token")
        self.heartbeat_interval = float(os.getenv("HA_HEARTBEAT_INTERVAL", "2"))
        self.failover_timeout = float(os.getenv("HA_FAILOVER_TIMEOUT", "8"))
        self.auto_failback = os.getenv("HA_AUTO_FAILBACK", "true").lower() == "true"
        self.quorum_enforced = os.getenv("HA_QUORUM_ENFORCED", "true").lower() == "true"

        self.peers: list[dict[str, Any]] = (
            peers_override if peers_override is not None else self._load_peers_from_env()
        )
        self.peer_status: dict[str, dict[str, Any]] = {
            p["node_id"]: {
                "node_id": p["node_id"],
                "priority": int(p.get("priority", 50)),
                "wg_ip_v4": p.get("wg_ip_v4", ""),
                "wg_ip_v6": p.get("wg_ip_v6", ""),
                "endpoint": p.get("endpoint", ""),
                "sync_url": p.get("sync_url") or (f"http://{p['wg_ip_v4']}:8000" if p.get("wg_ip_v4") else ""),
                "last_seen": None,
                "last_sync_ok": None,
                "last_error": None,
                "reported_active": False,
                "online_spokes": [],
                "spoke_handshakes": {},
            }
            for p in self.peers
        }

        # In active-active mode, ALL hubs keep wg0 active simultaneously and route cross-hub via wg-ha.
        # `is_config_leader` still determines who replicates state.json to the cluster.
        self.is_config_leader = self.configured_role in ("standalone", "primary")
        self.is_active = True if self.ha_mode == "active-active" else self.is_config_leader
        self.local_online_spokes: list[str] = []
        self.local_spoke_handshakes: dict[str, int] = {}
        self.wg_ha_up = False
        self.last_sync_at: float | None = None
        self.last_leader_heartbeat: float | None = None
        self.current_leader_id: str | None = self.node_id if self.is_active else None
        self.last_sync_error: str | None = None
        self.failover_events: list[dict[str, Any]] = []
        self._last_transit_snapshot: dict[str, dict[str, str]] = {}
        self._startup_time = time.time()
        self._task: asyncio.Task[None] | None = None

    def _load_peers_from_env(self) -> list[dict[str, Any]]:
        raw_json = os.getenv("HA_PEERS_JSON", "").strip()
        if raw_json:
            parsed = json.loads(raw_json)
            if isinstance(parsed, list):
                return [p for p in parsed if p.get("node_id") != self.node_id]

        # Backwards-compatible single-peer env vars
        peer_pub = os.getenv("HA_WG_PEER_PUBLIC_KEY", "").strip()
        peer_v4 = os.getenv("HA_WG_PEER_IP_V4", "").strip()
        if self.configured_role in ("primary", "standby") and (peer_pub or peer_v4):
            peer_prio = 90 if self.configured_role == "primary" else 100
            return [
                {
                    "node_id": "hub-standby" if self.configured_role == "primary" else "hub-primary",
                    "priority": peer_prio,
                    "wg_ip_v4": peer_v4 or "10.250.0.2",
                    "wg_ip_v6": os.getenv("HA_WG_PEER_IP_V6", "fd10:250::2"),
                    "endpoint": os.getenv("HA_WG_PEER_ENDPOINT", ""),
                    "public_key": peer_pub,
                    "psk": self.ha_psk,
                    "sync_url": os.getenv("HA_PEER_SYNC_URL") or f"http://{peer_v4 or '10.250.0.2'}:8000",
                }
            ]
        return []

    def _record_event(self, event: str, detail: str) -> None:
        self.failover_events.insert(
            0,
            {
                "timestamp": int(time.time()),
                "node": self.node_id,
                "event": event,
                "detail": detail,
            },
        )
        self.failover_events = self.failover_events[:40]

    def render_wg_ha_config(self) -> str:
        state = self.get_state_fn() or {}
        spokes_by_id = {s["id"]: s for s in state.get("spokes", [])}
        transit = self.get_remote_spoke_transit_map()

        lines = [
            "[Interface]",
            f"ListenPort = {self.ha_port}",
            f"PrivateKey = {self.ha_private_key}",
            "",
        ]
        for peer in self.peers:
            pub = peer.get("public_key", "").strip()
            if not pub:
                continue
            allowed = []
            if peer.get("wg_ip_v4"):
                allowed.append(f"{peer['wg_ip_v4']}/32")
            if peer.get("wg_ip_v6"):
                allowed.append(f"{peer['wg_ip_v6']}/128")
            # Include LAN subnets of spokes currently routed via this peer Hub (Active/Active transit)
            for sid, hop in transit.items():
                if hop.get("peer_hub") == peer["node_id"] and sid in spokes_by_id:
                    sp = spokes_by_id[sid]
                    allowed.append(f"{sp['tunnel_ip_v4']}/32")
                    allowed.append(f"{sp['tunnel_ip_v6']}/128")
                    allowed.extend(sp.get("lan_subnets", []))
            lines.append("[Peer]")
            lines.append(f"PublicKey = {pub}")
            psk = peer.get("psk") or self.ha_psk
            if psk:
                lines.append(f"PresharedKey = {psk}")
            if peer.get("endpoint"):
                lines.append(f"Endpoint = {peer['endpoint']}")
            if allowed:
                lines.append(f"AllowedIPs = {', '.join(allowed)}")
            lines.append("PersistentKeepalive = 5")
            lines.append("")
        return "\n".join(lines)

    def setup_ha_wireguard(self) -> None:
        """Bring up the N-node internal WireGuard full-mesh interface `wg-ha`."""
        if self.configured_role == "standalone" or not self.peers:
            return
        if not (self.ha_private_key and shutil.which("wg") and shutil.which("ip")):
            self.wg_ha_up = False
            return

        conf_path = Path(f"/etc/wireguard/{self.ha_iface}-stripped.conf")
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        conf_path.write_text(self.render_wg_ha_config(), encoding="utf-8")
        try:
            os.chmod(conf_path, 0o600)
        except OSError:
            pass

        if _run(["ip", "link", "show", "dev", self.ha_iface]).returncode != 0:
            _run(["ip", "link", "add", "dev", self.ha_iface, "type", "wireguard"])
        _run(["ip", "-4", "address", "replace", self.ha_local_v4, "dev", self.ha_iface])
        _run(["ip", "-6", "address", "replace", self.ha_local_v6, "dev", self.ha_iface])
        res = _run(["wg", "syncconf", self.ha_iface, str(conf_path)])
        _run(["ip", "link", "set", "up", "dev", self.ha_iface])
        self.wg_ha_up = res.returncode == 0
        if self.wg_ha_up:
            self._record_event(
                "WG_HA_MESH_UP",
                f"Full-Mesh {self.ha_iface} aktiv ({self.ha_local_v4}) mit {len(self.peers)} HA-Peers",
            )

    def start(self) -> None:
        self.setup_ha_wireguard()
        if self.configured_role in ("primary", "standby") and self.peers:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    def _higher_priority_rank(self) -> int:
        """Number of configured peers with strictly higher priority than this node."""
        return sum(1 for p in self.peers if int(p.get("priority", 50)) > self.priority)

    def quorum_info(self, now: float | None = None) -> dict[str, Any]:
        """Compute majority quorum state (> N/2 nodes required for config writes)."""
        now = now if now is not None else time.time()
        cluster_size = 1 + len(self.peers)
        quorum_required = 1 if cluster_size <= 1 else (cluster_size // 2) + 1
        reachable_peers = sum(
            1
            for pst in self.peer_status.values()
            if pst["last_seen"] is not None and (now - pst["last_seen"]) <= self.failover_timeout
        )
        reachable_nodes = 1 + reachable_peers
        in_startup_grace = (
            cluster_size > 1
            and all(pst["last_seen"] is None for pst in self.peer_status.values())
            and (now - self._startup_time) < self.failover_timeout
        )
        has_quorum = (
            (not self.quorum_enforced)
            or (cluster_size <= 1)
            or in_startup_grace
            or (reachable_nodes >= quorum_required)
        )
        return {
            "quorum_enforced": self.quorum_enforced,
            "cluster_size": cluster_size,
            "quorum_required": quorum_required,
            "reachable_nodes": reachable_nodes,
            "has_quorum": has_quorum,
            "read_only_fenced": not has_quorum,
        }

    def can_write(self, now: float | None = None) -> bool:
        return bool(self.quorum_info(now)["has_quorum"])

    def evaluate_election(self, now: float | None = None) -> bool:
        """
        Evaluate whether this standby node should promote itself to ACTIVE.
        Returns True if a promotion occurred.
        """
        if self.ha_mode == "active-active":
            if self.is_config_leader or self.configured_role == "standalone":
                return False
        elif self.is_active or self.configured_role == "standalone":
            return False
        now = now if now is not None else time.time()

        # Majority quorum guard: never promote a partitioned minority node
        q = self.quorum_info(now)
        if not q["has_quorum"]:
            return False

        # Stagger timeout slightly by priority rank so Hub-2 (rank 1) promotes before Hub-3 (rank 2)
        rank = self._higher_priority_rank()
        effective_timeout = self.failover_timeout + max(0, rank - 1) * 3.0

        # Check if any higher-priority peer is still alive
        for p in self.peers:
            if int(p.get("priority", 50)) <= self.priority:
                continue
            pst = self.peer_status.get(p["node_id"], {})
            last_seen = pst.get("last_seen")
            if last_seen is not None and (now - last_seen) < effective_timeout:
                return False

        # No higher-priority peer seen within timeout (also respect initial startup grace)
        ref = self.last_leader_heartbeat or self._startup_time
        if (now - ref) >= effective_timeout:
            self.promote(
                reason=f"Alle höher priorisierten Hubs ausgefallen (Timeout {effective_timeout:.0f}s, Prio {self.priority})"
            )
            return True
        return False

    async def _loop(self) -> None:
        last_push = 0.0
        async with httpx.AsyncClient(timeout=2.2) as client:
            while True:
                try:
                    if self.get_online_spokes_fn is not None:
                        res_sp = self.get_online_spokes_fn()
                        if isinstance(res_sp, dict):
                            self.local_spoke_handshakes = {str(k): int(v) for k, v in res_sp.items()}
                            self.local_online_spokes = list(self.local_spoke_handshakes.keys())
                        else:
                            self.local_online_spokes = list(res_sp)
                            self.local_spoke_handshakes = {sid: int(time.time()) for sid in self.local_online_spokes}
                    now = time.time()
                    if (now - last_push) >= self.heartbeat_interval:
                        last_push = now
                        if self.is_config_leader or self.ha_mode == "active-active":
                            await self._push_state_to_all(client)
                        if not self.is_config_leader:
                            self.evaluate_election()
                    # Fast 1s convergence: re-sync wg0 + wg-ha routes immediately when transit map changes
                    cur_transit = self.get_remote_spoke_transit_map()
                    if cur_transit != self._last_transit_snapshot:
                        self._last_transit_snapshot = cur_transit
                        self.setup_ha_wireguard()
                        if self.on_transit_change_fn is not None:
                            self.on_transit_change_fn()
                except Exception as exc:
                    self.last_sync_error = str(exc)
                await asyncio.sleep(1.0)

    async def _push_one(self, client: httpx.AsyncClient, peer: dict[str, Any], snap: dict[str, Any]) -> None:
        pid = peer["node_id"]
        pst = self.peer_status[pid]
        url = pst["sync_url"]
        if not url:
            return
        try:
            resp = await client.post(
                f"{url}/api/ha/sync",
                json={
                    "node_id": self.node_id,
                    "role": self.configured_role,
                    "ha_mode": self.ha_mode,
                    "priority": self.priority,
                    "is_active": self.is_active,
                    "is_config_leader": self.is_config_leader,
                    "online_spokes": self.local_online_spokes,
                    "spoke_handshakes": self.local_spoke_handshakes,
                    "state": snap if self.is_config_leader else None,
                },
                headers={"X-HA-Token": self.sync_token},
            )
            now = time.time()
            if resp.status_code == 200:
                pst["last_sync_ok"] = now
                pst["last_seen"] = now
                pst["last_error"] = None
            else:
                pst["last_error"] = f"HTTP {resp.status_code}"
        except Exception as exc:
            pst["last_error"] = str(exc)

    async def _push_state_to_all(self, client: httpx.AsyncClient) -> None:
        snap = self.get_state_fn()
        await asyncio.gather(*(self._push_one(client, p, snap) for p in self.peers))
        now = time.time()
        ok_count = sum(1 for pst in self.peer_status.values() if pst["last_error"] is None and pst["last_sync_ok"])
        if ok_count > 0:
            self.last_sync_at = now
            self.last_sync_error = None
        elif self.peers:
            self.last_sync_error = "Kein HA-Peer erreichbar"

    async def force_sync_now(self) -> dict[str, Any]:
        if not self.peers:
            return {"ok": False, "error": "Keine HA-Peers konfiguriert."}
        async with httpx.AsyncClient(timeout=3.0) as client:
            await self._push_state_to_all(client)
        return {"ok": self.last_sync_error is None, "error": self.last_sync_error}

    def receive_sync(self, payload: dict[str, Any]) -> None:
        now = time.time()
        sender_id = str(payload.get("node_id", "unknown"))
        sender_prio = int(payload.get("priority", 100 if payload.get("role") == "primary" else 50))
        sender_active = bool(payload.get("is_active", True))
        sender_leader = bool(payload.get("is_config_leader", sender_active))
        sender_spokes = list(payload.get("online_spokes") or [])
        sender_hs = dict(payload.get("spoke_handshakes") or {})
        if not sender_hs and sender_spokes:
            sender_hs = {sid: int(now) for sid in sender_spokes}

        if sender_id in self.peer_status:
            prev_hs = dict(self.peer_status[sender_id].get("spoke_handshakes") or {})
            self.peer_status[sender_id]["last_seen"] = now
            self.peer_status[sender_id]["priority"] = sender_prio
            self.peer_status[sender_id]["reported_active"] = sender_active
            self.peer_status[sender_id]["online_spokes"] = sender_spokes
            self.peer_status[sender_id]["spoke_handshakes"] = sender_hs
            self.peer_status[sender_id]["last_error"] = None
            if prev_hs != sender_hs:
                cur_transit = self.get_remote_spoke_transit_map()
                if cur_transit != self._last_transit_snapshot:
                    self._last_transit_snapshot = cur_transit
                    self.setup_ha_wireguard()
                    if self.on_transit_change_fn is not None:
                        self.on_transit_change_fn()

        if sender_leader:
            self.last_leader_heartbeat = now
            self.last_sync_at = now
            self.current_leader_id = sender_id
            self.last_sync_error = None

        # Auto-failback / split-brain resolution for Config Leader (and wg0 in active-standby)
        if (
            self.is_config_leader
            and self.auto_failback
            and sender_leader
            and sender_prio > self.priority
        ):
            self.demote(
                reason=f"Höher priorisierter Hub '{sender_id}' (Prio {sender_prio} > {self.priority}) aktiv"
            )

        incoming_state = payload.get("state")
        if incoming_state and (not self.is_config_leader or sender_prio > self.priority):
            self.apply_sync_fn(incoming_state)

    def get_remote_spoke_transit_map(self) -> dict[str, dict[str, str]]:
        """
        In active-active mode, maps spoke_id -> remote Hub's wg-ha IPv4/IPv6 next-hop
        whenever a reachable remote Hub has a strictly newer WireGuard handshake for that Spoke.
        """
        if self.ha_mode != "active-active":
            return {}
        now = time.time()
        local_hs = self.local_spoke_handshakes or {sid: int(now) for sid in self.local_online_spokes}
        best: dict[str, tuple[int, dict[str, str]]] = {}

        for pst in sorted(self.peer_status.values(), key=lambda x: -x["priority"]):
            if not pst["last_seen"] or (now - pst["last_seen"]) > self.failover_timeout:
                continue
            peer_hs = pst.get("spoke_handshakes") or {sid: int(pst["last_seen"]) for sid in (pst.get("online_spokes") or [])}
            for spoke_id, ts in peer_hs.items():
                local_ts = int(local_hs.get(spoke_id, 0))
                if int(ts) > local_ts:
                    if spoke_id not in best or int(ts) > best[spoke_id][0]:
                        best[spoke_id] = (
                            int(ts),
                            {
                                "peer_hub": pst["node_id"],
                                "via_v4": pst["wg_ip_v4"],
                                "via_v6": pst["wg_ip_v6"],
                            },
                        )
        return {sid: hop for sid, (_ts, hop) in best.items()}

    def promote(self, reason: str = "Manuelle Promotion") -> None:
        if self.is_config_leader and self.is_active:
            return
        self.is_config_leader = True
        self.is_active = True
        self.current_leader_id = self.node_id
        self._record_event("FAILOVER_PROMOTE", reason)
        self.on_role_change_fn(True)

    def demote(self, reason: str = "Manuelles Step-Down") -> None:
        self.is_config_leader = False
        if self.ha_mode == "active-active":
            # Keep wg0 active for data plane; only step down config leadership
            self._record_event("LEADER_STEP_DOWN", reason)
            return
        if not self.is_active:
            return
        self.is_active = False
        self._record_event("FAILOVER_DEMOTE", reason)
        self.on_role_change_fn(False)

    def status(self) -> dict[str, Any]:
        now = time.time()
        peers_view = []
        for pst in sorted(self.peer_status.values(), key=lambda x: -x["priority"]):
            age = round(now - pst["last_seen"], 1) if pst["last_seen"] else None
            peers_view.append(
                {
                    "node_id": pst["node_id"],
                    "priority": pst["priority"],
                    "wg_ip_v4": pst["wg_ip_v4"],
                    "wg_ip_v6": pst["wg_ip_v6"],
                    "endpoint": pst["endpoint"],
                    "sync_url": pst["sync_url"],
                    "last_seen_age_sec": age,
                    "reachable": age is not None and age <= self.failover_timeout,
                    "reported_active": pst["reported_active"],
                    "online_spokes": pst.get("online_spokes", []),
                    "last_error": pst["last_error"],
                }
            )
        q = self.quorum_info(now)
        return {
            "node_id": self.node_id,
            "configured_role": self.configured_role,
            "ha_mode": self.ha_mode,
            "priority": self.priority,
            "cluster_size": q["cluster_size"],
            "quorum_enforced": q["quorum_enforced"],
            "quorum_required": q["quorum_required"],
            "reachable_nodes": q["reachable_nodes"],
            "has_quorum": q["has_quorum"],
            "read_only_fenced": q["read_only_fenced"],
            "is_active": self.is_active,
            "is_config_leader": self.is_config_leader,
            "effective_state": (
                "ACTIVE/ACTIVE" if (self.ha_mode == "active-active" and self.is_active)
                else ("ACTIVE" if self.is_active else "STANDBY")
            ),
            "current_leader_id": self.current_leader_id,
            "wg_ha_interface": self.ha_iface,
            "wg_ha_up": self.wg_ha_up,
            "wg_ha_local_v4": self.ha_local_v4,
            "wg_ha_local_v6": self.ha_local_v6,
            "heartbeat_interval_sec": self.heartbeat_interval,
            "failover_timeout_sec": self.failover_timeout,
            "auto_failback": self.auto_failback,
            "last_sync_age_sec": round(now - self.last_sync_at, 1) if self.last_sync_at else None,
            "last_heartbeat_age_sec": (
                round(now - self.last_leader_heartbeat, 1) if self.last_leader_heartbeat else None
            ),
            "last_sync_error": self.last_sync_error,
            "peers": peers_view,
            "events": self.failover_events,
        }
