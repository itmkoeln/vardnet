from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from sso_manager import derive_spoke_sso_key


def sign_speedtest_request(shared_key: str, timestamp: str, scope: str) -> str:
    msg = f"{timestamp}.{scope}".encode("utf-8")
    return hmac.new(shared_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_speedtest_signature(
    shared_key: str,
    timestamp: str,
    signature: str,
    scope: str,
    max_skew_sec: int = 90,
) -> tuple[bool, str]:
    if not shared_key:
        return False, "Signing key not configured."
    try:
        ts_int = int(timestamp)
    except (TypeError, ValueError):
        return False, "Invalid X-VardNet-Timestamp header."
    if abs(int(time.time()) - ts_int) > max_skew_sec:
        return False, "Speedtest request timestamp expired."
    expected = sign_speedtest_request(shared_key, str(ts_int), scope)
    if not hmac.compare_digest(expected, str(signature or "")):
        return False, "Invalid HMAC-SHA256 speedtest signature."
    return True, "ok"


class SpeedtestManager:
    """
    Real periodic & on-demand throughput/RTT/jitter speedtest engine for:
      - Hub <-> Hub peers over wg-ha (port 8443)
      - Hub <-> Spoke nodes over wg0 (port 8444)
    Persists measurement history to /data/speedtests.jsonl (zero mocks/stubs).
    """

    def __init__(
        self,
        history_path: str | Path,
        get_state_fn: Callable[[], dict[str, Any]],
        get_ha_status_fn: Callable[[], dict[str, Any]],
        node_id: str = "hub-1",
    ) -> None:
        self.history_path = Path(history_path)
        self.get_state_fn = get_state_fn
        self.get_ha_status_fn = get_ha_status_fn
        self.node_id = node_id
        self._lock = threading.RLock()
        self._running_now = False
        self._last_run_ts: float = 0.0
        self._task: asyncio.Task[None] | None = None
        self.history_path.parent.mkdir(parents=True, exist_ok=True)

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._scheduler_loop())

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    async def _scheduler_loop(self) -> None:
        # Initial grace period after container boot so WireGuard handshakes settle
        await asyncio.sleep(20.0)
        while True:
            try:
                snap = self.get_state_fn()
                cfg = snap.get("speedtest") or {}
                enabled = bool(cfg.get("enabled", True))
                interval_sec = max(60, int(cfg.get("interval_minutes", 60)) * 60)
                if enabled and (time.time() - self._last_run_ts) >= interval_sec:
                    ha_st = self.get_ha_status_fn()
                    if ha_st.get("is_active", True):
                        await self.run_all(trigger="periodic")
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(15.0)

    def _append_result(self, record: dict[str, Any], retention_limit: int = 200) -> None:
        with self._lock:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            lines: list[str] = []
            if self.history_path.exists():
                lines = [ln for ln in self.history_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            lines.append(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
            keep = max(20, min(retention_limit, 2000))
            if len(lines) > keep:
                lines = lines[-keep:]
            self.history_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def list_history(self, limit: int = 100, target_type: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if not self.history_path.exists():
                return []
            out: list[dict[str, Any]] = []
            for raw in self.history_path.read_text(encoding="utf-8").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    item = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if target_type and item.get("target_type") != target_type:
                    continue
                out.append(item)
            out.reverse()
            return out[: max(1, min(limit, 500))]

    def latest_by_target(self) -> dict[str, dict[str, Any]]:
        """Return the most recent speedtest record keyed by '{target_type}:{target_id}'."""
        latest: dict[str, dict[str, Any]] = {}
        for item in self.list_history(limit=500):
            key = f"{item.get('target_type')}:{item.get('target_id')}"
            if key not in latest:
                latest[key] = item
        return latest

    async def measure_target(
        self,
        target_type: str,
        target_id: str,
        target_name: str,
        base_url: str,
        shared_key: str,
        payload_mb: int = 4,
        trigger: str = "manual",
        retention_limit: int = 200,
    ) -> dict[str, Any]:
        """Run real RTT/Jitter + Download + Upload measurement against a Hub peer or Spoke."""
        payload_mb = max(1, min(int(payload_mb), 32))
        now_iso = datetime.now(timezone.utc).isoformat()
        rec: dict[str, Any] = {
            "ts": now_iso,
            "trigger": trigger,
            "source_node": self.node_id,
            "target_type": target_type,
            "target_id": target_id,
            "target_name": target_name,
            "target_url": base_url,
            "payload_mb": payload_mb,
            "rtt_ms": None,
            "jitter_ms": None,
            "download_mbps": None,
            "upload_mbps": None,
            "ok": False,
            "error": None,
        }

        if not shared_key:
            rec["error"] = "Cluster signing key not configured."
            self._append_result(rec, retention_limit)
            return rec

        def _headers(scope: str) -> dict[str, str]:
            ts = str(int(time.time()))
            return {
                "X-VardNet-Timestamp": ts,
                "X-VardNet-Signature": sign_speedtest_request(shared_key, ts, scope),
            }

        try:
            import httpx

            async with httpx.AsyncClient(verify=False, timeout=httpx.Timeout(30.0, connect=4.0)) as client:
                # 1. RTT & Jitter (5 pings)
                rtts: list[float] = []
                for _ in range(5):
                    t0 = time.perf_counter()
                    r = await client.get(f"{base_url}/api/internal/speedtest/ping", headers=_headers("ping"))
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    if r.status_code != 200:
                        raise RuntimeError(f"Ping HTTP {r.status_code}: {r.text[:100]}")
                    rtts.append(dt_ms)
                rec["rtt_ms"] = round(statistics.mean(rtts), 2)
                rec["jitter_ms"] = round(statistics.pstdev(rtts), 2) if len(rtts) > 1 else 0.0

                # 2. Download throughput (stream from target -> this Hub)
                t0 = time.perf_counter()
                dl_bytes = 0
                async with client.stream(
                    "GET",
                    f"{base_url}/api/internal/speedtest/download?size_mb={payload_mb}",
                    headers=_headers(f"download:{payload_mb}"),
                ) as resp:
                    if resp.status_code != 200:
                        raise RuntimeError(f"Download HTTP {resp.status_code}")
                    async for chunk in resp.aiter_bytes(chunk_size=65536):
                        dl_bytes += len(chunk)
                dl_sec = max(0.001, time.perf_counter() - t0)
                rec["download_mbps"] = round((dl_bytes * 8.0) / dl_sec / 1_000_000.0, 2)

                # 3. Upload throughput (stream from this Hub -> target)
                total_bytes = payload_mb * 1024 * 1024
                chunk_64k = b"\x5a" * 65536

                async def _upload_gen():
                    rem = total_bytes
                    while rem > 0:
                        n = min(rem, 65536)
                        yield chunk_64k if n == 65536 else chunk_64k[:n]
                        rem -= n

                t0 = time.perf_counter()
                ur = await client.post(
                    f"{base_url}/api/internal/speedtest/upload",
                    headers={**_headers("upload"), "Content-Type": "application/octet-stream"},
                    content=_upload_gen(),
                )
                ul_sec = max(0.001, time.perf_counter() - t0)
                if ur.status_code != 200:
                    raise RuntimeError(f"Upload HTTP {ur.status_code}: {ur.text[:100]}")
                rec["upload_mbps"] = round((total_bytes * 8.0) / ul_sec / 1_000_000.0, 2)
                rec["ok"] = True
        except Exception as exc:
            rec["error"] = str(exc)

        self._append_result(rec, retention_limit)
        return rec

    async def run_all(self, trigger: str = "manual") -> list[dict[str, Any]]:
        if self._running_now:
            return []
        self._running_now = True
        results: list[dict[str, Any]] = []
        try:
            snap = self.get_state_fn()
            ha_st = self.get_ha_status_fn()
            cfg = snap.get("speedtest") or {}
            payload_mb = int(cfg.get("payload_mb", 4))
            retention = int(cfg.get("retention_limit", 200))
            signing_key = (snap.get("sso") or {}).get("signing_key") or ""

            # 1. Hub <-> Hub Peers over wg-ha
            if cfg.get("test_hub_to_hub", True):
                for peer in ha_st.get("peers") or []:
                    peer_ip = peer.get("wg_ip_v4")
                    if not peer_ip:
                        continue
                    res = await self.measure_target(
                        target_type="hub",
                        target_id=str(peer.get("node_id")),
                        target_name=str(peer.get("node_id")),
                        base_url=f"https://{peer_ip}:8443",
                        shared_key=signing_key,
                        payload_mb=payload_mb,
                        trigger=trigger,
                        retention_limit=retention,
                    )
                    results.append(res)

            # 2. Hub <-> Spoke Nodes over wg0
            if cfg.get("test_hub_to_spoke", True):
                for sp in snap.get("spokes") or []:
                    if not sp.get("enabled", True) or not sp.get("tunnel_ip_v4"):
                        continue
                    spoke_key = derive_spoke_sso_key(signing_key, sp["id"]) if signing_key else ""
                    res = await self.measure_target(
                        target_type="spoke",
                        target_id=sp["id"],
                        target_name=sp["name"],
                        base_url=f"https://{sp['tunnel_ip_v4']}:8444",
                        shared_key=spoke_key,
                        payload_mb=payload_mb,
                        trigger=trigger,
                        retention_limit=retention,
                    )
                    results.append(res)

            self._last_run_ts = time.time()
        finally:
            self._running_now = False
        return results

    def status_summary(self) -> dict[str, Any]:
        snap = self.get_state_fn()
        cfg = snap.get("speedtest") or {}
        return {
            "config": cfg,
            "running": self._running_now,
            "last_run_ts": self._last_run_ts,
            "latest": list(self.latest_by_target().values()),
            "history": self.list_history(limit=60),
        }
