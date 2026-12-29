from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field

from gateway_manager import GatewayManager
from ha_manager import HAManager
from install_env import HUB_EDITABLE_ENV_KEYS, InstallAndEnvManager
from pqc_manager import apply_pqc_settings, get_current_pqc_config, install_custom_cert, issue_certbot_cert
from protocols_manager import ALL_PROTOCOLS, MultiProtocolManager
from speedtest_manager import SpeedtestManager, verify_speedtest_signature
from security_ops import (
    AuditLogManager,
    build_otpauth_uri,
    compute_key_age_days,
    consume_recovery_code,
    decrypt_backup_bundle,
    encrypt_backup_bundle,
    generate_recovery_codes,
    generate_totp_secret,
    render_prometheus_metrics,
    send_webhook_alert,
    verify_metrics_access,
    verify_totp,
)
from sso_manager import SSOTokenManager, derive_spoke_sso_key, hash_password, verify_password
from storage import StateError, StateStore, classify_cidr
from tcp_relay import HubTCPObfuscationServer
from wg_manager import WireGuardManager, elect_spoke_failover_winners, generate_keypair, generate_psk, spokes_can_communicate

DATA_PATH = Path(os.getenv("STATE_FILE", "/data/state.json"))
WG_CONFIG_DIR = Path(os.getenv("WG_CONFIG_DIR", "/etc/wireguard"))
env_mgr = InstallAndEnvManager(DATA_PATH.parent, HUB_EDITABLE_ENV_KEYS, component="hub")
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "ChangeMePQC2026!")
SESSION_SECRET = os.getenv("SESSION_SECRET") or hashlib.sha256(
    (ADMIN_PASSWORD + ":wg-pqc-hub").encode("utf-8")
).hexdigest()
SESSION_COOKIE = "wg_pqc_session"
SESSION_MAX_AGE = 60 * 60 * 12

serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="wg-hub-auth")
store = StateStore(DATA_PATH, keypair_fn=generate_keypair, psk_fn=generate_psk)
wg_mgr = WireGuardManager(config_dir=WG_CONFIG_DIR)
gw_mgr = GatewayManager(base_dir=DATA_PATH.parent / "gateways")
proto_mgr = MultiProtocolManager(base_dir=DATA_PATH.parent / "protocols", log_dir=DATA_PATH.parent / "logs")
sso_mgr = SSOTokenManager()
tcp_relay = HubTCPObfuscationServer()
audit_mgr = AuditLogManager(DATA_PATH.parent / "audit.jsonl", node_id=os.getenv("HA_NODE_ID", "hub-1"))


def _fire_webhooks_bg(
    event_type: str,
    title: str,
    message: str,
    severity: str = "info",
    metadata: dict[str, Any] | None = None,
) -> None:
    """Dispatch matching enabled webhooks asynchronously without blocking the caller."""
    mon = store.get_monitoring()
    hooks = [
        h
        for h in mon.get("webhooks", [])
        if h.get("enabled", True) and event_type in (h.get("events") or [])
    ]
    if not hooks:
        return

    async def _send_all() -> None:
        node = ha_mgr.node_id if "ha_mgr" in globals() else os.getenv("HA_NODE_ID", "hub-1")
        await asyncio.gather(
            *(
                send_webhook_alert(h, event_type, title, message, severity, node, metadata)
                for h in hooks
            ),
            return_exceptions=True,
        )

    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_send_all())
    except RuntimeError:
        pass


def _audit_event(
    actor: str,
    action: str,
    target: str = "",
    severity: str = "info",
    detail: dict[str, Any] | None = None,
    alert_event: str | None = None,
    alert_title: str | None = None,
) -> dict[str, Any]:
    entry = audit_mgr.append(actor=actor, action=action, target=target, severity=severity, detail=detail)
    if alert_event:
        _fire_webhooks_bg(
            event_type=alert_event,
            title=alert_title or action,
            message=f"{actor} -> {action} ({target})" if target else f"{actor} -> {action}",
            severity=severity,
            metadata=detail,
        )
    return entry


def sign_spoke_push_payload(shared_key: str, timestamp: str, body_bytes: bytes) -> str:
    msg = timestamp.encode("utf-8") + b"." + body_bytes
    return hmac.new(shared_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


async def push_config_to_spoke(
    spoke_id: str,
    bundle_override: dict[str, Any] | None = None,
    apply_delay_ms: int = 0,
) -> dict[str, Any]:
    snap = store.snapshot()
    spoke = next((s for s in snap["spokes"] if s["id"] == spoke_id), None)
    if not spoke:
        return {"spoke_id": spoke_id, "ok": False, "error": "Spoke not found"}
    signing_key = (snap.get("sso") or {}).get("signing_key") or ""
    if not signing_key:
        return {"spoke_id": spoke_id, "ok": False, "error": "Cluster SSO signing key not configured"}
    spoke_key = derive_spoke_sso_key(signing_key, spoke["id"])
    bundle = dict(bundle_override) if bundle_override is not None else wg_mgr.render_spoke_bundle(snap, spoke["id"])
    if apply_delay_ms > 0:
        bundle["apply_delay_ms"] = int(apply_delay_ms)
    body_bytes = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ts = str(int(time.time()))
    sig = sign_spoke_push_payload(spoke_key, ts, body_bytes)
    target_url = f"https://{spoke['tunnel_ip_v4']}:8444/api/internal/config-push"
    try:
        async with httpx.AsyncClient(verify=False, timeout=4.0) as client:
            resp = await client.post(
                target_url,
                content=body_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-VardNet-Timestamp": ts,
                    "X-VardNet-Signature": sig,
                },
            )
        if resp.status_code == 200:
            return {"spoke_id": spoke_id, "spoke_name": spoke["name"], "ok": True, "target": target_url}
        return {"spoke_id": spoke_id, "spoke_name": spoke["name"], "ok": False, "error": f"HTTP {resp.status_code}: {resp.text[:120]}"}
    except Exception as exc:
        return {"spoke_id": spoke_id, "spoke_name": spoke["name"], "ok": False, "error": str(exc)}


def _online_spoke_ids_clusterwide() -> set[str]:
    hub = store.get_hub()
    spokes = store.list_spokes()
    tel = wg_mgr.get_peer_telemetry(hub["interface"])
    online = {
        s["id"]
        for s in spokes
        if tel.get(s["public_key"], {}).get("status") == "online"
    }
    for sid in ha_mgr.get_remote_spoke_transit_map().keys():
        online.add(sid)
    return online


def _sync_wireguard(activate: bool | None = None) -> None:
    snap = store.snapshot()
    prev_v4, prev_v6 = store.get_managed_routes()
    should_activate = ha_mgr.is_active if activate is None else activate
    transit_map = ha_mgr.get_remote_spoke_transit_map()
    winners = elect_spoke_failover_winners(snap, _online_spoke_ids_clusterwide())
    act_v4, act_v6 = wg_mgr.apply_state(
        snap,
        prev_v4,
        prev_v6,
        activate_interface=should_activate,
        remote_transit_map=transit_map,
        active_failover_winners=winners,
    )
    store.set_managed_routes(act_v4, act_v6)
    gw_mgr.apply_gateways(snap, is_hub_active=should_activate)
    proto_mgr.apply_all(snap, is_hub_active=should_activate)


def _apply_ha_sync(incoming_state: dict[str, Any]) -> None:
    changed = store.replace_from_sync(incoming_state)
    if changed:
        _sync_wireguard()


def _get_local_online_spokes() -> dict[str, int]:
    hub = store.get_hub()
    spokes = store.list_spokes()
    tel = wg_mgr.get_peer_telemetry(hub["interface"])
    return {
        s["id"]: int(tel[s["public_key"]]["latest_handshake"])
        for s in spokes
        if tel.get(s["public_key"], {}).get("status") == "online"
        and tel[s["public_key"]].get("latest_handshake", 0) > 0
    }


def _on_ha_role_change(active: bool) -> None:
    _sync_wireguard(activate=active)
    _audit_event(
        actor="ha-manager",
        action="HA_ROLE_CHANGED",
        target=ha_mgr.node_id,
        severity="warn",
        detail={"is_active": active},
        alert_event="failover",
        alert_title=f"Hub {ha_mgr.node_id} Role -> {'ACTIVE' if active else 'STANDBY'}",
    )


ha_mgr = HAManager(
    get_state_fn=store.snapshot,
    apply_sync_fn=_apply_ha_sync,
    on_role_change_fn=_on_ha_role_change,
    get_online_spokes_fn=_get_local_online_spokes,
    on_transit_change_fn=lambda: _sync_wireguard(),
)
speedtest_mgr = SpeedtestManager(
    history_path=DATA_PATH.parent / "speedtests.jsonl",
    get_state_fn=store.snapshot,
    get_ha_status_fn=ha_mgr.status,
    node_id=ha_mgr.node_id,
)


def _seed_demo_spokes_if_requested() -> None:
    if os.getenv("SEED_DEMO_SPOKES", "false").lower() != "true":
        return
    if store.list_spokes():
        return
    store.create_spoke(
        {
            "name": "spoke-berlin",
            "description": "Standort Berlin — IPv4 + IPv6 ULA & GUA",
            "tunnel_ip_v4": "10.100.0.2",
            "tunnel_ip_v6": "fd10:100::2",
            "lan_subnets": [
                "172.30.10.0/24",
                "fd00:10::/64",
                "2001:db8:10::/64",
            ],
            "enabled": True,
            "route_to_all": True,
            "nat_masquerade": False,
            "lan_interface": "eth0",
            "persistent_keepalive": 5,
            "webui_url": "https://localhost:8446",
        }
    )
    store.create_spoke(
        {
            "name": "spoke-munich",
            "description": "Standort München — IPv4 + IPv6 ULA & GUA",
            "tunnel_ip_v4": "10.100.0.3",
            "tunnel_ip_v6": "fd10:100::3",
            "lan_subnets": [
                "172.30.20.0/24",
                "fd00:20::/64",
                "2001:db8:20::/64",
            ],
            "enabled": True,
            "route_to_all": True,
            "nat_masquerade": False,
            "lan_interface": "eth0",
            "persistent_keepalive": 5,
            "webui_url": "https://localhost:8447",
        }
    )


_update_cache: dict[str, Any] = {"ts": 0.0, "data": None}
CURRENT_VERSION = "2026.11.0.0"


async def _expiry_reaper_loop() -> None:
    last_expired_ids: set[str] = set()
    while True:
        await asyncio.sleep(30.0)
        try:
            now_expired = {
                c["id"]
                for c in store.list_roaming_clients()
                if c.get("enabled", True) and StateStore.is_client_expired(c)
            }
            if now_expired != last_expired_ids:
                last_expired_ids = now_expired
                _sync_wireguard()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if ha_mgr.configured_role != "standby":
        _seed_demo_spokes_if_requested()
    _sync_wireguard()
    ha_mgr.start()
    speedtest_mgr.start()
    reaper_task = asyncio.create_task(_expiry_reaper_loop())
    if tcp_relay.enabled:
        await tcp_relay.apply(enabled=True, wg_port=store.get_hub()["listen_port"])
    yield
    reaper_task.cancel()
    try:
        await reaper_task
    except asyncio.CancelledError:
        pass
    await speedtest_mgr.stop()
    proto_mgr.stop_all()
    await tcp_relay.stop()
    await ha_mgr.stop()


app = FastAPI(
    title="Vard网 (VardNet) — Dual-Stack Hub-and-Spoke PQC Console",
    version=CURRENT_VERSION,
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def _verify_session(request: Request) -> dict[str, str]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Nicht angemeldet.")
    try:
        data = serializer.loads(token, max_age=SESSION_MAX_AGE)
        return {"user": str(data.get("user", ADMIN_USER)), "role": str(data.get("role", "admin"))}
    except (BadSignature, SignatureExpired) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Sitzung abgelaufen."
        ) from exc


def _require_operator(session: dict[str, str] = Depends(_verify_session)) -> dict[str, str]:
    if session.get("role") not in ("admin", "operator"):
        raise HTTPException(status_code=403, detail="Keine Schreibberechtigung (Viewer-Rolle).")
    return session


def _require_admin(session: dict[str, str] = Depends(_verify_session)) -> dict[str, str]:
    if session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")
    return session


def _require_quorum_write() -> None:
    if not ha_mgr.can_write():
        q = ha_mgr.quorum_info()
        raise HTTPException(
            status_code=503,
            detail=(
                f"Cluster quorum lost ({q['reachable_nodes']}/{q['cluster_size']} reachable, "
                f"need {q['quorum_required']}). Node is read-only fenced to prevent split-brain."
            ),
        )


class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str = ""
    recovery_code: str = ""


class MfaVerifyRequest(BaseModel):
    totp_code: str = Field(..., min_length=6, max_length=12)


class MfaDisableRequest(BaseModel):
    password: str = Field(..., min_length=1)


class EncryptedBackupExportRequest(BaseModel):
    passphrase: str = Field(..., min_length=12, max_length=256)


class EncryptedBackupImportRequest(BaseModel):
    envelope: dict[str, Any]
    passphrase: str = Field(..., min_length=1, max_length=256)
    include_hub: bool = True
    include_spokes: bool = True
    include_openvpn: bool = True
    include_softether: bool = True
    include_sso: bool = True
    include_pqc: bool = False


class MonitoringUpdateRequest(BaseModel):
    metrics_enabled: bool | None = None
    metrics_allowlist: list[str] | None = None
    key_rotation_reminder_days: int | None = None


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    provider: str = "generic"
    url: str = ""
    bot_token: str = ""
    chat_id: str = ""
    app_token: str = ""
    events: list[str] = Field(default_factory=list)
    enabled: bool = True


class KeyRotateRequest(BaseModel):
    rotate_psk: bool = True
    rotate_keypair: bool = False
    push_live: bool = True


class SetupCompleteRequest(BaseModel):
    install_key: str = Field(..., min_length=8)
    username: str = Field(default="admin", min_length=1, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    public_endpoint: str = ""
    base_domain: str = ""
    client_isolation: bool = True


class RoamingDefaultsRequest(BaseModel):
    client_isolation: bool | None = None
    default_dns: str | None = None
    default_search_domains: str | None = None


class RoamingClientCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    description: str = ""
    tunnel_ip_v4: str | None = None
    tunnel_ip_v6: str | None = None
    enabled: bool = True
    tunnel_mode: str = "split"
    exit_mode: str = "hub-wan"
    exit_spoke_id: str = ""
    endpoint_override: str = ""
    dns: str = ""
    search_domains: str = ""
    allow_client_to_client: bool | None = None
    resource_rules: list[dict[str, Any]] = Field(default_factory=list)
    expires_at: str = ""


class RoamingClientUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    enabled: bool | None = None
    tunnel_mode: str | None = None
    exit_mode: str | None = None
    exit_spoke_id: str | None = None
    endpoint_override: str | None = None
    dns: str | None = None
    search_domains: str | None = None
    allow_client_to_client: bool | None = None
    resource_rules: list[dict[str, Any]] | None = None
    expires_at: str | None = None


class EnvUpdateRequest(BaseModel):
    values: dict[str, Any] = Field(default_factory=dict)


class HubUpdateRequest(BaseModel):
    public_endpoint: str | None = None
    failover_endpoint: str | None = None
    failover_endpoints: list[str] | None = None
    listen_port: int | None = None
    mtu: int | None = None
    dns: str | None = None
    base_domain: str | None = None
    acme_email: str | None = None
    npm_enabled: bool | None = None


class CertbotRequest(BaseModel):
    domain: str = Field(..., min_length=3)
    email: str = Field(..., min_length=5)
    staging: bool = False


class PQCUpdateRequest(BaseModel):
    mode: str | None = None
    cert_algo: str | None = None


class CustomCertUploadRequest(BaseModel):
    cert_pem: str = Field(..., min_length=20)
    key_pem: str = Field(..., min_length=20)
    ca_chain_pem: str = ""


class TCPObfsUpdateRequest(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    secret: str | None = None


class OpenVPNUpdateRequest(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    protocol: str | None = None
    subnet_v4: str | None = None
    subnet_v6: str | None = None


class OpenVPNClientCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)


class SoftEtherUpdateRequest(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    virtual_hub: str | None = None
    subnet_v4: str | None = None
    subnet_v6: str | None = None
    cipher: str | None = None
    ha_failover_mode: str | None = None
    sstp_hostname: str | None = None
    enable_openvpn_clone: bool | None = None
    enable_sstp: bool | None = None
    enable_l2tp: bool | None = None


class ProtocolUpdateRequest(BaseModel):
    enabled: bool | None = None
    port: int | None = None
    subnet_v4: str | None = None
    subnet_v6: str | None = None
    server_url: str | None = None
    magic_dns_domain: str | None = None
    network_ids: list[str] | None = None


class ProtocolUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class ProtocolNodeCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    groups: str = "clients"


class HeadscalePreAuthRequest(BaseModel):
    user: str = Field(default="vardnet", min_length=1, max_length=64)
    expiration: str = "24h"
    reusable: bool = True


class InterProtocolUpdateRequest(BaseModel):
    enabled: bool | None = None
    allow_all: bool | None = None
    allowed_pairs: list[list[str]] | None = None


class SpeedtestConfigRequest(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = None
    payload_mb: int | None = None
    test_hub_to_hub: bool | None = None
    test_hub_to_spoke: bool | None = None
    retention_limit: int | None = None


class SoftEtherUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class HubConfigImportRequest(BaseModel):
    bundle: dict[str, Any]
    include_hub: bool = True
    include_spokes: bool = True
    include_openvpn: bool = True
    include_softether: bool = True
    include_sso: bool = True
    include_pqc: bool = True


class RawTextImportRequest(BaseModel):
    content: str = Field(..., min_length=1)


class SSOUpdateRequest(BaseModel):
    enabled: bool | None = None
    allow_hub_sso: bool | None = None
    allow_spoke_sso: bool | None = None
    token_ttl_sec: int | None = None
    hub_webui_urls: dict[str, str] | None = None


class SSOUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)
    role: str = "operator"


class SSOIssueRequest(BaseModel):
    target_type: str = Field(..., pattern="^(hub|spoke)$")
    target_id: str = Field(..., min_length=1, max_length=64)
    target_url: str | None = None


class DirectLinkCreateRequest(BaseModel):
    name: str = ""
    site_label: str = ""
    spoke_a_id: str
    spoke_b_id: str
    endpoint_a: str
    endpoint_b: str
    listen_port: int = 51822
    metric_direct: int = 50
    metric_hub_failover: int = 200
    failover_via_hub: bool = True
    enabled: bool = True


class DirectLinkUpdateRequest(BaseModel):
    name: str | None = None
    site_label: str | None = None
    endpoint_a: str | None = None
    endpoint_b: str | None = None
    listen_port: int | None = None
    metric_direct: int | None = None
    metric_hub_failover: int | None = None
    failover_via_hub: bool | None = None
    enabled: bool | None = None


class SpokeCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    description: str = ""
    tunnel_ip_v4: str | None = None
    tunnel_ip_v6: str | None = None
    lan_subnets: list[str] = Field(default_factory=list)
    enabled: bool = True
    route_to_all: bool = True
    allowed_spokes: list[str] = Field(default_factory=list)
    nat_masquerade: bool = False
    lan_interface: str = "eth0"
    persistent_keepalive: int = 25
    webui_url: str = ""
    failover_group: str = ""
    failover_role: str = ""
    failover_priority: int = 100


class SpokeUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    tunnel_ip_v4: str | None = None
    tunnel_ip_v6: str | None = None
    lan_subnets: list[str] | None = None
    enabled: bool | None = None
    route_to_all: bool | None = None
    allowed_spokes: list[str] | None = None
    nat_masquerade: bool | None = None
    lan_interface: str | None = None
    persistent_keepalive: int | None = None
    webui_url: str | None = None
    failover_group: str | None = None
    failover_role: str | None = None
    failover_priority: int | None = None


class SpokeFailoverSwitchRequest(BaseModel):
    target_spoke_id: str | None = None


# ---------------------------------------------------------------------------
# Auth Endpoints
# ---------------------------------------------------------------------------
def _set_session_cookie(response: Response, username: str, role: str = "admin") -> None:
    token = serializer.dumps({"user": username, "role": role, "nonce": secrets.token_hex(8)})
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=os.getenv("COOKIE_SECURE", "true").lower() == "true",
        max_age=SESSION_MAX_AGE,
    )


def _sanitized_sso() -> dict[str, Any]:
    sso = store.get_sso()
    return {
        "enabled": sso.get("enabled", True),
        "allow_hub_sso": sso.get("allow_hub_sso", True),
        "allow_spoke_sso": sso.get("allow_spoke_sso", True),
        "token_ttl_sec": sso.get("token_ttl_sec", 60),
        "key_fingerprint": hashlib.sha256((sso.get("signing_key") or "").encode("utf-8")).hexdigest()[:12],
        "hub_webui_urls": sso.get("hub_webui_urls") or {},
        "users": [
            {
                **{k: v for k, v in u.items() if k not in ("password_hash", "mfa_secret", "mfa_pending_secret", "mfa_recovery_hashes")},
                "mfa_enabled": bool(u.get("mfa_enabled", False)),
                "recovery_codes_remaining": len(u.get("mfa_recovery_hashes") or []),
            }
            for u in sso.get("users", [])
        ],
    }


@app.post("/api/setup/complete")
def complete_first_boot_setup(body: SetupCompleteRequest, response: Response) -> dict[str, Any]:
    global ADMIN_USER, ADMIN_PASSWORD
    if not env_mgr.is_setup_required():
        raise HTTPException(status_code=409, detail="First-boot install wizard already completed.")
    if not env_mgr.verify_and_burn_install_key(body.install_key):
        raise HTTPException(status_code=403, detail="Invalid or already used One-Time Install Key.")
    uname = body.username.strip() or "admin"
    ADMIN_USER = uname
    ADMIN_PASSWORD = body.password
    env_updates: dict[str, Any] = {"ADMIN_USER": uname, "ADMIN_PASSWORD": body.password}
    hub_updates: dict[str, Any] = {}
    if body.public_endpoint.strip():
        env_updates["WG_HUB_ENDPOINT"] = body.public_endpoint.strip()
        hub_updates["public_endpoint"] = body.public_endpoint.strip()
    if body.base_domain.strip():
        env_updates["VARDNET_BASE_DOMAIN"] = body.base_domain.strip()
        hub_updates["base_domain"] = body.base_domain.strip()
    env_mgr.save_env_updates(env_updates)
    # Update admin user hash in persistent SSO store
    sso = store.get_sso()
    users = sso.get("users") or []
    admin_entry = next((u for u in users if u.get("role") == "admin"), None)
    if admin_entry:
        admin_entry["username"] = uname
        admin_entry["password_hash"] = hash_password(body.password)
        store.update_sso({"users": users})
    if hub_updates:
        store.update_hub(hub_updates)
    store.update_roaming_defaults({"client_isolation": body.client_isolation})
    _sync_wireguard()
    _set_session_cookie(response, uname, "admin")
    return {"ok": True, "user": uname, "setup_completed": True}


@app.get("/api/env")
def get_runtime_env(_user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    return {"items": env_mgr.list_env_view()}


@app.put("/api/env")
async def update_runtime_env(body: EnvUpdateRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    global ADMIN_USER, ADMIN_PASSWORD
    applied = env_mgr.save_env_updates(body.values)
    if "ADMIN_USER" in applied:
        ADMIN_USER = applied["ADMIN_USER"]
    if "ADMIN_PASSWORD" in applied:
        ADMIN_PASSWORD = applied["ADMIN_PASSWORD"]
    # Live-apply PQC, Hub, HA, and Obfuscation settings
    if "PQC_MODE" in applied or "PQC_CERT_ALGO" in applied:
        try:
            apply_pqc_settings(
                mode=applied.get("PQC_MODE"),
                cert_algo=applied.get("PQC_CERT_ALGO") if applied.get("PQC_CERT_ALGO") in ("ecdsa-p384", "ml-dsa-87") else None,
            )
        except Exception:
            pass
    hub_patch: dict[str, Any] = {}
    if "WG_HUB_ENDPOINT" in applied:
        hub_patch["public_endpoint"] = applied["WG_HUB_ENDPOINT"]
    if "WG_HUB_FAILOVER_ENDPOINTS" in applied:
        hub_patch["failover_endpoint"] = applied["WG_HUB_FAILOVER_ENDPOINTS"]
    if "WG_LISTEN_PORT" in applied and applied["WG_LISTEN_PORT"].isdigit():
        hub_patch["listen_port"] = int(applied["WG_LISTEN_PORT"])
    if "WG_MTU" in applied and applied["WG_MTU"].isdigit():
        hub_patch["mtu"] = int(applied["WG_MTU"])
    if "WG_DEFAULT_DNS" in applied:
        hub_patch["dns"] = applied["WG_DEFAULT_DNS"]
    if "VARDNET_BASE_DOMAIN" in applied:
        hub_patch["base_domain"] = applied["VARDNET_BASE_DOMAIN"]
    if "VARDNET_ACME_EMAIL" in applied:
        hub_patch["acme_email"] = applied["VARDNET_ACME_EMAIL"]
    if "VARDNET_NPM_ENABLED" in applied:
        hub_patch["npm_enabled"] = applied["VARDNET_NPM_ENABLED"].lower() == "true"
    if hub_patch:
        store.update_hub(hub_patch)
        _sync_wireguard()
    if "HA_HEARTBEAT_INTERVAL" in applied:
        ha_mgr.heartbeat_interval = float(applied["HA_HEARTBEAT_INTERVAL"])
    if "HA_FAILOVER_TIMEOUT" in applied:
        ha_mgr.failover_timeout = float(applied["HA_FAILOVER_TIMEOUT"])
    if "HA_AUTO_FAILBACK" in applied:
        ha_mgr.auto_failback = applied["HA_AUTO_FAILBACK"].lower() == "true"
    if "HA_QUORUM_ENFORCED" in applied:
        ha_mgr.quorum_enforced = applied["HA_QUORUM_ENFORCED"].lower() == "true"
    if "HA_SYNC_TOKEN" in applied:
        ha_mgr.sync_token = applied["HA_SYNC_TOKEN"]
    if any(k in applied for k in ("WG_TCP_OBFS_ENABLED", "WG_TCP_OBFS_PORT", "WG_TCP_OBFS_KEY")):
        await tcp_relay.apply(
            enabled=(applied["WG_TCP_OBFS_ENABLED"].lower() == "true") if "WG_TCP_OBFS_ENABLED" in applied else None,
            port=int(applied["WG_TCP_OBFS_PORT"]) if applied.get("WG_TCP_OBFS_PORT", "").isdigit() else None,
            secret=applied.get("WG_TCP_OBFS_KEY"),
            wg_port=store.get_hub()["listen_port"],
        )
    return {"ok": True, "applied_keys": sorted(applied.keys()), "items": env_mgr.list_env_view()}


@app.post("/api/auth/login")
def login(body: LoginRequest, response: Response) -> dict[str, Any]:
    sso = store.get_sso()
    matched_user = None
    for u in sso.get("users", []):
        if u.get("enabled", True) and hmac.compare_digest(body.username, u["username"]):
            if verify_password(body.password, u.get("password_hash", "")):
                matched_user = u
                break

    if matched_user is None:
        if hmac.compare_digest(body.username, ADMIN_USER) and hmac.compare_digest(
            body.password, ADMIN_PASSWORD
        ):
            matched_user = {"username": ADMIN_USER, "role": "admin", "mfa_enabled": False}
        else:
            _audit_event(
                actor=body.username or "unknown",
                action="AUTH_LOGIN_FAILED",
                target="hub-webui",
                severity="warn",
                alert_event="auth",
                alert_title="Failed Hub WebUI Login",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials."
            )

    if matched_user.get("mfa_enabled") and matched_user.get("mfa_secret"):
        totp_in = (body.totp_code or "").strip()
        rec_in = (body.recovery_code or "").strip()
        if not totp_in and not rec_in:
            return {"ok": False, "mfa_required": True, "user": matched_user["username"]}
        mfa_ok = False
        used_recovery = False
        if totp_in and verify_totp(matched_user["mfa_secret"], totp_in):
            mfa_ok = True
        elif rec_in:
            ok_rec, remaining = consume_recovery_code(rec_in, matched_user.get("mfa_recovery_hashes") or [])
            if ok_rec:
                mfa_ok = True
                used_recovery = True
                store.update_user_recovery_hashes(matched_user["username"], remaining)
                _audit_event(
                    actor=matched_user["username"],
                    action="AUTH_RECOVERY_CODE_USED",
                    target=matched_user["username"],
                    severity="warn",
                    detail={"remaining_codes": len(remaining)},
                    alert_event="mfa",
                    alert_title="MFA Recovery Code Used",
                )
        if not mfa_ok:
            _audit_event(
                actor=matched_user["username"],
                action="AUTH_MFA_FAILED",
                target=matched_user["username"],
                severity="warn",
                alert_event="auth",
                alert_title="Failed TOTP-MFA Challenge",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP or Recovery Code."
            )
        _audit_event(
            actor=matched_user["username"],
            action="AUTH_LOGIN_MFA_OK",
            target="hub-webui",
            severity="info",
            detail={"used_recovery": used_recovery},
        )
    else:
        _audit_event(actor=matched_user["username"], action="AUTH_LOGIN_OK", target="hub-webui", severity="info")

    _set_session_cookie(response, matched_user["username"], matched_user.get("role", "admin"))
    return {"ok": True, "mfa_required": False, "user": matched_user["username"], "role": matched_user.get("role", "admin")}


@app.get("/api/auth/sso/callback")
def hub_sso_callback(token: str = Query(...)) -> RedirectResponse:
    """Accepts a short-lived SSO ticket minted by another HA Hub over synced cluster signing_key."""
    sso = store.get_sso()
    if not (sso.get("enabled", True) and sso.get("allow_hub_sso", True)):
        raise HTTPException(status_code=403, detail="Hub-SSO ist deaktiviert.")
    try:
        payload = sso_mgr.verify_token(
            token=token,
            signing_key=sso["signing_key"],
            expected_audience=ha_mgr.node_id,
            consume=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    resp = RedirectResponse(url="/", status_code=302)
    _set_session_cookie(resp, str(payload["sub"]), str(payload.get("role", "admin")))
    return resp


@app.get("/api/auth/sso/authorize")
def hub_sso_authorize(
    request: Request,
    target_type: str = Query("spoke"),
    target_id: str = Query(...),
    redirect_uri: str = Query(...),
) -> RedirectResponse:
    """Spoke-initiated SSO broker: mints a one-time spoke token if user is already logged in."""
    try:
        session = _verify_session(request)
    except HTTPException:
        next_path = f"/api/auth/sso/authorize?target_type={quote(target_type)}&target_id={quote(target_id)}&redirect_uri={quote(redirect_uri, safe='')}"
        return RedirectResponse(url=f"/?sso_next={quote(next_path, safe='')}", status_code=302)

    sso = store.get_sso()
    if not sso.get("enabled", True):
        raise HTTPException(status_code=403, detail="SSO ist deaktiviert.")

    signing_key = sso["signing_key"]
    if target_type == "spoke":
        if not sso.get("allow_spoke_sso", True):
            raise HTTPException(status_code=403, detail="Spoke-SSO ist deaktiviert.")
        spoke = store.get_spoke(target_id) or next(
            (s for s in store.list_spokes() if s["name"] == target_id), None
        )
        if not spoke:
            raise HTTPException(status_code=404, detail="Spoke nicht gefunden.")
        key = derive_spoke_sso_key(signing_key, spoke["id"])
        aud = spoke["id"]
    else:
        key = signing_key
        aud = target_id

    tok = sso_mgr.issue_token(
        signing_key=key,
        username=session["user"],
        role=session["role"],
        issuer=ha_mgr.node_id,
        audience=aud,
        ttl_sec=int(sso.get("token_ttl_sec", 60)),
    )
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{sep}token={tok}", status_code=302)


@app.post("/api/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@app.get("/api/auth/me")
def me(request: Request) -> dict[str, Any]:
    pqc_cfg = get_current_pqc_config()
    tls_info = {
        "protocol": request.headers.get("X-TLS-Protocol", "direct"),
        "cipher": request.headers.get("X-TLS-Cipher", ""),
        "kem_group": request.headers.get("X-TLS-Curve", ""),
        "pqc_mode": pqc_cfg["mode"],
        "cert_algo": pqc_cfg["cert_algo"],
        "configured_groups": pqc_cfg["configured_groups"],
    }
    try:
        session = _verify_session(request)
        return {"authenticated": True, "setup_required": env_mgr.is_setup_required(), "user": session["user"], "role": session["role"], "tls": tls_info}
    except HTTPException:
        return {"authenticated": False, "setup_required": env_mgr.is_setup_required(), "user": None, "role": None, "tls": tls_info}


# ---------------------------------------------------------------------------
# Status, Hub & PQC Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/status")
def get_status(request: Request, _user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    hub = store.get_hub()
    spokes = store.list_spokes()
    ip_map = {s["public_key"]: s["tunnel_ip_v4"] for s in spokes}
    telemetry = wg_mgr.get_peer_telemetry(hub["interface"], spoke_ip_by_pubkey=ip_map)

    online_count = sum(
        1 for s in spokes if telemetry.get(s["public_key"], {}).get("status") == "online"
    )
    all_cidrs = [c for s in spokes if s.get("enabled", True) for c in s.get("lan_subnets", [])]
    v4_count = sum(1 for c in all_cidrs if classify_cidr(c) == "ipv4")
    ula_count = sum(1 for c in all_cidrs if classify_cidr(c) == "ipv6-ula")
    gua_count = sum(1 for c in all_cidrs if classify_cidr(c) == "ipv6-gua")

    pqc_cfg = get_current_pqc_config()

    return {
        "hub": {
            "interface": hub["interface"],
            "public_endpoint": hub["public_endpoint"],
            "failover_endpoint": hub.get("failover_endpoint", ""),
            "failover_endpoints": hub.get("failover_endpoints", []),
            "listen_port": hub["listen_port"],
            "tunnel_cidr_v4": hub["tunnel_cidr_v4"],
            "tunnel_ip_v4": hub["tunnel_ip_v4"],
            "tunnel_cidr_v6": hub["tunnel_cidr_v6"],
            "tunnel_ip_v6": hub["tunnel_ip_v6"],
            "public_key": hub["public_key"],
            "mtu": hub["mtu"],
            "dns": hub["dns"],
            "base_domain": hub.get("base_domain", ""),
            "acme_email": hub.get("acme_email", ""),
            "npm_enabled": bool(hub.get("npm_enabled", False)),
            "node_fqdn": f"{ha_mgr.node_id}.{hub['base_domain']}" if hub.get("base_domain") else "",
        },
        "wireguard": {
            "live_mode": wg_mgr.live_mode,
            "interface_active": wg_mgr.interface_active,
            "last_error": wg_mgr.last_error,
            "spokes_total": len(spokes),
            "spokes_enabled": sum(1 for s in spokes if s.get("enabled", True)),
            "spokes_online": online_count,
            "routed_lan_subnets": len(all_cidrs),
            "routed_v4": v4_count,
            "routed_v6_ula": ula_count,
            "routed_v6_gua": gua_count,
        },
        "ha": ha_mgr.status(),
        "direct_links": store.list_direct_links(),
        "gateways": gw_mgr.status(store.snapshot()),
        "obfs": tcp_relay.status(),
        "sso": _sanitized_sso(),
        "security": {
            "audit": audit_mgr.verify_chain(),
            "key_rotation_reminder_days": int(store.get_monitoring().get("key_rotation_reminder_days", 90)),
            "overdue_key_rotations": sum(
                1
                for sp in spokes
                if int(store.get_monitoring().get("key_rotation_reminder_days", 90)) > 0
                and compute_key_age_days(sp.get("keys_rotated_at") or sp.get("created_at"))
                >= int(store.get_monitoring().get("key_rotation_reminder_days", 90))
            ),
            "webhooks_enabled": sum(1 for h in store.get_monitoring().get("webhooks", []) if h.get("enabled", True)),
            "metrics_enabled": bool(store.get_monitoring().get("metrics_enabled", True)),
        },
        "pqc": {
            **pqc_cfg,
            "negotiated_protocol": request.headers.get("X-TLS-Protocol", "direct"),
            "negotiated_cipher": request.headers.get("X-TLS-Cipher", ""),
            "negotiated_kem": request.headers.get("X-TLS-Curve", ""),
        },
    }


@app.put("/api/hub")
def update_hub(body: HubUpdateRequest, _user: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    _require_quorum_write()
    try:
        hub = store.update_hub(body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    hub.pop("private_key", None)
    return hub


@app.put("/api/pqc")
def update_pqc(body: PQCUpdateRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        return apply_pqc_settings(mode=body.mode, cert_algo=body.cert_algo)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/pqc/cert-upload")
def upload_custom_cert(body: CustomCertUploadRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        return install_custom_cert(body.cert_pem, body.key_pem, body.ca_chain_pem)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/pqc/certbot")
def run_certbot_acme(body: CertbotRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        return issue_certbot_cert(body.domain, body.email, staging=body.staging)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/npm/config")
def get_npm_proxy_hosts(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    """Generate Nginx Proxy Manager (NPM) Proxy Host specs + ACME & PQC custom Nginx config for all Hubs & Spokes."""
    snap = store.snapshot()
    hub = snap["hub"]
    bd = hub.get("base_domain") or "vpn.example.com"
    ha_st = ha_mgr.status()
    hosts: list[dict[str, Any]] = [
        {
            "type": "hub",
            "id": ha_st["node_id"],
            "domain": f"{ha_st['node_id']}.{bd}",
            "scheme": "https",
            "forward_host": ha_st["wg_ha_local_v4"].split("/")[0] if ha_st.get("wg_ha_local_v4") else "wg-hub",
            "forward_port": 8443,
            "acme_http01_port": 80,
            "websockets": True,
            "ssl_force": True,
        }
    ]
    for p in ha_st.get("peers", []):
        hosts.append(
            {
                "type": "hub",
                "id": p["node_id"],
                "domain": f"{p['node_id']}.{bd}",
                "scheme": "https",
                "forward_host": p.get("wg_ip_v4") or p["node_id"],
                "forward_port": 8443,
                "acme_http01_port": 80,
                "websockets": True,
                "ssl_force": True,
            }
        )
    for sp in snap.get("spokes", []):
        sub = (sp.get("subdomain") or sp["name"]).strip().lower()
        hosts.append(
            {
                "type": "spoke",
                "id": sp["id"],
                "name": sp["name"],
                "domain": f"{sub}.{bd}",
                "scheme": "https",
                "forward_host": sp["tunnel_ip_v4"],
                "forward_port": 8444,
                "acme_http01_port": 80,
                "websockets": True,
                "ssl_force": True,
            }
        )
    npm_advanced_snippet = (
        "# Paste into Nginx Proxy Manager -> Proxy Host -> Advanced -> Custom Nginx Configuration\n"
        "proxy_ssl_verify off;\n"
        "proxy_ssl_protocols TLSv1.3;\n"
        "proxy_set_header Host $http_host;\n"
        "proxy_set_header X-Forwarded-Host $http_host;\n"
        "proxy_set_header X-Forwarded-Proto $scheme;\n"
        "proxy_set_header X-Real-IP $remote_addr;\n"
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "location ^~ /.well-known/acme-challenge/ {\n"
        "    proxy_pass http://$server:80;\n"
        "}\n"
    )
    return {"base_domain": bd, "acme_email": hub.get("acme_email", ""), "hosts": hosts, "npm_advanced_snippet": npm_advanced_snippet}


@app.get("/api/connect/spoke/{spoke_id}/probe")
async def connect_probe_spoke(
    spoke_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> dict[str, Any]:
    """Connect from the Hub directly to a Spoke over the encrypted wg0 tunnel to inspect live health & telemetry."""
    spoke = store.get_spoke(spoke_id)
    if not spoke:
        raise HTTPException(status_code=404, detail="Spoke not found.")
    url = f"https://{spoke['tunnel_ip_v4']}:8444/healthz"
    try:
        async with httpx.AsyncClient(verify=False, timeout=3.5) as client:
            resp = await client.get(url)
        return {
            "ok": resp.status_code == 200,
            "spoke_id": spoke_id,
            "spoke_name": spoke["name"],
            "tunnel_url": f"https://{spoke['tunnel_ip_v4']}:8444",
            "webui_url": spoke.get("webui_url", ""),
            "health": resp.json() if resp.status_code == 200 else {"status_code": resp.status_code},
        }
    except Exception as exc:
        return {
            "ok": False,
            "spoke_id": spoke_id,
            "spoke_name": spoke["name"],
            "tunnel_url": f"https://{spoke['tunnel_ip_v4']}:8444",
            "webui_url": spoke.get("webui_url", ""),
            "error": str(exc),
        }


@app.get("/api/connect/hub/{node_id}/probe")
async def connect_probe_hub(
    node_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> dict[str, Any]:
    """Connect from this Hub directly to another HA Hub over the encrypted wg-ha mesh."""
    ha_st = ha_mgr.status()
    peer = next((p for p in ha_st.get("peers", []) if p["node_id"] == node_id), None)
    if not peer:
        raise HTTPException(status_code=404, detail=f"HA Peer Hub '{node_id}' not found.")
    url = f"http://{peer['wg_ip_v4']}:8000/healthz"
    sso_urls = (store.snapshot().get("sso") or {}).get("hub_webui_urls") or {}
    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            resp = await client.get(url)
        return {
            "ok": resp.status_code == 200,
            "node_id": node_id,
            "wg_ha_ip": peer["wg_ip_v4"],
            "webui_url": sso_urls.get(node_id, ""),
            "health": resp.json() if resp.status_code == 200 else {"status_code": resp.status_code},
        }
    except Exception as exc:
        return {
            "ok": False,
            "node_id": node_id,
            "wg_ha_ip": peer["wg_ip_v4"],
            "webui_url": sso_urls.get(node_id, ""),
            "error": str(exc),
        }


@app.get("/api/obfs")
def get_obfs(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return tcp_relay.status()


@app.put("/api/obfs")
async def update_obfs(body: TCPObfsUpdateRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        return await tcp_relay.apply(
            enabled=body.enabled,
            port=body.port,
            secret=body.secret,
            wg_port=store.get_hub()["listen_port"],
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# HA Failover Endpoints (Internal WireGuard `wg-ha` Sync + UI Controls)
# ---------------------------------------------------------------------------
@app.get("/api/ha/status")
def get_ha_status(_user: str = Depends(_verify_session)) -> dict[str, Any]:
    return ha_mgr.status()


@app.post("/api/ha/sync")
def ha_receive_sync(
    payload: dict[str, Any],
    x_ha_token: str = Header(default=""),
) -> dict[str, Any]:
    if not hmac.compare_digest(x_ha_token, ha_mgr.sync_token):
        raise HTTPException(status_code=403, detail="Ungültiges HA Sync Token.")
    ha_mgr.receive_sync(payload)
    return {"ok": True, "node_id": ha_mgr.node_id, "effective_state": ha_mgr.status()["effective_state"]}


@app.post("/api/ha/promote")
def ha_promote(_user: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    ha_mgr.promote("Manuelle Promotion über Web-UI")
    return ha_mgr.status()


@app.post("/api/ha/demote")
def ha_demote(_user: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    ha_mgr.demote("Manuelles Step-Down über Web-UI")
    return ha_mgr.status()


@app.post("/api/ha/push")
async def ha_push(_user: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    return await ha_mgr.force_sync_now()


# ---------------------------------------------------------------------------
# Spoke CRUD & Config Export Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/spokes")
def list_spokes(_user: dict[str, str] = Depends(_verify_session)) -> list[dict[str, Any]]:
    hub = store.get_hub()
    spokes = store.list_spokes()
    ip_map = {s["public_key"]: s["tunnel_ip_v4"] for s in spokes}
    telemetry = wg_mgr.get_peer_telemetry(hub["interface"], spoke_ip_by_pubkey=ip_map)
    ha_mgr.local_online_spokes = [
        s["id"] for s in spokes if telemetry.get(s["public_key"], {}).get("status") == "online"
    ]
    transit_map = ha_mgr.get_remote_spoke_transit_map()

    result = []
    for s in spokes:
        item = {k: v for k, v in s.items() if k != "private_key"}
        item["subnet_tags"] = [
            {"cidr": c, "kind": classify_cidr(c)} for c in s.get("lan_subnets", [])
        ]
        tel = telemetry.get(
            s["public_key"],
            {
                "endpoint": None,
                "latest_handshake": 0,
                "handshake_age_sec": None,
                "rx_bytes": 0,
                "tx_bytes": 0,
                "rx_mbps": 0.0,
                "tx_mbps": 0.0,
                "rtt_ms": None,
                "metric": 999,
                "quality": 0,
                "tier": "DOWN",
                "status": "offline",
            },
        )
        if s["id"] in transit_map:
            item["connected_hub"] = transit_map[s["id"]]["peer_hub"]
        else:
            item["connected_hub"] = ha_mgr.node_id
        item["telemetry"] = tel
        item["reachable_spokes"] = [
            peer["id"] for peer in spokes if spokes_can_communicate(s, peer)
        ]
        result.append(item)
    return result


@app.post("/api/spokes", status_code=201)
def create_spoke(body: SpokeCreateRequest, _user: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    try:
        spoke = store.create_spoke(body.model_dump())
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    spoke.pop("private_key", None)
    return spoke


@app.put("/api/spokes/{spoke_id}")
def update_spoke(
    spoke_id: str, body: SpokeUpdateRequest, _user: dict[str, str] = Depends(_require_operator)
) -> dict[str, Any]:
    try:
        spoke = store.update_spoke(spoke_id, body.model_dump(exclude_unset=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    spoke.pop("private_key", None)
    return spoke


@app.delete("/api/spokes/{spoke_id}")
def delete_spoke(spoke_id: str, _user: dict[str, str] = Depends(_require_operator)) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_spoke(spoke_id):
        raise HTTPException(status_code=404, detail="Spoke not found.")
    _sync_wireguard()
    return {"ok": True}


@app.post("/api/spokes/{spoke_id}/push-config")
async def push_single_spoke_config(
    spoke_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    return await push_config_to_spoke(spoke_id)


@app.post("/api/spokes/push-config")
async def push_all_spokes_config(
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    spokes = [s for s in store.list_spokes() if s.get("enabled", True)]
    results = []
    for s in spokes:
        results.append(await push_config_to_spoke(s["id"]))
    return {"ok": all(r["ok"] for r in results) if results else True, "results": results}


@app.get("/api/spokes/{spoke_id}/config")
def get_spoke_config(spoke_id: str, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    snap = store.snapshot()
    spoke = store.get_spoke(spoke_id)
    if spoke is None:
        raise HTTPException(status_code=404, detail="Spoke nicht gefunden.")

    wg_conf = wg_mgr.render_spoke_config(snap, spoke_id)
    compose_yml = wg_mgr.render_spoke_compose(snap, spoke_id)
    bundle = wg_mgr.render_spoke_bundle(snap, spoke_id)

    remote_lans: list[dict[str, str]] = []
    for peer in snap["spokes"]:
        if spokes_can_communicate(spoke, peer):
            for cidr in peer.get("lan_subnets", []):
                remote_lans.append(
                    {"spoke": peer["name"], "cidr": cidr, "kind": classify_cidr(cidr)}
                )

    return {
        "spoke_id": spoke_id,
        "spoke_name": spoke["name"],
        "wg_conf": wg_conf,
        "docker_compose": compose_yml,
        "bundle": bundle,
        "remote_lans": remote_lans,
    }


@app.get("/api/spokes/{spoke_id}/download")
def download_spoke_config(spoke_id: str, _user: str = Depends(_verify_session)) -> PlainTextResponse:
    snap = store.snapshot()
    spoke = store.get_spoke(spoke_id)
    if spoke is None:
        raise HTTPException(status_code=404, detail="Spoke nicht gefunden.")
    wg_conf = wg_mgr.render_spoke_config(snap, spoke_id)
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in spoke["name"].lower())
    return PlainTextResponse(
        content=wg_conf,
        headers={"Content-Disposition": f'attachment; filename="wg0-{safe}.conf"'},
    )


@app.get("/api/diagnostics")
def get_diagnostics(_user: str = Depends(_verify_session)) -> dict[str, str]:
    hub = store.get_hub()
    return wg_mgr.get_diagnostics(hub["interface"])


@app.get("/api/routing-overview")
def get_routing_overview(_user: str = Depends(_verify_session)) -> dict[str, Any]:
    """
    Live 'What -> Where -> Via' routing overview across all Spokes, HA Hubs (wg-ha transit),
    and cross-protocol gateways (OpenVPN tun0 & SoftEther tap_se).
    """
    snap = store.snapshot()
    hub = snap["hub"]
    spokes = [s for s in snap["spokes"] if s.get("enabled", True)]
    telemetry = wg_mgr.get_peer_telemetry(hub["interface"])
    transit_map = ha_mgr.get_remote_spoke_transit_map()
    gws = snap.get("gateways") or {}

    def spoke_hub(s: dict[str, Any]) -> str:
        return transit_map[s["id"]]["peer_hub"] if s["id"] in transit_map else ha_mgr.node_id

    routes: list[dict[str, Any]] = []
    direct_by_pair: dict[frozenset[str], dict[str, Any]] = {
        frozenset((dl["spoke_a_id"], dl["spoke_b_id"])): dl
        for dl in snap.get("direct_links", [])
        if dl.get("enabled", True)
    }

    # 1. Inter-Spoke LAN-to-LAN routes (IPv4, IPv6 ULA & IPv6 GUA)
    for src in spokes:
        src_hub = spoke_hub(src)
        src_tel = telemetry.get(src["public_key"], {})
        for dst in spokes:
            if not spokes_can_communicate(src, dst):
                continue
            dst_hub = spoke_hub(dst)
            dst_tel = telemetry.get(dst["public_key"], {})
            same_hub = src_hub == dst_hub
            if same_hub:
                via_path = f"wg0 ({src_hub}) -> wg0"
                hop_type = "LOCAL-HUB"
                transit_cost = 0
            else:
                hop = transit_map.get(dst["id"])
                via_ip = hop["via_v4"] if hop else "wg-ha"
                via_path = f"wg0 ({src_hub}) -> wg-ha ({via_ip}) -> {dst_hub} -> wg0"
                hop_type = "CROSS-HUB"
                transit_cost = 5

            m_src = src_tel.get("metric", 25) if src_tel.get("status") == "online" else 999
            m_dst = dst_tel.get("metric", 25) if dst_tel.get("status") == "online" else 999
            path_metric = 999 if (m_src >= 999 or m_dst >= 999) else (m_src + m_dst + transit_cost)
            live_state = "LIVE" if path_metric < 999 else "STANDBY"

            dl = direct_by_pair.get(frozenset((src["id"], dst["id"])))
            if dl:
                site_tag = f" [{dl['site_label']}]" if dl.get("site_label") else ""
                fb_note = f" | Failover: {via_path}" if dl.get("failover_via_hub", True) else " | No Hub Failover"
                via_path = f"wg-direct{site_tag} (M:{dl.get('metric_direct', 50)}){fb_note}"
                hop_type = "DIRECT+FAILOVER" if dl.get("failover_via_hub", True) else "DIRECT-ONLY"
                path_metric = int(dl.get("metric_direct", 50))
                live_state = "DIRECT"

            for cidr in dst.get("lan_subnets", []):
                routes.append(
                    {
                        "source": src["name"],
                        "source_nets": ", ".join(src.get("lan_subnets", [])) or src["tunnel_ip_v4"],
                        "destination": dst["name"],
                        "target_cidr": cidr,
                        "cidr_kind": classify_cidr(cidr),
                        "via": via_path,
                        "hop_type": hop_type,
                        "protocol": "WG-DIRECT <-> HUB-FAILOVER" if dl else "WIREGUARD <-> WIREGUARD",
                        "metric": path_metric,
                        "status": live_state,
                    }
                )

    # 2. Cross-Protocol Gateway Routes (OpenVPN tun0 & SoftEther tap_se -> Spokes)
    for gw_key, iface, proto_label in (
        ("openvpn", "tun0", "OPENVPN <-> WIREGUARD"),
        ("softether", "tap_se", "SOFTETHER <-> WIREGUARD"),
    ):
        gw = gws.get(gw_key) or {}
        if not gw.get("enabled"):
            continue
        gw_src_nets = f"{gw.get('subnet_v4', '')}, {gw.get('subnet_v6', '')}"
        for dst in spokes:
            dst_hub = spoke_hub(dst)
            same_hub = dst_hub == ha_mgr.node_id
            via_path = (
                f"{iface} ({ha_mgr.node_id}) -> wg0"
                if same_hub
                else f"{iface} ({ha_mgr.node_id}) -> wg-ha -> {dst_hub} -> wg0"
            )
            for cidr in dst.get("lan_subnets", []):
                routes.append(
                    {
                        "source": f"{gw_key.upper()} Clients",
                        "source_nets": gw_src_nets,
                        "destination": dst["name"],
                        "target_cidr": cidr,
                        "cidr_kind": classify_cidr(cidr),
                        "via": via_path,
                        "hop_type": "X-PROTO" if same_hub else "X-PROTO+HA",
                        "protocol": proto_label,
                        "metric": 22 if same_hub else 28,
                        "status": "LIVE",
                    }
                )

    return {
        "updated_at": snap.get("updated_at"),
        "ha_mode": ha_mgr.ha_mode,
        "total_routes": len(routes),
        "routes": routes,
    }


# ---------------------------------------------------------------------------
# Roaming Clients (Mobile / Desktop QR, Key-Burn, One-Time Share, L3/L4, Expiry)
# ---------------------------------------------------------------------------
@app.get("/api/roaming/defaults")
def get_roaming_defaults(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return store.get_roaming_defaults()


@app.put("/api/roaming/defaults")
def update_roaming_defaults(
    body: RoamingDefaultsRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    res = store.update_roaming_defaults(body.model_dump(exclude_none=True))
    _sync_wireguard()
    return res


@app.get("/api/clients")
def list_roaming_clients(_user: dict[str, str] = Depends(_verify_session)) -> list[dict[str, Any]]:
    hub = store.get_hub()
    tel = wg_mgr.get_peer_telemetry(hub["interface"])
    out = []
    for c in store.list_roaming_clients():
        item = {k: v for k, v in c.items() if k != "private_key"}
        item["expired"] = StateStore.is_client_expired(c)
        item["has_private_key"] = bool(c.get("private_key"))
        item["telemetry"] = tel.get(c["public_key"], {"status": "offline", "rx_bytes": 0, "tx_bytes": 0})
        out.append(item)
    return out


@app.post("/api/clients", status_code=201)
def create_roaming_client(
    body: RoamingClientCreateRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        cli = store.create_roaming_client(body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    configs = wg_mgr.render_roaming_client_configs(store.snapshot(), cli)
    safe = {k: v for k, v in cli.items() if k != "private_key"}
    return {"client": safe, **configs}


@app.put("/api/clients/{client_id}")
def update_roaming_client(
    client_id: str,
    body: RoamingClientUpdateRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        cli = store.update_roaming_client(client_id, body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    cli.pop("private_key", None)
    return cli


@app.delete("/api/clients/{client_id}")
def delete_roaming_client(
    client_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_roaming_client(client_id):
        raise HTTPException(status_code=404, detail="Roaming client not found.")
    _sync_wireguard()
    return {"ok": True}


@app.get("/api/clients/{client_id}/configs")
def get_roaming_client_configs(
    client_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> dict[str, Any]:
    cli = store.get_roaming_client(client_id)
    if not cli:
        raise HTTPException(status_code=404, detail="Roaming client not found.")
    return wg_mgr.render_roaming_client_configs(store.snapshot(), cli)


@app.post("/api/clients/{client_id}/confirm-reset")
def confirm_reset_client_key(
    client_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    """Reset after Save/Confirm: permanently burn the client's private key from Hub storage."""
    _require_quorum_write()
    try:
        cli = store.burn_roaming_client_private_key(client_id)
    except StateError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"ok": True, "client_id": cli["id"], "key_reset_done": True}


@app.post("/api/clients/{client_id}/reissue-key")
def reissue_client_key(
    client_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    """Generate a new keypair + PSK for a lost device and sync wg0."""
    _require_quorum_write()
    try:
        cli = store.reissue_roaming_client_key(client_id)
    except StateError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _sync_wireguard()
    return wg_mgr.render_roaming_client_configs(store.snapshot(), cli)


@app.post("/api/clients/{client_id}/share")
def create_one_time_client_share(
    client_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        tok_info = store.create_client_share_token(client_id)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {**tok_info, "share_path": f"/api/share/client/{tok_info['token']}"}


@app.get("/api/share/client/{token}")
def consume_one_time_client_share(token: str) -> dict[str, Any]:
    """One-time unauthenticated retrieval of Roaming Client configs; burns token & private key immediately."""
    snap_before = store.snapshot()
    cli = store.consume_client_share_token(token)
    if not cli:
        raise HTTPException(status_code=404, detail="Share link invalid, expired, or already used.")
    configs = wg_mgr.render_roaming_client_configs(snap_before, cli)
    return {"client_name": cli["name"], "burned": True, **configs}


@app.post("/api/internal/spoke-gua-update")
async def receive_spoke_gua_update(
    request: Request,
    x_vardnet_spoke_id: str = Header(default=""),
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    """Receive an HMAC-SHA256 signed dynamic IPv6 GUA prefix update from a Spoke over wg0."""
    _require_quorum_write()
    spoke = store.get_spoke(x_vardnet_spoke_id) or next(
        (s for s in store.list_spokes() if s["name"] == x_vardnet_spoke_id), None
    )
    if not spoke:
        raise HTTPException(status_code=404, detail="Spoke not found.")
    signing_key = (store.get_sso() or {}).get("signing_key") or ""
    spoke_key = derive_spoke_sso_key(signing_key, spoke["id"])
    try:
        ts_int = int(x_vardnet_timestamp)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid timestamp.") from exc
    if abs(int(time.time()) - ts_int) > 90:
        raise HTTPException(status_code=401, detail="Timestamp expired.")
    raw = await request.body()
    expected = sign_spoke_push_payload(spoke_key, x_vardnet_timestamp, raw)
    if not hmac.compare_digest(expected, x_vardnet_signature):
        raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 signature.")
    payload = json.loads(raw.decode("utf-8"))
    new_gua = str(payload.get("gua_prefix") or "").strip()
    try:
        updated = store.update_spoke_gua_prefix(spoke["id"], new_gua)
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return {"ok": True, "spoke_id": updated["id"], "lan_subnets": updated["lan_subnets"]}


@app.get("/api/update-check")
async def check_github_updates(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    """Check GitHub Releases (itmkoeln/vardnet) for a newer VardNet version (cached 1h)."""
    now = time.time()
    if _update_cache["data"] and (now - _update_cache["ts"]) < 3600:
        return _update_cache["data"]
    result = {
        "current_version": CURRENT_VERSION,
        "latest_version": CURRENT_VERSION,
        "update_available": False,
        "release_url": "https://github.com/itmkoeln/vardnet/releases",
    }
    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            r = await client.get(
                "https://api.github.com/repos/itmkoeln/vardnet/releases/latest",
                headers={"Accept": "application/vnd.github+json"},
            )
            if r.status_code == 200:
                rel = r.json()
                tag = str(rel.get("tag_name") or "").lstrip("v")
                if tag:
                    result["latest_version"] = tag
                    result["release_url"] = rel.get("html_url") or result["release_url"]
                    result["update_available"] = tag != CURRENT_VERSION and tag > CURRENT_VERSION
    except Exception:
        pass
    _update_cache["ts"] = now
    _update_cache["data"] = result
    return result


@app.get("/api/spoke-failover")
def get_spoke_failover_groups(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    """List all Spoke A/B Failover Groups, active winner, standby members, and shared LAN subnets."""
    snap = store.snapshot()
    online = _online_spoke_ids_clusterwide()
    winners = elect_spoke_failover_winners(snap, online)
    pins = snap.get("spoke_failover_pins") or {}
    groups_map: dict[str, list[dict[str, Any]]] = {}
    for s in snap.get("spokes", []):
        grp = (s.get("failover_group") or "").strip().lower()
        if grp:
            groups_map.setdefault(grp, []).append(s)

    groups_out = []
    for grp, members in sorted(groups_map.items()):
        winner_id = winners.get(grp)
        shared_nets = sorted({c for m in members for c in m.get("lan_subnets", [])})
        groups_out.append(
            {
                "group": grp,
                "active_spoke_id": winner_id,
                "pinned_spoke_id": pins.get(grp),
                "shared_lan_subnets": shared_nets,
                "members": [
                    {
                        "id": m["id"],
                        "name": m["name"],
                        "role": m.get("failover_role") or "A",
                        "priority": int(m.get("failover_priority", 100)),
                        "tunnel_ip_v4": m["tunnel_ip_v4"],
                        "online": m["id"] in online,
                        "enabled": bool(m.get("enabled", True)),
                        "is_active": m["id"] == winner_id,
                    }
                    for m in sorted(members, key=lambda x: -int(x.get("failover_priority", 100)))
                ],
            }
        )
    return {"groups": groups_out}


@app.post("/api/spoke-failover/{group}/switch")
def switch_spoke_failover_group(
    group: str,
    body: SpokeFailoverSwitchRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    """Manually switch active Spoke A <-> B in a failover group (or clear pin for automatic election)."""
    _require_quorum_write()
    grp = group.strip().lower()
    snap = store.snapshot()
    members = [
        s for s in snap.get("spokes", [])
        if (s.get("failover_group") or "").strip().lower() == grp and s.get("enabled", True)
    ]
    if not members:
        raise HTTPException(status_code=404, detail=f"Spoke failover group '{grp}' not found.")

    target_id = body.target_spoke_id
    if target_id == "auto":
        store.set_spoke_failover_pin(grp, None)
    else:
        if not target_id:
            # Toggle to the other member
            cur_winner = elect_spoke_failover_winners(snap, _online_spoke_ids_clusterwide()).get(grp)
            other = next((m for m in members if m["id"] != cur_winner), members[0])
            target_id = other["id"]
        try:
            store.set_spoke_failover_pin(grp, target_id)
        except StateError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return get_spoke_failover_groups(_user)


# ---------------------------------------------------------------------------
# Optional Direct Spoke-to-Spoke Links (Same-Site Mesh + Hub Failover)
# ---------------------------------------------------------------------------
@app.get("/api/direct-links")
def list_direct_links(_user: dict[str, str] = Depends(_verify_session)) -> list[dict[str, Any]]:
    spokes_by_id = {s["id"]: s for s in store.list_spokes()}
    out = []
    for dl in store.list_direct_links():
        sa = spokes_by_id.get(dl["spoke_a_id"], {})
        sb = spokes_by_id.get(dl["spoke_b_id"], {})
        out.append(
            {
                **dl,
                "spoke_a_name": sa.get("name", dl["spoke_a_id"]),
                "spoke_b_name": sb.get("name", dl["spoke_b_id"]),
            }
        )
    return out


@app.post("/api/direct-links", status_code=201)
def create_direct_link(
    body: DirectLinkCreateRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        entry = store.create_direct_link(body.model_dump())
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return entry


@app.put("/api/direct-links/{link_id}")
def update_direct_link(
    link_id: str,
    body: DirectLinkUpdateRequest,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        entry = store.update_direct_link(link_id, body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return entry


@app.delete("/api/direct-links/{link_id}")
def delete_direct_link(
    link_id: str,
    _user: dict[str, str] = Depends(_require_operator),
) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_direct_link(link_id):
        raise HTTPException(status_code=404, detail="Direct link not found.")
    _sync_wireguard()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Cross-Protocol Gateways (OpenVPN & SoftEther) Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/gateways")
def get_gateways(_user: str = Depends(_verify_session)) -> dict[str, Any]:
    return gw_mgr.status(store.snapshot())


@app.put("/api/gateways/openvpn")
def update_openvpn(body: OpenVPNUpdateRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        store.update_openvpn(body.model_dump(exclude_none=True))
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return gw_mgr.status(store.snapshot())["openvpn"]


@app.post("/api/gateways/openvpn/clients", status_code=201)
def create_openvpn_client(body: OpenVPNClientCreateRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        entry = store.add_openvpn_client(body.name)
        gw_mgr.generate_ovpn_client_certs(entry["name"])
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return entry


@app.delete("/api/gateways/openvpn/clients/{client_id}")
def delete_openvpn_client(client_id: str, _user: str = Depends(_verify_session)) -> dict[str, bool]:
    if not store.delete_openvpn_client(client_id):
        raise HTTPException(status_code=404, detail="OpenVPN-Client nicht gefunden.")
    return {"ok": True}


@app.get("/api/gateways/openvpn/clients/{client_id}/ovpn")
def download_ovpn_profile(client_id: str, _user: str = Depends(_verify_session)) -> PlainTextResponse:
    snap = store.snapshot()
    client = next((c for c in snap["gateways"]["openvpn"]["clients"] if c["id"] == client_id), None)
    if client is None:
        raise HTTPException(status_code=404, detail="OpenVPN-Client nicht gefunden.")
    content = gw_mgr.render_ovpn_client_profile(snap, client["name"])
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in client["name"].lower())
    return PlainTextResponse(
        content=content,
        headers={"Content-Disposition": f'attachment; filename="{safe}.ovpn"'},
    )


@app.put("/api/gateways/softether")
def update_softether(body: SoftEtherUpdateRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        store.update_softether(body.model_dump(exclude_none=True))
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return gw_mgr.status(store.snapshot())["softether"]


@app.post("/api/gateways/softether/users", status_code=201)
def create_softether_user(body: SoftEtherUserCreateRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        entry = store.add_softether_user(body.username, body.password)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return entry


@app.delete("/api/gateways/softether/users/{user_id}")
def delete_softether_user(user_id: str, _user: str = Depends(_verify_session)) -> dict[str, bool]:
    if not store.delete_softether_user(user_id):
        raise HTTPException(status_code=404, detail="SoftEther-Benutzer nicht gefunden.")
    _sync_wireguard()
    return {"ok": True}


@app.get("/api/gateways/softether/users/{user_id}/profile")
def download_softether_profile(user_id: str, _user: str = Depends(_verify_session)) -> PlainTextResponse:
    snap = store.snapshot()
    user = next((u for u in snap["gateways"]["softether"]["users"] if u["id"] == user_id), None)
    if user is None:
        raise HTTPException(status_code=404, detail="SoftEther-Benutzer nicht gefunden.")
    content = gw_mgr.render_softether_client_guide(snap, user["username"], user["password"])
    return PlainTextResponse(
        content=content,
        headers={"Content-Disposition": f'attachment; filename="softether-{user["username"]}.txt"'},
    )


@app.get("/api/gateways/softether/users/{user_id}/sstp")
def download_softether_sstp_profile(
    user_id: str,
    fmt: str = Query("windows"),
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    snap = store.snapshot()
    user = next((u for u in snap["gateways"]["softether"]["users"] if u["id"] == user_id), None)
    if user is None:
        raise HTTPException(status_code=404, detail="SoftEther user not found.")
    fname, content = gw_mgr.render_sstp_client_script(snap, user["username"], fmt=fmt)
    return PlainTextResponse(
        content=content,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# ---------------------------------------------------------------------------
# Encrypted Backups ONLY (AES-256-GCM + PBKDF2-HMAC-SHA256; Plaintext Disabled)
# ---------------------------------------------------------------------------
@app.get("/api/config/export")
def export_full_config_disabled(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    raise HTTPException(
        status_code=400,
        detail=(
            "Plaintext secret export is permanently disabled in VardNet >= 2026.9.0.0. "
            "Use POST /api/config/export-encrypted with an AES-256-GCM passphrase (>= 12 chars)."
        ),
    )


@app.post("/api/config/export-encrypted")
def export_encrypted_config(
    body: EncryptedBackupExportRequest,
    session: dict[str, str] = Depends(_require_admin),
) -> dict[str, Any]:
    snap = store.snapshot()
    snap["pqc"] = {
        "mode": get_current_pqc_config()["mode"],
        "cert_algo": get_current_pqc_config()["cert_algo"],
    }
    snap["app"] = "vardnet-hub"
    try:
        envelope = encrypt_backup_bundle(snap, body.passphrase, version=CURRENT_VERSION)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit_event(
        actor=session["user"],
        action="BACKUP_ENCRYPTED_EXPORT",
        target="state.json",
        severity="info",
        detail={"cipher": envelope["cipher"], "revision": snap.get("revision")},
        alert_event="backup",
        alert_title="Encrypted Hub Backup Exported",
    )
    return envelope


@app.post("/api/config/import-encrypted")
def import_encrypted_config(
    body: EncryptedBackupImportRequest,
    session: dict[str, str] = Depends(_require_admin),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        bundle = decrypt_backup_bundle(body.envelope, body.passphrase)
        res = store.import_bundle(
            bundle,
            include_hub=body.include_hub,
            include_spokes=body.include_spokes,
            include_openvpn=body.include_openvpn,
            include_softether=body.include_softether,
            include_sso=body.include_sso,
        )
        if body.include_pqc and isinstance(bundle.get("pqc"), dict):
            pqc_data = bundle["pqc"]
            apply_pqc_settings(mode=pqc_data.get("mode"), cert_algo=pqc_data.get("cert_algo"))
            res["imported_sections"].append("pqc")
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    _audit_event(
        actor=session["user"],
        action="BACKUP_ENCRYPTED_IMPORT",
        target="state.json",
        severity="critical",
        detail={"sections": res.get("imported_sections", [])},
        alert_event="backup",
        alert_title="Encrypted Hub Backup Restored",
    )
    return res


@app.post("/api/config/import")
def import_full_config(body: HubConfigImportRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        res = store.import_bundle(
            body.bundle,
            include_hub=body.include_hub,
            include_spokes=body.include_spokes,
            include_openvpn=body.include_openvpn,
            include_softether=body.include_softether,
            include_sso=body.include_sso,
        )
        if body.include_pqc and isinstance(body.bundle.get("pqc"), dict):
            pqc_data = body.bundle["pqc"]
            apply_pqc_settings(mode=pqc_data.get("mode"), cert_algo=pqc_data.get("cert_algo"))
            res["imported_sections"].append("pqc")
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return res


@app.post("/api/gateways/openvpn/import")
def import_openvpn_raw(body: RawTextImportRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        parsed = gw_mgr.parse_openvpn_import(body.content)
        store.update_openvpn(parsed)
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return gw_mgr.status(store.snapshot())["openvpn"]


@app.post("/api/gateways/softether/import")
def import_softether_raw(body: RawTextImportRequest, _user: str = Depends(_verify_session)) -> dict[str, Any]:
    try:
        parsed = gw_mgr.parse_softether_import(body.content)
        store.import_bundle({"softether": parsed}, include_hub=False, include_spokes=False, include_openvpn=False, include_softether=True)
    except (StateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return gw_mgr.status(store.snapshot())["softether"]


# ---------------------------------------------------------------------------
# SSO Management, Cluster User Sync & One-Time Ticket Issuance (Hub & Spoke)
# ---------------------------------------------------------------------------
@app.get("/api/sso/config")
def get_sso_config(_user: str = Depends(_verify_session)) -> dict[str, Any]:
    return _sanitized_sso()


@app.put("/api/sso/config")
def update_sso_config(body: SSOUpdateRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        store.update_sso(body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    return _sanitized_sso()


@app.post("/api/sso/rotate-key")
def rotate_sso_key(_user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    store.rotate_sso_key()
    _sync_wireguard()
    return _sanitized_sso()


@app.post("/api/sso/users", status_code=201)
def create_sso_user(body: SSOUserCreateRequest, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    try:
        return store.add_sso_user(body.username, body.password, body.role)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/sso/users/{user_id}")
def delete_sso_user(user_id: str, _user: dict[str, str] = Depends(_require_admin)) -> dict[str, bool]:
    try:
        if not store.delete_sso_user(user_id):
            raise HTTPException(status_code=404, detail="Benutzer nicht gefunden.")
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True}


@app.post("/api/sso/issue")
def issue_sso_ticket(body: SSOIssueRequest, session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    sso = store.get_sso()
    if not sso.get("enabled", True):
        raise HTTPException(status_code=403, detail="SSO ist deaktiviert.")

    ttl = int(sso.get("token_ttl_sec", 60))
    if body.target_type == "hub":
        if not sso.get("allow_hub_sso", True):
            raise HTTPException(status_code=403, detail="Hub-zu-Hub SSO ist deaktiviert.")
        base_url = (body.target_url or (sso.get("hub_webui_urls") or {}).get(body.target_id) or "").rstrip("/")
        tok = sso_mgr.issue_token(
            signing_key=sso["signing_key"],
            username=session["user"],
            role=session["role"],
            issuer=ha_mgr.node_id,
            audience=body.target_id,
            ttl_sec=ttl,
        )
        redirect_url = f"{base_url}/api/auth/sso/callback?token={tok}" if base_url else ""
        return {"token": tok, "target_type": "hub", "target_id": body.target_id, "redirect_url": redirect_url, "ttl_sec": ttl}

    if not sso.get("allow_spoke_sso", True):
        raise HTTPException(status_code=403, detail="Spoke-SSO ist deaktiviert.")
    spoke = store.get_spoke(body.target_id) or next(
        (s for s in store.list_spokes() if s["name"] == body.target_id), None
    )
    if spoke is None:
        raise HTTPException(status_code=404, detail="Spoke nicht gefunden.")
    spoke_key = derive_spoke_sso_key(sso["signing_key"], spoke["id"])
    base_url = (body.target_url or spoke.get("webui_url") or f"https://{spoke['tunnel_ip_v4']}:8444").rstrip("/")
    tok = sso_mgr.issue_token(
        signing_key=spoke_key,
        username=session["user"],
        role=session["role"],
        issuer=ha_mgr.node_id,
        audience=spoke["id"],
        ttl_sec=ttl,
    )
    return {
        "token": tok,
        "target_type": "spoke",
        "target_id": spoke["id"],
        "spoke_name": spoke["name"],
        "redirect_url": f"{base_url}/api/auth/sso/callback?token={tok}",
        "ttl_sec": ttl,
    }


# ---------------------------------------------------------------------------
# TOTP-MFA (RFC 6238) + 8 PBKDF2-Hashed One-Time Recovery Codes
# ---------------------------------------------------------------------------
@app.get("/api/mfa/status")
def get_mfa_status(session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    usr = store.get_user_by_username(session["user"])
    if not usr:
        return {"username": session["user"], "mfa_enabled": False, "recovery_codes_remaining": 0, "pending": False}
    return {
        "username": usr["username"],
        "mfa_enabled": bool(usr.get("mfa_enabled", False)),
        "recovery_codes_remaining": len(usr.get("mfa_recovery_hashes") or []),
        "pending": bool(usr.get("mfa_pending_secret")),
    }


@app.post("/api/mfa/enroll")
def enroll_mfa(session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    _require_quorum_write()
    secret = generate_totp_secret()
    try:
        store.begin_user_mfa_enrollment(session["user"], secret)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    uri = build_otpauth_uri(session["user"], secret, issuer=f"VardNet ({ha_mgr.node_id})")
    qr_svg = ""
    try:
        import io
        import segno

        buf = io.BytesIO()
        segno.make(uri, error="m").save(buf, kind="svg", xmldecl=False, scale=5, border=2, dark="#0b1220", light="#ffffff")
        qr_svg = buf.getvalue().decode("utf-8")
    except Exception:
        qr_svg = ""
    return {"username": session["user"], "secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg}


@app.post("/api/mfa/verify")
def verify_mfa_enrollment(body: MfaVerifyRequest, session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    _require_quorum_write()
    usr = store.get_user_by_username(session["user"])
    if not usr or not usr.get("mfa_pending_secret"):
        raise HTTPException(status_code=400, detail="No pending MFA enrollment. Click 'Enroll TOTP' first.")
    pending = usr["mfa_pending_secret"]
    if not verify_totp(pending, body.totp_code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP code. Check device clock and retry.")
    plain_codes, hashed_codes = generate_recovery_codes(count=8)
    store.confirm_user_mfa_enrollment(session["user"], pending, hashed_codes)
    _audit_event(
        actor=session["user"],
        action="MFA_ENABLED",
        target=session["user"],
        severity="info",
        detail={"recovery_codes_issued": len(plain_codes)},
        alert_event="mfa",
        alert_title="TOTP-MFA Enabled",
    )
    return {
        "ok": True,
        "username": session["user"],
        "mfa_enabled": True,
        "recovery_codes": plain_codes,
    }


@app.post("/api/mfa/disable")
def disable_mfa(body: MfaDisableRequest, session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    _require_quorum_write()
    usr = store.get_user_by_username(session["user"])
    if not usr or not verify_password(body.password, usr.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Password verification failed.")
    res = store.disable_user_mfa(session["user"])
    _audit_event(
        actor=session["user"],
        action="MFA_DISABLED",
        target=session["user"],
        severity="warn",
        alert_event="mfa",
        alert_title="TOTP-MFA Disabled",
    )
    return {"ok": True, **res}


# ---------------------------------------------------------------------------
# Tamper-Evident Hash-Chained Audit Log
# ---------------------------------------------------------------------------
@app.get("/api/audit")
def get_audit_log(
    limit: int = Query(100, ge=1, le=1000),
    severity: str | None = Query(None),
    action: str | None = Query(None),
    _user: dict[str, str] = Depends(_verify_session),
) -> dict[str, Any]:
    return {
        "integrity": audit_mgr.verify_chain(),
        "entries": audit_mgr.list_entries(limit=limit, severity=severity, action=action),
    }


@app.get("/api/audit/verify")
def verify_audit_chain(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return audit_mgr.verify_chain()


@app.get("/api/audit/export")
def export_audit_jsonl(_user: dict[str, str] = Depends(_require_admin)) -> PlainTextResponse:
    return PlainTextResponse(
        content=audit_mgr.export_jsonl(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="vardnet-audit.jsonl"'},
    )


# ---------------------------------------------------------------------------
# Prometheus /metrics (Bearer Token + Optional IP Allowlist) & Webhook Alerting
# ---------------------------------------------------------------------------
@app.get("/metrics")
def prometheus_metrics(request: Request) -> PlainTextResponse:
    mon = store.get_monitoring()
    if not mon.get("metrics_enabled", True):
        raise HTTPException(status_code=404, detail="Prometheus metrics endpoint is disabled.")
    client_ip = (
        request.headers.get("X-Real-IP")
        or request.headers.get("X-Forwarded-For")
        or (request.client.host if request.client else "")
    )
    ok, reason = verify_metrics_access(
        auth_header=request.headers.get("Authorization"),
        client_ip=client_ip,
        expected_token=str(mon.get("metrics_token") or ""),
        allowlist_cidrs=mon.get("metrics_allowlist") or [],
    )
    if not ok:
        raise HTTPException(status_code=403, detail=reason)
    snap = store.snapshot()
    tel = wg_mgr.get_peer_telemetry(snap["hub"]["interface"])
    body = render_prometheus_metrics(
        snap=snap,
        ha_status=ha_mgr.status(),
        telemetry=tel,
        audit_health=audit_mgr.verify_chain(),
        speedtests=list(speedtest_mgr.latest_by_target().values()),
        version=CURRENT_VERSION,
    )
    return PlainTextResponse(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


def _sanitized_monitoring(is_admin: bool = False) -> dict[str, Any]:
    mon = store.get_monitoring()
    tok = str(mon.get("metrics_token") or "")
    return {
        "metrics_enabled": bool(mon.get("metrics_enabled", True)),
        "metrics_token": tok if is_admin else (f"{tok[:6]}...{tok[-4:]}" if len(tok) > 10 else "***"),
        "metrics_allowlist": list(mon.get("metrics_allowlist") or []),
        "key_rotation_reminder_days": int(mon.get("key_rotation_reminder_days", 90)),
        "webhooks": [
            {
                "id": h["id"],
                "name": h["name"],
                "provider": h["provider"],
                "url": h.get("url", ""),
                "chat_id": h.get("chat_id", ""),
                "has_secret": bool(h.get("bot_token") or h.get("app_token")),
                "events": h.get("events", []),
                "enabled": bool(h.get("enabled", True)),
                "created_at": h.get("created_at", ""),
            }
            for h in mon.get("webhooks", [])
        ],
    }


@app.get("/api/monitoring")
def get_monitoring_config(session: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return _sanitized_monitoring(is_admin=(session.get("role") == "admin"))


@app.put("/api/monitoring")
def update_monitoring_config(
    body: MonitoringUpdateRequest,
    session: dict[str, str] = Depends(_require_admin),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        store.update_monitoring(body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit_event(
        actor=session["user"],
        action="MONITORING_CONFIG_UPDATED",
        target="monitoring",
        severity="info",
        detail=body.model_dump(exclude_none=True),
    )
    return _sanitized_monitoring(is_admin=True)


@app.post("/api/monitoring/rotate-token")
def rotate_monitoring_token(session: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    _require_quorum_write()
    new_tok = store.rotate_metrics_token()
    _audit_event(
        actor=session["user"],
        action="METRICS_TOKEN_ROTATED",
        target="prometheus",
        severity="warn",
    )
    return {"ok": True, "metrics_token": new_tok}


@app.post("/api/monitoring/webhooks", status_code=201)
def create_webhook(body: WebhookCreateRequest, session: dict[str, str] = Depends(_require_admin)) -> dict[str, Any]:
    _require_quorum_write()
    try:
        created = store.add_webhook(body.model_dump())
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit_event(
        actor=session["user"],
        action="WEBHOOK_CREATED",
        target=created["name"],
        severity="info",
        detail={"provider": created["provider"], "events": created["events"]},
    )
    return {k: v for k, v in created.items() if k not in ("bot_token", "app_token")}


@app.delete("/api/monitoring/webhooks/{webhook_id}")
def delete_webhook(webhook_id: str, session: dict[str, str] = Depends(_require_admin)) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_webhook(webhook_id):
        raise HTTPException(status_code=404, detail="Webhook not found.")
    _audit_event(actor=session["user"], action="WEBHOOK_DELETED", target=webhook_id, severity="info")
    return {"ok": True}


@app.post("/api/monitoring/webhooks/{webhook_id}/test")
async def test_webhook(webhook_id: str, session: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    mon = store.get_monitoring()
    hook = next((h for h in mon.get("webhooks", []) if h["id"] == webhook_id), None)
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found.")
    res = await send_webhook_alert(
        hook,
        event_type="test",
        title="VardNet Webhook Test Alert",
        message=f"Triggered manually by {session['user']} on {ha_mgr.node_id} (v{CURRENT_VERSION}).",
        severity="info",
        node_id=ha_mgr.node_id,
    )
    return res


# ---------------------------------------------------------------------------
# 1-Click WireGuard PSK / Key Rotation + 90-Day Reminder + Live Push over wg0
# ---------------------------------------------------------------------------
@app.get("/api/keys/status")
def get_keys_status(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    snap = store.snapshot()
    reminder_days = int(store.get_monitoring().get("key_rotation_reminder_days", 90))
    hub_rot = snap["hub"].get("keys_rotated_at") or snap.get("updated_at")
    spoke_rows = []
    overdue_count = 0
    for sp in snap.get("spokes", []):
        rot_at = sp.get("keys_rotated_at") or sp.get("created_at")
        age = compute_key_age_days(rot_at)
        overdue = reminder_days > 0 and age >= reminder_days
        if overdue:
            overdue_count += 1
        spoke_rows.append(
            {
                "id": sp["id"],
                "name": sp["name"],
                "tunnel_ip_v4": sp.get("tunnel_ip_v4"),
                "keys_rotated_at": rot_at,
                "age_days": age,
                "overdue": overdue,
            }
        )
    return {
        "reminder_days": reminder_days,
        "hub_keys_rotated_at": hub_rot,
        "hub_age_days": compute_key_age_days(hub_rot),
        "overdue_count": overdue_count,
        "spokes": spoke_rows,
    }


async def _rotate_single_spoke(
    spoke_id: str,
    rotate_psk: bool,
    rotate_keypair: bool,
    push_live: bool,
    actor: str,
) -> dict[str, Any]:
    snap_before = store.snapshot()
    spoke_before = next((s for s in snap_before["spokes"] if s["id"] == spoke_id), None)
    if not spoke_before:
        raise StateError(f"Spoke '{spoke_id}' not found.")
    new_psk = generate_psk() if rotate_psk else None
    new_kp = generate_keypair() if rotate_keypair else None

    # Build a preview snapshot with the new credentials so we can push over the EXISTING wg0 tunnel first!
    push_result: dict[str, Any] | None = None
    if push_live:
        preview_snap = json.loads(json.dumps(snap_before))
        for sp in preview_snap["spokes"]:
            if sp["id"] == spoke_id:
                if new_psk:
                    sp["preshared_key"] = new_psk
                if new_kp:
                    sp["private_key"], sp["public_key"] = new_kp
                break
        preview_bundle = wg_mgr.render_spoke_bundle(preview_snap, spoke_id)
        push_result = await push_config_to_spoke(
            spoke_id, bundle_override=preview_bundle, apply_delay_ms=500
        )

    # Commit new keys to Hub state and immediately reconcile wg0 + HA sync
    updated = store.rotate_spoke_keys(
        spoke_id,
        rotate_psk=rotate_psk,
        rotate_keypair=rotate_keypair,
        new_psk=new_psk,
        new_keypair=new_kp,
    )
    _sync_wireguard()
    _audit_event(
        actor=actor,
        action="WG_SPOKE_KEYS_ROTATED",
        target=updated["name"],
        severity="warn",
        detail={
            "spoke_id": spoke_id,
            "rotate_psk": rotate_psk,
            "rotate_keypair": rotate_keypair,
            "push_ok": bool(push_result and push_result.get("ok")),
        },
        alert_event="rotation",
        alert_title=f"WireGuard Keys Rotated: {updated['name']}",
    )
    return {
        "ok": True,
        "spoke_id": spoke_id,
        "spoke_name": updated["name"],
        "rotate_psk": rotate_psk,
        "rotate_keypair": rotate_keypair,
        "keys_rotated_at": updated["keys_rotated_at"],
        "push": push_result,
    }


@app.post("/api/spokes/{spoke_id}/rotate-keys")
async def rotate_spoke_keys_endpoint(
    spoke_id: str,
    body: KeyRotateRequest,
    session: dict[str, str] = Depends(_require_admin),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        return await _rotate_single_spoke(
            spoke_id,
            rotate_psk=body.rotate_psk,
            rotate_keypair=body.rotate_keypair,
            push_live=body.push_live,
            actor=session["user"],
        )
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/spokes/rotate-all-keys")
async def rotate_all_spoke_keys_endpoint(
    body: KeyRotateRequest,
    session: dict[str, str] = Depends(_require_admin),
) -> dict[str, Any]:
    _require_quorum_write()
    results = []
    for sp in store.list_spokes():
        if not sp.get("enabled", True):
            continue
        res = await _rotate_single_spoke(
            sp["id"],
            rotate_psk=body.rotate_psk,
            rotate_keypair=body.rotate_keypair,
            push_live=body.push_live,
            actor=session["user"],
        )
        results.append(res)
    return {"ok": True, "rotated": len(results), "results": results}


# ---------------------------------------------------------------------------
# Multi-Protocol VPN Engine (strongSwan, ocserv, Headscale, Nebula, ZeroTier, Tinc)
# + Cross-Protocol Interaccess Matrix + Unified Process Supervisor
# ---------------------------------------------------------------------------
@app.get("/api/protocols")
def get_all_protocols(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    snap = store.snapshot()
    return {
        "protocols": proto_mgr.status(snap),
        "inter_protocol": store.get_inter_protocol(),
        "all_protocol_keys": list(ALL_PROTOCOLS),
    }


@app.put("/api/protocols/{proto}")
def update_protocol_config(
    proto: str,
    body: ProtocolUpdateRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        store.update_protocol(proto, body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    _audit_event(actor=session["user"], action="PROTOCOL_CONFIG_UPDATED", target=proto, severity="info")
    return proto_mgr.status(store.snapshot()).get(proto, {})


@app.post("/api/protocols/{proto}/users", status_code=201)
def create_protocol_user(
    proto: str,
    body: ProtocolUserCreateRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        entry = store.add_protocol_user(proto, body.username, body.password)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    _audit_event(actor=session["user"], action="PROTOCOL_USER_ADDED", target=f"{proto}:{body.username}", severity="info")
    return entry


@app.delete("/api/protocols/{proto}/users/{user_id}")
def delete_protocol_user(
    proto: str,
    user_id: str,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_protocol_user(proto, user_id):
        raise HTTPException(status_code=404, detail="Protocol user not found.")
    _sync_wireguard()
    _audit_event(actor=session["user"], action="PROTOCOL_USER_DELETED", target=f"{proto}:{user_id}", severity="info")
    return {"ok": True}


@app.get("/api/protocols/strongswan/users/{user_id}/download")
def download_strongswan_profile(
    user_id: str,
    fmt: str = Query("mobileconfig"),
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    snap = store.snapshot()
    usr = next((u for u in snap["protocols"]["strongswan"].get("users", []) if u["id"] == user_id), None)
    if not usr:
        raise HTTPException(status_code=404, detail="strongSwan user not found.")
    try:
        fname, content = proto_mgr.render_strongswan_client_bundle(snap, usr["username"], usr["password"], fmt=fmt)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api/protocols/ocserv/users/{user_id}/download")
def download_ocserv_profile(
    user_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    snap = store.snapshot()
    usr = next((u for u in snap["protocols"]["ocserv"].get("users", []) if u["id"] == user_id), None)
    if not usr:
        raise HTTPException(status_code=404, detail="ocserv user not found.")
    fname, content = proto_mgr.render_ocserv_client_profile(snap, usr["username"])
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/api/protocols/{proto}/nodes", status_code=201)
def create_protocol_node(
    proto: str,
    body: ProtocolNodeCreateRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        entry = store.add_protocol_node(proto, body.name, body.groups)
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _sync_wireguard()
    _audit_event(actor=session["user"], action="PROTOCOL_NODE_ADDED", target=f"{proto}:{body.name}", severity="info")
    return entry


@app.delete("/api/protocols/{proto}/nodes/{node_id}")
def delete_protocol_node(
    proto: str,
    node_id: str,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, bool]:
    _require_quorum_write()
    if not store.delete_protocol_node(proto, node_id):
        raise HTTPException(status_code=404, detail="Protocol node not found.")
    _sync_wireguard()
    return {"ok": True}


@app.get("/api/protocols/nebula/nodes/{node_id}/download")
def download_nebula_node_bundle(
    node_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    snap = store.snapshot()
    node = next((n for n in snap["protocols"]["nebula"].get("nodes", []) if n["id"] == node_id), None)
    if not node:
        raise HTTPException(status_code=404, detail="Nebula node not found.")
    try:
        fname, content = proto_mgr.render_nebula_node_bundle(snap, node)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api/protocols/tinc/nodes/{node_id}/download")
def download_tinc_node_bundle(
    node_id: str,
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    snap = store.snapshot()
    node = next((n for n in snap["protocols"]["tinc"].get("nodes", []) if n["id"] == node_id), None)
    if not node:
        raise HTTPException(status_code=404, detail="Tinc node not found.")
    try:
        fname, content = proto_mgr.render_tinc_node_bundle(snap, node)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/api/protocols/headscale/preauth")
def create_headscale_preauth_key(
    body: HeadscalePreAuthRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    try:
        try:
            proto_mgr.headscale_cli(["users", "create", body.user])
        except RuntimeError:
            pass
        args = ["preauthkeys", "create", "--user", body.user, "--expiration", body.expiration, "-o", "json"]
        if body.reusable:
            args.append("--reusable")
        res = proto_mgr.headscale_cli(args)
        _audit_event(actor=session["user"], action="HEADSCALE_PREAUTH_CREATED", target=body.user, severity="info")
        return res
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/protocols/headscale/nodes")
def list_headscale_nodes(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    try:
        return proto_mgr.headscale_cli(["nodes", "list", "-o", "json"])
    except RuntimeError as exc:
        return {"ok": False, "data": [], "error": str(exc)}


@app.get("/api/protocols/headscale/download")
def download_headscale_script(
    auth_key: str = Query("<PREAUTH_KEY>"),
    _user: dict[str, str] = Depends(_verify_session),
) -> PlainTextResponse:
    fname, content = proto_mgr.render_headscale_client_script(store.snapshot(), auth_key=auth_key)
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api/protocols/zerotier/download")
def download_zerotier_script(_user: dict[str, str] = Depends(_verify_session)) -> PlainTextResponse:
    fname, content = proto_mgr.render_zerotier_client_script(store.snapshot())
    return PlainTextResponse(content=content, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api/inter-protocol")
def get_inter_protocol_matrix(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return {"config": store.get_inter_protocol(), "protocols": list(ALL_PROTOCOLS)}


@app.put("/api/inter-protocol")
def update_inter_protocol_matrix(
    body: InterProtocolUpdateRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    cfg = store.update_inter_protocol(body.model_dump(exclude_none=True))
    _sync_wireguard()
    _audit_event(actor=session["user"], action="INTER_PROTOCOL_MATRIX_UPDATED", target="firewall", severity="info", detail=cfg)
    return {"config": cfg, "protocols": list(ALL_PROTOCOLS)}


@app.get("/api/processes")
def list_hub_processes(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    snap = store.snapshot()
    gw_st = gw_mgr.status(snap)
    pr_st = proto_mgr.status(snap)
    ha_st = ha_mgr.status()
    obfs_st = tcp_relay.status()
    procs = [
        {"name": "wireguard", "label": "WireGuard Core (wg0)", "installed": True, "enabled": True, "running": wg_mgr.interface_active, "pid": None, "interface": snap["hub"]["interface"], "error": wg_mgr.last_error},
        {"name": "wg-ha", "label": "HA Cluster Mesh (wg-ha)", "installed": True, "enabled": True, "running": bool(ha_st.get("wg_ha_up")), "pid": None, "interface": "wg-ha", "error": ha_st.get("last_sync_error")},
        {"name": "openvpn", "label": "OpenVPN Gateway", "installed": gw_st["openvpn"]["installed"], "enabled": gw_st["openvpn"]["enabled"], "running": gw_st["openvpn"]["running"], "pid": gw_st["openvpn"].get("pid"), "interface": "tun0", "error": gw_st["openvpn"].get("error")},
        {"name": "softether", "label": f"SoftEther + SSTP ({gw_st['softether'].get('ha_failover_mode', 'active-standby').upper()})", "installed": gw_st["softether"]["installed"], "enabled": gw_st["softether"]["enabled"], "running": gw_st["softether"]["running"], "pid": None, "interface": "tap_se", "error": gw_st["softether"].get("error")},
        {"name": "strongswan", "label": "strongSwan (IKEv2/IPsec)", "installed": pr_st["strongswan"]["installed"], "enabled": pr_st["strongswan"]["enabled"], "running": pr_st["strongswan"]["running"], "pid": pr_st["strongswan"]["pid"], "interface": "ipsec", "error": pr_st["strongswan"]["error"]},
        {"name": "ocserv", "label": "ocserv (OpenConnect)", "installed": pr_st["ocserv"]["installed"], "enabled": pr_st["ocserv"]["enabled"], "running": pr_st["ocserv"]["running"], "pid": pr_st["ocserv"]["pid"], "interface": "vpns+", "error": pr_st["ocserv"]["error"]},
        {"name": "headscale", "label": "Headscale (Tailscale CP)", "installed": pr_st["headscale"]["installed"], "enabled": pr_st["headscale"]["enabled"], "running": pr_st["headscale"]["running"], "pid": pr_st["headscale"]["pid"], "interface": "tailscale0", "error": pr_st["headscale"]["error"]},
        {"name": "nebula", "label": "Nebula VPN (Lighthouse)", "installed": pr_st["nebula"]["installed"], "enabled": pr_st["nebula"]["enabled"], "running": pr_st["nebula"]["running"], "pid": pr_st["nebula"]["pid"], "interface": "nebula1", "error": pr_st["nebula"]["error"]},
        {"name": "zerotier", "label": "ZeroTier One", "installed": pr_st["zerotier"]["installed"], "enabled": pr_st["zerotier"]["enabled"], "running": pr_st["zerotier"]["running"], "pid": pr_st["zerotier"]["pid"], "interface": "zt+", "error": pr_st["zerotier"]["error"]},
        {"name": "tinc", "label": "Tinc Mesh VPN", "installed": pr_st["tinc"]["installed"], "enabled": pr_st["tinc"]["enabled"], "running": pr_st["tinc"]["running"], "pid": pr_st["tinc"]["pid"], "interface": "tinc0", "error": pr_st["tinc"]["error"]},
        {"name": "tcp-obfs", "label": "WireGuard TCP Obfuscation", "installed": True, "enabled": obfs_st["enabled"], "running": obfs_st["running"], "pid": None, "interface": f"tcp:{obfs_st['port']}", "error": None},
    ]
    return {"processes": procs}


@app.post("/api/processes/{name}/{action}")
async def control_hub_process(
    name: str,
    action: str,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    if action not in ("start", "stop", "restart"):
        raise HTTPException(status_code=400, detail="Action must be start, stop, or restart.")
    snap = store.snapshot()
    if name in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
        res = proto_mgr.control_process(name, action, snap, is_hub_active=ha_mgr.is_active)
    elif name == "openvpn":
        if action == "stop":
            gw_mgr._stop_openvpn()
        else:
            gw_mgr.apply_gateways(snap, is_hub_active=ha_mgr.is_active)
        res = {"name": name, "action": action, "running": gw_mgr.ovpn_running}
    elif name == "softether":
        if action == "stop":
            gw_mgr._stop_softether()
        else:
            gw_mgr.apply_gateways(snap, is_hub_active=ha_mgr.is_active)
        res = {"name": name, "action": action, "running": gw_mgr.se_running}
    elif name == "wireguard":
        _sync_wireguard()
        res = {"name": name, "action": action, "running": wg_mgr.interface_active}
    elif name == "tcp-obfs":
        if action == "stop":
            await tcp_relay.stop()
        else:
            await tcp_relay.apply(enabled=True, wg_port=snap["hub"]["listen_port"])
        res = {"name": name, "action": action, "running": tcp_relay.status()["running"]}
    else:
        raise HTTPException(status_code=404, detail=f"Process '{name}' not controllable.")
    _audit_event(actor=session["user"], action=f"PROCESS_{action.upper()}", target=name, severity="info")
    return res


@app.get("/api/processes/{name}/logs")
def get_hub_process_logs(
    name: str,
    lines: int = Query(80, ge=1, le=500),
    _user: dict[str, str] = Depends(_verify_session),
) -> dict[str, Any]:
    return {"name": name, "logs": proto_mgr.read_logs(name, tail_lines=lines)}


# ---------------------------------------------------------------------------
# Periodic & On-Demand Speedtests (Hub <-> Hub over wg-ha & Hub <-> Spoke over wg0)
# ---------------------------------------------------------------------------
def _verify_hub_speedtest_auth(x_vardnet_timestamp: str, x_vardnet_signature: str, scope: str) -> None:
    signing_key = (store.get_sso() or {}).get("signing_key") or ""
    ok, reason = verify_speedtest_signature(signing_key, x_vardnet_timestamp, x_vardnet_signature, scope)
    if not ok:
        raise HTTPException(status_code=403, detail=reason)


@app.get("/api/internal/speedtest/ping")
def hub_internal_speedtest_ping(
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    _verify_hub_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, "ping")
    return {"pong": True, "node_id": ha_mgr.node_id, "ts": time.time()}


@app.get("/api/internal/speedtest/download")
def hub_internal_speedtest_download(
    size_mb: int = Query(4, ge=1, le=32),
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> StreamingResponse:
    _verify_hub_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, f"download:{size_mb}")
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
async def hub_internal_speedtest_upload(
    request: Request,
    x_vardnet_timestamp: str = Header(default=""),
    x_vardnet_signature: str = Header(default=""),
) -> dict[str, Any]:
    _verify_hub_speedtest_auth(x_vardnet_timestamp, x_vardnet_signature, "upload")
    t0 = time.perf_counter()
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {"ok": True, "received_bytes": total, "elapsed_ms": elapsed_ms}


@app.get("/api/speedtest")
def get_speedtest_status(_user: dict[str, str] = Depends(_verify_session)) -> dict[str, Any]:
    return speedtest_mgr.status_summary()


@app.put("/api/speedtest/config")
def update_speedtest_config(
    body: SpeedtestConfigRequest,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    _require_quorum_write()
    try:
        cfg = store.update_speedtest(body.model_dump(exclude_none=True))
    except StateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit_event(actor=session["user"], action="SPEEDTEST_CONFIG_UPDATED", target="speedtest", severity="info", detail=cfg)
    return speedtest_mgr.status_summary()


@app.post("/api/speedtest/run")
async def run_all_speedtests(session: dict[str, str] = Depends(_require_operator)) -> dict[str, Any]:
    results = await speedtest_mgr.run_all(trigger=f"manual:{session['user']}")
    _audit_event(actor=session["user"], action="SPEEDTEST_RUN_ALL", target="cluster", severity="info", detail={"count": len(results)})
    return {"ok": True, "count": len(results), "results": results, **speedtest_mgr.status_summary()}


@app.post("/api/speedtest/run/{target_type}/{target_id}")
async def run_single_speedtest(
    target_type: str,
    target_id: str,
    session: dict[str, str] = Depends(_require_operator),
) -> dict[str, Any]:
    snap = store.snapshot()
    cfg = snap.get("speedtest") or {}
    payload_mb = int(cfg.get("payload_mb", 4))
    retention = int(cfg.get("retention_limit", 200))
    signing_key = (snap.get("sso") or {}).get("signing_key") or ""

    if target_type == "hub":
        peer = next((p for p in (ha_mgr.status().get("peers") or []) if str(p.get("node_id")) == target_id), None)
        if not peer or not peer.get("wg_ip_v4"):
            raise HTTPException(status_code=404, detail=f"HA Hub peer '{target_id}' not found.")
        res = await speedtest_mgr.measure_target(
            target_type="hub",
            target_id=target_id,
            target_name=target_id,
            base_url=f"https://{peer['wg_ip_v4']}:8443",
            shared_key=signing_key,
            payload_mb=payload_mb,
            trigger=f"manual:{session['user']}",
            retention_limit=retention,
        )
        return res

    if target_type == "spoke":
        sp = store.get_spoke(target_id)
        if not sp or not sp.get("tunnel_ip_v4"):
            raise HTTPException(status_code=404, detail=f"Spoke '{target_id}' not found.")
        spoke_key = derive_spoke_sso_key(signing_key, sp["id"]) if signing_key else ""
        res = await speedtest_mgr.measure_target(
            target_type="spoke",
            target_id=sp["id"],
            target_name=sp["name"],
            base_url=f"https://{sp['tunnel_ip_v4']}:8444",
            shared_key=spoke_key,
            payload_mb=payload_mb,
            trigger=f"manual:{session['user']}",
            retention_limit=retention,
        )
        return res

    raise HTTPException(status_code=400, detail="target_type must be 'hub' or 'spoke'.")


# ---------------------------------------------------------------------------
# Static Frontend
# ---------------------------------------------------------------------------
STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {"ok": True, "app": "vardnet-hub", "version": CURRENT_VERSION, "node_id": ha_mgr.node_id, "active": ha_mgr.is_active, "has_quorum": ha_mgr.can_write(), "setup_required": env_mgr.is_setup_required()}


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
