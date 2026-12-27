from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SENSITIVE_ENV_KEYS = {
    "ADMIN_PASSWORD",
    "SPOKE_ADMIN_PASSWORD",
    "SESSION_SECRET",
    "HA_SYNC_TOKEN",
    "HA_WG_PRIVATE_KEY",
    "HA_WG_PSK",
    "WG_TCP_OBFS_KEY",
    "SSO_SIGNING_KEY",
    "SPOKE_SSO_KEY",
    "INSTALL_KEY",
}

HUB_EDITABLE_ENV_KEYS: list[tuple[str, str]] = [
    ("ADMIN_USER", "Admin username"),
    ("COOKIE_SECURE", "Require HTTPS for session cookies (true/false)"),
    ("PQC_MODE", "TLS 1.3 KEM profile (hybrid-browser | pqc-full | mlkem1024-strict)"),
    ("PQC_CERT_ALGO", "Certificate algorithm (ecdsa-p384 | ml-dsa-87 | custom-pem | certbot-acme)"),
    ("TLS_CERT_CN", "Self-signed certificate Common Name"),
    ("TLS_CERT_SAN", "Self-signed certificate SubjectAltName"),
    ("WG_HUB_ENDPOINT", "Public WireGuard Hub hostname/IP"),
    ("WG_HUB_FAILOVER_ENDPOINTS", "Comma-separated failover Hub endpoints"),
    ("WG_LISTEN_PORT", "WireGuard UDP listen port"),
    ("WG_MTU", "WireGuard interface MTU"),
    ("WG_DEFAULT_DNS", "Default DNS pushed to Spokes"),
    ("EXPORT_SPOKE_CONFIGS", "Export Spoke bundles to /data/spoke-configs (true/false)"),
    ("VARDNET_BASE_DOMAIN", "Base domain for Hub & Spoke subdomains (e.g. vpn.meinedomain.hamburg)"),
    ("VARDNET_ACME_EMAIL", "Certbot / Let's Encrypt contact email"),
    ("VARDNET_NPM_ENABLED", "Nginx Proxy Manager mode (true/false)"),
    ("HA_ROLE", "HA role (standalone | primary | standby)"),
    ("HA_MODE", "HA mode (active-active | active-standby)"),
    ("HA_NODE_ID", "Unique HA node identifier"),
    ("HA_PRIORITY", "HA election priority (higher wins)"),
    ("HA_HEARTBEAT_INTERVAL", "HA heartbeat interval in seconds"),
    ("HA_FAILOVER_TIMEOUT", "HA failover timeout in seconds"),
    ("HA_AUTO_FAILBACK", "Auto-failback when higher-priority Hub recovers (true/false)"),
    ("HA_QUORUM_ENFORCED", "Enforce > N/2 majority quorum for writes (true/false)"),
    ("HA_SYNC_TOKEN", "Shared HA cluster sync token (secret)"),
    ("WG_TCP_OBFS_ENABLED", "Enable WireGuard UDP-over-TCP obfuscation (true/false)"),
    ("WG_TCP_OBFS_PORT", "WireGuard TCP obfuscation port"),
    ("WG_TCP_OBFS_KEY", "WireGuard TCP obfuscation shared key (secret)"),
    ("OPENVPN_ENABLED", "Enable Hub OpenVPN gateway (true/false)"),
    ("OPENVPN_PORT", "Hub OpenVPN port"),
    ("OPENVPN_PROTO", "Hub OpenVPN protocol (udp/tcp)"),
    ("OPENVPN_SUBNET_V4", "Hub OpenVPN IPv4 pool"),
    ("OPENVPN_SUBNET_V6", "Hub OpenVPN IPv6 pool"),
    ("SOFTETHER_ENABLED", "Enable Hub SoftEther gateway (true/false)"),
    ("SOFTETHER_PORT", "Hub SoftEther TCP port"),
    ("SOFTETHER_HUB", "Hub SoftEther Virtual Hub name"),
    ("SOFTETHER_SUBNET_V4", "Hub SoftEther IPv4 pool"),
    ("SOFTETHER_SUBNET_V6", "Hub SoftEther IPv6 pool"),
    ("SSO_ENABLED", "Enable VardNet Cluster/Spoke SSO (true/false)"),
    ("SSO_TOKEN_TTL", "SSO one-time ticket TTL in seconds"),
]


class InstallAndEnvManager:
    """Manages one-time first-boot install key and live-editable persisted environment variables."""

    def __init__(self, data_dir: Path, editable_keys: list[tuple[str, str]], component: str = "hub") -> None:
        self.data_dir = data_dir
        self.editable_keys = editable_keys
        self.component = component
        self.env_file = data_dir / "runtime-env.json"
        self.install_done_file = data_dir / ".install_complete"
        self.install_key_file = data_dir / ".install_key.json"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.load_persisted_env()
        self.plaintext_install_key: str | None = None
        self._init_install_key()

    def load_persisted_env(self) -> dict[str, str]:
        if not self.env_file.exists():
            return {}
        try:
            saved = json.loads(self.env_file.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                for k, v in saved.items():
                    if isinstance(k, str) and v is not None:
                        os.environ[k] = str(v)
                return {str(k): str(v) for k, v in saved.items() if v is not None}
        except Exception:
            pass
        return {}

    def save_env_updates(self, updates: dict[str, Any]) -> dict[str, str]:
        allowed = {k for k, _ in self.editable_keys} | {"ADMIN_PASSWORD", "SPOKE_ADMIN_PASSWORD"}
        persisted = self.load_persisted_env()
        applied: dict[str, str] = {}
        for k, v in updates.items():
            if k not in allowed or v is None:
                continue
            val_str = str(v).strip()
            if k in SENSITIVE_ENV_KEYS and (not val_str or val_str == "********"):
                continue
            os.environ[k] = val_str
            persisted[k] = val_str
            applied[k] = val_str
        self.env_file.write_text(json.dumps(persisted, indent=2), encoding="utf-8")
        try:
            os.chmod(self.env_file, 0o600)
        except OSError:
            pass
        return applied

    def list_env_view(self) -> list[dict[str, Any]]:
        persisted = {}
        if self.env_file.exists():
            try:
                persisted = json.loads(self.env_file.read_text(encoding="utf-8"))
            except Exception:
                persisted = {}
        items = []
        for key, desc in self.editable_keys:
            raw = os.getenv(key, "")
            is_secret = key in SENSITIVE_ENV_KEYS
            items.append(
                {
                    "key": key,
                    "description": desc,
                    "value": "********" if (is_secret and raw) else raw,
                    "is_secret": is_secret,
                    "has_value": bool(raw),
                    "persisted": key in persisted,
                }
            )
        return items

    @staticmethod
    def _generate_key() -> str:
        raw = secrets.token_hex(8).upper()
        return f"VARD-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"

    @staticmethod
    def _hash_key(key: str) -> str:
        return hashlib.sha256(key.strip().upper().encode("utf-8")).hexdigest()

    def _init_install_key(self) -> None:
        if os.getenv("SKIP_INSTALL_WIZARD", "false").lower() == "true":
            return
        if self.install_done_file.exists():
            return
        if self.install_key_file.exists():
            return
        key = os.getenv("INSTALL_KEY", "").strip().upper() or self._generate_key()
        self.plaintext_install_key = key
        payload = {
            "key_hash": self._hash_key(key),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "component": self.component,
        }
        self.install_key_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        try:
            os.chmod(self.install_key_file, 0o600)
        except OSError:
            pass
        print(
            "\n"
            "========================================================================\n"
            f"  VARDNET ({self.component.upper()}) ONE-TIME INSTALL KEY (valid once):\n"
            f"  >>> {key} <<<\n"
            "  Open the Web UI and enter this key to set your Admin password.\n"
            "========================================================================\n",
            flush=True,
        )

    def is_setup_required(self) -> bool:
        if os.getenv("SKIP_INSTALL_WIZARD", "false").lower() == "true":
            return False
        return not self.install_done_file.exists() and self.install_key_file.exists()

    def verify_and_burn_install_key(self, candidate: str) -> bool:
        if not self.is_setup_required():
            return False
        try:
            meta = json.loads(self.install_key_file.read_text(encoding="utf-8"))
        except Exception:
            return False
        expected_hash = str(meta.get("key_hash", ""))
        cand_hash = self._hash_key(candidate)
        if not expected_hash or not hmac.compare_digest(expected_hash, cand_hash):
            return False
        # Burn the one-time install key permanently
        self.install_done_file.write_text(
            json.dumps({"completed_at": datetime.now(timezone.utc).isoformat(), "component": self.component}),
            encoding="utf-8",
        )
        self.install_key_file.unlink(missing_ok=True)
        self.plaintext_install_key = None
        return True
