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
    "SPOKE_ADMIN_PASSWORD",
    "WG_TCP_OBFS_KEY",
    "SPOKE_SSO_KEY",
    "INSTALL_KEY",
}

SPOKE_EDITABLE_ENV_KEYS: list[tuple[str, str]] = [
    ("SPOKE_NAME", "Spoke node name"),
    ("SPOKE_PUBLIC_HOST", "Public hostname/subdomain for this Spoke"),
    ("SPOKE_ADMIN_USER", "Spoke admin username"),
    ("COOKIE_SECURE", "Require HTTPS for session cookies (true/false)"),
    ("PQC_MODE", "TLS 1.3 KEM profile (hybrid-browser | pqc-full | mlkem1024-strict)"),
    ("PQC_CERT_ALGO", "Certificate algorithm (ecdsa-p384 | ml-dsa-87)"),
    ("LAN_INTERFACE", "Local LAN interface name (e.g. eth0)"),
    ("ENABLE_NAT", "Enable IPv4 NAT/Masquerade fallback (true/false)"),
    ("HUB_ENDPOINTS", "Comma-separated HA Hub WireGuard endpoints"),
    ("HUB_PROBE_IP_V4", "Hub tunnel IPv4 used for failover health checks"),
    ("HUB_PROBE_IP_V6", "Hub tunnel IPv6 used for failover health checks"),
    ("AUTO_FAILOVER", "Enable automatic Hub failover watchdog (true/false)"),
    ("FAILOVER_THRESHOLD", "Consecutive failed probes before switching Hubs"),
    ("WG_TCP_OBFS_ENABLED", "Enable WireGuard UDP-over-TCP obfuscation (true/false)"),
    ("WG_TCP_OBFS_HOST", "Hub TCP obfuscation host"),
    ("WG_TCP_OBFS_PORT", "Hub TCP obfuscation port"),
    ("WG_TCP_OBFS_KEY", "WireGuard TCP obfuscation shared key (secret)"),
    ("SPOKE_OPENVPN_ENABLED", "Enable OpenVPN gateway on Spoke (true/false)"),
    ("SPOKE_OPENVPN_PORT", "Spoke OpenVPN port"),
    ("SPOKE_SOFTETHER_ENABLED", "Enable SoftEther gateway on Spoke (true/false)"),
    ("SPOKE_SOFTETHER_PORT", "Spoke SoftEther port"),
    ("SPOKE_SSO_ENABLED", "Enable Hub-to-Spoke SSO (true/false)"),
    ("SSO_HUB_URL", "Primary Hub SSO URL"),
]


class InstallAndEnvManager:
    """Manages one-time first-boot install key and live-editable persisted environment variables."""

    def __init__(self, data_dir: Path, editable_keys: list[tuple[str, str]], component: str = "spoke") -> None:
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
        allowed = {k for k, _ in self.editable_keys} | {"SPOKE_ADMIN_PASSWORD"}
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
        if self.install_done_file.exists() or self.install_key_file.exists():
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
            "  Open the Spoke Web UI and enter this key to set your Admin password.\n"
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
        self.install_done_file.write_text(
            json.dumps({"completed_at": datetime.now(timezone.utc).isoformat(), "component": self.component}),
            encoding="utf-8",
        )
        self.install_key_file.unlink(missing_ok=True)
        self.plaintext_install_key = None
        return True
