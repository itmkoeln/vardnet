from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any


def hash_password(password: str, salt: str | None = None) -> str:
    """Derive a salted PBKDF2-HMAC-SHA256 password hash (stdlib only)."""
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return f"pbkdf2_sha256${salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    expected = hash_password(password, salt=parts[1])
    return hmac.compare_digest(expected, stored_hash)


def derive_spoke_sso_key(cluster_signing_key: str, spoke_id: str) -> str:
    """Derive a unique per-Spoke SSO key from the synced Hub cluster signing key."""
    mac = hmac.new(
        cluster_signing_key.encode("utf-8"),
        f"retkerno:spoke-sso:{spoke_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return mac


class SSOTokenManager:
    """
    Stateless HMAC-SHA256 signed one-time SSO ticket issuer & verifier with replay protection.
    Used for:
      - Hub-to-Hub SSO across all 3+ HA Hub Web UIs (synced via `wg-ha`)
      - Hub-to-Spoke SSO (using per-Spoke derived key or cluster key)
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used_jtis: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        expired = [jti for jti, exp in self._used_jtis.items() if exp < now]
        for jti in expired:
            self._used_jtis.pop(jti, None)

    def issue_token(
        self,
        signing_key: str,
        username: str,
        role: str,
        issuer: str,
        audience: str,
        ttl_sec: int = 60,
    ) -> str:
        now = int(time.time())
        payload = {
            "sub": username,
            "role": role,
            "iss": issuer,
            "aud": audience,
            "iat": now,
            "exp": now + max(10, min(ttl_sec, 300)),
            "jti": secrets.token_hex(12),
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(signing_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_token(
        self,
        token: str,
        signing_key: str,
        expected_audience: str | None = None,
        consume: bool = True,
    ) -> dict[str, Any]:
        if not token or "." not in token:
            raise ValueError("Ungültiges SSO-Token-Format.")
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(
            signing_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise ValueError("SSO-Signatur ungültig.")

        pad = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))

        now = time.time()
        if float(payload.get("exp", 0)) < now:
            raise ValueError("SSO-Token abgelaufen.")

        if expected_audience and payload.get("aud") not in (expected_audience, "*"):
            raise ValueError(
                f"SSO-Token Audience stimmt nicht überein (erwartet: {expected_audience}, erhalten: {payload.get('aud')})."
            )

        jti = str(payload.get("jti") or "")
        if consume and jti:
            with self._lock:
                self._prune(now)
                if jti in self._used_jtis:
                    raise ValueError("SSO-Token wurde bereits verwendet (Replay blockiert).")
                self._used_jtis[jti] = float(payload["exp"])

        return payload
