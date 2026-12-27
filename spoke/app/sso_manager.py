from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from typing import Any


class SpokeSSOVerifier:
    """Verifies short-lived one-time SSO tickets minted by any Retkerno Hub."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used_jtis: dict[str, float] = {}

    def verify_token(
        self,
        token: str,
        shared_key: str,
        expected_audiences: tuple[str, ...] = (),
        consume: bool = True,
    ) -> dict[str, Any]:
        if not shared_key:
            raise ValueError("Kein Spoke-SSO-Schlüssel konfiguriert.")
        if not token or "." not in token:
            raise ValueError("Ungültiges SSO-Token-Format.")
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(
            shared_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise ValueError("Spoke-SSO-Signatur ungültig.")

        pad = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))

        now = time.time()
        if float(payload.get("exp", 0)) < now:
            raise ValueError("Spoke-SSO-Token abgelaufen.")

        aud = str(payload.get("aud") or "")
        if expected_audiences and aud not in expected_audiences and aud != "*":
            raise ValueError(f"Spoke-SSO-Audience ungültig ({aud}).")

        jti = str(payload.get("jti") or "")
        if consume and jti:
            with self._lock:
                expired = [k for k, exp in self._used_jtis.items() if exp < now]
                for k in expired:
                    self._used_jtis.pop(k, None)
                if jti in self._used_jtis:
                    raise ValueError("SSO-Token bereits verwendet (Replay blockiert).")
                self._used_jtis[jti] = float(payload["exp"])

        return payload
