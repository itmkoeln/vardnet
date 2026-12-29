from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sso_manager import hash_password, verify_password

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
except ImportError:
    _CryptoAESGCM = None


# =============================================================================
# 1. TOTP-MFA (RFC 6238) + 8 PBKDF2-Hashed One-Time Recovery Codes
# =============================================================================
def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a 160-bit RFC 6238 Base32 TOTP secret (without padding)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _normalize_b32(secret: str) -> bytes:
    clean = "".join(secret.strip().upper().split())
    pad = "=" * ((8 - len(clean) % 8) % 8)
    return base64.b32decode(clean + pad, casefold=True)


def totp_code(
    secret: str,
    for_time: int | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """Compute an RFC 6238 HMAC-SHA1 TOTP code."""
    key = _normalize_b32(secret)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    window: int = 1,
    step: int = 30,
    digits: int = 6,
    for_time: int | None = None,
) -> bool:
    """Verify a TOTP code within +/- `window` time steps (constant-time)."""
    clean = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(clean) != digits:
        return False
    ts = int(time.time()) if for_time is None else int(for_time)
    for drift in range(-window, window + 1):
        expected = totp_code(secret, for_time=ts + drift * step, step=step, digits=digits)
        if hmac.compare_digest(clean, expected):
            return True
    return False


def build_otpauth_uri(username: str, secret: str, issuer: str = "VardNet") -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{username}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits=6&period=30"


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate `count` one-time recovery codes and their PBKDF2-HMAC-SHA256 hashes."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(12))
        formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
        plain_codes.append(formatted)
        hashed_codes.append(hash_password(formatted))
    return plain_codes, hashed_codes


def consume_recovery_code(code: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    """Verify and burn one recovery code from a list of PBKDF2 hashes."""
    normalized = "".join(ch for ch in str(code or "").upper() if ch.isalnum())
    if len(normalized) != 12:
        return False, list(stored_hashes)
    formatted = f"{normalized[0:4]}-{normalized[4:8]}-{normalized[8:12]}"
    for idx, h in enumerate(stored_hashes):
        if verify_password(formatted, h):
            remaining = stored_hashes[:idx] + stored_hashes[idx + 1 :]
            return True, remaining
    return False, list(stored_hashes)


# =============================================================================
# 2. Tamper-Evident SHA-256 Hash-Chained Audit Log
# =============================================================================
GENESIS_HASH = "0" * 64


class AuditLogManager:
    """Append-only SHA-256 hash-chained audit log stored as JSONL."""

    def __init__(self, log_path: str | Path, node_id: str = "hub-1") -> None:
        self.log_path = Path(log_path)
        self.node_id = node_id
        self._lock = threading.RLock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _compute_hash(entry_without_hash: dict[str, Any]) -> str:
        canonical = json.dumps(
            entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _read_all_unlocked(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        for raw_line in self.log_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                entries.append({"_corrupt_line": line})
        return entries

    def append(
        self,
        actor: str,
        action: str,
        target: str = "",
        severity: str = "info",
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            existing = self._read_all_unlocked()
            if existing and isinstance(existing[-1], dict) and "entry_hash" in existing[-1]:
                prev_hash = str(existing[-1]["entry_hash"])
                next_seq = int(existing[-1].get("seq", len(existing))) + 1
            else:
                prev_hash = GENESIS_HASH
                next_seq = 1

            sev = severity if severity in ("info", "warn", "critical") else "info"
            body = {
                "seq": next_seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "node_id": self.node_id,
                "actor": str(actor or "system"),
                "action": str(action),
                "target": str(target or ""),
                "severity": sev,
                "detail": detail or {},
                "prev_hash": prev_hash,
            }
            entry = dict(body)
            entry["entry_hash"] = self._compute_hash(body)

            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
            return entry

    def list_entries(
        self,
        limit: int = 100,
        severity: str | None = None,
        action: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            entries = [e for e in self._read_all_unlocked() if "_corrupt_line" not in e]
        if severity:
            entries = [e for e in entries if e.get("severity") == severity]
        if action:
            act_l = action.lower()
            entries = [e for e in entries if act_l in str(e.get("action", "")).lower()]
        entries.reverse()
        return entries[: max(1, min(limit, 1000))]

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            entries = self._read_all_unlocked()
        if not entries:
            return {
                "valid": True,
                "total_entries": 0,
                "first_broken_seq": None,
                "head_hash": GENESIS_HASH,
                "error": None,
            }

        expected_prev = GENESIS_HASH
        expected_seq = 1
        head_hash = GENESIS_HASH
        for entry in entries:
            if "_corrupt_line" in entry:
                return {
                    "valid": False,
                    "total_entries": len(entries),
                    "first_broken_seq": expected_seq,
                    "head_hash": head_hash,
                    "error": f"Corrupt JSON line at sequence #{expected_seq}",
                }
            seq = entry.get("seq")
            prev_hash = entry.get("prev_hash")
            stored_hash = entry.get("entry_hash")
            if seq != expected_seq or prev_hash != expected_prev:
                return {
                    "valid": False,
                    "total_entries": len(entries),
                    "first_broken_seq": seq or expected_seq,
                    "head_hash": head_hash,
                    "error": f"Chain break at seq #{seq}: expected prev_hash {expected_prev[:12]}..., got {str(prev_hash)[:12]}...",
                }
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            recomputed = self._compute_hash(body)
            if not hmac.compare_digest(str(stored_hash or ""), recomputed):
                return {
                    "valid": False,
                    "total_entries": len(entries),
                    "first_broken_seq": seq,
                    "head_hash": head_hash,
                    "error": f"Tampered payload hash at seq #{seq}",
                }
            expected_prev = recomputed
            head_hash = recomputed
            expected_seq += 1

        return {
            "valid": True,
            "total_entries": len(entries),
            "first_broken_seq": None,
            "head_hash": head_hash,
            "error": None,
        }

    def export_jsonl(self) -> str:
        with self._lock:
            if not self.log_path.exists():
                return ""
            return self.log_path.read_text(encoding="utf-8")


# =============================================================================
# 3. Encrypted Backups ONLY (AES-256-GCM + PBKDF2-HMAC-SHA256)
#    Primary: `cryptography` C-accelerated AESGCM; Fallback: NIST-verified pure-Python AES-256-GCM
# =============================================================================
_SBOX = [
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
]
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [sum(w[r * 4 : (r + 1) * 4], []) for r in range(15)]


def _aes256_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 14:
            ns = [0] * 16
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[i] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[i + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[i + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[i + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z


def _ghash(h_int: int, aad: bytes, ct: bytes) -> bytes:
    y = 0
    for data in (aad, ct):
        rem = len(data) % 16
        padded = data + (b"\x00" * (16 - rem) if rem else b"")
        for i in range(0, len(padded), 16):
            blk = int.from_bytes(padded[i : i + 16], "big")
            y = _gf128_mul(y ^ blk, h_int)
    len_blk = ((len(aad) * 8) << 64) | (len(ct) * 8)
    y = _gf128_mul(y ^ len_blk, h_int)
    return y.to_bytes(16, "big")


def _pure_aes256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    rks = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rks), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ctr = 2
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        cb = nonce + struct.pack(">I", ctr)
        ks = _aes256_encrypt_block(cb, rks)
        chunk = plaintext[i : i + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & 0xFFFFFFFF
    ct = bytes(out)
    s_tag = _ghash(h_int, aad, ct)
    j0_enc = _aes256_encrypt_block(j0, rks)
    tag = bytes(a ^ b for a, b in zip(s_tag, j0_enc))
    return ct, tag


def _pure_aes256_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes) -> bytes:
    rks = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rks), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s_tag = _ghash(h_int, aad, ct)
    j0_enc = _aes256_encrypt_block(j0, rks)
    expected_tag = bytes(a ^ b for a, b in zip(s_tag, j0_enc))
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Backup decryption failed: invalid passphrase or tampered backup file.")
    ctr = 2
    out = bytearray()
    for i in range(0, len(ct), 16):
        cb = nonce + struct.pack(">I", ctr)
        ks = _aes256_encrypt_block(cb, rks)
        chunk = ct[i : i + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


BACKUP_FORMAT = "vardnet-encrypted-backup-v1"
BACKUP_AAD = b"vardnet-encrypted-backup-v1"
BACKUP_KDF_ITERATIONS = 200_000


def encrypt_backup_bundle(bundle: dict[str, Any], passphrase: str, version: str = "2026.9.0.0") -> dict[str, Any]:
    """Encrypt a VardNet configuration snapshot using AES-256-GCM + PBKDF2-HMAC-SHA256."""
    pw = str(passphrase or "")
    if len(pw) < 12:
        raise ValueError("Backup passphrase must be at least 12 characters long.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, BACKUP_KDF_ITERATIONS, dklen=32)
    plaintext = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    if _CryptoAESGCM is not None:
        ct_and_tag = _CryptoAESGCM(key).encrypt(nonce, plaintext, BACKUP_AAD)
        ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    else:
        ct, tag = _pure_aes256_gcm_encrypt(key, nonce, plaintext, BACKUP_AAD)

    return {
        "format": BACKUP_FORMAT,
        "cipher": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": BACKUP_KDF_ITERATIONS,
        "version": version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_backup_bundle(envelope: dict[str, Any], passphrase: str) -> dict[str, Any]:
    """Decrypt and authenticate an AES-256-GCM encrypted VardNet backup envelope."""
    if not isinstance(envelope, dict) or envelope.get("format") != BACKUP_FORMAT:
        raise ValueError("Unsupported backup format. Only AES-256-GCM encrypted VardNet backups are accepted.")
    pw = str(passphrase or "")
    if not pw:
        raise ValueError("Backup passphrase is required.")
    try:
        salt = base64.b64decode(envelope["salt_b64"])
        nonce = base64.b64decode(envelope["nonce_b64"])
        ct = base64.b64decode(envelope["ciphertext_b64"])
        tag = base64.b64decode(envelope["tag_b64"])
        iterations = int(envelope.get("iterations", BACKUP_KDF_ITERATIONS))
    except Exception as exc:
        raise ValueError("Malformed encrypted backup envelope.") from exc

    key = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations, dklen=32)
    try:
        if _CryptoAESGCM is not None:
            pt = _CryptoAESGCM(key).decrypt(nonce, ct + tag, BACKUP_AAD)
        else:
            pt = _pure_aes256_gcm_decrypt(key, nonce, ct, tag, BACKUP_AAD)
    except Exception as exc:
        raise ValueError("Backup decryption failed: invalid passphrase or tampered backup file.") from exc

    return json.loads(pt.decode("utf-8"))


# =============================================================================
# 4. Prometheus Metrics Guard & Exposition + Webhook Alerting
# =============================================================================
SUPPORTED_WEBHOOK_PROVIDERS = ("discord", "slack", "telegram", "gotify", "generic")
SUPPORTED_ALERT_EVENTS = ("failover", "quorum", "auth", "rotation", "mfa", "backup", "test")


def verify_metrics_access(
    auth_header: str | None,
    client_ip: str | None,
    expected_token: str,
    allowlist_cidrs: list[str] | None = None,
) -> tuple[bool, str]:
    """Validate Bearer token and optional IP CIDR allowlist for Prometheus /metrics."""
    if not expected_token:
        return False, "Metrics token not configured."
    hdr = str(auth_header or "").strip()
    if not hdr.lower().startswith("bearer "):
        return False, "Missing Bearer token."
    provided = hdr[7:].strip()
    if not hmac.compare_digest(provided, expected_token):
        return False, "Invalid Bearer token."

    cidrs = [c.strip() for c in (allowlist_cidrs or []) if c and c.strip()]
    if cidrs:
        ip_raw = str(client_ip or "").split(",")[0].strip()
        try:
            addr = ipaddress.ip_address(ip_raw)
        except ValueError:
            return False, f"Client IP '{ip_raw}' not in allowlist."
        allowed = False
        for c in cidrs:
            try:
                if addr in ipaddress.ip_network(c, strict=False):
                    allowed = True
                    break
            except ValueError:
                continue
        if not allowed:
            return False, f"Client IP {addr} blocked by metrics allowlist."
    return True, "ok"


def _prom_escape(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def compute_key_age_days(iso_ts: str | None) -> float:
    if not iso_ts:
        return 0.0
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (datetime.now(timezone.utc) - dt).total_seconds()
        return max(0.0, round(delta / 86400.0, 2))
    except ValueError:
        return 0.0


def render_prometheus_metrics(
    snap: dict[str, Any],
    ha_status: dict[str, Any],
    telemetry: dict[str, dict[str, Any]],
    audit_health: dict[str, Any],
    speedtests: list[dict[str, Any]] | None = None,
    version: str = "2026.11.0.0",
) -> str:
    node_id = _prom_escape(ha_status.get("node_id", "hub-1"))
    lines = [
        "# HELP vardnet_build_info VardNet Hub build metadata.",
        "# TYPE vardnet_build_info gauge",
        f'vardnet_build_info{{node="{node_id}",version="{_prom_escape(version)}"}} 1',
        "# HELP vardnet_hub_is_active 1 if this Hub node is actively routing wg0.",
        "# TYPE vardnet_hub_is_active gauge",
        f'vardnet_hub_is_active{{node="{node_id}"}} {1 if ha_status.get("is_active") else 0}',
        "# HELP vardnet_ha_has_quorum 1 if cluster majority quorum is satisfied.",
        "# TYPE vardnet_ha_has_quorum gauge",
        f'vardnet_ha_has_quorum{{node="{node_id}"}} {1 if ha_status.get("has_quorum", True) else 0}',
        "# HELP vardnet_ha_cluster_size Total configured HA Hub nodes.",
        "# TYPE vardnet_ha_cluster_size gauge",
        f'vardnet_ha_cluster_size{{node="{node_id}"}} {int(ha_status.get("cluster_size", 1))}',
        "# HELP vardnet_ha_reachable_nodes Reachable HA Hub nodes including self.",
        "# TYPE vardnet_ha_reachable_nodes gauge",
        f'vardnet_ha_reachable_nodes{{node="{node_id}"}} {int(ha_status.get("reachable_nodes", 1))}',
    ]

    spokes = snap.get("spokes", [])
    online_spokes = 0
    lines.append("# HELP vardnet_spoke_online 1 if Spoke handshake is active on this Hub.")
    lines.append("# TYPE vardnet_spoke_online gauge")
    lines.append("# HELP vardnet_spoke_rx_bytes Total received bytes from Spoke.")
    lines.append("# TYPE vardnet_spoke_rx_bytes counter")
    lines.append("# HELP vardnet_spoke_tx_bytes Total transmitted bytes to Spoke.")
    lines.append("# TYPE vardnet_spoke_tx_bytes counter")
    lines.append("# HELP vardnet_spoke_key_age_days Age of Spoke WireGuard PSK/keys in days.")
    lines.append("# TYPE vardnet_spoke_key_age_days gauge")

    for sp in spokes:
        t = telemetry.get(sp.get("public_key", ""), {})
        is_on = 1 if t.get("status") == "online" else 0
        online_spokes += is_on
        sn = _prom_escape(sp.get("name", sp.get("id", "unknown")))
        sid = _prom_escape(sp.get("id", ""))
        lines.append(f'vardnet_spoke_online{{node="{node_id}",spoke="{sn}",spoke_id="{sid}"}} {is_on}')
        lines.append(f'vardnet_spoke_rx_bytes{{node="{node_id}",spoke="{sn}",spoke_id="{sid}"}} {int(t.get("rx_bytes", 0))}')
        lines.append(f'vardnet_spoke_tx_bytes{{node="{node_id}",spoke="{sn}",spoke_id="{sid}"}} {int(t.get("tx_bytes", 0))}')
        age = compute_key_age_days(sp.get("keys_rotated_at") or sp.get("created_at"))
        lines.append(f'vardnet_spoke_key_age_days{{node="{node_id}",spoke="{sn}",spoke_id="{sid}"}} {age}')

    lines.append("# HELP vardnet_spokes_total Total configured Spokes.")
    lines.append("# TYPE vardnet_spokes_total gauge")
    lines.append(f'vardnet_spokes_total{{node="{node_id}"}} {len(spokes)}')
    lines.append("# HELP vardnet_spokes_online Currently online Spokes on this Hub.")
    lines.append("# TYPE vardnet_spokes_online gauge")
    lines.append(f'vardnet_spokes_online{{node="{node_id}"}} {online_spokes}')

    clients = snap.get("roaming_clients", [])
    online_clients = sum(
        1 for c in clients if telemetry.get(c.get("public_key", ""), {}).get("status") == "online"
    )
    lines.append("# HELP vardnet_roaming_clients_total Total configured Roaming Clients.")
    lines.append("# TYPE vardnet_roaming_clients_total gauge")
    lines.append(f'vardnet_roaming_clients_total{{node="{node_id}"}} {len(clients)}')
    lines.append("# HELP vardnet_roaming_clients_online Currently online Roaming Clients.")
    lines.append("# TYPE vardnet_roaming_clients_online gauge")
    lines.append(f'vardnet_roaming_clients_online{{node="{node_id}"}} {online_clients}')

    lines.append("# HELP vardnet_audit_entries_total Total entries in hash-chained audit log.")
    lines.append("# TYPE vardnet_audit_entries_total counter")
    lines.append(f'vardnet_audit_entries_total{{node="{node_id}"}} {int(audit_health.get("total_entries", 0))}')
    lines.append("# HELP vardnet_audit_chain_valid 1 if SHA-256 audit log chain integrity is intact.")
    lines.append("# TYPE vardnet_audit_chain_valid gauge")
    lines.append(f'vardnet_audit_chain_valid{{node="{node_id}"}} {1 if audit_health.get("valid", True) else 0}')

    if speedtests:
        lines.append("# HELP vardnet_speedtest_download_mbps Latest measured WireGuard download throughput in Mbps.")
        lines.append("# TYPE vardnet_speedtest_download_mbps gauge")
        lines.append("# HELP vardnet_speedtest_upload_mbps Latest measured WireGuard upload throughput in Mbps.")
        lines.append("# TYPE vardnet_speedtest_upload_mbps gauge")
        lines.append("# HELP vardnet_speedtest_rtt_ms Latest measured HTTP/WG round-trip latency in ms.")
        lines.append("# TYPE vardnet_speedtest_rtt_ms gauge")
        lines.append("# HELP vardnet_speedtest_jitter_ms Latest measured RTT jitter in ms.")
        lines.append("# TYPE vardnet_speedtest_jitter_ms gauge")
        for st in speedtests:
            if not st.get("ok"):
                continue
            tt = _prom_escape(st.get("target_type", "unknown"))
            tn = _prom_escape(st.get("target_name", st.get("target_id", "unknown")))
            if st.get("download_mbps") is not None:
                lines.append(f'vardnet_speedtest_download_mbps{{node="{node_id}",target_type="{tt}",target="{tn}"}} {st["download_mbps"]}')
            if st.get("upload_mbps") is not None:
                lines.append(f'vardnet_speedtest_upload_mbps{{node="{node_id}",target_type="{tt}",target="{tn}"}} {st["upload_mbps"]}')
            if st.get("rtt_ms") is not None:
                lines.append(f'vardnet_speedtest_rtt_ms{{node="{node_id}",target_type="{tt}",target="{tn}"}} {st["rtt_ms"]}')
            if st.get("jitter_ms") is not None:
                lines.append(f'vardnet_speedtest_jitter_ms{{node="{node_id}",target_type="{tt}",target="{tn}"}} {st["jitter_ms"]}')

    return "\n".join(lines) + "\n"


def format_webhook_payload(
    webhook: dict[str, Any],
    event_type: str,
    title: str,
    message: str,
    severity: str = "info",
    node_id: str = "hub-1",
    metadata: dict[str, Any] | None = None,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build (url, headers, json_payload) for Discord, Slack, Telegram, Gotify, or Generic JSON."""
    provider = str(webhook.get("provider") or "generic").strip().lower()
    url = str(webhook.get("url") or "").strip()
    headers = {"Content-Type": "application/json", "User-Agent": "VardNet-Alert/2026.9"}
    sev_upper = severity.upper()
    ts = datetime.now(timezone.utc).isoformat()

    if provider == "discord":
        color = 0xE63946 if severity == "critical" else (0xF59E0B if severity == "warn" else 0x06B6D4)
        payload = {
            "username": f"VardNet ({node_id})",
            "embeds": [
                {
                    "title": f"[{sev_upper}] {title}",
                    "description": message,
                    "color": color,
                    "fields": [
                        {"name": "Event", "value": event_type, "inline": True},
                        {"name": "Node", "value": node_id, "inline": True},
                    ],
                    "timestamp": ts,
                }
            ],
        }
        return url, headers, payload

    if provider == "slack":
        payload = {
            "text": f"*[VardNet · {node_id} · {sev_upper}] {title}*\n{message}\n`event={event_type}` · `{ts}`",
        }
        return url, headers, payload

    if provider == "telegram":
        bot_token = str(webhook.get("bot_token") or "").strip()
        chat_id = str(webhook.get("chat_id") or "").strip()
        tg_url = url or (f"https://api.telegram.org/bot{bot_token}/sendMessage" if bot_token else "")
        payload = {
            "chat_id": chat_id,
            "text": f"[VardNet | {node_id} | {sev_upper}] {title}\n{message}\nEvent: {event_type}",
        }
        return tg_url, headers, payload

    if provider == "gotify":
        app_token = str(webhook.get("app_token") or "").strip()
        gotify_url = url
        if app_token:
            headers["X-Gotify-Key"] = app_token
        prio = 8 if severity == "critical" else (5 if severity == "warn" else 3)
        payload = {
            "title": f"[VardNet · {node_id}] {title}",
            "message": f"{message} (event={event_type})",
            "priority": prio,
        }
        return gotify_url, headers, payload

    # Generic JSON
    payload = {
        "source": "vardnet",
        "node_id": node_id,
        "event": event_type,
        "severity": severity,
        "title": title,
        "message": message,
        "timestamp": ts,
        "metadata": metadata or {},
    }
    return url, headers, payload


async def send_webhook_alert(
    webhook: dict[str, Any],
    event_type: str,
    title: str,
    message: str,
    severity: str = "info",
    node_id: str = "hub-1",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    import httpx

    url, headers, payload = format_webhook_payload(
        webhook, event_type, title, message, severity, node_id, metadata
    )
    if not url:
        return {"id": webhook.get("id"), "ok": False, "error": "Webhook URL is empty."}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
        return {
            "id": webhook.get("id"),
            "name": webhook.get("name"),
            "provider": webhook.get("provider"),
            "ok": 200 <= resp.status_code < 300,
            "status_code": resp.status_code,
            "error": None if 200 <= resp.status_code < 300 else resp.text[:160],
        }
    except Exception as exc:
        return {
            "id": webhook.get("id"),
            "name": webhook.get("name"),
            "provider": webhook.get("provider"),
            "ok": False,
            "error": str(exc),
        }
