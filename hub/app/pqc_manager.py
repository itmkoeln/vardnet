from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

KEM_PROFILES: dict[str, str] = {
    "mlkem1024-strict": "MLKEM1024:SecP384r1MLKEM1024",
    "pqc-full": "MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768",
    "hybrid-browser": "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519",
}

CERT_ALGOS = ("ecdsa-p384", "ml-dsa-87")


def _find_openssl() -> str | None:
    for candidate in ("/usr/local/ssl/bin/openssl", shutil.which("openssl")):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def get_openssl_version() -> str:
    bin_path = _find_openssl()
    if not bin_path:
        return "OpenSSL (nicht gefunden)"
    try:
        return subprocess.run(
            [bin_path, "version"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except Exception:
        return "OpenSSL (unbekannt)"


def get_current_pqc_config() -> dict[str, Any]:
    mode = os.getenv("PQC_MODE", "pqc-full")
    groups = os.getenv("PQC_TLS_GROUPS", KEM_PROFILES.get(mode, KEM_PROFILES["pqc-full"]))
    cert_algo = os.getenv("PQC_CERT_ALGO", "ecdsa-p384")
    return {
        "mode": mode,
        "configured_groups": groups,
        "cert_algo": cert_algo,
        "available_modes": KEM_PROFILES,
        "available_cert_algos": list(CERT_ALGOS),
        "openssl_version": get_openssl_version(),
    }


def apply_pqc_settings(mode: str | None = None, cert_algo: str | None = None) -> dict[str, Any]:
    """Update TLS 1.3 ML-KEM groups and/or regenerate certificate (ECDSA P-384 / ML-DSA-87) + reload Nginx."""
    if mode:
        if mode not in KEM_PROFILES:
            raise ValueError(f"Unbekannter PQC-Modus: {mode}")
        os.environ["PQC_MODE"] = mode
        os.environ["PQC_TLS_GROUPS"] = KEM_PROFILES[mode]

    if cert_algo:
        if cert_algo not in CERT_ALGOS:
            raise ValueError(f"Unbekannter Zertifikats-Algorithmus: {cert_algo}")
        os.environ["PQC_CERT_ALGO"] = cert_algo
        _regenerate_cert(cert_algo)

    _render_and_reload_nginx()
    return get_current_pqc_config()


def _regenerate_cert(cert_algo: str) -> None:
    openssl_bin = _find_openssl()
    if not openssl_bin:
        return
    cert_dir = Path("/data/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_cn = os.getenv("TLS_CERT_CN", "wg-hub.local")
    cert_san = os.getenv("TLS_CERT_SAN", "DNS:wg-hub.local,DNS:localhost,IP:127.0.0.1,IP:::1")

    key_out = cert_dir / "server.key"
    crt_out = cert_dir / "server.crt"

    if cert_algo == "ml-dsa-87":
        cmd = [
            openssl_bin,
            "req",
            "-x509",
            "-new",
            "-newkey",
            "ML-DSA-87",
            "-keyout",
            str(key_out),
            "-out",
            str(crt_out),
            "-days",
            "825",
            "-nodes",
            "-subj",
            f"/CN={cert_cn}/O=WireGuard PQC Hub",
            "-addext",
            f"subjectAltName={cert_san}",
        ]
    else:
        cmd = [
            openssl_bin,
            "req",
            "-x509",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:secp384r1",
            "-keyout",
            str(key_out),
            "-out",
            str(crt_out),
            "-days",
            "825",
            "-nodes",
            "-subj",
            f"/CN={cert_cn}/O=WireGuard PQC Hub",
            "-addext",
            f"subjectAltName={cert_san}",
        ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    try:
        os.chmod(key_out, 0o600)
    except OSError:
        pass


def _render_and_reload_nginx() -> None:
    tmpl_path = Path("/etc/nginx/nginx.conf.template")
    conf_path = Path("/etc/nginx/nginx.conf")
    if not tmpl_path.exists() or not shutil.which("nginx"):
        return

    content = tmpl_path.read_text(encoding="utf-8")
    content = content.replace("${PQC_TLS_GROUPS}", os.environ.get("PQC_TLS_GROUPS", KEM_PROFILES["pqc-full"]))
    content = content.replace("${PQC_MODE}", os.environ.get("PQC_MODE", "pqc-full"))
    content = content.replace("${PQC_CERT_ALGO}", os.environ.get("PQC_CERT_ALGO", "ecdsa-p384"))
    conf_path.write_text(content, encoding="utf-8")

    subprocess.run(["nginx", "-t"], check=True, capture_output=True, text=True)
    subprocess.run(["nginx", "-s", "reload"], check=False, capture_output=True, text=True)
