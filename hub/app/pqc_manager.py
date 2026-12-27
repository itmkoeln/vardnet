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

CERT_ALGOS = ("ecdsa-p384", "ml-dsa-87", "custom-pem", "certbot-acme")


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
    mode = os.getenv("PQC_MODE", "hybrid-browser")
    groups = os.getenv("PQC_TLS_GROUPS", KEM_PROFILES.get(mode, KEM_PROFILES["hybrid-browser"]))
    cert_algo = os.getenv("PQC_CERT_ALGO", "ecdsa-p384")
    cert_path = Path("/data/certs/server.crt")
    return {
        "mode": mode,
        "configured_groups": groups,
        "cert_algo": cert_algo,
        "custom_cert_installed": cert_algo == "custom-pem" and cert_path.exists(),
        "available_modes": KEM_PROFILES,
        "available_cert_algos": list(CERT_ALGOS),
        "openssl_version": get_openssl_version(),
    }


def apply_pqc_settings(mode: str | None = None, cert_algo: str | None = None) -> dict[str, Any]:
    """Update TLS 1.3 ML-KEM groups and/or regenerate certificate (ECDSA P-384 / ML-DSA-87) + reload Nginx."""
    if mode:
        if mode not in KEM_PROFILES:
            raise ValueError(f"Unknown PQC mode: {mode}")
        os.environ["PQC_MODE"] = mode
        os.environ["PQC_TLS_GROUPS"] = KEM_PROFILES[mode]

    if cert_algo:
        if cert_algo not in ("ecdsa-p384", "ml-dsa-87"):
            raise ValueError(f"Unknown certificate algorithm: {cert_algo}")
        os.environ["PQC_CERT_ALGO"] = cert_algo
        _regenerate_cert(cert_algo)

    _render_and_reload_nginx()
    return get_current_pqc_config()


def install_custom_cert(cert_pem: str, key_pem: str, ca_chain_pem: str = "") -> dict[str, Any]:
    """Validate and install a custom PEM TLS certificate (+ optional CA chain) and private key, then reload Nginx."""
    cert_txt = (cert_pem or "").strip()
    key_txt = (key_pem or "").strip()
    chain_txt = (ca_chain_pem or "").strip()
    if "-----BEGIN CERTIFICATE-----" not in cert_txt:
        raise ValueError("Invalid certificate PEM (missing BEGIN CERTIFICATE header).")
    if "PRIVATE KEY-----" not in key_txt:
        raise ValueError("Invalid private key PEM (missing PRIVATE KEY header).")

    cert_dir = Path("/data/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)
    tmp_crt = cert_dir / "server.crt.tmp"
    tmp_key = cert_dir / "server.key.tmp"
    full_chain = f"{cert_txt}\n{chain_txt}\n" if chain_txt else f"{cert_txt}\n"
    tmp_crt.write_text(full_chain, encoding="utf-8")
    tmp_key.write_text(f"{key_txt}\n", encoding="utf-8")

    openssl_bin = _find_openssl()
    if openssl_bin:
        try:
            crt_pub = subprocess.run(
                [openssl_bin, "x509", "-in", str(tmp_crt), "-pubkey", "-noout"],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            key_pub = subprocess.run(
                [openssl_bin, "pkey", "-in", str(tmp_key), "-pubout"],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            if crt_pub != key_pub:
                raise ValueError("Certificate and private key do not match.")
        except subprocess.CalledProcessError as exc:
            tmp_crt.unlink(missing_ok=True)
            tmp_key.unlink(missing_ok=True)
            raise ValueError(f"OpenSSL validation failed: {(exc.stderr or str(exc)).strip()}") from exc
        except ValueError:
            tmp_crt.unlink(missing_ok=True)
            tmp_key.unlink(missing_ok=True)
            raise

    tmp_crt.replace(cert_dir / "server.crt")
    tmp_key.replace(cert_dir / "server.key")
    try:
        os.chmod(cert_dir / "server.key", 0o600)
    except OSError:
        pass

    os.environ["PQC_CERT_ALGO"] = "custom-pem"
    _render_and_reload_nginx()
    return get_current_pqc_config()


def issue_certbot_cert(domain: str, email: str, staging: bool = False) -> dict[str, Any]:
    """Request or renew a Let's Encrypt certificate via Certbot HTTP-01 webroot (/var/www/certbot)."""
    import re

    dom = (domain or "").strip().lower()
    mail = (email or "").strip()
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+", dom):
        raise ValueError(f"Invalid FQDN / subdomain: '{domain}'")
    if "@" not in mail or "." not in mail.split("@", 1)[-1]:
        raise ValueError("Valid ACME contact email is required for Certbot.")

    certbot_bin = shutil.which("certbot")
    if not certbot_bin:
        raise ValueError("certbot binary not installed in this environment.")

    webroot = Path("/var/www/certbot")
    webroot.mkdir(parents=True, exist_ok=True)
    cmd = [
        certbot_bin,
        "certonly",
        "--webroot",
        "-w",
        str(webroot),
        "-d",
        dom,
        "--email",
        mail,
        "--agree-tos",
        "--non-interactive",
        "--keep-until-expiring",
        "--key-type",
        "ecdsa",
        "--elliptic-curve",
        "secp384r1",
    ]
    if staging:
        cmd.append("--staging")

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise ValueError(f"Certbot HTTP-01 challenge failed: {(res.stderr or res.stdout).strip()[-300:]}")

    live_dir = Path("/etc/letsencrypt/live") / dom
    fullchain = live_dir / "fullchain.pem"
    privkey = live_dir / "privkey.pem"
    if not (fullchain.exists() and privkey.exists()):
        raise ValueError(f"Certbot succeeded but certificates not found in {live_dir}.")

    cert_dir = Path("/data/certs")
    cert_dir.mkdir(parents=True, exist_ok=True)
    (cert_dir / "server.crt").write_text(fullchain.read_text(encoding="utf-8"), encoding="utf-8")
    (cert_dir / "server.key").write_text(privkey.read_text(encoding="utf-8"), encoding="utf-8")
    try:
        os.chmod(cert_dir / "server.key", 0o600)
    except OSError:
        pass

    os.environ["PQC_CERT_ALGO"] = "certbot-acme"
    _render_and_reload_nginx()
    return {**get_current_pqc_config(), "acme_domain": dom, "staging": staging}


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
