#!/usr/bin/env bash
set -euo pipefail

echo "[wg-hub] Starting Ubuntu 26.04 WireGuard Dual-Stack Hub (IPv4 + IPv6 ULA/GUA) & PQC Web UI..."

# 1. Enable IPv4 & IPv6 forwarding (best-effort if read-only; docker-compose sysctls also set these)
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.forwarding=1 >/dev/null 2>&1 || true

# 2. Configure PQC TLS 1.3 KEM groups (ML-KEM-1024 + ML-KEM-768)
export PQC_MODE="${PQC_MODE:-pqc-full}"
export PQC_CERT_ALGO="${PQC_CERT_ALGO:-ecdsa-p384}"

if [ -z "${PQC_TLS_GROUPS:-}" ]; then
    case "${PQC_MODE}" in
        mlkem1024-strict|strict)
            export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024"
            ;;
        pqc-full)
            export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768"
            ;;
        hybrid-browser|hybrid)
            export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519"
            ;;
        *)
            export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768"
            ;;
    esac
fi

echo "[wg-hub] OpenSSL: $(/usr/local/ssl/bin/openssl version)"
echo "[wg-hub] PQC_MODE=${PQC_MODE} | CERT_ALGO=${PQC_CERT_ALGO} | GROUPS=${PQC_TLS_GROUPS}"

# 3. Generate self-signed TLS certificate (ECDSA P-384 or ML-DSA-87) if not persisted in /data/certs
CERT_DIR="/data/certs"
mkdir -p "${CERT_DIR}" /etc/nginx/certs

CERT_CN="${TLS_CERT_CN:-wg-hub.local}"
CERT_SAN="${TLS_CERT_SAN:-DNS:wg-hub.local,DNS:localhost,IP:127.0.0.1,IP:::1}"

if [ ! -f "${CERT_DIR}/server.crt" ] || [ ! -f "${CERT_DIR}/server.key" ]; then
    echo "[wg-hub] Generating TLS certificate (algo=${PQC_CERT_ALGO}, CN=${CERT_CN})..."
    if [ "${PQC_CERT_ALGO}" = "mldsa87" ] || [ "${PQC_CERT_ALGO}" = "ml-dsa-87" ]; then
        /usr/local/ssl/bin/openssl req -x509 -new \
            -newkey ML-DSA-87 \
            -keyout "${CERT_DIR}/server.key" \
            -out "${CERT_DIR}/server.crt" \
            -days 825 -nodes \
            -subj "/CN=${CERT_CN}/O=WireGuard PQC Hub" \
            -addext "subjectAltName=${CERT_SAN}"
    else
        /usr/local/ssl/bin/openssl req -x509 -new \
            -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
            -keyout "${CERT_DIR}/server.key" \
            -out "${CERT_DIR}/server.crt" \
            -days 825 -nodes \
            -subj "/CN=${CERT_CN}/O=WireGuard PQC Hub" \
            -addext "subjectAltName=${CERT_SAN}"
    fi
    chmod 600 "${CERT_DIR}/server.key"
fi

ln -sf "${CERT_DIR}/server.crt" /etc/nginx/certs/server.crt
ln -sf "${CERT_DIR}/server.key" /etc/nginx/certs/server.key

# 4. Render Nginx config (including optional TRUSTED_PROXY_CIDR real-IP trust) and validate
NGINX_REAL_IP_BLOCK=""
if [ -n "${TRUSTED_PROXY_CIDR:-}" ]; then
    IFS=',' read -ra PROXY_CIDRS <<< "${TRUSTED_PROXY_CIDR}"
    for pc in "${PROXY_CIDRS[@]}"; do
        pc_trim="$(echo "${pc}" | xargs)"
        [ -z "${pc_trim}" ] && continue
        NGINX_REAL_IP_BLOCK="${NGINX_REAL_IP_BLOCK}    set_real_ip_from ${pc_trim};\n"
    done
    NGINX_REAL_IP_BLOCK="${NGINX_REAL_IP_BLOCK}    real_ip_header X-Forwarded-For;\n    real_ip_recursive on;"
fi
export NGINX_REAL_IP_BLOCK="$(printf '%b' "${NGINX_REAL_IP_BLOCK}")"
envsubst '${PQC_TLS_GROUPS} ${PQC_MODE} ${PQC_CERT_ALGO} ${NGINX_REAL_IP_BLOCK}' < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf
nginx -t
nginx
echo "[wg-hub] Nginx PQC reverse proxy listening on [::]:8443"

# 5. Start Node.js 24 LTS Hub Orchestrator (starts wg0, wg-ha failover mesh, Multi-Protocol & Web UI)
echo "[wg-hub] Runtime: Node.js $(/usr/local/bin/node -v)"
exec /usr/local/bin/node /app/server.mjs
