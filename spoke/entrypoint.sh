#!/usr/bin/env bash
set -euo pipefail

echo "[wg-spoke] Starting Ubuntu 26.04 Dual-Stack Spoke (${SPOKE_NAME:-spoke}) & PQC Web UI..."

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.forwarding=1 >/dev/null 2>&1 || true

# Optional: assign local dummy/LAN IPv4 + IPv6 ULA & GUA addresses if configured (great for E2E & lab testing)
if [ -n "${SPOKE_EXTRA_ADDRS:-}" ]; then
    LAN_IF="${LAN_INTERFACE:-eth0}"
    IFS=',' read -ra ADDRS <<< "${SPOKE_EXTRA_ADDRS}"
    for addr in "${ADDRS[@]}"; do
        addr_trimmed="$(echo "${addr}" | xargs)"
        [ -z "${addr_trimmed}" ] && continue
        echo "[wg-spoke] Adding local LAN address ${addr_trimmed} on ${LAN_IF}"
        ip addr replace "${addr_trimmed}" dev "${LAN_IF}" || true
    done
fi

export PQC_MODE="${PQC_MODE:-pqc-full}"
export PQC_CERT_ALGO="${PQC_CERT_ALGO:-ecdsa-p384}"

if [ -z "${PQC_TLS_GROUPS:-}" ]; then
    case "${PQC_MODE}" in
        mlkem1024-strict|strict) export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024" ;;
        pqc-full)                export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768" ;;
        hybrid-browser|hybrid)   export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519" ;;
        *)                       export PQC_TLS_GROUPS="MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768" ;;
    esac
fi

CERT_DIR="/data/certs"
mkdir -p "${CERT_DIR}" /etc/nginx/certs
CERT_CN="${TLS_CERT_CN:-${SPOKE_NAME:-wg-spoke}.local}"
CERT_SAN="${TLS_CERT_SAN:-DNS:${CERT_CN},DNS:localhost,IP:127.0.0.1,IP:::1}"

if [ ! -f "${CERT_DIR}/server.crt" ] || [ ! -f "${CERT_DIR}/server.key" ]; then
    if [ "${PQC_CERT_ALGO}" = "ml-dsa-87" ] || [ "${PQC_CERT_ALGO}" = "mldsa87" ]; then
        /usr/local/ssl/bin/openssl req -x509 -new -newkey ML-DSA-87 \
            -keyout "${CERT_DIR}/server.key" -out "${CERT_DIR}/server.crt" \
            -days 825 -nodes -subj "/CN=${CERT_CN}/O=WireGuard PQC Spoke" \
            -addext "subjectAltName=${CERT_SAN}"
    else
        /usr/local/ssl/bin/openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
            -keyout "${CERT_DIR}/server.key" -out "${CERT_DIR}/server.crt" \
            -days 825 -nodes -subj "/CN=${CERT_CN}/O=WireGuard PQC Spoke" \
            -addext "subjectAltName=${CERT_SAN}"
    fi
    chmod 600 "${CERT_DIR}/server.key"
fi

ln -sf "${CERT_DIR}/server.crt" /etc/nginx/certs/server.crt
ln -sf "${CERT_DIR}/server.key" /etc/nginx/certs/server.key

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
echo "[wg-spoke] Nginx PQC Web UI listening on [::]:8444"

echo "[wg-spoke] Runtime: Node.js $(/usr/local/bin/node -v)"
exec /usr/local/bin/node /app/server.mjs
