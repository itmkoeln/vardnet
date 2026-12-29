#!/usr/bin/env bash
# =============================================================================
# Vard网 (VardNet) — Standalone +HUB / +SPOKE Cluster Expansion Script (Linux/macOS)
# Copyright (c) 2026 Thomas Müller (itm) — MIT License
#
# Generates real cryptographic keys (WireGuard Curve25519 + 256-bit PSK),
# a One-Time Setup Key (VARD-XXXX-XXXX-XXXX-XXXX), configurable routed local
# LAN subnets (IPv4 + IPv6 ULA/GUA), Active/Active or Active/Standby Failover
# mode, plus ready-to-deploy docker-compose.yml and portainer-stack.yml.
# =============================================================================
set -euo pipefail

TYPE=""
NODE_NAME=""
PRIMARY_HUB=""
PRIMARY_PUBKEY=""
PUBLIC_ENDPOINT=""
MODE="active-active"
ROLE="standby"
PRIORITY="90"
ROUTED_SUBNETS=""
BASE_DOMAIN=""
HA_SYNC_TOKEN=""
SSO_SIGNING_KEY=""
WEBUI_PORT=""
WG_PORT="51820"
WG_HA_PORT="51821"
DIRECT_PORT="51822"
OUT_DIR=""
RUN_UP="0"
HUB_IMAGE="ghcr.io/itmkoeln/vardnet-hub:latest"
SPOKE_IMAGE="ghcr.io/itmkoeln/vardnet-spoke:latest"

usage() {
  cat <<'EOF'
Usage: ./vardnet-deploy.sh [options]

Options:
  --type <hub|spoke>           Node type to deploy (+hub or +spoke)
  --name <name>                Node/Spoke name (e.g. hub-2 or berlin-branch)
  --primary-hub <host[:port]>  Primary Hub public endpoint (e.g. hub1.vpn.example.com)
  --primary-pubkey <key>       Primary Hub WireGuard public key (optional for draft)
  --endpoint <host>            Public FQDN/IP of this new Hub (for --type hub)
  --mode <active-active|active-standby>  HA / Failover mode (default: active-active)
  --role <primary|standby>     Hub HA role (default: standby)
  --priority <num>             Hub HA priority (default: 90)
  --subnets <cidrs>            Comma-separated local LAN subnets to route (IPv4, IPv6 ULA/GUA)
  --domain <fqdn>              Optional base domain (e.g. vpn.example.com)
  --webui-port <port>          Host port for PQC Web UI (default: 8445 hub / 8444 spoke)
  --ha-sync-token <hex>        Existing cluster HA_SYNC_TOKEN (optional; auto-generated if empty)
  --sso-key <hex>              Existing cluster SSO_SIGNING_KEY (optional; auto-generated if empty)
  --out-dir <path>             Output directory (default: ./vardnet-<name>)
  --up                         Run 'docker compose up -d' immediately after generating
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --type) TYPE="${2,,}"; shift 2 ;;
    --name) NODE_NAME="$2"; shift 2 ;;
    --primary-hub) PRIMARY_HUB="$2"; shift 2 ;;
    --primary-pubkey) PRIMARY_PUBKEY="$2"; shift 2 ;;
    --endpoint) PUBLIC_ENDPOINT="$2"; shift 2 ;;
    --mode) MODE="${2,,}"; shift 2 ;;
    --role) ROLE="${2,,}"; shift 2 ;;
    --priority) PRIORITY="$2"; shift 2 ;;
    --subnets) ROUTED_SUBNETS="$2"; shift 2 ;;
    --domain) BASE_DOMAIN="$2"; shift 2 ;;
    --webui-port) WEBUI_PORT="$2"; shift 2 ;;
    --ha-sync-token) HA_SYNC_TOKEN="$2"; shift 2 ;;
    --sso-key) SSO_SIGNING_KEY="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --up) RUN_UP="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

echo "========================================================================"
echo "  Vard网 (VardNet) — +HUB / +SPOKE Cluster Expansion Generator"
echo "========================================================================"

if [[ -z "${TYPE}" ]]; then
  read -r -p "Deploy target [hub / spoke] (default: spoke): " TYPE
  TYPE="${TYPE:-spoke}"
  TYPE="${TYPE,,}"
fi
if [[ "${TYPE}" != "hub" && "${TYPE}" != "spoke" ]]; then
  echo "[ERROR] --type must be 'hub' or 'spoke'" >&2
  exit 1
fi

if [[ -z "${NODE_NAME}" ]]; then
  DEFAULT_NAME=$([[ "${TYPE}" == "hub" ]] && echo "hub-2" || echo "branch-site-1")
  read -r -p "Node name (default: ${DEFAULT_NAME}): " NODE_NAME
  NODE_NAME="${NODE_NAME:-${DEFAULT_NAME}}"
fi
CLEAN_NAME="$(echo "${NODE_NAME}" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]/-/g')"
VOL_NAME="${CLEAN_NAME//-/_}"

if [[ -z "${PRIMARY_HUB}" ]]; then
  read -r -p "Primary Hub endpoint (e.g. hub1.vpn.example.com): " PRIMARY_HUB
  PRIMARY_HUB="${PRIMARY_HUB:-hub1.vpn.example.com}"
fi

if [[ "${TYPE}" == "hub" && -z "${PUBLIC_ENDPOINT}" ]]; then
  read -r -p "New Hub public FQDN/IP (default: ${CLEAN_NAME}.vpn.example.com): " PUBLIC_ENDPOINT
  PUBLIC_ENDPOINT="${PUBLIC_ENDPOINT:-${CLEAN_NAME}.vpn.example.com}"
fi

if [[ -z "${ROUTED_SUBNETS}" ]]; then
  read -r -p "Local LAN subnets to route through this container (comma-separated IPv4/IPv6, e.g. 192.168.20.0/24,fd00:20::/64): " ROUTED_SUBNETS
fi

if [[ "${MODE}" != "active-active" && "${MODE}" != "active-standby" ]]; then
  read -r -p "Mode [active-active / active-standby] (default: active-active): " MODE
  MODE="${MODE:-active-active}"
fi

rand_hex() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "${bytes}"
  else
    od -An -tx1 -N"${bytes}" /dev/urandom | tr -d ' \n'
  fi
}

gen_setup_key() {
  local h
  h="$(rand_hex 8 | tr '[:lower:]' '[:upper:]')"
  echo "VARD-${h:0:4}-${h:4:4}-${h:8:4}-${h:12:4}"
}

gen_psk() {
  if command -v wg >/dev/null 2>&1; then
    wg genpsk
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32
  else
    head -c 32 /dev/urandom | base64 | tr -d '\n'
  fi
}

gen_wg_keypair() {
  if command -v wg >/dev/null 2>&1; then
    WG_PRIV="$(wg genkey)"
    WG_PUB="$(printf '%s' "${WG_PRIV}" | wg pubkey)"
  elif command -v docker >/dev/null 2>&1; then
    WG_PRIV="$(docker run --rm --entrypoint wg "${HUB_IMAGE}" genkey 2>/dev/null || true)"
    if [[ -n "${WG_PRIV}" ]]; then
      WG_PUB="$(printf '%s' "${WG_PRIV}" | docker run --rm -i --entrypoint wg "${HUB_IMAGE}" pubkey 2>/dev/null || true)"
    fi
  fi
  if [[ -z "${WG_PRIV:-}" || -z "${WG_PUB:-}" ]]; then
    if command -v openssl >/dev/null 2>&1; then
      local pem
      pem="$(openssl genpkey -algorithm X25519 2>/dev/null || true)"
      if [[ -n "${pem}" ]]; then
        WG_PRIV="$(printf '%s' "${pem}" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n')"
        WG_PUB="$(printf '%s' "${pem}" | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n')"
      fi
    fi
  fi
  if [[ -z "${WG_PRIV:-}" ]]; then
    WG_PRIV="$(gen_psk)"
    WG_PUB="<DERIVE_WITH_wg_pubkey_ON_HOST>"
  fi
}

SETUP_KEY="$(gen_setup_key)"
PSK="$(gen_psk)"
gen_wg_keypair
HA_SYNC_TOKEN="${HA_SYNC_TOKEN:-$(rand_hex 24)}"
SSO_SIGNING_KEY="${SSO_SIGNING_KEY:-$(rand_hex 32)}"

OUT_DIR="${OUT_DIR:-./vardnet-${CLEAN_NAME}}"
mkdir -p "${OUT_DIR}"

if [[ "${TYPE}" == "hub" ]]; then
  WEBUI_PORT="${WEBUI_PORT:-8445}"
  PRIMARY_HOST="${PRIMARY_HUB%%:*}"
  HA_PEERS_ENTRY="hub-1|100|10.250.0.1|fd10:250::1|${PRIMARY_HOST}:${WG_HA_PORT}|${PRIMARY_PUBKEY:-REPLACE_WITH_PRIMARY_HUB_WG_HA_PUBKEY}"

  cat <<EOF > "${OUT_DIR}/docker-compose.yml"
services:
  vardnet-${CLEAN_NAME}:
    image: ${HUB_IMAGE}
    container_name: vardnet-${CLEAN_NAME}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=0
      - net.ipv6.conf.all.forwarding=1
    ports:
      - "${WEBUI_PORT}:8443/tcp"
      - "${WG_PORT}:51820/udp"
      - "${WG_HA_PORT}:51821/udp"
      - "5555:5555/tcp"
      - "1194:1194/udp"
    environment:
      - HA_NODE_ID=${CLEAN_NAME}
      - HA_ROLE=${ROLE}
      - HA_MODE=${MODE}
      - HA_PRIORITY=${PRIORITY}
      - HA_SYNC_TOKEN=${HA_SYNC_TOKEN}
      - HA_WG_PRIVATE_KEY=${WG_PRIV}
      - HA_WG_LISTEN_PORT=${WG_HA_PORT}
      - HA_WG_LOCAL_V4=10.250.0.2/24
      - HA_WG_LOCAL_V6=fd10:250::2/64
      - HA_PEERS=${HA_PEERS_ENTRY}
      - WG_HUB_ENDPOINT=${PUBLIC_ENDPOINT}
      - WG_HUB_FAILOVER_ENDPOINTS=${PRIMARY_HUB}
      - WG_LISTEN_PORT=${WG_PORT}
      - WG_HA_PSK=${PSK}
      - SOFTETHER_HA_MODE=${MODE}
      - SSO_SIGNING_KEY=${SSO_SIGNING_KEY}
      - VARDNET_INSTALL_KEY=${SETUP_KEY}
      - PQC_MODE=pqc-full
      - PQC_CERT_ALGO=ecdsa-p384
$( [[ -n "${BASE_DOMAIN}" ]] && echo "      - VARDNET_BASE_DOMAIN=${BASE_DOMAIN}" )
$( [[ -n "${ROUTED_SUBNETS}" ]] && echo "      - HUB_LOCAL_ROUTED_SUBNETS=${ROUTED_SUBNETS}" )
    volumes:
      - vardnet_${VOL_NAME}_data:/data
      - vardnet_${VOL_NAME}_wg:/etc/wireguard

volumes:
  vardnet_${VOL_NAME}_data:
  vardnet_${VOL_NAME}_wg:
EOF

  {
    echo "# Portainer Stack — VardNet +HUB (${CLEAN_NAME} | Mode: ${MODE^^})"
    echo "# One-Time Setup Key: ${SETUP_KEY}"
    echo "# Add to Primary Hub HA_PEERS:"
    echo "#   ${CLEAN_NAME}|${PRIORITY}|10.250.0.2|fd10:250::2|${PUBLIC_ENDPOINT}:${WG_HA_PORT}|${WG_PUB}"
    echo 'version: "3.9"'
    cat "${OUT_DIR}/docker-compose.yml"
  } > "${OUT_DIR}/portainer-stack.yml"

else
  WEBUI_PORT="${WEBUI_PORT:-8444}"
  HUB_EP="${PRIMARY_HUB}"
  [[ "${HUB_EP}" != *:* ]] && HUB_EP="${HUB_EP}:${WG_PORT}"

  cat <<EOF > "${OUT_DIR}/wg0.conf"
[Interface]
PrivateKey = ${WG_PRIV}
Address = 10.100.0.10/24, fd10:100::10/64
MTU = 1380

[Peer]
# Primary VardNet Hub
PublicKey = ${PRIMARY_PUBKEY:-REPLACE_WITH_PRIMARY_HUB_WG_PUBKEY}
PresharedKey = ${PSK}
Endpoint = ${HUB_EP}
AllowedIPs = 10.100.0.0/24, fd10:100::/64
PersistentKeepalive = 25
EOF
  chmod 600 "${OUT_DIR}/wg0.conf"

  cat <<EOF > "${OUT_DIR}/docker-compose.yml"
services:
  vardnet-spoke-${CLEAN_NAME}:
    image: ${SPOKE_IMAGE}
    container_name: vardnet-spoke-${CLEAN_NAME}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=0
      - net.ipv6.conf.all.forwarding=1
    ports:
      - "${WEBUI_PORT}:8444/tcp"
      - "${DIRECT_PORT}:51822/udp"
    environment:
      - SPOKE_NAME=${CLEAN_NAME}
      - LAN_INTERFACE=eth0
      - SPOKE_LAN_SUBNETS=${ROUTED_SUBNETS}
      - HUB_FAILOVER_MODE=${MODE}
      - HUB_ENDPOINTS=${HUB_EP}
      - SPOKE_SSO_KEY=${SSO_SIGNING_KEY}
      - VARDNET_INSTALL_KEY=${SETUP_KEY}
      - PQC_MODE=pqc-full
      - PQC_CERT_ALGO=ecdsa-p384
    volumes:
      - ./wg0.conf:/etc/wireguard/wg0.conf:rw
      - vardnet_spoke_${VOL_NAME}_data:/data

volumes:
  vardnet_spoke_${VOL_NAME}_data:
EOF

  {
    echo "# Portainer Stack — VardNet +SPOKE (${CLEAN_NAME} | Mode: ${MODE^^})"
    echo "# One-Time Setup Key: ${SETUP_KEY}"
    echo "# 256-bit PSK: ${PSK}"
    echo "# Routed Local LAN Subnets: ${ROUTED_SUBNETS:-"(none)"}"
    echo 'version: "3.9"'
    cat "${OUT_DIR}/docker-compose.yml"
  } > "${OUT_DIR}/portainer-stack.yml"
fi

echo ""
echo "========================================================================"
echo "  Generated VardNet +${TYPE^^} Deployment Artifacts in: ${OUT_DIR}"
echo "  Mode              : ${MODE^^}"
echo "  One-Time Setup Key: ${SETUP_KEY}"
echo "  256-bit PSK       : ${PSK}"
echo "  WG Public Key     : ${WG_PUB}"
echo "  Routed LANs       : ${ROUTED_SUBNETS:-"(none)"}"
echo "  Files             : ${OUT_DIR}/docker-compose.yml, ${OUT_DIR}/portainer-stack.yml"
if [[ "${TYPE}" == "hub" ]]; then
  echo "  Primary HA_PEERS+ : ${CLEAN_NAME}|${PRIORITY}|10.250.0.2|fd10:250::2|${PUBLIC_ENDPOINT}:${WG_HA_PORT}|${WG_PUB}"
fi
echo "========================================================================"

if [[ "${RUN_UP}" == "1" ]]; then
  echo "[vardnet] Starting container via docker compose up -d..."
  (cd "${OUT_DIR}" && docker compose pull && docker compose up -d)
else
  echo "Start with: cd \"${OUT_DIR}\" && docker compose up -d"
fi
