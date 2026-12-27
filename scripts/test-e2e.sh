#!/usr/bin/env bash
set -euo pipefail

echo "==========================================================================="
echo " E2E TEST: Dual-Stack (V4 + V6 ULA/GUA) + PQC + 3-Hub Cascading Failover"
echo "==========================================================================="

cleanup() {
    echo "[E2E] Restoring stopped Hub containers..."
    docker start wg-hub wg-hub-2 >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_site_pings() {
    local label="$1"
    echo "  [$label] IPv4 LAN Ping (Berlin 172.30.10.1 -> Munich 172.30.20.1)"
    docker exec spoke-berlin ping -4 -I 172.30.10.1 -c 3 -W 2 172.30.20.1
    echo "  [$label] IPv6 ULA LAN Ping (Berlin fd00:10::1 -> Munich fd00:20::1)"
    docker exec spoke-berlin ping -6 -I fd00:10::1 -c 3 -W 2 fd00:20::1
    echo "  [$label] IPv6 GUA LAN Ping (Berlin 2001:db8:10::1 -> Munich 2001:db8:20::1)"
    docker exec spoke-berlin ping -6 -I 2001:db8:10::1 -c 3 -W 2 2001:db8:20::1
}

echo "[1/7] Building & starting 3-Hub HA + 2-Spoke Demo Stack (Ubuntu 26.04)..."
docker compose --profile demo up -d --build

echo "[2/7] Waiting 12s for 3-Hub wg-ha Full Mesh & Spoke tunnels..."
sleep 12

echo "[3/7] Verifying PQC TLS 1.3 (ML-KEM-1024 & ML-KEM-768) on Hub & Spoke..."
bash scripts/verify-pqc.sh wg-hub 127.0.0.1:8443
bash scripts/verify-pqc.sh spoke-berlin 127.0.0.1:8444

echo "[4/7] Inter-Site Pings via Hub #1 (Priority 100)..."
run_site_pings "HUB-1"

echo "[5/7] Stopping Hub #1 -> Testing Failover to Hub #2 (Priority 90)..."
docker stop wg-hub
sleep 13
run_site_pings "HUB-2"

echo "[6/7] Stopping Hub #2 as well -> Testing Cascading Failover to Hub #3 (Priority 80)..."
docker stop wg-hub-2
sleep 15
run_site_pings "HUB-3"

echo "[7/7] ALL 3-HUB CASCADING FAILOVER, PQC & DUAL-STACK PING TESTS PASSED!"
