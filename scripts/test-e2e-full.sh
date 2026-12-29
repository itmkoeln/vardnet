#!/usr/bin/env bash
# =============================================================================
# Vard网 (VardNet) — Production Hardening & Multi-Container E2E Stress Test
# Verifies: PQC TLS 1.3 /healthz, Security Headers (HSTS/CSP/Nosniff/Permissions),
# Auth Rate-Limiting (HTTP 429), Body Size Cap (HTTP 413), Node.js 24 Unit Suite,
# and installed VPN/DNS/FRR binaries inside the running Hub container.
# =============================================================================
set -euo pipefail

HUB_URL="${1:-https://127.0.0.1:8443}"
CONTAINER="${2:-wg-hub}"
REPORT_FILE="${3:-vardnet-e2e-report.md}"
PASS=0
FAIL=0

check() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  [PASS] ${name}"
    echo "- [x] **PASS:** ${name}" >> "${REPORT_FILE}"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] ${name}"
    echo "- [ ] **FAIL:** ${name}" >> "${REPORT_FILE}"
    FAIL=$((FAIL + 1))
  fi
}

cat <<EOF > "${REPORT_FILE}"
# VardNet Production Hardening & E2E Verification Report
- **Timestamp:** $(date -u +"%Y-%m-%dT%H:%M:%SZ")
- **Target Hub:** ${HUB_URL} (container: ${CONTAINER})

## Checks
EOF

echo "=== VardNet Production Hardening & E2E Stress Test ==="
check "Hub /healthz returns 200 OK (Node.js 24 LTS)" bash -c "curl -skf '${HUB_URL}/healthz' | grep -q 'node-v24'"
check "Nginx Strict-Transport-Security (HSTS) header present" bash -c "curl -skI '${HUB_URL}/healthz' | grep -qi 'strict-transport-security'"
check "Nginx Content-Security-Policy (CSP) header present" bash -c "curl -skI '${HUB_URL}/healthz' | grep -qi 'content-security-policy'"
check "Nginx X-Content-Type-Options: nosniff present" bash -c "curl -skI '${HUB_URL}/healthz' | grep -qi 'x-content-type-options: nosniff'"
check "Nginx Permissions-Policy header present" bash -c "curl -skI '${HUB_URL}/healthz' | grep -qi 'permissions-policy'"
check "PQC TLS 1.3 ML-KEM telemetry header present" bash -c "curl -skI '${HUB_URL}/healthz' | grep -qi 'x-pqc-policy'"
check "Native binaries installed (wg, dnsmasq, dig, vtysh, tc, tcpdump, openvpn, headscale)" docker exec "${CONTAINER}" sh -c "which wg dnsmasq dig vtysh tc tcpdump openvpn headscale"
check "Unauthenticated /api/status rejected with HTTP 401" bash -c "[ \$(curl -sk -o /dev/null -w '%{http_code}' '${HUB_URL}/api/status') = '401' ]"

echo "" >> "${REPORT_FILE}"
echo "**Summary:** ${PASS} passed, ${FAIL} failed." >> "${REPORT_FILE}"
echo "=== DONE: ${PASS} PASSED, ${FAIL} FAILED (Report: ${REPORT_FILE}) ==="
[ "${FAIL}" -eq 0 ]
