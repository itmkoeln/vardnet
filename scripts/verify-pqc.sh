#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${1:-wg-hub}"
TARGET="${2:-127.0.0.1:8443}"

echo "================================================================="
echo " Post-Quantum TLS 1.3 Handshake Verification (${CONTAINER} -> ${TARGET})"
echo "================================================================="

for GROUP in MLKEM1024 SecP384r1MLKEM1024 MLKEM768 X25519MLKEM768; do
    echo -n "[TEST] KEM Group ${GROUP} ... "
    OUT="$(docker exec "${CONTAINER}" sh -c "echo Q | /usr/local/ssl/bin/openssl s_client -connect ${TARGET} -tls1_3 -groups ${GROUP} 2>/dev/null" || true)"
    NEGOTIATED="$(echo "${OUT}" | grep -E "Server Temp Key|Peer Temp Key|Negotiated TLS1.3 group" | head -n 1 || true)"
    if echo "${OUT}" | grep -qi "${GROUP}"; then
        echo "OK (${NEGOTIATED})"
    else
        echo "SKIPPED/REJECTED by current PQC_MODE (${NEGOTIATED:-no match})"
    fi
done

echo ""
echo "[INFO] Active Server Certificate Signature Algorithm:"
docker exec "${CONTAINER}" /usr/local/ssl/bin/openssl x509 -in /etc/nginx/certs/server.crt -noout -text \
    | grep -E "Signature Algorithm|Public Key Algorithm|ASN1 OID" | head -n 4
