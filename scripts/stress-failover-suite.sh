#!/usr/bin/env bash
set -euo pipefail
REPORT="${1:-stress-failover-report.md}"
shift || true
exec node "$(dirname "$0")/stress-failover-suite.mjs" --report "$REPORT" "$@"
