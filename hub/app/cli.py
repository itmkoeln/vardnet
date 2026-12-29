#!/usr/bin/env python3
"""
VardNet Hub Emergency CLI (`vardnet-cli`)
Usage inside Docker container:
  docker exec wg-hub vardnet-cli reset-mfa --user admin
  docker exec wg-hub vardnet-cli verify-audit
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from security_ops import AuditLogManager
from storage import StateStore
from wg_manager import generate_keypair, generate_psk


def _default_state_path() -> Path:
    return Path(os.getenv("STATE_FILE", "/data/state.json"))


def cmd_reset_mfa(state_path: Path, username: str) -> int:
    if not state_path.exists():
        print(f"ERROR: State file not found: {state_path}", file=sys.stderr)
        return 1
    store = StateStore(state_path, keypair_fn=generate_keypair, psk_fn=generate_psk)
    try:
        res = store.disable_user_mfa(username)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    audit = AuditLogManager(state_path.parent / "audit.jsonl", node_id=os.getenv("HA_NODE_ID", "hub-1"))
    audit.append(
        actor="docker-cli",
        action="CLI_MFA_EMERGENCY_RESET",
        target=username,
        severity="critical",
        detail={"state_file": str(state_path)},
    )
    print(f"OK: TOTP-MFA and recovery codes reset for user '{res['username']}'. Revision bumped to {store.snapshot().get('revision')}.")
    return 0


def cmd_verify_audit(state_path: Path) -> int:
    audit = AuditLogManager(state_path.parent / "audit.jsonl", node_id=os.getenv("HA_NODE_ID", "hub-1"))
    res = audit.verify_chain()
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vardnet-cli", description="VardNet Hub Emergency CLI")
    parser.add_argument("--state-file", default=str(_default_state_path()), help="Path to state.json")
    sub = parser.add_subparsers(dest="command", required=True)

    p_mfa = sub.add_parser("reset-mfa", help="Emergency disable TOTP-MFA for a Hub user")
    p_mfa.add_argument("--user", required=True, help="Username (e.g. admin)")

    sub.add_parser("verify-audit", help="Verify SHA-256 hash-chained audit log integrity")

    args = parser.parse_args(argv)
    state_path = Path(args.state_file)

    if args.command == "reset-mfa":
        return cmd_reset_mfa(state_path, args.user)
    if args.command == "verify-audit":
        return cmd_verify_audit(state_path)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
