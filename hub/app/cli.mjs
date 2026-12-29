#!/usr/bin/env node
/**
 * VardNet Hub Emergency CLI (`vardnet-cli`, Node.js 24)
 * Usage:
 *   docker exec wg-hub vardnet-cli reset-mfa --user admin
 *   docker exec wg-hub vardnet-cli verify-audit
 */
import fs from "node:fs";
import path from "node:path";
import { AuditLogManager } from "./security_ops.mjs";
import { StateStore } from "./storage.mjs";
import { generateKeypair, generatePsk } from "./wg_manager.mjs";

export function runCli(argv = process.argv.slice(2)) {
  let stateFile = process.env.STATE_FILE || "/data/state.json";
  const args = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--state-file" && argv[i + 1]) {
      stateFile = argv[++i];
    } else {
      args.push(argv[i]);
    }
  }
  const cmd = args[0];
  if (cmd === "reset-mfa") {
    const uIdx = args.indexOf("--user");
    const username = uIdx !== -1 ? args[uIdx + 1] : null;
    if (!username) {
      console.error("Usage: vardnet-cli reset-mfa --user <username>");
      return 1;
    }
    if (!fs.existsSync(stateFile)) {
      console.error(`ERROR: State file not found: ${stateFile}`);
      return 1;
    }
    const store = new StateStore(stateFile, generateKeypair, generatePsk);
    const res = store.disableUserMfa(username);
    const audit = new AuditLogManager(path.join(path.dirname(stateFile), "audit.jsonl"), process.env.HA_NODE_ID || "hub-1");
    audit.append({ actor: "docker-cli", action: "CLI_MFA_EMERGENCY_RESET", target: username, severity: "critical", detail: { state_file: stateFile } });
    console.log(`OK: TOTP-MFA and recovery codes reset for user '${res.username}'. Revision bumped to ${store.snapshot().revision}.`);
    return 0;
  }
  if (cmd === "verify-audit") {
    const audit = new AuditLogManager(path.join(path.dirname(stateFile), "audit.jsonl"), process.env.HA_NODE_ID || "hub-1");
    const res = audit.verifyChain();
    console.log(JSON.stringify(res, null, 2));
    return res.valid ? 0 : 2;
  }
  console.error("Usage: vardnet-cli [--state-file PATH] <reset-mfa --user USER | verify-audit>");
  return 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exit(runCli());
}
