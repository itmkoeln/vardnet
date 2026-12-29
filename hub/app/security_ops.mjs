import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { cidrContainsIp } from "./ip_utils.mjs";
import { hashPassword, safeEqual, verifyPassword } from "./sso_manager.mjs";

// =============================================================================
// 1. TOTP-MFA (RFC 6238) + 8 PBKDF2-Hashed One-Time Recovery Codes
// =============================================================================
const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = String(str || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret(numBytes = 20) {
  return base32Encode(crypto.randomBytes(numBytes));
}

export function totpCode(secret, forTime = null, step = 30, digits = 6) {
  const key = base32Decode(secret);
  const ts = forTime === null ? Math.floor(Date.now() / 1000) : Math.floor(forTime);
  const counter = BigInt(Math.floor(ts / step));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter, 0);
  const digest = crypto.createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const codeInt =
    (((digest[offset] & 0x7f) << 24) |
      ((digest[offset + 1] & 0xff) << 16) |
      ((digest[offset + 2] & 0xff) << 8) |
      (digest[offset + 3] & 0xff)) %
    10 ** digits;
  return String(codeInt).padStart(digits, "0");
}

export function verifyTotp(secret, code, { window = 1, step = 30, digits = 6, forTime = null } = {}) {
  const clean = String(code || "").replace(/\D/g, "");
  if (clean.length !== digits) return false;
  const ts = forTime === null ? Math.floor(Date.now() / 1000) : Math.floor(forTime);
  for (let d = -window; d <= window; d++) {
    const expected = totpCode(secret, ts + d * step, step, digits);
    if (safeEqual(clean, expected)) return true;
  }
  return false;
}

export function buildOtpAuthUri(username, secret, issuer = "VardNet") {
  const label = encodeURIComponent(`${issuer}:${username}`);
  const iss = encodeURIComponent(issuer);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${iss}&algorithm=SHA1&digits=6&period=30`;
}

export function generateRecoveryCodes(count = 8) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const plain = [];
  const hashed = [];
  for (let i = 0; i < count; i++) {
    let raw = "";
    const rnd = crypto.randomBytes(12);
    for (let j = 0; j < 12; j++) raw += alphabet[rnd[j] % alphabet.length];
    const formatted = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
    plain.push(formatted);
    hashed.push(hashPassword(formatted));
  }
  return { plain, hashed };
}

export function consumeRecoveryCode(code, storedHashes = []) {
  const norm = String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (norm.length !== 12) return { ok: false, remaining: [...storedHashes] };
  const formatted = `${norm.slice(0, 4)}-${norm.slice(4, 8)}-${norm.slice(8, 12)}`;
  for (let i = 0; i < storedHashes.length; i++) {
    if (verifyPassword(formatted, storedHashes[i])) {
      return { ok: true, remaining: [...storedHashes.slice(0, i), ...storedHashes.slice(i + 1)] };
    }
  }
  return { ok: false, remaining: [...storedHashes] };
}

// =============================================================================
// 2. Tamper-Evident SHA-256 Hash-Chained Change Audit Log + Configurable Retention
// =============================================================================
export const GENESIS_HASH = "0".repeat(64);
const SENSITIVE_KEY_RE = /(password|secret|private_key|preshared_key|signing_key|token|passphrase|mfa_secret|recovery_hashes)/i;

function canonicalJson(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

function redactValue(key, val) {
  if (SENSITIVE_KEY_RE.test(String(key))) return val ? "[REDACTED]" : "";
  return val;
}

/**
 * Computes structured before/after diffs for Change Audit Log (`settings_changed`),
 * automatically redacting sensitive keys (passwords, private keys, PSKs, tokens).
 */
export function diffSettings(before = {}, after = {}) {
  const diff = {};
  const b = before && typeof before === "object" ? before : {};
  const a = after && typeof after === "object" ? after : {};
  const keys = new Set([...Object.keys(b), ...Object.keys(a)]);
  for (const k of keys) {
    if (["updated_at", "revision", "created_at"].includes(k)) continue;
    const oldVal = b[k];
    const newVal = a[k];
    if (canonicalJson(oldVal === undefined ? null : oldVal) === canonicalJson(newVal === undefined ? null : newVal)) continue;
    diff[k] = {
      from: redactValue(k, oldVal === undefined ? null : oldVal),
      to: redactValue(k, newVal === undefined ? null : newVal),
    };
  }
  return diff;
}

export class AuditLogManager {
  constructor(logPath, nodeId = "hub-1", { retentionDays = 90, maxEntries = 5000 } = {}) {
    this.logPath = String(logPath);
    this.retentionPath = path.join(path.dirname(this.logPath), "audit-retention.json");
    this.nodeId = nodeId;
    fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
    this._retention = { retention_days: Number(retentionDays) || 90, max_entries: Number(maxEntries) || 5000 };
    this._loadRetention();
  }

  _loadRetention() {
    if (!fs.existsSync(this.retentionPath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.retentionPath, "utf8"));
      if (parsed && typeof parsed === "object") {
        if (parsed.retention_days !== undefined) this._retention.retention_days = Math.max(0, Math.min(Number(parsed.retention_days) || 0, 3650));
        if (parsed.max_entries !== undefined) this._retention.max_entries = Math.max(0, Math.min(Number(parsed.max_entries) || 0, 100000));
      }
    } catch {
      // ignore corrupt retention config
    }
  }

  getRetention() {
    return { ...this._retention };
  }

  setRetention({ retention_days, max_entries, actor = "admin" } = {}) {
    const before = this.getRetention();
    if (retention_days !== undefined) this._retention.retention_days = Math.max(0, Math.min(Number(retention_days) || 0, 3650));
    if (max_entries !== undefined) this._retention.max_entries = Math.max(0, Math.min(Number(max_entries) || 0, 100000));
    fs.mkdirSync(path.dirname(this.retentionPath), { recursive: true });
    fs.writeFileSync(this.retentionPath, JSON.stringify(this._retention, null, 2), "utf8");
    const pruned = this.applyRetention({ actor });
    const changed = diffSettings(before, this._retention);
    if (Object.keys(changed).length) {
      this.append({
        actor,
        category: "config",
        action: "AUDIT_RETENTION_UPDATED",
        target: "audit-log",
        severity: "info",
        settings_changed: changed,
        detail: { pruned_entries: pruned.pruned },
      });
    }
    return { retention: this.getRetention(), pruned: pruned.pruned, remaining: pruned.remaining };
  }

  static computeHash(body) {
    return crypto.createHash("sha256").update(canonicalJson(body), "utf8").digest("hex");
  }

  _readAll() {
    if (!fs.existsSync(this.logPath)) return [];
    const lines = fs.readFileSync(this.logPath, "utf8").split(/\r?\n/);
    const out = [];
    for (const ln of lines) {
      const s = ln.trim();
      if (!s) continue;
      try {
        out.push(JSON.parse(s));
      } catch {
        out.push({ _corrupt_line: s });
      }
    }
    return out;
  }

  /**
   * Applies configured retention policy (retention_days & max_entries) and cleanly
   * re-anchors the SHA-256 hash chain if entries were pruned so tamper-evidence stays intact.
   */
  applyRetention({ retentionDays = null, maxEntries = null, nowMs = Date.now(), actor = "system" } = {}) {
    const days = retentionDays !== null ? Math.max(0, Number(retentionDays) || 0) : this._retention.retention_days;
    const cap = maxEntries !== null ? Math.max(0, Number(maxEntries) || 0) : this._retention.max_entries;
    const all = this._readAll().filter((e) => !e._corrupt_line);
    if (!all.length) return { pruned: 0, remaining: 0 };

    let kept = all;
    if (days > 0) {
      const cutoff = nowMs - days * 86400 * 1000;
      kept = kept.filter((e) => {
        const t = Date.parse(e.ts || "");
        return Number.isNaN(t) || t >= cutoff;
      });
    }
    if (cap > 0 && kept.length > cap) {
      kept = kept.slice(kept.length - cap);
    }
    const prunedCount = all.length - kept.length;
    if (prunedCount <= 0) return { pruned: 0, remaining: all.length };

    // Re-anchor hash chain cleanly from GENESIS_HASH starting with a retention checkpoint
    const checkpointBody = {
      seq: 1,
      ts: new Date(nowMs).toISOString(),
      node_id: this.nodeId,
      actor: String(actor || "system"),
      category: "security",
      action: "AUDIT_RETENTION_PRUNED",
      target: "audit-log",
      severity: "info",
      settings_changed: { pruned_entries: { from: all.length, to: kept.length + 1 } },
      detail: { retention_days: days, max_entries: cap, pruned_count: prunedCount },
      prev_hash: GENESIS_HASH,
    };
    const rebuilt = [{ ...checkpointBody, entry_hash: AuditLogManager.computeHash(checkpointBody) }];
    let prevHash = rebuilt[0].entry_hash;
    let seq = 2;
    for (const old of kept) {
      const { entry_hash: _oldHash, ...rest } = old;
      const body = { ...rest, seq, prev_hash: prevHash };
      const nextHash = AuditLogManager.computeHash(body);
      rebuilt.push({ ...body, entry_hash: nextHash });
      prevHash = nextHash;
      seq++;
    }
    fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
    fs.writeFileSync(this.logPath, `${rebuilt.map(canonicalJson).join("\n")}\n`, "utf8");
    return { pruned: prunedCount, remaining: rebuilt.length };
  }

  append({ actor = "system", action, target = "", severity = "info", category = null, settings_changed = null, detail = {}, ts = null }) {
    const existing = this._readAll();
    const last = existing.length ? existing[existing.length - 1] : null;
    const prevHash = last && last.entry_hash ? String(last.entry_hash) : GENESIS_HASH;
    const nextSeq = last && last.seq ? Number(last.seq) + 1 : 1;
    const sev = ["info", "warn", "critical"].includes(severity) ? severity : "info";
    const inferredCat = category || (
      /METRIC|SPEED/i.test(action) ? "metric" :
      /FAILOVER|HA_ROLE|SELFHEAL|REROUTE/i.test(action) ? "failover" :
      /ROUTE|DIRECT|WG_/i.test(action) ? "routing" :
      /AUTH|MFA|BACKUP|AUDIT|SSO/i.test(action) ? "security" :
      "config"
    );
    const body = {
      seq: nextSeq,
      ts: ts || new Date().toISOString(),
      node_id: this.nodeId,
      actor: String(actor || "system"),
      category: inferredCat,
      action: String(action),
      target: String(target || ""),
      severity: sev,
      settings_changed: settings_changed && Object.keys(settings_changed).length ? settings_changed : {},
      detail: detail || {},
      prev_hash: prevHash,
    };
    const entry = { ...body, entry_hash: AuditLogManager.computeHash(body) };
    fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
    fs.appendFileSync(this.logPath, `${canonicalJson(entry)}\n`, "utf8");
    // Enforce max_entries cap periodically when exceeded by >10%
    if (this._retention.max_entries > 0 && nextSeq > Math.ceil(this._retention.max_entries * 1.1)) {
      this.applyRetention({ actor: "audit-retention" });
    }
    return entry;
  }

  listEntries({ limit = 100, severity = null, action = null, category = null, actor = null, search = null } = {}) {
    let entries = this._readAll().filter((e) => !e._corrupt_line);
    if (severity) entries = entries.filter((e) => e.severity === severity);
    if (category && category !== "all") entries = entries.filter((e) => (e.category || "config") === category);
    if (actor) {
      const qa = String(actor).toLowerCase();
      entries = entries.filter((e) => String(e.actor || "").toLowerCase().includes(qa));
    }
    if (action) {
      const q = String(action).toLowerCase();
      entries = entries.filter((e) => String(e.action || "").toLowerCase().includes(q));
    }
    if (search) {
      const qs = String(search).toLowerCase();
      entries = entries.filter((e) => canonicalJson(e).toLowerCase().includes(qs));
    }
    entries.reverse();
    return entries.slice(0, Math.max(1, Math.min(Number(limit) || 100, 1000)));
  }

  verifyChain() {
    const entries = this._readAll();
    if (!entries.length) {
      return { valid: true, total_entries: 0, first_broken_seq: null, head_hash: GENESIS_HASH, error: null };
    }
    let expectedPrev = GENESIS_HASH;
    let expectedSeq = 1;
    let headHash = GENESIS_HASH;
    for (const entry of entries) {
      if (entry._corrupt_line) {
        return {
          valid: false,
          total_entries: entries.length,
          first_broken_seq: expectedSeq,
          head_hash: headHash,
          error: `Corrupt JSON line at seq #${expectedSeq}`,
        };
      }
      if (entry.seq !== expectedSeq || entry.prev_hash !== expectedPrev) {
        return {
          valid: false,
          total_entries: entries.length,
          first_broken_seq: entry.seq || expectedSeq,
          head_hash: headHash,
          error: `Chain break at seq #${entry.seq}`,
        };
      }
      const { entry_hash: storedHash, ...body } = entry;
      const recomputed = AuditLogManager.computeHash(body);
      if (!safeEqual(storedHash, recomputed)) {
        return {
          valid: false,
          total_entries: entries.length,
          first_broken_seq: entry.seq,
          head_hash: headHash,
          error: `Tampered payload hash at seq #${entry.seq}`,
        };
      }
      expectedPrev = recomputed;
      headHash = recomputed;
      expectedSeq++;
    }
    return { valid: true, total_entries: entries.length, first_broken_seq: null, head_hash: headHash, error: null };
  }

  exportJsonl() {
    return fs.existsSync(this.logPath) ? fs.readFileSync(this.logPath, "utf8") : "";
  }
}

// =============================================================================
// 3. Encrypted Backups ONLY (Native Node.js 24 AES-256-GCM + PBKDF2-HMAC-SHA256)
// =============================================================================
export const BACKUP_FORMAT = "vardnet-encrypted-backup-v1";
const BACKUP_AAD = Buffer.from("vardnet-encrypted-backup-v1", "utf8");
const BACKUP_KDF_ITERATIONS = 200000;

export function encryptBackupBundle(bundle, passphrase, version = "2026.12.0.0") {
  const pw = String(passphrase || "");
  if (pw.length < 12) throw new Error("Backup passphrase must be at least 12 characters long.");
  const salt = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(pw, salt, BACKUP_KDF_ITERATIONS, 32, "sha256");
  const plaintext = Buffer.from(canonicalJson(bundle), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(BACKUP_AAD);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    format: BACKUP_FORMAT,
    cipher: "AES-256-GCM",
    kdf: "PBKDF2-HMAC-SHA256",
    iterations: BACKUP_KDF_ITERATIONS,
    version,
    created_at: new Date().toISOString(),
    salt_b64: salt.toString("base64"),
    nonce_b64: nonce.toString("base64"),
    ciphertext_b64: ct.toString("base64"),
    tag_b64: tag.toString("base64"),
  };
}

export function decryptBackupBundle(envelope, passphrase) {
  if (!envelope || typeof envelope !== "object" || envelope.format !== BACKUP_FORMAT) {
    throw new Error("Unsupported backup format. Only AES-256-GCM encrypted VardNet backups are accepted.");
  }
  const pw = String(passphrase || "");
  if (!pw) throw new Error("Backup passphrase is required.");
  const rawIter = Number(envelope.iterations || BACKUP_KDF_ITERATIONS);
  if (!Number.isInteger(rawIter) || rawIter < 100000 || rawIter > 600000) {
    throw new Error("Invalid backup KDF iterations (allowed range: 100000-600000).");
  }
  try {
    const salt = Buffer.from(envelope.salt_b64, "base64");
    const nonce = Buffer.from(envelope.nonce_b64, "base64");
    const ct = Buffer.from(envelope.ciphertext_b64, "base64");
    const tag = Buffer.from(envelope.tag_b64, "base64");
    const key = crypto.pbkdf2Sync(pw, salt, rawIter, 32, "sha256");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(BACKUP_AAD);
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return JSON.parse(pt.toString("utf8"));
  } catch {
    throw new Error("Backup decryption failed: invalid passphrase or tampered backup file.");
  }
}

// =============================================================================
// 4. Prometheus /metrics Guard & Exposition + Webhook Alerting (Node 24 fetch)
// =============================================================================
export const SUPPORTED_WEBHOOK_PROVIDERS = ["discord", "slack", "telegram", "gotify", "generic"];
export const SUPPORTED_ALERT_EVENTS = ["failover", "quorum", "auth", "rotation", "mfa", "backup", "test"];

export function verifyMetricsAccess(authHeader, clientIp, expectedToken, allowlistCidrs = []) {
  if (!expectedToken) return { ok: false, reason: "Metrics token not configured." };
  const hdr = String(authHeader || "").trim();
  if (!hdr.toLowerCase().startsWith("bearer ")) return { ok: false, reason: "Missing Bearer token." };
  const provided = hdr.slice(7).trim();
  if (!safeEqual(provided, expectedToken)) return { ok: false, reason: "Invalid Bearer token." };
  const cidrs = (allowlistCidrs || []).map((c) => String(c || "").trim()).filter(Boolean);
  if (cidrs.length) {
    const ipRaw = String(clientIp || "").split(",")[0].trim().replace(/^::ffff:/, "");
    const allowed = cidrs.some((c) => {
      try {
        return cidrContainsIp(c, ipRaw);
      } catch {
        return false;
      }
    });
    if (!allowed) return { ok: false, reason: `Client IP ${ipRaw} blocked by metrics allowlist.` };
  }
  return { ok: true, reason: "ok" };
}

export function computeKeyAgeDays(isoTs) {
  if (!isoTs) return 0;
  const ms = Date.parse(isoTs);
  if (Number.isNaN(ms)) return 0;
  return Math.max(0, Math.round(((Date.now() - ms) / 86400000) * 100) / 100);
}

const promEsc = (v) => String(v ?? "").replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, " ");

export function renderPrometheusMetrics({ snap, haStatus, telemetry, auditHealth, speedtests = [], version = "2026.12.0.0" }) {
  const nodeId = promEsc(haStatus.node_id || "hub-1");
  const lines = [
    "# HELP vardnet_build_info VardNet Hub build metadata (Node.js 24).",
    "# TYPE vardnet_build_info gauge",
    `vardnet_build_info{node="${nodeId}",version="${promEsc(version)}",runtime="nodejs24"} 1`,
    "# HELP vardnet_hub_is_active 1 if this Hub node is actively routing wg0.",
    "# TYPE vardnet_hub_is_active gauge",
    `vardnet_hub_is_active{node="${nodeId}"} ${haStatus.is_active ? 1 : 0}`,
    "# HELP vardnet_ha_has_quorum 1 if cluster majority quorum is satisfied.",
    "# TYPE vardnet_ha_has_quorum gauge",
    `vardnet_ha_has_quorum{node="${nodeId}"} ${haStatus.has_quorum !== false ? 1 : 0}`,
    "# HELP vardnet_ha_cluster_size Total configured HA Hub nodes.",
    "# TYPE vardnet_ha_cluster_size gauge",
    `vardnet_ha_cluster_size{node="${nodeId}"} ${Number(haStatus.cluster_size || 1)}`,
    "# HELP vardnet_ha_reachable_nodes Reachable HA Hub nodes including self.",
    "# TYPE vardnet_ha_reachable_nodes gauge",
    `vardnet_ha_reachable_nodes{node="${nodeId}"} ${Number(haStatus.reachable_nodes || 1)}`,
  ];

  const spokes = snap.spokes || [];
  let onlineSpokes = 0;
  lines.push("# HELP vardnet_spoke_online 1 if Spoke handshake is active on this Hub.", "# TYPE vardnet_spoke_online gauge");
  lines.push("# HELP vardnet_spoke_rx_bytes Total received bytes from Spoke.", "# TYPE vardnet_spoke_rx_bytes counter");
  lines.push("# HELP vardnet_spoke_tx_bytes Total transmitted bytes to Spoke.", "# TYPE vardnet_spoke_tx_bytes counter");
  lines.push("# HELP vardnet_spoke_key_age_days Age of Spoke WireGuard PSK/keys in days.", "# TYPE vardnet_spoke_key_age_days gauge");

  for (const sp of spokes) {
    const t = (telemetry || {})[sp.public_key] || {};
    const isOn = t.status === "online" ? 1 : 0;
    onlineSpokes += isOn;
    const sn = promEsc(sp.name || sp.id);
    const sid = promEsc(sp.id);
    lines.push(`vardnet_spoke_online{node="${nodeId}",spoke="${sn}",spoke_id="${sid}"} ${isOn}`);
    lines.push(`vardnet_spoke_rx_bytes{node="${nodeId}",spoke="${sn}",spoke_id="${sid}"} ${Number(t.rx_bytes || 0)}`);
    lines.push(`vardnet_spoke_tx_bytes{node="${nodeId}",spoke="${sn}",spoke_id="${sid}"} ${Number(t.tx_bytes || 0)}`);
    lines.push(`vardnet_spoke_key_age_days{node="${nodeId}",spoke="${sn}",spoke_id="${sid}"} ${computeKeyAgeDays(sp.keys_rotated_at || sp.created_at)}`);
  }

  lines.push(`vardnet_spokes_total{node="${nodeId}"} ${spokes.length}`);
  lines.push(`vardnet_spokes_online{node="${nodeId}"} ${onlineSpokes}`);

  const clients = snap.roaming_clients || [];
  const onlineClients = clients.filter((c) => ((telemetry || {})[c.public_key] || {}).status === "online").length;
  lines.push(`vardnet_roaming_clients_total{node="${nodeId}"} ${clients.length}`);
  lines.push(`vardnet_roaming_clients_online{node="${nodeId}"} ${onlineClients}`);
  lines.push(`vardnet_audit_entries_total{node="${nodeId}"} ${Number(auditHealth?.total_entries || 0)}`);
  lines.push(`vardnet_audit_chain_valid{node="${nodeId}"} ${auditHealth?.valid !== false ? 1 : 0}`);

  for (const st of speedtests || []) {
    if (!st.ok) continue;
    const tt = promEsc(st.target_type || "unknown");
    const tn = promEsc(st.target_name || st.target_id || "unknown");
    if (st.download_mbps != null) lines.push(`vardnet_speedtest_download_mbps{node="${nodeId}",target_type="${tt}",target="${tn}"} ${st.download_mbps}`);
    if (st.upload_mbps != null) lines.push(`vardnet_speedtest_upload_mbps{node="${nodeId}",target_type="${tt}",target="${tn}"} ${st.upload_mbps}`);
    if (st.rtt_ms != null) lines.push(`vardnet_speedtest_rtt_ms{node="${nodeId}",target_type="${tt}",target="${tn}"} ${st.rtt_ms}`);
    if (st.jitter_ms != null) lines.push(`vardnet_speedtest_jitter_ms{node="${nodeId}",target_type="${tt}",target="${tn}"} ${st.jitter_ms}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatWebhookPayload(webhook, { eventType, title, message, severity = "info", nodeId = "hub-1", metadata = {} }) {
  const provider = String(webhook.provider || "generic").toLowerCase();
  const url = String(webhook.url || "").trim();
  const headers = { "Content-Type": "application/json", "User-Agent": "VardNet-Node24/2026.12" };
  const sevUp = severity.toUpperCase();
  const ts = new Date().toISOString();

  if (provider === "discord") {
    const color = severity === "critical" ? 0xe63946 : severity === "warn" ? 0xf59e0b : 0x06b6d4;
    return {
      url,
      headers,
      payload: {
        username: `VardNet (${nodeId})`,
        embeds: [{ title: `[${sevUp}] ${title}`, description: message, color, timestamp: ts }],
      },
    };
  }
  if (provider === "slack") {
    return { url, headers, payload: { text: `*[VardNet · ${nodeId} · ${sevUp}] ${title}*\n${message}\n\`event=${eventType}\`` } };
  }
  if (provider === "telegram") {
    const tgUrl = url || (webhook.bot_token ? `https://api.telegram.org/bot${webhook.bot_token}/sendMessage` : "");
    return { url: tgUrl, headers, payload: { chat_id: webhook.chat_id || "", text: `[VardNet | ${nodeId} | ${sevUp}] ${title}\n${message}` } };
  }
  if (provider === "gotify") {
    if (webhook.app_token) headers["X-Gotify-Key"] = webhook.app_token;
    return { url, headers, payload: { title: `[VardNet · ${nodeId}] ${title}`, message, priority: severity === "critical" ? 8 : 5 } };
  }
  return { url, headers, payload: { source: "vardnet", node_id: nodeId, event: eventType, severity, title, message, timestamp: ts, metadata } };
}

const ALWAYS_BLOCKED_CIDRS = [
  "127.0.0.0/8",
  "169.254.0.0/16",
  "0.0.0.0/8",
  "::1/128",
  "fe80::/10",
];
const PRIVATE_CIDRS = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "fc00::/7",
];

function ipBlockedByList(ip, list) {
  const clean = String(ip || "").replace(/^::ffff:/i, "");
  return list.some((c) => {
    try { return cidrContainsIp(c, clean); } catch { return false; }
  });
}

/**
 * SSRF Guard for outbound webhooks:
 * - Always requires https:// (unless allowPrivate=true & explicit internal http)
 * - Always blocks loopback (127.0.0.0/8, ::1) & link-local/cloud-metadata (169.254.0.0/16, fe80::/10)
 * - Blocks private RFC1918/ULA ranges unless WEBHOOK_ALLOW_PRIVATE_NETS=true
 */
export async function validateWebhookUrl(rawUrl, { allowPrivate = String(process.env.WEBHOOK_ALLOW_PRIVATE_NETS || "false").toLowerCase() === "true", resolveDns = true } = {}) {
  let u;
  try { u = new URL(String(rawUrl || "").trim()); } catch { return { ok: false, error: "Invalid webhook URL." }; }
  if (u.protocol !== "https:" && !(allowPrivate && u.protocol === "http:")) {
    return { ok: false, error: "Webhook URL must use HTTPS." };
  }
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost")) {
    return { ok: false, error: "Loopback webhook target blocked (SSRF guard)." };
  }
  const ips = [];
  if (net.isIP(host)) {
    ips.push(host);
  } else if (resolveDns) {
    try {
      const addrs = await dns.lookup(host, { all: true });
      for (const a of addrs) ips.push(a.address);
    } catch {
      return { ok: false, error: `DNS resolution failed for webhook host '${host}'.` };
    }
  }
  for (const ip of ips) {
    if (ipBlockedByList(ip, ALWAYS_BLOCKED_CIDRS)) {
      return { ok: false, error: `Webhook target IP ${ip} is loopback/link-local/metadata (blocked by SSRF guard).` };
    }
    if (!allowPrivate && ipBlockedByList(ip, PRIVATE_CIDRS)) {
      return { ok: false, error: `Webhook target IP ${ip} is in a private network (set WEBHOOK_ALLOW_PRIVATE_NETS=true to allow self-hosted targets).` };
    }
  }
  return { ok: true, url: u.toString() };
}

export async function sendWebhookAlert(webhook, opts) {
  const { url, headers, payload } = formatWebhookPayload(webhook, opts);
  if (!url) return { id: webhook.id, ok: false, error: "Webhook URL is empty." };
  const ssrf = await validateWebhookUrl(url);
  if (!ssrf.ok) {
    return { id: webhook.id, name: webhook.name, provider: webhook.provider, ok: false, error: ssrf.error };
  }
  try {
    const resp = await fetch(ssrf.url, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    const text = await resp.text();
    return {
      id: webhook.id,
      name: webhook.name,
      provider: webhook.provider,
      ok: resp.ok,
      status_code: resp.status,
      error: resp.ok ? null : text.slice(0, 160),
    };
  } catch (err) {
    return { id: webhook.id, name: webhook.name, provider: webhook.provider, ok: false, error: String(err?.message || err) };
  }
}

// =============================================================================
// 6. Configurable Sliding-Window Auth Rate-Limiter (Login & Setup Brute-Force Protection)
// =============================================================================
export class AuthRateLimiter {
  constructor({ maxAttempts = 10, windowMs = 15 * 60 * 1000 } = {}) {
    this.maxAttempts = Math.max(1, Number(maxAttempts) || 10);
    this.windowMs = Math.max(1000, Number(windowMs) || 15 * 60 * 1000);
    this._buckets = new Map();
  }

  _prune(key, now = Date.now()) {
    const arr = (this._buckets.get(key) || []).filter((t) => now - t < this.windowMs);
    if (arr.length) this._buckets.set(key, arr);
    else this._buckets.delete(key);
    return arr;
  }

  check(key, now = Date.now()) {
    const arr = this._prune(key, now);
    if (arr.length >= this.maxAttempts) {
      const retryAfterSec = Math.max(1, Math.ceil((arr[0] + this.windowMs - now) / 1000));
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    return { allowed: true, remaining: this.maxAttempts - arr.length, retryAfterSec: 0 };
  }

  recordFailure(key, now = Date.now()) {
    const arr = this._prune(key, now);
    arr.push(now);
    this._buckets.set(key, arr);
    return this.check(key, now);
  }

  reset(key) {
    this._buckets.delete(key);
  }
}
