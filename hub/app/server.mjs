import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildHubExpansionArtifacts, buildSpokeExpansionArtifacts } from "./deploy_generator.mjs";
import { DnsManager } from "./dns_manager.mjs";
import { FirewallManager, evaluatePacket, renderIptablesPlan } from "./firewall_manager.mjs";
import { FrrManager } from "./frr_manager.mjs";
import { GatewayManager } from "./gateway_manager.mjs";
import { HAManager } from "./ha_manager.mjs";
import { HUB_EDITABLE_ENV_KEYS, InstallAndEnvManager } from "./install_env.mjs";
import { cidrContainsIp, classifyCidr } from "./ip_utils.mjs";
import { IpsecS2sManager, renderVendorExport } from "./ipsec_s2s_manager.mjs";
import { OidcManager, OIDC_PRESETS } from "./oidc_manager.mjs";
import { getUserOwnedProfiles, readInterfaceAndDropCounters, runPacketCapture } from "./packet_monitor.mjs";
import { PqcKemDaemon } from "./pqc_kem_daemon.mjs";
import { applyPqcSettings, getCurrentPqcConfig, installCustomCert, issueCertbotCert } from "./pqc_manager.mjs";
import { ALL_PROTOCOLS, MultiProtocolManager } from "./protocols_manager.mjs";
import { PskRotationManager } from "./psk_rotation_manager.mjs";
import { QosTrafficManager } from "./qos_traffic_manager.mjs";
import { RegressionCheckManager, UpdateCheckManager } from "./regression_update_manager.mjs";
import {
  AuditLogManager,
  AuthRateLimiter,
  buildOtpAuthUri,
  computeKeyAgeDays,
  consumeRecoveryCode,
  decryptBackupBundle,
  diffSettings,
  encryptBackupBundle,
  generateRecoveryCodes,
  generateTotpSecret,
  renderPrometheusMetrics,
  sendWebhookAlert,
  validateWebhookUrl,
  verifyMetricsAccess,
  verifyTotp,
} from "./security_ops.mjs";
import { SpeedtestManager, verifySpeedtestSignature } from "./speedtest_manager.mjs";
import {
  SSOTokenManager,
  deriveSpokeSsoKey,
  hashPassword,
  hashPasswordAsync,
  loadOrCreateSessionSecret,
  safeEqual,
  signSessionCookie,
  verifyCsrfRequest,
  verifyPassword,
  verifyPasswordAsync,
  verifySessionCookie,
} from "./sso_manager.mjs";
import { StateStore } from "./storage.mjs";
import { HubTCPObfuscationServer } from "./tcp_relay.mjs";
import { computeSpokeToSpokePath, runKernelRouteGet, runLiveTcpdump, runTracePing } from "./traffic_tracer.mjs";
import {
  WireGuardManager,
  computeLinkMetric,
  electSpokeFailoverWinners,
  generateKeypair,
  generatePsk,
  isClientExpired,
  spokesCanCommunicate,
} from "./wg_manager.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATIC_DIR = path.join(__dirname, "static");
const DATA_PATH = process.env.STATE_FILE || "/data/state.json";
const DATA_DIR = path.dirname(DATA_PATH);
const WG_CONFIG_DIR = process.env.WG_CONFIG_DIR || "/etc/wireguard";
export const CURRENT_VERSION = "2026.37.0.0";

const envMgr = new InstallAndEnvManager(DATA_DIR, HUB_EDITABLE_ENV_KEYS, "hub");
let ADMIN_USER = process.env.ADMIN_USER || "admin";
let ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "ChangeMePQC2026!";
const SESSION_SECRET = loadOrCreateSessionSecret(DATA_DIR);
const SESSION_COOKIE = "wg_pqc_session";
const SESSION_MAX_AGE = 60 * 60 * 12;

const store = new StateStore(DATA_PATH, generateKeypair, generatePsk);
const wgMgr = new WireGuardManager(WG_CONFIG_DIR);
const gwMgr = new GatewayManager(path.join(DATA_DIR, "gateways"));
const protoMgr = new MultiProtocolManager(path.join(DATA_DIR, "protocols"), path.join(DATA_DIR, "logs"));
const dnsMgr = new DnsManager(path.join(DATA_DIR, "dns"), path.join(DATA_DIR, "logs"));
const fwMgr = new FirewallManager();
const ipsecS2sMgr = new IpsecS2sManager();
const oidcMgr = new OidcManager();
const frrMgr = new FrrManager(path.join(DATA_DIR, "frr"));
const qosMgr = new QosTrafficManager({
  historyPath: path.join(DATA_DIR, "traffic-ts.jsonl"),
  getStateFn: () => store.snapshot(),
  getTelemetryFn: () => wgMgr.getPeerTelemetry(store.getHub().interface),
});
const ssoMgr = new SSOTokenManager();
const tcpRelay = new HubTCPObfuscationServer();
const auditMgr = new AuditLogManager(path.join(DATA_DIR, "audit.jsonl"), process.env.HA_NODE_ID || "hub-1");
const regressionMgr = new RegressionCheckManager(path.join(DATA_DIR, "regression-last.json"));
const pqcKemDaemon = new PqcKemDaemon({
  identityDir: path.join(DATA_DIR, "pqc-kem-identity"),
  nodeId: process.env.HA_NODE_ID || "hub-1",
  onRekeyFn: (ev) => {
    auditEvent({
      actor: "pqc-kem-daemon",
      category: "security",
      action: "PQC_MLKEM1024_WG_REKEY",
      target: `${ev.peer_id} (${ev.iface})`,
      severity: "info",
      detail: { psk_fingerprint: ev.psk_fingerprint, direction: ev.direction },
    });
  },
});
const pskRotator = new PskRotationManager({
  storePath: path.join(DATA_DIR, "psk-rotation-meta.json"),
  getStateFn: () => store.snapshot(),
  rotateSpokeFn: (sid, opts) => store.rotateSpokeKeys(sid, opts),
  pushSpokeBundleFn: (sid, bundle, delayMs) => pushConfigToSpoke(sid, bundle, delayMs),
  renderSpokeBundleFn: (snap, sid) => wgMgr.renderSpokeBundle(snap, sid),
  generatePskFn: generatePsk,
  syncWireguardFn: () => syncWireguard(),
  canRunFn: () => haMgr.isConfigLeader && haMgr.canWrite(),
  onRotatedFn: (ev) => {
    auditEvent({
      actor: ev.actor,
      category: "security",
      action: "AUTO_PQC_PSK_ROTATED",
      target: `${ev.rotated_count}/${ev.total_spokes} Spokes`,
      severity: "info",
      detail: { rotated_count: ev.rotated_count, results: ev.results },
      alertEvent: "rotation",
      alertTitle: `Auto PQC PSK Rotated (${ev.rotated_count} Spoke(s))`,
    });
  },
});
const updateMgr = new UpdateCheckManager({
  storePath: path.join(DATA_DIR, "update-check.json"),
  currentVersion: CURRENT_VERSION,
  onUpdateFoundFn: (st) => {
    auditEvent({
      actor: "github-update-checker",
      category: "security",
      action: "UPDATE_AVAILABLE",
      target: `v${st.latest_version}`,
      severity: "info",
      detail: { current_version: st.current_version, latest_version: st.latest_version, release_url: st.release_url },
      alertEvent: "update",
      alertTitle: `VardNet Update Available: v${st.latest_version}`,
    });
  },
});
const authLimiter = new AuthRateLimiter({
  maxAttempts: Number(process.env.AUTH_RATE_LIMIT_MAX || "10"),
  windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MIN || "15") * 60 * 1000,
});

let QRCode = null;
try {
  QRCode = (await import("qrcode")).default;
} catch {
  QRCode = null;
}

async function makeQrSvg(text) {
  if (!QRCode) return "";
  try {
    return await QRCode.toString(text, { type: "svg", margin: 2, color: { dark: "#0b1220", light: "#ffffff" } });
  } catch {
    return "";
  }
}

function getLocalOnlineSpokes() {
  const hub = store.getHub();
  const tel = wgMgr.getPeerTelemetry(hub.interface);
  const out = {};
  for (const s of store.listSpokes()) {
    const t = tel[s.public_key];
    if (t && t.status === "online" && t.latest_handshake > 0) out[s.id] = t.latest_handshake;
  }
  return out;
}

function onlineSpokeIdsClusterwide() {
  const online = new Set(Object.keys(getLocalOnlineSpokes()));
  for (const sid of Object.keys(haMgr.getRemoteSpokeTransitMap())) online.add(sid);
  return online;
}

let _prevTransitBySpoke = {};
let _prevFailoverWinners = {};

function syncWireguard(activate = null) {
  const snap = store.snapshot();
  const [prevV4, prevV6] = store.getManagedRoutes();
  const shouldActivate = activate === null ? haMgr.isActive : activate;
  const transitMap = haMgr.getRemoteSpokeTransitMap();
  const winners = electSpokeFailoverWinners(snap, onlineSpokeIdsClusterwide());

  // Audit automatic Self-Healing Hub Reroutes (wg-ha transit changes)
  const spokeNameMap = Object.fromEntries((snap.spokes || []).map((s) => [s.id, s.name]));
  const allTransitSids = new Set([...Object.keys(_prevTransitBySpoke), ...Object.keys(transitMap)]);
  for (const sid of allTransitSids) {
    const prevHub = _prevTransitBySpoke[sid] || haMgr.nodeId;
    const nextHub = transitMap[sid]?.node_id || haMgr.nodeId;
    if (prevHub !== nextHub) {
      auditEvent({
        actor: "ha-selfhealing",
        category: "routing",
        action: "HA_SELFHEALING_REROUTE",
        target: spokeNameMap[sid] || sid,
        severity: "warn",
        settings_changed: { via_hub: { from: prevHub, to: nextHub } },
        detail: { spoke_id: sid, transit_ip_v4: transitMap[sid]?.wg_ip_v4 || null },
        alertEvent: "failover",
        alertTitle: `Self-Healing Reroute: ${spokeNameMap[sid] || sid} (${prevHub} -> ${nextHub})`,
      });
    }
  }
  _prevTransitBySpoke = Object.fromEntries(Object.entries(transitMap).map(([k, v]) => [k, v.node_id]));

  // Audit automatic Spoke A/B Failover Winner switches
  const allGroups = new Set([...Object.keys(_prevFailoverWinners), ...Object.keys(winners)]);
  for (const grp of allGroups) {
    const prevW = _prevFailoverWinners[grp] || null;
    const nextW = winners[grp] || null;
    if (prevW && nextW && prevW !== nextW) {
      auditEvent({
        actor: "spoke-failover-watchdog",
        category: "failover",
        action: "SPOKE_FAILOVER_AUTO_SWITCH",
        target: grp,
        severity: "warn",
        settings_changed: { active_spoke: { from: spokeNameMap[prevW] || prevW, to: spokeNameMap[nextW] || nextW } },
        detail: { group: grp, from_spoke_id: prevW, to_spoke_id: nextW },
        alertEvent: "failover",
        alertTitle: `Spoke A/B Failover (${grp}): ${spokeNameMap[prevW] || prevW} -> ${spokeNameMap[nextW] || nextW}`,
      });
    }
  }
  _prevFailoverWinners = { ...winners };

  const [actV4, actV6] = wgMgr.applyState(snap, prevV4, prevV6, {
    activateInterface: shouldActivate,
    remoteTransitMap: transitMap,
    activeFailoverWinners: winners,
  });
  store.setManagedRoutes(actV4, actV6);
  gwMgr.applyGateways(snap, shouldActivate, haMgr.status());
  protoMgr.applyAll(snap, shouldActivate);
  dnsMgr.apply(snap, shouldActivate, readSpokeLanCache());
  fwMgr.applyFirewall(snap, shouldActivate);
  ipsecS2sMgr.applyS2s(snap, shouldActivate);
  qosMgr.applyQos(snap, shouldActivate);
  frrMgr.apply(snap, shouldActivate);
}

function fireWebhooksBg(eventType, title, message, severity = "info", metadata = {}) {
  const mon = store.getMonitoring();
  const hooks = (mon.webhooks || []).filter((h) => h.enabled !== false && (h.events || []).includes(eventType));
  for (const h of hooks) {
    sendWebhookAlert(h, { eventType, title, message, severity, nodeId: haMgr.nodeId, metadata }).catch(() => {});
  }
}

function auditEvent({ actor, action, target = "", severity = "info", category = null, settings_changed = null, detail = {}, alertEvent = null, alertTitle = null }) {
  const entry = auditMgr.append({ actor, action, target, severity, category, settings_changed, detail });
  if (alertEvent) {
    fireWebhooksBg(alertEvent, alertTitle || action, target ? `${actor} -> ${action} (${target})` : `${actor} -> ${action}`, severity, { ...detail, settings_changed });
  }
  return entry;
}

const haMgr = new HAManager({
  getStateFn: () => store.snapshot(),
  applySyncFn: (inc) => { if (store.replaceFromSync(inc)) syncWireguard(); },
  onRoleChangeFn: (active) => {
    syncWireguard(active);
    auditEvent({
      actor: "ha-selfhealing",
      category: "failover",
      action: "HA_ROLE_CHANGED",
      target: haMgr.nodeId,
      severity: "warn",
      settings_changed: { ha_role_active: { from: !active, to: active } },
      detail: { is_active: active },
      alertEvent: "failover",
      alertTitle: `Hub ${haMgr.nodeId} -> ${active ? "ACTIVE" : "STANDBY"}`,
    });
  },
  getOnlineSpokesFn: getLocalOnlineSpokes,
  onTransitChangeFn: () => syncWireguard(),
  onPeerStateChangeFn: ({ peer_id, reachable, prev_reachable, error }) => {
    auditEvent({
      actor: "ha-selfhealing",
      category: "failover",
      action: reachable ? "HA_PEER_RECOVERED" : "HA_PEER_FAILOVER_LOST",
      target: peer_id,
      severity: reachable ? "info" : "warn",
      settings_changed: { peer_reachable: { from: prev_reachable, to: reachable } },
      detail: error ? { error } : {},
      alertEvent: "failover",
      alertTitle: `HA Peer ${peer_id}: ${reachable ? "RECOVERED" : "UNREACHABLE"}`,
    });
  },
});

const speedtestMgr = new SpeedtestManager({
  historyPath: path.join(DATA_DIR, "speedtests.jsonl"),
  getStateFn: () => store.snapshot(),
  getHaStatusFn: () => haMgr.status(),
  onMetricChangeFn: (ev) => {
    auditEvent({
      actor: "speedtest-metric-engine",
      category: "metric",
      action: "SPEED_METRIC_CHANGED",
      target: `${ev.target_type}:${ev.target_name}`,
      severity: "info",
      settings_changed: {
        routing_metric: { from: ev.prev_metric, to: ev.new_metric },
        download_mbps: { from: ev.prev_download_mbps, to: ev.download_mbps },
        upload_mbps: { from: ev.prev_upload_mbps, to: ev.upload_mbps },
        rtt_ms: { from: ev.prev_rtt_ms, to: ev.rtt_ms },
      },
      detail: { trigger: ev.trigger, target_type: ev.target_type, target_id: ev.target_id },
    });
  },
  nodeId: haMgr.nodeId,
});

function parseCookies(req) {
  const hdr = req.headers.cookie || "";
  const out = {};
  for (const part of hdr.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function setSessionCookie(res, user, role, req = null) {
  const tok = signSessionCookie(SESSION_SECRET, { user, role });
  const isHttps = String(req?.headers?.["x-forwarded-proto"] || "").toLowerCase() === "https";
  const secureFlag = isHttps ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(tok)}; HttpOnly; Path=/; SameSite=Lax${secureFlag}; Max-Age=${SESSION_MAX_AGE}`);
}

function getClientIp(req) {
  return String(req.headers["x-real-ip"] || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
}

function getSession(req) {
  const tok = parseCookies(req)[SESSION_COOKIE];
  if (!tok) return null;
  try {
    const d = verifySessionCookie(SESSION_SECRET, tok, SESSION_MAX_AGE);
    return { user: String(d.user || ADMIN_USER), role: String(d.role || "admin") };
  } catch {
    return null;
  }
}

async function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > maxBytes) {
      throw Object.assign(new Error(`Request body exceeds ${maxBytes} bytes limit.`), { status: 413 });
    }
    chunks.push(c);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": String(body.length) });
  res.end(body);
}

function sendText(res, status, text, contentType = "text/plain; charset=utf-8", filename = null) {
  const body = Buffer.from(String(text), "utf8");
  const hdrs = { "Content-Type": contentType, "Content-Length": String(body.length) };
  if (filename) {
    const safeName = String(filename).replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 128) || "download.txt";
    hdrs["Content-Disposition"] = `attachment; filename="${safeName}"`;
  }
  res.writeHead(status, hdrs);
  res.end(body);
}

function sanitizedSso() {
  const sso = store.getSso();
  return {
    enabled: sso.enabled !== false,
    allow_hub_sso: sso.allow_hub_sso !== false,
    allow_spoke_sso: sso.allow_spoke_sso !== false,
    token_ttl_sec: sso.token_ttl_sec || 60,
    key_fingerprint: crypto.createHash("sha256").update(sso.signing_key || "").digest("hex").slice(0, 12),
    hub_webui_urls: sso.hub_webui_urls || {},
    users: (sso.users || []).map((u) => ({
      id: u.id,
      username: u.username,
      role: u.role,
      enabled: u.enabled !== false,
      mfa_enabled: Boolean(u.mfa_enabled),
      recovery_codes_remaining: (u.mfa_recovery_hashes || []).length,
      created_at: u.created_at,
    })),
  };
}

function sanitizedMonitoring(isAdmin) {
  const mon = store.getMonitoring();
  const tok = String(mon.metrics_token || "");
  return {
    metrics_enabled: mon.metrics_enabled !== false,
    metrics_token: isAdmin ? tok : tok.length > 10 ? `${tok.slice(0, 6)}...${tok.slice(-4)}` : "***",
    metrics_allowlist: mon.metrics_allowlist || [],
    key_rotation_reminder_days: Number(mon.key_rotation_reminder_days ?? 90),
    webhooks: (mon.webhooks || []).map((h) => ({
      id: h.id, name: h.name, provider: h.provider, url: h.url || "", chat_id: h.chat_id || "",
      has_secret: Boolean(h.bot_token || h.app_token), events: h.events || [], enabled: h.enabled !== false, created_at: h.created_at,
    })),
  };
}

function pushConfigToSpoke(spokeId, bundleOverride = null, applyDelayMs = 0) {
  const snap = store.snapshot();
  const spoke = snap.spokes.find((s) => s.id === spokeId);
  if (!spoke) return Promise.resolve({ spoke_id: spokeId, ok: false, error: "Spoke not found" });
  const signingKey = snap.sso?.signing_key || "";
  if (!signingKey) return Promise.resolve({ spoke_id: spokeId, ok: false, error: "Signing key missing" });
  const spokeKey = deriveSpokeSsoKey(signingKey, spoke.id);
  const bundle = bundleOverride ? { ...bundleOverride } : wgMgr.renderSpokeBundle(snap, spoke.id);
  if (applyDelayMs > 0) bundle.apply_delay_ms = applyDelayMs;
  const bodyBytes = Buffer.from(JSON.stringify(bundle), "utf8");
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = crypto.createHmac("sha256", spokeKey).update(Buffer.concat([Buffer.from(`${ts}.`), bodyBytes])).digest("hex");
  return new Promise((resolve) => {
    const req = https.request(
      {
        hostname: spoke.tunnel_ip_v4,
        port: 8444,
        path: "/api/internal/config-push",
        method: "POST",
        rejectUnauthorized: false,
        timeout: 4000,
        headers: { "Content-Type": "application/json", "Content-Length": String(bodyBytes.length), "X-VardNet-Timestamp": ts, "X-VardNet-Signature": sig },
      },
      (res) => {
        let txt = "";
        res.on("data", (c) => (txt += c.toString("utf8")));
        res.on("end", () => resolve({ spoke_id: spokeId, spoke_name: spoke.name, ok: res.statusCode === 200, error: res.statusCode === 200 ? null : `HTTP ${res.statusCode}: ${txt.slice(0, 120)}` }));
      }
    );
    req.on("error", (err) => resolve({ spoke_id: spokeId, spoke_name: spoke.name, ok: false, error: String(err.message || err) }));
    req.write(bodyBytes);
    req.end();
  });
}

const SPOKE_LAN_CACHE_FILE = path.join(DATA_DIR, "spoke-lan-cache.json");
function readSpokeLanCache() {
  try { return fs.existsSync(SPOKE_LAN_CACHE_FILE) ? JSON.parse(fs.readFileSync(SPOKE_LAN_CACHE_FILE, "utf8")) : {}; }
  catch { return {}; }
}
function writeSpokeLanCache(spokeId, payload) {
  const cache = readSpokeLanCache();
  cache[spokeId] = { ...payload, cached_at: new Date().toISOString() };
  fs.writeFileSync(SPOKE_LAN_CACHE_FILE, JSON.stringify(cache, null, 2), "utf8");
}

function runHubPingProbe(targetIp, count = 2, timeoutSec = 1) {
  return new Promise((resolve) => {
    const ip = String(targetIp || "").trim();
    if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) {
      return resolve({ ok: false, target: ip, rtt_ms: null, loss_pct: 100, error: "Invalid IP" });
    }
    const args = ip.includes(":") ? ["-6", "-c", String(count), "-W", String(timeoutSec), ip] : ["-c", String(count), "-W", String(timeoutSec), ip];
    execFile("ping", args, { timeout: (count * timeoutSec + 3) * 1000 }, (err, stdout, stderr) => {
      const out = String(stdout || "");
      const lossMatch = out.match(/(\d+(?:\.\d+)?)%\s+packet loss/i);
      const lossPct = lossMatch ? Number(lossMatch[1]) : err ? 100 : 0;
      const rttMatch = out.match(/(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev)?\s*=\s*[\d.]+\/([\d.]+)\//i) || out.match(/time=([\d.]+)\s*ms/i);
      const rttMs = rttMatch ? Math.round(Number(rttMatch[1]) * 100) / 100 : null;
      const ok = !err && lossPct < 100;
      resolve({ ok, target: ip, rtt_ms: rttMs, loss_pct: lossPct, error: ok ? null : String(stderr || "").trim() || "Unreachable over wg0" });
    });
  });
}

function callSpokeInternal(spoke, { method = "GET", reqPath, scope = "", bodyObj = null, timeoutMs = 15000 }) {
  const signingKey = store.getSso()?.signing_key || "";
  if (!signingKey) return Promise.resolve({ ok: false, status: 503, error: "SSO signing key missing" });
  const spokeKey = deriveSpokeSsoKey(signingKey, spoke.id);
  const ts = String(Math.floor(Date.now() / 1000));
  const bodyBytes = bodyObj !== null ? Buffer.from(JSON.stringify(bodyObj), "utf8") : null;
  const hmac = crypto.createHmac("sha256", spokeKey);
  if (bodyBytes !== null) hmac.update(Buffer.concat([Buffer.from(`${ts}.`), bodyBytes]));
  else hmac.update(`${ts}.${scope}`);
  const sig = hmac.digest("hex");
  const headers = { "X-VardNet-Timestamp": ts, "X-VardNet-Signature": sig };
  if (bodyBytes !== null) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = String(bodyBytes.length);
  }
  return new Promise((resolve) => {
    const req = https.request(
      { hostname: spoke.tunnel_ip_v4, port: 8444, path: reqPath, method, rejectUnauthorized: false, timeout: timeoutMs, headers },
      (res) => {
        let txt = "";
        res.on("data", (c) => (txt += c.toString("utf8")));
        res.on("end", () => {
          try {
            const data = txt ? JSON.parse(txt) : {};
            resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, data, error: res.statusCode >= 400 ? data.detail || `HTTP ${res.statusCode}` : null });
          } catch {
            resolve({ ok: false, status: res.statusCode, error: txt.slice(0, 160) });
          }
        });
      }
    );
    req.on("timeout", () => { req.destroy(); resolve({ ok: false, status: 504, error: "Spoke wg0 request timed out" }); });
    req.on("error", (err) => resolve({ ok: false, status: 502, error: String(err.message || err) }));
    if (bodyBytes !== null) req.write(bodyBytes);
    req.end();
  });
}

function serveStatic(res, filePath) {
  if (!fs.existsSync(filePath)) return sendText(res, 404, "Not found");
  const ext = path.extname(filePath);
  const types = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png" };
  const buf = fs.readFileSync(filePath);
  res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream", "Content-Length": String(buf.length) });
  res.end(buf);
}

async function handleRequest(req, res) {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const p = url.pathname;
  const m = req.method || "GET";

  try {
    // Public endpoints
    if (m === "GET" && p === "/healthz") {
      return sendJson(res, 200, { ok: true, app: "vardnet-hub", runtime: `node-${process.version}`, version: CURRENT_VERSION, node_id: haMgr.nodeId, active: haMgr.isActive, has_quorum: haMgr.canWrite(), setup_required: envMgr.isSetupRequired() });
    }
    if (m === "GET" && p === "/") return serveStatic(res, path.join(STATIC_DIR, "index.html"));
    if (m === "GET" && p.startsWith("/static/")) {
      const rel = path.normalize(p.slice(8)).replace(/^(\.\.[/\\])+/, "");
      const resolved = path.resolve(STATIC_DIR, rel);
      if (!resolved.startsWith(path.resolve(STATIC_DIR) + path.sep)) return sendText(res, 403, "Forbidden");
      return serveStatic(res, resolved);
    }

    // Prometheus /metrics (Bearer token + optional IP allowlist)
    if (m === "GET" && p === "/metrics") {
      const mon = store.getMonitoring();
      if (mon.metrics_enabled === false) return sendJson(res, 404, { detail: "Prometheus metrics disabled." });
      const clientIp = req.headers["x-real-ip"] || req.headers["x-forwarded-for"] || req.socket.remoteAddress || "";
      const v = verifyMetricsAccess(req.headers.authorization, clientIp, mon.metrics_token, mon.metrics_allowlist);
      if (!v.ok) return sendJson(res, 403, { detail: v.reason });
      const snap = store.snapshot();
      const body = renderPrometheusMetrics({
        snap,
        haStatus: haMgr.status(),
        telemetry: wgMgr.getPeerTelemetry(snap.hub.interface),
        auditHealth: auditMgr.verifyChain(),
        speedtests: Object.values(speedtestMgr.latestByTarget()),
        version: CURRENT_VERSION,
      });
      return sendText(res, 200, body, "text/plain; version=0.0.4; charset=utf-8");
    }

    // Internal HA sync & Speedtest endpoints (restricted to wg-ha / loopback peers)
    if (m === "POST" && p === "/api/ha/sync") {
      const clientIp = getClientIp(req).replace(/^::ffff:/i, "");
      const allowedHaNets = ["127.0.0.0/8", "::1/128", "10.250.0.0/24", "fd10:250::/64"];
      const ipOk = allowedHaNets.some((c) => { try { return cidrContainsIp(c, clientIp); } catch { return false; } });
      if (!ipOk) return sendJson(res, 403, { detail: "HA sync is restricted to wg-ha mesh peers." });
      const body = await readJsonBody(req);
      return sendJson(res, 200, haMgr.handleIncomingSync(body, req.headers["x-ha-token"] || ""));
    }
    if (p.startsWith("/api/internal/speedtest/")) {
      const ts = req.headers["x-vardnet-timestamp"] || "";
      const sig = req.headers["x-vardnet-signature"] || "";
      const key = store.getSso().signing_key || "";
      if (m === "GET" && p === "/api/internal/speedtest/ping") {
        const v = verifySpeedtestSignature(key, ts, sig, "ping");
        if (!v.ok) return sendJson(res, 403, { detail: v.reason });
        return sendJson(res, 200, { pong: true, node_id: haMgr.nodeId, ts: Date.now() / 1000 });
      }
      if (m === "GET" && p === "/api/internal/speedtest/download") {
        const mb = Math.max(1, Math.min(Number(url.searchParams.get("size_mb") || 4), 32));
        const v = verifySpeedtestSignature(key, ts, sig, `download:${mb}`);
        if (!v.ok) return sendJson(res, 403, { detail: v.reason });
        const total = mb * 1024 * 1024;
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(total) });
        const chunk = Buffer.alloc(65536, 0xa5);
        for (let i = 0; i < mb * 16; i++) res.write(chunk);
        return res.end();
      }
      if (m === "POST" && p === "/api/internal/speedtest/upload") {
        const v = verifySpeedtestSignature(key, ts, sig, "upload");
        if (!v.ok) return sendJson(res, 403, { detail: v.reason });
        const t0 = performance.now();
        let total = 0;
        for await (const c of req) total += c.length;
        return sendJson(res, 200, { ok: true, received_bytes: total, elapsed_ms: Math.round((performance.now() - t0) * 100) / 100 });
      }
    }

    // One-Time Client Share Link (unauthenticated, burns private key on first open)
    const shareMatch = p.match(/^\/api\/share\/client\/([^/]+)$/);
    if (m === "GET" && shareMatch) {
      const cli = store.consumeClientShareToken(shareMatch[1]);
      if (!cli) return sendJson(res, 404, { detail: "Share link expired or already consumed." });
      const cfgs = wgMgr.renderRoamingClientConfigs(store.snapshot(), cli);
      return sendText(res, 200, cfgs.profiles[0].wg_conf, "text/plain; charset=utf-8", `${cli.name}.conf`);
    }

    // Auth & Setup
    if (m === "GET" && p === "/api/auth/me") {
      const pqc = getCurrentPqcConfig();
      const tls = { protocol: req.headers["x-tls-protocol"] || "direct", cipher: req.headers["x-tls-cipher"] || "", kem_group: req.headers["x-tls-curve"] || "", pqc_mode: pqc.mode, cert_algo: pqc.cert_algo, configured_groups: pqc.configured_groups };
      const sess = getSession(req);
      const oidcCfg = store.getOidc();
      return sendJson(res, 200, {
        authenticated: Boolean(sess),
        setup_required: envMgr.isSetupRequired(),
        user: sess?.user || null,
        role: sess?.role || null,
        oidc_enabled: Boolean(oidcCfg.enabled && oidcCfg.issuer_url && oidcCfg.client_id),
        oidc_provider_name: oidcCfg.provider_name || "SSO (OIDC)",
        tls,
      });
    }
    if (m === "POST" && p === "/api/setup/complete") {
      const clientIp = getClientIp(req);
      const rl = authLimiter.check(clientIp);
      if (!rl.allowed) {
        res.setHeader("Retry-After", String(rl.retryAfterSec));
        auditEvent({ actor: clientIp, category: "security", action: "AUTH_RATE_LIMITED", target: "setup", severity: "warn", alertEvent: "auth", alertTitle: `Setup Rate-Limited: ${clientIp}` });
        return sendJson(res, 429, { detail: `Too many failed attempts. Try again in ${rl.retryAfterSec}s.` });
      }
      const body = await readJsonBody(req);
      const nextPass = String(body.password || "");
      if (nextPass.length < 12) {
        return sendJson(res, 400, { detail: "Admin password must be at least 12 characters long." });
      }
      try {
        envMgr.verifyAndBurnInstallKey(body.install_key);
      } catch (e) {
        authLimiter.recordFailure(clientIp);
        throw Object.assign(e, { status: 403 });
      }
      authLimiter.reset(clientIp);
      ADMIN_USER = String(body.username || "admin").trim();
      ADMIN_PASSWORD = nextPass;
      envMgr.updateEnvValues({ ADMIN_USER, ADMIN_PASSWORD });
      const snap = store.snapshot();
      const pwHash = await hashPasswordAsync(ADMIN_PASSWORD);
      const existing = snap.sso.users.find((u) => u.username === ADMIN_USER);
      if (existing) existing.password_hash = pwHash;
      else snap.sso.users.push({ id: "usr-admin", username: ADMIN_USER, role: "admin", password_hash: pwHash, enabled: true, mfa_enabled: false, mfa_recovery_hashes: [], created_at: new Date().toISOString() });
      store.replaceFromSync({ ...snap, revision: snap.revision + 1 });
      if (body.public_endpoint || body.base_domain) store.updateHub({ public_endpoint: body.public_endpoint || undefined, base_domain: body.base_domain || undefined });
      if (body.client_isolation !== undefined) store.updateRoamingDefaults({ client_isolation: Boolean(body.client_isolation) });
      setSessionCookie(res, ADMIN_USER, "admin", req);
      return sendJson(res, 200, { ok: true, user: ADMIN_USER, role: "admin" });
    }
    if (m === "POST" && p === "/api/auth/login") {
      if (envMgr.isSetupRequired()) {
        return sendJson(res, 403, { detail: "Initial setup required. Complete One-Time Install Key setup first." });
      }
      const clientIp = getClientIp(req);
      const rl = authLimiter.check(clientIp);
      if (!rl.allowed) {
        res.setHeader("Retry-After", String(rl.retryAfterSec));
        auditEvent({ actor: clientIp, category: "security", action: "AUTH_RATE_LIMITED", target: "hub-webui", severity: "warn", alertEvent: "auth", alertTitle: `Login Rate-Limited: ${clientIp}` });
        return sendJson(res, 429, { detail: `Too many failed login attempts. Try again in ${rl.retryAfterSec}s.` });
      }
      const body = await readJsonBody(req);
      const sso = store.getSso();
      const users = sso.users || [];
      let matched = null;
      for (const u of users) {
        if (u.enabled !== false && safeEqual(body.username, u.username) && await verifyPasswordAsync(body.password, u.password_hash)) {
          matched = u;
          break;
        }
      }
      if (!matched && users.length === 0 && safeEqual(body.username, ADMIN_USER) && safeEqual(body.password, ADMIN_PASSWORD)) {
        matched = { username: ADMIN_USER, role: "admin", mfa_enabled: false };
      }
      if (!matched) {
        authLimiter.recordFailure(clientIp);
        auditEvent({ actor: body.username || "unknown", action: "AUTH_LOGIN_FAILED", target: "hub-webui", severity: "warn", detail: { ip: clientIp }, alertEvent: "auth", alertTitle: "Failed Hub Login" });
        return sendJson(res, 401, { detail: "Invalid credentials." });
      }
      if (matched.mfa_enabled && matched.mfa_secret) {
        const totp = String(body.totp_code || "").trim();
        const rec = String(body.recovery_code || "").trim();
        if (!totp && !rec) return sendJson(res, 200, { ok: false, mfa_required: true, user: matched.username });
        let ok = false;
        if (totp && verifyTotp(matched.mfa_secret, totp)) ok = true;
        else if (rec) {
          const r = consumeRecoveryCode(rec, matched.mfa_recovery_hashes || []);
          if (r.ok) { ok = true; store.updateUserRecoveryHashes(matched.username, r.remaining); }
        }
        if (!ok) {
          authLimiter.recordFailure(clientIp);
          auditEvent({ actor: matched.username, action: "AUTH_MFA_FAILED", target: matched.username, severity: "warn", detail: { ip: clientIp }, alertEvent: "auth", alertTitle: "Failed MFA Challenge" });
          return sendJson(res, 401, { detail: "Invalid TOTP or Recovery Code." });
        }
      }
      authLimiter.reset(clientIp);
      auditEvent({ actor: matched.username, action: "AUTH_LOGIN_OK", target: "hub-webui", detail: { ip: clientIp } });
      setSessionCookie(res, matched.username, matched.role || "admin", req);
      return sendJson(res, 200, { ok: true, mfa_required: false, user: matched.username, role: matched.role || "admin" });
    }
    if (m === "POST" && p === "/api/auth/logout") {
      res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; Max-Age=0`);
      return sendJson(res, 200, { ok: true });
    }
    if (m === "GET" && p === "/api/auth/sso/callback") {
      const tok = url.searchParams.get("token") || "";
      const payload = ssoMgr.verifyToken(tok, store.getSso().signing_key, haMgr.nodeId, true);
      setSessionCookie(res, payload.sub, payload.role || "admin", req);
      res.writeHead(302, { Location: "/" });
      return res.end();
    }
    if (m === "GET" && p === "/api/auth/oidc/login") {
      const oidcCfg = store.getOidc();
      const proto = req.headers["x-forwarded-proto"] || (req.socket?.encrypted ? "https" : "https");
      const fallbackRedirect = `${proto}://${req.headers.host || "localhost:8443"}/api/auth/oidc/callback`;
      const { auth_url } = await oidcMgr.createAuthRequest(oidcCfg, fallbackRedirect);
      res.writeHead(302, { Location: auth_url });
      return res.end();
    }
    if (m === "GET" && p === "/api/auth/oidc/callback") {
      const oidcCfg = store.getOidc();
      const errParam = url.searchParams.get("error");
      if (errParam) {
        return sendJson(res, 400, { detail: `OIDC provider error: ${errParam} (${url.searchParams.get("error_description") || ""})` });
      }
      const out = await oidcMgr.handleCallback({
        code: url.searchParams.get("code") || "",
        state: url.searchParams.get("state") || "",
        cfg: oidcCfg,
      });
      auditEvent({ actor: out.username, category: "security", action: "OIDC_LOGIN_OK", target: "hub-webui", detail: { role: out.role, email: out.email, sub: out.sub } });
      setSessionCookie(res, out.username, out.role, req);
      res.writeHead(302, { Location: "/" });
      return res.end();
    }
    if (m === "GET" && p === "/api/oidc") {
      requireAdmin();
      const c = store.getOidc();
      return sendJson(res, 200, { ...c, client_secret: "", client_secret_set: Boolean(c.client_secret), presets: OIDC_PRESETS });
    }
    if (m === "PUT" && p === "/api/oidc") {
      requireAdmin();
      const b = await readJsonBody(req);
      const updated = store.updateOidc(b);
      auditEvent({ actor: sess.user, category: "security", action: "OIDC_CONFIG_UPDATED", target: updated.issuer_url || "oidc", detail: { enabled: updated.enabled, preset: updated.provider_preset } });
      return sendJson(res, 200, { ...updated, client_secret: "", client_secret_set: Boolean(updated.client_secret), presets: OIDC_PRESETS });
    }
    if (m === "POST" && p === "/api/oidc/test") {
      requireAdmin();
      const b = await readJsonBody(req);
      const issuer = b.issuer_url || store.getOidc().issuer_url;
      const doc = await oidcMgr.discover(issuer);
      return sendJson(res, 200, {
        ok: true,
        issuer: doc.issuer,
        authorization_endpoint: doc.authorization_endpoint,
        token_endpoint: doc.token_endpoint,
        jwks_uri: doc.jwks_uri,
      });
    }

    // All remaining /api/* routes require valid session + CSRF check on mutations
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { detail: "Not authenticated." });
    const csrf = verifyCsrfRequest(req);
    if (!csrf.ok) return sendJson(res, 403, { detail: csrf.reason });
    const isAdmin = session.role === "admin";
    const isOp = isAdmin || session.role === "operator";
    const requireOp = () => { if (!isOp) throw Object.assign(new Error("Operator role required."), { status: 403 }); };
    const requireAdmin = () => { if (!isAdmin) throw Object.assign(new Error("Admin role required."), { status: 403 }); };
    const requireQuorum = () => { if (!haMgr.canWrite()) throw Object.assign(new Error("Cluster quorum lost (read-only fenced)."), { status: 503 }); };

    // Status & Diagnostics
    if (m === "GET" && p === "/api/status") {
      const snap = store.snapshot();
      const hub = { ...snap.hub }; delete hub.private_key;
      const tel = wgMgr.getPeerTelemetry(hub.interface);
      const spokes = snap.spokes || [];
      const mon = snap.monitoring || {};
      const remDays = Number(mon.key_rotation_reminder_days ?? 90);
      const allLan = spokes.flatMap((s) => s.lan_subnets || []);
      return sendJson(res, 200, {
        hub: { ...hub, version: CURRENT_VERSION, runtime: `node-${process.version}` },
        wireguard: {
          live_mode: wgMgr.liveMode,
          interface_active: wgMgr.interfaceActive,
          last_error: wgMgr.lastError,
          spokes_total: spokes.length,
          spokes_enabled: spokes.filter((s) => s.enabled).length,
          spokes_online: spokes.filter((s) => tel[s.public_key]?.status === "online").length,
          routed_lan_subnets: allLan.length,
          routed_v4: allLan.filter((c) => classifyCidr(c) === "ipv4").length,
          routed_v6_ula: allLan.filter((c) => classifyCidr(c) === "ipv6-ula").length,
          routed_v6_gua: allLan.filter((c) => classifyCidr(c) === "ipv6-gua").length,
        },
        ha: haMgr.status(),
        gateways: gwMgr.status(snap),
        obfs: tcpRelay.status(),
        sso: sanitizedSso(),
        security: {
          audit: auditMgr.verifyChain(),
          key_rotation_reminder_days: remDays,
          overdue_key_rotations: remDays > 0 ? spokes.filter((s) => computeKeyAgeDays(s.keys_rotated_at || s.created_at) >= remDays).length : 0,
          webhooks_enabled: (mon.webhooks || []).filter((h) => h.enabled !== false).length,
          metrics_enabled: mon.metrics_enabled !== false,
        },
        pqc: { ...getCurrentPqcConfig(), negotiated_protocol: req.headers["x-tls-protocol"] || "direct", negotiated_cipher: req.headers["x-tls-cipher"] || "", negotiated_kem: req.headers["x-tls-curve"] || "" },
      });
    }
    if (m === "GET" && p === "/api/diagnostics") return sendJson(res, 200, wgMgr.diagnostics(store.getHub().interface));
    if (m === "GET" && p === "/api/update-check") {
      if (updateMgr.isDue()) return sendJson(res, 200, await updateMgr.checkNow());
      return sendJson(res, 200, updateMgr.getStatus());
    }
    if (m === "POST" && p === "/api/update-check/now") {
      requireOp();
      return sendJson(res, 200, await updateMgr.checkNow());
    }
    if (m === "GET" && p === "/api/regression/status") {
      return sendJson(res, 200, regressionMgr.getLastResult() || { ok: null, ran_at: null, total: 0, passed: 0, failed: 0, checks: [] });
    }
    if (m === "POST" && p === "/api/regression/run") {
      requireOp();
      const resReg = regressionMgr.run({
        state: store.snapshot(),
        haStatus: haMgr.status(),
        pqcConfig: getCurrentPqcConfig(),
        auditChain: auditMgr.verifyChain(),
        dnsMgr,
        frrMgr,
        gwMgr,
      });
      auditEvent({
        actor: session.user,
        category: "security",
        action: "REGRESSION_CHECK_RUN",
        target: haMgr.nodeId,
        severity: resReg.ok ? "info" : "warn",
        detail: { passed: resReg.passed, failed: resReg.failed, total: resReg.total },
      });
      return sendJson(res, 200, resReg);
    }
    if (m === "GET" && p === "/api/env") { requireAdmin(); return sendJson(res, 200, { items: envMgr.listEnvView() }); }
    if (m === "PUT" && p === "/api/env") {
      requireAdmin();
      const b = await readJsonBody(req);
      const applied = envMgr.updateEnvValues(b.values || {});
      const diff = Object.fromEntries(Object.keys(applied).map((k) => [k, { from: "(prev)", to: /(PASS|SECRET|KEY|TOKEN)/i.test(k) ? "[REDACTED]" : applied[k] }]));
      if (Object.keys(diff).length) auditEvent({ actor: session.user, category: "config", action: "RUNTIME_ENV_CHANGED", target: haMgr.nodeId, settings_changed: diff });
      return sendJson(res, 200, { ok: true, applied_keys: Object.keys(applied), items: envMgr.listEnvView() });
    }

    // Hub & PQC & Obfs & HA
    if (m === "PUT" && p === "/api/hub") {
      requireOp(); requireQuorum();
      const before = store.getHub();
      const h = store.updateHub(await readJsonBody(req));
      syncWireguard();
      const changed = diffSettings(before, h);
      if (Object.keys(changed).length) auditEvent({ actor: session.user, category: "config", action: "HUB_SETTINGS_CHANGED", target: haMgr.nodeId, settings_changed: changed });
      delete h.private_key;
      return sendJson(res, 200, h);
    }
    if (m === "PUT" && p === "/api/pqc") {
      requireAdmin();
      const before = getCurrentPqcConfig();
      const b = await readJsonBody(req);
      const after = applyPqcSettings({ mode: b.mode, certAlgo: b.cert_algo });
      auditEvent({ actor: session.user, category: "security", action: "PQC_SETTINGS_CHANGED", target: haMgr.nodeId, settings_changed: diffSettings({ mode: before.mode, cert_algo: before.cert_algo }, { mode: after.mode, cert_algo: after.cert_algo }) });
      return sendJson(res, 200, after);
    }
    if (m === "GET" && p === "/api/pqc/kem-daemon") {
      return sendJson(res, 200, { ...store.getPqcKem(), ...pqcKemDaemon.status() });
    }
    if (m === "PUT" && p === "/api/pqc/kem-daemon") {
      requireAdmin(); requireQuorum();
      const before = store.getPqcKem();
      const after = store.updatePqcKem(await readJsonBody(req));
      const st = await pqcKemDaemon.apply(after);
      const changed = diffSettings(before, after);
      if (Object.keys(changed).length) {
        auditEvent({ actor: session.user, category: "security", action: "PQC_KEM_DAEMON_CHANGED", target: haMgr.nodeId, settings_changed: changed });
      }
      return sendJson(res, 200, { ...after, ...st });
    }
    if (m === "POST" && p === "/api/pqc/kem-daemon/rekey") {
      requireAdmin();
      const cfg = store.getPqcKem();
      if (!cfg.enabled) {
        const selfCheck = pqcKemDaemon.runSelfCheckHandshake();
        return sendJson(res, 200, { ok: true, mode: "self-check-only", self_check: selfCheck, peers: [] });
      }
      return sendJson(res, 200, await pqcKemDaemon.rekeyAllPeers());
    }
    if (m === "GET" && p === "/api/pqc/psk-rotation") {
      return sendJson(res, 200, pskRotator.getStatus());
    }
    if (m === "PUT" && p === "/api/pqc/psk-rotation") {
      requireAdmin(); requireQuorum();
      const before = store.getPskRotation();
      const after = store.updatePskRotation(await readJsonBody(req));
      const changed = diffSettings(before, after);
      if (Object.keys(changed).length) {
        auditEvent({ actor: session.user, category: "security", action: "PSK_ROTATION_POLICY_CHANGED", target: haMgr.nodeId, settings_changed: changed });
      }
      return sendJson(res, 200, pskRotator.getStatus());
    }
    if (m === "POST" && p === "/api/pqc/psk-rotation/run") {
      requireAdmin(); requireQuorum();
      const b = await readJsonBody(req);
      return sendJson(res, 200, await pskRotator.runCycle({ forceAll: b.force_all !== false, actor: session.user }));
    }
    if (m === "POST" && p === "/api/pqc/cert-upload") { requireAdmin(); const b = await readJsonBody(req); return sendJson(res, 200, installCustomCert(b.cert_pem, b.key_pem, b.ca_chain_pem)); }
    if (m === "POST" && p === "/api/pqc/certbot") { requireAdmin(); const b = await readJsonBody(req); return sendJson(res, 200, issueCertbotCert(b.domain, b.email, Boolean(b.staging))); }
    if (m === "GET" && p === "/api/npm/config") {
      const hub = store.getHub();
      const bd = hub.base_domain || "vpn.example.com";
      return sendJson(res, 200, { base_domain: bd, hub_fqdn: `${haMgr.nodeId}.${bd}`, certbot_enabled: true, acme_webroot: "/var/www/certbot", proxy_hosts: [{ fqdn: `${haMgr.nodeId}.${bd}`, target: "wg-hub:8443", scheme: "https" }] });
    }
    if (m === "GET" && p === "/api/obfs") return sendJson(res, 200, tcpRelay.status());
    if (m === "PUT" && p === "/api/obfs") {
      requireOp();
      const b = await readJsonBody(req);
      const out = await tcpRelay.apply({
        enabled: b.enabled,
        port: b.port,
        secret: b.secret,
        mode: b.mode,
        decoy_host: b.decoy_host,
        wgPort: store.getHub().listen_port,
      });
      auditMgr.log({ actor: reqActor(req), action: "obfs.update", category: "security", target: `stealth:${out.port}`, detail: `mode=${out.active_mode} enabled=${out.enabled} decoy=${out.decoy_host}` });
      return sendJson(res, 200, out);
    }
    if (m === "GET" && p === "/api/ha/status") return sendJson(res, 200, haMgr.status());
    if (m === "POST" && p === "/api/ha/promote") { requireAdmin(); return sendJson(res, 200, haMgr.promote()); }
    if (m === "POST" && p === "/api/ha/demote") { requireAdmin(); return sendJson(res, 200, haMgr.demote()); }

    // Spokes CRUD, Push, Config, Key Rotation, Failover A/B, Routing Overview
    if (m === "GET" && p === "/api/spokes") {
      const snap = store.snapshot();
      const tel = wgMgr.getPeerTelemetry(snap.hub.interface);
      return sendJson(res, 200, snap.spokes.map((s) => ({
        ...s,
        private_key: undefined,
        subnet_tags: (s.lan_subnets || []).map((c) => ({ cidr: c, kind: classifyCidr(c) })),
        telemetry: tel[s.public_key] || { status: "offline", rx_bytes: 0, tx_bytes: 0, metric: 999, quality: 0, tier: "OFFLINE" },
      })));
    }
    if (m === "POST" && p === "/api/spokes") {
      requireOp(); requireQuorum();
      const sp = store.createSpoke(await readJsonBody(req));
      syncWireguard();
      auditEvent({ actor: session.user, category: "config", action: "SPOKE_CREATED", target: sp.name, settings_changed: { lan_subnets: { from: null, to: sp.lan_subnets }, tunnel_ip_v4: { from: null, to: sp.tunnel_ip_v4 } } });
      return sendJson(res, 201, sp);
    }
    const spMatch = p.match(/^\/api\/spokes\/([^/]+)$/);
    if (m === "PUT" && spMatch) {
      requireOp(); requireQuorum();
      const before = store.getSpoke(spMatch[1]) || {};
      const sp = store.updateSpoke(spMatch[1], await readJsonBody(req));
      syncWireguard();
      const changed = diffSettings(before, sp);
      if (Object.keys(changed).length) auditEvent({ actor: session.user, category: "config", action: "SPOKE_SETTINGS_CHANGED", target: sp.name, settings_changed: changed });
      return sendJson(res, 200, sp);
    }
    if (m === "DELETE" && spMatch) {
      requireOp(); requireQuorum();
      const prev = store.getSpoke(spMatch[1]);
      if (!store.deleteSpoke(spMatch[1])) return sendJson(res, 404, { detail: "Spoke not found." });
      syncWireguard();
      auditEvent({ actor: session.user, category: "config", action: "SPOKE_DELETED", target: prev?.name || spMatch[1], severity: "warn" });
      return sendJson(res, 200, { ok: true });
    }
    const spCfgMatch = p.match(/^\/api\/spokes\/([^/]+)\/(config|download)$/);
    if (m === "GET" && spCfgMatch) {
      requireOp();
      const snap = store.snapshot();
      if (spCfgMatch[2] === "download") return sendText(res, 200, wgMgr.renderSpokeConfig(snap, spCfgMatch[1]), "text/plain; charset=utf-8", `wg0-${spCfgMatch[1]}.conf`);
      return sendJson(res, 200, wgMgr.renderSpokeBundle(snap, spCfgMatch[1]));
    }
    const spPushMatch = p.match(/^\/api\/spokes\/([^/]+)\/push-config$/);
    if (m === "POST" && spPushMatch) { requireOp(); return sendJson(res, 200, await pushConfigToSpoke(spPushMatch[1])); }

    // Spoke LAN Known MAC Devices & End-to-End Connection Tests (Spoke -> LAN & Hub -> LAN via wg0)
    const spLanMatch = p.match(/^\/api\/spokes\/([^/]+)\/lan\/(devices|discover|test|label)$/);
    if (spLanMatch) {
      const spoke = store.getSpoke(spLanMatch[1]);
      if (!spoke) return sendJson(res, 404, { detail: "Spoke not found." });
      const action = spLanMatch[2];
      if (m === "GET" && action === "devices") {
        const r = await callSpokeInternal(spoke, { method: "GET", reqPath: "/api/internal/lan/devices", scope: "lan:devices", timeoutMs: 5000 });
        if (r.ok) {
          writeSpokeLanCache(spoke.id, r.data);
          return sendJson(res, 200, { ...r.data, spoke_id: spoke.id, spoke_name: spoke.name, cached: false });
        }
        const cached = readSpokeLanCache()[spoke.id];
        return sendJson(res, 200, {
          ok: false,
          cached: true,
          spoke_id: spoke.id,
          spoke_name: spoke.name,
          lan_subnets: spoke.lan_subnets || [],
          devices: cached?.devices || [],
          cached_at: cached?.cached_at || null,
          error: r.error || "Spoke unreachable over wg0",
        });
      }
      if (m === "POST" && action === "discover") {
        requireOp();
        const b = await readJsonBody(req);
        const r = await callSpokeInternal(spoke, { method: "POST", reqPath: "/api/internal/lan/discover", bodyObj: b, timeoutMs: 25000 });
        if (!r.ok) return sendJson(res, 502, { detail: r.error || "Spoke LAN discovery failed." });
        writeSpokeLanCache(spoke.id, r.data);
        auditEvent({ actor: session.user, action: "SPOKE_LAN_DISCOVER", target: spoke.name, details: { discovered: r.data?.discovered_count || 0 } });
        return sendJson(res, 200, { ...r.data, spoke_id: spoke.id, spoke_name: spoke.name });
      }
      if (m === "POST" && action === "test") {
        requireOp();
        const b = await readJsonBody(req);
        const r = await callSpokeInternal(spoke, { method: "POST", reqPath: "/api/internal/lan/test", bodyObj: b, timeoutMs: 25000 });
        if (!r.ok) return sendJson(res, 502, { detail: r.error || "Spoke LAN test failed." });
        if (b.all && Array.isArray(r.data?.results)) {
          for (const item of r.data.results) {
            item.hub_e2e = item.ip ? await runHubPingProbe(item.ip, 2, 1) : { ok: false, rtt_ms: null, error: "No IP" };
          }
          if (Array.isArray(r.data?.devices)) writeSpokeLanCache(spoke.id, { devices: r.data.devices });
        } else if (r.data?.ip) {
          r.data.hub_e2e = await runHubPingProbe(r.data.ip, 2, 1);
        }
        return sendJson(res, 200, { ...r.data, spoke_id: spoke.id, spoke_name: spoke.name });
      }
      if (m === "POST" && action === "label") {
        requireOp();
        const b = await readJsonBody(req);
        const r = await callSpokeInternal(spoke, { method: "POST", reqPath: "/api/internal/lan/label", bodyObj: b, timeoutMs: 5000 });
        if (!r.ok) return sendJson(res, 502, { detail: r.error || "Failed to save MAC label." });
        return sendJson(res, 200, r.data);
      }
    }
    if (m === "POST" && p === "/api/spokes/push-config") {
      requireOp();
      const results = await Promise.all(store.listSpokes().filter((s) => s.enabled).map((s) => pushConfigToSpoke(s.id)));
      return sendJson(res, 200, { ok: true, results });
    }
    if (m === "GET" && p === "/api/keys/status") {
      const snap = store.snapshot();
      const rem = Number(store.getMonitoring().key_rotation_reminder_days ?? 90);
      const rows = (snap.spokes || []).map((s) => {
        const age = computeKeyAgeDays(s.keys_rotated_at || s.created_at);
        return { id: s.id, name: s.name, tunnel_ip_v4: s.tunnel_ip_v4, keys_rotated_at: s.keys_rotated_at || s.created_at, age_days: age, overdue: rem > 0 && age >= rem };
      });
      return sendJson(res, 200, { reminder_days: rem, overdue_count: rows.filter((r) => r.overdue).length, spokes: rows });
    }
    const spRotMatch = p.match(/^\/api\/spokes\/([^/]+)\/rotate-keys$/);
    if (m === "POST" && spRotMatch) {
      requireAdmin(); requireQuorum();
      const b = await readJsonBody(req);
      const newPsk = b.rotate_psk !== false ? generatePsk() : null;
      const newKp = b.rotate_keypair ? generateKeypair() : null;
      let pushRes = null;
      if (b.push_live !== false) {
        const prevSnap = store.snapshot();
        const target = prevSnap.spokes.find((s) => s.id === spRotMatch[1]);
        if (target) {
          if (newPsk) target.preshared_key = newPsk;
          if (newKp) { target.private_key = newKp[0]; target.public_key = newKp[1]; }
          pushRes = await pushConfigToSpoke(spRotMatch[1], wgMgr.renderSpokeBundle(prevSnap, spRotMatch[1]), 500);
        }
      }
      const updated = store.rotateSpokeKeys(spRotMatch[1], { rotatePsk: b.rotate_psk !== false, rotateKeypair: Boolean(b.rotate_keypair), newPsk, newKeypair: newKp });
      syncWireguard();
      auditEvent({ actor: session.user, action: "WG_SPOKE_KEYS_ROTATED", target: updated.name, severity: "warn", alertEvent: "rotation", alertTitle: `Keys Rotated: ${updated.name}` });
      return sendJson(res, 200, { ok: true, spoke_id: updated.id, spoke_name: updated.name, keys_rotated_at: updated.keys_rotated_at, push: pushRes });
    }
    if (m === "POST" && p === "/api/spokes/rotate-all-keys") {
      requireAdmin(); requireQuorum();
      const b = await readJsonBody(req);
      const results = [];
      for (const s of store.listSpokes().filter((x) => x.enabled)) {
        const updated = store.rotateSpokeKeys(s.id, { rotatePsk: b.rotate_psk !== false, rotateKeypair: Boolean(b.rotate_keypair) });
        results.push({ spoke_id: updated.id, spoke_name: updated.name, ok: true });
      }
      syncWireguard();
      return sendJson(res, 200, { ok: true, rotated: results.length, results });
    }
    if (m === "GET" && p === "/api/spoke-failover") {
      const snap = store.snapshot();
      const winners = electSpokeFailoverWinners(snap, onlineSpokeIdsClusterwide());
      return sendJson(res, 200, { winners, pins: snap.spoke_failover_pins || {}, spokes: snap.spokes });
    }
    const sfMatch = p.match(/^\/api\/spoke-failover\/([^/]+)\/switch$/);
    if (m === "POST" && sfMatch) { requireOp(); const b = await readJsonBody(req); store.setSpokeFailoverPin(sfMatch[1], b.spoke_id || null); syncWireguard(); return sendJson(res, 200, { ok: true }); }
    if (m === "GET" && p === "/api/routing-overview") {
      const snap = store.snapshot();
      const tel = wgMgr.getPeerTelemetry(snap.hub.interface);
      const latestSt = speedtestMgr.latestByTarget();
      const ha = haMgr.status();
      const routes = [];

      const metricFor = (targetType, targetId, pubKey = null) => {
        const st = latestSt[`${targetType}:${targetId}`];
        const peerTel = pubKey ? tel[pubKey] : null;
        if (st && st.ok) {
          const m = computeLinkMetric({
            status: "online",
            rttMs: st.rtt_ms,
            rxMbps: st.download_mbps,
            txMbps: st.upload_mbps,
          });
          return {
            metric: m.metric,
            quality: m.quality,
            tier: m.tier,
            speedtest_dl_mbps: st.download_mbps,
            speedtest_ul_mbps: st.upload_mbps,
            speedtest_rtt_ms: st.rtt_ms,
            speedtest_jitter_ms: st.jitter_ms,
            speedtest_ts: st.ts,
          };
        }
        return {
          metric: peerTel?.metric ?? 20,
          quality: peerTel?.quality ?? 100,
          tier: peerTel?.tier ?? "OK",
          speedtest_dl_mbps: null,
          speedtest_ul_mbps: null,
          speedtest_rtt_ms: peerTel?.rtt_ms ?? null,
          speedtest_jitter_ms: null,
          speedtest_ts: null,
        };
      };

      // 1. Hub <-> Hub HA Mesh routes (wg-ha)
      for (const peer of ha.peers || []) {
        const mInfo = metricFor("hub", peer.node_id);
        routes.push({
          source: ha.node_id,
          source_nets: ha.wg_ha_local_v4,
          destination: peer.node_id,
          target_cidr: `${peer.wg_ip_v4}/32`,
          cidr_kind: "ipv4",
          via: `wg-ha (${peer.endpoint || peer.wg_ip_v4})`,
          hop_type: "HUB-HA",
          protocol: "WG-HA MESH",
          status: peer.reachable ? "LIVE" : "OFFLINE",
          ...mInfo,
        });
      }

      // 2. Spoke <-> Spoke Inter-LAN routes over wg0
      for (const a of snap.spokes || []) {
        for (const b of snap.spokes || []) {
          if (!spokesCanCommunicate(a, b)) continue;
          const mInfo = metricFor("spoke", b.id, b.public_key);
          for (const cidr of b.lan_subnets || []) {
            routes.push({
              source: a.name,
              source_nets: (a.lan_subnets || []).join(", "),
              destination: b.name,
              target_cidr: cidr,
              cidr_kind: classifyCidr(cidr),
              via: `wg0 (${ha.node_id})`,
              hop_type: "HUB",
              protocol: "WIREGUARD <-> WIREGUARD",
              status: tel[b.public_key]?.status === "online" ? "LIVE" : "STANDBY",
              ...mInfo,
            });
          }
        }
      }
      return sendJson(res, 200, { ha_mode: ha.ha_mode, total_routes: routes.length, routes });
    }

    // Spoke-to-Spoke Traffic Tracer via Hub (Logical Path + Kernel Route + Hub Probes + Source Spoke E2E TTL Trace + optional live tcpdump)
    if (m === "POST" && p === "/api/trace/spoke-to-spoke") {
      requireOp();
      const b = await readJsonBody(req);
      const snap = store.snapshot();
      const ha = haMgr.status();
      const tel = wgMgr.getPeerTelemetry(snap.hub.interface);
      const transitMap = haMgr.getRemoteSpokeTransitMap();
      const logical = computeSpokeToSpokePath({
        state: snap,
        haStatus: ha,
        telemetry: tel,
        remoteTransitMap: transitMap,
        sourceSpokeId: b.source_spoke_id,
        destSpokeId: b.dest_spoke_id,
        destIp: b.dest_ip || "",
      });

      const srcSpoke = store.getSpoke(b.source_spoke_id);
      const captureOn = Boolean(b.capture_packets);
      const captureIface = logical.path_mode === "CROSS_HUB_HA_TRANSIT" ? "wg-ha" : snap.hub.interface || "wg0";

      const capPromise = captureOn
        ? runLiveTcpdump({
            iface: captureIface,
            hostA: logical.source_spoke.tunnel_ip_v4,
            hostB: logical.target_ip,
            durationSec: Number(b.capture_seconds || 3),
            maxPackets: 25,
          })
        : Promise.resolve(null);

      const [routeToSrc, routeToDst, pingSrc, pingDst, spokeE2e] = await Promise.all([
        runKernelRouteGet(logical.source_spoke.tunnel_ip_v4),
        runKernelRouteGet(logical.target_ip),
        runTracePing(logical.source_spoke.tunnel_ip_v4, 2, 1),
        runTracePing(logical.target_ip, 2, 1),
        callSpokeInternal(srcSpoke, {
          method: "POST",
          reqPath: "/api/internal/trace",
          bodyObj: { target_ip: logical.target_ip, max_hops: 6 },
          timeoutMs: 12000,
        }),
      ]);

      const tcpdump = await capPromise;
      const totalRtt = spokeE2e.ok && spokeE2e.data?.ping?.rtt_ms != null
        ? spokeE2e.data.ping.rtt_ms
        : pingSrc.rtt_ms != null && pingDst.rtt_ms != null
          ? Math.round((pingSrc.rtt_ms + pingDst.rtt_ms) * 100) / 100
          : null;

      return sendJson(res, 200, {
        ok: true,
        traced_at: new Date().toISOString(),
        ...logical,
        total_rtt_ms: totalRtt,
        hub_kernel_routes: { to_source: routeToSrc, to_dest: routeToDst },
        hub_probes: { hub_to_source: pingSrc, hub_to_dest: pingDst },
        spoke_e2e_trace: spokeE2e.ok ? spokeE2e.data : { ok: false, error: spokeE2e.error || "Source Spoke unreachable over wg0" },
        tcpdump,
      });
    }

    // Direct Links
    if (m === "GET" && p === "/api/direct-links") return sendJson(res, 200, store.listDirectLinks());
    if (m === "POST" && p === "/api/direct-links") { requireOp(); requireQuorum(); return sendJson(res, 201, store.createDirectLink(await readJsonBody(req))); }
    const dlMatch = p.match(/^\/api\/direct-links\/([^/]+)$/);
    if (m === "DELETE" && dlMatch) { requireOp(); requireQuorum(); return sendJson(res, 200, { ok: store.deleteDirectLink(dlMatch[1]) }); }

    // Roaming Clients
    if (m === "GET" && p === "/api/roaming/defaults") return sendJson(res, 200, store.getRoamingDefaults());
    if (m === "PUT" && p === "/api/roaming/defaults") { requireOp(); return sendJson(res, 200, store.updateRoamingDefaults(await readJsonBody(req))); }
    if (m === "GET" && p === "/api/clients") {
      const tel = wgMgr.getPeerTelemetry(store.getHub().interface);
      return sendJson(res, 200, store.listRoamingClients().map((c) => ({ ...c, private_key: undefined, expired: isClientExpired(c), telemetry: tel[c.public_key] || { status: "offline", rx_bytes: 0, tx_bytes: 0 } })));
    }
    if (m === "POST" && p === "/api/clients") {
      requireOp(); requireQuorum();
      const cli = store.createRoamingClient(await readJsonBody(req));
      syncWireguard();
      const cfgs = wgMgr.renderRoamingClientConfigs(store.snapshot(), cli);
      for (const prof of cfgs.profiles) prof.qr_svg = await makeQrSvg(prof.wg_conf);
      return sendJson(res, 201, { client: { ...cli, private_key: undefined }, ...cfgs });
    }
    const cliActMatch = p.match(/^\/api\/clients\/([^/]+)(?:\/(configs|confirm-reset|reissue-key|share))?$/);
    if (cliActMatch) {
      const cid = cliActMatch[1];
      const act = cliActMatch[2];
      if (m === "DELETE" && !act) { requireOp(); requireQuorum(); store.deleteRoamingClient(cid); syncWireguard(); return sendJson(res, 200, { ok: true }); }
      if (m === "PUT" && !act) { requireOp(); requireQuorum(); const c = store.updateRoamingClient(cid, await readJsonBody(req)); syncWireguard(); return sendJson(res, 200, c); }
      if (m === "GET" && act === "configs") {
        requireOp();
        const c = store.getRoamingClient(cid);
        if (!c) return sendJson(res, 404, { detail: "Client not found." });
        const cfgs = wgMgr.renderRoamingClientConfigs(store.snapshot(), c);
        for (const prof of cfgs.profiles) prof.qr_svg = await makeQrSvg(prof.wg_conf);
        return sendJson(res, 200, cfgs);
      }
      if (m === "POST" && act === "confirm-reset") { requireOp(); return sendJson(res, 200, { ok: true, client: store.burnRoamingClientPrivateKey(cid) }); }
      if (m === "POST" && act === "reissue-key") { requireOp(); const c = store.reissueRoamingClientKey(cid); syncWireguard(); return sendJson(res, 200, { ok: true, client: { ...c, private_key: undefined } }); }
      if (m === "POST" && act === "share") { requireOp(); const t = store.createClientShareToken(cid); return sendJson(res, 200, { ...t, share_path: `/api/share/client/${t.token}` }); }
    }

    // Gateways (OpenVPN + SoftEther/SSTP)
    if (m === "GET" && p === "/api/gateways") return sendJson(res, 200, gwMgr.status(store.snapshot()));
    if (m === "PUT" && p === "/api/gateways/openvpn") { requireOp(); store.updateOpenvpn(await readJsonBody(req)); syncWireguard(); return sendJson(res, 200, gwMgr.status(store.snapshot()).openvpn); }
    if (m === "POST" && p === "/api/gateways/openvpn/clients") { requireOp(); const b = await readJsonBody(req); return sendJson(res, 201, store.addOpenvpnClient(b.name)); }
    const ovMatch = p.match(/^\/api\/gateways\/openvpn\/clients\/([^/]+)(\/ovpn)?$/);
    if (ovMatch) {
      if (m === "DELETE" && !ovMatch[2]) { requireOp(); return sendJson(res, 200, { ok: store.deleteOpenvpnClient(ovMatch[1]) }); }
      if (m === "GET" && ovMatch[2]) {
        requireOp();
        const snap = store.snapshot();
        const cli = snap.gateways.openvpn.clients.find((c) => c.id === ovMatch[1]);
        if (!cli) return sendJson(res, 404, { detail: "OpenVPN client not found." });
        return sendText(res, 200, gwMgr.renderOvpnClientProfile(snap, cli.name), "text/plain; charset=utf-8", `${cli.name}.ovpn`);
      }
    }
    if (m === "PUT" && p === "/api/gateways/softether") { requireOp(); store.updateSoftether(await readJsonBody(req)); syncWireguard(); return sendJson(res, 200, gwMgr.status(store.snapshot()).softether); }
    if (m === "POST" && p === "/api/gateways/softether/users") { requireOp(); const b = await readJsonBody(req); const u = store.addSoftetherUser(b.username, b.password); syncWireguard(); return sendJson(res, 201, u); }
    const seMatch = p.match(/^\/api\/gateways\/softether\/users\/([^/]+)(?:\/(profile|sstp))?$/);
    if (seMatch) {
      const snap = store.snapshot();
      if (m === "DELETE" && !seMatch[2]) { requireOp(); store.deleteSoftetherUser(seMatch[1]); syncWireguard(); return sendJson(res, 200, { ok: true }); }
      const usr = snap.gateways.softether.users.find((u) => u.id === seMatch[1]);
      if (!usr) return sendJson(res, 404, { detail: "SoftEther user not found." });
      if (m === "GET" && seMatch[2] === "profile") { requireOp(); return sendText(res, 200, gwMgr.renderSoftetherClientGuide(snap, usr.username, usr.password), "text/plain; charset=utf-8", `softether-${usr.username}.txt`); }
      if (m === "GET" && seMatch[2] === "sstp") {
        requireOp();
        const r = gwMgr.renderSstpClientScript(snap, usr.username, url.searchParams.get("fmt") || "windows");
        return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
      }
    }

    // Encrypted Backups ONLY
    if (m === "GET" && p === "/api/config/export") {
      return sendJson(res, 400, { detail: "Plaintext secret export is permanently disabled. Use POST /api/config/export-encrypted (AES-256-GCM)." });
    }
    if (m === "POST" && p === "/api/config/export-encrypted") {
      requireAdmin();
      const b = await readJsonBody(req);
      const snap = store.snapshot();
      snap.pqc = getCurrentPqcConfig();
      snap.app = "vardnet-hub";
      const env = encryptBackupBundle(snap, b.passphrase, CURRENT_VERSION);
      auditEvent({ actor: session.user, action: "BACKUP_ENCRYPTED_EXPORT", target: "state.json", alertEvent: "backup", alertTitle: "Encrypted Backup Exported" });
      return sendJson(res, 200, env);
    }
    if (m === "POST" && p === "/api/config/import-encrypted") {
      requireAdmin(); requireQuorum();
      const b = await readJsonBody(req);
      const bundle = decryptBackupBundle(b.envelope, b.passphrase);
      const r = store.importBundle(bundle, b);
      syncWireguard();
      auditEvent({ actor: session.user, action: "BACKUP_ENCRYPTED_IMPORT", target: "state.json", severity: "critical", alertEvent: "backup", alertTitle: "Encrypted Backup Restored" });
      return sendJson(res, 200, r);
    }

    // SSO, MFA, Audit, Monitoring & Webhooks
    if (m === "GET" && p === "/api/sso/config") return sendJson(res, 200, sanitizedSso());
    if (m === "PUT" && p === "/api/sso/config") { requireAdmin(); store.updateSso(await readJsonBody(req)); return sendJson(res, 200, sanitizedSso()); }
    if (m === "POST" && p === "/api/sso/rotate-key") { requireAdmin(); store.rotateSsoKey(); return sendJson(res, 200, sanitizedSso()); }
    if (m === "POST" && p === "/api/sso/users") { requireAdmin(); const b = await readJsonBody(req); return sendJson(res, 201, store.addSsoUser(b.username, b.password, b.role)); }
    const ssoU = p.match(/^\/api\/sso\/users\/([^/]+)$/);
    if (m === "DELETE" && ssoU) { requireAdmin(); return sendJson(res, 200, { ok: store.deleteSsoUser(ssoU[1]) }); }
    if (m === "POST" && p === "/api/sso/issue") {
      requireOp();
      const b = await readJsonBody(req);
      const sso = store.getSso();
      const key = b.target_type === "spoke" ? deriveSpokeSsoKey(sso.signing_key, b.target_id) : sso.signing_key;
      const tok = ssoMgr.issueToken({ signingKey: key, username: session.user, role: session.role, issuer: haMgr.nodeId, audience: b.target_id, ttlSec: sso.token_ttl_sec });
      const knownBase = (b.target_type === "hub" ? (sso.hub_webui_urls || {})[b.target_id] : store.getSpoke(b.target_id)?.webui_url) || "";
      return sendJson(res, 200, { token: tok, redirect_url: knownBase ? `${knownBase.replace(/\/$/, "")}/api/auth/sso/callback?token=${tok}` : "", ttl_sec: sso.token_ttl_sec || 60 });
    }
    if (m === "GET" && p === "/api/mfa/status") {
      const u = store.getUserByUsername(session.user);
      return sendJson(res, 200, { username: session.user, mfa_enabled: Boolean(u?.mfa_enabled), recovery_codes_remaining: (u?.mfa_recovery_hashes || []).length, pending: Boolean(u?.mfa_pending_secret) });
    }
    if (m === "POST" && p === "/api/mfa/enroll") {
      const secret = generateTotpSecret();
      store.beginUserMfaEnrollment(session.user, secret);
      const uri = buildOtpAuthUri(session.user, secret, `VardNet (${haMgr.nodeId})`);
      return sendJson(res, 200, { username: session.user, secret, otpauth_uri: uri, qr_svg: await makeQrSvg(uri) });
    }
    if (m === "POST" && p === "/api/mfa/verify") {
      const mfaKey = `mfa:${session.user}:${getClientIp(req)}`;
      const rl = authLimiter.check(mfaKey);
      if (!rl.allowed) { res.setHeader("Retry-After", String(rl.retryAfterSec)); return sendJson(res, 429, { detail: `Too many MFA attempts. Retry in ${rl.retryAfterSec}s.` }); }
      const b = await readJsonBody(req);
      const u = store.getUserByUsername(session.user);
      if (!u?.mfa_pending_secret || !verifyTotp(u.mfa_pending_secret, b.totp_code)) {
        authLimiter.recordFailure(mfaKey);
        return sendJson(res, 400, { detail: "Invalid 6-digit TOTP code." });
      }
      authLimiter.reset(mfaKey);
      const { plain, hashed } = generateRecoveryCodes(8);
      store.confirmUserMfaEnrollment(session.user, u.mfa_pending_secret, hashed);
      auditEvent({ actor: session.user, action: "MFA_ENABLED", target: session.user, alertEvent: "mfa", alertTitle: "TOTP-MFA Enabled" });
      return sendJson(res, 200, { ok: true, username: session.user, mfa_enabled: true, recovery_codes: plain });
    }
    if (m === "POST" && p === "/api/mfa/disable") {
      const mfaKey = `mfa:${session.user}:${getClientIp(req)}`;
      const rl = authLimiter.check(mfaKey);
      if (!rl.allowed) { res.setHeader("Retry-After", String(rl.retryAfterSec)); return sendJson(res, 429, { detail: `Too many MFA attempts. Retry in ${rl.retryAfterSec}s.` }); }
      const b = await readJsonBody(req);
      const u = store.getUserByUsername(session.user);
      if (!u || !await verifyPasswordAsync(b.password, u.password_hash)) {
        authLimiter.recordFailure(mfaKey);
        return sendJson(res, 403, { detail: "Password verification failed." });
      }
      authLimiter.reset(mfaKey);
      const r = store.disableUserMfa(session.user);
      auditEvent({ actor: session.user, action: "MFA_DISABLED", target: session.user, severity: "warn", alertEvent: "mfa", alertTitle: "TOTP-MFA Disabled" });
      return sendJson(res, 200, { ok: true, ...r });
    }
    if (m === "GET" && p === "/api/audit") {
      return sendJson(res, 200, {
        integrity: auditMgr.verifyChain(),
        retention: auditMgr.getRetention(),
        entries: auditMgr.listEntries({
          limit: url.searchParams.get("limit") || 150,
          severity: url.searchParams.get("severity"),
          action: url.searchParams.get("action"),
          category: url.searchParams.get("category"),
          actor: url.searchParams.get("actor"),
          search: url.searchParams.get("q"),
        }),
      });
    }
    if (m === "PUT" && p === "/api/audit/retention") {
      requireAdmin();
      const b = await readJsonBody(req);
      const out = auditMgr.setRetention({ retention_days: b.retention_days, max_entries: b.max_entries, actor: session.user });
      return sendJson(res, 200, { ok: true, ...out, integrity: auditMgr.verifyChain() });
    }
    if (m === "GET" && p === "/api/audit/verify") return sendJson(res, 200, auditMgr.verifyChain());
    if (m === "GET" && p === "/api/audit/export") { requireAdmin(); return sendText(res, 200, auditMgr.exportJsonl(), "application/x-ndjson", "vardnet-audit.jsonl"); }

    if (m === "GET" && p === "/api/monitoring") return sendJson(res, 200, sanitizedMonitoring(isAdmin));
    if (m === "PUT" && p === "/api/monitoring") {
      requireAdmin();
      const before = store.getMonitoring();
      store.updateMonitoring(await readJsonBody(req));
      const changed = diffSettings(before, store.getMonitoring());
      if (Object.keys(changed).length) auditEvent({ actor: session.user, category: "config", action: "MONITORING_SETTINGS_CHANGED", target: haMgr.nodeId, settings_changed: changed });
      return sendJson(res, 200, sanitizedMonitoring(true));
    }
    if (m === "POST" && p === "/api/monitoring/rotate-token") { requireAdmin(); return sendJson(res, 200, { ok: true, metrics_token: store.rotateMetricsToken() }); }
    if (m === "POST" && p === "/api/monitoring/webhooks") {
      requireAdmin();
      const b = await readJsonBody(req);
      if (b.url) {
        const ssrf = await validateWebhookUrl(b.url);
        if (!ssrf.ok) return sendJson(res, 400, { detail: ssrf.error });
      }
      return sendJson(res, 201, store.addWebhook(b));
    }
    const whMatch = p.match(/^\/api\/monitoring\/webhooks\/([^/]+)(\/test)?$/);
    if (whMatch) {
      if (m === "DELETE" && !whMatch[2]) { requireAdmin(); return sendJson(res, 200, { ok: store.deleteWebhook(whMatch[1]) }); }
      if (m === "POST" && whMatch[2]) {
        requireOp();
        const hook = (store.getMonitoring().webhooks || []).find((h) => h.id === whMatch[1]);
        if (!hook) return sendJson(res, 404, { detail: "Webhook not found." });
        return sendJson(res, 200, await sendWebhookAlert(hook, { eventType: "test", title: "VardNet Webhook Test", message: `Triggered by ${session.user} on ${haMgr.nodeId} (Node.js 24)`, nodeId: haMgr.nodeId }));
      }
    }

    // Multi-Protocol Engine, Inter-Protocol Matrix & Process Supervisor
    if (m === "GET" && p === "/api/protocols") return sendJson(res, 200, { protocols: protoMgr.status(store.snapshot()), inter_protocol: store.getInterProtocol(), all_protocol_keys: ALL_PROTOCOLS });
    if (m === "GET" && p === "/api/inter-protocol") return sendJson(res, 200, { config: store.getInterProtocol(), protocols: ALL_PROTOCOLS, enabled_protocols: protoMgr.getEnabledProtocolsInfo(store.snapshot()) });
    if (m === "PUT" && p === "/api/inter-protocol") {
      requireOp();
      const before = store.getInterProtocol();
      const c = store.updateInterProtocol(await readJsonBody(req));
      syncWireguard();
      const changed = diffSettings(before, c);
      if (Object.keys(changed).length) auditEvent({ actor: session.user, category: "routing", action: "INTER_PROTOCOL_MATRIX_CHANGED", target: "VARDNET_XPROTO_FWD", settings_changed: changed });
      return sendJson(res, 200, { config: c, protocols: ALL_PROTOCOLS, enabled_protocols: protoMgr.getEnabledProtocolsInfo(store.snapshot()) });
    }
    if (m === "POST" && p === "/api/inter-protocol/test") {
      requireOp();
      const b = await readJsonBody(req);
      const out = await protoMgr.testInterProtocolAccess(store.snapshot(), {
        sourceProto: b.source_protocol || null,
        destProto: b.dest_protocol || null,
        targetIp: b.target_ip || "",
      });
      return sendJson(res, 200, out);
    }

    // Split-DNS (dnsmasq) & Ad/Threat-Filtering (HA-synced via wg-ha)
    if (m === "GET" && p === "/api/dns") {
      const snap = store.snapshot();
      const cache = readSpokeLanCache();
      return sendJson(res, 200, {
        ...dnsMgr.status(snap),
        generated_records: dnsMgr.buildHostRecords(snap, cache),
      });
    }
    if (m === "PUT" && p === "/api/dns") {
      requireOp(); requireQuorum();
      const before = store.getDns();
      const updated = store.updateDns(await readJsonBody(req));
      const snap = store.snapshot();
      const cache = readSpokeLanCache();
      dnsMgr.apply(snap, haMgr.isActive, cache);
      if (updated.push_hub_dns_to_clients) syncWireguard();
      const changed = diffSettings(before, updated);
      if (Object.keys(changed).length) {
        auditEvent({ actor: session.user, category: "config", action: "DNS_SETTINGS_CHANGED", target: "dnsmasq", settings_changed: changed });
      }
      return sendJson(res, 200, { ...dnsMgr.status(store.snapshot()), generated_records: dnsMgr.buildHostRecords(store.snapshot(), cache) });
    }
    if (m === "POST" && p === "/api/dns/blocklists/refresh") {
      requireOp(); requireQuorum();
      const resRef = await dnsMgr.refreshBlocklists(store.snapshot());
      store.updateDns({ last_blocklist_refresh: resRef.refreshed_at, blocked_domain_count: resRef.blocked_domain_count });
      dnsMgr.apply(store.snapshot(), haMgr.isActive, readSpokeLanCache());
      auditEvent({ actor: session.user, category: "security", action: "DNS_BLOCKLISTS_REFRESHED", target: "dnsmasq", detail: { blocked_domain_count: resRef.blocked_domain_count, fetched: resRef.fetched } });
      return sendJson(res, 200, resRef);
    }
    if (m === "POST" && p === "/api/dns/query") {
      requireOp();
      const b = await readJsonBody(req);
      const cfg = store.getDns();
      const resQ = await dnsMgr.testQuery({
        query: b.query,
        recordType: b.record_type || "A",
        serverIp: b.server_ip || (dnsMgr.isRunning() ? "127.0.0.1" : (cfg.upstream_servers?.[0] || "9.9.9.9")),
        port: dnsMgr.isRunning() && !b.server_ip ? Number(cfg.listen_port || 53) : 53,
      });
      return sendJson(res, 200, resQ);
    }

    // Live Traffic Time-Series History & Linux tc/HTB QoS Shaping (HA-synced via wg-ha)
    if (m === "GET" && p === "/api/qos") {
      return sendJson(res, 200, qosMgr.status(store.snapshot()));
    }
    if (m === "PUT" && p === "/api/qos") {
      requireOp(); requireQuorum();
      const before = store.getQos();
      const updated = store.updateQos(await readJsonBody(req));
      qosMgr.applyQos(store.snapshot(), haMgr.isActive);
      const changed = diffSettings(before, updated);
      if (Object.keys(changed).length) {
        auditEvent({ actor: session.user, category: "routing", action: "QOS_SETTINGS_CHANGED", target: "tc-htb", settings_changed: changed });
      }
      return sendJson(res, 200, qosMgr.status(store.snapshot()));
    }
    if (m === "GET" && p === "/api/traffic/history") {
      const tf = url.searchParams.get("timeframe") || "1h";
      const target = url.searchParams.get("target") || "all";
      return sendJson(res, 200, qosMgr.queryHistory({ timeframe: tf, target }));
    }

    // Self-Service Client Portal (authenticated users see/download ONLY their own profiles)
    if (m === "GET" && p === "/api/portal/my-profiles") {
      const snap = store.snapshot();
      const owned = getUserOwnedProfiles(snap, session.user);
      const wgProfiles = [];
      for (const c of owned.wireguard) {
        const cfgs = c.private_key ? wgMgr.renderRoamingClientConfigs(snap, c) : { profiles: [] };
        for (const prof of cfgs.profiles) prof.qr_svg = await makeQrSvg(prof.wg_conf);
        wgProfiles.push({
          id: c.id,
          name: c.name,
          tunnel_ip_v4: c.tunnel_ip_v4,
          tunnel_ip_v6: c.tunnel_ip_v6,
          tunnel_mode: c.tunnel_mode,
          has_private_key: Boolean(c.private_key),
          profiles: cfgs.profiles,
        });
      }
      return sendJson(res, 200, {
        user: session.user,
        role: session.role,
        wireguard: wgProfiles,
        openvpn: owned.openvpn.map((c) => ({ id: c.id, name: c.name, download_url: `/api/portal/download/openvpn/${encodeURIComponent(c.id)}` })),
        softether: owned.softether.map((u) => ({
          id: u.id,
          username: u.username,
          sstp_url: `/api/portal/download/sstp/${encodeURIComponent(u.id)}`,
          guide_url: `/api/portal/download/softether/${encodeURIComponent(u.id)}`,
        })),
        strongswan: owned.strongswan.map((u) => ({ id: u.id, username: u.username, download_url: `/api/portal/download/strongswan/${encodeURIComponent(u.id)}` })),
        ocserv: owned.ocserv.map((u) => ({ id: u.id, username: u.username, download_url: `/api/portal/download/ocserv/${encodeURIComponent(u.id)}` })),
      });
    }
    const portalDlMatch = p.match(/^\/api\/portal\/download\/(wireguard|openvpn|softether|sstp|strongswan|ocserv)\/([^/]+)$/);
    if (m === "GET" && portalDlMatch) {
      const [, kind, id] = portalDlMatch;
      const snap = store.snapshot();
      const owned = getUserOwnedProfiles(snap, session.user);
      if (kind === "wireguard") {
        const c = owned.wireguard.find((x) => x.id === id);
        if (!c || !c.private_key) return sendJson(res, 404, { detail: "Owned WireGuard profile not found or key reset." });
        const cfgs = wgMgr.renderRoamingClientConfigs(snap, c);
        return sendText(res, 200, cfgs.profiles[0].wg_conf, "text/plain; charset=utf-8", `wg-${c.name}.conf`);
      }
      if (kind === "openvpn") {
        const c = owned.openvpn.find((x) => x.id === id);
        if (!c) return sendJson(res, 404, { detail: "Owned OpenVPN profile not found." });
        return sendText(res, 200, gwMgr.renderOvpnClientProfile(snap, c.name), "text/plain; charset=utf-8", `${c.name}.ovpn`);
      }
      if (kind === "softether" || kind === "sstp") {
        const u = owned.softether.find((x) => x.id === id);
        if (!u) return sendJson(res, 404, { detail: "Owned SoftEther/SSTP profile not found." });
        if (kind === "sstp") {
          const r = gwMgr.renderSstpClientScript(snap, u.username, "windows");
          return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
        }
        return sendText(res, 200, gwMgr.renderSoftetherClientGuide(snap, u.username, u.password), "text/plain; charset=utf-8", `softether-${u.username}.txt`);
      }
      if (kind === "strongswan") {
        const u = owned.strongswan.find((x) => x.id === id);
        if (!u) return sendJson(res, 404, { detail: "Owned strongSwan profile not found." });
        const r = protoMgr.renderStrongswanClientBundle(snap, u.username, u.password, "mobileconfig");
        return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
      }
      if (kind === "ocserv") {
        const u = owned.ocserv.find((x) => x.id === id);
        if (!u) return sendJson(res, 404, { detail: "Owned OpenConnect profile not found." });
        const r = protoMgr.renderOcservClientProfile(snap, u.username);
        return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
      }
    }

    // Live Packet Monitor (wg0 / wg-ha / tun0 / tap_se) — Operator+ only
    if (m === "GET" && p === "/api/packet-monitor/counters") {
      requireOp();
      return sendJson(res, 200, readInterfaceAndDropCounters());
    }
    if (m === "POST" && p === "/api/packet-monitor/capture") {
      requireOp();
      const b = await readJsonBody(req);
      const out = await runPacketCapture({
        iface: b.iface || "wg0",
        hostIp: b.host_ip || "",
        protocol: b.protocol || "all",
        port: b.port ?? null,
        durationSec: b.duration_sec || 4,
        maxPackets: b.max_packets || 40,
      });
      return sendJson(res, 200, out);
    }

    // Site-to-Site IPsec (strongSwan IKEv2/XFRM for Hardware Routers)
    if (m === "GET" && p === "/api/ipsec-s2s") {
      return sendJson(res, 200, {
        loaded: ipsecS2sMgr.loaded,
        last_error: ipsecS2sMgr.lastError,
        live_sas: ipsecS2sMgr.getLiveSas(),
        tunnels: store.listIpsecS2s().map((t) => ({ ...t, psk: "********", has_psk: Boolean(t.psk) })),
      });
    }
    if (m === "POST" && p === "/api/ipsec-s2s") {
      requireOp(); requireQuorum();
      const t = store.createIpsecS2s(await readJsonBody(req));
      syncWireguard();
      auditEvent({ actor: session.user, category: "config", action: "IPSEC_S2S_CREATED", target: t.name, detail: { remote_host: t.remote_host, remote_ts: t.remote_ts, vendor: t.vendor } });
      return sendJson(res, 201, { ...t, psk: "********", has_psk: true });
    }
    const s2sExpMatch = p.match(/^\/api\/ipsec-s2s\/([^/]+)\/export$/);
    if (m === "GET" && s2sExpMatch) {
      requireOp();
      const snap = store.snapshot();
      const t = (snap.ipsec_s2s_tunnels || []).find((x) => x.id === s2sExpMatch[1]);
      if (!t) return sendJson(res, 404, { detail: "Site-to-Site IPsec tunnel not found." });
      const exp = renderVendorExport(snap, t, url.searchParams.get("vendor"));
      return sendText(res, 200, exp.content, "text/plain; charset=utf-8", exp.filename);
    }
    const s2sIdMatch = p.match(/^\/api\/ipsec-s2s\/([^/]+)$/);
    if (s2sIdMatch) {
      if (m === "PUT") {
        requireOp(); requireQuorum();
        const t = store.updateIpsecS2s(s2sIdMatch[1], await readJsonBody(req));
        syncWireguard();
        return sendJson(res, 200, { ...t, psk: "********", has_psk: true });
      }
      if (m === "DELETE") {
        requireOp(); requireQuorum();
        const ok = store.deleteIpsecS2s(s2sIdMatch[1]);
        syncWireguard();
        auditEvent({ actor: session.user, category: "config", action: "IPSEC_S2S_DELETED", target: s2sIdMatch[1], severity: "warn" });
        return sendJson(res, 200, { ok });
      }
    }

    // Granular L3/L4 Firewall Rules & Site Groups (Tenants)
    if (m === "GET" && p === "/api/firewall") {
      const snap = store.snapshot();
      const plan = renderIptablesPlan(snap);
      return sendJson(res, 200, {
        live_mode: fwMgr.liveMode,
        last_error: fwMgr.lastError,
        rules: store.listFirewallRules(),
        site_groups: store.listSiteGroups(),
        v4_rule_count: plan.v4Rules.length,
        v6_rule_count: plan.v6Rules.length,
        counters: fwMgr.getLiveCounters(),
      });
    }
    if (m === "POST" && p === "/api/firewall/rules") {
      requireOp(); requireQuorum();
      const r = store.createFirewallRule(await readJsonBody(req));
      syncWireguard();
      auditEvent({ actor: session.user, category: "security", action: "FW_RULE_CREATED", target: r.name, detail: { action: r.action, protocol: r.protocol, source: r.source, destination: r.destination, dport: r.dport } });
      return sendJson(res, 201, r);
    }
    const fwRuleMatch = p.match(/^\/api\/firewall\/rules\/([^/]+)$/);
    if (fwRuleMatch) {
      if (m === "PUT") {
        requireOp(); requireQuorum();
        const r = store.updateFirewallRule(fwRuleMatch[1], await readJsonBody(req));
        syncWireguard();
        auditEvent({ actor: session.user, category: "security", action: "FW_RULE_UPDATED", target: r.name });
        return sendJson(res, 200, r);
      }
      if (m === "DELETE") {
        requireOp(); requireQuorum();
        const ok = store.deleteFirewallRule(fwRuleMatch[1]);
        syncWireguard();
        auditEvent({ actor: session.user, category: "security", action: "FW_RULE_DELETED", target: fwRuleMatch[1], severity: "warn" });
        return sendJson(res, 200, { ok });
      }
    }
    if (m === "POST" && p === "/api/firewall/evaluate") {
      requireOp();
      const b = await readJsonBody(req);
      return sendJson(res, 200, evaluatePacket({ state: store.snapshot(), srcIp: b.src_ip, dstIp: b.dst_ip, protocol: b.protocol || "tcp", dport: b.dport }));
    }
    if (m === "POST" && p === "/api/site-groups") {
      requireOp(); requireQuorum();
      const g = store.upsertSiteGroup(await readJsonBody(req));
      syncWireguard();
      auditEvent({ actor: session.user, category: "security", action: "SITE_GROUP_SAVED", target: g.name, detail: { isolated: g.isolated, allowed_groups: g.allowed_groups } });
      return sendJson(res, 201, g);
    }
    const sgMatch = p.match(/^\/api\/site-groups\/([^/]+)$/);
    if (m === "DELETE" && sgMatch) {
      requireOp(); requireQuorum();
      const ok = store.deleteSiteGroup(sgMatch[1]);
      syncWireguard();
      auditEvent({ actor: session.user, category: "security", action: "SITE_GROUP_DELETED", target: sgMatch[1], severity: "warn" });
      return sendJson(res, 200, { ok });
    }

    // Complete FRRouting (zebra + bgpd + ospfd + ospf6d + bfdd) — per-Hub node config in Coexistence Mode
    if (m === "GET" && p === "/api/frr") {
      return sendJson(res, 200, frrMgr.status(store.snapshot()));
    }
    if (m === "PUT" && p === "/api/frr") {
      requireAdmin();
      const snap = store.snapshot();
      const before = frrMgr.getConfig(snap);
      const updated = frrMgr.updateConfig(await readJsonBody(req), snap);
      frrMgr.apply(snap, haMgr.isActive);
      const changed = diffSettings(before, updated);
      if (Object.keys(changed).length) {
        auditEvent({ actor: session.user, category: "routing", action: "FRR_SETTINGS_CHANGED", target: haMgr.nodeId, settings_changed: changed });
      }
      return sendJson(res, 200, frrMgr.status(snap));
    }
    if (m === "GET" && p === "/api/frr/vtysh") {
      return sendJson(res, 200, frrMgr.liveVtysh());
    }
    if (m === "GET" && p === "/api/frr/export") {
      const vendor = url.searchParams.get("vendor") || "opnsense";
      const out = frrMgr.renderRouterPeerExport(store.snapshot(), vendor);
      if (url.searchParams.get("download") === "1") {
        return sendText(res, 200, out.content, "text/plain; charset=utf-8", out.filename);
      }
      return sendJson(res, 200, out);
    }
    if (m === "POST" && p === "/api/protocols/headscale/preauth") {
      requireOp();
      const b = await readJsonBody(req);
      const hsUser = String(b.user || "vardnet").trim();
      const hsExp = String(b.expiration || "24h").trim();
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(hsUser)) return sendJson(res, 400, { detail: "Invalid Headscale username." });
      if (!/^[0-9]{1,5}[smhd]$/.test(hsExp)) return sendJson(res, 400, { detail: "Invalid Headscale expiration (e.g. 24h, 7d)." });
      try { protoMgr.headscaleCli(["users", "create", hsUser]); } catch { /* exists */ }
      return sendJson(res, 200, protoMgr.headscaleCli(["preauthkeys", "create", "--user", hsUser, "--expiration", hsExp, ...(b.reusable !== false ? ["--reusable"] : []), "-o", "json"]));
    }
    if (m === "GET" && p === "/api/protocols/headscale/download") {
      requireOp();
      const r = protoMgr.renderHeadscaleClientScript(store.snapshot(), url.searchParams.get("auth_key") || "<PREAUTH_KEY>");
      return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
    }
    if (m === "GET" && p === "/api/protocols/zerotier/download") {
      requireOp();
      const r = protoMgr.renderZerotierClientScript(store.snapshot());
      return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
    }
    const prDlMatch = p.match(/^\/api\/protocols\/(strongswan|ocserv|nebula|tinc)\/(users|nodes)\/([^/]+)\/download$/);
    if (m === "GET" && prDlMatch) {
      requireOp();
      const [, proto, kind, id] = prDlMatch;
      const snap = store.snapshot();
      const item = (snap.protocols[proto][kind] || []).find((x) => x.id === id);
      if (!item) return sendJson(res, 404, { detail: "Item not found." });
      let r;
      if (proto === "strongswan") r = protoMgr.renderStrongswanClientBundle(snap, item.username, item.password, url.searchParams.get("fmt") || "mobileconfig");
      else if (proto === "ocserv") r = protoMgr.renderOcservClientProfile(snap, item.username);
      else if (proto === "nebula") r = protoMgr.renderNebulaNodeBundle(snap, item);
      else r = protoMgr.renderTincNodeBundle(snap, item);
      return sendText(res, 200, r.content, "text/plain; charset=utf-8", r.filename);
    }
    const prSubMatch = p.match(/^\/api\/protocols\/([^/]+)\/(users|nodes)(?:\/([^/]+))?$/);
    if (prSubMatch) {
      const [, proto, kind, id] = prSubMatch;
      if (m === "POST" && !id) {
        requireOp();
        const b = await readJsonBody(req);
        const created = kind === "users" ? store.addProtocolUser(proto, b.username, b.password) : store.addProtocolNode(proto, b.name, b.groups);
        syncWireguard();
        return sendJson(res, 201, created);
      }
      if (m === "DELETE" && id) {
        requireOp();
        const ok = kind === "users" ? store.deleteProtocolUser(proto, id) : store.deleteProtocolNode(proto, id);
        syncWireguard();
        return sendJson(res, 200, { ok });
      }
    }
    const prUpdMatch = p.match(/^\/api\/protocols\/([^/]+)$/);
    if (m === "PUT" && prUpdMatch) {
      requireOp();
      const protoName = prUpdMatch[1];
      const before = store.snapshot().protocols?.[protoName] || {};
      store.updateProtocol(protoName, await readJsonBody(req));
      syncWireguard();
      const after = store.snapshot().protocols?.[protoName] || {};
      const changed = diffSettings(before, after);
      if (Object.keys(changed).length) auditEvent({ actor: session.user, category: "config", action: "PROTOCOL_SETTINGS_CHANGED", target: protoName, settings_changed: changed });
      return sendJson(res, 200, protoMgr.status(store.snapshot())[protoName] || {});
    }

    // Unified Process Supervisor
    if (m === "GET" && p === "/api/processes") {
      const snap = store.snapshot();
      const gw = gwMgr.status(snap);
      const pr = protoMgr.status(snap);
      const ha = haMgr.status();
      const ob = tcpRelay.status();
      return sendJson(res, 200, {
        processes: [
          { name: "wireguard", label: "WireGuard Core (wg0)", installed: true, enabled: true, running: wgMgr.interfaceActive, pid: null, interface: snap.hub.interface, error: wgMgr.lastError },
          { name: "wg-ha", label: "HA Cluster Mesh (wg-ha)", installed: true, enabled: true, running: Boolean(ha.wg_ha_up), pid: null, interface: "wg-ha", error: ha.last_sync_error },
          { name: "openvpn", label: "OpenVPN Gateway", installed: gw.openvpn.installed, enabled: gw.openvpn.enabled, running: gw.openvpn.running, pid: gw.openvpn.pid, interface: "tun0", error: gw.openvpn.error },
          { name: "softether", label: `SoftEther + SSTP (${(gw.softether.ha_failover_mode || "active-standby").toUpperCase()})`, installed: gw.softether.installed, enabled: gw.softether.enabled, running: gw.softether.running, pid: null, interface: "tap_se", error: gw.softether.error },
          { name: "strongswan", label: "strongSwan (IKEv2/IPsec)", ...pr.strongswan },
          { name: "ocserv", label: "ocserv (OpenConnect)", ...pr.ocserv },
          { name: "headscale", label: "Headscale (Tailscale CP)", ...pr.headscale },
          { name: "nebula", label: "Nebula VPN (Lighthouse)", ...pr.nebula },
          { name: "zerotier", label: "ZeroTier One", ...pr.zerotier },
          { name: "tinc", label: "Tinc Mesh VPN", ...pr.tinc },
          { name: "tcp-obfs", label: "WireGuard TLS 1.3 Stealth / TCP Obfuscation", installed: true, enabled: ob.enabled, running: ob.running, pid: null, interface: `${ob.active_mode || "tls13-stealth"}:${ob.port}`, error: null },
        ],
      });
    }
    const procLogMatch = p.match(/^\/api\/processes\/([^/]+)\/logs$/);
    if (m === "GET" && procLogMatch) { requireOp(); return sendJson(res, 200, { name: procLogMatch[1], logs: protoMgr.readLogs(procLogMatch[1], url.searchParams.get("lines") || 80) }); }
    const procActMatch = p.match(/^\/api\/processes\/([^/]+)\/(start|stop|restart)$/);
    if (m === "POST" && procActMatch) {
      requireOp();
      const [, name, action] = procActMatch;
      const snap = store.snapshot();
      let out;
      if (["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"].includes(name)) out = protoMgr.controlProcess(name, action, snap, haMgr.isActive);
      else if (name === "openvpn") { if (action === "stop") gwMgr.stopOpenvpn(); else gwMgr.applyGateways(snap, haMgr.isActive); out = { name, action, running: gwMgr.ovpnRunning }; }
      else if (name === "softether") { if (action === "stop") gwMgr.stopSoftether(); else gwMgr.applyGateways(snap, haMgr.isActive); out = { name, action, running: gwMgr.seRunning }; }
      else if (name === "wireguard") { syncWireguard(); out = { name, action, running: wgMgr.interfaceActive }; }
      else if (name === "tcp-obfs") { if (action === "stop") await tcpRelay.stop(); else await tcpRelay.apply({ enabled: true, wgPort: snap.hub.listen_port }); out = { name, action, running: tcpRelay.running }; }
      else return sendJson(res, 404, { detail: `Unknown process '${name}'.` });
      return sendJson(res, 200, out);
    }

    // SoftEther Multi-Hub Failover APIs & One-Click-Fits-All Wizard
    if (m === "GET" && p === "/api/softether/failover") {
      const snap = store.snapshot();
      const se = snap.gateways.softether;
      const ha = haMgr.status();
      const hub = snap.hub;
      const hosts = [hub.public_endpoint.split(":")[0], ...(hub.failover_endpoints || []).map((x) => x.split(":")[0])];
      const nodes = [
        {
          node_id: ha.node_id,
          role: ha.configured_role,
          priority: ha.priority,
          reachable: true,
          wg_ip_v4: ha.wg_ha_local_v4.split("/")[0],
          softether_active: gwMgr.seRunning,
          sstp_enabled: Boolean(se.enable_sstp),
          is_local: true,
        },
        ...(ha.peers || []).map((peer) => ({
          node_id: peer.node_id,
          role: "peer",
          priority: peer.priority,
          reachable: Boolean(peer.reachable),
          wg_ip_v4: peer.wg_ip_v4,
          softether_active: se.ha_failover_mode === "active-active" ? Boolean(peer.reachable && se.enabled) : Boolean(se.failover_pinned_hub === peer.node_id),
          sstp_enabled: Boolean(se.enable_sstp),
          is_local: false,
        })),
      ];
      return sendJson(res, 200, {
        enabled: Boolean(se.enabled),
        ha_failover_mode: se.ha_failover_mode || "active-standby",
        failover_pinned_hub: se.failover_pinned_hub || "",
        virtual_hub: se.virtual_hub,
        port: se.port,
        sstp_enabled: Boolean(se.enable_sstp),
        sstp_hostname: se.sstp_hostname || hosts[0],
        failover_endpoints: hosts.map((h) => `${h}:${se.port}`),
        nodes,
      });
    }
    if (m === "POST" && p === "/api/softether/failover/switch") {
      requireOp(); requireQuorum();
      const b = await readJsonBody(req);
      const updates = {};
      if (b.ha_failover_mode) updates.ha_failover_mode = b.ha_failover_mode;
      if (b.target_hub !== undefined) updates.failover_pinned_hub = b.target_hub === "auto" ? "" : String(b.target_hub);
      if (b.enabled !== undefined) updates.enabled = Boolean(b.enabled);
      store.updateSoftether(updates);
      syncWireguard();
      auditEvent({ actor: session.user, action: "SOFTETHER_FAILOVER_SWITCH", target: b.target_hub || b.ha_failover_mode || "auto", severity: "warn", alertEvent: "failover", alertTitle: "SoftEther Multi-Hub Failover Switched" });
      return sendJson(res, 200, { ok: true, softether: gwMgr.status(store.snapshot()).softether });
    }

    if (m === "POST" && p === "/api/wizard/provision") {
      requireOp(); requireQuorum();
      const b = await readJsonBody(req);
      const scenario = String(b.scenario || "rw-lan").toLowerCase(); // lan-lan | hub-hub | rw-lan | rw-wan
      const clientType = String(b.client || "wireguard").toLowerCase(); // windows-sstp | softether | wireguard | openvpn | openconnect | headscale
      const name = String(b.name || `${scenario}-${clientType}-${crypto.randomBytes(2).toString("hex")}`).trim();
      const password = String(b.password || `VN-${crypto.randomBytes(6).toString("hex")}!`).trim();
      const lanSubnets = String(b.lan_subnets || "").split(",").map((s) => s.trim()).filter(Boolean);
      const fullTunnel = scenario === "rw-wan";
      const snap0 = store.snapshot();
      const hub = snap0.hub;
      let result = {
        ok: true,
        scenario,
        client: clientType,
        name,
        username: name,
        password: null,
        filename: null,
        download_content: "",
        qr_profiles: [],
        steps: [],
      };

      if (scenario === "hub-hub") {
        // Enable SoftEther Multi-Hub Failover & HA Mesh between Hubs
        if (clientType === "windows-sstp" || clientType === "softether") {
          store.updateSoftether({ enabled: true, enable_sstp: true, ha_failover_mode: b.ha_failover_mode || "active-active" });
          syncWireguard();
          const snap = store.snapshot();
          const se = snap.gateways.softether;
          const ha = haMgr.status();
          const hosts = [hub.public_endpoint, ...(hub.failover_endpoints || [])];
          result.filename = `vardnet-hub-hub-softether-ha.txt`;
          result.download_content =
            `# VardNet Hub-to-Hub SoftEther Multi-Hub Failover Summary\n` +
            `Local Hub       : ${ha.node_id} (${ha.ha_mode})\n` +
            `SoftEther Mode  : ${se.ha_failover_mode.toUpperCase()} (Cascade over wg-ha)\n` +
            `Virtual Hub     : ${se.virtual_hub} | Port TCP ${se.port}\n` +
            `SSTP Enabled    : YES | Cipher: ${se.cipher}\n` +
            `Failover Hosts  : ${hosts.join(", ")}\n` +
            `Peer Hubs       : ${(ha.peers || []).map((x) => `${x.node_id} (${x.wg_ip_v4})`).join(", ") || "Configure HA_PEERS in docker-compose"}\n`;
          result.steps = [
            "SoftEther Multi-Hub Failover & SSTP wurden live auf dem Hub aktiviert.",
            "Alle HA-Peer-Hubs synchronisieren User, Virtual Hub & Cipher automatisch über wg-ha.",
            "Clients verbinden sich mit Primary Hub und schwenken bei Ausfall automatisch auf Backup Hub #1/#2 um.",
          ];
        } else if (clientType === "wireguard") {
          const ha = haMgr.status();
          result.filename = `vardnet-hub-ha-mesh.txt`;
          result.download_content = `# VardNet Hub-to-Hub WireGuard HA Mesh (${ha.node_id})\nHA_MODE=${ha.ha_mode}\nWG_HA_LOCAL_V4=${ha.wg_ha_local_v4}\nWG_HA_LOCAL_V6=${ha.wg_ha_local_v6}\nQUORUM=${ha.reachable_nodes}/${ha.cluster_size}\n`;
          result.steps = [
            "WireGuard Hub-to-Hub Full-Mesh (wg-ha, UDP 51821) ist aktiv.",
            "Nutze Tab 02 // HUB FAILOVER (WG-HA) für Live-Quorum, Promote/Demote & Peer-Telemetrie.",
          ];
        } else {
          store.updateProtocol(clientType === "openconnect" ? "ocserv" : clientType === "headscale" ? "headscale" : "strongswan", { enabled: true });
          syncWireguard();
          result.filename = `vardnet-hub-hub-${clientType}.txt`;
          result.download_content = `# Hub-to-Hub ${clientType.toUpperCase()} enabled on ${haMgr.nodeId}\nEndpoints: ${[hub.public_endpoint, ...(hub.failover_endpoints || [])].join(", ")}\n`;
          result.steps = [`${clientType.toUpperCase()} wurde auf dem Hub aktiviert und in das Inter-Protocol-Routing eingebunden.`];
        }
      } else if (clientType === "windows-sstp") {
        store.updateSoftether({ enabled: true, enable_sstp: true });
        const u = store.addSoftetherUser(name, password);
        syncWireguard();
        const sstp = gwMgr.renderSstpClientScript(store.snapshot(), u.username, "windows", { fullTunnel });
        result.password = password;
        result.filename = sstp.filename;
        result.download_content = sstp.content;
        result.steps = [
          "SoftEther & Windows-natives MS-SSTP wurden automatisch aktiviert (AEAD/PFS TLS only).",
          `Lade '${sstp.filename}' herunter und führe es in PowerShell (als Admin) aus.`,
          `Verbinde dich in den Windows VPN-Einstellungen mit Benutzer '${u.username}' und dem generierten Passwort (inkl. automatischer Failover-Hub-Profile!).`,
        ];
      } else if (clientType === "softether") {
        store.updateSoftether({ enabled: true, enable_sstp: true });
        const u = store.addSoftetherUser(name, password);
        syncWireguard();
        const guide = gwMgr.renderSoftetherClientGuide(store.snapshot(), u.username, u.password);
        result.password = password;
        result.filename = `vardnet-softether-${u.username}.txt`;
        result.download_content = guide;
        result.steps = [
          "SoftEther VPN Server & Multi-Hub Failover-Profil wurden erstellt.",
          "Öffne den SoftEther VPN Client und trage Virtual Hub, Host(s) & Zugangsdaten aus der Datei ein.",
          "Bei Ausfall des Primary Hubs kannst du direkt auf den gelisteten Failover-Hub umschwenken.",
        ];
      } else if (clientType === "wireguard") {
        if (scenario === "lan-lan") {
          const sp = store.createSpoke({ name, lan_subnets: lanSubnets.length ? lanSubnets : ["192.168.50.0/24"], description: "Created via One-Click Wizard (LAN-LAN)" });
          syncWireguard();
          const wgConf = wgMgr.renderSpokeConfig(store.snapshot(), sp.id);
          result.filename = `wg0-${sp.name}.conf`;
          result.download_content = wgConf;
          result.qr_profiles = [{ label: `Site Spoke: ${sp.name}`, endpoint: `${hub.public_endpoint}:${hub.listen_port}`, wg_conf: wgConf, qr_svg: await makeQrSvg(wgConf) }];
          result.steps = [
            `Site-to-Site Spoke '${sp.name}' (${sp.tunnel_ip_v4} / ${sp.tunnel_ip_v6}) wurde live auf wg0 angelegt.`,
            "Importiere wg0.conf auf deinem Site-Spoke-Container oder Router (OPNsense/pfSense/FRITZ!Box/UDM).",
            "Statische Rückrouten findest du automatisch berechnet im Tab 06 // ROUTER RUNBOOK.",
          ];
        } else {
          const cli = store.createRoamingClient({ name, tunnel_mode: fullTunnel ? "full" : "split", exit_mode: "hub-wan", description: `One-Click Wizard (${scenario.toUpperCase()})` });
          syncWireguard();
          const cfgs = wgMgr.renderRoamingClientConfigs(store.snapshot(), cli);
          for (const prof of cfgs.profiles) prof.qr_svg = await makeQrSvg(prof.wg_conf);
          result.filename = `wg-${cli.name}.conf`;
          result.download_content = cfgs.profiles[0].wg_conf;
          result.qr_profiles = cfgs.profiles;
          result.steps = [
            `WireGuard Roaming Client '${cli.name}' (${fullTunnel ? "Full-Tunnel / WAN" : "Split-Tunnel / LAN"}) wurde live aktiviert.`,
            "Scanne den Primary-QR-Code (und optional die Backup-Hub-QR-Codes) in der WireGuard App oder lade die .conf herunter.",
          ];
        }
      } else if (clientType === "openvpn") {
        store.updateOpenvpn({ enabled: true });
        const c = store.addOpenvpnClient(name);
        syncWireguard();
        const ovpn = gwMgr.renderOvpnClientProfile(store.snapshot(), c.name, { fullTunnel });
        result.filename = `${c.name}.ovpn`;
        result.download_content = ovpn;
        result.steps = [
          "OpenVPN Server (ECDSA P-384 + TLS 1.3 + tls-crypt) wurde automatisch aktiviert.",
          `Importiere '${c.name}.ovpn' in OpenVPN Connect / Tunnelblick / NetworkManager (enthält Primary + alle Failover-Hubs!).`,
        ];
      } else if (clientType === "openconnect") {
        store.updateProtocol("ocserv", { enabled: true });
        const u = store.addProtocolUser("ocserv", name, password);
        syncWireguard();
        const prof = protoMgr.renderOcservClientProfile(store.snapshot(), u.username);
        result.password = password;
        result.filename = prof.filename;
        result.download_content = prof.content;
        result.steps = [
          "ocserv (OpenConnect / AnyConnect SSL-VPN) wurde automatisch aktiviert und User angelegt.",
          `Verbinde dich mit OpenConnect GUI oder: sudo openconnect --config=${prof.filename} ${hub.public_endpoint.split(":")[0]}:${store.getProtocols().ocserv.port}`,
        ];
      } else if (clientType === "headscale") {
        store.updateProtocol("headscale", { enabled: true });
        syncWireguard();
        let authKey = "<PREAUTH_KEY>";
        try {
          try { protoMgr.headscaleCli(["users", "create", "vardnet"]); } catch { /* exists */ }
          const k = protoMgr.headscaleCli(["preauthkeys", "create", "--user", "vardnet", "--expiration", "24h", "--reusable", "-o", "json"]);
          if (k.data?.key) authKey = k.data.key;
        } catch { /* headscale still starting */ }
        const hs = protoMgr.renderHeadscaleClientScript(store.snapshot(), authKey);
        result.filename = hs.filename;
        result.download_content = hs.content;
        result.steps = [
          "Headscale Control Plane wurde automatisch aktiviert.",
          `Führe '${hs.filename}' auf deinem Client aus (tailscale up --login-server=... --accept-routes).`,
          ...(fullTunnel ? ["Für Roadwarrior-WAN ergänze --exit-node=<hub-node> nach der Registrierung."] : []),
        ];
      } else {
        return sendJson(res, 400, { detail: `Unsupported wizard client '${clientType}'.` });
      }

      auditEvent({ actor: session.user, action: "WIZARD_PROVISIONED", target: `${scenario}:${clientType}:${name}`, severity: "info" });
      return sendJson(res, 200, result);
    }

    // + HUB / + SPOKE Cluster Expansion & Deployment Script Generator
    if (m === "POST" && p === "/api/deploy/generate") {
      requireOp(); requireQuorum();
      const b = await readJsonBody(req);
      const nodeType = String(b.type || "spoke").toLowerCase(); // hub | spoke
      const haMode = String(b.mode || "active-active").toLowerCase(); // active-active | active-standby
      const routedSubnets = String(b.routed_subnets || "").split(",").map((s) => s.trim()).filter(Boolean);

      if (nodeType === "hub") {
        const resObj = buildHubExpansionArtifacts({
          state: store.snapshot(),
          haStatus: haMgr.status(),
          nodeName: b.name || "hub-2",
          publicEndpoint: b.public_endpoint || "",
          haMode,
          haRole: b.ha_role || "standby",
          priority: Number(b.priority || 90),
          routedSubnets,
          baseDomain: b.base_domain || "",
          webuiPort: Number(b.webui_port || 8445),
          wgPort: Number(b.wg_port || 51820),
          wgHaPort: Number(b.wg_ha_port || 51821),
        });
        auditEvent({ actor: session.user, action: "DEPLOY_HUB_SCRIPT_GENERATED", target: resObj.name, severity: "info", detail: { mode: resObj.mode, subnets: resObj.routed_subnets } });
        return sendJson(res, 200, resObj);
      }

      if (nodeType === "spoke") {
        const spName = String(b.name || `spoke-${crypto.randomBytes(2).toString("hex")}`).trim();
        let spoke = store.listSpokes().find((s) => s.name.toLowerCase() === spName.toLowerCase());
        if (!spoke) {
          spoke = store.createSpoke({
            name: spName,
            lan_subnets: routedSubnets.length ? routedSubnets : ["192.168.60.0/24"],
            description: `Deployed via +Spoke Generator (${haMode.toUpperCase()})`,
            lan_interface: b.lan_interface || "eth0",
            failover_group: b.failover_group || "",
            failover_role: b.failover_role || "",
            nat_masquerade: Boolean(b.nat_masquerade),
          });
          syncWireguard();
        }
        const snap = store.snapshot();
        const wgConf = wgMgr.renderSpokeConfig(snap, spoke.id);
        const resObj = buildSpokeExpansionArtifacts({
          state: snap,
          spoke,
          wgConf,
          haMode,
          failoverGroup: b.failover_group || spoke.failover_group || "",
          failoverRole: b.failover_role || spoke.failover_role || "",
          lanInterface: b.lan_interface || spoke.lan_interface || "eth0",
          webuiPort: Number(b.webui_port || 8444),
          directPort: Number(b.direct_port || 51822),
        });
        auditEvent({ actor: session.user, action: "DEPLOY_SPOKE_SCRIPT_GENERATED", target: resObj.name, severity: "info", detail: { mode: resObj.mode, subnets: resObj.routed_subnets } });
        return sendJson(res, 200, resObj);
      }

      return sendJson(res, 400, { detail: "type must be 'hub' or 'spoke'." });
    }

    // Periodic & On-Demand Speedtests
    if (m === "GET" && p === "/api/speedtest") return sendJson(res, 200, speedtestMgr.statusSummary());
    if (m === "PUT" && p === "/api/speedtest/config") { requireOp(); store.updateSpeedtest(await readJsonBody(req)); return sendJson(res, 200, speedtestMgr.statusSummary()); }
    if (m === "POST" && p === "/api/speedtest/run") { requireOp(); const r = await speedtestMgr.runAll(`manual:${session.user}`); return sendJson(res, 200, { ok: true, count: r.length, results: r, ...speedtestMgr.statusSummary() }); }
    const stRunMatch = p.match(/^\/api\/speedtest\/run\/(hub|spoke)\/([^/]+)$/);
    if (m === "POST" && stRunMatch) {
      requireOp();
      const [, tt, tid] = stRunMatch;
      const snap = store.snapshot();
      const cfg = snap.speedtest || {};
      const key = snap.sso?.signing_key || "";
      if (tt === "hub") {
        const peer = (haMgr.status().peers || []).find((x) => x.node_id === tid);
        if (!peer?.wg_ip_v4) return sendJson(res, 404, { detail: "HA Hub peer not found." });
        return sendJson(res, 200, await speedtestMgr.measureTarget({ targetType: "hub", targetId: tid, targetName: tid, baseUrl: `https://${peer.wg_ip_v4}:8443`, sharedKey: key, payloadMb: cfg.payload_mb || 4, trigger: `manual:${session.user}` }));
      }
      const sp = store.getSpoke(tid);
      if (!sp?.tunnel_ip_v4) return sendJson(res, 404, { detail: "Spoke not found." });
      return sendJson(res, 200, await speedtestMgr.measureTarget({ targetType: "spoke", targetId: sp.id, targetName: sp.name, baseUrl: `https://${sp.tunnel_ip_v4}:8444`, sharedKey: deriveSpokeSsoKey(key, sp.id), payloadMb: cfg.payload_mb || 4, trigger: `manual:${session.user}` }));
    }

    return sendJson(res, 404, { detail: `Endpoint not found: ${m} ${p}` });
  } catch (err) {
    const code = err?.status || (err?.name === "StateError" ? 400 : 500);
    return sendJson(res, code, { detail: String(err?.message || err) });
  }
}

// Startup
syncWireguard();
haMgr.start();
speedtestMgr.start();
qosMgr.start();
updateMgr.start();
pskRotator.start();
if (store.getPqcKem().enabled) pqcKemDaemon.apply(store.getPqcKem()).catch(() => {});
if (tcpRelay.enabled) tcpRelay.apply({ enabled: true, wgPort: store.getHub().listen_port }).catch(() => {});

const PORT = Number(process.env.HUB_PORT || "8000");
const BIND_HOST = process.env.HUB_BIND_HOST || "127.0.0.1";
const server = http.createServer(handleRequest);
server.listen(PORT, BIND_HOST, () => {
  console.log(`[vardnet-hub] Node.js ${process.version} listening on ${BIND_HOST}:${PORT} (v${CURRENT_VERSION})`);
});

process.on("SIGTERM", async () => {
  speedtestMgr.stop();
  haMgr.stop();
  updateMgr.stop();
  pskRotator.stop();
  await pqcKemDaemon.stop();
  qosMgr.stop();
  dnsMgr.stop();
  gwMgr.stopOpenvpn();
  gwMgr.stopSoftether();
  protoMgr.stopAll();
  await tcpRelay.stop();
  server.close(() => process.exit(0));
});
