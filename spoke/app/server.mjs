import crypto from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { LanDeviceManager, runPingProbe } from "./lan_discovery.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATIC_DIR = path.join(__dirname, "static");
const DATA_DIR = process.env.DATA_DIR || "/data";
const SETTINGS_FILE = path.join(DATA_DIR, "spoke-settings.json");
const LAN_DEVICES_FILE = path.join(DATA_DIR, "lan-devices.json");
const WG_CONF_PATH = process.env.WG_CONF_PATH || "/etc/wireguard/wg0.conf";
const CURRENT_VERSION = "2026.20.0.0";
const SPOKE_NAME = process.env.SPOKE_NAME || "spoke";
const LAN_INTERFACE = process.env.LAN_INTERFACE || "eth0";
const SPOKE_LAN_SUBNETS = String(process.env.SPOKE_LAN_SUBNETS || "").split(",").map((s) => s.trim()).filter(Boolean);
const lanDevices = new LanDeviceManager(LAN_DEVICES_FILE, { lanInterface: LAN_INTERFACE, lanSubnets: SPOKE_LAN_SUBNETS });

let ADMIN_USER = process.env.ADMIN_USER || "admin";
let ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "ChangeMePQC2026!";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.createHash("sha256").update(`${ADMIN_PASSWORD}:wg-pqc-spoke`).digest("hex");
const SESSION_COOKIE = "wg_pqc_spoke_session";

fs.mkdirSync(DATA_DIR, { recursive: true });

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

function signSession(user, role) {
  const b64 = Buffer.from(JSON.stringify({ user, role, iat: Math.floor(Date.now() / 1000) }), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(b64).digest("base64url");
  return `${b64}.${sig}`;
}

function verifySession(req) {
  const hdr = req.headers.cookie || "";
  let tok = "";
  for (const part of hdr.split(";")) {
    const idx = part.indexOf("=");
    if (idx !== -1 && part.slice(0, idx).trim() === SESSION_COOKIE) tok = decodeURIComponent(part.slice(idx + 1).trim());
  }
  if (!tok || !tok.includes(".")) return null;
  const [b64, sig] = tok.split(".", 2);
  const exp = crypto.createHmac("sha256", SESSION_SECRET).update(b64).digest("base64url");
  if (!safeEqual(sig, exp)) return null;
  try { return JSON.parse(Buffer.from(b64, "base64url").toString("utf8")); }
  catch { return null; }
}

// One-Time Install Key
const INSTALL_FILE = path.join(DATA_DIR, "install-key.json");
if (!fs.existsSync(INSTALL_FILE)) {
  if (String(process.env.SKIP_INSTALL_WIZARD || "false").toLowerCase() === "true") {
    fs.writeFileSync(INSTALL_FILE, JSON.stringify({ completed: true, burned: true }));
  } else {
    const seg = () => crypto.randomBytes(2).toString("hex").toUpperCase();
    const rawKey = (process.env.VARDNET_INSTALL_KEY || "").trim() || `VARD-${seg()}-${seg()}-${seg()}-${seg()}`;
    fs.writeFileSync(INSTALL_FILE, JSON.stringify({ completed: false, burned: false, key_hash: crypto.createHash("sha256").update(rawKey).digest("hex") }));
    console.log(`\n========================================================================\n  VARDNET (SPOKE) ONE-TIME INSTALL KEY: >>> ${rawKey} <<<\n========================================================================\n`);
  }
}

function isSetupRequired() {
  try { const d = JSON.parse(fs.readFileSync(INSTALL_FILE, "utf8")); return !d.completed && !d.burned; }
  catch { return false; }
}

// Persistent Spoke settings
let settings = {
  hub_endpoints: [],
  active_endpoint_index: 0,
  direct_links: [],
  sso: { enabled: true, shared_key: process.env.SPOKE_SSO_KEY || "", hub_webui_url: "" },
  events: [],
};
if (fs.existsSync(SETTINGS_FILE)) {
  try { settings = { ...settings, ...JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8")) }; } catch { /* ignore */ }
}
function saveSettings() { fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2)); }
function logEvent(event, detail) {
  settings.events = [...(settings.events || []).slice(-49), { ts: new Date().toISOString(), event, detail }];
  saveSettings();
}

function applyWgConf(confText) {
  fs.mkdirSync(path.dirname(WG_CONF_PATH), { recursive: true });
  fs.writeFileSync(WG_CONF_PATH, confText, { mode: 0o600 });
  runCmd("wg-quick", ["down", "wg0"]);
  const up = runCmd("wg-quick", ["up", WG_CONF_PATH]);
  logEvent("WG_APPLY", up.ok ? "wg0 applied cleanly" : up.stderr.slice(0, 120));
  return up.ok;
}

function verifyHmacAuth(req, scope, rawBody = null) {
  const key = settings.sso?.shared_key || "";
  if (!key) throw Object.assign(new Error("Spoke shared signing key not configured."), { status: 503 });
  const ts = Number(req.headers["x-vardnet-timestamp"]);
  if (!Number.isInteger(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > 90) {
    throw Object.assign(new Error("Timestamp invalid or expired."), { status: 401 });
  }
  const hmac = crypto.createHmac("sha256", key);
  if (rawBody !== null) hmac.update(Buffer.concat([Buffer.from(`${ts}.`), rawBody]));
  else hmac.update(`${ts}.${scope}`);
  const expected = hmac.digest("hex");
  if (!safeEqual(expected, req.headers["x-vardnet-signature"] || "")) {
    throw Object.assign(new Error("Invalid HMAC-SHA256 signature."), { status: 403 });
  }
}

function sendJson(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": String(b.length) });
  res.end(b);
}

async function readRaw(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}

function serveStatic(res, fp) {
  if (!fs.existsSync(fp)) { res.writeHead(404); return res.end("Not found"); }
  const types = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8" };
  const buf = fs.readFileSync(fp);
  res.writeHead(200, { "Content-Type": types[path.extname(fp)] || "application/octet-stream", "Content-Length": String(buf.length) });
  res.end(buf);
}

async function handle(req, res) {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const p = url.pathname;
  const m = req.method || "GET";

  try {
    if (m === "GET" && p === "/healthz") {
      return sendJson(res, 200, { ok: true, app: "vardnet-spoke", runtime: `node-${process.version}`, version: CURRENT_VERSION, spoke_name: SPOKE_NAME, live: fs.existsSync("/dev/net/tun"), setup_required: isSetupRequired() });
    }
    if (m === "GET" && p === "/") return serveStatic(res, path.join(STATIC_DIR, "index.html"));
    if (m === "GET" && p.startsWith("/static/")) return serveStatic(res, path.join(STATIC_DIR, path.normalize(p.slice(8)).replace(/^(\.\.[/\\])+/, "")));

    // Internal Hub -> Spoke Signed Config Push (supports apply_delay_ms for zero-downtime key rotation)
    if (m === "POST" && p === "/api/internal/config-push") {
      const raw = await readRaw(req);
      verifyHmacAuth(req, "", raw);
      const bundle = JSON.parse(raw.toString("utf8"));
      if (bundle.hub_endpoints) settings.hub_endpoints = bundle.hub_endpoints;
      if (bundle.direct_links) settings.direct_links = bundle.direct_links;
      if (bundle.sso) settings.sso = { ...settings.sso, ...bundle.sso };
      saveSettings();
      const delayMs = Number(bundle.apply_delay_ms || 0);
      if (bundle.wg_conf) {
        if (delayMs > 0) setTimeout(() => applyWgConf(bundle.wg_conf), Math.min(delayMs, 5000));
        else applyWgConf(bundle.wg_conf);
      }
      logEvent("LIVE_CONFIG_PUSH", "Signed live config bundle applied from Hub over wg0");
      return sendJson(res, 200, { ok: true, spoke_name: SPOKE_NAME, direct_links: (settings.direct_links || []).length, deferred_apply_ms: delayMs });
    }

    // Internal Hub <-> Spoke Speedtest Streaming Endpoints
    if (m === "GET" && p === "/api/internal/speedtest/ping") {
      verifyHmacAuth(req, "ping");
      return sendJson(res, 200, { pong: true, spoke: SPOKE_NAME, ts: Date.now() / 1000 });
    }
    if (m === "GET" && p === "/api/internal/speedtest/download") {
      const mb = Math.max(1, Math.min(Number(url.searchParams.get("size_mb") || 4), 32));
      verifyHmacAuth(req, `download:${mb}`);
      const total = mb * 1024 * 1024;
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(total) });
      const chunk = Buffer.alloc(65536, 0xa5);
      for (let i = 0; i < mb * 16; i++) res.write(chunk);
      return res.end();
    }
    if (m === "POST" && p === "/api/internal/speedtest/upload") {
      verifyHmacAuth(req, "upload");
      const t0 = performance.now();
      let total = 0;
      for await (const c of req) total += c.length;
      return sendJson(res, 200, { ok: true, received_bytes: total, elapsed_ms: Math.round((performance.now() - t0) * 100) / 100 });
    }

    // Internal Hub -> Spoke LAN MAC Discovery & Connection Test Endpoints (HMAC-SHA256 over wg0)
    if (m === "GET" && p === "/api/internal/lan/devices") {
      verifyHmacAuth(req, "lan:devices");
      const devices = lanDevices.refreshNeighbors();
      return sendJson(res, 200, { ok: true, spoke_name: SPOKE_NAME, lan_interface: LAN_INTERFACE, lan_subnets: SPOKE_LAN_SUBNETS, devices });
    }
    if (m === "POST" && p === "/api/internal/lan/discover") {
      const raw = await readRaw(req);
      verifyHmacAuth(req, "", raw);
      const b = raw.length ? JSON.parse(raw.toString("utf8")) : {};
      const out = await lanDevices.discoverLan({ maxHosts: Math.min(Number(b.max_hosts || 254), 512) });
      logEvent("LAN_DISCOVER", `Scanned LAN (${out.probed_ips} IPs), found ${out.discovered_count} MAC devices`);
      return sendJson(res, 200, { ...out, spoke_name: SPOKE_NAME });
    }
    if (m === "POST" && p === "/api/internal/lan/test") {
      const raw = await readRaw(req);
      verifyHmacAuth(req, "", raw);
      const b = raw.length ? JSON.parse(raw.toString("utf8")) : {};
      const tcpPorts = Array.isArray(b.tcp_ports) ? b.tcp_ports : [];
      if (b.all) {
        const out = await lanDevices.testAll({ tcpPorts });
        return sendJson(res, 200, { ...out, spoke_name: SPOKE_NAME });
      }
      const resTest = await lanDevices.testTarget(b.target || b.mac || b.ip || "", { tcpPorts });
      return sendJson(res, 200, { ...resTest, spoke_name: SPOKE_NAME });
    }
    if (m === "POST" && p === "/api/internal/lan/label") {
      const raw = await readRaw(req);
      verifyHmacAuth(req, "", raw);
      const b = raw.length ? JSON.parse(raw.toString("utf8")) : {};
      const dev = lanDevices.setDeviceLabel(b.mac, b.label);
      return sendJson(res, 200, { ok: true, device: dev });
    }
    // Internal Hub -> Spoke Real End-to-End Hop Trace (TTL-incremented ICMP + ip route get)
    if (m === "POST" && p === "/api/internal/trace") {
      const raw = await readRaw(req);
      verifyHmacAuth(req, "", raw);
      const b = raw.length ? JSON.parse(raw.toString("utf8")) : {};
      const targetIp = String(b.target_ip || "").trim();
      if (!targetIp || (!net.isIPv4(targetIp) && !net.isIPv6(targetIp))) {
        return sendJson(res, 400, { detail: "Invalid target_ip." });
      }
      const isV6 = targetIp.includes(":");
      const routeOut = runCmd("ip", [isV6 ? "-6" : "-4", "route", "get", targetIp]);
      const pingRes = await runPingProbe(targetIp, { count: 3, timeoutSec: 1 });
      const maxHops = Math.max(1, Math.min(Number(b.max_hops || 5), 10));
      const ttlHops = [];
      for (let ttl = 1; ttl <= maxHops; ttl++) {
        const hopRes = await new Promise((resolve) => {
          const args = isV6 ? ["-6", "-c", "1", "-W", "1", "-t", String(ttl), targetIp] : ["-c", "1", "-W", "1", "-t", String(ttl), targetIp];
          const t0 = performance.now();
          execFile("ping", args, { timeout: 2500 }, (_err, stdout) => {
            const txt = String(stdout || "");
            const dt = Math.round((performance.now() - t0) * 100) / 100;
            const fromM = txt.match(/From\s+([0-9a-fA-F.:]+).*Time to live exceeded|From\s+([0-9a-fA-F.:]+).*Hop limit/i);
            const replyM = txt.match(/from\s+([0-9a-fA-F.:]+):.*time=([\d.]+)\s*ms/i);
            if (replyM) resolve({ ttl, hop_ip: replyM[1], rtt_ms: Number(replyM[2]), reached: true });
            else if (fromM) resolve({ ttl, hop_ip: fromM[1] || fromM[2], rtt_ms: dt, reached: false });
            else resolve({ ttl, hop_ip: "*", rtt_ms: null, reached: false });
          });
        });
        ttlHops.push(hopRes);
        if (hopRes.reached) break;
      }
      return sendJson(res, 200, {
        ok: pingRes.ok,
        spoke_name: SPOKE_NAME,
        target_ip: targetIp,
        kernel_route: (routeOut.stdout || routeOut.stderr || "").trim().split(/\r?\n/)[0],
        ping: pingRes,
        ttl_hops: ttlHops,
      });
    }

    // Auth
    if (m === "GET" && p === "/api/auth/me") {
      const sess = verifySession(req);
      return sendJson(res, 200, { authenticated: Boolean(sess), setup_required: isSetupRequired(), user: sess?.user || null, role: sess?.role || null });
    }
    if (m === "POST" && p === "/api/setup/complete") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      const d = JSON.parse(fs.readFileSync(INSTALL_FILE, "utf8"));
      if (d.burned || !safeEqual(crypto.createHash("sha256").update(String(b.install_key || "").trim()).digest("hex"), d.key_hash)) {
        return sendJson(res, 403, { detail: "Invalid One-Time Install Key." });
      }
      fs.writeFileSync(INSTALL_FILE, JSON.stringify({ completed: true, burned: true }));
      ADMIN_USER = String(b.username || "admin").trim();
      ADMIN_PASSWORD = String(b.password || "");
      res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(signSession(ADMIN_USER, "admin"))}; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200`);
      return sendJson(res, 200, { ok: true, user: ADMIN_USER, role: "admin" });
    }
    if (m === "POST" && p === "/api/auth/login") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      if (!safeEqual(b.username, ADMIN_USER) || !safeEqual(b.password, ADMIN_PASSWORD)) return sendJson(res, 401, { detail: "Invalid credentials." });
      res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(signSession(ADMIN_USER, "admin"))}; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200`);
      return sendJson(res, 200, { ok: true, user: ADMIN_USER, role: "admin" });
    }
    if (m === "POST" && p === "/api/auth/logout") {
      res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; Max-Age=0`);
      return sendJson(res, 200, { ok: true });
    }

    const sess = verifySession(req);
    if (!sess) return sendJson(res, 401, { detail: "Not authenticated." });

    if (m === "GET" && p === "/api/status") {
      return sendJson(res, 200, {
        spoke_name: SPOKE_NAME,
        version: CURRENT_VERSION,
        runtime: `node-${process.version}`,
        wg_show: runCmd("wg", ["show", "wg0"]).stdout || "(wg0 inactive)",
        routes_v4: runCmd("ip", ["-4", "route"]).stdout,
        routes_v6: runCmd("ip", ["-6", "route"]).stdout,
        hub_endpoints: settings.hub_endpoints,
        direct_links: settings.direct_links,
        events: settings.events,
      });
    }
    if (m === "POST" && p === "/api/config") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      if (b.wg_conf) applyWgConf(b.wg_conf);
      return sendJson(res, 200, { ok: true });
    }
    if (m === "POST" && p === "/api/ping") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      const r = await runPingProbe(b.target || "", { count: 3, timeoutSec: 1 });
      return sendJson(res, 200, r);
    }
    if (m === "GET" && p === "/api/lan/devices") {
      const devices = lanDevices.refreshNeighbors();
      return sendJson(res, 200, { ok: true, spoke_name: SPOKE_NAME, lan_interface: LAN_INTERFACE, lan_subnets: SPOKE_LAN_SUBNETS, devices });
    }
    if (m === "POST" && p === "/api/lan/discover") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      const out = await lanDevices.discoverLan({ maxHosts: Math.min(Number(b.max_hosts || 254), 512) });
      logEvent("LAN_DISCOVER", `Scanned LAN (${out.probed_ips} IPs), found ${out.discovered_count} MAC devices`);
      return sendJson(res, 200, { ...out, spoke_name: SPOKE_NAME });
    }
    if (m === "POST" && p === "/api/lan/test") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      const tcpPorts = Array.isArray(b.tcp_ports) ? b.tcp_ports : [];
      if (b.all) return sendJson(res, 200, await lanDevices.testAll({ tcpPorts }));
      return sendJson(res, 200, await lanDevices.testTarget(b.target || b.mac || b.ip || "", { tcpPorts }));
    }
    if (m === "POST" && p === "/api/lan/label") {
      const b = JSON.parse((await readRaw(req)).toString("utf8") || "{}");
      return sendJson(res, 200, { ok: true, device: lanDevices.setDeviceLabel(b.mac, b.label) });
    }
    const delLanMatch = p.match(/^\/api\/lan\/devices\/([^/]+)$/);
    if (m === "DELETE" && delLanMatch) {
      const ok = lanDevices.deleteDevice(decodeURIComponent(delLanMatch[1]));
      return sendJson(res, ok ? 200 : 404, { ok });
    }
    if (m === "GET" && p === "/api/update-check") {
      return sendJson(res, 200, { current_version: CURRENT_VERSION, latest_version: CURRENT_VERSION, update_available: false, release_url: "https://github.com/itmkoeln/vardnet/releases" });
    }

    return sendJson(res, 404, { detail: `Not found: ${m} ${p}` });
  } catch (err) {
    return sendJson(res, err?.status || 500, { detail: String(err?.message || err) });
  }
}

const PORT = Number(process.env.SPOKE_PORT || "8001");
http.createServer(handle).listen(PORT, "127.0.0.1", () => {
  console.log(`[vardnet-spoke] Node.js ${process.version} listening on 127.0.0.1:${PORT} (v${CURRENT_VERSION})`);
});
