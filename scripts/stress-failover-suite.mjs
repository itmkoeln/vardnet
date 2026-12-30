#!/usr/bin/env node
/**
 * Vard网 (VardNet) — Automated Multi-Node Live Stress & Failover Suite
 * Tests: 3 HA Hubs (Active/Active wg-ha) + 2 Dual-Stack Spokes + Spoke A/B Failover,
 *        IPv4 + IPv6 ULA/GUA Tunnel Pings, Live L3/L4 Firewall Enforcement,
 *        Live Hub #1 Kill/Failover Timing, 10-Point Regression Check & Audit Integrity.
 *
 * Usage: node scripts/stress-failover-suite.mjs [--report path/to/report.md] [--keep-up]
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function formatStressReport({ version, startedAt, finishedAt, durationSec, checks, metrics }) {
  const passed = checks.filter((c) => c.ok).length;
  const failed = checks.length - passed;
  const lines = [
    `# Vard网 (VardNet) Multi-Node Live Stress & Failover Report`,
    ``,
    `- **Version:** \`v${version}\``,
    `- **Started:** \`${startedAt}\``,
    `- **Finished:** \`${finishedAt}\` (${durationSec}s)`,
    `- **Result:** **${passed}/${checks.length} PASSED** (${failed} FAILED)`,
    ``,
    `## Key Measured Timings & Telemetry`,
    `- **Hub #1 Kill → Hub #2 Active Quorum Confirmed:** ${metrics.hubFailoverMs != null ? `${metrics.hubFailoverMs} ms` : "N/A"}`,
    `- **Hub #1 Restart Recovery:** ${metrics.hubRecoveryMs != null ? `${metrics.hubRecoveryMs} ms` : "N/A"}`,
    `- **IPv4 Tunnel Ping (Spoke ↔ Hub):** ${metrics.pingV4Ms != null ? `${metrics.pingV4Ms} ms` : "N/A"}`,
    `- **IPv6 ULA Tunnel Ping (Spoke ↔ Hub):** ${metrics.pingV6UlaMs != null ? `${metrics.pingV6UlaMs} ms` : "N/A"}`,
    `- **Live Regression Invariants:** ${metrics.regressionSummary || "N/A"}`,
    ``,
    `## Verification Matrix`,
    `| # | Phase | Check | Status | Detail |`,
    `| :---: | :--- | :--- | :---: | :--- |`,
  ];
  checks.forEach((c, idx) => {
    lines.push(`| ${idx + 1} | ${c.phase} | ${c.name} | ${c.ok ? "**PASS**" : "**FAIL**"} | ${String(c.detail || "").replace(/\|/g, "/")} |`);
  });
  return `${lines.join("\n")}\n`;
}

function runDocker(args, { env = process.env, timeout = 120000 } = {}) {
  try {
    const out = execFileSync("docker", args, { encoding: "utf8", env, stdio: ["pipe", "pipe", "pipe"], timeout });
    return { ok: true, stdout: out.trim(), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || "").trim(), stderr: String(err.stderr || err.message || "").trim() };
  }
}

function hubCurl(container, { method = "GET", reqPath, body = null, cookie = "", port = 8443, host = "127.0.0.1" }) {
  const args = ["exec", container, "curl", "-sk", "-i", "-X", method, `https://${host}:${port}${reqPath}`];
  if (cookie) args.push("-H", `Cookie: ${cookie}`);
  if (body !== null) {
    args.push("-H", "Content-Type: application/json", "-H", "X-Requested-With: VardNet", "-d", JSON.stringify(body));
  }
  const r = runDocker(args, { timeout: 15000 });
  const raw = r.stdout;
  const parts = raw.split(/\r?\n\r?\n/);
  const hdrs = parts[0] || "";
  const bodyStr = parts.slice(1).join("\n\n").trim();
  const statusM = hdrs.match(/HTTP\/\S+\s+(\d+)/);
  const status = statusM ? Number(statusM[1]) : 0;
  const setCookieM = hdrs.match(/set-cookie:\s*([^;\r\n]+)/i);
  let json = null;
  try { json = bodyStr ? JSON.parse(bodyStr) : null; } catch { /* not json */ }
  return { ok: status >= 200 && status < 300, status, headers: hdrs, cookie: setCookieM ? setCookieM[1] : "", body: bodyStr, json };
}

async function runSuite() {
  const args = process.argv.slice(2);
  const repIdx = args.indexOf("--report");
  const reportPath = repIdx !== -1 && args[repIdx + 1] ? path.resolve(args[repIdx + 1]) : path.resolve("stress-failover-report.md");
  const keepUp = args.includes("--keep-up");
  const composeFile = path.resolve("docker-compose.yml");
  const version = fs.existsSync("VERSION") ? fs.readFileSync("VERSION", "utf8").trim() : "2026.30.0.0";
  const startedAt = new Date().toISOString();
  const tStart = Date.now();
  const checks = [];
  const metrics = { hubFailoverMs: null, hubRecoveryMs: null, pingV4Ms: null, pingV6UlaMs: null, regressionSummary: null };
  const add = (phase, name, ok, detail) => {
    checks.push({ phase, name, ok: Boolean(ok), detail: String(detail || "") });
    console.log(`  [${ok ? "PASS" : "FAIL"}] [${phase}] ${name} — ${detail}`);
  };

  const haToken = crypto.randomBytes(24).toString("hex");
  const adminPass = "StressTestPQC2026!";
  const env = {
    ...process.env,
    SKIP_INSTALL_WIZARD: "true",
    ADMIN_USER: "admin",
    ADMIN_PASSWORD: adminPass,
    SPOKE_ADMIN_PASSWORD: adminPass,
    HA_SYNC_TOKEN: haToken,
    SEED_DEMO_SPOKES: "true",
  };

  console.log(`\n=== VardNet v${version} Multi-Node Live Stress & Failover Suite ===`);
  console.log("Phase 1: Starting 3 HA Hubs + 2 Dual-Stack Spokes (profile: demo)...");
  const up = runDocker(["compose", "-f", composeFile, "--profile", "demo", "up", "-d", "--build"], { env, timeout: 180000 });
  add("BOOT", "Docker Compose 5-Node Cluster Up", up.ok, up.ok ? "wg-hub, wg-hub-2, wg-hub-3, spoke-berlin, spoke-munich started" : up.stderr.slice(0, 160));
  await sleep(6000);

  // Healthz across all 5 containers
  for (const [ctr, port] of [["wg-hub", 8443], ["wg-hub-2", 8443], ["wg-hub-3", 8443], ["spoke-berlin", 8444], ["spoke-munich", 8444]]) {
    const h = hubCurl(ctr, { reqPath: "/healthz", port });
    add("HEALTH", `${ctr} /healthz`, h.ok && h.json?.ok === true, h.ok ? `v${h.json?.version} · ${h.json?.runtime}` : `HTTP ${h.status}`);
  }

  // Phase 2: Internet-Facing Security Invariants
  const extHa = hubCurl("wg-hub", { method: "POST", reqPath: "/api/ha/sync", host: "172.30.0.10", body: {} });
  add("SECURITY", "External WAN /api/ha/sync blocked (HTTP 403)", extHa.status === 403, `HTTP ${extHa.status}`);

  const login = hubCurl("wg-hub", { method: "POST", reqPath: "/api/auth/login", body: { username: "admin", password: adminPass } });
  add("AUTH", "Hub #1 Admin Login & Session Cookie", login.ok && Boolean(login.cookie), login.ok ? "Authenticated" : `HTTP ${login.status}: ${login.body.slice(0, 80)}`);
  const cookie = login.cookie;

  // Phase 3: WireGuard Dual-Stack Tunnel & IPv4/IPv6 ULA Pings
  const spokesRes = hubCurl("wg-hub", { reqPath: "/api/spokes", cookie });
  let berlin = (spokesRes.json || []).find((s) => /berlin/i.test(s.name));
  let munich = (spokesRes.json || []).find((s) => /munich/i.test(s.name));
  if (!berlin) {
    const cr = hubCurl("wg-hub", { method: "POST", reqPath: "/api/spokes", cookie, body: { name: "spoke-berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"] } });
    if (cr.ok) berlin = cr.json;
  }
  if (!munich) {
    const cr = hubCurl("wg-hub", { method: "POST", reqPath: "/api/spokes", cookie, body: { name: "spoke-munich", lan_subnets: ["172.30.20.0/24", "fd00:20::/64", "2001:db8:20::/64"] } });
    if (cr.ok) munich = cr.json;
  }
  add("TOPOLOGY", "Demo Spokes Provisioned on Hub #1", Boolean(berlin && munich), `berlin=${berlin?.tunnel_ip_v4 || "none"}, munich=${munich?.tunnel_ip_v4 || "none"}`);

  if (berlin && munich) {
    // Push rendered wg0.conf to both Spokes
    for (const [spObj, ctr] of [[berlin, "spoke-berlin"], [munich, "spoke-munich"]]) {
      const cfg = hubCurl("wg-hub", { reqPath: `/api/spokes/${spObj.id}/config`, cookie });
      const spLogin = hubCurl(ctr, { method: "POST", reqPath: "/api/auth/login", port: 8444, body: { username: "admin", password: adminPass } });
      if (cfg.ok && cfg.json?.wg_conf && spLogin.cookie) {
        hubCurl(ctr, { method: "POST", reqPath: "/api/config", port: 8444, cookie: spLogin.cookie, body: { wg_conf: cfg.json.wg_conf } });
      }
    }
    await sleep(3000);

    const p4 = runDocker(["exec", "spoke-berlin", "ping", "-c", "2", "-W", "2", "10.100.0.1"]);
    const rtt4 = (p4.stdout.match(/time=([\d.]+)\s*ms/i) || [])[1];
    metrics.pingV4Ms = rtt4 ? Number(rtt4) : null;
    add("PING", "Spoke-Berlin -> Hub IPv4 Tunnel (10.100.0.1)", p4.ok, p4.ok ? `RTT ${rtt4 || "?"} ms` : p4.stderr.slice(0, 100));

    const p6 = runDocker(["exec", "spoke-berlin", "ping", "-6", "-c", "2", "-W", "2", "fd10:100::1"]);
    const rtt6 = (p6.stdout.match(/time=([\d.]+)\s*ms/i) || [])[1];
    metrics.pingV6UlaMs = rtt6 ? Number(rtt6) : null;
    add("PING", "Spoke-Berlin -> Hub IPv6 ULA Tunnel (fd10:100::1)", p6.ok, p6.ok ? `RTT ${rtt6 || "?"} ms` : p6.stderr.slice(0, 100));

    // Phase 4: Live L3/L4 Firewall Rule & 5-Tuple Evaluation
    const fwAdd = hubCurl("wg-hub", {
      method: "POST",
      reqPath: "/api/firewall/rules",
      cookie,
      body: { name: "Stress-Drop-SSH", priority: 10, action: "DROP", protocol: "tcp", source: `spoke:${berlin.id}`, destination: `spoke:${munich.id}`, dport: "22", log_drops: true },
    });
    const fwEval = hubCurl("wg-hub", {
      method: "POST",
      reqPath: "/api/firewall/evaluate",
      cookie,
      body: { src_ip: "172.30.10.1", dst_ip: "172.30.20.1", protocol: "tcp", dport: 22 },
    });
    add("FIREWALL", "Live L3/L4 DROP Rule Applied & Verified", fwAdd.ok && fwEval.json?.action === "DROP", `Rule=${fwAdd.json?.id} · Eval=${fwEval.json?.action}`);
    if (fwAdd.json?.id) hubCurl("wg-hub", { method: "DELETE", reqPath: `/api/firewall/rules/${fwAdd.json.id}`, cookie });
  }

  // Phase 5: Live Spoke A/B Failover Group & Election
  const spA = hubCurl("wg-hub", { method: "POST", reqPath: "/api/spokes", cookie, body: { name: "stress-ab-a", lan_subnets: ["10.99.1.0/24"], failover_group: "stress-ab", failover_role: "A" } });
  const spB = hubCurl("wg-hub", { method: "POST", reqPath: "/api/spokes", cookie, body: { name: "stress-ab-b", lan_subnets: ["10.99.1.0/24"], failover_group: "stress-ab", failover_role: "B" } });
  const sw = spB.ok ? hubCurl("wg-hub", { method: "POST", reqPath: "/api/spoke-failover/stress-ab/switch", cookie, body: { spoke_id: spB.json?.id } }) : { ok: false };
  add("SPOKE-AB", "Spoke A/B Shared-LAN Creation & Live Switch (A -> B)", spA.ok && spB.ok && sw.ok, `Switched stress-ab to B (${spB.json?.id || "err"})`);
  if (spA.json?.id) hubCurl("wg-hub", { method: "DELETE", reqPath: `/api/spokes/${spA.json.id}`, cookie });
  if (spB.json?.id) hubCurl("wg-hub", { method: "DELETE", reqPath: `/api/spokes/${spB.json.id}`, cookie });

  // Phase 6: 10-Point Regression Check & Audit Chain Integrity
  const reg = hubCurl("wg-hub", { method: "POST", reqPath: "/api/regression/run", cookie, body: {} });
  metrics.regressionSummary = reg.json ? `${reg.json.passed}/${reg.json.total} PASS` : "ERROR";
  add("REGRESSION", "10-Point Live Production Regression Suite", reg.ok && reg.json?.ok === true, metrics.regressionSummary);

  // Phase 7: Live Hub #1 Kill & Hub #2 Failover Continuity Timing
  const tKill = Date.now();
  const stopH1 = runDocker(["stop", "wg-hub"]);
  let h2Ok = false;
  for (let i = 0; i < 10; i++) {
    const h2 = hubCurl("wg-hub-2", { reqPath: "/healthz" });
    if (h2.ok && h2.json?.active === true) { h2Ok = true; break; }
    await sleep(500);
  }
  metrics.hubFailoverMs = Date.now() - tKill;
  add("HA-FAILOVER", "Kill Hub #1 -> Hub #2 Active Continuity", stopH1.ok && h2Ok, `Hub #2 active in ${metrics.hubFailoverMs} ms`);

  const tRec = Date.now();
  runDocker(["start", "wg-hub"]);
  let h1Back = false;
  for (let i = 0; i < 15; i++) {
    const h1 = hubCurl("wg-hub", { reqPath: "/healthz" });
    if (h1.ok && h1.json?.ok === true) { h1Back = true; break; }
    await sleep(500);
  }
  metrics.hubRecoveryMs = Date.now() - tRec;
  add("HA-RECOVERY", "Restart Hub #1 -> Healthy Recovery", h1Back, `Recovered in ${metrics.hubRecoveryMs} ms`);

  if (!keepUp) {
    console.log("Tearing down demo peers (keeping primary wg-hub healthy)...");
    runDocker(["compose", "-f", composeFile, "--profile", "demo", "stop", "wg-hub-2", "wg-hub-3", "spoke-berlin", "spoke-munich"]);
  }

  const finishedAt = new Date().toISOString();
  const durationSec = Math.round((Date.now() - tStart) / 100) / 10;
  const md = formatStressReport({ version, startedAt, finishedAt, durationSec, checks, metrics });
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  fs.writeFileSync(reportPath, md, "utf8");
  const failedCount = checks.filter((c) => !c.ok).length;
  console.log(`\n=== DONE: ${checks.length - failedCount}/${checks.length} PASSED (${failedCount} FAILED) · Report: ${reportPath} ===\n`);
  process.exit(failedCount === 0 ? 0 : 1);
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("stress-failover-suite.mjs")) {
  runSuite().catch((err) => {
    console.error("Stress suite crashed:", err);
    process.exit(1);
  });
}
