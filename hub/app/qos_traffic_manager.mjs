import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { PROTOCOL_INTERFACES } from "./protocols_manager.mjs";

export function defaultQosConfig() {
  return {
    enabled: false,
    prioritize_control: true,
    retention_days: 7,
    sample_interval_sec: 15,
    spoke_limits: {},    // { [spokeId]: { enabled: true, download_mbps: 100, upload_mbps: 100, priority: "high"|"normal"|"low" } }
    protocol_limits: {}, // { [proto]: { enabled: true, rate_mbps: 200, priority: "normal" } }
  };
}

const PRIO_MAP = { high: 1, normal: 2, low: 3 };

function which(bin) {
  for (const dir of (process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(path.delimiter)) {
    const full = path.join(dir, bin);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

function runTc(args) {
  const bin = which("tc");
  if (!bin) return { ok: false, stdout: "", stderr: "tc binary not installed" };
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 5000 }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

/**
 * Parses `/proc/net/dev` byte counters per network interface.
 */
export function readProcNetDevBytes() {
  const out = {};
  try {
    const lines = fs.readFileSync("/proc/net/dev", "utf8").split(/\r?\n/).slice(2);
    for (const raw of lines) {
      const idx = raw.indexOf(":");
      if (idx === -1) continue;
      const iface = raw.slice(0, idx).trim();
      const nums = raw.slice(idx + 1).trim().split(/\s+/).map(Number);
      if (nums.length >= 9) {
        out[iface] = { rx_bytes: nums[0] || 0, tx_bytes: nums[8] || 0 };
      }
    }
  } catch {
    // non-Linux host
  }
  return out;
}

export class QosTrafficManager {
  constructor({ historyPath, getStateFn, getTelemetryFn }) {
    this.historyPath = String(historyPath);
    this.getStateFn = getStateFn;
    this.getTelemetryFn = getTelemetryFn;
    this._timer = null;
    this._prevCounters = {}; // key -> { ts, rx, tx }
    this._lastApply = { applied: false, commands: 0, errors: [] };
    fs.mkdirSync(path.dirname(this.historyPath), { recursive: true });
  }

  /**
   * Builds the exact Linux `tc` HTB command list for `wg0` (per-Spoke limits + Control/DNS/SSH/ICMP priority)
   * and per-Protocol interfaces (`tun0`, `tap_se`, `nebula1`, `tinc0`).
   */
  buildTcPlan(state) {
    const cfg = { ...defaultQosConfig(), ...(state.qos || {}) };
    const wgIface = state.hub?.interface || "wg0";
    const plan = [];

    if (!cfg.enabled) {
      plan.push(["qdisc", "del", "dev", wgIface, "root"]);
      return plan;
    }

    // 1. Root HTB qdisc on wg0
    plan.push(["qdisc", "replace", "dev", wgIface, "root", "handle", "1:", "htb", "default", "30"]);
    plan.push(["class", "replace", "dev", wgIface, "parent", "1:", "classid", "1:1", "htb", "rate", "10000mbit", "ceil", "10000mbit"]);

    // 2. Priority Class 1:10 for VPN Control, DNS (53), SSH (22) & ICMP
    if (cfg.prioritize_control !== false) {
      plan.push(["class", "replace", "dev", wgIface, "parent", "1:1", "classid", "1:10", "htb", "rate", "50mbit", "ceil", "1000mbit", "prio", "0"]);
      // ICMP (proto 1)
      plan.push(["filter", "replace", "dev", wgIface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "protocol", "1", "0xff", "flowid", "1:10"]);
      // DNS UDP/53 & TCP/53
      plan.push(["filter", "replace", "dev", wgIface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dport", "53", "0xffff", "flowid", "1:10"]);
      // SSH TCP/22
      plan.push(["filter", "replace", "dev", wgIface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dport", "22", "0xffff", "flowid", "1:10"]);
    }

    // Default unshaped class 1:30
    plan.push(["class", "replace", "dev", wgIface, "parent", "1:1", "classid", "1:30", "htb", "rate", "1000mbit", "ceil", "10000mbit", "prio", "2"]);

    // 3. Per-Spoke HTB Shaping Classes (1:100+)
    let classNum = 100;
    for (const sp of state.spokes || []) {
      const lim = cfg.spoke_limits?.[sp.id];
      if (!lim || !lim.enabled) continue;
      const rate = Math.max(1, Math.min(Number(lim.download_mbps || lim.upload_mbps || 100), 10000));
      const prio = PRIO_MAP[lim.priority] ?? 2;
      const cid = `1:${classNum++}`;
      plan.push(["class", "replace", "dev", wgIface, "parent", "1:1", "classid", cid, "htb", "rate", `${rate}mbit`, "ceil", `${rate}mbit`, "prio", String(prio)]);
      if (sp.tunnel_ip_v4 && net.isIPv4(sp.tunnel_ip_v4)) {
        plan.push(["filter", "replace", "dev", wgIface, "protocol", "ip", "parent", "1:", "prio", "2", "u32", "match", "ip", "dst", `${sp.tunnel_ip_v4}/32`, "flowid", cid]);
      }
      for (const cidr of sp.lan_subnets || []) {
        if (!String(cidr).includes(":")) {
          plan.push(["filter", "replace", "dev", wgIface, "protocol", "ip", "parent", "1:", "prio", "2", "u32", "match", "ip", "dst", cidr, "flowid", cid]);
        }
      }
    }

    // 4. Per-Protocol Interface HTB Limits
    for (const [proto, lim] of Object.entries(cfg.protocol_limits || {})) {
      if (!lim || !lim.enabled) continue;
      const iface = PROTOCOL_INTERFACES[proto];
      if (!iface || iface === wgIface || iface === "ipsec" || iface.endsWith("+")) continue;
      const rate = Math.max(1, Math.min(Number(lim.rate_mbps || 200), 10000));
      const prio = PRIO_MAP[lim.priority] ?? 2;
      plan.push(["qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "20"]);
      plan.push(["class", "replace", "dev", iface, "parent", "1:", "classid", "1:20", "htb", "rate", `${rate}mbit`, "ceil", `${rate}mbit`, "prio", String(prio)]);
    }

    return plan;
  }

  applyQos(state, active = true) {
    const plan = this.buildTcPlan(active ? state : { ...state, qos: { ...(state.qos || {}), enabled: false } });
    const errors = [];
    let okCount = 0;
    for (const args of plan) {
      const r = runTc(args);
      if (r.ok) okCount++;
      else if (args[1] !== "del") errors.push(`tc ${args.join(" ")}: ${r.stderr.trim()}`);
    }
    this._lastApply = { applied: true, total_commands: plan.length, ok_commands: okCount, errors: errors.slice(0, 10), updated_at: new Date().toISOString() };
    return this._lastApply;
  }

  status(state) {
    const cfg = { ...defaultQosConfig(), ...(state.qos || {}) };
    const wgIface = state.hub?.interface || "wg0";
    const liveTc = which("tc") ? runTc(["-s", "class", "show", "dev", wgIface]).stdout : "";
    return {
      config: cfg,
      tc_installed: Boolean(which("tc")),
      last_apply: this._lastApply,
      planned_commands: this.buildTcPlan(state).map((a) => `tc ${a.join(" ")}`),
      live_tc_stats: liveTc.trim() || "(no active HTB classes on wg0)",
    };
  }

  // ===========================================================================
  // Time-Series Traffic Collector (15s sampling, configurable retention)
  // ===========================================================================
  sampleOnce() {
    const snap = this.getStateFn();
    const tel = this.getTelemetryFn ? this.getTelemetryFn() : {};
    const now = Date.now();
    const perSpoke = {};
    let totalRxMbps = 0;
    let totalTxMbps = 0;

    for (const sp of snap.spokes || []) {
      const t = tel[sp.public_key] || {};
      const rx = Number(t.rx_bytes || 0);
      const tx = Number(t.tx_bytes || 0);
      const prev = this._prevCounters[sp.id];
      let rxMbps = 0;
      let txMbps = 0;
      if (prev && now > prev.ts) {
        const dtSec = (now - prev.ts) / 1000;
        if (rx >= prev.rx) rxMbps = Math.round((((rx - prev.rx) * 8) / dtSec / 1e6) * 100) / 100;
        if (tx >= prev.tx) txMbps = Math.round((((tx - prev.tx) * 8) / dtSec / 1e6) * 100) / 100;
      }
      this._prevCounters[sp.id] = { ts: now, rx, tx };
      perSpoke[sp.id] = { rx_mbps: rxMbps, tx_mbps: txMbps };
      totalRxMbps += rxMbps;
      totalTxMbps += txMbps;
    }

    const rec = {
      ts: Math.floor(now / 1000),
      rx_mbps: Math.round(totalRxMbps * 100) / 100,
      tx_mbps: Math.round(totalTxMbps * 100) / 100,
      spokes: perSpoke,
    };
    this.appendSample(rec, Number(snap.qos?.retention_days || 7));
    return rec;
  }

  appendSample(rec, retentionDays = 7) {
    fs.mkdirSync(path.dirname(this.historyPath), { recursive: true });
    fs.appendFileSync(this.historyPath, `${JSON.stringify(rec)}\n`, "utf8");
    // Compact periodically when file grows beyond 5000 lines
    try {
      const st = fs.statSync(this.historyPath);
      if (st.size > 600 * 1024) this.pruneHistory(retentionDays);
    } catch { /* ignore */ }
  }

  pruneHistory(retentionDays = 7) {
    if (!fs.existsSync(this.historyPath)) return 0;
    const cutoff = Math.floor(Date.now() / 1000) - Math.max(1, Number(retentionDays) || 7) * 86400;
    const kept = [];
    let removed = 0;
    for (const raw of fs.readFileSync(this.historyPath, "utf8").split(/\r?\n/)) {
      if (!raw.trim()) continue;
      try {
        const obj = JSON.parse(raw);
        if (Number(obj.ts || 0) >= cutoff) kept.push(raw);
        else removed++;
      } catch { /* skip */ }
    }
    fs.writeFileSync(this.historyPath, kept.length ? `${kept.join("\n")}\n` : "", "utf8");
    return removed;
  }

  queryHistory({ timeframe = "1h", target = "all", maxPoints = 120 } = {}) {
    const tfSec = { "15m": 900, "1h": 3600, "24h": 86400, "7d": 7 * 86400 }[timeframe] || 3600;
    const cutoff = Math.floor(Date.now() / 1000) - tfSec;
    const rawPts = [];
    if (fs.existsSync(this.historyPath)) {
      for (const line of fs.readFileSync(this.historyPath, "utf8").split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const obj = JSON.parse(line);
          if (Number(obj.ts || 0) < cutoff) continue;
          const rx = target === "all" ? Number(obj.rx_mbps || 0) : Number(obj.spokes?.[target]?.rx_mbps || 0);
          const tx = target === "all" ? Number(obj.tx_mbps || 0) : Number(obj.spokes?.[target]?.tx_mbps || 0);
          rawPts.push({ ts: obj.ts, rx_mbps: rx, tx_mbps: tx });
        } catch { /* ignore */ }
      }
    }
    // Downsample evenly if more points than maxPoints
    let points = rawPts;
    if (rawPts.length > maxPoints) {
      const step = rawPts.length / maxPoints;
      points = [];
      for (let i = 0; i < maxPoints; i++) points.push(rawPts[Math.floor(i * step)]);
    }
    const peakRx = points.reduce((m, p) => Math.max(m, p.rx_mbps), 0);
    const peakTx = points.reduce((m, p) => Math.max(m, p.tx_mbps), 0);
    const avgRx = points.length ? Math.round((points.reduce((s, p) => s + p.rx_mbps, 0) / points.length) * 100) / 100 : 0;
    const avgTx = points.length ? Math.round((points.reduce((s, p) => s + p.tx_mbps, 0) / points.length) * 100) / 100 : 0;
    return { timeframe, target, count: points.length, peak_rx_mbps: peakRx, peak_tx_mbps: peakTx, avg_rx_mbps: avgRx, avg_tx_mbps: avgTx, points };
  }

  start() {
    if (this._timer) return;
    this._timer = setInterval(() => {
      try { this.sampleOnce(); } catch { /* ignore */ }
    }, 15000);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) { clearInterval(this._timer); this._timer = null; }
  }
}
