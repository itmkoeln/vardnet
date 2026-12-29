import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const MAC_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;
const IGNORED_IFACES = new Set(["lo", "wg0", "wg-ha", "wg-direct", "tun0", "tun1", "tinc0", "nebula1"]);

export function normalizeMac(mac) {
  const s = String(mac || "").trim().toLowerCase().replace(/-/g, ":");
  return MAC_RE.test(s) ? s : "";
}

/**
 * Parses `ip -4 neigh show` or `ip -6 neigh show` output into structured neighbor entries.
 * Example line:
 *   192.168.10.25 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
 *   fd00:10::25 dev eth0 lladdr aa:bb:cc:dd:ee:ff router STALE
 */
export function parseIpNeighOutput(stdout, family = "ipv4") {
  const entries = [];
  for (const raw of String(stdout || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    const ip = parts[0];
    const devIdx = parts.indexOf("dev");
    const llIdx = parts.indexOf("lladdr");
    if (devIdx === -1 || llIdx === -1 || llIdx + 1 >= parts.length) continue;
    const dev = parts[devIdx + 1];
    if (IGNORED_IFACES.has(dev)) continue;
    const mac = normalizeMac(parts[llIdx + 1]);
    if (!mac || mac === "00:00:00:00:00:00" || mac === "ff:ff:ff:ff:ff:ff") continue;
    const state = parts[parts.length - 1].toUpperCase();
    if (state === "FAILED" || state === "INCOMPLETE") continue;
    entries.push({ ip, family, dev, mac, state });
  }
  return entries;
}

/**
 * Fallback parser for `/proc/net/arp`.
 */
export function parseProcNetArp(text) {
  const entries = [];
  const lines = String(text || "").split(/\r?\n/).slice(1);
  for (const raw of lines) {
    const parts = raw.trim().split(/\s+/);
    if (parts.length < 6) continue;
    const [ip, , flags, hwAddr, , dev] = parts;
    if (flags === "0x0" || IGNORED_IFACES.has(dev)) continue;
    const mac = normalizeMac(hwAddr);
    if (!mac || mac === "00:00:00:00:00:00") continue;
    entries.push({ ip, family: "ipv4", dev, mac, state: "REACHABLE" });
  }
  return entries;
}

/**
 * Expands an IPv4 CIDR (capped at maxHosts, default 254) into host IPs for active ARP discovery.
 */
export function expandIpv4CidrHosts(cidr, maxHosts = 254) {
  const [ipStr, prefixStr] = String(cidr || "").trim().split("/");
  const prefix = Number(prefixStr);
  if (!ipStr || !Number.isInteger(prefix) || prefix < 16 || prefix > 30) return [];
  const octets = ipStr.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return [];
  const ipInt = (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const hostCount = Math.min((1 << (32 - prefix)) - 2, maxHosts);
  const hosts = [];
  for (let i = 1; i <= hostCount; i++) {
    const h = (network + i) >>> 0;
    hosts.push(`${(h >>> 24) & 255}.${(h >>> 16) & 255}.${(h >>> 8) & 255}.${h & 255}`);
  }
  return hosts;
}

/**
 * Executes a real ICMP/ICMPv6 ping probe and returns parsed reachability, avg RTT (ms), and packet loss (%).
 */
export function runPingProbe(targetIp, { count = 2, timeoutSec = 1 } = {}) {
  return new Promise((resolve) => {
    const ip = String(targetIp || "").trim();
    const isV6 = ip.includes(":");
    if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) {
      return resolve({ ok: false, target: ip, rtt_ms: null, loss_pct: 100, error: "Invalid IP address" });
    }
    const args = isV6
      ? ["-6", "-c", String(count), "-W", String(timeoutSec), ip]
      : ["-c", String(count), "-W", String(timeoutSec), ip];
    execFile("ping", args, { timeout: (count * timeoutSec + 3) * 1000 }, (err, stdout, stderr) => {
      const out = String(stdout || "");
      const lossMatch = out.match(/(\d+(?:\.\d+)?)%\s+packet loss/i);
      const lossPct = lossMatch ? Number(lossMatch[1]) : err ? 100 : 0;
      const rttMatch = out.match(/(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev)?\s*=\s*[\d.]+\/([\d.]+)\//i)
        || out.match(/time=([\d.]+)\s*ms/i);
      const rttMs = rttMatch ? Math.round(Number(rttMatch[1]) * 100) / 100 : null;
      const ok = !err && lossPct < 100;
      resolve({
        ok,
        target: ip,
        family: isV6 ? "ipv6" : "ipv4",
        rtt_ms: rttMs,
        loss_pct: lossPct,
        error: ok ? null : String(stderr || "").trim() || "Host unreachable",
      });
    });
  });
}

/**
 * Real native TCP connect probe (zero mocks).
 */
export function probeTcpPort(host, port, timeoutMs = 1200) {
  return new Promise((resolve) => {
    const p = Number(port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      return resolve({ port: p, open: false, rtt_ms: null, error: "Invalid port" });
    }
    const t0 = performance.now();
    const sock = new net.Socket();
    let settled = false;
    const finish = (open, error = null) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ port: p, open, rtt_ms: open ? Math.round((performance.now() - t0) * 100) / 100 : null, error });
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => finish(true));
    sock.once("timeout", () => finish(false, "timeout"));
    sock.once("error", (err) => finish(false, err.code || err.message));
    sock.connect(p, host);
  });
}

async function runPool(items, concurrency, fn) {
  const results = [];
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

export class LanDeviceManager {
  constructor(storePath, { lanInterface = "eth0", lanSubnets = [] } = {}) {
    this.storePath = String(storePath);
    this.lanInterface = lanInterface || "eth0";
    this.lanSubnets = Array.isArray(lanSubnets) ? lanSubnets : [];
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    this._devices = {};
    this._load();
  }

  _load() {
    if (!fs.existsSync(this.storePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      if (parsed && typeof parsed === "object" && parsed.devices) {
        this._devices = parsed.devices;
      }
    } catch {
      this._devices = {};
    }
  }

  _save() {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    fs.writeFileSync(
      this.storePath,
      JSON.stringify({ updated_at: new Date().toISOString(), lan_interface: this.lanInterface, devices: this._devices }, null, 2),
      "utf8"
    );
  }

  _readKernelNeighbors() {
    let entries = [];
    try {
      const out4 = execFileSync("ip", ["-4", "neigh", "show"], { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
      entries = entries.concat(parseIpNeighOutput(out4, "ipv4"));
    } catch {
      // Fallback to /proc/net/arp if iproute2 fails
      try {
        entries = entries.concat(parseProcNetArp(fs.readFileSync("/proc/net/arp", "utf8")));
      } catch {
        // ignore
      }
    }
    try {
      const out6 = execFileSync("ip", ["-6", "neigh", "show"], { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
      entries = entries.concat(parseIpNeighOutput(out6, "ipv6"));
    } catch {
      // ignore
    }
    return entries;
  }

  /**
   * Merges observed kernel ARP/NDP neighbors into the persistent MAC registry.
   */
  mergeNeighbors(neighbors) {
    const now = new Date().toISOString();
    const seenMacs = new Set();

    for (const n of neighbors) {
      const mac = normalizeMac(n.mac);
      if (!mac) continue;
      seenMacs.add(mac);
      const cur = this._devices[mac] || {
        mac,
        ipv4: [],
        ipv6: [],
        dev: n.dev || this.lanInterface,
        state: n.state || "REACHABLE",
        label: "",
        first_seen: now,
        last_seen: now,
        last_test: null,
      };
      if (n.family === "ipv4" && !cur.ipv4.includes(n.ip)) cur.ipv4.push(n.ip);
      if (n.family === "ipv6" && !cur.ipv6.includes(n.ip)) cur.ipv6.push(n.ip);
      cur.dev = n.dev || cur.dev;
      // Prefer REACHABLE over STALE when a MAC has both IPv4 & IPv6 entries
      if (n.state === "REACHABLE" || cur.state === "CACHED") cur.state = n.state;
      cur.last_seen = now;
      this._devices[mac] = cur;
    }

    // Mark previously known MACs not currently in kernel neighbor cache as CACHED
    for (const [mac, dev] of Object.entries(this._devices)) {
      if (!seenMacs.has(mac)) {
        dev.state = "CACHED";
      }
    }

    this._save();
    return this.listDevices();
  }

  refreshNeighbors() {
    const neighbors = this._readKernelNeighbors();
    return this.mergeNeighbors(neighbors);
  }

  listDevices() {
    return Object.values(this._devices).sort((a, b) => {
      const aActive = a.state === "REACHABLE" ? 0 : a.state === "CACHED" ? 2 : 1;
      const bActive = b.state === "REACHABLE" ? 0 : b.state === "CACHED" ? 2 : 1;
      if (aActive !== bActive) return aActive - bActive;
      return String(a.ipv4[0] || a.ipv6[0] || a.mac).localeCompare(String(b.ipv4[0] || b.ipv6[0] || b.mac));
    });
  }

  _detectLocalIpv4Cidrs() {
    const cidrs = new Set(this.lanSubnets.filter((c) => !String(c).includes(":")));
    try {
      const out = execFileSync("ip", ["-4", "-o", "addr", "show", "dev", this.lanInterface], {
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"],
      });
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/\binet\s+(\d+\.\d+\.\d+\.\d+\/\d+)/);
        if (m) cidrs.add(m[1]);
      }
    } catch {
      // ignore
    }
    return Array.from(cidrs);
  }

  /**
   * Active LAN discovery: probes IPv4 subnet hosts + IPv6 link-local multicast to populate kernel ARP/NDP cache.
   */
  async discoverLan({ maxHosts = 254 } = {}) {
    const cidrs = this._detectLocalIpv4Cidrs();
    const targets = [];
    for (const cidr of cidrs) {
      for (const ip of expandIpv4CidrHosts(cidr, maxHosts)) {
        if (targets.length < maxHosts) targets.push(ip);
      }
    }

    // Wake up IPv4 ARP table in fast parallel batches of 32
    if (targets.length > 0) {
      await runPool(targets, 32, (ip) => runPingProbe(ip, { count: 1, timeoutSec: 1 }));
    }

    // Wake up IPv6 NDP neighbors via link-local all-nodes multicast
    await new Promise((resolve) => {
      execFile("ping", ["-6", "-c", "1", "-W", "1", `ff02::1%${this.lanInterface}`], { timeout: 2500 }, () => resolve());
    });

    const devices = this.refreshNeighbors();
    return {
      ok: true,
      lan_interface: this.lanInterface,
      scanned_cidrs: cidrs,
      probed_ips: targets.length,
      discovered_count: devices.length,
      devices,
    };
  }

  resolveTarget(target) {
    const raw = String(target || "").trim();
    const mac = normalizeMac(raw);
    if (mac && this._devices[mac]) {
      const dev = this._devices[mac];
      return { mac, ip: dev.ipv4[0] || dev.ipv6[0] || "", device: dev };
    }
    // Look up device by IP
    for (const dev of Object.values(this._devices)) {
      if (dev.ipv4.includes(raw) || dev.ipv6.includes(raw)) {
        return { mac: dev.mac, ip: raw, device: dev };
      }
    }
    return { mac: "", ip: raw, device: null };
  }

  async testTarget(target, { tcpPorts = [] } = {}) {
    const resolved = this.resolveTarget(target);
    if (!resolved.ip) {
      return { ok: false, target, mac: resolved.mac || null, error: "No IP address known for target" };
    }
    const pingRes = await runPingProbe(resolved.ip, { count: 2, timeoutSec: 1 });
    const cleanPorts = (Array.isArray(tcpPorts) ? tcpPorts : [])
      .map((p) => Number(p))
      .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
      .slice(0, 10);

    const tcpResults = [];
    for (const port of cleanPorts) {
      tcpResults.push(await probeTcpPort(resolved.ip, port, 1200));
    }

    const result = {
      ok: pingRes.ok || tcpResults.some((t) => t.open),
      mac: resolved.mac || null,
      label: resolved.device?.label || "",
      ip: resolved.ip,
      family: pingRes.family,
      icmp_ok: pingRes.ok,
      rtt_ms: pingRes.rtt_ms,
      loss_pct: pingRes.loss_pct,
      tcp_results: tcpResults,
      tested_at: new Date().toISOString(),
      error: pingRes.error,
    };

    if (resolved.mac && this._devices[resolved.mac]) {
      this._devices[resolved.mac].last_test = result;
      if (result.ok) {
        this._devices[resolved.mac].last_seen = result.tested_at;
        this._devices[resolved.mac].state = "REACHABLE";
      }
      this._save();
    }
    return result;
  }

  async testAll({ tcpPorts = [] } = {}) {
    this.refreshNeighbors();
    const list = this.listDevices();
    const results = await runPool(list, 8, (dev) => this.testTarget(dev.mac, { tcpPorts }));
    const reachable = results.filter((r) => r.ok).length;
    return {
      ok: true,
      tested: results.length,
      reachable,
      unreachable: results.length - reachable,
      results,
      devices: this.listDevices(),
    };
  }

  setDeviceLabel(mac, label) {
    const clean = normalizeMac(mac);
    if (!clean || !this._devices[clean]) throw Object.assign(new Error("Unknown MAC address."), { status: 404 });
    this._devices[clean].label = String(label || "").trim().slice(0, 64);
    this._save();
    return this._devices[clean];
  }

  deleteDevice(mac) {
    const clean = normalizeMac(mac);
    if (!clean || !this._devices[clean]) return false;
    delete this._devices[clean];
    this._save();
    return true;
  }
}
