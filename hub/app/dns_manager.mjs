import { execFile, spawn } from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

export const BLOCKLIST_PRESETS = {
  stevenblack: {
    id: "stevenblack",
    name: "StevenBlack Unified Hosts (Ads + Malware)",
    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    format: "hosts",
  },
  oisd_small: {
    id: "oisd_small",
    name: "OISD Small (Ads & Trackers)",
    url: "https://small.oisd.nl/domainswild2",
    format: "domains",
  },
  urlhaus_malware: {
    id: "urlhaus_malware",
    name: "abuse.ch URLHaus Malware Domains",
    url: "https://urlhaus.abuse.ch/downloads/hostfile/",
    format: "hosts",
  },
};

export function defaultDnsConfig() {
  return {
    enabled: false,
    listen_port: 53,
    local_domain: "vardnet.intern",
    upstream_servers: ["9.9.9.9", "1.1.1.1", "2606:4700:4700::1111"],
    auto_spoke_records: true,
    auto_mac_records: true,
    push_hub_dns_to_clients: false,
    split_domains: [], // [{ domain: "berlin.corp", server_ip: "172.30.10.53" }]
    host_records: [],  // [{ hostname: "nas.vardnet.intern", ip: "172.30.10.20" }]
    blocklist_presets: [], // ["stevenblack", "oisd_small", "urlhaus_malware"]
    custom_blocklist: [],
    custom_allowlist: [],
    auto_refresh_daily: true,
    last_blocklist_refresh: null,
    blocked_domain_count: 0,
  };
}

function which(bin) {
  for (const dir of (process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(path.delimiter)) {
    const full = path.join(dir, bin);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

function sanitizeLabel(s) {
  return String(s || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

function isValidDomain(d) {
  const s = String(d || "").trim().toLowerCase();
  return s.length > 0 && s.length <= 253 && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(s);
}

/**
 * Parses hosts-file (`0.0.0.0 ads.example.com`) or plain domain-list formats into clean domain names.
 */
export function parseBlocklistText(text, maxDomains = 150000) {
  const out = new Set();
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.split("#")[0].trim();
    if (!line) continue;
    let dom = "";
    const parts = line.split(/\s+/);
    if (parts.length >= 2 && (parts[0] === "0.0.0.0" || parts[0] === "127.0.0.1" || parts[0] === "::" || parts[0] === "::1")) {
      dom = parts[1].toLowerCase();
    } else if (parts.length === 1) {
      dom = parts[0].replace(/^\*\./, "").toLowerCase();
    }
    if (!dom || dom === "localhost" || dom === "localhost.localdomain" || dom === "broadcasthost" || !dom.includes(".")) continue;
    if (isValidDomain(dom)) {
      out.add(dom);
      if (out.size >= maxDomains) break;
    }
  }
  return out;
}

export class DnsManager {
  constructor(baseDir = "/data/dns", logDir = "/data/logs") {
    this.baseDir = String(baseDir);
    this.logDir = String(logDir);
    this.confPath = path.join(this.baseDir, "dnsmasq.conf");
    this.blocklistPath = path.join(this.baseDir, "blocklists.conf");
    this.hostsPath = path.join(this.baseDir, "vardnet.hosts");
    this._proc = null;
    this._error = null;
    this._dailyTimer = null;
    fs.mkdirSync(this.baseDir, { recursive: true });
    fs.mkdirSync(this.logDir, { recursive: true });
  }

  isInstalled() {
    return Boolean(which("dnsmasq"));
  }

  isRunning() {
    return Boolean(this._proc && this._proc.exitCode === null);
  }

  status(state) {
    const cfg = { ...defaultDnsConfig(), ...(state.dns || {}) };
    return {
      ...cfg,
      installed: this.isInstalled(),
      running: this.isRunning(),
      pid: this.isRunning() ? this._proc.pid : null,
      error: this._error,
      presets_catalog: Object.values(BLOCKLIST_PRESETS),
    };
  }

  /**
   * Builds auto-generated + custom A/AAAA host records for Hub, Spokes, labeled Spoke LAN MAC devices,
   * and direct user-configured IP/host records.
   */
  buildHostRecords(state, spokeLanCache = {}) {
    const cfg = { ...defaultDnsConfig(), ...(state.dns || {}) };
    const domain = isValidDomain(cfg.local_domain) ? cfg.local_domain.toLowerCase() : "vardnet.intern";
    const records = [];
    const seen = new Set();
    const addRec = (fqdn, ip, source) => {
      const cleanIp = String(ip || "").trim();
      const cleanFqdn = String(fqdn || "").trim().toLowerCase();
      if (!cleanFqdn || !isValidDomain(cleanFqdn) || (!net.isIPv4(cleanIp) && !net.isIPv6(cleanIp))) return;
      const key = `${cleanFqdn}|${cleanIp}`;
      if (seen.has(key)) return;
      seen.add(key);
      records.push({ hostname: cleanFqdn, ip: cleanIp, family: cleanIp.includes(":") ? "AAAA" : "A", source });
    };

    if (cfg.auto_spoke_records !== false) {
      const hubNode = sanitizeLabel(process.env.HA_NODE_ID || "hub-1") || "hub-1";
      if (state.hub?.tunnel_ip_v4) {
        addRec(`${hubNode}.${domain}`, state.hub.tunnel_ip_v4, "hub");
        addRec(`hub.${domain}`, state.hub.tunnel_ip_v4, "hub");
      }
      if (state.hub?.tunnel_ip_v6) {
        addRec(`${hubNode}.${domain}`, state.hub.tunnel_ip_v6, "hub");
        addRec(`hub.${domain}`, state.hub.tunnel_ip_v6, "hub");
      }
      for (const sp of state.spokes || []) {
        if (!sp.enabled) continue;
        const spLbl = sanitizeLabel(sp.name);
        if (!spLbl) continue;
        if (sp.tunnel_ip_v4) addRec(`${spLbl}.${domain}`, sp.tunnel_ip_v4, `spoke:${sp.name}`);
        if (sp.tunnel_ip_v6) addRec(`${spLbl}.${domain}`, sp.tunnel_ip_v6, `spoke:${sp.name}`);

        if (cfg.auto_mac_records !== false) {
          const cached = spokeLanCache?.[sp.id]?.devices || [];
          for (const dev of cached) {
            const devLbl = sanitizeLabel(dev.label);
            if (!devLbl) continue;
            for (const ip4 of dev.ipv4 || []) addRec(`${devLbl}.${spLbl}.${domain}`, ip4, `mac:${dev.mac}`);
            for (const ip6 of dev.ipv6 || []) addRec(`${devLbl}.${spLbl}.${domain}`, ip6, `mac:${dev.mac}`);
          }
        }
      }
    }

    // Direct user-defined IPv4/IPv6 host records
    for (const r of cfg.host_records || []) {
      const host = String(r.hostname || "").trim().toLowerCase();
      const fqdn = host.includes(".") ? host : `${host}.${domain}`;
      addRec(fqdn, r.ip, "custom");
    }
    return records;
  }

  renderDnsmasqConf(state, spokeLanCache = {}) {
    const cfg = { ...defaultDnsConfig(), ...(state.dns || {}) };
    const domain = isValidDomain(cfg.local_domain) ? cfg.local_domain.toLowerCase() : "vardnet.intern";
    const port = Math.max(1, Math.min(Number(cfg.listen_port || 53), 65535));
    const lines = [
      "# Generated by VardNet Hub — Native Split-DNS & Ad/Threat-Filter (dnsmasq)",
      `port=${port}`,
      "domain-needed",
      "bogus-priv",
      "no-resolv",
      "no-hosts",
      "bind-dynamic",
      "cache-size=4096",
      `domain=${domain}`,
      `local=/${domain}/`,
      "listen-address=127.0.0.1",
      "listen-address=::1",
    ];
    if (state.hub?.tunnel_ip_v4) lines.push(`listen-address=${state.hub.tunnel_ip_v4}`);
    if (state.hub?.tunnel_ip_v6) lines.push(`listen-address=${state.hub.tunnel_ip_v6}`);

    // Upstream DNS servers (IPv4 & IPv6)
    const upstreams = (cfg.upstream_servers || []).map((s) => String(s).trim()).filter((s) => net.isIPv4(s) || net.isIPv6(s));
    for (const u of upstreams.length ? upstreams : ["9.9.9.9", "1.1.1.1"]) {
      lines.push(`server=${u}`);
    }

    // Split-DNS domain forwarding (supports direct IPv4/IPv6 target DNS servers)
    for (const sp of cfg.split_domains || []) {
      const dom = String(sp.domain || "").trim().toLowerCase().replace(/^\.+/, "");
      const srv = String(sp.server_ip || "").trim();
      if (isValidDomain(dom) && (net.isIPv4(srv) || net.isIPv6(srv))) {
        lines.push(`server=/${dom}/${srv}`);
      }
    }

    // Custom Allowlist overrides blocklists by forwarding to upstream (#)
    for (const allow of cfg.custom_allowlist || []) {
      const dom = String(allow || "").trim().toLowerCase();
      if (isValidDomain(dom)) lines.push(`server=/${dom}/#`);
    }

    // Custom Blocklist domains
    for (const blk of cfg.custom_blocklist || []) {
      const dom = String(blk || "").trim().toLowerCase();
      if (isValidDomain(dom)) {
        lines.push(`address=/${dom}/0.0.0.0`);
        lines.push(`address=/${dom}/::`);
      }
    }

    // Include downloaded blocklist preset file if present
    if (fs.existsSync(this.blocklistPath)) {
      lines.push(`conf-file=${this.blocklistPath}`);
    }

    // Include generated hosts file (Hub, Spokes, labeled LAN MACs & custom IP records)
    const records = this.buildHostRecords(state, spokeLanCache);
    const hostsText = records.map((r) => `${r.ip} ${r.hostname}`).join("\n");
    fs.mkdirSync(this.baseDir, { recursive: true });
    fs.writeFileSync(this.hostsPath, hostsText ? `${hostsText}\n` : "", "utf8");
    lines.push(`addn-hosts=${this.hostsPath}`);

    return { conf: `${lines.join("\n")}\n`, records };
  }

  /**
   * Downloads enabled blocklist presets via native fetch(), filters out custom_allowlist,
   * and writes /data/dns/blocklists.conf for dnsmasq.
   */
  async refreshBlocklists(state) {
    const cfg = { ...defaultDnsConfig(), ...(state.dns || {}) };
    const allowSet = new Set((cfg.custom_allowlist || []).map((d) => String(d).trim().toLowerCase()));
    const combined = new Set();
    const fetched = [];
    const errors = [];

    for (const presetId of cfg.blocklist_presets || []) {
      const preset = BLOCKLIST_PRESETS[presetId];
      if (!preset) continue;
      try {
        const res = await fetch(preset.url, { signal: AbortSignal.timeout(20000) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        const parsed = parseBlocklistText(text);
        for (const d of parsed) {
          if (!allowSet.has(d)) combined.add(d);
        }
        fetched.push({ id: presetId, count: parsed.size });
      } catch (err) {
        errors.push({ id: presetId, error: String(err?.message || err) });
      }
    }

    const lines = ["# VardNet Auto-Fetched DNS Blocklists"];
    for (const d of combined) {
      lines.push(`address=/${d}/0.0.0.0`);
    }
    fs.mkdirSync(this.baseDir, { recursive: true });
    fs.writeFileSync(this.blocklistPath, `${lines.join("\n")}\n`, "utf8");

    return {
      ok: errors.length === 0 || fetched.length > 0,
      blocked_domain_count: combined.size,
      fetched,
      errors,
      refreshed_at: new Date().toISOString(),
    };
  }

  stop() {
    if (this._proc && this._proc.exitCode === null) {
      try { this._proc.kill("SIGTERM"); } catch { /* ignore */ }
    }
    this._proc = null;
  }

  apply(state, active = true, spokeLanCache = {}) {
    const cfg = { ...defaultDnsConfig(), ...(state.dns || {}) };
    const { conf, records } = this.renderDnsmasqConf(state, spokeLanCache);
    fs.writeFileSync(this.confPath, conf, "utf8");

    if (!active || !cfg.enabled) {
      this.stop();
      return { running: false, records_count: records.length };
    }
    const bin = which("dnsmasq");
    if (!bin) {
      this._error = "dnsmasq binary not installed";
      return { running: false, records_count: records.length, error: this._error };
    }
    this.stop();
    try {
      const lp = path.join(this.logDir, "dnsmasq.log");
      const fd = fs.openSync(lp, "a");
      fs.writeSync(fd, `\n--- [${new Date().toISOString()}] START dnsmasq (${records.length} host records) ---\n`);
      const child = spawn(bin, ["--no-daemon", `--conf-file=${this.confPath}`], { stdio: ["ignore", fd, fd] });
      child.on("exit", () => { try { fs.closeSync(fd); } catch { /* ignore */ } });
      this._proc = child;
      this._error = null;
      return { running: true, pid: child.pid, records_count: records.length };
    } catch (err) {
      this._error = String(err?.message || err);
      return { running: false, records_count: records.length, error: this._error };
    }
  }

  /**
   * Live DNS Query Tester (supports hostnames A/AAAA/MX/TXT AND direct IPv4/IPv6 reverse PTR lookups).
   */
  async testQuery({ query, recordType = "A", serverIp = "127.0.0.1", port = 53 } = {}) {
    const q = String(query || "").trim();
    if (!q || q.startsWith("-")) throw Object.assign(new Error("Invalid query hostname or IP."), { status: 400 });
    const isIp = net.isIPv4(q) || net.isIPv6(q);
    if (!isIp && !isValidDomain(q)) {
      throw Object.assign(new Error("Query must be a valid domain name or IPv4/IPv6 address."), { status: 400 });
    }
    const ALLOWED_TYPES = new Set(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV"]);
    const rawType = isIp ? "PTR" : String(recordType || "A").trim().toUpperCase();
    const type = ALLOWED_TYPES.has(rawType) ? rawType : "A";
    const srv = net.isIPv4(serverIp) || net.isIPv6(serverIp) ? serverIp : "127.0.0.1";
    const safePort = Math.max(1, Math.min(Number(port || 53) || 53, 65535));
    const t0 = performance.now();

    const digBin = which("dig");
    if (digBin) {
      return new Promise((resolve) => {
        const args = isIp
          ? [`@${srv}`, "-p", String(safePort), "+short", "+time=2", "+tries=1", "-x", q]
          : [`@${srv}`, "-p", String(safePort), "+short", "+time=2", "+tries=1", "--", q, type];
        execFile(digBin, args, { timeout: 4000 }, (err, stdout, stderr) => {
          const dt = Math.round((performance.now() - t0) * 100) / 100;
          const answers = String(stdout || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
          resolve({
            ok: !err && answers.length > 0,
            query: q,
            type,
            server: `${srv}:${port}`,
            rtt_ms: dt,
            answers,
            blocked: answers.includes("0.0.0.0") || answers.includes("::"),
            error: err ? String(stderr || err.message).trim() : null,
          });
        });
      });
    }

    // Fallback: native Node.js 24 dns.promises.Resolver
    const resolver = new dns.promises.Resolver();
    resolver.setServers([port === 53 ? srv : `${srv}:${port}`]);
    try {
      const answers = isIp ? await resolver.reverse(q) : await resolver.resolve(q, type);
      const flat = Array.isArray(answers) ? answers.map((a) => (typeof a === "string" ? a : JSON.stringify(a))) : [String(answers)];
      return {
        ok: flat.length > 0,
        query: q,
        type,
        server: `${srv}:${port}`,
        rtt_ms: Math.round((performance.now() - t0) * 100) / 100,
        answers: flat,
        blocked: flat.includes("0.0.0.0") || flat.includes("::"),
        error: null,
      };
    } catch (err) {
      return {
        ok: false,
        query: q,
        type,
        server: `${srv}:${port}`,
        rtt_ms: Math.round((performance.now() - t0) * 100) / 100,
        answers: [],
        blocked: false,
        error: String(err?.code || err?.message || err),
      };
    }
  }
}
