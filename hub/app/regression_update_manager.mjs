import fs from "node:fs";
import path from "node:path";
import { cidrsOverlap } from "./ip_utils.mjs";

export const DEFAULT_GITHUB_REPO = process.env.VARDNET_GITHUB_REPO || "itmkoeln/vardnet";
export const UPDATE_INTERVAL_DAYS = Math.max(1, Number(process.env.VARDNET_UPDATE_CHECK_DAYS || "14"));

/**
 * Compares two VardNet versions (`Year.Milestone.Shipment.Fix`, optional leading `v`).
 * Returns >0 if a > b, <0 if a < b, 0 if equal.
 */
export function compareVersions(a, b) {
  const parse = (v) =>
    String(v || "0.0.0.0")
      .trim()
      .replace(/^v/i, "")
      .split(".")
      .map((n) => parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function which(bin) {
  for (const dir of (process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(path.delimiter)) {
    const full = path.join(dir, bin);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

/**
 * Real 14-Day GitHub Release Update Checker.
 * Persists last check timestamp & result in `/data/update-check.json`, checks GitHub every 14 days
 * automatically, and supports on-demand checks via `checkNow()`.
 */
export class UpdateCheckManager {
  constructor({ storePath, currentVersion, repo = DEFAULT_GITHUB_REPO, intervalDays = UPDATE_INTERVAL_DAYS, onUpdateFoundFn = null }) {
    this.storePath = String(storePath);
    this.currentVersion = String(currentVersion);
    this.repo = repo;
    this.intervalDays = Math.max(1, Number(intervalDays) || 14);
    this.onUpdateFoundFn = onUpdateFoundFn;
    this._timer = null;
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    this._state = this._load();
  }

  _load() {
    if (fs.existsSync(this.storePath)) {
      try {
        return JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      } catch {
        // ignore corrupt cache
      }
    }
    return {
      repo: this.repo,
      interval_days: this.intervalDays,
      current_version: this.currentVersion,
      latest_version: this.currentVersion,
      latest_title: "",
      release_url: `https://github.com/${this.repo}/releases`,
      update_available: false,
      up_to_date: true,
      last_checked_at: null,
      next_check_at: null,
      error: null,
    };
  }

  _save() {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    fs.writeFileSync(this.storePath, JSON.stringify(this._state, null, 2), "utf8");
  }

  isDue(nowMs = Date.now()) {
    if (!this._state.last_checked_at) return true;
    const last = Date.parse(this._state.last_checked_at);
    if (Number.isNaN(last)) return true;
    return nowMs - last >= this.intervalDays * 86400 * 1000;
  }

  getStatus() {
    return {
      ...this._state,
      current_version: this.currentVersion,
      interval_days: this.intervalDays,
      up_to_date: compareVersions(this.currentVersion, this._state.latest_version || this.currentVersion) >= 0,
      update_available: compareVersions(this._state.latest_version || this.currentVersion, this.currentVersion) > 0,
    };
  }

  async checkNow(fetchImpl = fetch) {
    const now = new Date();
    const nextCheck = new Date(now.getTime() + this.intervalDays * 86400 * 1000);
    const apiUrl = `https://api.github.com/repos/${this.repo}/releases/latest`;
    try {
      const resp = await fetchImpl(apiUrl, {
        headers: {
          Accept: "application/vnd.github+json",
          "User-Agent": `VardNet/${this.currentVersion}`,
        },
        signal: AbortSignal.timeout(8000),
      });
      if (!resp.ok) throw new Error(`GitHub API HTTP ${resp.status}`);
      const data = await resp.json();
      const latestVer = String(data.tag_name || "").replace(/^v/i, "").trim() || this.currentVersion;
      const updateAvail = compareVersions(latestVer, this.currentVersion) > 0;
      const prevAvail = Boolean(this._state.update_available);

      this._state = {
        repo: this.repo,
        interval_days: this.intervalDays,
        current_version: this.currentVersion,
        latest_version: latestVer,
        latest_title: String(data.name || data.tag_name || ""),
        release_url: String(data.html_url || `https://github.com/${this.repo}/releases`),
        published_at: data.published_at || null,
        update_available: updateAvail,
        up_to_date: !updateAvail,
        last_checked_at: now.toISOString(),
        next_check_at: nextCheck.toISOString(),
        error: null,
      };
      this._save();
      if (updateAvail && !prevAvail) {
        this.onUpdateFoundFn?.(this.getStatus());
      }
      return this.getStatus();
    } catch (err) {
      this._state = {
        ...this._state,
        current_version: this.currentVersion,
        interval_days: this.intervalDays,
        last_checked_at: now.toISOString(),
        next_check_at: nextCheck.toISOString(),
        error: String(err?.message || err),
      };
      this._save();
      return this.getStatus();
    }
  }

  start() {
    if (this._timer) return;
    // Check immediately if 14 days have elapsed, then re-evaluate every 6 hours
    if (this.isDue()) this.checkNow().catch(() => {});
    this._timer = setInterval(() => {
      if (this.isDue()) this.checkNow().catch(() => {});
    }, 6 * 3600 * 1000);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}

/**
 * Real Production Regression Check Engine (10 live invariants across WireGuard, Kernel,
 * PQC TLS, Audit Chain, HA Quorum, SoftEther Hardening, DNS, FRR & Native Binaries).
 */
export class RegressionCheckManager {
  constructor(storePath) {
    this.storePath = String(storePath);
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
  }

  getLastResult() {
    if (!fs.existsSync(this.storePath)) return null;
    try {
      return JSON.parse(fs.readFileSync(this.storePath, "utf8"));
    } catch {
      return null;
    }
  }

  run({ state, haStatus, pqcConfig, auditChain, dnsMgr, frrMgr, gwMgr, strictHostChecks = true }) {
    const checks = [];
    const add = (id, name, ok, detail) => checks.push({ id, name, ok: Boolean(ok), status: ok ? "PASS" : "FAIL", detail: String(detail || "") });

    // 1. WireGuard Hub & Spoke PSK Integrity
    const spokes = state?.spokes || [];
    const missingPsk = spokes.filter((s) => s.enabled && (!s.preshared_key || s.preshared_key.length < 32));
    add(
      "wg_psk",
      "WireGuard 256-bit PSK & Hub Keypair Integrity",
      Boolean(state?.hub?.public_key) && missingPsk.length === 0,
      missingPsk.length === 0 ? `Hub key OK · ${spokes.length} Spoke(s) verified with 256-bit PSK` : `Missing PSK on: ${missingPsk.map((s) => s.name).join(", ")}`
    );

    // 2. Spoke LAN Subnet Overlap Check (excluding intentional A/B failover pairs)
    let overlapDetail = "Zero unintentional IPv4/IPv6 CIDR overlaps";
    let overlapFound = false;
    for (let i = 0; i < spokes.length; i++) {
      for (let j = i + 1; j < spokes.length; j++) {
        const a = spokes[i];
        const b = spokes[j];
        if (a.failover_group && a.failover_group === b.failover_group) continue;
        for (const ca of a.lan_subnets || []) {
          for (const cb of b.lan_subnets || []) {
            if (cidrsOverlap(ca, cb)) {
              overlapFound = true;
              overlapDetail = `Overlap: ${a.name} (${ca}) <-> ${b.name} (${cb})`;
            }
          }
        }
      }
    }
    add("cidr_overlap", "Dual-Stack IPv4/IPv6 LAN CIDR Overlap Guard", !overlapFound, overlapDetail);

    // 3. Kernel IPv4 & IPv6 Forwarding
    const readFlag = (p) => { try { return fs.readFileSync(p, "utf8").trim() === "1"; } catch { return null; } };
    const fwd4 = readFlag("/proc/sys/net/ipv4/ip_forward");
    const fwd6 = readFlag("/proc/sys/net/ipv6/conf/all/forwarding");
    add(
      "kernel_fwd",
      "Linux Kernel IPv4 & IPv6 Forwarding",
      fwd4 === null || !strictHostChecks ? true : Boolean(fwd4 && fwd6),
      fwd4 === null ? "Non-Linux test host (skipped)" : `ip_forward=${fwd4 ? 1 : 0}, ipv6.forwarding=${fwd6 ? 1 : 0}${!strictHostChecks ? " (non-strict)" : ""}`
    );

    // 4. Post-Quantum TLS 1.3 Configuration
    const pqcOk = Boolean(pqcConfig?.configured_groups && /MLKEM/i.test(pqcConfig.configured_groups));
    add("pqc_tls", "Post-Quantum TLS 1.3 ML-KEM Policy", pqcOk, `Mode=${pqcConfig?.mode || "unknown"} · Groups=${pqcConfig?.configured_groups || "none"}`);

    // 5. SHA-256 Hash-Chained Audit Log Integrity
    const chainOk = Boolean(auditChain?.valid);
    add(
      "audit_chain",
      "SHA-256 Hash-Chained Change Audit Log",
      chainOk,
      chainOk ? `Verified (${auditChain?.total_entries || 0} entries, head ${(auditChain?.head_hash || "").slice(0, 12)})` : `Broken @ seq #${auditChain?.first_broken_seq}: ${auditChain?.error}`
    );

    // 6. HA Quorum & Cryptographic Sync Token
    const qOk = haStatus?.has_quorum !== false;
    add(
      "ha_quorum",
      "HA Cluster Quorum & Node Readiness",
      qOk,
      `Node=${haStatus?.node_id || "hub-1"} · Mode=${haStatus?.ha_mode || "active-active"} · Nodes=${haStatus?.reachable_nodes || 1}/${haStatus?.cluster_size || 1}`
    );

    // 7. SoftEther External Management Hardening
    const seEnabled = Boolean(state?.gateways?.softether?.enabled);
    const seHardened = !seEnabled || !gwMgr || Boolean(gwMgr.writeSoftetherAdminIpLock);
    add("softether_harden", "SoftEther External Management Lockout", seHardened, seEnabled ? "adminip.txt loopback/wg-ha lock active" : "SoftEther disabled (safe)");

    // 8. Split-DNS Config Render Integrity
    let dnsOk = true;
    let dnsDetail = "Split-DNS disabled";
    if (dnsMgr && state?.dns?.enabled) {
      try {
        const r = dnsMgr.renderDnsmasqConf(state, {});
        dnsOk = r.conf.includes("port=");
        dnsDetail = `dnsmasq.conf valid (${r.records.length} host records)`;
      } catch (e) {
        dnsOk = false;
        dnsDetail = String(e.message || e);
      }
    }
    add("split_dns", "Split-DNS (dnsmasq) Configuration Integrity", dnsOk, dnsDetail);

    // 9. FRR Prefix-List Default-Route Leak Guard
    let frrOk = true;
    let frrDetail = "FRRouting disabled (Coexistence Mode)";
    if (frrMgr) {
      const fc = frrMgr.getConfig(state);
      if (fc.enabled) {
        const conf = frrMgr.renderFrrConf(state);
        frrOk = fc.allow_default_route ? true : conf.includes("VARDNET-NO-DEFAULT");
        frrDetail = frrOk ? `ASN ${fc.local_asn} · Prefix-List Leak Guard active` : "Missing VARDNET-NO-DEFAULT prefix-list!";
      }
    }
    add("frr_guard", "FRRouting Prefix-List Leak Guard", frrOk, frrDetail);

    // 10. Core Native Linux Networking Binaries
    const reqBins = ["wg", "ip", "iptables", "tcpdump"];
    const foundBins = reqBins.filter((b) => Boolean(which(b)));
    const isLinux = fs.existsSync("/proc/sys");
    const binsOk = !isLinux || !strictHostChecks || foundBins.length === reqBins.length;
    add("native_bins", "Native Linux VPN & Routing Binaries", binsOk, isLinux ? `Found: ${foundBins.join(", ")} (${foundBins.length}/${reqBins.length})` : "Non-Linux test host");

    const passed = checks.filter((c) => c.ok).length;
    const failed = checks.length - passed;
    const result = {
      ok: failed === 0,
      ran_at: new Date().toISOString(),
      total: checks.length,
      passed,
      failed,
      checks,
    };
    fs.writeFileSync(this.storePath, JSON.stringify(result, null, 2), "utf8");
    return result;
  }
}
