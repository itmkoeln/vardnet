import { execFileSync } from "node:child_process";
import net from "node:net";
import { cidrContainsIp, parseCidr } from "./ip_utils.mjs";

export const ALLOWED_FW_ACTIONS = new Set(["ACCEPT", "DROP", "REJECT"]);
export const ALLOWED_FW_PROTOS = new Set(["all", "tcp", "udp", "icmp", "icmpv6"]);

export function defaultSiteGroups() {
  return [
    {
      id: "grp-default",
      name: "default",
      description: "Default Site Group (unrestricted)",
      isolated: false,
      allowed_groups: [],
    },
  ];
}

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 5000 }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

export function sanitizePortSpec(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (/^\d{1,5}$/.test(s)) {
    const p = Number(s);
    if (p >= 1 && p <= 65535) return String(p);
    throw new Error(`Invalid port number '${s}' (1-65535).`);
  }
  const m = s.match(/^(\d{1,5}):(\d{1,5})$/);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a >= 1 && a <= 65535 && b >= a && b <= 65535) return `${a}:${b}`;
  }
  throw new Error(`Invalid port or range '${s}' (use e.g. 443 or 8000:8080).`);
}

/**
 * Expands a rule source/destination selector (`any`, `spoke:<id>`, `group:<name>`, or explicit CIDR/IP)
 * into concrete IPv4 and IPv6 CIDR lists.
 */
export function expandTargetToCidrs(selector, state) {
  const raw = String(selector || "any").trim();
  if (!raw || raw.toLowerCase() === "any") return { any: true, v4: [], v6: [] };

  const v4 = [];
  const v6 = [];
  const addCidr = (c) => {
    const s = String(c || "").trim();
    if (!s) return;
    if (net.isIPv4(s)) { v4.push(`${s}/32`); return; }
    if (net.isIPv6(s)) { v6.push(`${s}/128`); return; }
    try {
      const parsed = parseCidr(s);
      if (parsed.version === 4 && !v4.includes(parsed.cidr)) v4.push(parsed.cidr);
      else if (parsed.version === 6 && !v6.includes(parsed.cidr)) v6.push(parsed.cidr);
    } catch { /* ignore invalid */ }
  };

  if (raw.startsWith("spoke:")) {
    const sid = raw.slice(6).trim();
    const sp = (state.spokes || []).find((s) => s.id === sid || s.name === sid);
    if (sp) {
      if (sp.tunnel_ip_v4) addCidr(sp.tunnel_ip_v4);
      if (sp.tunnel_ip_v6) addCidr(sp.tunnel_ip_v6);
      for (const c of sp.lan_subnets || []) addCidr(c);
    }
    return { any: false, v4, v6 };
  }

  if (raw.startsWith("group:")) {
    const gName = raw.slice(6).trim().toLowerCase();
    for (const sp of state.spokes || []) {
      if (String(sp.site_group || "default").toLowerCase() === gName) {
        if (sp.tunnel_ip_v4) addCidr(sp.tunnel_ip_v4);
        if (sp.tunnel_ip_v6) addCidr(sp.tunnel_ip_v6);
        for (const c of sp.lan_subnets || []) addCidr(c);
      }
    }
    return { any: false, v4, v6 };
  }

  for (const part of raw.split(",")) addCidr(part);
  return { any: false, v4, v6 };
}

/**
 * Checks whether two Site Groups are allowed to communicate under Tenant Isolation policies.
 */
export function siteGroupsCanCommunicate(groupA, groupB, siteGroups = []) {
  const a = String(groupA || "default").toLowerCase();
  const b = String(groupB || "default").toLowerCase();
  if (a === b) return true;
  const gA = (siteGroups || []).find((g) => String(g.name || "").toLowerCase() === a);
  const gB = (siteGroups || []).find((g) => String(g.name || "").toLowerCase() === b);
  if (gA?.isolated && !(gA.allowed_groups || []).map((x) => String(x).toLowerCase()).includes(b)) return false;
  if (gB?.isolated && !(gB.allowed_groups || []).map((x) => String(x).toLowerCase()).includes(a)) return false;
  return true;
}

/**
 * Deterministic 5-tuple policy evaluator (matches the exact order applied in iptables/ip6tables).
 */
export function evaluatePacket({ state, srcIp, dstIp, protocol = "tcp", dport = null }) {
  const sIp = String(srcIp || "").trim();
  const dIp = String(dstIp || "").trim();
  const proto = String(protocol || "tcp").trim().toLowerCase();
  const port = dport !== null && dport !== "" && dport !== undefined ? Number(dport) : null;
  if (!net.isIP(sIp) || !net.isIP(dIp)) {
    throw Object.assign(new Error("Valid source and destination IP addresses are required."), { status: 400 });
  }
  const family = sIp.includes(":") ? 6 : 4;
  if ((dIp.includes(":") ? 6 : 4) !== family) {
    throw Object.assign(new Error("Source and destination IP must be the same address family."), { status: 400 });
  }

  const rules = [...(state.firewall_rules || [])]
    .filter((r) => r.enabled !== false)
    .sort((a, b) => Number(a.priority || 100) - Number(b.priority || 100));

  const ipMatches = (ip, expanded) => {
    if (expanded.any) return true;
    const list = family === 4 ? expanded.v4 : expanded.v6;
    return list.some((c) => { try { return cidrContainsIp(c, ip); } catch { return false; } });
  };

  const portMatches = (rulePort, pktPort) => {
    if (!rulePort) return true;
    if (pktPort === null || Number.isNaN(pktPort)) return false;
    if (rulePort.includes(":")) {
      const [lo, hi] = rulePort.split(":").map(Number);
      return pktPort >= lo && pktPort <= hi;
    }
    return pktPort === Number(rulePort);
  };

  for (const r of rules) {
    if (r.protocol !== "all" && r.protocol !== proto) continue;
    if ((r.protocol === "tcp" || r.protocol === "udp") && !portMatches(r.dport, port)) continue;
    const srcExp = expandTargetToCidrs(r.source, state);
    const dstExp = expandTargetToCidrs(r.destination, state);
    if (ipMatches(sIp, srcExp) && ipMatches(dIp, dstExp)) {
      return {
        action: r.action,
        matched_by: "FIREWALL_RULE",
        rule_id: r.id,
        rule_name: r.name,
        priority: r.priority,
        detail: `Matched rule #${r.priority} '${r.name}' (${r.action})`,
      };
    }
  }

  // Check Site-Group / Tenant Isolation between source & destination Spokes
  const findSpokeForIp = (ip) =>
    (state.spokes || []).find((sp) => {
      if (sp.tunnel_ip_v4 === ip || sp.tunnel_ip_v6 === ip) return true;
      return (sp.lan_subnets || []).some((c) => { try { return cidrContainsIp(c, ip); } catch { return false; } });
    });

  const spSrc = findSpokeForIp(sIp);
  const spDst = findSpokeForIp(dIp);
  if (spSrc && spDst && spSrc.id !== spDst.id) {
    const gA = spSrc.site_group || "default";
    const gB = spDst.site_group || "default";
    if (!siteGroupsCanCommunicate(gA, gB, state.site_groups || [])) {
      return {
        action: "DROP",
        matched_by: "SITE_GROUP_ISOLATION",
        rule_id: null,
        rule_name: `Tenant Isolation (${gA} -> ${gB})`,
        priority: 9999,
        detail: `Blocked by Site-Group Isolation: '${gA}' cannot reach '${gB}'`,
      };
    }
  }

  return {
    action: "ACCEPT",
    matched_by: "DEFAULT_POLICY",
    rule_id: null,
    rule_name: "Default Spoke/Hub Forward",
    priority: 10000,
    detail: "No explicit DROP rule matched; permitted by default Hub forward policy",
  };
}

/**
 * Generates exact, injection-safe iptables & ip6tables rule argument arrays
 * for dedicated chains VARDNET_L4_FWD / VARDNET_L4_FWD6.
 */
export function renderIptablesPlan(state) {
  const v4Rules = [];
  const v6Rules = [];

  const sorted = [...(state.firewall_rules || [])]
    .filter((r) => r.enabled !== false)
    .sort((a, b) => Number(a.priority || 100) - Number(b.priority || 100));

  for (const r of sorted) {
    const action = ALLOWED_FW_ACTIONS.has(r.action) ? r.action : "DROP";
    const proto = ALLOWED_FW_PROTOS.has(r.protocol) ? r.protocol : "all";
    const srcExp = expandTargetToCidrs(r.source, state);
    const dstExp = expandTargetToCidrs(r.destination, state);

    const emitFamily = (fam, outArr) => {
      if (fam === 4 && proto === "icmpv6") return;
      if (fam === 6 && proto === "icmp") return;
      const srcs = srcExp.any ? [null] : fam === 4 ? srcExp.v4 : srcExp.v6;
      const dsts = dstExp.any ? [null] : fam === 4 ? dstExp.v4 : dstExp.v6;
      for (const s of srcs) {
        for (const d of dsts) {
          const base = [];
          if (s) base.push("-s", s);
          if (d) base.push("-d", d);
          if (proto !== "all") base.push("-p", proto);
          if ((proto === "tcp" || proto === "udp") && r.dport) base.push("--dport", r.dport);
          if (r.log_drops && action !== "ACCEPT") {
            outArr.push([...base, "-j", "LOG", "--log-prefix", `VARDNET_FW_${r.id.slice(0, 8)}: `, "--log-level", "4"]);
          }
          outArr.push([...base, "-j", action]);
        }
      }
    };

    emitFamily(4, v4Rules);
    emitFamily(6, v6Rules);
  }

  // Append Site-Group / Tenant Isolation DROP rules for isolated groups
  const groups = state.site_groups || [];
  const spokes = (state.spokes || []).filter((s) => s.enabled);
  for (const spA of spokes) {
    for (const spB of spokes) {
      if (spA.id === spB.id) continue;
      if (siteGroupsCanCommunicate(spA.site_group || "default", spB.site_group || "default", groups)) continue;
      const expA = expandTargetToCidrs(`spoke:${spA.id}`, state);
      const expB = expandTargetToCidrs(`spoke:${spB.id}`, state);
      for (const s of expA.v4) for (const d of expB.v4) v4Rules.push(["-s", s, "-d", d, "-j", "DROP"]);
      for (const s of expA.v6) for (const d of expB.v6) v6Rules.push(["-s", s, "-d", d, "-j", "DROP"]);
    }
  }

  return { v4Rules, v6Rules };
}

export class FirewallManager {
  constructor() {
    this.lastError = null;
    this.liveMode = false;
  }

  applyFirewall(state, active = true) {
    const { v4Rules, v6Rules } = renderIptablesPlan(state);
    if (!active) {
      this.liveMode = false;
      return { ok: true, live: false, v4_count: v4Rules.length, v6_count: v6Rules.length };
    }
    const applyChain = (bin, chain, rules) => {
      runCmd(bin, ["-N", chain]);
      const fl = runCmd(bin, ["-F", chain]);
      if (!fl.ok) return fl;
      if (!runCmd(bin, ["-C", "FORWARD", "-j", chain]).ok) {
        runCmd(bin, ["-I", "FORWARD", "1", "-j", chain]);
      }
      // Stateful fast-path for established connections
      runCmd(bin, ["-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
      for (const args of rules) {
        runCmd(bin, ["-A", chain, ...args]);
      }
      return { ok: true };
    };

    const r4 = applyChain("iptables", "VARDNET_L4_FWD", v4Rules);
    const r6 = applyChain("ip6tables", "VARDNET_L4_FWD6", v6Rules);
    this.liveMode = Boolean(r4.ok);
    this.lastError = r4.ok ? null : r4.stderr || "iptables unavailable";
    return { ok: r4.ok && r6.ok, live: this.liveMode, v4_count: v4Rules.length, v6_count: v6Rules.length, error: this.lastError };
  }

  getLiveCounters() {
    const v4 = runCmd("iptables", ["-L", "VARDNET_L4_FWD", "-vn"]);
    const v6 = runCmd("ip6tables", ["-L", "VARDNET_L4_FWD6", "-vn"]);
    return {
      live: v4.ok,
      ipv4: v4.ok ? v4.stdout : "(VARDNET_L4_FWD inactive)",
      ipv6: v6.ok ? v6.stdout : "(VARDNET_L4_FWD6 inactive)",
    };
  }
}
