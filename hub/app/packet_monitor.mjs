import { execFileSync, spawn } from "node:child_process";
import net from "node:net";

export const ALLOWED_CAPTURE_IFACES = new Set(["wg0", "wg-ha", "tun0", "tap_se", "any"]);
export const ALLOWED_CAPTURE_PROTOS = new Set(["all", "tcp", "udp", "icmp", "icmpv6"]);

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 4000 }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

/**
 * Builds an injection-safe BPF filter expression from validated structured parameters.
 */
export function buildSafeBpfFilter({ hostIp = "", protocol = "all", port = null } = {}) {
  const clauses = [];
  const ip = String(hostIp || "").trim();
  if (ip) {
    if (!net.isIPv4(ip) && !net.isIPv6(ip)) {
      throw Object.assign(new Error(`Invalid host IP filter '${ip}'.`), { status: 400 });
    }
    clauses.push(`host ${ip}`);
  }
  const proto = String(protocol || "all").trim().toLowerCase();
  if (!ALLOWED_CAPTURE_PROTOS.has(proto)) {
    throw Object.assign(new Error(`Invalid protocol filter '${proto}'.`), { status: 400 });
  }
  if (proto !== "all") clauses.push(proto);
  if (port !== null && port !== "" && port !== undefined) {
    const p = Number(port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      throw Object.assign(new Error(`Invalid port filter '${port}' (1-65535).`), { status: 400 });
    }
    clauses.push(`port ${p}`);
  }
  return clauses.join(" and ");
}

/**
 * Parses a single `tcpdump -nn -l` output line into a structured packet entry.
 */
export function parseTcpdumpLine(line) {
  const raw = String(line || "").trim();
  if (!raw || /^(listening on|tcpdump:|\d+ packets )/i.test(raw)) return null;
  const m = raw.match(/^(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(IP6?)\s+(\S+)\s+>\s+(\S+?):\s*(.*)$/);
  if (!m) return { ts: "", proto: "RAW", src: "", dst: "", length: null, summary: raw.slice(0, 180) };
  const [, ts, fam, src, dst, rest] = m;
  const lenM = rest.match(/length\s+(\d+)/i);
  const proto = /ICMP6/i.test(rest) ? "ICMPv6" : /ICMP/i.test(rest) ? "ICMP" : /UDP/i.test(rest) ? "UDP" : /Flags\s*\[/i.test(rest) ? "TCP" : fam;
  return {
    ts,
    proto,
    src,
    dst,
    length: lenM ? Number(lenM[1]) : null,
    summary: rest.slice(0, 160),
  };
}

/**
 * Runs a bounded, injection-safe live `tcpdump` capture on an allowlisted VPN interface.
 */
export function runPacketCapture({ iface = "wg0", hostIp = "", protocol = "all", port = null, durationSec = 4, maxPackets = 40 } = {}) {
  const cleanIface = String(iface || "wg0").trim();
  if (!ALLOWED_CAPTURE_IFACES.has(cleanIface)) {
    throw Object.assign(new Error(`Interface '${cleanIface}' not allowed. Allowed: ${[...ALLOWED_CAPTURE_IFACES].join(", ")}`), { status: 400 });
  }
  const filter = buildSafeBpfFilter({ hostIp, protocol, port });
  const dur = Math.max(1, Math.min(Number(durationSec) || 4, 10));
  const maxP = Math.max(1, Math.min(Number(maxPackets) || 40, 100));

  return new Promise((resolve) => {
    const args = ["-nn", "-l", "-i", cleanIface, "-c", String(maxP)];
    if (filter) args.push(filter);
    const packets = [];
    let stderr = "";
    let settled = false;
    const finish = (ok, err = null) => {
      if (settled) return;
      settled = true;
      resolve({
        ok,
        iface: cleanIface,
        filter: filter || "(all packets)",
        captured_at: new Date().toISOString(),
        count: packets.length,
        packets,
        error: err,
      });
    };

    let proc;
    try {
      proc = spawn("tcpdump", args, { stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      return finish(false, String(e.message || e));
    }

    const timer = setTimeout(() => {
      try { proc.kill("SIGINT"); } catch { /* ignore */ }
    }, dur * 1000);

    let buf = "";
    proc.stdout.on("data", (c) => {
      buf += c.toString("utf8");
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || "";
      for (const ln of lines) {
        const parsed = parseTcpdumpLine(ln);
        if (parsed && packets.length < maxP) packets.push(parsed);
      }
    });
    proc.stderr.on("data", (c) => (stderr += c.toString("utf8")));
    proc.on("error", (err) => { clearTimeout(timer); finish(false, String(err.message || err)); });
    proc.on("close", () => {
      clearTimeout(timer);
      if (buf.trim()) {
        const parsed = parseTcpdumpLine(buf);
        if (parsed && packets.length < maxP) packets.push(parsed);
      }
      const noCapErr = packets.length === 0 && /no such device|permission denied|not found/i.test(stderr);
      finish(!noCapErr, noCapErr ? stderr.trim().slice(0, 180) : null);
    });
  });
}

/**
 * Returns real-time kernel interface counters (RX/TX/Drops) for VPN interfaces
 * plus Firewall DROP counters from VARDNET_L4_FWD / VARDNET_L4_FWD6.
 */
export function readInterfaceAndDropCounters() {
  const ifaces = [];
  for (const name of ["wg0", "wg-ha", "tun0", "tap_se"]) {
    const r = runCmd("ip", ["-j", "-s", "link", "show", "dev", name]);
    if (!r.ok) continue;
    try {
      const arr = JSON.parse(r.stdout);
      const st = arr?.[0]?.stats64 || {};
      ifaces.push({
        iface: name,
        state: arr?.[0]?.operstate || "UNKNOWN",
        rx_packets: st.rx?.packets || 0,
        rx_bytes: st.rx?.bytes || 0,
        rx_dropped: st.rx?.dropped || 0,
        tx_packets: st.tx?.packets || 0,
        tx_bytes: st.tx?.bytes || 0,
        tx_dropped: st.tx?.dropped || 0,
      });
    } catch { /* ignore */ }
  }
  const fw4 = runCmd("iptables", ["-L", "VARDNET_L4_FWD", "-vn"]);
  const fw6 = runCmd("ip6tables", ["-L", "VARDNET_L4_FWD6", "-vn"]);
  return {
    sampled_at: new Date().toISOString(),
    interfaces: ifaces,
    fw_v4: fw4.ok ? fw4.stdout : "(VARDNET_L4_FWD inactive)",
    fw_v6: fw6.ok ? fw6.stdout : "(VARDNET_L4_FWD6 inactive)",
  };
}

/**
 * Strict Self-Service Portal filter: returns ONLY VPN profiles owned by `username`.
 */
export function getUserOwnedProfiles(state, username) {
  const u = String(username || "").trim().toLowerCase();
  if (!u) return { wireguard: [], openvpn: [], softether: [], strongswan: [], ocserv: [] };

  const owns = (obj, nameField = "name") => {
    const owner = String(obj?.owner_username || "").trim().toLowerCase();
    if (owner) return owner === u;
    return String(obj?.[nameField] || "").trim().toLowerCase() === u;
  };

  return {
    wireguard: (state.roaming_clients || []).filter((c) => c.enabled !== false && owns(c, "name")),
    openvpn: (state.gateways?.openvpn?.clients || []).filter((c) => owns(c, "name")),
    softether: (state.gateways?.softether?.users || []).filter((x) => owns(x, "username")),
    strongswan: (state.protocols?.strongswan?.users || []).filter((x) => owns(x, "username")),
    ocserv: (state.protocols?.ocserv?.users || []).filter((x) => owns(x, "username")),
  };
}
