import { execFile, spawn } from "node:child_process";
import net from "node:net";
import { spokesCanCommunicate } from "./wg_manager.mjs";

/**
 * Computes the exact logical & policy-checked forwarding path between two Spokes via the Hub(s),
 * accounting for Firewall Policy, Optional Direct Spoke-to-Spoke Links (wg-direct),
 * Same-Hub Transit (wg0), and Cross-Hub Active/Active HA Transit (wg-ha).
 */
export function computeSpokeToSpokePath({
  state,
  haStatus,
  telemetry = {},
  remoteTransitMap = {},
  sourceSpokeId,
  destSpokeId,
  destIp = "",
}) {
  const spokes = state.spokes || [];
  const src = spokes.find((s) => s.id === sourceSpokeId);
  const dst = spokes.find((s) => s.id === destSpokeId);
  if (!src) throw Object.assign(new Error("Source Spoke not found."), { status: 404 });
  if (!dst) throw Object.assign(new Error("Destination Spoke not found."), { status: 404 });
  if (src.id === dst.id) throw Object.assign(new Error("Source and Destination Spoke must be different."), { status: 400 });

  const localHubId = haStatus?.node_id || "hub-1";
  const hubV4 = state.hub?.tunnel_ip_v4 || "10.100.0.1";
  const wgIface = state.hub?.interface || "wg0";
  const targetIp = String(destIp || "").trim() || dst.tunnel_ip_v4;

  const policyAllowed = spokesCanCommunicate(src, dst);
  const policyReason = !src.enabled
    ? `Source Spoke '${src.name}' is disabled`
    : !dst.enabled
      ? `Destination Spoke '${dst.name}' is disabled`
      : !policyAllowed
        ? `Blocked by Spoke Firewall Policy (allow_spoke_to_spoke / allowed_peers)`
        : "ALLOWED (WG_SPOKE_FWD / WG_SPOKE_FWD6)";

  const directLink = (state.direct_links || []).find(
    (d) =>
      d.enabled &&
      ((d.spoke_a_id === src.id && d.spoke_b_id === dst.id) || (d.spoke_a_id === dst.id && d.spoke_b_id === src.id))
  );

  const srcHub = remoteTransitMap[src.id]?.node_id || localHubId;
  const dstHub = remoteTransitMap[dst.id]?.node_id || localHubId;
  const crossHub = srcHub !== dstHub;

  const srcTel = telemetry[src.public_key] || {};
  const dstTel = telemetry[dst.public_key] || {};
  const srcMetric = Number(srcTel.metric ?? 50);
  const dstMetric = Number(dstTel.metric ?? 50);

  const hops = [];
  hops.push({
    hop: 1,
    node: src.name,
    role: "SOURCE SPOKE",
    iface: src.lan_interface || "eth0 -> wg0",
    ip: src.tunnel_ip_v4,
    ip_v6: src.tunnel_ip_v6,
    encryption: "WireGuard ChaCha20-Poly1305 + 256-bit PSK",
    metric: 0,
    status: srcTel.status || (src.enabled ? "standby" : "disabled"),
  });

  if (crossHub) {
    const dstTransit = remoteTransitMap[dst.id];
    hops.push({
      hop: 2,
      node: srcHub,
      role: "INGRESS HA HUB",
      iface: `${wgIface} -> wg-ha`,
      ip: hubV4,
      encryption: "WireGuard wg-ha Full-Mesh",
      metric: srcMetric,
      status: "online",
    });
    hops.push({
      hop: 3,
      node: dstHub,
      role: "EGRESS HA HUB",
      iface: `wg-ha -> ${wgIface}`,
      ip: dstTransit?.wg_ip_v4 || hubV4,
      encryption: "WireGuard ChaCha20-Poly1305 + 256-bit PSK",
      metric: dstMetric,
      status: "online",
    });
  } else {
    hops.push({
      hop: 2,
      node: localHubId,
      role: "CENTRAL HA HUB",
      iface: `${wgIface} -> ${wgIface}`,
      ip: hubV4,
      encryption: "WireGuard ChaCha20-Poly1305 + 256-bit PSK",
      metric: srcMetric,
      status: haStatus?.is_active !== false ? "online" : "standby",
    });
  }

  hops.push({
    hop: hops.length + 1,
    node: dst.name,
    role: "DESTINATION SPOKE",
    iface: `wg0 -> ${dst.lan_interface || "eth0"}`,
    ip: dst.tunnel_ip_v4,
    ip_v6: dst.tunnel_ip_v6,
    encryption: "Local LAN Forward (No NAT66)",
    metric: dstMetric,
    status: dstTel.status || (dst.enabled ? "standby" : "disabled"),
  });

  if (targetIp && targetIp !== dst.tunnel_ip_v4 && targetIp !== dst.tunnel_ip_v6) {
    hops.push({
      hop: hops.length + 1,
      node: targetIp,
      role: "TARGET LAN CLIENT",
      iface: dst.lan_interface || "eth0",
      ip: targetIp,
      encryption: "LAN",
      metric: dstMetric,
      status: "target",
    });
  }

  return {
    source_spoke: { id: src.id, name: src.name, tunnel_ip_v4: src.tunnel_ip_v4, tunnel_ip_v6: src.tunnel_ip_v6, lan_subnets: src.lan_subnets || [] },
    dest_spoke: { id: dst.id, name: dst.name, tunnel_ip_v4: dst.tunnel_ip_v4, tunnel_ip_v6: dst.tunnel_ip_v6, lan_subnets: dst.lan_subnets || [] },
    target_ip: targetIp,
    policy_allowed: policyAllowed,
    policy_reason: policyReason,
    path_mode: crossHub ? "CROSS_HUB_HA_TRANSIT" : "HUB_TRANSIT",
    direct_link_available: Boolean(directLink),
    direct_link_metric: directLink ? Number(directLink.metric_direct || 50) : null,
    hops,
  };
}

/**
 * Executes real Linux `ip route get <targetIp>` on the Hub container.
 */
export function runKernelRouteGet(targetIp) {
  return new Promise((resolve) => {
    const ip = String(targetIp || "").trim();
    if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) {
      return resolve({ ok: false, target: ip, dev: null, via: null, src: null, raw: "Invalid IP" });
    }
    const args = ip.includes(":") ? ["-6", "route", "get", ip] : ["-4", "route", "get", ip];
    execFile("ip", args, { timeout: 3000 }, (err, stdout, stderr) => {
      const raw = String(stdout || stderr || "").trim();
      const devM = raw.match(/\bdev\s+(\S+)/);
      const viaM = raw.match(/\bvia\s+(\S+)/);
      const srcM = raw.match(/\bsrc\s+(\S+)/);
      resolve({
        ok: !err && Boolean(devM),
        target: ip,
        dev: devM ? devM[1] : null,
        via: viaM ? viaM[1] : null,
        src: srcM ? srcM[1] : null,
        raw: raw.split(/\r?\n/)[0] || "(no route)",
      });
    });
  });
}

/**
 * Executes a real ICMP/ICMPv6 ping probe and returns parsed RTT & loss.
 */
export function runTracePing(targetIp, count = 3, timeoutSec = 1) {
  return new Promise((resolve) => {
    const ip = String(targetIp || "").trim();
    if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) {
      return resolve({ ok: false, target: ip, rtt_ms: null, loss_pct: 100, error: "Invalid IP" });
    }
    const args = ip.includes(":")
      ? ["-6", "-c", String(count), "-W", String(timeoutSec), ip]
      : ["-c", String(count), "-W", String(timeoutSec), ip];
    execFile("ping", args, { timeout: (count * timeoutSec + 3) * 1000 }, (err, stdout, stderr) => {
      const out = String(stdout || "");
      const lossM = out.match(/(\d+(?:\.\d+)?)%\s+packet loss/i);
      const lossPct = lossM ? Number(lossM[1]) : err ? 100 : 0;
      const rttM = out.match(/(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev)?\s*=\s*[\d.]+\/([\d.]+)\//i)
        || out.match(/time=([\d.]+)\s*ms/i);
      const rttMs = rttM ? Math.round(Number(rttM[1]) * 100) / 100 : null;
      const ok = !err && lossPct < 100;
      resolve({ ok, target: ip, rtt_ms: rttMs, loss_pct: lossPct, error: ok ? null : String(stderr || "").trim() || "Unreachable" });
    });
  });
}

/**
 * Captures real live routed packets on `wg0` / `wg-ha` using tcpdump for `durationSec` seconds.
 */
export function runLiveTcpdump({ iface = "wg0", hostA = "", hostB = "", durationSec = 3, maxPackets = 20 } = {}) {
  return new Promise((resolve) => {
    const safeIface = /^[a-zA-Z0-9_.-]{1,15}$/.test(String(iface)) ? String(iface) : "wg0";
    const hosts = [hostA, hostB].map((h) => String(h || "").trim()).filter((h) => net.isIPv4(h) || net.isIPv6(h));
    const filter = hosts.length ? hosts.map((h) => `host ${h}`).join(" or ") : "icmp or icmp6";
    const dur = Math.max(1, Math.min(Number(durationSec) || 3, 8));
    const maxP = Math.max(1, Math.min(Number(maxPackets) || 20, 50));

    let proc;
    try {
      proc = spawn("tcpdump", ["-nn", "-l", "-i", safeIface, "-c", String(maxP), filter], {
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      return resolve({ ok: false, iface: safeIface, filter, packets: [], error: String(err.message || err) });
    }

    let out = "";
    let errOut = "";
    proc.stdout.on("data", (d) => (out += d.toString("utf8")));
    proc.stderr.on("data", (d) => (errOut += d.toString("utf8")));

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const packets = out
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .slice(0, maxP);
      resolve({
        ok: packets.length > 0 || !/no such device|permission denied/i.test(errOut),
        iface: safeIface,
        filter,
        packets,
        error: packets.length === 0 && /no such device|permission denied/i.test(errOut) ? errOut.trim().slice(0, 180) : null,
      });
    };

    const timer = setTimeout(() => {
      try { proc.kill("SIGINT"); } catch { /* ignore */ }
      setTimeout(finish, 150);
    }, dur * 1000);

    proc.on("error", (err) => {
      errOut += String(err.message || err);
      finish();
    });
    proc.on("close", finish);
  });
}
