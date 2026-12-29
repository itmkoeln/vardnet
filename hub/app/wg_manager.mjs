import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { classifyCidr, parseCidr } from "./ip_utils.mjs";
import { deriveSpokeSsoKey } from "./sso_manager.mjs";

function runCmd(bin, args, input = undefined) {
  try {
    const stdout = execFileSync(bin, args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    return { ok: true, stdout, stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

export function generateKeypair() {
  const privRes = runCmd("wg", ["genkey"]);
  if (privRes.ok && privRes.stdout.trim()) {
    const priv = privRes.stdout.trim();
    const pubRes = runCmd("wg", ["pubkey"], `${priv}\n`);
    if (pubRes.ok && pubRes.stdout.trim()) return [priv, pubRes.stdout.trim()];
  }
  // Native Node.js 24 X25519 Curve25519 fallback (exact 32-byte WireGuard keys)
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const privRaw = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
  const pubRaw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  return [privRaw.toString("base64"), pubRaw.toString("base64")];
}

export function generatePsk() {
  const r = runCmd("wg", ["genpsk"]);
  if (r.ok && r.stdout.trim()) return r.stdout.trim();
  return crypto.randomBytes(32).toString("base64");
}

export function spokesCanCommunicate(a, b) {
  if (!a || !b || a.id === b.id) return false;
  if (!a.enabled || !b.enabled) return false;
  const aAllowsB = Boolean(a.route_to_all) || (a.allowed_spokes || []).includes(b.id);
  const bAllowsA = Boolean(b.route_to_all) || (b.allowed_spokes || []).includes(a.id);
  return aAllowsB && bAllowsA;
}

export function computeLinkMetric({ status, rttMs = null, rxMbps = 0, txMbps = 0 }) {
  if (status !== "online") return { metric: 999, quality: 0, tier: "OFFLINE" };
  const totalMbps = Math.max(0.1, Number(rxMbps || 0) + Number(txMbps || 0));
  const rtt = rttMs != null ? Number(rttMs) : 15;
  const bwCost = Math.min(120, Math.round(1000 / (totalMbps + 10)));
  const rttCost = Math.min(200, Math.round(rtt * 2.2));
  const metric = Math.max(10, Math.min(500, 10 + bwCost + rttCost));
  const quality = Math.max(5, Math.min(100, Math.round(100 - (metric - 10) / 3.2)));
  const tier = quality >= 80 ? "OPTIMAL" : quality >= 50 ? "GOOD" : "POOR";
  return { metric, quality, tier };
}

export function electSpokeFailoverWinners(state, onlineSpokeIds = new Set()) {
  const groups = new Map();
  for (const sp of state.spokes || []) {
    const fg = String(sp.failover_group || "").trim().toLowerCase();
    if (!fg || !sp.enabled) continue;
    if (!groups.has(fg)) groups.set(fg, []);
    groups.get(fg).push(sp);
  }
  const pins = state.spoke_failover_pins || {};
  const winners = {};
  for (const [grp, members] of groups.entries()) {
    const pinnedId = pins[grp];
    if (pinnedId && members.some((m) => m.id === pinnedId)) {
      winners[grp] = pinnedId;
      continue;
    }
    const sorted = [...members].sort((a, b) => {
      const onA = onlineSpokeIds.has(a.id) ? 1 : 0;
      const onB = onlineSpokeIds.has(b.id) ? 1 : 0;
      if (onA !== onB) return onB - onA;
      const pA = Number(a.failover_priority ?? 100);
      const pB = Number(b.failover_priority ?? 100);
      if (pA !== pB) return pB - pA;
      return String(a.failover_role || "Z").localeCompare(String(b.failover_role || "Z"));
    });
    winners[grp] = sorted[0].id;
  }
  return winners;
}

export function isClientExpired(client) {
  const exp = String(client?.expires_at || "").trim();
  if (!exp) return false;
  const ms = Date.parse(exp);
  return !Number.isNaN(ms) && ms <= Date.now();
}

export class WireGuardManager {
  constructor(configDir = "/etc/wireguard") {
    this.configDir = String(configDir);
    this.liveMode = fs.existsSync("/dev/net/tun") || runCmd("wg", ["--version"]).ok;
    this.interfaceActive = false;
    this.lastError = null;
  }

  renderHubConfig(state, { activeFailoverWinners = null } = {}) {
    const hub = state.hub;
    const net4 = parseCidr(hub.tunnel_cidr_v4);
    const net6 = parseCidr(hub.tunnel_cidr_v6);
    const lines = [
      "[Interface]",
      `Address = ${hub.tunnel_ip_v4}/${net4.prefix}, ${hub.tunnel_ip_v6}/${net6.prefix}`,
      `ListenPort = ${hub.listen_port}`,
      `PrivateKey = ${hub.private_key}`,
      `MTU = ${hub.mtu || 1420}`,
      "",
    ];

    const winners = activeFailoverWinners || electSpokeFailoverWinners(state, new Set((state.spokes || []).map((s) => s.id)));
    for (const sp of state.spokes || []) {
      if (!sp.enabled) continue;
      const fg = String(sp.failover_group || "").trim().toLowerCase();
      const ownsLan = !fg || winners[fg] === sp.id;
      const allowed = [`${sp.tunnel_ip_v4}/32`, `${sp.tunnel_ip_v6}/128`];
      if (ownsLan) {
        for (const c of sp.lan_subnets || []) allowed.push(c);
      }
      lines.push(`# Spoke: ${sp.name} (${sp.id})`);
      lines.push("[Peer]");
      lines.push(`PublicKey = ${sp.public_key}`);
      if (sp.preshared_key) lines.push(`PresharedKey = ${sp.preshared_key}`);
      lines.push(`AllowedIPs = ${allowed.join(", ")}`);
      lines.push("");
    }

    for (const cli of state.roaming_clients || []) {
      if (!cli.enabled || isClientExpired(cli)) continue;
      lines.push(`# Roaming Client: ${cli.name} (${cli.id})`);
      lines.push("[Peer]");
      lines.push(`PublicKey = ${cli.public_key}`);
      if (cli.preshared_key) lines.push(`PresharedKey = ${cli.preshared_key}`);
      lines.push(`AllowedIPs = ${cli.tunnel_ip_v4}/32, ${cli.tunnel_ip_v6}/128`);
      lines.push("");
    }
    return lines.join("\n");
  }

  renderSpokeConfig(state, spokeId) {
    const hub = state.hub;
    const spoke = (state.spokes || []).find((s) => s.id === spokeId);
    if (!spoke) throw new Error(`Spoke '${spokeId}' not found.`);
    const net4 = parseCidr(hub.tunnel_cidr_v4);
    const net6 = parseCidr(hub.tunnel_cidr_v6);

    const allowed = [hub.tunnel_cidr_v4, hub.tunnel_cidr_v6];
    const gws = state.gateways || {};
    for (const k of ["openvpn", "softether"]) {
      const gw = gws[k] || {};
      if (gw.enabled) {
        for (const c of [gw.subnet_v4, gw.subnet_v6]) {
          if (c && !allowed.includes(c)) allowed.push(c);
        }
      }
    }
    const protos = state.protocols || {};
    for (const k of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) {
      const p = protos[k] || {};
      if (p.enabled) {
        for (const c of [p.subnet_v4, p.subnet_v6]) {
          if (c && !allowed.includes(c)) allowed.push(c);
        }
      }
    }
    for (const peer of state.spokes || []) {
      if (spokesCanCommunicate(spoke, peer)) {
        for (const c of peer.lan_subnets || []) {
          if (!allowed.includes(c)) allowed.push(c);
        }
      }
    }

    const failovers = hub.failover_endpoints || [];
    const lines = [
      `# WireGuard Dual-Stack Spoke Configuration: ${spoke.name}`,
      `# Local LAN Subnets (IPv4 + IPv6 ULA/GUA): ${(spoke.lan_subnets || []).join(", ") || "(none)"}`,
      ...failovers.map((ep, idx) => `# Failover Hub #${idx + 1} Endpoint: ${ep.includes(":") ? ep : `${ep}:${hub.listen_port}`}`),
      "",
      "[Interface]",
      `Address = ${spoke.tunnel_ip_v4}/${net4.prefix}, ${spoke.tunnel_ip_v6}/${net6.prefix}`,
      `PrivateKey = ${spoke.private_key}`,
      `MTU = ${hub.mtu || 1420}`,
      `PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; ip6tables -A FORWARD -i %i -j ACCEPT; ip6tables -A FORWARD -o %i -j ACCEPT`,
      `PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; ip6tables -D FORWARD -i %i -j ACCEPT; ip6tables -D FORWARD -o %i -j ACCEPT`,
      "",
      "[Peer]",
      `PublicKey = ${hub.public_key}`,
      `PresharedKey = ${spoke.preshared_key}`,
      `Endpoint = ${hub.public_endpoint.includes(":") ? hub.public_endpoint : `${hub.public_endpoint}:${hub.listen_port}`}`,
      `AllowedIPs = ${allowed.join(", ")}`,
      `PersistentKeepalive = ${spoke.persistent_keepalive ?? 15}`,
      "",
    ];
    return lines.join("\n");
  }

  renderSpokeBundle(state, spokeId) {
    const spoke = (state.spokes || []).find((s) => s.id === spokeId);
    if (!spoke) throw new Error(`Spoke '${spokeId}' not found.`);
    const sso = state.sso || {};
    const hub = state.hub;
    const directLinks = (state.direct_links || [])
      .filter((dl) => dl.enabled && (dl.spoke_a_id === spokeId || dl.spoke_b_id === spokeId))
      .map((dl) => {
        const isA = dl.spoke_a_id === spokeId;
        const peerSpoke = (state.spokes || []).find((s) => s.id === (isA ? dl.spoke_b_id : dl.spoke_a_id));
        return {
          id: dl.id,
          name: dl.name,
          peer_name: peerSpoke?.name || "peer",
          peer_public_key: peerSpoke?.public_key || "",
          psk: dl.psk,
          local_ip_v4: isA ? dl.direct_ip_a_v4 : dl.direct_ip_b_v4,
          peer_ip_v4: isA ? dl.direct_ip_b_v4 : dl.direct_ip_a_v4,
          local_ip_v6: isA ? dl.direct_ip_a_v6 : dl.direct_ip_b_v6,
          peer_ip_v6: isA ? dl.direct_ip_b_v6 : dl.direct_ip_a_v6,
          peer_endpoint: isA ? dl.endpoint_b : dl.endpoint_a,
          listen_port: dl.listen_port,
          peer_lan_subnets: peerSpoke?.lan_subnets || [],
          metric_direct: dl.metric_direct,
          metric_hub_failover: dl.metric_hub_failover,
          failover_via_hub: dl.failover_via_hub,
        };
      });

    return {
      spoke_id: spoke.id,
      spoke_name: spoke.name,
      hub_endpoints: [hub.public_endpoint, ...(hub.failover_endpoints || [])].map((ep) =>
        ep.includes(":") ? ep : `${ep}:${hub.listen_port}`
      ),
      wg_conf: this.renderSpokeConfig(state, spokeId),
      direct_links: directLinks,
      sso: {
        enabled: Boolean(sso.enabled && sso.allow_spoke_sso),
        spoke_id: spoke.id,
        shared_key: sso.signing_key ? deriveSpokeSsoKey(sso.signing_key, spoke.id) : "",
        hub_webui_url: (sso.hub_webui_urls || {})["hub-1"] || "",
      },
    };
  }

  renderRoamingClientConfigs(state, client) {
    const hub = state.hub;
    const rd = state.roaming_defaults || {};
    const dnsParts = [client.dns || rd.default_dns || hub.dns, client.search_domains || rd.default_search_domains].filter(Boolean);
    const allowed =
      client.tunnel_mode === "full"
        ? ["0.0.0.0/0", "::/0"]
        : (client.resource_rules || []).length
        ? client.resource_rules.map((r) => r.cidr)
        : [hub.tunnel_cidr_v4, hub.tunnel_cidr_v6, ...(state.spokes || []).flatMap((s) => s.lan_subnets || [])];

    const eps = [
      { label: "Primary Hub", endpoint: client.endpoint_override || `${hub.public_endpoint}:${hub.listen_port}` },
      ...(hub.failover_endpoints || []).map((f, i) => ({
        label: `Backup Hub #${i + 1}`,
        endpoint: f.includes(":") ? f : `${f}:${hub.listen_port}`,
      })),
    ];

    const profiles = eps.map((ep) => ({
      label: ep.label,
      endpoint: ep.endpoint,
      wg_conf: [
        `# VardNet Roaming Client: ${client.name} (${ep.label})`,
        "[Interface]",
        `PrivateKey = ${client.private_key || "<PRIVATE_KEY_BURNED_REISSUE_IF_LOST>"}`,
        `Address = ${client.tunnel_ip_v4}/32, ${client.tunnel_ip_v6}/128`,
        ...(dnsParts.length ? [`DNS = ${dnsParts.join(", ")}`] : []),
        `MTU = ${hub.mtu || 1420}`,
        "",
        "[Peer]",
        `PublicKey = ${hub.public_key}`,
        `PresharedKey = ${client.preshared_key}`,
        `Endpoint = ${ep.endpoint}`,
        `AllowedIPs = ${allowed.join(", ")}`,
        "PersistentKeepalive = 25",
        "",
      ].join("\n"),
    }));
    return { client_id: client.id, client_name: client.name, key_reset_done: Boolean(client.key_reset_done), profiles };
  }

  applyState(state, prevV4 = [], prevV6 = [], { activateInterface = true, remoteTransitMap = {}, activeFailoverWinners = null } = {}) {
    const hub = state.hub;
    const iface = hub.interface || "wg0";
    fs.mkdirSync(this.configDir, { recursive: true });
    const confPath = path.join(this.configDir, `${iface}.conf`);
    const confText = this.renderHubConfig(state, { activeFailoverWinners });
    fs.writeFileSync(confPath, confText, { mode: 0o600 });

    const actV4 = [];
    const actV6 = [];
    if (!activateInterface) {
      runCmd("ip", ["link", "set", "down", "dev", iface]);
      this.interfaceActive = false;
      return [actV4, actV6];
    }

    const net4 = parseCidr(hub.tunnel_cidr_v4);
    const net6 = parseCidr(hub.tunnel_cidr_v6);
    if (!runCmd("ip", ["link", "show", "dev", iface]).ok) {
      runCmd("ip", ["link", "add", "dev", iface, "type", "wireguard"]);
    }
    // Strip wg-quick-only keys for `wg syncconf`
    const wgOnly = confText
      .split(/\r?\n/)
      .filter((ln) => !/^(Address|MTU|DNS|PostUp|PostDown)\s*=/.test(ln.trim()))
      .join("\n");
    const tmpWg = `/tmp/${iface}.syncconf`;
    fs.writeFileSync(tmpWg, wgOnly, { mode: 0o600 });
    const syncRes = runCmd("wg", ["syncconf", iface, tmpWg]);
    runCmd("ip", ["-4", "addr", "replace", `${hub.tunnel_ip_v4}/${net4.prefix}`, "dev", iface]);
    runCmd("ip", ["-6", "addr", "replace", `${hub.tunnel_ip_v6}/${net6.prefix}`, "dev", iface]);
    runCmd("ip", ["link", "set", "mtu", String(hub.mtu || 1420), "up", "dev", iface]);
    this.interfaceActive = syncRes.ok;
    this.lastError = syncRes.ok ? null : syncRes.stderr;

    const winners = activeFailoverWinners || electSpokeFailoverWinners(state, new Set((state.spokes || []).map((s) => s.id)));
    for (const sp of state.spokes || []) {
      if (!sp.enabled) continue;
      const fg = String(sp.failover_group || "").trim().toLowerCase();
      if (fg && winners[fg] !== sp.id) continue;
      const remoteVia = remoteTransitMap[sp.id];
      for (const cidr of sp.lan_subnets || []) {
        const kind = classifyCidr(cidr);
        if (kind === "ipv4") {
          actV4.push(cidr);
          if (remoteVia?.wg_ip_v4) runCmd("ip", ["-4", "route", "replace", cidr, "via", remoteVia.wg_ip_v4, "dev", "wg-ha"]);
          else runCmd("ip", ["-4", "route", "replace", cidr, "dev", iface]);
        } else {
          actV6.push(cidr);
          if (remoteVia?.wg_ip_v6) runCmd("ip", ["-6", "route", "replace", cidr, "via", remoteVia.wg_ip_v6, "dev", "wg-ha"]);
          else runCmd("ip", ["-6", "route", "replace", cidr, "dev", iface]);
        }
      }
    }
    for (const old of prevV4) if (!actV4.includes(old)) runCmd("ip", ["-4", "route", "del", old]);
    for (const old of prevV6) if (!actV6.includes(old)) runCmd("ip", ["-6", "route", "del", old]);

    this._syncForwardingFirewall(state, iface);
    return [actV4, actV6];
  }

  _syncForwardingFirewall(state, iface) {
    for (const [tool, chain, ver] of [
      ["iptables", "WG_SPOKE_FWD", 4],
      ["ip6tables", "WG_SPOKE_FWD6", 6],
    ]) {
      runCmd(tool, ["-N", chain]);
      if (!runCmd(tool, ["-C", "FORWARD", "-i", iface, "-o", iface, "-j", chain]).ok) {
        runCmd(tool, ["-I", "FORWARD", "1", "-i", iface, "-o", iface, "-j", chain]);
      }
      runCmd(tool, ["-F", chain]);
      runCmd(tool, ["-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);

      const spokes = (state.spokes || []).filter((s) => s.enabled);
      for (const a of spokes) {
        for (const b of spokes) {
          if (!spokesCanCommunicate(a, b)) continue;
          const aCidrs = (a.lan_subnets || []).filter((c) => parseCidr(c).version === ver);
          const bCidrs = (b.lan_subnets || []).filter((c) => parseCidr(c).version === ver);
          for (const sa of aCidrs) {
            for (const sb of bCidrs) {
              runCmd(tool, ["-A", chain, "-s", sa, "-d", sb, "-j", "ACCEPT"]);
            }
          }
        }
      }
      for (const cli of state.roaming_clients || []) {
        if (!cli.enabled || isClientExpired(cli)) continue;
        const src = ver === 4 ? `${cli.tunnel_ip_v4}/32` : `${cli.tunnel_ip_v6}/128`;
        if (!cli.allow_client_to_client) {
          for (const other of state.roaming_clients || []) {
            if (other.id === cli.id) continue;
            const dst = ver === 4 ? `${other.tunnel_ip_v4}/32` : `${other.tunnel_ip_v6}/128`;
            runCmd(tool, ["-A", chain, "-s", src, "-d", dst, "-j", "DROP"]);
          }
        }
        runCmd(tool, ["-A", chain, "-s", src, "-j", "ACCEPT"]);
      }
      runCmd(tool, ["-A", chain, "-j", "DROP"]);
    }
  }

  getPeerTelemetry(iface = "wg0") {
    const r = runCmd("wg", ["show", iface, "dump"]);
    const out = {};
    if (!r.ok) return out;
    const now = Math.floor(Date.now() / 1000);
    const lines = r.stdout.trim().split(/\r?\n/).slice(1);
    for (const ln of lines) {
      const parts = ln.split("\t");
      if (parts.length < 8) continue;
      const [pub, , endpoint, , hsStr, rxStr, txStr] = parts;
      const hs = Number(hsStr || 0);
      const age = hs > 0 ? Math.max(0, now - hs) : null;
      const status = age !== null && age < 180 ? "online" : hs > 0 ? "stale" : "offline";
      const rxBytes = Number(rxStr || 0);
      const txBytes = Number(txStr || 0);
      const m = computeLinkMetric({ status });
      out[pub] = {
        status,
        endpoint: endpoint === "(none)" ? "" : endpoint,
        latest_handshake: hs,
        handshake_age_sec: age,
        rx_bytes: rxBytes,
        tx_bytes: txBytes,
        rx_mbps: 0,
        tx_mbps: 0,
        rtt_ms: null,
        ...m,
      };
    }
    return out;
  }

  diagnostics(iface = "wg0") {
    return {
      wg_show: runCmd("wg", ["show", iface]).stdout || "(wg0 inactive)",
      wg_ha: runCmd("wg", ["show", "wg-ha"]).stdout || "(wg-ha inactive)",
      routes_v4: runCmd("ip", ["-4", "route"]).stdout,
      routes_v6: runCmd("ip", ["-6", "route"]).stdout,
      iptables_v4: runCmd("iptables", ["-L", "WG_SPOKE_FWD", "-n", "-v"]).stdout,
      iptables_v6: runCmd("ip6tables", ["-L", "WG_SPOKE_FWD6", "-n", "-v"]).stdout,
    };
  }
}
