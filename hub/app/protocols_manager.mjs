import { execFile, execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { nthHost, parseCidr } from "./ip_utils.mjs";

export const ALL_PROTOCOLS = ["wireguard", "openvpn", "softether", "strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"];
export const PROTOCOL_INTERFACES = {
  wireguard: "wg0", openvpn: "tun0", softether: "tap_se", strongswan: "ipsec",
  ocserv: "vpns+", headscale: "tailscale0", nebula: "nebula1", zerotier: "zt+", tinc: "tinc0",
};

function which(bin) {
  for (const dir of (process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(path.delimiter)) {
    const full = path.join(dir, bin);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

function runCmd(bin, args, input = undefined) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 15000 }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

function allRoutedCidrs(state, excludeProto = null) {
  const v4 = [];
  const v6 = [];
  const add = (c) => {
    if (!c) return;
    try {
      const n = parseCidr(c);
      if (n.version === 4 && !v4.includes(n.cidr)) v4.push(n.cidr);
      else if (n.version === 6 && !v6.includes(n.cidr)) v6.push(n.cidr);
    } catch { /* ignore */ }
  };
  if (excludeProto !== "wireguard") { add(state.hub?.tunnel_cidr_v4); add(state.hub?.tunnel_cidr_v6); }
  for (const sp of state.spokes || []) if (sp.enabled) for (const c of sp.lan_subnets || []) add(c);
  for (const k of ["openvpn", "softether"]) {
    if (excludeProto !== k && state.gateways?.[k]?.enabled) { add(state.gateways[k].subnet_v4); add(state.gateways[k].subnet_v6); }
  }
  for (const k of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) {
    if (excludeProto !== k && state.protocols?.[k]?.enabled) { add(state.protocols[k].subnet_v4); add(state.protocols[k].subnet_v6); }
  }
  return [v4, v6];
}

export class MultiProtocolManager {
  constructor(baseDir = "/data/protocols", logDir = "/data/logs") {
    this.baseDir = String(baseDir);
    this.logDir = String(logDir);
    this._procs = new Map();
    this._errors = {};
    fs.mkdirSync(this.baseDir, { recursive: true });
    fs.mkdirSync(this.logDir, { recursive: true });
  }

  _logPath(name) {
    fs.mkdirSync(this.logDir, { recursive: true });
    return path.join(this.logDir, `${name}.log`);
  }

  _spawn(name, bin, args) {
    this._stopProc(name);
    try {
      const lp = this._logPath(name);
      const fd = fs.openSync(lp, "a");
      fs.writeSync(fd, `\n--- [${new Date().toISOString()}] START: ${bin} ${args.join(" ")} ---\n`);
      const child = spawn(bin, args, { stdio: ["ignore", fd, fd] });
      child.on("exit", () => { try { fs.closeSync(fd); } catch { /* ignore */ } });
      this._procs.set(name, child);
      this._errors[name] = null;
      return true;
    } catch (err) {
      this._errors[name] = String(err?.message || err);
      return false;
    }
  }

  _stopProc(name) {
    const p = this._procs.get(name);
    this._procs.delete(name);
    if (p && p.exitCode === null) {
      try { p.kill("SIGTERM"); } catch { /* ignore */ }
    }
  }

  _isRunning(name) {
    const p = this._procs.get(name);
    return p && p.exitCode === null ? { running: true, pid: p.pid } : { running: false, pid: null };
  }

  readLogs(name, tailLines = 80) {
    const ALLOWED_LOG_NAMES = new Set([
      "wireguard", "wg-ha", "openvpn", "softether", "strongswan",
      "ocserv", "headscale", "nebula", "zerotier", "tinc", "dnsmasq", "tcp-obfs",
    ]);
    const clean = String(name || "").trim().toLowerCase();
    if (!ALLOWED_LOG_NAMES.has(clean)) {
      throw Object.assign(new Error(`Unknown process log '${clean}'.`), { status: 400 });
    }
    const lp = this._logPath(clean);
    if (!fs.existsSync(lp)) return `No logs yet for '${clean}'.`;
    const lines = fs.readFileSync(lp, "utf8").split(/\r?\n/);
    return lines.slice(-Math.max(1, Math.min(Number(tailLines) || 80, 500))).join("\n");
  }

  stopAll() {
    for (const k of [...this._procs.keys()]) this._stopProc(k);
  }

  _findCharon() {
    for (const c of [which("charon"), "/usr/lib/ipsec/charon", which("charon-systemd"), "/usr/sbin/charon-systemd"]) {
      if (c && fs.existsSync(c)) return c;
    }
    return null;
  }

  renderSwanctlConf(state) {
    const hub = state.hub;
    const ss = state.protocols.strongswan;
    const ep = String(hub.public_endpoint || "hub.example.com").split(":")[0];
    const [v4, v6] = allRoutedCidrs(state, "strongswan");
    const ts = [...v4, ...v6].join(", ") || "0.0.0.0/0, ::/0";
    const secrets = (ss.users || []).map((u) => `  eap-${u.username.replace(/[^a-zA-Z0-9_-]/g, "_")} {\n    id = ${u.username}\n    secret = "${u.password}"\n  }`).join("\n");
    return `# VardNet strongSwan IKEv2/IPsec\nconnections {\n  vardnet-ikev2 {\n    version = 2\n    proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048\n    encap = yes\n    pools = vardnet_v4, vardnet_v6\n    local { auth = pubkey; certs = server.crt; id = ${ep} }\n    remote { auth = eap-mschapv2; eap_id = %any }\n    children { vardnet-net { local_ts = ${ts}; esp_proposals = aes256gcm16-ecp384,aes256-sha256; dpd_action = clear } }\n  }\n}\npools {\n  vardnet_v4 { addrs = ${ss.subnet_v4}; dns = ${hub.tunnel_ip_v4 || "10.100.0.1"} }\n  vardnet_v6 { addrs = ${ss.subnet_v6}; dns = ${hub.tunnel_ip_v6 || "fd10:100::1"} }\n}\nsecrets {\n${secrets}\n}\n`;
  }

  applyStrongswan(state, active) {
    const ss = state.protocols.strongswan;
    const dir = path.join(this.baseDir, "strongswan");
    fs.mkdirSync(dir, { recursive: true });
    const conf = this.renderSwanctlConf(state);
    fs.writeFileSync(path.join(dir, "vardnet.conf"), conf, "utf8");
    if (!active || !ss.enabled) { this._stopProc("strongswan"); return; }
    const charon = this._findCharon();
    if (!charon) { this._errors.strongswan = "strongSwan charon binary not installed."; return; }
    if (!this._isRunning("strongswan").running) this._spawn("strongswan", charon, []);
    if (which("swanctl")) {
      fs.mkdirSync("/etc/swanctl/conf.d", { recursive: true });
      fs.writeFileSync("/etc/swanctl/conf.d/vardnet.conf", conf, "utf8");
      runCmd("swanctl", ["--load-all"]);
    }
  }

  renderStrongswanClientBundle(state, username, password, fmt = "mobileconfig") {
    const ep = String(state.hub.public_endpoint || "hub.example.com").split(":")[0];
    if (fmt === "sswan") {
      return {
        filename: `vardnet-ikev2-${username}.sswan`,
        content: JSON.stringify({ uuid: crypto.randomUUID(), name: `VardNet IKEv2 (${ep})`, type: "ikev2-eap", remote: { addr: ep }, local: { eap_id: username }, mtu: 1400 }, null, 2),
      };
    }
    if (fmt === "windows") {
      return {
        filename: `vardnet-ikev2-${username}.ps1`,
        content: `# VardNet strongSwan IKEv2 (Windows PowerShell)\nAdd-VpnConnection -Name "VardNet-IKEv2" -ServerAddress "${ep}" -TunnelType IKEv2 -AuthenticationMethod EAP -EncryptionLevel Required -SplitTunneling -PassThru\n# Username: ${username}\n`,
      };
    }
    const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>PayloadDisplayName</key><string>VardNet IKEv2 (${username})</string><key>RemoteAddress</key><string>${ep}</string><key>AuthName</key><string>${username}</string><key>AuthPassword</key><string>${password}</string></dict></plist>\n`;
    return { filename: `vardnet-ikev2-${username}.mobileconfig`, content: xml };
  }

  renderOcservConf(state) {
    const oc = state.protocols.ocserv;
    const odir = path.join(this.baseDir, "ocserv");
    const [v4, v6] = allRoutedCidrs(state, "ocserv");
    return [
      `auth = "plain[passwd=${path.join(odir, "ocpasswd")}]"`,
      `tcp-port = ${oc.port}`, `udp-port = ${oc.port}`,
      "run-as-user = nobody", "run-as-group = nogroup",
      `socket-file = ${path.join(odir, "ocserv.sock")}`,
      `server-cert = ${path.join(odir, "server.crt")}`,
      `server-key = ${path.join(odir, "server.key")}`,
      "device = vpns", `ipv4-network = ${oc.subnet_v4}`, `ipv6-network = ${oc.subnet_v6}`, "ipv6-subnet-prefix = 128",
      ...v4.concat(v6).map((c) => `route = ${c}`), "",
    ].join("\n");
  }

  applyOcserv(state, active) {
    const oc = state.protocols.ocserv;
    const odir = path.join(this.baseDir, "ocserv");
    fs.mkdirSync(odir, { recursive: true });
    const conf = path.join(odir, "ocserv.conf");
    fs.writeFileSync(conf, this.renderOcservConf(state), "utf8");
    const pf = path.join(odir, "ocpasswd");
    if (which("ocpasswd")) {
      fs.writeFileSync(pf, "", "utf8");
      for (const u of oc.users || []) runCmd("ocpasswd", ["-c", pf, u.username], `${u.password}\n${u.password}\n`);
    }
    if (!active || !oc.enabled) { this._stopProc("ocserv"); return; }
    const bin = which("ocserv");
    if (!bin) { this._errors.ocserv = "ocserv binary not installed."; return; }
    this._spawn("ocserv", bin, ["-f", "-c", conf]);
  }

  renderOcservClientProfile(state, username) {
    const ep = String(state.hub.public_endpoint || "hub.example.com").split(":")[0];
    const port = state.protocols.ocserv.port;
    return {
      filename: `vardnet-openconnect-${username}.conf`,
      content: `# VardNet OpenConnect (ocserv)\n# sudo openconnect --config=vardnet-openconnect-${username}.conf ${ep}:${port}\nuser=${username}\nprotocol=anyconnect\nreconnect-timeout=30\n`,
    };
  }

  renderHeadscaleConf(state) {
    const hs = state.protocols.headscale;
    const hdir = path.join(this.baseDir, "headscale");
    const ep = String(state.hub.public_endpoint || "hub.example.com").split(":")[0];
    const url = hs.server_url || `http://${ep}:${hs.port}`;
    return `server_url: ${url}\nlisten_addr: 0.0.0.0:${hs.port}\nmetrics_listen_addr: 127.0.0.1:9095\ngrpc_listen_addr: 127.0.0.1:50443\ngrpc_allow_insecure: true\nnoise:\n  private_key_path: ${path.join(hdir, "noise_private.key")}\nprefixes:\n  v4: ${hs.subnet_v4}\n  v6: ${hs.subnet_v6}\n  allocation: sequential\ndatabase:\n  type: sqlite\n  sqlite:\n    path: ${path.join(hdir, "db.sqlite")}\nunix_socket: ${path.join(hdir, "headscale.sock")}\ndns:\n  magic_dns: true\n  base_domain: ${hs.magic_dns_domain || "vardnet.internal"}\n`;
  }

  applyHeadscale(state, active) {
    const hs = state.protocols.headscale;
    const hdir = path.join(this.baseDir, "headscale");
    fs.mkdirSync(hdir, { recursive: true });
    const conf = path.join(hdir, "config.yaml");
    fs.writeFileSync(conf, this.renderHeadscaleConf(state), "utf8");
    if (!active || !hs.enabled) { this._stopProc("headscale"); return; }
    const bin = which("headscale");
    if (!bin) { this._errors.headscale = "headscale binary not installed."; return; }
    this._spawn("headscale", bin, ["serve", "-c", conf]);
  }

  headscaleCli(args) {
    const bin = which("headscale");
    const conf = path.join(this.baseDir, "headscale", "config.yaml");
    if (!bin) throw new Error("headscale binary not installed.");
    const r = runCmd(bin, ["-c", conf, ...args]);
    if (!r.ok) throw new Error((r.stderr || r.stdout || "headscale failed").trim());
    try { return { ok: true, data: JSON.parse(r.stdout), raw: r.stdout.trim() }; }
    catch { return { ok: true, data: null, raw: r.stdout.trim() }; }
  }

  renderHeadscaleClientScript(state, authKey = "<PREAUTH_KEY>") {
    const hs = state.protocols.headscale;
    const ep = String(state.hub.public_endpoint || "hub.example.com").split(":")[0];
    const url = hs.server_url || `http://${ep}:${hs.port}`;
    return {
      filename: "vardnet-headscale-join.sh",
      content: `#!/usr/bin/env bash\nset -euo pipefail\ntailscale up --login-server="${url}" --authkey="${authKey}" --accept-routes\n`,
    };
  }

  renderNebulaHubConf(state) {
    const nb = state.protocols.nebula;
    const ndir = path.join(this.baseDir, "nebula");
    return `pki:\n  ca: ${path.join(ndir, "ca.crt")}\n  cert: ${path.join(ndir, "hub.crt")}\n  key: ${path.join(ndir, "hub.key")}\nlighthouse:\n  am_lighthouse: true\n  interval: 60\nlisten:\n  host: '::'\n  port: ${nb.port}\ntun:\n  disabled: false\n  dev: nebula1\n  mtu: 1300\nfirewall:\n  outbound: [{ port: any, proto: any, host: any }]\n  inbound: [{ port: any, proto: any, host: any }]\n`;
  }

  applyNebula(state, active) {
    const nb = state.protocols.nebula;
    const ndir = path.join(this.baseDir, "nebula");
    fs.mkdirSync(ndir, { recursive: true });
    const conf = path.join(ndir, "config.yml");
    fs.writeFileSync(conf, this.renderNebulaHubConf(state), "utf8");
    if (!active || !nb.enabled) { this._stopProc("nebula"); return; }
    const bin = which("nebula");
    const certBin = which("nebula-cert");
    if (!bin || !certBin) { this._errors.nebula = "nebula binary not installed."; return; }
    if (!fs.existsSync(path.join(ndir, "ca.crt"))) {
      runCmd(certBin, ["ca", "-name", "VardNet-Nebula-CA", "-out-crt", path.join(ndir, "ca.crt"), "-out-key", path.join(ndir, "ca.key")]);
    }
    if (!fs.existsSync(path.join(ndir, "hub.crt"))) {
      const n4 = parseCidr(nb.subnet_v4);
      runCmd(certBin, ["sign", "-ca-crt", path.join(ndir, "ca.crt"), "-ca-key", path.join(ndir, "ca.key"), "-name", "vardnet-hub", "-ip", `${nthHost(n4, 1)}/${n4.prefix}`, "-groups", "hub,lighthouse", "-out-crt", path.join(ndir, "hub.crt"), "-out-key", path.join(ndir, "hub.key")]);
    }
    this._spawn("nebula", bin, ["-config", conf]);
  }

  renderNebulaNodeBundle(state, node) {
    const ndir = path.join(this.baseDir, "nebula");
    const ep = String(state.hub.public_endpoint || "hub.example.com").split(":")[0];
    const nb = state.protocols.nebula;
    const hubIp = nthHost(parseCidr(nb.subnet_v4), 1);
    return {
      filename: `vardnet-nebula-${node.name}.yml`,
      content: `# VardNet Nebula Node (${node.name} - ${node.overlay_ip})\nstatic_host_map:\n  "${hubIp}": ["${ep}:${nb.port}"]\nlighthouse:\n  am_lighthouse: false\n  hosts: ["${hubIp}"]\ntun:\n  dev: nebula1\n`,
    };
  }

  applyZerotier(state, active) {
    const zt = state.protocols.zerotier;
    const zdir = path.join(this.baseDir, "zerotier");
    fs.mkdirSync(zdir, { recursive: true });
    if (!active || !zt.enabled) { this._stopProc("zerotier"); return; }
    const bin = which("zerotier-one") || (fs.existsSync("/usr/sbin/zerotier-one") ? "/usr/sbin/zerotier-one" : null);
    if (!bin) { this._errors.zerotier = "zerotier-one binary not installed."; return; }
    if (!this._isRunning("zerotier").running) this._spawn("zerotier", bin, [`-p${zt.port}`, zdir]);
    const cli = which("zerotier-cli") || (fs.existsSync("/usr/sbin/zerotier-cli") ? "/usr/sbin/zerotier-cli" : null);
    if (cli) for (const nwid of zt.network_ids || []) if (nwid) runCmd(cli, [`-D${zdir}`, "join", String(nwid).trim()]);
  }

  renderZerotierClientScript(state) {
    const nwids = state.protocols.zerotier.network_ids?.length ? state.protocols.zerotier.network_ids : ["<NETWORK_ID>"];
    return {
      filename: "vardnet-zerotier-join.sh",
      content: `#!/usr/bin/env bash\nset -euo pipefail\n${nwids.map((n) => `sudo zerotier-cli join ${n}`).join("\n")}\n`,
    };
  }

  applyTinc(state, active) {
    const tc = state.protocols.tinc;
    const tdir = path.join(this.baseDir, "tinc", "vardnet");
    fs.mkdirSync(path.join(tdir, "hosts"), { recursive: true });
    if (!active || !tc.enabled) { this._stopProc("tinc"); return; }
    const bin = which("tincd");
    if (!bin) { this._errors.tinc = "tincd binary not installed."; return; }
    fs.writeFileSync(path.join(tdir, "tinc.conf"), `Name = hub\nAddressFamily = any\nInterface = tinc0\nPort = ${tc.port}\n`, "utf8");
    this._spawn("tinc", bin, ["-D", "-c", tdir]);
  }

  renderTincNodeBundle(state, node) {
    return {
      filename: `vardnet-tinc-${node.name}.sh`,
      content: `#!/usr/bin/env bash\n# VardNet Tinc Node (${node.name} - ${node.overlay_ip_v4} / ${node.overlay_ip_v6})\nset -euo pipefail\nmkdir -p /etc/tinc/vardnet/hosts\necho "Name = ${node.name}\nInterface = tinc0\nConnectTo = hub" > /etc/tinc/vardnet/tinc.conf\n`,
    };
  }

  applyInterProtocolFirewall(state, active) {
    if (!active) return;
    const ipCfg = state.inter_protocol || { enabled: true, allow_all: true, allowed_pairs: [] };
    const activeProtos = ["wireguard"];
    if (state.gateways?.openvpn?.enabled) activeProtos.push("openvpn");
    if (state.gateways?.softether?.enabled) activeProtos.push("softether");
    for (const p of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) {
      if (state.protocols?.[p]?.enabled) activeProtos.push(p);
    }
    const pairSet = new Set();
    for (const [a, b] of ipCfg.allowed_pairs || []) { pairSet.add(`${a}:${b}`); pairSet.add(`${b}:${a}`); }
    for (const tool of ["iptables", "ip6tables"]) {
      if (!which(tool)) continue;
      const chain = "VARDNET_XPROTO_FWD";
      runCmd(tool, ["-N", chain]);
      if (!runCmd(tool, ["-C", "FORWARD", "-j", chain]).ok) runCmd(tool, ["-I", "FORWARD", "2", "-j", chain]);
      runCmd(tool, ["-F", chain]);
      if (!ipCfg.enabled) continue;
      for (const s of activeProtos) {
        for (const d of activeProtos) {
          if (s === d && s === "wireguard") continue;
          if (!ipCfg.allow_all && !pairSet.has(`${s}:${d}`)) continue;
          const si = PROTOCOL_INTERFACES[s];
          const di = PROTOCOL_INTERFACES[d];
          const args = ["-A", chain];
          if (si === "ipsec") args.push("-m", "policy", "--dir", "in", "--pol", "ipsec");
          else args.push("-i", si);
          if (di === "ipsec") args.push("-m", "policy", "--dir", "out", "--pol", "ipsec");
          else args.push("-o", di);
          args.push("-j", "ACCEPT");
          runCmd(tool, args);
        }
      }
    }
  }

  applyAll(state, active = true) {
    this.applyStrongswan(state, active);
    this.applyOcserv(state, active);
    this.applyHeadscale(state, active);
    this.applyNebula(state, active);
    this.applyZerotier(state, active);
    this.applyTinc(state, active);
    this.applyInterProtocolFirewall(state, active);
  }

  controlProcess(name, action, state, active) {
    const map = {
      strongswan: () => this.applyStrongswan(state, active),
      ocserv: () => this.applyOcserv(state, active),
      headscale: () => this.applyHeadscale(state, active),
      nebula: () => this.applyNebula(state, active),
      zerotier: () => this.applyZerotier(state, active),
      tinc: () => this.applyTinc(state, active),
    };
    if (!map[name]) throw new Error(`Unknown protocol '${name}'.`);
    if (action === "stop") this._stopProc(name);
    else { if (action === "restart") this._stopProc(name); map[name](); }
    const st = this._isRunning(name);
    return { name, action, running: st.running, pid: st.pid, error: this._errors[name] || null };
  }

  status(state) {
    const protos = state.protocols || {};
    const installed = {
      strongswan: Boolean(this._findCharon()),
      ocserv: Boolean(which("ocserv")),
      headscale: Boolean(which("headscale")),
      nebula: Boolean(which("nebula")),
      zerotier: Boolean(which("zerotier-one") || fs.existsSync("/usr/sbin/zerotier-one")),
      tinc: Boolean(which("tincd")),
    };
    const out = {};
    for (const k of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) {
      const st = this._isRunning(k);
      out[k] = { ...(protos[k] || {}), installed: installed[k], running: st.running, pid: st.pid, interface: PROTOCOL_INTERFACES[k], error: this._errors[k] || null };
    }
    return out;
  }

  /**
   * Returns metadata (interface, IPv4/IPv6 subnets, gateway test IP) for every currently enabled protocol.
   */
  getEnabledProtocolsInfo(state) {
    const list = [];
    const addProto = (key, subnetV4, subnetV6, running = true) => {
      let gwV4 = "";
      try { if (subnetV4) gwV4 = nthHost(parseCidr(subnetV4), 1); } catch { /* ignore */ }
      list.push({
        protocol: key,
        interface: PROTOCOL_INTERFACES[key] || key,
        subnet_v4: subnetV4 || "",
        subnet_v6: subnetV6 || "",
        gateway_v4: gwV4,
        running,
      });
    };
    addProto("wireguard", state.hub?.tunnel_cidr_v4 || "10.100.0.0/24", state.hub?.tunnel_cidr_v6 || "fd10:100::/64", true);
    if (state.gateways?.openvpn?.enabled) addProto("openvpn", state.gateways.openvpn.subnet_v4, state.gateways.openvpn.subnet_v6, true);
    if (state.gateways?.softether?.enabled) addProto("softether", state.gateways.softether.subnet_v4, state.gateways.softether.subnet_v6, true);
    for (const p of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) {
      if (state.protocols?.[p]?.enabled) {
        const st = this._isRunning(p);
        addProto(p, state.protocols[p].subnet_v4, state.protocols[p].subnet_v6, st.running);
      }
    }
    return list;
  }

  /**
   * Tests real Inter-Protocol Access across all enabled protocols (or a specific pair):
   *  1. Policy evaluation (inter_protocol.enabled, allow_all, allowed_pairs)
   *  2. Live kernel iptables / ip6tables VARDNET_XPROTO_FWD rule verification
   *  3. Kernel IPv4 & IPv6 forwarding sysctl check (/proc/sys/net/ipv4/ip_forward)
   *  4. Live interface existence (`ip link show`) + `ip route get` lookup
   *  5. Real ICMP ping probe to destination protocol gateway/target IP
   */
  async testInterProtocolAccess(state, { sourceProto = null, destProto = null, targetIp = "" } = {}) {
    const enabled = this.getEnabledProtocolsInfo(state);
    const byKey = Object.fromEntries(enabled.map((e) => [e.protocol, e]));
    const ipCfg = state.inter_protocol || { enabled: true, allow_all: true, allowed_pairs: [] };
    const pairSet = new Set();
    for (const [a, b] of ipCfg.allowed_pairs || []) {
      pairSet.add(`${a}:${b}`);
      pairSet.add(`${b}:${a}`);
    }

    const readSysctl = (p) => { try { return fs.readFileSync(p, "utf8").trim() === "1"; } catch { return false; } };
    const ipForwardV4 = readSysctl("/proc/sys/net/ipv4/ip_forward");
    const ipForwardV6 = readSysctl("/proc/sys/net/ipv6/conf/all/forwarding");

    const rulesV4 = which("iptables") ? runCmd("iptables", ["-S", "VARDNET_XPROTO_FWD"]).stdout : "";
    const rulesV6 = which("ip6tables") ? runCmd("ip6tables", ["-S", "VARDNET_XPROTO_FWD"]).stdout : "";
    const linkOut = which("ip") ? runCmd("ip", ["-o", "link", "show"]).stdout : "";

    const hasIface = (iface) => {
      if (iface === "ipsec") return Boolean(this._findCharon());
      if (iface.endsWith("+")) {
        const pref = iface.slice(0, -1);
        return linkOut.split(/\r?\n/).some((l) => l.includes(`: ${pref}`));
      }
      return linkOut.includes(`: ${iface}:`) || linkOut.includes(`: ${iface}@`);
    };

    const hasRule = (rulesText, srcIface, dstIface) => {
      const sMatch = srcIface === "ipsec" ? "--pol ipsec" : `-i ${srcIface}`;
      const dMatch = dstIface === "ipsec" ? "--pol ipsec" : `-o ${dstIface}`;
      return rulesText.split(/\r?\n/).some((l) => l.includes(sMatch) && l.includes(dMatch) && l.includes("-j ACCEPT"));
    };

    const pingOnce = (ip) => new Promise((resolve) => {
      if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) return resolve({ ok: false, rtt_ms: null });
      const args = ip.includes(":") ? ["-6", "-c", "1", "-W", "1", ip] : ["-c", "1", "-W", "1", ip];
      execFile("ping", args, { timeout: 2500 }, (err, stdout) => {
        const m = String(stdout || "").match(/time=([\d.]+)\s*ms/i);
        resolve({ ok: !err, rtt_ms: m ? Math.round(Number(m[1]) * 100) / 100 : null });
      });
    });

    const routeLookup = (ip) => {
      if (!ip || (!net.isIPv4(ip) && !net.isIPv6(ip))) return { ok: false, raw: "(no target IP)" };
      const r = runCmd("ip", [ip.includes(":") ? "-6" : "-4", "route", "get", ip]);
      return { ok: r.ok, raw: (r.stdout || r.stderr || "").trim().split(/\r?\n/)[0] || "(no route)" };
    };

    const pairs = [];
    if (sourceProto && destProto) {
      if (!byKey[sourceProto] || !byKey[destProto]) {
        throw Object.assign(new Error(`Both '${sourceProto}' and '${destProto}' must be enabled to test.`), { status: 400 });
      }
      pairs.push([byKey[sourceProto], byKey[destProto]]);
    } else {
      for (const s of enabled) {
        for (const d of enabled) {
          if (s.protocol === d.protocol) continue;
          pairs.push([s, d]);
        }
      }
    }

    // Probe each unique destination gateway IP ONCE in parallel for fast (<1.5s) full-matrix execution
    const uniqueProbeIps = [...new Set(pairs.map(([, d]) => String(targetIp || "").trim() || d.gateway_v4).filter(Boolean))];
    const pingMap = {};
    const routeMap = {};
    await Promise.all(
      uniqueProbeIps.map(async (ip) => {
        routeMap[ip] = routeLookup(ip);
        pingMap[ip] = await pingOnce(ip);
      })
    );

    const results = [];
    for (const [s, d] of pairs) {
      const policyAllowed = Boolean(ipCfg.enabled && (ipCfg.allow_all || pairSet.has(`${s.protocol}:${d.protocol}`)));
      const fwV4Ok = hasRule(rulesV4, s.interface, d.interface);
      const fwV6Ok = hasRule(rulesV6, s.interface, d.interface);
      const srcUp = hasIface(s.interface);
      const dstUp = hasIface(d.interface);
      const probeIp = String(targetIp || "").trim() || d.gateway_v4;
      const route = probeIp ? routeMap[probeIp] || { ok: false, raw: "(no route)" } : { ok: false, raw: "(no target IP)" };
      const ping = policyAllowed && probeIp ? pingMap[probeIp] || { ok: false, rtt_ms: null } : { ok: false, rtt_ms: null };

      let verdict = "READY";
      if (!policyAllowed) {
        verdict = !fwV4Ok && !fwV6Ok ? "BLOCKED" : "FAIL";
      } else if (ping.ok && (fwV4Ok || !which("iptables"))) {
        verdict = "PASS";
      } else if (fwV4Ok && (ipForwardV4 || ipForwardV6)) {
        verdict = "READY";
      } else if (!which("iptables")) {
        verdict = "READY";
      } else {
        verdict = "FAIL";
      }

      results.push({
        source: s.protocol,
        dest: d.protocol,
        source_interface: s.interface,
        dest_interface: d.interface,
        target_ip: probeIp || null,
        policy_allowed: policyAllowed,
        firewall_v4_rule: fwV4Ok,
        firewall_v6_rule: fwV6Ok,
        source_iface_up: srcUp,
        dest_iface_up: dstUp,
        kernel_route: route.raw,
        ping_ok: ping.ok,
        rtt_ms: ping.rtt_ms,
        verdict,
      });
    }

    return {
      ok: true,
      tested_at: new Date().toISOString(),
      inter_protocol_enabled: Boolean(ipCfg.enabled),
      allow_all: Boolean(ipCfg.allow_all),
      ip_forward_v4: ipForwardV4,
      ip_forward_v6: ipForwardV6,
      enabled_protocols: enabled,
      summary: {
        total_pairs: results.length,
        pass: results.filter((r) => r.verdict === "PASS").length,
        ready: results.filter((r) => r.verdict === "READY").length,
        blocked: results.filter((r) => r.verdict === "BLOCKED").length,
        fail: results.filter((r) => r.verdict === "FAIL").length,
      },
      results,
    };
  }
}
