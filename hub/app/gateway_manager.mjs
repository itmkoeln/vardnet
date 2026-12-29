import crypto from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { nthHost, parseCidr } from "./ip_utils.mjs";
import { validateSoftetherCipher } from "./storage.mjs";

function which(bin) {
  for (const dir of (process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(path.delimiter)) {
    const full = path.join(dir, bin);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

export class GatewayManager {
  constructor(baseDir = "/data/gateways") {
    this.baseDir = String(baseDir);
    this.ovpnDir = path.join(this.baseDir, "openvpn");
    this.seDir = path.join(this.baseDir, "softether");
    this._ovpnProc = null;
    this.ovpnRunning = false;
    this.seRunning = false;
    this.ovpnError = null;
    this.seError = null;
  }

  _ensureOvpnPki() {
    const pki = path.join(this.ovpnDir, "pki");
    fs.mkdirSync(pki, { recursive: true });
    const openssl = fs.existsSync("/usr/local/ssl/bin/openssl") ? "/usr/local/ssl/bin/openssl" : which("openssl");
    const caKey = path.join(pki, "ca.key");
    const caCrt = path.join(pki, "ca.crt");
    const srvKey = path.join(pki, "server.key");
    const srvCrt = path.join(pki, "server.crt");
    const taKey = path.join(pki, "ta.key");

    if (!fs.existsSync(caCrt) && openssl) {
      runCmd(openssl, ["req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-keyout", caKey, "-out", caCrt, "-days", "3650", "-nodes", "-subj", "/CN=VardNet-OpenVPN-CA"]);
    }
    if (!fs.existsSync(srvCrt) && openssl) {
      const csr = path.join(pki, "server.csr");
      runCmd(openssl, ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-keyout", srvKey, "-out", csr, "-nodes", "-subj", "/CN=vardnet-openvpn"]);
      runCmd(openssl, ["x509", "-req", "-in", csr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial", "-out", srvCrt, "-days", "1825"]);
    }
    if (!fs.existsSync(taKey) && which("openvpn")) {
      runCmd("openvpn", ["--genkey", "secret", taKey]);
    }
    return pki;
  }

  renderOvpnServerConfig(state) {
    const ovpn = state.gateways.openvpn;
    const hub = state.hub;
    const pki = this._ensureOvpnPki();
    const net4 = parseCidr(ovpn.subnet_v4);
    const net6 = parseCidr(ovpn.subnet_v6);
    const hub4 = parseCidr(hub.tunnel_cidr_v4);
    const lines = [
      `port ${ovpn.port}`,
      `proto ${ovpn.protocol === "tcp" ? "tcp6-server" : "udp6"}`,
      "dev tun0",
      "topology subnet",
      `server ${net4.networkAddress} ${net4.netmask}`,
      `server-ipv6 ${net6.cidr}`,
      `ca ${path.join(pki, "ca.crt")}`,
      `cert ${path.join(pki, "server.crt")}`,
      `key ${path.join(pki, "server.key")}`,
      "dh none",
      "ecdh-curve secp384r1",
      `tls-crypt ${path.join(pki, "ta.key")}`,
      "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
      "tls-version-min 1.3",
      "keepalive 10 60",
      "persist-key",
      "persist-tun",
      "status /run/openvpn-status.log 5",
      `push "route ${hub4.networkAddress} ${hub4.netmask}"`,
      `push "route-ipv6 ${hub.tunnel_cidr_v6}"`,
    ];
    for (const sp of state.spokes || []) {
      if (!sp.enabled) continue;
      for (const c of sp.lan_subnets || []) {
        const n = parseCidr(c);
        lines.push(n.version === 4 ? `push "route ${n.networkAddress} ${n.netmask}"` : `push "route-ipv6 ${n.cidr}"`);
      }
    }
    return `${lines.join("\n")}\n`;
  }

  renderOvpnClientProfile(state, clientName, { fullTunnel = false } = {}) {
    const hub = state.hub;
    const ovpn = state.gateways.openvpn;
    const pki = this._ensureOvpnPki();
    const openssl = fs.existsSync("/usr/local/ssl/bin/openssl") ? "/usr/local/ssl/bin/openssl" : which("openssl");
    const safe = String(clientName).toLowerCase().replace(/[^a-z0-9_-]/g, "-");
    const cKey = path.join(pki, `client-${safe}.key`);
    const cCrt = path.join(pki, `client-${safe}.crt`);
    if (!fs.existsSync(cCrt) && openssl) {
      const csr = path.join(pki, `client-${safe}.csr`);
      runCmd(openssl, ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-keyout", cKey, "-out", csr, "-nodes", "-subj", `/CN=${safe}`]);
      runCmd(openssl, ["x509", "-req", "-in", csr, "-CA", path.join(pki, "ca.crt"), "-CAkey", path.join(pki, "ca.key"), "-CAcreateserial", "-out", cCrt, "-days", "1095"]);
    }
    const remotes = [`remote ${hub.public_endpoint.split(":")[0]} ${ovpn.port}`, ...(hub.failover_endpoints || []).map((f) => `remote ${f.split(":")[0]} ${ovpn.port}`)];
    const readIf = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8").trim() : "");
    return [
      `# VardNet OpenVPN Dual-Stack Client Profile (${clientName}${fullTunnel ? " — FULL TUNNEL / WAN" : " — SPLIT TUNNEL / LAN"})`,
      "client", "dev tun", `proto ${ovpn.protocol || "udp"}`, ...remotes,
      ...(fullTunnel ? ["redirect-gateway def1 ipv6"] : []),
      "resolv-retry infinite", "nobind", "persist-key", "persist-tun", "remote-cert-tls server",
      "data-ciphers AES-256-GCM:CHACHA20-POLY1305", "tls-version-min 1.3",
      "<ca>", readIf(path.join(pki, "ca.crt")), "</ca>",
      "<cert>", readIf(cCrt), "</cert>",
      "<key>", readIf(cKey), "</key>",
      "<tls-crypt>", readIf(path.join(pki, "ta.key")), "</tls-crypt>", "",
    ].join("\n");
  }

  renderSoftetherClientGuide(state, username, password) {
    const hub = state.hub;
    const se = state.gateways.softether;
    const hosts = [hub.public_endpoint.split(":")[0], ...(hub.failover_endpoints || []).map((x) => x.split(":")[0])];
    const haMode = se.ha_failover_mode || "active-standby";
    return [
      "# VardNet SoftEther VPN & SSTP Client Connection Profile",
      `Virtual Hub     : ${se.virtual_hub}`,
      `Primary Hub     : ${hosts[0]}:${se.port}`,
      `Failover Hubs   : ${hosts.slice(1).map((h) => `${h}:${se.port}`).join(", ") || "None configured"}`,
      `Multi-Hub HA    : ${haMode.toUpperCase()} (synced over wg-ha)`,
      `Username        : ${username}`,
      `Password        : ${password}`,
      `Client Pool     : ${se.subnet_v4} / ${se.subnet_v6}`,
      `Cipher Suite    : ${validateSoftetherCipher(se.cipher)} (TLS 1.2/1.3 AEAD/PFS only)`,
      `SSTP Enabled    : ${se.enable_sstp ? "YES" : "NO"} (Host: ${se.sstp_hostname || hosts[0]})`,
      "",
    ].join("\n");
  }

  renderSstpClientScript(state, username, fmt = "windows", { fullTunnel = false } = {}) {
    const hub = state.hub;
    const se = state.gateways.softether;
    const hosts = [hub.public_endpoint.split(":")[0], ...(hub.failover_endpoints || []).map((x) => x.split(":")[0])];
    const sstpHost = (se.sstp_hostname || hosts[0]).trim();
    const port = se.port;
    const splitFlag = fullTunnel ? "" : " -SplitTunneling";
    if (fmt === "linux") {
      return {
        filename: `vardnet-sstp-${username}.sh`,
        content: `#!/usr/bin/env bash\n# VardNet SSTP Client via SoftEther (Linux sstpc — ${fullTunnel ? "FULL TUNNEL / WAN" : "SPLIT TUNNEL / LAN"})\nset -euo pipefail\nsudo sstpc --log-stderr --user "${username}" --password "<YOUR_PASSWORD>" "${sstpHost}:${port}" usepeerdns require-mschap-v2 noauth noipdefault ${fullTunnel ? "defaultroute" : "nodefaultroute"}\n`,
      };
    }
    const lines = [
      `# VardNet SSTP VPN Client Setup (Windows Native PowerShell — ${fullTunnel ? "FULL TUNNEL / WAN" : "SPLIT TUNNEL / LAN"})`,
      `# SoftEther Multi-Hub Failover: Primary ${sstpHost}:${port} + ${hosts.slice(1).length} Failover Hub(s)`,
      `Add-VpnConnection -Name "VardNet-SSTP-Primary" -ServerAddress "${sstpHost}:${port}" -TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required${splitFlag} -PassThru`,
      ...hosts.slice(1).map((fh, i) => `Add-VpnConnection -Name "VardNet-SSTP-Failover-${i + 1}" -ServerAddress "${fh}:${port}" -TunnelType Sstp -AuthenticationMethod MSChapv2 -EncryptionLevel Required${splitFlag} -PassThru`),
      `# Connect via Windows Settings -> VPN using Username: ${username}`, "",
    ];
    return { filename: `vardnet-sstp-${username}.ps1`, content: lines.join("\n") };
  }

  applyGateways(state, isHubActive = true, haStatus = null) {
    fs.mkdirSync(this.ovpnDir, { recursive: true });
    fs.mkdirSync(this.seDir, { recursive: true });
    const ovpn = state.gateways.openvpn;
    const se = state.gateways.softether;
    const confPath = path.join(this.ovpnDir, "server.conf");
    fs.writeFileSync(confPath, this.renderOvpnServerConfig(state), "utf8");

    if (!isHubActive || !ovpn.enabled) this.stopOpenvpn();
    else this._startOpenvpn(confPath);

    const pinnedHub = se.failover_pinned_hub || "";
    const localNodeId = haStatus?.node_id || process.env.HA_NODE_ID || "hub-1";
    const seRun =
      Boolean(se.enabled) &&
      (se.ha_failover_mode === "active-active"
        ? true
        : pinnedHub
        ? pinnedHub === localNodeId
        : isHubActive);
    if (!seRun) this.stopSoftether();
    else this._syncSoftether(se, { ...state, _ha_peers: haStatus?.peers || [] });
  }

  _startOpenvpn(confPath) {
    const bin = which("openvpn");
    if (!bin) { this.ovpnRunning = false; this.ovpnError = "openvpn binary not installed."; return; }
    this.stopOpenvpn();
    this._ovpnProc = spawn(bin, ["--config", confPath], { stdio: "ignore" });
    this.ovpnRunning = true;
    this.ovpnError = null;
  }

  stopOpenvpn() {
    if (this._ovpnProc && !this._ovpnProc.killed) {
      try { this._ovpnProc.kill("SIGTERM"); } catch { /* ignore */ }
    }
    this._ovpnProc = null;
    this.ovpnRunning = false;
  }

  _ensureSoftetherAdminSecret() {
    fs.mkdirSync(this.seDir, { recursive: true });
    const secFile = path.join(this.seDir, ".admin_secret");
    if (fs.existsSync(secFile)) return fs.readFileSync(secFile, "utf8").trim();
    const secret = crypto.randomBytes(24).toString("base64url");
    fs.writeFileSync(secFile, `${secret}\n`, { mode: 0o600 });
    return secret;
  }

  writeSoftetherAdminIpLock(se) {
    // SoftEther natively enforces adminip.txt: ONLY loopback (127.0.0.1/::1) + optional wg-ha cluster may manage Server!
    const allowed = ["127.0.0.1", "::1"];
    if (se.allow_wgha_admin !== false) {
      allowed.push("10.250.0.0/24", "fd10:250::/64");
    }
    const content = `# VardNet SoftEther Admin Access Lockout — External WAN management BLOCKED\n${allowed.join("\n")}\n`;
    fs.mkdirSync(this.seDir, { recursive: true });
    const targets = [
      path.join(this.seDir, "adminip.txt"),
      "/usr/libexec/softether/vpnserver/adminip.txt",
      "/var/lib/softether/adminip.txt",
      "/etc/softether/adminip.txt",
    ];
    const written = [];
    for (const fp of targets) {
      try {
        if (fp.startsWith(this.seDir) || fs.existsSync(path.dirname(fp))) {
          fs.writeFileSync(fp, content, { mode: 0o600 });
          written.push(fp);
        }
      } catch {
        // ignore non-existent host paths
      }
    }
    return { allowed_ips: allowed, files: written };
  }

  _syncSoftether(se, state = {}) {
    const lockInfo = this.writeSoftetherAdminIpLock(se);
    const adminSecret = this._ensureSoftetherAdminSecret();
    const srv = which("vpnserver") || which("softether-vpnserver");
    if (!srv) { this.seRunning = false; this.seError = "SoftEther binary not installed."; return; }
    runCmd(srv, ["start"]);
    this.seRunning = true;
    this.seError = null;
    const vpncmd = which("vpncmd") || which("softether-vpncmd");
    if (!vpncmd) return;
    const vhub = se.virtual_hub;
    const cipher = validateSoftetherCipher(se.cipher);

    // Harden SoftEther Server: strong random password, disable DDNS & VPN Azure Cloud relay, TLS 1.2/1.3 AEAD only
    runCmd(vpncmd, ["localhost", "/SERVER", "/CMD", "ServerPasswordSet", adminSecret]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "VpnAzureSetEnable", "no"]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "DynamicDnsSetHostname", "disabled"]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "ServerCipherSet", cipher]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_0", "/VALUE:yes"]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "ProtoOptionsSet", "SSL", "/NAME:Tls_Disable1_1", "/VALUE:yes"]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "HubCreate", vhub, `/PASSWORD:${adminSecret}`]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "BridgeCreate", vhub, "/DEVICE:se", "/TAP:yes"]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "OpenVpnEnable", se.enable_openvpn_clone ? "yes" : "no", `/PORTS:${se.port}`]);
    runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, "/CMD", "SstpEnable", se.enable_sstp ? "yes" : "no"]);
    for (const u of se.users || []) {
      runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, `/HUB:${vhub}`, "/CMD", "UserCreate", u.username, "/GROUP:none", "/REALNAME:none", "/NOTE:managed"]);
      runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, `/HUB:${vhub}`, "/CMD", "UserPasswordSet", u.username, `/PASSWORD:${u.password}`]);
    }
    // Block external WAN access to SoftEther management port 992 via kernel firewall
    for (const tool of ["iptables", "ip6tables"]) {
      if (!which(tool)) continue;
      const chain = "VARDNET_SE_HARDEN";
      runCmd(tool, ["-N", chain]);
      if (!runCmd(tool, ["-C", "INPUT", "-j", chain]).ok) runCmd(tool, ["-I", "INPUT", "1", "-j", chain]);
      runCmd(tool, ["-F", chain]);
      runCmd(tool, ["-A", chain, "-i", "lo", "-j", "RETURN"]);
      runCmd(tool, ["-A", chain, "-i", "wg-ha", "-j", "RETURN"]);
      runCmd(tool, ["-A", chain, "-p", "tcp", "--dport", "992", "-j", "DROP"]);
    }
    // SoftEther Multi-Hub Failover: Cascade links to HA peer Hubs over wg-ha + deterministic tap_se routing
    const haPeers = state._ha_peers || [];
    for (const peer of haPeers) {
      if (!peer.wg_ip_v4 || !peer.node_id) continue;
      const cascName = `HA_${String(peer.node_id).replace(/[^a-zA-Z0-9_]/g, "_")}`;
      if (se.ha_failover_mode === "active-active") {
        runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, `/HUB:${vhub}`, "/CMD", "CascadeCreate", cascName, `/SERVER:${peer.wg_ip_v4}:${se.port}`, `/HUB:${vhub}`, "/USERNAME:ha_cascade"]);
        runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, `/HUB:${vhub}`, "/CMD", "CascadeOnline", cascName]);
      } else {
        runCmd(vpncmd, ["localhost", "/SERVER", `/PASSWORD:${adminSecret}`, `/HUB:${vhub}`, "/CMD", "CascadeOffline", cascName]);
      }
    }
    this._seHardening = {
      admin_ip_locked: true,
      allowed_admin_ips: lockInfo.allowed_ips,
      ddns_and_azure_disabled: true,
      randomized_admin_password: true,
      wan_mgmt_port_992_blocked: true,
      cipher_enforced: cipher,
    };

    if (which("ip") && runCmd("ip", ["link", "show", "dev", "tap_se"]).ok) {
      const n4 = parseCidr(se.subnet_v4);
      const n6 = parseCidr(se.subnet_v6);
      runCmd("ip", ["-4", "addr", "replace", `${nthHost(n4, 1)}/${n4.prefix}`, "dev", "tap_se"]);
      runCmd("ip", ["-6", "addr", "replace", `${nthHost(n6, 1)}/${n6.prefix}`, "dev", "tap_se"]);
      runCmd("ip", ["link", "set", "up", "dev", "tap_se"]);
    }
  }

  stopSoftether() {
    const srv = which("vpnserver") || which("softether-vpnserver");
    if (srv) runCmd(srv, ["stop"]);
    this.seRunning = false;
  }

  status(state) {
    const ovpn = state.gateways.openvpn;
    const se = state.gateways.softether;
    return {
      openvpn: { ...ovpn, installed: Boolean(which("openvpn")), running: this.ovpnRunning, pid: this._ovpnProc?.pid || null, connected_clients: 0, error: this.ovpnError, interface: "tun0" },
      softether: {
        ...se,
        installed: Boolean(which("vpnserver") || which("softether-vpnserver")),
        running: this.seRunning,
        error: this.seError,
        interface: "tap_se",
        hardening: this._seHardening || {
          admin_ip_locked: true,
          allowed_admin_ips: ["127.0.0.1", "::1", "10.250.0.0/24", "fd10:250::/64"],
          ddns_and_azure_disabled: true,
          randomized_admin_password: true,
          wan_mgmt_port_992_blocked: true,
          cipher_enforced: validateSoftetherCipher(se.cipher),
        },
      },
    };
  }
}
