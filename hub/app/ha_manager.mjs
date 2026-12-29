import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import https from "node:https";
import { safeEqual } from "./sso_manager.mjs";

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }) };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

function postJson(urlStr, body, token) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const data = Buffer.from(JSON.stringify(body), "utf8");
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 8443,
        path: u.pathname,
        method: "POST",
        rejectUnauthorized: false,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(data.length),
          "X-HA-Token": token,
        },
        timeout: 2500,
      },
      (res) => {
        let txt = "";
        res.on("data", (c) => (txt += c.toString("utf8")));
        res.on("end", () => {
          try { resolve({ status: res.statusCode, json: JSON.parse(txt) }); }
          catch { resolve({ status: res.statusCode, json: null }); }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("HA peer sync timeout")));
    req.write(data);
    req.end();
  });
}

export class HAManager {
  constructor({ getStateFn, applySyncFn, onRoleChangeFn, getOnlineSpokesFn, onTransitChangeFn, onPeerStateChangeFn }) {
    this.getStateFn = getStateFn;
    this.applySyncFn = applySyncFn;
    this.onRoleChangeFn = onRoleChangeFn;
    this.getOnlineSpokesFn = getOnlineSpokesFn;
    this.onTransitChangeFn = onTransitChangeFn;
    this.onPeerStateChangeFn = onPeerStateChangeFn;
    this._lastTransitKey = "";

    this.nodeId = process.env.HA_NODE_ID || "hub-1";
    this.configuredRole = (process.env.HA_ROLE || "standalone").toLowerCase();
    this.haMode = (process.env.HA_MODE || "active-active").toLowerCase();
    this.priority = Number(process.env.HA_PRIORITY || (this.configuredRole === "primary" ? "100" : "80"));
    this.sharedToken = (process.env.HA_SYNC_TOKEN || "").trim() || crypto.randomBytes(24).toString("hex");
    this.wgHaInterface = "wg-ha";
    this.wgHaLocalV4 = process.env.HA_WG_LOCAL_V4 || "10.250.0.1/24";
    this.wgHaLocalV6 = process.env.HA_WG_LOCAL_V6 || "fd10:250::1/64";
    this.wgHaUp = false;
    this.isActive = this.configuredRole !== "standby" || this.haMode === "active-active";
    this.isConfigLeader = this.configuredRole !== "standby";
    this.lastSyncError = null;
    this.events = [];
    this.peers = this._parsePeers();
    this._remoteSpokes = {};
    this._timer = null;
  }

  _parsePeers() {
    const raw = (process.env.HA_PEERS || "").trim();
    if (!raw) return [];
    return raw.split(";").map((item) => {
      const [nodeId, prio, wgV4, wgV6, endpoint, pubKey] = item.split("|").map((s) => (s || "").trim());
      return {
        node_id: nodeId || "peer",
        priority: Number(prio || 80),
        wg_ip_v4: wgV4 || "",
        wg_ip_v6: wgV6 || "",
        endpoint: endpoint || "",
        public_key: pubKey || "",
        reachable: false,
        reported_active: false,
        online_spokes: [],
        last_seen_ts: 0,
        last_error: null,
      };
    });
  }

  quorumInfo() {
    const clusterSize = 1 + this.peers.length;
    const quorumRequired = Math.floor(clusterSize / 2) + 1;
    const reachablePeers = this.peers.filter((p) => p.reachable).length;
    const reachableNodes = 1 + reachablePeers;
    const hasQuorum = clusterSize <= 1 || reachableNodes >= quorumRequired;
    return { cluster_size: clusterSize, quorum_required: quorumRequired, reachable_nodes: reachableNodes, has_quorum: hasQuorum };
  }

  canWrite() {
    return this.quorumInfo().has_quorum;
  }

  getRemoteSpokeTransitMap() {
    const localOnline = this.getOnlineSpokesFn ? this.getOnlineSpokesFn() : {};
    const out = {};
    for (const peer of this.peers) {
      if (!peer.reachable || !peer.wg_ip_v4) continue;
      for (const sid of peer.online_spokes || []) {
        if (!localOnline[sid] && !out[sid]) {
          out[sid] = { node_id: peer.node_id, wg_ip_v4: peer.wg_ip_v4, wg_ip_v6: peer.wg_ip_v6 };
        }
      }
    }
    return out;
  }

  start() {
    if (!this.peers.length || this._timer) return;
    this._setupWgHaInterface();
    this._timer = setInterval(() => this._tick().catch(() => {}), 2000);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }

  _setupWgHaInterface() {
    const priv = process.env.HA_WG_PRIVATE_KEY || "";
    if (!priv) return;
    const psk = (process.env.HA_WG_PSK || "").trim();
    const port = Number(process.env.HA_WG_LISTEN_PORT || "51821");
    const lines = ["[Interface]", `PrivateKey = ${priv}`, `ListenPort = ${port}`, ""];
    for (const p of this.peers) {
      if (!p.public_key) continue;
      lines.push("[Peer]", `PublicKey = ${p.public_key}`);
      if (psk) lines.push(`PresharedKey = ${psk}`);
      lines.push(`AllowedIPs = ${p.wg_ip_v4}/32, ${p.wg_ip_v6}/128`);
      if (p.endpoint) lines.push(`Endpoint = ${p.endpoint}`);
      lines.push("PersistentKeepalive = 5", "");
    }
    fs.mkdirSync("/etc/wireguard", { recursive: true, mode: 0o700 });
    const conf = "/etc/wireguard/wg-ha.conf";
    fs.writeFileSync(conf, lines.join("\n"), { mode: 0o600 });
    if (!runCmd("ip", ["link", "show", "dev", "wg-ha"]).ok) {
      runCmd("ip", ["link", "add", "dev", "wg-ha", "type", "wireguard"]);
    }
    const ok = runCmd("wg", ["syncconf", "wg-ha", conf]).ok;
    runCmd("ip", ["-4", "addr", "replace", this.wgHaLocalV4, "dev", "wg-ha"]);
    runCmd("ip", ["-6", "addr", "replace", this.wgHaLocalV6, "dev", "wg-ha"]);
    runCmd("ip", ["link", "set", "up", "dev", "wg-ha"]);
    this.wgHaUp = ok;
  }

  async _tick() {
    const snap = this.getStateFn();
    const localSpokes = Object.keys(this.getOnlineSpokesFn ? this.getOnlineSpokesFn() : {});
    for (const peer of this.peers) {
      if (!peer.wg_ip_v4) continue;
      const wasReachable = peer.reachable;
      try {
        const res = await postJson(
          `https://${peer.wg_ip_v4}:8443/api/ha/sync`,
          { node_id: this.nodeId, priority: this.priority, is_active: this.isActive, online_spokes: localSpokes, state: snap },
          this.sharedToken
        );
        if (res.status === 200) {
          peer.reachable = true;
          peer.last_seen_ts = Date.now() / 1000;
          peer.reported_active = Boolean(res.json?.is_active);
          peer.online_spokes = res.json?.online_spokes || [];
          peer.last_error = null;
          if (!wasReachable) {
            this.events.push({ timestamp: Date.now() / 1000, node: peer.node_id, event: "PEER_RECOVERED", detail: `${peer.node_id} reachable over wg-ha` });
            this.onPeerStateChangeFn?.({ peer_id: peer.node_id, reachable: true, prev_reachable: false });
          }
        }
      } catch (err) {
        if (Date.now() / 1000 - peer.last_seen_ts > 7) {
          peer.reachable = false;
          if (wasReachable) {
            this.events.push({ timestamp: Date.now() / 1000, node: peer.node_id, event: "PEER_LOST", detail: `${peer.node_id} unreachable: ${err?.message || err}` });
            this.onPeerStateChangeFn?.({ peer_id: peer.node_id, reachable: false, prev_reachable: true, error: String(err?.message || err) });
          }
        }
        peer.last_error = String(err?.message || err);
      }
    }
    const transitMap = this.getRemoteSpokeTransitMap();
    const transitKey = JSON.stringify(transitMap);
    if (transitKey !== this._lastTransitKey) {
      this._lastTransitKey = transitKey;
      this.onTransitChangeFn?.(transitMap);
    }
  }

  handleIncomingSync(body, token) {
    if (!safeEqual(token, this.sharedToken)) throw Object.assign(new Error("Invalid HA sync token."), { status: 403 });
    const peer = this.peers.find((p) => p.node_id === body.node_id);
    if (peer) {
      peer.reachable = true;
      peer.last_seen_ts = Date.now() / 1000;
      peer.reported_active = Boolean(body.is_active);
      peer.online_spokes = body.online_spokes || [];
    }
    if (body.state) this.applySyncFn(body.state);
    return {
      ok: true,
      node_id: this.nodeId,
      is_active: this.isActive,
      online_spokes: Object.keys(this.getOnlineSpokesFn ? this.getOnlineSpokesFn() : {}),
    };
  }

  promote() {
    this.isActive = true;
    this.onRoleChangeFn?.(true);
    return this.status();
  }

  demote() {
    this.isActive = false;
    this.onRoleChangeFn?.(false);
    return this.status();
  }

  status() {
    const q = this.quorumInfo();
    return {
      node_id: this.nodeId,
      configured_role: this.configuredRole,
      ha_mode: this.haMode,
      priority: this.priority,
      ...q,
      is_active: this.isActive,
      is_config_leader: this.isConfigLeader,
      effective_state: this.isActive ? (this.haMode === "active-active" ? "ACTIVE/ACTIVE" : "ACTIVE") : "STANDBY",
      current_leader_id: this.nodeId,
      wg_ha_interface: this.wgHaInterface,
      wg_ha_up: this.wgHaUp,
      wg_ha_local_v4: this.wgHaLocalV4,
      wg_ha_local_v6: this.wgHaLocalV6,
      last_sync_error: this.lastSyncError,
      peers: this.peers.map((p) => ({
        ...p,
        last_seen_age_sec: p.last_seen_ts ? Math.round((Date.now() / 1000 - p.last_seen_ts) * 10) / 10 : null,
      })),
      events: this.events.slice(-20),
    };
  }
}
