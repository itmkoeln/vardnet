import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defaultDnsConfig } from "./dns_manager.mjs";
import { ALLOWED_FW_ACTIONS, ALLOWED_FW_PROTOS, defaultSiteGroups, sanitizePortSpec } from "./firewall_manager.mjs";
import { cidrContainsIp, cidrsOverlap, classifyCidr, normalizeCidrs, nthHost, parseCidr } from "./ip_utils.mjs";
import { ALLOWED_S2S_VENDORS, validateS2sCidrs } from "./ipsec_s2s_manager.mjs";
import { defaultOidcConfig } from "./oidc_manager.mjs";
import { defaultPqcKemConfig } from "./pqc_kem_daemon.mjs";
import { defaultPskRotationConfig } from "./psk_rotation_manager.mjs";
import { defaultQosConfig } from "./qos_traffic_manager.mjs";
import { hashPassword, safeEqual } from "./sso_manager.mjs";

export class StateError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "StateError";
  }
}

export const SOFTETHER_SECURE_CIPHERS = [
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-CHACHA20-POLY1305",
];

export function validateSoftetherCipher(cipher) {
  const val = String(cipher || SOFTETHER_SECURE_CIPHERS[0]).trim();
  if (!SOFTETHER_SECURE_CIPHERS.includes(val)) {
    throw new StateError(`Insecure SoftEther cipher '${val}' rejected. Allowed AEAD/PFS ciphers: ${SOFTETHER_SECURE_CIPHERS.join(", ")}`);
  }
  return val;
}

const clone = (x) => JSON.parse(JSON.stringify(x));
const uid = (len = 8) => crypto.randomBytes(Math.ceil(len / 2)).toString("hex").slice(0, len);

export class StateStore {
  constructor(dataPath, keypairFn, pskFn) {
    this.dataPath = String(dataPath);
    this.keypairFn = keypairFn;
    this.pskFn = pskFn;
    this._state = {};
    this._loadOrInit();
  }

  _defaultSso() {
    const adminUser = process.env.ADMIN_USER || "admin";
    const adminPass = process.env.ADMIN_PASSWORD || "ChangeMePQC2026!";
    return {
      enabled: String(process.env.SSO_ENABLED || "true").toLowerCase() === "true",
      allow_hub_sso: true,
      allow_spoke_sso: true,
      token_ttl_sec: Number(process.env.SSO_TOKEN_TTL || "60"),
      signing_key: process.env.SSO_SIGNING_KEY || crypto.randomBytes(32).toString("hex"),
      hub_webui_urls: {
        "hub-1": process.env.SSO_HUB1_URL || "https://localhost:8443",
        "hub-2": process.env.SSO_HUB2_URL || "https://localhost:8445",
        "hub-3": process.env.SSO_HUB3_URL || "https://localhost:8448",
      },
      users: [
        {
          id: "usr-admin",
          username: adminUser,
          role: "admin",
          password_hash: hashPassword(adminPass),
          enabled: true,
          mfa_enabled: false,
          mfa_secret: null,
          mfa_pending_secret: null,
          mfa_recovery_hashes: [],
          created_at: new Date().toISOString(),
        },
      ],
    };
  }

  _defaultGateways() {
    return {
      openvpn: {
        enabled: String(process.env.OPENVPN_ENABLED || "false").toLowerCase() === "true",
        port: Number(process.env.OPENVPN_PORT || "1194"),
        protocol: process.env.OPENVPN_PROTO || "udp",
        subnet_v4: process.env.OPENVPN_SUBNET_V4 || "10.110.0.0/24",
        subnet_v6: process.env.OPENVPN_SUBNET_V6 || "fd10:110::/64",
        clients: [],
      },
      softether: {
        enabled: String(process.env.SOFTETHER_ENABLED || "false").toLowerCase() === "true",
        port: Number(process.env.SOFTETHER_PORT || "5555"),
        virtual_hub: process.env.SOFTETHER_HUB || "WG_PQC_HUB",
        subnet_v4: process.env.SOFTETHER_SUBNET_V4 || "10.120.0.0/24",
        subnet_v6: process.env.SOFTETHER_SUBNET_V6 || "fd10:120::/64",
        cipher: process.env.SOFTETHER_CIPHER || "TLS_AES_256_GCM_SHA384",
        ha_failover_mode: process.env.SOFTETHER_HA_MODE || "active-standby",
        failover_pinned_hub: "",
        sstp_hostname: process.env.SOFTETHER_SSTP_HOSTNAME || "",
        enable_openvpn_clone: true,
        enable_sstp: true,
        enable_l2tp: false,
        users: [],
      },
    };
  }

  _defaultProtocols() {
    return {
      strongswan: { enabled: false, subnet_v4: "10.130.0.0/24", subnet_v6: "fd10:130::/64", users: [] },
      ocserv: { enabled: false, port: 4443, subnet_v4: "10.135.0.0/24", subnet_v6: "fd10:135::/64", users: [] },
      headscale: { enabled: false, port: 8085, server_url: "", magic_dns_domain: "vardnet.internal", subnet_v4: "100.64.0.0/10", subnet_v6: "fd7a:115c:a1e0::/48" },
      nebula: { enabled: false, port: 4242, subnet_v4: "10.140.0.0/24", subnet_v6: "", nodes: [] },
      zerotier: { enabled: false, port: 9993, network_ids: [], subnet_v4: "", subnet_v6: "" },
      tinc: { enabled: false, port: 655, subnet_v4: "10.145.0.0/24", subnet_v6: "fd10:145::/64", nodes: [] },
    };
  }

  _defaultMonitoring() {
    return {
      metrics_enabled: String(process.env.METRICS_ENABLED || "true").toLowerCase() === "true",
      metrics_token: process.env.METRICS_BEARER_TOKEN || crypto.randomBytes(24).toString("hex"),
      metrics_allowlist: (process.env.METRICS_ALLOWLIST || "").split(",").map((s) => s.trim()).filter(Boolean),
      webhooks: [],
      key_rotation_reminder_days: Number(process.env.KEY_ROTATION_REMINDER_DAYS || "90"),
    };
  }

  _defaultSpeedtest() {
    return {
      enabled: String(process.env.SPEEDTEST_ENABLED || "true").toLowerCase() === "true",
      interval_minutes: Number(process.env.SPEEDTEST_INTERVAL_MIN || "60"),
      payload_mb: Number(process.env.SPEEDTEST_PAYLOAD_MB || "4"),
      test_hub_to_hub: true,
      test_hub_to_spoke: true,
      retention_limit: 200,
    };
  }

  _loadOrInit() {
    fs.mkdirSync(path.dirname(this.dataPath), { recursive: true });
    if (fs.existsSync(this.dataPath)) {
      this._state = JSON.parse(fs.readFileSync(this.dataPath, "utf8"));
      this._migrate();
      return;
    }
    const [priv, pub] = this.keypairFn();
    const v4 = parseCidr(process.env.WG_HUB_SUBNET_V4 || process.env.WG_HUB_SUBNET || "10.100.0.0/24");
    const v6 = parseCidr(process.env.WG_HUB_SUBNET_V6 || "fd10:100::/64");
    const rawFailovers = process.env.WG_HUB_FAILOVER_ENDPOINTS || process.env.WG_HUB_FAILOVER_ENDPOINT || "";
    const failoverList = rawFailovers.split(",").map((s) => s.trim()).filter(Boolean);
    const now = new Date().toISOString();

    this._state = {
      revision: 1,
      updated_at: now,
      hub: {
        interface: process.env.WG_INTERFACE || "wg0",
        public_endpoint: process.env.WG_HUB_ENDPOINT || "hub-primary.example.com",
        failover_endpoints: failoverList,
        failover_endpoint: failoverList[0] || "",
        listen_port: Number(process.env.WG_LISTEN_PORT || "51820"),
        tunnel_cidr_v4: v4.cidr,
        tunnel_ip_v4: nthHost(v4, 1),
        tunnel_cidr_v6: v6.cidr,
        tunnel_ip_v6: nthHost(v6, 1),
        private_key: priv,
        public_key: pub,
        mtu: Number(process.env.WG_MTU || "1420"),
        dns: process.env.WG_DEFAULT_DNS || "",
        base_domain: process.env.VARDNET_BASE_DOMAIN || "",
        acme_email: process.env.VARDNET_ACME_EMAIL || "",
        npm_enabled: String(process.env.VARDNET_NPM_ENABLED || "false").toLowerCase() === "true",
        keys_rotated_at: now,
      },
      spokes: [],
      spoke_failover_pins: {},
      roaming_clients: [],
      roaming_defaults: { client_isolation: true, default_dns: process.env.WG_DEFAULT_DNS || "10.100.0.1, fd10:100::1", default_search_domains: "" },
      direct_links: [],
      gateways: this._defaultGateways(),
      protocols: this._defaultProtocols(),
      inter_protocol: { enabled: true, allow_all: true, allowed_pairs: [] },
      sso: this._defaultSso(),
      monitoring: this._defaultMonitoring(),
      speedtest: this._defaultSpeedtest(),
      dns: defaultDnsConfig(),
      qos: defaultQosConfig(),
      managed_routes_v4: [],
      managed_routes_v6: [],
    };
    this._save();
  }

  _migrate() {
    let changed = false;
    const ensure = (k, fn) => {
      if (this._state[k] === undefined) {
        this._state[k] = fn();
        changed = true;
      }
    };
    ensure("spokes", () => []);
    ensure("spoke_failover_pins", () => ({}));
    ensure("roaming_clients", () => []);
    ensure("roaming_defaults", () => ({ client_isolation: true, default_dns: "10.100.0.1, fd10:100::1", default_search_domains: "" }));
    ensure("direct_links", () => []);
    ensure("gateways", () => this._defaultGateways());
    ensure("protocols", () => this._defaultProtocols());
    ensure("inter_protocol", () => ({ enabled: true, allow_all: true, allowed_pairs: [] }));
    ensure("sso", () => this._defaultSso());
    ensure("monitoring", () => this._defaultMonitoring());
    ensure("speedtest", () => this._defaultSpeedtest());
    ensure("dns", () => defaultDnsConfig());
    ensure("qos", () => defaultQosConfig());
    ensure("managed_routes_v4", () => []);
    ensure("managed_routes_v6", () => []);
    for (const u of this._state.sso.users || []) {
      if (u.mfa_enabled === undefined) {
        u.mfa_enabled = false;
        u.mfa_secret = null;
        u.mfa_pending_secret = null;
        u.mfa_recovery_hashes = [];
        changed = true;
      }
    }
    if (changed) this._save();
  }

  _bumpRevision() {
    this._state.revision = Number(this._state.revision || 0) + 1;
    this._state.updated_at = new Date().toISOString();
  }

  _save() {
    const tmp = `${this.dataPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this._state, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, this.dataPath);
    try { fs.chmodSync(this.dataPath, 0o600); } catch { /* ignore on non-POSIX */ }
  }

  snapshot() { return clone(this._state); }
  getHub() { return clone(this._state.hub); }
  getSso() { return clone(this._state.sso); }
  getGateways() { return clone(this._state.gateways); }
  getProtocols() { return clone(this._state.protocols); }
  getInterProtocol() { return clone(this._state.inter_protocol); }
  getMonitoring() { return clone(this._state.monitoring); }
  getSpeedtest() { return clone(this._state.speedtest); }
  getRoamingDefaults() { return clone(this._state.roaming_defaults); }
  listSpokes() { return clone(this._state.spokes); }
  getSpoke(id) { const s = this._state.spokes.find((x) => x.id === id); return s ? clone(s) : null; }
  listDirectLinks() { return clone(this._state.direct_links || []); }
  listRoamingClients() { return clone(this._state.roaming_clients || []); }
  getRoamingClient(id) { const c = (this._state.roaming_clients || []).find((x) => x.id === id); return c ? clone(c) : null; }
  getManagedRoutes() { return [clone(this._state.managed_routes_v4 || []), clone(this._state.managed_routes_v6 || [])]; }
  setManagedRoutes(v4, v6) { this._state.managed_routes_v4 = [...new Set(v4)].sort(); this._state.managed_routes_v6 = [...new Set(v6)].sort(); this._save(); }

  replaceFromSync(incoming) {
    const incRev = Number(incoming?.revision || 0);
    const locRev = Number(this._state.revision || 0);
    if (incRev <= locRev && this._state.hub?.public_key === incoming?.hub?.public_key) return false;
    const [pv4, pv6] = this.getManagedRoutes();
    this._state = clone(incoming);
    this._state.managed_routes_v4 = pv4;
    this._state.managed_routes_v6 = pv6;
    this._migrate();
    this._save();
    return true;
  }

  updateHub(updates) {
    const hub = this._state.hub;
    if (updates.public_endpoint !== undefined) {
      const ep = String(updates.public_endpoint).trim();
      if (!ep) throw new StateError("Public endpoint cannot be empty.");
      hub.public_endpoint = ep;
    }
    if (Array.isArray(updates.failover_endpoints)) {
      hub.failover_endpoints = updates.failover_endpoints.map((x) => String(x).trim()).filter(Boolean);
      hub.failover_endpoint = hub.failover_endpoints[0] || "";
    } else if (updates.failover_endpoint !== undefined) {
      hub.failover_endpoints = String(updates.failover_endpoint).split(",").map((x) => x.trim()).filter(Boolean);
      hub.failover_endpoint = hub.failover_endpoints[0] || "";
    }
    if (updates.listen_port !== undefined) {
      const p = Number(updates.listen_port);
      if (p < 1 || p > 65535) throw new StateError("Listen port must be 1..65535.");
      hub.listen_port = p;
    }
    if (updates.mtu !== undefined) {
      const m = Number(updates.mtu);
      if (m < 1280 || m > 1500) throw new StateError("MTU must be 1280..1500.");
      hub.mtu = m;
    }
    if (updates.dns !== undefined) hub.dns = String(updates.dns).trim();
    if (updates.base_domain !== undefined) {
      const bd = String(updates.base_domain).trim().toLowerCase().replace(/^\.+/, "");
      hub.base_domain = bd;
      if (bd) {
        const urls = (this._state.sso.hub_webui_urls ||= {});
        for (const hid of ["hub-1", "hub-2", "hub-3"]) {
          if (!urls[hid] || String(urls[hid]).includes("localhost")) urls[hid] = `https://${hid}.${bd}`;
        }
        for (const sp of this._state.spokes) {
          const sub = String(sp.subdomain || sp.name).trim().toLowerCase();
          sp.subdomain = sub;
          if (!sp.webui_url || String(sp.webui_url).includes("localhost")) sp.webui_url = `https://${sub}.${bd}`;
        }
      }
    }
    if (updates.acme_email !== undefined) hub.acme_email = String(updates.acme_email).trim();
    if (updates.npm_enabled !== undefined) hub.npm_enabled = Boolean(updates.npm_enabled);
    this._bumpRevision();
    this._save();
    return clone(hub);
  }

  _allocateIp(version, requested = null, excludeId = null) {
    const hub = this._state.hub;
    const netObj = parseCidr(version === 4 ? hub.tunnel_cidr_v4 : hub.tunnel_cidr_v6);
    const field = version === 4 ? "tunnel_ip_v4" : "tunnel_ip_v6";
    const used = new Set([hub[field]]);
    for (const s of this._state.spokes) if (s.id !== excludeId && s[field]) used.add(s[field]);
    for (const c of this._state.roaming_clients || []) if (c.id !== excludeId && c[field]) used.add(c[field]);
    if (requested) {
      const ip = String(requested).trim().split("/")[0];
      if (!cidrContainsIp(netObj, ip)) throw new StateError(`IPv${version} tunnel IP ${ip} is outside ${netObj.cidr}.`);
      if (used.has(ip)) throw new StateError(`IPv${version} tunnel IP ${ip} already in use.`);
      return ip;
    }
    for (let i = 2; i < 65000; i++) {
      const cand = nthHost(netObj, i);
      if (!used.has(cand)) return cand;
    }
    throw new StateError(`No free IPv${version} tunnel IPs in ${netObj.cidr}.`);
  }

  _validateSubnets(lanSubnets, excludeId = null, failoverGroup = "") {
    const normalized = normalizeCidrs(lanSubnets);
    const hubV4 = parseCidr(this._state.hub.tunnel_cidr_v4);
    const hubV6 = parseCidr(this._state.hub.tunnel_cidr_v6);
    const parsed = normalized.map(parseCidr);
    for (const n of parsed) {
      if (n.version === 4 && cidrsOverlap(n, hubV4)) throw new StateError(`LAN subnet ${n.cidr} overlaps with Hub tunnel ${hubV4.cidr}.`);
      if (n.version === 6 && cidrsOverlap(n, hubV6)) throw new StateError(`LAN subnet ${n.cidr} overlaps with Hub tunnel ${hubV6.cidr}.`);
    }
    for (let i = 0; i < parsed.length; i++) {
      for (let j = i + 1; j < parsed.length; j++) {
        if (cidrsOverlap(parsed[i], parsed[j])) throw new StateError(`LAN subnets ${parsed[i].cidr} and ${parsed[j].cidr} overlap.`);
      }
    }
    const fg = String(failoverGroup || "").trim().toLowerCase();
    for (const sp of this._state.spokes) {
      if (sp.id === excludeId) continue;
      if (fg && String(sp.failover_group || "").trim().toLowerCase() === fg) continue;
      for (const other of (sp.lan_subnets || []).map(parseCidr)) {
        for (const n of parsed) {
          if (cidrsOverlap(n, other)) throw new StateError(`LAN subnet ${n.cidr} overlaps with Spoke '${sp.name}' (${other.cidr}).`);
        }
      }
    }
    return normalized;
  }

  createSpoke(payload) {
    const name = String(payload.name || "").trim();
    if (!name) throw new StateError("Spoke name cannot be empty.");
    if (this._state.spokes.some((s) => s.name.toLowerCase() === name.toLowerCase())) {
      throw new StateError(`Spoke '${name}' already exists.`);
    }
    const fg = String(payload.failover_group || "").trim().toLowerCase();
    const role = String(payload.failover_role || "").trim().toUpperCase();
    if (!["", "A", "B"].includes(role)) throw new StateError("failover_role must be '', 'A', or 'B'.");
    const ipV4 = this._allocateIp(4, payload.tunnel_ip_v4 || payload.tunnel_ip);
    const ipV6 = this._allocateIp(6, payload.tunnel_ip_v6);
    const subnets = this._validateSubnets(payload.lan_subnets || [], null, fg);
    const [priv, pub] = this.keypairFn();
    const now = new Date().toISOString();
    const spoke = {
      id: payload.id || uid(10),
      name,
      description: String(payload.description || "").trim(),
      tunnel_ip_v4: ipV4,
      tunnel_ip_v6: ipV6,
      lan_subnets: subnets,
      private_key: priv,
      public_key: pub,
      preshared_key: this.pskFn(),
      enabled: payload.enabled !== undefined ? Boolean(payload.enabled) : true,
      site_group: String(payload.site_group || "default").trim().toLowerCase() || "default",
      route_to_all: payload.route_to_all !== undefined ? Boolean(payload.route_to_all) : true,
      allowed_spokes: Array.isArray(payload.allowed_spokes) ? [...payload.allowed_spokes] : [],
      nat_masquerade: Boolean(payload.nat_masquerade),
      lan_interface: String(payload.lan_interface || "eth0").trim() || "eth0",
      persistent_keepalive: Number(payload.persistent_keepalive ?? 25),
      webui_url: String(payload.webui_url || "").trim(),
      failover_group: fg,
      failover_role: role,
      failover_priority: Number(payload.failover_priority ?? (role === "B" ? 90 : 100)),
      keys_rotated_at: now,
      created_at: now,
    };
    this._state.spokes.push(spoke);
    this._bumpRevision();
    this._save();
    return clone(spoke);
  }

  updateSpoke(spokeId, payload) {
    const target = this._state.spokes.find((s) => s.id === spokeId);
    if (!target) throw new StateError(`Spoke '${spokeId}' not found.`);
    if (payload.name !== undefined) {
      const name = String(payload.name).trim();
      if (!name) throw new StateError("Spoke name cannot be empty.");
      if (this._state.spokes.some((s) => s.id !== spokeId && s.name.toLowerCase() === name.toLowerCase())) {
        throw new StateError(`Spoke '${name}' already exists.`);
      }
      target.name = name;
    }
    if (payload.description !== undefined) target.description = String(payload.description).trim();
    if (payload.tunnel_ip_v4) target.tunnel_ip_v4 = this._allocateIp(4, payload.tunnel_ip_v4, spokeId);
    if (payload.tunnel_ip_v6) target.tunnel_ip_v6 = this._allocateIp(6, payload.tunnel_ip_v6, spokeId);
    if (payload.failover_group !== undefined) target.failover_group = String(payload.failover_group).trim().toLowerCase();
    if (payload.failover_role !== undefined) target.failover_role = String(payload.failover_role).trim().toUpperCase();
    if (payload.failover_priority !== undefined) target.failover_priority = Number(payload.failover_priority);
    if (payload.lan_subnets !== undefined) {
      target.lan_subnets = this._validateSubnets(payload.lan_subnets, spokeId, target.failover_group);
    }
    for (const bf of ["enabled", "route_to_all", "nat_masquerade"]) {
      if (payload[bf] !== undefined) target[bf] = Boolean(payload[bf]);
    }
    if (Array.isArray(payload.allowed_spokes)) target.allowed_spokes = payload.allowed_spokes;
    if (payload.lan_interface !== undefined) target.lan_interface = String(payload.lan_interface).trim() || "eth0";
    if (payload.persistent_keepalive !== undefined) target.persistent_keepalive = Number(payload.persistent_keepalive);
    if (payload.webui_url !== undefined) target.webui_url = String(payload.webui_url).trim();
    this._bumpRevision();
    this._save();
    return clone(target);
  }

  deleteSpoke(spokeId) {
    const before = this._state.spokes.length;
    this._state.spokes = this._state.spokes.filter((s) => s.id !== spokeId);
    if (this._state.spokes.length === before) return false;
    this._state.direct_links = (this._state.direct_links || []).filter((d) => d.spoke_a_id !== spokeId && d.spoke_b_id !== spokeId);
    this._bumpRevision();
    this._save();
    return true;
  }

  rotateSpokeKeys(spokeId, { rotatePsk = true, rotateKeypair = false, newPsk = null, newKeypair = null } = {}) {
    const target = this._state.spokes.find((s) => s.id === spokeId);
    if (!target) throw new StateError(`Spoke '${spokeId}' not found.`);
    if (!rotatePsk && !rotateKeypair) throw new StateError("Select rotatePsk or rotateKeypair.");
    if (rotatePsk) target.preshared_key = newPsk || this.pskFn();
    if (rotateKeypair) {
      const [priv, pub] = newKeypair || this.keypairFn();
      target.private_key = priv;
      target.public_key = pub;
    }
    target.keys_rotated_at = new Date().toISOString();
    this._bumpRevision();
    this._save();
    return clone(target);
  }

  updateSpokeGuaPrefix(spokeId, newGuaCidr) {
    const target = this._state.spokes.find((s) => s.id === spokeId);
    if (!target) throw new StateError(`Spoke '${spokeId}' not found.`);
    const netObj = parseCidr(newGuaCidr);
    if (classifyCidr(netObj.cidr) !== "ipv6-gua") throw new StateError(`Prefix '${newGuaCidr}' is not an IPv6 GUA (2000::/3).`);
    const kept = (target.lan_subnets || []).filter((c) => classifyCidr(c) !== "ipv6-gua");
    target.lan_subnets = this._validateSubnets([...kept, netObj.cidr], spokeId, target.failover_group);
    this._bumpRevision();
    this._save();
    return clone(target);
  }

  setSpokeFailoverPin(group, spokeId) {
    const grp = String(group || "").trim().toLowerCase();
    const pins = (this._state.spoke_failover_pins ||= {});
    if (!spokeId) delete pins[grp];
    else {
      const member = this._state.spokes.find((s) => s.id === spokeId && String(s.failover_group || "").toLowerCase() === grp);
      if (!member) throw new StateError(`Spoke '${spokeId}' is not in failover group '${grp}'.`);
      pins[grp] = spokeId;
    }
    this._bumpRevision();
    this._save();
    return clone(pins);
  }

  createDirectLink(payload) {
    const a = String(payload.spoke_a_id || "").trim();
    const b = String(payload.spoke_b_id || "").trim();
    if (!a || !b || a === b) throw new StateError("Select two distinct Spokes.");
    const spA = this.getSpoke(a);
    const spB = this.getSpoke(b);
    if (!spA || !spB) throw new StateError("Spoke not found.");
    const port = Number(payload.listen_port ?? 51822);
    const md = Number(payload.metric_direct ?? 50);
    const mh = Number(payload.metric_hub_failover ?? 200);
    if (md >= mh) throw new StateError("Direct metric must be lower than Hub failover metric.");
    const idx = (this._state.direct_links || []).length;
    const entry = {
      id: `dl-${uid(8)}`,
      name: String(payload.name || "").trim() || `${spA.name} <-> ${spB.name}`,
      site_label: String(payload.site_label || "").trim(),
      spoke_a_id: a,
      spoke_b_id: b,
      endpoint_a: String(payload.endpoint_a || "").includes(":") ? payload.endpoint_a : `${payload.endpoint_a}:${port}`,
      endpoint_b: String(payload.endpoint_b || "").includes(":") ? payload.endpoint_b : `${payload.endpoint_b}:${port}`,
      direct_ip_a_v4: `10.220.0.${idx * 4 + 1}`,
      direct_ip_b_v4: `10.220.0.${idx * 4 + 2}`,
      direct_ip_a_v6: `fd10:220:${idx + 1}::1`,
      direct_ip_b_v6: `fd10:220:${idx + 1}::2`,
      psk: this.pskFn(),
      listen_port: port,
      metric_direct: md,
      metric_hub_failover: mh,
      failover_via_hub: payload.failover_via_hub !== false,
      enabled: payload.enabled !== false,
      created_at: new Date().toISOString(),
    };
    (this._state.direct_links ||= []).push(entry);
    this._bumpRevision();
    this._save();
    return clone(entry);
  }

  deleteDirectLink(id) {
    const before = (this._state.direct_links || []).length;
    this._state.direct_links = (this._state.direct_links || []).filter((d) => d.id !== id);
    if (this._state.direct_links.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }

  updateRoamingDefaults(u) {
    const rd = (this._state.roaming_defaults ||= {});
    if (u.client_isolation !== undefined) rd.client_isolation = Boolean(u.client_isolation);
    if (u.default_dns !== undefined) rd.default_dns = String(u.default_dns).trim();
    if (u.default_search_domains !== undefined) rd.default_search_domains = String(u.default_search_domains).trim();
    this._bumpRevision();
    this._save();
    return clone(rd);
  }

  createRoamingClient(payload) {
    const name = String(payload.name || "").trim();
    if (!name) throw new StateError("Client name cannot be empty.");
    const clients = (this._state.roaming_clients ||= []);
    if (clients.some((c) => c.name.toLowerCase() === name.toLowerCase())) throw new StateError(`Client '${name}' already exists.`);
    const [priv, pub] = this.keypairFn();
    const rd = this._state.roaming_defaults || {};
    const entry = {
      id: `rc-${uid(8)}`,
      name,
      owner_username: String(payload.owner_username || "").trim(),
      description: String(payload.description || "").trim(),
      tunnel_ip_v4: this._allocateIp(4, payload.tunnel_ip_v4),
      tunnel_ip_v6: this._allocateIp(6, payload.tunnel_ip_v6),
      private_key: priv,
      public_key: pub,
      preshared_key: this.pskFn(),
      key_reset_done: false,
      enabled: payload.enabled !== false,
      tunnel_mode: payload.tunnel_mode === "full" ? "full" : "split",
      exit_mode: payload.exit_mode === "spoke" ? "spoke" : "hub-wan",
      exit_spoke_id: String(payload.exit_spoke_id || "").trim(),
      endpoint_override: String(payload.endpoint_override || "").trim(),
      dns: String(payload.dns || "").trim(),
      search_domains: String(payload.search_domains || "").trim(),
      allow_client_to_client: payload.allow_client_to_client !== undefined ? Boolean(payload.allow_client_to_client) : !rd.client_isolation,
      resource_rules: Array.isArray(payload.resource_rules) ? payload.resource_rules : [],
      expires_at: String(payload.expires_at || "").trim(),
      share_token: null,
      share_expires_at: null,
      created_at: new Date().toISOString(),
    };
    clients.push(entry);
    this._bumpRevision();
    this._save();
    return clone(entry);
  }

  updateRoamingClient(id, payload) {
    const t = (this._state.roaming_clients || []).find((c) => c.id === id);
    if (!t) throw new StateError(`Client '${id}' not found.`);
    for (const f of ["name", "description", "exit_spoke_id", "endpoint_override", "dns", "search_domains", "expires_at", "tunnel_mode", "exit_mode"]) {
      if (payload[f] !== undefined) t[f] = String(payload[f]).trim();
    }
    for (const bf of ["enabled", "allow_client_to_client"]) {
      if (payload[bf] !== undefined) t[bf] = Boolean(payload[bf]);
    }
    if (Array.isArray(payload.resource_rules)) t.resource_rules = payload.resource_rules;
    this._bumpRevision();
    this._save();
    return clone(t);
  }

  burnRoamingClientPrivateKey(id) {
    const t = (this._state.roaming_clients || []).find((c) => c.id === id);
    if (!t) throw new StateError(`Client '${id}' not found.`);
    t.private_key = null;
    t.key_reset_done = true;
    t.share_token = null;
    t.share_expires_at = null;
    this._bumpRevision();
    this._save();
    return clone(t);
  }

  reissueRoamingClientKey(id) {
    const t = (this._state.roaming_clients || []).find((c) => c.id === id);
    if (!t) throw new StateError(`Client '${id}' not found.`);
    const [priv, pub] = this.keypairFn();
    t.private_key = priv;
    t.public_key = pub;
    t.preshared_key = this.pskFn();
    t.key_reset_done = false;
    this._bumpRevision();
    this._save();
    return clone(t);
  }

  createClientShareToken(id, ttlSec = 900) {
    const t = (this._state.roaming_clients || []).find((c) => c.id === id);
    if (!t) throw new StateError(`Client '${id}' not found.`);
    if (!t.private_key) throw new StateError("Private key already reset. Re-Issue Key first.");
    const token = crypto.randomBytes(24).toString("base64url");
    const expiresAt = new Date(Date.now() + Math.max(60, Math.min(ttlSec, 86400)) * 1000).toISOString();
    t.share_token = token;
    t.share_expires_at = expiresAt;
    this._bumpRevision();
    this._save();
    return { token, expires_at: expiresAt };
  }

  consumeClientShareToken(token) {
    for (const c of this._state.roaming_clients || []) {
      if (c.share_token && safeEqual(c.share_token, token)) {
        if (Date.parse(c.share_expires_at || "") < Date.now()) {
          c.share_token = null;
          this._save();
          return null;
        }
        const snap = clone(c);
        c.private_key = null;
        c.key_reset_done = true;
        c.share_token = null;
        c.share_expires_at = null;
        this._bumpRevision();
        this._save();
        return snap;
      }
    }
    return null;
  }

  deleteRoamingClient(id) {
    const before = (this._state.roaming_clients || []).length;
    this._state.roaming_clients = (this._state.roaming_clients || []).filter((c) => c.id !== id);
    if (this._state.roaming_clients.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }

  // Gateways (OpenVPN + SoftEther/SSTP)
  updateOpenvpn(u) {
    const o = this._state.gateways.openvpn;
    if (u.enabled !== undefined) o.enabled = Boolean(u.enabled);
    if (u.port !== undefined) o.port = Number(u.port);
    if (u.protocol) o.protocol = String(u.protocol).trim().toLowerCase();
    if (u.subnet_v4) o.subnet_v4 = parseCidr(u.subnet_v4).cidr;
    if (u.subnet_v6) o.subnet_v6 = parseCidr(u.subnet_v6).cidr;
    this._bumpRevision();
    this._save();
    return clone(o);
  }
  addOpenvpnClient(name) {
    const clean = String(name || "").trim();
    if (!clean) throw new StateError("Client name required.");
    const e = { id: uid(8), name: clean, created_at: new Date().toISOString() };
    this._state.gateways.openvpn.clients.push(e);
    this._bumpRevision();
    this._save();
    return clone(e);
  }
  deleteOpenvpnClient(id) {
    const before = this._state.gateways.openvpn.clients.length;
    this._state.gateways.openvpn.clients = this._state.gateways.openvpn.clients.filter((c) => c.id !== id);
    if (this._state.gateways.openvpn.clients.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }
  updateSoftether(u) {
    const s = this._state.gateways.softether;
    for (const bf of ["enabled", "enable_openvpn_clone", "enable_sstp", "enable_l2tp"]) {
      if (u[bf] !== undefined) s[bf] = Boolean(u[bf]);
    }
    if (u.port !== undefined) s.port = Number(u.port);
    if (u.virtual_hub) s.virtual_hub = String(u.virtual_hub).trim();
    if (u.subnet_v4) s.subnet_v4 = parseCidr(u.subnet_v4).cidr;
    if (u.subnet_v6) s.subnet_v6 = parseCidr(u.subnet_v6).cidr;
    if (u.cipher) s.cipher = validateSoftetherCipher(u.cipher);
    if (u.ha_failover_mode) {
      const m = String(u.ha_failover_mode).trim().toLowerCase();
      if (!["active-standby", "active-active"].includes(m)) throw new StateError("Invalid SoftEther HA mode.");
      s.ha_failover_mode = m;
    }
    if (u.sstp_hostname !== undefined) s.sstp_hostname = String(u.sstp_hostname).trim();
    if (u.failover_pinned_hub !== undefined) s.failover_pinned_hub = String(u.failover_pinned_hub || "").trim();
    this._bumpRevision();
    this._save();
    return clone(s);
  }
  addSoftetherUser(username, password) {
    const u = String(username || "").trim();
    const p = String(password || "").trim();
    if (!u || !p) throw new StateError("Username and password required.");
    const e = { id: uid(8), username: u, password: p, created_at: new Date().toISOString() };
    this._state.gateways.softether.users.push(e);
    this._bumpRevision();
    this._save();
    return clone(e);
  }
  deleteSoftetherUser(id) {
    const before = this._state.gateways.softether.users.length;
    this._state.gateways.softether.users = this._state.gateways.softether.users.filter((u) => u.id !== id);
    if (this._state.gateways.softether.users.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }

  // Multi-Protocol Engine + Inter-Protocol Matrix
  updateProtocol(proto, u) {
    const cfg = this._state.protocols[proto];
    if (!cfg) throw new StateError(`Unknown protocol '${proto}'.`);
    if (u.enabled !== undefined) cfg.enabled = Boolean(u.enabled);
    if (u.port !== undefined) cfg.port = Number(u.port);
    if (u.subnet_v4 !== undefined) cfg.subnet_v4 = String(u.subnet_v4).trim() ? parseCidr(u.subnet_v4).cidr : "";
    if (u.subnet_v6 !== undefined) cfg.subnet_v6 = String(u.subnet_v6).trim() ? parseCidr(u.subnet_v6).cidr : "";
    if (proto === "headscale") {
      if (u.server_url !== undefined) cfg.server_url = String(u.server_url).trim();
      if (u.magic_dns_domain !== undefined) cfg.magic_dns_domain = String(u.magic_dns_domain).trim() || "vardnet.internal";
    }
    if (proto === "zerotier" && Array.isArray(u.network_ids)) {
      cfg.network_ids = u.network_ids.map((x) => String(x).trim()).filter(Boolean);
    }
    this._bumpRevision();
    this._save();
    return clone(cfg);
  }
  addProtocolUser(proto, username, password) {
    if (!["strongswan", "ocserv"].includes(proto)) throw new StateError(`Protocol '${proto}' does not use users.`);
    const e = { id: `${proto.slice(0, 2)}-${uid(8)}`, username: String(username).trim(), password: String(password).trim(), created_at: new Date().toISOString() };
    (this._state.protocols[proto].users ||= []).push(e);
    this._bumpRevision();
    this._save();
    return clone(e);
  }
  deleteProtocolUser(proto, id) {
    const list = this._state.protocols[proto]?.users || [];
    const next = list.filter((u) => u.id !== id);
    if (next.length === list.length) return false;
    this._state.protocols[proto].users = next;
    this._bumpRevision();
    this._save();
    return true;
  }
  addProtocolNode(proto, name, groups = "clients") {
    if (!["nebula", "tinc"].includes(proto)) throw new StateError(`Protocol '${proto}' does not use overlay nodes.`);
    const cfg = this._state.protocols[proto];
    const nodes = (cfg.nodes ||= []);
    const net4 = parseCidr(cfg.subnet_v4);
    const used = new Set([nthHost(net4, 1), ...nodes.map((n) => n.overlay_ip || n.overlay_ip_v4)]);
    let ip4 = null;
    for (let i = 2; i < 65000; i++) {
      const c = nthHost(net4, i);
      if (!used.has(c)) { ip4 = c; break; }
    }
    const e = { id: `${proto.slice(0, 2)}-${uid(8)}`, name: String(name).trim(), groups: String(groups || "clients").trim(), created_at: new Date().toISOString() };
    if (proto === "nebula") e.overlay_ip = ip4;
    else {
      e.overlay_ip_v4 = ip4;
      e.overlay_ip_v6 = nthHost(parseCidr(cfg.subnet_v6), nodes.length + 2);
    }
    nodes.push(e);
    this._bumpRevision();
    this._save();
    return clone(e);
  }
  deleteProtocolNode(proto, id) {
    const list = this._state.protocols[proto]?.nodes || [];
    const next = list.filter((n) => n.id !== id);
    if (next.length === list.length) return false;
    this._state.protocols[proto].nodes = next;
    this._bumpRevision();
    this._save();
    return true;
  }
  updateInterProtocol(u) {
    const ip = (this._state.inter_protocol ||= { enabled: true, allow_all: true, allowed_pairs: [] });
    if (u.enabled !== undefined) ip.enabled = Boolean(u.enabled);
    if (u.allow_all !== undefined) ip.allow_all = Boolean(u.allow_all);
    if (Array.isArray(u.allowed_pairs)) ip.allowed_pairs = u.allowed_pairs.filter((p) => Array.isArray(p) && p.length === 2);
    this._bumpRevision();
    this._save();
    return clone(ip);
  }

  // SSO, Users & MFA
  getUserByUsername(username) {
    const u = (this._state.sso.users || []).find((x) => x.username === username);
    return u ? clone(u) : null;
  }
  updateSso(u) {
    const s = this._state.sso;
    for (const bf of ["enabled", "allow_hub_sso", "allow_spoke_sso"]) if (u[bf] !== undefined) s[bf] = Boolean(u[bf]);
    if (u.token_ttl_sec !== undefined) s.token_ttl_sec = Number(u.token_ttl_sec);
    if (u.hub_webui_urls && typeof u.hub_webui_urls === "object") s.hub_webui_urls = u.hub_webui_urls;
    this._bumpRevision();
    this._save();
    return clone(s);
  }
  rotateSsoKey() {
    this._state.sso.signing_key = crypto.randomBytes(32).toString("hex");
    this._bumpRevision();
    this._save();
    return this._state.sso.signing_key;
  }
  addSsoUser(username, password, role = "operator") {
    const u = String(username || "").trim();
    if (!u || String(password || "").length < 4) throw new StateError("Username required and password >= 4 chars.");
    if (!["admin", "operator", "viewer"].includes(role)) throw new StateError("Invalid role.");
    const e = {
      id: `usr-${uid(8)}`,
      username: u,
      role,
      password_hash: hashPassword(password),
      enabled: true,
      mfa_enabled: false,
      mfa_secret: null,
      mfa_pending_secret: null,
      mfa_recovery_hashes: [],
      created_at: new Date().toISOString(),
    };
    this._state.sso.users.push(e);
    this._bumpRevision();
    this._save();
    return { id: e.id, username: e.username, role: e.role, enabled: e.enabled, mfa_enabled: false };
  }
  deleteSsoUser(id) {
    if (this._state.sso.users.length <= 1) throw new StateError("Cannot delete the last remaining user.");
    const before = this._state.sso.users.length;
    this._state.sso.users = this._state.sso.users.filter((u) => u.id !== id);
    if (this._state.sso.users.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }
  beginUserMfaEnrollment(username, secret) {
    const u = this._state.sso.users.find((x) => x.username === username);
    if (!u) throw new StateError(`User '${username}' not found.`);
    u.mfa_pending_secret = secret;
    this._bumpRevision();
    this._save();
    return { username: u.username, mfa_enabled: Boolean(u.mfa_enabled) };
  }
  confirmUserMfaEnrollment(username, secret, recoveryHashes) {
    const u = this._state.sso.users.find((x) => x.username === username);
    if (!u) throw new StateError(`User '${username}' not found.`);
    u.mfa_enabled = true;
    u.mfa_secret = secret;
    u.mfa_pending_secret = null;
    u.mfa_recovery_hashes = [...recoveryHashes];
    this._bumpRevision();
    this._save();
    return { username: u.username, mfa_enabled: true, recovery_codes_remaining: recoveryHashes.length };
  }
  disableUserMfa(username) {
    const u = this._state.sso.users.find((x) => x.username === username);
    if (!u) throw new StateError(`User '${username}' not found.`);
    u.mfa_enabled = false;
    u.mfa_secret = null;
    u.mfa_pending_secret = null;
    u.mfa_recovery_hashes = [];
    this._bumpRevision();
    this._save();
    return { username: u.username, mfa_enabled: false };
  }
  updateUserRecoveryHashes(username, remaining) {
    const u = this._state.sso.users.find((x) => x.username === username);
    if (u) {
      u.mfa_recovery_hashes = [...remaining];
      this._bumpRevision();
      this._save();
    }
  }

  // Monitoring & Speedtest
  updateMonitoring(u) {
    const m = (this._state.monitoring ||= this._defaultMonitoring());
    if (u.metrics_enabled !== undefined) m.metrics_enabled = Boolean(u.metrics_enabled);
    if (Array.isArray(u.metrics_allowlist)) m.metrics_allowlist = u.metrics_allowlist.map((c) => parseCidr(c).cidr);
    if (u.key_rotation_reminder_days !== undefined) m.key_rotation_reminder_days = Number(u.key_rotation_reminder_days);
    this._bumpRevision();
    this._save();
    return clone(m);
  }
  rotateMetricsToken() {
    this._state.monitoring.metrics_token = crypto.randomBytes(24).toString("hex");
    this._bumpRevision();
    this._save();
    return this._state.monitoring.metrics_token;
  }
  addWebhook(p) {
    const e = {
      id: `wh-${uid(8)}`,
      name: String(p.name || "").trim(),
      provider: String(p.provider || "generic").toLowerCase(),
      url: String(p.url || "").trim(),
      bot_token: String(p.bot_token || "").trim(),
      chat_id: String(p.chat_id || "").trim(),
      app_token: String(p.app_token || "").trim(),
      events: Array.isArray(p.events) && p.events.length ? p.events : ["failover", "quorum", "auth", "rotation", "mfa", "backup", "test"],
      enabled: p.enabled !== false,
      created_at: new Date().toISOString(),
    };
    if (!e.name) throw new StateError("Webhook name required.");
    (this._state.monitoring.webhooks ||= []).push(e);
    this._bumpRevision();
    this._save();
    return clone(e);
  }
  deleteWebhook(id) {
    const list = this._state.monitoring.webhooks || [];
    const next = list.filter((w) => w.id !== id);
    if (next.length === list.length) return false;
    this._state.monitoring.webhooks = next;
    this._bumpRevision();
    this._save();
    return true;
  }
  updateSpeedtest(u) {
    const s = (this._state.speedtest ||= this._defaultSpeedtest());
    for (const bf of ["enabled", "test_hub_to_hub", "test_hub_to_spoke"]) if (u[bf] !== undefined) s[bf] = Boolean(u[bf]);
    if (u.interval_minutes !== undefined) {
      const iv = Number(u.interval_minutes);
      if (iv < 5 || iv > 1440) throw new StateError("interval_minutes must be 5..1440.");
      s.interval_minutes = iv;
    }
    if (u.payload_mb !== undefined) {
      const mb = Number(u.payload_mb);
      if (mb < 1 || mb > 32) throw new StateError("payload_mb must be 1..32.");
      s.payload_mb = mb;
    }
    if (u.retention_limit !== undefined) s.retention_limit = Number(u.retention_limit);
    this._bumpRevision();
    this._save();
    return clone(s);
  }

  getDns() {
    return clone(this._state.dns || defaultDnsConfig());
  }

  updateDns(u = {}) {
    const cur = (this._state.dns ||= defaultDnsConfig());
    if (u.enabled !== undefined) cur.enabled = Boolean(u.enabled);
    if (u.listen_port !== undefined) cur.listen_port = Math.max(1, Math.min(Number(u.listen_port) || 53, 65535));
    if (u.local_domain !== undefined) cur.local_domain = String(u.local_domain || "vardnet.intern").trim().toLowerCase() || "vardnet.intern";
    if (Array.isArray(u.upstream_servers)) cur.upstream_servers = u.upstream_servers.map((s) => String(s).trim()).filter(Boolean);
    if (u.auto_spoke_records !== undefined) cur.auto_spoke_records = Boolean(u.auto_spoke_records);
    if (u.auto_mac_records !== undefined) cur.auto_mac_records = Boolean(u.auto_mac_records);
    if (u.push_hub_dns_to_clients !== undefined) cur.push_hub_dns_to_clients = Boolean(u.push_hub_dns_to_clients);
    if (Array.isArray(u.split_domains)) {
      cur.split_domains = u.split_domains
        .map((r) => ({ domain: String(r.domain || "").trim().toLowerCase(), server_ip: String(r.server_ip || "").trim() }))
        .filter((r) => r.domain && r.server_ip);
    }
    if (Array.isArray(u.host_records)) {
      cur.host_records = u.host_records
        .map((r) => ({ hostname: String(r.hostname || "").trim().toLowerCase(), ip: String(r.ip || "").trim() }))
        .filter((r) => r.hostname && r.ip);
    }
    if (Array.isArray(u.blocklist_presets)) cur.blocklist_presets = u.blocklist_presets.map((p) => String(p).trim()).filter(Boolean);
    if (Array.isArray(u.custom_blocklist)) cur.custom_blocklist = u.custom_blocklist.map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (Array.isArray(u.custom_allowlist)) cur.custom_allowlist = u.custom_allowlist.map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (u.auto_refresh_daily !== undefined) cur.auto_refresh_daily = Boolean(u.auto_refresh_daily);
    if (u.last_blocklist_refresh !== undefined) cur.last_blocklist_refresh = u.last_blocklist_refresh;
    if (u.blocked_domain_count !== undefined) cur.blocked_domain_count = Number(u.blocked_domain_count) || 0;
    if (cur.push_hub_dns_to_clients && cur.enabled) {
      const hubDns = [this._state.hub?.tunnel_ip_v4, this._state.hub?.tunnel_ip_v6].filter(Boolean).join(", ");
      if (hubDns) {
        this._state.hub.dns = hubDns;
        this._state.roaming_defaults.default_dns = hubDns;
      }
    }
    this._bumpRevision();
    this._save();
    return clone(cur);
  }

  getQos() {
    return clone(this._state.qos || defaultQosConfig());
  }

  updateQos(u = {}) {
    const cur = (this._state.qos ||= defaultQosConfig());
    if (u.enabled !== undefined) cur.enabled = Boolean(u.enabled);
    if (u.prioritize_control !== undefined) cur.prioritize_control = Boolean(u.prioritize_control);
    if (u.retention_days !== undefined) cur.retention_days = Math.max(1, Math.min(Number(u.retention_days) || 7, 90));
    if (u.spoke_limits && typeof u.spoke_limits === "object") cur.spoke_limits = u.spoke_limits;
    if (u.protocol_limits && typeof u.protocol_limits === "object") cur.protocol_limits = u.protocol_limits;
    this._bumpRevision();
    this._save();
    return clone(cur);
  }

  getPskRotation() {
    return clone(this._state.psk_rotation || defaultPskRotationConfig());
  }

  updatePskRotation(u = {}) {
    const cur = (this._state.psk_rotation ||= defaultPskRotationConfig());
    if (u.enabled !== undefined) cur.enabled = Boolean(u.enabled);
    if (u.interval_hours !== undefined) cur.interval_hours = Math.max(1, Math.min(Number(u.interval_hours) || 24, 720));
    if (u.push_live_to_spokes !== undefined) cur.push_live_to_spokes = Boolean(u.push_live_to_spokes);
    if (u.rotate_on_push_failure !== undefined) cur.rotate_on_push_failure = Boolean(u.rotate_on_push_failure);
    this._bumpRevision();
    this._save();
    return clone(cur);
  }

  listSiteGroups() {
    if (!Array.isArray(this._state.site_groups) || !this._state.site_groups.length) {
      this._state.site_groups = defaultSiteGroups();
    }
    return clone(this._state.site_groups);
  }

  upsertSiteGroup(payload = {}) {
    const name = String(payload.name || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
    if (!name) throw new StateError("Site group name is required (a-z, 0-9, -, _).");
    const groups = (this._state.site_groups ||= defaultSiteGroups());
    const allowed = Array.isArray(payload.allowed_groups)
      ? payload.allowed_groups.map((x) => String(x).trim().toLowerCase()).filter(Boolean)
      : String(payload.allowed_groups || "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
    const existing = groups.find((g) => g.name === name);
    if (existing) {
      if (payload.description !== undefined) existing.description = String(payload.description).trim().slice(0, 120);
      if (payload.isolated !== undefined) existing.isolated = Boolean(payload.isolated);
      existing.allowed_groups = allowed;
      this._bumpRevision();
      this._save();
      return clone(existing);
    }
    const created = {
      id: `grp-${uid(8)}`,
      name,
      description: String(payload.description || "").trim().slice(0, 120),
      isolated: Boolean(payload.isolated),
      allowed_groups: allowed,
    };
    groups.push(created);
    this._bumpRevision();
    this._save();
    return clone(created);
  }

  deleteSiteGroup(groupId) {
    const groups = (this._state.site_groups ||= defaultSiteGroups());
    const target = groups.find((g) => g.id === groupId || g.name === groupId);
    if (!target || target.name === "default") return false;
    this._state.site_groups = groups.filter((g) => g.id !== target.id);
    for (const sp of this._state.spokes || []) {
      if (sp.site_group === target.name) sp.site_group = "default";
    }
    this._bumpRevision();
    this._save();
    return true;
  }

  listFirewallRules() {
    return clone((this._state.firewall_rules || []).slice().sort((a, b) => Number(a.priority || 100) - Number(b.priority || 100)));
  }

  createFirewallRule(payload = {}) {
    const action = String(payload.action || "DROP").trim().toUpperCase();
    if (!ALLOWED_FW_ACTIONS.has(action)) throw new StateError(`Invalid firewall action '${action}'.`);
    const protocol = String(payload.protocol || "all").trim().toLowerCase();
    if (!ALLOWED_FW_PROTOS.has(protocol)) throw new StateError(`Invalid firewall protocol '${protocol}'.`);
    let dport = "";
    if (protocol === "tcp" || protocol === "udp") {
      try { dport = sanitizePortSpec(payload.dport); } catch (e) { throw new StateError(e.message); }
    }
    const rule = {
      id: `fw-${uid(8)}`,
      priority: Math.max(1, Math.min(Number(payload.priority || 100), 9999)),
      enabled: payload.enabled !== false,
      name: String(payload.name || `${action} ${protocol.toUpperCase()}`).trim().slice(0, 80),
      action,
      protocol,
      source: String(payload.source || "any").trim().slice(0, 120) || "any",
      destination: String(payload.destination || "any").trim().slice(0, 120) || "any",
      dport,
      log_drops: Boolean(payload.log_drops),
      comment: String(payload.comment || "").trim().slice(0, 160),
      created_at: new Date().toISOString(),
    };
    const rules = (this._state.firewall_rules ||= []);
    rules.push(rule);
    this._bumpRevision();
    this._save();
    return clone(rule);
  }

  updateFirewallRule(ruleId, payload = {}) {
    const rules = (this._state.firewall_rules ||= []);
    const r = rules.find((x) => x.id === ruleId);
    if (!r) throw new StateError("Firewall rule not found.");
    if (payload.enabled !== undefined) r.enabled = Boolean(payload.enabled);
    if (payload.priority !== undefined) r.priority = Math.max(1, Math.min(Number(payload.priority) || 100, 9999));
    if (payload.name !== undefined) r.name = String(payload.name).trim().slice(0, 80);
    if (payload.action !== undefined) {
      const a = String(payload.action).trim().toUpperCase();
      if (!ALLOWED_FW_ACTIONS.has(a)) throw new StateError(`Invalid action '${a}'.`);
      r.action = a;
    }
    if (payload.protocol !== undefined) {
      const pr = String(payload.protocol).trim().toLowerCase();
      if (!ALLOWED_FW_PROTOS.has(pr)) throw new StateError(`Invalid protocol '${pr}'.`);
      r.protocol = pr;
    }
    if (payload.source !== undefined) r.source = String(payload.source).trim().slice(0, 120) || "any";
    if (payload.destination !== undefined) r.destination = String(payload.destination).trim().slice(0, 120) || "any";
    if (payload.dport !== undefined) {
      try { r.dport = (r.protocol === "tcp" || r.protocol === "udp") ? sanitizePortSpec(payload.dport) : ""; } catch (e) { throw new StateError(e.message); }
    }
    if (payload.log_drops !== undefined) r.log_drops = Boolean(payload.log_drops);
    this._bumpRevision();
    this._save();
    return clone(r);
  }

  deleteFirewallRule(ruleId) {
    const rules = (this._state.firewall_rules ||= []);
    const before = rules.length;
    this._state.firewall_rules = rules.filter((r) => r.id !== ruleId);
    if (this._state.firewall_rules.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }

  getPqcKem() {
    return clone(this._state.pqc_kem || defaultPqcKemConfig());
  }

  updatePqcKem(u = {}) {
    const cur = (this._state.pqc_kem ||= defaultPqcKemConfig());
    if (u.enabled !== undefined) cur.enabled = Boolean(u.enabled);
    if (u.port !== undefined) cur.port = Math.max(1024, Math.min(Number(u.port) || 51829, 65535));
    if (u.interval_sec !== undefined) cur.interval_sec = Math.max(30, Math.min(Number(u.interval_sec) || 120, 3600));
    if (u.apply_to_wg_ha !== undefined) cur.apply_to_wg_ha = Boolean(u.apply_to_wg_ha);
    this._bumpRevision();
    this._save();
    return clone(cur);
  }

  listIpsecS2s() {
    return clone(this._state.ipsec_s2s_tunnels || []);
  }

  createIpsecS2s(payload = {}) {
    const name = String(payload.name || "").trim();
    if (!name) throw new StateError("Site-to-Site IPsec tunnel name is required.");
    const remoteHost = String(payload.remote_host || "").trim();
    if (!remoteHost) throw new StateError("Remote gateway IP or FQDN is required.");
    let remoteTs;
    try { remoteTs = validateS2sCidrs(payload.remote_ts); } catch (e) { throw new StateError(`Invalid remote_ts: ${e.message}`); }
    if (!remoteTs.length) throw new StateError("At least one remote LAN CIDR (remote_ts) is required.");
    let localTs = [];
    if (payload.local_ts && String(payload.local_ts).trim()) {
      try { localTs = validateS2sCidrs(payload.local_ts); } catch (e) { throw new StateError(`Invalid local_ts: ${e.message}`); }
    }
    const vendor = ALLOWED_S2S_VENDORS.has(String(payload.vendor || "opnsense").toLowerCase())
      ? String(payload.vendor || "opnsense").toLowerCase()
      : "opnsense";
    const entry = {
      id: `s2s-${uid(8)}`,
      name,
      enabled: payload.enabled !== false,
      remote_host: remoteHost,
      remote_id: String(payload.remote_id || "").trim(),
      local_id: String(payload.local_id || "").trim(),
      psk: String(payload.psk || "").trim() || crypto.randomBytes(24).toString("base64"),
      local_ts: localTs,
      remote_ts: remoteTs,
      ike_proposals: String(payload.ike_proposals || "aes256gcm16-prfsha384-ecp384,aes256-sha384-modp4096").trim(),
      esp_proposals: String(payload.esp_proposals || "aes256gcm16-ecp384,aes256-sha256-modp2048").trim(),
      dpd_delay_sec: Math.max(10, Math.min(Number(payload.dpd_delay_sec || 30), 300)),
      vendor,
      created_at: new Date().toISOString(),
    };
    (this._state.ipsec_s2s_tunnels ||= []).push(entry);
    this._bumpRevision();
    this._save();
    return clone(entry);
  }

  updateIpsecS2s(id, payload = {}) {
    const list = (this._state.ipsec_s2s_tunnels ||= []);
    const t = list.find((x) => x.id === id);
    if (!t) throw new StateError("Site-to-Site IPsec tunnel not found.");
    if (payload.enabled !== undefined) t.enabled = Boolean(payload.enabled);
    if (payload.remote_host) t.remote_host = String(payload.remote_host).trim();
    if (payload.remote_ts !== undefined) t.remote_ts = validateS2sCidrs(payload.remote_ts);
    if (payload.local_ts !== undefined) t.local_ts = payload.local_ts ? validateS2sCidrs(payload.local_ts) : [];
    if (payload.psk) t.psk = String(payload.psk).trim();
    if (payload.dpd_delay_sec !== undefined) t.dpd_delay_sec = Math.max(10, Math.min(Number(payload.dpd_delay_sec) || 30, 300));
    if (payload.vendor && ALLOWED_S2S_VENDORS.has(String(payload.vendor).toLowerCase())) t.vendor = String(payload.vendor).toLowerCase();
    this._bumpRevision();
    this._save();
    return clone(t);
  }

  deleteIpsecS2s(id) {
    const list = (this._state.ipsec_s2s_tunnels ||= []);
    const before = list.length;
    this._state.ipsec_s2s_tunnels = list.filter((x) => x.id !== id);
    if (this._state.ipsec_s2s_tunnels.length === before) return false;
    this._bumpRevision();
    this._save();
    return true;
  }

  getOidc() {
    return clone({ ...defaultOidcConfig(), ...(this._state.oidc || {}) });
  }

  updateOidc(payload = {}) {
    const cur = this.getOidc();
    const toList = (v, fb) =>
      Array.isArray(v)
        ? v.map((s) => String(s).trim()).filter(Boolean)
        : typeof v === "string"
          ? v.split(",").map((s) => s.trim()).filter(Boolean)
          : fb;
    const next = {
      ...cur,
      ...(payload.enabled !== undefined ? { enabled: Boolean(payload.enabled) } : {}),
      ...(payload.provider_preset !== undefined ? { provider_preset: String(payload.provider_preset).trim() || "generic" } : {}),
      ...(payload.provider_name !== undefined ? { provider_name: String(payload.provider_name).trim() || "SSO (OIDC)" } : {}),
      ...(payload.issuer_url !== undefined ? { issuer_url: String(payload.issuer_url).trim().replace(/\/+$/, "") } : {}),
      ...(payload.client_id !== undefined ? { client_id: String(payload.client_id).trim() } : {}),
      ...(payload.client_secret !== undefined && String(payload.client_secret).trim() !== "" ? { client_secret: String(payload.client_secret).trim() } : {}),
      ...(payload.redirect_uri !== undefined ? { redirect_uri: String(payload.redirect_uri).trim() } : {}),
      ...(payload.scopes !== undefined ? { scopes: String(payload.scopes).trim() || "openid profile email groups" } : {}),
      ...(payload.group_claim !== undefined ? { group_claim: String(payload.group_claim).trim() || "groups" } : {}),
      ...(payload.admin_groups !== undefined ? { admin_groups: toList(payload.admin_groups, cur.admin_groups) } : {}),
      ...(payload.operator_groups !== undefined ? { operator_groups: toList(payload.operator_groups, cur.operator_groups) } : {}),
      ...(payload.viewer_groups !== undefined ? { viewer_groups: toList(payload.viewer_groups, cur.viewer_groups) } : {}),
      ...(payload.default_role !== undefined ? { default_role: String(payload.default_role).trim() || "viewer" } : {}),
    };
    this._state.oidc = next;
    this._bumpRevision();
    this._save();
    return clone(next);
  }

  importBundle(bundle, opts = {}) {
    if (!bundle || typeof bundle !== "object") throw new StateError("Invalid bundle JSON.");
    const imported = [];
    if (opts.include_hub !== false && bundle.hub) { Object.assign(this._state.hub, bundle.hub); imported.push("hub"); }
    if (opts.include_spokes !== false && Array.isArray(bundle.spokes)) { this._state.spokes = clone(bundle.spokes); imported.push("spokes"); }
    if (opts.include_openvpn !== false && bundle.gateways?.openvpn) { Object.assign(this._state.gateways.openvpn, bundle.gateways.openvpn); imported.push("openvpn"); }
    if (opts.include_softether !== false && bundle.gateways?.softether) { Object.assign(this._state.gateways.softether, bundle.gateways.softether); imported.push("softether"); }
    if (opts.include_sso !== false && bundle.sso) { Object.assign(this._state.sso, bundle.sso); imported.push("sso"); }
    if (bundle.protocols) { Object.assign(this._state.protocols, bundle.protocols); imported.push("protocols"); }
    this._bumpRevision();
    this._save();
    return { ok: true, imported_sections: imported, revision: this._state.revision };
  }
}
