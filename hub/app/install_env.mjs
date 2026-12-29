import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { safeEqual } from "./sso_manager.mjs";

export const HUB_EDITABLE_ENV_KEYS = [
  { key: "WG_HUB_ENDPOINT", label: "Hub Public Endpoint", secret: false },
  { key: "WG_HUB_FAILOVER_ENDPOINTS", label: "Failover Hub Endpoints (CSV)", secret: false },
  { key: "WG_LISTEN_PORT", label: "WireGuard Listen Port", secret: false },
  { key: "WG_MTU", label: "WireGuard MTU", secret: false },
  { key: "WG_DEFAULT_DNS", label: "Default DNS Servers", secret: false },
  { key: "VARDNET_BASE_DOMAIN", label: "Base Domain (Subdomains/NPM)", secret: false },
  { key: "VARDNET_ACME_EMAIL", label: "Certbot ACME Email", secret: false },
  { key: "PQC_MODE", label: "PQC KEM Policy", secret: false },
  { key: "PQC_CERT_ALGO", label: "PQC Certificate Algorithm", secret: false },
  { key: "HA_MODE", label: "HA Mode (active-active/active-standby)", secret: false },
  { key: "HA_PRIORITY", label: "HA Election Priority", secret: false },
  { key: "WG_TCP_OBFS_ENABLED", label: "WG TCP Obfuscation Enabled", secret: false },
  { key: "WG_TCP_OBFS_PORT", label: "WG TCP Obfuscation Port", secret: false },
  { key: "WG_TCP_OBFS_KEY", label: "WG TCP Obfuscation Shared Key", secret: true },
  { key: "SSO_ENABLED", label: "Cluster SSO Enabled", secret: false },
  { key: "SSO_TOKEN_TTL", label: "SSO Ticket TTL (sec)", secret: false },
  { key: "ADMIN_USER", label: "Admin Username", secret: false },
  { key: "ADMIN_PASSWORD", label: "Admin Password", secret: true },
];

export const SPOKE_EDITABLE_ENV_KEYS = [
  { key: "SPOKE_NAME", label: "Spoke Name", secret: false },
  { key: "LAN_INTERFACE", label: "LAN Interface", secret: false },
  { key: "AUTO_GUA_SYNC", label: "Auto IPv6 GUA Prefix Sync", secret: false },
  { key: "PQC_MODE", label: "PQC KEM Policy", secret: false },
  { key: "PQC_CERT_ALGO", label: "PQC Certificate Algorithm", secret: false },
  { key: "WG_TCP_OBFS_ENABLED", label: "WG TCP Obfuscation Enabled", secret: false },
  { key: "WG_TCP_OBFS_SERVER", label: "WG TCP Obfuscation Server", secret: false },
  { key: "WG_TCP_OBFS_KEY", label: "WG TCP Obfuscation Key", secret: true },
  { key: "ADMIN_USER", label: "Admin Username", secret: false },
  { key: "ADMIN_PASSWORD", label: "Admin Password", secret: true },
];

function generateInstallKey() {
  const seg = () => crypto.randomBytes(2).toString("hex").toUpperCase();
  return `VARD-${seg()}-${seg()}-${seg()}-${seg()}`;
}

export class InstallAndEnvManager {
  constructor(dataDir, keyDefs, component = "hub") {
    this.dataDir = String(dataDir);
    this.keyDefs = keyDefs;
    this.component = component;
    this.installFile = path.join(this.dataDir, "install-key.json");
    this.envFile = path.join(this.dataDir, "runtime-env.json");
    fs.mkdirSync(this.dataDir, { recursive: true });
    this._loadRuntimeEnv();
    this._initInstallKey();
  }

  _loadRuntimeEnv() {
    if (!fs.existsSync(this.envFile)) return;
    try {
      const saved = JSON.parse(fs.readFileSync(this.envFile, "utf8"));
      for (const [k, v] of Object.entries(saved || {})) {
        if (v !== undefined && v !== null) process.env[k] = String(v);
      }
    } catch {
      // ignore corrupt runtime-env
    }
  }

  _initInstallKey() {
    if (String(process.env.SKIP_INSTALL_WIZARD || "false").toLowerCase() === "true") {
      if (!fs.existsSync(this.installFile)) {
        fs.writeFileSync(this.installFile, JSON.stringify({ completed: true, burned: true }, null, 2), { encoding: "utf8", mode: 0o600 });
      }
      return;
    }
    if (fs.existsSync(this.installFile)) return;
    const rawKey = (process.env.VARDNET_INSTALL_KEY || "").trim() || generateInstallKey();
    const keyHash = crypto.createHash("sha256").update(rawKey).digest("hex");
    fs.writeFileSync(
      this.installFile,
      JSON.stringify({ completed: false, burned: false, key_hash: keyHash, created_at: new Date().toISOString() }, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );
    console.log(
      `\n========================================================================\n` +
        `  VARDNET (${this.component.toUpperCase()}) ONE-TIME INSTALL KEY (valid once):\n` +
        `  >>> ${rawKey} <<<\n` +
        `  Open the Web UI and enter this key to set your Admin password.\n` +
        `========================================================================\n`
    );
  }

  isSetupRequired() {
    if (!fs.existsSync(this.installFile)) return false;
    try {
      const d = JSON.parse(fs.readFileSync(this.installFile, "utf8"));
      return !d.completed && !d.burned;
    } catch {
      return false;
    }
  }

  verifyAndBurnInstallKey(providedKey) {
    if (!this.isSetupRequired()) throw new Error("Initial setup already completed; install key is burned.");
    const d = JSON.parse(fs.readFileSync(this.installFile, "utf8"));
    const providedHash = crypto.createHash("sha256").update(String(providedKey || "").trim()).digest("hex");
    if (!safeEqual(providedHash, d.key_hash)) {
      throw new Error("Invalid One-Time Install Key.");
    }
    fs.writeFileSync(
      this.installFile,
      JSON.stringify({ completed: true, burned: true, completed_at: new Date().toISOString() }, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );
    return true;
  }

  listEnvView() {
    let saved = {};
    if (fs.existsSync(this.envFile)) {
      try {
        saved = JSON.parse(fs.readFileSync(this.envFile, "utf8"));
      } catch {
        saved = {};
      }
    }
    return this.keyDefs.map((def) => {
      const val = process.env[def.key] ?? saved[def.key] ?? "";
      return {
        key: def.key,
        label: def.label,
        secret: Boolean(def.secret),
        value: def.secret ? (val ? "********" : "") : String(val),
        has_value: Boolean(val),
      };
    });
  }

  updateEnvValues(updates) {
    const allowed = new Set(this.keyDefs.map((d) => d.key));
    let saved = {};
    if (fs.existsSync(this.envFile)) {
      try {
        saved = JSON.parse(fs.readFileSync(this.envFile, "utf8"));
      } catch {
        saved = {};
      }
    }
    const applied = {};
    for (const [k, v] of Object.entries(updates || {})) {
      if (!allowed.has(k)) continue;
      if (v === "********") continue;
      const str = String(v ?? "").trim();
      saved[k] = str;
      process.env[k] = str;
      applied[k] = str;
    }
    fs.writeFileSync(this.envFile, JSON.stringify(saved, null, 2), { encoding: "utf8", mode: 0o600 });
    return applied;
  }
}
