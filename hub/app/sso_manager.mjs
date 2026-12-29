import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function hashPassword(password, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const dk = crypto.pbkdf2Sync(String(password), Buffer.from(salt, "hex"), 120000, 32, "sha256");
  return `pbkdf2_sha256$${salt}$${dk.toString("hex")}`;
}

export function hashPasswordAsync(password, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(String(password), Buffer.from(salt, "hex"), 120000, 32, "sha256", (err, dk) => {
      if (err) reject(err);
      else resolve(`pbkdf2_sha256$${salt}$${dk.toString("hex")}`);
    });
  });
}

export function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !String(storedHash).includes("$")) return false;
  const parts = String(storedHash).split("$");
  if (parts.length !== 3 || parts[0] !== "pbkdf2_sha256") return false;
  const expected = hashPassword(password, parts[1]);
  return safeEqual(expected, storedHash);
}

export async function verifyPasswordAsync(password, storedHash) {
  if (!storedHash || !String(storedHash).includes("$")) return false;
  const parts = String(storedHash).split("$");
  if (parts.length !== 3 || parts[0] !== "pbkdf2_sha256") return false;
  const expected = await hashPasswordAsync(password, parts[1]);
  return safeEqual(expected, storedHash);
}

/**
 * Loads or generates a cryptographically random 256-bit session signing secret
 * persisted with 0600 permissions (never derived from ADMIN_PASSWORD).
 */
export function loadOrCreateSessionSecret(dataDir, envSecret = process.env.SESSION_SECRET) {
  const fromEnv = String(envSecret || "").trim();
  if (fromEnv.length >= 32) return fromEnv;
  const secretPath = path.join(String(dataDir), "session-secret.key");
  fs.mkdirSync(String(dataDir), { recursive: true });
  if (fs.existsSync(secretPath)) {
    const existing = fs.readFileSync(secretPath, "utf8").trim();
    if (existing.length >= 32) return existing;
  }
  const fresh = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(secretPath, `${fresh}\n`, { encoding: "utf8", mode: 0o600 });
  return fresh;
}

/**
 * Defense-in-depth CSRF verification for state-changing authenticated requests.
 * Checks Sec-Fetch-Site, Origin vs Host, and optional custom X-Requested-With header.
 */
export function verifyCsrfRequest(req) {
  const method = String(req.method || "GET").toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return { ok: true };
  const sfs = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (sfs && sfs !== "same-origin" && sfs !== "none") {
    return { ok: false, reason: `Cross-site request blocked (Sec-Fetch-Site: ${sfs}).` };
  }
  const host = String(req.headers.host || "").trim().toLowerCase();
  const origin = String(req.headers.origin || "").trim();
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (host && originHost !== host) {
        return { ok: false, reason: `CSRF Origin mismatch (${originHost} != ${host}).` };
      }
    } catch {
      return { ok: false, reason: "Invalid Origin header." };
    }
    return { ok: true };
  }
  const xrw = String(req.headers["x-requested-with"] || "").trim();
  if (xrw === "VardNet" || xrw === "XMLHttpRequest") return { ok: true };
  const referer = String(req.headers.referer || "").trim();
  if (referer) {
    try {
      const refHost = new URL(referer).host.toLowerCase();
      if (host && refHost !== host) return { ok: false, reason: `CSRF Referer mismatch (${refHost} != ${host}).` };
      return { ok: true };
    } catch {
      return { ok: false, reason: "Invalid Referer header." };
    }
  }
  return { ok: true };
}

export function deriveSpokeSsoKey(clusterSigningKey, spokeId) {
  return crypto
    .createHmac("sha256", String(clusterSigningKey))
    .update(`retkerno:spoke-sso:${spokeId}`)
    .digest("hex");
}

export function signSessionCookie(secret, payloadObj) {
  const data = { ...payloadObj, iat: Math.floor(Date.now() / 1000) };
  const b64 = Buffer.from(JSON.stringify(data), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", `${secret}:wg-hub-auth`).update(b64).digest("base64url");
  return `${b64}.${sig}`;
}

export function verifySessionCookie(secret, token, maxAgeSec = 43200) {
  if (!token || !token.includes(".")) throw new Error("Invalid session token");
  const [b64, sig] = token.split(".", 2);
  const expected = crypto.createHmac("sha256", `${secret}:wg-hub-auth`).update(b64).digest("base64url");
  if (!safeEqual(sig, expected)) throw new Error("Invalid session signature");
  const data = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
  const now = Math.floor(Date.now() / 1000);
  if (now - Number(data.iat || 0) > maxAgeSec) throw new Error("Session expired");
  return data;
}

export class SSOTokenManager {
  constructor() {
    this._usedJtis = new Map();
  }

  _prune(now) {
    for (const [jti, exp] of this._usedJtis.entries()) {
      if (exp < now) this._usedJtis.delete(jti);
    }
  }

  issueToken({ signingKey, username, role, issuer, audience, ttlSec = 60 }) {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      aud: audience,
      exp: now + Math.max(10, Math.min(Number(ttlSec) || 60, 300)),
      iat: now,
      iss: issuer,
      jti: crypto.randomBytes(12).toString("hex"),
      role,
      sub: username,
    };
    const b64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const sig = crypto.createHmac("sha256", String(signingKey)).update(b64).digest("hex");
    return `${b64}.${sig}`;
  }

  verifyToken(token, signingKey, expectedAudience = null, consume = true) {
    if (!token || !token.includes(".")) throw new Error("Invalid SSO token format.");
    const [b64, sig] = token.split(".", 2);
    const expected = crypto.createHmac("sha256", String(signingKey)).update(b64).digest("hex");
    if (!safeEqual(sig, expected)) throw new Error("Invalid SSO signature.");
    const payload = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
    const now = Date.now() / 1000;
    if (Number(payload.exp || 0) < now) throw new Error("SSO token expired.");
    if (expectedAudience && payload.aud !== expectedAudience && payload.aud !== "*") {
      throw new Error(`SSO audience mismatch (expected ${expectedAudience}, got ${payload.aud}).`);
    }
    const jti = String(payload.jti || "");
    if (consume && jti) {
      this._prune(now);
      if (this._usedJtis.has(jti)) throw new Error("SSO token replay blocked.");
      this._usedJtis.set(jti, Number(payload.exp));
    }
    return payload;
  }
}
