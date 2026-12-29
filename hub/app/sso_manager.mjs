import crypto from "node:crypto";

export function hashPassword(password, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const dk = crypto.pbkdf2Sync(String(password), Buffer.from(salt, "hex"), 120000, 32, "sha256");
  return `pbkdf2_sha256$${salt}$${dk.toString("hex")}`;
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
