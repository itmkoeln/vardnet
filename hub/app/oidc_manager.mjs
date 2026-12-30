import crypto from "node:crypto";

export const OIDC_STATE_TTL_MS = 5 * 60 * 1000;
export const OIDC_MAX_PENDING_STATES = 256;

export const OIDC_PRESETS = {
  authentik: {
    label: "Authentik",
    scopes: "openid profile email groups",
    group_claim: "groups",
    issuer_hint: "https://auth.example.com/application/o/vardnet/",
  },
  keycloak: {
    label: "Keycloak",
    scopes: "openid profile email roles",
    group_claim: "groups",
    issuer_hint: "https://keycloak.example.com/realms/master",
  },
  entra: {
    label: "Microsoft Entra ID (Azure AD)",
    scopes: "openid profile email",
    group_claim: "groups",
    issuer_hint: "https://login.microsoftonline.com/<tenant-id>/v2.0",
  },
  google: {
    label: "Google Workspace",
    scopes: "openid profile email",
    group_claim: "hd",
    issuer_hint: "https://accounts.google.com",
  },
  generic: {
    label: "Generic OIDC (RFC 8414)",
    scopes: "openid profile email groups",
    group_claim: "groups",
    issuer_hint: "https://idp.example.com",
  },
};

export function defaultOidcConfig() {
  return {
    enabled: false,
    provider_preset: "authentik",
    provider_name: "SSO (OIDC)",
    issuer_url: "",
    client_id: "",
    client_secret: "",
    redirect_uri: "",
    scopes: "openid profile email groups",
    group_claim: "groups",
    admin_groups: ["vardnet-admins", "admins"],
    operator_groups: ["vardnet-operators"],
    viewer_groups: ["vardnet-viewers"],
    default_role: "viewer",
  };
}

function b64urlEncode(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function b64urlDecode(str) {
  const s = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, "base64");
}

export function buildPkcePair() {
  const code_verifier = b64urlEncode(crypto.randomBytes(32));
  const code_challenge = b64urlEncode(crypto.createHash("sha256").update(code_verifier).digest());
  return { code_verifier, code_challenge, code_challenge_method: "S256" };
}

export function validateOidcIssuerUrl(urlStr) {
  const raw = String(urlStr || "").trim().replace(/\/+$/, "");
  if (!raw) throw new Error("OIDC Issuer URL is required.");
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Invalid OIDC Issuer URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("OIDC Issuer URL must use https:// (or http:// for local IdP).");
  }
  const h = parsed.hostname.toLowerCase();
  if (h === "169.254.169.254" || h === "metadata.google.internal" || h.startsWith("169.254.")) {
    throw new Error("Cloud metadata endpoints are blocked for OIDC Issuer URL.");
  }
  return raw;
}

export function mapClaimsToRole(claims, cfg = {}) {
  const claimName = String(cfg.group_claim || "groups").trim() || "groups";
  let rawGroups = claims?.[claimName];
  if (typeof rawGroups === "string") {
    rawGroups = rawGroups.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  } else if (!Array.isArray(rawGroups)) {
    rawGroups = [];
  }
  const norm = new Set(rawGroups.map((g) => String(g).trim().toLowerCase()));
  const hasAny = (list) =>
    (Array.isArray(list) ? list : String(list || "").split(","))
      .map((s) => String(s).trim().toLowerCase())
      .filter(Boolean)
      .some((g) => norm.has(g));

  if (hasAny(cfg.admin_groups)) return "admin";
  if (hasAny(cfg.operator_groups)) return "operator";
  if (hasAny(cfg.viewer_groups)) return "viewer";
  const def = String(cfg.default_role || "viewer").toLowerCase();
  return ["admin", "operator", "viewer", "client"].includes(def) ? def : "viewer";
}

const JWT_ALG_MAP = {
  RS256: { hash: "RSA-SHA256", isEc: false },
  RS384: { hash: "RSA-SHA384", isEc: false },
  RS512: { hash: "RSA-SHA512", isEc: false },
  ES256: { hash: "SHA256", isEc: true },
  ES384: { hash: "SHA384", isEc: true },
  ES512: { hash: "SHA512", isEc: true },
};

export function verifyIdTokenJwt(idToken, { jwks, issuer, clientId, expectedNonce = null, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const parts = String(idToken || "").split(".");
  if (parts.length !== 3) throw new Error("Malformed OIDC id_token JWT.");
  const header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
  const payload = JSON.parse(b64urlDecode(parts[1]).toString("utf8"));
  const sigBuf = b64urlDecode(parts[2]);

  const algSpec = JWT_ALG_MAP[header.alg];
  if (!algSpec) throw new Error(`Unsupported OIDC JWT signing algorithm: ${header.alg}`);

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  let jwk = header.kid ? keys.find((k) => k.kid === header.kid) : null;
  if (!jwk && keys.length === 1) jwk = keys[0];
  if (!jwk) throw new Error(`Matching JWKS signing key not found for kid='${header.kid || ""}'.`);

  const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "ascii");
  const verifyOpts = algSpec.isEc ? { key: pubKey, dsaEncoding: "ieee-p1363" } : pubKey;
  const sigValid = crypto.verify(algSpec.hash, signingInput, verifyOpts, sigBuf);
  if (!sigValid) throw new Error("OIDC id_token cryptographic signature verification failed.");

  const normIss = (u) => String(u || "").trim().replace(/\/+$/, "");
  if (issuer && normIss(payload.iss) !== normIss(issuer)) {
    throw new Error(`OIDC issuer mismatch: expected '${issuer}', got '${payload.iss}'.`);
  }
  const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (clientId && !audList.includes(clientId)) {
    throw new Error(`OIDC audience mismatch: client_id '${clientId}' not in aud.`);
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec - 30) {
    throw new Error("OIDC id_token has expired.");
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 60) {
    throw new Error("OIDC id_token is not yet valid (nbf).");
  }
  if (expectedNonce && payload.nonce !== expectedNonce) {
    throw new Error("OIDC nonce mismatch (possible replay attack).");
  }

  return payload;
}

export class OidcManager {
  constructor() {
    this._pending = new Map();
    this._discoveryCache = new Map();
  }

  _prunePending() {
    const now = Date.now();
    for (const [k, v] of this._pending.entries()) {
      if (now - v.createdAt > OIDC_STATE_TTL_MS) this._pending.delete(k);
    }
    while (this._pending.size > OIDC_MAX_PENDING_STATES) {
      const oldest = this._pending.keys().next().value;
      this._pending.delete(oldest);
    }
  }

  async discover(issuerUrl) {
    const base = validateOidcIssuerUrl(issuerUrl);
    const cached = this._discoveryCache.get(base);
    if (cached && Date.now() - cached.fetchedAt < 10 * 60 * 1000) return cached.doc;
    const url = `${base}/.well-known/openid-configuration`;
    const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error(`OIDC discovery failed (HTTP ${r.status}) at ${url}`);
    const doc = await r.json();
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new Error("OIDC discovery document missing required endpoints.");
    }
    this._discoveryCache.set(base, { doc, fetchedAt: Date.now() });
    return doc;
  }

  async createAuthRequest(cfg, fallbackRedirectUri = "") {
    if (!cfg?.enabled) throw new Error("OIDC SSO is not enabled.");
    if (!cfg.client_id) throw new Error("OIDC client_id is not configured.");
    const doc = await this.discover(cfg.issuer_url);
    const redirectUri = String(cfg.redirect_uri || fallbackRedirectUri || "").trim();
    if (!redirectUri) throw new Error("OIDC redirect_uri is required.");

    this._prunePending();
    const state = b64urlEncode(crypto.randomBytes(24));
    const nonce = b64urlEncode(crypto.randomBytes(24));
    const pkce = buildPkcePair();

    this._pending.set(state, {
      nonce,
      code_verifier: pkce.code_verifier,
      redirect_uri: redirectUri,
      createdAt: Date.now(),
    });

    const params = new URLSearchParams({
      response_type: "code",
      client_id: cfg.client_id,
      redirect_uri: redirectUri,
      scope: cfg.scopes || "openid profile email groups",
      state,
      nonce,
      code_challenge: pkce.code_challenge,
      code_challenge_method: "S256",
    });

    return {
      state,
      auth_url: `${doc.authorization_endpoint}?${params.toString()}`,
    };
  }

  async handleCallback({ code, state, cfg }) {
    this._prunePending();
    const pending = this._pending.get(String(state || ""));
    if (!pending) throw new Error("Invalid or expired OIDC state parameter.");
    this._pending.delete(String(state || "")); // Single-use burn!

    if (!code) throw new Error("Missing OIDC authorization code.");
    const doc = await this.discover(cfg.issuer_url);

    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: String(code),
      redirect_uri: pending.redirect_uri,
      client_id: cfg.client_id,
      code_verifier: pending.code_verifier,
    });
    if (cfg.client_secret) form.set("client_secret", cfg.client_secret);

    const tokenResp = await fetch(doc.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
      signal: AbortSignal.timeout(10000),
    });
    if (!tokenResp.ok) {
      const errTxt = await tokenResp.text().catch(() => "");
      throw new Error(`OIDC token exchange failed (HTTP ${tokenResp.status}): ${errTxt.slice(0, 160)}`);
    }
    const tokens = await tokenResp.json();
    if (!tokens.id_token) throw new Error("OIDC token response did not include an id_token.");

    const jwksResp = await fetch(doc.jwks_uri, { signal: AbortSignal.timeout(8000) });
    if (!jwksResp.ok) throw new Error(`Failed to fetch OIDC JWKS (HTTP ${jwksResp.status}).`);
    const jwks = await jwksResp.json();

    const claims = verifyIdTokenJwt(tokens.id_token, {
      jwks,
      issuer: doc.issuer || cfg.issuer_url,
      clientId: cfg.client_id,
      expectedNonce: pending.nonce,
    });

    const username = String(claims.preferred_username || claims.email || claims.sub || "oidc-user").trim();
    const role = mapClaimsToRole(claims, cfg);
    return {
      ok: true,
      username,
      email: claims.email || "",
      sub: claims.sub || "",
      role,
      claims,
    };
  }
}
