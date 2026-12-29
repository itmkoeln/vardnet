import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const KEM_PROFILES = {
  "mlkem1024-strict": "MLKEM1024:SecP384r1MLKEM1024",
  "pqc-full": "MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768",
  "hybrid-browser": "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519",
};

export const CERT_ALGOS = new Set(["ecdsa-p384", "ml-dsa-87", "custom-pem", "certbot"]);

function findOpenssl() {
  for (const cand of ["/usr/local/ssl/bin/openssl", "/usr/bin/openssl"]) {
    if (fs.existsSync(cand)) return cand;
  }
  return "openssl";
}

function runCmd(bin, args) {
  try {
    return { ok: true, stdout: execFileSync(bin, args, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }), stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || ""), stderr: String(err.stderr || err.message || "") };
  }
}

export function getCurrentPqcConfig() {
  const mode = process.env.PQC_MODE || "pqc-full";
  const certAlgo = process.env.PQC_CERT_ALGO || "ecdsa-p384";
  const groups = process.env.PQC_TLS_GROUPS || KEM_PROFILES[mode] || KEM_PROFILES["pqc-full"];
  const ov = runCmd(findOpenssl(), ["version"]);
  return {
    mode,
    cert_algo: certAlgo,
    configured_groups: groups,
    openssl_version: ov.ok ? ov.stdout.trim() : "OpenSSL 3.5 (Ubuntu 26.04)",
  };
}

function buildRealIpBlock() {
  const raw = String(process.env.TRUSTED_PROXY_CIDR || "").trim();
  if (!raw) return "";
  const lines = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => /^[0-9a-fA-F.:/]+$/.test(s))
    .map((c) => `    set_real_ip_from ${c};`);
  if (!lines.length) return "";
  lines.push("    real_ip_header X-Forwarded-For;", "    real_ip_recursive on;");
  return lines.join("\n");
}

function renderAndReloadNginx(mode, certAlgo, groups) {
  const tplPath = "/etc/nginx/nginx.conf.template";
  const outPath = "/etc/nginx/nginx.conf";
  if (!fs.existsSync(tplPath)) return { reloaded: false };
  let tpl = fs.readFileSync(tplPath, "utf8");
  tpl = tpl
    .replaceAll("${PQC_TLS_GROUPS}", groups)
    .replaceAll("${PQC_MODE}", mode)
    .replaceAll("${PQC_CERT_ALGO}", certAlgo)
    .replaceAll("${NGINX_REAL_IP_BLOCK}", buildRealIpBlock());
  fs.writeFileSync(outPath, tpl, "utf8");
  const t = runCmd("nginx", ["-t"]);
  if (!t.ok) throw new Error(`Nginx config validation failed: ${t.stderr}`);
  runCmd("nginx", ["-s", "reload"]);
  return { reloaded: true };
}

export function applyPqcSettings({ mode = null, certAlgo = null } = {}) {
  const nextMode = mode || process.env.PQC_MODE || "pqc-full";
  if (!KEM_PROFILES[nextMode]) throw new Error(`Invalid PQC mode '${nextMode}'.`);
  const nextAlgo = certAlgo || process.env.PQC_CERT_ALGO || "ecdsa-p384";
  if (!CERT_ALGOS.has(nextAlgo)) throw new Error(`Invalid cert algorithm '${nextAlgo}'.`);

  const groups = KEM_PROFILES[nextMode];
  const certDir = "/data/certs";
  if (certAlgo && (certAlgo === "ecdsa-p384" || certAlgo === "ml-dsa-87") && fs.existsSync(certDir)) {
    const cn = process.env.TLS_CERT_CN || "wg-hub.local";
    const san = process.env.TLS_CERT_SAN || "DNS:wg-hub.local,DNS:localhost,IP:127.0.0.1,IP:::1";
    const openssl = findOpenssl();
    const args =
      certAlgo === "ml-dsa-87"
        ? ["req", "-x509", "-new", "-newkey", "ML-DSA-87", "-keyout", `${certDir}/server.key`, "-out", `${certDir}/server.crt`, "-days", "825", "-nodes", "-subj", `/CN=${cn}/O=VardNet PQC Hub`, "-addext", `subjectAltName=${san}`]
        : ["req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-keyout", `${certDir}/server.key`, "-out", `${certDir}/server.crt`, "-days", "825", "-nodes", "-subj", `/CN=${cn}/O=VardNet PQC Hub`, "-addext", `subjectAltName=${san}`];
    const r = runCmd(openssl, args);
    if (!r.ok) throw new Error(`Certificate generation failed: ${r.stderr}`);
  }

  process.env.PQC_MODE = nextMode;
  process.env.PQC_CERT_ALGO = nextAlgo;
  process.env.PQC_TLS_GROUPS = groups;
  renderAndReloadNginx(nextMode, nextAlgo, groups);
  return getCurrentPqcConfig();
}

export function installCustomCert(certPem, keyPem, caChainPem = "", certDir = "/data/certs") {
  const c = String(certPem || "").trim();
  const k = String(keyPem || "").trim();
  if (!c.includes("BEGIN CERTIFICATE") || !c.includes("END CERTIFICATE")) {
    throw new Error("Invalid certificate PEM: missing BEGIN/END CERTIFICATE block.");
  }
  if (!k.includes("PRIVATE KEY")) {
    throw new Error("Invalid private key PEM: missing PRIVATE KEY block.");
  }
  fs.mkdirSync(certDir, { recursive: true });
  const tmpCert = path.join(certDir, `.server.crt.tmp.${process.pid}`);
  const tmpKey = path.join(certDir, `.server.key.tmp.${process.pid}`);
  const fullCert = caChainPem && caChainPem.trim() ? `${c}\n${caChainPem.trim()}\n` : `${c}\n`;
  try {
    fs.writeFileSync(tmpCert, fullCert, "utf8");
    fs.writeFileSync(tmpKey, `${k}\n`, { mode: 0o600 });
    const openssl = findOpenssl();
    const pubFromCert = runCmd(openssl, ["x509", "-in", tmpCert, "-pubkey", "-noout"]);
    const pubFromKey = runCmd(openssl, ["pkey", "-in", tmpKey, "-pubout"]);
    if (!pubFromCert.ok || !pubFromKey.ok || pubFromCert.stdout.trim() !== pubFromKey.stdout.trim()) {
      throw new Error("Certificate and Private Key do not match cryptographically.");
    }
    fs.renameSync(tmpCert, path.join(certDir, "server.crt"));
    fs.renameSync(tmpKey, path.join(certDir, "server.key"));
  } finally {
    try { if (fs.existsSync(tmpCert)) fs.unlinkSync(tmpCert); } catch { /* ignore */ }
    try { if (fs.existsSync(tmpKey)) fs.unlinkSync(tmpKey); } catch { /* ignore */ }
  }
  process.env.PQC_CERT_ALGO = "custom-pem";
  renderAndReloadNginx(process.env.PQC_MODE || "pqc-full", "custom-pem", process.env.PQC_TLS_GROUPS || KEM_PROFILES["pqc-full"]);
  return getCurrentPqcConfig();
}

export function issueCertbotCert(domain, email, staging = false) {
  const dom = String(domain || "").trim().toLowerCase();
  const em = String(email || "").trim();
  const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
  const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
  if (!DOMAIN_RE.test(dom) || dom.length > 253) throw new Error("Invalid domain for Certbot ACME.");
  if (!EMAIL_RE.test(em) || em.length > 254) throw new Error("Valid email address required for Certbot.");
  const args = [
    "certonly", "--webroot", "-w", "/var/www/certbot",
    "-d", dom, "--email", em, "--agree-tos", "--non-interactive", "--key-type", "ecdsa", "--elliptic-curve", "secp384r1",
  ];
  if (staging) args.push("--staging");
  const r = runCmd("certbot", args);
  if (!r.ok) throw new Error(`Certbot failed: ${r.stderr || r.stdout}`);
  const liveDir = `/etc/letsencrypt/live/${dom}`;
  if (fs.existsSync(`${liveDir}/fullchain.pem`)) {
    fs.copyFileSync(`${liveDir}/fullchain.pem`, "/data/certs/server.crt");
    fs.copyFileSync(`${liveDir}/privkey.pem`, "/data/certs/server.key");
    process.env.PQC_CERT_ALGO = "certbot";
    renderAndReloadNginx(process.env.PQC_MODE || "pqc-full", "certbot", process.env.PQC_TLS_GROUPS || KEM_PROFILES["pqc-full"]);
  }
  return { ok: true, domain: dom, pqc: getCurrentPqcConfig() };
}
