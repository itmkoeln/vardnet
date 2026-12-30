import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_PQC_KEM_PORT = 51829;
export const MAX_KEM_DGRAM_BYTES = 16384;

export function defaultPqcKemConfig() {
  return {
    enabled: false, // 100% optional opt-in
    port: DEFAULT_PQC_KEM_PORT,
    interval_sec: 120,
    apply_to_wg_ha: true,
    algorithm: "ML-KEM-1024 + ML-DSA-87 + HKDF-SHA512",
  };
}

function findOpenssl() {
  for (const cand of ["/usr/local/ssl/bin/openssl", "/usr/bin/openssl"]) {
    if (fs.existsSync(cand)) return cand;
  }
  return "openssl";
}

function runOpenssl(args, { input = undefined, encoding = "utf8" } = {}) {
  return execFileSync(findOpenssl(), args, {
    input,
    encoding,
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 10000,
  });
}

function withTmpFiles(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-pqc-kem-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Generates or loads persistent OpenSSL 3.5 ML-KEM-1024 + ML-DSA-87 identity keypairs (0600).
 */
export function loadOrCreatePqcIdentity(identityDir) {
  fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  const kemPriv = path.join(identityDir, "mlkem1024_priv.pem");
  const kemPub = path.join(identityDir, "mlkem1024_pub.pem");
  const dsaPriv = path.join(identityDir, "mldsa87_priv.pem");
  const dsaPub = path.join(identityDir, "mldsa87_pub.pem");

  if (!fs.existsSync(kemPriv) || !fs.existsSync(kemPub)) {
    runOpenssl(["genpkey", "-algorithm", "ML-KEM-1024", "-out", kemPriv]);
    fs.chmodSync(kemPriv, 0o600);
    runOpenssl(["pkey", "-in", kemPriv, "-pubout", "-out", kemPub]);
  }
  if (!fs.existsSync(dsaPriv) || !fs.existsSync(dsaPub)) {
    runOpenssl(["genpkey", "-algorithm", "ML-DSA-87", "-out", dsaPriv]);
    fs.chmodSync(dsaPriv, 0o600);
    runOpenssl(["pkey", "-in", dsaPriv, "-pubout", "-out", dsaPub]);
  }

  const kemPubPem = fs.readFileSync(kemPub, "utf8");
  const dsaPubPem = fs.readFileSync(dsaPub, "utf8");
  return {
    kemPrivPath: kemPriv,
    kemPubPath: kemPub,
    dsaPrivPath: dsaPriv,
    dsaPubPath: dsaPub,
    kemPubPem,
    dsaPubPem,
    kemFingerprint: crypto.createHash("sha256").update(kemPubPem).digest("hex").slice(0, 16),
    dsaFingerprint: crypto.createHash("sha256").update(dsaPubPem).digest("hex").slice(0, 16),
  };
}

/**
 * Real OpenSSL 3.5 ML-KEM-1024 Encapsulation against peer's ML-KEM-1024 public key PEM.
 */
export function encapsulateMlKem1024(peerKemPubPem) {
  return withTmpFiles((dir) => {
    const pubFile = path.join(dir, "peer_kem.pub");
    const ctFile = path.join(dir, "ct.bin");
    const ssFile = path.join(dir, "ss.bin");
    fs.writeFileSync(pubFile, String(peerKemPubPem), "utf8");
    runOpenssl(["pkeyutl", "-encap", "-pubin", "-inkey", pubFile, "-out", ctFile, "-secret", ssFile]);
    return {
      ciphertext_b64: fs.readFileSync(ctFile).toString("base64"),
      shared_secret: fs.readFileSync(ssFile),
    };
  });
}

/**
 * Real OpenSSL 3.5 ML-KEM-1024 Decapsulation using local ML-KEM-1024 private key.
 */
export function decapsulateMlKem1024(kemPrivPath, ciphertextB64) {
  return withTmpFiles((dir) => {
    const ctFile = path.join(dir, "ct.bin");
    const ssFile = path.join(dir, "ss.bin");
    fs.writeFileSync(ctFile, Buffer.from(String(ciphertextB64), "base64"));
    runOpenssl(["pkeyutl", "-decap", "-inkey", kemPrivPath, "-in", ctFile, "-out", ssFile]);
    return fs.readFileSync(ssFile);
  });
}

/**
 * Real OpenSSL 3.5 ML-DSA-87 Signature & Verification (authenticates KEM handshake against MITM).
 */
export function signMlDsa87(dsaPrivPath, payloadBuf) {
  return withTmpFiles((dir) => {
    const inFile = path.join(dir, "msg.bin");
    const sigFile = path.join(dir, "sig.bin");
    fs.writeFileSync(inFile, payloadBuf);
    runOpenssl(["pkeyutl", "-sign", "-rawin", "-inkey", dsaPrivPath, "-in", inFile, "-out", sigFile]);
    return fs.readFileSync(sigFile).toString("base64");
  });
}

export function verifyMlDsa87(peerDsaPubPem, payloadBuf, sigB64) {
  return withTmpFiles((dir) => {
    const pubFile = path.join(dir, "peer_dsa.pub");
    const inFile = path.join(dir, "msg.bin");
    const sigFile = path.join(dir, "sig.bin");
    fs.writeFileSync(pubFile, String(peerDsaPubPem), "utf8");
    fs.writeFileSync(inFile, payloadBuf);
    fs.writeFileSync(sigFile, Buffer.from(String(sigB64), "base64"));
    try {
      runOpenssl(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pubFile, "-in", inFile, "-sigfile", sigFile]);
      return true;
    } catch {
      return false;
    }
  });
}

/**
 * Derives a standard 256-bit (44-char base64) WireGuard PresharedKey from ML-KEM-1024 shared secret.
 */
export function deriveWgPskFromKem(sharedSecretBuf, contextStr = "vardnet-mlkem1024-wg-psk-v1") {
  const derived = crypto.hkdfSync("sha512", sharedSecretBuf, Buffer.from("vardnet-pqc-salt", "utf8"), Buffer.from(contextStr, "utf8"), 32);
  return Buffer.from(derived).toString("base64");
}

/**
 * Injects a derived 256-bit PSK live into the Linux WireGuard kernel interface without tearing down wg0/wg-ha.
 */
export function injectWgPskLive(iface, peerWgPublicKey, pskB64) {
  if (!iface || !peerWgPublicKey || !pskB64) return { ok: false, error: "Missing wg set parameters" };
  try {
    execFileSync("wg", ["set", String(iface), "peer", String(peerWgPublicKey), "preshared-key", "/dev/stdin"], {
      input: `${pskB64}\n`,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      timeout: 5000,
    });
    return { ok: true, error: null };
  } catch (err) {
    return { ok: false, error: String(err.stderr || err.message || err).trim() };
  }
}

/**
 * Optional Post-Quantum WireGuard KEM Daemon listening on UDP :51829.
 * Performs authenticated ML-KEM-1024 + ML-DSA-87 handshakes and injects ephemeral 256-bit PSKs
 * live into WireGuard (`wg set ... preshared-key`) for true Post-Quantum Forward Secrecy.
 */
export class PqcKemDaemon {
  constructor({ identityDir, nodeId = "hub-1", getPeersFn = () => [], onRekeyFn = null }) {
    this.identityDir = String(identityDir);
    this.nodeId = String(nodeId);
    this.getPeersFn = getPeersFn;
    this.onRekeyFn = onRekeyFn;
    this.identity = null;
    this._sock = null;
    this._timer = null;
    this._running = false;
    this._port = DEFAULT_PQC_KEM_PORT;
    this._intervalSec = 120;
    this._enabled = false;
    this._applyToWgHa = true;
    this._peerStats = new Map();
    this._seenNonces = new Map();
    this._lastError = null;
  }

  ensureIdentity() {
    if (!this.identity) {
      this.identity = loadOrCreatePqcIdentity(this.identityDir);
    }
    return this.identity;
  }

  _pruneNonces(nowSec) {
    for (const [nonce, ts] of this._seenNonces.entries()) {
      if (nowSec - ts > 120) this._seenNonces.delete(nonce);
    }
  }

  /**
   * Executes a complete authenticated ML-KEM-1024 + ML-DSA-87 self-verification / handshake exchange
   * and returns the derived 256-bit WireGuard PSK fingerprint (never returns raw secret).
   */
  runSelfCheckHandshake() {
    const id = this.ensureIdentity();
    const { ciphertext_b64, shared_secret } = encapsulateMlKem1024(id.kemPubPem);
    const nonce = crypto.randomBytes(16).toString("hex");
    const ts = Math.floor(Date.now() / 1000);
    const msgBuf = Buffer.from(`KEM_INIT|${this.nodeId}|${ts}|${nonce}|${ciphertext_b64}`, "utf8");
    const sig_b64 = signMlDsa87(id.dsaPrivPath, msgBuf);
    const verified = verifyMlDsa87(id.dsaPubPem, msgBuf, sig_b64);
    if (!verified) throw new Error("ML-DSA-87 signature self-verification failed.");
    const decapped = decapsulateMlKem1024(id.kemPrivPath, ciphertext_b64);
    const pskA = deriveWgPskFromKem(shared_secret, `vardnet:${this.nodeId}:${nonce}`);
    const pskB = deriveWgPskFromKem(decapped, `vardnet:${this.nodeId}:${nonce}`);
    if (pskA !== pskB) throw new Error("ML-KEM-1024 shared secret mismatch.");
    return {
      ok: true,
      algorithm: "ML-KEM-1024 + ML-DSA-87 + HKDF-SHA512",
      ciphertext_bytes: Buffer.from(ciphertext_b64, "base64").length,
      signature_bytes: Buffer.from(sig_b64, "base64").length,
      psk_fingerprint: crypto.createHash("sha256").update(pskA).digest("hex").slice(0, 16),
      verified_at: new Date().toISOString(),
    };
  }

  async apply(cfg = {}) {
    const next = { ...defaultPqcKemConfig(), ...cfg };
    this._enabled = Boolean(next.enabled);
    this._port = Math.max(1024, Math.min(Number(next.port || DEFAULT_PQC_KEM_PORT), 65535));
    this._intervalSec = Math.max(30, Math.min(Number(next.interval_sec || 120), 3600));
    this._applyToWgHa = next.apply_to_wg_ha !== false;

    await this.stop();
    if (!this._enabled) return this.status();

    try {
      this.ensureIdentity();
      await new Promise((resolve, reject) => {
        const sock = dgram.createSocket("udp4");
        sock.on("error", (err) => {
          this._lastError = String(err.message || err);
          reject(err);
        });
        sock.on("message", (msg, rinfo) => this._handleMessage(msg, rinfo));
        sock.bind(this._port, "0.0.0.0", () => {
          this._sock = sock;
          this._running = true;
          this._lastError = null;
          resolve();
        });
      });

      this._timer = setInterval(() => {
        this.rekeyAllPeers().catch(() => {});
      }, this._intervalSec * 1000);
      this._timer.unref?.();
    } catch (err) {
      this._lastError = String(err.message || err);
      this._running = false;
    }
    return this.status();
  }

  _handleMessage(msgBuf, rinfo) {
    if (!msgBuf || msgBuf.length > MAX_KEM_DGRAM_BYTES) return;
    let pkt;
    try { pkt = JSON.parse(msgBuf.toString("utf8")); } catch { return; }
    if (!pkt || pkt.type !== "KEM_INIT" || !pkt.sender_id || !pkt.ct || !pkt.sig || !pkt.nonce) return;

    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - Number(pkt.ts || 0)) > 60) return;
    this._pruneNonces(nowSec);
    if (this._seenNonces.has(pkt.nonce)) return;

    const peer = (this.getPeersFn() || []).find((p) => p.id === pkt.sender_id && p.dsa_pub_pem);
    if (!peer) return;

    const signedPayload = Buffer.from(`KEM_INIT|${pkt.sender_id}|${pkt.ts}|${pkt.nonce}|${pkt.ct}`, "utf8");
    if (!verifyMlDsa87(peer.dsa_pub_pem, signedPayload, pkt.sig)) return;
    this._seenNonces.set(pkt.nonce, nowSec);

    try {
      const id = this.ensureIdentity();
      const ss = decapsulateMlKem1024(id.kemPrivPath, pkt.ct);
      const psk = deriveWgPskFromKem(ss, `vardnet:${pkt.sender_id}:${this.nodeId}:${pkt.nonce}`);
      const inj = peer.wg_iface && peer.wg_pub_key ? injectWgPskLive(peer.wg_iface, peer.wg_pub_key, psk) : { ok: true, error: null };
      const pskFp = crypto.createHash("sha256").update(psk).digest("hex").slice(0, 16);
      this._peerStats.set(peer.id, {
        peer_id: peer.id,
        iface: peer.wg_iface || "wg0",
        last_rekey_at: new Date().toISOString(),
        psk_fingerprint: pskFp,
        injected: inj.ok,
        rekeys: (this._peerStats.get(peer.id)?.rekeys || 0) + 1,
        error: inj.error,
      });

      const ackPayload = Buffer.from(`KEM_ACK|${this.nodeId}|${pkt.nonce}|${pskFp}`, "utf8");
      const ackSig = signMlDsa87(id.dsaPrivPath, ackPayload);
      const ack = Buffer.from(JSON.stringify({ type: "KEM_ACK", sender_id: this.nodeId, nonce: pkt.nonce, psk_fp: pskFp, sig: ackSig }), "utf8");
      this._sock?.send(ack, rinfo.port, rinfo.address);
      this.onRekeyFn?.({ peer_id: peer.id, iface: peer.wg_iface || "wg0", psk_fingerprint: pskFp, direction: "inbound" });
    } catch (err) {
      this._lastError = String(err.message || err);
    }
  }

  async rekeyAllPeers() {
    if (!this._enabled || !this._running) return { ok: false, error: "PQC KEM Daemon is disabled.", self_check: null, peers: [] };
    const selfCheck = this.runSelfCheckHandshake();
    const peers = (this.getPeersFn() || []).filter((p) => p.kem_pub_pem && p.host);
    const id = this.ensureIdentity();
    const results = [];

    for (const peer of peers) {
      try {
        const { ciphertext_b64, shared_secret } = encapsulateMlKem1024(peer.kem_pub_pem);
        const nonce = crypto.randomBytes(16).toString("hex");
        const ts = Math.floor(Date.now() / 1000);
        const payload = Buffer.from(`KEM_INIT|${this.nodeId}|${ts}|${nonce}|${ciphertext_b64}`, "utf8");
        const sig = signMlDsa87(id.dsaPrivPath, payload);
        const psk = deriveWgPskFromKem(shared_secret, `vardnet:${this.nodeId}:${peer.id}:${nonce}`);
        const pskFp = crypto.createHash("sha256").update(psk).digest("hex").slice(0, 16);
        const packet = Buffer.from(JSON.stringify({ type: "KEM_INIT", sender_id: this.nodeId, ts, nonce, ct: ciphertext_b64, sig }), "utf8");
        this._sock?.send(packet, Number(peer.port || this._port), peer.host);
        results.push({ peer_id: peer.id, status: "SENT", psk_fingerprint: pskFp });
      } catch (err) {
        results.push({ peer_id: peer.id, status: "ERROR", error: String(err.message || err) });
      }
    }
    return { ok: true, self_check: selfCheck, peers: results };
  }

  async stop() {
    if (this._timer) { clearInterval(this._timer); this._timer = null; }
    if (this._sock) {
      await new Promise((resolve) => {
        try { this._sock.close(() => resolve()); } catch { resolve(); }
      });
      this._sock = null;
    }
    this._running = false;
  }

  status() {
    const id = this.identity;
    return {
      enabled: this._enabled,
      running: this._running,
      port: this._port,
      interval_sec: this._intervalSec,
      apply_to_wg_ha: this._applyToWgHa,
      algorithm: "ML-KEM-1024 + ML-DSA-87 + HKDF-SHA512",
      kem_fingerprint: id?.kemFingerprint || null,
      dsa_fingerprint: id?.dsaFingerprint || null,
      last_error: this._lastError,
      peer_stats: [...this._peerStats.values()],
    };
  }
}
