import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";

function xorMask(buf, keyBuf, seq) {
  const out = Buffer.allocUnsafe(buf.length);
  let offset = 0;
  let blockIdx = 0;
  while (offset < buf.length) {
    const h = crypto.createHash("sha256").update(keyBuf).update(`${seq}:${blockIdx++}`).digest();
    const n = Math.min(32, buf.length - offset);
    for (let i = 0; i < n; i++) out[offset + i] = buf[offset + i] ^ h[i];
    offset += n;
  }
  return out;
}

export const MAX_RELAY_CLIENTS = 128;
export const MAX_RELAY_RECV_BUF = 256 * 1024;
export const RELAY_IDLE_TIMEOUT_MS = 60000;
export const STEALTH_AUTH_TIMEOUT_MS = 5000;
export const STEALTH_REPLAY_WINDOW_SEC = 120;
export const STEALTH_MAGIC = Buffer.from("VN-STEALTH1\n", "ascii"); // 12 bytes
export const STEALTH_PREAMBLE_LEN = 12 + 8 + 16 + 32; // 68 bytes
export const STEALTH_ACK = Buffer.from("VN-OK\n", "ascii");
export const PQC_TLS_CURVES = "MLKEM1024:X25519MLKEM768:X25519";

export function deriveRelayKey(secret) {
  return crypto.createHash("sha256").update(String(secret || "")).digest();
}

export function buildStealthPreamble(secret, nowSec = Math.floor(Date.now() / 1000)) {
  const keyBuf = Buffer.isBuffer(secret) ? secret : deriveRelayKey(secret);
  const tsBuf = Buffer.alloc(8);
  tsBuf.writeBigUInt64BE(BigInt(nowSec), 0);
  const nonce = crypto.randomBytes(16);
  const mac = crypto
    .createHmac("sha256", keyBuf)
    .update(STEALTH_MAGIC)
    .update(tsBuf)
    .update(nonce)
    .digest();
  return Buffer.concat([STEALTH_MAGIC, tsBuf, nonce, mac]);
}

export function verifyStealthPreamble(buf, keyBuf, nowSec = Math.floor(Date.now() / 1000)) {
  if (!Buffer.isBuffer(buf) || buf.length < STEALTH_PREAMBLE_LEN) {
    return { ok: false, reason: "incomplete" };
  }
  const magic = buf.subarray(0, 12);
  if (!crypto.timingSafeEqual(magic, STEALTH_MAGIC)) {
    return { ok: false, reason: "magic_mismatch" };
  }
  const tsBuf = buf.subarray(12, 20);
  const nonce = buf.subarray(20, 36);
  const mac = buf.subarray(36, 68);
  const ts = Number(tsBuf.readBigUInt64BE(0));
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > STEALTH_REPLAY_WINDOW_SEC) {
    return { ok: false, reason: "timestamp_out_of_window" };
  }
  const expected = crypto
    .createHmac("sha256", keyBuf)
    .update(STEALTH_MAGIC)
    .update(tsBuf)
    .update(nonce)
    .digest();
  if (!crypto.timingSafeEqual(mac, expected)) {
    return { ok: false, reason: "hmac_invalid" };
  }
  return { ok: true, ts };
}

export function renderDecoyHttpResponse(decoyHost = "status.vardnet.local") {
  const safeHost = String(decoyHost || "status.vardnet.local").replace(/[^a-zA-Z0-9._-]/g, "");
  const body = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${safeHost} — Service Status</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:2rem 2.5rem;max-width:420px;box-shadow:0 12px 32px rgba(0,0,0,.35)}h1{margin:0 0 .5rem;font-size:1.15rem}p{margin:0;color:#94a3b8;font-size:.9rem}.ok{color:#34d399;font-weight:600}</style>
</head>
<body><div class="card"><h1>${safeHost}</h1><p>Edge Gateway Status: <span class="ok">Operational</span></p></div></body>
</html>`;
  const headers = [
    "HTTP/1.1 200 OK",
    "Server: nginx",
    `Date: ${new Date().toUTCString()}`,
    "Content-Type: text/html; charset=utf-8",
    `Content-Length: ${Buffer.byteLength(body, "utf8")}`,
    "Connection: close",
    "Cache-Control: no-store",
    "",
    "",
  ].join("\r\n");
  return Buffer.from(headers + body, "utf8");
}

function sanitizeMode(mode) {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "xor-tcp" || m === "tcp-obfs") return "xor-tcp";
  return "tls13-stealth";
}

export class HubTCPObfuscationServer {
  constructor() {
    this.enabled = String(process.env.WG_TCP_OBFS_ENABLED || "false").toLowerCase() === "true";
    this.port = Number(process.env.WG_TCP_OBFS_PORT || "8449");
    this.mode = sanitizeMode(process.env.WG_TCP_OBFS_MODE || "tls13-stealth");
    this.decoyHost = String(process.env.WG_TCP_OBFS_DECOY_HOST || "status.vardnet.local").trim() || "status.vardnet.local";
    this.certPath = process.env.WG_TCP_OBFS_CERT || "/data/certs/server.crt";
    this.keyPath = process.env.WG_TCP_OBFS_KEY_FILE || "/data/certs/server.key";
    this.secret = (process.env.WG_TCP_OBFS_KEY || "").trim() || crypto.randomBytes(32).toString("hex");
    this.running = false;
    this.activeMode = this.mode;
    this.activeCurves = PQC_TLS_CURVES;
    this.activeClients = 0;
    this.decoyResponses = 0;
    this.authenticatedSessions = 0;
    this._server = null;
    this._sockets = new Set();
  }

  _hasCertFiles(certPath, keyPath) {
    try {
      return fs.existsSync(certPath) && fs.existsSync(keyPath);
    } catch {
      return false;
    }
  }

  _attachXorHandler(sock, keyBuf, wgPort) {
    const udp = dgram.createSocket("udp4");
    let recvBuf = Buffer.alloc(0);
    let txSeq = 0;

    udp.on("message", (msg) => {
      const masked = xorMask(msg, keyBuf, txSeq);
      const hdr = Buffer.alloc(6);
      hdr.writeUInt32BE(txSeq++, 0);
      hdr.writeUInt16BE(masked.length, 4);
      if (!sock.destroyed) sock.write(Buffer.concat([hdr, masked]));
    });

    sock.on("data", (chunk) => {
      if (recvBuf.length + chunk.length > MAX_RELAY_RECV_BUF) {
        sock.destroy();
        return;
      }
      recvBuf = Buffer.concat([recvBuf, chunk]);
      while (recvBuf.length >= 6) {
        const seq = recvBuf.readUInt32BE(0);
        const len = recvBuf.readUInt16BE(4);
        if (len > 65507) { sock.destroy(); return; }
        if (recvBuf.length < 6 + len) break;
        const frame = recvBuf.subarray(6, 6 + len);
        recvBuf = recvBuf.subarray(6 + len);
        const plain = xorMask(frame, keyBuf, seq);
        udp.send(plain, wgPort, "127.0.0.1");
      }
    });

    return udp;
  }

  _attachTlsStealthHandler(sock, keyBuf, wgPort) {
    let authenticated = false;
    let udp = null;
    let recvBuf = Buffer.alloc(0);
    let txSeq = 0;

    const serveDecoyAndClose = () => {
      this.decoyResponses += 1;
      try {
        if (!sock.destroyed && sock.writable) {
          sock.end(renderDecoyHttpResponse(this.decoyHost));
        } else {
          sock.destroy();
        }
      } catch {
        try { sock.destroy(); } catch { /* ignore */ }
      }
    };

    const authTimer = setTimeout(() => {
      if (!authenticated && !sock.destroyed) {
        serveDecoyAndClose();
      }
    }, STEALTH_AUTH_TIMEOUT_MS);

    const startUdpBridge = () => {
      udp = dgram.createSocket("udp4");
      udp.on("message", (msg) => {
        const hdr = Buffer.alloc(6);
        hdr.writeUInt32BE(txSeq++, 0);
        hdr.writeUInt16BE(msg.length, 4);
        if (!sock.destroyed) sock.write(Buffer.concat([hdr, msg]));
      });
    };

    const drainFrames = () => {
      while (recvBuf.length >= 6) {
        const len = recvBuf.readUInt16BE(4);
        if (len > 65507) { sock.destroy(); return; }
        if (recvBuf.length < 6 + len) break;
        const payload = recvBuf.subarray(6, 6 + len);
        recvBuf = recvBuf.subarray(6 + len);
        if (udp) udp.send(payload, wgPort, "127.0.0.1");
      }
    };

    sock.on("data", (chunk) => {
      if (recvBuf.length + chunk.length > MAX_RELAY_RECV_BUF) {
        sock.destroy();
        return;
      }
      recvBuf = Buffer.concat([recvBuf, chunk]);

      if (!authenticated) {
        // Fast-path: if incoming prefix clearly cannot match STEALTH_MAGIC (e.g. "GET / HTTP/1.1"),
        // immediately serve a realistic decoy HTTP/1.1 200 OK response to defeat active DPI probing.
        const cmpLen = Math.min(recvBuf.length, STEALTH_MAGIC.length);
        if (!recvBuf.subarray(0, cmpLen).equals(STEALTH_MAGIC.subarray(0, cmpLen))) {
          clearTimeout(authTimer);
          serveDecoyAndClose();
          return;
        }
        if (recvBuf.length < STEALTH_PREAMBLE_LEN) return;

        clearTimeout(authTimer);
        const check = verifyStealthPreamble(recvBuf.subarray(0, STEALTH_PREAMBLE_LEN), keyBuf);
        if (!check.ok) {
          serveDecoyAndClose();
          return;
        }
        authenticated = true;
        this.authenticatedSessions += 1;
        recvBuf = recvBuf.subarray(STEALTH_PREAMBLE_LEN);
        startUdpBridge();
        if (!sock.destroyed) sock.write(STEALTH_ACK);
      }

      drainFrames();
    });

    return () => {
      clearTimeout(authTimer);
      try { if (udp) udp.close(); } catch { /* ignore */ }
    };
  }

  async apply({
    enabled = null,
    port = null,
    secret = null,
    mode = null,
    decoy_host = null,
    wgPort = 51820,
    certPath = null,
    keyPath = null,
    certPem = null,
    keyPem = null,
    host = "::",
  } = {}) {
    if (enabled !== null && enabled !== undefined) this.enabled = Boolean(enabled);
    if (port !== null && port !== undefined) this.port = Number(port);
    if (secret) this.secret = String(secret);
    if (mode !== null && mode !== undefined) this.mode = sanitizeMode(mode);
    if (decoy_host !== null && decoy_host !== undefined) {
      const cleaned = String(decoy_host).trim().replace(/[^a-zA-Z0-9._-]/g, "");
      if (cleaned) this.decoyHost = cleaned;
    }
    if (certPath) this.certPath = certPath;
    if (keyPath) this.keyPath = keyPath;

    await this.stop();
    if (!this.enabled) return this.status();

    const keyBuf = deriveRelayKey(this.secret);
    const useTls = this.mode === "tls13-stealth" && (Boolean(certPem && keyPem) || this._hasCertFiles(this.certPath, this.keyPath));
    this.activeMode = useTls ? "tls13-stealth" : "xor-tcp";

    await new Promise((resolve, reject) => {
      let srv;
      const onConn = (sock) => {
        if (this._sockets.size >= MAX_RELAY_CLIENTS) {
          sock.destroy();
          return;
        }
        this._sockets.add(sock);
        this.activeClients = this._sockets.size;
        try { sock.setNoDelay(true); } catch { /* ignore */ }
        sock.setTimeout(RELAY_IDLE_TIMEOUT_MS, () => sock.destroy());

        let cleanupInner = () => {};
        if (useTls) {
          cleanupInner = this._attachTlsStealthHandler(sock, keyBuf, wgPort);
        } else {
          const udp = this._attachXorHandler(sock, keyBuf, wgPort);
          cleanupInner = () => { try { udp.close(); } catch { /* ignore */ } };
        }

        const cleanup = () => {
          this._sockets.delete(sock);
          this.activeClients = this._sockets.size;
          cleanupInner();
        };
        sock.on("close", cleanup);
        sock.on("error", cleanup);
      };

      if (useTls) {
        const cert = certPem || fs.readFileSync(this.certPath);
        const key = keyPem || fs.readFileSync(this.keyPath);
        const tryCreateTls = (curves) => {
          this.activeCurves = curves;
          return tls.createServer(
            {
              cert,
              key,
              minVersion: "TLSv1.3",
              maxVersion: "TLSv1.3",
              ecdhCurve: curves,
              ALPNProtocols: ["h2", "http/1.1"],
            },
            onConn
          );
        };
        try {
          srv = tryCreateTls(PQC_TLS_CURVES);
        } catch {
          srv = tryCreateTls("X25519:P-256");
        }
        srv.on("tlsClientError", () => { /* ignore malformed TLS probes */ });
      } else {
        srv = net.createServer(onConn);
      }

      srv.on("error", reject);
      srv.listen(this.port, host, () => {
        this._server = srv;
        this.running = true;
        resolve();
      });
    });

    return this.status();
  }

  async stop() {
    for (const s of this._sockets) {
      try { s.destroy(); } catch { /* ignore */ }
    }
    this._sockets.clear();
    this.activeClients = 0;
    if (this._server) {
      await new Promise((resolve) => this._server.close(() => resolve()));
      this._server = null;
    }
    this.running = false;
  }

  status() {
    return {
      enabled: this.enabled,
      running: this.running,
      port: this.port,
      mode: this.mode,
      active_mode: this.activeMode,
      protocol: this.activeMode === "tls13-stealth" ? "tls13-mlkem-stealth" : "tcp-obfs",
      pqc_tls_curves: this.activeMode === "tls13-stealth" ? this.activeCurves : null,
      decoy_host: this.decoyHost,
      cert_available: this._hasCertFiles(this.certPath, this.keyPath),
      active_clients: this.activeClients,
      authenticated_sessions: this.authenticatedSessions,
      decoy_responses: this.decoyResponses,
    };
  }
}
