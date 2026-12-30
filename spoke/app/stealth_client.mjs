import crypto from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";
import tls from "node:tls";

export const MAX_CLIENT_RECV_BUF = 256 * 1024;
export const STEALTH_MAGIC = Buffer.from("VN-STEALTH1\n", "ascii");
export const STEALTH_ACK = Buffer.from("VN-OK\n", "ascii");
export const PQC_TLS_CURVES = "MLKEM1024:X25519MLKEM768:X25519";

function deriveKey(secret) {
  return crypto.createHash("sha256").update(String(secret || "")).digest();
}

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

export function buildClientStealthPreamble(secret, nowSec = Math.floor(Date.now() / 1000)) {
  const keyBuf = Buffer.isBuffer(secret) ? secret : deriveKey(secret);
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

function sanitizeMode(mode) {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "xor-tcp" || m === "tcp-obfs") return "xor-tcp";
  return "tls13-stealth";
}

function normalizeFingerprint(fp) {
  return String(fp || "").trim().toUpperCase().replace(/[^0-9A-F]/g, "");
}

export class SpokeTlsStealthClient {
  constructor({ reconnectBaseMs = 1000, reconnectMaxMs = 30000 } = {}) {
    this.enabled = false;
    this.mode = "tls13-stealth";
    this.remoteHost = "";
    this.remotePort = 8449;
    this.localUdpPort = 51821;
    this.sni = "";
    this.secret = "";
    this.allowInsecure = true; // Self-signed Hub certs by default unless CA/pin configured
    this.certFingerprint = "";
    this.reconnectBaseMs = reconnectBaseMs;
    this.reconnectMaxMs = reconnectMaxMs;

    this.running = false;
    this.connected = false;
    this.negotiatedProtocol = "";
    this.negotiatedCipher = "";
    this.txPackets = 0;
    this.rxPackets = 0;
    this.txBytes = 0;
    this.rxBytes = 0;
    this.reconnectCount = 0;
    this.lastError = null;
    this.lastConnectedAt = null;

    this._udp = null;
    this._sock = null;
    this._lastWgPeer = null;
    this._reconnectTimer = null;
    this._backoffMs = reconnectBaseMs;
    this._txSeq = 0;
    this._stopping = false;
  }

  async apply({
    enabled = null,
    mode = null,
    remote_host = null,
    remote_port = null,
    local_udp_port = null,
    sni = null,
    secret = null,
    allow_insecure = null,
    cert_fingerprint = null,
  } = {}) {
    if (enabled !== null && enabled !== undefined) this.enabled = Boolean(enabled);
    if (mode !== null && mode !== undefined) this.mode = sanitizeMode(mode);
    if (remote_host !== null && remote_host !== undefined) this.remoteHost = String(remote_host).trim();
    if (remote_port !== null && remote_port !== undefined) this.remotePort = Number(remote_port) || 8449;
    if (local_udp_port !== null && local_udp_port !== undefined) this.localUdpPort = Number(local_udp_port);
    if (sni !== null && sni !== undefined) this.sni = String(sni).trim();
    if (secret !== null && secret !== undefined && String(secret).trim() !== "") this.secret = String(secret);
    if (allow_insecure !== null && allow_insecure !== undefined) this.allowInsecure = Boolean(allow_insecure);
    if (cert_fingerprint !== null && cert_fingerprint !== undefined) this.certFingerprint = normalizeFingerprint(cert_fingerprint);

    await this.stop();
    if (!this.enabled || !this.remoteHost) {
      return this.status();
    }

    this._stopping = false;
    this._backoffMs = this.reconnectBaseMs;
    await this._bindLocalUdp();
    this.running = true;
    this._connectUpstream();
    return this.status();
  }

  async _bindLocalUdp() {
    const udp = dgram.createSocket("udp4");
    await new Promise((resolve, reject) => {
      udp.once("error", reject);
      udp.bind(this.localUdpPort, "127.0.0.1", () => {
        udp.removeListener("error", reject);
        resolve();
      });
    });
    this.localUdpPort = udp.address().port;
    const keyBuf = deriveKey(this.secret);

    udp.on("message", (msg, rinfo) => {
      this._lastWgPeer = rinfo;
      if (!this.connected || !this._sock || this._sock.destroyed) return;
      const seq = this._txSeq++;
      const payload = this.mode === "xor-tcp" ? xorMask(msg, keyBuf, seq) : msg;
      const hdr = Buffer.alloc(6);
      hdr.writeUInt32BE(seq, 0);
      hdr.writeUInt16BE(payload.length, 4);
      this._sock.write(Buffer.concat([hdr, payload]));
      this.txPackets += 1;
      this.txBytes += msg.length;
    });

    udp.on("error", (err) => {
      this.lastError = `UDP bridge error: ${err.message}`;
    });

    this._udp = udp;
  }

  _scheduleReconnect() {
    if (this._stopping || !this.enabled || this._reconnectTimer) return;
    const delay = this._backoffMs;
    this._backoffMs = Math.min(this._backoffMs * 2, this.reconnectMaxMs);
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this._stopping || !this.enabled) return;
      this.reconnectCount += 1;
      this._connectUpstream();
    }, delay);
  }

  _connectUpstream() {
    if (this._stopping || !this.enabled) return;
    const keyBuf = deriveKey(this.secret);
    let recvBuf = Buffer.alloc(0);
    let acked = this.mode === "xor-tcp";

    const attachSocketHandlers = (sock) => {
      this._sock = sock;
      try { sock.setNoDelay(true); } catch { /* ignore */ }
      try { sock.setKeepAlive(true, 15000); } catch { /* ignore */ }

      sock.on("data", (chunk) => {
        if (recvBuf.length + chunk.length > MAX_CLIENT_RECV_BUF) {
          this.lastError = "Receive buffer overflow";
          sock.destroy();
          return;
        }
        recvBuf = Buffer.concat([recvBuf, chunk]);

        if (!acked) {
          if (recvBuf.length < STEALTH_ACK.length) return;
          if (!recvBuf.subarray(0, STEALTH_ACK.length).equals(STEALTH_ACK)) {
            this.lastError = "Stealth authentication rejected by Hub (decoy or bad key)";
            sock.destroy();
            return;
          }
          recvBuf = recvBuf.subarray(STEALTH_ACK.length);
          acked = true;
          this.connected = true;
          this._backoffMs = this.reconnectBaseMs;
          this.lastError = null;
          this.lastConnectedAt = new Date().toISOString();
        }

        while (recvBuf.length >= 6) {
          const seq = recvBuf.readUInt32BE(0);
          const len = recvBuf.readUInt16BE(4);
          if (len > 65507) { sock.destroy(); return; }
          if (recvBuf.length < 6 + len) break;
          const frame = recvBuf.subarray(6, 6 + len);
          recvBuf = recvBuf.subarray(6 + len);
          const plain = this.mode === "xor-tcp" ? xorMask(frame, keyBuf, seq) : frame;
          if (this._udp && this._lastWgPeer) {
            this._udp.send(plain, this._lastWgPeer.port, this._lastWgPeer.address);
          }
          this.rxPackets += 1;
          this.rxBytes += plain.length;
        }
      });

      const onDown = (err) => {
        if (err) this.lastError = err.message || String(err);
        const wasSame = this._sock === sock;
        if (wasSame) {
          this._sock = null;
          this.connected = false;
        }
        this._scheduleReconnect();
      };

      sock.on("error", onDown);
      sock.on("close", () => onDown(null));
    };

    if (this.mode === "tls13-stealth") {
      const servername = this.sni || (net.isIP(this.remoteHost) ? undefined : this.remoteHost);
      const makeTls = (curves) =>
        tls.connect(
          {
            host: this.remoteHost,
            port: this.remotePort,
            servername,
            minVersion: "TLSv1.3",
            maxVersion: "TLSv1.3",
            ecdhCurve: curves,
            ALPNProtocols: ["h2", "http/1.1"],
            rejectUnauthorized: !this.allowInsecure,
          },
          () => {
            if (this.certFingerprint) {
              const peer = sock.getPeerCertificate(false);
              const got = normalizeFingerprint(peer?.fingerprint256 || "");
              const expBuf = Buffer.from(this.certFingerprint, "utf8");
              const gotBuf = Buffer.from(got, "utf8");
              if (expBuf.length !== gotBuf.length || !crypto.timingSafeEqual(expBuf, gotBuf)) {
                this.lastError = "Hub TLS certificate SHA-256 fingerprint mismatch";
                sock.destroy();
                return;
              }
            }
            this.negotiatedProtocol = sock.getProtocol() || "TLSv1.3";
            this.negotiatedCipher = sock.getCipher()?.name || "";
            sock.write(buildClientStealthPreamble(keyBuf));
          }
        );

      let sock;
      try {
        sock = makeTls(PQC_TLS_CURVES);
      } catch {
        sock = makeTls("X25519:P-256");
      }
      attachSocketHandlers(sock);
    } else {
      const sock = net.connect({ host: this.remoteHost, port: this.remotePort }, () => {
        this.connected = true;
        this.negotiatedProtocol = "tcp-xor";
        this.negotiatedCipher = "sha256-stream-xor";
        this._backoffMs = this.reconnectBaseMs;
        this.lastError = null;
        this.lastConnectedAt = new Date().toISOString();
      });
      attachSocketHandlers(sock);
    }
  }

  async stop() {
    this._stopping = true;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this._sock) {
      try { this._sock.destroy(); } catch { /* ignore */ }
      this._sock = null;
    }
    if (this._udp) {
      await new Promise((resolve) => {
        try { this._udp.close(() => resolve()); } catch { resolve(); }
      });
      this._udp = null;
    }
    this.running = false;
    this.connected = false;
  }

  status() {
    return {
      enabled: this.enabled,
      running: this.running,
      connected: this.connected,
      mode: this.mode,
      local_udp_port: this.localUdpPort,
      remote_host: this.remoteHost,
      remote_port: this.remotePort,
      sni: this.sni,
      allow_insecure: this.allowInsecure,
      cert_fingerprint_set: Boolean(this.certFingerprint),
      negotiated_protocol: this.negotiatedProtocol,
      negotiated_cipher: this.negotiatedCipher,
      tx_packets: this.txPackets,
      rx_packets: this.rxPackets,
      tx_bytes: this.txBytes,
      rx_bytes: this.rxBytes,
      reconnect_count: this.reconnectCount,
      last_error: this.lastError,
      last_connected_at: this.lastConnectedAt,
    };
  }
}
