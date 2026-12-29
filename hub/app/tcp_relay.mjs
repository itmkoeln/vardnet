import crypto from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";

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

export class HubTCPObfuscationServer {
  constructor() {
    this.enabled = String(process.env.WG_TCP_OBFS_ENABLED || "false").toLowerCase() === "true";
    this.port = Number(process.env.WG_TCP_OBFS_PORT || "8449");
    this.secret = (process.env.WG_TCP_OBFS_KEY || "").trim() || crypto.randomBytes(32).toString("hex");
    this.running = false;
    this.activeClients = 0;
    this._server = null;
    this._sockets = new Set();
  }

  async apply({ enabled = null, port = null, secret = null, wgPort = 51820 } = {}) {
    if (enabled !== null && enabled !== undefined) this.enabled = Boolean(enabled);
    if (port !== null && port !== undefined) this.port = Number(port);
    if (secret) this.secret = String(secret);
    await this.stop();
    if (!this.enabled) return this.status();

    const keyBuf = crypto.createHash("sha256").update(this.secret).digest();
    await new Promise((resolve, reject) => {
      const srv = net.createServer((sock) => {
        if (this._sockets.size >= MAX_RELAY_CLIENTS) {
          sock.destroy();
          return;
        }
        this._sockets.add(sock);
        this.activeClients = this._sockets.size;
        sock.setTimeout(RELAY_IDLE_TIMEOUT_MS, () => sock.destroy());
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

        const cleanup = () => {
          this._sockets.delete(sock);
          this.activeClients = this._sockets.size;
          try { udp.close(); } catch { /* ignore */ }
        };
        sock.on("close", cleanup);
        sock.on("error", cleanup);
      });
      srv.on("error", reject);
      srv.listen(this.port, "::", () => {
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
      protocol: "tcp-obfs",
      active_clients: this.activeClients,
    };
  }
}
