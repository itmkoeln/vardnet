import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { deriveSpokeSsoKey, safeEqual } from "./sso_manager.mjs";

export function signSpeedtestRequest(sharedKey, timestamp, scope) {
  return crypto.createHmac("sha256", String(sharedKey)).update(`${timestamp}.${scope}`).digest("hex");
}

export function verifySpeedtestSignature(sharedKey, timestamp, signature, scope, maxSkewSec = 90) {
  if (!sharedKey) return { ok: false, reason: "Signing key not configured." };
  const tsInt = Number(timestamp);
  if (!Number.isInteger(tsInt)) return { ok: false, reason: "Invalid X-VardNet-Timestamp header." };
  if (Math.abs(Math.floor(Date.now() / 1000) - tsInt) > maxSkewSec) {
    return { ok: false, reason: "Speedtest request timestamp expired." };
  }
  const expected = signSpeedtestRequest(sharedKey, String(tsInt), scope);
  if (!safeEqual(expected, signature)) return { ok: false, reason: "Invalid HMAC-SHA256 speedtest signature." };
  return { ok: true, reason: "ok" };
}

function httpsRequest(urlStr, { method = "GET", headers = {}, bodyChunks = null, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 443,
        path: `${u.pathname}${u.search}`,
        method,
        headers,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      (res) => {
        let bytes = 0;
        let text = "";
        res.on("data", (chunk) => {
          bytes += chunk.length;
          if (text.length < 512) text += chunk.toString("utf8");
        });
        res.on("end", () => resolve({ statusCode: res.statusCode || 0, bytes, text }));
      }
    );
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy(new Error("Speedtest HTTP request timed out"));
    });
    if (bodyChunks) {
      for (const ch of bodyChunks) req.write(ch);
    }
    req.end();
  });
}

export function computeSpeedMetric(downloadMbps, uploadMbps, rttMs = 0) {
  const avg = ((Number(downloadMbps) || 0) + (Number(uploadMbps) || 0)) / 2;
  if (avg <= 0) return 999;
  return Math.max(10, Math.round(10000 / Math.max(1, avg) + (Number(rttMs) || 0) * 2));
}

export class SpeedtestManager {
  constructor({ historyPath, getStateFn, getHaStatusFn, onMetricChangeFn = null, nodeId = "hub-1" }) {
    this.historyPath = String(historyPath);
    this.getStateFn = getStateFn;
    this.getHaStatusFn = getHaStatusFn;
    this.onMetricChangeFn = onMetricChangeFn;
    this.nodeId = nodeId;
    this._runningNow = false;
    this._lastRunTs = 0;
    this._lastMetrics = {};
    this._timer = null;
    fs.mkdirSync(path.dirname(this.historyPath), { recursive: true });
  }

  start() {
    if (this._timer) return;
    this._timer = setInterval(async () => {
      try {
        const snap = this.getStateFn();
        const cfg = snap.speedtest || {};
        if (!cfg.enabled) return;
        const intervalSec = Math.max(60, Number(cfg.interval_minutes || 60) * 60);
        if (Date.now() / 1000 - this._lastRunTs >= intervalSec) {
          const haSt = this.getHaStatusFn();
          if (haSt.is_active !== false) await this.runAll("periodic");
        }
      } catch {
        // ignore transient errors
      }
    }, 15000);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }

  _appendResult(record, retentionLimit = 200) {
    fs.mkdirSync(path.dirname(this.historyPath), { recursive: true });
    let lines = [];
    if (fs.existsSync(this.historyPath)) {
      lines = fs.readFileSync(this.historyPath, "utf8").split(/\r?\n/).filter((l) => l.trim());
    }
    lines.push(JSON.stringify(record));
    const keep = Math.max(20, Math.min(Number(retentionLimit) || 200, 2000));
    if (lines.length > keep) lines = lines.slice(-keep);
    fs.writeFileSync(this.historyPath, `${lines.join("\n")}\n`, "utf8");
  }

  listHistory(limit = 100, targetType = null) {
    if (!fs.existsSync(this.historyPath)) return [];
    const out = [];
    for (const raw of fs.readFileSync(this.historyPath, "utf8").split(/\r?\n/)) {
      const s = raw.trim();
      if (!s) continue;
      try {
        const item = JSON.parse(s);
        if (targetType && item.target_type !== targetType) continue;
        out.push(item);
      } catch {
        // skip corrupt line
      }
    }
    out.reverse();
    return out.slice(0, Math.max(1, Math.min(Number(limit) || 100, 500)));
  }

  latestByTarget() {
    const map = {};
    for (const item of this.listHistory(500)) {
      const k = `${item.target_type}:${item.target_id}`;
      if (!map[k]) map[k] = item;
    }
    return map;
  }

  async measureTarget({ targetType, targetId, targetName, baseUrl, sharedKey, payloadMb = 4, trigger = "manual", retentionLimit = 200 }) {
    const mb = Math.max(1, Math.min(Number(payloadMb) || 4, 32));
    const rec = {
      ts: new Date().toISOString(),
      trigger,
      source_node: this.nodeId,
      target_type: targetType,
      target_id: targetId,
      target_name: targetName,
      target_url: baseUrl,
      payload_mb: mb,
      rtt_ms: null,
      jitter_ms: null,
      download_mbps: null,
      upload_mbps: null,
      ok: false,
      error: null,
    };
    if (!sharedKey) {
      rec.error = "Cluster signing key not configured.";
      this._appendResult(rec, retentionLimit);
      return rec;
    }
    const hdrs = (scope) => {
      const ts = String(Math.floor(Date.now() / 1000));
      return { "X-VardNet-Timestamp": ts, "X-VardNet-Signature": signSpeedtestRequest(sharedKey, ts, scope) };
    };
    try {
      const rtts = [];
      for (let i = 0; i < 5; i++) {
        const t0 = performance.now();
        const r = await httpsRequest(`${baseUrl}/api/internal/speedtest/ping`, { headers: hdrs("ping"), timeoutMs: 5000 });
        const dt = performance.now() - t0;
        if (r.statusCode !== 200) throw new Error(`Ping HTTP ${r.statusCode}`);
        rtts.push(dt);
      }
      const mean = rtts.reduce((a, b) => a + b, 0) / rtts.length;
      const variance = rtts.reduce((a, b) => a + (b - mean) ** 2, 0) / rtts.length;
      rec.rtt_ms = Math.round(mean * 100) / 100;
      rec.jitter_ms = Math.round(Math.sqrt(variance) * 100) / 100;

      const tDl = performance.now();
      const dl = await httpsRequest(`${baseUrl}/api/internal/speedtest/download?size_mb=${mb}`, { headers: hdrs(`download:${mb}`) });
      if (dl.statusCode !== 200) throw new Error(`Download HTTP ${dl.statusCode}`);
      const dlSec = Math.max(0.001, (performance.now() - tDl) / 1000);
      rec.download_mbps = Math.round(((dl.bytes * 8) / dlSec / 1e6) * 100) / 100;

      const totalBytes = mb * 1024 * 1024;
      const chunk64k = Buffer.alloc(65536, 0x5a);
      const chunks = Array.from({ length: mb * 16 }, () => chunk64k);
      const tUl = performance.now();
      const ul = await httpsRequest(`${baseUrl}/api/internal/speedtest/upload`, {
        method: "POST",
        headers: { ...hdrs("upload"), "Content-Type": "application/octet-stream", "Content-Length": String(totalBytes) },
        bodyChunks: chunks,
      });
      if (ul.statusCode !== 200) throw new Error(`Upload HTTP ${ul.statusCode}`);
      const ulSec = Math.max(0.001, (performance.now() - tUl) / 1000);
      rec.upload_mbps = Math.round(((totalBytes * 8) / ulSec / 1e6) * 100) / 100;
      rec.computed_metric = computeSpeedMetric(rec.download_mbps, rec.upload_mbps, rec.rtt_ms);
      rec.ok = true;
    } catch (err) {
      rec.error = String(err?.message || err);
    }
    this._appendResult(rec, retentionLimit);
    if (rec.ok) {
      const mKey = `${targetType}:${targetId}`;
      const prev = this._lastMetrics[mKey] || null;
      this._lastMetrics[mKey] = {
        metric: rec.computed_metric,
        download_mbps: rec.download_mbps,
        upload_mbps: rec.upload_mbps,
        rtt_ms: rec.rtt_ms,
      };
      if (!prev || prev.metric !== rec.computed_metric) {
        this.onMetricChangeFn?.({
          target_type: targetType,
          target_id: targetId,
          target_name: targetName,
          trigger,
          prev_metric: prev ? prev.metric : null,
          new_metric: rec.computed_metric,
          prev_download_mbps: prev ? prev.download_mbps : null,
          download_mbps: rec.download_mbps,
          prev_upload_mbps: prev ? prev.upload_mbps : null,
          upload_mbps: rec.upload_mbps,
          prev_rtt_ms: prev ? prev.rtt_ms : null,
          rtt_ms: rec.rtt_ms,
        });
      }
    }
    return rec;
  }

  async runAll(trigger = "manual") {
    if (this._runningNow) return [];
    this._runningNow = true;
    const results = [];
    try {
      const snap = this.getStateFn();
      const haSt = this.getHaStatusFn();
      const cfg = snap.speedtest || {};
      const payloadMb = Number(cfg.payload_mb || 4);
      const retentionLimit = Number(cfg.retention_limit || 200);
      const signingKey = (snap.sso || {}).signing_key || "";

      if (cfg.test_hub_to_hub !== false) {
        for (const peer of haSt.peers || []) {
          if (!peer.wg_ip_v4) continue;
          results.push(
            await this.measureTarget({
              targetType: "hub",
              targetId: String(peer.node_id),
              targetName: String(peer.node_id),
              baseUrl: `https://${peer.wg_ip_v4}:8443`,
              sharedKey: signingKey,
              payloadMb,
              trigger,
              retentionLimit,
            })
          );
        }
      }
      if (cfg.test_hub_to_spoke !== false) {
        for (const sp of snap.spokes || []) {
          if (!sp.enabled || !sp.tunnel_ip_v4) continue;
          const spokeKey = signingKey ? deriveSpokeSsoKey(signingKey, sp.id) : "";
          results.push(
            await this.measureTarget({
              targetType: "spoke",
              targetId: sp.id,
              targetName: sp.name,
              baseUrl: `https://${sp.tunnel_ip_v4}:8444`,
              sharedKey: spokeKey,
              payloadMb,
              trigger,
              retentionLimit,
            })
          );
        }
      }
      this._lastRunTs = Date.now() / 1000;
    } finally {
      this._runningNow = false;
    }
    return results;
  }

  statusSummary() {
    const snap = this.getStateFn();
    return {
      config: snap.speedtest || {},
      running: this._runningNow,
      last_run_ts: this._lastRunTs,
      latest: Object.values(this.latestByTarget()),
      history: this.listHistory(60),
    };
  }
}
