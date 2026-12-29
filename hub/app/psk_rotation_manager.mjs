import fs from "node:fs";
import path from "node:path";

export function defaultPskRotationConfig() {
  return {
    enabled: false,
    interval_hours: 24,
    push_live_to_spokes: true,
    rotate_on_push_failure: false, // Safety guard: never lock out offline Spokes by default
    last_run_at: null,
    next_run_at: null,
    total_rotations: 0,
    last_results: [],
  };
}

/**
 * Automatic Post-Quantum WireGuard PSK Rotation Engine (Rosenpass-Style).
 * Periodically generates fresh 256-bit cryptographic PSKs per enabled Spoke,
 * pushes them live over wg0 with deferred apply (zero-downtime), and commits
 * the rotation on the Hub only when push succeeds (unless rotate_on_push_failure=true).
 */
export class PskRotationManager {
  constructor({
    storePath,
    getStateFn,
    rotateSpokeFn,
    pushSpokeBundleFn,
    renderSpokeBundleFn,
    generatePskFn,
    syncWireguardFn,
    canRunFn = () => true,
    onRotatedFn = null,
  }) {
    this.storePath = String(storePath);
    this.getStateFn = getStateFn;
    this.rotateSpokeFn = rotateSpokeFn;
    this.pushSpokeBundleFn = pushSpokeBundleFn;
    this.renderSpokeBundleFn = renderSpokeBundleFn;
    this.generatePskFn = generatePskFn;
    this.syncWireguardFn = syncWireguardFn;
    this.canRunFn = canRunFn;
    this.onRotatedFn = onRotatedFn;
    this._timer = null;
    this._running = false;
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    this._meta = this._loadMeta();
  }

  _loadMeta() {
    if (fs.existsSync(this.storePath)) {
      try {
        return JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      } catch {
        // ignore corrupt meta
      }
    }
    return { last_run_at: null, next_run_at: null, total_rotations: 0, last_results: [] };
  }

  _saveMeta() {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    fs.writeFileSync(this.storePath, JSON.stringify(this._meta, null, 2), { encoding: "utf8", mode: 0o600 });
  }

  getConfig() {
    const snap = this.getStateFn();
    return { ...defaultPskRotationConfig(), ...(snap?.psk_rotation || {}) };
  }

  getStatus() {
    const cfg = this.getConfig();
    return {
      ...cfg,
      last_run_at: this._meta.last_run_at || cfg.last_run_at,
      next_run_at: this._meta.next_run_at || cfg.next_run_at,
      total_rotations: Number(this._meta.total_rotations || cfg.total_rotations || 0),
      last_results: this._meta.last_results || cfg.last_results || [],
      running_now: this._running,
    };
  }

  isDue(nowMs = Date.now()) {
    const cfg = this.getConfig();
    if (!cfg.enabled) return false;
    const intervalMs = Math.max(1, Number(cfg.interval_hours || 24)) * 3600 * 1000;
    const last = this._meta.last_run_at ? Date.parse(this._meta.last_run_at) : 0;
    if (!last || Number.isNaN(last)) return true;
    return nowMs - last >= intervalMs;
  }

  async runCycle({ forceAll = false, actor = "pqc-psk-rotator" } = {}) {
    if (this._running) return { ok: false, error: "Rotation cycle already in progress.", ...this.getStatus() };
    this._running = true;
    const cfg = this.getConfig();
    const intervalMs = Math.max(1, Number(cfg.interval_hours || 24)) * 3600 * 1000;
    const nowMs = Date.now();
    const results = [];
    let rotatedCount = 0;

    try {
      const snap = this.getStateFn();
      const spokes = (snap.spokes || []).filter((s) => s.enabled);

      for (const sp of spokes) {
        const lastRotMs = Date.parse(sp.keys_rotated_at || sp.created_at || "") || 0;
        const ageMs = nowMs - lastRotMs;
        if (!forceAll && ageMs < intervalMs) {
          results.push({ spoke_id: sp.id, spoke_name: sp.name, status: "FRESH", rotated: false, detail: `Age ${(ageMs / 3600000).toFixed(1)}h < ${cfg.interval_hours}h` });
          continue;
        }

        const newPsk = this.generatePskFn();
        let pushResult = null;
        if (cfg.push_live_to_spokes) {
          // Prepare temporary snapshot with new PSK for zero-downtime deferred apply on Spoke
          const previewSnap = JSON.parse(JSON.stringify(this.getStateFn()));
          const target = previewSnap.spokes.find((x) => x.id === sp.id);
          if (target) target.preshared_key = newPsk;
          const bundle = this.renderSpokeBundleFn(previewSnap, sp.id);
          pushResult = await this.pushSpokeBundleFn(sp.id, bundle, 500);
          if (!pushResult?.ok && !cfg.rotate_on_push_failure) {
            results.push({
              spoke_id: sp.id,
              spoke_name: sp.name,
              status: "SKIPPED_OFFLINE",
              rotated: false,
              detail: `Live push failed (${pushResult?.error || "unreachable"}) — skipped to prevent lockout`,
            });
            continue;
          }
        }

        this.rotateSpokeFn(sp.id, { rotatePsk: true, rotateKeypair: false, newPsk });
        rotatedCount++;
        results.push({
          spoke_id: sp.id,
          spoke_name: sp.name,
          status: pushResult ? (pushResult.ok ? "ROTATED_LIVE" : "ROTATED_FORCED") : "ROTATED_LOCAL",
          rotated: true,
          detail: pushResult ? (pushResult.ok ? "256-bit PSK pushed live (500ms zero-downtime)" : `Forced without push: ${pushResult.error}`) : "256-bit PSK rotated locally",
        });
      }

      if (rotatedCount > 0) {
        this.syncWireguardFn();
      }

      const ranAt = new Date(nowMs).toISOString();
      const nextAt = new Date(nowMs + intervalMs).toISOString();
      this._meta = {
        last_run_at: ranAt,
        next_run_at: nextAt,
        total_rotations: Number(this._meta.total_rotations || 0) + rotatedCount,
        last_results: results,
      };
      this._saveMeta();

      if (rotatedCount > 0) {
        this.onRotatedFn?.({ actor, rotated_count: rotatedCount, total_spokes: spokes.length, results });
      }
      return { ok: true, rotated_count: rotatedCount, results, ...this.getStatus() };
    } finally {
      this._running = false;
    }
  }

  start() {
    if (this._timer) return;
    this._timer = setInterval(() => {
      if (this.canRunFn() && this.isDue()) {
        this.runCycle({ forceAll: false, actor: "pqc-psk-rotator" }).catch(() => {});
      }
    }, 5 * 60 * 1000);
    this._timer.unref?.();
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}
