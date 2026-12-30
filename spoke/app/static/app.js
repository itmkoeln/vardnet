function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "VardNet", ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401) {
    document.getElementById("app-view").classList.add("hidden");
    document.getElementById("login-view").classList.remove("hidden");
    throw new Error("AUTH REQUIRED");
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

document.addEventListener("click", (ev) => {
  const el = ev.target?.closest?.("[data-action]");
  if (!el) return;
  const act = el.dataset.action;
  const a0 = el.dataset.a0;
  const a1 = el.dataset.a1;
  const handlers = {
    switchHub: () => switchHub(Number(a0)),
    delSpOvpn: () => delSpOvpn(a0),
    delSpSe: () => delSpSe(a0),
    toggleSpDl: () => toggleSpDl(a0, a1 === "true"),
    delSpDl: () => delSpDl(a0),
    spTestLan: () => spTestLan(a0),
    spLabelLan: () => spLabelLan(a0, a1 || ""),
    spDelLan: () => spDelLan(a0),
  };
  if (handlers[act]) handlers[act]();
});

async function refresh() {
  const st = await api("/api/status");
  document.getElementById("spoke-title").textContent = `SPOKE GATEWAY // ${st.spoke_name.toUpperCase()}`;
  const eps = st.settings.hub_endpoints || [];
  const hb = document.getElementById("hub-active-badge");
  hb.textContent = `HUB #${(st.active_hub_index ?? 0) + 1}: ${st.active_endpoint || "NONE"}`;
  hb.className = `hud-tag ${(st.active_hub_index ?? 0) === 0 ? "cyan" : "amber"}`;
  document.getElementById("pqc-badge").textContent =
    `KEM: ${st.pqc.negotiated_kem || st.pqc.configured_groups.split(":")[0]}`;

  document.getElementById("hub-switch-buttons").innerHTML = eps
    .map(
      (ep, i) =>
        `<button type="button" class="hud-btn ${i === st.active_hub_index ? "primary" : "ghost"} sm" data-action="switchHub" data-a0="${i}" title="${escapeHtml(ep)}">HUB #${i + 1}</button>`
    )
    .join("");

  if (document.activeElement?.closest("#settings-form") === null) {
    document.getElementById("set-endpoints").value = eps.join(", ");
    document.getElementById("set-iface").value = st.settings.lan_interface || "eth0";
    document.getElementById("set-probe").value = st.settings.probe_ip_v4 || "10.100.0.1";
    document.getElementById("set-autofailover").checked = Boolean(st.settings.auto_failover);
    document.getElementById("set-nat").checked = Boolean(st.settings.nat_masquerade);
  }
  if (document.activeElement?.id !== "wg-conf-editor") {
    document.getElementById("wg-conf-editor").value = st.wg_conf || "";
  }
  document.getElementById("diag-wg").textContent =
    `=== WG SHOW ===\n${st.wg_show || "(inactive)"}\n\n=== IPV4 ROUTES ===\n${st.routes_v4 || "(none)"}\n\n=== IPV6 ROUTES (ULA/GUA) ===\n${st.routes_v6 || "(none)"}`;
  document.getElementById("diag-events").textContent = (st.events || [])
    .map((e) => `[${new Date(e.ts * 1000).toISOString()}] ${e.event} — ${e.detail}`)
    .join("\n") || "NO EVENTS.";

  // Render Spoke SSO & Gateways
  if (st.sso) {
    document.getElementById("sp-sso-fp").textContent = st.sso.key_fingerprint ? `KEY: ${st.sso.key_fingerprint}` : "KEY: NOT SET";
    if (document.activeElement?.closest("#sp-sso-form") === null) {
      document.getElementById("sp-sso-en").checked = Boolean(st.sso.enabled);
      document.getElementById("sp-sso-url").value = st.sso.hub_url || "";
    }
  }
  if (st.gateways) {
    const ov = st.gateways.openvpn;
    const se = st.gateways.softether;
    const ovTag = document.getElementById("sp-ovpn-tag");
    ovTag.textContent = !ov.enabled ? "DISABLED" : ov.running ? "LIVE" : "ENABLED (SIM)";
    ovTag.className = `hud-tag ${ov.running ? "cyan" : ov.enabled ? "amber" : ""}`;
    if (document.activeElement?.closest("#sp-ovpn-form") === null) {
      document.getElementById("sp-ovpn-en").checked = Boolean(ov.enabled);
      document.getElementById("sp-ovpn-port").value = ov.port;
      document.getElementById("sp-ovpn-proto").value = ov.protocol || "udp";
      document.getElementById("sp-ovpn-v4").value = ov.subnet_v4;
      document.getElementById("sp-ovpn-v6").value = ov.subnet_v6;
    }
    document.getElementById("sp-ovpn-list").innerHTML = (ov.clients || [])
      .map((c) => `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--line)"><span>${escapeHtml(c.name)}</span><span><a class="hud-btn primary sm" href="/api/gateways/openvpn/clients/${encodeURIComponent(c.id)}/ovpn" download>.OVPN</a> <button class="hud-btn danger sm" data-action="delSpOvpn" data-a0="${escapeHtml(c.id)}">DEL</button></span></div>`)
      .join("");

    const seTag = document.getElementById("sp-se-tag");
    seTag.textContent = !se.enabled ? "DISABLED" : se.running ? "LIVE" : "ENABLED (SIM)";
    seTag.className = `hud-tag ${se.running ? "cyan" : se.enabled ? "amber" : ""}`;
    if (document.activeElement?.closest("#sp-se-form") === null) {
      document.getElementById("sp-se-en").checked = Boolean(se.enabled);
      document.getElementById("sp-se-vhub").value = se.virtual_hub;
      document.getElementById("sp-se-port").value = se.port;
      document.getElementById("sp-se-v4").value = se.subnet_v4;
      document.getElementById("sp-se-v6").value = se.subnet_v6;
    }
    document.getElementById("sp-se-list").innerHTML = (se.users || [])
      .map((u) => `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--line)"><span>${escapeHtml(u.username)}</span><span><a class="hud-btn primary sm" href="/api/gateways/softether/users/${encodeURIComponent(u.id)}/profile" download>PROFILE</a> <button class="hud-btn danger sm" data-action="delSpSe" data-a0="${escapeHtml(u.id)}">DEL</button></span></div>`)
      .join("");
  }

  // Render Optional Direct Spoke-to-Spoke Links
  const dls = st.direct_links || [];
  const dlBadge = document.getElementById("sp-dl-badge");
  if (dlBadge) {
    const activeCnt = dls.filter((d) => d.runtime?.state === "DIRECT_ACTIVE").length;
    dlBadge.textContent = dls.length ? `${activeCnt}/${dls.length} DIRECT ACTIVE` : "0 DIRECT LINKS";
    dlBadge.className = `hud-tag ${activeCnt > 0 ? "cyan" : dls.length ? "amber" : "muted"}`;
  }
  const dlList = document.getElementById("sp-dl-list");
  if (dlList) {
    dlList.innerHTML = dls.length
      ? dls
          .map((dl) => {
            const rt = dl.runtime || {};
            const col = rt.state === "DIRECT_ACTIVE" ? "cyan" : rt.state === "FAILOVER_HUB" ? "amber" : "muted";
            const rtt = rt.rtt_ms != null ? ` · ${rt.rtt_ms}ms` : "";
            return `<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--line);gap:8px;flex-wrap:wrap">
              <div><strong>${escapeHtml(dl.name || dl.partner_spoke_name)}</strong> <span class="hud-tag ${col}">${escapeHtml(rt.state || "PENDING")}${escapeHtml(rtt)}</span><div class="panel-note">${escapeHtml(dl.partner_endpoint)} · Path: ${escapeHtml(rt.active_path || "HUB (wg0)")}</div></div>
              <div style="display:flex;gap:6px">
                <button class="hud-btn ghost sm" data-action="toggleSpDl" data-a0="${escapeHtml(dl.id)}" data-a1="${!dl.enabled}">${dl.enabled ? "DISABLE" : "ENABLE"}</button>
                <button class="hud-btn danger sm" data-action="delSpDl" data-a0="${escapeHtml(dl.id)}">DEL</button>
              </div>
            </div>`;
          })
          .join("")
      : `<div class="panel-note">No optional direct links active (default: routing via HA Hubs).</div>`;
  }
  const spObfsTag = document.getElementById("sp-obfs-tag");
  if (spObfsTag && st.obfs) {
    const modeLbl = st.obfs.mode === "xor-tcp" ? "XOR-TCP" : (st.obfs.negotiated_protocol || "TLS1.3+MLKEM");
    const pkts = st.obfs.connected ? ` · TX:${st.obfs.tx_packets || 0}/RX:${st.obfs.rx_packets || 0}` : "";
    spObfsTag.textContent = !st.obfs.enabled
      ? "DISABLED"
      : st.obfs.connected
        ? `CONNECTED ${modeLbl} (${st.obfs.remote_host}:${st.obfs.remote_port}${pkts})`
        : st.obfs.last_error
          ? `RETRYING (${st.obfs.last_error.slice(0, 36)})`
          : "CONNECTING...";
    spObfsTag.className = `hud-tag ${st.obfs.connected ? "cyan" : st.obfs.enabled ? "amber" : "muted"}`;
    if (document.activeElement?.closest("#sp-obfs-form") === null) {
      document.getElementById("sp-obfs-en").checked = Boolean(st.obfs.enabled);
      document.getElementById("sp-obfs-host").value = st.obfs.remote_host || "";
      document.getElementById("sp-obfs-port").value = st.obfs.remote_port || 8449;
      const modeEl = document.getElementById("sp-obfs-mode");
      if (modeEl && st.obfs.mode) modeEl.value = st.obfs.mode;
      const lpEl = document.getElementById("sp-obfs-local-port");
      if (lpEl && st.obfs.local_udp_port) lpEl.value = st.obfs.local_udp_port;
      const sniEl = document.getElementById("sp-obfs-sni");
      if (sniEl) sniEl.value = st.obfs.sni || "";
    }
  }
  renderSpokeEnv();
  api("/api/update-check").then((u) => {
    const b = document.getElementById("sp-update-badge");
    if (b && u.update_available) { b.textContent = `UPDATE v${u.latest_version}`; b.href = u.release_url; b.classList.remove("hidden"); }
  }).catch(() => {});
}

window.toggleSpDl = async (id, enabled) => { await api(`/api/direct-links/${id}`, { method: "PUT", body: JSON.stringify({ enabled }) }); refresh(); };
window.delSpDl = async (id) => { await api(`/api/direct-links/${id}`, { method: "DELETE" }); refresh(); };
window.delSpOvpn = async (id) => { await api(`/api/gateways/openvpn/clients/${id}`, { method: "DELETE" }); refresh(); };
window.delSpSe = async (id) => { await api(`/api/gateways/softether/users/${id}`, { method: "DELETE" }); refresh(); };

let spokeSsoMeta = null;
async function init() {
  const me = await fetch("/api/auth/me", { credentials: "same-origin" }).then((r) => r.json());
  spokeSsoMeta = me.sso || null;
  const setupForm = document.getElementById("setup-form");
  const loginForm = document.getElementById("login-form");
  if (me.setup_required && setupForm && loginForm) {
    setupForm.classList.remove("hidden");
    loginForm.classList.add("hidden");
    document.getElementById("login-view").classList.remove("hidden");
    document.getElementById("app-view").classList.add("hidden");
    return;
  }
  if (setupForm && loginForm) {
    setupForm.classList.add("hidden");
    loginForm.classList.remove("hidden");
  }
  if (me.authenticated) {
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    refresh();
    setInterval(refresh, 8000);
  } else {
    document.getElementById("login-view").classList.remove("hidden");
    const ssoBtn = document.getElementById("btn-spoke-sso-login");
    if (spokeSsoMeta?.enabled && spokeSsoMeta?.hub_url) {
      ssoBtn.classList.remove("hidden");
    }
  }
}

document.getElementById("setup-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("setup-error");
  errEl.classList.add("hidden");
  try {
    await api("/api/setup/complete", {
      method: "POST",
      body: JSON.stringify({
        install_key: document.getElementById("setup-key").value.trim(),
        username: document.getElementById("setup-user").value.trim(),
        password: document.getElementById("setup-pass").value,
        spoke_name: document.getElementById("setup-spoke-name").value.trim(),
      }),
    });
    init();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

async function renderSpokeEnv() {
  const tbody = document.getElementById("sp-env-tbody");
  if (!tbody || document.activeElement?.closest("#sp-env-tbody")) return;
  try {
    const data = await api("/api/env");
    tbody.innerHTML = (data.items || [])
      .map(
        (it) => `
      <tr>
        <td class="mono"><strong>${it.key}</strong></td>
        <td><input type="${it.is_secret ? "password" : "text"}" class="sp-env-input" data-env-key="${it.key}" value="${String(it.value || "").replace(/"/g, "&quot;")}" style="width:100%;font-family:var(--font-mono);font-size:11px;padding:4px 6px" /></td>
        <td class="panel-note">${it.description}</td>
      </tr>`
      )
      .join("");
  } catch {}
}

document.getElementById("btn-sp-save-env")?.addEventListener("click", async () => {
  const msg = document.getElementById("sp-env-msg");
  msg.textContent = "APPLYING...";
  const values = {};
  document.querySelectorAll("#sp-env-tbody .sp-env-input").forEach((el) => {
    values[el.dataset.envKey] = el.value;
  });
  try {
    const res = await api("/api/env", { method: "PUT", body: JSON.stringify({ values }) });
    msg.textContent = `APPLIED ${(res.applied_keys || []).length} VARS LIVE.`;
    refresh();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-spoke-sso-login").addEventListener("click", () => {
  if (!spokeSsoMeta?.hub_url) return;
  const cb = `${window.location.origin}/api/auth/sso/callback`;
  const url = `${spokeSsoMeta.hub_url.replace(/\/$/, "")}/api/auth/sso/authorize?target_type=spoke&target_id=${encodeURIComponent(spokeSsoMeta.spoke_id)}&redirect_uri=${encodeURIComponent(cb)}`;
  window.location.href = url;
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("login-user").value,
        password: document.getElementById("login-pass").value,
      }),
    });
    init();
  } catch (err) {
    const el = document.getElementById("login-error");
    el.textContent = err.message;
    el.classList.remove("hidden");
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  location.reload();
});
document.getElementById("btn-refresh").addEventListener("click", refresh);

window.switchHub = async function (idx) {
  await api(`/api/failover/${idx}`, { method: "POST" });
  refresh();
};

document.getElementById("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("set-msg");
  msg.textContent = "SAVING...";
  const eps = document
    .getElementById("set-endpoints")
    .value.split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  await api("/api/settings", {
    method: "PUT",
    body: JSON.stringify({
      hub_endpoints: eps,
      lan_interface: document.getElementById("set-iface").value.trim() || "eth0",
      probe_ip_v4: document.getElementById("set-probe").value.trim(),
      auto_failover: document.getElementById("set-autofailover").checked,
      nat_masquerade: document.getElementById("set-nat").checked,
    }),
  });
  msg.textContent = "APPLIED LIVE.";
  refresh();
});

document.getElementById("btn-apply-conf").addEventListener("click", async () => {
  const msg = document.getElementById("conf-msg");
  msg.textContent = "APPLYING...";
  const res = await api("/api/config", {
    method: "PUT",
    body: JSON.stringify({ wg_conf: document.getElementById("wg-conf-editor").value }),
  });
  msg.textContent = res.ok ? "WG0 SYNCHRONIZED LIVE." : `WARN: ${res.error}`;
  refresh();
});

document.getElementById("ping-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("ping-out");
  out.textContent = "PROBING...";
  const res = await api("/api/ping", {
    method: "POST",
    body: JSON.stringify({ target: document.getElementById("ping-target").value.trim(), count: 3 }),
  });
  out.textContent = res.output;
});

document.getElementById("sp-ovpn-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/gateways/openvpn", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("sp-ovpn-en").checked,
      port: parseInt(document.getElementById("sp-ovpn-port").value, 10),
      protocol: document.getElementById("sp-ovpn-proto").value.trim(),
      subnet_v4: document.getElementById("sp-ovpn-v4").value.trim(),
      subnet_v6: document.getElementById("sp-ovpn-v6").value.trim(),
    }),
  });
  document.getElementById("sp-ovpn-msg").textContent = "APPLIED.";
  refresh();
});
document.getElementById("sp-ovpn-cli-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const inp = document.getElementById("sp-ovpn-cli-name");
  await api("/api/gateways/openvpn/clients", { method: "POST", body: JSON.stringify({ name: inp.value.trim() }) });
  inp.value = "";
  refresh();
});
document.getElementById("sp-ovpn-imp").addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  await api("/api/gateways/openvpn/import", { method: "POST", body: JSON.stringify({ content: await f.text() }) });
  document.getElementById("sp-ovpn-msg").textContent = "IMPORTED.";
  e.target.value = "";
  refresh();
});
document.getElementById("sp-se-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/gateways/softether", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("sp-se-en").checked,
      virtual_hub: document.getElementById("sp-se-vhub").value.trim(),
      port: parseInt(document.getElementById("sp-se-port").value, 10),
      subnet_v4: document.getElementById("sp-se-v4").value.trim(),
      subnet_v6: document.getElementById("sp-se-v6").value.trim(),
      cipher: document.getElementById("sp-se-cipher")?.value || "TLS_AES_256_GCM_SHA384",
    }),
  });
  document.getElementById("sp-se-msg").textContent = "APPLIED.";
  refresh();
});
document.getElementById("sp-se-usr-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const u = document.getElementById("sp-se-u");
  const p = document.getElementById("sp-se-p");
  await api("/api/gateways/softether/users", { method: "POST", body: JSON.stringify({ username: u.value.trim(), password: p.value }) });
  u.value = ""; p.value = "";
  refresh();
});
document.getElementById("sp-se-imp").addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  await api("/api/gateways/softether/import", { method: "POST", body: JSON.stringify({ content: await f.text() }) });
  document.getElementById("sp-se-msg").textContent = "IMPORTED.";
  e.target.value = "";
  refresh();
});
document.getElementById("sp-sso-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/sso", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("sp-sso-en").checked,
      hub_url: document.getElementById("sp-sso-url").value.trim(),
      shared_key: document.getElementById("sp-sso-key").value.trim() || undefined,
    }),
  });
  document.getElementById("sp-sso-key").value = "";
  document.getElementById("sp-sso-msg").textContent = "SSO SAVED.";
  refresh();
});

document.getElementById("btn-export-spoke").addEventListener("click", async () => {
  const passphrase = prompt("Enter backup encryption passphrase (min. 12 characters, AES-256-GCM):");
  if (!passphrase) return;
  if (passphrase.length < 12) {
    alert("Passphrase must be at least 12 characters long.");
    return;
  }
  try {
    const data = await api("/api/config/export-encrypted", {
      method: "POST",
      body: JSON.stringify({ passphrase }),
    });
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `vardnet-spoke-encrypted-backup.json`;
    a.click();
  } catch (err) {
    alert(`Export failed: ${err.message}`);
  }
});

document.getElementById("spoke-import-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const text = await file.text();
  const msg = document.getElementById("conf-msg");
  msg.textContent = "IMPORTING...";
  try {
    if (text.trim().startsWith("{")) {
      const parsed = JSON.parse(text);
      if (parsed?.format === "vardnet-spoke-backup-v1") {
        const passphrase = prompt("Enter passphrase to decrypt Spoke AES-256-GCM backup:");
        if (!passphrase) { msg.textContent = "IMPORT CANCELLED."; e.target.value = ""; return; }
        await api("/api/config/import-encrypted", { method: "POST", body: JSON.stringify({ envelope: parsed, passphrase }) });
      } else {
        await api("/api/config/import", { method: "POST", body: JSON.stringify(parsed) });
      }
    } else {
      await api("/api/config/import", { method: "POST", body: JSON.stringify({ wg_conf: text }) });
    }
    msg.textContent = `IMPORTED ${file.name} LIVE.`;
    refresh();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
  e.target.value = "";
});

const spDlForm = document.getElementById("sp-dl-form");
if (spDlForm) {
  spDlForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("sp-dl-msg");
    msg.textContent = "APPLYING...";
    try {
      const ips = document.getElementById("sp-dl-ips").value.split(",").map((x) => x.trim()).filter(Boolean);
      const subnets = document.getElementById("sp-dl-subnets").value.split(",").map((x) => x.trim()).filter(Boolean);
      await api("/api/direct-links", {
        method: "POST",
        body: JSON.stringify({
          partner_spoke_name: document.getElementById("sp-dl-name").value.trim(),
          partner_endpoint: document.getElementById("sp-dl-ep").value.trim(),
          partner_public_key: document.getElementById("sp-dl-pub").value.trim(),
          partner_lan_subnets: subnets,
          local_direct_ip_v4: ips[0] || "10.220.0.1",
          partner_direct_ip_v4: ips[1] || "10.220.0.2",
          psk: document.getElementById("sp-dl-psk").value.trim(),
          failover_via_hub: document.getElementById("sp-dl-fb").checked,
          enabled: true,
        }),
      });
      msg.textContent = "DIRECT LINK ACTIVATED (WG-DIRECT + HUB FAILOVER).";
      spDlForm.reset();
      document.getElementById("sp-dl-ips").value = "10.220.0.1, 10.220.0.2";
      document.getElementById("sp-dl-fb").checked = true;
      refresh();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

const spObfsForm = document.getElementById("sp-obfs-form");
if (spObfsForm) {
  spObfsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("sp-obfs-msg");
    msg.textContent = "APPLYING...";
    try {
      await api("/api/obfs", {
        method: "PUT",
        body: JSON.stringify({
          enabled: document.getElementById("sp-obfs-en").checked,
          mode: document.getElementById("sp-obfs-mode")?.value || "tls13-stealth",
          local_udp_port: parseInt(document.getElementById("sp-obfs-local-port")?.value, 10) || 51821,
          remote_host: document.getElementById("sp-obfs-host").value.trim(),
          remote_port: parseInt(document.getElementById("sp-obfs-port").value, 10) || 8449,
          sni: document.getElementById("sp-obfs-sni")?.value.trim() || "",
          cert_fingerprint: document.getElementById("sp-obfs-pin")?.value.trim() || undefined,
          secret: document.getElementById("sp-obfs-secret").value.trim() || undefined,
        }),
      });
      document.getElementById("sp-obfs-secret").value = "";
      msg.textContent = "TLS 1.3 STEALTH CLIENT APPLIED.";
      refresh();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

(function setDynamicCopyright() {
  const el = document.getElementById("vardnet-copyright");
  if (!el) return;
  const yr = new Date().getFullYear();
  const range = yr > 2026 ? `2026\u2013${yr}` : "2026";
  el.textContent = `\u00A9 ${range} Thomas M\u00FCller (itm)`;
})();

// ============================================================================
// SPOKE LAN CLIENTS (KNOWN MAC ADDRESSES) & CONNECTION TESTER
// ============================================================================
function _spLanPorts() {
  const raw = document.getElementById("sp-lan-ports")?.value || "";
  return raw.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => n >= 1 && n <= 65535);
}

function renderSpokeLanDevices(devices) {
  const tbody = document.getElementById("sp-lan-tbody");
  if (!tbody) return;
  if (!devices || !devices.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">NO LAN MAC ADDRESSES DISCOVERED YET. CLICK "SCAN LAN (ARP/NDP)".</td></tr>`;
    return;
  }
  tbody.innerHTML = devices.map((d) => {
    const ips = [...(d.ipv4 || []), ...(d.ipv6 || [])].join(", ") || "—";
    const stCol = d.state === "REACHABLE" ? "cyan" : d.state === "CACHED" ? "muted" : "amber";
    const lt = d.last_test;
    let testHtml = `<span class="panel-note">NOT TESTED</span>`;
    if (lt) {
      const tcpStr = (lt.tcp_results || []).map((t) => `${t.port}:${t.open ? "OPEN" : "CLOSED"}`).join(" ");
      testHtml = `<span class="hud-tag ${lt.ok ? "cyan" : "alarm"}">${lt.ok ? "OK" : "FAIL"}${lt.rtt_ms != null ? ` · ${lt.rtt_ms}ms` : ""}</span>${tcpStr ? ` <span class="panel-note">${tcpStr}</span>` : ""}`;
    }
    return `<tr>
      <td class="mono"><strong>${escapeHtml(d.mac)}</strong></td>
      <td>${escapeHtml(d.label || "") || `<span class="panel-note">(unnamed)</span>`}</td>
      <td class="mono">${escapeHtml(ips)}</td>
      <td><span class="hud-tag ${stCol}">${escapeHtml(d.state)}</span></td>
      <td>${testHtml}</td>
      <td style="white-space:nowrap">
        <button class="hud-btn primary sm" data-action="spTestLan" data-a0="${escapeHtml(d.mac)}">TEST</button>
        <button class="hud-btn ghost sm" data-action="spLabelLan" data-a0="${escapeHtml(d.mac)}" data-a1="${escapeHtml(d.label || "")}">LABEL</button>
        <button class="hud-btn danger sm" data-action="spDelLan" data-a0="${escapeHtml(d.mac)}">DEL</button>
      </td>
    </tr>`;
  }).join("");
}

async function refreshSpokeLanDevices() {
  const msg = document.getElementById("sp-lan-msg");
  try {
    const res = await api("/api/lan/devices");
    renderSpokeLanDevices(res.devices || []);
    if (msg) msg.textContent = `${(res.devices || []).length} KNOWN MAC DEVICES ON ${res.lan_interface || "eth0"}.`;
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
}

window.spTestLan = async function (mac) {
  const msg = document.getElementById("sp-lan-msg");
  if (msg) msg.textContent = `TESTING ${mac}...`;
  try {
    const r = await api("/api/lan/test", { method: "POST", body: JSON.stringify({ target: mac, tcp_ports: _spLanPorts() }) });
    if (msg) msg.textContent = `${mac} (${r.ip}): ${r.ok ? `REACHABLE (${r.rtt_ms ?? "—"} ms)` : `UNREACHABLE (${r.error || "no reply"})`}`;
    await refreshSpokeLanDevices();
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
};

window.spLabelLan = async function (mac, cur) {
  const lbl = prompt(`Device label for MAC ${mac}:`, cur || "");
  if (lbl === null) return;
  await api("/api/lan/label", { method: "POST", body: JSON.stringify({ mac, label: lbl }) });
  await refreshSpokeLanDevices();
};

window.spDelLan = async function (mac) {
  await api(`/api/lan/devices/${encodeURIComponent(mac)}`, { method: "DELETE" });
  await refreshSpokeLanDevices();
};

document.getElementById("btn-sp-lan-refresh")?.addEventListener("click", refreshSpokeLanDevices);
document.getElementById("btn-sp-lan-scan")?.addEventListener("click", async () => {
  const msg = document.getElementById("sp-lan-msg");
  if (msg) msg.textContent = "SCANNING LOCAL LAN (ARP + IPV6 NDP)...";
  try {
    const res = await api("/api/lan/discover", { method: "POST", body: JSON.stringify({}) });
    renderSpokeLanDevices(res.devices || []);
    if (msg) msg.textContent = `DISCOVERY DONE: PROBED ${res.probed_ips} IPS, FOUND ${res.discovered_count} MAC DEVICES.`;
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
});
document.getElementById("btn-sp-lan-test-all")?.addEventListener("click", async () => {
  const msg = document.getElementById("sp-lan-msg");
  if (msg) msg.textContent = "TESTING ALL KNOWN LAN CLIENTS...";
  try {
    const res = await api("/api/lan/test", { method: "POST", body: JSON.stringify({ all: true, tcp_ports: _spLanPorts() }) });
    renderSpokeLanDevices(res.devices || []);
    if (msg) msg.textContent = `TESTED ${res.tested} CLIENTS: ${res.reachable} REACHABLE, ${res.unreachable} UNREACHABLE.`;
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
});

init();
