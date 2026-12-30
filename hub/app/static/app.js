const state = {
  status: null,
  spokes: [],
  directLinks: [],
  routingOverview: { routes: [], total_routes: 0 },
  viewMode: "3d", // "3d" (3D Rack Server Models) | "2d" (2D Radar Wireframe)
  runbookVendor: "udm",
  pollTimer: null,
};

async function api(url, opts = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "VardNet", ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401) {
    showLogin();
    throw new Error("AUTH REQUIRED");
  }
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

function pad2(n) {
  return String(n ?? 0).padStart(2, "0");
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Strict CSP Event Delegation (zero inline onclick handlers)
document.addEventListener("click", (ev) => {
  const el = ev.target?.closest?.("[data-action]");
  if (!el) return;
  const act = el.dataset.action;
  const a0 = el.dataset.a0;
  const a1 = el.dataset.a1;
  const a2 = el.dataset.a2;
  const handlers = {
    ssoJump: () => ssoJump(a0, a1),
    probeRemoteNode: () => probeRemoteNode(a0, a1),
    openConfigModal: () => openConfigModal(a0),
    openSpokeModal: () => openSpokeModal(a0),
    toggleSpoke: () => toggleSpoke(a0, a1 === "true"),
    deleteSpoke: () => deleteSpoke(a0, a1),
    deleteOvpnClient: () => deleteOvpnClient(a0),
    deleteSeUser: () => deleteSeUser(a0),
    deleteSSOUser: () => deleteSSOUser(a0),
    toggleDirectLink: () => toggleDirectLink(a0, a1 === "true"),
    deleteDirectLink: () => deleteDirectLink(a0),
    switchSpokeAB: () => (a1 ? switchSpokeAB(a0, a1) : switchSpokeAB(a0)),
    openClientQrModal: () => openClientQrModal(a0, a1),
    reissueClientKey: () => reissueClientKey(a0, a1),
    extendClientExpiry: () => extendClientExpiry(a0),
    deleteRoamingClient: () => deleteRoamingClient(a0),
    rotateSpokeKeys: () => rotateSpokeKeys(a0, a1 === "true", a2 === "true"),
    testWebhook: () => testWebhook(a0),
    deleteWebhook: () => deleteWebhook(a0),
    controlProc: () => controlProc(a0, a1),
    viewProcLogs: () => viewProcLogs(a0),
    delProtoUser: () => delProtoUser(a0, a1),
    delProtoNode: () => delProtoNode(a0, a1),
    runSingleSpeedtest: () => runSingleSpeedtest(a0, a1),
    switchSoftetherFailover: () => switchSoftetherFailover(a0, null),
    hubTestSpokeLan: () => hubTestSpokeLan(a0),
    hubLabelSpokeLan: () => hubLabelSpokeLan(a0, a1 || ""),
    toggleFwRule: () => toggleFwRule(a0, a1 === "true"),
    delFwRule: () => delFwRule(a0),
    delSiteGroup: () => delSiteGroup(a0),
    delIpsecS2s: () => delIpsecS2s(a0),
  };
  if (handlers[act]) handlers[act]();
});

function showLogin(tlsInfo) {
  if (state.pollTimer) clearInterval(state.pollTimer);
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  if (tlsInfo) {
    const kem = tlsInfo.kem_group || tlsInfo.configured_groups.split(":")[0];
    document.getElementById("login-pqc-pill").textContent =
      `TLS: ${tlsInfo.protocol || "TLSv1.3"} · KEM: ${kem} · CERT: ${(tlsInfo.cert_algo || "ecdsa-p384").toUpperCase()}`;
  }
}

function showApp() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  refreshAll();
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(refreshAll, 8000);
}

async function initAuth() {
  try {
    const info = await fetch("/api/auth/me", { credentials: "same-origin" }).then((r) => r.json());
    const setupForm = document.getElementById("setup-form");
    const loginForm = document.getElementById("login-form");
    if (info.setup_required && setupForm && loginForm) {
      setupForm.classList.remove("hidden");
      loginForm.classList.add("hidden");
      showLogin(info.tls);
      return;
    }
    if (setupForm && loginForm) {
      setupForm.classList.add("hidden");
      loginForm.classList.remove("hidden");
    }
    if (info.authenticated) showApp();
    else showLogin(info.tls);
  } catch {
    showLogin();
  }
}

async function refreshAll() {
  try {
    const [st, spokes, routing, directLinks] = await Promise.all([
      api("/api/status"),
      api("/api/spokes"),
      api("/api/routing-overview").catch(() => ({ routes: [], total_routes: 0 })),
      api("/api/direct-links").catch(() => []),
    ]);
    state.status = st;
    state.spokes = spokes;
    state.routingOverview = routing;
    state.directLinks = Array.isArray(directLinks) ? directLinks : [];
    renderStatus();
    renderSpokesTable();
    renderDirectLinks();
    renderTopology();
    renderRoutingOverview();
    renderHAPanel();
    renderGatewaysPanel();
    renderRunbook();
    renderSSOPanel();
    renderNpmPanel();
    renderRuntimeEnv();
    renderSpokeFailoverAB();
    renderRoamingClients();
    renderSecurityOps();
    renderMultiProtocolPanel();
    renderSpeedtestPanel();
    renderSoftetherFailoverPanel();
    checkHubUpdates();
  } catch (err) {
    console.error("Telemetry sync error:", err);
  }
}

function renderStatus() {
  const { hub, wireguard, ha, pqc, obfs, security } = state.status;

  const rotBadge = document.getElementById("key-rotation-badge");
  if (rotBadge && security) {
    if ((security.overdue_key_rotations || 0) > 0) {
      rotBadge.textContent = `KEY ROTATION DUE (${security.overdue_key_rotations})`;
      rotBadge.classList.remove("hidden");
    } else {
      rotBadge.classList.add("hidden");
    }
  }

  const qBadge = document.getElementById("ha-quorum-badge");
  if (qBadge && ha) {
    qBadge.textContent = ha.has_quorum
      ? `QUORUM ${ha.reachable_nodes}/${ha.cluster_size} (REQ ${ha.quorum_required})`
      : `FENCED READ-ONLY (${ha.reachable_nodes}/${ha.cluster_size})`;
    qBadge.className = `hud-tag ${ha.has_quorum ? "cyan" : "alarm"}`;
  }
  const obfsTag = document.getElementById("obfs-status-tag");
  if (obfsTag && obfs) {
    const modeLabel = (obfs.active_mode || obfs.mode) === "tls13-stealth" ? "TLS1.3+MLKEM" : "XOR-TCP";
    const decoyTxt = obfs.decoy_responses ? ` · ${obfs.decoy_responses} DECOYS` : "";
    obfsTag.textContent = !obfs.enabled ? "DISABLED" : obfs.running ? `LIVE ${modeLabel} :${obfs.port} (${obfs.active_clients} CLIENTS${decoyTxt})` : "ERROR";
    obfsTag.className = `hud-tag ${obfs.running ? "cyan" : obfs.enabled ? "amber" : "muted"}`;
    if (document.activeElement?.closest("#obfs-form") === null) {
      document.getElementById("obfs-enabled").checked = Boolean(obfs.enabled);
      document.getElementById("obfs-port").value = obfs.port || 8449;
      const modeEl = document.getElementById("obfs-mode");
      if (modeEl && obfs.mode) modeEl.value = obfs.mode;
      const decoyEl = document.getElementById("obfs-decoy-host");
      if (decoyEl && obfs.decoy_host) decoyEl.value = obfs.decoy_host;
    }
  }

  document.getElementById("kpi-spokes").textContent = `${pad2(wireguard.spokes_online)} / ${pad2(wireguard.spokes_enabled)}`;
  document.getElementById("kpi-spokes-total").textContent = `${wireguard.spokes_total} CONFIGURED NODES`;
  document.getElementById("kpi-subnets").textContent = pad2(wireguard.routed_lan_subnets);
  document.getElementById("kpi-subnets-split").textContent =
    `V4: ${wireguard.routed_v4} · ULA: ${wireguard.routed_v6_ula} · GUA: ${wireguard.routed_v6_gua}`;

  const haReadout = document.getElementById("kpi-ha-state");
  haReadout.textContent = ha.effective_state;
  haReadout.className = `kpi-readout ${ha.is_active ? "accent" : "amber"}`;
  document.getElementById("kpi-ha-meta").textContent =
    `CLUSTER: ${ha.cluster_size || 1} NODES · PRIO ${ha.priority ?? 100} · ${ha.wg_ha_up ? "WG-HA UP" : "WG-HA IDLE"}`;

  const kemLabel = pqc.negotiated_kem || pqc.configured_groups.split(":")[0];
  document.getElementById("kpi-pqc-kem").textContent = kemLabel;
  document.getElementById("kpi-pqc-meta").textContent =
    `${pqc.mode.toUpperCase()} · ${pqc.cert_algo.toUpperCase()}`;

  // Topbar tags
  const haBadge = document.getElementById("ha-badge");
  haBadge.textContent = `HA: ${ha.effective_state}`;
  haBadge.className = `hud-tag ${ha.is_active ? "cyan" : "amber"}`;

  document.getElementById("pqc-badge").textContent = `KEM: ${kemLabel}`;
  document.getElementById("cert-badge").textContent = `CERT: ${pqc.cert_algo.toUpperCase()}`;

  const wgBadge = document.getElementById("wg-mode-badge");
  wgBadge.textContent = wireguard.live_mode
    ? `${hub.interface.toUpperCase()}: ${wireguard.interface_active ? "LIVE" : "STANDBY"}`
    : `${hub.interface.toUpperCase()}: SIM`;
  wgBadge.className = `hud-tag ${wireguard.interface_active ? "cyan" : "amber"}`;

  document.getElementById("hub-cidr-readout").textContent =
    `${hub.tunnel_ip_v4} (${hub.tunnel_cidr_v4}) · ${hub.tunnel_ip_v6} (${hub.tunnel_cidr_v6})`;

  // Hub form
  if (document.activeElement?.closest("#hub-form") === null) {
    document.getElementById("hub-endpoint").value = hub.public_endpoint;
    const fList = hub.failover_endpoints?.length ? hub.failover_endpoints.join(", ") : (hub.failover_endpoint || "");
    document.getElementById("hub-failover-endpoint").value = fList;
    document.getElementById("hub-port").value = hub.listen_port;
    document.getElementById("hub-mtu").value = hub.mtu;
    document.getElementById("hub-dns").value = hub.dns || "";
    document.getElementById("hub-pubkey").value = hub.public_key;
  }

  // PQC form
  if (document.activeElement?.closest("#pqc-form") === null) {
    const modeSel = document.getElementById("pqc-mode-select");
    if ([...modeSel.options].some((o) => o.value === pqc.mode)) modeSel.value = pqc.mode;
    const certSel = document.getElementById("pqc-cert-select");
    if ([...certSel.options].some((o) => o.value === pqc.cert_algo)) certSel.value = pqc.cert_algo;
  }

  document.getElementById("pqc-details").innerHTML = [
    ["OPENSSL ENGINE", pqc.openssl_version],
    ["ACTIVE KEM GROUPS", pqc.configured_groups],
    ["NEGOTIATED TLS / KEM", `${pqc.negotiated_protocol || "TLSv1.3"} / ${pqc.negotiated_kem || "(direct)"}`],
    ["CERT SIGNATURE", pqc.cert_algo.toUpperCase()],
  ]
    .map(
      ([k, v]) =>
        `<div class="kv-item"><div class="kv-key">${escapeHtml(k)}</div><div class="kv-val">${escapeHtml(v)}</div></div>`
    )
    .join("");
}

function renderHAPanel() {
  const ha = state.status?.ha;
  if (!ha) return;
  document.getElementById("ha-kv-grid").innerHTML = [
    ["NODE ID / PRIORITY", `${ha.node_id} (PRIO ${ha.priority ?? 100})`],
    ["CLUSTER SIZE", `${ha.cluster_size || 1} HUB NODES (FULL MESH)`],
    ["EFFECTIVE STATE", `${ha.effective_state} (LEADER: ${ha.current_leader_id || "—"})`],
    ["INTERNAL MESH IFACE", `${ha.wg_ha_interface} (${ha.wg_ha_up ? "UP" : "DOWN"})`],
    ["WG-HA LOCAL V4 / V6", `${ha.wg_ha_local_v4} · ${ha.wg_ha_local_v6}`],
    ["LAST SYNC AGE", ha.last_sync_age_sec !== null ? `${ha.last_sync_age_sec}s` : "—"],
    ["FAILOVER TIMEOUT", `${ha.failover_timeout_sec}s (AUTO-FAILBACK: ${ha.auto_failback ? "ON" : "OFF"})`],
    ["LAST ERROR", ha.last_sync_error || "NONE"],
  ]
    .map(
      ([k, v]) =>
        `<div class="kv-item"><div class="kv-key">${escapeHtml(k)}</div><div class="kv-val">${escapeHtml(v)}</div></div>`
    )
    .join("");

  const peersTbody = document.getElementById("ha-peers-tbody");
  const peers = ha.peers || [];
  if (!peers.length) {
    peersTbody.innerHTML = `<tr><td colspan="6" class="empty-cell">NO CLUSTER PEERS CONFIGURED (STANDALONE).</td></tr>`;
  } else {
    peersTbody.innerHTML = peers
      .map((p) => {
        const tag = p.reachable
          ? `<span class="hud-tag cyan">${p.reported_active ? "ACTIVE" : "ONLINE"}</span>`
          : `<span class="hud-tag red">UNREACHABLE</span>`;
        const seen = p.last_seen_age_sec !== null ? `${p.last_seen_age_sec}s AGO` : "NEVER";
        return `
          <tr>
            <td>${tag}</td>
            <td class="mono"><strong>${escapeHtml(p.node_id)}</strong></td>
            <td class="mono">${escapeHtml(p.priority)}</td>
            <td class="mono">${escapeHtml(p.wg_ip_v4)} · ${escapeHtml(p.wg_ip_v6)}</td>
            <td class="mono">${escapeHtml(p.endpoint || "—")}</td>
            <td class="mono">${escapeHtml(seen)}</td>
            <td>
              <div class="action-group">
                <button class="hud-btn primary sm" data-action="ssoJump" data-a0="hub" data-a1="${escapeHtml(p.node_id)}" title="Open Peer Hub Web UI via 1-Click SSO">OPEN HUB</button>
                <button class="hud-btn ghost sm" data-action="probeRemoteNode" data-a0="hub" data-a1="${escapeHtml(p.node_id)}" title="Probe Peer Hub over wg-ha">PROBE</button>
              </div>
            </td>
          </tr>`;
      })
      .join("");
  }

  const logEl = document.getElementById("ha-events-log");
  if (!ha.events || !ha.events.length) {
    logEl.textContent = "NO FAILOVER OR SYNC EVENTS RECORDED YET.";
  } else {
    logEl.textContent = ha.events
      .map((ev) => `[${new Date(ev.timestamp * 1000).toISOString()}] ${ev.node} :: ${ev.event} — ${ev.detail}`)
      .join("\n");
  }
}

function renderSpokesTable() {
  syncLanSpokeSelector();
  syncTraceSpokeSelectors();
  const tbody = document.getElementById("spokes-tbody");
  if (!state.spokes.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">NO SPOKES REGISTERED. CLICK "+ ADD SPOKE" TO PROVISION SITES.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.spokes
    .map((s) => {
      const tel = s.telemetry || {};
      let badge = `<span class="hud-tag muted">OFFLINE</span>`;
      if (!s.enabled) badge = `<span class="hud-tag red">DISABLED</span>`;
      else if (tel.status === "online") badge = `<span class="hud-tag cyan">ONLINE</span>`;
      else if (tel.status === "stale") badge = `<span class="hud-tag amber">STALE</span>`;

      const tagLabels = { ipv4: "V4", "ipv6-ula": "ULA", "ipv6-gua": "GUA", "ipv6-other": "V6" };
      const subnetsHtml = (s.subnet_tags || []).length
        ? s.subnet_tags
            .map(
              (t) =>
                `<span class="cidr-chip ${t.kind}"><span class="k">${tagLabels[t.kind] || "NET"}</span>${escapeHtml(t.cidr)}</span>`
            )
            .join("")
        : `<span class="panel-note">TUNNEL ONLY</span>`;

      const policy = s.route_to_all ? "ALL SPOKES" : `${s.allowed_spokes.length} SELECTED`;

      const rxMbps = Number(tel.rx_mbps || 0).toFixed(1);
      const txMbps = Number(tel.tx_mbps || 0).toFixed(1);
      const metric = tel.metric ?? 999;
      const quality = tel.quality ?? 0;
      const rttTxt = tel.rtt_ms != null ? `${Number(tel.rtt_ms).toFixed(1)}ms` : "—";
      const barCls = metric <= 45 ? "" : metric <= 120 ? "amber" : "red";

      return `
        <tr>
          <td>${badge}</td>
          <td>
            <strong class="mono">${escapeHtml(s.name)}</strong>
            ${s.failover_group ? ` <span class="hud-tag amber">${escapeHtml(s.failover_group.toUpperCase())}:${escapeHtml(s.failover_role || "A/B")}</span>` : ""}
            ${s.description ? `<div class="panel-note">${escapeHtml(s.description)}</div>` : ""}
          </td>
          <td class="mono">
            <div>${escapeHtml(s.tunnel_ip_v4)}</div>
            <div style="color:#5D7A94">${escapeHtml(s.tunnel_ip_v6)}</div>
          </td>
          <td>${subnetsHtml}</td>
          <td class="mono">
            <div>${escapeHtml(policy)}</div>
            <div style="color:#5D7A94;font-size:10px">${s.nat_masquerade ? "V4 NAT / V6 ROUTED" : "PURE ROUTED"}</div>
          </td>
          <td class="mono">
            <div style="color:#3BE8FF">&darr;${rxMbps} / &uarr;${txMbps} Mbps</div>
            <div style="color:#5D7A94;font-size:10px">
              M:${metric} · ${rttTxt}
              <span class="metric-bar"><span class="metric-bar-fill ${barCls}" style="width:${quality}%"></span></span>
            </div>
          </td>
          <td class="mono">${formatBytes(tel.rx_bytes)} / ${formatBytes(tel.tx_bytes)}</td>
          <td>
            <div class="action-group">
              <button class="hud-btn primary sm" data-action="openConfigModal" data-a0="${escapeHtml(s.id)}">CONFIG</button>
              <button class="hud-btn primary sm" data-action="ssoJump" data-a0="spoke" data-a1="${escapeHtml(s.id)}" title="Connect to Spoke Web UI via 1-Click SSO">OPEN UI</button>
              <button class="hud-btn ghost sm" data-action="probeRemoteNode" data-a0="spoke" data-a1="${escapeHtml(s.id)}" title="Probe Spoke directly over wg0 tunnel">PROBE WG0</button>
              <button class="hud-btn ghost sm" data-action="openSpokeModal" data-a0="${escapeHtml(s.id)}">EDIT</button>
              <button class="hud-btn ghost sm" data-action="toggleSpoke" data-a0="${escapeHtml(s.id)}" data-a1="${!s.enabled}">${s.enabled ? "PAUSE" : "ENABLE"}</button>
              <button class="hud-btn danger sm" data-action="deleteSpoke" data-a0="${escapeHtml(s.id)}" data-a1="${escapeHtml(s.name)}">DEL</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

function renderTopology() {
  if (state.viewMode === "3d") {
    return renderTopology3DRack();
  }
  const svg = document.getElementById("topology-svg");
  const hub = state.status?.hub;
  const ha = state.status?.ha;
  if (!hub) return;

  const W = 1200;
  const H = 440;
  const cx = 600;
  const cy = 205;
  const spokes = state.spokes;
  const parts = [];
  const isAA = (ha?.ha_mode || "active-active") === "active-active";

  parts.push(`
    <defs>
      <filter id="glow-cyan" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="2.6" result="blur" />
        <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
      </filter>
      <filter id="glow-amber" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="2.0" result="blur" />
        <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
      </filter>
      <radialGradient id="radar-bg" cx="50%" cy="50%" r="55%">
        <stop offset="0%" stop-color="#0E2240" stop-opacity="0.78" />
        <stop offset="100%" stop-color="#04070D" stop-opacity="1" />
      </radialGradient>
      <linearGradient id="sw-front-metal" x1="0%" y1="0%" x2="0%" y2="100%">
        <stop offset="0%" stop-color="#1A2940" />
        <stop offset="18%" stop-color="#111C2E" />
        <stop offset="85%" stop-color="#0B1322" />
        <stop offset="100%" stop-color="#070C17" />
      </linearGradient>
      <linearGradient id="sw-ear-metal" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#24354F" />
        <stop offset="50%" stop-color="#354B6B" />
        <stop offset="100%" stop-color="#1B2A40" />
      </linearGradient>
    </defs>
    <rect width="${W}" height="${H}" fill="url(#radar-bg)" />
  `);

  // Technical HUD grid & concentric radar rings centered on the Hub Cluster
  for (let x = 80; x < W; x += 80) {
    parts.push(`<line x1="${x}" y1="0" x2="${x}" y2="${H}" stroke="#0F1C31" stroke-width="1" />`);
  }
  for (let y = 50; y < H; y += 50) {
    parts.push(`<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#0F1C31" stroke-width="1" />`);
  }
  parts.push(`<circle cx="${cx}" cy="${cy}" r="145" fill="none" stroke="#1A3254" stroke-dasharray="3 5" />`);
  parts.push(`<circle cx="${cx}" cy="${cy}" r="260" fill="none" stroke="#14233B" stroke-dasharray="2 7" />`);
  parts.push(`<circle cx="${cx}" cy="${cy}" r="380" fill="none" stroke="#101C30" stroke-dasharray="2 9" />`);

  parts.push(`<text x="14" y="18" fill="#5D7A94" font-size="9.5" font-family="monospace">SECTOR // ${isAA ? "ACTIVE/ACTIVE" : "ACTIVE/STANDBY"} HUB CORE · WG-HA FULL-MESH TRANSIT</text>`);
  parts.push(`<text x="${W - 14}" y="18" text-anchor="end" fill="#5D7A94" font-size="9.5" font-family="monospace">LED: [LNK] [TX/RX] [PQC] · METRIC = 10 + 1.5*RTT + BW_COST</text>`);

  // Build unified list of ALL Hub nodes positioned together in the CENTER
  const localHubNode = {
    node_id: ha?.node_id || "hub-1",
    priority: ha?.priority ?? 100,
    wg_ip_v4: ha?.wg_ha_local_v4?.split("/")[0] || hub.tunnel_ip_v4,
    active: Boolean(ha?.is_active ?? true),
    is_local: true,
    is_leader: Boolean(ha?.is_config_leader ?? true),
  };
  const allHubs = [
    localHubNode,
    ...(ha?.peers || []).map((p) => ({
      node_id: p.node_id,
      priority: p.priority,
      wg_ip_v4: p.wg_ip_v4 || "—",
      active: isAA ? Boolean(p.reachable) : Boolean(p.reported_active),
      reachable: Boolean(p.reachable),
      is_local: false,
      is_leader: false,
    })),
  ].sort((a, b) => b.priority - a.priority);

  // Arrange ALL Hubs tightly in the CENTER (1 -> center, 2 -> side-by-side, 3 -> centered triangle, 4+ -> compact ring)
  const hubCoords = {};
  const hubPositions = allHubs.map((h, i) => {
    let hx = cx;
    let hy = cy;
    if (allHubs.length === 2) {
      hx = cx + (i === 0 ? -96 : 96);
      hy = cy;
    } else if (allHubs.length === 3) {
      const pts = [
        [cx, cy - 48],      // HUB-1 top of central triangle
        [cx - 94, cy + 36], // HUB-2 bottom-left of central triangle
        [cx + 94, cy + 36], // HUB-3 bottom-right of central triangle
      ];
      [hx, hy] = pts[i];
    } else if (allHubs.length > 3) {
      const rad = (2 * Math.PI * i) / allHubs.length - Math.PI / 2;
      hx = cx + Math.cos(rad) * 105;
      hy = cy + Math.sin(rad) * 66;
    }
    const pos = { ...h, x: hx, y: hy };
    hubCoords[h.node_id] = pos;
    return pos;
  });

  // Central Hub Core Cluster Enclosure Frame
  parts.push(`
    <g>
      <rect x="${cx - 190}" y="${cy - 102}" width="380" height="196" fill="rgba(8,19,36,0.58)" stroke="#3BE8FF" stroke-width="1" stroke-dasharray="6 4" opacity="0.72" />
      <path d="M${cx - 190} ${cy - 88} L${cx - 190} ${cy - 102} L${cx - 176} ${cy - 102} M${cx + 176} ${cy - 102} L${cx + 190} ${cy - 102} L${cx + 190} ${cy - 88} M${cx - 190} ${cy + 80} L${cx - 190} ${cy + 94} L${cx - 176} ${cy + 94} M${cx + 176} ${cy + 94} L${cx + 190} ${cy + 94} L${cx + 190} ${cy + 80}" fill="none" stroke="#3BE8FF" stroke-width="2.2" />
      <text x="${cx}" y="${cy - 84}" text-anchor="middle" fill="#3BE8FF" font-size="9" font-family="monospace" font-weight="700">CENTRAL HA HUB CORE (${allHubs.length} NODES · ${isAA ? "ACTIVE/ACTIVE" : "ACTIVE/STANDBY"})</text>
      <text x="${cx}" y="${cy + 84}" text-anchor="middle" fill="#5D7A94" font-size="8.5" font-family="monospace">WG0: ${escapeHtml(hub.tunnel_ip_v4)} · ${escapeHtml(hub.tunnel_ip_v6)} · WG-HA FULL MESH</text>
    </g>
  `);

  // Draw glowing wg-ha Full-Mesh lines connecting all centered Hubs
  for (let i = 0; i < hubPositions.length; i++) {
    for (let j = i + 1; j < hubPositions.length; j++) {
      const a = hubPositions[i];
      const b = hubPositions[j];
      const meshCol = isAA ? "#3BE8FF" : "#FFB020";
      parts.push(`<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${meshCol}" stroke-width="1.6" opacity="0.85" class="link-flow-ha" />`);
    }
  }

  // Docked OpenVPN & SoftEther Gateways (top-left & top-right of central Hub Core)
  const gws = state.status?.gateways || {};
  const docked = [];
  if (gws.openvpn?.enabled) {
    docked.push({
      label: `OPENVPN :${gws.openvpn.port}`,
      sub: `${gws.openvpn.subnet_v4} · ${gws.openvpn.connected_clients || 0} CLIENTS`,
      running: gws.openvpn.running,
      gx: cx - 325,
      gy: 48,
    });
  }
  if (gws.softether?.enabled) {
    docked.push({
      label: `SOFTETHER :${gws.softether.port}`,
      sub: `${gws.softether.virtual_hub} · ${(gws.softether.users || []).length} USERS`,
      running: gws.softether.running,
      gx: cx + 325,
      gy: 48,
    });
  }
  docked.forEach((g) => {
    const gCol = g.running ? "#67F5B8" : "#3BE8FF";
    parts.push(`<line x1="${cx + (g.gx < cx ? -196 : 196)}" y1="${cy - 68}" x2="${g.gx}" y2="${g.gy + 18}" stroke="${gCol}" stroke-width="1.2" class="link-flow" />`);
    parts.push(`
      <g transform="translate(${g.gx - 88}, ${g.gy - 18})">
        <rect width="176" height="36" fill="#081324" stroke="${gCol}" stroke-width="1" />
        <circle cx="11" cy="12" r="3" fill="${gCol}" class="led-online" />
        <text x="20" y="15" fill="${gCol}" font-size="9.2" font-family="monospace" font-weight="700">${escapeHtml(g.label)}</text>
        <text x="10" y="28" fill="#8FAAC2" font-size="8.5" font-family="monospace">${escapeHtml(g.sub.slice(0, 28))}</text>
      </g>
    `);
  });

  // Render Spokes around the Central Hub Core, each linked directly to its active Hub
  spokes.forEach((s, idx) => {
    let sx, sy;
    if (spokes.length === 1) {
      sx = cx + 410;
      sy = cy;
    } else if (spokes.length === 2) {
      sx = idx === 0 ? cx - 415 : cx + 415;
      sy = cy + 12;
    } else if (spokes.length === 3) {
      const spokePts = [
        [cx + 465, cy + 4],  // Right (Berlin)
        [cx, cy + 182],      // Bottom (Munich)
        [cx - 465, cy + 4],  // Left (Frankfurt)
      ];
      [sx, sy] = spokePts[idx];
    } else {
      const rad = (2 * Math.PI * idx) / spokes.length;
      sx = cx + Math.cos(rad) * 425;
      sy = cy + Math.sin(rad) * 160;
    }

    const targetHub = hubCoords[s.connected_hub] || hubPositions[idx % hubPositions.length];
    const tel = s.telemetry || {};
    const status = !s.enabled ? "disabled" : (tel.status || "offline");
    const online = status === "online";
    const stale = status === "stale";
    const color = online ? "#3BE8FF" : stale ? "#FFB020" : "#FF3B4E";
    const rxMbps = Number(tel.rx_mbps || 0);
    const txMbps = Number(tel.tx_mbps || 0);
    const totalMbps = rxMbps + txMbps;
    const metric = tel.metric ?? 999;
    const rttTxt = tel.rtt_ms != null ? `${Number(tel.rtt_ms).toFixed(1)}ms` : "";

    // Link from Spoke directly to its connected Hub inside the Central Cluster
    parts.push(`<line x1="${targetHub.x}" y1="${targetHub.y}" x2="${sx}" y2="${sy}" stroke="${color}" stroke-width="${online ? 1.4 : 1.0}" opacity="0.38" />`);
    if (online) {
      const flowCls = totalMbps >= 100 ? "link-flow-fast" : "link-flow";
      parts.push(`<line x1="${targetHub.x}" y1="${targetHub.y}" x2="${sx}" y2="${sy}" stroke="${color}" stroke-width="2.1" filter="url(#glow-cyan)" class="${flowCls}" />`);
    }

    // Mid-link Speed & Metric Telemetry Pill (placed cleanly in the open gap between Core and Spoke)
    let mx, my;
    if (sx > cx + 220) {
      mx = cx + 270;
      my = cy + 4;
    } else if (sx < cx - 220) {
      mx = cx - 270;
      my = cy + 4;
    } else {
      mx = cx;
      my = cy + 118;
    }
    const speedStr = online || stale
      ? `${totalMbps.toFixed(0)}M · ${rttTxt || "—"} · M:${metric}`
      : `NO LINK · M:999`;
    parts.push(`
      <g transform="translate(${mx - 66}, ${my - 10})">
        <rect width="132" height="20" fill="#05080F" stroke="${color}" stroke-width="0.9" opacity="0.96" />
        <text x="66" y="13" text-anchor="middle" fill="${color}" font-size="8.6" font-family="monospace" font-weight="700">${escapeHtml(speedStr)}</text>
      </g>
    `);

    const ledLnk = online ? "led-online" : stale ? "led-stale" : "led-alarm";
    const ledTx = online ? (totalMbps >= 100 ? "led-tx-high" : "led-tx-mid") : "";
    const ledPqc = s.enabled ? "led-online" : "led-alarm";
    const v4Lan = (s.lan_subnets || []).find((c) => !c.includes(":")) || "—";
    const v6Ula = (s.lan_subnets || []).find((c) => c.toLowerCase().startsWith("fd") || c.toLowerCase().startsWith("fc")) || "—";
    const v6Gua = (s.lan_subnets || []).find((c) => c.includes(":") && !c.toLowerCase().startsWith("fd") && !c.toLowerCase().startsWith("fc")) || "";
    const spokePorts = drawSwitchPortBank(10, 66, 8, 2, { online, accentCol: color, compact: true, showConsole: true });

    parts.push(`
      <g transform="translate(${sx - 118}, ${sy - 46})" style="cursor:pointer" data-action="openConfigModal" data-a0="${escapeHtml(s.id)}">
        <!-- 19" Rack Mounting Ears -->
        <rect x="-7" y="4" width="7" height="84" rx="1" fill="url(#sw-ear-metal)" stroke="${color}" stroke-width="0.7" />
        <circle cx="-3.5" cy="14" r="1.8" fill="#060B14" stroke="#6B85A8" stroke-width="0.6" />
        <circle cx="-3.5" cy="78" r="1.8" fill="#060B14" stroke="#6B85A8" stroke-width="0.6" />
        <rect x="236" y="4" width="7" height="84" rx="1" fill="url(#sw-ear-metal)" stroke="${color}" stroke-width="0.7" />
        <circle cx="239.5" cy="14" r="1.8" fill="#060B14" stroke="#6B85A8" stroke-width="0.6" />
        <circle cx="239.5" cy="78" r="1.8" fill="#060B14" stroke="#6B85A8" stroke-width="0.6" />
        <!-- Brushed Enterprise Switch Chassis -->
        <rect width="236" height="92" rx="2" fill="url(#sw-front-metal)" stroke="${color}" stroke-width="1.35" />
        <line x1="2" y1="2" x2="234" y2="2" stroke="#4D6C94" stroke-width="0.7" opacity="0.5" />
        <!-- Status LED Strip -->
        <circle cx="12" cy="13" r="3" fill="${color}" class="${ledLnk}" />
        <circle cx="22" cy="13" r="3" fill="${online ? "#67F5B8" : "#26364F"}" class="${ledTx}" />
        <circle cx="32" cy="13" r="3" fill="${s.enabled ? "#3BE8FF" : "#FF3B4E"}" class="${ledPqc}" />
        <text x="42" y="16" fill="#D5ECFA" font-size="10.5" font-family="monospace" font-weight="700">${escapeHtml(s.name.toUpperCase().slice(0, 15))}</text>
        <text x="228" y="16" text-anchor="end" fill="${color}" font-size="8.5" font-family="monospace" font-weight="700">${escapeHtml(targetHub.node_id.toUpperCase())}</text>
        <!-- Recessed OLED Telemetry Screen -->
        <rect x="8" y="21" width="220" height="41" rx="1.5" fill="#050A14" stroke="#1E3557" stroke-width="0.9" />
        <text x="14" y="33" fill="${color}" font-size="9" font-family="monospace">${escapeHtml(s.tunnel_ip_v4)} · ${escapeHtml(s.tunnel_ip_v6)}</text>
        <text x="14" y="45" fill="#8FAAC2" font-size="8.8" font-family="monospace">V4: ${escapeHtml(v4Lan)}  &darr;${rxMbps.toFixed(0)} &uarr;${txMbps.toFixed(0)}M</text>
        <text x="14" y="57" fill="${v6Gua ? "#67F5B8" : "#FFB020"}" font-size="8.6" font-family="monospace">${v6Gua ? `GUA: ${escapeHtml(v6Gua)}` : `ULA: ${escapeHtml(v6Ula)}`}</text>
        <!-- Realistic Switch Front-Panel Ports (CON + 8x RJ45 + 2x SFP+) -->
        ${spokePorts}
      </g>
    `);
  });

  // Render optional Direct Spoke-to-Spoke Links (glowing emerald P2P line)
  const count = spokes.length;
  const spokePosById = {};
  spokes.forEach((s, idx) => {
    let sx, sy;
    if (count === 1) { sx = cx + 430; sy = cy; }
    else if (count === 2) { sx = idx === 0 ? cx - 445 : cx + 445; sy = cy; }
    else {
      const angle = (360 / count) * idx - 90;
      const rad = (angle * Math.PI) / 180;
      sx = cx + Math.cos(rad) * 425;
      sy = cy + Math.sin(rad) * 160;
    }
    spokePosById[s.id] = { x: sx, y: sy };
  });
  (state.directLinks || []).forEach((dl) => {
    if (!dl.enabled) return;
    const pa = spokePosById[dl.spoke_a_id];
    const pb = spokePosById[dl.spoke_b_id];
    if (!pa || !pb) return;
    const midX = (pa.x + pb.x) / 2;
    const midY = Math.min(pa.y, pb.y) - 96;
    parts.push(`<path d="M ${pa.x} ${pa.y - 42} Q ${midX} ${midY} ${pb.x} ${pb.y - 42}" fill="none" stroke="#67F5B8" stroke-width="2" stroke-dasharray="6,4" opacity="0.9" />`);
    parts.push(`
      <g transform="translate(${midX - 74}, ${midY + 8})">
        <rect width="148" height="18" fill="#05080F" stroke="#67F5B8" stroke-width="1" />
        <text x="74" y="12" text-anchor="middle" fill="#67F5B8" font-size="8.2" font-family="monospace" font-weight="700">WG-DIRECT M:${dl.metric_direct} (FB:HUB)</text>
      </g>
    `);
  });

  // Render the Centered Hub Switches ON TOP of link endpoints for crisp visual layering
  hubPositions.forEach((h) => {
    const col = h.active ? "#3BE8FF" : "#FFB020";
    const ledCls = h.active ? "led-online" : "led-stale";
    const badgeTxt = h.active ? (h.is_leader ? "ACTIVE*" : "ACTIVE") : "STANDBY";
    const hubPorts = drawSwitchPortBank(8, 30, 6, 2, { online: h.active, accentCol: col, compact: true, showConsole: false });
    parts.push(`
      <g transform="translate(${h.x - 88}, ${h.y - 28})">
        <!-- Mini 19" Rack Ears -->
        <rect x="-5" y="3" width="5" height="50" rx="1" fill="url(#sw-ear-metal)" stroke="${col}" stroke-width="0.6" />
        <circle cx="-2.5" cy="10" r="1.3" fill="#050A12" />
        <circle cx="-2.5" cy="46" r="1.3" fill="#050A12" />
        <rect x="176" y="3" width="5" height="50" rx="1" fill="url(#sw-ear-metal)" stroke="${col}" stroke-width="0.6" />
        <circle cx="178.5" cy="10" r="1.3" fill="#050A12" />
        <circle cx="178.5" cy="46" r="1.3" fill="#050A12" />
        <!-- Brushed Core Switch Chassis -->
        <rect width="176" height="56" rx="2" fill="url(#sw-front-metal)" stroke="${col}" stroke-width="${h.is_leader ? 1.8 : 1.3}" filter="${h.active ? "url(#glow-cyan)" : "url(#glow-amber)"}" />
        <line x1="2" y1="2" x2="174" y2="2" stroke="#5E85B3" stroke-width="0.6" opacity="0.55" />
        <circle cx="11" cy="12" r="2.8" fill="${col}" class="${ledCls}" />
        <circle cx="20" cy="12" r="2.8" fill="${h.active ? "#67F5B8" : "#26364F"}" class="${h.active ? "led-tx-high" : ""}" />
        <text x="28" y="15" fill="${col}" font-size="9.5" font-family="monospace" font-weight="700">${escapeHtml(h.node_id.toUpperCase())} [P${h.priority}]</text>
        <text x="169" y="15" text-anchor="end" fill="#67F5B8" font-size="7.8" font-family="monospace" font-weight="700">${badgeTxt}</text>
        <text x="11" y="25" fill="#8FAAC2" font-size="7.8" font-family="monospace">WG-HA: ${escapeHtml(h.wg_ip_v4)}</text>
        ${hubPorts}
      </g>
    `);
  });

  svg.innerHTML = parts.join("");
}

// ============================================================================
// REALISTIC ENTERPRISE SWITCH PORT BANK (RJ45 COPPER + CONSOLE + SFP+ FIBER)
// ============================================================================
function drawSwitchPortBank(x, y, rj45Count = 8, sfpCount = 2, { online = true, accentCol = "#3BE8FF", compact = true, showConsole = false } = {}) {
  const pw = compact ? 12 : 14;
  const ph = compact ? 11 : 13;
  const gap = 2.5;
  const groupGap = 5;
  let curX = x + 4;
  const items = [];

  // Console RJ45 port (Cisco/Enterprise cyan-blue outline)
  if (showConsole) {
    items.push(`
      <rect x="${curX}" y="${y + 4}" width="${pw}" height="${ph}" rx="1" fill="#030710" stroke="#2D9CDB" stroke-width="0.9" />
      <rect x="${curX + 3}" y="${y + 4}" width="${pw - 6}" height="2.4" fill="#1E6A99" />
      <text x="${curX + pw / 2}" y="${y + 3}" text-anchor="middle" fill="#4DB8FF" font-size="4.6" font-family="monospace">CON</text>
    `);
    curX += pw + groupGap;
  }

  // RJ45 Copper Port Banks (grouped in blocks of 4 with gold contact pins & dual micro-LEDs)
  for (let i = 0; i < rj45Count; i++) {
    if (i > 0 && i % 4 === 0) curX += groupGap;
    const isLit = online && (i < 4 || i % 2 === 0);
    const led1Col = isLit ? "#2EE59D" : "#1B2A3E";
    const led2Col = isLit ? (i % 3 === 0 ? "#FFB020" : accentCol) : "#172336";
    const actCls = isLit ? (i % 2 === 0 ? "led-tx-high" : "led-tx-mid") : "";
    items.push(`
      <!-- Port #${i + 1} dual micro-LEDs -->
      <rect x="${curX + 1}" y="${y + 1.2}" width="3.2" height="2" rx="0.4" fill="${led1Col}" />
      <rect x="${curX + pw - 4.2}" y="${y + 1.2}" width="3.2" height="2" rx="0.4" fill="${led2Col}" class="${actCls}" />
      <!-- RJ45 metallic cage + notched socket + gold pins -->
      <rect x="${curX}" y="${y + 4}" width="${pw}" height="${ph}" rx="1" fill="#03060D" stroke="#3B5373" stroke-width="0.85" />
      <rect x="${curX + 2.5}" y="${y + 5.5}" width="${pw - 5}" height="${ph - 4}" fill="#09111E" />
      <rect x="${curX + 3.5}" y="${y + 4}" width="${pw - 7}" height="2.2" fill="#03060D" />
      <line x1="${curX + 3}" y1="${y + 13}" x2="${curX + pw - 3}" y2="${y + 13}" stroke="#C99B3B" stroke-width="1" stroke-dasharray="1.1 0.9" opacity="0.85" />
    `);
    curX += pw + gap;
  }

  // SFP+ / SFP28 Optical Fiber Uplink Cages with glowing LC duplex transceivers
  curX += groupGap;
  const sfpW = compact ? 15 : 17;
  for (let s = 0; s < sfpCount; s++) {
    const sfpLit = online && s === 0;
    const sfpLed = sfpLit ? accentCol : online ? "#67F5B8" : "#1B2A3E";
    items.push(`
      <rect x="${curX}" y="${y + 3.5}" width="${sfpW}" height="${ph + 1}" rx="1" fill="#132238" stroke="#6E8DB5" stroke-width="0.9" />
      <!-- LC duplex optical transceiver module -->
      <rect x="${curX + 2}" y="${y + 5.5}" width="4.8" height="${ph - 3}" rx="0.5" fill="#050A12" stroke="${sfpLit ? accentCol : "#2C4363"}" stroke-width="0.7" />
      <rect x="${curX + 8.2}" y="${y + 5.5}" width="4.8" height="${ph - 3}" rx="0.5" fill="#050A12" stroke="${sfpLit ? accentCol : "#2C4363"}" stroke-width="0.7" />
      <circle cx="${curX + sfpW / 2}" cy="${y + 1.8}" r="1.4" fill="${sfpLed}" class="${sfpLit ? "led-online" : ""}" />
    `);
    curX += sfpW + gap + 1;
  }

  const totalW = curX - x + 2;
  return `
    <g>
      <rect x="${x}" y="${y}" width="${totalW}" height="${ph + 7}" rx="1.5" fill="#070D19" stroke="#1E3352" stroke-width="0.8" />
      ${items.join("")}
    </g>
  `;
}

// ============================================================================
// OPTIONAL 3D ISOMETRIC RACK SERVER & SWITCH TOPOLOGY VIEW
// ============================================================================
function drawIsoBlade(x, y, w, h, d, strokeCol, fillFront, label, sublabel, badge, leds, clickableId = null, opts = {}) {
  // Realistic 3D isometric 1U/2U enterprise switch chassis
  const dx = d;
  const dy = -Math.round(d * 0.52);
  const topPts = `${x},${y} ${x + dx},${y + dy} ${x + w + dx},${y + dy} ${x + w},${y}`;
  const sidePts = `${x + w},${y} ${x + w + dx},${y + dy} ${x + w + dx},${y + h + dy} ${x + w},${y + h}`;
  const clickAttr = clickableId ? `style="cursor:pointer" data-action="openConfigModal" data-a0="${escapeHtml(clickableId)}"` : "";
  const isOnline = opts.online !== false;
  const rj45 = opts.rj45 ?? (h >= 60 ? 8 : 6);
  const sfp = opts.sfp ?? 2;

  const ledSvg = leds
    .map(
      (l, i) =>
        `<circle cx="${x + 11 + i * 9}" cy="${y + 11}" r="2.7" fill="${l.color}" class="${l.cls || ""}" />`
    )
    .join("");

  // Isometric top-panel cooling louvers
  let topLouvers = "";
  for (let lx = x + 24; lx < x + w - 24; lx += 14) {
    topLouvers += `<line x1="${lx}" y1="${y - 2}" x2="${lx + Math.round(dx * 0.65)}" y2="${y + Math.round(dy * 0.65) - 2}" stroke="#1E3659" stroke-width="1.2" opacity="0.6" />`;
  }

  // Right depth face cooling fan exhaust vents
  let sideVents = "";
  for (let vy = y + 6; vy < y + h - 6; vy += 6) {
    sideVents += `<line x1="${x + w + 3}" y1="${vy}" x2="${x + w + dx - 3}" y2="${vy + dy + 2}" stroke="#182C4A" stroke-width="1.1" opacity="0.7" />`;
  }

  // Realistic front-panel switch port bank
  const portY = h >= 60 ? y + h - 22 : y + h - 18;
  const portBank = drawSwitchPortBank(x + 8, portY, rj45, sfp, {
    online: isOnline,
    accentCol: strokeCol,
    compact: true,
    showConsole: h >= 60,
  });

  return `
    <g ${clickAttr} filter="url(#sw-shadow)">
      <!-- Isometric Metallic Top & Side Faces -->
      <polygon points="${topPts}" fill="url(#sw-top-metal)" stroke="${strokeCol}" stroke-width="0.9" opacity="0.96" />
      ${topLouvers}
      <polygon points="${sidePts}" fill="url(#sw-side-metal)" stroke="${strokeCol}" stroke-width="0.9" opacity="0.96" />
      ${sideVents}
      <!-- Brushed Front Faceplate -->
      <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="1.5" fill="url(#sw-front-metal)" stroke="${strokeCol}" stroke-width="1.35" />
      <line x1="${x + 2}" y1="${y + 1.5}" x2="${x + w - 2}" y2="${y + 1.5}" stroke="#5C82B0" stroke-width="0.6" opacity="0.55" />
      <!-- 19" Rack Mounting Ears & Silver Mounting Screws -->
      <rect x="${x - 6}" y="${y + 2}" width="6" height="${h - 4}" rx="1" fill="url(#sw-ear-metal)" stroke="${strokeCol}" stroke-width="0.7" />
      <circle cx="${x - 3}" cy="${y + 8}" r="1.5" fill="#060B14" stroke="#85A2C7" stroke-width="0.6" />
      <circle cx="${x - 3}" cy="${y + h - 8}" r="1.5" fill="#060B14" stroke="#85A2C7" stroke-width="0.6" />
      <rect x="${x + w}" y="${y + 2}" width="6" height="${h - 4}" rx="1" fill="url(#sw-ear-metal)" stroke="${strokeCol}" stroke-width="0.7" />
      <circle cx="${x + w + 3}" cy="${y + 8}" r="1.5" fill="#060B14" stroke="#85A2C7" stroke-width="0.6" />
      <circle cx="${x + w + 3}" cy="${y + h - 8}" r="1.5" fill="#060B14" stroke="#85A2C7" stroke-width="0.6" />
      <!-- Status LEDs & Model Silkscreen -->
      ${ledSvg}
      <text x="${x + 13 + leds.length * 9}" y="${y + 12.5}" fill="#D6EEFA" font-size="9.2" font-family="monospace" font-weight="700">${escapeHtml(label)}</text>
      <text x="${x + w - 7}" y="${y + 12.5}" text-anchor="end" fill="${strokeCol}" font-size="7.8" font-family="monospace" font-weight="700">${escapeHtml(badge)}</text>
      ${h >= 60
        ? `<text x="${x + 10}" y="${y + 27}" fill="#8FAAC2" font-size="8.2" font-family="monospace">${escapeHtml(sublabel)}</text>`
        : `<text x="${x + 10}" y="${y + 22.5}" fill="#7FA1C2" font-size="7" font-family="monospace">${escapeHtml(sublabel)}</text>`}
      <!-- Enterprise Switch Port Bank -->
      ${portBank}
    </g>
  `;
}

function renderTopology3DRack() {
  const svg = document.getElementById("topology-svg");
  const hub = state.status?.hub;
  const ha = state.status?.ha;
  if (!hub) return;

  const W = 1200;
  const H = 440;
  const cx = 600;
  const isAA = (ha?.ha_mode || "active-active") === "active-active";
  const parts = [];

  parts.push(`
    <defs>
      <filter id="glow-cyan" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="2.4" result="blur" />
        <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
      </filter>
      <filter id="sw-shadow" x="-15%" y="-15%" width="135%" height="135%">
        <feDropShadow dx="0" dy="5" stdDeviation="4" flood-color="#010308" flood-opacity="0.72" />
      </filter>
      <linearGradient id="rack-floor" x1="0%" y1="0%" x2="0%" y2="100%">
        <stop offset="0%" stop-color="#050B16" />
        <stop offset="100%" stop-color="#091528" />
      </linearGradient>
      <linearGradient id="sw-front-metal" x1="0%" y1="0%" x2="0%" y2="100%">
        <stop offset="0%" stop-color="#1B2C45" />
        <stop offset="22%" stop-color="#111D30" />
        <stop offset="85%" stop-color="#0A1322" />
        <stop offset="100%" stop-color="#060B15" />
      </linearGradient>
      <linearGradient id="sw-top-metal" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="#223859" />
        <stop offset="100%" stop-color="#0E1B30" />
      </linearGradient>
      <linearGradient id="sw-side-metal" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#0B1526" />
        <stop offset="100%" stop-color="#040811" />
      </linearGradient>
      <linearGradient id="sw-ear-metal" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#23354F" />
        <stop offset="50%" stop-color="#3A5275" />
        <stop offset="100%" stop-color="#19283D" />
      </linearGradient>
    </defs>
    <rect width="${W}" height="${H}" fill="url(#rack-floor)" />
  `);

  // Isometric floor grid lines for 3D datacenter depth
  for (let i = -8; i <= 14; i++) {
    const x1 = i * 95;
    parts.push(`<line x1="${x1}" y1="310" x2="${x1 - 220}" y2="${H}" stroke="#0F203A" stroke-width="1" />`);
  }
  for (let y = 320; y <= H; y += 24) {
    parts.push(`<line x1="0" y1="${y}" x2="${W}" y2="${y}" stroke="#0E1C33" stroke-width="1" />`);
  }

  parts.push(`<text x="14" y="18" fill="#5D7A94" font-size="9.5" font-family="monospace">3D DATACENTER RACK VIEW // ${isAA ? "ACTIVE/ACTIVE" : "ACTIVE/STANDBY"} HA CLUSTER + FIBER TELEMETRY</text>`);
  parts.push(`<text x="${W - 14}" y="18" text-anchor="end" fill="#5D7A94" font-size="9.5" font-family="monospace">19" HUB CABINET (CENTER) · BRANCH EDGE APPLIANCES · LIVE BLINKENLIGHTS</text>`);

  // Build Hub list for Central 3D 19" Rack Cabinet
  const allHubs = [
    {
      node_id: ha?.node_id || "hub-1",
      priority: ha?.priority ?? 100,
      wg_ip_v4: ha?.wg_ha_local_v4?.split("/")[0] || hub.tunnel_ip_v4,
      active: Boolean(ha?.is_active ?? true),
      is_leader: Boolean(ha?.is_config_leader ?? true),
    },
    ...(ha?.peers || []).map((p) => ({
      node_id: p.node_id,
      priority: p.priority,
      wg_ip_v4: p.wg_ip_v4 || "—",
      active: isAA ? Boolean(p.reachable) : Boolean(p.reported_active),
      is_leader: false,
    })),
  ].sort((a, b) => b.priority - a.priority);

  const gws = state.status?.gateways || {};
  const totalU = allHubs.length + (gws.openvpn?.enabled ? 1 : 0) + (gws.softether?.enabled ? 1 : 0);
  const rackX = cx - 124;
  const rackY = 44;
  const rackW = 248;
  const rackH = 336;
  const rackD = 34;

  // Draw 3D 19" Central Server Rack Cabinet Shell with Vertical Rails & U-Cage-Nut Holes
  const rTop = `${rackX},${rackY} ${rackX + rackD},${rackY - 18} ${rackX + rackW + rackD},${rackY - 18} ${rackX + rackW},${rackY}`;
  const rSide = `${rackX + rackW},${rackY} ${rackX + rackW + rackD},${rackY - 18} ${rackX + rackW + rackD},${rackY + rackH - 18} ${rackX + rackW},${rackY + rackH}`;
  let railHoles = "";
  for (let ry = rackY + 38; ry < rackY + rackH - 32; ry += 12) {
    railHoles += `<rect x="${rackX + 3}" y="${ry}" width="3" height="3" fill="#040812" stroke="#2D4A73" stroke-width="0.5" />`;
    railHoles += `<rect x="${rackX + rackW - 6}" y="${ry}" width="3" height="3" fill="#040812" stroke="#2D4A73" stroke-width="0.5" />`;
  }
  parts.push(`
    <g filter="url(#sw-shadow)">
      <polygon points="${rTop}" fill="url(#sw-top-metal)" stroke="#3BE8FF" stroke-width="1.2" />
      <polygon points="${rSide}" fill="url(#sw-side-metal)" stroke="#3BE8FF" stroke-width="1.1" />
      <rect x="${rackX}" y="${rackY}" width="${rackW}" height="${rackH}" rx="2" fill="#071020" stroke="#3BE8FF" stroke-width="1.6" filter="url(#glow-cyan)" />
      <!-- Left & Right 19" Vertical Mounting Rails -->
      <rect x="${rackX + 1}" y="${rackY + 32}" width="8" height="${rackH - 60}" fill="#122138" />
      <rect x="${rackX + rackW - 9}" y="${rackY + 32}" width="8" height="${rackH - 60}" fill="#122138" />
      ${railHoles}
      <!-- Top LCD Rack Header -->
      <rect x="${rackX + 8}" y="${rackY + 8}" width="${rackW - 16}" height="22" rx="1.5" fill="#040A15" stroke="#1E3557" stroke-width="1" />
      <text x="${cx}" y="${rackY + 22}" text-anchor="middle" fill="#3BE8FF" font-size="9.5" font-family="monospace" font-weight="700">19" HA HUB RACK // ${totalU}U ${isAA ? "ACTIVE/ACTIVE" : "FAILOVER"}</text>
    </g>
  `);

  // Stack 3D Hub Switches inside Central Rack
  const hubBladeAnchors = {};
  let bladeY = rackY + 38;
  allHubs.forEach((h) => {
    const col = h.active ? "#3BE8FF" : "#FFB020";
    const leds = [
      { color: col, cls: h.active ? "led-online" : "led-stale" },
      { color: h.active ? "#67F5B8" : "#26364F", cls: h.active ? "led-tx-high" : "" },
      { color: "#3BE8FF", cls: "led-online" },
    ];
    parts.push(
      drawIsoBlade(
        rackX + 14,
        bladeY,
        rackW - 28,
        44,
        12,
        col,
        "#0C1B33",
        `${h.node_id.toUpperCase()} [P${h.priority}]`,
        `WG-HA ${h.wg_ip_v4} · WG0 ${hub.tunnel_ip_v4}`,
        h.is_leader ? "ACTIVE*" : h.active ? "ACTIVE" : "STANDBY",
        leds,
        null,
        { online: h.active, rj45: 8, sfp: 2 }
      )
    );
    hubBladeAnchors[h.node_id] = { lx: rackX, rx: rackX + rackW + rackD, y: bladeY + 24 };
    bladeY += 50;
  });

  // Stack Gateway Blades (OpenVPN & SoftEther) inside Central Rack
  if (gws.openvpn?.enabled) {
    parts.push(
      drawIsoBlade(
        rackX + 14,
        bladeY + 4,
        rackW - 28,
        42,
        12,
        "#67F5B8",
        "#0A1D2B",
        `OPENVPN :${gws.openvpn.port}`,
        `${gws.openvpn.subnet_v4} · ${gws.openvpn.connected_clients || 0} CLIENTS`,
        "TUN0 LIVE",
        [
          { color: "#67F5B8", cls: "led-online" },
          { color: "#3BE8FF", cls: "led-tx-mid" },
        ],
        null,
        { online: true, rj45: 6, sfp: 2 }
      )
    );
    bladeY += 48;
  }
  if (gws.softether?.enabled) {
    parts.push(
      drawIsoBlade(
        rackX + 14,
        bladeY + 4,
        rackW - 28,
        42,
        12,
        "#67F5B8",
        "#0A1D2B",
        `SOFTETHER :${gws.softether.port}`,
        `${gws.softether.virtual_hub} · ${(gws.softether.users || []).length} USERS`,
        "TAP_SE",
        [
          { color: "#67F5B8", cls: "led-online" },
          { color: "#FFB020", cls: "led-tx-mid" },
        ],
        null,
        { online: true, rj45: 6, sfp: 2 }
      )
    );
  }

  // Bottom Rack PQC Telemetry Strip
  parts.push(`
    <rect x="${rackX + 10}" y="${rackY + rackH - 26}" width="${rackW - 20}" height="18" fill="#040914" stroke="#1E3557" stroke-width="1" />
    <text x="${cx}" y="${rackY + rackH - 14}" text-anchor="middle" fill="#5D7A94" font-size="8.5" font-family="monospace">ML-KEM-1024/768 · ML-DSA-87 · WG-HA MESH</text>
  `);

  // Render 3D Spoke Rack Appliances on Left & Right Wings with glowing curved fiber cables
  const spokes = state.spokes;
  spokes.forEach((s, idx) => {
    const isRight = idx % 2 === 0;
    const colIdx = Math.floor(idx / 2);
    const sx = isRight ? cx + 310 : cx - 548;
    const sy = 76 + colIdx * 124;
    const sw = 230;
    const sh = 74;

    const tel = s.telemetry || {};
    const status = !s.enabled ? "disabled" : (tel.status || "offline");
    const online = status === "online";
    const stale = status === "stale";
    const col = online ? "#3BE8FF" : stale ? "#FFB020" : "#FF3B4E";
    const rxMbps = Number(tel.rx_mbps || 0);
    const txMbps = Number(tel.tx_mbps || 0);
    const totalMbps = rxMbps + txMbps;
    const metric = tel.metric ?? 999;
    const rttTxt = tel.rtt_ms != null ? `${Number(tel.rtt_ms).toFixed(1)}ms` : "—";

    const targetHubId = s.connected_hub || allHubs[idx % allHubs.length].node_id;
    const anchor = hubBladeAnchors[targetHubId] || { lx: rackX, rx: rackX + rackW + rackD, y: rackY + 70 };
    const x1 = isRight ? anchor.rx : anchor.lx;
    const y1 = anchor.y;
    const x2 = isRight ? sx - 5 : sx + sw + 24;
    const y2 = sy + sh / 2;
    const midX = (x1 + x2) / 2;
    const pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;

    parts.push(`<path d="${pathD}" fill="none" stroke="${col}" stroke-width="1.3" opacity="0.35" />`);
    if (online) {
      const flowCls = totalMbps >= 100 ? "link-flow-fast" : "link-flow";
      parts.push(`<path d="${pathD}" fill="none" stroke="${col}" stroke-width="2.2" filter="url(#glow-cyan)" class="${flowCls}" />`);
    }

    // Fiber Cable Telemetry Tag
    const tagY = (y1 + y2) / 2;
    const tagStr = online || stale ? `${totalMbps.toFixed(0)}M · ${rttTxt} · M:${metric}` : `DOWN · M:999`;
    parts.push(`
      <g transform="translate(${midX - 62}, ${tagY - 10})">
        <rect width="124" height="20" fill="#05080F" stroke="${col}" stroke-width="0.9" opacity="0.96" />
        <text x="62" y="13" text-anchor="middle" fill="${col}" font-size="8.5" font-family="monospace" font-weight="700">${escapeHtml(tagStr)}</text>
      </g>
    `);

    const v4Lan = (s.lan_subnets || []).find((c) => !c.includes(":")) || "—";
    const v6Net = (s.lan_subnets || []).find((c) => c.includes(":")) || "—";
    const leds = [
      { color: col, cls: online ? "led-online" : stale ? "led-stale" : "led-alarm" },
      { color: online ? "#67F5B8" : "#26364F", cls: online ? (totalMbps >= 100 ? "led-tx-high" : "led-tx-mid") : "" },
      { color: s.enabled ? "#3BE8FF" : "#FF3B4E", cls: s.enabled ? "led-online" : "led-alarm" },
    ];
    parts.push(
      drawIsoBlade(
        sx,
        sy,
        sw,
        sh,
        22,
        col,
        "#0B162A",
        s.name.toUpperCase().slice(0, 15),
        `V4 ${v4Lan} · V6 ${v6Net.slice(0, 14)}`,
        `${targetHubId.toUpperCase()}`,
        leds,
        s.id,
        { online, rj45: 8, sfp: 2 }
      )
    );
    // Extra telemetry line inside 2U Spoke Switch
    parts.push(
      `<text x="${sx + 10}" y="${sy + 42}" fill="${col}" font-size="8.6" font-family="monospace">${escapeHtml(s.tunnel_ip_v4)} · &darr;${rxMbps.toFixed(0)} &uarr;${txMbps.toFixed(0)} Mbps · M:${metric}</text>`
    );
  });

  svg.innerHTML = parts.join("");
}

function renderRoutingOverview() {
  const tbody = document.getElementById("routing-overview-tbody");
  const filterVal = (document.getElementById("route-filter")?.value || "").trim().toLowerCase();
  const routes = state.routingOverview?.routes || [];
  const filtered = filterVal
    ? routes.filter((r) =>
        `${r.source} ${r.destination} ${r.target_cidr} ${r.cidr_kind} ${r.via} ${r.protocol}`
          .toLowerCase()
          .includes(filterVal)
      )
    : routes;

  const cntTag = document.getElementById("route-count-tag");
  if (cntTag) cntTag.textContent = `${filtered.length} / ${routes.length} ACTIVE ROUTES`;

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">NO MATCHING ROUTES.</td></tr>`;
    return;
  }

  const tagLabels = { ipv4: "V4", "ipv6-ula": "ULA", "ipv6-gua": "GUA", "ipv6-other": "V6" };
  tbody.innerHTML = filtered
    .map((r) => {
      const stCls = r.status === "LIVE" ? "cyan" : "amber";
      const hopCls = r.hop_type.includes("CROSS-HUB") || r.hop_type.includes("HA") ? "amber" : "cyan";
      return `
        <tr>
          <td><span class="hud-tag ${stCls}">${escapeHtml(r.status)}</span></td>
          <td class="mono"><strong>${escapeHtml(r.source)}</strong><div class="panel-note">${escapeHtml(r.source_nets.slice(0, 36))}</div></td>
          <td class="mono">
            <strong>${escapeHtml(r.destination)}</strong>
            <div><span class="cidr-chip ${r.cidr_kind}"><span class="k">${tagLabels[r.cidr_kind] || "NET"}</span>${escapeHtml(r.target_cidr)}</span></div>
          </td>
          <td class="mono">
            <span class="hud-tag ${hopCls}" style="margin-right:6px">${escapeHtml(r.hop_type)}</span>
            <span style="color:#C9E3F0">${escapeHtml(r.via)}</span>
          </td>
          <td class="mono" style="font-size:10.5px;color:#8FAAC2">${escapeHtml(r.protocol)}</td>
          <td class="mono">
            <strong>M:${escapeHtml(r.metric)}</strong>
            ${
              r.speedtest_dl_mbps != null
                ? `<div class="panel-note" style="color:var(--cyan)">&darr; ${r.speedtest_dl_mbps} / &uarr; ${r.speedtest_ul_mbps ?? 0} Mbps · ${r.speedtest_rtt_ms ?? "-"} ms</div>`
                : `<div class="panel-note">NO SPEEDTEST YET</div>`
            }
          </td>
        </tr>`;
    })
    .join("");
}

function closeModal(id) {
  document.getElementById(id).classList.add("hidden");
}

function renderAllowedSpokesCheckboxes(excludeId, selectedIds) {
  const list = document.getElementById("allowed-spokes-list");
  const peers = state.spokes.filter((s) => s.id !== excludeId);
  if (!peers.length) {
    list.innerHTML = `<span class="panel-note">NO OTHER SPOKES AVAILABLE.</span>`;
    return;
  }
  list.innerHTML = peers
    .map(
      (p) => `
      <label class="checkbox-row">
        <input type="checkbox" class="allowed-spoke-cb" value="${p.id}" ${selectedIds.includes(p.id) ? "checked" : ""} />
        <span>${escapeHtml(p.name)} (${escapeHtml(p.tunnel_ip_v4)})</span>
      </label>`
    )
    .join("");
}

window.openSpokeModal = function (spokeId = null) {
  const modal = document.getElementById("spoke-modal");
  document.getElementById("spoke-form-error").classList.add("hidden");
  const existing = spokeId ? state.spokes.find((s) => s.id === spokeId) : null;

  document.getElementById("spoke-modal-title").textContent = existing
    ? `EDIT SPOKE // ${existing.name.toUpperCase()}`
    : "PROVISION NEW SPOKE NODE";
  document.getElementById("spoke-id").value = existing ? existing.id : "";
  document.getElementById("spoke-name").value = existing ? existing.name : "";
  document.getElementById("spoke-ip-v4").value = existing ? existing.tunnel_ip_v4 : "";
  document.getElementById("spoke-ip-v6").value = existing ? existing.tunnel_ip_v6 : "";
  document.getElementById("spoke-subnets").value = existing ? existing.lan_subnets.join(", ") : "";
  document.getElementById("spoke-desc").value = existing ? existing.description : "";
  document.getElementById("spoke-iface").value = existing ? existing.lan_interface : "eth0";
  document.getElementById("spoke-keepalive").value = existing ? existing.persistent_keepalive : 15;
  document.getElementById("spoke-webui-url").value = existing ? (existing.webui_url || "") : "";
  if (document.getElementById("spoke-fg")) document.getElementById("spoke-fg").value = existing ? (existing.failover_group || "") : "";
  if (document.getElementById("spoke-frole")) document.getElementById("spoke-frole").value = existing ? (existing.failover_role || "") : "";
  if (document.getElementById("spoke-fprio")) document.getElementById("spoke-fprio").value = existing ? (existing.failover_priority ?? 100) : 100;
  document.getElementById("spoke-enabled").checked = existing ? existing.enabled : true;
  document.getElementById("spoke-route-all").checked = existing ? existing.route_to_all : true;
  document.getElementById("spoke-nat").checked = existing ? existing.nat_masquerade : false;

  renderAllowedSpokesCheckboxes(existing?.id || null, existing?.allowed_spokes || []);
  document.getElementById("allowed-spokes-wrap").classList.toggle(
    "hidden",
    document.getElementById("spoke-route-all").checked
  );
  modal.classList.remove("hidden");
};

window.toggleSpoke = async function (spokeId, enabled) {
  try {
    await api(`/api/spokes/${spokeId}`, { method: "PUT", body: JSON.stringify({ enabled }) });
    await refreshAll();
  } catch (err) {
    alert(err.message);
  }
};

window.deleteSpoke = async function (spokeId, name) {
  if (!confirm(`DELETE SPOKE "${name}" AND REMOVE ALL V4/V6 ROUTES?`)) return;
  try {
    await api(`/api/spokes/${spokeId}`, { method: "DELETE" });
    await refreshAll();
  } catch (err) {
    alert(err.message);
  }
};

window.openConfigModal = async function (spokeId) {
  try {
    const data = await api(`/api/spokes/${spokeId}/config`);
    document.getElementById("config-modal-title").textContent =
      `DEPLOYMENT BUNDLE // ${data.spoke_name.toUpperCase()}`;
    document.getElementById("config-wg-text").textContent = data.wg_conf;
    document.getElementById("config-compose-text").textContent = data.docker_compose;
    document.getElementById("btn-download-wg").href = `/api/spokes/${spokeId}/download`;

    const remoteList = data.remote_lans.length
      ? data.remote_lans
          .map(
            (r) =>
              `<li><span class="cidr-chip ${r.kind}"><span class="k">${r.kind.toUpperCase()}</span>${escapeHtml(r.cidr)}</span> &rarr; <strong>${escapeHtml(r.spoke)}</strong></li>`
          )
          .join("")
      : "<li>NO REMOTE SPOKE LANS REACHABLE YET.</li>";

    document.getElementById("config-routes-info").innerHTML = `
      <p><strong>DUAL-STACK LAN-TO-LAN ROUTING (IPV4 + IPV6 ULA &amp; GUA):</strong></p>
      <p>Configure static routes on the local site router for the following destination subnets pointing to the LAN IP of this Spoke container (IPv6 GUA/ULA uses pure routing without NAT):</p>
      <ul>${remoteList}</ul>
    `;
    document.getElementById("config-modal").classList.remove("hidden");
  } catch (err) {
    alert(err.message);
  }
};

async function loadDiagnostics() {
  try {
    const d = await api("/api/diagnostics");
    document.getElementById("diag-wg").textContent = d.wg_show || "(EMPTY)";
    document.getElementById("diag-wgha").textContent = d.wg_ha || "(INACTIVE)";
    document.getElementById("diag-routes-v4").textContent = d.ip_route_v4 || "(NONE)";
    document.getElementById("diag-routes-v6").textContent = d.ip_route_v6 || "(NONE)";
    document.getElementById("diag-ipt-v4").textContent = d.iptables_v4 || "(NONE)";
    document.getElementById("diag-ipt-v6").textContent = d.iptables_v6 || "(NONE)";
  } catch (err) {
    document.getElementById("diag-wg").textContent = err.message;
  }
}

// Event bindings
document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  const codeVal = (document.getElementById("login-totp")?.value || "").trim();
  const isRecovery = codeVal.includes("-") || codeVal.length >= 12;
  try {
    const res = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("login-user").value,
        password: document.getElementById("login-pass").value,
        totp_code: isRecovery ? "" : codeVal,
        recovery_code: isRecovery ? codeVal : "",
      }),
    });
    if (res && res.mfa_required) {
      document.getElementById("login-mfa-box")?.classList.remove("hidden");
      document.getElementById("login-totp")?.focus();
      errEl.textContent = "TOTP-MFA REQUIRED — ENTER 6-DIGIT CODE OR RECOVERY CODE.";
      errEl.classList.remove("hidden");
      return;
    }
    const ssoNext = new URLSearchParams(window.location.search).get("sso_next");
    if (ssoNext && ssoNext.startsWith("/api/auth/sso/authorize")) {
      window.location.href = ssoNext;
      return;
    }
    showApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  initAuth();
});
document.getElementById("btn-refresh").addEventListener("click", refreshAll);
document.getElementById("btn-add-spoke").addEventListener("click", () => openSpokeModal(null));
document.getElementById("btn-reload-diag").addEventListener("click", loadDiagnostics);

document.getElementById("btn-ha-push").addEventListener("click", async () => {
  await api("/api/ha/push", { method: "POST" });
  await refreshAll();
});
document.getElementById("btn-ha-promote").addEventListener("click", async () => {
  await api("/api/ha/promote", { method: "POST" });
  await refreshAll();
});
document.getElementById("btn-ha-demote").addEventListener("click", async () => {
  await api("/api/ha/demote", { method: "POST" });
  await refreshAll();
});

document.getElementById("spoke-route-all").addEventListener("change", (e) => {
  document.getElementById("allowed-spokes-wrap").classList.toggle("hidden", e.target.checked);
});

document.getElementById("spoke-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("spoke-form-error");
  errEl.classList.add("hidden");
  const spokeId = document.getElementById("spoke-id").value;
  const lanSubnets = document
    .getElementById("spoke-subnets")
    .value.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const allowedSpokes = Array.from(document.querySelectorAll(".allowed-spoke-cb:checked")).map(
    (cb) => cb.value
  );
  const payload = {
    name: document.getElementById("spoke-name").value.trim(),
    tunnel_ip_v4: document.getElementById("spoke-ip-v4").value.trim() || null,
    tunnel_ip_v6: document.getElementById("spoke-ip-v6").value.trim() || null,
    lan_subnets: lanSubnets,
    description: document.getElementById("spoke-desc").value.trim(),
    lan_interface: document.getElementById("spoke-iface").value.trim() || "eth0",
    persistent_keepalive: parseInt(document.getElementById("spoke-keepalive").value, 10) || 15,
    webui_url: document.getElementById("spoke-webui-url").value.trim(),
    enabled: document.getElementById("spoke-enabled").checked,
    route_to_all: document.getElementById("spoke-route-all").checked,
    allowed_spokes: allowedSpokes,
    nat_masquerade: document.getElementById("spoke-nat").checked,
    failover_group: document.getElementById("spoke-fg")?.value.trim() || "",
    failover_role: document.getElementById("spoke-frole")?.value || "",
    failover_priority: parseInt(document.getElementById("spoke-fprio")?.value, 10) || 100,
  };
  try {
    if (spokeId) {
      await api(`/api/spokes/${spokeId}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      await api("/api/spokes", { method: "POST", body: JSON.stringify(payload) });
    }
    closeModal("spoke-modal");
    await refreshAll();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("hub-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("hub-save-msg");
  msg.textContent = "SYNCING...";
  try {
    const failoverList = document
      .getElementById("hub-failover-endpoint")
      .value.split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    await api("/api/hub", {
      method: "PUT",
      body: JSON.stringify({
        public_endpoint: document.getElementById("hub-endpoint").value.trim(),
        failover_endpoints: failoverList,
        listen_port: parseInt(document.getElementById("hub-port").value, 10),
        mtu: parseInt(document.getElementById("hub-mtu").value, 10),
        dns: document.getElementById("hub-dns").value.trim(),
        base_domain: document.getElementById("hub-base-domain")?.value.trim() || "",
        acme_email: document.getElementById("hub-acme-email")?.value.trim() || "",
        npm_enabled: Boolean(document.getElementById("hub-npm-enabled")?.checked),
      }),
    });
    msg.textContent = "COMMITTED LIVE.";
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("pqc-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("pqc-save-msg");
  msg.textContent = "APPLYING PQC POLICY...";
  try {
    await api("/api/pqc", {
      method: "PUT",
      body: JSON.stringify({
        mode: document.getElementById("pqc-mode-select").value,
        cert_algo: document.getElementById("pqc-cert-select").value,
      }),
    });
    msg.textContent = "NGINX RELOADED WITH NEW PQC POLICY.";
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.querySelectorAll(".hud-tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".hud-tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    btn.classList.add("active");
    const target = btn.dataset.tab;
    document.getElementById(`tab-${target}`).classList.remove("hidden");
    if (target === "diagnostics") loadDiagnostics();
  });
});

document.querySelectorAll(".subtab[data-subtab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".subtab[data-subtab]").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".subtab-panel").forEach((p) => p.classList.add("hidden"));
    btn.classList.add("active");
    document.getElementById(`subtab-${btn.dataset.subtab}`)?.classList.remove("hidden");
  });
});

document.querySelectorAll("[data-close-modal]").forEach((btn) => {
  btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
});

document.getElementById("btn-copy-wg").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("config-wg-text").textContent);
});
document.getElementById("btn-copy-compose").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("config-compose-text").textContent);
});

function renderGatewaysPanel() {
  const gws = state.status?.gateways;
  if (!gws) return;
  const ovpn = gws.openvpn;
  const se = gws.softether;

  const ovTag = document.getElementById("ovpn-status-tag");
  ovTag.textContent = !ovpn.enabled ? "DISABLED" : ovpn.running ? `LIVE · ${ovpn.connected_clients} CLIENTS` : "ENABLED (SIM)";
  ovTag.className = `hud-tag ${ovpn.running ? "cyan" : ovpn.enabled ? "amber" : "muted"}`;

  if (document.activeElement?.closest("#ovpn-form") === null) {
    document.getElementById("ovpn-enabled").checked = Boolean(ovpn.enabled);
    document.getElementById("ovpn-port").value = ovpn.port;
    document.getElementById("ovpn-proto").value = ovpn.protocol || "udp";
    document.getElementById("ovpn-v4").value = ovpn.subnet_v4;
    document.getElementById("ovpn-v6").value = ovpn.subnet_v6;
  }

  const ovTbody = document.getElementById("ovpn-clients-tbody");
  const ovClients = ovpn.clients || [];
  ovTbody.innerHTML = ovClients.length
    ? ovClients
        .map(
          (c) => `
        <tr>
          <td class="mono"><strong>${escapeHtml(c.name)}</strong></td>
          <td>
            <div class="action-group">
              <a class="hud-btn primary sm" href="/api/gateways/openvpn/clients/${c.id}/ovpn" download>.OVPN</a>
              <button class="hud-btn danger sm" data-action="deleteOvpnClient" data-a0="${escapeHtml(c.id)}">DEL</button>
            </div>
          </td>
        </tr>`
        )
        .join("")
    : `<tr><td colspan="2" class="empty-cell">NO OPENVPN CLIENTS.</td></tr>`;

  const seTag = document.getElementById("se-status-tag");
  seTag.textContent = !se.enabled ? "DISABLED" : se.running ? "LIVE" : "ENABLED (SIM)";
  seTag.className = `hud-tag ${se.running ? "cyan" : se.enabled ? "amber" : "muted"}`;

  if (document.activeElement?.closest("#se-form") === null) {
    document.getElementById("se-enabled").checked = Boolean(se.enabled);
    document.getElementById("se-vhub").value = se.virtual_hub;
    document.getElementById("se-port").value = se.port;
    document.getElementById("se-v4").value = se.subnet_v4;
    document.getElementById("se-v6").value = se.subnet_v6;
    if (document.getElementById("se-ha-mode")) document.getElementById("se-ha-mode").value = se.ha_failover_mode || "active-standby";
    if (document.getElementById("se-sstp-host")) document.getElementById("se-sstp-host").value = se.sstp_hostname || "";
    document.getElementById("se-ovpn-clone").checked = Boolean(se.enable_openvpn_clone);
    document.getElementById("se-sstp").checked = Boolean(se.enable_sstp);
    document.getElementById("se-l2tp").checked = Boolean(se.enable_l2tp);
  }

  const seTbody = document.getElementById("se-users-tbody");
  const seUsers = se.users || [];
  seTbody.innerHTML = seUsers.length
    ? seUsers
        .map(
          (u) => `
        <tr>
          <td class="mono"><strong>${escapeHtml(u.username)}</strong></td>
          <td>
            <div class="action-group">
              <a class="hud-btn primary sm" href="/api/gateways/softether/users/${u.id}/profile" download>PROFILE</a>
              <a class="hud-btn ghost sm" href="/api/gateways/softether/users/${u.id}/sstp?fmt=windows" download>SSTP .PS1</a>
              <a class="hud-btn ghost sm" href="/api/gateways/softether/users/${u.id}/sstp?fmt=linux" download>SSTP .SH</a>
              <button class="hud-btn danger sm" data-action="deleteSeUser" data-a0="${escapeHtml(u.id)}">DEL</button>
            </div>
          </td>
        </tr>`
        )
        .join("")
    : `<tr><td colspan="2" class="empty-cell">NO SOFTETHER USERS.</td></tr>`;
}

window.deleteOvpnClient = async function (id) {
  await api(`/api/gateways/openvpn/clients/${id}`, { method: "DELETE" });
  refreshAll();
};

window.deleteSeUser = async function (id) {
  await api(`/api/gateways/softether/users/${id}`, { method: "DELETE" });
  refreshAll();
};

document.getElementById("ovpn-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("ovpn-msg");
  msg.textContent = "SYNCING...";
  await api("/api/gateways/openvpn", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("ovpn-enabled").checked,
      port: parseInt(document.getElementById("ovpn-port").value, 10),
      protocol: document.getElementById("ovpn-proto").value,
      subnet_v4: document.getElementById("ovpn-v4").value.trim(),
      subnet_v6: document.getElementById("ovpn-v6").value.trim(),
    }),
  });
  msg.textContent = "OPENVPN APPLIED.";
  refreshAll();
});

document.getElementById("ovpn-client-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const inp = document.getElementById("ovpn-client-name");
  await api("/api/gateways/openvpn/clients", {
    method: "POST",
    body: JSON.stringify({ name: inp.value.trim() }),
  });
  inp.value = "";
  refreshAll();
});

document.getElementById("se-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("se-msg");
  msg.textContent = "SYNCING...";
  await api("/api/gateways/softether", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("se-enabled").checked,
      virtual_hub: document.getElementById("se-vhub").value.trim(),
      port: parseInt(document.getElementById("se-port").value, 10),
      subnet_v4: document.getElementById("se-v4").value.trim(),
      subnet_v6: document.getElementById("se-v6").value.trim(),
      cipher: document.getElementById("se-cipher")?.value || "TLS_AES_256_GCM_SHA384",
      ha_failover_mode: document.getElementById("se-ha-mode")?.value || "active-standby",
      sstp_hostname: document.getElementById("se-sstp-host")?.value.trim() || "",
      enable_openvpn_clone: document.getElementById("se-ovpn-clone").checked,
      enable_sstp: document.getElementById("se-sstp").checked,
      enable_l2tp: document.getElementById("se-l2tp").checked,
    }),
  });
  msg.textContent = "SOFTETHER APPLIED.";
  refreshAll();
});

document.getElementById("se-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const u = document.getElementById("se-user-name");
  const p = document.getElementById("se-user-pass");
  await api("/api/gateways/softether/users", {
    method: "POST",
    body: JSON.stringify({ username: u.value.trim(), password: p.value }),
  });
  u.value = "";
  p.value = "";
  refreshAll();
});

document.getElementById("btn-view-2d").addEventListener("click", () => {
  state.viewMode = "2d";
  document.getElementById("btn-view-2d").className = "hud-btn primary sm";
  document.getElementById("btn-view-3d").className = "hud-btn ghost sm";
  renderTopology();
});
document.getElementById("btn-view-3d").addEventListener("click", () => {
  state.viewMode = "3d";
  document.getElementById("btn-view-3d").className = "hud-btn primary sm";
  document.getElementById("btn-view-2d").className = "hud-btn ghost sm";
  renderTopology();
});
document.getElementById("route-filter").addEventListener("input", renderRoutingOverview);

// ============================================================================
// IN-APP ROUTER RUNBOOK GENERATOR (UDM PRO, OPNSENSE, FRITZ!BOX, PFSENSE)
// ============================================================================
function cidrToMask(prefix) {
  const bits = Number(prefix);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return [(mask >>> 24) & 255, (mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255].join(".");
}

function getRunbookRoutes(selectedSpokeId) {
  const hub = state.status?.hub;
  const gws = state.status?.gateways || {};
  if (!hub) return { spoke: null, v4: [], v6: [] };

  const spoke = state.spokes.find((s) => s.id === selectedSpokeId) || state.spokes[0] || null;
  const v4 = [];
  const v6 = [];
  const pushNet = (cidr, desc, kind) => {
    if (!cidr) return;
    if (cidr.includes(":")) {
      if (!v6.some((x) => x.cidr === cidr)) v6.push({ cidr, desc, kind: kind || (cidr.toLowerCase().startsWith("fd") || cidr.toLowerCase().startsWith("fc") ? "ULA" : "GUA") });
    } else {
      const [net, pref = "24"] = cidr.split("/");
      if (!v4.some((x) => x.cidr === cidr)) v4.push({ cidr, net, mask: cidrToMask(pref), prefix: pref, desc });
    }
  };

  pushNet(hub.tunnel_cidr_v4, "WireGuard Hub Tunnel (V4)");
  pushNet(hub.tunnel_cidr_v6, "WireGuard Hub Tunnel (V6 ULA)", "ULA");

  if (gws.openvpn?.enabled) {
    pushNet(gws.openvpn.subnet_v4, "OpenVPN Client Pool (V4)");
    pushNet(gws.openvpn.subnet_v6, "OpenVPN Client Pool (V6 ULA)", "ULA");
  }
  if (gws.softether?.enabled) {
    pushNet(gws.softether.subnet_v4, "SoftEther Client Pool (V4)");
    pushNet(gws.softether.subnet_v6, "SoftEther Client Pool (V6 ULA)", "ULA");
  }

  state.spokes.forEach((peer) => {
    if (!peer.enabled || (spoke && peer.id === spoke.id)) return;
    (peer.lan_subnets || []).forEach((cidr) => pushNet(cidr, `Remote Spoke: ${peer.name}`));
  });

  return { spoke, v4, v6 };
}

function renderRunbook() {
  const sel = document.getElementById("rb-spoke-select");
  const container = document.getElementById("rb-content");
  if (!sel || !container) return;

  const prevVal = sel.value;
  sel.innerHTML = state.spokes.length
    ? state.spokes.map((s) => `<option value="${s.id}">${escapeHtml(s.name)} (${escapeHtml(s.tunnel_ip_v4)})</option>`).join("")
    : `<option value="">(Noch kein Spoke angelegt)</option>`;
  if (prevVal && state.spokes.some((s) => s.id === prevVal)) sel.value = prevVal;

  const { spoke, v4, v6 } = getRunbookRoutes(sel.value);
  const gw4 = document.getElementById("rb-gw-v4").value.trim() || "192.168.10.2";
  const gw6 = document.getElementById("rb-gw-v6").value.trim() || "fd00:10::2";
  const vendor = state.runbookVendor;

  const v4Rows = v4
    .map((r) => `<tr><td class="mono">${escapeHtml(r.desc)}</td><td class="mono">${escapeHtml(r.cidr)}</td><td class="mono">${escapeHtml(r.net)}</td><td class="mono">${escapeHtml(r.mask)}</td><td class="mono" style="color:#3BE8FF">${escapeHtml(gw4)}</td></tr>`)
    .join("");
  const v6Rows = v6
    .map((r) => `<tr><td class="mono">${escapeHtml(r.desc)}</td><td class="mono"><span class="cidr-chip ${r.kind === "ULA" ? "ipv6-ula" : "ipv6-gua"}"><span class="k">${r.kind}</span>${escapeHtml(r.cidr)}</span></td><td class="mono" style="color:#FFB020">${escapeHtml(gw6)}</td></tr>`)
    .join("");

  let guideHtml = "";
  if (vendor === "udm") {
    guideHtml = `
      <div class="info-box" style="margin-bottom:12px">
        <strong style="color:#3BE8FF">UBIQUITI UNIFI (UDM PRO / UDM SE / UNIFI OS 4.x) — STEP-BY-STEP:</strong>
        <ol style="margin:8px 0 0 18px;line-height:1.65">
          <li><strong>Static Routes (IPv4 &amp; IPv6):</strong> Open <code>Settings &rarr; Routing &rarr; Static Routes &rarr; Create Entry</code>.</li>
          <li>Select <strong>Type: Next Hop</strong>, <strong>Distance: 1</strong> and add the destination networks below with Next Hop <code>${escapeHtml(gw4)}</code> (IPv4) and <code>${escapeHtml(gw6)}</code> (IPv6).</li>
          <li><strong>Firewall (LAN In / Zone-Based):</strong> Allow traffic between the local LAN and the remote Spoke subnets (including <em>ICMP / ICMPv6</em> for pings).</li>
          <li><strong>Same-LAN Spoke Note:</strong> If UDM Pro drops asymmetric routing, place the Ubuntu Spoke container in a small dedicated transit VLAN (e.g. <code>/29</code>) or enable IPv4 NAT fallback on the Spoke (IPv6 remains pure routed).</li>
        </ol>
      </div>`;
  } else if (vendor === "opnsense") {
    guideHtml = `
      <div class="info-box" style="margin-bottom:12px">
        <strong style="color:#3BE8FF">OPNSENSE — STEP-BY-STEP:</strong>
        <ol style="margin:8px 0 0 18px;line-height:1.65">
          <li><strong>Create Gateways:</strong> <code>System &rarr; Gateways &rarr; Configuration &rarr; Add</code>:
            <br/>• <code>WG_SPOKE_GW4</code> (Interface: LAN, IPv4, Gateway IP: <code>${escapeHtml(gw4)}</code>, Far Gateway: off)
            <br/>• <code>WG_SPOKE_GW6</code> (Interface: LAN, IPv6, Gateway IP: <code>${escapeHtml(gw6)}</code>)</li>
          <li><strong>Static Routes:</strong> <code>System &rarr; Routes &rarr; Configuration &rarr; Add</code> — point all IPv4 networks below to <code>WG_SPOKE_GW4</code> and all IPv6 networks (ULA &amp; GUA) to <code>WG_SPOKE_GW6</code>.</li>
          <li><strong>Prevent Asymmetric Routing Drops (required on Same-LAN):</strong> <code>Firewall &rarr; Settings &rarr; Advanced</code> &rarr; enable <strong>"Bypass firewall rules for traffic on the same interface"</strong>.</li>
          <li><strong>Firewall Rules:</strong> <code>Firewall &rarr; Rules &rarr; LAN</code> &rarr; add a Pass rule for IPv4+IPv6 from local LAN to remote Spoke subnets.</li>
        </ol>
      </div>`;
  } else if (vendor === "fritzbox") {
    guideHtml = `
      <div class="info-box" style="margin-bottom:12px">
        <strong style="color:#3BE8FF">AVM FRITZ!BOX (FRITZ!OS 7.5+ / 8.x) — STEP-BY-STEP:</strong>
        <ol style="margin:8px 0 0 18px;line-height:1.65">
          <li><strong>IPv4 Routes:</strong> <code>Home Network &rarr; Network &rarr; Network Settings &rarr; Static Routing Table &rarr; IPv4 Routes &rarr; New IPv4 Route</code>. Enter Network, Subnet Mask (see table), and Gateway <code>${escapeHtml(gw4)}</code>.</li>
          <li><strong>Enable IPv6 ULA:</strong> <code>Home Network &rarr; Network &rarr; Network Settings &rarr; IPv6 Settings</code> &rarr; enable <strong>"Always assign Unique Local Addresses (ULA)"</strong>.</li>
          <li><strong>IPv6 Routes (ULA &amp; GUA):</strong> <code>Static Routing Table &rarr; IPv6 Routes &rarr; New IPv6 Route</code> — enter the IPv6 prefixes with Gateway <code>${escapeHtml(gw6)}</code> (or the Spoke host's link-local <code>fe80::...</code> address).</li>
          <li><strong>Best Practice:</strong> Pin a static IP for the Ubuntu Spoke host in the FRITZ!Box (<em>"Always assign this network device the same IPv4 address"</em>).</li>
        </ol>
      </div>`;
  } else {
    guideHtml = `
      <div class="info-box" style="margin-bottom:12px">
        <strong style="color:#3BE8FF">PFSENSE (CE / PLUS) — STEP-BY-STEP:</strong>
        <ol style="margin:8px 0 0 18px;line-height:1.65">
          <li><strong>Create Gateways:</strong> <code>System &rarr; Routing &rarr; Gateways &rarr; Add</code>:
            <br/>• <code>WG_SPOKE_GW4</code> (Interface: LAN, IPv4, Gateway: <code>${escapeHtml(gw4)}</code>)
            <br/>• <code>WG_SPOKE_GW6</code> (Interface: LAN, IPv6, Gateway: <code>${escapeHtml(gw6)}</code>)</li>
          <li><strong>Static Routes:</strong> <code>System &rarr; Routing &rarr; Static Routes &rarr; Add</code> — add all IPv4 &amp; IPv6 (ULA &amp; GUA) subnets listed below.</li>
          <li><strong>Static Route Filtering (required on Same-LAN):</strong> <code>System &rarr; Advanced &rarr; Firewall &amp; NAT</code> &rarr; enable <strong>"Bypass firewall rules for traffic on the same interface"</strong>.</li>
          <li><strong>NAT Bypass &amp; Firewall:</strong> Under <code>Firewall &rarr; NAT &rarr; Outbound</code> ensure traffic to remote Spoke subnets is <em>not</em> NATed, and allow IPv4+IPv6 under <code>Firewall &rarr; Rules &rarr; LAN</code>.</li>
        </ol>
      </div>`;
  }

  container.innerHTML = `
    ${guideHtml}
    <div class="two-col">
      <div>
        <div class="panel-eyebrow" style="margin-bottom:6px">REQUIRED IPV4 STATIC ROUTES (${v4.length}) — SITE: ${escapeHtml((spoke?.name || "ALL").toUpperCase())}</div>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>DESCRIPTION</th><th>CIDR</th><th>NETWORK</th><th>SUBNET MASK</th><th>NEXT HOP (GW)</th></tr></thead>
            <tbody>${v4Rows || `<tr><td colspan="5" class="empty-cell">NO REMOTE IPV4 ROUTES.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
      <div>
        <div class="panel-eyebrow" style="margin-bottom:6px">REQUIRED IPV6 STATIC ROUTES ULA &amp; GUA (${v6.length})</div>
        <div class="table-wrap">
          <table class="hud-table">
            <thead><tr><th>DESCRIPTION</th><th>IPV6 PREFIX (ULA / GUA)</th><th>NEXT HOP (GW6)</th></tr></thead>
            <tbody>${v6Rows || `<tr><td colspan="3" class="empty-cell">NO REMOTE IPV6 ROUTES.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

document.querySelectorAll("[data-rb-vendor]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-rb-vendor]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.runbookVendor = btn.dataset.rbVendor;
    renderRunbook();
  });
});
document.getElementById("rb-spoke-select").addEventListener("change", renderRunbook);
document.getElementById("rb-gw-v4").addEventListener("input", renderRunbook);
document.getElementById("rb-gw-v6").addEventListener("input", renderRunbook);
document.getElementById("btn-copy-runbook").addEventListener("click", () => {
  const { spoke, v4, v6 } = getRunbookRoutes(document.getElementById("rb-spoke-select").value);
  const gw4 = document.getElementById("rb-gw-v4").value.trim();
  const gw6 = document.getElementById("rb-gw-v6").value.trim();
  const md = [
    `# Router Runbook (${state.runbookVendor.toUpperCase()}) — Spoke: ${spoke?.name || "site"}`,
    `Next-Hop IPv4: ${gw4} | Next-Hop IPv6: ${gw6}`,
    "",
    "## IPv4 Static Routes",
    ...v4.map((r) => `- ${r.cidr} (Mask ${r.mask}) via ${gw4}  # ${r.desc}`),
    "",
    "## IPv6 Static Routes (ULA & GUA)",
    ...v6.map((r) => `- ${r.cidr} [${r.kind}] via ${gw6}  # ${r.desc}`),
  ].join("\n");
  navigator.clipboard.writeText(md);
});

// Encrypted Backup Export / Restore Handlers (AES-256-GCM ONLY; Plaintext Disabled)
document.getElementById("btn-export-full").addEventListener("click", async () => {
  const msg = document.getElementById("hub-import-msg");
  const pass = (document.getElementById("backup-passphrase")?.value || "").trim();
  if (pass.length < 12) {
    msg.textContent = "PASSPHRASE MUST BE AT LEAST 12 CHARACTERS FOR AES-256-GCM EXPORT.";
    return;
  }
  msg.textContent = "ENCRYPTING BACKUP (AES-256-GCM)...";
  try {
    const data = await api("/api/config/export-encrypted", {
      method: "POST",
      body: JSON.stringify({ passphrase: pass }),
    });
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "vardnet-hub-backup.vardnet.enc";
    a.click();
    msg.textContent = "ENCRYPTED BACKUP EXPORTED (.VARDNET.ENC).";
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("hub-import-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  document.getElementById("hub-import-json").value = await file.text();
  document.getElementById("hub-import-msg").textContent = `FILE LOADED: ${file.name} — ENTER PASSPHRASE & CLICK "DECRYPT & RESTORE LIVE".`;
  e.target.value = "";
});

document.getElementById("btn-import-full").addEventListener("click", async () => {
  const msg = document.getElementById("hub-import-msg");
  const raw = document.getElementById("hub-import-json").value.trim();
  const pass = (document.getElementById("backup-passphrase")?.value || "").trim();
  if (!raw) {
    msg.textContent = "PLEASE PASTE ENCRYPTED .VARDNET.ENC ENVELOPE OR LOAD A FILE FIRST.";
    return;
  }
  if (!pass) {
    msg.textContent = "PLEASE ENTER THE BACKUP PASSPHRASE TO DECRYPT.";
    return;
  }
  msg.textContent = "DECRYPTING & RESTORING...";
  try {
    const envelope = JSON.parse(raw);
    const res = await api("/api/config/import-encrypted", {
      method: "POST",
      body: JSON.stringify({
        envelope,
        passphrase: pass,
        include_hub: document.getElementById("imp-hub").checked,
        include_spokes: document.getElementById("imp-spokes").checked,
        include_openvpn: document.getElementById("imp-ovpn").checked,
        include_softether: document.getElementById("imp-se").checked,
        include_sso: document.getElementById("imp-sso").checked,
        include_pqc: document.getElementById("imp-pqc").checked,
      }),
    });
    msg.textContent = `IMPORTED: ${(res.imported_sections || []).join(", ").toUpperCase()} (REV ${res.revision}).`;
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("ovpn-import-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const msg = document.getElementById("ovpn-msg");
  msg.textContent = "IMPORTING OPENVPN...";
  try {
    await api("/api/gateways/openvpn/import", {
      method: "POST",
      body: JSON.stringify({ content: await file.text() }),
    });
    msg.textContent = `OPENVPN CONFIG (${file.name}) IMPORTED.`;
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
  e.target.value = "";
});

// ============================================================================
// HUB-TO-HUB SSO & SPOKE SSO PANEL
// ============================================================================
function renderSSOPanel() {
  const sso = state.status?.sso;
  if (!sso) return;
  if (document.activeElement?.closest("#sso-form") === null) {
    document.getElementById("sso-enabled").checked = Boolean(sso.enabled);
    document.getElementById("sso-hub-enabled").checked = Boolean(sso.allow_hub_sso);
    document.getElementById("sso-spoke-enabled").checked = Boolean(sso.allow_spoke_sso);
    document.getElementById("sso-ttl").value = sso.token_ttl_sec || 60;
    document.getElementById("sso-fp").value = sso.key_fingerprint || "—";
    document.getElementById("sso-hub-urls").value = JSON.stringify(sso.hub_webui_urls || {});
  }

  const jumpBox = document.getElementById("sso-jump-buttons");
  const localId = state.status?.ha?.node_id || "hub-1";
  const hubBtns = Object.keys(sso.hub_webui_urls || {})
    .filter((hid) => hid !== localId)
    .map(
      (hid) =>
        `<button type="button" class="hud-btn primary sm" data-action="ssoJump" data-a0="hub" data-a1="${escapeHtml(hid)}">SSO &rarr; ${escapeHtml(hid.toUpperCase())}</button>`
    );
  const spokeBtns = state.spokes.map(
    (s) =>
      `<button type="button" class="hud-btn ghost sm" data-action="ssoJump" data-a0="spoke" data-a1="${escapeHtml(s.id)}">SSO &rarr; ${escapeHtml(s.name.toUpperCase())}</button>`
  );
  jumpBox.innerHTML = [...hubBtns, ...spokeBtns].join("") || `<span class="panel-note">NO SSO TARGETS CONFIGURED.</span>`;

  const tbody = document.getElementById("sso-users-tbody");
  const users = sso.users || [];
  tbody.innerHTML = users.length
    ? users
        .map(
          (u) => `
        <tr>
          <td class="mono"><strong>${escapeHtml(u.username)}</strong></td>
          <td><span class="hud-tag ${u.role === "admin" ? "cyan" : "muted"}">${escapeHtml(u.role.toUpperCase())}</span></td>
          <td><button class="hud-btn danger sm" data-action="deleteSSOUser" data-a0="${escapeHtml(u.id)}">DEL</button></td>
        </tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="empty-cell">NO USERS.</td></tr>`;
}

window.ssoJump = async function (targetType, targetId) {
  try {
    const res = await api("/api/sso/issue", {
      method: "POST",
      body: JSON.stringify({ target_type: targetType, target_id: targetId }),
    });
    if (res.redirect_url) {
      window.open(res.redirect_url, "_blank", "noopener");
    } else {
      alert(`SSO ticket issued (TTL ${res.ttl_sec}s), but no target URL is configured.`);
    }
  } catch (err) {
    alert(`SSO Fehler: ${err.message}`);
  }
};

window.deleteSSOUser = async function (uid) {
  try {
    await api(`/api/sso/users/${uid}`, { method: "DELETE" });
    refreshAll();
  } catch (err) {
    alert(err.message);
  }
};

document.getElementById("sso-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("sso-msg");
  msg.textContent = "SYNCING SSO...";
  try {
    const hubUrls = JSON.parse(document.getElementById("sso-hub-urls").value || "{}");
    await api("/api/sso/config", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("sso-enabled").checked,
        allow_hub_sso: document.getElementById("sso-hub-enabled").checked,
        allow_spoke_sso: document.getElementById("sso-spoke-enabled").checked,
        token_ttl_sec: parseInt(document.getElementById("sso-ttl").value, 10) || 60,
        hub_webui_urls: hubUrls,
      }),
    });
    msg.textContent = "SSO SAVED & SYNCED OVER WG-HA.";
    refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-sso-rotate").addEventListener("click", async () => {
  if (!confirm("Rotate Cluster SSO signing key? All HA Hubs and Spoke bundles will be updated.")) return;
  await api("/api/sso/rotate-key", { method: "POST" });
  refreshAll();
});

document.getElementById("sso-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const u = document.getElementById("sso-u-name");
  const p = document.getElementById("sso-u-pass");
  const r = document.getElementById("sso-u-role");
  try {
    await api("/api/sso/users", {
      method: "POST",
      body: JSON.stringify({ username: u.value.trim(), password: p.value, role: r.value }),
    });
    u.value = "";
    p.value = "";
    refreshAll();
  } catch (err) {
    alert(err.message);
  }
});

document.getElementById("se-import-file").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const msg = document.getElementById("se-msg");
  msg.textContent = "IMPORTING SOFTETHER...";
  try {
    await api("/api/gateways/softether/import", {
      method: "POST",
      body: JSON.stringify({ content: await file.text() }),
    });
    msg.textContent = `SOFTETHER CONFIG (${file.name}) IMPORTED.`;
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
  e.target.value = "";
});

function renderDirectLinks() {
  const links = state.directLinks || [];
  const countEl = document.getElementById("direct-links-count");
  if (countEl) {
    countEl.textContent = `${links.length} DIRECT LINK${links.length === 1 ? "" : "S"}`;
    countEl.className = `hud-tag ${links.some((l) => l.enabled) ? "cyan" : "muted"}`;
  }

  const selA = document.getElementById("dl-spoke-a");
  const selB = document.getElementById("dl-spoke-b");
  if (selA && selB && document.activeElement !== selA && document.activeElement !== selB) {
    const prevA = selA.value;
    const prevB = selB.value;
    const opts = state.spokes
      .map((s) => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)} (${escapeHtml(s.tunnel_ip_v4)})</option>`)
      .join("");
    selA.innerHTML = opts || `<option value="">-- NO SPOKES --</option>`;
    selB.innerHTML = opts || `<option value="">-- NO SPOKES --</option>`;
    if (prevA && state.spokes.some((s) => s.id === prevA)) selA.value = prevA;
    if (prevB && state.spokes.some((s) => s.id === prevB)) selB.value = prevB;
    else if (state.spokes.length >= 2) selB.value = state.spokes[1].id;
  }

  const tbody = document.getElementById("direct-links-tbody");
  if (!tbody) return;
  if (!links.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">NO OPTIONAL DIRECT LINKS CONFIGURED (DEFAULT: HUB-AND-SPOKE).</td></tr>`;
    return;
  }
  tbody.innerHTML = links
    .map(
      (dl) => `
    <tr>
      <td><span class="hud-tag ${dl.enabled ? "cyan" : "muted"}">${dl.enabled ? "ACTIVE" : "DISABLED"}</span></td>
      <td><strong>${escapeHtml(dl.name)}</strong>${dl.site_label ? `<div class="cell-sub">${escapeHtml(dl.site_label)}</div>` : ""}</td>
      <td class="mono">${escapeHtml(dl.spoke_a_name || dl.spoke_a_id)} (${escapeHtml(dl.endpoint_a)})<br/>&harr; ${escapeHtml(dl.spoke_b_name || dl.spoke_b_id)} (${escapeHtml(dl.endpoint_b)})</td>
      <td class="mono">${escapeHtml(dl.direct_ip_a_v4)} &harr; ${escapeHtml(dl.direct_ip_b_v4)}<div class="cell-sub">${escapeHtml(dl.direct_ip_a_v6)} &harr; ${escapeHtml(dl.direct_ip_b_v6)}</div></td>
      <td class="mono">M:${dl.metric_direct} / HUB M:${dl.metric_hub_failover}<div class="cell-sub">${dl.failover_via_hub ? "AUTO FAILOVER: HA-HUBS" : "DIRECT ONLY"}</div></td>
      <td class="actions-cell">
        <button class="hud-btn ghost sm" data-action="toggleDirectLink" data-a0="${escapeHtml(dl.id)}" data-a1="${!dl.enabled}">${dl.enabled ? "DISABLE" : "ENABLE"}</button>
        <button class="hud-btn danger sm" data-action="deleteDirectLink" data-a0="${escapeHtml(dl.id)}">DEL</button>
      </td>
    </tr>`
    )
    .join("");
}

window.toggleDirectLink = async (id, enabled) => {
  await api(`/api/direct-links/${id}`, { method: "PUT", body: JSON.stringify({ enabled }) });
  refreshAll();
};

window.deleteDirectLink = async (id) => {
  if (!confirm("Remove optional direct link? Routing will fall back to the HA Hubs.")) return;
  await api(`/api/direct-links/${id}`, { method: "DELETE" });
  refreshAll();
};

const dlForm = document.getElementById("direct-link-form");
if (dlForm) {
  dlForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("dl-msg");
    msg.textContent = "CREATING...";
    try {
      await api("/api/direct-links", {
        method: "POST",
        body: JSON.stringify({
          spoke_a_id: document.getElementById("dl-spoke-a").value,
          spoke_b_id: document.getElementById("dl-spoke-b").value,
          endpoint_a: document.getElementById("dl-ep-a").value.trim(),
          endpoint_b: document.getElementById("dl-ep-b").value.trim(),
          site_label: document.getElementById("dl-site").value.trim(),
          metric_direct: parseInt(document.getElementById("dl-metric").value, 10) || 50,
          failover_via_hub: document.getElementById("dl-failover").checked,
          enabled: true,
        }),
      });
      msg.textContent = "DIRECT LINK SAVED & EXPORTED TO SPOKE BUNDLES.";
      dlForm.reset();
      document.getElementById("dl-metric").value = "50";
      document.getElementById("dl-failover").checked = true;
      await refreshAll();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

const pushAllBtn = document.getElementById("btn-push-all-spokes");
if (pushAllBtn) {
  pushAllBtn.addEventListener("click", async () => {
    const msg = document.getElementById("push-spokes-msg");
    msg.textContent = "PUSHING SIGNED CONFIGS OVER WG0...";
    try {
      const res = await api("/api/spokes/push-config", { method: "POST" });
      const okCnt = (res.results || []).filter((r) => r.ok).length;
      msg.textContent = `PUSHED ${okCnt}/${(res.results || []).length} SPOKES LIVE.`;
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

const customCertForm = document.getElementById("custom-cert-form");
if (customCertForm) {
  customCertForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("cert-upload-msg");
    msg.textContent = "VALIDATING PEM...";
    try {
      await api("/api/pqc/cert-upload", {
        method: "POST",
        body: JSON.stringify({
          cert_pem: document.getElementById("cert-pem-in").value,
          key_pem: document.getElementById("key-pem-in").value,
          ca_chain_pem: document.getElementById("ca-pem-in").value,
        }),
      });
      msg.textContent = "CUSTOM PEM INSTALLED & NGINX RELOADED.";
      customCertForm.reset();
      await refreshAll();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

const obfsForm = document.getElementById("obfs-form");
if (obfsForm) {
  obfsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("obfs-msg");
    msg.textContent = "APPLYING...";
    try {
      await api("/api/obfs", {
        method: "PUT",
        body: JSON.stringify({
          enabled: document.getElementById("obfs-enabled").checked,
          mode: document.getElementById("obfs-mode")?.value || "tls13-stealth",
          port: parseInt(document.getElementById("obfs-port").value, 10) || 8449,
          decoy_host: document.getElementById("obfs-decoy-host")?.value.trim() || undefined,
          secret: document.getElementById("obfs-secret").value.trim() || undefined,
        }),
      });
      document.getElementById("obfs-secret").value = "";
      msg.textContent = "TLS 1.3 STEALTH / OBFUSCATION UPDATED.";
      await refreshAll();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
}

window.probeRemoteNode = async (kind, id) => {
  try {
    const res = await api(`/api/connect/${kind}/${encodeURIComponent(id)}/probe`);
    if (res.ok) {
      alert(`${kind.toUpperCase()} '${id}' REACHABLE OVER WIREGUARD!\nVersion: ${res.health?.version || "?"}\nURL: ${res.webui_url || res.tunnel_url || res.wg_ha_ip}`);
    } else {
      alert(`${kind.toUpperCase()} '${id}' UNREACHABLE OVER WIREGUARD:\n${res.error || "Unknown error"}`);
    }
  } catch (err) {
    alert(`Probe failed: ${err.message}`);
  }
};

async function renderNpmPanel() {
  try {
    const data = await api("/api/npm/config");
    const tbody = document.getElementById("npm-hosts-tbody");
    const box = document.getElementById("npm-snippet-box");
    const hub = state.status?.hub || {};
    if (document.activeElement?.closest("#hub-form") === null) {
      const bd = document.getElementById("hub-base-domain");
      const em = document.getElementById("hub-acme-email");
      const np = document.getElementById("hub-npm-enabled");
      if (bd) bd.value = hub.base_domain || "";
      if (em) em.value = hub.acme_email || "";
      if (np) np.checked = Boolean(hub.npm_enabled);
    }
    if (document.activeElement?.closest("#certbot-form") === null) {
      const cbd = document.getElementById("cb-domain");
      const cbe = document.getElementById("cb-email");
      if (cbd && !cbd.value && hub.node_fqdn) cbd.value = hub.node_fqdn;
      if (cbe && !cbe.value && hub.acme_email) cbe.value = hub.acme_email;
    }
    if (box) box.textContent = data.npm_advanced_snippet || "";
    if (tbody) {
      tbody.innerHTML = (data.hosts || [])
        .map(
          (h) => `
        <tr>
          <td><span class="hud-tag ${h.type === "hub" ? "cyan" : "amber"}">${h.type.toUpperCase()}</span></td>
          <td class="mono"><strong>https://${escapeHtml(h.domain)}</strong></td>
          <td class="mono">${escapeHtml(h.scheme)}://${escapeHtml(h.forward_host)}:${h.forward_port}</td>
          <td class="mono">HTTP-01 :${h.acme_http01_port}</td>
          <td><button class="hud-btn primary sm" data-action="ssoJump" data-a0="${escapeHtml(h.type)}" data-a1="${escapeHtml(h.id)}">OPEN (SSO)</button></td>
        </tr>`
        )
        .join("");
    }
  } catch {
    // ignore
  }
}

document.getElementById("btn-refresh-npm")?.addEventListener("click", renderNpmPanel);
document.getElementById("certbot-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("cb-msg");
  msg.textContent = "RUNNING CERTBOT HTTP-01 CHALLENGE...";
  try {
    const res = await api("/api/pqc/certbot", {
      method: "POST",
      body: JSON.stringify({
        domain: document.getElementById("cb-domain").value.trim(),
        email: document.getElementById("cb-email").value.trim(),
        staging: document.getElementById("cb-staging").checked,
      }),
    });
    msg.textContent = `CERTBOT ISSUED FOR ${res.acme_domain} & NGINX RELOADED!`;
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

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
        public_endpoint: document.getElementById("setup-endpoint").value.trim(),
        base_domain: document.getElementById("setup-domain").value.trim(),
        client_isolation: Boolean(document.getElementById("setup-client-iso")?.checked ?? true),
      }),
    });
    initAuth();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

async function renderRuntimeEnv() {
  const tbody = document.getElementById("hub-env-tbody");
  if (!tbody || document.activeElement?.closest("#hub-env-tbody")) return;
  try {
    const data = await api("/api/env");
    tbody.innerHTML = (data.items || [])
      .map(
        (it) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(it.key)}</strong>${it.persisted ? ' <span class="hud-tag cyan">SAVED</span>' : ""}</td>
        <td><input type="${it.is_secret ? "password" : "text"}" class="env-input" data-env-key="${escapeHtml(it.key)}" value="${escapeHtml(it.value)}" placeholder="${it.is_secret ? "leave unchanged" : ""}" style="width:100%;font-family:var(--font-mono);font-size:11px;padding:4px 6px" /></td>
        <td class="panel-note">${escapeHtml(it.description)}</td>
      </tr>`
      )
      .join("");
  } catch {
    // non-admin viewers do not see env secrets
  }
}

document.getElementById("btn-save-env")?.addEventListener("click", async () => {
  const msg = document.getElementById("env-save-msg");
  msg.textContent = "APPLYING LIVE...";
  const values = {};
  document.querySelectorAll("#hub-env-tbody .env-input").forEach((el) => {
    values[el.dataset.envKey] = el.value;
  });
  try {
    const res = await api("/api/env", { method: "PUT", body: JSON.stringify({ values }) });
    msg.textContent = `APPLIED ${(res.applied_keys || []).length} VARIABLES LIVE.`;
    await refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

async function renderSpokeFailoverAB() {
  const tbody = document.getElementById("spoke-ab-tbody");
  const badge = document.getElementById("spoke-ab-count");
  if (!tbody) return;
  try {
    const data = await api("/api/spoke-failover");
    const groups = data.groups || [];
    if (badge) {
      badge.textContent = `${groups.length} A/B GROUP${groups.length === 1 ? "" : "S"}`;
      badge.className = `hud-tag ${groups.length ? "cyan" : "muted"}`;
    }
    if (!groups.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">NO SPOKE A/B FAILOVER GROUPS CONFIGURED. ASSIGN THE SAME FAILOVER GROUP TO SPOKE A &amp; B IN "+ ADD SPOKE".</td></tr>`;
      return;
    }
    tbody.innerHTML = groups
      .map((g) => {
        const winner = g.members.find((m) => m.id === g.active_spoke_id);
        const membersHtml = g.members
          .map(
            (m) =>
              `<span class="hud-tag ${m.is_active ? "cyan" : m.online ? "amber" : "muted"}" style="margin-right:4px">${escapeHtml(m.role)}: ${escapeHtml(m.name)} (P${m.priority}${m.is_active ? " ACTIVE" : " STANDBY"})</span>`
          )
          .join("");
        return `
          <tr>
            <td class="mono"><strong>${escapeHtml(g.group.toUpperCase())}</strong>${g.pinned_spoke_id ? ' <span class="hud-tag amber">PINNED</span>' : ' <span class="hud-tag cyan">AUTO</span>'}</td>
            <td class="mono"><strong>${escapeHtml(winner ? `${winner.role}: ${winner.name}` : "—")}</strong></td>
            <td>${membersHtml}</td>
            <td class="mono">${escapeHtml((g.shared_lan_subnets || []).join(", ") || "—")}</td>
            <td>
              <div class="action-group">
                <button class="hud-btn primary sm" data-action="switchSpokeAB" data-a0="${escapeHtml(g.group)}">SWITCH A &harr; B</button>
                ${g.pinned_spoke_id ? `<button class="hud-btn ghost sm" data-action="switchSpokeAB" data-a0="${escapeHtml(g.group)}" data-a1="auto">AUTO</button>` : ""}
              </div>
            </td>
          </tr>`;
      })
      .join("");
  } catch {}
}

window.switchSpokeAB = async (group, targetId = null) => {
  try {
    await api(`/api/spoke-failover/${encodeURIComponent(group)}/switch`, {
      method: "POST",
      body: JSON.stringify({ target_spoke_id: targetId }),
    });
    await refreshAll();
  } catch (err) {
    alert(err.message);
  }
};

let _activeQrClientId = null;

async function checkHubUpdates() {
  const badge = document.getElementById("update-badge");
  if (!badge) return;
  try {
    const u = await api("/api/update-check");
    if (u.update_available) {
      badge.textContent = `UPDATE v${u.latest_version}`;
      badge.href = u.release_url;
      badge.classList.remove("hidden");
    }
  } catch {}
}

async function renderRoamingClients() {
  const tbody = document.getElementById("clients-tbody");
  if (!tbody) return;
  try {
    const [clients, defaults] = await Promise.all([
      api("/api/clients"),
      api("/api/roaming/defaults"),
    ]);
    if (document.activeElement?.closest("#roaming-defaults-form") === null) {
      document.getElementById("rd-isolation").checked = Boolean(defaults.client_isolation);
      document.getElementById("rd-dns").value = defaults.default_dns || "";
      document.getElementById("rd-search").value = defaults.default_search_domains || "";
    }
    const badge = document.getElementById("rc-count-tag");
    if (badge) badge.textContent = `${clients.length} CLIENT${clients.length === 1 ? "" : "S"}`;
    if (!clients.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">NO ROAMING CLIENTS PROVISIONED YET.</td></tr>`;
      return;
    }
    tbody.innerHTML = clients
      .map((c) => {
        const stTag = c.expired
          ? `<span class="hud-tag red">EXPIRED</span>`
          : !c.enabled
          ? `<span class="hud-tag muted">DISABLED</span>`
          : c.telemetry?.status === "online"
          ? `<span class="hud-tag cyan">ONLINE</span>`
          : `<span class="hud-tag amber">READY</span>`;
        const rulesTxt = (c.resource_rules || []).length
          ? `${c.resource_rules.length} L3/L4 RULE(S)`
          : "ALL SPOKE LANS";
        const keyTxt = c.key_reset_done
          ? `<span class="hud-tag cyan">KEY RESET (ZERO-KNOWLEDGE)</span>`
          : `<span class="hud-tag amber">QR READY (UNCONFIRMED)</span>`;
        return `
          <tr>
            <td>${stTag}</td>
            <td class="mono"><strong>${escapeHtml(c.name)}</strong>${c.description ? `<div class="panel-note">${escapeHtml(c.description)}</div>` : ""}</td>
            <td class="mono">${escapeHtml(c.tunnel_ip_v4)}<div class="panel-note">${escapeHtml(c.tunnel_ip_v6)}</div></td>
            <td class="mono">${escapeHtml(c.tunnel_mode.toUpperCase())} (${escapeHtml(c.exit_mode)})<div class="panel-note">${rulesTxt}</div></td>
            <td class="mono">${c.expires_at ? escapeHtml(c.expires_at.slice(0, 16)) : "NEVER"}<div>${keyTxt}</div></td>
            <td>
              <div class="action-group">
                ${c.has_private_key ? `<button class="hud-btn primary sm" data-action="openClientQrModal" data-a0="${escapeHtml(c.id)}" data-a1="${escapeHtml(c.name)}">QR / CONF</button>` : `<button class="hud-btn ghost sm" data-action="reissueClientKey" data-a0="${escapeHtml(c.id)}" data-a1="${escapeHtml(c.name)}">RE-ISSUE KEY</button>`}
                ${c.expired ? `<button class="hud-btn primary sm" data-action="extendClientExpiry" data-a0="${escapeHtml(c.id)}">+30D</button>` : ""}
                <button class="hud-btn danger sm" data-action="deleteRoamingClient" data-a0="${escapeHtml(c.id)}">DEL</button>
              </div>
            </td>
          </tr>`;
      })
      .join("");
  } catch {}
}

window.openClientQrModal = async (clientId, name, preloaded = null) => {
  _activeQrClientId = clientId;
  document.getElementById("client-qr-title").textContent = `ROAMING CLIENT // ${name.toUpperCase()} — PRIMARY & BACKUP HUB QR`;
  document.getElementById("client-share-out").textContent = "";
  const data = preloaded || (await api(`/api/clients/${clientId}/configs`));
  const body = document.getElementById("client-qr-body");
  if (data.key_reset_done || !(data.profiles || []).length) {
    body.innerHTML = `<div class="info-box">Private key was already reset for Zero-Knowledge hygiene. Use <strong>RE-ISSUE KEY</strong> to generate a new keypair.</div>`;
  } else {
    body.innerHTML = `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px">
      ${data.profiles
        .map(
          (p) => `
        <div class="info-box" style="text-align:center">
          <div class="panel-eyebrow" style="margin-bottom:6px">${escapeHtml(p.label)} (${escapeHtml(p.endpoint)})</div>
          <div style="background:#fff;padding:8px;display:inline-block;margin-bottom:8px">${p.qr_svg || "<code>QR SVG unavailable</code>"}</div>
          <details style="text-align:left"><summary style="cursor:pointer;font-size:11px;color:#3BE8FF">SHOW .CONF</summary><pre class="code-box" style="font-size:10px;margin-top:6px">${escapeHtml(p.wg_conf)}</pre></details>
        </div>`
        )
        .join("")}
    </div>`;
  }
  document.getElementById("client-qr-modal").classList.remove("hidden");
};

window.reissueClientKey = async (id, name) => {
  if (!confirm("Generate a new WireGuard keypair & PSK for this client? The old device config will stop working.")) return;
  const data = await api(`/api/clients/${id}/reissue-key`, { method: "POST" });
  await refreshAll();
  openClientQrModal(id, name, data);
};

window.extendClientExpiry = async (id) => {
  const next = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
  await api(`/api/clients/${id}`, { method: "PUT", body: JSON.stringify({ expires_at: next }) });
  refreshAll();
};

window.deleteRoamingClient = async (id) => {
  if (!confirm("Delete this Roaming Client?")) return;
  await api(`/api/clients/${id}`, { method: "DELETE" });
  refreshAll();
};

document.getElementById("btn-client-confirm-reset")?.addEventListener("click", async () => {
  if (!_activeQrClientId) return;
  if (!confirm("Confirm you saved the QR/.conf? The private key will be permanently deleted from the Hub.")) return;
  await api(`/api/clients/${_activeQrClientId}/confirm-reset`, { method: "POST" });
  closeModal("client-qr-modal");
  refreshAll();
});

document.getElementById("btn-client-share")?.addEventListener("click", async () => {
  if (!_activeQrClientId) return;
  try {
    const res = await api(`/api/clients/${_activeQrClientId}/share`, { method: "POST" });
    const fullUrl = `${window.location.origin}${res.share_path}`;
    document.getElementById("client-share-out").innerHTML = `ONE-TIME SHARE LINK (burns private key on first open): <code>${escapeHtml(fullUrl)}</code>`;
  } catch (err) {
    document.getElementById("client-share-out").textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("roaming-defaults-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("rd-msg");
  await api("/api/roaming/defaults", {
    method: "PUT",
    body: JSON.stringify({
      client_isolation: document.getElementById("rd-isolation").checked,
      default_dns: document.getElementById("rd-dns").value.trim(),
      default_search_domains: document.getElementById("rd-search").value.trim(),
    }),
  });
  msg.textContent = "ROAMING DEFAULTS SAVED.";
  refreshAll();
});

document.getElementById("client-create-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("rc-msg");
  msg.textContent = "PROVISIONING...";
  try {
    const rawRules = document.getElementById("rc-rules").value.trim();
    const rules = rawRules
      ? rawRules.split("\n").map((line) => {
          const [cidr, proto, ports] = line.split("|").map((x) => (x || "").trim());
          return { cidr, proto: proto || "any", ports: ports || "" };
        }).filter((r) => r.cidr)
      : [];
    const expVal = document.getElementById("rc-expires").value;
    const res = await api("/api/clients", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("rc-name").value.trim(),
        description: document.getElementById("rc-desc").value.trim(),
        tunnel_mode: document.getElementById("rc-mode").value,
        exit_mode: document.getElementById("rc-exit").value,
        dns: document.getElementById("rc-dns").value.trim(),
        endpoint_override: document.getElementById("rc-ep").value.trim(),
        expires_at: expVal ? new Date(expVal).toISOString() : "",
        allow_client_to_client: document.getElementById("rc-c2c").checked,
        resource_rules: rules,
      }),
    });
    msg.textContent = "CLIENT CREATED — SCAN QR & CLICK CONFIRM RESET!";
    e.target.reset();
    await refreshAll();
    openClientQrModal(res.client.id, res.client.name, res);
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

// ---------------------------------------------------------------------------
// 09 // SECURITY & OPS (TOTP-MFA, KEY ROTATION, PROMETHEUS/WEBHOOKS, AUDIT LOG)
// ---------------------------------------------------------------------------
async function renderSecurityOps() {
  try {
    const [mfa, keys, mon, audit] = await Promise.all([
      api("/api/mfa/status").catch(() => null),
      api("/api/keys/status").catch(() => null),
      api("/api/monitoring").catch(() => null),
      api("/api/audit?limit=50").catch(() => null),
    ]);

    if (mfa) {
      const tag = document.getElementById("mfa-status-tag");
      if (tag) {
        tag.textContent = mfa.mfa_enabled
          ? `MFA: ACTIVE (${mfa.recovery_codes_remaining} CODES LEFT)`
          : "MFA: OFF";
        tag.className = `hud-tag ${mfa.mfa_enabled ? "cyan" : "amber"}`;
      }
    }

    if (keys) {
      const ktbody = document.getElementById("keys-tbody");
      if (ktbody) {
        ktbody.innerHTML = (keys.spokes || []).length
          ? keys.spokes
              .map(
                (s) => `
              <tr>
                <td class="mono"><strong>${escapeHtml(s.name)}</strong><br/><span class="muted">${escapeHtml(s.tunnel_ip_v4 || "")}</span></td>
                <td class="mono">${s.age_days}d ${s.overdue ? '<span class="hud-tag alarm">OVERDUE</span>' : '<span class="hud-tag cyan">OK</span>'}</td>
                <td>
                  <button class="hud-btn primary sm" data-action="rotateSpokeKeys" data-a0="${escapeHtml(s.id)}" data-a1="true" data-a2="false">ROTATE PSK</button>
                  <button class="hud-btn warn sm" data-action="rotateSpokeKeys" data-a0="${escapeHtml(s.id)}" data-a1="true" data-a2="true">ROTATE ALL</button>
                </td>
              </tr>`
              )
              .join("")
          : `<tr><td colspan="3" class="empty-cell">NO SPOKES CONFIGURED.</td></tr>`;
      }
    }

    if (mon) {
      if (document.activeElement?.closest("#monitoring-form") === null) {
        const en = document.getElementById("mon-metrics-enabled");
        if (en) en.checked = Boolean(mon.metrics_enabled);
        const tk = document.getElementById("mon-metrics-token");
        if (tk) tk.value = mon.metrics_token || "";
        const al = document.getElementById("mon-allowlist");
        if (al) al.value = (mon.metrics_allowlist || []).join(", ");
        const rd = document.getElementById("mon-rot-days");
        if (rd) rd.value = mon.key_rotation_reminder_days ?? 90;
      }
      const wtb = document.getElementById("webhooks-tbody");
      if (wtb) {
        wtb.innerHTML = (mon.webhooks || []).length
          ? mon.webhooks
              .map(
                (h) => `
              <tr>
                <td class="mono"><strong>${escapeHtml(h.name)}</strong></td>
                <td><span class="hud-tag cyan">${escapeHtml((h.provider || "").toUpperCase())}</span></td>
                <td class="mono" style="font-size:10px">${escapeHtml((h.events || []).join(", "))}</td>
                <td>
                  <button class="hud-btn ghost sm" data-action="testWebhook" data-a0="${escapeHtml(h.id)}">TEST</button>
                  <button class="hud-btn danger sm" data-action="deleteWebhook" data-a0="${escapeHtml(h.id)}">DEL</button>
                </td>
              </tr>`
              )
              .join("")
          : `<tr><td colspan="4" class="empty-cell">NO WEBHOOKS CONFIGURED.</td></tr>`;
      }
    }

    if (audit) {
      if (audit.retention && document.activeElement?.id !== "audit-ret-days" && document.activeElement?.id !== "audit-ret-max") {
        const rd = document.getElementById("audit-ret-days");
        const rm = document.getElementById("audit-ret-max");
        if (rd) rd.value = audit.retention.retention_days ?? 90;
        if (rm) rm.value = audit.retention.max_entries ?? 5000;
      }
      renderAuditTable(audit);
    }
  } catch (err) {
    console.warn("Security Ops panel error:", err);
  }
}

function formatSettingsChanged(sc) {
  if (!sc || !Object.keys(sc).length) return `<span class="panel-note">—</span>`;
  return Object.entries(sc)
    .slice(0, 6)
    .map(([k, v]) => {
      const f = v && typeof v === "object" && "from" in v ? JSON.stringify(v.from) : "";
      const t = v && typeof v === "object" && "to" in v ? JSON.stringify(v.to) : JSON.stringify(v);
      return `<div class="mono" style="font-size:10px"><strong>${escapeHtml(k)}:</strong> ${escapeHtml(f)} &rarr; ${escapeHtml(t)}</div>`;
    })
    .join("");
}

function renderAuditTable(audit) {
  const badge = document.getElementById("audit-chain-badge");
  if (badge && audit.integrity) {
    badge.textContent = audit.integrity.valid
      ? `CHAIN VERIFIED (${audit.integrity.total_entries})`
      : `TAMPER DETECTED @ #${audit.integrity.first_broken_seq}`;
    badge.className = `hud-tag ${audit.integrity.valid ? "cyan" : "alarm"}`;
  }
  const atb = document.getElementById("audit-tbody");
  if (!atb) return;
  const catColor = { metric: "cyan", failover: "amber", routing: "amber", security: "alarm", config: "muted" };
  atb.innerHTML = (audit.entries || []).length
    ? audit.entries
        .map(
          (e) => `
        <tr>
          <td class="mono">#${e.seq}</td>
          <td class="mono" style="font-size:10px">${escapeHtml((e.ts || "").replace("T", " ").slice(0, 19))}</td>
          <td class="mono">${escapeHtml(e.actor || "")}</td>
          <td><span class="hud-tag ${catColor[e.category] || "muted"}">${escapeHtml((e.category || "config").toUpperCase())}</span></td>
          <td class="mono"><strong>${escapeHtml(e.action || "")}</strong></td>
          <td class="mono">${escapeHtml(e.target || "-")}</td>
          <td>${formatSettingsChanged(e.settings_changed)}</td>
          <td class="mono" style="font-size:10px">${escapeHtml((e.entry_hash || "").slice(0, 12))}</td>
        </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="empty-cell">NO AUDIT ENTRIES MATCHING FILTER.</td></tr>`;
}

async function reloadFilteredAudit() {
  const cat = document.getElementById("audit-filter-cat")?.value || "all";
  const q = document.getElementById("audit-filter-q")?.value.trim() || "";
  const params = new URLSearchParams({ limit: "150" });
  if (cat && cat !== "all") params.set("category", cat);
  if (q) params.set("q", q);
  const audit = await api(`/api/audit?${params.toString()}`);
  renderAuditTable(audit);
}

document.getElementById("btn-audit-refresh")?.addEventListener("click", reloadFilteredAudit);
document.getElementById("audit-filter-cat")?.addEventListener("change", reloadFilteredAudit);
document.getElementById("btn-audit-ret-save")?.addEventListener("click", async () => {
  const msg = document.getElementById("audit-ret-msg");
  const days = parseInt(document.getElementById("audit-ret-days").value, 10) || 0;
  const maxE = parseInt(document.getElementById("audit-ret-max").value, 10) || 0;
  msg.textContent = "SPEICHERE RETENTION...";
  try {
    const res = await api("/api/audit/retention", { method: "PUT", body: JSON.stringify({ retention_days: days, max_entries: maxE }) });
    msg.textContent = `RETENTION AKTIV (${res.retention.retention_days}d / max ${res.retention.max_entries}) · ${res.pruned} BEREINIGT.`;
    await reloadFilteredAudit();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("key-rotation-badge")?.addEventListener("click", () => {
  document.querySelector('.hud-tab[data-tab="security"]')?.click();
});

document.getElementById("btn-mfa-enroll")?.addEventListener("click", async () => {
  const msg = document.getElementById("mfa-msg");
  try {
    const res = await api("/api/mfa/enroll", { method: "POST" });
    document.getElementById("mfa-qr-wrap").innerHTML = res.qr_svg || `<code style="color:#000">${escapeHtml(res.otpauth_uri)}</code>`;
    document.getElementById("mfa-secret-text").textContent = res.secret;
    document.getElementById("mfa-enroll-box").classList.remove("hidden");
    msg.textContent = "SCAN QR & ENTER 6-DIGIT CODE TO ACTIVATE.";
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("mfa-verify-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("mfa-msg");
  try {
    const res = await api("/api/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ totp_code: document.getElementById("mfa-verify-code").value.trim() }),
    });
    document.getElementById("mfa-enroll-box").classList.add("hidden");
    document.getElementById("mfa-recovery-list").textContent = (res.recovery_codes || []).join("\n");
    document.getElementById("mfa-recovery-box").classList.remove("hidden");
    msg.textContent = "TOTP-MFA ENABLED! SAVE YOUR 8 RECOVERY CODES.";
    renderSecurityOps();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-mfa-disable")?.addEventListener("click", async () => {
  const pw = prompt("Enter your current password to disable TOTP-MFA:");
  if (!pw) return;
  const msg = document.getElementById("mfa-msg");
  try {
    await api("/api/mfa/disable", { method: "POST", body: JSON.stringify({ password: pw }) });
    document.getElementById("mfa-recovery-box").classList.add("hidden");
    msg.textContent = "TOTP-MFA DISABLED.";
    renderSecurityOps();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

window.rotateSpokeKeys = async function (spokeId, rotatePsk, rotateKeypair) {
  const msg = document.getElementById("keys-msg");
  if (!confirm(`Rotate WireGuard ${rotateKeypair ? "PSK + Keypair" : "PSK"} and live-push over wg0?`)) return;
  msg.textContent = "ROTATING & LIVE-PUSHING OVER WG0...";
  try {
    const res = await api(`/api/spokes/${spokeId}/rotate-keys`, {
      method: "POST",
      body: JSON.stringify({ rotate_psk: rotatePsk, rotate_keypair: rotateKeypair, push_live: true }),
    });
    const pushOk = res.push?.ok ? "LIVE PUSH OK" : `OFFLINE/MANUAL (${res.push?.error || "n/a"})`;
    msg.textContent = `ROTATED ${res.spoke_name}: ${pushOk}`;
    refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
};

document.getElementById("btn-rotate-all-psk")?.addEventListener("click", async () => {
  const msg = document.getElementById("keys-msg");
  if (!confirm("Rotate WireGuard PSK on ALL enabled Spokes and live-push over wg0?")) return;
  msg.textContent = "ROTATING ALL SPOKE PSKS...";
  try {
    const res = await api("/api/spokes/rotate-all-keys", {
      method: "POST",
      body: JSON.stringify({ rotate_psk: true, rotate_keypair: false, push_live: true }),
    });
    msg.textContent = `ROTATED ${res.rotated} SPOKE(S).`;
    refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("monitoring-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("mon-msg");
  const allowRaw = document.getElementById("mon-allowlist").value.trim();
  try {
    await api("/api/monitoring", {
      method: "PUT",
      body: JSON.stringify({
        metrics_enabled: document.getElementById("mon-metrics-enabled").checked,
        metrics_allowlist: allowRaw ? allowRaw.split(",").map((x) => x.trim()).filter(Boolean) : [],
        key_rotation_reminder_days: parseInt(document.getElementById("mon-rot-days").value, 10) || 0,
      }),
    });
    msg.textContent = "MONITORING CONFIG SAVED.";
    refreshAll();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-rotate-metrics-token")?.addEventListener("click", async () => {
  if (!confirm("Rotate Prometheus /metrics Bearer Token? Existing scrapers must be updated.")) return;
  await api("/api/monitoring/rotate-token", { method: "POST" });
  renderSecurityOps();
});

document.getElementById("webhook-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("wh-msg");
  const provider = document.getElementById("wh-provider").value;
  const secretVal = document.getElementById("wh-secret").value.trim();
  try {
    await api("/api/monitoring/webhooks", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("wh-name").value.trim(),
        provider,
        url: document.getElementById("wh-url").value.trim(),
        bot_token: provider === "telegram" ? secretVal : "",
        app_token: provider === "gotify" ? secretVal : "",
        chat_id: document.getElementById("wh-chat-id").value.trim(),
      }),
    });
    e.target.reset();
    msg.textContent = "WEBHOOK ADDED.";
    renderSecurityOps();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

window.testWebhook = async function (whId) {
  const msg = document.getElementById("wh-msg");
  msg.textContent = "SENDING TEST ALERT...";
  try {
    const res = await api(`/api/monitoring/webhooks/${whId}/test`, { method: "POST" });
    msg.textContent = res.ok ? `TEST OK (HTTP ${res.status_code})` : `TEST FAILED: ${res.error}`;
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
};

window.deleteWebhook = async function (whId) {
  await api(`/api/monitoring/webhooks/${whId}`, { method: "DELETE" });
  renderSecurityOps();
};

document.getElementById("btn-audit-verify")?.addEventListener("click", async () => {
  const res = await api("/api/audit/verify");
  alert(res.valid ? `Audit chain VERIFIED (${res.total_entries} entries, head ${res.head_hash.slice(0, 16)}...)` : `TAMPER DETECTED: ${res.error}`);
  renderSecurityOps();
});

// ---------------------------------------------------------------------------
// 10 // MULTI-PROTOCOL VPN ENGINE, INTER-PROTOCOL MATRIX & PROCESS SUPERVISOR
// ---------------------------------------------------------------------------
async function renderMultiProtocolPanel() {
  try {
    const [prData, procData] = await Promise.all([
      api("/api/protocols").catch(() => null),
      api("/api/processes").catch(() => null),
    ]);

    if (procData && procData.processes) {
      const ptb = document.getElementById("procs-tbody");
      if (ptb) {
        ptb.innerHTML = procData.processes
          .map(
            (p) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(p.label)}</strong>${p.error ? `<br/><span class="muted" style="color:var(--alarm)">${escapeHtml(p.error)}</span>` : ""}</td>
            <td><span class="hud-tag ${p.installed ? "cyan" : "amber"}">${p.installed ? "INSTALLED" : "MISSING"}</span></td>
            <td class="mono">${escapeHtml(p.interface || "-")}</td>
            <td><span class="hud-tag ${p.running ? "cyan" : p.enabled ? "amber" : "muted"}">${p.running ? `RUNNING${p.pid ? ` (PID ${p.pid})` : ""}` : p.enabled ? "STOPPED" : "DISABLED"}</span></td>
            <td>
              <div class="action-group">
                <button class="hud-btn primary sm" data-action="controlProc" data-a0="${escapeHtml(p.name)}" data-a1="start">START</button>
                <button class="hud-btn ghost sm" data-action="controlProc" data-a0="${escapeHtml(p.name)}" data-a1="restart">RESTART</button>
                <button class="hud-btn danger sm" data-action="controlProc" data-a0="${escapeHtml(p.name)}" data-a1="stop">STOP</button>
                <button class="hud-btn ghost sm" data-action="viewProcLogs" data-a0="${escapeHtml(p.name)}">LOGS</button>
              </div>
            </td>
          </tr>`
          )
          .join("");
      }
    }

    if (!prData || !prData.protocols) return;
    const p = prData.protocols;
    const xp = prData.inter_protocol || {};
    const xpTag = document.getElementById("xproto-tag");
    if (xpTag) {
      xpTag.textContent = xp.enabled ? (xp.allow_all ? "INTER-PROTOCOL: FULL MESH" : "INTER-PROTOCOL: SELECTIVE") : "INTER-PROTOCOL: DISABLED";
      xpTag.className = `hud-tag ${xp.enabled ? "cyan" : "muted"}`;
    }
    if (document.activeElement?.closest("#xproto-form") === null) {
      if (document.getElementById("xp-enabled")) document.getElementById("xp-enabled").checked = Boolean(xp.enabled);
      if (document.getElementById("xp-allow-all")) document.getElementById("xp-allow-all").checked = Boolean(xp.allow_all);
      if (document.getElementById("xp-pairs")) document.getElementById("xp-pairs").value = (xp.allowed_pairs || []).map((x) => `${x[0]}:${x[1]}`).join(", ");
    }

    const setTag = (id, obj) => {
      const el = document.getElementById(id);
      if (!el || !obj) return;
      el.textContent = obj.running ? `LIVE${obj.pid ? ` #${obj.pid}` : ""}` : obj.enabled ? "ENABLED/STOPPED" : "OFF";
      el.className = `hud-tag ${obj.running ? "cyan" : obj.enabled ? "amber" : "muted"}`;
    };
    setTag("ss-tag", p.strongswan);
    setTag("oc-tag", p.ocserv);
    setTag("hs-tag", p.headscale);
    setTag("nb-tag", p.nebula);
    setTag("zt-tag", p.zerotier);
    setTag("tc-tag", p.tinc);

    if (p.strongswan) {
      if (document.activeElement?.closest("#ss-form") === null) {
        document.getElementById("ss-enabled").checked = Boolean(p.strongswan.enabled);
        document.getElementById("ss-v4").value = p.strongswan.subnet_v4 || "";
        document.getElementById("ss-v6").value = p.strongswan.subnet_v6 || "";
      }
      const tb = document.getElementById("ss-users-tbody");
      tb.innerHTML = (p.strongswan.users || []).length
        ? p.strongswan.users.map((u) => `<tr><td class="mono"><strong>${escapeHtml(u.username)}</strong></td><td><div class="action-group"><a class="hud-btn primary sm" href="/api/protocols/strongswan/users/${u.id}/download?fmt=mobileconfig" download>.MOBILECONFIG</a><a class="hud-btn ghost sm" href="/api/protocols/strongswan/users/${u.id}/download?fmt=sswan" download>.SSWAN</a><a class="hud-btn ghost sm" href="/api/protocols/strongswan/users/${u.id}/download?fmt=windows" download>WIN .PS1</a><button class="hud-btn danger sm" data-action="delProtoUser" data-a0="strongswan" data-a1="${escapeHtml(u.id)}">DEL</button></div></td></tr>`).join("")
        : `<tr><td colspan="2" class="empty-cell">NO IKEV2 USERS.</td></tr>`;
    }

    if (p.ocserv) {
      if (document.activeElement?.closest("#oc-form") === null) {
        document.getElementById("oc-enabled").checked = Boolean(p.ocserv.enabled);
        document.getElementById("oc-port").value = p.ocserv.port || 4443;
        document.getElementById("oc-v4").value = p.ocserv.subnet_v4 || "";
        document.getElementById("oc-v6").value = p.ocserv.subnet_v6 || "";
      }
      const tb = document.getElementById("oc-users-tbody");
      tb.innerHTML = (p.ocserv.users || []).length
        ? p.ocserv.users.map((u) => `<tr><td class="mono"><strong>${escapeHtml(u.username)}</strong></td><td><div class="action-group"><a class="hud-btn primary sm" href="/api/protocols/ocserv/users/${u.id}/download" download>.CONF</a><button class="hud-btn danger sm" data-action="delProtoUser" data-a0="ocserv" data-a1="${escapeHtml(u.id)}">DEL</button></div></td></tr>`).join("")
        : `<tr><td colspan="2" class="empty-cell">NO OPENCONNECT USERS.</td></tr>`;
    }

    if (p.headscale && document.activeElement?.closest("#hs-form") === null) {
      document.getElementById("hs-enabled").checked = Boolean(p.headscale.enabled);
      document.getElementById("hs-port").value = p.headscale.port || 8085;
      document.getElementById("hs-dns").value = p.headscale.magic_dns_domain || "vardnet.internal";
      document.getElementById("hs-url").value = p.headscale.server_url || "";
      document.getElementById("hs-v4").value = p.headscale.subnet_v4 || "";
      document.getElementById("hs-v6").value = p.headscale.subnet_v6 || "";
    }

    if (p.nebula) {
      if (document.activeElement?.closest("#nb-form") === null) {
        document.getElementById("nb-enabled").checked = Boolean(p.nebula.enabled);
        document.getElementById("nb-port").value = p.nebula.port || 4242;
        document.getElementById("nb-v4").value = p.nebula.subnet_v4 || "";
      }
      const tb = document.getElementById("nb-nodes-tbody");
      tb.innerHTML = (p.nebula.nodes || []).length
        ? p.nebula.nodes.map((n) => `<tr><td class="mono"><strong>${escapeHtml(n.name)}</strong> (${escapeHtml(n.overlay_ip || "")})</td><td><div class="action-group"><a class="hud-btn primary sm" href="/api/protocols/nebula/nodes/${n.id}/download" download>.YML</a><button class="hud-btn danger sm" data-action="delProtoNode" data-a0="nebula" data-a1="${escapeHtml(n.id)}">DEL</button></div></td></tr>`).join("")
        : `<tr><td colspan="2" class="empty-cell">NO NEBULA NODES.</td></tr>`;
    }

    if (p.zerotier) {
      if (document.activeElement?.closest("#zt-form") === null) {
        document.getElementById("zt-enabled").checked = Boolean(p.zerotier.enabled);
        document.getElementById("zt-port").value = p.zerotier.port || 9993;
        document.getElementById("zt-nwids").value = (p.zerotier.network_ids || []).join(", ");
        document.getElementById("zt-v4").value = p.zerotier.subnet_v4 || "";
        document.getElementById("zt-v6").value = p.zerotier.subnet_v6 || "";
      }
      const live = p.zerotier.live || {};
      const infoEl = document.getElementById("zt-live-info");
      if (infoEl) infoEl.textContent = `NODE ID: ${live.node_id || "NOT RUNNING"} · JOINED NETWORKS: ${(live.networks || []).length}`;
    }

    if (p.tinc) {
      if (document.activeElement?.closest("#tc-form") === null) {
        document.getElementById("tc-enabled").checked = Boolean(p.tinc.enabled);
        document.getElementById("tc-port").value = p.tinc.port || 655;
        document.getElementById("tc-v4").value = p.tinc.subnet_v4 || "";
        document.getElementById("tc-v6").value = p.tinc.subnet_v6 || "";
      }
      const tb = document.getElementById("tc-nodes-tbody");
      tb.innerHTML = (p.tinc.nodes || []).length
        ? p.tinc.nodes.map((n) => `<tr><td class="mono"><strong>${escapeHtml(n.name)}</strong> (${escapeHtml(n.overlay_ip_v4 || "")})</td><td><div class="action-group"><a class="hud-btn primary sm" href="/api/protocols/tinc/nodes/${n.id}/download" download>.SH BUNDLE</a><button class="hud-btn danger sm" data-action="delProtoNode" data-a0="tinc" data-a1="${escapeHtml(n.id)}">DEL</button></div></td></tr>`).join("")
        : `<tr><td colspan="2" class="empty-cell">NO TINC NODES.</td></tr>`;
    }
  } catch (err) {
    console.warn("Multi-Protocol panel error:", err);
  }
}

window.controlProc = async function (name, action) {
  try {
    await api(`/api/processes/${name}/${action}`, { method: "POST" });
    renderMultiProtocolPanel();
  } catch (err) {
    alert(`Process ${action} failed: ${err.message}`);
  }
};

window.viewProcLogs = async function (name) {
  const res = await api(`/api/processes/${name}/logs?lines=120`);
  document.getElementById("proc-log-title").textContent = `LIVE DAEMON LOGS // ${name.toUpperCase()}`;
  document.getElementById("proc-log-text").textContent = res.logs || "(empty)";
  document.getElementById("proc-log-box").classList.remove("hidden");
};

document.getElementById("btn-close-proc-log")?.addEventListener("click", () => {
  document.getElementById("proc-log-box")?.classList.add("hidden");
});
document.getElementById("btn-refresh-procs")?.addEventListener("click", renderMultiProtocolPanel);

document.getElementById("xproto-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const raw = document.getElementById("xp-pairs").value.trim();
  const pairs = raw ? raw.split(",").map((x) => x.trim().split(":").map((s) => s.trim())).filter((a) => a.length === 2 && a[0] && a[1]) : [];
  await api("/api/inter-protocol", {
    method: "PUT",
    body: JSON.stringify({
      enabled: document.getElementById("xp-enabled").checked,
      allow_all: document.getElementById("xp-allow-all").checked,
      allowed_pairs: pairs,
    }),
  });
  document.getElementById("xp-msg").textContent = "INTER-PROTOCOL MATRIX APPLIED TO KERNEL.";
  renderMultiProtocolPanel();
});

async function _saveProto(proto, payload, msgId) {
  const el = document.getElementById(msgId);
  el.textContent = "APPLYING...";
  try {
    await api(`/api/protocols/${proto}`, { method: "PUT", body: JSON.stringify(payload) });
    el.textContent = "APPLIED LIVE.";
    renderMultiProtocolPanel();
  } catch (err) {
    el.textContent = `ERR: ${err.message}`;
  }
}

document.getElementById("ss-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  _saveProto("strongswan", { enabled: document.getElementById("ss-enabled").checked, subnet_v4: document.getElementById("ss-v4").value.trim(), subnet_v6: document.getElementById("ss-v6").value.trim() }, "ss-msg");
});
document.getElementById("oc-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  _saveProto("ocserv", { enabled: document.getElementById("oc-enabled").checked, port: parseInt(document.getElementById("oc-port").value, 10), subnet_v4: document.getElementById("oc-v4").value.trim(), subnet_v6: document.getElementById("oc-v6").value.trim() }, "oc-msg");
});
document.getElementById("hs-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  _saveProto("headscale", { enabled: document.getElementById("hs-enabled").checked, port: parseInt(document.getElementById("hs-port").value, 10), magic_dns_domain: document.getElementById("hs-dns").value.trim(), server_url: document.getElementById("hs-url").value.trim(), subnet_v4: document.getElementById("hs-v4").value.trim(), subnet_v6: document.getElementById("hs-v6").value.trim() }, "hs-msg");
});
document.getElementById("nb-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  _saveProto("nebula", { enabled: document.getElementById("nb-enabled").checked, port: parseInt(document.getElementById("nb-port").value, 10), subnet_v4: document.getElementById("nb-v4").value.trim() }, "nb-msg");
});
document.getElementById("zt-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const nwids = document.getElementById("zt-nwids").value.split(",").map((x) => x.trim()).filter(Boolean);
  _saveProto("zerotier", { enabled: document.getElementById("zt-enabled").checked, port: parseInt(document.getElementById("zt-port").value, 10), network_ids: nwids, subnet_v4: document.getElementById("zt-v4").value.trim(), subnet_v6: document.getElementById("zt-v6").value.trim() }, "zt-msg");
});
document.getElementById("tc-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  _saveProto("tinc", { enabled: document.getElementById("tc-enabled").checked, port: parseInt(document.getElementById("tc-port").value, 10), subnet_v4: document.getElementById("tc-v4").value.trim(), subnet_v6: document.getElementById("tc-v6").value.trim() }, "tc-msg");
});

document.getElementById("ss-user-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/protocols/strongswan/users", { method: "POST", body: JSON.stringify({ username: document.getElementById("ss-u-name").value.trim(), password: document.getElementById("ss-u-pass").value }) });
  e.target.reset();
  renderMultiProtocolPanel();
});
document.getElementById("oc-user-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/protocols/ocserv/users", { method: "POST", body: JSON.stringify({ username: document.getElementById("oc-u-name").value.trim(), password: document.getElementById("oc-u-pass").value }) });
  e.target.reset();
  renderMultiProtocolPanel();
});
document.getElementById("nb-node-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/protocols/nebula/nodes", { method: "POST", body: JSON.stringify({ name: document.getElementById("nb-n-name").value.trim(), groups: document.getElementById("nb-n-groups").value.trim() }) });
  e.target.reset();
  renderMultiProtocolPanel();
});
document.getElementById("tc-node-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/protocols/tinc/nodes", { method: "POST", body: JSON.stringify({ name: document.getElementById("tc-n-name").value.trim() }) });
  e.target.reset();
  renderMultiProtocolPanel();
});

window.delProtoUser = async function (proto, uid) {
  await api(`/api/protocols/${proto}/users/${uid}`, { method: "DELETE" });
  renderMultiProtocolPanel();
};
window.delProtoNode = async function (proto, nid) {
  await api(`/api/protocols/${proto}/nodes/${nid}`, { method: "DELETE" });
  renderMultiProtocolPanel();
};

document.getElementById("btn-hs-preauth")?.addEventListener("click", async () => {
  const out = document.getElementById("hs-preauth-out");
  try {
    const res = await api("/api/protocols/headscale/preauth", { method: "POST", body: JSON.stringify({ user: "vardnet", expiration: "24h", reusable: true }) });
    out.textContent = res.raw || JSON.stringify(res.data, null, 2);
    out.classList.remove("hidden");
  } catch (err) {
    out.textContent = `ERR: ${err.message}`;
    out.classList.remove("hidden");
  }
});

// ---------------------------------------------------------------------------
// PERIODIC & ON-DEMAND SPEEDTESTS (HUB <-> HUB & HUB <-> SPOKE)
// ---------------------------------------------------------------------------
async function renderSpeedtestPanel() {
  try {
    const data = await api("/api/speedtest").catch(() => null);
    if (!data) return;
    const cfg = data.config || {};
    const tag = document.getElementById("st-status-tag");
    if (tag) {
      tag.textContent = data.running
        ? "RUNNING..."
        : cfg.enabled
        ? `EVERY ${cfg.interval_minutes || 60} MIN (${cfg.payload_mb || 4} MB)`
        : "SCHEDULER: OFF";
      tag.className = `hud-tag ${data.running ? "amber" : cfg.enabled ? "cyan" : "muted"}`;
    }
    if (document.activeElement?.closest("#speedtest-config-form") === null) {
      if (document.getElementById("st-enabled")) document.getElementById("st-enabled").checked = Boolean(cfg.enabled);
      if (document.getElementById("st-h2h")) document.getElementById("st-h2h").checked = Boolean(cfg.test_hub_to_hub);
      if (document.getElementById("st-h2s")) document.getElementById("st-h2s").checked = Boolean(cfg.test_hub_to_spoke);
      if (document.getElementById("st-interval")) document.getElementById("st-interval").value = cfg.interval_minutes || 60;
      if (document.getElementById("st-payload")) document.getElementById("st-payload").value = cfg.payload_mb || 4;
    }
    const tbody = document.getElementById("speedtest-tbody");
    const rows = data.history || [];
    if (tbody) {
      tbody.innerHTML = rows.length
        ? rows
            .slice(0, 30)
            .map(
              (r) => `
            <tr>
              <td class="mono" style="font-size:10px">${escapeHtml((r.ts || "").replace("T", " ").slice(0, 19))}</td>
              <td><span class="hud-tag ${r.target_type === "hub" ? "cyan" : "amber"}">${r.target_type === "hub" ? "HUB ↔ HUB" : "HUB ↔ SPOKE"}</span></td>
              <td class="mono"><strong>${escapeHtml(r.target_name || r.target_id)}</strong></td>
              <td class="mono">${r.download_mbps != null ? `<strong>${r.download_mbps} Mbps</strong>` : "—"}</td>
              <td class="mono">${r.upload_mbps != null ? `<strong>${r.upload_mbps} Mbps</strong>` : "—"}</td>
              <td class="mono">${r.rtt_ms != null ? `${r.rtt_ms} ms / ±${r.jitter_ms ?? 0} ms` : "—"}</td>
              <td>
                ${r.ok ? '<span class="hud-tag cyan">OK</span>' : `<span class="hud-tag alarm" title="${escapeHtml(r.error || "")}">FAIL</span>`}
                <button class="hud-btn ghost sm" data-action="runSingleSpeedtest" data-a0="${escapeHtml(r.target_type)}" data-a1="${escapeHtml(r.target_id)}">RE-TEST</button>
              </td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="7" class="empty-cell">NO SPEEDTEST RESULTS YET — CLICK "RUN ALL SPEEDTESTS NOW".</td></tr>`;
    }
  } catch (err) {
    console.warn("Speedtest panel error:", err);
  }
}

document.getElementById("speedtest-config-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("st-msg");
  try {
    await api("/api/speedtest/config", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("st-enabled").checked,
        test_hub_to_hub: document.getElementById("st-h2h").checked,
        test_hub_to_spoke: document.getElementById("st-h2s").checked,
        interval_minutes: parseInt(document.getElementById("st-interval").value, 10) || 60,
        payload_mb: parseInt(document.getElementById("st-payload").value, 10) || 4,
      }),
    });
    msg.textContent = "SPEEDTEST SCHEDULE SAVED.";
    renderSpeedtestPanel();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-run-speedtest-all")?.addEventListener("click", async () => {
  const msg = document.getElementById("st-msg");
  msg.textContent = "MEASURING HUB ↔ HUB & HUB ↔ SPOKE LINKS...";
  try {
    const res = await api("/api/speedtest/run", { method: "POST" });
    msg.textContent = `COMPLETED ${res.count || 0} SPEEDTEST(S).`;
    renderSpeedtestPanel();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

window.runSingleSpeedtest = async function (targetType, targetId) {
  const msg = document.getElementById("st-msg");
  msg.textContent = `MEASURING ${targetType.toUpperCase()} ${targetId}...`;
  try {
    const res = await api(`/api/speedtest/run/${targetType}/${targetId}`, { method: "POST" });
    msg.textContent = res.ok
      ? `${res.target_name}: ↓ ${res.download_mbps} Mbps / ↑ ${res.upload_mbps} Mbps (${res.rtt_ms} ms)`
      : `FAILED: ${res.error}`;
    renderSpeedtestPanel();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
};

// ---------------------------------------------------------------------------
// 00 // ONE-CLICK-FITS-ALL ASSISTANT & SOFTETHER MULTI-HUB FAILOVER
// ---------------------------------------------------------------------------
let _wizScenario = "rw-lan";
let _wizClient = "windows-sstp";
let _wizLastResult = null;

document.querySelectorAll(".wiz-sc-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    _wizScenario = btn.dataset.sc;
    document.querySelectorAll(".wiz-sc-btn").forEach((b) => {
      b.classList.toggle("primary", b === btn);
      b.classList.toggle("ghost", b !== btn);
    });
    const lanWrap = document.getElementById("wiz-lan-wrap");
    if (lanWrap) lanWrap.style.opacity = _wizScenario === "lan-lan" ? "1" : "0.45";
  });
});

document.querySelectorAll(".wiz-cl-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    _wizClient = btn.dataset.cl;
    document.querySelectorAll(".wiz-cl-btn").forEach((b) => {
      b.classList.toggle("primary", b === btn);
      b.classList.toggle("ghost", b !== btn);
    });
  });
});

document.getElementById("wizard-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("wiz-msg");
  msg.textContent = "KONFIGURIERE LIVE...";
  try {
    const res = await api("/api/wizard/provision", {
      method: "POST",
      body: JSON.stringify({
        scenario: _wizScenario,
        client: _wizClient,
        name: document.getElementById("wiz-name").value.trim(),
        lan_subnets: document.getElementById("wiz-lans").value.trim(),
      }),
    });
    _wizLastResult = res;
    document.getElementById("wiz-res-title").textContent = `BEREIT: ${res.scenario.toUpperCase()} VIA ${res.client.toUpperCase()} (${res.name})`;
    const creds = document.getElementById("wiz-res-creds");
    if (res.password) {
      creds.innerHTML = `<strong>ZUGANGSDATEN:</strong> Benutzer: <code>${escapeHtml(res.username)}</code> &nbsp;|&nbsp; Passwort: <code>${escapeHtml(res.password)}</code>`;
      creds.classList.remove("hidden");
    } else {
      creds.classList.add("hidden");
    }
    document.getElementById("wiz-res-steps").innerHTML = (res.steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    document.getElementById("wiz-res-qrs").innerHTML = (res.qr_profiles || [])
      .map(
        (p) => `<div style="background:#fff;color:#0b1220;padding:8px;border-radius:4px;text-align:center;max-width:210px">
          <div style="font-size:10px;font-weight:700;margin-bottom:4px">${escapeHtml(p.label)}</div>
          <div>${p.qr_svg || ""}</div>
          <div style="font-size:9px;word-break:break-all">${escapeHtml(p.endpoint || "")}</div>
        </div>`
      )
      .join("");
    document.getElementById("wiz-res-code").textContent = res.download_content || "";
    document.getElementById("wiz-result-box").classList.remove("hidden");
    msg.textContent = "ERFOLGREICH PROVISIONIERT!";
    refreshAll();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("btn-wiz-download")?.addEventListener("click", () => {
  if (!_wizLastResult?.download_content) return;
  const blob = new Blob([_wizLastResult.download_content], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = _wizLastResult.filename || "vardnet-config.txt";
  a.click();
});

document.getElementById("btn-wiz-copy")?.addEventListener("click", () => {
  if (_wizLastResult?.download_content) navigator.clipboard?.writeText(_wizLastResult.download_content);
});

async function renderSoftetherFailoverPanel() {
  try {
    const data = await api("/api/softether/failover").catch(() => null);
    if (!data) return;
    const badge = document.getElementById("se-ha-badge");
    if (badge) {
      badge.textContent = data.enabled
        ? `SOFTETHER ${(data.ha_failover_mode || "active-standby").toUpperCase()}${data.failover_pinned_hub ? ` (PIN: ${data.failover_pinned_hub})` : ""}`
        : "SOFTETHER: DISABLED";
      badge.className = `hud-tag ${data.enabled ? "cyan" : "muted"}`;
    }
    const epEl = document.getElementById("se-ha-endpoints");
    if (epEl) {
      epEl.textContent = `VIRTUAL HUB: ${data.virtual_hub} · SSTP: ${data.sstp_enabled ? "ON" : "OFF"} (${data.sstp_hostname}) · FAILOVER ENDPOINTS: ${(data.failover_endpoints || []).join(" -> ")}`;
    }
    const tb = document.getElementById("se-ha-tbody");
    if (tb) {
      tb.innerHTML = (data.nodes || []).length
        ? data.nodes
            .map(
              (n) => `<tr>
                <td class="mono"><strong>${escapeHtml(n.node_id)}</strong> ${n.is_local ? '<span class="hud-tag cyan">LOCAL</span>' : ""}</td>
                <td class="mono">${escapeHtml(n.wg_ip_v4 || "-")}</td>
                <td><span class="hud-tag ${n.reachable ? "cyan" : "alarm"}">${n.reachable ? "ONLINE" : "OFFLINE"}</span></td>
                <td><span class="hud-tag ${n.softether_active ? "cyan" : "muted"}">${n.softether_active ? "ACTIVE" : "STANDBY"}</span></td>
                <td><button class="hud-btn ghost sm" data-action="switchSoftetherFailover" data-a0="${escapeHtml(n.node_id)}">PIN HUB</button></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="empty-cell">NO HA HUB NODES.</td></tr>`;
    }
  } catch (err) {
    console.warn("SoftEther HA panel error:", err);
  }
}

window.switchSoftetherFailover = async function (targetHub, mode) {
  const payload = { enabled: true };
  if (targetHub !== null) payload.target_hub = targetHub;
  if (mode) payload.ha_failover_mode = mode;
  await api("/api/softether/failover/switch", { method: "POST", body: JSON.stringify(payload) });
  renderSoftetherFailoverPanel();
  refreshAll();
};

document.getElementById("btn-se-ha-active")?.addEventListener("click", () => switchSoftetherFailover("auto", "active-active"));
document.getElementById("btn-se-ha-standby")?.addEventListener("click", () => switchSoftetherFailover("auto", "active-standby"));
document.getElementById("btn-se-ha-auto")?.addEventListener("click", () => switchSoftetherFailover("auto", null));

// ---------------------------------------------------------------------------
// +HUB / +SPOKE DEPLOYMENT & EXPANSION SCRIPT GENERATOR
// ---------------------------------------------------------------------------
let _dgLast = null;
let _dgFmt = "sh";

function _renderDgCode() {
  if (!_dgLast) return;
  const codeEl = document.getElementById("dg-code");
  if (!codeEl) return;
  if (_dgFmt === "compose") codeEl.textContent = _dgLast.docker_compose_yml || "";
  else if (_dgFmt === "portainer") codeEl.textContent = _dgLast.portainer_stack_yml || "";
  else if (_dgFmt === "wg_network") codeEl.textContent = _dgLast.wg_network_conf || "";
  else if (_dgFmt === "routes_fw") codeEl.textContent = _dgLast.routes_firewall_sh || "";
  else codeEl.textContent = _dgLast.deploy_script_sh || "";
}

document.getElementById("dg-type")?.addEventListener("change", (e) => {
  const portEl = document.getElementById("dg-webui-port");
  if (portEl) portEl.value = e.target.value === "hub" ? "8445" : "8444";
});

document.querySelectorAll(".dg-fmt-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    _dgFmt = btn.dataset.fmt;
    document.querySelectorAll(".dg-fmt-btn").forEach((b) => {
      b.classList.toggle("primary", b === btn);
      b.classList.toggle("ghost", b !== btn);
    });
    _renderDgCode();
  });
});

document.getElementById("deploy-gen-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("dg-msg");
  msg.textContent = "GENERIERE KEYS, PSK & DEPLOYMENT-SKRIPTE...";
  try {
    const res = await api("/api/deploy/generate", {
      method: "POST",
      body: JSON.stringify({
        type: document.getElementById("dg-type").value,
        mode: document.getElementById("dg-mode").value,
        name: document.getElementById("dg-name").value.trim(),
        public_endpoint: document.getElementById("dg-endpoint").value.trim(),
        routed_subnets: document.getElementById("dg-subnets").value.trim(),
        webui_port: parseInt(document.getElementById("dg-webui-port").value, 10) || 8444,
        lan_interface: document.getElementById("dg-iface").value.trim() || "eth0",
      }),
    });
    _dgLast = res;
    _dgFmt = "sh";
    document.getElementById("dg-meta").innerHTML =
      `<strong>TYP:</strong> +${escapeHtml(res.type.toUpperCase())} (${escapeHtml(res.name)}) · <strong>MODE:</strong> ${escapeHtml(res.mode.toUpperCase())}<br/>` +
      `<strong>ONE-TIME SETUP KEY:</strong> <code>${escapeHtml(res.setup_key)}</code><br/>` +
      `<strong>256-BIT PSK:</strong> <code>${escapeHtml(res.psk)}</code><br/>` +
      `<strong>ROUTED LANS:</strong> <code>${escapeHtml((res.routed_subnets || []).join(", ") || "none")}</code>` +
      (res.primary_ha_peer_entry ? `<br/><strong>PRIMARY HUB HA_PEERS ENTRY:</strong> <code>${escapeHtml(res.primary_ha_peer_entry)}</code>` : "");
    document.getElementById("dg-result-box").classList.remove("hidden");
    _renderDgCode();
    msg.textContent = "DEPLOYMENT-SKRIPTE & KEYS BEREIT!";
    refreshAll();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("btn-dg-copy")?.addEventListener("click", () => {
  const txt = document.getElementById("dg-code")?.textContent || "";
  if (txt) navigator.clipboard?.writeText(txt);
});

document.getElementById("btn-dg-download")?.addEventListener("click", () => {
  if (!_dgLast) return;
  const txt = document.getElementById("dg-code")?.textContent || "";
  const fname = _dgFmt === "compose"
    ? `docker-compose-${_dgLast.name}.yml`
    : _dgFmt === "portainer"
      ? `portainer-${_dgLast.name}.yml`
      : _dgFmt === "wg_network"
        ? `${_dgLast.type === "hub" ? "wg-ha" : "wg0"}-${_dgLast.name}.conf`
        : _dgFmt === "routes_fw"
          ? `apply-routes-firewall-${_dgLast.name}.sh`
          : `deploy-${_dgLast.name}.sh`;
  const blob = new Blob([txt], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = fname;
  a.click();
});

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
const _lanHubE2eByMac = {};

function syncLanSpokeSelector() {
  const sel = document.getElementById("lan-spoke-select");
  if (!sel) return;
  const prev = sel.value;
  const opts = ['<option value="">— SELECT SPOKE —</option>']
    .concat((state.spokes || []).map((s) => `<option value="${s.id}">${escapeHtml(s.name)} (${escapeHtml(s.tunnel_ip_v4)})</option>`));
  sel.innerHTML = opts.join("");
  if (prev && (state.spokes || []).some((s) => s.id === prev)) sel.value = prev;
  else if (!prev && state.spokes?.length) sel.value = state.spokes[0].id;
}

function _hubLanPorts() {
  const raw = document.getElementById("lan-tcp-ports")?.value || "";
  return raw.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => n >= 1 && n <= 65535);
}

function renderHubLanDevices(devices) {
  const tbody = document.getElementById("lan-devices-tbody");
  if (!tbody) return;
  if (!devices || !devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">KEINE BEKANNTEN MAC-ADRESSEN GEFUNDEN. KLICKE "SCAN SPOKE LAN (ARP/NDP)".</td></tr>`;
    return;
  }
  tbody.innerHTML = devices.map((d) => {
    const ips = [...(d.ipv4 || []), ...(d.ipv6 || [])].join(", ") || "—";
    const stCol = d.state === "REACHABLE" ? "cyan" : d.state === "CACHED" ? "muted" : "amber";
    const lt = d.last_test;
    let spTest = `<span class="panel-note">NOT TESTED</span>`;
    if (lt) {
      const tcpStr = (lt.tcp_results || []).map((t) => `${t.port}:${t.open ? "OPEN" : "CLOSED"}`).join(" ");
      spTest = `<span class="hud-tag ${lt.ok ? "cyan" : "alarm"}">${lt.ok ? "OK" : "FAIL"}${lt.rtt_ms != null ? ` · ${lt.rtt_ms}ms` : ""}</span>${tcpStr ? ` <span class="panel-note">${escapeHtml(tcpStr)}</span>` : ""}`;
    }
    const e2e = _lanHubE2eByMac[d.mac];
    const e2eHtml = e2e
      ? `<span class="hud-tag ${e2e.ok ? "cyan" : "alarm"}">${e2e.ok ? "E2E OK" : "FAIL"}${e2e.rtt_ms != null ? ` · ${e2e.rtt_ms}ms` : ""}</span>`
      : `<span class="panel-note">—</span>`;
    return `<tr>
      <td class="mono"><strong>${escapeHtml(d.mac)}</strong></td>
      <td>${escapeHtml(d.label || "") || '<span class="panel-note">(unnamed)</span>'}</td>
      <td class="mono">${escapeHtml(ips)}</td>
      <td><span class="hud-tag ${stCol}">${escapeHtml(d.state || "UNKNOWN")}</span></td>
      <td>${spTest}</td>
      <td>${e2eHtml}</td>
      <td style="white-space:nowrap">
        <button class="hud-btn primary sm" data-action="hubTestSpokeLan" data-a0="${escapeHtml(d.mac)}">TEST</button>
        <button class="hud-btn ghost sm" data-action="hubLabelSpokeLan" data-a0="${escapeHtml(d.mac)}" data-a1="${escapeHtml(d.label || "")}">LABEL</button>
      </td>
    </tr>`;
  }).join("");
}

async function loadHubSpokeLanDevices() {
  const sid = document.getElementById("lan-spoke-select")?.value;
  const msg = document.getElementById("lan-msg");
  if (!sid) { if (msg) msg.textContent = "BITTE ZUERST EINEN SPOKE AUSWÄHLEN."; return; }
  if (msg) msg.textContent = "LADE BEKANNTE MAC-ADRESSEN VOM SPOKE...";
  try {
    const res = await api(`/api/spokes/${sid}/lan/devices`);
    renderHubLanDevices(res.devices || []);
    if (msg) {
      msg.textContent = res.cached
        ? `OFFLINE-CACHE (${res.devices?.length || 0} MACS) — SPOKE NICHT ERREICHBAR (${res.error || "wg0 offline"}).`
        : `${res.devices?.length || 0} BEKANNTE MAC-GERÄTE IM LAN VON ${res.spoke_name} (${res.lan_interface || "eth0"}).`;
    }
  } catch (err) {
    if (msg) msg.textContent = `FEHLER: ${err.message}`;
  }
}

window.hubTestSpokeLan = async function (mac) {
  const sid = document.getElementById("lan-spoke-select")?.value;
  const msg = document.getElementById("lan-msg");
  if (!sid) return;
  if (msg) msg.textContent = `TESTE ${mac} (SPOKE -> LAN & HUB -> LAN ÜBER WG0)...`;
  try {
    const res = await api(`/api/spokes/${sid}/lan/test`, {
      method: "POST",
      body: JSON.stringify({ target: mac, tcp_ports: _hubLanPorts() }),
    });
    if (res.hub_e2e) _lanHubE2eByMac[mac] = res.hub_e2e;
    if (msg) {
      msg.textContent = `${mac} (${res.ip}): SPOKE->LAN ${res.ok ? `OK (${res.rtt_ms ?? "—"}ms)` : "FAIL"} · HUB->LAN ${res.hub_e2e?.ok ? `OK (${res.hub_e2e.rtt_ms ?? "—"}ms)` : "FAIL"}`;
    }
    await loadHubSpokeLanDevices();
  } catch (err) {
    if (msg) msg.textContent = `FEHLER: ${err.message}`;
  }
};

window.hubLabelSpokeLan = async function (mac, cur) {
  const sid = document.getElementById("lan-spoke-select")?.value;
  if (!sid) return;
  const lbl = prompt(`Gerätename für MAC ${mac}:`, cur || "");
  if (lbl === null) return;
  await api(`/api/spokes/${sid}/lan/label`, { method: "POST", body: JSON.stringify({ mac, label: lbl }) });
  await loadHubSpokeLanDevices();
};

document.getElementById("lan-spoke-select")?.addEventListener("change", loadHubSpokeLanDevices);
document.getElementById("btn-lan-refresh")?.addEventListener("click", loadHubSpokeLanDevices);
document.getElementById("btn-lan-discover")?.addEventListener("click", async () => {
  const sid = document.getElementById("lan-spoke-select")?.value;
  const msg = document.getElementById("lan-msg");
  if (!sid) { if (msg) msg.textContent = "BITTE ZUERST EINEN SPOKE AUSWÄHLEN."; return; }
  if (msg) msg.textContent = "SCANNE SPOKE-LAN (ARP + IPV6 NDP)...";
  try {
    const res = await api(`/api/spokes/${sid}/lan/discover`, { method: "POST", body: JSON.stringify({}) });
    renderHubLanDevices(res.devices || []);
    if (msg) msg.textContent = `SCAN ABGESCHLOSSEN: ${res.probed_ips} IPS GEPRÜFT, ${res.discovered_count} MAC-GERÄTE ERKANNT.`;
  } catch (err) {
    if (msg) msg.textContent = `FEHLER: ${err.message}`;
  }
});
document.getElementById("btn-lan-test-all")?.addEventListener("click", async () => {
  const sid = document.getElementById("lan-spoke-select")?.value;
  const msg = document.getElementById("lan-msg");
  if (!sid) { if (msg) msg.textContent = "BITTE ZUERST EINEN SPOKE AUSWÄHLEN."; return; }
  if (msg) msg.textContent = "TESTE ALLE BEKANNTEN LAN-CLIENTS (SPOKE -> LAN & HUB -> LAN)...";
  try {
    const res = await api(`/api/spokes/${sid}/lan/test`, {
      method: "POST",
      body: JSON.stringify({ all: true, tcp_ports: _hubLanPorts() }),
    });
    for (const r of res.results || []) {
      if (r.mac && r.hub_e2e) _lanHubE2eByMac[r.mac] = r.hub_e2e;
    }
    renderHubLanDevices(res.devices || []);
    if (msg) msg.textContent = `GETESTET: ${res.tested} CLIENTS (${res.reachable} ERREICHBAR, ${res.unreachable} NICHT ERREICHBAR).`;
  } catch (err) {
    if (msg) msg.textContent = `FEHLER: ${err.message}`;
  }
});

// ============================================================================
// SPOKE <-> SPOKE TRAFFIC TRACER VIA HUB
// ============================================================================
function syncTraceSpokeSelectors() {
  const sSel = document.getElementById("trace-src-spoke");
  const dSel = document.getElementById("trace-dst-spoke");
  if (!sSel || !dSel) return;
  const spokes = state.spokes || [];
  const prevS = sSel.value;
  const prevD = dSel.value;
  const opts = ['<option value="">— SELECT SPOKE —</option>'].concat(
    spokes.map((s) => `<option value="${s.id}">${escapeHtml(s.name)} (${escapeHtml(s.tunnel_ip_v4)})</option>`)
  );
  sSel.innerHTML = opts.join("");
  dSel.innerHTML = opts.join("");
  if (prevS && spokes.some((s) => s.id === prevS)) sSel.value = prevS;
  else if (spokes.length >= 1) sSel.value = spokes[0].id;
  if (prevD && spokes.some((s) => s.id === prevD)) dSel.value = prevD;
  else if (spokes.length >= 2) dSel.value = spokes[1].id;
}

document.getElementById("traffic-trace-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const srcId = document.getElementById("trace-src-spoke").value;
  const dstId = document.getElementById("trace-dst-spoke").value;
  const dstIp = document.getElementById("trace-dst-ip").value.trim();
  const cap = document.getElementById("trace-capture-pkts").checked;
  const msg = document.getElementById("trace-msg");
  const badge = document.getElementById("trace-mode-badge");
  if (!srcId || !dstId || srcId === dstId) {
    msg.textContent = "BITTE ZWEI UNTERSCHIEDLICHE SPOKES AUSWÄHLEN.";
    return;
  }
  msg.textContent = cap ? "TRACING PATH + LIVE WG0 TCPDUMP (3s)..." : "TRACING SPOKE -> HUB -> SPOKE PATH...";
  if (badge) { badge.textContent = "TRACING..."; badge.className = "hud-tag amber"; }
  try {
    const res = await api("/api/trace/spoke-to-spoke", {
      method: "POST",
      body: JSON.stringify({ source_spoke_id: srcId, dest_spoke_id: dstId, dest_ip: dstIp || undefined, capture_packets: cap, capture_seconds: 3 }),
    });
    document.getElementById("trace-result-box").classList.remove("hidden");
    if (badge) {
      badge.textContent = `${res.path_mode}${res.total_rtt_ms != null ? ` · ${res.total_rtt_ms}ms` : ""}`;
      badge.className = `hud-tag ${res.policy_allowed ? "cyan" : "alarm"}`;
    }
    msg.textContent = `${res.policy_reason}${res.direct_link_available ? ` · OPTIONAL WG-DIRECT VERFÜGBAR (M:${res.direct_link_metric})` : ""}`;

    const hopsEl = document.getElementById("trace-hops-visual");
    hopsEl.innerHTML = (res.hops || [])
      .map((h, i) => {
        const col = h.status === "online" || h.status === "target" ? "#3BE8FF" : h.status === "disabled" ? "#FF3B4E" : "#FFB020";
        const arrow = i < res.hops.length - 1 ? `<span style="color:#3BE8FF;font-family:monospace;font-weight:700;font-size:14px">&rarr;</span>` : "";
        return `
          <div style="border:1px solid ${col};background:#0B1426;padding:8px 12px;border-radius:3px;min-width:155px">
            <div style="font-size:9px;color:${col};font-family:monospace;font-weight:700">HOP #${h.hop} · ${escapeHtml(h.role)}</div>
            <div style="font-size:12px;color:#D6EEFA;font-family:monospace;font-weight:700;margin:2px 0">${escapeHtml(h.node)}</div>
            <div style="font-size:10px;color:#8FAAC2;font-family:monospace">${escapeHtml(h.ip)} · ${escapeHtml(h.iface)}</div>
            <div style="font-size:9px;color:#67F5B8;font-family:monospace">M:${h.metric} · ${escapeHtml(h.status.toUpperCase())}</div>
          </div>
          ${arrow}`;
      })
      .join("");

    const kr = res.hub_kernel_routes || {};
    const hp = res.hub_probes || {};
    document.getElementById("trace-kernel-out").textContent = [
      `=== POLICY ===\n${res.policy_allowed ? "ALLOW" : "DENY"} — ${res.policy_reason}`,
      `\n=== HUB KERNEL ROUTE TO SOURCE (${res.source_spoke.tunnel_ip_v4}) ===\n${kr.to_source?.raw || "(none)"}`,
      `\n=== HUB KERNEL ROUTE TO TARGET (${res.target_ip}) ===\n${kr.to_dest?.raw || "(none)"}`,
      `\n=== HUB ICMP PROBES ===`,
      `Hub -> Source (${res.source_spoke.name}): ${hp.hub_to_source?.ok ? `OK (${hp.hub_to_source.rtt_ms}ms, loss ${hp.hub_to_source.loss_pct}%)` : `FAIL (${hp.hub_to_source?.error || "no reply"})`}`,
      `Hub -> Target (${res.target_ip}): ${hp.hub_to_dest?.ok ? `OK (${hp.hub_to_dest.rtt_ms}ms, loss ${hp.hub_to_dest.loss_pct}%)` : `FAIL (${hp.hub_to_dest?.error || "no reply"})`}`,
    ].join("\n");

    const e2e = res.spoke_e2e_trace || {};
    const e2eLines = [`=== SOURCE SPOKE E2E TRACE (${res.source_spoke.name} -> ${res.target_ip}) ===`];
    if (e2e.ttl_hops) {
      e2eLines.push(`Kernel Route on Spoke: ${e2e.kernel_route || "—"}`);
      e2eLines.push(`End-to-End Ping: ${e2e.ping?.ok ? `OK (${e2e.ping.rtt_ms}ms, loss ${e2e.ping.loss_pct}%)` : `FAIL (${e2e.ping?.error || "unreachable"})`}`);
      for (const th of e2e.ttl_hops) {
        e2eLines.push(`  TTL ${th.ttl}: ${th.hop_ip} ${th.rtt_ms != null ? `(${th.rtt_ms} ms)` : "(timeout)"} ${th.reached ? "[REACHED]" : ""}`);
      }
    } else {
      e2eLines.push(`(Spoke E2E unavailable: ${e2e.error || "offline"})`);
    }
    if (res.tcpdump) {
      e2eLines.push(`\n=== LIVE TCPDUMP (${res.tcpdump.iface} · filter: ${res.tcpdump.filter}) ===`);
      if (res.tcpdump.packets?.length) e2eLines.push(...res.tcpdump.packets);
      else e2eLines.push(res.tcpdump.error || "(0 matching packets captured in window)");
    }
    document.getElementById("trace-e2e-out").textContent = e2eLines.join("\n");
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
    if (badge) { badge.textContent = "ERROR"; badge.className = "hud-tag alarm"; }
  }
});

// ============================================================================
// INTER-PROTOCOL ACCESS TESTER (ALL ENABLED PROTOCOLS)
// ============================================================================
document.getElementById("btn-xproto-test-all")?.addEventListener("click", async () => {
  const msg = document.getElementById("xp-msg");
  const box = document.getElementById("xproto-test-box");
  const sumEl = document.getElementById("xproto-test-summary");
  const tbody = document.getElementById("xproto-test-tbody");
  if (msg) msg.textContent = "TESTE INTER-PROTOKOLL-ZUGRIFF FÜR ALLE AKTIVIERTEN PROTOKOLLE...";
  try {
    const res = await api("/api/inter-protocol/test", { method: "POST", body: JSON.stringify({}) });
    box.classList.remove("hidden");
    const s = res.summary || {};
    const names = (res.enabled_protocols || []).map((p) => p.protocol.toUpperCase()).join(", ");
    sumEl.innerHTML =
      `<strong>AKTIVIERTE PROTOKOLLE (${(res.enabled_protocols || []).length}):</strong> ${escapeHtml(names)}<br/>` +
      `<strong>KERNEL IP_FORWARD:</strong> V4=${res.ip_forward_v4 ? "ON" : "OFF"} · V6=${res.ip_forward_v6 ? "ON" : "OFF"} · ` +
      `<strong>ERGEBNIS:</strong> ${s.pass || 0} PASS · ${s.ready || 0} READY · ${s.blocked || 0} BLOCKED · ${s.fail || 0} FAIL (${s.total_pairs || 0} PAARE)`;

    const vCol = { PASS: "cyan", READY: "cyan", BLOCKED: "amber", FAIL: "alarm" };
    tbody.innerHTML = (res.results || []).length
      ? res.results
          .map(
            (r) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(r.source.toUpperCase())} &rarr; ${escapeHtml(r.dest.toUpperCase())}</strong></td>
            <td class="mono" style="font-size:10px">${escapeHtml(r.source_interface)} (${r.source_iface_up ? "UP" : "DOWN"}) &rarr; ${escapeHtml(r.dest_interface)} (${r.dest_iface_up ? "UP" : "DOWN"})</td>
            <td><span class="hud-tag ${r.policy_allowed ? "cyan" : "amber"}">${r.policy_allowed ? "ALLOW" : "DENY"}</span></td>
            <td class="mono" style="font-size:10px">V4:${r.firewall_v4_rule ? "OK" : "—"} · V6:${r.firewall_v6_rule ? "OK" : "—"}</td>
            <td class="mono" style="font-size:10px">${r.ping_ok ? `PING OK (${r.rtt_ms ?? "—"}ms)` : escapeHtml(r.kernel_route || "—")}</td>
            <td><span class="hud-tag ${vCol[r.verdict] || "muted"}">${escapeHtml(r.verdict)}</span></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="empty-cell">MINDESTENS 2 PROTOKOLLE AKTIVIEREN, UM INTER-PROTOKOLL-PAARE ZU TESTEN.</td></tr>`;
    if (msg) msg.textContent = `INTER-PROTOKOLL-TEST ABGESCHLOSSEN (${s.total_pairs || 0} PAARE GEPRÜFT).`;
  } catch (err) {
    if (msg) msg.textContent = `FEHLER: ${err.message}`;
  }
});

// ============================================================================
// TAB 11: SPLIT-DNS (DNSMASQ) & AD/THREAT-FILTERING
// ============================================================================
async function loadDnsPanel() {
  try {
    const d = await api("/api/dns");
    const tag = document.getElementById("dns-status-tag");
    if (tag) {
      tag.textContent = !d.enabled ? "DISABLED" : d.running ? `LIVE (PID ${d.pid})` : d.installed ? "ENABLED" : "NOT INSTALLED";
      tag.className = `hud-tag ${d.running ? "cyan" : d.enabled ? "amber" : "muted"}`;
    }
    const bTag = document.getElementById("dns-blocked-tag");
    if (bTag) bTag.textContent = `${(d.blocked_domain_count || 0).toLocaleString()} BLOCKED`;

    if (document.activeElement?.closest("#dns-form") === null) {
      document.getElementById("dns-enabled").checked = Boolean(d.enabled);
      document.getElementById("dns-local-domain").value = d.local_domain || "vardnet.intern";
      document.getElementById("dns-upstreams").value = (d.upstream_servers || []).join(", ");
      document.getElementById("dns-auto-spokes").checked = d.auto_spoke_records !== false;
      document.getElementById("dns-auto-macs").checked = d.auto_mac_records !== false;
      document.getElementById("dns-push-clients").checked = Boolean(d.push_hub_dns_to_clients);
      const pSet = new Set(d.blocklist_presets || []);
      document.querySelectorAll(".dns-preset-cb").forEach((cb) => { cb.checked = pSet.has(cb.value); });
      document.getElementById("dns-split-domains").value = (d.split_domains || []).map((r) => `${r.domain}=${r.server_ip}`).join("\n");
      document.getElementById("dns-host-records").value = (d.host_records || []).map((r) => `${r.hostname}=${r.ip}`).join("\n");
      document.getElementById("dns-custom-block").value = (d.custom_blocklist || []).join(", ");
      document.getElementById("dns-custom-allow").value = (d.custom_allowlist || []).join(", ");
    }

    const tb = document.getElementById("dns-records-tbody");
    if (tb) {
      const recs = d.generated_records || [];
      tb.innerHTML = recs.length
        ? recs.map((r) => `<tr><td class="mono"><strong>${escapeHtml(r.hostname)}</strong></td><td><span class="hud-tag cyan">${escapeHtml(r.family)}</span></td><td class="mono">${escapeHtml(r.ip)}</td><td class="mono" style="font-size:10px">${escapeHtml(r.source)}</td></tr>`).join("")
        : `<tr><td colspan="4" class="empty-cell">NO INTERNAL DNS RECORDS YET.</td></tr>`;
    }
  } catch (err) {
    console.warn("DNS panel load error:", err);
  }
}

document.querySelector('.hud-tab[data-tab="dns"]')?.addEventListener("click", loadDnsPanel);

document.getElementById("dns-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("dns-msg");
  msg.textContent = "SPEICHERE & STARTE DNSMASQ...";
  try {
    const parsePairs = (txt, k1, k2) =>
      txt.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((l) => {
        const [a, b] = l.split("=").map((x) => (x || "").trim());
        return a && b ? { [k1]: a, [k2]: b } : null;
      }).filter(Boolean);
    const presets = [...document.querySelectorAll(".dns-preset-cb:checked")].map((cb) => cb.value);
    await api("/api/dns", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("dns-enabled").checked,
        local_domain: document.getElementById("dns-local-domain").value.trim() || "vardnet.intern",
        upstream_servers: document.getElementById("dns-upstreams").value.split(",").map((s) => s.trim()).filter(Boolean),
        auto_spoke_records: document.getElementById("dns-auto-spokes").checked,
        auto_mac_records: document.getElementById("dns-auto-macs").checked,
        push_hub_dns_to_clients: document.getElementById("dns-push-clients").checked,
        blocklist_presets: presets,
        split_domains: parsePairs(document.getElementById("dns-split-domains").value, "domain", "server_ip"),
        host_records: parsePairs(document.getElementById("dns-host-records").value, "hostname", "ip"),
        custom_blocklist: document.getElementById("dns-custom-block").value.split(",").map((s) => s.trim()).filter(Boolean),
        custom_allowlist: document.getElementById("dns-custom-allow").value.split(",").map((s) => s.trim()).filter(Boolean),
      }),
    });
    msg.textContent = "SPLIT-DNS KONFIGURATION AKTIV & VIA WG-HA SYNCHRONISIERT.";
    await loadDnsPanel();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("btn-dns-refresh-lists")?.addEventListener("click", async () => {
  const msg = document.getElementById("dns-msg");
  msg.textContent = "LADE BLOCKLIST-PRESETS HERUNTER...";
  try {
    const r = await api("/api/dns/blocklists/refresh", { method: "POST", body: JSON.stringify({}) });
    msg.textContent = `BLOCKLISTS AKTUALISIERT: ${(r.blocked_domain_count || 0).toLocaleString()} DOMAINS GESPERRT.`;
    await loadDnsPanel();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("dns-query-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("dns-query-out");
  out.textContent = "QUERYING DNS...";
  try {
    const r = await api("/api/dns/query", {
      method: "POST",
      body: JSON.stringify({
        query: document.getElementById("dns-q-name").value.trim(),
        record_type: document.getElementById("dns-q-type").value,
        server_ip: document.getElementById("dns-q-server").value.trim() || undefined,
      }),
    });
    out.textContent =
      `QUERY  : ${r.query} (${r.type}) @ ${r.server}\n` +
      `STATUS : ${r.blocked ? "BLOCKED (AD/THREAT FILTER)" : r.ok ? "RESOLVED" : "NO ANSWER / ERROR"} · RTT: ${r.rtt_ms} ms\n` +
      `ANSWERS: ${(r.answers || []).join(", ") || r.error || "(none)"}`;
  } catch (err) {
    out.textContent = `ERR: ${err.message}`;
  }
});

// ============================================================================
// LIVE TRAFFIC SVG GRAPHS (TIME-SERIES) & LINUX TC/HTB QOS
// ============================================================================
async function loadTrafficAndQos() {
  try {
    const tSel = document.getElementById("ts-target-select");
    if (tSel && state.spokes?.length) {
      const prev = tSel.value || "all";
      tSel.innerHTML = ['<option value="all">ALL HUB TRAFFIC</option>']
        .concat(state.spokes.map((s) => `<option value="${s.id}">${escapeHtml(s.name)}</option>`))
        .join("");
      tSel.value = prev;
    }
    const tf = document.getElementById("ts-tf-select")?.value || "1h";
    const tgt = document.getElementById("ts-target-select")?.value || "all";
    const [hist, qos] = await Promise.all([
      api(`/api/traffic/history?timeframe=${encodeURIComponent(tf)}&target=${encodeURIComponent(tgt)}`),
      api("/api/qos"),
    ]);

    const kpi = document.getElementById("ts-kpis");
    if (kpi) {
      kpi.innerHTML = `<span style="color:#3BE8FF">RX PEAK: ${hist.peak_rx_mbps} Mbps (AVG ${hist.avg_rx_mbps})</span> &nbsp;|&nbsp; <span style="color:#67F5B8">TX PEAK: ${hist.peak_tx_mbps} Mbps (AVG ${hist.avg_tx_mbps})</span> &nbsp;|&nbsp; SAMPLES: ${hist.count}`;
    }

    const svg = document.getElementById("traffic-svg");
    if (svg) {
      const pts = hist.points || [];
      const W = 900; const H = 180; const pad = 24;
      const maxVal = Math.max(1, hist.peak_rx_mbps || 0, hist.peak_tx_mbps || 0);
      if (pts.length < 2) {
        svg.innerHTML = `<text x="450" y="95" text-anchor="middle" fill="#5D7A94" font-size="11" font-family="monospace">COLLECTING 15s TRAFFIC SAMPLES... (${pts.length} SAMPLE)</text>`;
      } else {
        const toPath = (key) =>
          pts.map((p, i) => {
            const x = pad + (i / (pts.length - 1)) * (W - pad * 2);
            const y = H - pad - ((p[key] || 0) / maxVal) * (H - pad * 2);
            return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
          }).join(" ");
        svg.innerHTML = `
          <line x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}" stroke="#1E3557" stroke-width="1" />
          <line x1="${pad}" y1="${pad}" x2="${W - pad}" y2="${pad}" stroke="#14233B" stroke-dasharray="3 4" />
          <text x="${pad + 4}" y="${pad + 10}" fill="#5D7A94" font-size="9" font-family="monospace">${maxVal.toFixed(1)} Mbps</text>
          <path d="${toPath("rx_mbps")}" fill="none" stroke="#3BE8FF" stroke-width="2" />
          <path d="${toPath("tx_mbps")}" fill="none" stroke="#67F5B8" stroke-width="2" />
        `;
      }
    }

    if (qos?.config && document.activeElement?.closest("#qos-form") === null) {
      document.getElementById("qos-enabled").checked = Boolean(qos.config.enabled);
      document.getElementById("qos-prio-ctrl").checked = qos.config.prioritize_control !== false;
      document.getElementById("qos-ret-days").value = qos.config.retention_days ?? 7;
      const spEntries = Object.entries(qos.config.spoke_limits || {}).filter(([, v]) => v?.enabled).map(([k, v]) => `${k}=${v.download_mbps}:${v.priority || "normal"}`);
      const prEntries = Object.entries(qos.config.protocol_limits || {}).filter(([, v]) => v?.enabled).map(([k, v]) => `${k}=${v.rate_mbps}:${v.priority || "normal"}`);
      document.getElementById("qos-spoke-limits").value = spEntries.join(", ");
      document.getElementById("qos-proto-limits").value = prEntries.join(", ");
    }
  } catch (err) {
    console.warn("Traffic/QoS load error:", err);
  }
}

document.querySelector('.hud-tab[data-tab="diagnostics"]')?.addEventListener("click", loadTrafficAndQos);
document.getElementById("btn-ts-refresh")?.addEventListener("click", loadTrafficAndQos);
document.getElementById("ts-tf-select")?.addEventListener("change", loadTrafficAndQos);
document.getElementById("ts-target-select")?.addEventListener("change", loadTrafficAndQos);

document.getElementById("qos-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("qos-msg");
  msg.textContent = "WENDE TC/HTB QOS AN...";
  try {
    const parseLim = (raw, rateKey) => {
      const out = {};
      for (const part of String(raw || "").split(",").map((x) => x.trim()).filter(Boolean)) {
        const [id, spec] = part.split("=").map((x) => (x || "").trim());
        if (!id || !spec) continue;
        const [mbpsStr, prio] = spec.split(":");
        const mbps = parseInt(mbpsStr, 10) || 100;
        const matchSp = (state.spokes || []).find((s) => s.id === id || s.name.toLowerCase() === id.toLowerCase());
        const key = rateKey === "download_mbps" && matchSp ? matchSp.id : id;
        out[key] = { enabled: true, [rateKey]: mbps, priority: ["high", "normal", "low"].includes(prio) ? prio : "normal" };
      }
      return out;
    };
    const res = await api("/api/qos", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("qos-enabled").checked,
        prioritize_control: document.getElementById("qos-prio-ctrl").checked,
        retention_days: parseInt(document.getElementById("qos-ret-days").value, 10) || 7,
        spoke_limits: parseLim(document.getElementById("qos-spoke-limits").value, "download_mbps"),
        protocol_limits: parseLim(document.getElementById("qos-proto-limits").value, "rate_mbps"),
      }),
    });
    msg.textContent = `QOS GESPEICHERT & VIA WG-HA SYNCHRONISIERT (${res.planned_commands?.length || 0} TC-REGELN).`;
    await loadTrafficAndQos();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

// ============================================================================
// TAB 12: FRROUTING (BGP + OSPF + OSPF6 + BFD)
// ============================================================================
async function loadFrrPanel() {
  try {
    const d = await api("/api/frr");
    const c = d.config || {};
    const tag = document.getElementById("frr-status-tag");
    if (tag) {
      tag.textContent = !c.enabled ? "DISABLED" : d.running ? "FRR LIVE" : d.installed ? "CONFIGURED" : "NOT INSTALLED";
      tag.className = `hud-tag ${d.running ? "cyan" : c.enabled ? "amber" : "muted"}`;
    }
    if (document.activeElement?.closest("#frr-form") === null) {
      document.getElementById("frr-enabled").checked = Boolean(c.enabled);
      document.getElementById("frr-router-id").value = c.router_id || "10.100.0.1";
      document.getElementById("frr-asn").value = c.local_asn || 65100;
      document.getElementById("frr-bgp").checked = c.bgp_enabled !== false;
      document.getElementById("frr-ospf").checked = c.ospf_enabled !== false;
      document.getElementById("frr-ospf6").checked = c.ospf6_enabled !== false;
      document.getElementById("frr-bfd").checked = c.bfd_enabled !== false;
      document.getElementById("frr-allow-def").checked = Boolean(c.allow_default_route);
      document.getElementById("frr-neighbors").value = (c.bgp_neighbors || [])
        .map((n) => `${n.ip}|${n.remote_asn}|${n.password_md5 || ""}|${n.description || ""}`)
        .join("\n");
    }
    const confOut = document.getElementById("frr-conf-out");
    if (confOut) confOut.textContent = d.rendered_conf || "";
  } catch (err) {
    console.warn("FRR panel error:", err);
  }
}

document.querySelector('.hud-tab[data-tab="frr"]')?.addEventListener("click", loadFrrPanel);

document.getElementById("frr-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("frr-msg");
  msg.textContent = "SCHREIBE & STARTE FRROUTING...";
  try {
    const neighbors = document.getElementById("frr-neighbors").value
      .split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
      .map((l) => {
        const [ip, asn, md5, desc] = l.split("|").map((x) => (x || "").trim());
        return ip ? { ip, remote_asn: parseInt(asn, 10) || 65101, password_md5: md5 || "", description: desc || "", bfd: true } : null;
      }).filter(Boolean);
    await api("/api/frr", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("frr-enabled").checked,
        router_id: document.getElementById("frr-router-id").value.trim(),
        local_asn: parseInt(document.getElementById("frr-asn").value, 10) || 65100,
        bgp_enabled: document.getElementById("frr-bgp").checked,
        ospf_enabled: document.getElementById("frr-ospf").checked,
        ospf6_enabled: document.getElementById("frr-ospf6").checked,
        bfd_enabled: document.getElementById("frr-bfd").checked,
        allow_default_route: document.getElementById("frr-allow-def").checked,
        bgp_neighbors: neighbors,
      }),
    });
    msg.textContent = "FRR KONFIGURATION AKTIV (BGP / OSPF / OSPF6 / BFD).";
    await loadFrrPanel();
  } catch (err) {
    msg.textContent = `FEHLER: ${err.message}`;
  }
});

document.getElementById("btn-frr-vtysh")?.addEventListener("click", async () => {
  const out = document.getElementById("frr-vtysh-out");
  out.textContent = "QUERYING VTYSH...";
  try {
    const v = await api("/api/frr/vtysh");
    out.textContent = v.ok
      ? `=== BGP SUMMARY ===\n${v.bgp || "(none)"}\n\n=== OSPF NEIGHBORS ===\n${v.ospf || "(none)"}\n\n=== OSPF6 NEIGHBORS ===\n${v.ospf6 || "(none)"}\n\n=== BFD PEERS ===\n${v.bfd || "(none)"}\n\n=== ROUTES ===\n${v.routes || "(none)"}`
      : `VTYSH UNAVAILABLE: ${v.error}`;
  } catch (err) {
    out.textContent = `ERR: ${err.message}`;
  }
});

// ============================================================================
// REGRESSION CHECK (10 INVARIANTS) & 14-DAY GITHUB UPDATE CHECKER
// ============================================================================
function renderRegressionResult(res) {
  const badge = document.getElementById("reg-status-badge");
  const tbody = document.getElementById("reg-tbody");
  if (!res || !res.checks?.length) return;
  if (badge) {
    badge.textContent = res.ok ? `PASS (${res.passed}/${res.total})` : `FAIL (${res.failed} ISSUE)`;
    badge.className = `hud-tag ${res.ok ? "cyan" : "alarm"}`;
  }
  if (tbody) {
    tbody.innerHTML = res.checks
      .map(
        (c) => `<tr>
          <td><span class="hud-tag ${c.ok ? "cyan" : "alarm"}">${c.ok ? "PASS" : "FAIL"}</span></td>
          <td class="mono"><strong>${escapeHtml(c.name)}</strong></td>
          <td class="mono" style="font-size:10px">${escapeHtml(c.detail)}</td>
        </tr>`
      )
      .join("");
  }
}

function renderUpdateCheck(u) {
  const badge = document.getElementById("upd-status-badge");
  const box = document.getElementById("upd-details-box");
  if (!u) return;
  if (badge) {
    badge.textContent = u.error ? "CHECK ERROR" : u.update_available ? `UPDATE: v${u.latest_version}` : "UP TO DATE";
    badge.className = `hud-tag ${u.error ? "amber" : u.update_available ? "amber" : "cyan"}`;
  }
  if (box) {
    box.innerHTML =
      `<strong>LAUFENDE VERSION:</strong> <code>v${escapeHtml(u.current_version)}</code><br/>` +
      `<strong>AKTUELL AUF GITHUB (${escapeHtml(u.repo || "itmkoeln/vardnet")}):</strong> <code>v${escapeHtml(u.latest_version)}</code> ${u.latest_title ? `(${escapeHtml(u.latest_title)})` : ""}<br/>` +
      `<strong>STATUS:</strong> ${u.update_available ? `<span style="color:#FFB020">NEUE VERSION VERFÜGBAR</span> · <a href="${escapeHtml(u.release_url)}" target="_blank" rel="noopener">RELEASE ANSEHEN</a>` : `<span style="color:#67F5B8">AKTUELLER STAND IST LAUFENDER STATUS</span>`}<br/>` +
      `<strong>PRÜFINTERVALL:</strong> alle ${escapeHtml(u.interval_days || 14)} Tage · <strong>LETZTE PRÜFUNG:</strong> ${escapeHtml((u.last_checked_at || "—").replace("T", " ").slice(0, 19))} · <strong>NÄCHSTE:</strong> ${escapeHtml((u.next_check_at || "—").replace("T", " ").slice(0, 19))}` +
      (u.error ? `<br/><span style="color:#FF3B4E">HINWEIS: ${escapeHtml(u.error)}</span>` : "");
  }
}

function renderPskRotation(st) {
  if (!st) return;
  const badge = document.getElementById("psk-rot-badge");
  if (badge) {
    badge.textContent = st.enabled ? `ACTIVE · EVERY ${st.interval_hours}H` : "DISABLED";
    badge.className = `hud-tag ${st.enabled ? "cyan" : "muted"}`;
  }
  const en = document.getElementById("psk-rot-enabled");
  if (en) en.checked = Boolean(st.enabled);
  const iv = document.getElementById("psk-rot-interval");
  if (iv) iv.value = String(st.interval_hours || 24);
  const lp = document.getElementById("psk-rot-live-push");
  if (lp) lp.checked = st.push_live_to_spokes !== false;
  const fo = document.getElementById("psk-rot-force-offline");
  if (fo) fo.checked = Boolean(st.rotate_on_push_failure);
  const box = document.getElementById("psk-rot-summary");
  if (box) {
    const resLines = (st.last_results || [])
      .map((r) => `• <strong>${escapeHtml(r.spoke_name)}</strong>: <code>${escapeHtml(r.status)}</code> — ${escapeHtml(r.detail)}`)
      .join("<br/>");
    box.innerHTML =
      `<strong>TOTAL ROTATIONS:</strong> ${escapeHtml(st.total_rotations || 0)} · ` +
      `<strong>LAST RUN:</strong> ${escapeHtml((st.last_run_at || "—").replace("T", " ").slice(0, 19))} · ` +
      `<strong>NEXT:</strong> ${escapeHtml((st.next_run_at || "—").replace("T", " ").slice(0, 19))}` +
      (resLines ? `<br/>${resLines}` : "");
  }
}

function renderPqcKemDaemon(st) {
  if (!st) return;
  const badge = document.getElementById("pqc-kem-badge");
  if (badge) {
    badge.textContent = st.enabled ? (st.running ? `LIVE · UDP :${st.port}` : "ENABLED (INIT)") : "OPTIONAL (OFF)";
    badge.className = `hud-tag ${st.running ? "cyan" : st.enabled ? "amber" : "muted"}`;
  }
  const en = document.getElementById("pqc-kem-enabled");
  if (en) en.checked = Boolean(st.enabled);
  const pt = document.getElementById("pqc-kem-port");
  if (pt) pt.value = String(st.port || 51829);
  const iv = document.getElementById("pqc-kem-interval");
  if (iv) iv.value = String(st.interval_sec || 120);
  const wh = document.getElementById("pqc-kem-wgha");
  if (wh) wh.checked = st.apply_to_wg_ha !== false;
  const box = document.getElementById("pqc-kem-summary");
  if (box) {
    box.innerHTML =
      `<strong>ALGORITHM:</strong> <code>${escapeHtml(st.algorithm || "ML-KEM-1024 + ML-DSA-87 + HKDF-SHA512")}</code> · ` +
      `<strong>ML-KEM FP:</strong> <code>${escapeHtml(st.kem_fingerprint || "not generated yet")}</code> · ` +
      `<strong>ML-DSA FP:</strong> <code>${escapeHtml(st.dsa_fingerprint || "not generated yet")}</code>` +
      (st.last_error ? `<br/><span style="color:#FF3B4E">ERR: ${escapeHtml(st.last_error)}</span>` : "");
  }
}

async function loadRegressionAndUpdate() {
  try {
    const [reg, upd, psk, kem] = await Promise.all([
      api("/api/regression/status"),
      api("/api/update-check"),
      api("/api/pqc/psk-rotation"),
      api("/api/pqc/kem-daemon"),
    ]);
    renderRegressionResult(reg);
    renderUpdateCheck(upd);
    renderPskRotation(psk);
    renderPqcKemDaemon(kem);
  } catch (err) {
    console.warn("Regression/Update/PSK/KEM panel error:", err);
  }
}

document.getElementById("pqc-kem-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("pqc-kem-msg");
  msg.textContent = "APPLYING...";
  try {
    const st = await api("/api/pqc/kem-daemon", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("pqc-kem-enabled").checked,
        port: Number(document.getElementById("pqc-kem-port").value || 51829),
        interval_sec: Number(document.getElementById("pqc-kem-interval").value || 120),
        apply_to_wg_ha: document.getElementById("pqc-kem-wgha").checked,
      }),
    });
    renderPqcKemDaemon(st);
    msg.textContent = st.enabled ? `PQC KEM-DAEMON LIVE ON UDP :${st.port}` : "PQC KEM-DAEMON DISABLED.";
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-pqc-kem-rekey")?.addEventListener("click", async () => {
  const msg = document.getElementById("pqc-kem-msg");
  if (msg) msg.textContent = "RUNNING ML-KEM-1024 + ML-DSA-87 HANDSHAKE...";
  try {
    const r = await api("/api/pqc/kem-daemon/rekey", { method: "POST", body: JSON.stringify({}) });
    const sc = r.self_check;
    if (msg) msg.textContent = sc ? `OK: ML-KEM-1024 CT=${sc.ciphertext_bytes}B · ML-DSA-87 SIG=${sc.signature_bytes}B · PSK FP=${sc.psk_fingerprint}` : "DONE.";
    loadRegressionAndUpdate();
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("psk-rot-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("psk-rot-msg");
  msg.textContent = "SAVING...";
  try {
    const st = await api("/api/pqc/psk-rotation", {
      method: "PUT",
      body: JSON.stringify({
        enabled: document.getElementById("psk-rot-enabled").checked,
        interval_hours: Number(document.getElementById("psk-rot-interval").value || 24),
        push_live_to_spokes: document.getElementById("psk-rot-live-push").checked,
        rotate_on_push_failure: document.getElementById("psk-rot-force-offline").checked,
      }),
    });
    renderPskRotation(st);
    msg.textContent = "POLICY SAVED (HA-SYNCED).";
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("btn-psk-rot-now")?.addEventListener("click", async () => {
  const msg = document.getElementById("psk-rot-msg");
  if (msg) msg.textContent = "ROTATING PSKS...";
  try {
    const st = await api("/api/pqc/psk-rotation/run", { method: "POST", body: JSON.stringify({ force_all: true }) });
    renderPskRotation(st);
    if (msg) msg.textContent = `DONE: ${st.rotated_count || 0} SPOKE(S) ROTATED.`;
  } catch (err) {
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
});

document.querySelector('.hud-tab[data-tab="security"]')?.addEventListener("click", loadRegressionAndUpdate);
document.getElementById("btn-reg-run")?.addEventListener("click", async () => {
  const badge = document.getElementById("reg-status-badge");
  if (badge) { badge.textContent = "RUNNING..."; badge.className = "hud-tag amber"; }
  try {
    renderRegressionResult(await api("/api/regression/run", { method: "POST", body: JSON.stringify({}) }));
  } catch (err) {
    if (badge) { badge.textContent = "ERROR"; badge.className = "hud-tag alarm"; }
  }
});
document.getElementById("btn-upd-now")?.addEventListener("click", async () => {
  const badge = document.getElementById("upd-status-badge");
  if (badge) { badge.textContent = "CHECKING GITHUB..."; badge.className = "hud-tag amber"; }
  try {
    renderUpdateCheck(await api("/api/update-check/now", { method: "POST", body: JSON.stringify({}) }));
  } catch (err) {
    if (badge) { badge.textContent = "ERROR"; badge.className = "hud-tag alarm"; }
  }
});

// ============================================================================
// GRANULAR L3/L4 FIREWALL RULES & SITE GROUPS (TENANTS)
// ============================================================================
async function loadFirewallAndGroups() {
  try {
    const fw = await api("/api/firewall");
    const badge = document.getElementById("fw-status-badge");
    if (badge) {
      badge.textContent = `${fw.live_mode ? "LIVE" : "PLAN"} · V4:${fw.v4_rule_count} V6:${fw.v6_rule_count}`;
      badge.className = `hud-tag ${fw.live_mode ? "cyan" : "amber"}`;
    }
    const rtb = document.getElementById("fw-rules-tbody");
    if (rtb) {
      const rules = fw.rules || [];
      rtb.innerHTML = rules.length
        ? rules
            .map(
              (r) => `<tr>
                <td class="mono">#${escapeHtml(r.priority)}</td>
                <td><span class="hud-tag ${r.action === "ACCEPT" ? "cyan" : "alarm"}">${escapeHtml(r.action)}</span></td>
                <td><strong>${escapeHtml(r.name)}</strong></td>
                <td class="mono" style="font-size:10px">${escapeHtml(r.protocol.toUpperCase())}${r.dport ? `:${escapeHtml(r.dport)}` : ""} · ${escapeHtml(r.source)} &rarr; ${escapeHtml(r.destination)}</td>
                <td><div class="action-group">
                  <button class="hud-btn ghost sm" data-action="toggleFwRule" data-a0="${escapeHtml(r.id)}" data-a1="${!r.enabled}">${r.enabled ? "PAUSE" : "ENABLE"}</button>
                  <button class="hud-btn danger sm" data-action="delFwRule" data-a0="${escapeHtml(r.id)}">DEL</button>
                </div></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="empty-cell">NO CUSTOM L3/L4 RULES CONFIGURED.</td></tr>`;
    }
    const stb = document.getElementById("sg-tbody");
    if (stb) {
      stb.innerHTML = (fw.site_groups || [])
        .map(
          (g) => `<tr>
            <td class="mono"><strong>${escapeHtml(g.name)}</strong></td>
            <td><span class="hud-tag ${g.isolated ? "amber" : "cyan"}">${g.isolated ? "ISOLATED" : "OPEN"}</span></td>
            <td class="mono" style="font-size:10px">${escapeHtml((g.allowed_groups || []).join(", ") || "—")}</td>
            <td>${g.name !== "default" ? `<button class="hud-btn danger sm" data-action="delSiteGroup" data-a0="${escapeHtml(g.id)}">DEL</button>` : "—"}</td>
          </tr>`
        )
        .join("");
    }
  } catch (err) {
    console.warn("Firewall panel error:", err);
  }
}

async function toggleFwRule(id, enabled) {
  await api(`/api/firewall/rules/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ enabled }) });
  loadFirewallAndGroups();
}

async function delFwRule(id) {
  await api(`/api/firewall/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
  loadFirewallAndGroups();
}

async function delSiteGroup(id) {
  await api(`/api/site-groups/${encodeURIComponent(id)}`, { method: "DELETE" });
  loadFirewallAndGroups();
}

document.querySelector('.hud-tab[data-tab="routing"]')?.addEventListener("click", loadFirewallAndGroups);
document.getElementById("fw-rule-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("fw-msg");
  msg.textContent = "APPLYING...";
  try {
    await api("/api/firewall/rules", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("fw-name").value,
        priority: Number(document.getElementById("fw-prio").value || 100),
        action: document.getElementById("fw-action").value,
        protocol: document.getElementById("fw-proto").value,
        source: document.getElementById("fw-src").value,
        destination: document.getElementById("fw-dst").value,
        dport: document.getElementById("fw-dport").value,
        log_drops: document.getElementById("fw-log").checked,
      }),
    });
    msg.textContent = "RULE APPLIED LIVE.";
    loadFirewallAndGroups();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("sg-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("sg-msg");
  msg.textContent = "SAVING...";
  try {
    await api("/api/site-groups", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("sg-name").value,
        description: document.getElementById("sg-desc").value,
        isolated: document.getElementById("sg-isolated").checked,
        allowed_groups: document.getElementById("sg-allowed").value,
      }),
    });
    msg.textContent = "SITE GROUP SAVED.";
    loadFirewallAndGroups();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

document.getElementById("fw-eval-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("fwe-out");
  out.textContent = "EVALUATING...";
  try {
    const r = await api("/api/firewall/evaluate", {
      method: "POST",
      body: JSON.stringify({
        src_ip: document.getElementById("fwe-src").value,
        dst_ip: document.getElementById("fwe-dst").value,
        protocol: document.getElementById("fwe-proto").value,
        dport: document.getElementById("fwe-port").value,
      }),
    });
    out.textContent = `${r.action} — ${r.detail}`;
  } catch (err) {
    out.textContent = `ERR: ${err.message}`;
  }
});

// ============================================================================
// SELF-SERVICE CLIENT PORTAL & LIVE PACKET MONITOR (WG0 / WG-HA)
// ============================================================================
async function loadSelfServicePortal() {
  const box = document.getElementById("portal-box");
  if (!box) return;
  box.textContent = "LOADING YOUR PERSONAL VPN PROFILES...";
  try {
    const p = await api("/api/portal/my-profiles");
    const parts = [`<strong>LOGGED IN AS:</strong> <code>${escapeHtml(p.user)}</code> (${escapeHtml(p.role)})`];
    if ((p.wireguard || []).length) {
      parts.push(
        `<div style="margin-top:8px"><strong>WIREGUARD PROFILES:</strong><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:6px">` +
          p.wireguard
            .map(
              (w) => `<div style="border:1px solid var(--line);padding:8px">
                <div class="mono"><strong>${escapeHtml(w.name)}</strong> (${escapeHtml(w.tunnel_ip_v4)})</div>
                ${w.profiles?.[0]?.qr_svg ? `<div style="background:#fff;padding:6px;margin:6px 0;max-width:160px">${w.profiles[0].qr_svg}</div>` : ""}
                ${w.has_private_key ? `<a class="hud-btn primary sm" href="/api/portal/download/wireguard/${encodeURIComponent(w.id)}" download>DOWNLOAD .CONF</a>` : `<span class="panel-note">Key reset (Zero-Knowledge)</span>`}
              </div>`
            )
            .join("") +
          `</div></div>`
      );
    }
    const links = [];
    for (const o of p.openvpn || []) links.push(`<a class="hud-btn ghost sm" href="${escapeHtml(o.download_url)}" download>OPENVPN: ${escapeHtml(o.name)}.ovpn</a>`);
    for (const s of p.softether || []) {
      links.push(`<a class="hud-btn primary sm" href="${escapeHtml(s.sstp_url)}" download>WIN11 SSTP: ${escapeHtml(s.username)}.ps1</a>`);
      links.push(`<a class="hud-btn ghost sm" href="${escapeHtml(s.guide_url)}" download>SOFTETHER: ${escapeHtml(s.username)}.txt</a>`);
    }
    for (const ss of p.strongswan || []) links.push(`<a class="hud-btn ghost sm" href="${escapeHtml(ss.download_url)}" download>IKEv2: ${escapeHtml(ss.username)}</a>`);
    for (const oc of p.ocserv || []) links.push(`<a class="hud-btn ghost sm" href="${escapeHtml(oc.download_url)}" download>OPENCONNECT: ${escapeHtml(oc.username)}</a>`);
    if (links.length) parts.push(`<div class="action-group" style="margin-top:8px">${links.join(" ")}</div>`);
    if (!(p.wireguard || []).length && !links.length) {
      parts.push(`<div class="panel-note" style="margin-top:6px">No personal VPN profiles are assigned to <code>${escapeHtml(p.user)}</code> yet. Ask an administrator to create a profile with your username.</div>`);
    }
    box.innerHTML = parts.join("");
  } catch (err) {
    box.textContent = `ERR: ${err.message}`;
  }
}

document.getElementById("btn-portal-load")?.addEventListener("click", loadSelfServicePortal);
document.querySelector('.hud-tab[data-tab="clients"]')?.addEventListener("click", loadSelfServicePortal);

async function loadPacketCounters() {
  const box = document.getElementById("pm-counters-box");
  if (!box) return;
  try {
    const c = await api("/api/packet-monitor/counters");
    const lines = (c.interfaces || []).map(
      (i) => `<strong>${escapeHtml(i.iface)}</strong> (${escapeHtml(i.state)}): RX ${escapeHtml(i.rx_packets)} pkts (${formatBytes(i.rx_bytes)}, drop ${escapeHtml(i.rx_dropped)}) · TX ${escapeHtml(i.tx_packets)} pkts (${formatBytes(i.tx_bytes)}, drop ${escapeHtml(i.tx_dropped)})`
    );
    box.innerHTML = lines.length ? lines.join("<br/>") : "No active kernel VPN interfaces detected.";
  } catch (err) {
    box.textContent = `ERR: ${err.message}`;
  }
}

document.getElementById("btn-pm-counters")?.addEventListener("click", loadPacketCounters);
document.getElementById("pm-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const badge = document.getElementById("pm-status-badge");
  const msg = document.getElementById("pm-msg");
  const tbody = document.getElementById("pm-tbody");
  if (badge) { badge.textContent = "CAPTURING..."; badge.className = "hud-tag amber"; }
  if (msg) msg.textContent = "RUNNING LIVE TCPDUMP...";
  try {
    const res = await api("/api/packet-monitor/capture", {
      method: "POST",
      body: JSON.stringify({
        iface: document.getElementById("pm-iface").value,
        protocol: document.getElementById("pm-proto").value,
        host_ip: document.getElementById("pm-host").value.trim(),
        port: document.getElementById("pm-port").value || null,
        duration_sec: Number(document.getElementById("pm-dur").value || 4),
        max_packets: Number(document.getElementById("pm-max").value || 40),
      }),
    });
    if (badge) { badge.textContent = `${res.count} PKTS`; badge.className = `hud-tag ${res.ok ? "cyan" : "alarm"}`; }
    if (msg) msg.textContent = res.error ? `ERR: ${res.error}` : `FILTER: ${res.filter}`;
    if (tbody) {
      tbody.innerHTML = (res.packets || []).length
        ? res.packets
            .map(
              (pk) => `<tr>
                <td class="mono">${escapeHtml(pk.ts)}</td>
                <td><span class="hud-tag cyan">${escapeHtml(pk.proto)}</span></td>
                <td class="mono">${escapeHtml(pk.src)}</td>
                <td class="mono">${escapeHtml(pk.dst)}</td>
                <td class="mono">${pk.length ?? "—"}</td>
                <td class="mono" style="font-size:10px">${escapeHtml(pk.summary)}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="6" class="empty-cell">NO PACKETS MATCHED FILTER DURING CAPTURE WINDOW.</td></tr>`;
    }
    loadPacketCounters();
  } catch (err) {
    if (badge) { badge.textContent = "ERROR"; badge.className = "hud-tag alarm"; }
    if (msg) msg.textContent = `ERR: ${err.message}`;
  }
});

// ============================================================================
// SITE-TO-SITE IPSEC (IKEV2 / XFRM FOR HARDWARE ROUTERS)
// ============================================================================
async function loadIpsecS2s() {
  try {
    const d = await api("/api/ipsec-s2s");
    const list = d.tunnels || [];
    const badge = document.getElementById("s2s-badge");
    if (badge) {
      badge.textContent = `${list.length} TUNNEL(S) · ${d.loaded ? "LOADED" : "READY"}`;
      badge.className = `hud-tag ${d.loaded ? "cyan" : "muted"}`;
    }
    const tb = document.getElementById("s2s-tbody");
    if (tb) {
      tb.innerHTML = list.length
        ? list
            .map(
              (t) => `<tr>
                <td class="mono"><strong>${escapeHtml(t.name)}</strong></td>
                <td class="mono">${escapeHtml(t.remote_host)}</td>
                <td class="mono" style="font-size:10.5px">${escapeHtml((t.remote_ts || []).join(", "))}</td>
                <td><span class="hud-tag cyan">${escapeHtml((t.vendor || "opnsense").toUpperCase())}</span></td>
                <td><div class="action-group">
                  <a class="hud-btn primary sm" href="/api/ipsec-s2s/${encodeURIComponent(t.id)}/export?vendor=${encodeURIComponent(t.vendor || "opnsense")}" download>EXPORT</a>
                  <button class="hud-btn danger sm" data-action="delIpsecS2s" data-a0="${escapeHtml(t.id)}">DEL</button>
                </div></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="empty-cell">NO SITE-TO-SITE IPSEC TUNNELS CONFIGURED.</td></tr>`;
    }
  } catch (err) {
    console.warn("IPsec S2S panel error:", err);
  }
}

async function delIpsecS2s(id) {
  await api(`/api/ipsec-s2s/${encodeURIComponent(id)}`, { method: "DELETE" });
  loadIpsecS2s();
}

document.querySelector('.hud-tab[data-tab="protocols"]')?.addEventListener("click", loadIpsecS2s);
document.getElementById("s2s-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("s2s-msg");
  msg.textContent = "APPLYING...";
  try {
    await api("/api/ipsec-s2s", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("s2s-name").value.trim(),
        remote_host: document.getElementById("s2s-remote-host").value.trim(),
        remote_ts: document.getElementById("s2s-remote-ts").value.trim(),
        vendor: document.getElementById("s2s-vendor").value,
        psk: document.getElementById("s2s-psk").value.trim(),
        dpd_delay_sec: Number(document.getElementById("s2s-dpd").value || 30),
      }),
    });
    msg.textContent = "S2S IPSEC TUNNEL SAVED & LOADED.";
    document.getElementById("s2s-form").reset();
    loadIpsecS2s();
  } catch (err) {
    msg.textContent = `ERR: ${err.message}`;
  }
});

// UniFi OS Dark / Light Theme Toggle (persisted in localStorage)
(function initThemeToggle() {
  const saved = localStorage.getItem("vardnet-theme") || "dark";
  if (saved === "light") document.documentElement.setAttribute("data-theme", "light");
  const btn = document.getElementById("btn-theme-toggle");
  const syncLabel = () => {
    if (!btn) return;
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    btn.textContent = isLight ? "Dark" : "Light";
  };
  syncLabel();
  btn?.addEventListener("click", () => {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    if (isLight) {
      document.documentElement.removeAttribute("data-theme");
      localStorage.setItem("vardnet-theme", "dark");
    } else {
      document.documentElement.setAttribute("data-theme", "light");
      localStorage.setItem("vardnet-theme", "light");
    }
    syncLabel();
  });
})();

// UniFi OS 6.0 Context Sidebar Controller (Collapse, Live Search, Telemetry & Admin Activity)
(function initUnifiContextPanel() {
  const shell = document.getElementById("unifi-shell");
  const setCollapsed = (c) => {
    if (!shell) return;
    shell.classList.toggle("ctx-collapsed", Boolean(c));
    localStorage.setItem("vardnet-ctx-collapsed", c ? "1" : "0");
  };
  if (localStorage.getItem("vardnet-ctx-collapsed") === "1") setCollapsed(true);

  document.getElementById("btn-ctx-collapse")?.addEventListener("click", () => setCollapsed(true));
  document.getElementById("btn-ctx-toggle")?.addEventListener("click", () => {
    setCollapsed(!shell?.classList.contains("ctx-collapsed"));
  });

  const switchTab = (tabName) => {
    const btn = document.querySelector(`.hud-tab[data-tab="${tabName}"]`);
    if (btn) btn.click();
  };
  document.getElementById("btn-ctx-wizard")?.addEventListener("click", () => switchTab("wizard"));
  document.getElementById("btn-ctx-audit-all")?.addEventListener("click", () => switchTab("security"));
  document.querySelectorAll("[data-jump-tab]").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.getAttribute("data-jump-tab")));
  });

  // Live table row filter in active tab
  const searchInput = document.getElementById("ctx-global-search");
  searchInput?.addEventListener("input", () => {
    const q = searchInput.value.trim().toLowerCase();
    const activePanel = document.querySelector(".tab-panel:not(.hidden)");
    if (!activePanel) return;
    activePanel.querySelectorAll("tbody tr").forEach((tr) => {
      if (tr.querySelector(".empty-cell")) return;
      const match = !q || (tr.textContent || "").toLowerCase().includes(q);
      tr.style.display = match ? "" : "none";
    });
  });

  async function syncUnifiContextPanel() {
    const st = state.status;
    if (!st) return;
    const hub = st.hub || {};
    const wg = st.wireguard || {};
    const ha = st.ha || {};
    const pqc = st.pqc || {};
    const obfs = st.obfs || {};
    const siteLabel = hub.public_endpoint ? hub.public_endpoint.split(":")[0] : "VardNet Hub";
    const el = (id) => document.getElementById(id);
    if (el("unifi-site-name")) el("unifi-site-name").textContent = siteLabel;
    if (el("ctx-hub-name")) el("ctx-hub-name").textContent = siteLabel;
    if (el("ctx-hub-ip")) el("ctx-hub-ip").textContent = hub.public_endpoint || hub.vpn_ip_v4 || "localhost:51820";
    if (el("ctx-pqc-mode")) el("ctx-pqc-mode").textContent = pqc.negotiated_kem || "MLKEM1024";
    if (el("ctx-wg-status")) el("ctx-wg-status").textContent = wg.interface_active ? `wg0 Up (${wg.spokes_online || 0} online)` : "wg0 Standby";
    if (el("ctx-ha-status")) el("ctx-ha-status").textContent = ha.mode === "active-active" ? `Active/Active (${ha.total_hubs || 1})` : (ha.role || "Standalone");
    const spokesCnt = wg.spokes_total ?? (state.spokes?.length || 0);
    const clientsCnt = state.clients?.length || 0;
    if (el("ctx-hub-counts")) el("ctx-hub-counts").textContent = `Hubs: ${ha.total_hubs || 1} · Spokes: ${spokesCnt} · Clients: ${clientsCnt}`;
    if (el("ctx-chip-stealth")) el("ctx-chip-stealth").classList.toggle("on", Boolean(obfs.running));
    if (el("ctx-chip-se")) el("ctx-chip-se").classList.toggle("on", Boolean(st.gateways?.softether?.running));
    if (el("ctx-chip-dns")) el("ctx-chip-dns").classList.toggle("on", Boolean(st.dns?.enabled));
    if (el("ctx-chip-frr")) el("ctx-chip-frr").classList.toggle("on", Boolean(st.frr?.enabled));
    if (el("ctx-chip-ipsec")) el("ctx-chip-ipsec").classList.toggle("on", Boolean((st.ipsec_s2s || []).length > 0));

    if (state.auth?.username && el("unifi-user-avatar")) {
      el("unifi-user-avatar").textContent = state.auth.username.slice(0, 2).toUpperCase();
      el("unifi-user-avatar").title = `Signed in as ${state.auth.username}`;
    }

    // Refresh recent Admin Activity from Audit Log
    const actBox = el("ctx-activity-list");
    if (actBox && state.auth?.authenticated) {
      try {
        const res = await api("/api/audit?limit=4");
        const items = (res.entries || res.items || []).slice(0, 4);
        if (items.length) {
          actBox.innerHTML = items
            .map((it) => {
              const actor = escapeHtml(it.actor || "admin");
              const action = escapeHtml(it.action || "event");
              const detail = escapeHtml((it.detail || it.target || "").slice(0, 48));
              const ts = escapeHtml(it.timestamp ? new Date(it.timestamp).toLocaleString() : "Live");
              return `<div class="ctx-activity-item"><span class="ctx-activity-link">${actor} · ${action}${detail ? ` (${detail})` : ""}</span><span class="ctx-activity-time">${ts}</span></div>`;
            })
            .join("");
        }
      } catch { /* ignore if audit unavailable */ }
    }
  }

  setInterval(syncUnifiContextPanel, 5000);
  setTimeout(syncUnifiContextPanel, 1200);
})();

// M37: UniFi OS 6.0 Live Activity Area Chart & OIDC SSO UI Controller
(function initActivityAndOidc() {
  let activeTf = "1h";
  let lastPoints = [];

  function fmtRate(bps) {
    const v = Number(bps) || 0;
    if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`;
    if (v >= 1e6) return `${(v / 1e6).toFixed(2)} Mbps`;
    if (v >= 1e3) return `${(v / 1e3).toFixed(1)} Kbps`;
    return `${Math.round(v)} bps`;
  }

  function renderActivitySvg(points) {
    const svg = document.getElementById("unifi-activity-svg");
    if (!svg) return;
    const W = 920, H = 185, padL = 44, padR = 14, padT = 12, padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const pts = points.length >= 2
      ? points
      : [
          { ts: Date.now() - 60000, rx_bps: 0, tx_bps: 0 },
          { ts: Date.now(), rx_bps: 0, tx_bps: 0 },
        ];
    lastPoints = pts;

    const maxVal = Math.max(1000, ...pts.map((p) => Math.max(p.rx_bps || 0, p.tx_bps || 0))) * 1.15;
    const avgDl = pts.reduce((a, p) => a + (p.rx_bps || 0), 0) / pts.length;
    const avgUl = pts.reduce((a, p) => a + (p.tx_bps || 0), 0) / pts.length;
    const dlEl = document.getElementById("act-dl-avg");
    const ulEl = document.getElementById("act-ul-avg");
    if (dlEl) dlEl.textContent = fmtRate(avgDl);
    if (ulEl) ulEl.textContent = fmtRate(avgUl);

    const xOf = (i) => padL + (i / Math.max(1, pts.length - 1)) * plotW;
    const yOf = (v) => padT + plotH - (Math.min(v, maxVal) / maxVal) * plotH;

    const dlLine = pts.map((p, i) => `${i === 0 ? "M" : "L"}${xOf(i).toFixed(1)},${yOf(p.rx_bps || 0).toFixed(1)}`).join(" ");
    const ulLine = pts.map((p, i) => `${i === 0 ? "M" : "L"}${xOf(i).toFixed(1)},${yOf(p.tx_bps || 0).toFixed(1)}`).join(" ");
    const dlArea = `${dlLine} L${xOf(pts.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${padL},${(padT + plotH).toFixed(1)} Z`;
    const ulArea = `${ulLine} L${xOf(pts.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${padL},${(padT + plotH).toFixed(1)} Z`;

    let grid = "";
    for (let g = 0; g <= 4; g++) {
      const y = padT + (g / 4) * plotH;
      const val = maxVal * (1 - g / 4);
      grid += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="#222428" stroke-width="1" />`;
      grid += `<text x="${padL - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="#6B7280" font-size="9.5" font-family="monospace">${fmtRate(val).replace(" ", "")}</text>`;
    }
    const labelCount = Math.min(6, pts.length);
    for (let l = 0; l < labelCount; l++) {
      const idx = Math.floor((l / Math.max(1, labelCount - 1)) * (pts.length - 1));
      const x = xOf(idx);
      const t = new Date(pts[idx].ts || Date.now());
      const lbl = l === labelCount - 1 ? "Now" : t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      grid += `<line x1="${x.toFixed(1)}" y1="${padT}" x2="${x.toFixed(1)}" y2="${padT + plotH}" stroke="#1B1D22" stroke-width="1" />`;
      grid += `<text x="${x.toFixed(1)}" y="${H - 6}" text-anchor="middle" fill="#6B7280" font-size="9.5" font-family="monospace">${lbl}</text>`;
    }

    svg.innerHTML = `
      <defs>
        <linearGradient id="unifiDlGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.28"/>
          <stop offset="100%" stop-color="#38BDF8" stop-opacity="0.01"/>
        </linearGradient>
        <linearGradient id="unifiUlGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#C084FC" stop-opacity="0.24"/>
          <stop offset="100%" stop-color="#C084FC" stop-opacity="0.01"/>
        </linearGradient>
      </defs>
      ${grid}
      <path d="${dlArea}" fill="url(#unifiDlGrad)" />
      <path d="${ulArea}" fill="url(#unifiUlGrad)" />
      <path d="${dlLine}" fill="none" stroke="#38BDF8" stroke-width="1.8" />
      <path d="${ulLine}" fill="none" stroke="#C084FC" stroke-width="1.6" />
      <line id="act-crosshair" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" stroke="#9CA3AF" stroke-dasharray="3 3" stroke-width="1" opacity="0" />
    `;
  }

  async function loadActivityChart() {
    if (!state.auth?.authenticated) return;
    try {
      const data = await api(`/api/traffic/history?timeframe=${encodeURIComponent(activeTf)}&target=all`);
      const series = (data.points || data.samples || data.history || []).map((p) => ({
        ts: p.ts || p.timestamp || Date.now(),
        rx_bps: Number(p.rx_bps ?? p.rx_bytes_per_sec * 8 ?? 0) || 0,
        tx_bps: Number(p.tx_bps ?? p.tx_bytes_per_sec * 8 ?? 0) || 0,
      }));
      renderActivitySvg(series);
    } catch {
      renderActivitySvg([]);
    }
  }

  document.querySelectorAll("#act-tf-group .unifi-tf-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#act-tf-group .unifi-tf-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeTf = btn.getAttribute("data-tf") || "1h";
      loadActivityChart();
    });
  });

  const wrap = document.getElementById("unifi-activity-wrap");
  const tt = document.getElementById("unifi-activity-tooltip");
  wrap?.addEventListener("mousemove", (e) => {
    if (!lastPoints.length || !tt) return;
    const rect = wrap.getBoundingClientRect();
    const relX = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
    const idx = Math.min(lastPoints.length - 1, Math.round(relX * (lastPoints.length - 1)));
    const pt = lastPoints[idx];
    const ch = document.getElementById("act-crosshair");
    if (ch) {
      const xSvg = 44 + (idx / Math.max(1, lastPoints.length - 1)) * (920 - 58);
      ch.setAttribute("x1", xSvg.toFixed(1));
      ch.setAttribute("x2", xSvg.toFixed(1));
      ch.setAttribute("opacity", "1");
    }
    tt.classList.remove("hidden");
    tt.style.left = `${Math.min(rect.width - 190, Math.max(12, e.clientX - rect.left + 12))}px`;
    tt.innerHTML = `<div class="tt-time">${new Date(pt.ts).toLocaleString()}</div>
      <div class="tt-row"><span style="color:#38BDF8">↓ Download</span><span>${fmtRate(pt.rx_bps)}</span></div>
      <div class="tt-row"><span style="color:#C084FC">↑ Upload</span><span>${fmtRate(pt.tx_bps)}</span></div>`;
  });
  wrap?.addEventListener("mouseleave", () => {
    tt?.classList.add("hidden");
    document.getElementById("act-crosshair")?.setAttribute("opacity", "0");
  });

  setInterval(loadActivityChart, 10000);
  setTimeout(loadActivityChart, 1400);

  // OIDC Login button visibility & Admin config panel
  fetch("/api/auth/me").then((r) => r.json()).then((me) => {
    const box = document.getElementById("oidc-login-wrap");
    const btn = document.getElementById("btn-oidc-login");
    if (box && me.oidc_enabled) {
      box.classList.remove("hidden");
      if (btn && me.oidc_provider_name) btn.textContent = `Sign in with ${me.oidc_provider_name}`;
    }
  }).catch(() => {});

  async function loadOidcConfig() {
    try {
      const c = await api("/api/oidc");
      const tag = document.getElementById("oidc-status-tag");
      if (tag) {
        tag.textContent = c.enabled ? `ENABLED (${String(c.provider_preset || "OIDC").toUpperCase()})` : "DISABLED";
        tag.className = `hud-tag ${c.enabled ? "cyan" : "muted"}`;
      }
      if (document.getElementById("oidc-enabled")) document.getElementById("oidc-enabled").checked = Boolean(c.enabled);
      if (document.getElementById("oidc-preset")) document.getElementById("oidc-preset").value = c.provider_preset || "authentik";
      if (document.getElementById("oidc-name")) document.getElementById("oidc-name").value = c.provider_name || "SSO (OIDC)";
      if (document.getElementById("oidc-issuer")) document.getElementById("oidc-issuer").value = c.issuer_url || "";
      if (document.getElementById("oidc-client-id")) document.getElementById("oidc-client-id").value = c.client_id || "";
      if (document.getElementById("oidc-redirect")) document.getElementById("oidc-redirect").value = c.redirect_uri || `${location.origin}/api/auth/oidc/callback`;
      if (document.getElementById("oidc-scopes")) document.getElementById("oidc-scopes").value = c.scopes || "openid profile email groups";
      if (document.getElementById("oidc-admin-groups")) document.getElementById("oidc-admin-groups").value = (c.admin_groups || []).join(", ");
      if (document.getElementById("oidc-op-groups")) document.getElementById("oidc-op-groups").value = (c.operator_groups || []).join(", ");
    } catch { /* non-admin or not logged in */ }
  }

  document.querySelector('.hud-tab[data-tab="sso"]')?.addEventListener("click", loadOidcConfig);
  document.getElementById("oidc-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("oidc-msg");
    msg.textContent = "SAVING...";
    try {
      await api("/api/oidc", {
        method: "PUT",
        body: JSON.stringify({
          enabled: document.getElementById("oidc-enabled").checked,
          provider_preset: document.getElementById("oidc-preset").value,
          provider_name: document.getElementById("oidc-name").value.trim(),
          issuer_url: document.getElementById("oidc-issuer").value.trim(),
          client_id: document.getElementById("oidc-client-id").value.trim(),
          client_secret: document.getElementById("oidc-client-secret").value.trim() || undefined,
          redirect_uri: document.getElementById("oidc-redirect").value.trim(),
          scopes: document.getElementById("oidc-scopes").value.trim(),
          admin_groups: document.getElementById("oidc-admin-groups").value.trim(),
          operator_groups: document.getElementById("oidc-op-groups").value.trim(),
        }),
      });
      document.getElementById("oidc-client-secret").value = "";
      msg.textContent = "OIDC SSO SAVED.";
      loadOidcConfig();
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });

  document.getElementById("btn-oidc-test")?.addEventListener("click", async () => {
    const msg = document.getElementById("oidc-msg");
    msg.textContent = "TESTING DISCOVERY...";
    try {
      const r = await api("/api/oidc/test", {
        method: "POST",
        body: JSON.stringify({ issuer_url: document.getElementById("oidc-issuer").value.trim() }),
      });
      msg.textContent = `DISCOVERY OK: ${r.issuer}`;
    } catch (err) {
      msg.textContent = `ERR: ${err.message}`;
    }
  });
})();

initAuth();
