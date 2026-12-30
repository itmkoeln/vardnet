# Changelog — Vard网 (VardNet)

All notable changes to **Vard网 (VardNet)** are documented in this file.

**Versioning Scheme:** `Year.Milestone.Shipment.Fix` (e.g. `2026.5.0.0`).
Each Milestone carries a retrospective **Esperanto Animal Alliteration** codename.

---

## [2026.37.0.0] — *"Ora Oktopuso"* (2026-12-30)
*Golden Octopus — UniFi OS 6.0 Live Activity Chart & Enterprise OIDC / OAuth2 SSO (Authentik, Keycloak, Entra ID, Google)*

### Added
- **UniFi OS 6.0 Live Activity / Traffic Area Chart (`hub/app/static/index.html`, `style.css`, `app.js`):**
  - Dual-series interactive SVG area chart on the main Dashboard displaying real-time Download (`#38BDF8`) & Upload (`#C084FC`) curves from `GET /api/traffic/history`, with `1h` / `1D` / `1W` / `1M` timeframe pills and interactive hover crosshair tooltip.
- **OIDC / OAuth2 Enterprise SSO (`hub/app/oidc_manager.mjs`, `GET/PUT /api/oidc`, `POST /api/oidc/test`, `GET /api/auth/oidc/login|callback`):**
  - Zero-dependency RFC 8414 OpenID Connect Discovery + PKCE (`S256`) + single-use `state`/`nonce` + native Node.js 24 JWKS RS256/ES256 `id_token` cryptographic verification + IdP group-to-role mapping (`admin` / `operator` / `viewer` / `client`).
  - Presets for **Authentik**, **Keycloak**, **Microsoft Entra ID**, **Google Workspace**, and Generic OIDC, plus 1-click SSO button on the Hub Login screen and **Unit Test #31**.

---

## [2026.36.0.0] — *"Nova Najtingalo"* (2026-12-30)
*New Nightingale — Authentic UniFi OS 6.0 / Network 11.2 3-Column Obsidian UI Redesign (48px Icon Rail + Collapsible Context Sidebar + Live Admin Activity & Global Search)*

### UI / UX Redesign
- **Authentic UniFi OS 6.0 Obsidian Design System (`hub/app/static/style.css`, `spoke/app/static/style.css`, `hub/app/static/index.html`, `hub/app/static/app.js`):**
  - Switched to the exact neutral obsidian dark palette (`#0B0C0E` canvas, `#141517` chrome/rail/cards, `#222428` 1px hairlines, UniFi Blue `#006FFF`, online green `#22C55E`, download `#38BDF8`, upload `#C084FC`) with preserved Light Mode toggle.
  - Built the **48px Top Application Bar** (Site Switcher pill with online dot + active `Network` app tab + centered `VardNet` wordmark + operator avatar) and **48px Slim Left Icon Rail** with crisp monochrome outline SVG icons and floating hover tooltips.
  - Added the **256px Collapsible UniFi Context Sidebar** featuring the live **VardNet Hub Device Identity Card** (rack icon, live counts, endpoint/OS/PQC/WG/HA metadata, `One-Click Wizard` CTA), **Real-Time Table Search Filter**, **Live Admin Activity Feed** (backed by `/api/audit`), and clickable **Active VPN Stack** status chips.

---

## [2026.35.0.0] — *"Milda Marmoto"* (2026-12-30)
*Gentle Marmot — Spoke TLS 1.3 + ML-KEM-1024 Stealth Client & End-to-End Hub↔Spoke DPI-Bypass Bridge*

### Added
- **Spoke TLS 1.3 + ML-KEM-1024 Stealth Client (`spoke/app/stealth_client.mjs`, `GET/PUT /api/obfs`):**
  - Completes the end-to-end WireGuard DPI-Bypass bridge by running a real local UDP-to-TLS-1.3 client on Spoke nodes (`127.0.0.1:51821` → Hub `:8449` / `:443`) using OpenSSL 3.5 hybrid Post-Quantum key exchange (`MLKEM1024:X25519MLKEM768:X25519`), `ALPN: h2/http/1.1`, optional SNI override, and optional SHA-256 Hub certificate fingerprint pinning.
  - Authenticates against the Hub's M34 Stealth Server with the timing-safe `VN-STEALTH1` HMAC-SHA256 preamble, verifies `VN-OK\n`, and maintains automatic exponential backoff reconnection (`1s → 30s`) with live TX/RX packet & byte telemetry.
  - Upgraded the Spoke UniFi OS Web UI with full Stealth mode/SNI/fingerprint controls and live connection telemetry, plus **Unit Test #30** verifying real Spoke↔Hub TLS 1.3 UDP roundtrips, wrong-key decoy rejection, and automatic Hub-restart recovery.

---

## [2026.34.0.0] — *"Luma Leono"* (2026-12-30)
*Luminous Lion — WireGuard DPI-Bypass: TLS 1.3 + ML-KEM-1024 Stealth Tunneling with Anti-Active-Probing Decoy HTTP*

### Added
- **TLS 1.3 + ML-KEM-1024 Stealth Tunneling (`hub/app/tcp_relay.mjs`, `GET/PUT /api/obfs`):**
  - Upgraded the WireGuard DPI-Bypass relay to wrap WireGuard UDP frames inside genuine **TLS 1.3** (`minVersion/maxVersion: TLSv1.3`, `ALPN: h2/http/1.1`) using OpenSSL 3.5 hybrid Post-Quantum key exchange (`MLKEM1024:X25519MLKEM768:X25519`).
  - **Anti-Active-Probing Defense:** Requires a timing-safe `VN-STEALTH1` HMAC-SHA256 preamble with a ±120s anti-replay window. Any unauthenticated DPI scanner, HTTP probe, or browser connecting to the stealth port (`:8449` or `:443`) immediately receives a realistic `HTTP/1.1 200 OK` nginx status page (`decoy_host`), making the tunnel indistinguishable from a standard HTTPS web server.
  - Added `mode` (`tls13-stealth` / `xor-tcp`), `decoy_host`, live `decoy_responses` & `authenticated_sessions` counters, Audit Log tracking, and **Unit Test #29** verifying live TLS 1.3 decoy & tunneling end-to-end.

---

## [2026.33.0.0] — *"Klara Korvo"* (2026-12-30)
*Clear Raven — Site-to-Site IPsec (strongSwan IKEv2 / XFRM) for Hardware Routers & Cloud VPN Gateways*

### Added
- **Site-to-Site IPsec Engine (`hub/app/ipsec_s2s_manager.mjs`, `GET/POST/PUT/DELETE /api/ipsec-s2s`, `GET /api/ipsec-s2s/:id/export`):**
  - Renders injection-safe strongSwan `swanctl` IKEv2 configurations (`/etc/swanctl/conf.d/vardnet-s2s.conf`, `0600`) with strict AEAD/PFS proposals (`aes256gcm16-prfsha384-ecp384`), Dead Peer Detection (DPD), auto-generated 256-bit PSKs, and Dual-Stack IPv4/IPv6 traffic selectors bridging into `wg0`.
  - Ready-to-import vendor configuration exports for **OPNsense**, **pfSense**, **FortiGate CLI**, **AVM FRITZ!Box**, **AWS Site-to-Site VPN**, and **Azure VPN Gateway**.
  - Dedicated UniFi card in `Other Protocols` with live `swanctl --list-sas` status and 1-click vendor export downloads.

---

## [2026.32.0.0] — *"Juna Jaguaro"* (2026-12-30)
*Young Jaguar — Ubiquiti UniFi Network OS Inspired UI Redesign (Left Sidebar Navigation, Dark & Light Mode, Rounded Cards & Pill Telemetry)*

### UI / UX Redesign
- **UniFi Network OS Design System (`hub/app/static/style.css`, `spoke/app/static/style.css`, `hub/app/static/index.html`, `hub/app/static/app.js`):**
  - Replaced legacy horizontal HUD tabs & CRT scanlines with a sleek **UniFi OS Fixed Left Navigation Sidebar** grouped into `Network`, `VPN & Access`, and `System` (responsive horizontal collapse on tablet/mobile).
  - Introduced the **UniFi Blue (`#006FFF`)** & clean Slate Dark palette (`#0E1116` canvas, `#161C27` elevated `12px` rounded cards, `#121620` sidebar, `999px` pill status tags, subtle shadows) PLUS a 1-click **Dark / Light Mode Toggle** persisted in `localStorage`.
  - Applied matching UniFi OS styling to the **Spoke Web UI** while maintaining strict `script-src 'self'` CSP and zero inline `onclick=` handlers.

---

## [2026.31.0.0] — *"Indigo Ibis"* (2026-12-30)
*Indigo Ibis — Optional Post-Quantum WireGuard KEM-Daemon (OpenSSL 3.5 Native ML-KEM-1024 + ML-DSA-87 on UDP :51829)*

### Added
- **Optional Post-Quantum WireGuard KEM-Daemon (`hub/app/pqc_kem_daemon.mjs`, `GET/PUT /api/pqc/kem-daemon`, `POST /api/pqc/kem-daemon/rekey`):**
  - 100% opt-in (`enabled: false` by default — classic 256-bit WireGuard PSKs remain fully compatible).
  - Uses native **OpenSSL 3.5 `ML-KEM-1024`** encapsulation/decapsulation + **`ML-DSA-87`** handshake authentication + **HKDF-SHA512** over dedicated **`UDP :51829`** (exposed in Hub & Spoke Dockerfiles) to derive ephemeral 256-bit WireGuard PSKs and inject them live via `wg set <iface> peer <pub> preshared-key /dev/stdin` for Post-Quantum Forward Secrecy.
  - Includes replay protection (`±60s` window + nonce cache), 16 KiB datagram cap, `0600` persistent PQC identity keys, and dedicated UI control card in `09 // SECURITY & OPS`.

---

## [2026.30.0.0] — *"Helpa Hieno"* (2026-12-29)
*Helpful Hyena — Automated 3-Hub + 2-Spoke + Spoke A/B Live Stress & Failover Suite*

### Added
- **Automated Multi-Node Live Stress & Failover Suite (`scripts/stress-failover-suite.mjs`, `.ps1`, `.sh`):**
  - Orchestrates the full 5-node Docker Compose cluster (`wg-hub`, `wg-hub-2`, `wg-hub-3`, `spoke-berlin`, `spoke-munich`) end-to-end:
    - Verifies `/healthz` across all 5 containers, external WAN `/api/ha/sync` `HTTP 403` lockout, and Hub Admin login.
    - Provisions real WireGuard Dual-Stack tunnels on `spoke-berlin` & `spoke-munich` and measures real **IPv4 (`10.100.0.1`)** & **IPv6 ULA (`fd10:100::1`)** RTT pings.
    - Applies & verifies a live **L3/L4 Firewall `DROP` rule**, executes a live **Spoke A/B shared-LAN failover switch**, runs the **10-Point Production Regression Suite**, and performs a **live Hub #1 kill (`docker stop wg-hub`)** measuring exact Hub #2 continuity and Hub #1 recovery times.
    - Generates a structured Markdown Verification Report (`stress-failover-report.md`).

---

## [2026.29.0.0] — *"Granda Grifo"* (2026-12-29)
*Grand Griffin — Self-Service Client Portal (Strict Ownership Isolation) & Live Packet Monitor (wg0 / wg-ha)*

### Added
- **Self-Service Client Portal (`GET /api/portal/my-profiles`, `GET /api/portal/download/:kind/:id`, `hub/app/packet_monitor.mjs`):**
  - Authenticated end-users (including `viewer` role) can view and download **only** their own assigned WireGuard QR-codes/`.conf`, OpenVPN `.ovpn`, Windows 11 SSTP `.ps1`, SoftEther, strongSwan & OpenConnect profiles with strict server-side ownership isolation (`owner_username` / username match).
  - Dedicated **`MY VPN PROFILES`** portal card in `08 // ROAMING CLIENTS`.
- **Live Packet Monitor (`hub/app/packet_monitor.mjs`, `POST /api/packet-monitor/capture`, `GET /api/packet-monitor/counters`):**
  - Operator-only bounded `tcpdump` capture across allowlisted VPN interfaces (`wg0`, `wg-ha`, `tun0`, `tap_se`, `any`) with injection-safe structured BPF filters (host IP, protocol, port), structured packet table, and live kernel RX/TX/Drop + `VARDNET_L4_FWD` firewall drop counters in `05 // ROUTING & TRAFFIC`.

---

## [2026.28.0.0] — *"Forta Falko"* (2026-12-29)
*Strong Falcon — Granular L3/L4 Firewall Rule Editor, Multi-Tenant Site Groups & Active/Active PSK Rotation Leader Guard*

### Added & Refined
- **Granular L3/L4 Firewall Rule Editor (`hub/app/firewall_manager.mjs`, `GET /api/firewall`, `POST/PUT/DELETE /api/firewall/rules`, `POST /api/firewall/evaluate`):**
  - Priority-ordered stateful IPv4 & IPv6 rules (`ACCEPT`/`DROP`/`REJECT`, `TCP`/`UDP`/`ICMP`/`ICMPv6`/`ALL`, single ports & ranges, optional kernel `LOG` on drops) compiled live into dedicated `VARDNET_L4_FWD` / `VARDNET_L4_FWD6` chains (`iptables`/`ip6tables`) with live hit counters.
  - Supports flexible selectors: `any`, CIDR/IP, `spoke:<id>`, and `group:<name>`, plus a live **5-Tuple Packet Policy Simulator** in `05 // ROUTING & TRAFFIC`.
- **Multi-Tenant Site Groups (`POST /api/site-groups`, `DELETE /api/site-groups/:id`):**
  - Group Spokes into tenants (`prod`, `dmz`, `customer-a`, etc.) with one-click Cross-Group Isolation (`isolated: true`) and explicit `allowed_groups` peering, enforced in both kernel `iptables`/`ip6tables` and the 5-Tuple Evaluator.
- **Active/Active PSK Rotation Refinements (`hub/app/server.mjs`, `hub/app/psk_rotation_manager.mjs`):**
  - Restricted scheduled PSK rotation to `haMgr.isConfigLeader && haMgr.canWrite()` so only the Config Leader rotates in `active-active` clusters, and synced `wg0` immediately per Spoke for sub-second cutover.

---

## [2026.27.0.0] — *"Ekstra Elefanto"* (2026-12-29)
*Extra Elephant — Automatic Post-Quantum WireGuard PSK Rotation (Rosenpass-Style) & Final Re-Audit Hardening (R5–R7)*

### Added & Hardened
- **Automatic Post-Quantum WireGuard PSK Rotation (`hub/app/psk_rotation_manager.mjs`, `GET/PUT /api/pqc/psk-rotation`, `POST /api/pqc/psk-rotation/run`):**
  - HA-synced periodic 256-bit WireGuard PSK rotation engine supporting Rosenpass-style intervals (`1h`, `6h`, `24h`, `7d`, `30d`).
  - **Zero-Downtime Live Push:** Pushes signed updated Spoke bundles over `wg0` with `500ms` deferred apply before updating the Hub.
  - **Offline-Lockout Safety Guard:** Skips rotating offline/unreachable Spokes by default (`rotate_on_push_failure: false`) so no remote site is ever locked out.
  - Full Web UI control panel in `09 // SECURITY & OPS`, Change Audit Log (`AUTO_PQC_PSK_ROTATED`), and `"rotation"` Webhook alerts.
- **R5 — Headscale Preauth CLI Argument Validation (`hub/app/server.mjs`):** Strictly validates `user` and `expiration` to block CLI flag injection.
- **R6 — `0600` File Permissions (`hub/app/install_env.mjs`):** Enforced `mode: 0o600` on `install-key.json` and `runtime-env.json`.
- **R7 — MFA Rate-Limiting (`hub/app/server.mjs`):** Bound `authLimiter` (`HTTP 429` + `Retry-After`) to `POST /api/mfa/verify` and `POST /api/mfa/disable`.

---

## [2026.26.0.1] — *"Dura Delfeno"* (2026-12-29)
*Re-Audit Pass #2 Hardening Fixes (R1–R4)*

### Fixed & Hardened
- **R1 — Spoke UI Encrypted Backup Export/Import (`spoke/app/static/app.js`):** Updated Spoke UI export/import handlers to prompt for a `>= 12`-char passphrase and call AES-256-GCM `POST /api/config/export-encrypted` & `/api/config/import-encrypted`.
- **R2 — Portainer Stacks & Deploy Generator Hardening (`portainer/*.yml`, `hub/app/deploy_generator.mjs`, `scripts/vardnet-deploy.{sh,ps1}`):** Removed `CAP_SYS_MODULE` everywhere, added `no-new-privileges:true`, bound NPM Admin `:81` in `vardnet-combined-stack.yml` to `127.0.0.1:81:81/tcp`, and added `TRUSTED_PROXY_CIDR=172.16.0.0/12`.
- **R3 — TCP Obfuscation Relay DoS & Secret Hardening (`hub/app/tcp_relay.mjs`):** Added `MAX_RELAY_CLIENTS = 128`, `MAX_RELAY_RECV_BUF = 256 KiB` (OOM-DoS guard), `60s` idle socket timeout, and replaced hardcoded default key with a cryptographic 256-bit random fallback.
- **R4 — FRRouting Config Newline Injection Guard (`hub/app/frr_manager.mjs`):** Stripped control/newline characters from `ospf_area`, `description`, and `password_md5` and enforced valid OSPF area format.

---

## [2026.26.0.0] — *"Dura Delfeno"* (2026-12-29)
*Resilient Dolphin — Complete Internet-Facing Production Security Hardening (All 5 CRITICAL, 7 HIGH, 7 MEDIUM & 5 LOW/OPS Audit Findings Closed)*

### Security & Hardening (Internet-Facing Production Audit)
- **C1 — Persistent Cryptographic `SESSION_SECRET` (`hub/app/sso_manager.mjs`, `spoke/app/server.mjs`):** Replaced deterministic `ADMIN_PASSWORD`-derived session secret with a 256-bit random secret persisted in `/data/session-secret.key` (`0600`), eliminating offline session forgery.
- **C2 & H1 — Isolated HA-Sync & Internal Endpoints (`hub/app/server.mjs`, `hub/app/ha_manager.mjs`, `hub/nginx/nginx.conf.template`, `spoke/nginx/nginx.conf.template`):** Hub Node.js now binds strictly to `127.0.0.1:8000` (closing Nginx/TLS/header-spoofing bypass); `/api/ha/sync` & `/api/internal/*` run over HTTPS `:8443`/`:8444` with strict Nginx IP allowlists (`wg-ha`, `wg0`, loopback — external `403`), `safeEqual()` token verification, source-IP checks in Node.js, and `/etc/wireguard/wg-ha.conf` (`0600`) with `PresharedKey`.
- **C3 — Login Lockout Before Setup, Async PBKDF2 & MFA Fallback Removal:** Blocked `/api/auth/login` (`HTTP 403`) while `setup_required=true`, enforced `>= 12`-char admin passwords, switched Hub & Spoke password hashing/verification to non-blocking `crypto.pbkdf2`, and removed the MFA-bypassing ENV admin fallback once `sso.users` exists.
- **C4 — `dig` Argument-Injection Fix (`hub/app/dns_manager.mjs`):** Strictly validated `query` as domain or IP (rejecting leading `-` flags like `-f`), allowlisted DNS record types, and added `--` delimiter.
- **C5 & H5 & L4 — Spoke Server Hardening (`spoke/app/server.mjs`):** Enforced strict `SPOKE_ALLOWED_ENV_KEYS` allowlist on `PUT /api/env`, added 12-hour `Max-Age` session expiry, persisted PBKDF2 credentials in `/data/spoke-auth.json` (`0600`), and replaced plaintext `GET /api/config/export` with native AES-256-GCM `POST /api/config/export-encrypted` & `/import-encrypted`.
- **H2 — Strict RBAC Enforcement (`hub/app/server.mjs`):** Restricted all private-key/config downloads (`.conf`, `.ovpn`, SoftEther, protocols), active diagnostics (`tcpdump` tracer, LAN tests, DNS queries, regression runs), and `/api/env` to `operator` / `admin` (`viewer` is strictly read-only).
- **H3 — Outbound Webhook SSRF Guard (`hub/app/security_ops.mjs`):** Always blocks loopback (`127.0.0.0/8`, `::1`) and link-local/cloud-metadata (`169.254.0.0/16`, `fe80::/10`), enforces HTTPS with `redirect: "error"`, and blocks RFC1918/ULA private networks by default (`WEBHOOK_ALLOW_PRIVATE_NETS=true` opt-in for self-hosted Gotify/ntfy).
- **H4 — Zero Inline XSS & Strict CSP (`hub/app/static/app.js`, `spoke/app/static/app.js`, Nginx):** Migrated all 47 inline `onclick=` handlers to `data-action` event delegation, added single-quote escaping, and removed `'unsafe-inline'` from `script-src` CSP (`script-src 'self'`).
- **H6, H7, M1–M7 & L1–L5:** Removed `CAP_SYS_MODULE` + added `no-new-privileges:true` in Compose, bound NPM Admin `:81` to `127.0.0.1:81:81`, added `TRUSTED_PROXY_CIDR` Nginx `real_ip` + `limit_req_zone`, added CSRF `Origin`/`Sec-Fetch-Site`/`X-Requested-With` verification, fixed SSO `; Secure` cookie & `target_url` validation, capped backup PBKDF2 iterations (`100k–600k`), validated Certbot domains & process log allowlist, sanitized `Content-Disposition` filenames, enforced `0600` on `state.json`, added Headscale SHA-256 verification + HTTPS ZeroTier repo in `hub/Dockerfile`, and completed `SIGTERM` graceful shutdown.

---

## [2026.25.0.0] — *"Cindro Cikonio"* (2026-12-29)
*Ash Stork — Setup PSK + WireGuard Hub Network File & Routes/Firewall Push Deployment, Live Regression Check (10 Invariants) & 14-Day GitHub Release Update Checker*

### Added & Refined
- **Refined `+HUB / +SPOKE` Deployment Generator (`hub/app/deploy_generator.mjs`):**
  - Now generates a complete **WireGuard Hub Network File (`wg-ha.conf` / `wg0.conf`)** with **256-bit Setup Pre-Shared Key (PSK)** AND an executable **Current Routes & Firewall Push Script (`apply-routes-firewall.sh`)** containing all active Dual-Stack IPv4 + IPv6 (ULA/GUA) kernel routes and `WG_SPOKE_FWD`/`WG_SPOKE_FWD6` firewall rules — embedded in the 1-Click Installer and downloadable via dedicated **`WG NETWORK (.CONF)`** and **`ROUTES & FIREWALL (.SH)`** UI tabs.
- **Live Regression Check Engine (`hub/app/regression_update_manager.mjs`, `POST /api/regression/run`, `GET /api/regression/status`):**
  - Verifies **10 live production invariants** (WireGuard 256-bit PSK integrity, CIDR overlap guard, Kernel IPv4/IPv6 forwarding, PQC TLS 1.3 ML-KEM policy, SHA-256 Audit Log chain, HA Quorum, SoftEther hardening, Split-DNS config integrity, FRR Prefix-List leak guard, and native Linux binaries) with 1-click UI execution in `09 // SECURITY & OPS` and Change Audit Log tracking.
- **14-Day Automatic GitHub Release Update Checker (`UpdateCheckManager`, `GET /api/update-check`, `POST /api/update-check/now`):**
  - Automatically queries `https://api.github.com/repos/itmkoeln/vardnet/releases/latest` every **14 days** (persisted across container restarts in `/data/update-check.json`), compares against the running version, alerts via Change Audit Log + Webhook when an update is available, and provides 1-click **`CHECK GITHUB NOW`** in `09 // SECURITY & OPS`.

---

## [2026.24.0.0] — *"Blua Baleno"* (2026-12-29)
*Blue Whale — Production Hardening, Full Audit Remediation (All 9 Findings Closed), Spoke UI/Backend Parity & Automated E2E Verification*

### Security & Hardening (All 9 Code-Audit Findings Closed)
- **H1 — Complete Spoke Backend ↔ Spoke UI API Parity (`spoke/app/server.mjs`):** Restored full `/api/status` shape and all Spoke UI endpoints (`PUT /api/settings`, `GET/PUT /api/env`, `GET/POST/PUT/DELETE /api/direct-links`, `PUT /api/obfs`, `PUT /api/sso`, `GET/POST /api/config/export|import`, Spoke OpenVPN & SoftEther gateways).
- **H2 — Strict Request Body Limits (`HTTP 413`):** Enforced 2 MiB max JSON body cap in `hub/app/server.mjs` & `spoke/app/server.mjs` to prevent memory exhaustion DoS.
- **H3 — Configurable Sliding-Window Login/Setup Rate-Limiter (`AuthRateLimiter`, `HTTP 429`):** Default `10 attempts / 15 min` per client IP (`AUTH_RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_WINDOW_MIN`) with `Retry-After`, Change Audit Log `AUTH_RATE_LIMITED`, and `"auth"` Webhook alerts.
- **H4 — Spoke Web UI XSS Escaping (`spoke/app/static/app.js`):** Added `escapeHtml()` across Spoke UI rendering.
- **M1 — `Secure` Session Cookie Attribute:** Added conditional `; Secure` flag over HTTPS (`X-Forwarded-Proto: https`) on Hub & Spoke session cookies.
- **M2 — Strict Nginx Security Headers:** Added `Content-Security-Policy` & `Permissions-Policy` to Hub & Spoke Nginx templates plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `ssl_session_tickets off` on Spoke Nginx.
- **M3 — Atomic Custom PEM Cert/Key Cryptographic Validation (`hub/app/pqc_manager.mjs`):** Verifies `openssl x509 -pubkey` == `openssl pkey -pubout` in temp files before atomically replacing live certs.
- **M4 — Clean `.dockerignore` & Legacy `__pycache__` Cleanup:** Removed all stale Python `.pyc` artifacts and added `.dockerignore`.
- **M5 — Cryptographic Random Fallback for `HA_SYNC_TOKEN` (`hub/app/ha_manager.mjs`):** Replaced static fallback with 192-bit random hex token.
- **Automated Production E2E Verification (`scripts/test-e2e-full.sh` & `scripts/test-e2e-full.ps1`):** Verifies PQC TLS 1.3 `/healthz`, all Security Headers, Auth enforcement, and installed native VPN/DNS/FRR/QoS binaries with Markdown report output.

---

## [2026.23.0.0] — *"Arda Alko"* (2026-12-29)
*Fiery Elk — Complete Dual-Stack FRRouting (`zebra`, `bgpd`, `ospfd`, `ospf6d`, `bfdd`) on Hub & Spoke, Prefix-List Leak Guard, Live `vtysh` & Router Peer Export*

### Added
- **Complete FRRouting Engine (`hub/app/frr_manager.mjs`, `frr` installed in `hub/Dockerfile` & `spoke/Dockerfile`):**
  - Dual-Stack IPv4 + IPv6 **BGP (`bgpd`)**, **OSPF (`ospfd`)**, **OSPF6 (`ospf6d`)**, and **BFD (`bfdd` 300ms fast failover)** running in Coexistence Mode (off by default, per-Hub node Router-ID & private ASN `65100+`).
  - Automatic **Prefix-List Leak Guard** (`VARDNET-NO-DEFAULT` / `VARDNET-NO-DEFAULT6`) blocking accidental `0.0.0.0/0` & `::/0` default route announcements unless explicitly permitted, plus optional BGP MD5 authentication.
- **Dedicated Web UI Page (`12 // FRR ROUTING`):**
  - Manage BGP/OSPF/OSPF6/BFD settings & BGP neighbors, inspect live **`vtysh`** output (`GET /api/frr/vtysh`), and 1-click export ready-to-use peer configurations for **OPNsense (`os-frr`)**, **pfSense (`frr`)**, and **Ubiquiti UDM Pro** (`GET /api/frr/export`).

---

## [2026.22.0.0] — *"Zorga Zebro"* (2026-12-29)
*Careful Zebra — Live Traffic SVG Graphs, Time-Series History Collector & Linux Kernel `tc`/HTB QoS Bandwidth Shaping*

### Added
- **Linux Kernel `tc`/HTB QoS Shaping (`hub/app/qos_traffic_manager.mjs`, `GET/PUT /api/qos`):**
  - Per-Spoke and per-Protocol interface HTB bandwidth limits (Mbit/s + `high` / `normal` / `low` priority classes) synchronized across all HA Hubs via `wg-ha`.
  - Automatic **Priority Class `1:10`** prioritizing VPN Control, DNS (`53`), SSH (`22`), and ICMP traffic so bulk transfers never starve interactive sessions or handshakes.
- **Time-Series Traffic Collector & Live SVG Charts (`GET /api/traffic/history`, `03 // ROUTING & SPEEDTESTS`):**
  - Samples real per-Spoke and total Hub RX/TX Mbps every 15s into persistent JSONL with configurable retention (`1–90` days) and renders native dual-line **Live SVG Traffic Graphs** (`15m`, `1h`, `24h`, `7d`) with Peak/Avg KPIs.

---

## [2026.21.0.0] — *"Vigla Vulpo"* (2026-12-29)
*Alert Fox — Native Split-DNS (`dnsmasq`), Auto `*.vardnet.intern` Records (Hubs, Spokes & MAC Devices), Direct IP Host Records & Opt-In Ad/Threat Blocklists*

### Added
- **Native Split-DNS & Ad/Threat-Filter Engine (`hub/app/dns_manager.mjs`, `dnsmasq-base` + `dnsutils` in `hub/Dockerfile`):**
  - Runs real `dnsmasq` listening on `wg0` and local loopback (never public WAN), synchronized automatically across all HA Hubs via `wg-ha`.
  - Automatically publishes Dual-Stack `A`/`AAAA` records under `*.vardnet.intern` for Hubs, Spokes, and labeled Spoke LAN MAC devices, plus **direct IPv4/IPv6 custom host records** and **Split-DNS domain forwarding** (`domain=server_ip`).
  - Opt-in **Ad & Threat Blocklist Presets** (**StevenBlack Unified Hosts**, **OISD Small**, **abuse.ch URLHaus Malware**) with 1-click refresh (`POST /api/dns/blocklists/refresh`), custom blocklist & allowlist overrides, optional 1-click Hub-DNS push to all VPN protocols, and a **Live DNS Query Tester** (`POST /api/dns/query`, supporting hostnames & direct IP reverse `PTR` lookups).
- **Dedicated Web UI Page (`11 // SPLIT-DNS & FILTER`):** Complete management, blocklist refresh, active records table, and live query tester.

---

## [2026.20.0.0] — *"Unika Urso"* (2026-12-29)
*Unique Bear — Live Inter-Protocol Access Tester across All Enabled VPN Protocols*

### Added
- **Live Inter-Protocol Access Test Engine (`hub/app/protocols_manager.mjs`, `POST /api/inter-protocol/test`):**
  - Tests every directional pair across **all enabled protocols** (`WireGuard`, `OpenVPN`, `SoftEther`, `strongSwan`, `ocserv`, `Headscale`, `Nebula`, `ZeroTier`, `Tinc`) with 5 real kernel checks: Policy evaluation (`ALLOW`/`DENY`), live `iptables` & `ip6tables` `VARDNET_XPROTO_FWD` rule verification, kernel IPv4/IPv6 `ip_forward` sysctl check, live interface (`ip link show`) & kernel route lookup (`ip route get`), and real ICMP ping probes.
  - Returns clear verdicts per protocol pair (`PASS`, `READY`, `BLOCKED`, `FAIL`) and summary counts.
- **Web UI Tester (`05 // OTHER PROTOCOLS` → `CROSS-PROTOCOL INTERACCESS MATRIX`):**
  - Added 1-click **`TEST ALL ENABLED PROTOCOLS >`** button displaying live kernel forwarding status, firewall rule verification, interface states, route/RTT results, and per-pair verdicts, plus Change Audit Log tracking on matrix updates (`INTER_PROTOCOL_MATRIX_CHANGED`).

---

## [2026.19.0.0] — *"Tondra Tigro"* (2026-12-29)
*Thunderous Tiger — Live Spoke-to-Spoke Traffic Tracer via Hub (Hop-by-Hop Path, Kernel Routes, E2E TTL Trace & Live `wg0`/`wg-ha` `tcpdump`)*

### Added
- **Spoke ↔ Spoke Traffic Tracer Engine (`hub/app/traffic_tracer.mjs`, `POST /api/trace/spoke-to-spoke`):**
  - Resolves exact hop-by-hop forwarding paths across **Same-Hub Transit (`Spoke A → wg0 → Hub-1 → wg0 → Spoke B`)** and **Cross-Hub Active/Active HA Transit (`Spoke A → wg0 → Hub-1 → wg-ha → Hub-2 → wg0 → Spoke B`)**, checking Firewall Policy (`WG_SPOKE_FWD` / `WG_SPOKE_FWD6`) and optional Direct Links (`wg-direct`).
  - Runs real Hub Linux kernel route lookups (`ip -4/-6 route get`), Hub-to-Source & Hub-to-Target ICMP/ICMPv6 probes, and optional real **live `tcpdump` packet capture** directly on `wg0` / `wg-ha` during the trace.
- **Source Spoke End-to-End TTL Hop Trace (`spoke/app/server.mjs` `POST /api/internal/trace`):**
  - HMAC-SHA256 authenticated RPC over `wg0` executing real TTL-incremented ICMP probes (`TTL 1..6`), `ip route get`, and end-to-end RTT measurement directly from the Source Spoke container.
- **Traffic Tracer UI (`03 // ROUTING & SPEEDTESTS`):**
  - Visual hop-by-hop pipeline cards (`HOP #1..#N` with role, IP, interface, metric & status) plus live Kernel Route, Source Spoke TTL Hop Trace, and `tcpdump` packet outputs.

---

## [2026.18.0.0] — *"Saĝa Strigo"* (2026-12-29)
*Wise Owl — Hardware-Realistic Enterprise 1U Switches in Both 2D Radar & 3D Isometric Rack Views*

### Changed & Fixed
- **Realistic 2D & 3D Switch Hardware Graphics (`hub/app/static/app.js`):**
  - Replaced flat topology boxes with brushed-metallic enterprise 1U switches featuring **19" rack-mounting ears with screws**, recessed **OLED telemetry displays**, **RJ45 copper port banks** (grouped in 4-port blocks with metallic gold contact pins & dual blinking green/cyan/amber micro-LEDs), **Console (`CON`) ports**, and **SFP+ / SFP28 optical fiber uplink cages** with LC duplex transceivers.
  - Upgraded the **3D Isometric 19" HA Hub Rack Cabinet** with vertical mounting rails, square cage-nut U-holes, dynamic rack-unit counter (`5U`), top-panel cooling louvers, side exhaust vents, and realistic drop shadows.
- **Fixed 2D Radar View (`#btn-view-2d`):** Resolved missing `count` variable when rendering optional Direct Spoke-to-Spoke links in 2D Radar mode.

---

## [2026.17.0.0] — *"Rapida Rino"* (2026-12-29)
*Swift Rhino — Full Change Audit Log (Who/What/When/Settings Diff) with Configurable Retention, Self-Healing Reroutes, Failovers & Speed-Based Metric Changes*

### Added & Changed
- **Structured Change Audit Log & Settings Diff (`hub/app/security_ops.mjs`, `diffSettings`):**
  - Every config change (`PUT /api/hub`, `POST/PUT/DELETE /api/spokes`, `PUT /api/pqc`, `PUT /api/env`, `PUT /api/monitoring`, `PUT /api/protocols/{proto}`) now records **Who (`actor`)**, **What (`action` + `category`)**, **When (`ts`)**, **Target**, and exact **Before → After `settings_changed`** diffs with automatic `[REDACTED]` masking for secrets/keys/passwords.
- **Automatic Self-Healing, Failover & Speed-Metric Change Auditing:**
  - **HA Self-Healing Reroutes (`HA_SELFHEALING_REROUTE`) & Peer Transitions (`HA_PEER_FAILOVER_LOST` / `HA_PEER_RECOVERED`):** Logged automatically whenever `HAManager` / `syncWireguard` reroutes a Spoke across HA Hubs over `wg-ha`.
  - **Spoke A/B Failover Switches (`SPOKE_FAILOVER_AUTO_SWITCH`):** Logged automatically whenever the active Spoke A/B winner changes.
  - **Speed-Based Routing Metric Shifts (`SPEED_METRIC_CHANGED`):** `SpeedtestManager` computes real OSPF-style metrics (`computeSpeedMetric`) from Download/Upload Mbps + RTT and logs every metric change (`routing_metric`, `download_mbps`, `upload_mbps`, `rtt_ms`: `from → to`).
- **Configurable Retention Policy (`PUT /api/audit/retention` & `09 // SECURITY & OPS`):**
  - Configure `retention_days` (0 = unlimited, up to 3650d) and `max_entries` (0 = unlimited, up to 100k) directly in the Web UI. Pruning cleanly re-anchors the **SHA-256 hash chain** with an `AUDIT_RETENTION_PRUNED` checkpoint so chain integrity verification stays 100% valid.
  - Added live Category filter (`config`, `routing`, `failover`, `metric`, `security`) and full-text Search in the Web UI.

---

## [2026.16.0.0] — *"Pura Pantero"* (2026-12-29)
*Pure Panther — Spoke LAN Known MAC Inventory (ARP/NDP Discovery) & End-to-End LAN Client Connection Tester*

### Added
- **Spoke LAN MAC Address Discovery & Persistent Inventory (`spoke/app/lan_discovery.mjs`):**
  - Reads real Linux kernel **ARP (IPv4)** and **NDP (IPv6)** neighbor tables (`ip -4/-6 neigh show` + `/proc/net/arp` fallback) on each Spoke container's LAN interface and persists known MAC addresses, dual-stack IPs, states (`REACHABLE` / `STALE` / `CACHED`), custom device labels, and last test results in `/data/lan-devices.json`.
  - Active LAN discovery (`POST /api/lan/discover` & `POST /api/internal/lan/discover`) probes local IPv4 subnet hosts + IPv6 link-local multicast (`ff02::1`) to wake up and inventory all reachable LAN devices.
- **Dual Connection Tester (`Spoke → LAN` & `Hub → LAN via wg0`):**
  - Run real ICMP/ICMPv6 ping probes + optional native TCP port checks (`node:net`) per MAC/IP or across **all known LAN clients** from either the **Spoke Web UI** or centrally from the **Hub Web UI (`01 // WG HUB ↔ SPOKE`)**.
  - Hub API (`GET /api/spokes/{id}/lan/devices`, `POST /api/spokes/{id}/lan/discover`, `POST /api/spokes/{id}/lan/test`, `POST /api/spokes/{id}/lan/label`) authenticates to Spokes via HMAC-SHA256 over `wg0`, caches last-known MAC inventories for offline Spokes, and runs both **Spoke → LAN** and **Hub → LAN (End-to-End over `wg0`)** checks side by side.

---

## [2026.15.0.0] — *"Ora Oceloto"* (2026-12-29)
*Golden Ocelot — +Hub / +Spoke Cluster Expansion & Deployment Script Generator (Web UI + Standalone Linux/macOS & Windows CLI)*

### Added
- **+Hub / +Spoke Deployment Script Generator (`hub/app/deploy_generator.mjs`, `POST /api/deploy/generate`, `00 // ONE-CLICK WIZARD`):**
  - Expands an existing VardNet installation with a new HA Hub (`+ HUB`) or Site Spoke (`+ SPOKE`) directly from the Web UI.
  - Generates real **Curve25519 WireGuard keypairs**, **256-bit PSK**, and a cryptographic **One-Time Setup Key (`VARD-XXXX-XXXX-XXXX-XXXX`)**.
  - Supports **configurable local LAN subnets (IPv4 + IPv6 ULA/GUA)** routed through the container (`HUB_LOCAL_ROUTED_SUBNETS` / `SPOKE_LAN_SUBNETS`) and **Mode selection (`active-active` vs `active-standby` Failover)**.
  - Outputs ready-to-run **`1-Click Installer (.sh)`**, **`docker-compose.yml`**, and **`portainer-stack.yml`** with Copy & Download buttons and automatic Primary Hub `HA_PEERS` entry.
- **Standalone CLI Expansion Scripts (`scripts/vardnet-deploy.sh` & `scripts/vardnet-deploy.ps1`):**
  - Interactive and flag-driven Linux/macOS Bash and Windows PowerShell scripts for offline/CLI `+hub` and `+spoke` deployment generation with optional `--up` / `-Up` immediate `docker compose up -d`.

---

## [2026.14.0.0] — *"Nobla Narvalo"* (2026-12-29)
*Noble Narwhal — Decluttered Domain-Separated Web UI, Speedtest-Enriched Routing Tables & SoftEther External Management Lockout*

### Changed & Added
- **Clean, Decluttered Navigation & Domain Separation (`hub/app/static/index.html`):**
  - Split overloaded screens into focused pages: **`00 // ONE-CLICK WIZARD`**, **`01 // WG HUB ↔ SPOKE`**, **`02 // WG HUB ↔ HUB`**, **`03 // ROUTING & SPEEDTESTS`**, **`04 // SOFTETHER & SSTP`**, **`05 // OTHER PROTOCOLS`** (all non-WireGuard protocols except SoftEther: OpenVPN, strongSwan, ocserv, Headscale, Nebula, ZeroTier, Tinc + Process Supervisor), **`06 // HUB & PQC`**, **`07 // ROAMING CLIENTS`**, **`08 // SSO & ACCESS`**, **`09 // SECURITY & OPS`**, and **`10 // RUNBOOK`** (all properly isolated with `hidden` class).
- **Routing Tables with Live Metric & Last Speedtest Speed (`GET /api/routing-overview` & `03 // ROUTING & SPEEDTESTS`):**
  - Enriched every Hub↔Hub (`wg-ha`) and Spoke↔Spoke (`wg0`) route row with live computed metric plus the latest measured **Download / Upload Mbps & RTT (ms)** from `SpeedtestManager`.
- **SoftEther External Access Hardening (`hub/app/gateway_manager.mjs`):**
  - Automatically writes **`adminip.txt`** restricting SoftEther Server Manager / `vpncmd` administration strictly to `127.0.0.1`, `::1`, and internal `wg-ha` (`10.250.0.0/24`, `fd10:250::/64`).
  - Generates a persistent 32-character random Server & Virtual Hub admin password (`/data/gateways/softether/.admin_secret`, `0600`), disables SoftEther Dynamic DNS & VPN Azure Cloud Relay (`VpnAzureSetEnable no`), and blocks external WAN access to TCP port `992` via `iptables`/`ip6tables` chain `VARDNET_SE_HARDEN`.

---

## [2026.13.0.0] — *"Magia Meduzo"* (2026-12-29)
*Magic Jellyfish — One-Click-Fits-All Connection Assistant (`LAN↔LAN`, `Hub↔Hub`, `Roadwarrior→LAN`, `Roadwarrior→WAN`) & SoftEther Multi-Hub Failover*

### Added
- **One-Click-Fits-All Assistant (`00 // ONE-CLICK WIZARD`, `POST /api/wizard/provision`):**
  - User-friendly 3-step guided provisioning for **LAN ↔ LAN**, **Hub ↔ Hub**, **Roadwarrior → LAN (Split-Tunnel)**, and **Roadwarrior → WAN (Full-Tunnel)**.
  - Direct **"Ich verbinde mich mit:"** client selector supporting **Windows Native (SSTP via SoftEther)**, **SoftEther Client**, **WireGuard** (with instant Multi-Hub SVG QR codes), **OpenVPN** (with automatic `redirect-gateway` for WAN), **OpenConnect (`ocserv`)**, and **Headscale (Tailscale)** — auto-enabling the backend daemon, creating credentials/peers, and generating ready-to-download client configs & step-by-step instructions.
- **SoftEther VPN Multi-Hub Failover (`GET /api/softether/failover`, `POST /api/softether/failover/switch`):**
  - Real `CascadeCreate` / `CascadeOnline` HA bridging over `wg-ha` in `active-active` mode and automatic Hub leader failover + manual Hub pinning (`active-standby` / `active-active` / `auto`) in the Web UI, with all downloadable SoftEther & Windows SSTP client scripts containing Primary + all Failover Hub endpoints.

---

## [2026.12.0.0] — *"Luma Leono"* (2026-12-29)
*Luminous Lion — Full Backend Port to Node.js 24 LTS (ESM, Native `node:crypto`, `node:http`, `node:test`) with 100% Feature Parity*

### Changed
- **Complete Node.js 24 LTS Port (Hub, Spoke, Emergency CLI & Tests):** Ported the entire VardNet Hub (`hub/app/*.mjs`), Spoke (`spoke/app/server.mjs`), Emergency CLI (`hub/app/cli.mjs` → `/usr/local/bin/vardnet-cli`), and unit test suite (`tests/test_hub_backend.mjs`) from Python/FastAPI to **Node.js 24 LTS ESM** using zero-bloat built-in APIs (`node:http`, `node:https`, `node:net`, `node:dgram`, `node:crypto` native AES-256-GCM & X25519, native `fetch`, `node:test`) plus `qrcode` (MIT) for offline SVG QR generation.
- **Docker Images (`ubuntu:26.04` + `node:24-slim` multi-stage):** Removed Python/pip/venv completely from `hub/Dockerfile` and `spoke/Dockerfile`, embedding the official Multi-Arch (`amd64` + `arm64`) **Node.js 24 LTS** runtime directly on Ubuntu 26.04 LTS alongside OpenSSL 3.5.5 PQC and all Multi-Protocol VPN daemons.
- **GitHub Actions CI:** Upgraded `.github/workflows/docker-build.yml` to `actions/setup-node@v4` (`node-version: "24"`) executing native `node --check` and `node --test tests/test_hub_backend.mjs`.

---

## [2026.11.0.0] — *"Kuraĝa Kolibro"* (2026-12-29)
*Brave Hummingbird — Periodic & On-Demand Speedtests between Hub ↔ Hub Nodes (`wg-ha`) and Hub ↔ Spoke Nodes (`wg0`)*

### Added
- **Periodic & On-Demand WireGuard Tunnel Speedtest Engine (`hub/app/speedtest_manager.py`):**
  - Measures real **Download Mbps**, **Upload Mbps**, **RTT (ms)**, and **Jitter (ms)** over the encrypted `wg-ha` mesh (**Hub ↔ Hub**) and `wg0` tunnel (**Hub ↔ Spoke**) using HMAC-SHA256 authenticated streaming endpoints (`/api/internal/speedtest/ping`, `/download`, `/upload`) on both Hub and Spoke containers (`client_max_body_size 40m` in Nginx).
  - Configurable periodic scheduler (`enabled`, `interval_minutes` 5–1440, `payload_mb` 1–32 MB, separate `test_hub_to_hub` & `test_hub_to_spoke` toggles) with persistent JSONL history (`/data/speedtests.jsonl`).
  - **1-Click Web UI Controls (`05 // KERNEL DIAGNOSTICS`):** Configure schedule, trigger **`RUN ALL SPEEDTESTS NOW`** or single-node **`RE-TEST`**, and inspect live historical throughput/latency results.
  - **Prometheus Metrics Export:** Exposes `vardnet_speedtest_download_mbps`, `vardnet_speedtest_upload_mbps`, `vardnet_speedtest_rtt_ms`, and `vardnet_speedtest_jitter_ms` on `/metrics`.

---

## [2026.10.0.0] — *"Juna Jaguaro"* (2026-12-29)
*Young Jaguar — Multi-Protocol Hub Engine (Headscale, strongSwan IKEv2/IPsec, ocserv OpenConnect, Nebula VPN, ZeroTier One, Tinc & SoftEther SSTP), Cross-Protocol Interaccess Matrix, SoftEther Multi-Hub HA Failover & Unified Process Supervisor*

### Added
- **Real Multi-Protocol Hub Engine (Zero Mocks/Stubs):** Installed native Ubuntu 26.04 APT + official Multi-Arch (`amd64` + `arm64`) binaries in `hub/Dockerfile` and built `hub/app/protocols_manager.py`:
  - **strongSwan 6.0.4 (IKEv2/IPsec):** Real `charon` + `swanctl`, ECDSA P-384 PKI, AES-256-GCM Dual-Stack pools, downloadable Apple `.mobileconfig`, Android `.sswan`, and Windows `.ps1` profiles.
  - **ocserv 1.3.0 (OpenConnect / AnyConnect):** Real `ocserv` + `ocpasswd` user management, Dual-Stack `vpns+` pools, downloadable `.conf` client profiles.
  - **Headscale v0.29.9 (Tailscale Control Plane):** Real `headscale serve` + CLI (`users`, `preauthkeys`, `nodes`), MagicDNS, downloadable onboarding script.
  - **Nebula VPN 1.10.3:** Real `nebula` Lighthouse/Hub + `nebula-cert` CA & node signing, downloadable inline `.yml` client bundles with Spoke LAN `unsafe_routes`.
  - **ZeroTier One:** Real `zerotier-one` + `zerotier-cli` live network join & status, downloadable client join script.
  - **Tinc 1.0.36:** Real `tincd` Dual-Stack mesh (`tinc0`) with RSA-4096 keys and downloadable client setup bundles.
- **First-Class SSTP & Multi-Hub Failover for SoftEther:** Added `ha_failover_mode` (`active-standby` / `active-active`) replicated across HA Hubs over `wg-ha`, dedicated `sstp_hostname`, and downloadable Windows PowerShell `.ps1` & Linux `sstpc` `.sh` SSTP client scripts containing Primary + all Failover Hub endpoints.
- **Cross-Protocol Interaccess Matrix & Site Spoke Readiness:** Kernel `iptables`/`ip6tables` (`VARDNET_XPROTO_FWD`) forwarding matrix across all 9 protocols (Full Mesh or selective protocol pairs) + automatic injection of all enabled Hub protocol subnets into Site Spoke `wg0.conf` `AllowedIPs`.
- **Complete Web Management UI (`10 // MULTI-PROTOCOL & PROCESSES`):** Real OS Process Supervisor for all 11 Hub daemons (live installed flag, interface, PID, `START` / `RESTART` / `STOP`, live daemon log tail viewer) plus full protocol configuration, user/node management, and 1-click config downloads.

---

## [2026.9.0.0] — *"Ilumina Ibis"* (2026-12-29)
*Luminous Ibis — TOTP-MFA & Recovery Codes, Hash-Chained Audit Log, Prometheus `/metrics` & Webhooks, AES-256-GCM Encrypted Backups Only & 1-Click WireGuard Key/PSK Rotation*

### Added
- **Built-in TOTP-MFA (RFC 6238) + 8 One-Time Recovery Codes + Emergency CLI Reset:** Per-user TOTP enrollment with offline SVG QR code (`segno`), 8 PBKDF2-HMAC-SHA256 hashed single-use recovery codes, seamless 2-step login flow, and Docker emergency CLI (`docker exec wg-hub vardnet-cli reset-mfa --user admin`).
- **Tamper-Evident SHA-256 Hash-Chained Audit Log (`/data/audit.jsonl`):** Append-only compliance trail linking every security event (`prev_hash` → `entry_hash`), live chain integrity verification (`GET /api/audit/verify` & `vardnet-cli verify-audit`), JSONL export, and Web UI viewer in `09 // SECURITY & OPS`.
- **Prometheus `/metrics` & Multi-Provider Webhook Alerting:** Standard Prometheus exposition endpoint protected by a rotatable Bearer Token + optional IP CIDR allowlist (`GET /metrics`), plus async webhook alerting for **Discord**, **Slack**, **Telegram**, **Gotify**, and **Generic JSON** with live test-trigger and automatic firing on failover, auth, MFA, key rotation, and backup events.
- **Encrypted Backups ONLY (AES-256-GCM + PBKDF2-HMAC-SHA256):** Passphrase-protected `.vardnet.enc` export (`POST /api/config/export-encrypted`) and restore (`POST /api/config/import-encrypted`) backed by `cryptography` `AESGCM`; legacy plaintext secret export (`GET /api/config/export`) is permanently disabled (`HTTP 400`).
- **1-Click WireGuard PSK / Key Rotation + 90-Day Reminder:** Rotate PSK or full WireGuard keypair per Spoke or cluster-wide (`POST /api/spokes/{id}/rotate-keys`, `POST /api/spokes/rotate-all-keys`) with zero-downtime HMAC-SHA256 signed Live Push over `wg0` (deferred Spoke `apply_delay_ms`) and configurable key-age reminder badge.

---

## [2026.8.0.0] — *"Hela Hirundo"* (2026-12-27)
*Bright Swallow — Roaming Clients (iOS/Android/Desktop), Multi-Hub Backup QR Codes, Zero-Knowledge Key Burn, L3/L4 Policies, Dynamic IPv6 GUA Auto-Sync & Update Checks*

### Added
- **Dedicated Roaming Clients (`08 // ROAMING CLIENTS`):** Provision `/32` + `/128` mobile/desktop WireGuard devices with Split-Tunnel or Full-Tunnel (configurable **Hub-WAN** or **Exit-Spoke**), per-client DNS & Search Domains (with Hub defaults), and Zero-Trust Client-to-Client isolation (configurable in First-Boot Setup Wizard & Web UI).
- **L3/L4 Resource Policies & Auto-Expiry Reaper:** Granular per-client CIDR + protocol (`tcp`/`udp`/`icmp`/`any`) + port firewall rules enforced in kernel `iptables`/`ip6tables`, plus optional expiry dates with a 30s background reaper (`EXPIRED` state + 1-click `+30D` renewal).
- **Offline Multi-Hub SVG QR Codes, One-Time Share Links & Reset-After-Save Key Hygiene:** Powered by pure-Python `segno`, every client renders Primary + Backup Hub QR codes; clicking **Confirm Saved & Reset Private Key** (or opening a One-Time Share Link `/api/share/client/{token}`) permanently burns the private key from Hub storage (`Re-Issue Key` available for lost devices).
- **Optional Dynamic IPv6 GUA Prefix Auto-Sync (`AUTO_GUA_SYNC`):** Spokes on dynamic ISP/FRITZ!Box lines detect `/64` GUA prefix changes on `eth0` and push HMAC-SHA256 signed updates over `wg0` to `POST /api/internal/spoke-gua-update`.
- **GitHub Release Update-Check & Opt-In Watchtower Labels:** Built-in `/api/update-check` release banner in Hub & Spoke UIs + opt-in `com.centurylinklabs.watchtower.enable=false` labels in all `portainer/*.yml` stacks.

---

## [2026.7.0.3] — *"Gracia Gruo"* (2026-12-27)
### Security
- **SoftEther Secure Ciphers Only (Hub & Spoke):** Enforced strict AEAD/PFS cipher whitelist (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `ECDHE-ECDSA/RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA/RSA-CHACHA20-POLY1305`) via `ServerCipherSet` + disabled TLS 1.0/1.1 (`ProtoOptionsSet`) in `hub/app/gateway_manager.py` and `spoke/app/gateway_manager.py`, rejecting all legacy/weak ciphers (RC4, 3DES, CBC, MD5, SHA1, NULL) with HTTP 400 and exposing the hardened cipher selector in both Web UIs.

## [2026.7.0.2] — *"Gracia Gruo"* (2026-12-27)
### Changed
- Polished Hub & Spoke Web UI subtexts, login taglines, README headline, and GitHub repository description to *"The Quantum-Safe Mesh Beacon — Self-Healing WireGuard Dual-Stack VPN"*.

## [2026.7.0.1] — *"Gracia Gruo"* (2026-12-27)
### Fixed
- **Instant Spoke Hub-Failover Handshake:** Clear the stale ephemeral WireGuard Noise session key (`wg set wg0 peer <hub> remove` + `apply_wg_conf()`) in `spoke/app/main.py` when switching Hub endpoints so the kernel initiates a fresh handshake with the failover Hub in < 50 ms instead of waiting for the 15s rekey timer.

## [2026.7.0.0] — *"Gracia Gruo"* (2026-12-27)
*Graceful Crane — Spoke Failover A/B (Active/Standby High-Availability Spoke Pairs per Site)*

### Added
- **Spoke Failover A/B Groups (`failover_group`, `failover_role: A|B`, `failover_priority`):** Deploy two redundant Spoke containers (Spoke A + Spoke B) at the same branch site protecting identical IPv4 + IPv6 (ULA & GUA) LAN subnets.
- **Automatic Zero-Downtime WireGuard A/B Election (`elect_spoke_failover_winners`):** Both Spoke A and Spoke B maintain warm WireGuard handshakes on their unique tunnel IPs; only the elected ACTIVE winner owns the shared Site LAN `AllowedIPs` and kernel routes on `wg0`. If Spoke A drops, the Hub automatically fails over all Site LAN routes to Spoke B.
- **1-Click A ↔ B Switch & Web UI Panel:** Added `GET /api/spoke-failover`, `POST /api/spoke-failover/{group}/switch` (manual A ↔ B pin or `auto` reset), A/B badges in the Spoke Registry, and the **`SPOKE FAILOVER A/B GROUPS`** panel in `01 // TOPOLOGY`.

---

## [2026.6.2.0] — *"Forta Falko"* (2026-12-27)
### Added
- **One-Time First-Boot Install Key (`VARD-XXXX-XXXX-XXXX-XXXX`):** On first startup, Hub & Spoke containers generate a cryptographically random one-time install key (printed in `docker logs`, SHA-256 hashed on disk) and present a First-Boot Setup Wizard in the Web UI (`POST /api/setup/complete`). The key is permanently burned after a single use.
- **Live Runtime Environment Variables Editor (`GET/PUT /api/env`):** All Hub & Spoke environment variables can now be viewed (secrets masked) and edited live in the Web UI, persisted across restarts in `/data/runtime-env.json`, and immediately hot-applied to PQC, WireGuard, HA, Obfuscation, and Spoke settings.
- **Conflict-Free Portainer Stacks (`portainer/`):** Added ready-to-deploy `portainer/vardnet-hub-stack.yml`, `portainer/vardnet-spoke-stack.yml`, and `portainer/vardnet-combined-stack.yml` (Hub + Spoke + Nginx Proxy Manager) with zero host port collisions (`8080/8443/51820/51821/8449/1194/5555` vs `8081/8444/51822/1195/5556`).

## [2026.6.1.1] — *"Forta Falko"* (2026-12-27)
### Fixed
- Fixed network reference in `docker-compose.npm.yml` (`wan-net`) so `docker compose -f docker-compose.yml -f docker-compose.npm.yml config -q` validates cleanly.

## [2026.6.1.0] — *"Forta Falko"* (2026-12-27)
### Added
- **Hub & Spoke Subdomains (`e.g. hub-1.vpn.meinedomain.hamburg`, `spoke-berlin.vpn.meinedomain.hamburg`):** Configure `base_domain`, `acme_email`, and `npm_enabled` in Hub Config to auto-populate Hub & Spoke FQDNs and SSO Web UI URLs.
- **Built-in Certbot ACME HTTP-01 (`:80 /.well-known/acme-challenge/`) & Nginx Proxy Manager (NPM) Support:** Added `certbot` + port `80` ACME webroot (`/var/www/certbot`) in Hub & Spoke Nginx/Dockerfiles, `POST /api/pqc/certbot`, `GET /api/npm/config` (auto-generated NPM Proxy Hosts + custom PQC/WebSocket/ACME Nginx snippet), and ready-to-run `docker-compose.npm.yml`.
- **Direct Hub-to-Spoke & Hub-to-Hub UI Connections:** Added 1-click **`OPEN UI`** (SSO jump) and **`PROBE WG0` / `PROBE WG-HA`** (`/api/connect/spoke/{id}/probe`, `/api/connect/hub/{node_id}/probe`) directly in the Spoke Registry, HA Peer Hubs table, and NPM Hosts table.

## [2026.6.0.0] — *"Forta Falko"* (2026-12-27)
*Strong Falcon — HA Majority Quorum Fencing, Custom PEM/CA Upload, Signed Live Config Push over `wg0`, UDP-over-TCP Obfuscation & Multi-Arch ARM64/AMD64*

### Added
- **HA Majority Quorum Fencing (`> N/2`):** Split-brain prevention in `hub/app/ha_manager.py` and `hub/app/main.py` — partitioned minority Hubs automatically fence themselves to read-only (`HTTP 503`) and refuse standby promotion until majority quorum is restored; live quorum badge in `02 // HUB FAILOVER`.
- **Hybrid PQC & Custom PEM Certificate / CA Chain Upload:** `POST /api/pqc/cert-upload` validates PEM cert/key matching with OpenSSL 3.5.5, installs custom certificates + optional CA chains, and reloads Nginx with zero downtime; added `hybrid-browser` as first-class production default.
- **Signed Live Config Push over `wg0`:** Zero-Touch Spoke updates (`POST /api/spokes/push-config` & `POST /api/spokes/{id}/push-config` → Spoke `POST /api/internal/config-push`) authenticated via `HMAC-SHA256` + replay-window timestamp over the encrypted WireGuard tunnel.
- **WireGuard UDP-over-TCP Obfuscation Relay (`:8449`):** Pure-async SHA-256 keystream-masked WireGuard-over-TCP relay (`hub/app/tcp_relay.py`, `spoke/app/tcp_relay.py`) with Hub & Spoke Web UI controls to bypass UDP-blocking firewalls and DPI.
- **Multi-Arch Docker Images (`linux/amd64` + `linux/arm64`):** GitHub Actions CI now builds and publishes native AMD64 & ARM64 images (Raspberry Pi, ARM routers, Graviton, Apple Silicon) to GHCR via QEMU + Buildx.

---

## [2026.5.2.0] — *"Elektra Elefanto"* (2026-12-27)
### Added
- **Full English UI & Documentation:** Translated all Hub & Spoke Web UI panels (including the Ubiquiti UDM Pro, OPNsense, FRITZ!Box & pfSense Router Runbooks and Direct Spoke-to-Spoke panels) and `README.md` into English, removing all remaining legacy branding.
- **Native Docker `HEALTHCHECK` & OCI Labels:** Added native PQC TLS 1.3 `/healthz` `HEALTHCHECK` instructions, OCI image metadata labels, and `51822/udp` (`wg-direct`) `EXPOSE` to `hub/Dockerfile` and `spoke/Dockerfile`, plus `docker compose config -q` validation in GitHub Actions CI.
- **Audited `THIRD_PARTY_LICENSES.md`:** Documented all direct and transitive Python dependencies audited from the Ubuntu 26.04 `/opt/venv` (`pydantic-core`, `anyio`, `httpcore`, `h11`, `certifi`, `idna`, `click`, `annotated-types`, `annotated-doc`, `typing-extensions`, `typing-inspection`, `opentelemetry-api`) and all Ubuntu 26.04 APT packages (`tcpdump`, `gettext-base`, `ca-certificates`, etc.).

## [2026.5.1.0] — *"Elektra Elefanto"* (2026-12-27)
### Added
- **Optional Direct Spoke-to-Spoke Links (Same-Site Mesh + Automatic Hub Failover):** Co-located Spokes can now optionally establish a direct WireGuard tunnel (`wg-direct`, UDP `:51822`, default metric `50`) directly between two Spoke containers, with automatic kernel-route failover over the HA Hubs (`wg0`, metric `200`) if the direct link drops and automatic failback on recovery.
- **Hub & Spoke Web UI Panels:** Full management panels in both the Hub Console (`01 // TOPOLOGY` + live 2D Radar `WG-DIRECT` link + Routing Matrix `DIRECT+FAILOVER`) and the Spoke Console (`DIRECT SPOKE-TO-SPOKE LINKS` with live `DIRECT_ACTIVE` / `FAILOVER_HUB` state & RTT).
- **Spoke Bundle & Backup Sync:** Direct links are automatically exported into Spoke JSON bundles, synced over `wg-ha`, and included in full JSON config backup/import.

## [2026.5.0.7] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- **Active/Active Fast Route Convergence & Anti-Flap:** Reduced local `wg0` handshake polling in `hub/app/ha_manager.py` to 1.0s, triggered `wg-ha` + `wg0` route sync immediately on handshake changes, and raised default Spoke `failover_threshold` to `3` to prevent Hub endpoint flapping during Active/Active failover.

## [2026.5.0.6] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- **Active/Active Cross-Hub Ownership Handoff:** Hubs now exchange exact WireGuard `latest_handshake` timestamps (`spoke_handshakes`) over `wg-ha` so the Hub with the newest handshake immediately owns the Spoke and peer Hubs route cross-hub traffic via `wg-ha`.

## [2026.5.0.5] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- Cleaned up stale `/32` and `/128` transit host routes on `wg-ha` in `hub/app/wg_manager.py` when a Spoke switches back to a local Hub's `wg0`.

## [2026.5.0.4] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- Added automatic background `get_online_spokes_fn` and `on_transit_change_fn` callbacks in `hub/app/ha_manager.py` plus dynamic `wg-ha` `AllowedIPs` for remote Spoke LAN subnets so Active/Active transit works autonomously without an open Web UI.

## [2026.5.0.3] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- Updated `hub/app/requirements.txt` and `spoke/app/requirements.txt` (`pydantic>=2.12.0`, `fastapi>=0.115.0`) to use native Python 3.14 wheels on Ubuntu 26.04 LTS instead of triggering a Rust/maturin source build.

## [2026.5.0.2] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- Switched Hub & Spoke Dockerfiles from parallel OpenSSL/Nginx C source builds to **Ubuntu 26.04 LTS native OpenSSL 3.5.5 + Nginx** (cuts build time to ~10s and prevents Docker BuildKit OOM).

## [2026.5.0.1] — *"Elektra Elefanto"* (2026-12-27)
### Fixed
- Removed duplicate `devices:` mapping key on `spoke-berlin` and `spoke-munich` in `docker-compose.yml`.

## [2026.5.0.0] — *"Elektra Elefanto"* (2026-12-27)
*Electric Elephant — Cluster SSO, Live RTT Telemetry, Security Hardening & Vard网 (VardNet) Release*

### Added
- **Hub-to-Hub SSO & Spoke SSO (`07 // SSO & ACCESS`):** HMAC-SHA256 signed one-time SSO tickets with `jti` replay protection, per-Spoke derived SSO keys, automatic `wg-ha` cluster sync, PBKDF2-HMAC-SHA256 user store, key rotation, and 1-click SSO jump buttons between all HA Hubs and Spokes.
- **Spoke-initiated SSO Return-Bounce:** Unauthenticated Spoke SSO requests redirect through Hub login (`?sso_next=...`) and seamlessly bounce back into the Spoke console.
- **Role-Based Access Control (RBAC):** Enforced `admin` / `operator` / `viewer` roles across all Hub API endpoints and SSO tickets.
- **Live ICMP RTT Probing:** Cached live RTT measurement (`probe_peer_rtt_ms`) feeding real latency into the routing metric engine.
- **Project Identity & Compliance:** Official **Vard网 (VardNet)** branding, MIT License (`Copyright © 2026 Thomas Müller (itm)` with dynamic `2026–<year>` footer from 2027), `THIRD_PARTY_LICENSES.md`, `CHANGELOG.md`, and GitHub Actions CI/CD workflow (`.github/workflows/docker-build.yml`) building Hub & Spoke images to GHCR.

### Changed
- Switched Hub & Spoke Dockerfiles to **Ubuntu 26.04 LTS native OpenSSL 3.5.5 + Nginx** (eliminating multi-minute source compilation while retaining native `MLKEM1024`, `SecP384r1MLKEM1024`, `MLKEM768`, `X25519MLKEM768`, `ECDSA P-384`, and `ML-DSA-87`).
- Removed unused OIDC schema stub fields and wired SoftEther `SstpEnable` & `IPsecEnable` directly to `vpncmd`.

---

## [2026.4.0.0] — *"Densa Delfeno"* (2026-12-27)
*Swift Dolphin — Cross-Protocol Gateways, In-App Router Runbook & Full Config Import/Export*

### Added
- **Cross-Protocol Gateways (OpenVPN & SoftEther)** on both Hub (`04 // OPENVPN & SOFTETHER`) and Spokes: dual-stack IPv4 + IPv6 client pools, automatic ECDSA P-384 PKI + `tls-crypt`, 1-click `.ovpn` and SoftEther profile exports, automatic Spoke `AllowedIPs` injection, and TCP MSS clamping.
- **In-App Router Runbook (`06 // ROUTER RUNBOOK`):** Auto-computed IPv4 (including subnet masks) & IPv6 ULA/GUA static routes plus step-by-step guides for **Ubiquiti (UDM Pro / SE)**, **OPNsense**, **AVM FRITZ!Box**, and **pfSense**, with 1-click Markdown export.
- **Full & Partial Config Import/Export:** JSON backup/restore for Hub, Spokes, OpenVPN, SoftEther, SSO & PQC plus direct `.conf`/`.ovpn` and SoftEther config import.

---

## [2026.3.0.0] — *"Certa Cervo"* (2026-12-27)
*Steadfast Deer — Active/Active 3+ Node HA Mesh, 3D Rack View & Live Routing Matrix*

### Added
- **N-Node Active/Active HA Mesh (`wg-ha`):** Support for 3 or more HA Hubs across separate physical hosts/datacenters with priority-based leader election (`HA_PRIORITY`), cross-hub `wg-ha` transit routing, and cascading multi-hub Spoke failover watchdog.
- **3D Isometric Rack Server View (`[2D RADAR | 3D RACK]`):** Central 19" HA Hub Cabinet with stacked 1U Hub & Gateway blades, animated Blinkenlights, and glowing fiber cables to 3D Spoke appliances.
- **Speed/RTT Routing Metric Engine & Live Routing Overview (`WAS → WOHIN → WORÜBER`):** Live throughput (`rx_mbps` / `tx_mbps`), OSPF-style routing cost calculation, and searchable live path table (`/api/routing-overview`).

---

## [2026.2.0.0] — *"Brila Bufalo"* (2026-12-26)
*Brilliant Buffalo — Ubuntu 26.04 LTS, IPv6 ULA/GUA Dual-Stack, Full PQC Suite & Sci-Fi HUD Console*

### Added
- Upgraded Hub & Spoke containers to **Ubuntu 26.04 LTS** (`ubuntu:26.04`).
- Full **IPv4 + IPv6 (ULA & GUA)** dual-stack routing (`ip -4/-6 route`, `iptables WG_SPOKE_FWD` + `ip6tables WG_SPOKE_FWD6`, automatic ULA/GUA classification and CIDR overlap validation).
- Expanded PQC TLS 1.3 support to **ML-KEM-1024**, **ML-KEM-768**, **ECDSA P-384**, and **ML-DSA-87** with live Nginx policy switching.
- Redesigned Hub & Spoke Web UIs in **Sci-Fi HUD Console** aesthetic; added dedicated Ubuntu 26.04 Spoke Web UI (`:8444`) with built-in IPv4/IPv6 ping tester and E2E test scripts.

---

## [2026.1.0.0] — *"Aktiva Aglo"* (2026-12-26)
*Active Eagle — Initial WireGuard Hub-and-Spoke PQC Foundation*

### Added
- Initial Dockerized WireGuard Hub-and-Spoke router with FastAPI Web Management UI, dynamic Spoke CRUD, zero-downtime `wg syncconf`, 256-bit PresharedKeys, and ML-KEM-1024 PQC TLS 1.3 reverse proxy.
