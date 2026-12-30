# Vard网 (VardNet) — The Quantum-Safe Mesh Beacon

> **Vard网 (VardNet)** *(Norwegian `varde` = guiding beacon + `网` = network)* — Release **2026.15.0.0 *"Ora Oceloto"*** (Node.js 24 LTS)
> **Self-healing, post-quantum WireGuard Dual-Stack Mesh** — built to link branch offices, homelabs, and datacenters with zero-trust speed and always-on resilience.
>
> Docker-based **WireGuard Dual-Stack Hub-and-Spoke** VPN platform for **IPv4 + IPv6 (ULA & GUA) LAN-to-LAN routing** on **Ubuntu 26.04 LTS**, featuring **Active/Active N-Node Hub HA (`wg-ha`)**, **Optional Direct Spoke-to-Spoke Links (`wg-direct`) with automatic Hub Failover**, **OpenVPN & SoftEther Cross-Protocol Gateways (Hub & Spokes)**, **Hub-to-Hub & Spoke SSO with RBAC**, **3D Rack & 2D Radar Telemetry Console**, **In-App Router Runbook** (Ubiquiti UDM Pro, OPNsense, FRITZ!Box, pfSense), and **Post-Quantum TLS 1.3** powered by Ubuntu 26.04's native OpenSSL 3.5.5 (**ML-KEM-1024**, **ML-KEM-768**, **ECDSA P-384**, and **ML-DSA-87**).

- **License:** MIT License — Copyright © 2026 Thomas Müller (itm) (see [LICENSE](LICENSE))
- **Third-Party Licenses:** [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
- **Changelog & Esperanto Milestone Codenames:** [CHANGELOG.md](CHANGELOG.md)
- **Container Images (GHCR):** `ghcr.io/itmkoeln/vardnet-hub:latest` & `ghcr.io/itmkoeln/vardnet-spoke:latest`

---

## Key Features & Architecture

- **Base OS & Multi-Arch:** `ubuntu:26.04` (Ubuntu 26.04 LTS) published as **Multi-Arch (`linux/amd64` + `linux/arm64`)** images for x86_64 servers, Raspberry Pi, and ARM64 routers, with native Docker `HEALTHCHECK` probes.
- **Full Dual-Stack IPv4 + IPv6 (ULA & GUA):**
  - Native IPv4 & IPv6 LAN-to-LAN forwarding (`net.ipv6.conf.all.forwarding=1`) without NAT66.
  - Automatic classification and validation of `IPv4`, `IPv6 ULA (fc00::/7)`, and `IPv6 GUA (2000::/3)` subnets with CIDR overlap detection.
  - Separate kernel routing (`ip -4 route`, `ip -6 route`) and firewall forwarding matrices (`iptables WG_SPOKE_FWD` + `ip6tables WG_SPOKE_FWD6`).
- **Post-Quantum Cryptography (OpenSSL 3.5.5 + Nginx):**
  - Live-switchable TLS 1.3 KEM policies directly in the Web UI:
    - `mlkem1024-strict`: `MLKEM1024:SecP384r1MLKEM1024`
    - `pqc-full`: `MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768`
    - `hybrid-browser`: `MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519`
  - Live-switchable certificate signatures between **ECDSA P-384 (`secp384r1`)** and **ML-DSA-87 (FIPS 204)**.
  - Every WireGuard tunnel is hardened with a **256-bit PresharedKey (PSK)** per Spoke.
- **Active/Active N-Node Hub HA (`wg-ha`) with Majority Quorum Fencing:**
  - Run **3 or more HA Hubs** across separate physical hosts or datacenters over an internal WireGuard full-mesh sync network (`wg-ha`, UDP `51821`).
  - Split-brain protection via **majority quorum (`> N/2`)**: partitioned minority Hubs automatically fence to read-only (`HTTP 503`) until quorum is restored.
  - **Signed Live Config Push over `wg0`:** Push updated Spoke configs, Direct Links, and SSO keys directly to running Spokes with HMAC-SHA256 authentication.
- **WireGuard UDP-over-TCP Obfuscation Relay (`:8449`):**
  - Optional SHA-256 keystream-masked WireGuard-over-TCP transport on Hub & Spokes to bypass UDP-blocking firewalls and DPI.
- **Spoke Failover A/B (Active/Standby Spoke Pairs per Site):**
  - Deploy redundant Spoke A + Spoke B containers at the same site protecting identical IPv4 + IPv6 (ULA & GUA) LAN subnets (`failover_group`). Both stay warm-connected; the Hub automatically hands off Site LAN `AllowedIPs` & routes on failure or via 1-click **`SWITCH A ↔ B`** in the Web UI.
- **Optional Direct Spoke-to-Spoke Links (`wg-direct`, UDP `:51822`):**
  - For co-located Spokes at the same physical site, optionally configure a direct WireGuard tunnel (`wg-direct`, metric `50`) between two Spoke containers via the Hub or Spoke Web UI.
  - If the direct link goes down, the Spoke watchdog immediately withdraws the `wg-direct` routes so traffic fails over seamlessly through the HA Hubs (`wg0`, metric `200`) and fails back automatically upon recovery.
- **Multi-Protocol Hub Engine & Cross-Protocol Interaccess (`10 // MULTI-PROTOCOL & PROCESSES`):**
  - Integrated real OS daemons (no mocks/stubs) on the Hub with Site Spoke routing readiness: **WireGuard**, **OpenVPN**, **SoftEther + MS-SSTP** (with **Multi-Hub HA Failover** `active-standby` / `active-active`), **strongSwan (IKEv2/IPsec)**, **ocserv (OpenConnect)**, **Headscale (Tailscale Control Plane)**, **Nebula VPN**, **ZeroTier One**, and **Tinc**.
  - Kernel `iptables`/`ip6tables` Cross-Protocol Interaccess Matrix (`VARDNET_XPROTO_FWD`), Unified Process Supervisor (`START`/`RESTART`/`STOP` + live PID & log tail), and downloadable client configs for every protocol.
- **Hub-to-Hub & Spoke SSO + RBAC + TOTP-MFA:**
  - HMAC-SHA256 one-time SSO tickets with `jti` replay protection, per-Spoke derived keys, automatic `wg-ha` cluster sync, PBKDF2-HMAC-SHA256 user store, enforced `admin` / `operator` / `viewer` roles, built-in **RFC 6238 TOTP-MFA** with offline QR codes + **8 PBKDF2-hashed one-time Recovery Codes**, and Docker emergency CLI (`docker exec wg-hub vardnet-cli reset-mfa --user admin`).
- **Security & Operations (`09 // SECURITY & OPS`):**
  - **Tamper-Evident SHA-256 Hash-Chained Audit Log** (`/data/audit.jsonl`) with chain verification (`GET /api/audit/verify`, `vardnet-cli verify-audit`) and JSONL export.
  - **Prometheus `/metrics`** protected by rotatable Bearer Token + optional IP CIDR allowlist (including **Periodic Hub ↔ Hub & Hub ↔ Spoke Speedtest** gauges for Download/Upload Mbps, RTT & Jitter), plus **Multi-Provider Webhook Alerting** (Discord, Slack, Telegram, Gotify, Generic JSON).
  - **Encrypted Backups ONLY (AES-256-GCM + PBKDF2-HMAC-SHA256):** Passphrase-protected `.vardnet.enc` export/restore; plaintext secret export permanently disabled.
  - **1-Click WireGuard PSK/Key Rotation** with HMAC-SHA256 signed Live Push over `wg0` and configurable 90-day rotation reminder.
- **Telemetry Console & In-App Router Runbook:**
  - Toggleable **3D Isometric Rack Server View** and **2D Radar Topology** with animated status LEDs, live throughput/RTT/OSPF-style routing metrics, and a searchable **Live Routing Matrix (`SOURCE -> DESTINATION -> VIA`)**.
  - Built-in **Router Runbook** generating exact IPv4 (with subnet masks) and IPv6 ULA/GUA static routes for **Ubiquiti (UDM Pro / SE)**, **OPNsense**, **AVM FRITZ!Box**, and **pfSense**, with 1-click Markdown export.

---

## Quick Start

### 1. Single Production Hub
```bash
cp .env.example .env
# Edit ADMIN_PASSWORD and WG_HUB_ENDPOINT in .env
docker compose up -d --build wg-hub
```
Web UI: `https://<host>:8443`

### 2. Full 3-Hub Active/Active HA + Multi-Spoke Dual-Stack Demo Lab
```bash
docker compose --profile demo up -d --build
```
- **Hub 1 (Primary):** `https://localhost:8443`
- **Hub 2 (Active/Active HA):** `https://localhost:8445`
- **Hub 3 (Active/Active HA):** `https://localhost:8448`
- **Spoke Berlin:** `https://localhost:8446` (`172.30.10.0/24`, `fd00:10::/64`, `2001:db8:10::/64`)
- **Spoke Munich:** `https://localhost:8447` (`172.30.20.0/24`, `fd00:20::/64`, `2001:db8:20::/64`)

### 3. Nginx Proxy Manager (NPM) + Subdomains + Certbot HTTP-01
```bash
VARDNET_BASE_DOMAIN=vpn.meinedomain.hamburg VARDNET_ACME_EMAIL=admin@meinedomain.hamburg \
  docker compose -f docker-compose.yml -f docker-compose.npm.yml up -d
```
Auto-generates Proxy Host specs (`hub-1.vpn.meinedomain.hamburg`, `spoke-berlin.vpn.meinedomain.hamburg`), serves `/.well-known/acme-challenge/` on port `80`, and enables 1-click SSO jumps from the Hub UI into every Spoke and Peer Hub.

### 4. Portainer Stacks (Zero Port Overlap + One-Time Install Key)
Deploy directly in **Portainer → Stacks** using the ready-to-use manifests in `portainer/`:
- **Hub Stack:** [portainer/vardnet-hub-stack.yml](portainer/vardnet-hub-stack.yml) (`8080`, `8443`, `51820/udp`, `51821/udp`, `8449`, `1194/udp`, `5555`)
- **Spoke Stack:** [portainer/vardnet-spoke-stack.yml](portainer/vardnet-spoke-stack.yml) (`8081`, `8444`, `51822/udp`, `1195/udp`, `5556`) — **zero port overlap** with Hub
- **All-in-One Stack (Hub + Spoke + NPM):** [portainer/vardnet-combined-stack.yml](portainer/vardnet-combined-stack.yml)

On first start, inspect `docker logs` for your **One-Time Install Key** (`VARD-XXXX-XXXX-XXXX-XXXX`), enter it once in the Web UI to set your Admin password, and edit all environment variables live inside the Web UI afterward.

### 5. Expand Cluster (+Hub / +Spoke Deployment Script)
Generate ready-to-run `docker-compose.yml`, `portainer-stack.yml`, WireGuard keys, 256-bit PSK, One-Time Setup Key (`VARD-...`), routed local LAN subnets (IPv4 + IPv6 ULA/GUA), and `active-active` / `active-standby` Failover config either in the Web UI (**`00 // ONE-CLICK WIZARD`**) or via CLI:
```bash
# Linux / macOS
./scripts/vardnet-deploy.sh --type hub --name hub-2 --primary-hub hub1.vpn.example.com --mode active-active --subnets "10.50.0.0/24,fd00:50::/64" --up

# Windows PowerShell
.\scripts\vardnet-deploy.ps1 -Type spoke -Name branch-berlin -PrimaryHub hub1.vpn.example.com -Mode active-active -Subnets "192.168.20.0/24,fd00:20::/64" -Up
```

### 6. Pull Pre-Built Images from GHCR
```bash
docker pull ghcr.io/itmkoeln/vardnet-hub:latest
docker pull ghcr.io/itmkoeln/vardnet-spoke:latest
```

---

## Automated Tests & PQC Verification

```bash
# Node.js 24 LTS unit tests (12 test suites)
node --test tests/test_hub_backend.mjs

# Sync README.md release banner & Milestone Codenames from VERSION + CHANGELOG.md
node scripts/sync-readme-releases.mjs

# End-to-End Docker test suite (Linux/macOS or PowerShell on Windows)
./scripts/test-e2e.sh
# or on Windows:
.\scripts\test-e2e.ps1

# Verify PQC TLS 1.3 ML-KEM-1024 / ML-KEM-768 handshakes
./scripts/verify-pqc.sh localhost 8443
```

---

## Versioning & Milestone Codenames

VardNet uses **`Year.Milestone.Shipment.Fix`** versioning (e.g. `2026.15.0.0`). Each Milestone carries an **Esperanto Animal Alliteration** codename (automatically synced with `VERSION` & [CHANGELOG.md](CHANGELOG.md) on every release via [sync-readme.yml](.github/workflows/sync-readme.yml)):

<!-- MILESTONES:START -->
| Version | Esperanto Codename | Date | Highlights |
| :--- | :--- | :--- | :--- |
| `2026.1.0.0` | ***Aktiva Aglo*** | 2026-12-26 | Active Eagle — Initial WireGuard Hub-and-Spoke PQC Foundation |
| `2026.2.0.0` | ***Brila Bufalo*** | 2026-12-26 | Brilliant Buffalo — Ubuntu 26.04 LTS, IPv6 ULA/GUA Dual-Stack, Full PQC Suite & Sci-Fi HUD Console |
| `2026.3.0.0` | ***Certa Cervo*** | 2026-12-27 | Steadfast Deer — Active/Active 3+ Node HA Mesh, 3D Rack View & Live Routing Matrix |
| `2026.4.0.0` | ***Densa Delfeno*** | 2026-12-27 | Swift Dolphin — Cross-Protocol Gateways, In-App Router Runbook & Full Config Import/Export |
| `2026.5.x.x` (latest `2026.5.2.0`) | ***Elektra Elefanto*** | 2026-12-27 | Electric Elephant — Cluster SSO, Live RTT Telemetry, Security Hardening & Vard网 (VardNet) Release |
| `2026.6.x.x` (latest `2026.6.2.0`) | ***Forta Falko*** | 2026-12-27 | Strong Falcon — HA Majority Quorum Fencing, Custom PEM/CA Upload, Signed Live Config Push over `wg0`, UDP-over-TCP Obfuscation & Multi-Arch ARM64/AMD64 |
| `2026.7.x.x` (latest `2026.7.0.3`) | ***Gracia Gruo*** | 2026-12-27 | Graceful Crane — Spoke Failover A/B (Active/Standby High-Availability Spoke Pairs per Site) |
| `2026.8.0.0` | ***Hela Hirundo*** | 2026-12-27 | Bright Swallow — Roaming Clients (iOS/Android/Desktop), Multi-Hub Backup QR Codes, Zero-Knowledge Key Burn, L3/L4 Policies, Dynamic IPv6 GUA Auto-Sync & Update Checks |
| `2026.9.0.0` | ***Ilumina Ibis*** | 2026-12-29 | Luminous Ibis — TOTP-MFA & Recovery Codes, Hash-Chained Audit Log, Prometheus `/metrics` & Webhooks, AES-256-GCM Encrypted Backups Only & 1-Click WireGuard Key/PSK Rotation |
| `2026.10.0.0` | ***Juna Jaguaro*** | 2026-12-29 | Young Jaguar — Multi-Protocol Hub Engine (Headscale, strongSwan IKEv2/IPsec, ocserv OpenConnect, Nebula VPN, ZeroTier One, Tinc & SoftEther SSTP), Cross-Protocol Interaccess Matrix, SoftEther Multi-Hub HA Failover & Unified Process Supervisor |
| `2026.11.0.0` | ***Kuraĝa Kolibro*** | 2026-12-29 | Brave Hummingbird — Periodic & On-Demand Speedtests between Hub ↔ Hub Nodes (`wg-ha`) and Hub ↔ Spoke Nodes (`wg0`) |
| `2026.12.0.0` | ***Luma Leono*** | 2026-12-29 | Luminous Lion — Full Backend Port to Node.js 24 LTS (ESM, Native `node:crypto`, `node:http`, `node:test`) with 100% Feature Parity |
| `2026.13.0.0` | ***Magia Meduzo*** | 2026-12-29 | Magic Jellyfish — One-Click-Fits-All Connection Assistant (`LAN↔LAN`, `Hub↔Hub`, `Roadwarrior→LAN`, `Roadwarrior→WAN`) & SoftEther Multi-Hub Failover |
| `2026.14.0.0` | ***Nobla Narvalo*** | 2026-12-29 | Noble Narwhal — Decluttered Domain-Separated Web UI, Speedtest-Enriched Routing Tables & SoftEther External Management Lockout |
| `2026.15.0.0` | ***Ora Oceloto*** | 2026-12-29 | Golden Ocelot — +Hub / +Spoke Cluster Expansion & Deployment Script Generator (Web UI + Standalone Linux/macOS & Windows CLI) |
| `2026.16.0.0` | ***Pura Pantero*** | 2026-12-29 | Pure Panther — Spoke LAN Known MAC Inventory (ARP/NDP Discovery) & End-to-End LAN Client Connection Tester |
| `2026.17.0.0` | ***Rapida Rino*** | 2026-12-29 | Swift Rhino — Full Change Audit Log (Who/What/When/Settings Diff) with Configurable Retention, Self-Healing Reroutes, Failovers & Speed-Based Metric Changes |
| `2026.18.0.0` | ***Saĝa Strigo*** | 2026-12-29 | Wise Owl — Hardware-Realistic Enterprise 1U Switches in Both 2D Radar & 3D Isometric Rack Views |
| `2026.19.0.0` | ***Tondra Tigro*** | 2026-12-29 | Thunderous Tiger — Live Spoke-to-Spoke Traffic Tracer via Hub (Hop-by-Hop Path, Kernel Routes, E2E TTL Trace & Live `wg0`/`wg-ha` `tcpdump`) |
| `2026.20.0.0` | ***Unika Urso*** | 2026-12-29 | Unique Bear — Live Inter-Protocol Access Tester across All Enabled VPN Protocols |
| `2026.21.0.0` | ***Vigla Vulpo*** | 2026-12-29 |  |
| `2026.22.0.0` | ***Zorga Zebro*** | 2026-12-29 | Careful Zebra — Live Traffic SVG Graphs, Time-Series History Collector & Linux Kernel `tc`/HTB QoS Bandwidth Shaping |
| `2026.23.0.0` | ***Arda Alko*** | 2026-12-29 | Fiery Elk — Complete Dual-Stack FRRouting (`zebra`, `bgpd`, `ospfd`, `ospf6d`, `bfdd`) on Hub & Spoke, Prefix-List Leak Guard, Live `vtysh` & Router Peer Export |
| `2026.24.0.0` | ***Blua Baleno*** | 2026-12-29 | Blue Whale — Production Hardening, Full Audit Remediation (All 9 Findings Closed), Spoke UI/Backend Parity & Automated E2E Verification |
| `2026.25.0.0` | ***Cindro Cikonio*** | 2026-12-29 | Ash Stork — Setup PSK + WireGuard Hub Network File & Routes/Firewall Push Deployment, Live Regression Check (10 Invariants) & 14-Day GitHub Release Update Checker |
| `2026.26.x.x` (latest `2026.26.0.1`) | ***Dura Delfeno*** | 2026-12-29 | Resilient Dolphin — Complete Internet-Facing Production Security Hardening (All 5 CRITICAL, 7 HIGH, 7 MEDIUM & 5 LOW/OPS Audit Findings Closed) |
| `2026.27.0.0` | ***Ekstra Elefanto*** | 2026-12-29 | Extra Elephant — Automatic Post-Quantum WireGuard PSK Rotation (Rosenpass-Style) & Final Re-Audit Hardening (R5–R7) |
| `2026.28.0.0` | ***Forta Falko*** | 2026-12-29 | Strong Falcon — Granular L3/L4 Firewall Rule Editor, Multi-Tenant Site Groups & Active/Active PSK Rotation Leader Guard |
| `2026.29.0.0` | ***Granda Grifo*** | 2026-12-29 | Grand Griffin — Self-Service Client Portal (Strict Ownership Isolation) & Live Packet Monitor (wg0 / wg-ha) |
| `2026.30.0.0` | ***Helpa Hieno*** | 2026-12-29 | Helpful Hyena — Automated 3-Hub + 2-Spoke + Spoke A/B Live Stress & Failover Suite |
| `2026.31.0.0` | ***Indigo Ibis*** | 2026-12-30 | Indigo Ibis — Optional Post-Quantum WireGuard KEM-Daemon (OpenSSL 3.5 Native ML-KEM-1024 + ML-DSA-87 on UDP :51829) |
| `2026.32.0.0` | ***Juna Jaguaro*** | 2026-12-30 | Young Jaguar — Ubiquiti UniFi Network OS Inspired UI Redesign (Left Sidebar Navigation, Dark & Light Mode, Rounded Cards & Pill Telemetry) |
| `2026.33.0.0` | ***Klara Korvo*** | 2026-12-30 | Clear Raven — Site-to-Site IPsec (strongSwan IKEv2 / XFRM) for Hardware Routers & Cloud VPN Gateways |
| `2026.34.0.0` | ***Luma Leono*** | 2026-12-30 | Luminous Lion — WireGuard DPI-Bypass: TLS 1.3 + ML-KEM-1024 Stealth Tunneling with Anti-Active-Probing Decoy HTTP |
| `2026.35.0.0` | ***Milda Marmoto*** | 2026-12-30 | Gentle Marmot — Spoke TLS 1.3 + ML-KEM-1024 Stealth Client & End-to-End Hub↔Spoke DPI-Bypass Bridge |
| `2026.36.0.0` | ***Nova Najtingalo*** | 2026-12-30 | New Nightingale — Authentic UniFi OS 6.0 / Network 11.2 3-Column Obsidian UI Redesign (48px Icon Rail + Collapsible Context Sidebar + Live Admin Activity & Global Search) |
| `2026.37.0.0` | ***Ora Oktopuso*** | 2026-12-30 | Golden Octopus — UniFi OS 6.0 Live Activity Chart & Enterprise OIDC / OAuth2 SSO (Authentik, Keycloak, Entra ID, Google) |
<!-- MILESTONES:END -->

---

## License

MIT License — Copyright © 2026 Thomas Müller (itm). See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
