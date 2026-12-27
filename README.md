# Vard网 (VardNet) — Post-Quantum WireGuard Hub & Spoke Mesh (Ubuntu 26.04 LTS)

> **Vard网 (VardNet)** *(Norwegisch `varde` = Leuchtfeuer + `网` = Netz)* — Version **2026.5.1.0 *"Elektra Elefanto"***
> Docker-basierte **WireGuard Dual-Stack Hub-and-Spoke**-Plattform für **IPv4 + IPv6 (ULA & GUA) LAN-to-LAN Routing** auf **Ubuntu 26.04 LTS**, mit **Active/Active N-Node Hub-HA (`wg-ha`)**, **OpenVPN- & SoftEther-Cross-Protocol-Gateways (Hub & Spokes)**, **Hub-zu-Hub & Spoke-SSO**, **3D-Rack- & 2D-Radar-Web-Konsole**, **In-App Router-Runbook** (UDM Pro, OPNsense, FRITZ!Box, pfSense) und **Post-Quantum TLS 1.3** (Ubuntu 26.04 natives OpenSSL 3.5.5: **ML-KEM-1024**, **ML-KEM-768**, **ECDSA P-384** und **ML-DSA-87**).

- **Lizenz:** MIT License — Copyright © 2026 Thomas Müller (itm) (siehe [LICENSE](LICENSE))
- **Third-Party-Lizenzen:** [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
- **Changelog & Milestones:** [CHANGELOG.md](CHANGELOG.md)

---

## Architektur & Features

- **Basis-OS:** `ubuntu:26.04` (neuester LTS Pull) für Hub **und** Spokes.
- **Dual-Stack IPv4 + IPv6 (ULA & GUA):**
  - Volles IPv4- & IPv6-Forwarding (`net.ipv6.conf.all.forwarding=1`) ohne NAT66.
  - Automatische Erkennung und Kennzeichnung von `IPv4`, `IPv6 ULA (fc00::/7)` und `IPv6 GUA (2000::/3)`.
  - Getrennte Kernel-Routen (`ip -4 route`, `ip -6 route`) und Firewall-Routing-Matrizen (`iptables WG_SPOKE_FWD` + `ip6tables WG_SPOKE_FWD6`).
- **Post-Quantum Kryptografie (OpenSSL 3.5 + Nginx):**
  - TLS 1.3 KEM-Profile live im Web-UI umschaltbar:
    - `mlkem1024-strict`: `MLKEM1024:SecP384r1MLKEM1024`
    - `pqc-full`: `MLKEM1024:SecP384r1MLKEM1024:MLKEM768:X25519MLKEM768`
    - `hybrid-browser`: `MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:secp384r1:X25519`
  - Zertifikats-Signatur live umschaltbar zwischen **ECDSA P-384 (`secp384r1`)** und **ML-DSA-87 (FIPS 204)**.
  - WireGuard-Tunnel zusätzlich mit **256-Bit PresharedKeys (PSK)** pro Spoke gehärtet.
- **Hub-to-Hub Failover (`wg-ha`):**
  - Primary & Standby Hub (auch auf unterschiedlichen Hosts/Rechenzentren!) verbinden sich über ein eigenes internes WireGuard-Mesh (`wg-ha`, UDP `51821`).
  - Kontinuierliche State-Replikation (`state.json`, identische Hub-Keys & Spoke-Peers) + automatische Standby-Promotion bei Primary-Ausfall.
  - Jeder Spoke-Container besitzt einen **Multi-Hub Failover Watchdog**, der bei Ausfall des Primary Hubs automatisch auf den Failover-Hub umschwenkt.
- **Optional Direct Spoke-to-Spoke Links (`wg-direct`, UDP `:51822`):**
  - Für Spokes am selben physischen Standort optional im Hub- **und** Spoke-Web-UI konfigurierbar: direkter WireGuard-Tunnel (`metric 50`) zwischen 2 Spoke-Containern mit automatischem Failover über die HA-Hubs (`wg0`, `metric 200`) und Auto-Failback bei Wiederherstellung.
- **Spoke-Container mit eigenem PQC Web-UI (Port `8444`):**
  - `wg0.conf` live im Browser bearbeiten & anwenden, Primary/Failover-Endpoints konfigurieren, integrierter **IPv4 / IPv6 ULA / IPv6 GUA Ping-Tester**.

---

## Schnellstart

### 1. Einzelner Hub (Produktion)
```bash
cp .env.example .env
# ADMIN_PASSWORD und WG_HUB_ENDPOINT in .env anpassen
docker compose up -d --build wg-hub
```
Web-UI: `https://<host>:8443`

### 2. Komplettes HA-Failover + Multi-Spoke Dual-Stack Demo-Labor
Startet `wg-hub` (Primary, `:8443`), `wg-hub-standby` (Standby, `:8445`), `spoke-berlin` (`:8446`) und `spoke-munich` (`:8447`):
```bash
docker compose --profile demo up -d --build
```

### 3. PQC-Verifizierung (ML-KEM-1024 / ML-KEM-768 / ECDSA P-384 / ML-DSA-87)
```bash
bash scripts/verify-pqc.sh wg-hub 127.0.0.1:8443
```

### 4. Automatisierte Tests
**Unit- & API-Tests (Python / pytest):**
```bash
pytest tests/test_hub_backend.py -v
```

**End-to-End Integrationstest (inkl. IPv4, IPv6 ULA & IPv6 GUA Pings zwischen Berlin & München + Live-Hub-Failover):**
```bash
# Linux / macOS / WSL
bash scripts/test-e2e.sh

# Windows PowerShell
.\scripts\test-e2e.ps1
```

---

## Cross-Host Hub Failover Deployment

Für zwei getrennte Hosts (`Host A` = Primary, `Host B` = Standby):
1. Erzeuge eigene `wg-ha` Schlüsselpaare (`wg genkey` / `wg pubkey` / `wg genpsk`) und trage sie in beide `.env`-Dateien ein.
2. Öffne auf beiden Hosts UDP `51820` (Spokes) und UDP `51821` (nur zwischen Host A und Host B für `wg-ha`).
3. Setze auf Host A `HA_ROLE=primary` + `HA_WG_PEER_ENDPOINT=<Host-B-IP>:51821` und auf Host B `HA_ROLE=standby` + `HA_WG_PEER_ENDPOINT=<Host-A-IP>:51821`.
4. Trage in den Hub-Einstellungen `WG_HUB_ENDPOINT=<Host-A-DNS>` und `WG_HUB_FAILOVER_ENDPOINT=<Host-B-DNS>` ein — alle Spokes erhalten automatisch beide Endpoints für nahtloses Failover.
