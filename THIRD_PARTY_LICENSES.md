# Third-Party Licenses & Notices — Vard网 (VardNet)

**Vard网 (VardNet)** itself is licensed under the **MIT License** (`Copyright © 2026 Thomas Müller (itm)` — see [LICENSE](LICENSE)).

The VardNet Docker images (`vardnet-hub`, `vardnet-spoke`) and Python runtime incorporate or invoke the following third-party open-source components. Each component remains subject to its respective license terms.

---

## 1. Base OS & System Utilities (Ubuntu 26.04 LTS APT Packages)

| Component | Purpose in VardNet | License | Upstream / License Reference |
| :--- | :--- | :--- | :--- |
| **Ubuntu 26.04 LTS** (`ubuntu:26.04`) | Base Linux container OS | Mixed (GPL-2.0 / GPL-3.0 / LGPL / MIT / Apache-2.0 / BSD) | https://ubuntu.com/legal/intellectual-property-policy |
| **WireGuard (`wireguard-tools`)** | Kernel VPN tunnel management (`wg`) for `wg0`, `wg-ha`, and `wg-direct` | GPL-2.0-only | https://www.wireguard.com/ |
| **OpenSSL 3.5.x** | TLS 1.3 Post-Quantum Cryptography (`MLKEM1024`, `MLKEM768`, `ML-DSA-87`, `ECDSA P-384`) | Apache-2.0 | https://www.openssl.org/source/license.html |
| **Nginx** | TLS 1.3 Post-Quantum Reverse Proxy | BSD-2-Clause | https://nginx.org/LICENSE |
| **OpenVPN** | Optional Cross-Protocol VPN Gateway (`tun0`) on Hub & Spokes | GPL-2.0-only (with OpenSSL exception) | https://openvpn.net/community-resources/ |
| **Certbot** | Built-in Let's Encrypt ACME HTTP-01 certificate issuance & renewal | Apache-2.0 | https://github.com/certbot/certbot |
| **Nginx Proxy Manager** *(optional overlay)* | Optional reverse proxy & ACME manager (`docker-compose.npm.yml`) | MIT | https://github.com/NginxProxyManager/nginx-proxy-manager |
| **SoftEther VPN** (`softether-vpnserver`, `softether-vpncmd`) | Optional Cross-Protocol VPN Gateway (`tap_se`, SSL-VPN, SSTP, L2TP, OpenVPN-Clone) | Apache-2.0 | https://github.com/SoftEtherVPN/SoftEtherVPN |
| **strongSwan** (`strongswan`, `strongswan-swanctl`, `strongswan-pki`) | IKEv2/IPsec VPN server & PKI (`charon` / `swanctl`) | GPL-2.0-or-later | https://www.strongswan.org/ |
| **ocserv** (`ocserv`) | OpenConnect / AnyConnect SSL VPN server | GPL-2.0-or-later | https://ocserv.openconnect-vpn.net/ |
| **Headscale** (`headscale`) | Open-source Tailscale-compatible coordination server | BSD-3-Clause | https://github.com/juanfont/headscale |
| **Nebula VPN** (`nebula`, `nebula-cert`) | Scalable overlay networking & Lighthouse daemon | MIT | https://github.com/slackhq/nebula |
| **ZeroTier One** (`zerotier-one`) | Software-defined virtual Ethernet overlay daemon | BSL-1.1 / GPL-3.0 | https://github.com/zerotier/ZeroTierOne |
| **Tinc VPN** (`tinc`) | Full-mesh encrypted VPN daemon (`tincd`) | GPL-2.0-or-later | https://www.tinc-vpn.org/ |
| **iproute2** | Dual-Stack IPv4/IPv6 interface & kernel routing (`ip`) | GPL-2.0-only | https://git.kernel.org/pub/scm/network/iproute2/iproute2.git |
| **iptables / ip6tables** | Dual-Stack forwarding matrices & TCP MSS clamping | GPL-2.0-or-later | https://www.netfilter.org/ |
| **iputils (`ping`)** | Live ICMP RTT probing, direct-link watchdog & E2E checks | BSD-3-Clause / GPL-2.0-or-later | https://github.com/iputils/iputils |
| **tcpdump** | Network packet diagnostics inside containers | BSD-3-Clause | https://www.tcpdump.org/ |
| **GNU gettext (`gettext-base` / `envsubst`)** | Nginx configuration template rendering at container startup | GPL-3.0-or-later / LGPL-2.1-or-later | https://www.gnu.org/software/gettext/ |
| **ca-certificates** | System root CA trust store | MPL-2.0 / GPL-2.0-or-later | https://salsa.debian.org/debian/ca-certificates |
| **Python 3** | Hub & Spoke backend runtime | PSF-2.0 | https://docs.python.org/3/license.html |

---

## 2. Python Runtime Dependencies (Direct & Transitive)

Audited directly from the built `ubuntu:26.04` virtual environment (`/opt/venv`):

| Package | Role | License | Upstream / Repository |
| :--- | :--- | :--- | :--- |
| **FastAPI** | Hub & Spoke REST API framework (direct) | MIT | https://github.com/fastapi/fastapi |
| **Uvicorn** | ASGI HTTP server (direct) | BSD-3-Clause | https://github.com/encode/uvicorn |
| **Pydantic** | Request & config schema validation (direct) | MIT | https://github.com/pydantic/pydantic |
| **ItsDangerous** | Signed `HttpOnly` session cookies (direct) | BSD-3-Clause | https://github.com/pallets/itsdangerous |
| **HTTPX** | Async HA Hub state replication client (direct) | BSD-3-Clause | https://github.com/encode/httpx |
| **Segno** | Pure-Python offline SVG QR code generation for Roaming Clients & TOTP-MFA (direct) | BSD-3-Clause | https://github.com/heuer/segno |
| **cryptography** | AES-256-GCM authenticated encryption for encrypted backups (direct) | Apache-2.0 / BSD-3-Clause | https://github.com/pyca/cryptography |
| **cffi** | Foreign Function Interface for Python calling OpenSSL (via cryptography) | MIT | https://github.com/python-cffi/cffi |
| **pycparser** | C parser in Python (via cffi) | BSD-3-Clause | https://github.com/eliben/pycparser |
| **Starlette** | ASGI foundation (via FastAPI) | BSD-3-Clause | https://github.com/encode/starlette |
| **pydantic-core** | Rust-backed validation core (via Pydantic) | MIT | https://github.com/pydantic/pydantic-core |
| **annotated-types** | Reusable constraint types (via Pydantic) | MIT | https://github.com/annotated-types/annotated-types |
| **annotated-doc** | Documentation metadata typing (via FastAPI) | MIT | https://github.com/fastapi/annotated-doc |
| **typing-extensions** | Typing backports (via FastAPI/Pydantic) | PSF-2.0 | https://github.com/python/typing_extensions |
| **typing-inspection** | Runtime type introspection (via Pydantic) | MIT | https://github.com/pydantic/typing-inspection |
| **AnyIO** | Async networking & concurrency (via Starlette/HTTPX) | MIT | https://github.com/agronholm/anyio |
| **httpcore** | Low-level HTTP transport (via HTTPX) | BSD-3-Clause | https://github.com/encode/httpcore |
| **h11** | Pure-Python HTTP/1.1 protocol (via Uvicorn/httpcore) | MIT | https://github.com/python-hyper/h11 |
| **Click** | CLI interface (via Uvicorn) | BSD-3-Clause | https://github.com/pallets/click |
| **Certifi** | Mozilla CA bundle for Python (via HTTPX) | MPL-2.0 | https://github.com/certifi/python-certifi |
| **IDNA** | Internationalized Domain Names (via AnyIO/HTTPX) | BSD-3-Clause | https://github.com/kjd/idna |
| **opentelemetry-api** | Telemetry API interfaces (transitive) | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python |

---

## 3. Compliance Notice on GPL/LGPL Components in Container Images

System utilities licensed under GPL/LGPL (`wireguard-tools`, `openvpn`, `iproute2`, `iptables`, `gettext-base`) are invoked solely as standalone OS binaries via subprocess/CLI inside the Ubuntu 26.04 LTS container images and are **not** statically or dynamically linked into VardNet's MIT-licensed Python or frontend source code. Complete corresponding source packages for all Ubuntu APT binaries are distributed via the official Ubuntu 26.04 LTS APT repositories.
