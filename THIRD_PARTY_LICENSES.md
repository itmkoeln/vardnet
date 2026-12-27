# Third-Party Licenses & Notices — Vard网 (VardNet)

Vard网 (VardNet) itself is licensed under the **MIT License** (`Copyright © 2026 Thomas Müller (itm)`).
The Docker images and runtime stack incorporate or invoke the following third-party open-source components, each governed by its own license:

| Component | Purpose in VardNet | License | Upstream / Reference |
| :--- | :--- | :--- | :--- |
| **Ubuntu 26.04 LTS** (`ubuntu:26.04`) | Base Linux container OS | Mixed (GPL-2.0 / GPL-3.0 / LGPL / MIT / Apache-2.0 / BSD) | https://ubuntu.com/legal/intellectual-property-policy |
| **WireGuard (`wireguard-tools`)** | Kernel VPN tunnel management (`wg`) | GPL-2.0-only | https://www.wireguard.com/ |
| **OpenSSL 3.5.x** | TLS 1.3 Post-Quantum Cryptography (ML-KEM-1024, ML-KEM-768, ML-DSA-87, ECDSA P-384) | Apache-2.0 | https://www.openssl.org/source/license.html |
| **Nginx** | TLS 1.3 PQC Reverse Proxy | BSD-2-Clause | https://nginx.org/LICENSE |
| **OpenVPN** | Optional Cross-Protocol VPN Gateway (`tun0`) | GPL-2.0-only (with OpenSSL exception) | https://openvpn.net/community-resources/ |
| **SoftEther VPN** | Optional Cross-Protocol VPN Gateway (`tap_se`, SSL-VPN, SSTP, L2TP) | Apache-2.0 | https://github.com/SoftEtherVPN/SoftEtherVPN |
| **iproute2** | Dual-Stack IPv4/IPv6 Interface & Routing (`ip`) | GPL-2.0-only | https://git.kernel.org/pub/scm/network/iproute2/iproute2.git |
| **iptables / ip6tables** | Dual-Stack Forwarding & MSS-Clamping | GPL-2.0-or-later | https://www.netfilter.org/ |
| **iputils (`ping`)** | Live RTT probing & E2E connectivity checks | BSD-3-Clause / GPL-2.0 | https://github.com/iputils/iputils |
| **Python 3** | Backend runtime | PSF-2.0 | https://docs.python.org/3/license.html |
| **FastAPI** | Hub & Spoke REST API framework | MIT | https://github.com/fastapi/fastapi |
| **Starlette** | ASGI foundation (transitive via FastAPI) | BSD-3-Clause | https://github.com/encode/starlette |
| **Uvicorn** | ASGI HTTP server | BSD-3-Clause | https://github.com/encode/uvicorn |
| **Pydantic** | Request & config schema validation | MIT | https://github.com/pydantic/pydantic |
| **ItsDangerous** | Signed HttpOnly session cookies | BSD-3-Clause | https://github.com/pallets/itsdangerous |
| **HTTPX** | Async HA Hub state replication client | BSD-3-Clause | https://github.com/encode/httpx |

> **Notice on GPL Components in Container Images:** `wireguard-tools`, `openvpn`, `iproute2`, and `iptables` are invoked as standalone system binaries via subprocess/CLI inside the Ubuntu 26.04 container image and are not linked into VardNet's Python source code. Their respective source packages are provided via the standard Ubuntu 26.04 LTS APT repositories.
