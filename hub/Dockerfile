# =============================================================================
# Vard网 (VardNet) Hub — Ubuntu 26.04 LTS + Node.js 24 LTS Runtime
# Native OpenSSL 3.5.5 (ML-KEM-1024/768, ML-DSA-87, ECDSA P-384)
# Multi-Protocol VPN Engine: WireGuard, OpenVPN, SoftEther/SSTP, strongSwan,
# ocserv (OpenConnect), Headscale, Nebula VPN, ZeroTier, Tinc
# =============================================================================
FROM node:24-slim AS node24

FROM ubuntu:26.04

ARG TARGETARCH
ARG HEADSCALE_VERSION=0.29.9

LABEL org.opencontainers.image.title="VardNet Hub" \
      org.opencontainers.image.description="Post-Quantum Multi-Protocol WireGuard Dual-Stack Hub powered by Node.js 24 LTS on Ubuntu 26.04" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Thomas Müller (itm)" \
      org.opencontainers.image.source="https://github.com/itmkoeln/vardnet"

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production

# Copy official multi-arch Node.js 24 LTS runtime & npm
COPY --from=node24 /usr/local/bin/node /usr/local/bin/node
COPY --from=node24 /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    openssl \
    wireguard-tools \
    iproute2 \
    iptables \
    iputils-ping \
    tcpdump \
    curl \
    gnupg \
    openvpn \
    strongswan \
    strongswan-swanctl \
    strongswan-pki \
    libcharon-extra-plugins \
    ocserv \
    tinc \
    nebula \
    dnsmasq-base \
    dnsutils \
    frr \
    certbot \
    ca-certificates \
    gettext-base \
    && (apt-get install -y --no-install-recommends softether-vpnserver softether-vpncmd || true) \
    && curl -fsSL "https://raw.githubusercontent.com/zerotier/ZeroTierOne/main/doc/contact%40zerotier.com.gpg" \
       | gpg --dearmor -o /usr/share/keyrings/zerotierone-archive-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/zerotierone-archive-keyring.gpg] https://download.zerotier.com/debian/noble noble main" \
       > /etc/apt/sources.list.d/zerotier.list \
    && apt-get update \
    && (apt-get install -y --no-install-recommends zerotier-one || true) \
    && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && curl -fsSL "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_${ARCH}" \
       -o /usr/local/bin/headscale \
    && curl -fsSL "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/checksums.txt" \
       -o /tmp/headscale_checksums.txt \
    && EXPECTED_SHA="$(grep "headscale_${HEADSCALE_VERSION}_linux_${ARCH}\$" /tmp/headscale_checksums.txt | awk '{print $1}')" \
    && [ -n "${EXPECTED_SHA}" ] && echo "${EXPECTED_SHA}  /usr/local/bin/headscale" | sha256sum -c - \
    && rm -f /tmp/headscale_checksums.txt \
    && chmod +x /usr/local/bin/headscale \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /var/www/certbot \
                /etc/wireguard /etc/swanctl/conf.d /data/protocols /data/logs /app \
    && ln -sf /usr/bin/openssl /usr/local/ssl/bin/openssl

WORKDIR /app
COPY app/package.json /app/package.json
RUN npm install --omit=dev --no-audit --no-fund

COPY app /app
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /app/cli.mjs \
    && printf '#!/bin/sh\nexec /usr/local/bin/node /app/cli.mjs "$@"\n' > /usr/local/bin/vardnet-cli \
    && chmod +x /usr/local/bin/vardnet-cli

EXPOSE 53/tcp 53/udp 80/tcp 179/tcp 500/udp 3784/udp 4500/udp 655/tcp 655/udp 1194/udp 4242/udp 4443/tcp 4443/udp 5555/tcp 8085/tcp 8443/tcp 8449/tcp 9993/udp 51820/udp 51821/udp 51829/udp

VOLUME ["/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD /usr/local/bin/node -e "import('node:https').then(({default:h})=>{const r=h.get('https://127.0.0.1:8443/healthz',{rejectUnauthorized:false},res=>process.exit(res.statusCode===200?0:1));r.on('error',()=>process.exit(1));})"

ENTRYPOINT ["/entrypoint.sh"]
