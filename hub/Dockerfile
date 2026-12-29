# =============================================================================
# Vard网 (VardNet) Hub — Ubuntu 26.04 LTS (native OpenSSL 3.5.5: ML-KEM-1024/768, ML-DSA-87)
# Multi-Protocol VPN Engine: WireGuard, OpenVPN, SoftEther/SSTP, strongSwan (IKEv2/IPsec),
# ocserv (OpenConnect), Headscale, Nebula VPN, ZeroTier, Tinc
# =============================================================================
FROM ubuntu:26.04

ARG TARGETARCH
ARG HEADSCALE_VERSION=0.29.9

LABEL org.opencontainers.image.title="VardNet Hub" \
      org.opencontainers.image.description="Post-Quantum Multi-Protocol WireGuard Dual-Stack Hub with Active/Active HA, SoftEther/SSTP, strongSwan, ocserv, Headscale, Nebula, ZeroTier & Tinc" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Thomas Müller (itm)" \
      org.opencontainers.image.source="https://github.com/itmkoeln/vardnet"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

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
    certbot \
    ca-certificates \
    gettext-base \
    python3 \
    python3-pip \
    python3-venv \
    && (apt-get install -y --no-install-recommends softether-vpnserver softether-vpncmd || true) \
    && curl -fsSL "https://raw.githubusercontent.com/zerotier/ZeroTierOne/main/doc/contact%40zerotier.com.gpg" \
       | gpg --dearmor -o /usr/share/keyrings/zerotierone-archive-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/zerotierone-archive-keyring.gpg] http://download.zerotier.com/debian/noble noble main" \
       > /etc/apt/sources.list.d/zerotier.list \
    && apt-get update \
    && (apt-get install -y --no-install-recommends zerotier-one || true) \
    && ARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && curl -fsSL "https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_${ARCH}" \
       -o /usr/local/bin/headscale \
    && chmod +x /usr/local/bin/headscale \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /var/www/certbot \
                /etc/wireguard /etc/swanctl/conf.d /data/protocols /data/logs /app \
    && ln -sf /usr/bin/openssl /usr/local/ssl/bin/openssl

COPY app/requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /app/requirements.txt

COPY app /app
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /app/cli.py \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python /app/cli.py "$@"\n' > /usr/local/bin/vardnet-cli \
    && chmod +x /usr/local/bin/vardnet-cli

# 80/tcp: Certbot | 500,4500/udp: strongSwan IKEv2 | 655/tcp+udp: Tinc | 1194/udp: OpenVPN
# 4242/udp: Nebula | 4443/tcp+udp: ocserv | 5555/tcp: SoftEther/SSTP | 8085/tcp: Headscale
# 8443/tcp: PQC Web UI | 8449/tcp: WG-TCP-Obfs | 9993/udp: ZeroTier | 51820,51821/udp: WG0 & WG-HA
EXPOSE 80/tcp 500/udp 4500/udp 655/tcp 655/udp 1194/udp 4242/udp 4443/tcp 4443/udp 5555/tcp 8085/tcp 8443/tcp 8449/tcp 9993/udp 51820/udp 51821/udp

VOLUME ["/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD /opt/venv/bin/python -c "import urllib.request,ssl; ctx=ssl._create_unverified_context(); urllib.request.urlopen('https://127.0.0.1:8443/healthz', context=ctx, timeout=3)" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
