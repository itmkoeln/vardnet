# =============================================================================
# Vard网 (VardNet) Hub — Ubuntu 26.04 LTS (native OpenSSL 3.5.5: ML-KEM-1024/768, ML-DSA-87)
# =============================================================================
FROM ubuntu:26.04

LABEL org.opencontainers.image.title="VardNet Hub" \
      org.opencontainers.image.description="Post-Quantum WireGuard Dual-Stack Hub with Active/Active HA, OpenVPN/SoftEther & SSO" \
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
    openvpn \
    certbot \
    ca-certificates \
    gettext-base \
    python3 \
    python3-pip \
    python3-venv \
    && (apt-get install -y --no-install-recommends softether-vpnserver softether-vpncmd || true) \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /var/www/certbot /etc/wireguard /data /app \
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

# 80/tcp: Certbot ACME HTTP-01 | 51820/udp: WireGuard | 51821/udp: WG-HA | 8443/tcp: PQC Web UI | 8449/tcp: WG-TCP-Obfs | 1194/udp: OpenVPN | 5555/tcp: SoftEther
EXPOSE 80/tcp 51820/udp 51821/udp 8443/tcp 8449/tcp 1194/udp 5555/tcp

VOLUME ["/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD /opt/venv/bin/python -c "import urllib.request,ssl; ctx=ssl._create_unverified_context(); urllib.request.urlopen('https://127.0.0.1:8443/healthz', context=ctx, timeout=3)" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
