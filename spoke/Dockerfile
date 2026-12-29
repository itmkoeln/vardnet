# =============================================================================
# Vard网 (VardNet) Spoke — Ubuntu 26.04 LTS (native OpenSSL 3.5.5: ML-KEM-1024/768, ML-DSA-87)
# =============================================================================
FROM ubuntu:26.04

LABEL org.opencontainers.image.title="VardNet Spoke" \
      org.opencontainers.image.description="Post-Quantum WireGuard Dual-Stack Spoke with Multi-Hub Failover, Direct Mesh & Gateways" \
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
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /var/www/certbot /etc/wireguard /data/protocols /data/logs /app \
    && ln -sf /usr/bin/openssl /usr/local/ssl/bin/openssl

COPY app/requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /app/requirements.txt

COPY app /app
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 80/tcp: Certbot ACME HTTP-01 | 8444/tcp: PQC Spoke Web UI | 51822/udp: Optional WG-Direct | 1194/udp: OpenVPN | 5555/tcp: SoftEther
EXPOSE 80/tcp 8444/tcp 51822/udp 1194/udp 5555/tcp

VOLUME ["/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD /opt/venv/bin/python -c "import urllib.request,ssl; ctx=ssl._create_unverified_context(); urllib.request.urlopen('https://127.0.0.1:8444/healthz', context=ctx, timeout=3)" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
