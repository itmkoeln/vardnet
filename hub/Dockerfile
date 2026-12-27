# =============================================================================
# Retkerno Hub — Ubuntu 26.04 LTS (native OpenSSL 3.5.5: ML-KEM-1024/768, ML-DSA-87)
# =============================================================================
FROM ubuntu:26.04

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
    ca-certificates \
    gettext-base \
    python3 \
    python3-pip \
    python3-venv \
    && (apt-get install -y --no-install-recommends softether-vpnserver softether-vpncmd || true) \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /etc/wireguard /data /app \
    && ln -sf /usr/bin/openssl /usr/local/ssl/bin/openssl

COPY app/requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /app/requirements.txt

COPY app /app
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 51820/udp: WireGuard | 51821/udp: WG-HA | 8443/tcp: PQC Web UI | 1194/udp: OpenVPN | 5555/tcp: SoftEther
EXPOSE 51820/udp 51821/udp 8443/tcp 1194/udp 5555/tcp

VOLUME ["/data", "/etc/wireguard"]

ENTRYPOINT ["/entrypoint.sh"]
