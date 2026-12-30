# =============================================================================
# Vard网 (VardNet) Spoke — Ubuntu 26.04 LTS + Node.js 24 LTS Runtime
# =============================================================================
FROM node:24-slim AS node24

FROM ubuntu:26.04

LABEL org.opencontainers.image.title="VardNet Spoke" \
      org.opencontainers.image.description="Post-Quantum WireGuard Dual-Stack Spoke powered by Node.js 24 LTS on Ubuntu 26.04" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="Thomas Müller (itm)" \
      org.opencontainers.image.source="https://github.com/itmkoeln/vardnet"

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production

COPY --from=node24 /usr/local/bin/node /usr/local/bin/node

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    openssl \
    wireguard-tools \
    iproute2 \
    iptables \
    iputils-ping \
    tcpdump \
    openvpn \
    frr \
    certbot \
    ca-certificates \
    gettext-base \
    && (apt-get install -y --no-install-recommends softether-vpnserver softether-vpncmd || true) \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /usr/local/ssl/bin /var/log/nginx /etc/nginx/certs /var/www/certbot /etc/wireguard /data/protocols /data/logs /app \
    && ln -sf /usr/bin/openssl /usr/local/ssl/bin/openssl

WORKDIR /app
COPY app /app
COPY nginx/nginx.conf.template /etc/nginx/nginx.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80/tcp 179/tcp 3784/udp 8444/tcp 51822/udp 51829/udp 1194/udp 5555/tcp

VOLUME ["/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD /usr/local/bin/node -e "import('node:https').then(({default:h})=>{const r=h.get('https://127.0.0.1:8444/healthz',{rejectUnauthorized:false},res=>process.exit(res.statusCode===200?0:1));r.on('error',()=>process.exit(1));})"

ENTRYPOINT ["/entrypoint.sh"]
