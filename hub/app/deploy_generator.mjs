import crypto from "node:crypto";
import { normalizeCidrs } from "./ip_utils.mjs";
import { deriveSpokeSsoKey } from "./sso_manager.mjs";
import { generateKeypair, generatePsk } from "./wg_manager.mjs";

export function generateOneTimeSetupKey() {
  const seg = () => crypto.randomBytes(2).toString("hex").toUpperCase();
  return `VARD-${seg()}-${seg()}-${seg()}-${seg()}`;
}

/**
 * Generates an executable Routes & Firewall synchronization script (`apply-routes-firewall.sh`)
 * containing ALL current Dual-Stack IPv4 + IPv6 (ULA/GUA) routes and kernel iptables/ip6tables rules.
 */
export function buildRoutesAndFirewallScript(state, { nodeType = "hub", wgIface = "wg0", lanIface = "eth0", routedSubnets = [] } = {}) {
  const lines = [
    "#!/usr/bin/env bash",
    "# =============================================================================",
    `# VardNet Current Routes & Firewall Push Script (${nodeType.toUpperCase()})`,
    "# Applies Dual-Stack IPv4 + IPv6 (ULA/GUA) routes, forwarding sysctls & iptables",
    "# =============================================================================",
    "set -euo pipefail",
    "",
    "# 1. Kernel Dual-Stack Forwarding",
    "sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true",
    "sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true",
    "sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true",
    "",
    "# 2. Current WireGuard Spoke LAN Routes (IPv4 + IPv6 ULA/GUA)",
  ];

  const allSubnets = new Set(normalizeCidrs(routedSubnets));
  for (const sp of state?.spokes || []) {
    if (!sp.enabled) continue;
    for (const c of sp.lan_subnets || []) allSubnets.add(c);
  }
  for (const cidr of allSubnets) {
    if (cidr.includes(":")) lines.push(`ip -6 route replace ${cidr} dev ${wgIface} metric 100 || true`);
    else lines.push(`ip -4 route replace ${cidr} dev ${wgIface} metric 100 || true`);
  }

  lines.push(
    "",
    "# 3. Kernel Firewall Rules (WG_SPOKE_FWD / WG_SPOKE_FWD6 + Inter-Protocol)",
    `iptables -N WG_SPOKE_FWD 2>/dev/null || true`,
    `iptables -C FORWARD -j WG_SPOKE_FWD 2>/dev/null || iptables -I FORWARD 1 -j WG_SPOKE_FWD`,
    `iptables -F WG_SPOKE_FWD`,
    `iptables -A WG_SPOKE_FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`,
    `iptables -A WG_SPOKE_FWD -i ${wgIface} -o ${wgIface} -j ACCEPT`,
    `iptables -A WG_SPOKE_FWD -i ${wgIface} -o ${lanIface} -j ACCEPT`,
    `iptables -A WG_SPOKE_FWD -i ${lanIface} -o ${wgIface} -j ACCEPT`,
    `ip6tables -N WG_SPOKE_FWD6 2>/dev/null || true`,
    `ip6tables -C FORWARD -j WG_SPOKE_FWD6 2>/dev/null || ip6tables -I FORWARD 1 -j WG_SPOKE_FWD6`,
    `ip6tables -F WG_SPOKE_FWD6`,
    `ip6tables -A WG_SPOKE_FWD6 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`,
    `ip6tables -A WG_SPOKE_FWD6 -i ${wgIface} -o ${wgIface} -j ACCEPT`,
    `ip6tables -A WG_SPOKE_FWD6 -i ${wgIface} -o ${lanIface} -j ACCEPT`,
    `ip6tables -A WG_SPOKE_FWD6 -i ${lanIface} -o ${wgIface} -j ACCEPT`,
    `echo "[vardnet] Applied ${allSubnets.size} dual-stack route(s) & firewall chains cleanly."`
  );
  return `${lines.join("\n")}\n`;
}

/**
 * Renders the WireGuard Hub Network File (`wg-ha.conf`) with 256-bit Setup Pre-Shared Key (PSK)
 * for connecting a new HA Hub directly into the existing Hub mesh.
 */
export function buildHubNetworkWgConf({ haPriv, wgHaPort, localHaV4, localHaV6, primaryPubKey, psk, primaryEp, primaryIpV4, primaryIpV6, state }) {
  const allSpokeCidrs = [];
  for (const sp of state?.spokes || []) {
    if (sp.enabled) allSpokeCidrs.push(...(sp.lan_subnets || []));
  }
  const allowed = [`${primaryIpV4}/32`, `${primaryIpV6}/128`, state?.hub?.tunnel_cidr_v4 || "10.100.0.0/24", state?.hub?.tunnel_cidr_v6 || "fd10:100::/64", ...allSpokeCidrs].join(", ");
  return [
    "# VardNet WireGuard Hub Network File (wg-ha.conf) — 256-bit Setup Pre-Shared Key",
    "[Interface]",
    `PrivateKey = ${haPriv}`,
    `ListenPort = ${wgHaPort}`,
    `Address = ${localHaV4}, ${localHaV6}`,
    "MTU = 1380",
    "",
    "[Peer]",
    "# Primary VardNet Hub Mesh Peer",
    `PublicKey = ${primaryPubKey}`,
    `PresharedKey = ${psk}`,
    `Endpoint = ${primaryEp}`,
    `AllowedIPs = ${allowed}`,
    "PersistentKeepalive = 15",
    "",
  ].join("\n");
}

/**
 * Generates real, ready-to-run deployment artifacts for expanding an existing VardNet cluster
 * with either a new HA Hub (+ HUB) or a new Site Spoke (+ SPOKE):
 *   - Real WireGuard keypair + 256-bit PSK
 *   - Cryptographic One-Time Setup Key (VARD-XXXX-XXXX-XXXX-XXXX)
 *   - Configurable routed local LAN subnets (IPv4 + IPv6 ULA & GUA)
 *   - Mode selection: active-active | active-standby (failover)
 *   - Outputs: Docker Compose YAML, Portainer Stack YAML, and 1-Click Bash Installer (.sh)
 */
export function buildHubExpansionArtifacts({
  state,
  haStatus,
  nodeName,
  publicEndpoint,
  haMode = "active-active",
  haRole = "standby",
  priority = 90,
  routedSubnets = [],
  baseDomain = "",
  hubImage = "ghcr.io/itmkoeln/vardnet-hub:latest",
  webuiPort = 8445,
  wgPort = 51820,
  wgHaPort = 51821,
  softetherPort = 5555,
  openvpnPort = 1194,
}) {
  const cleanName = String(nodeName || "hub-2").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "-");
  const mode = haMode === "active-standby" ? "active-standby" : "active-active";
  const role = haRole === "primary" ? "primary" : "standby";
  const setupKey = generateOneTimeSetupKey();
  const [haPriv, haPub] = generateKeypair();
  const psk = generatePsk();
  const subnets = normalizeCidrs(routedSubnets);

  const existingCount = 1 + (haStatus?.peers?.length || 0);
  const nextIndex = existingCount + 1;
  const localHaV4 = `10.250.0.${nextIndex}/24`;
  const localHaV6 = `fd10:250::${nextIndex}/64`;

  const primaryIpV4 = String(haStatus?.wg_ha_local_v4 || "10.250.0.1/24").split("/")[0];
  const primaryIpV6 = String(haStatus?.wg_ha_local_v6 || "fd10:250::1/64").split("/")[0];
  const primaryEp = `${String(state.hub.public_endpoint || "hub-1.example.com").split(":")[0]}:${wgHaPort}`;
  const haSyncToken = process.env.HA_SYNC_TOKEN || crypto.randomBytes(24).toString("hex");
  const ssoSigningKey = state.sso?.signing_key || crypto.randomBytes(32).toString("hex");
  const domain = String(baseDomain || state.hub.base_domain || "").trim();
  const epHost = String(publicEndpoint || (domain ? `${cleanName}.${domain}` : `${cleanName}.example.com`)).trim();

  const haPeersEnv = `${haStatus?.node_id || "hub-1"}|${haStatus?.priority || 100}|${primaryIpV4}|${primaryIpV6}|${primaryEp}|${state.hub.public_key}`;

  const envVars = [
    `      - HA_NODE_ID=${cleanName}`,
    `      - HA_ROLE=${role}`,
    `      - HA_MODE=${mode}`,
    `      - HA_PRIORITY=${Number(priority) || 90}`,
    `      - HA_SYNC_TOKEN=${haSyncToken}`,
    `      - HA_WG_PRIVATE_KEY=${haPriv}`,
    `      - HA_WG_LISTEN_PORT=${wgHaPort}`,
    `      - HA_WG_LOCAL_V4=${localHaV4}`,
    `      - HA_WG_LOCAL_V6=${localHaV6}`,
    `      - HA_PEERS=${haPeersEnv}`,
    `      - WG_HUB_ENDPOINT=${epHost}`,
    `      - WG_HUB_FAILOVER_ENDPOINTS=${state.hub.public_endpoint}`,
    `      - WG_LISTEN_PORT=${wgPort}`,
    `      - WG_HA_PSK=${psk}`,
    `      - SOFTETHER_HA_MODE=${mode}`,
    `      - SSO_SIGNING_KEY=${ssoSigningKey}`,
    `      - VARDNET_INSTALL_KEY=${setupKey}`,
    `      - PQC_MODE=${process.env.PQC_MODE || "pqc-full"}`,
    `      - PQC_CERT_ALGO=${process.env.PQC_CERT_ALGO || "ecdsa-p384"}`,
    ...(domain ? [`      - VARDNET_BASE_DOMAIN=${domain}`] : []),
    ...(subnets.length ? [`      - HUB_LOCAL_ROUTED_SUBNETS=${subnets.join(",")}`] : []),
  ];

  const composeYaml = `services:
  vardnet-${cleanName}:
    image: ${hubImage}
    container_name: vardnet-${cleanName}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=0
      - net.ipv6.conf.all.forwarding=1
    ports:
      - "${webuiPort}:8443/tcp"
      - "${wgPort}:51820/udp"
      - "${wgHaPort}:51821/udp"
      - "${softetherPort}:5555/tcp"
      - "${openvpnPort}:1194/udp"
    environment:
${envVars.join("\n")}
    volumes:
      - vardnet_${cleanName.replace(/-/g, "_")}_data:/data
      - vardnet_${cleanName.replace(/-/g, "_")}_wg:/etc/wireguard

volumes:
  vardnet_${cleanName.replace(/-/g, "_")}_data:
  vardnet_${cleanName.replace(/-/g, "_")}_wg:
`;

  const portainerYaml = `# Portainer Stack — VardNet Hub Expansion (${cleanName} | Mode: ${mode.toUpperCase()})
# One-Time Setup Key: ${setupKey}
# Setup 256-bit PSK: ${psk}
# Add this peer to Primary Hub HA_PEERS:
#   ${cleanName}|${Number(priority) || 90}|${localHaV4.split("/")[0]}|${localHaV6.split("/")[0]}|${epHost}:${wgHaPort}|${haPub}
version: "3.9"
${composeYaml}`;

  const wgNetworkConf = buildHubNetworkWgConf({
    haPriv,
    wgHaPort,
    localHaV4,
    localHaV6,
    primaryPubKey: state.hub.public_key,
    psk,
    primaryEp,
    primaryIpV4,
    primaryIpV6,
    state,
  });
  const routesFirewallSh = buildRoutesAndFirewallScript(state, { nodeType: "hub", wgIface: "wg0", lanIface: "eth0", routedSubnets: subnets });

  const deployScript = `#!/usr/bin/env bash
# =============================================================================
# VardNet +HUB Expansion Installer (${cleanName} | Mode: ${mode.toUpperCase()})
# Includes: Setup 256-bit PSK, WireGuard Hub Network File (wg-ha.conf),
#           Current Routes & Firewall Push Script (apply-routes-firewall.sh)
# =============================================================================
set -euo pipefail

DEPLOY_DIR="\${1:-/opt/vardnet-${cleanName}}"
mkdir -p "\${DEPLOY_DIR}"
cd "\${DEPLOY_DIR}"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/"
  exit 1
fi

cat <<'EOF' > "\${DEPLOY_DIR}/wg-ha.conf"
${wgNetworkConf}EOF
chmod 600 "\${DEPLOY_DIR}/wg-ha.conf"

cat <<'EOF' > "\${DEPLOY_DIR}/apply-routes-firewall.sh"
${routesFirewallSh}EOF
chmod +x "\${DEPLOY_DIR}/apply-routes-firewall.sh"

cat <<'EOF' > "\${DEPLOY_DIR}/docker-compose.yml"
${composeYaml}EOF

echo "[vardnet] Pulling ${hubImage}..."
docker compose pull
echo "[vardnet] Starting Hub node '${cleanName}' (${mode})..."
docker compose up -d
sleep 3
echo "[vardnet] Pushing current routes & firewall rules into container..."
docker cp "\${DEPLOY_DIR}/apply-routes-firewall.sh" "vardnet-${cleanName}:/tmp/apply-routes-firewall.sh" || true
docker exec "vardnet-${cleanName}" bash /tmp/apply-routes-firewall.sh || true

echo ""
echo "========================================================================"
echo "  VardNet Hub '${cleanName}' is UP!"
echo "  Mode              : ${mode.toUpperCase()} (${role})"
echo "  Web UI (PQC TLS)  : https://${epHost}:${webuiPort}"
echo "  One-Time Setup Key: ${setupKey}"
echo "  WG-HA Public Key  : ${haPub}"
echo "  Setup 256-bit PSK : ${psk}"
echo "  Routed LANs       : ${subnets.join(", ") || "(Hub transit only)"}"
echo "========================================================================"
`;

  return {
    ok: true,
    type: "hub",
    name: cleanName,
    mode,
    role,
    priority: Number(priority) || 90,
    setup_key: setupKey,
    psk,
    wg_ha_public_key: haPub,
    wg_ha_local_v4: localHaV4,
    wg_ha_local_v6: localHaV6,
    routed_subnets: subnets,
    primary_ha_peer_entry: `${cleanName}|${Number(priority) || 90}|${localHaV4.split("/")[0]}|${localHaV6.split("/")[0]}|${epHost}:${wgHaPort}|${haPub}`,
    wg_network_conf: wgNetworkConf,
    routes_firewall_sh: routesFirewallSh,
    docker_compose_yml: composeYaml,
    portainer_stack_yml: portainerYaml,
    deploy_script_sh: deployScript,
    docker_up_cmd: `docker compose -f docker-compose-${cleanName}.yml up -d`,
  };
}

export function buildSpokeExpansionArtifacts({
  state,
  spoke,
  wgConf,
  haMode = "active-active",
  failoverGroup = "",
  failoverRole = "",
  lanInterface = "eth0",
  spokeImage = "ghcr.io/itmkoeln/vardnet-spoke:latest",
  webuiPort = 8444,
  directPort = 51822,
}) {
  const cleanName = String(spoke.name).trim().toLowerCase().replace(/[^a-z0-9_-]/g, "-");
  const mode = haMode === "active-standby" ? "active-standby" : "active-active";
  const setupKey = generateOneTimeSetupKey();
  const ssoKey = state.sso?.signing_key ? deriveSpokeSsoKey(state.sso.signing_key, spoke.id) : "";
  const hubEps = [state.hub.public_endpoint, ...(state.hub.failover_endpoints || [])].map((e) =>
    e.includes(":") ? e : `${e}:${state.hub.listen_port}`
  );
  const subnets = spoke.lan_subnets || [];

  const envVars = [
    `      - SPOKE_NAME=${cleanName}`,
    `      - LAN_INTERFACE=${lanInterface || "eth0"}`,
    `      - SPOKE_LAN_SUBNETS=${subnets.join(",")}`,
    `      - HUB_FAILOVER_MODE=${mode}`,
    `      - HUB_ENDPOINTS=${hubEps.join(",")}`,
    `      - SPOKE_SSO_KEY=${ssoKey}`,
    `      - VARDNET_INSTALL_KEY=${setupKey}`,
    `      - PQC_MODE=${process.env.PQC_MODE || "pqc-full"}`,
    `      - PQC_CERT_ALGO=${process.env.PQC_CERT_ALGO || "ecdsa-p384"}`,
    ...(failoverGroup ? [`      - SPOKE_FAILOVER_GROUP=${failoverGroup}`, `      - SPOKE_FAILOVER_ROLE=${failoverRole || "A"}`] : []),
  ];

  const composeYaml = `services:
  vardnet-spoke-${cleanName}:
    image: ${spokeImage}
    container_name: vardnet-spoke-${cleanName}
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    devices:
      - /dev/net/tun:/dev/net/tun
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv4.conf.all.src_valid_mark=1
      - net.ipv6.conf.all.disable_ipv6=0
      - net.ipv6.conf.all.forwarding=1
    ports:
      - "${webuiPort}:8444/tcp"
      - "${directPort}:51822/udp"
    environment:
${envVars.join("\n")}
    volumes:
      - ./wg0.conf:/etc/wireguard/wg0.conf:rw
      - vardnet_spoke_${cleanName.replace(/-/g, "_")}_data:/data

volumes:
  vardnet_spoke_${cleanName.replace(/-/g, "_")}_data:
`;

  const portainerYaml = `# Portainer Stack — VardNet Site Spoke (${cleanName} | Mode: ${mode.toUpperCase()})
# One-Time Setup Key: ${setupKey}
# Routed Local LAN Subnets: ${subnets.join(", ") || "(none)"}
# Pre-Shared Key (PSK): ${spoke.preshared_key}
version: "3.9"
${composeYaml}`;

  const routesFirewallSh = buildRoutesAndFirewallScript(state, { nodeType: "spoke", wgIface: "wg0", lanIface: lanInterface || "eth0", routedSubnets: subnets });

  const deployScript = `#!/usr/bin/env bash
# =============================================================================
# VardNet +SPOKE Deployment Installer (${cleanName} | Mode: ${mode.toUpperCase()})
# Includes: Setup 256-bit PSK, WireGuard Network File (wg0.conf),
#           Current Routes & Firewall Push Script (apply-routes-firewall.sh)
# Routed Local Subnets: ${subnets.join(", ") || "(none)"}
# =============================================================================
set -euo pipefail

DEPLOY_DIR="\${1:-/opt/vardnet-spoke-${cleanName}}"
mkdir -p "\${DEPLOY_DIR}"
cd "\${DEPLOY_DIR}"

if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] Docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/"
  exit 1
fi

cat <<'EOF' > "\${DEPLOY_DIR}/wg0.conf"
${wgConf}EOF
chmod 600 "\${DEPLOY_DIR}/wg0.conf"

cat <<'EOF' > "\${DEPLOY_DIR}/apply-routes-firewall.sh"
${routesFirewallSh}EOF
chmod +x "\${DEPLOY_DIR}/apply-routes-firewall.sh"

cat <<'EOF' > "\${DEPLOY_DIR}/docker-compose.yml"
${composeYaml}EOF

echo "[vardnet] Pulling ${spokeImage}..."
docker compose pull
echo "[vardnet] Starting Site Spoke '${cleanName}'..."
docker compose up -d
sleep 3
echo "[vardnet] Pushing current routes & firewall rules into Spoke container..."
docker cp "\${DEPLOY_DIR}/apply-routes-firewall.sh" "vardnet-spoke-${cleanName}:/tmp/apply-routes-firewall.sh" || true
docker exec "vardnet-spoke-${cleanName}" bash /tmp/apply-routes-firewall.sh || true

echo ""
echo "========================================================================"
echo "  VardNet Site Spoke '${cleanName}' is UP!"
echo "  Tunnel IPv4 / IPv6: ${spoke.tunnel_ip_v4} / ${spoke.tunnel_ip_v6}"
echo "  Routed Local LANs : ${subnets.join(", ") || "(none)"}"
echo "  Hub Failover Mode : ${mode.toUpperCase()}"
echo "  Setup 256-bit PSK : ${spoke.preshared_key}"
echo "  Web UI (PQC TLS)  : https://localhost:${webuiPort}"
echo "  One-Time Setup Key: ${setupKey}"
echo "========================================================================"
`;

  return {
    ok: true,
    type: "spoke",
    spoke_id: spoke.id,
    name: cleanName,
    mode,
    setup_key: setupKey,
    psk: spoke.preshared_key,
    public_key: spoke.public_key,
    tunnel_ip_v4: spoke.tunnel_ip_v4,
    tunnel_ip_v6: spoke.tunnel_ip_v6,
    routed_subnets: subnets,
    wg_conf: wgConf,
    wg_network_conf: wgConf,
    routes_firewall_sh: routesFirewallSh,
    docker_compose_yml: composeYaml,
    portainer_stack_yml: portainerYaml,
    deploy_script_sh: deployScript,
    docker_up_cmd: `docker compose -f docker-compose-${cleanName}.yml up -d`,
  };
}
