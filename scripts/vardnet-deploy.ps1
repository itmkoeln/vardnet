<#
.SYNOPSIS
  Vard网 (VardNet) — Standalone +HUB / +SPOKE Cluster Expansion Script (Windows PowerShell)
  Copyright (c) 2026 Thomas Müller (itm) — MIT License

.DESCRIPTION
  Generates real cryptographic keys (256-bit PSK & WireGuard keypair), a One-Time Setup Key
  (VARD-XXXX-XXXX-XXXX-XXXX), configurable routed local LAN subnets (IPv4 + IPv6 ULA/GUA),
  Active/Active or Active/Standby Failover mode, plus ready-to-deploy docker-compose.yml
  and portainer-stack.yml.
#>
param(
  [ValidateSet("hub", "spoke", "")]
  [string]$Type = "",
  [string]$Name = "",
  [string]$PrimaryHub = "",
  [string]$PrimaryPubKey = "",
  [string]$Endpoint = "",
  [ValidateSet("active-active", "active-standby")]
  [string]$Mode = "active-active",
  [ValidateSet("primary", "standby")]
  [string]$Role = "standby",
  [int]$Priority = 90,
  [string]$Subnets = "",
  [string]$Domain = "",
  [int]$WebuiPort = 0,
  [int]$WgPort = 51820,
  [int]$WgHaPort = 51821,
  [int]$DirectPort = 51822,
  [string]$HaSyncToken = "",
  [string]$SsoKey = "",
  [string]$OutDir = "",
  [switch]$Up
)

$ErrorActionPreference = "Stop"

function New-RandomHex([int]$Bytes) {
  $buf = New-Object byte[] $Bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
  return ($buf | ForEach-Object { $_.ToString("x2") }) -join ""
}

function New-RandomBase64([int]$Bytes) {
  $buf = New-Object byte[] $Bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
  return [Convert]::ToBase64String($buf)
}

function New-SetupKey {
  $h = (New-RandomHex 8).ToUpperInvariant()
  return "VARD-$($h.Substring(0,4))-$($h.Substring(4,4))-$($h.Substring(8,4))-$($h.Substring(12,4))"
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  Vard网 (VardNet) — +HUB / +SPOKE Cluster Expansion Generator (PS1)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

if (-not $Type) {
  $inType = Read-Host "Deploy target [hub / spoke] (default: spoke)"
  $Type = if ($inType) { $inType.Trim().ToLowerInvariant() } else { "spoke" }
}
if ($Type -notin @("hub", "spoke")) { throw "Type must be 'hub' or 'spoke'" }

if (-not $Name) {
  $defName = if ($Type -eq "hub") { "hub-2" } else { "branch-site-1" }
  $inName = Read-Host "Node name (default: $defName)"
  $Name = if ($inName) { $inName.Trim() } else { $defName }
}
$CleanName = ($Name.ToLowerInvariant() -replace '[^a-z0-9_-]', '-')
$VolName = $CleanName -replace '-', '_'

if (-not $PrimaryHub) {
  $inPrimary = Read-Host "Primary Hub endpoint (e.g. hub1.vpn.example.com)"
  $PrimaryHub = if ($inPrimary) { $inPrimary.Trim() } else { "hub1.vpn.example.com" }
}
if ($Type -eq "hub" -and -not $Endpoint) {
  $inEp = Read-Host "New Hub public FQDN/IP (default: $CleanName.vpn.example.com)"
  $Endpoint = if ($inEp) { $inEp.Trim() } else { "$CleanName.vpn.example.com" }
}
if (-not $Subnets) {
  $Subnets = (Read-Host "Local LAN subnets to route (comma-separated IPv4/IPv6, e.g. 192.168.20.0/24,fd00:20::/64)").Trim()
}

$SetupKey = New-SetupKey
$Psk = New-RandomBase64 32
$HaSyncToken = if ($HaSyncToken) { $HaSyncToken } else { New-RandomHex 24 }
$SsoKey = if ($SsoKey) { $SsoKey } else { New-RandomHex 32 }

$WgPriv = ""
$WgPub = ""
if (Get-Command wg -ErrorAction SilentlyContinue) {
  $WgPriv = (wg genkey).Trim()
  $WgPub = ($WgPriv | wg pubkey).Trim()
} elseif (Get-Command docker -ErrorAction SilentlyContinue) {
  try {
    $WgPriv = (docker run --rm --entrypoint wg ghcr.io/itmkoeln/vardnet-hub:latest genkey 2>$null).Trim()
    if ($WgPriv) {
      $WgPub = ($WgPriv | docker run --rm -i --entrypoint wg ghcr.io/itmkoeln/vardnet-hub:latest pubkey 2>$null).Trim()
    }
  } catch {}
}
if (-not $WgPriv) {
  $WgPriv = New-RandomBase64 32
  $WgPub = "<DERIVE_WITH_wg_pubkey_ON_HOST>"
}

if (-not $OutDir) { $OutDir = Join-Path (Get-Location) "vardnet-$CleanName" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$HubImage = "ghcr.io/itmkoeln/vardnet-hub:latest"
$SpokeImage = "ghcr.io/itmkoeln/vardnet-spoke:latest"

if ($Type -eq "hub") {
  if ($WebuiPort -le 0) { $WebuiPort = 8445 }
  $PrimaryHost = ($PrimaryHub -split ':')[0]
  $PrimaryKeyVal = if ($PrimaryPubKey) { $PrimaryPubKey } else { "REPLACE_WITH_PRIMARY_HUB_WG_HA_PUBKEY" }
  $HaPeersEntry = "hub-1|100|10.250.0.1|fd10:250::1|${PrimaryHost}:${WgHaPort}|${PrimaryKeyVal}"
  $ExtraEnv = ""
  if ($Domain) { $ExtraEnv += "`n      - VARDNET_BASE_DOMAIN=$Domain" }
  if ($Subnets) { $ExtraEnv += "`n      - HUB_LOCAL_ROUTED_SUBNETS=$Subnets" }

  $ComposeYml = @"
services:
  vardnet-${CleanName}:
    image: ${HubImage}
    container_name: vardnet-${CleanName}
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
      - "${WebuiPort}:8443/tcp"
      - "${WgPort}:51820/udp"
      - "${WgHaPort}:51821/udp"
      - "5555:5555/tcp"
      - "1194:1194/udp"
    environment:
      - HA_NODE_ID=${CleanName}
      - HA_ROLE=${Role}
      - HA_MODE=${Mode}
      - HA_PRIORITY=${Priority}
      - HA_SYNC_TOKEN=${HaSyncToken}
      - HA_WG_PRIVATE_KEY=${WgPriv}
      - HA_WG_LISTEN_PORT=${WgHaPort}
      - HA_WG_LOCAL_V4=10.250.0.2/24
      - HA_WG_LOCAL_V6=fd10:250::2/64
      - HA_PEERS=${HaPeersEntry}
      - WG_HUB_ENDPOINT=${Endpoint}
      - WG_HUB_FAILOVER_ENDPOINTS=${PrimaryHub}
      - WG_LISTEN_PORT=${WgPort}
      - WG_HA_PSK=${Psk}
      - SOFTETHER_HA_MODE=${Mode}
      - SSO_SIGNING_KEY=${SsoKey}
      - VARDNET_INSTALL_KEY=${SetupKey}
      - PQC_MODE=pqc-full
      - PQC_CERT_ALGO=ecdsa-p384${ExtraEnv}
    volumes:
      - vardnet_${VolName}_data:/data
      - vardnet_${VolName}_wg:/etc/wireguard

volumes:
  vardnet_${VolName}_data:
  vardnet_${VolName}_wg:
"@

  $PortainerYml = @"
# Portainer Stack — VardNet +HUB (${CleanName} | Mode: $($Mode.ToUpperInvariant()))
# One-Time Setup Key: ${SetupKey}
# Add to Primary Hub HA_PEERS:
#   ${CleanName}|${Priority}|10.250.0.2|fd10:250::2|${Endpoint}:${WgHaPort}|${WgPub}
version: "3.9"
$ComposeYml
"@
} else {
  if ($WebuiPort -le 0) { $WebuiPort = 8444 }
  $HubEp = if ($PrimaryHub -match ':') { $PrimaryHub } else { "${PrimaryHub}:${WgPort}" }
  $PrimaryKeyVal = if ($PrimaryPubKey) { $PrimaryPubKey } else { "REPLACE_WITH_PRIMARY_HUB_WG_PUBKEY" }

  $WgConf = @"
[Interface]
PrivateKey = ${WgPriv}
Address = 10.100.0.10/24, fd10:100::10/64
MTU = 1380

[Peer]
# Primary VardNet Hub
PublicKey = ${PrimaryKeyVal}
PresharedKey = ${Psk}
Endpoint = ${HubEp}
AllowedIPs = 10.100.0.0/24, fd10:100::/64
PersistentKeepalive = 25
"@
  Set-Content -Path (Join-Path $OutDir "wg0.conf") -Value $WgConf -Encoding UTF8

  $ComposeYml = @"
services:
  vardnet-spoke-${CleanName}:
    image: ${SpokeImage}
    container_name: vardnet-spoke-${CleanName}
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
      - "${WebuiPort}:8444/tcp"
      - "${DirectPort}:51822/udp"
    environment:
      - SPOKE_NAME=${CleanName}
      - LAN_INTERFACE=eth0
      - SPOKE_LAN_SUBNETS=${Subnets}
      - HUB_FAILOVER_MODE=${Mode}
      - HUB_ENDPOINTS=${HubEp}
      - SPOKE_SSO_KEY=${SsoKey}
      - VARDNET_INSTALL_KEY=${SetupKey}
      - PQC_MODE=pqc-full
      - PQC_CERT_ALGO=ecdsa-p384
    volumes:
      - ./wg0.conf:/etc/wireguard/wg0.conf:rw
      - vardnet_spoke_${VolName}_data:/data

volumes:
  vardnet_spoke_${VolName}_data:
"@

  $PortainerYml = @"
# Portainer Stack — VardNet +SPOKE (${CleanName} | Mode: $($Mode.ToUpperInvariant()))
# One-Time Setup Key: ${SetupKey}
# 256-bit PSK: ${Psk}
# Routed Local LAN Subnets: $(if ($Subnets) { $Subnets } else { "(none)" })
version: "3.9"
$ComposeYml
"@
}

Set-Content -Path (Join-Path $OutDir "docker-compose.yml") -Value $ComposeYml -Encoding UTF8
Set-Content -Path (Join-Path $OutDir "portainer-stack.yml") -Value $PortainerYml -Encoding UTF8

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  Generated VardNet +$($Type.ToUpperInvariant()) Deployment Artifacts in: $OutDir" -ForegroundColor Green
Write-Host "  Mode              : $($Mode.ToUpperInvariant())"
Write-Host "  One-Time Setup Key: $SetupKey"
Write-Host "  256-bit PSK       : $Psk"
Write-Host "  WG Public Key     : $WgPub"
Write-Host "  Routed LANs       : $(if ($Subnets) { $Subnets } else { '(none)' })"
Write-Host "========================================================================" -ForegroundColor Green

if ($Up) {
  Push-Location $OutDir
  try {
    docker compose pull
    docker compose up -d
  } finally {
    Pop-Location
  }
} else {
  Write-Host "Start with: cd `"$OutDir`" && docker compose up -d"
}
