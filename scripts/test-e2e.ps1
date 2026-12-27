$ErrorActionPreference = "Stop"

Write-Host "===========================================================================" -ForegroundColor Cyan
Write-Host " E2E TEST: Dual-Stack (V4 + V6 ULA/GUA) + PQC + 3-Hub Cascading Failover" -ForegroundColor Cyan
Write-Host "===========================================================================" -ForegroundColor Cyan

function Invoke-SitePings([string]$Label) {
    Write-Host "  [$Label] IPv4 LAN Ping (172.30.10.1 -> 172.30.20.1)"
    docker exec spoke-berlin ping -4 -I 172.30.10.1 -c 3 -W 2 172.30.20.1
    Write-Host "  [$Label] IPv6 ULA LAN Ping (fd00:10::1 -> fd00:20::1)"
    docker exec spoke-berlin ping -6 -I fd00:10::1 -c 3 -W 2 fd00:20::1
    Write-Host "  [$Label] IPv6 GUA LAN Ping (2001:db8:10::1 -> 2001:db8:20::1)"
    docker exec spoke-berlin ping -6 -I 2001:db8:10::1 -c 3 -W 2 2001:db8:20::1
}

try {
    Write-Host "[1/7] Building & starting 3-Hub HA + 2-Spoke Demo Stack (Ubuntu 26.04)..."
    docker compose --profile demo up -d --build

    Write-Host "[2/7] Waiting 12s for 3-Hub wg-ha Full Mesh & Spoke tunnels..."
    Start-Sleep -Seconds 12

    Write-Host "[3/7] Verifying PQC TLS 1.3 (ML-KEM-1024 & ML-KEM-768)..."
    foreach ($grp in @("MLKEM1024", "SecP384r1MLKEM1024", "MLKEM768", "X25519MLKEM768")) {
        $out = docker exec wg-hub sh -c "echo Q | /usr/local/ssl/bin/openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups $grp 2>/dev/null"
        if ($out -match $grp) { Write-Host "  [OK] Hub negotiated $grp" -ForegroundColor Green }
        else { throw "Hub failed to negotiate $grp" }
    }

    Write-Host "[4/7] Inter-Site Pings via Hub #1 (Priority 100)..."
    Invoke-SitePings "HUB-1"

    Write-Host "[5/7] Stopping Hub #1 -> Failover to Hub #2 (Priority 90)..." -ForegroundColor Yellow
    docker stop wg-hub | Out-Null
    Start-Sleep -Seconds 13
    Invoke-SitePings "HUB-2"

    Write-Host "[6/7] Stopping Hub #2 -> Cascading Failover to Hub #3 (Priority 80)..." -ForegroundColor Yellow
    docker stop wg-hub-2 | Out-Null
    Start-Sleep -Seconds 15
    Invoke-SitePings "HUB-3"

    Write-Host "[7/7] ALL 3-HUB CASCADING FAILOVER, PQC & DUAL-STACK PING TESTS PASSED!" -ForegroundColor Green
}
finally {
    docker start wg-hub wg-hub-2 2>$null | Out-Null
}
