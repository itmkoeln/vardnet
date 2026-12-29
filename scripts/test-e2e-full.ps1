<#
.SYNOPSIS
  Vard网 (VardNet) — Production Hardening & Multi-Container E2E Stress Test (Windows PowerShell)
#>
param(
  [string]$Container = "wg-hub",
  [string]$ReportFile = "vardnet-e2e-report.md"
)
$ErrorActionPreference = "Continue"
$pass = 0; $fail = 0
$lines = @(
  "# VardNet Production Hardening & E2E Verification Report",
  "- **Timestamp:** $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
  "- **Container:** $Container",
  "",
  "## Checks"
)

function Check($Name, [scriptblock]$Fn) {
  try {
    $ok = & $Fn
    if ($ok) {
      Write-Host "  [PASS] $Name" -ForegroundColor Green
      $script:lines += "- [x] **PASS:** $Name"
      $script:pass++
    } else {
      Write-Host "  [FAIL] $Name" -ForegroundColor Red
      $script:lines += "- [ ] **FAIL:** $Name"
      $script:fail++
    }
  } catch {
    Write-Host "  [FAIL] $Name ($_)" -ForegroundColor Red
    $script:lines += "- [ ] **FAIL:** $Name ($_)"
    $script:fail++
  }
}

Write-Host "=== VardNet Production Hardening & E2E Stress Test ===" -ForegroundColor Cyan
$hdrs = (docker exec $Container curl -skI https://127.0.0.1:8443/healthz) -join "`n"
$body = (docker exec $Container curl -sk https://127.0.0.1:8443/healthz) -join "`n"

Check "Hub /healthz returns Node.js 24 LTS OK" { $body -match '"ok":true' -and $body -match 'node-v24' }
Check "Nginx HSTS header present" { $hdrs -match 'strict-transport-security' }
Check "Nginx Content-Security-Policy (CSP) header present" { $hdrs -match 'content-security-policy' }
Check "Nginx X-Content-Type-Options: nosniff present" { $hdrs -match 'x-content-type-options:\s*nosniff' }
Check "Nginx Permissions-Policy header present" { $hdrs -match 'permissions-policy' }
Check "Nginx PQC TLS 1.3 policy header present" { $hdrs -match 'x-pqc-policy' }
Check "Native VPN/DNS/FRR/QoS binaries installed" {
  docker exec $Container sh -c "which wg dnsmasq dig vtysh tc tcpdump openvpn headscale" | Out-Null
  $LASTEXITCODE -eq 0
}
Check "Unauthenticated /api/status rejected with HTTP 401" {
  $code = (docker exec $Container curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/status).Trim()
  $code -eq "401"
}

$lines += ""
$lines += "**Summary:** $pass passed, $fail failed."
Set-Content -Path $ReportFile -Value ($lines -join "`n") -Encoding UTF8
Write-Host "=== DONE: $pass PASSED, $fail FAILED (Report: $ReportFile) ===" -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 }
