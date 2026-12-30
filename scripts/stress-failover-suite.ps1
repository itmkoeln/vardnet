param(
  [string]$ReportFile = "stress-failover-report.md",
  [switch]$KeepUp
)
$ErrorActionPreference = "Continue"
$RepoDir = (Resolve-Path "$PSScriptRoot\..").Path
$ComposeFile = Join-Path $RepoDir "docker-compose.yml"
$Version = (Get-Content (Join-Path $RepoDir "VERSION") -Raw).Trim()
$StartedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$SwTotal = [System.Diagnostics.Stopwatch]::StartNew()
$Checks = New-Object System.Collections.ArrayList

function Add-Check($Phase, $Name, [bool]$Ok, $Detail) {
  [void]$Checks.Add([pscustomobject]@{ Phase=$Phase; Name=$Name; Ok=$Ok; Detail="$Detail" })
  $tag = if ($Ok) { "PASS" } else { "FAIL" }
  Write-Host "  [$tag] [$Phase] $Name — $Detail"
}

function Invoke-CtrCurl($Ctr, $Method, $ReqPath, $Port=8443, $HostIp="127.0.0.1", $Cookie="", $JsonBody="") {
  $argsList = @("exec", $Ctr, "curl", "-sk", "-i", "-X", $Method, "https://${HostIp}:${Port}${ReqPath}")
  if ($Cookie) { $argsList += @("-H", "Cookie: $Cookie") }
  if ($JsonBody) { $argsList += @("-H", "Content-Type: application/json", "-H", "X-Requested-With: VardNet", "-d", $JsonBody) }
  $raw = (& docker @argsList 2>$null | Out-String)
  $status = 0
  if ($raw -match "HTTP/\S+\s+(\d+)") { $status = [int]$Matches[1] }
  $setCookie = ""
  if ($raw -match "(?i)set-cookie:\s*([^;\r\n]+)") { $setCookie = $Matches[1] }
  $parts = $raw -split "\r?\n\r?\n", 2
  $body = if ($parts.Count -gt 1) { $parts[1].Trim() } else { "" }
  $json = $null
  try { if ($body) { $json = $body | ConvertFrom-Json } } catch {}
  return [pscustomobject]@{ Ok=($status -ge 200 -and $status -lt 300); Status=$status; Cookie=$setCookie; Body=$body; Json=$json }
}

$env:SKIP_INSTALL_WIZARD = "true"
$env:ADMIN_USER = "admin"
$env:ADMIN_PASSWORD = "StressTestPQC2026!"
$env:SPOKE_ADMIN_PASSWORD = "StressTestPQC2026!"
$env:HA_SYNC_TOKEN = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
$env:SEED_DEMO_SPOKES = "true"

Write-Host "`n=== VardNet v$Version 3-Hub + 2-Spoke + Spoke A/B Live Stress & Failover Suite ==="
& docker compose -f $ComposeFile --profile demo up -d --build | Out-Null
Add-Check "BOOT" "Docker Compose 5-Node Cluster Up" ($LASTEXITCODE -eq 0) "wg-hub, wg-hub-2, wg-hub-3, spoke-berlin, spoke-munich"
Start-Sleep -Seconds 5

foreach ($pair in @(@("wg-hub",8443,"wg-hub","127.0.0.1"),@("wg-hub-2",8443,"wg-hub-2","127.0.0.1"),@("wg-hub-3",8443,"wg-hub-3","127.0.0.1"),@("spoke-berlin",8444,"wg-hub","spoke-berlin"),@("spoke-munich",8444,"wg-hub","spoke-munich"))) {
  $h = Invoke-CtrCurl $pair[2] "GET" "/healthz" $pair[1] $pair[3]
  Add-Check "HEALTH" "$($pair[0]) /healthz" ($h.Ok -and $h.Json.ok -eq $true) "HTTP $($h.Status) v$($h.Json.version)"
}

$extHa = Invoke-CtrCurl "wg-hub" "POST" "/api/ha/sync" 8443 "172.30.0.10" "" "{}"
Add-Check "SECURITY" "External WAN /api/ha/sync blocked (HTTP 403)" ($extHa.Status -eq 403) "HTTP $($extHa.Status)"

$login = Invoke-CtrCurl "wg-hub" "POST" "/api/auth/login" 8443 "127.0.0.1" "" '{"username":"admin","password":"StressTestPQC2026!"}'
Add-Check "AUTH" "Hub #1 Admin Login & Session Cookie" ($login.Ok -and [bool]$login.Cookie) "HTTP $($login.Status)"
$cookie = $login.Cookie

$spokes = Invoke-CtrCurl "wg-hub" "GET" "/api/spokes" 8443 "127.0.0.1" $cookie
$berlin = $spokes.Json | Where-Object { $_.name -match "berlin" } | Select-Object -First 1
$munich = $spokes.Json | Where-Object { $_.name -match "munich" } | Select-Object -First 1
if (-not $berlin) {
  $crB = Invoke-CtrCurl "wg-hub" "POST" "/api/spokes" 8443 "127.0.0.1" $cookie '{"name":"spoke-berlin","lan_subnets":["172.30.10.0/24","fd00:10::/64","2001:db8:10::/64"]}'
  if ($crB.Ok) { $berlin = $crB.Json }
}
if (-not $munich) {
  $crM = Invoke-CtrCurl "wg-hub" "POST" "/api/spokes" 8443 "127.0.0.1" $cookie '{"name":"spoke-munich","lan_subnets":["172.30.20.0/24","fd00:20::/64","2001:db8:20::/64"]}'
  if ($crM.Ok) { $munich = $crM.Json }
}
Add-Check "TOPOLOGY" "Demo Spokes Provisioned on Hub #1" ([bool]($berlin -and $munich)) "berlin=$($berlin.tunnel_ip_v4), munich=$($munich.tunnel_ip_v4)"

$pingV4Ms = "N/A"; $pingV6Ms = "N/A"
if ($berlin -and $munich) {
  foreach ($item in @(@($berlin,"spoke-berlin"),@($munich,"spoke-munich"))) {
    $cfg = Invoke-CtrCurl "wg-hub" "GET" "/api/spokes/$($item[0].id)/config" 8443 "127.0.0.1" $cookie
    $spL = Invoke-CtrCurl "wg-hub" "POST" "/api/auth/login" 8444 $item[1] "" '{"username":"admin","password":"StressTestPQC2026!"}'
    if ($cfg.Ok -and $cfg.Json.wg_conf -and $spL.Cookie) {
      $payload = (@{ wg_conf = $cfg.Json.wg_conf } | ConvertTo-Json -Compress)
      Invoke-CtrCurl "wg-hub" "POST" "/api/config" 8444 $item[1] $spL.Cookie $payload | Out-Null
    }
  }
  Start-Sleep -Seconds 3

  $p4 = (& docker exec spoke-berlin ping -c 2 -W 2 10.100.0.1 2>&1 | Out-String)
  $p4Ok = ($LASTEXITCODE -eq 0)
  if ($p4 -match "time=([\d.]+)\s*ms") { $pingV4Ms = "$($Matches[1]) ms" }
  Add-Check "PING" "Spoke-Berlin -> Hub IPv4 Tunnel (10.100.0.1)" $p4Ok "RTT $pingV4Ms"

  $p6 = (& docker exec spoke-berlin ping -6 -c 2 -W 2 fd10:100::1 2>&1 | Out-String)
  $p6Ok = ($LASTEXITCODE -eq 0)
  if ($p6 -match "time=([\d.]+)\s*ms") { $pingV6Ms = "$($Matches[1]) ms" }
  Add-Check "PING" "Spoke-Berlin -> Hub IPv6 ULA Tunnel (fd10:100::1)" $p6Ok "RTT $pingV6Ms"

  $fwBody = "{`"name`":`"Stress-Drop-SSH`",`"priority`":10,`"action`":`"DROP`",`"protocol`":`"tcp`",`"source`":`"spoke:$($berlin.id)`",`"destination`":`"spoke:$($munich.id)`",`"dport`":`"22`",`"log_drops`":true}"
  $fwAdd = Invoke-CtrCurl "wg-hub" "POST" "/api/firewall/rules" 8443 "127.0.0.1" $cookie $fwBody
  $fwEval = Invoke-CtrCurl "wg-hub" "POST" "/api/firewall/evaluate" 8443 "127.0.0.1" $cookie '{"src_ip":"172.30.10.1","dst_ip":"172.30.20.1","protocol":"tcp","dport":22}'
  Add-Check "FIREWALL" "Live L3/L4 DROP Rule Applied & Verified" ($fwAdd.Ok -and $fwEval.Json.action -eq "DROP") "Rule=$($fwAdd.Json.id) Eval=$($fwEval.Json.action)"
  if ($fwAdd.Json.id) { Invoke-CtrCurl "wg-hub" "DELETE" "/api/firewall/rules/$($fwAdd.Json.id)" 8443 "127.0.0.1" $cookie | Out-Null }
}

$spA = Invoke-CtrCurl "wg-hub" "POST" "/api/spokes" 8443 "127.0.0.1" $cookie '{"name":"stress-ab-a","lan_subnets":["10.99.1.0/24"],"failover_group":"stress-ab","failover_role":"A"}'
$spB = Invoke-CtrCurl "wg-hub" "POST" "/api/spokes" 8443 "127.0.0.1" $cookie '{"name":"stress-ab-b","lan_subnets":["10.99.1.0/24"],"failover_group":"stress-ab","failover_role":"B"}'
$sw = if ($spB.Ok) { Invoke-CtrCurl "wg-hub" "POST" "/api/spoke-failover/stress-ab/switch" 8443 "127.0.0.1" $cookie "{`"spoke_id`":`"$($spB.Json.id)`"}" } else { [pscustomobject]@{ Ok=$false } }
Add-Check "SPOKE-AB" "Spoke A/B Shared-LAN Creation & Live Switch (A -> B)" ($spA.Ok -and $spB.Ok -and $sw.Ok) "Switched stress-ab -> B"
if ($spA.Json.id) { Invoke-CtrCurl "wg-hub" "DELETE" "/api/spokes/$($spA.Json.id)" 8443 "127.0.0.1" $cookie | Out-Null }
if ($spB.Json.id) { Invoke-CtrCurl "wg-hub" "DELETE" "/api/spokes/$($spB.Json.id)" 8443 "127.0.0.1" $cookie | Out-Null }

$reg = Invoke-CtrCurl "wg-hub" "POST" "/api/regression/run" 8443 "127.0.0.1" $cookie "{}"
$regSum = if ($reg.Json) { "$($reg.Json.passed)/$($reg.Json.total) PASS" } else { "ERR" }
Add-Check "REGRESSION" "10-Point Live Production Regression Suite" ($reg.Ok -and $reg.Json.ok -eq $true) $regSum

$swFail = [System.Diagnostics.Stopwatch]::StartNew()
& docker stop wg-hub | Out-Null
$h2Ok = $false
for ($i=0; $i -lt 10; $i++) {
  $h2 = Invoke-CtrCurl "wg-hub-2" "GET" "/healthz" 8443
  if ($h2.Ok -and $h2.Json.active -eq $true) { $h2Ok = $true; break }
  Start-Sleep -Milliseconds 500
}
$swFail.Stop()
$failMs = $swFail.ElapsedMilliseconds
Add-Check "HA-FAILOVER" "Kill Hub #1 -> Hub #2 Active Continuity" $h2Ok "Hub #2 active in ${failMs} ms"

$swRec = [System.Diagnostics.Stopwatch]::StartNew()
& docker start wg-hub | Out-Null
$h1Back = $false
for ($i=0; $i -lt 15; $i++) {
  $h1 = Invoke-CtrCurl "wg-hub" "GET" "/healthz" 8443
  if ($h1.Ok -and $h1.Json.ok -eq $true) { $h1Back = $true; break }
  Start-Sleep -Milliseconds 500
}
$swRec.Stop()
$recMs = $swRec.ElapsedMilliseconds
Add-Check "HA-RECOVERY" "Restart Hub #1 -> Healthy Recovery" $h1Back "Recovered in ${recMs} ms"

if (-not $KeepUp) {
  & docker compose -f $ComposeFile --profile demo stop wg-hub-2 wg-hub-3 spoke-berlin spoke-munich | Out-Null
}

$SwTotal.Stop()
$FinishedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$Passed = ($Checks | Where-Object { $_.Ok }).Count
$Failed = $Checks.Count - $Passed

$md = @(
  "# Vard网 (VardNet) Multi-Node Live Stress & Failover Report",
  "",
  "- **Version:** ``v$Version``",
  "- **Started:** ``$StartedAt``",
  "- **Finished:** ``$FinishedAt`` ($([math]::Round($SwTotal.Elapsed.TotalSeconds,1))s)",
  "- **Result:** **$Passed/$($Checks.Count) PASSED** ($Failed FAILED)",
  "",
  "## Key Measured Timings & Telemetry",
  "- **Hub #1 Kill -> Hub #2 Active Continuity:** ${failMs} ms",
  "- **Hub #1 Restart Recovery:** ${recMs} ms",
  "- **IPv4 Tunnel Ping (Spoke <-> Hub):** $pingV4Ms",
  "- **IPv6 ULA Tunnel Ping (Spoke <-> Hub):** $pingV6Ms",
  "- **Live Regression Invariants:** $regSum",
  "",
  "## Verification Matrix",
  "| # | Phase | Check | Status | Detail |",
  "| :---: | :--- | :--- | :---: | :--- |"
)
for ($idx=0; $idx -lt $Checks.Count; $idx++) {
  $c = $Checks[$idx]
  $st = if ($c.Ok) { "**PASS**" } else { "**FAIL**" }
  $md += "| $($idx+1) | $($c.Phase) | $($c.Name) | $st | $($c.Detail) |"
}
$md -join "`n" | Set-Content -Path $ReportFile -Encoding UTF8
Write-Host "`n=== DONE: $Passed/$($Checks.Count) PASSED ($Failed FAILED) · Report: $ReportFile ===`n"
if ($Failed -gt 0) { exit 1 } else { exit 0 }
