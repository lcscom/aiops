<#
.SYNOPSIS
  VCF AIops — 포털에서 누른 IP 차단을 이 서버의 Windows 방화벽에 적용

  포털에 이 서버의 차단 목록을 물어 두고(바뀌면 즉시 답을 받음) 방화벽 규칙 'AIOps-PortalBlock-*' 에 넣는다. 그 밖의 설정은 바꾸지 않으며, 포털이 명령을 보내 실행하게 할 수는 없다.
  목록은 서버마다 다른 비밀 값으로 서명을 확인한 것만 쓴다(비밀 값은 통신에 싣지 않음).
  내부 대역·이 서버 주소·-Allow 주소는 포털이 보내도 막지 않는다. 지금 원격으로 접속 중인 주소는 포털에서 '그래도 차단'을 고른 때만 막는다.
  포털에 닿지 않으면 마지막 목록을 그대로 쓰고, 기간이 지난 주소는 스스로 푼다.

.EXAMPLE
  .\ip-block.ps1 -Status
  .\ip-block.ps1 -Clear            # 급할 때: 차단을 모두 풀고 멈춤(다시 켜기 -Resume)
  .\ip-block.ps1 -Resume
  .\ip-block.ps1 -Uninstall        # 규칙·작업 모두 제거
#>
[CmdletBinding()]
param(
    [switch]$Install, [switch]$Uninstall, [switch]$Status, [switch]$Run, [switch]$Clear, [switch]$Resume,
    [string]$Server = '', [string]$Id = '', [string]$Key = '', [string]$For = '',
    [string[]]$Allow = @(),
    [string]$Dir = "$env:ProgramData\aiops-ipblock"
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Core') {
    $env:PSModulePath = (@("$env:ProgramFiles\WindowsPowerShell\Modules", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules") + @($env:PSModulePath.Split(';') | Where-Object { $_ -and $_ -notmatch '\\PowerShell(\\7[^\\]*)?\\Modules' }) | Select-Object -Unique) -join ';'
}
$Task = 'AIOps PortalBlock'; $Rule = 'AIOps-PortalBlock-'; $Chunk = 500
$CfgFile = Join-Path $Dir 'config.json'; $ListFile = Join-Path $Dir 'list.txt'; $LogFile = Join-Path $Dir 'ipblock.log'; $BodyFile = Join-Path $Dir 'download.tmp'

function Log($m) {
    if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 5MB) { Move-Item $LogFile "$LogFile.1" -Force }
    Add-Content -Path $LogFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $m" -Encoding UTF8
}
function Get-PublicIp([string]$s) {          # 차단 대상이 될 수 있는 외부 주소 하나면 정규화해 돌려주고, 아니면 ''
    $ip = $null
    if (-not $s -or $s -match '[/,\-\s]' -or -not [Net.IPAddress]::TryParse($s, [ref]$ip)) { return '' }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($ip)) { return '' }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return '' }
    } elseif (($b[0] -band 0xE0) -ne 0x20) { return '' }
    return $ip.ToString()
}
function Epoch { ([datetime]::UtcNow - [datetime]'1970-01-01').TotalSeconds }
function Get-Sig([string]$key, [string]$text) {
    $h = New-Object Security.Cryptography.HMACSHA256 (, [Text.Encoding]::UTF8.GetBytes($key))
    ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '').ToLower()
}
function Read-List([string]$body) {          # 'IP 만료시각 강제여부' 줄 → 목록. 형식이 어긋나면 그 줄만 버림
    foreach ($l in $body.Split("`n")) { if ($l -match '^([0-9a-fA-F:.]{3,45})(/24)? (\d{9,11}) ([01])$') { $net = "$($Matches[2])"; $u = [double]$Matches[3]; $f = $Matches[4] -eq '1'; $i = Get-PublicIp $Matches[1]; if ($i -and (-not $net -or $i -match '^\d+\.\d+\.\d+\.0$')) { [pscustomobject]@{ ip = "$i$net"; until = $u; force = $f } } } }
}
function Test-Cover([string]$block, [string[]]$ips) {      # 막을 것이 그 주소들 중 하나이거나 그 주소가 든 대역인가
    if ($block -notlike '*/24') { return $block -in $ips }
    $p = $block -replace '0/24$', ''; @($ips | Where-Object { $_ -and $_.StartsWith($p) }).Count -gt 0
}
function Get-Plan($list, [double]$now, [string[]]$self, [string[]]$live, [string[]]$allow) {   # 순수 판정 → 막을 것 / 미룬 것
    $on = @(); $skip = @()
    foreach ($x in $list) {
        if ($x.until -le $now) { continue }
        if ((Test-Cover $x.ip $self) -or (Test-Cover $x.ip $allow) -or ((Test-Cover $x.ip $live) -and -not $x.force)) { $skip += $x.ip } else { $on += $x.ip }
    }
    @{ on = @($on | Sort-Object -Unique); skip = @($skip | Sort-Object -Unique) }
}
function Sync-Firewall([string[]]$ips) {
    $ips = @($ips | Where-Object { $_ })
    $want = [Math]::Ceiling($ips.Count / $Chunk)
    for ($i = 0; $i -lt $want; $i++) {
        $part = @($ips[($i * $Chunk)..([Math]::Min($ips.Count, ($i + 1) * $Chunk) - 1)])
        if (-not $part.Count) { continue }                          # 빈 목록이면 '모든 주소'가 되므로 절대 넣지 않음
        if (Get-NetFirewallRule -Name "$Rule$i" -ErrorAction SilentlyContinue) { Set-NetFirewallRule -Name "$Rule$i" -RemoteAddress $part -Enabled True -Action Block }
        else { New-NetFirewallRule -Name "$Rule$i" -DisplayName "AIOps 포털 차단 $($i + 1)" -Group 'AIOps PortalBlock' -Description '포털에서 차단한 IP — ip-block.ps1' -Direction Inbound -Action Block -Profile Any -RemoteAddress $part | Out-Null }
    }
    Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Where-Object { [int]($_.Name -replace '^.*-', '') -ge $want } | Remove-NetFirewallRule
}
function Get-Live {
    $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    @(Get-NetTCPConnection -LocalPort $port -State Established -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -lt (Get-Date).AddMinutes(-2) } | ForEach-Object { Get-PublicIp "$($_.RemoteAddress)" } | Where-Object { $_ } | Select-Object -Unique)
}
function Get-OffProfiles {
    $on = @{}; Get-NetFirewallProfile | ForEach-Object { $on["$($_.Name)"] = "$($_.Enabled)" -eq 'True' }
    @(Get-NetConnectionProfile | ForEach-Object { if ("$($_.NetworkCategory)" -like 'Domain*') { 'Domain' } else { "$($_.NetworkCategory)" } } | Select-Object -Unique | Where-Object { -not $on[$_] })
}
function Get-Remote($cfg, [string]$rev, [int]$count, [string[]]$off, [string[]]$skip, [switch]$Wait) {       # 서명이 맞는 본문만 돌려줌. 실패는 예외
    $n = [guid]::NewGuid().ToString('N'); $o = $off -join ','; $k = @($skip | Select-Object -First 30) -join ','
    $u = "$($cfg.Server)/feed/winblock/$($cfg.Id)?n=$n&r=$rev&c=$count&o=$o&k=$([uri]::EscapeDataString($k))&v=2&s=$(Get-Sig $cfg.Key "$n|$rev|$count|$o|$k|2")$(if ($Wait) { '&w=1' })"
    $err = & "$env:SystemRoot\System32\curl.exe" -fsSk --noproxy '*' --max-time 40 --max-filesize 2000000 $u -o $BodyFile 2>&1
    if ($LASTEXITCODE) { throw "포털에서 목록을 받지 못함: $err" }
    $t = [IO.File]::ReadAllText($BodyFile); $i = $t.IndexOf("`n"); $body = $t.Substring($i + 1)
    if ($i -lt 1 -or $t.Substring(0, $i) -cne "AIOPSBLOCK1 $(Get-Sig $cfg.Key "$n`n$body")") { throw '목록의 서명이 맞지 않아 쓰지 않음' }
    $body
}
function Start-Loop {
    $c = Get-Content $CfgFile -Raw -Encoding UTF8 | ConvertFrom-Json; $body = ''; $rev = '-'; $done = $null; $plan = @{ on = @(); skip = @() }; $bad = ''; $quick = $false
    if (Test-Path $ListFile) { $body = [IO.File]::ReadAllText($ListFile) }
    Log '시작'
    while ($true) {
        try {
            try {
                $new = Get-Remote $c $rev $plan.on.Count @(Get-OffProfiles) $plan.skip -Wait
                $quick = $true; if ($new -cne $body) { $body = $new; [IO.File]::WriteAllText($ListFile, $body) }
                if ($bad) { Log '포털 연결 복구'; $bad = '' }
            } catch { $quick = $false; if ("$($_.Exception.Message)" -ne $bad) { $bad = "$($_.Exception.Message)"; Log "$bad — 마지막 목록을 계속 씀" } }
            $self = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
            $plan = Get-Plan @(Read-List $body) (Epoch) $self @(Get-Live) @($c.Allow)
            $sig = $plan.on -join ','
            $have = @(Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
            if ($sig -cne $done -or $have -ne [Math]::Ceiling($plan.on.Count / $Chunk)) { Sync-Firewall $plan.on; if ($null -ne $done -or $sig) { Log "적용 $($plan.on.Count)개$(if ($plan.skip.Count) { " · 미룸 $($plan.skip -join ', ')" })" }; $done = $sig; $fresh = $true } else { $fresh = $false }
            $r = if ($body -match '^rev ([0-9a-f]{12})\n') { $Matches[1] } else { '-' }
            if ($r -ne $rev -or $fresh) { $rev = $r; continue }            # 적용 결과를 기다리지 않고 바로 알림
        } catch { $done = $null; Log "오류: $($_.Exception.Message)"; Start-Sleep 20 }
        Start-Sleep $(if ($quick) { 1 } else { 10 })
    }
}
if ($Run) { Start-Loop; return }

# ---------------------------------------------------------------- 여기부터 사람이 실행하는 명령
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell 에서 실행하세요.' }
function Stop-Mine { Stop-ScheduledTask $Task -ErrorAction SilentlyContinue; for ($i = 0; $i -lt 20 -and "$((Get-ScheduledTask $Task -ErrorAction SilentlyContinue).State)" -eq 'Running'; $i++) { Start-Sleep -Milliseconds 500 } }

if ($Clear -or $Uninstall) {
    Stop-Mine; if (Get-ScheduledTask $Task -ErrorAction SilentlyContinue) { Disable-ScheduledTask $Task | Out-Null }
    Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($Uninstall) { Unregister-ScheduledTask $Task -Confirm:$false -ErrorAction SilentlyContinue; Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue; Write-Host '제거했습니다(차단 규칙 포함).' }
    else { Write-Host '차단을 모두 풀고 멈췄습니다. 다시 켜기: -Resume' }
    return
}
if ($Resume) { Enable-ScheduledTask $Task | Out-Null; Start-ScheduledTask $Task; Write-Host '다시 켰습니다.'; return }
if ($Install) {
    $name = [Net.Dns]::GetHostName()
    if ($For -and $For.Split('.')[0] -ne $name.Split('.')[0] -and $For.Split('.')[0] -ne $env:COMPUTERNAME) { throw "이 명령은 '$For' 서버용입니다. 지금 서버는 '$name' 입니다." }
    if ($Server -notmatch '^https?://[^/\s?#]+$' -or $Id -notmatch '^[A-Za-z0-9_-]{16,40}$' -or $Key.Length -lt 32) { throw '포털 화면의 설치 명령을 그대로 붙여 넣으세요.' }
    $ok = @(($Allow -join ',').Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { $p = $null; if (-not [Net.IPAddress]::TryParse($_, [ref]$p)) { throw "-Allow 는 IP 주소만 됩니다: $_" }; $p.ToString() })
    Stop-Mine
    New-Item -ItemType Directory -Force $Dir | Out-Null
    & icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $me = Join-Path $Dir 'ip-block.ps1'
    if ($PSCommandPath -ne $me) { Copy-Item $PSCommandPath $me -Force }
    Remove-Item $ListFile, $LogFile -Force -ErrorAction SilentlyContinue
    $cfg = @{ Server = $Server; Id = $Id; Key = $Key; Allow = $ok }
    [IO.File]::WriteAllText($CfgFile, ($cfg | ConvertTo-Json))
    try { Get-Remote $cfg '-' 0 @(Get-OffProfiles) @() | Out-Null }          # 연결·서명 확인 — 안 되면 여기서 멈춤
    catch { if (-not (Get-ScheduledTask $Task -ErrorAction SilentlyContinue)) { Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue }; throw "설치하지 않았습니다 — $($_.Exception.Message)" }
    $act = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$me`" -Run -Dir `"$Dir`""
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Task -Action $act -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask $Task
    for ($i = 0; $i -lt 15 -and -not (Test-Path $ListFile); $i++) { Start-Sleep 2 }
    Write-Host '설치했습니다 — 이제 포털에서 차단을 누르면 몇 초 안에 이 서버의 방화벽에 적용됩니다.' -ForegroundColor Green
}
if ($Install -or $Status) {
    $t = Get-ScheduledTask $Task -ErrorAction SilentlyContinue
    if (-not $t) { Write-Host '설치되어 있지 않습니다.'; return }
    $off = @(Get-OffProfiles); $ips = @(Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Get-NetFirewallAddressFilter | ForEach-Object { $_.RemoteAddress })
    Write-Host "상태: $(if ("$($t.State)" -eq 'Running') { '동작 중' } else { $t.State }) · 막고 있는 주소 $($ips.Count)개"
    if ($off.Count) { Write-Host "★ Windows 방화벽이 꺼져 있어($($off -join ', ')) 차단이 듣지 않습니다. 원격 데스크톱 허용 규칙을 확인한 뒤 켜세요." -ForegroundColor Yellow }
    $ips | Select-Object -First 50 | ForEach-Object { "  $_" }
    if (Test-Path $LogFile) { Write-Host '최근 기록'; Get-Content $LogFile -Tail 6 -Encoding UTF8 }
    return
}
Get-Help $PSCommandPath
