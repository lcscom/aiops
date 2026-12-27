<#
.SYNOPSIS
  VCF AIops — Windows 로그인 실패 IP 자동 차단 (이 서버의 Windows 방화벽만 사용, 외부 전송 없음)

  5초마다 보안 로그(4625)와 원격 데스크톱 로그(140)를 읽어, 정해진 횟수 이상 실패한 외부 IP 를 방화벽 규칙 'AIOps AutoBlock' 에 넣는다.
  접속 위치는 제한하지 않는다. 로그인에 성공하면 그 주소의 실패 횟수는 0 으로. -User 를 주면 그 계정의 성공만 인정한다.
  본인 주소(최근 30일 안에 성공)도 똑같이 -Max 회에서 막되, 스스로 풀리도록 -KnownMinutes(기본 15)분만 막는다. 그 밖의 주소는 -Days 일.
  내부 대역·이 서버 주소·-Allow 주소는 차단하지 않음(복구 경로).
  같은 /24 에서 3개 이상 차단되면 그 /24 를 통째로 차단(본인 주소가 있는 대역 제외).

.EXAMPLE
  .\rdp-autoblock.ps1 -Install                      # 3회 실패 → 7일 차단
  .\rdp-autoblock.ps1 -Install -User kim                 # kim 계정의 성공만 본인으로 인정
  .\rdp-autoblock.ps1 -Install -Max 3 -Days 30 -KnownMinutes 30 -Allow 203.0.113.5
  .\rdp-autoblock.ps1 -Keep                         # 새 창 접속을 확인한 뒤 확정(안 하면 10분 뒤 차단이 저절로 풀림)
  .\rdp-autoblock.ps1 -Status
  .\rdp-autoblock.ps1 -Unblock 203.0.113.5          # 풀고 24시간 동안 실패 기록 초기화
  .\rdp-autoblock.ps1 -Uninstall                    # 규칙·작업 모두 제거
#>
[CmdletBinding()]
param(
    [switch]$Install, [switch]$Uninstall, [switch]$Status, [switch]$Run, [switch]$Keep,
    [string]$Unblock = '',
    [ValidateRange(2, 100)][int]$Max = 3,
    [ValidateRange(1, 168)][int]$WindowHours = 24,
    [ValidateRange(1, 365)][int]$Days = 7,
    [ValidateRange(1, 1440)][int]$KnownMinutes = 15,
    [string[]]$User = @(),
    [string[]]$Allow = @(),
    [switch]$NoSubnet,
    [string]$Dir = "$env:ProgramData\aiops-autoblock"
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Core') {      # PowerShell 7 에서 부르면 7 용 모듈 경로가 섞여 Expand-Archive·Get-FileHash 등이 깨짐
    $env:PSModulePath = (@("$env:ProgramFiles\WindowsPowerShell\Modules", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules") + @($env:PSModulePath.Split(';') | Where-Object { $_ -and $_ -notmatch '\\PowerShell(\\7[^\\]*)?\\Modules' }) | Select-Object -Unique) -join ';'
}
$Task = 'AIOps AutoBlock'; $Rule = 'AIOps-AutoBlock-'; $Src = 'AIOps AutoBlock'; $Chunk = 500
$LsmLog = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
$RdpLog = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'
$CfgFile = Join-Path $Dir 'config.json'; $StateFile = Join-Path $Dir 'state.json'; $CmdDir = Join-Path $Dir 'cmd'; $TrialFile = Join-Path $Dir 'trial.txt'; $LogFile = Join-Path $Dir 'autoblock.log'

function Log($m) {
    if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 5MB) { Move-Item $LogFile "$LogFile.1" -Force }
    Add-Content -Path $LogFile -Value "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $m" -Encoding UTF8
}
function Get-PublicIp([string]$s) {          # 차단 대상이 될 수 있는 외부 주소면 정규화해 돌려주고, 아니면 ''
    $ip = $null
    if (-not $s -or -not [Net.IPAddress]::TryParse($s.Trim(), [ref]$ip)) { return '' }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($ip)) { return '' }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return '' }
    } elseif (($b[0] -band 0xE0) -ne 0x20) { return '' }          # IPv6 는 2000::/3 만
    return $ip.ToString()
}
function Get-Net24([string]$ip) { if ($ip -match '^(\d+\.\d+\.\d+)\.\d+$') { "$($Matches[1]).0/24" } else { '' } }
function New-State { @{ fail = @{}; rdp = @{}; known = @{}; blocked = @{}; secId = [long]0; rdpId = [long]0 } }
function Read-State {
    $s = New-State
    if (-not (Test-Path $StateFile)) { return $s }
    try {
        $j = Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($k in 'known', 'blocked') { foreach ($p in $j.$k.PSObject.Properties) { $s[$k][$p.Name] = [double]$p.Value } }
        foreach ($k in 'fail', 'rdp') { foreach ($p in $j.$k.PSObject.Properties) { $s[$k][$p.Name] = [double[]]@($p.Value) } }
        $s.secId = [long]$j.secId; $s.rdpId = [long]$j.rdpId
    } catch { Log "상태 파일을 읽지 못해 새로 시작: $($_.Exception.Message)"; $s = New-State }
    $s
}
function Save-State($s) {
    $t = "$StateFile.tmp"
    [IO.File]::WriteAllText($t, ($s | ConvertTo-Json -Depth 5 -Compress)); Move-Item $t $StateFile -Force
}
function Epoch([datetime]$d) { ($d.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds }

function Add-Fail($s, [string]$kind, [string]$ip, [double]$t) { if (-not $s[$kind].ContainsKey($ip)) { $s[$kind][$ip] = [double[]]@() }; $s[$kind][$ip] = [double[]](@($s[$kind][$ip]) + $t | Select-Object -Last 200) }

function Update-Blocks($s, $cfg, [double]$now, [string[]]$self, [string[]]$live = @()) {   # 순수 판정 — 새로 차단할 것을 돌려줌(받는 쪽은 @( ) 로 감쌈)
    $cut = $now - $cfg.WindowHours * 3600
    foreach ($k in 'fail', 'rdp') { foreach ($ip in @($s[$k].Keys)) { $v = [double[]]@($s[$k][$ip] | Where-Object { $_ -gt $cut }); if ($v.Count) { $s[$k][$ip] = $v } else { $s[$k].Remove($ip) } } }
    foreach ($ip in @($s.known.Keys)) { if ($s.known[$ip] -lt $now - 30 * 86400) { $s.known.Remove($ip) } }
    foreach ($ip in @($s.blocked.Keys)) { if ($s.blocked[$ip] -lt $now) { $s.blocked.Remove($ip); Log "차단 만료 $ip" } }
    $new = @()
    foreach ($ip in @(@($s.fail.Keys) + @($s.rdp.Keys) | Select-Object -Unique)) {
        if ($s.blocked.ContainsKey($ip) -or $ip -in $cfg.Allow -or $ip -in $self) { continue }
        $since = [double]$s.known[$ip]                               # 마지막 성공 뒤의 실패만 센다(로그를 읽는 순서와 무관)
        if ($since -and $ip -in $live) { $s.fail.Remove($ip); $s.rdp.Remove($ip); continue }      # 본인이 지금 작업 중 — 접속을 끊지 않음
        $n = [Math]::Max(@($s.fail[$ip] | Where-Object { $_ -gt $since }).Count, @($s.rdp[$ip] | Where-Object { $_ -gt $since }).Count)     # 같은 실패가 두 로그에 남으므로 합치지 않고 큰 쪽
        if ($n -ge $cfg.Max) {
            $sec = if ($since) { $cfg.KnownMinutes * 60 } else { $cfg.Days * 86400 }
            $s.blocked[$ip] = $now + $sec; $s.fail.Remove($ip); $s.rdp.Remove($ip)      # 풀린 뒤에는 0 부터 다시
            $new += [pscustomobject]@{ ip = $ip; n = $n; sec = $sec }
        }
    }
    if ($cfg.Subnet) {
        $mine = @(@($s.known.Keys) + @($cfg.Allow) + @($self) | ForEach-Object { Get-Net24 $_ })
        foreach ($g in @($s.blocked.Keys | Where-Object { $_ -notlike '*/*' -and -not $s.known.ContainsKey($_) } | Group-Object { Get-Net24 $_ } | Where-Object { $_.Name -and $_.Count -ge 3 })) {
            if ($g.Name -in $mine -or $s.blocked.ContainsKey($g.Name)) { continue }
            $s.blocked[$g.Name] = $now + $cfg.Days * 86400; $new += [pscustomobject]@{ ip = $g.Name; n = $g.Count; sec = $cfg.Days * 86400 }
        }
    }
    $new
}
function Sync-Firewall($s) {
    $ips = @($s.blocked.Keys | Sort-Object)
    $want = [Math]::Ceiling($ips.Count / $Chunk)
    for ($i = 0; $i -lt $want; $i++) {
        $part = @($ips[($i * $Chunk)..([Math]::Min($ips.Count, ($i + 1) * $Chunk) - 1)])
        if (-not $part.Count) { continue }                          # 빈 목록이면 '모든 주소'가 되므로 절대 넣지 않음
        if (Get-NetFirewallRule -Name "$Rule$i" -ErrorAction SilentlyContinue) { Set-NetFirewallRule -Name "$Rule$i" -RemoteAddress $part }
        else { New-NetFirewallRule -Name "$Rule$i" -DisplayName "AIOps AutoBlock $($i + 1)" -Group 'AIOps AutoBlock' -Description '로그인 실패 IP 자동 차단 — rdp-autoblock.ps1' -Direction Inbound -Action Block -Profile Any -RemoteAddress $part | Out-Null }
    }
    Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Where-Object { [int]($_.Name -replace '^.*-', '') -ge $want } | Remove-NetFirewallRule
}
function Read-Events([string]$log, [string]$xpath) { try { @(Get-WinEvent -LogName $log -FilterXPath $xpath -ErrorAction Stop) } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.CategoryInfo.Category -eq 'ObjectNotFound') { @() } else { throw } } }
function Test-Mine($cfg, [string]$name) { -not $cfg.User.Count -or ($name.Split('\')[-1]) -in $cfg.User }
function Read-Logs($s, $cfg) {
    $ms = [long]$cfg.WindowHours * 3600000
    if (-not $s.secId) {                                            # 처음: 본인 주소(30일 안의 원격 데스크톱 로그인)와 지난 실패부터
        foreach ($e in Read-Events 'Security' "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='3']]") { $ip = Get-PublicIp "$($e.Properties[18].Value)"; if ($ip -and (Test-Mine $cfg "$($e.Properties[5].Value)")) { $s.known[$ip] = [Math]::Max([double]$s.known[$ip], (Epoch $e.TimeCreated)) } }
        foreach ($e in Read-Events $LsmLog "*[System[(EventID=21 or EventID=25) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]") { $ip = Get-PublicIp "$($e.Properties[2].Value)"; if ($ip -and (Test-Mine $cfg "$($e.Properties[0].Value)")) { $s.known[$ip] = [Math]::Max([double]$s.known[$ip], (Epoch $e.TimeCreated)) } }
        $q = "*[System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    } else { $q = "*[System[(EventID=4625 or EventID=4624) and EventRecordID > $($s.secId)]]" }
    $last = $s.secId
    foreach ($e in Read-Events 'Security' $q) {
        if ($e.RecordId -gt $last) { $last = $e.RecordId }
        if ($e.Id -eq 4625) { $ip = Get-PublicIp "$($e.Properties[19].Value)"; if ($ip) { Add-Fail $s 'fail' $ip (Epoch $e.TimeCreated) } }
        elseif ("$($e.Properties[8].Value)" -in '3', '7', '10') { $ip = Get-PublicIp "$($e.Properties[18].Value)"; if ($ip -and (Test-Mine $cfg "$($e.Properties[5].Value)")) { $s.known[$ip] = [Math]::Max([double]$s.known[$ip], (Epoch $e.TimeCreated)) } }
    }
    if (-not $last) { $x = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue; if ($x) { $last = $x.RecordId } }
    $s.secId = $last
    $q = if ($s.rdpId) { "*[System[EventID=140 and EventRecordID > $($s.rdpId)]]" } else { "*[System[EventID=140 and TimeCreated[timediff(@SystemTime) <= $ms]]]" }
    foreach ($e in Read-Events $RdpLog $q) { if ($e.RecordId -gt $s.rdpId) { $s.rdpId = $e.RecordId }; $ip = Get-PublicIp "$($e.Properties[0].Value)"; if ($ip) { Add-Fail $s 'rdp' $ip (Epoch $e.TimeCreated) } }
}
function Get-LiveClients {                                          # 지금 2분 넘게 붙어 있는 원격 데스크톱 상대 = 작업 중인 사람. 봇은 로그인 화면에서 곧 끊긴다
    $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    @(Get-NetTCPConnection -LocalPort $port -State Established -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -lt (Get-Date).AddMinutes(-2) } | ForEach-Object { Get-PublicIp "$($_.RemoteAddress)" } | Where-Object { $_ } | Select-Object -Unique)
}
function Read-Config { $c = Get-Content $CfgFile -Raw -Encoding UTF8 | ConvertFrom-Json; @{ Max = [int]$c.Max; WindowHours = [int]$c.WindowHours; Days = [int]$c.Days; KnownMinutes = [int]$c.KnownMinutes; User = @($c.User | Where-Object { $_ }); Allow = @($c.Allow | Where-Object { $_ }); Subnet = [bool]$c.Subnet } }
function Get-OffProfiles {                                          # 지금 연결된 네트워크의 방화벽이 꺼져 있으면 차단 규칙이 듣지 않음
    $on = @{}; Get-NetFirewallProfile | ForEach-Object { $on["$($_.Name)"] = "$($_.Enabled)" -eq 'True' }
    @(Get-NetConnectionProfile | ForEach-Object { if ("$($_.NetworkCategory)" -like 'Domain*') { 'Domain' } else { "$($_.NetworkCategory)" } } | Select-Object -Unique | Where-Object { -not $on[$_] })
}

function Start-Loop {
    $cfg = Read-Config; $s = Read-State; $dirty = $true; $saved = Get-Date
    Log "시작 — $($cfg.Max)회 실패(최근 $($cfg.WindowHours)시간) → $($cfg.Days)일 차단"
    while ($true) {
        try {
            foreach ($f in @(Get-ChildItem $CmdDir -Filter '*.unblock' -ErrorAction SilentlyContinue)) {
                $ip = (Get-Content $f.FullName -Raw).Trim(); Remove-Item $f.FullName -Force
                foreach ($k in @($ip, (Get-Net24 $ip))) { if ($k) { $s.blocked.Remove($k) } }
                $s.fail.Remove($ip); $s.rdp.Remove($ip); $dirty = $true; Log "직접 해제 $ip"
            }
            if ((Test-Path $TrialFile) -and (Epoch (Get-Date)) -gt [double](Get-Content $TrialFile -Raw)) {
                Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                Remove-Item $TrialFile -Force; Log '시험 기간 안에 -Keep 이 없어 차단을 모두 풀고 멈춤'; Disable-ScheduledTask $Task | Out-Null; return
            }
            Read-Logs $s $cfg
            $before = $s.blocked.Count
            $self = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" })
            $live = @(Get-LiveClients)
            $new = @(Update-Blocks $s $cfg (Epoch (Get-Date)) $self $live)
            if ($dirty -or $new.Count -or $s.blocked.Count -ne $before) { Sync-Firewall $s; Save-State $s; $saved = Get-Date; $dirty = $false }
            elseif (((Get-Date) - $saved).TotalSeconds -gt 60) { Save-State $s; $saved = Get-Date }
            foreach ($b in $new) {
                Log "차단 $($b.ip) — $($b.n)회, $([Math]::Round($b.sec / 60))분"
                try { Write-EventLog -LogName Application -Source $Src -EventId 1001 -EntryType Information -Message "AUTOBLOCK ip=$($b.ip) count=$($b.n) days=$([Math]::Ceiling($b.sec / 86400)) minutes=$([Math]::Round($b.sec / 60))" } catch { }
            }
        } catch { Log "오류: $($_.Exception.Message)"; $dirty = $true; Start-Sleep 25 }
        Start-Sleep 5
    }
}
if ($Run) { Start-Loop; return }

# ---------------------------------------------------------------- 여기부터 사람이 실행하는 명령
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell 에서 실행하세요.' }

if ($Unblock) {
    $ip = $null; if (-not [Net.IPAddress]::TryParse($Unblock, [ref]$ip)) { throw 'IP 주소가 아닙니다.' }
    New-Item -ItemType Directory -Force $CmdDir | Out-Null; Set-Content (Join-Path $CmdDir "$([guid]::NewGuid().ToString('N')).unblock") $ip.ToString()
    Write-Host "$ip 해제 요청 — 10초 안에 적용됩니다."; return
}
if ($Keep) {
    if (-not (Get-ScheduledTask $Task -ErrorAction SilentlyContinue)) { throw '설치되어 있지 않습니다.' }
    Remove-Item $TrialFile -Force -ErrorAction SilentlyContinue; Enable-ScheduledTask $Task | Out-Null; Start-ScheduledTask $Task
    Write-Host '확정했습니다 — 자동 차단을 계속합니다.'; return
}
if ($Uninstall) {
    Stop-ScheduledTask $Task -ErrorAction SilentlyContinue; Unregister-ScheduledTask $Task -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue; Write-Host '자동 차단을 제거했습니다(차단 규칙 포함).'; return
}
if ($Install) {
    $off = @(Get-OffProfiles)
    if ($off.Count) { throw "Windows 방화벽이 꺼져 있어($($off -join ', ')) 차단이 듣지 않습니다. 원격 데스크톱 허용 규칙을 확인한 뒤 방화벽을 먼저 켜세요." }
    if (((auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r 2>$null | Out-String) -split "`n" | Where-Object { $_ -match '0CCE9215' }) -notmatch 'Failure|실패') { Write-Warning '로그온 실패 감사가 꺼져 있을 수 있습니다. 실패가 기록되지 않으면 원격 데스크톱 로그만으로 판단합니다.' }
    $ok = @(($Allow -join ',').Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { $p = $null; if (-not [Net.IPAddress]::TryParse($_, [ref]$p)) { throw "-Allow 는 IP 주소만 됩니다: $_" }; $p.ToString() })
    $who = @(($User -join ',').Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($u in $who) { if (-not (Get-LocalUser $u -ErrorAction SilentlyContinue)) { Write-Warning "이 서버의 로컬 계정이 아닙니다: $u (도메인 계정이면 무시)" } }
    Stop-ScheduledTask $Task -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Name "$Rule*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item $StateFile -Force -ErrorAction SilentlyContinue        # 다시 설치하면 본인 주소부터 새로 판정
    New-Item -ItemType Directory -Force $Dir, $CmdDir | Out-Null
    & icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null      # SYSTEM 이 실행할 파일 — 관리자만 수정
    $me = Join-Path $Dir 'rdp-autoblock.ps1'
    if ($PSCommandPath -ne $me) { Copy-Item $PSCommandPath $me -Force }
    [IO.File]::WriteAllText($CfgFile, (@{ Max = $Max; WindowHours = $WindowHours; Days = $Days; KnownMinutes = $KnownMinutes; User = $who; Allow = $ok; Subnet = -not $NoSubnet } | ConvertTo-Json))
    [IO.File]::WriteAllText($TrialFile, [string][long](Epoch (Get-Date).AddMinutes(12)))
    if (-not [Diagnostics.EventLog]::SourceExists($Src)) { New-EventLog -LogName Application -Source $Src }
    $act = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$me`" -Run -Dir `"$Dir`""
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Task -Action $act -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask $Task
    Write-Host "설치했습니다 — $Max 회 실패 → $Days 일 차단(로그인한 적 있는 주소는 $KnownMinutes 분). 지난 $WindowHours 시간 기록을 먼저 처리합니다(최대 2분)."
    for ($i = 0; $i -lt 24 -and -not ((Test-Path $StateFile) -and (Get-Item $StateFile).LastWriteTime -gt (Get-Date).AddSeconds(-5 * ($i + 1))); $i++) { Start-Sleep 5 }
}
if ($Install -or $Status) {
    $t = Get-ScheduledTask $Task -ErrorAction SilentlyContinue
    if (-not $t) { Write-Host '설치되어 있지 않습니다.'; return }
    $s = Read-State; $z = [datetime]'1970-01-01'
    $off = @(Get-OffProfiles)
    Write-Host "`n상태: $(if ($t.State -eq 'Running') { '동작 중' } else { $t.State }) · 차단 $($s.blocked.Count)개$(if ($off.Count) { " · 경고: 방화벽 꺼짐($($off -join ', ')) — 차단이 듣지 않음" })"
    Write-Host "최근 30일 안에 로그인에 성공한 주소(틀리면 $((Read-Config).KnownMinutes)분만 차단): $(if ($s.known.Count) { @($s.known.Keys) -join ', ' } else { '없음' })"
    $s.blocked.GetEnumerator() | Sort-Object Name | ForEach-Object { [pscustomobject]@{ IP = $_.Name; '해제 예정' = $z.AddSeconds($_.Value).ToLocalTime().ToString('MM-dd HH:mm') } } | Format-Table -AutoSize
    if (Test-Path $TrialFile) { Write-Host '★ 시험 중: 새 원격 창으로 접속되는지 확인한 뒤 -Keep 을 실행하세요. 10분쯤 안에 하지 않으면 차단이 모두 풀립니다.' -ForegroundColor Yellow }
    if (Test-Path $LogFile) { Write-Host '최근 기록'; Get-Content $LogFile -Tail 8 -Encoding UTF8 }
    return
}
Get-Help $PSCommandPath
