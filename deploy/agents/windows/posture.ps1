<#
.SYNOPSIS
  VCF AIops — Windows 노출 점검(읽기만). 방화벽·원격 데스크톱·계정·백신·업데이트 상태를 읽어 Application 로그(원본 'AIOps Posture', 1002)에 JSON 으로 남긴다.
  에이전트(Fluent Bit)가 이 로그를 AIOps 로 보낸다. 설정은 바꾸지 않고, 비밀번호·파일 내용은 읽지 않는다.
.EXAMPLE
  .\posture.ps1 -Register     # 1시간마다 실행하도록 등록(설치 스크립트가 호출)
  .\posture.ps1 -Show         # 지금 상태를 화면에 표시
  .\posture.ps1 -Unregister
#>
param([switch]$Register, [switch]$Unregister, [switch]$Show)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Core') {      # PowerShell 7 에서 부르면 7 용 모듈 경로가 섞여 Expand-Archive·Get-FileHash 등이 깨짐
    $env:PSModulePath = (@("$env:ProgramFiles\WindowsPowerShell\Modules", "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules") + @($env:PSModulePath.Split(';') | Where-Object { $_ -and $_ -notmatch '\\PowerShell(\\7[^\\]*)?\\Modules' }) | Select-Object -Unique) -join ';'
}
$Task = 'AIOps Posture'; $Src = 'AIOps Posture'
if ($Unregister) { Unregister-ScheduledTask $Task -Confirm:$false -ErrorAction SilentlyContinue; return }
if ($Register) {
    if (-not [Diagnostics.EventLog]::SourceExists($Src)) { New-EventLog -LogName Application -Source $Src }
    $act = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    $tr = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(60) -RepetitionInterval (New-TimeSpan -Hours 1)
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $Task -Action $act -Trigger $tr -Settings $set -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask $Task; return
}
$err = @{}
function Try-Get([string]$name, [scriptblock]$b, $default = $null) { try { & $b } catch { $err[$name] = "$($_.Exception.Message)".Split("`n")[0]; $default } }
function Day($d) { if ($d) { ([datetime]$d).ToString('yyyy-MM-dd') } else { '' } }
function Test-PublicV4([string]$a) {
    $b = @($a.Split('.') | ForEach-Object { [int]$_ })
    -not ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}
function Test-Port([string]$spec, [int]$port) {        # '80,443,5000-5010' · '*' · '' 에 포트가 들어가는가
    if (-not $spec -or $spec -eq '*') { return $true }
    foreach ($p in $spec.Split(',')) {
        $p = $p.Trim()
        if ($p -match '^(\d+)-(\d+)$') { if ($port -ge [int]$Matches[1] -and $port -le [int]$Matches[2]) { return $true } }
        elseif ($p -match '^\d+$') { if ($port -eq [int]$p) { return $true } }
        elseif ($p -like 'RPC*' -and $port -ge 49152) { return $true }
    }
    $false
}
function Test-Rule($r, [string]$proto, [int]$port, [string]$exe, [int]$prof, [string]$alias) {      # 규칙이 이 포트로 오는 '아무 주소' 접속에 걸리는가
    if (-not ($r.Profiles -band $prof)) { return $false }
    if ($r.Protocol -ne 256 -and $r.Protocol -ne $(if ($proto -eq 'TCP') { 6 } else { 17 })) { return $false }
    if ($r.RemoteAddresses -and $r.RemoteAddresses -ne '*') { return $false }
    if ($r.LocalAddresses -and $r.LocalAddresses -ne '*') { return $false }
    if ($r.Interfaces -and $alias -notin @($r.Interfaces)) { return $false }
    if ($r.Protocol -ne 256 -and -not (Test-Port "$($r.LocalPorts)" $port)) { return $false }
    if ($r.ApplicationName -and $exe -and ([Environment]::ExpandEnvironmentVariables($r.ApplicationName)) -ne $exe) { return $false }      # 실행 파일을 모르면 걸리는 것으로 봄
    $true
}

$o = [ordered]@{ v = 1 }
$o.os = Try-Get 'os' { $w = Get-CimInstance Win32_OperatingSystem; @{ name = $w.Caption; build = $w.BuildNumber; sku = $w.OperatingSystemSKU; boot = Day $w.LastBootUpTime } }
$o.patch = Try-Get 'patch' { Day ((Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn) } ''
$o.reboot = [bool](Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
# 네트워크·방화벽
$cat = @{}; Try-Get 'net' { Get-NetConnectionProfile | ForEach-Object { $cat[$_.InterfaceAlias] = if ("$($_.NetworkCategory)" -like 'Domain*') { 'Domain' } else { "$($_.NetworkCategory)" } } } | Out-Null
$o.nics = @(Try-Get 'ip' { Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { @{ alias = $_.InterfaceAlias; ip = $_.IPAddress; pub = (Test-PublicV4 $_.IPAddress); profile = $(if ($cat[$_.InterfaceAlias]) { $cat[$_.InterfaceAlias] } else { 'Public' }) } } } @())
$o.fw = @{}; $def = @{}
Try-Get 'fw' { Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { $o.fw["$($_.Name)"] = ("$($_.Enabled)" -eq 'True'); $def["$($_.Name)"] = "$($_.DefaultInboundAction)" } } | Out-Null
# 원격 데스크톱
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$o.rdp = Try-Get 'rdp' { @{ on = ((Get-ItemProperty $ts).fDenyTSConnections -eq 0); port = [int](Get-ItemProperty "$ts\WinStations\RDP-Tcp").PortNumber
        nla = [bool](Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'").UserAuthenticationRequired } }
# 열린 포트와, 공인 IP 쪽에서 방화벽 규칙상 닿을 수 있는 포트
$proc = @{}; Try-Get 'proc' { Get-CimInstance Win32_Process | ForEach-Object { $proc[[int]$_.ProcessId] = @($_.Name, $_.ExecutablePath) } } | Out-Null
$listen = @(Try-Get 'listen' {
        @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' } | ForEach-Object { [pscustomobject]@{ proto = 'TCP'; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess; addr = $_.LocalAddress } }) | Sort-Object port -Unique } @())
$o.listen = @($listen | Where-Object { $_.port -lt 49152 -or ($o.rdp -and $_.port -eq $o.rdp.port) } | Select-Object -First 60 | ForEach-Object { @{ port = $_.port; app = "$($proc[$_.pid][0])" } })
$o.reach = @()
$pubs = @($o.nics | Where-Object { $_.pub })
if ($pubs.Count) {
    $o.reach = @(Try-Get 'reach' {
            $rules = @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object { $_.Enabled -and $_.Direction -eq 1 }); $bit = @{ Domain = 1; Private = 2; Public = 4 }
            foreach ($n in $pubs) {
                foreach ($l in $listen) {
                    if ($l.addr -notin '0.0.0.0', '::', $n.ip) { continue }
                    if ($o.fw[$n.profile]) {
                        $exe = if ($l.pid -eq 4) { 'System' } else { "$($proc[$l.pid][1])" }
                        if (@($rules | Where-Object { $_.Action -eq 0 -and (Test-Rule $_ $l.proto $l.port $exe $bit[$n.profile] $n.alias) }).Count) { continue }
                        if ($def[$n.profile] -ne 'Allow' -and -not @($rules | Where-Object { $_.Action -eq 1 -and (Test-Rule $_ $l.proto $l.port $exe $bit[$n.profile] $n.alias) }).Count) { continue }
                    }
                    @{ port = $l.port; app = "$($proc[$l.pid][0])"; nic = $n.alias }
                }
            } } @() | Select-Object -First 40)
}
# 계정
$adm = @{}; $sid = @(Try-Get 'admins' { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.SID)"; $adm["$($_.SID)"] = "$($_.Name)" } } @())
$o.admins = @($adm.Values | Sort-Object)
$o.users = @(Try-Get 'users' { Get-LocalUser | Where-Object Enabled | Select-Object -First 40 | ForEach-Object { @{ name = $_.Name; admin = $adm.ContainsKey("$($_.SID)"); guest = ("$($_.SID)" -like '*-501'); last = Day $_.LastLogon; pw = Day $_.PasswordLastSet } } } @())
# 백신·프로토콜·감사
$o.av = Try-Get 'defender' { $m = Get-MpComputerStatus; $p = Get-MpPreference; @{ mode = "$($m.AMRunningMode)"; rt = [bool]$m.RealTimeProtectionEnabled; sig = Day $m.AntivirusSignatureLastUpdated; excl = @(@($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) | Where-Object { $_ } | Select-Object -First 20) } }
$o.smb1 = [bool](Try-Get 'smb1' { (Get-SmbServerConfiguration).EnableSMB1Protocol } $false)
$o.audit = Try-Get 'audit' { $a = (auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r 2>$null | Where-Object { $_ -match '0CCE9215' }) -join ''; [bool]($a -match 'Failure|실패') }
# 직접 만든 예약 작업(Windows 기본 제외)
$o.tasks = @(Try-Get 'tasks' { Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and "$($_.State)" -ne 'Disabled' } | Select-Object -First 40 | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" } } @())
$ab = Get-ScheduledTask 'AIOps AutoBlock' -ErrorAction SilentlyContinue
$o.autoblock = if (-not $ab) { 'none' } elseif (Test-Path "$env:ProgramData\aiops-autoblock\trial.txt") { 'trial' } elseif ("$($ab.State)" -eq 'Running') { 'on' } else { 'off' }
$o.err = $err
$j = $o | ConvertTo-Json -Depth 5 -Compress
if ($Show) { $o | ConvertTo-Json -Depth 5; return }
if ($j.Length -gt 28000) { $o.tasks = @(); $o.listen = @(); $j = $o | ConvertTo-Json -Depth 5 -Compress }
Write-EventLog -LogName Application -Source $Src -EventId 1002 -EntryType Information -Message $j
