"""2.75.0 침입 확인 명령과 서버 보안 보고서.
명령은 화면에 보여 주기만 한다(포털은 실행하지 않음). 읽기만 하고 결과를 그 서버의 파일 하나에 남긴다 — 지우거나 고치지 않는다."""
from __future__ import annotations

import csv
import html
import io
import time
from typing import Any

WINDOWS = r"""$o="$env:USERPROFILE\Desktop\aiops-check-$(Get-Date -Format yyyyMMdd-HHmm).txt"; if(-not(Test-Path (Split-Path $o))){$o="$env:TEMP\$(Split-Path $o -Leaf)"}; "침입 확인 $env:COMPUTERNAME $(Get-Date)" | Out-File $o -Encoding utf8
# 항목마다 따로 실행하고 2분이 지나면 건너뜀
function S($t,[scriptblock]$b){ Write-Host "· $t"; $j=Start-Job -ScriptBlock { param($c) & ([scriptblock]::Create($c)) 2>&1 | Out-String -Width 240 } -ArgumentList "$b"
  $r=if(Wait-Job $j -Timeout 120){ (Receive-Job $j -EA SilentlyContinue | Out-String).Trim() } else { '시간이 오래 걸려 건너뜀' }; Remove-Job $j -Force -EA 0; "`r`n===== $t`r`n$r" | Out-File $o -Append -Encoding utf8 }
S '지금 접속한 사람' { quser 2>&1 }
S '밖과 연결된 통신(프로그램 포함)' { Get-NetTCPConnection -State Established | ? { $_.RemoteAddress -notmatch '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)' } | % { $p=Get-Process -Id $_.OwningProcess -EA 0; [pscustomobject]@{상대="$($_.RemoteAddress):$($_.RemotePort)"; 내포트=$_.LocalPort; 프로그램=$p.ProcessName; 경로=$p.Path} } | sort 프로그램 | ft -Auto }
S '사용자 폴더·임시 폴더에서 실행 중인 프로그램' { Get-Process | ? { $_.Path -match '\\(Users|Temp|ProgramData|Public|PerfLogs|Recycle)' } | select ProcessName,Id,StartTime,Path | ft -Auto }
S '자동 실행 등록' { Get-CimInstance Win32_StartupCommand | select Name,Command,Location,User | ft -Auto -Wrap }
S 'Microsoft 것이 아닌 예약 작업' { Get-ScheduledTask | ? { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | % { [pscustomobject]@{이름=$_.TaskPath+$_.TaskName; 계정=$_.Principal.UserId; 실행=($_.Actions | % { "$($_.Execute) $($_.Arguments)" }) -join ' / '} } | ft -Auto -Wrap }
S 'Windows 폴더 밖에서 도는 서비스' { Get-CimInstance Win32_Service | ? { $_.PathName -and $_.PathName -notmatch '(?i)^"?[a-z]:\\(windows|program files|programdata\\microsoft\\windows defender)' } | select Name,State,StartName,PathName | ft -Auto -Wrap }
S 'WMI 로 숨긴 자동 실행' { Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ? Name -ne 'SCM Event Log Consumer' | select Name,CommandLineTemplate,ScriptText | fl }
S '계정과 마지막 로그인' { Get-LocalUser | select Name,Enabled,LastLogon,PasswordLastSet | ft -Auto }
S '관리자' { net localgroup ((Get-LocalGroup -SID S-1-5-32-544).Name) }
S '7일 안에 생긴 실행 파일(사용자·임시·ProgramData)' { $since=(Get-Date).AddDays(-7); $end=(Get-Date).AddSeconds(90); $q=New-Object 'Collections.Generic.Stack[string]'; 'C:\ProgramData','C:\Users','C:\Windows\Temp' | % { $q.Push($_) }   # 연결 폴더는 따라가지 않음
  $f=while($q.Count -and (Get-Date) -lt $end){ try { foreach($x in (New-Object IO.DirectoryInfo $q.Pop()).EnumerateFileSystemInfos()){ if($x.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}; if($x -is [IO.DirectoryInfo]){$q.Push($x.FullName)} elseif($x.Extension -in '.exe','.dll','.ps1','.bat','.vbs','.js' -and $x.CreationTime -gt $since){$x} } } catch {} }
  $f | sort CreationTime -Desc | select -First 80 CreationTime,Length,FullName | ft -Auto; if($q.Count){'시간이 다 되어 일부만 찾음'} }
S '백신이 찾은 것' { Get-MpThreatDetection | select InitialDetectionTime,ProcessName,Resources | fl }
S '백신에서 뺀 위치' { Get-MpPreference | select ExclusionPath,ExclusionProcess,ExclusionExtension | fl }
S '로그를 지운 기록' { Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102} -MaxEvents 5 -EA 0 | select TimeCreated,Id | ft; Get-WinEvent -FilterHashtable @{LogName='System';Id=104} -MaxEvents 5 -EA 0 | select TimeCreated,Id | ft }
Write-Host "저장: $o"; notepad $o"""

LINUX = r"""sudo bash <<'AIOPS'
o="/root/aiops-check-$(date +%Y%m%d-%H%M).txt"; umask 077
s() { printf '\n===== %s\n' "$1"; shift; timeout 60 bash -c "$*" 2>&1 | head -200; }
{
s '지금 접속한 사람' 'w'
s '최근 로그인' 'last -Faiw -n 40 2>/dev/null || last -n 40'
s 'SSH 로그인(화면 없이 명령·파일 전송만 한 것 포함)' '{ journalctl -q --no-pager -o short-iso -t sshd -t sshd-session --since "30 days ago" 2>/dev/null || cat /var/log/auth.log /var/log/secure 2>/dev/null; } | grep Accepted | tail -60'
s '밖과 연결된 통신(프로그램 포함)' "ss -tnp state established | grep -vE '(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+:[0-9]+ +users|\[::1\]'"
s '지워진 파일로 도는 프로그램' "ls -l /proc/[0-9]*/exe 2>/dev/null | grep -i deleted"
s '임시 폴더에서 도는 프로그램' "ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E '/(tmp|var/tmp|dev/shm|run/user)/'"
s 'CPU 를 많이 쓰는 프로그램' 'ps -eo user,pid,pcpu,etime,args --sort=-pcpu | head -15'
s '예약 작업' 'cat /etc/crontab; grep -rv "^#" /etc/cron.d /var/spool/cron 2>/dev/null; systemctl list-timers --all --no-pager'
s '30일 안에 바뀐 서비스 파일' 'find /etc/systemd /usr/lib/systemd/system /lib/systemd/system -name "*.service" -mtime -30 -ls 2>/dev/null'
s 'UID 0 계정·로그인되는 계정' 'awk -F: "\$3==0{print \"UID0\",\$1} \$7!~/(nologin|false)\$/{print \"login\",\$1,\$7}" /etc/passwd'
s 'SSH 키가 바뀐 때' 'for h in $(cut -d: -f6 /etc/passwd | sort -u); do ls -l --time-style=long-iso $h/.ssh/authorized_keys* 2>/dev/null; done'
s '7일 안에 바뀐 /etc 파일' 'find /etc -type f -mtime -7 -ls 2>/dev/null | head -80'
s '임시 폴더의 실행 파일' 'find /tmp /var/tmp /dev/shm -type f -perm /111 -ls 2>/dev/null'
s '7일 안에 바뀐 setuid 파일' 'find / -xdev -perm -4000 -type f -mtime -7 -ls 2>/dev/null'
s '모든 프로그램에 끼어드는 설정' 'cat /etc/ld.so.preload 2>/dev/null; grep -rE "LD_PRELOAD" /etc/environment /etc/profile /etc/profile.d 2>/dev/null'
s '패키지에서 바뀐 실행 파일' 'if command -v rpm >/dev/null; then rpm -Va --nomtime 2>/dev/null | grep -E "^..5.* /(usr/)?s?bin/"; else dpkg -V 2>/dev/null | grep -E "/(usr/)?s?bin/"; fi'
} > "$o"; echo "저장: $o"
AIOPS"""

READ = {"windows": ["모르는 이름이 '지금 접속한 사람'이나 '관리자'에 있는가", "사용자·임시 폴더에서 도는 프로그램이 밖과 통신하는가", "공격이 있던 시각에 생긴 예약 작업·서비스·실행 파일이 있는가", "직접 넣지 않은 백신 제외 위치가 있는가"],
        "linux": ["모르는 주소가 '최근 로그인'에 있는가", "지워진 파일이나 임시 폴더로 도는 프로그램이 있는가", "공격이 있던 시각에 바뀐 SSH 키·서비스·예약 작업이 있는가", "패키지에서 바뀐 실행 파일이 있는가"]}

KIND = {"login": "로그인", "logoff": "로그아웃", "account": "계정", "group": "권한", "service": "서비스", "task": "예약 작업", "audit": "감사", "logclear": "로그 삭제", "malware": "악성코드", "defender": "백신", "powershell": "PowerShell", "autoblock": "자동 차단", "posture": "설정", "sudo": "관리자 명령"}
SEV = {"critical": "위험", "error": "높음", "warning": "주의", "info": "정보"}
LEVEL = {"bad": "위험", "warn": "주의", "info": "참고"}
T = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "-"   # noqa: E731


def timeline(d: dict, changes: list[dict]) -> list[list[str]]:
    rows = [(r["ts"], KIND.get(r["kind"], r["kind"]), SEV.get(r["sev"], r["sev"]), r["user"], r["ip"], r["msg"]) for r in [*d["logins"], *d["events"], *(x for x in d["ps"] if x["sev"] != "info")]]
    rows += [(c["ts"], "설정 변경", {"bad": "높음", "good": "좋아짐"}.get(c["sev"], "정보"), "", "", c["what"] + (f": {c['old'] or '없음'} → {c['new'] or '없음'}")) for c in changes if c["ts"] >= d["from"]]
    return [[T(r[0]), *map(str, r[1:])] for r in sorted(rows, key=lambda r: -r[0])]


def to_csv(d: dict, changes: list[dict]) -> str:
    f = io.StringIO()
    w = csv.writer(f)
    safe = lambda v: "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v   # noqa: E731  엑셀이 수식으로 실행하지 않게(계정 이름은 공격자가 정함)
    w.writerow(["시각", "종류", "등급", "계정", "주소", "내용"])
    for r in timeline(d, changes):
        w.writerow([safe(x) for x in r])
    return "\ufeff" + f.getvalue()


def to_html(d: dict, changes: list[dict], by: str) -> str:
    e = lambda v: html.escape(str(v if v is not None else ""))   # noqa: E731
    tb = lambda head, rows, empty="없음": f"<table><thead><tr>{''.join(f'<th>{e(h)}</th>' for h in head)}</tr></thead><tbody>" + ("".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in rows) or f"<tr><td colspan={len(head)}>{e(empty)}</td></tr>") + "</tbody></table>"   # noqa: E731
    took = [a for a in d["attackers"] if a["ok"] and a["ext"] and a["n"] >= 3 and not a["mine"]]
    ext = [s for s in d["sessions"] if s.get("ext") and not s.get("mine")]
    nfail = sum(a["n"] for a in d["attackers"])
    crit = [x for x in [*d["logins"], *d["events"], *d["ps"]] if x["sev"] == "critical" and not x.get("mine")]
    verdict = ("침입 의심 — " + ", ".join(f"{a['ip']} 이(가) {a['n']}번 실패한 뒤 로그인 성공" for a in took[:3])) if took else f"위험 이벤트 {len(crit)}건 — 확인 필요" if crit else f"확인되지 않은 외부 로그인 {len(ext)}건" if ext else "이 기간의 기록에서 침입 흔적을 찾지 못함"
    p = [f"<h1>서버 보안 보고서 — {e(d['host'])}</h1><p class=m>{'Linux' if d['os'] == 'linux' else 'Windows'} · {e(d['ip'] or 'IP 확인 못 함')} · 기간 {T(d['from'])} ~ {T(time.time())} · 만든 사람 {e(by or '-')}</p>",
         f"<p class='v {'bad' if took or crit else ''}'>{e(verdict)}</p>",
         f"<p>로그인 실패 {nfail:,}회(주소 {len(d['attackers'])}곳, 많은 순 100곳까지) · 접속 {len(d['sessions'])}건 · 외부 접속 {len([s for s in d['sessions'] if s.get('ext')])}건 · 계정·설정 변경 {len(d['events'])}건</p>",
         "<h2>고칠 것</h2>", tb(["등급", "내용", "이유"], [(LEVEL[r["level"]], r["title"], r["why"]) for r in d["risks"]], "점검에서 찾은 문제 없음" if d["posture_ts"] else "노출 점검을 받지 않아 설정 문제는 알 수 없음"),
         "<h2>접속 기록</h2>", tb(["들어온 때", "끝난 때", "계정", "주소", "어디", "방식", "등급"], [(T(s["ts"]), T(s["end"]) if s["end"] else "접속 중" if s.get("open") else "기록 없음", s["user"], s["ip"] or "콘솔", " ".join(x for x in (s.get("cc") if s.get("cc") != "LAN" else "내부", s.get("own")) if x), s["msg"], "내 접속" if s.get("mine") else SEV.get(s["sev"], "")) for s in d["sessions"]]),
         "<h2>공격한 주소</h2>", tb(["주소", "어디", "실패", "시도한 계정", "처음", "마지막", "결과"], [(a["ip"], " ".join(x for x in ("내부" if a["cc"] == "LAN" else a["cc"], a["own"]) if x), a["n"], ", ".join(a["users"][:8]), T(a["first"]), T(a["last"]), ("내 접속" if a["mine"] else "로그인 성공") if a["ok"] else "자동 차단" if a["auto"] else "실패만") for a in d["attackers"][:50]]),
         "<h2>설정이 바뀐 기록</h2>", tb(["시각", "항목", "이전", "이후"], [(T(c["ts"]), c["what"], c["old"], c["new"]) for c in changes if c["ts"] >= d["from"]]),
         "<h2>시간순 기록</h2>", tb(["시각", "종류", "등급", "계정", "주소", "내용"], timeline(d, changes)[:400]),
         "<p class=m>에이전트가 보낸 로그로 만들었습니다. 에이전트를 설치하기 전이나 로그가 끊긴 동안의 일은 들어 있지 않습니다. 침입자가 로그를 지웠다면 '흔적 없음'이 안전하다는 뜻은 아닙니다.</p>"]
    return ("<!doctype html><html lang=ko><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>서버 보안 보고서 " + e(d["host"]) + "</title><style>body{font:13px/1.55 'Malgun Gothic',sans-serif;max-width:1050px;margin:24px auto;padding:0 16px;color:#1b2a32}h1{font-size:21px;margin:0}h2{font-size:15px;margin:22px 0 6px}"
            ".m{color:#5b6b75;font-size:12px}.v{font-size:15px;font-weight:700;padding:10px 12px;border-left:4px solid #3d8b40;background:#f3f6f4}.v.bad{border-color:#c92100;background:#fdf0ed}table{border-collapse:collapse;width:100%}th,td{border:1px solid #d5dbdf;padding:4px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere;font-size:12px}th{background:#eef1f3}"
            "thead{display:table-header-group}tr{break-inside:avoid}@media print{body{margin:0;max-width:none}}</style><body>" + "".join(p) + "</body></html>")
