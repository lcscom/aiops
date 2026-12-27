"""2.71.0 Windows 노출 점검 — 에이전트가 1시간마다 읽어 보낸 설정(posture.ps1)을 판정. 고치는 명령은 보여 주기만 하고 실행하지 않는다."""
from __future__ import annotations

import re
import time
from datetime import date
from typing import Any

# 인터넷에 열려 있으면 안 되는 포트
RISKY = {21: "FTP", 23: "Telnet", 135: "원격 호출(RPC)", 139: "파일 공유(NetBIOS)", 445: "파일 공유(SMB)", 1433: "SQL Server", 1521: "Oracle", 2375: "Docker", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC",
         5985: "원격 관리(WinRM)", 5986: "원격 관리(WinRM)", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
LV = {"bad": 0, "warn": 1, "info": 2}
Q = lambda s: "'" + re.sub(r"['\u2018-\u201b]", lambda m: m.group(0) * 2, re.sub(r"[\x00-\x1f]", "", str(s))) + "'"   # noqa: E731  PowerShell 작은따옴표 문자열


def _days(d: Any) -> int | None:
    try:
        return (date.today() - date.fromisoformat(str(d))).days
    except ValueError:
        return None


def _l(p: dict, k: str) -> list:
    v = p.get(k)
    return v if isinstance(v, list) else [] if v in (None, "") else [v]


def _d(p: dict, k: str) -> dict:
    v = p.get(k)
    return v if isinstance(v, dict) else {}


def clean(p: dict) -> dict[str, Any]:
    """받은 값의 형태만 맞춤(5.1 의 ConvertTo-Json 은 1개짜리 목록을 값으로 줄 수 있음)"""
    dl = lambda k: [x for x in _l(p, k) if isinstance(x, dict)][:60]   # noqa: E731
    port = lambda x: int(x) if str(x).isdigit() and 0 < int(x) < 65536 else 0   # noqa: E731
    r, av = _d(p, "rdp"), _d(p, "av")
    return {"os": {k: str(v)[:120] for k, v in _d(p, "os").items()}, "patch": str(p.get("patch") or "")[:10], "reboot": p.get("reboot") is True,
            "nics": [{"alias": str(x.get("alias"))[:80], "ip": str(x.get("ip"))[:45], "pub": x.get("pub") is True, "profile": str(x.get("profile"))[:20]} for x in dl("nics")],
            "fw": {str(k)[:20]: v is True for k, v in _d(p, "fw").items()}, "rdp": {"on": r.get("on") is True, "port": port(r.get("port")), "nla": r.get("nla") is True} if r else None,
            "listen": [{"port": port(x.get("port")), "app": str(x.get("app") or "")[:60]} for x in dl("listen")],
            "reach": [{"port": port(x.get("port")), "app": str(x.get("app") or "")[:60], "nic": str(x.get("nic"))[:80]} for x in dl("reach")],
            "admins": [str(x)[:120] for x in _l(p, "admins")][:40],
            "users": [{"name": str(x.get("name"))[:80], "admin": x.get("admin") is True, "guest": x.get("guest") is True, "last": str(x.get("last") or "")[:10], "pw": str(x.get("pw") or "")[:10]} for x in dl("users")],
            "av": {"mode": str(av.get("mode") or "")[:40], "rt": av.get("rt") is True, "sig": str(av.get("sig") or "")[:10], "excl": [str(x)[:200] for x in _l(av, "excl")][:20]} if av else None,
            "smb1": p.get("smb1") is True, "audit": p.get("audit"), "tasks": [str(x)[:160] for x in _l(p, "tasks")][:40],
            "autoblock": str(p.get("autoblock") or "none")[:10], "err": {str(k)[:20]: str(v)[:160] for k, v in _d(p, "err").items()}}


ROLLBACK = ("$a=New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -Command \"Set-NetFirewallProfile -Profile {off} -Enabled False\"'\n"
            "Register-ScheduledTask -TaskName fw-rollback -Action $a -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10)) -User SYSTEM -RunLevel Highest -Force | Out-Null\n")


def _fw_cmd(p: dict, off: list[str]) -> str:
    port, pub = (p["rdp"] or {}).get("port") or 3389, [x["alias"] for x in p["nics"] if x["pub"]]
    c = ["# vCenter 콘솔을 먼저 열어 두세요. 접속이 끊겨도 10분 뒤 방화벽이 원래대로 꺼집니다", ROLLBACK.format(off=",".join(off)).rstrip(),
         "# 원격 데스크톱 허용 규칙을 먼저 만들고", f"New-NetFirewallRule -DisplayName 'AIOps RDP {port}' -Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow -Profile Any | Out-Null"]
    if pub:
        rng = ",".join(f"'{a}-{b}'" for a, b in ((1, port - 1), (port + 1, 65535)) if a <= b)
        c += ["# 공인 IP 쪽은 그 포트만 남기고 차단(외부에 열어야 하는 서비스가 있으면 이 줄은 빼세요)",
              f"New-NetFirewallRule -DisplayName 'AIOps public NIC block' -Direction Inbound -InterfaceAlias {','.join(Q(a) for a in pub)} -Protocol TCP -LocalPort {rng} -Action Block | Out-Null"]
    return "\n".join(c + ["# 방화벽 켜기", f"Set-NetFirewallProfile -Profile {','.join(off)} -Enabled True -DefaultInboundAction Block -AllowInboundRules True",
                          "# 새 원격 창으로 접속되면 10분 안에 실행(하지 않으면 방화벽이 다시 꺼짐)", "Unregister-ScheduledTask -TaskName fw-rollback -Confirm:$false"])


NLA = ("Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter \"TerminalName='RDP-tcp'\" | Invoke-CimMethod -MethodName SetUserAuthenticationRequired "
       "-Arguments @{UserAuthenticationRequired=[uint32]1}\n# 지금 창은 닫지 말고 새 창으로 접속되는지 확인하세요")


def risks(p: dict, attacked: bool = False, exposed: list[str] | None = None) -> list[dict[str, str]]:
    """p = clean() 결과. attacked = 외부 로그인 공격을 받는 중, exposed = 공격자가 아는 실제 계정"""
    out: list[dict[str, str]] = []
    add = lambda k, lv, t, y, cmd="": out.append({"key": k, "level": lv, "title": t, "why": y, "cmd": cmd})   # noqa: E731
    pub = [x for x in p["nics"] if x["pub"]]
    rdp, exp = p["rdp"], {u.lower() for u in exposed or []}
    used = {x["profile"] for x in p["nics"]} & set(p["fw"])
    off = sorted(k for k in used if not p["fw"][k])
    reach = {x["port"]: x["app"] for x in p["reach"]}
    if off:
        names = [f"{q}({RISKY[q]})" for q in sorted(reach) if q in RISKY]
        add("fw", "bad" if pub else "warn", f"Windows 방화벽이 꺼져 있음({', '.join(off)})",
            (f"공인 IP 로 {', '.join(names) or f'{len(reach)}개 포트'} 가 그대로 열려 있습니다." if pub else "같은 망의 모든 장비가 열린 포트에 닿습니다.") + " 허용 규칙을 만들어도 방화벽이 꺼져 있으면 아무 효과가 없습니다", _fw_cmd(p, off))
    else:
        bad = [q for q in sorted(reach) if q in RISKY]
        if bad:
            nics = ",".join(Q(a) for a in dict.fromkeys(x["nic"] for x in p["reach"] if x["port"] in bad))
            add("ports", "bad", f"인터넷에서 닿을 수 있는 위험 포트 {', '.join(f'{q}({RISKY[q]})' for q in bad)}", "방화벽 허용 규칙이 공인 IP 쪽에도 적용됩니다. 서비스를 외부에 열 이유가 없으면 막으세요",
                f"New-NetFirewallRule -DisplayName 'AIOps public NIC block' -Direction Inbound -InterfaceAlias {nics} -Protocol TCP -LocalPort {','.join(map(str, bad))} -Action Block")
    if rdp and rdp["on"]:
        open_ = rdp["port"] in reach
        if not rdp["nla"]:
            add("nla", "bad" if open_ or attacked else "warn", "원격 데스크톱 네트워크 수준 인증(NLA)이 꺼져 있음", "비밀번호를 넣기 전에 로그인 화면과 계정 이름이 보입니다. 공격 프로그램이 계정 이름을 읽어 갑니다", NLA)
        if open_ and p["autoblock"] == "none":
            add("autoblock", "warn" if attacked else "info", f"원격 데스크톱({rdp['port']})이 인터넷에 열려 있는데 자동 차단이 없음", "포트 번호를 바꿔도 자동 검색에 잡힙니다. 화면 위쪽 '자동 차단 설치'로 3번 실패한 IP 를 막거나 VPN 으로만 여세요")
    if p["autoblock"] == "trial":
        add("trial", "warn", "자동 차단이 아직 확정되지 않음", "새 원격 창으로 접속되는지 확인한 뒤 확정하세요. 하지 않으면 차단이 저절로 풀립니다", "powershell -ExecutionPolicy Bypass -File C:\\ProgramData\\aiops-autoblock\\rdp-autoblock.ps1 -Keep")
    elif p["autoblock"] == "off":
        add("autoblock-off", "warn", "자동 차단이 설치돼 있지만 멈춰 있음", "실패한 IP 를 막지 않고 있습니다. '자동 차단 설치' 명령을 다시 실행하세요")
    if any(t.rsplit("\\", 1)[-1] == "fw-rollback" for t in p["tasks"]):
        add("rollback", "warn", "방화벽 자동 복구 작업(fw-rollback)이 남아 있음", "실행되면 방화벽이 꺼집니다. 원격 접속이 정상이면 지우세요", "Unregister-ScheduledTask -TaskName fw-rollback -Confirm:$false")
    for u in p["users"]:
        if u["guest"]:
            add("guest", "bad", "Guest 계정이 켜져 있음", "비밀번호 없이 접속할 수 있는 계정입니다", f"Disable-LocalUser {Q(u['name'])}")
            continue
        idle, pw, known = _days(u["last"]), _days(u["pw"]), u["name"].lower() in exp
        if idle is None and pw is not None and pw <= 14:      # 방금 만든 계정
            continue
        if idle is None or idle > 90:
            add(f"idle:{u['name']}", "warn", f"쓰지 않는 계정 {u['name']}{'(관리자)' if u['admin'] else ''} — " + (f"마지막 로그인 {idle}일 전" if idle is not None else "로그인 기록 없음"),
                "안 쓰는 계정은 비밀번호가 뚫려도 알아채기 어렵습니다. 이 계정으로 도는 서비스가 없으면 끄세요(삭제 아님)", f"Disable-LocalUser {Q(u['name'])}   # 되돌리기: Enable-LocalUser {Q(u['name'])}")
        elif known and pw is not None and pw > 90:
            add(f"pw:{u['name']}", "bad" if attacked else "warn", f"공격자가 아는 계정 {u['name']} 의 비밀번호가 {pw}일째 그대로", "이름이 알려져 비밀번호만 남았습니다. 다른 곳에서 쓰지 않는 14자 이상으로 바꾸세요", "# 원격 창에서 Ctrl+Alt+End → 암호 변경")
    av = p["av"]
    if av and av["mode"].lower() not in ("passive mode", "passive", "edr block mode"):          # 다른 백신이 주 백신이면 Defender 는 꺼진 게 정상
        if not av["rt"]:
            add("av", "bad", "Defender 실시간 보호가 꺼져 있음", "악성 파일이 실행돼도 막지 못합니다. 다른 백신을 쓰지 않으면 켜세요", "Set-MpPreference -DisableRealtimeMonitoring $false")
        elif (_days(av["sig"]) or 0) > 7:
            add("sig", "warn", f"Defender 정의가 {_days(av['sig'])}일 전 것", "새 악성코드를 알아보지 못합니다", "Update-MpSignature")
    wide = [x for x in (av or {}).get("excl", []) if re.fullmatch(r"[A-Za-z]:\\?\*?", x.strip()) or re.search(r"\\(temp|tmp|downloads|public|appdata)(\\|$)|\\users\\?\*?$|^\.?(exe|dll|ps1|bat|cmd|vbs|js)$|powershell|cmd\.exe|wscript|cscript|rundll32", x.strip(), re.I)]
    if wide:
        add("excl", "bad", f"백신 검사에서 뺀 위험한 위치: {', '.join(wide[:3])}", "침입자가 악성 파일을 숨길 때 가장 먼저 하는 설정입니다. 직접 넣은 것이 아니면 침입을 의심하세요", "\n".join(f"Remove-MpPreference -ExclusionPath {Q(x)} -ExclusionProcess {Q(x)} -ExclusionExtension {Q(x)}" for x in wide[:5]))
    if p["smb1"]:
        add("smb1", "warn", "오래된 파일 공유(SMB1)가 켜져 있음", "랜섬웨어가 퍼질 때 쓰인 프로토콜입니다. 아주 오래된 장비가 쓰지 않으면 끄세요", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force")
    if p["audit"] is False:
        add("audit", "warn", "로그인 실패가 기록되지 않음", "공격을 받아도 이 화면에 나타나지 않습니다", "auditpol /set /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable")
    name, build = p["os"].get("name", ""), p["os"].get("build", "")
    if "Windows 10" in name and build in ("19044", "19045") and not re.search(r"LTSC|LTSB|IoT", name, re.I):
        add("eol", "warn", "Windows 10 일반 지원이 끝남(2025-10-14)", "확장 보안 업데이트(ESU)에 등록하지 않았다면 새 취약점이 고쳐지지 않습니다. 인터넷에 연결된 서버라면 Windows 11·Server 로 옮기세요" if pub else "확장 보안 업데이트(ESU) 등록 여부를 확인하세요")
    age = _days(p["patch"])
    if age is not None and age > 60:
        add("patch", "warn", f"마지막 Windows 업데이트가 {age}일 전", "알려진 취약점이 남아 있을 수 있습니다", "Start-Process ms-settings:windowsupdate")
    elif p["reboot"]:
        add("reboot", "info", "업데이트를 마치려면 재부팅이 필요함", "재부팅 전까지 일부 보안 수정이 적용되지 않습니다")
    return sorted(out, key=lambda r: LV[r["level"]])


def changes(a: dict, b: dict) -> list[tuple[str, str]]:
    """이전 점검 → 이번 점검에서 나빠지거나 새로 생긴 것 (등급, 문장)"""
    out = []
    for k, v in b["fw"].items():
        if not v and a["fw"].get(k) is True:
            out.append(("error", f"Windows 방화벽이 꺼짐({k})"))
    if a["rdp"] and b["rdp"]:
        if a["rdp"]["nla"] and not b["rdp"]["nla"]:
            out.append(("error", "원격 데스크톱 NLA 가 꺼짐"))
        if b["rdp"]["on"] and not a["rdp"]["on"]:
            out.append(("warning", f"원격 데스크톱이 켜짐(포트 {b['rdp']['port']})"))
        elif a["rdp"]["port"] != b["rdp"]["port"]:
            out.append(("warning", f"원격 데스크톱 포트 변경 {a['rdp']['port']} → {b['rdp']['port']}"))
    if a["av"] and b["av"]:
        if a["av"]["rt"] and not b["av"]["rt"]:
            out.append(("error", "Defender 실시간 보호가 꺼짐"))
        x = [e for e in b["av"]["excl"] if e not in a["av"]["excl"]]
        if x:
            out.append(("error", f"백신 제외 추가: {', '.join(x[:5])}"))
    new = [x for x in b["admins"] if x not in a["admins"]] if a["admins"] else []
    if new:
        out.append(("error", f"관리자 추가: {', '.join(new[:5])}"))
    pa, na = {x["port"] for x in a["reach"]}, [x for x in b["reach"] if x["port"] not in {y["port"] for y in a["reach"]}]
    if na and "reach" not in a["err"] and (pa or any(x["pub"] for x in a["nics"])):
        out.append(("warning", f"인터넷에서 닿는 포트 추가: {', '.join(sorted({str(x['port']) + ('(' + x['app'] + ')' if x['app'] else '') for x in na})[:8])}"))
    t = [x for x in b["tasks"] if x not in a["tasks"] and not x.rsplit("\\", 1)[-1].startswith("AIOps ")] if a["tasks"] else []
    if t:
        out.append(("warning", f"예약 작업 추가: {', '.join(t[:5])}"))
    if a["autoblock"] == "on" and b["autoblock"] in ("none", "off"):
        out.append(("warning", "로그인 실패 자동 차단이 멈춤"))
    return out


def fresh(ts: float) -> bool:
    return time.time() - ts < 3 * 3600
