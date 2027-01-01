#!/usr/bin/env python3
"""실제 Windows 에서 에이전트 설치 → 수집 → 노출 점검 → 자동 차단 → 복구 → 제거까지 확인 (GitHub Actions windows 러너 전용)
방화벽·계정을 바꾸므로 버리는 VM 에서만 실행한다: WIN_E2E=1 python scripts/dev/win-e2e.py"""
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if os.name != "nt" or os.environ.get("WIN_E2E") != "1":
    sys.exit("버리는 Windows VM 에서만 실행합니다(WIN_E2E=1)")
sys.stdout.reconfigure(encoding="utf-8")
PORT, BASE = 8643, "https://127.0.0.1:8643"
T = Path(tempfile.mkdtemp())
CTX = ssl._create_unverified_context()
AB = r"C:\ProgramData\aiops-autoblock"
bad: list[str] = []


def ok(c, m, extra=""):
    print(f"{time.strftime('%H:%M:%S')} " + ("ok   " if c else "FAIL ") + m, "" if c else extra, flush=True)
    if not c:
        bad.append(m)


CLEAN = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}


def ps(cmd, timeout=400, show=False, env=None, raw=False):
    """Windows PowerShell 5.1 관리자 창에 붙여 넣은 것과 같게"""
    f = T / "c.ps1"
    f.write_text(("" if raw else "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n") + cmd, encoding="utf-8-sig")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, timeout=timeout, env=env or CLEAN)
    o = (r.stdout + r.stderr)
    o = o.decode("utf-8" if not raw else "oem", "replace")
    if show or r.returncode:
        print(o[-6000:], flush=True)
    return r.returncode, o


def pj(cmd):
    rc, o = ps(cmd + " | ConvertTo-Json -Depth 5 -Compress")
    return json.loads(o.strip() or "null")


def api(m, p, b=None):
    r = urllib.request.Request(BASE + p, method=m, data=json.dumps(b).encode() if b is not None else None, headers={"content-type": "application/json", "x-requested-with": "aiops"})
    return json.loads(urllib.request.urlopen(r, context=CTX, timeout=60).read())


def wait(f, sec, step=5):
    end = time.time() + sec
    while time.time() < end:
        try:
            v = f()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            print("  …", type(e).__name__, str(e)[:120])
        time.sleep(step)
    return None


def server():
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "aiops.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(9))
         .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).sign(k, hashes.SHA256()))
    (T / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (T / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    q = lambda p: str(p).replace("\\", "/")   # noqa: E731
    (T / "c.yaml").write_text(f"server: {{host: 127.0.0.1, port: {PORT}, db_path: '{q(T / 'a.db')}', tls: {{enabled: false}}}}\nauth: {{enabled: false}}\ndemo: {{enabled: false}}\n"
                              "syslog: {enabled: false}\nllm: {enabled: false}\nrag: {enabled: false}\nconnectors: []\n", encoding="utf-8")
    log = open(T / "server.log", "wb")
    return subprocess.Popen([sys.executable, "-X", "utf8", "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT), "--ssl-certfile", str(T / "c.pem"), "--ssl-keyfile", str(T / "k.pem"), "--log-level", "warning"],
                            cwd=ROOT, stdout=log, stderr=log, env={**os.environ, "AIOPS_CONFIG": str(T / "c.yaml"), "AIOPS_ENV_FILE": str(T / "none.env")})


def agent():
    print("\n== 에이전트 설치(포털이 만든 명령 그대로)")
    # 공인 IP 가 직접 붙은 서버 흉내 — 러너의 인터넷 카드(DHCP)에 넣으면 연결이 끊기므로 루프백 인터페이스에
    ps("New-NetIPAddress -InterfaceAlias 'Loopback Pseudo-Interface 1' -IPAddress 203.0.113.7 -PrefixLength 32 | Out-Null; Start-Sleep 4; Get-NetIPAddress -AddressFamily IPv4 | ft InterfaceAlias,IPAddress | Out-String", show=True)
    r = api("POST", "/api/agents/enroll", {"kind": "vm", "role": "public", "days": 1, "public": True})
    rc, o = ps(r["windows"], 600, True, {**os.environ, "PSModulePath": r"C:\Program Files\PowerShell\7\Modules;C:\Program Files\PowerShell\Modules"}, True)      # PowerShell 7 에서 부른 것처럼 섞인 환경
    ok(rc == 0, "설치 명령 성공 · 서비스가 보낸 데이터 도착")
    ok(bool(pj("Get-ScheduledTask 'AIOps Posture' | select TaskName")), "노출 점검 등록")
    ps("net use \\\\127.0.0.1\\IPC$ /user:nosuchuser wrongpw 2>&1 | Out-Null; net user e2etemp 'Zx9!kq-26Lm' /add | Out-Null; exit 0")
    host = subprocess.check_output("hostname", text=True).strip().lower()
    d = wait(lambda: (x := api("GET", f"/api/security/windows/host?host={host}&hours=168"))["posture"] and any("e2etemp" in (e["msg"] or "") for e in x["events"]) and x, 180)
    ok(bool(d), "포털에 노출 점검과 계정 생성(4720)이 보임", json.dumps(api("GET", "/api/security/windows"), ensure_ascii=False)[:1500])
    if not d:
        return host
    p = d["posture"]
    print(json.dumps(p, ensure_ascii=False)[:2500])
    for x in d["events"] + d["ps"]:
        print("  기록", x["sev"], x["eid"], re.sub(r"\s+", " ", x["msg"])[:260])
    own = [x for x in d["ps"] if x["sev"] == "error"]
    ok(not own, "우리 스크립트가 '위험 명령'으로 잡히지 않음", str(len(own)))
    print("판정:", [(x["level"], x["title"]) for x in d["risks"]])
    ok(set(p["fw"]) == {"Domain", "Private", "Public"} and p["rdp"] and p["rdp"]["port"] and p["users"] and p["admins"] and p["os"].get("build"), "방화벽·원격 데스크톱·계정·관리자·OS 값", str(p["err"]))
    ok(not set(p["err"]) - {"defender", "smb1"}, "읽기 오류 없음", str(p["err"]))
    ok(any(x["pub"] for x in p["nics"]), "공인 IP 인터페이스 인식", str(p["nics"]))
    return host


def triage():
    print("\n== 침입 확인 명령")
    c = api("GET", f"/api/security/servers/triage?host={HOST}")["cmd"]
    rc, o = ps(c.replace("; notepad $o", "; Get-Content $o -Encoding UTF8"), 900, False)
    print(o[:14000])
    ok(rc == 0 and o.count("===== ") == 13, "13개 항목을 모두 읽음", str(o.count("===== ")))
    ok("건너뜀" not in o and "CategoryInfo" not in o and "e2etemp" in o and "AIOps Posture" in o, "오류·건너뜀 없음")
    d = api("GET", f"/api/security/servers/fleet")["hosts"][0]
    ok(d["fw"] is not None and d["auth"] and d["admins"], "비교표에 방화벽·원격 로그인·관리자가 채워짐", str(d))
    r = urllib.request.urlopen(BASE + f"/api/security/servers/report?host={HOST}", context=CTX, timeout=60).read().decode()
    ok("서버 보안 보고서" in r and "e2etemp" in r, "보고서")


def show():
    rc, o = ps(r"& 'C:\ProgramData\fluent-bit\posture.ps1' -Show")
    from app import winposture as WP
    return WP.clean(json.loads(o[o.index("{"):]))


def firewall():
    print("\n== 방화벽 고치는 명령")
    from app import winposture as WP
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False; Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 0; Start-Service TermService; Start-Sleep 5")
    p = show()
    k = {r["key"]: r for r in WP.risks(p)}
    ok("fw" in k and k["fw"]["level"] == "bad" and {445, 135} <= {x["port"] for x in p["reach"]}, "방화벽을 끄면 위험으로 판정 · 445·135 닿음", str(p["reach"]))
    if "fw" not in k:
        return
    before, _, after = k["fw"]["cmd"].partition("# 새 원격 창으로")
    rc, o = ps(before)
    ok(rc == 0 and not o.strip(), "고치는 명령이 오류 없이 실행됨", o)
    t = pj("Get-ScheduledTask fw-rollback | Get-ScheduledTaskInfo | select @{n='m';e={($_.NextRunTime-(Get-Date)).TotalMinutes}}")
    ok(t and 8 < t["m"] <= 11, "10분 자동 복구 예약", str(t))
    p2 = show()
    rp = p["rdp"]["port"]
    ok(not [v for v in {x["profile"] for x in p2["nics"]} if not p2["fw"][v]], "방화벽 켜짐", str(p2["fw"]))
    ok({x["port"] for x in p2["reach"]} == ({rp} if rp in {x["port"] for x in p["reach"]} else set()), f"인터넷에서 닿는 포트가 원격 데스크톱({rp})만 남음", str(p2["reach"]))
    ok("rollback" in {r["key"] for r in WP.risks(p2)}, "남은 복구 작업을 알려 줌")
    ps("Start-ScheduledTask fw-rollback; Start-Sleep 12")
    ok(not show()["fw"]["Public"], "자동 복구가 실제로 방화벽을 되돌림")
    ps(before)
    rc, _ = ps("#" + after)
    ok(rc == 0 and "fw-rollback" not in str(show()["tasks"]), "확정하면 복구 작업이 사라짐")
    rc, o = ps(WP.NLA)
    ok(rc == 0 and show()["rdp"]["nla"] is True, "NLA 켜는 명령", o)


def autoblock():
    print("\n== 로그인 실패 자동 차단")
    s = f"& '{AB}\\rdp-autoblock.ps1'"
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False")
    c = api("GET", "/api/agents/autoblock")["install"]
    rc, o = ps(re.sub(r"-ne '[0-9A-F]{64}'", "-ne '00'", c))
    ok(rc != 0 and "hash mismatch" in o and not Path(AB).exists(), "파일이 다르면 실행하지 않음", o)
    rc, o = ps(c)
    ok("방화벽이 꺼져" in o, "방화벽이 꺼져 있으면 설치를 멈춤", o)
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
    rc, o = ps(c.replace("-Install", "-Install -User e2etemp"), 400, True)
    ok(rc == 0 and "동작 중" in o and "시험 중" in o, "설치 · 동작 중 · 시험 기간 안내")
    st = lambda: json.loads(Path(AB, "state.json").read_text(encoding="utf-8-sig"))   # noqa: E731
    ok(st()["secId"] > 0, "보안 로그 읽기", str(st())[:300])
    blk = lambda: pj("@(Get-NetFirewallRule -Name 'AIOps-AutoBlock-*' -EA 0 | % { @{n=$_.Name;a=\"$($_.Action)\";e=\"$($_.Enabled)\";ip=@(($_ | Get-NetFirewallAddressFilter).RemoteAddress)} })")   # noqa: E731

    def inject(fail, known=None, blocked=None):
        """외부에서 오는 실제 실패는 만들 수 없어, 멈춘 상태의 실패 기록에 넣고 다시 시작"""
        ps("Stop-ScheduledTask 'AIOps AutoBlock'; Start-Sleep 3")
        x = st()
        now = time.time()
        x["fail"].update({i: [now - 5 - j for j in range(n)] for i, n in fail.items()})
        x["known"].update(known or {})
        x["blocked"].update(blocked or {})
        Path(AB, "state.json").write_text(json.dumps(x), encoding="utf-8")
        ps("Start-ScheduledTask 'AIOps AutoBlock'; Start-Sleep 14")
    inject({"198.51.100.9": 3, "198.51.100.77": 2, "203.0.113.200": 3, "192.0.2.50": 4}, {"203.0.113.200": time.time() - 600})
    r = blk()
    ips = {i for x in ([r] if isinstance(r, dict) else r or []) for i in ([x["ip"]] if isinstance(x["ip"], str) else x["ip"])}
    ok({"198.51.100.9", "203.0.113.200", "192.0.2.50"} == ips, "3번 실패한 주소만 실제 방화벽 규칙에", f"{r} {Path(AB, 'autoblock.log').read_text(encoding='utf-8-sig')[-800:]}")
    b = st()["blocked"]
    ok(0 < b.get("203.0.113.200", 0) - time.time() < 1000 and b.get("198.51.100.9", 0) - time.time() > 6 * 86400, "로그인한 적 있는 주소는 15분, 나머지는 7일", str(b))
    got = wait(lambda: (x := api("GET", f"/api/security/windows/host?host={HOST}&hours=168"))["autoblock"]["n"] >= 3 and x, 60)
    for x in (got or {}).get("ps", [])[:40]:
        print("  기록", x["sev"], re.sub(r"\s+", " ", x["msg"])[:220])
    ok(got and not [x for x in got["ps"] if x["sev"] == "error"], "자동 차단 스크립트도 오탐 없음")
    ok(bool(got), "포털에 '자동 차단됨' 전달")
    ps(s + " -Unblock 198.51.100.9; Start-Sleep 14")
    ok("198.51.100.9" not in str(blk()) and "192.0.2.50" in str(blk()), "직접 해제")
    inject({}, None, {f"198.51.{100 + i // 250}.{i % 250 + 1}": time.time() + 9999 for i in range(1200)})
    ps("Start-Sleep 5")
    r = blk()
    n = sum(1 if isinstance(x["ip"], str) else len(x["ip"]) for x in ([r] if isinstance(r, dict) else r or []))
    ok(n >= 1200 and "Any" not in str(r), f"주소 1,200개도 규칙에 들어감({n})")
    ps(s + " -Keep; Start-Sleep 3")
    ok(not Path(AB, "trial.txt").exists(), "-Keep 으로 확정")
    Path(AB, "trial.txt").write_text(str(int(time.time()) - 5))
    ps("Start-Sleep 20")
    t = pj("Get-ScheduledTask 'AIOps AutoBlock' | select @{n='s';e={\"$($_.State)\"}}")
    ok(not blk() and t["s"] == "Disabled", "확정하지 않으면 차단을 모두 풀고 멈춤", f"{t} {str(blk())[:200]}")
    rc, o = ps(c.replace("-Install", "-Install -User e2etemp"))
    ok(rc == 0 and "동작 중" in o and not blk(), "다시 설치하면 새로 시작", o)
    ps(s + " -Uninstall")
    ok(not blk() and not Path(AB).exists() and not pj("@(Get-ScheduledTask 'AIOps AutoBlock' -EA 0).Count"), "제거하면 규칙·작업·파일이 남지 않음")


def raw_events():
    """4624·4625 의 값 위치가 스크립트 가정과 같은지 — 이 OS 의 실제 이벤트 정의로"""
    print("\n== 이벤트 값 위치")
    x = pj("""@{ f=@((Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 1 | % { [xml]$_.ToXml() }).Event.EventData.Data.Name)
                 s=@((Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} -MaxEvents 1 | % { [xml]$_.ToXml() }).Event.EventData.Data.Name)
                 q=@(Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='3' or Data[@Name='LogonType']='5']]" -MaxEvents 3).Count }""")
    ok(x["f"][5] == "TargetUserName" and x["f"][10] == "LogonType" and x["f"][19] == "IpAddress", "4625 위치", str(x["f"]))
    ok(x["s"][5] == "TargetUserName" and x["s"][8] == "LogonType" and x["s"][18] == "IpAddress", "4624 위치", str(x["s"]))
    ok(x["q"] > 0, "본인 로그인 조회식이 실제로 동작")


def portalblock():
    """화면의 '차단' → 서버가 가져가 실제 방화벽에 적용"""
    print("\n== 포털에서 누른 차단")
    a, b, d = "185.220.101.5", "45.155.205.7", r"C:\ProgramData\aiops-ipblock"
    s = f"& '{d}\\ip-block.ps1'"
    rules = lambda: {i for x in (lambda r: [r] if isinstance(r, dict) else r or [])(pj("@(Get-NetFirewallRule -Name 'AIOps-PortalBlock-*' -EA 0 | % { @{a=\"$($_.Action)\";d=\"$($_.Direction)\";e=\"$($_.Enabled)\";ip=@(($_ | Get-NetFirewallAddressFilter).RemoteAddress)} })"))
                     if x["a"] == "Block" and x["d"] == "Inbound" and x["e"] == "True" for i in ([x["ip"]] if isinstance(x["ip"], str) else x["ip"])}   # noqa: E731
    st = lambda: api("GET", f"/api/security/windows/block?host={HOST}")   # noqa: E731
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
    r = api("POST", "/api/security/windows/block", {"host": HOST, "ips": [a, "10.0.0.1"], "days": 7})
    ok(r["added"] == [a] and "10.0.0.1" in r["skipped"] and r["agent"] == "none", "설치 전에도 차단 목록에 담김 · 내부 주소 거절", str(r))
    c = api("POST", "/api/agents/winblock", {"host": HOST})["install"]
    rc, o = ps(c.replace(f"-For '{HOST}'", "-For 'other-server'"))
    ok("서버용입니다" in o and "설치했습니다" not in o and not Path(d).exists(), "다른 서버용 명령은 설치되지 않음", o[-400:])
    rc, o = ps(re.sub(r"-Key '[^']+'", "-Key 'aiops_blk_" + "x" * 43 + "'", c))
    ok("설치했습니다" not in o and "설치하지 않았습니다" in o.replace("\r", "").replace("\n", "") and not Path(d).exists() and not rules() and not pj("@(Get-ScheduledTask 'AIOps PortalBlock' -EA 0).Count"), "비밀 값이 틀리면 설치를 멈춤", o[-400:])
    t0 = time.time()
    rc, o = ps(c, 200, True)
    ok(rc == 0 and "설치했습니다" in o and "동작 중" in o, "설치")
    ok(bool(wait(lambda: rules() == {a}, 40)), "미리 담은 차단이 실제 방화벽 규칙에", str(rules()))
    ok(bool(wait(lambda: (x := st())["agent"] == "ok" and x["items"][0]["st"] == "on", 30)), "화면에 '차단됨'", str(st()))
    t0 = time.time()
    api("POST", "/api/security/windows/block", {"host": HOST, "ips": [b], "days": 1})
    ok(bool(wait(lambda: {x["ip"]: x["st"] for x in st()["items"]} == {a: "on", b: "on"}, 40)) and rules() == {a, b}, f"버튼을 누른 뒤 적용까지 {time.time() - t0:.0f}초", f"{st()} {rules()}")
    c, t0 = "45.155.205.8", time.time()
    api("POST", "/api/security/windows/block", {"host": HOST, "ips": [c]})
    ok(bool(wait(lambda: c in {x["ip"] for x in st()["items"] if x["st"] == "on"}, 20)) and c in rules() and time.time() - t0 < 15, f"기본값(계속)으로 눌러 {time.time() - t0:.0f}초에 적용")
    ok(next(x for x in st()["items"] if x["ip"] == c)["expires"] > 9e9, "기한 없음")
    api("DELETE", "/api/security/windows/block", {"host": HOST, "ips": [a, c]})
    ok(bool(wait(lambda: rules() == {b}, 40)), "해제", str(rules()))
    ps("Get-NetFirewallRule -Name 'AIOps-PortalBlock-0' | Remove-NetFirewallRule")
    ok(bool(wait(lambda: rules() == {b}, 40)), "누가 규칙을 지워도 다시 넣음", str(rules()))
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False")
    ok(bool(wait(lambda: st()["agent"] == "off" and st()["items"][0]["st"] == "off", 40)), "방화벽이 꺼지면 '안 막힘'으로 표시", str(st()))
    ps("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
    net, near = "88.214.25.0/24", "88.214.25.121"
    api("POST", "/api/security/windows/block", {"host": HOST, "ips": [near, net]})
    ok(bool(wait(lambda: any(x.startswith("88.214.25.0/") for x in rules()), 40)) and bool(wait(lambda: {x["ip"]: x["st"] for x in st()["items"]}.get(net) == "on", 30)), "대역(/24) 차단", str(rules()))
    api("DELETE", "/api/security/windows/block", {"host": HOST, "ips": [near, net]})
    ok(bool(wait(lambda: rules() == {b}, 40)), "대역 해제", str(rules()))
    many = [f"45.{i // 250 + 10}.{i % 250 + 1}.9" for i in range(1100)]
    api("POST", "/api/security/windows/block", {"host": HOST, "ips": many, "days": 1})
    ok(bool(wait(lambda: len(rules()) == 1101 and "Any" not in rules(), 60)), "1,100개 한꺼번에", str(len(rules())))
    api("DELETE", "/api/security/windows/block", {"host": HOST, "ips": [*many, b]})
    ok(bool(wait(lambda: not rules(), 60)), "모두 풀면 규칙이 남지 않음(모든 주소 차단으로 바뀌지 않음)", str(len(rules())))
    api("POST", "/api/security/windows/block", {"host": HOST, "ips": [a], "days": 1})
    wait(lambda: rules() == {a}, 40)
    ps(s + " -Clear; Start-Sleep 12")
    ok(not rules(), "-Clear 로 모두 풀고 멈춤")
    ps(s + " -Resume")
    ok(bool(wait(lambda: rules() == {a}, 40)), "-Resume 으로 다시 적용")
    print(Path(d, "ipblock.log").read_text(encoding="utf-8-sig")[-1500:])
    time.sleep(8)
    x = api("GET", f"/api/security/windows/host?host={HOST}&hours=24")
    ok(not [p for p in x["ps"] if p["sev"] == "error"] and "aiops_blk_" not in re.sub(r"aiops_\(가림\)", "", str(x)), "우리 스크립트 오탐·비밀 값 노출 없음", str([p["msg"][:200] for p in x["ps"] if p["sev"] == "error"]))
    ps(s + " -Uninstall")
    ok(not rules() and not Path(d).exists() and not pj("@(Get-ScheduledTask 'AIOps PortalBlock' -EA 0).Count"), "제거하면 남지 않음")


def rdp():
    """진짜 원격 데스크톱 접속(실패·성공·끊김·재접속)이 남기는 이벤트로 '본인 판정'과 차단을 확인 — NLA 켬·끔 둘 다.
    자기 주소는 차단하지 않으므로, 접속을 끝낸 뒤 그 주소를 서버에서 떼어 '남의 주소'로 만든 다음 판정을 본다"""
    print("\n== 실제 원격 데스크톱 접속")
    import asyncio

    from aardwolf.commons.factory import RDPConnectionFactory
    from aardwolf.commons.iosettings import RDPIOSettings
    from aardwolf.protocol.x224.constants import SUPP_PROTOCOLS as SP
    s, u, pw = f"& '{AB}\\rdp-autoblock.ps1'", "e2erdp", "Zx9kq26LmTr4"
    ips = {k: f"203.0.113.{v}" for k, v in {"nla_bad": 11, "nla_me": 12, "raw_bad": 13, "raw_me": 14, "me_wrong": 15, "other": 16}.items()}
    ps(f"net user {u} {pw} /add | Out-Null; net user e2eother {pw} /add | Out-Null; foreach($g in 'Remote Desktop Users'){{ net localgroup $g {u} e2eother /add | Out-Null }}; "
       + "".join(f"New-NetIPAddress -InterfaceAlias 'Loopback Pseudo-Interface 1' -IPAddress {i} -PrefixLength 32 | Out-Null; " for i in ips.values())
       + "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True; Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 0; Start-Service TermService; Start-Sleep 5")
    port = pj("(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').PortNumber")
    ws = "'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'"

    async def go(ip, user, pwd, proto, hold):
        io = RDPIOSettings()
        io.supported_protocols = proto
        async with RDPConnectionFactory.from_url(f"rdp+ntlm-password://{user}:{pwd}@{ip}:{port}/?timeout=20", io).get_connection(io) as c:
            _, err = await asyncio.wait_for(c.connect(), 60)
            print(f"  접속 {ip} {user} → {'실패 ' + type(err).__name__ + ' ' + str(err)[:90] if err else '연결됨'}", flush=True)
            if not err:
                await asyncio.sleep(hold)
            return err is None

    def conn(key, pwd=pw, proto=SP.SSL | SP.HYBRID | SP.HYBRID_EX, hold=15, user=u):
        try:
            return asyncio.run(go(ips[key], user, pwd, proto, hold))
        except Exception as e:  # noqa: BLE001
            print("  접속 예외", type(e).__name__, str(e)[:160])
            return False
    c = api("GET", "/api/agents/autoblock")["install"]
    rc, o = ps(c.replace("-Install", f"-Install -User {u}") + f"\n{s} -Keep")
    ok(rc == 0 and "동작 중" in o, "자동 차단 설치", o)
    ps(f"Set-ItemProperty {ws} UserAuthentication 1; Start-Sleep 2")
    for _ in range(3):
        conn("nla_bad", "wrongpw1", hold=1)
    conn("nla_me", "wrongpw1", hold=1)
    conn("nla_me", "wrongpw1", hold=1)
    ok(conn("nla_me"), "NLA 켬: 비밀번호 두 번 틀린 뒤 로그인")
    conn("nla_me")                                                   # 끊긴 세션으로 재접속
    conn("other", user="e2eother")
    conn("me_wrong")
    for _ in range(3):
        conn("me_wrong", "wrongpw1", hold=1)
    ps(f"Set-ItemProperty {ws} UserAuthentication 0; Set-ItemProperty {ws} SecurityLayer 1; Start-Sleep 2")
    for _ in range(3):
        conn("raw_bad", "wrongpw1", SP.SSL, 12)
    ok(conn("raw_me", proto=SP.SSL, hold=25), "NLA 끔: 로그인 화면으로 접속")
    conn("raw_me", proto=SP.SSL, hold=25)
    ps("""foreach($x in @(@('Security',4625),@('Security',4624),@('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',21),@('Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',25),@('Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',140))) {
        Get-WinEvent -FilterHashtable @{LogName=$x[0];Id=$x[1];StartTime=(Get-Date).AddMinutes(-15)} -EA 0 | ? { ($_.Properties | % { "$($_.Value)" }) -match '^203\\.0\\.113\\.1' } | % { $v=@($_.Properties | % { "$($_.Value)" }); "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) type=$(if($_.Id -eq 4625){$v[10]}elseif($_.Id -eq 4624){$v[8]}) user=$(if($_.Id -in 4624,4625){$v[5]}else{$v[0]}) ip=$(@($v -match '^203\\.0\\.113')[0])" } }""", show=True)
    time.sleep(12)
    x = json.loads(Path(AB, "state.json").read_text(encoding="utf-8-sig"))
    print("상태", json.dumps({k: x[k] for k in ("fail", "rdp", "known", "blocked")}))
    for i in ips.values():
        ps(f"Remove-NetIPAddress -IPAddress {i} -Confirm:$false")
    ps("Start-Sleep 25")
    x = json.loads(Path(AB, "state.json").read_text(encoding="utf-8-sig"))
    print("주소를 뗀 뒤", json.dumps({k: x[k] for k in ("fail", "rdp", "known", "blocked")}))
    b, left = x["blocked"], lambda k: x["blocked"].get(ips[k], 0) - time.time()   # noqa: E731
    ok(left("nla_bad") > 6 * 86400, "NLA 켬: 실제 3회 실패 → 7일 차단")
    ok(left("raw_bad") > 6 * 86400, "NLA 끔: 실제 3회 실패 → 7일 차단")
    ok(ips["nla_me"] in x["known"] and ips["nla_me"] not in b, "두 번 틀리고 들어온 본인은 막지 않음")
    ok(ips["raw_me"] in x["known"] and ips["raw_me"] not in b, "NLA 가 꺼져 있어도 본인으로 인식")
    ok(0 < left("me_wrong") < 1000, "로그인했던 주소가 3번 틀리면 15분만 차단", str(b))
    ok(ips["other"] not in x["known"], "-User 로 지정하지 않은 계정의 성공은 본인으로 치지 않음")
    d = wait(lambda: (y := api("GET", f"/api/security/windows/host?host={HOST}&hours=24")) and {ips[k] for k in ("nla_me", "raw_me", "me_wrong", "other")} <= {r["ip"] for r in y["logins"] if r["kind"] == "login" and "원격 데스크톱" in r["msg"]} and y, 60)
    for r in (d or api("GET", f"/api/security/windows/host?host={HOST}&hours=24"))["logins"][:30]:
        print("  포털 로그인", time.strftime("%H:%M:%S", time.localtime(r["ts"])), r["kind"], r["user"], r["ip"], r["msg"])
    ok(bool(d), "포털 '누가 들어왔나'에 접속한 네 주소가 모두 원격 데스크톱으로 보임")
    n = {a["ip"]: a["n"] for a in api("GET", f"/api/security/windows/host?host={HOST}&hours=24")["attackers"]}
    ok(n.get(ips["nla_bad"], 0) == 3 and n.get(ips["raw_bad"], 0) >= 3, "포털의 실패 횟수가 실제와 같음", str(n))
    ps(s + " -Uninstall")


P = server()
HOST = ""
try:
    ok(bool(wait(lambda: urllib.request.urlopen(BASE + "/readyz", context=CTX, timeout=5).status == 200, 120, 2)), "AIOps 서버 시작")
    for f in (lambda: globals().__setitem__("HOST", agent()), raw_events, triage, firewall, portalblock, autoblock, rdp):
        try:
            f()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            ok(False, f"예외 {type(e).__name__}: {str(e)[:300]}")
finally:
    P.terminate()
    print("\n== 서버 로그", (T / "server.log").read_text(encoding="utf-8", errors="replace")[-2500:])
    f = Path(r"C:\ProgramData\fluent-bit\fluent-bit.log")
    print("== fluent-bit 로그", f.read_text(encoding="utf-8", errors="replace")[-2000:] if f.exists() else "없음")
print(f"\n{'실패 ' + str(len(bad)) + '건: ' + ' / '.join(bad) if bad else '모두 통과'}")
sys.exit(1 if bad else 0)
