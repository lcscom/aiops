"""2.71.0 노출 점검 · 지금 할 일 · 저장된 토큰 가림"""
import asyncio
import json
import time
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace as NS

from app import winposture as WP
from app.agents import normalize
from test_v2550_threatmap import _hub
from test_v2610_windows import _fail

D = lambda n: (date.today() - timedelta(days=n)).isoformat()   # noqa: E731


def _p(**k):
    return {"v": 1, "os": {"name": "Microsoft Windows 10 Pro", "build": "19045"}, "patch": D(10), "reboot": False,
            "nics": [{"alias": "Ethernet0", "ip": "203.0.113.7", "pub": True, "profile": "Public"}, {"alias": "Ethernet1", "ip": "192.0.2.1", "pub": False, "profile": "Private"}],
            "fw": {"Domain": True, "Private": True, "Public": True}, "rdp": {"on": True, "port": 50001, "nla": True}, "listen": [], "reach": [{"port": 50001, "app": "svchost.exe", "nic": "Ethernet0"}],
            "admins": ["PC\\kim"], "users": [{"name": "kim", "admin": True, "guest": False, "last": D(1), "pw": D(20)}], "av": {"mode": "Normal", "rt": True, "sig": D(1), "excl": []},
            "smb1": False, "audit": True, "tasks": ["\\Backup"], "autoblock": "on", "err": {}, **k}


def _send(h, p, ts=None, host="web01"):
    ev = normalize({"EventID": 1002, "Channel": "Application", "ProviderName": "AIOps Posture", "Level": 4, "StringInserts": [json.dumps(p)], "Message": json.dumps(p),
                    "aiops_host": host, "aiops_kind": "vm", "aiops_os": "windows", "date": ts or time.time()}, "203.0.113.7", lambda s: "info")[1]
    r = h.win.handle(ev)
    assert "posture" not in r.attrs and len(r.message) < 100
    return r


def _keys(p, **k):
    return {r["key"]: r for r in WP.risks(WP.clean(p), **k)}


def test_last_nights_server_is_found_automatically():
    p = _p(fw={"Domain": True, "Private": False, "Public": False}, rdp={"on": True, "port": 50001, "nla": False}, autoblock="none",
           reach=[{"port": q, "app": "x", "nic": "Ethernet0"} for q in (135, 139, 445, 50001)],
           users=[{"name": "old", "admin": True, "last": D(300), "pw": D(300)}, {"name": "kim", "admin": True, "last": D(0), "pw": D(320)}])
    k = _keys(p, attacked=True, exposed=["Kim"])
    assert {x for x, r in k.items() if r["level"] == "bad"} == {"fw", "nla", "pw:kim"} and {"idle:old", "autoblock", "eol"} <= set(k)
    c = k["fw"]["cmd"]
    # 허용 규칙·자동 복구가 방화벽 켜기보다 먼저, 원격 데스크톱 포트는 차단 범위에서 빠짐
    assert c.index("fw-rollback") < c.index("-Action Allow") < c.index("-Enabled True") < c.index("Unregister-ScheduledTask") and "'1-50000','50002-65535'" in c and "'Ethernet0'" in c
    assert "445(파일 공유(SMB))" in k["fw"]["why"]


def test_healthy_server_and_noise():
    assert set(_keys(_p())) == {"eol"}
    assert _keys(_p(os={"name": "Microsoft Windows 10 IoT Enterprise LTSC", "build": "19044"})) == {}
    assert _keys(_p(os={"name": "Windows Server 2022"}, av={"mode": "Passive Mode", "rt": False, "sig": D(99), "excl": []})) == {}      # 다른 백신 사용
    k = _keys(_p(os={}, reach=[{"port": 445, "app": "System", "nic": "Ethernet0"}], av={"mode": "Normal", "rt": True, "sig": D(1), "excl": ["C:\\Users\\Public", "D:\\sqldata"]}))
    assert "445" in k["ports"]["cmd"] and "sqldata" not in k["excl"]["title"] and "Public" in k["excl"]["title"]
    assert WP.risks(WP.clean({"users": "x", "fw": None, "nics": {"alias": "a"}, "rdp": [], "admins": "one"})) == []                      # 이상한 값에도 멈추지 않음
    assert WP.Q("a'; rm") == "'a''; rm'"


def test_worse_settings_raise_alerts(tmp_path):
    e, h = _hub(tmp_path)
    _send(h, _p(), time.time() - 7200)
    assert not [x for x in e.events if x.attrs.get("category") == "exposure"]
    _send(h, _p(fw={"Public": False, "Private": True}, admins=["PC\\kim", "PC\\evil"], tasks=["\\Backup", "\\updater", "\\AIOps Posture"]), time.time() - 3600)
    m = " / ".join(x.message for x in e.events if x.attrs.get("category") == "exposure")
    assert "방화벽이 꺼짐(Public)" in m and "PC\\evil" in m and "\\updater" in m and "AIOps Posture" not in m
    n = len(e.events)
    _send(h, _p(fw={"Public": False, "Private": True}, admins=["PC\\kim", "PC\\evil"], tasks=["\\Backup", "\\updater"]))
    assert len(e.events) == n

    async def go():
        await h.win.flush()
        h.win.posture.clear()
        await h.win.load()
        return await h.win.detail("web01")
    d = asyncio.run(go())
    assert d["posture"]["fw"]["Public"] is False and d["risks"][0]["key"] == "fw" and any("설정 변경" in x["msg"] for x in d["events"])


def test_todo_collects_and_mutes(tmp_path):
    e, h = _hub(tmp_path)
    e.connectors = [NS(type="fortigate", name="fw1", fw={"x": 1}, risks=lambda: [{"level": "bad", "title": "인터넷 쪽 wan1 에서 관리 접속 허용: https", "why": "y"}, {"level": "info", "title": "z", "why": ""}])]
    for _ in range(4):
        h.win.handle(_fail("5.5.5.5"))
    _send(h, _p(rdp={"on": True, "port": 50001, "nla": False}))

    async def go():
        a = await h.todo.view()
        await h.todo.mute("win:web01:nla", 7, "admin")
        b = await h.todo.view()
        await e.store.x("UPDATE sec_mute SET level='warn'")          # 미룰 때는 주의였는데 위험이 됨 → 다시 나옴
        c = await h.todo.view()
        try:
            await h.todo.mute("nope", 7, "admin")
            raise AssertionError
        except KeyError:
            pass
        return a, b, c
    a, b, c = asyncio.run(go())
    k = [i["key"] for i in a["items"]]
    assert "win:web01:nla" in k and any(x.startswith("fg:fw1:") for x in k) and [i["level"] for i in a["items"]] == sorted((i["level"] for i in a["items"]), key=["crit", "bad", "warn", "info"].index)
    assert "win:web01:nla" not in [i["key"] for i in b["items"]] and b["hidden"][0]["key"] == "win:web01:nla"
    assert "win:web01:nla" in [i["key"] for i in c["items"]]


def test_stored_tokens_are_scrubbed(tmp_path):
    e, h = _hub(tmp_path)
    tok = "aiops_" + "Zz9_" * 11

    async def go():
        for s, m in (("vm", f"x -Token {tok} -Kind vm"), ("vm", "normal"), ("esxi", "other")):
            await e.store.x("INSERT INTO logs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (1, time.time(), s, "agent", "warning", "h", "", "log", m, 0, "", json.dumps({"SI": [m]})))
        await h.win.load()
        return await e.store.q("SELECT message, attrs FROM logs")
    r = asyncio.run(go())
    assert tok not in str(r) and "-Kind vm" in str(r) and [x["message"] for x in r][1:] == ["normal", "other"]


def test_agent_scripts():
    d = Path(__file__).resolve().parents[1] / "deploy/agents/windows"
    s = (d / "posture.ps1").read_text(encoding="utf-8-sig")
    for bad in ("Set-NetFirewall", "Set-MpPreference", "Set-ItemProperty", "Disable-LocalUser", "Invoke-WebRequest", "Set-SmbServer"):          # 읽기만
        assert bad not in s
    i = (d / "install-agent.ps1").read_text(encoding="utf-8-sig")
    assert i.index("posture.ps1") > i.index("Start-Service fluent-bit")


def test_writes_survive_cancel_and_schema(tmp_path):
    """요청 취소·늦은 schema() 와 쓰기가 겹쳐도 저장이 유실되지 않음"""
    from app.store import Store
    s = Store(str(tmp_path / "x.db"))
    s.schema("CREATE TABLE t(a INTEGER)")

    async def go():
        ok = 0
        for i in range(150):
            c = asyncio.create_task(s.xm("INSERT INTO t VALUES(?)", [(-1,)] * 400))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            c.cancel()
            await s.x("INSERT INTO t VALUES(?)", (i,))
            ok += 1
            s.schema("CREATE TABLE IF NOT EXISTS u(a INTEGER)")
        return ok, (await s.q1("SELECT COUNT(DISTINCT a) n FROM t WHERE a>=0"))["n"]
    assert asyncio.run(go()) == (150, 150)


def test_real_windows_noise(tmp_path):
    """GitHub 의 Windows Server 2022·2025 실로그에서 나온 오탐"""
    from test_v2610_windows import _ev
    from test_v2660_winverdict import HEAD, _detail, _ps
    e, h = _hub(tmp_path)
    w = h.win
    df = HEAD.replace("Windows/SMB/MSFT_SmbShare", "Windows/Defender/MSFT_MpPreference")
    w.handle(_ps(df + "function Set-MpPreference {", "d1", 1, 9))
    w.handle(_ps("$__cmdletization_x = 1 } # .EXTERNALHELP\nSet-MpPreference", "d1", 2, 9))
    w.handle(_ps("$__cmdletization_x = 1 } function Set-MpPreference {", "d2", 5, 9))            # 앞부분을 못 받은 조각
    w.handle(_ps("[PSTypeName('x')] [ValidateNotNull()]", "d3", 4, 9))
    w.handle(_ps('@{\nGUID = "1D"\nAuthor = "PowerShell"\nCmdletsToExport = @("Invoke-Expression", "Get-Date")\n}', "m1"))
    w.handle(_ps("<#\n.SYNOPSIS\n  VCF AIops — Windows 노출 점검", "p1"))
    w.handle(_ps("{ $ErrorActionPreference='Stop'; $f=\"$env:TEMP\\rdp-autoblock.ps1\"; curl.exe -fsSk x", "p2"))
    svc = lambda n, p: ["S", "u", "d", "0", n, p, "0x20", "2", "L"]   # noqa: E731
    w.handle(_ev(4697, svc("cbdhsvc_d2984", "C:\\Windows\\system32\\svchost.exe -k ClipboardSvcGroup -p")))
    w.handle(_ev(7045, ["Evil", "C:\\x\\e.exe", "", "", ""], ch="System", prov="Service Control Manager"))
    w.handle(_ev(4697, svc("evil", "C:\\x\\e.exe")))
    w.handle(_ev(4697, svc("evil_d2984", "C:\\x\\svchost.exe -k a")))
    w.handle(_ev(4698, ["S", "u", "d", "0", "\\AIOps Posture", "<x/>"]))
    d = _detail(h)
    assert {p["sev"] for p in d["ps"]} <= {"info", "warning"} and sorted(p["sev"] for p in d["ps"]) == ["info", "info", "warning"]
    m = [(x["sev"], x["msg"]) for x in d["events"]]
    assert len(m) == 3 and sum("새 서비스" in x[1] for x in m) == 2 and ("info" in [x[0] for x in m]) and not any("cbdhsvc" in x[1] for x in m)
    # 진짜 위험은 그대로: 모듈처럼 꾸민 다운로드 실행, 직접 친 Defender 제외
    w.handle(_ps(df + "IEX (New-Object Net.WebClient).DownloadString('x')", "z1"))
    w.handle(_ps("Add-MpPreference -ExclusionPath C:\\", "z2"))
    w.handle(_ps('@{ GUID = "x" }; Invoke-Expression $a', "z3"))
    assert sum(p["sev"] == "error" for p in _detail(h)["ps"]) == 3
