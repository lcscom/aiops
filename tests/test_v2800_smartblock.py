"""2.80.0 나라별 기준 · 대역 자동 · 재범 기간 · 미리보기 · 추이"""
import asyncio
import time

from test_v2550_threatmap import _hub
from test_v2610_windows import _fail, _ok

run = asyncio.run


def test_defender_module_tail_is_not_alarm(tmp_path):
    """Windows Server 2022 실로그 — Defender 모듈 정의의 뒷조각만 온 경우"""
    from test_v2660_winverdict import _detail, _ps
    _, h = _hub(tmp_path)
    t = "throw } } # .EXTERNALHELP MSFT_MpPreference.cdxml-Help.xml } Microsoft.PowerShell.Core\\Export-ModuleMember -Function 'Add-MpPreference' -Alias '*' function Remove-MpPreference {"
    h.win.handle(_ps(t, "k1", 6, 9))
    assert not [p for p in _detail(h)["ps"] if p["sev"] == "error"]
    h.win.handle(_ps(t + " Add-MpPreference -ExclusionPath C:\\", "k1", 7, 9))                  # 같은 블록 안이라도 실제로 쓰면 경보
    h.win.handle(_ps("function Add-MpPreference { } ; Set-MpPreference -DisableRealtimeMonitoring 1", "k2", 2, 2))
    assert sum(p["sev"] == "error" for p in _detail(h)["ps"]) == 2

CC = {"88.214.25.": "HK", "211.36.1.": "KR", "45.155.205.": "RU"}


def _h(tmp_path):
    _, h = _hub(tmp_path)
    h.geo.country = lambda ip: next((c for p, c in CC.items() if ip.startswith(p)), "")
    return h


def _items(h):
    return {x["ip"]: x for x in run(h.fwb.state("web01"))["items"]}


def _go(h):
    run(h.win.flush())
    run(h.fwb.sweep())
    run(h.fwb.tick())
    run(h.fwb.sweep())


def test_foreign_once_domestic_n(tmp_path):
    h = _h(tmp_path)
    h.win.handle(_ok("45.155.205.9", "kim"))
    run(h.win.flush())
    run(h.fwb.set_rule("web01", 5, "me", ("KR",), False))
    for ip in ("88.214.25.1", "211.36.1.5", "9.9.9.9", "45.155.205.9"):
        h.win.handle(_fail(ip, "x"))
    run(h.fwb.tick())
    assert set(_items(h)) == {"88.214.25.1"}                            # 국내·나라 모름은 보통 기준, 로그인한 적 있는 외국 주소는 안 막음
    assert "나라 밖" in _items(h)["88.214.25.1"]["note"]
    h.fwb.rules = None                                                  # 재시작 — 설정이 남아 있음
    h.fwb.opt = {}
    h.win.handle(_fail("88.214.25.2", "x"))
    _go(h)
    assert set(_items(h)) == {"88.214.25.1", "88.214.25.2"}
    s = run(h.fwb.state("web01"))
    assert s["cc"] == ["KR"] and not s["net"] and s["auto"] == 5


def test_auto_range_foreign_only_and_respects_human(tmp_path):
    h = _h(tmp_path)
    run(h.win.flush())
    for i in range(1, 4):
        for _ in range(3):
            for p in ("88.214.25.", "211.36.1.", "9.9.9."):
                h.win.handle(_fail(f"{p}{i}", "x"))
    run(h.win.flush())
    run(h.fwb.set_rule("web01", 3, "me", (), True))
    _go(h)
    assert {x for x in _items(h) if "/" in x} == {"88.214.25.0/24"} and len(_items(h)) == 10
    run(h.fwb.remove("web01", ["88.214.25.0/24"], "me"))
    run(h.fwb.store.x("DELETE FROM win_block_free"))
    _go(h)
    assert "88.214.25.0/24" not in _items(h)                           # 사람이 푼 대역은 다시 저절로 막지 않음


def test_repeat_offender_longer(tmp_path):
    h = _h(tmp_path)
    ip, got = "88.214.25.1", []
    h.win.handle(_fail(ip, "x"))
    run(h.win.flush())
    run(h.fwb.set_rule("web01", 3, "me"))

    def again():
        run(h.fwb.store.x("UPDATE win_block SET expires=1"))
        for _ in range(3):
            h.win.handle(_fail(ip, "x"))
        run(h.fwb.tick())
        return round((_items(h)[ip]["expires"] - time.time()) / 86400)
    got = [again(), again(), again()]
    assert got[:2] == [30, 90] and got[2] > 10000
    run(h.fwb.remove("web01", [ip], "me"))
    assert again() == 30                                                # 사람이 풀면 처음부터


def test_preview_is_read_only_and_finds_self_lockout(tmp_path):
    h = _h(tmp_path)
    now = time.time()
    hr = int(now // 3600)
    run(h.win.flush())
    h.win.handle(_fail("211.36.1.5", "kim"))
    h.win.handle(_fail("10.0.0.5", "kim"))
    run(h.win.flush())
    put = lambda ip, ago, n: run(h.fwb.store.x("INSERT INTO win_fail VALUES(?,?,?,?,?)", (hr - ago, "web01", ip, n, "")))   # noqa: E731
    log = lambda ip, ago: run(h.fwb.store.x("INSERT INTO win_event(ts,host,kind,user,ip,sev,eid,msg,sid) VALUES(?,?,?,?,?,?,?,?,?)", (now - ago * 3600, "web01", "login", "kim", ip, "info", "4624", "", "")))   # noqa: E731
    for a in range(100, 90, -1):
        put("88.214.25.1", a, 2)                                       # 하루 안에 20번
    for a in (300, 250, 200):
        put("45.155.205.1", a, 1)                                      # 이틀에 한 번꼴 — 나라 기준에만 걸림
    put("211.36.1.9", 50, 7)                                           # 본인: 7번 틀리고 1시간 뒤 성공
    log("211.36.1.9", 49)
    put("211.36.1.8", 50, 7)                                           # 이미 성공한 적 있는 주소
    log("211.36.1.8", 90)
    p = run(h.fwb.preview("web01"))
    r = {(x["n"], bool(x["cc"])): x for x in p["rows"]}
    assert p["ips"] == 5 and p["total"] == 20 + 3 + 14 + 1
    assert r[3, False]["hit"] == 2 and r[3, False]["saved"] == 16 and r[3, False]["known"] == 1
    assert [s["ip"] for s in r[5, False]["self"]] == ["211.36.1.9"] and r[10, False]["nself"] == 0 and r[30, False]["hit"] == 0
    assert r[30, True]["hit"] == 2 and r[30, True]["saved"] == 18 + 2
    assert not _items(h) and not run(h.fwb._rules())                   # 아무것도 바꾸지 않음
    t = run(h.fwb.trend("web01"))
    assert len(t) == 30 and sum(x["fail"] for x in t) == p["total"] + 1
