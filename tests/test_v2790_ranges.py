"""2.79.0 대역 차단 · 모든 서버에 함께 · VPN 자동 차단 · 이력"""
import asyncio
import re
import subprocess
import time
from pathlib import Path

from app.winblock import sign
from test_v2550_threatmap import _hub
from test_v2610_windows import _fail, _ok
from test_v2770_vpn import _log

ROOT = Path(__file__).resolve().parents[1]
NET, A, B = "88.214.25.0/24", "88.214.25.121", "88.214.25.122"
run = asyncio.run


def _pull(h, i, key, rev="-", c=0, k="", v="2"):
    n = "a" * 32
    return run(h.fwb.pull(i, {"n": n, "r": rev, "c": str(c), "o": "", "k": k, "v": v, "s": sign(key, f"{n}|{rev}|{c}||{k}" + ("|2" if v else ""))}, "10.0.0.5"))


def _items(h, host="web01"):
    return {x["ip"]: x for x in run(h.fwb.state(host))["items"]}


def _host(h, name):
    i, key = run(h.fwb.enroll(name, "me"))
    _pull(h, i, key)
    return i, key


def test_range_guards_and_old_agent(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_fail(A, "x"))
    h.win.handle(_ok("45.155.205.7", "kim"))
    run(h.win.flush())
    r = run(h.fwb.add("web01", [NET, "45.155.205.9/24", "10.0.0.0/24", "88.214.0.0/16", "0.0.0.0/0", "2001:db8::/32"], 0, "", "me", False))
    assert r["added"] == [NET] and list(r["confirm"]) == ["45.155.205.0/24"] and len(r["skipped"]) == 4
    assert run(h.fwb.add("web01", [NET], 0, "", "me", False, viewer=A))["confirm"]                     # 보고 있는 사람이 그 대역
    i, key = run(h.fwb.enroll("web01", "me"))
    t = _pull(h, i, key, v="")
    assert NET not in t and _items(h)[NET]["st"] == "old"                                            # 이전 프로그램에는 보내지 않고 '차단됨'이라고도 하지 않음
    t = _pull(h, i, key)
    assert f"\n{NET} 9999999999 0\n" in t
    _pull(h, i, key, re.search(r"rev (\w+)", t).group(1), 1)
    assert _items(h)[NET]["st"] == "on"
    _pull(h, i, key, re.search(r"rev (\w+)", t).group(1), 0, NET)
    assert _items(h)[NET]["st"] == "hold"


def test_auto_block_respects_range_and_free(tmp_path):
    _, h = _hub(tmp_path)
    for _ in range(6):
        h.win.handle(_fail(A, "x"))
    run(h.win.flush())
    run(h.fwb.add("web01", [NET], 0, "", "me", False))
    run(h.fwb.set_rule("web01", 5, "me"))
    run(h.fwb.tick())
    assert set(_items(h)) == {NET}                                                                     # 이미 대역으로 막힌 주소를 또 넣지 않음
    run(h.fwb.remove("web01", [NET], "me"))
    run(h.fwb.sweep())
    run(h.fwb.tick())
    assert not _items(h)
    run(h.fwb.add("web01", [NET], 0, "", "me", False))
    run(h.fwb.store.x("UPDATE win_block SET added=added-10800"))
    assert _items(h)[NET]["after"] == 6


def test_share_to_all_servers(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_ok(B, "kim", host="db01"))
    h.win.handle(_fail(A, "x"))
    run(h.win.flush())
    hosts = {x.lower() for x in h.win.hosts}
    assert "web01" in hosts
    _host(h, "web01")
    _host(h, "db01")
    run(h.fwb.add("web01", [A], 0, "", "me", False))
    assert not _items(h, "db01")                                                                       # 기본은 그 서버에만
    run(h.fwb.config(True, None, "me"))
    assert set(_items(h, "db01")) == {A}
    r = run(h.fwb.add("web01", ["45.10.1.1", B], 0, "", "me", True))
    assert r["shared"] == 1 and "45.10.1.1" in _items(h, "db01")
    _host(h, "new01")
    run(h.fwb.sweep())
    assert {A, "45.10.1.1"} <= set(_items(h, "new01"))                                                 # 나중에 연결한 서버도
    run(h.fwb.remove("new01", [A], "me"))
    assert all(A not in _items(h, x) for x in ("web01", "db01", "new01"))
    run(h.fwb.sweep())
    assert A not in _items(h, "web01")
    b = run(h.fwb.board())
    assert b["share"] and b["log"][0]["act"] == "free" and b["log"][0]["by"] == "me" and "2대" in b["log"][0]["note"]
    r = run(h.fwb.add_all(["45.10.1.2", "10.0.0.1"], 0, "", "me"))
    assert r["hosts"] == 3 and r["added"] == ["45.10.1.2"] and "10.0.0.1" in r["skipped"]


def test_vpn_auto_block(tmp_path):
    e, h = _hub(tmp_path)
    now = time.time()
    for _ in range(12):
        _log(e, "ssl-login-fail", "admin", A, now - 5)
        _log(e, "ssl-login-fail", "kim", "211.36.1.5", now - 5)
    _log(e, "tunnel-up", "kim", "211.36.1.5", now - 5)
    run(h.vpn.tick(now))
    run(h.fwb.config(None, 10, "me"))
    b = {r["ip"]: r for r in run(h.resp.blocks())}
    assert set(b) == {A} and b[A]["by"] == "자동" and b[A]["expires"] > now + 29 * 86400               # 접속에 성공한 적 있는 주소는 빼고
    d = run(h.vpn.view())
    assert d["auto"] == 10 and not d["feed"]["on"] and next(f for f in d["fails"] if f["ip"] == A)["blocked"] == 1
    run(h.resp.unblock([A], "me"))
    run(h.fwb.sweep())
    assert not run(h.resp.blocks())                                                                    # 사람이 푼 것을 지난 기록으로 되돌리지 않음
    r = run(h.resp.block([NET, "211.36.1.0/24", "10.0.0.0/24"], 0, "", "me"))
    assert r["added"] == [NET] and len(r["skipped"]) == 2
    assert next(f for f in run(h.vpn.view())["fails"] if f["ip"] == A)["blocked"] == 2 and NET in run(h.resp.feed_ips())


def test_linux_cover():
    f = ROOT / "deploy/agents/linux/ip-block.sh"
    sh = f"""eval "$(sed -n '/^cover()/,/^}}/p;/^has()/p' '{f}')"
t() {{ cover "$1" "$2" && printf 1 || printf 0; }}
t 1.2.3.0/24 ' 9.9.9.9 1.2.3.4 '; t 1.2.3.0/24 '1.2.3.4'; t 1.2.3.0/24 ' 11.2.3.4 1.2.34.5 '; t 1.2.3.4 ' 1.2.3.45 '; t 1.2.3.4 ' 1.2.3.4 '; t 1.2.3.0/24 ''"""
    assert subprocess.run(["bash", "-c", sh], capture_output=True, text=True, timeout=30).stdout == "110010"
