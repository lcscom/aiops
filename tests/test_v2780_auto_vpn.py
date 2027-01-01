"""2.78.0 자동 차단 · Linux 차단 · 차단 효과 · VPN 경보와 서버 로그인 연결"""
import asyncio
import subprocess
import time
from pathlib import Path

from app.winblock import sign
from test_v2550_threatmap import _hub
from test_v2610_windows import _fail, _ok
from test_v2770_vpn import _log

ROOT = Path(__file__).resolve().parents[1]
A, B, C = "185.220.101.5", "45.155.205.7", "211.36.1.5"
run = asyncio.run


def _ips(h):
    return {x["ip"]: x for x in run(h.fwb.state("web01"))["items"]}


def test_auto_block_live_and_skips_mine(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_ok(B, "kim"))
    run(h.win.flush())
    for _ in range(9):
        h.win.handle(_fail(A, "admin"))
    run(h.win.flush())
    run(h.fwb.tick())
    assert not _ips(h)                                                                 # 기본은 꺼짐
    run(h.fwb.set_rule("web01", 5, "me"))                                              # 켜면 지난 24시간 기록부터
    run(h.fwb.tick())
    x = _ips(h)[A]
    assert x["by"] == "자동" and "9회" in x["note"] and time.time() + 29 * 86400 < x["expires"] < time.time() + 31 * 86400
    for _ in range(6):
        h.win.handle(_fail(B, "kim"))
        h.win.handle(_fail("198.51.100.9", "x"))
        h.win.handle(_fail("10.0.0.9", "x"))
    run(h.fwb.tick())
    assert B not in _ips(h) and "10.0.0.9" not in _ips(h)                              # 로그인한 적 있는 주소·내부 주소는 저절로 막지 않음
    run(h.win.flush())
    run(h.fwb.remove("web01", [A]))
    run(h.fwb.sweep())
    run(h.fwb.tick())
    assert A not in _ips(h)                                                            # 사람이 푼 것을 지난 기록으로 되돌리지 않음
    for _ in range(5):
        h.win.handle(_fail(A, "admin"))
    run(h.fwb.tick())
    assert A in _ips(h)                                                                # 푼 뒤 다시 틀리면 막음
    run(h.fwb.set_rule("WEB01", 0, "me"))
    assert run(h.fwb.state("web01"))["auto"] == 0


def test_effect_after_block(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_fail(A, "admin"))
    run(h.win.flush())
    run(h.fwb.add("web01", [A, "45.10.1.1"], 0, "", "me", False))
    run(h.fwb.store.x("UPDATE win_block SET added=added-10800"))
    x = _ips(h)
    assert x[A]["after"] == 1 and x["45.10.1.1"]["after"] == 0


def _alerts(got):
    m = [x.message for x in got if x.attrs.get("fg_synthetic") and x.attrs["category"] == "vpn-access"]
    got.clear()
    return m


def test_vpn_alerts(tmp_path):
    e, h = _hub(tmp_path)
    got = []
    h._push = got.append
    cc = {A: "DE", C: "KR", "211.36.1.6": "KR"}
    h.geo.country = lambda ip: cc.get(ip, "")
    now = time.time()
    _log(e, "tunnel-up", "kim", C, now - 90 * 86400)
    _log(e, "tunnel-down", "kim", C, now - 90 * 86400 + 600, duration=600)
    _log(e, "tunnel-up", "lee", A, now - 5)                                           # 첫 기록은 비교할 것이 없어 알리지 않음
    run(h.vpn.tick(now))
    assert not list(_alerts(got))
    _log(e, "tunnel-up", "kim", A, now - 5)
    run(h.vpn.tick(now))
    m = list(_alerts(got))
    assert len(m) == 2 and any("처음 보는 나라" in x and "KR" in x for x in m) and any("일 만에 접속" in x for x in m), m
    _log(e, "tunnel-up", "kim", C, now - 2)
    run(h.vpn.tick(now))
    assert ["여러 곳에서 동시에" in x for x in _alerts(got)] == [True]
    _log(e, "tunnel-up", "lee", C, now - 40000)                                       # 지난 로그를 나중에 받은 것
    run(h.vpn.tick(now))
    assert not list(_alerts(got))


def test_vpn_to_server_login(tmp_path):
    e, h = _hub(tmp_path)
    t = time.time() - 300
    _log(e, "tunnel-up", "=kim", C, t, tunnelip="10.212.134.200")
    h.win.handle(_ok("10.212.134.200", "administrator"))
    h.win.handle(_ok("10.212.134.201", "administrator"))
    run(h.win.flush())
    d = run(h.vpn.view())
    assert [(s["host"], s["user"]) for s in d["now"][0]["servers"]] == [("web01", "WEB01\\administrator")]
    v = run(h.win.detail("web01"))["vpn"]
    assert [(k.split("|")[0], x["user"], x["from"]) for k, x in v.items()] == [("10.212.134.200", "=kim", C)]
    u = run(h.vpn.user("=KIM", ""))
    assert u["n"] == 1 and sum(u["hod"]) == 1 and u["servers"][0]["host"] == "web01" and run(h.vpn.user("none", "")) is None
    c = run(h.vpn.csv())
    assert "web01(WEB01\\administrator)" in c and "'=kim" in c and "\n=kim" not in c and ",=kim" not in c


def test_linux_script_hmac_and_address_filter():
    f = ROOT / "deploy/agents/linux/ip-block.sh"
    assert b"\r" not in f.read_bytes()
    key, msg = "aiops_blk_" + "aB3-_" * 8 + "xyz", "abc\nrev 0123456789ab\n1.2.3.4 9999999999 0\n"
    sh = f"""export LC_ALL=C; eval "$(sed -n '/^hexsum()/,/^has()/p' '{f}')"
hmac '{key}' "$1"; for a in 8.8.8.8 2a00:1::5 10.0.0.1 999.1.1.1 1.1.1.0/24 fe80::1 ::1 192.168.1.1 100.64.0.1 '1.1.1.1;x'; do is_public "$a" && echo "$a"; done; true"""
    o = subprocess.run(["bash", "-c", sh, "x", msg], capture_output=True, text=True, timeout=60).stdout.split()
    assert o == [sign(key, msg), "8.8.8.8", "2a00:1::5"]


def test_sudo_log_without_process_name_is_not_trusted():
    from types import SimpleNamespace as N

    from app.linuxsec import genuine
    g = lambda **a: genuine(N(attrs={"ident": "sudo", **a}))   # noqa: E731
    assert g() and g(comm="sudo", uid="1000") and g(uid="0")
    assert not g(comm="logger", uid="1000") and not g(uid="1000")                      # logger 가 이름을 읽히기 전에 끝난 경우
