"""2.77.0 FortiGate VPN — 누가 어디서 접속 중인지, 마지막 접속"""
import asyncio
import time

import fg_nsx_mock as M
from app import fgvpn as V
from app.fortigate import parse_line
from test_v2550_threatmap import _hub
from test_v2590_forti_nsx import _forti, _poll

run = asyncio.run
A, B = "211.36.1.5", "185.220.101.5"


def _log(e, act, user, ip, ts, **k):
    kv = {"tunneltype": "ssl-tunnel", "tunnelip": "10.212.134.200", "group": "vpn-users", **k}
    e.fortigate.handle(parse_line(f'<190>date=2027-01-01 time=00:00:00 devname="FGT" devid="FGT61F" eventtime={int(ts * 1e9)} tz="+0900" logid="0101039947" type="event" subtype="vpn" level="information" vd="root" '
                                  f'action="{act}" remip={ip} user="{user}" ' + " ".join(f'{a}="{b}"' for a, b in kv.items()), "10.0.0.1"))


def test_log_sessions_merge_and_close(tmp_path):
    e, h = _hub(tmp_path)
    t = time.time() - 4000
    _log(e, "tunnel-up", "kim", A, t, tunneltype="ssl-web", tunnelip="(null)")
    _log(e, "tunnel-up", "kim", A, t + 2)                                           # 한 번 접속에 두 줄
    _log(e, "tunnel-up", "N/A", "198.51.100.2", t, tunneltype="ipsec")              # 지점 간 터널은 사람이 아님
    d = run(h.vpn.view())
    assert len(d["now"]) == 1 and d["now"][0]["vip"] == "10.212.134.200" and d["users"][0]["now"] == 1
    _log(e, "tunnel-stats", "kim", A, t + 600, duration=600, sentbyte=1000, rcvdbyte=500)
    _log(e, "tunnel-down", "kim", A, t + 1000, duration=1000, sentbyte=9000, rcvdbyte=1000, reason="User requested termination of service")
    _log(e, "tunnel-down", "kim", A, t + 1001, duration=1001, tunneltype="ssl-web")
    d = run(h.vpn.view())
    assert not d["now"] and len(d["recent"]) == 1
    r = d["recent"][0]
    assert round(r["end"] - r["start"]) == 1000 and r["bytes"] == 10000 and "User requested" in r["reason"]
    u = d["users"][0]
    assert u["user"] == "kim" and u["n"] == 1 and round(u["last"]) == round(t) and u["ip"] == A
    _log(e, "tunnel-down", "lee", A, t + 2000, duration=300)                        # 시작을 못 본 접속도 경과 시간으로 복원
    assert round(next(x for x in run(h.vpn.view())["users"] if x["user"] == "lee")["last"]) == round(t + 1700)


def test_failures_and_old_log_only_sessions(tmp_path):
    e, h = _hub(tmp_path)
    for i in range(12):
        _log(e, "ssl-login-fail", "admin" if i % 2 else "kim", B, time.time() - 10)
    _log(e, "tunnel-up", "kim", A, time.time() - 2 * 86400)
    d = run(h.vpn.view())
    assert d["fails"][0]["ip"] == B and d["fails"][0]["n"] == 12 and set(d["fails"][0]["users"]) == {"admin", "kim"} and not d["fails"][0]["ok"]
    assert not d["now"] and d["users"][0]["fail"] == 6 and d["recent"][0]["end"] == V.LOST      # 로그만으로 이틀째 접속 중이라고 하지 않음


def test_live_list_from_device(tmp_path):
    e, h = _hub(tmp_path)
    c = _forti()
    for x in _poll(c):
        e.fortigate.handle(x)
    e.connectors = [c]
    d = run(h.vpn.view())
    n = {r["user"]: r for r in d["now"]}
    assert set(n) == {"kim", "lee"} and n["kim"]["ip"] == A and n["kim"]["mfa"] is False and n["kim"]["bytes"] == 462000000 and n["lee"]["kind"] == "IPsec" and n["lee"]["vip"] == "10.10.99.3"
    assert abs(n["kim"]["start"] - (M.T0 - 3600)) < 2 and d["devs"][0]["ok"]
    u = {x["user"]: x for x in d["users"]}
    assert "park" in u and u["park"]["n"] >= 5 and not u["park"]["now"] and d["fails"][0]["n"] == 20
    k = len(d["now"]) + len(d["recent"])
    d = run(h.vpn.view())
    assert len(d["now"]) + len(d["recent"]) == k                                   # 다시 읽어도 늘지 않음
    c.fw["vpn_now"] = {"ok": True, "why": "", "ts": time.time() + 200, "kinds": ["SSL"], "rows": []}
    d = run(h.vpn.view())
    assert [r["user"] for r in d["now"]] == ["lee"]                                # 읽지 못한 IPsec 은 끊겼다고 하지 않음


def test_permission_missing_is_told(tmp_path):
    e, h = _hub(tmp_path)
    c = _forti(block=("/monitor/vpn/",))
    _poll(c)
    e.connectors = [c]
    d = run(h.vpn.view())["devs"][0]
    assert d["ok"] is False and d["why"]


def test_parsers_tolerate_shapes():
    now = time.time()
    assert V.parse_ssl(None, now) == [] and V.parse_ssl([1, {"x": 1}], now) == []
    r = V.parse_ssl([{"user_name": "a", "remote_host": "1.1.1.1", "last_login_time": "Mon Jan  4 10:00:00 2027"}], now)[0]
    assert r["start"] == 0 and r["mfa"] is None
    assert V.parse_ipsec([{"name": "site", "rgwy": "1.1.1.1"}, {"name": "d", "username": "b", "rgwy": "2.2.2.2"}], now)[0]["user"] == "b"
