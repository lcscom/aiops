"""2.75.0 여러 서버를 함께 보는 판정·계정 상세·설정 이력·보고서"""
import asyncio
import json
import time

from app import secwatch as SW
from app import triage as TR
from test_v2550_threatmap import _hub
from test_v2610_windows import _fail, _ok
from test_v2710_posture import _p
from test_v2730_linux import A, B, _j
from test_v2740_detail import LINE, _post


def _al(e, cat):
    return [x for x in e.events if x.attrs.get("win_synthetic") and x.attrs["category"] == cat]


def test_lateral_movement(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    for i, host in enumerate(("a1", "a2")):
        w.handle(_j("sshd", f"Failed password for root from 10.0.0.66 port {i + 1} ssh2", i, host))
    assert not _al(e, "lateral-movement")
    w.handle(_fail("10.0.0.66", "administrator", host="a3"))
    x = _al(e, "lateral-movement")
    assert len(x) == 1 and x[0].severity == "error" and "3대" in x[0].message
    w.handle(_j("sshd", "Accepted password for root from 10.0.0.66 port 9 ssh2", 9, "a2"))
    assert [y.severity for y in _al(e, "lateral-movement")] == ["error", "critical"]
    assert any(t["key"] == "lat:10.0.0.66" for t in asyncio.run(h.todo.items()))
    f = asyncio.run(w.watch.fleet())
    assert f["many"][0]["ip"] == "10.0.0.66" and f["many"][0]["hosts"] == 3 and not f["many"][0]["ext"]


def test_slow_spray_and_shared_account(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    for i in range(8):
        w.handle(_j("sshd", f"Failed password for invalid user u{i} from {A} port {i + 1} ssh2", i))
    assert len(_al(e, "password-spray")) == 1 and not _al(e, "brute-force")
    w.handle(_j("sshd", "Accepted publickey for kim from 10.0.0.9 port 5 ssh2", 99))
    for i in range(12):
        w.handle(_j("sshd", f"Failed password for kim from 45.155.205.{i + 1} port 5 ssh2", 200 + i))
    m = [x.message for x in _al(e, "password-spray")]
    assert len(m) == 2 and "kim" in m[1] and "10곳" in m[1]
    n = len(e.events)
    for i in range(12):
        w.handle(_j("sshd", f"Failed password for nobody9 from 45.155.206.{i + 1} port 5 ssh2", 300 + i))
    assert not [x for x in e.events[n:] if "nobody9" in x.message and x.attrs.get("category") == "password-spray"]        # 없는 계정은 알리지 않음


def test_new_country_and_travel(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    cc = {A: "DE", B: "KR", "8.8.8.8": "US"}
    h.geo.country = lambda ip: cc.get(ip, "LAN" if ip.startswith("10.") else "")
    w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 5 ssh2", 1))
    assert "처음 보는 나라" not in _al(e, "external-login")[0].message                       # 첫 로그인은 비교할 것이 없음
    w.handle(_j("sshd", f"Accepted publickey for kim from {A} port 5 ssh2", 2))
    m = " / ".join(x.message for x in _al(e, "external-login")[1:])
    assert "처음 보는 나라" in m and "다른 나라에서 로그인" in m
    s = asyncio.run(w.detail("db01"))["sessions"]
    assert "처음 보는 나라(DE)" in s[0]["msg"] and s[0]["sev"] == "error"
    n = len(e.events)
    asyncio.run(w.set_trust("db01", "8.8.8.8", True, "me"))
    w.handle(_j("sshd", "Accepted publickey for kim from 8.8.8.8 port 5 ssh2", 3))
    assert not [x for x in e.events[n:] if x.attrs.get("win_synthetic")]                      # 내 접속으로 표시한 주소는 조용
    asyncio.run(w.flush())
    w2 = SW.SecWatch(w)
    asyncio.run(w2.load())
    assert w2.cc["db01"] == {"DE", "KR", "US"} and "kim" in w2.real["db01"]


def test_shared_names_do_not_travel_between_servers(tmp_path):
    """root·administrator 는 서버마다 다른 사람일 수 있어 같은 서버 안에서만 비교"""
    e, h = _hub(tmp_path)
    h.geo.country = lambda ip: {A: "DE", B: "KR"}.get(ip, "")
    h.win.handle(_j("sshd", f"Accepted publickey for root from {B} port 5 ssh2", 1, "s1"))
    h.win.handle(_j("sshd", f"Accepted publickey for root from {A} port 5 ssh2", 2, "s2"))
    assert not [x for x in e.events if "다른 나라" in x.message]


def test_log_silence(tmp_path):
    e, h = _hub(tmp_path)
    w, now = h.win, time.time()
    w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 5 ssh2", 1))
    st = {"state": "stale"}
    e.agents = type("R", (), {"list": lambda s: [{"host": "db01", "kind": "vm", "os": "linux", "state": st["state"], "last_seen": now + 60, "last_heartbeat": None}], "items": {}})()
    w.watch.tick(now + 120)
    assert not _al(e, "log-silence")
    w.watch.tick(now + 700)
    w.watch.tick(now + 760)
    assert len(_al(e, "log-silence")) == 1
    st["state"] = "ok"


def test_account_and_history_and_report(tmp_path):
    e, h = _hub(tmp_path)
    w, now = h.win, time.time()
    w.handle(_ok(B, "WEB01\\Kim"))
    w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 5 ssh2", 1))
    w.handle(_j("sshd", f"Failed password for invalid user =cmd|calc from {A} port 5 ssh2", 2))
    w.handle(_j("sshd", f"Failed password for kim from {A} port 6 ssh2", 3))
    w.handle(_j("useradd", "new user: name=<script>x, UID=1002, GID=1002, home=/h, shell=/bin/bash, from=x", 20))
    _post(w, LINE, now - 100)
    _post(w, LINE.replace("ssh_permitrootlogin=yes", "ssh_permitrootlogin=no").replace("fw=none", "fw=ufw").replace("admins=kim", "admins=eve,kim"), now - 50)
    a = asyncio.run(w.watch.account("Kim"))
    x = {r["host"]: r for r in a["hosts"]}
    assert x["web01"]["ok"] == x["db01"]["ok"] == 1 and x["db01"]["admin"] and x["db01"]["pwage"] == 400 and x["db01"]["keys"] == 1 and x["db01"]["fail_ips"] == 1 and a["ips"] == 1
    assert not asyncio.run(w.watch.account("ki%"))["hosts"]
    c = asyncio.run(w.watch.history("db01"))
    assert {(r["what"], r["sev"]) for r in c} == {("SSH root 로그인", "good"), ("서버 방화벽", "good"), ("관리자 추가", "bad")}
    d = asyncio.run(w.detail("db01"))
    r = TR.to_html(d, c, "me")
    assert "<script>x" not in r and "&lt;script&gt;x" in r and "관리자 추가" in r and "서버 보안 보고서" in r
    assert all(q["posture_ts"] or q["host"] == "web01" for q in asyncio.run(w.watch.fleet())["hosts"])
    f = {q["host"]: q for q in asyncio.run(w.watch.fleet())["hosts"]}
    assert f["db01"]["fw"] is True and f["db01"]["auth"] == {"ok": False, "text": "비밀번호"} and f["web01"]["fw"] is None
    v = TR.to_csv({**d, "events": [{"ts": now, "kind": "account", "sev": "info", "user": "=1+1", "ip": "", "msg": "@x"}]}, c)
    assert "'=1+1" in v and "'@x" in v


def test_diff_windows_and_unreadable():
    from app import winposture as WP
    a, b = WP.clean(_p()), WP.clean(_p())
    assert SW.diff(a, a) == []
    b["fw"]["Public"], b["av"]["rt"], b["rdp"]["nla"] = False, False, False
    a["fw"]["Public"], a["av"]["rt"], a["rdp"]["nla"] = True, True, True
    assert {(x[0], x[3]) for x in SW.diff(a, b)} == {("방화벽(Public)", "bad"), ("실시간 백신", "bad"), ("NLA", "bad")}
    assert all(x[3] == "good" for x in SW.diff(b, a))
    c = {**a, "rdp": None, "av": None}
    assert SW.diff(a, c) == []                                                              # 못 읽은 것은 변경이 아님
    assert isinstance(SW.summary(a), dict) and json.dumps(SW.summary(a))
