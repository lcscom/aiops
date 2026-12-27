"""2.56.0 위협 이력·공격 IP 상세·표적 VM·급증 경보·차단 목록·보고서"""
import asyncio
import json
import time
from types import SimpleNamespace as NS

from test_v2550_threatmap import _alert, _ev, _hub

run = asyncio.run
PF = "5,,,1,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{s},{d},5000,{p},0,S"


def _vc(e, vms):
    e.connectors = [NS(type="vcenter", name="vc1", topology={"vms": vms})]


def test_persist_and_ip_detail_with_vm(tmp_path):
    e, h = _hub(tmp_path)
    _vc(e, {"web01": {"ips": ["10.1.1.5"], "host": "esx01", "cluster": "cl1"}})
    ev = h.handle(_ev("suricata", _alert("45.1.2.3", action="allowed")))
    assert ev.attrs["vm"] == "web01" and "VM web01" in ev.message and ev.attrs["direction"] == "inbound"
    for _ in range(4):
        h.handle(_ev("filterlog", PF.format(s="45.1.2.3", d="10.1.1.5", p=22)))
    d = run(h.hist.ip_detail("45.1.2.3"))
    assert (d["block"], d["alert"], d["cc"], d["active_days"]) == (4, 1, "US", 1)
    p = d["peers"][0]
    assert p["vm"] == "web01" and p["cluster"] == "cl1" and p["dir"] == "in" and set(p["ports"]) == {"22", "443"}
    h.handle(_ev("filterlog", PF.format(s="45.1.2.3", d="10.1.1.5", p=22)))          # 같은 시간에 다시 쓰면 누적(덮어쓰지 않음)
    assert run(h.hist.ip_detail("45.1.2.3"))["block"] == 5
    e2 = NS(store=e.store, connectors=[], fortigate=None)                             # 재시작 뒤에도 남고 이어서 쌓임
    from app.threatmap import ThreatHub
    h2 = ThreatHub(e2, {}, str(tmp_path))
    h2.record("45.1.2.3", "block", "filterlog")
    assert run(h2.hist.ip_detail("45.1.2.3"))["block"] == 6


def test_outbound_detection_marks_internal_host(tmp_path):
    e, h = _hub(tmp_path)
    ev = h.handle(_ev("suricata", _alert("10.1.1.9", action="allowed", dst="77.1.1.1")))
    assert ev.attrs["direction"] == "outbound" and "내부에서 나가는" in ev.message
    t = run(h.hist.history(7))["targets"]
    assert t[0]["peer"] == "10.1.1.9" and t[0]["dir"] == "out" and t[0]["alert"] == 1 and t[0]["kind"] == "internal"


def test_port_scan_does_not_bloat_pairs(tmp_path):
    e, h = _hub(tmp_path)
    for p in range(300):
        h.handle(_ev("filterlog", PF.format(s="45.1.2.3", d="10.1.1.5", p=1000 + p)))
    run(h.hist.flush())
    rows = run(e.store.q("SELECT dport, block FROM threat_pair"))
    assert len(rows) == 21 and sum(r["block"] for r in rows) == 300 and [r["block"] for r in rows if r["dport"] == "기타"] == [280]


def test_allow_only_ip_is_not_stored(tmp_path):
    e, h = _hub(tmp_path)
    h.record("45.7.7.7", "allow", "suricata")
    run(h.hist.flush())
    assert run(e.store.q("SELECT * FROM threat_ip")) == [] and run(e.store.q1("SELECT allow FROM threat_cc"))["allow"] == 1


def _base(e, hours, block, demo=0):
    h = int(time.time() // 3600)
    run(e.store.xm("INSERT INTO threat_cc VALUES(?,?,?,?,?,?)", [(h - i, "US", demo, block, 0, 0) for i in range(2, 2 + hours)]))


def test_surge_once_and_recovery(tmp_path):
    e, h = _hub(tmp_path, {"surge_min": 50, "surge_factor": 3})
    _base(e, 30, 40)
    now = time.time()
    h.record("45.1.1.1", "block", "filterlog", n=119)
    run(h.hist.check_surge(now))
    assert not e.events                                                                # 40×3=120 미만
    h.record("45.1.1.1", "block", "filterlog", n=1)
    run(h.hist.check_surge(now))
    run(h.hist.check_surge(now))
    assert len(e.events) == 1 and "3.0배" in e.events[0].message and "45.1.1.1(120)" in e.events[0].message and "US(120)" in e.events[0].message
    assert e.events[0].attrs["force_anomaly"] == 1
    h.hist.tcur, h.hist.tmin = [10, 0], type(h.hist.tmin)(maxlen=60)
    run(h.hist.check_surge(now))
    assert "급증 끝" in e.events[1].message and not h.hist.surge


def test_surge_needs_history_and_ignores_demo_rows(tmp_path):
    e, h = _hub(tmp_path, {"surge_min": 1})
    _base(e, 40, 1, demo=1)
    _base(e, 10, 1)
    h.record("45.1.1.1", "block", "filterlog", n=5000)
    run(h.hist.check_surge(time.time()))
    assert not e.events and h.hist.base["hours"] == 10


def test_minute_window_slides(tmp_path):
    e, h = _hub(tmp_path)
    hh = h.hist
    h.record("45.1.1.1", "block", "filterlog", n=7)
    assert hh.last60() == (7, 0)
    hh.tmin.append((hh.minute - 70, 1000, 0))                                      # 60분보다 오래된 분은 제외
    assert hh.last60() == (7, 0)


def test_blocklist_excludes_and_formats(tmp_path):
    e, h = _hub(tmp_path, {"allow_ips": "91.2.0.0/16, bad-value"})
    assert h.cfg["allow_ips"] == ["91.2.0.0/16"]
    for ip, k in (("45.1.1.1", 30), ("91.2.3.4", 30), ("77.5.5.5", 30), ("118.1.1.1", 5), ("2001:db8::9", 40), ("US-198.18.1.1", 50)):
        h.record(ip, "block", "filterlog", n=k, sig="=HYPERLINK(1)" if ip == "45.1.1.1" else "", cc="US" if ip.startswith("US-") else "")
    h.portal("ok", "77.5.5.5", "RU")
    h.record("10.0.0.9", "block", "filterlog", n=99)
    b = run(h.hist.blocklist(24, 20))
    # 2001:db8::/32 는 문서용 예약 대역이라 내부로 분류
    assert [r["ip"] for r in b["items"]] == ["45.1.1.1"] and b["skipped"]["allow"] == 1 and b["skipped"]["portal"] == 1 and b["skipped"]["demo"] == 1
    assert h.hist.render(b, "txt")[0] == "45.1.1.1\n"
    assert "'=HYPERLINK" in h.hist.render(b, "csv")[0]                              # 엑셀 수식 주입 방지
    b["items"].append({**b["items"][0], "ip": "2606:4700::1"})
    f = h.hist.render(b, "fortigate")[0]
    assert "set subnet 45.1.1.1 255.255.255.255" in f and "set ip6 2606:4700::1/128" in f and "config firewall policy" not in f


def test_fortigate_minute_not_double_counted(tmp_path):
    from collections import Counter
    e, h = _hub(tmp_path)
    fg = e.fortigate
    h.hist._fortigate()
    fg.deny_src.append(Counter({"45.5.5.5": 9}))
    fg.minute += 1
    h.hist._fortigate()
    h.hist._fortigate()
    fg.ips[("ips", "s", "77.1.1.1")] = {"srcip": "77.1.1.1", "subtype": "ips", "last_dst": "10.1.1.1", "count": 3, "action": "dropped", "country": "Russian Federation", "sig": "s", "dst": {"10.1.1.1"}}
    h.hist._fortigate()
    fg.ips[("ips", "s", "77.1.1.1")]["count"] = 5
    h.hist._fortigate()
    assert run(h.hist.ip_detail("45.5.5.5"))["block"] == 9
    d = run(h.hist.ip_detail("77.1.1.1"))
    assert d["block"] == 5 and d["cc"] == "RU" and d["peers"][0]["peer"] == "10.1.1.1"


def test_prune_and_demo_cleanup(tmp_path):
    e, h = _hub(tmp_path, {"history_days": 2})
    hr = int(time.time() // 3600)
    run(e.store.xm("INSERT INTO threat_ip VALUES(?,?,?,?,?,?,?,?)", [(hr - 72, "45.1.1.1", "US", 1, 0, 0, "x", ""), (hr, "45.1.1.2", "US", 1, 0, 0, "x", ""), (hr, "US-198.18.0.1", "US", 1, 0, 0, "x", "")]))
    run(h.hist.prune(time.time()))
    assert [r["ip"] for r in run(e.store.q("SELECT ip FROM threat_ip"))] == ["45.1.1.2"]


def test_report_and_week_map_and_api(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.api_threat import build_router
    from app.reports import Reporter
    e, h = _hub(tmp_path)
    h.handle(_ev("suricata", _alert("45.1.2.3", action="allowed", sig="ET <b>x</b>")))
    rp = run(h.hist.report(time.time() - 7 * 86400, time.time()))
    out = Reporter.render_extended({"threats": rp})
    assert "외부 위협" in out and "&lt;b&gt;" in out and "<b>x</b>" not in out and "비교할 이전 기간 자료 없음" in out

    async def audit(*a, **k):
        pass
    app = FastAPI()
    app.include_router(build_router(e, h, None, lambda r: {"user": "a"}, audit))
    c = TestClient(app)
    d = c.get("/api/security/dashboard?minutes=10080").json()
    assert d["minutes"] == 10080 and d["map"]["countries"][0]["cc"] == "US" and d["map"]["ips"][0]["ip"] == "45.1.2.3" and d["signatures"][0]["window"] == 1
    assert c.get("/api/security/threats/ip?ip=45.1.2.3").json()["alert"] == 1
    assert c.get("/api/security/threats/ip?ip=%27%20or%201").status_code == 400
    r = c.get("/api/security/threats/blocklist?min=1&fmt=txt")
    assert r.text == "45.1.2.3\n" and "attachment" in r.headers["content-disposition"]
    assert c.get("/api/security/threats/blocklist?fmt=sh").status_code == 400
    assert json.dumps(c.get("/api/security/threats/history").json())


def test_empty_report_is_omitted(tmp_path):
    e, h = _hub(tmp_path)
    assert run(h.hist.report(time.time() - 86400, time.time())) is None
