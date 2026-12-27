"""2.59.0 FortiGate REST 대시보드 수집·syslog 중복 방지·NSX 포트 트래픽·opID 묶음·지도 날짜변경선"""
import asyncio
import json
import re
import time
from pathlib import Path

import httpx

import fg_nsx_mock as M
from test_v2550_threatmap import _hub


def _tr(fn, strip, block=()):
    def h(req):
        from urllib.parse import parse_qs
        p = req.url.path[len(strip):]
        r = 404 if any(b in p for b in block) else fn(p, parse_qs(req.url.query.decode()))
        return httpx.Response(r if isinstance(r, int) else 200, json={} if isinstance(r, int) else json.loads(json.dumps(r)))
    return httpx.MockTransport(h)


def _forti(block=()):
    from app.connectors.fortigate import FortiGateConnector
    c = FortiGateConnector({"name": "fg", "host": "fg", "api_token": "t"}, None)
    c._http = httpx.AsyncClient(base_url="https://fg", transport=_tr(M.fg, "/api/v2", block))
    return c


def _poll(c, monkeypatch=None):
    async def go():
        real = asyncio.sleep
        asyncio.sleep = lambda s: real(0)
        try:
            await c.login()
            return await c.poll()
        finally:
            asyncio.sleep = real
    return asyncio.run(go())


def test_fortigate_fills_dashboard_on_first_poll(tmp_path):
    e, h = _hub(tmp_path)
    c = _forti()
    evs = _poll(c)
    e.connectors = [c]
    assert len(evs) >= 60 and all(x.attrs["fg_rest"] for x in evs)
    for x in evs:
        e.fortigate.handle(x)
    h._forti_flows(time.time())
    d = h.snapshot(60)
    dev = d["devices"][0]
    assert dev["cores"] == 8 and dev["wan"] == "wan1" and len(dev["cpu_series"]) >= 20 and dev["temps"][0]["c"] == 52.0
    f = d["forti"]
    assert f["totals"]["denied"] == 60 and f["detected"] == 2 and f["passed"] == 1
    x = f["devices"][0]
    assert x["policies"][0]["name"] == "internal-to-wan" and x["ipsec"][1]["up"] == 0 and x["banned"][0]["ip"] == "45.77.10.4" and x["license"]["ips"]["status"] == "licensed"
    t = " ".join(a["title"] for a in x["advice"])
    assert "기본 차단 로그" in t and "심각도 필터" in t and "허용 정책 1개 / 2개" in t
    assert [i for i in x["items"] if i["key"] == "sdwan"][0]["why"].startswith("권한 없음")
    m = d["map"]["totals"]
    assert m["block"] == 61 and m["alert"] == 1 and m["allow"] == 200
    assert {s["src"] for s in d["signatures"]} == {"fortigate"}
    assert not any("스캔" in x.message for x in e.events)
    assert h.snapshot(1440)["map"]["totals"]["block"] == 61
    assert not _poll(c)                                                     # 같은 로그를 다시 내보내지 않음
    json.dumps(h.snapshot(60))


def test_partial_failure_keeps_rest(tmp_path):
    c = _forti(block=("/monitor/firewall/session", "/log/", "/cmdb/"))
    assert _poll(c) == []
    assert c.fw["ifaces"]["wan1"]["ip"] and not c.items["session"]["ok"] and c.status["cpu"] == 7


def test_rest_logs_yield_to_syslog(tmp_path):
    from app.fortigate import parse_line
    e, _ = _hub(tmp_path)
    fg = e.fortigate
    line = '<189>date=2026-12-27 time=21:00:00 devname="FortiGate" devid="F" type="traffic" subtype="forward" action="deny" srcip=45.1.1.1 dstip=10.0.0.1 dstport=22 proto=6'
    fg.handle(parse_line(line, "10.0.0.9"))
    for x in _poll(_forti()):
        fg.handle(x)
    assert fg.cur["FortiGate"]["denied"] == 1 and fg.cur["FortiGate"]["ips"] == 2 and fg.stats["rest_dup"] == 60


def test_old_login_failures_do_not_alarm(tmp_path):
    from app.fortigate import from_fields
    e, _ = _hub(tmp_path)
    for i in range(50):
        ev = from_fields({"type": "event", "subtype": "system", "logid": "0100032002", "action": "login", "status": "failed", "srcip": "45.1.1.1", "devname": "F", "sn": str(i)}, "p", "")
        ev.attrs.update(fg_rest=1, fg_old=1)
        assert e.fortigate.handle(ev) is None
    assert not e.events


def _nsx(block=()):
    from app.connectors.nsxports import NsxPorts
    from app.connectors.vmware_rest import NsxConnector
    c = NsxConnector({"name": "nsx", "host": "n", "username": "a", "password": "b"}, None)
    c._http = httpx.AsyncClient(base_url="https://n", transport=_tr(M.nsx, "", block))
    c.ports = NsxPorts(c)
    return c


def test_nsx_ports_rate_and_vpc(tmp_path):
    e, h = _hub(tmp_path)
    c = _nsx()
    asyncio.run(c.ports.collect())
    assert not c.ports.view()["ready"]
    c.ports.prev = {k: (v[0] - 60, *[int(x * .9) for x in v[1:]]) for k, v in c.ports.prev.items()}

    async def again():
        c._http = httpx.AsyncClient(base_url="https://n", transport=_tr(M.nsx, ""))
        await c.ports.collect()
    asyncio.run(again())
    f = _forti()
    _poll(f)
    e.connectors = [c, f]
    v = h.nsxnet()[0]
    assert v["ready"] and v["ports"] == 7 and {n["kind"] for n in v["nets"]} == {"세그먼트", "VPC 서브넷"}
    vm = next(x for x in v["vms"] if x["vm"] == "kr-dash")
    assert vm["ips"] == ["10.10.135.21"] and vm["net"] == "seg-test" and vm["rx_bps"] > 0 and vm["dfw"] == 63 and vm["ext"]["n"] > 0


def test_nsx_port_failure_is_visible():
    c = _nsx(block=("/statistics",))
    asyncio.run(c.ports.collect())
    assert "7개" in c.ports.error and all(not r["ok"] for r in c.ports.rows.values())


def test_opid_is_masked():
    from app.detect import make_template as t
    a = "[Originator@6876 sub=hostdstats opID=40d38f2e-bb] Did not get any dvs entity metrics from the host"
    assert t(a) == t(a.replace("40d38f2e-bb", "6264f761-c4")) and "Did not get" in t(a)


def test_worldmap_has_no_antimeridian_streaks():
    s = (Path(__file__).resolve().parents[1] / "app/static/worldmap.js").read_text(encoding="utf-8")
    w = json.loads(s[s.index("= {") + 2:].rstrip().rstrip(";"))
    for cc, d in w["paths"].items():
        for ring in re.findall(r"M([^Z]+)Z", d):
            p = [tuple(map(float, q.split(","))) for q in ring.split("L")]
            assert all(abs(a[0] - b[0]) < 400 for a, b in zip(p, p[1:] + p[:1])), cc


def test_nsx_list_fallback_without_search():
    """검색 API 가 없으면 세그먼트·프로젝트·VPC 를 차례로 내려가며 찾음"""
    L = lambda r: {"results": r}

    def fn(p, q):
        if p.startswith("/policy/api/v1/search"):
            return 404
        if p.endswith("/ports"):
            base = p.removeprefix("/policy/api/v1").removesuffix("/ports")
            return L([x for x in M.SP + M.VP if x["path"].startswith(base + "/")])
        t = {"/policy/api/v1/infra/segments": [M.seg("seg-test", "10.10.135.1/24")], "/policy/api/v1/orgs/default/projects": [{"id": "shop"}],
             "/policy/api/v1/orgs/default/projects/shop/vpcs": [{"id": "shop-vpc", "display_name": "쇼핑"}], "/policy/api/v1/orgs/default/projects/shop/vpcs/shop-vpc/subnets": [{"id": "app"}]}
        return L(t[p]) if p in t else M.nsx(p, q)
    c = _nsx()
    c._http = httpx.AsyncClient(base_url="https://n", transport=_tr(fn, ""))
    asyncio.run(c.ports.collect())
    v = c.ports.view()
    assert v["ports"] == 7 and v["mode"] == "목록 API" and any(n["vpc"] == "쇼핑" for n in v["nets"])
