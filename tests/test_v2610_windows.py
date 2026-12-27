"""2.61.0 Windows 로그인·침입 판정, 공인 IP 서버 인식, FortiGate 장비 요약"""
import asyncio
import time
from types import SimpleNamespace

from test_v2550_threatmap import _hub
from test_v2590_forti_nsx import _forti, _poll

A = "185.220.101.5"


def _ev(eid, si, ts=None, ch="Security", host="web01", lvl=4, prov="Microsoft-Windows-Security-Auditing"):
    from app.agents import normalize
    f, ev, _ = normalize({"EventID": eid, "Channel": ch, "ProviderName": prov, "Level": lvl, "StringInserts": si, "Message": "한글 메시지", "aiops_host": host, "aiops_kind": "vm",
                          "date": ts or time.time()}, "10.0.0.1", lambda s: "info")
    assert f == "windows"
    return ev


def _fail(ip=A, user="administrator", **k):
    return _ev(4625, ["S-1-0-0", "-", "-", "0x0", "S-1-0-0", user, "", "0xc000006d", "%%2313", "0xc000006a", "3", "NtLmSsp", "NTLM", "WS", "-", "-", "0", "0x0", "-", ip, "0"], **k)


def _ok(ip=A, user="Administrator", lt="10", **k):
    return _ev(4624, ["S-1-5-18", "WEB01$", "WORKGROUP", "0x3e7", "S-1-5-21", user, "WEB01", "0x8dcdc", lt, "User32", "Negotiate", "WEB01", "{0}", "-", "-", "0", "0x44c", "svchost", ip, "0"], **k)


def test_bruteforce_then_takeover(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    stored = sum(w.handle(_fail()) is not None for _ in range(120))
    assert stored == 20                                                    # 반복 실패는 집계만
    w.handle(_ok(lt="3"))
    w.handle(_ok(lt="10"))
    w.handle(_ev(21, ["WEB01\\Administrator", "2", A], ch="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", prov="x"))
    cats = [x.attrs["category"] for x in e.events if x.attrs.get("win_synthetic")]
    assert cats.count("brute-force") == 2 and cats.count("account-takeover") == 1 and "external-login" not in cats
    d = asyncio.run(w.detail("web01"))
    lg = [r for r in d["logins"] if r["kind"] == "login"]
    assert len(lg) == 1 and lg[0]["sev"] == "critical" and lg[0]["ip"] == A and lg[0]["ext"]      # NLA·RDP·세션 이벤트는 한 번의 로그인
    assert d["attackers"][0]["n"] == 120 and d["attackers"][0]["ok"] and d["attackers"][0]["users"] == ["administrator"]
    assert len(d["open"]) == 1 and h.map(60)["totals"]["blocked_sources"] == 1
    w.handle(_ev(24, ["WEB01\\Administrator", "2", A], ch="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", prov="x"))
    assert not w.hosts["web01"]["open"]


def test_noise_is_ignored_and_changes_escalate(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    for ev in (_ok("10.0.0.9", lt="3"), _ok("-", "SYSTEM", "5"), _ok("-", "WEB01$", "3"), _ok("-", "DWM-1", "2")):
        assert w.handle(ev) is ev
    assert not w.new
    w.handle(_ev(4720, ["helper", "WEB01", "S-1", "S-2", "Administrator", "WEB01", "0x1", "-"]))
    w.handle(_ok())
    w.handle(_ev(4732, ["-", "S-1-5-21-1", "Administrators", "Builtin", "S-1-5-32-544", "S-2", "Administrator", "WEB01", "0x1", "-"]))
    w.handle(_ev(7045, ["evil", "C:\\t\\x.exe", "user mode service", "auto start", "LocalSystem"], ch="System", prov="Service Control Manager"))
    w.handle(_ev(1102, ["S-2", "Administrator", "WEB01", "0x1"], prov="Microsoft-Windows-Eventlog"))
    ev = [r for r in asyncio.run(w.detail("web01"))["events"]]
    s = {r["eid"]: r["sev"] for r in ev}
    assert s == {4720: "error", 4732: "critical", 7045: "error", 1102: "critical"}          # 외부 로그인 뒤의 변경은 한 단계 위로
    assert next(r for r in ev if r["eid"] == 4732)["user"] == "Administrator" and "Administrators" in next(r for r in ev if r["eid"] == 4732)["msg"]
    assert any(x.attrs["category"] == "external-login" for x in e.events)


def test_backfill_fills_screen_without_alerts(tmp_path):
    e, h = _hub(tmp_path)
    t = time.time() - 3 * 86400
    for i in range(50):
        assert h.win.handle(_fail(ts=t + i)) is None
    h.win.handle(_ok(ts=t + 100))
    assert h.win.handle(_fail(ts=time.time() - 8 * 86400)) is None
    assert not [x for x in e.events if x.attrs.get("win_synthetic")]
    d = asyncio.run(h.win.detail("web01"))
    assert d["attackers"][0]["n"] == 50 and d["logins"][0]["sev"] == "critical"
    _, h2 = _hub(tmp_path)
    asyncio.run(h2.win.load())
    assert ("administrator", A) in h2.win.hosts["web01"]["known"]


def test_public_ip_server_is_ours(tmp_path):
    e, h = _hub(tmp_path, {"own_ips": ["203.0.114.0/28"]})
    e.connectors = [SimpleNamespace(type="vcenter", name="vc", topology={"vms": {"web01": {"ips": ["45.1.2.3"], "os": "Microsoft Windows Server 2022", "hostname": "WEB01.corp"}}})]
    h._refresh_own(time.time())
    assert h.local("45.1.2.3") and h.local("203.0.114.5") and not h.local(A) and h.host_ip("web01") == "45.1.2.3"
    assert h._remote("45.1.2.3", A) == A and h._remote(A, "45.1.2.3") == A
    assert asyncio.run(h.win.overview())["public_vms"][0]["windows"]
    h.resp.observe(A, "45.1.2.3", True, False, "x", 1, 1)
    h.resp.observe(A, "45.1.2.3", False, False, "y", 2, 1)
    assert h.resp.open["45.1.2.3"]["same_ip"] == 1
    assert "45.1.2.3" in asyncio.run(h.resp.block(["45.1.2.3"], 1, "", "a"))["skipped"]          # 우리 서버를 막지 않음
    h.win.handle(_fail())
    o = asyncio.run(h.win.overview())
    assert not o["public_vms"] and o["hosts"][0]["ip"] == "45.1.2.3" and o["hosts"][0]["fail24"] == 1


def test_vip_server_is_found_as_public(tmp_path):
    e, h = _hub(tmp_path)
    c = _forti()
    _poll(c)
    e.connectors = [c, SimpleNamespace(type="vcenter", name="vc", topology={"vms": {"win-nat": {"ips": ["10.10.135.40"], "os": "Microsoft Windows Server 2019"}}})]
    h._refresh_own(time.time())
    assert h.public_vms()[0]["ips"] == ["203.0.113.20"] and h.vip_of("10.10.135.4") == []
    h.win.handle(_fail(host="win-nat"))
    assert asyncio.run(h.win.detail("win-nat"))["ip"] == "10.10.135.40 · 203.0.113.20"


def test_fortigate_device_summary():
    c = _forti()
    _poll(c)
    d = c.device()
    t = " | ".join(r["title"] for r in d["risks"])
    for want in ("wan1 에서 관리 접속 허용: https, ssh", "203.0.113.20 → 10.10.135.40 포트 3389", "신뢰 호스트 제한이 없는 관리자 1명", "새 펌웨어 v7.4.9", "인증서 portal 30일"):
        assert want in t, (want, t)
    assert d["risks"][0]["level"] == "bad" and d["arp"] == 37 and d["state"]["boot"] > 1e9 and d["ifaces"][0]["name"]


def test_nsx_ports_do_not_wait_for_connector_interval():
    """커넥터 주기가 200초여도 포트 통계는 따로 돈다 — 첫 bps 는 15초 뒤 두 번째 조회에서"""
    from test_v2590_forti_nsx import _nsx
    c = _nsx()
    c.ports = None
    calls = []
    c._bg_start = lambda k, f, t: calls.append(k) or True
    c.tick_ports()
    assert not calls                                                       # 아직 접속 전
    c._state["last_ok"] = time.time()
    c.tick_ports()
    c.tick_ports()
    assert calls == ["ports"]
    c.ports.rows = {"p": {"ok": True, "rx_bps": None}}
    c._ports_at -= 16
    c.tick_ports()
    assert len(calls) == 2
    c.ports.rows["p"]["rx_bps"] = 1.0
    c._ports_at -= 16
    c.tick_ports()
    assert len(calls) == 2


def _pc(answers):
    """요청마다 (rx, tx, last_update ms) 를 돌려주는 NSX — 받은 쿼리도 기록"""
    import httpx
    from test_v2590_forti_nsx import _nsx
    c, seen = _nsx(), []

    def h(req):
        seen.append(dict(req.url.params))
        rx, tx, lu = answers(seen[-1])
        return httpx.Response(200, json={"rx_bytes": {"total": rx}, "tx_bytes": {"total": tx}, "rx_packets": {"total": 1}, "tx_packets": {"total": 1}, "last_update_timestamp": lu})
    real = c._http._transport.handler
    mk = lambda: httpx.AsyncClient(base_url="https://n", transport=httpx.MockTransport(lambda r: h(r) if "/ports/" in r.url.path and r.url.path.endswith("/statistics") else real(r)))   # noqa: E731
    return c, seen, mk


def test_port_stats_ask_realtime_and_use_nsx_timestamp():
    """NSX 9.1.1: source 생략 = 캐시. 속도는 조회 간격이 아니라 last_update_timestamp 간격으로"""
    now = time.time()
    st = {"v": (1000, 2000, int((now - 60) * 1000))}
    c, seen, mk = _pc(lambda q: st["v"])

    async def run():
        c._http = mk()
        await c.ports.collect()
    asyncio.run(run())
    assert seen[0] == {"enforcement_point_path": "/infra/sites/default/enforcement-points/default", "source": "realtime"}
    st["v"] = (1000 + 30_000, 2000 + 60_000, int(now * 1000))                 # NSX 기준 60초 동안 늘어난 값
    asyncio.run(run())
    r = next(iter(c.ports.rows.values()))
    assert abs(r["rx_bps"] - 8000) < 50 and abs(r["tx_bps"] - 4000) < 50       # VM 기준: 수신 = NSX tx
    asyncio.run(run())                                                         # 갱신되지 않은 값 — 0 이 아니라 직전 속도
    r = next(iter(c.ports.rows.values()))
    assert abs(r["rx_bps"] - 8000) < 50 and c.ports.stale == 7


def test_many_ports_use_cached_and_probe_lists_everything():
    from app.connectors import nsxports as N
    c, seen, mk = _pc(lambda q: (1, 1, 0))
    old, N.REALTIME_MAX = N.REALTIME_MAX, 3
    try:
        async def run():
            c._http = mk()
            await c.ports.collect()
            return await c.ports.probe()
        items = asyncio.run(run())
    finally:
        N.REALTIME_MAX = old
    assert "source" not in seen[0]
    names = [i["name"] for i in items]
    assert "세그먼트 포트 통계 — 실시간" in names and "VPC 포트 통계 — 캐시" in names and any("시각 없음" in i["result"] for i in items)
    assert c.ports.rules[0]["rule"] == "allow-web" and c.ports.rules[0]["hits"] == 91234


def _aged(age, tn_fresh):
    """9.1.1 실장비처럼 realtime 을 요청해도 age 초 전 값을 주는 NSX"""
    now = time.time()
    c, seen, mk = _pc(lambda q: (90_000, 80_000, int(now * 1000)) if tn_fresh and q.get("transport_node_id") else (1000, 2000, int((now - age) * 1000)))
    vif = c._vif_map

    async def vm():
        return {k: {**v, "host": "tn-1"} for k, v in (await vif()).items()}
    c._vif_map = vm

    async def run():
        c._http = mk()
        await c.ports.collect()
    return c, seen, run


def test_old_nsx_values_use_vcenter_speed():
    c, seen, run = _aged(545, False)
    asyncio.run(run())
    P = c.ports
    assert P.old() and not any(P.tn.values()) and any(q.get("transport_node_id") == "tn-1" and q["stats_type"] == "DATAPATH_STATS" for q in seen)
    P.fallback, P.fallback_ts = {"00:50:56:00:00:15": (8e6, 1e6, 10, 5)}, time.time()
    P.record()
    v = P.view()
    kr = next(x for x in v["vms"] if x["vm"] == "kr-dash")
    assert kr["src"] == "vcenter" and kr["rx_bps"] == 8e6 and kr["rx_total"] == 2000 and v["ready"] and v["live_src"] == "vcenter" and 500 < v["age"] < 600
    assert len(P.vm_series) == 1
    P.fallback = {}                                                            # vCenter 가 없으면 갱신 간격 평균이라고 표시
    for r in P.rows.values():
        r.update(rx_bps=5.0, tx_bps=5.0)
    assert {x["src"] for x in P.view()["vms"]} == {"avg"}


def test_transport_node_param_is_used_only_when_it_returns_fresh_values():
    c, seen, run = _aged(545, True)
    asyncio.run(run())
    assert c.ports.tn == {"infra": True, "vpc": True}
    seen.clear()
    asyncio.run(run())
    assert not c.ports.old() and all(q.get("transport_node_id") for q in seen[-7:])


def test_hub_asks_vcenter_when_nsx_is_old(tmp_path):
    from types import SimpleNamespace as NS
    from test_v2590_forti_nsx import _hub
    e, h = _hub(tmp_path)
    c, seen, run = _aged(545, False)
    asyncio.run(run())

    async def ov(w, s):
        return {"vnics": [{"mac": "00:50:56:00:00:15", "has_data": True, "rx_bps": 7e6, "tx_bps": 1e6, "rx_pps": 1, "tx_pps": 1}]}
    e.connectors, e.segtraffic = [c], NS(vcenters=lambda: [1], overview=ov)

    async def go():
        await h.nsx_fallback(time.time())
        await h._fb_task
    c.ports.vm_series = {"x": []}
    asyncio.run(go())
    assert next(x for x in c.ports.view()["vms"] if x["vm"] == "kr-dash")["rx_bps"] == 7e6
