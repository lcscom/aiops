"""2.55.0 방화벽·IPS 관제 대시보드 — MMDB 판독기·Suricata EVE·filterlog·NSX IDS/IPS·포털 로그인·지도·엔진 통계·감시 SID·REST 커넥터"""
import asyncio
import json
import time
from pathlib import Path

import pytest

import mmdb_writer as W

ROOT = Path(__file__).resolve().parents[1]
H = {"x-requested-with": "aiops"}
NETS = {"45.0.0.0/8": "US", "77.0.0.0/8": "RU", "91.0.0.0/8": "NL", "118.0.0.0/8": "KR", "2001:db8::/32": "JP"}


def _eng(tmp):
    from app.config import DEFAULTS, _merge
    from app.engine import Engine
    e = Engine(_merge(DEFAULTS, {"server": {"db_path": str(tmp / "a.db")}, "llm": {"enabled": False}, "rag": {"enabled": False}}))
    e.events = []
    e.submit = lambda ev: e.events.append(ev) or True
    return e


def _hub(tmp, cfg=None, geo=True):
    from app.threatmap import ThreatHub
    if geo:
        (tmp / "geoip.mmdb").write_bytes(W.build(NETS, 28))
    e = _eng(tmp)
    h = ThreatHub(e, cfg or {}, str(tmp))
    e.threats = h
    return e, h


def _ev(app, msg, host="fw01"):
    from app.connectors.syslog import parse
    return parse(f"<134>Dec 27 19:40:00 {host} {app}: {msg}", "10.0.0.1")


def _alert(src, sid=2072960, action="blocked", sev=1, sig="ET EXPLOIT test", dst="10.1.1.5"):
    return json.dumps({"timestamp": "2026-12-27T19:40:00+0900", "event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": dst, "dest_port": 443,
                       "proto": "TCP", "alert": {"action": action, "signature_id": sid, "signature": sig, "category": "Attempted", "severity": sev}})


# ------------------------------------------------------------------ MMDB
@pytest.mark.parametrize("rs", [24, 28, 32])
def test_mmdb_reader_matches_records(rs):
    from app.geoip import MMDB
    m = MMDB(W.build(NETS, rs))
    assert m.lookup("45.1.2.3")["country"]["iso_code"] == "US"
    assert m.lookup("118.235.1.1")["country"]["iso_code"] == "KR"
    assert m.lookup("2001:db8::5")["country"]["iso_code"] == "JP"
    assert m.lookup("9.9.9.9") is None
    assert m.meta["database_type"] == "Test-Country"


def test_mmdb_matches_official_reader(tmp_path):
    maxminddb = pytest.importorskip("maxminddb")              # 공식 판독기와 결과 비교(설치돼 있을 때)
    b = W.build(NETS, 28)
    (tmp_path / "t.mmdb").write_bytes(b)
    from app.geoip import MMDB
    r, m = maxminddb.open_database(str(tmp_path / "t.mmdb")), MMDB(b)
    for ip in ("45.9.9.9", "77.1.1.1", "91.2.2.2", "118.1.1.1", "2001:db8::1", "8.8.8.8"):
        assert r.get(ip) == m.lookup(ip)


def test_geoip_internal_and_bad_file(tmp_path):
    from app.geoip import GeoIP, MMDBError, internal
    for ip in ("10.1.1.1", "192.168.0.1", "172.16.5.5", "100.64.1.1", "127.0.0.1", "fe80::1", "fd00::1", "not-an-ip"):
        assert internal(ip), ip
    assert not internal("45.1.1.1")
    (tmp_path / "geoip.mmdb").write_bytes(b"garbage" * 100)
    g = GeoIP(str(tmp_path / "geoip.mmdb"))
    assert g.db is None and g.error and g.country("45.1.1.1") == "" and g.country("10.0.0.1") == "LAN"
    with pytest.raises(MMDBError):
        GeoIP.validate(b"nope")


# ------------------------------------------------------------------ syslog 분류
def test_classify_filterlog_and_suricata():
    from app.connectors.syslog import parse
    assert _ev("filterlog", "5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,45.1.2.3,203.0.113.10,51234,22,0,S").source == "pfsense"
    assert _ev("suricata", _alert("45.1.2.3")).source == "suricata"
    ev = parse('<14>{"timestamp":"2026-12-27T00:00:00","event_type":"stats","stats":{}}', "10.0.0.9")
    assert ev.source == "suricata"


def test_parse_filterlog_v4_v6():
    from app.threatmap import parse_filterlog
    r = parse_filterlog("5,16777216,,1000000103,igb1,match,block,in,4,0x10,,128,0,0,none,17,udp,328,198.51.100.1,198.51.100.2,67,68,308")
    assert r["action"] == "block" and r["src"] == "198.51.100.1" and r["dport"] == "68" and r["proto"] == "udp"
    r6 = parse_filterlog("7,,,1000000105,igb0,match,pass,out,6,0x00,0x00000,64,TCP,6,40,2001:db8::1,2001:db8::2,51000,443,0,S")
    assert r6["ipver"] == "6" and r6["src"] == "2001:db8::1" and r6["dport"] == "443" and r6["proto"] == "tcp"
    assert parse_filterlog("hello,world") is None


# ------------------------------------------------------------------ 집계·지도
def test_alert_dedupe_events_and_map(tmp_path):
    e, h = _hub(tmp_path, {"alert_dedupe": 600, "map_min": 2})
    for _ in range(3):
        out = h.handle(_ev("suricata", _alert("45.1.2.3")))
    assert out is None                                        # 같은 (센서, SID, 원격) 반복은 저장 생략
    first = h.handle(_ev("suricata", _alert("77.7.7.7", sid=2001219, action="allowed", sev=2, sig="ET SCAN SSH")))
    assert first.source == "suricata" and first.kind == "security" and first.attrs["force_anomaly"] == 1 and first.attrs["country"] == "RU"
    assert "탐지" in first.message and "SID 2001219" in first.message
    blk = h.handle(_ev("suricata", _alert("91.1.1.1", sid=2402000)))
    assert blk.attrs["no_anomaly"] == 1 and blk.severity == "warning"     # 막은 고위험은 한 단계 낮춤·이상징후 아님
    for i in range(5):
        assert h.handle(_ev("filterlog", f"5,,,100,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,45.9.9.{i},203.0.113.10,5000,{22 + i},0,S")) is None
    m = h.map(60)
    by = {c["cc"]: c for c in m["countries"]}
    assert by["US"]["block"] == 3 + 5 and by["US"]["drawn"] == 1 and by["RU"]["alert"] == 1 and by["RU"]["drawn"] == 0   # RU 1건 < 임계 2
    assert m["totals"]["blocked_sources"] == 7 and m["totals"]["alert_sources"] == 1 and m["geoip"]["loaded"]
    assert {r["ip"] for r in m["ips"]} >= {"45.1.2.3", "77.7.7.7"}
    assert h.flog["fw01"]["cur"]["block"] == 5


def test_remote_side_for_outbound(tmp_path):
    e, h = _hub(tmp_path)
    h.handle(_ev("suricata", json.dumps({"event_type": "alert", "src_ip": "10.1.1.5", "dest_ip": "77.1.1.1", "proto": "TCP",
                                          "alert": {"action": "allowed", "signature_id": 9, "signature": "C2", "severity": 1}})))
    assert [r["ip"] for r in h.map(60)["ips"]] == ["77.1.1.1"]   # 내부 → 외부(C2) 는 외부 쪽이 지도 점
    h.handle(_ev("suricata", json.dumps({"event_type": "flow", "src_ip": "10.1.1.5", "dest_ip": "10.1.1.6", "proto": "TCP"})))
    assert h.map(60)["totals"]["internal"] == 0                      # 내부끼리 흐름은 세지 않음


def test_window_rollover_minutes_and_hours(tmp_path):
    e, h = _hub(tmp_path)
    h.record("45.1.1.1", "block", "filterlog")
    h.minute -= 2                                              # 2분 전 일로 만들기
    h._roll(time.time())
    assert len(h.mins) == 1 and not h.cur
    h.record("45.1.1.2", "alert", "suricata")
    assert h.map(60)["totals"]["flows"] == 2
    h.hour -= 1
    h.minute -= 1
    h._roll(time.time())
    assert len(h.hours) == 1 and h.map(1440)["totals"]["flows"] == 2


def test_portal_tap_and_country(tmp_path):
    e, h = _hub(tmp_path, geo=False)
    h.portal("fail", "185.1.1.1", "GB")
    h.portal("blocked", "185.1.1.1", "GB")
    h.portal("ok", "10.0.0.5", "KR")                           # 내부는 지도에 넣지 않음
    h.portal("fail", "186.1.1.1", "XX")
    m = h.map(60)
    by = {c["cc"]: c for c in m["countries"]}
    assert by["GB"]["alert"] == 1 and by["GB"]["block"] == 1 and by["GB"]["src"] == ["portal"] and not m["geoip"]["loaded"]
    assert m["totals"]["unknown"] == 1 and h.snapshot(60)["sources"]["portal"]


def test_engine_stats_reasons_and_restart(tmp_path):
    e, h = _hub(tmp_path)
    st = {"ips": {"accepted": 1000, "blocked": 100, "rejected": 2, "drop_reason": {"rules": 10, "flow_drop": 50, "stream_error": 30, "stream_midstream": 5, "decode_error": 5}},
          "decoder": {"pkts": 1102, "bytes": 99}, "capture": {"kernel_packets": 1200, "kernel_drops": 12},
          "detect": {"alert": 7, "engines": [{"id": 0, "last_reload": "2026-12-27T00:00:28.1+0900", "rules_loaded": 38762, "rules_failed": 1}]},
          "tcp": {"syn": 500, "rst": 9, "memuse": 1}, "uptime": 3600}
    assert h.handle(_ev("suricata", json.dumps({"event_type": "stats", "stats": st}))) is None
    en = h.engine()
    r = {x["key"]: x for x in en["reasons"]}
    assert en["processed"] == 1102 and en["blocked"] == 100 and en["ips_mode"] and abs(en["block_rate"] - 100 / 1102 * 100) < 1e-3
    assert r["rules"]["total"] == 10 and r["flow_drop"]["total"] == 50 and r["stream"]["total"] == 35 and r["other"]["total"] == 5
    assert abs(sum(x["pct"] for x in en["reasons"]) - 100) < 0.5 and en["engines"][0]["rules_failed"] == 1
    assert {t["key"] for t in en["tcp"]} == {"syn", "rst"}                                   # memuse 제외
    st2 = json.loads(json.dumps(st))
    st2["ips"]["blocked"] = 130
    st2["ips"]["drop_reason"]["flow_drop"] = 80
    h.handle(_ev("suricata", json.dumps({"event_type": "stats", "stats": st2})))
    en = h.engine()
    assert en["recent5"]["blocked"] == 30 and {x["key"]: x for x in en["reasons"]}["flow_drop"]["recent5"] == 30
    st3 = json.loads(json.dumps(st))
    st3["decoder"]["pkts"] = 5                                                              # 엔진 재시작(카운터 감소)
    h.handle(_ev("suricata", json.dumps({"event_type": "stats", "stats": st3})))
    assert h.engine()["restarted"]
    snap = h.snapshot(60)
    assert snap["sources"]["suricata"] and json.dumps(snap)


def test_watch_sids_states(tmp_path):
    e, h = _hub(tmp_path, {"watch_sids": "2072960, 2072961 x 3"})
    assert h.cfg["watch_sids"] == [3, 2072960, 2072961]
    h.handle(_ev("suricata", _alert("45.1.1.1", sid=2072960, action="blocked")))
    h.handle(_ev("suricata", _alert("45.1.1.2", sid=2072961, action="allowed")))
    devs = [{"hostname": "opn", "rules": {"3": {"found": False}, "2072960": {"found": True, "enabled": True, "action": "drop"}}}]
    w = {x["sid"]: x for x in h.watch(60, devs)}
    assert w[2072960]["state"] == "ok" and w[2072961]["state"] == "bad" and "통과" in w[2072961]["why"] and w[3]["state"] == "bad"
    devs[0]["rules"]["3"] = {"found": True, "enabled": True, "action": "alert"}
    assert {x["sid"]: x for x in h.watch(60, devs)}[3]["state"] == "warn"


def test_nsx_ids_summary_delta(tmp_path):
    e, h = _hub(tmp_path)
    res = [{"signature_id": "4010643", "total_count": 10, "latest_occurence": time.time() * 1000, "affected_vm_count": 2,
            "idsflow_details": [{"source_ip": "77.1.1.1", "destination_ip": "10.0.0.5", "action_type": "DROP"}],
            "signature_metadata": {"name": "ET EXPLOIT WebLogic", "signature_severity": "HIGH", "class_type": "web-attack", "cve": ["2019-2725"]}}]
    h.ingest_nsx("nsx-a", res, first=True)
    assert not h.map(60)["ips"]                                # 첫 조회는 기준선(누적값을 새 건으로 세지 않음)
    res[0]["total_count"] = 14
    h.ingest_nsx("nsx-a", res)
    m = h.map(60)
    assert m["ips"][0]["ip"] == "77.1.1.1" and m["ips"][0]["block"] == 4 and "nsx" in m["ips"][0]["src"]
    s = [x for x in h.signatures(60) if x["src"] == "nsx"][0]
    assert s["sid"] == 4010643 and s["sev"] == 1 and s["window"] == 4 and s["window_blocked"] == 4 and s["cve"] == ["2019-2725"]


def test_nsx_poll_uses_post_and_skips_demo(tmp_path):
    e, h = _hub(tmp_path)
    calls = []

    class R:
        status_code = 200

        def json(self):
            return {"results": []}

    class HTTP:
        async def post(self, path, json=None, timeout=None):
            calls.append((path, json))
            return R()

    from types import SimpleNamespace as NS
    e.connectors = [NS(type="nsx", name="n1", enabled=True, http=HTTP()), NS(type="nsx", name="demo-nsx", enabled=True, demo=True, http=HTTP())]
    asyncio.run(h.poll_nsx())
    assert calls == [("/policy/api/v1/infra/settings/firewall/security/intrusion-services/ids-summary", {"filters": []})]
    assert h.nsx["n1"]["ts"] and "demo-nsx" not in h.nsx


def test_fortigate_merge_country_name(tmp_path):
    from collections import Counter
    from app.threatmap import cc_of_name
    assert cc_of_name("Korea, Republic of") == "KR" and cc_of_name("United States") == "US" and cc_of_name("Reserved") == ""
    e, h = _hub(tmp_path, geo=False)
    e.fortigate.deny_src.append(Counter({"5.5.5.5": 7}))
    e.fortigate.ips[("ips", "sig", "6.6.6.6")] = {"srcip": "6.6.6.6", "count": 2, "last": time.time(), "action": "dropped", "country": "Netherlands", "sig": "x"}
    m = h.map(60)
    by = {r["ip"]: r for r in m["ips"]}
    assert by["5.5.5.5"]["block"] == 7 and by["6.6.6.6"]["cc"] == "NL" and by["6.6.6.6"]["block"] == 2


def test_engine_submit_aggregates(tmp_path):
    from app.config import DEFAULTS, _merge
    from app.engine import Engine
    from app.threatmap import ThreatHub
    e = Engine(_merge(DEFAULTS, {"server": {"db_path": str(tmp_path / "a.db")}, "llm": {"enabled": False}, "rag": {"enabled": False}}))
    e.threats = ThreatHub(e, {}, str(tmp_path))
    n0 = e.pipe.get("aggregated", 0)
    assert e.submit(_ev("filterlog", "5,,,1,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,45.1.1.1,10.0.0.1,5,22,0,S")) is True
    assert e.pipe["aggregated"] == n0 + 1 and e.threats.flog


def test_scan_detection(tmp_path):
    e, h = _hub(tmp_path, {"scan_ports": 5})
    for p in range(8):
        h.handle(_ev("filterlog", f"5,,,1,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,45.2.2.2,10.0.0.1,5,{1000 + p},0,S"))
    h.minute -= 1
    h._roll(time.time())
    ev = [x for x in e.events if "포트 스캔" in x.message]
    assert len(ev) == 1 and ev[0].attrs["srcip"] == "45.2.2.2" and ev[0].attrs["force_anomaly"] == 1


def test_demo_tick_fills_dashboard(tmp_path):
    e, h = _hub(tmp_path, geo=False)
    now = time.time()
    for i in range(3):
        h.demo_tick(now + i * 10)
    s = h.snapshot(60)
    assert s["engine"]["sensor"] == "demo-fw" and s["map"]["countries"] and any(d["connector"] == "demo-fw" for d in s["devices"])
    assert all(r["ip"].split("-")[0].isalpha() for r in s["map"]["ips"])     # 데모 표식 IP(실제 주소와 섞이지 않음)


# ------------------------------------------------------------------ REST 커넥터
def test_opnsense_connector_parsing():
    import httpx
    from app.connectors.firewall import OpnsenseConnector

    t = {"n": 0}

    def handler(req: httpx.Request):
        p = req.url.path
        t["n"] += 1
        assert req.method == "GET" and req.headers["authorization"].startswith("Basic ")
        if p.endswith("get_c_p_u_type"):
            return httpx.Response(404)
        if p.endswith("getCPUType"):
            return httpx.Response(200, json=["Intel(R) N100 (4 cores, 4 threads)"])
        if p.endswith("cpu_usage/stream"):
            return httpx.Response(200, text='data: {"total":29,"user":2,"nice":0,"sys":27,"intr":0,"idle":70}\n\n')
        if p.endswith("system_temperature"):
            return httpx.Response(200, json=[{"device": "hw.acpi.thermal.tz0.temperature", "device_seq": "0", "temperature": "91.5", "type_translated": "Zone", "type": "zone"}])
        if p.endswith("system_resources"):
            return httpx.Response(200, json={"memory": {"total": "8000", "used": "2000"}})
        if p.endswith("pf_states"):
            return httpx.Response(200, json={"current": "950", "limit": "1000"})
        if p.endswith("overview/export"):
            rx = 1000 + t["n"] * 1000
            return httpx.Response(200, json=[{"identifier": "wan", "description": "WAN", "device": "igb0", "statistics": {"bytes received": rx, "bytes transmitted": rx // 2}}])
        if p.endswith("ids/service/status"):
            return httpx.Response(200, json={"status": "running"})
        if "get_rule_info/2072960" in p:
            return httpx.Response(200, json={"sid": "2072960", "enabled": "1", "action": {"alert": {"selected": 0}, "drop": {"selected": 1}}, "msg": "ET EXPLOIT Vite"})
        return httpx.Response(404)

    c = OpnsenseConnector({"name": "opn", "host": "opn.lab", "api_key": "k", "api_secret": "s", "watch_sids": [2072960], "temp_warn": 85}, None)
    c._http = httpx.AsyncClient(base_url="https://opn.lab", transport=httpx.MockTransport(handler))

    async def go():
        await c.login()
        ev1 = await c.poll()
        c._last_bytes["wan"] = (time.time() - 10, 0.0, 0.0)
        ev2 = await c.poll()
        return ev1, ev2
    ev1, ev2 = asyncio.run(go())
    s = c.public()
    assert s["cpu_model"] == "Intel(R) N100" and s["cores"] == 4 and s["threads"] == 4 and s["cpu"] == 29 and s["mem"] == 25.0
    assert s["temps"][0]["c"] == 91.5 and s["states"] == {"current": 950, "limit": 1000} and s["ids"] == "running"
    assert s["rules"]["2072960"]["action"] == "drop" and s["rules"]["2072960"]["enabled"] is True
    assert s["traffic"]["wan"] and s["traffic"]["wan"][-1][1] > 0
    msgs = " ".join(x.message for x in ev1)
    assert "온도" in msgs and "상태 테이블" in msgs and not ev2                         # 같은 15분 칸에선 한 번만


def test_pfsense_connector_parsing():
    import httpx
    from app.connectors.firewall import PfsenseConnector

    def handler(req):
        assert req.headers["x-api-key"] == "kk" and req.method == "GET"
        if req.url.path == "/api/v2/status/system":
            return httpx.Response(200, json={"code": 200, "status": "ok", "data": {"cpu_model": "Intel(R) Celeron(R) J4125", "cpu_count": 4, "cpu_usage": 12.5,
                                                                                   "temp_c": 48.0, "mem_usage": 33.1}})
        if req.url.path == "/api/v2/status/interfaces":
            return httpx.Response(200, json={"data": [{"name": "wan", "descr": "WAN", "hwif": "igc0", "inbytes": 5000, "outbytes": 2000}]})
        return httpx.Response(404)
    c = PfsenseConnector({"name": "pf", "host": "pf.lab", "api_key": "kk"}, None)
    c._http = httpx.AsyncClient(base_url="https://pf.lab", transport=httpx.MockTransport(handler))

    async def go():
        await c.login()
        return await c.poll()
    assert asyncio.run(go()) == []
    s = c.public()
    assert s["cpu_model"].startswith("Intel") and s["cores"] == 4 and s["cpu"] == 12.5 and s["temps"] == [{"name": "CPU", "c": 48.0}]


def test_registry_and_forms():
    from app.connectors import REGISTRY
    from app.settings_store import CONNECTOR_SCHEMA
    assert REGISTRY["opnsense"].__name__ == "OpnsenseConnector" and REGISTRY["pfsense-api"].__name__ == "PfsenseConnector"
    assert "opnsense" in CONNECTOR_SCHEMA and "pfsense-api" in CONNECTOR_SCHEMA


# ------------------------------------------------------------------ API
def test_api_config_and_geoip_upload(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.api_threat import build_router
    e, h = _hub(tmp_path, geo=False)
    saved = {}

    class S:
        async def put(self, k, v, u):
            saved[k] = v

    async def audit(req, action, target="", result="ok", detail=None):
        saved.setdefault("audit", []).append(action)
    app = FastAPI()
    app.include_router(build_router(e, h, S(), lambda r: {"user": "admin"}, audit))
    c = TestClient(app)
    j = c.put("/api/security/dashboard/config", json={"home_lat": 99, "watch_sids": ["2072960"], "map_min": 0, "bogus": 1}, headers=H).json()
    assert j["config"]["home_lat"] == 90.0 and j["config"]["watch_sids"] == [2072960] and j["config"]["map_min"] == 1 and "bogus" not in j["config"]
    assert saved["threatmap"]["watch_sids"] == [2072960]
    assert c.post("/api/security/geoip", content=b"not mmdb", headers={**H, "content-type": "application/octet-stream"}).status_code == 400
    r = c.post("/api/security/geoip", content=W.build(NETS, 24), headers={**H, "content-type": "application/octet-stream"}).json()
    assert r["geoip"]["type"] == "Test-Country" and h.geo.country("45.3.3.3") == "US"
    d = c.get("/api/security/dashboard?minutes=99999", headers=H).json()
    assert d["minutes"] == 7 * 1440 and d["map"]["geoip"]["loaded"]
    assert c.delete("/api/security/geoip", headers=H).json()["ok"] and h.geo.db is None
    assert saved["audit"] == ["threatmap.config", "threatmap.geoip", "threatmap.geoip_delete"]


def test_auth_rules_and_static_assets():
    import re
    from app.security import auth
    rules = auth.ROUTE_RULES
    want = {("PUT", "/api/security/dashboard/config"): "settings", ("POST", "/api/security/geoip"): "settings", ("DELETE", "/api/security/geoip"): "settings",
            ("GET", "/api/security/dashboard"): "view"}
    for (m, p), role in want.items():
        hit = next(r for r in rules if r[0] == m and re.match(r[1], p))
        assert hit[2] == role, (m, p, hit)
    st = ROOT / "app/static"
    idx = (st / "index.html").read_text(encoding="utf-8")
    assert "/static/threatmap.js" in idx and 'id="sec-dash"' in idx and 'data-sectab="fg"' in idx
    wm = (st / "worldmap.js").read_text(encoding="utf-8")
    j = json.loads(wm[wm.index("=") + 1:].strip().rstrip(";"))
    assert len(j["paths"]) > 150 and j["c"]["KR"][2] == pytest.approx(127.9, abs=1.5) and -180 <= j["c"]["RU"][2] <= 180 and "Natural Earth" in j["attribution"]
    js = (st / "threatmap.js").read_text(encoding="utf-8")
    assert "esc(" in js and "${r.ip}" not in js and "${c.cc}\"" not in js.replace('data-cc="${c.cc}"', "")


def test_redfish_temps_captured():
    src = (ROOT / "app/connectors/redfish.py").read_text(encoding="utf-8")
    assert "self.temps, self.temps_ts = temps, time.time()" in src and '"crit": t.get("UpperThresholdCritical")' in src
