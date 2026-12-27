"""2.58.0 침해 의심·승인 차단·방화벽 피드·내장 국가 DB·커넥터 인증서 신뢰·커넥터 저장 격리"""
import asyncio
import ssl
import subprocess
import threading
import http.server
import time

import pytest

from test_v2550_threatmap import _alert, _ev, _hub


def _run(c):
    return asyncio.run(c)


def test_compromise_case_needs_passed_inbound_then_outbound(tmp_path):
    e, h = _hub(tmp_path)
    r = h.resp
    out = lambda: h.feed(_ev("suricata", _alert("10.1.1.5", dst="45.1.1.1", action="allowed", sig="ET MALWARE beacon")))
    feed = getattr(h, "feed", None)
    if feed is None:
        out = lambda: r.observe("45.1.1.1", "10.1.1.5", False, False, "ET MALWARE beacon", 2, 1, 443)
    out()
    assert not r.open                                                    # 유입 없이 나간 것만으로는 판정하지 않음
    r.observe("45.1.1.1", "10.1.1.5", True, True, "x", 1, 1)
    out()
    assert not r.open                                                    # 막힌 공격은 근거가 아님
    r.observe("45.1.1.1", "10.1.1.5", True, False, "low", 1, 3)
    out()
    assert not r.open                                                    # 낮은 위험도 제외
    r.observe("45.1.1.1", "10.1.1.5", True, False, "ET EXPLOIT", 1, 1)
    out()
    out()
    assert len(r.open) == 1 and r.open["10.1.1.5"]["same_ip"] == 1 and r.open["10.1.1.5"]["hits"] == 2
    crit = [x for x in e.events if x.attrs.get("category") == "compromise"]
    assert len(crit) == 1 and crit[0].severity == "critical" and "의심" in crit[0].message

    async def go():
        cs = await r.cases("open")
        with pytest.raises(ValueError):
            await r.close(cs[0]["id"], "nope", "", "u")
        await r.close(cs[0]["id"], "benign", "확인", "admin")
        r.observe("45.1.1.1", "10.1.1.5", False, False, "again", 2, 1)
        assert not r.open                                                # 닫은 뒤에는 새 유입부터 다시
        time.sleep(0.01)
        r.observe("45.9.9.9", "10.1.1.5", True, False, "new", 1, 1)
        r.observe("77.1.1.1", "10.1.1.5", False, False, "new out", 2, 1)
        assert r.open["10.1.1.5"]["same_ip"] == 0
        assert len(await r.cases()) == 2
        d = await r.host("10.1.1.5")
        assert len(d["cases"]) == 2
    _run(go())


def test_suricata_events_reach_judgement(tmp_path):
    e, h = _hub(tmp_path)
    fn = next(getattr(h, n) for n in ("ingest", "on_event", "feed", "observe", "handle") if hasattr(h, n))
    fn(_ev("suricata", _alert("45.1.1.1", action="allowed")))
    fn(_ev("suricata", _alert("10.1.1.5", dst="45.1.1.1", action="allowed", sid=9, sig="ET MALWARE c2")))
    assert h.resp.open["10.1.1.5"]["same_ip"] == 1


def test_state_survives_restart(tmp_path):
    _, h = _hub(tmp_path)
    h.resp.observe("45.1.1.1", "10.1.1.5", True, False, "ET EXPLOIT", 1, 1)
    _run(h.resp.flush())
    _, h2 = _hub(tmp_path)
    _run(h2.resp.flush())
    h2.resp.observe("77.1.1.1", "10.1.1.5", False, False, "out", 2, 1)
    assert h2.resp.open


def test_block_and_feed_rules(tmp_path):
    from app.threatresp import clean_feed
    _, h = _hub(tmp_path, {"allow_ips": ["45.7.0.0/16"]})
    r = h.resp

    async def go():
        res = await r.block(["45.1.1.1", "10.0.0.5", "45.7.1.1", "bad", "2001:4860::1"], 30, "n", "admin")
        assert res["added"] == ["45.1.1.1", "2001:4860::1"] and len(res["skipped"]) == 3
        await r.store.x("INSERT INTO threat_block VALUES('45.2.2.2',1,2,'a','만료')")
        assert await r.feed_ips() == ["45.1.1.1", "2001:4860::1"] or set(await r.feed_ips()) == {"45.1.1.1", "2001:4860::1"}
        await r.store.x("INSERT INTO threat_trust(ip,ts) VALUES('45.1.1.1',?)", (time.time(),))
        assert await r.feed_ips() == ["2001:4860::1"]                    # 승인 뒤 포털 로그인에 성공하면 내보내지 않음
        assert await r.unblock(["2001:4860::1", "9.9.9.9"]) == 1
    _run(go())
    assert not r.may_pull("x" * 40, "10.0.0.1")
    t = r.new_token()
    assert not r.may_pull(t, "10.0.0.1")                                 # 꺼져 있으면 토큰이 맞아도 거부
    r.feed = clean_feed({**r.feed, "enabled": True})
    assert r.may_pull(t, "10.0.0.1") and not r.may_pull(t, "45.1.1.1") and not r.may_pull(t + "x", "10.0.0.1")
    r.new_token()
    assert not r.may_pull(t, "10.0.0.1")
    for bad in ({"allow_from": ["0.0.0.0/0"]}, {"mode": "all"}, {"allow_from": ["x"]}, {"hours": "a"}):
        with pytest.raises(ValueError):
            clean_feed(bad)


def test_builtin_geoip(tmp_path):
    from app.geoip import GeoIP
    g = GeoIP(str(tmp_path / "none.mmdb"))
    assert g.info["builtin"] and g.country("8.8.8.8") == "US" and g.country("168.126.63.1") == "KR"
    (tmp_path / "bad.mmdb").write_bytes(b"x" * 500)
    g = GeoIP(str(tmp_path / "bad.mmdb"))
    assert g.error and g.country("8.8.8.8") == "US"


@pytest.fixture(scope="module")
def fake(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    sh = lambda c: subprocess.run(c, shell=True, check=True, cwd=d, capture_output=True)
    sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj /CN=LabCA")
    sh("openssl req -newkey rsa:2048 -nodes -keyout s.key -out s.csr -subj /CN=localhost")
    (d / "ext").write_text("subjectAltName=DNS:localhost\n")
    sh("openssl x509 -req -in s.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out s.crt -days 20 -extfile ext && cat s.crt ca.crt > chain.pem")

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
        do_POST = do_GET

        def log_message(self, *a):
            pass
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "chain.pem", d / "s.key")
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_address[1]
    s.shutdown()


def _get(cfg):
    from app.connectors.base import Connector

    async def go():
        c = Connector({"name": "x", **cfg}, None)
        try:
            return (await c.http.get("/")).status_code
        finally:
            await c.http.aclose()
    return _run(go())


def test_trust_pins_ca_or_leaf(fake):
    import httpx
    from app.tlstrust import inspect, split_host
    with pytest.raises(httpx.ConnectError):
        _get({"host": f"localhost:{fake}", "verify_tls": True})
    for off in (False, "false", 0, None):
        assert _get({"host": f"localhost:{fake}", "verify_tls": off}) == 200
    a = inspect("localhost", fake)
    assert a["mode"] == "ca" and a["trust"]["subject"] == "LabCA"
    assert _get({"host": f"localhost:{fake}", "verify_tls": True, "ca_pem": a["pem"], "ca_mode": "ca"}) == 200
    b = inspect("127.0.0.1", fake)                                       # 인증서 이름과 접속 주소가 다르면 서버 인증서 고정
    assert b["mode"] == "leaf"
    assert _get({"host": f"127.0.0.1:{fake}", "verify_tls": True, "ca_pem": b["pem"], "ca_mode": "leaf"}) == 200
    other = subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -days 5 -subj /CN=evil", shell=True, capture_output=True, text=True).stdout
    with pytest.raises(httpx.ConnectError):
        _get({"host": f"localhost:{fake}", "verify_tls": True, "ca_pem": other, "ca_mode": "leaf"})
    assert split_host("a.b:8443") == ("a.b", 8443) and split_host("https://a.b/x") == ("a.b", 443)
