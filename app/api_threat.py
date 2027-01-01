"""2.55.0 방화벽·IPS 관제 대시보드 API

  GET    /api/security/dashboard?minutes=60&sensor=   지도·IPS 엔진·서명·감시 SID·장비·트래픽·서버 온도 한 번에(view)
  PUT    /api/security/dashboard/config               본사 위치·감시 SID·지도 임계·저장 방식(settings)
  POST   /api/security/geoip                          .mmdb 업로드(본문 = 파일 바이트, 최대 128MB, settings)
  DELETE /api/security/geoip                          지우기(settings)
2.58.0
  GET    /api/security/threats/host?ip=               내부 장비 하나의 공격·발신 이력(view)
  GET    /api/security/threats/cases?state=           침해 의심 목록(view) · POST …/cases/{id}/close {verdict, note} (operate)
  POST   /api/security/threats/block {ips, days, note} · DELETE {ips}   차단 승인·해제(settings)
  GET/PUT /api/security/feed · POST /api/security/feed/token            피드 설정·주소 새로 만들기(settings)
  GET    /feed/blocklist/{token}.txt                  방화벽이 가져가는 목록(세션 없음 — 토큰 + 출발지 대역, 외부 이름이면 404)
2.56.0 (모두 조회 — view)
  GET    /api/security/threats/history?days=7         시간별 추이·전 기간 비교·표적·상위 공격 IP·급증 상태
  GET    /api/security/threats/ip?ip=&hours=168       공격 IP 하나의 이력·표적·포트·서명
  GET    /api/security/threats/blocklist?hours=24&min=20&fmt=json|txt|csv|fortigate   차단 후보 파일(방화벽에 적용하지 않음)
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import tempfile
import time

from fastapi import APIRouter, HTTPException, Request, Response

from . import triage as TR
from .geoip import GeoIP, MMDBError
from .threatmap import DEFAULTS
from .connectors.nsxports import breakdown
from .threatresp import FEED_DEFAULTS, clean_feed

MAX_MMDB = 128 * 1024 * 1024


def build_router(ENGINE, HUB, SETTINGS, who, audit, is_external=lambda r: False, client_ip=lambda r: r.client.host if r.client else "") -> APIRouter:
    r = APIRouter()

    @r.get("/api/security/dashboard")
    async def dashboard(minutes: int = 60, sensor: str = ""):
        s = HUB.snapshot(minutes, sensor[:120])
        if minutes > 1440:                                  # 2.56.0 하루 넘는 기간은 DB 이력으로 지도·서명을 바꿔 그림
            days = max(1, min(HUB.cfg["history_days"], round(minutes / 1440)))
            s["minutes"], s["map"] = days * 1440, await HUB.hist.map(days)
            s["signatures"] = [{"src": r["src"], "sid": r["sid"], "sig": r["sig"], "cat": "", "sev": r["sev"], "sev_text": "", "count": r["n"], "blocked": r["blocked"],
                                "window": r["n"], "window_blocked": r["blocked"], "last": r["last"], "last_action": "blocked" if r["blocked"] >= r["n"] else "allowed",
                                "ips": [], "sensors": [], "vms": None, "cve": None} for r in await HUB.hist.signatures(int(time.time() // 3600) - days * 24 + 1)]
        return s

    @r.get("/api/security/windows")
    async def win_overview():
        return await HUB.win.overview()

    @r.get("/api/security/windows/host")
    async def win_host(host: str, hours: int = 168):
        if host not in {h["host"] for h in (await HUB.win.overview())["hosts"]}:
            raise HTTPException(404, "로그를 받은 적 없는 서버입니다")
        return await HUB.win.detail(host, max(1, min(840, hours)))

    async def _known_host(host: str) -> None:
        if host not in {h["host"] for h in (await HUB.win.overview())["hosts"]}:
            raise HTTPException(404, "로그를 받은 적 없는 서버입니다")

    @r.get("/api/security/servers/fleet")
    async def fleet():
        """2.75.0 모든 서버 비교표 + 여러 서버를 노리는 주소"""
        return await HUB.win.watch.fleet()

    @r.get("/api/security/servers/account")
    async def account(user: str, hours: int = 840):
        if not user.strip() or len(user) > 120:
            raise HTTPException(400, "계정 이름이 필요합니다")
        return await HUB.win.watch.account(user.strip(), max(1, min(840, hours)))

    @r.get("/api/security/servers/changes")
    async def changes(host: str):
        await _known_host(host)
        return {"host": host, "items": await HUB.win.watch.history(host)}

    @r.get("/api/security/servers/triage")
    async def triage(host: str):
        """침입 확인용 읽기 전용 명령(보여 주기만 함)"""
        await _known_host(host)
        k = next(h["os"] for h in (await HUB.win.overview())["hosts"] if h["host"] == host)
        return {"host": host, "os": k, "cmd": TR.LINUX if k == "linux" else TR.WINDOWS, "read": TR.READ[k]}

    @r.get("/api/security/servers/report")
    async def report(request: Request, host: str, hours: int = 168, fmt: str = "html"):
        await _known_host(host)
        d, ch = await HUB.win.detail(host, max(1, min(840, hours))), await HUB.win.watch.history(host)
        name = re.sub(r"[^0-9A-Za-z._-]", "_", host)[:80] + time.strftime("-%Y%m%d")
        await audit(request, "server.report", host, detail={"hours": hours, "fmt": fmt})
        if fmt == "csv":
            return Response(TR.to_csv(d, ch), media_type="text/csv; charset=utf-8", headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{name}.csv"'})
        return Response(TR.to_html(d, ch, who(request).get("user", "")), media_type="text/html; charset=utf-8",
                        headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{name}.html"', "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    @r.get("/api/security/todo")
    async def sec_todo():
        """2.71.0 지금 할 일 — 보안 기능의 판정을 급한 순서로 모음"""
        return await HUB.todo.view()

    @r.post("/api/security/todo/mute")
    async def sec_todo_mute(request: Request):
        """항목 미루기(0 = 다시 보이기). 등급이 올라가면 기한 전에도 다시 나옴"""
        b = await _json(request)
        key, days = str(b.get("key") or "")[:300], b.get("days")
        if not key or days not in (0, 1, 7, 30):
            raise HTTPException(400, "key 와 days(0·1·7·30)가 필요합니다")
        try:
            await HUB.todo.mute(key, days, who(request).get("user", ""))
        except KeyError:
            raise HTTPException(404, "이미 해결됐거나 없는 항목입니다") from None
        await audit(request, "security.todo.mute", key, detail={"days": days})
        return {"ok": True}

    @r.post("/api/security/windows/trust")
    async def win_trust(request: Request):
        """2.66.0 이 서버에 이 주소로 접속한 것은 본인이라고 표시·해제"""
        b = await _json(request)
        host = str(b.get("host") or "")
        try:
            ip = str(ipaddress.ip_address(str(b.get("ip") or "").strip()))
        except ValueError:
            raise HTTPException(400, "IP 주소가 아닙니다") from None
        if host not in {h["host"] for h in (await HUB.win.overview())["hosts"]}:
            raise HTTPException(404, "로그를 받은 적 없는 서버입니다")
        on = b.get("on", True) is True
        await HUB.win.set_trust(host, ip, on, who(request).get("user", ""))
        await audit(request, "windows.trust", host, detail={"ip": ip, "on": on})
        return {"ok": True}

    @r.get("/api/security/fortigate/vpn")
    async def forti_vpn():
        """2.77.0 FortiGate VPN — 지금 접속한 사람 · 계정별 마지막 접속 · 지난 접속 · 로그인 실패"""
        return await HUB.vpn.view()

    @r.get("/api/security/fortigate/vpn/user")
    async def forti_vpn_user(user: str, dev: str = ""):
        """2.78.0 VPN 계정 하나 — 접속한 곳·시간대·들어간 서버·실패"""
        d = await HUB.vpn.user(user[:120], dev[:120])
        if not d:
            raise HTTPException(404, "접속 기록이 없는 계정입니다")
        return d

    @r.get("/api/security/fortigate/vpn/export")
    async def forti_vpn_export(request: Request):
        await audit(request, "vpn.export", "csv")
        return Response(await HUB.vpn.csv(), media_type="text/csv; charset=utf-8", headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="vpn-{time.strftime("%Y%m%d")}.csv"'})

    @r.get("/api/security/fortigate/device")
    async def forti_device(name: str = ""):
        """2.61.0 FortiGate 장비 전체 요약(설정·상태·점검)"""
        cs = [c for c in HUB.e.connectors if getattr(c, "type", "") == "fortigate" and hasattr(c, "device") and c.status]
        c = next((c for c in cs if name in (c.name, c.status.get("hostname"))), cs[0] if cs else None)
        if not c:
            raise HTTPException(404, "상태를 읽은 FortiGate 가 없습니다")
        inv = HUB.hist.vm_index()
        d = c.device()
        for v in d["vips"]:
            v["vm"] = (inv.get(v["map"].split("-")[0].split(",")[0].strip()) or inv.get(v["ext"]) or {}).get("vm", "")
        return {**d, "names": [x.status.get("hostname") or x.name for x in cs]}

    @r.get("/api/security/nsx/probe")
    async def nsx_probe(connector: str = ""):
        """2.62.0 NSX API 점검 — 사용 중인 조회 API 를 하나씩 호출해 코드·오류·응답 시간을 보여 줌"""
        cs = [c for c in HUB.e.connectors if getattr(c, "type", "") == "nsx" and getattr(c, "ports", None)]
        c = next((c for c in cs if c.name == connector), cs[0] if cs else None)
        if not c:
            raise HTTPException(404, "접속된 NSX 커넥터가 없습니다")
        return {"connector": c.name, "items": await asyncio.wait_for(c.ports.probe(), 240)}

    @r.get("/api/security/nsx/port")
    async def nsx_port(connector: str, path: str):
        """2.60.0 포트 하나의 상세(NSX Port Statistics 와 같은 항목) — 수집 중인 포트만"""
        c = next((c for c in HUB.e.connectors if c.name == connector and getattr(c, "type", "") == "nsx" and getattr(c, "ports", None)), None)
        if not c or path not in c.ports.ports:
            raise HTTPException(404, "수집 중인 포트가 아닙니다")
        try:
            st, why = await asyncio.wait_for(c.ports.fetch(path, probe=True), 30)
        except Exception as e:  # noqa: BLE001
            st, why = None, type(e).__name__
        row = next((v for v in c.ports.view()["vms"] if v["path"] == path), {})
        return {"port": c.ports.ports[path].get("display_name") or "", "row": row, "stats": breakdown(st) if st is not None else None, "error": why,
                "series": [list(p) for p in c.ports.vm_series.get(path) or []]}

    @r.get("/api/security/threats/history")
    async def history(days: int = 7):
        return await HUB.hist.history(days)

    @r.get("/api/security/threats/country")
    async def country_detail(cc: str, minutes: int = 60):
        """2.64.0 지도에서 누른 나라의 출발지·추이·표적"""
        cc = cc.strip().upper()
        if not re.fullmatch(r"[A-Z]{2}|\?\?", cc):
            raise HTTPException(400, "나라 코드가 아닙니다")
        return await HUB.hist.country(cc, max(1, min(HUB.cfg["history_days"] * 1440, minutes)))

    @r.get("/api/security/threats/ip")
    async def ip_detail(ip: str, hours: int = 168):
        ip = ip.strip()[:64]
        if not re.fullmatch(r"[0-9A-Za-z:.\-]{2,64}", ip):
            raise HTTPException(400, "IP 주소가 아닙니다")
        return {**await HUB.hist.ip_detail(ip, max(1, min(HUB.cfg["history_days"] * 24, hours))), "owner": HUB.owner.get(ip), "servers": await HUB.win.by_ip(ip, 840)}

    async def _json(request: Request) -> dict:
        try:
            b = await request.json()
        except ValueError:
            b = None
        if not isinstance(b, dict):
            raise HTTPException(400, "JSON 객체가 필요합니다")
        return b

    @r.get("/api/security/threats/host")
    async def host_detail(ip: str, hours: int = 168):
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            raise HTTPException(400, "IP 주소가 아닙니다") from None
        return await HUB.resp.host(ip, max(1, min(HUB.cfg["history_days"] * 24, hours)))

    @r.get("/api/security/threats/cases")
    async def cases(state: str = "", limit: int = 50):
        return {"items": await HUB.resp.cases(state if state in ("open", "closed") else "", max(1, min(200, limit)))}

    @r.post("/api/security/threats/cases/{cid}/close")
    async def case_close(cid: int, request: Request):
        b = await _json(request)
        try:
            c = await HUB.resp.close(cid, str(b.get("verdict", "")), str(b.get("note") or ""), who(request).get("user", ""))
        except KeyError:
            raise HTTPException(404, "없는 건입니다") from None
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        await audit(request, "threat.case_close", c["vm"] or c["peer"], detail={"id": cid, "verdict": c["verdict"], "note": str(b.get("note") or "")[:200]})
        return {"ok": True}

    def _ips(b: dict) -> list[str]:
        v = b.get("ips")
        if not isinstance(v, list) or not v or len(v) > 2000:
            raise HTTPException(400, "ips 목록이 필요합니다(최대 2,000개)")
        return [str(x) for x in v]

    @r.post("/api/security/threats/block")
    async def block(request: Request):
        b = await _json(request)
        try:
            days = max(0, min(365, int(b.get("days", 30))))
        except (TypeError, ValueError):
            raise HTTPException(400, "기간(일)은 숫자여야 합니다") from None
        res = await HUB.resp.block(_ips(b), days, str(b.get("note") or ""), who(request).get("user", ""))
        await audit(request, "threat.block", f"{len(res['added'])}개", detail={"ips": res["added"][:100], "days": days, "skipped": len(res["skipped"])})
        return res

    @r.delete("/api/security/threats/block")
    async def unblock(request: Request):
        ips = _ips(await _json(request))
        n = await HUB.resp.unblock(ips, who(request).get("user", ""))
        await audit(request, "threat.unblock", f"{n}개", detail={"ips": ips[:100]})
        return {"removed": n}

    @r.get("/api/security/feed")
    async def feed_get():
        return await HUB.resp.feed_info()

    async def _save_feed(request: Request) -> None:
        await SETTINGS.put("threatfeed", HUB.resp.feed, who(request).get("user", ""))

    @r.put("/api/security/feed")
    async def feed_put(request: Request):
        b = await _json(request)
        try:
            new = clean_feed({**HUB.resp.feed, **{k: b[k] for k in FEED_DEFAULTS if k in b and k != "token_hash"}})
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        HUB.resp.feed, HUB.resp._cache = new, (0.0, "", 0)
        await _save_feed(request)
        await audit(request, "threat.feed_config", new["mode"] if new["enabled"] else "off", detail={k: v for k, v in new.items() if k != "token_hash"})
        return await HUB.resp.feed_info()

    @r.post("/api/security/feed/token")
    async def feed_token(request: Request):
        t = HUB.resp.new_token()
        await _save_feed(request)
        await audit(request, "threat.feed_token", "새 주소")
        return {"path": f"/feed/blocklist/{t}.txt"}

    @r.get("/feed/blocklist/{token}.txt")
    async def feed_pull(token: str, request: Request):
        ip = client_ip(request)
        if is_external(request) or not HUB.resp.may_pull(token, ip):
            raise HTTPException(404)
        try:
            body = await HUB.resp.feed_text(ip)
        except Exception as e:  # noqa: BLE001 — 빈 목록을 주면 방화벽이 차단을 모두 풀어 버리므로 오류로 답해 이전 목록을 유지하게
            print(f"[threatfeed] 목록 만들기 실패: {type(e).__name__}: {e}", flush=True)
            raise HTTPException(503, "잠시 후 다시 시도하세요") from None
        return Response(body, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})

    @r.get("/feed/winblock/{i}")
    async def winblock_pull(i: str, request: Request):
        """2.76.0 Windows 서버가 자기 차단 목록을 가져감(세션 없음 — 서버별 HMAC 서명)"""
        t = None if is_external(request) else await HUB.fwb.pull(i, dict(request.query_params), client_ip(request))
        if t is None:
            raise HTTPException(404)
        return Response(t, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})

    @r.get("/api/security/windows/block")
    async def winblock_state(host: str):
        await _known_host(host)
        return await HUB.fwb.state(host)

    @r.post("/api/security/windows/block")
    async def winblock_add(request: Request):
        """{host, ips, days 0=계속(기본)~365, force} — 로그인에 성공했거나 접속 중인 주소는 confirm 으로 돌려주고 force 일 때만"""
        b = await _json(request)
        host = str(b.get("host") or "")
        if host != "*":
            await _known_host(host)
        try:
            days = max(0, min(365, int(b.get("days", 0))))
        except (TypeError, ValueError):
            raise HTTPException(400, "기간(일)은 숫자여야 합니다") from None
        if host == "*":                                          # 2.79.0 연결된 모든 서버
            res = await HUB.fwb.add_all(_ips(b), days, str(b.get("note") or ""), who(request).get("user", ""), client_ip(request))
        else:
            res = await HUB.fwb.add(host, _ips(b), days, str(b.get("note") or ""), who(request).get("user", ""), b.get("force") is True, client_ip(request))
        await audit(request, "server.block", host, detail={"ips": res["added"][:100], "days": days, "force": b.get("force") is True})
        return res

    @r.get("/api/security/servers/blocks")
    async def blocks_board():
        """2.79.0 모든 서버의 차단 상태와 이력"""
        return await HUB.fwb.board()

    @r.post("/api/security/servers/blocks")
    async def blocks_config(request: Request):
        """{share: 모든 서버에 함께 차단, vpn: VPN 로그인 실패 n회 이상 자동 차단(0=끔)}"""
        b = await _json(request)
        share, vpn = b.get("share"), b.get("vpn")
        if share is not None and not isinstance(share, bool) or vpn is not None and (isinstance(vpn, bool) or not isinstance(vpn, int) or vpn != 0 and not 5 <= vpn <= 1000):
            raise HTTPException(400, "share: true/false, vpn: 0(끔) 또는 5~1000")
        await HUB.win.flush()
        await HUB.vpn.tick(time.time())
        await HUB.fwb.config(share, vpn, who(request).get("user", ""))
        await audit(request, "server.block_config", "모든 서버", detail={"share": share, "vpn": vpn})
        return {"share": share, "vpn": vpn}

    @r.get("/api/security/windows/block/preview")
    async def winblock_preview(host: str):
        """2.80.0 자동 차단을 켜기 전에 지난 30일에 대 보기(읽기만)"""
        await _known_host(host)
        await HUB.win.flush()
        return await HUB.fwb.preview(host)

    @r.post("/api/security/windows/block/auto")
    async def winblock_auto(request: Request):
        """2.78.0 {host, n} — 실패 n회 이상인 외부 주소를 저절로 차단(0 이면 끔)"""
        b = await _json(request)
        host = str(b.get("host") or "")
        await _known_host(host)
        try:
            k = int(b.get("n"))
        except (TypeError, ValueError):
            raise HTTPException(400, "횟수는 숫자여야 합니다") from None
        if k != 0 and not 3 <= k <= 1000:
            raise HTTPException(400, "횟수는 3~1000 또는 0(끔)")
        cc, net = b.get("cc") or [], b.get("net") is True
        if not isinstance(cc, list) or len(cc) > 20 or not all(isinstance(c, str) and re.fullmatch(r"[A-Z]{2}", c) for c in cc):
            raise HTTPException(400, "나라는 KR 같은 두 글자 코드 목록")
        if cc and not HUB.geo.db:
            raise HTTPException(409, "IP → 국가 DB 가 없어 나라를 알 수 없습니다")
        await HUB.win.flush()
        await HUB.fwb.set_rule(host, k, who(request).get("user", ""), tuple(cc), net)
        await HUB.fwb.tick()
        await audit(request, "server.block_auto", host, detail={"n": k, "cc": cc, "net": net})
        return await HUB.fwb.state(host)

    @r.delete("/api/security/windows/block")
    async def winblock_del(request: Request):
        b = await _json(request)
        host = str(b.get("host") or "")
        await _known_host(host)
        gone = await HUB.fwb.remove(host, _ips(b), who(request).get("user", ""))
        await audit(request, "server.unblock", host, detail={"ips": gone[:100]})
        return {"removed": gone, **await HUB.fwb.state(host)}

    @r.get("/api/security/threats/blocklist")
    async def blocklist(request: Request, hours: int = 24, min: int = 20, limit: int = 500, fmt: str = "json"):
        if fmt not in ("json", "txt", "csv", "fortigate"):
            raise HTTPException(400, "fmt: json | txt | csv | fortigate")
        b = await HUB.hist.blocklist(hours, min, limit)
        if fmt == "json":
            return b
        body, ext = HUB.hist.render(b, fmt)
        await audit(request, "threatmap.blocklist", fmt, detail={"hours": b["hours"], "min": b["min"], "n": len(b["items"])})
        return Response(body, media_type="text/csv; charset=utf-8" if ext == "csv" else "text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="aiops-blocklist-{fmt}-{time.strftime("%Y%m%d-%H%M")}.{ext}"'})

    @r.put("/api/security/dashboard/config")
    async def config(request: Request):
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "JSON 본문이 필요합니다") from None
        if not isinstance(body, dict):
            raise HTTPException(400, "객체가 필요합니다")
        HUB.configure({**HUB.cfg, **{k: body[k] for k in DEFAULTS if k in body}})
        await SETTINGS.put("threatmap", HUB.cfg, who(request).get("user", ""))
        await audit(request, "threatmap.config", "threatmap", detail=HUB.cfg)
        return {"ok": True, "config": HUB.cfg}

    @r.post("/api/security/geoip")
    async def geoip_upload(request: Request):
        cl = int(request.headers.get("content-length") or 0)
        if cl > MAX_MMDB:
            raise HTTPException(413, "파일이 너무 큽니다(최대 128MB — 국가 DB 는 보통 10MB 이하)")
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_MMDB:
                raise HTTPException(413, "파일이 너무 큽니다")
        try:
            info = GeoIP.validate(data)
        except (MMDBError, ValueError, IndexError) as e:
            raise HTTPException(400, f"MaxMind DB(.mmdb) 형식이 아닙니다: {e}"[:200]) from None
        path = HUB.geo.path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".geoip-")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        HUB.geo.reload()
        await audit(request, "threatmap.geoip", "geoip", detail={**info, "size": len(data)})
        return {"ok": True, "geoip": {**HUB.geo.info, "error": HUB.geo.error}}

    @r.delete("/api/security/geoip")
    async def geoip_delete(request: Request):
        try:
            os.remove(HUB.geo.path)
        except FileNotFoundError:
            pass
        HUB.geo.reload()
        await audit(request, "threatmap.geoip_delete", "geoip")
        return {"ok": True}

    return r
