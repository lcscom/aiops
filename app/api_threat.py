"""2.55.0 방화벽·IPS 관제 대시보드 API

  GET    /api/security/dashboard?minutes=60&sensor=   지도·IPS 엔진·서명·감시 SID·장비·트래픽·서버 온도 한 번에(view)
  PUT    /api/security/dashboard/config               본사 위치·감시 SID·지도 임계·저장 방식(settings)
  POST   /api/security/geoip                          .mmdb 업로드(본문 = 파일 바이트, 최대 128MB, settings)
  DELETE /api/security/geoip                          지우기(settings)
2.56.0 (모두 조회 — view)
  GET    /api/security/threats/history?days=7         시간별 추이·전 기간 비교·표적·상위 공격 IP·급증 상태
  GET    /api/security/threats/ip?ip=&hours=168       공격 IP 하나의 이력·표적·포트·서명
  GET    /api/security/threats/blocklist?hours=24&min=20&fmt=json|txt|csv|fortigate   차단 후보 파일(방화벽에 적용하지 않음)
"""
from __future__ import annotations

import os
import re
import tempfile
import time

from fastapi import APIRouter, HTTPException, Request, Response

from .geoip import GeoIP, MMDBError
from .threatmap import DEFAULTS

MAX_MMDB = 128 * 1024 * 1024


def build_router(ENGINE, HUB, SETTINGS, who, audit) -> APIRouter:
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

    @r.get("/api/security/threats/history")
    async def history(days: int = 7):
        return await HUB.hist.history(days)

    @r.get("/api/security/threats/ip")
    async def ip_detail(ip: str, hours: int = 168):
        ip = ip.strip()[:64]
        if not re.fullmatch(r"[0-9A-Za-z:.\-]{2,64}", ip):
            raise HTTPException(400, "IP 주소가 아닙니다")
        return await HUB.hist.ip_detail(ip, max(1, min(HUB.cfg["history_days"] * 24, hours)))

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
