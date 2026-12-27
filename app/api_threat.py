"""2.55.0 방화벽·IPS 관제 대시보드 API

  GET    /api/security/dashboard?minutes=60&sensor=   지도·IPS 엔진·서명·감시 SID·장비·트래픽·서버 온도 한 번에(view)
  PUT    /api/security/dashboard/config               본사 위치·감시 SID·지도 임계·저장 방식(settings)
  POST   /api/security/geoip                          .mmdb 업로드(본문 = 파일 바이트, 최대 128MB, settings)
  DELETE /api/security/geoip                          지우기(settings)
"""
from __future__ import annotations

import os
import tempfile

from fastapi import APIRouter, HTTPException, Request

from .geoip import GeoIP, MMDBError
from .threatmap import DEFAULTS

MAX_MMDB = 128 * 1024 * 1024


def build_router(ENGINE, HUB, SETTINGS, who, audit) -> APIRouter:
    r = APIRouter()

    @r.get("/api/security/dashboard")
    async def dashboard(minutes: int = 60, sensor: str = ""):
        return HUB.snapshot(minutes, sensor[:120])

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
