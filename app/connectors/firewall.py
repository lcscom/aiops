"""2.55.0 OPNsense · pfSense REST(선택) — 방화벽 장비의 CPU·온도·상태 테이블·인터페이스 트래픽·IPS 규칙 확인. GET 만 사용.
차단·경보 로그 자체는 syslog(filterlog·Suricata EVE)로 받는다.

OPNsense(공식 API, 키/시크릿 = HTTP Basic). 사용자 권한: Dashboard·Status: Interfaces·Diagnostics 읽기, (선택) Services: Intrusion Detection
  GET /api/diagnostics/cpu_usage/get_c_p_u_type     ["Intel(R) N100 (4 cores, 4 threads)"]   (구버전 getCPUType)
  GET /api/diagnostics/cpu_usage/stream             SSE — 첫 data 한 줄만 읽음 {"total":..,"idle":..}
  GET /api/diagnostics/system/system_temperature    [{device, device_seq, temperature, type_translated}]   (구버전 systemTemperature)
  GET /api/diagnostics/system/system_resources      {memory:{total, used}}
  GET /api/diagnostics/firewall/pf_states           {current, limit}
  GET /api/interfaces/overview/export               [{identifier, description, device, statistics:{"bytes received","bytes transmitted"}}]
  GET /api/ids/service/status                       {status}
  GET /api/ids/settings/get_rule_info/{sid}         감시 SID 의 사용·동작(drop/alert) 확인(구버전 getRuleInfo)
pfSense(비공식 pfSense-pkg-RESTAPI v2, 헤더 X-API-Key, 읽기 전용 권한)
  GET /api/v2/status/system       data{cpu_model, cpu_count, cpu_usage, temp_c, mem_usage, mbuf_usage, ...}
  GET /api/v2/status/interfaces   data[{name, descr, hwif, inbytes, outbytes}]
"""
from __future__ import annotations

import json
import re
import time
from collections import deque
from typing import Any

from ..models import LogEvent
from .base import Connector


def _f(v: Any) -> float | None:
    try:
        return float(str(v).replace("C", "").strip())
    except (TypeError, ValueError):
        return None


class _FwBase(Connector):
    kind = ""
    default_interval = 30

    def __init__(self, cfg, emit):
        super().__init__(cfg, emit)
        self.status: dict[str, Any] = {}
        self.cpu_series: deque = deque(maxlen=240)          # (ts, %)
        self.traffic: dict[str, deque] = {}                 # 인터페이스 → (ts, in_bps, out_bps)
        self._last_bytes: dict[str, tuple[float, float, float]] = {}
        self.rules: dict[int, dict[str, Any]] = {}          # 감시 SID → {enabled, action, ts}

    def _rate(self, name: str, inb: float | None, outb: float | None, now: float) -> None:
        if inb is None or outb is None:
            return
        p = self._last_bytes.get(name)
        self._last_bytes[name] = (now, inb, outb)
        if not p or now - p[0] <= 0 or inb < p[1] or outb < p[2]:      # 첫 표본·카운터 초기화
            return
        dt = now - p[0]
        self.traffic.setdefault(name, deque(maxlen=360)).append((now, (inb - p[1]) * 8 / dt, (outb - p[2]) * 8 / dt))

    def _alarms(self, st: dict) -> list[LogEvent]:
        out, name = [], st.get("hostname") or self.name
        lim = {"cpu": float(self.cfg.get("cpu_warn", 90)), "temp": float(self.cfg.get("temp_warn", 85)), "states": float(self.cfg.get("states_warn", 90))}
        slot = int(time.time() // 900)
        if st.get("cpu") is not None and st["cpu"] >= lim["cpu"] and self.seen.is_new(f"cpu:{slot}"):
            out.append(self.ev(f"{self.kind} {name} CPU 사용률 {st['cpu']:.0f}% (임계 {lim['cpu']:.0f}%)", severity="warning", kind="health",
                               host=name, entity="system/cpu"))
        tmax = max((t["c"] for t in st.get("temps") or [] if t.get("c") is not None), default=None)
        if tmax is not None and tmax >= lim["temp"] and self.seen.is_new(f"temp:{slot}"):
            out.append(self.ev(f"{self.kind} {name} 온도 {tmax:.1f}°C (임계 {lim['temp']:.0f}°C)", severity="warning", kind="health",
                               host=name, entity="system/temperature"))
        s = st.get("states") or {}
        if s.get("limit") and s.get("current") is not None and s["current"] / s["limit"] * 100 >= lim["states"] and self.seen.is_new(f"states:{slot}"):
            out.append(self.ev(f"{self.kind} {name} 상태 테이블 {s['current']:,}/{s['limit']:,} ({s['current'] / s['limit'] * 100:.0f}%) — 새 연결이 거부될 수 있음",
                               severity="warning", kind="health", host=name, entity="pf/states"))
        if st.get("ids") and st["ids"] not in ("running", "") and self.seen.is_new(f"ids:{slot}"):
            out.append(self.ev(f"{self.kind} {name} IPS(Suricata) 서비스 상태 '{st['ids']}'", severity="warning", kind="health", host=name, entity="ids/service"))
        return out

    def public(self) -> dict[str, Any]:
        st = dict(self.status)
        st.update(kind=self.kind, connector=self.name, cpu_series=[[round(t), round(v, 1)] for t, v in list(self.cpu_series)[-120:]],
                  traffic={k: [[round(t), round(i), round(o)] for t, i, o in list(v)[-120:]] for k, v in self.traffic.items()},
                  rules={str(k): v for k, v in self.rules.items()}, wan=self.cfg.get("wan", ""))
        return st

    def entities(self) -> list[dict[str, Any]]:
        s = self.status
        if not s:
            return []
        warn = (s.get("cpu") or 0) >= float(self.cfg.get("cpu_warn", 90))
        return [{"name": s.get("hostname") or self.name, "kind": "firewall", "state": "warn" if warn else "ok",
                 "detail": f"{self.kind} · {s.get('cpu_model', '')} · CPU {s.get('cpu') if s.get('cpu') is not None else '-'}%"}]


class OpnsenseConnector(_FwBase):
    type = source = "opnsense"
    kind = "OPNsense"

    async def login(self):
        k, sec = self.cfg.get("api_key") or self.cfg.get("username"), self.cfg.get("api_secret") or self.cfg.get("password")
        if not k or not sec:
            raise ValueError("API 키(api_key)와 시크릿(api_secret)이 필요합니다(System › Access › Users › API keys)")
        import httpx
        self.http.auth = httpx.BasicAuth(str(k), str(sec))

    async def _get(self, *paths: str) -> Any:
        last: Exception | None = None
        for p in paths:                                  # 신버전 snake_case → 구버전 camelCase
            r = await self.http.get(p)
            if r.status_code == 404:
                last = ValueError(f"{p} 404")
                continue
            r.raise_for_status()
            return r.json()
        raise last or ValueError("엔드포인트 없음")

    async def _cpu_now(self) -> float | None:
        try:
            async with self.http.stream("GET", "/api/diagnostics/cpu_usage/stream", timeout=8) as r:
                if r.status_code >= 300:
                    return None
                async for line in r.aiter_lines():
                    if line.startswith("data:"):
                        j = json.loads(line[5:].strip() or "{}")
                        return _f(j.get("total")) if j.get("total") is not None else (100 - _f(j.get("idle")) if _f(j.get("idle")) is not None else None)
        except Exception:  # noqa: BLE001
            return None
        return None

    async def poll(self) -> list[LogEvent]:
        now = time.time()
        st: dict[str, Any] = {"hostname": self.cfg.get("display_name") or self.host.split(":")[0], "ts": now}
        try:
            ct = await self._get("/api/diagnostics/cpu_usage/get_c_p_u_type", "/api/diagnostics/cpu_usage/getCPUType")
            s = ct[0] if isinstance(ct, list) and ct else str(ct or "")
            st["cpu_model"] = re.sub(r"\s*\(\d+ cores?.*$", "", s).strip()
            m = re.search(r"\((\d+) cores?(?:, (\d+) threads?)?", s)
            if m:
                st["cores"], st["threads"] = int(m.group(1)), int(m.group(2) or m.group(1))
        except Exception as e:  # noqa: BLE001
            st["error"] = f"CPU 정보: {type(e).__name__}: {e}"[:160]
        st["cpu"] = await self._cpu_now()
        if st["cpu"] is not None:
            self.cpu_series.append((now, st["cpu"]))
        try:
            tl = await self._get("/api/diagnostics/system/system_temperature", "/api/diagnostics/system/systemTemperature")
            st["temps"] = [{"name": f"{t.get('type_translated') or 'Zone'} {t.get('device_seq', i)}", "device": t.get("device", ""), "c": _f(t.get("temperature"))}
                           for i, t in enumerate(tl if isinstance(tl, list) else [])][:16]
        except Exception:  # noqa: BLE001
            st["temps"] = []
        try:
            res = await self._get("/api/diagnostics/system/system_resources", "/api/diagnostics/system/systemResources")
            mem = (res or {}).get("memory") or {}
            tot, used = _f(mem.get("total")), _f(mem.get("used"))
            st["mem"] = round(used / tot * 100, 1) if tot and used is not None else None
        except Exception:  # noqa: BLE001
            pass
        try:
            ps = await self._get("/api/diagnostics/firewall/pf_states")
            st["states"] = {"current": int(_f(ps.get("current")) or 0), "limit": int(_f(ps.get("limit")) or 0)}
        except Exception:  # noqa: BLE001
            pass
        try:
            rows = await self._get("/api/interfaces/overview/export")
            rows = rows.get("rows") if isinstance(rows, dict) else rows
            ifs = []
            for r_ in rows or []:
                stt = r_.get("statistics") or {}
                nm = r_.get("identifier") or r_.get("device") or ""
                ifs.append({"name": nm, "descr": r_.get("description") or nm, "device": r_.get("device", ""), "status": r_.get("status", "")})
                self._rate(nm, _f(stt.get("bytes received")), _f(stt.get("bytes transmitted")), now)
            st["interfaces"] = ifs[:32]
        except Exception:  # noqa: BLE001
            pass
        try:
            ids = await self._get("/api/ids/service/status")
            st["ids"] = str((ids or {}).get("status", ""))
        except Exception:  # noqa: BLE001
            st["ids"] = ""
        watch = [int(x) for x in (self.cfg.get("watch_sids") or []) if str(x).isdigit()][:20]
        for sid in watch:
            r0 = self.rules.get(sid)
            if r0 and now - r0["ts"] < 3600:
                continue
            try:
                j = await self._get(f"/api/ids/settings/get_rule_info/{sid}", f"/api/ids/settings/getRuleInfo/{sid}")
                j = j if isinstance(j, dict) else {}
                en = j.get("enabled")
                act = j.get("action") or ""
                if isinstance(act, dict):                    # 모델 옵션 형식 {"drop": {"selected": 1}, ...}
                    act = next((k for k, v in act.items() if isinstance(v, dict) and v.get("selected")), "")
                self.rules[sid] = {"found": bool(j), "enabled": str(en) in ("1", "True", "true") if en is not None else None,
                                   "action": str(act).lower(), "msg": str(j.get("msg") or j.get("description") or "")[:160], "ts": now}
            except Exception as e:  # noqa: BLE001
                self.rules[sid] = {"found": None, "error": f"{type(e).__name__}"[:60], "ts": now}
        self.status = st
        return self._alarms(st)

    async def checks(self) -> dict[str, Any]:
        await self.login()
        return {"cpu_type": await self._probe("GET", "/api/diagnostics/cpu_usage/get_c_p_u_type"),
                "pf_states": await self._probe("GET", "/api/diagnostics/firewall/pf_states"),
                "interfaces": await self._probe("GET", "/api/interfaces/overview/export")}


class PfsenseConnector(_FwBase):
    type = source = "pfsense-api"
    kind = "pfSense"

    async def login(self):
        k = self.cfg.get("api_key") or self.cfg.get("password")
        if not k:
            raise ValueError("REST API 키(api_key)가 필요합니다(System › REST API › Keys, 읽기 전용 권한 사용자)")
        self.http.headers["X-API-Key"] = str(k)

    async def _data(self, path: str) -> Any:
        r = await self.http.get(path)
        r.raise_for_status()
        j = r.json()
        return j.get("data") if isinstance(j, dict) and "data" in j else j

    async def poll(self) -> list[LogEvent]:
        now = time.time()
        st: dict[str, Any] = {"hostname": self.cfg.get("display_name") or self.host.split(":")[0], "ts": now}
        try:
            s = await self._data("/api/v2/status/system") or {}
            st.update(cpu_model=str(s.get("cpu_model") or ""), cores=s.get("cpu_count"), cpu=_f(s.get("cpu_usage")), mem=_f(s.get("mem_usage")),
                      platform=s.get("platform", ""), uptime=s.get("uptime", ""), mbuf=_f(s.get("mbuf_usage")))
            tc = _f(s.get("temp_c"))
            st["temps"] = [{"name": "CPU", "c": tc}] if tc else []
            if st["cpu"] is not None:
                self.cpu_series.append((now, st["cpu"]))
        except Exception as e:  # noqa: BLE001
            st["error"] = f"시스템 상태: {type(e).__name__}: {e}"[:160]
        try:
            ifs = []
            for r_ in await self._data("/api/v2/status/interfaces") or []:
                nm = r_.get("name") or r_.get("hwif") or ""
                ifs.append({"name": nm, "descr": r_.get("descr") or nm, "device": r_.get("hwif", ""), "status": r_.get("status", "")})
                self._rate(nm, _f(r_.get("inbytes")), _f(r_.get("outbytes")), now)
            st["interfaces"] = ifs[:32]
        except Exception:  # noqa: BLE001
            pass
        self.status = st
        return self._alarms(st)

    async def checks(self) -> dict[str, Any]:
        await self.login()
        return {"system": await self._probe("GET", "/api/v2/status/system"), "interfaces": await self._probe("GET", "/api/v2/status/interfaces")}
