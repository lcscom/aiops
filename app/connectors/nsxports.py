"""2.59.0 NSX 포트별 트래픽 상시 수집 — 모든 세그먼트·VPC 서브넷에 붙은 VM 이 쓰는 대역폭(읽기 전용)

  대상 목록(5분): GET /policy/api/v1/search/query?query=resource_type:SegmentPort | VpcSubnetPort | Segment | VpcSubnet  (프로젝트 포함, 한 번에)
                  검색이 안 되면 /infra/segments/*/ports 와 /orgs/default/projects/*/{infra/segments, vpcs/*/subnets}/*/ports 를 차례로 조회
  누적 카운터(60초): GET /policy/api/v1{포트 path}/statistics — NSX 화면 'VIEW STATISTICS' 와 같은 값. 두 번의 차이로 bps·pps 계산
                  2.60.0 HTTP 400 대응 — 요청 형식(VARIANTS)을 차례로 시도해 되는 것을 종류별로 기억. 모두 안 되면 NSX 오류 문구를 남기고
                  vCenter vNIC 성능 통계로 채운다(ThreatHub.nsx_fallback)
  방향: NSX 포트의 Transmitted(tx)=포트가 VM 으로 내보낸 것, Received(rx)=VM 에게서 받은 것 → 화면은 VM 기준(수신=tx, 송신=rx)
        (세그먼트 전체의 브로드캐스트가 tx 쪽에 쌓이는 것으로 판단)
  VM 이름·IP: /api/v1/fabric/vifs · virtual-machines. NSX 가 IP 를 모르면 vCenter 게스트 IP 로 보충
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from collections import deque
from typing import Any

API = "/policy/api/v1"
MAX_PORTS = 2000
EP = "/infra/sites/default/enforcement-points/default"
# NSX 9.1.1 문서: source 를 생략하면 캐시 값, realtime 은 그 자리에서 수집. 공식 예시 요청은 enforcement_point_path 를 넣는다
VARIANTS: list[dict[str, str]] = [{"enforcement_point_path": EP, "source": "realtime"}, {"enforcement_point_path": EP}, {"source": "realtime"}, {}]
LIVE_AGE = 120                  # 2.63.0 NSX 값이 이보다 오래됐으면 '지금 속도'로 쓰지 않는다(9.1.1 실장비: realtime 을 요청해도 약 9분 전 값)
SHA = "/infra/sha/monitors/esx-obsrv-stats-management/profiles/default-profile"      # 세그먼트 데이터패스 통계 수집 설정(기본 꺼짐)
REALTIME_MAX = 400              # 포트가 이보다 많으면 NSX 부담을 줄이려 캐시 값(EP 만)을 쓴다


def _err(r) -> str:
    """NSX 오류 본문(error_code·error_message) → 한 줄"""
    try:
        j = r.json()
        e = (j.get("related_errors") or [j])[0] if isinstance(j, dict) else {}
        m = e.get("error_message") or j.get("error_message") or j.get("message") or ""
        c = e.get("error_code") or j.get("error_code") or ""
        return f"HTTP {r.status_code}{f' [{c}]' if c else ''}{': ' + str(m) if m else ''}"[:260]
    except Exception:  # noqa: BLE001
        return f"HTTP {r.status_code}"


def _kind(path: str) -> str:
    return "vpc" if "/vpcs/" in path else "project" if path.startswith("/orgs/") else "infra"


def breakdown(st: dict) -> dict[str, Any]:
    """NSX 'Port Statistics' 화면과 같은 항목(누적). 방향은 VM 기준"""
    def cnt(k: str) -> dict:
        o = st.get(k) or {}
        t, m = _tot(o), _tot(o, "multicast_broadcast")
        return {"total": t, "mcast": m, "unicast": max(0, t - m), "dropped": o.get("dropped") if isinstance(o, dict) else None}
    sec = st.get("dropped_by_security_packets") or {}
    fw = st.get("dropped_by_firewall_packets") or {}
    return {"rx": {"bytes": cnt("tx_bytes"), "packets": cnt("tx_packets")}, "tx": {"bytes": cnt("rx_bytes"), "packets": cnt("rx_packets")},
            "spoofguard": {str(x.get("packet_type")): _tot(x, "counter") for x in sec.get("spoof_guard_dropped") or [] if isinstance(x, dict)},
            "dhcp_server": {"IPV4": _tot(sec, "dhcp_server_dropped_ipv4"), "IPV6": _tot(sec, "dhcp_server_dropped_ipv6")},
            "dhcp_client": {"IPV4": _tot(sec, "dhcp_client_dropped_ipv4"), "IPV6": _tot(sec, "dhcp_client_dropped_ipv6")}, "bpdu": _tot(sec, "bpdu_filter_dropped"),
            "firewall": {k: int(v) for k, v in fw.items() if isinstance(v, (int, float)) and not isinstance(v, bool)} if isinstance(fw, dict) else {},
            "updated": (st.get("last_update_timestamp") or 0) / 1000}


def _tot(o: Any, k: str = "total") -> int:
    try:
        return int((o or {}).get(k) or 0) if isinstance(o, dict) else int(o or 0)
    except (TypeError, ValueError):
        return 0


def _ips(p: dict, v: dict) -> list[str]:
    out = []
    for x in [*(v.get("ips") or []), *(b.get("ip_address") for b in p.get("address_bindings") or [] if isinstance(b, dict))]:
        try:
            a = ipaddress.ip_address(str(x).split("/")[0])
        except ValueError:
            continue
        if a.version == 4 and not a.is_link_local and str(a) not in out:
            out.append(str(a))
    return out


class NsxPorts:
    def __init__(self, conn):
        self.c = conn
        self.ports: dict[str, dict] = {}
        self.nets: dict[str, dict] = {}
        self.rows: dict[str, dict] = {}
        self.prev: dict[str, tuple] = {}
        self.series: dict[str, deque] = {}              # 세그먼트 path → (ts, rx, tx) 최근 6시간
        self.vm_series: dict[str, deque] = {}           # 포트 path → 최근 2시간
        self.listed = 0.0
        self.ts = 0.0
        self.error = ""
        self.mode = ""
        self.failed = 0
        self.runs = 0
        self.seconds = 0.0
        self.stale = 0                                  # 이번에 갱신 시각이 그대로였던 포트
        self.rules: list[dict] = []                     # 2.62.0 DFW 규칙 적중(5분)
        self.rules_at = 0.0
        self.rules_error = ""
        self.variant: dict[str, int] = {}               # 종류(infra·project·vpc) → 되는 요청 형식
        self.tn: dict[str, bool] = {}                   # 종류 → transport_node_id 를 넣으면 새 값이 오는가
        self.tn_at = 0.0
        self.host: dict[str, str] = {}                  # 포트 path → 호스트(전송 노드) id
        self.ages: list[float] = []                     # 이번 조회에서 값의 나이(초)
        self.period = 0.0                               # NSX 가 값을 갱신한 간격(관측)
        self.rec_at = 0.0
        self.fallback: dict[str, tuple] = {}            # MAC → (수신, 송신 bps) vCenter 통계
        self.fallback_ts = 0.0

    async def _search(self, kind: str) -> list[dict] | None:
        code, rows = await self.c._paged(f"{API}/search/query", query=f"resource_type:{kind}")
        return rows if code < 300 else None

    async def _list(self) -> None:
        nets: dict[str, dict] = {}
        ports: dict[str, dict] = {}
        sp = await self._search("SegmentPort")
        vp = await self._search("VpcSubnetPort") if sp is not None else None
        if sp:
            self.mode = "검색 API"
            for x in (await self._search("Segment") or []) + (await self._search("VpcSubnet") or []):
                nets[x.get("path", "")] = x
            for p in [*sp, *(vp or [])]:
                ports[p.get("path", "")] = p
        else:
            self.mode = "목록 API"
            code, segs = await self.c._paged(f"{API}/infra/segments")
            if code >= 300:
                raise RuntimeError(f"세그먼트 목록 HTTP {code}")
            for s in segs:
                nets[s.get("path") or f"/infra/segments/{s.get('id')}"] = s
        if not vp:                                       # 검색 결과에 VPC 포트가 없으면 직접 내려가며 확인
            _, pjs = await self.c._paged(f"{API}/orgs/default/projects")
            for pj in pjs[:50]:
                b = f"/orgs/default/projects/{pj.get('id')}"
                if not sp:
                    for s in (await self.c._paged(f"{API}{b}/infra/segments"))[1]:
                        nets[s.get("path") or f"{b}/infra/segments/{s.get('id')}"] = s
                for v in (await self.c._paged(f"{API}{b}/vpcs"))[1][:200]:
                    for s in (await self.c._paged(f"{API}{b}/vpcs/{v.get('id')}/subnets"))[1][:200]:
                        path = s.get("path") or f"{b}/vpcs/{v.get('id')}/subnets/{s.get('id')}"
                        nets[path] = {**s, "_vpc": v.get("display_name") or v.get("id")}
        have = {p.rsplit("/ports/", 1)[0] for p in ports}
        for path in [n for n in nets if n and n not in have and (not sp or "/vpcs/" in n)][:500]:
            for p in (await self.c._paged(f"{API}{path}/ports"))[1]:
                ports[p.get("path") or f"{path}/ports/{p.get('id')}"] = p
        ports.pop("", None)
        self.nets, self.ports, self.listed = nets, dict(list(ports.items())[:MAX_PORTS]), time.time()

    async def fetch(self, path: str, probe: bool = False) -> tuple[dict | None, str]:
        """포트 통계 1건. probe=True 면 안 되는 형식을 건너뛰며 되는 것을 찾아 기억"""
        k, first = _kind(path), ""
        if self.tn.get(k) and self.host.get(path):
            r = await self.c.http.get(f"{API}{path}/statistics", params=self._tnq(path))
            if r.status_code < 300 and "rx_bytes" in (r.json() or {}):
                return r.json(), ""
        start = self.variant.get(k, 1 if len(self.ports) > REALTIME_MAX else 0)
        order = [start] + ([i for i in range(len(VARIANTS)) if i != start] if probe else [])
        for i in order:
            r = await self.c.http.get(f"{API}{path}/statistics", params=VARIANTS[i] or None)
            if r.status_code < 300:
                self.variant[k] = i
                st = r.json()
                if isinstance(st, dict) and isinstance(st.get("results"), list):       # 일부 버전은 전송 노드별 목록
                    st = st["results"][0] if st["results"] else {}
                return (st if isinstance(st, dict) else {}), ""
            first = first or _err(r)
            if r.status_code not in (400, 404, 412, 500):
                break
        return None, first

    def _tnq(self, path: str) -> dict[str, str]:
        return {"enforcement_point_path": EP, "stats_type": "DATAPATH_STATS", "transport_node_id": self.host.get(path, ""), "source": "realtime"}

    async def _try_tn(self) -> None:
        """값이 오래된 종류마다 1시간에 한 번, VM 이 있는 호스트(transport_node_id)를 지정하면 새 값이 오는지 확인하고 될 때만 사용"""
        self.tn_at = time.time()
        for k in ("infra", "project", "vpc"):
            r = next((r for p, r in self.rows.items() if _kind(p) == k and r["ok"] and r.get("rx_total") and self.host.get(p) and (r.get("age") or 0) > LIVE_AGE), None)
            if not r or self.tn.get(k):
                continue
            try:
                x = await self.c.http.get(f"{API}{r['path']}/statistics", params=self._tnq(r["path"]))
                j = x.json() if x.status_code < 300 else {}
                age = time.time() - _tot(j, "last_update_timestamp") / 1000
                self.tn[k] = "rx_bytes" in j and age < 60 and _tot(j.get("tx_bytes")) >= r["rx_total"] and _tot(j.get("rx_bytes")) >= r["tx_total"]
            except Exception:  # noqa: BLE001
                self.tn[k] = False

    def live(self, r: dict) -> dict[str, Any]:
        """화면에 쓸 속도 하나 — NSX 값이 새것이면 NSX, 아니면 같은 vNIC(MAC)의 vCenter 값, 그것도 없으면 NSX 갱신 간격의 평균"""
        old = (r.get("age") or 0) > LIVE_AGE
        f = self.fallback.get(r["mac"]) if time.time() - self.fallback_ts < 180 and (r["rx_bps"] is None or old) else None
        if f:
            return {"rx_bps": f[0], "tx_bps": f[1], "rx_pps": f[2], "tx_pps": f[3], "src": "vcenter"}
        return {**{k: r[k] for k in ("rx_bps", "tx_bps", "rx_pps", "tx_pps")}, "src": "avg" if old and r["rx_bps"] is not None else None}

    def record(self) -> None:
        """추이(1분) — 화면에 보이는 것과 같은 값"""
        now = time.time()
        if now - self.rec_at < 50:
            return
        agg: dict[str, list] = {}
        for p, r in self.rows.items():
            v = self.live(r)
            if v["rx_bps"] is None:
                continue
            self.vm_series.setdefault(p, deque(maxlen=120)).append((round(now), round(v["rx_bps"]), round(v["tx_bps"])))
            a = agg.setdefault(r["net"], [0.0, 0.0])
            a[0] += v["rx_bps"]
            a[1] += v["tx_bps"]
        for n, (a, b) in agg.items():
            self.series.setdefault(n, deque(maxlen=360)).append((round(now), round(a), round(b)))
        if agg:
            self.rec_at = now

    async def collect(self) -> None:
        try:
            if time.time() - self.listed > 300 or not self.ports:
                await self._list()
            vif = await self.c._vif_map()
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"[:160]
            raise
        self.host = {p: (vif.get((x.get("attachment") or {}).get("id", "")) or {}).get("host", "") for p, x in self.ports.items()}
        sem, now, rows, failed, stale = asyncio.Semaphore(8), time.time(), {}, 0, 0
        codes: dict[str, int] = {}
        bad = lambda m: codes.__setitem__(m, codes.get(m, 0) + 1)   # noqa: E731
        tried: dict[str, int] = {}
        gaps: list[float] = []
        for path in self.ports:                          # 종류마다 앞의 3개로 되는 요청 형식을 먼저 찾음
            k = _kind(path)
            if tried.get(k, 0) < 3:
                tried[k] = tried.get(k, 0) + 1
                try:
                    if (await self.fetch(path, probe=True))[0] is not None:
                        tried[k] = 9
                except Exception:  # noqa: BLE001 — 아래 본 조회에서 이유를 남김
                    pass

        async def one(path: str, p: dict) -> None:
            nonlocal failed
            async with sem:
                try:
                    st, why = await self.fetch(path)
                    if st is None:
                        bad(why)
                except Exception as e:  # noqa: BLE001
                    st = None
                    bad(type(e).__name__)
            t = time.time()
            lu = _tot(st, "last_update_timestamp") / 1000 if st else 0          # 값이 만들어진 시각 — 조회 시각이 아니라 이걸로 나눠야 맞다
            at = min(lu, t) if lu else t
            net, v = path.rsplit("/ports/", 1)[0], vif.get((p.get("attachment") or {}).get("id", ""), {})
            nm = p.get("display_name") or p.get("id", "")
            row = {"path": path, "net": net, "vm": v.get("vm") or (nm.split("@")[0].removesuffix(".vmx").split("/")[-1] if ".vmx@" in nm else ""), "port": nm, "ips": _ips(p, v), "mac": v.get("mac", ""),
                   "nic": v.get("label", ""), "rx_bps": None, "tx_bps": None, "rx_pps": None, "tx_pps": None, "ts": t, "age": max(0.0, t - lu) if lu else None}
            if st is None:
                failed += 1
                rows[path] = {**row, "ok": False}
                return
            fw = st.get("dropped_by_firewall_packets") or {}
            cur = (at, _tot(st.get("tx_bytes")), _tot(st.get("rx_bytes")), _tot(st.get("tx_packets")), _tot(st.get("rx_packets")))      # VM 기준
            row.update(ok=True, rx_total=cur[1], tx_total=cur[2], drops=_tot(st.get("rx_packets"), "dropped") + _tot(st.get("tx_packets"), "dropped"),
                       dfw=sum(int(x) for x in fw.values() if isinstance(x, (int, float)) and not isinstance(x, bool)) if isinstance(fw, dict) else 0)
            q = self.prev.get(path)
            if q and at - q[0] < 1 and cur[1:] == q[1:]:          # 캐시가 아직 갱신되지 않음 — 0 으로 보이지 않게 직전 속도 유지
                nonlocal stale
                stale += 1
                old = self.rows.get(path) or {}
                row.update({k: old.get(k) for k in ("rx_bps", "tx_bps", "rx_pps", "tx_pps")})
                rows[path] = row
                return
            if q and 5 <= at - q[0] < 7200 and all(a >= b for a, b in zip(cur[1:], q[1:])):
                dt = at - q[0]
                row.update(rx_bps=(cur[1] - q[1]) * 8 / dt, tx_bps=(cur[2] - q[2]) * 8 / dt, rx_pps=(cur[3] - q[3]) / dt, tx_pps=(cur[4] - q[4]) / dt)
                if lu:
                    gaps.append(dt)
            self.prev[path] = cur
            rows[path] = row
        await asyncio.gather(*[one(k, p) for k, p in list(self.ports.items())])
        self.rows, self.failed = rows, failed
        self.runs += 1
        self.ages = sorted(r["age"] for r in rows.values() if r.get("age") is not None)
        if gaps:
            self.period = sorted(gaps)[len(gaps) // 2]
        if time.time() - self.tn_at > 3600 and self.old():
            await self._try_tn()
        self.stale, self.seconds = stale, round(time.time() - now, 1)
        if self.seconds > 45 and 0 in self.variant.values():       # 실시간 조회가 주기를 못 따라가면 캐시 값으로
            self.variant = {k: 1 if v == 0 else v for k, v in self.variant.items()}
        if time.time() - self.rules_at > 300:
            self.rules_at = time.time()
            await self._rules()
        for d in (self.prev, self.vm_series):
            for k in [k for k in d if k not in self.ports]:
                d.pop(k, None)
        if not self.old():                              # 오래된 값이면 vCenter 값을 받은 뒤(nsx_fallback) 기록
            self.record()
        for n in [n for n in self.series if n not in self.nets]:
            self.series.pop(n, None)
        self.ts = time.time()
        self.error = f"포트 {failed}개 NSX 통계 조회 실패 — {max(codes, key=codes.get) if codes else ''}" if failed else ""

    def old(self) -> bool:
        """NSX 가 준 값이 전반적으로 오래됐는가(나이의 중앙값)"""
        return bool(self.ages) and self.ages[len(self.ages) // 2] > LIVE_AGE

    async def _rules(self) -> None:
        """분산 방화벽 규칙 적중 — GET {정책}/statistics (NSX 9.1.1 East West › Distributed Firewall › Statistics)"""
        try:
            code, pol = await self.c._paged(f"{API}/infra/domains/default/security-policies")
            if code >= 300:
                self.rules_error = f"정책 목록 HTTP {code}"
                return
            out, why = [], ""
            for p in pol[:60]:
                path = p.get("path") or f"/infra/domains/default/security-policies/{p.get('id')}"
                r = await self.c.http.get(f"{API}{path}/statistics", params={"enforcement_point_path": EP})
                if r.status_code >= 300:
                    why = why or _err(r)
                    continue
                for ep in (r.json() or {}).get("results") or []:
                    if not isinstance(ep, dict):
                        continue
                    st = ep.get("statistics")                                   # 버전에 따라 강제 지점별로 감싸거나 규칙을 바로 나열
                    for x in (st.get("results") or []) if isinstance(st, dict) else ([ep] if "rule" in ep else []):
                        out.append({"policy": p.get("display_name") or p.get("id"), "rule": str(x.get("rule") or x.get("internal_rule_id") or "").rsplit("/", 1)[-1], "id": x.get("internal_rule_id"),
                                    "hits": _tot(x, "hit_count"), "bytes": _tot(x, "byte_count"), "sessions": _tot(x, "session_count")})
            self.rules, self.rules_error = sorted(out, key=lambda x: (-x["hits"], -x["bytes"]))[:100], why if not out else ""
        except Exception as e:  # noqa: BLE001
            self.rules_error = f"{type(e).__name__}: {e}"[:160]

    async def probe(self) -> list[dict[str, Any]]:
        """이 앱이 NSX 에서 쓰는 API 를 하나씩 불러 결과를 그대로 보여 줌(모두 조회 · 목록 조회만)"""
        busy = sorted(self.ports, key=lambda p: -((self.rows.get(p) or {}).get("rx_total") or 0))       # 실제로 통신한 포트로 점검
        seg = next((p for p in busy if _kind(p) == "infra"), "")
        vpc = next((p for p in busy if _kind(p) == "vpc"), "")
        ids = "/infra/settings/firewall/security/intrusion-services"
        T = [("버전", "GET", "/api/v1/node/version", None), ("포트 검색", "GET", f"{API}/search/query", {"query": "resource_type:SegmentPort", "page_size": 1}), ("VPC 포트 검색", "GET", f"{API}/search/query", {"query": "resource_type:VpcSubnetPort", "page_size": 1}),
             ("VM 인터페이스(VIF)", "GET", "/api/v1/fabric/vifs", {"page_size": 1}), ("VM 목록", "GET", "/api/v1/fabric/virtual-machines", {"page_size": 1})]
        for nm, p in (("세그먼트 포트", seg), ("VPC 포트", vpc)):
            if p:
                T += [(f"{nm} 통계 — {lab}", "GET", f"{API}{p}/statistics", q) for lab, q in (("실시간", VARIANTS[0]), ("캐시", VARIANTS[1]), ("EP 없이(참고)", {}))]
                if self.host.get(p):
                    T.append((f"{nm} 통계 — 호스트 지정 실시간(참고)", "GET", f"{API}{p}/statistics", self._tnq(p)))
                T.append((f"{nm} 상태", "GET", f"{API}{p}/status", {"enforcement_point_path": EP}))
        if seg:
            T.append(("세그먼트 통계", "GET", f"{API}{seg.rsplit('/ports/', 1)[0]}/statistics", {"enforcement_point_path": EP}))
            if self.host.get(seg):
                T.append(("세그먼트 통계 — 호스트 지정 실시간(참고)", "GET", f"{API}{seg.rsplit('/ports/', 1)[0]}/statistics", self._tnq(seg)))
        T.append(("세그먼트 데이터패스 통계 수집 설정(참고)", "GET", f"{API}{SHA}", None))
        T += [("DFW 정책", "GET", f"{API}/infra/domains/default/security-policies", {"page_size": 1}), ("IDS/IPS 설정", "GET", f"{API}{ids}", None), ("IDS/IPS 탐지 요약", "POST", f"{API}{ids}/ids-summary", None), ("IDS/IPS 이벤트", "POST", f"{API}{ids}/ids-events", None),
              ("전송 노드", "GET", f"{API}{EP}/host-transport-nodes", {"page_size": 1}), ("Tier-0", "GET", f"{API}/infra/tier-0s", None), ("알람", "GET", "/api/v1/alarms", {"page_size": 1})]
        out = []
        for lab, m, url, q in T:
            t0 = time.time()
            try:
                r = await (self.c.http.post(url, json={"filters": []}, timeout=30) if m == "POST" else self.c.http.get(url, params=q, timeout=30))
                j = r.json() if r.status_code < 300 else {}
                note = ""
                if r.status_code < 300 and isinstance(j, dict):
                    if "rx_bytes" in j:
                        lu = _tot(j, "last_update_timestamp") / 1000
                        note = f"수신 {_tot(j.get('tx_bytes')):,} B · 송신 {_tot(j.get('rx_bytes')):,} B · 갱신 {f'{max(0, time.time() - lu):.0f}초 전' if lu else '시각 없음'}"
                    elif "enable_esx_datapath_per_segment_stats" in str(j):
                        note = "수집 켜짐" if '"enable_esx_datapath_per_segment_stats": true' in json.dumps(j) else "수집 꺼짐(NSX 기본값)"
                    elif "result_count" in j or "results" in j:
                        note = f"{j.get('result_count', len(j.get('results') or []))}건"
                    else:
                        note = str(j.get("product_version") or j.get("node_version") or "")
                out.append({"name": lab, "method": m, "path": url + ("?" + "&".join(f"{k}={v}" for k, v in q.items()) if q else ""), "ok": r.status_code < 300, "result": note if r.status_code < 300 else _err(r), "ms": round((time.time() - t0) * 1000)})
            except Exception as e:  # noqa: BLE001
                out.append({"name": lab, "method": m, "path": url, "ok": False, "result": f"{type(e).__name__}: {e}"[:160], "ms": round((time.time() - t0) * 1000)})
        return out

    def _net(self, path: str) -> dict:
        x = self.nets.get(path) or {}
        parts = path.split("/")
        at = lambda k: parts[parts.index(k) + 1] if k in parts and parts.index(k) + 1 < len(parts) else ""   # noqa: E731
        cidr = ",".join(s.get("network") or s.get("gateway_address") or "" for s in x.get("subnets") or [] if isinstance(s, dict)) or ",".join(x.get("ip_addresses") or [])
        return {"path": path, "name": x.get("display_name") or path.rsplit("/", 1)[-1], "kind": "VPC 서브넷" if "/vpcs/" in path else "세그먼트", "vpc": x.get("_vpc") or at("vpcs"),
                "project": at("projects"), "cidr": cidr, "vlan": ",".join(str(v) for v in x.get("vlan_ids") or [])}

    def view(self, vm_ip: dict[str, list[str]] | None = None) -> dict[str, Any]:
        """화면용 — 세그먼트별 합계·VM 별 목록. vm_ip: VM 이름 → IP(vCenter)"""
        rows = []
        for r in self.rows.values():
            rows.append({**r, **self.live(r)})
        nets = {p: {**self._net(p), "vms": 0, "rx_bps": 0.0, "tx_bps": 0.0, "dfw": 0} for p in {r["net"] for r in self.rows.values()}}
        vms = []
        for r in rows:
            n = nets[r["net"]]
            n["vms"] += 1
            n["rx_bps"] += r["rx_bps"] or 0
            n["tx_bps"] += r["tx_bps"] or 0
            n["dfw"] += r.get("dfw") or 0
            s = list(self.vm_series.get(r["path"]) or [])[-60:]
            vms.append({**{k: r.get(k) for k in ("vm", "port", "nic", "rx_bps", "tx_bps", "rx_pps", "tx_pps", "rx_total", "tx_total", "drops", "dfw", "ok", "src")},
                        "ips": r["ips"] or (vm_ip or {}).get(r["vm"], []), "net": n["name"], "net_path": r["net"], "path": r["path"], "spark": [a + b for _, a, b in s]})
        vms.sort(key=lambda v: (-((v["rx_bps"] or 0) + (v["tx_bps"] or 0)), -((v["rx_total"] or 0) + (v["tx_total"] or 0))))
        return {"connector": self.c.name, "ts": self.ts, "error": self.error, "mode": self.mode, "failed": self.failed, "rules": self.rules[:30], "rules_error": self.rules_error, "source": "캐시" if self.variant and all(v in (1, 3) for v in self.variant.values()) else "실시간", "stale": self.stale, "seconds": self.seconds, "ports": len(self.rows), "ready": any(r["rx_bps"] is not None for r in rows), "age": round(self.ages[len(self.ages) // 2]) if self.ages else None, "period": round(self.period), "old": self.old(), "live_src": "vcenter" if any(r["src"] == "vcenter" for r in rows) else "nsx",
                "nets": sorted(({**n, "series": [list(p) for p in self.series.get(p0) or []]} for p0, n in nets.items()), key=lambda n: -(n["rx_bps"] + n["tx_bps"])), "vms": vms[:1000]}
