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
import time
from collections import deque
from typing import Any

API = "/policy/api/v1"
MAX_PORTS = 2000
EP = "/infra/sites/default/enforcement-points/default"
VARIANTS: list[dict[str, str]] = [{"enforcement_point_path": EP}, {}, {"enforcement_point_path": EP, "source": "realtime"}, {"source": "realtime"}, {"source": "cached"}]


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
        self.variant: dict[str, int] = {}               # 종류(infra·project·vpc) → 되는 요청 형식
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
        order = [self.variant.get(k, 0)] + ([i for i in range(len(VARIANTS)) if i != self.variant.get(k, 0)] if probe else [])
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

    async def collect(self) -> None:
        try:
            if time.time() - self.listed > 300 or not self.ports:
                await self._list()
            vif = await self.c._vif_map()
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"[:160]
            raise
        sem, now, rows, failed = asyncio.Semaphore(6), time.time(), {}, 0
        codes: dict[str, int] = {}
        bad = lambda m: codes.__setitem__(m, codes.get(m, 0) + 1)   # noqa: E731
        tried: dict[str, int] = {}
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
            net, v = path.rsplit("/ports/", 1)[0], vif.get((p.get("attachment") or {}).get("id", ""), {})
            nm = p.get("display_name") or p.get("id", "")
            row = {"path": path, "net": net, "vm": v.get("vm") or (nm.split("@")[0].removesuffix(".vmx").split("/")[-1] if ".vmx@" in nm else ""), "port": nm, "ips": _ips(p, v), "mac": v.get("mac", ""),
                   "nic": v.get("label", ""), "rx_bps": None, "tx_bps": None, "rx_pps": None, "tx_pps": None, "ts": t}
            if st is None:
                failed += 1
                rows[path] = {**row, "ok": False}
                return
            fw = st.get("dropped_by_firewall_packets") or {}
            cur = (t, _tot(st.get("tx_bytes")), _tot(st.get("rx_bytes")), _tot(st.get("tx_packets")), _tot(st.get("rx_packets")))      # VM 기준
            row.update(ok=True, rx_total=cur[1], tx_total=cur[2], drops=_tot(st.get("rx_packets"), "dropped") + _tot(st.get("tx_packets"), "dropped"),
                       dfw=sum(int(x) for x in fw.values() if isinstance(x, (int, float)) and not isinstance(x, bool)) if isinstance(fw, dict) else 0)
            q = self.prev.get(path)
            if q and 5 < t - q[0] < 900 and all(a >= b for a, b in zip(cur[1:], q[1:])):
                dt = t - q[0]
                row.update(rx_bps=(cur[1] - q[1]) * 8 / dt, tx_bps=(cur[2] - q[2]) * 8 / dt, rx_pps=(cur[3] - q[3]) / dt, tx_pps=(cur[4] - q[4]) / dt)
                self.vm_series.setdefault(path, deque(maxlen=120)).append((round(t), round(row["rx_bps"]), round(row["tx_bps"])))
            self.prev[path] = cur
            rows[path] = row
        await asyncio.gather(*[one(k, p) for k, p in list(self.ports.items())])
        self.rows, self.failed = rows, failed
        self.runs += 1
        for d in (self.prev, self.vm_series):
            for k in [k for k in d if k not in self.ports]:
                d.pop(k, None)
        agg: dict[str, list] = {}
        for r in rows.values():
            if r["rx_bps"] is not None:
                a = agg.setdefault(r["net"], [0.0, 0.0])
                a[0] += r["rx_bps"]
                a[1] += r["tx_bps"]
        for n, (a, b) in agg.items():
            self.series.setdefault(n, deque(maxlen=360)).append((round(now), round(a), round(b)))
        for n in [n for n in self.series if n not in self.nets]:
            self.series.pop(n, None)
        self.ts = time.time()
        self.error = f"포트 {failed}개 NSX 통계 조회 실패 — {max(codes, key=codes.get) if codes else ''}" if failed else ""

    def _net(self, path: str) -> dict:
        x = self.nets.get(path) or {}
        parts = path.split("/")
        at = lambda k: parts[parts.index(k) + 1] if k in parts and parts.index(k) + 1 < len(parts) else ""   # noqa: E731
        cidr = ",".join(s.get("network") or s.get("gateway_address") or "" for s in x.get("subnets") or [] if isinstance(s, dict)) or ",".join(x.get("ip_addresses") or [])
        return {"path": path, "name": x.get("display_name") or path.rsplit("/", 1)[-1], "kind": "VPC 서브넷" if "/vpcs/" in path else "세그먼트", "vpc": x.get("_vpc") or at("vpcs"),
                "project": at("projects"), "cidr": cidr, "vlan": ",".join(str(v) for v in x.get("vlan_ids") or [])}

    def view(self, vm_ip: dict[str, list[str]] | None = None) -> dict[str, Any]:
        """화면용 — 세그먼트별 합계·VM 별 목록. vm_ip: VM 이름 → IP(vCenter)"""
        live = time.time() - self.fallback_ts < 180
        rows = []
        for r in self.rows.values():                     # NSX 값이 아직 없거나 실패한 포트는 같은 vNIC 의 vCenter 통계
            f = self.fallback.get(r["mac"]) if live and r["rx_bps"] is None else None
            rows.append({**r, "rx_bps": f[0], "tx_bps": f[1], "rx_pps": f[2], "tx_pps": f[3], "src": "vcenter"} if f else r)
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
        return {"connector": self.c.name, "ts": self.ts, "error": self.error, "mode": self.mode, "failed": self.failed, "ports": len(self.rows), "ready": any(r["rx_bps"] is not None for r in self.rows.values()),
                "nets": sorted(({**n, "series": [list(p) for p in self.series.get(p0) or []]} for p0, n in nets.items()), key=lambda n: -(n["rx_bps"] + n["tx_bps"])), "vms": vms[:1000]}
