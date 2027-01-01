"""2.55.0 방화벽·IPS 관제 대시보드 — 여러 출처를 한 화면(세계 지도 연결선·IPS 엔진 통계·트래픽·장비 상태)으로.

출처(모두 읽기 전용 — 장비 설정을 바꾸지 않음)
  · Suricata EVE JSON(syslog, pfSense/OPNsense/단독) — alert(allowed/blocked)·drop·flow·stats
      stats: detect.engines[{rules_loaded, rules_failed, last_reload}]·ips{accepted, blocked, rejected, drop_reason{rules, flow_drop,
             stream_error, …}}·decoder{pkts, bytes}·capture{kernel_packets, kernel_drops}·tcp{…}·uptime
  · pfSense/OPNsense filterlog(syslog, CSV) — pass/block 출발지·목적지 포트(분당 집계, 개별 저장 안 함)
  · FortiGate syslog(기존 집계기) — 차단 출발지·IPS 경보(국가 srccountry 포함)
  · NSX IDS/IPS(vDefend) — POST /policy/api/v1/infra/settings/firewall/security/intrusion-services/ids-summary(조회용 POST, read 권한)
  · 포털 자체 외부 로그인(실패·IP 차단·성공, Cloudflare CF-IPCountry)
  · OPNsense/pfSense REST 커넥터(CPU·온도·상태 테이블·인터페이스 bps), Redfish(서버 온도)
지도: IP → 국가는 사용자가 올린 MaxMind DB(.mmdb)로 오프라인 판정(FortiGate srccountry·CF 국가가 있으면 그 값 우선).
보관: 최근 60분은 분 단위, 최근 24시간은 시 단위(출발지 IP 상한), 서명·엔진 통계는 메모리(재시작 시 초기화).
"""
from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import os
import time
from collections import Counter, OrderedDict, deque
from typing import Any

from .geoip import GeoIP, internal
from .models import LogEvent

try:                                                        # 나라 이름 ↔ ISO alpha-2(i18n-iso-countries, scripts/dev/build-worldmap.py 가 생성)
    with open(os.path.join(os.path.dirname(__file__), "assets", "countries.json"), encoding="utf-8") as _f:
        _CJ = json.load(_f)
    ALIAS: dict[str, str] = _CJ["alias"]
    NAMES: dict[str, list[str]] = _CJ["names"]
except (OSError, ValueError, KeyError):
    ALIAS, NAMES = {}, {}


def cc_of_name(name: str) -> str:
    """FortiOS srccountry('Korea, Republic of'·'United States') 같은 이름 → ISO alpha-2"""
    n = (name or "").strip().lower()
    if not n or n in ("reserved", "n/a", "-"):
        return ""
    if len(n) == 2 and n.upper() in NAMES:
        return n.upper()
    return ALIAS.get(n, "")

DEFAULTS: dict[str, Any] = {
    "home_lat": 37.5665, "home_lon": 126.978, "home_label": "본사",
    "watch_sids": [],              # 반드시 차단돼야 하는 SID(예: 사내 필수 차단 규칙) — 실제 차단 여부·장비 규칙 동작 확인
    "map_min": 3,                  # 이보다 적은 출발지는 지도에 선을 긋지 않고 '임계 미만'으로만 셈
    "alert_dedupe": 600,           # 같은 (센서, SID, 원격 IP) 경보는 이 시간(초) 동안 1건만 이벤트로 저장
    "suricata_store": "security",  # security: 경보만 저장 | all: EVE 전 이벤트 저장(대량)
    "scan_ports": 50,              # filterlog: 1분에 한 출발지가 차단된 목적지 포트 수 — 포트 스캔 의심
    "nsx_interval": 120,
    "nsx_enabled": True,
    # 2.56.0
    "history_days": 7,             # 공격 IP·표적 이력 보관(나라·서명 합계는 35일)
    "own_ips": [],                 # 2.61.0 우리 공인 IP·대역(자동: 방화벽 인터페이스·VIP, vCenter 게스트 IP)
    "allow_ips": [],               # 차단 목록에서 항상 뺄 IP·대역(협력사·모니터링 등)
    "surge_enabled": True,         # 급증 경보 — 최근 60분이 평소 시간당 중앙값의 surge_factor 배 이상
    "surge_factor": 3.0,
    "case_hours": 24,              # 2.58.0 침해 의심 — 통과한 공격 뒤 이 시간 안에 나가는 탐지가 있으면
    "surge_min": 100,              # 이 건수 미만이면 배수와 상관없이 울리지 않음
}
REASONS = [("rules", "서명 직접 차단", ("rules", "threshold_detection_filter")),
           ("flow_drop", "차단 연결 후속", ("flow_drop",)),
           ("stream", "TCP 스트림 오류", ("stream_error", "stream_midstream", "stream_reassembly", "stream_memcap", "stream_urgent")),
           ("other", "기타 사유", None)]
FG_THREAT = ("ips", "anomaly", "virus")


def ip_in(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def fg_blocked(r: dict) -> bool:
    """FortiGate UTM 동작 → 차단 여부. detected·pass·monitored 등은 통과"""
    return str(r.get("action", "")).lower() in ("dropped", "drop", "blocked", "block", "reset", "reset_client", "reset_server", "deny", "clear_session", "drop_session", "quarantine")


def fg_sev(r: dict) -> int:
    return {"critical": 1, "error": 1, "warning": 2}.get(r.get("severity", ""), 3)


KIND_IDX = {"block": 0, "alert": 1, "allow": 2}
SRC_LABEL = {"windows": "Windows 로그인", "linux": "Linux SSH", "suricata": "Suricata", "filterlog": "pf 방화벽", "fortigate": "FortiGate", "nsx": "NSX IDS/IPS", "portal": "포털 로그인"}
IP_CAP_MIN, IP_CAP_HOUR = 2000, 4000


def _num(v: Any) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _flat(d: Any, prefix: str = "", out: dict | None = None) -> dict[str, float]:
    out = {} if out is None else out
    if isinstance(d, dict):
        for k, v in d.items():
            _flat(v, f"{prefix}{k}.", out)
    elif isinstance(d, (int, float)) and not isinstance(d, bool):
        out[prefix[:-1]] = float(d)
    return out


def parse_filterlog(msg: str) -> dict[str, Any] | None:
    """pfSense/OPNsense filterlog CSV(docs.netgate.com 'Raw Filter Log Format') → 필드"""
    body = msg.split("filterlog:", 1)[-1].strip() if "filterlog" in msg[:40] else msg.strip()
    try:
        f = next(csv.reader([body]))
    except (csv.Error, StopIteration):
        return None
    if len(f) < 10 or f[8] not in ("4", "6") or f[6] not in ("pass", "block", "reject", "match"):
        return None
    r: dict[str, Any] = {"rule": f[0], "tracker": f[3], "iface": f[4], "reason": f[5], "action": f[6], "dir": f[7], "ipver": f[8]}
    if f[8] == "4" and len(f) >= 20:
        r.update(proto=f[16].lower(), src=f[18], dst=f[19])
        rest = f[20:]
    elif f[8] == "6" and len(f) >= 17:
        r.update(proto=f[12].lower(), src=f[15], dst=f[16])
        rest = f[17:]
    else:
        return None
    if r["proto"] in ("tcp", "udp") and len(rest) >= 2:
        r["sport"], r["dport"] = rest[0], rest[1]
    return r


def eve_json(msg: str) -> dict | None:
    i = msg.find("{")
    if i < 0 or '"event_type"' not in msg:
        return None
    try:
        j = json.loads(msg[i:])
    except ValueError:
        return None
    return j if isinstance(j, dict) and j.get("event_type") else None


class ThreatHub:
    def __init__(self, engine, cfg: dict | None, data_dir: str, feed: dict | None = None):
        self.e = engine
        self.cfg: dict[str, Any] = {}
        self.configure(cfg or {})
        from .ipowner import Owners
        self.owner = Owners()                                # 2.60.0 외부 IP 의 사업자(클라우드·CDN·통신사)
        self.geo = GeoIP(os.path.join(data_dir, "geoip.mmdb"))
        self.minute = int(time.time() // 60)
        self.hour = int(time.time() // 3600)
        self.cur: dict[str, list] = {}                       # ip → [block, alert, allow, {출처}]
        self.mins: deque = deque(maxlen=60)                  # (분, {ip: [b, a, p, 출처들]})
        self.hours: deque = deque(maxlen=24)                 # (시, {ip: …})
        self.hcur: dict[str, list] = {}
        self.meta: OrderedDict[str, dict] = OrderedDict()    # ip → {cc, last, sig, dev}
        self.suri: dict[str, dict] = {}                      # 센서 → {stats, ts, hist[(ts, flat)]}
        self.sigs: OrderedDict[tuple, dict] = OrderedDict()  # (출처, sid) → 서명 기록
        self.flog: dict[str, dict] = {}                      # 방화벽(호스트) → {series, cur, ports, ifaces}
        self.scan: dict[str, set] = {}
        self.dedupe: dict[tuple, float] = {}
        self.nsx: dict[str, dict] = {}
        self.portal_cc: dict[str, str] = {}
        self.stats: Counter = Counter()
        from .threathist import ThreatHistory
        self.hist = ThreatHistory(self)                      # 2.56.0 이력·상세·표적·급증·차단 목록
        from .sectodo import SecTodo
        from .threatresp import ThreatResponse
        self.own: set[str] = set()                           # 2.61.0 우리가 쓰는 공인 IP
        self._own_at = 0.0
        from .winblock import WinBlock
        from .winsec import WinSec
        self.win = WinSec(self)
        self._win_loaded = False
        from .fgvpn import FgVpn
        self.vpn = FgVpn(self)                             # 2.77.0 FortiGate VPN 접속
        self.fwb = WinBlock(self)                          # 2.76.0 포털의 차단을 Windows 서버가 가져감
        self.todo = SecTodo(self)                            # 2.71.0 지금 할 일
        self.resp = ThreatResponse(self, feed)               # 2.58.0 침해 의심·승인 차단·방화벽 피드

    def configure(self, cfg: dict) -> None:
        c = {**DEFAULTS, **{k: v for k, v in (cfg or {}).items() if k in DEFAULTS and v is not None}}
        for k in ("home_lat", "home_lon"):
            c[k] = max(-90.0 if k == "home_lat" else -180.0, min(90.0 if k == "home_lat" else 180.0, _num(c[k])))
        for k, lo, hi in (("map_min", 1, 10000), ("alert_dedupe", 10, 86400), ("scan_ports", 5, 65535), ("nsx_interval", 30, 3600),
                          ("history_days", 1, 90), ("case_hours", 1, 168), ("surge_min", 1, 10_000_000)):
            try:
                c[k] = max(lo, min(hi, int(c[k])))
            except (TypeError, ValueError):
                c[k] = DEFAULTS[k]
        sids = c.get("watch_sids") or []
        if isinstance(sids, str):
            sids = [x for x in sids.replace(",", " ").split()]
        c["watch_sids"] = sorted({int(x) for x in sids if str(x).strip().isdigit()})[:50]
        c["home_label"] = str(c.get("home_label") or "본사")[:40]
        c["suricata_store"] = c["suricata_store"] if c["suricata_store"] in ("security", "all") else "security"
        c["nsx_enabled"] = bool(c.get("nsx_enabled"))
        c["surge_enabled"] = bool(c.get("surge_enabled"))
        c["surge_factor"] = max(1.5, min(100.0, _num(c["surge_factor"]) or 3.0))
        al = c.get("allow_ips") or []
        nets = []
        for x in (al.replace(",", " ").split() if isinstance(al, str) else al):
            try:
                nets.append(ipaddress.ip_network(str(x).strip(), strict=False))
            except ValueError:
                continue
        self.allow_nets = nets[:500]
        ow = c.get("own_ips") or []
        self.own_nets = []
        for x in (ow.replace(",", " ").split() if isinstance(ow, str) else ow):
            try:
                n = ipaddress.ip_network(str(x).strip(), strict=False)
            except ValueError:
                continue
            if n.prefixlen >= (16 if n.version == 4 else 32):
                self.own_nets.append(n)
        c["own_ips"] = [str(n) for n in self.own_nets[:200]]
        c["allow_ips"] = [str(n) for n in self.allow_nets]
        self.cfg = c

    # ---------------------------------------------------------------- 공통 기록
    def record(self, ip: str, kind: str, src: str, n: int = 1, cc: str = "", sig: str = "", dev: str = "") -> None:
        if not ip:
            return
        self._roll(time.time())
        e = self.cur.get(ip)
        if e is None:
            e = self.cur[ip] = [0, 0, 0, set()]
        e[KIND_IDX[kind]] += n
        e[3].add(src)
        m = self.meta.get(ip)
        if m is None:
            m = self.meta[ip] = {"cc": "", "first": time.time()}
            if len(self.meta) > 30000:
                self.meta.popitem(last=False)
        else:
            self.meta.move_to_end(ip)
        if cc:
            m["cc"] = cc.upper()[:3]
        elif not m.get("cc"):
            m["cc"] = self.geo.country(ip)
        m["last"] = time.time()
        if sig:
            m["sig"] = sig[:160]
        if dev:
            m["dev"] = dev[:80]
        self.hist.add(ip, KIND_IDX[kind], n, src, m.get("cc", ""), sig)

    @staticmethod
    def _merge(dst: dict, src: dict) -> None:
        for ip, v in src.items():
            d = dst.get(ip)
            if d is None:
                dst[ip] = [v[0], v[1], v[2], set(v[3])]
            else:
                d[0] += v[0]
                d[1] += v[1]
                d[2] += v[2]
                d[3] |= v[3]

    @staticmethod
    def _cap(d: dict, cap: int) -> dict:
        if len(d) <= cap:
            return d
        return dict(sorted(d.items(), key=lambda kv: -(kv[1][0] * 3 + kv[1][1] * 3 + kv[1][2]))[:cap])

    def _roll(self, now: float) -> None:
        m = int(now // 60)
        if m == self.minute:
            return
        prev, self.minute = self.minute, m
        cur = self._cap(self.cur, IP_CAP_MIN)
        self.mins.append((prev, cur))
        self.cur = {}
        h = int(now // 3600)
        self._merge(self.hcur, cur)
        if h != self.hour:
            self.hours.append((self.hour, self._cap(self.hcur, IP_CAP_HOUR)))
            self.hcur, self.hour = {}, h
        self.hcur = self._cap(self.hcur, IP_CAP_HOUR * 2)
        for host, f in self.flog.items():                   # filterlog 분당 정리 + 포트 스캔
            f["series"].append({"t": prev * 60, **f["cur"]})
            f["cur"] = {"pass": 0, "block": 0}
        for ip, ports in self.scan.items():
            if len(ports) >= self.cfg["scan_ports"]:
                key = ("scan", ip)
                if now - self.dedupe.get(key, 0) >= 900:
                    self.dedupe[key] = now
                    self._push(LogEvent(source="pfsense", connector="syslog", host=next(iter(self.flog), "firewall"), kind="security",
                                        severity="warning", entity="security/port-scan",
                                        message=f"방화벽: 포트 스캔 의심 — {ip} 가 1분 동안 목적지 포트 {len(ports)}개에서 차단됨",
                                        attrs={"tm_synthetic": 1, "force_anomaly": 1, "srcip": ip, "ports": len(ports), "category": "port-scan"}))
        self.scan = {}
        cut = now - 86400
        if len(self.dedupe) > 20000:
            self.dedupe = {k: t for k, t in self.dedupe.items() if t > cut}

    def _push(self, ev: LogEvent) -> None:
        try:
            self.e.submit(ev)
        except Exception:  # noqa: BLE001
            pass

    async def loop(self) -> None:
        last_nsx = 0.0
        while True:
            await asyncio.sleep(10)
            now = time.time()
            try:
                self._roll(now)
                if any(getattr(c, "demo", False) for c in getattr(self.e, "connectors", [])):
                    self.demo_tick(now)
                self._refresh_own(now)
                if not self._win_loaded:
                    self._win_loaded = True
                    await self.win.load()
                self._forti_flows(now)
                for c in getattr(self.e, "connectors", []):
                    if getattr(c, "type", "") == "nsx" and getattr(c, "enabled", True) and hasattr(c, "tick_ports"):
                        c.tick_ports()
                await self.nsx_fallback(now)
                await self.hist.tick(now)
                if self.cfg["nsx_enabled"] and now - last_nsx >= self.cfg["nsx_interval"]:
                    last_nsx = now
                    await self.poll_nsx()
            except Exception as e:  # noqa: BLE001
                print(f"[threatmap] 정리 오류: {type(e).__name__}: {e}", flush=True)

    # ---------------------------------------------------------------- syslog 입구
    def handle(self, ev: LogEvent) -> LogEvent | None:
        """엔진 submit 직전. None 이면 개별 저장 생략(집계만)."""
        if ev.attrs.get("tm_synthetic"):
            return ev
        self.stats["received"] += 1
        if ev.source == "pfsense":
            r = parse_filterlog(ev.message)
            if not r:
                return ev
            return self._filterlog(ev, r)
        j = eve_json(ev.message)
        if j is None:
            return ev
        return self._eve(ev, j)

    def local(self, ip: str) -> bool:
        """우리 쪽 주소인가 — 사설 대역 또는 우리가 쓰는 공인 IP"""
        return internal(ip) or ip in self.own or any(ip_in(ip, n) for n in self.own_nets)

    def _remote(self, s: str, d: str) -> str:
        if s and not self.local(s):
            return s
        if d and not self.local(d):
            return d
        return s or d

    def _refresh_own(self, now: float) -> None:
        if now - self._own_at < 60:
            return
        self._own_at = now
        own = {ip for ip in self.hist.vm_index() if not internal(ip)}
        for c in getattr(self.e, "connectors", []):
            if getattr(c, "type", "") == "fortigate":
                w = getattr(c, "fw", None) or {}
                own |= {x["ip"] for x in (w.get("ifaces") or {}).values() if x.get("ip")}
                own |= {v["ext"] for v in w.get("vips") or [] if v.get("ext")}
        self.own = {ip for ip in own if ip and not internal(ip)}
        for c in getattr(self.e, "connectors", []):
            if getattr(c, "type", "") == "fortigate" and hasattr(c, "own"):
                c.own = self.own

    def host_ip(self, host: str) -> str:
        """에이전트 호스트 이름 → 대표 IP(공인 우선). VM 이름·게스트 호스트 이름으로 찾음"""
        k = host.split(".")[0].lower()
        ips = []
        for c in getattr(self.e, "connectors", []):
            if getattr(c, "type", "") == "vcenter":
                for name, v in ((getattr(c, "topology", None) or {}).get("vms") or {}).items():
                    if k in (name.split(".")[0].lower(), str(v.get("hostname") or "").split(".")[0].lower()):
                        ips += [i for i in v.get("ips") or [] if i.count(".") == 3]
        if not ips:                                         # 2.65.0 vCenter 에 없는 서버는 에이전트가 접속해 온 주소
            ag = getattr(getattr(self.e, "agents", None), "items", None) or {}
            ips = [a["peer"] for n, a in ag.items() if n.split(".")[0] == k and str(a.get("peer") or "").count(".") == 3]
        return next((i for i in ips if not internal(i)), ips[0] if ips else "")

    def vip_of(self, ip: str) -> list[str]:
        """내부 IP → FortiGate VIP 의 공인 IP(NAT 로 공개된 서버)"""
        return [v["ext"] for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "fortigate" for v in (getattr(c, "fw", None) or {}).get("vips") or []
                if not v.get("off") and ip and ip in v["map"].replace("-", ",").replace(" ", "").split(",")]

    def public_vms(self) -> list[dict[str, Any]]:
        out = []
        for c in getattr(self.e, "connectors", []):
            if getattr(c, "type", "") == "vcenter":
                for name, v in ((getattr(c, "topology", None) or {}).get("vms") or {}).items():
                    p = [i for i in v.get("ips") or [] if i.count(".") == 3 and not internal(i)]
                    p += [x for i in v.get("ips") or [] for x in self.vip_of(i) if x not in p]
                    if p:
                        out.append({"vm": name, "ips": p, "os": v.get("os", ""), "hostname": v.get("hostname", ""), "windows": "windows" in str(v.get("os", "")).lower(), "vcenter": c.name})
        return sorted(out, key=lambda x: (not x["windows"], x["vm"]))[:100]

    def _filterlog(self, ev: LogEvent, r: dict) -> LogEvent | None:
        host = ev.host or ev.attrs.get("peer", "firewall")
        f = self.flog.get(host)
        if f is None:
            f = self.flog[host] = {"series": deque(maxlen=60), "cur": {"pass": 0, "block": 0}, "ports": Counter(), "ifaces": Counter(), "first": time.time()}
        f["last"] = time.time()
        blk = r["action"] in ("block", "reject")
        f["cur"]["block" if blk else "pass"] += 1
        f["ifaces"][r["iface"]] += 1
        rem = self._remote(r.get("src", ""), r.get("dst", ""))
        if blk:
            if r.get("dport"):
                f["ports"][f"{r['dport']}/{r.get('proto', '')}"] += 1
                if len(f["ports"]) > 5000:
                    f["ports"] = Counter(dict(f["ports"].most_common(1000)))
            if r.get("src") and not internal(r["src"]):
                self.scan.setdefault(r["src"], set()).add(r.get("dport", ""))
        self.record(rem, "block" if blk else "allow", "filterlog", dev=host)
        if blk and not internal(rem):
            inb = rem == r.get("src")
            self.hist.pair(rem, r.get("dst", "") if inb else r.get("src", ""), r.get("dport"), inb, 0)
        self.stats["filterlog"] += 1
        return None

    def _eve(self, ev: LogEvent, j: dict) -> LogEvent | None:
        et = str(j.get("event_type"))
        host = ev.host or str(j.get("host") or "") or ev.attrs.get("peer", "suricata")
        self.stats[f"eve_{et}"] += 1
        if et == "stats":
            self._stats(host, j.get("stats") or {})
            return None
        s, d = str(j.get("src_ip") or ""), str(j.get("dest_ip") or "")
        rem = self._remote(s, d)
        if et == "alert":
            return self._alert(ev, host, j, rem)
        if et == "drop":
            self.record(rem, "block", "suricata", dev=host)
        elif et == "flow" and rem and not internal(rem):
            self.record(rem, "allow", "suricata", dev=host)
        return ev if self.cfg["suricata_store"] == "all" else None

    def _alert(self, ev: LogEvent, host: str, j: dict, rem: str) -> LogEvent | None:
        a = j.get("alert") or {}
        sid = int(_num(a.get("signature_id")))
        sig = str(a.get("signature") or f"SID {sid}")
        blocked = str(a.get("action", "")).lower() == "blocked"
        sevn = int(_num(a.get("severity")) or 3)
        now = time.time()
        self.record(rem, "block" if blocked else "alert", "suricata", sig=sig, dev=host)
        self.hist.sig("suricata", sid, sig, sevn, 1, int(blocked))
        s_ip, d_ip = str(j.get("src_ip") or ""), str(j.get("dest_ip") or "")
        inbound = rem == s_ip
        local = d_ip if inbound else s_ip
        if rem and not internal(rem):
            self.hist.pair(rem, local, j.get("dest_port"), inbound, 0 if blocked else 1)
            self.resp.observe(rem, local, inbound, blocked, sig, sid, sevn, j.get("dest_port"))
        k = ("suricata", sid)
        r = self.sigs.get(k)
        if r is None:
            r = self.sigs[k] = {"src": "suricata", "sid": sid, "sig": sig, "cat": str(a.get("category") or ""), "sev": sevn, "count": 0, "blocked": 0,
                                "first": now, "hist": deque(maxlen=1440), "ips": OrderedDict(), "sensors": set()}
            if len(self.sigs) > 3000:
                self.sigs.popitem(last=False)
        else:
            self.sigs.move_to_end(k)
        r["count"] += 1
        r["blocked"] += 1 if blocked else 0
        r["last"], r["last_action"] = now, "blocked" if blocked else "allowed"
        r["sensors"].add(host)
        mi = int(now // 60)
        if r["hist"] and r["hist"][-1][0] == mi:
            r["hist"][-1][1] += 1
            r["hist"][-1][2] += 1 if blocked else 0
        else:
            r["hist"].append([mi, 1, 1 if blocked else 0])
        if rem:
            r["ips"][rem] = now
            r["ips"].move_to_end(rem)
            if len(r["ips"]) > 50:
                r["ips"].popitem(last=False)
        key = (host, sid, rem)
        if now - self.dedupe.get(key, 0) < self.cfg["alert_dedupe"]:
            self.stats["alert_deduped"] += 1
            return None
        self.dedupe[key] = now
        sev = {1: "error", 2: "warning"}.get(sevn, "info")
        if blocked:
            sev = {"error": "warning", "warning": "info"}.get(sev, "info")
        sp, dp = j.get("src_port"), j.get("dest_port")
        msg = (f"Suricata {'차단' if blocked else '탐지'}: {sig} — {j.get('src_ip', '')}{':' + str(sp) if sp else ''} → "
               f"{j.get('dest_ip', '')}{':' + str(dp) if dp else ''} ({j.get('proto', '')}) [SID {sid}]")
        attrs = {"tm_synthetic": 1, "sid": sid, "signature": sig, "category": r["cat"], "ids_action": "blocked" if blocked else "allowed",
                 "srcip": j.get("src_ip", ""), "dstip": j.get("dest_ip", ""), "proto": j.get("proto", ""), "sensor": host,
                 "peer": ev.attrs.get("peer", ""), "fp": f"suri|{host}|{sid}|{rem}"}
        cc = (self.meta.get(rem) or {}).get("cc")
        if cc:
            attrs["country"] = cc
        if rem and not internal(rem):
            attrs["direction"] = "inbound" if inbound else "outbound"
            if not inbound:                                 # 내부 → 외부 탐지는 감염·유출 의심이라 따로 알아보게
                msg += " · 내부에서 나가는 통신"
        vm = self.hist.vm_index().get(local)
        if vm:
            attrs["vm"] = vm["vm"]
            msg += f" · VM {vm['vm']}"
        if not blocked and sevn <= 2:
            attrs["force_anomaly"] = 1                      # 막지 못한 고·중위험 탐지만 이상징후 후보
        else:
            attrs["no_anomaly"] = 1
        return LogEvent(source="suricata", connector=ev.connector or "syslog", message=msg, severity=sev, host=host,
                        entity=f"ids/{sid}", kind="security", ts=ev.ts, attrs=attrs)

    def _stats(self, host: str, st: dict) -> None:
        now = time.time()
        s = self.suri.get(host)
        if s is None:
            s = self.suri[host] = {"hist": deque(maxlen=400), "first": now}
        flat = _flat(st)
        s["stats"], s["ts"], s["flat"] = st, now, flat
        eng = ((st.get("detect") or {}).get("engines") or [])
        s["engines"] = [{"id": x.get("id"), "rules_loaded": x.get("rules_loaded"), "rules_failed": x.get("rules_failed"),
                         "rules_skipped": x.get("rules_skipped"), "last_reload": x.get("last_reload")} for x in eng if isinstance(x, dict)][:8]
        keep = {k: v for k, v in flat.items() if k.startswith(("ips.", "decoder.pkts", "decoder.bytes", "capture.", "tcp.", "detect.alert", "flow.active", "flow.total"))}
        if s["hist"] and keep.get("decoder.pkts", 0) < s["hist"][-1][1].get("decoder.pkts", 0):
            s["hist"].clear()                               # 엔진 재시작 — 카운터 초기화
            s["restarted"] = now
        s["hist"].append((now, keep))

    # ---------------------------------------------------------------- 포털 로그인(가드 탭)
    def portal(self, kind: str, ip: str, country: str = "") -> None:
        k = {"fail": "alert", "blocked": "block", "ok": "allow"}.get(kind)
        if not k or not ip or internal(ip):
            return
        self.stats["portal"] += 1
        c = (country or "").upper()
        self.record(ip, k, "portal", cc=c if len(c) == 2 and c not in ("XX", "T1") else "")

    # ---------------------------------------------------------------- NSX IDS/IPS
    async def poll_nsx(self) -> None:
        for c in [c for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "nsx" and getattr(c, "enabled", True) and not getattr(c, "demo", False)]:
            st = self.nsx.setdefault(c.name, {"prev": {}, "ts": 0.0})
            try:
                r = await c.http.post("/policy/api/v1/infra/settings/firewall/security/intrusion-services/ids-summary", json={"filters": []}, timeout=30)
                if r.status_code >= 300:
                    st["error"] = f"HTTP {r.status_code}"
                    continue
                res = (r.json() or {}).get("results") or []
            except Exception as e:  # noqa: BLE001
                st["error"] = f"{type(e).__name__}: {e}"[:160]
                continue
            st.pop("error", None)
            first = not st["prev"]
            self.ingest_nsx(c.name, res, first)
            st["ts"] = time.time()

    def ingest_nsx(self, name: str, results: list[dict], first: bool = False) -> None:
        st = self.nsx.setdefault(name, {"prev": {}, "ts": 0.0})
        now = time.time()
        rows = []
        for x in results[:500]:
            sm = x.get("signature_metadata") or {}
            sid = int(_num(x.get("signature_id") or sm.get("signature_id")))
            tot = int(_num(x.get("total_count")))
            flows = x.get("ids_flow_details") or x.get("idsflow_details") or []
            flows = flows if isinstance(flows, list) else [flows]
            acts = {str(f.get("action_type", "")).upper() for f in flows if isinstance(f, dict)}
            blocked = bool(acts & {"DROP", "REJECT", "BLOCK"})
            prev = st["prev"].get(sid, tot if first else 0)
            delta = max(0, tot - prev) if tot >= prev else tot           # 초기화되면 전체를 새 건으로
            st["prev"][sid] = tot
            srcs = [str(f.get("source_ip") or "") for f in flows if isinstance(f, dict) and f.get("source_ip")]
            dsts = [str(f.get("destination_ip") or "") for f in flows if isinstance(f, dict) and f.get("destination_ip")]
            if delta:
                rems = [self._remote(s, d) for s, d in zip(srcs, dsts)] or srcs
                for i, ip in enumerate(rems[:10]):
                    self.record(ip, "block" if blocked else "alert", "nsx", n=max(1, delta // max(1, len(rems[:10]))) if i == 0 else 1,
                                sig=str(sm.get("name") or ""), dev=name)
                self.hist.sig("nsx", sid, str(sm.get("name") or f"SID {sid}"),
                              {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 2}.get(str(sm.get("signature_severity") or sm.get("severity") or "").upper(), 3), delta, delta if blocked else 0)
                for f in flows[:10]:
                    if isinstance(f, dict) and f.get("source_ip") and f.get("destination_ip"):
                        fs, fd = str(f["source_ip"]), str(f["destination_ip"])
                        rm = self._remote(fs, fd)
                        if not internal(rm):
                            self.hist.pair(rm, fd if rm == fs else fs, f.get("destination_port"), rm == fs, 0 if blocked else 1)
                            nsv = {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 2}.get(str(sm.get("signature_severity") or sm.get("severity") or "").upper(), 3)
                            self.resp.observe(rm, fd if rm == fs else fs, rm == fs, blocked, str(sm.get("name") or f"SID {sid}"), sid, nsv, f.get("destination_port"))
            k = ("nsx", sid)
            r = self.sigs.get(k) or {"src": "nsx", "sid": sid, "first": now, "hist": deque(maxlen=1440), "ips": OrderedDict(), "sensors": set(), "count": 0, "blocked": 0}
            sevtxt = str(sm.get("signature_severity") or sm.get("severity") or "")
            r.update(sig=str(sm.get("name") or f"SID {sid}"), cat=str(sm.get("class_type") or sm.get("attack_type") or ""),
                     sev={"CRITICAL": 1, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(sevtxt.upper(), 3), sev_text=sevtxt, count=tot,
                     blocked=tot if blocked else 0, last=_num(x.get("latest_occurence")) / 1000 or now, last_action="blocked" if blocked else "allowed",
                     vms=int(_num(x.get("affected_vm_count"))), cve=(((sm.get("cve") or []) if isinstance(sm.get("cve"), list) else [sm.get("cve")])[:3]))
            r["sensors"].add(name)
            if delta:
                r["hist"].append([int(now // 60), delta, delta if blocked else 0])
            for ip in srcs[:20]:
                r["ips"][ip] = now
            self.sigs[k] = r
            rows.append(sid)
        st["signatures"] = len(rows)

    # ---------------------------------------------------------------- 데모(demo.enabled) — 합성 값, 실제 장비 없음
    DEMO_CC = ["US", "US", "CN", "RU", "NL", "DE", "GB", "FR", "BR", "IN", "VN", "SG", "JP", "ID", "TR", "UA", "ZA", "NG", "MX", "AU", "CA", "TW", "HK", "IR"]
    DEMO_SIGS = [(2072960, "ET EXPLOIT Vite Dev Server Path Traversal (CVE-2025-30208)", 1), (2061339, "ET WEB_SPECIFIC_APPS Next.js Middleware Auth Bypass", 1),
                 (2001219, "ET SCAN Potential SSH Scan", 2), (2024364, "ET SCAN Possible Nmap User-Agent Observed", 2), (2402000, "ET DROP Dshield Block Listed Source", 2),
                 (2010935, "ET SCAN Suspicious inbound to MSSQL port 1433", 2), (2210045, "SURICATA STREAM Packet with invalid ack", 3)]

    def demo_tick(self, now: float) -> None:
        import math
        import random
        rnd = random.Random(int(now // 10))
        d = getattr(self, "_demo", None)
        if d is None:
            d = self._demo = {"t0": now, "stats": {"accepted": 213_000_000, "blocked": 9600, "flow_drop": 4900, "rules": 250, "stream_error": 4450, "pkts": 213_000_000,
                                                   "alert": 15200}, "dev": {"cpu": deque(maxlen=240), "traffic": deque(maxlen=360)}}
        st = d["stats"]
        st["accepted"] += rnd.randint(40_000, 60_000)
        b = rnd.randint(0, 6)
        st["blocked"] += b
        st["stream_error"] += b // 2
        st["flow_drop"] += b - b // 2
        st["pkts"] += 50_000 + b
        for _ in range(rnd.randint(8, 20)):
            cc = rnd.choice(self.DEMO_CC)
            ip = f"198.{rnd.randint(18, 19)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}" if cc == "US" else f"203.0.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
            ip = f"{cc}-{ip}"                                    # 데모 표식(실제 IP 와 섞이지 않게)
            kind = rnd.choice(["block", "block", "block", "allow", "allow", "alert"])
            sid, sig, sev = rnd.choice(self.DEMO_SIGS)
            self.record(ip, kind, rnd.choice(["suricata", "suricata", "filterlog"]), cc=cc, sig=sig if kind != "allow" else "", dev="demo-fw")
            if kind != "allow":
                k = ("suricata", sid)
                r = self.sigs.get(k) or {"src": "suricata", "sid": sid, "sig": sig, "cat": "데모", "sev": sev, "count": 0, "blocked": 0, "first": now,
                                         "hist": deque(maxlen=1440), "ips": OrderedDict(), "sensors": {"demo-fw"}}
                r["count"] += 1
                r["blocked"] += 1 if kind == "block" else 0
                r["last"], r["last_action"] = now, "blocked" if kind == "block" else "allowed"
                r["hist"].append([int(now // 60), 1, 1 if kind == "block" else 0])
                r["ips"][ip] = now
                self.sigs[k] = r
                self.hist.sig("suricata", sid, sig, sev, 1, 1 if kind == "block" else 0, demo=1)
                vips = [x for x in self.hist.vm_index() if x.count(".") == 3][:8] or ["10.10.1.20"]
                self.hist.pair(ip, rnd.choice(vips), rnd.choice([22, 443, 3389, 8080]), rnd.random() > .08, 0 if kind == "block" else 1)
        self._stats("demo-fw", {"ips": {"accepted": st["accepted"], "blocked": st["blocked"], "rejected": 0,
                                        "drop_reason": {"rules": st["rules"], "flow_drop": st["flow_drop"], "stream_error": st["stream_error"], "decode_error": 0}},
                                "decoder": {"pkts": st["pkts"], "bytes": st["pkts"] * 840}, "capture": {"kernel_packets": st["pkts"] + 3000, "kernel_drops": 1200},
                                "detect": {"alert": st["alert"], "engines": [{"id": 0, "rules_loaded": 38762, "rules_failed": 0, "rules_skipped": 10934,
                                                                             "last_reload": time.strftime("%Y-%m-%dT00:00:28%z")}]},
                                "tcp": {"sessions": st["pkts"] // 40, "syn": st["pkts"] // 38, "synack": st["pkts"] // 39, "rst": st["pkts"] // 340,
                                        "midstream_pickups": 1200, "reassembly_gap": 420}, "uptime": int(now - d["t0"]) + 149_000})
        ph = (now - d["t0"]) / 60
        d["dev"]["cpu"].append((now, max(2.0, 6 + 4 * math.sin(ph) + rnd.random() * 3 + (16 if rnd.random() < .05 else 0))))
        base = 2.2e6 + 1.2e6 * math.sin(ph / 3)
        d["dev"]["traffic"].append((now, max(2e5, base + rnd.random() * 6e5 + (2.6e7 if rnd.random() < .03 else 0)), max(1e5, base * .55 + rnd.random() * 5e5)))

    def _demo_device(self) -> dict[str, Any] | None:
        d = getattr(self, "_demo", None)
        if not d:
            return None
        c = d["dev"]["cpu"]
        return {"kind": "OPNsense(데모)", "connector": "demo-fw", "hostname": "demo-fw", "cpu_model": "Intel(R) N100", "cores": 4, "threads": 4,
                "cpu": c[-1][1] if c else None, "mem": 31.0, "online": True, "ts": time.time(), "states": {"current": 4021, "limit": 800000},
                "temps": [{"name": "Zone 0", "c": 27.9}], "cpu_series": [[round(t), round(v, 1)] for t, v in c],
                "traffic": {"wan": [[round(t), round(i), round(o)] for t, i, o in d["dev"]["traffic"]]}, "wan": "wan", "rules": {}}

    # ---------------------------------------------------------------- 조회
    def _window(self, minutes: int) -> dict[str, list]:
        now = time.time()
        self._roll(now)
        agg: dict[str, list] = {}
        if minutes <= 60:
            for m, d in list(self.mins)[-max(0, minutes - 1):] if minutes > 1 else []:
                if m * 60 >= now - minutes * 60 - 60:
                    self._merge(agg, d)
            self._merge(agg, self.cur)
        else:
            for h, d in list(self.hours)[-(minutes // 60):]:
                self._merge(agg, d)
            self._merge(agg, self.hcur)
            self._merge(agg, self.cur)
        fg = getattr(self.e, "fortigate", None)                # FortiGate 차단 출발지(분당, 최근 60분까지)
        if fg is not None:
            n = min(60, minutes)
            src = Counter()
            ok = Counter()
            if minutes > 60:                                   # 2.59.0 60분이 넘는 기간은 시간 단위 보관분
                for _, dn, al in [*list(fg.hours)[-(minutes // 60):], fg.hr]:
                    src.update(dn)
                    ok.update(al)
            else:
                for c in list(fg.deny_src)[-n:]:
                    src.update(c)
                for c in list(fg.ok_src)[-n:]:
                    ok.update(c)
            src.update(fg.cur_src)
            ok.update(fg.cur_ok)
            for ip, cnt in src.most_common(1000):
                self._merge(agg, {ip: [cnt, 0, 0, {"fortigate"}]})
            for ip, cnt in ok.most_common(1000):
                self._merge(agg, {ip: [0, 0, cnt, {"fortigate"}]})
            for r in list(fg.ips.values()):
                if r.get("last", 0) >= now - minutes * 60 and r.get("srcip"):
                    blk = fg_blocked(r)
                    rem = self._remote(r["srcip"], r.get("last_dst", ""))
                    self._merge(agg, {rem: [r.get("count", 1) if blk else 0, 0 if blk else r.get("count", 1), 0, {"fortigate"}]})
                    if rem not in self.meta:
                        self.meta[rem] = {"cc": cc_of_name(r.get("country", "")) if rem == r["srcip"] else "", "fg_country": r.get("country", ""), "last": r["last"], "sig": r.get("sig", "")}
        return agg

    def map(self, minutes: int) -> dict[str, Any]:
        agg = self._window(minutes)
        mn = self.cfg["map_min"]
        cc: dict[str, dict] = {}
        ips, lan, unknown, below = [], 0, 0, 0
        for ip, (b, a, p, srcs) in agg.items():
            m = self.meta.get(ip) or {}
            c = m.get("cc") or self.geo.country(ip)
            tot = b + a + p
            if c == "LAN":
                lan += 1
                continue
            if tot < mn:
                below += 1
            ips.append({"ip": ip, "cc": c, "own": "", "block": b, "alert": a, "allow": p, "src": sorted(srcs), "last": m.get("last"), "sig": m.get("sig", ""),
                        "dev": m.get("dev", ""), "fg_country": m.get("fg_country", "")})
            if not c:
                unknown += 1
                c = "??"
            x = cc.setdefault(c, {"cc": c, "block": 0, "alert": 0, "allow": 0, "ips": 0, "drawn": 0, "src": set()})
            x["block"] += b
            x["alert"] += a
            x["allow"] += p
            x["ips"] += 1
            x["src"] |= set(srcs)
        for v in cc.values():                                  # 선은 나라 합계가 임계 이상일 때(출발지 하나하나는 대개 적음)
            v["drawn"] = int(v["block"] + v["alert"] + v["allow"] >= mn)
        countries = sorted(({**v, "src": sorted(v["src"]), "name": (NAMES.get(v["cc"]) or ["", ""])[0]} for v in cc.values()), key=lambda v: -(v["block"] * 3 + v["alert"] * 3 + v["allow"]))
        ips.sort(key=lambda r: -(r["block"] * 3 + r["alert"] * 3 + r["allow"]))
        for r in ips[:60]:
            r["own"] = self.owner.label(r["ip"])
        return {"home": {"lat": self.cfg["home_lat"], "lon": self.cfg["home_lon"], "label": self.cfg["home_label"]}, "minutes": minutes,
                "countries": countries[:120], "ips": ips[:60],
                "totals": {"flows": len(ips), "blocked_sources": sum(1 for r in ips if r["block"]), "alert_sources": sum(1 for r in ips if r["alert"]),
                           "below": below, "below_countries": sum(1 for v in cc.values() if not v["drawn"]), "internal": lan, "unknown": unknown, "countries": sum(1 for c in cc if c != "??"),
                           "block": sum(r["block"] for r in ips), "alert": sum(r["alert"] for r in ips), "allow": sum(r["allow"] for r in ips)},
                "geoip": {"loaded": bool(self.geo.db), **self.geo.info, "error": self.geo.error}}

    def engine(self, sensor: str = "") -> dict[str, Any]:
        """Suricata 엔진 통계 — 누적(가동 이후)·직전 5분 변화·차단 사유 분해·TCP 상세"""
        if not self.suri:
            return {"sensors": []}
        names = sorted(self.suri, key=lambda h: -self.suri[h]["ts"])
        h = sensor if sensor in self.suri else names[0]
        s = self.suri[h]
        f, st = s["flat"], s["stats"]
        now = time.time()
        base = next((x for t, x in s["hist"] if t >= now - 330), None) if s["hist"] else None
        last = s["hist"][-1][1] if s["hist"] else {}
        d5 = (lambda k: max(0.0, last.get(k, 0) - (base or last).get(k, 0)))
        acc, blk, rej = f.get("ips.accepted", 0), f.get("ips.blocked", 0), f.get("ips.rejected", 0)
        proc = acc + blk + rej or f.get("decoder.pkts", 0)
        dr = {k[len("ips.drop_reason."):]: v for k, v in f.items() if k.startswith("ips.drop_reason.")}
        reasons, used = [], set()
        for key, label, keys in REASONS:
            if keys is None:
                ks = [k for k in dr if k not in used]
            else:
                ks = [k for k in keys if k in dr]
                used |= set(ks)
            tot = sum(dr.get(k, 0) for k in ks)
            reasons.append({"key": key, "label": label, "total": tot, "parts": {k: dr[k] for k in ks if dr.get(k)},
                            "recent5": sum(d5(f"ips.drop_reason.{k}") for k in ks)})
        rsum = sum(r["total"] for r in reasons) or 1
        for r in reasons:
            r["pct"] = round(r["total"] / rsum * 100, 1)
        up = f.get("uptime", 0)
        tcp = sorted(({"key": k[4:], "total": v, "recent5": d5(k)} for k, v in f.items() if k.startswith("tcp.") and not k.endswith(("memuse", "memcap"))),
                     key=lambda r: -r["total"])
        return {"sensors": [{"name": n, "ts": self.suri[n]["ts"]} for n in names], "sensor": h, "ts": s["ts"],
                "since": s["ts"] - up if up else s["first"], "uptime": up, "restarted": s.get("restarted"),
                "processed": proc, "accepted": acc, "blocked": blk, "rejected": rej, "block_rate": round(blk / proc * 100, 4) if proc else 0,
                "recent5": {"accepted": d5("ips.accepted"), "blocked": d5("ips.blocked"), "pkts": d5("decoder.pkts")},
                "ips_mode": "ips.accepted" in f or "ips.blocked" in f,
                "reasons": reasons, "drop_reason_total": sum(dr.values()), "engines": s.get("engines") or [],
                "capture": {k[8:]: v for k, v in f.items() if k.startswith("capture.")},
                "decoder": {"pkts": f.get("decoder.pkts", 0), "bytes": f.get("decoder.bytes", 0)},
                "alerts": f.get("detect.alert", 0), "alerts5": d5("detect.alert"), "tcp": tcp[:40],
                "flow": {k[5:]: v for k, v in f.items() if k.startswith("flow.") and k.count(".") == 1}}

    def signatures(self, minutes: int) -> list[dict[str, Any]]:
        now = time.time()
        mcut = int((now - minutes * 60) // 60)
        out = []
        for r in self.sigs.values():
            win = sum(x[1] for x in r["hist"] if x[0] >= mcut)
            wb = sum(x[2] for x in r["hist"] if x[0] >= mcut)
            if not win and r.get("last", 0) < now - minutes * 60:
                continue
            out.append({"src": r["src"], "sid": r["sid"], "sig": r["sig"], "cat": r.get("cat", ""), "sev": r.get("sev", 3), "sev_text": r.get("sev_text", ""),
                        "count": r["count"], "blocked": r["blocked"], "window": win, "window_blocked": wb, "last": r.get("last"),
                        "last_action": r.get("last_action", ""), "ips": list(r["ips"])[-5:], "sensors": sorted(r["sensors"])[:5],
                        "vms": r.get("vms"), "cve": r.get("cve")})
        fg: dict[tuple, dict] = {}                             # 2.59.0 FortiGate IPS·바이러스·DoS
        for r in list(getattr(getattr(self.e, "fortigate", None), "ips", {}).values()):
            if r.get("last", 0) < now - minutes * 60 or r.get("subtype") not in FG_THREAT:
                continue
            blk, cn = fg_blocked(r), int(r.get("count", 1))
            x = fg.setdefault((r["subtype"], r["sig"]), {"src": "fortigate", "sid": r.get("attackid") or "-", "sig": r["sig"], "cat": {"ips": "IPS", "anomaly": "DoS", "virus": "바이러스"}[r["subtype"]],
                                                         "sev": 3, "sev_text": "", "count": 0, "blocked": 0, "window": 0, "window_blocked": 0, "last": 0, "last_action": "", "ips": [], "sensors": [], "vms": None, "cve": None})
            x["sev"] = min(x["sev"], fg_sev(r))
            x["count"] += cn
            x["window"] += cn
            x["blocked"] += cn if blk else 0
            x["window_blocked"] += cn if blk else 0
            if r["last"] > x["last"]:
                x["last"], x["last_action"] = r["last"], "blocked" if blk else "allowed"
            if len(x["ips"]) < 5:
                x["ips"].append(r["srcip"])
            if r.get("dev") and r["dev"] not in x["sensors"]:
                x["sensors"].append(r["dev"])
        out += fg.values()
        out.sort(key=lambda r: (-r["window"], r["sev"], -(r["last"] or 0)))
        return out[:100]

    def _forti_flows(self, now: float) -> None:
        """REST 세션 표본의 새 외부 통신 → 지도(허용). 트래픽 로그가 syslog 로 오는 장비는 그쪽이 정확하므로 버린다"""
        fg = getattr(self.e, "fortigate", None)
        for c in getattr(self.e, "connectors", []):
            q = getattr(c, "flows", None)
            if getattr(c, "type", "") != "fortigate" or not q:
                continue
            nm = (getattr(c, "status", None) or {}).get("hostname") or c.name
            use = not fg or now - fg.sys_ts.get((nm, "traffic", ""), 0) > 900
            while q:
                ip, country, _inb = q.popleft()
                if use:
                    self.record(ip, "allow", "fortigate", cc=cc_of_name(country), dev=nm)

    async def nsx_fallback(self, now: float) -> None:
        """2.60.0 NSX 포트 통계가 안 되거나(2.63.0) NSX 가 준 값이 오래됐으면 같은 vNIC(MAC)의 vCenter 통계(최근 5분 평균)로 지금 속도를 보여 줌"""
        ps = [c.ports for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "nsx" and getattr(c, "ports", None) and (c.ports.failed or not c.ports.vm_series or c.ports.old())]
        sg = getattr(self.e, "segtraffic", None)
        if ps and (not sg or not sg.vcenters()):
            for p in ps:
                p.record()
        if not ps or not sg or not sg.vcenters() or now - getattr(self, "_fb_at", 0) < 60 or getattr(self, "_fb_busy", False):
            return
        self._fb_at, self._fb_busy = now, True

        async def run():
            try:
                ov = await sg.overview(300, "all")
                m = {str(v["mac"]).lower(): (v["rx_bps"], v["tx_bps"], v["rx_pps"], v["tx_pps"]) for v in ov["vnics"] if v.get("mac") and v.get("has_data")}
                for p in ps:
                    p.fallback, p.fallback_ts = m, time.time()
                    p.record()
            except Exception as e:  # noqa: BLE001
                print(f"[nsxports] vCenter 통계 보충 실패: {type(e).__name__}: {e}", flush=True)
                for p in ps:
                    p.record()
            finally:
                self._fb_busy = False
        self._fb_task = asyncio.create_task(run())

    def nsxnet(self) -> list[dict[str, Any]]:
        """2.59.0 NSX 포트 통계(세그먼트·VPC 서브넷의 VM 별 트래픽) + 같은 IP 의 FortiGate 외부 통신"""
        ps = [c for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "nsx" and getattr(c, "enabled", True) and getattr(c, "ports", None)]
        if not ps:
            return []
        inv: dict[str, list[str]] = {}
        for ip, v in self.hist.vm_index().items():
            if ip.count(".") == 3:
                inv.setdefault(v["vm"], []).append(ip)
        ext: dict[str, dict] = {}
        for c in getattr(self.e, "connectors", []):
            if getattr(c, "type", "") == "fortigate":
                ext.update(((getattr(c, "fw", None) or {}).get("sessions") or {}).get("by_src") or {})
        out = []
        for c in ps:
            v = c.ports.view(inv)
            for x in v["vms"]:
                y = next((ext[i] for i in x["ips"] if i in ext), None)
                if y:
                    ow = Counter()
                    for ip, k in y.get("rem") or []:
                        ow[self.owner.label(ip) or "기타"] += k
                    y = {**{k: v2 for k, v2 in y.items() if k != "rem"}, "own": ow.most_common(4)}
                x["ext"] = y
            out.append(v)
        return out

    def _owners(self, rem: dict[str, list]) -> list[dict[str, Any]]:
        """현재 세션을 상대 사업자별로 묶음 — 어느 내부 IP 가 얼마나 쓰는지"""
        inv = self.hist.vm_index()
        g: dict[str, dict] = {}
        for ip, (n, b, src, pt) in rem.items():
            o = self.owner.get(ip)
            name = (o.get("service") or o.get("name") or "미확인") if o else "미확인"
            x = g.setdefault(name, {"name": name, "kind": o.get("kind", "other") if o else "other", "kind_ko": o.get("kind_ko", "기타") if o else "기타", "org": o.get("org", "") if o else "",
                                    "n": 0, "bytes": 0.0, "ips": 0, "region": Counter(), "src": Counter(), "port": Counter()})
            x["n"] += n
            x["bytes"] += b
            x["ips"] += 1
            if o and o.get("region"):
                x["region"][o["region"]] += n
            x["src"].update(src)
            x["port"].update(pt)
        out = [{**x, "region": x["region"].most_common(3), "port": x["port"].most_common(3), "src": [[i, b, (inv.get(i) or {}).get("vm", "")] for i, b in x["src"].most_common(5)], "nsrc": len(x["src"])} for x in g.values()]
        return sorted(out, key=lambda x: (-x["bytes"], -x["n"]))[:40]

    def forti(self, minutes: int) -> dict[str, Any] | None:
        """2.59.0 FortiGate 카드 — syslog·REST 로그 집계 + 커넥터가 읽은 장비 상세"""
        fg = getattr(self.e, "fortigate", None)
        devs = [c.detail() for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "fortigate" and getattr(c, "enabled", True) and hasattr(c, "detail") and getattr(c, "status", None)]
        if not devs and not (fg and fg.devices):
            return None
        raw = {c.name: ((c.fw.get("sessions") or {}).get("rem") or {}) for c in getattr(self.e, "connectors", []) if getattr(c, "type", "") == "fortigate" and hasattr(c, "fw")}
        for x in devs:
            x["owners"] = self._owners(raw.get(x["connector"]) or {})
            s = x["sessions"]
            if s:
                s["remotes"] = [[ip, c, k, self.owner.label(ip)] for ip, c, k in s.get("remotes") or []]
                s["top_dst"] = [[ip, b, self.owner.label(ip)] for ip, b in s.get("top_dst") or []]
        now, tot, ser, ports = time.time(), Counter(), {}, Counter()
        n = min(180, minutes)
        for s in (fg.series.values() if fg else []):
            for p in list(s)[-n:]:
                if p["t"] >= now - n * 60 - 60:
                    for k in ("traffic", "denied", "local_denied", "ips", "utm", "login_fail"):
                        tot[k] += p.get(k, 0)
                    q = ser.setdefault(p["t"], [0, 0, 0])
                    q[0] += p.get("denied", 0)
                    q[1] += p.get("ips", 0)
                    q[2] += max(0, p.get("traffic", 0) - p.get("denied", 0))
        if fg:
            for c in fg.cur.values():
                for k in ("traffic", "denied", "local_denied", "ips", "utm", "login_fail"):
                    tot[k] += c.get(k, 0)
            for c in [*list(fg.deny_port)[-min(60, minutes):], fg.cur_port]:
                ports.update(c)
        thr = [r for r in (fg.ips.values() if fg else []) if r.get("last", 0) >= now - minutes * 60 and r.get("subtype") in FG_THREAT]
        return {"devices": devs, "window": n, "totals": dict(tot), "series": [[t, *v] for t, v in sorted(ser.items())], "ports": ports.most_common(10),
                "detected": sum(r["count"] for r in thr), "passed": sum(r["count"] for r in thr if not fg_blocked(r) and fg_sev(r) <= 2),
                "syslog": {k: {"traffic": fg.sys_ts.get((k, "traffic", "")), "last": max((t for (d, *_), t in fg.sys_ts.items() if d == k), default=0)} for k in fg.devices} if fg else {}}

    def watch(self, minutes: int, devices: list[dict]) -> list[dict[str, Any]]:
        now = time.time()
        mcut = int((now - minutes * 60) // 60)
        rules: dict[str, dict] = {}
        for d in devices:
            for sid, v in (d.get("rules") or {}).items():
                rules.setdefault(sid, {**v, "device": d.get("hostname") or d.get("connector")})
        out = []
        for sid in self.cfg["watch_sids"]:
            r = self.sigs.get(("suricata", sid)) or self.sigs.get(("nsx", sid))
            hits = sum(x[1] for x in r["hist"] if x[0] >= mcut) if r else 0
            blocked = sum(x[2] for x in r["hist"] if x[0] >= mcut) if r else 0
            rule = rules.get(str(sid))
            state, why = "unknown", "장비 규칙 정보 없음(OPNsense REST 커넥터에 감시 SID 지정 시 확인)"
            if rule and rule.get("found") is False:
                state, why = "bad", "장비에 이 SID 규칙이 없음"
            elif rule and rule.get("found"):
                if rule.get("enabled") is False:
                    state, why = "bad", "규칙이 꺼져 있음"
                elif rule.get("action") and rule["action"] not in ("drop", "reject"):
                    state, why = "warn", f"규칙 동작이 '{rule['action']}'(차단 아님)"
                else:
                    state, why = "ok", "규칙 켜짐 · 동작 drop"
            if hits and hits > blocked:
                state, why = "bad", f"최근 {hits - blocked}건이 차단되지 않고 통과(allowed)"
            elif hits and state in ("unknown", "warn"):
                state, why = "ok", f"최근 {blocked}건 모두 차단"
            out.append({"sid": sid, "sig": (r or {}).get("sig", "") or (rule or {}).get("msg", ""), "hits": hits, "blocked": blocked,
                        "last": (r or {}).get("last"), "rule": rule, "state": state, "why": why})
        return out

    def devices(self) -> list[dict[str, Any]]:
        out = []
        for c in getattr(self.e, "connectors", []):
            t = getattr(c, "type", "")
            if t in ("opnsense", "pfsense-api") and hasattr(c, "public"):
                d = c.public()
                d["online"] = bool(d.get("ts")) and time.time() - d["ts"] < max(180, 4 * c.interval)
                out.append(d)
            elif t == "fortigate" and getattr(c, "status", None) and hasattr(c, "public"):
                out.append(c.public())
            elif t == "fortigate" and getattr(c, "status", None):
                s = c.status
                out.append({"kind": "FortiGate", "connector": c.name, "hostname": s.get("hostname") or c.name, "cpu_model": s.get("model", ""),
                            "cpu": s.get("cpu"), "mem": s.get("mem"), "temps": [], "online": time.time() - s.get("ts", 0) < 600,
                            "sessions": s.get("session"), "version": s.get("version", ""), "cpu_series": [], "traffic": {}})
        dd = self._demo_device()
        if dd:
            out.append(dd)
        return out

    def hardware(self) -> list[dict[str, Any]]:
        out = []
        for c in getattr(self.e, "connectors", []):
            temps = getattr(c, "temps", None)
            if getattr(c, "type", "") in ("redfish", "ilo", "idrac") and temps:
                hot = max((t for t in temps if t.get("c") is not None), key=lambda t: t["c"], default=None)
                if hot:
                    out.append({"host": getattr(c, "display", c.name), "max": hot["c"], "sensor": hot["name"], "warn": hot.get("warn"),
                                "crit": hot.get("crit"), "n": len(temps), "ts": getattr(c, "temps_ts", 0)})
        out.sort(key=lambda r: -r["max"])
        return out[:24]

    def filterlog(self) -> list[dict[str, Any]]:
        now = time.time()
        out = []
        for h, f in self.flog.items():
            ser = list(f["series"])[-60:] + [{"t": int(now // 60) * 60, **f["cur"], "partial": True}]
            out.append({"host": h, "last": f.get("last"), "online": now - f.get("last", 0) < 600, "series": ser,
                        "block": sum(x["block"] for x in ser), "pass": sum(x["pass"] for x in ser),
                        "top_ports": [{"port": k, "count": v} for k, v in f["ports"].most_common(10)],
                        "ifaces": [{"iface": k, "count": v} for k, v in f["ifaces"].most_common(8)]})
        return out

    def snapshot(self, minutes: int = 60, sensor: str = "") -> dict[str, Any]:
        minutes = max(5, min(1440, int(minutes)))
        devs = self.devices()
        fg = getattr(self.e, "fortigate", None)
        srcs = {"suricata": bool(self.suri) or any(k[0] == "suricata" for k in self.sigs), "filterlog": bool(self.flog),
                "fortigate": bool(fg and fg.devices) or any(d.get("kind") == "FortiGate" and d.get("online") for d in devs), "nsx": any(v.get("ts") for v in self.nsx.values()), "portal": bool(self.stats.get("portal")), "rest": bool(devs)}
        return {"now": time.time(), "minutes": minutes, "config": self.cfg, "sources": srcs,
                "devices": devs, "hardware": self.hardware(), "engine": self.engine(sensor), "signatures": self.signatures(minutes),
                "watch": self.watch(minutes, devs), "map": self.map(minutes), "forti": self.forti(minutes), "nsxnet": self.nsxnet(), "filterlog": self.filterlog(),
                "nsx": {k: {kk: vv for kk, vv in v.items() if kk != "prev"} for k, v in self.nsx.items()},
                "stats": dict(self.stats)}
