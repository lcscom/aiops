"""FortiGate REST API — 상태·트래픽·세션·정책·IPS·VPN·라이선스 조회와, syslog 로 오지 않는 로그의 보충 조회(2.59.0).

인증: REST API 관리자(System > Administrators > REST API Admin)의 API 토큰 → Authorization: Bearer <token>
권한: 읽기 전용 관리자 프로필(accprofile 의 모든 항목 read) — 이 커넥터는 GET 만 사용한다. Trusted Hosts 에 AIops 주소 등록.
  GET /api/v2/monitor/system/status                 hostname·serial·version·build·model
  GET /api/v2/monitor/system/resource/usage         cpu·mem·session(현재값)
  GET /api/v2/monitor/system/ha-checksums           HA 구성원(선택)
  GET /api/v2/monitor/vpn/ssl                       SSL-VPN 접속 세션 수(선택)
2.59.0 관제 대시보드용(항목마다 따로 실패해도 나머지는 수집 — 권한·버전 문제는 항목별로 표시)
  monitor: system/interface · system/traffic-history/interface · system/sensor-info · system/performance/status · router/ipv4(기본 경로 → WAN)
           firewall/session(7.6 은 firewall/sessions) · firewall/policy · license/status · user/banned · vpn/ipsec · virtual-wan/health-check
  cmdb   : firewall/policy(이름·동작·로그·보안 프로필) · log/setting · log.syslogd/setting · log.syslogd/filter
  log    : {disk|memory}/traffic/{forward,local}(차단만) · ips · anomaly · virus · event/{user,vpn,system}(로그인)
           → syslog 처리기와 같은 경로로 넘기고, 같은 종류가 syslog 로 오고 있으면 처리기가 버린다(중복 집계 방지)
"""
from __future__ import annotations

import asyncio
import time
from collections import Counter, OrderedDict, deque
from typing import Any

from ..fgvpn import parse_ipsec, parse_ssl
from ..fortigate import from_fields
from ..models import LogEvent
from .base import Connector


def port_name(k: str) -> str:
    from ..ipowner import PORTS
    k = {"6/": "tcp/", "17/": "udp/"}.get(k[:k.find("/") + 1], k[:k.find("/") + 1].lower()) + k[k.find("/") + 1:]
    return f"{PORTS[k]} · {k}" if k in PORTS else k


def _cur(v: Any) -> float | None:
    if isinstance(v, list) and v:
        v = v[0]
    if isinstance(v, dict):
        v = v.get("current")
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _rng(p: str) -> tuple[int, int]:
    try:
        a, _, b = p.partition("-")
        return int(a), int(b or a)
    except ValueError:
        return 0, -1


def _f(v: Any) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


class FortiGateConnector(Connector):
    type = source = "fortigate"
    default_interval = 30

    def __init__(self, cfg, emit):
        super().__init__(cfg, emit)
        self.status: dict[str, Any] = {}
        self._state["auth"] = "token"
        self.items: dict[str, dict[str, Any]] = {}      # 조회 항목별 상태(화면의 '수집 항목')
        self.fw: dict[str, Any] = {}                    # 대시보드용 최신 값
        self.series: dict[str, deque] = {k: deque(maxlen=720) for k in ("cpu", "mem", "session")}
        self.if_series: dict[str, deque] = {}
        self._if_prev: dict[str, tuple] = {}
        self._due: dict[str, float] = {}
        self._pol_prev: dict[int, int] = {}
        self._sess_prev: set | None = None
        self.flows: deque = deque(maxlen=5000)          # 새 외부 세션(remote, 나라, 정책) — 관제 지도가 가져감
        self._log_dev = ""
        self._log_seen: OrderedDict[tuple, None] = OrderedDict()
        self._primed = False
        self.own: set[str] = set()                      # 우리 공인 IP(관제 허브가 채움)

    async def login(self):
        tok = self.cfg.get("api_token") or self.cfg.get("password") or ""
        if not tok:
            raise ValueError("API 토큰(api_token)이 필요합니다")
        self.http.headers["Authorization"] = f"Bearer {tok}"
        if self.cfg.get("vdom"):
            self.http.params = self.http.params.merge({"vdom": self.cfg["vdom"]})

    async def _get(self, path: str, **params) -> dict:
        r = await self.http.get(path, params=params or None)
        r.raise_for_status()
        return r.json()

    # ------------------------------------------------------------ 2.59.0 관제 대시보드 수집
    @staticmethod
    def _merge(j: Any) -> Any:
        """vdom=* 이면 응답이 VDOM 별 목록 — results 를 하나로"""
        if not isinstance(j, list):
            return (j or {}).get("results") if isinstance(j, dict) else None
        rs = [x.get("results") for x in j if isinstance(x, dict)]
        if any(isinstance(r, list) for r in rs):
            return [y for r in rs if isinstance(r, list) for y in r]
        out: dict = {}
        for r in rs:
            if isinstance(r, dict):
                out.update(r)
        return out

    async def _item(self, key: str, label: str, path: str, every: float = 0, perm: str = "", **params) -> Any:
        """항목 하나 조회 — 실패해도 예외를 내지 않고 이유를 남긴다. 반환 None = 이번에 값 없음"""
        now = time.time()
        if now < self._due.get(key, 0):
            return None
        self._due[key] = now + every - 1 if every else 0
        try:
            r = await self.http.get(path, params=params or None)
            if r.status_code >= 300:
                why = {401: "토큰 거부", 403: f"권한 없음 — API 관리자 프로필에 {perm or '해당 항목'} 읽기 필요", 404: "이 FortiOS 버전에 없는 항목",
                       405: "이 FortiOS 버전에 없는 항목", 424: "권한·VDOM 제한"}.get(r.status_code, f"HTTP {r.status_code}")
                self.items[key] = {"label": label, "ok": False, "why": why, "code": r.status_code, "ts": now}
                if r.status_code in (403, 404, 405):
                    self._due[key] = now + 600              # 되지 않을 것을 매번 두드리지 않음
                return None
            res = self._merge(r.json())
            self.items[key] = {"label": label, "ok": True, "why": "", "ts": now}
            return res
        except Exception as e:  # noqa: BLE001
            self.items[key] = {"label": label, "ok": False, "why": f"{type(e).__name__}: {e}"[:140], "ts": now}
            return None

    def _ifaces(self, res: Any, now: float) -> None:
        rows = res.values() if isinstance(res, dict) else res or []
        out = {}
        for x in rows:
            if not isinstance(x, dict) or not (x.get("name") or x.get("id")):
                continue
            n = str(x.get("name") or x.get("id"))
            rx, tx = _f(x.get("rx_bytes")), _f(x.get("tx_bytes"))
            p = self._if_prev.get(n)
            self._if_prev[n] = (now, rx, tx)
            d = {"name": n, "alias": x.get("alias") or "", "link": bool(x.get("link")), "speed": _f(x.get("speed")), "ip": x.get("ip") if x.get("ip") not in ("0.0.0.0", None) else "",
                 "errors": int(_f(x.get("rx_errors")) + _f(x.get("tx_errors"))), "rx": rx, "tx": tx, "in": None, "out": None}
            if p and now - p[0] >= 1 and rx >= p[1] and tx >= p[2]:         # 재시작으로 카운터가 줄면 그 구간은 버림
                d["in"], d["out"] = (rx - p[1]) * 8 / (now - p[0]), (tx - p[2]) * 8 / (now - p[0])
                if rx or tx:
                    self.if_series.setdefault(n, deque(maxlen=720)).append((round(now), round(d["in"]), round(d["out"])))
            out[n] = d
        if out:
            self.fw["ifaces"] = out
            for n in [n for n in self.if_series if n not in out]:
                self.if_series.pop(n, None)

    async def _traffic_history(self, name: str) -> None:
        """장비가 갖고 있는 최근 1시간 이력으로 그래프를 바로 채운다(형식을 확인할 수 없으면 쓰지 않음)"""
        r = await self._item(f"hist:{name}", f"트래픽 이력({name})", "/api/v2/monitor/system/traffic-history/interface", 86400, "Network", interface=name, time_period="hour")
        if not isinstance(r, dict):
            return
        rx, tx = r.get("rx"), r.get("tx")
        if not (isinstance(rx, list) and isinstance(tx, list) and len(rx) == len(tx) and len(rx) > 2):
            return
        val = lambda v: _f(v[1] if isinstance(v, (list, tuple)) and len(v) > 1 else v.get("value") if isinstance(v, dict) else v)   # noqa: E731
        now, step = time.time(), 3600 / len(rx)
        cur = list(self.if_series.get(name) or [])
        cut = cur[0][0] if cur else now
        old = [(round(now - 3600 + (i + 1) * step), round(val(a)), round(val(b))) for i, (a, b) in enumerate(zip(rx, tx))]
        self.if_series[name] = deque([p for p in old if p[0] < cut] + cur, maxlen=720)

    def _usage_history(self, u: dict) -> None:
        for k in ("cpu", "mem", "session"):
            v = u.get(k)
            h = ((v[0] if isinstance(v, list) and v else v) or {}) if v else {}
            h = (h.get("historical") or {}) if isinstance(h, dict) else {}
            have = self.series[k][0][0] if self.series[k] else time.time() + 1
            pts: dict[int, float] = {}
            for rng in ("1-hour", "30-min", "10-min", "1-min"):
                for p in (h.get(rng) or {}).get("values") or []:
                    if isinstance(p, list) and len(p) == 2:
                        pts[int(p[0] / 1000)] = _f(p[1])
            old = [(t, x) for t, x in sorted(pts.items()) if t < have]
            if old:
                self.series[k] = deque(old + list(self.series[k]), maxlen=720)

    def _sessions(self, res: Any) -> None:
        from ..geoip import internal
        from ..threathist import valid_ip
        rows = (res.get("details") if isinstance(res, dict) else res) or []
        smy = (res.get("summary") if isinstance(res, dict) else None) or {}
        cc, app, dst, src, pol, seen = Counter(), Counter(), Counter(), Counter(), Counter(), set()
        g = lambda x, *ks: next((x[k] for k in ks if x.get(k) not in (None, "")), "")   # noqa: E731
        fresh = []
        rem_b: dict[str, list] = {}                     # 외부 IP → [세션, 바이트, {내부 IP: 바이트}, {포트: 세션}]
        by: dict[str, dict] = {}                        # 내부 IP → 외부로 나간 세션(국가·앱) — NSX VM 표와 연결
        for x in rows:
            if not isinstance(x, dict):
                continue
            s, d = str(g(x, "saddr", "srcaddr", "srcip")), str(g(x, "daddr", "dstaddr", "dstip"))
            if not valid_ip(s) or not valid_ip(d):
                continue
            b = _f(x.get("sentbyte")) + _f(x.get("rcvdbyte"))
            loc = lambda i: internal(i) or i in self.own   # noqa: E731
            rem = s if not loc(s) else d if not loc(d) else ""
            key = (s, g(x, "sport", "srcport"), d, g(x, "dport", "dstport"), g(x, "proto"))
            seen.add(key)
            a = x.get("apps")
            name = (a[0].get("name") if isinstance(a, list) and a and isinstance(a[0], dict) else "") or x.get("app") or port_name(f"{g(x, 'proto')}/{g(x, 'dport', 'dstport')}")
            app[str(name)] += 1
            src[s] += b
            dst[d] += b
            pol[str(g(x, "policyid"))] += 1
            if rem == d and loc(s):
                y = by.setdefault(s, {"n": 0, "bytes": 0.0, "cc": Counter(), "app": Counter(), "rem": Counter()})
                y["rem"][d] += 1
                y["n"] += 1
                y["bytes"] += b
                y["cc"][str(x.get("country") or "")] += 1
                y["app"][str(name)] += 1
            if rem:
                z = rem_b.setdefault(rem, [0, 0.0, Counter(), Counter()])
                z[0] += 1
                z[1] += b
                z[2][d if rem == s else s] += b
                z[3][f"{g(x, 'proto')}/{g(x, 'dport', 'dstport')}"] += 1
                cc[(rem, str(x.get("country") or ""))] += 1
                if self._sess_prev is None or key not in self._sess_prev:
                    fresh.append((rem, str(x.get("country") or ""), rem == s))
        self._sess_prev = seen
        self.flows.extend(fresh)
        self.fw["sessions"] = {"rem": rem_b, "sampled": len(rows), "total": smy.get("session_count") or smy.get("matched_count") or self.status.get("session"), "setup_rate": smy.get("setup_rate"),
                               "remotes": [[ip, c, n] for (ip, c), n in cc.most_common(40)], "apps": app.most_common(12), "top_src": src.most_common(10), "top_dst": dst.most_common(10),
                               "by_src": {k: {"n": v["n"], "bytes": v["bytes"], "cc": v["cc"].most_common(3), "app": v["app"].most_common(3), "rem": v["rem"].most_common(20)} for k, v in by.items()}}

    async def _logs(self) -> list[LogEvent]:
        out: list[LogEvent] = []
        devs = [self._log_dev] if self._log_dev else ["disk", "memory"]
        kinds = [("traffic/forward", "차단 로그(정책)", {"rows": 500, "filter": "action==deny"}), ("traffic/local", "차단 로그(장비 대상)", {"rows": 300, "filter": "action==deny"}),
                 ("ips", "IPS 로그", {"rows": 200}), ("anomaly", "DoS 로그", {"rows": 100}), ("virus", "바이러스 로그", {"rows": 100}),
                 ("event/user", "사용자 인증 로그", {"rows": 100}), ("event/vpn", "VPN 로그", {"rows": 100}), ("event/system", "시스템 로그", {"rows": 200})]
        now = time.time()
        for path, label, params in kinds:
            rows = None
            for dev in devs:
                for q in (path, path + "/raw") if "/" not in path else (path,):       # UTM 로그는 버전에 따라 /raw 유무가 다름
                    rows = await self._item(f"log:{path}", label, f"/api/v2/log/{dev}/{q}", 0, "Log & Report", **params)
                    if rows is not None:
                        break
                    self._due.pop(f"log:{path}", None)
                if rows is not None:
                    if rows and not self._log_dev:
                        self._log_dev = dev
                    if rows or dev == devs[-1]:
                        break
            if rows is None:
                self._due[f"log:{path}"] = now + 300
                continue
            for d in reversed(rows if isinstance(rows, list) else []):          # 최신이 먼저 오므로 오래된 것부터
                if not isinstance(d, dict):
                    continue
                d = {str(k): str(v) for k, v in d.items() if v is not None and not isinstance(v, (dict, list))}
                d.setdefault("type", "utm" if "/" not in path else path.split("/")[0])
                d.setdefault("subtype", path.split("/")[-1])
                k = (d.get("eventtime") or f"{d.get('date')} {d.get('time')}", d.get("logid"), d.get("sessionid"), d.get("srcip"), d.get("srcport"), d.get("dstport"))
                if k in self._log_seen:
                    continue
                self._log_seen[k] = None
                if len(self._log_seen) > 20000:
                    self._log_seen.popitem(last=False)
                d["devname"] = d.get("devname") or self.status.get("hostname") or self.name
                ev = from_fields(d, self.host, "")
                age = now - ev.ts
                if age > 86400:
                    continue
                ev.connector = self.name
                ev.attrs["fg_rest"] = 1
                if age > 300:
                    ev.attrs["fg_old"] = 1                                   # 처음 가져온 지난 기록 — 화면만 채우고 새 경보는 만들지 않음
                out.append(ev)
        return out

    def _policies(self, mon: Any, cfg: Any) -> None:
        if isinstance(cfg, list):
            nm = lambda v: ",".join(str(i.get("name")) for i in v if isinstance(i, dict)) if isinstance(v, list) else str(v or "")   # noqa: E731
            self.fw["policy_cfg"] = {int(_f(p.get("policyid"))): {
                "name": p.get("name") or "", "action": p.get("action") or "", "status": p.get("status") or "", "src": nm(p.get("srcintf")), "dst": nm(p.get("dstintf")),
                "log": p.get("logtraffic") or "", "utm": p.get("utm-status") or "", "ips": p.get("ips-sensor") or "", "av": p.get("av-profile") or "",
                "group": p.get("profile-group") or ""} for p in cfg if isinstance(p, dict)}
        if isinstance(mon, list):
            c, rows = self.fw.get("policy_cfg") or {}, []
            for p in mon:
                if not isinstance(p, dict) or p.get("policyid") is None:
                    continue
                i, hits = int(_f(p["policyid"])), int(_f(p.get("hit_count")))
                d = hits - self._pol_prev[i] if i in self._pol_prev and hits >= self._pol_prev[i] else 0
                self._pol_prev[i] = hits
                meta = c.get(i) or ({"name": "기본 차단(implicit deny)", "action": "deny", "status": "enable"} if i == 0 else {})
                rows.append({"id": i, "hits": hits, "delta": d, "bytes": _f(p.get("bytes")), "active": int(_f(p.get("active_sessions"))), "last": p.get("last_used"), **meta})
            rows.sort(key=lambda r: (-r["active"], -r["bytes"], -r["hits"]))
            self.fw["policies"] = rows[:200]

    def _advice(self) -> list[dict[str, Any]]:
        """화면이 비거나 보호가 빠지는 이유 — 읽은 설정으로만 판단. CLI 는 관리자가 직접 실행(포털은 장비를 바꾸지 않음)"""
        out, w = [], self.fw
        ls, sy, fl, pc = w.get("log_setting") or {}, w.get("syslog") or {}, w.get("syslog_filter") or {}, w.get("policy_cfg") or {}
        add = lambda lv, t, why, cli="": out.append({"level": lv, "title": t, "why": why, "cli": cli})   # noqa: E731
        if ls.get("fwpolicy-implicit-log") == "disable":
            add("warn", "기본 차단 로그가 꺼져 있음", "어느 정책에도 맞지 않아 막힌 통신이 기록되지 않아 지도·차단 통계에 나오지 않습니다", "config log setting\n    set fwpolicy-implicit-log enable\nend")
        if ls.get("local-in-deny-unicast") == "disable":
            add("warn", "장비를 향한 차단 로그가 꺼져 있음", "인터넷에서 방화벽 자체로 들어오는 스캔·접속 시도가 기록되지 않습니다", "config log setting\n    set local-in-deny-unicast enable\nend")
        if sy and (sy.get("status") == "disable" or not sy.get("server")):
            add("info", "syslog 전송이 꺼져 있음", "지금은 REST 로 주기 조회합니다. syslog 를 켜면 실시간이 되고 빠지는 로그가 없습니다(server 에 이 포털 주소)")
        if fl.get("severity") in ("emergency", "alert", "critical", "error", "warning"):
            add("warn", f"syslog 심각도 필터가 '{fl['severity']}'", "트래픽 로그는 notice 등급이라 전송되지 않습니다", "config log syslogd filter\n    set severity information\nend")
        if fl.get("forward-traffic") == "disable" or fl.get("local-traffic") == "disable":
            add("warn", "syslog 필터가 트래픽 로그를 제외", "차단·허용 통계가 REST 조회분만 표시됩니다", "config log syslogd filter\n    set forward-traffic enable\n    set local-traffic enable\nend")
        acc = {i: p for i, p in pc.items() if p["action"] == "accept" and p["status"] != "disable"}
        no = [i for i, p in acc.items() if not p["ips"] and not p["group"]]
        if no:
            add("warn" if len(no) == len(acc) else "info", f"IPS 가 적용되지 않은 허용 정책 {len(no)}개 / {len(acc)}개",
                "이 정책으로 지나가는 공격은 탐지되지 않습니다 — 정책 " + ", ".join(f"{i}{'(' + acc[i]['name'] + ')' if acc[i]['name'] else ''}" for i in no[:8]))
        lic = (w.get("license") or {}).get("ips") or {}
        if lic.get("status") and lic["status"] not in ("licensed", "ok"):
            add("warn", "IPS 구독 상태: " + {"no_license": "없음", "expired": "만료"}.get(lic["status"], str(lic["status"])), "시그니처가 갱신되지 않아 최근 취약점 공격을 놓칠 수 있습니다")
        return out

    async def _collect(self) -> list[LogEvent]:
        w, now = self.fw, time.time()
        r = await self._item("iface", "인터페이스 트래픽", "/api/v2/monitor/system/interface", 0, "Network", include_vlan="true", include_aggregate="true")
        if r is not None:
            self._ifaces(r, time.time())
        for key, label, path, every, perm, prm in (
                ("route", "기본 경로(WAN)", "/api/v2/monitor/router/ipv4", 900, "Network", {}),
                ("sensor", "온도 센서", "/api/v2/monitor/system/sensor-info", 60, "System", {}),
                ("perf", "CPU 코어", "/api/v2/monitor/system/performance/status", 60, "System", {}),
                ("polcfg", "정책 설정", "/api/v2/cmdb/firewall/policy", 600, "Firewall", {"format": "policyid|name|action|status|srcintf|dstintf|logtraffic|utm-status|ips-sensor|av-profile|profile-group"}),
                ("logset", "로그 설정", "/api/v2/cmdb/log/setting", 600, "Log & Report", {}),
                ("syslog", "syslog 설정", "/api/v2/cmdb/log.syslogd/setting", 600, "Log & Report", {}),
                ("sysflt", "syslog 필터", "/api/v2/cmdb/log.syslogd/filter", 600, "Log & Report", {}),
                ("license", "라이선스·시그니처", "/api/v2/monitor/license/status", 1800, "System", {}),
                ("banned", "격리된 IP", "/api/v2/monitor/user/banned", 60, "User & Device", {}),
                ("ipsec", "IPsec 터널", "/api/v2/monitor/vpn/ipsec", 20, "VPN", {}),
                ("state", "가동 시간", "/api/v2/monitor/web-ui/state", 600, "System", {}),
                ("ifcfg", "인터페이스 설정", "/api/v2/cmdb/system/interface", 600, "Network", {"format": "name|role|type|allowaccess|status|vlanid|description"}),
                ("vip", "공인 IP 연결(VIP)", "/api/v2/cmdb/firewall/vip", 600, "Firewall", {"format": "name|extip|extport|mappedip|mappedport|portforward|protocol|status|type"}),
                ("admins", "관리자 계정", "/api/v2/cmdb/system/admin", 1800, "System", {"format": "name|accprofile|two-factor|trusthost1|trusthost2|trusthost3"}),
                ("fwup", "새 펌웨어", "/api/v2/monitor/system/firmware", 21600, "System", {}),
                ("certs", "인증서", "/api/v2/monitor/system/available-certificates", 21600, "System", {}),
                ("cfgrev", "설정 백업", "/api/v2/monitor/system/config-revision", 3600, "System", {}),
                ("dhcp", "DHCP 임대", "/api/v2/monitor/system/dhcp", 300, "Network", {}),
                ("ha", "이중화", "/api/v2/monitor/system/ha-statistics", 300, "System", {}),
                ("logdisk", "로그 디스크", "/api/v2/monitor/log/current-disk-usage", 1800, "Log & Report", {}),
                ("arp", "ARP", "/api/v2/monitor/network/arp", 300, "Network", {}),
                ("sdwan", "SD-WAN 상태", "/api/v2/monitor/virtual-wan/health-check", 60, "Network", {})):
            r = await self._item(key, label, path, every, perm, **prm)
            if r is None:
                continue
            if key == "route" and isinstance(r, list):
                w["routes"] = [{"net": x.get("ip_mask"), "gw": x.get("gateway"), "iface": x.get("interface"), "type": x.get("type")} for x in r if isinstance(x, dict)][:300]
            if self._device(key, r):
                continue
            if key == "route":
                w["wan"] = next((str(x.get("interface")) for x in r if isinstance(x, dict) and x.get("ip_mask") in ("0.0.0.0/0", "0.0.0.0/0.0.0.0") and x.get("interface")), "") if isinstance(r, list) else ""
            elif key == "sensor" and isinstance(r, list):
                w["temps"] = [{"name": x.get("name"), "c": _f(x.get("value")), "warn": (x.get("thresholds") or {}).get("upper_non_critical")} for x in r if isinstance(x, dict) and x.get("type") == "temperature" and x.get("value") is not None]
                w["sensor_alarms"] = [str(x.get("name")) for x in r if isinstance(x, dict) and x.get("alarm")]
            elif key == "perf" and isinstance(r, dict):
                w["cores"] = [round(100 - _f(c.get("idle", 100)), 1) for c in (r.get("cpu") or {}).get("cores") or [] if isinstance(c, dict)]
            elif key == "polcfg":
                self._policies(None, r)
            elif key in ("logset", "syslog", "sysflt"):
                x = (r[0] if isinstance(r, list) and r else r) or {}
                keep = {"logset": ("fwpolicy-implicit-log", "local-in-deny-unicast", "local-in-allow"), "syslog": ("status", "server", "port", "mode"),
                        "sysflt": ("severity", "forward-traffic", "local-traffic")}[key]
                w[{"logset": "log_setting", "syslog": "syslog", "sysflt": "syslog_filter"}[key]] = {k: x.get(k) for k in keep if isinstance(x, dict) and x.get(k) is not None}
            elif key == "license" and isinstance(r, dict):
                w["license"] = {k: {"status": v.get("status"), "version": v.get("version"), "updated": v.get("last_update"), "expires": v.get("expires")}
                                for k in ("ips", "antivirus", "appctrl", "web_filtering", "industrial_db", "botnet_ip", "outbreak_prevention") if isinstance(v := r.get(k), dict)}
            elif key == "banned" and isinstance(r, list):
                w["banned"] = [{"ip": x.get("ip_address"), "source": x.get("source") or x.get("cause") or "", "expires": x.get("expires")} for x in r if isinstance(x, dict)][:100]
            elif key == "ipsec" and isinstance(r, list):
                self._ipsec = r
                w["ipsec"] = [{"name": t.get("name"), "gw": t.get("rgwy"), "up": sum(1 for p in t.get("proxyid") or [] if isinstance(p, dict) and p.get("status") == "up"), "n": len(t.get("proxyid") or []),
                               "in": _f(t.get("incoming_bytes")), "out": _f(t.get("outgoing_bytes"))} for t in r if isinstance(t, dict)][:100]
            elif key == "sdwan" and isinstance(r, dict):
                w["sdwan"] = [{"check": c, "iface": i, **{k: v.get(k) for k in ("status", "latency", "jitter", "packet_loss")}} for c, m in r.items() if isinstance(m, dict) for i, v in m.items() if isinstance(v, dict)][:40]
        ssl, why = getattr(self, "_ssl", (None, "아직 읽지 않음"))           # 2.77.0 지금 VPN 에 붙어 있는 사용자
        ips = getattr(self, "_ipsec", None) if (self.items.get("ipsec") or {}).get("ok") else None
        t = time.time()
        w["vpn_now"] = {"ok": ssl is not None or ips is not None, "why": why if ssl is None else "", "ts": t, "kinds": [k for k, v in (("SSL", ssl), ("IPs", ips)) if v is not None], "rows": parse_ssl(ssl, t) + parse_ipsec(ips, t)}
        for act in ("tunnel-up", "tunnel-down"):                              # 장비에 남은 지난 접속(마지막 접속 일시) — 하루 한 번
            for ld in [self._log_dev] if self._log_dev else ["disk", "memory"]:
                h = await self._item(f"hist:vpn:{act}:{ld}", "지난 VPN 접속", f"/api/v2/log/{ld}/event/vpn", 86400, "Log & Report", rows=500, filter=f"action=={act}")
                if isinstance(h, list):
                    self.vpn_hist = (getattr(self, "vpn_hist", None) or []) + [{str(k): str(v) for k, v in d.items() if v is not None and not isinstance(v, (dict, list))} for d in h if isinstance(d, dict) and str(d.get("action")) == act]
        r = await self._item("policy", "정책 적중", "/api/v2/monitor/firewall/policy", 30, "Firewall")
        self._policies(r, None)
        # 세션 — 7.6 부터 firewall/sessions. 되는 쪽을 기억
        sp = w.get("_sess_path") or ""
        for path in [sp] if sp else ["/api/v2/monitor/firewall/session", "/api/v2/monitor/firewall/sessions"]:
            r = await self._item("session", "세션(국가·앱)", path, 0, "Firewall", count=1000, start=0, summary="true", ip_version="ipboth")
            if r is not None:
                w["_sess_path"] = path
                self._sessions(r)
                break
            self._due.pop("session", None)
        else:
            self._due["session"] = now + 300
        if not self._primed:                                                 # 첫 폴링에서 바로 그래프가 나오게
            self._primed = True
            names = sorted((n for n, x in (w.get("ifaces") or {}).items() if x["rx"] or x["tx"]), key=lambda n: -(w["ifaces"][n]["rx"] + w["ifaces"][n]["tx"]))
            for n in list(dict.fromkeys(([w["wan"]] if w.get("wan") in names else []) + names))[:6]:
                await self._traffic_history(n)
            await asyncio.sleep(3)
            r = await self._item("iface", "인터페이스 트래픽", "/api/v2/monitor/system/interface", 0, "Network", include_vlan="true", include_aggregate="true")
            if r is not None:
                self._ifaces(r, time.time())
        out = await self._logs() if self.cfg.get("rest_logs", True) is not False else []
        w["advice"] = self._advice()
        w["ts"] = time.time()
        return out

    def _device(self, key: str, r: Any) -> bool:
        """2.61.0 장비 전체 요약용 항목 — 처리했으면 True"""
        w, L = self.fw, (r if isinstance(r, list) else [])
        nm = lambda v: ", ".join(str(i.get("range") or i.get("name") or "") for i in v if isinstance(i, dict)) if isinstance(v, list) else str(v or "")   # noqa: E731
        if key == "state" and isinstance(r, dict):
            boot = _f(r.get("utc_last_reboot"))
            w["state"] = {"boot": boot / 1000 if boot > 1e11 else boot, "default_password": bool(r.get("admin_using_default_password")), "model": r.get("model"), "vdom_mode": r.get("vdom_mode") or ""}
        elif key == "ifcfg":
            w["ifcfg"] = {x.get("name"): {"role": x.get("role") or "", "type": x.get("type") or "", "access": str(x.get("allowaccess") or "").split(), "desc": x.get("description") or "", "vlan": x.get("vlanid") or 0} for x in L if isinstance(x, dict)}
        elif key == "vip":
            w["vips"] = [{"name": x.get("name"), "ext": str(x.get("extip") or "").split("-")[0], "map": nm(x.get("mappedip")), "port": x.get("extport") if x.get("portforward") == "enable" else "", "mport": x.get("mappedport") or "",
                          "proto": x.get("protocol") or "", "off": x.get("status") == "disable"} for x in L if isinstance(x, dict)][:300]
        elif key == "admins":
            t = lambda x: any(str(x.get(f"trusthost{i}") or "0.0.0.0 0.0.0.0") != "0.0.0.0 0.0.0.0" for i in (1, 2, 3))   # noqa: E731
            w["admins"] = [{"name": x.get("name"), "profile": x.get("accprofile") or "", "mfa": (x.get("two-factor") or "disable") != "disable", "trusted": t(x)} for x in L if isinstance(x, dict)][:50]
        elif key == "fwup" and isinstance(r, dict):
            v = lambda x: f"v{x.get('major')}.{x.get('minor')}.{x.get('patch')}" if x.get("major") is not None else str(x.get("version") or "")   # noqa: E731
            w["firmware"] = sorted({v(x) for x in r.get("available") or [] if isinstance(x, dict)} - {""})[-12:]
        elif key == "certs":
            w["certs"] = [{"name": x.get("name"), "to": _f(x.get("valid_to")), "status": x.get("status") or "", "type": x.get("type") or ""} for x in L if isinstance(x, dict) and x.get("valid_to") and not x.get("is_built_in") and x.get("source") != "factory"][:50]
        elif key == "cfgrev" and isinstance(r, dict):
            rv = [x for x in r.get("revisions") or [] if isinstance(x, dict)]
            w["cfgrev"] = {"last": max((_f(x.get("time")) for x in rv), default=0), "n": len(rv), "unsaved": bool(r.get("current_config_unsaved"))}
        elif key == "dhcp":
            w["dhcp"] = [{"ip": x.get("ip"), "mac": x.get("mac"), "host": x.get("hostname") or "", "iface": x.get("interface") or ""} for x in L if isinstance(x, dict) and x.get("ip")][:500]
        elif key == "ha":
            w["ha"] = [{"host": x.get("hostname"), "serial": x.get("serial_no"), "cpu": x.get("cpu_usage"), "mem": x.get("mem_usage"), "sessions": x.get("sessions")} for x in L if isinstance(x, dict)]
        elif key == "logdisk" and isinstance(r, dict):
            w["logdisk"] = {"used": _f(r.get("used_bytes")), "total": _f(r.get("total_bytes"))}
        elif key == "arp":
            w["arp"] = len(L)
        else:
            return False
        return True

    def risks(self) -> list[dict[str, str]]:
        """장비 설정에서 바로 고칠 것 — 읽은 값으로만 판단"""
        w, out, now = self.fw, [], time.time()
        add = lambda lv, t, y: out.append({"level": lv, "title": t, "why": y})   # noqa: E731
        ic, ifs = w.get("ifcfg") or {}, w.get("ifaces") or {}
        for n, c in ic.items():
            if n == w.get("wan") or c["role"] == "wan":
                bad = [a for a in c["access"] if a in ("https", "http", "ssh", "telnet")]
                if bad:
                    add("bad" if {"http", "telnet"} & set(bad) or len(bad) > 1 else "warn", f"인터넷 쪽 {n} 에서 관리 접속 허용: {', '.join(bad)}", "인터넷 누구나 관리 로그인 화면에 닿습니다. 필요 없으면 끄고, 필요하면 신뢰 호스트로 제한하세요")
        ad = w.get("admins") or []
        x = [a["name"] for a in ad if not a["trusted"]]
        if x:
            add("warn", f"신뢰 호스트 제한이 없는 관리자 {len(x)}명", ", ".join(map(str, x[:6])))
        x = [a["name"] for a in ad if not a["mfa"]]
        if x:
            add("info", f"2단계 인증이 꺼진 관리자 {len(x)}명", ", ".join(map(str, x[:6])))
        if (w.get("state") or {}).get("default_password"):
            add("bad", "관리자가 기본 비밀번호 사용", "바로 바꾸세요")
        for v in w.get("vips") or []:
            p, mp = str(v["port"] or ""), str(v.get("mport") or "")      # 2.67.0 바깥 포트를 바꿔도 안쪽이 관리 포트면 같은 위험
            if not v["off"] and (not p or any(lo <= q <= hi for q in (22, 23, 445, 1433, 3306, 3389, 5900, 5985) for lo, hi in [_rng(p), *([_rng(mp)] if mp else [])])):
                add("bad" if p else "warn", f"공인 IP {v['ext']} → {v['map']} {'포트 ' + p if p else '전체 포트'} 공개", f"VIP '{v['name']}'. " + ("관리·DB 포트가 인터넷에 열려 있습니다" if p else "정책에서 허용한 포트가 모두 열립니다 — 연결된 정책의 서비스를 확인하세요"))
        pol = {p["id"]: p for p in w.get("policies") or []}
        x = [p for p in pol.values() if p["id"] and p.get("action") == "accept" and p.get("status") != "disable" and not p["hits"] and not p["bytes"]]
        if x:
            add("info", f"한 번도 쓰이지 않은 허용 정책 {len(x)}개", ", ".join(f"{p['id']}{'(' + p['name'] + ')' if p.get('name') else ''}" for p in x[:8]))
        for k, lic in (w.get("license") or {}).items():
            if lic.get("expires") and _f(lic["expires"]) > 1e9 and _f(lic["expires"]) < now + 60 * 86400:
                add("warn", f"{k} 구독 {'만료됨' if _f(lic['expires']) < now else '60일 안에 만료'}", time.strftime("%Y-%m-%d", time.localtime(_f(lic["expires"]))))
        for c in w.get("certs") or []:
            if 1e9 < c["to"] < now + 30 * 86400:
                add("warn", f"인증서 {c['name']} {'만료됨' if c['to'] < now else '30일 안에 만료'}", time.strftime("%Y-%m-%d", time.localtime(c["to"])))
        cur = tuple(int(q) for q in str(self.status.get("version") or "").lstrip("v").split(".") if q.isdigit())
        up = [f for f in w.get("firmware") or [] if (t := tuple(int(q) for q in f.lstrip("v").split(".") if q.isdigit())) and t[:2] == cur[:2] and t > cur]
        if up:
            add("warn", f"같은 계열의 새 펌웨어 {up[-1]}", f"현재 {self.status.get('version')}. 릴리스 노트와 업그레이드 경로를 확인한 뒤 적용하세요")
        if (w.get("cfgrev") or {}).get("unsaved"):
            add("info", "저장되지 않은 설정 변경이 있음", "재시작하면 사라질 수 있습니다")
        for n, i in ifs.items():
            if i["errors"] > 1000:
                add("info", f"{n} 인터페이스 오류 {i['errors']:,}건", "케이블·속도 설정을 확인하세요")
        return sorted(out, key=lambda q: ("bad", "warn", "info").index(q["level"]))

    def device(self) -> dict[str, Any]:
        """장비 전체 요약 화면"""
        w, d = self.fw, self.detail()
        ic, vm = w.get("ifcfg") or {}, d["ifaces"]
        for x in vm:
            x.update({k: (ic.get(x["name"]) or {}).get(k) for k in ("role", "type", "access", "desc", "vlan")})
        return {**d, "build": self.status.get("build", ""), "cpu": self.status.get("cpu"), "mem": self.status.get("mem"), "temps": w.get("temps") or [], "state": w.get("state") or {}, "risks": self.risks(), "vips": w.get("vips") or [],
                "admins": w.get("admins") or [], "firmware": w.get("firmware") or [], "certs": w.get("certs") or [], "cfgrev": w.get("cfgrev") or {}, "dhcp": w.get("dhcp") or [], "ha": w.get("ha") or [], "logdisk": w.get("logdisk") or {},
                "arp": w.get("arp"), "routes": w.get("routes") or [], "log_setting": w.get("log_setting") or {}, "syslog": w.get("syslog") or {}}

    def public(self) -> dict[str, Any]:
        """관제 대시보드 장비 카드 — OPNsense·pfSense 커넥터와 같은 모양"""
        s, w = self.status, self.fw
        n = len(w.get("cores") or [])
        return {"kind": "FortiGate", "connector": self.name, "hostname": s.get("hostname") or self.name, "cpu_model": " ".join(x for x in (s.get("model"), s.get("model_number"), s.get("version")) if x),
                "cores": n or None, "cpu": s.get("cpu"), "mem": s.get("mem"), "temps": w.get("temps") or [], "online": time.time() - s.get("ts", 0) < max(180, 4 * self.interval),
                "sessions": s.get("session"), "version": s.get("version", ""), "ts": s.get("ts"), "error": s.get("resource_error", ""), "wan": w.get("wan") or "",
                "cpu_series": [[round(t), v] for t, v in self.series["cpu"]], "traffic": {k: [list(p) for p in v] for k, v in self.if_series.items() if any(p[1] or p[2] for p in v)}}

    def detail(self) -> dict[str, Any]:
        s, w = self.status, self.fw
        pol = w.get("policies") or []
        ifs = sorted((w.get("ifaces") or {}).values(), key=lambda x: -((x["in"] or 0) + (x["out"] or 0)))
        return {"name": s.get("hostname") or self.name, "connector": self.name, "model": f"{s.get('model', '')} {s.get('model_number', '')}".strip(), "version": s.get("version", ""), "serial": s.get("serial", ""), "ts": w.get("ts"),
                "sslvpn": s.get("sslvpn_sessions"), "session": s.get("session"), "setuprate": s.get("setuprate"), "disk": s.get("disk"), "cores": w.get("cores") or [], "wan": w.get("wan", ""),
                "ifaces": [{k: x[k] for k in ("name", "alias", "link", "speed", "ip", "errors", "in", "out")} for x in ifs[:40]], "policies": pol[:60], "npolicies": len(w.get("policy_cfg") or pol),
                "sessions": {k: v for k, v in (w.get("sessions") or {}).items() if k not in ("by_src", "rem")}, "license": w.get("license") or {}, "banned": w.get("banned") or [], "ipsec": w.get("ipsec") or [], "sdwan": w.get("sdwan") or [],
                "sensor_alarms": w.get("sensor_alarms") or [], "advice": w.get("advice") or [], "items": [{"key": k, **v} for k, v in self.items.items() if not k.startswith("hist:")], "log_dev": self._log_dev}

    async def poll(self) -> list[LogEvent]:
        out: list[LogEvent] = []
        j = await self._get("/api/v2/monitor/system/status")
        res = j.get("results") or {}
        st = {"hostname": res.get("hostname") or j.get("hostname") or self.host, "serial": j.get("serial", ""),
              "version": j.get("version", ""), "build": j.get("build", ""), "model": res.get("model_name") or res.get("model") or "",
              "model_number": res.get("model_number", ""), "ts": time.time()}
        try:
            u = (await self._get("/api/v2/monitor/system/resource/usage", interval="1-hour" if not self._primed else "1-min")).get("results") or {}
            u = (u[0] if u else {}) if isinstance(u, list) else u
            if not self._primed:
                self._usage_history(u)
            st.update(cpu=_cur(u.get("cpu")), mem=_cur(u.get("mem")), session=_cur(u.get("session")),
                      disk=_cur(u.get("disk")), setuprate=_cur(u.get("setuprate")))
        except Exception as e:  # noqa: BLE001
            st["resource_error"] = f"{type(e).__name__}: {e}"[:160]
        try:
            v = self._merge(await self._get("/api/v2/monitor/vpn/ssl"))
            st["sslvpn_sessions"] = len(v) if isinstance(v, list) else None
            self._ssl = (v if isinstance(v, list) else [], "")
        except Exception as e:  # noqa: BLE001
            self._ssl = (None, "권한 없음 — API 관리자 프로필에 VPN 읽기 필요" if "403" in str(e) else "이 FortiOS 에 SSL-VPN 목록이 없음" if "404" in str(e) else f"{type(e).__name__}"[:80])
        try:
            ha = (await self._get("/api/v2/monitor/system/ha-checksums")).get("results")
            if isinstance(ha, list) and ha:
                st["ha_members"] = [{"serial": m.get("serial_no", ""), "primary": bool(m.get("is_manage_primary") or m.get("is_root_primary"))} for m in ha]
        except Exception:  # noqa: BLE001
            pass
        prev = self.status
        self.status = st
        for k in ("cpu", "mem", "session"):
            if st.get(k) is not None:
                self.series[k].append((round(st["ts"]), st[k]))
        try:
            out += await self._collect()
        except Exception as e:  # noqa: BLE001 — 대시보드 수집 문제로 기존 상태 감시가 끊기지 않게
            self.items["collect"] = {"label": "대시보드 수집", "ok": False, "why": f"{type(e).__name__}: {e}"[:160], "ts": time.time()}
        name = st["hostname"]
        if prev and prev.get("version") and prev.get("version") != st["version"]:
            out.append(self.ev(f"FortiGate {name} 펌웨어 변경 {prev['version']} → {st['version']} build{st['build']}",
                               severity="warning", kind="event", host=name, entity="system/firmware"))
        th = {"cpu": float(self.cfg.get("cpu_warn", 90)), "mem": float(self.cfg.get("mem_warn", 90))}
        for k, lim in th.items():
            v = st.get(k)
            key = f"{k}-high"
            if v is not None and v >= lim:
                if self.seen.is_new(f"{key}:{int(time.time() // 900)}"):
                    out.append(self.ev(f"FortiGate {name} {k.upper()} 사용률 {v:.0f}% (임계 {lim:.0f}%)", severity="warning",
                                       kind="health", host=name, entity=f"system/{k}"))
        pm = {m["serial"]: m["primary"] for m in prev.get("ha_members") or []}
        for m in st.get("ha_members") or []:
            if m["serial"] in pm and pm[m["serial"]] != m["primary"]:
                out.append(self.ev(f"FortiGate HA 역할 변경 — {m['serial']} {'primary' if m['primary'] else 'secondary'}",
                                   severity="warning", kind="event", host=name, entity="system/ha"))
        return out

    async def checks(self) -> dict[str, Any]:
        await self.login()
        res = {"auth": await self._probe("GET", "/api/v2/monitor/system/status")}
        res["resource"] = await self._probe("GET", "/api/v2/monitor/system/resource/usage")
        for k, label, path, prm in (("인터페이스", "", "/api/v2/monitor/system/interface", {}), ("세션", "", "/api/v2/monitor/firewall/session", {"count": 20, "start": 0}),
                                    ("정책", "", "/api/v2/monitor/firewall/policy", {}), ("로그", "", "/api/v2/log/memory/traffic/forward", {"rows": 1})):
            v = await self._probe("GET", path, params=prm)
            res[k] = v if v == "ok" else f"warn: {v} — API 관리자 프로필의 읽기 권한 또는 버전 확인"
        return res

    def entities(self) -> list[dict[str, Any]]:
        s = self.status
        if not s:
            return []
        warn = (s.get("cpu") or 0) >= 90 or (s.get("mem") or 0) >= 90
        return [{"name": s.get("hostname") or self.name, "kind": "firewall", "state": "warn" if warn else "ok",
                 "detail": f"{s.get('model', '')} {s.get('version', '')} build{s.get('build', '')} · CPU {s.get('cpu') or '-'}% · MEM {s.get('mem') or '-'}%"}]
