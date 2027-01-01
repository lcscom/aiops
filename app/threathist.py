"""2.56.0 방화벽·IPS 관제 — 이력(DB)·공격 IP 상세·표적 VM·급증 경보·차단 목록

저장(시간 단위 합계만 — 개별 로그는 저장하지 않음, 60초마다 누적 반영이라 재시작해도 마지막 1분만 잃음)
  threat_cc    시각×나라  차단·탐지(통과)·허용                    35일(전 기간 비교용)
  threat_sig   시각×서명  건수·차단                                35일
  threat_ip    시각×출발지 IP(차단·탐지가 있는 것만)               history_days(기본 7일)
  threat_pair  시각×출발지×상대(표적)×포트×방향                    history_days
상한: 시간당 새 IP 20,000 · 새 쌍 20,000(넘으면 나라 합계에만 반영), 한 쌍의 포트는 20개까지 나머지는 '기타'(포트 스캔이 표를 불리지 않게)

급증: 최근 60분 합계가 과거 시간별 합계의 중앙값 × surge_factor 이상이고 surge_min 건 이상이면 이상징후 1건(풀릴 때까지 다시 울리지 않음).
      시간별 이력이 24개 이상 쌓인 뒤부터 판정.
차단 목록: 파일만 만든다 — 방화벽에 적용하지 않는다. 내부 대역·허용 목록(allow_ips)·포털 로그인에 성공한 IP 는 뺀다.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import time
from collections import Counter, deque
from typing import Any

from .geoip import internal
from .models import LogEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_cc(hr INTEGER, cc TEXT, demo INTEGER, block INTEGER, alert INTEGER, allow INTEGER, PRIMARY KEY(hr, cc, demo)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threat_sig(hr INTEGER, src TEXT, sid INTEGER, demo INTEGER, sig TEXT, sev INTEGER, n INTEGER, blocked INTEGER, PRIMARY KEY(hr, src, sid, demo)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threat_ip(hr INTEGER, ip TEXT, cc TEXT, block INTEGER, alert INTEGER, allow INTEGER, src TEXT, sig TEXT, PRIMARY KEY(hr, ip)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_threat_ip ON threat_ip(ip, hr);
CREATE TABLE IF NOT EXISTS threat_pair(hr INTEGER, ip TEXT, peer TEXT, dport TEXT, dir TEXT, block INTEGER, alert INTEGER, PRIMARY KEY(hr, ip, peer, dport, dir)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_threat_pair ON threat_pair(ip, hr);
CREATE TABLE IF NOT EXISTS threat_trust(ip TEXT PRIMARY KEY, ts REAL);
"""
KEEP_TOTAL_DAYS = 35
CAP_IP = CAP_PAIR = 20000
PORTS_PER_PAIR = 20
TZ_H = round(time.localtime().tm_gmtoff / 3600)              # 활동 일수는 서버 현지 날짜 기준
MIN_HOURS = 24
METRIC = {"block": "차단", "alert": "통과한 탐지"}


def valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def median(v: list[float]) -> float:
    v = sorted(v)
    n = len(v)
    return 0.0 if not n else float(v[n // 2]) if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2


def in_nets(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


class ThreatHistory:
    def __init__(self, hub):
        self.hub = hub
        self.store = hub.e.store
        self.store.schema(SCHEMA)
        self.hr = int(time.time() // 3600)
        self.p_cc: dict[tuple, list] = {}
        self.p_ip: dict[tuple, list] = {}
        self.p_pair: dict[tuple, list] = {}
        self.p_sig: dict[tuple, list] = {}
        self.p_trust: dict[str, float] = {}
        self.seen_ip: set[str] = set()
        self.seen_pair: set[tuple] = set()
        self.ports: dict[tuple, set] = {}
        self.minute = int(time.time() // 60)
        self.tcur = [0, 0]
        self.tmin: deque = deque(maxlen=60)               # (분, 차단, 탐지)
        self.surge: dict[str, dict] = {}
        self.base: dict[str, Any] = {"hours": 0}
        self._fg_min: int | None = None
        self._fg_prev: dict[tuple, int] = {}
        self._vm: tuple[float, dict[str, dict]] = (0.0, {})
        self._t = {"flush": time.time(), "prune": 0.0, "base": 0.0}

    # ---------------------------------------------------------------- 기록(메모리)
    @property
    def demo(self) -> bool:
        return any(getattr(c, "demo", False) for c in getattr(self.hub.e, "connectors", []))

    def _hour(self, now: float) -> int:
        h = int(now // 3600)
        if h != self.hr:
            self.hr = h
            self.seen_ip, self.seen_pair, self.ports = set(), set(), {}
        m = int(now // 60)
        if m != self.minute:
            self.tmin.append((self.minute, *self.tcur))
            self.tcur, self.minute = [0, 0], m
        return h

    def add(self, ip: str, idx: int, n: int, src: str, cc: str, sig: str = "") -> None:
        """idx: 0 차단 · 1 탐지 · 2 허용"""
        if cc == "LAN":
            return
        h = self._hour(time.time())
        demo = 0 if valid_ip(ip) else 1
        self.p_cc.setdefault((h, cc or "??", demo), [0, 0, 0])[idx] += n
        if idx < 2:
            self.tcur[idx] += n
        if src == "portal" and idx == 2:
            self.p_trust[ip] = time.time()
        k = (h, ip)
        e = self.p_ip.get(k)
        if e is None:
            if ip not in self.seen_ip:
                if idx == 2 or len(self.seen_ip) >= CAP_IP:          # 허용만 있는 IP 는 나라 합계로 충분
                    return
                self.seen_ip.add(ip)
            e = self.p_ip[k] = [cc, 0, 0, 0, set(), ""]
        e[0] = cc or e[0]
        e[1 + idx] += n
        e[4].add(src)
        if sig:
            e[5] = sig[:160]

    def pair(self, ip: str, peer: str, dport: Any, inbound: bool, idx: int, n: int = 1) -> None:
        if not ip or not peer or idx > 1:
            return
        h = self._hour(time.time())
        d, port = "in" if inbound else "out", str(dport or "")[:8]
        ps = self.ports.setdefault((ip, peer, d), set())
        if port not in ps:
            if len(ps) >= PORTS_PER_PAIR:
                port = "기타"
            else:
                ps.add(port)
        k = (h, ip, peer, port, d)
        if k not in self.seen_pair:
            if len(self.seen_pair) >= CAP_PAIR:
                return
            self.seen_pair.add(k)
        self.p_pair.setdefault(k, [0, 0])[idx] += n

    def sig(self, src: str, sid: int, sig: str, sev: int, n: int, blocked: int, demo: int = 0) -> None:
        e = self.p_sig.setdefault((self._hour(time.time()), src, sid, demo), [sig[:200], sev, 0, 0])
        e[2] += n
        e[3] += blocked

    def _fortigate(self) -> None:
        """FortiGate 집계기(별도 분 단위)에서 새로 끝난 1분만 가져옴"""
        fg = getattr(self.hub.e, "fortigate", None)
        if fg is None:
            return
        if self._fg_min is not None and fg.minute != self._fg_min and fg.deny_src:
            for ip, c in fg.deny_src[-1].items():
                self.add(ip, 0, c, "fortigate", self.hub.geo.country(ip))
            for ip, c in fg.last_ok.most_common(300):
                self.add(ip, 2, c, "fortigate", self.hub.geo.country(ip))
            for (ip, dst, port), c in fg.last_pair.most_common(500):         # 2.59.0 차단된 통신의 표적
                if not self.hub.local(ip):
                    self.pair(ip, dst, port, True, 0, c)
                elif not self.hub.local(dst):
                    self.pair(dst, ip, port, False, 0, c)
        self._fg_min = fg.minute
        from .threatmap import FG_THREAT, cc_of_name, fg_blocked, fg_sev
        cur = {}
        for k, r in list(fg.ips.items()):
            c, p = int(r.get("count", 0)), self._fg_prev.get(k, 0)
            cur[k] = c
            d = c - p if c >= p else c
            ip = r.get("srcip", "")
            if d <= 0 or not ip:
                continue
            blk, dst = fg_blocked(r), r.get("last_dst", "")
            rem = self.hub._remote(ip, dst)
            cc = (cc_of_name(r.get("country", "")) if rem == ip else "") or self.hub.geo.country(rem)
            self.add(rem, 0 if blk else 1, d, "fortigate", cc, r.get("sig", ""))
            if r.get("subtype") not in FG_THREAT:
                continue
            sid = int(r["attackid"]) if str(r.get("attackid") or "").isdigit() else 0
            self.sig("fortigate", sid, r.get("sig", ""), fg_sev(r), d, d if blk else 0)
            if not self.hub.local(rem) and dst:
                inb, loc = rem == ip, dst if rem == ip else ip
                self.pair(rem, loc, r.get("last_port", ""), inb, 0 if blk else 1, d)
                if time.time() - r.get("last", 0) < 120 and not r.get("old"):
                    self.hub.resp.observe(rem, loc, inb, blk, r.get("sig", ""), sid, fg_sev(r), r.get("last_port", ""))
        self._fg_prev = cur

    # ---------------------------------------------------------------- DB
    _cc_done = False

    async def fill_cc(self) -> int:
        """2.58.0 국가 DB 없이 쌓인 이력에 나라를 채운다(시작 뒤 한 번)"""
        rows = await self.store.q("SELECT DISTINCT ip FROM threat_ip WHERE cc IS NULL OR cc='' LIMIT 20000")
        v = [(c, r["ip"]) for r in rows if (c := self.hub.geo.country(r["ip"])) and c != "LAN"]
        await self.store.xm("UPDATE threat_ip SET cc=? WHERE ip=? AND (cc IS NULL OR cc='')", v)
        return len(v)

    async def flush(self) -> None:
        cc, ips, pr, sg, tr = self.p_cc, self.p_ip, self.p_pair, self.p_sig, self.p_trust
        self.p_cc, self.p_ip, self.p_pair, self.p_sig, self.p_trust = {}, {}, {}, {}, {}
        await self.store.xm("INSERT INTO threat_cc(hr,cc,demo,block,alert,allow) VALUES(?,?,?,?,?,?) ON CONFLICT(hr,cc,demo) DO UPDATE SET "
                            "block=block+excluded.block, alert=alert+excluded.alert, allow=allow+excluded.allow", [(*k, *v) for k, v in cc.items()])
        await self.store.xm("INSERT INTO threat_ip(hr,ip,cc,block,alert,allow,src,sig) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hr,ip) DO UPDATE SET "
                            "block=block+excluded.block, alert=alert+excluded.alert, allow=allow+excluded.allow, cc=CASE WHEN excluded.cc<>'' THEN excluded.cc ELSE cc END, "
                            "src=CASE WHEN instr(src, excluded.src)>0 THEN src ELSE substr(src||','||excluded.src,1,120) END, "
                            "sig=CASE WHEN excluded.sig<>'' THEN excluded.sig ELSE sig END",
                            [(*k, v[0], v[1], v[2], v[3], ",".join(sorted(v[4])), v[5]) for k, v in ips.items()])
        await self.store.xm("INSERT INTO threat_pair(hr,ip,peer,dport,dir,block,alert) VALUES(?,?,?,?,?,?,?) ON CONFLICT(hr,ip,peer,dport,dir) DO UPDATE SET "
                            "block=block+excluded.block, alert=alert+excluded.alert", [(*k, *v) for k, v in pr.items()])
        await self.store.xm("INSERT INTO threat_sig(hr,src,sid,demo,sig,sev,n,blocked) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hr,src,sid,demo) DO UPDATE SET "
                            "n=n+excluded.n, blocked=blocked+excluded.blocked, sig=excluded.sig, sev=excluded.sev", [(*k, *v) for k, v in sg.items()])
        await self.store.xm("INSERT INTO threat_trust(ip,ts) VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts", list(tr.items()))

    async def prune(self, now: float) -> None:
        h = int(now // 3600)
        for t in ("threat_cc", "threat_sig"):
            await self.store.x(f"DELETE FROM {t} WHERE hr < ?", (h - KEEP_TOTAL_DAYS * 24,))
        for t in ("threat_ip", "threat_pair"):
            await self.store.x(f"DELETE FROM {t} WHERE hr < ?", (h - int(self.hub.cfg["history_days"]) * 24,))
            if not self.demo:
                await self.store.x(f"DELETE FROM {t} WHERE ip LIKE '__-%'")          # 데모를 끈 뒤 합성 IP 정리
        await self.store.x("DELETE FROM threat_trust WHERE ts < ?", (now - 30 * 86400,))

    async def tick(self, now: float) -> None:
        self._hour(now)
        self._fortigate()
        await self.hub.fwb.tick()
        if now - self._t["flush"] >= 60:
            self._t["flush"] = now
            await self.flush()
            await self.hub.resp.flush()
            await self.hub.win.flush()
            self.hub.win.watch.tick(now)
            await self.hub.vpn.tick(now)
            await self.hub.fwb.sweep()
            if not self._cc_done:
                self._cc_done = True
                await self.fill_cc()
            await self.check_surge(now)
        if now - self._t["prune"] >= 3600:
            self._t["prune"] = now
            await self.prune(now)
            await self.hub.resp.prune(now)
            await self.hub.win.prune(now)

    # ---------------------------------------------------------------- 급증
    def last60(self) -> tuple[int, int]:
        lo = self.minute - 59
        rows = [r for r in self.tmin if r[0] >= lo]
        return sum(r[1] for r in rows) + self.tcur[0], sum(r[2] for r in rows) + self.tcur[1]

    async def check_surge(self, now: float) -> None:
        if not self.hub.cfg["surge_enabled"]:
            self.surge = {}
            return
        h = int(now // 3600)
        if now - self._t["base"] >= 600:
            self._t["base"] = now
            rows = await self.store.q("SELECT hr, SUM(block) b, SUM(alert) a FROM threat_cc WHERE hr>=? AND hr<? AND demo=? GROUP BY hr",
                                      (h - 7 * 24, h - 1, int(self.demo)))
            self.base = {"hours": len(rows), "block": median([r["b"] for r in rows]), "alert": median([r["a"] for r in rows])}
        if self.base["hours"] < MIN_HOURS:
            return
        k, mn = float(self.hub.cfg["surge_factor"]), int(self.hub.cfg["surge_min"])
        for name, val in zip(("block", "alert"), self.last60()):
            base = self.base[name]
            lim = max(mn, base * k)
            cur = self.surge.get(name)
            if cur is None and val >= lim:
                self.surge[name] = {"since": now, "value": val, "base": base}
                agg = self.hub._window(60)
                i = 0 if name == "block" else 1
                top = sorted(((ip, v[i]) for ip, v in agg.items() if v[i]), key=lambda x: -x[1])[:3]
                ctry = Counter()
                for ip, v in agg.items():
                    ctry[(self.hub.meta.get(ip) or {}).get("cc") or "??"] += v[i]
                self.hub._push(LogEvent(
                    source="suricata", connector="threatmap", host="외부 위협", entity=f"security/surge-{name}", kind="security",
                    severity="error" if name == "alert" else "warning",
                    message=f"외부 위협 급증: 최근 60분 {METRIC[name]} {val:,}건 — 평소 시간당 {base:,.0f}건의 {val / max(base, 1):.1f}배 · 상위 출발지 "
                            + ", ".join(f"{ip}({c:,})" for ip, c in top) + " · 나라 " + ", ".join(f"{c}({x:,})" for c, x in ctry.most_common(3) if x),
                    attrs={"tm_synthetic": 1, "force_anomaly": 1, "category": "surge", "metric": name, "value": val, "baseline": base, "fp": f"threat-surge|{name}"}))
            elif cur is not None:
                cur["value"] = val
                if val < lim * 0.6:
                    self.surge.pop(name)
                    self.hub._push(LogEvent(source="suricata", connector="threatmap", host="외부 위협", entity=f"security/surge-{name}", kind="security", severity="info",
                                            message=f"외부 위협 급증 끝: 최근 60분 {METRIC[name]} {val:,}건(평소 {base:,.0f}건)", attrs={"tm_synthetic": 1, "no_anomaly": 1}))

    # ---------------------------------------------------------------- 표적 이름(vCenter 인벤토리의 게스트 IP)
    def vm_index(self) -> dict[str, dict]:
        now = time.time()
        if now - self._vm[0] < 60:
            return self._vm[1]
        out: dict[str, dict] = {}
        for c in getattr(self.hub.e, "connectors", []):
            if getattr(c, "type", "") != "vcenter":
                continue
            for name, v in ((getattr(c, "topology", None) or {}).get("vms") or {}).items():
                for ip in v.get("ips") or []:
                    out.setdefault(ip, {"vm": name, "host": v.get("host", ""), "cluster": v.get("cluster", ""), "vcenter": c.name})
        self._vm = (now, out)
        return out

    def _peer(self, ip: str) -> dict:
        v = self.vm_index().get(ip)
        return {"peer": ip, **(v or {}), "kind": "vm" if v else "internal" if internal(ip) else "public"}

    # ---------------------------------------------------------------- 조회(먼저 메모리 분을 DB 에 반영)
    async def ip_detail(self, ip: str, hours: int = 168) -> dict[str, Any]:
        await self.flush()
        h0 = int(time.time() // 3600) - hours
        rows = await self.store.q("SELECT * FROM threat_ip WHERE ip=? AND hr>? ORDER BY hr", (ip, h0))
        prs = await self.store.q("SELECT peer, dir, SUM(block) block, SUM(alert) alert, GROUP_CONCAT(DISTINCT dport) ports, MAX(hr) last FROM threat_pair "
                                 "WHERE ip=? AND hr>? GROUP BY peer, dir ORDER BY SUM(alert)*3+SUM(block) DESC LIMIT 50", (ip, h0))
        m = self.hub.meta.get(ip) or {}
        sigs = [{"src": r["src"], "sid": r["sid"], "sig": r["sig"], "sev": r.get("sev", 3), "last": r["ips"][ip], "last_action": r.get("last_action", "")}
                for r in self.hub.sigs.values() if ip in r["ips"]]
        cc = next((r["cc"] for r in reversed(rows) if r["cc"]), "") or m.get("cc", "") or self.hub.geo.country(ip)
        trust = await self.store.q1("SELECT ts FROM threat_trust WHERE ip=?", (ip,))
        return {"ip": ip, "cc": cc, "hours": hours, "first_hr": rows[0]["hr"] * 3600 if rows else None, "last": m.get("last") or (rows[-1]["hr"] * 3600 if rows else None),
                "block": sum(r["block"] for r in rows), "alert": sum(r["alert"] for r in rows), "active_hours": len(rows),
                "active_days": len({(r["hr"] + TZ_H) // 24 for r in rows}), "src": sorted({s for r in rows for s in r["src"].split(",") if s}),
                "series": [[r["hr"] * 3600, r["block"], r["alert"]] for r in rows], "sigs": sorted(sigs, key=lambda s: (s["sev"], -s["last"]))[:20],
                "last_sig": next((r["sig"] for r in reversed(rows) if r["sig"]), ""),
                "peers": [{**self._peer(p["peer"]), "dir": p["dir"], "block": p["block"], "alert": p["alert"], "last": p["last"] * 3600,
                           "ports": [x for x in (p["ports"] or "").split(",") if x][:PORTS_PER_PAIR]} for p in prs],
                "allowed": in_nets(ip, self.hub.allow_nets), "portal_login": (trust or {}).get("ts")}

    async def totals(self, h0: int, h1: int) -> dict[str, int]:
        r = await self.store.q1("SELECT COALESCE(SUM(block),0) block, COALESCE(SUM(alert),0) alert, COALESCE(SUM(allow),0) allow, COUNT(DISTINCT hr) hours "
                                "FROM threat_cc WHERE hr>=? AND hr<? AND demo=?", (h0, h1, int(self.demo)))
        return dict(r or {})

    async def country(self, cc: str, minutes: int) -> dict[str, Any]:
        """2.64.0 지도에서 누른 나라 — 고른 기간의 출발지, 보관 기간(최대 7일)의 시간별 추이·표적·포트"""
        await self.flush()
        hub, now = self.hub, time.time()
        if minutes > 1440:
            ips = [{k: r[k] for k in ("ip", "block", "alert", "allow", "src", "sig", "last", "own")} for r in await self._cc_ips(cc, int(now // 3600) - minutes // 60)]
        else:
            ips = []
            for ip, (b, a, p, srcs) in hub._window(minutes).items():
                m = hub.meta.get(ip) or {}
                if (m.get("cc") or hub.geo.country(ip) or "??") == cc:
                    ips.append({"ip": ip, "block": b, "alert": a, "allow": p, "src": sorted(srcs), "sig": m.get("sig", "") or m.get("dev", ""), "last": m.get("last")})
            ips.sort(key=lambda r: -(r["block"] + r["alert"] * 3 + r["allow"] * .01))
        tot = {k: sum(r[k] for r in ips) for k in ("block", "alert", "allow")}
        cnt = len(ips)
        ips = ips[:30]
        for r in ips:
            r["own"] = r.get("own") or hub.owner.label(r["ip"])
        hrs = min(168, hub.cfg["history_days"] * 24)
        h0 = int(now // 3600) - hrs + 1
        ser = await self.store.q("SELECT hr, SUM(block) block, SUM(alert) alert FROM threat_cc WHERE cc=? AND hr>=? AND demo=? GROUP BY hr ORDER BY hr", (cc, h0, int(self.demo)))
        prs = await self.store.q("SELECT p.peer, p.dir, SUM(p.block) block, SUM(p.alert) alert, COUNT(DISTINCT p.ip) ips, GROUP_CONCAT(DISTINCT p.dport) ports FROM threat_pair p "
                                 "JOIN threat_ip i ON i.ip=p.ip AND i.hr=p.hr WHERE i.cc=? AND p.hr>=? GROUP BY p.peer, p.dir ORDER BY SUM(p.alert)*5+SUM(p.block) DESC LIMIT 8", (cc, h0))
        return {"cc": cc, "minutes": minutes, **tot, "count": cnt, "ips": ips, "hours": hrs, "from": h0 * 3600, "series": [[r["hr"] * 3600, r["block"], r["alert"]] for r in ser],
                "targets": [{**self._peer(p["peer"]), "dir": p["dir"], "block": p["block"], "alert": p["alert"], "ips": p["ips"], "ports": [x for x in (p["ports"] or "").split(",") if x][:8]} for p in prs]}

    async def _cc_ips(self, cc: str, h0: int) -> list[dict]:
        rows = await self.store.q("SELECT ip, SUM(block) block, SUM(alert) alert, SUM(allow) allow, GROUP_CONCAT(DISTINCT src) src, MAX(sig) sig, MAX(hr) last FROM threat_ip "
                                  "WHERE cc=? AND hr>=? GROUP BY ip ORDER BY SUM(block)+SUM(alert)*3 DESC LIMIT 1000", ("" if cc == "??" else cc, h0))
        return [{**r, "own": "", "last": min(time.time(), r["last"] * 3600 + 3599), "src": sorted({s for s in (r["src"] or "").split(",") if s})} for r in rows]

    async def targets(self, h0: int, limit: int = 30) -> list[dict]:
        rows = await self.store.q("SELECT peer, dir, SUM(block) block, SUM(alert) alert, COUNT(DISTINCT ip) ips, GROUP_CONCAT(DISTINCT dport) ports FROM threat_pair "
                                  "WHERE hr>=? GROUP BY peer, dir ORDER BY SUM(alert)*5+SUM(block) DESC LIMIT ?", (h0, limit))
        return [{**self._peer(r["peer"]), "dir": r["dir"], "block": r["block"], "alert": r["alert"], "ips": r["ips"],
                 "ports": [x for x in (r["ports"] or "").split(",") if x][:8]} for r in rows]

    async def top_ips(self, h0: int, limit: int = 60) -> list[dict]:
        rows = await self.store.q(f"SELECT ip, MAX(cc) cc, SUM(block) block, SUM(alert) alert, SUM(allow) allow, COUNT(*) hours, COUNT(DISTINCT (hr+{TZ_H})/24) days, "
                                  "GROUP_CONCAT(DISTINCT src) src, MAX(sig) sig, MAX(hr) last FROM threat_ip WHERE hr>=? GROUP BY ip "
                                  "ORDER BY SUM(block)+SUM(alert)*3 DESC LIMIT ?", (h0, limit))
        return [{**r, "own": self.hub.owner.label(r["ip"]), "last": min(time.time(), r["last"] * 3600 + 3599), "src": sorted({s for s in (r["src"] or "").split(",") if s})} for r in rows]

    async def signatures(self, h0: int, limit: int = 100) -> list[dict]:
        return await self.store.q("SELECT src, sid, MAX(sig) sig, MIN(sev) sev, SUM(n) n, SUM(blocked) blocked, MAX(hr)*3600 last FROM threat_sig "
                                  "WHERE hr>=? AND demo=? GROUP BY src, sid ORDER BY SUM(n)-SUM(blocked) DESC, SUM(n) DESC LIMIT ?", (h0, int(self.demo), limit))

    async def countries(self, h0: int, h1: int, limit: int = 120) -> list[dict]:
        return await self.store.q("SELECT cc, SUM(block) block, SUM(alert) alert, SUM(allow) allow FROM threat_cc WHERE hr>=? AND hr<? AND demo=? GROUP BY cc "
                                  "ORDER BY SUM(block)+SUM(alert)*3 DESC LIMIT ?", (h0, h1, int(self.demo), limit))

    async def history(self, days: int = 7) -> dict[str, Any]:
        await self.flush()
        h = int(time.time() // 3600)
        days = max(1, min(int(self.hub.cfg["history_days"]), days))
        h0 = h - days * 24 + 1
        ser = await self.store.q("SELECT hr, SUM(block) block, SUM(alert) alert FROM threat_cc WHERE hr>=? AND demo=? GROUP BY hr ORDER BY hr", (h0, int(self.demo)))
        b60, a60 = self.last60()
        return {"cases": await self.hub.resp.cases(limit=20), "days": days, "series": [[r["hr"] * 3600, r["block"], r["alert"]] for r in ser], "from": h0 * 3600,
                "now": await self.totals(h0, h + 1), "prev": await self.totals(h0 - days * 24, h0), "targets": await self.targets(h0), "ips": await self.top_ips(h0, 30),
                "surge": {"active": self.surge, "enabled": self.hub.cfg["surge_enabled"], "need_hours": MIN_HOURS, **self.base, "last60": {"block": b60, "alert": a60},
                          "factor": self.hub.cfg["surge_factor"], "min": self.hub.cfg["surge_min"]}}

    async def map(self, days: int) -> dict[str, Any]:
        """기간 지도 — hub.map 과 같은 모양(화면이 그대로 그림)"""
        from .threatmap import NAMES
        await self.flush()
        h = int(time.time() // 3600)
        h0, mn = h - days * 24 + 1, self.hub.cfg["map_min"]
        n = {r["cc"] or "??": r for r in await self.store.q("SELECT cc, COUNT(DISTINCT ip) ips, GROUP_CONCAT(DISTINCT src) src FROM threat_ip WHERE hr>=? GROUP BY cc", (h0,))}
        cs = [{**c, "ips": (n.get(c["cc"]) or {}).get("ips", 0), "src": sorted({s for s in ((n.get(c["cc"]) or {}).get("src") or "").split(",") if s}),
               "drawn": int(c["block"] + c["alert"] + c["allow"] >= mn), "name": (NAMES.get(c["cc"]) or ["", ""])[0]} for c in await self.countries(h0, h + 1)]
        t = await self.store.q1("SELECT COUNT(DISTINCT ip) n, COUNT(DISTINCT CASE WHEN block>0 THEN ip END) b, COUNT(DISTINCT CASE WHEN alert>0 THEN ip END) a "
                                "FROM threat_ip WHERE hr>=?", (h0,)) or {}
        base = self.hub.map(5)
        return {**base, "minutes": days * 1440, "countries": cs, "ips": [{**r, "dev": "", "fg_country": ""} for r in await self.top_ips(h0)],
                "totals": {"flows": t.get("n", 0), "blocked_sources": t.get("b", 0), "alert_sources": t.get("a", 0), "below": 0,
                           "below_countries": sum(1 for c in cs if not c["drawn"]), "internal": 0, "unknown": (n.get("??") or {}).get("ips", 0),
                           "countries": sum(1 for c in cs if c["cc"] != "??"), "block": sum(c["block"] for c in cs), "alert": sum(c["alert"] for c in cs),
                           "allow": sum(c["allow"] for c in cs)}}

    # ---------------------------------------------------------------- 차단 목록(파일만)
    async def blocklist(self, hours: int = 24, minimum: int = 20, limit: int = 500) -> dict[str, Any]:
        await self.flush()
        hours, minimum, limit = max(1, min(self.hub.cfg["history_days"] * 24, hours)), max(1, minimum), max(1, min(5000, limit))
        h0 = int(time.time() // 3600) - hours + 1
        rows = await self.store.q("SELECT ip, MAX(cc) cc, SUM(block) block, SUM(alert) alert, SUM(allow) allow, COUNT(*) hours, MAX(sig) sig, MAX(hr)*3600 last FROM threat_ip "
                                  "WHERE hr>=? GROUP BY ip HAVING SUM(block)+SUM(alert)>=? ORDER BY SUM(alert)*3+SUM(block) DESC", (h0, minimum))
        trust = {r["ip"] for r in await self.store.q("SELECT ip FROM threat_trust")}
        items, skip = [], Counter()
        for r in rows:
            ip = r["ip"]
            why = ("demo" if not valid_ip(ip) else "internal" if self.hub.local(ip) else "allow" if in_nets(ip, self.hub.allow_nets) else "portal" if ip in trust else "shared" if self.hub.owner.shared(ip) else "")
            if why:
                skip[why] += 1
            elif len(items) < limit:
                items.append({**r, "own": self.hub.owner.label(ip)})
            else:
                skip["limit"] += 1
        return {"hours": hours, "min": minimum, "items": items, "skipped": dict(skip), "generated": time.time()}

    @staticmethod
    def render(b: dict, fmt: str) -> tuple[str, str]:
        """(본문, 확장자) — txt: 한 줄에 IP 하나 · csv · fortigate: 주소 객체·그룹 CLI(정책은 만들지 않음)"""
        head = f"VCF AIops 차단 후보 — 최근 {b['hours']}시간 {b['min']}건 이상 · {time.strftime('%Y-%m-%d %H:%M', time.localtime(b['generated']))} · {len(b['items'])}개"
        if fmt == "txt":
            return "".join(f"{r['ip']}\n" for r in b["items"]), "txt"
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["ip", "country", "blocked", "passed_detections", "allowed", "active_hours", "last_signature", "last_hour"])
            for r in b["items"]:
                s = str(r["sig"] or "")
                w.writerow([r["ip"], r["cc"], r["block"], r["alert"], r["allow"], r["hours"], "'" + s if s[:1] in "=+-@" and s else s,
                            time.strftime("%Y-%m-%d %H:00", time.localtime(r["last"]))])
            return "\ufeff" + buf.getvalue(), "csv"
        out = [f"# {head}", "# 검토 후 직접 붙여 넣으세요. 주소 객체와 그룹만 만들며 정책(deny)은 만들지 않습니다."]
        for ver, obj, grp, key in ((4, "address", "addrgrp", "subnet"), (6, "address6", "addrgrp6", "ip6")):
            ips = [r["ip"] for r in b["items"] if ipaddress.ip_address(r["ip"]).version == ver]
            if not ips:
                continue
            out.append(f"config firewall {obj}")
            for ip in ips:
                out += [f'    edit "aiops-{ip}"', f"        set {key} {ip}{' 255.255.255.255' if ver == 4 else '/128'}", "    next"]
            out += ["end", f"config firewall {grp}", f'    edit "aiops-blocklist{"" if ver == 4 else "-v6"}"',
                    "        set member " + " ".join(f'"aiops-{ip}"' for ip in ips), "    next", "end"]
        return "\n".join(out) + "\n", "txt"

    # ---------------------------------------------------------------- 보고서
    async def report(self, since: float, until: float) -> dict[str, Any] | None:
        await self.flush()
        await self.hub.resp.flush()
        h0, h1 = int(since // 3600), int(until // 3600) + 1
        now = await self.totals(h0, h1)
        if not now.get("hours"):
            return None
        span = h1 - h0
        prev = await self.totals(h0 - span, h0)
        d0 = max(h0, int(time.time() // 3600) - self.hub.cfg["history_days"] * 24)
        return {"now": now, "prev": prev if prev.get("hours", 0) >= span * 0.8 else None, "span_hours": span, "countries": await self.countries(h0, h1, 10),
                "cases": await self.store.q("SELECT * FROM threat_case WHERE opened>=? AND opened<? ORDER BY opened DESC LIMIT 20", (since, until)),
                "signatures": await self.signatures(h0, 15), "ips": await self.top_ips(d0, 10), "targets": await self.targets(d0, 10),
                "detail_days": round((h1 - d0) / 24, 1), "detail_partial": d0 > h0}
