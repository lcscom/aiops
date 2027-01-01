"""2.58.0 방화벽·IPS 관제 — 침해 의심 판정(케이스)·승인 차단 목록·방화벽이 가져가는 피드

침해 의심: 한 내부 장비에 ① 막히지 않은 고·중위험(severity 1·2) 탐지가 들어오고 ② 그 뒤 case_hours(기본 24) 안에 그 장비에서 밖으로 나가는
  고·중위험 탐지가 잡히면 케이스 1건 + 위험 이상징후. 나간 상대가 공격해 온 IP 와 같으면 '같은 IP' 로 표시(더 강한 신호).
  방화벽 로그(filterlog)·FortiGate 집계는 서명이 없어 판정에 쓰지 않는다. 판정은 의심일 뿐 — 사람이 확인하고 닫는다.
차단 피드: 방화벽이 주기적으로 읽어 가는 IP 목록(FortiGate External Resource · pfSense/OPNsense URL Table). 포털은 방화벽에 접속하거나 설정을 바꾸지 않는다.
  · 기본 꺼짐. mode=approved(기본): 관리자가 승인하고 아직 만료되지 않은 IP 만 / auto: 승인분 + 기준(시간·건수)을 넘은 IP 자동 포함
  · 내보낼 때마다 다시 거른다: 내부·예약 대역, 허용 목록, 포털 로그인에 성공한 IP
  · 토큰 주소 + 출발지 대역(allow_from) 확인, Cloudflare 등 외부 이름으로 온 요청은 항상 404
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from collections import OrderedDict
from typing import Any

from .geoip import internal
from .models import LogEvent
from .threathist import in_nets, valid_ip
from .winblock import VPN, covers, members

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_host(peer TEXT PRIMARY KEY, in_ts REAL, in_ip TEXT, in_sig TEXT, in_sid INTEGER, closed REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS threat_case(id INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT, vm TEXT, opened REAL, in_ts REAL, in_ip TEXT, in_sig TEXT,
  out_ts REAL, out_ip TEXT, out_sig TEXT, out_port TEXT, out_blocked INTEGER, same_ip INTEGER, hits INTEGER, last REAL,
  state TEXT DEFAULT 'open', verdict TEXT DEFAULT '', note TEXT DEFAULT '', closed REAL, closed_by TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_threat_case ON threat_case(state, opened);
CREATE TABLE IF NOT EXISTS threat_block(ip TEXT PRIMARY KEY, added REAL, expires REAL, by TEXT, note TEXT);
"""
FEED_DEFAULTS: dict[str, Any] = {"enabled": False, "mode": "approved", "hours": 24, "min": 100, "allow_from": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                                 "limit": 5000, "token_hash": ""}
VERDICT = {"compromised": "침해 확인", "benign": "오탐·정상 통신", "handled": "조치 완료"}
SKIP = {"shared": "CDN·공용 DNS·Cloudflare Tunnel(막으면 다른 서비스도 끊김)", "invalid": "IP 형식 아님", "internal": "내부·예약 대역", "allow": "허용 목록", "portal": "포털 로그인 성공 IP"}


def _hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def clean_feed(c: dict) -> dict[str, Any]:
    c = {**FEED_DEFAULTS, **{k: v for k, v in (c or {}).items() if k in FEED_DEFAULTS and v is not None}}
    c["enabled"] = bool(c["enabled"])
    if c["mode"] not in ("approved", "auto"):
        raise ValueError("mode: approved | auto")
    try:
        c["hours"], c["min"], c["limit"] = max(1, min(168, int(c["hours"]))), max(10, int(c["min"])), max(1, min(20000, int(c["limit"])))
    except (TypeError, ValueError):
        raise ValueError("시간·건수는 숫자여야 합니다") from None
    al = c["allow_from"].replace(",", " ").split() if isinstance(c["allow_from"], str) else c["allow_from"]
    try:
        nets = [ipaddress.ip_network(str(x).strip(), strict=False) for x in al][:100]
    except (ValueError, TypeError) as e:
        raise ValueError(f"가져갈 수 있는 주소 형식 오류: {e}") from None
    if any(n.prefixlen == 0 for n in nets):
        raise ValueError("모든 주소(0.0.0.0/0)는 허용할 수 없습니다 — 방화벽 관리 IP 나 대역을 적으세요")
    c["allow_from"] = [str(n) for n in nets]
    c["token_hash"] = c["token_hash"] if re.fullmatch(r"[0-9a-f]{64}", str(c["token_hash"])) else ""
    return c


class ThreatResponse:
    def __init__(self, hub, feed_cfg: dict | None = None):
        self.hub, self.store = hub, hub.e.store
        self.store.schema(SCHEMA)
        try:
            self.feed = clean_feed(feed_cfg or {})
        except ValueError as e:
            print(f"[threatfeed] 설정 오류 — 피드를 끕니다: {e}", flush=True)
            self.feed = dict(FEED_DEFAULTS)
        self.hosts: OrderedDict[str, dict] = OrderedDict()      # 내부 IP → 마지막 '통과한 유입'
        self.dirty: set[str] = set()
        self.newcases: list[dict] = []                          # DB 에 아직 안 쓴 케이스
        self.open: dict[str, dict] = {}                         # 내부 IP → 열린 케이스(메모리)
        self.loaded = False
        self.pulls: OrderedDict[str, dict] = OrderedDict()      # 가져간 방화벽 → {ts, n, count}
        self._cache: tuple[float, str, int] = (0.0, "", 0)

    # ---------------------------------------------------------------- 침해 의심
    def observe(self, remote: str, local: str, inbound: bool, blocked: bool, sig: str, sid: int, sev: int, port: Any = "") -> None:
        """IDS 탐지 1건(suricata·nsx). remote 는 외부 IP, local 은 내부 IP"""
        if sev > 2 or not self.hub.local(local) or not valid_ip(local) or self.hub.local(remote):
            return
        now = time.time()
        if inbound:
            if blocked:
                return
            h = self.hosts.setdefault(local, {"closed": 0.0})
            h.update(in_ts=now, in_ip=remote, in_sig=sig[:200], in_sid=sid)
            self.hosts.move_to_end(local)
            self.dirty.add(local)
            if len(self.hosts) > 5000:
                self.hosts.popitem(last=False)
            return
        c = self.open.get(local)
        if c:
            c.update(hits=c["hits"] + 1, last=now)
            c["same_ip"] = int(c["same_ip"] or remote == c["in_ip"])
            c["dirty"] = True
            return
        h = self.hosts.get(local)
        if not h or not h.get("in_ts") or h["in_ts"] <= h.get("closed", 0) or now - h["in_ts"] > self.hub.cfg["case_hours"] * 3600:
            return
        vm = (self.hub.hist.vm_index().get(local) or {}).get("vm", "")
        c = {"peer": local, "vm": vm, "opened": now, "in_ts": h["in_ts"], "in_ip": h["in_ip"], "in_sig": h["in_sig"], "out_ts": now, "out_ip": remote, "out_sig": sig[:200],
             "out_port": str(port or "")[:8], "out_blocked": int(blocked), "same_ip": int(remote == h["in_ip"]), "hits": 1, "last": now, "state": "open"}
        self.open[local] = c
        self.newcases.append(c)
        gap = max(0, int((now - h["in_ts"]) // 60))
        self.hub._push(LogEvent(
            source="suricata", connector="threatmap", host=vm or local, entity=f"security/compromise/{local}", kind="security", severity="critical",
            message=f"침해 의심: {vm + ' (' + local + ')' if vm else local} — 막히지 않은 공격 '{h['in_sig']}'({h['in_ip']}) {gap}분 뒤 "
                    f"{'같은 IP' if c['same_ip'] else '외부 ' + remote} 로 나가는 통신에서 '{sig}' {'차단됨' if blocked else '통과됨'}",
            attrs={"tm_synthetic": 1, "force_anomaly": 1, "category": "compromise", "vm": vm, "srcip": h["in_ip"], "dstip": remote, "same_ip": c["same_ip"], "fp": f"compromise|{local}|{int(h['in_ts'])}"}))

    async def load(self) -> None:
        """재시작 뒤 이어서 판정 — 메모리에 이미 새 값이 있으면 그 값 우선"""
        self.loaded = True
        for r in await self.store.q("SELECT * FROM threat_host WHERE in_ts>?", (time.time() - 7 * 86400,)):
            self.hosts.setdefault(r["peer"], {k: r[k] for k in ("in_ts", "in_ip", "in_sig", "in_sid", "closed")})
        for r in await self.store.q("SELECT * FROM threat_case WHERE state='open'"):
            self.open.setdefault(r["peer"], dict(r))

    async def flush(self) -> None:
        if not self.loaded:
            await self.load()
        ds, self.dirty = self.dirty, set()
        await self.store.xm("INSERT INTO threat_host(peer,in_ts,in_ip,in_sig,in_sid,closed) VALUES(?,?,?,?,?,?) ON CONFLICT(peer) DO UPDATE SET "
                            "in_ts=excluded.in_ts,in_ip=excluded.in_ip,in_sig=excluded.in_sig,in_sid=excluded.in_sid,closed=excluded.closed",
                            [(p, h.get("in_ts"), h.get("in_ip"), h.get("in_sig"), h.get("in_sid"), h.get("closed", 0)) for p in ds if (h := self.hosts.get(p))])
        nc, self.newcases = self.newcases, []
        for c in nc:
            cols = ("peer", "vm", "opened", "in_ts", "in_ip", "in_sig", "out_ts", "out_ip", "out_sig", "out_port", "out_blocked", "same_ip", "hits", "last")
            c["id"] = await self.store.x(f"INSERT INTO threat_case({','.join(cols)}) VALUES({','.join('?' * len(cols))})", [c[k] for k in cols])
        for c in list(self.open.values()):
            if c.pop("dirty", False) and c.get("id"):
                await self.store.x("UPDATE threat_case SET hits=?, last=?, same_ip=? WHERE id=?", (c["hits"], c["last"], c["same_ip"], c["id"]))

    async def prune(self, now: float) -> None:
        await self.store.x("DELETE FROM threat_case WHERE state='closed' AND closed<?", (now - 180 * 86400,))
        await self.store.x("DELETE FROM threat_host WHERE in_ts<?", (now - 7 * 86400,))
        await self.store.x("DELETE FROM threat_block WHERE expires>0 AND expires<?", (now - 30 * 86400,))

    async def cases(self, state: str = "", limit: int = 50) -> list[dict]:
        await self.flush()
        q = "SELECT * FROM threat_case" + (" WHERE state=?" if state else "") + " ORDER BY state='open' DESC, opened DESC LIMIT ?"
        return await self.store.q(q, ((state,) if state else ()) + (limit,))

    async def close(self, cid: int, verdict: str, note: str, by: str) -> dict:
        if verdict not in VERDICT:
            raise ValueError("판정: " + " | ".join(VERDICT))
        await self.flush()
        r = await self.store.q1("SELECT * FROM threat_case WHERE id=?", (cid,))
        if not r:
            raise KeyError(cid)
        if r["state"] != "open":
            raise ValueError("이미 닫힌 건입니다")
        now = time.time()
        await self.store.x("UPDATE threat_case SET state='closed', verdict=?, note=?, closed=?, closed_by=? WHERE id=?", (verdict, note[:500], now, by[:80], cid))
        self.open.pop(r["peer"], None)
        h = self.hosts.setdefault(r["peer"], {"in_ts": 0.0})
        h["closed"] = now                                       # 닫은 뒤 새로 들어온 공격부터 다시 판정
        self.dirty.add(r["peer"])
        await self.flush()
        return {**r, "state": "closed", "verdict": verdict}

    async def host(self, ip: str, hours: int = 168) -> dict[str, Any]:
        """내부 장비 하나 — 누가 어떤 포트로 공격했고 밖으로 무엇이 나갔는지"""
        hist = self.hub.hist
        await hist.flush()
        await self.flush()
        h0 = int(time.time() // 3600) - hours
        rows = await self.store.q("SELECT p.ip, p.dir, SUM(p.block) block, SUM(p.alert) alert, GROUP_CONCAT(DISTINCT p.dport) ports, MIN(p.hr) first, MAX(p.hr) last, "
                                  "(SELECT cc FROM threat_ip t WHERE t.ip=p.ip ORDER BY hr DESC LIMIT 1) cc, (SELECT sig FROM threat_ip t WHERE t.ip=p.ip AND sig<>'' ORDER BY hr DESC LIMIT 1) sig "
                                  "FROM threat_pair p WHERE p.peer=? AND p.hr>? GROUP BY p.ip, p.dir ORDER BY p.dir='out' DESC, SUM(p.alert)*5+SUM(p.block) DESC LIMIT 60", (ip, h0))
        ser = await self.store.q("SELECT hr, SUM(block) block, SUM(alert) alert FROM threat_pair WHERE peer=? AND hr>? GROUP BY hr ORDER BY hr", (ip, h0))
        return {**hist._peer(ip), "hours": hours, "series": [[r["hr"] * 3600, r["block"], r["alert"]] for r in ser],
                "remotes": [{**r, "ports": [x for x in (r["ports"] or "").split(",") if x], "first": r["first"] * 3600, "last": r["last"] * 3600} for r in rows],
                "cases": await self.store.q("SELECT * FROM threat_case WHERE peer=? ORDER BY opened DESC LIMIT 20", (ip,))}

    # ---------------------------------------------------------------- 승인 차단 목록
    async def _trust(self) -> set[str]:
        return {r["ip"] for r in await self.store.q("SELECT ip FROM threat_trust")} | set(self.hub.hist.p_trust)

    def _why(self, ip: str, trust: set[str]) -> str:
        if "/" in ip:                                            # 2.79.0 /24 대역 — 안의 주소 하나라도 걸리면 막지 않음
            try:
                return next((w for x in members(ip)[1] if (w := self._why(x, trust))), "")
            except ValueError:
                return "invalid"
        return "invalid" if not valid_ip(ip) else "internal" if self.hub.local(ip) else "allow" if in_nets(ip, self.hub.allow_nets) else "portal" if ip in trust else "shared" if self.hub.owner.shared(ip) else ""

    async def block(self, ips: list[str], days: int, note: str, by: str) -> dict[str, Any]:
        trust, now, ok, skipped = await self._trust(), time.time(), [], {}
        vpn = {r["ip"] for r in await self.store.q("SELECT DISTINCT ip FROM fg_vpn")} if any("/" in str(x) for x in ips) else set()
        for raw in dict.fromkeys(str(x).strip() for x in ips[:2000]):
            if "/" in raw and any(covers({raw}, x) for x in vpn):
                skipped[raw] = "VPN 접속에 성공한 주소가 있는 대역"
                continue
            why = self._why(raw, trust)
            if why:
                skipped[raw] = SKIP[why]
            else:
                ok.append(members(raw)[0])
        exp = now + days * 86400 if days else 0
        await self.store.xm("INSERT INTO threat_block(ip,added,expires,by,note) VALUES(?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET added=excluded.added, expires=excluded.expires, "
                            "by=excluded.by, note=excluded.note", [(ip, now, exp, by[:80], note[:200]) for ip in ok])
        self._cache = (0.0, "", 0)
        await self.hub.fwb._log("FortiGate 목록", "block", ok, by[:80], note)
        return {"added": ok, "skipped": skipped}

    async def unblock(self, ips: list[str], by: str = "") -> int:
        n, now, gone = 0, time.time(), []
        for ip in ips[:2000]:
            if await self.store.q1("SELECT ip FROM threat_block WHERE ip=?", (ip,)):
                await self.store.x("DELETE FROM threat_block WHERE ip=?", (ip,))
                await self.store.x("INSERT INTO win_block_free(host,ip,ts) VALUES(?,?,?) ON CONFLICT(host,ip) DO UPDATE SET ts=excluded.ts", (VPN, ip, now))      # 지난 기록으로 바로 다시 막지 않게
                gone.append(ip)
                n += 1
        await self.hub.fwb._log("FortiGate 목록", "free", gone, by, "")
        self._cache = (0.0, "", 0)
        return n

    async def blocks(self) -> list[dict]:
        now = time.time()
        rows = await self.store.q("SELECT b.* FROM threat_block b WHERE expires=0 OR expires>? ORDER BY added DESC LIMIT 2000", (now,))
        trust = await self._trust()
        return [{**r, "cc": self.hub.geo.country(r["ip"].split("/")[0]), "own": self.hub.owner.label(r["ip"].split("/")[0]), "held": SKIP.get(self._why(r["ip"], trust), "")} for r in rows]

    # ---------------------------------------------------------------- 피드
    def new_token(self) -> str:
        t = secrets.token_urlsafe(32)
        self.feed["token_hash"] = _hash(t)
        return t

    def may_pull(self, token: str, ip: str) -> bool:
        ok = hmac.compare_digest(_hash(token), self.feed["token_hash"] or "-")
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return bool(self.feed["enabled"] and self.feed["token_hash"] and ok and in_nets(ip, [ipaddress.ip_network(n) for n in self.feed["allow_from"]]))

    async def feed_ips(self) -> list[str]:
        out = [r["ip"] for r in await self.blocks() if not r["held"]]
        if self.feed["mode"] == "auto":
            b = await self.hub.hist.blocklist(self.feed["hours"], self.feed["min"], self.feed["limit"])
            out += [r["ip"] for r in b["items"] if not r["allow"] and not self.hub.owner.shared(r["ip"])]       # 정상 통신도 있는 IP 는 자동으로 막지 않음
        return list(dict.fromkeys(out))[:self.feed["limit"]]

    async def feed_text(self, puller: str) -> str:
        now = time.time()
        if now - self._cache[0] > 30:
            ips = await self.feed_ips()
            self._cache = (now, "".join(ip + "\n" for ip in ips), len(ips))
        p = self.pulls.setdefault(puller, {"count": 0})
        p.update(ts=now, n=self._cache[2], count=p["count"] + 1)
        self.pulls.move_to_end(puller)
        if len(self.pulls) > 50:
            self.pulls.popitem(last=False)
        return self._cache[1]

    async def feed_info(self) -> dict[str, Any]:
        return {"config": {k: v for k, v in self.feed.items() if k != "token_hash"}, "has_token": bool(self.feed["token_hash"]), "count": len(await self.feed_ips()),
                "pulls": [{"ip": k, **v} for k, v in reversed(self.pulls.items())], "blocks": await self.blocks()}
