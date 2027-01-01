"""2.76.0 포털에서 누른 IP 차단을 서버(Windows·2.78.0 Linux)가 스스로 가져가 자기 방화벽에 적용 — 포털은 서버에 접속하거나 명령을 보내지 않는다.
  서버(ip-block.ps1 · ip-block.sh)가 10초마다 GET /feed/winblock/{id} → 그 서버의 목록. 요청·응답 모두 서버별 비밀 값의 HMAC 로 확인하며 비밀 값은 오가지 않는다(자체 서명 인증서여도 목록을 바꿔치기할 수 없음).
  응답에 실을 수 있는 것은 'IP 만료 강제' 줄뿐이다."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from collections import deque
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS win_block(host TEXT, ip TEXT, added REAL, expires REAL, by TEXT, note TEXT, force INTEGER DEFAULT 0, PRIMARY KEY(host, ip));
CREATE TABLE IF NOT EXISTS win_block_agent(host TEXT PRIMARY KEY, id TEXT UNIQUE, key TEXT, created REAL, by TEXT, last REAL DEFAULT 0, rev TEXT DEFAULT '', n INTEGER DEFAULT 0, off TEXT DEFAULT '', skip TEXT DEFAULT '', peer TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS win_block_rule(host TEXT PRIMARY KEY, n INTEGER, by TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS win_block_free(host TEXT, ip TEXT, ts REAL, PRIMARY KEY(host, ip));
"""
MAX = 3000
FOREVER = 9999999999          # 기한 없음(2286년) — 직접 해제할 때까지
HOLD = 20                     # 바뀐 것이 없으면 이만큼 붙잡고 기다리다 바뀌는 즉시 답함
AUTO_DAYS = 30        # 자동 차단은 30일(다시 오면 다시 막음) — 목록이 끝없이 늘지 않게. 직접 누른 것은 기한 없음
DEAD = 120            # 이만큼 소식이 없으면 멈춘 것으로 봄


def sign(key: str, text: str) -> str:
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


class WinBlock:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.win.store
        self.store.schema(SCHEMA)
        self.bell: dict[str, asyncio.Event] = {}         # host → 목록이 바뀌면 울림
        self.rules: dict[str, int] | None = None         # host(소문자) → 자동 차단 기준 횟수
        self.hits: dict[tuple, deque] = {}               # (host, ip) → 최근 실패 시각(자동 차단용)
        self.auto: dict[tuple, str] = {}                 # 기준을 넘어 막을 차례인 것
        self.seen: dict[str, tuple] = {}                 # host → (마지막, rev, n, off, skip, peer) — DB 는 바뀌거나 1분마다만

    def _ring(self, host: str) -> None:
        if e := self.bell.pop(host.lower(), None):
            e.set()

    async def enroll(self, host: str, by: str) -> tuple[str, str]:
        """새 비밀 값(다시 만들면 이전 설치는 더 못 씀)"""
        i, key = secrets.token_urlsafe(18), "aiops_blk_" + secrets.token_urlsafe(32)
        await self.store.x("INSERT INTO win_block_agent(host,id,key,created,by) VALUES(?,?,?,?,?) ON CONFLICT(host) DO UPDATE SET id=excluded.id, key=excluded.key, created=excluded.created, by=excluded.by, last=0, rev='', n=0, off='', skip='', peer=''",
                           (host.lower(), i, key, time.time(), by))
        self.seen.pop(host.lower(), None)
        return i, key

    async def add(self, host: str, ips: list[str], days: int, note: str, by: str, force: bool, viewer: str = "") -> dict[str, Any]:
        """→ {added, skipped:{ip:이유}, confirm:{ip:이유}} — confirm 은 force 로 다시 보내야 막음"""
        h, now = host.lower(), time.time()
        ok30 = {r["ip"] for r in await self.store.q("SELECT DISTINCT ip FROM win_event WHERE lower(host)=? AND kind='login' AND ts>?", (h, now - 30 * 86400))}
        op = {o["ip"] for k, v in self.hub.win.hosts.items() if k.lower() == h for o in (v.get("open") or {}).values()}
        have = (await self.store.q1("SELECT COUNT(*) n FROM win_block WHERE host=? AND expires>?", (h, now)))["n"]
        add, skip, conf = [], {}, {}
        for raw in dict.fromkeys(x.strip() for x in ips):
            try:
                a = ipaddress.ip_address(raw)
                a = getattr(a, "ipv4_mapped", None) or a
            except ValueError:
                skip[raw[:60]] = "IP 주소가 아님"
                continue
            ip = str(a)
            if ip in add:
                continue
            if not a.is_global or a.is_multicast or self.hub.local(ip):
                skip[ip] = "내부 주소나 우리가 쓰는 주소는 막지 않습니다"
            elif have + len(add) >= MAX:
                skip[ip] = f"서버 하나에 {MAX:,}개까지"
            elif not force and (why := "지금 접속 중인 주소" if ip in op else "'내 접속'으로 표시한 주소" if (h, ip) in self.hub.win.trust else "지금 이 포털을 보고 있는 주소" if ip == viewer else "최근 30일 안에 로그인에 성공한 주소" if ip in ok30 else ""):
                conf[ip] = why
            else:
                add.append(ip)
        await self.store.xm("INSERT INTO win_block(host,ip,added,expires,by,note,force) VALUES(?,?,?,?,?,?,?) ON CONFLICT(host,ip) DO UPDATE SET added=excluded.added, expires=excluded.expires, by=excluded.by, note=excluded.note, force=excluded.force",
                            [(h, ip, now, now + days * 86400 if days else FOREVER, by, note[:200], int(force)) for ip in add])
        if add:
            self._ring(host)
        return {"added": add, "skipped": skip, "confirm": conf, **await self.state(host)}

    # ---------------------------------------------------------------- 2.78.0 자동 차단
    async def _rules(self) -> dict[str, int]:
        if self.rules is None:
            self.rules = {r["host"]: r["n"] for r in await self.store.q("SELECT host, n FROM win_block_rule")}
        return self.rules

    async def set_rule(self, host: str, n: int, by: str) -> None:
        """n=0 이면 끔. 켜면 지난 24시간 기록부터 적용"""
        await self._rules()
        if n:
            await self.store.x("INSERT INTO win_block_rule(host,n,by,ts) VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET n=excluded.n, by=excluded.by, ts=excluded.ts", (host.lower(), n, by, time.time()))
            self.rules[host.lower()] = n
            await self.sweep()
        else:
            await self.store.x("DELETE FROM win_block_rule WHERE host=?", (host.lower(),))
            self.rules.pop(host.lower(), None)

    def note(self, host: str, ip: str, n: int) -> None:
        """실시간 실패 1건 — 1시간 안에 기준을 넘으면 다음 점검(몇 초)에 막음"""
        lim = (self.rules or {}).get(host.lower())
        if not lim:
            return
        now = time.time()
        q = self.hits.setdefault((host, ip), deque(maxlen=200))
        q.extend([now] * min(n, 200))
        while q and q[0] < now - 3600:
            q.popleft()
        if len(q) >= lim:
            self.auto[(host, ip)] = f"자동 차단 — 1시간에 실패 {len(q)}회"
            self.hits.pop((host, ip), None)
        if len(self.hits) > 20000:
            self.hits.pop(next(iter(self.hits)))

    async def sweep(self) -> None:
        """지난 24시간 합계로도 확인(재시작했거나 드문드문 시도한 것)"""
        now = time.time()
        names = {k.lower(): k for k in self.hub.win.hosts}
        for h, lim in (await self._rules()).items():
            if h not in names:
                continue
            free = {r["ip"] for r in await self.store.q("SELECT ip FROM win_block_free WHERE host=? AND ts>?", (h, now - 86400))}
            for r in await self.store.q("SELECT ip, SUM(n) n FROM win_fail WHERE host=? AND hr>=? GROUP BY ip HAVING SUM(n)>=?", (names[h], int(now // 3600) - 23, lim)):
                if r["ip"] in free:                                            # 사람이 푼 주소는 푼 뒤 새로 실패할 때만(실시간 집계) 다시 막음
                    continue
                self.auto.setdefault((names[h], r["ip"]), f"자동 차단 — 24시간에 실패 {r['n']}회")

    async def tick(self) -> None:
        await self._rules()
        todo, self.auto = self.auto, {}
        for (host, ip), why in todo.items():
            if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip=? AND expires>?", (host.lower(), ip, time.time())):
                continue
            await self.add(host, [ip], AUTO_DAYS, why, "자동", False)         # 본인일 수 있는 주소는 confirm 으로 빠져 막지 않음

    async def _after(self, host: str, rows: list[dict]) -> dict[str, tuple]:
        """막은 뒤에도 실패가 들어오는가 — 시간 단위 집계라 막은 시각의 다음 시간부터"""
        out: dict[str, tuple] = {}
        if rows:
            h0 = int(min(r["added"] for r in rows) // 3600)
            add = {r["ip"]: int(r["added"] // 3600) for r in rows}
            for r in await self.store.q("SELECT ip, hr, n FROM win_fail WHERE lower(host)=? AND hr>?", (host.lower(), h0)):
                if r["hr"] > add.get(r["ip"], 1 << 60):
                    n, last = out.get(r["ip"], (0, 0))
                    out[r["ip"]] = (n + r["n"], max(last, r["hr"] * 3600))
        return out

    async def remove(self, host: str, ips: list[str]) -> list[str]:
        out = []
        for ip in ips:
            if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip=?", (host.lower(), ip)):
                await self.store.x("DELETE FROM win_block WHERE host=? AND ip=?", (host.lower(), ip))
                await self.store.x("INSERT INTO win_block_free(host,ip,ts) VALUES(?,?,?) ON CONFLICT(host,ip) DO UPDATE SET ts=excluded.ts", (host.lower(), ip, time.time()))
                self.hits.pop((host, ip), None)
                self.auto.pop((host, ip), None)
                out.append(ip)
        if out:
            self._ring(host)
        return out

    async def _body(self, host: str) -> tuple[str, list[dict]]:
        rows = await self.store.q("SELECT ip, added, expires, by, note, force FROM win_block WHERE host=? AND expires>? ORDER BY ip", (host.lower(), time.time()))
        t = "".join(f"{r['ip']} {int(r['expires'])} {r['force']}\n" for r in rows)
        return f"rev {hashlib.sha256(t.encode()).hexdigest()[:12]}\n{t}", rows

    async def pull(self, i: str, q: dict[str, str], peer: str) -> str | None:
        """서버가 가져감. 서명이 틀리면 None"""
        g = await self.store.q1("SELECT * FROM win_block_agent WHERE id=?", (i,))
        n, rev, c, o, k = (q.get(x, "") for x in "nrcok")
        if not g or not re.fullmatch(r"[0-9a-f]{32}", n) or not hmac.compare_digest(sign(g["key"], f"{n}|{rev}|{c}|{o}|{k}"), q.get("s", "")[:64].encode("ascii", "ignore").decode()):
            return None
        now = time.time()
        v = (rev[:12], int(c) if c.isdigit() and len(c) < 7 else 0, re.sub(r"[^A-Za-z,]", "", o)[:60], re.sub(r"[^0-9a-fA-F:.,]", "", k)[:1500], peer[:45])
        old = self.seen.get(g["host"])
        if not old or old[1:] != v or now - old[0] > 60:
            self.seen[g["host"]] = (now, *v)
            await self.store.x("UPDATE win_block_agent SET last=?, rev=?, n=?, off=?, skip=?, peer=? WHERE id=?", (now, *v, i))
        bell = self.bell.setdefault(g["host"], asyncio.Event())         # 목록을 읽기 전에 걸어 두어 그 사이의 변경을 놓치지 않음
        body, _ = await self._body(g["host"])
        if q.get("w") == "1" and body[4:16] == rev:
            try:
                await asyncio.wait_for(bell.wait(), HOLD)
                body, _ = await self._body(g["host"])
            except asyncio.TimeoutError:
                pass
        return f"AIOPSBLOCK1 {sign(g['key'], n + chr(10) + body)}\n{body}"

    async def state(self, host: str) -> dict[str, Any]:
        """agent: none(설치 전) · wait(설치 명령만 만듦) · dead(멈춤) · off(방화벽 꺼짐) · ok / items 의 st: on(차단됨) · wait(적용 중) · hold(접속 중이라 미룸) · off"""
        body, rows = await self._body(host)
        g = await self.store.q1("SELECT * FROM win_block_agent WHERE host=?", (host.lower(),))
        now = time.time()
        a = "none" if not g else "wait" if not g["last"] else "dead" if now - g["last"] > DEAD else "off" if g["off"] else "ok"
        skip, same = set((g["skip"] if g else "").split(",")), bool(g) and g["rev"] == body[4:16]
        items = [{**r, "st": "hold" if same and r["ip"] in skip else "on" if same and a == "ok" else "off" if a == "off" else "wait"} for r in rows]
        aft = await self._after(host, rows)
        for x in items:
            x["after"], x["after_last"] = aft.get(x["ip"], (0, 0))
        return {"agent": a, "auto": (await self._rules()).get(host.lower(), 0), "last": g["last"] if g else 0, "off": g["off"] if g else "", "items": sorted(items, key=lambda r: -r["added"])}

    async def prune(self, now: float) -> None:
        await self.store.x("DELETE FROM win_block WHERE expires<?", (now - 30 * 86400,))
        await self.store.x("DELETE FROM win_block_free WHERE ts<?", (now - 2 * 86400,))
