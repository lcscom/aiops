"""2.76.0 포털에서 누른 IP 차단을 Windows 서버가 스스로 가져가 자기 방화벽에 적용 — 포털은 서버에 접속하거나 명령을 보내지 않는다.
  서버(ip-block.ps1)가 10초마다 GET /feed/winblock/{id} → 그 서버의 목록. 요청·응답 모두 서버별 비밀 값의 HMAC 로 확인하며 비밀 값은 오가지 않는다(자체 서명 인증서여도 목록을 바꿔치기할 수 없음).
  응답에 실을 수 있는 것은 'IP 만료 강제' 줄뿐이다."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS win_block(host TEXT, ip TEXT, added REAL, expires REAL, by TEXT, note TEXT, force INTEGER DEFAULT 0, PRIMARY KEY(host, ip));
CREATE TABLE IF NOT EXISTS win_block_agent(host TEXT PRIMARY KEY, id TEXT UNIQUE, key TEXT, created REAL, by TEXT, last REAL DEFAULT 0, rev TEXT DEFAULT '', n INTEGER DEFAULT 0, off TEXT DEFAULT '', skip TEXT DEFAULT '', peer TEXT DEFAULT '');
"""
MAX = 3000
FOREVER = 9999999999          # 기한 없음(2286년) — 직접 해제할 때까지
HOLD = 20                     # 바뀐 것이 없으면 이만큼 붙잡고 기다리다 바뀌는 즉시 답함
DEAD = 120            # 이만큼 소식이 없으면 멈춘 것으로 봄


def sign(key: str, text: str) -> str:
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


class WinBlock:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.win.store
        self.store.schema(SCHEMA)
        self.bell: dict[str, asyncio.Event] = {}         # host → 목록이 바뀌면 울림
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

    async def remove(self, host: str, ips: list[str]) -> list[str]:
        out = []
        for ip in ips:
            if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip=?", (host.lower(), ip)):
                await self.store.x("DELETE FROM win_block WHERE host=? AND ip=?", (host.lower(), ip))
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
        return {"agent": a, "last": g["last"] if g else 0, "off": g["off"] if g else "", "items": sorted(items, key=lambda r: -r["added"])}

    async def prune(self, now: float) -> None:
        await self.store.x("DELETE FROM win_block WHERE expires<?", (now - 30 * 86400,))
