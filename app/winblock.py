"""2.76.0 포털에서 누른 IP 차단을 서버(Windows·2.78.0 Linux)가 스스로 가져가 자기 방화벽에 적용 — 포털은 서버에 접속하거나 명령을 보내지 않는다.
  서버(ip-block.ps1 · ip-block.sh)가 10초마다 GET /feed/winblock/{id} → 그 서버의 목록. 요청·응답 모두 서버별 비밀 값의 HMAC 로 확인하며 비밀 값은 오가지 않는다(자체 서명 인증서여도 목록을 바꿔치기할 수 없음).
  2.79.0 대역(IPv4 /24) 차단 · 모든 서버에 함께 차단 · VPN 로그인 공격 자동 차단 · 이력
  2.80.0 자동 차단: 허용한 나라 밖은 한 번 · 이웃 주소는 대역째 · 다시 오면 더 길게 · 켜기 전 미리보기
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
CREATE TABLE IF NOT EXISTS win_block_log(ts REAL, host TEXT, act TEXT, ip TEXT, by TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS ix_win_block_log ON win_block_log(ts);
"""
SHARE, VPN = "*share", "*vpn"        # win_block_rule 의 서버가 아닌 설정
MAX = 3000
FOREVER = 9999999999          # 기한 없음(2286년) — 직접 해제할 때까지
HOLD = 20                     # 바뀐 것이 없으면 이만큼 붙잡고 기다리다 바뀌는 즉시 답함
AUTO_DAYS = 30        # 자동 차단은 30일(다시 오면 다시 막음) — 목록이 끝없이 늘지 않게. 직접 누른 것은 기한 없음
DEAD = 120            # 이만큼 소식이 없으면 멈춘 것으로 봄


def net24(ip: str) -> str:
    """주소가 속한 /24. IPv6 면 ''"""
    return ip.rsplit(".", 1)[0] + ".0/24" if ip.count(".") == 3 and "/" not in ip and ":" not in ip else ""


def covers(blocked, ip: str) -> bool:
    """주소 하나 또는 그 대역이 막혀 있는가"""
    return ip in blocked or (net24(ip) or "-") in blocked


def members(raw: str) -> tuple[str, list[str]]:
    """'1.2.3.4' 또는 '1.2.3.0/24' → (정규화한 값, 들어 있는 주소들). 다른 크기의 대역은 ValueError"""
    if "/" in raw:
        n = ipaddress.IPv4Network(raw, strict=False)
        if n.prefixlen != 24:
            raise ValueError("대역은 /24 만")
        return str(n), [str(x) for x in n]
    a = ipaddress.ip_address(raw)
    a = str(getattr(a, "ipv4_mapped", None) or a)
    return a, [a]


def sign(key: str, text: str) -> str:
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


class WinBlock:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.win.store
        self.store.schema(SCHEMA)
        for c in ("win_block_agent ADD COLUMN ver INTEGER DEFAULT 0", "win_block_rule ADD COLUMN cc TEXT DEFAULT ''", "win_block_rule ADD COLUMN net INTEGER DEFAULT 0"):
            try:
                self.store.schema(f"ALTER TABLE {c};")
            except Exception:  # noqa: BLE001 — 이미 있음
                pass
        self.opt: dict[str, tuple[frozenset, bool]] = {}   # host(소문자) → (허용한 나라, 대역 자동)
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
        await self.store.x("INSERT INTO win_block_agent(host,id,key,created,by) VALUES(?,?,?,?,?) ON CONFLICT(host) DO UPDATE SET id=excluded.id, key=excluded.key, created=excluded.created, by=excluded.by, last=0, rev='', n=0, off='', skip='', peer='', ver=0",
                           (host.lower(), i, key, time.time(), by))
        self.seen.pop(host.lower(), None)
        return i, key

    async def add(self, host: str, ips: list[str], days: int, note: str, by: str, force: bool, viewer: str = "") -> dict[str, Any]:
        """→ {added, skipped:{ip:이유}, confirm:{ip:이유}} — confirm 은 force 로 다시 보내야 막음. '모든 서버에 함께'가 켜져 있으면 다른 서버에도"""
        add, skip, conf = await self._add(host, ips, time.time() + days * 86400 if days else FOREVER, note, by, force, viewer)
        more = [h for h in await self._enrolled() if h != host.lower()] if add and SHARE in await self._rules() else []
        for h in more:
            await self._add(h, add, time.time() + days * 86400 if days else FOREVER, note, by, False, viewer)       # 강제는 누른 서버에만
        await self._log(host, "block", add, by, note + (f" · 다른 서버 {len(more)}대에도" if more else ""))
        return {"added": add, "skipped": skip, "confirm": conf, "shared": len(more), **await self.state(host)}

    async def add_all(self, ips: list[str], days: int, note: str, by: str, viewer: str = "") -> dict[str, Any]:
        """연결된 모든 서버에. 본인일 수 있는 주소는 그 서버에서만 건너뜀"""
        hosts, added, skip = await self._enrolled(), set(), {}
        for h in hosts:
            a, s, c = await self._add(h, ips, time.time() + days * 86400 if days else FOREVER, note, by, False, viewer)
            added |= set(a)
            skip |= {**s, **c}
        await self._log("모든 서버", "block", sorted(added), by, note)
        return {"added": sorted(added), "skipped": {k: v for k, v in skip.items() if k not in added}, "confirm": {}, "hosts": len(hosts),
                "live": (await self.store.q1("SELECT COUNT(*) n FROM win_block_agent WHERE last>?", (time.time() - DEAD,)))["n"]}

    async def _enrolled(self) -> list[str]:
        return [r["host"] for r in await self.store.q("SELECT host FROM win_block_agent WHERE last>0 ORDER BY host")]

    async def _log(self, host: str, act: str, ips: list[str], by: str, note: str) -> None:
        now = time.time()
        await self.store.xm("INSERT INTO win_block_log(ts,host,act,ip,by,note) VALUES(?,?,?,?,?,?)", [(now, host, act, ip, by, note[:200]) for ip in ips])

    async def _add(self, host: str, ips: list[str], until: float, note: str, by: str, force: bool, viewer: str = "") -> tuple[list[str], dict, dict]:
        h, now = host.lower(), time.time()
        ok30 = {r["ip"] for r in await self.store.q("SELECT DISTINCT ip FROM win_event WHERE lower(host)=? AND kind='login' AND ts>?", (h, now - 30 * 86400))}
        op = {o["ip"] for k, v in self.hub.win.hosts.items() if k.lower() == h for o in (v.get("open") or {}).values()}
        have = (await self.store.q1("SELECT COUNT(*) n FROM win_block WHERE host=? AND expires>?", (h, now)))["n"]
        add, skip, conf = [], {}, {}
        for raw in dict.fromkeys(x.strip() for x in ips):
            try:
                ip, all_ = members(raw)
            except ValueError:
                skip[raw[:60]] = "IP 주소나 /24 대역이 아님"
                continue
            if ip in add:
                continue
            if any(not (a := ipaddress.ip_address(x)).is_global or a.is_multicast or self.hub.local(x) for x in all_):
                skip[ip] = "내부 주소나 우리가 쓰는 주소는 막지 않습니다" if len(all_) == 1 else "우리가 쓰는 주소나 내부 주소가 들어 있는 대역"
            elif have + len(add) >= MAX:
                skip[ip] = f"서버 하나에 {MAX:,}개까지"
            elif not force and (why := "지금 접속 중인 주소" if op & set(all_) else "'내 접속'으로 표시한 주소" if any((h, x) in self.hub.win.trust for x in all_) else "지금 이 포털을 보고 있는 주소" if viewer in all_ else "최근 30일 안에 로그인에 성공한 주소" if ok30 & set(all_) else ""):
                conf[ip] = why if len(all_) == 1 else f"{why}가 이 대역에 있음"
            else:
                add.append(ip)
        await self.store.xm("INSERT INTO win_block(host,ip,added,expires,by,note,force) VALUES(?,?,?,?,?,?,?) ON CONFLICT(host,ip) DO UPDATE SET added=excluded.added, expires=excluded.expires, by=excluded.by, note=excluded.note, force=excluded.force",
                            [(h, ip, now, until, by, note[:200], int(force)) for ip in add])
        if add:
            self._ring(host)
        return add, skip, conf

    # ---------------------------------------------------------------- 2.79.0 모든 서버에 함께 · VPN 자동
    async def config(self, share: bool | None, vpn: int | None, by: str) -> None:
        await self._rules()
        for k, v in ((SHARE, None if share is None else int(share)), (VPN, vpn)):
            if v is None:
                continue
            if v:
                await self.store.x("INSERT INTO win_block_rule(host,n,by,ts) VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET n=excluded.n, by=excluded.by, ts=excluded.ts", (k, v, by, time.time()))
                self.rules[k] = v
            else:
                await self.store.x("DELETE FROM win_block_rule WHERE host=?", (k,))
                self.rules.pop(k, None)
        await self._sync()
        await self._vpn()

    async def _sync(self) -> None:
        """켠 직후와 새로 연결된 서버에 이미 있는 차단을 채움"""
        if SHARE not in await self._rules():
            return
        now, hosts = time.time(), await self._enrolled()
        if len(hosts) < 2:
            return
        have: dict[str, set] = {h: set() for h in hosts}
        allr: dict[str, dict] = {}
        for r in await self.store.q("SELECT host, ip, expires, by, note FROM win_block WHERE expires>?", (now,)):
            if r["host"] in have:
                have[r["host"]].add(r["ip"])
                if r["expires"] > allr.get(r["ip"], {"expires": 0})["expires"]:
                    allr[r["ip"]] = r
        for h in hosts:
            todo: dict[tuple, list] = {}
            for ip, r in allr.items():
                if ip not in have[h]:
                    todo.setdefault((r["expires"], r["by"], r["note"]), []).append(ip)
            for (exp, by, note), ips in todo.items():
                await self._add(h, ips, exp, note, by, False)

    async def _vpn(self) -> None:
        """VPN 로그인에 24시간 동안 기준 이상 실패한 주소 → FortiGate 가 읽어 가는 목록(30일)"""
        lim = (await self._rules()).get(VPN)
        if not lim:
            return
        now, h0 = time.time(), int(time.time() // 3600) - 23
        rows = await self.store.q("SELECT ip, hr, SUM(n) n FROM fg_vpn_fail WHERE hr>=? GROUP BY ip, hr", (h0,))
        if not rows:
            return
        free = {r["ip"]: int(r["ts"] // 3600) for r in await self.store.q("SELECT ip, ts FROM win_block_free WHERE host=? AND ts>?", (VPN, now - 86400))}
        ok = {r["ip"] for r in await self.store.q("SELECT DISTINCT ip FROM fg_vpn")}
        blk = {r["ip"] for r in await self.store.q("SELECT ip FROM threat_block WHERE expires=0 OR expires>?", (now,))}
        sums: dict[str, int] = {}
        for r in rows:
            if r["hr"] > free.get(r["ip"], free.get(net24(r["ip"]), 0)):
                sums[r["ip"]] = sums.get(r["ip"], 0) + r["n"]
        for ip, n in sums.items():
            if n >= lim and ip not in ok and not covers(blk, ip):           # VPN 접속에 성공한 적 있는 주소는 저절로 막지 않음
                d, more = await self._days("FortiGate 목록", ip)
                await self.hub.resp.block([ip], d, f"VPN 자동 차단 — 24시간에 실패 {n}회{more}", "자동")

    async def board(self) -> dict[str, Any]:
        out = []
        for name, v in list(self.hub.win.hosts.items()):
            s = await self.state(name)
            out.append({"host": name, "os": v.get("os") or "windows", **{k: s[k] for k in ("agent", "auto", "cc", "net", "last", "off")}, "n": len(s["items"]), "on": sum(x["st"] == "on" for x in s["items"]), "nets": sum("/" in x["ip"] for x in s["items"]),
                        "leak": sum(x["st"] == "on" and x["after"] > 0 for x in s["items"]), "old": sum(x["st"] == "old" for x in s["items"])})
        return {"hosts": sorted(out, key=lambda x: (x["agent"] == "ok", -x["leak"], x["host"])), "share": SHARE in await self._rules(), "vpn": (await self._rules()).get(VPN, 0),
                "log": await self.store.q("SELECT ts, host, act, ip, by, note FROM win_block_log ORDER BY ts DESC, rowid DESC LIMIT 300")}

    # ---------------------------------------------------------------- 2.78.0 자동 차단
    async def _rules(self) -> dict[str, int]:
        if self.rules is None:
            rows = await self.store.q("SELECT host, n, cc, net FROM win_block_rule")
            self.opt = {r["host"]: (frozenset((r["cc"] or "").split()), bool(r["net"])) for r in rows}
            self.rules = {r["host"]: r["n"] for r in rows}
        return self.rules

    async def set_rule(self, host: str, n: int, by: str, cc: tuple = (), net: bool = False) -> None:
        """n=0 이면 끔. 켜면 지난 24시간 기록부터 적용"""
        await self._rules()
        if n:
            await self.store.x("INSERT INTO win_block_rule(host,n,by,ts) VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET n=excluded.n, by=excluded.by, ts=excluded.ts", (host.lower(), n, by, time.time()))
            await self.store.x("UPDATE win_block_rule SET cc=?, net=? WHERE host=?", (" ".join(sorted(cc)), int(net), host.lower()))
            self.rules[host.lower()] = n
            self.opt[host.lower()] = (frozenset(cc), net)
            await self.sweep()
        else:
            await self.store.x("DELETE FROM win_block_rule WHERE host=?", (host.lower(),))
            self.rules.pop(host.lower(), None)
            self.opt.pop(host.lower(), None)

    def _lim(self, n: int, cc, ip: str) -> int:
        """허용한 나라 밖이면 1번. 나라를 모르면 보통 기준"""
        return 1 if cc and (c := self.hub.geo.country(ip)) and c != "LAN" and c not in cc else n

    async def _days(self, host: str, ip: str) -> tuple[int, str]:
        """저절로 막는 기간 — 처음 30일, 두 번째 90일, 그다음은 기한 없음(0). 사람이 풀었으면 처음부터"""
        rows = await self.store.q("SELECT act, by FROM win_block_log WHERE host=? COLLATE NOCASE AND ip=? ORDER BY ts DESC, rowid DESC LIMIT 20", (host, ip))
        k = 0
        for r in rows:
            if r["act"] == "free":
                break
            k += r["by"] == "자동"
        return [(AUTO_DAYS, ""), (90, " · 두 번째라 90일"), (0, f" · {k + 1}번째라 기한 없이")][min(k, 2)]

    async def _nets(self) -> None:
        """저절로 막힌 이웃 주소가 3개 이상이면 그 /24 째로. 국내(허용한 나라)와 나라를 모르는 주소는 하지 않음 — 통신사 대역에는 본인도 있을 수 있다"""
        for h, (cc, on) in list(self.opt.items()):
            if not on or h not in (self.rules or {}):
                continue
            rows = {r["ip"] for r in await self.store.q("SELECT ip FROM win_block WHERE host=? AND by='자동' AND expires>?", (h, time.time()))}
            g: dict[str, int] = {}
            for ip in rows:
                if k := net24(ip):
                    g[k] = g.get(k, 0) + 1
            for k, c in g.items():
                home = self.hub.geo.country(k.split("/")[0])
                if c < 3 or not home or home == "LAN" or home in (cc or {"KR"}):
                    continue
                if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip=? AND expires>?", (h, k, time.time())) or await self.store.q1("SELECT ip FROM win_block_log WHERE ip=? AND act='free' LIMIT 1", (k,)):
                    continue                                                                          # 이미 막혔거나 사람이 푼 적 있는 대역
                d, why = await self._days(h, k)
                await self.add(h, [k], d, f"자동 차단 — 이웃 주소 {c}개가 막힘{why}", "자동", False)

    async def preview(self, host: str) -> dict[str, Any]:
        """지난 30일 기록에 대 보면 어땠을지 — 읽기만 한다. self: 막힌 뒤에 로그인에 성공한 주소 = 본인이 막혔을 수 있는 경우"""
        now = time.time()
        h1 = int(now // 3600)
        rows = await self.store.q("SELECT ip, hr, n, users FROM win_fail WHERE host=? COLLATE NOCASE AND hr>=? ORDER BY hr LIMIT 300000", (host, h1 - 720))
        log: dict[str, list] = {}
        for r in await self.store.q("SELECT ip, ts, user FROM win_event WHERE host=? COLLATE NOCASE AND kind='login' AND ts>? ORDER BY ts", (host, now - 60 * 86400)):
            log.setdefault(r["ip"], []).append(r)
        by: dict[str, list] = {}
        for r in rows:
            try:
                if not self.hub.local(r["ip"]) and ipaddress.ip_address(r["ip"]).is_global:
                    by.setdefault(r["ip"], []).append(r)
            except ValueError:
                continue
        total, h = sum(r["n"] for v in by.values() for r in v), host.lower()
        home = {"KR"}
        cur = await self._rules()
        out = []
        for cc in ((), home):
            for n in (3, 5, 10, 30):
                hit, saved, me, known = 0, 0, [], 0
                for ip, v in by.items():
                    lim, w, s, at = self._lim(n, cc, ip), deque(), 0, None
                    for r in v:
                        w.append(r)
                        s += r["n"]
                        while w[0]["hr"] <= r["hr"] - 24:
                            s -= w.popleft()["n"]
                        if s >= lim:
                            at = r["hr"]
                            break
                    if at is None:
                        continue
                    oks = log.get(ip, [])
                    if (h, ip) in self.hub.win.trust or any((at - 720) * 3600 < x["ts"] < at * 3600 for x in oks):
                        known += 1
                        continue
                    hit += 1
                    saved += sum(r["n"] for r in v if r["hr"] > at)
                    if x := next((x for x in oks if x["ts"] >= at * 3600), None):
                        me.append({"ip": ip, "user": x["user"], "ts": x["ts"], "at": at * 3600, "cc": self.hub.geo.country(ip), "own": self.hub.owner.label(ip)})
                out.append({"n": n, "cc": sorted(cc), "hit": hit, "saved": saved, "known": known, "self": me[:20], "nself": len(me), "now": cur.get(h) == n and self.opt.get(h, (frozenset(), 0))[0] == frozenset(cc)})
        return {"host": host, "total": total, "ips": len(by), "from": min((v[0]["hr"] for v in by.values()), default=0) * 3600, "rows": out, "geo": bool(self.hub.geo.db)}

    async def trend(self, host: str) -> list[dict]:
        """최근 30일 날짜별 로그인 실패와 그날 막은 주소"""
        now = time.time()
        day = lambda t: time.strftime("%Y-%m-%d", time.localtime(t))   # noqa: E731
        d = {day(now - i * 86400): {"fail": 0, "auto": 0, "man": 0} for i in range(29, -1, -1)}
        for r in await self.store.q("SELECT hr, SUM(n) n FROM win_fail WHERE host=? COLLATE NOCASE AND hr>=? GROUP BY hr", (host, int(now // 3600) - 720)):
            if x := d.get(day(r["hr"] * 3600)):
                x["fail"] += r["n"]
        for r in await self.store.q("SELECT added, by FROM win_block WHERE host=? AND added>?", (host.lower(), now - 30 * 86400)):
            if x := d.get(day(r["added"])):
                x["auto" if r["by"] == "자동" else "man"] += 1
        return [{"day": k, **v} for k, v in d.items()]

    def note(self, host: str, ip: str, n: int) -> None:
        """실시간 실패 1건 — 1시간 안에 기준을 넘으면 다음 점검(몇 초)에 막음"""
        lim = (self.rules or {}).get(host.lower())
        if not lim:
            return
        lim = self._lim(lim, self.opt.get(host.lower(), ((), 0))[0], ip)
        now = time.time()
        q = self.hits.setdefault((host, ip), deque(maxlen=200))
        q.extend([now] * min(n, 200))
        while q and q[0] < now - 3600:
            q.popleft()
        if len(q) >= lim:
            self.auto[(host, ip)] = f"자동 차단 — 1시간에 실패 {len(q)}회" if lim > 1 else "자동 차단 — 허용한 나라 밖에서 실패"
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
            cc = self.opt.get(h, ((), 0))[0]
            free = {r["ip"] for r in await self.store.q("SELECT ip FROM win_block_free WHERE host=? AND ts>?", (h, now - 86400))}
            for r in await self.store.q("SELECT ip, SUM(n) n FROM win_fail WHERE host=? AND hr>=? GROUP BY ip HAVING SUM(n)>=?", (names[h], int(now // 3600) - 23, 1 if cc else lim)):
                if r["n"] < (k := self._lim(lim, cc, r["ip"])):
                    continue
                if covers(free, r["ip"]):                                            # 사람이 푼 주소는 푼 뒤 새로 실패할 때만(실시간 집계) 다시 막음
                    continue
                self.auto.setdefault((names[h], r["ip"]), f"자동 차단 — 24시간에 실패 {r['n']}회" if k > 1 else "자동 차단 — 허용한 나라 밖에서 실패")
        await self._nets()
        await self._sync()
        await self._vpn()

    async def tick(self) -> None:
        await self._rules()
        todo, self.auto = self.auto, {}
        for (host, ip), why in todo.items():
            if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip IN (?,?) AND expires>?", (host.lower(), ip, net24(ip) or ip, time.time())):
                continue
            d, more = await self._days(host, ip)
            await self.add(host, [ip], d, why + more, "자동", False)         # 본인일 수 있는 주소는 confirm 으로 빠져 막지 않음

    async def _after(self, host: str, rows: list[dict]) -> dict[str, tuple]:
        """막은 뒤에도 실패가 들어오는가 — 시간 단위 집계라 막은 시각의 다음 시간부터"""
        out: dict[str, tuple] = {}
        if rows:
            h0 = int(min(r["added"] for r in rows) // 3600)
            add = {r["ip"]: int(r["added"] // 3600) for r in rows}
            for r in await self.store.q("SELECT ip, hr, n FROM win_fail WHERE lower(host)=? AND hr>?", (host.lower(), h0)):
                for k in (r["ip"], net24(r["ip"])):
                    if r["hr"] > add.get(k, 1 << 60):
                        n, last = out.get(k, (0, 0))
                        out[k] = (n + r["n"], max(last, r["hr"] * 3600))
        return out

    async def remove(self, host: str, ips: list[str], by: str = "") -> list[str]:
        out = await self._remove(host, ips)
        more = [h for h in await self._enrolled() if h != host.lower()] if SHARE in await self._rules() else []
        for h in more:
            await self._remove(h, ips)
        await self._log(host, "free", out, by, f"다른 서버 {len(more)}대에서도" if more else "")
        return out

    async def _remove(self, host: str, ips: list[str]) -> list[str]:
        out = []
        for ip in ips:
            if await self.store.q1("SELECT ip FROM win_block WHERE host=? AND ip=?", (host.lower(), ip)):
                await self.store.x("DELETE FROM win_block WHERE host=? AND ip=?", (host.lower(), ip))
                await self.store.x("INSERT INTO win_block_free(host,ip,ts) VALUES(?,?,?) ON CONFLICT(host,ip) DO UPDATE SET ts=excluded.ts", (host.lower(), ip, time.time()))
                for d in (self.hits, self.auto):
                    for k in [k for k in d if k[0].lower() == host.lower() and (k[1] == ip or net24(k[1]) == ip)]:
                        d.pop(k)
                out.append(ip)
        if out:
            self._ring(host)
        return out

    async def _body(self, host: str, ver: int) -> tuple[str, list[dict]]:
        """대역 줄은 2.79.0 이후 프로그램(ver 2)에만 — 이전 것은 그 줄을 조용히 버리므로 보내지 않고 화면에 '프로그램 업데이트 필요'로"""
        rows = await self.store.q("SELECT ip, added, expires, by, note, force FROM win_block WHERE host=? AND expires>? ORDER BY ip", (host.lower(), time.time()))
        t = "".join(f"{r['ip']} {int(r['expires'])} {r['force']}\n" for r in rows if ver >= 2 or "/" not in r["ip"])
        return f"rev {hashlib.sha256(t.encode()).hexdigest()[:12]}\n{t}", rows

    async def pull(self, i: str, q: dict[str, str], peer: str) -> str | None:
        """서버가 가져감. 서명이 틀리면 None"""
        g = await self.store.q1("SELECT * FROM win_block_agent WHERE id=?", (i,))
        n, rev, c, o, k = (q.get(x, "") for x in "nrcok")
        ver = 2 if q.get("v") == "2" else 0
        if not g or not re.fullmatch(r"[0-9a-f]{32}", n) or not hmac.compare_digest(sign(g["key"], f"{n}|{rev}|{c}|{o}|{k}" + ("|2" if ver else "")), q.get("s", "")[:64].encode("ascii", "ignore").decode()):
            return None
        now = time.time()
        v = (rev[:12], int(c) if c.isdigit() and len(c) < 7 else 0, re.sub(r"[^A-Za-z,]", "", o)[:60], re.sub(r"[^0-9a-fA-F:.,/]", "", k)[:1500], peer[:45], ver)
        old = self.seen.get(g["host"])
        if not old or old[1:] != v or now - old[0] > 60:
            self.seen[g["host"]] = (now, *v)
            await self.store.x("UPDATE win_block_agent SET last=?, rev=?, n=?, off=?, skip=?, peer=?, ver=? WHERE id=?", (now, *v, i))
        bell = self.bell.setdefault(g["host"], asyncio.Event())         # 목록을 읽기 전에 걸어 두어 그 사이의 변경을 놓치지 않음
        body, _ = await self._body(g["host"], ver)
        if q.get("w") == "1" and body[4:16] == rev:
            try:
                await asyncio.wait_for(bell.wait(), HOLD)
                body, _ = await self._body(g["host"], ver)
            except asyncio.TimeoutError:
                pass
        return f"AIOPSBLOCK1 {sign(g['key'], n + chr(10) + body)}\n{body}"

    async def state(self, host: str) -> dict[str, Any]:
        """agent: none(설치 전) · wait(설치 명령만 만듦) · dead(멈춤) · off(방화벽 꺼짐) · ok / items 의 st: on(차단됨) · wait(적용 중) · hold(접속 중이라 미룸) · off · old(대역을 모르는 이전 프로그램)"""
        g = await self.store.q1("SELECT * FROM win_block_agent WHERE host=?", (host.lower(),))
        ver = (g["ver"] or 0) if g else 2
        body, rows = await self._body(host, ver)
        now = time.time()
        a = "none" if not g else "wait" if not g["last"] else "dead" if now - g["last"] > DEAD else "off" if g["off"] else "ok"
        skip, same = set((g["skip"] if g else "").split(",")), bool(g) and g["rev"] == body[4:16]
        items = [{**r, "st": "old" if g and g["last"] and ver < 2 and "/" in r["ip"] else "hold" if same and r["ip"] in skip else "on" if same and a == "ok" else "off" if a == "off" else "wait"} for r in rows]
        aft = await self._after(host, rows)
        for x in items:
            x["after"], x["after_last"] = aft.get(x["ip"], (0, 0))
        return {"agent": a, "auto": (await self._rules()).get(host.lower(), 0), "cc": sorted(self.opt.get(host.lower(), ((), 0))[0]), "net": bool(self.opt.get(host.lower(), ((), 0))[1]), "last": g["last"] if g else 0, "off": g["off"] if g else "", "items": sorted(items, key=lambda r: -r["added"])}

    async def prune(self, now: float) -> None:
        await self.store.x("DELETE FROM win_block WHERE expires<?", (now - 30 * 86400,))
        await self.store.x("DELETE FROM win_block_free WHERE ts<?", (now - 2 * 86400,))
        await self.store.x("DELETE FROM win_block_log WHERE ts<?", (now - 180 * 86400,))
