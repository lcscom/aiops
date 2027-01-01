"""2.77.0 FortiGate VPN 접속 — 누가(계정) 어디서(주소·나라·통신사) 지금 붙어 있나, 마지막 접속은 언제인가. 조회만 한다.
  지금 접속   REST /monitor/vpn/ssl(SSL-VPN) · /monitor/vpn/ipsec(원격 접속형 IPsec) — 이 목록이 되면 이것이 기준
  이력        VPN 이벤트 로그(syslog 또는 REST 로그)의 tunnel-up · tunnel-down · tunnel-stats, 시작할 때 장비에 남은 지난 기록
같은 접속이 로그(ssl-web·ssl-tunnel 두 줄)와 목록에 겹쳐 오므로 (장비, 계정, 주소, 2분 안의 시작)이면 한 건으로 합친다."""
from __future__ import annotations

import asyncio
import re
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS fg_vpn(id INTEGER PRIMARY KEY AUTOINCREMENT, dev TEXT, user TEXT, ip TEXT, vip TEXT DEFAULT '', kind TEXT DEFAULT '', grp TEXT DEFAULT '', start REAL, end REAL DEFAULT 0,
  seen REAL DEFAULT 0, bytes REAL DEFAULT 0, reason TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_fg_vpn ON fg_vpn(dev, user, ip, start);
CREATE INDEX IF NOT EXISTS ix_fg_vpn_start ON fg_vpn(start);
CREATE TABLE IF NOT EXISTS fg_vpn_fail(hr INTEGER, dev TEXT, user TEXT, ip TEXT, n INTEGER, last REAL, PRIMARY KEY(hr, dev, user, ip));
"""
MERGE = 120
KEEP_DAYS = 180
LOST = -1             # 끝난 때를 모름


def _n(v: Any) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _when(x: dict, now: float) -> float:
    """목록의 로그인 시각 — 버전마다 이름이 달라 숫자 → 경과 시간 순. 글자로 된 시각은 장비 시간대를 알 수 없어 쓰지 않음"""
    for k in ("last_login_timestamp", "login_timestamp", "start_time"):
        t = _n(x.get(k))
        if 1e9 < t <= now + 300:
            return min(t, now)
    for k in ("duration", "creation_time"):
        d = _n(x.get(k))
        if 0 < d < 400 * 86400:
            return now - d
    return 0.0


def parse_ssl(rows: Any, now: float) -> list[dict]:
    out = []
    for x in rows if isinstance(rows, list) else []:
        if not isinstance(x, dict) or not (x.get("user_name") or x.get("user")):
            continue
        sub = [s for s in x.get("subsessions") or [] if isinstance(s, dict)]
        out.append({"user": str(x.get("user_name") or x.get("user"))[:120], "ip": str(x.get("remote_host") or x.get("remote_ip") or "")[:45], "vip": next((str(s["aip"]) for s in sub if s.get("aip") not in (None, "", "0.0.0.0")), "")[:45],
                    "kind": "SSL-VPN" + ("" if any("tunnel" in str(s.get("mode") or s.get("type") or "").lower() for s in sub) or not sub else " 웹"), "grp": str(x.get("user_group") or x.get("group") or "")[:80],
                    "start": _when(x, now), "bytes": sum(_n(s.get("in_bytes")) + _n(s.get("out_bytes")) for s in sub), "mfa": x["two_factor_auth"] if isinstance(x.get("two_factor_auth"), bool) else None})
    return out


def parse_ipsec(rows: Any, now: float) -> list[dict]:
    """원격 접속형(사용자가 있는) IPsec 만 — 지점 간 터널은 장비 화면에 이미 있음"""
    out = []
    for x in rows if isinstance(rows, list) else []:
        if not isinstance(x, dict):
            continue
        u = next((str(x[k]) for k in ("username", "xauth_user", "xauthuser", "user", "eap_user") if x.get(k)), "")
        if not u or u == "N/A":
            continue
        dst = next((str(s.get("subnet") or "").split("/")[0] for p in x.get("proxyid") or [] if isinstance(p, dict) for s in p.get("proxy_dst") or [] if isinstance(s, dict)), "")
        out.append({"user": u[:120], "ip": str(x.get("rgwy") or "")[:45], "vip": dst[:45] if dst != "0.0.0.0" else "", "kind": "IPsec", "grp": str(x.get("parent") or "")[:80], "start": _when(x, now), "bytes": _n(x.get("incoming_bytes")) + _n(x.get("outgoing_bytes")), "mfa": None})
    return out


class FgVpn:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.win.store
        self.store.schema(SCHEMA)
        self.q: list[tuple] = []
        self.fails: dict[tuple, list] = {}
        self.mfa: dict[tuple, bool] = {}
        self.src: dict[str, dict] = {}                    # 장비 → {api: 목록을 읽을 수 있나, why, ts}
        self.lock = asyncio.Lock()

    # ---------------------------------------------------------------- 로그
    def feed(self, a: dict, dev: str, ts: float, failed: bool = False) -> None:
        """VPN 이벤트 로그 1건(attrs 의 fg_*)"""
        u = a.get("fg_user") or a.get("fg_xauthuser") or a.get("fg_eapuser") or ""
        ip = a.get("fg_remip") or a.get("fg_srcip") or ""
        act = (a.get("fg_action") or "").lower()
        if failed:
            k = (int(ts // 3600), dev, u[:120], ip[:45])
            f = self.fails.setdefault(k, [0, 0.0])
            f[0] += 1
            f[1] = max(f[1], ts)
            return
        if not u or u == "N/A" or act not in ("tunnel-up", "tunnel-down", "tunnel-stats") or len(self.q) > 20000:
            return
        tt = (a.get("fg_tunneltype") or "").lower()
        vip = a.get("fg_tunnelip") or a.get("fg_assignip") or ""
        self.q.append((act[7:], ts, {"dev": dev, "user": u[:120], "ip": ip[:45], "vip": "" if vip in ("N/A", "0.0.0.0", "(null)") else vip[:45], "kind": "SSL-VPN" if tt.startswith("ssl") else "IPsec", "grp": (a.get("fg_group") or a.get("fg_vpntunnel") or "")[:80],
                                     "dur": _n(a.get("fg_duration")), "bytes": _n(a.get("fg_sentbyte")) + _n(a.get("fg_rcvdbyte")), "reason": (a.get("fg_reason") or "")[:120]}))

    async def _find(self, s: dict, start: float) -> dict | None:
        return await self.store.q1("SELECT * FROM fg_vpn WHERE dev=? AND user=? AND ip=? AND start BETWEEN ? AND ? ORDER BY ABS(start-?) LIMIT 1", (s["dev"], s["user"], s["ip"], start - MERGE, start + MERGE, start))

    async def _add(self, s: dict, start: float, end: float, seen: float) -> None:
        await self.store.x("INSERT INTO fg_vpn(dev,user,ip,vip,kind,grp,start,end,seen,bytes,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (s["dev"], s["user"], s["ip"], s["vip"], s["kind"], s["grp"], start, end, seen, s["bytes"], s.get("reason", "") if end else ""))

    async def _fill(self, r: dict, s: dict, seen: float) -> None:
        await self.store.x("UPDATE fg_vpn SET vip=CASE WHEN ?<>'' THEN ? ELSE vip END, grp=CASE WHEN grp='' THEN ? ELSE grp END, bytes=MAX(bytes,?), seen=MAX(seen,?) WHERE id=?", (s["vip"], s["vip"], s["grp"], s["bytes"], seen, r["id"]))

    async def _one(self, act: str, ts: float, s: dict) -> None:
        if act == "up":
            r = await self._find(s, ts)
            await (self._fill(r, s, ts) if r else self._add(s, ts, 0, ts))
            return
        live = await self.store.q1("SELECT * FROM fg_vpn WHERE dev=? AND user=? AND ip=? AND end<=0 AND start<=? ORDER BY start DESC LIMIT 1", (s["dev"], s["user"], s["ip"], ts + 5))
        if act == "stats":
            if live:
                await self._fill(live, s, ts)
            elif s["dur"] and not await self._find(s, ts - s["dur"]):
                await self._add(s, ts - s["dur"], 0, ts)
            return
        if live:
            await self._fill(live, s, ts)
            await self.store.x("UPDATE fg_vpn SET end=?, reason=? WHERE id=?", (ts, s["reason"], live["id"]))
        elif r := await self.store.q1("SELECT * FROM fg_vpn WHERE dev=? AND user=? AND ip=? AND ABS(end-?)<? LIMIT 1", (s["dev"], s["user"], s["ip"], ts, MERGE)):
            await self._fill(r, s, ts)                     # 같은 끊김의 둘째 줄(ssl-web / ssl-tunnel)
        elif s["dur"]:
            await self._add(s, ts - s["dur"], ts, ts)

    # ---------------------------------------------------------------- 지금 접속 목록
    async def sync(self, dev: str, rows: list[dict], now: float, kinds: list[str] | None = None) -> None:
        """kinds — 목록을 읽은 방식(SSL·IPs). 읽지 못한 방식의 접속은 로그로만 판단하므로 닫지 않음"""
        keep = set()
        for s in rows:
            s = {**s, "dev": dev}
            if s["mfa"] is not None:
                self.mfa[(dev, s["user"])] = s["mfa"]
            r = (await self._find(s, s["start"]) if s["start"] else None) or await self.store.q1("SELECT * FROM fg_vpn WHERE dev=? AND user=? AND ip=? AND end<=0 ORDER BY start DESC LIMIT 1", (dev, s["user"], s["ip"]))
            if r and (not s["start"] or abs(r["start"] - s["start"]) < MERGE):
                await self._fill(r, s, now)
                if r["end"]:
                    await self.store.x("UPDATE fg_vpn SET end=0, reason='' WHERE id=?", (r["id"],))
                keep.add(r["id"])
            else:
                await self._add(s, s["start"] or now, 0, now)
                keep.add((await self.store.q1("SELECT MAX(id) i FROM fg_vpn"))["i"])
        for r in await self.store.q("SELECT id, seen, kind FROM fg_vpn WHERE dev=? AND end=0", (dev,)):
            if kinds is not None and r["kind"][:3] not in kinds:
                continue
            if r["id"] not in keep and now - r["seen"] > 90:       # 방금 로그로 들어온 접속은 목록에 늦게 나올 수 있음
                await self.store.x("UPDATE fg_vpn SET end=?, reason=? WHERE id=?", (now if now - r["seen"] < 600 else LOST, "목록에서 사라짐", r["id"]))

    def _conns(self) -> list:
        return [c for c in getattr(self.hub.e, "connectors", []) if getattr(c, "type", "") == "fortigate" and getattr(c, "enabled", True) and getattr(c, "status", None)]

    async def tick(self, now: float) -> None:
        async with self.lock:
            from .fortigate import from_fields
            for c in self._conns():
                hist, c.vpn_hist = getattr(c, "vpn_hist", None) or [], []
                dev = c.status.get("hostname") or c.name
                for d in hist:
                    ev = from_fields({"type": "event", "subtype": "vpn", **d}, c.name, "")
                    self.feed(ev.attrs, dev, ev.ts)
            q, self.q = sorted(self.q, key=lambda r: r[1]), []
            for act, ts, s in q:
                await self._one(act, ts, s)
            fails, self.fails = self.fails, {}
            await self.store.xm("INSERT INTO fg_vpn_fail(hr,dev,user,ip,n,last) VALUES(?,?,?,?,?,?) ON CONFLICT(hr,dev,user,ip) DO UPDATE SET n=n+excluded.n, last=MAX(last,excluded.last)", [(*k, *v) for k, v in fails.items()])
            for c in self._conns():
                dev, v = c.status.get("hostname") or c.name, c.fw.get("vpn_now") or {}
                if v.get("ts") and v["ts"] != (self.src.get(dev) or {}).get("ts"):
                    self.src[dev] = {k: v.get(k) for k in ("ok", "why", "ts")}
                    if v["ok"]:
                        await self.sync(dev, v["rows"], v["ts"], v.get("kinds"))
            live = {(c.status.get("hostname") or c.name, k) for c in self._conns() for k in (c.fw.get("vpn_now") or {}).get("kinds") or []}
            for r in await self.store.q("SELECT id, dev, kind FROM fg_vpn WHERE end=0 AND seen<?", (now - 86400,)):
                if (r["dev"], r["kind"][:3]) not in live:                   # 로그만 오는 장비에서 하루 넘게 소식이 없으면 접속 중이라고 하지 않음
                    await self.store.x("UPDATE fg_vpn SET end=? WHERE id=?", (LOST, r["id"]))

    async def prune(self, now: float) -> None:
        await self.store.x("DELETE FROM fg_vpn WHERE end<>0 AND start<?", (now - KEEP_DAYS * 86400,))
        await self.store.x("DELETE FROM fg_vpn_fail WHERE hr<?", (int(now // 3600) - 35 * 24,))

    # ---------------------------------------------------------------- 화면
    def _tag(self, ip: str) -> dict[str, str]:
        ok = bool(re.match(r"[0-9a-fA-F:.]+$", ip or ""))
        return {"cc": self.hub.geo.country(ip) if ok else "", "own": self.hub.owner.label(ip) if ok else ""}

    async def view(self) -> dict[str, Any]:
        now = time.time()
        await self.tick(now)
        rows = await self.store.q("SELECT * FROM fg_vpn WHERE start>? OR end=0 ORDER BY start DESC LIMIT 5000", (now - KEEP_DAYS * 86400,))
        users: dict[tuple, dict] = {}
        for r in rows:
            r.update(self._tag(r["ip"]), open=r["end"] == 0, mfa=self.mfa.get((r["dev"], r["user"])))
            u = users.setdefault((r["dev"], r["user"].lower()), {"dev": r["dev"], "user": r["user"], "n": 0, "now": 0, "last": r["start"], "end": r["end"], "ip": r["ip"], "cc": r["cc"], "own": r["own"], "kind": r["kind"], "grp": r["grp"], "ips": set(), "ccs": set(), "fail": 0, "fail_last": 0, "mfa": r["mfa"]})
            u["n"] += 1
            u["now"] += r["open"]
            u["ips"].add(r["ip"])
            if r["cc"] and r["cc"] != "LAN":
                u["ccs"].add(r["cc"])
        fl = await self.store.q("SELECT dev, user, ip, SUM(n) n, MAX(last) last FROM fg_vpn_fail WHERE hr>? GROUP BY dev, user, ip ORDER BY n DESC LIMIT 3000", (int(now // 3600) - 7 * 24,))
        by: dict[str, dict] = {}
        okip = {r["ip"] for r in rows}
        for f in fl:
            if u := users.get((f["dev"], f["user"].lower())):
                u["fail"] += f["n"]
                u["fail_last"] = max(u["fail_last"], f["last"])
            x = by.setdefault(f["ip"], {"ip": f["ip"], "n": 0, "last": 0, "users": [], "ok": f["ip"] in okip, **self._tag(f["ip"])})
            x["n"] += f["n"]
            x["last"] = max(x["last"], f["last"])
            if f["user"] and len(x["users"]) < 12:
                x["users"].append(f["user"])
        devs = [{"name": c.status.get("hostname") or c.name, **{k: (c.fw.get("vpn_now") or {}).get(k) for k in ("ok", "why", "ts")}} for c in self._conns()]
        return {"devs": devs, "now": [r for r in rows if r["open"]], "recent": [r for r in rows if not r["open"]][:300], "users": [{**u, "ips": len(u["ips"]), "ccs": sorted(u["ccs"])[:8]} for u in sorted(users.values(), key=lambda u: (-u["now"], -u["last"]))][:500],
                "fails": sorted(by.values(), key=lambda x: -x["n"])[:100], "days": KEEP_DAYS, "ts": now}
