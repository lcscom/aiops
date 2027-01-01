"""2.75.0 서버 여러 대를 함께 봐야 보이는 것 — winsec 이 해석한 로그인 성공·실패를 받아 판정한다.
  내부 확산   내부 주소 하나가 1시간 안에 서버 3대 이상에서 로그인 실패 → 이미 뚫린 장비가 옮겨 다니는 모양
  느린 시도   한 주소가 6시간 안에 계정 8개 이상을 드문드문 시도(5분 10회 규칙에 안 걸림) · 실제 계정 하나를 24시간 안에 주소 10곳 이상이 나눠 시도
  나라        그 서버에서 처음 보는 나라의 로그인 · 같은 계정이 2시간 안에 다른 나라에서 로그인
  로그 끊김   외부 로그인 뒤 30분 안에 에이전트가 조용해짐
최근 것만 보며(10분 넘게 지난 로그는 제외) 재시작하면 처음부터 센다."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from .models import LogEvent
from .winblock import covers

LAT_HOSTS, LAT_SEC = 3, 3600
SPRAY_USERS, SPRAY_SEC = 8, 6 * 3600
ACC_IPS, ACC_SEC = 10, 86400
TRAVEL_SEC = 2 * 3600
SCHEMA = """
CREATE TABLE IF NOT EXISTS win_change(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, ts REAL, what TEXT, old TEXT, new TEXT, sev TEXT);
CREATE INDEX IF NOT EXISTS ix_win_change ON win_change(host, ts);
"""
SHARED = {"root", "administrator", "admin", "user", "ubuntu", "ec2-user", "rocky", "debian", "vmware", "oracle", "guest"}      # 서버마다 다른 사람이 쓰는 이름
nm = lambda u: (u or "").split("\\")[-1].lower()   # noqa: E731


class SecWatch:
    def __init__(self, win):
        self.win, self.hub, self.store = win, win.hub, win.store
        self.store.schema(SCHEMA)
        self.src: dict[str, dict[str, Any]] = {}          # 주소 → {hosts:{서버:마지막}, users:{계정:마지막}, n}
        self.acc: dict[tuple, dict[str, float]] = {}      # (서버, 계정) → {주소: 마지막}
        self.real: dict[str, set] = {}                    # 서버 → 로그인에 성공한 적 있는 계정
        self.cc: dict[str, set] = {}                      # 서버 → 로그인한 적 있는 나라
        self.last: dict[str, tuple] = {}                  # 계정 → (시각, 나라, 주소, 서버)
        self.changes: list[tuple] = []

    async def load(self) -> None:
        for r in await self.store.q("SELECT DISTINCT host, user, ip FROM win_event WHERE kind='login' AND ts>?", (time.time() - 35 * 86400,)):
            self.real.setdefault(r["host"], set()).add(nm(r["user"]))
            if r["ip"] and not self.hub.local(r["ip"]) and (c := self.hub.geo.country(r["ip"])):
                self.cc.setdefault(r["host"], set()).add(c)

    def _name(self, ip: str) -> str:
        v = (self.hub.hist.vm_index().get(ip) or {}).get("vm", "")
        return f"{ip}({v})" if v else ip

    # ---------------------------------------------------------------- 실패
    def fail(self, ev: LogEvent, ip: str, user: str, ext: bool, n: int) -> None:
        now, u = time.time(), nm(user)[:80]
        s = self.src.setdefault(ip, {"hosts": {}, "users": {}, "n": 0})
        s["n"] += n
        s["hosts"][ev.host] = now
        if u and (u in s["users"] or len(s["users"]) < 200):
            s["users"][u] = now
        if len(self.src) > 20000:
            self.src.pop(next(iter(self.src)))
        a = self.win._alert
        if not ext:
            hs = [h for h, t in s["hosts"].items() if t >= now - LAT_SEC]
            if len(hs) >= LAT_HOSTS:
                a(ev, "error", "lateral-movement", f"lat|{ip}|{len(hs) // 5}", f"내부 확산 의심: {self._name(ip)} 에서 1시간 동안 서버 {len(hs)}대에 로그인 실패({', '.join(sorted(hs)[:5])}). 이 장비가 뚫렸는지, 잘못 설정된 점검 프로그램인지 확인하세요", 3600, srcip=ip, count=len(hs))
            return
        us = [x for x, t in s["users"].items() if t >= now - SPRAY_SEC]
        busy = any(k.startswith("win-bf|") and k.split("|")[2] == ip and now - t < SPRAY_SEC for k, t in self.win.flags.items()) if len(us) >= SPRAY_USERS else True
        if not busy:
            a(ev, "warning", "password-spray", f"spray|{ev.host}", f"{ev.host}: 느린 로그인 시도: {self.win._who(ip)} 가 6시간 동안 계정 {len(us)}개를 드문드문 시도({', '.join(sorted(us)[:6])}). 횟수가 적어 자동 차단에 걸리지 않을 수 있습니다", 86400, srcip=ip, count=len(us))
        if u and u in self.real.get(ev.host, ()):
            k = (ev.host, u)
            m = self.acc.setdefault(k, {})
            m[ip] = now
            live = [i for i, t in m.items() if t >= now - ACC_SEC]
            if len(live) >= ACC_IPS:
                a(ev, "warning", "password-spray", f"acc|{ev.host}|{u}", f"{ev.host}: 실제 계정 {user} 을(를) 하루 동안 주소 {len(live)}곳이 나눠 시도. 계정 이름이 알려졌습니다. 비밀번호를 바꾸고 원격 접속 주소를 제한하세요", 86400, user=user, count=len(live))
            if len(m) > 5000:
                self.acc[k] = {i: t for i, t in m.items() if t >= now - ACC_SEC}

    # ---------------------------------------------------------------- 성공
    def login(self, ev: LogEvent, ip: str, user: str, ext: bool, trusted: bool, old: bool) -> str:
        """→ 표에 덧붙일 말('' 이면 특이 사항 없음)"""
        u, note, a = nm(user), "", self.win._alert
        self.real.setdefault(ev.host, set()).add(u)
        if not ext:
            s = self.src.get(ip)
            if ip and s and not old and len([1 for h, t in s["hosts"].items() if t >= time.time() - LAT_SEC]) >= LAT_HOSTS:
                a(ev, "critical", "lateral-movement", f"latok|{ip}|{ev.host}", f"내부 확산: {self._name(ip)} 가 여러 서버에서 실패한 뒤 {ev.host} 에 {user} 로 로그인 성공. 두 장비를 격리하고 확인하세요", 3600, srcip=ip, user=user)
                return "여러 서버 실패 뒤 성공"
            return ""
        c = self.hub.geo.country(ip)
        if not c or c == "LAN":
            return ""
        seen, who = self.cc.setdefault(ev.host, set()), f"{ev.host}|{u}" if u in SHARED else u
        prev = self.last.get(who)
        if seen and c not in seen:
            note = f"처음 보는 나라({c})"
            if not old and not trusted:
                a(ev, "error", "external-login", f"cc|{ev.host}|{c}", f"{ev.host}: 처음 보는 나라에서 로그인 — {self.win._who(ip)} 계정 {user}. 지금까지는 {', '.join(sorted(seen)[:5])} 에서만 로그인했습니다. VPN 을 쓴 본인이 아니면 즉시 차단하세요", 86400, srcip=ip, user=user)
        seen.add(c)
        if prev and prev[1] != c and 0 <= ev.ts - prev[0] <= TRAVEL_SEC and prev[2] != ip:
            m = max(1, round((ev.ts - prev[0]) / 60))
            note = (note + " · " if note else "") + f"{m}분 전 {prev[1]} 에서 로그인"
            if not old and not trusted:
                a(ev, "error", "external-login", f"travel|{u}|{prev[1]}|{c}", f"계정 {user} 이(가) {m}분 사이에 다른 나라에서 로그인 — {prev[1]} {prev[2]}({prev[3]}) → {c} {ip}({ev.host}). VPN 을 켜고 끈 것이 아니면 비밀번호가 새어 나간 것입니다", 6 * 3600, srcip=ip, user=user)
        if not prev or ev.ts >= prev[0]:
            self.last[who] = (ev.ts, c, ip, ev.host)
        return note

    # ---------------------------------------------------------------- 1분마다
    def tick(self, now: float) -> None:
        reg = getattr(self.win.e, "agents", None)
        for g in reg.list() if reg is not None else []:
            if g["state"] in ("ok", "retired", "unknown"):
                continue
            h = next((v for k, v in self.win.hosts.items() if k.lower() == g["host"].lower()), None)
            seen = max(g.get("last_seen") or 0, g.get("last_heartbeat") or 0)
            if h and h["ext_login"] and seen and 0 <= seen - h["ext_login"] < 1800 and 300 <= now - seen < 86400:
                ev = LogEvent(source=g.get("kind") if g.get("kind") in ("vm", "baremetal") else "vm", connector="winsec", host=g["host"], message="")
                self.win._alert(ev, "error", "log-silence", f"silence|{g['host']}|{int(h['ext_login'])}", f"{g['host']}: 외부 로그인 {max(1, round((seen - h['ext_login']) / 60))}분 뒤 로그가 끊김. 침입자가 기록을 끈 것일 수 있습니다. 직접 서버를 끄거나 재시작한 것이면 정상입니다", 86400)

    def prune(self, now: float) -> None:
        for s in self.src.values():
            s["hosts"] = {h: t for h, t in s["hosts"].items() if t >= now - 86400}
            s["users"] = {h: t for h, t in s["users"].items() if t >= now - 86400}
        self.src = {k: s for k, s in self.src.items() if s["hosts"]}
        self.acc = {k: m2 for k, m in self.acc.items() if (m2 := {i: t for i, t in m.items() if t >= now - ACC_SEC})}

    # ---------------------------------------------------------------- 설정 변경 이력
    def changed(self, host: str, ts: float, a: dict, b: dict) -> None:
        self.changes += [(host, ts, w[:120], o[:400], n[:400], s) for w, o, n, s in diff(a, b)][:60]

    async def flush(self) -> None:
        ch, self.changes = self.changes, []
        await self.store.xm("INSERT INTO win_change(host,ts,what,old,new,sev) VALUES(?,?,?,?,?,?)", ch)

    async def history(self, host: str, days: int = 90) -> list[dict]:
        await self.flush()
        return await self.store.q("SELECT ts, what, old, new, sev FROM win_change WHERE host=? AND ts>? ORDER BY ts DESC, id LIMIT 300", (host.lower(), time.time() - days * 86400))

    # ---------------------------------------------------------------- 화면
    async def fleet(self) -> dict[str, Any]:
        """모든 서버를 한 표로 + 여러 서버를 노리는 주소(7일)"""
        o = await self.win.overview()
        out = []
        for h in o["hosts"]:
            t = self.win.posture.get(h["host"].lower())
            p = t[1] if t else None
            x = {k: h.get(k) for k in ("host", "ip", "os", "fail24", "ips24", "ok24", "crit24", "last_login", "last", "posture_ts")}
            x["agent"] = (h.get("agent") or {}).get("state", "")
            x["bad"], x["warn"] = (sum(r["level"] == v for r in h["risks"]) for v in ("bad", "warn"))
            x["top"] = next((r["title"] for r in h["risks"] if r["level"] != "info"), "")
            x.update(summary(p) if p else {"fw": None, "auth": None, "ports": None, "block": None, "patch": "", "admins": None})
            out.append(x)
        out.sort(key=lambda x: (-(x["crit24"] or 0), -x["bad"], -x["warn"], -(x["fail24"] or 0), x["host"]))
        rows = await self.store.q("SELECT ip, COUNT(DISTINCT host) hosts, SUM(n) n, MAX(hr)*3600 last, GROUP_CONCAT(DISTINCT host) hl FROM win_fail WHERE hr>=? GROUP BY ip HAVING COUNT(DISTINCT host)>=2 ORDER BY hosts DESC, n DESC LIMIT 60", (int(time.time() // 3600) - 167,))
        srv: dict[str, set] = {}
        for r in await self.store.q("SELECT host, ip FROM win_block WHERE expires>?", (time.time(),)):
            srv.setdefault(r["host"], set()).add(r["ip"])
        blk = {r["ip"] for r in await self.store.q("SELECT ip FROM threat_block WHERE expires=0 OR expires>?", (time.time(),))}
        ok = {r["ip"] for r in await self.store.q("SELECT DISTINCT ip FROM win_event WHERE kind='login' AND ts>?", (time.time() - 7 * 86400,))}
        many = []
        for r in rows:
            if not re.match(r"[0-9a-fA-F:.]+$", r["ip"] or ""):
                continue
            ext = not self.hub.local(r["ip"])
            many.append({"ip": r["ip"], "hosts": r["hosts"], "list": sorted(r["hl"].split(","))[:12], "n": r["n"], "last": r["last"], "ext": ext, "cc": self.hub.geo.country(r["ip"]), "own": self.hub.owner.label(r["ip"]) if ext else "",
                         "name": "" if ext else (self.hub.hist.vm_index().get(r["ip"]) or {}).get("vm", ""), "blocked": covers(blk, r["ip"]), "srv": sum(covers(v, r["ip"]) for v in srv.values()), "ok": r["ip"] in ok})
        return {"hosts": out, "many": many, "now": time.time()}

    async def account(self, user: str, hours: int = 840) -> dict[str, Any]:
        """계정 이름 하나가 모든 서버에서 — 성공·실패·주소·권한"""
        await self.win.flush()
        u, now, d = nm(user), time.time(), {}
        host = lambda h: d.setdefault(h, {"host": h, "os": (self.win.hosts.get(h) or {}).get("os", ""), "ok": 0, "last": None, "from": {}, "fail_hours": 0, "fail_ips": 0, "exists": None, "admin": False, "pwage": None, "keys": 0})   # noqa: E731
        for r in await self.store.q("SELECT host, ip, user, COUNT(*) n, MAX(ts) last FROM win_event WHERE kind='login' AND ts>? AND (lower(user)=? OR lower(user) LIKE ? ESCAPE '!') GROUP BY host, ip, user", (now - hours * 3600, u, "%\\" + re.sub(r"([%_!])", r"!\1", u))):
            if nm(r["user"]) != u:
                continue
            x = host(r["host"])
            x["ok"] += r["n"]
            x["last"] = max(x["last"] or 0, r["last"])
            y = x["from"].setdefault(r["ip"] or "", {"ip": r["ip"], "n": 0, "last": 0, "cc": self.hub.geo.country(r["ip"]) if r["ip"] else "", "mine": (r["host"].lower(), r["ip"]) in self.win.trust})
            y["n"] += r["n"]
            y["last"] = max(y["last"], r["last"])
        ips: dict[str, set] = {}
        for r in await self.store.q("SELECT host, ip, users FROM win_fail WHERE hr>=? AND instr(lower(users), ?)>0 LIMIT 50000", (int(now // 3600) - hours, u)):
            if u in {nm(z) for z in (r["users"] or "").split(",")}:
                host(r["host"])["fail_hours"] += 1
                ips.setdefault(r["host"], set()).add(r["ip"])
        for h, s in ips.items():
            d[h]["fail_ips"] = len(s)
        for h, (_, p) in self.win.posture.items():
            m = next((x for x in p["users"] if nm(x["name"]) == u), None)
            keys = sum(nm(k["user"]) == u for k in p.get("keys", []))
            name = next((k for k in self.win.hosts if k.lower() == h), h)
            if m or keys:
                x = host(name)
                x["exists"], x["keys"], x["admin"] = True, keys, bool(m and m["admin"])
                x["pwage"] = m.get("pwage") if m else None
                if m and m.get("pw"):
                    try:
                        x["pwage"] = int((now - time.mktime(time.strptime(m["pw"], "%Y-%m-%d"))) // 86400)
                    except ValueError:
                        pass
            elif name in d:
                d[name]["exists"] = d[name]["ok"] > 0
        out = sorted(d.values(), key=lambda x: (-x["ok"], -x["fail_ips"]))
        for x in out:
            x["from"] = sorted(x["from"].values(), key=lambda y: -y["last"])[:12]
        return {"user": user.split("\\")[-1], "hosts": out, "ips": len(set().union(*ips.values())) if ips else 0}


def summary(p: dict) -> dict[str, Any]:
    """비교표 한 줄 — Windows·Linux 를 같은 칸으로"""
    if p.get("linux"):
        from . import linuxposture as LP
        s, v = p["ssh"], LP.view(p)
        pw = "yes" in (s.get("passwordauthentication"), s.get("kbdinteractiveauthentication"))
        return {"fw": None if not p["fw"] else p["fw"] != "none", "auth": {"ok": not pw, "text": "꺼짐" if not p["sshon"] else "키만" if not pw else "비밀번호"} if s else None, "ports": [x["port"] for x in v["open"]],
                "block": p["f2b"] == "on", "patch": "" if p["sec"] is None else "모두 설치" if not p["sec"] else f"{p['sec']}개 남음", "patch_ok": p["sec"] == 0, "admins": len(p["admins"])}
    r = p["rdp"]
    used = {x["profile"] for x in p["nics"]} & set(p["fw"])
    age = None
    try:
        age = int((time.time() - time.mktime(time.strptime(p["patch"], "%Y-%m-%d"))) // 86400)
    except ValueError:
        pass
    return {"fw": all(p["fw"][k] for k in used) if used else None, "auth": {"ok": not r["on"] or r["nla"], "text": "꺼짐" if not r["on"] else "NLA" if r["nla"] else "NLA 꺼짐"} if r else None,
            "ports": [x["port"] for x in p["reach"]] if any(x["pub"] for x in p["nics"]) else None, "block": p["autoblock"] == "on", "patch": "" if age is None else f"{age}일 전", "patch_ok": age is not None and age <= 60, "admins": len(p["admins"])}


LABEL = {"rdp.on": "원격 데스크톱", "rdp.port": "원격 데스크톱 포트", "rdp.nla": "NLA", "av.rt": "실시간 백신", "smb1": "SMB1", "audit": "로그인 실패 기록", "autoblock": "자동 차단", "patch": "마지막 업데이트", "fw": "서버 방화벽", "sshon": "SSH",
         "ssh.passwordauthentication": "SSH 비밀번호 로그인", "ssh.kbdinteractiveauthentication": "SSH 대화형 로그인", "ssh.permitrootlogin": "SSH root 로그인", "ssh.permitemptypasswords": "SSH 빈 비밀번호", "ssh.port": "SSH 포트", "ssh.allow": "SSH 허용 계정",
         "f2b": "fail2ban", "kernel": "커널", "preload": "ld.so.preload", "os.build": "OS 빌드"}
LISTS = {"admins": "관리자", "tasks": "예약 작업", "cron": "예약 작업", "uid0": "UID 0 계정", "nopw": "빈 비밀번호 계정", "nopasswd": "비밀번호 없는 sudo", "ips": "IP 주소"}
WORSE = {("fw", "none"), ("rdp.nla", "꺼짐"), ("av.rt", "꺼짐"), ("smb1", "켜짐"), ("ssh.passwordauthentication", "yes"), ("ssh.permitrootlogin", "yes"), ("ssh.permitemptypasswords", "yes"), ("audit", "꺼짐"), ("autoblock", "off"), ("autoblock", "none"), ("f2b", "off")}


def _flat(p: dict) -> dict[str, str]:
    t = lambda v: "켜짐" if v is True else "꺼짐" if v is False else "" if v is None else str(v)   # noqa: E731
    out = {}
    for k in LABEL:
        a, _, b = k.partition(".")
        v = p.get(a)
        if isinstance(v, dict):
            v = v.get(b) if b else None
        elif b:
            v = None
        out[k] = t(v)
    if isinstance(p.get("fw"), dict):
        for k, v in p["fw"].items():
            out[f"fw:{k}"] = t(v)
    return out


def diff(a: dict, b: dict) -> list[tuple[str, str, str, str]]:
    """두 점검 사이에 달라진 것 전부(좋아진 것 포함) → (항목, 이전, 이후, 등급 bad·good·'' )"""
    out, x, y = [], _flat(a), _flat(b)
    err = set(a.get("err") or ()) | set(b.get("err") or ())
    for k in y:
        if x.get(k, "") != y[k] and (x.get(k) or k in ("preload", "f2b")):
            if not y[k] and k not in ("preload", "f2b", "ssh.allow"):       # 이번에 못 읽은 것은 변경이 아님
                continue
            worse, better = (k, y[k]) in WORSE or k.startswith("fw:") and y[k] == "꺼짐" or k == "preload" and bool(y[k]), (k, x.get(k)) in WORSE or k.startswith("fw:") and y[k] == "켜짐"
            out.append((LABEL.get(k) or f"방화벽({k[3:]})", x.get(k, "") or "없음", y[k] or "없음", "bad" if worse else "good" if better else ""))
    sets = [(k, v, set(a.get(k) or []), set(b.get(k) or [])) for k, v in LISTS.items()]
    sets.append(("users", "계정", {u["name"] for u in a["users"]}, {u["name"] for u in b["users"]}))
    if a.get("linux"):
        from . import linuxposture as LP
        sets.append(("keys", "SSH 로그인 키", {f"{k['user']} {k['fp']}" for k in a["keys"]}, {f"{k['user']} {k['fp']}" for k in b["keys"]}))
        sets.append(("listen", "열린 포트", *({f"{z['port']}{' ' + z['app'] if z['app'] else ''}" for z in LP._open(q) if z["port"] < 32768} for q in (a, b))))
    else:
        sets.append(("reach", "인터넷에서 닿는 포트", *({f"{z['port']}{' ' + z['app'] if z['app'] else ''}" for z in q["reach"]} for q in (a, b))))
        sets.append(("excl", "백신 제외", *(set((q.get("av") or {}).get("excl") or []) for q in (a, b))))
    for k, label, p, q in sets:
        if k in err or k in ("admins", "users") and (not p or not q) or p == q:
            continue
        add, gone = sorted(q - p), sorted(p - q)
        sens = k in ("admins", "keys", "uid0", "nopw", "nopasswd", "listen", "reach", "excl")
        if add:
            out.append((f"{label} 추가", "", ", ".join(add[:10]), "bad" if sens else ""))
        if gone:
            out.append((f"{label} 제거", ", ".join(gone[:10]), "", "good" if sens and k not in ("admins",) else ""))
    return out
