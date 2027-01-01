"""2.71.0 보안 '지금 할 일' — Windows 노출 점검·침입 판정, FortiGate 설정, 침해 의심, 수집 공백을 급한 순서로 한 목록에.
새로 판정하지 않고 각 기능의 결과를 모으기만 한다. 미룬 항목은 기한이 지나거나 등급이 올라가면 다시 나온다."""
from __future__ import annotations

import time
from typing import Any

SCHEMA = "CREATE TABLE IF NOT EXISTS sec_mute(key TEXT PRIMARY KEY, level TEXT, until REAL, by TEXT, ts REAL) WITHOUT ROWID;"
ORDER = {"crit": 0, "bad": 1, "warn": 2, "info": 3}


class SecTodo:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.e.store
        self.store.schema(SCHEMA)

    async def items(self) -> list[dict[str, Any]]:
        hub, out, now = self.hub, [], time.time()
        add = lambda key, lv, where, title, why, go, cmd="", name="": out.append({"key": key, "level": lv, "where": where, "title": title, "why": why, "go": go, "cmd": cmd, "name": name})   # noqa: E731
        for c in await hub.resp.cases("open", 20):
            add(f"case:{c['id']}", "crit", c.get("vm") or c["peer"], "공격받은 장비가 밖으로 통신함", f"{c['in_ip']} 의 공격 뒤 {c['out_ip']} 로 나가는 통신이 탐지됐습니다{' (방화벽이 차단함)' if c.get('out_blocked') else ''}", "case")
        o, nolx = await hub.win.overview(), []
        for h in o["hosts"]:
            n = h["host"]
            if h["crit24"]:
                add(f"win:{n}:crit", "crit", n, f"최근 24시간 위험 이벤트 {h['crit24']}건", "실패 뒤 로그인 성공, 로그 삭제, 악성코드처럼 침입이 의심되는 기록입니다. 본인이 한 일인지 확인하세요", "win", name=n)
            for r in h["risks"]:
                if r["level"] != "info":
                    add(f"win:{n}:{r['key']}", r["level"], n, r["title"], r["why"], "win", r["cmd"], n)
            a = h.get("agent")
            if h["os"] == "linux":
                if a and a["state"] not in ("ok", "retired"):
                    add(f"win:{n}:agent", "warn", n, "Linux 로그가 오지 않음", "이 서버의 공격과 로그인을 볼 수 없습니다. 서버가 켜져 있으면 fluent-bit 서비스를 확인하세요", "win", "systemctl status fluent-bit --no-pager; journalctl -u fluent-bit -n 30 --no-pager", n)
                if a and a["state"] == "ok" and not h["posture_ts"]:
                    nolx.append(n)
                elif a and h["posture_ts"] and now - h["posture_ts"] > 6 * 3600:
                    add(f"win:{n}:oldposture", "info", n, f"노출 점검이 {int((now - h['posture_ts']) // 3600)}시간째 멈춤", "지금 보이는 설정은 예전 값입니다", "win", "systemctl status aiops-posture.timer aiops-posture.service --no-pager", n)
                continue
            if a and a["state"] not in ("ok", "retired"):
                add(f"win:{n}:agent", "warn", n, "Windows 로그가 오지 않음", "이 서버의 공격과 로그인을 볼 수 없습니다. 서버가 켜져 있으면 fluent-bit 서비스를 확인하세요", "win", "Get-Service fluent-bit; Get-Content \"$env:ProgramData\\fluent-bit\\fluent-bit.log\" -Tail 30", n)
            elif a and not h["posture_ts"]:
                add(f"win:{n}:noposture", "info", n, "노출 점검을 받은 적 없음", "방화벽·계정 상태를 볼 수 없습니다. 설치 명령을 한 번 더 실행하면 1시간마다 점검합니다", "win", name=n)
            elif h["posture_ts"] and now - h["posture_ts"] > 6 * 3600 and a:
                add(f"win:{n}:oldposture", "info", n, f"노출 점검이 {int((now - h['posture_ts']) // 3600)}시간째 멈춤", "예약 작업 'AIOps Posture' 를 확인하세요. 지금 보이는 설정은 예전 값입니다", "win", name=n)
        if nolx:
            add("lx:noposture", "info", nolx[0] if len(nolx) == 1 else f"Linux {len(nolx)}대", "노출 점검을 받은 적 없음", f"SSH 설정·방화벽·계정을 볼 수 없습니다. '+ Linux 추가'의 명령을 한 번 더 실행하면 1시간마다 점검합니다: {', '.join(nolx[:8])}", "win", name=nolx[0])
        for g in await hub.fwb.store.q("SELECT host, last, off FROM win_block_agent WHERE last>0"):
            n = next((h["host"] for h in o["hosts"] if h["host"].lower() == g["host"]), "")
            k = (await hub.fwb.store.q1("SELECT COUNT(*) n FROM win_block WHERE host=? AND expires>?", (g["host"], now)))["n"]
            if n and k and (g["off"] or now - g["last"] > 600):
                add(f"fwb:{n}", "bad" if g["off"] else "warn", n, f"포털에서 차단한 {k}개가 {'막히지 않음 — Windows 방화벽 꺼짐' if g['off'] else '갱신되지 않음'}", "방화벽을 켜야 차단이 듣습니다" if g["off"] else "서버의 차단 프로그램이 응답하지 않습니다. 이미 넣은 차단은 유지되지만 새 차단·해제가 적용되지 않습니다", "win", "" if g["off"] else ("systemctl status aiops-ipblock --no-pager" if (hub.win.hosts.get(n) or {}).get("os") == "linux" else "Get-ScheduledTask 'AIOps PortalBlock' | Start-ScheduledTask"), n)
        lat = [(ip, s) for ip, s in hub.win.watch.src.items() if hub.local(ip) and len([1 for t in s["hosts"].values() if t >= now - 86400]) >= 3]
        for ip, s in lat[:5]:
            add(f"lat:{ip}", "bad", hub.win.watch._name(ip), f"내부 주소가 서버 {len(s['hosts'])}대에서 로그인 실패", "이 장비가 뚫려 다른 서버로 옮겨 가려는 모양과 같습니다. 백업·점검 프로그램의 비밀번호가 바뀐 것인지도 확인하세요", "win", name="*")
        for v in o["public_vms"][:20]:
            add(f"pub:{v['vm']}", "warn", v["vm"], f"공인 IP 를 쓰는 {'Windows' if v['windows'] else 'Linux'} 인데 로그인 기록이 없음", "공격과 로그인을 볼 수 없습니다. 에이전트를 설치하세요", "win")
        for c in getattr(hub.e, "connectors", []):
            if getattr(c, "type", "") == "fortigate" and getattr(c, "fw", None) and hasattr(c, "risks"):
                for r in c.risks():
                    if r["level"] != "info":
                        add(f"fg:{c.name}:{r['title'].split(':')[0][:80]}", r["level"], c.name, r["title"], r["why"], "dev", name=c.name)
        out.sort(key=lambda x: ORDER[x["level"]])
        return out

    async def view(self) -> dict[str, Any]:
        now = time.time()
        mute = {r["key"]: r for r in await self.store.q("SELECT * FROM sec_mute WHERE until>?", (now,))}
        items, hidden = [], []
        for i in await self.items():
            m = mute.get(i["key"])
            if m and ORDER[i["level"]] >= ORDER.get(m["level"], 9):
                hidden.append({**i, "until": m["until"], "by": m["by"]})
            else:
                items.append(i)
        return {"items": items, "hidden": hidden, "now": now}

    async def mute(self, key: str, days: int, by: str) -> None:
        if not days:
            await self.store.x("DELETE FROM sec_mute WHERE key=?", (key,))
            return
        i = next((x for x in await self.items() if x["key"] == key), None)
        if not i:
            raise KeyError(key)
        await self.store.x("INSERT INTO sec_mute(key,level,until,by,ts) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET level=excluded.level,until=excluded.until,by=excluded.by,ts=excluded.ts",
                           (key, i["level"], time.time() + days * 86400, by[:80], time.time()))
        await self.store.x("DELETE FROM sec_mute WHERE until<?", (time.time() - 30 * 86400,))
