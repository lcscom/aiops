"""2.61.0 Windows 서버 로그인·침입 관제 — 에이전트(Fluent Bit winevtlog)가 보낸 이벤트 로그를 해석(읽기 전용)

  로그인 성공 4624(유형 2·3·7·10·11) · TerminalServices-LocalSessionManager 21·25(원격 데스크톱), 종료 4634·4647·23·24
  실패 4625 · RdpCoreTS 140, 잠금 4740 / 계정·그룹 4720·4722·4725·4726·4728·4732·4756 / 서비스 7045·4697 · 예약 작업 4698
  감사 로그 삭제 1102·104 · 감사 정책 4719 / Defender 1116·1117·5001 · PowerShell 4104(경고 등급)
값은 메시지 문장이 아니라 StringInserts(언어와 무관한 원본 값, Microsoft 이벤트 스키마 순서)에서 읽는다.
판정: 한 IP 5분 10회 실패 → 무차별 대입 · 여러 IP 가 10분에 20곳 이상 → 분산 공격 · 실패가 쌓인 IP 의 성공 → 위험
      외부 IP 첫 로그인 → 경고 · 외부 로그인 24시간 안의 계정·서비스·로그 삭제 → 위험으로 올림. 10분 넘게 지난 로그는 집계만(새 경보 없음)
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter, OrderedDict, deque
from typing import Any

from . import linuxposture as LP
from . import linuxsec as LX
from . import winposture as WP
from .agents import TOKEN_RX
from .models import LogEvent
from .winblock import covers

SCHEMA = """
CREATE TABLE IF NOT EXISTS win_event(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, host TEXT, kind TEXT, user TEXT, ip TEXT, sev TEXT, eid INTEGER, msg TEXT);
CREATE INDEX IF NOT EXISTS ix_win_event ON win_event(host, ts);
CREATE TABLE IF NOT EXISTS win_trust(host TEXT, ip TEXT, by TEXT, ts REAL, PRIMARY KEY(host, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS win_posture(host TEXT PRIMARY KEY, ts REAL, body TEXT);
CREATE TABLE IF NOT EXISTS win_fail(hr INTEGER, host TEXT, ip TEXT, n INTEGER, users TEXT, PRIMARY KEY(hr, host, ip)) WITHOUT ROWID;
"""
KEEP_DAYS = 35
LOGON = {"2": "콘솔", "3": "네트워크", "7": "잠금 해제", "8": "네트워크(평문)", "10": "원격 데스크톱", "11": "캐시 로그온"}
SUB = {"0xc0000064": "없는 계정", "0xc000006a": "비밀번호 틀림", "0xc0000234": "잠긴 계정", "0xc0000072": "사용 안 함 계정", "0xc000015b": "로그온 권한 없음", "0xc0000071": "만료된 비밀번호", "0xc0000224": "비밀번호 변경 필요"}
KEY = {4720: ("account", "계정 생성", "error"), 4722: ("account", "계정 사용 설정", "warning"), 4725: ("account", "계정 사용 중지", "info"), 4726: ("account", "계정 삭제", "warning"),
       4728: ("group", "그룹 구성원 추가", "error"), 4732: ("group", "그룹 구성원 추가", "error"), 4756: ("group", "그룹 구성원 추가", "error"), 4740: ("lockout", "계정 잠김", "warning"),
       4719: ("audit", "감사 정책 변경", "error"), 1102: ("logclear", "보안 로그 삭제", "critical"), 104: ("logclear", "이벤트 로그 삭제", "error"),
       7045: ("service", "새 서비스 설치", "warning"), 4697: ("service", "새 서비스 설치", "warning"), 4698: ("task", "예약 작업 생성", "warning"),
       1116: ("malware", "Defender 악성코드 탐지", "critical"), 1117: ("malware", "Defender 조치", "warning"), 5001: ("defender", "Defender 실시간 보호 꺼짐", "critical"), 4104: ("powershell", "의심스러운 PowerShell", "error")}
IPRX = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
WINDOW, BF, BF_CRIT, DIST_WINDOW, DIST_IPS = 300, 10, 100, 600, 20


# 2.66.0 PowerShell 4104 — Windows 가 '경고'로 남기는 것 중 대부분은 CIM 모듈(SmbShare·DnsClient·NetTCPIP …)을 불러올 때 자동 생성되는 코드
CDXML = re.compile(r"^\s*#requires -version 3\.0\s+try \{ Microsoft\.PowerShell\.Core\\Set-StrictMode -Off \} catch \{ \}\s+\$script:MyModule = \$MyInvocation\.MyCommand\.ScriptBlock\.Module\s+\$script:ClassName = '", re.I)
PSBAD = re.compile(r"FromBase64String|-enc(odedcommand)?\s|DownloadString|DownloadFile|DownloadData|Invoke-Expression|\biex\b|AmsiUtils|amsiInitFailed|mimikatz|Invoke-Shellcode|VirtualAlloc|WriteProcessMemory|"
                   r"Add-MpPreference|Set-MpPreference|sekurlsa|lsass|Net\.Sockets\.TCPClient|New-LocalUser|Add-LocalGroupMember|vssadmin|Invoke-Mimi|Reflection\.Assembly", re.I)
PSHARD = re.compile(re.sub(r"Add-MpPreference\|Set-MpPreference\|", "", PSBAD.pattern), re.I)      # 자동 생성 모듈 안에서는 Defender 명령의 '정의'가 정상
PSDEF = re.compile(r"\bfunction\s+(?:Add|Set)-MpPreference\s*\{|-Function\s+'(?:Add|Set)-MpPreference'\s+-Alias\s+'\*'", re.I)      # 2.80.1 정의·내보내기 문장 자체. 실제로 쓰는 문장이 하나라도 남으면 그대로 경보
MANIFEST = re.compile(r"^\s*@\{\s*GUID\s*=", re.I)
USERSVC = re.compile(r"_[0-9a-f]{4,8}$", re.I)                                                     # 로그인할 때마다 Windows 가 만드는 사용자별 서비스
LOOK = str.maketrans({"I": "l", "1": "l", "|": "l", "O": "o", "0": "o"})          # 화면 글자를 잘못 읽은 이름(l ↔ I, o ↔ 0)


def _ip(v: Any) -> str:
    s = str(v or "").strip()
    s = s[7:] if s.lower().startswith("::ffff:") else s
    if s.count(":") == 1:
        s = s.split(":")[0]
    try:
        a = ipaddress.ip_address(s.split("%")[0])
        return "" if a.is_loopback or a.is_unspecified else str(a)
    except ValueError:
        return ""


def decode(ev: LogEvent) -> dict[str, Any] | None:
    """이벤트 → {kind, user, ip, ...} — 보안 관제에 쓰지 않는 이벤트면 None"""
    a = ev.attrs
    try:
        eid = int(a.get("EventID"))
    except (TypeError, ValueError):
        return None
    ch, pv = str(a.get("Channel") or ""), str(a.get("ProviderName") or "")
    s = [str(x) for x in a.get("SI") or []]
    g = lambda i: s[i].strip() if i < len(s) and s[i].strip() not in ("-", "") else ""   # noqa: E731
    dom = lambda d, u: f"{d}\\{u}" if d and u and d.upper() not in ("NT AUTHORITY", "WINDOW MANAGER", "FONT DRIVER HOST") else u   # noqa: E731
    if "LocalSessionManager" in ch or "LocalSessionManager" in pv:
        k = {21: "login", 25: "login", 23: "logoff", 24: "logoff"}.get(eid)
        return {"kind": k, "eid": eid, "user": g(0), "session": g(1), "ip": _ip(g(2)), "how": "원격 데스크톱(다시 연결)" if eid == 25 else "원격 데스크톱", "rdp": True} if k else None
    if "RdpCoreTS" in ch or "RdpCoreTS" in pv:
        return {"kind": "fail", "eid": eid, "user": "", "ip": _ip(g(0)), "how": "원격 데스크톱", "why": "인증 전 거부"} if eid == 140 else None
    if pv == "AIOps AutoBlock" and eid == 1001:             # 2.69.0 rdp-autoblock.ps1 이 남긴 자동 차단
        m = re.search(r"AUTOBLOCK ip=([0-9A-Fa-f:.]+(?:/24)?) count=(\d+) days=(\d+)(?: minutes=(\d+))?", g(0) or ev.message)
        return {"kind": "autoblock", "eid": eid, "user": "", "ip": m.group(1), "n": int(m.group(2)), "min": int(m.group(4) or int(m.group(3)) * 1440)} if m else None
    if ch == "Security":
        if eid == 4624:
            u, lt = g(5), g(8)
            if lt not in LOGON or not u or u.endswith("$") or u.upper().startswith(("DWM-", "UMFD-")) or u.upper() in ("SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"):
                return None
            return {"kind": "login", "eid": eid, "user": dom(g(6), u), "ip": _ip(g(18)), "how": "원격 데스크톱(다시 연결)" if lt == "7" and _ip(g(18)) else LOGON[lt], "session": g(7), "rdp": lt == "10" or lt == "7" and bool(_ip(g(18)))}
        if eid == 4625:
            return {"kind": "fail", "eid": eid, "user": g(5), "ip": _ip(g(19)), "how": LOGON.get(g(10), g(10)), "why": SUB.get(g(9).lower(), "") or SUB.get(g(7).lower(), "") or g(9)}
        if eid in (4634, 4647):
            return {"kind": "logoff", "eid": eid, "user": dom(g(2), g(1)), "session": g(3), "ip": "", "how": ""}
    if eid not in KEY or (eid in (1116, 1117, 5001) and "Defender" not in ch + pv) or (eid == 104 and "Eventlog" not in pv) or (eid == 7045 and "Service Control" not in pv) or (eid == 4104 and "PowerShell" not in ch + pv):
        return None
    if eid == 4104 and ev.severity not in ("warning", "error", "critical"):
        return None
    k, title, sev = KEY[eid]
    if eid == 4104:                                      # [순번, 전체, 본문, ScriptBlock ID, 경로]
        body = ev.message
        det = re.sub(r"\s+", " ", g(2) or body)[:260]
        m = PSBAD.search(re.sub(r"\"[^\"]*\"|'[^']*'", "", body) if MANIFEST.match(g(2)) else body)      # 모듈 목록 파일은 이름만 나열(따옴표 안)
        r = {"kind": k, "eid": eid, "user": "", "ip": "", "title": title, "detail": det, "sev": "error" if m else "warning", "block": g(3), "part": g(0) or "1", "why": m.group(0) if m else "", "hard": bool(PSHARD.search(body))}
        if CDXML.match(g(2)) and not r["hard"]:
            r.update(auto=True, cls=g(2).split("$script:ClassName", 1)[-1][:120], sev="warning", why="")
        elif not m and re.match(r"\s*<#\s+\.SYNOPSIS\s+VCF AIops — ", g(2)):
            r.update(sev="info", title="AIOps 에이전트 스크립트")
        elif re.match(r"\s*(& )?\{ \$ErrorActionPreference='Stop'; \$f=\"\$env:TEMP\\(?:rdp-autoblock|ip-block)\.ps1\"; curl\.exe ", g(2)) and not r["hard"]:
            r.update(sev="info", title="AIOps 차단 설치 명령")
        elif re.match(r"\s*\$ErrorActionPreference='Stop'; \$s='https?://[^']+'; \$f=Join-Path \$PWD 'install-agent\.ps1';", g(2)):
            r.update(sev="info", title="AIOps 에이전트 설치 명령")
        return r
    if eid == 7045 and g(0).startswith("Fluent Bit (VCF AIops agent)") and "\\fluent-bit\\bin\\fluent-bit.exe" in g(1):
        sev, title = "info", "AIOps 에이전트 서비스 등록"
    if eid == 4697:
        if USERSVC.search(g(4)) and re.match(r"\"?(C:\\Windows|%SystemRoot%)\\system32\\(svchost\.exe -k |CredentialEnrollmentManager\.exe)", g(5), re.I):
            return None
        if g(4) == "fluent-bit" and "\\fluent-bit\\bin\\fluent-bit.exe" in g(5):
            sev, title = "info", "AIOps 에이전트 서비스 등록"
    if eid == 4698 and g(4) in ("\\AIOps Posture", "\\AIOps AutoBlock", "\\AIOps PortalBlock"):
        sev, title = "info", "AIOps 예약 작업 등록"
    det = {4720: g(0), 4722: g(0), 4725: g(0), 4726: g(0), 4728: f"{g(2)} ← {g(0) or g(1)}", 4732: f"{g(2)} ← {g(0) or g(1)}", 4756: f"{g(2)} ← {g(0) or g(1)}", 4740: g(0),
           7045: f"{g(0)} — {g(1)}", 4697: f"{g(4)} — {g(5)}", 4698: g(4)}.get(eid) or re.sub(r"^EventID=\d+ [^:]*: ", "", ev.message)[:220]
    by = {4720: 4, 4722: 4, 4725: 4, 4726: 4, 4728: 6, 4732: 6, 4756: 6, 4697: 1, 4698: 1, 1102: 1}.get(eid)
    if eid in (4728, 4732, 4756) and not re.search(r"admin|관리자|remote desktop|원격 데스크", det, re.I):
        sev = "info" if g(2) in ("None", "없음") else "warning"      # 'None' 은 모든 로컬 계정이 자동으로 들어가는 기본 그룹
    return {"kind": k, "eid": eid, "user": g(by) if by is not None else "", "ip": "", "title": title, "detail": det[:300], "sev": sev, "path": (g(1) if eid == 7045 else g(5) if eid == 4697 else "").lower()}


class WinSec:
    def __init__(self, hub):
        self.hub, self.e, self.store = hub, hub.e, hub.e.store
        self.store.schema(SCHEMA)
        if "sid" not in {r[1] for r in self.store._conn.execute("PRAGMA table_info(win_event)").fetchall()}:     # 2.74.0 접속 한 건의 시작·끝을 잇는 번호(SSH)
            self.store.schema("ALTER TABLE win_event ADD COLUMN sid TEXT DEFAULT '';")
        self.hosts: dict[str, dict[str, Any]] = {}
        self.new: list[tuple] = []
        self.pf: dict[tuple, list] = {}                 # (시, 호스트, ip) → [n, 계정들]
        self.flags: dict[str, float] = {}
        self.trust: set[tuple] = set()                  # (호스트, ip) 본인 접속으로 확인
        self.posture: dict[str, tuple[float, dict]] = {}   # 호스트(소문자) → (시각, 노출 점검)
        self.pdirty: set[str] = set()
        self.lxc: dict[str, tuple] = {}
        self.expo: dict[str, tuple[float, list]] = {}
        from .secwatch import SecWatch
        self.watch = SecWatch(self)
        self.sshpid: OrderedDict = OrderedDict()        # (호스트, pid) → 이미 센 SSH 연결
        self.blocks: OrderedDict = OrderedDict()        # ScriptBlock ID → 자동 생성 여부(나뉘어 오는 뒷부분 처리)
        self.recent: dict[str, tuple] = {}              # 4624 와 LSM 21 이 같은 로그인을 두 번 말함

    def _host(self, h: str) -> dict:
        x = self.hosts.get(h)
        if x is None:
            x = self.hosts[h] = {"first": time.time(), "last": 0.0, "events": 0, "fails": {}, "win": deque(maxlen=20000), "open": OrderedDict(), "known": set(), "ext_login": 0.0, "nfail": 0, "chan": Counter()}
        return x

    def handle(self, ev: LogEvent) -> LogEvent | None:
        """엔진 submit 직전. None 이면 개별 저장 생략(집계만)"""
        a = ev.attrs
        lx = None
        if "EventID" not in a:                                   # Linux — 로그인·계정과 상관없는 메시지는 그대로 통과
            if "aiops-posture" in (a.get("ident"), a.get("app")):
                p = LP.parse(LX.ident_of(ev)[2].strip()) if LX.genuine(ev) else None
                if p:
                    h = self._host(ev.host)
                    h.update(os="linux", last=time.time())
                    ev.message = "aiops-posture: 노출 점검 수신"
                    self._posture(ev, p)
                return ev
            lx = LX.decode(ev, _ip)
            if not lx:
                return ev
        h = self._host(ev.host)
        h["os"] = "linux" if lx else "windows"
        h["last"] = time.time()
        h["events"] += 1
        h["chan"][str(a.get("Channel") or a.get("ident") or a.get("app") or "?")[:80]] += 1
        if isinstance(a.get("posture"), dict):
            self._posture(ev, a.pop("posture"))
            return ev
        d = lx or decode(ev)
        if not d:
            return ev
        if d.get("ssh") and d["kind"] == "fail":                 # 'Failed password' 뒤의 연결 종료 메시지를 또 세지 않음
            k = (ev.host, d["pid"])
            if d.get("pre") and d["pid"] and k in self.sshpid:
                return None
            self.sshpid[k] = 1
            if len(self.sshpid) > 5000:
                self.sshpid.popitem(last=False)
        now, old = time.time(), time.time() - ev.ts > 600
        if time.time() - ev.ts > 7 * 86400:
            return None
        return {"fail": self._fail, "login": self._login, "logoff": self._logoff, "autoblock": self._auto}.get(d["kind"], self._key)(ev, h, d, now, old)

    # ------------------------------------------------------------
    def _add(self, ev: LogEvent, kind: str, user: str, ip: str, sev: str, eid: int, msg: str, sid: str = "") -> None:
        self.new.append((ev.ts, ev.host, kind, user[:120], ip, sev, eid, msg[:500], sid))
        if len(self.new) > 5000:
            del self.new[:1000]

    def _alert(self, ev: LogEvent, sev: str, cat: str, fp: str, msg: str, every: float = 900, **extra) -> None:
        now = time.time()
        if now - self.flags.get(fp, 0) < every:
            return
        self.flags[fp] = now
        self.hub._push(LogEvent(source=ev.source, connector="winsec", host=ev.host, entity=f"security/{cat}", kind="security", severity=sev, message=msg,
                                attrs={"tm_synthetic": 1, "win_synthetic": 1, "force_anomaly": 1, "category": cat, "fp": fp, **extra}))

    def _posture(self, ev: LogEvent, raw: dict) -> None:
        """2.71.0 1시간마다 오는 설정 점검 — 지난번과 비교해 나빠진 것은 경보"""
        L = LP if raw.get("linux") else WP
        k, p = ev.host.lower(), L.clean(raw)
        self.lxc.pop(ev.host, None)
        ev.attrs["no_anomaly"] = 1
        old = self.posture.get(k)
        if old and ev.ts <= old[0]:
            return
        self.posture[k] = (ev.ts, p)
        self.pdirty.add(k)
        if old and bool(old[1].get("linux")) == bool(p.get("linux")):
            self.watch.changed(k, ev.ts, old[1], p)
        if old:
            for sev, msg in L.changes(old[1], p) if bool(old[1].get("linux")) == bool(p.get("linux")) else []:
                self._add(ev, "posture", "", "", sev, 1002, f"설정 변경: {msg}")
                self._alert(ev, sev, "exposure", f"win-posture|{k}|{msg}", f"{ev.host}: {msg}", every=3600)

    def _os(self, ev: LogEvent) -> str:
        return (self.hosts.get(ev.host) or {}).get("os", "windows")

    def _lab(self, ev: LogEvent) -> str:
        return "Linux" if self._os(ev) == "linux" else "Windows"

    def _who(self, ip: str) -> str:
        o, cc = self.hub.owner.label(ip), self.hub.geo.country(ip)
        return ip + (f"({', '.join(x for x in (cc if cc != 'LAN' else '', o) if x)})" if o or cc not in ("", "LAN") else "")

    def _fail(self, ev, h, d, now, old):
        ip = d["ip"] or "주소 없음"
        k = (int(ev.ts // 3600), ev.host, ip)
        p = self.pf.setdefault(k, [0, set()])
        c = d.get("n", 1)
        p[0] += c
        if d["user"] and len(p[1]) < 20:
            p[1].add(d["user"][:80])
        h["nfail"] += c
        f = h["fails"].setdefault(ip, {"n": 0, "last": 0.0, "users": set()})
        f["n"] += c
        f["last"] = max(f["last"], ev.ts)
        if d["user"] and len(f["users"]) < 30:
            f["users"].add(d["user"][:80])
        if len(h["fails"]) > 5000:
            h["fails"].pop(min(h["fails"], key=lambda i: h["fails"][i]["last"]))
        ev.attrs["no_anomaly"] = 1
        ext = bool(d["ip"]) and not self.hub.local(d["ip"])
        if ext and d.get("ssh") and not d.get("pre"):
            h["sshpw"] = h.get("sshpw", 0) + c
        if ext and not old:
            self.hub.fwb.note(ev.host, d["ip"], c)
            self.hub.record(d["ip"], "block", self._os(ev), c, sig=f"{self._lab(ev)} 로그인 실패({d['how']})", dev=ev.host)
            t = self.hub.host_ip(ev.host)
            if t:
                self.hub.hist.pair(d["ip"], t, "RDP" if "원격" in d["how"] else "SSH" if d.get("ssh") else "", True, 0)
        if old:
            return None
        if d["ip"]:
            self.watch.fail(ev, d["ip"], d["user"], ext, c)
        w = h["win"]
        w.extend([(now, ip)] * min(c, 200))
        n = sum(1 for t, i in w if i == ip and t >= now - WINDOW)
        if n >= BF:
            crit = n >= BF_CRIT
            self._alert(ev, "critical" if crit else "error", "brute-force", f"win-bf|{ev.host}|{ip}|{int(crit)}", f"{self._lab(ev)} {ev.host}: 무차별 대입 — {self._who(ip)} 에서 5분간 로그인 {n}회 실패"
                        f"{' · 시도 계정 ' + ', '.join(sorted(f['users'])[:5]) if f['users'] else ''}", srcip=ip, count=n)
        ips = {i for t, i in w if t >= now - DIST_WINDOW}
        if len(ips) >= DIST_IPS:
            self._alert(ev, "error", "brute-force", f"win-dist|{ev.host}", f"{self._lab(ev)} {ev.host}: 분산 공격 — 10분간 {len(ips)}개 IP 에서 로그인 실패", 3600, count=len(ips))
        return ev if n <= 20 else None                  # 같은 IP 의 반복은 집계만

    def _login(self, ev, h, d, now, old):
        ip, ext = d["ip"], bool(d["ip"]) and not self.hub.local(d["ip"])
        ev.attrs["no_anomaly"] = 1
        user = d["user"].split("\\")[-1].lower()
        rk = f"{ev.host}|{user}|{ip}" + (f"|{d['how']}" if d.get("ssh") else "")      # SSH 는 접속마다 한 줄 — 방식이 다르면 다른 로그인
        prev = self.recent.get(rk)
        lan_net = d["how"] == "네트워크" and not ext       # 내부 파일 공유·서비스 접속은 대량 정상 — 외부만 기록
        if not lan_net:                                   # 2.73.0 적지 않은 것을 '이미 적음'으로 기억하면 바로 뒤의 원격 데스크톱(NLA)까지 빠짐
            self.recent[rk] = (ev.ts, d["rdp"])
            if len(self.recent) > 5000:
                self.recent.clear()
        if d["rdp"]:
            h["open"][f"{user}|{ip}" + (f"|{d['session']}" if d.get("ssh") else "")] = {"user": d["user"], "ip": ip, "since": ev.ts, "session": d.get("session", "")}
            if len(h["open"]) > 100:
                h["open"].popitem(last=False)
        if prev and abs(ev.ts - prev[0]) < 60:          # NLA(유형 3) → 원격 데스크톱(유형 10·LSM 21)은 한 번의 로그인
            if d["rdp"] and not prev[1]:                  # NLA 의 '네트워크' 한 줄을 실제 방식으로 고쳐 적음(아직 저장 전일 때)
                for i in range(len(self.new) - 1, max(-1, len(self.new) - 200), -1):
                    x = self.new[i]
                    if x[1] == ev.host and x[2] == "login" and x[4] == ip and x[3].split("\\")[-1].lower() == user and x[7].startswith("네트워크"):
                        self.new[i] = (*x[:7], x[7].replace("네트워크", d["how"], 1), x[8])
                        break
            return ev
        if lan_net:
            return ev
        f = h["fails"].get(ip) if ip else None
        nf = f["n"] if f and ev.ts - f["last"] < 86400 else 0
        ok = (ev.host.lower(), ip) in self.trust and nf < 10
        sev = "info" if ok else "critical" if ext and nf >= 3 else "error" if nf >= 10 else "warning" if ext else "info"
        note = self.watch.login(ev, ip, d["user"], ext, (ev.host.lower(), ip) in self.trust, old) if ip else ""
        if note and not ok and sev in ("info", "warning"):
            sev = "error"
        self._add(ev, "login", d["user"], ip, sev, d["eid"], d["how"] + (f" · 직전 실패 {nf}회" if nf else "") + (f" · {note}" if note else ""), d["session"] if d.get("ssh") else "")
        self.lxc.pop(ev.host, None)                       # 새 로그인은 점검 결과에 바로 반영
        if ext and not ok:                                # '내 접속'으로 표시한 주소 뒤의 변경은 경보를 한 단계 올리지 않음
            h["ext_login"] = max(h["ext_login"], ev.ts)
        if old:
            return ev
        if ext:
            self.hub.record(ip, "alert" if nf >= 3 and not ok else "allow", self._os(ev), sig=f"{self._lab(ev)} 로그인 성공({d['how']})", dev=ev.host)
        if nf >= 3 and sev in ("critical", "error"):
            self._alert(ev, sev, "account-takeover", f"win-ok|{ev.host}|{ip}|{user}", f"{self._lab(ev)} {ev.host}: 로그인 실패 {nf}회 뒤 성공 — {self._who(ip)} 계정 {d['user']} ({d['how']}). 본인이 아니면 즉시 차단·비밀번호 변경", srcip=ip, user=d["user"])
        elif ext and not ok and not note and (user, ip) not in h["known"]:
            self._alert(ev, "warning", "external-login", f"win-ext|{ev.host}|{ip}|{user}", f"{self._lab(ev)} {ev.host}: 외부에서 로그인 — {self._who(ip)} 계정 {d['user']} ({d['how']}, 이 주소에서 처음)", 86400, srcip=ip, user=d["user"])
        if ext:
            h["known"].add((user, ip))
        return ev

    def _auto(self, ev, h, d, now, old):
        ev.attrs["no_anomaly"] = 1
        self._add(ev, "autoblock", "", d["ip"], "info", d["eid"], f"{d['n']}회 → {d['min']}분 차단")
        return ev

    def _logoff(self, ev, h, d, now, old):
        ev.attrs["no_anomaly"] = 1
        u = d["user"].split("\\")[-1].lower()
        if not d["eid"]:                                          # SSH — 같은 연결(pid)만
            for k in [k for k in h["open"] if k.split("|")[0] == u and k.endswith(f"|{d['session']}")]:
                o = h["open"].pop(k)
                self._add(ev, "logoff", o["user"], o["ip"], "info", 0, "로그아웃", d["session"])
        if d["eid"] in (23, 24, 4647):
            for k in [k for k in h["open"] if k.split("|")[0] == u]:
                o = h["open"].pop(k)
                self._add(ev, "logoff", o["user"], o["ip"], "info", d["eid"], "연결 끊김" if d["eid"] == 24 else "로그아웃")
        return ev

    def _key(self, ev, h, d, now, old):
        sev = d["sev"]
        ev.attrs["no_anomaly"] = 1
        if d["kind"] == "powershell":                    # 한 스크립트가 여러 조각으로 나뉘어 옴 — 한 줄로. 자동 생성 모듈 코드는 원문 로그에만 남김
            b = f"{ev.host}|{d['block'] or id(ev)}"
            seen = self.blocks.get(b)
            if d["sev"] == "error" and not d["hard"] and (seen == "auto" or "__cmdletization_" in ev.message):
                d.update(sev="warning", why="", auto=True)          # Defender 모듈 정의의 뒷부분
            elif d["sev"] == "error" and not d["hard"] and d["part"] != "1" and not PSBAD.search(PSDEF.sub("", ev.message)):
                d.update(sev="warning", why="")                      # 앞 조각을 못 받아 모듈인지 모르는 뒷조각 — 블록을 믿는 것으로 표시하지는 않음
            bad = d["sev"] == "error"
            if seen is None:
                self.blocks[b] = "auto" if d.get("auto") else "bad" if bad else "shown"
                if len(self.blocks) > 5000:
                    self.blocks.popitem(last=False)
                if d.get("auto") or (not bad and ("cmdletization" in ev.message or d["part"] != "1")):
                    c = f"cdxml|{ev.host}|{d.get('cls')}"
                    if d.get("cls") and now - self.flags.get(c, 0) > 86000:       # 모듈마다 하루 한 번만 원문 저장(1시간마다 수백 건씩 쌓이지 않게)
                        self.flags[c] = now
                        return ev
                    return None if d.get("auto") or "cmdletization" in ev.message else ev
            elif not bad or seen == "bad":
                return None if seen == "auto" else ev
            else:
                self.blocks[b] = "bad"
            if d["why"]:
                d["title"] += f"({d['why']})"
        if d.get("path"):                                     # 같은 서비스 설치가 System(7045)·Security(4697) 두 곳에 남음
            c = f"svc|{ev.host}|{d['path'][:200]}"
            if abs(ev.ts - self.flags.get(c, 0)) < 60:
                return ev
            self.flags[c] = ev.ts
        near = h["ext_login"] and 0 <= ev.ts - h["ext_login"] < 86400
        if near and d["kind"] in ("account", "group", "service", "task", "logclear", "audit", "defender", "sudo") and sev in ("warning", "error"):
            sev = "critical" if sev == "error" else "error"
        self._add(ev, d["kind"], d["user"], "", sev, d["eid"], f"{d['title']}: {d['detail']}")
        if not old and sev in ("error", "critical"):
            self._alert(ev, sev, "host-tamper", f"win-key|{ev.host}|{d['eid'] or d['title']}|{d['detail'][:80]}", f"{self._lab(ev)} {ev.host}: {d['title']} — {d['detail']}{' · 작업자 ' + d['user'] if d['user'] else ''}{' (외부 로그인 뒤 24시간 안)' if near else ''}", 3600)
        return ev

    # ------------------------------------------------------------
    async def load(self) -> None:
        cut = time.time() - 7 * 86400
        self.trust = {(r["host"].lower(), r["ip"]) for r in await self.store.q("SELECT host, ip FROM win_trust")}
        for r in await self.store.q("SELECT host, ts, body FROM win_posture"):
            try:
                self.posture.setdefault(r["host"], (r["ts"], (LP if '"linux": 1' in r["body"] else WP).clean(json.loads(r["body"]))))
            except ValueError:
                pass
        # 2.66.0 이전 버전이 '높음'으로 남긴 Windows 모듈 자동 생성 코드 정리(원문 로그는 그대로)
        await self.store.x("DELETE FROM win_event WHERE kind='powershell' AND sev='error' AND (msg LIKE '%cmdletization%' OR msg LIKE '%Set-StrictMode -Off } catch { }%$script:MyModule%' OR (msg LIKE '%텍스트를 만드는 중(%' AND msg NOT LIKE '%텍스트를 만드는 중(1/%'))")
        await self.store.x("UPDATE win_event SET sev='info' WHERE kind='powershell' AND msg LIKE '%$f=Join-Path $PWD ''install-agent.ps1''%'")
        await self.store.x("UPDATE win_event SET sev='info' WHERE kind='service' AND msg LIKE '%Fluent Bit (VCF AIops agent)%fluent-bit.exe%'")
        await self._scrub()
        await self.watch.load()
        for r in await self.store.q("SELECT host, user, ip, MAX(ts) ts FROM win_event WHERE kind='login' AND ts>? GROUP BY host, user, ip", (time.time() - KEEP_DAYS * 86400,)):
            h = self._host(r["host"])
            if r["ip"] and not self.hub.local(r["ip"]):
                h["known"].add((r["user"].split("\\")[-1].lower(), r["ip"]))
                if (r["host"].lower(), r["ip"]) not in self.trust:
                    h["ext_login"] = max(h["ext_login"], r["ts"])
        for r in await self.store.q("SELECT host, ip, SUM(n) n, MAX(hr)*3600+3599 last FROM win_fail WHERE hr>? GROUP BY host, ip ORDER BY last DESC LIMIT 20000", (int(cut // 3600),)):
            self._host(r["host"])["fails"].setdefault(r["ip"], {"n": r["n"], "last": min(time.time(), r["last"]), "users": set()})

    async def _scrub(self) -> None:
        """2.71.0 2.66.0 이전에 설치 명령째 저장된 AIOps 토큰을 저장된 로그에서도 가림(Windows 관제가 생긴 2.61.0 이후 로그만, 여러 번 돌아도 같음)"""
        try:
            for src in ("vm", "baremetal"):
                rows = await self.store.q("SELECT rowid rid, message, attrs FROM logs WHERE source=? AND ts>? AND (instr(message,'-Token aiops_')>0 OR instr(attrs,'-Token aiops_')>0) LIMIT 5000", (src, 1798297200))
                ch = [(TOKEN_RX.sub("aiops_(가림)", r["message"] or ""), TOKEN_RX.sub("aiops_(가림)", r["attrs"] or ""), r["rid"]) for r in rows]
                await self.store.xm("UPDATE logs SET message=?, attrs=? WHERE rowid=?", ch)
            rows = await self.store.q("SELECT id, msg FROM win_event WHERE instr(msg,'aiops_')>0")
            await self.store.xm("UPDATE win_event SET msg=? WHERE id=?", [(m, r["id"]) for r in rows if (m := TOKEN_RX.sub("aiops_(가림)", r["msg"])) != r["msg"]])
        except Exception as e:  # noqa: BLE001
            print(f"[winsec] 토큰 가림 건너뜀: {type(e).__name__}: {e}", flush=True)

    async def set_trust(self, host: str, ip: str, on: bool, by: str) -> None:
        """이 서버에 이 주소로 들어온 것은 본인 — 실패 몇 번 뒤 성공해도 '침입 의심'으로 올리지 않음(10회 이상이면 계속 경보)"""
        k = (host.lower(), ip)
        if on:
            self.trust.add(k)
            await self.store.x("INSERT INTO win_trust(host,ip,by,ts) VALUES(?,?,?,?) ON CONFLICT(host,ip) DO UPDATE SET by=excluded.by, ts=excluded.ts", (*k, by, time.time()))
        else:
            self.trust.discard(k)
            await self.store.x("DELETE FROM win_trust WHERE host=? AND ip=?", k)

    async def _exposed(self, host: str, atk: list[dict]) -> dict:
        """공격자가 실제 계정 이름을 알고 있는가 — 로그인에 성공한 계정과 겹치는 시도, 모양만 비슷한 이름(화면을 읽은 흔적)"""
        real = {r["user"].split("\\")[-1] for r in await self.store.q("SELECT DISTINCT user FROM win_event WHERE host=? AND kind='login'", (host,)) if r["user"]}
        by = {u.lower(): u for u in real}
        hit: dict[str, set] = {}
        like: dict[str, set] = {}
        for a in atk:
            if not a["ext"] or (host.lower(), a["ip"]) in self.trust or a["ok"]:
                continue
            for u in a["_all"]:
                n = u.split("\\")[-1]
                if n.lower() in by:
                    hit.setdefault(by[n.lower()], set()).add(a["ip"])
                else:
                    for r in real:
                        if n.translate(LOOK).lower() == r.translate(LOOK).lower():
                            like.setdefault(n, set()).add(a["ip"])
        return {"accounts": [{"user": u, "ips": len(i)} for u, i in sorted(hit.items(), key=lambda x: -len(x[1])) if len(i) >= 2 or u.lower() not in ("administrator", "admin", "guest", "user")],
                "misread": [{"user": u, "ips": len(i)} for u, i in like.items()]}

    async def _geo(self, host: str, h0: int, okip: dict, blk: set, isauto) -> dict:
        """2.68.0 공격 지도 — 나라별 실패·성공·주소(외부만, 상위 15개)"""
        geo, own, cc = self.hub.geo, self.hub.owner, {}
        rows = {r["ip"]: r for r in await self.store.q("SELECT ip, SUM(n) n, MAX(hr)*3600 last, GROUP_CONCAT(users) users FROM win_fail WHERE host=? AND hr>=? GROUP BY ip ORDER BY n DESC LIMIT 5000", (host, h0))}
        for ip in {*rows, *okip}:
            if not ip or not ip[0].isdigit() and ":" not in ip or self.hub.local(ip):
                continue
            r = rows.get(ip) or {}
            c = geo.country(ip) or "??"
            x = cc.setdefault(c, {"cc": c, "fail": 0, "ips": 0, "ok": 0, "mine": 0, "list": []})
            mine = (host.lower(), ip) in self.trust and (r.get("n") or 0) < 10      # 10번 이상 실패했으면 표시했어도 의심
            x["fail"] += r.get("n") or 0
            x["ips"] += 1
            x["ok"] += int(ip in okip and not mine)
            x["mine"] += int(mine)
            x["list"].append({"ip": ip, "n": r.get("n") or 0, "last": max(r.get("last") or 0, okip.get(ip) or 0), "ok": okip.get(ip), "mine": mine, "blocked": covers(blk, ip),
                              "users": [u for u in dict.fromkeys((r.get("users") or "").split(",")) if u][:6]})
        for x in cc.values():
            for q in x["list"]:
                q["auto"] = isauto(q["ip"])
            x["list"] = sorted(x["list"], key=lambda q: (-(1 if q["ok"] else 0), -q["n"]))[:15]
            for q in x["list"]:
                q["own"] = own.label(q["ip"])
        cfg = self.hub.cfg
        return {"home": {"lat": cfg["home_lat"], "lon": cfg["home_lon"], "label": host}, "countries": sorted(cc.values(), key=lambda x: (-x["ok"], -x["fail"]))}

    async def flush(self) -> None:
        nw, self.new = self.new, []
        pf, self.pf = self.pf, {}
        await self.store.xm("INSERT INTO win_event(ts,host,kind,user,ip,sev,eid,msg,sid) VALUES(?,?,?,?,?,?,?,?,?)", nw)
        await self.store.xm("INSERT INTO win_fail(hr,host,ip,n,users) VALUES(?,?,?,?,?) ON CONFLICT(hr,host,ip) DO UPDATE SET n=n+excluded.n, users=CASE WHEN length(users)>400 THEN users ELSE users||','||excluded.users END",
                            [(k[0], k[1], k[2], v[0], ",".join(sorted(v[1]))) for k, v in pf.items()])
        await self.watch.flush()
        pd, self.pdirty = self.pdirty, set()
        await self.store.xm("INSERT INTO win_posture(host,ts,body) VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET ts=excluded.ts, body=excluded.body",
                            [(k, self.posture[k][0], json.dumps(self.posture[k][1], ensure_ascii=False)) for k in pd if k in self.posture])

    async def prune(self, now: float) -> None:
        self.watch.prune(now)
        await self.hub.fwb.prune(now)
        await self.hub.vpn.prune(now)
        await self.store.x("DELETE FROM win_change WHERE ts<?", (now - 180 * 86400,))
        await self.store.x("DELETE FROM win_posture WHERE ts<?", (now - KEEP_DAYS * 86400,))
        await self.store.x("DELETE FROM win_event WHERE ts<?", (now - KEEP_DAYS * 86400,))
        await self.store.x("DELETE FROM win_fail WHERE hr<?", (int(now // 3600) - KEEP_DAYS * 24,))
        self.flags = {k: t for k, t in self.flags.items() if now - t < 86400}

    async def overview(self) -> dict[str, Any]:
        """서버 목록 + 공인 IP 를 쓰는데 로그가 안 오는 VM"""
        await self.flush()
        now = time.time()
        h24 = int(now // 3600) - 23
        fl = {r["host"]: r for r in await self.store.q("SELECT host, SUM(n) n, COUNT(DISTINCT ip) ips FROM win_fail WHERE hr>=? GROUP BY host", (h24,))}
        ex = {r["host"]: r for r in await self.store.q("SELECT host, SUM(kind='login') ok, SUM(sev='critical') crit, SUM(sev='error') err, MAX(CASE WHEN kind='login' THEN ts END) last FROM win_event WHERE ts>? GROUP BY host", (now - 86400,))}
        for r in await self.store.q("SELECT host, ip, COUNT(*) n FROM win_event WHERE ts>? AND sev='critical' AND kind='login' GROUP BY host, ip", (now - 86400,)):
            if (r["host"].lower(), r["ip"]) in self.trust:          # 2.71.0 나중에 '내 접속'으로 확인한 로그인은 위험에서 뺌
                ex[r["host"]]["crit"] -= r["n"]
        names = set(self.hosts) | {r["host"] for r in await self.store.q("SELECT DISTINCT host FROM win_event UNION SELECT DISTINCT host FROM win_fail")}
        ag = {}
        reg = getattr(self.e, "agents", None)
        for a in reg.list() if reg is not None else []:         # 2.65.0 설치만 되고 이벤트가 아직 안 온 Windows 도 보이게
            if a.get("os") in ("windows", "linux") and a["state"] != "retired":
                ag[a["host"]] = {"state": a["state"], "last": max(a.get("last_seen") or 0, a.get("last_heartbeat") or 0), "peer": a.get("peer") or ""}
        low = {n.lower() for n in names}
        names |= {n for n in ag if n.lower() not in low}
        agl = {n.lower(): v for n, v in ag.items()}
        osm = {k.lower(): a.get("os") for k, a in (getattr(reg, "items", None) or {}).items()}
        out = []
        for n in names:
            h, f, x = self.hosts.get(n) or {}, fl.get(n) or {}, ex.get(n) or {}
            osn = h.get("os") or osm.get(n.lower()) or "windows"
            if osn != "linux":
                osn = "windows"
            out.append({"host": n, "os": osn, "ip": self.hub.host_ip(n), "last": h.get("last") or 0, "open": [o for o in (h.get("open") or {}).values()], "fail24": f.get("n") or 0, "ips24": f.get("ips") or 0,
                        "ok24": x.get("ok") or 0, "crit24": x.get("crit") or 0, "err24": x.get("err") or 0, "last_login": x.get("last"), "channels": dict((h.get("chan") or Counter()).most_common(12)), "events": h.get("events") or 0, "agent": agl.get(n.lower()), "nolog": not h.get("events") and not f and not x, **(await self.exposure(n) if osn == "windows" else await self.linux(n))})
        out.sort(key=lambda r: (-r["crit24"], -r["err24"], -r["fail24"]))
        seen = {n.split(".")[0].lower() for n in names}
        miss = [v for v in self.hub.public_vms() if v["vm"].split(".")[0].lower() not in seen and (v.get("hostname") or "").split(".")[0].lower() not in seen]
        return {"hosts": out, "public_vms": miss, "now": now}

    async def _known_accounts(self, host: str) -> list[str]:
        """공격자가 아는 실제 계정(1시간 기억)"""
        c = self.expo.get(host.lower())
        if c and time.time() - c[0] < 3600:
            return c[1]
        rows = await self.store.q("SELECT ip, GROUP_CONCAT(users) users FROM win_fail WHERE host=? AND hr>=? GROUP BY ip ORDER BY SUM(n) DESC LIMIT 100", (host, int(time.time() // 3600) - 167))
        v = [a["user"] for a in (await self._exposed(host, [{"ip": r["ip"], "ext": not self.hub.local(r["ip"]), "ok": None, "_all": (r["users"] or "").split(",")} for r in rows]))["accounts"]]
        self.expo[host.lower()] = (time.time(), v)
        return v

    @staticmethod
    def _sessions(ev: list[dict], h: dict, since: float) -> list[dict]:
        """2.74.0 접속 한 건 = 로그인 ~ 끊김. 그 사이 이 서버에서 바뀐 것을 붙임(같은 시간에 일어났다는 뜻이며 그 사람이 했다고 단정하지 않음)"""
        nm = lambda u: (u or "").split("\\")[-1].lower()   # noqa: E731
        out, live = [], {}
        op = {(nm(o["user"]), o["ip"], o["session"] if k.count("|") > 1 else "") for k, o in (h.get("open") or {}).items()}
        for r in sorted((r for r in ev if r["kind"] in ("login", "logoff")), key=lambda r: (r["ts"], r["kind"] == "logoff")):
            k = (nm(r["user"]), r["ip"], r.get("sid") or "")
            if r["kind"] == "login":
                x = {**r, "end": None, "end_msg": "", "changes": [], "nchg": 0}
                live[k] = x
                out.append(x)
            elif k in live:
                x = live.pop(k)
                x["end"], x["end_msg"] = r["ts"], r["msg"]
        for k, x in live.items():
            x["open"] = k in op
        ch = sorted((r for r in ev if r["kind"] not in ("login", "logoff", "autoblock", "posture") and not (r["kind"] == "powershell" and r["sev"] == "info")), key=lambda r: r["ts"])
        sysu = {"", "system", "root", "network service", "local service"}
        for x in out:
            if x["end"] is None and not x.get("open"):
                continue
            c = [r for r in ch if x["ts"] - 2 <= r["ts"] <= (x["end"] or time.time()) + 2 and (nm(r["user"]) in sysu or nm(r["user"]).endswith("$") or nm(r["user"]) == nm(x["user"]))]
            x["nchg"], x["changes"] = len(c), [{k: r[k] for k in ("ts", "kind", "sev", "msg", "user")} for r in c[:30]]
        return sorted(out, key=lambda r: -r["ts"])[:150]

    async def by_ip(self, ip: str, hours: int) -> list[dict]:
        """2.74.0 주소 하나가 우리 서버들에 한 로그인 시도 — 서버별"""
        await self.flush()
        now, d = time.time(), {}
        for r in await self.store.q("SELECT hr, host, n, users FROM win_fail WHERE ip=? AND hr>=? ORDER BY hr", (ip, int(now // 3600) - hours)):
            x = d.setdefault(r["host"], {"host": r["host"], "fail": 0, "first": r["hr"] * 3600, "last": 0, "users": [], "ok": [], "series": [], "os": (self.hosts.get(r["host"]) or {}).get("os", "")})
            x["fail"] += r["n"]
            x["last"] = r["hr"] * 3600
            x["series"].append([r["hr"] * 3600, r["n"]])
            x["users"] = list(dict.fromkeys(x["users"] + [u for u in (r["users"] or "").split(",") if u]))[:60]
        for r in await self.store.q("SELECT host, ts, user, msg, sev FROM win_event WHERE ip=? AND kind='login' AND ts>? ORDER BY ts DESC LIMIT 200", (ip, now - hours * 3600)):
            x = d.setdefault(r["host"], {"host": r["host"], "fail": 0, "first": r["ts"], "last": 0, "users": [], "ok": [], "series": [], "os": (self.hosts.get(r["host"]) or {}).get("os", "")})
            x["last"] = max(x["last"], r["ts"])
            if len(x["ok"]) < 20:
                x["ok"].append({"ts": r["ts"], "user": r["user"], "how": r["msg"]})
        for x in d.values():
            x["mine"] = (x["host"].lower(), ip) in self.trust
        return sorted(d.values(), key=lambda x: (-len(x["ok"]), -x["fail"]))

    async def linux(self, host: str) -> dict[str, Any]:
        """2.73.0 최근 7일의 SSH 기록으로 판단한 노출(설정 파일을 읽은 값이 아님). 1분 기억"""
        c = self.lxc.get(host)
        if c and time.time() - c[0] < 60:
            return c[1]
        now = time.time()
        rows = await self.store.q("SELECT user, ip, msg, COUNT(*) n FROM win_event WHERE host=? AND kind='login' AND ts>? GROUP BY user, ip, msg", (host, now - 7 * 86400))
        ext = [r for r in rows if r["ip"] and not self.hub.local(r["ip"])]
        fl = [r for r in await self.store.q("SELECT ip, SUM(n) n FROM win_fail WHERE host=? AND hr>=? GROUP BY ip", (host, int(now // 3600) - 167)) if r["ip"][:1].isdigit() and not self.hub.local(r["ip"])]
        s = {"atk": sum(r["n"] for r in fl), "atk_ips": len(fl), "atk_pw": self.hosts.get(host, {}).get("sshpw", 0), "pw_ext": sum(r["n"] for r in ext if "비밀번호" in r["msg"]),
             "key": any("SSH 키" in r["msg"] for r in rows), "root_ext": sum(r["n"] for r in ext if r["user"] == "root")}
        ps, rk = self.posture.get(host.lower()), LX.risks(s, True)
        if ps:                                            # 실제 설정을 읽었으면 그것으로 — 고친 것이 지난 기록 때문에 7일 동안 남지 않게
            if ps[1]["ssh"] and now - ps[0] < 6 * 3600:
                rk = []
            rk = LP.risks(ps[1], s["atk"] > 0, await self._known_accounts(host), LX.KEYONLY, LX.NOROOT, LX.FAIL2BAN) + rk
        v = {"posture_ts": ps[0] if ps else 0, "risks": sorted(rk, key=lambda r: LP.LV[r["level"]])}
        self.lxc[host] = (now, v)
        return v

    async def exposure(self, host: str, exposed: list[str] | None = None) -> dict[str, Any]:
        x = self.posture.get(host.lower())
        if not x:
            return {"posture_ts": 0, "risks": []}
        if exposed is None:
            exposed = await self._known_accounts(host)
        hit = sum(1 for ip, f in ((self.hosts.get(host) or {}).get("fails") or {}).items() if time.time() - f["last"] < 86400 and not self.hub.local(ip))
        return {"posture_ts": x[0], "risks": WP.risks(x[1], hit > 0, exposed)}

    async def detail(self, host: str, hours: int = 168) -> dict[str, Any]:
        await self.flush()
        now = time.time()
        h0 = int(now // 3600) - hours + 1
        own, geo = self.hub.owner, self.hub.geo
        tag = lambda ip: {"cc": geo.country(ip) if ip and ip[0].isdigit() else "", "own": own.label(ip), "ext": bool(ip) and ip[0].isdigit() and not self.hub.local(ip)}   # noqa: E731
        atk = await self.store.q("SELECT ip, SUM(n) n, MIN(hr)*3600 first, MAX(hr)*3600 last, GROUP_CONCAT(users) users, COUNT(*) hours FROM win_fail WHERE host=? AND hr>=? GROUP BY ip ORDER BY n DESC LIMIT 100", (host, h0))
        okip = {r["ip"]: r["ts"] for r in await self.store.q("SELECT ip, MAX(ts) ts FROM win_event WHERE host=? AND kind='login' AND ts>? GROUP BY ip", (host, now - hours * 3600))}
        blk = {r["ip"] for r in await self.store.q("SELECT ip FROM threat_block WHERE expires=0 OR expires>?", (now,))}
        auto = {}                                        # 지금도 막혀 있는 것만(본인 주소는 15분이면 풀림)
        for r in await self.store.q("SELECT ip, ts, msg FROM win_event WHERE host=? AND kind='autoblock' AND ts>? ORDER BY ts", (host, now - KEEP_DAYS * 86400)):
            m = re.search(r"(\d+)(분|일) 차단", r["msg"])
            if m and r["ts"] + int(m.group(1)) * (60 if m.group(2) == "분" else 86400) > now:
                auto[r["ip"]] = r["ts"]
        isauto = lambda ip: auto.get(ip) or auto.get(ip.rsplit(".", 1)[0] + ".0/24")   # noqa: E731
        us: Counter = Counter()
        for r in atk:
            r["users"] = [u for u in dict.fromkeys((r["users"] or "").split(",")) if u]
            us.update({u: r["n"] for u in r["users"][:20]})
            r.update(tag(r["ip"]), ok=okip.get(r["ip"]), blocked=covers(blk, r["ip"]), auto=isauto(r["ip"]), mine=(host.lower(), r["ip"]) in self.trust, _all=r["users"], users=r["users"][:12], nusers=len(r["users"]))
        exposed = await self._exposed(host, atk)
        for r in atk:
            r.pop("_all")
        ser: dict[int, list] = {}
        for r in await self.store.q("SELECT hr, SUM(n) n FROM win_fail WHERE host=? AND hr>=? GROUP BY hr", (host, h0)):
            ser[r["hr"]] = [r["n"], 0]
        ev = []                                          # 2.66.0 종류별로 따로 — PowerShell 이 많아도 계정·서비스 변경이 밀려나지 않게
        for cond, lim in (("kind IN ('login','logoff')", 400), ("kind NOT IN ('login','logoff','powershell','autoblock')", 150), ("kind='powershell'", 40)):
            ev += await self.store.q(f"SELECT * FROM win_event WHERE host=? AND ts>? AND {cond} ORDER BY ts DESC LIMIT {lim}", (host, now - hours * 3600))   # noqa: S608
        for r in ev:
            if r["kind"] == "login" and r["ip"] and not self.hub.local(r["ip"]):
                ser.setdefault(int(r["ts"] // 3600), [0, 0])[1] += 1
            r.update(tag(r["ip"]), mine=(host.lower(), r["ip"]) in self.trust)
        ip = self.hub.host_ip(host)
        h = self.hosts.get(host) or {}
        osn = h.get("os") or ((getattr(getattr(self.e, "agents", None), "items", None) or {}).get(host.lower()) or {}).get("os") or "windows"
        osn = "linux" if osn == "linux" else "windows"
        try:                                             # 2.67.0 공인 IP 가 VM 에 직접 붙음 = FortiGate 를 거치지 않아 차단 피드가 듣지 않음
            direct = bool(ip) and ipaddress.ip_address(ip).is_global
        except ValueError:
            direct = False
        fw = await self.hub.resp.host(ip, min(hours, 168)) if ip else None
        vip = self.hub.vip_of(ip) if ip else []
        for x in vip:                                    # NAT 앞(공인 IP)에서 막힌 것도 이 서버를 노린 것
            fw["remotes"] += (await self.hub.resp.host(x, min(hours, 168)))["remotes"]
        return {"host": host, "ip": " · ".join([ip, *vip]) if ip else "", "hours": hours, "from": h0 * 3600, "series": [[k * 3600, *v] for k, v in sorted(ser.items())], "attackers": atk, "users": us.most_common(15),
                "logins": [r for r in ev if r["kind"] in ("login", "logoff")][:150], "events": [r for r in ev if r["kind"] not in ("login", "logoff", "powershell")], "ps": [r for r in ev if r["kind"] == "powershell"], "exposed": exposed, "sessions": self._sessions(ev, h, now - hours * 3600), "posture": (lambda x: LP.view(x) if x and x.get("linux") else x)((self.posture.get(host.lower()) or (0, None))[1]), **(await self.linux(host) if h.get("os") == "linux" or osn == "linux" else await self.exposure(host, [a["user"] for a in exposed["accounts"]])), "os": osn, "fwb": {**await self.hub.fwb.state(host), "trend": await self.hub.fwb.trend(host)}, "vpn": await self.hub.vpn.names([r for r in ev if r["kind"] == "login"]), "autoblock": {"n": len(auto), "last": max(auto.values(), default=0)}, "map": await self._geo(host, h0, okip, blk, isauto), "direct": direct,
                "open": [{**o, **tag(o["ip"])} for o in (h.get("open") or {}).values()], "last": h.get("last") or 0, "channels": dict((h.get("chan") or Counter()).most_common(20)), "firewall": fw}
