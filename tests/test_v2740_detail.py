"""2.74.0 접속 한 건·주소 한 개의 상세, Linux 노출 점검, 꾸며 낸 로그 거르기"""
import asyncio
import time

from app import linuxposture as LP
from app.agents import normalize
from test_v2550_threatmap import _hub
from test_v2610_windows import _ev, _ok
from test_v2730_linux import A, B, _j

LINE = ("AIOPS1 os=Ubuntu 24.04 LTS;kern=6.8.0;up=12;ips=8.8.8.8,10.0.0.5;ssh_passwordauthentication=yes;ssh_kbdinteractiveauthentication=no;ssh_permitrootlogin=yes;ssh_permitemptypasswords=no;ssh_port=22;sshon=1;"
        "listen=0.0.0.0|22|sshd,127.0.0.1|5432|postgres,[::]|6379|redis-server,127.0.0.53%lo|53|systemd-resolve;fw=none;admins=kim;uid0=;nopw=;users=kim|1|400,root|1|10;keys=kim|abcdefgh12345678;nopasswd=;sec=3;reboot=1;cron=/etc/cron.d/x;err=;")


def _post(w, line, ts, host="db01", uid="0", comm="logger"):
    _, ev, _ = normalize({"MESSAGE": line, "PRIORITY": "5", "SYSLOG_IDENTIFIER": "aiops-posture", "_UID": uid, "_COMM": comm, "aiops_host": host, "aiops_kind": "vm", "aiops_os": "linux",
                          "_SOURCE_REALTIME_TIMESTAMP": str(int(ts * 1e6))}, "10.0.0.2", lambda s: "info")
    return w.handle(ev)


def test_linux_posture_risks_and_changes(tmp_path):
    e, h = _hub(tmp_path)
    w, now = h.win, time.time()
    for i in range(3):
        for ip in (A, B):
            w.handle(_j("sshd", f"Failed password for kim from {ip} port {i + 1} ssh2", 10 * i + len(ip)))
    w.handle(_j("sshd", "Accepted publickey for kim from 10.0.0.9 port 5 ssh2: ED25519 SHA256:x", 500))
    _post(w, LINE, now - 100)
    d = asyncio.run(w.detail("db01"))
    k = {r["key"]: r for r in d["risks"]}
    assert k["ssh-root"]["level"] == k["ssh-pw"]["level"] == k["fw"]["level"] == k["pwage"]["level"] == "bad" and {"patch", "reboot", "ssh-block"} <= set(k)
    assert "6379(Redis)" in k["fw"]["why"] and "5432" not in k["fw"]["why"] and "ufw allow 22/tcp" in k["fw"]["cmd"] and k["fw"]["cmd"].index("ufw allow") < k["fw"]["cmd"].index("ufw --force enable")
    assert [x["port"] for x in d["posture"]["open"]] == [22, 6379] and d["posture"]["pub"] == ["8.8.8.8"]
    good = LINE.replace("ssh_passwordauthentication=yes", "ssh_passwordauthentication=no").replace("ssh_permitrootlogin=yes", "ssh_permitrootlogin=no").replace("fw=none", "fw=ufw").replace("sec=3", "sec=0").replace("reboot=1", "reboot=0")
    _post(w, good, now - 50)
    assert not asyncio.run(w.detail("db01"))["risks"]                                # 고치면 지난 기록과 상관없이 바로 사라짐
    n = len(e.events)
    _post(w, LINE.replace("keys=kim|abcdefgh12345678", "keys=kim|abcdefgh12345678,root|ZZZZZZZZ99999999").replace("admins=kim", "admins=eve,kim").replace("uid0=;", "uid0=toor;"), now - 10)
    m = " / ".join(x.message for x in e.events if x.attrs.get("category") == "exposure")
    assert len(e.events) > n and "SSH 로그인 키 추가: root" in m and "관리자 추가: eve" in m and "UID 0 계정 추가: toor" in m and "방화벽이 꺼짐(ufw)" in m and "비밀번호 로그인이 켜짐" in m
    asyncio.run(w.flush())
    from app.winsec import WinSec
    w2 = WinSec(h)
    asyncio.run(w2.load())
    assert w2.posture["db01"][1] == w.posture["db01"][1]                             # 재시작해도 같은 값
    t = asyncio.run(h.todo.items())
    assert any(x["key"] == "win:db01:uid0" for x in t)


def test_forged_journal_lines_are_ignored(tmp_path):
    """일반 사용자가 logger -t sshd 로 넣은 로그인·점검 결과를 믿지 않음"""
    _, h = _hub(tmp_path)
    w = h.win

    def j(ident, msg, uid, comm):
        return normalize({"MESSAGE": msg, "PRIORITY": "6", "SYSLOG_IDENTIFIER": ident, "_UID": uid, "_COMM": comm, "aiops_host": "db01", "aiops_kind": "vm", "aiops_os": "linux"}, "1.1.1.1", lambda s: "info")[1]
    ok = f"Accepted password for root from {A} port 1 ssh2"
    w.handle(j("sshd", ok, "1000", "logger"))
    w.handle(j("sudo", " kim : user NOT in sudoers ; TTY=x ; PWD=/ ; USER=root ; COMMAND=/bin/sh", "1000", "logger"))
    _post(w, LINE, time.time(), uid="1000")
    assert "db01" not in w.hosts and not w.posture
    w.handle(j("sshd", ok, "0", "sshd"))
    w.handle(j("sudo", " kim : user NOT in sudoers ; TTY=x ; PWD=/ ; USER=root ; COMMAND=/bin/sh", "1000", "sudo"))
    d = asyncio.run(w.detail("db01"))
    assert len(d["sessions"]) == 1 and len(d["events"]) == 1


def test_sudo_phrase_inside_command_is_not_a_violation(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_j("sudo", "  kim : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/logger eve : user NOT in sudoers ; x"))
    assert not asyncio.run(h.win.detail("db01"))["events"]


def test_sessions_pair_and_changes(tmp_path):
    _, h = _hub(tmp_path)
    w, t = h.win, time.time() - 500
    w.handle(_j("sshd", f"Accepted password for kim from {B} port 5 ssh2", 11, ts=t))
    w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 6 ssh2", 12, ts=t + 10))
    w.handle(_j("useradd", "new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash, from=x", 20, ts=t + 60))
    w.handle(_j("sshd", "pam_unix(sshd:session): session closed for user kim", 12, ts=t + 30))
    w.handle(_j("sshd", "pam_unix(sshd:session): session closed for user kim", 11, ts=t + 120))
    w.handle(_j("useradd", "new user: name=bob, UID=1003, GID=1003, home=/home/bob, shell=/bin/bash, from=x", 21, ts=t + 300))
    s = {x["msg"]: x for x in asyncio.run(w.detail("db01"))["sessions"]}
    a, b = s["SSH 비밀번호"], s["SSH 키"]
    assert round(a["end"] - a["ts"]) == 120 and round(b["end"] - b["ts"]) == 20       # 같은 계정·주소의 동시 접속도 번호로 구분
    assert a["nchg"] == 1 and "eve" in a["changes"][0]["msg"] and b["nchg"] == 0
    L = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    w.handle(_ok(A, "Kim", ts=t))
    w.handle(_ev(4732, ["-", "S-1-5-21-1", "Administrators", "Builtin", "S-1-5-32-544", "S", "kim", "WEB01", "0x1", "-"], ts=t + 5))
    w.handle(_ev(24, ["WEB01\\Kim", "2", A], ts=t + 60, ch=L, prov="x"))
    x = asyncio.run(w.detail("web01"))["sessions"]
    assert len(x) == 1 and round(x[0]["end"] - x[0]["ts"]) == 60 and x[0]["nchg"] == 1
    w.handle(_ok(B, "Kim"))
    assert asyncio.run(w.detail("web01"))["sessions"][0]["open"]


def test_ip_across_servers(tmp_path):
    _, h = _hub(tmp_path)
    w = h.win
    for i, host in enumerate(("db01", "db01", "db02")):
        w.handle(_j("sshd", f"Failed password for {('root', 'kim', 'kim')[i]} from {A} port {i + 1} ssh2", i, host))
    w.handle(_j("sshd", f"Accepted password for kim from {A} port 9 ssh2", 9, "db02"))
    r = asyncio.run(w.by_ip(A, 840))
    assert [x["host"] for x in r] == ["db02", "db01"] and r[0]["ok"][0]["user"] == "kim" and r[1]["fail"] == 2 and set(r[1]["users"]) == {"root", "kim"}


def test_parse_is_strict():
    assert LP.parse("hello") is None
    p = LP.parse("AIOPS1 listen=junk,0.0.0.0|x|y;sec=abc;users=|||;")
    assert p["listen"] == [] and p["sec"] is None
