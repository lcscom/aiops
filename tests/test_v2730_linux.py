"""2.73.0 Linux(SSH) 로그인·침입 — 실제 OpenSSH·shadow-utils·sudo 문장"""
import asyncio
import time

from app import linuxsec as LX
from app.agents import normalize
from test_v2550_threatmap import _hub
from test_v2610_windows import _ok

A, B = "185.220.101.5", "45.155.205.7"


def _j(ident, msg, pid=100, host="db01", ts=None):
    f, ev, _ = normalize({"MESSAGE": msg, "PRIORITY": "6", "SYSLOG_IDENTIFIER": ident, "_PID": str(pid), "SYSLOG_PID": str(pid), "aiops_host": host, "aiops_kind": "vm", "aiops_os": "linux",
                          "_SOURCE_REALTIME_TIMESTAMP": str(int((ts or time.time()) * 1e6))}, "10.0.0.2", lambda s: "info")
    assert f == "journald"
    return ev


def _alerts(e):
    return [x for x in e.events if x.attrs.get("win_synthetic")]


def test_ssh_bruteforce_then_takeover(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    for i in range(30):
        w.handle(_j("sshd", f"Failed password for invalid user oracle from {A} port {4000 + i} ssh2", 200 + i))
        assert w.handle(_j("sshd", f"Connection closed by invalid user oracle {A} port {4000 + i} [preauth]", 200 + i)) is None       # 같은 연결을 두 번 세지 않음
    w.handle(_j("sshd-session", f"message repeated 3 times: [ Failed password for root from {A} port 5000 ssh2]", 300))
    w.handle(_j("sshd-session", f"Accepted password for root from {A} port 5001 ssh2", 301))
    d = asyncio.run(w.detail("db01"))
    assert d["os"] == "linux" and d["attackers"][0]["n"] == 33 and set(d["attackers"][0]["users"]) == {"oracle", "root"}
    assert d["logins"][0]["sev"] == "critical" and d["logins"][0]["msg"].startswith("SSH 비밀번호") and len(d["open"]) == 1
    a = _alerts(e)
    assert {"brute-force", "account-takeover"} <= {x.attrs["category"] for x in a} and all(x.message.startswith("Linux db01: ") for x in a)
    k = {r["key"]: r for r in d["risks"]}
    assert k["ssh-root"]["level"] == "bad" and k["ssh-pw"]["level"] == "bad" and "sshd -t" in k["ssh-pw"]["cmd"] and "ssh-block" in k
    w.handle(_j("sshd-session", "pam_unix(sshd:session): session closed for user root", 999))                                       # 다른 연결의 종료
    assert w.hosts["db01"]["open"]
    w.handle(_j("sshd-session", "pam_unix(sshd:session): session closed for user root", 301))
    assert not w.hosts["db01"]["open"]
    assert "linux" in h.cur[A][3] and "windows" not in h.cur[A][3]


def test_username_cannot_forge_source(tmp_path):
    """계정 이름에 ' from 1.2.3.4 port 1' 을 넣어 남의 주소를 공격자로 만들 수 없어야 함"""
    _, h = _hub(tmp_path)
    for m in (f"Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from {A} port 22 ssh2", f"Connection closed by invalid user x 8.8.8.8 port 1 {A} port 22 [preauth]"):
        assert LX.decode(_j("sshd", m), __import__("app.winsec", fromlist=["_ip"])._ip)["ip"] == A
    for m in (f"Invalid user Accepted password for root from {A} port 22 ssh2 from {B} port 9", "error: maximum authentication attempts exceeded", f"Connection from {A} port 1 on 10.0.0.1 port 22"):
        assert LX.decode(_j("sshd", m), lambda s: s) is None
    ev = _j("myapp", f"Failed password for root from {A} port 1 ssh2")
    assert not LX.relevant(ev)                                                     # 다른 프로그램이 같은 문장을 남겨도 무시


def test_key_login_and_key_only_attempts(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    w.handle(_j("sshd", f"Accepted publickey for deploy from {B} port 5 ssh2: ED25519 SHA256:abc", 1))
    w.handle(_j("sshd", "Accepted publickey for deploy from 10.0.0.9 port 5 ssh2: ED25519 SHA256:abc", 2))
    for i in range(25):
        w.handle(_j("sshd", f"Disconnected from authenticating user root {A} port {i + 1} [preauth]", 50 + i))
    d = asyncio.run(w.detail("db01"))
    assert [x["ip"] for x in d["logins"] if x["ext"]] == [B] and d["attackers"][0]["n"] == 25
    assert {r["key"] for r in d["risks"]} == {"ssh-block"}                         # 비밀번호 로그인 흔적이 없으면 '비밀번호를 끄세요' 라고 하지 않음
    assert [x.attrs["category"] for x in _alerts(e)].count("external-login") == 1


def test_risks_update_at_once_and_trusted_admin_is_quiet(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 5 ssh2", 1))
    assert not asyncio.run(w.detail("db01"))["risks"]
    w.handle(_j("sshd", f"Accepted password for kim from {B} port 6 ssh2", 2))      # 60초 안이라도 방식이 다르면 기록하고, 점검에 바로 반영
    d = asyncio.run(w.detail("db01"))
    assert {x["msg"] for x in d["logins"]} == {"SSH 키", "SSH 비밀번호"} and d["risks"][0]["key"] == "ssh-pw"
    asyncio.run(w.set_trust("db02", B, True, "me"))
    for host in ("db01", "db02"):
        w.handle(_j("sshd", f"Accepted publickey for kim from {B} port 7 ssh2", 3, host))
        w.handle(_j("crontab", "(root) REPLACE (root)", 4, host))
    sev = {k: [x["sev"] for x in asyncio.run(w.detail(k))["events"]] for k in ("db01", "db02")}
    assert sev == {"db01": ["error"], "db02": ["warning"]}


def test_account_changes_and_sudo(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    T = [("useradd", "new user: name=svc1, UID=998, GID=998, home=/nonexistent, shell=/usr/sbin/nologin, from=none", "info"),
         ("useradd", "new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash, from=/dev/pts/0", "error"),
         ("usermod", "add 'eve' to group 'sudo'", "error"), ("gpasswd", "user eve added by root to group docker", "error"), ("userdel", "delete user 'bob'", "warning"),
         ("sudo", "     eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/bash", "error"),
         ("sudo", "    kim : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/systemctl stop fluent-bit", "warning"),
         ("passwd", "pam_unix(passwd:chauthtok): password changed for kim", "warning"), ("crontab", "(root) REPLACE (root)", "warning")]
    for i, m, _ in T:
        w.handle(_j(i, m))
    assert w.handle(_j("sudo", "    kim : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update")) is not None      # 원문은 남기되 표에는 올리지 않음
    d = asyncio.run(w.detail("db01"))
    assert sorted(x["sev"] for x in d["events"]) == sorted(s for *_, s in T)
    assert len([x for x in _alerts(e) if x.attrs["category"] == "host-tamper"]) == 4      # 고유번호가 없는 Linux 도 서로 다른 변경은 따로 알림


def test_rdp_over_nla_is_listed_for_internal_and_external(tmp_path):
    """NLA 는 유형 3 → 유형 10 순서로 남음. VPN·내부 주소의 접속이 표에서 빠지던 문제(실제 Windows 에서 확인)"""
    _, h = _hub(tmp_path)
    w = h.win
    for ip in ("10.0.0.9", B):
        w.handle(_ok(ip, "kim", "3"))
        w.handle(_ok(ip, "kim", "10"))
    w.handle(_ok("10.0.0.8", "kim", "3"))                                          # 파일 공유만 한 내부 주소는 그대로 뺌
    w.handle(_ok("10.0.0.7", "kim", "7"))
    assert {(x["ip"], x["msg"]) for x in asyncio.run(w.detail("web01"))["logins"]} == {("10.0.0.9", "원격 데스크톱"), (B, "원격 데스크톱"), ("10.0.0.7", "원격 데스크톱(다시 연결)")}


def test_overview_mixes_os_and_engine_gate(tmp_path):
    e, h = _hub(tmp_path)
    w = h.win
    w.handle(_ok())
    w.handle(_j("sshd", f"Accepted password for kim from {B} port 5 ssh2", 1))
    o = {x["host"]: x for x in asyncio.run(w.overview())["hosts"]}
    assert o["web01"]["os"] == "windows" and o["db01"]["os"] == "linux" and {r["key"] for r in o["db01"]["risks"]} == {"ssh-pw"} and o["db01"]["risks"][0]["level"] == "warn"
    t = asyncio.run(h.todo.items())
    assert any(x["key"] == "win:db01:ssh-pw" for x in t) and not any("noposture" in x["key"] and "db01" in x["key"] for x in t)
    from app.engine import linux_login
    assert linux_login(_j("sshd", "x")) and not linux_login(_j("cron", "x"))
