"""2.73.0 Linux 서버 로그인·침입 해석 — journald(Fluent Bit)·rsyslog 로 들어온 sshd·sudo·계정 관리 메시지를 winsec 과 같은 모양으로.
문장은 OpenSSH auth.c/auth2.c, shadow-utils, pam_unix 의 고정 영문 형식이며 서버 언어와 무관하다.
주소는 문장 끝에서 읽는다: 계정 이름은 공격자가 정하므로 'x from 1.2.3.4 port 1' 같은 이름으로 다른 주소를 끼워 넣을 수 있다."""
from __future__ import annotations

import re
from typing import Any

from .agents import LOGIN_IDENTS as IDENTS

BYUSER = {"sudo", "su", "passwd", "gpasswd", "crontab"}          # 일반 사용자가 실행하는 프로그램 — 나머지는 root 로만 돎
TAIL = r"from (\S+) port \d+(?: ssh2)?(?:: .*)?$"
FAIL = re.compile(r"^Failed (password|keyboard-interactive(?:/\S+)?) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2)?$")
OK = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: .*)?$")
PRE = re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port \d+ \[preauth\]$")
REPEAT = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
HOW = {"publickey": "SSH 키", "password": "SSH 비밀번호", "keyboard-interactive/pam": "SSH 비밀번호", "gssapi-with-mic": "SSH Kerberos", "hostbased": "SSH 호스트"}
NEWUSER = re.compile(r"^new user: name=([^,]+), UID=(\d+),.*?shell=([^,]+)")
ADM = {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd", "libvirt"}
RISKY = re.compile(r"authorized_keys|/etc/(?:shadow|sudoers|ld\.so\.preload)|visudo|/dev/tcp/|base64 (?:-d|--decode)|\b(?:nc|ncat)\b.* -[a-z]*e\b|xmrig|history -c|"
                   r"(?:ufw disable|iptables -F|nft flush|setenforce 0)|systemctl (?:stop|disable|mask) \S*(?:ufw|firewalld|auditd|fluent-bit|fail2ban|rsyslog)", re.I)
COMMAND = re.compile(r"^\s*(\S+) : .*?\bUSER=(\S+) ; (?:.*?; )?COMMAND=(.*)$")


def ident_of(ev) -> tuple[str, str, str]:
    """→ (프로그램, pid, 본문). journald 는 'sshd[12]: 본문', rsyslog 는 attrs.app 에 프로그램 이름"""
    a, m = ev.attrs, ev.message or ""
    i = str(a.get("ident") or "")
    if i:
        x = re.match(re.escape(i) + r"(?:\[(\d+)\])?: ", m)
        return i, (x.group(1) or "") if x else "", m[x.end():] if x else m
    return str(a.get("app") or ""), str(a.get("procid") or ""), m


def relevant(ev) -> bool:
    return ev.source in ("vm", "baremetal") and "EventID" not in ev.attrs and str(ev.attrs.get("ident") or ev.attrs.get("app") or "") in IDENTS


def genuine(ev) -> bool:
    """journald 는 보낸 프로세스의 UID·이름을 커널에서 받아 붙인다. 일반 사용자가 logger 로 'Accepted password …' 를 꾸며 넣은 것은 버림(rsyslog 방식에는 이 값이 없어 그대로 믿음)"""
    a = ev.attrs
    i = str(a.get("ident") or "")
    if i in BYUSER:
        return a["comm"] == i if a.get("comm") else a.get("uid", "0") == "0"          # 2.78.0 이름을 읽기 전에 끝난 프로세스(UID 만 있음)는 확인할 수 없으므로 믿지 않음
    return a.get("uid", "0") == "0"


def _k(kind: str, title: str, detail: str, sev: str, user: str = "") -> dict[str, Any]:
    return {"kind": kind, "eid": 0, "user": user, "ip": "", "title": title, "detail": detail[:300], "sev": sev}


def decode(ev, clean_ip) -> dict[str, Any] | None:
    if not genuine(ev):
        return None
    ident, pid, m = ident_of(ev)
    m, n = m.strip(), 1
    if ident.startswith("sshd"):
        r = REPEAT.match(m)
        if r:
            n, m = min(int(r.group(1)), 1000), r.group(2).strip()
        x = FAIL.match(m)
        if x and clean_ip(x.group(4)):
            return {"kind": "fail", "eid": 0, "user": x.group(3)[:80], "ip": clean_ip(x.group(4)), "how": "SSH", "why": "없는 계정" if x.group(2) else "비밀번호 틀림", "n": n, "pid": pid, "ssh": True}
        x = PRE.match(m)
        if x and clean_ip(x.group(3)):                  # 비밀번호를 받지 않는 서버는 'Failed password' 가 없음 — 인증 전에 끊긴 시도로 셈
            return {"kind": "fail", "eid": 0, "user": x.group(2)[:80], "ip": clean_ip(x.group(3)), "how": "SSH", "why": "없는 계정" if x.group(1) == "invalid" else "인증 전 끊김", "n": 1, "pid": pid, "pre": True, "ssh": True}
        x = OK.match(m)
        if x:
            return {"kind": "login", "eid": 0, "user": x.group(2), "ip": clean_ip(x.group(3)), "how": HOW.get(x.group(1), f"SSH {x.group(1)}"), "session": pid, "rdp": True, "ssh": True}
        x = re.match(r"^pam_unix\(sshd:session\): session closed for user (\S+)", m)
        if x:
            return {"kind": "logoff", "eid": 0, "user": x.group(1), "session": pid, "ip": "", "how": ""}
        return None
    if ident == "sudo":
        if re.match(r"^\S+ : (?:user NOT in sudoers|command not allowed|user NOT authorized on host) ;", m):      # 명령 글자에 같은 문구를 넣어도 속지 않게 자리를 고정
            return _k("sudo", "권한 없는 sudo 시도", re.sub(r"\s+", " ", m), "error", m.split(" : ")[0].strip())
        x = re.match(r"^\s*(\S+) : (\d+) incorrect password attempts?", m)
        if x:
            return _k("sudo", "sudo 비밀번호 틀림", f"{x.group(1)} {x.group(2)}회", "warning", x.group(1))
        x = COMMAND.match(m)
        if x and RISKY.search(x.group(3)):
            return _k("sudo", "주의할 관리자 명령", x.group(3), "warning", x.group(1))
        return None
    if ident == "useradd":
        x = NEWUSER.match(m)
        if x:
            svc = bool(re.search(r"nologin|/false$", x.group(3).strip()))
            return _k("account", "서비스 계정 생성" if svc else "계정 생성", f"{x.group(1)} (UID {x.group(2)})", "info" if svc else "error")
        x = re.match(r"^add '([^']+)' to group '([^']+)'", m)
        return _k("group", "그룹 구성원 추가", f"{x.group(2)} ← {x.group(1)}", "error" if x.group(2) in ADM else "info") if x else None
    if ident == "userdel":
        x = re.match(r"^delete user '([^']+)'", m)
        return _k("account", "계정 삭제", x.group(1), "warning") if x else None
    if ident == "usermod":
        x = re.match(r"^add '([^']+)' to group '([^']+)'", m)
        if x:
            return _k("group", "그룹 구성원 추가", f"{x.group(2)} ← {x.group(1)}", "error" if x.group(2) in ADM else "warning")
        x = re.match(r"^change user '([^']+)' (UID|shell|password)\b(.*)", m)
        return _k("account", "계정 변경", f"{x.group(1)} {x.group(2)}{x.group(3)}", "error" if x.group(2) == "UID" and "to '0'" in x.group(3) else "warning") if x else None
    if ident == "gpasswd":
        x = re.match(r"^user (\S+) added by (\S+) to group (\S+)", m)
        return _k("group", "그룹 구성원 추가", f"{x.group(3)} ← {x.group(1)}", "error" if x.group(3) in ADM else "warning", x.group(2)) if x else None
    if ident in ("passwd", "chpasswd"):
        x = re.match(r"^pam_unix\(\w+:chauthtok\): password changed for (\S+)", m)
        return _k("account", "비밀번호 변경", x.group(1), "warning") if x else None
    if ident == "crontab":
        x = re.match(r"^\((\S+)\) REPLACE \((\S+)\)", m)
        return _k("task", "예약 작업(crontab) 변경", x.group(2), "warning", x.group(1)) if x else None
    if ident == "su":
        x = re.match(r"^FAILED SU \(to (\S+)\) (\S+)", m)
        return _k("sudo", "su 실패", f"{x.group(2)} → {x.group(1)}", "warning", x.group(2)) if x else None
    return None


NOROOT = "# 일반 계정으로 접속과 sudo 가 되는지 먼저 확인\nprintf 'PermitRootLogin no\\n' | sudo tee /etc/ssh/sshd_config.d/00-aiops-noroot.conf >/dev/null\nsudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd)\nsudo sshd -T | grep -i ^permitrootlogin"
KEYONLY = ("# 1. 먼저 이 서버에 SSH 키로 로그인되는지 새 창에서 확인하세요. 지금 창은 닫지 마세요\n"
           "sudo install -m 600 /dev/stdin /etc/ssh/sshd_config.d/00-aiops-keyonly.conf <<'EOF'\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nEOF\n"
           "# 2. 문법 검사를 통과할 때만 적용\nsudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd)\n"
           "# 3. 실제로 꺼졌는지 확인(둘 다 no 여야 함. yes 면 오래된 OS 이므로 /etc/ssh/sshd_config 를 직접 고치세요)\nsudo sshd -T | grep -iE '^(passwordauthentication|kbdinteractiveauthentication)'\n"
           "# 되돌리기: sudo rm /etc/ssh/sshd_config.d/00-aiops-keyonly.conf && (sudo systemctl reload ssh || sudo systemctl reload sshd)")
FAIL2BAN = ("# Debian·Ubuntu (RHEL 계열은 EPEL 저장소의 fail2ban)\nsudo apt-get install -y fail2ban\n"
            "sudo tee /etc/fail2ban/jail.d/aiops-sshd.local >/dev/null <<'EOF'\n[sshd]\nenabled = true\nbackend = systemd\nmaxretry = 3\nfindtime = 1d\nbantime = 7d\n"
            "ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16\nEOF\n"
            "sudo fail2ban-client -t && sudo systemctl enable --now fail2ban && sudo systemctl restart fail2ban && sleep 3\nsudo fail2ban-client status sshd\n"
            "# 해제: sudo fail2ban-client set sshd unbanip <IP>")


def risks(s: dict[str, Any], direct: bool) -> list[dict[str, str]]:
    """s = 최근 7일 요약 {atk, atk_ips, pw_ext, key, root_ext, exposed}. 설정 파일이 아니라 실제 로그인 기록으로만 판단"""
    out: list[dict[str, str]] = []
    add = lambda k, lv, t, y, cmd="": out.append({"key": k, "level": lv, "title": t, "why": y, "cmd": cmd})   # noqa: E731
    if s["root_ext"]:
        add("ssh-root", "bad", f"외부에서 root 로 직접 SSH 로그인({s['root_ext']}회)", "모든 서버에 있는 이름이라 비밀번호나 키만 맞으면 바로 전체 권한입니다. 일반 계정으로 들어온 뒤 sudo 를 쓰세요", NOROOT)
    if s["pw_ext"]:
        add("ssh-pw", "bad" if s["atk"] else "warn", f"외부에서 비밀번호로 SSH 로그인({s['pw_ext']}회)", f"비밀번호를 받는 서버는 대입 공격이 통합니다{'. 지금 외부 주소 ' + str(s['atk_ips']) + '곳이 시도하고 있습니다' if s['atk'] else ''}. 키 로그인으로 바꾸고 비밀번호를 끄세요", KEYONLY)
    elif s["atk_pw"] >= 20:
        add("ssh-pw-open", "warn", f"인터넷에서 SSH 비밀번호 시도 {s['atk_pw']}회", "비밀번호를 받는 설정이라 계속 시도합니다. " + ("키로 로그인하고 있으니 비밀번호를 꺼도 됩니다" if s["key"] else "키 로그인을 준비한 뒤 비밀번호를 끄세요"), KEYONLY)
    if s["atk"] >= 20:
        add("ssh-block", "info", "SSH 자동 차단(fail2ban)을 쓸 수 있음", "3번 실패한 주소를 서버가 스스로 7일간 막습니다. 내부 대역은 막지 않습니다. 비밀번호를 끈 서버라면 필요성은 낮습니다", FAIL2BAN)
    return sorted(out, key=lambda r: {"bad": 0, "warn": 1, "info": 2}[r["level"]])
