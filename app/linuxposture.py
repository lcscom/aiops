"""2.74.0 Linux 노출 점검 — 에이전트가 1시간마다 읽어 보낸 설정을 판정. 고치는 명령은 보여 주기만 하고 실행하지 않는다.
형식: 'AIOPS1 이름=값;이름=값;…' 한 줄(rsyslog·journald 모두 통과). 값에는 ; = 가 들어가지 않는다."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .winposture import RISKY

RX = re.compile(r"^AIOPS1 ")
LV = {"bad": 0, "warn": 1, "info": 2}


def _int(v: Any) -> int | None:
    return int(v) if re.fullmatch(r"\d{1,9}", str(v or "")) else None


def _pub(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0].strip("[]")).is_global
    except ValueError:
        return False


def parse(msg: str) -> dict[str, Any] | None:
    """한 줄 → 정리된 점검 결과"""
    if not RX.match(msg):
        return None
    k = dict(x.split("=", 1) for x in msg[7:].split(";") if "=" in x)
    L = lambda n, m=60: [x[:120] for x in k.get(n, "").split(",") if x][:m]   # noqa: E731
    lis = []
    for x in L("listen", 80):                                    # 주소|포트|프로그램
        a = (x.split("|") + ["", ""])[:3]
        if _int(a[1]):
            lis.append({"addr": a[0][:45], "port": int(a[1]), "app": a[2][:40]})
    users = []
    for x in L("users"):                                         # 이름|관리자 0·1|비밀번호 나이(일)
        a = (x.split("|") + ["", ""])[:3]
        users.append({"name": a[0], "admin": a[1] == "1", "pwage": _int(a[2])})
    keys = [{"user": a[0], "fp": a[1]} for x in L("keys", 100) if len(a := x.split("|")) == 2]
    s = {n[4:]: v[:80].lower() for n, v in k.items() if n.startswith("ssh_")}
    return clean({"linux": 1, "os": k.get("os", ""), "kernel": k.get("kern", ""), "up": _int(k.get("up")), "ips": L("ips"), "ssh": s, "sshon": k.get("sshon") == "1", "listen": lis, "fw": k.get("fw", ""), "users": users, "keys": keys,
                  "admins": L("admins"), "uid0": L("uid0"), "nopw": L("nopw"), "nopasswd": L("nopasswd"), "sec": _int(k.get("sec")), "reboot": k.get("reboot") == "1", "f2b": k.get("f2b", ""), "f2bn": _int(k.get("f2bn")),
                  "cron": L("cron"), "preload": k.get("preload", "")[:200], "err": L("err")})


def clean(p: dict) -> dict[str, Any]:
    """저장했다가 다시 읽을 때도 같은 모양"""
    d = {"linux": 1, "os": "", "kernel": "", "up": None, "ips": [], "ssh": {}, "sshon": False, "listen": [], "fw": "", "users": [], "keys": [], "admins": [], "uid0": [], "nopw": [], "nopasswd": [], "sec": None, "reboot": False,
         "f2b": "", "f2bn": None, "cron": [], "preload": "", "err": []}
    return {k: p.get(k) if isinstance(p.get(k), type(v)) or v is None else v for k, v in d.items()} | {"linux": 1}


def _open(p: dict) -> list[dict]:
    """다른 장비에서 닿을 수 있는 주소로 듣는 포트(루프백 제외) — 방화벽 규칙은 계산하지 않음"""
    out: dict[int, dict] = {}
    for x in p["listen"]:
        a = x["addr"].split("%")[0].strip("[]")
        if a.startswith("127.") or a == "::1":
            continue
        out.setdefault(x["port"], x)
    return [out[k] for k in sorted(out)]


def view(p: dict) -> dict[str, Any]:
    return {**p, "open": [{**x, "risky": RISKY.get(x["port"], "")} for x in _open(p)], "pub": [i for i in p["ips"] if _pub(i)], "nkeys": len(p["keys"])}


def risks(p: dict, attacked: bool, exposed: list[str], keyonly: str, noroot: str, f2b: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    add = lambda k, lv, t, y, cmd="": out.append({"key": k, "level": lv, "title": t, "why": y, "cmd": cmd})   # noqa: E731
    v, s = view(p), p["ssh"]
    pub, hot = bool(v["pub"]), bool(v["pub"]) or attacked
    pw = s.get("passwordauthentication") == "yes" or s.get("kbdinteractiveauthentication") == "yes"
    exp = {u.lower() for u in exposed}
    if p["uid0"]:
        add("uid0", "bad", f"root 와 같은 권한(UID 0)의 다른 계정: {', '.join(p['uid0'])}", "침입자가 뒷문으로 만드는 대표적인 방법입니다. 직접 만든 계정이 아니면 침입을 의심하세요", "getent passwd " + " ".join(p["uid0"]) + "   # 확인만")
    if p["preload"]:
        add("preload", "bad", f"모든 프로그램에 끼어드는 라이브러리 설정(/etc/ld.so.preload): {p['preload']}", "보안 제품이 쓰기도 하지만 침입을 숨기는 데 자주 쓰입니다. 설치한 제품의 파일인지 확인하세요", "cat /etc/ld.so.preload; (dpkg -S $(cat /etc/ld.so.preload) || rpm -qf $(cat /etc/ld.so.preload)) 2>/dev/null   # 확인만")
    if p["nopw"]:
        add("nopw", "bad", f"비밀번호가 비어 있는 계정: {', '.join(p['nopw'])}", "이름만 알면 콘솔이나 su 로 들어올 수 있습니다", "\n".join(f"sudo passwd -l {u}" for u in p["nopw"] if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", u)))
    if s and p["sshon"]:
        if s.get("permitemptypasswords") == "yes":
            add("ssh-empty", "bad", "SSH 가 빈 비밀번호를 허용함", "비밀번호 없는 계정으로 바로 들어올 수 있습니다", "sudo sed -i 's/^\\s*PermitEmptyPasswords.*/PermitEmptyPasswords no/I' /etc/ssh/sshd_config && sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd)")
        if s.get("permitrootlogin") == "yes" and pw:
            add("ssh-root", "bad" if hot else "warn", "SSH 에서 root 를 비밀번호로 로그인할 수 있음", "모든 서버에 있는 이름이라 비밀번호만 맞으면 바로 전체 권한입니다. 일반 계정으로 들어온 뒤 sudo 를 쓰세요", noroot)
        if pw:
            nk = "" if p["keys"] else " 아직 등록된 SSH 키가 없으니 키를 먼저 등록하세요"
            add("ssh-pw", "bad" if attacked else "warn" if pub else "info", "SSH 가 비밀번호 로그인을 받음", f"비밀번호를 받는 서버는 대입 공격이 통합니다.{' 지금 외부에서 시도하고 있습니다.' if attacked else ''} 키 로그인으로 바꾸고 비밀번호를 끄세요.{nk}", keyonly)
            if attacked and p["f2b"] != "on":
                add("ssh-block", "info", "SSH 자동 차단(fail2ban)이 없음", "3번 실패한 주소를 서버가 스스로 7일간 막습니다. 비밀번호를 끄면 필요성은 낮습니다", f2b)
    if p["f2b"] == "off":
        add("f2b-off", "warn", "fail2ban 이 설치돼 있지만 SSH 를 지키지 않음", "서비스가 멈췄거나 sshd 항목이 꺼져 있습니다", "sudo systemctl status fail2ban --no-pager; sudo fail2ban-client status")
    if p["fw"] == "none":
        bad = [x for x in v["open"] if x["risky"]]
        names = ", ".join(str(x["port"]) + "(" + x["risky"] + ")" for x in bad) or ", ".join(str(x["port"]) for x in v["open"][:8]) or "열린 포트"
        t = f"공인 IP 로 {names} 가 그대로 닿습니다." if pub else "같은 망의 모든 장비가 열린 포트에 닿습니다."
        add("fw", "bad" if pub and bad else "warn" if pub else "info", "서버 방화벽이 없음", t + " NSX 나 앞단 장비가 막는지는 여기서 알 수 없습니다", _fw(p, s))
    known = [u for u in p["users"] if u["name"].lower() in exp and (u["pwage"] or 0) > 90]
    if known and pw:
        add("pwage", "bad" if attacked else "warn", f"공격자가 아는 계정의 오래된 비밀번호: {', '.join(u['name'] + '(' + str(u['pwage']) + '일)' for u in known)}", "이름이 알려져 비밀번호만 남았습니다. 다른 곳에서 쓰지 않는 14자 이상으로 바꾸세요", "\n".join(f"sudo passwd {u['name']}" for u in known if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", u["name"])))
    if p["sec"]:
        add("patch", "warn", f"설치하지 않은 보안 업데이트 {p['sec']}개", "알려진 취약점이 남아 있습니다. 서비스가 다시 시작될 수 있으니 시간을 정해 설치하세요", "sudo apt-get update && sudo apt-get upgrade   # RHEL 계열: sudo dnf upgrade --security")
    if p["reboot"]:
        add("reboot", "info", "업데이트를 마치려면 재부팅이 필요함", "재부팅 전까지 이전 커널이나 라이브러리로 돕니다")
    return sorted(out, key=lambda r: LV[r["level"]])


def _fw(p: dict, s: dict) -> str:
    ports = [x for x in re.split(r"[ ,|]+", s.get("port", "")) if x.isdigit()] or ["22"]
    if re.search(r"ubuntu|debian", p["os"], re.I):
        return ("# vCenter 콘솔을 먼저 열어 두세요. SSH 포트를 먼저 허용하고 켭니다\nsudo apt-get install -y ufw\n" + "\n".join(f"sudo ufw allow {q}/tcp" for q in ports)
                + "\n# 이 서버가 외부에 제공하는 다른 포트도 여기서 허용(예: sudo ufw allow 443/tcp)\n# 접속이 끊겨도 10분 뒤 저절로 꺼짐\nsudo systemd-run --on-active=10min --unit=ufw-rollback /usr/sbin/ufw disable\nsudo ufw --force enable\n"
                "# 새 창으로 접속되면 10분 안에 실행\nsudo systemctl stop ufw-rollback.timer")
    return ("# vCenter 콘솔을 먼저 열어 두세요\nsudo dnf install -y firewalld\n" + "\n".join(f"sudo firewall-offline-cmd --add-port={q}/tcp" for q in ports)
            + "\n# 이 서버가 외부에 제공하는 다른 포트도 여기서 허용(예: sudo firewall-offline-cmd --add-port=443/tcp)\n# 접속이 끊겨도 10분 뒤 저절로 멈춤\nsudo systemd-run --on-active=10min --unit=fw-rollback /usr/bin/systemctl stop firewalld\n"
            "sudo systemctl enable --now firewalld\n# 새 창으로 접속되면 10분 안에 실행\nsudo systemctl stop fw-rollback.timer")


def changes(a: dict, b: dict) -> list[tuple[str, str]]:
    """이전 점검 → 이번 점검에서 나빠지거나 새로 생긴 것"""
    out = []
    ka = {(x["user"], x["fp"]) for x in a["keys"]}
    for x in b["keys"]:
        if (x["user"], x["fp"]) not in ka and "keys" not in a["err"]:
            out.append(("error", f"SSH 로그인 키 추가: {x['user']} · {x['fp']}"))
    new = [u for u in b["admins"] if u not in a["admins"]]
    if new:
        out.append(("error", f"관리자 추가: {', '.join(new[:5])}"))
    if set(b["uid0"]) - set(a["uid0"]):
        out.append(("critical", f"UID 0 계정 추가: {', '.join(sorted(set(b['uid0']) - set(a['uid0'])))}"))
    if b["preload"] and b["preload"] != a["preload"]:
        out.append(("critical", f"/etc/ld.so.preload 변경: {b['preload']}"))
    if a["fw"] not in ("", "none") and b["fw"] == "none":
        out.append(("error", f"서버 방화벽이 꺼짐({a['fw']})"))
    for k, bad, t in (("passwordauthentication", "yes", "SSH 비밀번호 로그인이 켜짐"), ("permitrootlogin", "yes", "SSH root 로그인이 허용됨"), ("permitemptypasswords", "yes", "SSH 빈 비밀번호가 허용됨")):
        if a["ssh"].get(k) and a["ssh"][k] != bad and b["ssh"].get(k) == bad:
            out.append(("error", t))
    pa = {x["port"] for x in _open(a)}
    n = [x for x in _open(b) if x["port"] not in pa and x["port"] < 32768] if "listen" not in a["err"] else []
    if n:
        out.append(("warning", f"새로 열린 포트: {', '.join(str(x['port']) + ('(' + x['app'] + ')' if x['app'] else '') for x in n[:8])}"))
    c = [x for x in b["cron"] if x not in a["cron"]]
    if c:
        out.append(("warning", f"예약 작업 추가: {', '.join(c[:5])}"))
    if a["f2b"] == "on" and b["f2b"] != "on":
        out.append(("warning", "SSH 자동 차단(fail2ban)이 멈춤"))
    return out
