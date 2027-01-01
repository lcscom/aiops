#!/usr/bin/env python3
"""실제 Linux 에서 에이전트 설치 → sshd 공격·로그인·계정 변경 수집 → 고치는 명령까지 확인 (GitHub Actions ubuntu 러너 전용)
계정·sshd 설정을 바꾸므로 버리는 VM 에서만 실행한다: LINUX_E2E=1 python scripts/dev/linux-e2e.py"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if os.environ.get("LINUX_E2E") != "1":
    sys.exit("버리는 Linux VM 에서만 실행합니다(LINUX_E2E=1)")
BASE, T, bad = "http://127.0.0.1:8643", Path(tempfile.mkdtemp()), []
BADIP, ME, PW, ROOTIP = "185.220.101.5", "45.155.205.7", "Zx9kq26LmTr4", "91.240.118.9"      # 루프백에만 붙이는 시험 주소(밖으로 나가지 않음)


def ok(c, m, extra=""):
    print(("ok   " if c else "FAIL ") + m, "" if c else extra, flush=True)
    if not c:
        bad.append(m)


def sh(cmd, show=False, timeout=400):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    if show or r.returncode:
        print(f"$ {cmd[:100]}\n{(r.stdout + r.stderr)[-3000:]}", flush=True)
    return r.returncode, r.stdout + r.stderr


def api(m, p, b=None):
    r = urllib.request.Request(BASE + p, method=m, data=json.dumps(b).encode() if b is not None else None, headers={"content-type": "application/json", "x-requested-with": "aiops"})
    return json.loads(urllib.request.urlopen(r, timeout=60).read())


def wait(f, sec):
    end = time.time() + sec
    while time.time() < end:
        try:
            v = f()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            print("  …", type(e).__name__, str(e)[:120])
        time.sleep(3)
    return None


def ssh(ip, user, pw=None, key=None, cmd="true"):
    """자기 주소로 접속하면 출발지도 그 주소가 된다"""
    o = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 -o LogLevel=ERROR"
    a = f"sshpass -p '{pw}' ssh {o} -o PubkeyAuthentication=no -o PreferredAuthentications=password" if pw else f"ssh {o} -o BatchMode=yes -i {key or '/nonexistent'} -o IdentitiesOnly=yes"
    return subprocess.run(["bash", "-c", f"{a} {user}@{ip} {cmd}"], capture_output=True, text=True, timeout=60).returncode


(T / "c.yaml").write_text(f"server: {{host: 127.0.0.1, port: 8643, db_path: '{T / 'a.db'}', tls: {{enabled: false}}}}\nauth: {{enabled: false}}\ndemo: {{enabled: false}}\nsyslog: {{enabled: false}}\nllm: {{enabled: false}}\nrag: {{enabled: false}}\nconnectors: []\n")
log = open(T / "server.log", "wb")
P = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8643", "--log-level", "warning"], cwd=ROOT, stdout=log, stderr=log, env={**os.environ, "AIOPS_CONFIG": str(T / "c.yaml"), "AIOPS_ENV_FILE": str(T / "none.env")})
try:
    ok(bool(wait(lambda: urllib.request.urlopen(BASE + "/readyz", timeout=5).status == 200, 90)), "AIOps 서버 시작")
    sh("sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sshpass", timeout=300)
    sh(f"for i in {BADIP} {ME} {ROOTIP}; do sudo ip addr add $i/32 dev lo; done; printf 'PasswordAuthentication yes\\nPermitRootLogin yes\\nMaxStartups 100\\n' | sudo tee /etc/ssh/sshd_config.d/10-e2e.conf; sudo mkdir -p /run/sshd; sudo sshd -t && (sudo systemctl enable --now ssh; sudo systemctl restart ssh); ssh -V; cat /etc/os-release | head -2", True)
    r = api("POST", "/api/agents/enroll", {"kind": "vm", "days": 1})
    rc, o = sh(r["linux"], True, 600)
    ok(rc == 0, "설치 명령 성공")
    host = subprocess.check_output(["hostname", "-f"], text=True).strip()
    ok(bool(wait(lambda: any(h["os"] == "linux" for h in api("GET", "/api/security/windows")["hosts"]), 120)), "로그인 기록이 없어도 Linux 서버가 목록에 보임")
    names = [h["host"] for h in api("GET", "/api/security/windows")["hosts"]]
    host = next((n for n in names if n.split(".")[0].lower() == host.split(".")[0].lower()), names[0] if names else host)
    sh(f"sudo useradd -m -s /bin/bash e2e; echo 'e2e:{PW}' | sudo chpasswd; echo 'root:{PW}' | sudo chpasswd; sudo usermod -aG sudo e2e; ssh-keygen -q -t ed25519 -N '' -f {T}/k; sudo install -d -m 700 -o e2e /home/e2e/.ssh; sudo install -m 600 -o e2e {T}/k.pub /home/e2e/.ssh/authorized_keys")
    for i in range(6):
        ssh(BADIP, "oracle" if i % 2 else "root", "wrongpw")
    ssh(BADIP, "nobody2")                                                        # 비밀번호를 내지 않고 끊는 시도
    ok(ssh(ME, "e2e", key=f"{T}/k") == 0, "키 로그인")
    ok(ssh(ME, "e2e", PW) == 0, "비밀번호 로그인")
    ok(ssh(ROOTIP, "root", PW) == 0, "root 로그인")
    sh("sudo -u e2e sudo -n true; sudo crontab -l >/dev/null; echo '# x' | sudo crontab -", False)
    sh("sudo journalctl -t sshd -t sshd-session -t useradd -t usermod -t sudo -t crontab -t chpasswd -n 60 --no-pager -o short", True)
    g = lambda: api("GET", f"/api/security/windows/host?host={host}&hours=24")   # noqa: E731
    d = wait(lambda: (x := g()) and len([e for e in x["logins"] if e["kind"] == "login"]) >= 2 and any(e["user"] == "root" for e in x["logins"]) and any("crontab" in e["msg"] for e in x["events"]) and x, 90) or g()
    for e in d["logins"] + d["events"]:
        print("  기록", e["kind"], e["sev"], e["user"], e["ip"], e["msg"][:150])
    n = {a["ip"]: a for a in d["attackers"]}
    print("  공격", {k: (v["n"], v["users"]) for k, v in n.items()})
    ok(n.get(BADIP, {}).get("n") == 7 and set(n[BADIP]["users"]) == {"oracle", "root", "nobody2"}, "실패 횟수와 시도 계정이 실제와 같음(6 + 비밀번호 없이 끊은 1)", str(n)[:600])
    lg = [e for e in d["logins"] if e["kind"] == "login" and e["ext"]]
    ok({(e["user"], e["ip"]) for e in lg} == {("e2e", ME), ("root", ROOTIP)}, "로그인한 계정과 주소", str(lg)[:600])
    m = " | ".join(e["msg"] for e in d["events"])
    ok("계정 생성: e2e" in m and "sudo ← e2e" in m and "crontab" in m and "비밀번호 변경" in m, "계정 생성·sudo 그룹·비밀번호·예약 작업 변경", m[:800])
    k = {x["key"]: x for x in d["risks"]}
    print("  판정", [(x["level"], x["title"]) for x in d["risks"]])
    ok("ssh-root" in k, "root 외부 로그인을 위험으로 판정")
    P1 = "sudo /usr/local/lib/aiops-agent/posture.sh"
    print("\n== 노출 점검")
    sh("systemctl status aiops-posture.service aiops-posture.timer --no-pager; sudo journalctl -t aiops-posture -n 2 --no-pager -o json | cut -c1-3000", True)
    sh("sudo systemctl start aiops-posture.service", True)
    d = wait(lambda: (x := g())["posture"] and "e2e" in [u["name"] for u in x["posture"]["users"]] and x, 60) or g()
    p = d["posture"] or {}
    print("  점검", json.dumps(p, ensure_ascii=False)[:3000])
    print("  판정", [(x["level"], x["title"]) for x in d["risks"]])
    ok(p.get("ssh", {}).get("passwordauthentication") == "yes" and p["ssh"].get("permitrootlogin") == "yes" and p["sshon"], "SSH 설정 읽기")
    ok(22 in {x["port"] for x in p.get("open", [])} and any(x["app"] == "sshd" for x in p["open"]), "열린 포트와 프로그램")
    ok("e2e" in p.get("admins", []) and any(u["name"] == "e2e" and u["admin"] and u["pwage"] == 0 for u in p["users"]) and any(k["user"] == "e2e" for k in p["keys"]), "관리자·비밀번호 나이·SSH 키", str(p)[:500])
    ok(not p.get("err") and p.get("sec") is not None and p.get("fw"), "읽기 오류 없음", str(p.get("err")))
    s1 = [x for x in d["sessions"] if x["ip"] in (ME, ROOTIP)]
    ok(len(s1) == 3 and all(x["end"] for x in s1), "접속 세 건의 시작과 끝", json.dumps(d["sessions"], ensure_ascii=False)[:800])
    sh(f"sudo -u e2e logger -t sshd 'Accepted password for root from 9.9.9.9 port 1 ssh2'; sudo -u e2e logger -t aiops-posture 'AIOPS1 fw=ufw;'; sudo -u e2e logger -t sudo 'e2e : user NOT in sudoers ; USER=root ; COMMAND=/bin/sh'; ssh-keygen -q -t ed25519 -N '' -f {T}/k2; sudo install -d -m 700 /root/.ssh; cat {T}/k2.pub | sudo tee -a /root/.ssh/authorized_keys >/dev/null; sudo systemctl start aiops-posture.service")
    d = wait(lambda: (x := g()) and any("SSH 로그인 키 추가: root" in e["msg"] for e in x["events"]) and x, 60) or g()
    ok(any("SSH 로그인 키 추가: root" in e["msg"] for e in d["events"]), "새 SSH 키를 알아챔", str([e["msg"] for e in d["events"]])[:600])
    ok("9.9.9.9" not in str(d["logins"]) and d["posture"]["ssh"] and not any("sudoers" in e["msg"] for e in d["events"]), "일반 사용자가 꾸며 넣은 로그인·점검·sudo 기록을 무시")
    x = api("GET", f"/api/security/servers/changes?host={host}")["items"]
    print("  이력", [(c["what"], c["old"][:40], c["new"][:60]) for c in x])
    ok(any(c["what"] == "SSH 로그인 키 추가" and "root" in c["new"] for c in x), "설정 변경 이력에 키 추가가 남음")
    u = {h["host"]: h for h in api("GET", "/api/security/servers/account?user=e2e")["hosts"]}
    ok(u.get(host, {}).get("ok") == 2 and u[host]["admin"] and u[host]["keys"] == 1, "계정 상세", str(u)[:400])
    c = api("GET", f"/api/security/servers/triage?host={host}")["cmd"]
    rc, o = sh(c, True, 500)
    _, o = sh("sudo bash -c 'cat /root/aiops-check-*.txt'")
    print(o[:9000])
    ok(rc == 0 and o.count("=====") == 16 and "45.155.205.7" in o and "syntax error" not in o and "command not found" not in o and "invalid" not in o.split("7일 안에 바뀐 /etc")[0].lower(), "침입 확인 명령이 오류 없이 모두 실행됨", str(o.count("=====")))
    ip = api("GET", f"/api/security/threats/ip?ip={BADIP}&hours=24")["servers"]
    ok(len(ip) == 1 and ip[0]["fail"] == 7, "주소 상세에 이 서버의 시도가 모임", str(ip)[:300])
    print("\n== 포털 차단(2.78.0)")
    X, Y, SH = "91.240.118.77", "91.240.118.78", "sudo /usr/local/lib/aiops-ipblock/ip-block.sh"           # 네트워크 네임스페이스 안의 '다른 컴퓨터'
    sh(f"set -e; sudo ip netns add atk; sudo ip link add va type veth peer name vb; sudo ip link set vb netns atk; sudo ip addr add 10.99.0.1/24 dev va; sudo ip link set va up; "
       f"for c in 'addr add 10.99.0.2/24 dev vb' 'addr add {X}/32 dev vb' 'addr add {Y}/32 dev vb' 'link set vb up' 'link set lo up'; do sudo ip netns exec atk ip $c; done; for i in {X} {Y}; do sudo ip route add $i/32 via 10.99.0.2; done")
    far = lambda src, pw="wrong": sh(f"sudo ip netns exec atk timeout 20 sshpass -p '{pw}' ssh -b {src} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 e2e@10.99.0.1 true 2>&1; true")[1]   # noqa: E731
    nft = lambda: sh("sudo nft list table inet aiops_block 2>/dev/null; true")[1]   # noqa: E731
    fwb = lambda: g()["fwb"]   # noqa: E731
    ok("denied" in far(X), "차단 전에는 다른 컴퓨터가 SSH 에 닿음")
    ins = api("POST", "/api/agents/winblock", {"host": host})["install"]
    rc, o = sh(ins.replace(f"--for '{host}'", "--for 'other-server'"))
    ok(rc and "서버용입니다" in o and not Path("/etc/aiops-ipblock").exists(), "다른 서버용 명령은 설치되지 않음", o[-300:])
    rc, o = sh(ins[:ins.rindex("<<<")] + "<<< 'aiops_blk_" + "x" * 43 + "'")
    ok(rc and "설치하지 않았습니다" in o and not Path("/etc/aiops-ipblock").exists(), "비밀 값이 틀리면 설치를 멈춤", o[-300:])
    rc, o = sh(ins, True)
    ok(rc == 0 and "설치했습니다" in o and bool(wait(lambda: fwb()["agent"] == "ok", 30)), "차단 프로그램 설치", o[-500:])
    key = ins[ins.rindex("aiops_blk_"):].rstrip("'")
    ok(key not in sh("ps auxww; sudo journalctl --no-pager -n 3000")[1], "비밀 값이 프로세스 목록과 로그에 없음")
    t0 = time.time()
    r = api("POST", "/api/security/windows/block", {"host": host, "ips": [X, "10.99.0.2"]})
    ok(r["added"] == [X] and bool(wait(lambda: fwb()["items"][0]["st"] == "on", 30)), f"차단 버튼 → 적용 {time.time() - t0:.0f}초", str(fwb()))
    ok(X in nft() and "timed out" in far(X).lower() and "denied" in far(Y), "막은 주소는 실제로 못 들어오고 다른 주소는 그대로", nft())
    ok(ssh(ME, "e2e", key=f"{T}/k") == 0, "내 접속은 그대로")
    sh("sudo nft delete table inet aiops_block")
    ok(bool(wait(lambda: X in nft(), 40)), "누가 규칙을 지워도 다시 넣음")
    api("DELETE", "/api/security/windows/block", {"host": host, "ips": [X]})
    ok(bool(wait(lambda: X not in nft(), 30)) and "denied" in far(X), "해제하면 다시 닿음")
    api("POST", "/api/security/windows/block/auto", {"host": host, "n": 5})
    for _ in range(6):
        far(Y)
    v = wait(lambda: next((x for x in fwb()["items"] if x["ip"] == Y and x["st"] == "on"), None), 60)
    ok(bool(v) and v["by"] == "자동" and "timed out" in far(Y).lower(), "5번 틀린 주소를 자동으로 차단", str(fwb()))
    ok(not {x["ip"] for x in fwb()["items"]} & {ME, ROOTIP}, "로그인에 성공했던 주소는 자동 차단하지 않음", str(fwb()["items"]))
    api("POST", "/api/security/windows/block/auto", {"host": host, "n": 0})
    api("POST", "/api/security/windows/block", {"host": host, "ips": [f"45.{i // 250 + 10}.{i % 250 + 1}.9" for i in range(1100)]})
    ok(bool(wait(lambda: fwb()["agent"] == "ok" and sum(x["st"] == "on" for x in fwb()["items"]) >= 1101, 60)) and nft().count(".9") >= 1100, "1,100개 한꺼번에", str(len(fwb()["items"])))
    api("DELETE", "/api/security/windows/block", {"host": host, "ips": [Y]})
    ok(bool(wait(lambda: Y not in nft(), 40)) and "denied" in far(Y), "대역 시험 전 해제")
    api("POST", "/api/security/windows/block/auto", {"host": host, "n": 30, "cc": ["KR"]})
    far(Y)
    v = wait(lambda: next((x for x in fwb()["items"] if x["ip"] == Y and x["st"] == "on"), None), 60)
    ok(bool(v) and "나라 밖" in v["note"] and "timed out" in far(Y).lower(), "한국 밖 주소는 한 번만 틀려도 차단", str(v))
    p = api("GET", f"/api/security/windows/block/preview?host={host}")
    ok(len(p["rows"]) == 8 and p["ips"] >= 2, "자동 차단 미리보기", str(p)[:300])
    api("POST", "/api/security/windows/block/auto", {"host": host, "n": 0})
    api("DELETE", "/api/security/windows/block", {"host": host, "ips": [Y]})
    wait(lambda: Y not in nft(), 40)
    r = api("POST", "/api/security/windows/block", {"host": host, "ips": [X, "91.240.118.0/24"]})
    print("  ", r["confirm"], r["skipped"])
    ok("91.240.118.0/24" in r["confirm"], "로그인한 주소(ROOTIP)가 든 대역은 바로 막지 않고 확인", str(r)[:300])
    r = api("POST", "/api/security/windows/block", {"host": host, "ips": ["91.240.118.0/24"], "force": True})
    v = wait(lambda: next((x for x in fwb()["items"] if x["ip"] == "91.240.118.0/24" and x["st"] in ("on", "hold")), None), 40)
    ok(bool(v) and v["st"] == "hold" and "91.240.118.0/24" not in nft() and "denied" in far(Y), "이 서버 자신의 주소가 든 대역은 강제로도 막지 않음", str(v))
    api("DELETE", "/api/security/windows/block", {"host": host, "ips": ["91.240.118.0/24", X]})
    sh("sudo ip addr del " + ROOTIP + "/32 dev lo")
    wait(lambda: X not in nft(), 30)
    api("POST", "/api/security/windows/block", {"host": host, "ips": ["91.240.118.0/24", X], "force": True})
    ok(bool(wait(lambda: "91.240.118.0/24" in nft(), 40)) and X not in nft() and "timed out" in far(X).lower() and "timed out" in far(Y).lower(), "대역으로 막으면 이웃 주소도 못 들어옴", nft()[:600])
    sh("sudo ip addr add " + ROOTIP + "/32 dev lo")
    api("DELETE", "/api/security/windows/block", {"host": host, "ips": ["91.240.118.0/24", X]})
    wait(lambda: "91.240.118.0/24" not in nft(), 30)
    api("POST", "/api/security/windows/block", {"host": host, "ips": [Y]})
    wait(lambda: Y in nft(), 30)
    rc, o = sh(SH + " --clear", True)
    ok(not nft(), "--clear 로 모두 풂", nft())
    sh(SH + " --resume")
    ok(bool(wait(lambda: Y in nft(), 30)), "--resume 으로 다시 적용")
    rc, o = sh(SH + " --status", True)
    ok("상태: active" in o and "1101" in o, "--status", o)
    sh("sudo systemctl start aiops-posture.service; sleep 6")
    ok("aiops" not in str(g()["posture"]["fw"]), "우리 차단 테이블을 방화벽이 켜진 것으로 오해하지 않음", str(g()["posture"]["fw"]))
    sh(SH + " --uninstall")
    ok(not nft() and not Path("/etc/aiops-ipblock").exists() and not Path("/etc/systemd/system/aiops-ipblock.service").exists(), "제거하면 남지 않음")
    sh("sudo ip netns del atk")
    from app import linuxposture as LP
    from app import linuxsec as LX
    print("\n== 고치는 명령")
    rc, o = sh(k["ssh-root"]["cmd"], True)
    ok(rc == 0 and "permitrootlogin no" in o and ssh(ROOTIP, "root", PW) != 0 and ssh(ME, "e2e", key=f"{T}/k") == 0, "root 로그인 막기 — 일반 계정은 그대로", o)
    rc, o = sh(LX.KEYONLY, True)
    ok(rc == 0 and "passwordauthentication no" in o.lower() and ssh(ME, "e2e", PW) != 0 and ssh(ME, "e2e", key=f"{T}/k") == 0, "비밀번호 끄기 — 키 로그인은 그대로", o)
    sh("sudo systemctl start aiops-posture.service")
    d = wait(lambda: (x := g())["posture"]["ssh"].get("passwordauthentication") == "no" and x, 60) or g()
    k = {x["key"] for x in d["risks"]}
    ok(not k & {"ssh-pw", "ssh-root", "ssh-pw-open"}, "고친 항목이 다음 점검에서 사라짐", str(k))
    before, _, after = LP._fw(d["posture"], d["posture"]["ssh"]).partition("# 새 창으로")
    rc, o = sh("set -e\n" + before, True)
    ok(rc == 0 and ssh(ME, "e2e", key=f"{T}/k") == 0, "방화벽 켜기 — SSH 는 그대로 됨", o)
    rc, o = sh("systemctl list-timers ufw-rollback.timer --no-pager; #" + after + "; sudo systemctl is-active ufw-rollback.timer; sudo ufw status", True)
    ok("Status: active" in o and "inactive" in o.replace("Status: ", ""), "확정하면 자동 복구가 취소됨", o)
    sh("sudo systemctl start aiops-posture.service")
    d = wait(lambda: (x := g())["posture"]["fw"] == "ufw" and x, 180) or g()
    ok(d["posture"]["fw"] == "ufw" and "fw" not in {x["key"] for x in d["risks"]}, "켠 방화벽을 알아봄", d["posture"]["fw"])
    rc, o = sh(LX.FAIL2BAN, True, 300)
    ok(rc == 0 and "sshd" in o, "fail2ban 설정이 문법 검사를 통과하고 동작", o)
    sh(f"for i in {BADIP} {ME} {ROOTIP}; do sudo ip addr del $i/32 dev lo; done; sudo systemctl restart fail2ban; sleep 12")   # 자기 주소는 막지 않으므로 떼어 낸 뒤 지난 기록을 다시 읽게 함
    _, o = sh("sudo fail2ban-client status sshd", True)
    ok(BADIP in o, "3번 넘게 실패한 주소를 실제로 차단", o)
    rc, o = sh("sudo bash deploy/agents/linux/uninstall-agent.sh; systemctl list-unit-files 'aiops-*' --no-pager; ls /usr/local/lib/aiops-agent", True)
    ok("aiops-posture" not in o.split("제거 완료")[-1] and "No such file" in o, "제거하면 점검도 남지 않음", o)
except Exception as e:  # noqa: BLE001
    import traceback
    traceback.print_exc()
    ok(False, f"예외 {type(e).__name__}: {str(e)[:300]}")
finally:
    P.terminate()
    print("\n== 서버 로그", (T / "server.log").read_text(errors="replace")[-2500:])
print(f"\n{'실패 ' + str(len(bad)) + '건: ' + ' / '.join(bad) if bad else '모두 통과'}")
sys.exit(1 if bad else 0)
