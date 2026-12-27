"""2.65.0 Windows 에이전트 — 실제 발생 시각, 도착 확인, 설치만 된 서버 표시"""
import asyncio
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS

from app.agents import AgentRegistry, normalize
from test_v2590_forti_nsx import _hub

ROOT = Path(__file__).resolve().parents[1]


def test_windows_event_uses_created_time_not_read_time():
    now = time.time()
    old = datetime.fromtimestamp(now - 3 * 86400, timezone.utc).strftime("%Y-%m-%d %H:%M:%S %z")
    _, ev, _ = normalize({"date": now, "EventID": 4625, "Channel": "Security", "ProviderName": "x", "TimeCreated": old, "aiops_host": "h", "aiops_kind": "vm"}, "10.0.0.1", lambda t: "info")
    assert abs(ev.ts - (now - 3 * 86400)) < 2
    _, ev, _ = normalize({"date": now, "EventID": 4625, "Channel": "Security", "TimeCreated": "bad", "aiops_host": "h", "aiops_kind": "vm"}, "10.0.0.1", lambda t: "info")
    assert abs(ev.ts - now) < 2


def _reg(e):
    r = AgentRegistry(e, {})
    e.agents = r
    return r


def test_check_counts_and_blocked(tmp_path):
    e, h = _hub(tmp_path)
    r = _reg(e)
    assert r.check("PC1") == {"host": "pc1", "heartbeats": 0, "events": 0, "blocked": False}
    m = {"host": "pc1", "kind": "vm", "os": "windows", "peer": "203.0.113.7"}
    r.heartbeat(m)
    r.seen(m)
    assert r.check("pc1")["heartbeats"] == 1 and r.check("pc1")["events"] == 1
    r.blocked["pc1"] = {}
    assert r.check("pc1")["blocked"] is True


def test_heartbeat_only_windows_is_listed(tmp_path):
    """설치는 됐는데 이벤트가 없는 서버가 화면에서 사라지지 않고, 공인 IP 미등록 목록에서도 빠짐"""
    e, h = _hub(tmp_path)
    e.connectors = [NS(type="vcenter", name="vc", topology={"vms": {"win-pub": {"ips": ["203.0.113.7"], "os": "Microsoft Windows 10", "hostname": "DESKTOP-A"}}})]
    r = _reg(e)
    r.heartbeat({"host": "desktop-a", "kind": "vm", "os": "windows", "peer": "203.0.113.7"})
    r.heartbeat({"host": "lin", "kind": "vm", "os": "linux", "peer": "10.0.0.2"})
    r.heartbeat({"host": "solo", "kind": "vm", "os": "windows", "peer": "10.0.0.9"})
    o = asyncio.run(h.win.overview())
    x = {a["host"]: a for a in o["hosts"]}
    assert set(x) == {"desktop-a", "solo", "lin"} and x["lin"]["os"] == "linux" and x["desktop-a"]["nolog"] and x["desktop-a"]["agent"]["state"] == "ok"
    assert x["desktop-a"]["ip"] == "203.0.113.7" and x["solo"]["ip"] == "10.0.0.9" and o["public_vms"] == []


def test_installer_verifies_arrival():
    s = (ROOT / "deploy/agents/windows/install-agent.ps1").read_text(encoding="utf-8-sig")
    assert "aiops_check" in s and "net.dns.resolver  LEGACY" in s and "Log_File" in s and s.index("$before = AgentCheck") < s.index("Start-Service fluent-bit")
