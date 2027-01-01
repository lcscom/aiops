"""2.76.0 포털에서 누른 차단을 Windows 서버가 가져가 적용"""
import asyncio
import re
import time
from pathlib import Path

from app.winblock import sign
from test_v2550_threatmap import _hub
from test_v2610_windows import _fail, _ok

A, B, N = "185.220.101.5", "45.155.205.7", "a" * 32
run = asyncio.run


def _pull(h, i, key, rev="-", c="0", o="", k="", n=N, bad=False):
    return run(h.fwb.pull(i, {"n": n, "r": rev, "c": c, "o": o, "k": k, "s": sign("x" if bad else key, f"{n}|{rev}|{c}|{o}|{k}")}, "10.0.0.5"))


def _rev(t):
    return re.search(r"\nrev ([0-9a-f]{12})\n", t).group(1)


def test_block_pull_apply_unblock(tmp_path):
    _, h = _hub(tmp_path)
    h.win.handle(_fail(A, "kim"))
    r = run(h.fwb.add("web01", [A], 7, "", "me", False))
    assert r["added"] == [A] and r["agent"] == "none" and r["items"][0]["st"] == "wait"
    i, key = run(h.fwb.enroll("web01", "me"))
    assert run(h.fwb.state("web01"))["agent"] == "wait" and _pull(h, i, key, bad=True) is None and _pull(h, "nope", key) is None
    t = _pull(h, i, key)
    head, body = t.split("\n", 1)
    assert head == "AIOPSBLOCK1 " + sign(key, N + "\n" + body) and key not in t
    assert re.search(rf"^{re.escape(A)} \d{{10}} 0$", body, re.M)
    assert run(h.fwb.state("web01"))["items"][0]["st"] == "wait"                      # 가져갔을 뿐 아직 적용 보고 전
    _pull(h, i, key, _rev(t), "1")
    s = run(h.win.detail("web01"))["fwb"]
    assert s["agent"] == "ok" and s["items"][0]["st"] == "on"
    _pull(h, i, key, _rev(t), "0", "Public")
    assert run(h.fwb.state("web01"))["items"][0]["st"] == "off"                       # 방화벽이 꺼져 있으면 '차단됨'이라고 하지 않음
    assert any(x["key"] == "fwb:web01" and x["level"] == "bad" for x in run(h.todo.items()))
    _pull(h, i, key, _rev(t), "0", "", A)
    assert run(h.fwb.state("web01"))["items"][0]["st"] == "hold"
    assert run(h.fwb.remove("WEB01", [A])) == [A]
    t2 = _pull(h, i, key, _rev(t), "1")
    assert A not in t2 and _rev(t2) != _rev(t)
    i2, _ = run(h.fwb.enroll("web01", "me"))                                          # 다시 만들면 이전 값은 무효
    assert _pull(h, i, key) is None and i2 != i


def test_guards(tmp_path):
    _, h = _hub(tmp_path)
    w = h.win
    w.handle(_ok(B, "kim"))
    run(w.flush())
    run(w.set_trust("web01", "8.8.8.8", True, "me"))
    r = run(h.fwb.add("web01", [B, A, "8.8.8.8", "1.1.1.1", "10.0.0.1", "127.0.0.1", "0.0.0.0", "0.0.0.0/0", "::ffff:" + A, "x", "224.0.0.1"], 7, "", "me", False, viewer="1.1.1.1"))
    assert r["added"] == [A] and set(r["confirm"]) == {B, "8.8.8.8", "1.1.1.1"} and {"10.0.0.1", "127.0.0.1", "0.0.0.0", "0.0.0.0/0", "x", "224.0.0.1"} <= set(r["skipped"])
    r = run(h.fwb.add("web01", [B, "10.0.0.1"], 7, "", "me", True))
    assert r["added"] == [B] and "10.0.0.1" in r["skipped"]                            # 내부 주소는 강제로도 안 됨
    assert next(x for x in r["items"] if x["ip"] == B)["force"] == 1
    run(h.fwb.store.x("UPDATE win_block SET expires=? WHERE ip=?", (time.time() - 1, A)))
    assert [x["ip"] for x in run(h.fwb.state("web01"))["items"]] == [B]
    assert run(h.fwb.state("other"))["items"] == []                                    # 서버마다 따로


def test_permanent_by_default_and_pushed_at_once(tmp_path):
    _, h = _hub(tmp_path)

    async def go():
        i, key = await h.fwb.enroll("web01", "me")
        q = lambda rev: {"n": N, "r": rev, "c": "0", "o": "", "k": "", "w": "1", "s": sign(key, f"{N}|{rev}|0||")}   # noqa: E731
        rev = _rev(await h.fwb.pull(i, q("-"), "1"))                                  # 처음은 바로 답함
        t0 = time.time()
        p = asyncio.create_task(h.fwb.pull(i, q(rev), "1"))
        await asyncio.sleep(0.3)
        assert not p.done()
        await h.fwb.add("web01", [A], 0, "", "me", False)
        t = await asyncio.wait_for(p, 2)
        assert A + " 9999999999 0" in t and time.time() - t0 < 2
        p = asyncio.create_task(h.fwb.pull(i, q(_rev(t)), "1"))
        await asyncio.sleep(0.2)
        await h.fwb.remove("web01", [A])
        assert A not in await asyncio.wait_for(p, 2)
        await h.fwb.add("web01", [A], 0, "", "me", False)
        await h.fwb.prune(time.time() + 10 * 365 * 86400)
        assert (await h.fwb.state("web01"))["items"][0]["expires"] > 9e9             # 10년 뒤 정리에도 남음
    run(go())


def test_hostile_report_values_are_cleaned(tmp_path):
    _, h = _hub(tmp_path)
    i, key = run(h.fwb.enroll("web01", "me"))
    _pull(h, i, key, "<b>", "9" * 30, "<script>", "<img src=x>")
    s = str(run(h.fwb.state("web01")))
    assert "<" not in s


def test_routes_and_script():
    from app.main import AGENT_FILES
    from app.security.auth import PUBLIC
    assert PUBLIC.match("/feed/winblock/" + "a" * 24) and not PUBLIC.match("/api/security/windows/block") and not PUBLIC.match("/api/agents/winblock")
    raw = AGENT_FILES["ip-block.ps1"].read_bytes()
    s = raw.decode("utf-8-sig")
    assert raw[:3] == b"\xef\xbb\xbf" and "if (-not $part.Count) { continue }" in s and "Invoke-Expression" not in s and "iex" not in s.lower().split()
    js = (Path(__file__).resolve().parents[1] / "app/static/threatmap.js").read_text()
    assert "set match-vip enable" in js
