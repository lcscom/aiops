"""2.64.0 지도에서 나라를 누르면 내용 표시"""
import asyncio
import re
from pathlib import Path

from test_v2590_forti_nsx import _hub

ROOT = Path(__file__).resolve().parents[1]


def test_country_detail_matches_map(tmp_path):
    e, h = _hub(tmp_path)
    h._merge(h.cur, {"203.0.113.9": [5, 1, 0, {"fortigate"}], "203.0.113.10": [2, 0, 3, {"fortigate"}], "198.51.100.7": [9, 0, 0, {"fortigate"}]})
    h.meta.update({"203.0.113.9": {"cc": "GB", "sig": "scan"}, "203.0.113.10": {"cc": "GB"}, "198.51.100.7": {"cc": "US"}})
    m = next(c for c in h.map(60)["countries"] if c["cc"] == "GB")

    async def go():
        return await h.hist.country("GB", 60), await h.hist.country("GB", 2880), await h.hist.country("BR", 60)
    r, week, none = asyncio.run(go())
    assert (r["block"], r["alert"], r["allow"], r["count"]) == (m["block"], m["alert"], m["allow"], m["ips"]) == (7, 1, 3, 2)
    assert r["ips"][0]["ip"] == "203.0.113.9" and r["ips"][0]["sig"] == "scan" and "own" in r["ips"][0]
    assert week["cc"] == "GB" and none["count"] == 0 and none["ips"] == [] and none["targets"] == []


def test_worldmap_is_versioned():
    """지도 데이터도 내용 해시가 붙은 주소로 — 갱신 뒤 예전 지도가 캐시에서 나오지 않게"""
    html = (ROOT / "app/static/index.html").read_text(encoding="utf-8")
    assert re.search(r'<template id="wm-src"><script src="/static/worldmap\.js"></script></template>', html)
    assert "#wm-src" in (ROOT / "app/static/threatmap.js").read_text(encoding="utf-8")
