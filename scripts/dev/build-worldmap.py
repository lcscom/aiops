#!/usr/bin/env python3
"""2.55.0 방화벽 지도용 세계 지도 생성 → app/static/worldmap.js

입력(npm 패키지 압축 해제 경로)
  world-atlas@2.0.2  countries-110m.json(그리기)·countries-50m.json(작은 나라 중심점) — ISC, 원자료 Natural Earth(퍼블릭 도메인)
  i18n-iso-countries@7  codes.json(숫자 ↔ alpha-2)·langs/ko.json·langs/en.json(나라 이름) — MIT
사용: npm pack world-atlas@2 i18n-iso-countries@7 → 압축 해제 →
      python3 scripts/dev/build-worldmap.py <world-atlas/package> <i18n-iso-countries/package>
투영: 등장방형(경도 -180~180 → x 0~1000, 위도 84~-58 → y), 남극 제외.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

W, LAT_TOP, LAT_BOT = 1000.0, 84.0, -58.0
H = W * (LAT_TOP - LAT_BOT) / 360.0


def proj(lon: float, lat: float) -> tuple[float, float]:
    return (lon + 180.0) / 360.0 * W, (LAT_TOP - lat) / (LAT_TOP - LAT_BOT) * H


def decode(topo: dict) -> dict[str, list[list[list[tuple[float, float]]]]]:
    sx, sy = topo["transform"]["scale"]
    tx, ty = topo["transform"]["translate"]
    arcs = []
    for a in topo["arcs"]:
        x = y = 0
        pts = []
        for dx, dy in a:
            x += dx
            y += dy
            pts.append((x * sx + tx, y * sy + ty))
        arcs.append(pts)

    def ring(idx: list[int]) -> list[tuple[float, float]]:
        out: list[tuple[float, float]] = []
        for i in idx:
            pts = arcs[i] if i >= 0 else arcs[~i][::-1]
            out += pts if not out else pts[1:]
        return out

    feats: dict[str, list] = {}
    for g in topo["objects"]["countries"]["geometries"]:
        fid = str(g.get("id") or "")
        if not fid or g.get("type") not in ("Polygon", "MultiPolygon"):
            continue
        polys = [g["arcs"]] if g["type"] == "Polygon" else g["arcs"]
        feats.setdefault(fid, []).extend([[ring(r) for r in p] for p in polys])
    return feats


def area_centroid(r: list[tuple[float, float]]) -> tuple[float, float, float]:
    """평면 면적·무게중심(경위도). 날짜변경선(±180)에 걸친 고리는 서경을 +360 으로 펴서 계산 후 되돌림(러시아·피지 등)"""
    if max(x for x, _ in r) - min(x for x, _ in r) > 180:
        r = [(x + 360 if x < 0 else x, y) for x, y in r]
    a = cx = cy = 0.0
    for (x0, y0), (x1, y1) in zip(r, r[1:] + r[:1]):
        f = x0 * y1 - x1 * y0
        a += f
        cx += (x0 + x1) * f
        cy += (y0 + y1) * f
    if abs(a) < 1e-12:
        xs, ys = zip(*r)
        return 0.0, sum(xs) / len(xs), sum(ys) / len(ys)
    return abs(a / 2), cx / (3 * a), cy / (3 * a)


def clip(r: list[tuple[float, float]], lim: float, left: bool) -> list[tuple[float, float]]:
    """세로선 lon=lim 의 한쪽만 남김(Sutherland–Hodgman)"""
    out: list[tuple[float, float]] = []
    ok = lambda p: p[0] <= lim if left else p[0] >= lim   # noqa: E731
    for a, b in zip(r, r[1:] + r[:1]):
        if ok(a):
            out.append(a)
        if ok(a) != ok(b):
            t = (lim - a[0]) / (b[0] - a[0])
            out.append((lim, a[1] + t * (b[1] - a[1])))
    return out


def main() -> None:
    wa, iso = Path(sys.argv[1]), Path(sys.argv[2])
    num2a2 = {c[2]: c[0] for c in json.loads((iso / "codes.json").read_text())}
    ko = json.loads((iso / "langs/ko.json").read_text())["countries"]
    en = json.loads((iso / "langs/en.json").read_text())["countries"]
    nm = lambda d, a2: (d.get(a2)[0] if isinstance(d.get(a2), list) else d.get(a2)) or a2  # noqa: E731
    small = decode(json.loads((wa / "countries-110m.json").read_text()))
    big = decode(json.loads((wa / "countries-50m.json").read_text()))
    paths, cent, names = {}, {}, {}
    for fid, polys in small.items():
        a2 = num2a2.get(fid.zfill(3))
        if not a2 or a2 == "AQ":
            continue
        d = []
        for p in polys:
            for r in p:
                # 2.59.0 날짜변경선(±180)을 넘는 고리(러시아·피지)는 양쪽 조각으로 — 지도를 가로지르는 선 방지
                if max(x for x, _ in r) - min(x for x, _ in r) > 180:
                    un = [(x + 360 if x < 0 else x, y) for x, y in r]
                    halves = [clip(un, 180, True), [(x - 360, y) for x, y in clip(un, 180, False)]]
                else:
                    halves = [r]
                for h in halves:
                    pts, last = [], None
                    for lon, lat in h:
                        if lat < LAT_BOT - 1:
                            continue
                        x, y = proj(lon, lat)
                        q = (round(x, 1), round(y, 1))
                        if q != last:
                            pts.append(q)
                            last = q
                    if len(pts) >= 3:
                        d.append("M" + "L".join(f"{x:g},{y:g}" for x, y in pts) + "Z")
        if d:
            paths[a2] = "".join(d)
    for fid, polys in big.items():
        a2 = num2a2.get(fid.zfill(3))
        if not a2 or a2 == "AQ":
            continue
        best = max((area_centroid(p[0]) for p in polys if p and len(p[0]) >= 3), default=None)
        if not best:
            continue
        _, lon, lat = best
        lon = lon - 360 if lon > 180 else lon
        x, y = proj(lon, lat)
        cent[a2] = [round(x, 1), round(y, 1), round(lon, 2), round(lat, 2)]
        names[a2] = [nm(ko, a2), nm(en, a2)]
    out = {"w": W, "h": round(H, 1), "lat_top": LAT_TOP, "lat_bot": LAT_BOT, "paths": paths, "c": cent, "n": names,
           "attribution": "Natural Earth(퍼블릭 도메인) via world-atlas 2.0.2(ISC) · 나라 이름 i18n-iso-countries(MIT)"}
    alias = {}
    for a2, v in en.items():
        for x in (v if isinstance(v, list) else [v]):
            alias[x.lower()] = a2
    for a2, v in ko.items():
        for x in (v if isinstance(v, list) else [v]):
            alias.setdefault(x.lower(), a2)
    root = Path(__file__).resolve().parents[2]
    (root / "app/assets/countries.json").write_text(json.dumps({"attribution": "i18n-iso-countries(MIT)", "alias": alias,
        "names": {a2: [nm(ko, a2), nm(en, a2)] for a2 in en}}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    dst = root / "app/static/worldmap.js"
    dst.write_text("/* 생성 파일 — scripts/dev/build-worldmap.py. " + out["attribution"] + " */\n"
                   "window.AIOPS_WORLD = " + json.dumps(out, ensure_ascii=False, separators=(",", ":")) + ";\n", encoding="utf-8")
    print(dst, dst.stat().st_size, "bytes", len(paths), "shapes", len(cent), "centroids")


if __name__ == "__main__":
    main()
