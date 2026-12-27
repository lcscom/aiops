#!/usr/bin/env python3
"""releases/latest.json 생성 — 웹 콘솔 '최신 버전 설치'와 scripts/linux/update.sh 가 읽는다. 사용: make-latest.py <합친 번들 SHA-256>"""
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

R = Path(__file__).resolve().parents[2]
v = (R / "VERSION").read_text().strip()
d = R / "releases" / v
parts = [{"name": p.name, "size": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(d.glob(f"vcf-aiops-patch-{v}.tgz.part*"))]
der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(R / "appliance/patch/patch-signing.pub"), "-outform", "DER"], check=True, capture_output=True).stdout
ch = [{"version": a, "title": b.strip()} for a, b in re.findall(r"^## (\d+\.\d+\.\d+) — (.+)$", (R / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)][:20]
assert parts and ch and ch[0]["version"] == v, "조각이 없거나 CHANGELOG 맨 위가 이 버전이 아닙니다"
pub = next(d.glob("*.pub")).name
out = {"product": "vcf-aiops", "version": v, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "sha256": sys.argv[1], "size": sum(p["size"] for p in parts),
       "parts": parts, "signing_key": pub, "signing_key_sha256": hashlib.sha256(der).hexdigest(), "changes": ch}
(R / "releases/latest.json").write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
print("releases/latest.json", v, len(parts), "조각")
