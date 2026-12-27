#!/usr/bin/env bash
# 내장 IP DB 갱신(릴리스 전 실행) — 국가·AS 번호: DB-IP Lite(CC BY 4.0) mmdb 변환본(sapics/ip-location-db GitHub Releases, SHA-256 확인)
#   npm 배포본은 배포처가 '잘못된 데이터' 로 공지해 쓰지 않는다(2.60.0)
# 클라우드 대역·리전: tobilg/public-cloud-provider-ip-ranges(MIT, 각 사업자 공개 목록)
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
B=https://github.com/sapics/ip-location-db/releases/download
for f in dbip-country.mmdb dbip-asn.mmdb; do
  curl -fsSL -o "$T/$f" "$B/latest/$f"
  curl -fsSL "$B/checksum/$f.sha256" | (cd "$T" && sha256sum -c -)
done
for p in aws azure googlecloud oracle cloudflare digitalocean fastly linode; do
  curl -fsSL -o "$T/$p.csv" "https://raw.githubusercontent.com/tobilg/public-cloud-provider-ip-ranges/main/data/providers/$p.csv"
done
PYTHONPATH=. python3 - "$T" <<'PY'
import csv, gzip, ipaddress, json, shutil, sys, time
from pathlib import Path
from app.geoip import MMDB, GeoIP
T = Path(sys.argv[1])
g = GeoIP(str(T / "dbip-country.mmdb"), None)
assert g.db and g.country("8.8.8.8") == "US" and g.country("168.126.63.1") == "KR", "국가 DB 확인 실패"
a = MMDB((T / "dbip-asn.mmdb").read_bytes())
assert a.lookup("1.1.1.1")["autonomous_system_number"] == 13335, "AS DB 확인 실패"
shutil.copyfile(T / "dbip-country.mmdb", "app/assets/geoip-country.mmdb")
shutil.copyfile(T / "dbip-asn.mmdb", "app/assets/geoip-asn.mmdb")
out = {}
for p in ("aws", "azure", "googlecloud", "oracle", "cloudflare", "digitalocean", "fastly", "linode"):
    by = {}
    for r in csv.DictReader(open(T / f"{p}.csv", encoding="utf-8")):
        if ":" not in r["cidr_block"]:
            by.setdefault("" if r["region"].strip().lower() in ("no region", "global", "") else r["region"].strip(), set()).add(ipaddress.ip_network(r["cidr_block"], strict=False))
    out[p] = {k: [str(n) for n in ipaddress.collapse_addresses(v)] for k, v in by.items()}
    print(p, sum(map(len, out[p].values())), "대역", len(out[p]), "리전")
Path("app/assets/cloudranges.json.gz").write_bytes(gzip.compress(json.dumps(out, separators=(",", ":")).encode(), mtime=0))
print("기준일:", time.strftime("%Y-%m-%d", time.gmtime(g.info["built"])))
PY
