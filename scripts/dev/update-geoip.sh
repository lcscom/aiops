#!/usr/bin/env bash
# 내장 IP → 국가 DB 갱신 — DB-IP Lite(CC BY 4.0)의 mmdb 변환본(npm @ip-location-db/dbip-country-mmdb). 릴리스 전에 실행
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'rm -rf "${T:?}"' EXIT
(cd "$T" && npm pack --silent @ip-location-db/dbip-country-mmdb >/dev/null && tar xzf ./*.tgz)
python3 - "$T/package/dbip-country.mmdb" <<'PY'
import shutil, sys, time
from app.geoip import MMDB, GeoIP
new = GeoIP(sys.argv[1], None)
assert new.db and new.country("8.8.8.8") == "US" and new.country("168.126.63.1") == "KR", "DB 확인 실패"
shutil.copyfile(sys.argv[1], "app/assets/geoip-country.mmdb")
print("갱신:", time.strftime("%Y-%m-%d", time.gmtime(new.info["built"])), new.info["nodes"], "nodes")
PY
