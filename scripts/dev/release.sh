#!/usr/bin/env bash
# 릴리스 만들기 — 서명 번들 → 조각 → releases/<버전>/ → dist zip. 커밋·푸시는 하지 않음
# 사용: bash scripts/dev/release.sh --key <저장소 밖의 patch-signing.key> [--notes "…"]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
KEY=""; NOTES=""
while [[ $# -gt 0 ]]; do case "$1" in --key) KEY="$2"; shift 2 ;; --notes) NOTES="$2"; shift 2 ;; *) echo "알 수 없는 옵션 $1" >&2; exit 2 ;; esac; done
[[ -f "$KEY" ]] || { echo "--key 필요" >&2; exit 2; }
case "$(realpath "$KEY")" in "$ROOT"/*) echo "서명 키가 저장소 안에 있습니다 — 밖으로 옮기세요" >&2; exit 1 ;; esac
V=$(cat VERSION); NAME="vcf-aiops-patch-$V.tgz"
OLD=$(ls releases | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
W=$(mktemp -d); trap 'rm -rf "${W:?}"' EXIT
find . -name __pycache__ -prune -exec rm -rf {} +
bash appliance/patch/build-patch.sh --version "$V" --out "$W" --key "$KEY" --wheels --notes "${NOTES:-$V}"
H=$(sha256sum "$W/$NAME" | cut -d' ' -f1); S=$(stat -c %s "$W/$NAME")
if [[ "$OLD" != "$V" ]]; then git mv "releases/$OLD" "releases/$V"; sed -i "s/${OLD//./\\.}/$V/g" "releases/$V/Merge-Patch.ps1"; fi
R="releases/$V"
find "$R" -maxdepth 1 -name 'vcf-aiops-patch-*.part*' -delete
split -b 26214400 -d -a 2 "$W/$NAME" "$R/$NAME.part"
sed -i -e "s/^\(\$BuiltInHash *= \)\"[0-9a-f]*\"/\1\"$H\"/" -e "s/^\(\$ExpectedSize *= \)[0-9]*/\1$S/" "$R/Merge-Patch.ps1"
grep -q "$H" "$R/Merge-Patch.ps1" && grep -q "= $S" "$R/Merge-Patch.ps1" || { echo "Merge-Patch.ps1 갱신 실패" >&2; exit 1; }
(cd "$R" && sha256sum *.part* Merge-Patch.ps1 *.apk *.pub > SHA256SUMS && echo "$H  $NAME" >> SHA256SUMS && [[ "$(cat *.part* | sha256sum | cut -d' ' -f1)" == "$H" ]])
python3 scripts/dev/make-latest.py "$H"
if [[ "$OLD" != "$V" ]]; then sed -i "s/\(patch-\|\`\|산출물 — \)${OLD//./\\.}/\1$V/g" releases/README.md; fi
git add -A; bash scripts/dev/build-deploy-zip.sh; git add -A
if git grep --cached -lE "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY" -- . | grep -v '^tests/' | xargs -r grep -lE '^-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' 2>/dev/null | grep .; then echo "개인키로 보이는 파일이 있습니다" >&2; exit 1; fi
echo "릴리스 준비 끝: $V · $H · $S bytes"
