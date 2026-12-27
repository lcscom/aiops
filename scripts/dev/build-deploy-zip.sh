#!/usr/bin/env bash
# Ubuntu 배포 패키지(dist/vcf-aiops-ubuntu.zip) 다시 만들기 — 저장소에 커밋된 파일만 담는다(서명 키·데이터 없음)
#   구성: DEPLOY.md(docs/DEPLOY-UBUNTU.md) · deploy.env.example · deploy.sh(scripts/linux/deploy.sh) · vcf-aiops/<소스>
#   소스에서 빼는 것: .github · dist · mobile · releases · tests · docs(배포용 10개만 포함)
# 사용: bash scripts/dev/build-deploy-zip.sh   (저장소 루트에서, git 작업 트리)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
V=$(cat VERSION)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
DOCS="docs/ACCOUNTS.md docs/DEPLOY-UBUNTU.md docs/FEATURES.md docs/GUIDE.md docs/INSTALL-UBUNTU.md docs/OSS-APPLIANCE-PACKAGES.md docs/OVA.md docs/PATCH.md docs/architecture.png docs/architecture.svg"
mkdir -p "$T/vcf-aiops"
git ls-files -z | while IFS= read -r -d '' f; do
  case "$f" in .github/*|dist/*|mobile/*|releases/*|tests/*) continue ;; docs/*) [[ " $DOCS " == *" $f "* ]] || continue ;; esac
  mkdir -p "$T/vcf-aiops/$(dirname "$f")"; cp -p "$f" "$T/vcf-aiops/$f"
done
cp docs/DEPLOY-UBUNTU.md "$T/DEPLOY.md"; cp deploy.env.example "$T/deploy.env.example"; cp scripts/linux/deploy.sh "$T/deploy.sh"
chmod +x "$T/deploy.sh"
rm -f dist/vcf-aiops-ubuntu.zip
(cd "$T" && zip -qr -X "$ROOT/dist/vcf-aiops-ubuntu.zip" DEPLOY.md deploy.env.example deploy.sh vcf-aiops)
echo "$V" > dist/VERSION
(cd dist && sha256sum vcf-aiops-ubuntu.zip > SHA256SUMS)
echo "dist/vcf-aiops-ubuntu.zip $(stat -c %s dist/vcf-aiops-ubuntu.zip) bytes · $(unzip -Z1 dist/vcf-aiops-ubuntu.zip | grep -vc '/$') files · $(cut -c1-16 dist/SHA256SUMS)…"
