#!/usr/bin/env bash
# =============================================================================================
#  GitHub 의 최신 VCF AIops 로 업데이트(2.30.0 이상 설치본) — 웹 콘솔 '최신 버전 설치'가 없는 2.56.0 이하에서도 사용
#    curl -fsSLO https://raw.githubusercontent.com/lcscom/aiops/main/scripts/linux/update.sh && sudo bash update.sh
#  하는 일: releases/latest.json → 조각 내려받기·SHA-256 확인 → 합치기 → (새 서명 키면 지문을 보여 주고 등록 여부를 물음) → vcf-aiopsctl patch
#  옵션: --repo 소유자/이름 · --branch 이름 · --check(확인만) · 프록시는 https_proxy 환경 변수(sudo -E)
# =============================================================================================
set -euo pipefail
REPO=lcscom/aiops; BRANCH=main; CHECK=0
while [[ $# -gt 0 ]]; do case "$1" in --repo) REPO="$2"; shift 2 ;; --branch) BRANCH="$2"; shift 2 ;; --check) CHECK=1; shift ;; *) echo "알 수 없는 옵션 $1" >&2; exit 2 ;; esac; done
PREFIX="${AIOPS_PREFIX:-/opt/vcf-aiops}"; CTL="$(command -v vcf-aiopsctl || true)"
for c in curl python3 sha256sum; do command -v "$c" >/dev/null || { echo "$c 필요" >&2; exit 1; }; done
[[ -f "$PREFIX/VERSION" ]] || { echo "$PREFIX 에 VCF AIops 가 없습니다" >&2; exit 1; }
CUR="$(cat "$PREFIX/VERSION")"; BASE="https://raw.githubusercontent.com/$REPO/$BRANCH/releases"
W="$(mktemp -d /var/tmp/aiops-update.XXXXXX)"; trap 'rm -rf -- "${W:?}"' EXIT
curl -fsSL --retry 3 --max-time 60 -o "$W/latest.json" "$BASE/latest.json" || { echo "GitHub 에서 최신 버전 정보를 받지 못했습니다" >&2; exit 1; }
# 첫 줄: 버전 상태 전체해시 키파일 / 다음 줄들: 조각 크기 해시 (이름 형식을 확인해 경로 조작 방지)
python3 - "$W/latest.json" "$CUR" > "$W/list" <<'PY'
import json, re, sys
j = json.load(open(sys.argv[1], encoding="utf-8")); v = str(j["version"]); h = r"[0-9a-f]{64}"
t = lambda s: tuple(int(x) for x in re.findall(r"\d+", s)[:3])
assert j["product"] == "vcf-aiops" and re.fullmatch(r"\d+\.\d+\.\d+", v) and re.fullmatch(h, j["sha256"]) and re.fullmatch(r"[A-Za-z0-9._-]+\.pub", j["signing_key"])
print(v, "newer" if t(v) > t(sys.argv[2]) else "same", j["sha256"], j["signing_key"])
for i, p in enumerate(j["parts"]):
    assert p["name"] == f"vcf-aiops-patch-{v}.tgz.part{i:02d}" and re.fullmatch(h, p["sha256"])
    print(p["name"], int(p["size"]), p["sha256"])
PY
read -r VER STATE SUM KEYF < "$W/list"
echo "현재 $CUR · GitHub 최신 $VER"
[[ "$STATE" == newer ]] || { echo "이미 최신입니다"; exit 0; }
[[ $CHECK -eq 1 ]] && exit 0
[[ $EUID -eq 0 ]] || { echo "설치하려면 sudo 로 실행하세요" >&2; exit 1; }
[[ -n "$CTL" ]] || { echo "vcf-aiopsctl 이 없습니다 — docs/PATCH.md 의 수동 절차를 따르세요" >&2; exit 1; }
B="$W/vcf-aiops-patch-$VER.tgz"; : > "$B"
while read -r n _ h; do
  echo "내려받기 $n"
  curl -fL --retry 3 --progress-bar -o "$W/part" "$BASE/$VER/$n"
  echo "$h  $W/part" | sha256sum -c --quiet - || { echo "SHA-256 불일치: $n" >&2; exit 1; }
  cat "$W/part" >> "$B"
done < <(tail -n +2 "$W/list")
echo "$SUM  $B" | sha256sum -c --quiet - || { echo "합친 번들 SHA-256 불일치" >&2; exit 1; }
curl -fsSL --retry 3 -o "$W/$KEYF" "$BASE/$VER/$KEYF"
# 이미 신뢰하는 키면 그대로 지나가고, 아니면 지문을 보여 주고 yes 를 받는다
if ! vcf-aiopsctl trust-key add "$W/$KEYF"; then echo "서명 키를 등록하지 않아 중단했습니다" >&2; exit 1; fi
vcf-aiopsctl patch "$B"
