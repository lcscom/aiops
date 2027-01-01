#!/usr/bin/env bash
# VCF AIops — 포털에서 누른 IP 차단을 이 서버에 적용(Linux)
#   포털에 이 서버의 차단 목록을 물어 두고(바뀌면 즉시 답을 받음) 전용 테이블(nftables 'aiops_block', 없으면 iptables 'AIOPS-BLOCK')에만 넣는다.
#   기존 방화벽 규칙과 SSH 설정은 바꾸지 않으며, 포털이 명령을 보내 실행하게 할 수는 없다. 목록은 서버별 비밀 값의 서명을 확인한 것만 쓴다.
#   내부 대역·이 서버 주소·--allow 주소는 막지 않는다. 지금 로그인해 있는 주소는 포털에서 '그래도 차단'을 고른 때만 막는다.
# 사용: ip-block.sh --status | --clear(모두 풀고 멈춤) | --resume | --uninstall
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
DIR=/etc/aiops-ipblock; BIN=/usr/local/lib/aiops-ipblock; UNIT=aiops-ipblock; STATE=/var/lib/aiops-ipblock
say() { printf '%s\n' "$*"; }
die() { say "$*" >&2; exit 1; }

hexsum() { sha256sum | cut -d' ' -f1; }
unhex() { local h=$1 o= i; for ((i = 0; i < ${#h}; i += 2)); do o+="\\x${h:i:2}"; done; printf '%b' "$o"; }
hmac() {                                                  # hmac <키> <본문> — 비밀 값이 프로세스 목록에 보이지 않게 셸 안에서 계산
  local k=$1 i c ip= op=
  for ((i = 0; i < 64; i++)); do
    if ((i < ${#k})); then printf -v c '%d' "'${k:i:1}"; else c=0; fi
    printf -v ip '%s%02x' "$ip" $((c ^ 0x36)); printf -v op '%s%02x' "$op" $((c ^ 0x5c))
  done
  local inner; inner=$({ unhex "$ip"; printf '%s' "$2"; } | hexsum)
  { unhex "$op"; unhex "$inner"; } | hexsum
}
is_public() {                                             # 막을 수 있는 외부 주소 하나인가
  local a=$1
  if [[ $a =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    local w=$((10#${BASH_REMATCH[1]})) x=$((10#${BASH_REMATCH[2]})) y=$((10#${BASH_REMATCH[3]})) z=$((10#${BASH_REMATCH[4]}))
    ((w > 255 || x > 255 || y > 255 || z > 255)) && return 1
    ((w == 0 || w == 10 || w == 127 || w >= 224 || (w == 172 && x >= 16 && x <= 31) || (w == 192 && x == 168) || (w == 169 && x == 254) || (w == 100 && x >= 64 && x <= 127))) && return 1
    return 0
  fi
  [[ $a =~ ^[23][0-9a-fA-F]{0,3}:[0-9a-fA-F:]{1,40}$ ]]
}
cover() {                                                # cover <막을 것> "<주소…>" — 그 주소이거나 그 대역 안인가
  case $1 in */24) case " $2" in *" ${1%0/24}"[0-9]*) return 0;; esac; return 1;; *) has "$1" "$2";; esac
}
has() { case " $2 " in *" $1 "*) return 0;; esac; return 1; }

apply() {                                                 # apply "<v4…>" "<v6…>" — 한 번에 바꿈(빈 목록이면 테이블을 없앰)
  local v4=$1 v6=$2 j4 j6
  if [ "$FW" = nft ]; then
    if [ -z "$v4$v6" ]; then nft list table inet aiops_block >/dev/null 2>&1 && nft delete table inet aiops_block; return 0; fi
    j4=$(tr ' ' ',' <<<"$v4"); j6=$(tr ' ' ',' <<<"$v6")
    { say "table inet aiops_block"; say "delete table inet aiops_block"; say "table inet aiops_block {"
      say " set addr4 { type ipv4_addr; flags interval; ${j4:+elements = { $j4 \};} }"; say " set addr6 { type ipv6_addr; ${j6:+elements = { $j6 \};} }"
      say " chain in { type filter hook input priority -150; policy accept; ip saddr @addr4 drop; ip6 saddr @addr6 drop; }"; say "}"; } | sed 's/\\}/}/g' | nft -f -
  else
    local t f l
    for t in iptables ip6tables; do
      command -v $t >/dev/null || continue
      [ $t = iptables ] && l=$v4 || l=$v6
      if [ -z "$l" ]; then $t -w -D INPUT -j AIOPS-BLOCK 2>/dev/null; $t -w -F AIOPS-BLOCK 2>/dev/null; $t -w -X AIOPS-BLOCK 2>/dev/null; continue; fi
      { say "*filter"; say ":AIOPS-BLOCK - [0:0]"; for f in $l; do say "-A AIOPS-BLOCK -s $f -j DROP"; done; say COMMIT; } | $t-restore -w --noflush || return 1
      $t -w -C INPUT -j AIOPS-BLOCK 2>/dev/null || $t -w -I INPUT 1 -j AIOPS-BLOCK
    done
  fi
}
present() { if [ "$FW" = nft ]; then nft list table inet aiops_block >/dev/null 2>&1; else iptables -w -C INPUT -j AIOPS-BLOCK 2>/dev/null || ip6tables -w -C INPUT -j AIOPS-BLOCK 2>/dev/null; fi; }
pick() { if command -v nft >/dev/null && nft list tables >/dev/null 2>&1; then FW=nft; elif command -v iptables >/dev/null; then FW=iptables; else FW=; fi; }

fetch() {                                                 # fetch <rev> <개수> <미룬 주소> [기다림] → BODY. 서명이 맞을 때만 0
  local n q t head sig
  n=$(tr -d - </proc/sys/kernel/random/uuid)
  q="n=$n&r=$1&c=$2&o=&k=$3&v=2&s=$(hmac "$KEY" "$n|$1|$2||$3|2")${4:+&w=1}"
  t=${SERVER#*://}; t=${t%:*}; t=${t#[}; t=${t%]}
  ERR=$(curl -fsSk --noproxy "$t" --max-time 40 --max-filesize 2000000 "$SERVER/feed/winblock/$ID?$q" -o "$STATE/download.tmp" 2>&1) || { ERR="포털에서 목록을 받지 못함: $ERR"; return 1; }
  t=$(cat "$STATE/download.tmp"; printf x); t=${t%x}; head=${t%%$'\n'*}; BODY=${t#*$'\n'}
  sig=$(hmac "$KEY" "$n"$'\n'"$BODY")
  [ "$head" = "AIOPSBLOCK1 $sig" ] || { ERR='목록의 서명이 맞지 않아 쓰지 않음'; return 1; }
}
load() { [ -r "$DIR/config" ] || die '설치되어 있지 않습니다.'; . "$DIR/config"; pick; [ -n "$FW" ] || die 'nftables 도 iptables 도 없습니다.'; }

run() {
  load
  local -A net
  local body= rev=- done_= first=1 cnt=0 skip= bad= quick now self live v4 v6 ip until force r sig fresh a
  [ -r "$STATE/list" ] && body=$(cat "$STATE/list")
  say "시작($FW)"
  while :; do
    quick=; 
    if fetch "$rev" "$cnt" "${skip// /,}" wait; then
      quick=1; [ -n "$bad" ] && say '포털 연결 복구'; bad=
      BODY=${BODY%$'\n'}; if [ "$BODY" != "$body" ]; then body=$BODY; printf '%s' "$body" >"$STATE/list.tmp" && mv "$STATE/list.tmp" "$STATE/list"; fi
    elif [ "$ERR" != "$bad" ]; then bad=$ERR; say "$bad — 마지막 목록을 계속 씀"; fi
    now=$(date +%s); self=" $(ip -o addr show 2>/dev/null | awk '{split($4,a,"/"); printf "%s ", a[1]}')"; live=" $(who 2>/dev/null | grep -oE '\([0-9a-fA-F:.]+\)' | tr -d '()' | tr '\n' ' ')"
    v4=; v6=; skip=; cnt=0; net=()
    while read -r ip until force; do                       # 대역 먼저 — 그 안의 주소는 따로 넣지 않게(겹치면 nft 가 거절)
      [[ $ip == *.0/24 && $until =~ ^[0-9]{9,11}$ && $force =~ ^[01]$ ]] && is_public "${ip%/24}" && ((until > now)) || continue
      if cover "$ip" "$self" || cover "$ip" "$ALLOW" || { [ "$force" = 0 ] && cover "$ip" "$live"; }; then skip+="${skip:+ }$ip"; continue; fi
      net[${ip%0/24}]=1; cnt=$((cnt + 1)); v4+="${v4:+ }$ip"
    done <<<"$body"
    while read -r ip until force; do
      [[ $until =~ ^[0-9]{9,11}$ && $force =~ ^[01]$ ]] && is_public "$ip" && ((until > now)) || continue
      if has "$ip" "$self" || has "$ip" "$ALLOW" || { [ "$force" = 0 ] && has "$ip" "$live"; }; then skip+="${skip:+ }$ip"; continue; fi
      cnt=$((cnt + 1)); [[ $ip != *:* && -n ${net[${ip%.*}.]:-} ]] && continue
      if [[ $ip == *:* ]]; then v6+="${v6:+ }$ip"; else v4+="${v4:+ }$ip"; fi
    done <<<"$body"
    sig="$v4|$v6"; fresh=
    if [ -n "$first" ] || [ "$sig" != "$done_" ] || { [ "$cnt" -gt 0 ] && ! present; }; then
      if apply "$v4" "$v6"; then { [ -z "$first" ] || [ "$cnt" -gt 0 ]; } && say "적용 ${cnt}개${skip:+ · 미룸 $skip}"; done_=$sig; first=; fresh=1
      else say '방화벽에 넣지 못함 — 30초 뒤 다시'; done_=; cnt=0; rev=-; sleep 30; continue; fi
    fi
    r=-; [[ $body =~ ^rev\ ([0-9a-f]{12}) ]] && r=${BASH_REMATCH[1]}
    if [ "$r" != "$rev" ] || [ -n "$fresh" ]; then rev=$r; [ -n "$quick" ] && continue; fi
    sleep $([ -n "$quick" ] && echo 1 || echo 10)
  done
}

status() {
  load
  say "상태: $(systemctl is-active $UNIT 2>/dev/null) · $FW · 막고 있는 주소 $(if [ "$FW" = nft ]; then nft list table inet aiops_block 2>/dev/null | tr ',{}' '\n\n\n' | grep -cE '^[[:space:]]*([0-9]+\.){3}[0-9]+(/24)?[[:space:]]*$|^[[:space:]]*[23][0-9a-f]*:[0-9a-f:]+[[:space:]]*$'; else iptables -w -S AIOPS-BLOCK 2>/dev/null | grep -c DROP; fi)개"
  journalctl -u $UNIT -n 6 --no-pager -o cat 2>/dev/null
}

CMD=${1:-}; [ "$CMD" = --run ] && { run; exit; }
[ "$(id -u)" = 0 ] || die 'sudo 로 실행하세요.'
case $CMD in
  --status) status;;
  --clear) load; systemctl disable --now $UNIT >/dev/null 2>&1; apply '' ''; say '차단을 모두 풀고 멈췄습니다. 다시 켜기: --resume';;
  --resume) systemctl enable --now $UNIT >/dev/null 2>&1 && say '다시 켰습니다.';;
  --uninstall) [ -r "$DIR/config" ] && { load; systemctl disable --now $UNIT >/dev/null 2>&1; apply '' ''; }; rm -rf "$DIR" "$BIN" "$STATE" /etc/systemd/system/$UNIT.service; systemctl daemon-reload; say '제거했습니다(차단 규칙 포함).';;
  --install)
    shift; FOR= SERVER= ID= ALLOW=
    while [ $# -gt 1 ]; do case $1 in --for) FOR=$2;; --server) SERVER=$2;; --id) ID=$2;; --allow) ALLOW=${2//,/ };; *) die "모르는 옵션: $1";; esac; shift 2; done
    read -r KEY || true                                   # 비밀 값은 표준 입력으로 — sudo 기록·프로세스 목록에 남지 않게
    command -v systemctl >/dev/null || die 'systemd 가 필요합니다.'; command -v curl >/dev/null || die 'curl 이 필요합니다.'
    me=$(hostname -f 2>/dev/null || hostname); [ -z "$FOR" ] || [ "${FOR%%.*}" = "${me%%.*}" ] || [ "${FOR%%.*}" = "$(hostname -s)" ] || die "이 명령은 '$FOR' 서버용입니다. 지금 서버는 '$me' 입니다."
    url='^https?://[][A-Za-z0-9.:_-]+$'
    [[ $SERVER =~ $url && $ID =~ ^[A-Za-z0-9_-]{16,40}$ && $KEY =~ ^[A-Za-z0-9_-]{32,64}$ ]] || die '포털 화면의 설치 명령을 그대로 붙여 넣으세요.'
    for a in $ALLOW; do [[ $a =~ ^[0-9a-fA-F:.]+$ ]] || die "--allow 는 IP 주소만 됩니다: $a"; done
    pick; [ -n "$FW" ] || die 'nftables 나 iptables 가 필요합니다.'
    install -d -m 700 "$DIR" "$STATE"; install -d -m 755 "$BIN"
    fetch - 0 '' || { [ -f /etc/systemd/system/$UNIT.service ] || rm -rf "$DIR" "$BIN" "$STATE"; die "설치하지 않았습니다 — $ERR"; }
    [ "$0" -ef "$BIN/ip-block.sh" ] || install -m 755 "$0" "$BIN/ip-block.sh"
    (umask 077; printf "SERVER='%s'\nID='%s'\nKEY='%s'\nALLOW='%s'\n" "$SERVER" "$ID" "$KEY" "$ALLOW" >"$DIR/config"); rm -f "$STATE/list"
    printf '[Unit]\nDescription=VCF AIops portal IP block\nAfter=network-online.target nftables.service firewalld.service ufw.service\nWants=network-online.target\n[Service]\nExecStart=%s/ip-block.sh --run\nRestart=always\nRestartSec=10\n[Install]\nWantedBy=multi-user.target\n' "$BIN" >/etc/systemd/system/$UNIT.service
    systemctl daemon-reload; systemctl enable $UNIT >/dev/null 2>&1; systemctl restart $UNIT || die "시작하지 못했습니다 — journalctl -u $UNIT"
    for _ in 1 2 3 4 5 6 7 8; do [ -s "$STATE/list" ] && break; sleep 1; done
    say '설치했습니다 — 이제 포털에서 차단을 누르면 몇 초 안에 이 서버에 적용됩니다.'; status;;
  *) sed -n '2,7p' "$0";;
esac
