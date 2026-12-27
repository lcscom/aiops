#!/usr/bin/env bash
# =============================================================================================
#  VCF AIops 에이전트 — VM 게스트 · 물리 서버(Linux) OS 로그 실시간 전송
#
#  모드
#   fluentbit (기본) : Fluent Bit → HTTPS POST /api/ingest (journald + 지정 로그 파일, 60초 하트비트,
#                      디스크 버퍼 1GB — 네트워크·서버 장애 시 보관 후 재전송)
#   rsyslog          : 패키지 추가 설치 없이 OS 기본 rsyslog → syslog TCP(514) 또는 TLS(6514, rsyslog-gnutls 필요)
#                      RFC5424 구조화 데이터 [aiops@32473 kind=… role=…] + 60초 하트비트(systemd 타이머 · logger)
#
#  사용 예 (AIOps 화면 › VM·서버 에이전트 › 등록 이 명령을 생성해 줍니다)
#   sudo bash install-agent.sh --server https://aiops.vcf.lab:8630 --token aiops_xxx --kind vm --role DB
#   sudo bash install-agent.sh --server https://aiops.vcf.lab:8630 --token aiops_xxx --ca /root/corp-ca.pem \
#        --file '/var/log/app/*.log' --file '/opt/was/logs/SystemOut.log'
#   sudo bash install-agent.sh --mode rsyslog --server https://aiops.vcf.lab:8630 --syslog-proto tcp
#   sudo bash install-agent.sh --server … --token … --package /tmp/fluent-bit_5.1.3_amd64.deb     # 망분리(오프라인)
#
#  지원: Ubuntu 20.04+/Debian 11+ (apt) · RHEL/Rocky/Alma/Oracle 8·9 (dnf) · SLES 15 (zypper, --package 권장)
#        Photon OS 3·4·5 (tdnf) — Photon 저장소에 Fluent Bit 패키지가 없어 기본은 rsyslog 모드로 자동 전환,
#        Fluent Bit 을 쓰려면 RHEL 9 용 rpm 을 받아 --package 로 지정(tdnf 가 의존성 해결)
# =============================================================================================
set -euo pipefail

SERVER=""; TOKEN=""; KIND=""; ROLE=""; MODE="fluentbit"; CA=""; INSECURE=0; PACKAGE=""
SYSLOG_PROTO="tcp"; SYSLOG_PORT=""; FILES=(); HOSTNAME_OVERRIDE=""; VMNAME=""; BUFFER="1G"

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
die()   { echo -e "\e[31m✖ $*\e[0m" >&2; exit 1; }
ok()    { echo -e "\e[32m✔\e[0m $*"; }
step()  { echo -e "\n\e[36m▶ $*\e[0m"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2%/}"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --kind) KIND="$2"; shift 2 ;;
    --role) ROLE="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --ca) CA="$2"; shift 2 ;;
    --insecure) INSECURE=1; shift ;;
    --package) PACKAGE="$2"; shift 2 ;;
    --file) FILES+=("$2"); shift 2 ;;
    --syslog-proto) SYSLOG_PROTO="$2"; shift 2 ;;
    --syslog-port) SYSLOG_PORT="$2"; shift 2 ;;
    --hostname) HOSTNAME_OVERRIDE="$2"; shift 2 ;;
    --vm-name) VMNAME="$2"; shift 2 ;;
    --buffer) BUFFER="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) die "알 수 없는 옵션: $1 (--help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "root(sudo)로 실행하세요."
[[ -n "$SERVER" ]] || die "--server https://<AIOps 주소>:8630 가 필요합니다."
[[ "$MODE" == "fluentbit" || "$MODE" == "rsyslog" ]] || die "--mode 는 fluentbit | rsyslog"
[[ "$MODE" == "rsyslog" || -n "$TOKEN" ]] || die "fluentbit 모드는 --token(AIOps API 토큰, scope=ingest)이 필요합니다."
[[ -z "$ROLE" || "$ROLE" =~ ^[A-Za-z0-9_-]{1,30}$ ]] || die "--role 은 영문·숫자·-_ 30자 이내"
[[ -z "$CA" || -r "$CA" ]] || die "--ca 파일을 읽을 수 없습니다: $CA"

# ---------------------------------------------------------------- 환경 판별
. /etc/os-release
OS_ID="${ID:-linux}"; OS_LIKE="${ID_LIKE:-}"
if [[ -z "$KIND" ]]; then        # 가상화 여부로 자동 판별(VMware → vm, 물리 → baremetal)
  virt="$(systemd-detect-virt 2>/dev/null || true)"
  if [[ -z "$virt" || "$virt" == "none" ]]; then KIND="baremetal"; else KIND="vm"; fi
fi
[[ "$KIND" == "vm" || "$KIND" == "baremetal" ]] || die "--kind 는 vm | baremetal"
HOST="${HOSTNAME_OVERRIDE:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || hostnamectl --static 2>/dev/null || cat /proc/sys/kernel/hostname)}"
proto="${SERVER%%://*}"; rest="${SERVER#*://}"; hostport="${rest%%/*}"
SRV_HOST="${hostport%%:*}"
if [[ "$hostport" == *:* ]]; then SRV_PORT="${hostport##*:}"; elif [[ "$proto" == "https" ]]; then SRV_PORT=443; else SRV_PORT=80; fi
[[ -n "$SRV_HOST" ]] || die "--server 형식 오류: $SERVER"

pkg_family() {
  case " $OS_ID $OS_LIKE " in
    *" ubuntu "*|*" debian "*) echo apt ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*) echo dnf ;;
    *" sles "*|*" suse "*|*" opensuse"*) echo zypper ;;
    *" photon "*) echo tdnf ;;
    *) echo unknown ;;
  esac
}
FAM="$(pkg_family)"
if [[ "$FAM" == "tdnf" && "$MODE" == "fluentbit" && -z "$PACKAGE" && ! -x /opt/fluent-bit/bin/fluent-bit ]]; then
  echo "  ! Photon OS 저장소에는 Fluent Bit 패키지가 없습니다 → rsyslog 모드로 전환(TCP ${SYSLOG_PORT:-514}, 토큰 불필요)."
  echo "    Fluent Bit 을 쓰려면 RHEL 9 용 fluent-bit rpm 을 받아 --package 로 지정하세요."
  MODE="rsyslog"
fi
echo "대상 서버 ${SRV_HOST}:${SRV_PORT} (${proto}) · 이 호스트 ${HOST} · 종류 ${KIND}${ROLE:+ · 역할 $ROLE} · 모드 ${MODE} · OS ${PRETTY_NAME:-$OS_ID}"

curl_tls() {   # 서버 접속 시험용 curl TLS 옵션
  if [[ -n "$CA" ]]; then echo "--cacert $CA"; elif [[ $INSECURE -eq 1 ]]; then echo "-k"; fi
}

# =============================================================== fluentbit 모드
install_fluentbit() {
  if [[ -x /opt/fluent-bit/bin/fluent-bit ]]; then ok "Fluent Bit 이미 설치됨: $(/opt/fluent-bit/bin/fluent-bit --version 2>/dev/null | head -1)"; return; fi
  step "Fluent Bit 설치"
  if [[ -n "$PACKAGE" ]]; then
    [[ -r "$PACKAGE" ]] || die "--package 파일 없음: $PACKAGE"
    case "$PACKAGE" in
      *.deb) apt-get install -y "$PACKAGE" ;;
      *.rpm) if command -v tdnf >/dev/null; then tdnf install -y "$PACKAGE";
             elif command -v dnf >/dev/null; then dnf install -y "$PACKAGE"; elif command -v zypper >/dev/null; then zypper --non-interactive install --allow-unsigned-rpm "$PACKAGE"; else rpm -Uvh "$PACKAGE"; fi ;;
      *) die "--package 는 .deb 또는 .rpm" ;;
    esac
  elif [[ "$FAM" == "apt" ]]; then
    # 공식 저장소(docs.fluentbit.io › Installation › Ubuntu/Debian)
    apt-get update -y >/dev/null
    apt-get install -y curl gnupg ca-certificates >/dev/null
    curl -fsSL https://packages.fluentbit.io/fluentbit.key | gpg --dearmor > /usr/share/keyrings/fluentbit-keyring.gpg
    codename="${VERSION_CODENAME:-$(lsb_release -cs 2>/dev/null)}"
    echo "deb [signed-by=/usr/share/keyrings/fluentbit-keyring.gpg] https://packages.fluentbit.io/${OS_ID}/${codename} ${codename} main" \
      > /etc/apt/sources.list.d/fluent-bit.list
    apt-get update -y >/dev/null
    apt-get install -y fluent-bit
  elif [[ "$FAM" == "dnf" ]]; then
    # 공식 설치 스크립트가 배포판별 저장소를 구성
    curl -fsSL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sh
  else
    die "자동 설치 미지원 배포판($OS_ID) — Fluent Bit 패키지를 받아 --package 로 지정하세요."
  fi
  [[ -x /opt/fluent-bit/bin/fluent-bit ]] || die "Fluent Bit 설치 실패"
  ok "$(/opt/fluent-bit/bin/fluent-bit --version | head -1)"
}

write_fluentbit_conf() {
  step "구성 파일 작성: /etc/fluent-bit/fluent-bit.conf"
  install -d -m 0750 /etc/fluent-bit /var/lib/fluent-bit/storage
  local tls_lines=""
  if [[ "$proto" == "https" ]]; then
    tls_lines="    tls               On"$'\n'
    if [[ -n "$CA" ]]; then
      install -m 0644 "$CA" /etc/fluent-bit/aiops-ca.pem
      tls_lines+="    tls.verify        On"$'\n'"    tls.verify_hostname On"$'\n'"    tls.ca_file       /etc/fluent-bit/aiops-ca.pem"$'\n'
    elif [[ $INSECURE -eq 1 ]]; then
      tls_lines+="    tls.verify        Off"$'\n'
    else
      tls_lines+="    tls.verify        On"$'\n'
    fi
    tls_lines+="    tls.vhost         ${SRV_HOST}"$'\n'
  fi
  local files_block="" i=0
  for f in "${FILES[@]}"; do
    i=$((i+1))
    files_block+="
[INPUT]
    Name              tail
    Tag               os.file.${i}
    Path              ${f}
    Path_Key          file
    DB                /var/lib/fluent-bit/tail-${i}.db
    Skip_Long_Lines   On
    Refresh_Interval  5
    Rotate_Wait       10
    storage.type      filesystem
"
  done
  umask 077
  cat > /etc/fluent-bit/fluent-bit.conf <<EOF
# VCF AIops 에이전트 — install-agent.sh 가 생성 ($(date '+%F %T'))
# 이 서버: ${HOST} (${KIND}${ROLE:+, ${ROLE}})  →  ${SERVER}/api/ingest
[SERVICE]
    Flush                     1
    Log_Level                 warn
    storage.path              /var/lib/fluent-bit/storage
    storage.sync              normal
    storage.backlog.mem_limit 16M
    scheduler.cap             60

# OS 저널(커널·systemd 서비스·sshd·cron 등 모든 syslog 포함) — 설치 이후 신규분부터
[INPUT]
    Name              systemd
    Tag               os.journal
    DB                /var/lib/fluent-bit/journal.db
    Read_From_Tail    On
    storage.type      filesystem
${files_block}
# 하트비트 60초 — 로그가 조용해도 에이전트 생존을 AIOps 가 판정(5분 무응답 시 경보)
[INPUT]
    Name              dummy
    Tag               aiops.hb
    Dummy             {"aiops_heartbeat":1}
    Interval_Sec      60

# debug(PRIORITY=7) 제외
[FILTER]
    Name              grep
    Match             os.journal
    Exclude           PRIORITY ^7\$

[FILTER]
    Name              record_modifier
    Match             *
    Record            aiops_host ${HOST}
    Record            aiops_kind ${KIND}
    Record            aiops_os linux
    Record            aiops_distro ${OS_ID}
    Record            aiops_agent fluent-bit
${ROLE:+    Record            aiops_role ${ROLE}
}${VMNAME:+    Record            aiops_vm ${VMNAME}
}
[OUTPUT]
    Name              http
    Match             *
    Host              ${SRV_HOST}
    Port              ${SRV_PORT}
    URI               /api/ingest
    Format            json
    json_date_key     date
    json_date_format  double
    Header            X-AIOps-Token ${TOKEN}
    compress          gzip
${tls_lines}    Retry_Limit       no_limits
    storage.total_limit_size ${BUFFER}
EOF
  chmod 600 /etc/fluent-bit/fluent-bit.conf
  # 패키지 버전에 따라 기본 구성 파일(.conf/.yaml)이 달라도 이 파일로 기동되도록 drop-in 고정
  install -d /etc/systemd/system/fluent-bit.service.d
  cat > /etc/systemd/system/fluent-bit.service.d/10-vcf-aiops.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/fluent-bit.conf
Restart=always
RestartSec=5
EOF
  /opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/fluent-bit.conf --dry-run >/dev/null 2>&1 \
    && ok "구성 문법 검사 통과" || echo "  ! --dry-run 미지원 버전 — 기동 로그로 확인합니다"
}

probe_server() {
  step "AIOps 서버 접속·토큰 시험"
  local code
  code=$(curl -sS --noproxy "$SRV_HOST" -o /tmp/aiops-probe.$$ -w "%{http_code}" $(curl_tls) --max-time 10 -X POST "${SERVER}/api/ingest" \
           -H "X-AIOps-Token: ${TOKEN}" -H 'Content-Type: application/json' \
           -d "[{\"aiops_heartbeat\":1,\"aiops_host\":\"${HOST}\",\"aiops_kind\":\"${KIND}\",\"aiops_os\":\"linux\",\"aiops_agent\":\"fluent-bit\"${ROLE:+,\"aiops_role\":\"${ROLE}\"}}]" || true)
  case "$code" in
    200) ok "접속·토큰 정상 ($(cat /tmp/aiops-probe.$$))" ;;
    401) die "토큰 거부(401) — AIOps 화면에서 ingest 토큰을 다시 발급하세요." ;;
    000) die "서버 접속 불가 — ${SRV_HOST}:${SRV_PORT} 방화벽·DNS·인증서(--ca 또는 --insecure)를 확인하세요." ;;
    *) die "예상치 못한 응답 HTTP ${code}: $(head -c 300 /tmp/aiops-probe.$$ 2>/dev/null)" ;;
  esac
  rm -f /tmp/aiops-probe.$$
}

# =============================================================== rsyslog 모드
install_rsyslog_mode() {
  command -v rsyslogd >/dev/null || {
    step "rsyslog 설치"
    case "$FAM" in apt) apt-get install -y rsyslog ;; dnf) dnf install -y rsyslog ;; zypper) zypper --non-interactive install rsyslog ;;
                   tdnf) tdnf install -y rsyslog ;; *) die "rsyslog 없음" ;; esac
  }
  local port="$SYSLOG_PORT" drv=""
  if [[ "$SYSLOG_PROTO" == "tls" ]]; then
    port="${port:-6514}"
    [[ -n "$CA" ]] || die "TLS 모드는 --ca <AIOps 서버 인증서를 발급한 CA PEM> 이 필요합니다."
    case "$FAM" in apt) dpkg -s rsyslog-gnutls >/dev/null 2>&1 || apt-get install -y rsyslog-gnutls ;;
                   dnf) rpm -q rsyslog-gnutls >/dev/null 2>&1 || dnf install -y rsyslog-gnutls ;;
                   tdnf) : ;;   # Photon: gtls 드라이버가 rsyslog 본 패키지에 포함 ;;
    esac
    install -m 0644 "$CA" /etc/rsyslog.d/aiops-ca.pem
    drv=' StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="'"${SRV_HOST}"'"'
  else
    port="${port:-514}"
  fi
  step "rsyslog 전달 구성: /etc/rsyslog.d/90-vcf-aiops.conf (${SYSLOG_PROTO}/${port})"
  {
    echo "# VCF AIops — install-agent.sh 생성 ($(date '+%F %T')) · ${HOST} (${KIND}${ROLE:+, ${ROLE}})"
    [[ "$SYSLOG_PROTO" == "tls" ]] && echo 'global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/aiops-ca.pem")'
    [[ -n "$HOSTNAME_OVERRIDE" ]] && echo "global(localHostname=\"${HOSTNAME_OVERRIDE}\")"
    echo "template(name=\"AIOpsRFC5424\" type=\"string\" string=\"<%PRI%>1 %TIMESTAMP:::date-rfc3339% %HOSTNAME% %APP-NAME% %PROCID% %MSGID% [aiops@32473 kind=\\\"${KIND}\\\"${ROLE:+ role=\\\"${ROLE}\\\"} os=\\\"linux\\\" distro=\\\"${OS_ID}\\\" agent=\\\"rsyslog\\\"] %msg%\\n\")"
    echo "*.info action(type=\"omfwd\" target=\"${SRV_HOST}\" port=\"${port}\" protocol=\"tcp\" template=\"AIOpsRFC5424\" TCP_Framing=\"octet-counted\"${drv}"
    echo "       queue.type=\"LinkedList\" queue.filename=\"vcf_aiops_fwd\" queue.maxDiskSpace=\"${BUFFER,,}\" queue.saveOnShutdown=\"on\" action.resumeRetryCount=\"-1\")"
  } > /etc/rsyslog.d/90-vcf-aiops.conf
  rsyslogd -N1 >/dev/null 2>&1 && ok "rsyslog 구성 검사 통과" || die "rsyslog 구성 오류 — rsyslogd -N1 로 확인"
  # 하트비트: 60초마다 logger 1줄(AIOps 가 aiops-heartbeat 태그를 에이전트 생존 신호로 처리, 저장하지 않음)
  cat > /etc/systemd/system/aiops-heartbeat.service <<'EOF'
[Unit]
Description=VCF AIops agent heartbeat (rsyslog mode)
[Service]
Type=oneshot
ExecStart=/usr/bin/logger -t aiops-heartbeat -p syslog.info alive
EOF
  cat > /etc/systemd/system/aiops-heartbeat.timer <<'EOF'
[Unit]
Description=VCF AIops agent heartbeat every 60s
[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now aiops-heartbeat.timer >/dev/null
  systemctl enable rsyslog >/dev/null 2>&1 || true     # Photon 등 기본 비활성 배포판
  systemctl restart rsyslog
  ok "rsyslog 재시작 · 하트비트 타이머 활성"
}

# =============================================================== 노출 점검(2.74.0) — 1시간마다 설정을 읽기만 해서 저널에 한 줄 남김
write_posture() {
  command -v systemctl >/dev/null || return 0
  step "노출 점검 등록(1시간마다 · 읽기만)"
  install -d -m 0755 /usr/local/lib/aiops-agent
  cat > /usr/local/lib/aiops-agent/posture.sh <<'POSTURE'
#!/usr/bin/env bash
# VCF AIops 노출 점검 — SSH 설정·열린 포트·방화벽·계정·키 지문·업데이트를 읽어 한 줄로 출력. 아무것도 바꾸지 않으며 비밀번호 해시·키 원문은 내보내지 않음
#   직접 보기: sudo /usr/local/lib/aiops-agent/posture.sh --show
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
O="AIOPS1 "; ERR=""
j()   { paste -sd, - | sed 's/,,*/,/g;s/^,//;s/,$//'; }
put() { O+="$1=$(printf '%s' "$2" | tr '\n\t' '  ' | tr -d ';=' | cut -c1-"${3:-900}");"; }
err() { ERR+="${ERR:+,}$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
. /etc/os-release 2>/dev/null; put os "${PRETTY_NAME:-$ID}"; put kern "$(uname -r)"; put up "$(( $(cut -d. -f1 /proc/uptime) / 86400 ))"
put ips "$(ip -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' | j)"
# SSH — 외부에서 온 접속에 실제로 적용되는 값(Match 포함)
if have sshd; then
  [ -d /run/sshd ] || mkdir -p /run/sshd 2>/dev/null
  T="$(sshd -T -C user=root,host=ext,addr=203.0.113.1 2>/dev/null || sshd -T 2>/dev/null)"
  if [ -n "$T" ]; then
    for k in passwordauthentication kbdinteractiveauthentication permitrootlogin permitemptypasswords maxauthtries; do put "ssh_$k" "$(awk -v k=$k '$1==k{print $2; exit}' <<<"$T")"; done
    grep -q '^kbdinteractiveauthentication' <<<"$T" || put ssh_kbdinteractiveauthentication "$(awk '$1=="challengeresponseauthentication"{print $2; exit}' <<<"$T")"
    put ssh_port "$(awk '$1=="port"{print $2}' <<<"$T" | paste -sd' ' -)"
    put ssh_allow "$(awk '$1~/^allow(users|groups)$/{$1="";print}' <<<"$T" | paste -sd' ' -)"
  else err sshd; fi
fi
A=0; for u in ssh sshd ssh.socket sshd.socket; do systemctl is-active --quiet $u 2>/dev/null && A=1; done; put sshon $A
if have ss; then
  put listen "$(ss -H -ltnp 2>/dev/null | awk '{n=split($4,a,":"); p=a[n]; h=substr($4,1,length($4)-length(p)-1); q=""; if (match($0,/users:\(\("[^"]+/)) q=substr($0,RSTART+9,RLENGTH-9); print h"|"p"|"q}' | sort -u | head -80 | j)" 2600
else err listen; fi
# 방화벽 — 들어오는 접속을 막는 것이 하나라도 있는가
FW=none
if grep -qi '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null && have ufw; then FW=ufw
elif systemctl is-active --quiet firewalld 2>/dev/null; then FW=firewalld
elif have nft && nft list ruleset 2>/dev/null | awk '/hook input/{i=1; if (/policy drop/) f=1} i&&!/@addr/&&/(^|[ \t])(drop|reject)/{f=1} /^\t}/{i=0} END{exit !f}'; then FW=nftables
elif have iptables && iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT DROP|-j (DROP|REJECT)'; then FW=iptables; fi
put fw $FW
ADM="$( { for g in sudo wheel admin; do getent group $g | cut -d: -f4 | tr ',' '\n'; done; } | grep -v '^$' | sort -u)"
put admins "$(j <<<"$ADM")"
put uid0 "$(awk -F: '$3==0&&$1!="root"{print $1}' /etc/passwd | j)"
if [ -r /etc/shadow ]; then
  put nopw "$(awk -F: 'NR==FNR{if($7!~/(nologin|false|sync|halt|shutdown)$/)s[$1]=1;next} ($1 in s)&&$2==""{print $1}' /etc/passwd /etc/shadow | j)"
  D=$(( $(date +%s) / 86400 ))
  put users "$(awk -F: -v d=$D -v adm=" $(tr '\n' ' ' <<<"$ADM")" 'NR==FNR{if($7!~/(nologin|false|sync|halt|shutdown)$/)s[$1]=1;next} ($1 in s)&&$2~/^[$_]/{print $1"|"((index(adm," "$1" ")||$1=="root")?1:0)"|"($3>0?d-$3:"")}' /etc/passwd /etc/shadow | head -40 | j)" 1500
else err shadow; fi
K=""
while IFS=: read -r u _ _ _ _ h _; do
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -f "$f" ] && K+="$(timeout 5 ssh-keygen -lf "$f" 2>/dev/null | awk -v u="$u" '{print u"|"substr($2,8,16)}')"$'\n'
  done
done < <(sort -u -t: -k6,6 /etc/passwd)
put keys "$(tr -d '=' <<<"$K" | grep -v '^$' | head -60 | j)" 2200
put nopasswd "$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^[[:space:]]*#' | awk '/NOPASSWD/{print $1}' | sort -u | j)"
# 업데이트 — 이미 받아 둔 목록으로만 셈(저장소에 접속하지 않음)
if have apt-get; then put sec "$(timeout 60 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst' | grep -ciE 'security')"
elif have dnf; then X="$(timeout 90 dnf -C -q updateinfo list --security 2>/dev/null)" && put sec "$(grep -c . <<<"$X")" || err sec
else err sec; fi
R=0; [ -f /var/run/reboot-required ] && R=1; have needs-restarting && { timeout 60 needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && R=1; }; put reboot $R
if have fail2ban-client; then
  if S="$(timeout 10 fail2ban-client status sshd 2>/dev/null)"; then put f2b on; put f2bn "$(awk -F'\t' '/Currently banned/{print $NF}' <<<"$S")"; else put f2b off; fi
fi
put cron "$( { ls -1 /etc/cron.d 2>/dev/null | sed 's|^|/etc/cron.d/|'; ls -1 /var/spool/cron/crontabs 2>/dev/null | sed 's|^|crontab |'; [ -d /var/spool/cron/crontabs ] || ls -1 /var/spool/cron 2>/dev/null | sed 's|^|crontab |'; } | sort -u | j)"
[ -s /etc/ld.so.preload ] && put preload "$(paste -sd' ' /etc/ld.so.preload)" 200
put err "$ERR"
if [ "${1:-}" = "--show" ]; then tr ';' '\n' <<<"$O"; else logger -t aiops-posture -p daemon.notice --size 8000 -- "$O" 2>/dev/null || logger -t aiops-posture -p daemon.notice -- "$O"; fi
POSTURE
  chmod 0755 /usr/local/lib/aiops-agent/posture.sh
  cat > /etc/systemd/system/aiops-posture.service <<'EOF'
[Unit]
Description=VCF AIops exposure check (read-only)
[Service]
Type=oneshot
ExecStart=/usr/local/lib/aiops-agent/posture.sh
Nice=10
TimeoutStartSec=300
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=read-only
PrivateTmp=yes
EOF
  cat > /etc/systemd/system/aiops-posture.timer <<'EOF'
[Unit]
Description=VCF AIops exposure check every hour
[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
RandomizedDelaySec=120
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now aiops-posture.timer >/dev/null 2>&1 || true
  systemctl start aiops-posture.service && ok "노출 점검 완료 — 직접 보기: sudo /usr/local/lib/aiops-agent/posture.sh --show" \
    || echo "  ! 노출 점검 실패 — journalctl -u aiops-posture 로 확인(로그 전송에는 영향 없음)"
}

# =============================================================== 실행
if [[ "$MODE" == "fluentbit" ]]; then
  probe_server
  install_fluentbit
  write_fluentbit_conf
  systemctl daemon-reload
  systemctl enable fluent-bit >/dev/null 2>&1 || true
  systemctl restart fluent-bit
  sleep 3
  systemctl is-active --quiet fluent-bit || { journalctl -u fluent-bit -n 30 --no-pager; die "fluent-bit 기동 실패"; }
  ok "fluent-bit 동작 중 — 상태: systemctl status fluent-bit · 로그: journalctl -u fluent-bit -f"
else
  install_rsyslog_mode
fi
write_posture
logger -t vcf-aiops-agent -p user.notice "VCF AIops agent installed (mode=${MODE}, kind=${KIND}${ROLE:+, role=${ROLE}})" || true
echo
ok "완료 — AIOps 화면 › VM·서버 에이전트 에서 '${HOST}' 가 1분 내 '정상'으로 표시되는지 확인하세요."
