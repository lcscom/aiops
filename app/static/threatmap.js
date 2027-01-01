/* 2.55.0 보안 › 관제 대시보드 — CPU·온도 / IPS 상태 / 트래픽 / 방화벽 지도(세계 연결선) / IPS 차단 통계
   출처: Suricata EVE·pf filterlog·FortiGate syslog·NSX IDS/IPS·포털 외부 로그인·OPNsense/pfSense REST·Redfish. 읽기 전용. */
(() => {
  "use strict";
  const A = window.AIOPS, esc = A.esc;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const st = {d: null, min: 60, sensor: "", tab: "engine", rank: false, dev: "", timer: null, vb: null, edit: false};
  const n = v => Math.round(v || 0).toLocaleString();
  const pct = (a, b) => b ? (a / b * 100) : 0;
  const tm = ts => ts ? new Date(ts * 1000).toLocaleString("ko-KR", {month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false}) : "-";
  const hms = ts => ts ? new Date(ts * 1000).toTimeString().slice(0, 8) : "-";
  const ago = ts => { if (!ts) return "-"; const s = Date.now() / 1000 - ts; return s < 60 ? `${Math.max(0, Math.round(s))}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86400)}일 전`; };
  const bps = v => v >= 1e9 ? `${(v / 1e9).toFixed(2)} Gb` : v >= 1e6 ? `${(v / 1e6).toFixed(2)} Mb` : v >= 1e3 ? `${(v / 1e3).toFixed(1)} Kb` : `${Math.round(v)} b`;
  const W = () => window.AIOPS_WORLD;
  const cname = cc => { const w = W(); return cc === "??" ? "국가 미확인" : (w && w.n[cc] ? w.n[cc][0] : cc); };
  const card = (title, body, cls = "", tools = "") => `<section class="tm-card ${cls}">${title ? `<h4><span>${title}</span>${tools}</h4>` : ""}${body}</section>`;

  function loadWorld() {
    if (W()) return Promise.resolve();
    return new Promise(res => { const s = document.createElement("script"); s.src = ($("#wm-src") && $("#wm-src").content.querySelector("script").getAttribute("src")) || "/static/worldmap.js"; s.onload = res; s.onerror = res; document.head.appendChild(s); });
  }

  async function load() {
    try {
      await loadWorld();
      if (!st.h || Date.now() - st.hAt > 60000) { st.hAt = Date.now(); A.api("GET", "/api/security/threats/history?days=90", undefined, {background: true}).then(h => { st.h = h; if (st.d && !st.edit) render(); }).catch(() => {}); }
      A.api("GET", "/api/security/todo", undefined, {background: true}).then(t => { st.todo = t; const x = $("#tm-todo"); if (x) x.innerHTML = todoCard(); }).catch(() => {});
      st.d = await A.api("GET", `/api/security/dashboard?minutes=${st.min}&sensor=${encodeURIComponent(st.sensor)}`, undefined, {background: true});
    } catch (e) { $("#sec-dash").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    if (!st.edit) render();
  }

  // ---------------------------------------------------------------- 작은 그래프
  function spark(pts, w = 220, h = 48, max = 100) {
    if (pts.length < 2) return `<div class="tm-empty">표본 수집 중</div>`;
    const t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1, X = t => (t - t0) / Math.max(1, t1 - t0) * w, Y = v => h - Math.min(1, v / max) * (h - 4) - 2;
    const d = pts.map((p, i) => `${i ? "L" : "M"}${X(p[0]).toFixed(1)},${Y(p[1]).toFixed(1)}`).join("");
    const grid = [0.25, 0.5, 0.75].map(f => `<line x1="0" x2="${w}" y1="${h * f}" y2="${h * f}" class="tm-gl"/>`).join("") +
      Array.from({length: 9}, (_, i) => `<line y1="0" y2="${h}" x1="${w / 8 * i}" x2="${w / 8 * i}" class="tm-gl"/>`).join("");
    return `<svg viewBox="0 0 ${w} ${h}" class="tm-spark" preserveAspectRatio="none">${grid}<path d="${d}" class="tm-cpu"/></svg>`;
  }

  function area(series, key, cls, label) {
    const w = 400, h = 150, pad = 46;
    if (series.length < 2) return `<div class="tm-sub">${label}</div><div class="tm-empty tall">표본 수집 중(폴링 2회 뒤 표시)</div>`;
    const mx = Math.max(1, ...series.map(p => Math.max(p[1], p[2])));
    const nice = [1e3, 5e3, 1e4, 5e4, 1e5, 5e5, 1e6, 5e6, 1e7, 2.5e7, 5e7, 1e8, 2.5e8, 5e8, 1e9, 2.5e9, 1e10].find(x => x * 1 >= mx) || mx;
    const t0 = series[0][0], t1 = series[series.length - 1][0], X = t => pad + (t - t0) / Math.max(1, t1 - t0) * (w - pad - 4), Y = v => h - 14 - v / nice * (h - 22);
    const pa = (i, c) => { const d = series.map((p, k) => `${k ? "L" : "M"}${X(p[0]).toFixed(1)},${Y(p[i]).toFixed(1)}`).join(""); return `<path d="${d}L${X(t1)},${h - 14}L${X(t0)},${h - 14}Z" class="tm-area ${c}"/><path d="${d}" class="tm-aline ${c}"/>`; };
    const ticks = [0.2, 0.4, 0.6, 0.8, 1].map(f => `<line x1="${pad}" x2="${w}" y1="${Y(nice * f)}" y2="${Y(nice * f)}" class="tm-gl"/><text x="${pad - 4}" y="${Y(nice * f) + 3}" class="tm-ax" text-anchor="end">${bps(nice * f)}</text>`).join("");
    const other = key === 1 ? 2 : 1;
    return `<div class="tm-sub">${label}</div><svg viewBox="0 0 ${w} ${h}" class="tm-areas">${ticks}${pa(other, cls === "in" ? "out ghost" : "in ghost")}${pa(key, cls)}
      <text x="${pad}" y="${h - 2}" class="tm-ax">${hms(t0).slice(0, 5)}</text><text x="${w}" y="${h - 2}" class="tm-ax" text-anchor="end">${hms(t1).slice(0, 5)}</text></svg>`;
  }

  // ---------------------------------------------------------------- 카드
  function cpuCard(d) {
    const devs = d.devices;
    if (!devs.length) return card("CPU", `<div class="tm-empty">방화벽 REST 커넥터 없음<br><small>운영 설정 › 커넥터 › OPNsense / pfSense / FortiGate</small></div>`, "tm-cpucard");
    const x = devs.find(v => (v.hostname || v.connector) === st.dev) || devs[0];
    const sel = devs.length > 1 ? `<select class="tm-sel" data-dev>${devs.map(v => `<option ${v === x ? "selected" : ""}>${esc(v.hostname || v.connector)}</option>`).join("")}</select>` : "";
    const core = x.cores ? ` (${x.cores} cores${x.threads ? `, ${x.threads} threads` : ""})` : "";
    return card("CPU", `${sel}<div class="tm-cpu-model">${esc(x.cpu_model || x.kind)}${core}</div>
      <div class="tm-cpu-row"><b>Total</b><span class="${(x.cpu || 0) >= 90 ? "bad" : ""}">${x.cpu != null ? Math.round(x.cpu) + "%" : "-"}</span></div>
      ${spark(x.cpu_series || [])}
      <div class="tm-foot">${esc(x.kind)} · ${x.online ? "수집 중" : '<b class="bad">수신 끊김</b>'}${x.mem != null ? ` · MEM ${Math.round(x.mem)}%` : ""}${x.error ? ` · <span class="bad">${esc(x.error)}</span>` : ""}</div>`, "tm-cpucard");
  }

  function thermalCard(d) {
    const devs = d.devices, x = devs.find(v => (v.hostname || v.connector) === st.dev) || devs[0];
    const bar = (label, c, warn) => { const lim = warn || 85, cls = c >= lim ? "bad" : c >= lim - 15 ? "warn" : "ok";
      return `<div class="tm-therm"><span>${esc(label)}</span><div class="tm-tbar"><i class="${cls}" style="width:${Math.min(100, Math.max(8, c))}%">${c.toFixed(1)}°C</i></div></div>`; };
    const fw = x && (x.temps || []).filter(t => t.c != null).map(t => bar(t.name, t.c)).join("");
    const hw = d.hardware.slice(0, 6).map(h => bar(h.host, h.max, h.warn)).join("");
    const body = (fw ? fw : x ? `<div class="tm-empty small">장비가 온도를 보내지 않음</div>` : "") +
      (hw ? `<div class="tm-sub2">서버(Redfish) 최고 온도</div>${hw}` : "") || `<div class="tm-empty">온도 출처 없음</div>`;
    return card(`Thermal Sensors <span class="tm-q" title="방화벽 장비(OPNsense·pfSense REST)와 서버 BMC(Redfish) 온도. 막대 색: 경고 임계 15°C 전 주황, 임계 이상 빨강">?</span>`, body, "tm-thermcard");
  }

  function ipsCard(d) {
    const e = d.engine || {}, w = d.watch || [], sigs = d.signatures || [];
    const has = (e.sensors || []).length || sigs.some(x => x.src !== "fortigate");
    if (d.forti && (!has || st.view === "fg")) return fgCard(d, has);
    if (!has) return card("IPS 상태", `<div class="tm-empty tall">Suricata·NSX IDS/IPS 데이터가 아직 없습니다
      <small>pfSense: Services › Suricata › 인터페이스 › EVE Output → syslog, Stats 켜기 · OPNsense: Intrusion Detection 은 syslog 로 eve 전송 · NSX: 커넥터만 있으면 자동</small></div>`, "tm-ipscard");
    const eng = (e.engines || [])[0] || {};
    const failed = (e.engines || []).reduce((s, x) => s + (x.rules_failed || 0), 0);
    const stale = e.ts && Date.now() / 1000 - e.ts > 300;
    const leaked = sigs.filter(s => s.sev <= 2 && s.window > s.window_blocked).reduce((a, s) => a + s.window - s.window_blocked, 0);
    const wbad = w.filter(x => x.state === "bad").length, wok = w.filter(x => x.state === "ok").length;
    const state = (failed || wbad || stale) ? ["bad", "주의"] : (leaked || w.some(x => x.state === "warn")) ? ["warn", "확인"] : ["ok", "정상"];
    const sensors = (e.sensors || []).length > 1 ? `<select class="tm-sel" data-sensor>${e.sensors.map(s => `<option ${s.name === e.sensor ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</select>` : "";
    const kv = (k, v, cls = "") => `<tr><th>${k}</th><td class="${cls}">${v}</td></tr>`;
    const cap = e.capture || {}, kd = cap.kernel_drops || 0, kp = cap.kernel_packets || 0;
    return card("", `<div class="tm-ips-head"><span class="tm-state ${state[0]}">${state[1]}</span><span>${e.sensor ? `${esc(e.sensor)} · ` : ""}${e.ips_mode ? "Suricata IPS(인라인)" : e.sensor ? "Suricata IDS" : "NSX IDS/IPS"} · 규칙·차단·재로딩 확인</span>${sensors}${d.forti ? '<button class="btn-sm" data-act="view">FortiGate 보기</button>' : ""}<button class="btn-sm" data-act="reload">새로 고침</button></div>
      <div class="tm-stats3">
        <div><small>감시 SID 정상</small><b class="${wbad ? "bad" : ""}">${w.length ? `${wok} / ${w.length}` : "-"}</b></div>
        <div><small>규칙 로드 실패</small><b class="${failed ? "bad" : ""}">${e.engines && e.engines.length ? n(failed) : "-"}</b></div>
        <div><small>통과한 고·중위험 탐지</small><b class="${leaked ? "bad" : ""}">${n(leaked)}</b></div></div>
      ${w.length ? `<div class="tm-watch">${w.map(x => `<div class="${x.state}" title="${esc(x.why)}"><code>${x.sid}</code> <span>${esc(x.sig || "-")}</span><b>${x.state === "ok" ? "Drop" : x.state === "bad" ? "통과·누락" : x.state === "warn" ? "확인" : "?"}</b></div>`).join("")}</div>` : ""}
      <table class="tm-kv"><tbody>
        ${kv("등록 / 활성 규칙", eng.rules_loaded != null ? `${n((eng.rules_loaded || 0) + (eng.rules_failed || 0) + (eng.rules_skipped || 0))} / ${n(eng.rules_loaded)}` : "-")}
        ${kv("Drop / Reject", e.ips_mode ? `${n(e.blocked)} / ${n(e.rejected)}` : "-")}
        ${kv("재로딩 완료", eng.last_reload ? `${esc(String(eng.last_reload).replace("T", " ").slice(0, 19))}${failed ? ` · <span class="bad">실패 ${failed}</span>` : " · 경고 0"}` : "-")}
        ${kv("엔진 가동", e.since ? `${tm(e.since)} 부터${e.restarted ? ` · <span class="warn">재시작 ${tm(e.restarted)}</span>` : ""}` : "-")}
        ${kv("캡처 손실", kp ? `${pct(kd, kp).toFixed(3)}% (${n(kd)} / ${n(kp)})` : "-", kp && pct(kd, kp) > 1 ? "bad" : "")}
        ${kv("최근 경보(5분)", e.sensor ? n(e.alerts5) : "-")}
        ${kv("마지막 통계 수신", e.ts ? `${tm(e.ts)}${stale ? ' · <span class="bad">5분 넘게 끊김</span>' : ""}` : "-")}
      </tbody></table>
      <div class="tm-foot">KST · 화면 ${hms(d.now)} · 10초마다 조회${d.nsx && Object.keys(d.nsx).length ? ` · NSX ${Object.entries(d.nsx).map(([k, v]) => `${esc(k)} ${v.error ? `<span class="bad">${esc(v.error)}</span>` : ago(v.ts)}`).join(", ")}` : ""}</div>`, "tm-ipscard");
  }

  // ---------------------------------------------------------------- 2.59.0 FortiGate·NSX VM 트래픽
  const fgDev = d => d.forti.devices.find(v => v.name === st.dev) || d.forti.devices[0] || null;
  const bytes = v => v >= 1e12 ? `${(v / 1e12).toFixed(1)} TB` : v >= 1e9 ? `${(v / 1e9).toFixed(1)} GB` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} MB` : `${Math.round((v || 0) / 1e3)} KB`;
  const LIC = {licensed: "정상", no_license: "구독 없음", expired: "만료", no_support: "지원 없음", unknown: "확인 불가"};
  function stack(series, h = 96) {
    if (series.length < 2) return `<div class="tm-empty small">분당 통계 수집 중(1~2분)</div>`;
    const w = 420, mx = Math.max(1, ...series.map(p => p[1] + p[2])), t0 = series[0][0], span = Math.max(60, series[series.length - 1][0] - t0 + 60), bw = Math.max(1.5, w / (span / 60) - 1);
    return `<svg viewBox="0 0 ${w} ${h}" class="tm-areas" role="img" aria-label="분당 차단·IPS 탐지">${series.map(p => { const x = (p[0] - t0) / span * w, b = p[1] / mx * (h - 22), a = p[2] / mx * (h - 22);
      return `<g><rect x="${x.toFixed(1)}" y="${(h - 14 - b).toFixed(1)}" width="${bw.toFixed(1)}" height="${b.toFixed(1)}" class="tm-bb"/><rect x="${x.toFixed(1)}" y="${(h - 14 - b - a).toFixed(1)}" width="${bw.toFixed(1)}" height="${a.toFixed(1)}" class="tm-ba"/><title>${hms(p[0]).slice(0, 5)} 차단 ${n(p[1])} · IPS ${n(p[2])} · 허용 ${n(p[3])}</title></g>`; }).join("")}
      <text x="0" y="9" class="tm-ax">최대 ${n(mx)}/분</text><text x="0" y="${h - 2}" class="tm-ax">${hms(t0).slice(0, 5)}</text><text x="${w}" y="${h - 2}" class="tm-ax" text-anchor="end">${hms(series[series.length - 1][0]).slice(0, 5)}</text></svg>`;
  }
  function fgCard(d, both) {
    const f = d.forti, x = fgDev(d), t = f.totals, kv = (k, v, cls = "") => `<tr><th>${k}</th><td class="${cls}">${v}</td></tr>`;
    const L = (x && x.license) || {}, ips = L.ips || {}, adv = (x && x.advice) || [], bad = (x ? x.items : []).filter(i => !i.ok), sy = Object.values(f.syslog)[0] || {};
    const sel = f.devices.length > 1 ? `<select class="tm-sel" data-dev>${f.devices.map(v => `<option ${v === x ? "selected" : ""}>${esc(v.name)}</option>`).join("")}</select>` : "";
    const state = f.passed || (x && x.sensor_alarms.length) ? ["bad", "주의"] : adv.some(a => a.level === "warn") ? ["warn", "확인"] : ["ok", "정상"];
    const lic = k => L[k] ? `${esc(LIC[L[k].status] || L[k].status || "-")}${L[k].version ? ` · ${esc(L[k].version)}` : ""}${L[k].updated > 1e9 ? ` · ${dayl(L[k].updated)} 갱신` : ""}${L[k].expires > 1e9 ? ` · ${new Date(L[k].expires * 1000).toLocaleDateString("ko-KR")} 만료` : ""}` : "-";
    const sec = Date.now() / 1000, logs = sy.traffic && sec - sy.traffic < 900 ? "syslog 실시간" : (x && x.items.some(i => i.key.startsWith("log:") && i.ok)) ? `REST 조회${x.log_dev ? `(${x.log_dev === "disk" ? "디스크" : "메모리"} 로그)` : " · 기록 없음"}` : '<span class="bad">로그 없음</span>';
    return card("", `<div class="tm-ips-head"><span class="tm-state ${state[0]}">${state[1]}</span><span>${x ? `${esc(x.name)} · FortiOS ${esc(x.version)}` : "FortiGate(syslog)"}</span>${sel}${both ? '<button class="btn-sm" data-act="view">Suricata·NSX 보기</button>' : ""}<button class="btn-sm" data-act="reload">새로 고침</button></div>
      <div class="tm-stats3"><div><small>차단(최근 ${f.window}분)</small><b>${n(t.denied)}</b></div><div><small>IPS·바이러스·DoS 탐지</small><b class="${f.detected ? "warn" : ""}">${n(f.detected)}</b></div><div><small>막히지 않은 고·중위험</small><b class="${f.passed ? "bad" : ""}">${n(f.passed)}</b></div></div>
      ${stack(f.series)}
      ${adv.length ? `<div class="tm-adv">${adv.map((a, i) => `<div class="${a.level}"><span><b>${esc(a.title)}</b> ${esc(a.why)}</span>${a.cli ? `<button class="btn-sm" data-cli="${i}">명령 보기</button>` : ""}</div>`).join("")}</div>` : ""}
      <table class="tm-kv"><tbody>
        ${kv("IPS 시그니처", lic("ips"), ["expired", "no_license"].includes(ips.status) ? "bad" : "")}${kv("안티바이러스", lic("antivirus"))}
        ${kv("세션", x ? `${n(x.sessions.total || x.session)}${x.setuprate != null ? ` · 초당 신규 ${n(x.setuprate)}` : ""}` : "-")}
        ${kv("SSL-VPN / IPsec", x ? `${x.sslvpn != null ? `${n(x.sslvpn)}명` : "-"} / ${x.ipsec.length ? `${x.ipsec.filter(i => i.up).length}/${x.ipsec.length} 연결` : "-"}` : "-", x && x.ipsec.some(i => !i.up) ? "warn" : "")}
        ${kv("격리된 IP", x ? n(x.banned.length) : "-")}${kv("로그 수신", logs)}
        ${kv("로그인 실패", n(t.login_fail), t.login_fail ? "warn" : "")}
      </tbody></table>
      ${bad.length ? `<details class="tm-items"><summary>가져오지 못한 항목 ${bad.length}개 / ${x.items.length}</summary>${bad.map(i => `<div><b>${esc(i.label)}</b> ${esc(i.why)}</div>`).join("")}</details>` : x ? `<div class="tm-foot">수집 항목 ${x.items.length}개 모두 정상 · ${ago(x.ts)}</div>` : ""}`, "tm-ipscard");
  }
  function fgBlocks(d) {
    const f = d.forti, x = fgDev(d), tabs = [["own", "사업자"], ["pol", "정책"], ["sess", "세션·앱"], ["sigs", "탐지 서명"], ["net", "인터페이스·VPN"], ["port", "차단 포트"]];
    const tab = tabs.some(t => t[0] === st.ftab) ? st.ftab : x && x.owners.length ? "own" : "pol", none = (m, s = "") => `<div class="tm-empty tall">${m}${s ? `<small>${s}</small>` : ""}</div>`;
    const why = k => { const i = x && x.items.find(v => v.key === k); return i && !i.ok ? esc(i.why) : ""; };
    let body = "";
    if (tab === "own") {
      const o = x ? x.owners : [], tot = o.reduce((a, v) => a + v.bytes, 0) || 1;
      body = o.length ? `<div class="tm-since">지금 열려 있는 세션을 상대 사업자별로 묶음 · 전송량은 세션이 시작된 뒤 누적</div><table class="tm-t"><thead><tr><th>상대</th><th>종류</th><th>세션</th><th>전송량</th><th>비중</th><th>많이 쓰는 내부</th></tr></thead><tbody>${o.map(v => `<tr><td title="${esc(v.org)}"><b>${esc(v.name)}</b>${v.region.length ? ` <small class="muted">${esc(v.region.map(a => a[0]).join(", "))}</small>` : ""}<small class="tm-pt">${esc(v.port.map(a => a[0]).join(", "))} · IP ${n(v.ips)}개</small></td><td><span class="tm-own ${v.kind}">${esc(v.kind_ko)}</span></td>
        <td>${n(v.n)}</td><td>${bytes(v.bytes)}</td><td><div class="tm-pbar stream"><i style="width:${(v.bytes / tot * 100).toFixed(1)}%"></i></div>${(v.bytes / tot * 100).toFixed(1)}%</td><td class="small wrap">${v.src.slice(0, 3).map(a => `${a[2] ? `${esc(a[2])} ` : ""}<code>${esc(a[0])}</code> ${bytes(a[1])}`).join("<br>")}${v.nsrc > 3 ? ` 외 ${v.nsrc - 3}` : ""}</td></tr>`).join("")}</tbody></table>` : none("세션 정보 없음", why("session"));
    } else if (tab === "pol") {
      const p = x ? x.policies : [];
      body = p.length ? `<table class="tm-t"><thead><tr><th>정책</th><th>경로</th><th>동작</th><th>보안</th><th>세션</th><th>전송량</th><th>적중</th></tr></thead><tbody>${p.slice(0, 25).map(r => `<tr><td><code>${r.id}</code> ${esc(r.name || "")}</td><td class="small">${esc(r.src || "")}${r.dst ? " → " + esc(r.dst) : ""}</td>
        <td class="${r.action === "deny" ? "warn" : ""}">${r.action === "deny" ? "차단" : r.action === "accept" ? "허용" : esc(r.action || "-")}${r.status === "disable" ? " (꺼짐)" : ""}</td><td class="small">${r.action === "accept" ? (r.ips || r.group ? `IPS${r.av ? "·AV" : ""}` : '<span class="bad">IPS 없음</span>') : "-"}${r.log === "disable" ? ' · <span class="warn">로그 꺼짐</span>' : ""}</td>
        <td>${n(r.active)}</td><td>${bytes(r.bytes)}</td><td>${n(r.hits)}${r.delta ? ` <small>+${n(r.delta)}</small>` : ""}</td></tr>`).join("")}</tbody></table>` : none("정책 통계 없음", why("policy"));
    } else if (tab === "sess") {
      const s = x ? x.sessions : {}, two = (t, rows, fmt) => `<table class="tm-t"><thead><tr><th>${t}</th><th></th></tr></thead><tbody>${(rows || []).slice(0, 10).map(([k, v, w]) => `<tr><td>${/^[\d.:a-f]+$/i.test(k) && k.includes(".") ? `<code>${esc(k)}</code>` : esc(k)}${w ? ` <small class="tm-pt">${esc(w)}</small>` : ""}</td><td>${fmt(v)}</td></tr>`).join("") || '<tr><td colspan="2">없음</td></tr>'}</tbody></table>`;
      body = s.sampled ? `<div class="tm-since">현재 세션 ${n(s.total)}개 중 ${n(s.sampled)}개 표본</div><div class="tm-two">${two("앱·서비스(세션)", s.apps, n)}${two("많이 쓰는 내부·출발지", s.top_src, bytes)}${two("많이 가는 목적지", s.top_dst, bytes)}
        <table class="tm-t"><thead><tr><th>외부 상대</th><th>사업자</th><th>국가</th><th>세션</th></tr></thead><tbody>${s.remotes.slice(0, 10).map(r => `<tr><td>${ipBtn(r[0])}</td><td class="small wrap">${esc(r[3] || "-")}</td><td class="small">${esc(r[1] || "?")}</td><td>${n(r[2])}</td></tr>`).join("")}</tbody></table></div>` : none("세션 정보 없음", why("session"));
    } else if (tab === "sigs") {
      const s = d.signatures.filter(r => r.src === "fortigate");
      body = s.length ? `<table class="tm-t"><thead><tr><th>종류</th><th>서명</th><th>위험도</th><th>동작</th><th>건수</th><th>출발지</th><th>마지막</th></tr></thead><tbody>${s.slice(0, 40).map(r => `<tr><td class="small">${esc(r.cat)}</td><td>${esc(r.sig)}</td><td><span class="tm-sev s${r.sev}">${["", "높음", "중간", "낮음"][r.sev]}</span></td><td class="${r.last_action === "blocked" ? "" : "bad"}">${r.last_action === "blocked" ? "차단" : "통과"}</td><td>${n(r.count)}</td><td class="small">${r.ips.slice(0, 2).map(ipBtn).join(" ")}</td><td class="small">${ago(r.last)}</td></tr>`).join("")}</tbody></table>`
        : none("이 기간 IPS·바이러스·DoS 탐지 없음", why("log:ips") || "허용 정책에 IPS 프로필이 걸려 있어야 탐지됩니다('정책' 탭 확인)");
    } else if (tab === "net") {
      const i = x ? x.ifaces.filter(v => v.link || v.ip) : [];
      body = i.length ? `<table class="tm-t"><thead><tr><th>인터페이스</th><th>IP</th><th>상태</th><th>수신</th><th>송신</th><th>오류</th></tr></thead><tbody>${i.slice(0, 20).map(v => `<tr><td><b>${esc(v.name)}</b>${v.name === x.wan ? ' <span class="tm-src on">WAN</span>' : ""} <small class="muted">${esc(v.alias)}</small></td><td><code>${esc(v.ip)}</code></td><td class="${v.link ? "" : "bad"}">${v.link ? (v.speed ? `${v.speed >= 1000 ? v.speed / 1000 + "G" : v.speed + "M"}` : "연결") : "끊김"}</td><td>${v.in == null ? "-" : bps(v.in) + "ps"}</td><td>${v.out == null ? "-" : bps(v.out) + "ps"}</td><td class="${v.errors ? "warn" : ""}">${n(v.errors)}</td></tr>`).join("")}</tbody></table>
        ${x.ipsec.length ? `<table class="tm-t"><thead><tr><th>IPsec 터널</th><th>상대</th><th>상태</th><th>수신</th><th>송신</th></tr></thead><tbody>${x.ipsec.map(v => `<tr><td>${esc(v.name)}</td><td><code>${esc(v.gw || "")}</code></td><td class="${v.up ? "" : "bad"}">${v.up}/${v.n}</td><td>${bytes(v.in)}</td><td>${bytes(v.out)}</td></tr>`).join("")}</tbody></table>` : ""}
        ${x.sdwan.length ? `<table class="tm-t"><thead><tr><th>SD-WAN 점검</th><th>회선</th><th>상태</th><th>지연</th><th>손실</th></tr></thead><tbody>${x.sdwan.map(v => `<tr><td>${esc(v.check)}</td><td>${esc(v.iface)}</td><td class="${v.status === "up" ? "" : "bad"}">${esc(v.status || "-")}</td><td>${v.latency != null ? (+v.latency).toFixed(1) + "ms" : "-"}</td><td>${v.packet_loss != null ? v.packet_loss + "%" : "-"}</td></tr>`).join("")}</tbody></table>` : ""}` : none("인터페이스 정보 없음", why("iface"));
    } else body = f.ports.length ? `<table class="tm-t"><thead><tr><th>차단된 목적지 포트</th><th>건수(최근 60분)</th></tr></thead><tbody>${f.ports.map(p => `<tr><td><code>${esc(p[0])}</code></td><td>${n(p[1])}</td></tr>`).join("")}</tbody></table>` : none("차단 로그가 아직 없습니다", why("log:traffic/forward") || "기본 차단 로그가 꺼져 있으면 기록되지 않습니다");
    return card("FortiGate 정책·세션·차단", `<div class="tm-tabs">${tabs.map(([k, l]) => `<button data-ftab="${k}" class="${tab === k ? "on" : ""}">${l}</button>`).join("")}</div><div class="tm-scroll">${body}</div>`, "tm-blkcard");
  }
  const net24 = ip => ip.split(".").slice(0, 3).join(".") + ".0/24";
  function nsxCard(d) {
    const L = d.nsxnet || [];
    if (!L.length) return "";
    const nets = L.flatMap(x => x.nets.map(v => ({...v, c: x.connector}))), vms = L.flatMap(x => x.vms.map(v => ({...v, c: x.connector}))), subs = new Map();
    vms.forEach(v => new Set(v.ips.map(net24)).forEach(s => { const y = subs.get(s) || [0, 0]; y[0]++; y[1] += (v.rx_bps || 0) + (v.tx_bps || 0); subs.set(s, y); }));
    const q = (st.nq || "").trim().toLowerCase();
    const F = vms.filter(v => (!st.nsub || v.ips.some(i => net24(i) === st.nsub)) && (!st.nnet || v.net_path === st.nnet) && (!q || `${v.vm} ${v.port} ${v.net} ${v.ips.join(" ")}`.toLowerCase().includes(q)));
    const sum = k => F.reduce((a, v) => a + (v[k] || 0), 0), mx = Math.max(1, ...F.map(v => (v.rx_bps || 0) + (v.tx_bps || 0))), ready = L.some(x => x.ready);
    const sp = a => { if (!a || a.length < 2) return ""; const m = Math.max(1, ...a); return `<svg viewBox="0 0 80 18" class="tm-mini" preserveAspectRatio="none"><polyline points="${a.map((v, i) => `${(i / (a.length - 1) * 80).toFixed(1)},${(17 - v / m * 15).toFixed(1)}`).join(" ")}"/></svg>`; };
    return card("NSX VM 트래픽 <small>세그먼트·VPC 서브넷</small>", `<div class="tm-nhead"><select class="tm-sel" data-nsub aria-label="IP 대역"><option value="">모든 IP 대역</option>${[...subs].sort((a, b) => b[1][1] - a[1][1]).map(([s, y]) => `<option value="${s}" ${st.nsub === s ? "selected" : ""}>${s} (VM ${y[0]})</option>`).join("")}</select>
        <input data-nq placeholder="VM·IP·세그먼트 검색" value="${esc(st.nq || "")}" aria-label="VM 검색"><span>VM 포트 <b>${n(F.length)}</b></span><span>수신 <b>${bps(sum("rx_bps"))}ps</b></span><span>송신 <b>${bps(sum("tx_bps"))}ps</b></span>${sum("dfw") ? `<span>DFW 차단 누적 <b>${n(sum("dfw"))}</b></span>` : ""}
        <span class="small muted">${L.map(x => `${esc(x.connector)} ${x.ts ? (x.old ? `<span title="NSX 가 준 값의 갱신 시각 기준">누적·차단 = NSX(${dur(x.age)} 전 값${x.period > 90 ? `, 약 ${dur(x.period)}마다 갱신` : ""}) · 속도 = ${x.live_src === "vcenter" ? "vCenter 5분 평균" : "NSX 갱신 간격 평균"}</span>` : `NSX · ${ago(x.ts)}`) : "수집 중"}${x.error ? ` · <span class="bad">${esc(x.error)}</span>` : ""}`).join(" / ")}</span>${A.can("operate") ? '<button class="btn-sm" data-act="probe">NSX API 점검</button>' : ""}</div>
      <div class="tm-nsx"><div class="tm-nets">${nets.map(v => `<button data-nnet="${esc(v.path)}" class="${st.nnet === v.path ? "on" : ""}"><b>${esc(v.name)}</b><small>${esc([v.kind, v.vpc && `VPC ${v.vpc}`, v.cidr, v.vlan && `VLAN ${v.vlan}`].filter(Boolean).join(" · "))}</small><small>VM ${v.vms} · ↓${bps(v.rx_bps)}ps ↑${bps(v.tx_bps)}ps</small></button>`).join("")}</div>
      <div class="tm-scroll"><table class="tm-t"><thead><tr><th>VM</th><th>IP</th><th>세그먼트</th><th>수신</th><th>송신</th><th></th><th>추이</th><th>패킷/초</th><th>누적</th><th>드롭 / DFW</th><th>외부 통신(FortiGate)</th></tr></thead><tbody>
        ${F.slice(0, 200).map(v => `<tr><td><button class="tm-ip" data-port="${esc(v.path)}" data-conn="${esc(v.c)}" title="포트 상세 통계"><b>${esc(v.vm || v.port)}</b></button>${v.nic ? ` <small class="muted">${esc(v.nic.replace("Network adapter ", "NIC "))}</small>` : ""}${v.src === "vcenter" ? ' <span class="tm-src" title="NSX 값이 없거나 오래돼 같은 vNIC 의 vCenter 통계(최근 5분 평균)로 표시">vCenter</span>' : v.src === "avg" ? ' <span class="tm-src" title="NSX 가 값을 갱신한 간격의 평균 — 지금 속도가 아님">평균</span>' : ""}</td><td><code>${esc(v.ips.join(", ") || "-")}</code></td><td class="small">${esc(v.net)}</td>${v.ok === false && v.rx_bps == null ? '<td colspan="7" class="bad small">통계 조회 실패</td>' : `<td>${v.rx_bps == null ? "-" : bps(v.rx_bps) + "ps"}</td><td>${v.tx_bps == null ? "-" : bps(v.tx_bps) + "ps"}</td>
          <td><div class="tm-pbar stream tm-nbar"><i style="width:${(((v.rx_bps || 0) + (v.tx_bps || 0)) / mx * 100).toFixed(1)}%"></i></div></td><td>${sp(v.spark)}</td><td class="small">${v.rx_pps == null ? "-" : `${n(v.rx_pps)} / ${n(v.tx_pps)}`}</td><td class="small">${v.rx_total == null ? "-" : bytes(v.rx_total + v.tx_total)}</td><td class="small ${v.drops || v.dfw ? "warn" : ""}">${n(v.drops)} / ${n(v.dfw)}</td>`}
          <td class="small">${v.ext ? `세션 ${n(v.ext.n)} · ${esc((v.ext.own || []).map(c => `${c[0]} ${c[1]}`).slice(0, 3).join(", "))}` : ""}</td></tr>`).join("") || `<tr><td colspan="11">${vms.length ? "조건에 맞는 VM 이 없습니다" : "포트를 읽는 중"}</td></tr>`}</tbody></table></div></div>
      ${L.some(x => x.rules.length || x.rules_error) ? `<details class="tm-items" ${st.nrul ? "open" : ""} data-nrul><summary>분산 방화벽(DFW) 규칙 적중 상위 ${L.reduce((a, x) => a + x.rules.length, 0)}</summary>${L.map(x => x.rules_error ? `<div class="bad">${esc(x.rules_error)}</div>` : `<table class="tm-t"><thead><tr><th>정책</th><th>규칙</th><th>적중</th><th>세션</th><th>전송량</th></tr></thead><tbody>${x.rules.slice(0, 20).map(r => `<tr><td>${esc(r.policy)}</td><td>${esc(r.rule)} <small class="muted">${esc(r.id || "")}</small></td><td>${n(r.hits)}</td><td>${n(r.sessions)}</td><td>${bytes(r.bytes)}</td></tr>`).join("")}</tbody></table>`).join("")}</details>` : ""}
      <div class="tm-foot">${ready ? "" : "속도는 두 번 읽은 차이로 계산해 30초쯤 뒤 표시 · "}수신/송신은 VM 기준(수신 = NSX Transmitted, 송신 = NSX Received) · VM 이름을 누르면 상세${F.length > 200 ? ` · 상위 200개만 표시(${n(F.length)}개)` : ""}</div>`, "tm-nsxcard");
  }

  const dur = s => s == null ? "-" : s < 90 ? `${Math.round(s)}초` : `${Math.round(s / 60)}분`;
  // 2.60.0 NSX 'Port Statistics' 와 같은 상세
  function donut(title, c, fmt) {
    const t = c.total || 0, C = 2 * Math.PI * 40, part = (v, off, cls) => t && v ? `<circle cx="52" cy="52" r="40" class="${cls}" stroke-dasharray="${(v / t * C).toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-off / t * C).toFixed(2)}"/>` : "";
    return `<div class="tm-donut"><b>${title}</b><svg viewBox="0 0 104 104" role="img" aria-label="${title} ${fmt(t)}"><circle cx="52" cy="52" r="40" class="bg"/><g transform="rotate(-90 52 52)">${part(c.unicast, 0, "uni")}${part(c.mcast, c.unicast, "mc")}</g><text x="52" y="56" text-anchor="middle">${fmt(t)}</text></svg>
      <table><tbody><tr><td><i class="mc"></i>멀티캐스트·브로드캐스트</td><td>${fmt(c.mcast)}</td></tr><tr><td><i class="uni"></i>유니캐스트</td><td>${fmt(c.unicast)}</td></tr><tr><td>드롭</td><td class="${c.dropped && fmt === n ? "bad" : ""}">${fmt === n && c.dropped != null ? n(c.dropped) : "-"}</td></tr></tbody></table></div>`;
  }
  async function probe(b) {
    b.disabled = true; b.textContent = "점검 중…"; let r;
    try { r = await A.api("GET", "/api/security/nsx/probe"); } catch (e) { b.disabled = false; b.textContent = "NSX API 점검"; return A.fail("NSX API 점검", e); }
    b.disabled = false; b.textContent = "NSX API 점검";
    const bad = r.items.filter(i => !i.ok && !i.name.includes("(참고)")).length;
    A.modal({title: `NSX API 점검 — ${r.connector}`, ok: "", cancel: "닫기", wide: true, html: `<div class="tm-ipd"><p>${bad ? `<b class="bad">${r.items.length}개 중 ${bad}개 실패</b>` : `<b>필요한 API 모두 정상</b>`} · 조회만 했으며 설정은 바꾸지 않았습니다.</p>
      <table class="tm-t"><thead><tr><th>항목</th><th>결과</th><th>응답</th><th>시간</th></tr></thead><tbody>${r.items.map(i => `<tr><td><b>${esc(i.name)}</b><small class="tm-pt wrap">${i.method} ${esc(i.path)}</small></td><td class="${i.ok || i.name.includes("(참고)") ? "" : "bad"}">${i.ok ? "정상" : i.name.includes("(참고)") ? "미지원" : "실패"}</td><td class="small wrap">${esc(i.result)}</td><td>${n(i.ms)}ms</td></tr>`).join("")}</tbody></table></div>`});
  }
  async function portDetail(conn, path) {
    let r; try { r = await A.api("GET", `/api/security/nsx/port?connector=${encodeURIComponent(conn)}&path=${encodeURIComponent(path)}`); } catch (e) { return A.fail("포트 통계", e); }
    const s = r.stats, v = r.row, T = {IPV4: "IPv4", IPV6: "IPv6", ARP: "ARP", ND: "ND", NON_IP: "Non IP"}, sum = o => Object.values(o).reduce((a, x) => a + x, 0);
    const blk = (name, o) => `<tr><td>${name}</td><td class="${sum(o) ? "bad" : ""}"><b>${n(sum(o))}</b></td><td class="small">${Object.entries(o).map(([k, x]) => `${esc(T[k] || k)} ${n(x)}`).join(" · ") || "-"}</td></tr>`;
    A.modal({title: `포트 통계 — ${v.vm || r.port}`, ok: "", cancel: "닫기", wide: true, html: `<div class="tm-ipd"><p>${esc((v.ips || []).join(", "))} · ${esc(v.net || "")} · 지금 수신 <b>${v.rx_bps == null ? "-" : bps(v.rx_bps) + "ps"}</b> 송신 <b>${v.tx_bps == null ? "-" : bps(v.tx_bps) + "ps"}</b>${s && s.updated ? ` <small class="muted">NSX 갱신 ${tm(s.updated)}</small>` : ""}</p>
      ${s ? `<div class="tm-donuts">${donut("수신 바이트", s.rx.bytes, bytes)}${donut("수신 패킷", s.rx.packets, n)}${donut("송신 바이트", s.tx.bytes, bytes)}${donut("송신 패킷", s.tx.packets, n)}</div>` : `<p class="tm-geo-warn">NSX 통계를 읽지 못했습니다: ${esc(r.error)}</p>`}
      ${r.series.length > 1 ? `<div class="tm-two">${area(r.series, 1, "in", "수신 추이")}${area(r.series, 2, "out", "송신 추이")}</div>` : ""}
      ${s ? `<h5>차단된 패킷 <small class="muted">누적</small></h5><table class="tm-t"><tbody>${blk("SpoofGuard", s.spoofguard)}${blk("DHCP 서버 차단", s.dhcp_server)}${blk("DHCP 클라이언트 차단", s.dhcp_client)}${blk("BPDU 필터", {패킷: s.bpdu})}${blk("분산 방화벽(DFW)", s.firewall)}</tbody></table>
      <p class="small muted">VM 기준 방향입니다. NSX 화면의 Transmitted 가 수신, Received 가 송신에 해당합니다. 포트 생성 뒤 누적값입니다.</p>` : ""}</div>`});
  }
  function trafficCard(d) {
    const opts = [];
    d.devices.forEach(v => Object.entries(v.traffic || {}).forEach(([i, s]) => { if (s.length) opts.push({k: `${v.hostname || v.connector}|${i}`, dev: v, i, s, sum: s.reduce((a, p) => a + p[1] + p[2], 0)}); }));
    (d.nsxnet || []).forEach(x => x.nets.forEach(v => { if (v.series.length) opts.push({k: `NSX|${v.name}`, dev: {}, i: v.name, s: v.series, sum: 0}); }));
    if (!opts.length) return card("Traffic Graph", `<div class="tm-empty tall">인터페이스 트래픽 출처 없음<small>FortiGate / OPNsense / pfSense REST 커넥터를 추가하면 WAN 수신·송신(bps)이 그려집니다</small></div>`, "tm-trafcard");
    let cur = opts.find(o => o.k === st.iface);
    if (!cur) cur = opts.find(o => o.dev.wan && o.i === o.dev.wan) || opts.find(o => /^wan$/i.test(o.i)) || opts.sort((a, b) => b.sum - a.sum)[0];
    const sel = `<select class="tm-sel" data-iface>${opts.map(o => `<option value="${esc(o.k)}" ${o === cur ? "selected" : ""}>${esc(o.k.replace("|", " · "))}</option>`).join("")}</select>`;
    const last = cur.s[cur.s.length - 1];
    return card("Traffic Graph", `${sel}${area(cur.s, 1, "in", `Traffic In <small>${bps(last[1])}ps</small>`)}${area(cur.s, 2, "out", `Traffic Out <small>${bps(last[2])}ps</small>`)}`, "tm-trafcard");
  }

  function mapSvg(m, S = st, o = {}) {
    const w = W();
    if (!w) return `<div class="tm-empty tall">지도 데이터를 불러오지 못했습니다</div>`;
    const P = (lon, lat) => [(lon + 180) / 360 * w.w, (w.lat_top - lat) / (w.lat_top - w.lat_bot) * w.h];
    const [hx, hy] = P(m.home.lon, m.home.lat);
    const land = Object.entries(w.paths).map(([cc, p]) => `<path d="${p}" data-cc="${cc}" class="${S.cc === cc ? "sel" : ""}"/>`).join("");
    const mn = o.mn || st.d.config.map_min;
    const rows = m.countries.filter(c => c.cc !== "??" && w.c[c.cc]);
    const mx = Math.max(1, ...rows.map(c => c.block + c.alert + c.allow));
    let arcs = "", dots = "", near = null; S.tips = {};
    rows.forEach((c, i) => {
      const [x, y] = w.c[c.cc], tot = c.block + c.alert + c.allow;
      const kind = o.kind ? o.kind(c) : c.alert > c.block ? "alert" : c.block ? "block" : "allow";
      const sw = (0.6 + Math.log10(1 + tot) / Math.log10(1 + mx) * 2.8).toFixed(2);
      const dist = Math.hypot(hx - x, hy - y), mxp = (x + hx) / 2, myp = (y + hy) / 2 - Math.min(160, dist * 0.32);
      const tip = o.tip ? o.tip(c) : `${cname(c.cc)} — 차단 ${n(c.block)} · 탐지 ${n(c.alert)} · 허용 ${n(c.allow)} · 출발지 ${c.ips}곳 (${c.src.map(s => ({suricata: "Suricata", filterlog: "pf", fortigate: "FortiGate", nsx: "NSX", portal: "포털", windows: "Windows", linux: "Linux SSH"})[s] || s).join(", ")})`;
      S.tips[c.cc] = tip + (c.drawn ? "" : ` · 선 표시 임계(${mn}) 미만`);
      if (dist < 12 && (!near || dist < near[0])) near = [dist, c.cc];
      if (c.drawn && c.cc !== "LAN" && dist > 2) arcs += `<path d="M${x},${y} Q${mxp.toFixed(1)},${myp.toFixed(1)} ${hx},${hy}" class="tm-arc ${kind}" stroke-width="${sw}" style="animation-delay:-${(i % 7) * 0.4}s"/><path d="M${x},${y} Q${mxp.toFixed(1)},${myp.toFixed(1)} ${hx},${hy}" class="tm-hit" data-cc="${c.cc}"/>`;
      const r = (2.2 + Math.log10(1 + c.ips) * 2.2).toFixed(1);
      dots += `<g class="tm-dot ${kind}${c.drawn ? "" : " faint"}${S.cc === c.cc ? " sel" : ""}" data-cc="${c.cc}" tabindex="0" role="button" aria-label="${esc(tip)}"><circle cx="${x}" cy="${y}" r="${(+r + 2.6).toFixed(1)}" class="ring"/><circle cx="${x}" cy="${y}" r="${r}"/></g>`;
    });
    const vb = S.vb || [0, 0, w.w, w.h];
    return `<svg viewBox="${vb.join(" ")}" class="tm-map" id="${o.id || "tm-map"}" xmlns="http://www.w3.org/2000/svg"><rect x="-500" y="-500" width="${w.w + 1000}" height="${w.h + 1000}" class="tm-sea"/>
      <g class="tm-land">${land}</g><g>${arcs}</g><g>${dots}</g>
      <g class="tm-home" ${near ? `data-cc="${near[1]}"` : ""} data-home><circle cx="${hx}" cy="${hy}" r="7" class="pulse"/><circle cx="${hx}" cy="${hy}" r="4.5"/><path d="M${hx - 3},${hy + 1.4}L${hx},${hy - 2.2}L${hx + 3},${hy + 1.4}V${hy + 3}H${hx - 3}Z" class="house"/></g></svg>`;
  }

  // 2.64.0 지도에서 누른 나라 — 다시 그려도(15초) 유지
  function ccPanel() {
    if (!st.cc) return "";
    const r = st.ccd && st.ccd.cc === st.cc ? st.ccd : null, w = W(), left = w && w.c[st.cc] && w.c[st.cc][0] > w.w * .5;
    const per = st.min < 60 ? `${st.min}분` : st.min > 1440 ? `${st.min / 1440}일` : `${st.min / 60}시간`;
    const head = `<div class="tm-cch"><b>${esc(cname(st.cc))}</b><small>최근 ${per}</small><button class="tm-ic" data-act="cc-close" aria-label="닫기">✕</button></div>`;
    let b;
    if (st.ccerr) b = `<p class="bad">${esc(st.ccerr)}</p>`;
    else if (!r) b = `<p class="muted">불러오는 중</p>`;
    else b = `<div class="tm-ccn"><span>차단<b>${n(r.block)}</b></span><span>통과한 탐지<b class="${r.alert ? "bad" : ""}">${n(r.alert)}</b></span><span>허용<b>${n(r.allow)}</b></span><span>출발지<b>${n(r.count)}</b></span></div>
      ${r.ips.length ? `<h5>출발지 IP${r.count > r.ips.length ? ` <small class="muted">상위 ${r.ips.length}개</small>` : ""}</h5><table class="tm-t"><thead><tr><th>IP</th><th>차단</th><th>탐지</th><th>허용</th><th>마지막</th></tr></thead><tbody>${r.ips.map(x => `<tr><td>${ipBtn(x.ip)}<small class="tm-pt">${esc([x.own, x.sig].filter(Boolean).join(" · "))}</small></td><td>${n(x.block)}</td><td class="${x.alert ? "bad" : ""}">${n(x.alert)}</td><td>${n(x.allow)}</td><td class="small">${x.last ? ago(x.last) : "-"}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">최근 ${per} 동안 이 나라의 기록이 없습니다.</p>`}
      ${r.targets.length ? `<h5>노린 대상 <small class="muted">최근 ${Math.round(r.hours / 24)}일</small></h5><table class="tm-t"><tbody>${r.targets.map(t => `<tr><td>${peerName(t)}<small class="tm-pt">${esc(t.peer)}</small></td><td>${dirTag(t)}</td><td>차단 ${n(t.block)}${t.alert ? ` · <b class="bad">탐지 ${n(t.alert)}</b>` : ""}</td><td class="small">${esc(t.ports.join(", "))}</td></tr>`).join("")}</tbody></table>` : ""}
      ${r.series.length ? `<h5>시간별 추이 <small class="muted">최근 ${Math.round(r.hours / 24)}일</small></h5>${bars(r.series, r.from, r.hours, 90)}` : ""}`;
    return `<div class="tm-ccp ${left ? "l" : ""}" role="region" aria-label="${esc(cname(st.cc))}">${head}<div class="tm-scroll">${b}</div></div>`;
  }
  async function pickCc(cc) {
    st.cc = cc; st.ccerr = "";
    const show = () => { const p = $("#tm-cc"); if (p) p.innerHTML = ccPanel(); };
    $$("#tm-map .sel").forEach(x => x.classList.remove("sel"));
    if (!cc) return show();
    $$(`#tm-map .tm-land [data-cc="${cc}"], #tm-map .tm-dot[data-cc="${cc}"]`).forEach(x => x.classList.add("sel"));
    show();
    try { const r = await A.api("GET", `/api/security/threats/country?cc=${encodeURIComponent(cc)}&minutes=${st.min}`); if (st.cc !== cc) return; st.ccd = r; } catch (e) { if (st.cc !== cc) return; st.ccerr = e.message || String(e); }
    const t = $("#tm-cc .tm-scroll"), y = t ? t.scrollTop : 0; show(); const t2 = $("#tm-cc .tm-scroll"); if (t2) t2.scrollTop = y;
  }

  // 2.71.0 지금 할 일 — 급한 순서. 해결되면 저절로 사라짐
  const TLV = {crit: ["bad", "침입 확인"], bad: ["bad", "위험"], warn: ["warn", "주의"], info: ["", "참고"]};
  function todoCard() {
    const t = st.todo; if (!t) return "";
    const L = t.items, max = st.todoAll ? L.length : 5, can = A.can("settings"), urgent = L.filter(i => i.level === "crit" || i.level === "bad").length;
    const row = (i, h) => `<li class="${TLV[i.level][0]}"><span class="sd-sev ${TLV[i.level][0]}">${TLV[i.level][1]}</span><div><b>${esc(i.title)}</b> <span class="muted">${esc(i.where)}</span><small>${esc(i.why)}</small></div>
      <span class="act">${h ? `<small class="muted">${new Date(i.until * 1000).toLocaleDateString("ko-KR")}까지</small>${can ? `<button class="btn-sm" data-mute="${esc(i.key)}" data-days="0">다시 보기</button>` : ""}` : `<button class="btn-sm solid" data-todo="${esc(i.go)}" data-name="${esc(i.name)}">${i.cmd ? "고치는 방법" : "열기"}</button>${can ? `<button class="btn-sm" data-mute="${esc(i.key)}" data-days="7" title="등급이 올라가면 그 전에도 다시 나옵니다">7일 미루기</button>` : ""}`}</span></li>`;
    return `<section class="tm-card tm-todo ${urgent ? "bad" : ""}"><h4><span>지금 할 일 ${L.length ? `<small class="${urgent ? "bad" : ""}">${urgent ? `급함 ${urgent} · ` : ""}전체 ${L.length}</small>` : ""}</span></h4>
      ${L.length ? `<ul>${L.slice(0, max).map(i => row(i)).join("")}</ul>` : '<p class="muted">지금 확인할 보안 문제가 없습니다.</p>'}
      <div class="tm-foot">${L.length > 5 ? `<button class="btn-sm" data-act="todo-all">${st.todoAll ? "접기" : `${L.length - 5}개 더 보기`}</button>` : ""}${t.hidden.length ? `<button class="btn-sm" data-act="todo-hid">${st.todoHid ? "미룬 항목 닫기" : `미룬 항목 ${t.hidden.length}`}</button>` : ""}<span class="muted">서버·FortiGate 설정과 공격 기록에서 찾은 것입니다. 고치면 다음 점검 때 사라집니다.</span></div>
      ${st.todoHid && t.hidden.length ? `<ul class="hid">${t.hidden.map(i => row(i, true)).join("")}</ul>` : ""}</section>`;
  }
  const drawTodo = () => { const x = $("#tm-todo"); if (x) x.innerHTML = todoCard(); };

  function mapCard(d) {
    const m = d.map, t = m.totals, g = m.geoip;
    const tools = `<span class="tm-tools"><button class="tm-ic" data-act="map-reset" title="전체 보기">⌖</button><button class="tm-ic" data-act="map-png" title="PNG 저장">⎙</button></span>`;
    const rank = st.rank ? `<div class="tm-rank"><table class="tm-t"><thead><tr><th>국가</th><th>차단</th><th>탐지</th><th>허용</th><th>출발지</th></tr></thead><tbody>${m.countries.slice(0, 15).map(c => `<tr><td><button class="tm-ip" data-ccpick="${esc(c.cc)}">${esc(cname(c.cc))}</button></td><td>${n(c.block)}</td><td class="${c.alert ? "bad" : ""}">${n(c.alert)}</td><td>${n(c.allow)}</td><td>${c.ips}</td></tr>`).join("") || '<tr><td colspan="5">없음</td></tr>'}</tbody></table>
      <table class="tm-t"><thead><tr><th>출발지 IP</th><th>사업자</th><th>국가</th><th>차단</th><th>탐지</th><th>출처</th><th>최근 서명·장비</th><th>마지막</th></tr></thead><tbody>${m.ips.slice(0, 25).map(r => `<tr><td>${ipBtn(r.ip)}</td><td class="small">${esc(r.own || "-")}</td><td>${esc(r.cc ? cname(r.cc) : r.fg_country || "?")}</td><td>${n(r.block)}</td><td class="${r.alert ? "bad" : ""}">${n(r.alert)}</td><td class="small">${esc(r.src.join(", "))}</td><td class="small">${esc(r.sig || r.dev || "")}</td><td class="small">${ago(r.last)}</td></tr>`).join("") || '<tr><td colspan="7">없음</td></tr>'}</tbody></table></div>` : "";
    const geo = g.loaded ? "" : `<div class="tm-geo-warn">IP → 국가 DB 를 읽지 못해 FortiGate·Cloudflare 가 알려준 국가만 표시합니다 — 최신 버전을 다시 설치하면 내장 DB 가 복구됩니다${g.error ? ` (${esc(g.error)})` : ""}</div>`;
    return card("Firewall Map", `${geo}<div class="tm-mapwrap">${mapSvg(m)}<div class="tm-legend"><i class="block"></i>차단 <i class="alert"></i>탐지(통과) <i class="allow"></i>허용</div><div class="tm-tip" id="tm-tip" hidden></div><div id="tm-cc">${ccPanel()}</div></div>
      <div class="tm-foot">${n(t.flows)} 활성 출발지 · ${n(t.blocked_sources)} 차단 출발지 · ${n(t.below)} 임계 미만 · ${n(t.countries)}개국${t.unknown ? ` · 국가 미확인 ${n(t.unknown)}` : ""}${t.internal ? ` · 내부 ${n(t.internal)}` : ""} · <a href="#" data-act="rank">보안 순위 ${st.rank ? "▴" : "▾"}</a>${g.loaded ? ` <span class="tm-attr">${/dbip|db-ip/i.test(g.type + g.description) ? '<a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a>' : "IP 위치: " + esc(g.type)}</span>` : ""}</div>${rank}`, "tm-mapcard", tools);
  }

  function blocksCard(d) {
    const e = d.engine || {};
    if (d.forti && (st.view === "fg" || !(e.sensors || []).length && !d.filterlog.length)) return fgBlocks(d);
    const tabs = [["engine", "엔진 통계"], ["tcp", "TCP 상세"], ["sigs", "서명 경보"], ["fw", "방화벽 상태"]];
    let body = "";
    if (st.tab === "engine") {
      if (!e.sensor) body = `<div class="tm-empty tall">Suricata 통계(eve stats)가 아직 없습니다<small>EVE 출력에서 stats 를 켜면(기본 8초 주기) 처리·허용·차단·차단 사유가 표시됩니다</small></div>`;
      else {
        const r5 = e.recent5 || {};
        body = `<div class="tm-since">가동 누적 ${tm(e.since)} ~ ${tm(e.ts)}${e.sensors.length > 1 ? ` · ${esc(e.sensor)}` : ""}</div>
          <div class="tm-stats4"><div><small>처리 패킷</small><b>${n(e.processed)}</b></div><div><small>허용</small><b>${n(e.accepted)}</b></div>
            <div><small>차단</small><b class="bad">${n(e.blocked)}</b></div><div><small>차단율</small><b>${(e.block_rate || 0).toFixed(3)}%</b></div></div>
          <table class="tm-t tm-reasons"><thead><tr><th>차단 사유</th><th>누적</th><th>비중</th><th>직전 5분</th></tr></thead><tbody>
            ${e.reasons.map(r => `<tr title="${esc(Object.entries(r.parts).map(([k, v]) => `${k} ${n(v)}`).join(" · "))}"><td><i class="sw ${r.key}"></i>${esc(r.label)}</td><td>${n(r.total)}</td><td><div class="tm-pbar ${r.key}"><i style="width:${r.pct}%"></i></div>${r.pct}%</td><td>${r.recent5 ? `+${n(r.recent5)}` : "0"}</td></tr>`).join("")}
            <tr class="sum"><td>전체 차단</td><td>${n(e.drop_reason_total)}</td><td>100.0%</td><td>+${n(e.reasons.reduce((a, r) => a + r.recent5, 0))}</td></tr></tbody></table>
          ${e.ips_mode ? "" : `<p class="tm-note">ips.* 카운터가 없어 IDS(탐지 전용) 모드로 보입니다 — 차단 통계는 인라인(IPS) 모드에서만 나옵니다.</p>`}
          <p class="tm-note">직전 5분: 허용 +${n(r5.accepted)} · 차단 +${n(r5.blocked)} · 패킷 +${n(r5.pkts)}</p>`;
      }
    } else if (st.tab === "tcp") {
      body = e.tcp && e.tcp.length ? `<table class="tm-t"><thead><tr><th>카운터(tcp.*)</th><th>누적</th><th>직전 5분</th></tr></thead><tbody>${e.tcp.map(r => `<tr><td><code>${esc(r.key)}</code></td><td>${n(r.total)}</td><td>${r.recent5 ? "+" + n(r.recent5) : "0"}</td></tr>`).join("")}</tbody></table>
        ${e.flow && Object.keys(e.flow).length ? `<table class="tm-t"><thead><tr><th>flow.*</th><th>값</th></tr></thead><tbody>${Object.entries(e.flow).slice(0, 16).map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td>${n(v)}</td></tr>`).join("")}</tbody></table>` : ""}`
        : `<div class="tm-empty tall">TCP 카운터 없음</div>`;
    } else if (st.tab === "sigs") {
      const s = d.signatures;
      body = s.length ? `<table class="tm-t"><thead><tr><th>출처</th><th>SID</th><th>서명</th><th>위험도</th><th>최근 동작</th><th>${st.min < 60 ? st.min + "분" : st.min > 1440 ? st.min / 1440 + "일" : st.min / 60 + "시간"}</th><th>누적</th><th>마지막</th></tr></thead><tbody>
        ${s.slice(0, 60).map(r => `<tr><td class="small">${({nsx: "NSX", fortigate: "FortiGate"})[r.src] || "Suricata"}</td><td><code>${r.sid}</code></td><td title="${esc(r.cat)}${r.ips.length ? " · " + esc(r.ips.join(", ")) : ""}">${esc(r.sig)}${r.cve && r.cve.length ? ` <small class="muted">${esc(r.cve.join(", "))}</small>` : ""}</td>
          <td><span class="tm-sev s${r.sev}">${r.sev_text || ["", "높음", "중간", "낮음"][r.sev] || r.sev}</span></td><td class="${r.last_action === "blocked" ? "" : "bad"}">${r.last_action === "blocked" ? "차단" : "통과"}</td>
          <td>${n(r.window)}${r.window_blocked && r.window_blocked !== r.window ? ` <small>(차단 ${n(r.window_blocked)})</small>` : ""}</td><td>${n(r.count)}</td><td class="small">${ago(r.last)}</td></tr>`).join("")}</tbody></table>` : `<div class="tm-empty tall">이 기간 서명 경보 없음</div>`;
    } else {
      const fw = d.devices.filter(v => v.states && v.states.limit), fl = d.filterlog;
      body = (fw.map(v => `<div class="tm-pf"><b>${esc(v.hostname || v.connector)}</b> 상태 테이블 ${n(v.states.current)} / ${n(v.states.limit)}<div class="tm-pbar ${pct(v.states.current, v.states.limit) >= 90 ? "rules" : "stream"}"><i style="width:${pct(v.states.current, v.states.limit).toFixed(1)}%"></i></div></div>`).join("") +
        fl.map(f => `<div class="tm-pf"><b>${esc(f.host)}</b> filterlog 최근 60분 — 차단 ${n(f.block)} · 허용 ${n(f.pass)} ${f.online ? "" : '<span class="bad">수신 끊김</span>'}
          ${f.top_ports.length ? `<div class="small">차단 상위 포트: ${f.top_ports.map(p => `<code>${esc(p.port)}</code> ${n(p.count)}`).join(" · ")}</div>` : ""}</div>`).join("")) ||
        `<div class="tm-empty tall">상태 테이블·filterlog 출처 없음<small>pfSense/OPNsense: Status › System Logs › Settings › Remote Logging 에 이 서버(514) 추가, 'Firewall Events' 선택</small></div>`;
    }
    return card("Suricata IPS Blocks", `<div class="tm-tabs">${tabs.map(([k, l]) => `<button data-tab="${k}" class="${st.tab === k ? "on" : ""}">${l}</button>`).join("")}<span class="tm-tabr">${e.ts ? `자동 수집 · ${hms(e.ts)}` : ""}</span></div>${body}`, "tm-blkcard");
  }

  // ---------------------------------------------------------------- 2.56.0 이력·표적·공격 IP 상세·차단 목록
  const ipBtn = ip => `<button class="tm-ip" data-ip="${esc(ip)}" title="이력·표적 보기">${esc(ip)}</button>`;
  const dayl = ts => new Date(ts * 1000).toLocaleDateString("ko-KR", {month: "numeric", day: "numeric"});
  function bars(series, from, hours, h = 110) {
    const w = 900, m = new Map(series.map(p => [p[0], p])), mx = Math.max(1, ...series.map(p => p[1] + p[2])), bw = w / hours, H = h - 16;
    let out = "";
    for (let i = 0; i < hours; i++) {
      const t = from + i * 3600, p = m.get(t), x = i * bw;
      if (new Date(t * 1000).getHours() === 0) out += `<line x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="0" y2="${H}" class="tm-gl"/><text x="${(x + 3).toFixed(1)}" y="${h - 3}" class="tm-ax">${dayl(t)}</text>`;
      if (!p) continue;
      const b = p[1] / mx * (H - 4), a = p[2] / mx * (H - 4), tip = `${tm(t)} — 차단 ${n(p[1])} · 통과한 탐지 ${n(p[2])}`;
      out += `<g><rect x="${x.toFixed(1)}" y="${(H - b).toFixed(1)}" width="${Math.max(1, bw - .8).toFixed(1)}" height="${b.toFixed(1)}" class="tm-bb"/><rect x="${x.toFixed(1)}" y="${(H - b - a).toFixed(1)}" width="${Math.max(1, bw - .8).toFixed(1)}" height="${a.toFixed(1)}" class="tm-ba"/><title>${esc(tip)}</title></g>`;
    }
    return `<svg viewBox="0 0 ${w} ${h}" class="tm-areas"><text x="2" y="10" class="tm-ax">최대 ${n(mx)}/시간</text>${out}</svg>`;
  }
  const peerName = p => p.vm ? `<b>${esc(p.vm)}</b> <small class="muted">${esc([p.cluster, p.host].filter(Boolean).join(" · "))}</small>` : `<span class="muted">${p.kind === "internal" ? "내부 장비(인벤토리에 없음)" : "공인 IP"}</span>`;
  const dirTag = p => p.dir === "out" ? `<span class="tm-sev s1" title="내부에서 나가는 통신이 탐지됨 — 감염·유출 의심, 먼저 확인">나감</span>` : `<span class="tm-sev">들어옴</span>`;
  // ---------------------------------------------------------------- 2.58.0 침해 의심·표적 상세·차단 승인·피드
  const VD = {compromised: "침해 확인", benign: "오탐·정상 통신", handled: "조치 완료"};
  const hostBtn = (ip, label) => `<button class="tm-ip" data-host="${esc(ip)}" title="이 장비의 공격·발신 이력">${esc(label || ip)}</button>`;
  function caseRow(c, act = true) {
    return `<div class="tm-case ${c.state === "open" ? "open" : ""}"><div><b>${c.state === "open" ? "침해 의심" : esc(VD[c.verdict] || "닫힘")}</b> ${hostBtn(c.peer, c.vm || c.peer)}${c.vm ? ` <code>${esc(c.peer)}</code>` : ""}${c.same_ip ? ' <span class="tm-sev s1">공격한 IP 와 같은 곳으로 발신</span>' : ""}
      <small>들어옴 ${tm(c.in_ts)} · ${esc(c.in_sig || "")} ← ${esc(c.in_ip || "")}</small>
      <small>나감 ${tm(c.out_ts)} · ${esc(c.out_sig || "")} → ${esc(c.out_ip || "")}${c.out_port ? ":" + esc(c.out_port) : ""} · ${c.out_blocked ? "차단됨" : '<b class="bad">통과됨</b>'} · 이후 ${n(c.hits)}건</small>
      ${c.state !== "open" ? `<small>${tm(c.closed)} ${esc(c.closed_by || "")}${c.note ? " · " + esc(c.note) : ""}</small>` : ""}</div>
      ${act && c.state === "open" && c.id && A.can("operate") ? `<button class="btn-sm" data-case="${c.id}">확인 결과 기록</button>` : ""}</div>`;
  }
  async function closeCase(id) {
    const v = await A.modal({title: "침해 의심 확인 결과", ok: "기록하고 닫기", html: `<p class="modal-text">닫은 뒤 같은 장비에 새 공격이 통과하고 다시 밖으로 나가는 탐지가 있으면 새 건으로 올립니다.</p>`,
      fields: [{id: "verdict", label: "판정", type: "select", options: Object.entries(VD), value: "benign"}, {id: "note", label: "확인 내용", type: "textarea"}]});
    if (!v) return;
    try { await A.api("POST", `/api/security/threats/cases/${id}/close`, v); A.ok("기록됨", VD[v.verdict]); st.hAt = 0; load(); } catch (e) { A.fail("기록 실패", e); }
  }
  async function hostDetail(ip) {
    let r; try { r = await A.api("GET", `/api/security/threats/host?ip=${encodeURIComponent(ip)}&hours=168`); } catch (e) { return A.fail("표적 상세", e); }
    const from = (Math.floor(Date.now() / 3600000) - r.hours + 1) * 3600, out = r.remotes.filter(x => x.dir === "out");
    A.modal({title: `${r.vm || "내부 장비"} ${ip}`, ok: "", cancel: "닫기", wide: true, html: `<div class="tm-ipd"><p>${peerName(r)}</p>
      ${out.length ? `<p class="tm-geo-warn">이 장비에서 밖으로 나가는 통신이 탐지됐습니다 — 프로세스와 최근 로그인 기록을 먼저 확인하세요.</p>` : ""}
      ${r.cases.map(c => caseRow(c, false)).join("")}${bars(r.series, from, r.hours, 90)}
      <table class="tm-t"><thead><tr><th>상대 IP</th><th>나라</th><th>방향</th><th>차단</th><th>통과</th><th>포트</th><th>최근 서명</th><th>마지막(시간대)</th></tr></thead><tbody>${r.remotes.map(x => `<tr><td><code>${esc(x.ip)}</code></td><td>${esc(x.cc ? cname(x.cc) : "?")}</td><td>${dirTag(x)}</td><td>${n(x.block)}</td><td class="${x.alert ? "bad" : ""}">${n(x.alert)}</td><td class="small">${esc(x.ports.slice(0, 8).join(", "))}</td><td class="small wrap">${esc(x.sig || "")}</td><td class="small">${tm(x.last)}</td></tr>`).join("") || '<tr><td colspan="8">최근 7일 기록 없음</td></tr>'}</tbody></table></div>`});
  }
  // 2.76.0 FortiGate 에 한 번 넣는 설정(보여 주기만 함) — FortiOS 6.2 이상, 외부 목록을 정책의 출발지로
  const fgCli = url => `<h5>FortiGate 설정 <small class="muted">FortiGate CLI 에 한 번만 직접 실행 · 포털은 실행하지 않음</small></h5><pre class="tm-cli">${esc(`config system external-resource
    edit "AIOps-Block"
        set type address
        set resource "${url}"
        set refresh-rate 1
    next
end
config firewall policy
    edit 0
        set name "AIOps-Block"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "AIOps-Block"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set action deny
        set match-vip enable
        set logtraffic all
    next
end`)}</pre><p class="small">· 이 뒤로는 포털에서 IP 마다 차단·해제하면 1분 안팎으로 FortiGate 에 반영됩니다.<br>· <b>만든 정책을 정책 목록의 맨 위로 옮기세요.</b> 허용 정책보다 아래에 있으면 막지 못합니다.<br>· FortiGate 에서 포털 주소로 접속할 수 있어야 하며, 확인은 Security Fabric › External Connectors › AIOps-Block › View Entries.<br>· FortiGate 자체의 VPN·관리 화면으로 오는 접속은 이 정책이 아니라 Local-in 정책에서 막습니다.</p>`;
  // 2.78.0 VPN·관리 화면처럼 FortiGate 자신에게 오는 접속은 Local-in 정책에서만 막힌다
  const localCli = wan => `<h5>VPN 접속 차단 <small class="muted">FortiOS 7.4 이상 · FortiGate CLI 에 한 번만 직접 실행 · 포털은 실행하지 않음</small></h5><pre class="tm-cli">${esc(`config firewall local-in-policy
    edit 0
        set intf "${wan || "any"}"
        set srcaddr "AIOps-Block"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action deny
    next
end`)}</pre><p class="small">· 차단 목록(AIOps-Block)을 먼저 등록해야 합니다. 위의 주소 만들기 버튼을 누르면 그 설정이 나옵니다. 이미 등록했다면 다시 누르지 마세요(이전 주소가 무효가 됩니다).<br>· 이미 만든 Local-in 허용 정책이 있으면 그보다 위로 옮기세요.<br>· 목록에 본인 주소가 들어가면 그 주소에서는 VPN 도 관리 화면도 열리지 않습니다. 이때는 내부망이나 콘솔로 들어가 이 정책을 끄세요.</p>`;
  async function feedModal(shown, wan) {
    let r; try { r = await A.api("GET", "/api/security/feed"); } catch (e) { return A.fail("차단 피드", e); }
    const c = r.config;
    A.modal({title: "방화벽 차단 피드", ok: "", cancel: "닫기", wide: true, html: `<div class="tm-ipd tm-feed"><p class="modal-text">방화벽이 아래 주소를 주기적으로 읽어 갑니다. <b>포털은 방화벽에 접속하거나 설정을 바꾸지 않습니다.</b> 실제 차단은 방화벽에서 이 목록을 정책에 연결했을 때만 일어납니다.</p>
      ${!c.enabled ? `<p class="tm-geo-warn"><b>지금 꺼져 있어 방화벽이 목록을 읽을 수 없습니다.</b> ${r.has_token ? "'켜기'로 바꾸고 저장하세요." : "아래 '켜고 주소 만들기'를 누르면 FortiGate 에 넣을 설정이 나옵니다."}</p>` : ""}
      <div class="tm-form">
        <label><span>피드</span><select data-f="enabled"><option value="0">끄기</option><option value="1" ${c.enabled ? "selected" : ""}>켜기</option></select></label>
        <label><span>내보낼 IP</span><select data-f="mode"><option value="approved">승인한 IP 만(권장)</option><option value="auto" ${c.mode === "auto" ? "selected" : ""}>승인 + 기준 넘으면 자동</option></select></label>
        <label><span>자동 기준: 최근 시간</span><input type="number" min="1" max="168" data-f="hours" value="${c.hours}"></label>
        <label><span>자동 기준: 최소 건수</span><input type="number" min="10" data-f="min" value="${c.min}"></label>
        <label class="wide"><span>가져갈 수 있는 주소(방화벽 관리 IP·대역)</span><input data-f="allow_from" value="${esc(c.allow_from.join(", "))}"></label></div>
      <p><button class="btn-sm solid" data-fa="save">저장</button> <button class="btn-sm" data-fa="token">${r.has_token ? "주소 새로 만들기" : "켜고 주소 만들기"}</button> <span class="small">지금 ${n(r.count)}개 내보냄</span></p>
      ${shown ? `<p class="tm-url"><code>${esc(location.origin + shown)}</code><small>이 주소는 지금만 보입니다. 방화벽에 바로 넣으세요. FortiGate: Security Fabric › External Connectors › IP Address · pfSense/OPNsense: Firewall › Aliases › URL Table (IPs)</small></p>${fgCli(location.origin + shown)}` : r.has_token ? '<p class="small muted">주소는 만들 때 한 번만 보입니다. 잊었으면 새로 만드세요(이전 주소는 즉시 무효).</p>' : ""}
      ${wan != null ? localCli(wan) : ""}
      <h5>가져간 방화벽 <small class="muted">서버 재시작 뒤</small></h5>${r.pulls.map(p => `<div class="small"><code>${esc(p.ip)}</code> ${ago(p.ts)} · ${n(p.n)}개 · ${n(p.count)}회</div>`).join("") || '<p class="small muted">아직 없음</p>'}
      <h5>승인한 IP ${r.blocks.length}</h5><div class="tm-blist"><table class="tm-t"><tbody>${r.blocks.slice(0, 300).map(b => `<tr><td><code>${esc(b.ip)}</code>${b.own ? ` <small>${esc(b.own)}</small>` : ""}</td><td>${esc(b.cc ? cname(b.cc) : "?")}</td><td class="small">${b.expires ? tm(b.expires) + " 까지" : "기한 없음"}</td><td class="small wrap">${esc(b.by || "")} ${esc(b.note || "")}</td><td>${b.held ? `<span class="bad small">내보내지 않음: ${esc(b.held)}</span>` : ""}</td><td><button class="btn-sm" data-unb="${esc(b.ip)}">해제</button></td></tr>`).join("") || "<tr><td>없음 — '차단 목록' 화면에서 고르세요</td></tr>"}</tbody></table></div></div>`,
      onOpen: m => m.addEventListener("click", async e => {
        const a = e.target.closest("[data-fa]"), u = e.target.closest("[data-unb]"); if (!a && !u) return;
        const again = p => { m.querySelector("[data-x]").click(); setTimeout(() => feedModal(p, wan), 50); };
        try {
          if (u) { await A.api("DELETE", "/api/security/threats/block", {ips: [u.dataset.unb]}); return again(shown); }
          if (a.dataset.fa === "token") { const t = await A.api("POST", "/api/security/feed/token"); if (!r.has_token && !c.enabled) await A.api("PUT", "/api/security/feed", {enabled: true}); return again(t.path); }
          const b = {}; $$("[data-f]", m).forEach(i => { b[i.dataset.f] = i.dataset.f === "enabled" ? i.value === "1" : i.type === "number" ? +i.value : i.value; });
          await A.api("PUT", "/api/security/feed", b); A.ok("저장됨", "차단 피드"); again(shown);
        } catch (err) { A.fail("차단 피드", err); }
      })});
  }

  function histCard() {
    const h = st.h;
    if (!h) return card("위협 이력", `<div class="tm-empty">불러오는 중</div>`, "tm-histcard");
    const s = h.surge, dl = k => h.prev && h.prev.hours >= h.days * 24 * .8 && h.prev[k] ? ` <small class="${h.now[k] > h.prev[k] ? "bad" : "muted"}">${h.now[k] > h.prev[k] ? "+" : ""}${Math.round((h.now[k] - h.prev[k]) / h.prev[k] * 100)}%</small>` : "";
    const act = Object.entries(s.active || {});
    const surge = !s.enabled ? "급증 경보 꺼짐" : s.hours < s.need_hours ? `급증 경보 학습 중 — 시간별 이력 ${s.hours}/${s.need_hours}` :
      act.length ? act.map(([k, v]) => `<b class="bad">급증 중: ${k === "block" ? "차단" : "통과한 탐지"} 최근 60분 ${n(v.value)}건(평소 ${n(v.base)}건, ${tm(v.since)}부터)</b>`).join(" · ")
      : `평소 수준 — 최근 60분 차단 ${n(s.last60.block)}(평소 시간당 ${n(s.block)}) · 통과한 탐지 ${n(s.last60.alert)}(평소 ${n(s.alert)})`;
    const out = h.targets.filter(t => t.dir === "out" && t.alert);
    return card(`위협 이력 <small>최근 ${h.days}일</small>`, `
      <div class="tm-hhead"><span>차단 <b>${n(h.now.block)}</b>${dl("block")}</span><span>통과한 탐지 <b class="${h.now.alert ? "bad" : ""}">${n(h.now.alert)}</b>${dl("alert")}</span><span class="small">${surge}</span>
        <button class="btn-sm" data-act="blocklist">차단 목록</button>${A.can("settings") ? '<button class="btn-sm" data-act="feed">방화벽 피드</button>' : ""}</div>
      ${(h.cases || []).filter(c => c.state === "open").map(c => caseRow(c)).join("")}
      ${out.length ? `<p class="tm-geo-warn">내부에서 나가는 통신 중 막히지 않은 탐지가 있습니다: ${out.slice(0, 4).map(t => esc(t.vm || t.peer)).join(", ")} — 감염·유출 여부를 먼저 확인하세요.</p>` : ""}
      ${bars(h.series, h.from, h.days * 24)}
      <div class="tm-rank tm-hist2"><table class="tm-t"><thead><tr><th>표적·내부 발신</th><th>IP</th><th>방향</th><th>차단</th><th>통과</th><th>상대 IP</th><th>포트</th></tr></thead><tbody>
        ${h.targets.slice(0, 12).map(t => `<tr><td>${peerName(t)}</td><td>${t.kind === "public" ? `<code>${esc(t.peer)}</code>` : hostBtn(t.peer)}</td><td>${dirTag(t)}</td><td>${n(t.block)}</td><td class="${t.alert ? "bad" : ""}">${n(t.alert)}</td><td>${n(t.ips)}</td><td class="small">${esc(t.ports.join(", "))}</td></tr>`).join("") || '<tr><td colspan="7">없음</td></tr>'}</tbody></table>
      <table class="tm-t"><thead><tr><th>공격 IP</th><th>나라</th><th>차단</th><th>통과</th><th>활동</th><th>최근 서명</th></tr></thead><tbody>
        ${h.ips.slice(0, 12).map(r => `<tr><td>${ipBtn(r.ip)}${r.own ? `<small class="tm-pt">${esc(r.own)}</small>` : ""}</td><td>${esc(r.cc ? cname(r.cc) : "?")}</td><td>${n(r.block)}</td><td class="${r.alert ? "bad" : ""}">${n(r.alert)}</td><td class="small">${r.days}일 · ${r.hours}시간대</td><td class="small wrap">${esc(r.sig || "")}</td></tr>`).join("") || '<tr><td colspan="6">없음</td></tr>'}</tbody></table></div>`, "tm-histcard");
  }

  async function ipDetail(ip) {
    let r; try { r = await A.api("GET", `/api/security/threats/ip?ip=${encodeURIComponent(ip)}&hours=2160`); } catch (e) { return A.fail("공격 IP", e); }
    const hrs = Math.min(168, r.hours), from = (Math.floor(Date.now() / 3600000) - hrs + 1) * 3600;
    const notes = [r.allowed ? "허용 목록에 있음 — 차단 목록에서 뺌" : "", r.portal_login ? `이 IP 에서 포털 로그인 성공(${tm(r.portal_login)}) — 차단 목록에서 뺌, 본인 접속이 맞는지 확인` : "",
      r.peers.some(p => p.dir === "out" && p.alert) ? "내부에서 이 IP 로 나가는 통신이 탐지됨 — 해당 내부 장비를 먼저 확인" : ""].filter(Boolean);
    A.modal({title: `${(r.servers || []).some(s => s.mine) ? "" : "공격 "}IP ${ip}`, ok: "", cancel: "닫기", wide: true, html: `<div class="tm-ipd"><p>${r.owner && r.owner.name ? `<b>${esc(r.owner.service || r.owner.name)}</b>${r.owner.region ? ` ${esc(r.owner.region)}` : ""} <span class="tm-own ${r.owner.kind}">${esc(r.owner.kind_ko)}</span> <small class="muted">AS${r.owner.asn} ${esc(r.owner.org)}</small> · ` : ""}${esc(r.cc ? cname(r.cc) : "국가 미확인")} · 차단 <b>${n(r.block)}</b> · 통과한 탐지 <b class="${r.alert ? "bad" : ""}">${n(r.alert)}</b> · 활동 ${r.active_days}일(${r.active_hours}시간대) · 처음 ${tm(r.first_hr)} · 마지막 ${ago(r.last)} · 출처 ${esc(r.src.join(", ") || "-")}</p>
      ${notes.map(x => `<p class="tm-geo-warn">${esc(x)}</p>`).join("")}
      ${r.series.length ? bars(r.series, from, hrs, 90) : `<p class="muted">저장된 차단·탐지 이력이 없습니다(허용만 있는 IP 는 이력을 남기지 않음)</p>`}
      ${(r.servers || []).length ? `<h5>우리 서버 로그인 시도 <small class="muted">최근 35일</small></h5><table class="tm-t"><thead><tr><th>서버</th><th>실패</th><th>시간대</th><th>시도한 계정</th><th>성공</th></tr></thead><tbody>${r.servers.map(s => `<tr><td><b>${esc(s.host)}</b>${s.mine ? '<small class="tm-pt">내 접속</small>' : ""}</td><td><b>${n(s.fail)}</b></td><td class="small">${tm(s.first)} ~ ${tm(s.last)}<small class="tm-pt">${s.series.length}시간대 · 많을 때 시간당 ${n(Math.max(0, ...s.series.map(x => x[1])))}회</small></td><td class="small wrap">${esc(s.users.slice(0, 20).join(", ") || "-")}${s.users.length > 20 ? ` 외 ${s.users.length - 20}` : ""}</td><td class="small">${s.ok.length ? s.ok.slice(0, 5).map(o => `<div class="${s.mine ? "" : "bad"}">${tm(o.ts)} ${esc(o.user)} · ${esc(o.how)}</div>`).join("") : "없음"}</td></tr>`).join("")}</tbody></table>` : ""}
      <h5>표적·상대</h5><table class="tm-t"><thead><tr><th>이름</th><th>IP</th><th>방향</th><th>차단</th><th>통과</th><th>포트</th></tr></thead><tbody>${r.peers.map(p => `<tr><td>${peerName(p)}</td><td><code>${esc(p.peer)}</code></td><td>${dirTag(p)}</td><td>${n(p.block)}</td><td class="${p.alert ? "bad" : ""}">${n(p.alert)}</td><td class="small">${esc(p.ports.join(", "))}</td></tr>`).join("") || '<tr><td colspan="6">상대 정보 없음(FortiGate 차단 집계는 출발지만 셈)</td></tr>'}</tbody></table>
      <h5>서명 <small class="muted">서버 재시작 뒤 본 것</small></h5><table class="tm-t"><tbody>${r.sigs.map(s => `<tr><td><code>${s.sid}</code></td><td>${esc(s.sig)}</td><td class="${s.last_action === "blocked" ? "" : "bad"}">${s.last_action === "blocked" ? "차단" : "통과"}</td><td class="small">${ago(s.last)}</td></tr>`).join("") || `<tr><td>${esc(r.last_sig || "없음")}</td></tr>`}</tbody></table></div>`});
  }

  async function blocklist() {
    const v = await A.modal({title: "차단 목록", ok: "후보 보기", html: `<p class="modal-text">차단·탐지가 많은 외부 IP 를 골라 피드에 승인하거나 파일로 받습니다. <b>포털이 방화벽 설정을 바꾸지는 않습니다.</b> 내부 대역, 설정의 허용 목록, 포털 로그인에 성공한 IP 는 자동으로 뺍니다.</p>`,
      fields: [{id: "hours", label: "기간", type: "select", options: [[1, "1시간"], [24, "24시간"], [72, "3일"], [168, "7일"]], value: 24}, {id: "min", label: "차단+탐지 최소 건수", type: "number", value: 20}]});
    if (!v) return;
    const q = `hours=${+v.hours}&min=${Math.max(1, +v.min || 20)}`;
    let r; try { r = await A.api("GET", `/api/security/threats/blocklist?${q}`); } catch (e) { return A.fail("차단 목록", e); }
    const SK = {internal: "내부 대역", allow: "허용 목록", portal: "포털 로그인 성공", shared: "CDN·공용 DNS·Tunnel", limit: "상한 초과", demo: "데모 값"}, sk = Object.entries(r.skipped).map(([k, c]) => `${SK[k] || k} ${c}`).join(" · ");
    A.modal({title: `차단 후보 ${r.items.length}개`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">${sk ? `뺀 것: ${sk}. ` : ""}공유 회선(통신사 NAT·CDN)이면 정상 사용자도 막힐 수 있으니 허용 건수가 있는 IP 는 특히 확인하세요.</p>
      ${r.items.length ? `<p>${[["txt", "IP 목록(.txt)"], ["csv", "CSV"], ["fortigate", "FortiGate CLI"]].map(([f, l]) => `<a class="btn-sm" href="/api/security/threats/blocklist?${q}&fmt=${f}" download>${l}</a>`).join(" ")}</p>` : ""}
      ${r.items.length && A.can("settings") ? `<p class="tm-appr"><button class="btn-sm solid" data-appr>고른 IP 승인</button> <select data-days><option value="7">7일</option><option value="30" selected>30일</option><option value="90">90일</option><option value="0">기한 없음</option></select> <input data-note placeholder="사유(선택)" maxlength="200"></p>` : ""}
      <div class="tm-blist"><table class="tm-t"><thead><tr><th><input type="checkbox" data-all title="모두"></th><th>IP</th><th>나라</th><th>차단</th><th>통과한 탐지</th><th>허용</th><th>최근 서명</th></tr></thead><tbody>${r.items.slice(0, 200).map(x => `<tr><td><input type="checkbox" data-pick="${esc(x.ip)}"></td><td><code>${esc(x.ip)}</code>${x.own ? `<small class="tm-pt">${esc(x.own)}</small>` : ""}</td><td>${esc(x.cc ? cname(x.cc) : "?")}</td><td>${n(x.block)}</td><td>${n(x.alert)}</td><td class="${x.allow ? "bad" : ""}">${n(x.allow)}</td><td class="small">${esc(x.sig || "")}</td></tr>`).join("") || '<tr><td colspan="7">조건에 맞는 IP 가 없습니다</td></tr>'}</tbody></table></div>`,
      onOpen: m => {
        const all = m.querySelector("[data-all]"), ap = m.querySelector("[data-appr]");
        if (all) all.onchange = () => $$("[data-pick]", m).forEach(i => { i.checked = all.checked; });
        if (ap) ap.onclick = async () => {
          const ips = $$("[data-pick]", m).filter(i => i.checked).map(i => i.dataset.pick);
          if (!ips.length) return A.fail("승인", new Error("IP 를 고르세요"));
          try { const res = await A.api("POST", "/api/security/threats/block", {ips, days: +m.querySelector("[data-days]").value, note: m.querySelector("[data-note]").value});
            A.ok(`${res.added.length}개 승인`, "피드가 켜져 있으면 방화벽이 다음에 읽을 때 가져갑니다"); m.querySelector("[data-x]").click(); } catch (e) { A.fail("승인 실패", e); }
        };
      }});
  }

  function cfgHtml(d) {
    const c = d.config, g = d.map.geoip;
    return `<details class="tm-cfg"><summary><b>대시보드 설정</b> <span class="small muted">본사 위치·감시 SID·지도 임계·IP 위치 DB</span></summary>
      <div class="tm-form">
        <label><span>본사(지도 도착점) 이름</span><input data-k="home_label" value="${esc(c.home_label)}"></label>
        <label><span>위도</span><input type="number" step="0.0001" data-k="home_lat" value="${c.home_lat}"></label>
        <label><span>경도</span><input type="number" step="0.0001" data-k="home_lon" value="${c.home_lon}"></label>
        <label><span>지도 선 임계(출발지 이벤트 수)</span><input type="number" min="1" data-k="map_min" value="${c.map_min}"></label>
        <label class="wide"><span>감시 SID(반드시 차단돼야 하는 규칙, 쉼표 구분)</span><input data-k="watch_sids" value="${esc((c.watch_sids || []).join(", "))}"></label>
        <label><span>같은 경보 묶음(초)</span><input type="number" min="10" data-k="alert_dedupe" value="${c.alert_dedupe}"></label>
        <label><span>Suricata EVE 저장</span><select data-k="suricata_store"><option value="security" ${c.suricata_store === "security" ? "selected" : ""}>경보만(권장)</option><option value="all" ${c.suricata_store === "all" ? "selected" : ""}>전부(대량)</option></select></label>
        <label><span>포트 스캔 판정(1분 차단 포트 수)</span><input type="number" min="5" data-k="scan_ports" value="${c.scan_ports}"></label>
        <label><span>NSX IDS/IPS 요약 조회</span><select data-k="nsx_enabled"><option value="1" ${c.nsx_enabled ? "selected" : ""}>켜기</option><option value="0" ${c.nsx_enabled ? "" : "selected"}>끄기</option></select></label>
        <label><span>공격 IP·표적 이력 보관(일)</span><input type="number" min="1" max="90" data-k="history_days" value="${c.history_days}"></label>
        <label><span>급증 경보</span><select data-k="surge_enabled"><option value="1" ${c.surge_enabled ? "selected" : ""}>켜기</option><option value="0" ${c.surge_enabled ? "" : "selected"}>끄기</option></select></label>
        <label><span>급증 판정(평소의 몇 배)</span><input type="number" min="1.5" step="0.5" data-k="surge_factor" value="${c.surge_factor}"></label>
        <label><span>급증 최소 건수(60분)</span><input type="number" min="1" data-k="surge_min" value="${c.surge_min}"></label>
        <label><span>침해 의심 판정 시간(공격 통과 뒤, 시간)</span><input type="number" min="1" max="168" data-k="case_hours" value="${c.case_hours}"></label>
        <label class="wide"><span>우리 공인 IP·대역(자동으로 못 찾은 것만, 쉼표 구분)</span><input data-k="own_ips" value="${esc((c.own_ips || []).join(", "))}"></label>
        <label class="wide"><span>차단 목록에서 항상 뺄 IP·대역(쉼표 구분)</span><input data-k="allow_ips" value="${esc((c.allow_ips || []).join(", "))}"></label>
      </div><button class="btn-sm solid" data-act="save">저장</button>
      <div class="tm-geo"><b>IP → 국가 DB</b> ${g.loaded ? `${esc(g.type)} · ${g.built ? new Date(g.built * 1000).toISOString().slice(0, 10) : ""} · ${(g.size / 1048576).toFixed(1)}MB ${g.builtin ? '<span class="tm-src on">내장</span>' : '<button class="btn-sm" data-act="geo-del">지우고 내장 DB 사용</button>'}${g.error ? ` <span class="bad">올린 파일 오류: ${esc(g.error)}</span>` : ""}` : '<span class="muted">없음</span>'}
        <input type="file" accept=".mmdb" id="tm-geofile"> <button class="btn-sm" data-act="geo-up">올리기</button>
        <p class="small muted">따로 할 일은 없습니다. 내장 DB 는 버전 업데이트 때 함께 갱신됩니다. 더 새 DB-IP Lite·GeoLite2 Country(.mmdb)를 쓰고 싶을 때만 올리세요. 이 서버 안에서만 조회하고 IP 를 외부로 보내지 않습니다.</p></div></details>`;
  }

  function render() {
    const d = st.d, act = document.activeElement, keep = act && act.matches && act.matches("[data-nq]") ? [act.selectionStart, act.selectionEnd] : null, tops = $$(".tm-scroll", $("#sec-dash")).map(x => x.scrollTop);
    const s = d.sources, on = Object.entries({suricata: "Suricata", filterlog: "pf filterlog", fortigate: "FortiGate", nsx: "NSX IDS/IPS", portal: "포털 외부 로그인", rest: "방화벽 REST"}).map(([k, l]) => `<span class="tm-src ${s[k] ? "on" : ""}">${l}</span>`).join("");
    $("#sec-dash").innerHTML = `<div class="tm-bar"><div class="inv-chips">${[15, 60, 360, 1440, d.config.history_days * 1440].filter((m, i, a) => a.indexOf(m) === i).map(m => `<button data-min="${m}" class="${st.min === m ? "on" : ""}">${m < 60 ? m + "분" : m > 1440 ? m / 1440 + "일" : m / 60 + "시간"}</button>`).join("")}</div><div class="tm-srcs">${on}</div></div>
      <div id="tm-todo">${todoCard()}</div>
      <div class="tm-grid">
        <div class="tm-col1">${cpuCard(d)}${thermalCard(d)}</div>${ipsCard(d)}${trafficCard(d)}${mapCard(d)}${blocksCard(d)}${nsxCard(d)}${histCard()}
      </div>${A.can("settings") ? cfgHtml(d) : ""}`;
    wireMap();
    if (keep) { const i = $("[data-nq]"); if (i) { i.focus(); i.setSelectionRange(keep[0], keep[1]); } }
    $$(".tm-scroll", $("#sec-dash")).forEach((x, i) => { if (tops[i]) x.scrollTop = tops[i]; });
  }

  function wireMap(S = st, o = {}) {
    const svg = $(`#${o.id || "tm-map"}`), w = W(), pick = o.pick || pickCc;
    if (!svg || !w) return;
    let drag = null;
    const vb = () => svg.getAttribute("viewBox").split(" ").map(Number);
    svg.addEventListener("wheel", e => {
      e.preventDefault();
      const [x, y, vw, vh] = vb(), r = svg.getBoundingClientRect(), f = e.deltaY > 0 ? 1.2 : 1 / 1.2;
      const nw = Math.min(w.w, Math.max(w.w / 8, vw * f)), nh = nw * w.h / w.w;
      const px = x + (e.clientX - r.left) / r.width * vw, py = y + (e.clientY - r.top) / r.height * vh;
      S.vb = [px - (px - x) * nw / vw, py - (py - y) * nh / vh, nw, nh].map(v => +v.toFixed(1));
      svg.setAttribute("viewBox", S.vb.join(" "));
    }, {passive: false});
    svg.addEventListener("pointerdown", e => { drag = {x: e.clientX, y: e.clientY, v: vb(), moved: false}; svg.setPointerCapture(e.pointerId); });
    const at = e => { const x = document.elementFromPoint(e.clientX, e.clientY); return x && svg.contains(x) ? x.closest("[data-cc],[data-home]") : null; };
    const tip = $(`#${o.tipId || "tm-tip"}`), hideTip = () => { tip.hidden = true; };
    svg.addEventListener("pointermove", e => {
      if (!drag) {
        const t = e.pointerType === "mouse" ? at(e) : null; if (!t) return hideTip();
        const cc = t.dataset.cc, home = "home" in t.dataset ? `${o.home || st.d.map.home.label}(우리 위치)` : "", q = svg.getBoundingClientRect();
        tip.textContent = [home, cc && (S.tips[cc] || (home ? "" : `${cname(cc)} — 이 기간 기록 없음`))].filter(Boolean).join(" · ");
        tip.hidden = false;
        const x = e.clientX - q.left, y = e.clientY - q.top;
        tip.style.left = `${Math.max(0, Math.min(x + 14, q.width - tip.offsetWidth - 4))}px`; tip.style.top = `${y + 18 + tip.offsetHeight > q.height ? y - tip.offsetHeight - 10 : y + 18}px`;
        return;
      }
      if (!drag.moved && Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 5) return;
      drag.moved = true; hideTip();
      const r = svg.getBoundingClientRect(), [x, y, vw, vh] = drag.v;
      S.vb = [x - (e.clientX - drag.x) / r.width * vw, y - (e.clientY - drag.y) / r.height * vh, vw, vh].map(v => +v.toFixed(1));
      svg.setAttribute("viewBox", S.vb.join(" "));
    });
    svg.addEventListener("pointerup", e => {
      const click = drag && !drag.moved; drag = null; if (!click) return;
      const t = at(e), cc = t && t.dataset.cc; hideTip();
      pick(cc && cc !== S.cc ? cc : "");
    });
    svg.addEventListener("pointercancel", () => { drag = null; });
    svg.addEventListener("pointerleave", hideTip);
    svg.addEventListener("keydown", e => { const g = e.target.closest(".tm-dot"); if (g && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); pick(g.dataset.cc); } });
  }

  function png() {
    const svg = $("#tm-map"); if (!svg) return;
    const css = [...document.styleSheets].flatMap(s => { try { return [...s.cssRules].map(r => r.cssText).filter(t => /\.tm-/.test(t)); } catch (_e) { return []; } }).join("\n");
    const c = svg.cloneNode(true); const sty = document.createElementNS("http://www.w3.org/2000/svg", "style"); sty.textContent = css; c.insertBefore(sty, c.firstChild);
    const [, , vw, vh] = svg.getAttribute("viewBox").split(" ").map(Number), scale = 1600 / vw;
    c.setAttribute("width", 1600); c.setAttribute("height", Math.round(vh * scale));
    const img = new Image();
    img.onload = () => { const cv = document.createElement("canvas"); cv.width = 1600; cv.height = Math.round(vh * scale); const g = cv.getContext("2d"); g.fillStyle = "#fff"; g.fillRect(0, 0, cv.width, cv.height); g.drawImage(img, 0, 0);
      const a = document.createElement("a"); a.download = `firewall-map-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "")}.png`; a.href = cv.toDataURL("image/png"); a.click(); };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(c));
  }

  function wire() {
    const b = $("#sec-dash");
    b.addEventListener("click", async e => {
      const m = e.target.closest("[data-min]"); if (m) { st.min = +m.dataset.min; load(); if (st.cc) pickCc(st.cc); return; }
      const td = e.target.closest("[data-todo]"); if (td) { const g = td.dataset.todo; if (g === "case") { const c = $("[data-case]", b); if (c) c.scrollIntoView({block: "center"}); return; } if (td.dataset.name) window.AIOPS_SECDETAIL.pick(g, td.dataset.name); return showTab(g); }
      const mu = e.target.closest("[data-mute]"); if (mu) { try { await A.api("POST", "/api/security/todo/mute", {key: mu.dataset.mute, days: +mu.dataset.days}); st.todo = await A.api("GET", "/api/security/todo"); drawTodo(); } catch (x) { A.fail("미루기", x); } return; }
      const cp = e.target.closest("[data-ccpick]"); if (cp) { pickCc(cp.dataset.ccpick); $(".tm-mapcard").scrollIntoView({block: "nearest"}); return; }
      const ib = e.target.closest("[data-ip]"); if (ib) return ipDetail(ib.dataset.ip);
      const hb = e.target.closest("[data-host]"); if (hb) return hostDetail(hb.dataset.host);
      const cb = e.target.closest("[data-case]"); if (cb) return closeCase(cb.dataset.case);
      const ft = e.target.closest("[data-ftab]"); if (ft) { st.ftab = ft.dataset.ftab; render(); return; }
      const pb = e.target.closest("[data-port]"); if (pb) return portDetail(pb.dataset.conn, pb.dataset.port);
      const nn = e.target.closest("[data-nnet]"); if (nn) { st.nnet = st.nnet === nn.dataset.nnet ? "" : nn.dataset.nnet; render(); return; }
      const cl = e.target.closest("[data-cli]"); if (cl) { const a = fgDev(st.d).advice[+cl.dataset.cli]; A.modal({title: a.title, ok: "", cancel: "닫기", html: `<p class="modal-text">${esc(a.why)}</p><p class="modal-text">FortiGate CLI 에서 직접 실행하세요. 포털은 장비 설정을 바꾸지 않습니다.</p><pre class="tm-cli">${esc(a.cli)}</pre>`}); return; }
      const t = e.target.closest("[data-tab]"); if (t) { st.tab = t.dataset.tab; render(); return; }
      const a = e.target.closest("[data-act]"); if (!a) return;
      e.preventDefault();
      const act = a.dataset.act;
      if (act === "reload") load();
      else if (act === "probe") probe(a);
      else if (act === "view") { st.view = st.view === "fg" ? "" : "fg"; render(); }
      else if (act === "todo-all") { st.todoAll = !st.todoAll; drawTodo(); }
      else if (act === "todo-hid") { st.todoHid = !st.todoHid; drawTodo(); }
      else if (act === "cc-close") pickCc("");
      else if (act === "rank") { st.rank = !st.rank; render(); }
      else if (act === "map-reset") { st.vb = null; render(); }
      else if (act === "map-png") png();
      else if (act === "blocklist") blocklist();
      else if (act === "feed") feedModal();
      else if (act === "save") {
        const body = {};
        $$(".tm-form [data-k]", b).forEach(i => { const k = i.dataset.k; body[k] = k === "nsx_enabled" || k === "surge_enabled" ? i.value === "1" : i.type === "number" ? +i.value : k === "watch_sids" || k === "allow_ips" || k === "own_ips" ? i.value.split(/[\s,]+/).filter(Boolean) : i.value; });
        try { await A.api("PUT", "/api/security/dashboard/config", body); A.ok("저장됨", "관제 대시보드 설정"); st.edit = false; load(); } catch (err) { A.fail("저장 실패", err); }
      } else if (act === "geo-up") {
        const f = $("#tm-geofile").files[0]; if (!f) return A.fail("파일", new Error(".mmdb 파일을 고르세요"));
        try { const r = await fetch("/api/security/geoip", {method: "POST", body: f, headers: {"x-requested-with": "aiops", "content-type": "application/octet-stream"}, credentials: "same-origin"});
          const j = await r.json(); if (!r.ok) throw new Error(j.detail || r.status); A.ok("IP 위치 DB", `${j.geoip.type} 적용`); st.edit = false; load(); } catch (err) { A.fail("올리기 실패", err); }
      } else if (act === "geo-del") { try { await A.api("DELETE", "/api/security/geoip"); st.edit = false; load(); } catch (err) { A.fail("지우기 실패", err); } }
    });
    b.addEventListener("input", e => { if (e.target.matches("[data-nq]")) { st.nq = e.target.value; render(); } });
    b.addEventListener("change", e => {
      if (e.target.matches("[data-nsub]")) { st.nsub = e.target.value; render(); return; }
      if (e.target.matches("[data-sensor]")) { st.sensor = e.target.value; load(); }
      else if (e.target.matches("[data-dev]")) { st.dev = e.target.value; render(); }
      else if (e.target.matches("[data-iface]")) { st.iface = e.target.value; render(); }
    });
    b.addEventListener("toggle", e => { if (e.target.matches && e.target.matches("[data-nrul]")) st.nrul = e.target.open; if (e.target.classList && e.target.classList.contains("tm-cfg")) st.edit = e.target.open; }, true);
  }

  function showTab(k) {
    $$("#drawer-sec [data-sectab]").forEach(x => x.classList.toggle("on", x.dataset.sectab === k));
    $("#sec-dash").hidden = k !== "dash"; $("#sec-body").hidden = k !== "fg"; $("#sec-win").hidden = k !== "win"; $("#sec-dev").hidden = k !== "dev"; $("#sec-vpn").hidden = k !== "vpn";
    st.sectab = k;
    if (k === "dash") load(); else if (k !== "fg") loadWorld().then(() => window.AIOPS_SECDETAIL[k]());
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (!$("#sec-dash")) return;
    wire();
    $$("#drawer-sec [data-sectab]").forEach(x => x.addEventListener("click", () => showTab(x.dataset.sectab)));
    $("#nav-sec").addEventListener("click", () => {
      showTab(st.sectab || "dash");
      clearInterval(st.timer);
      st.timer = setInterval(() => { if ($("#drawer-sec").hidden) clearInterval(st.timer); else if (!$("#sec-dash").hidden) load(); else if (["win", "dev", "vpn"].includes(st.sectab) && !document.querySelector(".modal")) window.AIOPS_SECDETAIL[st.sectab](); }, 15000);
    });
    window.AIOPS_SECDASH = {load, state: st};
    window.AIOPS_GEOMAP = {loadWorld, svg: mapSvg, wire: wireMap, ip: ipDetail, feed: wan => feedModal(null, wan), tab: showTab};      // 2.68.0 Windows 화면도 같은 지도
  });
})();
