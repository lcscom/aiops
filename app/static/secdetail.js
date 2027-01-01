/* 2.61.0 보안 › 서버 로그인·침입 / FortiGate 장비 전체 — 읽기 전용 */
(() => {
  "use strict";
  const A = window.AIOPS, esc = A.esc, $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const st = {host: "", hours: 168, dev: "", map: {vb: null, cc: "", tips: {}}, d: null};
  const n = v => Math.round(v || 0).toLocaleString();
  const tm = t => t ? new Date(t * 1000).toLocaleString("ko-KR", {month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false}) : "-";
  const ago = t => { if (!t) return "-"; const s = Date.now() / 1000 - t; return s < 60 ? "방금" : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86400)}일 전`; };
  const bytes = v => v >= 1e12 ? `${(v / 1e12).toFixed(1)} TB` : v >= 1e9 ? `${(v / 1e9).toFixed(1)} GB` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} MB` : `${Math.round((v || 0) / 1e3)} KB`;
  const bps = v => v == null ? "-" : v >= 1e9 ? `${(v / 1e9).toFixed(2)} Gbps` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} Mbps` : v >= 1e3 ? `${(v / 1e3).toFixed(0)} Kbps` : `${Math.round(v)} bps`;
  const cname = c => { const w = window.AIOPS_WORLD; return !c ? "" : c === "LAN" ? "내부" : w && w.n[c] ? w.n[c][0] : c; };
  const card = (t, b, c = "") => `<section class="tm-card sd-card ${c}"><h4><span>${t}</span></h4>${b}</section>`;
  const tile = (l, v, c = "", s = "") => `<div class="sd-tile ${c}"><small>${l}</small><b>${v}</b>${s ? `<small>${s}</small>` : ""}</div>`;
  const table = (h, rows, empty) => `<div class="tm-scroll"><table class="tm-t"><thead><tr>${h.map(x => `<th>${x}</th>`).join("")}</tr></thead><tbody>${rows.join("") || `<tr><td colspan="${h.length}" class="muted">${empty}</td></tr>`}</tbody></table></div>`;
  const addr = r => `${r.ip && /^[0-9a-f:.]+$/i.test(r.ip) ? `<button class="tm-ip" data-wip="${esc(r.ip)}" title="이 주소의 기록 모두 보기">${esc(r.ip)}</button>` : `<code>${esc(r.ip || "주소 없음")}</code>`}${r.cc && r.cc !== "LAN" || r.own ? `<small class="tm-pt">${esc([cname(r.cc), r.own].filter(Boolean).join(" · "))}</small>` : r.cc === "LAN" ? '<small class="tm-pt">내부</small>' : ""}`;
  const SEV = {critical: ["bad", "위험"], error: ["bad", "높음"], warning: ["warn", "주의"], info: ["", "정보"]};
  const sev = s => `<span class="sd-sev ${(SEV[s] || SEV.info)[0]}">${(SEV[s] || SEV.info)[1]}</span>`;

  function bars(series, from, hours) {
    const w = 1000, h = 130, H = h - 18, m = new Map(series.map(p => [p[0], p])), mx = Math.max(1, ...series.map(p => p[1])), bw = w / hours; let o = "";
    for (let i = 0; i < hours; i++) {
      const t = from + i * 3600, p = m.get(t), x = i * bw;
      if (new Date(t * 1000).getHours() === 0) o += `<line x1="${x}" x2="${x}" y1="0" y2="${H}" class="tm-gl"/><text x="${x + 3}" y="${h - 3}" class="tm-ax">${new Date(t * 1000).toLocaleDateString("ko-KR", {month: "numeric", day: "numeric"})}</text>`;
      if (!p) continue;
      const b = p[1] / mx * (H - 16);
      o += `<g><rect x="${x.toFixed(1)}" y="${(H - b).toFixed(1)}" width="${Math.max(1, bw - .8).toFixed(1)}" height="${b.toFixed(1)}" class="tm-bb"/>${p[2] ? `<circle cx="${(x + bw / 2).toFixed(1)}" cy="6" r="4.5" class="sd-ok"/>` : ""}<title>${tm(t)} 로그인 실패 ${n(p[1])}${p[2] ? ` · 외부 로그인 성공 ${p[2]}` : ""}</title></g>`;
    }
    return `<svg viewBox="0 0 ${w} ${h}" class="tm-areas" role="img" aria-label="시간별 로그인 실패와 외부 로그인">${o}<text x="${w}" y="${h - 3}" class="tm-ax" text-anchor="end">최대 ${n(mx)}/시간</text></svg><div class="small muted"><i class="sd-lg bb"></i>로그인 실패 <i class="sd-lg ok"></i>외부에서 로그인 성공</div>`;
  }

  // ---------------------------------------------------------------- Windows
  async function loadWin() {
    const box = $("#sec-win"); let o;
    if (window.AIOPS_GEOMAP) await window.AIOPS_GEOMAP.loadWorld();
    try { o = await A.api("GET", "/api/security/windows", undefined, {background: true}); } catch (e) { box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    if (st.host !== "*" && !o.hosts.some(h => h.host === st.host)) st.host = (o.hosts[0] || {}).host || "";
    let d = null, fl = null; if (st.host === "*") try { [fl, fl.bk] = await Promise.all(["fleet", "blocks"].map(x => A.api("GET", `/api/security/servers/${x}`, undefined, {background: true}))); } catch (e) { A.fail("전체 비교", e); }
    if (st.host && st.host !== "*") try { d = await A.api("GET", `/api/security/windows/host?host=${encodeURIComponent(st.host)}&hours=${st.hours}`, undefined, {background: true}); } catch (e) { A.fail("서버 상세", e); }
    st.d = d; clearTimeout(st.poll);
    if (d && d.fwb && (d.fwb.agent === "wait" || d.fwb.agent === "ok" && d.fwb.items.some(x => x.st === "wait"))) st.poll = setTimeout(() => { if (st.host === d.host && box.offsetParent && !document.hidden && !$(".modal")) loadWin(); }, 2500);      // 적용될 때까지 상태를 따라감
    const miss = o.public_vms, tops = $$(".tm-scroll", box).map(x => x.scrollTop);
    box.innerHTML = `${miss.length ? card(`공인 IP 를 쓰는데 로그가 오지 않는 VM ${miss.length}대`, `<p class="small">로그인·침입 여부는 <b>VM 안의 로그</b>에만 있습니다. 설치 명령을 그 VM 에서 한 번 실행하세요. Windows 는 최근 7일 기록부터, Linux 는 설치한 뒤의 기록부터 보입니다.</p>
        ${table(["VM", "공인 IP", "운영체제", ""], miss.map(v => `<tr><td><b>${esc(v.vm)}</b></td><td><code>${esc(v.ips.join(", "))}</code></td><td>${esc(v.os)}</td><td><button class="btn-sm solid" data-inst="${esc(v.vm)}" data-os="${v.windows ? "windows" : "linux"}">설치 명령</button></td></tr>`), "")}`) : ""}
      ${!o.hosts.length ? card("서버 로그인·침입", `<div class="tm-empty tall">아직 로그인 기록을 보내는 서버가 없습니다<small><button class="btn-sm solid" data-inst="" data-os="windows">Windows 서버 등록</button> <button class="btn-sm solid" data-inst="" data-os="linux">Linux 서버 등록</button></small></div>`) : `
      <div class="sd-hosts">${o.hosts.length > 1 ? `<button data-wh="*" class="all ${st.host === "*" ? "on" : ""}"><b>전체 비교</b><small>서버 ${o.hosts.length}대를 한 표로</small><small>여러 서버를 노리는 주소</small></button>` : ""}${o.hosts.map(h => `<button data-wh="${esc(h.host)}" class="${h.host === st.host ? "on" : ""} ${h.crit24 ? "bad" : h.err24 || h.fail24 > 50 ? "warn" : ""}"><b>${esc(h.host)}</b><small><span class="sd-os">${h.os === "linux" ? "Linux" : "Windows"}</span> ${esc(h.ip || "")}</small><small>실패 ${n(h.fail24)} · 공격 IP ${n(h.ips24)} · 로그인 ${n(h.ok24)}</small><small>${h.last ? `수신 ${ago(h.last)}` : h.agent && h.agent.state === "ok" ? `<span class="warn">설치됨 · ${h.os === "linux" ? "로그인 기록 대기" : "이벤트 대기"}</span>` : '<span class="bad">수신 없음</span>'}</small></button>`).join("")}<button data-inst="" data-os="windows" class="add">+ Windows 추가</button><button data-inst="" data-os="linux" class="add">+ Linux 추가</button></div>
      ${fl ? fleet(fl) : ""}${d ? host(d, o.hosts.find(h => h.host === st.host)) : ""}`}`;
    if (d && window.AIOPS_GEOMAP) window.AIOPS_GEOMAP.wire(st.map, {id: "win-map", tipId: "win-tip", home: d.host, pick: pickCc});
    $$(".tm-scroll", box).forEach((x, i) => { if (tops[i]) x.scrollTop = tops[i]; });
  }
  // 2.68.0 공격 지도 — 관제 대시보드의 Firewall Map 과 같은 지도
  function ccPanel(d) {
    const cc = st.map.cc; if (!cc) return "";
    const c = d.map.countries.find(x => x.cc === cc), w = window.AIOPS_WORLD, left = w && w.c[cc] && w.c[cc][0] > w.w * .5;
    return `<div class="tm-ccp ${left ? "l" : ""}" role="region"><div class="tm-cch"><b>${esc(cc === "??" ? "국가 미확인" : cname(cc))}</b><small>최근 ${d.hours / 24}일</small><button class="tm-ic" data-wcc="" aria-label="닫기">✕</button></div><div class="tm-scroll">${c ? `
      <div class="tm-ccn"><span>로그인 실패<b>${n(c.fail)}</b></span><span>주소<b>${n(c.ips)}</b></span><span>성공한 주소<b class="${c.ok ? "bad" : ""}">${n(c.ok)}</b></span><span>내 접속<b>${n(c.mine)}</b></span></div>
      ${c.ips > c.list.length ? `<h5>주소 <small class="muted">상위 ${c.list.length}개</small></h5>` : ""}<table class="tm-t"><thead><tr><th>주소</th><th>실패</th><th>마지막</th><th>결과</th></tr></thead><tbody>${c.list.map(a => `<tr class="${a.ok && !a.mine && a.n >= 3 ? "sd-hot" : ""}"><td><code>${esc(a.ip)}</code><small class="tm-pt">${esc([a.own, a.users.join(", ")].filter(Boolean).join(" · "))}</small></td><td><b>${n(a.n)}</b></td><td class="small">${tm(a.last)}</td><td>${a.mine ? "내 접속" : a.ok ? '<b class="bad">성공함</b>' : a.auto ? '<b class="sd-auto">자동 차단됨</b>' : a.blocked ? "차단 승인됨" : "실패만"}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">이 기간 이 나라에서 온 로그인 시도가 없습니다.</p>`}</div></div>`;
  }
  function pickCc(cc) {
    st.map.cc = cc; $$("#win-map .sel").forEach(x => x.classList.remove("sel"));
    if (cc) $$(`#win-map .tm-land [data-cc="${cc}"], #win-map .tm-dot[data-cc="${cc}"]`).forEach(x => x.classList.add("sel"));
    const p = $("#win-cc"); if (p && st.d) p.innerHTML = ccPanel(st.d);
  }
  function mapCard(d) {
    const G = window.AIOPS_GEOMAP; if (!G) return "";
    const cs = d.map.countries, sum = k => cs.reduce((a, c) => a + c[k], 0), un = cs.find(c => c.cc === "??");
    const svg = G.svg({home: d.map.home, countries: cs.map(c => ({cc: c.cc, block: c.fail, alert: c.ok, allow: c.mine, ips: c.ips, drawn: 1, src: ["windows"], c}))}, st.map, {id: "win-map", mn: 1, kind: r => r.c.ok ? "alert" : r.c.fail && !(r.c.mine && r.c.mine === r.c.ips) ? "block" : "allow",
      tip: r => `${cname(r.cc)} — 로그인 실패 ${n(r.c.fail)}회 · 주소 ${n(r.c.ips)}곳${r.c.ok ? ` · 성공한 주소 ${n(r.c.ok)}곳` : ""}${r.c.mine ? ` · 내 접속 ${n(r.c.mine)}곳` : ""}`});
    return card(`공격 지도 <small>${esc(d.host)} · 최근 ${d.hours / 24}일</small>`, `<div class="tm-mapwrap">${svg}<div class="tm-legend"><i class="block"></i>실패만 <i class="alert"></i>로그인 성공 있음 <i class="allow"></i>내 접속</div><div class="tm-tip" id="win-tip" hidden></div><div id="win-cc">${ccPanel(d)}</div></div>
      <div class="tm-foot">${n(cs.length - (un ? 1 : 0))}개국 · 외부 주소 ${n(sum("ips"))}곳 · 로그인 실패 ${n(sum("fail"))}회${un ? ` · 국가 미확인 ${n(un.ips)}곳` : ""} · 나라를 누르면 주소가 나옵니다 <button class="btn-sm" data-wmapreset>전체 보기</button><span class="tm-attr"><a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a></span></div>
      <div class="sd-ccs">${cs.slice(0, 12).map(c => `<button data-wcc="${esc(c.cc)}" class="${c.ok ? "bad" : ""}">${esc(c.cc === "??" ? "미확인" : cname(c.cc))} <b>${n(c.fail)}</b></button>`).join("")}</div>`, "sd-mapcard");
  }
  function waiting(h) {
    const a = h.agent, ok = a && a.state === "ok";
    if (h.os === "linux") return card(`${esc(h.host)} — ${ok ? "연결됨, 아직 SSH 로그인 기록이 없습니다" : "로그가 오지 않습니다"}`, `<p class="modal-text">${ok ? `에이전트 신호는 ${ago(a.last)} 받았습니다(${esc(a.peer)}). 설치한 뒤의 로그인·실패·계정 변경부터 보입니다. 지금 SSH 로 새로 접속하면 몇 초 안에 나타납니다.` : `마지막 신호 ${a ? ago(a.last) : "없음"}. <b>로그가 없어 침입 여부는 아직 판정할 수 없습니다.</b>`}</p>
      <p class="small">나타나지 않으면 그 서버에서 확인하세요.</p><pre class="tm-cli">systemctl status fluent-bit --no-pager; journalctl -u fluent-bit -n 30 --no-pager\njournalctl -t sshd -t sshd-session -n 10 --no-pager</pre><button class="btn-sm solid" data-inst="${esc(h.host)}" data-os="linux">설치 명령 다시 만들기</button>`);
    return card(`${esc(h.host)} — ${ok ? "연결됨, 이벤트 로그를 기다리는 중" : "로그가 오지 않습니다"}`, `<p class="modal-text">${ok ? `에이전트 신호는 ${ago(a.last)} 받았습니다(${esc(a.peer)}). 이벤트가 들어오면 이 화면이 바뀝니다. 5분이 지나도 그대로면 아래로 확인하세요.` : `마지막 신호 ${a ? ago(a.last) : "없음"}. 설치는 됐지만 서비스가 보낸 데이터가 도착하지 않고 있습니다.`} <b>로그가 없어 침입 여부는 아직 판정할 수 없습니다.</b></p>
      <p class="small">그 서버의 관리자 PowerShell 에서 실행하면 원인이 나옵니다. 설치 명령을 새로 만들어 다시 실행해도 됩니다 — 끝에 도착 여부와 오류를 보여 줍니다.</p>
      <pre class="tm-cli">Get-Service fluent-bit; Get-Content "$env:ProgramData\\fluent-bit\\fluent-bit.log" -Tail 30</pre><button class="btn-sm solid" data-inst="${esc(h.host)}">설치 명령 다시 만들기</button>`);
  }
  function host(d, h) {
    const lx = d.os === "linux";
    if (h.nolog && !d.logins.length && !d.events.length && !d.attackers.length) return waiting(h);
    const ext = d.logins.filter(r => r.kind === "login" && r.ext && !r.mine), day = Date.now() / 1000 - 86400, took = d.attackers.filter(a => a.ok && a.ext && a.n >= 3 && !(a.mine && a.n < 10)), all = [...d.events, ...d.ps], crit = [...d.logins.filter(r => !r.mine), ...all].filter(r => r.sev === "critical");
    const verdict = took.length || crit.length ? ["bad", "침입 의심", took.length ? `${took.map(a => `${a.ip}(${[cname(a.cc), a.own].filter(Boolean).join(" ")})에서 ${a.n}번 실패한 뒤 로그인에 성공`).slice(0, 2).join(", ")}했습니다. 본인이면 아래 표에서 '내 접속'을 누르세요. 아니면 즉시 비밀번호를 바꾸고 차단하세요.` : `위험 이벤트 ${crit.length}건: ${crit[0].msg}`]
      : ext.length ? ["warn", "외부 로그인 있음", `${d.hours / 24}일 동안 외부 주소에서 ${ext.length}번 로그인했습니다. 아는 주소인지 확인하세요.`]
      : d.attackers.some(a => a.ext) ? ["warn", "공격 시도만 있음", "외부에서 로그인을 시도했지만 성공 기록은 없습니다."] : ["ok", "이상 없음", "외부 로그인 시도와 성공 기록이 없습니다."];
    const fw = d.firewall, fwin = fw ? fw.remotes.filter(r => r.dir === "in") : [], fwout = fw ? fw.remotes.filter(r => r.dir === "out") : [];
    return `<div class="sd-verdict ${verdict[0]}"><b>${verdict[1]}</b><span>${esc(verdict[2])}</span><span class="gap"></span><div class="inv-chips">${[[24, "24시간"], [168, "7일"], [840, "35일"]].map(([v, l]) => `<button data-wd="${v}" class="${st.hours === v ? "on" : ""}">${l}</button>`).join("")}</div></div>
      <p class="sd-acts"><button class="btn-sm" data-wact="triage">침입 확인 명령</button> <button class="btn-sm" data-wact="changes">설정 변경 이력</button> <button class="btn-sm" data-wact="html">보고서(HTML)</button> <button class="btn-sm" data-wact="csv">시간순 기록(CSV)</button></p>
      ${d.exposed.accounts.length || d.exposed.misread.length ? `<div class="sd-risks sd-exp"><div class="bad"><span class="sd-sev bad">노출</span><div><b>공격자가 실제 계정 이름을 알고 있습니다${d.exposed.accounts.length ? ` — ${d.exposed.accounts.map(x => `${esc(x.user)}(공격 IP ${x.ips}개)`).join(", ")}` : ""}</b>
        <small>${d.exposed.misread.length ? `'${d.exposed.misread.map(x => esc(x.user)).join("', '")}' 처럼 글자 모양만 비슷한 이름도 시도했습니다. 원격 데스크톱 로그인 화면에 보이는 계정 목록을 자동으로 읽어 간 흔적일 수 있습니다. ` : ""}${lx ? "비밀번호 로그인을 켜 두었다면 남은 방어는 비밀번호뿐입니다. SSH 키 로그인으로 바꾸고 비밀번호를 끄세요." : `남은 방어는 비밀번호뿐입니다. ① 원격 데스크톱 포트를 VPN·허용 IP 로만 열기(포트 번호를 바꾼 것만으로는 막히지 않음) ② 네트워크 수준 인증(NLA) 켜기 ③ 계정 이름 바꾸기 순서로 막으세요.`}</small></div></div></div>` : ""}
      ${d.direct && d.attackers.some(a => a.ext) ? `<p class="tm-geo-warn"><b>이 서버는 공인 IP(${esc(d.ip)})가 직접 붙어 있습니다.</b> ${lx ? "FortiGate 를 거치지 않으므로 '차단 승인'을 해도 이 서버로 오는 공격은 막히지 않습니다." : "FortiGate 를 거치지 않으므로 FortiGate 에서 막아도 이 서버에는 듣지 않습니다. 아래 표의 <b>차단</b>은 이 서버의 Windows 방화벽에 적용됩니다."} ${lx ? "아래 점검의 명령으로 서버에서 직접 막으세요." : '가장 확실한 방법은 원격 데스크톱 허용 주소를 제한하는 것입니다. <button class="btn-sm" data-wfw>방법 보기</button>'}</p>` : ""}
      ${!lx && d.attackers.some(a => a.ext && !a.ok) ? `<p class="sd-abk ${d.autoblock.n ? "on" : ""}">${d.autoblock.n ? `<b>자동 차단 동작</b> 이 서버가 스스로 막은 주소 ${n(d.autoblock.n)}개 · 마지막 ${tm(d.autoblock.last)}` : "<b>3번 실패한 IP 를 서버가 스스로 차단하게 할 수 있습니다.</b>"} <button class="btn-sm" data-wab>${d.autoblock.n ? "관리 명령" : "자동 차단 설치"}</button></p>` : ""}
      ${lx ? sshRisks(d) : posture(d)}
      <div class="sd-tiles">${tile(`지금 접속 중(${lx ? "SSH" : "RDP"})`, n(d.open.length), d.open.some(o => o.ext) ? "warn" : "", d.open.map(o => esc(o.user)).join(", "))}${tile("외부 로그인 성공", n(ext.length), ext.length ? "warn" : "", ext[0] ? `마지막 ${tm(ext[0].ts)}` : "")}${tile("로그인 실패(24시간)", n(h.fail24), h.fail24 > 100 ? "bad" : "", `공격 IP ${n(h.ips24)}개`)}
        ${tile(lx ? "계정·권한 변경" : "계정·서비스·로그 변경", n(d.events.length), d.events.some(e => ["critical", "error"].includes(e.sev)) ? "bad" : "", d.events[0] ? tm(d.events[0].ts) : "")}${tile("방화벽에서 막은 접속", fw ? n(fwin.reduce((a, r) => a + r.block, 0)) : "-", "", d.ip ? esc(d.ip) : "VM IP 를 찾지 못함")}</div>
      ${mapCard(d)}
      ${card(`시간별 로그인 시도 <small>${esc(d.host)}</small>`, bars(d.series, d.from, d.hours))}
      ${card("누가 들어왔나", `${d.open.length ? `<p class="small">접속 중: ${d.open.map(o => `<b>${esc(o.user)}</b> ${esc(o.ip || "콘솔")}${o.own ? `(${esc(o.own)})` : ""} ${tm(o.since)}부터`).join(" · ")}</p>` : ""}${sessions(d)}`)}
      <div class="sd-two">${card("누가 공격했나", table(["공격 주소", "실패", "시도한 계정", "마지막", "결과"], d.attackers.map(a => `<tr class="${a.ok && a.ext && a.n >= 3 ? "sd-hot" : ""}"><td>${addr(a)}</td><td><b>${n(a.n)}</b></td><td class="small wrap">${a.users.slice(0, 5).map(user).join(", ") || "-"}${a.nusers > 5 ? ` 외 ${a.nusers - 5}` : ""}</td><td class="small">${tm(a.last)}</td><td>${blocked(d, a.ip) || ""}${blocked(d, a.ip) ? "" : a.ok && a.ext ? (a.mine ? `내 접속 <button class="btn-sm" data-wmine="${esc(a.ip)}" data-on="0">취소</button>` : `<b class="bad">성공함</b>${A.can("settings") ? ` <button class="btn-sm" data-wmine="${esc(a.ip)}" data-on="1">내 접속</button>${d.fwb ? ` <button class="btn-sm danger" data-wban="${esc(a.ip)}">차단</button>` : ""}` : ""}`) : a.auto ? `<b class="sd-auto">자동 차단됨</b><small class="tm-pt">${tm(a.auto)}</small>` : d.fwb && a.ext && A.can("settings") ? `<button class="btn-sm" data-wban="${esc(a.ip)}">차단</button>${a.blocked ? '<small class="tm-pt">FortiGate 목록에 있음</small>' : ""}` : a.blocked ? "차단 승인됨" : a.ext && A.can("settings") && !d.direct ? `<button class="btn-sm" data-wblk="${esc(a.ip)}">차단 승인</button>` : "실패만"}</td></tr>`), "로그인 실패 없음") + bulk(d) + netBar(d) + (A.can("settings") && !d.fwb && !d.direct && d.attackers.some(a => a.ext && !a.ok && !a.blocked && a.n >= 10) ? `<p><button class="btn-sm solid" data-wall>10번 이상 실패한 외부 IP ${d.attackers.filter(a => a.ext && !a.ok && !a.blocked && a.n >= 10).length}개 모두 차단 승인</button> <span class="small muted">로그인에 성공한 주소는 뺌 · ${d.direct ? "이 서버에는 적용되지 않고 FortiGate 뒤의 다른 장비만 보호" : "방화벽은 피드를 읽을 때 적용"}</span></p>` : ""))}
      ${card(lx ? "계정·권한·관리자 명령" : "계정·서비스·보안 변경", table(["시각", "내용", "작업자", ""], d.events.map(r => `<tr class="${r.sev === "critical" ? "sd-hot" : ""}"><td>${tm(r.ts)}</td><td class="wrap">${esc(r.msg)}</td><td>${esc(r.user || "-")}</td><td>${sev(r.sev)}</td></tr>`), "이 기간 변경 없음") + (d.ps.length ? `<details class="tm-items"><summary>PowerShell 기록 ${d.ps.length}건${d.ps.some(r => ["critical", "error"].includes(r.sev)) ? ' · <b class="bad">위험 명령 포함</b>' : ""}</summary>${table(["시각", "내용", ""], d.ps.map(r => `<tr><td>${tm(r.ts)}</td><td class="wrap small">${esc(r.msg)}</td><td>${sev(r.sev)}</td></tr>`), "")}</details>` : ""))}
      </div>
      ${banCard(d)}
      ${card("방화벽·IPS 가 본 이 서버", fw ? `${fwout.length ? `<p class="tm-geo-warn">이 서버에서 밖으로 나가는 통신이 탐지됐습니다: ${fwout.slice(0, 3).map(r => esc(r.ip)).join(", ")}</p>` : ""}${table(["상대", "방향", "차단", "통과", "포트", "서명"], fw.remotes.map(r => `<tr><td><code>${esc(r.ip)}</code> <small>${esc(cname(r.cc))}</small></td><td>${r.dir === "out" ? '<b class="bad">나감</b>' : "들어옴"}</td><td>${n(r.block)}</td><td class="${r.alert ? "bad" : ""}">${n(r.alert)}</td><td class="small">${esc(r.ports.slice(0, 6).join(", "))}</td><td class="small wrap">${esc(r.sig || "")}</td></tr>`), "차단·탐지 기록 없음")}` : '<p class="muted small">에이전트의 컴퓨터 이름과 같은 VM 을 vCenter 에서 찾지 못해 방화벽 기록과 연결하지 못했습니다.</p>')}
      <details class="tm-cfg"><summary><b>수신 중인 로그</b> <span class="small muted">${Object.keys(d.channels).length}종 · 마지막 ${ago(d.last)}</span></summary><p class="small">${Object.entries(d.channels).map(([k, v]) => `${esc(k)} ${n(v)}`).join(" · ") || "서버 재시작 뒤 아직 없음"}</p>
        ${d.users.length ? `<p class="small"><b>많이 시도된 계정</b> ${d.users.map(u => esc(u[0])).join(", ")} — 실제로 있는 이름이면 바꾸거나 원격 로그인을 막으세요.</p>` : ""}</details>`;
  }
  // 2.71.0 노출 점검 — 에이전트가 1시간마다 읽어 보낸 설정
  // 고치는 명령이 붙은 점검 목록(Windows·Linux 공용)
  const risks = (R, where) => `<div class="sd-risks">${R.map((x, i) => `<div class="${x.level}"><span class="sd-sev ${x.level === "info" ? "" : x.level}">${{bad: "위험", warn: "주의", info: "참고"}[x.level]}</span><div><b>${esc(x.title)}</b><small>${esc(x.why)}</small>${x.cmd ? `<details data-pcmd="${esc(x.key)}" ${st.pcmd === x.key ? "open" : ""}><summary>고치는 명령</summary><pre class="tm-cli">${esc(x.cmd)}</pre><button class="btn-sm" data-pcopy="${i}">복사</button> <span class="small muted">${where} 직접 실행 · 포털은 실행하지 않음</span></details>` : ""}</div></div>`).join("")}</div>`;
  const user = u => u ? `<button class="tm-ip sd-u" data-wuser="${esc(u)}" title="이 계정의 기록 모두 보기">${esc(u)}</button>` : "-";
  // 2.75.0 모든 서버를 한 표로
  const AG = {ok: '<span class="sd-auto">연결됨</span>', none: '<b class="bad">설정 전</b>', wait: '<b class="warn">설치 대기</b>', dead: '<b class="bad">응답 없음</b>', off: '<b class="bad">방화벽 꺼짐</b>'};
  const autoSel = (v, attr, L) => `<select ${attr} aria-label="자동 차단">${[[0, "끔"], ...L.map(x => [x, `${x}번 실패`]), ...(!v || L.includes(v) ? [] : [[v, `${v}번 실패`]])].map(([k, t]) => `<option value="${k}" ${k === v ? "selected" : ""}>${t}</option>`).join("")}</select>`;
  // 2.79.0 차단 현황판
  function board(b) {
    const can = A.can("settings"), q = (st.bq || "").toLowerCase(), L = b.log.filter(x => !q || [x.ip, x.host, x.by, x.note].some(v => String(v || "").toLowerCase().includes(q)));
    return `${card("서버 차단 현황", `${can ? `<p class="sd-acts small"><label><input type="checkbox" data-bshare ${b.share ? "checked" : ""}> <b>모든 서버에 함께 차단</b></label> <span class="muted">한 서버에서 막거나 풀면 연결된 모든 서버에 같이 적용(자동 차단 포함). 그 서버에 로그인한 적 있는 주소는 그 서버에서만 뺌</span></p>` : b.share ? '<p class="small muted">모든 서버에 함께 차단 켜짐</p>' : ""}
      ${table(["서버", "차단 프로그램", "막은 주소", "막았는데도 들어오는 주소", "자동 차단"], b.hosts.map(h => `<tr><td><button class="tm-ip" data-wh="${esc(h.host)}"><b>${esc(h.host)}</b></button><small class="tm-pt">${h.os === "linux" ? "Linux" : "Windows"}</small></td><td>${AG[h.agent]}${h.last ? `<small class="tm-pt">${ago(h.last)}</small>` : ""}${h.old ? '<small class="tm-pt bad">업데이트 필요(대역 차단 안 됨)</small>' : ""}</td><td>${h.agent === "ok" ? n(h.on) : 0}${h.n > h.on ? `<small class="tm-pt">목록 ${n(h.n)}개</small>` : ""}${h.nets ? `<small class="tm-pt">대역 ${n(h.nets)}개 포함</small>` : ""}</td><td>${h.leak ? `<b class="bad">${n(h.leak)}</b>` : "0"}</td><td>${h.auto ? `${h.auto}번 실패${h.cc.length ? `<small class="tm-pt">${h.cc.map(c => esc(cname(c))).join("·")} 밖은 1번</small>` : ""}${h.net ? '<small class="tm-pt">대역 자동</small>' : ""}` : "꺼짐"}</td></tr>`), "서버 없음")}`)}
      ${card(`차단 이력 <small>최근 ${n(b.log.length)}건</small>`, `<p class="sd-acts"><input type="search" data-bq placeholder="주소·서버·사람으로 찾기" value="${esc(st.bq || "")}" aria-label="주소·서버·사람으로 찾기"></p>${table(["시각", "동작", "주소", "어디", "누가", "내용"], L.map(x => `<tr><td>${tm(x.ts)}</td><td>${x.act === "block" ? "차단" : "해제"}</td><td><code>${esc(x.ip)}</code></td><td>${esc(x.host)}</td><td>${esc(x.by || "-")}</td><td class="small wrap">${esc(x.note || "")}</td></tr>`), "이력 없음")}`)}`;
  }
  function fleet(f) {
    const mk = (v, good, bad, un = '<span class="muted">모름</span>') => v == null ? un : v ? good : `<em class="bad">${bad}</em>`;
    return `${f.bk ? board(f.bk) : ""}${card(`전체 서버 비교 <small>위험한 순서 · 서버를 누르면 상세</small>`, table(["서버", "위험", "먼저 고칠 것", "방화벽", "원격 로그인", "열린 포트", "자동 차단", "업데이트", "관리자", "실패(24시간)", "마지막 로그인"], f.hosts.map(h => `<tr class="${h.crit24 ? "sd-hot" : ""}"><td><button class="tm-ip" data-wh="${esc(h.host)}"><b>${esc(h.host)}</b></button><small class="tm-pt">${h.os === "linux" ? "Linux" : "Windows"} ${esc(h.ip || "")}${h.agent && h.agent !== "ok" ? ' · <b class="bad">로그 끊김</b>' : ""}</small></td>
        <td>${h.crit24 ? `<span class="sd-sev bad">침입 확인 ${n(h.crit24)}</span> ` : ""}${h.bad ? `<span class="sd-sev bad">위험 ${h.bad}</span> ` : ""}${h.warn ? `<span class="sd-sev warn">주의 ${h.warn}</span>` : ""}${!h.crit24 && !h.bad && !h.warn ? h.posture_ts ? "없음" : '<span class="muted">점검 전</span>' : ""}</td><td class="small wrap">${esc(h.top || "-")}</td>
        <td>${mk(h.fw, "켜짐", h.os === "linux" ? "없음" : "꺼짐")}</td><td>${h.auth ? h.auth.ok ? esc(h.auth.text) : `<em class="bad">${esc(h.auth.text)}</em>` : '<span class="muted">모름</span>'}</td><td class="small wrap">${h.ports == null ? "-" : h.ports.length ? h.ports.slice(0, 8).join(", ") + (h.ports.length > 8 ? ` 외 ${h.ports.length - 8}` : "") : "없음"}</td><td>${h.block == null ? "-" : h.block ? "동작 중" : "없음"}</td>
        <td class="small">${h.patch ? h.patch_ok ? esc(h.patch) : `<em class="bad">${esc(h.patch)}</em>` : "-"}</td><td>${h.admins == null ? "-" : n(h.admins)}</td><td>${n(h.fail24)}</td><td class="small">${h.last_login ? ago(h.last_login) : "-"}</td></tr>`), "서버 없음") + '<p class="small muted">열린 포트는 Windows 는 인터넷에서 닿는 포트, Linux 는 서버가 듣고 있는 포트입니다. 앞단 장비의 차단은 반영하지 않습니다.</p>')}
      ${card(`여러 서버를 노리는 주소 <small>최근 7일 · 2대 이상</small>`, table(["주소", "서버", "실패", "마지막", "결과"], f.many.map(m => `<tr class="${m.ext ? m.ok ? "sd-hot" : "" : "sd-hot"}"><td>${addr({...m, cc: m.ext ? m.cc : "LAN"})}${m.name ? `<small class="tm-pt">${esc(m.name)}</small>` : ""}</td><td class="small wrap"><b>${m.hosts}대</b> ${esc(m.list.join(", "))}</td><td>${n(m.n)}</td><td class="small">${tm(m.last)}</td><td>${m.ok ? '<b class="bad">로그인 성공 있음</b>' : !m.ext ? '<b class="bad">내부 장비 확인</b>' : A.can("settings") ? `${m.srv ? `<b class="sd-auto">서버 ${n(m.srv)}대 차단 목록에 있음</b> ` : ""}${m.srv >= m.hosts ? "" : `<button class="btn-sm" data-ball="${esc(m.ip)}">모든 서버에서 차단</button>`}${m.blocked ? '<small class="tm-pt">FortiGate 목록에 있음</small>' : ""}` : "실패만"}</td></tr>`), "없음") + '<p class="small muted">내부 주소가 여러 서버에서 실패하면 이미 뚫린 장비가 옮겨 다니는 것일 수 있습니다. 모든 서버에서 차단은 차단 프로그램이 연결된 서버에 적용됩니다.</p>')}`;
  }
  // 계정 하나가 모든 서버에서
  async function account(u) {
    let r; try { r = await A.api("GET", `/api/security/servers/account?user=${encodeURIComponent(u)}`); } catch (e) { return A.fail("계정", e); }
    A.modal({title: `계정 ${r.user}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">최근 35일 · 로그인한 서버 <b>${r.hosts.filter(h => h.ok).length}대</b> · 이 이름으로 시도하고 실패한 주소 <b>${n(r.ips)}곳</b></p>
      ${table(["서버", "로그인", "들어온 주소", "권한", "비밀번호", "이 이름을 노린 주소"], r.hosts.map(h => `<tr><td><b>${esc(h.host)}</b><small class="tm-pt">${h.os === "linux" ? "Linux" : h.os ? "Windows" : ""}</small></td><td>${h.ok ? `${n(h.ok)}번<small class="tm-pt">마지막 ${tm(h.last)}</small>` : "없음"}</td><td class="small wrap">${h.from.map(f => `<div>${esc(f.ip || "콘솔")} ${esc(f.cc === "LAN" ? "내부" : cname(f.cc))} · ${n(f.n)}번${f.mine ? " · 내 접속" : ""}</div>`).join("") || "-"}</td><td class="small">${h.exists === false ? "이 서버에 없는 계정" : h.admin ? "관리자" : h.exists ? "일반" : "모름"}${h.keys ? `<small class="tm-pt">SSH 키 ${h.keys}개</small>` : ""}</td><td class="small">${h.pwage == null ? "-" : `${n(h.pwage)}일 전에 바꿈`}</td><td>${n(h.fail_ips)}</td></tr>`), "이 기간 기록 없음")}<p class="small muted">이름이 같은 계정을 모은 것이며, 서버마다 다른 사람일 수 있습니다. 권한과 비밀번호 나이는 노출 점검을 받은 서버만 나옵니다.</p>`});
  }
  async function changes() {
    let r; try { r = await A.api("GET", `/api/security/servers/changes?host=${encodeURIComponent(st.host)}`); } catch (e) { return A.fail("설정 변경 이력", e); }
    A.modal({title: `설정 변경 이력 — ${st.host}`, ok: "", cancel: "닫기", wide: true, html: `${table(["알아챈 때", "항목", "이전", "이후", ""], r.items.map(c => `<tr><td>${tm(c.ts)}</td><td><b>${esc(c.what)}</b></td><td class="small wrap">${esc(c.old || "-")}</td><td class="small wrap">${esc(c.new || "-")}</td><td>${c.sev === "bad" ? '<span class="sd-sev bad">확인</span>' : c.sev === "good" ? '<span class="sd-sev">좋아짐</span>' : ""}</td></tr>`), "기록된 변경 없음")}<p class="small muted">1시간마다 하는 노출 점검끼리 비교한 것이라 실제 바뀐 때는 최대 1시간 앞입니다. 최근 90일 · 2.75.0 설치 뒤부터 쌓입니다.</p>`});
  }
  async function triage() {
    let r; try { r = await A.api("GET", `/api/security/servers/triage?host=${encodeURIComponent(st.host)}`); } catch (e) { return A.fail("침입 확인 명령", e); }
    A.modal({title: `침입 확인 — ${st.host}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">${r.os === "linux" ? "서버의 터미널" : "서버의 <b>관리자 PowerShell</b>"}에 붙여 넣으세요. <b>읽기만 하며</b> 결과를 그 서버의 파일 하나에 저장합니다. 항목마다 진행이 보이며 보통 몇 분 안에 끝납니다. 포털은 실행하지 않고 결과도 받지 않습니다.</p>
      <pre class="tm-cli sd-tri">${esc(r.cmd)}</pre><h5>결과에서 볼 것</h5><ol class="small">${r.read.map(x => `<li>${esc(x)}</li>`).join("")}</ol><p class="tm-geo-warn">하나라도 해당하면 먼저 네트워크를 끊고(vCenter 에서 네트워크 연결 해제) 스냅샷을 남기세요. 지우거나 재부팅하면 흔적이 사라집니다.</p>`});
  }
  async function report(fmt) {
    try {
      const x = await fetch(`/api/security/servers/report?host=${encodeURIComponent(st.host)}&hours=${st.hours}&fmt=${fmt}`, {headers: {"x-requested-with": "aiops"}}); if (!x.ok) throw new Error(`HTTP ${x.status}`);
      A.download(`server-security-${st.host.replace(/[^\w.-]/g, "_")}-${st.hours / 24}d.${fmt}`, await x.blob());
    } catch (e) { A.fail("보고서", e); }
  }
  const dur = s => s < 60 ? "1분 미만" : s < 3600 ? `${Math.round(s / 60)}분` : s < 86400 ? `${Math.floor(s / 3600)}시간 ${Math.round(s % 3600 / 60)}분` : `${Math.floor(s / 86400)}일 ${Math.round(s % 86400 / 3600)}시간`;
  // 2.74.0 접속 한 건 = 한 줄. 누르면 그동안 이 서버에서 바뀐 것
  // 2.78.0 내부 주소가 그때 누구의 VPN 주소였는지
  const vpnTag = (d, x) => { const v = d.vpn && d.vpn[`${x.ip}|${Math.floor(x.ts)}`]; return v ? `<small class="tm-pt">VPN <button class="btn-link" data-vu="${esc(v.user)}">${esc(v.user)}</button> · ${esc(v.from)}${v.cc || v.own ? ` (${esc([cname(v.cc), v.own].filter(Boolean).join(" "))})` : ""}</small>` : ""; };
  function sessions(d) {
    const L = d.sessions;
    return `<div class="tm-scroll"><table class="tm-t sd-ses"><thead><tr><th>들어온 때</th><th>계정</th><th>주소</th><th>방식</th><th>머문 시간</th><th>그동안 바뀐 것</th><th></th></tr></thead><tbody>${L.map(x => {
      const k = `${x.ts}|${x.user}|${x.ip}`, on = st.ses === k, worst = x.changes.some(c => ["critical", "error"].includes(c.sev));
      return `<tr class="${x.sev === "critical" && !x.mine ? "sd-hot" : ""}"><td>${tm(x.ts)}</td><td>${user(x.user)}</td><td>${x.ip ? addr(x) : '<span class="muted">콘솔·로컬</span>'}${x.mine ? '<small class="tm-pt">내 접속</small>' : ""}${vpnTag(d, x)}</td><td class="small wrap">${esc(x.msg)}${d.fwb && x.ext && !x.mine && A.can("settings") ? `<div>${blocked(d, x.ip) || `<button class="btn-sm danger" data-wban="${esc(x.ip)}">차단</button>`}</div>` : ""}</td><td class="small">${x.end ? `${dur(x.end - x.ts)}<small class="tm-pt">${tm(x.end)} ${esc(x.end_msg)}</small>` : x.open ? `<b class="warn">접속 중</b><small class="tm-pt">${dur(Date.now() / 1000 - x.ts)}째</small>` : '<span class="muted">끝난 기록 없음</span>'}</td>
        <td>${x.nchg ? `<button class="btn-sm" data-wses="${esc(k)}" aria-expanded="${on}"><span class="${worst ? "bad" : ""}">${n(x.nchg)}건</span> ${on ? "접기" : "보기"}</button>` : x.end || x.open ? "없음" : "-"}</td><td>${sev(x.mine && x.sev !== "info" ? "info" : x.sev)}</td></tr>${on ? `<tr class="sd-sub"><td colspan="7"><ul>${x.changes.map(c => `<li><span>${tm(c.ts)}</span>${sev(c.sev)}<span class="wrap">${esc(c.msg)}${c.user ? ` <small class="muted">작업자 ${esc(c.user)}</small>` : ""}</span></li>`).join("")}</ul>${x.nchg > x.changes.length ? `<small class="muted">외 ${n(x.nchg - x.changes.length)}건</small>` : ""}<small class="muted">같은 시간에 일어난 일입니다. 이 사람이 했다는 뜻은 아닙니다.</small></td></tr>` : ""}`; }).join("") || '<tr><td colspan="7" class="muted">이 기간 로그인 기록 없음</td></tr>'}</tbody></table></div>`;
  }
  function lxPosture(d) {
    const p = d.posture, s = p.ssh, yn = (v, bad) => v === undefined || v === "" ? "확인 못 함" : v === bad ? `<em class="bad">${v === "yes" ? "허용" : esc(v)}</em>` : v === "no" ? "막음" : v === "yes" ? "허용" : v === "without-password" || v === "prohibit-password" ? "키로만" : esc(v), old = Date.now() / 1000 - d.posture_ts > 6 * 3600, R = d.risks, bad = R.filter(r => r.level === "bad").length;
    const kb = {}; p.keys.forEach(k => { (kb[k.user] = kb[k.user] || []).push(k.fp); });
    return card(`노출 점검 ${R.length ? `<small class="${bad ? "bad" : ""}">${bad ? `위험 ${bad} · ` : ""}확인할 것 ${R.length}</small>` : ""}`, `${R.length ? risks(R, "서버의 터미널에서") : '<p class="muted">읽은 설정에서 문제를 찾지 못했습니다.</p>'}
      <div class="sd-kv"><span>SSH<b>${p.sshon ? `포트 ${esc(s.port || "확인 못 함")}` : "꺼짐"}</b></span><span>비밀번호 로그인<b>${s.passwordauthentication === "no" && s.kbdinteractiveauthentication === "yes" ? '<em class="bad">대화형으로 허용</em>' : yn(s.passwordauthentication, "yes")}</b></span><span>root 로그인<b>${yn(s.permitrootlogin, "yes")}</b></span>${s.allow ? `<span>허용 계정·그룹<b>${esc(s.allow.trim())}</b></span>` : ""}
        <span>서버 방화벽<b>${p.fw === "none" ? '<em class="bad">없음</em>' : p.fw ? `${esc(p.fw)} 켜짐` : "확인 못 함"}</b></span><span>SSH 자동 차단<b>${p.f2b === "on" ? `동작 중${p.f2bn != null ? ` · 지금 ${n(p.f2bn)}개 막음` : ""}` : p.f2b === "off" ? "멈춤" : "없음"}</b></span><span>보안 업데이트<b>${p.sec == null ? "확인 못 함" : p.sec ? `<em class="bad">${n(p.sec)}개 남음</em>` : "모두 설치됨"}</b></span><span>켜진 지<b>${p.up == null ? "-" : `${n(p.up)}일`}</b></span>
        <span>관리자<b>${esc(p.admins.join(", ") || "root 뿐")}</b></span><span>비밀번호 없이 sudo<b>${esc(p.nopasswd.join(", ") || "없음")}</b></span></div>
      <details class="tm-items" data-pdet="ports" ${st.pdet === "ports" ? "open" : ""}><summary>열려 있는 포트 ${p.open.length}개</summary>${table(["포트", "프로그램", "듣는 주소", ""], p.open.map(x => `<tr><td><code>${x.port}</code></td><td>${esc(x.app || "-")}</td><td><code>${esc(x.addr)}</code></td><td>${x.risky ? `<span class="sd-sev warn">${esc(x.risky)}</span>` : ""}</td></tr>`), p.err.includes("listen") ? "확인 못 함" : "없음")}<p class="small muted">서버 자신만 쓰는 포트(127.0.0.1)는 뺐습니다. 방화벽이 막는지는 반영하지 않습니다.</p></details>
      <details class="tm-items" data-pdet="keys" ${st.pdet === "keys" ? "open" : ""}><summary>로그인할 수 있는 SSH 키 ${p.keys.length}개 · 비밀번호가 있는 계정 ${p.users.length}개</summary>${table(["계정", "비밀번호", "SSH 키 지문"], [...new Set([...p.users.map(u => u.name), ...Object.keys(kb)])].map(u => { const x = p.users.find(y => y.name === u); return `<tr><td><b>${esc(u)}</b>${x && x.admin ? ' <small class="tm-pt">관리자</small>' : ""}</td><td class="small">${x ? x.pwage == null ? "있음" : `${n(x.pwage)}일 전에 바꿈` : "없음"}</td><td class="small wrap">${(kb[u] || []).map(f => `<code>${esc(f)}</code>`).join(" ") || "-"}</td></tr>`; }), "없음")}<p class="small muted">모르는 키가 있으면 침입자가 남긴 뒷문일 수 있습니다. 지문은 <code>ssh-keygen -lf ~/.ssh/authorized_keys</code> 의 앞 16자입니다. 새 키가 생기면 경보합니다.</p></details>
      <details class="tm-items" data-pdet="cron" ${st.pdet === "cron" ? "open" : ""}><summary>예약 작업 ${p.cron.length}개</summary><p class="small">${p.cron.map(c => `<code>${esc(c)}</code>`).join(" ") || "없음"}</p></details>
      <p class="small ${old ? "bad" : "muted"}">${esc(p.os)} · 커널 ${esc(p.kernel)} · ${ago(d.posture_ts)} 확인${old ? " — 점검이 멈춘 것 같습니다" : " · 1시간마다 · 읽기만"}</p>`);
  }
  function sshRisks(d) {
    if (d.posture) return lxPosture(d);
    return card("SSH 점검", `${d.risks.length ? risks(d.risks, "서버의 터미널에서") : '<p class="muted">최근 7일의 SSH 기록에서 문제를 찾지 못했습니다.</p>'}<p class="small muted">최근 7일의 로그인 기록으로만 판단했습니다. 설치 명령을 한 번 더 실행하면 SSH 설정·열린 포트·방화벽·계정·키를 1시간마다 읽어 더 정확히 판정합니다. <button class="btn-sm solid" data-inst="${esc(d.host)}" data-os="linux">설치 명령 만들기</button></p>`);
  }
  function posture(d) {
    const p = d.posture;
    if (!p) return card("노출 점검", `<p class="small">방화벽·원격 데스크톱·계정·백신 상태를 아직 받지 못했습니다. 설치 명령을 한 번 더 실행하면 1시간마다 읽기만 해서 보냅니다. <button class="btn-sm solid" data-inst="${esc(d.host)}">설치 명령 만들기</button></p>`);
    const R = d.risks, bad = R.filter(r => r.level === "bad").length, pub = p.nics.filter(x => x.pub), old = Date.now() / 1000 - d.posture_ts > 6 * 3600, r = p.rdp;
    const ports = pub.length ? (p.err.reach || p.err.listen ? '<span class="muted">확인 못 함</span>' : p.reach.length ? p.reach.map(x => `<code title="${esc(x.app)}">${x.port}</code>`).join(" ") : "없음") : "공인 IP 없음";
    return card(`노출 점검 ${R.length ? `<small class="${bad ? "bad" : ""}">${bad ? `위험 ${bad} · ` : ""}확인할 것 ${R.length}</small>` : ""}`, `
      ${R.length ? risks(R, "서버의 관리자 PowerShell 에서") : '<p class="muted">읽은 설정에서 문제를 찾지 못했습니다.</p>'}
      <div class="sd-kv"><span>방화벽<b>${Object.entries(p.fw).map(([k, v]) => `${esc(k)} ${v ? "켜짐" : '<em class="bad">꺼짐</em>'}`).join(" · ") || "확인 못 함"}</b></span><span>원격 데스크톱<b>${r ? r.on ? `포트 ${r.port} · NLA ${r.nla ? "켜짐" : '<em class="bad">꺼짐</em>'}` : "꺼짐" : "확인 못 함"}</b></span><span>인터넷에서 닿는 포트<b>${ports}</b></span><span>자동 차단<b>${{on: "동작 중", trial: "시험 중", off: "멈춤", none: "없음"}[p.autoblock] || "없음"}</b></span><span>백신<b>${p.av ? p.av.rt ? "실시간 보호 켜짐" : '<em class="bad">실시간 보호 꺼짐</em>' : "확인 못 함"}</b></span><span>마지막 업데이트<b>${esc(p.patch || "확인 못 함")}</b></span><span>관리자<b>${esc(p.admins.map(x => x.split("\\").pop()).join(", ") || "확인 못 함")}</b></span><span>켜진 계정<b>${esc(p.users.map(u => u.name).join(", ") || "확인 못 함")}</b></span></div>
      <p class="small ${old ? "bad" : "muted"}">${esc(p.os.name || "")} · ${ago(d.posture_ts)} 확인${old ? " — 점검이 멈춘 것 같습니다. 예약 작업 'AIOps Posture' 를 확인하세요" : " · 1시간마다"} · 닿는 포트는 이 서버의 방화벽 규칙으로 계산한 값이며 앞단 장비의 차단은 반영하지 않습니다</p>`);
  }
  // 2.76.0 이 서버의 방화벽에서 차단 — 서버가 목록을 가져가 스스로 적용
  const ST = {on: '<b class="sd-auto">차단됨</b>', wait: '<b class="warn">적용 중</b>', hold: '<b class="warn">접속 중이라 미룸</b>', off: '<b class="bad">방화벽이 꺼져 안 막힘</b>', old: '<b class="bad">서버 프로그램 업데이트 필요</b>'};
  // 2.79.0 대역(/24)
  const net = ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.replace(/\d+$/, "0/24") : "";
  const nets = (L, bl) => { const g = {}; L.forEach(a => { const k = net(a.ip); if (k) (g[k] = g[k] || {k, c: new Set(), n: 0, ok: false}).c.add(a.ip), g[k].n += a.n, g[k].ok = g[k].ok || !!a.ok || !!a.mine; }); return Object.values(g).filter(x => x.c.size >= 3 && !x.ok && !bl(x.k)).sort((a, b) => b.n - a.n).slice(0, 6); };
  const netLine = (G, at) => G.length ? `<div class="sd-nets"><b>이웃 주소로 바꿔 가며 오는 대역</b>${G.map(x => `<div><code>${esc(x.k)}</code> 주소 ${x.c.size}개 · 실패 ${n(x.n)} <button class="btn-sm" ${at}="${esc(x.k)}">대역 차단</button></div>`).join("")}<small class="muted">대역 차단은 256개 주소를 함께 막습니다. 로그인에 성공한 주소가 있는 대역은 나오지 않습니다.</small></div>` : "";
  // 2.78.0 막은 뒤에도 실패가 오는지 — 시간 단위 집계라 막은 다음 시간부터 셈
  const effect = x => x.st !== "on" ? "-" : x.after ? `<b class="bad">막은 뒤에도 실패 ${n(x.after)}회</b><small class="tm-pt">${tm(x.after_last)}</small>` : Date.now() / 1000 - x.added < 7200 ? '<span class="muted">확인 중</span>' : "막은 뒤 시도 없음";
  const stOf = (d, x) => ["none", "wait"].includes(d.fwb.agent) ? '<b class="bad">서버 설정 필요</b>' : d.fwb.agent === "dead" ? '<b class="bad">서버 응답 없음</b>' : ST[x.st];
  function blocked(d, ip) {
    const x = d.fwb && d.fwb.items.find(i => i.ip === ip) || d.fwb && d.fwb.items.find(i => i.ip === net(ip));
    return x && x.ip !== ip ? `${stOf(d, x)}<small class="tm-pt">대역 ${esc(x.ip)}</small>` : x ? `${stOf(d, x)}${A.can("settings") ? ` <button class="btn-sm" data-wunban="${esc(ip)}">해제</button>` : ""}` : "";
  }
  const bulkIps = d => d.attackers.filter(a => a.ext && !a.ok && !a.mine && a.n >= 10 && !d.fwb.items.some(i => i.ip === a.ip || i.ip === net(a.ip))).map(a => a.ip);
  const netBar = d => d.fwb && A.can("settings") ? netLine(nets(d.attackers.filter(a => a.ext), k => d.fwb.items.some(i => i.ip === k)), "data-wban") : "";
  const bulk = d => { const k = d.fwb && A.can("settings") ? bulkIps(d).length : 0; return k ? `<p><button class="btn-sm solid" data-wbanall>10번 이상 실패한 외부 IP ${k}개 모두 차단</button> <span class="small muted">로그인에 성공한 주소는 뺌</span></p>` : ""; };
  // 2.80.0 날짜별 실패(막대)와 그날 막은 주소(아래 숫자)
  function trend(T) {
    if (!T || !T.some(x => x.fail)) return "";
    const mx = Math.max(...T.map(x => x.fail));
    return `<div class="sd-tr" role="img" aria-label="날짜별 로그인 실패와 차단">${T.map((x, i) => { const b = x.auto + x.man; return `<i title="${x.day} · 실패 ${n(x.fail)} · 차단 ${n(b)}"><span><b style="height:${x.fail ? Math.max(3, x.fail / mx * 100) : 0}%"></b></span><em>${b ? n(b) : ""}</em><small>${i % 5 === 4 ? x.day.slice(5).replace("-", "/") : ""}</small></i>`; }).join("")}</div><p class="small muted"><i class="sd-lg bb"></i>외부·내부 로그인 실패(하루 최대 ${n(mx)}) · <b class="sd-auto">초록 숫자</b> 그날 막은 주소</p>`;
  }
  async function preview() {
    const host = st.host; let r; try { r = await A.api("GET", `/api/security/windows/block/preview?host=${encodeURIComponent(host)}`); } catch (e) { return A.fail("미리보기", e); }
    if (!r.total) return A.modal({title: "자동 차단 미리보기", ok: "", cancel: "닫기", html: '<p class="modal-text">지난 30일에 외부에서 온 로그인 실패가 없어 비교할 것이 없습니다.</p>'});
    const ms = {}; r.rows.forEach(x => x.self.forEach(s => { ms[s.ip] = s; })); const M = Object.values(ms);
    const row = x => `<tr class="${x.now ? "sd-now" : ""}"><td><b>${x.n}번 실패</b>${x.cc.length ? '<small class="tm-pt">한국 밖은 1번</small>' : ""}</td><td>${n(x.hit)}</td><td>${n(x.saved)} <small class="muted">${Math.round(x.saved / r.total * 100)}%</small></td><td>${x.nself ? `<b class="bad">${n(x.nself)}곳</b>` : "없음"}</td><td>${x.now ? "지금 설정" : `<button class="btn-sm" data-pset="${x.n}|${x.cc.join(",")}">이걸로 켜기</button>`}</td></tr>`;
    return A.modal({title: `자동 차단 미리보기 — ${r.host}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">${tm(r.from)}부터의 기록에 대 보았습니다. 외부 주소 ${n(r.ips)}곳에서 로그인 실패 ${n(r.total)}회. 이 화면을 여는 것만으로는 아무것도 막지 않습니다.</p>
      ${table(["기준", "막혔을 주소", "줄었을 실패", "본인이 막혔을 수 있는 주소", ""], r.rows.filter(x => r.geo || !x.cc.length).map(row), "")}
      ${M.length ? `<div class="sd-nets"><b>막힌 뒤 로그인에 성공한 주소 — 본인이라면 그때 못 들어왔을 것입니다</b>${M.slice(0, 20).map(s => `<div><code>${esc(s.ip)}</code> ${esc([cname(s.cc), s.own].filter(Boolean).join(" "))} · ${esc(s.user)} · 기준을 넘은 때 ${tm(s.at)} · 로그인 ${tm(s.ts)}</div>`).join("")}<small class="muted">본인 주소면 기준을 더 느슨하게 고르세요. 본인이 아니면 침입일 수 있으니 바로 확인하세요.</small></div>` : '<p class="small">어느 기준에서도 나중에 로그인에 성공한 주소가 막히지 않았습니다.</p>'}
      <p class="small muted">시간 단위 기록으로 계산해 실제와 조금 다를 수 있습니다. 회사 VPN 이나 해외에서 접속한다면 '한국 밖은 1번'은 피하세요.</p>`,
      onOpen: m => m.addEventListener("click", async e => { const b = e.target.closest("[data-pset]"); if (!b) return; const [k, c] = b.dataset.pset.split("|"); m.querySelector("[data-x]").click(); await setAuto(+k, c ? c.split(",") : [], !!(st.fwb && st.fwb.net), host); })});
  }
  async function setAuto(k, cc, net, host = st.host) {
    try { const r = await A.api("POST", "/api/security/windows/block/auto", {host, n: k, cc, net}); if (!k) A.ok("자동 차단 끔", "이미 막은 주소는 그대로 둡니다"); else if (r.agent === "none") await banSetup(); else A.ok("자동 차단 켬", `24시간에 ${k}번 실패한 외부 주소를 막습니다${cc.length ? " · 허용한 나라 밖은 1번" : ""}`); } catch (x) { A.fail("자동 차단", x); }
    loadWin();
  }
  function banCard(d) {
    const f = st.fwb = d.fwb; if (!f) return "";
    const msg = {none: "이 서버는 아직 포털의 차단을 받지 않습니다. 서버에서 명령을 한 번 실행하면 그다음부터 버튼만으로 막힙니다.", wait: "설치 명령을 만들었지만 서버가 아직 연결하지 않았습니다.",
      dead: `서버의 차단 프로그램이 ${f.last ? ago(f.last) : ""}부터 응답하지 않습니다. 이미 넣은 차단은 유지되지만 새 차단·해제는 적용되지 않습니다.`, off: `<b>Windows 방화벽이 꺼져 있어(${esc(f.off)}) 차단이 듣지 않습니다.</b> 노출 점검의 '고치는 명령'으로 켜세요.`, ok: `연결됨 · ${ago(f.last)} 확인 · 차단은 해제할 때까지 유지`}[f.agent];
    const bad = f.items.filter(x => x.st === "on" && x.after), lx = d.os === "linux";
    const auto = A.can("settings") ? `<p class="sd-acts small"><label>자동 차단 ${autoSel(f.auto, "data-wauto", [3, 5, 10, 30])}</label> <button class="btn-sm" data-wprev>켜기 전 미리보기</button> <span class="muted">24시간에 이만큼 틀린 외부 주소를 차단 — 처음 30일, 다시 오면 90일, 세 번째부터 계속 · 최근 30일에 로그인에 성공한 주소와 '내 접속'은 빼고</span></p>${f.auto ? `<p class="sd-acts small"><label><input type="checkbox" data-wkr ${f.cc.length ? "checked" : ""}> <b>${f.cc.length ? f.cc.map(c => esc(cname(c))).join("·") : "한국"} 밖에서는 한 번만 틀려도 차단</b></label> <label><input type="checkbox" data-wnet ${f.net ? "checked" : ""}> <b>이웃 주소 3개가 막히면 대역째 차단</b> <span class="muted">(해외만)</span></label></p>` : ""}` : f.auto ? `<p class="small muted">자동 차단 켜짐 — ${f.auto}번 실패${f.cc.length ? ` · ${f.cc.map(c => esc(cname(c))).join("·")} 밖은 1번` : ""}</p>` : "";
    return card(`이 서버에서 차단한 주소 <small>${n(f.items.length)}</small>`, `<p class="small ${f.agent === "ok" ? "muted" : "bad"}">${msg}${f.agent !== "ok" && f.agent !== "off" && A.can("settings") ? ' <button class="btn-sm solid" data-wbanset>서버 설정 명령</button>' : ""}${A.can("settings") ? ' <button class="btn-sm" data-wfeed>FortiGate 연결</button>' : ""}</p>${auto}${trend(f.trend)}${bad.length ? `<p class="tm-geo-warn"><b>차단했는데도 로그인 실패가 들어오는 주소 ${n(bad.length)}개</b> — ${bad.slice(0, 3).map(x => esc(x.ip)).join(", ")}. ${lx ? "서버에서 <code>sudo nft list table inet aiops_block</code> 로 규칙을 확인하세요." : "방화벽 규칙과 서비스가 켜져 있는지 확인하세요."}</p>` : ""}
      ${A.can("settings") ? '<p class="sd-acts small"><input data-wman placeholder="1.2.3.4 또는 1.2.3.0/24" aria-label="차단할 주소"> <button class="btn-sm" data-wmanb>차단</button></p>' : ""}${f.items.some(x => x.st === "old") ? '<p class="tm-geo-warn">이 서버의 차단 프로그램이 이전 버전이라 <b>대역 차단이 적용되지 않습니다.</b> 설정 명령을 다시 실행하면 업데이트됩니다. <button class="btn-sm solid" data-wbanset>서버 설정 명령</button></p>' : ""}
      ${table(["주소", "상태", "효과", "풀리는 때", "차단한 사람", ""], f.items.map(x => `<tr><td>${x.ip.includes("/") ? `<code>${esc(x.ip)}</code>` : `<button class="tm-ip" data-wip="${esc(x.ip)}">${esc(x.ip)}</button>`}</td><td>${stOf(d, x)}</td><td class="small">${effect(x)}</td><td class="small">${x.expires > 9e9 ? "계속" : tm(x.expires)}</td><td class="small">${esc(x.by || "-")}${x.note ? `<small class="tm-pt">${esc(x.note)}</small>` : ""}<small class="tm-pt">${tm(x.added)}</small></td><td>${A.can("settings") ? `<button class="btn-sm" data-wunban="${esc(x.ip)}">해제</button>` : ""}</td></tr>`), "차단한 주소 없음")}`);
  }
  // 2.77.0 묻지 않고 바로, 기한 없이. 본인일 수 있는 주소만 한 번 확인
  async function ban(ips) {
    const host = st.host; let r;
    try {
      r = await A.api("POST", "/api/security/windows/block", {host, ips});
      const c = Object.entries(r.confirm);
      if (c.length) {
        const y = await A.modal({title: "본인 주소가 아닌지 확인하세요", ok: "그래도 차단", danger: true, html: `<p class="tm-geo-warn"><b>본인이 쓰는 주소를 막으면 원격 접속이 끊기고 다시 들어올 수 없습니다.</b> 그때는 이 화면에서 해제하거나 vCenter 콘솔로 들어가 푸세요.</p>${table(["주소", "이유"], c.map(([ip, why]) => `<tr><td><code>${esc(ip)}</code></td><td>${esc(why)}</td></tr>`), "")}<p class="small">침입자라면 차단한 뒤 비밀번호도 바꾸세요. 이미 열린 세션은 서버에서 직접 끊어야 할 수 있습니다.</p>`});
        if (y) { const r2 = await A.api("POST", "/api/security/windows/block", {host, ips: c.map(x => x[0]), force: true}); r = {...r2, added: [...r.added, ...r2.added], skipped: {...r.skipped, ...r2.skipped}}; }
      }
      const sk = Object.entries(r.skipped); if (sk.length) A.fail(`${sk.length}개는 막지 않음`, new Error(`${sk[0][0]}: ${sk[0][1]}`));
      if (!r.added.length) return loadWin();
      let fg = "";
      try { const f = await A.api("GET", "/api/security/feed"); if (f.config.enabled) { const g = await A.api("POST", "/api/security/threats/block", {ips: r.added, days: 0, note: `서버 로그인 공격 — ${host}`}); if (g.added.length) fg = " · FortiGate 목록에도 넣음"; } } catch (x) { A.fail("FortiGate 목록에는 넣지 못함", x); }
      await loadWin();
      const k = `${r.added.length}개 차단${r.shared ? ` · 다른 서버 ${r.shared}대에도` : ""}`;
      if (r.agent === "none") await banSetup();
      else if (r.agent === "ok") A.ok(k, `몇 초 안에 막히며, 해제할 때까지 계속 막습니다${fg}`);
      else A.fail("아직 막히지 않음", new Error(r.agent === "off" ? "서버의 Windows 방화벽이 꺼져 있습니다" : r.agent === "dead" ? "서버의 차단 프로그램이 응답하지 않습니다. 다시 연결되면 적용됩니다" : "서버에서 설정 명령을 실행해야 막힙니다. 아래 '이 서버에서 차단한 주소'를 보세요"));
    } catch (x) { A.fail("차단 실패", x); loadWin(); }
  }
  async function banSetup() {
    let r; try { r = await A.api("POST", "/api/agents/winblock", {host: st.host}); } catch (e) { return A.fail("서버 설정 명령", e); }
    if (r.os === "linux") {
      const s = "sudo /usr/local/lib/aiops-ipblock/ip-block.sh";
      return A.modal({title: `차단 받기 설정 — ${st.host}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text"><b>${esc(st.host)}</b> 의 셸에 한 번만 붙여 넣으세요(sudo 권한 필요). 그다음부터는 이 화면의 차단·해제 버튼이 몇 초 안에 그 서버에 적용됩니다. 이미 누른 차단은 설치하자마자 적용됩니다.</p>
      <pre class="tm-cli">${esc(r.install)}</pre>
      <p class="small">· 서버가 포털에 연결해 자기 차단 목록을 받아 갑니다. 포털이 서버에 접속하거나 명령을 실행하지 않으며, 받을 수 있는 것은 차단할 IP 뿐입니다.<br>· 전용 nftables 테이블(없으면 iptables 체인)만 쓰고 ufw·firewalld 등 기존 규칙과 SSH 설정은 바꾸지 않습니다.<br>· 내부 대역은 막지 않으므로 잘못 막아도 내부망과 콘솔로는 들어올 수 있습니다.<br>· 명령에는 이 서버 전용 비밀 값이 있어 지금만 보입니다. 다시 만들면 이전 것은 못 씁니다.</p>
      <h5>관리</h5><pre class="tm-cli">${esc(`${s} --status     # 상태\n${s} --clear      # 급할 때: 차단을 모두 풀고 멈춤\n${s} --uninstall  # 제거(규칙 포함)`)}</pre>`}).then(() => loadWin());
    }
    const c = "powershell -ExecutionPolicy Bypass -File C:\\ProgramData\\aiops-ipblock\\ip-block.ps1";
    return A.modal({title: `차단 받기 설정 — ${st.host}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text"><b>${esc(st.host)}</b> 의 <b>관리자 PowerShell</b> 에 한 번만 붙여 넣으세요. 그다음부터는 이 화면의 차단·해제 버튼이 몇 초 안에 그 서버의 Windows 방화벽에 적용됩니다. 이미 누른 차단은 설치하자마자 적용됩니다.</p>
      <pre class="tm-cli">${esc(r.install)}</pre>
      <p class="small">· 서버가 포털에 연결해 자기 차단 목록을 받아 갑니다. 포털이 서버에 접속하거나 명령을 실행하지 않으며, 받을 수 있는 것은 차단할 IP 뿐입니다.<br>· 내부 대역은 막지 않으므로 잘못 막아도 내부망과 vCenter 콘솔로는 들어올 수 있습니다.<br>· 명령에는 이 서버 전용 비밀 값이 있어 지금만 보입니다. 다시 만들면 이전 것은 못 씁니다.</p>
      <h5>관리</h5><pre class="tm-cli">${esc(`${c} -Status     # 상태\n${c} -Clear      # 급할 때: 차단을 모두 풀고 멈춤\n${c} -Uninstall  # 제거(규칙 포함)`)}</pre>`}).then(() => loadWin());
  }
  async function autoblock() {
    let r; try { r = await A.api("GET", "/api/agents/autoblock"); } catch (e) { return A.fail("자동 차단", e); }
    const c = `powershell -ExecutionPolicy Bypass -File C:\\ProgramData\\aiops-autoblock\\rdp-autoblock.ps1`;
    A.modal({title: "로그인 실패 IP 자동 차단", ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">서버의 관리자 PowerShell 에서 한 번 실행하면 그 서버의 Windows 방화벽이 <b>3번 실패한 IP 를 5초 안팎으로 7일간 차단</b>합니다. 지난 24시간의 공격자도 바로 막습니다. <b>포털은 실행하지 않습니다.</b></p>
      <pre class="tm-cli">${esc(r.install)}</pre>
      <p class="small">· 접속 위치는 제한하지 않습니다. 로그인에 성공하면 그 주소의 실패 횟수가 0 으로 돌아갑니다. 뒤에 <code>-User 계정</code> 을 붙이면 그 계정의 성공만 인정합니다.<br>· 본인 주소도 3번 틀리면 바로 막히지만, 최근 30일 안에 로그인한 적이 있으면 15분 뒤 저절로 풀립니다. 처음 쓰는 주소는 7일입니다. 내부 대역은 막지 않습니다.<br>· 같은 /24 대역에서 3개가 막히면 대역 전체를 막습니다(본인 주소가 있는 대역 제외).<br>· Windows 방화벽이 꺼져 있으면 설치되지 않습니다. 횟수·기간은 뒤에 <code>-Max 5 -Days 30</code> 처럼 붙입니다.</p>
      <p class="tm-geo-warn"><b>설치한 뒤 새 원격 창으로 접속되는지 확인하고 아래 -Keep 을 실행하세요.</b> 10분쯤 안에 실행하지 않으면 차단이 저절로 모두 풀립니다.</p><h5>관리</h5><pre class="tm-cli">${esc(`${c} -Keep                # 접속 확인 뒤 확정\n${c} -Status              # 상태·차단 목록\n${c} -Unblock 203.0.113.5  # 해제\n${c} -Uninstall           # 제거(규칙 포함)`)}</pre>`});
  }
  function fwHelp() {
    A.modal({title: "원격 데스크톱 허용 주소 제한", ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">서버의 관리자 PowerShell 에서 직접 실행하세요. <b>포털은 실행하지 않습니다.</b> 접속이 끊겨도 되돌릴 수 있게 vCenter 콘솔을 먼저 열어 두세요.</p>
      <p><b>1. 확인(읽기만)</b> — 실제 포트, 방화벽 상태, 그 포트를 허용하는 규칙</p><pre class="tm-cli">$port=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').PortNumber; "RDP 포트: $port"
Get-NetFirewallProfile | ft Name,Enabled,DefaultInboundAction
$r=Get-NetFirewallPortFilter | ? { $_.LocalPort -eq "$port" -or $_.LocalPort -eq 'Any' } | Get-NetFirewallRule | ? { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }
$r | % { [pscustomobject]@{Name=$_.DisplayName; Program=($_ | Get-NetFirewallApplicationFilter).Program; Remote=($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','} } | ft -Auto</pre>
      <p><b>2. 제한</b> — 그 포트만 여는 규칙의 허용 주소를 내부 대역으로 바꿉니다. 외부에서는 VPN 으로 들어온 뒤 내부 IP 로 접속합니다.</p><pre class="tm-cli">$port=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').PortNumber
Get-NetFirewallPortFilter | ? LocalPort -eq "$port" | Get-NetFirewallRule | ? { $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' } | Set-NetFirewallRule -RemoteAddress 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16</pre>
      <p class="small">되돌리기: 같은 명령의 마지막을 <code>-RemoteAddress Any</code> 로. 방화벽 프로필이 꺼져 있거나 모든 포트를 여는 규칙이 있으면 이 제한은 듣지 않습니다.</p>`});
  }
  async function install(vm, os) {
    let r; try { r = await A.api("POST", "/api/agents/enroll", {kind: "vm", role: "public", days: 365, public: true}); } catch (e) { return A.fail("설치 명령", e); }
    if (os === "linux") return A.modal({title: `Linux 에이전트 설치${vm ? ` — ${vm}` : ""}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">대상 서버의 터미널에 붙여 넣으세요(sudo 필요). OS 저널을 읽어 보내며 SSH·계정·방화벽 설정은 바꾸지 않습니다. 이미 에이전트가 있는 서버에서 다시 실행하면 1시간마다 하는 노출 점검이 추가됩니다. 점검도 읽기만 합니다.</p>
      <pre class="tm-cli">${esc(r.linux)}</pre><p class="small">· 설치한 뒤에 생긴 로그인부터 보입니다.<br>· 이 서버에서 <code>${esc(r.server)}</code> 로 접속할 수 있어야 합니다.<br>· 토큰은 이 화면에서만 보이며 로그 전송만 할 수 있습니다.</p>`});
    A.modal({title: `Windows 에이전트 설치${vm ? ` — ${vm}` : ""}`, ok: "", cancel: "닫기", wide: true, html: `<p class="modal-text">대상 VM 에서 <b>관리자 PowerShell</b> 을 열고 붙여 넣으세요. 이벤트 로그만 읽어 보내며 Windows 설정은 바꾸지 않습니다. 이미 설치된 서버에 다시 실행하면 새 설정으로 갱신됩니다.</p>
      <pre class="tm-cli">${esc(r.windows)}</pre><p class="small">· 이 VM 에서 <code>${esc(r.server)}</code> 로 접속할 수 있어야 합니다. 공인망에만 있는 VM 이면 내부 경로나 방화벽 허용이 필요합니다.<br>· 토큰은 이 화면에서만 보이며 로그 전송만 할 수 있습니다.${/krvcf|cloudflare/i.test(r.server) ? '<br><b class="bad">· 지금 외부 이름으로 접속해 명령에 외부 주소가 들어갔습니다. 로그 전송은 외부 이름에서 막혀 있으니, 포털을 내부 주소로 열어 다시 만드세요.</b>' : ""}</p>`});
  }

  // ---------------------------------------------------------------- FortiGate 장비 전체
  async function loadDev() {
    const box = $("#sec-dev"); let d;
    try { d = await A.api("GET", `/api/security/fortigate/device?name=${encodeURIComponent(st.dev)}`, undefined, {background: true}); } catch (e) { box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    const S = d.state, up = S.boot ? (Date.now() / 1000 - S.boot) / 86400 : 0, L = {ips: "IPS", antivirus: "안티바이러스", appctrl: "앱 제어", web_filtering: "웹 필터", industrial_db: "산업용 DB", botnet_ip: "봇넷 IP", outbreak_prevention: "신종 악성코드"}, LS = {licensed: "정상", no_license: "없음", expired: "만료"};
    const tops = $$(".tm-scroll", box).map(x => x.scrollTop), temp = d.temps.length ? Math.max(...d.temps.map(t => t.c)) : null, miss = d.items.filter(i => !i.ok), used = d.ifaces.filter(i => i.link || i.ip);
    box.innerHTML = `<div class="sd-dev"><div><h3>${esc(d.model || "FortiGate")} <small>${esc(d.name)}</small></h3><p>FortiOS <b>${esc(d.version)}</b> build ${esc(d.build)} · 일련번호 <code>${esc(d.serial)}</code>${up ? ` · 가동 ${up >= 1 ? `${Math.floor(up)}일` : `${Math.round(up * 24)}시간`}(${tm(S.boot)}부터)` : ""}${d.ha.length > 1 ? ` · 이중화 ${d.ha.length}대` : " · 단독"}</p></div>
        ${d.names.length > 1 ? `<select class="tm-sel" data-devsel>${d.names.map(x => `<option ${x === d.name ? "selected" : ""}>${esc(x)}</option>`).join("")}</select>` : ""}</div>
      <div class="sd-tiles">${tile("CPU", d.cpu != null ? `${Math.round(d.cpu)}%` : "-", d.cpu >= 80 ? "bad" : "", d.cores.length ? `${d.cores.length}코어` : "")}${tile("메모리", d.mem != null ? `${Math.round(d.mem)}%` : "-", d.mem >= 80 ? "bad" : "")}${tile("세션", n(d.session), "", d.setuprate != null ? `초당 신규 ${n(d.setuprate)}` : "")}
        ${tile("온도", temp != null ? `${temp.toFixed(0)}°C` : "-", temp >= 85 ? "bad" : "")}${tile("로그 디스크", d.logdisk.total ? `${Math.round(d.logdisk.used / d.logdisk.total * 100)}%` : "-", "", d.logdisk.total ? bytes(d.logdisk.total) : "없음")}${tile("연결된 장비", n(d.arp != null ? d.arp : d.dhcp.length), "", d.dhcp.length ? `DHCP ${d.dhcp.length}` : "ARP")}${tile("허용 정책", n(d.policies.filter(p => p.action === "accept").length), "", `전체 ${n(d.npolicies)}`)}${tile("VPN", `${n(d.sslvpn || 0)}명`, "", d.ipsec.length ? `IPsec ${d.ipsec.filter(i => i.up).length}/${d.ipsec.length}` : "IPsec 없음")}</div>
      ${card(`확인할 것 ${d.risks.length}`, d.risks.length ? `<div class="sd-risks">${d.risks.map(r => `<div class="${r.level}"><span class="sd-sev ${r.level === "bad" ? "bad" : r.level === "warn" ? "warn" : ""}">${{bad: "위험", warn: "주의", info: "참고"}[r.level]}</span><div><b>${esc(r.title)}</b><small>${esc(r.why)}</small></div></div>`).join("")}</div>` : '<p class="muted">읽은 설정에서 문제를 찾지 못했습니다.</p>')}
      <div class="sd-two">${card(`공인 IP 연결(VIP) ${d.vips.length}`, table(["공인 IP", "내부 서버", "포트", "이름"], d.vips.map(v => `<tr class="${v.off ? "muted" : ""}"><td><code>${esc(v.ext)}</code></td><td>${v.vm ? `<b>${esc(v.vm)}</b> ` : ""}<code>${esc(v.map)}</code></td><td>${v.port ? `${esc(v.proto)} ${esc(v.port)}${v.mport && String(v.mport) !== String(v.port) ? ` → ${esc(v.mport)}` : ""}` : "전체"}</td><td class="small">${esc(v.name)}${v.off ? " (꺼짐)" : ""}</td></tr>`), "VIP 없음"))}
      ${card(`인터페이스 ${used.length}`, table(["이름", "IP", "역할", "관리 허용", "수신", "송신", "상태"], used.map(i => `<tr><td><b>${esc(i.name)}</b>${i.name === d.wan ? ' <span class="tm-src on">WAN</span>' : ""}<small class="tm-pt">${esc([i.alias, i.desc, i.vlan ? `VLAN ${i.vlan}` : ""].filter(Boolean).join(" · "))}</small></td><td><code>${esc(i.ip)}</code></td><td class="small">${esc(i.role || "-")}</td><td class="small wrap">${esc((i.access || []).join(", ") || "-")}</td><td>${bps(i.in)}</td><td>${bps(i.out)}</td><td class="${i.link ? "" : "bad"}">${i.link ? (i.speed ? (i.speed >= 1000 ? i.speed / 1000 + "G" : i.speed + "M") : "연결") : "끊김"}</td></tr>`), "정보 없음"))}</div>
      <div class="sd-two">${card("라이선스·시그니처", table(["항목", "상태", "버전", "갱신", "만료"], Object.entries(d.license).map(([k, v]) => `<tr><td>${esc(L[k] || k)}</td><td class="${v.status === "licensed" ? "" : "bad"}">${esc(LS[v.status] || v.status || "-")}</td><td>${esc(v.version || "-")}</td><td class="small">${v.updated > 1e9 ? tm(v.updated) : "-"}</td><td class="small">${v.expires > 1e9 ? new Date(v.expires * 1000).toLocaleDateString("ko-KR") : "-"}</td></tr>`), "정보 없음"))}
      ${card(`관리자 ${d.admins.length}`, `${table(["계정", "권한", "신뢰 호스트", "2단계 인증"], d.admins.map(a => `<tr><td><b>${esc(a.name)}</b></td><td>${esc(a.profile)}</td><td class="${a.trusted ? "" : "warn"}">${a.trusted ? "제한됨" : "제한 없음"}</td><td class="${a.mfa ? "" : "warn"}">${a.mfa ? "켜짐" : "꺼짐"}</td></tr>`), "정보 없음(관리자 읽기 권한 필요)")}
        <p class="small">설정 백업 ${d.cfgrev.last ? `${tm(d.cfgrev.last)} · ${d.cfgrev.n}개` : "기록 없음"} · 기본 차단 로그 ${{enable: "켜짐", disable: '<b class="bad">꺼짐</b>'}[d.log_setting["fwpolicy-implicit-log"]] || "-"} · syslog ${d.syslog.status === "enable" ? esc(d.syslog.server) : "꺼짐"}${d.firmware.length ? ` · 제공 펌웨어 ${esc(d.firmware.slice(-4).join(", "))}` : ""}</p>`)}</div>
      <div class="sd-two">${card(`정책 ${d.policies.length}`, table(["번호·이름", "경로", "동작", "보안", "전송량", "적중"], d.policies.map(p => `<tr><td><code>${p.id}</code> ${esc(p.name || "")}</td><td class="small">${esc(p.src || "")}${p.dst ? " → " + esc(p.dst) : ""}</td><td>${{accept: "허용", deny: "차단"}[p.action] || esc(p.action || "-")}${p.status === "disable" ? "(꺼짐)" : ""}</td><td class="small">${[p.ips && "IPS", p.av && "AV", p.group].filter(Boolean).map(esc).join("·") || (p.action === "accept" ? '<span class="warn">없음</span>' : "-")}</td><td>${bytes(p.bytes)}</td><td>${n(p.hits)}</td></tr>`), "정보 없음"))}
      ${card(`경로 ${d.routes.length}`, table(["대상", "다음 경로", "인터페이스", "종류"], d.routes.slice(0, 100).map(r => `<tr><td><code>${esc(r.net)}</code></td><td><code>${esc(r.gw || "-")}</code></td><td>${esc(r.iface)}</td><td class="small">${esc(r.type || "")}</td></tr>`), "정보 없음"))}</div>
      ${d.dhcp.length ? card(`DHCP 로 붙은 장비 ${d.dhcp.length}`, table(["이름", "IP", "MAC", "인터페이스"], d.dhcp.map(x => `<tr><td>${esc(x.host || "-")}</td><td><code>${esc(x.ip)}</code></td><td><code>${esc(x.mac)}</code></td><td>${esc(x.iface)}</td></tr>`), "")) : ""}
      ${miss.length ? `<details class="tm-items"><summary>가져오지 못한 항목 ${miss.length}개 / ${d.items.length}</summary>${miss.map(i => `<div><b>${esc(i.label)}</b> ${esc(i.why)}</div>`).join("")}</details>` : ""}<p class="small muted">설정 항목은 10분~6시간마다, 상태는 폴링마다 갱신 · 마지막 ${ago(d.ts)} · 읽기 전용</p>`;
    $$(".tm-scroll", box).forEach((x, i) => { if (tops[i]) x.scrollTop = tops[i]; });
  }

  // 2.77.0 FortiGate VPN — 누가 어떤 계정으로 어디서, 마지막 접속은 언제
  const srv = r => (r.servers || []).length ? r.servers.map(s => `<button class="btn-link" data-vs="${esc(s.host)}">${esc(s.host)}</button><small class="tm-pt">${esc(s.user)} · ${tm(s.ts)}${s.n > 1 ? ` · ${n(s.n)}회` : ""}</small>`).join("") : '<span class="muted">-</span>';
  const vu = u => `<button class="btn-link" data-vu="${esc(u)}"><b>${esc(u)}</b></button>`;
  // 2.78.0 VPN 계정 하나
  async function vpnUser(u) {
    let d; try { d = await A.api("GET", `/api/security/fortigate/vpn/user?user=${encodeURIComponent(u)}`); } catch (e) { return A.fail("VPN 계정", e); }
    const mx = Math.max(1, ...d.hod), off = d.hod.reduce((a, v, h) => a + (h < 7 || h >= 20 ? v : 0), 0);
    return A.modal({title: `VPN 계정 — ${d.user}`, ok: "", cancel: "닫기", wide: true, html: `<div class="sd-vu"><div class="sd-tiles">${tile("접속", `${n(d.n)}회`, "", d.first ? `${tm(d.first)}부터` : "")}${tile("쓴 주소", n(d.ips.length))}${tile("밤·새벽 접속", `${n(off)}회`, "", "20시~7시")}${tile("로그인 실패", n(d.fails.reduce((a, f) => a + f.n, 0)), d.fails.length ? "warn" : "")}</div>
      <h5>접속한 시간대</h5><div class="sd-hod" role="img" aria-label="시간대별 접속 횟수">${d.hod.map((v, h) => `<i title="${h}시 ${v}회"><b style="height:${v ? Math.max(6, v / mx * 100) : 0}%"></b><small>${h % 6 ? "" : h}</small></i>`).join("")}</div>
      <h5>접속한 곳</h5>${table(["주소", "횟수", "머문 시간", "처음", "마지막"], d.ips.map(x => `<tr><td>${addr(x)}</td><td>${n(x.n)}</td><td class="small">${x.secs ? dur(x.secs) : "-"}</td><td class="small">${tm(x.first)}</td><td class="small">${tm(x.last)}</td></tr>`), "기록 없음")}
      <h5>VPN 으로 들어와 로그인한 서버</h5>${table(["서버", "서버 계정", "횟수", "마지막"], d.servers.map(s => `<tr><td><b>${esc(s.host)}</b></td><td>${s.users.map(esc).join(", ")}</td><td>${n(s.n)}</td><td class="small">${tm(s.last)}</td></tr>`), "이어진 로그인 없음 — 서버 로그를 보내는 서버이고, VPN 이 주소를 바꾸지(NAT) 않을 때만 이어집니다")}
      <h5>지난 접속</h5>${table(["접속한 때", "머문 시간", "접속한 곳", "내부 IP", "접속한 서버"], d.rows.map(r => `<tr><td>${tm(r.start)}</td><td class="small">${r.open ? '<b class="sd-auto">접속 중</b>' : r.end > 0 ? dur(r.end - r.start) : "-"}</td><td>${addr(r)}</td><td>${r.vip ? `<code>${esc(r.vip)}</code>` : "-"}</td><td class="small">${r.servers && r.servers.length ? r.servers.map(s => `${esc(s.host)} <span class="muted">${esc(s.user)}</span>`).join("<br>") : "-"}</td></tr>`), "기록 없음")}
      ${d.fails.length ? `<h5>로그인 실패 <small class="muted">최근 35일</small></h5>${table(["주소", "실패", "마지막"], d.fails.map(f => `<tr><td>${addr(f)}</td><td>${n(f.n)}</td><td class="small">${tm(f.last)}</td></tr>`), "")}` : ""}</div>`,
      onOpen: m => m.addEventListener("click", e => { const i = e.target.closest("[data-wip]"); if (i) { m.querySelector("[data-x]").click(); setTimeout(() => window.AIOPS_GEOMAP.ip(i.dataset.wip), 50); } })});
  }
  async function vpnBlock(ips) {
    const d = st.vpn, wan = ((d && d.devs.find(x => x.wan)) || {}).wan || "";
    try {
      const r = await A.api("POST", "/api/security/threats/block", {ips, days: 0, note: "VPN 로그인 공격"}), sk = Object.entries(r.skipped);
      if (sk.length) A.fail(`${sk.length}개는 막지 않음`, new Error(`${sk[0][0]}: ${sk[0][1]}`));
      await loadVpn();
      if (!r.added.length) return;
      const f = await A.api("GET", "/api/security/feed");
      if (!f.config.enabled || !f.pulls.length) return window.AIOPS_GEOMAP.feed(wan);
      A.ok(`${r.added.length}개를 FortiGate 목록에 넣음`, "VPN 접속은 Local-in 정책이 있어야 막힙니다 — 'FortiGate 설정' 확인");
    } catch (x) { A.fail("차단 실패", x); }
  }
  const vpnBulk = d => d.fails.filter(f => !f.ok && !f.blocked && f.n >= 10 && f.cc !== "LAN").map(f => f.ip);
  async function loadVpn() {
    const box = $("#sec-vpn"); let d;
    try { d = await A.api("GET", "/api/security/fortigate/vpn", undefined, {background: true}); } catch (e) { box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    st.vpn = d;
    const can = A.can("settings"), vb = can ? vpnBulk(d).length : 0;
    const tops = $$(".tm-scroll", box).map(x => x.scrollTop), q = (st.vq || "").toLowerCase(), hit = r => !q || [r.user, r.ip, r.vip, r.own, r.grp, cname(r.cc)].some(v => String(v || "").toLowerCase().includes(q));
    const multi = d.devs.length > 1, noapi = d.devs.filter(x => x.ok === false), S = Date.now() / 1000, from = r => `<td>${addr(r)}</td>`, many = d.now.filter((r, _i, a) => a.some(o => o.user.toLowerCase() === r.user.toLowerCase() && o.ip !== r.ip));
    const rec = d.recent.filter(hit), us = d.users.filter(hit), foc = document.activeElement && document.activeElement.matches("[data-vq]");
    box.innerHTML = `${!d.devs.length && !d.users.length ? card("VPN 접속", '<div class="tm-empty tall">연결된 FortiGate 가 없습니다<small>수집·연동에서 FortiGate 를 추가하면 VPN 접속자가 나옵니다</small></div>') : `
      <div class="sd-tiles">${tile("지금 접속 중", `${n(d.now.length)}명`)}${tile("최근 30일에 쓴 계정", n(d.users.filter(u => S - u.last < 30 * 86400).length), "", `전체 ${n(d.users.length)}`)}${tile("로그인 실패(7일)", n(d.fails.reduce((a, f) => a + f.n, 0)), d.fails.length ? "bad" : "", `주소 ${n(d.fails.length)}${d.fails.length === 100 ? "곳 이상" : "곳"}`)}</div>
      ${noapi.length ? `<p class="tm-geo-warn"><b>FortiGate 에서 지금 접속 목록을 읽지 못했습니다</b> — ${noapi.map(x => `${esc(x.name)}: ${esc(x.why || "")}`).join(", ")}. 아래는 VPN 로그로만 판단한 것이라 이미 끊긴 접속이 남아 있을 수 있습니다.</p>` : ""}
      ${many.length ? `<p class="tm-geo-warn"><b>같은 계정이 여러 주소에서 동시에 접속 중입니다</b> — ${[...new Set(many.map(r => r.user))].map(esc).join(", ")}. 계정을 함께 쓰거나 비밀번호가 새어 나갔을 수 있습니다.</p>` : ""}
      ${card(`지금 접속 중 <small>${n(d.now.length)}</small>`, table(["계정", "접속한 곳", "받은 내부 IP", "방식", "접속한 때", "전송량", "접속한 서버", "2단계 인증", ...(multi ? ["장비"] : [])], d.now.map(r => `<tr><td>${vu(r.user)}${r.grp ? `<small class="tm-pt">${esc(r.grp)}</small>` : ""}</td>${from(r)}<td>${r.vip ? `<code>${esc(r.vip)}</code>` : "-"}</td><td class="small">${esc(r.kind)}</td><td>${tm(r.start)}<small class="tm-pt">${dur(S - r.start)}째</small></td><td class="small">${r.bytes ? bytes(r.bytes) : "-"}</td><td class="small">${srv(r)}</td><td>${r.mfa == null ? '<span class="muted">모름</span>' : r.mfa ? "켜짐" : '<span class="warn">꺼짐</span>'}</td>${multi ? `<td class="small">${esc(r.dev)}</td>` : ""}</tr>`), "지금 VPN 에 접속한 사람 없음"))}
      <p class="sd-acts"><input type="search" data-vq placeholder="계정·주소·나라로 찾기" value="${esc(st.vq || "")}" aria-label="계정·주소·나라로 찾기"> <button class="btn-sm" data-vcsv>CSV 내려받기</button></p>
      ${card(`계정별 마지막 접속 <small>${n(us.length)}</small>`, table(["계정", "마지막 접속", "끊긴 때", "마지막에 접속한 곳", "접속 횟수", "쓴 주소", "실패(7일)", ...(multi ? ["장비"] : [])], us.map(u => `<tr><td>${vu(u.user)}${u.grp ? `<small class="tm-pt">${esc(u.grp)}</small>` : ""}</td><td>${tm(u.last)}<small class="tm-pt">${ago(u.last)}</small></td><td class="small">${u.now ? '<b class="sd-auto">접속 중</b>' : u.end > 0 ? tm(u.end) : '<span class="muted">기록 없음</span>'}</td>${from(u)}<td>${n(u.n)}</td><td class="small">${n(u.ips)}곳${u.ccs.length > 1 ? `<small class="tm-pt">${u.ccs.map(cname).map(esc).join(", ")}</small>` : ""}</td><td>${u.fail ? `<span class="${u.fail >= 10 ? "bad" : ""}">${n(u.fail)}</span>` : "0"}</td>${multi ? `<td class="small">${esc(u.dev)}</td>` : ""}</tr>`), q ? "찾는 계정 없음" : "VPN 접속 기록 없음"))}
      ${card(`지난 접속 <small>${n(rec.length)}</small>`, table(["접속한 때", "끊긴 때", "머문 시간", "계정", "접속한 곳", "내부 IP", "방식", "전송량", "접속한 서버"], rec.map(r => `<tr><td>${tm(r.start)}</td><td class="small">${r.end > 0 ? tm(r.end) : '<span class="muted">기록 없음</span>'}</td><td class="small">${r.end > 0 ? dur(r.end - r.start) : "-"}</td><td>${vu(r.user)}</td>${from(r)}<td>${r.vip ? `<code>${esc(r.vip)}</code>` : "-"}</td><td class="small">${esc(r.kind)}</td><td class="small">${r.bytes ? bytes(r.bytes) : "-"}</td><td class="small">${srv(r)}</td></tr>`), "기록 없음"))}
      ${card("VPN 로그인 실패 <small>최근 7일 · 주소별</small>", table(["주소", "실패", "시도한 계정", "마지막", "결과"], d.fails.map(f => `<tr class="${f.ok && f.n >= 10 ? "sd-hot" : ""}">${from(f)}<td><b>${n(f.n)}</b></td><td class="small wrap">${f.users.map(esc).join(", ") || "-"}</td><td class="small">${tm(f.last)}</td><td>${f.blocked ? "FortiGate 목록에 있음" : f.ok ? "성공한 적 있음" : f.cc === "LAN" ? "내부" : can ? `<button class="btn-sm" data-vban="${esc(f.ip)}">차단</button>` : "실패만"}</td></tr>`), "실패 없음") + (can ? netLine(nets(d.fails.filter(f => f.cc !== "LAN"), k => d.fails.some(f => f.blocked === 2 && net(f.ip) === k)), "data-vban") + `<p class="sd-acts small"><label>자동 차단 ${autoSel(d.auto, "data-vauto", [5, 10, 30, 100])}</label> <span class="muted">24시간에 이만큼 실패한 주소를 FortiGate 목록에 30일 · VPN 접속에 성공한 적 있는 주소는 빼고</span></p>${d.auto && !d.feed.pulled ? `<p class="tm-geo-warn"><b>아직 막히지 않습니다</b> — ${d.feed.on ? "포털을 켠 뒤 FortiGate 가 목록을 읽어 간 적이 없습니다" : "차단 목록 내보내기가 꺼져 있습니다"}. 아래 'FortiGate 설정'을 먼저 하세요.</p>` : ""}` : "") + (can && d.fails.length ? `<p>${vb ? `<button class="btn-sm solid" data-vbanall>10번 이상 실패한 주소 ${n(vb)}개 모두 차단</button> ` : ""}<button class="btn-sm" data-vfeed>FortiGate 설정</button> <span class="small muted">FortiGate 가 이 목록을 읽어 갑니다. 포털은 FortiGate 설정을 바꾸지 않습니다</span></p>` : ""))}
      <p class="small muted">지금 접속은 FortiGate 를 읽을 때마다, 이력은 VPN 로그로 쌓으며 ${d.days}일 보관합니다. 로그가 없던 기간의 접속은 나오지 않습니다. 접속한 서버는 로그를 보내는 서버만, VPN 이 주소를 바꾸지(NAT) 않을 때 이어집니다. 읽기 전용이며 접속을 끊지 않습니다.</p>`}`;
    $$(".tm-scroll", box).forEach((x, i) => { if (tops[i]) x.scrollTop = tops[i]; });
    if (foc) { const i = $("[data-vq]", box); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const w = $("#sec-win"), v = $("#sec-dev"); let vt; if (!w) return;
    w.addEventListener("click", async e => {
      const h = e.target.closest("[data-wh]"), t = e.target.closest("[data-wd]"), i = e.target.closest("[data-inst]"), b = e.target.closest("[data-wblk]"), mine = e.target.closest("[data-wmine]"), wall = e.target.closest("[data-wall]"); if (e.target.closest("[data-wfw]")) return fwHelp();
      if (e.target.closest("[data-wab]")) return autoblock();
      const vn = e.target.closest("[data-vu]"); if (vn) return vpnUser(vn.dataset.vu);
      const ba = e.target.closest("[data-ball]"); if (ba) { try {
        const r = await A.api("POST", "/api/security/windows/block", {host: "*", ips: [ba.dataset.ball], note: "여러 서버를 노리는 주소"}), sk = Object.entries(r.skipped)[0];
        !r.hosts ? A.fail("막을 수 있는 서버 없음", new Error("서버를 눌러 '서버 설정 명령'을 먼저 실행하세요")) : sk ? A.fail("막지 않음", new Error(`${sk[0]}: ${sk[1]}`)) : A.ok(`서버 ${r.hosts}대에서 차단`, r.live < r.hosts ? `응답 없는 ${r.hosts - r.live}대는 다시 연결되면 적용됩니다` : "몇 초 안에 적용됩니다"); } catch (x) { A.fail("차단 실패", x); } return loadWin(); }
      if (e.target.closest("[data-wprev]")) return preview();
      if (e.target.closest("[data-wmanb]")) { const v = $("[data-wman]", w).value.trim(); return v ? ban(v.split(/[\s,]+/)) : $("[data-wman]", w).focus(); }
      const bn = e.target.closest("[data-wban]"); if (bn) return ban([bn.dataset.wban]);
      if (e.target.closest("[data-wbanall]")) return ban(bulkIps(st.d));
      if (e.target.closest("[data-wfeed]")) return window.AIOPS_GEOMAP.feed();
      if (e.target.closest("[data-wbanset]")) return banSetup();
      const ub = e.target.closest("[data-wunban]"); if (ub) { try { await A.api("DELETE", "/api/security/windows/block", {host: st.host, ips: [ub.dataset.wunban]}); 
        let fg = ""; try { const g = (await A.api("GET", "/api/security/feed")).blocks.find(x => x.ip === ub.dataset.wunban && (x.note || "").endsWith(`— ${st.host}`)); if (g) { await A.api("DELETE", "/api/security/threats/block", {ips: [g.ip]}); fg = " · FortiGate 목록에서도 뺐습니다"; } } catch (x) { A.fail("FortiGate 목록에서는 빼지 못함", x); }
        A.ok("차단 해제", (st.d.fwb.agent === "ok" ? "몇 초 안에 서버에서 풀립니다" : "서버가 연결되면 풀립니다") + fg); } catch (x) { A.fail("해제 실패", x); } return loadWin(); }
      const wu = e.target.closest("[data-wuser]"); if (wu) return account(wu.dataset.wuser);
      const wc = e.target.closest("[data-wact]"); if (wc) return ({triage, changes})[wc.dataset.wact] ? ({triage, changes})[wc.dataset.wact]() : report(wc.dataset.wact);
      const wi = e.target.closest("[data-wip]"); if (wi) return window.AIOPS_GEOMAP.ip(wi.dataset.wip);
      const ws = e.target.closest("[data-wses]"); if (ws) { st.ses = st.ses === ws.dataset.wses ? "" : ws.dataset.wses; return loadWin(); }
      const pt = e.target.closest("[data-pdet] summary"); if (pt) st.pdet = pt.parentNode.open ? "" : pt.parentNode.dataset.pdet;
      const pc = e.target.closest("[data-pcopy]"); if (pc && st.d) { const pre = pc.parentNode.querySelector("pre"); try { await navigator.clipboard.writeText(pre.textContent); pc.textContent = "복사됨"; } catch (_e) { getSelection().selectAllChildren(pre); pc.textContent = "선택됨 — Ctrl+C"; } return; }
      const pd = e.target.closest("[data-pcmd] summary"); if (pd) st.pcmd = pd.parentNode.open ? "" : pd.parentNode.dataset.pcmd;
      const cc = e.target.closest("[data-wcc]"); if (cc) return pickCc(cc.dataset.wcc);
      if (e.target.closest("[data-wmapreset]")) { st.map.vb = null; return loadWin(); }
      if (h) { st.host = h.dataset.wh; st.map.cc = ""; loadWin(); } else if (t) { st.hours = +t.dataset.wd; loadWin(); } else if (i) install(i.dataset.inst, i.dataset.os);
      else if (mine) { try { await A.api("POST", "/api/security/windows/trust", {host: st.host, ip: mine.dataset.wmine, on: mine.dataset.on === "1"}); loadWin(); } catch (x) { A.fail("내 접속 표시", x); } }
      else if (wall) { try { const d = await A.api("GET", `/api/security/windows/host?host=${encodeURIComponent(st.host)}&hours=${st.hours}`), ips = d.attackers.filter(a => a.ext && !a.ok && !a.blocked && a.n >= 10).map(a => a.ip);
        const r = await A.api("POST", "/api/security/threats/block", {ips, days: 30, note: `서버 로그인 공격 — ${st.host}`}); A.ok(`${r.added.length}개 차단 승인`, "방화벽 피드를 연결했다면 방화벽이 다음에 읽을 때 적용됩니다"); loadWin(); } catch (x) { A.fail("승인 실패", x); } }
      else if (b) { try { const r = await A.api("POST", "/api/security/threats/block", {ips: [b.dataset.wblk], days: 30, note: `서버 로그인 공격 — ${st.host === "*" ? "여러 서버" : st.host}`}); const sk = Object.values(r.skipped)[0]; sk ? A.fail("승인하지 않음", new Error(sk)) : A.ok("차단 승인", "방화벽 피드를 연결했다면 방화벽이 다음에 읽을 때 적용됩니다"); loadWin(); } catch (x) { A.fail("승인 실패", x); } }
    });
    w.addEventListener("input", e => { if (e.target.matches("[data-bq]")) { st.bq = e.target.value; clearTimeout(vt); vt = setTimeout(async () => { await loadWin(); const i = $("[data-bq]", w); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 400); } });
    w.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.matches("[data-wman]")) $("[data-wmanb]", w).click(); });
    w.addEventListener("change", async e => {
      const s = e.target.closest("[data-bshare]");
      if (s) { try { await A.api("POST", "/api/security/servers/blocks", {share: s.checked}); A.ok(s.checked ? "모든 서버에 함께 차단 켬" : "함께 차단 끔", s.checked ? "이미 막은 주소도 연결된 모든 서버에 적용합니다" : "이미 막은 주소는 그대로 둡니다"); } catch (x) { A.fail("설정 실패", x); } return loadWin(); }
      const a = e.target.closest("[data-wauto],[data-wkr],[data-wnet]"); if (!a || !st.fwb) return;
      const g = x => $(x, w), c = g("[data-wkr]"), t = g("[data-wnet]"); a.blur();
      return setAuto(+g("[data-wauto]").value, c && c.checked ? st.fwb.cc.length ? st.fwb.cc : ["KR"] : [], !!(t && t.checked));
    });
    v.addEventListener("change", e => { if (e.target.matches("[data-devsel]")) { st.dev = e.target.value; loadDev(); } });
    const p = $("#sec-vpn");
    p.addEventListener("change", async e => { const a = e.target.closest("[data-vauto]"); if (!a) return; try { await A.api("POST", "/api/security/servers/blocks", {vpn: +a.value}); A.ok(+a.value ? "VPN 자동 차단 켬" : "VPN 자동 차단 끔", +a.value ? "FortiGate 목록에 30일 동안 넣습니다" : "이미 넣은 주소는 그대로 둡니다"); } catch (x) { A.fail("VPN 자동 차단", x); } a.blur(); loadVpn(); });
    p.addEventListener("click", e => {
      const i = e.target.closest("[data-wip]"), u = e.target.closest("[data-vu]"), s = e.target.closest("[data-vs]"), b = e.target.closest("[data-vban]");
      if (i) return window.AIOPS_GEOMAP.ip(i.dataset.wip);
      if (u) return vpnUser(u.dataset.vu);
      if (s) { st.host = s.dataset.vs; st.map.cc = ""; return window.AIOPS_GEOMAP.tab("win"); }
      if (b) return vpnBlock([b.dataset.vban]);
      if (e.target.closest("[data-vbanall]")) return vpnBlock(vpnBulk(st.vpn));
      if (e.target.closest("[data-vfeed]")) return window.AIOPS_GEOMAP.feed((st.vpn.devs.find(x => x.wan) || {}).wan || "");
      if (e.target.closest("[data-vcsv]")) { const l = document.createElement("a"); l.href = "/api/security/fortigate/vpn/export"; l.download = ""; l.click(); }
    });
    p.addEventListener("input", e => { if (e.target.matches("[data-vq]")) { st.vq = e.target.value; clearTimeout(vt); vt = setTimeout(loadVpn, 350); } });
    window.AIOPS_SECDETAIL = {win: loadWin, dev: loadDev, vpn: loadVpn, pick: (k, v) => { if (k === "win") { st.host = v; st.map.cc = ""; } else st.dev = v; }};
  });
})();
