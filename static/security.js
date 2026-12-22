/* 安全检查（v2.15）：基线检查（Linux / Windows / 网络设备）、Lynis 深度审计、漏洞扫描（Trivy + CISA KEV）、
   外部暴露面；每个问题可交给 AI 分析，由管理员决定“计划修复 / 接受风险”，修复后复查自动标记“已修复”。 */
(function(){
'use strict';
const M = window.Mon, esc = M.esc;
const S = {el:null, data:null, tab:'assets', q:'', kind:'', grp:'', timer:null, detail:null, vsev:'', vq:'', sel:new Set()};
const LV = {crit:['err','严重'], warn:['warn','警告'], info:['info','提示'], ok:['ok','通过']};
const SRC = {baseline:'基线', lynis:'深度审计', oscap:'OpenSCAP', vuln:'漏洞', exposure:'暴露面'};
const KIND = {ssh:'Linux', local:'Linux（本机）', windows:'Windows', snmp:'网络设备', device:'通用设备', site:'网站'};
const SEV = {CRITICAL:['err','严重'], HIGH:['warn','高危'], MEDIUM:['info','中危'], LOW:['muted','低危'], UNKNOWN:['muted','未知']};
const linux = k => k === 'ssh' || k === 'local';

async function guard(fn, btn){
  try{ if(btn) btn.disabled = true; return await fn(); }
  catch(e){ if(!(e instanceof M.AuthError)) M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
const scoreCls = s => s >= 85 ? 'ok' : s >= 60 ? 'warn' : 'err';
const ago = ts => ts ? M.fmtAgo(M.nowSec() - ts) : '尚未检查';

M.views.security = {
  async enter(el){
    S.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>安全检查</h2>
          <div class="tools"><a class="btn ai-sum" href="#/ai?ctx=security" hidden>✦ AI 总结</a>
            <button class="btn" type="button" data-act="exposure">扫描暴露面</button>
            <button class="btn primary" type="button" data-act="all-baseline">全部重新检查</button></div></div>
        <div class="callout"><p>只读检查，不会修改服务器：每天自动做基线检查和外部暴露面扫描，夜间对 Linux 服务器做深度审计（Lynis）和漏洞扫描（Trivy，标出 CISA 已被在野利用的漏洞）。</p><p>发现问题后可点“AI 分析与修复”：AI 先分析风险并给出方案，由你决定计划修复或接受风险；修复命令逐条经你确认后执行，完成后自动复查。</p></div>
        <div class="kpis sec-kpis" id="secKpis"></div>
        <div class="seg sec-tabs" id="secTabs" role="tablist">
          <button type="button" data-tab="assets" class="active">资产</button><button type="button" data-tab="vulns">漏洞</button>
          <button type="button" data-tab="exposure">暴露面</button><button type="button" data-tab="decisions">处置记录</button>
          <button type="button" data-tab="tools">工具与设置</button></div>
        <div id="secBody"></div>`;
      el.addEventListener('click', onClick);
      el.addEventListener('input', onInput);
      el.addEventListener('change', onInput);
    }
    el.querySelector('.ai-sum').hidden = !M.ME.ai;
    await load();
  },
  leave(){ clearTimeout(S.timer); }
};

async function load(){
  const r = await guard(()=>M.api('/api/admin/security')); if(!r) return;
  S.data = r;
  kpis(); render();
  clearTimeout(S.timer);
  if(r.running.length) S.timer = setTimeout(()=>{ if(location.hash.startsWith('#/security')) load(); }, 3000);
}

function kpis(){
  const a = S.data.assets, n = a.length || 1;
  const avg = Math.round(a.reduce((x, y)=>x + y.score, 0) / n);
  const crit = a.reduce((x, y)=>x + y.crit, 0), warn = a.reduce((x, y)=>x + y.warn, 0);
  const kev = S.data.vulns.filter(v=>v.kev).length;
  const plan = S.data.decisions.filter(d=>d.state === 'plan').length, acc = S.data.decisions.filter(d=>d.state === 'accept').length;
  const ign = (S.data.ignored || []).length;
  const k = (label, val, sub, cls) => `<div class="kpi${cls === 'err' && val ? ' crit' : ''}"><div class="label">${label}</div>
    <div class="value sec-v ${cls || ''}">${val}</div><div class="sub">${sub}</div></div>`;
  M_setHtml(S.el.querySelector('#secKpis'), [
    k('平均安全评分', a.length ? avg : '--', `${a.length} 个对象`, a.length ? scoreCls(avg) : ''),
    k('严重问题', crit, '未处理，不含已接受/已忽略', crit ? 'err' : 'ok'),
    k('警告', warn, '未处理，不含已接受/已忽略', warn ? 'warn' : 'ok'),
    k('已被利用的漏洞', kev, 'CISA KEV 清单', kev ? 'err' : 'ok'),
    k('计划修复', plan, '等待修复或复查', ''),
    k('接受风险', acc, '已记录理由', ''),
    k('已忽略', ign, '不参与评分，可恢复', ''),
  ].join(''));
}
function M_setHtml(el, html){ el.innerHTML = html; }

function render(){
  S.el.querySelectorAll('#secTabs button').forEach(b=>b.classList.toggle('active', b.dataset.tab === S.tab));
  const body = S.el.querySelector('#secBody');
  const run = S.data.running;
  S.el.querySelector('[data-act=exposure]').disabled = run.includes('exposure');
  const ab = S.el.querySelector('[data-act=all-baseline]'), bt = S.data.batch || {};
  if(ab){ const on = run.includes('baseline:all'); ab.disabled = on;
    ab.textContent = on ? `检查中 ${bt.done || 0} / ${bt.total || 0}` : '全部重新检查';
    ab.title = !on && bt.total && bt.done >= bt.total ? `上次全部检查：${bt.total} 台，失败 ${bt.failed || 0} 台` : ''; }
  ({assets:renderAssets, vulns:renderVulns, exposure:renderExposure, decisions:renderDecisions, tools:renderTools})[S.tab](body, run);
}

/* ---------------- 资产 ---------------- */
function renderAssets(body, run){
  if(!body.querySelector('#secAssetTools')){
    body.innerHTML = `<div class="sec-filter" id="secAssetTools">
        <input class="input search" type="search" id="secQ" aria-label="搜索名称">
        <select class="input" id="secKind" aria-label="类型"><option value="">全部类型</option>
          ${Object.entries(KIND).filter(([k])=>k !== 'local').map(([k, v])=>`<option value="${k}">${v}</option>`).join('')}</select>
        <select class="input" id="secGrp" aria-label="分组"><option value="">全部分组</option>
          ${M.groups().map(g=>`<option value="${g.id}">${esc(g.path)}</option>`).join('')}</select></div>
      <div class="panel table-wrap" id="secAssets"></div>`;
  }
  const list = S.data.assets.filter(x=>(!S.q || x.name.toLowerCase().includes(S.q) || x.id.toLowerCase().includes(S.q))
    && (!S.kind || x.kind === S.kind || (S.kind === 'ssh' && x.kind === 'local'))
    && (!S.grp || String(x.group_id || '') === S.grp)).sort((a, b)=>a.score - b.score || b.crit - a.crit);
  const busy = id => run.some(j=>j.endsWith(':' + id));
  body.querySelector('#secAssets').innerHTML = list.length ? `<table class="tbl stack sec-tbl"><thead><tr><th>对象</th><th>评分</th><th>严重 / 警告</th>
      <th>深度审计</th><th>漏洞</th><th>最近检查</th><th></th></tr></thead><tbody>${list.map(x=>{
      const v = x.vuln, l = x.lynis, b = x.baseline;
      const vc = v && v.ok ? `<span class="badge err">${(v.counts || {}).CRITICAL || 0}</span> <span class="badge warn">${(v.counts || {}).HIGH || 0}</span>${v.kev ? ` <span class="badge err">KEV ${v.kev}</span>` : ''}`
        : v && !v.ok ? `<span class="badge muted" title="${esc(v.error)}">未完成</span>` : linux(x.kind) ? '<span class="dim">-</span>' : '<span class="dim">不适用</span>';
      const lc = l && l.ok ? `<span class="mono">${l.index}</span> <span class="dim">/ 100</span>` : l && !l.ok ? `<span class="badge muted" title="${esc(l.error)}">未完成</span>`
        : linux(x.kind) ? '<span class="dim">-</span>' : '<span class="dim">不适用</span>';
      return `<tr data-asset="${esc(x.id)}" tabindex="0">
        <td data-l="对象"><b>${esc(x.name)}</b><span class="sub">${KIND[x.kind] || x.kind}${x.group_id ? ' · ' + esc(M.groupPath(x.group_id)) : ''}</span></td>
        <td data-l="评分"><span class="sec-score ${scoreCls(x.score)}">${x.score}</span></td>
        <td data-l="严重 / 警告">${x.crit ? `<span class="badge err">${x.crit}</span>` : '<span class="dim">0</span>'} / ${x.warn ? `<span class="badge warn">${x.warn}</span>` : '<span class="dim">0</span>'}
          ${x.plan ? `<span class="badge info">计划修复 ${x.plan}</span>` : ''}${x.accepted ? `<span class="badge muted">已接受 ${x.accepted}</span>` : ''}${x.ignored ? `<span class="badge muted">已忽略 ${x.ignored}</span>` : ''}</td>
        <td data-l="深度审计">${lc}</td><td data-l="漏洞">${vc}</td>
        <td data-l="最近检查">${busy(x.id) ? '<span class="badge info">检查中…</span>' : esc(x.kind === 'site' ? ago(S.data.exposure.ts) : ago(b && b.ts))}${b && b.ok === 0 ? `<span class="sub err-t">${esc(b.error)}</span>` : ''}</td>
        <td><button class="btn sm" type="button" data-open="${esc(x.id)}">详情</button></td></tr>`;
    }).join('')}</tbody></table>` : '<div class="empty">没有符合条件的对象</div>';
}

/* ---------------- 详情 ---------------- */
async function openDetail(id){
  const d = await guard(()=>M.api('/api/admin/security/asset?id=' + encodeURIComponent(id))); if(!d) return;
  const a = S.data.assets.find(x=>x.id === id) || {name:id, kind:''};
  if(!S.detail || S.detail.id !== id) S.sel.clear();
  S.detail = {id, a, d, showOk:false};
  const dlg = M.dialog({title: a.name + ' · 安全详情', wide:true, html:'<div id="secDetail"></div>', buttons:[{label:'关闭'}]});
  dlg.body.addEventListener('click', onDetailClick);
  dlg.body.addEventListener('input', e=>{ if(e.target.id === 'vulnQ'){ S.vq = e.target.value.trim().toLowerCase(); vulnTable(); } });
  dlg.body.addEventListener('change', e=>{ if(e.target.id === 'vulnSev'){ S.vsev = e.target.value; vulnTable(); }
    else if(e.target.matches('[data-spol]')) saveServerPolicy(); });
  S.dlg = dlg;
  drawDetail();
}
function spark(h){
  if(!h || h.length < 2) return '';
  const w = 160, mx = 100, pts = h.map((p, i)=>`${(i/(h.length-1)*w).toFixed(1)},${(30 - p.score/mx*28).toFixed(1)}`).join(' ');
  return `<svg class="sec-spark" viewBox="0 0 ${w} 32" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.5"/></svg>`;
}
function issueRow(it){
  const lv = LV[it.lv] || LV.info, st = it.state;
  const actions = it.lv === 'crit' || it.lv === 'warn' ? `<div class="sec-acts">
      ${M.ME.ai && st !== 'ignore' ? `<button class="btn sm primary" type="button" data-ai="${esc(it.key)}">✦ AI 分析与修复</button>` : ''}
      ${st === 'ignore' ? `<button class="btn sm" type="button" data-state="" data-key="${esc(it.key)}">恢复评分</button>`
        : st ? `<button class="btn sm" type="button" data-state="" data-key="${esc(it.key)}">撤销决定</button>`
        : `<button class="btn sm" type="button" data-state="plan" data-key="${esc(it.key)}">计划修复</button>
           <button class="btn sm" type="button" data-state="accept" data-key="${esc(it.key)}">接受风险</button>
           <button class="btn sm" type="button" data-state="ignore" data-key="${esc(it.key)}">忽略此项</button>`}</div>` : '';
  const stTag = st === 'plan' ? `<span class="badge info">计划修复 · ${esc(it.state_by || '')}</span>`
    : st === 'accept' ? `<span class="badge muted" title="${esc(it.state_note || '')}">已接受风险 · ${esc(it.state_by || '')}${it.state_until ? ' · 至 ' + esc(M.fmtDate(it.state_until)) : ''}</span>`
    : st === 'ignore' ? `<span class="badge muted" title="${esc(it.state_note || '')}">已忽略 · ${esc(it.state_by || '')}${it.state_at ? ' · ' + esc(M.fmtDate(it.state_at)) : ''}</span>` : '';
  const en = it.src === 'lynis';
  const pick = M.ME.ai && (it.lv === 'crit' || it.lv === 'warn') && st !== 'accept' && st !== 'ignore';
  return `<div class="find sec-find${st === 'accept' ? ' accepted' : ''}${st === 'ignore' ? ' ignored' : ''}${S.sel.has(it.key) ? ' picked' : ''}">
    <span class="sec-lv">${pick ? `<input type="checkbox" class="sec-pick" data-pick="${esc(it.key)}" aria-label="选择此问题" ${S.sel.has(it.key) ? 'checked' : ''}>` : ''}<span class="badge ${lv[0]}">${lv[1]}</span></span>
    <div><div class="t"><span class="sec-src">${SRC[it.src] || ''}</span> <span${en ? ' data-i18n-skip' : ''}>${esc(it.title)}</span> ${stTag}</div>
      <div class="d"${en ? ' data-i18n-skip' : ''}>${esc(it.detail || '')}</div>
      ${(st === 'accept' || st === 'ignore') && it.state_note ? `<div class="d">理由：<span data-i18n-skip>${esc(it.state_note)}</span></div>` : ''}</div>
    ${it.advice && it.lv !== 'ok' && st !== 'ignore' ? `<div class="a"><span>建议：</span><span${en ? ' data-i18n-skip' : ''}>${esc(it.advice)}</span></div>` : ''}${actions}</div>`;
}
function drawDetail(){
  const {d, a} = S.detail, host = S.dlg.body.querySelector('#secDetail');
  const iss = d.issues, open = iss.filter(i=>(i.lv === 'crit' || i.lv === 'warn') && !i.state), plan = iss.filter(i=>i.state === 'plan'),
        acc = iss.filter(i=>i.state === 'accept'), ign = iss.filter(i=>i.state === 'ignore'),
        info = iss.filter(i=>i.lv === 'info'), ok = iss.filter(i=>i.lv === 'ok');
  const order = {crit:0, warn:1};
  open.sort((x, y)=>order[x.lv] - order[y.lv]);
  const run = S.data.running, busy = k => run.includes(k + ':' + a.id) || (k === 'exposure' && run.includes('exposure'));
  const btn = (k, label) => `<button class="btn sm" type="button" data-scan="${k}" ${busy(k) ? 'disabled' : ''}>${busy(k) ? '检查中…' : label}</button>`;
  const ly = d.lynis, vu = d.vuln, osc = d.oscap;
  const sec = (title, list, empty) => `<div class="sec-group"><h3>${title} <span class="badge muted">${list.length}</span></h3>${list.length ? list.map(issueRow).join('') : `<div class="dim sec-none">${empty}</div>`}</div>`;
  host.innerHTML = `<div class="sec-head">
      <div class="sec-big ${scoreCls(d.score)}">${d.score}<small>/ 100</small></div>
      <div class="sec-meta"><div>${KIND[a.kind] || ''}${a.url ? ' · <span class="mono">' + esc(a.url) + '</span>' : ''}</div>
        <div class="dim">评分趋势（最近 60 天）</div>${spark(d.history) || '<div class="dim">暂无</div>'}</div>
      <div class="sec-scan">${a.kind === 'site' ? btn('exposure', '重新扫描') : btn('baseline', '基线检查') + (linux(a.kind) ? btn('lynis', '深度审计') + btn('vuln', '漏洞扫描') : '') + btn('exposure', '暴露面')}
        ${M.ME.ai && open.length ? `<button class="btn sm primary" type="button" data-ai="*">✦ AI 分析全部问题</button>` : ''}</div></div>
    ${M.ME.ai && (open.length || plan.length) ? `<div class="sec-selbar" id="secSelBar">
      <span class="dim">勾选问题后，可只让 AI 分析选中的几项</span>
      <span class="sec-selbtns"><button class="linkbtn" type="button" data-selall>全选待处理</button><button class="linkbtn" type="button" data-selnone>清除选择</button>
      <button class="btn sm primary" type="button" data-aisel ${S.sel.size ? '' : 'disabled'}>✦ AI 分析所选问题（${S.sel.size}）</button></span></div>` : ''}
    ${d.policy ? `<div class="sec-pol"><span class="dim">自动检查：</span>${PK.filter(([k])=>k === 'baseline' || linux(a.kind)).map(([k, n])=>{
        const p = d.policy[k] || {}, src = p.source && p.source !== 'server' ? `<span class="sub">${p.source.startsWith('group:') ? '来自分组 ' + esc(groupName(p.source.slice(6))) : ''}</span>` : '';
        return `<label class="sec-polk"><span>${n}</span>${polSelect('data-spol', k, p.source === 'server' ? p.value : '')}${src}</label>`;
      }).join('')}</div>` : ''}
    ${sec('待处理', open, '没有待处理的严重 / 警告问题')}
    ${plan.length ? sec('计划修复（修复后复查会自动关闭）', plan, '') : ''}
    ${acc.length ? sec('已接受风险', acc, '') : ''}
    ${ign.length ? sec('已忽略（不参与评分，可恢复评分）', ign, '') : ''}
    ${linux(a.kind) ? `<div class="sec-group"><h3>深度审计（Lynis）</h3>${ly ? ly.ok ? `${ly.error ? `<div class="callout danger">最近一次审计未完成（${esc(M.fmtDate(ly.failed_ts))}）：${esc(ly.error)}。下面是上次成功审计的结果。</div>` : ''}<div class="sec-line">加固评分 <b class="mono">${ly.index}</b> / 100 · 警告 ${ly.warnings.length} · 建议 ${ly.suggestions.length} · Lynis ${esc(ly.version || '')} · ${esc(M.fmtDate(ly.ts))}</div>
        <details><summary>查看 ${ly.suggestions.length} 条加固建议（英文原文）</summary><div class="sec-sugg">${ly.suggestions.map(s=>`<div><span class="mono">${esc(s.id)}</span> <span data-i18n-skip>${esc(s.text)}${s.details ? ' — ' + esc(s.details) : ''}</span></div>`).join('')}</div></details>`
        : `<div class="callout danger">未完成：${esc(ly.error)}</div>` : '<div class="dim sec-none">尚未执行</div>'}</div>
      ${osc ? `<div class="sec-group"><h3>OpenSCAP 合规评估</h3>${osc.ok ? `${osc.error ? `<div class="callout danger">最近一次评估未完成（${esc(M.fmtDate(osc.failed_ts))}）：${esc(osc.error)}。下面是上次成功评估的结果。</div>` : ''}
        <div class="sec-line">得分 <b class="mono">${osc.score == null ? '-' : osc.score}</b> · <span>通过 ${osc.pass}</span> · <span>不合规 ${osc.fail}</span> · <span class="mono">${esc((osc.profile || '').replace(/^xccdf_[a-z0-9.]+?content_profile_/, ''))}</span> · ${esc(M.fmtDate(osc.ts))}</div>
        <details><summary>查看 ${osc.failed.length} 条不合规规则（英文原文）</summary><div class="sec-sugg">${osc.failed.map(f=>`<div><span class="badge ${f.severity === 'high' ? 'warn' : 'muted'}">${esc(f.severity)}</span> <span data-i18n-skip>${esc(f.title)}</span> <span class="mono dim">${esc(f.id)}</span></div>`).join('')}</div></details>`
        : `<div class="callout danger">未完成：${esc(osc.error)}</div>`}</div>` : ''}
      <div class="sec-group"><h3>漏洞（CVE）</h3>${vu ? vu.ok ? `<div class="sec-line">${esc(vu.os || '')} · ${vu.packages} 个软件包 · 共 ${vu.total} 个漏洞，其中 ${vu.fixable} 个有修复版本${vu.kev ? ` · <span class="badge err">已被利用 ${vu.kev}</span>` : ''} · 漏洞库 ${vu.db ? esc(M.fmtDate(vu.db)) : '-'}</div>
        <div class="sec-line dim"><span>扫描引擎：${esc((vu.engines || ['trivy']).map(x=>x === 'grype' ? 'Grype ' + (vu.grype || '') : 'Trivy ' + (vu.trivy || '')).join(' + '))}</span>${(vu.engines || []).length > 1 ? `<span>（仅 Trivy 发现 ${vu.only_trivy || 0} 个，仅 Grype 发现 ${vu.only_grype || 0} 个）</span>` : ''}</div>
        ${vu.error ? `<div class="callout danger">最近一次扫描未完成（${esc(M.fmtDate(vu.failed_ts))}）：${esc(vu.error)}。下面是上次成功扫描的结果。</div>` : ''}
        ${vu.eosl ? '<div class="callout warn">该系统已停止支持：大量漏洞不会再有官方修复，漏洞数量仅供参考。优先处理“已被利用”和“有修复版本”的项，并规划升级系统。</div>' : ''}
        <div class="sec-filter"><select class="input" id="vulnSev" aria-label="严重程度"><option value="">全部严重程度</option>${Object.entries(SEV).map(([k, v])=>`<option value="${k}" ${S.vsev === k ? 'selected' : ''}>${v[1]}</option>`).join('')}<option value="kev" ${S.vsev === 'kev' ? 'selected' : ''}>仅已被利用</option><option value="fix" ${S.vsev === 'fix' ? 'selected' : ''}>仅有修复版本</option></select>
          <input class="input search" type="search" id="vulnQ" aria-label="搜索 CVE / 软件包" value="${esc(S.vq)}"></div><div class="table-wrap" id="vulnTable"></div>`
        : `<div class="callout danger">未完成：${esc(vu.error)}</div>` : '<div class="dim sec-none">尚未执行</div>'}</div>` : ''}
    ${(d.exposure || []).filter(h=>h.host).map(h=>`<div class="sec-group"><h3>暴露面 <span class="mono">${esc(h.host)}${h.ip && h.ip !== h.host ? ' (' + esc(h.ip) + ')' : ''}</span></h3>
      ${h.engines ? `<div class="sec-line dim">${h.engines.includes('nmap') ? 'Nmap 前 1000 个常用端口' + (h.engines.includes('builtin') ? ' + 内置探测' : '') : '内置探测（常见端口）'}${h.fallback ? '（未安装 Nmap，已改用内置探测）' : ''}</div>` : ''}
      ${h.skipped ? `<div class="dim sec-none">${esc(h.skipped)}</div>` : `<div class="sec-ports">${h.ports.map(p=>`<span class="badge ${h.findings.some(f=>f.id === 'port_' + p && f.lv === 'crit') ? 'err' : h.findings.some(f=>f.id === 'port_' + p) ? 'warn' : 'muted'}">${p}</span>`).join('') || '<span class="dim">常见端口均未开放</span>'}</div>`}</div>`).join('')}
    ${sec('提示', info, '无')}
    <div class="sec-group"><h3><button class="linkbtn" type="button" data-showok>${S.detail.showOk ? '收起' : '展开'}已通过的检查项（${ok.length}）</button></h3>${S.detail.showOk ? ok.map(issueRow).join('') : ''}</div>
    ${d.fixed.length ? `<div class="sec-group"><h3>已修复</h3>${d.fixed.map(f=>`<div class="sec-line"><span class="badge ok">已修复</span> ${esc(f.title || f.key)} · ${esc(M.fmtDate(f.at))}</div>`).join('')}</div>` : ''}`;
  if(vu && vu.ok) vulnTable();
}
function vulnTable(){
  const host = S.dlg && S.dlg.body.querySelector('#vulnTable'); if(!host) return;
  const vu = S.detail.d.vuln, q = S.vq;
  const list = vu.vulns.filter(v=>(!S.vsev || (S.vsev === 'kev' ? v.kev : S.vsev === 'fix' ? v.fixed : v.sev === S.vsev))
    && (!q || v.id.toLowerCase().includes(q) || v.pkg.toLowerCase().includes(q)));
  host.innerHTML = list.length ? `<table class="tbl stack"><thead><tr><th>漏洞</th><th>严重程度</th><th>软件包</th><th>已装版本</th><th>修复版本</th></tr></thead><tbody>${
    list.slice(0, 200).map(v=>`<tr><td data-l="漏洞"><a href="${esc(v.url || 'https://nvd.nist.gov/vuln/detail/' + v.id)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(v.id)}</a>
        ${v.kev ? '<span class="badge err">已被利用</span>' : ''}${v.ransomware ? '<span class="badge err">勒索软件</span>' : ''}<span class="sub" data-i18n-skip>${esc(v.title)}</span></td>
      <td data-l="严重程度"><span class="badge ${SEV[v.sev] ? SEV[v.sev][0] : 'muted'}">${SEV[v.sev] ? SEV[v.sev][1] : esc(v.sev)}</span></td>
      <td data-l="软件包" class="mono">${esc(v.pkg)}</td><td data-l="已装版本" class="mono">${esc(v.installed)}</td>
      <td data-l="修复版本" class="mono">${v.fixed ? esc(v.fixed) : '<span class="dim">暂无</span>'}</td></tr>`).join('')}</tbody></table>
    ${list.length > 200 ? `<div class="dim sec-none">只显示前 200 条，共 ${list.length} 条</div>` : ''}${vu.total > vu.vulns.length ? `<div class="dim sec-none">平台保存最重要的 ${vu.vulns.length} 条（已被利用、严重程度高、有修复版本的优先），全部共 ${vu.total} 条</div>` : ''}` : '<div class="dim sec-none">没有符合条件的漏洞</div>';
}

function syncSel(){
  const bar = S.dlg && S.dlg.body.querySelector('[data-aisel]'); if(!bar) return;
  bar.disabled = !S.sel.size; bar.textContent = `✦ AI 分析所选问题（${S.sel.size}）`;
  S.dlg.body.querySelectorAll('[data-pick]').forEach(c=>{ c.checked = S.sel.has(c.dataset.pick); c.closest('.sec-find').classList.toggle('picked', c.checked); });
}
function aiGo(keys, title){
  const {id, a} = S.detail;
  S.dlg.close(true);
  location.hash = '#/ai?ctx=' + encodeURIComponent('secfix:' + id + '|' + keys.join(',')) + '&t=' + encodeURIComponent(title) + '&n=' + encodeURIComponent(a.name)
    + (keys.length > 1 ? '&k=' + keys.length : '');
}
function groupName(gid){ const g = (S.data.groups || []).find(x=>String(x.id) === String(gid)); return g ? g.path : gid; }
async function saveServerPolicy(){
  const body = {target:'server:' + S.detail.id};
  S.dlg.body.querySelectorAll('[data-spol]').forEach(x=>{ body[x.dataset.pk] = x.value; });
  if(await guard(()=>M.api('/api/admin/security/policy', body))){ M.toast('已保存'); refreshDetail(); }
}
async function onDetailClick(e){
  const ck = e.target.closest('[data-pick]');
  if(ck){ ck.checked ? S.sel.add(ck.dataset.pick) : S.sel.delete(ck.dataset.pick); return syncSel(); }
  const t = e.target.closest('button'); if(!t) return;
  const {id, d} = S.detail;
  if(t.hasAttribute('data-selall')){ d.issues.filter(i=>(i.lv === 'crit' || i.lv === 'warn') && !i.state).forEach(i=>S.sel.add(i.key)); return syncSel(); }
  if(t.hasAttribute('data-selnone')){ S.sel.clear(); return syncSel(); }
  if(t.hasAttribute('data-aisel')){
    const keys = [...S.sel].filter(k=>d.issues.some(i=>i.key === k));
    if(!keys.length) return;
    const titles = keys.map(k=>(d.issues.find(i=>i.key === k) || {}).title).filter(Boolean);
    S.sel.clear();
    return aiGo(keys, titles.join('；').slice(0, 600));
  }
  if(t.hasAttribute('data-showok')){ S.detail.showOk = !S.detail.showOk; return drawDetail(); }
  if(t.dataset.scan){
    const r = await guard(()=>M.api('/api/admin/security/run', {asset:id, kind:t.dataset.scan}), t); if(!r) return;
    M.toast('已开始检查，完成后自动刷新');
    S.data.running.push(r.started); drawDetail();
    return pollDetail();
  }
  if(t.dataset.ai){
    const it = d.issues.find(x=>x.key === t.dataset.ai);
    return aiGo(t.dataset.ai === '*' ? [] : [t.dataset.ai], it ? it.title : '');
  }
  if(t.dataset.state !== undefined){
    const it = d.issues.find(x=>x.key === t.dataset.key) || {};
    if(t.dataset.state === 'accept') return acceptDlg(it);
    if(t.dataset.state === 'ignore') return ignoreDlg(it);
    if(await guard(()=>M.api('/api/admin/security/state', {asset:id, key:it.key, state:t.dataset.state, title:it.title}), t)){
      if(!t.dataset.state) M.toast('已恢复，重新计入评分');
      refreshDetail();
    }
  }
}
function ignoreDlg(it){
  const {id} = S.detail, a = S.detail.a;
  M.dialog({title:'忽略此项', html:`<div class="callout">${esc(a.name)}：<b>${esc(it.title)}</b></div>
    <p class="dim" style="margin:0 0 8px">忽略后该问题不参与安全评分（例如已确认的 SSH 密码登录策略）；如果只有这一条影响评分，忽略后即为满分。操作人和时间会记入忽略记录，可随时恢复评分。</p>
    <div class="form-row"><label for="ignNote">说明（可选，会记入忽略记录）</label><textarea class="input" id="ignNote" rows="2" placeholder="例如：业务需要，仅内网使用密钥登录"></textarea></div>`,
    buttons:[{label:'取消', onClick:dd=>{ dd.close(true); openDetail(id); }}, {label:'忽略此项', cls:'primary', onClick:async (dd, b)=>{
      const note = dd.body.querySelector('#ignNote').value.trim();
      if(await guard(()=>M.api('/api/admin/security/state', {asset:id, key:it.key, state:'ignore', note, title:it.title}), b)){
        dd.close(true); await load(); openDetail(id);
      }
    }}]});
}
function acceptDlg(it){
  const {id} = S.detail, a = S.detail.a;
  M.dialog({title:'接受风险', html:`<div class="callout">${esc(a.name)}：<b>${esc(it.title)}</b></div>
    <div class="form-row"><label for="accNote">理由（必填，会记入操作日志）</label><textarea class="input" id="accNote" rows="3"></textarea></div>
    <div class="form-row"><label for="accDays">有效期（到期后重新提醒）</label><select class="input" id="accDays"><option value="30">30 天</option><option value="90" selected>90 天</option><option value="180">180 天</option><option value="365">1 年</option><option value="0">长期</option></select></div>`,
    buttons:[{label:'取消', onClick:dd=>{ dd.close(true); openDetail(id); }}, {label:'接受风险', cls:'primary', onClick:async (dd, b)=>{
      const note = dd.body.querySelector('#accNote').value.trim(), days = +dd.body.querySelector('#accDays').value;
      if(await guard(()=>M.api('/api/admin/security/state', {asset:id, key:it.key, state:'accept', note, days, title:it.title}), b)){
        dd.close(true); await load(); openDetail(id);
      }
    }}]});
}
async function refreshDetail(){
  const d = await guard(()=>M.api('/api/admin/security/asset?id=' + encodeURIComponent(S.detail.id))); if(!d) return;
  S.detail.d = d; S.data.running = d.running || []; drawDetail(); load();
}
function pollDetail(){
  clearTimeout(S.dtimer);
  S.dtimer = setTimeout(async ()=>{
    if(!S.dlg || !document.body.contains(S.dlg.body.querySelector('#secDetail'))) return;
    const d = await guard(()=>M.api('/api/admin/security/asset?id=' + encodeURIComponent(S.detail.id))); if(!d) return;
    S.detail.d = d; S.data.running = d.running || []; drawDetail();
    if(S.data.running.length) pollDetail(); else load();
  }, 3000);
}

/* ---------------- 漏洞汇总 ---------------- */
function renderVulns(body){
  const v = S.data.vulns, name = id => (S.data.assets.find(a=>a.id === id) || {name:id}).name;
  const eol = S.data.assets.filter(a=>a.vuln && a.vuln.eosl).map(a=>a.name);
  body.innerHTML = `<div class="sec-line dim">${v.length ? `共 ${S.data.vuln_total} 个漏洞（按 CVE 合并），已被在野利用的排在最前` : ''}</div>
    ${eol.length ? `<div class="callout warn">以下服务器的系统已停止支持，漏洞数量仅供参考、多数不会再有修复：<span data-i18n-skip>${eol.map(esc).join('、')}</span>。优先处理“已被利用”和“有修复版本”的项，并规划升级系统。</div>` : ''}
    <div class="panel table-wrap">${v.length ? `<table class="tbl stack"><thead><tr><th>漏洞</th><th>严重程度</th><th>软件包</th><th>影响的服务器</th><th>修复版本</th></tr></thead><tbody>${
      v.slice(0, 300).map(x=>`<tr><td data-l="漏洞"><a class="mono" href="${esc(x.url || 'https://nvd.nist.gov/vuln/detail/' + x.id)}" target="_blank" rel="noopener noreferrer">${esc(x.id)}</a>
          ${x.kev ? '<span class="badge err">已被利用</span>' : ''}${x.ransomware ? '<span class="badge err">勒索软件</span>' : ''}<span class="sub" data-i18n-skip>${esc(x.title)}</span></td>
        <td data-l="严重程度"><span class="badge ${SEV[x.sev] ? SEV[x.sev][0] : 'muted'}">${SEV[x.sev] ? SEV[x.sev][1] : esc(x.sev)}</span></td>
        <td data-l="软件包" class="mono">${esc(x.pkgs.join(', '))}</td>
        <td data-l="影响的服务器">${x.servers.map(s=>`<button class="linkbtn" type="button" data-open="${esc(s)}">${esc(name(s))}</button>`).join('、')}</td>
        <td data-l="修复版本">${x.fixable ? '<span class="badge ok">有</span>' : '<span class="dim">暂无</span>'}</td></tr>`).join('')}</tbody></table>`
      : `<div class="empty">${S.data.tools.trivy.present ? '还没有漏洞扫描结果（夜间自动扫描，也可在服务器详情里手动扫描）' : '尚未放置 Trivy，见“工具与设置”'}</div>`}</div>`;
}

/* ---------------- 暴露面 ---------------- */
function renderExposure(body){
  const ex = S.data.exposure, name = id => (S.data.assets.find(a=>a.id === id) || {name:id}).name;
  const fl = list => list.filter(f=>f.lv !== 'ok' && f.id !== 'ports').map(f=>`<div class="sec-line"><span class="badge ${LV[f.lv][0]}">${LV[f.lv][1]}</span> ${esc(f.title)}：${esc(f.detail)}</div>`).join('');
  body.innerHTML = `<div class="sec-line dim">从监控服务器向公网地址探测常见端口、SSH 算法和网站 TLS / 安全响应头 · ${ex.ts ? '扫描于 ' + esc(M.fmtDate(ex.ts)) : '尚未扫描'}</div>
    <div class="sec-cards">${ex.hosts.map(h=>`<div class="panel panel-pad"><div class="sec-ch"><b class="mono">${esc(h.host)}</b>${h.ip && h.ip !== h.host ? ` <span class="dim mono">${esc(h.ip)}</span>` : ''}
        <span class="sub">${h.servers.map(s=>esc(name(s))).join('、')}</span></div>
      ${h.skipped ? `<div class="dim">${esc(h.skipped)}</div>` : `<div class="sec-ports">${h.ports.map(p=>`<span class="badge ${h.findings.some(f=>f.id === 'port_' + p && f.lv === 'crit') ? 'err' : h.findings.some(f=>f.id === 'port_' + p) ? 'warn' : 'muted'}">${p}</span>`).join('') || '<span class="dim">常见端口均未开放</span>'}</div>${fl(h.findings)}`}</div>`).join('')}
    ${ex.sites.map(s=>`<div class="panel panel-pad"><div class="sec-ch"><b>${esc(s.name)}</b> <span class="dim mono">${esc(s.url)}</span></div>${fl(s.findings) || '<div class="sec-line"><span class="badge ok">通过</span> 未发现问题</div>'}</div>`).join('')}</div>
    ${!ex.hosts.length && !ex.sites.length ? '<div class="panel panel-pad empty">尚未扫描，点右上角“扫描暴露面”</div>' : ''}`;
}

/* ---------------- 处置记录 ---------------- */
function renderDecisions(body){
  const name = id => (S.data.assets.find(a=>a.id === id) || {name:id}).name;
  const ds = S.data.decisions, fx = S.data.fixed, ig = S.data.ignored || [], il = S.data.ignore_log || [];
  body.innerHTML = `<div class="section"><div class="section-head"><h2>计划修复与接受风险</h2></div><div class="panel table-wrap">${ds.length ? `<table class="tbl stack"><thead><tr><th>对象</th><th>问题</th><th>决定</th><th>理由</th><th>决定人 / 时间</th></tr></thead><tbody>${
      ds.map(x=>`<tr><td data-l="对象"><button class="linkbtn" type="button" data-open="${esc(x.asset)}">${esc(name(x.asset))}</button></td>
        <td data-l="问题">${esc(x.title || x.key)}</td>
        <td data-l="决定">${x.state === 'plan' ? '<span class="badge info">计划修复</span>' : `<span class="badge muted">接受风险</span>${x.until ? `<span class="sub">至 ${esc(M.fmtDate(x.until))}</span>` : '<span class="sub">长期</span>'}`}</td>
        <td data-l="理由" data-i18n-skip>${esc(x.note || '')}</td><td data-l="决定人 / 时间">${esc(x.by_user)}<span class="sub">${esc(M.fmtDate(x.at))}</span></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">还没有记录。在对象详情里对问题选择“计划修复”或“接受风险”。</div>'}</div></div>
    <div class="section"><div class="section-head"><h2>已忽略（不参与评分）</h2><span class="dim sec-note">恢复后该问题重新计入评分</span></div><div class="panel table-wrap">${ig.length ? `<table class="tbl stack"><thead><tr><th>对象</th><th>问题</th><th>说明</th><th>操作人 / 时间</th><th></th></tr></thead><tbody>${
      ig.map(x=>`<tr><td data-l="对象"><button class="linkbtn" type="button" data-open="${esc(x.asset)}">${esc(name(x.asset))}</button></td>
        <td data-l="问题">${esc(x.title || x.key)}</td><td data-l="说明" data-i18n-skip>${esc(x.note || '')}</td>
        <td data-l="操作人 / 时间">${esc(x.by_user)}<span class="sub">${esc(M.fmtDate(x.at))}</span></td>
        <td><button class="btn sm" type="button" data-restore-asset="${esc(x.asset)}" data-restore-key="${esc(x.key)}">恢复评分</button></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">没有被忽略的问题</div>'}</div></div>
    <div class="section"><div class="section-head"><h2>忽略 / 恢复记录</h2></div><div class="panel table-wrap">${il.length ? `<table class="tbl stack"><thead><tr><th>对象</th><th>问题</th><th>操作</th><th>说明</th><th>操作人 / 时间</th></tr></thead><tbody>${
      il.map(x=>`<tr><td data-l="对象"><button class="linkbtn" type="button" data-open="${esc(x.asset)}">${esc(name(x.asset))}</button></td>
        <td data-l="问题">${esc(x.title || x.key)}</td>
        <td data-l="操作">${x.action === 'ignore' ? '<span class="badge muted">忽略</span>' : '<span class="badge ok">恢复评分</span>'}</td>
        <td data-l="说明" data-i18n-skip>${esc(x.note || '')}</td>
        <td data-l="操作人 / 时间">${esc(x.by_user)}<span class="sub">${esc(M.fmtDate(x.at))}</span></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">暂无忽略记录</div>'}</div></div>
    <div class="section"><div class="section-head"><h2>已修复（复查确认）</h2></div><div class="panel table-wrap">${fx.length ? `<table class="tbl stack"><thead><tr><th>对象</th><th>问题</th><th>确认时间</th></tr></thead><tbody>${
      fx.map(x=>`<tr><td data-l="对象">${esc(name(x.asset))}</td><td data-l="问题">${esc(x.title || x.key)}</td><td data-l="确认时间">${esc(M.fmtDate(x.at))}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">暂无</div>'}</div></div>`;
}

/* ---------------- 工具与设置 ---------------- */
function renderTools(body, run){
  const t = S.data.tools, c = S.data.settings;
  const jobs = t.jobs || {}, deps = t.deps || {};
  const card = (title, ok, line, hint, extra='') => `<div class="panel panel-pad sec-tool"><div class="sec-ch"><span class="badge ${ok ? 'ok' : 'muted'}">${ok ? '已就绪' : '未就绪'}</span> <b>${title}</b></div>
    <div class="sec-line">${line}</div>${extra || ''}${hint ? `<div class="dim sec-hint">${hint}</div>` : ''}</div>`;
  const jobNote = tool => {
    const j = jobs[tool]; if(!j) return '';
    const label = (j.action === 'uninstall' ? '卸载' : '安装') + (j.ok ? '成功' : '失败');
    return `<div class="sec-line sec-tool-job ${j.ok ? 'dim' : 'warn-t'}">上次操作：${esc(label)}${j.msg ? ' · ' + esc(j.msg) : ''}</div>`;
  };
  const toolBtns = (tool, present, labels) => {
    const busy = run.includes('tool:' + tool), lb = labels || ['安装', '重新安装'];
    return `<div class="sec-line sec-btns sec-tool-acts">
      <button class="btn sm${present ? '' : ' primary'}" type="button" data-act="tool-install" data-tool="${tool}" ${busy ? 'disabled' : ''}>${busy ? '处理中…' : (present ? lb[1] : lb[0])}</button>
      <button class="btn sm danger" type="button" data-act="tool-uninstall" data-tool="${tool}" ${busy || !present ? 'disabled' : ''}>${busy ? '处理中…' : '卸载'}</button></div>`;
  };
  const depBtns = (tool, present) => `<div class="sec-line sec-btns sec-tool-acts">
      <button class="btn sm${present ? '' : ' primary'}" type="button" data-act="tool-install" data-tool="${tool}" ${run.includes('tool:' + tool) ? 'disabled' : ''}>${run.includes('tool:' + tool) ? '处理中…' : (present ? '重新安装' : '安装')}</button>
      <button class="btn sm danger" type="button" data-act="tool-uninstall" data-tool="${tool}" ${run.includes('tool:' + tool) || !present ? 'disabled' : ''}>${run.includes('tool:' + tool) ? '处理中…' : '卸载'}</button></div>`;
  const oscapBtns = () => {
    const busy = run.includes('tool:openscap');
    return `<div class="sec-line sec-btns sec-tool-acts">
      <button class="btn sm" type="button" data-act="openscap-install" ${busy ? 'disabled' : ''}>${busy ? '处理中…' : '安装到 Linux 服务器'}</button>
      <button class="btn sm danger" type="button" data-act="openscap-uninstall" ${busy ? 'disabled' : ''}>${busy ? '处理中…' : '卸载'}</button></div>`;
  };
  const dbAge = t.db.age_days;
  const rl = deps.reportlab || {}, pt = deps.pdftotext || {};
  body.innerHTML = `<div class="sec-cards">
    ${card('Lynis（深度审计）', t.lynis.present, t.lynis.present ? 'Lynis ' + esc(t.lynis.version || '') : '未放置',
      `放到 <span class="mono">${esc(t.dir)}/lynis/</span>（解压官方发布包即可）。运行时复制到被检查服务器的 /var/tmp/monitor-lynis，只读审计。`,
      toolBtns('lynis', !!t.lynis.present) + jobNote('lynis'))}
    ${nodeCard(t, c, dbAge, toolBtns('trivy', !!(t.node && t.node.trivy)) + jobNote('trivy'))}
    ${grypeCard(t, c, toolBtns('grype', !!(t.grype && t.grype.present)) + jobNote('grype'))}
    ${card('Nmap（暴露面端口扫描，可选）', t.nmap && t.nmap.present, t.nmap && t.nmap.present ? 'Nmap ' + esc(t.nmap.version || '') : '未安装',
      `在监控服务器上安装（dnf / apt install nmap，或放到 <span class="mono">${esc(t.dir)}/nmap</span>）。选择 Nmap 引擎后扫描前 1000 个常用端口；未安装时自动使用内置探测。`,
      toolBtns('nmap', !!(t.nmap && t.nmap.present)) + jobNote('nmap'))}
    ${card('OpenSCAP（深度审计，可选）', true, '在被检查的服务器上运行', '在需要的 Linux 服务器上安装 openscap-scanner 和 scap-security-guide；选择 OpenSCAP 引擎后用 oscap xccdf eval 只读评估（不修复），结果按规则列出。服务器未安装时，审计结果会提示安装方法。',
      oscapBtns() + jobNote('openscap'))}
    ${card('CISA 已被利用漏洞清单（KEV）', t.kev.present, t.kev.present ? `${t.kev.count} 条 · 更新于 ${esc(M.fmtDate(t.kev.updated))}` : '未放置', `每周自动下载（cisa.gov → GitHub 镜像 → 经扫描节点），都访问不了时可手动放到 <span class="mono">${esc(t.dir)}/kev.json</span>。`)}

    </div>
    <div class="section"><div class="section-head"><h2>其他可选依赖</h2><span class="dim sec-note">可选依赖可在页面直接安装或卸载，无需登录服务器执行 pip / apt</span></div>
      <div class="sec-cards">
        ${card('PDF 报表导出（reportlab）', !!rl.present, rl.present ? '已安装' : '未安装',
          `自定义报表导出 PDF 需要 reportlab（安装到运行本服务的 Python）。未安装时仍可使用 CSV 和打印页。${rl.message ? ' ' + esc(rl.message) : ''}`,
          depBtns('reportlab', !!rl.present) + jobNote('reportlab'))}
        ${card('AI 附件 PDF 解析（pdftotext）', !!pt.present, pt.present ? 'pdftotext ' + esc(pt.version || '') : '未安装',
          '上传 PDF 附件给 AI 分析时需要 poppler-utils 提供的 pdftotext 提取文字；未安装时 PDF 附件无法提取文本。',
          depBtns('pdftotext', !!pt.present) + jobNote('pdftotext'))}
      </div></div>
    <div class="sec-line sec-btns"><button class="btn sm" type="button" data-act="node" ${run.includes('node') ? 'disabled' : ''}>${run.includes('node') ? '检测中…' : '检测扫描节点'}</button>
      <button class="btn sm" type="button" data-act="db" ${run.includes('db') || !t.trivy.present ? 'disabled' : ''}>${run.includes('db') ? '更新中…' : '立即更新漏洞库'}</button>
      <button class="btn sm" type="button" data-act="kev" ${run.includes('kev') ? 'disabled' : ''}>${run.includes('kev') ? '更新中…' : '立即更新 KEV 清单'}</button></div>
    <div class="section"><div class="section-head"><h2>自动检查计划</h2><span class="dim sec-note">页面上的手动检查和 AI 复查不受计划限制</span></div>
      <div class="panel table-wrap">${schedTable(c)}</div>
      <div class="panel panel-pad sec-set sec-black"><div class="sec-ch"><b>不检查的日期</b><span class="dim">这些日期内不做任何自动检查（如月末结账、业务高峰）</span></div>
        <div id="blackList">${(c.blackout || []).map(blackRow).join('') || ''}</div>
        <div><button class="btn sm" type="button" data-act="black-add">＋ 添加日期</button></div>
        <label class="check"><input type="checkbox" id="setMaint" ${c.skip_maint !== false ? 'checked' : ''}> 服务器处于维护窗口时不自动检查（使用“告警历史与维护”里的维护窗口）</label></div>
      <div class="panel panel-pad"><div class="sec-ch"><b>按分组设置</b><span class="dim">分组内的服务器（含子分组）默认采用；服务器详情里可单独设置，优先于分组</span></div>
        ${groupPolicy()}</div></div>
    <div class="section"><div class="section-head"><h2>扫描引擎</h2><span class="dim sec-note">可继续使用原有方案，也可改用或叠加开源扫描器；所选工具未安装时自动回到默认引擎</span></div>
      <div class="panel panel-pad sec-set">${engineRows(c, t)}</div></div>
    <div class="section"><div class="section-head"><h2>扫描设置</h2></div><div class="panel panel-pad sec-set">
      <label class="check"><input type="checkbox" id="setDb" ${c.auto_db ? 'checked' : ''}> 每天自动更新漏洞库（在扫描节点上下载，需要它能访问 Trivy 的下载源）</label>
      <label class="check"><input type="checkbox" id="setKev" ${c.kev_auto ? 'checked' : ''}> 每周自动更新 KEV 清单</label>
      <div class="sec-row"><label for="setNode">漏洞扫描节点</label><select class="input sec-node" id="setNode"><option value="">本机（监控服务器）</option>
        ${(S.data.linux || []).map(x=>`<option value="${esc(x.id)}" ${c.scan_node === x.id ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select>
        <span class="dim">Trivy 和漏洞库放在这台服务器上运行；内存小的监控服务器请选其他服务器</span></div>
      <div class="sec-row"><label for="setDir">节点上的工具目录</label><input class="input mono" id="setDir" value="${esc(c.node_dir)}"><span class="dim">选择其他服务器时使用</span></div>
      <div class="sec-row"><label for="setMem">扫描节点最低可用内存</label><input class="input" type="number" id="setMem" min="512" max="16000" value="${c.min_mem_mb}"><span>MB</span>
        <span class="dim">不足时不启动 Trivy；漏洞库较大时自动提高（漏洞库一半 + 512 MB）</span></div>
      <div class="sec-row"><label for="setLp">本机公网地址</label><input class="input mono" id="setLp" value="${esc(c.local_public)}"><span class="dim">用于扫描监控服务器自身的暴露面</span></div>
      <div><button class="btn primary" type="button" data-act="save">保存设置</button></div></div></div>`;
}

const ENG = {
  vuln: ['漏洞扫描（CVE）', [['trivy', 'Trivy（默认，原有方案）'], ['grype', 'Grype（Anchore）'], ['both', 'Trivy + Grype（合并去重）'], ['auto', '自动（用已安装的引擎）']]],
  audit: ['深度审计', [['lynis', 'Lynis（默认，原有方案）'], ['openscap', 'OpenSCAP（SCAP 安全指南）'], ['both', 'Lynis + OpenSCAP']]],
  exposure: ['外部暴露面', [['builtin', '内置探测（默认，原有方案）'], ['nmap', 'Nmap 前 1000 端口'], ['both', '内置 + Nmap']]],
};
function engineRows(c, t){
  const e = c.engines || {}, have = {grype: t.grype && t.grype.present, nmap: t.nmap && t.nmap.present};
  const note = {vuln: (e.vuln === 'grype' || e.vuln === 'both') && !have.grype ? '扫描节点上还没有 Grype' : '',
                exposure: (e.exposure === 'nmap' || e.exposure === 'both') && !have.nmap ? '监控服务器上还没有 Nmap，将使用内置探测' : ''};
  return Object.entries(ENG).map(([k, [label, opts]])=>`<div class="sec-row"><label for="eng_${k}">${label}</label>
    <select class="input sec-node" id="eng_${k}" data-eng="${k}">${opts.map(([v, n])=>`<option value="${v}" ${(e[k] || opts[0][0]) === v ? 'selected' : ''}>${n}</option>`).join('')}</select>
    ${note[k] ? `<span class="warn-t">${note[k]}</span>` : ''}</div>`).join('');
}
function grypeCard(t, c, acts){
  const g = t.grype || {}, n = t.node || {}, f = n.folder || c.node_dir;
  const ok = g.present && g.db;
  const line = g.present ? 'Grype ' + esc(g.version || '') + ' · ' + (g.db ? '漏洞库 ' + (g.updated ? esc(M.fmtDate(g.updated)) : '') : '漏洞库未下载') : '未放置（可选）';
  return `<div class="panel panel-pad sec-tool"><div class="sec-ch"><span class="badge ${ok ? 'ok' : 'muted'}">${ok ? '已就绪' : '未就绪'}</span> <b>Grype（漏洞扫描，可选）</b></div>
    <div class="sec-line">${line}</div>${acts || ''}
    <div class="dim sec-hint">与 Trivy 读取同一份软件包清单（SBOM），可单独使用或与 Trivy 合并去重。放到扫描节点的 <span class="mono">${esc(f)}/grype</span>，漏洞库在 <span class="mono">${esc(f)}/grype-db/</span>（“立即更新漏洞库”会一并下载）。</div></div>`;
}
function nodeCard(t, c, dbAge, acts){
  const n = t.node || {}, ok = n.trivy && t.db.present && !n.error;
  const name = n.node ? (n.node_name || n.node) : '本机（监控服务器）';
  const mem = n.mem_avail != null ? `可用内存 ${n.mem_avail} MB / 共 ${n.mem_total} MB，扫描需要 ${n.need} MB` : '';
  const line = n.error ? esc(n.message || n.error) : [n.trivy ? 'Trivy ' + esc(n.version || '') : '未放置 Trivy',
    t.db.present ? '漏洞库 ' + (t.db.updated ? esc(M.fmtDate(t.db.updated)) : '') + (dbAge != null ? `（${dbAge} 天前）` : '') : '漏洞库未放置'].join(' · ');
  const low = n.mem_avail != null && n.need && n.mem_avail < n.need;
  return `<div class="panel panel-pad sec-tool"><div class="sec-ch"><span class="badge ${ok && !low ? 'ok' : n.error || low ? 'warn' : 'muted'}">${ok && !low ? '已就绪' : low ? '内存不足' : '未就绪'}</span> <b>Trivy（漏洞扫描）</b></div>
    <div class="sec-line">扫描节点：${esc(name)}</div><div class="sec-line">${line}</div>${mem ? `<div class="sec-line${low ? ' warn-t' : ''}">${mem}</div>` : ''}${acts || ''}
    <div class="dim sec-hint">节点上放 <span class="mono">${esc(n.folder || c.node_dir)}/trivy</span> 和漏洞库 <span class="mono">${esc(n.folder || c.node_dir)}/trivy-cache/db/</span>。被检查的服务器只读取软件包清单，不安装任何东西；扫描结果在节点上压缩后才传回。${dbAge != null && dbAge > 7 ? '<br><b class="warn-t">漏洞库已超过 7 天，结果可能不完整。</b>' : ''}</div></div>`;
}

function openscapDialog(action){
  const list = S.data.linux_targets || (S.data.linux || []).map(x=>({id:x.id, name:x.name, conn_type:'ssh'}));
  if(!list.length){ M.toast('还没有可操作的 Linux 服务器', 'err'); return; }
  const rows = list.map(s=>`<label class="check" style="display:flex;gap:6px;align-items:center;padding:3px 0"><input type="checkbox" data-oscap-target value="${esc(s.id)}" checked><span>${esc(s.name)}${s.conn_type === 'local' ? '（本机）' : ''}</span><span class="dim mono">${esc(s.id)}</span></label>`).join('');
  M.dialog({title:(action === 'install' ? '安装' : '卸载') + ' OpenSCAP', html:
    `<p class="dim" style="margin:0 0 8px">选择要${action === 'install' ? '安装' : '卸载'} OpenSCAP 的 Linux 服务器（需要 root 权限与可用软件源；个别服务器可能因软件源不可用而失败）。</p><div style="max-height:280px;overflow:auto">${rows}</div>`,
    buttons:[{label:'取消'},
      {label: action === 'install' ? '开始安装' : '开始卸载', cls: action === 'install' ? 'primary' : 'danger', onClick: async d=>{
         const ids = [...d.body.querySelectorAll('[data-oscap-target]:checked')].map(x=>x.value);
         if(!ids.length){ M.toast('请至少选择一台服务器', 'err'); return; }
         try{
           await M.api('/api/admin/security/tools', {tool:'openscap', action, servers: ids});
           d.close(); M.toast('已开始，完成后自动刷新'); load();
         }catch(e){ if(!(e instanceof M.AuthError)) M.toast(e.message, 'err'); }
      }}]});
}

/* ---------------- 自动检查计划（v2.15.2） ---------------- */
const SK = [['baseline','基线检查','轻量，几秒'], ['lynis','深度审计（Lynis）','较重，每台约 4 分钟'],
  ['vuln','漏洞扫描（Trivy）','在扫描节点运行，每台约 1 分钟'], ['exposure','外部暴露面','从监控服务器探测，约半分钟']];
const WD = ['一','二','三','四','五','六','日'];
const FREQ = {daily:'每天', weekly:'每周', monthly:'每月', manual:'仅手动'};
function schedTable(c){
  const nx = S.data.next || {};
  return `<table class="tbl stack sec-sched"><thead><tr><th>检查</th><th>频率</th><th>哪几天</th><th>时段</th><th>下次可运行</th></tr></thead><tbody>${SK.map(([k, label, hint])=>{
    const x = c.schedule[k];
    return `<tr data-k="${k}" data-mode="${x.mode}"><td data-l="检查"><b>${label}</b><span class="sub">${hint}</span></td>
      <td data-l="频率"><select class="input" data-sk="${k}" data-f="mode" aria-label="频率">${Object.entries(FREQ).map(([v, n])=>`<option value="${v}" ${x.mode === v ? 'selected' : ''}>${n}</option>`).join('')}</select></td>
      <td data-l="哪几天"><span class="sk-daily dim">每天</span><span class="sk-weekly sec-wd">${WD.map((d, i)=>`<label><input type="checkbox" data-sk="${k}" data-wd="${i}" ${x.days.includes(i) ? 'checked' : ''}><span>周${d}</span></label>`).join('')}</span>
        <span class="sk-monthly nowrap">每月 <input class="input sm" type="number" min="1" max="28" data-sk="${k}" data-f="mday" value="${x.mday}" aria-label="每月几号"> 号</span><span class="sk-manual dim">不自动运行</span></td>
      <td data-l="时段"><span class="nowrap sk-time"><input class="input sm" type="number" min="0" max="23" data-sk="${k}" data-f="start" value="${x.start}" aria-label="开始时间"> 点 –
        <input class="input sm" type="number" min="1" max="24" data-sk="${k}" data-f="end" value="${x.end}" aria-label="结束时间"> 点</span></td>
      <td data-l="下次可运行">${x.mode === 'manual' ? '<span class="dim">仅手动</span>' : nx[k] ? esc(M.fmtDate(nx[k])) : '<span class="dim">62 天内没有可运行的时段</span>'}</td></tr>`;
  }).join('')}</tbody></table>`;
}
function readSched(){
  const out = {};
  SK.forEach(([k])=>{
    const q = f => S.el.querySelector(`[data-sk="${k}"][data-f="${f}"]`);
    out[k] = {mode:q('mode').value, mday:+q('mday').value, start:+q('start').value, end:+q('end').value,
      days:[...S.el.querySelectorAll(`[data-sk="${k}"][data-wd]:checked`)].map(x=>+x.dataset.wd)};
  });
  return out;
}
function blackRow(r){
  return `<div class="sec-brow"><input class="input" type="date" data-b="from" value="${esc(r.from)}" aria-label="开始日期"><span>至</span>
    <input class="input" type="date" data-b="to" value="${esc(r.to)}" aria-label="结束日期">
    <input class="input" data-b="note" value="${esc(r.note || '')}" aria-label="说明" maxlength="60">
    <button class="btn sm" type="button" data-act="black-del">删除</button></div>`;
}
function readBlack(){
  return [...S.el.querySelectorAll('#blackList .sec-brow')].map(r=>({from:r.querySelector('[data-b=from]').value,
    to:r.querySelector('[data-b=to]').value || r.querySelector('[data-b=from]').value, note:r.querySelector('[data-b=note]').value.trim()}))
    .filter(x=>x.from);
}
const POL = {'':'跟随计划', weekly:'每周最多一次', monthly:'每月最多一次', manual:'仅手动'};
const PK = [['baseline','基线检查'], ['lynis','深度审计'], ['vuln','漏洞扫描']];
function polSelect(attr, k, v){
  return `<select class="input sm" ${attr} data-pk="${k}" aria-label="${PK.find(x=>x[0] === k)[1]}">${Object.entries(POL).map(([x, n])=>`<option value="${x}" ${v === x ? 'selected' : ''}>${n}</option>`).join('')}</select>`;
}
function groupPolicy(){
  const gs = S.data.groups || [], pol = (S.data.policy || {}).groups || {};
  if(!gs.length) return '<div class="dim sec-none">还没有分组（在“分组与权限”中建立）</div>';
  return `<table class="tbl stack sec-gpol"><thead><tr><th>分组</th>${PK.map(x=>`<th>${x[1]}</th>`).join('')}</tr></thead><tbody>${gs.map(g=>{
    const p = pol[String(g.id)] || {};
    return `<tr data-gid="${g.id}"><td data-l="分组" data-i18n-skip>${esc(g.path)}</td>${PK.map(([k, n])=>`<td data-l="${n}">${polSelect('data-gpol', k, p[k] || '')}</td>`).join('')}</tr>`;
  }).join('')}</tbody></table>`;
}
async function saveGroupPolicy(tr){
  const body = {target:'group:' + tr.dataset.gid};
  tr.querySelectorAll('[data-pk]').forEach(x=>{ body[x.dataset.pk] = x.value; });
  if(await guard(()=>M.api('/api/admin/security/policy', body))){ M.toast('已保存'); load(); }
}

/* ---------------- 事件 ---------------- */
async function onClick(e){
  const t = e.target.closest('button, tr[data-asset]'); if(!t || !S.el.contains(t)) return;
  if(t.closest('#secTabs') && t.dataset.tab){ S.tab = t.dataset.tab; S.el.querySelector('#secBody').innerHTML = ''; return render(); }
  if(t.dataset.open || (t.tagName === 'TR' && !e.target.closest('button'))) return openDetail(t.dataset.open || t.dataset.asset);
  if(t.dataset.restoreAsset){
    const found = (S.data.ignored || []).find(x=>x.asset === t.dataset.restoreAsset && x.key === t.dataset.restoreKey) || {};
    if(await guard(()=>M.api('/api/admin/security/state', {asset:t.dataset.restoreAsset, key:t.dataset.restoreKey, state:'', title:found.title || ''}), t)){
      M.toast('已恢复，重新计入评分'); load();
    }
    return;
  }
  const act = t.dataset.act;
  if(act === 'black-add'){ S.el.querySelector('#blackList').insertAdjacentHTML('beforeend', blackRow({from:'', to:'', note:''})); return; }
  if(act === 'black-del'){ t.closest('.sec-brow').remove(); return; }
  if(act === 'exposure' || act === 'db' || act === 'kev' || act === 'node'){
    if(await guard(()=>M.api('/api/admin/security/run', {kind:act}), t)){ M.toast('已开始，完成后自动刷新'); load(); }
  }else if(act === 'tool-install' || act === 'tool-uninstall'){
    const tool = t.dataset.tool || '', action = act === 'tool-install' ? 'install' : 'uninstall';
    if(action === 'uninstall'){
      const warn = {lynis:'将删除 Lynis 目录', trivy:'将删除扫描节点上的 Trivy 二进制和漏洞库缓存',
        grype:'将删除扫描节点上的 Grype 二进制和漏洞库缓存', nmap:'将卸载 Nmap',
        reportlab:'将卸载 PDF 报表依赖 reportlab', pdftotext:'将卸载 poppler-utils（pdftotext）'}[tool] || '确定卸载？';
      if(!await M.confirmDlg('卸载确认', esc(warn) + '，确定继续？', '卸载', true)) return;
    }
    if(await guard(()=>M.api('/api/admin/security/tools', {tool, action}), t)){
      M.toast(action === 'install' ? '已开始安装，完成后自动刷新' : '已开始卸载，完成后自动刷新'); load();
    }
  }else if(act === 'openscap-install' || act === 'openscap-uninstall'){
    openscapDialog(act === 'openscap-install' ? 'install' : 'uninstall');
  }else if(act === 'all-baseline'){                // 2.52.1：一个后台批任务逐台检查（原来并发请求大多被拒）
    const r = await guard(()=>M.api('/api/admin/security/run', {kind:'baseline-all'}), t);
    if(r){ M.toast(`已开始检查 ${r.total} 台，完成后自动刷新`); load(); }
  }else if(act === 'save'){
    const q = s => S.el.querySelector(s);
    const body = {auto_db:q('#setDb').checked, kev_auto:q('#setKev').checked, min_mem_mb:+q('#setMem').value,
      local_public:q('#setLp').value.trim(), scan_node:q('#setNode').value, node_dir:q('#setDir').value.trim(),
      schedule:readSched(), blackout:readBlack(), skip_maint:q('#setMaint').checked,
      engines:Object.fromEntries([...S.el.querySelectorAll('[data-eng]')].map(x=>[x.dataset.eng, x.value]))};
    if(await guard(()=>M.api('/api/admin/security/settings', body), t)){ M.toast('已保存'); load(); }
  }
}
function onInput(e){
  if(e.target.matches && e.target.matches('[data-sk][data-f=mode]')){ e.target.closest('tr').dataset.mode = e.target.value; return; }
  if(e.target.matches && e.target.matches('[data-gpol]')){ if(e.type === 'change') saveGroupPolicy(e.target.closest('tr')); return; }
  if(e.target.id === 'secQ'){ S.q = e.target.value.trim().toLowerCase(); render(); }
  else if(e.target.id === 'secKind'){ S.kind = e.target.value; render(); }
  else if(e.target.id === 'secGrp'){ S.grp = e.target.value; render(); }
}
document.addEventListener('keydown', e=>{
  if((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('#secAssets tr[data-asset]')){ e.preventDefault(); openDetail(e.target.dataset.asset); }
});
})();
