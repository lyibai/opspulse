'use strict';
/* =====================================================================
 * 云资源 #/cloud（1.6.2）
 *   阿里云 / 腾讯云 / 百度智能云 / 火山引擎 / AWS / Azure / 甲骨文云 / 通用模板：
 *   总览（资源、费用、到期、闲置、账号健康）· 资源（筛选、趋势、启动 / 停止 / 重启）· 费用（6 个月）·
 *   云账号（只填凭据引用，不填密钥）· 模板（内置 / 复制修改 / AI 起草，先校验再保存）· 操作记录
 *   GET /api/cloud, /api/cloud/resources, /api/cloud/billing, /api/cloud/trend, /api/cloud/templates/…, /api/cloud/ops
 *   POST /api/cloud/accounts, /api/cloud/accounts/<id>/(delete|refresh), /api/cloud/test, /api/cloud/templates[/preview],
 *        /api/cloud/templates/<id>/delete, /api/cloud/action
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const C = {el: null, tab: 'overview', data: null, res: null, bill: null, ops: null, q: '', prov: '', status: '', acc: '', timer: null};
const ST = {running: ['运行中', 'ok'], stopped: ['已停止', 'muted'], starting: ['启动中', 'warn'], stopping: ['停止中', 'warn'],
            error: ['异常', 'err'], unknown: ['未知', 'muted']};
const HEALTH = {ok: ['正常', 'ok'], error: ['连接失败', 'err'], stale: ['数据过期', 'warn'], pending: ['等待首次采集', 'muted'], disabled: ['已停用', 'muted']};
const ACT = {start: '启动', stop: '停止', reboot: '重启'};
const ORIGIN = {builtin: '内置', manual: '手工', builtin_copy: '内置副本', ai_generated: 'AI 起草'};
const PCOLOR = {aliyun: '#ff6a00', tencent: '#0052d9', baidu: '#2932e1', volcengine: '#1664ff', aws: '#ff9900', azure: '#0078d4', oci: '#c74634', generic: '#64748b'};

const EN = () => !!(window.I18N && window.I18N.lang === 'en');
const tt = (zh, en) => EN() ? en : zh;
function provName(k){ const p = (C.data && C.data.providers || []).find(x => x.key === k); return p ? (EN() ? p.en : p.zh) : k; }
const ST_EN = {running: 'Running', stopped: 'Stopped', starting: 'Starting', stopping: 'Stopping', error: 'Error', unknown: 'Unknown'};
function stText(k){ return EN() ? (ST_EN[k] || k) : (ST[k] || [k])[0]; }
function badge(map, k){ const v = map[k] || [k, 'muted']; return `<span class="badge ${v[1]}">${esc(v[0])}</span>`; }
function money(v, cur){ return v == null ? '—' : (cur ? esc(cur) + ' ' : '') + Number(v).toLocaleString('en-AU', {minimumFractionDigits: 2, maximumFractionDigits: 2}); }
function pct(v){ return v == null ? '<span class="dim">—</span>' : `<span class="${v >= 90 ? 'an-err' : v >= 75 ? 'an-warn' : ''}">${v.toFixed(1)}%</span>`; }
function dot(k){ return `<i class="cl-dot" style="background:${PCOLOR[k] || '#64748b'}"></i>`; }

async function load(full){
  try{
    if(full || !C.data) C.data = await M.api('/api/cloud');
    if(C.tab === 'resources' || C.tab === 'overview') C.res = (await M.api('/api/cloud/resources')).resources;
    if(C.tab === 'billing') C.bill = await M.api('/api/cloud/billing?months=6');
    if(C.tab === 'ops' && M.isAdmin()) C.ops = (await M.api('/api/cloud/ops')).ops;
  }catch(e){ if(e instanceof M.AuthError) return M.handleError(e); C.err = e.message; }
  render();
}

function tabs(){
  const t = [['overview', '总览'], ['resources', '资源'], ['billing', '费用']];
  if(M.isAdmin()) t.push(['accounts', '云账号'], ['templates', '模板'], ['ops', '操作记录']);
  return `<div class="seg" id="clTabs">${t.map(x => `<button type="button" data-t="${x[0]}" class="${C.tab === x[0] ? 'active' : ''}">${x[1]}</button>`).join('')}</div>`;
}

function render(){
  const el = C.el; if(!el) return;
  if(C.err && !C.data){ el.innerHTML = `<div class="empty">${esc(C.err)}</div>`; return; }
  if(!C.data){ el.innerHTML = '<div class="empty">加载中…</div>'; return; }
  const body = {overview: overview, resources: resources, billing: billingView, accounts: accounts, templates: templates, ops: opsView}[C.tab] || overview;
  el.innerHTML = `<div class="section"><div class="section-head">${tabs()}<div class="tools">
      ${M.isAdmin() && C.tab === 'accounts' ? '<button class="btn primary" type="button" id="clAdd">添加云账号</button>' : ''}
      ${M.isAdmin() && C.tab === 'templates' ? '<button class="btn" type="button" id="clTplNew">新建模板</button>' : ''}
      <button class="btn" type="button" id="clReload">刷新</button></div></div>${body()}</div>`;
  setTimeout(() => cardLabels(el), 0);
}
/* 1.6.3: phone layout turns table rows into cards; each cell gets its column title (after the page translator ran) */
function cardLabels(el){
  el.querySelectorAll('table.cl-tbl').forEach(t => {
    const h = [...t.querySelectorAll('thead th')].map(th => th.textContent.trim());
    t.querySelectorAll('tbody tr').forEach(tr => [...tr.children].forEach((td, i) => { if(h[i] && i) td.dataset.l = h[i]; else delete td.dataset.l; }));
  });
}

/* ---------------- 总览 ---------------- */
function overview(){
  const o = C.data.overview, accs = C.data.accounts;
  if(!accs.length) return empty();
  const st = o.status || {}, tot = Object.entries(o.month_totals || {});
  const prov = (o.providers || []).map(p => `<div class="cl-prov">${dot(p.provider)}<b>${esc(p.name)}</b>
      <span class="dim">${p.running} / ${p.resources} 运行 · ${p.regions.length} 个地域</span></div>`).join('');
  const list = (rows, f) => rows.length ? `<ul class="cl-list">${rows.map(f).join('')}</ul>` : '<div class="dim cl-none">无</div>';
  return `${dupBanner()}<div class="kpis">
    <div class="kpi"><div class="label">云账号</div><div class="value">${o.accounts}${o.accounts_bad ? ` <small class="an-err">${o.accounts_bad} 个异常</small>` : ''}</div><div class="dim cl-sub">${accs.map(a => esc(provName(a.provider))).filter((v, i, x) => x.indexOf(v) === i).join(' · ')}</div></div>
    <div class="kpi"><div class="label">云资源</div><div class="value">${o.resources}</div><div class="dim cl-sub">运行 ${st.running || 0} · 停止 ${st.stopped || 0}${st.error ? ` · <span class="an-err">异常 ${st.error}</span>` : ''}</div></div>
    <div class="kpi"><div class="label">本月费用</div><div class="value cl-money">${tot.length ? tot.map(([c, v]) => money(v, c)).join('<br>') : '—'}</div><div class="dim cl-sub">${o.over_budget.length ? `<span class="an-warn">${o.over_budget.length} 个账号接近或超出预算</span>` : '均在预算内'}</div></div>
    <div class="kpi"><div class="label">30 天内到期</div><div class="value">${o.expiring.length}</div><div class="dim cl-sub">闲置资源 ${o.idle.length} 个（CPU 长期很低，或磁盘未挂载、公网 IP 未绑定）</div></div></div>
  <div class="cl-grid">
    <div class="panel cl-card"><h3>各家云</h3>${prov || '<div class="dim cl-none">无</div>'}</div>
    <div class="panel cl-card"><h3>账号健康</h3>${list(o.health, h => `<li>${dot(h.provider)}<b data-i18n-skip>${esc(h.name)}</b> ${badge(HEALTH, h.health)}
        ${h.error ? `<div class="dim cl-err" data-i18n-skip>${esc(h.error)}</div>` : h.warning ? `<div class="dim cl-warn" data-i18n-skip>⚠ ${esc(h.warning)}</div>` : ''}</li>`)}</div>
    <div class="panel cl-card"><h3>CPU 较高</h3>${list(o.hot, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.account)}</span><span class="cl-r">${r.idle_why === 'unused' ? esc(tt(r.type_name, r.type_name_en) + ' · ' + tt('未使用', 'unused')) : pct(r.cpu)}</span></li>`)}</div>
    <div class="panel cl-card"><h3>即将到期</h3>${list(o.expiring, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.account)}</span><span class="cl-r ${r.days_left <= 3 ? 'an-err' : r.days_left <= 15 ? 'an-warn' : ''}">${r.days_left} 天</span></li>`)}</div>
    <div class="panel cl-card"><h3>闲置资源（可考虑降配或释放）</h3>${list(o.idle, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.spec || '')}</span><span class="cl-r">${pct(r.cpu)}</span></li>`)}</div>
    <div class="panel cl-card"><h3>预算</h3>${list(o.over_budget, b => `<li>${dot(b.provider)}<b data-i18n-skip>${esc(b.account)}</b><span class="cl-r ${b.budget_pct >= 100 ? 'an-err' : 'an-warn'}">${b.budget_pct}%</span></li>`)}</div>
  </div>`;
}
function empty(){
  return `<div class="panel cl-empty"><h3>还没有云账号</h3>
    <p>添加阿里云、腾讯云、百度智能云、火山引擎、AWS、Azure、甲骨文云账号，或用通用模板接入私有云，即可在这里看到云服务器、数据库、费用和到期提醒，并在数字孪生的“多云”布局中显示。</p>
    <p class="dim">在“添加云账号”里直接填写 API 密钥即可，密钥加密保存，页面和接口都不会再显示明文；也可以引用服务器上的凭据。建议使用只读子账号，需要启动 / 停止时再单独授权。添加后可以选择监控哪些资源。</p>
    ${M.isAdmin() ? '<button class="btn primary" type="button" id="clAdd">添加云账号</button>' : ''}</div>`;
}

/* ---------------- 资源 ---------------- */
function resRows(){
  const q = C.q.trim().toLowerCase();
  return (C.res || []).filter(r => (!C.prov || r.provider === C.prov) && (!C.status || r.status === C.status || (C.status === 'idle' && r.idle))
    && (!C.acc || String(r.account_id) === C.acc) && (!C.mon || (C.mon === 'on') === !!r.mon)
    && (!q || [r.name, r.res_id, r.ip_private, r.ip_public, r.spec, r.region].join(' ').toLowerCase().includes(q)));
}
function resources(){
  const list = resRows(), provs = [...new Set((C.res || []).map(r => r.provider))];
  return `<div class="cl-filters"><input class="input" id="clQ" placeholder="搜索名称 / ID / IP / 规格" value="${esc(C.q)}" style="width:220px">
      <select class="input" id="clProv"><option value="">全部云厂商</option>${provs.map(p => `<option value="${p}" ${p === C.prov ? 'selected' : ''}>${esc(provName(p))}</option>`).join('')}</select>
      <select class="input" id="clAcc"><option value="">全部账号</option>${C.data.accounts.map(a => `<option value="${a.id}" ${String(a.id) === C.acc ? 'selected' : ''} data-i18n-skip>${esc(a.name)}</option>`).join('')}</select>
      <select class="input" id="clSt"><option value="">全部状态</option>${['running', 'stopped', 'error', 'idle'].map(s => `<option value="${s}" ${s === C.status ? 'selected' : ''}>${s === 'idle' ? '闲置' : ST[s][0]}</option>`).join('')}</select>
      <select class="input" id="clMon"><option value="">监控与未监控</option><option value="on" ${C.mon === 'on' ? 'selected' : ''}>仅已监控</option><option value="off" ${C.mon === 'off' ? 'selected' : ''}>仅未监控</option></select>
      <span class="dim">${list.length} 个</span>
      ${M.isAdmin() && (C.res || []).length ? '<button class="btn sm" type="button" id="clPick">选择监控的资源</button>' : ''}</div>
    ${dupBanner()}
    <div class="panel"><div class="tbl-wrap"><table class="tbl cl-tbl cl-restbl"><thead><tr><th>名称</th><th>云 / 账号</th><th>地域</th><th>状态</th><th>规格</th>
      <th class="num">CPU</th><th class="num">内存</th><th>IP</th><th class="num">到期</th><th></th></tr></thead><tbody>
      ${list.length ? list.map(r => `<tr data-a="${r.account_id}" data-r="${esc(r.res_id)}" tabindex="0" class="cl-row${r.mon ? '' : ' cl-off'}">
        <td class="cl-name"><b data-i18n-skip>${esc(r.name)}</b>${r.idle ? ' <span class="badge muted">闲置</span>' : ''}${r.mon ? '' : ' <span class="badge muted">未监控</span>'}${r.dup ? ` <span class="badge ${r.dup_open ? 'warn' : 'muted'}" title="${esc(r.dup.what || '')}">${esc(tt('与手动对象重复', 'Also a manual object'))}：<span data-i18n-skip>${esc(r.dup.name)}</span></span>` : ''}<div class="dim mono cl-id">${esc(r.res_id)}</div></td>
        <td>${dot(r.provider)}${esc(provName(r.provider))}<div class="dim" data-i18n-skip>${esc(r.account)}</div></td>
        <td class="mono">${esc(r.region)}</td><td>${badge(ST, r.status)}</td>
        <td class="mono">${esc(r.spec || '')}<div class="dim">${r.cpus ? r.cpus + ' vCPU' : ''}${r.mem_gb ? ' · ' + r.mem_gb + ' GB' : ''}</div></td>
        <td class="num">${pct(r.cpu)}</td><td class="num">${pct(r.mem)}</td>
        <td class="mono cl-ip">${esc(r.ip_private || '')}${r.ip_public ? '<br>' + esc(r.ip_public) : ''}</td>
        <td class="num">${r.days_left == null ? '<span class="dim">按量</span>' : `<span class="${r.days_left <= 3 ? 'an-err' : r.days_left <= 15 ? 'an-warn' : ''}">${r.days_left} 天</span>`}</td>
        <td class="cl-acts">${M.isAdmin() ? (r.can || []).map(a => `<button class="btn sm${a === 'start' ? '' : ' danger-ghost'}" type="button" data-act="${a}"
            ${(a === 'start' && r.status === 'running') || (a !== 'start' && r.status !== 'running') ? 'disabled' : ''}>${ACT[a]}</button>`).join('') : ''}
          ${r.console_url ? `<a class="btn sm" href="${esc(r.console_url)}" target="_blank" rel="noopener noreferrer">控制台</a>` : ''}</td></tr>`).join('')
        : '<tr><td colspan="10" class="empty">没有符合条件的资源</td></tr>'}</tbody></table></div></div>`;
}

function dupBanner(){
  const open = (C.res || []).filter(r => r.dup_open);
  if(!M.isAdmin() || !open.length) return '';
  return `<div class="callout warn cl-dupbar"><span>${esc(tt('有 ' + open.length + ' 个云资源和手动添加的监控对象是同一台机器，要用云监控替换手动对象，还是两者都保留？',
      open.length + ' cloud resource(s) are the same machine as a manually added monitoring object. Replace the manual object with cloud monitoring, or keep both?'))}</span>
    <button class="btn sm" type="button" id="clDup">${esc(tt('逐个处理', 'Review'))}</button></div>`;
}

/* 1.6.3: choose which resources to monitor; settle overlaps with manual objects */
function pickDialog(aid, onlyDups){
  let rows = (C.res || []).filter(r => (!aid || String(r.account_id) === String(aid)) && (!onlyDups || r.dup));
  if(onlyDups) rows = rows.filter(r => r.dup_open).concat(rows.filter(r => !r.dup_open));
  if(!rows.length){ M.toast(tt('还没有采集到资源，稍后再试', 'No resources collected yet; try again shortly')); return; }
  const groups = {};
  const tn = r => tt(r.type_name, r.type_name_en) || (r.type || '-').toUpperCase();
  rows.forEach(r => (groups[r.type || '-'] = groups[r.type || '-'] || []).push(r));
  const key = r => r.account_id + '|' + r.res_id;
  const dupSel = r => r.dup ? `<select class="input sm cl-dupsel" data-k="${esc(key(r))}">
      <option value="">${esc(tt('请选择…', 'Choose…'))}</option>
      <option value="replace" ${r.dup_choice === 'replace' && !r.dup_open ? 'selected' : ''}>${esc(tt('用云监控替换（停用手动对象）', 'Replace (disable the manual object)'))}</option>
      <option value="both" ${r.dup_choice === 'both' && !r.dup_open ? 'selected' : ''}>${esc(tt('两者都保留', 'Keep both'))}</option></select>
      <div class="dim cl-dupinfo">${esc(tt(r.dup.kind === 'site' ? '网站监控' : '监控对象', r.dup.kind === 'site' ? 'Website check' : 'Monitoring object'))}：<span data-i18n-skip>${esc(r.dup.name)} · ${esc(r.dup.what || '')}</span>${r.dup.enabled ? '' : ` <span class="badge muted">${esc(tt('已停用', 'disabled'))}</span>`}</div>` : '';
  const html = `<p class="dim">${esc(tt('勾选的资源会采集指标并产生告警（CPU、到期、状态异常），也会显示在数字孪生和云资源大屏上；未勾选的仍会列出，但不采集指标、不告警。',
      'Ticked resources get metrics and alerts (CPU, expiry, failures) and appear in the digital twin and the cloud big screen; unticked ones are still listed but not measured or alerted on.'))}</p>
    <div class="cl-pickbar"><button class="btn sm" type="button" data-all="1">${esc(tt('全选', 'Select all'))}</button><button class="btn sm" type="button" data-all="0">${esc(tt('全不选', 'Select none'))}</button>
      <button class="btn sm" type="button" data-all="run">${esc(tt('只选运行中', 'Running only'))}</button><span class="dim" id="pkN"></span></div>
    <div class="callout warn" id="pkRep" hidden></div>
    <div class="cl-pick">${Object.entries(groups).map(([t, list]) => `<div class="cl-pickgrp"><h4><label><input type="checkbox" data-grp="${esc(t)}"> <span data-i18n-skip>${esc(tn(list[0]))}</span> <span class="dim">(${list.length})</span></label></h4>
      ${list.map(r => `<div class="cl-pickrow ${r.dup_open ? 'dup' : ''}"><label class="cl-pickmain"><input type="checkbox" data-k="${esc(key(r))}" data-g="${esc(t)}" data-run="${r.status === 'running' ? 1 : 0}" ${r.mon ? 'checked' : ''}>
        <span class="cl-pickname"><b data-i18n-skip>${esc(r.name)}</b> ${badge(ST, r.status)}<span class="dim mono" data-i18n-skip>${esc([r.region, r.ip_public || r.ip_private, r.spec].filter(Boolean).join(' · '))}</span></span></label>${dupSel(r)}</div>`).join('')}</div>`).join('')}</div>`;
  const d = M.dialog({title: tt('选择要监控的云资源', 'Choose cloud resources to monitor'), wide: true, html, ai: true, buttons: [{label: '取消'},
    {label: '保存', cls: 'primary', onClick: async (dd, btn) => {
      const items = rows.map(r => { const k = key(r), cb = dd.body.querySelector(`input[data-k="${CSS.escape(k)}"]`), sel = dd.body.querySelector(`select[data-k="${CSS.escape(k)}"]`);
        const o = {account_id: r.account_id, res_id: r.res_id, monitored: !!(cb && cb.checked)}; if(sel && sel.value) o.dup = sel.value; return o; });
      btn.disabled = true;
      try{ const r = await M.api('/api/cloud/monitor', {items}); dd.close();
        M.toast(tt('已保存：监控 ' + r.on + ' 个' + (r.replaced ? '，替换 ' + r.replaced + ' 个手动对象' : '') + (r.both ? '，两者保留 ' + r.both + ' 个' : ''),
          'Saved: ' + r.on + ' monitored' + (r.replaced ? ', ' + r.replaced + ' manual object(s) replaced' : '') + (r.both ? ', ' + r.both + ' kept both' : '')));
        load(true); }
      catch(e){ btn.disabled = false; M.toast(e.message, 'err'); } }}]});
  const cnt = () => { const all = d.body.querySelectorAll('input[data-k]'), on = d.body.querySelectorAll('input[data-k]:checked');
    d.body.querySelector('#pkN').textContent = tt('已选 ' + on.length + ' / ' + all.length, on.length + ' / ' + all.length + ' selected');
    const rep = [...d.body.querySelectorAll('select.cl-dupsel')].filter(x => x.value === 'replace').length, rb = d.body.querySelector('#pkRep');
    rb.hidden = !rep;
    rb.textContent = tt('保存后将停用 ' + rep + ' 个手动添加的监控对象 / 网站检查（不删除，可以在监控对象里重新启用），改由云监控采集。',
      'Saving disables ' + rep + ' manually added monitoring object(s) / website check(s) (not deleted; you can re-enable them); cloud monitoring takes over.');
    d.body.querySelectorAll('input[data-grp]').forEach(g => { const m = [...d.body.querySelectorAll(`input[data-g="${CSS.escape(g.dataset.grp)}"]`)];
      g.checked = m.every(x => x.checked); g.indeterminate = !g.checked && m.some(x => x.checked); }); };
  d.body.addEventListener('change', e => {
    if(e.target.dataset.grp != null) d.body.querySelectorAll(`input[data-g="${CSS.escape(e.target.dataset.grp)}"]`).forEach(x => x.checked = e.target.checked);
    if(e.target.classList.contains('cl-dupsel') && e.target.value === 'replace'){ const cb = d.body.querySelector(`input[data-k="${CSS.escape(e.target.dataset.k)}"]`); if(cb) cb.checked = true; }
    cnt(); });
  d.body.addEventListener('click', e => { const b = e.target.closest('[data-all]'); if(!b) return;
    d.body.querySelectorAll('input[data-k]').forEach(x => x.checked = b.dataset.all === '1' || (b.dataset.all === 'run' && x.dataset.run === '1')); cnt(); });
  cnt();
}
C.pickAfterSave = async (id) => {
  if(!id) return;
  M.toast(tt('正在首次采集资源（地域留空时会并行查遍所有地域，通常 1 分钟内）…', 'Collecting resources for the first time (blank regions: every region is checked in parallel, usually within a minute)…'));
  try{ const r = await M.api('/api/cloud/accounts/' + id + '/refresh', {});
    if(!r.ok){ M.toast(tt('首次采集失败：', 'First collection failed: ') + r.error, 'err'); return; } }
  catch(e){ M.toast(e.message, 'err'); return; }
  C.res = (await M.api('/api/cloud/resources')).resources;
  pickDialog(id);
};

function spark(points, key, max){
  const v = points.map(p => p[key]).filter(x => x != null);
  if(v.length < 2) return '<div class="dim">数据不足（每次采集记录一个点）</div>';
  const W = 520, H = 90, mx = max || Math.max(...v, 1), n = points.length;
  const xy = points.map((p, i) => p[key] == null ? null : [i * W / (n - 1), H - 4 - (p[key] / mx) * (H - 10)]).filter(Boolean);
  const d = xy.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  return `<svg viewBox="0 0 ${W} ${H}" class="cl-spark" preserveAspectRatio="none"><path d="${d} L${W} ${H} L0 ${H}Z" class="fill"/><path d="${d}" class="line"/></svg>`;
}
async function detail(aid, rid){
  const r = (C.res || []).find(x => String(x.account_id) === String(aid) && x.res_id === rid); if(!r) return;
  const d = M.dialog({title: r.name, wide: true, html: '<div class="empty">加载中…</div>'});
  let pts = [];
  try{ pts = (await M.api('/api/cloud/trend?account=' + aid + '&res=' + encodeURIComponent(rid) + '&hours=24')).points; }catch(e){}
  const kv = [['ID', r.res_id], ['类型', (tt(r.type_name, r.type_name_en) || r.type) + (r.type ? ' (' + r.type + ')' : '')], ['云 / 账号', provName(r.provider) + ' · ' + r.account], ['地域 / 可用区', r.region + ' / ' + (r.zone || '—')],
              ['状态', stText(r.status) + (r.raw_status && r.raw_status !== r.status ? ' (' + r.raw_status + ')' : '')],
              ['规格', (r.spec || '—') + (r.cpus ? ' · ' + r.cpus + ' vCPU' : '') + (r.mem_gb ? ' · ' + r.mem_gb + ' GB' : '')],
              ['内网 / 公网 IP', (r.ip_private || '—') + ' / ' + (r.ip_public || '—')], ['创建时间', r.created || '—'], ['到期', r.expires || tt('按量付费', 'Pay as you go')],
              ['最近采集', M.fmtFull(r.updated_at)]];
  d.body.innerHTML = `<div class="cl-kv">${kv.map(x => `<div><span class="dim">${esc(x[0])}</span><b data-i18n-skip>${esc(x[1])}</b></div>`).join('')}</div>
    <h4 class="cl-h4">CPU（24 小时）</h4>${spark(pts, 'cpu', 100)}<h4 class="cl-h4">内存（24 小时）</h4>${spark(pts, 'mem', 100)}
    ${r.idle ? (r.idle_why === 'unused' ? '<p class="an-warn">这个资源在计费但没有被使用（磁盘未挂载 / 公网 IP 未绑定），确认不需要后可以释放。</p>' : '<p class="an-warn">过去 24 小时 CPU 均值低于 3%，可以考虑降配、改为按量或释放。</p>') : ''}`;
}

async function doAction(aid, rid, what){
  const r = (C.res || []).find(x => String(x.account_id) === String(aid) && x.res_id === rid); if(!r) return;
  const high = what !== 'start';
  const pw = M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="cl_pw">控制台登录密码</label><input class="input" id="cl_pw" type="password" autocomplete="current-password"></div>`;
  const ACT_EN = {start: 'Start', stop: 'Stop', reboot: 'Reboot'};
  const d = M.dialog({title: ACT[what] + '云服务器', html: `<p data-i18n-skip>${esc(tt('将在 ' + provName(r.provider) + ' 上' + ACT[what] + ' ',
        ACT_EN[what] + ' on ' + provName(r.provider) + ': '))}<b>${esc(r.name)}</b> (<span class="mono">${esc(r.res_id)}</span>, ${esc(r.region)})</p>
      ${high ? `<p class="an-warn">${what === 'stop' ? '停止后这台服务器上的业务会中断，按量付费实例的计费方式以云厂商规则为准。' : '重启会短暂中断这台服务器上的业务。'}</p>
        <p class="dim">停止和重启每次都需要再次验证身份，不受 AI 助手“确认一次”影响。</p>${pw}` : ''}
      <p class="dim">操作会记录在“操作记录”和操作日志中。</p>`,
    buttons: [{label: '取消'}, {label: '确认' + ACT[what], cls: high ? 'danger' : 'primary', onClick: async (dd, btn) => {
      btn.disabled = true;
      const body = {account_id: Number(aid), res_id: rid, action: what, confirm: true};
      if(high){ if(M.ME.mfa) M.stepUpBody(dd.body, body); else body.password = (dd.body.querySelector('#cl_pw') || {}).value || ''; }
      try{ const x = await M.api('/api/cloud/action', body); M.toast(x.message || '已提交'); dd.close(); load(); }
      catch(e){ btn.disabled = false; if(e instanceof M.AuthError) return M.handleError(e);
        if(e.status === 403 && !high && /验证|密码/.test(e.message)){ dd.close(); return doActionVerified(aid, rid, what); }
        M.toast(e.message, 'err'); }
    }}]});
  if(high) M.wireStepUp(d.body, () => { const b = document.querySelector('#dlgFoot .btn.danger'); if(b) b.click(); });
}
function doActionVerified(aid, rid, what){       // 启动：本次登录 10 分钟内未验证过时，补一次验证
  const pw = M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="cl_pw2">控制台登录密码</label><input class="input" id="cl_pw2" type="password" autocomplete="current-password"></div>`;
  M.dialog({title: '再次验证身份', html: pw, buttons: [{label: '取消'}, {label: '验证并' + ACT[what], cls: 'primary', onClick: async (dd, btn) => {
    btn.disabled = true;
    const body = {account_id: Number(aid), res_id: rid, action: what, confirm: true};
    if(M.ME.mfa) M.stepUpBody(dd.body, body); else body.password = (dd.body.querySelector('#cl_pw2') || {}).value || '';
    try{ const x = await M.api('/api/cloud/action', body); M.toast(x.message || '已提交'); dd.close(); load(); }
    catch(e){ btn.disabled = false; M.toast(e.message, 'err'); }
  }}]});
}

/* ---------------- 费用 ---------------- */
function billingView(){
  const b = C.bill; if(!b) return '<div class="empty">加载中…</div>';
  if(!b.accounts.length) return empty();
  const tot = Object.entries(b.totals || {});
  return `<div class="kpis">${tot.length ? tot.map(([c, v]) => `<div class="kpi"><div class="label">本月合计（${esc(c)}）</div><div class="value cl-money">${money(v)}</div><div class="dim cl-sub">${esc(b.periods[b.periods.length - 1])}，各家云的账单数据有延迟</div></div>`).join('')
      : '<div class="kpi"><div class="label">本月费用</div><div class="value">—</div><div class="dim cl-sub">还没有账单数据</div></div>'}</div>
    <div class="panel"><div class="tbl-wrap"><table class="tbl cl-tbl"><thead><tr><th>账号</th><th>近 6 个月</th><th class="num">上月</th><th class="num">本月</th><th class="num">预算</th><th>主要服务</th></tr></thead><tbody>
    ${b.accounts.map(a => { const mx = Math.max(1, ...a.series.filter(x => x != null));
      return `<tr><td>${dot(a.provider)}<b data-i18n-skip>${esc(a.account)}</b><div class="dim">${esc(provName(a.provider))}</div></td>
        <td><div class="cl-bars" title="${esc(b.periods.join(' · '))}">${a.series.map((v, i) => `<i style="height:${v == null ? 2 : Math.max(3, 30 * v / mx)}px" class="${i === a.series.length - 1 ? 'cur' : ''}${v == null ? ' na' : ''}"></i>`).join('')}</div></td>
        <td class="num">${money(a.prev, a.currency)}</td><td class="num"><b>${money(a.month, a.currency)}</b></td>
        <td class="num">${a.budget ? `${money(a.budget, a.currency)}<div class="${a.budget_pct >= 100 ? 'an-err' : a.budget_pct >= 90 ? 'an-warn' : 'dim'}">${a.budget_pct == null ? '' : a.budget_pct + '%'}</div>` : '<span class="dim">未设置</span>'}</td>
        <td class="cl-svc" data-i18n-skip>${(a.items || []).slice(0, 4).map(i => `<span>${esc(i.service)} <b>${money(i.amount)}</b></span>`).join('')}</td></tr>`; }).join('')}
    </tbody></table></div></div><p class="dim" style="font-size:12px">费用取自各家云的账单接口（每 6 小时更新一次），仅供参考，以云厂商账单为准。</p>`;
}

/* ---------------- 云账号 ---------------- */
function accounts(){
  const accs = C.data.accounts;
  if(!accs.length) return empty();
  return `<div class="panel"><div class="tbl-wrap"><table class="tbl cl-tbl"><thead><tr><th>名称</th><th>云厂商</th><th>凭据引用</th><th>地域</th><th>间隔</th><th>状态</th><th>最近成功</th><th></th></tr></thead><tbody>
    ${accs.map(a => `<tr><td><b data-i18n-skip>${esc(a.name)}</b>${a.note ? `<div class="dim" data-i18n-skip>${esc(a.note)}</div>` : ''}</td><td>${dot(a.provider)}${esc(provName(a.provider))}</td>
      <td class="mono">${a.cred_ref === 'vault:' ? `🔒 ${tt('已加密保存', 'Encrypted')}` : esc(a.cred_ref || '')}</td><td class="mono cl-reg" data-i18n-skip>${esc(a.regions || (a.regions_found ? (a.sweep_at ? tt('自动：有资源的地域 ', 'Auto: regions in use ') + (a.regions_active || tt('无', 'none')) + tt('（共发现 ', ' (') + a.regions_found.split(',').length + tt(' 个）', ' found)') : tt('自动：首次全查中，共 ', 'Auto: first sweep, ') + a.regions_found.split(',').length + tt(' 个地域', ' regions')) : tt('自动发现', 'Auto-discover')))}</td><td>${Math.round(a.interval / 60)} 分钟</td>
      <td>${badge(HEALTH, a.health)}${a.last_error ? `<div class="dim cl-err" data-i18n-skip>${esc(a.last_error)}</div>` : ''}${!a.last_error && a.last_warning ? `<div class="dim cl-warn" data-i18n-skip>⚠ ${esc(a.last_warning)}</div>` : ''}</td>
      <td>${a.last_ok ? M.fmtAgo(M.nowSec() - a.last_ok) : '—'}</td>
      <td class="cl-acts"><button class="btn sm" type="button" data-refresh="${a.id}">立即采集</button><button class="btn sm" type="button" data-pick="${a.id}">监控的资源</button><button class="btn sm" type="button" data-edit="${a.id}">编辑</button>
        <button class="btn sm danger-ghost" type="button" data-del="${a.id}">删除</button></td></tr>`).join('')}</tbody></table></div></div>`;
}

function accountDialog(a){
  a = a || {provider: 'aliyun', interval: 300, enabled: 1, notify: 1, cpu_warn: 85, budget: 0, cred_ref: 'vault:', regions: '', auto_monitor: 1, secret_fields: []};
  const provs = C.data.providers, tpls = C.data.templates.filter(t => !t.builtin);
  const saved = new Set(a.cred_ref === 'vault:' ? (a.secret_fields || []) : []);
  const refMode = !!a.id && a.cred_ref && a.cred_ref !== 'vault:';
  const tplOpts = p => `<option value="0">内置模板</option>` + tpls.filter(t => t.provider === p).map(t => `<option value="${t.id}" ${t.id === a.template_id ? 'selected' : ''} data-i18n-skip>${esc(t.name)}（${ORIGIN[t.origin] || t.origin}）</option>`).join('');
  const html = `<div class="form-grid">
    <div class="field"><label for="ca_name">名称</label><input class="input" id="ca_name" maxlength="60" value="${esc(a.name || '')}" placeholder="例如：阿里云-生产"></div>
    <div class="field"><label for="ca_prov">云厂商</label><select class="input" id="ca_prov" ${a.id ? 'disabled' : ''}>${provs.map(p => `<option value="${p.key}" ${p.key === a.provider ? 'selected' : ''}>${esc(EN() ? p.en : p.zh)}</option>`).join('')}</select></div>
    <div class="field wide cl-mode"><label><input type="radio" name="ca_mode" value="vault" ${refMode ? '' : 'checked'}> 直接填写 API 密钥（推荐，加密保存）</label>
      <label><input type="radio" name="ca_mode" value="ref" ${refMode ? 'checked' : ''}> 引用服务器上的凭据（高级）</label></div>
    <div class="field wide cl-keys" id="ca_keys"></div>
    <div class="field wide" id="ca_refbox" hidden><label for="ca_ref">凭据引用</label><input class="input mono" id="ca_ref" value="${esc(refMode ? a.cred_ref : '')}" placeholder="env:ALIYUN_RO / file:${esc(C.data.cred_dir)}/aliyun-prod.json / role:" autocomplete="off" spellcheck="false">
      <div class="dim cl-help">环境变量写在 monitor.env（重启后生效）；凭据文件为 JSON、权限 600；role: 用于运行在阿里云 / AWS / Azure 上并已绑定只读角色的服务器。</div></div>
    <div class="field"><label for="ca_reg">地域（逗号分隔）</label><input class="input mono" id="ca_reg" value="${esc(a.regions || '')}" placeholder="${esc(tt('不知道就留空：自动发现', 'Not sure? Leave blank: discovered automatically'))}">
      <div class="dim cl-help">${esc(tt('留空时首次采集会查遍所有地域，之后只查有资源的地域（每天全查一次，点“立即刷新”也会全查）。', 'Blank: the first collection checks every region, later ones only the regions with resources (all regions again daily and on “Refresh”).'))}</div>
      ${a.regions_found ? `<div class="dim cl-help" data-i18n-skip>${esc(tt('已发现：', 'Found: ') + a.regions_found)}</div>` : ''}</div>
    <div class="field"><label for="ca_tpl">模板</label><select class="input" id="ca_tpl">${tplOpts(a.provider)}</select></div>
    <div class="field"><label for="ca_int">采集间隔（分钟）</label><input class="input" id="ca_int" type="number" min="1" max="1440" value="${Math.round((a.interval || 300) / 60)}"></div>
    <div class="field"><label for="ca_cpu">CPU 告警阈值（%）</label><input class="input" id="ca_cpu" type="number" min="10" max="100" value="${a.cpu_warn || 85}"></div>
    <div class="field"><label for="ca_bud">每月预算（0 = 不设）</label><input class="input" id="ca_bud" type="number" min="0" step="0.01" value="${a.budget || 0}"></div>
    <div class="field"><label for="ca_ep">自定义接口地址（可选）</label><input class="input mono" id="ca_ep" value="${esc(a.endpoint || '')}" placeholder="${esc(tt('https://…（专有云 / 通用模板）', 'https://… (dedicated cloud / generic template)'))}"></div>
    <div class="field wide"><label for="ca_note">备注</label><input class="input" id="ca_note" maxlength="200" value="${esc(a.note || '')}"></div>
    <div class="field wide cl-checks"><label><input type="checkbox" id="ca_en" ${a.enabled ? 'checked' : ''}> 启用采集</label>
      <label><input type="checkbox" id="ca_nt" ${a.notify ? 'checked' : ''}> 发送告警通知</label>
      <label><input type="checkbox" id="ca_am" ${a.auto_monitor === 0 ? '' : 'checked'}> 新发现的资源自动加入监控</label></div>
    <div class="field wide cl-checks" id="ca_mets"><span class="dim">${esc(tt('采集指标：', 'Metrics: '))}</span>
      ${[['cpu', 'CPU'], ['mem', tt('内存', 'Memory')], ['net_in', tt('入流量', 'Inbound traffic')], ['net_out', tt('出流量', 'Outbound traffic')]].map(m =>
        `<label><input type="checkbox" data-met="${m[0]}" ${String(a.metrics_off || '').split(',').includes(m[0]) ? '' : 'checked'}> ${esc(m[1])}</label>`).join('')}
      <div class="dim cl-help">${esc(tt('取消勾选的指标不再向云监控查询（也不再告警），可减少 API 调用量。', 'Unticked metrics are no longer queried from the cloud monitoring API (and not alerted on).'))}</div></div></div>
    <div id="ca_res" class="cl-test"></div>`;
  const mode = () => (d.body.querySelector('input[name=ca_mode]:checked') || {}).value || 'vault';
  const prov = () => q('#ca_prov').value;
  const spec = () => ((provs.find(x => x.key === prov()) || {}).spec) || [];
  const secret = () => {
    if(mode() !== 'vault') return undefined;
    const js = q('#ca_json') && q('#ca_json').value.trim();
    if(js) return js;                                       // 粘贴的 JSON 由服务器校验
    const o = {}; let any = false;
    spec().forEach(f => { const el = q('#cak_' + f.key); const v = el ? el.value.trim() : ''; if(v){ o[f.key] = v; any = true; } });
    return any ? o : undefined;
  };
  const read = () => {
    const sec = secret(), o = {id: a.id || 0, name: q('#ca_name').value, provider: prov(), regions: q('#ca_reg').value,
      template_id: Number(q('#ca_tpl').value), interval: Math.max(1, Number(q('#ca_int').value || 5)) * 60, cpu_warn: Number(q('#ca_cpu').value || 85),
      budget: Number(q('#ca_bud').value || 0), endpoint: q('#ca_ep').value.trim(), note: q('#ca_note').value, enabled: q('#ca_en').checked, notify: q('#ca_nt').checked,
      auto_monitor: q('#ca_am').checked,
      metrics_off: [...d.body.querySelectorAll('#ca_mets input[data-met]')].filter(x => !x.checked).map(x => x.dataset.met)};
    if(mode() === 'vault'){ o.cred_ref = 'vault:'; if(sec !== undefined) o.secret = sec; }
    else o.cred_ref = q('#ca_ref').value.trim();
    return o;
  };
  const d = M.dialog({title: a.id ? '编辑云账号' : '添加云账号', wide: true, html, buttons: [
    {label: '取消'},
    {label: '测试连接', onClick: async (dd, btn) => { btn.disabled = true; const box = q('#ca_res'); box.className = 'cl-test'; box.textContent = '正在连接…';
      try{ const r = await M.api('/api/cloud/test', read()); box.className = 'cl-test ' + (r.ok ? 'ok' : 'err'); box.textContent = r.message;
        if(r.warnings && r.warnings.length){ const w = document.createElement('div'); w.className = 'dim'; w.setAttribute('data-i18n-skip', ''); w.textContent = r.warnings.slice(0, 3).join('；'); box.appendChild(w); } }
      catch(e){ box.className = 'cl-test err'; box.textContent = e.message; } btn.disabled = false; }},
    {label: '保存', cls: 'primary', onClick: async (dd, btn) => { btn.disabled = true;
      try{ const r = await M.api('/api/cloud/accounts', read()); M.toast('已保存，密钥已加密，稍后自动采集'); dd.close(); await load(true);
        if(!a.id && C.pickAfterSave) C.pickAfterSave(r && r.id); }
      catch(e){ btn.disabled = false; M.toast(e.message, 'err'); } }}]});
  function q(s){ return d.body.querySelector(s); }
  const keys = () => {
    const box = q('#ca_keys'), f = spec(), same = prov() === a.provider;
    box.innerHTML = `<div class="cl-keys-grid">${f.map(x => {
        const has = same && saved.has(x.key), lab = EN() ? x.en : x.zh, hint = EN() ? x.hint_en : x.hint_zh;
        const ph = has ? tt('已保存，留空不修改', 'Saved; leave blank to keep') : (x.required ? tt('必填', 'Required') : tt('可选', 'Optional'));
        const input = x.multiline
          ? `<textarea class="input mono" id="cak_${x.key}" rows="4" data-secret data-set="${has ? 1 : 0}" placeholder="${esc(has ? ph : '-----BEGIN PRIVATE KEY-----')}" autocomplete="off" spellcheck="false"></textarea>`
          : `<input class="input mono" id="cak_${x.key}" type="${x.secret ? 'password' : 'text'}" ${x.secret ? 'data-secret' : ''} data-set="${has ? 1 : 0}" placeholder="${esc(ph)}" autocomplete="${x.secret ? 'new-password' : 'off'}" spellcheck="false">`;
        return `<div class="cl-key ${x.multiline ? 'wide' : ''}"><label for="cak_${x.key}" data-i18n-skip>${esc(lab)}${x.required ? ' <i class="req">*</i>' : ''}${has ? ` <span class="cl-saved">${tt('已保存', 'saved')}</span>` : ''}</label>${input}${hint ? `<div class="dim cl-help" data-i18n-skip>${esc(hint)}</div>` : ''}</div>`;
      }).join('')}</div>
      <details class="cl-jsonpaste"><summary>${tt('或者粘贴 JSON（各家通用）', 'Or paste JSON (any provider)')}</summary>
        <textarea class="input mono" id="ca_json" rows="4" data-secret placeholder='{"${esc(f.map(x => x.key).slice(0, 2).join('":"…","'))}":"…"}' autocomplete="off" spellcheck="false"></textarea>
        <div class="dim cl-help">${tt('填了 JSON 就以 JSON 为准；没写到的字段保留已保存的值。', 'If JSON is filled in it takes precedence; fields it leaves out keep their saved values.')}</div></details>
      <div class="dim cl-help">🔒 ${tt('密钥用本机主密钥加密后存入数据库，页面和接口不再返回明文。建议为监控单独建一个只读子账号。', 'Keys are encrypted with this server\'s master key before they are stored; the page and API never return them. Use a dedicated read-only sub-account.')}</div>`;
  };
  const sync = () => { const v = mode() === 'vault'; q('#ca_keys').hidden = !v; q('#ca_refbox').hidden = v; };
  const onProv = () => { keys(); q('#ca_tpl').innerHTML = tplOpts(prov()); };
  q('#ca_prov').addEventListener('change', onProv);
  d.body.querySelectorAll('input[name=ca_mode]').forEach(r => r.addEventListener('change', sync));
  onProv(); sync();
}

/* ---------------- 模板 ---------------- */
function templates(){
  const t = C.data.templates;
  return `<p class="dim">模板描述每家云调用哪些接口、各字段对应什么。内置模板随版本更新；需要接入更多资源类型（如负载均衡、对象存储）或专有云时，复制内置模板修改，或让 AI 助手按云厂商文档起草。保存前都会校验：接口域名必须是该云厂商自己的 API 域名。</p>
    <div class="panel"><div class="tbl-wrap"><table class="tbl cl-tbl"><thead><tr><th>名称</th><th>云厂商</th><th>资源类型</th><th>来源</th><th>使用中</th><th></th></tr></thead><tbody>
    ${t.map(x => `<tr><td><b data-i18n-skip>${esc(x.name)}</b>${x.note ? `<div class="dim" data-i18n-skip>${esc(x.note)}</div>` : ''}</td><td>${dot(x.provider)}${esc(provName(x.provider))}</td>
      <td class="mono">${esc((x.types || []).join(', '))}</td><td>${x.origin === 'ai_generated' ? '<span class="badge warn">AI 起草</span>' : esc(ORIGIN[x.origin] || x.origin)}</td>
      <td>${x.builtin ? '—' : (x.used_by || 0) + ' 个账号'}</td>
      <td class="cl-acts">${x.builtin ? `<button class="btn sm" type="button" data-tcopy="${x.provider}">复制为新模板</button>`
        : `<button class="btn sm" type="button" data-tedit="${x.id}">编辑</button><button class="btn sm danger-ghost" type="button" data-tdel="${x.id}">删除</button>`}</td></tr>`).join('')}
    </tbody></table></div></div>`;
}
async function templateDialog(id, copyFrom){
  let t = {name: '', provider: copyFrom || 'generic', body: null, origin: 'manual', note: ''};
  try{
    if(id) t = await M.api('/api/cloud/templates/' + id);
    else if(copyFrom){ const b = await M.api('/api/cloud/templates/builtin/' + copyFrom); t = {name: provName(copyFrom) + ' 副本', provider: copyFrom, body: b.body, origin: 'builtin_copy', note: ''}; }
    else { const b = await M.api('/api/cloud/templates/builtin/generic'); t.body = b.body; t.name = '通用模板'; }
  }catch(e){ return M.toast(e.message, 'err'); }
  const d = M.dialog({title: id ? '编辑模板' : '新建模板', wide: true, html: `<div class="form-grid">
      <div class="field"><label for="ct_name">名称</label><input class="input" id="ct_name" maxlength="60" value="${esc(t.name)}"></div>
      <div class="field"><label for="ct_note">说明</label><input class="input" id="ct_note" maxlength="300" value="${esc(t.note || '')}"></div></div>
    ${t.origin === 'ai_generated' ? '<p class="an-warn">这是 AI 起草的模板，请核对接口名和字段后再用于云账号。</p>' : ''}
    <div class="field"><label for="ct_body">模板 JSON</label><textarea class="input mono cl-json" id="ct_body" spellcheck="false" data-i18n-skip>${esc(JSON.stringify(t.body, null, 2))}</textarea></div>
    <details class="cl-sample"><summary>用示例响应试一下字段映射（可选）</summary><textarea class="input mono cl-json sm" id="ct_sample" spellcheck="false" placeholder="${esc(tt('粘贴一次接口返回的 JSON（去掉敏感信息）', 'Paste one API response in JSON (remove anything sensitive)'))}"></textarea></details>
    <div id="ct_res" class="cl-test"></div>`, buttons: [
    {label: '取消'},
    {label: '校验', onClick: async () => { const box = d.body.querySelector('#ct_res');
      try{ const s = d.body.querySelector('#ct_sample').value.trim();
        const r = await M.api('/api/cloud/templates/preview', {body: d.body.querySelector('#ct_body').value, sample: s || undefined});
        box.className = 'cl-test ok'; box.setAttribute('data-i18n-skip', '');
        const none = tt('无', 'none');
        box.innerHTML = esc(tt('校验通过：资源类型 ', 'Valid: resource types ') + r.types.join(', ') + tt(' · 指标 ', ' · metrics ') + (r.metrics.join(', ') || none)
          + tt(' · 账单 ', ' · billing ') + (r.billing ? tt('有', 'yes') : none) + tt(' · 操作 ', ' · actions ') + (r.actions.join(', ') || none))
          + (r.sample ? `<pre>${esc(JSON.stringify(r.sample, null, 1))}</pre><div>${esc(tt('示例中共 ' + r.sample_count + ' 条', r.sample_count + ' item(s) in the sample'))}</div>` : '');
      }catch(e){ box.className = 'cl-test err'; box.textContent = e.message; } }},
    {label: '保存', cls: 'primary', onClick: async (dd, btn) => { btn.disabled = true;
      try{ await M.api('/api/cloud/templates', {id: id || 0, name: d.body.querySelector('#ct_name').value, note: d.body.querySelector('#ct_note').value,
        body: d.body.querySelector('#ct_body').value, origin: id ? undefined : t.origin}); M.toast('模板已保存'); dd.close(); load(true); }
      catch(e){ btn.disabled = false; M.toast(e.message, 'err'); } }}]});
}

/* ---------------- 操作记录 ---------------- */
function opsView(){
  const o = C.ops; if(!o) return '<div class="empty">加载中…</div>';
  const names = {}; C.data.accounts.forEach(a => { names[a.id] = a.name; });
  return `<div class="panel"><div class="tbl-wrap"><table class="tbl cl-tbl"><thead><tr><th>时间</th><th>账号</th><th>资源</th><th>操作</th><th>来源</th><th>操作人</th><th>结果</th></tr></thead><tbody>
    ${o.length ? o.map(x => `<tr><td>${M.fmtDate(x.ts)}</td><td data-i18n-skip>${esc(names[x.account_id] || x.account_id)}</td><td class="mono">${esc(x.res_id)}</td>
      <td>${esc(ACT[x.action] || x.action)}</td><td>${x.via === 'ai' ? 'AI 助手' : '控制台'}</td><td data-i18n-skip>${esc(x.username)}</td>
      <td>${x.ok ? '<span class="badge ok">成功</span>' : '<span class="badge err">失败</span>'} <span class="dim" data-i18n-skip>${esc(x.message)}</span></td></tr>`).join('')
      : '<tr><td colspan="7" class="empty">还没有云上操作</td></tr>'}</tbody></table></div></div>`;
}

/* ---------------- 事件 ---------------- */
function wire(el){
  el.addEventListener('click', async e => {
    const t = e.target.closest('button,[data-t],tr.cl-row'); if(!t) return;
    if(t.dataset.t){ C.tab = t.dataset.t; render(); return load(); }
    if(t.id === 'clReload') return load(true);
    if(t.id === 'clAdd') return accountDialog();
    if(t.id === 'clPick') return pickDialog(C.acc || 0);
    if(t.id === 'clDup') return pickDialog(0, true);
    if(t.dataset.pick) return (async () => { C.res = (await M.api('/api/cloud/resources')).resources; pickDialog(t.dataset.pick); })();
    if(t.id === 'clTplNew') return templateDialog(0);
    if(t.dataset.edit) return accountDialog(C.data.accounts.find(a => String(a.id) === t.dataset.edit));
    if(t.dataset.refresh){ t.disabled = true; try{ const r = await M.api('/api/cloud/accounts/' + t.dataset.refresh + '/refresh', {});
        M.toast(r.ok ? '采集完成：' + r.resources + ' 个资源' : '采集失败：' + r.error, r.ok ? '' : 'err'); }catch(err){ M.toast(err.message, 'err'); } return load(true); }
    if(t.dataset.del){ const a = C.data.accounts.find(x => String(x.id) === t.dataset.del);
      const pw = M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="cd_pw">控制台登录密码</label><input class="input" id="cd_pw" type="password" autocomplete="current-password"></div>`;
      M.dialog({title: '删除云账号', html: `<p>删除 <b data-i18n-skip>${esc(a.name)}</b> 及其资源、指标和账单记录？云上的资源不受影响；服务器上的凭据文件 / 环境变量需要你自己删除。</p>${pw}`,
        buttons: [{label: '取消'}, {label: '删除', cls: 'danger', onClick: async (dd, btn) => { btn.disabled = true; const body = {};
          if(M.ME.mfa) M.stepUpBody(dd.body, body); else body.password = (dd.body.querySelector('#cd_pw') || {}).value || '';
          try{ await M.api('/api/cloud/accounts/' + a.id + '/delete', body); dd.close(); M.toast('已删除'); load(true); }catch(err){ btn.disabled = false; M.toast(err.message, 'err'); } }}]});
      return; }
    if(t.dataset.tcopy) return templateDialog(0, t.dataset.tcopy);
    if(t.dataset.tedit) return templateDialog(Number(t.dataset.tedit));
    if(t.dataset.tdel){ if(!(await M.confirmDlg('删除模板', '删除这个模板？', '删除', true))) return;
      try{ await M.api('/api/cloud/templates/' + t.dataset.tdel + '/delete', {}); load(true); }catch(err){ M.toast(err.message, 'err'); } return; }
    if(t.dataset.act){ const tr = t.closest('tr'); e.stopPropagation(); return doAction(tr.dataset.a, tr.dataset.r, t.dataset.act); }
    if(t.classList.contains('cl-row') && !e.target.closest('a,button')) return detail(t.dataset.a, t.dataset.r);
  });
  el.addEventListener('keydown', e => { const tr = e.target.closest && e.target.closest('tr.cl-row'); if(tr && e.key === 'Enter') detail(tr.dataset.a, tr.dataset.r); });
  el.addEventListener('input', e => { if(e.target.id === 'clQ'){ C.q = e.target.value; const pos = e.target.selectionStart; render(); const n = el.querySelector('#clQ'); if(n){ n.focus(); n.setSelectionRange(pos, pos); } } });
  el.addEventListener('change', e => { const id = e.target.id;
    if(id === 'clProv'){ C.prov = e.target.value; render(); } else if(id === 'clSt'){ C.status = e.target.value; render(); } else if(id === 'clAcc'){ C.acc = e.target.value; render(); } else if(id === 'clMon'){ C.mon = e.target.value; render(); } });
}

M.views.cloud = {enter(el, params){
  if(C.el !== el){ C.el = el; wire(el); }
  if(params && params.get('tab')) C.tab = params.get('tab');
  if(params && params.get('q')) C.q = params.get('q');
  render(); load(true);
  clearInterval(C.timer);
  C.timer = setInterval(() => { if(!document.hidden && document.body.dataset.page === 'cloud' && !document.querySelector('#dlg:not([hidden])')) load(true); }, 60000);
}};
})();
