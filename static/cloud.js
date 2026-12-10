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
}

/* ---------------- 总览 ---------------- */
function overview(){
  const o = C.data.overview, accs = C.data.accounts;
  if(!accs.length) return empty();
  const st = o.status || {}, tot = Object.entries(o.month_totals || {});
  const prov = (o.providers || []).map(p => `<div class="cl-prov">${dot(p.provider)}<b>${esc(p.name)}</b>
      <span class="dim">${p.running} / ${p.resources} 运行 · ${p.regions.length} 个地域</span></div>`).join('');
  const list = (rows, f) => rows.length ? `<ul class="cl-list">${rows.map(f).join('')}</ul>` : '<div class="dim cl-none">无</div>';
  return `<div class="kpis">
    <div class="kpi"><div class="label">云账号</div><div class="value">${o.accounts}${o.accounts_bad ? ` <small class="an-err">${o.accounts_bad} 个异常</small>` : ''}</div><div class="dim cl-sub">${accs.map(a => esc(provName(a.provider))).filter((v, i, x) => x.indexOf(v) === i).join(' · ')}</div></div>
    <div class="kpi"><div class="label">云资源</div><div class="value">${o.resources}</div><div class="dim cl-sub">运行 ${st.running || 0} · 停止 ${st.stopped || 0}${st.error ? ` · <span class="an-err">异常 ${st.error}</span>` : ''}</div></div>
    <div class="kpi"><div class="label">本月费用</div><div class="value cl-money">${tot.length ? tot.map(([c, v]) => money(v, c)).join('<br>') : '—'}</div><div class="dim cl-sub">${o.over_budget.length ? `<span class="an-warn">${o.over_budget.length} 个账号接近或超出预算</span>` : '均在预算内'}</div></div>
    <div class="kpi"><div class="label">30 天内到期</div><div class="value">${o.expiring.length}</div><div class="dim cl-sub">闲置资源 ${o.idle.length} 个（24 小时 CPU 均值低于 3%）</div></div></div>
  <div class="cl-grid">
    <div class="panel cl-card"><h3>各家云</h3>${prov || '<div class="dim cl-none">无</div>'}</div>
    <div class="panel cl-card"><h3>账号健康</h3>${list(o.health, h => `<li>${dot(h.provider)}<b data-i18n-skip>${esc(h.name)}</b> ${badge(HEALTH, h.health)}
        ${h.error ? `<div class="dim cl-err" data-i18n-skip>${esc(h.error)}</div>` : ''}</li>`)}</div>
    <div class="panel cl-card"><h3>CPU 较高</h3>${list(o.hot, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.account)}</span><span class="cl-r">${pct(r.cpu)}</span></li>`)}</div>
    <div class="panel cl-card"><h3>即将到期</h3>${list(o.expiring, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.account)}</span><span class="cl-r ${r.days_left <= 3 ? 'an-err' : r.days_left <= 15 ? 'an-warn' : ''}">${r.days_left} 天</span></li>`)}</div>
    <div class="panel cl-card"><h3>闲置资源（可考虑降配或释放）</h3>${list(o.idle, r => `<li><b data-i18n-skip>${esc(r.name)}</b> <span class="dim" data-i18n-skip>${esc(r.spec || '')}</span><span class="cl-r">${pct(r.cpu)}</span></li>`)}</div>
    <div class="panel cl-card"><h3>预算</h3>${list(o.over_budget, b => `<li>${dot(b.provider)}<b data-i18n-skip>${esc(b.account)}</b><span class="cl-r ${b.budget_pct >= 100 ? 'an-err' : 'an-warn'}">${b.budget_pct}%</span></li>`)}</div>
  </div>`;
}
function empty(){
  return `<div class="panel cl-empty"><h3>还没有云账号</h3>
    <p>添加阿里云、腾讯云、百度智能云、火山引擎、AWS、Azure、甲骨文云账号，或用通用模板接入私有云，即可在这里看到云服务器、数据库、费用和到期提醒，并在数字孪生的“多云”布局中显示。</p>
    <p class="dim">密钥不保存在 OpsPulse 里：账号只填凭据引用（环境变量、仅服务账号可读的凭据文件，或服务器的实例角色）。建议使用只读子账号，需要启动 / 停止时再单独授权。</p>
    ${M.isAdmin() ? '<button class="btn primary" type="button" id="clAdd">添加云账号</button>' : ''}</div>`;
}

/* ---------------- 资源 ---------------- */
function resRows(){
  const q = C.q.trim().toLowerCase();
  return (C.res || []).filter(r => (!C.prov || r.provider === C.prov) && (!C.status || r.status === C.status || (C.status === 'idle' && r.idle))
    && (!C.acc || String(r.account_id) === C.acc)
    && (!q || [r.name, r.res_id, r.ip_private, r.ip_public, r.spec, r.region].join(' ').toLowerCase().includes(q)));
}
function resources(){
  const list = resRows(), provs = [...new Set((C.res || []).map(r => r.provider))];
  return `<div class="cl-filters"><input class="input" id="clQ" placeholder="搜索名称 / ID / IP / 规格" value="${esc(C.q)}" style="width:220px">
      <select class="input" id="clProv"><option value="">全部云厂商</option>${provs.map(p => `<option value="${p}" ${p === C.prov ? 'selected' : ''}>${esc(provName(p))}</option>`).join('')}</select>
      <select class="input" id="clAcc"><option value="">全部账号</option>${C.data.accounts.map(a => `<option value="${a.id}" ${String(a.id) === C.acc ? 'selected' : ''} data-i18n-skip>${esc(a.name)}</option>`).join('')}</select>
      <select class="input" id="clSt"><option value="">全部状态</option>${['running', 'stopped', 'error', 'idle'].map(s => `<option value="${s}" ${s === C.status ? 'selected' : ''}>${s === 'idle' ? '闲置' : ST[s][0]}</option>`).join('')}</select>
      <span class="dim">${list.length} 个</span></div>
    <div class="panel"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>云 / 账号</th><th>地域</th><th>状态</th><th>规格</th>
      <th class="num">CPU</th><th class="num">内存</th><th>IP</th><th class="num">到期</th><th></th></tr></thead><tbody>
      ${list.length ? list.map(r => `<tr data-a="${r.account_id}" data-r="${esc(r.res_id)}" tabindex="0" class="cl-row">
        <td><b data-i18n-skip>${esc(r.name)}</b>${r.idle ? ' <span class="badge muted">闲置</span>' : ''}<div class="dim mono cl-id">${esc(r.res_id)}</div></td>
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
  const kv = [['ID', r.res_id], ['类型', r.type], ['云 / 账号', provName(r.provider) + ' · ' + r.account], ['地域 / 可用区', r.region + ' / ' + (r.zone || '—')],
              ['状态', stText(r.status) + (r.raw_status && r.raw_status !== r.status ? ' (' + r.raw_status + ')' : '')],
              ['规格', (r.spec || '—') + (r.cpus ? ' · ' + r.cpus + ' vCPU' : '') + (r.mem_gb ? ' · ' + r.mem_gb + ' GB' : '')],
              ['内网 / 公网 IP', (r.ip_private || '—') + ' / ' + (r.ip_public || '—')], ['创建时间', r.created || '—'], ['到期', r.expires || tt('按量付费', 'Pay as you go')],
              ['最近采集', M.fmtFull(r.updated_at)]];
  d.body.innerHTML = `<div class="cl-kv">${kv.map(x => `<div><span class="dim">${esc(x[0])}</span><b data-i18n-skip>${esc(x[1])}</b></div>`).join('')}</div>
    <h4 class="cl-h4">CPU（24 小时）</h4>${spark(pts, 'cpu', 100)}<h4 class="cl-h4">内存（24 小时）</h4>${spark(pts, 'mem', 100)}
    ${r.idle ? '<p class="an-warn">过去 24 小时 CPU 均值低于 3%，可以考虑降配、改为按量或释放。</p>' : ''}`;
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
    <div class="panel"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>账号</th><th>近 6 个月</th><th class="num">上月</th><th class="num">本月</th><th class="num">预算</th><th>主要服务</th></tr></thead><tbody>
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
  return `<div class="panel"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>云厂商</th><th>凭据引用</th><th>地域</th><th>间隔</th><th>状态</th><th>最近成功</th><th></th></tr></thead><tbody>
    ${accs.map(a => `<tr><td><b data-i18n-skip>${esc(a.name)}</b>${a.note ? `<div class="dim" data-i18n-skip>${esc(a.note)}</div>` : ''}</td><td>${dot(a.provider)}${esc(provName(a.provider))}</td>
      <td class="mono">${esc(a.cred_ref || '')}</td><td class="mono">${esc(a.regions || '默认')}</td><td>${Math.round(a.interval / 60)} 分钟</td>
      <td>${badge(HEALTH, a.health)}${a.last_error ? `<div class="dim cl-err" data-i18n-skip>${esc(a.last_error)}</div>` : ''}</td>
      <td>${a.last_ok ? M.fmtAgo(M.nowSec() - a.last_ok) : '—'}</td>
      <td class="cl-acts"><button class="btn sm" type="button" data-refresh="${a.id}">立即采集</button><button class="btn sm" type="button" data-edit="${a.id}">编辑</button>
        <button class="btn sm danger-ghost" type="button" data-del="${a.id}">删除</button></td></tr>`).join('')}</tbody></table></div></div>`;
}

function accountDialog(a){
  a = a || {provider: 'aliyun', interval: 300, enabled: 1, notify: 1, cpu_warn: 85, budget: 0, cred_ref: '', regions: ''};
  const provs = C.data.providers, tpls = C.data.templates.filter(t => !t.builtin);
  const tplOpts = p => `<option value="0">内置模板</option>` + tpls.filter(t => t.provider === p).map(t => `<option value="${t.id}" ${t.id === a.template_id ? 'selected' : ''} data-i18n-skip>${esc(t.name)}（${ORIGIN[t.origin] || t.origin}）</option>`).join('');
  const html = `<div class="form-grid">
    <div class="field"><label for="ca_name">名称</label><input class="input" id="ca_name" maxlength="60" value="${esc(a.name || '')}" placeholder="例如：阿里云-生产"></div>
    <div class="field"><label for="ca_prov">云厂商</label><select class="input" id="ca_prov" ${a.id ? 'disabled' : ''}>${provs.map(p => `<option value="${p.key}" ${p.key === a.provider ? 'selected' : ''}>${esc(EN() ? p.en : p.zh)}</option>`).join('')}</select></div>
    <div class="field wide"><label for="ca_ref">凭据引用</label><input class="input mono" id="ca_ref" value="${esc(a.cred_ref || '')}" placeholder="env:ALIYUN_RO / file:${esc(C.data.cred_dir)}/aliyun-prod.json / role:" autocomplete="off" spellcheck="false">
      <div class="dim cl-help" id="ca_help"></div></div>
    <div class="field"><label for="ca_reg">地域（逗号分隔，留空用默认）</label><input class="input mono" id="ca_reg" value="${esc(a.regions || '')}"></div>
    <div class="field"><label for="ca_tpl">模板</label><select class="input" id="ca_tpl">${tplOpts(a.provider)}</select></div>
    <div class="field"><label for="ca_int">采集间隔（分钟）</label><input class="input" id="ca_int" type="number" min="1" max="1440" value="${Math.round((a.interval || 300) / 60)}"></div>
    <div class="field"><label for="ca_cpu">CPU 告警阈值（%）</label><input class="input" id="ca_cpu" type="number" min="10" max="100" value="${a.cpu_warn || 85}"></div>
    <div class="field"><label for="ca_bud">每月预算（0 = 不设）</label><input class="input" id="ca_bud" type="number" min="0" step="0.01" value="${a.budget || 0}"></div>
    <div class="field"><label for="ca_ep">自定义接口地址（可选）</label><input class="input mono" id="ca_ep" value="${esc(a.endpoint || '')}" placeholder="${esc(tt('https://…（专有云 / 通用模板）', 'https://… (dedicated cloud / generic template)'))}"></div>
    <div class="field wide"><label for="ca_note">备注</label><input class="input" id="ca_note" maxlength="200" value="${esc(a.note || '')}"></div>
    <div class="field wide cl-checks"><label><input type="checkbox" id="ca_en" ${a.enabled ? 'checked' : ''}> 启用采集</label>
      <label><input type="checkbox" id="ca_nt" ${a.notify ? 'checked' : ''}> 发送告警通知</label></div></div>
    <div class="cl-note"><div>密钥不要填在这里，也不会保存在数据库里。请为监控单独建一个只读子账号，把它的密钥放在服务器上，这里只填引用：</div>
      <ul><li><b>环境变量</b> <span>（写在 monitor.env，重启服务后生效）</span><div class="mono">ALIYUN_RO={"access_key_id":"…","access_key_secret":"…"}</div><div class="mono">env:ALIYUN_RO</div></li>
      <li><b>凭据文件</b> <span>（JSON，权限 600，只有服务账号可读）</span><div class="mono">file:${esc(C.data.cred_dir)}/aliyun-prod.json</div></li>
      <li><b>实例角色</b> <span>（OpsPulse 运行在阿里云 / AWS / Azure 的服务器上，并已绑定只读角色）</span><div class="mono">role:</div></li></ul></div>
    <div id="ca_res" class="cl-test"></div>`;
  const read = () => ({id: a.id || 0, name: q('#ca_name').value, provider: q('#ca_prov').value, cred_ref: q('#ca_ref').value.trim(), regions: q('#ca_reg').value,
    template_id: Number(q('#ca_tpl').value), interval: Math.max(1, Number(q('#ca_int').value || 5)) * 60, cpu_warn: Number(q('#ca_cpu').value || 85),
    budget: Number(q('#ca_bud').value || 0), endpoint: q('#ca_ep').value.trim(), note: q('#ca_note').value, enabled: q('#ca_en').checked, notify: q('#ca_nt').checked});
  const d = M.dialog({title: a.id ? '编辑云账号' : '添加云账号', wide: true, html, buttons: [
    {label: '取消'},
    {label: '测试连接', onClick: async (dd, btn) => { btn.disabled = true; const box = q('#ca_res'); box.className = 'cl-test'; box.textContent = '正在连接…';
      try{ const r = await M.api('/api/cloud/test', read()); box.className = 'cl-test ' + (r.ok ? 'ok' : 'err'); box.textContent = r.message; }
      catch(e){ box.className = 'cl-test err'; box.textContent = e.message; } btn.disabled = false; }},
    {label: '保存', cls: 'primary', onClick: async (dd, btn) => { btn.disabled = true;
      try{ await M.api('/api/cloud/accounts', read()); M.toast('已保存，稍后自动采集'); dd.close(); load(true); }
      catch(e){ btn.disabled = false; M.toast(e.message, 'err'); } }}]});
  function q(s){ return d.body.querySelector(s); }
  const help = () => { const p = provs.find(x => x.key === q('#ca_prov').value); q('#ca_help').textContent = p ? tt('凭据字段：' + p.cred, 'Credential fields: ' + p.cred_en) : '';
    q('#ca_help').setAttribute('data-i18n-skip', '');
    q('#ca_tpl').innerHTML = tplOpts(q('#ca_prov').value); };
  q('#ca_prov').addEventListener('change', help); help();
}

/* ---------------- 模板 ---------------- */
function templates(){
  const t = C.data.templates;
  return `<p class="dim">模板描述每家云调用哪些接口、各字段对应什么。内置模板随版本更新；需要接入更多资源类型（如负载均衡、对象存储）或专有云时，复制内置模板修改，或让 AI 助手按云厂商文档起草。保存前都会校验：接口域名必须是该云厂商自己的 API 域名。</p>
    <div class="panel"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>云厂商</th><th>资源类型</th><th>来源</th><th>使用中</th><th></th></tr></thead><tbody>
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
  return `<div class="panel"><div class="tbl-wrap"><table class="tbl"><thead><tr><th>时间</th><th>账号</th><th>资源</th><th>操作</th><th>来源</th><th>操作人</th><th>结果</th></tr></thead><tbody>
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
    if(id === 'clProv'){ C.prov = e.target.value; render(); } else if(id === 'clSt'){ C.status = e.target.value; render(); } else if(id === 'clAcc'){ C.acc = e.target.value; render(); } });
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
