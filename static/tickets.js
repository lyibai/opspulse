'use strict';
/* =====================================================================
 * 工单与值班 #/tickets（1.4.0）
 *   工单   列表（未关闭 / 全部 / 按状态）、新建、详情（处理过程、改状态 / 优先级 / 处理人、备注）
 *   值班   排班（当前在岗、接班时间、联系方式），大屏“值班响应矩阵”使用
 *   对接   SLA 时限、告警自动生成工单、外部工单系统 API 令牌、推送 Webhook（管理员）
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const T = {el:null, tab:'list', status:'open', pri:'', q:'', mine:false, data:null, oncall:[], cfg:null};
const ST_CLS = {new:'err', processing:'warn', pending:'info', resolved:'ok', closed:'muted'};
const PR_CLS = {P1:'err', P2:'warn', P3:'info', P4:'muted'};

async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return null; } M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
function copy(text){
  return M.copyText(text);                       // 2.52.1：统一走 app.js 的复制（含兜底）
}
const opt = (o, v) => Object.entries(o).map(([k, n]) => `<option value="${esc(k)}" ${k === v ? 'selected' : ''}>${esc(n)}</option>`).join('');
function toLocal(ts){ if(!ts) return ''; const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }
const fromLocal = v => v ? Math.floor(new Date(v).getTime() / 1000) : 0;
function due(t){
  if(!t.open || !t.resolve_due) return '';
  const s = t.resolve_due - Date.now() / 1000;
  if(s < 0) return '<span class="badge err">已超时 ' + esc(fmtLeft(-s)) + '</span>';
  return '<span class="badge ' + (s < 3600 ? 'warn' : 'muted') + '">剩 ' + esc(fmtLeft(s)) + '</span>';
}
function fmtLeft(s){ if(s < 3600) return Math.max(1, Math.round(s / 60)) + ' 分钟'; if(s < 86400) return (+(s / 3600).toFixed(1)) + ' 小时'; return (+(s / 86400).toFixed(1)) + ' 天'; }

M.views.tickets = {
  async enter(el, params){
    T.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head" style="margin-bottom:14px"><div class="seg" id="tkTabs"><button type="button" data-t="list" class="active">工单</button><button type="button" data-t="oncall">值班</button>
        <button type="button" data-t="cfg" class="admin-only-tk" hidden>对接与 SLA</button></div></div><div id="tkBody"></div>`;
      el.querySelector('#tkTabs').addEventListener('click', e => { const b = e.target.closest('button[data-t]'); if(b) show(b.dataset.t); });
    }
    el.querySelector('.admin-only-tk').hidden = !M.isAdmin();
    const no = params && params.get('no');
    await show(params && params.get('tab') || T.tab);
    if(no) openTicket(no);
  }
};
async function show(tab){
  if(tab === 'cfg' && !M.isAdmin()) tab = 'list';
  T.tab = tab;
  T.el.querySelectorAll('#tkTabs button').forEach(b => b.classList.toggle('active', b.dataset.t === tab));
  if(tab === 'list') return listView();
  if(tab === 'oncall') return oncallView();
  return cfgView();
}

/* ---------------- 工单列表 ---------------- */
async function listView(){
  const body = T.el.querySelector('#tkBody');
  if(!body.querySelector('#tkList')){
    body.innerHTML = `<div class="section"><div class="section-head"><div class="seg" id="tkSt"><button type="button" data-s="open">未关闭</button><button type="button" data-s="new">待处理</button>
      <button type="button" data-s="processing">处理中</button><button type="button" data-s="pending">挂起</button><button type="button" data-s="resolved">已解决</button><button type="button" data-s="closed">已关闭</button><button type="button" data-s="all">全部</button></div>
      <select class="input" id="tkPri" style="width:auto"><option value="">全部优先级</option><option>P1</option><option>P2</option><option>P3</option><option>P4</option></select>
      <input class="input" id="tkQ" type="search" placeholder="搜索编号、标题、处理人" style="width:200px"><label class="check" style="margin:0"><input type="checkbox" id="tkMine"> 只看指派给我的</label>
      <div class="tools"><button class="btn" type="button" id="tkCsv">导出 CSV</button><button class="btn primary" type="button" id="tkNew">＋ 新建工单</button></div></div>
      <div class="panel table-wrap" id="tkList"><div class="empty">加载中…</div></div></div>`;
    body.querySelector('#tkSt').addEventListener('click', e => { const b = e.target.closest('button[data-s]'); if(!b) return; T.status = b.dataset.s; loadList(); });
    body.querySelector('#tkPri').addEventListener('change', e => { T.pri = e.target.value; loadList(); });
    let tm = 0; body.querySelector('#tkQ').addEventListener('input', e => { clearTimeout(tm); tm = setTimeout(() => { T.q = e.target.value.trim(); loadList(); }, 300); });
    body.querySelector('#tkMine').addEventListener('change', e => { T.mine = e.target.checked; loadList(); });
    body.querySelector('#tkNew').addEventListener('click', () => newTicket());
    body.querySelector('#tkCsv').addEventListener('click', exportCsv);
    body.querySelector('#tkList').addEventListener('click', e => { const tr = e.target.closest('tr[data-no]'); if(tr) openTicket(tr.dataset.no); });
  }
  await loadList();
}
/* 2.52.1：导出当前筛选下的工单（状态、优先级、搜索、只看我的都生效），Excel 可直接打开 */
function exportCsv(){
  const r = T.data; if(!r || !r.items.length) return M.toast('当前筛选下没有工单', 'err');
  const o = r.options, tn = {}; (r.targets || []).forEach(x => { tn[x.id] = x.name; });
  const cell = v => { let s = String(v == null ? '' : v); if(/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const ts = v => v ? M.fmtFull(v) : '';
  const head = ['编号', '标题', '优先级', '状态', '处理人', '来源', '外部编号', '关联对象', '创建时间', '更新时间', '响应期限', '解决期限'];
  const lines = [head.map(cell).join(',')].concat(r.items.map(t => [t.no, t.title, t.priority, o.statuses[t.status] || t.status, t.assignee, o.sources[t.source] || t.source,
    t.external_id, t.target ? (tn[t.target] || t.target) : '', ts(t.created_at), ts(t.updated_at), ts(t.respond_due), ts(t.resolve_due)].map(cell).join(',')));
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n')], {type:'text/csv;charset=utf-8'}));
  a.download = 'tickets-' + new Date().toISOString().slice(0, 10) + '.csv'; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
async function loadList(){
  T.el.querySelectorAll('#tkSt button').forEach(b => b.classList.toggle('active', b.dataset.s === T.status));
  const q = new URLSearchParams({status:T.status, priority:T.pri, q:T.q}); if(T.mine) q.set('mine', '1');
  const r = await guard(() => M.api('/api/tickets?' + q)); if(!r) return;
  T.data = r;
  const c = r.counts || {}, el = T.el.querySelector('#tkList');
  T.el.querySelectorAll('#tkSt button').forEach(b => { const n = b.dataset.s === 'open' ? (c.new || 0) + (c.processing || 0) + (c.pending || 0) : c[b.dataset.s];
    b.textContent = b.textContent.replace(/\s*\d+$/, '') + (n ? ' ' + n : ''); });
  const tn = {}; (r.targets || []).forEach(x => { tn[x.id] = x.name; });
  if(!r.items.length){ el.innerHTML = '<div class="empty">没有符合条件的工单</div>'; return; }
  const more = r.limit && r.items.length >= r.limit ? `<div class="muted" style="font-size:12px;padding:8px 12px">只显示前 ${r.limit} 条，请用状态、优先级或搜索缩小范围</div>` : '';
  const o = r.options;
  el.innerHTML = `<table class="tbl"><thead><tr><th>编号</th><th>标题</th><th>优先级</th><th>状态</th><th>处理人</th><th>来源</th><th>创建</th><th>SLA</th></tr></thead><tbody>${r.items.map(t =>
    `<tr class="click" data-no="${esc(t.no)}"><td data-i18n-skip>${esc(t.no)}</td><td>${esc(t.title)}${t.target ? `<span class="sub">${esc(tn[t.target] || t.target)}</span>` : ''}</td>
    <td><span class="badge ${PR_CLS[t.priority]}">${esc(t.priority)} ${esc(o.priorities[t.priority])}</span></td><td><span class="badge ${ST_CLS[t.status]}">${esc(o.statuses[t.status])}</span></td>
    <td>${esc(t.assignee || '—')}</td><td>${esc(o.sources[t.source] || t.source)}${t.external_id ? `<span class="sub" data-i18n-skip>${esc(t.external_id)}</span>` : ''}</td><td>${M.fmtFull(t.created_at)}</td><td>${due(t)}</td></tr>`).join('')}</tbody></table>${more}`;
}
function ticketFields(t, r){
  const o = r.options, users = r.users || [];
  return `<div class="field"><label for="tf_title">标题</label><input class="input" id="tf_title" maxlength="120" value="${esc(t ? t.title : '')}"></div>
    <div class="row2"><div class="field"><label for="tf_pri">优先级</label><select class="input" id="tf_pri">${opt(Object.fromEntries(Object.entries(o.priorities).map(([k, v]) => [k, k + ' ' + v])), t ? t.priority : 'P3')}</select></div>
    <div class="field"><label for="tf_cat">类别</label><select class="input" id="tf_cat">${opt(o.categories, t ? t.category : 'incident')}</select></div></div>
    <div class="row2"><div class="field"><label for="tf_tgt">关联对象</label><select class="input" id="tf_tgt"><option value="">（无）</option>${(r.targets || []).map(x => `<option value="${esc(x.id)}" ${t && t.target === x.id ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></div>
    <div class="field"><label for="tf_asg">处理人</label><input class="input" id="tf_asg" list="tf_users" maxlength="40" value="${esc(t ? t.assignee : '')}"><datalist id="tf_users">${users.map(u => `<option value="${esc(u)}">`).join('')}</datalist></div></div>
    <div class="field"><label for="tf_descr">描述</label><textarea class="input" id="tf_descr" rows="4" maxlength="8000">${esc(t ? t.descr : '')}</textarea></div>`;
}
async function newTicket(){
  const r = T.data || await guard(() => M.api('/api/tickets')); if(!r) return;
  M.dialog({title:'新建工单', wide:true, html:ticketFields(null, r) + '<div class="err" id="tf_err"></div>', buttons:[{label:'取消'}, {label:'创建', cls:'primary', onClick:async (d, btn) => {
    const b = d.body, body = {title:b.querySelector('#tf_title').value.trim(), priority:b.querySelector('#tf_pri').value, category:b.querySelector('#tf_cat').value,
      target:b.querySelector('#tf_tgt').value, assignee:b.querySelector('#tf_asg').value.trim(), descr:b.querySelector('#tf_descr').value};
    if(!body.title){ b.querySelector('#tf_err').textContent = '请填写标题'; return; }
    btn.disabled = true;
    try{ const x = await M.api('/api/tickets', body); d.close(true); M.toast('已创建 ' + x.ticket.no); loadList(); }
    catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } b.querySelector('#tf_err').textContent = e.message; }
    finally{ btn.disabled = false; }
  }}]});
}
const EV_NAME = {created:'创建', comment:'备注', status:'状态', assign:'指派', priority:'优先级', edit:'修改', sync:'同步'};
async function openTicket(no){
  const r = await guard(() => M.api('/api/tickets/' + encodeURIComponent(no))); if(!r) return;
  const base = T.data || await guard(() => M.api('/api/tickets')) || {options:{priorities:{}, statuses:{}, categories:{}, sources:{}}};
  const t = r.ticket, o = base.options, tn = {}; (base.targets || []).forEach(x => { tn[x.id] = x.name; });
  const html = `<div class="tk-head"><span class="badge ${PR_CLS[t.priority]}">${esc(t.priority)}</span> <span class="badge ${ST_CLS[t.status]}">${esc(o.statuses[t.status])}</span>
      ${due(t)} <span class="muted" data-i18n-skip>${esc(t.no)}</span></div>
    <div class="kv-grid"><div><span>类别</span><b>${esc(o.categories[t.category] || t.category)}</b></div><div><span>关联对象</span><b>${esc(tn[t.target] || t.target || '—')}</b></div>
      <div><span>提交人</span><b>${esc(t.reporter)}</b></div><div><span>来源</span><b>${esc(o.sources[t.source] || t.source)}</b></div>
      <div><span>创建</span><b>${M.fmtDate(t.created_at)}</b></div><div><span>响应期限 / 解决期限</span><b>${M.fmtFull(t.respond_due)} / ${M.fmtFull(t.resolve_due)}</b></div>
      ${t.external_id ? `<div><span>外部系统编号</span><b data-i18n-skip>${t.external_url ? `<a href="${esc(t.external_url)}" target="_blank" rel="noopener noreferrer">${esc(t.external_id)}</a>` : esc(t.external_id)}</b></div>` : ''}</div>
    ${t.descr ? `<div class="field"><label>描述</label><div class="tk-descr">${esc(t.descr)}</div></div>` : ''}
    ${t.resolution ? `<div class="field"><label>处理结果</label><div class="tk-descr">${esc(t.resolution)}</div></div>` : ''}
    <div class="field"><label>处理过程</label><div class="tk-tl">${r.events.map(e => `<div class="tk-ev ${esc(e.kind)}"><span class="muted">${M.fmtDate(e.ts)} · ${esc(e.username || '系统')} · ${esc(EV_NAME[e.kind] || e.kind)}</span><div>${esc(e.text)}</div></div>`).join('')}</div></div>
    ${r.can_edit ? `<div class="row2"><div class="field"><label for="td_st">状态</label><select class="input" id="td_st">${opt(o.statuses, t.status)}</select></div>
      <div class="field"><label for="td_pri">优先级</label><select class="input" id="td_pri">${opt(Object.fromEntries(Object.entries(o.priorities).map(([k, v]) => [k, k + ' ' + v])), t.priority)}</select></div></div>
      <div class="field"><label for="td_asg">处理人</label><input class="input" id="td_asg" list="td_users" maxlength="40" value="${esc(t.assignee)}"><datalist id="td_users">${(base.users || []).map(u => `<option value="${esc(u)}">`).join('')}</datalist></div>
      <div class="field"><label for="td_res">处理结果（解决 / 关闭时填写）</label><textarea class="input" id="td_res" rows="2" maxlength="4000">${esc(t.resolution)}</textarea></div>` : ''}
    <div class="field"><label for="td_cm">添加备注</label><textarea class="input" id="td_cm" rows="2" maxlength="4000"></textarea></div><div class="err" id="td_err"></div>`;
  const btns = [{label:'关闭'}];
  if(M.isAdmin()) btns.unshift({label:'删除', cls:'danger', onClick:async d => {
    if(!await M.confirmDlg('删除工单', `删除 ${esc(t.no)} 及其处理过程，不能恢复。一般应改为“已关闭”。确定删除？`, '删除', true)) return;
    if(await guard(() => M.api(`/api/tickets/${t.no}/delete`, {}))){ d.close(true); M.toast('已删除'); loadList(); } }});
  btns.push({label:r.can_edit ? '保存' : '添加备注', cls:'primary', onClick:async (d, btn) => {
    const b = d.body, body = {}, cm = b.querySelector('#td_cm').value.trim();
    if(cm) body.comment = cm;
    if(r.can_edit){ body.status = b.querySelector('#td_st').value; body.priority = b.querySelector('#td_pri').value; body.assignee = b.querySelector('#td_asg').value.trim(); body.resolution = b.querySelector('#td_res').value; }
    btn.disabled = true;
    try{ await M.api(`/api/tickets/${t.no}/update`, body); M.toast('已保存'); d.close(true); if(T.tab === 'list') loadList(); }
    catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } b.querySelector('#td_err').textContent = e.message; }
    finally{ btn.disabled = false; }
  }});
  M.dialog({title:t.title, wide:true, html, buttons:btns});
}

/* ---------------- 值班 ---------------- */
async function oncallView(){
  const body = T.el.querySelector('#tkBody');
  body.innerHTML = `<div class="section"><div class="section-head"><h2>值班安排</h2><span class="muted" style="font-size:12px">当前时间在“开始–结束”之间的人员显示在大屏“值班响应矩阵”中；结束时间留空表示长期在岗</span>
    <div class="tools">${M.isAdmin() ? '<label class="check" style="margin:0"><input type="checkbox" id="ocPast"> 显示已结束</label><button class="btn primary" type="button" id="ocNew">＋ 添加值班</button>' : ''}</div></div>
    <div class="panel table-wrap" id="ocList"><div class="empty">加载中…</div></div></div>`;
  const nb = body.querySelector('#ocNew'); if(nb) nb.addEventListener('click', () => shiftForm(null));
  const pc = body.querySelector('#ocPast'); if(pc) pc.addEventListener('change', loadOncall);
  body.querySelector('#ocList').addEventListener('click', async e => {
    const b = e.target.closest('button'); if(!b) return;
    const s = T.oncall.find(x => String(x.id) === (b.dataset.ed || b.dataset.rm));
    if(b.dataset.ed) shiftForm(s);
    else if(b.dataset.rm && await M.confirmDlg('删除值班记录', `删除 ${esc(s.name)} 的这条值班安排？`, '删除', true)){
      if(await guard(() => M.api(`/api/admin/oncall/${s.id}/delete`, {}), b)){ M.toast('已删除'); loadOncall(); } }
  });
  await loadOncall();
}
async function loadOncall(){
  const past = T.el.querySelector('#ocPast'), r = await guard(() => M.api('/api/oncall' + (past && past.checked ? '?past=1' : ''))); if(!r) return;
  T.oncall = r.items; const el = T.el.querySelector('#ocList');
  if(!r.items.length){ el.innerHTML = '<div class="empty">还没有值班安排</div>'; return; }
  el.innerHTML = `<table class="tbl"><thead><tr><th>姓名</th><th>岗位</th><th>联系方式</th><th>平台账号</th><th>开始</th><th>结束</th><th>状态</th><th></th></tr></thead><tbody>${r.items.map(s =>
    `<tr><td>${esc(s.name)}${s.note ? `<span class="sub">${esc(s.note)}</span>` : ''}</td><td>${esc(s.role || '—')}</td><td>${esc(s.contact || '—')}</td><td>${esc(s.username || '—')}</td>
    <td>${s.start ? M.fmtDate(s.start) : '—'}</td><td>${s.end ? M.fmtDate(s.end) : '长期'}</td>
    <td>${s.now ? '<span class="badge ok">在岗</span>' : s.end && s.end < r.now ? '<span class="badge muted">已结束</span>' : '<span class="badge info">待接班</span>'}${s.source === 'api' ? '<span class="sub">外部系统同步</span>' : ''}</td>
    <td class="actions">${M.isAdmin() ? `<button class="btn sm" type="button" data-ed="${s.id}">修改</button> <button class="btn sm danger" type="button" data-rm="${s.id}">删除</button>` : ''}</td></tr>`).join('')}</tbody></table>`;
}
function shiftForm(s){
  const now = Math.floor(Date.now() / 1000);
  M.dialog({title:s ? '修改值班' : '添加值班', html:`<div class="row2"><div class="field"><label for="oc_name">姓名</label><input class="input" id="oc_name" maxlength="40" value="${esc(s ? s.name : '')}"></div>
    <div class="field"><label for="oc_role">岗位</label><input class="input" id="oc_role" maxlength="40" value="${esc(s ? s.role : '')}"></div></div>
    <div class="row2"><div class="field"><label for="oc_ct">联系方式</label><input class="input" id="oc_ct" maxlength="60" value="${esc(s ? s.contact : '')}"></div>
    <div class="field"><label for="oc_user">平台账号（用于显示他正在处理的工单）</label><input class="input" id="oc_user" maxlength="64" value="${esc(s ? s.username : '')}"></div></div>
    <div class="row2"><div class="field"><label for="oc_start">开始</label><input class="input" id="oc_start" type="datetime-local" value="${toLocal(s ? s.start : now)}"></div>
    <div class="field"><label for="oc_end">结束（留空 = 长期）</label><input class="input" id="oc_end" type="datetime-local" value="${toLocal(s ? s.end : now + 12 * 3600)}"></div></div>
    <div class="field"><label for="oc_note">备注</label><input class="input" id="oc_note" maxlength="200" value="${esc(s ? s.note : '')}"></div><div class="err" id="oc_err"></div>`,
    buttons:[{label:'取消'}, {label:'保存', cls:'primary', onClick:async (d, btn) => {
      const b = d.body, body = {name:b.querySelector('#oc_name').value.trim(), role:b.querySelector('#oc_role').value.trim(), contact:b.querySelector('#oc_ct').value.trim(),
        username:b.querySelector('#oc_user').value.trim(), start:fromLocal(b.querySelector('#oc_start').value), end:fromLocal(b.querySelector('#oc_end').value), note:b.querySelector('#oc_note').value.trim()};
      btn.disabled = true;
      try{ await M.api(s ? `/api/admin/oncall/${s.id}/update` : '/api/admin/oncall', body); d.close(true); M.toast('已保存'); loadOncall(); }
      catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } b.querySelector('#oc_err').textContent = e.message; }
      finally{ btn.disabled = false; }
    }}]});
}

/* ---------------- 对接与 SLA ---------------- */
async function cfgView(){
  const r = await guard(() => M.api('/api/admin/tickets/settings')); if(!r) return;
  T.cfg = r;
  const base = r.base || location.origin, i = r.inbound, o = r.outbound, a = r.auto;
  const pri = Object.keys(r.options.priorities);
  const body = T.el.querySelector('#tkBody');
  const curl = `curl -X POST ${base}/api/ext/v1/tickets \\\n  -H "Authorization: Bearer <令牌>" -H "Content-Type: application/json" \\\n  -d '{"external_id":"SN-10023","title":"ERP 无法登录","priority":"P2","assignee":"zhangwei","comment":"来自服务台"}'`;
  body.innerHTML = `
  <div class="section"><div class="section-head"><h2>SLA 时限</h2><span class="muted" style="font-size:12px">按优先级计算响应期限和解决期限（分钟），用于超时提醒和大屏 SLA 达成率</span></div>
    <div class="panel panel-pad table-wrap"><table class="tbl"><thead><tr><th>优先级</th><th>响应（分钟）</th><th>解决（分钟）</th></tr></thead><tbody>${pri.map(p => `<tr><td><span class="badge ${PR_CLS[p]}">${p} ${esc(r.options.priorities[p])}</span></td>
      <td><input class="input" type="number" min="1" data-sla="${p}" data-i="0" value="${r.sla[p][0]}" style="width:100%;max-width:120px;min-width:64px"></td><td><input class="input" type="number" min="1" data-sla="${p}" data-i="1" value="${r.sla[p][1]}" style="width:100%;max-width:120px;min-width:64px"></td></tr>`).join('')}</tbody></table></div></div>
  <div class="section"><div class="section-head"><h2>告警自动生成工单</h2></div><div class="panel panel-pad">
    <label class="check"><input type="checkbox" id="ta_on" ${a.enabled ? 'checked' : ''}> 告警触发时自动创建工单（同一告警未关闭时不重复创建；维护窗口内的告警不创建）</label>
    <div class="row2"><div class="field"><label>哪些级别</label><label class="check"><input type="checkbox" id="ta_crit" ${a.levels.includes('crit') ? 'checked' : ''}> 严重（含警告升级为严重）</label><label class="check"><input type="checkbox" id="ta_warn" ${a.levels.includes('warn') ? 'checked' : ''}> 警告</label></div>
      <div class="field"><label>工单优先级</label><div class="row2"><select class="input" id="ta_pc">${opt(Object.fromEntries(pri.map(p => [p, '严重 → ' + p])), a.priority.crit)}</select><select class="input" id="ta_pw">${opt(Object.fromEntries(pri.map(p => [p, '警告 → ' + p])), a.priority.warn)}</select></div></div></div>
    <div class="row2"><div class="field"><label for="ta_asg">默认处理人（可空）</label><input class="input" id="ta_asg" maxlength="40" value="${esc(a.assignee)}"></div>
      <div class="field"><label>告警恢复时</label><label class="check"><input type="checkbox" id="ta_res" ${a.auto_resolve ? 'checked' : ''}> 还没人处理（待处理）的工单自动标为已解决；已有人处理的只添加备注</label></div></div></div></div>
  <div class="section"><div class="section-head"><h2>外部工单系统对接（接收）</h2><span class="muted" style="font-size:12px">服务台 / ITSM 系统用令牌调用本平台接口：创建或同步工单、查询变更、同步值班表</span></div><div class="panel panel-pad">
    <div class="section-head" style="margin-bottom:8px"><span>${i.has_token ? `令牌 <code data-i18n-skip>tkt_…${esc(i.token_hint)}</code>，创建于 ${M.fmtDate(i.created_at)}${i.last_used ? '，最近调用 ' + M.fmtDate(i.last_used) : '，尚未调用'}` : '尚未生成令牌'}</span>
      <div class="tools">${i.has_token ? `<label class="check" style="margin:0"><input type="checkbox" id="ti_on" ${i.enabled ? 'checked' : ''}> 启用接口</label><button class="btn sm danger" type="button" id="tiRevoke">吊销令牌</button>` : ''}<button class="btn sm primary" type="button" id="tiNew">${i.has_token ? '重新生成令牌' : '生成令牌'}</button></div></div>
    <details><summary>接口说明</summary><div class="hint" style="margin:8px 0">认证：<code>Authorization: Bearer &lt;令牌&gt;</code>，JSON，每分钟最多 120 次。字段：title、descr、priority（P1–P4）、status（new / processing / pending / resolved / closed）、category（incident / request / change / problem）、assignee、target（服务器 ID 或 site:&lt;id&gt;）、external_id、external_url、resolution、comment。</div>
      <div class="table-wrap"><table class="tbl"><tbody>
      <tr><td data-i18n-skip><code>POST /api/ext/v1/tickets</code></td><td>新建工单；带 external_id 且已存在时改为更新（双向同步用）</td></tr>
      <tr><td data-i18n-skip><code>GET /api/ext/v1/tickets?since=&lt;时间戳&gt;&amp;status=all</code></td><td>拉取有变化的工单（增量同步）</td></tr>
      <tr><td data-i18n-skip><code>GET / POST /api/ext/v1/tickets/&lt;编号或 external_id&gt;</code></td><td>查询详情（含处理过程）/ 修改、添加备注</td></tr>
      <tr><td data-i18n-skip><code>GET / POST /api/ext/v1/oncall</code></td><td>查询值班 / 用 {"items":[{name, role, contact, start, end}]} 替换外部同步的值班表</td></tr></tbody></table></div>
      <pre class="ai-code" data-i18n-skip style="margin-top:8px">${esc(curl)}</pre></details></div></div>
  <div class="section"><div class="section-head"><h2>推送到外部工单系统（Webhook）</h2><span class="muted" style="font-size:12px">本平台的工单变化实时 POST 到外部系统；外部系统通过接口改的不会推回去（避免循环）</span></div><div class="panel panel-pad">
    <label class="check"><input type="checkbox" id="to_on" ${o.enabled ? 'checked' : ''}> 启用推送</label>
    <div class="field"><label for="to_url">推送地址</label><input class="input" id="to_url" maxlength="500" value="${esc(o.url)}"></div>
    <div class="field"><label for="to_sec">签名密钥${o.has_secret ? '（已设置，留空不修改）' : '（可选，16 位以上）'}</label><input class="input" id="to_sec" type="password" autocomplete="new-password" maxlength="200">
      ${o.has_secret ? '<label class="check"><input type="checkbox" id="to_clr"> 清除签名密钥</label>' : ''}<span class="hint">设置后每次推送带 <code>X-Monitor-Signature: sha256=HMAC(密钥, 请求体)</code>，外部系统据此验证来源。</span></div>
    <div class="field"><label>推送哪些事件</label>${r.options.events.map(e => `<label class="check"><input type="checkbox" class="to_ev" value="${e}" ${o.events.includes(e) ? 'checked' : ''}> ${{created:'新建', updated:'修改', commented:'备注', resolved:'解决', closed:'关闭'}[e]}</label>`).join('')}</div>
    <label class="check"><input type="checkbox" id="to_vf" ${o.verify ? 'checked' : ''}> 校验 HTTPS 证书</label>
    <div class="muted" style="font-size:12px;margin-top:8px">${o.last_at ? '最近推送：' + M.fmtDate(o.last_at) + ' · ' + esc(o.last_status) : '尚未推送'}</div>
    <div style="margin-top:10px"><button class="btn sm" type="button" id="toTest">发送测试推送</button></div></div></div>
  <div style="display:flex;justify-content:flex-end;margin-bottom:30px"><button class="btn primary" type="button" id="tcSave">保存设置</button></div>`;
  body.querySelector('#tcSave').addEventListener('click', e => saveCfg(e.currentTarget));
  body.querySelector('#toTest').addEventListener('click', async e => { const x = await guard(() => M.api('/api/admin/tickets/test-push', {}), e.currentTarget);
    if(x) M.toast(x.ok ? '推送成功：' + x.status : '推送失败：' + x.status, x.ok ? '' : 'err'); });
  body.querySelector('#tiNew').addEventListener('click', tokenForm);
  const rv = body.querySelector('#tiRevoke'); if(rv) rv.addEventListener('click', async () => {
    if(!await M.confirmDlg('吊销令牌', '吊销后外部系统立即无法调用接口。确定吊销？', '吊销', true)) return;
    if(await guard(() => M.api('/api/admin/tickets/token', {action:'revoke'}))){ M.toast('已吊销'); cfgView(); } });
}
async function saveCfg(btn){
  const b = T.el.querySelector('#tkBody'), r = T.cfg, sla = {};
  Object.keys(r.options.priorities).forEach(p => { sla[p] = [0, 1].map(i => +b.querySelector(`[data-sla="${p}"][data-i="${i}"]`).value); });
  const levels = []; if(b.querySelector('#ta_crit').checked) levels.push('crit'); if(b.querySelector('#ta_warn').checked) levels.push('warn');
  const body = {sla, auto:{enabled:b.querySelector('#ta_on').checked, levels, priority:{crit:b.querySelector('#ta_pc').value, warn:b.querySelector('#ta_pw').value},
      auto_resolve:b.querySelector('#ta_res').checked, assignee:b.querySelector('#ta_asg').value.trim()},
    outbound:{enabled:b.querySelector('#to_on').checked, url:b.querySelector('#to_url').value.trim(), events:[...b.querySelectorAll('.to_ev')].filter(x => x.checked).map(x => x.value),
      verify:b.querySelector('#to_vf').checked}};
  const sec = b.querySelector('#to_sec').value; if(sec) body.outbound.secret = sec;
  const clr = b.querySelector('#to_clr'); if(clr && clr.checked) body.outbound.clear_secret = true;
  const ion = b.querySelector('#ti_on'); if(ion) body.inbound = {enabled:ion.checked};
  if(await guard(() => M.api('/api/admin/tickets/settings', body), btn)){ M.toast('已保存'); cfgView(); }
}
function tokenForm(){
  const has = T.cfg && T.cfg.inbound.has_token;
  const d = M.dialog({title:has ? '重新生成对接令牌' : '生成对接令牌', html:`${has ? '<div class="callout warn">重新生成后旧令牌立即失效，外部系统要换成新令牌。</div>' : ''}
    ${M.ME.mfa ? M.stepUpHtml() : '<div class="field"><label for="tt_pw">请输入控制台登录密码确认</label><input class="input" id="tt_pw" type="password" autocomplete="current-password"></div>'}<div class="err" id="tt_err"></div>`,
    buttons:[{label:'取消'}, {label:'生成', cls:'primary', onClick:(dd, btn) => go(dd, btn)}]});
  if(M.ME.mfa) M.wireStepUp(d.body, () => go(d));
  async function go(dd, btn){
    const b = dd.body, body = {action:'create'}, pw = b.querySelector('#tt_pw');
    if(pw) body.password = pw.value; else M.stepUpBody(b, body);
    if(btn) btn.disabled = true;
    try{
      const x = await M.api('/api/admin/tickets/token', body); dd.close(true);
      const sh = M.dialog({title:'对接令牌', html:`<div class="callout warn">令牌只显示这一次，请立即配置到外部工单系统或保存到密码管理器；不要发到聊天群或写进代码仓库。</div>
        <div class="field"><label>令牌</label><div class="agent-copy"><code data-i18n-skip>${esc(x.token)}</code><button class="btn sm" type="button" id="ttCp">复制</button></div></div>`, buttons:[{label:'我已保存', cls:'primary'}]});
      sh.body.querySelector('#ttCp').addEventListener('click', () => copy(x.token));
      cfgView();
    }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } b.querySelector('#tt_err').textContent = e.message; }
    finally{ if(btn) btn.disabled = false; }
  }
}
})();
