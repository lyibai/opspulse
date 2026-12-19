'use strict';
/* =====================================================================
 * OpsPulse · 管理页面
 *   监控对象    #/servers   增删改、排序、启停、测试连接、输入密码自动部署监控公钥、信任主机指纹、立即采集
 *   告警与通知  #/settings  全局阈值、按服务器覆盖、每台是否通知、Webhook / 邮件通道与测试、周报
 *   系统设置    #/system    登录安全、登录方式、网页终端、品牌与外观、许可证、数据保留（1.3.1）
 *   账号管理    #/users     新增、角色（管理员 / 只读）、启停、重置密码、删除
 *   操作日志    #/audit     登录与所有管理操作的记录
 *   个人设置    #/account   修改自己的密码
 * 依赖 app.js 暴露的 window.Mon。权限以后端校验为准，这里只是界面。
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;

function stepsHtml(steps){
  return `<div class="steps">${steps.map(s=>`<div class="step ${s.ok===true?'ok':s.ok===false?'fail':'run'}">
    <span class="ic">${s.ok===true?'✓':s.ok===false?'✕':'…'}</span><span class="t"><b>${esc(s.step)}</b><span>${esc(s.message||'')}</span>${s.output ? `<details class="dev-more"><summary>执行输出</summary><pre class="mono db-example">${esc(s.output)}</pre></details>` : ''}</span></div>`).join('')}</div>`;
}
/* 登录过期交给 app.js 处理（回到登录页）；其他错误就地提示，不影响页面顶部的数据刷新状态 */
function authFail(e){ if(e instanceof M.AuthError){ M.handleError(e); return true; } return false; }
async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(!authFail(e)) M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
function copyText(text){
  if(navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(()=>M.toast('已复制'));
  const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); M.toast('已复制'); }catch(e){ M.toast('复制失败，请手动选择复制', 'err'); }
  ta.remove(); return Promise.resolve();
}

/* ============================ 监控对象（服务器、网络设备、通用设备与应用） ============================ */
const S = {list:[], key:'', lastCycle:0, el:null};

M.views.servers = {
  async enter(el, params){
    S.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `
        <div class="section-head">
          <h2>监控中的对象</h2><span class="badge muted" id="srvCount"></span>
          <div class="tools">
            <span class="muted" id="lastCycle" style="font-size:12px"></span>
            <button class="btn" type="button" id="collectNow">立即采集</button>
            <button class="btn" type="button" id="scanNet">内网扫描添加</button>
            <button class="btn primary" type="button" id="addSrv">＋ 添加监控对象</button>
          </div>
        </div>
        <div class="panel table-wrap" id="srvAdminTable"></div>
        <div class="section" style="margin-top:20px">
          <div class="section-head"><h2>监控公钥</h2></div>
          <div class="panel panel-pad">
            <p class="muted" style="font-size:12.5px;margin-bottom:10px">添加服务器时可输入目标服务器密码自动部署；如果目标服务器不允许密码登录，请把下面这行手动追加到目标账号的 <span class="mono">~/.ssh/authorized_keys</span>，再勾选“已手动放好公钥”。</p>
            <div class="keybox"><code id="pubKey">-</code><button class="btn" type="button" id="copyKey">复制</button></div>
          </div>
        </div>`;
      el.querySelector('#addSrv').addEventListener('click', ()=>serverForm(null));
      el.querySelector('#scanNet').addEventListener('click', ()=>networkScanDlg());
      el.querySelector('#copyKey').addEventListener('click', ()=>S.key && copyText(S.key));
      el.querySelector('#collectNow').addEventListener('click', async e=>{
        const r = await guard(()=>M.api('/api/admin/collect-now', {}), e.currentTarget);
        if(r){ M.toast(r.message); setTimeout(()=>{ M.refresh(); loadServers(); }, 15000); }
      });
      el.querySelector('#srvAdminTable').addEventListener('click', onServerTableClick);
    }
    await loadServers();
    const edit = params && params.get('edit');
    if(edit){ const s = S.list.find(x=>x.id===edit); if(s) serverForm(s); history.replaceState(null, '', '#/servers'); }
  }
};

async function loadServers(){
  await M.loadGroups();
  const r = await guard(()=>M.api('/api/admin/servers'));
  if(!r) return;
  S.list = r.servers; S.key = r.public_key; S.lastCycle = r.last_cycle; S.thrDef = r.thr_defaults || {};
  S.nodes = M.ME.role === 'admin' ? ((await M.api('/api/admin/nodes').catch(()=>null)) || {}).nodes || [] : [];
  const t = await guard(()=>M.api('/api/admin/templates')); S.tpls = t ? t.templates : (S.tpls || []);
  if(!S.dbEngines && S.list.some(x=>x.snmp && x.snmp.db)){ const de = await guard(()=>M.api('/api/admin/db-engines')); if(de){ S.dbEngines = de.engines; S.dbCats = de.cats; } }
  S.el.querySelector('#pubKey').textContent = r.public_key || '未找到监控公钥';
  S.el.querySelector('#lastCycle').textContent = r.last_cycle ? '最近一轮采集 ' + M.fmtFull(r.last_cycle) : '';
  const on = S.list.filter(s=>s.enabled).length;
  S.el.querySelector('#srvCount').textContent = `${on} 台监控中 · ${S.list.length - on} 台已停用`;
  renderServerTable();
}

function lastHtml(s){
  if(!s.enabled) return '<span class="badge muted">已停用</span>';
  const l = s.last;
  if(!l) return '<span class="badge muted">等待采集</span>';
  const age = M.nowSec() - l.ts;
  return (l.ok ? '<span class="badge ok">正常</span>' : `<span class="badge err" title="${esc(l.error)}">失败</span>`) +
    `<span class="sub">${M.fmtAgo(age)}${l.ok ? '' : ' · ' + esc((l.error||'').slice(0,40))}</span>`;
}
const SSH_CT = ['ssh', 'windows'];
const SRV_METRICS = [                                   // 1.6.7 metrics that can be switched off per server
  {k:'cpu', label:'CPU 使用率（%）', max:100, step:1, ct:['ssh', 'windows', 'local', 'snmp', 'agent']},
  {k:'mem', label:'内存使用率（%）', max:100, step:1, ct:['ssh', 'windows', 'local', 'snmp', 'agent']},
  {k:'disk', label:'磁盘使用率（每个分区，%）', max:100, step:1, ct:['ssh', 'windows', 'local', 'snmp', 'agent']},
  {k:'load', label:'负载（CPU 核数的倍数）', max:20, step:0.1, ct:['ssh', 'local', 'agent']},
  {k:'swap', label:'Swap / 页面文件使用率（%）', max:100, step:1, ct:['ssh', 'windows', 'local', 'agent']}];
const VENDORS = [['', '自动识别'], ['h3c', 'H3C'], ['huawei', '华为'], ['cisco', 'Cisco'], ['fortinet', '飞塔 FortiGate'], ['other', '其他（标准 MIB）']];
/* v2.13 分组：管理员可选任意分组或“未分组”；分组管理员只能选自己管理的分组 */
function groupOptions(cur){
  const gs = M.groups().filter(g=>M.isAdmin() || g.can_manage);
  return (M.isAdmin() ? `<option value="" ${!cur ? 'selected' : ''}>未分组</option>` : '')
    + gs.map(g=>`<option value="${g.id}" ${g.id === cur ? 'selected' : ''}>${esc(g.path)}</option>`).join('');
}
function groupField(id, cur){
  return `<div class="field"><label for="${id}">分组</label><select class="input" id="${id}">${groupOptions(cur)}</select>
    <span class="hint">决定哪些账号能看到它（见“分组与权限”）</span></div>`;
}
function devChecks(sn){
  const out = [];
  if(sn.snmp_on) out.push('SNMP'); if(sn.ping) out.push('Ping'); if((sn.tcp||[]).length) out.push('TCP ' + sn.tcp.join(','));
  if(sn.http && sn.http.url) out.push('HTTP'); if(sn.dns) out.push('DNS'); if(sn.ntp) out.push('NTP');
  return out.join(' · ');
}
function connCell(s){
  if(s.conn_type === 'local') return '<span class="badge info">本机</span>';
  if(s.conn_type === 'agent'){
    const a = s.agent || {};
    const st = !a.id ? '<span class="badge warn">未接入</span>' : a.revoked ? '<span class="badge err">已吊销</span>'
      : a.online ? '<span class="badge ok">在线</span>' : '<span class="badge err">未上报</span>';
    return `${st} <span class="badge">Agent</span> <span class="mono">${esc(a.ip || s.host || '')}</span>
      <span class="sub">${esc(a.os || '')}${a.mode === 'pull' ? ' · 平台拉取' : ' · 主动推送'}${a.agent_version ? ' · ' + esc(a.agent_version) : ''}${a.ago != null ? ' · ' + M.fmtAgo(a.ago) + '上报' : ''}</span>`;
  }
  if(s.conn_type === 'device' && (s.snmp || {}).db && s.snmp.db.engine){
    const sn = s.snmp, db = sn.db, probe = sn.probe ? S.list.find(x=>x.id === sn.probe) : null;
    const eng = (S.dbEngines || []).find(e=>e.id === db.engine);
    return `<span class="badge">数据库</span> <span class="mono">${esc(s.host)}${db.port ? ':' + db.port : ''}</span><span class="sub">${esc(eng ? eng.name : db.engine)}${db.database ? ' · ' + esc(db.database) : ''}${db.user ? ' · ' + esc(db.user) : ''}${(sn.items_on || []).length ? ' · ' + sn.items_on.length + ' 项指标' : ''} · ${sn.probe ? '经探针 ' + esc(probe ? probe.name : sn.probe) : '直连'}</span>`;
  }
  if(s.conn_type === 'device'){
    const sn = s.snmp || {}, probe = sn.probe ? S.list.find(x=>x.id === sn.probe) : null;
    const tpl = sn.template ? (S.tpls || []).find(t=>t.id === sn.template) : null;
    return `<span class="badge">设备</span> <span class="mono">${esc(s.host)}</span><span class="sub">${esc(devChecks(sn)) || '—'}${sn.template ? ' · 模板 <span>' + esc(tpl ? tpl.name : sn.template) + '</span>' : ''} · ${sn.probe ? '经探针 ' + esc(probe ? probe.name : sn.probe) : '直连'}</span>`;
  }
  if(s.conn_type === 'snmp'){
    const sn = s.snmp || {}, probe = sn.probe ? S.list.find(x=>x.id === sn.probe) : null;
    return `<span class="badge">SNMP</span> <span class="mono">${esc(s.host)}:${s.port}</span><span class="sub">${sn.probe ? '经探针 ' + esc(probe ? probe.name : sn.probe) : '直连'}${sn.vendor ? ' · ' + esc((VENDORS.find(v=>v[0] === sn.vendor) || ['', sn.vendor])[1]) : ''}</span>`;
  }
  return `${s.conn_type === 'windows' ? '<span class="badge">Windows</span> ' : ''}<span class="mono">${esc(s.user)}@${esc(s.host)}:${s.port}</span>${s.jump ? `<span class="sub">经跳板 ${esc(s.jump)}</span>` : ''}`;
}
/* 2.0: search and 200 per page, so the list stays quick with thousands of objects */
const SRV_PAGE = 200;
function srvMatches(s){
  const q = (S.q || '').toLowerCase();
  if(!q) return true;
  return [s.name, s.id, s.host, s.note, s.node, M.groupPath && s.group_id ? M.groupPath(s.group_id) : ''].some(v=>String(v || '').toLowerCase().includes(q));
}
function renderServerTable(){
  const matched = S.list.filter(srvMatches);
  const pages = Math.max(1, Math.ceil(matched.length / SRV_PAGE));
  S.page = Math.min(S.page || 0, pages - 1);
  const shown = matched.slice(S.page * SRV_PAGE, (S.page + 1) * SRV_PAGE);
  const idx = new Map(S.list.map((x, k)=>[x.id, k]));
  const rows = shown.map(s=>{ const i = idx.get(s.id); return `<tr data-id="${esc(s.id)}">
    <td data-l="排序" class="nowrap">
      ${M.isAdmin() ? `<button class="btn sm ghost" type="button" data-act="up" ${i===0?'disabled':''} aria-label="上移">↑</button>
      <button class="btn sm ghost" type="button" data-act="down" ${i===S.list.length-1?'disabled':''} aria-label="下移">↓</button>` : ''}</td>
    <td data-l="服务器"><b>${esc(s.name)}</b><span class="sub mono">${esc(s.id)}</span>${s.group_id ? `<span class="sub">📁 ${esc(M.groupPath(s.group_id))}</span>` : ''}</td>
    <td data-l="连接">${connCell(s)}</td>
    <td data-l="最近采集">${lastHtml(s)}</td>
    <td data-l="备注">${esc(s.note || '')}${s.notify === 0 ? ' <span class="badge muted">不通知</span>' : ''}</td>
    <td class="actions"><div class="btn-group" style="justify-content:flex-end">
      <button class="btn sm" type="button" data-act="test">测试</button>
      <button class="btn sm" type="button" data-act="edit">编辑</button>
      ${['ssh', 'windows', 'agent'].includes(s.conn_type) ? `<button class="btn sm" type="button" data-act="agent" title="安装监控 Agent，之后不需要给平台开 SSH 账号">${s.conn_type === 'agent' ? '重新接入' : '接入 Agent'}</button>` : ''}
      ${['ssh', 'windows', 'local', 'agent'].includes(s.conn_type) ? '<button class="btn sm" type="button" data-act="discover" title="查找这台主机上的数据库、Web 服务、容器，单独加入监控">发现应用</button>' : ''}
      ${SSH_CT.includes(s.conn_type) ? '<button class="btn sm" type="button" data-act="deploy">部署公钥</button><button class="btn sm" type="button" data-act="trust">信任指纹</button>' : ''}
      <button class="btn sm" type="button" data-act="toggle">${s.enabled ? '停用' : '启用'}</button>
      <button class="btn sm danger" type="button" data-act="delete">删除</button></div></td></tr>`; }).join('');
  const bar = S.list.length > 50 ? `<div class="srv-bar"><input class="input" id="srvAdminQ" placeholder="搜索名称、ID、地址、分组、备注" value="${esc(S.q || '')}" style="max-width:320px">
      ${pages > 1 ? `<span class="pager"><button type="button" class="btn sm ghost" data-pg="${S.page - 1}" ${S.page ? '' : 'disabled'}>‹ 上一页</button>
      <span class="pager-txt"><b>${S.page * SRV_PAGE + 1}–${Math.min(matched.length, (S.page + 1) * SRV_PAGE)}</b> / ${matched.length}</span>
      <button type="button" class="btn sm ghost" data-pg="${S.page + 1}" ${S.page < pages - 1 ? '' : 'disabled'}>下一页 ›</button></span>` : `<span class="dim">${matched.length} 个</span>`}</div>` : '';
  S.el.querySelector('#srvAdminTable').innerHTML = bar + `<table class="tbl stack">
    <thead><tr><th>排序</th><th>服务器</th><th>连接</th><th>最近采集</th><th>备注</th><th class="actions">操作</th></tr></thead>
    <tbody>${rows || (S.list.length ? '<tr><td colspan="6" class="empty">没有符合条件的对象</td></tr>' : '<tr><td colspan="6" class="empty">还没有监控对象，点击右上角“添加监控对象”</td></tr>')}</tbody></table>`;
  const qi = S.el.querySelector('#srvAdminQ');
  if(qi){
    qi.addEventListener('input', ()=>{ S.q = qi.value.trim(); S.page = 0; clearTimeout(S.qT);
      S.qT = setTimeout(()=>{ renderServerTable(); const n = S.el.querySelector('#srvAdminQ'); if(n){ n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }, 200); });
  }
  S.el.querySelectorAll('#srvAdminTable [data-pg]').forEach(b=>b.addEventListener('click', ()=>{ S.page = +b.dataset.pg; renderServerTable(); }));
}

async function onServerTableClick(e){
  const b = e.target.closest('button[data-act]'); if(!b) return;
  const id = b.closest('tr').dataset.id, s = S.list.find(x=>x.id===id); if(!s) return;
  const act = b.dataset.act;
  if(act === 'up' || act === 'down'){
    const ids = S.list.map(x=>x.id), i = ids.indexOf(id), j = act === 'up' ? i-1 : i+1;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    if(await guard(()=>M.api('/api/admin/servers/reorder', {ids}), b)){ await loadServers(); M.refresh(); }
  }else if(act === 'test'){
    b.textContent = '测试中…';
    const r = await guard(()=>M.api(`/api/admin/servers/${id}/test`, {}), b);
    b.textContent = '测试';
    if(r) M.toast(`${s.name}：${r.message}`, r.ok ? '' : 'err');
  }else if(act === 'edit') serverForm(s);
  else if(act === 'agent') agentDialog(s);
  else if(act === 'discover'){
    const r = await guard(()=>M.api(`/api/admin/servers/${id}/discover`), b);
    if(!r) return;
    if(!r.ready) M.toast('还没有采集到这台主机的数据，请稍后再试', 'err');
    else if(!r.items.length) M.toast(`${s.name}：没有发现尚未监控的数据库或应用`);
    else discoverDialog(s, r.items);
  }
  else if(act === 'deploy') deployDialog(s);
  else if(act === 'trust'){
    const ok = await M.confirmDlg('信任主机指纹', `<div class="callout warn">只有在你确认 <b>${esc(s.name)}</b> 刚重装系统或更换过 SSH 主机密钥时才这样做。
      如果没有做过这些操作，指纹变化可能意味着连接被冒充，请先排查。</div>
      <p style="font-size:13px">将删除已保存的主机指纹，并接受服务器当前出示的指纹。</p>`, '信任当前指纹', true);
    if(!ok) return;
    const r = await guard(()=>M.api(`/api/admin/servers/${id}/trust-hostkey`, {}), b);
    if(r){ M.toast(r.message, r.ok ? '' : 'err'); loadServers(); }
  }else if(act === 'toggle'){
    if(s.enabled && !await M.confirmDlg('停用服务器', `停用后不再采集 <b>${esc(s.name)}</b>，总览页也不再显示；历史数据保留，可随时重新启用。`, '停用', true)) return;
    if(await guard(()=>M.api(`/api/admin/servers/${id}/update`, {enabled: !s.enabled}), b)){
      M.toast(s.enabled ? '已停用' : '已启用，约 10 秒后出现数据'); await loadServers(); M.refresh();
    }
  }else if(act === 'delete') deleteDialog(s);
}

/* 1.6.7: metric checkboxes + per-object thresholds for template items (devices and databases) */
function itemPickHtml(items, onSet, thr, offKeys){
  const fmt = x=>x === null || x === undefined ? '' : x;
  return `<table class="tbl compact"><thead><tr><th style="width:28px"></th><th>指标</th><th>单位</th><th>警告</th><th>严重</th></tr></thead><tbody>${items.map(i=>{
    const num = i.type === 'gauge' || i.type === 'counter', t = thr[i.key] || [];
    return `<tr data-k="${esc(i.key)}"><td><input type="checkbox" data-on="${esc(i.key)}" ${onSet.has(i.key) ? 'checked' : ''} aria-label="${esc(i.name)}"></td>
      <td>${esc(i.name)} <span class="sub mono" style="display:inline">${esc(i.key)}</span>${(offKeys || []).includes(i.key) ? ' <span class="badge muted">默认不选</span>' : ''}</td>
      <td class="nowrap">${esc(i.unit || (i.type === 'status' ? '状态' : i.type === 'text' ? '文本' : ''))}</td>
      <td>${num ? `<input class="input sm" data-w type="number" step="any" style="max-width:90px" value="${esc(String(fmt(t[0])))}" placeholder="${esc(String(fmt(i.warn)))}" title="${i.cmp === '<' ? '低于' : '高于'}此值告警">` : ''}</td>
      <td>${num ? `<input class="input sm" data-c type="number" step="any" style="max-width:90px" value="${esc(String(fmt(t[1])))}" placeholder="${esc(String(fmt(i.crit)))}">` : ''}</td></tr>`;
  }).join('')}</tbody></table>`;
}
function itemPickRead(box, items){
  const on = [...box.querySelectorAll('input[data-on]')].filter(x=>x.checked).map(x=>x.dataset.on), thr = {};
  box.querySelectorAll('tr[data-k]').forEach(tr=>{
    const w = tr.querySelector('[data-w]'), c = tr.querySelector('[data-c]');
    if(w && c && (w.value.trim() !== '' || c.value.trim() !== '')){
      const it = items.find(i=>i.key === tr.dataset.k) || {};
      const wv = w.value.trim() === '' ? it.warn : +w.value, cv = c.value.trim() === '' ? it.crit : +c.value;
      if(wv !== it.warn || cv !== it.crit) thr[tr.dataset.k] = [wv ?? null, cv ?? null];
    }
  });
  return {on, thr};
}
/* 2.25: 内网扫描添加 —— 识别设备后按选定方式批量接入 */
const ND_KIND = {linux:'Linux 服务器', windows:'Windows 服务器', network:'网络设备', printer:'打印 / 外设',
  device:'其他设备', unknown:'未知设备'};
const ND_METHOD = {ssh:'无 Agent（Linux SSH）', windows:'无 Agent（Windows）', agent:'安装 Agent', snmp:'SNMP 采集', device:'通用设备探测'};
const ND_VENDORS = [['auto','自动识别'], ['huawei','华为 VRP'], ['h3c','H3C Comware'], ['cisco','Cisco IOS'],
  ['ruijie','锐捷'], ['arista','Arista EOS'], ['fortinet','飞塔 FortiGate'], ['juniper','Juniper Junos']];

function networkScanDlg(){
  const probes = S.list.filter(x=>(x.conn_type === 'ssh' || x.conn_type === 'local') && x.enabled);
  let found = [], d = null, current = null, pollTimer = null;
  const dlg = M.dialog({title:'内网扫描添加', wide:true, html:`
    <div class="callout" style="font-size:12.5px">只对常见端口做轻量探测（不做漏洞扫描、不猜密码）；扫描 ≤1024 个地址，
      默认并发 64、单端口 0.3 秒超时。填了 SNMP 团体字才能识别交换机 / 防火墙等网络设备。</div>
    <div class="row3">
      <div class="field"><label for="nd_cidr">网段或范围</label><input class="input mono" id="nd_cidr" list="nd_nets"
        placeholder="192.168.1.0/24 或 192.168.1.10-50"><datalist id="nd_nets"></datalist>
        <span class="hint">支持 CIDR、末段范围和单个 IP；多个用逗号分隔</span></div>
      <div class="field"><label for="nd_scope">扫描深度</label><select class="input" id="nd_scope">
        <option value="standard">标准（12 个常用端口，约 10–20 秒 / 24 位）</option>
        <option value="deep">深度（再加数据库、打印、邮件等端口）</option></select></div>
      <div class="field"><label for="nd_comm">SNMP 团体字（可选）</label><input class="input mono" id="nd_comm" type="password"
        autocomplete="new-password" placeholder="用于识别网络设备"><span class="hint">只用于本次扫描，不保存</span></div>
    </div>
    <div class="field"><label for="nd_exclude">排除地址（可选）</label><input class="input mono" id="nd_exclude"
      placeholder="192.168.1.1, 192.168.1.200-210"><span class="hint">逗号分隔的 IP 或范围，最多 50 条；例如网关、打印机服务器</span></div>
    <div class="btn-group" style="margin:4px 0 10px"><button class="btn primary" type="button" id="nd_scan">开始扫描</button>
      <button class="btn" type="button" id="nd_cancel" hidden>取消扫描</button>
      <button class="btn" type="button" id="nd_profiles">定时扫描配置</button>
      <span class="hint" id="nd_status"></span></div>
    <div id="nd_prog" class="nd-bar" hidden><span></span></div>
    <div class="row2" style="margin:0 0 10px">
      <div class="field"><label for="nd_hist">扫描历史</label><select class="input" id="nd_hist"></select></div>
      <div class="field"><label>&nbsp;</label><div class="btn-group">
        <button class="btn sm" type="button" id="nd_load">载入</button>
        <button class="btn sm" type="button" id="nd_diff">对比上次</button>
        <button class="btn sm" type="button" id="nd_csv">导出 CSV</button>
      </div><span class="hint">历史保留最近 50 次扫描</span></div>
    </div>
    <div id="nd_diffbox"></div>
    <div id="nd_result"></div>
    <div id="nd_opts" hidden>
      <div class="grp" style="margin-top:12px">接入选项</div>
      <div class="row3">
        <div class="field"><label for="nd_mode">接入方式</label><select class="input" id="nd_mode">
          <option value="auto">自动（推荐：能无 Agent 就无 Agent，否则装 Agent）</option>
          <option value="agentless">优先无 Agent</option>
          <option value="agent">安装 Agent</option>
          <option value="snmp">优先 SNMP</option></select>
          <span class="hint">每行也可以单独指定；自动模式下没有口令的 Linux 会改为 Agent 待安装</span></div>
        <div class="field"><label for="nd_group">加入分组</label><select class="input" id="nd_group">${groupOptions(null)}</select></div>
        <div class="field"><label for="nd_prefix">名称前缀（可选）</label><input class="input" id="nd_prefix" maxlength="20"
          placeholder="如 内网-"></div>
      </div>
      <div class="grp">服务器账号（可选，用于部署公钥、Windows 和 Agent 推送）</div>
      <div class="row3">
        <div class="field"><label for="nd_user">SSH 账号</label><input class="input" id="nd_user" value="root" maxlength="64"></div>
        <div class="field"><label for="nd_pass">SSH 密码</label><input class="input" id="nd_pass" type="password"
          autocomplete="new-password" placeholder="只用于本次接入，不保存"><span class="hint">留空则只添加对象（停用状态），不登录目标机</span></div>
        <div class="field"><label for="nd_port">SSH 端口</label><input class="input" id="nd_port" type="number" min="1" max="65535" value="22"></div>
      </div>
      <div class="grp">网络设备 SNMP（可选）</div>
      <div class="row3">
        <div class="field"><label for="nd_snmpv">设备厂商</label><select class="input" id="nd_snmpv">
          ${ND_VENDORS.map(v=>`<option value="${v[0]}">${esc(v[1])}</option>`).join('')}</select></div>
        <div class="field"><label for="nd_devuser">设备管理员账号</label><input class="input" id="nd_devuser" maxlength="64"
          placeholder="用于自动配置只读 SNMP"></div>
        <div class="field"><label for="nd_devpass">设备管理员密码</label><input class="input" id="nd_devpass" type="password"
          autocomplete="new-password" placeholder="只用于本次配置，不保存"></div>
      </div>
      <label class="check"><input type="checkbox" id="nd_autoconf"> 设备还没开 SNMP 时，用上面的管理员账号自动创建只读团体字和 ACL</label>
      <div class="field" style="margin-top:8px"><label for="nd_probe">设备采集位置</label><select class="input" id="nd_probe">
        <option value="">平台直连</option>${probes.map(x=>`<option value="${esc(x.id)}">经探针：${esc(x.name)}（${esc(x.id)}）</option>`).join('')}</select>
        <span class="hint">设备在内网时选同网段的一台 Linux 服务器做探针</span></div>
      <div class="btn-group" style="margin-top:10px"><button class="btn primary" type="button" id="nd_apply">批量添加所选</button>
        <span class="hint" id="nd_astatus"></span></div>
      <div id="nd_out"></div>
    </div>`, buttons:[{label:'关闭'}]});
  d = dlg;
  const q = s=>d.body.querySelector(s);
  M.api('/api/admin/discover/networks').then(r=>{
    const dl = q('#nd_nets');
    if(dl && r && r.subnets) dl.innerHTML = r.subnets.map(x=>`<option value="${esc(x)}">`).join('');
    if(r && r.subnets && r.subnets.length && !q('#nd_cidr').value) q('#nd_cidr').value = r.subnets[0];
  }).catch(()=>{});
  async function loadHistory(){
    try{
      const r = await M.api('/api/admin/discover/history?limit=20');
      const sel = q('#nd_hist');
      sel.innerHTML = (r.scans || []).map(s=>`<option value="${s.id}">${new Date(s.started * 1000).toLocaleString()} · ${esc(s.cidr)} · ${s.found} 台</option>`).join('')
        || '<option value="">暂无记录</option>';
    }catch(e){}
  }
  loadHistory();
  q('#nd_profiles').addEventListener('click', ()=>discoveryProfilesDlg(loadHistory));
  q('#nd_cancel').addEventListener('click', async ()=>{
    if(!current || !current.id) return;
    try{ await M.api('/api/admin/discover/jobs/' + current.id + '/cancel', {}); q('#nd_status').textContent = '正在停止…'; }
    catch(e){ M.toast(e.message); }
  });
  q('#nd_load').addEventListener('click', async e=>{
    const sid = q('#nd_hist').value; if(!sid){ M.toast('暂无历史记录'); return; }
    const btn = e.currentTarget;
    btn.disabled = true;
    try{
      const [scan, diff] = await Promise.all([M.api('/api/admin/discover/history/' + sid),
        M.api('/api/admin/discover/history/' + sid + '/diff')]);
      found = scan.hosts || []; current = scan;
      q('#nd_status').textContent = `历史记录：${new Date(scan.started * 1000).toLocaleString()} · 发现 ${scan.found || 0} 台`;
      renderScan(scan); renderDiff(diff);
    }catch(err){ if(!authFail(err)) M.toast(err.message); }
    finally{ btn.disabled = false; }
  });
  q('#nd_diff').addEventListener('click', async e=>{
    const sid = q('#nd_hist').value; if(!sid){ M.toast('暂无历史记录'); return; }
    const btn = e.currentTarget;
    btn.disabled = true;
    try{ renderDiff(await M.api('/api/admin/discover/history/' + sid + '/diff')); }
    catch(err){ if(!authFail(err)) M.toast(err.message); }
    finally{ btn.disabled = false; }
  });
  q('#nd_csv').addEventListener('click', ()=>{
    const sid = (current && current.id) || q('#nd_hist').value;
    if(!sid){ M.toast('请先扫描或选择一条历史记录'); return; }
    window.location.href = '/api/admin/discover/history/' + encodeURIComponent(sid) + '/export.csv';
  });
  q('#nd_scan').addEventListener('click', async e=>{
    const cidr = q('#nd_cidr').value.trim(), btn = e.currentTarget;
    if(!cidr){ M.toast('请填写网段'); return; }
    q('#nd_result').innerHTML = ''; q('#nd_diffbox').innerHTML = ''; found = []; current = null;
    btn.disabled = true; q('#nd_cancel').hidden = false; q('#nd_prog').hidden = false;
    q('#nd_prog').firstElementChild.style.width = '0%'; q('#nd_status').textContent = '正在启动扫描…';
    try{
      const job = await M.api('/api/admin/discover/jobs', {cidr, scope:q('#nd_scope').value,
        community:q('#nd_comm').value, exclude:q('#nd_exclude').value});
      current = job;
      pollTimer = setInterval(async ()=>{
        let j;
        try{ j = await M.api('/api/admin/discover/jobs/' + job.id); }
        catch(err){ clearInterval(pollTimer); pollTimer = null; btn.disabled = false; q('#nd_cancel').hidden = true; return; }
        current = j;
        if(j.state === 'running'){
          q('#nd_status').textContent = `正在扫描：${j.done} / ${j.total}（${j.progress}%）`;
          q('#nd_prog').firstElementChild.style.width = j.progress + '%';
          return;
        }
        clearInterval(pollTimer); pollTimer = null; btn.disabled = false;
        q('#nd_cancel').hidden = true; q('#nd_prog').hidden = true;
        if(j.state === 'error'){ q('#nd_status').innerHTML = `<span style="color:var(--err)">${esc(j.error || '扫描失败')}</span>`; return; }
        const r = j.result || {hosts: []};
        found = r.hosts || [];
        q('#nd_status').textContent = (j.state === 'cancelled' ? '已取消，以下为已完成部分：' : '')
          + `扫描 ${r.scanned || 0} 个地址，发现 ${r.found || 0} 台设备，用时 ${r.elapsed || 0} 秒`
          + (r.truncated ? '（部分地址超时，可缩小范围重试）' : '');
        renderScan(r); renderDiff(r.diff); loadHistory();
      }, 1000);
    }catch(err){
      if(!authFail(err)) q('#nd_status').innerHTML = `<span style="color:var(--err)">${esc(err.message)}</span>`;
      btn.disabled = false; q('#nd_cancel').hidden = true; q('#nd_prog').hidden = true;
    }
  });
  function renderDiff(d){
    const box = q('#nd_diffbox');
    if(!d){ box.innerHTML = ''; return; }
    if(!d.available){ box.innerHTML = `<div class="hint">${esc(d.reason || '暂无可对比记录')}</div>`; return; }
    const c = d.counts || {};
    const ips = arr=>(arr || []).slice(0, 12).map(h=>h.host).join('、') + ((arr || []).length > 12 ? ' 等' : '');
    box.innerHTML = `<div class="callout" style="font-size:12.5px">与上次扫描对比：新增 <b>${c.new || 0}</b>，
      消失 <b>${c.gone || 0}</b>，变化 <b>${c.changed || 0}</b>
      ${c.new ? `<div>＋ ${esc(ips(d.new))}</div>` : ''}${c.gone ? `<div>－ ${esc(ips(d.gone))}</div>` : ''}
      ${c.changed ? `<div>△ ${esc((d.changed || []).slice(0, 8).map(h=>h.host + '（' + (h.detail || '') + '）').join('；'))}</div>` : ''}
      ${!c.new && !c.gone && !c.changed ? '<div>没有发现新增、消失或变化的设备。</div>' : ''}</div>`;
  }
  function renderScan(r){
    const box = q('#nd_result');
    if(!r.hosts.length){ box.innerHTML = '<div class="hint">没有发现可达设备。请确认网段、路由和防火墙，或改用深度扫描。</div>'; return; }
    const badge = k=>`<span class="badge ${k === 'linux' ? 'ok' : k === 'windows' ? 'info' : k === 'network' ? 'warn' : k === 'unknown' ? 'muted' : ''}">${ND_KIND[k] || k}</span>`;
    box.innerHTML = `<div class="table-wrap" style="max-height:320px;overflow:auto"><table class="tbl compact"><thead><tr>
      <th><input type="checkbox" id="nd_all" checked></th><th>地址</th><th>识别结果</th><th>开放端口</th><th>厂商 / 标识</th><th>接入方式</th></tr></thead>
      <tbody>${r.hosts.map((h, i)=>{
        const info = [h.vendor ? h.vendor.toUpperCase() : '', h.sys_name || '', (h.http && h.http.title) || '',
          (h.http && h.http.server) || '', h.ssh || '', h.mac_vendor || h.mac || '', h.sys_location || '']
          .filter(Boolean).join(' · ').slice(0, 120) || (h.sys_descr || '').slice(0, 120) || '—';
        return `<tr data-i="${i}" class="${h.exists ? 'muted' : ''}">
          <td><input type="checkbox" class="ndSel" ${h.exists ? 'disabled' : 'checked'}></td>
          <td class="mono">${esc(h.host)}</td>
          <td>${badge(h.kind)}${h.exists ? ` <span class="badge warn">已存在</span><div class="hint mono">${esc(h.exists.id)}</div>` : ''}</td>
          <td class="mono">${(h.ports || []).join(', ') || (h.snmp && Object.keys(h.snmp).length ? 'SNMP' : '—')}</td>
          <td style="font-size:12px">${esc(info)}</td>
          <td><select class="input ndMethod" style="min-width:150px"><option value="">跟随全局</option>
            ${Object.keys(ND_METHOD).map(k=>`<option value="${k}" ${h.suggested === k ? 'selected' : ''}>${ND_METHOD[k]}</option>`).join('')}</select></td></tr>`;
      }).join('')}</tbody></table></div>
      <div class="hint">已存在的对象默认不勾选；每行的接入方式会覆盖“自动”。</div>`;
    box.querySelector('#nd_all').addEventListener('change', e=>box.querySelectorAll('tr[data-i] .ndSel:not([disabled])').forEach(x=>x.checked = e.target.checked));
    q('#nd_opts').hidden = false;
  }
  q('#nd_apply').addEventListener('click', async e=>{
    const rows = [...d.body.querySelectorAll('#nd_result tr[data-i]')].filter(tr=>tr.querySelector('.ndSel').checked);
    if(!rows.length){ M.toast('请至少选择一台设备'); return; }
    const targets = rows.map(tr=>{
      const h = found[+tr.dataset.i], m = tr.querySelector('.ndMethod').value;
      return {host:h.host, kind:h.kind, vendor:h.vendor || '', name:h.name || '', sys_name:h.sys_name || '',
        ports:h.ports || [], has_snmp:!!(h.snmp && Object.keys(h.snmp).length), method:m};
    });
    const btn = e.currentTarget; btn.disabled = true;
    q('#nd_astatus').textContent = '正在批量添加，可能需要 1–3 分钟…'; q('#nd_out').innerHTML = '';
    try{
      const r = await M.api('/api/admin/discover/apply', {
        targets, mode:q('#nd_mode').value, group_id:q('#nd_group').value || null, prefix:q('#nd_prefix').value.trim(),
        ssh_user:q('#nd_user').value.trim() || 'root', ssh_password:q('#nd_pass').value, ssh_port:+q('#nd_port').value || 22,
        community:q('#nd_comm').value, snmp_autoconf:q('#nd_autoconf').checked,
        snmp_user:q('#nd_devuser').value.trim(), snmp_password:q('#nd_devpass').value, snmp_vendor:q('#nd_snmpv').value,
        probe:q('#nd_probe').value});
      q('#nd_astatus').textContent = `已添加 ${r.added} / ${r.total} 台`;
      q('#nd_out').innerHTML = `<div class="callout ${r.added ? 'ok' : 'warn'}">已添加 ${r.added} 台，失败或跳过 ${r.total - r.added} 台。停用的对象补录账号后可在列表中启用。</div>
        <table class="tbl compact"><thead><tr><th>地址</th><th>方式</th><th>结果</th></tr></thead><tbody>
        ${r.results.map(x=>`<tr><td class="mono">${esc(x.host)}</td><td>${esc(ND_METHOD[x.method] || x.method || '')}</td>
          <td>${x.ok ? '' : '<span class="badge err">未添加</span> '}${esc(x.message || '')}</td></tr>`).join('')}</tbody></table>
        ${r.results.filter(x=>x.agent && !x.agent.pushed).map(x=>`<div class="field"><label>Agent 安装命令：${esc(x.host)}</label>
          <textarea class="input mono" rows="2" readonly>${esc(x.agent.commands.linux)}</textarea></div>`).join('')}`;
      q('#nd_out').querySelectorAll('textarea').forEach(t=>t.addEventListener('click', ()=>t.select()));
      loadServers(); M.refresh();
    }catch(err){ if(!authFail(err)) q('#nd_astatus').innerHTML = `<span style="color:var(--err)">${esc(err.message)}</span>`; }
    finally{ btn.disabled = false; }
  });
}

/* 2.26: 定时扫描配置与变更记录 */
async function discoveryProfilesDlg(after){
  let profiles = [], changes = [], unseen = 0;
  const d = M.dialog({title:'内网定时扫描', wide:true, html:`
    <div id="dp_changes"></div>
    <div class="section-head" style="margin-top:10px"><h3 style="margin:0">定时扫描配置</h3>
      <button class="btn sm primary" type="button" id="dp_new">＋ 新建配置</button></div>
    <div id="dp_list" style="margin-top:8px"></div>
    <div id="dp_form" hidden style="margin-top:12px"></div>`, buttons:[{label:'关闭'}]});
  const q = s=>d.body.querySelector(s);
  async function load(){
    try{
      const [p, c] = await Promise.all([M.api('/api/admin/discover/profiles'), M.api('/api/admin/discover/changes?limit=30')]);
      profiles = p.profiles || []; changes = c.changes || []; unseen = c.unseen || 0;
      renderChanges(); renderList();
    }catch(err){ if(!authFail(err)) q('#dp_list').innerHTML = `<div class="form-err">${esc(err.message)}</div>`; }
  }
  function renderChanges(){
    const box = q('#dp_changes');
    if(!changes.length){ box.innerHTML = '<div class="hint">还没有变更记录。定时扫描发现新设备或设备下线时会记录在这里，并按告警通知配置发送提醒。</div>'; return; }
    box.innerHTML = `<div class="callout ${unseen ? 'warn' : ''}" style="font-size:12.5px">
      <b>变更记录</b>：未读 ${unseen} 条 <button class="btn sm" type="button" id="dp_seen" style="margin-left:8px">全部标记已读</button>
      <div class="table-wrap" style="max-height:180px;overflow:auto;margin-top:8px"><table class="tbl compact"><thead><tr>
        <th>时间</th><th>配置</th><th>地址</th><th>变化</th><th>说明</th></tr></thead><tbody>
        ${changes.map(c=>`<tr class="${c.seen ? 'muted' : ''}"><td class="nowrap">${new Date(c.created_at * 1000).toLocaleString()}</td>
          <td>${esc(c.profile_name || '')}</td><td class="mono">${esc(c.host)}</td>
          <td>${c.change === 'new' ? '<span class="badge ok">新增</span>' : c.change === 'gone' ? '<span class="badge err">消失</span>' : '<span class="badge warn">变化</span>'}</td>
          <td style="font-size:12px">${esc(c.detail || '')}</td></tr>`).join('')}</tbody></table></div></div>`;
    const b = q('#dp_seen');
    if(b) b.addEventListener('click', async ()=>{
      try{ await M.api('/api/admin/discover/changes/seen', {}); await load(); }catch(e){ M.toast(e.message); }
    });
  }
  function renderList(){
    const box = q('#dp_list');
    if(!profiles.length){ box.innerHTML = '<div class="hint">还没有定时配置。新建后，系统会按周期自动扫描，并记录新增、消失和变化的设备。</div>'; return; }
    box.innerHTML = `<div class="table-wrap"><table class="tbl compact"><thead><tr>
      <th>名称</th><th>网段</th><th>周期</th><th>上次扫描</th><th>状态</th><th>操作</th></tr></thead><tbody>
      ${profiles.map(p=>`<tr><td><b>${esc(p.name)}</b>${p.prefix ? `<div class="hint">前缀 ${esc(p.prefix)}</div>` : ''}</td>
        <td class="mono">${esc(p.cidr)}<div class="hint">${p.scope === 'deep' ? '深度' : '标准'}${p.exclude ? ' · 排除 ' + esc(p.exclude.slice(0, 30)) : ''}</div></td>
        <td>每 ${p.interval_hours} 小时</td>
        <td class="nowrap">${p.last_run ? new Date(p.last_run * 1000).toLocaleString() : '未运行'}</td>
        <td>${p.enabled ? '<span class="badge ok">已启用</span>' : '<span class="badge muted">已停用</span>'}</td>
        <td class="actions"><button class="btn sm" type="button" data-act="edit" data-id="${p.id}">编辑</button>
          <button class="btn sm" type="button" data-act="run" data-id="${p.id}">立即运行</button>
          <button class="btn sm danger" type="button" data-act="del" data-id="${p.id}">删除</button></td></tr>`).join('')}
      </tbody></table></div>`;
  }
  function showForm(p){
    q('#dp_form').hidden = false;
    q('#dp_form').innerHTML = `<div class="grp">${p ? '编辑配置：' + esc(p.name) : '新建定时扫描配置'}</div>
      <div class="row3">
        <div class="field"><label for="dp_name">名称</label><input class="input" id="dp_name" maxlength="40" value="${p ? esc(p.name) : ''}" placeholder="如 北京办公网"></div>
        <div class="field"><label for="dp_cidr">网段或范围</label><input class="input mono" id="dp_cidr" value="${p ? esc(p.cidr) : ''}" placeholder="192.168.1.0/24"></div>
        <div class="field"><label for="dp_int">扫描周期</label><select class="input" id="dp_int">
          ${[1,2,4,6,12,24,48,72,168].map(h=>`<option value="${h}" ${p && p.interval_hours === h ? 'selected' : ''}>每 ${h} 小时</option>`).join('')}</select></div>
      </div>
      <div class="row3">
        <div class="field"><label for="dp_scope">扫描深度</label><select class="input" id="dp_scope">
          <option value="standard" ${!p || p.scope !== 'deep' ? 'selected' : ''}>标准</option>
          <option value="deep" ${p && p.scope === 'deep' ? 'selected' : ''}>深度</option></select></div>
        <div class="field"><label for="dp_excl">排除地址</label><input class="input mono" id="dp_excl" value="${p ? esc(p.exclude) : ''}" placeholder="可选"></div>
        <div class="field"><label for="dp_comm">SNMP 团体字</label><input class="input mono" id="dp_comm" type="password"
          autocomplete="new-password" placeholder="${p && p.has_community ? '已保存，留空保持不变' : '可选，用于识别网络设备'}">
          <span class="hint">加密保存，接口不回显</span></div>
      </div>
      <label class="check"><input type="checkbox" id="dp_enabled" ${!p || p.enabled ? 'checked' : ''}> 启用自动扫描</label>
      <div class="btn-group" style="margin-top:8px"><button class="btn primary" type="button" id="dp_save">保存</button>
        <button class="btn" type="button" id="dp_cancel">取消</button><span class="hint" id="dp_msg"></span></div>`;
    q('#dp_cancel').addEventListener('click', ()=>{ q('#dp_form').hidden = true; });
    q('#dp_save').addEventListener('click', async e=>{
      const btn = e.currentTarget; btn.disabled = true;
      try{
        await M.api('/api/admin/discover/profiles', {id:p ? p.id : '', name:q('#dp_name').value.trim(),
          cidr:q('#dp_cidr').value.trim(), scope:q('#dp_scope').value, exclude:q('#dp_excl').value.trim(),
          interval_hours:+q('#dp_int').value, community:q('#dp_comm').value, enabled:q('#dp_enabled').checked});
        M.toast(p ? '配置已保存' : '已创建定时扫描配置');
        q('#dp_form').hidden = true; await load(); if(after) after();
      }catch(err){ if(!authFail(err)) q('#dp_msg').innerHTML = `<span style="color:var(--err)">${esc(err.message)}</span>`; }
      finally{ btn.disabled = false; }
    });
  }
  q('#dp_new').addEventListener('click', ()=>showForm(null));
  q('#dp_list').addEventListener('click', async e=>{
    const b = e.target.closest('[data-act]'); if(!b) return;
    const p = profiles.find(x=>x.id === b.dataset.id); if(!p) return;
    if(b.dataset.act === 'edit') return showForm(p);
    if(b.dataset.act === 'run'){
      b.disabled = true;
      try{ const j = await M.api('/api/admin/discover/profiles/' + p.id + '/run', {});
        M.toast('已开始扫描，可在“扫描历史”查看进度'); if(after) after();
      }catch(err){ if(!authFail(err)) M.toast(err.message); }
      finally{ b.disabled = false; }
      return;
    }
    if(b.dataset.act === 'del'){
      const ok = await M.confirmDlg('删除定时配置', `<p>确定删除“${esc(p.name)}”？历史扫描记录会保留。</p>`, '删除', true);
      if(!ok) return;
      try{ await M.api('/api/admin/discover/profiles/' + p.id + '/delete', {}); M.toast('已删除'); await load(); if(after) after(); }
      catch(err){ if(!authFail(err)) M.toast(err.message); }
    }
  });
  await load();
}

function serverForm(s, pre){
  const isNew = !s;
  s = s || {conn_type:'ssh', port:22, user:'root', enabled:1, jump:'', note:'', host:'', name:'', id:''};
  if(isNew && pre && pre.engine)                    // 1.6.7: database found on a host (appdiscover)
    s = Object.assign({}, s, {conn_type:'device', host:pre.host, name:(pre.name || '').slice(0, 40),
      id:(pre.id || '').slice(0, 32), port:161, snmp:{probe:pre.probe || '', db:{engine:pre.engine, port:pre.port,
        database: pre.database || pre.path || ''}}});
  const jumps = S.list.filter(x=>x.conn_type==='ssh' && x.id !== s.id).map(x=>`${x.user}@${x.host}:${x.port}`);
  const probes = S.list.filter(x=>(x.conn_type === 'ssh' || x.conn_type === 'local') && x.enabled && x.id !== s.id);
  const sn = s.snmp || {};
  const isDb = s.conn_type === 'device' && !!(sn.db && sn.db.engine), sdb = sn.db || {};
  const d = M.dialog({title: isNew ? '添加监控对象' : '编辑监控对象：' + s.name, html:`
    <form id="srvForm" novalidate>
      <div class="row2">
        <div class="field"><label for="f_name">显示名称</label><input class="input" id="f_name" maxlength="40" value="${esc(s.name)}" placeholder="如 web-01 生产"></div>
        <div class="field"><label for="f_id">服务器 ID</label><input class="input mono" id="f_id" maxlength="32" value="${esc(s.id)}" ${isNew?'':'readonly'} placeholder="如 tx-hk">
          <span class="hint">${isNew ? '小写字母、数字、连字符；创建后不可修改' : '创建后不可修改'}</span></div>
      </div>
      ${groupField('f_group', s.group_id)}
      <div class="field"><label>采集方式</label><div class="radio-row">
        <label><input type="radio" name="f_ct" value="ssh" ${s.conn_type==='ssh'?'checked':''}> Linux（SSH）</label>
        <label><input type="radio" name="f_ct" value="windows" ${s.conn_type==='windows'?'checked':''}> Windows（OpenSSH + PowerShell）</label>
        <label><input type="radio" name="f_ct" value="snmp" ${s.conn_type==='snmp'?'checked':''}> 网络设备（SNMP v2c）</label>
        <label><input type="radio" name="f_ct" value="device" ${s.conn_type==='device' && !isDb ?'checked':''}> 通用设备（UPS、打印机、NAS、BMC、电表等）</label>
        <label><input type="radio" name="f_ct" value="db" ${isDb ?'checked':''}> 数据库 / 缓存 / 中间件（MySQL、Oracle、Redis、MongoDB、ClickHouse 等 50 种）</label>
        ${s.conn_type === 'agent' ? `<label><input type="radio" name="f_ct" value="agent" checked> 监控 Agent（被监控服务器主动上报）</label>` : ''}
        ${M.isAdmin() || s.conn_type === 'local' ? `<label><input type="radio" name="f_ct" value="local" ${s.conn_type==='local'?'checked':''}> 本机（监控平台所在服务器）</label>` : ''}</div></div>
      <div id="agentHint" class="callout" hidden>保存后会生成一次性安装命令（也可勾选用现有 SSH 直接推送）。装好后由 Agent 主动上报，
        平台不再登录这台服务器；适合不方便提供管理员或只读账号的服务器。地址可留空，由 Agent 注册时上报。
        已经用 SSH 接入了的对象，也可以在列表里点“接入 Agent”直接推送安装。</div>
      <div id="winHint" class="callout" hidden>Windows Server 2019 及以上自带 OpenSSH Server（2016 需另装）。先按交接说明在 Windows 上开启 OpenSSH Server；
        自动部署公钥时，管理员账号写入 <span class="mono">C:\ProgramData\ssh\administrators_authorized_keys</span>，普通账号写入其用户目录下的 <span class="mono">.ssh\authorized_keys</span>。</div>
      <div id="snmpFields" hidden>
        <div class="row3">
          <div class="field"><label for="f_shost">设备管理地址</label><input class="input mono" id="f_shost" value="${esc(s.host)}" placeholder="IP 或域名"></div>
          <div class="field"><label for="f_sport">SNMP 端口</label><input class="input" id="f_sport" type="number" min="1" max="65535" value="${s.conn_type === 'snmp' ? s.port : 161}"></div>
          <div class="field"><label for="f_vendor">厂商</label><select class="input" id="f_vendor">${VENDORS.map(v=>`<option value="${v[0]}" ${(sn.vendor||'') === v[0] ? 'selected' : ''}>${v[1]}</option>`).join('')}</select></div>
        </div>
        <div class="row2">
          <div class="field"><label for="f_comm">只读团体字（community）</label><input class="input mono" id="f_comm" type="password" autocomplete="new-password"
            placeholder="${sn.community_hint ? esc('已设置（留空保持不变）') : ''}"><span class="hint">只保存在服务器上，页面不显示；请在设备上配置为只读并限制来源 IP</span></div>
          <div class="field"><label for="f_probe">采集位置</label><select class="input" id="f_probe">
            <option value="">监控服务器直连（设备有公网地址或已通 VPN）</option>
            ${probes.map(x=>`<option value="${esc(x.id)}" ${sn.probe === x.id ? 'selected' : ''}>经探针：${esc(x.name)}（${esc(x.id)}）</option>`).join('')}</select>
            <span class="hint">设备在内网时，选同一内网中已监控的一台 Linux 服务器做探针（需有 python3），由它代为查询</span></div>
        </div>
        ${M.isAdmin() ? `<details class="dev-more" id="f_ac"><summary>设备还没开 SNMP？输入管理员账号，自动配置只读 SNMP</summary>
          <p class="hint" style="margin:6px 0 10px">用设备的 SSH 管理员账号登录一次，创建只读团体字并用 ACL 限制只允许下面的来源 IP 查询，然后保存配置。
            执行前会先显示将要输入的全部命令供你确认；密码只用这一次，不保存、不记录。生产设备请按变更流程审批后再执行。</p>
          <div class="row3">
            <div class="field"><label for="f_acv">设备厂商</label><select class="input" id="f_acv">
              <option value="huawei">华为 VRP</option><option value="h3c">H3C Comware</option><option value="cisco">Cisco IOS / IOS-XE</option>
              <option value="ruijie">锐捷</option><option value="arista">Arista EOS</option><option value="fortinet">飞塔 FortiGate</option><option value="juniper">Juniper Junos</option></select></div>
            <div class="field"><label for="f_acport">SSH 端口</label><input class="input" id="f_acport" type="number" min="1" max="65535" value="22"></div>
            <div class="field"><label for="f_acsrc">允许查询的来源 IP</label><input class="input mono" id="f_acsrc" placeholder="监控服务器或探针的地址，逗号分隔"></div>
          </div>
          <div class="row3">
            <div class="field"><label for="f_acuser">管理员账号</label><input class="input" id="f_acuser" autocomplete="off"></div>
            <div class="field"><label for="f_acpw">管理员密码</label><input class="input" id="f_acpw" type="password" autocomplete="new-password"></div>
            <div class="field"><label class="hint" style="margin-top:24px;display:block">团体字：用上面填写的；留空自动生成 16 位随机串</label></div>
          </div>
          <div class="btn-group"><button class="btn" type="button" id="f_acgo">预览命令并配置</button></div>
          <div id="f_acout"></div></details>` : ''}
      </div>
      <div id="devFields" hidden>
        <div class="row2">
          <div class="field"><label for="f_dhost">设备地址</label><input class="input mono" id="f_dhost" value="${esc(s.host)}" placeholder="IP 或域名"></div>
          <div class="field"><label for="f_dprobe">检测位置</label><select class="input" id="f_dprobe">
            <option value="">监控服务器直连</option>
            ${probes.map(x=>`<option value="${esc(x.id)}" ${sn.probe === x.id ? 'selected' : ''}>经探针：${esc(x.name)}（${esc(x.id)}）</option>`).join('')}</select>
            <span class="hint">设备在内网时选同网段的 Linux 探针；Ping / TCP / HTTP / Modbus / 命令都从探针发起</span></div>
        </div>
        <div class="field"><label>可用性检测（至少选一种，或只用模板）</label>
          <div class="dev-checks">
            <label class="check"><input type="checkbox" id="f_dping" ${sn.ping || isNew ? 'checked' : ''}> Ping（丢包、延迟）</label>
            <div class="dev-line"><label for="f_dtcp">TCP 端口</label><input class="input mono" id="f_dtcp" value="${esc((sn.tcp||[]).join(', '))}" placeholder="如 443, 9100（逗号分隔，最多 10 个）"></div>
            <div class="dev-line"><label for="f_dhttp">HTTP 检查</label><input class="input mono" id="f_dhttp" value="${esc((sn.http||{}).url || '')}" placeholder="https://10.0.0.9/（留空不检查）">
              <input class="input" id="f_dhst" type="number" min="0" max="599" value="${(sn.http||{}).status || ''}" placeholder="状态码" style="max-width:90px" title="期望的状态码，留空为 200~399">
              <input class="input" id="f_dhkw" value="${esc((sn.http||{}).keyword || '')}" placeholder="页面关键字（可选）" style="max-width:150px"></div>
            <div class="dev-line"><label for="f_ddns">DNS 查询</label><input class="input mono" id="f_ddns" value="${esc(sn.dns || '')}" placeholder="设备是 DNS 服务器时填要解析的域名"></div>
            <label class="check"><input type="checkbox" id="f_dntp" ${sn.ntp ? 'checked' : ''}> NTP（设备是时间服务器，检查时间偏差）</label>
          </div></div>
        <div class="field"><label>取值（监控模板）</label>
          <div class="row2">
            <div class="field"><label for="f_dtpl">监控模板</label><select class="input" id="f_dtpl"><option value="">不使用模板</option>
              ${(S.tpls||[]).map(t=>`<option value="${esc(t.id)}" ${sn.template === t.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('')}</select>
              <span class="hint">在“监控模板”页管理，也可以让 AI 助手按设备实际情况生成</span></div>
            <div class="field"><label class="check" style="margin-top:22px"><input type="checkbox" id="f_dsnmp" ${sn.snmp_on ? 'checked' : ''}> 开启 SNMP v2c（模板的 SNMP 项需要）</label></div>
          </div>
          <div class="field" id="f_ditemsF" hidden><label>模板指标 <span class="hint" style="display:inline">勾选要采集的指标；阈值留空用模板默认值</span></label>
            <div id="f_ditems" class="metric-pick"></div></div>
          <div class="row3" id="f_dsnmpRow">
            <div class="field"><label for="f_dcomm">只读团体字</label><input class="input mono" id="f_dcomm" type="password" autocomplete="new-password" placeholder="${sn.community_hint ? esc('已设置（留空保持不变）') : ''}"></div>
            <div class="field"><label for="f_dsport">SNMP 端口</label><input class="input" id="f_dsport" type="number" min="1" max="65535" value="${s.conn_type === 'device' ? s.port : 161}"></div>
            <div class="field"></div>
          </div>
          <details class="dev-more" ${sn.http_base || (sn.modbus && sn.modbus.port) || (sn.auth && sn.auth.user) ? 'open' : ''}><summary>HTTP 接口、Modbus、设备账号（模板用到时填写）</summary>
            <div class="row3">
              <div class="field"><label for="f_dbase">HTTP 接口地址</label><input class="input mono" id="f_dbase" value="${esc(sn.http_base || '')}" placeholder="https://10.0.0.9"></div>
              <div class="field"><label for="f_dmbp">Modbus TCP 端口</label><input class="input" id="f_dmbp" type="number" min="1" max="65535" value="${(sn.modbus||{}).port || ''}" placeholder="502"></div>
              <div class="field"><label for="f_dmbu">Modbus 从站地址</label><input class="input" id="f_dmbu" type="number" min="0" max="255" value="${(sn.modbus||{}).unit ?? ''}" placeholder="1"></div>
            </div>
            <div class="row2">
              <div class="field"><label for="f_duser">设备账号（只读）</label><input class="input" id="f_duser" value="${esc((sn.auth||{}).user || '')}" autocomplete="off" placeholder="HTTP 基本认证 / 命令中的 $MON_USER"></div>
              <div class="field"><label for="f_dpw">设备密码</label><input class="input" id="f_dpw" type="password" autocomplete="new-password" placeholder="${(sn.auth||{}).has_password ? esc('已设置（留空保持不变）') : ''}">
                <span class="hint">只保存在服务器上；命令中用环境变量 $MON_PASSWORD / $IPMI_PASSWORD 读取</span></div>
            </div>
          </details>
        </div>
      </div>
      <div id="dbFields" hidden>
        <div class="row2">
          <div class="field"><label for="f_beng">数据库类型</label><select class="input" id="f_beng"><option value="">加载中…</option></select>
            <span class="hint" id="f_bengHint">内置监控模板会自动套用，可在下方勾选要监控的指标</span></div>
          <div class="field"><label for="f_bprobe">采集位置</label><select class="input" id="f_bprobe">
            <option value="">监控服务器直连</option>
            ${probes.map(x=>`<option value="${esc(x.id)}" ${sn.probe === x.id ? 'selected' : ''}>经探针：${esc(x.name)}（${esc(x.id)}）</option>`).join('')}</select>
            <span class="hint" id="f_bprobeHint">数据库在内网时选同网段的 Linux 探针</span></div>
        </div>
        <div class="row3">
          <div class="field"><label for="f_bhost" id="f_bhostL">数据库地址</label><input class="input mono" id="f_bhost" value="${esc(isDb ? s.host : '')}" placeholder="IP 或域名"></div>
          <div class="field"><label for="f_bport">端口</label><input class="input" id="f_bport" type="number" min="0" max="65535" value="${isDb ? (sdb.port || '') : ''}"></div>
          <div class="field"><label class="check" style="margin-top:22px"><input type="checkbox" id="f_btls" ${sdb.tls ? 'checked' : ''}> 使用 TLS / HTTPS</label></div>
        </div>
        <div class="row3">
          <div class="field" id="f_buserF"><label for="f_buser" id="f_buserL">监控账号（只读）</label><input class="input" id="f_buser" value="${esc(sdb.user || '')}" autocomplete="off"></div>
          <div class="field" id="f_bpwF"><label for="f_bpw" id="f_bpwL">密码 / 令牌</label><input class="input" id="f_bpw" type="password" autocomplete="new-password" placeholder="${sdb.has_password ? esc('已设置（留空保持不变）') : ''}">
            <span class="hint">只保存在服务器上（加密），页面不再显示</span></div>
          <div class="field" id="f_bdbF"><label for="f_bdb" id="f_bdbL">数据库名</label><input class="input mono" id="f_bdb" value="${esc(sdb.database || '')}"></div>
        </div>
        <div class="field"><label>监控指标 <span class="hint" style="display:inline">勾选要采集的指标；阈值留空用模板默认值</span>
          <span style="float:right"><button class="btn sm ghost" type="button" data-bsel="all">全选</button> <button class="btn sm ghost" type="button" data-bsel="def">恢复默认</button> <button class="btn sm ghost" type="button" data-bsel="none">全不选</button></span></label>
          <div id="f_bitems" class="metric-pick"></div></div>
        <details class="dev-more" id="f_bex"><summary>配置示例（监控账号最小权限、网络放行、注意事项）</summary>
          <div style="text-align:right;margin:6px 0"><button class="btn sm" type="button" id="f_bcopy">复制示例</button></div>
          <pre class="mono db-example" id="f_bexText"></pre></details>
      </div>
      <div id="sshFields">
        <div class="row3">
          <div class="field"><label for="f_host">地址</label><input class="input" id="f_host" value="${esc(s.host)}" placeholder="域名或 IP"></div>
          <div class="field"><label for="f_port">SSH 端口</label><input class="input" id="f_port" type="number" min="1" max="65535" value="${s.port}"></div>
          <div class="field"><label for="f_user">登录账号</label><input class="input" id="f_user" value="${esc(s.user)}"></div>
        </div>
        <div class="field"><label for="f_jump">跳板机（可选）</label>
          <input class="input mono" id="f_jump" list="jumpList" value="${esc(s.jump)}" placeholder="账号@地址:端口，没有就留空">
          <datalist id="jumpList">${jumps.map(j=>`<option value="${esc(j)}">`).join('')}</datalist>
          <span class="hint">目标服务器没有公网时，经跳板机连接；跳板机必须已在监控列表中</span></div>
      </div>
      <div class="field" id="metricFields"><label>监控指标 <span class="hint" style="display:inline">取消勾选的指标不再告警；阈值留空用全局默认（灰色数字）</span></label>
        <div class="metric-pick"><table class="tbl compact"><thead><tr><th style="width:28px"></th><th>指标</th><th>警告</th><th>严重</th></tr></thead><tbody>
        ${SRV_METRICS.map(m=>{ const t = s.thr || {}, dv = (S.thrDef || {})[m.k] || ['', ''];
          return `<tr data-m="${m.k}"><td><input type="checkbox" data-mon="${m.k}" ${(t.off || []).includes(m.k) ? '' : 'checked'} aria-label="${esc(m.label)}"></td><td>${esc(m.label)}</td>
          <td><input class="input sm" type="number" step="${m.step}" min="0" max="${m.max}" data-mw value="${t[m.k] ? t[m.k][0] : ''}" placeholder="${dv[0]}"></td>
          <td><input class="input sm" type="number" step="${m.step}" min="0" max="${m.max}" data-mc value="${t[m.k] ? t[m.k][1] : ''}" placeholder="${dv[1]}"></td></tr>`; }).join('')}
        </tbody></table></div></div>
      <div class="field"><label for="f_note">备注</label><input class="input" id="f_note" maxlength="200" value="${esc(s.note)}"></div>
      <div class="field"><label for="f_node">采集方式</label>
        <select class="input" id="f_node"><option value="">中心服务器直接采集</option>${(S.nodes||[]).map(n=>`<option value="${esc(n.id)}" ${n.id === (s.node||'') ? 'selected' : ''}>采集节点：${esc(n.name)}（${esc(n.id)}）</option>`).join('')}</select>
        <span class="hint">中心服务器连不到的站点，选择部署在该站点的采集节点（系统 → 采集节点）</span></div>
      <div class="field"><label for="f_parent">上游设备（可选）</label>
        <select class="input" id="f_parent"><option value="">无</option>${(S.list||[]).filter(x=>x.id !== s.id).map(x=>`<option value="${esc(x.id)}" ${x.id === (s.parent||'') ? 'selected' : ''}>${esc(x.name)}（${esc(x.id)}）</option>`).join('')}</select>
        <span class="hint">这台设备经由哪台交换机、防火墙或链路设备连接。上游设备采集失败时，这台的离线告警照常记录但不单独发通知，避免告警风暴</span></div>
      <label class="check" style="margin-bottom:14px"><input type="checkbox" id="f_notify" ${s.notify === 0 ? '' : 'checked'}> 此服务器的告警发送通知（关闭后页面仍显示告警，只是不推送）</label>
      ${isNew ? `
      <div id="deployFields" class="field"><label>监控公钥</label>
        <div class="radio-row" style="margin-bottom:8px">
          <label><input type="radio" name="f_dep" value="pw" checked> 输入目标服务器密码，自动部署</label>
          <label><input type="radio" name="f_dep" value="manual"> 已手动放好公钥</label></div>
        <input class="input" id="f_pw" type="password" autocomplete="new-password" placeholder="上面“登录账号”的密码">
        <span class="hint">密码只用于这一次登录写入公钥，不保存、不记录；之后采集只用监控密钥</span></div>` : ''}
      <div class="form-err" id="f_err"></div>
      <div id="f_steps"></div>
    </form>`});
  const body = d.body, q = sel => body.querySelector(sel);
  const syncCt = ()=>{
    const ct = body.querySelector('input[name=f_ct]:checked').value;
    q('#sshFields').hidden = !SSH_CT.includes(ct) && ct !== 'agent';
    q('#snmpFields').hidden = ct !== 'snmp';
    q('#devFields').hidden = ct !== 'device';
    q('#dbFields').hidden = ct !== 'db';
    q('#metricFields').hidden = !['ssh', 'windows', 'local', 'snmp', 'agent'].includes(ct);
    if(q('#agentHint')) q('#agentHint').hidden = ct !== 'agent';
    const hostEl = q('#f_host');
    if(hostEl) hostEl.placeholder = ct === 'agent' ? '可留空，由 Agent 注册时上报' : 'IP 或域名';
    body.querySelectorAll('#metricFields tr[data-m]').forEach(tr=>{ const m = SRV_METRICS.find(x=>x.k === tr.dataset.m); tr.hidden = !m.ct.includes(ct); });
    if(ct === 'db') loadDb();
    q('#winHint').hidden = ct !== 'windows';
    if(q('#deployFields')) q('#deployFields').hidden = !SSH_CT.includes(ct);
    if(isNew && ct === 'windows' && q('#f_user').value === 'root') q('#f_user').value = 'Administrator';
    if(isNew && ct === 'ssh' && q('#f_user').value === 'Administrator') q('#f_user').value = 'root';
  };
  const syncDep = ()=>{ const pw = q('input[name=f_dep]:checked'); if(pw) q('#f_pw').hidden = pw.value !== 'pw'; };
  body.querySelectorAll('input[name=f_ct]').forEach(r=>r.addEventListener('change', syncCt));
  const syncSnmp = ()=>{ q('#f_dsnmpRow').hidden = !q('#f_dsnmp').checked; };
  q('#f_dsnmp').addEventListener('change', syncSnmp); syncSnmp();
  if(q('#f_ac')){                                    // 1.6.7 configure SNMP over SSH
    const vmap = {huawei:'huawei', h3c:'h3c', cisco:'cisco', fortinet:'fortinet'};
    if(vmap[q('#f_vendor').value]) q('#f_acv').value = vmap[q('#f_vendor').value];
    const fillSrc = ()=>{ const p = S.list.find(x=>x.id === q('#f_probe').value); if(p && p.conn_type === 'ssh' && !q('#f_acsrc').value) q('#f_acsrc').value = p.host; };
    q('#f_probe').addEventListener('change', fillSrc); fillSrc();
    q('#f_acgo').addEventListener('click', async ()=>{
      const out = q('#f_acout'); out.innerHTML = '';
      let comm = q('#f_comm').value.trim();
      if(!comm){ const a = new Uint8Array(12); crypto.getRandomValues(a); comm = 'op' + [...a].map(x=>'abcdefghjkmnpqrstuvwxyz23456789'[x % 31]).join('').slice(0, 14); }
      const req = {vendor: q('#f_acv').value, host: q('#f_shost').value.trim(), ssh_port: +q('#f_acport').value || 22, user: q('#f_acuser').value.trim(),
        community: comm, sources: q('#f_acsrc').value, probe: q('#f_probe').value};
      let pv;
      try{ pv = await M.api('/api/admin/snmp-autoconf', req); }catch(e){ if(!authFail(e)) out.innerHTML = `<div class="form-err">${esc(e.message)}</div>`; return; }
      if(!q('#f_acpw').value){ out.innerHTML = '<div class="form-err">请填写管理员密码</div>'; return; }
      const ok = await M.confirmDlg('确认在设备上执行以下命令', `<p style="font-size:13px">登录 <b class="mono">${esc(req.user)}@${esc(req.host)}:${req.ssh_port}</b>${req.probe ? '（经探针 ' + esc(req.probe) + '）' : ''}，依次输入：</p>
        <pre class="mono db-example">${esc(pv.commands.join('\n'))}</pre><p class="hint">${esc(pv.note)}</p>`, '执行配置');
      if(!ok) return;
      out.innerHTML = stepsHtml([{step:'正在登录设备并配置…', ok:null, message:'通常需要 5~30 秒'}]);
      try{
        const r = await M.api('/api/admin/snmp-autoconf', Object.assign({}, req, {apply: true, password: q('#f_acpw').value}));
        q('#f_acpw').value = '';
        out.innerHTML = stepsHtml([{step:'自动配置 SNMP', ok:r.ok, message:r.message}]) + (r.output ? `<details class="dev-more"><summary>设备输出</summary><pre class="mono db-example">${esc(r.output)}</pre></details>` : '');
        if(r.ok){ q('#f_comm').value = comm; M.toast('已配置，团体字已填入，可以“连接并添加”'); }
      }catch(e){ out.innerHTML = ''; if(!authFail(e)) out.innerHTML = `<div class="form-err">${esc(e.message)}</div>`; }
    });
  }
  const dTpl = ()=>(S.tpls || []).find(t=>t.id === q('#f_dtpl').value);
  const renderDevItems = keep=>{
    const t = dTpl(); q('#f_ditemsF').hidden = !t;
    if(!t){ q('#f_ditems').innerHTML = ''; return; }
    const cur = keep && !isDb && sn.template === t.id;
    const onSet = new Set(cur && (sn.items_on || []).length ? sn.items_on : t.items.map(i=>i.key));
    q('#f_ditems').innerHTML = itemPickHtml(t.items, onSet, cur ? (sn.thr || {}) : {}, []);
  };
  q('#f_dtpl').addEventListener('change', ()=>renderDevItems(false)); renderDevItems(true);
  body.querySelectorAll('input[name=f_dep]').forEach(r=>r.addEventListener('change', syncDep));
  const collect = ()=>{
    const ct = body.querySelector('input[name=f_ct]:checked').value;
    const v = {name:q('#f_name').value.trim(), id:q('#f_id').value.trim(), conn_type:ct, host:q('#f_host').value.trim(),
      port:parseInt(q('#f_port').value,10)||22, user:q('#f_user').value.trim(), jump:q('#f_jump').value.trim(), note:q('#f_note').value.trim(),
      notify:q('#f_notify').checked, parent:q('#f_parent') ? q('#f_parent').value : '',
      node:q('#f_node') ? q('#f_node').value : ''};
    if(q('#f_group')) v.group_id = q('#f_group').value ? +q('#f_group').value : null;
    if(isNew && SSH_CT.includes(ct)){ const dep = q('input[name=f_dep]:checked').value; if(dep === 'pw') v.password = q('#f_pw').value; }
    if(ct === 'snmp'){
      v.host = q('#f_shost').value.trim(); v.port = parseInt(q('#f_sport').value, 10) || 161; v.user = ''; v.jump = '';
      v.snmp = {community: q('#f_comm').value.trim(), probe: q('#f_probe').value, vendor: q('#f_vendor').value};
    }
    if(ct === 'device'){
      const n = id => q(id).value.trim();
      v.host = n('#f_dhost'); v.port = parseInt(n('#f_dsport'), 10) || 161; v.user = ''; v.jump = '';
      v.snmp = {probe: q('#f_dprobe').value, ping: q('#f_dping').checked, tcp: n('#f_dtcp'), ntp: q('#f_dntp').checked,
        dns: n('#f_ddns'), template: q('#f_dtpl').value, snmp_on: q('#f_dsnmp').checked, community: n('#f_dcomm'),
        http: n('#f_dhttp') ? {url: n('#f_dhttp'), status: parseInt(n('#f_dhst'), 10) || 0, keyword: n('#f_dhkw')} : {},
        http_base: n('#f_dbase'), auth: n('#f_duser') ? {user: n('#f_duser'), password: q('#f_dpw').value} : {}};
      const dt = dTpl();
      if(dt){ const pk = itemPickRead(q('#f_ditems'), dt.items); v.snmp.items_on = pk.on.length === dt.items.length ? [] : pk.on; v.snmp.thr = pk.thr; }
      else{ v.snmp.items_on = []; v.snmp.thr = {}; }
      if(n('#f_dmbp') || n('#f_dmbu')) v.snmp.modbus = {port: parseInt(n('#f_dmbp'), 10) || 502, unit: n('#f_dmbu') === '' ? 1 : parseInt(n('#f_dmbu'), 10)};
    }
    if(ct === 'agent'){
      v.host = s.host || v.host; v.port = s.port || 22; v.user = ''; v.jump = '';
    }
    if(['ssh', 'windows', 'local', 'snmp', 'agent'].includes(ct)){             // 1.6.7 chosen metrics + own thresholds
      const thr = {off: []};
      body.querySelectorAll('#metricFields tr[data-m]').forEach(tr=>{
        const k = tr.dataset.m, w = tr.querySelector('[data-mw]').value.trim(), c = tr.querySelector('[data-mc]').value.trim(), dv = (S.thrDef || {})[k] || [];
        if(!tr.hidden && !tr.querySelector('[data-mon]').checked) thr.off.push(k);
        else if(tr.hidden && (s.thr || {}).off && s.thr.off.includes(k)) thr.off.push(k);
        if(w !== '' || c !== '') thr[k] = [w === '' ? dv[0] : +w, c === '' ? dv[1] : +c];
      });
      v.thr = thr;
    }
    if(ct === 'db'){
      const e = dbEng(), n = id => q(id).value.trim();
      if(!e){ v._err = '请选择数据库类型'; return v; }
      v.conn_type = 'device'; v.host = n('#f_bhost'); v.user = ''; v.jump = '';
      const port = parseInt(n('#f_bport'), 10) || 0;
      v.port = port || e.port || 161;
      const {on, thr} = itemPickRead(q('#f_bitems'), e.items);
      if(!on.length){ v._err = '请至少勾选一个监控指标'; return v; }
      const tls = q('#f_btls').checked;
      v.snmp = {probe: q('#f_bprobe').value, template: e.template, ping: false, snmp_on: false,
        tcp: e.proto === 'http' || e.proto === 'command' ? (port ? String(port) : '') : '',
        http_base: e.proto === 'http' && v.host ? (tls || port === 443 ? 'https' : 'http') + '://' + v.host + (port && port !== 443 && port !== 80 ? ':' + port : '') : '',
        db: {engine: e.id, proto: e.proto, port, user: e.no_user ? '' : n('#f_buser'), password: e.no_password ? '' : q('#f_bpw').value,
             database: n('#f_bdb'), tls, scheme: e.scheme || ''},
        items_on: on, thr};
      if(e.proto === 'command' && !v.snmp.probe) v._warn = 'cmd';
    }
    return v;
  };
  const dbEng = ()=>(S.dbEngines || []).find(e=>e.id === q('#f_beng').value);
  const renderDbItems = keepCur=>{
    const e = dbEng(), box = q('#f_bitems');
    if(!e){ box.innerHTML = ''; q('#f_bexText').textContent = ''; return; }
    const cur = keepCur && isDb && sdb.engine === e.id;
    const onSet = new Set(cur && (sn.items_on || []).length ? sn.items_on : e.items.filter(i=>!e.off.includes(i.key)).map(i=>i.key));
    box.innerHTML = itemPickHtml(e.items, onSet, cur ? (sn.thr || {}) : {}, e.off);
    q('#f_bexText').textContent = e.example;
  };
  const syncEng = keepCur=>{
    const e = dbEng(); if(!e) return;
    if(!(keepCur && isDb)){ q('#f_bport').value = e.port || ''; q('#f_btls').checked = !!e.tls; if(!q('#f_buser').value) q('#f_buser').value = e.no_user ? '' : (e.user_hint || ''); }
    else if(isNew && !q('#f_buser').value){ q('#f_buser').value = e.no_user ? '' : (e.user_hint || ''); q('#f_btls').checked = !!e.tls; }
    q('#f_buserF').hidden = e.no_user; q('#f_bpwF').hidden = e.no_password; q('#f_bdbF').hidden = !e.db_label && e.proto !== 'mysql' && e.proto !== 'pg';
    q('#f_buserL').textContent = e.user_label || '监控账号（只读）';
    q('#f_bpwL').textContent = e.scheme && e.scheme !== 'basic' ? 'API 令牌' : '密码';
    q('#f_bdbL').textContent = e.db_label || '数据库名'; q('#f_bdb').placeholder = e.db_hint || (e.proto === 'pg' ? 'postgres' : '');
    q('#f_bhostL').textContent = e.proto === 'command' ? '数据库地址（在探针上可达）' : '数据库地址';
    q('#f_bprobeHint').textContent = e.proto === 'command' ? '此类型用数据库自带客户端采集：请选择装有客户端的探针（通常就是数据库所在主机），地址可填 127.0.0.1'
      : '数据库在内网时选同网段的 Linux 探针';
    q('#f_bengHint').textContent = `套用内置模板 ${e.template}（${e.items.length} 项指标）；连接方式：${{mysql:'MySQL 协议', pg:'PostgreSQL 协议', redis:'Redis 协议', memcached:'Memcached 协议', http:'HTTP 接口', command:'客户端命令（探针上执行）'}[e.proto] || e.proto}`;
    renderDbItems(keepCur);
  };
  let dbLoaded = false;
  const loadDb = async ()=>{
    if(dbLoaded) return; dbLoaded = true;
    if(!S.dbEngines){
      const r = await guard(()=>M.api('/api/admin/db-engines'));
      if(!r){ dbLoaded = false; return; }                       // a transient failure can be retried by reopening
      S.dbEngines = r.engines; S.dbCats = r.cats;
    }
    const want = isDb ? sdb.engine : 'mysql';
    q('#f_beng').innerHTML = '<option value="">请选择</option>' + (S.dbCats || []).map(c=>`<optgroup label="${esc(c.name)}">${S.dbEngines.filter(e=>e.cat === c.id)
      .map(e=>`<option value="${esc(e.id)}" ${e.id === want ? 'selected' : ''}>${esc(e.name)}</option>`).join('')}</optgroup>`).join('');
    syncEng(true);
  };
  q('#f_beng').addEventListener('change', ()=>{ q('#f_buser').value = ''; syncEng(false); });
  body.addEventListener('click', e=>{
    const b = e.target.closest('[data-bsel]'); if(b){
      const en = dbEng(); if(!en) return;
      body.querySelectorAll('#f_bitems input[data-on]').forEach(x=>{ x.checked = b.dataset.bsel === 'all' || (b.dataset.bsel === 'def' && !en.off.includes(x.dataset.on)); });
    }
    if(e.target.id === 'f_bcopy') copyText(q('#f_bexText').textContent);
  });
  syncCt(); syncDep();
  let ov = null;                     // 1.6.3: {items, choice} once the overlap with cloud resources was settled
  const submit = async (btn, saveAnyway)=>{
    q('#f_err').textContent = '';
    const v = collect();
    if(v._err){ q('#f_err').textContent = v._err; return; }
    if(v._warn === 'cmd'){ q('#f_err').textContent = '此数据库类型通过客户端命令采集，请选择装有客户端的探针（通常是数据库所在主机）'; return; }
    delete v._warn;
    if(isNew && SSH_CT.includes(v.conn_type) && v.password === '') { q('#f_err').textContent = '请输入目标服务器密码，或选择“已手动放好公钥”'; return; }
    if(isNew && v.conn_type === 'snmp' && !v.snmp.community){ q('#f_err').textContent = '请填写只读团体字'; return; }
    if(isNew && v.conn_type === 'device' && v.snmp.snmp_on && !v.snmp.community){ q('#f_err').textContent = '请填写只读团体字'; return; }
    if(saveAnyway) v.save_anyway = true;
    if(!ov && v.host && (isNew || v.host !== s.host)){
      const items = await cloudOverlap({host: v.host, name: v.name});
      if(items.length){
        q('#f_steps').innerHTML = overlapHtml(items);
        const pick = choice=>(dd, b)=>{ ov = {items, choice}; submit(b, saveAnyway); };
        d.setButtons([{label:'返回修改', onClick:()=>{ q('#f_steps').innerHTML = ''; setMainButtons(); }}]
          .concat(isNew ? [{label:'只用云资源（不添加）', onClick:dd=>{ dd.close(); M.toast('未添加：这台机器继续由云资源监控'); }}] : [])
          .concat([{label:'只监控这个对象', onClick:pick('manual')}, {label:'两者都保留', cls:'primary', onClick:pick('both')}]));
        return;
      }
      ov = {items: [], choice: ''};
    }
    d.busy = true; btn.disabled = true;
    q('#f_steps').innerHTML = stepsHtml([{step: isNew ? '正在连接目标服务器…' : '正在保存…', ok:null, message: isNew && SSH_CT.includes(v.conn_type) ? '经 SSH 登录、写入公钥、测试连接，通常需要 5~30 秒'
      : isNew && v.conn_type === 'snmp' ? '查询设备的系统信息、CPU、内存和接口，通常需要 3~20 秒'
      : isNew && v.conn_type === 'device' && v.snmp.db ? '连接数据库并采集所选指标，通常需要 3~30 秒'
      : isNew && v.conn_type === 'device' ? '执行所选检测并按模板取值，通常需要 3~30 秒' : ''}]);
    try{
      if(isNew){
        const r = await M.api('/api/admin/servers', v);
        if(q('#f_pw')) q('#f_pw').value = '';
        q('#f_steps').innerHTML = stepsHtml(r.steps) + (r.agent ? agentCommandHtml({commands:r.agent.commands}) : '');
        if(r.agent) wireAgentCopy(q('#f_steps'));
        if(r.ok){ if(ov) await settleOverlap(ov.items, ov.choice); M.toast('已添加 ' + v.name); await loadServers(); M.refresh(); setTimeout(()=>M.refresh(), 12000);
          d.setButtons([{label:'完成', cls:'primary', onClick:dd=>dd.close()}]);
          if(['ssh', 'windows', 'local'].includes(v.conn_type)) discoverAfterAdd(d, q('#f_steps'), v.id); }
        else{
          const testFailedOnly = r.steps.length && r.steps[r.steps.length-1].step.indexOf('测试') >= 0 && (r.steps.length === 1 || r.steps[0].ok);
          d.setButtons([{label:'返回修改', onClick:()=>{ q('#f_steps').innerHTML=''; ov = null; setMainButtons(); }}]
            .concat(testFailedOnly ? [{label:'仍然保存', cls:'danger', onClick:(dd,b)=>submit(b, true)}] : []));
        }
      }else{
        await M.api(`/api/admin/servers/${s.id}/update`, v);
        if(ov) await settleOverlap(ov.items, ov.choice);
        M.toast('已保存'); d.close(); await loadServers(); M.refresh();
      }
    }catch(e){
      q('#f_steps').innerHTML = ''; ov = null;          // the address may change before the next try: ask again then
      if(!authFail(e)) q('#f_err').textContent = e.message;
    }finally{ d.busy = false; btn.disabled = false; }
  };
  const setMainButtons = ()=>d.setButtons([{label:'取消'}, {label: isNew ? '连接并添加' : '保存', cls:'primary', onClick:(dd,b)=>submit(b)}]);
  setMainButtons();
  q('#srvForm').addEventListener('submit', e=>{ e.preventDefault(); });
}

/* 2.24: 给已有监控对象接入 Agent（生成绑定对象的一次性命令，能用 SSH 时直接推送安装） */
function agentCommandHtml(r){
  const c = r.commands || {};
  const block = (label, text, id)=>`<div class="field"><label>${label}</label>
    <textarea class="input mono" id="${id}" rows="3" readonly>${esc(text || '')}</textarea>
    <div class="btn-group"><button class="btn sm" type="button" data-copy="${id}">复制</button></div></div>`;
  return `<div class="callout warn">安装令牌只显示这一次。Agent 注册成功后，这台对象自动改为 Agent 接入，名称、分组、阈值、历史数据都保留。</div>
    ${block('Linux / macOS / BSD（用 root 执行）', c.linux, 'agCmdLinux')}
    ${block('Windows（管理员 PowerShell）', c.windows, 'agCmdWin')}
    ${block('离线安装（目标服务器不能上外网）', c.offline, 'agCmdOff')}`;
}
function wireAgentCopy(box){
  box.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click', ()=>{
    const t = box.querySelector('#' + b.dataset.copy); if(t) copyText(t.value);
  }));
}
function agentDialog(s){
  const d = M.dialog({title:'接入监控 Agent：' + s.name, wide:true, html:`
    <p style="font-size:13px">在被监控服务器上装一个小程序，由它本机采集后上报平台，之后平台不再登录这台服务器，
      适合不方便提供管理员或只读账号的服务器。安装成功前，这台对象继续按原来的方式采集，不会中断。</p>
    <div class="row2">
      <div class="field"><label>上报方式</label><div class="radio-row">
        <label><input type="radio" name="ag_mode" value="push" checked> 主动推送（服务器能访问平台，推荐）</label>
        <label><input type="radio" name="ag_mode" value="pull"> 平台拉取（服务器不能外连，平台每 5 分钟来取）</label></div></div>
      <div class="field"><label for="ag_port">拉取端口</label><input class="input" id="ag_port" type="number" min="1024" max="65535" value="9100">
        <span class="hint">仅“平台拉取”方式使用，需允许平台访问这个端口</span></div>
    </div>
    ${s.conn_type === 'ssh' ? '<label class="check"><input type="checkbox" id="ag_install" checked> 用现有 SSH 连接自动上传并安装（推荐）</label>'
      : '<div class="callout">这台对象不是 Linux（SSH）类型，无法自动推送；生成命令后请在服务器上手动执行。</div>'}
    <div id="ag_out"></div>`,
    buttons:[{label:'取消'}, {label:'生成并安装', cls:'primary', onClick:async (dd, btn)=>{
      const mode = d.body.querySelector('input[name=ag_mode]:checked').value;
      const port = +d.body.querySelector('#ag_port').value || 9100;
      const chk = d.body.querySelector('#ag_install');
      const install = !!(chk && chk.checked);
      const box = d.body.querySelector('#ag_out');
      btn.disabled = true;
      box.innerHTML = stepsHtml([{step:'正在准备接入…', ok:null,
        message: install ? '通过 SSH 上传并安装，通常需要 20~60 秒' : ''}]);
      try{
        const r = await M.api(`/api/admin/servers/${s.id}/agent`, {mode, pull_port:port, install});
        box.innerHTML = stepsHtml(r.steps) + agentCommandHtml(r);
        wireAgentCopy(box);
        d.setButtons([{label:'完成', cls:'primary', onClick:cd=>{ cd.close(); loadServers(); M.refresh(); }}]);
        loadServers();
      }catch(e){
        box.innerHTML = `<div class="form-err">${esc(e.message)}</div>`;
        btn.disabled = false;
      }
    }}]});
  return d;
}

/* 1.6.7: after a host is added, look at its first snapshot for databases / web servers / services / containers */
async function discoverAfterAdd(d, box, sid){
  const note = document.createElement('div');
  note.className = 'callout'; note.style.marginTop = '10px'; note.textContent = '正在查找这台主机上的数据库和应用（等待首次采集）…';
  box.appendChild(note);
  for(let i = 0; i < 20; i++){
    await new Promise(r=>setTimeout(r, 3000));
    if(!document.body.contains(box)) return;
    let r; try{ r = await M.api(`/api/admin/servers/${sid}/discover`); }catch(e){ note.remove(); return; }
    if(!r.ready) continue;
    if(!r.items.length){ note.textContent = '没有发现需要单独监控的数据库或应用。以后可在列表里点“发现应用”再查。'; return; }
    note.className = 'callout warn';
    note.innerHTML = discoverHtml(r.items, true);
    wireDiscover(note, S.list.find(x=>x.id === sid) || {id:sid, name:sid}, r.items, ()=>d.close());
    return;
  }
  note.textContent = '首次采集还没完成，稍后可在列表里点“发现应用”。';
}
function discoverHtml(items, intro){
  const btn = (it, i)=>({db:'添加数据库监控', svc:'监控此服务', site:'添加网站检查', ctr:'监控此容器'})[it.kind];
  return `${intro ? '<p style="margin:0 0 8px"><b>在这台主机上发现了以下数据库 / 应用，是否单独加入监控？</b></p>' : ''}
    <table class="tbl compact"><tbody>${items.map((it, i)=>`<tr><td>${esc({db:'数据库', svc:'服务', site:'网站', ctr:'容器'}[it.kind])}</td><td>${esc(it.text)}</td>
      <td class="actions"><button class="btn sm${it.kind === 'db' ? ' primary' : ''}" type="button" data-disc="${i}">${btn(it)}</button></td></tr>`).join('')}</tbody></table>`;
}
function wireDiscover(root, s, items, closeParent){
  root.addEventListener('click', async e=>{
    const b = e.target.closest('[data-disc]'); if(!b) return;
    const it = items[+b.dataset.disc];
    if(it.kind === 'db'){
      if(closeParent) closeParent();
      const id = (s.id + '-' + it.engine + (it.port ? '-' + it.port : '')).slice(0, 32);
      serverForm(null, {engine:it.engine, host:it.host, port:it.port, probe:it.probe,
        database: it.database || it.path || '',
        name:`${s.name} ${it.name}`.slice(0, 40), id});
    }else if(it.kind === 'site'){
      if(closeParent) closeParent();
      siteForm(null, {name:`${s.name} 网站`, url:it.url});
    }else{
      const r = await guard(()=>M.api(`/api/admin/servers/${s.id}/watch`, {kind: it.kind === 'svc' ? 'service' : 'container', name: it.name, on: true}), b);
      if(r){ b.textContent = '已加入'; b.disabled = true; M.toast(`已开始监控 ${it.name}`); loadServers(); }
    }
  });
}
function discoverDialog(s, items){
  const canScan = (s.conn_type === 'ssh' || s.conn_type === 'local') && M.isAdmin();
  const d = M.dialog({title:'发现应用：' + s.name, html:`<p style="font-size:13px;margin-bottom:10px">根据最近一次采集的监听端口、运行中的服务和容器，以下内容还没有单独监控：</p>
    <div id="disc_tbl">${discoverHtml(items)}</div>
    ${canScan ? `<div class="btn-group" style="margin:8px 0"><button class="btn sm" type="button" id="disc_sqlite">扫描 SQLite 文件</button>
      <span class="hint" id="disc_scanmsg">SQLite 没有端口，需要按文件扫描（只读，最多 60 个）</span></div>` : ''}
    <p class="muted" style="font-size:12px;margin-top:10px">数据库只监听本机时，会以这台主机作为探针连接 127.0.0.1；请按添加页里的“配置示例”先建只读监控账号。</p>`,
    buttons:[{label:'关闭'}]});
  wireDiscover(d.body, s, items, ()=>d.close());
  if(canScan) d.body.querySelector('#disc_sqlite').addEventListener('click', async e=>{
    const btn = e.currentTarget, msg = d.body.querySelector('#disc_scanmsg');
    btn.disabled = true; msg.textContent = '正在扫描 SQLite 文件…';
    try{
      const r = await M.api(`/api/admin/servers/${s.id}/sqlite-scan`, {});
      const got = (r.items || []).filter(x=>x.engine === 'sqlite');
      if(!got.length){ msg.textContent = r.files && r.files.length ? '找到的 SQLite 文件都已在监控中' : '没有找到 SQLite 文件'; return; }
      items.push(...got);
      d.body.querySelector('#disc_tbl').innerHTML = discoverHtml(items);
      msg.textContent = `发现 ${got.length} 个 SQLite 文件，可点“添加数据库监控”`;
      M.toast(`发现 ${got.length} 个 SQLite 数据库`);
    }catch(err){ if(!authFail(err)) msg.textContent = err.message; }
    finally{ btn.disabled = false; }
  });
}

function deployDialog(s){
  const d = M.dialog({title:'部署监控公钥：' + s.name, html:`
    <p style="font-size:13px;margin-bottom:12px">用 <span class="mono">${esc(s.user)}@${esc(s.host)}:${s.port}</span> 的密码登录一次，把监控公钥写入该账号的 authorized_keys（已存在则不重复写入）。</p>
    <div class="field"><label for="d_pw">登录密码</label><input class="input" id="d_pw" type="password" autocomplete="new-password">
      <span class="hint">密码不保存、不记录</span></div>
    <div class="form-err" id="d_err"></div><div id="d_steps"></div>`});
  const q = sel => d.body.querySelector(sel);
  d.setButtons([{label:'取消'}, {label:'部署', cls:'primary', onClick: async (dd, btn)=>{
    const pw = q('#d_pw').value; if(!pw){ q('#d_err').textContent = '请输入密码'; return; }
    q('#d_err').textContent = ''; btn.disabled = true; d.busy = true;
    q('#d_steps').innerHTML = stepsHtml([{step:'正在部署…', ok:null, message:''}]);
    try{
      const r = await M.api(`/api/admin/servers/${s.id}/deploy`, {password: pw});
      q('#d_pw').value = ''; q('#d_steps').innerHTML = stepsHtml(r.steps);
      if(r.ok){ d.setButtons([{label:'完成', cls:'primary', onClick:x=>x.close()}]); loadServers(); }
    }catch(e){ q('#d_steps').innerHTML = ''; if(!authFail(e)) q('#d_err').textContent = e.message; }
    finally{ btn.disabled = false; d.busy = false; }
  }}]);
}

function deleteDialog(s){
  const d = M.dialog({title:'删除服务器：' + s.name, html:`
    <div class="callout danger">删除后不再采集，且从列表中移除。只想暂时不监控，请用“停用”。</div>
    ${SSH_CT.includes(s.conn_type) ? '<label class="check" style="margin-bottom:10px"><input type="checkbox" id="x_key" checked> 同时从目标服务器移除监控公钥（需要目标服务器当前可连接，原文件会备份）</label>' : ''}
    <label class="check" style="margin-bottom:14px"><input type="checkbox" id="x_hist"> 同时删除该服务器的全部历史数据（不勾选则保留至 30 天后自然清除）</label>
    <div class="field"><label for="x_confirm">输入服务器 ID <b class="mono">${esc(s.id)}</b> 确认删除</label><input class="input mono" id="x_confirm" autocomplete="off"></div>
    <div class="form-err" id="x_err"></div><div id="x_steps"></div>`});
  const q = sel => d.body.querySelector(sel);
  d.setButtons([{label:'取消'}, {label:'删除', cls:'danger', onClick: async (dd, btn)=>{
    if(q('#x_confirm').value.trim() !== s.id){ q('#x_err').textContent = '输入的 ID 不一致'; return; }
    btn.disabled = true; d.busy = true; q('#x_err').textContent = '';
    try{
      const r = await M.api(`/api/admin/servers/${s.id}/delete`, {remove_key: q('#x_key') ? q('#x_key').checked : false, purge_history: q('#x_hist').checked});
      q('#x_steps').innerHTML = stepsHtml(r.steps);
      d.setButtons([{label:'完成', cls:'primary', onClick:x=>x.close()}]);
      await loadServers(); M.refresh(true);
    }catch(e){ if(!authFail(e)) q('#x_err').textContent = e.message; }
    finally{ btn.disabled = false; d.busy = false; }
  }}]);
}

/* ============================== 系统设置 ==============================
 * 分组承载登录安全、外观与许可证、采集节点、定制服务、AI、系统运维和对外接口，避免所有模块挤在一个长页面。 */
const SY = {el:null, cfg:null, active:'access'};
const SYS_GROUPS = [
  {id:'access', label:'安全与访问', desc:'登录安全、登录方式、网页终端', items:['sysSecurity','sysAuth','sysTerm']},
  {id:'appearance', label:'外观与数据', desc:'品牌、采集节点、许可证、数据保留', items:['sysBrand','sysNodes','sysLicense','sysStorage']},
  {id:'customize', label:'定制与 AI', desc:'大屏与数字孪生定制、AI 设置', items:['sysCustom','sysAi']},
  {id:'ops', label:'系统运维', desc:'系统升级、故障诊断与支持', items:['sysUpgrade','sysSupport']},
  {id:'integration', label:'接口集成', desc:'对外 API、令牌与接口目录', items:['sysApi']},
];
M.views.system = {
  async enter(el, params){
    SY.el = el;
    const requested = params && params.get('tab');
    const group = SYS_GROUPS.find(g=>g.id === requested || g.items.includes(requested));
    if(group) SY.active = group.id;
    const r = await guard(()=>M.api('/api/admin/settings'));
    if(!r) return;
    SY.cfg = r;
    renderSystem();
    storageSection(); brandingSection(); licenseSection(); nodesSection(); if(window.AuthCfg) window.AuthCfg.render(el.querySelector('#sysAuth'));
    const jobs = [];
    if(M.views.custom) jobs.push(M.views.custom.enter(el.querySelector('#sysCustom')));
    if(window.OpsAdmin) jobs.push(window.OpsAdmin.render(el));
    await Promise.all(jobs);
  }
};
function activateSystem(id){
  const group = SYS_GROUPS.find(g=>g.id === id) || SYS_GROUPS[0];
  SY.active = group.id;
  SY.el.querySelectorAll('.sys-pane').forEach(p=>{ p.hidden = p.dataset.sysPane !== group.id; });
  SY.el.querySelectorAll('[data-sys-target]').forEach(b=>{
    const on = b.dataset.sysTarget === group.id;
    b.classList.toggle('active', on); b.setAttribute('aria-pressed', on ? 'true' : 'false');
  });
  SY.el.querySelector('#sysActiveTitle').textContent = group.label;
  SY.el.querySelector('#sysActiveDesc').textContent = group.desc;
}
function renderSystem(){
  const r = SY.cfg;
  SY.el.innerHTML = `
    <div class="sys-shell">
      <aside class="sys-menu panel" aria-label="系统设置分类">${SYS_GROUPS.map(g=>`
        <button type="button" data-sys-target="${g.id}" aria-pressed="false"><b>${g.label}</b><span>${g.desc}</span></button>`).join('')}</aside>
      <div class="sys-main"><div class="sys-heading"><div><h2 id="sysActiveTitle"></h2><p id="sysActiveDesc" class="muted"></p></div></div>
      <div class="sys-pane" data-sys-pane="access">
    <div id="sysSecurity">
    <div class="section"><div class="section-head"><h2>登录安全 · 二次验证</h2></div>
      <div class="panel panel-pad">
        <div class="radio-row" style="flex-wrap:wrap;gap:8px 18px;margin-bottom:10px">
          ${[['all','所有账号必须（推荐）'],['admins','仅管理员必须'],['optional','可选（各人自愿开启）'],['off','关闭']].map(x=>
            `<label><input type="radio" name="sec_mfa" value="${x[0]}" ${r.security.mfa===x[0]?'checked':''}> ${x[1]}</label>`).join('')}</div>
        <p class="muted" style="font-size:12px;margin:0">使用 Microsoft Authenticator（或其他验证器 App）的 6 位动态验证码。设为“必须”后，尚未设置的账号会被要求重新登录并扫码绑定；保存前需先在“个人设置”中为自己开启。
          你的二次验证：${M.ME.mfa ? '<span class="badge ok">已开启</span>' : '<span class="badge warn">未开启</span> <a href="#/account">去开启</a>'}。服务器时间必须准确（NTP 同步），否则验证码会失败。</p>
        <label class="check" style="margin-top:10px"><input type="checkbox" id="sec_newdev" ${r.security.new_device_notify !== false ? 'checked' : ''}> 账号在新设备（新的浏览器 / 系统）登录时发送通知</label>
        <p class="muted" style="font-size:12px;margin:4px 0 0">经上方已启用的通知通道发送，内容含账号、设备、IP、时间；每个账号第一次登录只记录不通知。</p>
      </div></div>
    </div><div id="sysTerm">
    <div class="section"><div class="section-head"><h2>网页终端</h2>${(r.terminal_sessions||[]).length ? `<span class="badge info">当前 ${r.terminal_sessions.length} 个会话：${esc(r.terminal_sessions.map(x=>x.user).join('、'))}</span>` : ''}</div>
      <div class="panel panel-pad">
        <label class="check" style="margin-bottom:10px;font-size:14px"><input type="checkbox" id="t_on" ${r.terminal.enabled ? 'checked' : ''}> <b>启用网页终端</b></label>
        <div class="row2" style="grid-template-columns:1.4fr 1fr">
          <div class="field"><label>只读账号</label><label class="check"><input type="checkbox" id="t_viewer" ${r.terminal.viewer ? 'checked' : ''}> 允许只读账号使用只读命令行（白名单命令，不能修改服务器）</label></div>
          <div class="field"><label for="t_idle">空闲自动断开（分钟）</label><input class="input" id="t_idle" type="number" min="1" max="120" value="${r.terminal.idle_minutes}"></div>
        </div>
        <div class="row2" style="grid-template-columns:1fr 1.4fr">
          <div class="field"><label for="t_hours">开启时长（到期自动关闭）</label><select class="input" id="t_hours">
            ${r.terminal.enabled ? `<option value="" selected>保持不变（${r.terminal.until ? M.fmtDate(r.terminal.until) + ' 自动关闭' : '长期开启'}）</option>` : ''}
            ${[['1','1 小时'],['4','4 小时'],['8','8 小时'],['24','24 小时'],['168','7 天'],['0','长期开启（不推荐）']].map(x=>`<option value="${x[0]}" ${!r.terminal.enabled && x[0]==='4' ? 'selected' : ''}>${x[1]}</option>`).join('')}</select>
            <span class="hint">行业通行做法是只在需要时开启</span></div>
          <div class="field"><label for="t_ips">允许的来源 IP（留空 = 不限制）</label>
            <textarea class="input mono" id="t_ips" rows="2" placeholder="每行一个，如 203.0.113.8 或 203.0.113.0/24">${esc(r.terminal.allow_ips || '')}</textarea>
            <span class="hint">你当前的 IP：<b class="mono">${esc(r.client_ip)}</b>${r.client_ip_known ? '' : '（Nginx 未传真实 IP，设置白名单后终端将无法使用，见部署说明）'}</span></div>
        </div>
        <div class="callout warn" style="margin:6px 0 0">管理员终端以各服务器的<b>监控连接账号</b>登录（多数为 root），权限等同于直接 SSH 登录。打开前需再次输入控制台密码（已开启二次验证的账号还需验证码）；每条命令写入操作日志；删除、关机、停止服务等高危命令需确认；会话输出保存在服务器 term_logs 目录（保留天数见本页“数据保留与存储空间”）。
          经 Nginx 访问时需要为 <span class="mono">/api/terminal/ws</span> 配置 WebSocket 转发，否则会提示连接失败。</div>
      </div></div>
    <div class="save-bar"><button class="btn primary" type="button" id="saveSystem">保存登录安全与终端设置</button><span class="form-err" id="sy_err"></span></div>
    </div>
    <div id="sysAuth"></div>
    </div><div class="sys-pane" data-sys-pane="appearance">
    <div id="sysBrand"></div>
    <div id="sysNodes"></div>
    <div id="sysLicense"></div>
    <div id="sysStorage"></div>
    </div><div class="sys-pane" data-sys-pane="ops">
    <div id="sysUpgrade"></div>
    <div id="sysSupport"></div>
    </div><div class="sys-pane" data-sys-pane="integration">
    <div id="sysApi"></div>
    </div><div class="sys-pane" data-sys-pane="customize">
    <div id="sysCustom"></div>
    <div id="sysAi" class="section"><div class="section-head"><h2>AI</h2></div>
      <div class="panel panel-pad sys-links">
        <a class="sys-link" href="#/ai?settings=1"><b>AI 助手设置</b><span>模型与接口、助手默认昵称、能否给出命令和配置变更</span></a>
        <a class="sys-link" href="#/agent"><b>AI 接入</b><span>外部 AI（MCP / REST）的访问令牌、变更申请与报告</span></a>
      </div></div></div></div></div>`;
  SY.el.querySelector('#saveSystem').addEventListener('click', e=>saveSystem(e.currentTarget));
  SY.el.querySelector('.sys-menu').addEventListener('click', e=>{
    const b = e.target.closest('[data-sys-target]'); if(b) activateSystem(b.dataset.sysTarget);
  });
  activateSystem(SY.active);
}
async function saveSystem(btn){
  const q = sel => SY.el.querySelector(sel), err = q('#sy_err'); err.textContent = '';
  const num = v => v === '' ? '' : Number(v);
  const terminal = {enabled: q('#t_on').checked, viewer: q('#t_viewer').checked, idle_minutes: num(q('#t_idle').value),
                    hours: q('#t_hours').value, allow_ips: q('#t_ips').value};
  const security = {mfa: SY.el.querySelector('input[name=sec_mfa]:checked').value, new_device_notify: q('#sec_newdev').checked};
  btn.disabled = true;
  try{
    await M.api('/api/admin/settings', {terminal, security});
    M.toast('设置已保存');
    const r = await M.api('/api/admin/settings'); SY.cfg = r;
    const keep = ['#sysAuth', '#sysBrand', '#sysNodes', '#sysLicense', '#sysStorage', '#sysUpgrade', '#sysApi', '#sysSupport', '#sysCustom'].map(id=>SY.el.querySelector(id));
    renderSystem();
    keep.forEach(old=>{ const now = SY.el.querySelector('#' + old.id); now.replaceWith(old); });
    const ses = await M.api('/api/session').catch(()=>null);
    if(ses) M.setTerm(ses.terminal || '');
  }catch(e){ if(!authFail(e)) err.textContent = e.message; }
  finally{ btn.disabled = false; }
}

/* ============================== 告警与通知 ============================== */
const T = {el:null, cfg:null};
const THR_ITEMS = [
  {k:'cpu',  label:'CPU 使用率',  unit:'%', max:100, step:1},
  {k:'mem',  label:'内存使用率',  unit:'%', max:100, step:1},
  {k:'disk', label:'磁盘使用率（每个分区）', unit:'%', max:100, step:1},
  {k:'load', label:'负载（CPU 核数的倍数）', unit:'×', max:20, step:0.1},
  {k:'swap', label:'Swap 使用率', unit:'%', max:100, step:1},
];
M.views.settings = {
  async enter(el){
    T.el = el;
    const r = await guard(()=>M.api('/api/admin/settings'));
    if(!r) return;
    T.cfg = r;
    render();
  }
};
function render(){
  const r = T.cfg, d = r.alerts.defaults, n = r.notify, em = n.email, wh = n.webhook;
  const es = n.escalation || {enabled:false, after_minutes:30, levels:['crit'], to:[], include_oncall:true};
  const pair = (id, v, it) => `<div class="thr-pair"><span>警告 ≥</span><input class="input" type="number" min="0" max="${it.max}" step="${it.step}" id="${id}_w" value="${v ? v[0] : ''}">
    <span>严重 ≥</span><input class="input" type="number" min="0" max="${it.max}" step="${it.step}" id="${id}_c" value="${v ? v[1] : ''}"><span>${it.unit}</span></div>`;
  const ovRows = r.servers.map(s=>{
    const o = r.alerts.overrides[s.id] || {};
    const cell = it => `<td data-l="${it.label}"><span class="nowrap"><input class="input sm" type="number" step="${it.step}" data-ov="${esc(s.id)}" data-k="${it.k}" data-i="0" value="${o[it.k] ? o[it.k][0] : ''}" placeholder="${d[it.k][0]}">
      / <input class="input sm" type="number" step="${it.step}" data-ov="${esc(s.id)}" data-k="${it.k}" data-i="1" value="${o[it.k] ? o[it.k][1] : ''}" placeholder="${d[it.k][1]}"></span></td>`;
    const offTxt = (o.off || []).map(k=>(THR_ITEMS.find(x=>x.k === k) || {label:k}).label.replace(/（.*）/, '')).join('、');
    return `<tr><td data-l="服务器"><b>${esc(s.name)}</b><span class="sub mono">${esc(s.id)}</span>${offTxt ? `<span class="sub">不监控：${esc(offTxt)}（在“监控对象”里修改）</span>` : ''}</td>
      ${THR_ITEMS.slice(0,4).map(cell).join('')}
      <td data-l="通知"><label class="check"><input type="checkbox" data-notify="${esc(s.id)}" ${s.notify ? 'checked' : ''}> 发送</label></td></tr>`;
  }).join('');
  T.el.innerHTML = `
    <div class="section"><div class="section-head"><h2>告警阈值（全局默认）</h2></div>
      <div class="panel panel-pad">
        <div class="thr-grid">${THR_ITEMS.map(it=>`<div class="thr-item"><label>${it.label}</label>${pair('d_'+it.k, d[it.k], it)}</div>`).join('')}
          <div class="thr-item"><label>离线判定</label><div class="thr-pair"><span>连续失败</span><input class="input" type="number" min="1" max="12" id="d_off" value="${d.offline_after}"><span>次才发离线通知</span></div></div>
        </div>
        <p class="muted" style="font-size:12px;margin-top:10px">页面显示与通知使用同一套阈值。离线在页面上立即显示，通知要等连续失败达到次数，避免网络抖动误报。</p>
      </div></div>
    <div class="section"><div class="section-head"><h2>按服务器覆盖</h2><span class="muted" style="font-size:12px">留空 = 使用全局默认（灰色数字）</span></div>
      <div class="panel table-wrap"><table class="tbl stack"><thead><tr><th>服务器</th>${THR_ITEMS.slice(0,4).map(it=>`<th>${it.label.replace(/（.*）/,'')}（警告 / 严重）</th>`).join('')}<th>通知</th></tr></thead>
      <tbody>${ovRows || '<tr><td colspan="6" class="empty">暂无服务器</td></tr>'}</tbody></table></div></div>
    <div class="section"><div class="section-head"><h2>通知</h2></div>
      <div class="panel panel-pad">
        <label class="check" style="margin-bottom:12px;font-size:14px"><input type="checkbox" id="n_on" ${n.enabled ? 'checked' : ''}> <b>启用告警通知</b></label>
        <div class="row3" style="grid-template-columns:1.3fr 1fr 1fr">
          <div class="field"><label>通知级别</label><div class="radio-row">
            <label><input type="radio" name="n_lv" value="crit" ${n.levels.indexOf('warn') < 0 ? 'checked' : ''}> 仅严重</label>
            <label><input type="radio" name="n_lv" value="both" ${n.levels.indexOf('warn') >= 0 ? 'checked' : ''}> 严重 + 警告</label></div></div>
          <div class="field"><label for="n_rep">未恢复时重复提醒（分钟）</label><input class="input" id="n_rep" type="number" min="0" max="10080" value="${n.repeat_minutes}"><span class="hint">0 = 只通知一次</span></div>
          <div class="field"><label>恢复通知</label><label class="check"><input type="checkbox" id="n_rec" ${n.recovery ? 'checked' : ''}> 告警恢复时也通知</label></div>
        </div>
        <div class="field"><label for="n_url">消息中的控制台地址</label><input class="input" id="n_url" value="${esc(n.site_url || '')}"></div>

        <div class="chan"><div class="chan-head"><h3>群机器人 Webhook</h3>
            <label class="check"><input type="checkbox" id="w_on" ${wh.enabled ? 'checked' : ''}> 启用</label>
            <div class="tools"><button class="btn sm" type="button" data-test="webhook">发送测试</button></div></div>
          <div class="row2" style="grid-template-columns:180px 1fr">
            <div class="field"><label for="w_type">类型</label><select class="input" id="w_type">
              ${[['wecom','企业微信群机器人'],['dingtalk','钉钉群机器人'],['feishu','飞书群机器人'],['generic','通用 JSON']].map(t=>`<option value="${t[0]}" ${wh.type===t[0]?'selected':''}>${t[1]}</option>`).join('')}</select></div>
            <div class="field"><label for="w_url">Webhook 地址</label><input class="input mono" id="w_url" autocomplete="off" placeholder="${wh.url_set ? '已设置：' + esc(wh.url_masked) + '（留空保持不变）' : 'https://…'}">
              ${wh.url_set ? '<label class="check" style="margin-top:4px"><input type="checkbox" id="w_clear"> 清除已保存的地址</label>' : ''}
              <span class="hint">地址相当于密钥，只保存在服务器上，页面只显示打码后的内容。钉钉机器人若开启“自定义关键词”，请包含“OpsPulse”。</span></div>
          </div></div>

        <div class="chan"><div class="chan-head"><h3>邮件（SMTP）</h3>
            <label class="check"><input type="checkbox" id="e_on" ${em.enabled ? 'checked' : ''}> 启用</label>
            <div class="tools"><button class="btn sm" type="button" data-test="email">发送测试</button></div></div>
          <div class="row3" style="grid-template-columns:2fr 1fr 1fr">
            <div class="field"><label for="e_host">SMTP 服务器</label><input class="input" id="e_host" value="${esc(em.host)}" placeholder="如 smtp.qq.com"></div>
            <div class="field"><label for="e_port">端口</label><input class="input" id="e_port" type="number" value="${em.port}"></div>
            <div class="field"><label for="e_sec">加密</label><select class="input" id="e_sec">
              ${[['ssl','SSL/TLS（465）'],['starttls','STARTTLS（587）'],['none','不加密']].map(t=>`<option value="${t[0]}" ${em.security===t[0]?'selected':''}>${t[1]}</option>`).join('')}</select></div>
          </div>
          <div class="row2">
            <div class="field"><label for="e_user">登录账号</label><input class="input" id="e_user" value="${esc(em.username)}" autocomplete="off"></div>
            <div class="field"><label for="e_pw">密码 / 授权码</label><input class="input" id="e_pw" type="password" autocomplete="new-password" placeholder="${em.password_set ? '已设置（留空保持不变）' : ''}">
              ${em.password_set ? '<label class="check" style="margin-top:4px"><input type="checkbox" id="e_clear"> 清除已保存的密码</label>' : ''}</div>
          </div>
          <div class="row2">
            <div class="field"><label for="e_from">发件人地址</label><input class="input" id="e_from" value="${esc(em.sender)}" placeholder="留空则用登录账号"></div>
            <div class="field"><label for="e_to">收件人</label><input class="input" id="e_to" value="${esc((em.to||[]).join(', '))}" placeholder="多个用逗号分隔"></div>
          </div></div>
        <div class="chan"><div class="chan-head"><h3>未确认告警升级</h3>
          <label class="check"><input type="checkbox" id="n_esc" ${es.enabled ? 'checked' : ''}> 启用</label></div>
          <div class="row3">
            <div class="field"><label for="n_esc_after">超时未确认（分钟）</label><input class="input" id="n_esc_after" type="number" min="5" max="10080" value="${es.after_minutes}"></div>
            <div class="field"><label>升级级别</label><div class="radio-row">
              <label><input type="radio" name="n_esc_lv" value="crit" ${es.levels.indexOf('warn') < 0 ? 'checked' : ''}> 仅严重</label>
              <label><input type="radio" name="n_esc_lv" value="both" ${es.levels.indexOf('warn') >= 0 ? 'checked' : ''}> 严重 + 警告</label></div></div>
            <div class="field"><label for="n_esc_to">追加收件人</label><input class="input" id="n_esc_to" value="${esc((es.to||[]).join(', '))}" placeholder="多个邮箱用逗号分隔"></div>
          </div>
          <label class="check"><input type="checkbox" id="n_esc_oncall" ${es.include_oncall ? 'checked' : ''}> 同时通知当前值班人员联系方式中的邮箱</label>
          <p class="hint">每条告警只升级一次；在“告警历史”确认后停止重复与升级提醒，级别变化会重新要求确认。需先启用邮件或 Webhook。</p>
        </div>
        <p class="muted" style="font-size:12px">保存后才生效；“发送测试”使用已保存的设置。通知由采集器每 5 分钟判断一次；采集器本身停止超过 15 分钟时，由 Web 服务发送“采集服务可能已停止”。每次发送结果记录在操作日志中。</p>
      </div></div>
    <div class="section"><div class="section-head"><h2>可用性周报</h2></div>
      <div class="panel panel-pad">
        <label class="check" style="margin-bottom:10px;font-size:14px"><input type="checkbox" id="r_on" ${r.report.enabled ? 'checked' : ''}> <b>每周发送可用性周报</b></label>
        <div class="row3" style="grid-template-columns:1fr 1fr 2fr">
          <div class="field"><label for="r_wd">发送日</label><select class="input" id="r_wd">${['周一','周二','周三','周四','周五','周六','周日'].map((w,i)=>`<option value="${i}" ${r.report.weekday===i?'selected':''}>${w}</option>`).join('')}</select></div>
          <div class="field"><label for="r_hr">时间（监控服务器时区）</label><select class="input" id="r_hr">${Array.from({length:24},(_,h)=>`<option value="${h}" ${r.report.hour===h?'selected':''}>${String(h).padStart(2,'0')}:00</option>`).join('')}</select></div>
          <div class="field"><label>&nbsp;</label><div class="btn-group"><button class="btn" type="button" id="r_preview">预览</button><button class="btn" type="button" id="r_send">立即发送一次</button></div></div>
        </div>
        <p class="muted" style="font-size:12px;margin:0">内容：过去 7 天各服务器可用率、CPU / 内存 / 磁盘峰值、告警次数，网站可用率与证书剩余天数，持续最久的告警，安全基线结果。通过上面已启用的 Webhook / 邮件发送（需开启“启用告警通知”）。时间为监控服务器的本地时间。</p>
      </div></div>
    <div class="save-bar"><button class="btn primary" type="button" id="saveSettings">保存设置</button><span class="form-err" id="s_err"></span></div>`;
  T.el.querySelector('#saveSettings').addEventListener('click', e=>save(e.currentTarget));
  T.el.querySelector('#r_preview').addEventListener('click', async e=>{
    const r = await guard(()=>M.api('/api/admin/report/preview'), e.currentTarget); if(!r) return;
    M.dialog({title:'周报预览', wide:true, html:`<p><b>${esc(r.title)}</b></p><div class="report-pre">${esc(r.lines.join('\n'))}</div>`});
  });
  T.el.querySelector('#r_send').addEventListener('click', async e=>{
    if(!await M.confirmDlg('立即发送周报', '用已保存的通知设置发送一份过去 7 天的周报？', '发送')) return;
    const r = await guard(()=>M.api('/api/admin/report/send-now', {}));
    if(r) r.results.forEach(x=>M.toast((x.channel === 'email' ? '邮件：' : 'Webhook：') + x.message, x.ok ? '' : 'err'));
  });
  T.el.querySelectorAll('[data-test]').forEach(b=>b.addEventListener('click', async ()=>{
    b.disabled = true; b.textContent = '发送中…';
    const r = await guard(()=>M.api('/api/admin/settings/test-notify', {channel:b.dataset.test}));
    b.disabled = false; b.textContent = '发送测试';
    if(r) M.toast((b.dataset.test === 'email' ? '邮件：' : 'Webhook：') + r.message, r.ok ? '' : 'err');
  }));
}
function collectSettings(){
  const q = sel => T.el.querySelector(sel), num = v => v === '' ? '' : Number(v);
  const defaults = {};
  THR_ITEMS.forEach(it=>{ defaults[it.k] = [num(q('#d_'+it.k+'_w').value), num(q('#d_'+it.k+'_c').value)]; });
  defaults.offline_after = num(q('#d_off').value);
  const overrides = {};
  T.el.querySelectorAll('input[data-ov]').forEach(inp=>{
    const sid = inp.dataset.ov, k = inp.dataset.k, i = +inp.dataset.i;
    if(inp.value === '') return;
    overrides[sid] = overrides[sid] || {};
    overrides[sid][k] = overrides[sid][k] || [defaults[k][0], defaults[k][1]];
    overrides[sid][k][i] = Number(inp.value);
  });
  Object.entries(T.cfg.alerts.overrides || {}).forEach(([sid, o])=>{     // 1.6.7: metrics switched off in the server form
    if(o && o.off && o.off.length){ overrides[sid] = overrides[sid] || {}; overrides[sid].off = o.off; }
  });
  const server_notify = {};
  T.el.querySelectorAll('input[data-notify]').forEach(c=>{ server_notify[c.dataset.notify] = c.checked; });
  const lv = T.el.querySelector('input[name=n_lv]:checked').value;
  const notify = {
    enabled: q('#n_on').checked, levels: lv === 'both' ? ['crit','warn'] : ['crit'],
    repeat_minutes: num(q('#n_rep').value), recovery: q('#n_rec').checked, site_url: q('#n_url').value.trim(),
    webhook: {enabled: q('#w_on').checked, type: q('#w_type').value, url: q('#w_url').value.trim(), clear_url: !!(q('#w_clear') && q('#w_clear').checked)},
    email: {enabled: q('#e_on').checked, host: q('#e_host').value.trim(), port: num(q('#e_port').value), security: q('#e_sec').value,
            username: q('#e_user').value.trim(), password: q('#e_pw').value, clear_password: !!(q('#e_clear') && q('#e_clear').checked),
            sender: q('#e_from').value.trim(), to: q('#e_to').value},
    escalation: {enabled:q('#n_esc').checked, after_minutes:num(q('#n_esc_after').value),
                 levels:T.el.querySelector('input[name=n_esc_lv]:checked').value === 'both' ? ['crit','warn'] : ['crit'],
                 to:q('#n_esc_to').value, include_oncall:q('#n_esc_oncall').checked},
  };
  const report = {enabled: q('#r_on').checked, weekday: +q('#r_wd').value, hour: +q('#r_hr').value};
  return {alerts:{defaults, overrides}, notify, server_notify, report};
}
async function save(btn){
  const err = T.el.querySelector('#s_err'); err.textContent = '';
  btn.disabled = true;
  try{
    await M.api('/api/admin/settings', collectSettings());
    M.toast('设置已保存');
    const r = await M.api('/api/admin/settings'); T.cfg = r; render(); M.refresh();
  }catch(e){ if(!authFail(e)) err.textContent = e.message; }
  finally{ btn.disabled = false; }
}


/* ============================ 网站与证书 ============================ */
const W = {el:null, list:[]};
M.views.sites = {
  async enter(el){
    W.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>网站与证书检查</h2><span class="badge muted" id="siteCount"></span>
          <div class="tools"><button class="btn primary" type="button" id="addSite">＋ 添加网站</button></div></div>
        <div class="callout">由监控服务器每 5 分钟访问一次：检查能否打开（状态码 &lt; 400，可选页面关键字）、响应时间，以及 HTTPS 证书是否有效、还剩多少天到期。
          网站异常要连续失败达到“离线判定”次数（告警与通知页）才通知；证书按下方天数提醒。结果显示在监控总览，并计入周报。</div>
        <div class="panel table-wrap" id="siteTable"></div>`;
      el.querySelector('#addSite').addEventListener('click', ()=>siteForm(null));
      el.querySelector('#siteTable').addEventListener('click', onSiteClick);
    }
    await loadSites();
  }
};
async function loadSites(){
  if(!W.el || !document.body.contains(W.el)) return;   // 1.6.7: siteForm can be opened from the servers page
  await M.loadGroups();
  const r = await guard(()=>M.api('/api/sites')); if(!r) return;
  W.list = r.sites;
  W.el.querySelector('#siteCount').textContent = `${W.list.length} 个`;
  const rows = W.list.map(x=>{
    const l = x.last || {};
    const days = l.cert_expiry ? Math.floor((l.cert_expiry - M.nowSec())/86400) : null;
    return `<tr data-id="${x.id}">
      <td data-l="网站"><b>${esc(x.name)}</b><span class="sub mono">${esc(x.url)}</span>${x.group_id ? `<span class="sub">📁 ${esc(M.groupPath(x.group_id))}</span>` : ''}</td>
      <td data-l="状态">${!x.enabled ? '<span class="badge muted">已停用</span>' : !x.last ? '<span class="badge muted">等待检查</span>' : l.ok ? '<span class="badge ok">正常</span>' : `<span class="badge err">异常</span><span class="sub">${esc(l.error)}</span>`}</td>
      <td data-l="响应">${l.ms != null ? l.ms + ' ms' : '-'}</td>
      <td data-l="证书">${days == null ? '-' : `<span class="badge ${days < x.cert_crit ? 'err' : days <= x.cert_warn ? 'warn' : 'ok'}">${days} 天</span>`}<span class="sub">${x.cert_warn ? `提醒：${x.cert_warn} / ${x.cert_crit} 天` : '不提醒到期'}</span></td>
      <td data-l="通知">${x.notify ? '发送' : '<span class="dim">不发送</span>'}</td>
      <td class="actions">${M.canManage(x.group_id) ? `<div class="btn-group" style="justify-content:flex-end">
        <button class="btn sm" type="button" data-act="check">立即检查</button>
        <button class="btn sm" type="button" data-act="edit">编辑</button>
        <button class="btn sm danger" type="button" data-act="delete">删除</button></div>` : ''}</td></tr>`; }).join('');
  W.el.querySelector('#siteTable').innerHTML = W.list.length
    ? `<table class="tbl stack"><thead><tr><th>网站</th><th>状态</th><th>响应</th><th>证书</th><th>通知</th><th class="actions">操作</th></tr></thead><tbody>${rows}</tbody></table>`
    : '<div class="empty">还没有网站。点“添加网站”，例如 https://monitor.example.com/</div>';
}
async function onSiteClick(e){
  const b = e.target.closest('button[data-act]'); if(!b) return;
  const x = W.list.find(s=>String(s.id) === b.closest('tr').dataset.id); if(!x) return;
  if(b.dataset.act === 'edit') return siteForm(x);
  if(b.dataset.act === 'check'){
    b.textContent = '检查中…';
    const r = await guard(()=>M.api(`/api/admin/sites/${x.id}/check`, {}), b);
    b.textContent = '立即检查';
    if(r) M.toast(r.ok ? `正常：HTTP ${r.status}，${r.ms} ms` : '异常：' + r.error, r.ok ? '' : 'err');
    return loadSites();
  }
  if(b.dataset.act === 'delete'){
    if(!await M.confirmDlg('删除网站', `确定删除 <b>${esc(x.name)}</b>？其检查历史一并删除。`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/sites/${x.id}/delete`, {}), b)){ M.toast('已删除'); loadSites(); M.refresh(); }
  }
}

/* 1.6.3: 手动添加 / 修改的对象与云资源是同一台机器时先问：两者都保留 / 只监控这个对象 / 只用云资源监控 */
async function cloudOverlap(p){
  if(!M.isAdmin()) return [];
  try{ return (await M.api('/api/cloud/overlap?' + new URLSearchParams(p).toString())).items || []; }catch(e){ return []; }
}
function overlapHtml(items){
  return `<div class="cloud-ov"><b>这台机器已在“云资源”中</b>
    <div>同一 IP / 主机名 / 实例名，两边都监控会产生重复的数据和告警。</div>
    <ul>${items.map(x=>`<li><span class="mono">${esc([x.name || x.res_id, x.provider_name + ' / ' + x.account, x.region || '-', x.ip].filter(Boolean).join(' · '))}</span>
      · <span>${x.mon ? '监控中' : '未监控'}</span></li>`).join('')}</ul>
    <div>两者都保留：以后不再提示。</div><div>只监控这个对象：云资源停止监控，清单仍保留。</div><div>只用云资源：不保存这个对象。</div></div>`;
}
async function settleOverlap(items, choice){
  if(!items || !items.length || !choice) return;
  try{
    await M.api('/api/cloud/monitor', {items: items.map(x=>choice === 'manual'
      ? {account_id:x.account_id, res_id:x.res_id, monitored:false, dup:'both'} : {account_id:x.account_id, res_id:x.res_id, dup:'both'})});
  }catch(e){ M.toast('云资源设置未保存：' + e.message, 'err'); }
}
function siteForm(x, pre){
  const isNew = !x;
  x = x || Object.assign({name:'', url:'https://', cert_warn:21, cert_crit:7, keyword:'', enabled:1, notify:1}, pre || {});
  let ov = null;                     // 1.6.3: overlap with cloud resources, settled once per form
  const d = M.dialog({title: isNew ? '添加网站' : '编辑网站', html:`
    <div class="row2"><div class="field"><label for="w_name">名称</label><input class="input" id="w_name" value="${esc(x.name)}" placeholder="如 官网 / 监控平台"></div>
      <div class="field"><label for="w_kw">页面关键字（可选）</label><input class="input" id="w_kw" value="${esc(x.keyword)}" placeholder="页面中必须出现的文字"></div></div>
    ${groupField('w_group', x.group_id)}
    <div class="field"><label for="w_url">网址</label><input class="input mono" id="w_url" value="${esc(x.url)}" placeholder="https://www.example.com/"></div>
    <div class="field"><label>监控指标</label><div class="btn-group">
      <label class="check"><input type="checkbox" checked disabled> 可用性（HTTP 状态、响应时间）</label>
      <label class="check"><input type="checkbox" id="w_kwon" ${x.keyword ? 'checked' : ''}> 页面关键字</label>
      <label class="check"><input type="checkbox" id="w_certon" ${x.cert_warn ? 'checked' : ''}> SSL 证书到期提醒</label></div></div>
    <div class="row2" id="w_certRow"><div class="field"><label for="w_cw">证书剩余天数 · 警告</label><input class="input" id="w_cw" type="number" min="1" max="120" value="${x.cert_warn || 21}"></div>
      <div class="field"><label for="w_cc">证书剩余天数 · 严重</label><input class="input" id="w_cc" type="number" min="1" max="120" value="${x.cert_crit || 7}"></div></div>
    <div class="btn-group"><label class="check"><input type="checkbox" id="w_on" ${x.enabled?'checked':''}> 启用检查</label>
      <label class="check"><input type="checkbox" id="w_nt" ${x.notify?'checked':''}> 异常时发送通知</label></div>
    <div class="form-err" id="w_err"></div>`,
    buttons:[{label:'取消'}, {label: isNew ? '添加并检查' : '保存', cls:'primary', onClick: async function save(dd, btn){
      const q = s=>dd.body.querySelector(s);
      btn.disabled = true; q('#w_err').textContent = '';
      const url = q('#w_url').value.trim();
      if(!ov && url && (isNew || url !== x.url)){                 // 1.6.3: same machine as a cloud resource?
        const items = await cloudOverlap({url, name: q('#w_name').value.trim()});
        if(items.length){
          q('#w_err').innerHTML = overlapHtml(items);
          const pick = choice=>(d2, b)=>{ ov = {items, choice}; save(d2, b); };
          dd.setButtons([{label:'返回修改', onClick:d2=>{ q('#w_err').innerHTML = ''; d2.setButtons(d2.opt.buttons); }}]
            .concat(isNew ? [{label:'只用云资源（不添加）', onClick:d2=>{ d2.close(); M.toast('未添加：这台机器继续由云资源监控'); }}] : [])
            .concat([{label:'只监控这个网站', onClick:pick('manual')}, {label:'两者都保留', cls:'primary', onClick:pick('both')}]));
          return;
        }
        ov = {items: [], choice: ''};
      }
      try{
        await M.api(isNew ? '/api/admin/sites' : `/api/admin/sites/${x.id}/update`, {name:q('#w_name').value.trim(), url:q('#w_url').value.trim(),
          keyword:q('#w_kwon').checked ? q('#w_kw').value.trim() : '', cert_warn:q('#w_certon').checked ? +q('#w_cw').value : 0,
          cert_crit:q('#w_certon').checked ? +q('#w_cc').value : 0, enabled:q('#w_on').checked, notify:q('#w_nt').checked,
          ...(q('#w_group') ? {group_id: q('#w_group').value ? +q('#w_group').value : null} : {})});
        if(ov) await settleOverlap(ov.items, ov.choice);
        dd.close(true); M.toast('已保存'); loadSites(); M.refresh();
      }catch(e){ ov = null; if(!authFail(e)) q('#w_err').textContent = e.message; btn.disabled = false; }
    }}]});
  { const q = sel=>d.body.querySelector(sel);
    const sync = ()=>{ q('#w_certRow').hidden = !q('#w_certon').checked; };
    q('#w_certon').addEventListener('change', sync); q('#w_kwon').addEventListener('change', sync);
    q('#w_kw').addEventListener('input', ()=>{ if(q('#w_kw').value.trim()) q('#w_kwon').checked = true; });
    sync(); }
  d.body.querySelector(isNew ? '#w_name' : '#w_url').focus();
}

/* ============================ 数据保留与存储空间（v2.15，设置页底部） ============================ */
const fmtBytes = b => b == null ? '-' : b >= 1073741824 ? (b/1073741824).toFixed(2) + ' GB' : b >= 1048576 ? (b/1048576).toFixed(1) + ' MB'
  : b >= 1024 ? Math.round(b/1024) + ' KB' : b + ' B';
const STO_FIELDS = [['snapshot_days','逐次采样数据保留','天','每次采集的趋势数值（7 天后按 10 分钟合并）；超过后只保留下面的小时 / 日汇总'],
  ['detail_days','完整明细保留','天','进程、端口、分区等完整快照；之后只保留趋势数值'],
  ['hourly_days','小时汇总保留','天','每小时的平均值、峰值和可用率；查看 3 个月以内的范围时使用'],
  ['daily_years','日汇总保留','年','每天的平均值、峰值和可用率；按季度、按年和多年趋势、运行分析使用'],
  ['alert_days','告警历史保留','天','告警记录和维护窗口；运行分析里的告警次数也来自这里'],
  ['audit_days','操作日志保留','天','也用于文件上传记录、已关闭的工单'],
  ['ai_days','AI 对话保留','天','进行中的对话不会被删除'],
  ['term_days','终端录像保留','天',''], ['term_mb','终端录像总量上限','MB','超过时从最早的录像开始删除'],
  ['min_free_pct','磁盘剩余空间下限','%','低于此值（或少于 1 GB）时自动收紧保留期限']];
const VIEW_LABEL = {'6h':'最近 6 小时','24h':'最近 24 小时','72h':'最近 3 天','7d':'最近 7 天','30d':'最近 30 天','90d':'最近 90 天',
  mtd:'本月',qtd:'本季度',ytd:'本年度','1y':'最近 1 年','3y':'最近 3 年'};
/* 品牌与外观（白标） */
const BRAND_FIELDS = [['name', '平台名称', '登录后侧边栏和浏览器标签上的名称（登录页不显示）'],
  ['tagline', '侧边栏副标题', '名称下方的小字，后面自动加版本号'],
  ['login_title', '登录页标题', '登录页的大标题和浏览器标签名'],
  ['login_sub', '登录页副标题', '登录页标题下方的一行字'],
  ['login_note', '登录页提示', '可选，显示在登录框上方，例如维护通知', true]];
async function brandingSection(){
  let host = SY.el.querySelector('#brandSec');
  if(!host){ host = document.createElement('div'); host.className = 'section'; host.id = 'brandSec'; SY.el.querySelector('#sysBrand').appendChild(host); }
  const r = await guard(()=>M.api('/api/admin/branding')); if(!r) return;
  const b = r.branding, d = r.defaults, L = r.limits;
  let logo = null;                                   // null = 不变，'' = 恢复默认，data: = 新图片
  const field = (k, ph, multi) => multi
    ? `<textarea class="input" id="br_${k}" rows="3" maxlength="${L[k]}" placeholder="${esc(ph)}" data-i18n-skip>${esc(b[k])}</textarea>`
    : `<input class="input" id="br_${k}" maxlength="${L[k]}" value="${esc(b[k])}" placeholder="${esc(ph)}" data-i18n-skip>`;
  host.innerHTML = `<div class="section-head"><h2>品牌与外观</h2>
      <div class="tools"><button class="btn" type="button" id="brReset">恢复默认</button></div></div>
    <div class="panel panel-pad brand-form">
      <p class="dim" style="margin-top:0">留空的项使用默认文字（随界面语言自动翻译）；填写的文字原样显示。英文栏可选，英文界面优先显示英文栏的内容。</p>
      <label class="chk"><input type="checkbox" id="br_neutral" ${b.login_neutral ? 'checked' : ''}> 中性登录页：登录页不显示产品名称和功能介绍，默认标题改为“安全登录”（控制台对外网开放时建议开启）</label>
      <div class="dim" style="margin:4px 0 12px">登录页和 Logo 对外公开可见；平台名称只在登录后显示。</div>
      ${BRAND_FIELDS.map(f=>`<div class="field"><label>${f[1]}</label><div class="row2">
          <div>${field(f[0], d[f[0]] || "（不显示）", f[3])}<span class="dim">${f[2]}</span></div>
          <div>${field(f[0] + '_en', 'English (optional)', f[3])}</div></div></div>`).join('')}
      <div class="field"><label for="br_theme">默认界面风格</label>
        <select class="input" id="br_theme" style="max-width:240px">${Object.keys(M.THEMES).map(k=>`<option value="${k}" ${b.theme_default === k ? 'selected' : ''}>${M.THEMES[k]}</option>`).join('')}</select>
        <span class="dim">没有自己选择风格的账号和登录页使用这个风格；每个人可以在“个人设置”里改成自己喜欢的</span></div>
      <div class="field"><label for="br_notify_tag">通知标签</label>
        <input class="input" id="br_notify_tag" maxlength="${L.notify_tag}" value="${esc(b.notify_tag)}" placeholder="${esc(d.notify_tag)}" data-i18n-skip style="max-width:240px">
        <span class="dim">告警、周报、测试通知等标题开头【】里的文字</span></div>
      <div class="field"><label>Logo</label>
        <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
          <img class="brand-logo-prev" id="brLogoPrev" alt="" src="${b.logo || '/static/favicon.svg'}">
          <input type="file" id="brLogoFile" accept="image/png,image/jpeg,image/webp" hidden>
          <button class="btn" type="button" id="brLogoPick">选择图片…</button>
          <button class="btn ghost" type="button" id="brLogoDef" ${b.logo ? '' : 'hidden'}>用默认 Logo</button>
          <span class="dim">PNG / JPG / WebP；建议正方形、透明背景；较大的图片会自动缩小到 256 像素。同时用作浏览器标签图标。</span></div></div>
      <div class="err" id="brErr"></div>
      <div><button class="btn primary" type="button" id="brSave">保存品牌设置</button></div>
    </div>`;
  const prev = host.querySelector('#brLogoPrev'), err = host.querySelector('#brErr');
  host.querySelector('#brLogoPick').addEventListener('click', ()=>host.querySelector('#brLogoFile').click());
  host.querySelector('#brLogoDef').addEventListener('click', e=>{ logo = ''; prev.src = '/static/favicon.svg'; e.currentTarget.hidden = true; });
  host.querySelector('#brLogoFile').addEventListener('change', e=>{
    const f = e.target.files[0]; e.target.value = ''; err.textContent = '';
    if(!f) return;
    if(!/^image\/(png|jpeg|webp)$/.test(f.type)){ err.textContent = 'Logo 只支持 PNG、JPG、WebP 图片'; return; }
    const rd = new FileReader();
    rd.onload = ()=>{
      const img = new Image();
      img.onload = ()=>{
        let url = rd.result;
        if(f.size > r.logo_max || img.width > 512 || img.height > 512){   // 缩小到 256 像素以内，保留透明背景
          const k = Math.min(1, 256 / Math.max(img.width, img.height)), c = document.createElement('canvas');
          c.width = Math.max(1, Math.round(img.width * k)); c.height = Math.max(1, Math.round(img.height * k));
          c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
          url = c.toDataURL('image/png');
        }
        if(url.length * 0.75 > r.logo_max){ err.textContent = 'Logo 图片不能超过 200 KB'; return; }
        logo = url; prev.src = url; host.querySelector('#brLogoDef').hidden = false;
      };
      img.onerror = ()=>{ err.textContent = '无法读取这张图片'; };
      img.src = rd.result;
    };
    rd.readAsDataURL(f);
  });
  const done = res => { M.applyBranding(Object.assign({}, res.branding, {defaults: d})); M.applyTheme(M.ME.theme || res.branding.theme_default); M.toast('已保存'); brandingSection(); };
  host.querySelector('#brSave').addEventListener('click', async e=>{
    const body = {}; err.textContent = '';
    Object.keys(L).forEach(k=>{ const x = host.querySelector('#br_' + k); if(x) body[k] = x.value; });
    if(logo !== null) body.logo = logo;
    body.theme_default = host.querySelector('#br_theme').value;
    body.login_neutral = host.querySelector('#br_neutral').checked;
    const btn = e.currentTarget; btn.disabled = true;
    try{ done(await M.api('/api/admin/branding', body)); }
    catch(ex){ if(ex instanceof M.AuthError){ M.handleError(ex); return; } err.textContent = ex.message; }
    finally{ btn.disabled = false; }
  });
  host.querySelector('#brReset').addEventListener('click', async ()=>{
    if(!await M.confirmDlg('恢复默认', '名称、副标题、登录页文字、通知标签和 Logo 都恢复为默认。确定？', '恢复默认', true)) return;
    const res = await guard(()=>M.api('/api/admin/branding', {reset: true})); if(res) done(res);
  });
}

/* 许可证（OpsPulse 1.0；1.6.2 起绑定服务器：激活请求码、释放码、吊销清单，全部离线完成） */
const dmy = s => String(s).split('-').reverse().join('/');
/* ---------------- 2.0 采集节点 ---------------- */
function nodeInstallCmd(token){
  const base = location.origin;
  return `curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- --node --central ${base} --token ${token}`;
}
function showNodeToken(id, token){
  M.dialog({title:'采集节点 ' + id + ' 的令牌', html:`
    <div class="callout warn">令牌只显示这一次。关闭后无法再查看，只能重新生成。</div>
    <div class="field"><label>在节点服务器上用 root 运行（一条命令完成安装）</label>
      <textarea class="input mono" rows="4" readonly spellcheck="false">${M.esc(nodeInstallCmd(token))}</textarea>
      <span class="hint">节点服务器需要能访问本控制台的 HTTPS 地址，以及它要采集的设备。命令中含令牌，运行后建议清除 shell 历史。</span></div>`,
    buttons:[{label:'关闭', cls:'primary'}]});
}
async function nodesSection(){
  let host = SY.el.querySelector('#nodesSec');
  if(!host){ host = document.createElement('div'); host.className = 'section'; host.id = 'nodesSec'; SY.el.querySelector('#sysNodes').appendChild(host); }
  const r = await guard(()=>M.api('/api/admin/nodes')); if(!r) return;
  const rows = r.nodes.map(n=>`<tr data-node="${esc(n.id)}">
      <td data-l="状态">${!n.enabled ? '<span class="badge muted">已停用</span>' : n.online ? '<span class="badge ok">在线</span>' : '<span class="badge err">离线</span>'}</td>
      <td data-l="节点"><b>${esc(n.name)}</b><span class="sub mono">${esc(n.id)}${n.last_ip ? ' · ' + esc(n.last_ip) : ''}</span></td>
      <td data-l="监控对象" class="mono">${n.objects}</td>
      <td data-l="待上传" class="mono">${n.backlog || 0}</td>
      <td data-l="最近上报">${n.last_seen ? esc(M.fmtAgo(M.nowSec() - n.last_seen)) : '从未'}</td>
      <td data-l="版本" class="mono">${esc(n.version || '-')}</td>
      <td data-l="操作" class="nowrap"><button class="btn sm ghost" data-na="assign">分配分组</button>
        <button class="btn sm ghost" data-na="key">节点公钥</button>
        <button class="btn sm ghost" data-na="token">重新生成令牌</button>
        <button class="btn sm ghost" data-na="toggle">${n.enabled ? '停用' : '启用'}</button>
        <button class="btn sm danger" data-na="delete">删除</button></td></tr>`).join('');
  host.innerHTML = `<div class="section-head"><h2>采集节点</h2><button class="btn primary sm" type="button" id="nodeAdd">添加采集节点</button></div>
    <p class="dim">在各站点或网段部署采集节点，由节点就近采集分配给它的设备并通过 HTTPS 上报；与中心断开时节点先保存在本地，恢复后按顺序补传。
      分配给节点的设备，中心不再直接连接。节点超过 ${Math.round(r.online_secs/60)} 分钟未上报会产生一条“采集节点离线”告警，其下设备不单独通知。</p>
    <div class="panel table-wrap">${r.nodes.length ? `<table class="tbl stack"><thead><tr><th>状态</th><th>节点</th><th>监控对象</th><th>待上传</th><th>最近上报</th><th>版本</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`
      : '<div class="empty">还没有采集节点。所有设备由中心服务器直接采集。</div>'}</div>`;
  host.querySelector('#nodeAdd').addEventListener('click', ()=>{
    const d = M.dialog({title:'添加采集节点', html:`
      <div class="field"><label for="nd_id">节点 ID</label><input class="input mono" id="nd_id" maxlength="32" placeholder="例如 bne-dc1"><span class="hint">小写字母、数字和短横线</span></div>
      <div class="field"><label for="nd_name">名称</label><input class="input" id="nd_name" maxlength="60" placeholder="例如 布里斯班机房"></div>
      <div class="form-err" id="nd_err"></div>`,
      buttons:[{label:'取消'}, {label:'创建', cls:'primary', onClick: async ()=>{
        try{
          const res = await M.api('/api/admin/nodes', {id: d.body.querySelector('#nd_id').value.trim(), name: d.body.querySelector('#nd_name').value.trim()});
          d.close(); nodesSection(); showNodeToken(res.id, res.token);
        }catch(e){ d.body.querySelector('#nd_err').textContent = e.message; }
      }}]});
  });
  host.querySelectorAll('[data-na]').forEach(b=>b.addEventListener('click', async ()=>{
    const id = b.closest('tr').dataset.node, n = r.nodes.find(x=>x.id === id), act = b.dataset.na;
    if(act === 'token'){
      if(!await M.confirmDlg('重新生成令牌', '旧令牌立即失效，节点需用新令牌重新配置（重新运行安装命令即可）。继续？', '重新生成', true)) return;
      const res = await guard(()=>M.api('/api/admin/nodes/' + id + '/token', {})); if(res) showNodeToken(id, res.token);
    }else if(act === 'toggle'){
      if(await guard(()=>M.api('/api/admin/nodes/' + id + '/update', {enabled: !n.enabled}))) nodesSection();
    }else if(act === 'delete'){
      if(!await M.confirmDlg('删除采集节点', '删除后，它的设备交回中心服务器直接采集。确定删除？', '删除', true)) return;
      if(await guard(()=>M.api('/api/admin/nodes/' + id + '/delete', {}))){ M.toast('已删除'); nodesSection(); }
    }else if(act === 'key'){
      M.dialog({title:'节点 ' + n.name + ' 的监控公钥', html: n.pubkey
        ? `<p class="dim">把这一行加到由该节点采集的 Linux 服务器的 ~/.ssh/authorized_keys（Windows：administrators_authorized_keys）。</p><textarea class="input mono" rows="4" readonly>${esc(n.pubkey)}</textarea>`
        : '<div class="empty">节点还没有上报公钥（首次连接后显示）。</div>', buttons:[{label:'关闭', cls:'primary'}]});
    }else if(act === 'assign'){
      const g = await M.api('/api/groups').catch(()=>null);
      const opts = ((g && g.groups) || []).map(x=>`<option value="${x.id}">${esc(x.path || x.name)}</option>`).join('');
      const d = M.dialog({title:'把分组分配给 ' + n.name, html:`
        <div class="field"><label for="nd_grp">分组（含子分组）</label><select class="input" id="nd_grp">${opts}</select></div>
        <label class="check"><input type="checkbox" id="nd_rel"> 改为交回中心服务器采集</label>`,
        buttons:[{label:'取消'}, {label:'应用', cls:'primary', onClick: async ()=>{
          const res = await guard(()=>M.api('/api/admin/nodes/' + id + '/assign', {group_id: +d.body.querySelector('#nd_grp').value, release: d.body.querySelector('#nd_rel').checked}));
          if(res){ d.close(); M.toast('已更新 ' + res.assigned + ' 个设备'); nodesSection(); }
        }}]});
    }
  }));
}

function copyBtn(host, sel, text){
  const b = host.querySelector(sel); if(!b) return;
  b.addEventListener('click', async ()=>{
    try{ await navigator.clipboard.writeText(text); M.toast('已复制'); }
    catch(e){ const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
      try{ document.execCommand('copy'); M.toast('已复制'); }catch(x){} ta.remove(); }
  });
}
async function licenseSection(){
  let host = SY.el.querySelector('#licSec');
  if(!host){ host = document.createElement('div'); host.className = 'section'; host.id = 'licSec'; SY.el.querySelector('#sysLicense').appendChild(host); }
  const r = await guard(()=>M.api('/api/admin/license')); if(!r) return;
  const lim = r.max_nodes ? `${r.used} / ${r.max_nodes} 台` : `${r.used} 台（不限）`;
  const bind = !r.installed ? '-' : r.format === 2 ? (r.bound ? '已绑定本服务器' : r.grace_days_left ? `硬件已变化，宽限期还剩 ${r.grace_days_left} 天` : '与本服务器不匹配')
    : r.format === 1 ? '旧版许可证，未绑定服务器' : '-';
  const term = r.term === 'perpetual' ? '永久授权' : r.term === 'subscription' ? '订阅' : '-';
  const rows = [['版本', r.edition_label], ['授权给', r.licensee || '-'], ['许可证编号', r.id || '-'], ['授权方式', term],
    ['到期', r.expires ? dmy(r.expires) : (r.licensee ? '永久' : '-')],
    ['免费更新截至', r.updates_until ? dmy(r.updates_until) : '-'],
    ['技术支持截止', r.support_until ? dmy(r.support_until) : '-'], ['服务器绑定', bind], ['已启用的监控对象', lim],
    ['软件版本', r.version ? 'OpsPulse ' + r.version + (r.release_date ? '（' + dmy(r.release_date) + ' 发布）' : '') : '-'],
    ['安装编号', r.install_id || '-'], ['开发者', r.developer || 'Lyibai.com']];
  const sr = r.showroom || {};                       // 1.5.0：只有装了演示插件的展示环境才显示
  if(sr.installed) rows.push(['演示模式', sr.on ? '开启（由服务器 monitor.env 中的 MONITOR_DEMO=1 控制；去掉这一行并重启两个服务即关闭）' : '已安装演示插件，未开启']);
  const rev = r.revocations;
  host.innerHTML = `<div class="section-head"><h2>许可证</h2></div>
    ${r.error ? `<div class="callout danger">${esc(r.error)}</div>` : ''}
    ${r.warn ? `<div class="callout warn">${esc(r.warn)}</div>` : ''}
    ${r.over ? `<div class="callout danger">已启用的监控对象超过当前版本允许的数量，超出部分不会采集。请导入许可证或停用不需要的对象。</div>` : ''}
    <div class="sto-grid"><div class="panel panel-pad"><div class="sto-kv">${rows.map(x=>`<div><span>${x[0]}</span><b ${x[0] === '授权给' || x[0] === '安装编号' || x[0] === '许可证编号' ? 'data-i18n-skip' : ''}>${esc(String(x[1]))}</b></div>`).join('')}</div>
      <div class="dim sto-last">${r.edition === 'free' ? `免费版可监控 ${r.free_nodes} 台服务器 / 设备（网站不限），全部功能可用。` : ''}</div></div>
    <div class="panel panel-pad">
      <div class="field"><label for="licReq">第 1 步：把激活请求码发给供应商（只含本安装的编号、硬件指纹的哈希值、软件版本和监控数量，不含任何业务数据）</label>
        <textarea class="input mono" id="licReq" rows="3" readonly spellcheck="false" data-i18n-skip>${esc(r.request_code || '')}</textarea></div>
      <div class="dlg-actions" style="justify-content:flex-start;gap:8px;margin-bottom:14px"><button class="btn" type="button" id="licReqCopy">复制激活请求码</button></div>
      <div class="field"><label for="licText">第 2 步：导入供应商发来的许可证（粘贴 -----BEGIN 到 -----END 的全部内容）</label>
      <textarea class="input mono" id="licText" rows="6" spellcheck="false"></textarea></div>
      <div class="err" id="licErr"></div>
      <div class="dlg-actions" style="justify-content:flex-start;gap:8px"><button class="btn primary" type="button" id="licApply">导入</button>
      ${r.installed && r.format === 2 ? '<button class="btn" type="button" id="licRelease">迁移到新服务器（释放）</button>' : ''}
      ${r.installed ? '<button class="btn danger" type="button" id="licRemove">移除许可证</button>' : ''}</div>
      <p class="dim" style="margin-top:10px">许可证只在申请时的这台服务器上有效：更换一个硬件部件不受影响；整机迁移或更换多个部件时，许可证会继续使用 ${r.grace_days || 14} 天，期间请用新的激活请求码换发。迁移服务器时先点“释放”，把释放码和新服务器的激活请求码一起发给供应商。</p>
      ${r.last_release_code ? `<div class="field" style="margin-top:10px"><label for="licRel">上次释放生成的释放码（发给供应商，证明本机已不再使用该许可证）</label>
        <textarea class="input mono" id="licRel" rows="3" readonly spellcheck="false" data-i18n-skip>${esc(r.last_release_code)}</textarea>
        <div class="dlg-actions" style="justify-content:flex-start;margin-top:6px"><button class="btn sm" type="button" id="licRelCopy">复制释放码</button></div></div>` : ''}
      <details style="margin-top:12px"><summary>吊销清单${rev ? `（已导入：${rev.count} 个编号，${dmy(rev.issued)}）` : ''}</summary>
        <div class="field" style="margin-top:8px"><label for="licRev">供应商发布的吊销清单（-----BEGIN OPSPULSE REVOCATIONS----- …）。新版本自带最新清单，一般不需要手动导入。</label>
        <textarea class="input mono" id="licRev" rows="4" spellcheck="false"></textarea></div>
        <div class="err" id="licRevErr"></div>
        <div class="dlg-actions" style="justify-content:flex-start"><button class="btn" type="button" id="licRevApply">导入吊销清单</button></div>
      </details>
    </div></div>`;
  copyBtn(host, '#licReqCopy', r.request_code || '');
  copyBtn(host, '#licRelCopy', r.last_release_code || '');
  host.querySelector('#licApply').addEventListener('click', async e=>{
    const text = host.querySelector('#licText').value.trim();
    if(!text){ host.querySelector('#licErr').textContent = '请粘贴许可证内容'; return; }
    e.target.disabled = true;
    try{ await M.api('/api/admin/license', {text}); M.toast('许可证已导入'); licenseSection(); }
    catch(err){ if(err instanceof M.AuthError){ M.handleError(err); return; } host.querySelector('#licErr').textContent = err.message; }
    finally{ e.target.disabled = false; }
  });
  host.querySelector('#licRevApply').addEventListener('click', async e=>{
    const text = host.querySelector('#licRev').value.trim();
    if(!text){ host.querySelector('#licRevErr').textContent = '请粘贴吊销清单'; return; }
    e.target.disabled = true;
    try{ await M.api('/api/admin/license', {revocations: text}); M.toast('吊销清单已导入'); licenseSection(); }
    catch(err){ if(err instanceof M.AuthError){ M.handleError(err); return; } host.querySelector('#licRevErr').textContent = err.message; }
    finally{ e.target.disabled = false; }
  });
  const rel = host.querySelector('#licRelease');
  if(rel) rel.addEventListener('click', ()=>{
    const html = `<p>释放后，这台服务器按免费版运行（监控和数据都不受影响），许可证不能再导入本机。系统会生成一个释放码，请把它和新服务器的激活请求码一起发给供应商换发许可证。</p>
      ${M.ME.mfa ? '<p class="dim">释放需要再次验证身份。</p>' + M.stepUpHtml() : `<div class="field"><label for="rl_pw">释放需要再次验证身份：控制台登录密码</label><input class="input" id="rl_pw" type="password" autocomplete="current-password"></div>`}
      <div class="err" id="rl_err"></div>`;
    const d = M.dialog({title: '迁移到新服务器（释放许可证）', html, buttons:[{label:'取消'}, {label:'释放', cls:'danger', onClick:dd=>go(dd)}]});
    const go = async dd=>{
      const body = {release: true}, pw = dd.body.querySelector('#rl_pw');
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; } else M.stepUpBody(dd.body, body);
      try{ await M.api('/api/admin/license', body); dd.close(true); M.toast('已释放，释放码见许可证页面'); licenseSection(); }
      catch(err){ if(err instanceof M.AuthError){ M.handleError(err); return; } dd.body.querySelector('#rl_err').textContent = err.message; }
    };
    if(M.ME.mfa) M.wireStepUp(d.body, ()=>go(d));
  });
  const rm = host.querySelector('#licRemove');
  if(rm) rm.addEventListener('click', async ()=>{
    if(!await M.confirmDlg('移除许可证', '移除后按免费版运行，超出数量的监控对象将停止采集。确定移除？', '移除', true)) return;
    if(await guard(()=>M.api('/api/admin/license', {remove: true}))){ M.toast('已移除'); licenseSection(); }
  });
}

async function storageSection(){
  let host = SY.el.querySelector('#storageSec');
  if(!host){ host = document.createElement('div'); host.className = 'section'; host.id = 'storageSec'; SY.el.querySelector('#sysStorage').appendChild(host); }
  const r = await guard(()=>M.api('/api/admin/storage')); if(!r) return;
  const u = r.usage, c = r.settings, d = u.disk || {}, last = r.last;
  const rows = [['数据库文件', fmtBytes(u.db) + (u.wal ? ' + 日志 ' + fmtBytes(u.wal) : '')],
    ['其中可回收空间', fmtBytes(u.db_free) + (u.auto_vacuum === 2 ? '' : '（夜间首次整理后可自动回收）')],
    ['监控快照', `${u.rows.snapshots || 0} 条，其中完整明细 ${u.detail_rows} 条`],
    ['小时 / 日汇总', `${u.rows.rollups || 0} 条`],
    ['最早的数据', u.oldest ? M.fmtDate(u.oldest) : '-'],
    ['终端录像', fmtBytes(u.term_logs)], ['上传暂存', fmtBytes(u.staging)], ['安全扫描工具与漏洞库', fmtBytes(u.sectools)],
    ['磁盘', d.total ? `剩余 ${fmtBytes(d.free)} / 共 ${fmtBytes(d.total)}（${d.pct_free}%）` : '-']];
  host.innerHTML = `<div class="section-head"><h2>数据保留与存储空间</h2>
      <div class="tools"><button class="btn" type="button" id="stoRun" ${r.running ? 'disabled' : ''}>${r.running ? '清理中…' : '立即清理并整理数据库'}</button></div></div>
    ${r.low_disk ? '<div class="callout danger">磁盘剩余空间不足：已自动收紧保留期限（明细 1 天、逐次采样最多 14 天、小时汇总最多 90 天、终端录像最多 7 天），空间恢复后自动还原；日汇总不受影响。</div>' : ''}
    <div class="sto-grid"><div class="panel panel-pad"><div class="sto-kv">${rows.map(x=>`<div><span>${x[0]}</span><b>${esc(x[1])}</b></div>`).join('')}</div>
      <div class="dim sto-last">${last ? `上次自动清理：${esc(M.fmtDate(last.ts))}，释放 ${fmtBytes(last.freed)}` : '尚未执行自动清理（采集器每小时执行一次）'}</div></div>
    <div class="panel panel-pad sto-form">${STO_FIELDS.map(f=>`<div class="sto-row"><label for="sto_${f[0]}">${f[1]}</label>
        <span class="nowrap"><input class="input" type="number" id="sto_${f[0]}" min="${r.limits[f[0]][0]}" max="${r.limits[f[0]][1]}" value="${c[f[0]]}"> ${f[2]}</span>
        ${f[3] ? `<span class="dim">${f[3]}</span>` : ''}</div>`).join('')}
      <div class="sto-row"><label for="sto_view">默认查看范围</label>
        <select class="input" id="sto_view" style="width:auto">${r.views.map(v=>`<option value="${v}" ${v === c.view_default ? 'selected' : ''}>${esc(VIEW_LABEL[v] || v)}</option>`).join('')}</select>
        <span class="dim">打开趋势图和“运行分析”时默认显示的时间范围；查看时可随时切换</span></div>
      <div class="sto-row"><label for="sto_fy">季度与年度口径</label>
        <select class="input" id="sto_fy" style="width:auto">${[1,2,3,4,5,6,7,8,9,10,11,12].map(m=>`<option value="${m}" ${m === c.fy_start ? 'selected' : ''}>${m === 1 ? '自然年（1 月 – 12 月）' : '财年，' + m + ' 月开始' + (m === 7 ? '（澳大利亚）' : m === 4 ? '（英国 / 日本 / 印度）' : m === 10 ? '（美国联邦）' : '')}</option>`).join('')}</select>
        <span class="dim">“按季度”“按年”“本年度”按此计算；财年以结束年份命名，如 7 月开始时 FY2026 = 07/2025 – 06/2026</span></div>
      <div><button class="btn primary" type="button" id="stoSave">保存保留设置</button></div></div></div>`;
  host.querySelector('#stoSave').addEventListener('click', async e=>{
    const body = {}; STO_FIELDS.forEach(f=>{ body[f[0]] = +host.querySelector('#sto_' + f[0]).value; });
    body.view_default = host.querySelector('#sto_view').value; body.fy_start = +host.querySelector('#sto_fy').value;
    if(await guard(()=>M.api('/api/admin/storage', body), e.currentTarget)){
      M.ME.trend = {view: body.view_default, fy_start: body.fy_start};
      M.toast('已保存'); storageSection(); }
  });
  host.querySelector('#stoRun').addEventListener('click', async e=>{
    if(await guard(()=>M.api('/api/admin/storage/run', {}), e.currentTarget)){
      M.toast('已开始清理，完成后自动刷新');
      const poll = async ()=>{ const x = await M.api('/api/admin/storage').catch(()=>null);
        if(x && x.running) return setTimeout(poll, 2000);
        if(document.body.contains(host)) storageSection(); };
      setTimeout(poll, 1500);
    }
  });
}

/* ============================ 告警历史与维护窗口 ============================ */
const HX = {el:null, data:null, f:{days:'7', server:'', level:'', status:''}};
const LVH = {crit:['err','严重'], warn:['warn','警告'], info:['info','提示']};
function fmtDur(sec){
  if(sec == null) return '-';
  if(sec < 60) return sec + ' 秒';
  if(sec < 3600) return Math.round(sec/60) + ' 分钟';
  if(sec < 86400) return (sec/3600).toFixed(1) + ' 小时';
  return (sec/86400).toFixed(1) + ' 天';
}
M.views.history = {
  async enter(el){
    HX.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `
        <div class="section" id="maintSection"><div class="section-head"><h2>维护窗口</h2>
          <span class="muted" style="font-size:12px">维护期间告警照常记录，但不发通知；结束后仍未恢复的告警会再通知</span>
          <div class="tools admin-only"><button class="btn primary" type="button" id="newMaint">＋ 安排维护</button></div></div>
          <div class="panel table-wrap" id="maintTable"></div></div>
        <div class="section"><div class="section-head"><h2>告警历史</h2><span class="badge muted" id="histNote"></span>
          <div class="tools"><a class="btn ai-sum" href="#/ai?ctx=history" ${M.ME.ai ? '' : 'hidden'}>✦ AI 总结</a><button class="btn" type="button" id="histCsv">导出 CSV</button></div></div>
          <div class="hist-filters">
            <select class="input" id="h_days"><option value="1">最近 24 小时</option><option value="7" selected>最近 7 天</option><option value="30">最近 30 天</option><option value="90">最近 90 天</option><option value="180">最近 180 天</option><option value="365">最近 1 年</option><option value="1095">最近 3 年</option></select>
            <select class="input" id="h_server"><option value="">全部对象</option></select>
            <select class="input" id="h_level"><option value="">全部级别</option><option value="crit">严重</option><option value="warn">警告</option></select>
            <select class="input" id="h_status"><option value="">全部状态</option><option value="open">进行中</option><option value="resolved">已恢复</option></select>
          </div>
          <div class="stat-row" id="histStats"></div>
          <div class="panel table-wrap" id="histTable"></div></div>`;
      ['days','server','level','status'].forEach(k=>el.querySelector('#h_'+k).addEventListener('change', e=>{ HX.f[k] = e.target.value; loadHistory(); }));
      el.querySelector('#histCsv').addEventListener('click', exportCsv);
      el.querySelector('#newMaint').addEventListener('click', ()=>maintForm(''));
      el.querySelectorAll('.admin-only').forEach(x=>{ x.hidden = !M.isManager(); });
      el.querySelector('#maintTable').addEventListener('click', async e=>{
        const b = e.target.closest('[data-end]'); if(!b) return;
        if(!await M.confirmDlg('结束维护', '立即结束这个维护窗口？之后的告警会正常通知（仍未恢复的告警会马上补发）。', '结束维护')) return;
        if(await guard(()=>M.api(`/api/admin/maintenance/${b.dataset.end}/end`, {}), b)){ M.toast('维护已结束'); loadMaint(); M.refresh(); }
      });
      el.querySelector('#histTable').addEventListener('click', e=>{
        const b = e.target.closest('[data-ack]'); if(b) ackForm(b.dataset.sid, b.dataset.key);
      });
    }
    await Promise.all([loadMaint(), loadHistory()]);
  }
};
async function loadMaint(){
  const r = await guard(()=>M.api('/api/maintenance')); if(!r || !HX.el) return;
  HX.targets = r.targets;
  const mine = new Set(r.targets.map(t=>t.id));
  const st = {active:['warn','进行中'], upcoming:['info','未开始'], ended:['muted','已结束']};
  HX.el.querySelector('#maintTable').innerHTML = r.windows.length
    ? `<table class="tbl stack"><thead><tr><th>对象</th><th>状态</th><th>时间</th><th>原因</th><th>安排人</th><th class="actions"></th></tr></thead><tbody>${r.windows.map(w=>`<tr>
        <td data-l="对象"><b>${esc(w.target_name)}</b></td><td data-l="状态"><span class="badge ${st[w.state][0]}">${st[w.state][1]}</span></td>
        <td data-l="时间" class="nowrap">${esc(M.fmtDate(w.start))} – ${esc(M.fmtDate(w.end))}<span class="sub">${fmtDur(w.end - w.start)}</span></td>
        <td data-l="原因">${esc(w.reason)}</td><td data-l="安排人">${esc(w.created_by || '-')}${w.ended_by ? `<span class="sub">由 ${esc(w.ended_by)} 提前结束</span>` : ''}</td>
        <td class="actions">${(M.isAdmin() || mine.has(w.target)) && w.state !== 'ended' ? `<button class="btn sm" type="button" data-end="${w.id}">${w.state === 'active' ? '提前结束' : '取消'}</button>` : ''}</td></tr>`).join('')}</tbody></table>`
    : '<div class="empty">最近 7 天没有维护窗口。升级、重启前可先“安排维护”，避免误报通知。</div>';
  HX.targets = r.targets;
}
async function loadHistory(){
  const f = HX.f;
  const r = await guard(()=>M.api(`/api/alerts/history?days=${f.days}&server=${encodeURIComponent(f.server)}&level=${f.level}&status=${f.status}`));
  if(!r || !HX.el) return;
  HX.data = r;
  const sel = HX.el.querySelector('#h_server');
  if(sel.options.length <= 1) r.targets.forEach(t=>sel.add(new Option(t.name, t.id)));
  const sm = r.summary;
  HX.el.querySelector('#histNote').textContent = r.since_first_event ? `记录始于 ${M.fmtDate(r.since_first_event)}` : '尚无记录';
  HX.el.querySelector('#histStats').innerHTML = [
    ['告警次数', sm.total], ['严重', sm.crit], ['进行中', sm.open], ['待确认', sm.open_unacked || 0],
    ['平均确认', fmtDur(sm.avg_ack_seconds)], ['平均持续', fmtDur(sm.avg_duration)],
    ['维护期间', sm.silenced], ['最多', sm.top.length ? `${sm.top[0][0]}（${sm.top[0][1]}）` : '-']]
    .map(x=>`<div class="stat"><b>${esc(String(x[1]))}</b><span>${x[0]}</span></div>`).join('');
  HX.el.querySelector('#histTable').innerHTML = r.incidents.length
    ? `<table class="tbl stack"><thead><tr><th>级别</th><th>对象</th><th>内容</th><th>开始</th><th>恢复</th><th>持续</th><th>确认</th></tr></thead><tbody>${r.incidents.map(i=>`<tr>
        <td data-l="级别"><span class="badge ${(LVH[i.level]||LVH.info)[0]}">${(LVH[i.level]||LVH.info)[1]}</span></td>
        <td data-l="对象"><b>${esc(i.server_name)}</b>${i.silenced ? ' <span title="维护期间，未发通知">🔕</span>' : ''}</td>
        <td data-l="内容">${esc(i.message)}</td>
        <td data-l="开始" class="nowrap">${i.start ? esc(M.fmtDate(i.start)) : '-'}</td>
        <td data-l="恢复" class="nowrap">${i.end ? esc(M.fmtDate(i.end)) : '<span class="badge err">进行中</span>'}</td>
        <td data-l="持续">${fmtDur(i.duration)}</td>
        <td data-l="确认">${i.ack_at ? `<span class="badge info">${esc(i.ack_by || '已确认')}</span><span class="sub">${esc(M.fmtDate(i.ack_at))}${i.ack_note ? ' · ' + esc(i.ack_note) : ''}</span>` :
          (i.end ? '<span class="muted">-</span>' : '<span class="badge warn">待确认</span>')}
          ${i.can_ack ? `<button class="btn sm" type="button" data-ack="1" data-sid="${esc(i.server_id)}" data-key="${esc(i.key)}">确认</button>` : ''}</td></tr>`).join('')}</tbody></table>`
    : '<div class="empty">这段时间没有告警</div>';
}
function ackForm(sid, key){
  const d = M.dialog({title:'确认告警', html:`
    <p>确认表示你已接手处理。该告警的后续重复提醒和超时升级将停止，恢复通知不受影响；级别变化后需要重新确认。</p>
    <div class="field"><label for="ack_note">处理备注（可选）</label><textarea class="input" id="ack_note" rows="3" maxlength="200" placeholder="如：已联系值班人员，正在重启服务"></textarea></div>
    <div class="form-err" id="ack_err"></div>`, buttons:[{label:'取消'}, {label:'确认接手', cls:'primary', onClick:async(dd, btn)=>{
      btn.disabled = true;
      try{
        await M.api('/api/alerts/ack', {server_id:sid, key, note:dd.body.querySelector('#ack_note').value.trim()});
        dd.close(true); M.toast('告警已确认'); loadHistory(); M.refresh();
      }catch(e){ dd.body.querySelector('#ack_err').textContent = e.message; btn.disabled = false; }
    }}]});
  enterSubmits(d);
  d.body.querySelector('#ack_note').focus();
}
function exportCsv(){
  if(!HX.data) return;
  const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const t = ts => ts ? new Date(ts*1000).toLocaleString('zh-CN', {hour12:false}) : '';
  const rows = [['级别','对象','内容','开始','恢复','持续（秒）','维护期间','确认人','确认时间','确认耗时（秒）','确认备注']].concat(HX.data.incidents.map(i=>[
    (LVH[i.level]||LVH.info)[1], i.server_name, i.message, t(i.start), i.end ? t(i.end) : '进行中', i.duration, i.silenced ? '是' : '',
    i.ack_by || '', t(i.ack_at), i.ack_at && i.start ? i.ack_at - i.start : '', i.ack_note || '']));
  const blob = new Blob(['﻿' + rows.map(r=>r.map(q).join(',')).join('\r\n')], {type:'text/csv;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `告警历史_${new Date().toISOString().slice(0,10)}.csv`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href), 5000);
}
async function maintForm(target){
  if(!HX.targets){ const r = await guard(()=>M.api('/api/maintenance')); if(!r) return; HX.targets = r.targets; }
  const pad = n => String(n).padStart(2,'0');
  const local = d => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const d = M.dialog({title:'安排维护窗口', html:`
    <div class="field"><label for="mt_target">对象</label><select class="input" id="mt_target">${HX.targets.map(t=>`<option value="${esc(t.id)}" ${t.id===target?'selected':''}>${esc(t.name)}</option>`).join('')}</select></div>
    <div class="row2"><div class="field"><label for="mt_start">开始</label><input class="input" id="mt_start" type="datetime-local" value="${local(new Date())}"></div>
      <div class="field"><label for="mt_len">时长</label><select class="input" id="mt_len"><option value="30">30 分钟</option><option value="60" selected>1 小时</option><option value="120">2 小时</option><option value="240">4 小时</option><option value="480">8 小时</option><option value="1440">1 天</option></select></div></div>
    <div class="field"><label for="mt_reason">原因</label><input class="input" id="mt_reason" maxlength="200" placeholder="如：系统升级、重启、迁移"></div>
    <p class="muted" style="font-size:12px;margin:0">维护期间告警照常显示和记录，但不发通知；结束时仍未恢复的告警会立即通知。可随时提前结束。</p>
    <div class="form-err" id="mt_err"></div>`,
    buttons:[{label:'取消'}, {label:'确定', cls:'primary', onClick: async (dd, btn)=>{
      const q = s=>dd.body.querySelector(s); btn.disabled = true; q('#mt_err').textContent = '';
      const start = Math.floor(new Date(q('#mt_start').value).getTime()/1000);
      try{ await M.api('/api/admin/maintenance', {target:q('#mt_target').value, start, minutes:+q('#mt_len').value, reason:q('#mt_reason').value.trim()});
        dd.close(true); M.toast('已安排维护'); if(HX.el && !HX.el.hidden) loadMaint(); M.refresh(); }
      catch(e){ if(!authFail(e)) q('#mt_err').textContent = e.message; btn.disabled = false; }
    }}]});
  enterSubmits(d);
  d.body.querySelector('#mt_reason').focus();
}
window.MonMaint = {quick: sid => maintForm(sid)};

/* ============================== 账号管理 ============================== */
const U = {list:[], me:'', el:null};
M.views.users = {
  async enter(el){
    U.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `
        <div class="section-head"><h2>控制台账号</h2><span class="badge muted" id="userCount"></span>
          <div class="tools"><button class="btn primary" type="button" id="addUser">＋ 新增账号</button></div></div>
        <div class="callout">管理员可以管理服务器和账号；二次验证可在“系统设置 → 登录安全”中设为必须；只读账号只能查看监控数据、服务运行详情和修改自己的密码（开启网页终端后还可使用只读命令行）。停用或重置密码后，该账号已登录的会话立即失效。</div>
        <div class="panel table-wrap" id="userTable"></div>
        <div class="section" style="margin-top:22px"><div class="section-head"><h2>当前登录会话</h2><span class="badge muted" id="sesCount"></span></div>
          <div class="panel table-wrap" id="sesTable"></div></div>`;
      el.querySelector('#addUser').addEventListener('click', ()=>userForm(null));
      el.querySelector('#sesTable').addEventListener('click', async e=>{
        const b = e.target.closest('[data-revoke]'); if(!b) return;
        if(!await M.confirmDlg('结束会话', '让该设备退出登录？', '结束会话', true)) return;
        if(await guard(()=>M.api(`/api/admin/sessions/${b.dataset.revoke}/revoke`, {}), b)){ M.toast('已结束'); loadSessionsAdmin(); }
      });
      el.querySelector('#userTable').addEventListener('click', onUserTableClick);
    }
    await loadUsers();
    await loadSessionsAdmin();
  }
};
function sessionRows(list, admin){
  return list.map(x=>`<tr><td data-l="账号">${admin ? `<b>${esc(x.username)}</b>` : ''}${x.current ? '<span class="ses-current">● 当前设备</span>' : ''}${admin ? '' : `<b>${esc(x.device)}</b>`}</td>
    ${admin ? `<td data-l="设备">${esc(x.device)}</td>` : ''}<td data-l="IP" class="mono">${esc(x.ip || '-')}</td>
    <td data-l="登录方式">${esc(x.how || '-')}</td><td data-l="登录时间" class="nowrap">${esc(M.fmtDate(x.created_at))}</td>
    <td data-l="最近活动">${esc(M.fmtAgo(M.nowSec() - x.last_seen))}</td>
    <td class="actions">${x.current ? '' : `<button class="btn sm" type="button" data-revoke="${esc(x.id)}">${admin ? '强制下线' : '退出'}</button>`}</td></tr>`).join('');
}
async function loadSessionsAdmin(){
  const r = await guard(()=>M.api('/api/admin/sessions')); if(!r || !U.el) return;
  U.el.querySelector('#sesCount').textContent = `${r.sessions.length} 个`;
  U.el.querySelector('#sesTable').innerHTML = `<table class="tbl stack"><thead><tr><th>账号</th><th>设备</th><th>IP</th><th>登录方式</th><th>登录时间</th><th>最近活动</th><th class="actions"></th></tr></thead><tbody>${sessionRows(r.sessions, true)}</tbody></table>`;
}
async function renderSessions(box){
  const r = await guard(()=>M.api('/api/me/sessions')); if(!r) return;
  const others = r.sessions.filter(x=>!x.current).length;
  box.innerHTML = `<table class="tbl stack"><thead><tr><th>设备</th><th>IP</th><th>登录方式</th><th>登录时间</th><th>最近活动</th><th class="actions"></th></tr></thead><tbody>${sessionRows(r.sessions, false)}</tbody></table>
    <div style="padding:10px 12px"><button class="btn sm danger" type="button" data-others ${others ? '' : 'disabled'}>退出其他所有设备${others ? `（${others} 个）` : ''}</button>
    <span class="muted" style="font-size:12px;margin-left:8px">发现不认识的设备时，请退出该设备并修改密码。</span></div>`;
  box.onclick = async e=>{
    const one = e.target.closest('[data-revoke]'), all = e.target.closest('[data-others]');
    if(one && await guard(()=>M.api(`/api/me/sessions/${one.dataset.revoke}/revoke`, {}), one)){ M.toast('该设备已退出'); renderSessions(box); }
    if(all && await M.confirmDlg('退出其他设备', '除当前浏览器外，其他所有设备上的登录都会失效。', '全部退出', true)){
      const x = await guard(()=>M.api('/api/me/sessions/revoke-others', {}), all); if(x){ M.toast(`已退出 ${x.revoked} 个设备`); renderSessions(box); }
    }
  };
}
async function loadUsers(){
  const r = await guard(()=>M.api('/api/admin/users')); if(!r) return;
  U.list = r.users; U.me = r.me;
  U.el.querySelector('#userCount').textContent = `${U.list.length} 个账号`;
  const rows = U.list.map(u=>`<tr data-u="${esc(u.username)}">
    <td data-l="用户名"><b>${esc(u.username)}</b>${u.username===U.me ? ' <span class="badge info">当前</span>' : ''}</td>
    <td data-l="角色">${u.role==='admin' ? '<span class="badge warn">管理员</span>' : (u.groups||[]).some(g=>g.level==='manage') ? '<span class="badge info">分组管理员</span>' : '<span class="badge muted">只读</span>'}</td>
    <td data-l="可见范围">${u.role==='admin' ? '全部' : `${u.all_groups ? '全部分组' : (u.groups||[]).length ? '' : '<span class="badge err">无</span>'}${(u.groups||[]).map(g=>`<span class="sub">📁 ${esc(g.path)}${g.level==='manage' ? '（管理）' : ''}</span>`).join('')}`}</td>
    <td data-l="状态">${u.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge err">停用</span>'}</td>
    <td data-l="登录方式">${esc(AUTH_SRC[u.auth_source] || '本地密码')}${u.ext_name ? `<span class="sub mono" data-i18n-skip>${esc(u.ext_name)}</span>` : ''}${u.email ? `<span class="sub" data-i18n-skip>${esc(u.email)}</span>` : ''}${u.identities ? `<span class="sub">已绑定：${u.identities.split(',').map(x=>esc(SSO_NAME[x] || x)).join('、')}</span>` : ''}</td>
    <td data-l="二次验证">${u.mfa ? `<span class="badge ok">已开启</span><span class="sub">${[u.totp ? '验证器' : '', u.passkeys ? '密钥 ×' + u.passkeys : ''].filter(Boolean).join(' · ')}</span>` : '<span class="badge muted">未开启</span>'}${u.mfa_reset_req ? `<span class="badge warn" title="${esc('设备 ' + (u.mfa_reset_req.device || '') + ' · IP ' + (u.mfa_reset_req.ip || ''))}">申请重置 ${esc(M.fmtDate(u.mfa_reset_req.at))}</span>` : ''}</td>
    <td data-l="最近登录" class="nowrap">${u.last_login ? M.fmtDate(u.last_login) : '从未登录'}</td>
    <td data-l="创建时间" class="nowrap">${M.fmtDate(u.created_at)}</td>
    <td data-l="备注">${esc(u.note||'')}</td>
    <td class="actions"><div class="btn-group" style="justify-content:flex-end">
      <button class="btn sm" type="button" data-act="edit">编辑</button>
      ${(u.auth_source || 'local') === 'local' ? '<button class="btn sm" type="button" data-act="reset">重置密码</button>' : ''}
      ${u.identities ? '<button class="btn sm" type="button" data-act="unbind">解绑第三方账号</button>' : ''}
      ${u.mfa && u.username!==U.me ? '<button class="btn sm" type="button" data-act="resetmfa">重置二次验证</button>' : ''}
      ${u.username!==U.me ? '<button class="btn sm" type="button" data-act="kick">强制下线</button>' : ''}
      ${u.username===U.me ? '' : '<button class="btn sm danger" type="button" data-act="delete">删除</button>'}</div></td></tr>`).join('');
  U.el.querySelector('#userTable').innerHTML = `<table class="tbl stack"><thead><tr><th>用户名</th><th>角色</th><th>可见范围</th><th>状态</th><th>登录方式</th><th>二次验证</th><th>最近登录</th><th>创建时间</th><th>备注</th><th class="actions">操作</th></tr></thead><tbody>${rows}</tbody></table>`;
}
async function onUserTableClick(e){
  const b = e.target.closest('button[data-act]'); if(!b) return;
  const name = b.closest('tr').dataset.u, u = U.list.find(x=>x.username===name); if(!u) return;
  if(b.dataset.act === 'edit') userForm(u);
  else if(b.dataset.act === 'reset') resetDialog(u);
  else if(b.dataset.act === 'unbind'){
    const ids = (u.identities || '').split(',').filter(Boolean);
    const d = M.dialog({title: '解绑第三方账号：' + u.username, html: `<p>解绑后对方不能再用该方式登录（可以重新绑定）。适用于账号被盗或人员离职。</p>
      <div class="btn-group" style="flex-wrap:wrap">${ids.map(x=>`<button class="btn" type="button" data-ub="${esc(x)}">解绑 ${esc(SSO_NAME[x] || x)}</button>`).join('')}</div>`,
      buttons: [{label: '关闭'}]});
    d.body.addEventListener('click', async ev=>{
      const x = ev.target.closest('[data-ub]'); if(!x) return;
      if(await guard(()=>M.api(`/api/admin/users/${encodeURIComponent(name)}/sso-unbind`, {provider: x.dataset.ub}), x)){ x.remove(); M.toast('已解绑'); loadUsers(); }
    });
  }
  else if(b.dataset.act === 'kick'){
    if(!await M.confirmDlg('强制下线', `让 <b>${esc(u.username)}</b> 在所有设备上退出登录？对方需要重新登录（密码不变）。如怀疑账号被盗，请同时重置密码。`, '强制下线', true)) return;
    const r = await guard(()=>M.api(`/api/admin/users/${encodeURIComponent(name)}/revoke-sessions`, {}), b);
    if(r){ M.toast(`已下线 ${r.revoked} 个会话`); loadSessionsAdmin(); }
  }
  else if(b.dataset.act === 'resetmfa'){
    if(!await M.confirmDlg('重置二次验证', `确定重置 <b>${esc(u.username)}</b> 的二次验证（验证器 App、全部通行密钥和恢复码）？用于对方丢失手机且没有恢复码的情况。重置后该账号已登录的会话立即失效，${esc(u.username)} 下次登录时${'需要'}重新扫码绑定（如策略要求）或可在个人设置中重新开启。请先通过电话等方式确认是本人。`, '重置', true)) return;
    if(await guard(()=>M.api(`/api/admin/users/${encodeURIComponent(name)}/reset-mfa`, {}), b)){ M.toast('已重置'); loadUsers(); }
  }
  else if(b.dataset.act === 'delete'){
    if(!await M.confirmDlg('删除账号', `确定删除账号 <b>${esc(u.username)}</b>？删除后无法恢复，该账号的会话立即失效。`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/users/${encodeURIComponent(name)}/delete`, {}), b)){ M.toast('已删除'); loadUsers(); }
  }
}
const PW_HINT = '至少 10 位，包含字母、数字、符号中的至少两类';
function genPassword(){
  const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%*-_';
  const a = new Uint32Array(16); crypto.getRandomValues(a);
  return Array.from(a, x=>cs[x % cs.length]).join('');
}
function pwField(id, label){
  return `<div class="field"><label for="${id}">${label}</label>
    <div class="keybox"><input class="input mono" id="${id}" type="text" autocomplete="new-password" spellcheck="false">
    <button class="btn" type="button" data-gen="${id}">随机生成</button><button class="btn" type="button" data-copy="${id}">复制</button></div>
    <span class="hint">${PW_HINT}；请通过安全渠道告知使用人</span></div>`;
}
function wirePw(body){
  body.addEventListener('click', e=>{
    const g = e.target.closest('[data-gen]'); if(g){ body.querySelector('#'+g.dataset.gen).value = genPassword(); }
    const c = e.target.closest('[data-copy]'); if(c){ const v = body.querySelector('#'+c.dataset.copy).value; if(v) copyText(v); }
  });
}
function userForm(u){
  const isNew = !u;
  u = u || {username:'', role:'viewer', enabled:1, note:''};
  const d = M.dialog({title: isNew ? '新增账号' : '编辑账号：' + u.username, html:`
    <div class="field"><label for="u_name">用户名</label><input class="input" id="u_name" value="${esc(u.username)}" ${isNew?'':'readonly'} autocomplete="off" spellcheck="false"></div>
    <div class="field"><label for="u_role">角色</label><select class="input" id="u_role">
      <option value="viewer" ${u.role==='viewer'?'selected':''}>只读（查看监控）</option>
      <option value="admin" ${u.role==='admin'?'selected':''}>管理员（管理服务器和账号）</option></select></div>
    <div class="field" id="u_scopeF"><label>可查看范围（只读账号）</label><div class="radio-row">
      <label><input type="radio" name="u_scope" value="1" ${u.all_groups === 0 ? '' : 'checked'}> 全部服务器和网站</label>
      <label><input type="radio" name="u_scope" value="0" ${u.all_groups === 0 ? 'checked' : ''}> 仅被分配的分组</label></div>
      <span class="hint">分组在“分组与权限”页分配；也可以把他设为某个分组的管理员</span></div>
    <div class="field"><label for="u_src">登录方式</label><select class="input" id="u_src">
      ${Object.keys(AUTH_SRC).map(k=>`<option value="${k}" ${(u.auth_source || 'local') === k ? 'selected' : ''}>${AUTH_SRC[k]}</option>`).join('')}</select>
      <span class="hint">域账号 / RADIUS 由对应系统校验密码，平台不保存其密码；无论哪种方式都可以另外绑定第三方账号</span></div>
    <div class="field" id="u_extF"><label for="u_ext">目录 / RADIUS 登录名</label><input class="input mono" id="u_ext" maxlength="200" value="${esc(u.ext_name || '')}" placeholder="留空 = 与用户名相同，例如 kai.fu 或 kai.fu@corp.com" spellcheck="false" data-i18n-skip></div>
    <div class="field"><label for="u_email">邮箱</label><input class="input" id="u_email" type="email" maxlength="200" value="${esc(u.email || '')}" placeholder="用于第三方账号按邮箱自动绑定（可选）" data-i18n-skip></div>
    ${isNew ? `<div id="u_pwF">${pwField('u_pw', '初始密码')}</div>` : `<label class="check" style="margin-bottom:14px"><input type="checkbox" id="u_enabled" ${u.enabled?'checked':''}> 启用此账号</label>`}
    <div class="field"><label for="u_note">备注</label><input class="input" id="u_note" maxlength="200" value="${esc(u.note||'')}" placeholder="如 使用人、用途"></div>
    <div class="form-err" id="u_err"></div>`});
  const q = sel => d.body.querySelector(sel);
  const syncRole = ()=>{ q('#u_scopeF').hidden = q('#u_role').value === 'admin'; };
  q('#u_role').addEventListener('change', syncRole); syncRole();
  const syncSrc = ()=>{ const loc = q('#u_src').value === 'local'; q('#u_extF').hidden = loc; if(q('#u_pwF')) q('#u_pwF').hidden = !loc; };
  q('#u_src').addEventListener('change', syncSrc); syncSrc();
  const authBody = ()=>({auth_source: q('#u_src').value, ext_name: q('#u_ext').value.trim(), email: q('#u_email').value.trim()});
  const allg = ()=>d.body.querySelector('input[name=u_scope]:checked').value === '1';
  if(isNew) wirePw(d.body);
  d.setButtons([{label:'取消'}, {label: isNew ? '创建' : '保存', cls:'primary', onClick: async (dd, btn)=>{
    q('#u_err').textContent = ''; btn.disabled = true;
    try{
      if(isNew) await M.api('/api/admin/users', Object.assign({username:q('#u_name').value.trim(), role:q('#u_role').value, password:q('#u_pw').value, note:q('#u_note').value, all_groups:allg()}, authBody()));
      else await M.api(`/api/admin/users/${encodeURIComponent(u.username)}/update`, Object.assign({role:q('#u_role').value, enabled:q('#u_enabled').checked, note:q('#u_note').value, all_groups:allg()}, authBody()));
      M.toast(isNew ? '已创建账号' : '已保存'); d.close(); loadUsers();
    }catch(e){ if(!authFail(e)) q('#u_err').textContent = e.message; }
    finally{ btn.disabled = false; }
  }}]);
}
function resetDialog(u){
  const d = M.dialog({title:'重置密码：' + u.username, html: pwField('r_pw', '新密码') +
    '<p class="muted" style="font-size:12.5px">重置后该账号已登录的会话立即失效。</p><div class="form-err" id="r_err"></div>'});
  wirePw(d.body);
  const q = sel => d.body.querySelector(sel);
  d.setButtons([{label:'取消'}, {label:'重置', cls:'primary', onClick: async (dd, btn)=>{
    btn.disabled = true; q('#r_err').textContent = '';
    try{ await M.api(`/api/admin/users/${encodeURIComponent(u.username)}/reset-password`, {password:q('#r_pw').value});
      M.toast('密码已重置'); d.close();
      if(u.username === M.ME.username) M.refresh();   // 自己的会话已失效，刷新时会回到登录页
    }catch(e){ if(!authFail(e)) q('#r_err').textContent = e.message; }
    finally{ btn.disabled = false; }
  }}]);
}

/* ============================== 操作日志 ============================== */
const ACTIONS = {
  branding_update:'修改品牌与外观',
  license_install:'导入许可证', license_remove:'移除许可证', license_release:'释放许可证', license_revocations:'导入吊销清单', config_import:'导入监控配置', agent_config_import:'AI 导入监控配置', agent_config_export:'AI 导出监控配置',
  agent_token_create:'新建 AI 访问令牌', agent_token_revoke:'吊销 AI 访问令牌', agent_fix_request:'AI 提交修复申请', agent_ops_request:'AI 提交运维申请',
  agent_fix_approve:'确认 AI 变更申请', agent_fix_reject:'拒绝 AI 变更申请', agent_fix_cancel:'AI 撤回变更申请', agent_fix_done:'AI 变更执行完成',
  agent_fix_confirm_fail:'对话中确认变更失败', agent_add_maintenance:'AI 安排维护窗口', agent_end_maintenance:'AI 结束维护窗口',
  agent_update_server:'AI 修改监控对象', agent_security_scan:'AI 运行安全扫描', agent_security_state:'AI 记录安全问题处置',
  login:'登录', login_fail:'登录失败', logout:'退出', password_change:'修改自己的密码', collect_now:'立即采集',
  server_create:'添加监控对象', snmp_autoconf:'自动配置设备 SNMP', server_create_failed:'添加监控对象失败', server_update:'修改监控对象', server_delete:'删除监控对象',
  server_discover:'内网扫描添加监控对象',
  server_test:'测试连接', server_deploy_key:'部署监控公钥', server_trust_hostkey:'信任主机指纹', server_reorder:'调整服务器顺序',
  user_create:'新增账号', user_update:'修改账号', user_reset_password:'重置密码', user_delete:'删除账号',
  sso_bind:'绑定第三方账号', sso_unbind:'解绑第三方账号', sso_autolink:'按邮箱自动绑定', sso_login_fail:'第三方登录失败', auth_config_update:'修改登录方式', auth_test:'测试登录方式',
  settings_update:'修改系统设置',
  term_open:'打开终端', term_close:'关闭终端', term_cmd:'终端命令', term_denied:'终端命令被拒绝', term_confirm:'确认高危命令',
  term_cancel:'取消高危命令', term_auth_failed:'终端验证失败', term_ip_denied:'终端来源 IP 被拒绝',
  login_mfa_fail:'二次验证失败', mfa_enable:'开启二次验证', mfa_disable:'关闭二次验证', mfa_rebind:'重新绑定二次验证',
  mfa_recovery_regen:'重新生成恢复码', user_reset_mfa:'重置他人二次验证', mfa_reset_request:'申请重置二次验证',
  login_new_device:'新设备登录', session_revoke:'结束登录会话', session_revoke_others:'退出其他设备', user_revoke_sessions:'强制他人下线',
  maint_create:'设置维护窗口', maint_end:'结束维护窗口',
  ai_ask:'AI 提问', ai_file_upload:'AI 上传附件', ai_command:'AI 执行只读命令', ai_command_request:'AI 申请执行命令', ai_command_approved:'确认执行 AI 命令',
  ai_command_rejected:'拒绝 AI 命令', ai_config_request:'AI 申请平台配置变更', ai_device_read:'AI 读取设备', group_assign:'调整分组中的设备', group_create:'新建分组', group_update:'修改分组', group_delete:'删除分组', group_member_set:'设置分组成员', group_member_remove:'移除分组成员', template_create:'新建监控模板', template_update:'修改监控模板', template_delete:'删除监控模板', ai_config_approved:'确认 AI 平台配置变更', ai_config_rejected:'拒绝 AI 平台配置变更', ai_command_denied:'AI 命令被拒绝', ai_test:'测试 AI 模型',
  term_host_create:'添加其他服务器（终端）', term_host_update:'修改其他服务器（终端）', term_host_delete:'删除其他服务器（终端）', term_host_forget_key:'清除主机指纹',
  upload_start:'上传文件', upload_done:'文件已送达', upload_failed:'文件上传失败', upload_retry:'重试上传', upload_cancel:'取消上传',
  passkey_add:'添加通行密钥', passkey_delete:'删除通行密钥', login_passkey_fail:'通行密钥登录失败',
  watch_add:'监控服务（停止时告警）', watch_remove:'取消监控服务', service_action:'服务操作',
  site_create:'添加网站', site_update:'修改网站', site_delete:'删除网站', baseline_run:'安全检查', security_scan:'安全扫描', security_state:'安全问题处置', security_settings:'修改安全扫描设置', ai_security_rescan:'AI 复查安全问题', storage_settings:'修改数据保留设置', twin_create:'新建数字孪生站点', twin_update:'修改数字孪生站点', twin_delete:'删除数字孪生站点', twin_generate:'按分组生成数字孪生', agent_save_twin:'AI 接入：保存数字孪生站点', agent_generate_twins:'AI 接入：生成数字孪生', security_policy:'修改自动检查设置', storage_run:'清理存储空间', report_send:'发送周报', notify_test:'发送测试通知', notify_sent:'发送通知', notify_failed:'通知发送失败',
  alert_ack:'确认告警', audit_export:'导出操作日志',
};
const A = {items:[], total:0, el:null, q:'', days:'0', timer:null, seq:0};
M.views.audit = {
  async enter(el){
    A.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>操作日志</h2><span class="badge muted" id="auditCount"></span>
        <div class="tools"><select class="input" id="auditDays" aria-label="时间范围">
          <option value="0" selected>全部时间</option><option value="7">最近 7 天</option><option value="30">最近 30 天</option>
          <option value="90">最近 90 天</option><option value="180">最近 180 天</option></select>
        <input class="input search" id="auditSearch" type="search" placeholder="筛选账号 / 操作 / 对象 / IP">
        <button class="btn" type="button" id="auditExport">导出 CSV</button>
        <button class="btn" type="button" id="auditRefresh">刷新</button></div></div>
        <div class="panel table-wrap" id="auditTable"></div>
        <p class="muted" id="auditSummary" style="font-size:12px;margin-top:8px"></p>`;
      el.querySelector('#auditDays').addEventListener('change', e=>{ A.days = e.target.value; loadAudit(); });
      el.querySelector('#auditSearch').addEventListener('input', e=>{
        A.q = e.target.value.trim(); clearTimeout(A.timer); A.timer = setTimeout(loadAudit, 300);
      });
      el.querySelector('#auditExport').addEventListener('click', exportAudit);
      el.querySelector('#auditRefresh').addEventListener('click', loadAudit);
    }
    await loadAudit();
  }
};
async function loadAudit(){
  const seq = ++A.seq, params = new URLSearchParams({days:A.days, q:A.q, limit:'500'});
  const r = await guard(()=>M.api('/api/admin/audit?' + params.toString()));
  if(r && seq === A.seq){ A.items = r.items; A.total = r.total; A.filters = r.filters; renderAudit(); }
}
async function exportAudit(e){
  await guard(async ()=>{
    const params = new URLSearchParams({days:A.days, q:A.q});
    const r = await fetch('/api/admin/audit/export.csv?' + params.toString(), {credentials:'same-origin', cache:'no-store'});
    if(r.status === 401) throw new M.AuthError('unauthorized');
    if(!r.ok){
      let msg = 'HTTP ' + r.status;
      try{ msg = (await r.json()).error || msg; }catch(err){}
      throw new Error(msg);
    }
    const blob = await r.blob(), cd = r.headers.get('Content-Disposition') || '';
    const m = /filename="([A-Za-z0-9.-]+)"/.exec(cd), a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = m ? m[1] : 'audit.csv';
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(a.href), 10000);
    if(r.headers.get('X-Audit-Truncated') === 'true')
      M.toast(`仅导出前 ${r.headers.get('X-Audit-Exported')} 条，共 ${r.headers.get('X-Audit-Total')} 条匹配记录`, 'err');
    else M.toast('操作日志已开始下载');
  }, e.currentTarget);
}
function detailText(s){
  if(!s) return '';
  try{ const o = JSON.parse(s); if(o && typeof o === 'object') return Object.keys(o).map(k=>k+'：'+(Array.isArray(o[k]) ? o[k].join(' → ') : o[k])).join('；'); }catch(e){}
  return s;
}
function renderAudit(){
  const list = A.items;
  A.el.querySelector('#auditCount').textContent = `${A.total} 条`;
  A.el.querySelector('#auditSummary').textContent = `当前筛选命中 ${A.total} 条，本页显示 ${list.length} 条；导出包含全部匹配记录。`;
  A.el.querySelector('#auditTable').innerHTML = `<table class="tbl stack"><thead><tr><th>时间</th><th>账号</th><th>IP</th><th>操作</th><th>对象</th><th>详情</th></tr></thead><tbody>${
    list.map(i=>`<tr><td data-l="时间" class="nowrap">${M.fmtDate(i.ts)}</td><td data-l="账号">${esc(i.username)}</td><td data-l="IP" class="mono">${esc(i.ip)}</td>
      <td data-l="操作">${['login_fail','server_create_failed','notify_failed'].indexOf(i.action) >= 0 ? `<span class="badge err">${esc(ACTIONS[i.action]||i.action)}</span>` : esc(ACTIONS[i.action]||i.action)}</td>
      <td data-l="对象" class="mono">${esc(i.target)}</td><td data-l="详情" style="font-size:12px;color:var(--muted)">${esc(detailText(i.detail))}</td></tr>`).join('')
    || '<tr><td colspan="6" class="empty">没有记录</td></tr>'}</tbody></table>`;
}

/* ============================== 个人设置 ============================== */
/* ============================== 二次验证（个人） ============================== */
const POLICY_LABEL = {off:'已关闭', optional:'可选', admins:'管理员必须', all:'所有账号必须'};
async function renderMfa(box){
  const r = await guard(()=>M.api('/api/me/mfa')); if(!r) return;
  M.ME.mfa = r.enabled; M.ME.totp = r.totp; M.ME.passkeys = r.passkeys.length; M.ME.mfaGrace = r.grace_left || 0;
  if(r.policy === 'off'){ box.innerHTML = '<p class="muted" style="margin:0">管理员已关闭二次验证功能。</p>'; return; }
  const pkSupported = M.passkeySupported();
  const only = (r.totp ? 1 : 0) + r.passkeys.length === 1;
  const pkRows = r.passkeys.map(c=>`<div class="list-item" data-pk="${esc(c.id)}"><span><b>${esc(c.name)}</b>
      <small>${c.kind === 'passkey' ? '通行密钥' : '安全密钥'} · ${esc(c.alg)} · 添加于 ${esc(M.fmtDate(c.created_at))} · ${c.last_used ? '最近使用 ' + esc(M.fmtDate(c.last_used)) : '未使用过'}</small></span>
      <span class="btn-group"><button class="btn sm" type="button" data-m="pk-rename">改名</button>
        ${r.required && only ? '' : '<button class="btn sm danger" type="button" data-m="pk-delete">删除</button>'}</span></div>`).join('');
  box.innerHTML = `
    <p style="margin:0 0 12px">${r.enabled ? '<span class="badge ok">已开启</span> 登录时除密码外还需第二步验证。' : '<span class="badge warn">未开启</span> 开启后，即使密码泄露也无法登录。'}
      ${r.required ? `<span class="muted" style="font-size:12px">（管理员要求必须使用，策略：${POLICY_LABEL[r.policy]}）</span>` : ''}</p>
    <div class="grp">验证器 App（Microsoft Authenticator 等）</div>
    <div class="list-item"><span>${r.totp ? '<span class="badge ok">已绑定</span> 6 位动态验证码' : '<span class="badge muted">未绑定</span>'}</span>
      <span class="btn-group">${r.totp ? `<button class="btn sm" type="button" data-m="rebind">换手机 / 重新绑定</button>
        ${r.required && only ? '' : '<button class="btn sm danger" type="button" data-m="disable">移除</button>'}` : '<button class="btn sm primary" type="button" data-m="setup">绑定验证器 App</button>'}</span></div>
    <div class="grp">通行密钥与安全密钥</div>
    <p class="muted" style="font-size:12px;margin:0 0 6px">用本机的 Windows Hello / 指纹 / 面容、手机上的通行密钥，或 YubiKey 等 USB / NFC 安全密钥。可在登录页直接“使用通行密钥登录”（免密码），也可作为输入密码后的第二步。</p>
    <div class="pk-list">${pkRows || '<div class="empty" style="padding:8px 0">尚未添加</div>'}</div>
    ${pkSupported ? '<button class="btn sm" type="button" data-m="pk-add" style="margin-top:6px">＋ 添加通行密钥 / 安全密钥</button>'
      : '<p class="muted" style="font-size:12px">当前浏览器或网址不支持通行密钥（需要 https 域名访问和较新的浏览器）。</p>'}
    ${r.enabled ? `<div class="grp">恢复码</div><div class="list-item"><span>剩余 <b>${r.recovery_left}</b> 个${r.recovery_left < 3 ? '（<span style="color:var(--warn)">建议重新生成</span>）' : ''}</span>
      <button class="btn sm" type="button" data-m="recovery">重新生成</button></div>
      ${r.grace_left ? `<div class="callout ok" style="font-size:12px">你刚完成了二次验证：${Math.ceil(r.grace_left / 60)} 分钟内重新生成恢复码、添加通行密钥或重新绑定验证器只需输入密码。没保存恢复码的话，现在点“重新生成”即可。</div>` : ''}
      <details class="manual" style="margin-top:8px"><summary>验证器丢失，也没有恢复码？</summary>
        <p class="muted" style="font-size:12px;margin:6px 0">还能用通行密钥的话，用它确认身份后即可重新绑定或重新生成恢复码。都不能用时，为了账号安全只能由管理员核实身份后重置二次验证，之后重新登录即可重新绑定。</p>
        ${r.reset_requested ? `<p style="font-size:12px;margin:0"><span class="badge warn">已通知管理员</span> ${esc(M.fmtDate(r.reset_requested))}</p>`
          : '<button class="btn sm" type="button" data-m="reset-request">通知管理员重置</button>'}</details>` : ''}`;
  box.onclick = e=>{ const b = e.target.closest('[data-m]'); if(!b) return;
    const row = b.closest('[data-pk]'); mfaAction(b.dataset.m, box, row && r.passkeys.find(c=>c.id === row.dataset.pk)); };
}
function codesDialog(codes, box){
  /* 1.6.8: only "我已保存" (after ticking the box) closes it - not Esc, the ✕ or a click outside */
  const d = M.dialog({title:'保存恢复码', sticky:true, html:`<p class="muted" style="margin:0 0 10px">手机丢失或换机时，每个恢复码可代替验证码登录<b>一次</b>。请抄下或存到安全的地方，关闭后不再显示。之前的恢复码已全部作废。</p>
    <div class="recovery-grid mono">${M.recoveryHtml(codes)}</div>
    <label class="check" style="margin-top:10px"><input type="checkbox" id="rc_ok"> 我已把恢复码保存到安全的地方</label><div class="form-err" id="rc_err"></div>`,
    buttons:[{label:'复制全部', onClick:(dd, btn)=>M.copyCodes(codes, btn)}, {label:'下载', onClick:(dd, btn)=>M.saveCodes(codes, btn)},
      {label:'我已保存', cls:'primary', onClick:(dd)=>{
        if(!dd.body.querySelector('#rc_ok').checked){ dd.body.querySelector('#rc_err').textContent = '请先复制或下载，并勾选“我已保存”'; return; }
        dd.unlocked = true; dd.close(); }}],
    onClose:()=>renderMfa(box)});
  return d;
}
function enrolDialog(info, box, rebind){
  const d = M.dialog({title: rebind ? '绑定新手机' : '开启二次验证', html:`
    <ol class="setup-steps"><li>手机安装 <b>Microsoft Authenticator</b></li><li>打开 App → 右上角 <b>＋</b> → <b>其他帐户（Google、Facebook 等）</b> → 扫描二维码</li><li>输入 App 中显示的 6 位数字</li></ol>
    <div class="mfa-box"><div class="qr-box">${info.qr_svg}</div>
      <div style="flex:1;min-width:200px"><details class="manual"><summary>无法扫码？手动输入</summary>
        <div class="kv-mini"><span>帐户名</span><b>${esc(info.issuer)} : ${esc(info.account)}</b><span>密钥</span><b class="mono">${esc(info.secret)}</b></div></details>
        <div class="field"><label for="m_code">6 位验证码</label><input class="input code-input" id="m_code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></div>
        <div class="form-err" id="m_err"></div>${rebind ? '<p class="muted" style="font-size:12px">确认后旧手机上的验证码立即失效。</p>' : ''}</div></div>`,
    buttons:[{label:'取消'}, {label:'确认', cls:'primary', onClick: async (dd, btn)=>{
      btn.disabled = true; dd.body.querySelector('#m_err').textContent = '';
      try{ const r = await M.api('/api/me/mfa/enable', {code: dd.body.querySelector('#m_code').value.trim()});
        M.toast(rebind ? '已绑定新手机' : '验证器 App 已绑定');
        if(r.recovery_codes) codesDialog(r.recovery_codes, box); else { dd.close(true); renderMfa(box); } }
      catch(e){ if(!authFail(e)) dd.body.querySelector('#m_err').textContent = e.message; btn.disabled = false; }
    }}]});
  enterSubmits(d);
  d.body.querySelector('#m_code').focus();
}
function enterSubmits(d){
  d.body.addEventListener('keydown', e=>{
    if(e.key !== 'Enter' || e.isComposing || e.target.tagName !== 'INPUT') return;
    const b = d.body.closest('.modal').querySelector('.modal-foot .btn.primary, .modal-foot .btn.danger');
    if(b && !b.disabled){ e.preventDefault(); b.click(); }
  });
}
function mfaAction(act, box, cred){
  if(act === 'pk-rename'){
    const d = M.dialog({title:'修改名称', html:`<div class="field"><label for="pk_nm">名称</label><input class="input" id="pk_nm" maxlength="60" value="${esc(cred.name)}"></div><div class="form-err" id="m_err"></div>`,
      buttons:[{label:'取消'}, {label:'保存', cls:'primary', onClick: async (dd, btn)=>{ btn.disabled = true;
        try{ await M.api(`/api/me/passkeys/${encodeURIComponent(cred.id)}/rename`, {name: dd.body.querySelector('#pk_nm').value.trim()}); dd.close(true); renderMfa(box); }
        catch(e){ if(!authFail(e)) dd.body.querySelector('#m_err').textContent = e.message; btn.disabled = false; } }}]});
    enterSubmits(d); d.body.querySelector('#pk_nm').select(); return;
  }
  const graceOk = M.ME.mfaGrace > 0 && ['setup', 'rebind', 'recovery', 'pk-add', 'reset-request'].includes(act);   // 1.6.8
  const title = {setup:'绑定验证器 App', rebind:'换手机 / 重新绑定', recovery:'重新生成恢复码', disable:'移除验证器 App', 'reset-request':'通知管理员重置二次验证',
                 'pk-add':'添加通行密钥 / 安全密钥', 'pk-delete':'删除 ' + (cred ? cred.name : '')}[act];
  const d = M.dialog({title, html:`
    ${act === 'rebind' && !graceOk ? '<p class="muted" style="margin:0 0 10px">先用当前的验证码、恢复码或通行密钥确认身份，再扫描新的二维码。</p>' : ''}
    ${act === 'reset-request' ? '<p class="muted" style="margin:0 0 10px">输入密码后会通知管理员（操作日志、账号列表和告警通知渠道）。管理员核实是你本人后重置，你再重新登录绑定即可。</p>' : ''}
    ${act === 'disable' || act === 'pk-delete' ? '<div class="callout danger">移除后不能再用它登录。</div>' : ''}
    ${act === 'pk-add' ? `<div class="field"><label for="pk_name">名称（便于区分）</label><input class="input" id="pk_name" maxlength="60" placeholder="如：办公室电脑 Windows Hello / iPhone / YubiKey"></div>` : ''}
    <div class="field"><label for="m_pw">控制台密码</label><input class="input" id="m_pw" type="password" autocomplete="current-password"></div>
    ${M.ME.mfa && !graceOk ? M.stepUpHtml() : ''}
    <div class="form-err" id="m_err"></div>`,
    buttons:[{label:'取消'}, {label: act === 'disable' || act === 'pk-delete' ? '移除' : act === 'reset-request' ? '通知管理员' : '下一步', cls: act === 'disable' || act === 'pk-delete' ? 'danger' : 'primary', onClick: submit}]});
  async function submit(){
    const dd = d, btn = dd.body.closest('.modal').querySelector('.modal-foot .btn:last-child');
    if(btn.disabled) return;
    btn.disabled = true; dd.body.querySelector('#m_err').textContent = '';
    const body = M.stepUpBody(dd.body, {password: dd.body.querySelector('#m_pw').value});
    try{
      if(act === 'pk-add'){
        const name = dd.body.querySelector('#pk_name').value.trim();
        const r = await M.api('/api/me/mfa/passkey-begin', body);
        const credNew = await M.pkCreate(r.options);
        const f = await M.api('/api/me/mfa/passkey-finish', {credential: credNew, name});
        M.toast('已添加'); if(f.recovery_codes) codesDialog(f.recovery_codes, box); else { dd.close(true); renderMfa(box); }
        return;
      }
      if(act === 'pk-delete'){ await M.api(`/api/me/passkeys/${encodeURIComponent(cred.id)}/delete`, body); dd.close(true); M.toast('已删除'); renderMfa(box); return; }
      if(act === 'reset-request'){ const q = await M.api('/api/me/mfa/reset-request', body); dd.close(true);
        M.toast(q.already ? `已经通知过管理员，${q.wait_min} 分钟后可再次通知` : '已通知管理员'); renderMfa(box); return; }
      const r = await M.api('/api/me/mfa/' + act, body);
      if(act === 'setup' || act === 'rebind') enrolDialog(r, box, act === 'rebind');
      else if(act === 'recovery') codesDialog(r.recovery_codes, box);
      else { dd.close(true); M.toast('已移除'); renderMfa(box); }
    }catch(e){
      if(!authFail(e)) dd.body.querySelector('#m_err').textContent = e.status ? e.message : M.pkErr(e);
      btn.disabled = false;
    }
  }
  if(!graceOk) M.wireStepUp(d.body, submit);
  enterSubmits(d);
  d.body.querySelector(act === 'pk-add' ? '#pk_name' : '#m_pw').focus();
}

/* v2.17 第三方账号绑定：绑定前要再次确认身份（有二次验证用验证码 / 通行密钥，否则输入密码） */
const AUTH_SRC = {local:'本地密码', ldap:'域账号（AD / LDAP）', radius:'RADIUS'};
const SSO_NAME = {google:'Google', microsoft:'Microsoft（个人）', m365:'Microsoft 365（工作或学校）', apple:'Apple', wechat:'微信', alipay:'支付宝', saml:'企业单点登录'};
async function renderSsoBind(host){
  let r;
  try{ r = await M.api('/api/me/identities'); }catch(ex){ if(!authFail(ex)) host.innerHTML = `<div class="empty">${esc(ex.message)}</div>`; return; }
  const bound = {}; r.bound.forEach(b=>{ bound[b.provider] = b; });
  const ids = r.available.map(a=>a.id).concat(Object.keys(bound).filter(k=>!r.available.some(a=>a.id === k)));
  if(!ids.length){ host.innerHTML = '<div class="empty">管理员还没有开启第三方账号登录</div>'; return; }
  const label = id => { const a = r.available.find(x=>x.id === id); return a && a.custom ? a.label : (SSO_NAME[id] || id); };
  host.innerHTML = `<table class="tbl stack"><thead><tr><th>登录方式</th><th>绑定的账号</th><th>最近使用</th><th></th></tr></thead><tbody>
    ${ids.map(id=>{ const b = bound[id], on = r.available.some(a=>a.id === id);
      return `<tr><td data-l="登录方式"><b>${esc(label(id))}</b></td>
        <td data-l="绑定的账号">${b ? `<span data-i18n-skip>${esc(b.email || b.name || '已绑定')}</span>` : '<span class="muted">未绑定</span>'}</td>
        <td data-l="最近使用">${b && b.last_used ? esc(M.fmtAgo(M.nowSec() - b.last_used)) : '—'}</td>
        <td class="actions">${b ? `<button class="btn sm" data-unbind="${esc(id)}">解绑</button>` : on ? `<button class="btn sm primary" data-bind="${esc(id)}">绑定</button>` : '<span class="muted">已停用</span>'}</td></tr>`; }).join('')}
    </tbody></table>
    <p class="muted" style="font-size:12px;margin:10px 14px">${M.ME.mfa ? '绑定后可以在登录页点对应按钮登录，登录后仍按平台规则进行二次验证。绑定时会跳转到对方网站确认。' : '绑定后可以在登录页点对应按钮登录，是否还需二次验证由管理员决定。绑定时会跳转到对方网站确认。'}</p>`;
  host.querySelectorAll('[data-unbind]').forEach(b=>b.addEventListener('click', async ()=>{
    if(!await M.confirmDlg('解绑', `解绑后不能再用${label(b.dataset.unbind)}账号登录本平台。确定？`, '解绑', true)) return;
    try{ await M.api('/api/me/sso/unbind', {provider: b.dataset.unbind}); M.toast('已解绑'); renderSsoBind(host); }
    catch(ex){ if(!authFail(ex)) M.toast(ex.message, 'err'); }
  }));
  host.querySelectorAll('[data-bind]').forEach(b=>b.addEventListener('click', ()=>{
    const id = b.dataset.bind;
    const d = M.dialog({title: '绑定' + label(id), html: `<p>确认是你本人操作后，将跳转到${esc(label(id))}登录并授权。</p>
      ${M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="sb_pw">请输入你的登录密码</label><input class="input" id="sb_pw" type="password" autocomplete="current-password"></div>`}
      <div class="form-err" id="sb_err"></div>`,
      buttons: [{label: '取消'}, {label: '继续', cls: 'primary', onClick: (dd, btn)=>go(dd, btn)}]});
    if(M.ME.mfa) M.wireStepUp(d.body, ()=>go(d, d.body.closest('.modal').querySelector('.modal-foot .primary')));
    async function go(dd, btn){
      const body = {mode: 'bind'}, err = dd.body.querySelector('#sb_err'), pw = dd.body.querySelector('#sb_pw');
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; } else M.stepUpBody(dd.body, body);
      if(btn) btn.disabled = true; err.textContent = '';
      try{ await M.ssoStart(id, body); }
      catch(ex){ if(ex instanceof M.AuthError){ dd.close(true); M.handleError(ex); return; } err.textContent = ex.message; if(btn) btn.disabled = false; }
    }
  }));
}
M.views.account = {
  enter(el){
    el.innerHTML = `<div class="section" style="max-width:520px">
      <div class="section-head"><h2>我的账号</h2></div>
      <div class="panel panel-pad" style="margin-bottom:18px"><dl class="kv" style="margin:0">
        <dt>用户名</dt><dd>${esc(M.ME.username)}</dd><dt>角色</dt><dd>${M.ME.role==='admin' ? '管理员' : '只读'}</dd>
        <dt>会话有效期</dt><dd>登录后 12 小时</dd></dl></div>
      <div class="section-head"><h2>界面风格</h2></div>
      <div class="panel panel-pad" id="themePanel" style="margin-bottom:18px">
        <div class="theme-pick">
          ${[['', '跟随平台默认', '当前默认：' + M.THEMES[M.themeDefault()]], ['dark', '深色', '深色背景，适合长时间值守和暗光环境'], ['light', '浅色玻璃', '明亮通透的浅色磨砂玻璃风格']].map(o=>`
          <label class="theme-opt"><input type="radio" name="uiTheme" value="${o[0]}" ${(M.ME.theme || '') === o[0] ? 'checked' : ''}>
            <span class="theme-sw theme-sw-${o[0] || M.themeDefault()}"></span><span><b>${o[1]}</b><small>${o[2]}</small></span></label>`).join('')}
        </div>
        <p class="muted" style="font-size:12px;margin-top:10px">只影响你自己的账号，在任何设备上登录都会保持；侧边栏底部的按钮也可以快速切换。</p></div>
      <div class="section-head"><h2>二次验证与通行密钥</h2></div>
      <div class="panel panel-pad" id="mfaPanel" style="margin-bottom:18px"><div class="empty">加载中…</div></div>
      <div class="section-head"><h2>登录设备</h2></div>
      <div class="panel table-wrap" id="sesPanel" style="margin-bottom:18px"><div class="empty">加载中…</div></div>
      <div class="section-head"><h2>第三方账号</h2></div>
      <div class="panel" id="ssoPanel" style="margin-bottom:18px"><div class="empty">加载中…</div></div>
      <div class="section-head"><h2>AI 助手昵称</h2></div>
      <div class="panel panel-pad" style="margin-bottom:18px">
        <div class="ai-nick-row"><input class="input" id="a_ainame" maxlength="20" placeholder="${esc(M.ME.ai_name_default || 'AI 助手')}" value="${esc(M.ME.ai_name_own)}" data-i18n-skip>
          <button class="btn" type="button" id="a_ainame_save">保存</button></div>
        <p class="muted" style="font-size:12px;margin-top:8px">给你的 AI 助手起个名字，对话里它会用这个名字自称；留空使用平台默认名称。只影响你自己。</p></div>
      ${M.ME.auth_source !== 'local' ? `<div class="section-head"><h2>密码</h2></div>
      <div class="panel panel-pad"><p style="margin:0">${M.ME.auth_source === 'ldap' ? '你的账号使用域账号（AD / LDAP）登录，密码请在电脑上（Ctrl+Alt+Del → 更改密码）或公司的密码自助平台修改。' : '你的账号使用 RADIUS 登录，密码请在 RADIUS 认证系统中修改。'}</p></div>` : ''}
      <div class="section-head" ${M.ME.auth_source !== 'local' ? 'hidden' : ''}><h2>修改密码</h2></div>
      <form class="panel panel-pad" id="pwForm" novalidate ${M.ME.auth_source !== 'local' ? 'hidden' : ''}>
        <div class="field"><label for="a_old">当前密码</label><input class="input" id="a_old" type="password" autocomplete="current-password"></div>
        <div class="field"><label for="a_new">新密码</label><input class="input" id="a_new" type="password" autocomplete="new-password"><span class="hint">${PW_HINT}</span></div>
        <div class="field"><label for="a_new2">确认新密码</label><input class="input" id="a_new2" type="password" autocomplete="new-password"></div>
        <div class="form-err" id="a_err"></div>
        <button class="btn primary" type="submit">修改密码</button>
        <p class="muted" style="font-size:12px;margin-top:10px">修改后，你在其他设备上的登录会失效，当前浏览器保持登录。</p>
      </form></div>`;
    renderMfa(el.querySelector('#mfaPanel'));
    renderSessions(el.querySelector('#sesPanel'));
    renderSsoBind(el.querySelector('#ssoPanel'));
    el.querySelector('#a_ainame_save').addEventListener('click', async e=>{
      const v = el.querySelector('#a_ainame').value.trim(), b = e.currentTarget; b.disabled = true;
      try{ await M.api('/api/me/ai-name', {name: v}); M.ME.ai_name_own = v; M.ME.ai_name = v || M.ME.ai_name_default || '';
        M.toast(v ? `AI 助手现在叫“${v}”` : '已恢复默认名称'); }
      catch(ex){ if(!authFail(ex)) M.toast(ex.message, 'err'); }
      finally{ b.disabled = false; }
    });
    el.querySelectorAll('input[name=uiTheme]').forEach(r=>r.addEventListener('change', async ()=>{ await M.setMyTheme(r.value); M.toast('界面风格已更新'); }));
    el.querySelector('#pwForm').addEventListener('submit', async e=>{
      e.preventDefault();
      const q = sel => el.querySelector(sel), err = q('#a_err'), btn = e.submitter || q('button[type=submit]');
      err.textContent = '';
      if(q('#a_new').value !== q('#a_new2').value){ err.textContent = '两次输入的新密码不一致'; return; }
      btn.disabled = true;
      try{ await M.api('/api/me/password', {old_password:q('#a_old').value, new_password:q('#a_new').value});
        ['#a_old','#a_new','#a_new2'].forEach(s=>q(s).value=''); M.toast('密码已修改'); }
      catch(ex){ if(!authFail(ex)) err.textContent = ex.message; }
      finally{ btn.disabled = false; }
    });
  }
};

/* ============================== 监控 Agent（1.7） ============================== */
const HA = {el:null, data:null, install:{}};
M.views.hostagent = {
  async enter(el){ HA.el = el; await haLoad(); }
};
async function haLoad(){
  const r = await guard(()=>M.api('/api/admin/hostagent'));
  if(!r) return;
  HA.data = r; HA.install = r.install || {}; haRender();
}
function haState(a){
  if(a.revoked) return '<span class="badge err">已吊销</span>';
  return a.online ? '<span class="badge ok">在线</span>' : '<span class="badge err">未上报</span>';
}
function haCmd(label, key, placeholder){
  const text = (HA.install[key] || '').replace(/__TOKEN__/g, placeholder);
  return `<div class="field"><label>${label}</label><div class="keybox"><code class="mono" style="white-space:pre-wrap;word-break:break-all">${esc(text)}</code>
    <button class="btn" type="button" data-copy="${key}">复制</button></div></div>`;
}
function haRender(){
  const r = HA.data;
  const tokRows = (r.tokens || []).map(t=>{
    const st = t.active ? '<span class="badge ok">可用</span>' : t.revoked ? '<span class="badge muted">已吊销</span>'
      : t.expired ? '<span class="badge muted">已过期</span>' : '<span class="badge muted">已用完</span>';
    return `<tr>
      <td data-l="名称">${esc(t.name || '')}</td>
      <td data-l="状态">${st}</td>
      <td data-l="创建">${M.fmtFull(t.created_at)}<span class="sub">${esc(t.created_by || '')}</span></td>
      <td data-l="有效期至">${t.expires ? M.fmtFull(t.expires) : '长期'}</td>
      <td data-l="已用">${t.used} / ${t.uses}</td>
      <td class="actions">${t.active ? `<button class="btn sm danger" type="button" data-tok="${esc(t.id)}">吊销</button>` : ''}</td></tr>`;
  }).join('');
  const agentRows = (r.agents || []).map(a=>`<tr>
    <td data-l="状态">${haState(a)} ${a.mode === 'pull' ? '<span class="badge">拉取</span>' : ''}</td>
    <td data-l="服务器"><b>${esc(a.server_name || a.name || a.server_id)}</b><span class="sub mono">${esc(a.server_id)}</span></td>
    <td data-l="系统">${esc(a.os || '-')}<span class="sub">${esc(a.arch || '')}${a.kernel ? ' · ' + esc(a.kernel) : ''}</span></td>
    <td data-l="版本">${esc(a.agent_version || '-')}</td>
    <td data-l="地址">${esc(a.ip || '-')}</td>
    <td data-l="最近上报">${a.last_seen ? M.fmtFull(a.last_seen) : '从未'}<span class="sub">${a.ago != null ? M.fmtAgo(a.ago) : ''}${a.reports ? ' · 共 ' + a.reports + ' 次' : ''}</span></td>
    <td class="actions"><div class="btn-group" style="justify-content:flex-end">
      <button class="btn sm" type="button" data-open="${esc(a.server_id)}">监控对象</button>
      ${a.server_enabled === 0 ? '<span class="badge muted">已停用</span>' : ''}
      ${a.revoked ? '' : `<button class="btn sm danger" type="button" data-agent="${esc(a.id)}">吊销密钥</button>`}
    </div></td></tr>`).join('');
  HA.el.innerHTML = `
    <div class="section"><div class="section-head"><h2>接入令牌</h2>
      <div class="tools"><button class="btn primary" type="button" id="haNew">＋ 生成接入令牌</button></div></div>
      <div class="panel table-wrap"><table class="tbl stack">
        <thead><tr><th>名称</th><th>状态</th><th>创建</th><th>有效期至</th><th>已用</th><th class="actions">操作</th></tr></thead>
        <tbody>${tokRows || '<tr><td colspan="6" class="empty">还没有接入令牌。生成后把安装命令贴到被监控服务器上执行即可。</td></tr>'}</tbody></table></div>
      <p class="muted" style="font-size:12px;margin-top:8px">令牌只在生成时显示一次，平台只保存哈希。默认 24 小时有效、可安装 1 台；一台服务器一个令牌，用完或过期后重新生成。</p>
    </div>
    <div class="section"><div class="section-head"><h2>安装 Agent</h2></div>
      <div class="panel panel-pad">
        <p class="muted" style="font-size:12.5px">在要监控的服务器上以 root / 管理员执行。下面的命令里 <span class="mono">&lt;令牌&gt;</span> 需要换成刚生成的接入令牌；
          生成令牌时会直接给出填好令牌的完整命令。</p>
        ${haCmd('Linux / FreeBSD / macOS · 主动上报（推荐）', 'linux', '<令牌>')}
        ${haCmd('Linux / FreeBSD / macOS · 平台拉取（Agent 监听 9100）', 'linux_pull', '<令牌>')}
        ${haCmd('Windows Server 2016 及以上 · 管理员 PowerShell', 'windows', '<令牌>')}
        <details class="dev-more"><summary>离线安装（服务器不能访问外网）</summary>
          <pre class="mono db-example">${esc((HA.install.offline || '').replace(/__TOKEN__/g, '<令牌>'))}</pre></details>
        <div class="callout" style="margin-top:10px">Agent 只读采集，不需要给平台开 SSH 账号或数据库只读账号；采集结果用 HTTPS 上报（失败时本地暂存、恢复后补发）。
          拉取模式由平台每 5 分钟来取一次，请只在可信网络 / VPN 内使用，并在防火墙上限制来源地址。</div>
      </div></div>
    <div class="section"><div class="section-head"><h2>已接入的 Agent</h2><span class="badge muted">${(r.agents || []).length}</span></div>
      <div class="panel table-wrap"><table class="tbl stack">
        <thead><tr><th>状态</th><th>服务器</th><th>系统</th><th>版本</th><th>地址</th><th>最近上报</th><th class="actions">操作</th></tr></thead>
        <tbody>${agentRows || '<tr><td colspan="7" class="empty">还没有 Agent 接入。生成接入令牌并安装后，这里会自动出现。</td></tr>'}</tbody></table></div>
      <p class="muted" style="font-size:12px;margin-top:8px">Agent 注册时会自动在“监控对象”里建一条记录，总览、历史、告警、周报、分组权限都与其他服务器一样使用。
        “未上报”超过 2 个采集周期会显示为离线并触发告警。</p>
    </div>`;
  HA.el.querySelector('#haNew').addEventListener('click', haNewToken);
  HA.el.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click', ()=>{
    const text = (HA.install[b.dataset.copy] || '').replace(/__TOKEN__/g, '<令牌>');
    if(text) copyText(text);
  }));
  HA.el.querySelectorAll('[data-tok]').forEach(b=>b.addEventListener('click', async ()=>{
    if(!await M.confirmDlg('吊销接入令牌', '吊销后不能再用于安装新 Agent；已经安装的 Agent 不受影响。', '吊销', true)) return;
    if(await guard(()=>M.api('/api/admin/hostagent/tokens/' + b.dataset.tok + '/revoke', {}))){ M.toast('已吊销'); haLoad(); }
  }));
  HA.el.querySelectorAll('[data-agent]').forEach(b=>b.addEventListener('click', async ()=>{
    if(!await M.confirmDlg('吊销 Agent 密钥', '吊销后这台服务器立即停止上报并显示离线；需要重新生成接入令牌、重新安装 Agent 才能恢复。', '吊销', true)) return;
    if(await guard(()=>M.api('/api/admin/hostagent/agents/' + b.dataset.agent + '/revoke', {}))){ M.toast('已吊销'); haLoad(); }
  }));
  HA.el.querySelectorAll('[data-open]').forEach(b=>b.addEventListener('click', ()=>{
    location.hash = '#/servers?edit=' + encodeURIComponent(b.dataset.open);
  }));
}
function haNewToken(){
  const d = M.dialog({title:'生成接入令牌', html:`
    <div class="field"><label for="ha_name">用途备注</label><input class="input" id="ha_name" maxlength="40" placeholder="如 生产 Web 服务器"></div>
    <div class="row2">
      <div class="field"><label for="ha_hours">有效期（小时）</label><input class="input" id="ha_hours" type="number" min="1" max="2160" value="24"></div>
      <div class="field"><label for="ha_uses">可安装台数</label><input class="input" id="ha_uses" type="number" min="1" max="50" value="1">
        <span class="hint">一台服务器一个令牌，便于单独吊销</span></div>
    </div>
    <div class="form-err" id="ha_err"></div>`,
    buttons:[{label:'取消'}, {label:'生成', cls:'primary', onClick: async (dd, btn)=>{
      const err = dd.body.querySelector('#ha_err'); err.textContent = '';
      btn.disabled = true;
      try{
        const r = await M.api('/api/admin/hostagent/tokens', {name: dd.body.querySelector('#ha_name').value.trim(),
          hours: Number(dd.body.querySelector('#ha_hours').value) || 24, uses: Number(dd.body.querySelector('#ha_uses').value) || 1});
        dd.close(); haShowToken(r.token, r.install); haLoad();
      }catch(e){ if(!authFail(e)) err.textContent = e.message; }
      finally{ btn.disabled = false; }
    }}]});
  return d;
}
function haShowToken(tok, install){
  const fill = s => String(s || '').replace(/__TOKEN__/g, tok);
  const d = M.dialog({title:'接入令牌（只显示这一次）', wide:true, html:`
    <div class="callout warn">关闭后令牌不再显示，请立即复制并妥善保管。令牌：<span class="mono" style="word-break:break-all">${esc(tok)}</span></div>
    <div class="field"><label>Linux / FreeBSD / macOS</label><div class="keybox"><code class="mono" style="white-space:pre-wrap;word-break:break-all">${esc(fill(install.linux))}</code>
      <button class="btn" type="button" data-ha="linux">复制</button></div></div>
    <div class="field"><label>Windows（管理员 PowerShell）</label><div class="keybox"><code class="mono" style="white-space:pre-wrap;word-break:break-all">${esc(fill(install.windows))}</code>
      <button class="btn" type="button" data-ha="windows">复制</button></div></div>
    <p class="hint">安装完成后约 1 分钟，这台服务器会自动出现在“监控对象”和本页列表中；linux 命令已包含自动安装开机服务。</p>`,
    buttons:[{label:'完成', cls:'primary'}]});
  d.body.querySelectorAll('[data-ha]').forEach(b=>b.addEventListener('click', ()=>copyText(fill(install[b.dataset.ha]))));
  return d;
}
/* ============================ 2.24 定制服务：选择系统 → 导出 / 导入预览 ============================ */
const C = {list: [], pkg: null, preview: null, loading: false};
function downloadBlob(name, text, type){
  const blob = new Blob([text], {type: type || 'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); }, 800);
}
function customScreenMini(sc){
  return `<div class="custom-preview"><b>${esc(sc.name)}</b>
    <div class="sub">${esc(sc.title || '')}${sc.subtitle ? ' · ' + esc(sc.subtitle) : ''} · ${sc.widgets.length} 个组件</div>
    <div class="custom-screen" style="grid-template-rows:repeat(20,7px);margin-top:6px">
      ${sc.widgets.map(w=>`<span style="grid-column:${w.x + 1} / span ${w.w};grid-row:${w.y + 1} / span ${w.h}">${esc(w.title || w.type)}</span>`).join('')}
    </div></div>`;
}
function customPreviewHtml(p){
  const scr = (p.screens || []).map(customScreenMini).join('');
  const tw = (p.twins || []).map(t=>`<div class="custom-preview"><b>${esc(t.name)}</b>
    <div class="sub">地面 ${t.w}×${t.h} 格 · ${t.rooms} 个区域 · ${t.racks} 个机柜 · ${t.rack_objects} 台机柜设备 · ${t.floor_objects} 台地面设备</div></div>`).join('');
  const missing = (p.missing || []).length ? `<div class="callout warn">有 ${p.missing.length} 个对象在本系统里不存在，导入后将不会显示：${esc(p.missing.slice(0, 10).join('、'))}</div>` : '';
  return `<div class="callout">定制包版本 ${esc(p.version || '')}，包含 ${(p.servers || []).length} 个对象、${(p.screens || []).length} 块大屏、${(p.twins || []).length} 个数字孪生站点。</div>
    ${missing}${scr}${tw}`;
}
M.views.custom = {
  async enter(el){
    el.innerHTML = `<div class="section-head"><h2>定制服务</h2><span class="badge muted">不想自己排版时，把需求导出给我们生成</span></div>
      <div class="callout">勾选要在监控中心展示的系统，分别选择“上大屏”和“做数字孪生”，导出定制包发给我们；
        收到的定制包在下方导入，先预览确认，再应用到系统。也可以直接让 AI 助手一次性生成。</div>
      <div class="custom-grid" style="margin-top:12px">
        <div class="custom-card"><h3>1. 选择系统</h3>
          <div class="field"><input class="input" id="cusQ" type="search" placeholder="按名称 / ID / 分组筛选" autocomplete="off"></div>
          <div class="btn-group" style="margin:6px 0">
            <button class="btn sm" type="button" id="cusAll">全选</button>
            <button class="btn sm" type="button" id="cusNone">全不选</button>
            <span class="hint" id="cusCount"></span></div>
          <div class="custom-list" id="cusList"><div class="hint">正在加载监控对象…</div></div>
        </div>
        <div class="custom-card"><h3>2. 生成选项</h3>
          <p class="hint" style="margin:0 0 8px">每个系统后面可以分别勾选“大屏”和“孪生”；只生成其中一种也可以。</p>
          <div class="field"><label for="cusTitle">大屏主标题</label>
            <input class="input" id="cusTitle" placeholder="留空使用默认标题" data-tip="显示在大屏顶部，例如“XX 单位运行监控中心”。"></div>
          <div class="row2">
            <div class="field"><label for="cusTheme">主题</label><select class="input" id="cusTheme">
              <option value="auto">跟随品牌与外观</option><option value="cyan">深空青蓝</option><option value="violet">赛博紫青</option>
              <option value="emerald">矩阵绿</option><option value="amber">琥珀暖调</option><option value="glacier">冰川浅蓝</option></select></div>
            <div class="field"><label for="cusRefresh">刷新秒数</label><input class="input" id="cusRefresh" type="number" min="10" max="600" value="30"></div>
          </div>
          <div class="field"><label for="cusContact">联系人 / 联系方式</label>
            <input class="input" id="cusContact" placeholder="方便我们确认现场情况" data-tip="选填，会写进定制包，只有收到文件的人能看到。"></div>
          <div class="field"><label for="cusNotes">补充说明</label>
            <textarea class="input" id="cusNotes" rows="2" placeholder="例如电视分辨率、要突出的系统、机房机柜数量" data-tip="选填，例如现场屏幕分辨率、机柜数量、希望重点展示的系统。"></textarea></div>
          <div class="btn-group" style="margin-top:10px">
            <button class="btn primary" type="button" id="cusExport">导出定制包</button>
            <button class="btn" type="button" id="cusAi">让 AI 生成</button>
            <a class="btn sm" href="/api/admin/custom/skill.zip" download>下载定制 skill</a>
          </div>
          <div id="cusOut"></div>
        </div>
      </div>
      <div class="custom-card" style="margin-top:12px"><h3>3. 导入定制包（先预览，再应用）</h3>
        <div class="field"><label for="cusFile">选择定制包文件（.json）</label>
          <input class="input" id="cusFile" type="file" accept=".json,application/json"></div>
        <div class="btn-group"><button class="btn" type="button" id="cusApply" disabled>确认应用</button>
          <span class="hint" id="cusMsg"></span></div>
        <div id="cusPreview"></div>
      </div>`;
    const q = s => el.querySelector(s);
    const render = ()=>{
      const kw = q('#cusQ').value.trim().toLowerCase();
      const rows = C.list.filter(s=>!kw || (s.name + ' ' + s.id + ' ' + (M.groupPath(s.group_id) || '')).toLowerCase().includes(kw));
      q('#cusList').innerHTML = rows.length ? rows.map(s=>`<div class="cus-row">
        <span class="cus-name"><b>${esc(s.name)}</b> <span class="sub mono">${esc(s.id)}</span>${s.group_id ? ' <span class="sub">' + esc(M.groupPath(s.group_id)) + '</span>' : ''}</span>
        <span class="cus-flags"><label title="出现在监控大屏里"><input type="checkbox" data-sc="${esc(s.id)}" checked> 大屏</label>
        <label title="生成数字孪生站点"><input type="checkbox" data-tw="${esc(s.id)}" checked> 孪生</label></span></div>`).join('')
        : '<div class="hint">没有匹配的对象</div>';
      q('#cusCount').textContent = rows.length + ' 个对象';
    };
    try{
      const r = await M.api('/api/admin/servers');
      C.list = r.servers || [];
    }catch(e){ if(authFail(e)) return; q('#cusList').innerHTML = `<div class="form-err">${esc(e.message)}</div>`; }
    render();
    if(M.applyFieldTips) M.applyFieldTips(el);
    q('#cusQ').addEventListener('input', render);
    q('#cusAll').addEventListener('click', ()=>{ el.querySelectorAll('#cusList input[data-sc],#cusList input[data-tw]').forEach(x=>x.checked = true); });
    q('#cusNone').addEventListener('click', ()=>{ el.querySelectorAll('#cusList input[data-sc],#cusList input[data-tw]').forEach(x=>x.checked = false); });
    q('#cusExport').addEventListener('click', async e=>{
      const screenIds = [...el.querySelectorAll('#cusList input[data-sc]')].filter(x=>x.checked).map(x=>x.dataset.sc);
      const twinIds = [...el.querySelectorAll('#cusList input[data-tw]')].filter(x=>x.checked).map(x=>x.dataset.tw);
      const ids = [...new Set([...screenIds, ...twinIds])];
      const out = q('#cusOut'), btn = e.currentTarget;
      if(!ids.length){ out.innerHTML = '<div class="form-err">请至少在一个系统后面勾选“大屏”或“孪生”</div>'; return; }
      btn.disabled = true; out.innerHTML = '<div class="hint">正在生成定制包…</div>';
      try{
        const r = await M.api('/api/admin/custom/export', {ids, screen_ids: screenIds, twin_ids: twinIds, screen: true, twin: true,
          title: q('#cusTitle').value.trim(), theme: q('#cusTheme').value, refresh: +q('#cusRefresh').value || 30,
          request: {contact: q('#cusContact').value.trim(), notes: q('#cusNotes').value.trim()}});
        downloadBlob(r.filename, JSON.stringify(r.package, null, 2));
        out.innerHTML = `<div class="callout ok">已导出 ${r.package.screens.length} 块大屏（${screenIds.length} 个系统）、
          ${r.package.twins.length} 个数字孪生站点（${twinIds.length} 个系统）。文件可直接导入本系统预览，也可以发给定制方用 skill 进一步优化。</div>`;
      }catch(err){ if(!authFail(err)) out.innerHTML = `<div class="form-err">${esc(err.message)}</div>`; }
      finally{ btn.disabled = false; }
    });
    q('#cusAi').addEventListener('click', ()=>{
      const screenIds = [...el.querySelectorAll('#cusList input[data-sc]')].filter(x=>x.checked).map(x=>x.dataset.sc);
      const twinIds = [...el.querySelectorAll('#cusList input[data-tw]')].filter(x=>x.checked).map(x=>x.dataset.tw);
      const prompt = '请用 apply_customization 生成定制内容。大屏系统：' + (screenIds.join('、') || '无') +
        '；数字孪生系统：' + (twinIds.join('、') || '无') +
        (q('#cusTitle').value.trim() ? '；标题用“' + q('#cusTitle').value.trim() + '”' : '') + '。';
      M.dialog({title:'让 AI 助手一次性生成', html:`<p style="font-size:13px">打开 AI 助手，把下面这句话发给它即可；生成前会弹确认，确认后大屏和数字孪生会直接出现。</p>
        <textarea class="input mono" id="cusPrompt" rows="4">${esc(prompt)}</textarea>
        <div class="btn-group"><button class="btn sm" type="button" id="cusCopy">复制</button></div>`,
        buttons:[{label:'关闭'}, {label:'打开 AI 助手', cls:'primary', onClick:d=>{ d.close(); location.hash = '#/ai'; }}]});
      const cp = document.querySelector('#cusCopy');
      if(cp) cp.addEventListener('click', ()=>copyText(document.querySelector('#cusPrompt').value));
    });
    q('#cusFile').addEventListener('change', async e=>{
      const f = e.target.files && e.target.files[0]; if(!f) return;
      const msg = q('#cusMsg'), box = q('#cusPreview');
      msg.textContent = ''; box.innerHTML = ''; C.pkg = null; q('#cusApply').disabled = true;
      try{
        const text = await f.text();
        C.pkg = JSON.parse(text);
      }catch(err){ msg.textContent = '文件不是合法的 JSON'; return; }
      box.innerHTML = '<div class="hint">正在校验并生成预览…</div>';
      try{
        const p = await M.api('/api/admin/custom/preview', {package: C.pkg});
        C.preview = p;
        box.innerHTML = customPreviewHtml(p);
        q('#cusApply').disabled = false;
        msg.textContent = '预览无误后点“确认应用”';
      }catch(err){ if(!authFail(err)) box.innerHTML = `<div class="form-err">${esc(err.message)}</div>`; }
    });
    q('#cusApply').addEventListener('click', async e=>{
      if(!C.pkg) return;
      const msg = q('#cusMsg'), btn = e.currentTarget;
      btn.disabled = true; msg.textContent = '正在应用…';
      try{
        const r = await M.api('/api/admin/custom/apply', {package: C.pkg});
        msg.innerHTML = `已创建 ${r.screens.length} 块大屏、${r.twins.length} 个数字孪生站点，可到“数字孪生 · 监控大屏”查看。`;
        M.toast('定制内容已应用');
      }catch(err){ if(!authFail(err)) msg.textContent = err.message; }
      finally{ btn.disabled = false; }
    });
  }
};
})();
