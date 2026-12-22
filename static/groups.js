/* 分组与权限（v2.13）：多级分组；按分组指定谁能看（只读）、谁能管（分组管理员）。权限以后端校验为准。 */
(function(){
'use strict';
const M = window.Mon, esc = M.esc;
const G = {el:null, list:[], users:[]};

async function guard(fn, btn){
  try{ if(btn) btn.disabled = true; return await fn(); }
  catch(e){ if(!(e instanceof M.AuthError)) M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
const depthOf = g => g.path.split(' / ').length - 1;
const LEVEL = {view:'只读', manage:'管理'};

M.views.groups = {
  async enter(el){
    G.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>分组与权限</h2><span class="badge muted" id="grpCount"></span>
          <div class="tools"><button class="btn primary" type="button" id="grpAdd">＋ 新建分组</button></div></div>
        <div class="callout">服务器、网络设备、通用设备和网站都可以放进分组；分组可以多级，权限对下级分组同样有效。管理：查看并管理分组内的设备、网站、监控项和维护窗口，建立子分组，给其他账号分配只读权限；只读：只能查看。全局管理员能看能管全部内容；只读账号在“账号管理”里设为“仅被分配的分组”后，只能看到这里分配给他的分组。</div>
        <div class="panel table-wrap" id="grpTable"></div>`;
      el.querySelector('#grpAdd').addEventListener('click', ()=>groupForm(null, null));
      el.querySelector('#grpTable').addEventListener('click', onClick);
    }
    el.querySelector('#grpAdd').hidden = !M.isAdmin() && !G.list.some(g=>g.can_manage);
    await load();
  }
};

async function load(){
  const [r, u] = await Promise.all([guard(()=>M.api('/api/groups')), guard(()=>M.api('/api/admin/users'))]);
  if(!r) return;
  G.list = r.groups; G.users = u ? u.users : [];
  await M.loadGroups();
  G.el.querySelector('#grpCount').textContent = `${G.list.length} 个`;
  G.el.querySelector('#grpAdd').hidden = !M.isAdmin() && !G.list.some(g=>g.can_manage);
  const rows = G.list.map(g=>{
    const mem = (g.members || []).map(m=>`<span class="badge ${m.level === 'manage' ? 'info' : 'muted'}">${esc(m.username)} · ${LEVEL[m.level]}</span>`).join(' ');
    return `<tr data-id="${g.id}">
      <td data-l="分组"><div style="padding-left:${depthOf(g) * 18}px">${depthOf(g) ? '<span class="muted">└ </span>' : ''}<b>${esc(g.name)}</b>
        ${g.note ? `<span class="sub">${esc(g.note)}</span>` : ''}</div></td>
      <td data-l="服务器 / 设备">${g.servers}${g.servers_total !== g.servers ? `<span class="sub">含子分组共 ${g.servers_total}</span>` : ''}</td>
      <td data-l="网站">${g.sites}</td>
      <td data-l="成员">${g.can_manage ? (mem || '<span class="muted">—</span>') : '<span class="muted">—</span>'}</td>
      <td class="actions"><div class="btn-group" style="justify-content:flex-end">
        ${g.can_manage ? '<button class="btn sm primary" type="button" data-act="assign">设备与网站</button><button class="btn sm" type="button" data-act="members">成员</button><button class="btn sm" type="button" data-act="sub">＋ 子分组</button>' : ''}
        ${g.can_edit ? '<button class="btn sm" type="button" data-act="edit">编辑</button><button class="btn sm danger" type="button" data-act="delete">删除</button>' : ''}
      </div></td></tr>`;
  }).join('');
  G.el.querySelector('#grpTable').innerHTML = `<table class="tbl stack"><thead><tr><th>分组</th><th>服务器 / 设备</th><th>网站</th><th>成员</th><th class="actions">操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="5" class="empty">${M.isAdmin() ? '还没有分组。点“新建分组”，例如按地点（总部 / 分支机构）或按系统（生产 / 办公）建立。' : '没有分配给你的分组'}</td></tr>`}</tbody></table>`;
}

async function onClick(e){
  const b = e.target.closest('button[data-act]'); if(!b) return;
  const g = G.list.find(x=>String(x.id) === b.closest('tr').dataset.id); if(!g) return;
  const act = b.dataset.act;
  if(act === 'sub') groupForm(null, g.id);
  else if(act === 'edit') groupForm(g, g.parent_id);
  else if(act === 'members') membersDialog(g);
  else if(act === 'assign') assignDialog(g);
  else if(act === 'delete'){
    if(!await M.confirmDlg('删除分组', `删除分组 ${esc(g.path)}？分组里必须已经没有服务器、网站和子分组。`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/groups/${g.id}/delete`, {}), b)){ M.toast('已删除'); load(); }
  }
}

function below(id){
  const out = new Set([id]); let grew = true;
  while(grew){ grew = false; G.list.forEach(g=>{ if(out.has(g.parent_id) && !out.has(g.id)){ out.add(g.id); grew = true; } }); }
  return out;
}

function groupForm(g, parent){
  const isNew = !g;
  const banned = g ? below(g.id) : new Set();
  const parents = G.list.filter(x=>!banned.has(x.id) && (M.isAdmin() || x.can_manage));
  const d = M.dialog({title: isNew ? '新建分组' : '编辑分组：' + g.path, html:`
    <div class="field"><label for="g_name">名称</label><input class="input" id="g_name" maxlength="40" value="${esc(g ? g.name : '')}"></div>
    <div class="field"><label for="g_parent">上级分组</label><select class="input" id="g_parent">
      ${M.isAdmin() ? `<option value="">（顶级分组）</option>` : ''}
      ${parents.map(x=>`<option value="${x.id}" ${x.id === parent ? 'selected' : ''}>${esc(x.path)}</option>`).join('')}</select>
      <span class="hint">有上级分组权限的人自动拥有这个分组的同样权限</span></div>
    <div class="field"><label for="g_note">备注</label><input class="input" id="g_note" maxlength="200" value="${esc(g ? g.note || '' : '')}"></div>
    <div class="form-err" id="g_err"></div>`});
  const q = s => d.body.querySelector(s);
  d.setButtons([{label:'取消'}, {label: isNew ? '创建' : '保存', cls:'primary', onClick: async (dd, btn)=>{
    q('#g_err').textContent = ''; btn.disabled = true;
    const body = {name: q('#g_name').value.trim(), parent_id: q('#g_parent').value ? +q('#g_parent').value : null, note: q('#g_note').value.trim()};
    try{
      await M.api(isNew ? '/api/admin/groups' : `/api/admin/groups/${g.id}/update`, body);
      M.toast(isNew ? '已创建分组' : '已保存'); dd.close(); load();
    }catch(err){ if(!(err instanceof M.AuthError)) q('#g_err').textContent = err.message; }
    finally{ btn.disabled = false; }
  }}]);
}

const CT = {ssh:'Linux', local:'本机', windows:'Windows', snmp:'网络设备', device:'通用设备'};
async function assignDialog(g){
  const [sr, wr] = await Promise.all([guard(()=>M.api('/api/admin/servers')), guard(()=>M.api('/api/sites'))]);
  if(!sr || !wr) return;
  const servers = sr.servers.filter(s=>M.canManage(s.group_id) || s.group_id === g.id);
  const sites = wr.sites.filter(x=>M.isAdmin() || M.canManage(x.group_id) || x.group_id === g.id);
  const where = gid => gid === g.id ? '' : gid ? '当前：' + M.groupPath(gid) : '当前：未分组';
  const row = (kind, id, name, sub, gid) => `<label class="check assign-row"><input type="checkbox" data-kind="${kind}" value="${esc(String(id))}" ${gid === g.id ? 'checked' : ''}>
      <span><b>${esc(name)}</b> <span class="muted mono">${esc(sub)}</span>${where(gid) ? `<span class="muted" style="margin-left:10px;font-size:12px">${esc(where(gid))}</span>` : ''}</span></label>`;
  const d = M.dialog({title:'设备与网站：' + g.path, wide:true, html:`
    <p class="muted" style="font-size:12.5px;margin-top:0">勾选要放进这个分组的服务器、设备和网站。勾选其他分组里的对象会把它移过来；取消勾选的会移到${g.parent_id ? '上级分组' : '“未分组”'}。</p>
    <div class="list-tools"><input class="input search" id="as_q" type="search" placeholder="搜索名称、ID、网址、当前分组" aria-label="搜索设备与网站">
      <button class="btn sm" type="button" id="as_all">勾选显示的</button><button class="btn sm ghost" type="button" id="as_none">取消勾选显示的</button>
      <span class="muted" id="as_n" style="font-size:12px"></span></div>
    <div class="grp">服务器与设备（${servers.length}）</div>
    <div class="assign-list" id="as_srv">${servers.map(s=>row('server', s.id, s.name, s.id + ' · ' + (CT[s.conn_type] || s.conn_type), s.group_id)).join('') || '<div class="empty">没有可调整的服务器</div>'}</div>
    <div class="grp">网站（${sites.length}）</div>
    <div class="assign-list" id="as_site">${sites.map(x=>row('site', x.id, x.name, x.url, x.group_id)).join('') || '<div class="empty">没有可调整的网站</div>'}</div>
    <div class="form-err" id="as_err"></div>`});
  // 2.52.1：对象多时可搜索后一次勾选 / 取消当前显示的，并显示已勾选数量
  const cnt = ()=>{ d.body.querySelector('#as_n').textContent = `已勾选 ${d.body.querySelectorAll('.assign-row input:checked').length} 项`; };
  d.body.querySelector('#as_q').addEventListener('input', e=>{
    const v = e.target.value.trim().toLowerCase();
    d.body.querySelectorAll('.assign-row').forEach(r=>{ r.hidden = !!v && !r.textContent.toLowerCase().includes(v); });
  });
  d.body.querySelector('#as_all').addEventListener('click', ()=>{ d.body.querySelectorAll('.assign-row:not([hidden]) input').forEach(i=>{ i.checked = true; }); cnt(); });
  d.body.querySelector('#as_none').addEventListener('click', ()=>{ d.body.querySelectorAll('.assign-row:not([hidden]) input').forEach(i=>{ i.checked = false; }); cnt(); });
  d.body.addEventListener('change', e=>{ if(e.target.matches('.assign-row input')) cnt(); });
  cnt();
  d.setButtons([{label:'取消'}, {label:'保存', cls:'primary', onClick: async (dd, btn)=>{
    const pick = kind => [...d.body.querySelectorAll(`input[data-kind=${kind}]:checked`)].map(i=>i.value);
    btn.disabled = true; d.body.querySelector('#as_err').textContent = '';
    try{
      const r = await M.api(`/api/admin/groups/${g.id}/assign`, {servers: pick('server'), sites: pick('site').map(Number)});
      M.toast(r.moved ? `已调整 ${r.moved} 项` : '没有变化'); dd.close(); load();
    }catch(err){ if(!(err instanceof M.AuthError)) d.body.querySelector('#as_err').textContent = err.message; }
    finally{ btn.disabled = false; }
  }}]);
}

function membersDialog(g){
  const render = ()=>{
    const have = new Set((g.members || []).map(m=>m.username));
    const cands = G.users.filter(u=>u.role !== 'admin' && !have.has(u.username) && u.username !== M.ME.username);
    return `<p class="muted" style="font-size:12.5px;margin-top:0">成员的权限同样适用于 ${esc(g.path)} 下的所有子分组。</p>
      ${(g.members || []).length ? `<table class="tbl"><thead><tr><th>账号</th><th>权限</th><th class="actions"></th></tr></thead><tbody>
        ${g.members.map(m=>{ const fixed = !M.isAdmin() && (m.level === 'manage' || m.username === M.ME.username);
          return `<tr data-u="${esc(m.username)}"><td><b>${esc(m.username)}</b>${m.enabled === 0 ? ' <span class="badge err">已停用</span>' : ''}</td>
          <td>${fixed ? LEVEL[m.level] : `<select class="input" data-level style="max-width:140px">
            <option value="view" ${m.level === 'view' ? 'selected' : ''}>只读</option>${M.isAdmin() ? `<option value="manage" ${m.level === 'manage' ? 'selected' : ''}>管理</option>` : ''}</select>`}</td>
          <td class="actions">${fixed ? '' : '<button class="btn sm danger" type="button" data-remove>移除</button>'}</td></tr>`; }).join('')}</tbody></table>`
        : '<div class="empty">还没有成员</div>'}
      <div class="grp">添加成员</div>
      ${cands.length ? `<div class="row3">
        <div class="field"><label for="m_user">账号</label><select class="input" id="m_user">${cands.map(u=>`<option>${esc(u.username)}</option>`).join('')}</select></div>
        <div class="field"><label for="m_level">权限</label><select class="input" id="m_level"><option value="view">只读</option>${M.isAdmin() ? '<option value="manage">管理（分组管理员）</option>' : ''}</select></div>
        <div class="field"><label>&nbsp;</label><button class="btn primary" type="button" id="m_add">添加</button></div></div>
        ${M.isAdmin() ? '<label class="check"><input type="checkbox" id="m_restrict" checked> 同时把该账号的可查看范围改为“仅被分配的分组”</label>' : ''}`
        : `<p class="muted" style="font-size:12.5px">没有可添加的账号${M.isAdmin() ? '（先在“账号管理”中新增只读账号）' : ''}。</p>`}
      <div class="form-err" id="m_err"></div>`;
  };
  const d = M.dialog({title:'成员：' + g.path, html: render()});
  const refresh = async ()=>{
    const r = await guard(()=>M.api('/api/groups')); if(!r) return;
    G.list = r.groups; const ng = G.list.find(x=>x.id === g.id); if(ng) g = ng;
    d.body.innerHTML = render(); load();
  };
  const post = async (body, btn)=>{
    d.body.querySelector('#m_err').textContent = '';
    try{ if(btn) btn.disabled = true; await M.api(`/api/admin/groups/${g.id}/members`, body); M.toast('已保存'); await refresh(); }
    catch(err){ if(!(err instanceof M.AuthError)) d.body.querySelector('#m_err').textContent = err.message; if(btn) btn.disabled = false; }
  };
  d.body.addEventListener('click', e=>{
    if(e.target.id === 'm_add'){
      const r = d.body.querySelector('#m_restrict');
      post({username: d.body.querySelector('#m_user').value, level: d.body.querySelector('#m_level').value, restrict: !!(r && r.checked)}, e.target);
    }
    const rm = e.target.closest('[data-remove]');
    if(rm) post({username: rm.closest('tr').dataset.u, remove: true}, rm);
  });
  d.body.addEventListener('change', e=>{
    if(e.target.matches('[data-level]')) post({username: e.target.closest('tr').dataset.u, level: e.target.value});
  });
}
})();
