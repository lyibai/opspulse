/* 监控模板（v2.12）：通用设备的取值模板 —— SNMP / HTTP / Modbus TCP / 命令；可试采集；可交给 AI 助手生成 */
(function(){
'use strict';
const M = window.Mon, esc = M.esc;
const T = {list:[], el:null, servers:[]};
const PROTOS = [['snmp','SNMP'], ['http','HTTP / HTTPS'], ['modbus','Modbus TCP'], ['command','命令（在探针上执行）']];
const TYPES = [['gauge','数值'], ['counter','计数器（换算为每秒速率）'], ['text','文本'], ['status','状态码']];
const HTTP_PARSE = [['json','JSON 字段'], ['regex','正则提取'], ['status','HTTP 状态码'], ['time','响应时间（ms）'], ['text','整段文本']];
const CMD_PARSE = [['number','输出中的第一个数字'], ['regex','正则提取'], ['json','JSON 字段'], ['text','整段文本'], ['lines','非空行数']];
const FC = [['3','03 保持寄存器'], ['4','04 输入寄存器'], ['1','01 线圈'], ['2','02 离散输入']];
const DT = [['u16','无符号 16 位'], ['i16','有符号 16 位'], ['u32','无符号 32 位'], ['i32','有符号 32 位'], ['f32','32 位浮点'], ['bool','开关量']];
const PROTO_LABEL = Object.assign({sql:'数据库 SQL', redis:'Redis', memcached:'Memcached', meta:'数据库内置指标'}, Object.fromEntries(PROTOS));   // 2.52.1：数据库模板的采集方式也显示中文名

async function guard(fn, btn){
  try{ if(btn) btn.disabled = true; return await fn(); }
  catch(e){ if(!(e instanceof M.AuthError)) M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
const opts = (list, cur) => list.map(([v, l])=>`<option value="${v}" ${String(cur) === v ? 'selected' : ''}>${l}</option>`).join('');

M.views.templates = {
  async enter(el){
    T.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>监控模板</h2><span class="badge muted" id="tplCount"></span>
          <div class="tools"><button class="btn" type="button" id="tplAi">✦ 让 AI 生成模板</button>
            <button class="btn" type="button" id="tplImp">导入</button><input type="file" id="tplImpFile" accept=".json,application/json" hidden>
            <button class="btn primary" type="button" id="tplAdd">＋ 新建模板</button></div></div>
        <div class="callout">模板定义“通用设备”要采集哪些值、超过多少告警。每个监控项可以用 SNMP（OID，单值或表格）、HTTP / HTTPS（JSON 字段或正则，适用于 Redfish 带外管理和各类设备的 REST 接口）、Modbus TCP（电表、配电、空调控制器）或命令（在探针上执行只读命令，如 ipmitool、snmpget -v3、upsc）取值。内置模板可直接使用或修改；也可以让 AI 助手先读取设备、再起草模板，确认后生效。</div>
        <div class="list-tools" id="tplTools">
          <input class="input sm" id="tplQ" type="search" placeholder="搜索名称、ID、说明、设备" aria-label="搜索模板">
          <select class="input sm" id="tplF" aria-label="筛选"><option value="">全部</option><option value="used">使用中</option><option value="unused">未使用</option><option value="builtin">内置</option><option value="custom">自定义</option></select>
          <select class="input sm" id="tplP" aria-label="采集方式"><option value="">全部采集方式</option></select>
          <span class="muted" id="tplShown" style="font-size:12px"></span></div>
        <div class="panel table-wrap" id="tplTable"></div>`;
      el.querySelector('#tplAdd').addEventListener('click', ()=>editor(null));
      el.querySelector('#tplQ').addEventListener('input', render);
      el.querySelector('#tplF').addEventListener('change', render);
      el.querySelector('#tplP').addEventListener('change', render);
      el.querySelector('#tplImp').addEventListener('click', ()=>el.querySelector('#tplImpFile').click());
      el.querySelector('#tplImpFile').addEventListener('change', importTpl);
      el.querySelector('#tplAi').addEventListener('click', ()=>{
        location.hash = '#/ai?q=' + encodeURIComponent(window.I18N && I18N.lang === 'en'
          ? 'Help me build a monitoring template for device <device id or address>: inspect it first, then propose the template.'
          : '帮我为设备 <设备 ID 或地址> 生成监控模板：先读取设备确认可用的取值，再提出模板。');
      });
      el.querySelector('#tplTable').addEventListener('click', onClick);
    }
    await load();
  }
};

async function load(){
  const [r, s] = await Promise.all([guard(()=>M.api('/api/admin/templates')), guard(()=>M.api('/api/admin/servers'))]);
  if(!r) return;
  T.list = r.templates; T.servers = s ? s.servers : [];
  T.el.querySelector('#tplCount').textContent = `${T.list.length} 个`;
  const ps = [...new Set(T.list.flatMap(t=>t.items.map(i=>i.proto || 'snmp')))], sel = T.el.querySelector('#tplP'), pv = sel.value;
  sel.innerHTML = '<option value="">全部采集方式</option>' + ps.map(p=>`<option value="${esc(p)}">${esc(PROTO_LABEL[p] || p)}</option>`).join('');
  sel.value = ps.includes(pv) ? pv : '';
  render();
}
/* 2.52.1：模板多了以后搜索 / 筛选；单个模板导出为 JSON，可在另一套平台导入 */
function render(){
  const name = id => { const x = T.servers.find(v=>v.id === id); return x ? x.name : id; };
  const q = (T.el.querySelector('#tplQ').value || '').trim().toLowerCase(), f = T.el.querySelector('#tplF').value, pf = T.el.querySelector('#tplP').value;
  const shown = T.list.filter(t=>(!f || (f === 'used' ? t.users.length : f === 'unused' ? !t.users.length : f === 'builtin' ? t.builtin : !t.builtin))
    && (!pf || t.items.some(i=>(i.proto || 'snmp') === pf))
    && (!q || [t.name, t.id, t.descr, ...t.users.map(name), ...t.items.map(i=>i.name || '')].join(' ').toLowerCase().includes(q)));
  T.el.querySelector('#tplTools').hidden = T.list.length < 2;
  T.el.querySelector('#tplShown').textContent = shown.length !== T.list.length ? `显示 ${shown.length} / ${T.list.length}` : '';
  const rows = shown.map(t=>{
    const protos = [...new Set(t.items.map(i=>i.proto || 'snmp'))].map(p=>PROTO_LABEL[p] || p);
    return `<tr data-id="${esc(t.id)}">
      <td data-l="模板"><b>${esc(t.name)}</b>${t.builtin ? ' <span class="badge muted">内置</span>' : ''}<span class="sub mono">${esc(t.id)}</span>
        ${t.descr ? `<span class="sub">${esc(t.descr)}</span>` : ''}</td>
      <td data-l="监控项">${t.items.length} 项<span class="sub">${esc(protos.join(' · '))}</span></td>
      <td data-l="使用中的设备">${t.users.length ? t.users.map(u=>`<span class="badge" data-i18n-skip>${esc(name(u))}</span>`).join(' ') : '<span class="muted">—</span>'}</td>
      <td class="actions"><div class="btn-group" style="justify-content:flex-end">
        <button class="btn sm" type="button" data-act="edit">编辑</button>
        <button class="btn sm" type="button" data-act="copy">复制</button>
        <button class="btn sm" type="button" data-act="export">导出</button>
        <button class="btn sm danger" type="button" data-act="delete" ${t.users.length ? 'disabled title="模板正被设备使用"' : ''}>删除</button></div></td></tr>`;
  }).join('');
  T.el.querySelector('#tplTable').innerHTML = `<table class="tbl stack"><thead><tr><th>模板</th><th>监控项</th><th>使用中的设备</th><th class="actions">操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="4" class="empty">${T.list.length ? '没有符合条件的模板' : '还没有模板'}</td></tr>`}</tbody></table>`;
}

async function onClick(e){
  const b = e.target.closest('button[data-act]'); if(!b) return;
  const t = T.list.find(x=>x.id === b.closest('tr').dataset.id); if(!t) return;
  if(b.dataset.act === 'edit') editor(t);
  else if(b.dataset.act === 'copy') editor(Object.assign(JSON.parse(JSON.stringify(t)), {id: (t.id + '-copy').slice(0, 32), name: (t.name + ' 副本').slice(0, 40), _copy: true}));
  else if(b.dataset.act === 'export'){
    const body = {id: t.id, name: t.name, descr: t.descr || '', items: t.items};
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(body, null, 2)], {type:'application/json'}));
    a.download = 'template-' + t.id + '.json'; document.body.appendChild(a); a.click();
    setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  else if(b.dataset.act === 'delete'){
    if(!await M.confirmDlg('删除模板', `删除模板 <b>${esc(t.name)}</b>？`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/templates/${t.id}/delete`, {}), b)){ M.toast('已删除'); load(); }
  }
}

async function importTpl(e){
  const f = e.target.files && e.target.files[0]; e.target.value = '';
  if(!f) return;
  if(f.size > 512 * 1024) return M.toast('文件太大（上限 512 KB）', 'err');
  let body;
  try{ body = JSON.parse(await f.text()); }catch(err){ return M.toast('不是有效的 JSON 文件', 'err'); }
  if(!body || typeof body !== 'object' || !Array.isArray(body.items) || !body.id || !body.name) return M.toast('文件里缺少模板的 id、name 或 items', 'err');
  const data = {id: String(body.id), name: String(body.name), descr: String(body.descr || ''), items: body.items};
  const old = T.list.find(x=>x.id === data.id);
  if(old){
    if(old.builtin) return M.toast(`模板 ID ${data.id} 与内置模板相同，请先改文件里的 id 再导入`, 'err');
    if(!await M.confirmDlg('覆盖模板', `已有模板 <b>${esc(old.name)}</b>（${esc(old.id)}）${old.users.length ? `，正被 ${old.users.length} 台设备使用` : ''}。用文件内容覆盖它？`, '覆盖', true)) return;
  }
  if(await guard(()=>M.api(old ? `/api/admin/templates/${data.id}/update` : '/api/admin/templates', data))){ M.toast(`已导入模板 ${data.name}`); load(); }
}

function itemCard(it, i){
  it = it || {proto:'snmp', type:'gauge', cmp:'>'};
  const p = it.proto || 'snmp', t = it.type || 'gauge';
  const map = Object.entries(it.map || {}).map(([k, v])=>`${k}=${v}`).join(', ');
  return `<div class="tpl-item" data-i="${i}">
    <div class="tpl-item-head"><b>#${i + 1}</b>
      <button type="button" class="btn sm ghost" data-del-item aria-label="删除监控项">删除</button></div>
    <div class="row4">
      <div class="field"><label>名称</label><input class="input" data-f="name" maxlength="40" value="${esc(it.name || '')}"></div>
      <div class="field"><label>标识</label><input class="input mono" data-f="key" maxlength="24" value="${esc(it.key || '')}"></div>
      <div class="field"><label>协议</label><select class="input" data-f="proto">${opts(PROTOS, p)}</select></div>
      <div class="field"><label>类型</label><select class="input" data-f="type">${opts(TYPES, t)}</select></div>
    </div>
    <div class="row4 p-snmp" ${p === 'snmp' ? '' : 'hidden'}>
      <div class="field"><label>OID</label><input class="input mono" data-f="oid" value="${esc(it.oid || '')}"></div>
      <div class="field"><label class="check" style="margin-top:22px"><input type="checkbox" data-f="table" ${it.table ? 'checked' : ''}> 表格（遍历每一行）</label></div>
      <div class="field"><label>行名称列 OID</label><input class="input mono" data-f="label_oid" value="${esc(it.label_oid || '')}"></div>
      <div class="field"><label>百分比分母 OID</label><input class="input mono" data-f="pct_of" value="${esc(it.pct_of || '')}"></div>
    </div>
    <div class="row4 p-http" ${p === 'http' ? '' : 'hidden'}>
      <div class="field"><label>路径或网址</label><input class="input mono" data-f="path" value="${esc(it.path || '')}"></div>
      <div class="field"><label>解析</label><select class="input" data-f="parse_http">${opts(HTTP_PARSE, it.parse || 'json')}</select></div>
      <div class="field"><label>JSON 路径 / 正则</label><input class="input mono" data-f="expr_http" value="${esc(p === 'http' ? it.expr || '' : '')}"></div>
      <div class="field"><label class="check" style="margin-top:22px"><input type="checkbox" data-f="verify" ${it.verify === false ? '' : 'checked'}> 校验 HTTPS 证书</label></div>
    </div>
    <div class="row4 p-modbus" ${p === 'modbus' ? '' : 'hidden'}>
      <div class="field"><label>功能码</label><select class="input" data-f="fc">${opts(FC, it.fc || 3)}</select></div>
      <div class="field"><label>寄存器地址（从 0 起）</label><input class="input" type="number" min="0" max="65535" data-f="addr" value="${it.addr ?? ''}"></div>
      <div class="field"><label>数据类型</label><select class="input" data-f="dtype">${opts(DT, it.dtype || 'u16')}</select></div>
      <div class="field"><label>32 位字序</label><select class="input" data-f="order">${opts([['big','高字在前'], ['little','低字在前']], it.order || 'big')}</select></div>
    </div>
    <div class="p-command" ${p === 'command' ? '' : 'hidden'}>
      <div class="field"><label>命令（一行，只读；{host} 为设备地址）</label><input class="input mono" data-f="cmd" maxlength="500" value="${esc(it.cmd || '')}"
></div>
      <div class="row3">
        <div class="field"><label>解析</label><select class="input" data-f="parse_cmd">${opts(CMD_PARSE, it.parse || 'number')}</select></div>
        <div class="field"><label>JSON 路径 / 正则</label><input class="input mono" data-f="expr_cmd" value="${esc(p === 'command' ? it.expr || '' : '')}"></div>
        <div class="field"><label>超时（秒）</label><input class="input" type="number" min="1" max="60" data-f="timeout" value="${it.timeout || 30}"></div>
      </div>
      <div class="callout warn">命令会按采集周期在探针（未选探针时为监控服务器）上执行，请只用只读命令；所需工具要先装在探针上。</div>
    </div>
    <div class="row4 t-num" ${t === 'gauge' || t === 'counter' ? '' : 'hidden'}>
      <div class="field"><label>单位</label><input class="input" data-f="unit" maxlength="12" value="${esc(it.unit || '')}"></div>
      <div class="field"><label>倍数</label><input class="input" type="number" step="any" data-f="scale" value="${it.scale ?? 1}"></div>
      <div class="field"><label>告警方向</label><select class="input" data-f="cmp">${opts([['>','高于阈值告警'], ['<','低于阈值告警']], it.cmp || '>')}</select></div>
      <div class="field"><label>警告 / 严重</label><div style="display:flex;gap:6px">
        <input class="input" type="number" step="any" data-f="warn" value="${it.warn ?? ''}">
        <input class="input" type="number" step="any" data-f="crit" value="${it.crit ?? ''}"></div></div>
    </div>
    <div class="row3 t-status" ${t === 'status' ? '' : 'hidden'}>
      <div class="field"><label>状态说明</label><input class="input mono" data-f="map" value="${esc(map)}"></div>
      <div class="field"><label>正常值</label><input class="input mono" data-f="ok" value="${esc((it.ok || []).join(', '))}"></div>
      <div class="field"><label>异常时</label><select class="input" data-f="level">${opts([['warn','警告'], ['crit','严重']], it.level || 'warn')}</select></div>
    </div>
  </div>`;
}

function readItem(card){
  const f = n => card.querySelector(`[data-f="${n}"]`);
  const v = n => f(n).value.trim();
  const p = v('proto'), t = v('type');
  const it = {name: v('name'), key: v('key'), proto: p, type: t};
  if(p === 'snmp') Object.assign(it, {oid: v('oid'), table: f('table').checked, label_oid: v('label_oid'), pct_of: v('pct_of')});
  if(p === 'http') Object.assign(it, {path: v('path'), parse: v('parse_http'), expr: v('expr_http'), verify: f('verify').checked});
  if(p === 'modbus') Object.assign(it, {fc: +v('fc'), addr: v('addr') === '' ? null : +v('addr'), dtype: v('dtype'), order: v('order')});
  if(p === 'command') Object.assign(it, {cmd: v('cmd'), parse: v('parse_cmd'), expr: v('expr_cmd'), timeout: +v('timeout') || 30});
  if(t === 'gauge' || t === 'counter') Object.assign(it, {unit: v('unit'), scale: v('scale') === '' ? 1 : +v('scale'), cmp: v('cmp'),
    warn: v('warn') === '' ? null : +v('warn'), crit: v('crit') === '' ? null : +v('crit')});
  if(t === 'status') Object.assign(it, {map: v('map'), ok: v('ok'), level: v('level')});
  return it;
}

function fmtVal(x){
  if(x.error) return `<span class="badge err">取值失败</span> <span class="sub" data-i18n-skip>${esc(x.error)}</span>`;
  const one = r => r.value === null || r.value === undefined ? '<span class="muted">—</span>'
    : `<span class="${r.lv === 'crit' ? 'txt-err' : r.lv === 'warn' ? 'txt-warn' : ''}">${esc(r.text || r.value)}${x.unit && !r.text ? ' ' + esc(x.unit) : ''}</span>`;
  if(x.rows) return x.rows.length ? x.rows.map(r=>`<div><span class="muted" data-i18n-skip>${esc(r.label)}</span>：${one(r)}</div>`).join('') : '<span class="muted">无数据</span>';
  return one(x);
}

function editor(t){
  const isNew = !t || t._copy;
  t = t || {id:'', name:'', descr:'', items:[{proto:'snmp', type:'gauge', cmp:'>'}]};
  const devs = T.servers.filter(s=>s.conn_type === 'device');
  const d = M.dialog({title: isNew ? '新建监控模板' : '编辑监控模板：' + t.name, wide:true, html:`
    <div class="row2">
      <div class="field"><label for="t_name">模板名称</label><input class="input" id="t_name" maxlength="40" value="${esc(t.name)}"></div>
      <div class="field"><label for="t_id">模板 ID</label><input class="input mono" id="t_id" maxlength="32" value="${esc(t.id)}" ${isNew ? '' : 'readonly'}></div>
    </div>
    <div class="field"><label for="t_descr">说明</label><input class="input" id="t_descr" maxlength="300" value="${esc(t.descr || '')}"></div>
    <div id="t_items">${t.items.map(itemCard).join('')}</div>
    <button type="button" class="btn" id="t_addItem">＋ 添加监控项</button>
    <div class="tpl-test">
      <label for="t_dev">试采集（不保存）</label>
      <select class="input" id="t_dev">${devs.length ? devs.map(s=>`<option value="${esc(s.id)}" data-i18n-skip>${esc(s.name)}（${esc(s.id)}）</option>`).join('') : '<option value="">还没有通用设备</option>'}</select>
      <button type="button" class="btn" id="t_test" ${devs.length ? '' : 'disabled'}>试采集</button>
    </div>
    <div id="t_result"></div>
    <div class="form-err" id="t_err"></div>`});
  const body = d.body, q = s => body.querySelector(s);
  const renum = ()=>body.querySelectorAll('.tpl-item').forEach((c, i)=>{ c.dataset.i = i; c.querySelector('.tpl-item-head b').textContent = '#' + (i + 1); });
  body.addEventListener('change', e=>{
    const c = e.target.closest('.tpl-item'); if(!c) return;
    if(e.target.dataset.f === 'proto'){ ['snmp','http','modbus','command'].forEach(p=>{ c.querySelector('.p-' + p).hidden = e.target.value !== p; }); }
    if(e.target.dataset.f === 'type'){ const v = e.target.value; c.querySelector('.t-num').hidden = !(v === 'gauge' || v === 'counter'); c.querySelector('.t-status').hidden = v !== 'status'; }
  });
  body.addEventListener('click', e=>{
    if(e.target.closest('[data-del-item]')){
      if(body.querySelectorAll('.tpl-item').length > 1){ e.target.closest('.tpl-item').remove(); renum(); }
    }
  });
  q('#t_addItem').addEventListener('click', ()=>{
    const n = body.querySelectorAll('.tpl-item').length;
    if(n >= 40) return;
    q('#t_items').insertAdjacentHTML('beforeend', itemCard(null, n));
  });
  const collect = ()=>({id: q('#t_id').value.trim(), name: q('#t_name').value.trim(), descr: q('#t_descr').value.trim(),
    items: [...body.querySelectorAll('.tpl-item')].map(readItem)});
  q('#t_test').addEventListener('click', async e=>{
    q('#t_err').textContent = ''; q('#t_result').innerHTML = '<p class="muted">采集中…</p>';
    const v = collect();
    try{
      const r = await M.api(`/api/admin/templates/${encodeURIComponent(v.id || 'preview')}/test`, {server_id: q('#t_dev').value, template: v});
      q('#t_result').innerHTML = r.ok ? `<table class="tbl"><thead><tr><th>监控项</th><th>协议</th><th>当前值</th></tr></thead><tbody>
        ${r.items.map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(PROTO_LABEL[x.proto] || 'SNMP')}</td><td>${fmtVal(x)}</td></tr>`).join('')}</tbody></table>
        ${r.snmp_error ? `<div class="callout warn" data-i18n-skip>${esc(r.snmp_error)}</div>` : ''}`
        : `<div class="callout danger" data-i18n-skip>${esc(r.error)}</div>`;
    }catch(err){ q('#t_result').innerHTML = ''; if(!(err instanceof M.AuthError)) q('#t_err').textContent = err.message; }
  });
  d.setButtons([{label:'取消'}, {label:'保存', cls:'primary', onClick: async (dd, b)=>{
    q('#t_err').textContent = '';
    const v = collect();
    b.disabled = true;
    try{
      await M.api(isNew ? '/api/admin/templates' : `/api/admin/templates/${t.id}/update`, v);
      M.toast('已保存'); dd.close(); load();
    }catch(err){ if(!(err instanceof M.AuthError)) q('#t_err').textContent = err.message; }
    finally{ b.disabled = false; }
  }}]);
}

/* ---------- 总览卡片与详情（通用设备） ---------- */
M.deviceSummary = function(d){
  const items = (d.items || []).filter(x=>!x.rows).slice(0, 4);
  const chips = [];
  if(d.ping) chips.push(d.ping.ok ? `Ping ${d.ping.rtt_ms ?? '-'} ms` : 'Ping ✕');
  (d.tcp || []).forEach(t=>chips.push(`TCP ${t.port} ${t.ok ? '✓' : '✕'}`));
  ['http','dns','ntp'].forEach(k=>{ if(d[k]) chips.push(`${k.toUpperCase()} ${d[k].ok ? '✓' : '✕'}`); });
  return {chips, items};
};
M.deviceItemsHtml = function(d){
  const rows = (d.items || []).map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(PROTO_LABEL[x.proto || 'snmp'] || 'SNMP')}</td><td>${fmtVal(x)}</td></tr>`).join('');
  const checks = [];
  if(d.ping) checks.push(['Ping', d.ping.ok ? `丢包 ${d.ping.loss}% · ${d.ping.rtt_ms ?? '-'} ms` : (d.ping.error || '不通'), d.ping.ok]);
  (d.tcp || []).forEach(t=>checks.push(['TCP ' + t.port, t.ok ? t.ms + ' ms' : t.error || '不通', t.ok]));
  if(d.http) checks.push(['HTTP', d.http.ok ? `HTTP ${d.http.status} · ${d.http.ms} ms` : d.http.error, d.http.ok]);
  if(d.dns) checks.push(['DNS', d.dns.ok ? d.dns.ms + ' ms' : d.dns.error, d.dns.ok]);
  if(d.ntp) checks.push(['NTP', d.ntp.ok ? `偏差 ${d.ntp.offset_ms} ms · stratum ${d.ntp.stratum}` : d.ntp.error, d.ntp.ok]);
  if('snmp_ok' in d) checks.push(['SNMP', d.snmp_ok ? (d.rtt_ms ?? '-') + ' ms' : d.snmp_error, d.snmp_ok]);
  return `${checks.length ? `<table class="tbl"><thead><tr><th>检测</th><th>结果</th></tr></thead><tbody>${checks.map(c=>`<tr><td>${esc(c[0])}</td>
      <td><span class="badge ${c[2] ? 'ok' : 'err'}">${c[2] ? '正常' : '失败'}</span> <span class="sub" data-i18n-skip>${esc(c[1] == null ? '' : String(c[1]))}</span></td></tr>`).join('')}</tbody></table>` : ''}
    ${d.template ? `<h4 style="margin:14px 0 6px">模板：<span>${esc(d.template_name || d.template)}</span></h4>
      <table class="tbl"><thead><tr><th>监控项</th><th>协议</th><th>当前值</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="empty">无数据</td></tr>'}</tbody></table>`
      : '<p class="muted" style="margin-top:12px">未设置监控模板：只做可用性检测。可在“监控对象”编辑设备选择模板，或让 AI 助手生成。</p>'}`;
};
})();
