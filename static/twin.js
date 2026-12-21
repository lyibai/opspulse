'use strict';
/* =====================================================================
 * 数字孪生 #/twin（1.6.0）
 *   全局：每个站点一张卡片（对象数、机柜数、各状态数量）
 *   站点：2.5D 等距平面——房间、机柜（正面按 U 位显示设备灯条）、地面设备（UPS、空调、PDU、温湿度、摄像、门禁、PLC、逆变器、电表、打印机、AP），
 *         按监控状态着色并带光晕；悬停看指标，点击在右侧看详情 / 机柜 U 位图 / 趋势
 *   编辑（管理员）：拖动机柜和设备、增删房间 / 机柜 / 设备、把监控对象放进 U 位、按分组自动生成、站点尺寸
 *   与“监控大屏”同在一个菜单下（页面顶部两个页签）
 *   GET /api/twins · /api/twins/<id> · /api/twins/<id>/data；POST /api/admin/twins[/<id>[/delete]] · /generate
 *   1.6.2 展示布局：站点可选“数据中心机房 / 产线与能源 / 分支机房 / 多云资源拓扑”四种设计好的全屏布局（/twin-view/<id>，
 *         嵌在本页里显示）；设备可关联监控对象，状态和指标实时显示；布局数据可在“布局数据”里直接编辑（JSON）
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const ST_LABEL = {ok:'正常', warn:'警告', crit:'严重', offline:'离线', maint:'维护中', pending:'等待数据', none:'未关联'};
const ST_ORDER = ['crit','offline','warn','maint','pending','ok','none'];
const RACK_KINDS = {server:2, switch:1, firewall:1, router:1, wlc:1, storage:2, bmc:1};
const LAYOUT_LABEL = {custom:'自定义（编辑器）', datacenter:'数据中心机房', production:'产线与能源', branch_room:'分支机房', multicloud:'多云资源拓扑'};
const isLayout = s => !!(s && s.cfg && s.cfg.layout && s.cfg.layout !== 'custom');
const T = {el:null, list:null, site:null, mode:'3d', r3:null, data:null, view:{s:1, tx:0, ty:0}, sel:null, edit:false, draft:null, dirty:false, timer:0, req:0, drag:null};

async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return null; } M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
const worst = l => window.TwinCore.worst(l);
const cfg = () => T.edit ? T.draft : T.site.cfg;
const objOf = id => (T.data && T.data.objects && T.data.objects[id]) || null;
const stOf = id => { if(!id) return 'none'; const o = objOf(id); return o ? (o.maint ? 'maint' : o.st) : 'none'; };
const nameOf = id => { const o = objOf(id); if(o) return o.name; const c = (T.site.catalog || []).find(x => x.id === id); return c ? c.name : id; };
const rackSt = k => worst((k.items || []).map(i => stOf(i.obj)));

/* ---------------------------------------------------------------- 页面框架 */
function tabsHtml(cur){
  return `<div class="tw-tabs seg" role="tablist" aria-label="数字孪生与监控大屏">
    <a href="#/twin" role="tab" class="${cur === 'twin' ? 'active' : ''}" aria-selected="${cur === 'twin'}">数字孪生</a>
    <a href="#/screens" role="tab" class="${cur === 'screens' ? 'active' : ''}" aria-selected="${cur === 'screens'}">监控大屏</a></div>`;
}
M.twinTabs = tabsHtml;

M.views.twin = {
  async enter(el, params){
    T.el = el;
    try{ T.mode = localStorage.getItem('twin_mode') || '3d'; }catch(x){}
    clearInterval(T.timer);
    if(T.edit && T.dirty && params.get('site') !== (T.site && T.site.id)){ T.edit = false; T.dirty = false; }
    const sid = params.get('site');
    if(sid){ await openSite(sid); } else { T.site = null; await overview(); }
    T.timer = setInterval(()=>{ if(document.hidden || !document.body.contains(T.el) || T.el.hidden) return; if(T.site && !isLayout(T.site)) refresh(); }, 15000);
  },
};

/* ---------------------------------------------------------------- 全局 */
async function overview(){
  T.el.innerHTML = tabsHtml('twin') + '<div class="empty">加载中…</div>';
  const r = await guard(()=>M.api('/api/twins')); if(!r) return;
  T.list = r;
  const card = s => { const c = s.counts, tot = Object.values(c).reduce((a, b) => a + b, 0) || 1, w = worst(Object.keys(c).filter(k => c[k]));
    const lay = s.layout && s.layout !== 'custom', href = '#/twin?site=' + esc(s.id);
    return `<div class="panel tw-card st-${w}"><a class="tw-card-main" href="${href}">
      <div class="tw-card-h"><b>${esc(s.name)}</b>${s.layout && s.layout !== 'custom' ? `<span class="badge info" style="margin-left:6px">${esc(LAYOUT_LABEL[s.layout] || s.layout)}</span>` : ''}<span class="tw-dot st-${w}"></span></div>
      <div class="tw-card-m"><span><b class="num">${s.objects}</b> 个对象</span><span><b class="num">${s.racks}</b> 个机柜</span>
        ${c.crit + c.offline ? `<span class="tw-bad"><b class="num">${c.crit + c.offline}</b> 严重 / 离线</span>` : ''}${c.warn ? `<span class="tw-warn"><b class="num">${c.warn}</b> 警告</span>` : ''}</div>
      <div class="tw-bar">${['ok','warn','crit','offline','maint','pending'].map(k => c[k] ? `<i class="st-${k}" style="width:${(c[k] / tot * 100).toFixed(1)}%"></i>` : '').join('')}</div>
      <div class="dim tw-rooms">${esc(s.rooms.join(' · ') || '—')}</div></a>
      <div class="sc-act tw-act"><a class="btn sm primary" href="${href}">打开</a>
        ${lay ? `<a class="btn sm" href="/twin-view/${esc(s.id)}" target="_blank" rel="noopener" title="在新窗口全屏展示，适合挂在电视墙上">大屏模式</a>` : ''}
        ${r.can_edit ? `${lay ? '' : `<a class="btn sm" href="${href}&edit=1" title="拖动摆放房间、机柜和设备">拖拽编辑</a>`}
        <button class="btn sm" type="button" data-tw-copy="${esc(s.id)}">复制</button>
        <a class="btn sm" href="#/screens?share=twin-${esc(s.id)}" title="生成不用登录就能打开的链接，可设访问密码和有效期">分享</a>
        <a class="btn sm" href="#/ai?q=${encodeURIComponent('请帮我修改数字孪生站点「' + s.name + '」（ID：' + s.id + '）。先用 get_twin 读取当前布局，按下面的要求修改后用 save_twin 提交完整的 cfg' + (lay ? '（保留 layout）' : '') + '：\n')}" title="让 AI 助手按你的描述修改（提交前需要你确认）">AI 设计</a>
        <button class="btn sm danger" type="button" data-tw-del="${esc(s.id)}">删除</button>` : ''}</div></div>`; };
  T.el.innerHTML = tabsHtml('twin') + `<div class="section"><div class="section-head"><h2>数字孪生</h2>
      <span class="muted" style="font-size:12px">按站点还原机房、机柜和现场设备，实时显示每台设备的状态</span>
      <div class="tools">${r.can_edit ? `<button class="btn" type="button" id="twGen">按分组自动生成</button>
        <a class="btn" href="#/ai?q=${encodeURIComponent('请帮我设计一个新的数字孪生站点。先用 get_twins 读取设备类型、布局规则和监控对象，然后用 save_twin（不传 id）提交完整布局。站点要求：\n')}" title="用文字描述机房 / 厂区，让 AI 助手画出来（提交前需要你确认）">AI 设计</a>
        <button class="btn primary" type="button" id="twNew">＋ 新建站点</button>` : ''}</div></div>
    ${r.sites.length ? `<div class="tw-grid">${r.sites.map(card).join('')}</div>`
      : `<div class="empty">${r.can_edit ? '还没有站点。点“按分组自动生成”，按现有分组一键生成每个站点的机房和机柜布局，之后可以拖动调整。' : '还没有可查看的站点'}</div>`}</div>`;
  const g = T.el.querySelector('#twGen'); if(g) g.addEventListener('click', ()=>generate(g));
  const n = T.el.querySelector('#twNew'); if(n) n.addEventListener('click', newSite);
  const grid = T.el.querySelector('.tw-grid');
  if(grid) grid.addEventListener('click', async e=>{
    const b = e.target.closest('button'); if(!b) return;
    const s = r.sites.find(x => x.id === (b.dataset.twCopy || b.dataset.twDel)); if(!s) return;
    if(b.dataset.twCopy){
      const c = await guard(()=>M.api('/api/admin/twins/' + encodeURIComponent(s.id) + '/copy', {name:(s.name + ' 副本').slice(0, 40)}), b);
      if(c){ M.toast('已复制'); overview(); }
    }else deleteSite(s, ()=>overview());
  });
}
/* 2.51.1：删除站点需要验证码 / 通行密钥（没有开启二次验证的账号输入登录密码） */
function deleteSite(s, done){
  M.verifyAction('删除站点', `删除站点“${esc(s.name)}”后不能恢复，只删除数字孪生布局，不影响监控对象；分享链接中的这个站点也会失效。请完成身份验证后删除。`, '删除',
    async body=>{ await M.api('/api/admin/twins/' + encodeURIComponent(s.id) + '/delete', body); M.toast('已删除'); done(); });
}
async function generate(btn){
  const has = T.list && T.list.sites.length;
  const ok = await M.confirmDlg(has ? '按分组生成站点：已有对应站点的分组保持不变，只补上缺少的站点。要覆盖已有布局，请在站点里点“按分组重新生成”。' : '按现有分组为每个分组生成一个站点（机房、机柜、现场设备），之后可以拖动调整。', '生成');
  if(!ok) return;
  const r = await guard(()=>M.api('/api/admin/twins/generate', {}), btn);
  if(r){ M.toast(r.ids.length ? `已生成 ${r.ids.length} 个站点` : '没有需要新生成的站点'); overview(); }
}
function newSite(){
  const d = M.dialog({title:'新建站点', html:`<div class="field"><label for="tn_name">站点名称</label><input class="input" id="tn_name" maxlength="40"></div>
    <div class="field"><label for="tn_layout">展示方式</label><select class="input" id="tn_layout">${Object.keys(LAYOUT_LABEL).map(k => `<option value="${k}">${esc(LAYOUT_LABEL[k])}</option>`).join('')}</select>
      <span class="dim">四种设计好的全屏布局按模板创建，再在“布局数据”里改成自己的设备并关联监控对象；“自定义”用编辑器自由摆放</span></div>
    <div class="row2" id="tn_size"><div class="field"><label for="tn_w">宽（格）</label><input class="input" id="tn_w" type="number" min="8" max="120" value="24"></div>
      <div class="field"><label for="tn_h">深（格）</label><input class="input" id="tn_h" type="number" min="6" max="90" value="16"></div></div>
    <div class="dim" style="font-size:12px" id="tn_hint">一格约 0.6 米，一个机柜占一格。创建后在编辑模式里添加房间、机柜和设备。</div><div class="form-err" id="tn_err"></div>`,
    buttons:[{label:'取消'}, {label:'创建', cls:'primary', onClick: async (dd, b)=>{
      const q = s => dd.body.querySelector(s);
      const layout = q('#tn_layout').value;
      try{ b.disabled = true;
        const body = layout === 'custom' ? {name:q('#tn_name').value.trim(), cfg:{w:+q('#tn_w').value, h:+q('#tn_h').value, rooms:[], racks:[], items:[]}}
          : {name:q('#tn_name').value.trim(), cfg:{w:24, h:16, rooms:[], racks:[], items:[], layout}};
        const r = await M.api('/api/admin/twins', body);
        dd.close(true); location.hash = '#/twin?site=' + r.id + (layout === 'custom' ? '&edit=1' : ''); }
      catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } q('#tn_err').textContent = e.message; b.disabled = false; } }}]});
  d.body.querySelector('#tn_layout').addEventListener('change', e=>{ const c = e.target.value === 'custom';
    d.body.querySelector('#tn_size').hidden = !c; d.body.querySelector('#tn_hint').hidden = !c; });
  d.body.querySelector('#tn_name').focus();
}

/* ---------------------------------------------------------------- 1.6.2 展示布局站点 */
function layoutFrame(){
  const s = T.site, lay = s.cfg.layout;
  T.el.innerHTML = tabsHtml('twin') + `<div class="tw-wrap tw-xwrap" id="twWrap">
    <div class="tw-bar-top"><a class="btn sm ghost" href="#/twin" title="全部站点">← 站点</a>
      <select class="input sm" id="twSite" aria-label="切换站点">${(s.tabs || []).map(t => `<option value="${esc(t.id)}" ${t.id === s.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('')}</select>
      <span class="badge info">${esc(LAYOUT_LABEL[lay] || lay)}</span><span class="tw-sp"></span>
      <a class="btn sm" href="/twin-view/${esc(s.id)}" target="_blank" rel="noopener" title="在新窗口全屏展示，适合挂在电视墙上">大屏模式</a>
      ${s.can_edit ? `<a class="btn sm" href="#/screens?share=twin-${esc(s.id)}" title="生成不用登录就能打开的链接，可设访问密码和有效期">分享</a>
        <button class="btn sm" type="button" data-x="link" title="把布局里的设备和监控对象对应起来，状态和指标实时显示">关联监控对象</button>
        <button class="btn sm" type="button" data-x="spec" title="站点名称、尺寸、设备、告警、视角等（JSON）">布局数据</button>
        <a class="btn sm" href="#/ai?q=${encodeURIComponent('请帮我修改数字孪生站点「' + s.name + '」（ID：' + s.id + '，展示布局 ' + lay + '）。先用 get_twin 读取当前布局数据（cfg.spec），按下面的要求修改后用 save_twin 提交完整的 cfg（保留 layout）：\n')}" title="让 AI 助手按你的描述修改（提交前需要你确认）">AI 修改</a>
        <button class="btn sm danger" type="button" data-x="del">删除站点</button>` : ''}
      <button class="btn sm" type="button" data-x="full" title="全屏">全屏</button></div>
    <iframe class="tw-xframe" id="twX" src="/twin-view/${esc(s.id)}?embed=1" title="${esc(s.name)}" allow="fullscreen"></iframe></div>`;
  T.el.querySelector('#twSite').addEventListener('change', e=>{ location.hash = '#/twin?site=' + e.target.value; });
  T.el.querySelector('.tw-bar-top').addEventListener('click', async e=>{
    const b = e.target.closest('[data-x]'); if(!b) return;
    if(b.dataset.x === 'full'){ const f = T.el.querySelector('#twX'); if(f.requestFullscreen) f.requestFullscreen().catch(()=>{}); }
    else if(b.dataset.x === 'spec') specDialog();
    else if(b.dataset.x === 'link') linkDialog();
    else if(b.dataset.x === 'del') deleteSite(s, ()=>{ location.hash = '#/twin'; });
  });
}
async function saveLayout(spec, name){
  const c = T.site.cfg;
  const r = await M.api('/api/admin/twins/' + encodeURIComponent(T.site.id), {name: name || T.site.name,
    cfg:{w:c.w || 24, h:c.h || 16, rooms:[], racks:[], items:[], group:c.group || null, layout:c.layout, spec}});
  T.site = null;
  return r;
}
function specDialog(){
  const spec = T.site.cfg.spec || {};
  const d = M.dialog({title:'布局数据 · ' + T.site.name, wide:true, html:`<p class="dim" style="font-size:12px;margin-top:0">站点名称和副标题（name_zh / name_en / subtitle_*）、所在城市时区（location.tz）、尺寸（dims）、
      指标（kpi）、左侧导航（nav）、设备（devices：key、kind、id、role_zh / role_en、model、status、metrics，机柜设备另有 rack、u、h；obj 为关联的监控对象 ID）、
      告警（alarms）和视角（views）。保存后立即生效；每晚重置的演示环境会恢复演示数据。</p>
    <textarea class="input mono" id="sp_json" rows="22" spellcheck="false" data-i18n-skip style="font-size:12px">${esc(JSON.stringify(spec, null, 1))}</textarea><div class="form-err" id="sp_err"></div>`,
    buttons:[{label:'取消'}, {label:'恢复模板', onClick:(dd)=>{ dd.body.querySelector('#sp_json').value = ''; dd.body.querySelector('#sp_err').textContent = '保存后将按模板重新生成（站点名称保留）'; }},
      {label:'保存', cls:'primary', onClick: async (dd, b)=>{
        const raw = dd.body.querySelector('#sp_json').value.trim();
        let val = {};
        if(raw){ try{ val = JSON.parse(raw); }catch(x){ dd.body.querySelector('#sp_err').textContent = 'JSON 格式不对：' + x.message; return; } }
        b.disabled = true;
        try{ await saveLayout(val); dd.close(true); M.toast('已保存'); openSite(new URLSearchParams(location.hash.split('?')[1] || '').get('site')); }
        catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } dd.body.querySelector('#sp_err').textContent = e.message; b.disabled = false; }
      }}]});
}
function linkDialog(){
  const spec = JSON.parse(JSON.stringify(T.site.cfg.spec || {}));
  const devs = (spec.devices || []).filter(x => x && x.kind !== 'rack_row');
  const cat = T.site.catalog || [];
  const opts = cur => `<option value="">（不关联，显示模拟数据）</option>` + cat.map(o => `<option value="${esc(o.id)}" ${o.id === cur ? 'selected' : ''}>${esc(o.name)}</option>`).join('');
  const d = M.dialog({title:'关联监控对象 · ' + T.site.name, wide:true, html:`<p class="dim" style="font-size:12px;margin-top:0">关联后，这台设备的状态、CPU、内存和告警取自监控数据（约 15 秒刷新）；不关联的设备显示布局里的数值。</p>
    <div class="tbl-wrap" style="max-height:52vh;overflow:auto"><table class="tbl"><thead><tr><th>设备</th><th>类型</th><th>用途</th><th>监控对象</th></tr></thead><tbody>
    ${devs.map((x, i) => `<tr><td class="mono" data-i18n-skip>${esc(x.id || x.key)}</td><td>${esc(x.kind || '')}</td><td data-i18n-skip>${esc(x.role_zh || x.role_en || '')}</td>
      <td><select class="input sm" data-i="${i}">${opts(x.obj || '')}</select></td></tr>`).join('') || '<tr><td colspan="4" class="empty">布局里没有设备</td></tr>'}
    </tbody></table></div><div class="form-err" id="ln_err"></div>`,
    buttons:[{label:'取消'}, {label:'保存', cls:'primary', onClick: async (dd, b)=>{
      dd.body.querySelectorAll('select[data-i]').forEach(sel => { const x = devs[+sel.dataset.i]; if(sel.value) x.obj = sel.value; else delete x.obj; });
      b.disabled = true;
      try{ await saveLayout(spec); dd.close(true); M.toast('已保存'); openSite(new URLSearchParams(location.hash.split('?')[1] || '').get('site')); }
      catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } dd.body.querySelector('#ln_err').textContent = e.message; b.disabled = false; }
    }}]});
}

/* ---------------------------------------------------------------- 站点 */
let load3dP = null;
function load3d(){                                        // three.js 只在打开 3D 视图时才下载（约 200 KB 压缩后）
  if(window.Twin3D) return Promise.resolve(true);
  if(load3dP) return load3dP;
  const one = src => new Promise((ok, no) => { const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = no; document.head.appendChild(s); });
  load3dP = one('/static/three-bundle.js').then(() => one('/static/twin3d.js')).then(() => true).catch(() => { load3dP = null; return false; });
  return load3dP;
}
async function openSite(sid){
  if(T.site && T.site.id === sid && isLayout(T.site) && T.el.querySelector('#twX')) return;
  if(T.mode !== '2d' && !(T.list && (T.list.sites || []).some(x => x.id === sid && x.layout && x.layout !== 'custom'))) await load3d();
  if(!T.site || T.site.id !== sid || !T.el.querySelector('#twStage')){
    T.el.innerHTML = tabsHtml('twin') + '<div class="empty">加载中…</div>';
    const r = await guard(()=>M.api('/api/twins/' + encodeURIComponent(sid))); if(!r) return;
    T.site = Object.assign({}, r.site, {catalog: r.catalog || [], tabs: r.tabs, can_edit: r.can_edit, kinds: r.kinds, room_kinds: r.room_kinds, groups: r.groups || []});
    if(T.r3){ T.r3.dispose(); T.r3 = null; T.r3site = null; }
    T.data = null; T.sel = null; T.edit = false; T.dirty = false;
    if(isLayout(T.site)){ layoutFrame(); return; }
    frame();
    fit();
    if(/[?&]edit=1/.test(location.hash) && T.site.can_edit) startEdit();
  }
  await refresh();
}
async function refresh(){
  const id = ++T.req, sid = T.site.id;
  const d = await M.api('/api/twins/' + encodeURIComponent(sid) + '/data').catch(e=>{ if(e instanceof M.AuthError) M.handleError(e); return null; });
  if(!d || id !== T.req || !T.site || T.site.id !== sid) return;
  T.data = d; draw(); panel(); counts();
}
function frame(){
  const s = T.site;
  T.el.innerHTML = tabsHtml('twin') + `<div class="tw-wrap" id="twWrap">
    <div class="tw-bar-top"><a class="btn sm ghost" href="#/twin" title="全部站点">← 站点</a>
      <select class="input sm" id="twSite" aria-label="切换站点">${(s.tabs || []).map(t => `<option value="${esc(t.id)}" ${t.id === s.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('')}</select>
      <span class="tw-counts" id="twCounts"></span><span class="tw-sp"></span>
      <span class="tw-edit-tools" id="twEditTools" hidden>
        <button class="btn sm" type="button" data-a="add-rack">＋ 机柜</button><button class="btn sm" type="button" data-a="add-room">＋ 房间</button>
        <button class="btn sm" type="button" data-a="add-item">＋ 设备</button><button class="btn sm" type="button" data-a="site">站点设置</button>
        <button class="btn sm" type="button" data-a="regen">按分组重新生成</button><button class="btn sm danger" type="button" data-a="del-site">删除站点</button>
        <button class="btn sm" type="button" data-a="cancel">取消</button><button class="btn sm primary" type="button" data-a="save">保存</button></span>
      <span id="twViewTools"><span class="seg tw-mode" id="twMode"><button type="button" data-a="m3d" class="${T.mode !== '2d' ? 'active' : ''}">3D</button><button type="button" data-a="m2d" class="${T.mode === '2d' ? 'active' : ''}">2.5D</button></span>
        <button class="btn sm" type="button" data-a="fit" title="适应窗口">适应窗口</button>
        <a class="btn sm" href="/screen/twin-${esc(s.id)}" target="_blank" rel="noopener" title="全屏展示，适合挂在电视墙上">大屏模式</a>
        ${s.can_edit ? `<a class="btn sm" href="#/screens?share=twin-${esc(s.id)}" title="生成不用登录就能打开的链接，可设访问密码和有效期">分享</a>` : ''}
        ${s.can_edit ? `<a class="btn sm" href="#/ai?q=${encodeURIComponent('请帮我重画数字孪生站点「' + s.name + '」（ID：' + s.id + '）。先用 get_twins 读取设备类型、布局规则和监控对象，再用 get_twin 读取当前布局，然后按下面的要求用 save_twin 提交完整布局：\n')}" title="让 AI 助手按你的描述重画这个站点（提交前需要你确认）">AI 重画</a>` : ''}
        <button class="btn sm" type="button" data-a="full" title="全屏（F）">全屏</button>
        ${s.can_edit ? '<button class="btn sm primary" type="button" data-a="edit">编辑布局</button>' : ''}</span></div>
    <div class="tw-body"><div class="tw-stage" id="twStage" tabindex="0" aria-label="站点平面图：滚轮缩放，拖动平移"><div class="tw3" id="tw3"></div><svg id="twSvg" xmlns="http://www.w3.org/2000/svg"></svg>
      <div class="tw-legend">${['ok','warn','crit','offline','maint'].map(k => `<span><i class="tw-dot st-${k}"></i>${ST_LABEL[k]}</span>`).join('')}</div>
      <div class="tw-tip" id="twTip" hidden></div></div>
      <aside class="tw-side panel" id="twSide"></aside></div></div>`;
  const st = T.el.querySelector('#twStage');
  T.el.querySelector('#twSite').addEventListener('change', e=>{ location.hash = '#/twin?site=' + e.target.value; });
  T.el.querySelector('.tw-bar-top').addEventListener('click', onTool);
  st.addEventListener('wheel', onWheel, {passive:false});
  st.addEventListener('pointerdown', onDown);
  st.addEventListener('pointermove', onMove);
  st.addEventListener('pointerup', onUp);
  st.addEventListener('pointercancel', ()=>{ T.drag = null; });
  st.addEventListener('pointerleave', ()=>{ T.el.querySelector('#twTip').hidden = true; });
  st.addEventListener('keydown', onKey);
  T.el.querySelector('#twSide').addEventListener('click', onSide);
  T.el.querySelector('#twSide').addEventListener('change', onSideChange);
  if('ResizeObserver' in window){ let w0 = 0; new ResizeObserver(en=>{ const w = Math.round(en[0].contentRect.width); if(Math.abs(w - w0) > 4){ w0 = w; draw(); } }).observe(st); }
}
function counts(){
  const el = T.el.querySelector('#twCounts'); if(!el || !T.data) return;
  const c = T.data.counts || {};
  el.innerHTML = ['crit','offline','warn','maint','ok'].filter(k => c[k]).map(k => `<span class="tw-chip st-${k}"><i class="tw-dot st-${k}"></i>${ST_LABEL[k]} <b class="num">${c[k]}</b></span>`).join('');
}

/* ---------------------------------------------------------------- 绘制：3D（three.js，查看）/ 2.5D（SVG，编辑或不支持 WebGL 时） */
const C = window.TwinCore;
function use3d(){ return !T.edit && T.mode !== '2d' && window.Twin3D && Twin3D.supported(); }
function draw(){
  const stage = T.el && T.el.querySelector('#twStage'); if(!stage || !T.site) return;
  const svg = stage.querySelector('#twSvg');
  if(use3d()){
    svg.style.display = 'none';
    const light = ['light','glacier'].includes(document.documentElement.dataset.theme);
    if(!T.r3 || T.r3light !== light){
      if(T.r3) T.r3.dispose();
      T.r3light = light;
      T.r3 = Twin3D.create(stage.querySelector('#tw3'), {light, roomKinds: T.site.room_kinds, nameOf,
        onPick: h => { T.sel = h ? {t:h.t, id:h.id, obj:h.obj} : null; T.r3.setSel(T.sel); panel(); },
        onHover: (h, e) => tip3(h, e)});
      T.r3.setSite(cfg()); T.r3site = T.site; stage.__r3 = T.r3;
    } else if(T.r3site !== T.site){ T.r3.setSite(cfg()); T.r3site = T.site; }
    if(T.data) T.r3.setData(T.data);
    T.r3.setSel(T.sel);
    return;
  }
  if(T.r3){ T.r3.dispose(); T.r3 = null; T.r3site = null; }
  svg.style.display = '';
  C.render(svg, {cfg: cfg(), data: T.data, view: T.view, sel: T.sel, roomKinds: T.site.room_kinds, nameOf,
    W: stage.clientWidth || 900, H: stage.clientHeight || 560});
}
function fit(){
  const stage = T.el && T.el.querySelector('#twStage'); if(!stage || !T.site) return;
  if(use3d() && T.r3){ T.r3.fit(); return; }
  T.view = C.fit(cfg(), stage.clientWidth || 900, stage.clientHeight || 560, 60); draw();
}
function tip3(h, e){
  const el = T.el.querySelector('#twTip'); if(!el) return;
  if(!h){ el.hidden = true; return; }
  tipHtml(h, el);
  const st = T.el.querySelector('#twStage'), r = st.getBoundingClientRect(), sx = e.clientX - r.left, sy = e.clientY - r.top;
  el.style.left = Math.min(sx + 14, st.clientWidth - el.offsetWidth - 6) + 'px'; el.style.top = Math.max(6, sy - el.offsetHeight - 10) + 'px';
}

/* ---------------------------------------------------------------- 交互 */
const toGrid = (sx, sy) => C.toGrid(T.view, sx, sy);
function stagePt(e){ const r = T.el.querySelector('#twStage').getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; }
function onWheel(e){
  if(use3d()) return;
  e.preventDefault();
  const [sx, sy] = stagePt(e), k = Math.exp(-e.deltaY * 0.0015), s = Math.max(0.2, Math.min(4, T.view.s * k));
  T.view.tx = sx - (sx - T.view.tx) * s / T.view.s; T.view.ty = sy - (sy - T.view.ty) * s / T.view.s; T.view.s = s; draw();
}
function hit(e){ const t = e.target.closest('[data-t]'); return t ? {t:t.dataset.t === 'slot' ? 'rack' : t.dataset.t, id:t.dataset.id, obj:t.dataset.obj} : null; }
function find(h){ const c = cfg(); if(!h) return null; return h.t === 'rack' ? (c.racks || []).find(k => k.id === h.id) : h.t === 'item' ? (c.items || []).find(i => i.id === h.id) : h.t === 'room' ? (c.rooms || []).find(r => r.id === h.id) : null; }
function onDown(e){
  if(use3d()) return;
  if(e.button !== 0 && e.pointerType === 'mouse') return;
  const [sx, sy] = stagePt(e), h = hit(e);
  T.el.querySelector('#twStage').focus({preventScroll:true});
  const o = T.edit && h && h.t !== 'floor' ? find(h) : null;
  if(o){ const g = toGrid(sx, sy); T.drag = {mode:'move', h, o, gx:g[0], gy:g[1], ox:o.x, oy:o.y, moved:false}; }
  else T.drag = {mode:'pan', sx, sy, tx:T.view.tx, ty:T.view.ty, moved:false, h};
  try{ e.currentTarget.setPointerCapture(e.pointerId); }catch(_){}
}
function onMove(e){
  if(use3d()) return;
  const [sx, sy] = stagePt(e), d = T.drag;
  if(d && d.mode === 'pan'){ if(Math.abs(sx - d.sx) + Math.abs(sy - d.sy) > 3) d.moved = true; T.view.tx = d.tx + sx - d.sx; T.view.ty = d.ty + sy - d.sy; draw(); return; }
  if(d && d.mode === 'move'){
    const g = toGrid(sx, sy), c = cfg(), o = d.o, rw = o.w || 1, rh = o.h && d.h.t === 'room' ? o.h : 1;
    const nx = Math.max(0, Math.min(c.w - rw, Math.round(d.ox + g[0] - d.gx))), ny = Math.max(0, Math.min(c.h - rh, Math.round(d.oy + g[1] - d.gy)));
    if(nx !== o.x || ny !== o.y){ o.x = nx; o.y = ny; d.moved = true; T.dirty = true; draw(); }
    return;
  }
  tip(e);
}
function onUp(e){
  if(use3d()) return;
  const d = T.drag; T.drag = null; if(!d) return;
  if(!d.moved){ const h = d.h && d.h.t !== 'floor' ? d.h : null; T.sel = h ? {t:h.t, id:h.id, obj:h.obj} : null; draw(); panel(); }
}
function tip(e){
  const el = T.el.querySelector('#twTip'), h = hit(e);
  if(!h || h.t === 'floor' || h.t === 'room'){ el.hidden = true; return; }
  if(!tipHtml(h, el)) return;
  const [sx, sy] = stagePt(e), st = T.el.querySelector('#twStage');
  el.style.left = Math.min(sx + 14, st.clientWidth - el.offsetWidth - 6) + 'px'; el.style.top = Math.max(6, sy - el.offsetHeight - 10) + 'px';
}
function tipHtml(h, el){
  let html = '';
  if(h.obj || h.t === 'item'){
    const id = h.obj || (find(h) || {}).obj, o = objOf(id);
    html = `<b>${esc(nameOf(id) || '未关联对象')}</b> <span class="tw-dot st-${stOf(id)}"></span> ${ST_LABEL[stOf(id)]}` + (o ? metricsLine(o) : '');
  } else if(h.t === 'rack'){ const k = find(h); if(!k) return false;
    html = `<b>机柜 ${esc(k.name)}</b> · ${k.items.length} 台设备 · ${usedU(k)}/${k.u} U` + `<div>${ST_LABEL[rackSt(k)]}</div>`; }
  else return false;
  el.innerHTML = html; el.hidden = false; return true;
}
const usedU = k => (k.items || []).reduce((a, i) => a + i.h, 0);
function metricsLine(o){
  const m = [];
  if(o.cpu != null) m.push('CPU ' + o.cpu + '%'); if(o.mem != null) m.push('内存 ' + o.mem + '%'); if(o.disk != null) m.push('磁盘 ' + Math.round(o.disk) + '%');
  (o.items || []).slice(0, 3).forEach(i => m.push(i.n + ' ' + i.v + (i.u ? ' ' + i.u : '')));
  return (m.length ? `<div class="dim">${esc(m.join(' · '))}</div>` : '') + (o.alerts ? o.alerts.slice(0, 2).map(a => `<div class="tw-al ${a.lv}">${esc(a.t)}</div>`).join('') : '');
}
function onKey(e){
  if(e.key === 'f' || e.key === 'F'){ full(); return; }
  if(!T.edit || !T.sel) return;
  if(e.key === 'Delete' || e.key === 'Backspace'){ e.preventDefault(); removeSel(); }
}
function full(){ const w = T.el.querySelector('#twWrap'); if(document.fullscreenElement) document.exitFullscreen(); else if(w.requestFullscreen) w.requestFullscreen().then(()=>setTimeout(fit, 150)).catch(()=>{}); }
document.addEventListener('fullscreenchange', ()=>{ if(T.site && T.el && !T.el.hidden) setTimeout(fit, 150); });

/* ---------------------------------------------------------------- 右侧面板 */
function objPanel(id){
  const o = objOf(id), st = stOf(id), cat = (T.site.catalog || []).find(x => x.id === id);
  if(!id) return '<div class="dim">未关联监控对象</div>';
  if(!o) return `<div class="tw-ph"><b>${esc(nameOf(id))}</b><div class="dim">${cat ? '已停用或暂无数据' : '监控对象已删除或无权查看'}</div></div>`;
  const kv = [];
  if(o.cpu != null) kv.push(['CPU', o.cpu + '%']); if(o.mem != null) kv.push(['内存', o.mem + '%']); if(o.disk != null) kv.push(['磁盘（最高）', Math.round(o.disk) + '%']);
  (o.items || []).forEach(i => kv.push([i.n, i.v + (i.u ? ' ' + i.u : '')]));
  return `<div class="tw-ph"><span class="tw-dot st-${st}"></span><b>${esc(o.name)}</b><span class="badge ${st === 'ok' ? 'ok' : st === 'warn' ? 'warn' : st === 'maint' ? 'info' : 'err'}">${ST_LABEL[st]}</span></div>
    <div class="sto-kv tw-kv">${kv.map(x => `<div><span>${esc(x[0])}</span><b>${esc(String(x[1]))}</b></div>`).join('') || '<div class="dim">暂无指标</div>'}</div>
    ${(o.alerts || []).map(a => `<div class="tw-al ${a.lv}">${esc(a.t)}</div>`).join('')}
    <div class="btn-group" style="margin-top:10px">${o.cpu != null || o.mem != null ? `<button class="btn sm" type="button" data-p="trend" data-obj="${esc(id)}">趋势</button>` : ''}
      <button class="btn sm" type="button" data-p="detail" data-obj="${esc(id)}">详情</button></div>`;
}
function rackElevation(k){
  const rows = [];
  const at = {}; (k.items || []).forEach(i => { at[i.u + i.h - 1] = i; });
  for(let u = k.u; u >= 1;){
    const i = at[u];
    if(i){ const st = stOf(i.obj), sel = T.sel && T.sel.obj === i.obj;
      rows.push(`<div class="tw-u st-${st}${sel ? ' sel' : ''}" style="--h:${i.h}" data-p="slot" data-obj="${esc(i.obj)}"><span class="tw-un">${u}</span><i class="tw-dot st-${st}"></i><span class="tw-un-n">${esc(nameOf(i.obj))}</span><span class="dim">${i.h}U</span>
        ${T.edit ? `<button class="icon-btn sm" type="button" data-p="unrack" data-obj="${esc(i.obj)}" title="移出机柜">×</button>` : ''}</div>`); u -= i.h; }
    else { rows.push(`<div class="tw-u empty" data-u="${u}"><span class="tw-un">${u}</span></div>`); u--; }
  }
  return `<div class="tw-elev">${rows.join('')}</div>`;
}
function panel(){
  const el = T.el && T.el.querySelector('#twSide'); if(!el || !T.site) return;
  const c = cfg(), sel = T.sel, o = find(sel);
  if(!sel || !o){
    const cnt = T.data ? T.data.counts : {};
    const bad = T.data ? Object.entries(T.data.objects).filter(([, v]) => ['crit','offline','warn'].includes(v.maint ? 'maint' : v.st)) : [];
    bad.sort((a, b) => ST_ORDER.indexOf(a[1].st) - ST_ORDER.indexOf(b[1].st));
    el.innerHTML = `<h3>${esc(T.site.name)}</h3><div class="dim" style="font-size:12px">${(c.rooms || []).length} 个区域 · ${(c.racks || []).length} 个机柜 · ${(c.items || []).length} 台现场设备</div>
      ${T.edit ? `<div class="callout" style="margin-top:10px;font-size:12px">编辑模式：拖动机柜、设备或房间移动位置；点选后在这里修改；Delete 删除选中项。改完点“保存”。</div>` : ''}
      <h4>需要关注（${bad.length}）</h4>${bad.length ? bad.slice(0, 30).map(([id, v]) => `<div class="tw-li" data-p="goto" data-obj="${esc(id)}"><i class="tw-dot st-${v.maint ? 'maint' : v.st}"></i><span>${esc(v.name)}</span><span class="dim">${esc((v.alerts && v.alerts[0] && v.alerts[0].t) || ST_LABEL[v.st])}</span></div>`).join('')
        : '<div class="dim">全部正常</div>'}
      <div class="dim" style="font-size:11.5px;margin-top:12px">滚轮缩放，拖动平移，按 F 全屏；点设备或机柜查看详情。${cnt && cnt.pending ? ' ' + cnt.pending + ' 台等待数据。' : ''}</div>`;
    return;
  }
  if(sel.t === 'rack'){
    el.innerHTML = `<h3>机柜 ${esc(o.name)}</h3><div class="dim" style="font-size:12px">${o.items.length} 台设备 · 已用 ${usedU(o)} / ${o.u} U</div>
      ${T.edit ? `<div class="row2 tw-ed"><div class="field"><label>名称</label><input class="input sm" data-f="name" value="${esc(o.name)}" maxlength="20"></div>
        <div class="field"><label>高度（U）</label><input class="input sm" type="number" data-f="u" min="4" max="52" value="${o.u}"></div></div>
        <div class="field tw-ed"><label>装入设备</label><div class="tw-add"><select class="input sm" id="twAddObj">${objOptions(true)}</select>
          <input class="input sm" type="number" id="twAddH" min="1" max="10" value="1" title="占用 U 数" style="width:56px"><button class="btn sm" type="button" data-p="rack-add">装入</button></div></div>` : ''}
      ${sel.obj && !T.edit ? objPanel(sel.obj) : ''}
      <h4>U 位图</h4>${rackElevation(o)}${T.edit ? '<button class="btn sm danger" type="button" data-p="del" style="margin-top:10px">删除机柜</button>' : ''}`;
    return;
  }
  if(sel.t === 'item'){
    el.innerHTML = (T.edit ? `<h3>现场设备</h3><div class="field tw-ed"><label>监控对象</label><select class="input sm" data-f="obj">${objOptions(false, o.obj)}</select></div>
      <div class="row2 tw-ed"><div class="field"><label>类型</label><select class="input sm" data-f="kind">${Object.keys(T.site.kinds).filter(k => !RACK_KINDS[k] || k === o.kind).map(k => `<option value="${k}" ${k === o.kind ? 'selected' : ''}>${esc(T.site.kinds[k])}</option>`).join('')}</select></div>
        <div class="field"><label>标签（可选）</label><input class="input sm" data-f="label" maxlength="30" value="${esc(o.label || '')}"></div></div>
      <button class="btn sm danger" type="button" data-p="del">删除设备</button><h4>状态</h4>` : '') + objPanel(o.obj);
    return;
  }
  if(sel.t === 'room'){
    el.innerHTML = `<h3>${esc(o.name || T.site.room_kinds[o.kind])}</h3>` + (T.edit ? `<div class="field tw-ed"><label>名称</label><input class="input sm" data-f="name" maxlength="30" value="${esc(o.name)}"></div>
      <div class="field tw-ed"><label>类型</label><select class="input sm" data-f="kind">${Object.keys(T.site.room_kinds).map(k => `<option value="${k}" ${k === o.kind ? 'selected' : ''}>${esc(T.site.room_kinds[k])}</option>`).join('')}</select></div>
      <div class="row2 tw-ed"><div class="field"><label>宽（格）</label><input class="input sm" type="number" data-f="w" min="2" max="${c.w}" value="${o.w}"></div>
        <div class="field"><label>深（格）</label><input class="input sm" type="number" data-f="h" min="2" max="${c.h}" value="${o.h}"></div></div>
      <button class="btn sm danger" type="button" data-p="del">删除区域</button>` : `<div class="dim">${o.w} × ${o.h} 格</div>`);
  }
}
function placed(){ const c = cfg(), s = new Set(); (c.racks || []).forEach(k => (k.items || []).forEach(i => s.add(i.obj))); (c.items || []).forEach(i => { if(i.obj) s.add(i.obj); }); return s; }
function objOptions(rackOnly, cur){
  const used = placed(), list = (T.site.catalog || []).filter(x => x.id === cur || !used.has(x.id)).filter(x => !rackOnly || RACK_KINDS[x.kind] || x.kind === 'generic' || x.kind === 'ups' || x.kind === 'pdu');
  list.sort((a, b) => (a.group_id === (cfg().group || null) ? 0 : 1) - (b.group_id === (cfg().group || null) ? 0 : 1) || a.name.localeCompare(b.name));
  return (rackOnly ? '' : `<option value="">（不关联）</option>`) + list.map(x => `<option value="${esc(x.id)}" ${x.id === cur ? 'selected' : ''} data-kind="${x.kind}">${esc(x.name)} · ${esc(T.site.kinds[x.kind] || '')}</option>`).join('')
    + (!list.length && rackOnly ? '<option value="">没有可装入的对象</option>' : '');
}
function onSide(e){
  const b = e.target.closest('[data-p]'); if(!b) return;
  const p = b.dataset.p, o = find(T.sel);
  if(p === 'trend'){ M.openTrend(b.dataset.obj, 'cpu', b); return; }
  if(p === 'detail'){ location.hash = '#/overview?server=' + encodeURIComponent(b.dataset.obj); return; }
  if(p === 'goto' || p === 'slot'){ selectObj(b.dataset.obj); return; }
  if(!T.edit) return;
  if(p === 'del'){ removeSel(); return; }
  if(p === 'unrack' && o){ o.items = o.items.filter(i => i.obj !== b.dataset.obj); T.dirty = true; draw(); panel(); return; }
  if(p === 'rack-add' && o){
    const id = T.el.querySelector('#twAddObj').value; if(!id) return;
    const kind = ((T.site.catalog || []).find(x => x.id === id) || {}).kind, hh = Math.max(1, Math.min(10, +T.el.querySelector('#twAddH').value || RACK_KINDS[kind] || 1));
    const used = new Set(); o.items.forEach(i => { for(let u = i.u; u < i.u + i.h; u++) used.add(u); });
    let at = 0; for(let u = o.u - hh + 1; u >= 1; u--){ let free = true; for(let k = u; k < u + hh; k++) if(used.has(k)) free = false; if(free){ at = u; break; } }
    if(!at){ M.toast('机柜里没有连续 ' + hh + 'U 的空位', 'err'); return; }
    o.items.push({obj:id, u:at, h:hh}); o.items.sort((a, b) => b.u - a.u); T.dirty = true; draw(); panel();
  }
}
function onSideChange(e){
  const f = e.target.dataset.f, o = find(T.sel); if(!f || !o || !T.edit) return;
  let v = e.target.value;
  if(['u','w','h'].includes(f)) v = Math.max(+e.target.min || 1, Math.min(+e.target.max || 99, Math.round(+v) || 1));
  if(f === 'obj'){ const k = (T.site.catalog || []).find(x => x.id === v); if(k && !RACK_KINDS[k.kind]) o.kind = k.kind; }
  o[f] = v; T.dirty = true;
  if(T.sel.t === 'room'){ const c = cfg(); o.x = Math.min(o.x, c.w - o.w); o.y = Math.min(o.y, c.h - o.h); }
  draw(); if(f !== 'name' && f !== 'label') panel();
}
function selectObj(id){
  const c = cfg(), k = (c.racks || []).find(r => (r.items || []).some(i => i.obj === id));
  if(k) T.sel = {t:'rack', id:k.id, obj:id};
  else { const it = (c.items || []).find(i => i.obj === id); T.sel = it ? {t:'item', id:it.id, obj:id} : null; }
  draw(); panel();
}
function removeSel(){
  const c = cfg(), s = T.sel; if(!s) return;
  const key = s.t === 'rack' ? 'racks' : s.t === 'item' ? 'items' : 'rooms';
  c[key] = (c[key] || []).filter(x => x.id !== s.id); T.sel = null; T.dirty = true; draw(); panel();
}

/* ---------------------------------------------------------------- 编辑 */
function startEdit(){
  T.edit = true; T.dirty = false; T.draft = JSON.parse(JSON.stringify(T.site.cfg));
  T.el.querySelector('#twEditTools').hidden = false; T.el.querySelector('#twViewTools').hidden = true;
  T.el.querySelector('#twWrap').classList.add('editing'); draw(); fit(); panel();
}
function stopEdit(){
  T.edit = false; T.dirty = false; T.draft = null;
  T.el.querySelector('#twEditTools').hidden = true; T.el.querySelector('#twViewTools').hidden = false;
  T.el.querySelector('#twWrap').classList.remove('editing'); draw(); fit(); panel();
}
function freeCell(){
  const c = cfg(), used = new Set(); (c.racks || []).concat(c.items || []).forEach(o => used.add(o.x + ',' + o.y));
  const g = toGrid((T.el.querySelector('#twStage').clientWidth || 800) / 2, (T.el.querySelector('#twStage').clientHeight || 500) / 2);
  const cx = Math.round(g[0]), cy = Math.round(g[1]);
  for(let r = 0; r < Math.max(c.w, c.h); r++) for(let dx = -r; dx <= r; dx++) for(let dy = -r; dy <= r; dy++){
    const x = cx + dx, y = cy + dy; if(x >= 0 && y >= 0 && x < c.w && y < c.h && !used.has(x + ',' + y)) return [x, y]; }
  return [0, 0];
}
const nid = p => p + Math.random().toString(36).slice(2, 8);
async function onTool(e){
  const b = e.target.closest('[data-a]'); if(!b) return;
  const a = b.dataset.a, c = cfg();
  if(a === 'fit') return fit();
  if(a === 'm3d' || a === 'm2d'){ T.mode = a === 'm2d' ? '2d' : '3d'; if(T.mode === '3d') await load3d(); try{ localStorage.setItem('twin_mode', T.mode); }catch(x){}
    T.el.querySelectorAll('#twMode button').forEach(x => x.classList.toggle('active', x.dataset.a === a)); draw(); fit(); return; }
  if(a === 'full') return full();
  if(a === 'edit') return startEdit();
  if(a === 'cancel'){ if(T.dirty && !(await M.confirmDlg('放弃未保存的修改？', '放弃'))) return; return stopEdit(); }
  if(a === 'add-rack'){ const [x, y] = freeCell(); const n = (c.racks || []).length + 1; c.racks.push({id:nid('k'), name:'R' + String(n).padStart(2, '0'), u:42, x, y, items:[]}); T.sel = {t:'rack', id:c.racks[c.racks.length - 1].id}; }
  else if(a === 'add-room'){ const g = freeCell(); const w = Math.min(8, c.w), h = Math.min(6, c.h); c.rooms.push({id:nid('r'), name:'新区域', kind:'other', x:Math.min(g[0], c.w - w), y:Math.min(g[1], c.h - h), w, h}); T.sel = {t:'room', id:c.rooms[c.rooms.length - 1].id}; }
  else if(a === 'add-item'){ const [x, y] = freeCell(); c.items.push({id:nid('d'), obj:'', kind:'generic', x, y, label:''}); T.sel = {t:'item', id:c.items[c.items.length - 1].id}; }
  else if(a === 'site') return siteDialog();
  else if(a === 'regen'){
    if(!(await M.confirmDlg('按这个站点对应的分组重新生成布局？当前布局会被覆盖（会先保存为新的布局，不能撤销）。', '重新生成'))) return;
    const r = await guard(()=>M.api('/api/admin/twins/generate', {replace:true}), b); if(r){ M.toast('已重新生成'); T.site = null; openSite(location.hash.match(/site=([a-z0-9]+)/)[1]); } return;
  }
  else if(a === 'del-site'){
    deleteSite(T.site, ()=>{ T.site = null; T.dirty = false; location.hash = '#/twin'; }); return;
  }
  else if(a === 'save'){
    const r = await guard(()=>M.api('/api/admin/twins/' + T.site.id, {name:T.site.name, cfg:T.draft}), b);
    if(r){ M.toast('已保存'); const id = T.site.id; T.site = null; T.edit = false; await openSite(id); } return;
  }
  T.dirty = true; draw(); panel();
}
function siteDialog(){
  const c = cfg();
  const d = M.dialog({title:'站点设置', html:`<div class="field"><label for="ts_n">站点名称</label><input class="input" id="ts_n" maxlength="40" value="${esc(T.site.name)}"></div>
    <div class="row2"><div class="field"><label for="ts_w">宽（格）</label><input class="input" id="ts_w" type="number" min="8" max="120" value="${c.w}"></div>
      <div class="field"><label for="ts_h">深（格）</label><input class="input" id="ts_h" type="number" min="6" max="90" value="${c.h}"></div></div>
    <div class="field"><label for="ts_g">对应分组</label><select class="input" id="ts_g"><option value="0">（无）</option>${(T.site.groups || []).map(g => `<option value="${g.id}" ${g.id === c.group ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}</select>
      <span class="dim">“按分组重新生成”和放置设备时优先列出这个分组的对象</span></div>`,
    buttons:[{label:'取消'}, {label:'确定', cls:'primary', onClick:(dd)=>{
      const q = s => dd.body.querySelector(s);
      T.site.name = q('#ts_n').value.trim() || T.site.name; c.w = Math.max(8, Math.min(120, +q('#ts_w').value || c.w)); c.h = Math.max(6, Math.min(90, +q('#ts_h').value || c.h));
      c.group = +q('#ts_g').value || null; T.dirty = true; dd.close(true); fit(); panel(); }}]});
}
})();
