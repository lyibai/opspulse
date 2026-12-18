'use strict';
/* =====================================================================
 * 监控大屏管理 #/screens（1.4.0）
 *   大屏列表（缩略图、打开、编辑、复制、删除）、新建大屏、分享链接（密码 / 有效期 / 轮播 / 色系）
 * 大屏本身在 /screen/<id>（static/screen.js），分享链接为 /s/<token>。
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const B = {el:null, data:null, shares:[]};
const THEME_SW = {auto:'linear-gradient(135deg,#00e5ff 50%,#1a73e8 50%)', cyan:'#00e5ff', violet:'#b27cff', emerald:'#00e88f', amber:'#ffa53a', glacier:'#1a73e8'};

async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return null; } M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
function copy(text){
  if(navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(()=>M.toast('已复制'));
  const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); M.toast('已复制'); }catch(e){ M.toast('复制失败，请手动选择复制', 'err'); }
  ta.remove(); return Promise.resolve();
}
const fullUrl = u => /^https?:/.test(u) ? u : location.origin + u;

M.views.screens = {
  async enter(el, params){
    B.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = (M.twinTabs ? M.twinTabs('screens') : '') + `
        <div class="section"><div class="section-head"><h2>IT 信息系统运行状态监控中心</h2>
          <span class="muted" style="font-size:12px">投到会议室 / 值班室大屏的监控画面；打开后按 F 全屏，窗口大小不同也会自动铺满</span>
          <div class="tools admin-only-x"><button class="btn" type="button" id="scAiNew" hidden>✦ AI 设计</button><button class="btn primary" type="button" id="scNew" hidden>＋ 新建大屏</button></div></div>
          <div class="sc-grid" id="scList"><div class="empty">加载中…</div></div></div>
        <div class="section" id="scShareSec" hidden><div class="section-head"><h2>分享链接</h2>
          <span class="muted" style="font-size:12px">不用登录就能打开大屏，适合长期挂在电视墙上；可设访问密码、有效期和多屏轮播</span>
          <div class="tools"><button class="btn primary" type="button" id="scShareNew">＋ 新建分享链接</button></div></div>
          <div class="panel table-wrap" id="scShares"></div>
          <div class="callout" style="margin-top:12px">分享链接里看到的数据与创建它的管理员一致；为安全起见不显示采集错误详情、工单描述和值班电话（可单独允许显示值班电话）。
            地址后加 <code>?theme=glacier</code> 可固定色系（cyan / violet / emerald / amber / glacier），加 <code>?rotate=60</code> 可每 60 秒轮播。</div></div>`;
      el.querySelector('#scNew').addEventListener('click', newScreen);
      el.querySelector('#scAiNew').addEventListener('click', ()=>aiDesign());
      el.querySelector('#scShareNew').addEventListener('click', ()=>shareForm(null));
      el.querySelector('#scList').addEventListener('click', onCard);
      el.querySelector('#scShares').addEventListener('click', onShare);
    }
    await load();
    const want = params && params.get('share');                     // 1.6.0：从数字孪生页点“分享”过来
    if(want && B.data && B.data.can_edit){ history.replaceState(null, '', '#/screens'); shareForm(null, want); }
  }
};

async function load(){
  const r = await guard(()=>M.api('/api/screens')); if(!r || !B.el) return;
  B.data = r;
  B.el.querySelector('#scNew').hidden = !r.can_edit;
  B.el.querySelector('#scAiNew').hidden = !r.can_edit;
  B.el.querySelector('#scShareSec').hidden = !r.can_edit;
  renderList();
  if(r.can_edit){ const s = await guard(()=>M.api('/api/admin/screens/shares')); B.shares = (s && s.shares) || []; renderShares(); }
}
function thumb(cfg){
  const rows = cfg.rows || 20;
  return `<div class="sc-thumb" style="--sw:${THEME_SW[cfg.theme] || THEME_SW.auto}">${(cfg.widgets || []).map(w =>
    `<i style="left:${(w.x / 24 * 100).toFixed(2)}%;top:${(w.y / rows * 100).toFixed(2)}%;width:${(w.w / 24 * 100).toFixed(2)}%;height:${(w.h / rows * 100).toFixed(2)}%"></i>`).join('')}</div>`;
}
function renderList(){
  const r = B.data, el = B.el.querySelector('#scList');
  if(!r.screens.length){ el.innerHTML = '<div class="empty">还没有大屏' + (r.can_edit ? '，点右上角“新建大屏”' : '') + '</div>'; return; }
  el.innerHTML = r.screens.map(s => `<div class="panel sc-card">
    <a href="/screen/${esc(s.id)}" target="_blank" rel="noopener">${thumb(s.cfg)}</a>
    <div class="sc-meta"><b>${esc(s.name)}</b><span class="muted">${(s.cfg.widgets || []).length} 个组件 · ${esc((r.themes || {})[s.cfg.theme || 'auto'] || '')}${s.updated_at ? ' · ' + M.fmtFull(s.updated_at) + ' ' + esc(s.updated_by || '') : ''}</span></div>
    <div class="sc-act"><a class="btn sm primary" href="/screen/${esc(s.id)}" target="_blank" rel="noopener">打开</a>
      ${r.can_edit ? `<a class="btn sm" href="/screen/${esc(s.id)}?edit=1" target="_blank" rel="noopener">拖拽编辑</a>
      <button class="btn sm" type="button" data-copy="${esc(s.id)}">复制</button><button class="btn sm" type="button" data-share="${esc(s.id)}">分享</button>
      <button class="btn sm" type="button" data-ai="${esc(s.id)}">AI 设计</button>
      <button class="btn sm danger" type="button" data-del="${esc(s.id)}" data-name="${esc(s.name)}">删除</button>` : ''}</div></div>`).join('');
}
async function onCard(e){
  const b = e.target.closest('button'); if(!b) return;
  if(b.dataset.ai){
    aiDesign(b.dataset.ai, b);
  }else if(b.dataset.copy){
    const src = B.data.screens.find(s => s.id === b.dataset.copy);
    const r = await guard(()=>M.api('/api/admin/screens', {copy_from:src.id, name:(src.name + ' 副本').slice(0, 40)}), b);
    if(r){ M.toast('已复制'); load(); }
  }else if(b.dataset.del){
    if(!await M.confirmDlg('删除大屏', `删除“${esc(b.dataset.name)}”后不能恢复；只包含这块大屏的分享链接会一起删除。确定删除？`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/screens/${b.dataset.del}/delete`, {}), b)){ M.toast('已删除'); load(); }
  }else if(b.dataset.share) shareForm(null, b.dataset.share);
}
function newScreen(){
  const r = B.data;
  const d = M.dialog({title:'新建大屏', html:`
    <div class="field"><label for="ns_name">名称</label><input class="input" id="ns_name" maxlength="40" placeholder="例如：机房值班大屏"></div>
    <div class="field"><label for="ns_from">起点</label><select class="input" id="ns_from"><option value="">空白画布</option>${r.screens.map(s => `<option value="${esc(s.id)}">复制“${esc(s.name)}”的布局</option>`).join('')}</select>
      <span class="hint">创建后在新窗口打开拖拽编辑：添加组件、拖动位置、拖右下角改大小；也可以让 AI 助手设计。</span></div><div class="err" id="ns_err"></div>`,
    buttons:[{label:'取消'}, {label:'创建并编辑', cls:'primary', onClick:async (dd, btn)=>{
      const name = dd.body.querySelector('#ns_name').value.trim(); if(!name){ dd.body.querySelector('#ns_err').textContent = '请填写名称'; return; }
      const from = dd.body.querySelector('#ns_from').value;
      btn.disabled = true;
      try{ const x = await M.api('/api/admin/screens', from ? {copy_from:from, name} : {name, widgets:[]}); dd.close(true); load(); window.open('/screen/' + x.id + '?edit=1', '_blank'); }
      catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } dd.body.querySelector('#ns_err').textContent = e.message; }
      finally{ btn.disabled = false; }
    }}]});
  return d;
}

/* ---------------- AI 设计 ---------------- */
async function aiDesign(sid, btn){
  const r = await guard(()=>M.api('/api/admin/screens/ai-design'), btn);
  if(!r) return;
  const target = sid ? (B.data.screens || []).find(s => s.id === sid) : null;
  if(sid && !target){ M.toast('大屏不存在，请刷新列表', 'err'); return; }
  const currentTheme = target ? (target.cfg.theme || 'auto') : 'cyan';
  const ai = r.ai || {}, can = !!(ai.enabled && ai.write && ai.config);
  let notice = '将启动一个新的 AI 对话。AI 会读取组件目录并提交 save_screen 完整配置；只有经你人工审批后才会保存，此对话框不会直接生成或修改大屏。';
  if(!ai.enabled) notice = 'AI 助手未启用或没有可用模型。请先在模型设置中添加、测试并启用模型；当前不会生成或保存大屏。';
  else if(!ai.write) notice = '当前未允许 AI 写入。请在模型设置中开启写入能力后再发送；当前不会生成或保存大屏。';
  else if(!ai.config) notice = '当前未允许 AI 修改平台配置，无法调用 save_screen。请在模型设置中开启“允许 AI 提出平台配置变更”；当前不会生成或保存大屏。';
  const d = M.dialog({title:target ? 'AI 设计 · 修改大屏' : 'AI 设计 · 新建大屏', wide:true, ai:false, html:`
    <div class="callout">${target ? `目标：只能修改「${esc(target.name)}」（ID：<code>${esc(target.id)}</code>），不得新建或改动其他大屏。` : '目标：新建一块大屏，不得覆盖、修改或删除其他大屏。'}</div>
    <div class="callout ${can ? '' : 'warn'}">${esc(notice)} ${can ? '' : '<a class="btn sm" href="#/ai?settings=1" id="scAiSettings">⚙ 模型设置</a>'}</div>
    <div class="field"><label>参考样式（默认全局总览）</label>
      <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px">${(r.templates || []).map(t=>`
        <label class="panel" data-style-card="${esc(t.id)}" style="padding:8px;margin:0;cursor:pointer;border-color:${t.id === 'overview' ? 'var(--accent)' : 'var(--border)'}">
          <span style="display:flex;align-items:center;gap:6px;margin-bottom:7px"><input type="radio" name="scAiStyle" value="${esc(t.id)}" ${t.id === 'overview' ? 'checked' : ''}> <b>${esc(t.name)}</b></span>
          ${thumb(t.cfg)}</label>`).join('')}</div>
      <span class="hint">缩略图只用于选择布局风格；发送时会附上所选 demo 经校验的完整 JSON。</span></div>
    <div class="field"><label for="scAiPrompt">设计提示词（可编辑）</label>
      <textarea class="input" id="scAiPrompt" rows="12" maxlength="2800">${esc(r.prompt || '')}</textarea>
      <span class="hint">默认内容来自当前真实监控概况、分组、对象与网站清单，不包含账号、密码、令牌或密钥；请勿在补充需求中填写这些信息。</span></div>
    <div class="field"><label for="scAiExtra">补充需求（可选）</label>
      <textarea class="input" id="scAiExtra" rows="3" maxlength="500" placeholder="例如：突出核心数据库与官网，减少工单组件，标题为“华东运营中心”"></textarea></div>
    <div class="field"><label for="scAiTheme">色系</label><select class="input" id="scAiTheme">${Object.entries(r.themes || {}).map(([k,n])=>
      `<option value="${esc(k)}" ${k === currentTheme ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></div>
    <div class="form-err" id="scAiErr"></div>`,
    buttons:[{label:'取消'}, {label:'发送给 AI', cls:'primary', disabled:!can, onClick:async (dd, sendBtn)=>{
      const body = dd.body, err = body.querySelector('#scAiErr');
      const prompt = body.querySelector('#scAiPrompt').value.trim(), extra = body.querySelector('#scAiExtra').value.trim();
      const theme = body.querySelector('#scAiTheme').value, selected = body.querySelector('input[name=scAiStyle]:checked');
      const style = (r.templates || []).find(t => t.id === (selected ? selected.value : 'overview'));
      if(!prompt){ err.textContent = '请填写设计提示词'; return; }
      if(!style){ err.textContent = '请选择参考样式'; return; }
      const goal = target ?
        `请修改现有大屏「${target.name}」（ID：${target.id}）。只能使用 save_screen 更新这个 ID，先调用 get_screen 读取当前配置；保留当前名称，除非我另有要求。不得新建、覆盖、修改或删除任何其他大屏。` :
        '请新建一块大屏。不得覆盖、修改或删除任何其他大屏，包括参考样式对应的内置 demo；save_screen 的 id 可留空由系统分配，或使用一个未占用的新 ID。';
      const parts = [goal, prompt,
        `请先调用 get_screens 获取组件目录与完整布局规则，再按规则设计并调用 save_screen 提交完整合法配置。保存必须等待我人工审批，不要声称在审批前已经保存。色系使用 ${(r.themes || {})[theme] || theme}（theme=${theme}）。`,
        '只能依据上方真实监控清单和 inventory 上下文选择展示内容，不得编造数据；没有数据时保留正常空状态。'];
      if(extra) parts.push('补充需求：' + extra);
      const message = parts.join('\n\n') + `\n\n参考样式「${style.name}」的完整 JSON（仅作布局与视觉参考，不是可直接保存的目标配置）：\n` + JSON.stringify(style.cfg);
      if(message.length > 4000){ err.textContent = `提示词与参考配置共 ${message.length} 字，超过 4000 字；请精简提示词或补充需求。`; return; }
      sendBtn.disabled = true; err.textContent = '正在创建 AI 会话…';
      try{
        const x = await M.api('/api/ai/ask', {chat_id:'', message, ctx:'inventory', lang:(window.I18N && window.I18N.lang) || 'zh'});
        dd.close(true); M.toast('已发送给 AI；大屏保存仍需人工审批');
        location.hash = '#/ai?c=' + encodeURIComponent(x.chat_id);
      }catch(e){
        if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; }
        err.textContent = e.message;
      }finally{ sendBtn.disabled = false; }
    }}]});
  const settings = d.body.querySelector('#scAiSettings');
  if(settings) settings.addEventListener('click', ()=>d.close(true));
  d.body.querySelectorAll('input[name=scAiStyle]').forEach(input=>input.addEventListener('change', ()=>{
    d.body.querySelectorAll('[data-style-card]').forEach(card=>{ card.style.borderColor = card.dataset.styleCard === input.value ? 'var(--accent)' : 'var(--border)'; });
  }));
}

/* ---------------- 分享链接 ---------------- */
function renderShares(){
  const el = B.el.querySelector('#scShares'), names = {}; B.data.screens.concat(B.data.twins || []).forEach(s => { names[s.id] = '数字孪生 · ' + s.name; }); B.data.screens.forEach(s => { names[s.id] = s.name; });
  if(!B.shares.length){ el.innerHTML = '<div class="empty">还没有分享链接</div>'; return; }
  const now = Date.now() / 1000;
  el.innerHTML = `<table class="tbl"><thead><tr><th>名称</th><th>包含的大屏</th><th>访问</th><th>有效期</th><th>访问次数</th><th>状态</th><th></th></tr></thead><tbody>${B.shares.map(s => {
    const exp = s.expires && s.expires < now;
    return `<tr><td>${esc(s.name || '（未命名）')}<span class="sub">${esc(s.created_by)} · ${M.fmtFull(s.created_at)}</span></td>
      <td>${s.screens.map(i => esc(names[i] || i)).join('、')}${s.rotate ? `<span class="sub">每 ${s.rotate} 秒轮播</span>` : ''}</td>
      <td>${s.password ? '<span class="badge warn">访问密码</span>' : '<span class="badge muted">无密码</span>'}${s.show_contact ? '<span class="sub">显示值班电话</span>' : ''}</td>
      <td>${s.expires ? M.fmtDate(s.expires) : '长期'}</td><td class="num">${s.views}<span class="sub">${s.last_used ? M.fmtAgo(now - s.last_used) : '未打开过'}</span></td>
      <td>${!s.enabled ? '<span class="badge muted">已停用</span>' : exp ? '<span class="badge err">已过期</span>' : '<span class="badge ok">有效</span>'}</td>
      <td class="actions"><button class="btn sm" type="button" data-cp="${esc(s.id)}">复制链接</button> <a class="btn sm" href="${esc(fullUrl(s.url))}" target="_blank" rel="noopener">打开</a>
        <button class="btn sm" type="button" data-ed="${esc(s.id)}">修改</button> <button class="btn sm danger" type="button" data-rm="${esc(s.id)}">删除</button></td></tr>`; }).join('')}</tbody></table>`;
}
function onShare(e){
  const b = e.target.closest('button'); if(!b) return;
  const s = B.shares.find(x => x.id === (b.dataset.cp || b.dataset.ed || b.dataset.rm));
  if(b.dataset.cp) copy(fullUrl(s.url));
  else if(b.dataset.ed) shareForm(s);
  else if(b.dataset.rm) (async ()=>{
    if(!await M.confirmDlg('删除分享链接', `删除后这个链接立即失效，挂着它的屏幕会显示“链接无效”。确定删除“${esc(s.name || s.id)}”？`, '删除', true)) return;
    if(await guard(()=>M.api(`/api/admin/screens/shares/${s.id}/delete`, {}), b)){ M.toast('已删除'); load(); }
  })();
}
function toLocal(ts){ if(!ts) return ''; const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }
function shareForm(s, only){
  const r = B.data, ids = s ? s.screens : (only ? [only] : r.screens.slice(0, 1).map(x => x.id));
  const html = `
    <div class="field"><label for="sh_name">名称</label><input class="input" id="sh_name" maxlength="40" value="${esc(s ? s.name : '')}" placeholder="例如：一楼值班室电视"></div>
    <div class="field"><label>包含的大屏（多选时页头可切换，也可自动轮播）</label>${r.screens.map(x => `<label class="check"><input type="checkbox" class="sh_sc" value="${esc(x.id)}" ${ids.includes(x.id) ? 'checked' : ''}> ${esc(x.name)}</label>`).join('')}</div>
    ${(r.twins || []).length ? `<div class="field"><label>数字孪生站点（3D 实景，按状态实时着色）</label>${r.twins.map(x => `<label class="check"><input type="checkbox" class="sh_sc" value="${esc(x.id)}" ${ids.includes(x.id) ? 'checked' : ''}> ${esc(x.name)}</label>`).join('')}</div>` : ''}
    <div class="row2"><div class="field"><label for="sh_rot">自动轮播（秒，0 = 不轮播）</label><input class="input" id="sh_rot" type="number" min="0" max="3600" value="${s ? s.rotate : 0}"></div>
      <div class="field"><label for="sh_theme">色系</label><select class="input" id="sh_theme"><option value="">按各大屏设置</option>${Object.entries(r.themes).filter(([k]) => k !== 'auto').map(([k, n]) => `<option value="${k}" ${s && s.theme === k ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></div></div>
    <div class="field"><label for="sh_pw">访问密码${s && s.password ? '（已设置；留空不修改）' : '（留空 = 打开链接即可查看）'}</label><input class="input" id="sh_pw" type="password" autocomplete="new-password" minlength="4" maxlength="64">
      ${s && s.password ? '<label class="check"><input type="checkbox" id="sh_clear"> 取消访问密码</label>' : ''}<span class="hint">输入正确后这台浏览器 30 天内不再询问；修改密码会让已解锁的屏幕重新输入。</span></div>
    <div class="field"><label for="sh_exp">有效期至（留空 = 长期有效）</label><input class="input" id="sh_exp" type="datetime-local" value="${toLocal(s && s.expires)}"></div>
    <label class="check"><input type="checkbox" id="sh_contact" ${s && s.show_contact ? 'checked' : ''}> 显示值班人员联系方式</label>
    ${s ? `<label class="check"><input type="checkbox" id="sh_en" ${s.enabled ? 'checked' : ''}> 启用</label><label class="check"><input type="checkbox" id="sh_new"> 重新生成链接地址（旧地址立即失效）</label>` : ''}
    <div class="err" id="sh_err"></div>`;
  M.dialog({title:s ? '修改分享链接' : '新建分享链接', html, buttons:[{label:'取消'}, {label:s ? '保存' : '创建', cls:'primary', onClick:async (d, btn)=>{
    const b = d.body, err = b.querySelector('#sh_err');
    const body = {name:b.querySelector('#sh_name').value.trim(), screens:[...b.querySelectorAll('.sh_sc')].filter(x => x.checked).map(x => x.value),
      rotate:+b.querySelector('#sh_rot').value || 0, theme:b.querySelector('#sh_theme').value, show_contact:b.querySelector('#sh_contact').checked};
    const exp = b.querySelector('#sh_exp').value; body.expires = exp ? Math.floor(new Date(exp).getTime() / 1000) : 0;
    const pw = b.querySelector('#sh_pw').value; if(pw) body.password = pw;
    if(s){ body.enabled = b.querySelector('#sh_en').checked; body.new_token = b.querySelector('#sh_new').checked; const c = b.querySelector('#sh_clear'); if(c && c.checked) body.clear_password = true; }
    if(!body.screens.length){ err.textContent = '请至少选择一块大屏或一个数字孪生站点'; return; }
    btn.disabled = true;
    try{
      const x = await M.api(s ? `/api/admin/screens/shares/${s.id}/update` : '/api/admin/screens/shares', body);
      d.close(true); await load();
      if(!s || body.new_token) shareCreated(x.share);
      else M.toast('已保存');
    }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } err.textContent = e.message; }
    finally{ btn.disabled = false; }
  }}]});
}
function shareCreated(sh){
  const url = fullUrl(sh.url);
  const d = M.dialog({title:'分享链接已就绪', html:`<div class="field"><label>链接地址</label><div class="agent-copy"><code data-i18n-skip>${esc(url)}</code><button class="btn sm" type="button" id="shCp">复制</button></div></div>
    <div class="callout">在大屏电脑的浏览器打开这个地址，按 F（或 F11）全屏即可。${sh.password ? '第一次打开要输入访问密码。' : '这个链接没有密码，拿到地址的人都能查看，请只发给需要的人。'}</div>`,
    buttons:[{label:'完成', cls:'primary'}]});
  d.body.querySelector('#shCp').addEventListener('click', ()=>copy(url));
}
})();
