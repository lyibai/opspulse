/* 网页终端（v2.2）
 * 管理员：完整交互终端（xterm.js ⇄ WebSocket ⇄ 服务器 PTY），高危命令回车前需确认。
 * 只读账号：只读命令行（本地行编辑，服务器逐条校验白名单后执行）。
 * xterm.js 只在第一次打开终端时加载（static/xterm.js、xterm-addon-fit.js、xterm.css，MIT 许可，自托管）。
 */
(function(){
'use strict';
const M = window.Mon;
const tr = s => (window.I18N ? window.I18N.t(s) : s);          // v2.6：终端里的提示随界面语言
const $ = id => document.getElementById(id);
const esc = M.esc;

let libReady = null;
function loadLib(){
  if(libReady) return libReady;
  const css = document.createElement('link'); css.rel = 'stylesheet'; css.href = '/static/xterm.css'; document.head.appendChild(css);
  const js = src => new Promise((ok, fail)=>{ const s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = ()=>fail(new Error('无法加载 ' + src)); document.head.appendChild(s); });
  libReady = js('/static/xterm.js').then(()=>js('/static/xterm-addon-fit.js')).catch(e=>{ libReady = null; throw e; });
  return libReady;
}

/* ---------------- 第一步：重新输入控制台密码，换取 60 秒一次性票据 ---------------- */
function open(server, opener){
  if(!server) return;
  const full = M.ME.term === 'full';
  const d = M.dialog({
    title: (full ? '打开终端 · ' : '只读命令行 · ') + server.name,
    html: `<form id="termAuth" autocomplete="off">
      <div class="callout ${full ? 'warn' : ''}">${server.ext
        ? '连接不在监控列表里的服务器。按所选方式登录（密码在终端里输入，平台不保存、不记录）；第一次连接需在终端里核对主机指纹并输入 yes。所有输入的命令都会写入操作日志，高危命令回车前需要再次确认。'
        : full
        ? `将以这台服务器的<b>监控连接账号</b>（多数为 root）登录，可执行任意命令。所有输入的命令都会写入操作日志，会话输出保存在服务器的 term_logs 目录；删除、关机、停止服务等高危命令回车前需要再次确认。`
        : '只读账号可执行查看类命令（如 uptime、df -h、ps aux、systemctl status、journalctl、docker ps、tail /var/log/…），不能修改服务器。每条命令都会写入操作日志。输入 help 查看可用命令。'}</div>
      <div class="field"><label for="termPw">请再次输入你的控制台登录密码</label>
        <input class="input" id="termPw" type="password" autocomplete="current-password" required></div>
      ${M.stepUpHtml()}
      <div class="form-err" id="termErr"></div></form>`,
    buttons: [{label:'取消'}, {label: full ? '连接' : '进入', cls:'primary', onClick:(dd, btn)=>submit(dd, btn)}],
  });
  const go = ()=>submit(d, d.body.closest('.modal').querySelector('.modal-foot .primary'));
  M.wireStepUp(d.body, go);
  d.body.querySelector('#termAuth').addEventListener('submit', e=>{ e.preventDefault(); go(); });
  d.body.querySelector('#termAuth').addEventListener('keydown', e=>{ if(e.key === 'Enter' && !e.isComposing){ e.preventDefault(); go(); } });
  loadLib().catch(()=>{});                               // 输入密码的同时预加载
  async function submit(dd, btn){
    const pw = dd.body.querySelector('#termPw'), err = dd.body.querySelector('#termErr'), code = dd.body.querySelector('#su_code');
    if(!pw.value){ pw.focus(); return; }
    if(code && !code.value.trim() && !dd.body.__assertion){ code.focus(); return; }
    if(btn) btn.disabled = true; err.textContent = '';
    try{
      const [r] = await Promise.all([M.api('/api/terminal/ticket', M.stepUpBody(dd.body, Object.assign(server.adhoc ? {adhoc: server.adhoc} : {server: server.id}, {password: pw.value}))), loadLib()]);
      pw.value = '';
      dd.close(true);
      start(server, r.ticket, r.mode, opener, r.who);
    }catch(e){
      if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; }
      err.textContent = e.message; if(code && /验证码|通行密钥/.test(e.message)){ code.value = ''; code.focus(); } else pw.select();
    }finally{ if(btn) btn.disabled = false; }
  }
}

/* ---------------- 终端窗口 ---------------- */
const T = {term:null, fit:null, ws:null, server:null, mode:'', state:'', ro:null, ro_obs:null, opener:null};

function setStatus(text, cls){
  const el = $('termStatus'); el.textContent = text; el.className = 'badge ' + (cls || 'muted');
}

function start(server, ticket, mode, opener, who){
  closeTerm(true);
  T.server = server; T.mode = mode; T.opener = opener;
  $('termTitle').textContent = server.name;
  $('termMode').textContent = mode === 'full' ? '完整终端' + (who ? ' · ' + who : '') : '只读命令';
  $('termMode').className = 'badge ' + (mode === 'full' ? 'warn' : 'info');
  $('termModal').hidden = false;
  M.pushLayer($('termModal'), ()=>closeTerm(), opener, true);
  const term = new window.Terminal({
    cursorBlink: true, fontSize: 13, scrollback: 5000, convertEol: mode !== 'full',
    fontFamily: 'Consolas, "Cascadia Mono", Menlo, "DejaVu Sans Mono", "Noto Sans Mono CJK SC", monospace',
    theme: {background:'#0b0f14', foreground:'#d6dde6', cursor:'#58a6ff', selectionBackground:'#264f78'},
  });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('termHost'));
  T.term = term; T.fit = fit;
  try{ fit.fit(); }catch(e){}
  term.focus();
  T.ro_obs = new ResizeObserver(()=>{ try{ fit.fit(); }catch(e){} });
  T.ro_obs.observe($('termHost'));
  term.onResize(sz=>send({t:'r', c:sz.cols, r:sz.rows}));
  if(mode === 'full') term.onData(d=>{ if(T.state === 'open' && !T.confirming) send({t:'i', d, line: /[\r\n]/.test(d) ? screenLine() : ''}); });
  else roInit();
  connect(ticket);
}

function connect(ticket){
  setStatus('连接中…', 'muted');
  T.state = 'connecting';
  const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/terminal/ws?ticket=' + encodeURIComponent(ticket));
  ws.binaryType = 'arraybuffer';
  T.ws = ws;
  ws.onopen = ()=>{ send({t:'hello', c:T.term.cols, r:T.term.rows}); };
  ws.onmessage = ev=>{
    if(ws !== T.ws) return;
    if(typeof ev.data !== 'string'){ T.term.write(new Uint8Array(ev.data)); return; }
    let m; try{ m = JSON.parse(ev.data); }catch(e){ return; }
    if(m.t === 'ready'){
      T.state = 'open'; setStatus('已连接', 'ok');
      if(T.mode === 'readonly'){ T.term.writeln('\x1b[36m' + tr(m.help) + '\x1b[0m'); roPrompt(); }
    }else if(m.t === 'confirm') confirmRisk(m);
    else if(m.t === 'busy'){ setStatus('执行中…', 'info'); }
    else if(m.t === 'done'){ setStatus('已连接', 'ok'); if(T.ro){ T.ro.busy = false; roPrompt(); } }
    else if(m.t === 'exit' || m.t === 'err'){ T.term.writeln('\r\n\x1b[33m[' + tr(m.msg) + ']\x1b[0m'); }
  };
  ws.onclose = ()=>{
    if(ws !== T.ws) return;
    const was = T.state; T.state = 'closed';
    setStatus('已断开', 'err');
    if(T.term) T.term.writeln('\r\n\x1b[90m' + tr('[连接已关闭。点“重新连接”需再次输入密码]') + '\x1b[0m');
    if(was === 'connecting') M.toast('终端连接失败：可能是票据过期，或 Nginx 未转发 WebSocket（见部署说明）', 'err');
  };
}
function send(obj){ if(T.ws && T.ws.readyState === 1) T.ws.send(JSON.stringify(obj)); }

/* 当前光标所在的整行（含自动换行的续行），供服务器在使用历史/补全时记录命令 */
function screenLine(){
  const b = T.term.buffer.active; let y = b.cursorY + b.baseY, s = '';
  let line = b.getLine(y);
  while(line && line.isWrapped && y > 0){ y--; line = b.getLine(y); }
  for(; ; y++){
    const l = b.getLine(y); if(!l) break;
    if(s && !l.isWrapped) break;
    s += l.translateToString(true);
  }
  return s.slice(0, 1000);
}

async function confirmRisk(m){
  T.confirming = true;
  const ok = await M.confirmDlg('确认执行高危命令',
    `<div class="callout danger">检测到：<b>${esc(m.why)}</b></div><pre class="code">${esc(m.line)}</pre>
     <p class="muted" style="font-size:12.5px">确认后命令会立即在 <b>${esc(T.server.name)}</b> 上执行，确认和取消都会记入操作日志。</p>`, '确认执行', true);
  T.confirming = false;
  send({t:'confirm', ok: !!ok});
  if(T.term) T.term.focus();
}

/* ---------------- 只读命令行：本地行编辑 ---------------- */
function roInit(){
  T.ro = {line:'', hist:[], hi:0, busy:false};
  T.term.onData(d=>{
    const r = T.ro; if(!r || T.state !== 'open') return;
    if(r.busy){ return; }
    if(d === '\x1b[A' || d === '\x1b[B'){
      if(!r.hist.length) return;
      r.hi = Math.max(0, Math.min(r.hist.length, r.hi + (d === '\x1b[A' ? -1 : 1)));
      roSet(r.hist[r.hi] || ''); return;
    }
    if(d.charCodeAt(0) === 27) return;                      // 其他方向键/功能键忽略
    for(const ch of d){
      if(ch === '\r' || ch === '\n'){
        T.term.write('\r\n');
        const cmd = r.line.trim(); r.line = '';
        if(cmd === 'clear'){ T.term.clear(); roPrompt(); return; }
        if(cmd){ if(r.hist[r.hist.length-1] !== cmd) r.hist.push(cmd); if(r.hist.length > 100) r.hist.shift(); }
        r.hi = r.hist.length;
        if(!cmd){ roPrompt(); return; }
        r.busy = true; send({t:'cmd', d:cmd}); return;         // 粘贴多行时只执行第一行
      }else if(ch === '\x7f' || ch === '\b'){
        if(r.line){ const last = [...r.line].pop(); r.line = [...r.line].slice(0,-1).join(''); T.term.write(wide(last) ? '\b\b  \b\b' : '\b \b'); }
      }else if(ch === '\x03'){ T.term.write('^C\r\n'); r.line = ''; roPrompt(); }
      else if(ch === '\x0c'){ T.term.clear(); roPrompt(); T.term.write(r.line); }
      else if(ch === '\x15'){ roSet(''); }
      else if(ch >= ' '){ r.line += ch; T.term.write(ch); }
    }
  });
}
function wide(ch){ const c = ch.codePointAt(0); return c >= 0x1100 && (c <= 0x115f || (c >= 0x2e80 && c <= 0xa4cf) || (c >= 0xac00 && c <= 0xd7a3) || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xfe30 && c <= 0xfe4f) || (c >= 0xff00 && c <= 0xff60) || (c >= 0xffe0 && c <= 0xffe6) || c >= 0x20000); }
function roPrompt(){ T.term.write('\x1b[32m' + M.ME.username + '@' + T.server.id + '\x1b[0m:\x1b[36m' + tr('只读') + '\x1b[0m$ '); }
function roSet(text){ T.term.write('\x1b[2K\r'); roPrompt(); T.ro.line = text; T.term.write(text); }

function closeTerm(silent){
  if(!T.term) return;
  const ws = T.ws; T.ws = null; T.state = '';
  if(ws){ try{ ws.close(); }catch(e){} }
  if(T.ro_obs) T.ro_obs.disconnect();
  try{ T.term.dispose(); }catch(e){}
  T.term = null; T.fit = null; T.ro = null; T.confirming = false;
  $('termHost').innerHTML = '';
  $('termModal').hidden = true;
  M.popLayer($('termModal'));
}

$('termClose').addEventListener('click', ()=>closeTerm());
$('termReconnect').addEventListener('click', ()=>{ const s = T.server, o = T.opener; closeTerm(true); open(s, o); });
$('termFont').addEventListener('click', ()=>{ if(!T.term) return; const f = T.term.options.fontSize; T.term.options.fontSize = f >= 17 ? 12 : f + 1; try{ T.fit.fit(); }catch(e){} T.term.focus(); });
window.addEventListener('beforeunload', ()=>{ if(T.ws) try{ T.ws.close(); }catch(e){} });

window.MonTerm = {open, close: closeTerm};

/* ---------------- v2.8 侧边栏“终端”页：选服务器 → 连接 ---------------- */
const TP = {el:null, q:''};
const LAST_KEY = 'monitor_term_last';
function lastSid(){ try{ return localStorage.getItem(LAST_KEY) || ''; }catch(e){ return ''; } }
const _open = open;
window.MonTerm.open = (server, opener)=>{ if(server && server.id !== 'ext:adhoc'){ try{ localStorage.setItem(LAST_KEY, server.id); }catch(e){} } _open(server, opener); renderList(); renderExt(); };
M.views.terminal = {
  async enter(el){
    TP.el = el;
    if(!el.__init){
      el.__init = true;
      el.addEventListener('click', e=>{
        const b = e.target.closest('[data-connect]');
        if(b){ const s = (M.latest() || {})[b.dataset.connect]; if(s) window.MonTerm.open(s, b); return; }
        if(e.target.closest('[data-reload]')){ reloadList(); loadExt(); return; }
        const x = e.target.closest('[data-ext-connect],[data-ext-edit],[data-ext-del],[data-ext-forget],[data-ext-add],[data-ext-adhoc]');
        if(x) extAction(x);
      });
      el.addEventListener('input', e=>{ if(e.target.id === 'tpSearch'){ TP.q = e.target.value.trim().toLowerCase(); renderList(); renderExt(); } });
      el.addEventListener('keydown', e=>{
        if(e.target.id === 'tpSearch' && e.key === 'Enter'){ const first = el.querySelector('[data-connect]'); if(first) first.click(); }
      });
    }
    if(!Object.keys(M.latest() || {}).length) await M.refresh().catch(()=>{});
    render();
  }
};
/* ---- 其他服务器（未监控）：保存的列表 + 临时连接 ---- */
const EXT = {hosts:[], pub:'', jumps:[]};
async function loadExt(){
  const box = TP.el && TP.el.querySelector('#tpExt'); if(!box) return;
  try{ const r = await M.api('/api/admin/term-hosts'); EXT.hosts = r.hosts; EXT.pub = r.public_key; EXT.jumps = r.jumps; }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } box.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
  renderExt();
}
function extObj(h){ return {id:'ext:' + h.id, name: h.name, ext: true}; }
function renderExt(){
  const box = TP.el && TP.el.querySelector('#tpExt'); if(!box) return;
  const last = lastSid(), q = TP.q;
  const list = EXT.hosts.filter(h=>!q || (h.name + ' ' + h.host + ' ' + h.user + ' ' + (h.note || '')).toLowerCase().includes(q))
    .sort((a,b)=>(('ext:' + b.id) === last) - (('ext:' + a.id) === last) || a.name.localeCompare(b.name));
  box.innerHTML = list.length ? `<table class="tbl"><thead><tr><th>名称</th><th>地址</th><th>登录方式</th><th>备注</th><th></th></tr></thead><tbody>
    ${list.map(h=>`<tr>
      <td data-l="名称"><b>${esc(h.name)}</b>${'ext:' + h.id === last ? ' <span class="badge info">上次连接</span>' : ''}</td>
      <td data-l="地址" class="mono">${esc(h.user)}@${esc(h.host)}:${h.port}${h.jump ? `<span class="sub">经跳板 ${esc(h.jump)}</span>` : ''}</td>
      <td data-l="登录方式">${h.auth === 'key' ? '监控密钥' : '密码（在终端里输入）'}</td>
      <td data-l="备注">${esc(h.note || '')}</td>
      <td class="actions"><button type="button" class="btn sm primary" data-ext-connect="${h.id}">${window.I18N && window.I18N.lang === 'en' ? 'Connect' : '连接'}</button>
        <button type="button" class="btn sm" data-ext-edit="${h.id}">编辑</button>
        <button type="button" class="btn sm" data-ext-forget="${h.id}" title="对方重装系统或更换主机密钥后使用">清除指纹</button>
        <button type="button" class="btn sm danger" data-ext-del="${h.id}">删除</button></td></tr>`).join('')}
    </tbody></table>` : `<div class="empty">${q ? '没有符合条件的服务器' : '还没有添加。点“＋ 添加”保存常用服务器，或用“临时连接”连一次。'}</div>`;
}
async function extAction(b){
  const d = b.dataset, find = id => EXT.hosts.find(h=>h.id === id);
  if(d.extConnect){ const h = find(d.extConnect); if(h) window.MonTerm.open(extObj(h), b); return; }
  if(d.extEdit){ extForm(find(d.extEdit), false); return; }
  if(b.hasAttribute('data-ext-add')){ extForm(null, false); return; }
  if(b.hasAttribute('data-ext-adhoc')){ extForm(null, true); return; }
  if(d.extDel){
    const h = find(d.extDel); if(!h) return;
    if(!await M.confirmDlg('删除服务器', `从列表中删除“${esc(h.name)}”？不影响对方服务器。`, '删除', true)) return;
    try{ await M.api(`/api/admin/term-hosts/${h.id}/delete`, {}); M.toast('已删除'); }catch(e){ M.toast(e.message, 'err'); }
    loadExt(); return;
  }
  if(d.extForget){
    const h = find(d.extForget); if(!h) return;
    if(!await M.confirmDlg('清除主机指纹', `将删除已保存的 <b class="mono">${esc(h.host)}:${h.port}</b> 主机指纹，下次连接时在终端里重新确认。<br>只有在你确认对方重装过系统或更换过 SSH 主机密钥时才这样做。`, '清除', true)) return;
    try{ const r = await M.api('/api/admin/term-hosts/forget-key', h); M.toast(r.removed ? '已清除' : '没有保存过该主机的指纹'); }
    catch(e){ M.toast(e.message, 'err'); }
  }
}
function extForm(h, adhoc){
  const v = h || {name:'', host:'', port:22, user:'root', auth:'password', jump:'', note:''};
  const html = `<form id="extForm" autocomplete="off">
    <div class="row2">
      <div class="field"><label for="x_host">地址</label><input class="input mono" id="x_host" value="${esc(v.host)}" placeholder="域名或 IP"></div>
      <div class="field"><label for="x_port">SSH 端口</label><input class="input" id="x_port" type="number" min="1" max="65535" value="${v.port}"></div>
    </div>
    <div class="row2">
      <div class="field"><label for="x_user">登录账号</label><input class="input mono" id="x_user" value="${esc(v.user)}"></div>
      <div class="field"><label for="x_name">名称（便于区分）</label><input class="input" id="x_name" maxlength="40" value="${esc(v.name)}" placeholder="如 客户测试机"></div>
    </div>
    <div class="field"><label>登录方式</label>
      <label class="check"><input type="radio" name="x_auth" value="password" ${v.auth !== 'key' ? 'checked' : ''}> 密码：连接后在终端里输入，平台不保存、不记录</label>
      <label class="check"><input type="radio" name="x_auth" value="key" ${v.auth === 'key' ? 'checked' : ''}> 监控密钥：需先把下面的监控公钥加到对方账号的 <span class="mono">~/.ssh/authorized_keys</span></label>
      <textarea class="input mono" rows="2" readonly style="margin-top:4px">${esc(EXT.pub)}</textarea></div>
    <div class="field"><label for="x_jump">跳板机（可选）</label><input class="input mono" id="x_jump" list="x_jumps" value="${esc(v.jump || '')}" placeholder="账号@地址:端口，没有就留空">
      <datalist id="x_jumps">${EXT.jumps.map(j=>`<option value="${esc(j)}">`).join('')}</datalist>
      <span class="hint">对方没有公网时经跳板机连接；跳板机须是监控列表里已信任指纹、可用监控密钥登录的服务器</span></div>
    ${adhoc ? '' : `<div class="field"><label for="x_note">备注</label><input class="input" id="x_note" maxlength="200" value="${esc(v.note || '')}" placeholder="如 使用人、用途"></div>`}
    ${adhoc ? '<label class="check"><input type="checkbox" id="x_save"> 同时保存到列表</label>' : ''}
    <div class="callout" style="margin-top:8px">第一次连接时终端会显示对方的主机指纹，核对无误后输入 <b class="mono">yes</b>；指纹变了 ssh 会拒绝连接（可点“清除指纹”后重连）。连接、命令都会写入操作日志。</div>
    <div class="form-err" id="x_err"></div></form>`;
  const d = M.dialog({title: adhoc ? '临时连接其他服务器' : (h ? '编辑服务器：' + h.name : '添加其他服务器'), wide: true, html,
    buttons:[{label:'取消'}, {label: adhoc ? '连接' : '保存', cls:'primary', onClick:(dd, btn)=>submit(dd, btn)}]});
  d.body.querySelector('#extForm').addEventListener('keydown', e=>{ if(e.key === 'Enter' && !e.isComposing && e.target.tagName !== 'TEXTAREA'){ e.preventDefault(); submit(d, null); } });
  async function submit(dd, btn){
    const g = s => dd.body.querySelector(s), err = g('#x_err');
    const body = {id: h ? h.id : '', host: g('#x_host').value.trim(), port: +g('#x_port').value || 22, user: g('#x_user').value.trim(),
      name: g('#x_name').value.trim(), auth: dd.body.querySelector('input[name=x_auth]:checked').value, jump: g('#x_jump').value.trim(),
      note: g('#x_note') ? g('#x_note').value.trim() : ''};
    if(!body.host){ err.textContent = '请填写地址'; g('#x_host').focus(); return; }
    if(!body.name) body.name = body.host;
    err.textContent = ''; if(btn) btn.disabled = true;
    try{
      let saved = null;
      if(!adhoc || g('#x_save').checked){ saved = (await M.api('/api/admin/term-hosts', body)).host; }
      dd.close(true);
      if(adhoc){ window.MonTerm.open(saved ? extObj(saved) : {id:'ext:adhoc', name: body.name, ext: true, adhoc: body}, TP.el.querySelector('[data-ext-adhoc]')); }
      else M.toast('已保存');
      loadExt();
    }catch(e){ if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; } err.textContent = e.message; }
    finally{ if(btn) btn.disabled = false; }
  }
}

async function reloadList(){ await M.refresh().catch(()=>{}); renderList(); }
function render(){
  const el = TP.el, mode = M.ME.term;
  if(!mode){
    el.innerHTML = `<div class="section-head"><h2>终端</h2></div>
      <div class="callout warn">网页终端未开启${M.isAdmin() ? '。在“告警与通知 → 网页终端”中开启（可设开启时长和来源 IP 白名单），保存后回到本页。' : '，请联系管理员开启。'}</div>
      ${M.isAdmin() ? '<a class="btn primary" href="#/settings">去开启</a>' : ''}`;
    return;
  }
  el.innerHTML = `<div class="section-head"><h2>${mode === 'full' ? '终端' : '只读命令行'}</h2>
      <div class="tools"><input class="input search" id="tpSearch" type="search" placeholder="搜索服务器（回车连接第一台）" aria-label="搜索服务器" value="${esc(TP.q)}">
      <button type="button" class="btn" data-reload>刷新</button></div></div>
    <div class="callout ${mode === 'full' ? 'warn' : ''}">${mode === 'full'
      ? '选择服务器后点“连接”，以该服务器的<b>监控连接账号</b>（多数为 root）登录，可执行任意命令。连接前需再次输入控制台密码（和验证码）；所有命令写入操作日志，删除、关机、停止服务等高危命令回车前需要确认。'
      : '只读命令行：可执行查看类命令（如 uptime、df -h、ps aux、systemctl status、journalctl、docker ps、tail /var/log/…），不能修改服务器。连接前需再次输入控制台密码；每条命令写入操作日志。'}</div>
    <div class="panel table-wrap" id="tpList"></div>
    ${mode === 'full' && M.isAdmin() ? `<div class="section" style="margin-top:22px"><div class="section-head"><h2>其他服务器（未监控）</h2>
        <span class="muted" style="font-size:12px">不在监控列表里的服务器，只用于终端连接，不采集、不告警</span>
        <div class="tools"><button type="button" class="btn" data-ext-adhoc>临时连接</button><button type="button" class="btn primary" data-ext-add>＋ 添加</button></div></div>
      <div class="panel table-wrap" id="tpExt"></div></div>` : ''}`;
  renderList();
  if(mode === 'full' && M.isAdmin()) loadExt();
  const s = el.querySelector('#tpSearch'); if(s && !M.isTouch) s.focus();
}
function renderList(){
  const box = TP.el && TP.el.querySelector('#tpList'); if(!box) return;
  const last = lastSid(), all = M.latest() || {};
  const list = Object.values(all).sort((a,b)=>(b.id === last) - (a.id === last) || (a.sort - b.sort) || a.id.localeCompare(b.id))
    .filter(s=>s.conn_type !== 'snmp' && (s.conn_type !== 'windows' || M.ME.term === 'full'))
    .filter(s=>!TP.q || (s.name + ' ' + s.id + ' ' + ((s.data || {}).os || '') + ' ' + ((s.data || {}).hostname || '')).toLowerCase().includes(TP.q));
  box.innerHTML = list.length ? `<table class="tbl"><thead><tr><th>服务器</th><th>状态</th><th>系统</th><th>主机名</th><th></th></tr></thead><tbody>
    ${list.map(s=>{ const st = M.serverStatus(s), d = s.data || {};
      return `<tr>
        <td data-l="服务器"><b>${esc(s.name)}</b><span class="sub mono">${esc(s.id)}</span>${s.id === last ? ' <span class="badge info">上次连接</span>' : ''}</td>
        <td data-l="状态"><span class="badge ${st.cls}">${st.label}</span></td>
        <td data-l="系统">${esc(d.os || '--')}</td>
        <td data-l="主机名" class="mono">${esc(d.hostname || '--')}</td>
        <td class="actions"><button type="button" class="btn sm primary" data-connect="${esc(s.id)}">${window.I18N && window.I18N.lang === 'en' ? 'Connect' : '连接'}</button></td></tr>`; }).join('')}
    </tbody></table>` : `<div class="empty">${TP.q ? '没有符合条件的服务器' : '还没有监控中的服务器'}</div>`;
}
})();
