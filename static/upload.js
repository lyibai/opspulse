/* =====================================================================
 * 文件上传 · v2.7（管理员）
 *   选文件 → 选目标服务器（可多台）和目录 → 再次验证 → 分片上传到监控服务器 → 经 SSH 推送到各服务器并校验 SHA-256
 *   分片 < 1 MB，Nginx 默认上传限制下即可使用。全部记入操作日志。
 * ===================================================================== */
(function(){
'use strict';
const M = window.Mon;
if(!M) return;
const esc = M.esc;
const U = {el:null, cfg:null, file:null, busy:false, abort:false, timer:null, pre:null};
const fmtSize = n => n >= 1073741824 ? (n/1073741824).toFixed(2)+' GB' : n >= 1048576 ? (n/1048576).toFixed(1)+' MB' : n >= 1024 ? (n/1024).toFixed(0)+' KB' : n+' B';
const ST = {
  uploading:['info','上传中'], transferring:['info','传输中'], done:['ok','完成'], partial:['warn','部分失败'], failed:['err','失败'],
  cancelled:['muted','已取消'], waiting:['muted','等待'], running:['info','传输中'],
};
const QUICK_DIRS = ['/root/uploads', '/tmp', '/opt', '/usr/local/src', '/www/server', '~/uploads'];

M.views.uploads = {
  async enter(el, params){
    U.el = el;
    U.pre = params.get('server') || U.pre;
    if(!el.__init){ el.__init = true; build(el); }
    await load();
  }
};

function build(el){
  el.innerHTML = `
    <div class="section"><div class="section-head"><h2>上传文件到服务器</h2></div>
      <div class="panel panel-pad up-form">
        <label class="drop" id="upDrop" tabindex="0">
          <input type="file" id="upFile" hidden>
          <span class="drop-icon">⇪</span>
          <span id="upFileText">点击选择文件，或把文件拖到这里</span>
          <span class="hint" id="upLimit"></span>
        </label>
        <div class="field"><label>目标服务器（可多选）<span class="muted" id="upSelN" style="font-weight:normal;margin-left:6px"></span></label>
          <div class="list-tools" id="upSrvTools" style="margin-bottom:6px"><input class="input sm" id="upSrvQ" type="search" placeholder="搜索服务器名称、ID" aria-label="搜索目标服务器">
            <button type="button" class="btn sm" id="upSrvAll">全选显示的</button><button type="button" class="btn sm ghost" id="upSrvNone">清空</button></div>
          <div class="up-servers" id="upServers"></div></div>
        <div class="field"><label for="upDir">目标目录</label><input class="input mono" id="upDir" autocomplete="off" spellcheck="false">
          <div class="up-chips" id="upChips">${QUICK_DIRS.map(d=>`<button type="button" class="btn sm" data-dir="${esc(d)}">${esc(d)}</button>`).join('')}</div>
          <span class="hint">目录不存在会自动创建；~/ 表示目标服务器登录账号的主目录。系统目录（/etc、/boot、/usr/bin、/var/lib、.ssh 等）不允许上传，请用终端按变更流程操作。</span></div>
        <label class="check"><input type="checkbox" id="upOverwrite"> 覆盖同名文件（原文件自动备份为 .bak.时间戳）</label>
        <label class="check"><input type="checkbox" id="upExec"> 设为可执行（755，适用于脚本、安装程序）</label>
        <div class="up-progress" id="upProgress" hidden>
          <div class="bar"><i id="upBar"></i></div>
          <span id="upProgText"></span>
        </div>
        <div class="btn-group" style="margin-top:6px">
          <button type="button" class="btn primary" id="upGo">上传</button>
          <button type="button" class="btn" id="upStop" hidden>取消上传</button>
          <span class="form-err" id="upErr"></span>
        </div>
        <p class="muted" style="font-size:12px;margin:6px 0 0">文件先分片传到监控服务器暂存，再经 SSH 推送到各目标服务器，并比对 SHA-256。上传前需再次验证身份；验证后 10 分钟内不再重复验证。暂存文件在全部成功后删除，失败的保留 24 小时以便重试。所有上传记入操作日志。</p>
      </div></div>
    <div class="section"><div class="section-head"><h2>上传记录</h2><span class="badge muted" id="upCount"></span></div>
      <div class="panel table-wrap" id="upList"></div></div>`;
  const q = s => el.querySelector(s);
  const file = q('#upFile'), drop = q('#upDrop');
  file.addEventListener('change', ()=>pick(file.files[0]));
  drop.addEventListener('keydown', e=>{ if(e.key === 'Enter' || e.key === ' '){ e.preventDefault(); file.click(); } });
  ['dragenter','dragover'].forEach(ev=>drop.addEventListener(ev, e=>{ e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave','drop'].forEach(ev=>drop.addEventListener(ev, e=>{ e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e=>{ const f = e.dataTransfer && e.dataTransfer.files[0]; if(f) pick(f); });
  q('#upChips').addEventListener('click', e=>{ const b = e.target.closest('[data-dir]'); if(b) q('#upDir').value = b.dataset.dir; });
  q('#upGo').addEventListener('click', start);
  q('#upStop').addEventListener('click', ()=>{ U.abort = true; });
  q('#upList').addEventListener('click', onListClick);
  // 2.52.1：目标服务器多时可搜索、全选当前显示的、清空；显示已选数量
  const srvSync = ()=>{ const n = q('#upServers').querySelectorAll('input:checked').length; q('#upSelN').textContent = n ? `已选 ${n} 台` : ''; };
  q('#upServers').addEventListener('change', srvSync);
  q('#upSrvQ').addEventListener('input', ()=>{ const v = q('#upSrvQ').value.trim().toLowerCase();
    q('#upServers').querySelectorAll('label.check').forEach(l=>{ l.hidden = !!v && !l.textContent.toLowerCase().includes(v); }); });
  q('#upSrvAll').addEventListener('click', ()=>{ q('#upServers').querySelectorAll('label.check:not([hidden]) input').forEach(c=>{ c.checked = true; }); srvSync(); });
  q('#upSrvNone').addEventListener('click', ()=>{ q('#upServers').querySelectorAll('input').forEach(c=>{ c.checked = false; }); srvSync(); });
  U.srvSync = srvSync;
}
function pick(f){
  if(!f) return;
  U.file = f;
  const q = s => U.el.querySelector(s);
  q('#upFileText').innerHTML = `<b>${esc(f.name)}</b> · ${fmtSize(f.size)}`;
  q('#upErr').textContent = U.cfg && f.size > U.cfg.max_size ? '文件过大' : '';
}

async function load(){
  let r;
  try{ r = await M.api('/api/admin/uploads'); }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } M.toast(e.message, 'err'); return; }
  U.cfg = r;
  const q = s => U.el.querySelector(s);
  q('#upLimit').textContent = '单个文件最多 ' + fmtSize(r.max_size);
  if(!q('#upDir').value) q('#upDir').value = r.default_dir;
  const box = q('#upServers'), checked = new Set([...box.querySelectorAll('input:checked')].map(c=>c.value));
  if(U.pre){ checked.add(U.pre); U.pre = null; }
  box.innerHTML = r.servers.length ? r.servers.map(s=>`<label class="check"><input type="checkbox" value="${esc(s.id)}" ${checked.has(s.id) ? 'checked' : ''}>
      ${esc(s.name)} <span class="sub mono">${esc(s.local ? 'root@本机' : s.user + '@' + s.id)}</span></label>`).join('')
    : '<span class="muted">没有启用的服务器</span>';
  q('#upSrvTools').hidden = r.servers.length < 6;
  const sv = q('#upSrvQ').value.trim().toLowerCase();
  if(sv) box.querySelectorAll('label.check').forEach(l=>{ l.hidden = !l.textContent.toLowerCase().includes(sv); });
  if(U.srvSync) U.srvSync();
  renderList();
  if(r.uploads.some(x=>x.status === 'transferring')) schedule();
}
function schedule(){
  clearTimeout(U.timer);
  U.timer = setTimeout(()=>{ if(U.el && !U.el.hidden && !U.busy) load(); }, 2000);
}
function renderList(){
  const list = U.cfg.uploads, q = s => U.el.querySelector(s);
  q('#upCount').textContent = list.length + ' 条';
  q('#upList').innerHTML = list.length ? `<table class="tbl stack"><thead><tr><th>时间</th><th>文件</th><th>目标</th><th>状态</th><th>操作人</th><th></th></tr></thead><tbody>
    ${list.map(u=>{ const st = ST[u.status] || ['muted', u.status];
      return `<tr>
        <td data-l="时间" class="nowrap">${esc(M.fmtFull(u.created_at))}</td>
        <td data-l="文件"><b data-i18n-skip>${esc(u.filename)}</b><span class="sub">${fmtSize(u.size)}${u.mode === '755' ? ' · 755' : ''}${u.overwrite ? ' · 覆盖' : ''}</span>
          ${u.sha256 ? `<span class="sub mono" title="SHA-256">${esc(u.sha256.slice(0,16))}… <button type="button" class="link-btn" data-copy="${esc(u.sha256)}">复制</button></span>` : ''}</td>
        <td data-l="目标">${u.targets.map(t=>{ const s2 = ST[t.status] || ['muted', t.status];
          return `<div class="up-t"><span class="badge ${s2[0]}">${s2[1]}</span> ${esc(t.server_name)}
            <span class="sub mono">${esc(t.path || u.dir)}</span>${t.backup ? `<span class="sub">原文件已备份：<span class="mono">${esc(t.backup)}</span></span>` : ''}
            ${t.message ? `<span class="sub err-t">${esc(t.message)}</span>` : ''}</div>`; }).join('')}</td>
        <td data-l="状态"><span class="badge ${st[0]}">${st[1]}</span>${u.status === 'uploading' && u.received < u.size ? `<span class="sub">${Math.floor(u.received*100/u.size)}%</span>` : ''}</td>
        <td data-l="操作人">${esc(u.username)}</td>
        <td class="actions">${(u.status === 'failed' || u.status === 'partial') && u.staged ? `<button type="button" class="btn sm" data-retry="${u.id}">重试失败的</button>` : ''}
          ${['uploading','failed','partial'].includes(u.status) && !(U.busy && U.cur === u.id) ? `<button type="button" class="btn sm" data-cancel="${u.id}">${u.status === 'uploading' ? '取消' : '清除暂存'}</button>` : ''}</td>
      </tr>`; }).join('')}</tbody></table>` : '<div class="empty">尚无记录</div>';
}

/* ---------------- 再次验证 ---------------- */
function verify(title){
  return new Promise(resolve=>{
    if(U.cfg.stepup_ok){ resolve({}); return; }
    let done = false;
    const html = `<p>上传会把文件写入目标服务器，需要再次验证身份。验证后 10 分钟内不再重复验证。</p>
      ${M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="up_pw">请再次输入你的控制台登录密码</label>
        <input class="input" id="up_pw" type="password" autocomplete="current-password"></div>`}`;
    const d = M.dialog({title, html, onClose:()=>{ if(!done) resolve(null); }, buttons:[
      {label:'取消'}, {label:'继续', cls:'primary', onClick:dd=>go(dd)}]});
    const go = dd=>{
      const pw = dd.body.querySelector('#up_pw'), code = dd.body.querySelector('#su_code'), body = {};
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; }
      else{ if(code && !code.value.trim() && !dd.body.__assertion){ code.focus(); return; } M.stepUpBody(dd.body, body); }
      done = true; dd.close(true); resolve(body);
    };
    if(M.ME.mfa) M.wireStepUp(d.body, ()=>go(d));
    d.body.addEventListener('keydown', e=>{ if(e.key === 'Enter' && !e.isComposing){ e.preventDefault(); go(d); } });
  });
}

/* ---------------- 上传 ---------------- */
async function start(){
  const q = s => U.el.querySelector(s), err = q('#upErr');
  err.textContent = '';
  if(U.busy) return;
  const f = U.file;
  const targets = [...q('#upServers').querySelectorAll('input:checked')].map(c=>c.value);
  if(!f){ err.textContent = '请先选择文件'; return; }
  if(!targets.length){ err.textContent = '请选择目标服务器'; return; }
  if(f.size > U.cfg.max_size){ err.textContent = '文件过大：单个文件最多 ' + fmtSize(U.cfg.max_size); return; }
  const auth = await verify('上传文件');
  if(!auth) return;
  const body = Object.assign({filename: f.name, size: f.size, targets, dir: q('#upDir').value.trim(),
    overwrite: q('#upOverwrite').checked, exec: q('#upExec').checked}, auth);
  setBusy(true, '正在检查目标服务器…');
  let r;
  try{ r = await M.api('/api/admin/uploads', body); U.cfg.stepup_ok = true; }
  catch(e){ setBusy(false); if(e instanceof M.AuthError){ M.handleError(e); return; } err.textContent = e.message;
    if(e.status === 403) U.cfg.stepup_ok = false; return; }
  U.cur = r.id;
  const chunk = r.chunk, t0 = Date.now();
  let off = 0;
  try{
    while(off < f.size){
      if(U.abort) throw new Error('已取消');
      const end = Math.min(f.size, off + chunk);
      off = await sendChunk(r.id, off, f.slice(off, end));
      const sec = (Date.now() - t0) / 1000, speed = off / Math.max(sec, 0.1);
      progress(off / f.size, `${fmtSize(off)} / ${fmtSize(f.size)} · ${fmtSize(speed)}/s · 剩余约 ${Math.ceil((f.size - off) / Math.max(speed, 1))} 秒`);
    }
    progress(1, '计算校验值并推送到目标服务器…');
    const fin = await M.api(`/api/admin/uploads/${r.id}/finish`, {});
    M.toast('已上传到监控服务器，正在推送到目标服务器（SHA-256 ' + fin.sha256.slice(0,12) + '…）');
    U.file = null; q('#upFile').value = ''; q('#upFileText').textContent = '点击选择文件，或把文件拖到这里';
  }catch(e){
    if(e instanceof M.AuthError){ setBusy(false); M.handleError(e); return; }
    err.textContent = e.message;
    try{ await M.api(`/api/admin/uploads/${r.id}/cancel`, {}); }catch(e2){}
  }finally{ setBusy(false); }
  await load();
}
async function sendChunk(id, off, blob){
  let last;
  for(let i = 0; i < 4; i++){                               // 网络中断 / 5xx 重试 3 次；4xx 直接报错
    try{
      const res = await fetch(`/api/admin/uploads/${id}/chunk?offset=${off}`, {method:'POST', credentials:'same-origin', cache:'no-store',
        headers:{'X-Requested-With':'monitor', 'Content-Type':'application/octet-stream'}, body: blob});
      if(res.status === 401) throw new M.AuthError('unauthorized');
      let data = {}; try{ data = await res.json(); }catch(e){}
      if(res.ok) return data.received;
      last = new Error(data.error || ('HTTP ' + res.status));
      if(res.status < 500 && res.status !== 429){ last.fatal = true; throw last; }
    }catch(e){
      if(e instanceof M.AuthError || e.fatal) throw e;
      last = e;
    }
    if(U.abort) throw new Error('已取消');
    await new Promise(r=>setTimeout(r, 1000 * (i + 1)));
  }
  throw last || new Error('上传失败');
}
function setBusy(on, text){
  U.busy = on; U.abort = false;
  const q = s => U.el.querySelector(s);
  q('#upGo').disabled = on; q('#upStop').hidden = !on; q('#upProgress').hidden = !on;
  if(on) progress(0, text || '');
}
function progress(frac, text){
  const q = s => U.el.querySelector(s);
  q('#upBar').style.width = Math.round(frac * 100) + '%';
  q('#upProgText').textContent = text;
}

async function onListClick(e){
  const b = e.target.closest('[data-retry],[data-cancel],[data-copy]');
  if(!b) return;
  if(b.dataset.copy){ await M.copyText(b.dataset.copy); return; }
  b.disabled = true;
  try{
    if(b.dataset.retry){
      const auth = await verify('重试上传'); if(!auth){ b.disabled = false; return; }
      await M.api(`/api/admin/uploads/${b.dataset.retry}/retry`, auth); U.cfg.stepup_ok = true;
    }else{
      if(!await M.confirmDlg('取消上传', '取消这个上传并删除监控服务器上的暂存文件？', '确定', true)){ b.disabled = false; return; }
      await M.api(`/api/admin/uploads/${b.dataset.cancel}/cancel`, {});
    }
  }catch(err){ if(err instanceof M.AuthError){ M.handleError(err); return; } M.toast(err.message, 'err'); }
  await load();
}
window.addEventListener('hashchange', ()=>{ if(!/^#\/uploads/.test(location.hash)) clearTimeout(U.timer); });
})();
