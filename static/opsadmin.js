'use strict';
/* =====================================================================
 * 服务器监控中心 · 系统设置里的三块运维功能（1.12）
 *   系统升级  #/system → 系统升级   离线包上传 / 验签 / 预检 / 应用 / 回滚 / 在线检查与下载
 *   对外 API  #/system → 对外 API   总开关、来源限制、限速、令牌、接口目录、OpenAPI
 *   获取支持  #/system → 获取支持   故障日志与运行信息打包下载，发给厂商排查
 * 依赖 app.js 暴露的 window.Mon。权限以后端校验为准，这里只是界面。
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const OPS = {el:null, s:null, api:null, cat:null, timer:null};

function authFail(e){ if(e instanceof M.AuthError){ M.handleError(e); return true; } return false; }
async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(!authFail(e)) M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}
function ago(ts){
  if(!ts) return '从未';
  const d = M.nowSec() - ts;
  if(d < 60) return '刚刚';
  if(d < 3600) return Math.floor(d/60) + ' 分钟前';
  if(d < 86400) return Math.floor(d/3600) + ' 小时前';
  return Math.floor(d/86400) + ' 天前';
}
function size(n){
  n = Number(n||0);
  if(n > 1048576) return (n/1048576).toFixed(1) + ' MB';
  if(n > 1024) return Math.round(n/1024) + ' KB';
  return n + ' B';
}

/* 敏感操作确认：有二次验证时输验证码，否则输控制台密码；extra 可插入额外表单 */
function verifyDialog(title, text, okLabel, onOk, extra){
  const html = `<p style="margin:0 0 10px">${text}</p>
    ${extra && extra.html ? extra.html : ''}
    ${M.ME.mfa ? '' : '<div class="field"><label for="ops_pw">控制台密码</label><input class="input" id="ops_pw" type="password" autocomplete="current-password"></div>'}
    ${M.stepUpHtml()}
    <div class="form-err" id="ops_err"></div>`;
  const d = M.dialog({title, html, buttons:[{label:'取消'}, {label:okLabel || '确认', cls:'primary', onClick: async (dd, btn)=>{
    const body = {};
    if(extra && extra.collect) Object.assign(body, extra.collect(dd.body));
    if(!M.ME.mfa){
      const p = dd.body.querySelector('#ops_pw'); body.password = p ? p.value : '';
    }
    M.stepUpBody(dd.body, body);
    btn.disabled = true;
    try{
      await onOk(body);
      dd.close();
    }catch(e){
      if(!authFail(e)) dd.body.querySelector('#ops_err').textContent = e.message;
    }finally{ btn.disabled = false; }
  }}]});
  if(M.ME.mfa){
    M.wireStepUp(d.body, ()=>{
      const ok = [...document.querySelectorAll('#dlgFoot .btn')].find(b=>b.classList.contains('primary'));
      if(ok) ok.click();
    });
  }
}

/* ============================== 系统升级 ============================== */
function upgradeHtml(){
  const s = OPS.s || {}, last = s.last || {}, set = s.settings || {};
  const stateBadge = {
    running: '<span class="badge warn">执行中</span>',
    done: '<span class="badge ok">已完成</span>',
    failed: '<span class="badge err">失败</span>',
    verified: '<span class="badge info">已校验待应用</span>',
    rolling_back: '<span class="badge warn">回滚中</span>',
  }[last.state] || '<span class="badge muted">空闲</span>';
  const bks = (s.backups||[]).filter(b=>/^code-/.test(b.name));
  return `<div class="section"><div class="section-head"><h2>系统升级</h2>${stateBadge}
      <div class="tools"><button class="btn sm" type="button" id="upg_reload">刷新状态</button></div></div>
    <div class="panel panel-pad">
      <div class="row2" style="grid-template-columns:1fr 1fr">
        <div class="field"><label>当前版本</label><div class="mono">${esc(s.current||'')} · ${esc(s.line||'')}</div>
          <span class="hint">Python ${esc(s.python||'')}${last.now ? ' · 最近执行后版本 ' + esc(last.now) : ''}</span></div>
        <div class="field"><label>最近一次升级</label>
          <div>${last.at || last.started ? esc(M.fmtDate(last.started || last.at)) + ' · ' + esc(last.message || '') : '<span class="muted">还没有执行过升级</span>'}</div>
          ${last.log ? `<a class="hint" href="#" id="upg_log_show">查看执行日志</a>` : ''}</div>
      </div>
      <p class="muted" style="font-size:12px;margin:6px 0">升级包是一个完整代码包（tar.gz + manifest.json + manifest.sig），平台会先校验签名与每个文件的 sha256，
        再备份数据库与代码，最后调用安装脚本完成替换并重启服务。包内脚本不会被执行。</p>
      <div class="row2" style="grid-template-columns:1.4fr 1fr;align-items:end">
        <div class="field"><label for="upg_file">上传离线升级包（.tar.gz）</label>
          <input class="input" type="file" id="upg_file" accept=".gz,.tgz,application/gzip">
          <span class="hint">上传后先只做校验和预检，不会立即安装</span></div>
        <div class="field"><label>&nbsp;</label><button class="btn" type="button" id="upg_upload">上传并校验</button></div>
      </div>
      <div id="upg_result"></div>
      <div id="upg_precheck"></div>
      <div class="btn-group" style="margin-top:10px">
        <button class="btn primary" type="button" id="upg_apply" disabled>应用升级（需再次验证）</button>
        <button class="btn" type="button" id="upg_check">检查在线升级</button>
      </div>
      <div class="callout warn" style="margin-top:10px">升级期间服务会重启，监控采集中断约 10~60 秒。建议先在“告警历史与维护”安排维护窗口。
        升级失败时可用下方代码备份回滚（数据库备份在 <span class="mono">backups/db-*.sqlite</span>）。</div>
      <details style="margin-top:10px"><summary>代码备份与回滚（最近 ${bks.length} 份）</summary>
        ${bks.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>备份</th><th>大小</th><th>时间</th><th></th></tr></thead><tbody>
          ${bks.map(b=>`<tr><td class="mono">${esc(b.name)}</td><td>${size(b.size)}</td><td>${esc(M.fmtDate(b.mtime))}</td>
            <td><button class="btn sm" type="button" data-rollback="${esc(b.name)}">回滚到此版本</button></td></tr>`).join('')}
          </tbody></table></div>` : '<p class="muted" style="font-size:12px">还没有代码备份；每次应用升级前会自动生成。</p>'}
      </details>
      <details style="margin-top:10px"><summary>高级设置</summary>
        <div class="panel-pad" style="padding:0">
          <label class="check"><input type="checkbox" id="upg_unsigned" ${set.allow_unsigned?'checked':''}> 允许未签名升级包
            <span class="hint">仅建议在自建包、受控网络中使用；打开后仍需文件哈希一致</span></label>
          <label class="check"><input type="checkbox" id="upg_online" ${set.online_enabled?'checked':''}> 启用在线升级检查（只检查版本，不自动下载）</label>
          <div class="field"><label for="upg_url">在线升级地址</label>
            <input class="input mono" id="upg_url" placeholder="https://updates.example.com/monitor" value="${esc(set.online_url||'')}"></div>
          <button class="btn sm" type="button" id="upg_save">保存高级设置</button>
        </div>
      </details>
    </div></div>`;
}

function paintUpgrade(){
  const box = OPS.el.querySelector('#sysUpgrade');
  if(!box) return;
  box.innerHTML = upgradeHtml();
  const q = id => box.querySelector(id);
  q('#upg_reload').addEventListener('click', ()=>loadUpgrade(true));
  q('#upg_upload').addEventListener('click', e=>uploadPackage(e.currentTarget));
  q('#upg_apply').addEventListener('click', ()=>applyUpgrade());
  q('#upg_check').addEventListener('click', ()=>onlineCheck());
  q('#upg_save').addEventListener('click', e=>saveUpgradeSettings(e.currentTarget));
  if(q('#upg_log_show')) q('#upg_log_show').addEventListener('click', e=>{ e.preventDefault(); showUpgradeLog(); });
  box.querySelectorAll('[data-rollback]').forEach(b=>b.addEventListener('click', ()=>rollbackTo(b.dataset.rollback)));
  const last = (OPS.s||{}).last || {};
  q('#upg_apply').disabled = !(last.state === 'verified' || last.state === 'failed' || last.state === 'done' || !last.state)
    || !OPS.hasPackage;
  if(OPS.precheck) paintPrecheck(OPS.precheck);
}

async function loadUpgrade(keep){
  const r = await guard(()=>M.api('/api/admin/upgrade/status'));
  if(!r) return;
  OPS.s = r;
  OPS.hasPackage = (r.packages||[]).length > 0;
  paintUpgrade();
}

function paintPrecheck(p){
  const box = OPS.el.querySelector('#upg_precheck');
  if(!box) return;
  box.innerHTML = `<div class="panel panel-pad" style="margin-top:10px">
    <b>${p.ok ? '预检通过' : '预检有问题'}</b>
    <div class="steps" style="margin-top:6px">${(p.items||[]).map(i=>`<div class="step ${i.ok?'ok':'fail'}">
      <span class="ic">${i.ok?'✓':'✕'}</span><span class="t"><b>${esc(i.text)}</b></span></div>`).join('')}</div></div>`;
}

async function uploadPackage(btn){
  const inp = OPS.el.querySelector('#upg_file');
  if(!inp || !inp.files || !inp.files[0]){ M.toast('请选择升级包文件', 'err'); return; }
  const file = inp.files[0];
  btn.disabled = true;
  const res = OPS.el.querySelector('#upg_result');
  res.innerHTML = '<p class="muted">正在上传并校验（大包需要几秒）…</p>';
  try{
    const r = await fetch('/api/admin/upgrade/package', {method:'POST', credentials:'same-origin',
      headers:{'X-Requested-With':'monitor', 'Content-Type':'application/octet-stream', 'X-Filename': file.name},
      body: file});
    let data = {};
    try{ data = await r.json(); }catch(e){ throw new Error('服务器返回异常（HTTP ' + r.status + '）'); }
    if(!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
    const m = data.manifest || {};
    OPS.precheck = data.precheck;
    res.innerHTML = `<div class="callout ok" style="margin-top:10px">升级包校验通过：版本 <b>${esc(m.version||'')}</b>，
      属于 ${esc(m.line||'')} 产品线，共 ${data.file_count} 个文件。<br>${esc(m.notes||'')}</div>`;
    paintPrecheck(data.precheck || {ok:false, items:[]});
    M.toast('升级包已校验，可以应用');
    await loadUpgrade(true);
  }catch(e){
    if(authFail(e)) return;
    res.innerHTML = `<div class="callout warn" style="margin-top:10px">${esc(e.message)}</div>`;
  }finally{ btn.disabled = false; }
}

function applyUpgrade(){
  verifyDialog('应用升级', '即将备份数据库与代码并替换程序文件，服务会重启。确定继续？', '开始升级', async body=>{
    const r = await M.api('/api/admin/upgrade/apply', body);
    M.toast(r.message || '升级已开始');
    OPS.el.querySelector('#upg_result').innerHTML = `<div class="callout ok" style="margin-top:10px">${esc(r.message||'')}</div>`;
    pollUpgrade();
  });
}

function pollUpgrade(){
  if(OPS.timer) clearInterval(OPS.timer);
  let tries = 0;
  OPS.timer = setInterval(async ()=>{
    tries++;
    try{
      const r = await M.api('/api/admin/upgrade/status');
      OPS.s = r; paintUpgrade();
      const st = (r.last||{}).state;
      if(st === 'done' || st === 'failed' || tries > 90){ clearInterval(OPS.timer); OPS.timer = null; }
    }catch(e){ if(tries > 6 && OPS.timer){ clearInterval(OPS.timer); OPS.timer = null; } }
  }, 3000);
}

async function onlineCheck(){
  const box = OPS.el.querySelector('#upg_result');
  const btn = OPS.el.querySelector('#upg_check');
  btn.disabled = true;
  try{
    const r = await M.api('/api/admin/upgrade/check');
    if(!r.enabled){
      box.innerHTML = `<div class="callout warn" style="margin-top:10px">${esc(r.message || '在线升级未启用')}</div>`;
      return;
    }
    if(!r.newer){
      box.innerHTML = `<div class="callout ok" style="margin-top:10px">${esc(r.message)}</div>`;
      return;
    }
    box.innerHTML = `<div class="callout info" style="margin-top:10px">
      <b>${esc(r.message)}</b>（当前 ${esc(r.current)}）<div class="hint" style="white-space:pre-wrap">${esc(r.notes||'')}</div>
      <button class="btn sm primary" type="button" id="upg_online_dl" style="margin-top:8px">下载并校验</button></div>`;
    box.querySelector('#upg_online_dl').addEventListener('click', e=>downloadOnline(e.currentTarget));
  }catch(e){
    if(!authFail(e)) box.innerHTML = `<div class="callout warn" style="margin-top:10px">${esc(e.message)}</div>`;
  }finally{ btn.disabled = false; }
}

async function downloadOnline(btn){
  btn.disabled = true;
  try{
    const r = await M.api('/api/admin/upgrade/online', {});
    M.toast('在线升级包已下载并通过校验');
    await loadUpgrade(true);
    OPS.el.querySelector('#upg_result').innerHTML =
      `<div class="callout ok" style="margin-top:10px">已下载 ${esc(r.package)}（版本 ${esc((r.manifest||{}).version||'')}），可以应用升级。</div>`;
  }catch(e){
    if(!authFail(e)) M.toast(e.message, 'err');
  }finally{ btn.disabled = false; }
}

async function saveUpgradeSettings(btn){
  const q = id => OPS.el.querySelector(id);
  const body = {allow_unsigned: q('#upg_unsigned').checked, online_enabled: q('#upg_online').checked,
                online_url: q('#upg_url').value.trim()};
  const r = await guard(()=>M.api('/api/admin/upgrade/settings', body), btn);
  if(r){ M.toast('设置已保存'); await loadUpgrade(true); }
}

async function showUpgradeLog(){
  const r = await guard(()=>M.api('/api/admin/upgrade/log?lines=400'));
  if(!r) return;
  M.dialog({title:'升级执行日志', wide:true, html:`<pre class="mono db-example" style="max-height:60vh;overflow:auto">${esc(r.text || '（暂无日志）')}</pre>`,
    buttons:[{label:'关闭'}]});
}

function rollbackTo(name){
  const dbs = ((OPS.s||{}).backups||[]).filter(b=>/^db-/.test(b.name));
  const extra = {
    html: `<div class="field"><label for="rb_db">同时恢复数据库（可选）</label>
      <select class="input" id="rb_db"><option value="">不恢复，只回退代码</option>
        ${dbs.map(b=>`<option value="${esc(b.name)}">${esc(b.name)} · ${esc(M.fmtDate(b.mtime))}</option>`).join('')}
      </select><span class="hint">恢复前会自动把当前数据库再备份一份（db-before-rollback）</span></div>`,
    collect: bd => ({db_backup: (bd.querySelector('#rb_db')||{}).value || ''}),
  };
  verifyDialog('回滚', `将用代码备份 <span class="mono">${esc(name)}</span> 覆盖当前代码并重启服务。确定继续？`, '回滚', async body=>{
    body.backup = name;
    const r = await M.api('/api/admin/upgrade/rollback', body);
    M.toast(r.message || '回滚已开始');
    pollUpgrade();
  }, extra);
}

/* ============================== 获取支持 ============================== */
function supportHtml(){
  return `<div class="section"><div class="section-head"><h2>获取支持</h2></div>
    <div class="panel panel-pad">
      <p style="margin:0 0 8px">系统出现异常时，把运行信息与日志打成压缩包发给厂商，可以大幅缩短排查时间。</p>
      <ul class="muted" style="font-size:12px;margin:0 0 10px;padding-left:18px">
        <li>包含：版本与环境、服务状态、最近 2000 行日志、错误摘要、设置（密码 / 令牌 / 密钥 / 团体字已替换为 ***）、
          监控对象清单（不含账号口令）、账号名单（不含密码）、数据库表结构与行数。</li>
        <li>不包含：指标历史、告警正文、工单内容、上传文件、任何明文密码。</li>
      </ul>
      <div class="field"><label for="sup_note">问题描述（可选，会写进包里）</label>
        <textarea class="input" id="sup_note" rows="3" maxlength="2000" placeholder="例如：今天 10:20 开始总览打不开，重启服务后恢复"></textarea></div>
      <label class="check"><input type="checkbox" id="sup_metrics"> 包含指标趋势（最近 3 天，按小时聚合的 CPU / 内存 / 磁盘 / 负载 CSV）</label>
      <button class="btn primary" type="button" id="sup_dl">打包下载支持包</button>
      <span class="hint">生成后浏览器直接下载 zip；发送前可以自己解压确认内容</span>
    </div></div>`;
}

function paintSupport(){
  const box = OPS.el.querySelector('#sysSupport');
  if(!box) return;
  box.innerHTML = supportHtml();
  box.querySelector('#sup_dl').addEventListener('click', async e=>{
    const note = box.querySelector('#sup_note').value.trim();
    const withMetrics = box.querySelector('#sup_metrics').checked;
    e.currentTarget.disabled = true;
    try{
      const r = await fetch('/api/admin/support/bundle?note=' + encodeURIComponent(note) +
        (withMetrics ? '&metrics=1&days=3' : ''), {credentials:'same-origin'});
      if(!r.ok){
        let msg = 'HTTP ' + r.status;
        try{ msg = (await r.json()).error || msg; }catch(err){}
        throw new Error(msg);
      }
      const blob = await r.blob();
      const cd = r.headers.get('Content-Disposition') || '';
      const m = /filename="([^"]+)"/.exec(cd);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = m ? m[1] : 'monitor-support.zip';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(()=>URL.revokeObjectURL(a.href), 10000);
      M.toast('支持包已开始下载');
    }catch(err){
      if(!authFail(err)) M.toast(err.message, 'err');
    }finally{ e.currentTarget.disabled = false; }
  });
}

/* ============================== 对外 API ============================== */
function apiHtml(){
  const a = OPS.api || {}, s = a.settings || {}, tk = a.ticket_token || {};
  return `<div class="section"><div class="section-head"><h2>对外 API</h2>
      <span class="badge ${s.enabled ? 'ok' : 'muted'}">${s.enabled ? '已启用' : '已停用'}</span></div>
    <div class="panel panel-pad">
      <div class="row2" style="grid-template-columns:1fr 1fr">
        <div class="field"><label>总开关</label>
          <label class="check"><input type="checkbox" id="api_on" ${s.enabled?'checked':''}> 允许外部系统调用平台接口</label>
          <span class="hint">关闭后所有 opk_ / tkt_ 令牌立即失效（保留令牌记录）</span></div>
        <div class="field"><label for="api_rate">每个令牌每分钟最多调用次数</label>
          <input class="input" id="api_rate" type="number" min="10" max="${a.rate_max||6000}" value="${s.rate_limit||120}"></div>
      </div>
      <div class="field"><label for="api_ips">允许的来源 IP（留空 = 不限制）</label>
        <textarea class="input mono" id="api_ips" rows="2" placeholder="每行或逗号分隔，如 203.0.113.8、10.0.0.0/8">${esc(s.allow_ips||'')}</textarea>
        <span class="hint">作为全局白名单，与每个令牌自己的来源限制同时生效</span></div>
      <label class="check"><input type="checkbox" id="api_docs" ${s.docs_enabled?'checked':''}> 允许用令牌读取 OpenAPI 文档（/api/openapi.json）</label>
      <div class="btn-group" style="margin-top:10px"><button class="btn primary" type="button" id="api_save">保存 API 设置</button>
        <a class="btn" href="/api/openapi.json" target="_blank" rel="noopener">查看 OpenAPI 文档</a></div>
    </div>
    <div class="section"><div class="section-head"><h2>访问令牌</h2>
      <div class="tools"><button class="btn sm" type="button" id="api_new">新建令牌</button></div></div>
      <div class="panel table-wrap">${tokenTable(a.tokens||[])}</div>
      <p class="muted" style="font-size:12px;margin:8px 0 0">令牌只在创建时显示一次；权限范围：读取 / 管理 / 漏洞修复 / 服务器运维。只读账号的令牌只能是“读取”。</p>
      <div class="panel panel-pad" style="margin-top:10px">
        <b>工单系统对接令牌（tkt_…）</b>
        <div class="hint">${tk.enabled ? '已启用，末四位 <span class="mono">' + esc(tk.hint||'') + '</span>，最近使用：' + ago(tk.last_used) :
          '未启用。企业微信 / JIRA / 禅道等外部工单系统需要同步时再生成。'}</div>
        <div class="btn-group" style="margin-top:8px">
          <button class="btn sm" type="button" id="api_tkt_new">${tk.enabled ? '重新生成' : '生成工单令牌'}</button>
          ${tk.enabled ? '<button class="btn sm danger" type="button" id="api_tkt_del">停用并删除</button>' : ''}
        </div>
      </div>
    </div>
    <div class="section"><div class="section-head"><h2>接口目录与说明</h2>
      <div class="tools"><a class="btn sm" href="/api/openapi.json" target="_blank" rel="noopener">OpenAPI 3.1</a></div></div>
      <div id="api_cat" class="panel panel-pad">${catalogHtml()}</div>
    </div></div>`;
}

function tokenTable(tokens){
  if(!tokens.length) return '<div class="empty">还没有令牌。需要让 AI 助手或自动化脚本接入时新建一个。</div>';
  return `<table class="table"><thead><tr><th>名称</th><th>账号</th><th>范围</th><th>来源限制</th>
    <th>调用次数</th><th>最近使用</th><th>有效期</th><th></th></tr></thead><tbody>
    ${tokens.map(t=>`<tr class="${t.revoked?'muted':''}">
      <td>${esc(t.name)}<div class="mono hint">${esc(t.prefix)}</div></td>
      <td>${esc(t.account)}</td>
      <td>${t.scopes.map(x=>`<span class="badge muted">${esc(x)}</span>`).join(' ')}</td>
      <td class="mono" style="font-size:11px">${t.ips && t.ips.length ? esc(t.ips.join('、')) : '不限'}</td>
      <td>${t.calls||0}</td><td>${ago(t.last_used)}</td>
      <td>${t.revoked ? '<span class="badge err">已吊销</span>' : t.expired ? '<span class="badge err">已过期</span>' :
        (t.expires_at ? esc(M.fmtDate(t.expires_at)) : '不过期')}</td>
      <td>${t.revoked ? '' : `<button class="btn sm danger" type="button" data-revoke="${esc(t.id)}">吊销</button>`}</td>
    </tr>`).join('')}</tbody></table>`;
}

function catalogHtml(){
  const groups = (OPS.cat && OPS.cat.groups) || [];
  if(!groups.length) return '<p class="muted">接口目录加载中…</p>';
  return groups.map((g, gi)=>`<details ${gi===0?'open':''} style="margin-bottom:8px">
    <summary><b>${esc(g.group)}</b> <span class="hint">${esc(g.desc)}</span></summary>
    <div class="table-wrap"><table class="table"><thead><tr><th style="width:90px">方式</th><th style="width:34%">路径 / 工具</th>
      <th>说明</th><th style="width:24%">参数</th></tr></thead><tbody>
      ${g.items.map(it=>`<tr>
        <td><span class="badge ${it.kind==='MCP'||it.kind==='MCP 工具'?'info':'muted'}">${esc(it.kind||it.method)}</span></td>
        <td><div class="mono" style="font-size:12px">${esc(it.method)} ${esc(it.path)}</div>
          <div class="hint">权限：${esc(it.scope||'')}</div></td>
        <td>${esc(it.summary)}<div class="hint">响应：${esc(it.response||'')}</div></td>
        <td><div class="hint">${esc(it.params||'无')}</div>
          <details><summary class="hint">示例</summary><pre class="mono db-example" style="white-space:pre-wrap">${esc(it.curl||'')}</pre></details></td>
      </tr>`).join('')}</tbody></table></div></details>`).join('') +
    `<p class="hint">完整机器可读定义见 <a href="/api/openapi.json" target="_blank" rel="noopener">/api/openapi.json</a>（OpenAPI 3.1）。</p>`;
}

function paintApi(){
  const box = OPS.el.querySelector('#sysApi');
  if(!box) return;
  box.innerHTML = apiHtml();
  const q = id => box.querySelector(id);
  q('#api_save').addEventListener('click', e=>saveApiSettings(e.currentTarget));
  q('#api_new').addEventListener('click', ()=>newToken());
  box.querySelectorAll('[data-revoke]').forEach(b=>b.addEventListener('click', ()=>revokeToken(b.dataset.revoke, b)));
  if(q('#api_tkt_new')) q('#api_tkt_new').addEventListener('click', e=>ticketToken('create', e.currentTarget));
  if(q('#api_tkt_del')) q('#api_tkt_del').addEventListener('click', e=>ticketToken('revoke', e.currentTarget));
}

async function loadApi(){
  const r = await guard(()=>M.api('/api/admin/api'));
  if(!r) return;
  OPS.api = r;
  if(!OPS.cat) OPS.cat = await guard(()=>M.api('/api/admin/api/catalog'));
  paintApi();
}

async function saveApiSettings(btn){
  const q = id => OPS.el.querySelector(id);
  const body = {enabled: q('#api_on').checked, allow_ips: q('#api_ips').value, rate_limit: q('#api_rate').value,
                docs_enabled: q('#api_docs').checked};
  const r = await guard(()=>M.api('/api/admin/api/settings', body), btn);
  if(r){ M.toast('API 设置已保存'); await loadApi(); }
}

async function newToken(){
  const users = await guard(()=>M.api('/api/admin/users'));
  if(!users) return;
  const accounts = users.users.filter(u=>u.enabled).map(u=>u.username);
  const html = `<div class="row2" style="grid-template-columns:1fr 1fr">
      <div class="field"><label for="tk_name">名称</label><input class="input" id="tk_name" maxlength="40" placeholder="如：运维 AI 助手"></div>
      <div class="field"><label for="tk_acct">绑定账号</label><select class="input" id="tk_acct">
        ${accounts.map(x=>`<option value="${esc(x)}">${esc(x)}</option>`).join('')}</select>
        <span class="hint">令牌继承该账号的角色与分组权限</span></div>
    </div>
    <div class="field"><label>权限范围</label><div class="radio-row" style="flex-wrap:wrap;gap:6px 16px">
      ${[['read','读取'],['manage','管理'],['fix','漏洞修复'],['ops','服务器运维']].map(x=>
        `<label><input type="checkbox" name="tk_scope" value="${x[0]}" ${x[0]==='read'?'checked disabled':''}> ${x[1]}</label>`).join('')}
    </div><span class="hint">“读取”始终包含；其他范围仅管理员账号可用</span></div>
    <div class="row2" style="grid-template-columns:1fr 1fr">
      <div class="field"><label for="tk_days">有效期（天，0 = 不过期）</label><input class="input" id="tk_days" type="number" min="0" max="730" value="90"></div>
      <div class="field"><label for="tk_ips">来源 IP 限制（可留空）</label><input class="input mono" id="tk_ips" placeholder="203.0.113.8, 10.0.0.0/8"></div>
    </div>
    <label class="check"><input type="checkbox" id="tk_chat"> 允许在 AI 对话中用验证码确认变更申请</label>
    ${M.ME.mfa ? M.stepUpHtml() : '<div class="field"><label for="tk_pw">控制台密码</label><input class="input" id="tk_pw" type="password" autocomplete="current-password"></div>'}
    <div class="form-err" id="tk_err"></div>`;
  const d = M.dialog({title:'新建 API 令牌', html, buttons:[{label:'取消'}, {label:'创建', cls:'primary', onClick: async (dd, btn)=>{
    const scopes = ['read'].concat([...dd.body.querySelectorAll('input[name=tk_scope]:checked')].map(x=>x.value));
    const body = {name: dd.body.querySelector('#tk_name').value.trim(), account: dd.body.querySelector('#tk_acct').value,
                  scopes: scopes, expires_days: dd.body.querySelector('#tk_days').value,
                  ips: dd.body.querySelector('#tk_ips').value, chat_confirm: dd.body.querySelector('#tk_chat').checked};
    const pw = dd.body.querySelector('#tk_pw');
    if(pw && !pw.value){ dd.body.querySelector('#tk_err').textContent = '请输入控制台密码'; return; }
    if(pw) body.password = pw.value;
    M.stepUpBody(dd.body, body);
    btn.disabled = true;
    try{
      const r = await M.api('/api/admin/api/tokens', body);
      dd.close();
      showToken(r.token);
      await loadApi();
    }catch(e){ if(!authFail(e)) dd.body.querySelector('#tk_err').textContent = e.message; }
    finally{ btn.disabled = false; }
  }}]});
  if(M.ME.mfa){
    M.wireStepUp(d.body, ()=>{
      const ok = [...document.querySelectorAll('#dlgFoot .btn')].find(b=>b.classList.contains('primary'));
      if(ok) ok.click();
    });
  }
}

function showToken(token){
  const d = M.dialog({title:'令牌已创建（只显示这一次）', html:`<p>请立即复制并保存到密码管理器；关闭后无法再次查看。</p>
    <pre class="mono db-example" style="white-space:pre-wrap;word-break:break-all">${esc(token)}</pre>
    <button class="btn sm" type="button" id="tk_copy">复制令牌</button>`,
    buttons:[{label:'我已保存'}]});
  d.body.querySelector('#tk_copy').addEventListener('click', ()=>{
    if(navigator.clipboard) navigator.clipboard.writeText(token).then(()=>M.toast('已复制'));
  });
}

async function revokeToken(id, btn){
  if(!window.confirm('吊销后使用该令牌的系统会立即失去访问权限，确定？')) return;
  const r = await guard(()=>M.api('/api/admin/api/tokens/' + id + '/revoke', {}), btn);
  if(r){ M.toast('令牌已吊销'); await loadApi(); }
}

function ticketToken(action, btn){
  const run = async body=>{
    body = body || {};
    body.action = action;
    const r = await M.api('/api/admin/api/ticket-token', body);
    if(action === 'create'){
      M.dialog({title:'工单对接令牌已生成（只显示这一次）',
        html:`<pre class="mono db-example" style="white-space:pre-wrap;word-break:break-all">${esc(r.token)}</pre>
          <p class="hint">填到外部工单系统的“平台地址 + 令牌”里，接口见下方“工单系统对接”。</p>`,
        buttons:[{label:'我已保存'}]});
    }else M.toast('工单令牌已停用');
    await loadApi();
  };
  if(action === 'revoke'){ if(window.confirm('停用后外部工单系统将无法同步，确定？')) guard(()=>run({}), btn); return; }
  verifyDialog('生成工单对接令牌', '将生成一个新的 tkt_ 令牌（旧的立即失效）。', '生成', run);
}

/* ============================== 入口 ============================== */
window.OpsAdmin = {
  async render(el){
    OPS.el = el;
    if(!el.querySelector('#sysUpgrade')) return;
    await Promise.all([loadUpgrade(), loadApi(), Promise.resolve(paintSupport())]);
  }
};
})();
