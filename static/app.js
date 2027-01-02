'use strict';
/* =====================================================================
 * OpsPulse · 前端核心（无第三方依赖）
 *   1 配置   2 工具   3 接口/登录/路由   4 弹层与提示   5 数据刷新
 *   6 告警规则   7 监控总览   8 服务器详情抽屉   9 曲线工具   10 趋势弹窗   11 应用说明   12 启动
 * 管理页面（服务器、账号、操作日志、个人设置）在 admin.js，通过 window.Mon 使用这里的公共函数。
 *
 * 接口：GET /api/session · POST /api/login · POST /api/logout · GET /api/latest
 *       GET /api/history?hours=N[&server=SID] · 管理接口见 admin.js
 * ===================================================================== */
(function(){
const $ = id => document.getElementById(id);

/* ============================== 1 配置 ============================== */
const REFRESH_MS = 30000;
/* 2.50：采集周期由“运行与智能”设置，登录后从 /api/session 取得，默认 120 秒 */
let COLLECT_INTERVAL = 120;
let STALE_AFTER = Math.max(900, 3 * COLLECT_INTERVAL);
let GAP = 3 * COLLECT_INTERVAL;
function setCollectInterval(n){
  n = Number(n); if(!(n >= 10)) return;
  COLLECT_INTERVAL = n; STALE_AFTER = Math.max(900, 3 * n); GAP = 3 * n;
}
function applySession(ses){ if(!ses) return; setCollectInterval(ses.collect_interval); ME.aiStream = ses.ai_stream !== false; }
function intervalText(){ return COLLECT_INTERVAL < 60 ? COLLECT_INTERVAL + ' 秒' : (COLLECT_INTERVAL % 60 ? COLLECT_INTERVAL + ' 秒' : (COLLECT_INTERVAL / 60) + ' 分钟'); }
const OVERVIEW_HOURS = 72;
const FULL_RELOAD_AFTER = 50 * 60;
const TREND_CACHE_TTL = 120;
const MIN_ZOOM_SPAN = 15 * 60;
const DEF_THR = {cpu:[85,95], mem:[80,90], disk:[80,90], load:[1,2], swap:[50,80]};   // 后端未返回阈值时的兜底
/* kind：pct 百分比（0~100 固定纵轴）｜load 负载｜rate 字节/秒｜count 计数 */
const METRICS = {
  cpu:    {label:'CPU 使用率', short:'CPU',   kind:'pct',   field:'cpu_pct',     color:'#3fb950', thr:'cpu'},
  mem:    {label:'内存使用率', short:'内存',  kind:'pct',   field:'mem_pct',     color:'#4c9dff', thr:'mem'},
  disk:   {label:'磁盘使用率（/）', short:'磁盘', kind:'pct', field:'disk_pct',  color:'#e3a008', thr:'disk'},
  load:   {label:'系统负载',   short:'负载',  kind:'load',  field:'load1',       color:'#a371f7'},
  net_rx: {label:'网络流入',   short:'入流量', kind:'rate', field:'net_rx_rate', color:'#39c5cf'},
  net_tx: {label:'网络流出',   short:'出流量', kind:'rate', field:'net_tx_rate', color:'#db61a2'},
  tcp:    {label:'TCP 已建立连接', short:'TCP', kind:'count', field:'tcp_est',   color:'#8b96a3'},
};
const TABS = [{key:'apps',label:'应用'},{key:'users',label:'登录用户'},{key:'ports',label:'端口'},{key:'procs',label:'进程'}];
const ROUTES = {
  overview:{title:'监控总览'}, servers:{title:'监控对象',admin:true,mgr:true}, groups:{title:'分组与权限',admin:true,mgr:true}, settings:{title:'告警与通知',admin:true}, tuning:{title:'运行与智能',admin:true},
  users:{title:'账号管理',admin:true}, audit:{title:'操作日志',admin:true}, account:{title:'个人设置'},
  sites:{title:'网站与证书',admin:true,mgr:true}, security:{title:'安全检查',admin:true}, history:{title:'告警历史与维护'},
  ai:{title:'AI 助手'}, approvals:{title:'待审批',admin:true}, uploads:{title:'文件上传',admin:true}, agent:{title:'AI 接入',admin:true}, terminal:{title:'终端'}, templates:{title:'监控模板',admin:true},
  hostagent:{title:'监控 Agent',admin:true}, system:{title:'系统设置',admin:true}, screens:{title:'数字孪生 · 监控大屏'}, twin:{title:'数字孪生'}, tickets:{title:'工单与值班'}, analysis:{title:'运行分析'}, cloud:{title:'云资源'}, guide:{title:'使用说明'}, custom:{title:'定制服务'},
  aiops:{title:'智能运维'}, logs:{title:'日志检索'}, config:{title:'配置即代码',admin:true}, reports:{title:'自定义报表',admin:true},
  restore:{title:'恢复演练',admin:true}, ha:{title:'高可用',admin:true}, traces:{title:'调用链与 APM'}, tenants:{title:'租户管理',admin:true},
};
const PLATFORM_ROUTES = new Set(['settings','tuning','hostagent','templates','uploads','agent','security','config','restore','ha','system','tenants']);
const IS_TOUCH = window.matchMedia && window.matchMedia('(hover: none)').matches;

/* ============================== 2 工具 ============================== */
const pad2 = n => String(n).padStart(2,'0');
const nowSec = () => Math.floor(Date.now()/1000);
const validTs = ts => Number.isFinite(ts) && ts > 0;
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function fmtHM(ts){ const d=new Date(ts*1000); return pad2(d.getHours())+':'+pad2(d.getMinutes()); }
function fmtMD(ts){ const d=new Date(ts*1000); return pad2(d.getMonth()+1)+'-'+pad2(d.getDate()); }
function fmtTime(ts){ return validTs(ts) ? fmtHM(ts) : '--'; }
function fmtFull(ts){ return validTs(ts) ? fmtMD(ts)+' '+fmtHM(ts) : '--'; }
function fmtDate(ts){ if(!validTs(ts)) return '--'; const d=new Date(ts*1000); return d.getFullYear()+'-'+fmtMD(ts)+' '+fmtHM(ts); }
function fmtAgo(sec){
  if(!Number.isFinite(sec)) return '--';
  if(sec < 60) return '刚刚';
  if(sec < 3600) return Math.floor(sec/60)+' 分钟前';
  if(sec < 86400) return Math.floor(sec/3600)+' 小时前';
  return Math.floor(sec/86400)+' 天前';
}
function fmtSpan(sec){
  if(sec < 3600) return Math.max(1,Math.round(sec/60))+' 分钟';
  if(sec < 2*86400) return String(+(sec/3600).toFixed(1))+' 小时';
  return String(+(sec/86400).toFixed(1))+' 天';
}
const fmtNum = v => String(+v.toFixed(3));
function pctClass(p, pair){ const n=parseFloat(p)||0, t=pair||DEF_THR.mem; return n>=t[1]?'bad':n>=t[0]?'mid':'good'; }
function thrOf(sid, key){ const s=latestCache[sid]; return (s && s.thr && s.thr[key]) || DEF_THR[key]; }
function fmtRate(b){ if(b==null||!Number.isFinite(+b)) return '--'; b=+b; const u=['B/s','KB/s','MB/s','GB/s']; let i=0; while(b>=1024 && i<3){ b/=1024; i++; } return (i?b.toFixed(b<10?2:1):Math.round(b))+' '+u[i]; }
function fmtRateAxis(b){ const u=['B','K','M','G']; let i=0; while(b>=1024 && i<3){ b/=1024; i++; } return fmtNum(+b.toFixed(1))+u[i]; }
function maxDiskPct(d){ const list=(d.disks||[]).map(x=>clampPct(x.pct)); return list.length ? Math.max(...list) : clampPct(d.disk_pct); }
function clampPct(p){ const n=parseFloat(p); return Number.isFinite(n) ? Math.max(0,Math.min(100,n)) : 0; }
function metricValue(p, field){ const v=parseFloat(p && p[field]); return Number.isFinite(v) ? v : null; }
function fmtMetric(v, m){
  if(v==null) return '--';
  return m.kind==='pct' ? v.toFixed(1)+'%' : m.kind==='rate' ? fmtRate(v) : m.kind==='count' ? String(Math.round(v)) : m.kind==='ms' ? Math.round(v)+' ms' : v.toFixed(2);
}
function serverName(sid){ const s=latestCache[sid]; return (s && s.name) || sid; }
function cpusOf(sid){ const s=latestCache[sid]; const c=s && s.data ? parseInt(s.data.cpus,10) : 0; return c>0 ? c : 0; }
function lowerBound(arr, x){ let lo=0, hi=arr.length; while(lo<hi){ const mid=(lo+hi)>>1; if(arr[mid].t<x) lo=mid+1; else hi=mid; } return lo; }
function setHtml(el, html){
  if(!el || el.__html === html) return false;
  const top = el.scrollTop; el.innerHTML = html; el.__html = html; if(top) el.scrollTop = top; return true;
}
function resetHtml(el, html){ el.innerHTML = html || ''; el.__html = undefined; }
function sortedIds(){ return Object.keys(latestCache).sort((a,b)=>(latestCache[a].sort-latestCache[b].sort) || a.localeCompare(b)); }
function prettyUptime(u){
  const s = String(u||'').trim();
  if(!/^up\s/i.test(s)) return s || '-';
  return s.replace(/^up\s+/i,'').replace(/(\d+)\s*years?/gi,'$1 年').replace(/(\d+)\s*weeks?/gi,'$1 周')
    .replace(/(\d+)\s*days?/gi,'$1 天').replace(/(\d+)\s*hours?/gi,'$1 小时').replace(/(\d+)\s*minutes?/gi,'$1 分钟').replace(/,\s*/g,' ');
}

/* ======================== 3 接口 / 登录 / 路由 ======================== */
class AuthError extends Error{}
/* 2.51.1：页面打开时把后面才会用到的接口一起发出去（并行），省掉一次次等待往返；8 秒内被同一路径的请求取用一次 */
const PREF = new Map();
function prefetch(paths){
  const now = Date.now();
  (paths || []).forEach(p=>{ const e = PREF.get(p); if(e && now - e.t < 8000) return;
    const pr = apiFetch(p); pr.catch(()=>{}); PREF.set(p, {p: pr, t: now}); });
}
function api(path, body, method){
  if(body === undefined && method !== 'POST'){
    const e = PREF.get(path);
    if(e){ PREF.delete(path); if(Date.now() - e.t < 8000) return e.p; }
  }
  return apiFetch(path, body, method);
}
async function apiFetch(path, body, method){
  /* 2.50：概览接口带 ETag，浏览器每次向服务器确认，数据未变时收到 304 并直接用本地副本 */
  const opts = {credentials:'same-origin', cache: path === '/api/latest' ? 'no-cache' : 'no-store', headers:{'X-Requested-With':'monitor'}};
  if(body !== undefined || method === 'POST'){
    opts.method = 'POST'; opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body || {});
  }
  const r = await fetch(path, opts);
  if(r.status === 401 && !path.startsWith('/api/login')) throw new AuthError('unauthorized');
  let data;
  try{ data = await r.json(); }catch(e){ throw new Error('服务器返回异常（HTTP '+r.status+'）'); }
  if(!r.ok){ const err = new Error((data && data.error) || ('HTTP '+r.status)); err.status = r.status; throw err; }
  return data;
}

const ME = {username:'', role:'', term:'', mfa:false, mfa_policy:'', totp:false, passkeys:0, ai:false, lang:'', scope:null, tenant_id:0, platform_admin:false};
function isAdmin(){ return ME.role === 'admin'; }
function isPlatformAdmin(){ return !!ME.platform_admin; }
function isManager(){ return isAdmin() || !!(ME.scope && ME.scope.manage && ME.scope.manage.length); }
function canManage(gid){ return isAdmin() || !!(gid && ME.scope && ME.scope.manage.indexOf(gid) >= 0); }
/* 分组（v2.13）：/api/groups 返回当前账号能看到的分组，带路径 */
let groupsCache = [];
async function loadGroups(){
  try{ const r = await api('/api/groups'); groupsCache = r.groups || []; }catch(e){ groupsCache = []; }
  const sel = $('srvGroup');
  if(sel){
    const cur = sel.value;
    sel.innerHTML = '<option value="">全部分组</option>' + groupsCache.map(g=>`<option value="${g.id}">${esc(g.path)}</option>`).join('')
      + (ME.scope && ME.scope.all ? '<option value="none">未分组</option>' : '');
    let want = cur;
    if(!want){ try{ want = localStorage.getItem('monitor_group') || ''; }catch(e){} }
    sel.value = [...sel.options].some(o=>o.value === want) ? want : '';
    srvGroup = sel.value;
    $('ovBar').hidden = !groupsCache.length;
    groupNote();
  }
  return groupsCache;
}
function groupPath(gid){ const g = groupsCache.find(x=>x.id === gid); return g ? g.path : ''; }
function groupAndBelow(gid){
  const out = new Set([gid]); let grew = true;
  while(grew){ grew = false; groupsCache.forEach(g=>{ if(out.has(g.parent_id) && !out.has(g.id)){ out.add(g.id); grew = true; } }); }
  return out;
}

/* ---------------- 通行密钥 / 安全密钥（WebAuthn，浏览器原生接口，无第三方库） ---------------- */
const passkeySupported = () => !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials);
const b64uBuf = s => { s = s.replace(/-/g,'+').replace(/_/g,'/'); s += '='.repeat((4 - s.length % 4) % 4);
  return Uint8Array.from(atob(s), c=>c.charCodeAt(0)).buffer; };
const bufB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function pkErr(e){
  if(e && e.name === 'NotAllowedError') return '已取消，或等待超时';
  if(e && e.name === 'InvalidStateError') return '这台设备上的通行密钥（或这把安全密钥）已经登记在你的账号里，不用重复添加；可以在“个人设置 → 二次验证与通行密钥”的列表里查看';
  if(e && e.name === 'SecurityError') return '当前网址不支持通行密钥（需要通过 https 域名访问）';
  return (e && e.message) || String(e);
}
async function pkCreate(o){
  const pk = Object.assign({}, o, {challenge: b64uBuf(o.challenge), user: Object.assign({}, o.user, {id: b64uBuf(o.user.id)}),
    excludeCredentials: (o.excludeCredentials || []).map(c=>({type:c.type, id:b64uBuf(c.id)}))});
  const c = await navigator.credentials.create({publicKey: pk});
  return {id: c.id, rawId: bufB64u(c.rawId), type: c.type,
          transports: c.response.getTransports ? c.response.getTransports() : [],
          response: {clientDataJSON: bufB64u(c.response.clientDataJSON), attestationObject: bufB64u(c.response.attestationObject)}};
}
async function pkGet(o){
  const pk = Object.assign({}, o, {challenge: b64uBuf(o.challenge),
    allowCredentials: (o.allowCredentials || []).map(c=>({type:c.type, id:b64uBuf(c.id)}))});
  const c = await navigator.credentials.get({publicKey: pk});
  const r = c.response;
  return {id: c.id, rawId: bufB64u(c.rawId), type: c.type,
          response: {clientDataJSON: bufB64u(r.clientDataJSON), authenticatorData: bufB64u(r.authenticatorData),
                     signature: bufB64u(r.signature), userHandle: r.userHandle ? bufB64u(r.userHandle) : null}};
}
/* 敏感操作的二次确认：验证码 / 恢复码，或改用通行密钥 */
function stepUpHtml(){
  if(!ME.mfa) return '';
  return `<div class="field"><label for="su_code">${ME.totp ? '验证码（Microsoft Authenticator）或恢复码' : '恢复码'}</label>
      <input class="input code-input" id="su_code" autocomplete="one-time-code" maxlength="11" autocapitalize="off" spellcheck="false"></div>
    ${ME.passkeys && passkeySupported() ? '<button type="button" class="btn passkey-btn" data-su-pk>改用通行密钥 / 安全密钥验证</button>' : ''}`;
}
function wireStepUp(root, submit){
  root.addEventListener('click', async e=>{
    if(!e.target.closest('[data-su-pk]')) return;
    try{ const r = await api('/api/me/stepup/begin', {}); root.__assertion = await pkGet(r.options); submit(); }
    catch(err){ if(err instanceof AuthError){ handleError(err); return; } toast(pkErr(err), 'err'); }
  });
}
function stepUpBody(root, body){
  if(root.__assertion){ body.assertion = root.__assertion; root.__assertion = null; }
  else { const c = root.querySelector('#su_code'); if(c) body.code = c.value.trim(); }
  return body;
}

/* 2.51.1：删除等不能恢复的操作，每次都要验证：验证码 / 恢复码 / 通行密钥；没有开启二次验证的账号输入登录密码 */
function verifyAction(title, text, okLabel, onOk){
  const d = dialog({title, html:`<p style="margin:0 0 10px">${text}</p>
    ${ME.mfa ? stepUpHtml() : '<div class="field"><label for="va_pw">请输入你的登录密码</label><input class="input" id="va_pw" type="password" autocomplete="current-password"></div>'}
    <div class="form-err" id="va_err"></div>`,
    buttons:[{label:'取消'}, {label:okLabel || '确认', cls:'danger', onClick:(dd, btn)=>go(dd, btn)}]});
  const foot = ()=>document.querySelector('#dlgFoot .danger');
  async function go(dd, btn){
    const body = {}, pw = dd.body.querySelector('#va_pw'), err = dd.body.querySelector('#va_err');
    if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; }
    else{ stepUpBody(dd.body, body); if(!body.assertion && !body.code){ const c = dd.body.querySelector('#su_code'); if(c) c.focus(); return; } }
    if(btn) btn.disabled = true; err.textContent = '';
    try{ await onOk(body); dd.close(true); }
    catch(e){ if(e instanceof AuthError){ dd.close(true); handleError(e); return; } err.textContent = e.message; if(btn) btn.disabled = false; }
  }
  if(ME.mfa) wireStepUp(d.body, ()=>go(d, foot()));
  const first = d.body.querySelector('#su_code, #va_pw'); if(first) setTimeout(()=>first.focus(), 50);
  return d;
}

/* 登录分步：pw 密码 → code 验证码 / setup 首次设置 → recovery 保存恢复码 */
const LG = {step:'pw', token:'', recovery:false, done:null};
function loginStep(step){
  LG.step = step;
  $('stepPw').hidden = step !== 'pw'; $('stepCode').hidden = step !== 'code';
  $('stepSetup').hidden = step !== 'setup'; $('stepRecovery').hidden = step !== 'recovery';
  $('stepRadius').hidden = step !== 'radius';
  $('ssoBox').hidden = step !== 'pw' || !SSO.list.length;
  $('loginBack').hidden = step === 'pw' || step === 'recovery';
  $('pkLogin').hidden = step !== 'pw' || !passkeySupported();
  $('useRecovery').hidden = step === 'code' && !!LG.methods && !LG.methods.totp;
  $('mfaPasskey').hidden = step !== 'code' || !(LG.methods && LG.methods.passkey) || !passkeySupported();
  $('setupPkWrap').hidden = !passkeySupported();
  $('loginBtn').textContent = {pw:'登录', code:'验证', setup:'完成设置', recovery:'我已保存，进入控制台', radius:'验证'}[step];
  $('lostFactor').hidden = step !== 'code'; $('lostFactorBox').hidden = true; $('lostFactorMsg').textContent = '';   // 1.6.8
  $('recoverySaved').checked = false; $('loginBtn').classList.toggle('need-ack', step === 'recovery');
  $('loginErr').textContent = '';
  const f = {pw:$('u').value ? $('p') : $('u'), code:$('mfaCode'), setup:$('setupCode'), recovery:$('loginBtn'), radius:$('radiusCode')}[step];
  setTimeout(()=>f.focus(), 0);
}
function setRecoveryMode(on){
  LG.recovery = on; $('mfaCode').value = '';
  $('mfaCodeLabel').textContent = on ? '恢复码' : '验证码';
  $('mfaCode').setAttribute('inputmode', on ? 'text' : 'numeric');
  $('codeHint').innerHTML = on ? '输入保存的恢复码之一（形如 abcde-12345），每个只能用一次。'
    : '打开手机上的 <b>Microsoft Authenticator</b>，输入“OpsPulse”下显示的 6 位验证码。';
  $('useRecovery').textContent = on ? '改用手机验证码' : '手机不在身边？改用恢复码';
  $('mfaCode').focus();
}
function recoveryHtml(codes){ return codes.map(c=>`<span>${esc(c)}</span>`).join(''); }
/* 1.6.8: recovery codes as a text file (users who closed the page without copying them got locked out) */
function saveCodes(codes, btn){
  const who = (ME && ME.username) || ($('u') && $('u').value.trim()) || '';
  const text = `${brandLoginTitle()} 恢复码 / recovery codes${who ? ' · ' + who : ''}\n${new Date().toLocaleString()}\n\n` + codes.join('\n') +
    '\n\n每个恢复码只能使用一次，可在输入密码后代替验证码。 / Each code works once, instead of the verification code.\n';
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], {type:'text/plain;charset=utf-8'}));
  a.download = 'recovery-codes' + (who ? '-' + who.replace(/[^A-Za-z0-9._-]/g, '_') : '') + '.txt';
  document.body.appendChild(a); a.click(); setTimeout(()=>{ URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  if(btn) btn.textContent = '已下载';
}
async function copyCodes(codes, btn){
  const ok = await copyText(codes.join('\n'), '恢复码已复制');
  if(btn && ok) btn.textContent = '已复制';
}
function showLogin(msg){
  stopRefresh(); closeAllLayers(); hideTip();
  LG.token = ''; LG.done = null; LG.methods = null; setRecoveryMode(false); loginStep('pw');
  $('shell').hidden = true; $('login').hidden = false; document.title = brandLoginTitle();
  $('loginErr').textContent = msg || ''; $('p').value = '';
  cookieBar();
  setTimeout(()=>($('u').value ? $('p') : $('u')).focus(), 0);
}
async function finishLogin(res){
  const ses = await api('/api/session').catch(()=>null);
  applySession(ses);
  enterApp((ses && ses.user) || res.user, ses && ses.version, ses && ses.terminal, ses && ses.ai, ses && ses.license, ses && ses.branding);
  if(res.recovery_left != null) toast(`已使用恢复码登录，还剩 ${res.recovery_left} 个。请在“个人设置”中重新生成恢复码`, res.recovery_left < 3 ? 'err' : '');
}
/* v2.17 第三方账号、SAML、RADIUS 挑战。第三方登录回来时地址是 #sso=<一次性票据>，页面用它换取会话。 */
const SSO = {list: []};
const SSO_ICON = {google:'G', microsoft:'M', m365:'M', apple:'', wechat:'微', alipay:'支', saml:'SSO'};
function renderSso(list){
  SSO.list = list || [];
  const box = $('ssoBtns'); if(!box) return;
  box.innerHTML = SSO.list.map(p=>`<button type="button" class="btn sso-btn sso-${esc(p.id)}" data-sso="${esc(p.id)}">
    <span class="sso-ic" aria-hidden="true" data-i18n-skip>${p.id === 'apple' ? '<svg viewBox="0 0 16 16" fill="currentColor"><circle cx="8" cy="9" r="5"/></svg>' : esc(SSO_ICON[p.id] || '·')}</span>
    <span ${p.custom ? 'data-i18n-skip' : ''}>${esc(p.label)}</span></button>`).join('');
  $('ssoBox').hidden = LG.step !== 'pw' || !SSO.list.length;
}
async function ssoStart(provider, extra){
  const r = await api('/api/sso/start', Object.assign({provider}, extra || {}));
  location.href = r.url;
}
async function ssoReturn(){  // 返回 true 表示已处理
  const m = /^#sso=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if(!m) return false;
  history.replaceState(null, '', location.pathname);
  try{
    const res = await api('/api/login/sso', {ticket: m[1]});
    if(res.bind){
      const ses = await api('/api/session').catch(()=>null);
      if(ses && ses.user){ applySession(ses); enterApp(ses.user, ses.version, ses.terminal, ses.ai, ses.license, ses.branding); location.hash = '#/account'; toast(res.message); }
      else showLogin(res.message);
      return true;
    }
    showLogin(''); await handleFirstStep(res);
  }catch(err){ showLogin(err.message); }
  return true;
}
async function handleFirstStep(res){
  if(res.radius === 'challenge'){
    LG.radius = res.radius_token; $('radiusMsg').textContent = res.message || '请输入验证码'; $('radiusCode').value = '';
    loginStep('radius'); return;
  }
  if(res.mfa === 'verify'){
    LG.token = res.mfa_token; LG.methods = res.methods || {totp:true};
    setRecoveryMode(!LG.methods.totp); loginStep('code');
    if(!LG.methods.totp) $('codeHint').innerHTML = '用登记过的<b>通行密钥或安全密钥</b>确认身份；密钥不在身边时可输入恢复码。';
    return;
  }
  if(res.mfa === 'setup'){
    LG.token = res.mfa_token;
    const info = await api('/api/login/mfa/setup', {mfa_token: LG.token});
    $('setupQr').innerHTML = info.qr_svg; $('setupSecret').textContent = info.secret;
    $('setupAccount').textContent = info.issuer + ' : ' + info.account; $('setupCode').value = '';
    loginStep('setup'); return;
  }
  await finishLogin(res);
}
async function doLogin(e){
  e.preventDefault();
  const btn = $('loginBtn'); if(btn.disabled) return;
  const label = btn.textContent;
  $('loginErr').textContent = ''; btn.disabled = true; btn.textContent = '请稍候…';
  try{
    if(LG.step === 'pw'){
      const res = await api('/api/login', {username:$('u').value.trim(), password:$('p').value});
      $('p').value = '';
      await handleFirstStep(res);
    }else if(LG.step === 'radius'){
      const res = await api('/api/login/radius', {radius_token: LG.radius, code: $('radiusCode').value.trim()});
      $('radiusCode').value = '';
      await handleFirstStep(res);
    }else if(LG.step === 'code'){
      const res = await api('/api/login/mfa', {mfa_token: LG.token, code: $('mfaCode').value.trim()});
      await finishLogin(res);
    }else if(LG.step === 'setup'){
      const res = await api('/api/login/mfa/enable', {mfa_token: LG.token, code: $('setupCode').value.trim()});
      LG.done = res; $('recoveryList').innerHTML = recoveryHtml(res.recovery_codes);
      $('copyRecovery').textContent = '复制全部';
      loginStep('recovery'); return;
    }else if(LG.step === 'recovery'){
      if(!$('recoverySaved').checked){ $('loginErr').textContent = '请先复制或下载恢复码，并勾选“我已保存”'; return; }
      const res = LG.done; LG.done = null; $('recoveryList').innerHTML = '';
      await finishLogin(res);
    }
  }catch(err){
    const msg = err.status ? err.message : '网络错误：'+err.message;
    if(LG.step !== 'pw' && /登录已超时/.test(msg)){ showLogin(msg); return; }
    $('loginErr').textContent = msg;
    if(LG.step === 'radius' && /超时/.test(msg)){ showLogin(msg); return; }
    const f = {pw:$('p'), code:$('mfaCode'), setup:$('setupCode'), radius:$('radiusCode')}[LG.step]; if(f) f.select();
  }finally{ btn.disabled = false; if(btn.textContent === '请稍候…') btn.textContent = LG.step === 'pw' ? '登录' : label; }
}
async function logout(){
  stopRefresh();
  try{ await api('/api/logout', {}); }catch(e){}
  resetState(); location.hash = ''; showLogin('');
}
function handleError(e){
  if(e instanceof AuthError){ resetState(); showLogin('登录已过期，请重新登录'); return true; }
  console.error(e);
  fetchError = e && e.message ? e.message : String(e);
  renderStatus();
  return false;
}
/* 品牌与外观（OpsPulse 1.1）：管理员可自定义名称、副标题、登录页文字、通知标签和 Logo（白标）。
   平台名称只在登录后由 /api/session 下发；“中性登录页”打开时，登录页不显示产品名称和功能介绍。
   留空的项用默认文字；自定义的文字原样显示，英文界面优先用“英文”栏。 */
const BRAND = {b: {}, version: '', lic: '', page: ''};
const BRAND_PUBLIC = ['login_title','login_title_en','login_sub','login_sub_en','login_note','login_note_en','logo','login_neutral','licensee','cookie_notice'];
const NEUTRAL = {login_title: '安全登录', login_sub: '仅限授权用户访问'};
function brandText(k){
  const b = BRAND.b || {}, en = window.I18N && window.I18N.lang === 'en';
  return (en && b[k + '_en']) || b[k] || '';
}
function brandDef(k){
  if(BRAND.b.login_neutral && NEUTRAL[k]) return NEUTRAL[k];
  return ((BRAND.b || {}).defaults || {})[k] || '';
}
function brandName(){ return brandText('name') || brandDef('name') || 'OpsPulse'; }
function brandLoginTitle(){ return brandText('login_title') || brandDef('login_title') || 'OpsPulse'; }
function setBrandText(el, text, fallback, translate){
  if(!el) return;
  if(text || !translate){ el.setAttribute('data-i18n-skip', ''); el.textContent = text || fallback || ''; }
  else { el.removeAttribute('data-i18n-skip'); if(el.textContent !== fallback) el.textContent = fallback || ''; }
}
/* "授权给 XX": the company name is not translated, only the prefix (1.6.2) */
function licLine(t){ const name = String(t).replace(/^授权给\s*/, ''); return (window.LANG === 'en' || document.documentElement.lang === 'en' ? 'Licensed to ' : '授权给 ') + name; }
function brandTagline(){
  const el = document.querySelector('.brand span'); if(!el) return;
  const t = brandText('tagline'), v = BRAND.version ? 'v' + BRAND.version : '';
  el.setAttribute('data-i18n-skip', '');
  el.textContent = [t, v, BRAND.lic].filter(Boolean).join(' · ');
}
function applyBranding(b){
  if(b && typeof b === 'object'){
    const defs = Object.assign({}, BRAND.b.defaults || {}, b.defaults || {});
    BRAND.b = Object.assign({}, BRAND.b, b, {defaults: defs});
    try{ const c = {defaults: {login_title: defs.login_title, login_sub: defs.login_sub}};
      BRAND_PUBLIC.forEach(k=>{ c[k] = BRAND.b[k] || ''; }); localStorage.setItem('brand', JSON.stringify(c)); }catch(e){}
  }
  const neutral = !!BRAND.b.login_neutral;
  // 产品名称不翻译；中性默认文字和副标题随界面语言翻译
  const titleFallback = brandDef('login_title') || 'OpsPulse';
  setBrandText($('loginTitle'), brandText('login_title'), titleFallback, neutral);
  setBrandText($('loginTitleM'), brandText('login_title'), titleFallback, neutral);
  setBrandText($('loginSub'), brandText('login_sub'), brandDef('login_sub'), true);
  const note = $('loginNote'); if(note){ const t = brandText('login_note'); note.textContent = t; note.hidden = !t; }
  const lic = $('loginLicensee'); if(lic){ const t = BRAND.b.licensee || ''; lic.textContent = t ? licLine(t) : ''; lic.hidden = !t; }   // 1.6.2
  if($('heroProduct')){ $('heroProduct').hidden = neutral; $('heroNeutral').hidden = !neutral;
    const f = $('heroFoot'), ft = neutral ? '未经授权的访问将被记录并追究责任' : '自托管部署 · 数据只保存在你自己的服务器上';
    if(f.dataset.src !== ft){ f.dataset.src = ft; f.textContent = ft; } }
  setBrandText($('brandName'), brandText('name'), brandDef('name') || 'OpsPulse', false);
  brandTagline();
  const logo = BRAND.b.logo || '';
  document.querySelectorAll('img.logo').forEach(i=>{
    const def = (neutral && $('login').contains(i)) ? '/static/mark.svg' : (i.dataset.def || '/static/favicon.svg');
    const src = logo || def; if(i.getAttribute('src') !== src) i.src = src; });
  const ic = document.querySelector('link[rel="icon"]');
  if(ic){ ic.type = logo ? logo.slice(5, logo.indexOf(';')) : 'image/svg+xml'; ic.href = logo || (neutral ? '/static/mark.svg' : '/static/favicon.svg'); }
  const ti = document.querySelector('link[rel="apple-touch-icon"]'); if(ti) ti.href = logo || '/static/apple-touch-icon.png';   // 添加到手机主屏幕时的图标
  document.title = $('shell').hidden ? brandLoginTitle() : (BRAND.page ? BRAND.page + ' · ' : '') + brandName();
  cookieBar();
}
/* 2.52.4 登录页 Cookie 提示：管理员在“品牌与外观”里可关闭；访客点“知道了”后记在本浏览器，之后不再显示。 */
const COOKIE_ACK = 'cookie_notice_ack';
function cookieAcked(){ try{ return !!localStorage.getItem(COOKIE_ACK); }catch(e){ return false; } }
function cookieBar(){
  const bar = $('cookieBar'); if(!bar) return;
  bar.hidden = !(BRAND.b && BRAND.b.cookie_notice === true) || cookieAcked() || $('login').hidden;
}
document.addEventListener('click', e=>{
  if(!e.target.closest || !e.target.closest('#cookieOk')) return;
  try{ localStorage.setItem(COOKIE_ACK, String(Date.now())); }catch(err){}
  $('cookieBar').hidden = true;
});
try{ const c = JSON.parse(localStorage.getItem('brand') || 'null'); if(c) BRAND.b = c; }catch(e){}

/* 界面风格：深色（默认）/ 浅色玻璃。账号上的选择优先，其次是平台默认（品牌与外观里设置）。 */
const THEMES = {dark: '深色', light: '浅色玻璃'};
const SUN = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></svg>';
const MOON = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M13.5 9.8A5.6 5.6 0 016.2 2.5a5.6 5.6 0 107.3 7.3z"/></svg>';
function themeDefault(){ return (BRAND.b && BRAND.b.theme_default) || 'dark'; }
function themeEffective(){ return (ME.username && ME.theme) || (ME.username ? themeDefault() : '') || storedTheme() || themeDefault(); }
function storedTheme(){ try{ const t = localStorage.getItem('ui_theme'); return THEMES[t] ? t : ''; }catch(e){ return ''; } }
function applyTheme(t, keep){           // keep=false：只显示，不记到浏览器（登录前跟随平台默认）
  t = THEMES[t] ? t : 'dark';
  document.documentElement.setAttribute('data-theme', t);
  if(keep !== false){ try{ localStorage.setItem('ui_theme', t); }catch(e){} }
  const mc = document.querySelector('meta[name="theme-color"]'); if(mc) mc.content = t === 'light' ? '#f4f8fd' : '#0b0f14';
  ['themeBtn', 'themeBtnTop'].forEach(id=>{ const b = $(id); if(!b) return;
    b.innerHTML = t === 'light' ? MOON : SUN;
    b.title = t === 'light' ? '切换到深色界面' : '切换到浅色玻璃界面'; b.setAttribute('aria-label', b.title); });
}
async function setMyTheme(t){            // t: '' = 跟随平台默认
  ME.theme = t; applyTheme(themeEffective());
  try{ await api('/api/me/theme', {theme: t}); }catch(e){ if(e instanceof AuthError) handleError(e); else toast(e.message, 'err'); }
}

function enterApp(user, version, term, aiOn, lic, brand){
  if(brand) applyBranding(brand);
  ME.theme = user.theme || '';
  const L = window.I18N;
  if(L && user.lang && user.lang !== L.lang){ L.set(user.lang, false); return; }   // 账号上保存的语言优先（换了浏览器）
  if(version){ BRAND.version = version; BRAND.lic = lic ? [lic.label, lic.licensee ? licLine(lic.licensee) : ''].filter(Boolean).join(' · ') : ''; brandTagline(); }
  if(lic && lic.warn) setTimeout(()=>toast(lic.warn, 'err'), 800);
  ME.username = user.username; ME.role = user.role; ME.tenant_id = user.tenant_id || 0; ME.platform_admin = !!user.platform_admin; applyTheme(themeEffective());
  ME.term = term || ''; ME.lang = user.lang || '';
  setAi(aiOn);
  ME.mfa = !!user.mfa; ME.mfa_policy = user.mfa_policy || ''; ME.totp = !!user.totp; ME.passkeys = user.passkeys || 0;
  ME.auth_source = user.auth_source || 'local'; ME.ai_name = user.ai_name || ''; ME.ai_name_own = user.ai_name_own || ''; ME.ai_name_default = user.ai_name_default || '';
  $('meName').textContent = user.username;
  ME.scope = user.scope || null;
  ME.trend = user.trend || null;
  $('meRole').textContent = user.role === 'admin' ? '管理员' : isManager() ? '分组管理员' : '只读';
  $('meAvatar').textContent = user.username.slice(0,1).toUpperCase();
  document.querySelectorAll('.admin-only, .mgr-item').forEach(el=>{ el.hidden = !isManager(); });
  document.querySelectorAll('.admin-item').forEach(el=>{ el.hidden = !isAdmin(); });
  document.querySelectorAll('#nav a[data-route]').forEach(el=>{ if(PLATFORM_ROUTES.has(el.dataset.route)) el.hidden = !isPlatformAdmin(); });
  syncNavGroups();
  loadGroups().then(()=>renderOverview && latestCache && Object.keys(latestCache).length && renderOverview());
  $('login').hidden = true; $('shell').hidden = false;
  route();
  startRefresh();
}

function setTerm(mode){
  ME.term = mode || '';
  document.querySelectorAll('.term-nav').forEach(el=>{ el.hidden = !(ME.term || isAdmin()); });   // 管理员未开启时可进入看开启说明
  syncNavGroups();
}
/* v2.17.1 侧边栏分组：一组里没有当前账号能看到的菜单时，整组（含标题）隐藏 */
function syncNavGroups(){
  document.querySelectorAll('#nav .nav-group').forEach(g=>{ g.hidden = ![...g.querySelectorAll('a[data-route]')].some(a=>!a.hidden); });
}
/* ---------- 1.5 菜单分组折叠：“概览”常驻；其他分组点标题折叠 / 展开，按浏览器记住；当前页面所在的分组总是展开 ---------- */
const NAV_FOLD_KEY = 'monitor_nav_fold';
function navGroupKey(g){ const a = g.querySelector('a[data-route]'); return a ? a.dataset.route : ''; }
function navFoldSaved(){ try{ const v = JSON.parse(localStorage.getItem(NAV_FOLD_KEY) || 'null'); return v && typeof v === 'object' ? v : null; }catch(e){ return null; } }
function navFoldSave(){
  const v = {};
  document.querySelectorAll('#nav .nav-group.foldable').forEach(g=>{ v[navGroupKey(g)] = g.classList.contains('folded') ? 1 : 0; });
  try{ localStorage.setItem(NAV_FOLD_KEY, JSON.stringify(v)); }catch(e){}
}
function setNavFold(g, folded, save){
  g.classList.toggle('folded', folded);
  const h = g.querySelector('.nav-sec'); if(h) h.setAttribute('aria-expanded', String(!folded));
  if(save) navFoldSave();
}
function initNavFold(){
  const saved = navFoldSaved(), cur = (location.hash.replace(/^#\/?/, '') || 'overview').split('?')[0];
  document.querySelectorAll('#nav .nav-group').forEach((g, i)=>{
    const h = g.querySelector('.nav-sec');
    if(!h || i === 0) return;                                        // 第一个分组（概览）常驻
    g.classList.add('foldable');
    h.setAttribute('role', 'button'); h.tabIndex = 0;
    h.title = '点击折叠 / 展开';
    if(!h.querySelector('.nav-chev')) h.insertAdjacentHTML('beforeend', '<svg class="nav-chev" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M4.5 6.5L8 10l3.5-3.5"/></svg>');
    const key = navGroupKey(g), hasCur = !!g.querySelector(`a[data-route="${cur}"]`);
    setNavFold(g, saved ? (!!saved[key] && !hasCur) : !hasCur, false);   // 第一次：只展开当前页面所在的分组
    const toggle = ()=>{ if(document.body.classList.contains('side-collapsed')) return; setNavFold(g, !g.classList.contains('folded'), true); };
    h.addEventListener('click', toggle);
    h.addEventListener('keydown', e=>{ if(e.key === 'Enter' || e.key === ' '){ e.preventDefault(); toggle(); } });
  });
}
function navFoldAll(folded){ document.querySelectorAll('#nav .nav-group.foldable').forEach(g=>{ if(!folded || !g.querySelector('a.active')) setNavFold(g, folded, false); }); navFoldSave(); }
function setAi(on){
  ME.ai = !!on;
  document.querySelectorAll('.ai-sum').forEach(el=>{ el.hidden = !ME.ai; });
  document.querySelectorAll('.ai-nav').forEach(el=>{ el.hidden = !(ME.ai || isAdmin()); });   // 管理员未开启时也能进入设置
  setTerm(ME.term);
}
const views = {};
/* 2.51.1：各页面第二批接口（原来要等第一批返回后才发），进入页面时并行预取 */
const ROUTE_PREFETCH = {
  users: ()=>['/api/admin/sessions', '/api/admin/scim/tokens'],
  system: ()=>['/api/admin/branding', '/api/admin/license', '/api/admin/auth', '/api/admin/upgrade/status', '/api/admin/api', '/api/admin/servers', '/api/admin/storage'],
  traces: ()=>['/api/traces/list?hours=24&service=', '/api/traces/errors?hours=24&service='],
  sites: ()=>['/api/sites'],
  ai: ()=>['/api/ai/pending'],
  cloud: ()=>['/api/cloud/resources'],
  screens: ()=>isManager() ? ['/api/admin/screens/shares'] : [],
};                       // admin.js 注册：views.servers = {enter(el, params){}}
function route(){
  if($('shell').hidden) return;
  const [name, qs] = (location.hash.replace(/^#\/?/,'') || 'overview').split('?');
  if(name === 'custom'){ location.hash = '#/system?tab=sysCustom'; return; }  // 旧入口并入系统设置
  let r = ROUTES[name] ? name : 'overview';
  if((ROUTES[r].admin && !isAdmin() && !(ROUTES[r].mgr && isManager())) || (PLATFORM_ROUTES.has(r) && !isPlatformAdmin())) r = 'overview';
  Object.keys(ROUTES).forEach(k=>{ const v = $('view-'+k); if(v) v.hidden = k !== r; });
  document.querySelectorAll('#nav a[data-route]').forEach(a=>a.classList.toggle('active', a.dataset.route === r || (a.dataset.also || '').split(',').includes(r)));
  const ag = document.querySelector('#nav a.active') && document.querySelector('#nav a.active').closest('.nav-group.folded');
  if(ag) setNavFold(ag, false, true);                                  // 打开的页面所在分组自动展开
  document.querySelectorAll('#tabbar a[data-tab]').forEach(a=>a.classList.toggle('active', a.dataset.tab === r));
  $('tabMore').classList.toggle('active', !['overview','history','ai','terminal'].includes(r));
  $('pageTitle').textContent = ROUTES[r].title;
  BRAND.page = ROUTES[r].title;
  document.title = ROUTES[r].title + ' · ' + brandName();
  document.body.classList.remove('nav-open');
  document.body.dataset.page = r;
  const pf = ROUTE_PREFETCH[r]; if(pf && views[r]) prefetch(pf());
  if(r !== 'overview' && views[r]) views[r].enter($('view-'+r), new URLSearchParams(qs || ''));
  if(window.applyFieldTips) window.applyFieldTips($('view-'+r));
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', route);

/* 手机底部导航：向下滚动自动收起，向上滚动或回到顶部 / 页底时出现，让内容铺满屏幕 */
(function(){
  const bar = $('tabbar'); if(!bar) return;
  const mq = window.matchMedia('(max-width:900px)');
  let last = window.pageYOffset || 0, queued = false, hidden = false;
  const show = on=>{
    if(on === hidden) return;
    hidden = on;
    document.body.classList.toggle('tab-hidden', on);
  };
  const update = ()=>{
    queued = false;
    if(!mq.matches || document.body.classList.contains('ai-typing') || document.body.classList.contains('ai-list-open')
       || document.body.classList.contains('nav-open')){ show(false); last = window.pageYOffset || 0; return; }
    const y = Math.max(0, window.pageYOffset || 0);
    const dy = y - last;
    last = y;
    if(y < 48){ show(false); return; }                                   // 顶部：始终出现
    if(document.documentElement.scrollHeight - y - window.innerHeight < 60){ show(false); return; }
    if(dy > 6) show(true);
    else if(dy < -6) show(false);
  };
  window.addEventListener('scroll', ()=>{ if(!queued){ queued = true; requestAnimationFrame(update); } }, {passive:true});
  window.addEventListener('resize', ()=>{ last = window.pageYOffset || 0; show(false); }, {passive:true});
  window.addEventListener('hashchange', ()=>{ last = 0; show(false); });
})();

/* =========================== 4 弹层与提示 =========================== */
/* 弹层栈：抽屉 / 通用弹窗 / 趋势弹窗。打开时背景不可聚焦，Esc 关闭最上层，关闭后焦点归还 */
const layers = [];
function pushLayer(el, close, opener, raw){
  layers.push({el, close, opener: opener || document.activeElement, raw: !!raw});
  $('shell').inert = true; document.body.classList.add('no-scroll');
}
function popLayer(el){
  const i = layers.findIndex(l=>l.el === el); if(i < 0) return;
  const [l] = layers.splice(i, 1);
  if(!layers.length){ $('shell').inert = false; document.body.classList.remove('no-scroll'); }
  if(l.opener && l.opener.isConnected && l.opener.focus) l.opener.focus();
}
function closeAllLayers(){ while(layers.length) layers[layers.length-1].close(true); }
function trapFocus(e, root){
  const f = [...root.querySelectorAll('button:not([disabled]),[href],input:not([disabled]),select,textarea,[tabindex]:not([tabindex="-1"])')]
    .filter(x=>!x.hidden && x.offsetParent !== null);
  if(!f.length) return;
  const first = f[0], last = f[f.length-1];
  if(e.shiftKey && (document.activeElement === first || !root.contains(document.activeElement))){ e.preventDefault(); last.focus(); }
  else if(!e.shiftKey && document.activeElement === last){ e.preventDefault(); first.focus(); }
}
document.addEventListener('keydown', e=>{
  const top = layers[layers.length-1];
  if(!top){ if(e.key === 'Escape'){ hideTip(); document.body.classList.remove('nav-open'); } return; }
  if(top.raw) return;                               // 终端窗口：Esc / Tab 交给终端（vim、命令补全）
  if(e.key === 'Escape'){
    if(top.el === $('trendModal') && drag){ drag = null; hideBrush(); return; }
    e.preventDefault(); top.close();
  }else if(e.key === 'Tab') trapFocus(e, top.el);
});

function toast(msg, type){
  const t = document.createElement('div');
  t.className = 'toast' + (type ? ' '+type : ''); t.textContent = msg;
  $('toasts').appendChild(t);
  setTimeout(()=>t.remove(), type === 'err' ? 7000 : 4000);
}

/* 通用弹窗：dialog({title, html, wide, buttons:[{label, cls, onClick(d)}]}) → d = {body, close(), setButtons()} */
let dlgState = null;
function dialog(opt){
  if(dlgState) dlgState.close(true);
  const mask = $('dlg'), box = mask.firstElementChild;
  box.classList.toggle('wide', !!opt.wide);
  $('dlgTitle').textContent = opt.title || '';
  const oldBody = $('dlgBody'), fresh = oldBody.cloneNode(false);    // 新的 body：不残留上一个弹窗的事件监听
  oldBody.replaceWith(fresh);
  $('dlgBody').innerHTML = opt.html || '';
  if(window.applyFieldTips) window.applyFieldTips($('dlgBody'));
  const d = {
    body: $('dlgBody'),
    close(silent){
      if(dlgState !== d) return;
      if(opt.sticky && !silent && !d.unlocked) return;      // 1.6.8: e.g. recovery codes - only the confirm button closes it
      dlgState = null; mask.hidden = true; popLayer(mask);
      if(opt.onClose && !silent) opt.onClose();
    },
    setButtons(btns){
      const foot = $('dlgFoot'); foot.innerHTML = '';
      (btns || []).forEach(b=>{
        const el = document.createElement('button');
        el.type = b.submit ? 'submit' : 'button'; el.className = 'btn ' + (b.cls || ''); el.textContent = b.label;
        if(b.disabled) el.disabled = true;
        el.addEventListener('click', ()=>b.onClick ? b.onClick(d, el) : d.close());
        foot.appendChild(el);
      });
      foot.hidden = !(btns && btns.length);
    },
  };
  d.setButtons(opt.buttons || [{label:'关闭'}]);
  d.opt = opt;
  $('dlgClose').hidden = !!opt.sticky;
  mask.style.zIndex = document.body.classList.contains('aid-open') ? '1300' : '';   // 1.6.7: above the AI drawer
  dlgState = d; mask.hidden = false; pushLayer(mask, s=>d.close(s));
  if(window.Mon && window.Mon.aiAssist) window.Mon.aiAssist.onDialog(d, opt);       // 1.6.3: ✦ AI 帮填
  const firstInput = $('dlgBody').querySelector('input:not([type=hidden]):not([readonly]),select,textarea');
  (firstInput || $('dlgClose')).focus();
  return d;
}
$('dlgClose').addEventListener('click', ()=>dlgState && dlgState.close());
let dlgDown = false;
$('dlg').addEventListener('pointerdown', e=>{ dlgDown = e.target === e.currentTarget; });
$('dlg').addEventListener('click', e=>{ if(dlgDown && e.target === e.currentTarget && dlgState && !dlgState.busy) dlgState.close(); dlgDown = false; });

/* 2.52.1：统一复制。安全上下文先用剪贴板接口；被拒绝或非 HTTPS 时用选区复制（含 iOS）；
   仍失败则弹出可手动复制的小浮层（不占用通用弹窗，复制按钮在弹窗里时不会把原弹窗关掉）。 */
function copyLegacy(text){
  const ta = document.createElement('textarea');
  ta.value = text; ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;';
  document.body.appendChild(ta);
  let ok = false;
  try{ ta.focus(); ta.select(); ta.setSelectionRange(0, text.length); ok = document.execCommand('copy'); }catch(e){ ok = false; }
  ta.remove();
  return ok;
}
function copyManual(text){
  const old = document.getElementById('copyManual'); if(old) old.remove();
  const box = document.createElement('div');
  box.id = 'copyManual'; box.className = 'copy-manual';
  box.innerHTML = '<div class="copy-manual-box"><b>请手动复制</b><span class="muted">浏览器不允许自动复制，长按或按 Ctrl+C 复制下面的内容</span>' +
    '<textarea readonly rows="4"></textarea><div class="tools"><button type="button" class="btn primary">关闭</button></div></div>';
  box.querySelector('textarea').value = text;
  box.querySelector('button').addEventListener('click', ()=>box.remove());
  box.addEventListener('click', e=>{ if(e.target === box) box.remove(); });
  document.body.appendChild(box);
  const ta = box.querySelector('textarea'); ta.focus(); ta.select();
}
/* 2.52.1：CSV 单元格统一转义：加引号；以 = + - @ 制表符 回车开头的文字前加 '，防止 Excel 当公式执行（纯数字不加） */
function csvCell(v){
  if(typeof v === 'number') return String(v);
  let s = String(v == null ? '' : v);
  if(/^[=+\-@\t\r]/.test(s.trimStart()) && !/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?%?$/.test(s.trim())) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
async function copyText(text, okMsg){
  text = String(text == null ? '' : text);
  if(navigator.clipboard && window.isSecureContext){
    try{ await navigator.clipboard.writeText(text); toast(okMsg || '已复制'); return true; }catch(e){ /* 权限被拒等：走下面的兜底 */ }
  }
  if(copyLegacy(text)){ toast(okMsg || '已复制'); return true; }
  copyManual(text);
  return false;
}

function confirmDlg(title, html, okLabel, danger){
  return new Promise(resolve=>{
    let done = false;
    const d = dialog({title, html, onClose:()=>{ if(!done) resolve(false); }, buttons:[
      {label:'取消', onClick:dd=>{ done = true; dd.close(true); resolve(false); }},
      {label: okLabel || '确定', cls: danger ? 'danger' : 'primary', onClick:dd=>{ done = true; dd.close(true); resolve(true); }},
    ]});
    d.onResolve = resolve;
  });
}

/* ============================ 5 数据刷新 ============================ */
let latestCache = {}, histCache = {}, histFetchedAt = 0, lastSnapshotTs = 0, sitesCache = [], histSampled = false;
let latestBuild = '';
let refreshTimer = null, refreshing = false, fetchError = '';

function resetState(){
  latestCache = {}; histCache = {}; histFetchedAt = 0; lastSnapshotTs = 0; sitesCache = []; histSampled = false; fetchError = ''; latestBuild = '';
  trendCache.clear();
  ['kpis','alerts','srvTiles','srvTable','sparks'].forEach(id=>resetHtml($(id), ''));
  tileState.clear(); sparkState.clear();
  ME.username = ''; ME.role = '';
  verLatest = ''; verDismissed = ''; verCheckedAt = 0; renderVerBar();
}
function startRefresh(){ stopRefresh(); refresh(); refreshTimer = setInterval(()=>{ if(!document.hidden) refresh(); }, REFRESH_MS); startVersionCheck(); }
function stopRefresh(){ if(refreshTimer){ clearInterval(refreshTimer); refreshTimer = null; } stopVersionCheck(); }
document.addEventListener('visibilitychange', ()=>{ if(!document.hidden && refreshTimer) refresh(); if(!document.hidden && BRAND.version) checkVersion(false); });

async function refresh(force){
  if(refreshing) return;
  refreshing = true;
  try{
    const [lat, st] = await Promise.all([api('/api/latest?since=' + encodeURIComponent(force || !latestBuild ? '0' : latestBuild)),
      api('/api/sites').catch(e=>{ if(e instanceof AuthError) throw e; return null; })]);
    if(lat && typeof lat.build === 'string' && lat.items){          // 2.0: only the objects that changed
      if(lat.full) latestCache = lat.items;
      else { Object.assign(latestCache, lat.items); (lat.removed || []).forEach(id=>{ delete latestCache[id]; }); }
      latestBuild = lat.build;
    } else latestCache = lat || {};
    if(st) sitesCache = st.sites || [];
    const snapTs = Math.max(0, ...Object.values(latestCache).map(s=>s.ts||0));
    const cacheOld = !histFetchedAt || nowSec()-histFetchedAt > FULL_RELOAD_AFTER;
    if(force || snapTs !== lastSnapshotTs || cacheOld){
      await refreshHistory(force);
      lastSnapshotTs = snapTs;
      onHistoryUpdated();
    }
    fetchError = '';
    renderOverview();
    if(drawerSid) renderDrawer();
  }catch(e){ handleError(e); }
  finally{ refreshing = false; if(!$('shell').hidden) renderStatus(); }
}
async function refreshHistory(forceFull){
  const full = forceFull || !histFetchedAt || nowSec()-histFetchedAt > FULL_RELOAD_AFTER;
  /* 概览火花线用 72 小时历史：2.50 起按小时汇总（平均值 + 峰值），大图趋势仍通过 /api/trend 获取完整分辨率 */
  const data = (await api('/api/history?hours=' + (full ? OVERVIEW_HOURS : 1) + (full ? '&max_points=288' : ''))) || {};
  if(full){ histCache = data; histSampled = true; }
  else Object.keys(data).forEach(sid=>{
    const add = data[sid] || [], cur = histCache[sid];
    if(!cur || !cur.length){ histCache[sid] = add.slice(); return; }
    const lastTs = cur[cur.length-1].ts;
    for(const p of add){ if(p.ts > lastTs) cur.push(p); }
  });
  Object.keys(histCache).forEach(sid=>{ if(!latestCache[sid]) delete histCache[sid]; });
  let maxTs = 0;
  Object.values(histCache).forEach(a=>{ if(a && a.length) maxTs = Math.max(maxTs, a[a.length-1].ts); });
  const cutoff = maxTs - OVERVIEW_HOURS*3600;
  Object.values(histCache).forEach(a=>{ let i=0; while(i<a.length && a[i].ts<cutoff) i++; if(i) a.splice(0,i); });
  histFetchedAt = nowSec();
}
function renderStatus(){
  const snapTs = Math.max(0, ...Object.values(latestCache).map(s=>s.ts||0));
  const dot = $('liveDot'), el = $('updated');
  let cls = 'ok';
  if(!snapTs){ el.textContent = fetchError ? '无法获取数据' : '等待数据'; cls = fetchError ? 'err' : 'warn'; }
  else{
    const age = nowSec()-snapTs;
    el.textContent = `数据更新于 ${fmtTime(snapTs)}（${fmtAgo(age)}）`;
    if(fetchError) cls = 'err'; else if(age > STALE_AFTER) cls = 'warn';
    el.parentElement.title = age > STALE_AFTER ? '超过 ' + fmtSpan(STALE_AFTER) + '没有新的采集数据，请检查采集服务 opspulse-collector' : '采集器每 ' + intervalText() + '采集一次，页面每 30 秒刷新';
  }
  dot.className = 'dot pulse ' + cls;
  const bar = $('errBar');
  bar.hidden = !fetchError;
  if(fetchError) bar.textContent = `刷新失败：${fetchError} · 30 秒后自动重试`;
}
const VERSION_CHECK_MS = 5 * 60 * 1000;
let verTimer = null, verLatest = '', verDismissed = '', verCheckedAt = 0;
function renderVerBar(){
  const bar = $('verBar'); if(!bar) return;
  const show = !!(verLatest && BRAND.version && verLatest !== BRAND.version && verDismissed !== verLatest);
  bar.hidden = !show;
  if(!show){ bar.innerHTML = ''; return; }
  bar.innerHTML = `<span>平台已更新至 v${esc(verLatest)}，请刷新页面以加载最新界面</span><span class="ver-acts"><button type="button" class="btn sm primary" id="verReload">立即刷新</button><button type="button" class="btn sm ghost" id="verDismiss">稍后</button></span>`;
  bar.querySelector('#verReload').addEventListener('click', ()=>location.reload());
  bar.querySelector('#verDismiss').addEventListener('click', ()=>{ verDismissed = verLatest; renderVerBar(); });
}
async function checkVersion(force){
  if(!BRAND.version) return;
  if(!force && Date.now() - verCheckedAt < 60000) return;
  verCheckedAt = Date.now();
  try{
    const r = await fetch('/api/version', {cache: 'no-store'});
    if(!r.ok) return;
    const d = await r.json();
    if(d && d.version && String(d.version) !== BRAND.version){
      verLatest = String(d.version);
      renderVerBar();
    }
  }catch(e){}
}
function startVersionCheck(){
  stopVersionCheck();
  verTimer = setInterval(()=>{ if(!document.hidden) checkVersion(false); }, VERSION_CHECK_MS);
}
function stopVersionCheck(){ if(verTimer){ clearInterval(verTimer); verTimer = null; } }
$('refreshBtn').addEventListener('click', async ()=>{ await refresh(true); if(!fetchError) toast('已刷新'); });

/* ============================ 6 告警规则 ============================ */
const LV = {crit:{n:0,label:'严重',cls:'err'}, warn:{n:1,label:'警告',cls:'warn'}, info:{n:2,label:'提示',cls:'info'}};
function serverAlerts(s){
  if(Array.isArray(s.alerts)) return s.alerts;          // v2.1：告警由后端按阈值计算，页面与通知一致
  const out = [], d = s.data || {};
  if(s.ok === null || !s.ts){ out.push({lv:'info', t:'已加入监控，等待首次采集'}); return out; }
  const age = nowSec() - s.ts;
  if(!s.ok) out.push({lv:'crit', t:'采集失败：' + (s.error || '未知错误')});
  if(age > STALE_AFTER) out.push({lv:'warn', t:'已 ' + fmtSpan(age) + '没有新数据，采集服务可能停止'});
  if(!s.ok) return out;
  const mem = clampPct(d.mem_pct), disk = clampPct(d.disk_pct);
  const load = Number(d.load1) || 0, cpus = Math.max(1, parseInt(d.cpus,10) || 1);
  if(mem >= DEF_THR.mem[1]) out.push({lv:'crit', t:`内存使用率 ${mem}%`}); else if(mem >= DEF_THR.mem[0]) out.push({lv:'warn', t:`内存使用率 ${mem}%`});
  if(disk >= DEF_THR.disk[1]) out.push({lv:'crit', t:`磁盘使用率 ${disk}%`}); else if(disk >= DEF_THR.disk[0]) out.push({lv:'warn', t:`磁盘使用率 ${disk}%`});
  if(load >= 2*cpus) out.push({lv:'crit', t:`负载 ${load.toFixed(2)}，超过 CPU 核数的 2 倍（${cpus} 核）`});
  else if(load >= cpus) out.push({lv:'warn', t:`负载 ${load.toFixed(2)}，已达 CPU 核数（${cpus} 核）`});
  if(/passwordauthentication\s+yes/i.test(d.auth || '')) out.push({lv:'info', t:'SSH 允许密码登录，建议改为仅密钥'});
  return out;
}
function worstLevel(alerts){
  let w = null; alerts.forEach(a=>{ if(a.lv !== 'info' && (!w || LV[a.lv].n < LV[w].n)) w = a.lv; }); return w;
}
function serverStatus(s){
  if(s.ok === null || !s.ts) return {dot:'', label:'等待采集', cls:'muted'};
  if(!s.ok) return {dot:'err', label:'离线', cls:'err'};
  if(nowSec() - s.ts > STALE_AFTER) return {dot:'warn', label:'数据过期', cls:'warn'};
  return {dot:'ok', label:'在线', cls:'ok'};
}

/* ============================ 7 监控总览 ============================ */
let srvFilter = 'all', srvView = 'tiles', srvQuery = '', sparkMetric = 'mem';
try{ srvView = localStorage.getItem('mon.view') || 'tiles'; sparkMetric = localStorage.getItem('mon.spark') || 'mem'; }catch(e){}
const tileState = new Map(), sparkState = new Map();

function groupNote(){
  const n = $('ovNote'); if(!n) return;
  n.hidden = !srvGroup;
  $('ovBar').classList.toggle('on', !!srvGroup);
  if(!srvGroup) return;
  const sc = sortedIds().filter(id=>inGroup(latestCache[id].group_id)).length;
  const st = sitesCache.filter(x=>x.enabled && inGroup(x.group_id)).length;
  setHtml(n, `<span>只显示此分组：${sc} 台服务器 · ${st} 个网站</span><button type="button" class="btn sm" id="ovClear">显示全部</button>`);
}
/* 分组筛选作用于整个总览页：指标卡、告警、服务器、网站、趋势 */
function inGroup(gid){
  if(!srvGroup) return true;
  if(srvGroup === 'none') return !gid;
  return groupAndBelow(+srvGroup).has(gid);
}
function renderOverview(){
  groupNote();
  const ids = sortedIds().filter(id=>inGroup(latestCache[id].group_id));
  const all = ids.map(id=>({s:latestCache[id], alerts:serverAlerts(latestCache[id])}));
  const siteAll = sitesCache.filter(x=>x.enabled && inGroup(x.group_id)).map(x=>({s:{id:'site:'+x.id, name:'网站 '+x.name, sort:1e6, site:true, maint:x.maint},
    alerts:(x.alerts||[]).filter(a=>a.key !== 'pending')}));
  renderKpis(all, siteAll); renderAlerts(all.concat(siteAll)); renderServers(all); renderSparks(ids); renderSites();
}

/* ---------------- 网站与证书 ---------------- */
function certCell(x){
  const l = x.last || {};
  if(!/^https:/i.test(x.url)) return '<span class="dim">-</span>';
  if(!l.cert_expiry) return l.error && /证书/.test(l.error) ? '<span class="badge err">校验失败</span>' : '<span class="dim">-</span>';
  const days = Math.floor((l.cert_expiry - nowSec()) / 86400);
  const cls = days < x.cert_crit ? 'err' : days <= x.cert_warn ? 'warn' : 'ok';
  return `<span class="badge ${cls}">${days < 0 ? '已过期' : days + ' 天'}</span><span class="sub">${esc(fmtDate(l.cert_expiry))} 到期</span>`;
}
function miniSpark(series){
  const pts = (series || []).filter(p=>p[1] && p[2] != null);
  if(pts.length < 2) return '';
  const t0 = series[0][0], t1 = series[series.length-1][0] || t0 + 1, mx = Math.max(...pts.map(p=>p[2]), 1);
  const xy = pts.map(p=>`${((p[0]-t0)/(t1-t0||1)*118+1).toFixed(1)},${(25-p[2]/mx*22).toFixed(1)}`).join(' ');
  const fails = series.filter(p=>!p[1]).map(p=>`<rect x="${((p[0]-t0)/(t1-t0||1)*118+1).toFixed(1)}" y="0" width="2" height="26" fill="var(--err)" opacity=".6"/>`).join('');
  return `<svg class="mini-spark" viewBox="0 0 120 26" preserveAspectRatio="none" aria-hidden="true">${fails}<polyline points="${xy}" fill="none" stroke="var(--accent)" stroke-width="1.2"/></svg>`;
}
function renderSites(){
  const enabled = sitesCache.filter(x=>x.enabled), list = enabled.filter(x=>inGroup(x.group_id));
  $('sitesSection').hidden = !list.length && (!isAdmin() || srvGroup);
  if(!list.length){ setHtml($('sitesTable'), enabled.length ? '<div class="empty">这个分组里没有网站</div>'
    : '<div class="empty">尚未添加网站。管理员可在“网站与证书”中添加要检查的网址和证书。</div>'); $('sitesSummary').textContent=''; return; }
  const bad = list.filter(x=>(x.alerts||[]).some(a=>a.lv==='crit'||a.lv==='warn')).length;
  $('sitesSummary').textContent = bad ? `${bad} 个异常` : `${list.length} 个正常`;
  setHtml($('sitesTable'), `<table class="tbl stack"><thead><tr><th>状态</th><th>网站</th><th>响应（24 小时）</th><th>可用率 24h / 7 天</th><th>SSL 证书</th><th>最近检查</th></tr></thead><tbody>${
    list.map(x=>{
      const l = x.last, lv = worstLevel((x.alerts||[]).filter(a=>a.key!=='pending'));
      const st = !l ? '<span class="badge muted">等待检查</span>' : l.ok ? '<span class="badge ok">正常</span>' : `<span class="badge ${lv==='crit'?'err':'warn'}">异常</span>`;
      const pct = v => v == null ? '-' : v.toFixed(v >= 99.995 ? 0 : 2) + '%';
      return `<tr data-site="${x.id}"><td data-l="状态">${st}</td>
        <td data-l="网站" class="site-name"><b>${esc(x.name)}</b><a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.url)}</a>${l && !l.ok ? `<span class="sub" style="color:var(--err)">${esc(l.error)}</span>` : ''}</td>
        <td data-l="响应"><span class="nowrap">${l && l.ms != null ? l.ms + ' ms' : '-'}${l && l.status ? ' · ' + l.status : ''}</span>${miniSpark(x.series)}</td>
        <td data-l="可用率">${pct(x.up24.pct)} / ${pct(x.up7d.pct)}</td>
        <td data-l="证书">${certCell(x)}</td>
        <td data-l="最近检查" class="nowrap">${l ? esc(fmtAgo(nowSec()-l.ts)) : '-'}</td></tr>`; }).join('')}</tbody></table>`);
}

function renderKpis(all, siteAll){
  const list = all.map(x=>x.s), online = list.filter(s=>s.ok === 1), total = list.length;
  const offline = list.filter(s=>s.ok === 0).map(s=>s.name);
  let crit = 0, warn = 0, info = 0;
  all.concat(siteAll || []).forEach(x=>x.alerts.forEach(a=>{ if(a.lv==='crit') crit++; else if(a.lv==='warn') warn++; else info++; }));
  const mems = online.map(s=>({n:s.name, v:clampPct(s.data.mem_pct)}));
  const disks = online.map(s=>({n:s.name, v:maxDiskPct(s.data)}));
  const cpus = online.filter(s=>s.data.cpu_pct != null).map(s=>({n:s.name, v:clampPct(s.data.cpu_pct)}));
  const avgMem = mems.length ? mems.reduce((a,b)=>a+b.v,0)/mems.length : 0;
  const avgCpu = cpus.length ? cpus.reduce((a,b)=>a+b.v,0)/cpus.length : 0;
  const maxOf = arr => arr.reduce((m,x)=>!m || x.v > m.v ? x : m, null);
  const mMax = maxOf(mems), dMax = maxOf(disks), cMax = maxOf(cpus);
  let users = 0, apps = 0, svcs = 0;
  online.forEach(s=>{ const d=s.data; users += (d.users||[]).length; const sv=d.services||[]; svcs += sv.length; apps += sv.filter(isKeyService).length + (d.containers||[]).length; });
  const onlineCls = !total ? '' : online.length === total ? 'good' : 'crit';
  const alertCls = crit ? 'crit' : warn ? 'warn' : 'good';
  setHtml($('kpis'), `
    <div class="kpi ${onlineCls}"><div class="label">在线服务器</div><div class="value">${online.length}<small> / ${total}</small></div>
      <div class="sub">${!total ? '暂无服务器' : offline.length ? '离线：'+esc(offline.join('、')) : '全部在线'}</div>
      <div class="meter"><i class="${online.length===total?'good':'bad'}" style="width:${total?online.length/total*100:0}%"></i></div></div>
    <div class="kpi ${alertCls}"><div class="label">活动告警</div><div class="value">${crit+warn}</div>
      <div class="sub">严重 ${crit} · 警告 ${warn} · 提示 ${info}</div></div>
    <div class="kpi"><div class="label">平均 CPU 使用率</div><div class="value">${cpus.length ? avgCpu.toFixed(1)+'<small>%</small>' : '--'}</div>
      <div class="sub">${cMax ? '最高 '+esc(cMax.n)+' '+cMax.v+'%' : '等待新版采集数据'}</div>
      <div class="meter"><i class="${pctClass(avgCpu, DEF_THR.cpu)}" style="width:${avgCpu}%"></i></div></div>
    <div class="kpi"><div class="label">平均内存使用率</div><div class="value">${mems.length ? avgMem.toFixed(1)+'<small>%</small>' : '--'}</div>
      <div class="sub">${mMax ? '最高 '+esc(mMax.n)+' '+mMax.v+'%' : '--'}</div>
      <div class="meter"><i class="${pctClass(avgMem)}" style="width:${avgMem}%"></i></div></div>
    <div class="kpi"><div class="label">磁盘最高使用率</div><div class="value">${dMax ? dMax.v+'<small>%</small>' : '--'}</div>
      <div class="sub">${dMax ? esc(dMax.n) : '--'}</div>
      <div class="meter"><i class="${pctClass(dMax?dMax.v:0)}" style="width:${dMax?dMax.v:0}%"></i></div></div>
    <div class="kpi"><div class="label">登录会话</div><div class="value">${users}</div><div class="sub">当前在线的 SSH / 终端会话</div></div>
`);
  const nc = $('navAlertCount');
  nc.className = 'count' + (crit ? ' badge err' : warn ? ' badge warn' : '');
  nc.textContent = crit + warn ? String(crit + warn) : '';
  const tc = $('tabAlertCount');                    // 手机底部导航的红点
  tc.hidden = !(crit + warn); tc.className = 'tab-count' + (crit ? ' err' : ' warn'); tc.textContent = crit + warn > 99 ? '99+' : String(crit + warn);
}

function maintBadge(m){
  return m ? `<span class="badge maint" title="${esc(m.reason)}">🔕 维护中 · 至 ${esc(fmtFull(m.until).slice(-5))}</span>` : '';
}
function renderAlerts(all){
  const rows = [];
  all.forEach(x=>x.alerts.forEach(a=>rows.push({s:x.s, a})));
  rows.sort((p,q)=>LV[p.a.lv].n - LV[q.a.lv].n || p.s.sort - q.s.sort);
  const active = rows.filter(r=>r.a.lv !== 'info').length;
  $('alertSummary').textContent = rows.length ? `${active} 条告警 · ${rows.length - active} 条提示` : '';
  setHtml($('alerts'), rows.length
    ? rows.map(r=>`<div class="alert${r.s.maint ? ' muted-alert' : ''}" data-sid="${esc(r.s.id)}" tabindex="0" role="button">
        <span class="sev"><span class="badge ${LV[r.a.lv].cls}">${LV[r.a.lv].label}</span></span>
        <span class="srv">${esc(r.s.name)}${r.s.maint ? ' <span title="维护中，不发通知">🔕</span>' : ''}</span><span class="msg">${esc(r.a.t)}</span></div>`).join('')
    : '<div class="alert-ok"><span class="dot ok"></span>所有服务器运行正常，没有告警</div>');
}

let srvGroup = '';
function matchesFilter(x){
  if(srvFilter === 'issue' && !worstLevel(x.alerts)) return false;      // 只看警告 / 严重；等待首次采集不算异常
  if(srvQuery){
    const q = srvQuery.toLowerCase(), d = x.s.data || {};
    if(![x.s.name, x.s.id, d.os, d.hostname].some(v=>String(v||'').toLowerCase().includes(q))) return false;
  }
  return true;
}

const PHYS_IF = [6, 62, 69, 117];
const VENDOR_LABEL = {h3c:'H3C', huawei:'华为', cisco:'Cisco', fortinet:'飞塔 FortiGate', other:'网络设备'};
function gauge(trend, title, k1, k2, v, pct, cls){
  return `<button type="button" class="gauge"${trend ? ` data-trend="${trend}"` : ''} title="${esc(title)}">
      <span class="k"><span>${k1}</span><span>${k2 || ''}</span></span><span class="v">${v}</span>
      <span class="bar"><i class="${cls}" style="width:${pct || 0}%"></i></span></button>`;
}
function netGaugesHtml(d, sid){
  const cpu = d.cpu_pct == null ? null : clampPct(d.cpu_pct), mem = d.mem_pct == null ? null : clampPct(d.mem_pct);
  const tot = d.if_total || 0, up = d.if_up || 0, down = d.if_down || 0;
  const f = d.fgt;
  return `<div class="gauges">
    ${gauge('cpu', 'CPU 使用率，点击查看趋势', 'CPU', '', cpu == null ? '--' : cpu + '%', cpu, pctClass(cpu, thrOf(sid,'cpu')))}
    ${gauge('mem', '内存使用率，点击查看趋势', '内存', '', mem == null ? '--' : mem + '%', mem, pctClass(mem, thrOf(sid,'mem')))}
    ${gauge('', '已连接接口 / 接口总数', '接口', down ? down + ' 断开' : '', up + '/' + tot, tot ? Math.round(up / tot * 100) : 0, down ? 'mid' : 'good')}
    ${f && f.sessions != null ? gauge('', '当前会话数', '会话', '', String(f.sessions), 0, 'good')
      : gauge('net_rx', '所有物理接口的入流量合计，点击查看趋势', '流量', '入', fmtRate(d.net_rx_rate), 0, 'good')}
  </div>`;
}
function devGaugesHtml(d){
  const nums = (d.items || []).filter(x=>!x.rows && (x.type === 'gauge' || x.type === 'counter' || x.type === 'status')).slice(0, 4);
  const cls = lv => lv === 'crit' ? 'bad' : lv === 'warn' ? 'mid' : 'good';
  const g = nums.map(x=>{
    const v = x.value == null ? '--' : x.type === 'status' ? (x.text || x.value) : (Math.round(x.value * 100) / 100) + (x.unit ? ' ' + x.unit : '');
    const pct = x.unit === '%' && typeof x.value === 'number' ? Math.max(0, Math.min(100, x.value)) : (x.value == null ? 0 : 100);
    return `<button type="button" class="gauge" title="${esc(x.name)}"><span class="k"><span>${esc(x.name)}</span></span>
      <span class="v" data-i18n-skip>${esc(String(v))}</span><span class="bar"><i class="${x.value == null ? '' : cls(x.lv)}" style="width:${pct}%"></i></span></button>`;
  });
  if(g.length < 4 && d.ping) g.push(gauge('', 'Ping 延迟与丢包', 'Ping', d.ping.ok ? '丢包 ' + d.ping.loss + '%' : '',
    d.ping.ok ? (d.ping.rtt_ms ?? '-') + ' ms' : '不通', d.ping.ok ? 100 : 100, d.ping.ok ? (d.ping.loss ? 'mid' : 'good') : 'bad'));
  ['http', 'dns', 'ntp'].forEach(k=>{ if(g.length < 4 && d[k]) g.push(gauge('', k.toUpperCase() + ' 检查', k.toUpperCase(), '',
    d[k].ok ? (k === 'ntp' ? d[k].offset_ms + ' ms' : d[k].ms + ' ms') : '失败', 100, d[k].ok ? 'good' : 'bad')); });
  const tcp = d.tcp || [];
  if(g.length < 4 && tcp.length){ const up = tcp.filter(t=>t.ok).length;
    g.push(gauge('', 'TCP 端口 ' + tcp.map(t=>t.port).join(', '), 'TCP', tcp.length + ' 个端口', up + '/' + tcp.length, Math.round(up / tcp.length * 100), up === tcp.length ? 'good' : 'bad')); }
  return `<div class="gauges">${g.join('')}</div>`;
}
function gaugesHtml(d, sid){
  if(d.kind === 'net') return netGaugesHtml(d, sid);
  if(d.kind === 'device') return devGaugesHtml(d);
  const mem = clampPct(d.mem_pct), disk = clampPct(d.disk_pct), cpu = d.cpu_pct == null ? null : clampPct(d.cpu_pct);
  const diskTxt = (d.disk_pct && d.disk_pct !== '?') ? d.disk_pct : '?';
  const load = Number(d.load1) || 0, cpus = Math.max(1, parseInt(d.cpus,10) || 1);
  const loadPct = Math.min(100, Math.round(load/cpus*100));
  const lt = thrOf(sid, 'load'), loadCls = load >= lt[1]*cpus ? 'bad' : load >= lt[0]*cpus ? 'mid' : 'good';
  return `<div class="gauges">
    <button type="button" class="gauge" data-trend="cpu" title="CPU 使用率${d.cpu_iowait!=null ? '，IO 等待 '+d.cpu_iowait+'%' : ''}，点击查看趋势">
      <span class="k"><span>CPU</span><span>${d.cpu_iowait!=null ? 'IO '+d.cpu_iowait+'%' : ''}</span></span><span class="v">${cpu==null ? '--' : cpu+'%'}</span>
      <span class="bar"><i class="${pctClass(cpu, thrOf(sid,'cpu'))}" style="width:${cpu||0}%"></i></span></button>
    <button type="button" class="gauge" data-trend="mem" title="内存 ${esc(d.mem_used||0)}/${esc(d.mem_total||0)} MB，点击查看趋势">
      <span class="k"><span>内存</span></span><span class="v">${mem}%</span>
      <span class="bar"><i class="${pctClass(mem, thrOf(sid,'mem'))}" style="width:${mem}%"></i></span></button>
    <button type="button" class="gauge" data-trend="disk" title="磁盘 ${esc(d.disk_used||'')}/${esc(d.disk_total||'')}，点击查看趋势">
      <span class="k"><span>${d.kind === 'windows' ? '磁盘 C:' : '磁盘 /'}</span></span><span class="v">${esc(diskTxt)}</span>
      <span class="bar"><i class="${pctClass(disk, thrOf(sid,'disk'))}" style="width:${disk}%"></i></span></button>
    ${d.kind === 'windows' ? gauge('net_rx', '网络入 / 出流量，点击查看趋势', '网络', cpus + ' 核', '↓' + fmtRate(d.net_rx_rate), 0, 'good') : `
    <button type="button" class="gauge" data-trend="load" title="1/5/15 分钟负载 ${load.toFixed(2)} / ${(Number(d.load5)||0).toFixed(2)} / ${(Number(d.load15)||0).toFixed(2)}，点击查看趋势">
      <span class="k"><span>负载</span><span>${cpus} 核</span></span><span class="v">${load.toFixed(2)}</span>
      <span class="bar"><i class="${loadCls}" style="width:${loadPct}%"></i></span></button>`}
  </div>`;
}

function tileHtml(x){
  const s = x.s, d = s.data || {}, st = serverStatus(s);
  const crit = x.alerts.filter(a=>a.lv==='crit').length, warn = x.alerts.filter(a=>a.lv==='warn').length;
  const badges = (crit ? `<span class="badge err">${crit} 严重</span>` : '') + (warn ? `<span class="badge warn">${warn} 警告</span>` : '') +
    `<span class="badge ${st.cls}">${st.label}</span>` + maintBadge(s.maint);
  const body = s.ok === 1 ? gaugesHtml(d, s.id)
    : s.ok === 0 ? `<div class="tile-err">${esc(s.error || '采集失败')}</div>`
    : '<div class="tile-err" style="color:var(--muted);background:var(--panel2)">已加入监控，等待首次采集（约 10 秒）</div>';
  const foot = s.ok === 1 && d.kind === 'net'
    ? `<span><b>${esc(VENDOR_LABEL[d.vendor] || '网络设备')}</b> ${esc(d.hostname || '')}</span><span>运行 <b>${esc(prettyUptime(d.uptime))}</b></span>` +
      (d.net_rx_rate != null ? `<span>流量 <b>↓${fmtRate(d.net_rx_rate)} ↑${fmtRate(d.net_tx_rate)}</b></span>` : '') +
      `<span>响应 ${d.rtt_ms != null ? d.rtt_ms + ' ms' : '--'} · 采集 ${validTs(s.ts) ? fmtAgo(nowSec()-s.ts) : '--'}</span>`
    : s.ok === 1 && d.kind === 'device'
    ? `<span><b>${esc(d.template_name || d.hostname || '通用设备')}</b></span>` + (d.uptime ? `<span>运行 <b>${esc(prettyUptime(d.uptime))}</b></span>` : '') +
      `<span>采集 ${validTs(s.ts) ? fmtAgo(nowSec()-s.ts) : '--'}</span>`
    : s.ok === 1
    ? `<span><b>${esc(d.os || '-')}</b></span><span>运行 <b>${esc(prettyUptime(d.uptime))}</b></span>` +
      (d.net_rx_rate != null ? `<span>网络 <b>↓${fmtRate(d.net_rx_rate)} ↑${fmtRate(d.net_tx_rate)}</b></span>` : '') +
      `<span>采集 ${validTs(s.ts) ? fmtAgo(nowSec()-s.ts) : '--'}</span>`
    : `<span>最近采集 ${validTs(s.ts) ? fmtFull(s.ts) : '--'}</span>`;
  return `<div class="tile-head"><span class="dot ${st.dot}"></span><b>${esc(s.name)}</b><span class="badges">${badges}</span></div>${body}<div class="tile-foot">${foot}</div>`;
}

/* 1.7.0: lists of many objects are paged (PAGE_SIZE per page) so the overview stays responsive with 1,000+ objects */
const PAGE_SIZE = 200;
const pages = {srv: 0, spark: 0};
function pageOf(key, list){
  const n = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
  if(pages[key] >= n) pages[key] = n - 1;
  return list.slice(pages[key] * PAGE_SIZE, (pages[key] + 1) * PAGE_SIZE);
}
function renderPager(hostId, key, total){
  const host = $(hostId); if(!host) return;
  const n = Math.ceil(total / PAGE_SIZE);
  host.hidden = n <= 1;
  if(n <= 1){ setHtml(host, ''); return; }
  const p = pages[key], from = p * PAGE_SIZE + 1, to = Math.min(total, (p + 1) * PAGE_SIZE);
  setHtml(host, `<button type="button" class="btn sm ghost" data-page="${p - 1}" ${p ? '' : 'disabled'}>‹ 上一页</button>
    <span class="pager-txt"><b>${from}–${to}</b> / ${total}</span>
    <button type="button" class="btn sm ghost" data-page="${p + 1}" ${p < n - 1 ? '' : 'disabled'}>下一页 ›</button>`);
  if(!host.__wired){ host.__wired = true; host.addEventListener('click', e=>{
    const b = e.target.closest('[data-page]'); if(!b || b.disabled) return;
    pages[key] = Math.max(0, parseInt(b.dataset.page, 10) || 0); renderOverview();
    host.scrollIntoView({block: 'nearest'});
  }); }
}
function renderServers(all){
  const matched = all.filter(matchesFilter);
  const shown = pageOf('srv', matched);
  renderPager('srvPager', 'srv', matched.length);
  $('srvTiles').hidden = srvView !== 'tiles';
  $('srvTable').hidden = srvView !== 'table';
  if(srvView === 'tiles'){
    const host = $('srvTiles');
    const sig = shown.map(x=>x.s.id).join(',');
    if(host.dataset.sig !== sig || shown.some(x=>!tileState.has(x.s.id))){
      host.innerHTML = ''; tileState.clear(); host.dataset.sig = sig;
      shown.forEach(x=>{ const el = document.createElement('article'); el.className = 'tile'; el.dataset.sid = x.s.id;
        el.tabIndex = 0; el.setAttribute('role','button'); host.appendChild(el); tileState.set(x.s.id, el); });
      if(!shown.length) host.innerHTML = `<div class="panel panel-pad empty">${all.length ? '没有符合条件的服务器' : '还没有监控中的服务器'}</div>`;
    }
    shown.forEach(x=>{
      const el = tileState.get(x.s.id), w = worstLevel(x.alerts);
      el.className = 'tile ' + (x.s.ok === null ? 'sev-none' : w ? 'sev-'+w : '');
      el.setAttribute('aria-label', x.s.name + ' ' + serverStatus(x.s).label + '，打开详情');
      setHtml(el, tileHtml(x));
    });
  }else{
    const rows = shown.map(x=>{
      const s = x.s, d = s.data || {}, st = serverStatus(s), w = worstLevel(x.alerts);
      const mem = clampPct(d.mem_pct), disk = maxDiskPct(d), load = Number(d.load1)||0, cpus = Math.max(1,parseInt(d.cpus,10)||1);
      const cpu = d.cpu_pct == null ? null : clampPct(d.cpu_pct);
      const bar = (v, txt, cls) => `<div class="cell-bar"><span class="bar"><i class="${cls}" style="width:${v}%"></i></span><span>${txt}</span></div>`;
      return `<tr class="click" data-sid="${esc(s.id)}" tabindex="0">
        <td data-l="状态"><span class="badge ${st.cls}">${st.label}</span>${w ? ` <span class="badge ${LV[w].cls}">${x.alerts.filter(a=>a.lv===w).length}</span>` : ''}</td>
        <td data-l="服务器"><b>${esc(s.name)}</b><span class="sub">${esc(d.hostname || s.id)}</span></td>
        <td data-l="系统">${esc(d.os || '-')}</td>
        <td data-l="CPU">${s.ok===1 && cpu!=null ? bar(cpu, cpu+'%', pctClass(cpu, thrOf(s.id,'cpu'))) : '-'}</td>
        <td data-l="内存">${s.ok===1 && d.mem_pct != null ? bar(mem, mem+'%', pctClass(mem, thrOf(s.id,'mem'))) : '-'}</td>
        <td data-l="磁盘（最高）">${s.ok===1 && d.kind !== 'net' && d.kind !== 'device' ? bar(disk, disk+'%', pctClass(disk, thrOf(s.id,'disk'))) : '-'}</td>
        <td data-l="负载" class="num">${s.ok===1 && !d.kind ? load.toFixed(2)+' <span class="muted">/ '+cpus+' 核</span>'
          : s.ok===1 && d.kind === 'net' ? '<span class="muted">接口</span> ' + (d.if_up||0) + '/' + (d.if_total||0)
          : s.ok===1 && d.kind === 'device' ? '<span class="muted">监控项</span> ' + (d.items||[]).length : '-'}</td>
        <td data-l="网络" class="nowrap">${s.ok===1 && d.net_rx_rate!=null ? '↓'+fmtRate(d.net_rx_rate)+'<span class="sub">↑'+fmtRate(d.net_tx_rate)+'</span>' : '-'}</td>
        <td data-l="采集" class="nowrap">${validTs(s.ts) ? fmtAgo(nowSec()-s.ts) : '--'}</td></tr>`;
    }).join('');
    setHtml($('srvTable'), `<table class="tbl stack"><thead><tr><th>状态</th><th>服务器</th><th>系统</th><th>CPU</th><th>内存</th><th>磁盘（最高）</th><th class="num">负载</th><th>网络</th><th>采集</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="9" class="empty">${all.length ? '没有符合条件的服务器' : '还没有监控中的服务器'}</td></tr>`}</tbody></table>`);
  }
}

function initOverviewControls(){
  $('srvSearch').addEventListener('input', e=>{ srvQuery = e.target.value.trim(); pages.srv = pages.spark = 0; renderOverview(); });
  $('ovBar').addEventListener('click', e=>{
    if(!e.target.closest('#ovClear')) return;
    $('srvGroup').value = ''; $('srvGroup').dispatchEvent(new Event('change'));
  });
  $('srvGroup').addEventListener('change', e=>{
    srvGroup = e.target.value;
    try{ localStorage.setItem('monitor_group', srvGroup); }catch(err){}
    pages.srv = pages.spark = 0; groupNote(); renderOverview();
  });
  $('srvFilter').addEventListener('click', e=>{ const b=e.target.closest('button'); if(!b) return; srvFilter=b.dataset.filter; pages.srv = 0;
    $('srvFilter').querySelectorAll('button').forEach(x=>x.classList.toggle('active', x===b)); renderOverview(); });
  const setView = v=>{ srvView = v; try{ localStorage.setItem('mon.view', v); }catch(e){}
    $('srvView').querySelectorAll('button').forEach(x=>x.classList.toggle('active', x.dataset.view===v)); renderOverview(); };
  $('srvView').addEventListener('click', e=>{ const b=e.target.closest('button'); if(b) setView(b.dataset.view); });
  $('srvView').querySelectorAll('button').forEach(x=>x.classList.toggle('active', x.dataset.view===srvView));
  $('sparkMetric').innerHTML = ['cpu','mem','disk','load','net_rx','net_tx'].map(k=>`<button type="button" data-m="${k}">${METRICS[k].short}</button>`).join('');
  const syncSpark = ()=>$('sparkMetric').querySelectorAll('button').forEach(x=>x.classList.toggle('active', x.dataset.m===sparkMetric));
  syncSpark();
  $('sparkMetric').addEventListener('click', e=>{ const b=e.target.closest('button'); if(!b) return; sparkMetric=b.dataset.m;
    try{ localStorage.setItem('mon.spark', sparkMetric); }catch(_){} syncSpark(); sparkState.clear(); renderSparks(sortedIds()); });
  // 点击：卡片 → 详情；卡片里的指标 → 趋势；告警行 / 列表行 → 详情
  const openFrom = e=>{
    const g = e.target.closest('[data-trend]');
    const host = e.target.closest('[data-sid]');
    if(!host) return;
    if(g){ e.stopPropagation(); openTrend(host.dataset.sid, g.dataset.trend, g); return; }
    if(host.dataset.sid.startsWith('site:')){ $('sitesSection').scrollIntoView({behavior:'smooth', block:'start'}); return; }
    openDrawer(host.dataset.sid, host);
  };
  ['srvTiles','srvTable','alerts'].forEach(id=>{
    $(id).addEventListener('click', openFrom);
    $(id).addEventListener('keydown', e=>{ if((e.key==='Enter'||e.key===' ') && e.target.matches('[data-sid]')){ e.preventDefault(); openDrawer(e.target.dataset.sid, e.target); } });
  });
  $('sparks').addEventListener('click', e=>{ const c=e.target.closest('.spark'); if(c) openTrend(c.dataset.sid, sparkMetric, c); });
}

function renderSparks(ids){
  const host = $('sparks');
  const all = ids.filter(id=>(histCache[id]||[]).length >= 2);
  const list = pageOf('spark', all);
  renderPager('sparkPager', 'spark', all.length);
  if(!list.length){ resetHtml(host, '<div class="panel panel-pad empty">暂无历史数据</div>'); host.dataset.sig=''; sparkState.clear(); return; }
  const sig = list.join(',');
  if(host.dataset.sig !== sig || list.some(id=>!sparkState.has(id))){
    resetHtml(host, ''); sparkState.clear(); host.dataset.sig = sig;
    list.forEach(id=>{ const el=document.createElement('button'); el.type='button'; el.className='spark'; el.dataset.sid=id; host.appendChild(el); sparkState.set(id,{el,key:''}); });
  }
  list.forEach(id=>{
    const pts = histCache[id], st = sparkState.get(id);
    const key = sparkMetric+'|'+pts.length+'|'+pts[pts.length-1].ts+'|'+serverName(id);
    if(st.key === key) return;
    st.key = key; st.el.innerHTML = sparkHtml(id, pts, METRICS[sparkMetric]);
    st.el.setAttribute('aria-label', serverName(id)+' 最近 72 小时'+METRICS[sparkMetric].label+'，点击查看大图');
  });
}
function sparkHtml(sid, pts, m){
  const W = 600, H = 80, pad = 4;
  const t1 = pts[pts.length-1].ts, t0 = t1 - OVERVIEW_HOURS*3600, span = Math.max(1, t1-t0);
  const series = toSeries(pts, m.field);
  const cpus = cpusOf(sid) || 1;
  const vmax = m.kind === 'pct' ? 100 : m.kind === 'load' ? Math.max(cpus*1.2, ...series.map(p=>p.v*1.15), 0.5)
    : Math.max(1, ...series.map(p=>p.v*1.15));
  const sx = t => (t-t0)/span*W, sy = v => pad + (H-pad*2)*(1 - Math.max(0, Math.min(vmax, v))/vmax);
  let line = '', peak = '';
  /* 2.50：概览历史按时间段汇总（72 小时约 1 小时一个点），断线判定按点间隔放宽，否则每个点都会被当成孤立点 */
  const step = pts.length > 2 ? (pts[pts.length-1].ts - pts[0].ts) / (pts.length - 1) : 0;
  const gap = Math.max(GAP, pts.some(p=>p.mx) ? step * 2.5 : 0);
  splitSegments(series, gap).forEach(seg=>{
    const s = downsample(seg, t0, span/300);
    line += (s.length === 1 ? `M ${(sx(s[0].t)-1).toFixed(1)} ${sy(s[0].v).toFixed(1)} L ${(sx(s[0].t)+1).toFixed(1)} ${sy(s[0].v).toFixed(1)}` : linePath(s, sx, sy)) + ' ';
  });
  /* 2.50：按时间段汇总的点带峰值（mx），淡色虚线画出峰值，平均值看不出的尖峰也能看到 */
  const peaks = toPeaks(pts, m.field);
  if(peaks.length >= 2 && pts.some(p=>p.mx && p.ok !== 0 && (metricValue(p.mx, m.field) || 0) > (metricValue(p, m.field) || 0) + 0.5))
    splitSegments(peaks, gap).forEach(seg=>{ if(seg.length > 1) peak += linePath(seg, sx, sy) + ' '; });
  const refV = m.kind === 'pct' ? thrOf(sid, m.thr)[1] : m.kind === 'load' ? cpus * thrOf(sid,'load')[0] : null;
  const off = offlineRanges(pts, t0, t1).map(([a,b])=>`<rect class="sp-off" x="${(sx(a)-2).toFixed(1)}" y="${H-pad-3}" width="${Math.max(4, sx(b)-sx(a)+4).toFixed(1)}" height="3"/>`).join('');
  const last = series.length ? series[series.length-1].v : null;
  const cls = last == null ? '' : m.kind === 'pct' ? pctClass(last, thrOf(sid, m.thr)) : m.kind === 'load' ? (last >= thrOf(sid,'load')[1]*cpus ? 'bad' : last >= thrOf(sid,'load')[0]*cpus ? 'mid' : 'good') : '';
  if(!series.length) return `<span class="ch"><span class="nm">${esc(serverName(sid))}</span><span class="cv">--</span></span><div class="empty" style="padding:22px 0">升级后开始采集此指标</div>`;
  return `<span class="ch"><span class="nm">${esc(serverName(sid))}</span><span class="cv ${cls}">${last==null ? '--' : fmtMetric(last, m)}</span></span>` +
    `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true" focusable="false">` +
    `<line class="sp-base" x1="0" y1="${H-pad}" x2="${W}" y2="${H-pad}"/>` +
    (refV != null && refV <= vmax ? `<line class="sp-ref" x1="0" y1="${sy(refV).toFixed(1)}" x2="${W}" y2="${sy(refV).toFixed(1)}"/>` : '') +
    (peak ? `<path class="sp-line sp-peak" d="${peak}" stroke="${m.color}"/>` : '') +
    `<path class="sp-line" d="${line}" stroke="${m.color}"/>${off}</svg>` +
    `<span class="cf"><span>${fmtFull(t0)}</span><span>${fmtFull(t1)}</span></span>`;
}

/* ========================= 8 服务器详情抽屉 ========================= */
let drawerSid = null, drawerTab = 'apps';
const showAllSvc = {};
function openDrawer(sid, opener){
  if(!latestCache[sid]) return;
  hideTip();
  const already = !!drawerSid;
  drawerSid = sid; drawerTab = 'apps';
  resetHtml($('drawerBody'), '');
  renderDrawer();
  if(!already){
    $('drawerMask').hidden = false; $('drawer').hidden = false;
    pushLayer($('drawer'), closeDrawer, opener);
  }
  $('drawerClose').focus();
}
function closeDrawer(){
  if(!drawerSid) return;
  drawerSid = null; $('drawer').hidden = true; $('drawerMask').hidden = true; hideTip();
  popLayer($('drawer'));
}
$('drawerClose').addEventListener('click', closeDrawer);
$('drawerMask').addEventListener('click', closeDrawer);

function renderDrawer(){
  const s = latestCache[drawerSid];
  if(!s){ closeDrawer(); return; }
  const d = s.data || {}, st = serverStatus(s), alerts = serverAlerts(s);
  $('drawerTitle').textContent = s.name;
  $('drawerDot').className = 'dot ' + st.dot;
  const kind = s.conn_type === 'snmp' ? 'net' : s.conn_type === 'device' ? 'device' : s.conn_type === 'windows' ? 'windows' : 'linux';
  const tabList = kind === 'net' ? NET_TABS.filter(t=>t.key !== 'vpn' || (d.fgt && d.fgt.vpn && d.fgt.vpn.length))
    : kind === 'device' ? DEV_TABS.filter(t=>t.key !== 'sys' || d.sys_descr) : kind === 'windows' ? WIN_TABS : (d.mac ? TABS.concat([{key:'mac', label:'Mac'}]) : TABS);
  if(!tabList.some(t=>t.key === drawerTab)) drawerTab = tabList[0].key;
  const kv = kind === 'device' ? [
    ['设备 ID', s.id], ['设备名称（sysName）', d.hostname], ['型号 / 版本', d.os], ['位置', d.location],
    ['运行时间', d.uptime ? prettyUptime(d.uptime) : undefined], ['监控模板', d.template_name],
    ['最近采集', validTs(s.ts) ? fmtDate(s.ts) + '（' + fmtAgo(nowSec()-s.ts) + '）' : '--'],
  ].filter(r=>r[1] !== undefined && r[1] !== '' && r[1] !== null) : kind === 'net' ? [
    ['设备 ID', s.id], ['厂商', VENDOR_LABEL[d.vendor] || d.vendor], ['设备名称（sysName）', d.hostname], ['型号 / 版本', d.os],
    ['位置', d.location], ['运行时间', prettyUptime(d.uptime)], ['接口', d.if_total ? `${d.if_up} 个已连接 / 共 ${d.if_total} 个` : undefined],
    ['流量合计', d.net_rx_rate != null ? `↓ ${fmtRate(d.net_rx_rate)}　↑ ${fmtRate(d.net_tx_rate)}` : undefined],
    ['FortiOS', d.fgt ? d.fgt.version : undefined], ['会话数', d.fgt ? d.fgt.sessions : undefined],
    ['SNMP 响应', d.rtt_ms != null ? d.rtt_ms + ' ms' : undefined], ['采集方式', 'SNMP v2c'],
    ['最近采集', validTs(s.ts) ? fmtDate(s.ts) + '（' + fmtAgo(nowSec()-s.ts) + '）' : '--'],
  ].filter(r=>r[1] !== undefined && r[1] !== '' && r[1] !== null) : [
    ['服务器 ID', s.id], ['主机名', d.hostname], ['系统', d.os], ['IP', d.ip], ['运行时间', prettyUptime(d.uptime)],
    ['CPU 核数', d.cpus], ['IO 等待', d.cpu_iowait != null ? d.cpu_iowait + '%' : undefined],
    ['内存', d.mem_total ? `${d.mem_used} / ${d.mem_total} MB` : undefined],
    ['内存压力', d.mem_pressure ? ({normal:'正常', warn:'偏高', critical:'严重'}[d.mem_pressure] || d.mem_pressure) : undefined],
    ['设备类型', d.device_type && d.device_type !== 'server' ? ({laptop:'笔记本', desktop:'台式机'}[d.device_type] || d.device_type) + (d.endpoint ? '（终端设备）' : '') : undefined],
    ['Swap', d.swap_total ? `${d.swap_used} / ${d.swap_total} MB（${d.swap_pct}%）` : (d.swap_total === 0 ? '未启用' : undefined)],
    ['网络', d.net_rx_rate != null ? `↓ ${fmtRate(d.net_rx_rate)}　↑ ${fmtRate(d.net_tx_rate)}` : undefined],
    ['网卡', d.net_ifaces ? d.net_ifaces.join('、') : undefined], ['TCP 已建立', d.tcp_est],
    ['进程数', d.procs], ['SSH 服务', d.ssh], ['采集方式', s.conn_type === 'local' ? '本机' : s.conn_type === 'agent' ? '监控 Agent' : kind === 'windows' ? 'OpenSSH + PowerShell' : 'SSH'],
    ['最近采集', validTs(s.ts) ? fmtDate(s.ts) + '（' + fmtAgo(nowSec()-s.ts) + '）' : '--'],
  ].filter(r=>r[1] !== undefined && r[1] !== '' && r[1] !== null);
  if(s.group_id && groupPath(s.group_id)) kv.splice(1, 0, ['分组', groupPath(s.group_id)]);
  const tabs = tabList.map(t=>`<button type="button" class="tab${t.key===drawerTab?' active':''}" role="tab" aria-selected="${t.key===drawerTab}" data-tab="${t.key}">${t.label}</button>`).join('');
  const panel = s.ok === 1 ? ({apps:appsHtml, users:usersHtml, ports:portsHtml, procs:procsHtml, winsvc:winSvcHtml, mac:macHtml, ifs:ifsHtml,
    vpn:vpnHtml, sys:sysHtml, dev:(dd)=>window.Mon.deviceItemsHtml ? window.Mon.deviceItemsHtml(dd) : ''})[drawerTab](d, s) : '<div class="empty">暂无数据</div>';
  setHtml($('drawerBody'), `
    <div class="btn-group" style="margin-bottom:12px">
      <span class="badge ${st.cls}">${st.label}</span>${s.ok === 1 && kind === 'linux' && !d.mac ? authBadge(d.auth) : ''}
    </div>
    ${alerts.length ? `<div class="mini-alerts">${alerts.map(a=>`<div><span class="badge ${LV[a.lv].cls}">${LV[a.lv].label}</span>${esc(a.t)}</div>`).join('')}</div>` : ''}
    ${s.ok === 1 ? gaugesHtml(d, s.id) : ''}
    ${kind !== 'net' && kind !== 'device' && (d.disks||[]).length > 1 ? `<div class="grp">磁盘分区</div>${d.disks.map(x=>{ const v=clampPct(x.pct);
      return `<div class="list-item"><b class="mono">${esc(x.mount)}</b><span class="cell-bar" style="min-width:200px"><span class="bar"><i class="${pctClass(v, thrOf(s.id,'disk'))}" style="width:${v}%"></i></span><span style="width:auto">${esc(x.used)}/${esc(x.size)} · ${esc(x.pct)}</span></span></div>`; }).join('')}` : ''}
    <dl class="kv">${kv.map(r=>`<dt>${r[0]}</dt><dd>${esc(r[1])}</dd>`).join('')}</dl>
    <div class="btn-group">
      <button type="button" class="btn" data-trend="mem">查看历史趋势</button>
      ${ME.term && kind !== 'net' && kind !== 'device' && (kind !== 'windows' || ME.term === 'full') ? `<button type="button" class="btn" data-term>${ME.term === 'full' ? '打开终端' : '只读命令行'}</button>` : ''}
      ${isAdmin() && kind === 'device' && d.db && d.db.ok && DB_LOCK_ENGINES.test(d.db.engine || '') ? `<button type="button" class="btn" data-dblocks>锁与长事务</button>` : ''}
      ${ME.ai ? `<a class="btn" href="#/ai?ctx=${encodeURIComponent('server:' + s.id)}" data-go>✦ AI 诊断</a>` : ''}
      ${isAdmin() && kind === 'linux' ? `<a class="btn" href="#/uploads?server=${encodeURIComponent(s.id)}" data-go>上传文件</a>` : ''}
      ${canManage(s.group_id) ? `<a class="btn" href="#/servers?edit=${encodeURIComponent(s.id)}" data-go>管理此服务器</a>` : ''}
      ${canManage(s.group_id) ? (s.maint ? `<a class="btn" href="#/history" data-go>🔕 维护中（至 ${esc(fmtFull(s.maint.until).slice(-5))}）· 管理</a>`
        : `<button type="button" class="btn" data-maint>进入维护（暂停通知）</button>`) : ''}
    </div>
    ${s.maint ? `<div class="callout" style="margin-top:10px">维护中：${esc(s.maint.reason)}。期间告警只记录、不发通知；结束后仍未恢复的告警会再通知。</div>` : ''}
    ${s.ok === 1 ? `<div class="tabs" role="tablist">${tabs}</div><div class="tab-panel" role="tabpanel">${panel}</div>` : ''}`);
}
$('drawerBody').addEventListener('click', e=>{
  const tr = e.target.closest('[data-trend]');
  if(tr){ openTrend(drawerSid, tr.dataset.trend, tr); return; }
  const tb = e.target.closest('.tab');
  if(tb){ drawerTab = tb.dataset.tab; renderDrawer(); const b = $('drawerBody').querySelector(`.tab[data-tab="${drawerTab}"]`); if(b) b.focus(); return; }
  if(e.target.closest('[data-toggle-svc]')){ showAllSvc[drawerSid] = !showAllSvc[drawerSid]; renderDrawer(); return; }
  if(e.target.closest('[data-toggle-if]')){ showAllIf[drawerSid] = !showAllIf[drawerSid]; renderDrawer(); return; }
  const wt = e.target.closest('[data-watch-kind]');
  if(wt){ toggleWatch(drawerSid, wt.dataset.watchKind, wt.dataset.watchName, wt.dataset.on === '1', wt); return; }
  if(e.target.closest('[data-go]')) closeDrawer();
  const sv = e.target.closest('[data-svc],[data-ctr]');
  if(sv){ hideTip(); openService(drawerSid, sv.dataset.ctr || sv.dataset.svc, sv.dataset.ctr ? 'container' : 'service', sv); return; }
  const dl = e.target.closest('[data-dblocks]');
  if(dl){ openDbLocks(drawerSid, dl); return; }
  if(e.target.closest('[data-maint]') && window.MonMaint){ window.MonMaint.quick(drawerSid); return; }
  const tm = e.target.closest('[data-term]');
  if(tm && window.MonTerm) window.MonTerm.open(latestCache[drawerSid], tm);
});

/* ---------------- 服务 / 容器运行详情（实时通过 SSH 查询，只读） ---------------- */
const fmtBytes = n => n == null ? '' : n >= 1073741824 ? (n/1073741824).toFixed(2)+' GB' : n >= 1048576 ? (n/1048576).toFixed(1)+' MB' : Math.round(n/1024)+' KB';
const ACTIVE_CLS = {active:'ok', activating:'warn', reloading:'warn', deactivating:'warn', inactive:'muted', failed:'err'};
function preBlock(lines, empty){
  const t = Array.isArray(lines) ? lines.join('\n') : (lines || '');
  return t.trim() ? `<pre class="code">${esc(t)}</pre>` : `<div class="empty">${empty || '无'}</div>`;
}
function serviceHtml(r){
  const u = r.unit, info = describeApp(r.name);
  let h = info.known ? `<p class="muted" style="margin:0 0 10px">${esc(info.title)} · ${esc(info.desc)}</p>` : '';
  if(!r.systemd && !r.by_name) h += '<div class="callout">该服务器未使用 systemd 或无法读取服务状态，以下为可获取到的信息。</div>';
  if(r.by_name) h += `<div class="callout">没有名为 ${esc(r.name)} 的系统服务，以下按进程名查找。</div>`;
  if(r.systemd && u.load === 'not-found' && !r.by_name) h += `<div class="callout">没有找到名为 ${esc(r.name)} 的服务或进程。</div>`;
  if(r.systemd && u.load !== 'not-found'){
    const kv = [['状态', `<span class="badge ${ACTIVE_CLS[u.active] || 'muted'}">${esc(u.active)}</span> <span class="mono">${esc(u.sub)}</span>`],
      ['开机自启', esc(u.enabled || '-')], ['启动时间', esc(u.since || '-')], ['主进程 PID', esc(u.main_pid && u.main_pid !== '0' ? u.main_pid : '-')],
      ['进程/线程', esc(u.tasks || r.processes.length)], ['内存', esc(fmtBytes(u.memory) || '-')],
      ['重启次数', esc(u.restarts || '0')], ['单元文件', `<span class="mono">${esc(u.path || '-')}</span>`]];
    h += `<dl class="kv">${kv.map(x=>`<dt>${x[0]}</dt><dd>${x[1]}</dd>`).join('')}</dl>`;
  }
  const ps = r.processes || [];
  h += `<div class="grp">运行实例（${ps.length} 个进程）</div>`;
  h += ps.length ? `<div class="table-wrap"><table class="tbl compact"><thead><tr><th>PID</th><th>父 PID</th><th>用户</th><th>CPU%</th><th>内存%</th><th>内存</th><th>已运行</th><th>命令</th></tr></thead><tbody>${
    ps.map(p=>`<tr><td class="mono">${esc(p.pid)}</td><td class="mono">${esc(p.ppid)}</td><td>${esc(p.user)}</td><td>${esc(p.cpu)}</td><td>${esc(p.mem)}</td><td>${esc(fmtBytes(p.rss_kb*1024))}</td><td class="mono">${esc(p.etime)}</td><td class="mono cmd" title="${esc(p.args)}">${esc(p.args)}</td></tr>`).join('')
  }</tbody></table></div>` : '<div class="empty">没有正在运行的进程</div>';
  const pt = r.ports || [];
  if(pt.length) h += `<div class="grp">监听端口</div>` + pt.map(p=>`<div class="list-item"><b class="mono">${esc(p.proto)} ${esc(p.addr)}</b><span class="mono dim">${esc(p.proc)}</span></div>`).join('');
  if(r.extra) h += `<div class="grp">服务专属信息</div>${preBlock(r.extra)}`;
  h += `<div class="grp">最近日志（journalctl，最新 40 行）</div>${preBlock(r.log, '无日志或无权读取')}`;
  return h;
}
function containerHtml(r){
  const i = r.info || {}, st = r.stats || {};
  if(i.error) return `<div class="callout">${esc(i.error)}</div>`;
  const kv = [['状态', `<span class="badge ${i.status === 'running' ? 'ok' : 'err'}">${esc(i.status)}</span>${i.health ? ` <span class="badge ${i.health === 'healthy' ? 'ok' : 'warn'}">${esc(i.health)}</span>` : ''}`],
    ['镜像', `<span class="mono">${esc(i.image)}</span>`], ['启动时间', esc(i.started)], ['重启次数', esc(i.restarts)], ['重启策略', esc(i.restart_policy || '-')],
    ['端口映射', `<span class="mono">${esc(i.ports || '-')}</span>`], ['挂载', `<span class="mono">${esc(i.mounts || '-')}</span>`],
    ['CPU', esc(st.cpu || '-')], ['内存', esc(st.mem_usage ? st.mem_usage + '（' + st.mem_pct + '）' : '-')], ['网络 IO', esc(st.net_io || '-')],
    ['磁盘 IO', esc(st.block_io || '-')], ['进程数', esc(st.pids || '-')]];
  return `<dl class="kv">${kv.map(x=>`<dt>${x[0]}</dt><dd>${x[1]}</dd>`).join('')}</dl>
    <div class="grp">容器内进程</div>${preBlock(r.top)}<div class="grp">最近日志（最新 40 行）</div>${preBlock(r.log)}`;
}
/* 管理员：服务 / 容器操作与“停止时告警” */
const ACT_LABEL = {start:'启动', stop:'停止', restart:'重启', reload:'重载'};
function actionsHtml(sid, unit, kind, r){
  if(!isAdmin()) return '';
  const w = (latestCache[sid] || {}).watch || {services:[], containers:[]};
  const watched = (kind === 'container' ? w.containers : w.services).indexOf(unit) >= 0;
  const running = kind === 'container' ? (r.info || {}).status === 'running' : (r.unit || {}).active === 'active';
  const acts = kind === 'container' ? ['start','restart','stop'] : ['start','restart','reload','stop'];
  return `<div class="svc-actions">
    ${acts.map(a=>`<button type="button" class="btn sm${a==='stop'?' danger':''}" data-act="${a}" ${(a==='start' && running) || (a!=='start' && !running && a!=='restart') ? 'disabled' : ''}>${ACT_LABEL[a]}</button>`).join('')}
    <span class="sep"></span>
    <label class="check" title="该${kind==='container'?'容器':'服务'}停止时产生严重告警并按通知设置发送"><input type="checkbox" data-watch ${watched?'checked':''}> 停止时告警</label></div>`;
}
async function runAction(sid, unit, kind, act, title){
  const s = latestCache[sid];
  const what = (kind === 'container' ? '容器 ' : '服务 ') + unit;
  let confirmName = '';
  if(act === 'stop'){
    const ok = await new Promise(res=>{
      const d = dialog({title:'停止' + what, html:`<div class="callout danger">停止后依赖它的业务会中断。将在 <b>${esc(s.name)}</b> 上执行 <span class="mono">${kind==='container'?'docker':'systemctl'} stop ${esc(unit)}</span>。</div>
        <div class="field"><label for="stopName">请输入 <b class="mono">${esc(unit)}</b> 确认</label><input class="input mono" id="stopName" autocomplete="off"></div>`,
        onClose:()=>res(false), buttons:[{label:'取消'}, {label:'停止', cls:'danger', onClick:dd=>{ confirmName = dd.body.querySelector('#stopName').value.trim();
          if(confirmName !== unit){ dd.body.querySelector('#stopName').focus(); return; } res(true); dd.close(true); }}]});
      d.body.querySelector('#stopName').focus();
    });
    if(!ok){ openService(sid, unit, kind); return; }
  }else{
    const extra = act === 'restart' && /^(nginx|openresty|tengine)(\.service)?$/.test(unit) ? '<p class="muted" style="font-size:12.5px">会先执行 nginx -t 检查配置，不通过则自动取消。重启会中断现有连接，仅改配置时建议用“重载”。</p>'
      : act === 'restart' && /^sshd?(\.service)?$/.test(unit) ? '<p class="muted" style="font-size:12.5px">重启 SSH 不会断开已建立的连接，但配置有误时新连接会失败。</p>' : '';
    if(!await confirmDlg(ACT_LABEL[act] + what, `确定在 <b>${esc(s.name)}</b> 上${ACT_LABEL[act]}${esc(what)}？操作会记入操作日志。${extra}`, ACT_LABEL[act], act !== 'reload')){ openService(sid, unit, kind); return; }
  }
  const d = dialog({title: ACT_LABEL[act] + what + ' · ' + s.name, html:'<div class="empty">正在执行…</div>', buttons:[]});
  try{
    const r = await api('/api/admin/service-action', {server: sid, kind, name: unit, action: act, confirm: confirmName});
    if(dlgState !== d) return;
    d.body.innerHTML = `<div class="callout ${r.ok ? '' : 'danger'}">${r.ok ? '执行成功' : (r.precheck === 'fail' ? '已取消' : '执行未成功')}${r.state ? '，当前状态：<b>' + esc(r.state) + '</b>' : ''}</div>
      ${r.output ? `<pre class="code">${esc(r.output)}</pre>` : ''}${(r.log||[]).length ? `<div class="grp">最近日志</div><pre class="code">${esc(r.log.join('\n'))}</pre>` : ''}`;
    toast(ACT_LABEL[act] + (r.ok ? '成功' : '未成功'), r.ok ? '' : 'err');
  }catch(e){
    if(e instanceof AuthError){ d.close(true); handleError(e); return; }
    if(dlgState === d) d.body.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`;
  }
  if(dlgState === d) d.setButtons([{label:'返回详情', onClick:()=>openService(sid, unit, kind)}, {label:'关闭', cls:'primary'}]);
}
function openService(sid, name, kind, opener){
  const s = latestCache[sid]; if(!s) return;
  const title = (kind === 'container' ? '容器 ' : '服务 ') + shortSvc(name) + ' · ' + s.name;
  const load = async d => {
    d.body.innerHTML = '<div class="empty">正在查询运行状态…（实时连接服务器，约需几秒）</div>';
    try{
      const r = await api('/api/service?server=' + encodeURIComponent(sid) + '&kind=' + kind + '&name=' + encodeURIComponent(name));
      if(dlgState !== d) return;
      const unit = kind === 'container' ? name : (r.systemd && r.unit && r.unit.id && r.unit.load !== 'not-found' ? r.unit.id : '');
      d.body.innerHTML = (unit ? actionsHtml(sid, unit, kind, r) : '') + (kind === 'container' ? containerHtml(r) : serviceHtml(r)) +
        `<p class="muted" style="font-size:12px;margin-top:10px">查询时间 ${esc(fmtFull(r.ts))}</p>`;
      d.body.onclick = async e=>{
        const b = e.target.closest('[data-act]');
        if(b && !b.disabled){ runAction(sid, unit, kind, b.dataset.act, title); return; }
      };
      d.body.onchange = async e=>{
        if(!e.target.matches('[data-watch]')) return;
        const cb = e.target; cb.disabled = true;
        try{ const res = await api(`/api/admin/servers/${encodeURIComponent(sid)}/watch`, {kind, name: unit, on: cb.checked});
          if(latestCache[sid]) latestCache[sid].watch = res.watch;
          toast(cb.checked ? '已加入监控：停止时告警' : '已取消监控'); if(drawerSid) renderDrawer(); }
        catch(err){ cb.checked = !cb.checked; if(err instanceof AuthError) handleError(err); else toast(err.message, 'err'); }
        finally{ cb.disabled = false; }
      };
    }catch(e){
      if(dlgState !== d) return;
      if(e instanceof AuthError){ d.close(true); handleError(e); return; }
      d.body.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`;
    }
  };
  const btns = [{label:'刷新', onClick:d=>load(d)}];
  if(ME.term && window.MonTerm) btns.push({label: ME.term === 'full' ? '打开终端' : '只读命令行', onClick:d=>{ d.close(true); window.MonTerm.open(s, opener); }});
  btns.push({label:'关闭', cls:'primary'});
  const d = dialog({title, wide:true, html:'', buttons:btns});
  load(d);
}

/* ---------------- 2.51 数据库锁与长事务（只读查询，语句字面量已脱敏） ---------------- */
const DB_LOCK_ENGINES = /^(mysql|mariadb|tdsql|goldendb|postgresql|opengauss|timescaledb|pgvector)$/;
function dbRowsHtml(rows, cols, empty){
  if(!rows || !rows.length) return `<div class="empty">${empty}</div>`;
  return `<div class="table-wrap"><table class="dbl-table"><thead><tr>${cols.map(c=>`<th>${c[1]}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>
    `<tr>${cols.map(c=>`<td data-l="${c[1]}" class="${c[2] || ''}">${r[c[0]] == null ? '<span class="muted">-</span>' : esc(String(r[c[0]]))}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function openDbLocks(sid, opener){
  const s = latestCache[sid]; if(!s) return;
  const load = async d => {
    d.body.innerHTML = '<div class="empty">正在查询…（用监控账号执行只读查询，约需几秒）</div>';
    try{
      const r = await api('/api/admin/servers/' + encodeURIComponent(sid) + '/db-locks');
      if(dlgState !== d) return;
      if(r.error){ d.body.innerHTML = `<div class="callout danger">${esc(r.error)}</div>` + (r.hint ? `<pre class="code">${esc(r.hint)}</pre>` : ''); return; }
      const waitSecs = r.waits.length && r.waits[0].wait_age_secs !== undefined ? 'wait_age_secs' : 'wait_secs';
      const roots = (r.root || []).map(x=>`<span class="badge err">会话 ${esc(x.pid)}</span> 阻塞了 ${x.blocked} 个会话`).join('<br>');
      d.body.innerHTML = `
        <div class="dbl-sum">
          <div><b>${r.waits.length}</b><span>正在等锁</span></div>
          <div><b>${(r.root || []).length}</b><span>阻塞源会话</span></div>
          <div><b>${r.trx.length ? esc(String(r.trx[0].trx_secs)) + ' 秒' : '-'}</b><span>最长事务</span></div>
        </div>
        ${roots ? `<div class="callout warn">${roots}<br><span class="muted">确认后可由 DBA 结束阻塞源会话，例如 <span class="mono">${esc(r.kill_hint || '')}</span>（平台不执行）。</span></div>` : ''}
        <div class="grp">谁阻塞了谁</div>
        ${dbRowsHtml(r.waits, [['waiting_pid','等待会话'],[waitSecs,'已等待（秒）'],['blocking_pid','阻塞会话'],['waiting_query','等待的语句','mono dbl-q'],['blocking_query','阻塞方语句','mono dbl-q']], '当前没有锁等待')}
        <div class="grp">运行最久的事务</div>
        ${dbRowsHtml(r.trx, [['pid','会话'],['trx_secs','已运行（秒）'],['state','状态'],['query','当前语句','mono dbl-q']], '当前没有进行中的事务')}
        <p class="muted" style="font-size:12px;margin-top:10px">${r.demo ? '<span class="badge">演示数据</span> ' : ''}查询时间 ${esc(fmtFull(r.ts))} · 语句中的字符串和数字已替换为 ?，不显示业务数据。</p>`;
    }catch(e){
      if(dlgState !== d) return;
      if(e instanceof AuthError){ d.close(true); handleError(e); return; }
      d.body.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`;
    }
  };
  const btns = [{label:'刷新', onClick:d=>load(d)}];
  if(ME.ai) btns.push({label:'✦ 交给 AI 分析', onClick:d=>{ d.close(true); location.hash = '#/ai?q=' + encodeURIComponent('请调用 db_locks 查看「' + s.name + '」的锁链和长事务，分析阻塞原因并给出处理建议（只建议，不执行）。'); }});
  btns.push({label:'关闭', cls:'primary'});
  const d = dialog({title:'锁与长事务 · ' + s.name, wide:true, html:'', buttons:btns});
  load(d);
}

function authBadge(auth){
  const a = String(auth || '').toLowerCase();
  if(/passwordauthentication\s+yes/.test(a)) return '<span class="badge warn" title="SSH 同时允许密钥和密码登录，公网服务器通行做法是仅用密钥">SSH 密钥 + 密码</span>';
  if(/passwordauthentication\s+no/.test(a)) return '<span class="badge ok" title="SSH 已禁用密码登录">SSH 仅密钥</span>';
  return '<span class="badge muted" title="sshd -T 需要 root 权限，非 root 采集账号会显示未知">SSH 认证未知</span>';
}
const shortSvc = x => String(x).replace(/\.service$/,'');
function svcRow(x){
  const info = describeApp(x);
  const cat = info.known ? `<span class="cat">${esc(catLabel(info.cat))}</span>` : '<span class="cat dim">未收录</span>';
  const w = (latestCache[drawerSid] || {}).watch || {services:[]};
  const watched = w.services.indexOf(x) >= 0 ? '<span class="badge watch" title="停止时告警">已监控</span>' : '';
  return `<div class="list-item"><button type="button" class="app-name link" data-app="${esc(x)}" data-svc="${esc(x)}">${esc(shortSvc(x))}</button>${watched}<span>${cat}<span class="run">running</span></span></div>`;
}
function appsHtml(d){
  const svcs = d.services || [], ctrs = d.containers || [], key = [], other = [];
  svcs.forEach(x=>(isKeyService(x) ? key : other).push(x));
  let h = '';
  if((d.apps || []).length) h += `<div class="grp">识别到的应用（${d.apps.length}）</div>` + d.apps.map(a=>
    `<div class="list-item"><span>${esc(a.name || '')}</span><span>${a.version ? esc(a.version) + ' · ' : ''}${a.port ? '端口 ' + esc(String(a.port)) : ''}</span></div>`).join('');
  if((d.databases || []).length) h += `<div class="grp">数据库（${d.databases.length}）</div>` + d.databases.map(x=>
    `<div class="list-item"><span>${esc(x.label || x.engine || '')}</span><span>端口 ${esc(String(x.port || ''))}${x.version ? ' · ' + esc(x.version) : ''}${x.ok ? '' : x.auth === 'required' ? ' · 需要认证' : x.error ? ' · ' + esc(String(x.error).slice(0, 30)) : ''}</span></div>`).join('');
  if(ctrs.length) h += `<div class="grp">Docker 容器（${ctrs.length}）</div>` +
    ctrs.map(c=>`<div class="list-item"><button type="button" class="app-name link" data-ctr="${esc(c.name)}">${esc(c.name)}</button>${(((latestCache[drawerSid]||{}).watch||{}).containers||[]).indexOf(c.name) >= 0 ? '<span class="badge watch">已监控</span>' : ''}<span>${esc(c.status)} ${esc(c.ports)}</span></div>`).join('');
  if(key.length) h += `<div class="grp">关键服务（${key.length}）</div>` + key.map(svcRow).join('');
  if(other.length){
    const open = !!showAllSvc[drawerSid];
    h += `<button type="button" class="more-btn" data-toggle-svc aria-expanded="${open}">${open?'收起':'展开'}其他系统服务（${other.length}）</button>`;
    if(open) h += other.map(svcRow).join('');
  }
  return h || '<div class="empty">未检测到容器或运行中的服务</div>';
}
/* ---------------- v2.10 Windows / 网络设备 ---------------- */
const WIN_TABS = [{key:'winsvc',label:'服务'},{key:'users',label:'登录用户'},{key:'ports',label:'端口'},{key:'procs',label:'进程'}];
const NET_TABS = [{key:'ifs',label:'接口'},{key:'vpn',label:'VPN 隧道'},{key:'sys',label:'系统信息'}];
const DEV_TABS = [{key:'dev',label:'检测与监控项'},{key:'sys',label:'系统信息'}];
const showAllIf = {};
function watchBtn(s, kind, name, watched){
  if(!canManage(s.group_id)) return watched ? '<span class="badge watch">已监控</span>' : '';
  return `<button type="button" class="btn sm ${watched ? '' : 'ghost'}" data-watch-kind="${kind}" data-watch-name="${esc(name)}" data-on="${watched ? '0' : '1'}"
    title="${watched ? '取消监控' : (kind === 'iface' ? '断开时告警' : kind === 'vpn' ? '断开时告警' : '停止时告警')}">${watched ? '已监控 ✓' : '监控'}</button>`;
}
async function toggleWatch(sid, kind, name, on, btn){
  btn.disabled = true;
  try{
    const r = await api(`/api/admin/servers/${encodeURIComponent(sid)}/watch`, {kind, name, on});
    if(latestCache[sid]) latestCache[sid].watch = r.watch;
    toast(on ? '已加入监控：' + name : '已取消监控：' + name);
    renderDrawer();
  }catch(e){ if(e instanceof AuthError){ handleError(e); return; } toast(e.message, 'err'); btn.disabled = false; }
}
function macHtml(d){                          // 2.52.7: Mac 专属信息（Agent 只读采集）
  const m = d.mac || {}, b = m.battery, t = m.thermal || {}, sec = m.security || {}, u = m.updates;
  if(m.error) return `<div class="empty">Mac 附加信息读取失败：${esc(m.error)}</div>`;
  const onoff = (v, good) => v === 'on' ? `<span class="badge ${good ? 'ok' : 'warn'}">已开启</span>` : v === 'off' ? `<span class="badge ${good ? 'warn' : 'ok'}">已关闭</span>` : '<span class="badge muted">未知</span>';
  const row = (k, v) => `<div class="list-item"><span>${k}</span><span>${v}</span></div>`;
  let h = '<div class="grp">本机</div>' + row('机型', esc(m.model || '-')) + row('芯片', esc(m.chip || '-')) + row('系统版本', esc((d.os || '') + (m.build ? '（' + m.build + '）' : '')));
  if(b){
    const st = {charging:'充电中', discharging:'使用电池', charged:'已充满', 'AC attached':'已接电源', finishing:'即将充满'}[b.state] || b.state;
    h += '<div class="grp">电池</div>' + row('电量', `<b>${b.percent}%</b> · ${esc(st || '')}${b.remaining && b.remaining !== '0:00' ? ' · 剩余 ' + esc(b.remaining) : ''}`)
      + (b.health_pct != null ? row('健康度', `<span class="badge ${b.health_pct < 80 ? 'warn' : 'ok'}">${b.health_pct}%</span>${b.health_pct < 80 ? ' 建议检查或更换电池' : ''}`) : '')
      + (b.cycles != null ? row('循环次数', esc(String(b.cycles))) : '') + (b.condition === 'failure' ? row('状态', '<span class="badge err">电池故障</span>') : '');
  }
  const thr = t.speed_limit != null && t.speed_limit < 100;
  h += '<div class="grp">温度</div>' + row('过热降频', thr ? `<span class="badge warn">已降频，CPU 限速 ${t.speed_limit}%</span>` : t.warning ? '<span class="badge warn">有温度警告</span>' : '<span class="badge ok">正常</span>');
  h += '<div class="grp">安全设置</div>' + row('FileVault 磁盘加密', onoff(sec.filevault, true)) + row('防火墙', onoff(sec.firewall, true))
    + row('系统完整性保护（SIP）', onoff(sec.sip, true)) + row('Gatekeeper', onoff(sec.gatekeeper, true));
  if(u) h += '<div class="grp">系统更新</div>' + (u.count ? u.titles.map(x=>row(esc(x), '<span class="badge warn">待安装</span>')).join('') : row('待安装更新', '<span class="badge ok">没有</span>'))
    + (u.checked ? `<p class="muted" style="font-size:12px">每天检查一次，上次 ${fmtDate(u.checked)}</p>` : '');
  return h;
}
function winSvcHtml(d, s){
  const w = (s.watch || {}).services || [], run = d.services || [], stopped = d.stopped_auto || [];
  const states = {}; (d.watch || []).forEach(x=>{ if(x.kind === 'svc') states[x.name] = x.state; });
  let h = '';
  if(w.length) h += `<div class="grp">已监控的服务（${w.length}）</div>` + w.map(n=>`<div class="list-item"><b class="mono">${esc(n)}</b>
      <span>${states[n] ? `<span class="badge ${states[n] === 'active' ? 'ok' : 'err'}">${esc(states[n] === 'active' ? 'Running' : states[n])}</span> ` : ''}${watchBtn(s, 'service', n, true)}</span></div>`).join('');
  if(stopped.length) h += `<div class="grp">自动启动但未运行（${stopped.length}）</div>` + stopped.map(n=>`<div class="list-item"><span class="mono">${esc(n)}</span><span>${w.indexOf(n) < 0 ? watchBtn(s, 'service', n, false) : ''}</span></div>`).join('');
  const others = run.filter(n=>w.indexOf(n) < 0);
  h += `<div class="grp">运行中的服务（${run.length}）</div>` + others.map(n=>`<div class="list-item"><span class="mono">${esc(n)}</span><span>${watchBtn(s, 'service', n, false)}</span></div>`).join('');
  return h || '<div class="empty">未检测到服务</div>';
}
function fmtSpeed(m){ return !m ? '' : m >= 1000 ? (m / 1000) + 'G' : m + 'M'; }
function ifsHtml(d, s){
  const all = d.ifs || [], w = (s.watch || {}).ifaces || [];
  const phys = all.filter(x=>PHYS_IF.indexOf(x.type) >= 0 || w.indexOf(x.name) >= 0);
  const show = showAllIf[drawerSid] ? all : phys;
  if(!all.length) return '<div class="empty">没有读到接口信息</div>';
  const rows = show.map(x=>{
    const st = x.admin !== 'up' ? '<span class="badge muted">已关闭</span>' : x.oper === 'up' ? '<span class="badge ok">已连接</span>'
      : `<span class="badge ${w.indexOf(x.name) >= 0 ? 'err' : 'muted'}">${x.oper === 'down' || x.oper === 'lowerLayerDown' ? '未连接' : esc(x.oper)}</span>`;
    const err = (x.in_err || 0) + (x.out_err || 0);
    return `<tr><td data-l="接口"><b class="mono">${esc(x.name)}</b>${x.alias ? `<span class="sub" data-i18n-skip>${esc(x.alias)}</span>` : ''}</td>
      <td data-l="状态">${st}</td><td data-l="速率">${fmtSpeed(x.speed)}</td>
      <td data-l="入 / 出" class="nowrap">${x.in_bps != null ? '↓' + fmtRate(x.in_bps) + '<span class="sub">↑' + fmtRate(x.out_bps) + '</span>' : '<span class="muted">下次采集后显示</span>'}</td>
      <td data-l="错误包" class="num">${err ? `<span class="warn-t">${err}</span>` : '0'}</td>
      <td class="actions">${watchBtn(s, 'iface', x.name, w.indexOf(x.name) >= 0)}</td></tr>`;
  }).join('');
  return `<div class="table-wrap"><table class="tbl stack"><thead><tr><th>接口</th><th>状态</th><th>速率</th><th>入 / 出</th><th class="num">错误包</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
    ${all.length > phys.length ? `<button type="button" class="more-btn" data-toggle-if>${showAllIf[drawerSid] ? '只看物理接口' : '显示全部 ' + all.length + ' 个接口（含 VLAN、聚合、环回等）'}</button>` : ''}
    <p class="hint" style="margin-top:8px">“监控”的接口断开时产生严重告警（如上联口、服务器口）；入 / 出为两次采集间的平均速率。</p>`;
}
function vpnHtml(d, s){
  const vpn = (d.fgt && d.fgt.vpn) || [], w = (s.watch || {}).vpns || [];
  if(!vpn.length) return '<div class="empty">没有 IPsec VPN 隧道</div>';
  return vpn.map(v=>`<div class="list-item"><b class="mono">${esc(v.name)}</b><span><span class="badge ${v.state === 'up' ? 'ok' : w.indexOf(v.name) >= 0 ? 'err' : 'muted'}">${v.state === 'up' ? '已连接' : '未连接'}</span>
    ${watchBtn(s, 'vpn', v.name, w.indexOf(v.name) >= 0)}</span></div>`).join('') + '<p class="hint" style="margin-top:8px">“监控”的隧道断开时产生严重告警。</p>';
}
function sysHtml(d){
  const rows = [['sysDescr', d.sys_descr], ['sysObjectID', d.sys_oid], ['sysName', d.hostname], ['sysLocation', d.location], ['sysContact', d.contact]]
    .filter(r=>r[1]);
  return `<dl class="kv">${rows.map(r=>`<dt class="mono">${r[0]}</dt><dd class="mono" style="white-space:pre-wrap">${esc(r[1])}</dd>`).join('')}</dl>`;
}
function usersHtml(d){
  const users = d.users || [], last = d.last_logins || [];
  let h = users.length ? users.map(u=>{ const raw=String(u.raw||''); return `<div class="list-item"><b>${esc(raw.split(/\s+/)[0])}</b><span>${esc(raw.replace(/\s+/g,' ').slice(0,80))}</span></div>`; }).join('')
    : '<div class="empty">当前无登录用户会话</div>';
  if(last.length) h += '<div class="grp">最近登录记录</div>' + last.map(l=>`<div class="list-item"><span class="mono">${esc(String(l).replace(/\s+/g,' ').slice(0,100))}</span></div>`).join('');
  return h;
}
function portsHtml(d){
  const ports = d.ports || [];
  if(!ports.length) return '<div class="empty">无监听端口信息</div>';
  return ports.map(p=>{
    const m = /\(\("([^"]+)"/.exec(p.proc || '');
    return `<div class="list-item"><b class="mono">${esc(p.addr)}</b>${m ? `<button type="button" class="app-name link" data-svc="${esc(m[1])}" title="${esc(p.proc)}">${esc(m[1])}</button>` : `<span>${esc(p.proc || '-')}</span>`}</div>`;
  }).join('');
}
function procsHtml(d){
  const top = d.top_procs || [];
  if(!top.length) return '<div class="empty">无进程信息</div>';
  return `<div class="grp">${/s$/.test(String(top[0].cpu)) ? '采集时刻占用内存最多的进程' : '采集时刻 CPU 占用最高的进程'}</div>` +
    top.map(p=>/s$/.test(String(p.cpu)) ? `<div class="list-item"><b>${esc(p.name)}</b><span class="mono">PID ${esc(p.pid)} · 累计 CPU ${esc(p.cpu)} · 内存 ${esc(p.mem)}%</span></div>`
      : `<div class="list-item"><button type="button" class="app-name link" data-svc="${esc(p.name)}">${esc(p.name)}</button><span class="mono">PID ${esc(p.pid)} · CPU ${esc(p.cpu)}% · 内存 ${esc(p.mem)}%</span></div>`).join('');
}

/* ============================ 9 曲线工具 ============================ */
function toSeries(pts, field){ const out=[]; for(const p of pts||[]){ if(p.ok===0) continue; const v=metricValue(p,field); if(v!==null) out.push({t:p.ts,v,p}); } return out; }
function toPeaks(pts, field){ const out=[]; for(const p of pts||[]){ if(p.ok===0 || !p.mx) continue; const v=metricValue(p.mx,field); if(v!==null) out.push({t:p.ts,v}); } return out; }
function splitSegments(series, gap){ gap = gap || GAP; const segs=[]; let cur=[]; for(const p of series){ if(cur.length && p.t-cur[cur.length-1].t>gap){ segs.push(cur); cur=[]; } cur.push(p); } if(cur.length) segs.push(cur); return segs; }
const trendGap = () => trend.res ? trend.res * 2.5 : GAP;
function downsample(seg, t0, bucket){
  if(!(bucket>0) || seg.length<=4) return seg;
  const out=[]; let key=null, b=null;
  const flush=()=>{ if(!b) return; const a=[b.f,b.mn,b.mx,b.l].sort((x,y)=>x.t-y.t); let prev=null; for(const p of a){ if(p!==prev) out.push(p); prev=p; } };
  for(const p of seg){ const k=Math.floor((p.t-t0)/bucket); if(k!==key){ flush(); key=k; b={f:p,mn:p,mx:p,l:p}; } else { if(p.v<b.mn.v) b.mn=p; if(p.v>b.mx.v) b.mx=p; b.l=p; } }
  flush(); return out;
}
function offlineRanges(pts, t0, t1, gap){
  gap = gap || GAP; const out=[]; let cur=null;
  for(const p of pts||[]){ if(p.ts<t0||p.ts>t1) continue; if(p.ok===0){ if(cur && p.ts-cur[1]<=gap) cur[1]=p.ts; else { cur=[p.ts,p.ts]; out.push(cur); } } else cur=null; }
  return out;
}
function linePath(arr, sx, sy){ return arr.map((p,i)=>(i?'L':'M')+sx(p.t).toFixed(1)+' '+sy(p.v).toFixed(1)).join(' '); }

/* ======================= 9b 时间范围选择（1.5.0） =======================
 * 快捷范围（6 小时 … 3 年）、本月 / 上月 / 本季度 / 上季度 / 本年度 / 上年度、按月、按季度、按年、自定义起止日期。
 * 季度和年度按“系统设置 → 数据保留”里的财年起始月份计算（1 月 = 自然年；7 月 = 澳大利亚财年，FY2026 = 07/2025–06/2026）。
 * 状态对象：{key:'72h'} | {key:'month', month:'2026-11'} | {key:'quarter', fy:2026, q:1} | {key:'year', fy:2026} | {key:'custom', d0:'2026-01-01', d1:'2026-03-31'}
 */
const PERIOD = (()=>{
  const QUICK = [['6h','6 小时',6],['24h','24 小时',24],['72h','3 天',72],['7d','7 天',168],['30d','30 天',720],['90d','90 天',2160],['1y','1 年',8760],['3y','3 年',26280]];
  const NAMED = [['mtd','本月'],['lastm','上月'],['qtd','本季度'],['lastq','上季度'],['ytd','本年度'],['lasty','上年度']];
  const PICK = [['month','按月…'],['quarter','按季度…'],['year','按年…'],['custom','自定义…']];
  const fyStart = () => { const v = +((ME.trend && ME.trend.fy_start) || 1); return v >= 1 && v <= 12 ? v : 1; };
  const ms = (y, m) => Math.floor(new Date(y, m - 1, 1).getTime() / 1000);
  const fyOf = ts => { const d = new Date(ts * 1000), S = fyStart(), y = d.getFullYear(), m = d.getMonth() + 1; return S === 1 ? y : (m >= S ? y + 1 : y); };
  const fyBegin = Y => { const S = fyStart(); return S === 1 ? ms(Y, 1) : ms(Y - 1, S); };
  const qRange = (Y, q) => { const d = new Date(fyBegin(Y) * 1000), y = d.getFullYear(), m = d.getMonth() + 1; return [ms(y, m + 3 * (q - 1)), ms(y, m + 3 * q)]; };
  const qOf = ts => { const Y = fyOf(ts); for(let q = 1; q <= 4; q++){ const r = qRange(Y, q); if(ts >= r[0] && ts < r[1]) return [Y, q]; } return [Y, 1]; };
  const ym = ts => { const d = new Date(ts * 1000); return d.getFullYear() + '-' + pad2(d.getMonth() + 1); };
  const dmy = ts => { const d = new Date(ts * 1000); return pad2(d.getDate()) + '/' + pad2(d.getMonth() + 1) + '/' + d.getFullYear(); };
  const myLabel = ts => { const d = new Date(ts * 1000); return pad2(d.getMonth() + 1) + '/' + d.getFullYear(); };
  const yearLabel = Y => fyStart() === 1 ? Y + ' 年度' : 'FY' + Y;
  const qLabel = (Y, q) => { const r = qRange(Y, q); return (fyStart() === 1 ? Y + ' 年' : 'FY' + Y + ' ') + 'Q' + q + '（' + myLabel(r[0]) + '–' + myLabel(r[1] - 86400) + '）'; };
  const dayTs = v => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v || ''); return m ? Math.floor(new Date(+m[1], +m[2] - 1, +m[3]).getTime() / 1000) : null; };
  const isoDay = ts => { const d = new Date(ts * 1000); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); };
  function resolve(st){
    const now = nowSec(), k = (st && st.key) || '72h', q = QUICK.find(x => x[0] === k);
    if(q) return {from: now - q[2] * 3600, to: now, label: q[1], live: q[2] <= 72, hours: q[2]};
    const cur = new Date(now * 1000), y = cur.getFullYear(), m = cur.getMonth() + 1;
    let a, b, label;
    if(k === 'mtd'){ a = ms(y, m); b = now; label = '本月（' + myLabel(a) + '）'; }
    else if(k === 'lastm'){ a = ms(y, m - 1); b = ms(y, m); label = '上月（' + myLabel(a) + '）'; }
    else if(k === 'qtd' || k === 'lastq'){ let [Y, n] = qOf(now); if(k === 'lastq'){ n--; if(n < 1){ n = 4; Y--; } }
      [a, b] = qRange(Y, n); label = (k === 'qtd' ? '本季度 ' : '上季度 ') + qLabel(Y, n); }
    else if(k === 'ytd' || k === 'lasty'){ const Y = fyOf(now) - (k === 'lasty' ? 1 : 0); a = fyBegin(Y); b = fyBegin(Y + 1); label = (k === 'ytd' ? '本年度 ' : '上年度 ') + yearLabel(Y); }
    else if(k === 'month'){ const mm = /^(\d{4})-(\d{2})$/.exec(st.month || '') || [0, y, m]; a = ms(+mm[1], +mm[2]); b = ms(+mm[1], +mm[2] + 1); label = myLabel(a); }
    else if(k === 'quarter'){ const Y = +st.fy || fyOf(now), n = Math.min(4, Math.max(1, +st.q || 1)); [a, b] = qRange(Y, n); label = qLabel(Y, n); }
    else if(k === 'year'){ const Y = +st.fy || fyOf(now); a = fyBegin(Y); b = fyBegin(Y + 1); label = yearLabel(Y) + (fyStart() === 1 ? '' : '（' + myLabel(a) + '–' + myLabel(b - 86400) + '）'); }
    else if(k === 'custom'){ a = dayTs(st.d0); b = dayTs(st.d1); if(a == null || b == null || b < a) return null; b += 86400; label = dmy(a) + ' – ' + dmy(b - 86400); }
    else return resolve({key: '72h'});
    return {from: a, to: Math.min(b, now), end: b, label, fixed: true};
  }
  function defaults(){ const v = ME.trend && ME.trend.view; return {key: v || '72h'}; }
  /* 选择器：host 里渲染快捷按钮 + “更多”下拉 + 对应的输入框；onChange(state, resolved) */
  function picker(host, opts){
    const P = {st: Object.assign({}, opts.value || defaults()), oldest: null};
    const quick = opts.quick || ['6h','24h','72h','7d','30d','90d','1y','3y'];
    host.classList.add('period');
    host.innerHTML = `<div class="seg" role="group" aria-label="时间范围">${QUICK.filter(x => quick.includes(x[0])).map(x => `<button type="button" data-pk="${x[0]}">${x[1]}</button>`).join('')}</div>
      <select class="input sm" data-pmode aria-label="按周期查看"><option value="">更多范围…</option>
        <optgroup label="周期">${NAMED.map(x => `<option value="${x[0]}">${x[1]}</option>`).join('')}</optgroup>
        <optgroup label="选择">${PICK.map(x => `<option value="${x[0]}">${x[1]}</option>`).join('')}</optgroup></select>
      <span class="period-extra" data-pextra></span><span class="period-label dim" data-plabel></span>`;
    const sel = host.querySelector('[data-pmode]'), extra = host.querySelector('[data-pextra]'), lab = host.querySelector('[data-plabel]');
    function years(){
      const now = nowSec(), last = fyOf(now), first = Math.min(last, P.oldest ? fyOf(P.oldest) : last - 2), out = [];
      for(let Y = last; Y >= Math.max(first, last - 10); Y--) out.push(Y);
      return out;
    }
    function drawExtra(){
      const st = P.st, now = nowSec();
      if(st.key === 'month') extra.innerHTML = `<input class="input sm" type="month" data-pm value="${esc(st.month || ym(now))}" max="${ym(now)}" aria-label="月份">`;
      else if(st.key === 'quarter') extra.innerHTML = `<select class="input sm" data-pfy aria-label="年度">${years().map(Y => `<option value="${Y}" ${Y === +st.fy ? 'selected' : ''}>${esc(yearLabel(Y))}</option>`).join('')}</select>
        <select class="input sm" data-pq aria-label="季度">${[1,2,3,4].map(n => `<option value="${n}" ${n === +st.q ? 'selected' : ''}>Q${n}</option>`).join('')}</select>`;
      else if(st.key === 'year') extra.innerHTML = `<select class="input sm" data-pfy aria-label="年度">${years().map(Y => `<option value="${Y}" ${Y === +st.fy ? 'selected' : ''}>${esc(yearLabel(Y))}</option>`).join('')}</select>`;
      else if(st.key === 'custom') extra.innerHTML = `<input class="input sm" type="date" data-pd0 value="${esc(st.d0 || '')}" max="${isoDay(now)}" aria-label="开始日期"> –
        <input class="input sm" type="date" data-pd1 value="${esc(st.d1 || '')}" max="${isoDay(now)}" aria-label="结束日期"> <button type="button" class="btn sm" data-papply>查看</button>`;
      else extra.innerHTML = '';
    }
    function sync(){
      host.querySelectorAll('[data-pk]').forEach(b => { const on = b.dataset.pk === P.st.key; b.classList.toggle('active', on); b.setAttribute('aria-pressed', on); });
      const named = NAMED.some(x => x[0] === P.st.key) || PICK.some(x => x[0] === P.st.key);
      sel.value = named ? P.st.key : '';
      const r = resolve(P.st);
      lab.textContent = r && r.fixed ? r.label : '';
    }
    function fire(){ const r = resolve(P.st); sync(); if(r) opts.onChange(Object.assign({}, P.st), r); }
    host.addEventListener('click', e => {
      const b = e.target.closest('[data-pk]');
      if(b){ P.st = {key: b.dataset.pk}; drawExtra(); fire(); return; }
      if(e.target.closest('[data-papply]')){
        const d0 = extra.querySelector('[data-pd0]').value, d1 = extra.querySelector('[data-pd1]').value;
        if(!d0 || !d1 || d1 < d0){ toast('请选择开始和结束日期（结束不早于开始）', 'err'); return; }
        P.st = {key: 'custom', d0, d1}; fire();
      }
    });
    sel.addEventListener('change', () => {
      const k = sel.value, now = nowSec();
      if(!k){ sync(); return; }
      if(k === 'month') P.st = {key: k, month: ym(now - 15 * 86400)};
      else if(k === 'quarter'){ const [Y, n] = qOf(now); P.st = {key: k, fy: Y, q: n}; }
      else if(k === 'year') P.st = {key: k, fy: fyOf(now)};
      else if(k === 'custom'){ P.st = {key: k, d0: isoDay(now - 30 * 86400), d1: isoDay(now)}; drawExtra(); sync(); return; }
      else P.st = {key: k};
      drawExtra(); fire();
    });
    extra.addEventListener('change', e => {
      if(e.target.matches('[data-pm]') && e.target.value){ P.st = {key: 'month', month: e.target.value}; fire(); }
      else if(e.target.matches('[data-pfy],[data-pq]')){
        const fy = +extra.querySelector('[data-pfy]').value, qq = extra.querySelector('[data-pq]');
        P.st = qq ? {key: 'quarter', fy, q: +qq.value} : {key: 'year', fy}; fire();
      }
    });
    drawExtra(); sync();
    return {
      get: () => Object.assign({}, P.st), range: () => resolve(P.st),
      set(st){ P.st = Object.assign({}, st); drawExtra(); sync(); },
      setOldest(ts){ if(ts && ts !== P.oldest){ P.oldest = ts; if(P.st.key === 'quarter' || P.st.key === 'year') drawExtra(); } },
    };
  }
  return {QUICK, NAMED, resolve, picker, defaults, yearLabel, fyOf, dmy};
})();
const RES_LABEL = r => !r ? '原始采样' : r < 3600 ? '每 ' + Math.round(r / 60) + ' 分钟汇总' : r < 86400 ? '每小时汇总' : '每日汇总';
function fmtPt(ts, res){
  if(!validTs(ts)) return '--';
  const d = new Date(ts * 1000), day = d.getFullYear() + '-' + fmtMD(ts);
  return res >= 86400 ? day : res >= 3600 ? day + ' ' + pad2(d.getHours()) + ':00' : (Date.now() / 1000 - ts > 300 * 86400 ? day + ' ' + fmtHM(ts) : fmtFull(ts));
}

/* ============================ 10 趋势弹窗 ============================ */
const trend = {open:false, kind:'s', sid:null, metric:'mem', rng:null, res:0, summ:null, pts:[], series:[], peaks:[], vis:[], zoom:null, reqId:0, geo:null};
const SITE_METRICS = {ms: {label:'响应时间', short:'响应', kind:'ms', field:'ms', color:'#39c5cf'}};
const tMetrics = () => trend.kind === 'w' ? SITE_METRICS : METRICS;
let rangePicker = null;
const trendCache = new Map();
let drag = null;

function buildSegs(){
  const MM = tMetrics();
  $('metricSeg').innerHTML = Object.keys(MM).map(k=>`<button type="button" data-metric="${k}">${MM[k].label}</button>`).join('');
  if(!rangePicker) rangePicker = PERIOD.picker($('rangeSeg'), {value: PERIOD.defaults(), onChange: (st, r)=>setTrendRange(st, r)});
}
function syncSegs(){
  $('metricSeg').querySelectorAll('button').forEach(b=>{ const on=b.dataset.metric===trend.metric; b.classList.toggle('active',on); b.setAttribute('aria-pressed',on); });
}
function trendName(){ if(trend.kind === 'w'){ const st = (sitesCache && sitesCache.sites || []).find(x=>String(x.id)===String(trend.sid)); return trend.name || (st && st.name) || '网站'; } return trend.name || serverName(trend.sid); }
/* openTrend(sid, metric, opener[, period, kind, name])：period 为时间范围选择器的状态，默认用系统设置的默认查看范围；kind 's' 服务器 | 'w' 网站 */
function openTrend(sid, metric, opener, period, kind, name){
  if(!sid) return;
  kind = kind === 'w' ? 'w' : 's';
  const MM = kind === 'w' ? SITE_METRICS : METRICS;
  Object.assign(trend, {open:true, kind, sid:String(sid), name: name || '', metric: MM[metric] ? metric : Object.keys(MM)[kind === 'w' ? 0 : 1],
    zoom:null, pts:[], series:[], peaks:[], vis:[], geo:null, res:0, summ:null});
  buildSegs();
  rangePicker.set(period || PERIOD.defaults());
  trend.rng = rangePicker.range() || PERIOD.resolve({key:'72h'});
  hideTip();
  $('trendModal').hidden = false;
  pushLayer($('trendModal'), closeTrend, opener);
  syncSegs();
  $('trendTitle').textContent = `${trendName()} · ${MM[trend.metric].label}趋势`;
  $('trendStats').innerHTML = ''; $('trendMeta').textContent = ''; $('trendSum').innerHTML = '';
  updateZoomBar(); $('trendClose').focus();
  loadTrend();
}
function closeTrend(){
  if(!trend.open) return;
  trend.open = false; trend.reqId++; drag = null;
  $('trendModal').hidden = true; hideHover();
  popLayer($('trendModal'));
}
function setTrendMetric(m){ if(!tMetrics()[m] || m===trend.metric) return; trend.metric=m; syncSegs(); renderTrend(); }
function setTrendRange(st, r){ if(!trend.open || !r) return; trend.rng = r; trend.zoom = null; loadTrend(); }
function resetZoom(){ if(!trend.zoom) return; trend.zoom=null; hideHover(); renderTrend(); }

function trendUrl(r, pointsOff){
  return `/api/trend?kind=${trend.kind === 'w' ? 'site' : 'server'}&id=${encodeURIComponent(trend.sid)}&from=${r.from}&to=${r.to}${pointsOff ? '&points=0' : ''}`;
}
async function loadTrend(){
  const sid = trend.sid, r = trend.rng, id = ++trend.reqId;
  trend.summ = null; renderTrendSum();
  const local = trend.kind === 's' && r.live ? localTrendData(sid, r.hours) : null;
  if(local){
    trend.pts = local; trend.res = 0; renderTrend();
    api(trendUrl(r, true)).then(d=>{ if(id === trend.reqId && trend.open){ trend.summ = d.summary; rangePicker.setOldest(d.oldest); renderTrendSum(); } }).catch(()=>{});
    return;
  }
  showChartMsg('正在加载历史数据…'); $('trendMeta').textContent = '加载中…';
  try{
    const data = await api(trendUrl(r));
    if(id !== trend.reqId || !trend.open) return;
    const pts = data.points || [];
    if(trend.kind === 's' && r.live && !data.res) trendCache.set(sid+'|'+r.hours, {at:nowSec(), pts});
    trend.pts = pts; trend.res = data.res || 0; trend.summ = data.summary || null;
    rangePicker.setOldest(data.oldest);
    renderTrend(); renderTrendSum();
  }catch(e){
    if(id !== trend.reqId || !trend.open) return;
    if(handleError(e)) return;
    showChartMsg('加载失败：'+e.message, true); $('trendMeta').textContent = '';
  }
}
function renderTrendSum(){
  const s = trend.summ, el = $('trendSum');
  if(!s){ el.innerHTML = ''; return; }
  const a = s.alerts || {}, av = s.av == null ? '--' : (s.av >= 99.995 ? '100' : s.av.toFixed(s.av >= 99 ? 3 : 2)) + '%';
  el.innerHTML = `<span><b>${trend.kind === 'w' ? '网站可用率' : '采集成功率（可用率）'}</b> <span class="${s.av != null && s.av < 99 ? 'bad' : 'ok'}">${av}</span></span>
    <span><b>告警</b> 严重 ${a.crit || 0} · 警告 ${a.warn || 0}</span>
    <span><b>样本</b> ${(s.n || 0).toLocaleString()}</span><span class="dim">${esc(trend.rng ? trend.rng.label : '')}</span>`;
}
function localTrendData(sid, hours){
  const h = histCache[sid];
  if(!histSampled && hours <= OVERVIEW_HOURS && h && h.length && nowSec()-histFetchedAt < 2*COLLECT_INTERVAL+60) return sliceHours(h, hours);
  let best = null;
  trendCache.forEach((v,k)=>{ const i=k.lastIndexOf('|'), s=k.slice(0,i), hh=+k.slice(i+1);
    if(s===sid && hh>=hours && nowSec()-v.at<TREND_CACHE_TTL && (!best || hh<best.h)) best={h:hh, pts:v.pts}; });
  return best ? sliceHours(best.pts, hours) : null;
}
function sliceHours(pts, hours){ if(!pts.length) return []; const cut=pts[pts.length-1].ts-hours*3600; let i=0; while(i<pts.length && pts[i].ts<cut) i++; return pts.slice(i); }
function onHistoryUpdated(){
  if(!trend.open || drag || trend.kind !== 's' || !trend.rng || !trend.rng.live || trend.res) return;
  const local = localTrendData(trend.sid, trend.rng.hours); if(local){ trend.pts = local; renderTrend(); }
}
function showChartMsg(msg, isErr){
  trend.geo = null; trend.vis = []; hideHover();
  $('trendCanvas').innerHTML = `<div class="chart-msg${isErr?' err':''}">${esc(msg)}${isErr ? ' <button type="button" class="btn sm" data-retry>重试</button>' : ''}</div>`;
}
function renderTrend(){
  if(!trend.open) return;
  const m = tMetrics()[trend.metric], r = trend.rng;
  $('trendTitle').textContent = `${trendName()} · ${m.label}趋势`;
  const pts = trend.pts || [], series = toSeries(pts, m.field);
  trend.series = series; trend.peaks = trend.res ? toPeaks(pts, m.field) : [];
  if(!series.length){
    $('trendStats').innerHTML = '';
    showChartMsg(pts.length ? (['cpu','net_rx','net_tx','tcp'].indexOf(trend.metric) >= 0 ? '该指标从 v2.1 升级后开始采集，暂无足够数据' : '该时间段内没有可用数据（对象离线或未采集到该指标）') : '该时间段暂无数据');
    $('trendMeta').textContent = ''; trend.zoom = null; updateZoomBar(); return;
  }
  const allFirst = pts[0].ts, allLast = pts[pts.length-1].ts;
  let t1, t0;
  if(r.fixed){ t0 = r.from; t1 = Math.max(r.from + 600, r.to); }
  else { t1 = allLast; t0 = Math.max(allLast - r.hours*3600, allFirst); }
  if(t1 - t0 < 600) t0 = t1 - 600;
  if(trend.zoom){ const z0=Math.max(t0,trend.zoom[0]), z1=Math.min(t1,trend.zoom[1]); if(z1-z0 >= MIN_ZOOM_SPAN/2){ t0=z0; t1=z1; } else trend.zoom=null; }
  const vis = series.slice(lowerBound(series, t0), lowerBound(series, t1+1));
  trend.vis = vis;
  renderTrendStats(vis, m);
  $('trendCanvas').innerHTML = bigChart(vis, m, t0, t1);
  const meta = [trend.res ? `${vis.length} 个点（${RES_LABEL(trend.res)}：实线为平均值，虚线为峰值）` : `${vis.length} 个采样点`];
  if(trend.geo && trend.geo.drawn < vis.length) meta.push(`图上按像素合并为 ${trend.geo.drawn} 点（保留峰值与低谷）`);
  meta.push(`${fmtPt(t0, trend.res)} 至 ${fmtPt(t1, trend.res)}`);
  const offCnt = pts.filter(p=>p.ok===0 && p.ts>=t0 && p.ts<=t1).length;
  if(offCnt) meta.push(trend.res ? `${offCnt} 个时段完全离线（红色区域）` : `离线采样 ${offCnt} 次（红色区域）`);
  const covered = allLast - allFirst, want = (r.fixed ? Math.min(r.to, nowSec()) - r.from : r.hours*3600);
  if(!trend.zoom && covered < want*0.9 && allFirst > t0 + Math.max(trend.res, 600)*2) meta.push(`所选 ${r.label}，最早的数据从 ${fmtPt(allFirst, trend.res)} 开始`);
  if(m.field === 'load1'){ const c = cpusOf(trend.sid); if(c) meta.push(`${c} 核 CPU，负载持续 ≥ ${c} 表示满载`); }
  if(m.kind === 'rate') meta.push('按相邻两次采集的平均速率计算（' + intervalText() + '平均）');
  $('trendMeta').innerHTML = meta.map(x=>`<span>${esc(x)}</span>`).join(' · ');
  updateZoomBar();
}
function renderTrendStats(vis, m){
  const z = !!trend.zoom, rs = trend.res;
  if(!vis.length){ $('trendStats').innerHTML = [z?'区间末值':'最新值','区间峰值','区间均值','区间最低'].map(k=>`<div class="tstat"><div class="k">${k}</div><div class="v">--</div></div>`).join(''); return; }
  let mx=vis[0], mn=vis[0], sum=0, w=0;
  for(const p of vis){ if(p.v<mn.v) mn=p; const n = rs ? Math.max(1, (p.p && p.p.n) || 1) : 1; sum+=p.v*n; w+=n; if(!rs && p.v>mx.v) mx=p; }
  if(rs){ const pk = trend.peaks.filter(p=>p.t>=vis[0].t && p.t<=vis[vis.length-1].t); mx = pk.reduce((a,p)=>p.v>a.v?p:a, pk[0] || vis[0]); }
  const last = vis[vis.length-1];
  $('trendStats').innerHTML = `
    <div class="tstat"><div class="k">${z?'区间末值':'最新值'}</div><div class="v" style="color:${m.color}">${fmtMetric(last.v,m)}</div><div class="s">${fmtPt(last.t, rs)}${rs ? '（时段均值）' : ''}</div></div>
    <div class="tstat"><div class="k">区间峰值</div><div class="v">${fmtMetric(mx.v,m)}</div><div class="s">${fmtPt(mx.t, rs)}</div></div>
    <div class="tstat"><div class="k">区间均值</div><div class="v">${fmtMetric(sum/w,m)}</div><div class="s">${vis.length} 个点</div></div>
    <div class="tstat"><div class="k">区间最低</div><div class="v">${fmtMetric(mn.v,m)}</div><div class="s">${fmtPt(mn.t, rs)}${rs ? '（时段均值）' : ''}</div></div>`;
}
function niceScale(max){
  const target = Math.max(max*1.15, 0.1), raw = target/4, mag = Math.pow(10, Math.floor(Math.log10(raw))), n = raw/mag;
  const step = (n<=1?1:n<=2?2:n<=2.5?2.5:n<=5?5:10)*mag, top = step*Math.ceil(target/step - 1e-9), ticks=[];
  for(let i=0; i*step <= top + step*1e-6; i++) ticks.push(+(i*step).toFixed(6));
  return {max: top, ticks};
}
const TICK_STEPS = [300,600,900,1800,3600,7200,10800,21600,43200,86400,172800,345600,604800];
function timeTicks(t0, t1, maxTicks){
  if(t1 - t0 > 120*86400) return monthTicks(t0, t1, maxTicks);
  const span = Math.max(1, t1-t0), step = TICK_STEPS.find(s=>span/s<=maxTicks) || TICK_STEPS[TICK_STEPS.length-1];
  const tzo = new Date(t0*1000).getTimezoneOffset()*60, ticks = [];
  for(let t = Math.ceil((t0-tzo)/step)*step + tzo; t <= t1; t += step) ticks.push(t);
  return {ticks, step};
}
function tickLabel(t, step){ const d=new Date(t*1000);
  if(step >= 28*86400) return {txt: d.getMonth()===0 || step >= 365*86400 ? String(d.getFullYear()) + (step >= 365*86400 ? '' : '-01') : pad2(d.getMonth()+1)+'/'+String(d.getFullYear()).slice(2), day: d.getMonth()===0};
  if(step>=86400 || (d.getHours()===0 && d.getMinutes()===0)) return {txt:fmtMD(t), day: step<86400}; return {txt:fmtHM(t), day:false}; }
/* 跨度超过约 4 个月时按月 / 季度 / 年刻度 */
function monthTicks(t0, t1, maxTicks){
  const months = (t1-t0)/(30.44*86400);
  const k = [1,2,3,6,12,24].find(x=>months/x<=maxTicks) || 24, ticks = [];
  const d = new Date(t0*1000); let y = d.getFullYear(), m = d.getMonth();
  m = Math.ceil((m + (d.getDate() > 1 || d.getHours() > 0 ? 1 : 0)) / k) * k;
  for(let i = 0; i < 400; i++){ const t = Math.floor(new Date(y, m, 1).getTime()/1000); if(t > t1) break; if(t >= t0) ticks.push(t); m += k; }
  return {ticks, step: k * 30 * 86400 + (k >= 12 ? 5 * 86400 * k / 12 : 0)};
}
function bigChart(vis, m, t0, t1){
  const W = Math.max(280, Math.round($('trendCanvas').clientWidth || 900)), H = W < 560 ? 240 : 320;
  const PL = 46, PR = W < 560 ? 10 : 16, PT = 14, PB = 28, iw = W-PL-PR, ih = H-PT-PB, base = PT+ih;
  let vmax, yt;
  const cores = trend.kind === 's' ? cpusOf(trend.sid) : 0;
  if(m.kind === 'pct'){ vmax = 100; yt = [0,25,50,75,100]; }
  else{ const top = Math.max(vis.reduce((a,p)=>Math.max(a,p.v),0), trend.peaks.reduce((a,p)=>p.t>=t0&&p.t<=t1?Math.max(a,p.v):a,0));
    const s = niceScale(m.kind === 'load' ? Math.max(top, cores ? cores*0.9 : 0) : Math.max(top, m.kind === 'rate' ? 1024 : 1)); vmax = s.max; yt = s.ticks; }
  const yLabel = v => m.kind === 'pct' ? Math.round(v)+'%' : m.kind === 'rate' ? fmtRateAxis(v) : m.kind === 'ms' ? fmtNum(v)+'ms' : fmtNum(v);
  const span = Math.max(1, t1-t0), sx = t => PL + (t-t0)/span*iw, sy = v => PT + ih - Math.max(0, Math.min(v, vmax))/vmax*ih;
  let grid = '';
  yt.forEach(v=>{ const y=sy(v).toFixed(1); grid += `<line class="tc-grid" x1="${PL}" y1="${y}" x2="${W-PR}" y2="${y}"/><text class="tc-lbl" x="${PL-7}" y="${(+y+4).toFixed(1)}" text-anchor="end">${yLabel(v)}</text>`; });
  const refs = [];
  if(m.kind === 'pct' && trend.kind === 's'){ const t = thrOf(trend.sid, m.thr); refs.push([t[0],'warn',`警告 ${t[0]}%`],[t[1],'err',`严重 ${t[1]}%`]); }
  if(m.kind === 'load' && cores){ const t = thrOf(trend.sid,'load');
    [[t[0]*cores,'warn',`警告 ${fmtNum(t[0]*cores)}（${t[0]}×${cores} 核）`],[t[1]*cores,'err',`严重 ${fmtNum(t[1]*cores)}`]].forEach(r=>{ if(r[0] <= vmax) refs.push(r); }); }
  refs.forEach(([v,c,l])=>{ const y=sy(v).toFixed(1); grid += `<line class="tc-ref ${c}" x1="${PL}" y1="${y}" x2="${W-PR}" y2="${y}"/><text class="tc-ref-lbl ${c}" x="${W-PR-4}" y="${(+y-4).toFixed(1)}" text-anchor="end">${l}</text>`; });
  const {ticks, step} = timeTicks(t0, t1, Math.max(2, Math.floor(iw/88)));
  let xa = `<line class="tc-axis" x1="${PL}" y1="${base}" x2="${W-PR}" y2="${base}"/>`;
  ticks.forEach(t=>{ const x=sx(t), lb=tickLabel(t,step), anchor = x-PL<20 ? 'start' : (W-PR-x<20 ? 'end' : 'middle');
    xa += `<line class="tc-tick" x1="${x.toFixed(1)}" y1="${base}" x2="${x.toFixed(1)}" y2="${base+4}"/><text class="tc-lbl${lb.day?' day':''}" x="${x.toFixed(1)}" y="${base+17}" text-anchor="${anchor}">${lb.txt}</text>`; });
  const offs = offlineRanges(trend.pts, t0, t1, trendGap());
  let off = '';
  offs.forEach(([a,b])=>{ const x0=Math.max(PL, sx(a)-1.5), x1=Math.min(W-PR, Math.max(sx(b)+1.5, x0+3));
    off += `<rect class="tc-off" x="${x0.toFixed(1)}" y="${PT}" width="${(x1-x0).toFixed(1)}" height="${ih}"/><rect class="tc-offbar" x="${x0.toFixed(1)}" y="${base-3}" width="${(x1-x0).toFixed(1)}" height="3"/>`; });
  const bucket = vis.length > iw ? span/iw : 0;
  let lines='', areas='', dots='', drawn=0;
  if(trend.res && trend.peaks.length){
    const pv = trend.peaks.slice(lowerBound(trend.peaks, t0), lowerBound(trend.peaks, t1+1));
    splitSegments(pv, trendGap()).forEach(seg=>{ const s2 = bucket ? downsample(seg, t0, bucket) : seg; if(s2.length > 1) lines += `<path class="tc-line tc-peak" d="${linePath(s2, sx, sy)}" stroke="${m.color}"/>`; });
  }
  splitSegments(vis, trendGap()).forEach(seg=>{
    const s = bucket ? downsample(seg, t0, bucket) : seg; drawn += s.length;
    if(s.length === 1){ dots += `<circle cx="${sx(s[0].t).toFixed(1)}" cy="${sy(s[0].v).toFixed(1)}" r="2.5" fill="${m.color}"/>`; return; }
    const d = linePath(s, sx, sy);
    lines += `<path class="tc-line" d="${d}" stroke="${m.color}"/>`;
    areas += `<path d="${d} L ${sx(s[s.length-1].t).toFixed(1)} ${base} L ${sx(s[0].t).toFixed(1)} ${base} Z" fill="${m.color}" fill-opacity=".13"/>`;
  });
  trend.geo = {W,H,PL,PR,PT,iw,ih,base,t0,t1,sx,sy,offs,drawn};
  return `<svg id="bigSvg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(m.label)}趋势图，${esc(fmtFull(t0))} 至 ${esc(fmtFull(t1))}">` +
    grid + off + areas + lines + dots + xa +
    `<g id="cross" style="display:none"><line id="crossLine" class="tc-cross" x1="0" y1="${PT}" x2="0" y2="${base}"/><circle id="crossDot" r="4" fill="${m.color}" stroke="#0b0f14" stroke-width="2"/></g>` +
    `<rect id="brush" class="tc-brush" x="0" y="${PT}" width="0" height="${ih}" style="display:none"/></svg>`;
}
function updateZoomBar(){
  const z = trend.zoom;
  $('zoomReset').hidden = !z;
  $('zoomInfo').textContent = z ? `已放大：${fmtFull(z[0])} 至 ${fmtFull(z[1])}（${fmtSpan(z[1]-z[0])}）· ${IS_TOUCH ? '点“重置缩放”还原' : '双击图表或点“重置缩放”还原'}`
    : (IS_TOUCH ? '左右拖动图表可框选放大 · 点按查看读数' : '在图表上按住左键左右拖动可框选放大 · 双击还原');
}
let zoomHintTimer = 0;
function flashZoomHint(msg){ $('zoomInfo').textContent = msg; clearTimeout(zoomHintTimer); zoomHintTimer = setTimeout(updateZoomBar, 2200); }
const canvasEl = $('trendCanvas');
function chartX(e){ const svg=$('bigSvg'), g=trend.geo; if(!svg||!g) return null; const r=svg.getBoundingClientRect(); return r.width ? (e.clientX-r.left)*g.W/r.width : null; }
function clampX(x){ const g=trend.geo; return Math.max(g.PL, Math.min(g.PL+g.iw, x)); }
function tAt(x){ const g=trend.geo; return g.t0 + (clampX(x)-g.PL)/g.iw*(g.t1-g.t0); }
function showHover(e){
  const g = trend.geo; if(!g) return;
  const x = chartX(e); if(x == null) return;
  const t = tAt(x), vis = trend.vis, m = METRICS[trend.metric];
  let text = null, px = clampX(x), py = null;
  if(vis.length){
    let i = Math.min(lowerBound(vis, t), vis.length-1);
    if(i > 0 && Math.abs(vis[i-1].t - t) < Math.abs(vis[i].t - t)) i--;
    const p = vis[i], gap = trendGap(), tol = gap/2 + (g.t1-g.t0)/g.iw*4;
    if(Math.abs(p.t - t) <= tol){
      const x = p.p || {}, pk = x.mx ? metricValue(x.mx, m.field) : null;
      text = trend.res ? `${fmtPt(p.t, trend.res)}  ·  均值 ${fmtMetric(p.v, m)}${pk != null ? ' · 峰值 ' + fmtMetric(pk, m) : ''}${x.av != null && x.av < 100 ? ' · 可用 ' + x.av + '%' : ''}`
        : `${fmtFull(p.t)}  ·  ${fmtMetric(p.v, m)}`;
      px = g.sx(p.t); py = g.sy(p.v); }
  }
  const gp = trendGap();
  if(text == null) text = `${fmtPt(t, trend.res)}  ·  ${g.offs.some(([a,b])=>t>=a-gp/2 && t<=b+gp/2) ? '离线（采集失败）' : '无数据'}`;
  const cross=$('cross'), line=$('crossLine'), dot=$('crossDot');
  if(cross){ cross.style.display=''; line.setAttribute('x1',px); line.setAttribute('x2',px);
    if(py == null) dot.style.display='none'; else { dot.style.display=''; dot.setAttribute('cx',px); dot.setAttribute('cy',py); } }
  const hov = $('trendHover'); hov.textContent = text; hov.hidden = false;
  const w = hov.offsetWidth || 160, h = hov.offsetHeight || 28;
  let left = e.clientX + 14, top = e.pointerType === 'mouse' ? e.clientY + 14 : e.clientY - h - 22;
  if(left + w > window.innerWidth - 8) left = e.clientX - w - 14;
  if(top < 8) top = e.clientY + 22;
  if(top + h > window.innerHeight - 8) top = window.innerHeight - h - 8;
  hov.style.left = Math.max(8,left)+'px'; hov.style.top = top+'px';
}
function hideHover(){ $('trendHover').hidden = true; const c=$('cross'); if(c) c.style.display='none'; }
function drawBrush(){ const b=$('brush'); if(!b||!drag) return; b.setAttribute('x', Math.min(drag.x0,drag.x1).toFixed(1)); b.setAttribute('width', Math.abs(drag.x1-drag.x0).toFixed(1)); b.style.display=''; }
function hideBrush(){ const b=$('brush'); if(b) b.style.display='none'; }
canvasEl.addEventListener('pointerdown', e=>{
  if(!trend.geo || (e.pointerType==='mouse' && e.button!==0)) return;
  const x = chartX(e), g = trend.geo;
  if(x == null || x < g.PL-4 || x > g.PL+g.iw+4) return;
  drag = {x0:clampX(x), x1:clampX(x), id:e.pointerId, moved:false};
  try{ canvasEl.setPointerCapture(e.pointerId); }catch(_){}
  if(e.pointerType !== 'mouse') showHover(e); else e.preventDefault();
});
canvasEl.addEventListener('pointermove', e=>{
  if(!trend.geo) return;
  if(drag && e.pointerId === drag.id){ const x=chartX(e); if(x==null) return; drag.x1=clampX(x); if(Math.abs(drag.x1-drag.x0)>6){ drag.moved=true; drawBrush(); } showHover(e); return; }
  if(e.pointerType === 'mouse') showHover(e);
});
canvasEl.addEventListener('pointerup', e=>{
  if(!drag || e.pointerId !== drag.id) return;
  const d = drag; drag = null; hideBrush();
  if(!d.moved) return;
  const a = tAt(Math.min(d.x0,d.x1)), b = tAt(Math.max(d.x0,d.x1));
  if(b - a >= MIN_ZOOM_SPAN){ trend.zoom=[a,b]; hideHover(); renderTrend(); } else flashZoomHint('框选的区间太短，至少需要 15 分钟');
});
canvasEl.addEventListener('pointercancel', ()=>{ drag=null; hideBrush(); hideHover(); });
canvasEl.addEventListener('pointerleave', e=>{ if(!drag && e.pointerType==='mouse') hideHover(); });
canvasEl.addEventListener('dblclick', resetZoom);
canvasEl.addEventListener('click', e=>{ if(e.target.closest('[data-retry]')) loadTrend(); });
$('metricSeg').addEventListener('click', e=>{ const b=e.target.closest('button[data-metric]'); if(b) setTrendMetric(b.dataset.metric); });
$('trendClose').addEventListener('click', ()=>closeTrend());
$('zoomReset').addEventListener('click', resetZoom);
let maskDown = false;
$('trendModal').addEventListener('pointerdown', e=>{ maskDown = e.target === e.currentTarget; });
$('trendModal').addEventListener('click', e=>{ if(maskDown && e.target === e.currentTarget) closeTrend(); maskDown = false; });
if('ResizeObserver' in window){
  let lastW = 0, raf = 0;
  new ResizeObserver(entries=>{ const w=Math.round(entries[0].contentRect.width); if(Math.abs(w-lastW)<2) return; lastW=w;
    if(!trend.open || !trend.geo) return; cancelAnimationFrame(raf); raf=requestAnimationFrame(()=>{ if(trend.open && !drag) renderTrend(); }); }).observe(canvasEl);
}

/* ============================ 11 应用说明 ============================ */
const DEFAULT_DESC = '运行在服务器上的进程 / 服务，暂未收录到说明词典。可在服务器上用 systemctl status 或 docker inspect 查看详情。';
const FALLBACK_KEY_RE = /^(nginx|openresty|httpd|apache2|sshd?|docker|containerd|mysqld?|mariadb|postgresql|redis(-server)?|mongod|php.*fpm.*|supervisord?|crond?|firewalld|ufw|fail2ban|tailscaled|ocserv|frp[sc]|monitor-(collector|webapp)|bt)$/;
const FOLD_CATS = ['sys','cloud'];
let APP_INDEX = null;
const descMemo = new Map();
function normName(n){ return String(n||'').toLowerCase().trim().replace(/\.(service|socket|timer|scope|mount|target)$/,'').replace(/@.*$/,''); }
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
function appIndex(){
  if(APP_INDEX) return APP_INDEX;
  const list = Array.isArray(window.APP_DESC) ? window.APP_DESC : [], exact = new Map(), fuzzy = [];
  list.forEach(e=>{
    (e.x||[]).forEach(k=>{ k=String(k).toLowerCase(); if(!exact.has(k)) exact.set(k,e); });
    (e.k||[]).forEach(k=>{ k=String(k).toLowerCase(); if(!exact.has(k)) exact.set(k,e); fuzzy.push({len:k.length, re:new RegExp('(^|[^a-z])'+escRe(k)+'([^a-z]|$)'), e}); });
  });
  fuzzy.sort((a,b)=>b.len-a.len);
  return (APP_INDEX = {exact, fuzzy, loaded: list.length > 0});
}
function describeApp(name){
  const n = normName(name);
  if(descMemo.has(n)) return descMemo.get(n);
  const idx = appIndex();
  let e = idx.exact.get(n);
  if(!e){ for(const f of idx.fuzzy){ if(f.re.test(n)){ e=f.e; break; } } }
  const en = e && window.I18N && window.I18N.lang === 'en' && window.APP_DESC_EN ? window.APP_DESC_EN[e.n] : null;
  const info = e ? {known:true, title:en ? en[0] : (e.n||name), cat:e.c, desc:en ? en[1] : e.d} : {known:false, desc:DEFAULT_DESC, noDict:!idx.loaded};
  descMemo.set(n, info); return info;
}
function catLabel(c){ const m = window.APP_DESC_CATS || {}; return m[c] || c || ''; }
function isKeyService(name){
  if(!appIndex().loaded) return FALLBACK_KEY_RE.test(normName(name));
  const info = describeApp(name); return info.known && FOLD_CATS.indexOf(info.cat) < 0;
}
const tipBox = $('appTip');
let tipEl = null, tipMode = '', lastPtr = 'mouse';
function tipHtml(name){
  const info = describeApp(name);
  let h = `<div class="tip-title">${esc(name)}</div>`;
  if(info.known) h += `<div class="tip-sub">${esc(info.title)} · ${esc(catLabel(info.cat))}</div>`;
  h += `<div class="tip-desc">${esc(info.desc)}</div>`;
  if(!info.known) h += `<div class="tip-note">${info.noDict ? '说明词典未加载（请确认 static/app-desc.js 已部署）' : '如需补充说明，可编辑 static/app-desc.js'}</div>`;
  return h;
}
function showTip(el, mode){ tipEl=el; tipMode=mode; tipBox.innerHTML=tipHtml(el.dataset.app || el.textContent.trim()); tipBox.hidden=false; el.setAttribute('aria-describedby','appTip'); }
function hideTip(){ tipBox.hidden=true; if(tipEl) tipEl.removeAttribute('aria-describedby'); tipEl=null; tipMode=''; }
function placeAtPointer(x,y){ const w=tipBox.offsetWidth||300, h=tipBox.offsetHeight||90; let L=x+16, T=y+16;
  if(L+w>window.innerWidth-8) L=x-w-16; if(T+h>window.innerHeight-8) T=y-h-16; tipBox.style.left=Math.max(8,L)+'px'; tipBox.style.top=Math.max(8,T)+'px'; }
function placeAtElement(el){ const r=el.getBoundingClientRect(), w=tipBox.offsetWidth||300, h=tipBox.offsetHeight||90;
  let L=Math.min(r.left, window.innerWidth-w-8), T=r.bottom+6; if(T+h>window.innerHeight-8) T=r.top-h-6;
  tipBox.style.left=Math.max(8,L)+'px'; tipBox.style.top=Math.max(8,T)+'px'; }
const appNameOf = t => (t && t.closest) ? t.closest('.app-name') : null;
document.addEventListener('pointerdown', e=>{ lastPtr = e.pointerType || 'mouse'; }, true);
document.addEventListener('pointerover', e=>{ if(e.pointerType!=='mouse') return; const el=appNameOf(e.target); if(!el||el===tipEl) return; showTip(el,'pointer'); placeAtPointer(e.clientX,e.clientY); });
document.addEventListener('pointermove', e=>{ if(e.pointerType==='mouse' && tipMode==='pointer' && !tipBox.hidden) placeAtPointer(e.clientX,e.clientY); });
document.addEventListener('pointerout', e=>{ if(e.pointerType!=='mouse'||tipMode!=='pointer') return; const el=appNameOf(e.target); if(el && el===tipEl && !el.contains(e.relatedTarget)) hideTip(); });
document.addEventListener('focusin', e=>{ const el=appNameOf(e.target); if(el && el!==tipEl){ showTip(el,'anchor'); placeAtElement(el); } });
document.addEventListener('focusout', e=>{ if(tipMode==='anchor' && e.target===tipEl) hideTip(); });
document.addEventListener('click', e=>{ const el=appNameOf(e.target); if(el){ if(el.dataset.svc || el.dataset.ctr) return; if(lastPtr!=='mouse'){ showTip(el,'anchor'); placeAtElement(el); } return; } if(tipMode==='anchor') hideTip(); });
document.addEventListener('scroll', ()=>{ if(!tipBox.hidden) hideTip(); }, {passive:true, capture:true});

/* ============================== 11.6 使用说明与字段提示（2.24） ============================== */
/* 字段提示：按标签文字匹配，所有表单和页面都生效，不需要逐个模板加属性 */
const FIELD_TIPS = {
  '显示名称': '在列表、告警、大屏里显示的名字，建议带上机房或用途，如“腾讯云-3 香港”。',
  '服务器 ID': '对象的唯一标识，只能用小写字母、数字和连字符；创建后不能修改。',
  '分组': '对象所属分组，决定哪些账号能看到它，也是大屏和数字孪生自动分区的依据。',
  '采集方式': '平台用哪种方式取数据：能 SSH 用 Linux / Windows；不能给账号用监控 Agent；网络设备用 SNMP。',
  '地址 / 域名': '目标服务器的 IP 或域名。选监控 Agent 时可以留空，由 Agent 注册时自动上报。',
  '设备地址': 'UPS、打印机、NAS、BMC 等设备的 IP 或域名。',
  'SSH 端口': '目标服务器 SSH 服务的端口，默认 22；改过端口或经端口映射时按实际填写。',
  '登录账号': '平台登录目标服务器使用的账号，建议使用专用的只读监控账号。',
  '跳板机': '目标服务器在内网时，填写能到达它的跳板机，格式为 账号@地址:端口。',
  '备注': '只作说明用，会显示在监控对象列表里。',
  '只读团体字（community）': 'SNMP v2c 的只读团体字，相当于查询密码；请设为只读并限制来源 IP。',
  '厂商': '选择厂商后会套用对应的 SNMP 指标。',
  '采集位置': '设备在内网时，选同网段已监控的 Linux 服务器做探针，由它代为查询。',
  '检测位置': 'Ping、TCP、HTTP 等检测从平台发起，还是从内网探针发起。',
  '监控模板': '决定采集哪些指标和默认阈值，选好后还可以逐项微调。',
  '拉取端口': '仅“平台拉取”方式使用：Agent 在本机监听这个端口，平台每个采集周期来取一次。',
  '平台名称': '显示在页面标题、登录页和大屏上的系统名称。',
  '平台标题': '浏览器标签和登录页大标题；留空使用默认名称。',
  'Logo': '建议使用透明背景的 PNG 或 SVG，高度 32–48 像素。',
  '主题': '控制整套界面的配色；选“跟随系统”会随操作系统的深浅色切换。',
  '语言': '界面语言；只影响当前账号，不影响其他用户。',
  '时区': '页面时间和报表按这个时区显示，建议与机房所在地一致。',
  '刷新间隔': '页面数据自动刷新的间隔秒数；大屏建议 30–60 秒。',
  '数据保留': '历史快照保留的天数，超过后自动清理；汇总数据保留更久。',
  '数据保留天数': '历史快照保留的天数，超过后自动清理；汇总数据保留更久。',
  'Webhook 地址': '企业微信、钉钉、飞书等机器人的地址；发出的是 JSON。',
  'SMTP 服务器': '发件邮件服务器地址，例如 smtp.example.com。',
  '发件人': '告警邮件的发件地址，通常需要和邮件服务器账号一致。',
  '收件人': '接收告警的邮箱，多个地址用逗号分隔。',
  '通知方式': '告警通过哪些通道发出；至少启用一个通道才会真正通知。',
  '用户名': '登录或连接使用的账号名。',
  '密码': '加密保存，页面不会回显；编辑时留空表示不修改。',
  '优先级': '决定工单处理顺序和 SLA 时限。',
  '处理人': '负责处理这张工单的人；留空表示待分配。',
  '站点名称': '数字孪生里显示的站点名，建议用机房或园区名称。',
  '大屏名称': '管理列表中显示的名字，可以随时修改。',
  '机柜高度': '机柜的 U 数，常见 42U；设备 U 位不能超过这个高度。',
  '地图宽度': '数字孪生地面的宽度（格），一格约 0.6 米。',
  '地图高度': '数字孪生地面的高度（格），一格约 0.6 米。',
};
function tipFor(label){
  const t = String(label || '').replace(/[：:*＊\s]+$/g, '').trim();
  if(!t || t.length > 24) return '';
  if(FIELD_TIPS[t]) return FIELD_TIPS[t];
  if(/警告|阈值/.test(t)) return '达到该值时产生警告级告警；留空表示沿用默认值。';
  if(/严重|紧急/.test(t)) return '达到该值时产生严重级告警，并立即通知。';
  if(/端口$/.test(t)) return '服务监听的端口，按实际情况填写。';
  if(/周期|间隔/.test(t)) return '每隔多久采集或刷新一次；数值越小越实时，负载也越高。';
  if(/保留/.test(t)) return '超过这个天数的历史数据会被自动清理。';
  return '';
}
function applyFieldTips(root){
  if(!root || !root.querySelectorAll) return;
  root.querySelectorAll('label').forEach(l=>{
    if(l.dataset.tip || l.querySelector('input[type=checkbox],input[type=radio]')) return;
    const tip = tipFor(l.textContent);
    if(tip) l.dataset.tip = tip;
  });
}
const fieldTipOf = e => (e.target && e.target.closest) ? e.target.closest('[data-tip]') : null;
function showFieldTip(el){
  tipEl = el; tipMode = 'field';
  tipBox.innerHTML = `<div class="tip-desc">${esc(el.dataset.tip)}</div>`;
  tipBox.hidden = false;
  el.setAttribute('aria-describedby', 'appTip');
}
document.addEventListener('pointerover', e=>{
  if(e.pointerType !== 'mouse') return;
  const el = fieldTipOf(e);
  if(!el || el === tipEl || appNameOf(e.target)) return;
  showFieldTip(el); placeAtPointer(e.clientX, e.clientY);
});
document.addEventListener('pointermove', e=>{ if(e.pointerType === 'mouse' && tipMode === 'field' && !tipBox.hidden) placeAtPointer(e.clientX, e.clientY); });
document.addEventListener('pointerout', e=>{
  if(e.pointerType !== 'mouse' || tipMode !== 'field') return;
  const el = fieldTipOf(e);
  if(el && el === tipEl && !el.contains(e.relatedTarget)) hideTip();
});
document.addEventListener('focusin', e=>{
  if(tipMode === 'field') return;
  const el = fieldTipOf(e);
  if(el && !appNameOf(e.target)){ showFieldTip(el); placeAtElement(el); }
});
document.addEventListener('focusout', e=>{ if(tipMode === 'field' && e.target === tipEl) hideTip(); });
window.applyFieldTips = applyFieldTips;

/* 使用说明页面：内容来自 /api/guide，支持搜索 */
let guideCache = null;
function guideBodyHtml(s){
  const paras = String(s.body || '').split(/\n\n+/).map(p=>`<p>${esc(p).replace(/\n/g, '<br>')}</p>`).join('');
  const steps = (s.steps && s.steps.length) ? `<ol class="guide-steps">${s.steps.map(x=>`<li>${esc(x)}</li>`).join('')}</ol>` : '';
  return paras + steps;
}
function renderGuideList(box, q){
  const kw = String(q || '').trim().toLowerCase();
  const secs = (guideCache ? guideCache.sections : []).filter(s=>!kw ||
    (s.title + ' ' + s.summary + ' ' + (s.tags || []).join(' ') + ' ' + s.body).toLowerCase().includes(kw));
  if(!secs.length){ box.innerHTML = '<div class="callout">没有找到相关说明，换个关键词试试，或直接问 AI 助手。</div>'; return; }
  const groups = (guideCache ? guideCache.groups : []).filter(g=>secs.some(s=>s.group === g));
  box.innerHTML = groups.map(g=>`<div class="guide-group"><div class="guide-group-t">${esc(g)}</div>` +
    secs.filter(s=>s.group === g).map(s=>`<details class="guide-sec" ${kw ? 'open' : ''}>
      <summary><b>${esc(s.title)}</b><span class="sub">${esc(s.summary || '')}</span></summary>
      <div class="guide-body">${guideBodyHtml(s)}</div></details>`).join('') + '</div>').join('');
}
views.guide = {
  async enter(el){
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>使用说明</h2><span class="badge muted">按功能搜索；每一行配置把鼠标放上去也有说明</span></div>
        <div class="field"><input class="input" id="guideQ" type="search" autocomplete="off"></div>
        <div id="guideList" class="guide-list"><div class="callout">正在加载使用说明…</div></div>`;
      el.querySelector('#guideQ').addEventListener('input', e=>renderGuideList(el.querySelector('#guideList'), e.target.value));
    }
    const box = el.querySelector('#guideList');
    try{
      if(!guideCache) guideCache = await api('/api/guide');
      renderGuideList(box, el.querySelector('#guideQ').value);
    }catch(e){
      if(e instanceof AuthError) return handleError(e);
      box.innerHTML = `<div class="form-err">${esc(e.message)}</div>`;
    }
  }
};

/* ============================== 12 启动 ============================== */
window.Mon = {api, setCollectInterval, AuthError, copyText, csvCell, esc, fmtFull, fmtDate, fmtAgo, nowSec, validTs, toast, dialog, confirmDlg, ME, isAdmin, isPlatformAdmin, views,
              applyFieldTips,
              isManager, canManage, loadGroups, groups:()=>groupsCache, groupPath,
              pushLayer, popLayer, openService, recoveryHtml, copyCodes, saveCodes,
              passkeySupported, pkCreate, pkGet, pkErr, stepUpHtml, wireStepUp, stepUpBody, verifyAction, latestSites:()=>sitesCache,
              handleError, refresh, latest:()=>latestCache, serverStatus, enterApp, setAi, setTerm, route, isTouch: IS_TOUCH,
              applyBranding, brand:()=>BRAND.b, THEMES, applyTheme, setMyTheme, themeDefault, ssoStart,
              PERIOD, openTrend, fmtPt, RES_LABEL};
buildSegs();
initOverviewControls();
$('loginForm').addEventListener('submit', doLogin);
$('useRecovery').addEventListener('click', ()=>setRecoveryMode(!LG.recovery));
async function pkStep(btn, fn){
  if(btn.disabled) return;
  btn.disabled = true; $('loginErr').textContent = '';
  try{ await fn(); }
  catch(err){ const m = err.status ? err.message : pkErr(err);
    if(/登录已超时/.test(m)){ showLogin(m); return; } $('loginErr').textContent = m; }
  finally{ btn.disabled = false; }
}
$('pkLogin').addEventListener('click', e=>pkStep(e.currentTarget, async ()=>{
  const r = await api('/api/login/passkey/begin', {});
  const cred = await pkGet(r.options);
  await finishLogin(await api('/api/login/passkey/finish', {credential: cred}));
}));
$('mfaPasskey').addEventListener('click', e=>pkStep(e.currentTarget, async ()=>{
  const r = await api('/api/login/mfa/passkey-begin', {mfa_token: LG.token});
  const cred = await pkGet(r.options);
  await finishLogin(await api('/api/login/mfa/passkey-finish', {mfa_token: LG.token, credential: cred}));
}));
$('setupPasskey').addEventListener('click', e=>pkStep(e.currentTarget, async ()=>{
  const r = await api('/api/login/mfa/passkey-register-begin', {mfa_token: LG.token});
  const cred = await pkCreate(r.options);
  const res = await api('/api/login/mfa/passkey-register-finish', {mfa_token: LG.token, credential: cred, name: '登录时登记的密钥'});
  LG.done = res;
  if(res.recovery_codes && res.recovery_codes.length){ $('recoveryList').innerHTML = recoveryHtml(res.recovery_codes); $('copyRecovery').textContent = '复制全部'; loginStep('recovery'); }
  else await finishLogin(res);
}));
$('loginBack').addEventListener('click', ()=>showLogin(''));
$('copySecret').addEventListener('click', async e=>{ const b = e.currentTarget; if(await copyText($('setupSecret').textContent.replace(/\s/g,''))) b.textContent = '已复制'; });
$('copyRecovery').addEventListener('click', e=>copyCodes([...$('recoveryList').children].map(x=>x.textContent), e.currentTarget));
$('saveRecovery').addEventListener('click', e=>saveCodes([...$('recoveryList').children].map(x=>x.textContent), e.currentTarget));
$('lostFactor').addEventListener('click', ()=>{ $('lostFactorBox').hidden = !$('lostFactorBox').hidden; });
$('lostFactorReq').addEventListener('click', async e=>{                 // 1.6.8: the password is already verified (mfa_token)
  const b = e.currentTarget; b.disabled = true;
  try{
    const r = await api('/api/login/mfa/reset-request', {mfa_token: LG.token});
    $('lostFactorMsg').textContent = r.already ? `已经通知过管理员，${r.wait_min} 分钟后可以再次通知。` : '已通知管理员。请联系管理员核实身份，重置后重新登录即可重新绑定。';
  }catch(err){
    const msg = err.status ? err.message : '网络错误：' + err.message;
    if(/登录已超时/.test(msg)){ showLogin(msg); return; }
    $('lostFactorMsg').textContent = msg; b.disabled = false;
  }
});
$('logoutBtn').addEventListener('click', logout);
$('menuBtn').addEventListener('click', ()=>document.body.classList.toggle('nav-open'));
$('tabMore').addEventListener('click', ()=>document.body.classList.add('nav-open'));

/* ---------- v2.14 侧边栏收起（电脑）：记住选择；收起后只显示图标，悬停显示名称 ---------- */
function setSide(collapsed){
  document.body.classList.toggle('side-collapsed', collapsed);
  try{ localStorage.setItem('monitor_side', collapsed ? 'collapsed' : 'open'); }catch(e){}
  const b = $('sideToggle'), t = collapsed ? '展开侧边栏' : '收起侧边栏';
  b.setAttribute('aria-label', t); b.title = t + '（Ctrl+B）';
  b.setAttribute('aria-expanded', String(!collapsed));
  document.querySelectorAll('#nav a').forEach(a=>{ if(collapsed) a.title = a.textContent.replace(/\s+/g, ' ').trim(); else a.removeAttribute('title'); });
}
try{ if(localStorage.getItem('monitor_side') === 'collapsed') setSide(true); }catch(e){}
initNavFold();
$('sideToggle').addEventListener('click', ()=>{
  if(window.matchMedia('(max-width:900px)').matches){ document.body.classList.remove('nav-open'); return; }   // 手机：关闭抽屉
  setSide(!document.body.classList.contains('side-collapsed'));
});

/* ---------- v2.14 搜索与跳转（Ctrl+K / “/”）：服务器、设备、网站、页面、常用操作 ---------- */
const PAL = {items:[], sel:0};
function palItems(){
  const out = [];
  Object.values(latestCache).sort((a,b)=>a.name.localeCompare(b.name)).forEach(x=>{
    const lv = worstLevel(x.alerts), g = groupPath(x.group_id);
    out.push({kind:'服务器', icon: lv === 'crit' ? 'err' : lv === 'warn' ? 'warn' : x.ok === 1 ? 'ok' : '', label:x.name,
      sub:[x.id, g].filter(Boolean).join(' · '), run:()=>{ location.hash = '#/overview'; setTimeout(()=>openDrawer(x.id), 60); }});
  });
  (sitesCache || []).forEach(x=>out.push({kind:'网站', icon:'', label:x.name, sub:x.url, run:()=>{ location.hash = '#/overview'; }}));
  document.querySelectorAll('#nav a[data-route]').forEach(a=>{
    const box = a.closest('.admin-only, .nav-group');
    if(a.hidden || (box && box.hidden)) return;                // 当前账号看不到的菜单不出现在搜索里
    const label = a.textContent.replace(/\s+/g, ' ').replace(/\s\d+$/, '').trim();
    out.push({kind:'页面', icon:'page', label, sub:'', run:()=>{ location.hash = a.getAttribute('href'); }});
  });
  out.push({kind:'操作', icon:'act', label:'立即刷新数据', sub:'', run:()=>$('refreshBtn').click()});
  out.push({kind:'操作', icon:'act', label:'展开全部菜单分组', run:()=>navFoldAll(false)});
  out.push({kind:'操作', icon:'act', label:'收起全部菜单分组', sub:'当前页面所在的分组保持展开', run:()=>navFoldAll(true)});
  out.push({kind:'操作', icon:'act', label: document.body.classList.contains('side-collapsed') ? '展开侧边栏' : '收起侧边栏', sub:'Ctrl+B',
    run:()=>setSide(!document.body.classList.contains('side-collapsed'))});
  out.push({kind:'操作', icon:'act', label:'切换语言 / Language', sub:'', run:()=>{ const b = document.querySelector('[data-lang-toggle]'); if(b) b.click(); }});
  return out;
}
function palRender(){
  const q = $('palInput').value.trim().toLowerCase();
  const all = palItems();
  PAL.items = q ? all.filter(x=>(x.label + ' ' + x.sub + ' ' + x.kind).toLowerCase().includes(q)) : all;
  PAL.items = PAL.items.slice(0, 60);
  PAL.sel = Math.min(PAL.sel, Math.max(0, PAL.items.length - 1));
  let last = '';
  $('palList').innerHTML = PAL.items.length ? PAL.items.map((x, i)=>{
    const head = x.kind !== last ? `<div class="pal-sec">${esc(x.kind)}</div>` : ''; last = x.kind;
    return head + `<div class="pal-item${i === PAL.sel ? ' sel' : ''}" role="option" data-i="${i}" aria-selected="${i === PAL.sel}">
      <span class="pal-ic ${x.icon}"></span><span class="pal-l"><b>${esc(x.label)}</b>${x.sub ? `<span class="mono" data-i18n-skip>${esc(x.sub)}</span>` : ''}</span></div>`;
  }).join('') : '<div class="pal-empty">没有匹配的结果</div>';
  const el = $('palList').querySelector('.pal-item.sel'); if(el) el.scrollIntoView({block:'nearest'});
}
function palOpen(){
  if(!$('palette').hidden || $('shell').hidden) return;
  document.body.classList.remove('nav-open');
  $('palette').hidden = false; $('palInput').value = ''; PAL.sel = 0; palRender();
  pushLayer($('palette'), palClose);
  setTimeout(()=>$('palInput').focus(), 0);
}
function palClose(){ if($('palette').hidden) return; $('palette').hidden = true; popLayer($('palette')); }
function palRun(i){ const x = PAL.items[i]; if(!x) return; palClose(); x.run(); }
$('paletteBtn').addEventListener('click', palOpen);
$('palInput').addEventListener('input', ()=>{ PAL.sel = 0; palRender(); });
$('palInput').addEventListener('keydown', e=>{
  if(e.key === 'ArrowDown'){ e.preventDefault(); PAL.sel = Math.min(PAL.sel + 1, PAL.items.length - 1); palRender(); }
  else if(e.key === 'ArrowUp'){ e.preventDefault(); PAL.sel = Math.max(PAL.sel - 1, 0); palRender(); }
  else if(e.key === 'Enter'){ e.preventDefault(); palRun(PAL.sel); }
});
$('palList').addEventListener('click', e=>{ const it = e.target.closest('.pal-item'); if(it) palRun(+it.dataset.i); });
$('palette').addEventListener('mousedown', e=>{ if(e.target === $('palette')) palClose(); });
document.addEventListener('keydown', e=>{
  if($('shell').hidden) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || document.activeElement.isContentEditable
    || document.activeElement.closest('.xterm');
  if((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k'){ if(layers.length && $('palette').hidden) return; e.preventDefault(); palOpen(); }
  else if((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'b' && !typing && !layers.length){ e.preventDefault(); setSide(!document.body.classList.contains('side-collapsed')); }
  else if(e.key === '/' && !typing && !layers.length){ e.preventDefault(); palOpen(); }
});
$('navMask').addEventListener('click', ()=>document.body.classList.remove('nav-open'));
document.addEventListener('DOMContentLoaded', async ()=>{
  applyBranding();                                         // 先用上次缓存的品牌，避免闪烁
  applyTheme(storedTheme() || themeDefault(), false);
  ['themeBtn', 'themeBtnTop'].forEach(id=>$(id).addEventListener('click', ()=>setMyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light')));
  api('/api/branding').then(b=>{ applyBranding(b); renderSso(b.sso); if(!ME.username && !storedTheme()) applyTheme(themeDefault(), false); }).catch(()=>{});
  $('ssoBtns').addEventListener('click', async e=>{
    const b = e.target.closest('[data-sso]'); if(!b || b.disabled) return;
    b.disabled = true; $('loginErr').textContent = '';
    try{ await ssoStart(b.dataset.sso); }catch(err){ $('loginErr').textContent = err.message; b.disabled = false; }
  });
  if(/^#sso=/.test(location.hash)){ showLogin(''); if(await ssoReturn()) return; }
  try{ const res = await api('/api/session'); if(res && res.auth){ applySession(res); enterApp(res.user, res.version, res.terminal, res.ai, res.license, res.branding); return; } }catch(e){}
  showLogin('');
});
})();
