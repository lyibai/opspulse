/* =====================================================================
 * AI 助手 · v2.6
 *   对话：可读取监控数据、在服务器上执行命令（只读命令自动执行；修改类命令由管理员逐条确认）
 *   总结：监控总览 / 单台服务器 / 告警历史 / 安全检查页面的“AI 总结”按钮
 *   设置（管理员）：多个 OpenAI 兼容模型配置（DeepSeek、小米 MiMo、智谱 GLM、OpenAI、本地 Ollama / vLLM…），选一个启用
 * 依赖 app.js 暴露的 window.Mon；不引入第三方库。AI 回答正文不做界面翻译（模型按界面语言回答）。
 * ===================================================================== */
(function(){
'use strict';
const M = window.Mon;
if(!M) return;
const esc = M.esc;
const $ = id => document.getElementById(id);
const L = () => (window.I18N && window.I18N.lang) || 'zh';
const tt = (zh, en) => L() === 'en' ? en : zh;

const QUICK = [
  {zh:'巡检所有服务器，列出需要处理的问题和建议', en:'Check all servers and list issues that need attention, with recommendations'},
  {zh:'总结当前告警：原因、影响和处理建议', en:'Summarise the active alerts: causes, impact and recommended actions'},
  {zh:'分析最近 7 天的告警规律', en:'Analyse alert patterns over the last 7 days'},
  {zh:'检查各服务器磁盘空间，找出占用最大的目录', en:'Check disk space on all servers and find the largest directories'},
  {zh:'检查监控配置：哪些服务器没开通知、哪些关键服务没设监控，给出调整建议', en:'Review the monitoring configuration: servers without notifications, key services not watched, and suggested changes'},
];
const CTX_PROMPT = {
  overview: {zh:'总结当前监控总览：整体状况、需要关注的告警、网站与证书，以及建议的处理动作', en:'Summarise the current overview: overall health, alerts needing attention, websites and certificates, and recommended actions'},
  history: {zh:'分析最近 7 天的告警：规律、最频繁的问题、可能的根因和建议', en:'Analyse the last 7 days of alerts: patterns, most frequent problems, likely root causes and recommendations'},
  security: {zh:'总结安全检查结果，按风险从高到低排序，给出整改建议（按变更流程执行）', en:'Summarise the security check results, ordered by risk, with remediation recommendations (to follow change control)'},
  secfix: {zh:'请分析「%s」上的安全问题：%s。说明风险和是否可能被利用，先用只读命令核实现状，再给出修复方案（含备份、验证和回滚步骤）和其他可选方案。等我审核同意后再执行修复，修复后复查确认。',
           en:'Analyse the security finding on "%s": %s. Explain the risk and whether it is likely exploitable, verify the current state with read-only commands, then propose a fix (with backup, verification and rollback steps) and alternatives. Wait for my approval before changing anything, then re-scan to confirm.'},
  secsel: {zh:'请分析「%s」上我选中的 %s 个安全问题：%s。按风险从高到低逐项说明风险、是否可能被利用（先用只读命令核实现状），给出修复方案（含备份、验证和回滚步骤）和其他可选方案，并说明哪些可以一起处理。先不要执行任何修改，等我逐项审核同意后再执行，修复后复查确认。',
           en:'Analyse the %s security findings I selected on "%s": %s. Ordered by risk, explain each risk and whether it is likely exploitable (verify the current state with read-only commands first), propose a fix (with backup, verification and rollback steps) and alternatives, and say which can be handled together. Do not change anything yet; wait for my approval of each item, then re-scan to confirm.'},
  secall: {zh:'请分析「%s」的全部待处理安全问题，按风险排序，逐项说明风险、是否可能被利用和修复方案（含备份、验证和回滚）。先不要执行任何修改，等我逐项审核。',
           en:'Analyse all open security findings of "%s", ordered by risk: explain each risk, whether it is likely exploitable, and the fix (with backup, verification and rollback). Do not change anything yet; wait for my review of each item.'},
  server: {zh:'诊断这台服务器（%s）的运行状况，必要时用只读命令进一步检查，给出结论和建议', en:'Diagnose the health of this server (%s); use read-only commands to dig deeper if needed, then give conclusions and recommendations'},
  aiops: {zh:'解读当前智能运维巡检结果：按严重程度说明最该先处理的几件事，给出证据、根因候选与建议动作，并说明每条结论的置信度。',
          en:'Interpret the current AIOps findings: ordered by severity, explain what to handle first with evidence, likely causes and suggested actions, and state the confidence of each conclusion.'},
  logs: {zh:'分析最近的接入日志：错误与严重级别的分布、最集中的来源、反复出现的报错，以及下一步排查建议（必要时用 log_search 缩小时间范围）。',
         en:'Analyse the recently ingested logs: the error and critical distribution, the busiest sources, repeating errors, and what to check next (use log_search to narrow the time range if needed).'},
};

const A = {el:null, chats:[], cur:null, data:null, timer:null, enabled:false, model:'', write:false, mode:'chat', cfg:null};

/* ---------------- 简易 Markdown（先转义再加格式，安全） ---------------- */
function inline(s){
  return esc(s).replace(/`([^`\n]+)`/g, '<code>$1</code>').replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>');
}
function mdText(src){
  const lines = src.split('\n'); let out = '', list = '', para = [], table = [];
  const flushP = ()=>{ if(para.length){ out += '<p>' + para.map(inline).join('<br>') + '</p>'; para = []; } };
  const flushL = ()=>{ if(list){ out += `</${list}>`; list = ''; } };
  const flushT = ()=>{
    if(!table.length) return;
    const rows = table.filter(r=>!/^\s*\|?\s*:?-{2,}/.test(r)).map(r=>r.trim().replace(/^\||\|$/g,'').split('|'));
    out += '<div class="table-wrap"><table class="tbl">' + rows.map((r,i)=>'<tr>' + r.map(c=>i ? `<td>${inline(c.trim())}</td>` : `<th>${inline(c.trim())}</th>`).join('') + '</tr>').join('') + '</table></div>';
    table = [];
  };
  for(const raw of lines){
    const l = raw.replace(/\s+$/,'');
    let m;
    if(/^\s*\|.*\|\s*$/.test(l)){ flushP(); flushL(); table.push(l); continue; }
    flushT();
    if(!l.trim()){ flushP(); flushL(); continue; }
    if((m = l.match(/^(#{1,4})\s+(.*)$/))){ flushP(); flushL(); out += `<h4>${inline(m[2])}</h4>`; continue; }
    if((m = l.match(/^\s*([-*•]|\d+[.)])\s+(.*)$/))){
      flushP(); const kind = /\d/.test(m[1]) ? 'ol' : 'ul';
      if(list !== kind){ flushL(); out += `<${kind}>`; list = kind; }
      out += `<li>${inline(m[2])}</li>`; continue;
    }
    flushL(); para.push(l);
  }
  flushP(); flushL(); flushT();
  return out;
}
function md(src){
  return String(src || '').split('```').map((b,i)=> i % 2 ? `<pre class="ai-code">${esc(b.replace(/^[\w-]*\n/, ''))}</pre>` : mdText(b)).join('');
}
M.md = md;                    // v2.16: also used by the AI access page (fix plans and reports)

/* ---------------- 视图 ---------------- */
M.views.ai = {
  async enter(el, params){
    A.el = el;
    if(!el.__init){ el.__init = true; build(el); }
    await loadList();
    const ctx = params.get('ctx'), c = params.get('c'), pre = params.get('q');
    if(pre && A.enabled){
      history.replaceState(null, '', '#/ai');
      newChat();
      const ta = el.querySelector('#aiText'); if(ta){ ta.value = pre; autoGrow(ta); syncPh(); ta.focus(); }
    }else if(ctx && A.enabled){
      history.replaceState(null, '', '#/ai');
      newChat();
      ask(ctxPrompt(ctx, params), ctx);
    }else if(c && A.chats.some(x=>x.id === c)) openChat(c);
    else if(params.get('settings') && M.isAdmin()){ history.replaceState(null, '', '#/ai'); showSettings(); }
    else if(A.mode === 'settings') showSettings();
    else if(!A.cur) newChat();
    else openChat(A.cur);
  }
};
/* ---------------- 2.48 待审批中心：集中收集 AI 助手与外部 AI 的所有待确认变更 ---------------- */
const AP = {el:null, data:null, timer:null, sel:new Set()};
M.views.approvals = {
  async enter(el){
    AP.el = el; AP.sel = new Set();
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head"><h2>待审批</h2>
          <div class="tools"><span class="dim" id="apSummary"></span>
            <button class="btn sm" type="button" data-ap-refresh>刷新</button></div></div>
        <div class="callout">集中收集 AI 助手（所有对话）与外部 AI 智能体等待确认的变更。确认前请核对服务器、命令或配置；涉及修改的命令按审批策略逐项执行并写入操作日志，需要输入密码 / 团体字的项目请在原对话中单独确认。</div>
        <div class="ap-bar" id="apBar"></div>
        <div class="ap-list" id="apList"><div class="empty">加载中…</div></div>`;
      el.addEventListener('click', apClick);
      el.addEventListener('change', apChange);
    }
    await loadApprovals();
  },
  leave(){ clearTimeout(AP.timer); AP.timer = null; }
};
async function loadApprovals(){
  if(!AP.el) return;
  let r;
  try{ r = await M.api('/api/ai/pending'); }
  catch(e){
    if(e instanceof M.AuthError){ M.handleError(e); return; }
    const box = AP.el.querySelector('#apList'); if(box) box.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    return;
  }
  AP.data = r;
  const valid = new Set([...(r.items || []).map(x=>'a:' + x.id), ...(r.fixes || []).map(x=>'f:' + x.id)]);
  AP.sel = new Set([...AP.sel].filter(k=>valid.has(k)));
  renderApprovals();
  clearTimeout(AP.timer);
  if(location.hash.split('?')[0] === '#/approvals') AP.timer = setTimeout(loadApprovals, (r.items.length || r.fixes.length) ? 5000 : 12000);
}
function apSelected(){
  const r = AP.data || {items:[], fixes:[]};
  const keys = new Set(AP.sel);
  const ids = [...keys].filter(k=>k[0] === 'a').map(k=>+k.slice(2));
  const fixes = [...keys].filter(k=>k[0] === 'f').map(k=>k.slice(2));
  return {keys, ids, fixes, items: (r.items || []).filter(x=>ids.includes(x.id))};
}
function renderApprovals(){
  const box = AP.el && AP.el.querySelector('#apList'); if(!box) return;
  const r = AP.data || {items:[], fixes:[]};
  const sum = AP.el.querySelector('#apSummary');
  if(sum) sum.textContent = tt(`AI 助手 ${(r.items || []).length} 项 · 外部 AI ${(r.fixes || []).length} 项`, `${(r.items || []).length} assistant · ${(r.fixes || []).length} agent`);
  const act = AP.el.querySelector('#apBar');
  const sel = apSelected();
  const total = (r.items || []).length + (r.fixes || []).length;
  if(act){
    act.hidden = !total;
    act.innerHTML = `<label class="check ap-all"><input type="checkbox" data-ap-all ${sel.keys.size && sel.keys.size === total ? 'checked' : ''}> ${esc(tt('全选', 'Select all'))}</label>
      <span class="dim">${esc(tt(`已选 ${sel.keys.size} 项`, `${sel.keys.size} selected`))}</span>
      <span class="ap-bar-acts">
        <button type="button" class="btn sm primary" data-ap-approve ${sel.keys.size ? '' : 'disabled'}>${esc(tt(`确认所选（${sel.keys.size}）`, `Approve selected (${sel.keys.size})`))}</button>
        <button type="button" class="btn sm danger" data-ap-reject-sel ${sel.keys.size ? '' : 'disabled'}>${esc(tt('拒绝所选', 'Reject selected'))}</button>
      </span>`;
  }
  if(!total){ box.innerHTML = `<div class="panel panel-pad empty">${esc(tt('当前没有待审批的变更', 'Nothing is waiting for approval'))}</div>`; return; }
  const aiRows = (r.items || []).map(it=>{
    const a = it.args || {}, key = 'a:' + it.id;
    const body = it.kind === 'cmd' ? `$ ${a.command || ''}` : JSON.stringify(a, null, 0);
    const checked = AP.sel.has(key);
    return `<div class="panel panel-pad ap-item${checked ? ' picked' : ''}">
      <label class="ap-check"><input type="checkbox" data-ap-sel="${key}" ${checked ? 'checked' : ''} ${it.needs_input ? 'disabled' : ''} aria-label="${esc(tt('选择', 'Select'))}"></label>
      <div class="ap-main">
        <div class="ap-head"><span class="badge ${it.risk ? 'err' : 'warn'}">${it.risk ? '⚠ ' + esc(it.risk) : esc(it.kind === 'config' ? tt('平台配置', 'Platform config') : tt('命令', 'Command'))}</span>
          <b>${esc(it.label)}</b> <span class="mono dim">${esc(it.server_name || it.server_id)}</span>
          <span class="sub">${esc(it.owner || '')}${it.created_at ? ' · ' + esc((M.fmtFull || M.fmtDate)(it.created_at)) : ''}</span></div>
        <pre class="ai-cmd" data-i18n-skip>${esc(body.slice(0, 1200))}</pre>
        ${it.reason ? `<div class="why">理由：<span data-i18n-skip>${esc(it.reason)}</span></div>` : ''}
        <div class="ap-acts">
          <a class="btn sm" href="#/ai?c=${esc(it.chat_id)}">${esc(tt('打开对话', 'Open chat'))}${it.chat_title ? ' · ' + esc(it.chat_title.slice(0, 30)) : ''}</a>
          ${it.needs_input ? `<span class="dim">${esc(tt('需要输入密码 / 团体字，请在对话中单独确认', 'Needs a password / community; confirm in the chat'))}</span>`
            : `<button type="button" class="btn sm primary" data-ap-one="${key}">${esc(tt('确认', 'Approve'))}</button>`}
          <button type="button" class="btn sm" data-ap-reject="${key}">${esc(tt('拒绝', 'Reject'))}</button>
        </div>
      </div></div>`;
  }).join('');
  const fixRows = (r.fixes || []).map(f=>{
    const key = 'f:' + f.id, checked = AP.sel.has(key);
    return `<div class="panel panel-pad ap-item fix${checked ? ' picked' : ''}">
      <label class="ap-check"><input type="checkbox" data-ap-sel="${key}" ${checked ? 'checked' : ''} aria-label="${esc(tt('选择', 'Select'))}"></label>
      <div class="ap-main">
        <div class="ap-head"><span class="badge info">${esc(f.kind === 'ops' ? tt('外部 AI 运维申请', 'Agent ops request') : tt('外部 AI 修复申请', 'Agent fix request'))}</span>
          <b>${esc(f.title || f.summary || f.id)}</b> <span class="mono dim">${esc(f.id)}</span>
          <span class="sub">${esc(f.created_by || '')}${f.created_at ? ' · ' + esc((M.fmtFull || M.fmtDate)(f.created_at)) : ''}${f.servers ? ' · ' + f.servers + tt(' 台服务器', ' server(s)') : ''}</span></div>
        ${f.summary && f.summary !== f.title ? `<div class="why" data-i18n-skip>${esc(f.summary)}</div>` : ''}
        ${f.reason ? `<div class="why">理由：<span data-i18n-skip>${esc(f.reason)}</span></div>` : ''}
        <div class="ap-acts">
          <a class="btn sm" href="/api/admin/agent/fixes/${esc(f.id)}/report.md" target="_blank" rel="noopener">${esc(tt('查看方案', 'View plan'))}</a>
          <button type="button" class="btn sm primary" data-ap-one="${key}">${esc(tt('确认', 'Approve'))}</button>
          <button type="button" class="btn sm" data-ap-reject="${key}">${esc(tt('拒绝', 'Reject'))}</button>
        </div>
      </div></div>`;
  }).join('');
  box.innerHTML = (aiRows ? `<h3 class="ap-h">${esc(tt('AI 助手', 'AI assistant'))}</h3>${aiRows}` : '')
    + (fixRows ? `<h3 class="ap-h">${esc(tt('外部 AI 智能体', 'External AI agents'))}</h3>${fixRows}` : '');
}
function apSyncSel(){
  if(!AP.el) return;
  const total = ((AP.data && AP.data.items) || []).length + ((AP.data && AP.data.fixes) || []).length;
  AP.el.querySelectorAll('[data-ap-sel]').forEach(c=>{ c.closest('.ap-item').classList.toggle('picked', c.checked); });
  const box = AP.el.querySelector('#apBar'); if(!box) return;
  const sel = apSelected();
  const all = box.querySelector('[data-ap-all]'); if(all) all.checked = !!total && sel.keys.size === total;
  const lb = box.querySelector('.dim'); if(lb) lb.textContent = tt(`已选 ${sel.keys.size} 项`, `${sel.keys.size} selected`);
  const ap = box.querySelector('[data-ap-approve]'); if(ap){ ap.disabled = !sel.keys.size; ap.textContent = tt(`确认所选（${sel.keys.size}）`, `Approve selected (${sel.keys.size})`); }
  const rj = box.querySelector('[data-ap-reject-sel]'); if(rj) rj.disabled = !sel.keys.size;
}
function apChange(e){
  const t = e.target;
  if(t.matches('[data-ap-sel]')){ t.checked ? AP.sel.add(t.dataset.apSel) : AP.sel.delete(t.dataset.apSel); return apSyncSel(); }
  if(t.matches('[data-ap-all]')){
    AP.el.querySelectorAll('[data-ap-sel]:not(:disabled)').forEach(c=>{ c.checked = t.checked; t.checked ? AP.sel.add(c.dataset.apSel) : AP.sel.delete(c.dataset.apSel); });
    return apSyncSel();
  }
}
async function apApprove(keys){
  const r = AP.data || {items:[], fixes:[]};
  const ids = keys.filter(k=>k[0] === 'a').map(k=>+k.slice(2));
  const fixes = keys.filter(k=>k[0] === 'f').map(k=>k.slice(2));
  if(!ids.length && !fixes.length){ M.toast(tt('没有可确认的项目', 'Nothing selected')); return; }
  const items = (r.items || []).filter(x=>ids.includes(x.id));
  const pickTxt = [...items.map(it=>it.label + ' · ' + (it.server_name || it.server_id)),
    ...(r.fixes || []).filter(f=>fixes.includes(f.id)).map(f=>(f.title || f.id))].slice(0, 12).map(esc).join('<br>');
  const need = !r.stepup_ok || items.some(x=>x.fresh_verify && !x.needs_input);
  const html = `<p>${esc(tt('确认后将依次执行所选变更，与逐条确认效果相同，全部记入操作日志。', 'Selected changes are approved together and run one by one; all are written to the audit log.'))}</p>
    <div class="callout ai-bulk-pick" data-i18n-skip>${pickTxt}</div>
    ${need ? (M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="ap_pw">${esc(tt('请再次输入你的控制台登录密码', 'Enter your console password again'))}</label>
      <input class="input" id="ap_pw" type="password" autocomplete="current-password"></div>`) : ''}
    <div class="form-err" id="ap_err"></div>`;
  const d = M.dialog({title: tt('确认所选审批', 'Approve selected'), wide:true, html, ai:false,
    buttons:[{label: tt('取消', 'Cancel')}, {label: tt('确认执行', 'Approve & run'), cls:'danger', onClick:(dd, b)=>go(dd, b)}]});
  if(need && M.ME.mfa) M.wireStepUp(d.body, ()=>go(d, null));
  async function go(dd, b){
    const err = dd.body.querySelector('#ap_err'), pw = dd.body.querySelector('#ap_pw'), code = dd.body.querySelector('#su_code');
    const body = {lang: L(), ids, fix_ids: fixes};
    if(need){
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; }
      else{ if(code && !code.value.trim() && !dd.body.__assertion){ code.focus(); return; } M.stepUpBody(dd.body, body); }
    }
    if(b) b.disabled = true; err.textContent = tt('正在执行…', 'Running…');
    try{
      const x = await M.api('/api/ai/approve-all', body);
      dd.close(true);
      keys.forEach(k=>AP.sel.delete(k));
      const ok = x.approved.length + x.fixes.length;
      M.toast(tt(`已确认 ${ok} 项`, `${ok} approved`)
        + (x.failed.length ? tt('，失败 ' + x.failed.length + ' 项：', ', ' + x.failed.length + ' failed: ') + x.failed.map(f=>f.id + ' ' + f.why).join('；').slice(0, 300) : '')
        + (x.skipped.length ? tt('，跳过 ' + x.skipped.length + ' 项（需在对话中单独确认）', ', ' + x.skipped.length + ' skipped') : ''), x.failed.length ? 'err' : '');
      await loadApprovals();
    }catch(e){
      if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; }
      err.textContent = e.message; if(pw) pw.select(); else if(code){ code.value = ''; code.focus(); }
    }finally{ if(b) b.disabled = false; }
  }
}
async function apReject(keys){
  if(!keys.length){ M.toast(tt('没有可拒绝的项目', 'Nothing selected')); return; }
  if(!await M.confirmDlg(tt('拒绝所选审批', 'Reject selected'),
    tt(`将拒绝所选 ${keys.length} 项变更，它们不会执行。继续？`, `Reject ${keys.length} change(s)? They will not run.`),
    tt('拒绝', 'Reject'), true)) return;
  let ok = 0, bad = [];
  for(const k of keys){
    try{
      if(k[0] === 'a') await M.api(`/api/ai/actions/${+k.slice(2)}/reject`, {lang: L()});
      else await M.api(`/api/admin/agent/fixes/${k.slice(2)}/reject`, {note: tt('在待审批页面拒绝', 'Rejected on approvals page')});
      ok++; AP.sel.delete(k);
    }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } bad.push(e.message); }
  }
  M.toast(tt(`已拒绝 ${ok} 项`, `${ok} rejected`) + (bad.length ? '；' + bad.join('；').slice(0, 200) : ''), bad.length ? 'err' : '');
  await loadApprovals();
}
async function apClick(e){
  const t = e.target.closest('button'); if(!t || !AP.el || !AP.el.contains(t)) return;
  if(t.matches('[data-ap-refresh]')) return loadApprovals();
  if(t.matches('[data-ap-approve]')){ const s = apSelected(); return apApprove([...s.keys]); }
  if(t.matches('[data-ap-reject-sel]')){ const s = apSelected(); return apReject([...s.keys]); }
  if(t.dataset.apOne) return apApprove([t.dataset.apOne]);
  if(t.dataset.apReject) return apReject([t.dataset.apReject]);
}

function ctxPrompt(ctx, params){
  if(ctx.startsWith('secfix:')){
    const n = (params && params.get('n')) || ctx.slice(7).split('|')[0], t = (params && params.get('t')) || '';
    const keys = (ctx.split('|')[1] || '').split(',').filter(Boolean);
    if(!keys.length) return tt(CTX_PROMPT.secall.zh, CTX_PROMPT.secall.en).replace('%s', n);
    if(keys.length > 1){
      return L() === 'en' ? CTX_PROMPT.secsel.en.replace('%s', keys.length).replace('%s', n).replace('%s', t)
                          : CTX_PROMPT.secsel.zh.replace('%s', n).replace('%s', keys.length).replace('%s', t);
    }
    return tt(CTX_PROMPT.secfix.zh, CTX_PROMPT.secfix.en).replace('%s', n).replace('%s', t);
  }
  if(ctx.startsWith('server:')){
    const sid = ctx.slice(7), s = (M.latest() || {})[sid];
    return tt(CTX_PROMPT.server.zh, CTX_PROMPT.server.en).replace('%s', s ? s.name : sid);
  }
  const p = CTX_PROMPT[ctx]; return p ? tt(p.zh, p.en) : '';
}
function build(el){
  el.innerHTML = `<div class="ai-wrap">
    <aside class="ai-side panel">
      <button type="button" class="btn primary" data-new>＋ 新对话</button>
      <button type="button" class="btn warn-ghost ai-pending-btn" data-pending hidden></button>
      <div class="ai-list" id="aiList"></div>
      <div class="ai-side-foot">
        <span class="sub" id="aiModel"></span>
        <button type="button" class="btn sm" data-settings hidden>⚙ 模型设置</button>
      </div>
    </aside>
    <div class="ai-side-mask"></div>
    <section class="ai-main panel" id="aiMain"></section>
  </div>`;
  el.addEventListener('click', onClick);
}
async function loadList(){
  try{
    const r = await M.api('/api/ai/chats');
    A.chats = r.chats; A.enabled = r.enabled; A.model = r.model; A.write = r.write; A.vision = !!r.vision; A.accept = r.accept || '';
    M.setAi(r.enabled);
  }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } M.toast(e.message, 'err'); }
  renderList();
}
function renderList(){
  const box = $('aiList'); if(!box) return;
  box.innerHTML = A.chats.length ? A.chats.map(c=>`<div class="ai-item${c.id === A.cur && A.mode === 'chat' ? ' active' : ''}" data-open="${c.id}">
      <span class="t">${esc(c.title || '…')}</span>
      <span class="sub">${esc(M.fmtFull(c.updated_at))}${c.status === 'waiting' ? ' · <b class="warn-t">待确认</b>' : c.status === 'running' ? ' · 处理中' : ''}</span>
      <button type="button" class="icon-btn sm" data-del="${c.id}" aria-label="删除对话" title="删除对话">×</button></div>`).join('')
    : '<div class="empty sm">还没有对话</div>';
  $('aiModel').textContent = A.enabled ? tt('模型：', 'Model: ') + A.model : '';
  A.el.querySelector('[data-settings]').hidden = !M.isAdmin();
  pendingBadge();
}
/* ---------------- 1.6.7 一键审批：AI 助手的待确认操作（所有对话）+ 外部 AI 的变更申请 ---------------- */
async function pendingBadge(){
  const b = A.el && A.el.querySelector('[data-pending]'); if(!b) return;
  if(!M.isAdmin()){ b.hidden = true; return; }
  let r; try{ r = await M.api('/api/ai/pending'); }catch(e){ b.hidden = true; return; }
  const n = r.items.length + r.fixes.length;
  b.hidden = !n; b.textContent = tt('待审批 ' + n + ' 项 · 一键确认', n + ' waiting · approve all');
}
async function approveAll(after, chatId){
  let r;
  try{ r = await M.api('/api/ai/pending'); }catch(e){ if(e instanceof M.AuthError) return M.handleError(e); M.toast(e.message, 'err'); return; }
  if(chatId){ r.items = (r.items || []).filter(x=>x.chat_id === chatId); r.fixes = []; }
  if(!r.items.length && !r.fixes.length){ M.toast(tt('没有待审批的 AI 申请', 'Nothing is waiting for approval')); if(after) after(); return; }
  const row = (key, val, on, dis, head, body, risk)=>`<label class="ai-bulk-row${dis ? ' dis' : ''}"><input type="checkbox" data-${key}="${esc(val)}" ${on ? 'checked' : ''} ${dis ? 'disabled' : ''}>
      <span><b>${esc(head)}</b>${body ? `<span class="mono dim" data-i18n-skip> ${esc(body)}</span>` : ''}${risk ? `<span class="aid-risk"> ⚠ ${esc(risk)}</span>` : ''}</span></label>`;
  const items = r.items.map(it=>{
    const a = it.args || {}, body = it.kind === 'cmd' ? (it.server_name || it.server_id) + ' $ ' + (a.command || '') : [a.name, a.host, it.server_name || it.server_id].filter(Boolean).join(' · ');
    return row('id', it.id, !it.needs_input, it.needs_input, it.label, (body + (it.reason ? ' — ' + it.reason : '')).slice(0, 220),
               it.needs_input ? tt('需要输入密码 / 团体字，请在对话中单独确认', 'needs a password / community; approve it on its own') : it.risk);
  }).join('');
  const fixes = r.fixes.map(f=>row('fix', f.id, true, false, (f.kind === 'ops' ? tt('外部 AI 运维申请 ', 'Agent ops request ') : tt('外部 AI 修复申请 ', 'Agent fix request ')) + f.id,
      [f.title || f.summary, f.created_by, f.servers ? f.servers + tt(' 台服务器', ' server(s)') : ''].filter(Boolean).join(' · ').slice(0, 220), '')).join('');
  const need = !r.stepup_ok || r.items.some(x=>x.fresh_verify && !x.needs_input);
  const html = `<p>${esc(tt('勾选的申请会一次确认并依次执行，与逐条确认的效果相同，全部记入操作日志。', 'The selected requests are approved together and run one by one, the same as approving each; all are written to the audit log.'))}</p>
    <div class="ai-bulk-tools"><label><input type="checkbox" id="ai_bulk_all" checked> ${esc(tt('全选', 'Select all'))}</label></div>
    ${items ? `<h4>${esc(tt('AI 助手（' + r.items.length + '）', 'AI assistant (' + r.items.length + ')'))}</h4><div class="ai-bulk">${items}</div>` : ''}
    ${fixes ? `<h4>${esc(tt('外部 AI 智能体（' + r.fixes.length + '）', 'External AI agents (' + r.fixes.length + ')'))}</h4><div class="ai-bulk">${fixes}</div>` : ''}
    ${need ? (M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="ai_pw">${esc(tt('请再次输入你的控制台登录密码', 'Enter your console password again'))}</label>
      <input class="input" id="ai_pw" type="password" autocomplete="current-password"></div>`) : ''}
    <div class="form-err" id="ai_err"></div>`;
  const d = M.dialog({title: tt('一键审批 AI 申请', 'Approve AI requests'), wide: true, html, ai: false,
    buttons: [{label: tt('取消', 'Cancel')}, {label: tt('确认所选', 'Approve selected'), cls: 'danger', onClick: (dd, b)=>go(dd, b)}]});
  const all = d.body.querySelector('#ai_bulk_all');
  all.addEventListener('change', ()=>d.body.querySelectorAll('.ai-bulk input:not(:disabled)').forEach(x=>{ x.checked = all.checked; }));
  if(need && M.ME.mfa) M.wireStepUp(d.body, ()=>go(d, null));
  async function go(dd, b){
    const err = dd.body.querySelector('#ai_err'), pw = dd.body.querySelector('#ai_pw'), code = dd.body.querySelector('#su_code');
    const body = {lang: L(), chat_id: chatId || '', ids: [...dd.body.querySelectorAll('[data-id]:checked')].map(x=>+x.dataset.id),
                  fix_ids: [...dd.body.querySelectorAll('[data-fix]:checked')].map(x=>x.dataset.fix)};
    if(!body.ids.length && !body.fix_ids.length){ err.textContent = tt('请至少勾选一项', 'Select at least one'); return; }
    if(need){
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; }
      else{ if(code && !code.value.trim() && !dd.body.__assertion){ code.focus(); return; } M.stepUpBody(dd.body, body); }
    }
    if(b) b.disabled = true; err.textContent = tt('正在执行…', 'Running…');
    try{
      const x = await M.api('/api/ai/approve-all', body);
      dd.close(true);
      const ok = x.approved.length + x.fixes.length;
      M.toast(tt('已确认 ' + ok + ' 项', ok + ' approved') + (x.failed.length ? tt('，失败 ' + x.failed.length + ' 项：', ', ' + x.failed.length + ' failed: ') + x.failed.map(f=>f.id + ' ' + f.why).join('；').slice(0, 300) : '')
        + (x.skipped.length ? tt('，跳过 ' + x.skipped.length + ' 项（需单独确认）', ', ' + x.skipped.length + ' skipped (approve on their own)') : ''), x.failed.length ? 'err' : '');
    }catch(e){
      if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; }
      err.textContent = e.message; if(pw) pw.select(); else if(code){ code.value = ''; code.focus(); }
      return;
    }finally{ if(b) b.disabled = false; }
    if(after) await after();
    else{ await loadList(); if(A.cur && A.mode === 'chat') await refreshChat(true); }
  }
}
M.aiApproveAll = approveAll;

function newChat(){
  stopPoll(); A.mode = 'chat'; A.cur = null; A.data = null;
  renderMain(); renderList();
}
async function openChat(id){
  stopPoll(); A.mode = 'chat'; A.cur = id;
  history.replaceState(null, '', '#/ai?c=' + id);
  await refreshChat(true);
  renderList();
}
async function refreshChat(scroll){
  if(!A.cur) return;
  try{
    A.data = await M.api('/api/ai/chats/' + A.cur);
    A.fails = 0;
  }catch(e){
    if(e instanceof M.AuthError){ M.handleError(e); return; }
    if(e.status === 404){ A.cur = null; A.data = null; renderMain(); return; }
    /* 1.6.8: a failed poll (network blip, proxy timeout, restart) used to stop polling for good - the answer then never
       appeared. Keep trying with a growing pause while the chat is still busy. */
    A.fails = (A.fails || 0) + 1;
    if(A.data && (A.data.status === 'running' || A.data.status === 'waiting')){ if(A.fails === 3) M.toast(e.message, 'err'); schedule(Math.min(15000, 1200 * A.fails)); }
    else M.toast(e.message, 'err');
    return;
  }
  renderMain(scroll);
  markSpeakUI();
  if(A.data.status === 'running') schedule((A.data.items || []).some(x=>x.partial) ? 500 : 1200);   // 2.50: answer being written
  else if(A.data.status === 'waiting') schedule(4000);     // 1.6.8: approved elsewhere (pending list, another approver)
  { const c = A.chats.find(x=>x.id === A.cur); if(c && c.status !== A.data.status){ c.status = A.data.status; renderList(); } }
}
function schedule(ms){ stopPoll(); A.timer = setTimeout(()=>{ if(!A.el || A.el.hidden || A.mode !== 'chat') return; refreshChat('poll'); }, ms || 1200); }
function stopPoll(){ if(A.timer){ clearTimeout(A.timer); A.timer = null; } }

/* v2.16.7 布局：顶部标题栏 + 消息区 + 固定输入框。输入框只建一次，轮询刷新只更新消息区，正在输入的文字不会被冲掉。
   手机上对话列表收进左侧抽屉（标题栏左边的按钮打开），输入框自动增高，键盘弹出时页面跟着可见区域缩放。 */
const SEND_SVG = '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 16V4M4.5 9.5L10 4l5.5 5.5"/></svg>';
const STOP_SVG = '<svg viewBox="0 0 20 20" width="16" height="16"><rect x="5" y="5" width="10" height="10" rx="2" fill="currentColor"/></svg>';
const LIST_SVG = '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M3.5 5.5h13M3.5 10h13M3.5 14.5h8"/></svg>';
const EXPORT_SVG = '<svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3.5v9M6.5 9l3.5 3.5L13.5 9M4 15.5h12"/></svg>';
const NEW_SVG = '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><path d="M10 4.5v11M4.5 10h11"/></svg>';
/* ---------------- 语音：语音输入 + 朗读（Web Speech API，零依赖，不采集不上传音频） ---------------- */
const MIC_SVG = '<svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="2.5" width="6" height="11" rx="3"/><path d="M4.5 9.2a5.5 5.5 0 0 0 11 0M10 14.7V18m-3 0h6"/></svg>';
const SPK_SVG = '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8v4h3l4 3V5L7 8H4z"/><path d="M14 7.5a3.6 3.6 0 0 1 0 5"/></svg>';
const SPK_OFF_SVG = '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8v4h3l4 3V5L7 8H4z"/><path d="M14 8l4 4m0-4l-4 4"/></svg>';
const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
const V = {rec:null, recording:false, stt:!!SR,
  tts:'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window,
  auto:(function(){ try{ return localStorage.getItem('mon_ai_autospeak') === '1'; }catch(e){ return false; } })(),
  speaking:false, speakKey:'', lastAuto:''};
function voiceLang(){ return L() === 'en' ? 'en-AU' : 'zh-CN'; }
function plainText(t){
  return String(t || '').replace(/```[\s\S]*?```/g, ' ').replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1').replace(/^\s*#{1,6}\s+/gm, '').replace(/^\s*[*-+•]\s+/gm, '')
    .replace(/\|/g, ' ').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\s+/g, ' ').trim();
}
function clearSpeakUI(){
  V.speaking = false; V.speakKey = '';
  document.querySelectorAll('.ai-speak.on').forEach(b=>{ b.classList.remove('on');
    b.setAttribute('aria-label', tt('朗读', 'Read aloud')); b.title = tt('朗读', 'Read aloud'); });
}
function stopSpeak(){ V.speakGen = (V.speakGen || 0) + 1; if(V.tts) try{ window.speechSynthesis.cancel(); }catch(e){} clearSpeakUI(); }
function markSpeakUI(){
  if(!V.speaking) return;
  document.querySelectorAll('.ai-speak').forEach(b=>{
    const node = b.closest('.ai-msg'), t = node && (node.querySelector('.ai-long-full') || node.querySelector('.ai-md'));
    if(t && plainText(t.textContent).slice(0,120) === V.speakKey){ b.classList.add('on');
      b.setAttribute('aria-label', tt('停止朗读', 'Stop reading')); b.title = tt('停止朗读', 'Stop reading'); }
  });
}
function pickVoice(lang){
  try{
    const vs = window.speechSynthesis.getVoices() || [], pre = String(lang || '').slice(0, 2).toLowerCase();
    return vs.find(v=>v.lang === lang) || vs.find(v=>String(v.lang || '').toLowerCase().slice(0, 2) === pre) || null;
  }catch(e){ return null; }
}
function speechChunks(text){
  const s = String(text || '').replace(/\s+/g, ' ').trim(); if(!s) return [];
  const out = []; let buf = '';
  for(const ch of s){
    buf += ch;
    if(buf.length >= 220 || /[。！？；.!?;]/.test(ch)){ if(buf.trim()) out.push(buf.trim()); buf = ''; }
  }
  if(buf.trim()) out.push(buf.trim());
  return out;
}
function lastAnswer(){
  const items = (A.data && A.data.items) || [];
  for(let i = items.length - 1; i >= 0; i--) if(items[i].t === 'ai' && items[i].text) return items[i].text;
  return '';
}
function speakText(text){
  if(!V.tts){ M.toast(tt('当前浏览器不支持语音朗读', 'Speech playback is not supported in this browser'), 'err'); return; }
  const txt = plainText(text).slice(0, 12000); if(!txt) return;
  const parts = speechChunks(txt); if(!parts.length) return;
  stopSpeak();
  const gen = V.speakGen = (V.speakGen || 0) + 1;
  V.speaking = true; V.speakKey = txt.slice(0, 120);
  let i = 0, started = false;
  const next = ()=>{
    if(!V.speaking || gen !== V.speakGen) return;
    if(i >= parts.length){ clearSpeakUI(); return; }
    try{
      const u = new SpeechSynthesisUtterance(parts[i++]);
      u.lang = voiceLang(); u.rate = 1; u.pitch = 1;
      const v = pickVoice(u.lang); if(v) u.voice = v;
      u.onstart = ()=>{ if(gen === V.speakGen) started = true; };
      u.onend = ()=>{ if(gen === V.speakGen) next(); };
      u.onerror = ev=>{ if(gen !== V.speakGen || (ev && (ev.error === 'canceled' || ev.error === 'interrupted'))) return; clearSpeakUI(); };
      window.speechSynthesis.speak(u);
    }catch(e){ clearSpeakUI(); M.toast(e.message, 'err'); }
  };
  const start = ()=>{
    try{ window.speechSynthesis.resume(); }catch(e){}
    next(); markSpeakUI();
    setTimeout(()=>{ if(V.speaking && !started && !window.speechSynthesis.speaking && !window.speechSynthesis.pending){
      clearSpeakUI(); M.toast(tt('浏览器没有开始朗读，请检查系统语音和静音设置', 'The browser did not start reading; check the system voice and silent mode'), 'err');
    } }, 1500);
  };
  if(!(window.speechSynthesis.getVoices() || []).length && 'onvoiceschanged' in window.speechSynthesis){
    let fired = false;
    const h = ()=>{ if(fired) return; fired = true; try{ window.speechSynthesis.onvoiceschanged = null; }catch(e){} start(); };
    try{ window.speechSynthesis.onvoiceschanged = h; }catch(e){}
    setTimeout(h, 600);
  }else start();
}
function speakButtonClick(btn){
  if(V.speaking && btn.classList.contains('on')){ stopSpeak(); return; }
  const node = btn.closest('.ai-msg'), t = node && (node.querySelector('.ai-long-full') || node.querySelector('.ai-md'));
  speakText(t ? t.textContent : '');
}
function autoSpeakIfNew(){
  if(!V.auto || !V.tts || !A.data || A.data.status !== 'idle') return;
  const items = A.data.items || []; let last = '';
  for(const it of items) if(it.t === 'ai' && it.text) last = it.text;
  if(!last) return;
  const key = plainText(last).slice(0, 120);
  if(V.lastAuto === key) return;
  V.lastAuto = key; speakText(last);
}
function toggleAuto(){
  V.auto = !V.auto;
  try{ localStorage.setItem('mon_ai_autospeak', V.auto ? '1' : '0'); }catch(e){}
  updateVoiceButtons();
  if(V.auto){
    const last = lastAnswer();
    if(last){ V.lastAuto = plainText(last).slice(0, 120); speakText(last); }
    else M.toast(tt('已开启：新回复自动朗读', 'On: new replies are read aloud'));
  }else{
    stopSpeak();
    M.toast(tt('已关闭自动朗读', 'Auto-read off'));
  }
}
function stopRecording(){
  if(V.rec){ try{ V.rec.stop(); }catch(e){} }
  V.recording = false; updateVoiceButtons();
}
function toggleRecording(){
  if(!V.stt){ M.toast(tt('当前浏览器不支持语音输入，请用 Chrome / Edge 并通过 HTTPS 打开', 'Speech input needs Chrome / Edge over HTTPS'), 'err'); return; }
  if(V.recording){ stopRecording(); return; }
  const ta = $('aiText'); if(!ta || ta.disabled) return;
  try{
    const r = new SR(); V.rec = r;
    r.lang = voiceLang(); r.continuous = false; r.interimResults = true; r.maxAlternatives = 1;
    let final = '', interim = '';
    r.onstart = ()=>{ V.recording = true; updateVoiceButtons(); };
    r.onresult = ev=>{
      final = ''; interim = '';
      for(let i = 0; i < ev.results.length; i++){ const x = ev.results[i]; if(x.isFinal) final += x[0].transcript; else interim += x[0].transcript; }
      ta.value = (final + interim).trim();
      if(typeof autoGrow === 'function') autoGrow(ta);
      ta.dispatchEvent(new Event('input', {bubbles:true}));
    };
    r.onerror = ev=>{
      if(ev.error === 'not-allowed' || ev.error === 'service-not-allowed') M.toast(tt('麦克风权限被拒绝，请在浏览器地址栏允许麦克风', 'Microphone permission denied; allow it in the address bar'), 'err');
      else if(ev.error !== 'aborted') M.toast(tt('语音识别失败：', 'Speech recognition failed: ') + ev.error, 'err');
    };
    r.onend = ()=>{ V.recording = false; V.rec = null; updateVoiceButtons(); };
    r.start();
  }catch(e){ V.recording = false; V.rec = null; M.toast(e.message, 'err'); }
}
function updateVoiceButtons(){
  const mic = $('aiMic'); if(mic){ mic.classList.toggle('rec', V.recording);
    mic.setAttribute('aria-label', V.recording ? tt('停止录音', 'Stop listening') : tt('语音输入', 'Voice input')); mic.title = mic.getAttribute('aria-label'); }
  const tg = $('aiAutoToggle'); if(tg){ tg.classList.toggle('on', V.auto); tg.innerHTML = V.auto ? SPK_SVG : SPK_OFF_SVG;
    tg.setAttribute('aria-label', V.auto ? tt('自动朗读：开', 'Auto-read on') : tt('自动朗读：关', 'Auto-read off')); tg.title = tg.getAttribute('aria-label'); }
  if(A.el){ A.el.classList.toggle('voice-stt', V.stt); A.el.classList.toggle('voice-tts', V.tts); }
}
const TOUCH = window.matchMedia && matchMedia('(hover: none) and (pointer: coarse)').matches;
function autoGrow(ta){ ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight, 200) + 'px'; }
function syncPh(){ const ta = $('aiText'), ph = $('aiPh'); if(ta && ph) ph.hidden = !!ta.value.trim(); }
function setListOpen(on){ const w = A.el && A.el.querySelector('.ai-wrap'); if(w) w.classList.toggle('list-open', !!on); document.body.classList.toggle('ai-list-open', !!on); }
function chatShell(){
  const main = $('aiMain');
  if(main.dataset.shell === 'chat') return main;
  main.dataset.shell = 'chat';
  main.innerHTML = `<div class="ai-head">
      <button type="button" class="ai-hbtn ai-list-btn" data-list aria-label="对话列表" title="对话列表">${LIST_SVG}</button>
      <b class="ai-title" id="aiTitle"></b>
      <span class="ai-model" id="aiModelChip"></span>
      <button type="button" class="ai-hbtn ai-voice-toggle" id="aiAutoToggle" aria-label="自动朗读" title="自动朗读">${SPK_OFF_SVG}</button>
      <button type="button" class="ai-hbtn" data-export aria-label="导出对话" title="导出对话（Markdown）">${EXPORT_SVG}</button>
      <button type="button" class="ai-hbtn" data-new aria-label="新对话" title="新对话">${NEW_SVG}</button></div>
    <div class="ai-status" id="aiStatus" hidden></div>
    <div class="ai-maint" id="aiMaint" hidden></div>
    <div class="ai-msgs" id="aiMsgs"></div>
    <form class="ai-composer" id="aiForm" autocomplete="off">
      <div class="ai-files" id="aiFiles" hidden></div>
      <div class="ai-box">
        <button type="button" class="ai-attach" id="aiAttach" aria-label="添加附件" title="添加附件（图片、PDF、Word、Excel、日志等；也可以粘贴或拖进来）">${CLIP_SVG}</button>
        <input type="file" id="aiFileInput" multiple hidden>
        <textarea id="aiText" rows="1" maxlength="4000" enterkeyhint="${TOUCH ? 'enter' : 'send'}"
          autocapitalize="off" autocorrect="off" spellcheck="false"
          aria-label="${esc(tt('输入问题', 'Ask a question'))}"></textarea>
        <span class="ai-ph" id="aiPh" aria-hidden="true">${esc(TOUCH ? tt('输入问题…', 'Ask a question…')
          : tt('输入问题，Enter 发送，Shift+Enter 换行', 'Ask a question — Enter to send, Shift+Enter for a new line'))}</span>
        <button type="button" class="ai-attach ai-mic" id="aiMic" aria-label="语音输入" title="语音输入">${MIC_SVG}</button>
        <button type="submit" class="ai-send" id="aiSend" aria-label="发送" title="发送">${SEND_SVG}</button>
      </div>
      <div class="ai-foot"><div class="ai-note" id="aiNote"></div></div>
    </form>`;
  const ta = $('aiText');
  $('aiForm').addEventListener('submit', e=>{ e.preventDefault();
    if($('aiSend').dataset.stop){ stopChat(); return; } send(); });
  ta.addEventListener('keydown', e=>{
    if(e.key === 'Enter' && !e.shiftKey && !e.isComposing && !TOUCH){ e.preventDefault(); if(!$('aiSend').dataset.stop) send(); } });
  ta.addEventListener('input', ()=>{ autoGrow(ta); syncPh(); $('aiSend').classList.toggle('ready', !!ta.value.trim() || A.files.some(f=>f.id)); });
  ta.addEventListener('focus', ()=>{ document.body.classList.add('ai-typing'); setTimeout(()=>{ const b = $('aiMsgs'); if(b && nearBottom(b, 200)) b.scrollTop = b.scrollHeight; }, 250); });
  // 键盘收起稍后再恢复底部导航，避免点击发送按钮时布局跳动导致点不中
  ta.addEventListener('blur', ()=>setTimeout(()=>{ if(document.activeElement !== ta) document.body.classList.remove('ai-typing'); }, 200));
  $('aiSend').addEventListener('mousedown', e=>e.preventDefault());   // 点发送时不让输入框失去焦点
  $('aiMic').addEventListener('click', toggleRecording);
  $('aiAutoToggle').addEventListener('click', toggleAuto);
  updateVoiceButtons();
  // v2.17.2 附件：按钮选择、粘贴图片、拖进对话区
  $('aiAttach').addEventListener('click', ()=>{ const inp = $('aiFileInput'); inp.accept = A.accept || ''; inp.click(); });
  $('aiFileInput').addEventListener('change', e=>{ addFiles([...e.target.files]); e.target.value = ''; });
  ta.addEventListener('paste', e=>{
    const fs = [...(e.clipboardData && e.clipboardData.files || [])];
    if(fs.length){ e.preventDefault(); addFiles(fs.map((f, i)=>f.name && f.name !== 'image.png' ? f : new File([f], `截图-${Date.now()}${i ? '-' + i : ''}.png`, {type: f.type}))); }
  });
  main.addEventListener('dragover', e=>{ if(e.dataTransfer && [...e.dataTransfer.types].includes('Files')){ e.preventDefault(); main.classList.add('ai-drop'); } });
  main.addEventListener('dragleave', e=>{ if(e.target === main || !main.contains(e.relatedTarget)) main.classList.remove('ai-drop'); });
  main.addEventListener('drop', e=>{ if(!e.dataTransfer || !e.dataTransfer.files.length) return; e.preventDefault(); main.classList.remove('ai-drop'); addFiles([...e.dataTransfer.files]); });
  $('aiFiles').addEventListener('click', e=>{
    const x = e.target.closest('[data-rmfile]'); if(!x) return;
    A.files = A.files.filter(f=>f.key !== x.dataset.rmfile); renderFiles();
  });
  renderFiles();
  return main;
}
/* 手机键盘弹出时，用可见区域高度排版，输入框始终在键盘上方 */
if(window.visualViewport){
  const fit = ()=>{ document.documentElement.style.setProperty('--ai-vh', Math.round(visualViewport.height) + 'px');
    if(document.body.dataset.page === 'ai' && document.body.classList.contains('ai-typing')) window.scrollTo(0, 0); };
  visualViewport.addEventListener('resize', fit); fit();
}
function nearBottom(box, px){ return box.scrollHeight - box.scrollTop - box.clientHeight < (px || 80); }
async function stopChat(){
  try{ await M.api(`/api/ai/chats/${A.cur}/stop`, {}); }catch(err){ M.toast(err.message, 'err'); }
  setTimeout(()=>refreshChat(true), 400);
}
function renderMain(scroll){
  const main = $('aiMain'); if(!main) return;
  if(!A.enabled){
    main.dataset.shell = '';
    main.innerHTML = `<div class="ai-off"><h3>AI 助手未开启</h3>
      <p class="muted">${M.isAdmin() ? '在“模型设置”中添加模型（DeepSeek、小米 MiMo、智谱 GLM、OpenAI 或本地部署的模型），测试连接后开启。'
        : '请联系管理员开启 AI 助手。'}</p>
      ${M.isAdmin() ? '<button type="button" class="btn primary" data-settings>⚙ 模型设置</button>' : ''}</div>`;
    return;
  }
  chatShell();
  const d = A.data, busy = d && (d.status === 'running' || d.status === 'waiting');
  const box = $('aiMsgs'), stick = scroll === true || nearBottom(box);
  const items = d ? d.items.map(itemHtml).join('') : `<div class="ai-hello"><div class="ai-orb" aria-hidden="true"></div>${M.ME.ai_name ? `<h3>你好，我是<span data-i18n-skip>${esc(M.ME.ai_name)}</span></h3>` : '<h3>有什么可以帮你？</h3>'}
      <p class="muted">我可以查看监控数据、在服务器上执行只读命令排查问题，并给出结论和建议。修改服务器的命令会先请${M.isAdmin() ? '你' : '管理员'}确认。</p>
      <div class="ai-quick">${QUICK.map((q,i)=>`<button type="button" class="ai-chip" data-quick="${i}">${esc(tt(q.zh, q.en))}</button>`).join('')}</div>
      <button type="button" class="link-btn ai-rename" data-rename>${M.ME.ai_name_own ? '改个昵称' : '给助手起个昵称'}</button></div>`;
  const plan = d && (d.plan || []).length ? `<details class="ai-plan"${d.plan.some(p=>p.status !== 'done' && p.status !== 'skipped') ? ' open' : ''}><summary>${esc(tt('执行计划', 'Plan'))} · ${d.plan.filter(p=>p.status === 'done').length}/${d.plan.length}</summary><ol>${d.plan.map(p=>`<li class="${esc(p.status)}" data-i18n-skip>${esc(p.text)}</li>`).join('')}</ol></details>` : '';
  box.innerHTML = plan + items +
    (d && d.status === 'running' ? '<div class="ai-thinking"><span class="ai-dots"><i></i><i></i><i></i></span>思考中…</div>' : '') +
    (d && d.status === 'error' ? `<div class="callout danger">出错了：${esc(d.error)}${d.can_retry ? ' <button type="button" class="btn sm" data-retry>重试</button>' : ''}</div>` : '') +
    (d && d.status === 'idle' && d.can_retry && d.items.length && d.items[d.items.length - 1].t === 'ai' ? '<div class="ai-retry"><button type="button" class="link-btn" data-retry>重新回答</button></div>' : '') +
    (d && d.status === 'waiting' ? `<div class="callout warn">等待确认上面的操作${d.approvers ? '（确认人：<span data-i18n-skip>' + esc(d.approvers) + '</span>）' : M.isAdmin() ? '' : '（需要管理员）'}。</div>` : '');
  const cur = A.chats.find(c=>c.id === A.cur);
  $('aiTitle').textContent = cur ? cur.title || '…' : tt('新对话', 'New chat');
  $('aiModelChip').textContent = A.model || '';
  renderStatus(d);
  renderMaint(d);
  const send = $('aiSend'), ta = $('aiText');
  if(d && d.status === 'running'){ send.dataset.stop = '1'; send.innerHTML = STOP_SVG; send.title = '停止'; send.setAttribute('aria-label', '停止'); send.classList.add('stop'); }
  else { delete send.dataset.stop; send.innerHTML = SEND_SVG; send.title = '发送'; send.setAttribute('aria-label', '发送'); send.classList.remove('stop'); }
  ta.disabled = false;
  syncPh();
  $('aiNote').textContent = '只读命令自动执行；修改类操作按管理员设置的确认策略处理；所有命令写入操作日志。对话内容（含服务器数据和附件）会发送给所选模型服务商。' +
    (d && d.usage && d.usage.total_tokens ? ` · 本对话用量 ${d.usage.total_tokens} tokens` : '');
  if(scroll !== false && stick) box.scrollTop = box.scrollHeight;
  if(!busy && !TOUCH && document.activeElement !== ta) ta.focus();
}

const TOOL_LABEL = {get_settings:'读取系统设置', fill_form:'填写表单', get_clouds:'读取云资源', discover_device:'探测设备', snmp_walk:'SNMP 遍历', http_fetch:'HTTP 读取', modbus_read:'Modbus 读取', get_config:'读取平台配置', list_servers:'读取服务器列表', server_status:'读取服务器详情', alert_history:'读取告警历史', list_sites:'读取网站与证书',
                    security_baseline:'读取安全检查结果', get_auth_config:'读取登录方式配置', test_auth:'测试登录方式', list_tickets:'查看工单列表', security_detail:'查看安全详情', security_rescan:'重新安全扫描'};
const STATE = {
  auto:['ok','只读 · 已执行'], done:['ok','已执行'], pending:['warn','待确认'], running:['info','执行中…'], rejected:['muted','已拒绝'],
  denied:['err','不允许'], failed:['err','执行失败'], error:['err','出错'],
};
const CONFIG_TOOLS = {save_screen:'保存大屏布局', create_ticket:'新建工单', update_ticket:'修改工单', save_twin:'保存数字孪生站点', generate_twins:'按分组生成数字孪生', save_cloud_template:'保存云管理模板', configure_cloud_account:'配置云账号', cloud_action:'云服务器操作', add_server:'添加监控对象', update_server:'修改监控对象', delete_server:'删除监控对象', set_watch:'设置监控项',
  add_maintenance:'安排维护窗口', end_maintenance:'结束维护窗口', add_site:'添加网站检查', delete_site:'删除网站检查', set_thresholds:'修改告警阈值',
  save_template:'保存监控模板', delete_template:'删除监控模板', configure_login_provider:'配置第三方 / SAML 登录',
  configure_ldap:'配置 AD / LDAP 登录', configure_radius:'配置 RADIUS 登录', set_login_policy:'修改登录规则', set_user_login:'修改账号登录方式',
  configure_notifications:'配置告警通知', set_weekly_report:'设置周报', set_retention:'修改数据保留', configure_ticket_integration:'配置工单与对接',
  manage_group:'调整分组', manage_user:'管理账号', manage_oncall:'调整值班', set_branding:'修改品牌外观', set_security_policy:'修改二次验证策略',
  set_terminal:'修改网页终端设置'};
M.aiDecide = (id, approve, btn, remember, ctx)=>decide(id, approve, btn, remember, ctx);   // 1.6.7: approve inside the AI drawer
M.aiMd = (x)=>md(x); M.aiLabel = (n)=>TOOL_LABEL[n] || CONFIG_TOOLS[n] || n;   // 1.6.3: AI drawer (aiassist.js)
/* v2.17 登录方式配置：密钥只在确认对话框里填写，直接发到监控服务器，不经过 AI */
function authSecretFields(it){
  const a = it.args || {};
  if(it.name === 'configure_login_provider') return ({
    google:[['client_secret','客户端密钥（Client Secret）']], microsoft:[['client_secret','客户端密钥（Client Secret）']],
    m365:[['client_secret','客户端密钥（Client Secret）']], apple:[['private_key','Apple 私钥（.p8 文件的全部内容）',1]],
    wechat:[['app_secret','微信 AppSecret']], alipay:[['private_key','支付宝应用私钥（RSA2）',1], ['alipay_public_key','支付宝公钥（可选，用于校验应答签名）',1]]})[a.provider] || [];
  if(it.name === 'configure_ldap') return [['bind_password','服务账号密码']];
  if(it.name === 'configure_radius') return [['radius_secret','RADIUS 共享密钥']];
  /* 1.6.3 大管家：其余设置页的密钥同样只在确认对话框里填写 */
  if(it.name === 'configure_notifications') return [].concat(a.email ? [['smtp_password','SMTP 密码']] : [],
    a.webhook ? [['webhook_url','Webhook 地址（含机器人令牌）']] : []);
  if(it.name === 'configure_ticket_integration' && a.outbound) return [['outbound_secret','推送签名密钥（16–200 个字符）']];
  if((it.name === 'add_server' || it.name === 'update_server') && a.db_engine) return [['db_password', '数据库 ' + a.db_engine + ' 的密码 / API 令牌（引擎无需密码时留空）']];
  if(it.name === 'manage_user' && (a.action === 'reset_password' || (a.action === 'create' && (a.auth_source || 'local') === 'local')))
    return [['user_password', a.action === 'create' ? '初始密码' : '新密码']];
  return [];
}
const ARG_LABEL = {id:'ID', name:'名称', conn_type:'类型', host:'地址', port:'端口号', user:'账号', jump:'跳板机', probe:'探针', vendor:'厂商',
  note:'备注', server_id:'对象', enabled:'启用', notify:'通知', kind:'类别', on:'监控', target:'对象', minutes:'时长（分钟）', url:'网址',
  keyword:'页面关键字', cert_warn:'证书警告天数', cert_crit:'证书严重天数', site_id:'网站 ID', cpu:'CPU', mem:'内存', disk:'磁盘', load:'负载倍数',
  swap:'Swap', purge_history:'清除历史数据', clear:'清除单独阈值', no:'工单号', category:'工单类别', description:'描述', w:'宽度（格）', h:'高度（格）', group:'分组', title:'标题', subtitle:'副标题', theme:'配色', accent:'强调色', refresh:'刷新（秒）', ticker:'滚动条', rows:'行数', priority:'优先级', status:'状态', assignee:'负责人', comment:'备注', resolution:'处理结论', body:'内容',
  snmp_on:'SNMP', template:'监控模板', ping:'Ping', tcp_ports:'TCP 端口', http_url:'HTTP 检查', http_status:'期望状态码', http_keyword:'页面关键字',
  http_verify:'校验证书', http_base:'HTTP 接口地址', dns_name:'DNS 查询域名', ntp:'NTP', modbus_port:'Modbus 端口', modbus_unit:'Modbus 从站',
  auth_user:'设备账号', db_engine:'数据库类型', db_port:'数据库端口', db_user:'数据库账号', db_database:'数据库名', db_tls:'TLS', items_on:'采集指标', thresholds:'阈值', descr:'说明', replace:'覆盖同名模板',
  provider:'登录方式', client_id:'Client ID', tenant:'租户', team_id:'Team ID', key_id:'Key ID', app_id:'App ID', label:'按钮文字',
  idp_entity_id:'IdP 标识', idp_sso_url:'IdP 登录地址', idp_cert:'IdP 证书', idp_metadata:'IdP 元数据', sp_entity_id:'SP 标识', email_attr:'邮箱属性',
  servers:'服务器', security:'连接方式', verify_tls:'校验证书', ca_cert:'CA 证书', base_dn:'搜索起点', bind_dn:'服务账号', login_attr:'登录名属性',
  upn_suffix:'UPN 后缀', auto_create:'自动开通账号', admin_group:'管理员组', viewer_group:'只读组', sync_role:'按组同步角色', mfa:'平台二次验证',
  timeout:'超时（秒）', nas_id:'NAS 标识', require_ma:'要求应答签名', sso_mfa:'第三方登录后二次验证', auto_link:'按邮箱自动绑定',
  base_url:'站点地址', proxy:'出站代理', username:'账号', auth_source:'登录方式', ext_name:'目录登录名', email:'邮箱',
  cred_ref:'凭据引用', regions:'地域', template_id:'模板', interval:'采集间隔（秒）', budget:'每月预算', cpu_warn:'CPU 告警阈值', endpoint:'接口地址',
  account_id:'云账号', res_id:'资源 ID', action:'操作',
  levels:'通知级别', repeat_minutes:'重复提醒（分钟）', recovery:'恢复通知', site_url:'控制台地址', send_test:'保存后发送测试',
  weekday:'星期', hour:'时', snapshot_days:'监控数据保留（天）', detail_days:'完整明细保留（天）', hourly_days:'小时汇总保留（天）',
  daily_years:'日汇总保留（年）', alert_days:'告警历史保留（天）', audit_days:'操作日志保留（天）', ai_days:'AI 对话保留（天）',
  term_days:'终端录像保留（天）', term_mb:'终端录像上限（MB）', min_free_pct:'磁盘剩余下限（%）', fy_start:'财年起始月', view_default:'默认查看范围',
  group_id:'分组', parent_id:'上级分组', level:'权限', remove:'移除', sites:'网站', role:'角色', all_groups:'可见全部分组',
  shift_id:'值班记录', contact:'联系方式', start:'开始', end:'结束', name_en:'名称（英文）', tagline:'副标题', tagline_en:'副标题（英文）',
  login_title:'登录页标题', login_title_en:'登录页标题（英文）', login_sub:'登录页副标题', login_sub_en:'登录页副标题（英文）',
  login_note:'登录页提示', login_note_en:'登录页提示（英文）', notify_tag:'通知前缀', theme_default:'默认风格', login_neutral:'登录页不显示品牌',
  reset:'全部恢复默认', new_device_notify:'新设备登录提醒', hours:'开放时长（小时）', viewer:'只读用户可用', idle_minutes:'空闲超时（分钟）',
  allow_ips:'允许来源 IP', events:'推送事件'};
/* 1.6.3: nested settings (e-mail, webhook, SLA, ticket rules) shown as one line each on the card */
const OBJ_LABEL = {email:['邮件', 'E-mail'], webhook:['Webhook', 'Webhook'], sla:['SLA（响应 / 解决，分钟）', 'SLA (respond / resolve, min)'],
  auto:['告警自动建单', 'Tickets from alerts'], inbound:['外部系统接入', 'Inbound integration'], outbound:['推送到外部系统', 'Push to external system']};
const ACTION_ZH = {create:'新建', update:'修改', delete:'删除', member:'设置成员', add_objects:'移入对象', add:'添加', reset_password:'重置密码',
  reset_mfa:'清除二次验证', revoke_sessions:'结束会话', start:'启动', stop:'停止', reboot:'重启'};
const PROTO_NAME = {snmp:'SNMP', http:'HTTP', modbus:'Modbus', command:'命令'};
function itemSource(i){
  const p = i.proto || 'snmp';
  if(p === 'snmp') return (i.table ? '表格 ' : '') + (i.oid || '');
  if(p === 'http') return (i.path || '') + (i.expr ? ' → ' + i.expr : i.parse ? ' → ' + i.parse : '');
  if(p === 'modbus') return 'FC' + (i.fc || 3) + ' @' + (i.addr ?? '?') + ' ' + (i.dtype || 'u16');
  return (i.cmd || '') + (i.expr ? ' → ' + i.expr : '');
}
function itemRule(i){
  if(i.type === 'status') return i.ok && i.ok.length ? '正常值 ' + [].concat(i.ok).join('/') : '';
  const w = i.warn, c = i.crit, lo = i.cmp === '<';
  return (w != null || c != null) ? (lo ? '低于 ' : '高于 ') + [w, c].filter(x=>x != null).join(' / ') + (i.unit ? ' ' + i.unit : '') : '';
}
function itemsTable(items){
  return `<table class="tbl"><thead><tr><th>监控项</th><th>协议</th><th>取值</th><th>告警</th></tr></thead><tbody>${items.map(i=>`<tr>
    <td>${esc(i.name || '')} <span class="sub mono">${esc(i.key || '')}</span></td><td>${esc(PROTO_NAME[i.proto] || i.proto || 'SNMP')}</td>
    <td class="mono" data-i18n-skip style="word-break:break-all">${esc(itemSource(i))}</td><td>${esc(itemRule(i))}</td></tr>`).join('')}</tbody></table>`;
}
const CT_LABEL = {ssh:'Linux（SSH）', windows:'Windows', snmp:'网络设备（SNMP）'};
function argVal(k, v){
  if(typeof v === 'boolean') return v ? '是' : '否';
  if(Array.isArray(v)) return k === 'tcp_ports' ? v.join(', ') : v.join(' / ') + (k === 'load' ? ' 倍' : ({cpu:1, mem:1, disk:1, swap:1})[k] ? '%' : '');
  if(k === 'conn_type') return CT_LABEL[v] || v;
  if(k === 'target' && v === '*') return '全部服务器和网站';
  if(k === 'action' && ACTION_ZH[v]) return ACTION_ZH[v];
  return String(v);
}
function aiSummary(it, a){
  /* each label is its own text node so the page translator handles it in either language */
  const parts = [], n = it.name, lab = (zh, en, v)=> `<span>${esc(tt(zh, en))}</span>${v === undefined ? '' : ' <span data-i18n-skip>' + esc(v) + '</span>'}`;
  if(n === 'save_twin' || n === 'generate_twins'){
    const rooms = Array.isArray(a.rooms) ? a.rooms : [], racks = Array.isArray(a.racks) ? a.racks : [], items = Array.isArray(a.items) ? a.items : [];
    const us = racks.reduce((x, r)=> x + (parseInt(r && r.h, 10) || 0), 0);
    if(a.w && a.h) parts.push(lab('画布', 'Canvas', a.w + ' × ' + a.h) + ' ' + lab('格', 'cells'));
    if(rooms.length) parts.push(lab('区域', 'Rooms', rooms.length));
    if(racks.length) parts.push(lab('机柜', 'Racks', racks.length));
    if(us) parts.push(lab('U 位', 'Rack units', us));
    if(items.length) parts.push(lab('地面设备', 'Floor devices', items.length));
    if(a.replace) parts.push(lab('覆盖已有布局', 'Replace existing layouts'));
    if(a.layout && a.layout !== 'custom'){
      parts.push(lab('展示布局', 'Display layout', a.layout));
      const sp = a.spec && typeof a.spec === 'object' ? a.spec : null;
      if(sp && Array.isArray(sp.devices)) parts.push(lab('设备', 'Devices', sp.devices.length));
      if(sp && Array.isArray(sp.devices)) { const n = sp.devices.filter(d => d && d.obj).length; if(n) parts.push(lab('关联监控对象', 'Linked objects', n)); }
      if(!sp) parts.push(lab('按模板创建', 'From template'));
    }
  }else if(n === 'save_template'){
    const items = Array.isArray(a.items) ? a.items : [];
    if(items.length) parts.push(lab('监控项', 'Items', items.length));
  }else if(n === 'save_cloud_template'){                       // 1.6.2
    const b = a.body && typeof a.body === 'object' ? a.body : {}, res = Array.isArray(b.resources) ? b.resources : [];
    if(res.length) parts.push(lab('资源类型', 'Resource types', res.map(r => r && r.type).filter(Boolean).join(', ')));
    if(b.billing) parts.push(lab('含账单', 'Billing included'));
    parts.push(lab('标记为 AI 起草，选用后才生效', 'Marked as AI-drafted; used only after an administrator selects it'));
  }else if(n === 'configure_cloud_account'){                 // 1.6.3
    const sk = a.secret && typeof a.secret === 'object' ? Object.keys(a.secret).length : 0;
    if(sk) parts.push(lab('密钥', 'Keys', sk) + ' ' + lab('项（已隐藏，确认后加密保存）', 'item(s), hidden, encrypted when saved'));
  }else if(n === 'cloud_action'){
    parts.push(lab('每次都需要确认，不会被“记住”', 'Always confirmed, never remembered'));
    if(a.action === 'stop' || a.action === 'reboot') parts.push(lab('需要再次输入密码 / 验证码', 'Needs your password / code again'));
  }else if(n === 'configure_notifications' || n === 'configure_ticket_integration'){     // 1.6.3
    const flat = o => Object.entries(o).map(([k, v]) => k + '=' + (Array.isArray(v) ? v.join('/') : v && typeof v === 'object' ? JSON.stringify(v) : v)).join(', ');
    Object.keys(OBJ_LABEL).forEach(k => { if(a[k] && typeof a[k] === 'object' && !Array.isArray(a[k]) && Object.keys(a[k]).length) parts.push(lab(OBJ_LABEL[k][0], OBJ_LABEL[k][1], flat(a[k]))); });
  }else if(n === 'save_screen'){
    const widgets = Array.isArray(a.widgets) ? a.widgets : [];
    if(widgets.length) parts.push(lab('组件', 'Widgets', widgets.length));
    if(a.rows) parts.push(lab('布局行数', 'Layout rows', a.rows));
  }
  return parts.length ? `<div class="why">${parts.join(' · ')}</div>` : '';
}
function configCard(it){
  const a = it.args || {}, st = it.state === 'done' ? ['ok', it.auto ? '已自动执行' : '已应用'] : it.state === 'failed' ? ['err','未成功'] : it.state === 'pending' ? ['warn','待确认']
    : it.state === 'rejected' ? ['muted','已拒绝'] : it.state === 'skipped' ? ['muted','已跳过'] : it.state === 'denied' ? ['err','不允许'] : ['info','处理中…'];
  const rows = Object.keys(a).filter(k=>k !== 'reason' && k !== 'items' && ARG_LABEL[k] && !(a[k] && typeof a[k] === 'object' && !Array.isArray(a[k]))).map(k=>{ const fixed = typeof a[k] === 'boolean' || k === 'conn_type' || k === 'action' || (k === 'target' && a[k] === '*');
      return `<dt>${ARG_LABEL[k]}</dt><dd class="${fixed ? '' : 'mono'}" ${fixed ? '' : 'data-i18n-skip'}>${esc(argVal(k, a[k]))}</dd>`; }).join('');
  const canDecide = it.state === 'pending' && M.isAdmin();
  return `<div class="ai-tool cmd cfg ${it.state === 'pending' ? 'pending' : ''}">
    <div class="head"><span class="badge ${st[0]}">${st[1]}</span><b>平台配置 · ${esc(CONFIG_TOOLS[it.name] || it.name)}</b>${it.policy ? '<span class="policy">按确认策略自动执行</span>' : ''}</div>
    ${rows ? `<dl class="kv">${rows}</dl>` : ''}
    ${aiSummary(it, a)}
    ${(Array.isArray(a.items) && it.name !== 'save_twin' && it.name !== 'generate_twins') ? itemsTable(a.items) : ''}
    ${a.reason || it.reason ? `<div class="why">理由：<span data-i18n-skip>${esc(a.reason || it.reason)}</span></div>` : ''}
    ${it.risk ? `<div class="callout danger">注意：${esc(it.risk)}</div>` : ''}
    ${(it.dropped || []).length ? '<div class="callout warn">AI 试图在参数里传入密码类信息，已丢弃；确认时在对话框中输入。</div>' : ''}
    ${it.output ? `<div class="why">结果：<span data-i18n-skip>${esc(it.output)}</span></div>` : ''}
    ${it.auto ? `<div class="callout info">已按此前授权执行（同类操作，范围：${esc(it.auto.scope || '-')}）。可在 AI 助手设置的“已记住的同类操作”中撤销。</div>` : ''}
    ${it.state === 'skipped' ? '<div class="callout warn">发送新消息时这项还没有确认，已跳过，未执行。</div>' : ''}
    ${canDecide ? `<div class="btn-group"><button type="button" class="btn ${it.risk ? 'danger' : 'primary'}" data-approve="${it.action}">${it.can_remember ? '确认执行（仅本次）' : '确认执行'}</button>
      ${it.can_remember ? `<button type="button" class="btn" data-approve-remember="${it.action}">确认并记住此类…</button>` : ''}
      <button type="button" class="btn" data-reject="${it.action}">拒绝</button></div>` : ''}
  </div>`;
}
const secChips = (h)=> h.replace(/\[\[secret#(\d+)\]\]/g, (m, n)=> `<span class="ai-sec">🔒 ${esc(tt('密钥', 'secret'))} #${n}</span>`);
function fmtDur(sec){
  sec = Math.max(0, Math.round(sec || 0));
  if(L() === 'en') return sec < 60 ? sec + 's' : sec < 3600 ? Math.floor(sec / 60) + 'm ' + (sec % 60) + 's'
    : Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
  if(sec < 60) return sec + ' 秒';
  if(sec < 3600) return Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒';
  return Math.floor(sec / 3600) + ' 小时 ' + Math.floor((sec % 3600) / 60) + ' 分';
}
function renderStatus(d){
  const bar = $('aiStatus'); if(!bar) return;
  if(!d || !d.items || !d.items.length){ bar.hidden = true; bar.innerHTML = ''; return; }
  const s = d.summary || {};
  const st = d.status === 'running' ? ['info', tt('AI 正在处理', 'Working')]
    : d.status === 'waiting' ? ['warn', tt('等待确认', 'Waiting for approval')]
    : d.status === 'error' ? ['err', tt('出错', 'Error')]
    : ['ok', tt('已完成', 'Done')];
  const parts = [];
  if(s.done) parts.push(tt('已完成 ' + s.done + ' 步', s.done + ' done'));
  if(s.running) parts.push(tt('执行中 ' + s.running, s.running + ' running'));
  if(s.pending) parts.push(tt('待确认 ' + s.pending, s.pending + ' pending'));
  if(s.failed) parts.push(tt('失败 ' + s.failed, s.failed + ' failed'));
  let cur = '';
  if(d.status === 'running'){
    const items = d.items || [];
    for(let i = items.length - 1; i >= 0; i--){
      const x = items[i];
      if(x.t === 'tool' && x.state === 'running'){ cur = tt('正在执行：', 'Running: ') + (TOOL_LABEL[x.name] || CONFIG_TOOLS[x.name] || x.name); break; }
      if(x.t === 'ai') break;
    }
  }
  const canDecide = M.isAdmin() && s.pending > 0;
  bar.hidden = false;
  bar.innerHTML = `<span class="badge ${st[0]}">${esc(st[1])}</span>
    <span class="ai-status-txt">${esc(parts.join(' · ') || '')}${cur ? (parts.length ? ' · ' : '') + esc(cur) : ''}</span>
    <span class="ai-status-time">${esc(fmtDur(s.elapsed))}</span>
    ${canDecide ? `<span class="ai-status-act"><button type="button" class="btn sm primary" data-approve-all-chat>${esc(tt('全部确认（' + s.pending + '）', 'Approve all (' + s.pending + ')'))}</button>
      <button type="button" class="btn sm" data-reject-all-chat>${esc(tt('全部拒绝', 'Reject all'))}</button></span>` : ''}`;
}
function renderMaint(d){
  const box = $('aiMaint'); if(!box) return;
  const list = (d && d.maint) || [];
  if(!list.length){ box.hidden = true; box.innerHTML = ''; return; }
  box.hidden = false;
  box.innerHTML = list.map(x=>{
    const name = esc(x.server_name || x.server_id);
    if(x.state === 'suggest'){
      return `<div class="ai-maint-item"><span class="ai-maint-txt">AI 正在维护 <b>${name}</b>，是否将该服务器设为维护状态（维护期间告警只记录、不通知）？</span>
        <span class="ai-maint-act"><button type="button" class="btn sm primary" data-maint-start="${esc(x.server_id)}">设为维护状态</button>
        <button type="button" class="btn sm" data-maint-dismiss="${esc(x.server_id)}">暂不</button></span></div>`;
    }
    const until = x.until ? tt(' · 至 ', ' until ') + esc(M.fmtFull ? M.fmtFull(x.until) : M.fmtDate(x.until)) : '';
    if(x.state === 'end_prompt'){
      return `<div class="ai-maint-item warn"><span class="ai-maint-txt">AI 维护任务已结束，<b>${name}</b> 仍处于维护状态${until}。是否恢复正常状态？</span>
        <span class="ai-maint-act"><button type="button" class="btn sm primary" data-maint-end="${esc(x.server_id)}">恢复正常状态</button></span></div>`;
    }
    if(x.owned){
      return `<div class="ai-maint-item active"><span class="ai-maint-txt"><b>${name}</b> ${esc(tt('维护中（告警只记录、不通知）', 'in maintenance (alerts recorded, not notified)'))}${until}</span>
        <span class="ai-maint-act"><button type="button" class="btn sm" data-maint-end="${esc(x.server_id)}">${esc(tt('结束维护', 'End maintenance'))}</button></span></div>`;
    }
    return `<div class="ai-maint-item"><span class="ai-maint-txt"><b>${name}</b> ${esc(tt('当前处于维护状态', 'is currently in maintenance'))}${until}${x.reason ? ' · ' + esc(x.reason) : ''}</span></div>`;
  }).join('');
}
async function maintAct(serverId, action){
  if(!A.cur) return;
  try{
    await M.api('/api/ai/maintenance', {chat_id: A.cur, server_id: serverId, action});
    M.toast(action === 'start' ? tt('已进入维护状态', 'Maintenance started')
      : action === 'end' ? tt('已恢复正常状态', 'Maintenance ended') : tt('已暂不进入维护状态', 'Dismissed'));
    await refreshChat(true);
  }catch(e){
    if(e instanceof M.AuthError) M.handleError(e); else M.toast(e.message, 'err');
  }
}
async function rejectPendingInChat(){
  const ids = ((A.data && A.data.items) || []).filter(x=>x.state === 'pending' && x.action).map(x=>x.action);
  if(!ids.length) return;
  if(!await M.confirmDlg(tt('拒绝全部待确认操作', 'Reject all pending changes'),
    tt(`将拒绝本对话中 ${ids.length} 项待确认操作，它们不会执行。继续？`,
       `Reject ${ids.length} pending change(s) in this chat? They will not run.`), tt('全部拒绝', 'Reject all'), true)) return;
  for(const id of ids){
    try{ await M.api(`/api/ai/actions/${id}/reject`, {lang: L()}); }
    catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } M.toast(e.message, 'err'); }
  }
  await refreshChat(true); await loadList();
}
function aiMsgHtml(it){
  const txt = String(it.text || '');
  const spk = `<button type="button" class="ai-speak" data-speak title="朗读" aria-label="朗读">${SPK_SVG}</button>`;
  const long = txt.length > 1400 || txt.split('\n').length > 30;
  if(!long) return `<div class="ai-msg bot"><div class="bubble ai-md">${spk}${md(txt)}</div></div>`;
  const lead = txt.split('\n').slice(0, 8).join('\n');
  return `<div class="ai-msg bot"><div class="bubble ai-md ai-long">${spk}
    <div class="ai-long-lead">${md(lead)}</div>
    <details class="ai-more"><summary>${esc(tt('展开完整回复（约 ' + txt.length + ' 字）', 'Show full reply (~' + txt.length + ' chars)'))}</summary>
      <div class="ai-long-full">${md(txt)}</div></details></div></div>`;
}
function itemHtml(it){
  if(it.t === 'tool' && it.name === 'fill_form'){              // 1.6.3: values go into the form on screen (AI drawer)
    const n = Object.keys(it.fill || (it.args || {}).values || {}).length;
    return `<div class="ai-tool ro"><div class="head"><span class="badge ok">${esc(tt('已填写', 'Filled in'))}</span><b>${esc(tt('填写表单', 'Fill in the form'))}</b> <span class="dim">${esc(tt(n + ' 项，在原页面检查后保存', n + ' field(s); check and save on the page'))}</span></div></div>`;
  }
  if(it.t === 'user') return `<div class="ai-msg me"><div class="bubble">${(it.files || []).length ? `<div class="ai-msg-files">${it.files.map(f=>f.kind === 'image'
      ? `<a class="ai-mimg" href="/api/ai/files/${esc(f.id)}/raw" target="_blank" rel="noopener"><img src="/api/ai/files/${esc(f.id)}/raw" alt="${esc(f.name)}" loading="lazy"></a>`
      : `<span class="ai-fchip sm" title="${esc(f.note || '')}"><i class="ai-fic">${esc((f.name.split('.').pop() || 'file').slice(0, 4).toUpperCase())}</i><span class="ai-fname" data-i18n-skip>${esc(f.name)}</span><span class="ai-fmeta">${fmtSize(f.size)}</span></span>`).join('')}</div>` : ''}${secChips(esc(it.text))}</div>${it.redacted ? `<div class="ai-redacted">🔒 ${esc(tt('已自动隐藏 ' + it.redacted + ' 个密钥，AI 看不到明文；配置完成后建议删除这条对话', it.redacted + ' secret(s) hidden automatically; the AI never sees them. Delete this chat when you are done'))}</div>` : ''}</div>`;
  if(it.t === 'ai') return aiMsgHtml(it);
  if(CONFIG_TOOLS[it.name]) return configCard(it);
  if(it.name !== 'run_command'){
    const g = it.args || {}, sid = g.server_id || g.host || '', extra = g.oid || g.path || g.url || (g.fc ? 'FC' + g.fc + ' @' + g.addr : '');
    const bad = it.state === 'error' || it.state === 'denied';
    return `<div class="ai-tool data"><span class="badge ${bad ? 'err' : 'muted'}">${bad ? '未成功' : '数据'}</span> ${esc(TOOL_LABEL[it.name] || it.name)}${sid ? ' · <span class="mono">' + esc(sid) + '</span>' : ''}${extra ? ' <span class="mono muted" data-i18n-skip>' + esc(String(extra).slice(0, 80)) + '</span>' : ''}</div>`;
  }
  const a = it.args || {}, server = (M.latest() || {})[a.server_id];
  const st = STATE[it.mode === 'auto' ? 'auto' : it.state] || STATE.running;
  const out = it.output != null && it.output !== '' ? `<details${it.state === 'pending' ? '' : ''}><summary>输出${it.rc != null ? ' · rc=' + esc(it.rc) : ''}</summary><pre class="ai-out">${esc(it.output)}</pre></details>` : '';
  const canDecide = it.state === 'pending' && M.isAdmin();
  return `<div class="ai-tool cmd ${it.state === 'pending' ? 'pending' : ''}">
    <div class="head"><span class="badge ${st[0]}">${st[1]}</span>
      <span>${esc(server ? server.name : a.server_id || '')}</span><span class="sub mono">${esc(a.server_id || '')}</span>${it.policy ? '<span class="policy">按确认策略自动执行</span>' : ''}</div>
    <pre class="ai-cmd">$ ${esc(a.command || '')}</pre>
    ${a.reason ? `<div class="why">理由：<span data-i18n-skip>${esc(a.reason)}</span></div>` : ''}
    ${it.risk ? `<div class="callout danger">高危命令：${esc(it.risk)}</div>` : ''}
    ${out}
    ${canDecide ? `<div class="btn-group"><button type="button" class="btn ${it.risk ? 'danger' : 'primary'}" data-approve="${it.action}">确认执行</button>
      <button type="button" class="btn" data-reject="${it.action}">拒绝</button></div>` : ''}
  </div>`;
}

/* ---------------- v2.17.2 附件 ---------------- */
const MAX_FILES = 5, MAX_SIZE = 10 * 1024 * 1024, PIECE = 600 * 1024, IMG_MAX = 1600;
const CLIP_SVG = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M13.5 7.5l-5.6 5.6a3.3 3.3 0 01-4.7-4.7l5.9-5.9a2.2 2.2 0 013.1 3.1L6.4 11.4a1.1 1.1 0 01-1.6-1.6l5.3-5.3"/></svg>';
A.files = [];
function fmtSize(n){ return n < 1024 ? n + ' B' : n < 1048576 ? Math.round(n / 1024) + ' KB' : (n / 1048576).toFixed(1) + ' MB'; }
function renderFiles(){
  const box = $('aiFiles'); if(!box) return;
  box.hidden = !A.files.length;
  box.innerHTML = A.files.map(f=>`<span class="ai-fchip ${f.err ? 'err' : f.id ? '' : 'busy'}" title="${esc(f.err || f.note || '')}">
      ${f.thumb ? `<img src="${f.thumb}" alt="">` : `<i class="ai-fic">${esc((f.name.split('.').pop() || 'file').slice(0, 4).toUpperCase())}</i>`}
      <span class="ai-fname" data-i18n-skip>${esc(f.name)}</span>
      <span class="ai-fmeta">${f.err ? esc(f.err) : f.id ? fmtSize(f.size) + (f.note ? ' · ⚠' : '') : (f.pct || 0) + '%'}</span>
      <button type="button" data-rmfile="${f.key}" aria-label="移除" title="移除">×</button></span>`).join('') +
    (A.files.some(f=>f.kind === 'image') && !A.vision ? `<span class="ai-fwarn">${esc(tt('当前模型不能看图片：管理员可在 AI 助手设置里改用支持图片的模型', 'The current model cannot view pictures; an administrator can switch to a vision model in the AI assistant settings'))}</span>` : '');
  const send = $('aiSend'); if(send) send.classList.toggle('ready', !!(($('aiText') || {}).value || '').trim() || A.files.some(f=>f.id));
}
function readAs(file, how){
  return new Promise((ok, no)=>{ const r = new FileReader(); r.onload = ()=>ok(r.result); r.onerror = ()=>no(new Error(tt('读取文件失败', 'Could not read the file'))); r[how](file); });
}
async function shrinkImage(file){
  if(!/^image\/(png|jpeg|webp)$/.test(file.type)) return file;
  const url = await readAs(file, 'readAsDataURL');
  const img = await new Promise((ok, no)=>{ const i = new Image(); i.onload = ()=>ok(i); i.onerror = no; i.src = url; });
  const k = Math.min(1, IMG_MAX / Math.max(img.naturalWidth, img.naturalHeight));
  if(k >= 1 && file.size <= 1.5 * 1048576) return file;
  const c = document.createElement('canvas'); c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(img, 0, 0, c.width, c.height);
  const blob = await new Promise(ok=>c.toBlob(ok, 'image/jpeg', 0.85));
  return blob ? new File([blob], file.name.replace(/\.\w+$/, '') + '.jpg', {type: 'image/jpeg'}) : file;
}
function b64(buf){
  let s = ''; const a = new Uint8Array(buf);
  for(let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000));
  return btoa(s);
}
async function addFiles(list){
  for(const raw of list){
    if(A.files.length >= MAX_FILES){ M.toast(tt(`一次最多 ${MAX_FILES} 个附件`, `At most ${MAX_FILES} attachments`), 'err'); break; }
    const f = {key: Math.random().toString(36).slice(2), name: raw.name || 'file', size: raw.size, pct: 0,
               kind: /^image\//.test(raw.type) ? 'image' : 'doc'};
    A.files.push(f); renderFiles();
    try{
      if(raw.size > MAX_SIZE) throw new Error(tt('文件不能超过 10 MB', 'Files cannot exceed 10 MB'));
      const file = f.kind === 'image' ? await shrinkImage(raw) : raw;
      if(f.kind === 'image') f.thumb = await readAs(file, 'readAsDataURL');
      f.name = file.name; f.size = file.size;
      const buf = await readAs(file, 'readAsArrayBuffer');
      let id = '', res = null;
      for(let off = 0; off < buf.byteLength || off === 0; off += PIECE){
        res = await M.api('/api/ai/files', {id, name: file.name, size: buf.byteLength, offset: off, data: b64(buf.slice(off, off + PIECE)), lang: L()});
        id = res.id; f.pct = Math.min(99, Math.round((off + PIECE) / buf.byteLength * 100)); renderFiles();
        if(res.done) break;
      }
      Object.assign(f, {id: res.id, kind: res.kind, size: res.size, note: res.note || ''});
      if(f.note) M.toast(f.name + '：' + f.note);
    }catch(e){
      if(e instanceof M.AuthError){ M.handleError(e); return; }
      f.err = e.message;
    }
    renderFiles();
  }
}
async function send(){
  const ta = $('aiText'); if(!ta) return;
  const text = ta.value.trim();
  if(A.files.some(f=>!f.id && !f.err)){ M.toast(tt('附件还在上传，请稍候', 'Attachments are still uploading')); return; }
  if(!text && !A.files.some(f=>f.id)) return;
  if(text && M.aiAssist && M.aiAssist.secretCheck && !await M.aiAssist.secretCheck(text, A.cur)) return;   // 1.6.3
  await ask(text, '');
}
async function ask(text, ctx, skip){
  const files = A.files.filter(f=>f.id).map(f=>f.id);
  if(!text && !files.length) return;
  const ta = $('aiText'); if(ta){ ta.disabled = true; }
  try{
    const waiting = A.cur && A.data && A.data.status === 'waiting' && !skip;
    if(waiting){
      const n = (A.data.items || []).filter(x=>x.state === 'pending').length;
      if(ta) ta.disabled = false;
      const ok = await M.confirmDlg(tt('还有待确认的操作', 'Changes are waiting for approval'),
        tt(`上面还有 ${n} 项操作等待确认。直接发送新消息会把它们标为“已跳过”（不会执行）。先回去处理，还是跳过并发送？`,
           `${n} change(s) above are waiting for approval. Sending a new message marks them "skipped" (not run). Go back and decide, or skip them and send?`),
        tt('跳过并发送', 'Skip and send'));
      if(!ok) return;
      return ask(text, ctx, true);
    }
    const r = await M.api('/api/ai/ask', {chat_id: A.cur || '', message: text, ctx: ctx || '', lang: L(), files, skip_pending: !!skip});
    const isNew = !A.cur;
    A.cur = r.chat_id;
    A.files = []; renderFiles();
    if(ta){ ta.value = ''; autoGrow(ta); syncPh(); $('aiSend').classList.remove('ready'); }
    history.replaceState(null, '', '#/ai?c=' + r.chat_id);
    if(isNew) await loadList();
    await refreshChat(true);
    if(V.auto) autoSpeakIfNew();
    renderList();
  }catch(e){
    if(e instanceof M.AuthError){ M.handleError(e); return; }
    M.toast(e.message, 'err'); if(ta){ ta.disabled = false; ta.value = text; autoGrow(ta); syncPh(); ta.focus(); }
  }
}

/* 1.6.7: which secrets the approval dialog asks for (shared by the single and the batch approval) */
function secretNeeds(it){
  const a = (it && it.args) || {}, cfg = it && CONFIG_TOOLS[it.name];
  const cur = cfg && a.server_id ? (M.latest() || {})[a.server_id] : null;
  const isDev = (it && it.name === 'add_server' && a.conn_type === 'device') || (it && it.name === 'update_server' && cur && cur.conn_type === 'device');
  const wantComm = !!cfg && ((it.name === 'add_server' && (a.conn_type === 'snmp' || (a.conn_type === 'device' && a.snmp_on)))
    || (it.name === 'update_server' && !!cur && (cur.conn_type === 'snmp' || (cur.conn_type === 'device' && a.snmp_on))));
  const wantPw = !!cfg && ((it.name === 'add_server' && (a.conn_type === 'ssh' || a.conn_type === 'windows')) || (isDev && !!a.auth_user));
  const authF = cfg ? authSecretFields(it) : [];
  return {cfg, isDev, wantComm, wantPw, authF, any: wantComm || wantPw || authF.length > 0};
}
/* ctx (1.6.7): {data, refresh, host}; host = an element to show the approval inline in (the AI drawer) instead of a dialog */
async function decide(id, approve, btn, remember, ctx){
  ctx = ctx || {data: A.data, refresh: ()=>refreshChat(true)};
  const it = ctx.data && ctx.data.items.find(x=>x.action === id);
  if(!approve){
    btn.disabled = true;
    try{ await M.api(`/api/ai/actions/${id}/reject`, {lang: L()}); await ctx.refresh(); }
    catch(e){ if(!(e instanceof M.AuthError)) M.toast(e.message, 'err'); else M.handleError(e); btn.disabled = false; }
    return;
  }
  const a = (it && it.args) || {}, server = (M.latest() || {})[a.server_id];
  const need = !(ctx.data && ctx.data.stepup_ok) || !!(it && it.fresh_verify);   // 1.6.2: 云服务器停止 / 重启每次验证
  const cfg = it && CONFIG_TOOLS[it.name];
  const sn = secretNeeds(it), isDev = sn.isDev, wantComm = sn.wantComm, wantPw = sn.wantPw;
  const needComm = it && it.name === 'add_server';
  const secretHtml = (wantComm ? `<div class="field"><label for="ai_comm">SNMP 只读团体字${it.name === 'update_server' ? '（留空保持不变）' : ''}</label>
      <input class="input mono" id="ai_comm" type="password" autocomplete="new-password"><span class="hint">只发送到监控服务器，不会发给 AI</span></div>` : '')
    + (wantPw && isDev ? `<div class="field"><label for="ai_tpw">设备账号 ${esc(a.auth_user)} 的密码${it.name === 'update_server' ? '（留空保持不变）' : ''}</label>
      <input class="input" id="ai_tpw" type="password" autocomplete="new-password"><span class="hint">保存在监控服务器上用于读取设备，不会发给 AI</span></div>`
      : wantPw ? `<div class="field"><label for="ai_tpw">目标服务器 ${esc(a.user || (a.conn_type === 'windows' ? 'Administrator' : 'root'))} 的密码（用于自动部署监控公钥）</label>
      <input class="input" id="ai_tpw" type="password" autocomplete="new-password"><span class="hint">留空表示已手动放好公钥；密码只用这一次，不保存、不发给 AI</span></div>` : '');
  const authF = sn.authF;
  const authHtml = authF.map(f=>`<div class="field"><label for="ai_s_${f[0]}">${esc(f[1])}（留空保持不变）</label>
      ${f[2] ? `<textarea class="input mono" id="ai_s_${f[0]}" rows="4" data-sec="${f[0]}" spellcheck="false"></textarea>`
        : `<input class="input mono" id="ai_s_${f[0]}" data-sec="${f[0]}" type="password" autocomplete="new-password">`}
      <span class="hint">只保存在监控服务器上，不会发给 AI</span></div>`).join('');
  const rememberOk = remember && cfg && it && it.can_remember && !secretHtml && !authHtml;
  const rememberHtml = rememberOk ? `<div class="field"><label for="ai_rscope">记住此类操作</label>
      <select class="input" id="ai_rscope"><option value="session">本次登录期间</option><option value="day">今天（到午夜）</option><option value="persistent">指定天数</option></select>
      <span class="hint">之后同一工具、同一对象、只有数值不同的请求直接执行，不再弹确认卡；删除、登录与权限、带风险提示的操作和命令始终逐次确认。可随时在 AI 助手设置中撤销。</span></div>
    <div class="field" id="ai_rdays_f" hidden><label for="ai_rdays">天数（1–30）</label><input class="input mono" id="ai_rdays" type="number" min="1" max="30" value="7"></div>` : '';
  const html = (cfg ? `<p>确认后将执行：<b>${esc(cfg)}</b>，与在页面上操作相同，确认和取消都会记入操作日志。</p>${secretHtml}${authHtml}${rememberHtml}`
    : `<p>确认后命令会立即在 <b>${esc(server ? server.name : a.server_id)}</b> 上执行，确认和取消都会记入操作日志。</p>
    <pre class="ai-cmd">$ ${esc(a.command || '')}</pre>`) + `
    ${it && it.risk ? `<div class="callout danger">${cfg ? '注意' : '高危命令'}：${esc(it.risk)}</div>` : ''}
    ${need ? (M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="ai_pw">请再次输入你的控制台登录密码</label>
      <input class="input" id="ai_pw" type="password" autocomplete="current-password"></div>`) : ''}
    ${need ? '<p class="hint">验证后 10 分钟内确认其他命令不需要再次验证。</p>' : ''}
    <div class="form-err" id="ai_err"></div>`;
  const title = cfg ? '确认平台配置变更' : '确认执行命令', okLabel = rememberOk ? '确认并记住' : '确认执行', okCls = it && it.risk ? 'danger' : 'primary';
  let d;
  if(ctx.host){                                     // 1.6.7: inside the AI drawer — a dialog would open underneath it
    ctx.host.querySelectorAll('.aid-approve').forEach(x=>x.remove());
    const box = document.createElement('div');
    box.className = 'aid-approve callout';
    box.innerHTML = `<b>${esc(title)}</b><div class="aid-approve-body">${html}</div>
      <div class="btn-group"><button type="button" class="btn sm" data-x="0">取消</button><button type="button" class="btn sm ${okCls}" data-x="1">${esc(okLabel)}</button></div>`;
    ctx.host.appendChild(box);
    d = {body: box.querySelector('.aid-approve-body'), close(){ box.remove(); }, ok: box.querySelector('[data-x="1"]')};
    box.querySelector('[data-x="0"]').addEventListener('click', ()=>d.close());
    d.ok.addEventListener('click', ()=>go(d, d.ok));
    box.scrollIntoView({block: 'nearest'});
    const f = box.querySelector('input,textarea,select'); if(f) f.focus();
  }else{
    d = M.dialog({title, html, buttons:[{label:'取消'}, {label: okLabel, cls: okCls, onClick:(dd, b)=>go(dd, b)}]});
    d.ok = d.body.closest('.modal').querySelector('.modal-foot .primary,.modal-foot .danger');
  }
  const rs = d.body.querySelector('#ai_rscope');
  if(rs) rs.addEventListener('change', ()=>{ d.body.querySelector('#ai_rdays_f').hidden = rs.value !== 'persistent'; });
  if(need && M.ME.mfa) M.wireStepUp(d.body, ()=>go(d, d.ok));
  d.body.addEventListener('keydown', e=>{ if(e.key === 'Enter' && !e.isComposing && e.target.tagName !== 'TEXTAREA'){ e.preventDefault(); go(d, d.ok); } });
  async function go(dd, b){
    const err = dd.body.querySelector('#ai_err'), pw = dd.body.querySelector('#ai_pw'), code = dd.body.querySelector('#su_code');
    const body = {lang: L()};
    const cm = dd.body.querySelector('#ai_comm'), tp = dd.body.querySelector('#ai_tpw');
    if(cm && needComm && !cm.value.trim()){ cm.focus(); err.textContent = tt('请填写团体字', 'Enter the community'); return; }
    if(cm || tp) body.secret = {community: cm ? cm.value.trim() : '', password: tp ? tp.value : ''};
    dd.body.querySelectorAll('[data-sec]').forEach(x=>{ if(x.value.trim()){ body.secret = body.secret || {}; body.secret[x.dataset.sec] = x.value.trim(); } });
    if(need){
      if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; }
      else{ if(code && !code.value.trim() && !dd.body.__assertion){ code.focus(); return; } M.stepUpBody(dd.body, body); }
    }
    const rsc = dd.body.querySelector('#ai_rscope');
    if(rsc){
      const days = parseInt((dd.body.querySelector('#ai_rdays') || {}).value, 10) || 0;
      if(rsc.value === 'persistent' && (days < 1 || days > 30)){ err.textContent = tt('天数需在 1–30 之间', 'Days must be 1–30'); return; }
      body.remember = {scope: rsc.value, days};
    }
    if(b) b.disabled = true; err.textContent = '';
    try{
      await M.api(`/api/ai/actions/${id}/approve`, body);
      dd.close(true);
      await ctx.refresh();
    }catch(e){
      if(e instanceof M.AuthError){ dd.close(true); M.handleError(e); return; }
      err.textContent = e.message; if(pw){ pw.select(); } else if(code){ code.value = ''; code.focus(); }
    }finally{ if(b) b.disabled = false; }
  }
}

function renameAssistant(){
  const d = M.dialog({title: '给 AI 助手起昵称', html: `<div class="field"><label for="ai_nick">昵称</label>
      <input class="input" id="ai_nick" maxlength="20" value="${esc(M.ME.ai_name_own || '')}" data-i18n-skip>
      <span class="hint">只影响你自己；留空使用平台默认名称</span></div><div class="form-err" id="ai_nick_err"></div>`,
    buttons: [{label: '取消'}, {label: '保存', cls: 'primary', onClick: async (dd, b)=>{
      const v = dd.body.querySelector('#ai_nick').value.trim(); b.disabled = true;
      try{ await M.api('/api/me/ai-name', {name: v}); M.ME.ai_name_own = v; M.ME.ai_name = v || M.ME.ai_name_default || '';
        dd.close(true); renderMain(); }
      catch(ex){ dd.body.querySelector('#ai_nick_err').textContent = ex.message; b.disabled = false; }
    }}]});
  setTimeout(()=>d.body.querySelector('#ai_nick').focus(), 0);
}
async function onClick(e){
  const t = e.target;
  let b;
  if(t.closest('[data-list]')){ setListOpen(!A.el.querySelector('.ai-wrap').classList.contains('list-open')); return; }
  if(t.closest('.ai-side-mask')){ setListOpen(false); return; }
  if(t.closest('[data-pending]')){ setListOpen(false); approveAll(); return; }
  if(t.closest('[data-approve-all-chat]')){ approveAll(null, A.cur); return; }
  if(t.closest('[data-reject-all-chat]')){ rejectPendingInChat(); return; }
  { const m = t.closest('[data-maint-start]'); if(m){ maintAct(m.dataset.maintStart, 'start'); return; } }
  { const m = t.closest('[data-maint-end]'); if(m){ maintAct(m.dataset.maintEnd, 'end'); return; } }
  { const m = t.closest('[data-maint-dismiss]'); if(m){ maintAct(m.dataset.maintDismiss, 'dismiss'); return; } }
  if(t.closest('[data-new]')){ setListOpen(false); newChat(); history.replaceState(null, '', '#/ai'); return; }
  if(t.closest('[data-rename]')){ renameAssistant(); return; }
  if((b = t.closest('[data-del]'))){
    e.stopPropagation();
    if(!await M.confirmDlg('删除对话', '删除这个对话？', '删除', true)) return;
    try{ await M.api(`/api/ai/chats/${b.dataset.del}/delete`, {}); }catch(err){ M.toast(err.message, 'err'); }
    if(A.cur === b.dataset.del){ A.cur = null; A.data = null; }
    await loadList(); if(A.mode === 'chat') renderMain();
    return;
  }
  if((b = t.closest('[data-open]'))){ setListOpen(false); openChat(b.dataset.open); return; }
  if((b = t.closest('[data-quick]'))){
    const i = +b.dataset.quick, q = QUICK[i], ctx = ['overview', 'overview', 'history', 'overview', 'overview'][i] || 'overview';
    ask(tt(q.zh, q.en), ctx); return;
  }
  if((b = t.closest('[data-speak]'))){ speakButtonClick(b); return; }
  if(t.closest('[data-stop]')){ stopChat(); return; }
  if((b = t.closest('[data-retry]'))){                     // 1.6.8: run the last turn again
    b.disabled = true;
    try{ await M.api(`/api/ai/chats/${A.cur}/retry`, {lang: L()}); await refreshChat(true); }
    catch(err){ if(err instanceof M.AuthError){ M.handleError(err); return; } M.toast(err.message, 'err'); b.disabled = false; }
    return;
  }
  if(t.closest('[data-export]')){                          // 1.6.8: download the conversation as Markdown
    if(!A.cur){ M.toast(tt('还没有对话内容', 'Nothing to export yet')); return; }
    const a = document.createElement('a'); a.href = `/api/ai/chats/${A.cur}/export?lang=${L()}`; a.download = '';
    document.body.appendChild(a); a.click(); a.remove(); return;
  }
  if((b = t.closest('[data-approve-remember]'))){ decide(+b.dataset.approveRemember, true, b, true); return; }
  if((b = t.closest('[data-approve]'))){ decide(+b.dataset.approve, true, b); return; }
  if((b = t.closest('[data-reject]'))){ decide(+b.dataset.reject, false, b); return; }
  if(t.closest('[data-settings]')){ setListOpen(false); showSettings(); return; }
  if(t.closest('[data-back]')){ A.mode = 'chat'; await loadList(); A.cur ? openChat(A.cur) : newChat(); return; }
}

/* ---------------- 模型设置（管理员） ---------------- */
const KIND_LABEL = {deepseek:'DeepSeek', mimo:'小米 MiMo', glm:'智谱 GLM', openai:'OpenAI', qwen:'通义千问（阿里云百炼）', moonshot:'Kimi（月之暗面）',
  doubao:'豆包（火山方舟）', hunyuan:'腾讯混元', qianfan:'百度千帆（文心）', siliconflow:'硅基流动 SiliconFlow', openrouter:'OpenRouter',
  gemini:'Google Gemini', anthropic:'Anthropic', local:'本地模型（Ollama / vLLM / LM Studio）', custom:'其他 OpenAI 兼容接口'};
/* 1.6.2: "confirm once" grants of the signed-in administrator */
async function loadGrants(){
  const host = $('ai_grants'); if(!host) return;
  let r;
  try{ r = await M.api('/api/ai/grants?lang=' + L()); }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } host.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`; return; }
  const all = $('ai_grev_all'); if(all) all.hidden = !r.grants.length;
  host.innerHTML = r.grants.length ? `<table class="tbl stack"><thead><tr><th>操作</th><th>范围</th><th>记住于</th><th>已自动执行</th><th></th></tr></thead><tbody>
    ${r.grants.map(g=>`<tr><td data-l="操作"><b>${esc(CONFIG_TOOLS[g.tool] || g.tool)}</b><span class="sub mono" data-i18n-skip>${esc(g.summary || '')}</span></td>
      <td data-l="范围">${esc(g.scope_text)}</td><td data-l="记住于" class="mono">${esc(M.fmtFull(g.created_at))}</td>
      <td data-l="已自动执行" class="mono">${g.uses}</td>
      <td class="nowrap"><button type="button" class="btn sm" data-grev="${g.id}">撤销</button></td></tr>`).join('')}</tbody></table>`
    : '<div class="empty">没有记住的同类操作，每项平台配置变更都会弹出确认卡。</div>';
  host.querySelectorAll('[data-grev]').forEach(b=>b.addEventListener('click', async ()=>{
    b.disabled = true;
    try{ await M.api('/api/ai/grants/revoke', {id: +b.dataset.grev}); M.toast(tt('已撤销', 'Revoked')); loadGrants(); }
    catch(e){ b.disabled = false; M.toast(e.message, 'err'); }
  }));
  if(all && !all.__w){ all.__w = true; all.addEventListener('click', async ()=>{
    if(!await M.confirmDlg(tt('全部撤销', 'Revoke all'), tt('撤销后所有平台配置变更都恢复逐次确认。继续？', 'Every platform change will need its own approval again. Continue?'), tt('全部撤销', 'Revoke all'), true)) return;
    try{ await M.api('/api/ai/grants/revoke', {all: true}); loadGrants(); }catch(e){ M.toast(e.message, 'err'); }
  }); }
}
async function showSettings(){
  stopPoll(); A.mode = 'settings'; renderList();
  const main = $('aiMain');
  main.dataset.shell = '';
  main.innerHTML = '<div class="empty">加载中…</div>';
  try{ const r = await M.api('/api/admin/settings'); A.cfg = JSON.parse(JSON.stringify(r.ai)); A.presets = r.ai_presets;
    A.admins = r.ai_admins || []; A.always = r.ai_always_confirm || ''; }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } main.innerHTML = `<div class="callout danger">${esc(e.message)}</div>`; return; }
  renderSettings();
}
function renderSettings(){
  const c = A.cfg, main = $('aiMain');
  main.innerHTML = `<div class="ai-settings">
    <div class="section-head"><h2>AI 助手设置</h2><div class="tools"><button type="button" class="btn sm" data-back>返回对话</button></div></div>
    <label class="check" style="font-size:14px"><input type="checkbox" id="ai_on" ${c.enabled ? 'checked' : ''}> <b>启用 AI 助手</b></label>
    <div class="field" style="max-width:320px"><label for="ai_name">助手默认昵称</label><input class="input" id="ai_name" maxlength="20" value="${esc(c.name || '')}" data-i18n-skip>
      <span class="hint">留空用“AI 助手”；每个人还可以在对话页或“个人设置”里给自己的助手另起昵称</span></div>
    <label class="check"><input type="checkbox" id="ai_viewer" ${c.viewer ? 'checked' : ''}> 只读账号也可使用（只能执行只读命令）</label>
    <label class="check"><input type="checkbox" id="ai_write" ${c.write ? 'checked' : ''}> 允许 AI 提出修改服务器的命令（是否需要确认见下方“确认与执行策略”）</label>
    <label class="check"><input type="checkbox" id="ai_config" ${c.config !== false ? 'checked' : ''}> 允许 AI 提出平台配置变更：添加 / 修改 / 删除监控对象、监控项、维护窗口、网站检查、告警阈值、登录方式（第三方账号、SAML、AD、RADIUS）（仅管理员；是否需要确认见下方“确认与执行策略”）</label>
    <div class="row2" style="max-width:640px">
      <div class="field"><label for="ai_steps">Agent 每个问题最多步数（自动调用工具的轮数）</label><input class="input" id="ai_steps" type="number" min="1" max="30" value="${c.max_steps}">
        <span class="hint">AI 会先列计划，再自己逐步调用平台工具（查询、配置、执行命令）完成任务；达到步数后会总结进度，可让它“继续”</span></div>
      <div class="field"><label for="ai_fb">备用模型（主模型出错或超时时自动改用）</label><select class="input" id="ai_fb"><option value="">不使用</option>
        ${c.profiles.map(p=>`<option value="${esc(p.id)}" ${c.fallback === p.id ? 'selected' : ''}>${esc(p.name)} · ${esc(p.model)}</option>`).join('')}</select></div>
    </div>
    ${approvalHtml(c)}
    <div class="section-head" style="margin-top:14px"><h2>模型配置</h2><div class="tools"><button type="button" class="btn sm primary" id="ai_add">＋ 添加模型</button></div></div>
    <div class="panel table-wrap"><table class="tbl"><thead><tr><th>使用</th><th>名称</th><th>类型</th><th>模型</th><th>接口地址</th><th>API Key</th><th>操作</th></tr></thead><tbody>
      ${c.profiles.length ? c.profiles.map((p,i)=>`<tr>
        <td data-l="使用"><input type="radio" name="ai_active" value="${esc(p.id)}" ${c.active === p.id ? 'checked' : ''} aria-label="使用"></td>
        <td data-l="名称"><b>${esc(p.name)}</b></td><td data-l="类型">${esc(KIND_LABEL[p.kind] || p.kind)}</td>
        <td data-l="模型" class="mono">${esc(p.model)}</td><td data-l="接口地址" class="mono">${esc(p.base_url)}</td>
        <td data-l="API Key" class="mono">${p._key ? '<span class="badge info">待保存</span>' : p.api_key_set ? esc(p.api_key_hint) : '<span class="muted">未设置</span>'}</td>
        <td data-l="操作" class="nowrap"><button type="button" class="btn sm" data-pedit="${i}">编辑</button>
          <button type="button" class="btn sm" data-ptest="${i}">测试</button>
          <button type="button" class="btn sm danger" data-pdel="${i}">删除</button></td></tr>`).join('')
        : '<tr><td colspan="7" class="empty">尚未添加</td></tr>'}
    </tbody></table></div>
    <div class="callout" style="margin-top:12px">接口需兼容 OpenAI Chat Completions（含工具调用）。选择服务商类型会自动填好接口地址，填入 API Key 后点“查询模型”即可从服务商返回的列表中选择模型，列表里没有的也可以手动输入。
      已内置 DeepSeek、小米 MiMo、智谱 GLM、OpenAI、通义千问、Kimi、豆包、腾讯混元、百度千帆、硅基流动、OpenRouter、Gemini、Anthropic 和本地模型（Ollama / vLLM / LM Studio）；中国大陆的服务器可能无法直连境外服务商。
      API Key 只保存在服务器上，页面只显示打码内容。对话内容（含服务器数据）会原样发送给所选服务商。</div>
    <div class="save-bar"><button class="btn primary" type="button" id="ai_save">保存设置</button><span class="form-err" id="ai_serr"></span></div>
    <div class="section-head" style="margin-top:18px"><h2>已记住的同类操作</h2><div class="tools"><button type="button" class="btn sm danger" id="ai_grev_all" hidden>全部撤销</button></div></div>
    <p class="dim">确认平台配置变更时选择“确认并记住此类”，之后同一工具、同一对象、只有数值不同的请求直接执行，不再弹确认卡。这里只列出你自己的记录；撤销后立即恢复逐次确认。</p>
    <div class="panel table-wrap" id="ai_grants"><div class="empty">加载中…</div></div>
  </div>`;
  loadGrants();
  const q = s => main.querySelector(s);
  q('#ai_add').addEventListener('click', ()=>editProfile(-1));
  q('#ai_save').addEventListener('click', e=>saveSettings(e.currentTarget));
  main.querySelectorAll('[data-pedit]').forEach(b=>b.addEventListener('click', ()=>editProfile(+b.dataset.pedit)));
  main.querySelectorAll('[data-pdel]').forEach(b=>b.addEventListener('click', async ()=>{
    const p = c.profiles[+b.dataset.pdel];
    if(!await M.confirmDlg('删除模型配置', `删除“${esc(p.name)}”？保存设置后生效。`, '删除', true)) return;
    collect(); c.profiles.splice(+b.dataset.pdel, 1); renderSettings();
  }));
  main.querySelectorAll('[data-ptest]').forEach(b=>b.addEventListener('click', ()=>testProfile(c.profiles[+b.dataset.ptest], b)));
}
/* 1.6.8: confirmation policy - administrators decide whether AI changes wait for a person, who confirms and how */
function approvalHtml(c){
  const ap = Object.assign({mode:'each', verify:'session', factor:'any', who:'self', approvers:[], no_self:false, notify:false}, c.approval || {});
  const radio = (v, t, h)=>`<label class="check"><input type="radio" name="ap_mode" value="${v}" ${ap.mode === v ? 'checked' : ''}> <b>${t}</b> <span class="muted">${h}</span></label>`;
  const sel = (id, cur, opts)=>`<select class="input" id="${id}">${opts.map(o=>`<option value="${o[0]}" ${cur === o[0] ? 'selected' : ''}>${esc(o[1])}</option>`).join('')}</select>`;
  return `<div class="section-head" style="margin-top:14px"><h2>确认与执行策略</h2></div>
    <div class="panel" style="padding:12px 14px" id="ap_box">
      <div class="grp" style="margin-top:0">AI 提出修改时是否需要确认</div>
      ${radio('each', '每项都需要确认', '（推荐）修改服务器的命令和平台配置变更，逐项确认后才执行')}
      ${radio('risky', '只确认有风险的操作', '修改服务器的命令（安装/升级/改配置等）和删除、停用、覆盖、登录与凭据相关等带风险提示的平台配置需要确认，其余平台配置变更直接执行并记入操作日志')}
      ${radio('off', '不需要确认', 'AI 直接执行并记入操作日志（只建议在测试环境使用）')}
      <p class="hint" style="margin:4px 0 10px">无论怎么设置：${esc(A.always || '')}。</p>
      <div class="row2">
        <div class="field"><label for="ap_verify">确认时的身份验证</label>${sel('ap_verify', ap.verify, [['session', '验证一次，10 分钟内不再重复'], ['every', '每次确认都验证'], ['none', '只需点击确认（不再验证）']])}</div>
        <div class="field"><label for="ap_factor">验证方式</label>${sel('ap_factor', ap.factor, [['any', '验证码或通行密钥任一即可（未开两步验证的账号用登录密码）'], ['mfa', '必须验证码或通行密钥（任一即可）']])}</div>
      </div>
      <div class="row2">
        <div class="field"><label for="ap_who">由谁确认</label>${sel('ap_who', ap.who, [['self', '发起对话的管理员本人'], ['designated', '只由指定人员确认'], ['either', '本人或指定人员均可']])}</div>
        <div class="field"><span class="label">指定确认人（管理员）</span><div class="chips-wrap" id="ap_list">${(A.admins || []).map(u=>`<label class="check" style="display:inline-flex;margin-right:12px"><input type="checkbox" data-appr="${esc(u)}" ${ap.approvers.includes(u) ? 'checked' : ''}> <span data-i18n-skip>${esc(u)}</span></label>`).join('') || '<span class="muted">没有已启用的管理员</span>'}</div></div>
      </div>
      <label class="check"><input type="checkbox" id="ap_noself" ${ap.no_self ? 'checked' : ''}> 确认人不能确认自己发起的操作（双人复核）</label>
      <label class="check"><input type="checkbox" id="ap_notify" ${ap.notify ? 'checked' : ''}> 有操作等待确认时，通过告警通知渠道提醒指定确认人</label>
      <p class="hint" style="margin:6px 0 0">指定人员确认时，申请会出现在确认人的 AI 助手“待确认”列表里，确认后对话以发起人的身份继续。所有确认、拒绝和自动执行都写入操作日志。</p>
    </div>`;
}
function collect(){
  const c = A.cfg, main = $('aiMain'), q = s => main.querySelector(s);
  if(!q('#ai_on')) return;
  c.enabled = q('#ai_on').checked; c.viewer = q('#ai_viewer').checked; c.write = q('#ai_write').checked; c.config = q('#ai_config').checked;
  c.max_steps = +q('#ai_steps').value || 8;
  c.fallback = q('#ai_fb') ? q('#ai_fb').value : '';
  const ap = c.approval = Object.assign({}, c.approval || {});
  const md = main.querySelector('input[name=ap_mode]:checked'); if(md) ap.mode = md.value;
  ap.verify = q('#ap_verify').value; ap.factor = q('#ap_factor').value; ap.who = q('#ap_who').value;
  ap.approvers = [...main.querySelectorAll('[data-appr]:checked')].map(x=>x.dataset.appr);
  ap.no_self = q('#ap_noself').checked; ap.notify = q('#ap_notify').checked;
  c.name = q('#ai_name').value.trim();
  const act = main.querySelector('input[name=ai_active]:checked'); if(act) c.active = act.value;
}
function profilePayload(p){
  const o = {id: p.id || '', kind: p.kind, name: p.name, base_url: p.base_url, model: p.model, tools: p.tools !== false, timeout: p.timeout || 120, vision: !!p.vision};
  if(p._key) o.api_key = p._key;
  if(p._clear) o.api_key_clear = true;
  return o;
}
async function saveSettings(btn){
  collect();
  const err = $('aiMain').querySelector('#ai_serr'); err.textContent = '';
  btn.disabled = true;
  try{
    const c = A.cfg;
    await M.api('/api/admin/settings', {ai: {enabled: c.enabled, viewer: c.viewer, write: c.write, config: c.config, max_steps: c.max_steps, name: c.name,
      active: c.active, profiles: c.profiles.map(profilePayload), fallback: c.fallback || '', approval: c.approval}});
    M.toast('设置已保存');
    const s = await M.api('/api/session').catch(()=>null);
    if(s) M.setAi(s.ai);
    await loadList();
    await showSettings();
  }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } err.textContent = e.message; }
  finally{ btn.disabled = false; }
}
async function testProfile(p, btn){
  btn.disabled = true; const old = btn.textContent; btn.textContent = '测试中…';
  try{
    const r = await M.api('/api/ai/test', {profile: profilePayload(p)});
    if(r.ok) M.toast(tt(`连接正常（${r.ms} ms）：`, `Connected (${r.ms} ms): `) + r.reply);
    else M.toast(r.message, 'err');
  }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } M.toast(e.message, 'err'); }
  finally{ btn.disabled = false; btn.textContent = old; }
}
function editProfile(i){
  collect();
  const c = A.cfg, p = i >= 0 ? c.profiles[i] : {kind:'deepseek', name:'DeepSeek', base_url:'https://api.deepseek.com', model:'', tools:true, timeout:120};
  const opts = A.presets.map(x=>`<option value="${x.kind}" ${x.kind === p.kind ? 'selected' : ''}>${esc(KIND_LABEL[x.kind] || x.name)}</option>`).join('');
  const d = M.dialog({title: i >= 0 ? '编辑模型配置' : '添加模型', wide:true, html:`<form id="pf" autocomplete="off">
    <div class="row2">
      <div class="field"><label for="pf_kind">类型</label><select class="input" id="pf_kind">${opts}</select></div>
      <div class="field"><label for="pf_name">名称（便于区分）</label><input class="input" id="pf_name" maxlength="40" value="${esc(p.name || '')}"></div>
    </div>
    <div class="field"><label for="pf_url">接口地址（Base URL，不含 /chat/completions）</label><input class="input mono" id="pf_url" value="${esc(p.base_url || '')}"></div>
    <div class="row2">
      <div class="field"><label for="pf_model">模型名称</label>
        <div class="input-btn"><select class="input mono" id="pf_msel" hidden aria-label="选择模型"></select>
          <input class="input mono" id="pf_model" maxlength="100" value="${esc(p.model || '')}">
          <button type="button" class="btn sm" id="pf_list">查询模型</button></div>
        <input class="input" id="pf_mfilter" hidden style="margin-top:6px">
        <span class="hint" id="pf_mhint">填好接口地址和 API Key 后点“查询模型”，从服务商返回的列表中选择；列表里没有的可以选“手动输入”。</span></div>
      <div class="field"><label for="pf_to">超时（秒）</label><input class="input" id="pf_to" type="number" min="10" max="600" value="${p.timeout || 120}"></div>
    </div>
    <div class="field"><label for="pf_key">API Key</label><input class="input mono" id="pf_key" type="password" autocomplete="new-password"
      placeholder="${p.api_key_set ? esc(tt('已设置（留空保持不变）', 'Set (leave blank to keep)')) : ''}">
      ${p.api_key_set ? '<label class="check"><input type="checkbox" id="pf_clear"> 清除已保存的 Key</label>' : ''}</div>
    <label class="check"><input type="checkbox" id="pf_tools" ${p.tools !== false ? 'checked' : ''}> 使用工具调用（读取监控数据、执行命令；模型不支持时取消勾选，只做问答和页面总结）</label>
    <label class="check"><input type="checkbox" id="pf_vision" ${p.vision ? 'checked' : ''}> 模型支持图片（多模态，例如 GPT-4o、GLM-4V、Qwen-VL、MiMo-VL）：对话里附带的图片会发给模型查看；不支持的模型请不要勾选，否则会报错</label>
    <div class="form-err" id="pf_err"></div></form>`,
    buttons:[{label:'取消'}, {label:'测试连接', onClick:(dd, b)=>{ const x = read(dd); if(x) testProfile(x, b); }},
             {label:'确定', cls:'primary', onClick:dd=>{ const x = read(dd); if(!x) return; if(i >= 0) c.profiles[i] = x; else c.profiles.push(x);
               if(!c.active) c.active = x.id || ''; dd.close(true); renderSettings(); M.toast(tt('请点“保存设置”使配置生效', 'Click "Save settings" to apply')); }}]});
  const kind = d.body.querySelector('#pf_kind');
  const g0 = s => d.body.querySelector(s), msel = g0('#pf_msel'), minp = g0('#pf_model'), mfil = g0('#pf_mfilter');
  let models = [];
  const MANUAL = '*manual*';
  function fillModels(){                       // 1.6.8: models the provider returned + "手动输入"
    const f = mfil.value.trim().toLowerCase(), cur = minp.value.trim();
    const list = models.filter(m=>!f || m.toLowerCase().includes(f)).slice(0, 300);
    const known = models.includes(cur);
    msel.innerHTML = list.map(m=>`<option value="${esc(m)}" ${m === cur ? 'selected' : ''}>${esc(m)}</option>`).join('') +
      `<option value="${MANUAL}" ${!known ? 'selected' : ''}>${esc(tt('手动输入其他模型…', 'Type another model…'))}</option>`;
    msel.hidden = false; mfil.hidden = models.length < 15;
    minp.hidden = known && msel.value !== MANUAL;
  }
  msel.addEventListener('change', ()=>{ if(msel.value === MANUAL){ minp.hidden = false; minp.focus(); } else { minp.value = msel.value; minp.hidden = true; } });
  mfil.addEventListener('input', fillModels);
  g0('#pf_list').addEventListener('click', async e=>{
    const b = e.currentTarget, hint = g0('#pf_mhint'); b.disabled = true; const old = b.textContent; b.textContent = tt('查询中…', 'Listing…');
    try{
      const key = g0('#pf_key').value.trim();
      const body = {id: p.id || '', kind: kind.value, base_url: g0('#pf_url').value.trim(), timeout: +g0('#pf_to').value || 30};
      if(key) body.api_key = key; if(g0('#pf_clear') && g0('#pf_clear').checked) body.api_key_clear = true;
      const r = await M.api('/api/ai/models', {profile: body});
      if(!r.ok){ hint.innerHTML = `<span style="color:var(--err)">${esc(r.message)}</span>`; return; }
      models = r.models || [];
      if(!models.length){ hint.textContent = tt('服务商没有返回模型，请手动输入模型名称。', 'The provider returned no models; type the name.'); return; }
      if(!minp.value.trim() || !models.includes(minp.value.trim())){ if(!minp.value.trim()) minp.value = models[0]; }
      fillModels();
      hint.textContent = tt(`查询到 ${models.length} 个模型，请选择；列表里没有的选“手动输入其他模型…”。`, `${models.length} models found; pick one or type another.`);
    }catch(x){ if(x instanceof M.AuthError){ M.handleError(x); return; } hint.innerHTML = `<span style="color:var(--err)">${esc(x.message)}</span>`; }
    finally{ b.disabled = false; b.textContent = old; }
  });
  kind.addEventListener('change', ()=>{
    const pr = A.presets.find(x=>x.kind === kind.value) || {};
    d.body.querySelector('#pf_url').value = pr.base_url || '';
    minp.value = pr.model || ''; models = []; msel.hidden = true; mfil.hidden = true; minp.hidden = false;
    g0('#pf_mhint').textContent = pr.note || '填好接口地址和 API Key 后点“查询模型”，从服务商返回的列表中选择；列表里没有的可以选“手动输入”。';
    d.body.querySelector('#pf_name').value = KIND_LABEL[pr.kind] ? (L() === 'en' ? pr.name : KIND_LABEL[pr.kind]).replace(/（.*）/, '') : '';
  });
  function read(dd){
    const g = s => dd.body.querySelector(s), err = g('#pf_err');
    const ms = g('#pf_msel'), mv = !ms.hidden && ms.value && ms.value !== '*manual*' ? ms.value : g('#pf_model').value.trim();
    const x = Object.assign({}, p, {kind: g('#pf_kind').value, name: g('#pf_name').value.trim(), base_url: g('#pf_url').value.trim(),
      model: mv, timeout: +g('#pf_to').value || 120, tools: g('#pf_tools').checked, vision: g('#pf_vision').checked});
    const key = g('#pf_key').value.trim();
    if(key){ x._key = key; x._clear = false; }
    if(g('#pf_clear') && g('#pf_clear').checked){ x._clear = true; x._key = ''; }
    if(!x.name || !x.base_url || !x.model){ err.textContent = tt('请填写名称、接口地址和模型名称', 'Name, URL and model are required'); return null; }
    if(!x.id) x.id = Array.from(crypto.getRandomValues(new Uint8Array(4)), v=>v.toString(16).padStart(2,'0')).join('');
    return x;
  }
}

/* 离开页面时停止轮询 */
window.addEventListener('hashchange', ()=>{ if(!/^#\/ai/.test(location.hash)){ stopPoll(); stopSpeak(); if(V.recording) stopRecording(); } });
})();
