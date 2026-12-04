/* =====================================================================
 * AI 接入 · v2.16（仅管理员）  #/agent
 *   连接信息：MCP 地址、REST 地址、Skill 下载
 *   访问令牌：新建（只显示一次）、吊销；令牌代表一个控制台账号，权限 读取 / 管理 / 漏洞修复
 *   变更申请：外部 AI 提交的批量漏洞修复 / 服务器运维（安装软件包、管理服务、运行命令）方案
 *            → 审阅 → 一次性确认（再次验证）→ 执行进度 → 报告查看与下载
 * 依赖 app.js 暴露的 window.Mon（ai.js 提供 M.md）；不引入第三方库。
 * ===================================================================== */
(function(){
'use strict';
const M = window.Mon;
if(!M) return;
const esc = M.esc;
const G = {el:null, data:null, timer:null};
const SCOPES = [['read','读取','监控数据、告警、安全问题、报告'], ['manage','管理','维护窗口、启停监控、安全扫描、处置决定'],
                ['fix','漏洞修复','提交批量修复申请（须管理员确认后才执行）'],
                ['ops','服务器运维','提交安装软件包、启停服务、运行命令的申请（须管理员确认后才执行）']];
const KIND = {fix:'漏洞修复', ops:'服务器运维'};
const ST = {pending:['warn','待确认'], approved:['info','已确认，排队中'], running:['info','执行中'], done:['ok','已完成'],
            partial:['warn','部分完成'], failed:['err','失败'], rejected:['muted','已拒绝'], cancelled:['muted','已撤回'], expired:['muted','已过期']};
const mdHtml = s => M.md ? M.md(s) : `<pre class="ai-code">${esc(s)}</pre>`;

function copy(text){
  if(navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(()=>M.toast('已复制'));
  const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); M.toast('已复制'); }catch(e){ M.toast('复制失败，请手动选择复制', 'err'); }
  ta.remove(); return Promise.resolve();
}
async function guard(fn, btn){
  if(btn) btn.disabled = true;
  try{ return await fn(); }
  catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return null; } M.toast(e.message, 'err'); return null; }
  finally{ if(btn) btn.disabled = false; }
}

M.views.agent = {
  async enter(el, params){
    G.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `
        <div class="section"><div class="section-head"><h2>连接外部 AI</h2></div>
          <div class="panel panel-pad agent-conn" id="agConn"></div></div>
        <div class="section"><div class="section-head"><h2>访问令牌</h2>
          <span class="muted" style="font-size:12px">令牌代表一个控制台账号；只在创建时显示一次，平台只保存其摘要</span>
          <div class="tools"><button class="btn primary" type="button" id="agNew">＋ 新建令牌</button></div></div>
          <div class="panel table-wrap" id="agTokens"></div></div>
        <div class="section"><div class="section-head"><h2>变更申请</h2>
          <span class="muted" style="font-size:12px">外部 AI 提交的漏洞修复和服务器运维方案，管理员一次性确认后执行，完成后自动检查并生成报告</span>
          <div class="tools"><button class="btn primary" type="button" id="agBatch" hidden></button></div></div>
          <div class="panel table-wrap" id="agFixes"></div></div>`;
      el.querySelector('#agNew').addEventListener('click', tokenForm);
      el.querySelector('#agBatch').addEventListener('click', batchForm);
      el.querySelector('#agTokens').addEventListener('click', async e=>{
        const b = e.target.closest('[data-revoke]'); if(!b) return;
        if(!await M.confirmDlg('吊销令牌', `吊销后使用该令牌的 AI 立即无法连接，且不能恢复。确定吊销“${esc(b.dataset.name)}”？`, '吊销', true)) return;
        if(await guard(()=>M.api(`/api/admin/agent/tokens/${b.dataset.revoke}/revoke`, {}), b)){ M.toast('已吊销'); load(); }
      });
      el.querySelector('#agFixes').addEventListener('click', e=>{
        const b = e.target.closest('[data-fix]'); if(b) openFix(b.dataset.fix);
      });
    }
    await load();
    const fx = params && params.get('fix');
    if(fx) openFix(fx);
  },
  leave(){ clearTimeout(G.timer); }
};

async function load(){
  const r = await guard(()=>M.api('/api/admin/agent')); if(!r || !G.el) return;
  G.data = r;
  renderConn(); renderTokens(); renderFixes();
  clearTimeout(G.timer);
  if(r.requests.some(x=>x.status === 'approved' || x.status === 'running'))
    G.timer = setTimeout(()=>{ if(document.body.contains(G.el) && !G.el.hidden) load(); }, 5000);
}

function renderConn(){
  const r = G.data;
  G.el.querySelector('#agConn').innerHTML = `
    <p>Claude、Cursor、OpenClaw 等支持 MCP 的 AI 用下面的地址和一个访问令牌连接本平台；不支持 MCP 的可调用 REST 接口，或使用 Skill。</p>
    <div class="agent-kv">
      <span>MCP 地址（Streamable HTTP）</span><code data-i18n-skip>${esc(r.mcp_url)}</code><button class="btn sm" type="button" data-copy="${esc(r.mcp_url)}">复制</button>
      <span>REST 接口</span><code data-i18n-skip>POST ${esc(r.base_url)}/api/agent/v1/call</code><button class="btn sm" type="button" data-copy="${esc(r.base_url)}/api/agent/v1/call">复制</button>
      <span>认证方式</span><code data-i18n-skip>Authorization: Bearer opk_…</code><span></span>
    </div>
    <p class="dim">Skill（给支持 Skill 的 AI 助手使用的说明与脚本）：<a href="/api/admin/agent/skill.zip">下载 opspulse-skill.zip</a><span>。配置方法见仓库中的 </span><code data-i18n-skip>docs/AI接入.md</code></p>`;
  G.el.querySelectorAll('#agConn [data-copy]').forEach(b=>b.addEventListener('click', ()=>copy(b.dataset.copy)));
}

function scopeText(list){ return list.map(s=>`<span>${(SCOPES.find(x=>x[0] === s) || [s, s])[1]}</span>`).join(' / '); }

function renderTokens(){
  const list = G.data.tokens, now = M.nowSec();
  G.el.querySelector('#agTokens').innerHTML = list.length ? `<table class="tbl stack"><thead><tr><th>名称</th><th>账号</th><th>权限</th><th>来源 IP</th><th>有效期</th><th>最近使用</th><th>状态</th><th></th></tr></thead><tbody>
    ${list.map(t=>{ const st = t.revoked ? ['muted','已吊销'] : t.expired ? ['muted','已过期'] : ['ok','有效'];
      return `<tr><td data-l="名称"><b>${esc(t.name)}</b><span class="sub mono" data-i18n-skip>${esc(t.prefix)}</span></td>
        <td data-l="账号">${esc(t.account)}</td>
        <td data-l="权限">${scopeText(t.scopes)}${t.chat_confirm ? '<span class="sub">允许在对话中确认</span>' : ''}</td>
        <td data-l="来源 IP" class="mono" data-i18n-skip>${t.ips.length ? esc(t.ips.join(', ')) : '<span class="dim">不限</span>'}</td>
        <td data-l="有效期">${t.expires_at ? esc(M.fmtDate(t.expires_at)) : '不过期'}</td>
        <td data-l="最近使用">${t.last_used ? `${esc(M.fmtAgo(now - t.last_used))}<span class="sub mono" data-i18n-skip>${esc(t.last_ip)}</span>` : '<span class="dim">从未</span>'}</td>
        <td data-l="状态"><span class="badge ${st[0]}">${st[1]}</span></td>
        <td class="actions">${t.revoked ? '' : `<button class="btn sm danger" type="button" data-revoke="${t.id}" data-name="${esc(t.name)}">吊销</button>`}</td></tr>`; }).join('')}
    </tbody></table>` : '<div class="empty">还没有访问令牌。新建一个令牌后，把它配置到 AI 客户端中。</div>';
}

function renderFixes(){
  const list = G.data.requests, pend = list.filter(x=>x.status === 'pending');
  const bb = G.el.querySelector('#agBatch');
  bb.hidden = pend.length < 2; bb.textContent = `一次确认全部待确认（${pend.length} 个）`;
  G.el.querySelector('#agFixes').innerHTML = list.length ? `<table class="tbl stack"><thead><tr><th>编号</th><th>类型</th><th>提交</th><th>来源</th><th>范围</th><th>状态</th><th>结果</th><th></th></tr></thead><tbody>
    ${list.map(x=>{ const c = x.plan.counts, st = ST[x.status] || ['muted', x.status];
      return `<tr><td data-l="编号" class="mono" data-i18n-skip><b>${esc(x.id)}</b></td>
        <td data-l="类型">${KIND[x.kind] || esc(x.kind)}</td>
        <td data-l="提交">${esc(M.fmtDate(x.created_at))}</td>
        <td data-l="来源">${esc(x.token_name)}<span class="sub">${esc(x.account)}</span></td>
        <td data-l="范围">${x.kind === 'ops' ? opsScope(c) : fixScope(c)}</td>
        <td data-l="状态"><span class="badge ${st[0]}">${st[1]}</span>${x.status === 'running' || x.status === 'approved' ? `<span class="sub" data-i18n-skip>${esc(x.progress)}</span>` : ''}</td>
        <td data-l="结果" data-i18n-skip>${esc((x.result && x.result.summary) || '')}</td>
        <td class="actions"><button class="btn sm ${x.status === 'pending' ? 'primary' : ''}" type="button" data-fix="${esc(x.id)}">${x.status === 'pending' ? '审阅' : '查看'}</button></td></tr>`; }).join('')}
    </tbody></table>` : '<div class="empty">还没有变更申请。外部 AI 提交漏洞修复或服务器运维申请后会出现在这里，并通过已配置的通知通道提醒管理员。</div>';
}
function opsScope(c){
  return [`${c.servers} 台服务器`, c.install ? `安装 ${c.install} 个软件包` : '', c.services ? `${c.services} 个服务操作` : '',
          c.commands ? `${c.commands} 条命令` : ''].filter(Boolean).map(t=>`<span>${t}</span>`).join(' · ');
}
function fixScope(c){
  return [`${c.servers} 台服务器`, `${c.vulns} 个漏洞`, c.kev ? `在野利用 ${c.kev}` : '', c.findings ? `${c.findings} 个其他问题` : '']
    .filter(Boolean).map(t=>`<span>${t}</span>`).join(' · ');
}

/* ---------------- 新建令牌 ---------------- */
function tokenForm(){
  const accts = G.data.accounts, me = M.ME.username;
  const html = `
    <div class="field"><label for="tk_name">名称</label><input class="input" id="tk_name" maxlength="40" placeholder="如 Claude Code、Cursor"></div>
    <div class="field"><label for="tk_acct">代表的账号</label><select class="input" id="tk_acct">${accts.map(a=>`<option value="${esc(a.username)}" ${a.username === me ? 'selected' : ''}>${esc(a.username)}（${a.role === 'admin' ? '管理员' : '只读'}）</option>`).join('')}</select>
      <span class="hint">AI 的操作记在这个账号名下，能看到的范围与该账号相同；建议为 AI 单独建一个账号</span></div>
    <div class="field"><label>权限</label>${SCOPES.map(s=>`<label class="chk"><input type="checkbox" data-scope="${s[0]}" ${s[0] === 'read' ? 'checked disabled' : ''}> <b>${s[1]}</b> <span class="dim">${s[2]}</span></label>`).join('')}</div>
    <div class="field" id="tk_ccWrap" hidden><label class="chk"><input type="checkbox" id="tk_cc"> 允许在 AI 对话中确认变更申请</label>
      <span class="hint">开启后，管理员可以在对话中把自己的账号和验证器 App 当前的 6 位验证码告诉 AI 来确认；关闭时只能在本页确认</span></div>
    <div class="field"><label for="tk_days">有效期（天，0 为不过期）</label><input class="input" id="tk_days" type="number" min="0" max="730" value="90"></div>
    <div class="field"><label for="tk_ips">只允许这些来源 IP（可选，每行一个，可用网段）</label><textarea class="input mono" id="tk_ips" rows="2" placeholder="203.0.113.10&#10;10.0.0.0/24"></textarea></div>
    <p class="dim">创建令牌需要再次验证身份。</p>
    ${M.ME.mfa ? M.stepUpHtml() : `<div class="field"><label for="tk_pw">控制台登录密码</label><input class="input" id="tk_pw" type="password" autocomplete="current-password"></div>`}
    <div class="err" id="tk_err"></div>`;
  const d = M.dialog({title:'新建访问令牌', html, buttons:[{label:'取消'}, {label:'创建', cls:'primary', onClick:(dd, btn)=>submit(dd, btn)}]});
  const syncAcct = ()=>{
    const admin = (accts.find(a=>a.username === d.body.querySelector('#tk_acct').value) || {}).role === 'admin';
    d.body.querySelectorAll('[data-scope]').forEach(c=>{ if(c.dataset.scope !== 'read'){ c.disabled = !admin; if(!admin) c.checked = false; } });
    d.body.querySelector('#tk_ccWrap').hidden = !d.body.querySelector('[data-scope=fix]').checked && !d.body.querySelector('[data-scope=ops]').checked;
  };
  d.body.addEventListener('change', syncAcct); syncAcct();
  if(M.ME.mfa) M.wireStepUp(d.body, ()=>submit(d));
  async function submit(dd, btn){
    const b = dd.body, err = b.querySelector('#tk_err');
    const body = {name: b.querySelector('#tk_name').value.trim(), account: b.querySelector('#tk_acct').value,
      scopes: [...b.querySelectorAll('[data-scope]:checked')].map(c=>c.dataset.scope),
      chat_confirm: b.querySelector('#tk_cc').checked, expires_days: +b.querySelector('#tk_days').value, ips: b.querySelector('#tk_ips').value};
    if(!body.name){ err.textContent = '请填写名称'; return; }
    const pw = b.querySelector('#tk_pw'); if(pw) body.password = pw.value; else M.stepUpBody(b, body);
    if(btn) btn.disabled = true;
    try{
      const r = await M.api('/api/admin/agent/tokens', body);
      dd.close(true); showToken(r); load();
    }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } err.textContent = e.message; }
    finally{ if(btn) btn.disabled = false; }
  }
}

function showToken(r){
  const url = G.data.mcp_url, tok = r.token;
  const cc = `claude mcp add --transport http opspulse ${url} --header "Authorization: Bearer ${tok}"`;
  const json = JSON.stringify({mcpServers:{'opspulse':{url, headers:{Authorization:'Bearer ' + tok}}}}, null, 2);
  const env = `export MONITOR_URL=${G.data.base_url}\nexport MONITOR_TOKEN=${tok}`;
  const html = `<div class="callout warn">令牌只显示这一次，关闭后无法再查看。请立即配置到 AI 客户端或保存到密码管理器；不要发到聊天群或写进代码仓库。</div>
    <div class="field"><label>访问令牌</label><div class="agent-copy"><code data-i18n-skip>${esc(tok)}</code><button class="btn sm" type="button" data-c="0">复制</button></div></div>
    <div class="field"><label>Claude Code</label><pre class="ai-code" data-i18n-skip>${esc(cc)}</pre><button class="btn sm" type="button" data-c="1">复制命令</button></div>
    <div class="field"><label>Cursor / OpenClaw 等（MCP 配置 JSON）</label><pre class="ai-code" data-i18n-skip>${esc(json)}</pre><button class="btn sm" type="button" data-c="2">复制 JSON</button></div>
    <div class="field"><label>Skill 脚本（环境变量）</label><pre class="ai-code" data-i18n-skip>${esc(env)}</pre><button class="btn sm" type="button" data-c="3">复制</button></div>`;
  const d = M.dialog({title:'令牌已创建：' + r.item.name, html, wide:true, buttons:[{label:'我已保存', cls:'primary'}]});
  const texts = [tok, cc, json, env];
  d.body.querySelectorAll('[data-c]').forEach(b=>b.addEventListener('click', ()=>copy(texts[+b.dataset.c])));
}

/* ---------------- 修复申请 ---------------- */
async function openFix(id){
  const r = await guard(()=>M.api('/api/admin/agent/fixes/' + encodeURIComponent(id))); if(!r) return;
  const st = ST[r.status] || ['muted', r.status];
  const body = r.report || r.plan_markdown;
  const html = `<div class="agent-fixhead"><span class="badge ${st[0]}">${st[1]}</span>
      ${r.decided_by ? `<span class="dim"><span>确认 / 处理：</span><span data-i18n-skip>${esc(r.decided_by)} · ${esc(M.fmtDate(r.decided_at))}</span></span>` : `<span class="dim">提交于 ${esc(M.fmtDate(r.created_at))}，24 小时内有效</span>`}
      ${r.status === 'running' || r.status === 'approved' ? `<span class="dim" data-i18n-skip>${esc(r.progress)}</span>` : ''}
      <a class="btn sm" href="/api/admin/agent/fixes/${encodeURIComponent(r.id)}/report.md">${r.report ? '下载报告（Markdown）' : '下载方案（Markdown）'}</a></div>
    ${r.status === 'pending' ? `<div class="callout warn">${r.kind === 'ops' ? '确认后平台会按下面的方案在服务器上执行：安装列出的软件包、运行列出的命令、执行列出的服务操作（不会重启服务器），然后检查状态并生成报告。'
      : '确认后平台会按下面的方案在服务器上执行：升级列出的软件包、运行列出的命令（不会重启服务器），然后自动复查并生成报告。'}请逐项审阅；有任何不同意的地方请拒绝，让 AI 修改后重新提交。</div>` : ''}
    <div class="ai-md agent-report" data-i18n-skip>${mdHtml(body)}</div>
    ${r.status === 'pending' ? `<div class="agent-approve">${r.stepup_ok ? '<p class="dim">你在 10 分钟内已验证过身份，确认时不再重复验证。</p>' : M.ME.mfa ? '<p class="dim">确认执行需要再次验证身份。</p>' + M.stepUpHtml() : `<div class="field"><label for="fx_pw">确认执行需要再次验证身份：控制台登录密码</label><input class="input" id="fx_pw" type="password" autocomplete="current-password"></div>`}<div class="err" id="fx_err"></div></div>` : ''}`;
  const btns = r.status === 'pending'
    ? [{label:'关闭'}, {label:'拒绝', cls:'danger', onClick:(dd, b)=>decide(dd, b, r.id, 'reject')}, {label:'确认并执行', cls:'primary', onClick:(dd, b)=>decide(dd, b, r.id, 'approve')}]
    : [{label:'关闭'}];
  const d = M.dialog({title:(KIND[r.kind] || '') + '申请 ' + r.id, html, wide:true, buttons:btns});
  if(r.status === 'pending' && M.ME.mfa && !r.stepup_ok) M.wireStepUp(d.body, ()=>decide(d, null, r.id, 'approve'));
}
/* 多个待确认申请：一次验证、一次确认 */
function batchForm(){
  const pend = G.data.requests.filter(x=>x.status === 'pending');
  const ok = G.data.stepup_ok;
  const html = `<p>勾选要确认的申请，验证一次后全部开始执行（平台按顺序逐个执行，每个完成后各自生成报告）。确认前请先逐个“审阅”方案。</p>
    <div class="agent-batch">${pend.map(x=>`<label class="chk"><input type="checkbox" data-id="${esc(x.id)}" checked>
      <b class="mono" data-i18n-skip>${esc(x.id)}</b> <span>${KIND[x.kind] || ''}</span> · ${x.kind === 'ops' ? opsScope(x.plan.counts) : fixScope(x.plan.counts)}
      <span class="dim" data-i18n-skip>${esc(x.reason || '')}</span></label>`).join('')}</div>
    ${ok ? '<p class="dim">你在 10 分钟内已验证过身份，确认时不再重复验证。</p>' : M.ME.mfa ? '<p class="dim">确认执行需要再次验证身份。</p>' + M.stepUpHtml()
      : `<div class="field"><label for="fx_pw">确认执行需要再次验证身份：控制台登录密码</label><input class="input" id="fx_pw" type="password" autocomplete="current-password"></div>`}
    <div class="err" id="fx_err"></div>`;
  const d = M.dialog({title:'一次确认多个申请', html, wide:true, buttons:[{label:'取消'}, {label:'确认并执行所选', cls:'primary', onClick:(dd, b)=>go(dd, b)}]});
  if(M.ME.mfa && !ok) M.wireStepUp(d.body, ()=>go(d));
  async function go(dd, btn){
    const b = dd.body, err = b.querySelector('#fx_err');
    const body = {ids: [...b.querySelectorAll('[data-id]:checked')].map(c=>c.dataset.id)};
    if(!body.ids.length){ err.textContent = '请至少勾选一个申请'; return; }
    const pw = b.querySelector('#fx_pw');
    if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; } else if(b.querySelector('#su_code') || b.__assertion) M.stepUpBody(b, body);
    if(btn) btn.disabled = true;
    try{
      const r = await M.api('/api/admin/agent/fixes/approve-batch', body);
      dd.close(true);
      M.toast(r.errors.length ? `已确认 ${r.approved.length} 个；${r.errors.length} 个未能确认` : `已确认 ${r.approved.length} 个，开始逐个执行`, r.errors.length ? 'err' : '');
      load();
    }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } err.textContent = e.message; }
    finally{ if(btn) btn.disabled = false; }
  }
}

async function decide(dd, btn, id, action){
  const b = dd.body, err = b.querySelector('#fx_err'), body = {};
  if(action === 'approve'){
    const pw = b.querySelector('#fx_pw');
    if(pw){ if(!pw.value){ pw.focus(); return; } body.password = pw.value; } else if(b.querySelector('#su_code') || b.__assertion) M.stepUpBody(b, body);
  }else if(!await M.confirmDlg('拒绝申请', '拒绝后 AI 需要重新提交。确定拒绝？', '拒绝', true)) return;
  if(btn) btn.disabled = true;
  try{
    await M.api(`/api/admin/agent/fixes/${encodeURIComponent(id)}/${action}`, body);
    if(dd.close) dd.close(true);
    M.toast(action === 'approve' ? '已确认，开始执行；完成后自动生成报告' : '已拒绝');
    load();
  }catch(e){ if(e instanceof M.AuthError){ M.handleError(e); return; } if(err) err.textContent = e.message; else M.toast(e.message, 'err'); }
  finally{ if(btn) btn.disabled = false; }
}
})();
