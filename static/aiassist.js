'use strict';
/* =====================================================================
 * AI 大管家抽屉（1.6.3）
 *   · 每个带表单的弹窗标题栏有“✦ AI 帮填”：读取表单（字段、选项、当前值，密码类只报“已填/未填”）和说明文字，
 *     AI 用 fill_form 把建议值填进表单，用户检查后自己点保存。
 *   · 每个页面右下角有“✦ AI”悬浮按钮：在当前页面上下文里提问、解释、排障；页面上有设置表单时同样可以帮填。
 *   · 用户贴进聊天的密钥在服务器端自动替换成 [[secret#N]]（AI 看不到明文），填表时才在本浏览器解析成真实值；
 *     提示用户配置完成后删除这条对话。
 *   复用 /api/ai/ask（form 参数）、/api/ai/chats/<id>、/api/ai/chats/<id>/resolve、/api/ai/chats/<id>/delete
 *   · 2.50.1：与 AI 对话页能力一致——附件（按钮、粘贴、拖入）、语音输入、朗读与自动朗读（共用 aikit.js）。
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const EN = () => !!(window.I18N && window.I18N.lang === 'en');
const tt = (zh, en) => EN() ? en : zh;
const S = {el: null, chat: null, data: null, timer: null, form: null, applied: {}, busy: false, files: []};
const K = M.aiKit, V = K.voice;

function enabled(){ return !!(M.ME && M.ME.ai); }

/* ---------------- 表单读取与填写 ---------------- */
function fieldId(el, i){
  if(el.id) return el.id;
  if(el.name) return el.name;
  if(!el.dataset.aiId) el.dataset.aiId = 'f' + i;
  return el.dataset.aiId;
}
function labelOf(el, root){
  let t = '';
  if(el.id){ const l = root.querySelector('label[for="' + CSS.escape(el.id) + '"]'); if(l) t = l.textContent; }
  if(!t){ const l = el.closest('label'); if(l) t = l.textContent; }
  if(!t){ const f = el.closest('.field,.sec-row,.form-row,td,tr'); const l = f && f.querySelector('label,th,.label'); if(l) t = l.textContent; }
  return (t || el.getAttribute('aria-label') || el.placeholder || '').replace(/\s+/g, ' ').trim().slice(0, 120);
}
function scan(root){
  const out = [];
  [...root.querySelectorAll('input,select,textarea')].forEach((el, i) => {
    const type = (el.type || el.tagName).toLowerCase();
    if(['hidden', 'file', 'button', 'submit', 'reset', 'image'].includes(type) || el.disabled || el.closest('[data-ai-skip]')) return;
    const f = {id: fieldId(el, i), label: labelOf(el, root), type: el.tagName === 'SELECT' ? 'select' : el.tagName === 'TEXTAREA' ? 'textarea' : type};
    if(type === 'password' || el.dataset.secret != null){ f.secret = true; f.set = !!el.value || el.dataset.set === '1'; }
    else if(type === 'checkbox' || type === 'radio') f.value = el.checked;
    else f.value = el.value;
    if(el.tagName === 'SELECT') f.options = [...el.options].map(o => ({value: o.value, label: o.textContent.trim()}));
    if(el.required) f.required = true;
    const wrap = el.closest('.field'); const h = wrap && wrap.querySelector('.cl-help,.hint,.dim');
    if(h && h !== el) f.hint = h.textContent.trim().slice(0, 300);
    out.push(f);
  });
  return out;
}
function helpText(root){
  const c = root.cloneNode(true);
  c.querySelectorAll('input,select,textarea,script,style,button').forEach(x => x.remove());
  return c.textContent.replace(/\s+/g, ' ').trim().slice(0, 3000);
}
function describe(){
  const f = S.form;
  if(!f || !f.root || !document.contains(f.root)) return null;
  const fields = scan(f.root);
  if(!fields.length) return null;
  return {page: f.page, title: f.title, help: helpText(f.root), fields};
}
async function apply(values){
  const f = S.form;
  if(!f || !f.root || !document.contains(f.root)){ M.toast(tt('表单已经关闭，无法填写', 'The form is closed'), 'err'); return 0; }
  if(Object.values(values).some(v => typeof v === 'string' && v.includes('[[secret#'))){
    try{ values = (await M.api('/api/ai/chats/' + S.chat + '/resolve', {values})).values; }
    catch(e){ M.toast(e.message, 'err'); return 0; }
  }
  let n = 0;
  Object.entries(values).forEach(([k, v]) => {
    const el = f.root.querySelector('#' + CSS.escape(k)) || f.root.querySelector('[name="' + CSS.escape(k) + '"]') || f.root.querySelector('[data-ai-id="' + CSS.escape(k) + '"]');
    if(!el) return;
    if(el.type === 'checkbox' || el.type === 'radio') el.checked = v === true || v === 'true' || v === 1 || v === '1';
    else el.value = v == null ? '' : String(v);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    el.classList.remove('ai-filled'); void el.offsetWidth; el.classList.add('ai-filled');
    n++;
  });
  return n;
}

/* ---------------- 抽屉 ---------------- */
function build(){
  if(S.el) return S.el;
  const el = document.createElement('aside');
  el.id = 'aiDrawer'; el.className = 'aid'; el.hidden = true;
  el.setAttribute('role', 'dialog'); el.setAttribute('aria-label', tt('AI 助手', 'AI assistant'));
  el.innerHTML = `<div class="aid-head"><b>✦ <span id="aidTitle"></span></b><span class="aid-sub dim" id="aidSub" data-i18n-skip></span>
      <div class="aid-tools"><button class="icon-btn ai-voice-toggle" type="button" id="aidAuto"></button>
      <button class="btn sm" type="button" id="aidNew" title="${tt('新对话', 'New chat')}">${tt('新对话', 'New')}</button>
      <button class="btn sm" type="button" id="aidFull" title="${tt('在 AI 助手页面打开', 'Open in the AI assistant page')}">↗</button>
      <button class="icon-btn" type="button" id="aidClose" aria-label="${tt('关闭', 'Close')}">×</button></div></div>
    <div class="aid-pendbar callout warn" id="aidPend" hidden></div>
    <div class="aid-body" id="aidBody"></div>
    <div class="aid-approve-host" id="aidApprove"></div>
    <div class="aid-chips" id="aidChips"></div>
    <form class="aid-compose" id="aidForm" autocomplete="off"><div class="ai-files" id="aidFiles" hidden></div>
      <div class="aid-row"><button type="button" class="ai-attach" id="aidAttach" aria-label="${tt('添加附件', 'Add attachment')}"
        title="${tt('添加附件（图片、PDF、Word、Excel、日志等；也可以粘贴或拖进来）', 'Add attachments (pictures, PDF, Word, Excel, logs; you can also paste or drop them)')}">${K.SVG.clip}</button>
      <input type="file" id="aidFile" multiple hidden>
      <textarea class="input" id="aidText" rows="2"></textarea>
      <button type="button" class="ai-attach ai-mic" id="aidMic">${K.SVG.mic}</button>
      <button class="btn primary" type="submit" id="aidSend">${tt('发送', 'Send')}</button></div></form>`;
  document.body.appendChild(el);
  el.querySelector('#aidClose').addEventListener('click', close);
  el.querySelector('#aidNew').addEventListener('click', () => { S.chat = null; S.data = null; S.applied = {}; render(); });
  el.querySelector('#aidFull').addEventListener('click', () => { location.hash = S.chat ? '#/ai?c=' + S.chat : '#/ai'; close(); });
  el.querySelector('#aidForm').addEventListener('submit', e => { e.preventDefault(); send(el.querySelector('#aidText').value); });
  el.querySelector('#aidText').addEventListener('keydown', e => { if(e.key === 'Enter' && !e.shiftKey && !e.isComposing){ e.preventDefault(); send(e.target.value); } });
  // 2.50.1：附件、语音输入、自动朗读（与 AI 对话页共用 aikit.js）
  el.classList.toggle('voice-stt', V.stt); el.classList.toggle('voice-tts', V.tts);
  el.querySelector('#aidAttach').addEventListener('click', async () => {
    const inp = el.querySelector('#aidFile'); inp.accept = (await K.meta()).accept || ''; inp.click(); });
  el.querySelector('#aidFile').addEventListener('change', e => { addFiles([...e.target.files]); e.target.value = ''; });
  el.querySelector('#aidText').addEventListener('paste', e => { const fs = K.pasted(e); if(fs.length){ e.preventDefault(); addFiles(fs); } });
  el.addEventListener('dragover', e => { if(e.dataTransfer && [...e.dataTransfer.types].includes('Files')){ e.preventDefault(); el.classList.add('ai-drop'); } });
  el.addEventListener('dragleave', e => { if(e.target === el || !el.contains(e.relatedTarget)) el.classList.remove('ai-drop'); });
  el.addEventListener('drop', e => { if(!e.dataTransfer || !e.dataTransfer.files.length) return; e.preventDefault(); el.classList.remove('ai-drop'); addFiles([...e.dataTransfer.files]); });
  el.querySelector('#aidMic').addEventListener('click', () => K.listen(el.querySelector('#aidText'), el.querySelector('#aidMic'), voiceButtons));
  el.querySelector('#aidAuto').addEventListener('click', () => K.setAuto(!V.auto, K.lastAnswer(S.data)));
  S.el = el;                                       // 2.50.2: set before drawing the voice buttons (icon was empty until toggled)
  V.autoFns.push(voiceButtons);
  voiceButtons();
  el.addEventListener('click', e => {
    const c = e.target.closest('[data-chip]'); if(c){ send(c.dataset.chip); return; }
    const sp = e.target.closest('[data-speak]'); if(sp){ K.speakButton(sp); return; }
    const rm = e.target.closest('[data-rmfile]'); if(rm){ S.files = S.files.filter(f => f.key !== rm.dataset.rmfile); renderFiles(); return; }
    if(e.target.closest('[data-del-chat]')) delChat();
    const ok = e.target.closest('[data-aid-ok]'), no = e.target.closest('[data-aid-no]');
    if((ok || no) && M.aiDecide){                    // 1.6.7: approve here; a dialog would open underneath the drawer
      M.aiDecide(+(ok || no).dataset[ok ? 'aidOk' : 'aidNo'], !!ok, ok || no, false,
                 {data: S.data, host: el.querySelector('#aidApprove'), refresh: refresh});
      return;
    }
    if(e.target.closest('[data-aid-all]') && M.aiApproveAll){ M.aiApproveAll(async () => { await refresh(); pend(); }); return; }
    if(e.target.closest('.aid-go')) close();         // the AI page is underneath the drawer
  });
  S.el = el;
  return el;
}
function voiceButtons(){
  if(!S.el) return;
  K.micButton(S.el.querySelector('#aidMic')); K.autoButton(S.el.querySelector('#aidAuto'));
}
function renderFiles(){
  const box = S.el && S.el.querySelector('#aidFiles'); if(!box) return;
  box.hidden = !S.files.length;
  box.innerHTML = K.filesHtml(S.files);
}
async function addFiles(list){ await K.meta(); return K.addFiles(list, S.files, renderFiles); }
function chips(){
  const f = describe();
  const list = f ? [tt('帮我填写这个表单', 'Fill in this form for me'), tt('解释这些选项', 'Explain these options'), tt('检查我填的对不对', 'Check what I entered')]
                 : [tt('这个页面怎么用？', 'How do I use this page?'), tt('现在有什么需要我关注的问题？', 'Anything I should look at right now?')];
  return list.map(x => `<button type="button" class="aid-chip" data-chip="${esc(x)}">${esc(x)}</button>`).join('');
}
function open(ctx){
  if(!enabled()){ M.toast(tt('AI 助手未开启（系统设置 → AI 助手设置）', 'The AI assistant is not enabled (System → AI assistant settings)'), 'err'); return; }
  build();
  S.form = ctx || null;
  S.el.hidden = false; document.body.classList.add('aid-open');
  S.el.querySelector('#aidTitle').textContent = tt('AI 助手', 'AI assistant');
  S.el.querySelector('#aidSub').textContent = ctx ? (ctx.title || ctx.page || '') : (document.getElementById('pageTitle') || {}).textContent || '';
  render(); pend();
  setTimeout(() => S.el.querySelector('#aidText').focus(), 50);
}
/* 1.6.7: everything the AI is waiting on (all chats + external agents), approved together */
async function pend(){
  const bar = S.el && S.el.querySelector('#aidPend'); if(!bar) return;
  if(!M.isAdmin()){ bar.hidden = true; return; }
  let r; try{ r = await M.api('/api/ai/pending'); }catch(e){ bar.hidden = true; return; }
  const n = r.items.length + r.fixes.length;
  bar.hidden = !n;
  bar.innerHTML = n ? `<span>${esc(tt('共有 ' + n + ' 项 AI 申请等待审批', n + ' AI request(s) waiting for approval'))}</span><button type="button" class="btn sm primary" data-aid-all>${esc(tt('一键审批', 'Approve all'))}</button>` : '';
}
function close(){
  if(!S.el) return;
  S.el.hidden = true; document.body.classList.remove('aid-open');
  clearTimeout(S.timer);
  if(V.recording) K.stopListening();
  K.stopSpeak();
}
function userFiles(it){
  const fs = it.files || []; if(!fs.length) return '';
  return `<div class="ai-msg-files">${fs.map(f => f.kind === 'image'
    ? `<a class="ai-mimg" href="/api/ai/files/${esc(f.id)}/raw" target="_blank" rel="noopener"><img src="/api/ai/files/${esc(f.id)}/raw" alt="${esc(f.name)}" loading="lazy"></a>`
    : `<span class="ai-fchip sm"><i class="ai-fic">${esc((f.name.split('.').pop() || 'file').slice(0, 4).toUpperCase())}</i><span class="ai-fname" data-i18n-skip>${esc(f.name)}</span><span class="ai-fmeta">${K.fmtSize(f.size)}</span></span>`).join('')}</div>`;
}
function fmtUser(t){
  return esc(t).replace(/\[\[secret#(\d+)\]\]/g, (m, n) => `<span class="aid-sec">🔒 ${tt('密钥', 'secret')} #${n}</span>`);
}
function render(){
  if(!S.el) return;
  const body = S.el.querySelector('#aidBody');
  const d = S.data;
  const waiting = !!d && d.items.some(x => x.state === 'pending');
  if(!waiting) S.el.querySelector('#aidApprove').innerHTML = '';
  else if(S.el.querySelector('#aidPend').hidden) pend();
  S.el.querySelector('#aidChips').innerHTML = chips();
  if(!d || !d.items.length){
    const f = describe();
    body.innerHTML = `<div class="aid-hello"><p>${tt('我是本平台的大管家，也是一名资深系统工程师。可以帮你配置平台、解释概念和告警、排查问题；需要修改配置时会先请你确认。',
        'I am the steward of this platform and a senior systems engineer: I can configure the platform, explain concepts and alerts, and troubleshoot. Changes always wait for your confirmation.')}</p>
      ${f ? `<p class="dim">${tt('我能看到当前表单的 ' + f.fields.length + ' 个字段（密码类只知道是否已填）。', 'I can see the ' + f.fields.length + ' fields of this form (for secret fields only whether they are filled in).')}</p>` : ''}
      <p class="dim">${tt('如果你把 API 密钥、密码贴进来，系统会自动隐藏，我看不到明文；用完建议删除这条对话。', 'If you paste API keys or passwords they are hidden automatically and I never see them; delete the chat afterwards.')}</p></div>`;
    return;
  }
  const rows = d.items.map(it => {
    if(it.t === 'user') return `<div class="aid-msg me">${userFiles(it)}${fmtUser(it.text)}${it.redacted ? `<div class="aid-note">🔒 ${tt('已自动隐藏 ' + it.redacted + ' 个密钥，AI 看不到明文', it.redacted + ' secret(s) hidden automatically; the AI never sees them')}</div>` : ''}</div>`;
    if(it.t === 'ai'){
      const txt = String(it.text || '');
      const long = txt.length > 1200 || txt.split('\n').length > 26;
      const md = M.aiMd ? M.aiMd : esc;
      const spk = it.partial ? '' : `<button type="button" class="ai-speak" data-speak aria-label="${esc(tt('朗读', 'Read aloud'))}" title="${esc(tt('朗读', 'Read aloud'))}">${K.SVG.spk}</button>`;
      if(!long) return `<div class="aid-msg ai">${spk}<div class="ai-md" data-speak-src>${md(txt)}</div></div>`;
      return `<div class="aid-msg ai">${spk}<div class="ai-md">${md(txt.split('\n').slice(0, 8).join('\n'))}</div>
        <details class="ai-more"><summary>${esc(tt('展开完整回复（约 ' + txt.length + ' 字）', 'Show full reply (~' + txt.length + ' chars)'))}</summary>
        <div class="ai-md" data-speak-src>${md(txt)}</div></details></div>`;
    }
    if(it.t === 'tool'){
      if(it.name === 'fill_form'){
        const n = Object.keys(it.fill || (it.args || {}).values || {}).length;
        return `<div class="aid-tool ok">✎ ${tt('已填入表单 ' + n + ' 项，请检查后点保存', n + ' field(s) filled in; check them and click Save')}${(it.args || {}).note ? `<div class="dim" data-i18n-skip>${esc(it.args.note)}</div>` : ''}</div>`;
      }
      const lab = M.aiLabel ? M.aiLabel(it.name) : it.name;
      if(it.config || it.state === 'pending' || it.action){
        const st = {pending: tt('等待你确认', 'Waiting for your confirmation'), done: tt('已执行', 'Done'), failed: tt('失败', 'Failed'), rejected: tt('已拒绝', 'Rejected'), skipped: tt('已跳过', 'Skipped')}[it.state] || it.state;
        const a = it.args || {}, what = a.command ? '$ ' + a.command : (a.name || a.host || a.server_id || '');
        const can = it.state === 'pending' && it.action && M.isAdmin();
        return `<div class="aid-tool ${it.state === 'pending' ? 'wait' : ''}"><b>${esc(lab)}</b> · ${esc(st)}${what ? `<div class="mono dim aid-what" data-i18n-skip>${esc(String(what).slice(0, 160))}</div>` : ''}${it.reason || a.reason ? `<div class="dim" data-i18n-skip>${esc(it.reason || a.reason)}</div>` : ''}${it.risk ? `<div class="aid-risk">⚠ ${esc(it.risk)}</div>` : ''}${it.output && it.state !== 'pending' ? `<div class="dim" data-i18n-skip>${esc(String(it.output).slice(0, 300))}</div>` : ''}
          ${can ? `<div class="btn-group aid-decide"><button type="button" class="btn sm ${it.risk ? 'danger' : 'primary'}" data-aid-ok="${it.action}">${tt('确认执行', 'Approve')}</button><button type="button" class="btn sm" data-aid-no="${it.action}">${tt('拒绝', 'Reject')}</button><a href="#/ai?c=${esc(d.id)}" class="aid-go">${tt('在 AI 页面查看', 'Open in the AI page')}</a></div>`
            : it.state === 'pending' ? ` <a href="#/ai?c=${esc(d.id)}" class="aid-go">${tt('去确认', 'Review')}</a>` : ''}</div>`;
      }
      return `<div class="aid-tool dim">${esc(lab)}${it.state === 'running' ? '…' : ''}</div>`;
    }
    return '';
  }).join('');
  const sec = d.secrets ? `<div class="aid-warn">🔒 ${tt('这条对话里保存了 ' + d.secrets + ' 个已隐藏的密钥（加密保存，24 小时后失效）。配置完成后建议删除对话。', 'This chat holds ' + d.secrets + ' hidden secret(s) (encrypted, expire after 24 hours). Delete the chat when you are done.')}
      <button type="button" class="btn sm danger-ghost" data-del-chat>${tt('删除对话', 'Delete chat')}</button></div>` : '';
  const run = d.status === 'running' ? `<div class="aid-tool dim">${tt('思考中…', 'Thinking…')}</div>` : '';
  const err = d.error ? `<div class="aid-tool err" data-i18n-skip>${esc(d.error)}</div>` : '';
  body.innerHTML = rows + run + err + sec;
  body.scrollTop = body.scrollHeight;
  K.markSpeakUI();
}
async function refresh(){
  if(!S.chat) return;
  try{ S.data = await M.api('/api/ai/chats/' + S.chat); S.fails = 0; }
  catch(e){
    if(e.status === 404){ S.chat = null; S.data = null; render(); return; }
    S.fails = (S.fails || 0) + 1;                      // 1.6.8: keep polling through a network blip
    clearTimeout(S.timer);
    if(S.data && (S.data.status === 'running' || S.data.status === 'waiting')) S.timer = setTimeout(refresh, Math.min(15000, 1200 * S.fails));
    render(); return;
  }
  for(const it of S.data.items){                     // 新的 fill_form：填进表单（每条只填一次）
    if(it.t === 'tool' && it.name === 'fill_form' && it.state === 'done' && !S.applied[it.id]){
      S.applied[it.id] = true;
      const n = await apply(it.fill || (it.args || {}).values || {});
      if(n) M.toast(tt('AI 已填入 ' + n + ' 项，请检查后保存', 'The AI filled in ' + n + ' field(s); check and save'));
    }
  }
  render();
  K.autoSpeak(S, S.data);                              // 2.50.1: read the finished reply aloud when auto-read is on
  clearTimeout(S.timer);
  if(S.data.status === 'running') S.timer = setTimeout(refresh, S.data.items.some(x => x.partial) ? 500 : 1200);
  else { if(S.data.status === 'waiting') S.timer = setTimeout(refresh, 4000); pend(); }
}
/* 1.6.3: before a message that looks like it holds a password / key leaves the browser, say what happens to it
 * (the server swaps recognised keys for placeholders, but no detector catches every way of writing a password) */
const SECRET_HINT = /(password|passwd|pwd|passphrase|secret|token|api[_ ]?key|access[_ ]?key|community|\b[as]k\b|密码|口令|密钥|令牌|团体字|团体名|私钥|-----BEGIN)/i;
const warned = new Set();
const WARN_ZH = '能识别的密钥会在发送前换成 [[secret#N]] 占位符，AI 看不到原文；但没有标注的短密码等写法可能识别不出来。更稳妥的做法是在表单或确认对话框里填写密码。仍然发送？用完后建议删除这条对话。';
const WARN_EN = 'Keys that are recognised are replaced by [[secret#N]] placeholders before sending, so the AI never sees them; some ways of writing a password (a short unlabelled one, for example) may not be recognised. Typing passwords into the form or the approval dialog is safer. Send anyway? Delete the chat afterwards.';
/* inline (inside the drawer, so a form dialog underneath stays open) or as a dialog on the AI page */
async function secretCheck(text, chat, host){
  if(!SECRET_HINT.test(text || '') || warned.has(chat || '-')) return true;
  let ok;
  if(host){
    host.querySelectorAll('.aid-warn').forEach(x => x.remove());
    const w = document.createElement('div');
    w.className = 'aid-warn callout warn';
    w.innerHTML = `<b>${esc(tt('消息里可能有密码或密钥', 'This message may contain a password or key'))}</b><div>${esc(tt(WARN_ZH, WARN_EN))}</div>
      <div class="btn-group"><button class="btn sm" type="button" data-w="0">${esc(tt('返回修改', 'Go back'))}</button>
      <button class="btn sm primary" type="button" data-w="1">${esc(tt('仍然发送', 'Send anyway'))}</button></div>`;
    host.insertBefore(w, host.querySelector('#aidForm'));
    ok = await new Promise(res => w.addEventListener('click', e => { const b = e.target.closest('[data-w]'); if(b) res(b.dataset.w === '1'); }));
    w.remove();
  }else{
    ok = await M.confirmDlg(tt('消息里可能有密码或密钥', 'This message may contain a password or key'), esc(tt(WARN_ZH, WARN_EN)), tt('仍然发送', 'Send anyway'));
  }
  if(ok) warned.add(chat || '-');
  return ok;
}
async function send(text){
  text = String(text || '').trim();
  if(S.files.some(f => !f.id && !f.err)){ M.toast(tt('附件还在上传，请稍候', 'Attachments are still uploading')); return; }
  const files = S.files.filter(f => f.id).map(f => f.id);
  if((!text && !files.length) || S.busy) return;
  if(V.recording) K.stopListening();
  if(text && !await secretCheck(text, S.chat, S.el)) return;
  const ta = S.el.querySelector('#aidText');
  S.busy = true; ta.disabled = true;
  try{
    const page = (document.getElementById('pageTitle') || {}).textContent || '';
    const r = await M.api('/api/ai/ask', {chat_id: S.chat || '', message: text, ctx: '', lang: EN() ? 'en' : 'zh',
      form: describe() || {page, title: page, help: pageHelp(), fields: []}, skip_pending: true, files});
    S.chat = r.chat_id; ta.value = '';
    S.files = []; renderFiles();
    K.arm(S, r.chat_id);
    await refresh();
  }catch(e){ if(e instanceof M.AuthError) return M.handleError(e); M.toast(e.message, 'err'); }
  finally{ S.busy = false; ta.disabled = false; ta.focus(); }
}
function pageHelp(){
  const v = document.querySelector('.view:not([hidden])');
  return v ? helpText(v).slice(0, 2500) : '';
}
async function delChat(){
  if(!S.chat) return;
  try{ await M.api('/api/ai/chats/' + S.chat + '/delete', {}); M.toast(tt('对话和其中的密钥已删除', 'Chat and its secrets deleted')); }
  catch(e){ M.toast(e.message, 'err'); return; }
  S.chat = null; S.data = null; S.applied = {}; render();
}

/* ---------------- 接入：弹窗按钮、悬浮按钮 ---------------- */
function onDialog(d, opt){
  const b = document.getElementById('dlgAi'); if(!b) return;
  const n = d.body.querySelectorAll('input:not([type=hidden]):not([type=checkbox]),select,textarea').length;
  const show = enabled() && opt.ai !== false && n >= 2;
  b.hidden = !show;
  b.onclick = show ? () => open({root: d.body, title: opt.title || '', page: (document.getElementById('pageTitle') || {}).textContent || ''}) : null;
}
function fab(){
  let b = document.getElementById('aidFab');
  if(!b){
    b = document.createElement('button');
    b.id = 'aidFab'; b.type = 'button'; b.className = 'aid-fab';
    b.innerHTML = '✦ <span>AI</span>';
    b.addEventListener('click', () => {
      if(S.el && !S.el.hidden){ close(); return; }
      const v = document.querySelector('.view:not([hidden])');
      const n = v ? v.querySelectorAll('input:not([type=hidden]):not([type=checkbox]),select,textarea').length : 0;
      open(n >= 3 ? {root: v, title: (document.getElementById('pageTitle') || {}).textContent || '', page: (document.getElementById('pageTitle') || {}).textContent || ''} : null);
    });
    document.body.appendChild(b);
  }
  b.title = tt('AI 助手：配置、解释、排障', 'AI assistant: configure, explain, troubleshoot');
  b.hidden = !enabled() || /^#\/ai\b/.test(location.hash) || document.body.classList.contains('login');
}
window.addEventListener('hashchange', () => { if(/^#\/ai\b/.test(location.hash)) close(); fab(); if(S.form && S.form.root && !document.contains(S.form.root)) S.form = null; });
setInterval(fab, 3000);
setTimeout(fab, 800);

M.aiAssist = {open, close, onDialog, scan, apply: (v) => apply(v), secretCheck};
})();
