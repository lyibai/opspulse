'use strict';
/* =====================================================================
 * 2.50.1 AI 共用能力：语音输入、朗读、附件上传
 *   AI 对话页（ai.js）和每页右下角的“✦ AI”抽屉（aiassist.js）共用这一份实现，两边能力与行为一致。
 *   语音用浏览器自带的 Web Speech API（不采集、不上传音频）；附件分片上传到 /api/ai/files，与对话页相同。
 * ===================================================================== */
(function(){
const M = window.Mon;
const esc = s => M.esc(s);
const L = () => (window.I18N && window.I18N.lang) || 'zh';
const tt = (zh, en) => L() === 'en' ? en : zh;

const SVG = {
  mic: '<svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="2.5" width="6" height="11" rx="3"/><path d="M4.5 9.2a5.5 5.5 0 0 0 11 0M10 14.7V18m-3 0h6"/></svg>',
  spk: '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8v4h3l4 3V5L7 8H4z"/><path d="M14 7.5a3.6 3.6 0 0 1 0 5"/></svg>',
  spkOff: '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8v4h3l4 3V5L7 8H4z"/><path d="M14 8l4 4m0-4l-4 4"/></svg>',
  clip: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M13.5 7.5l-5.6 5.6a3.3 3.3 0 01-4.7-4.7l5.9-5.9a2.2 2.2 0 013.1 3.1L6.4 11.4a1.1 1.1 0 01-1.6-1.6l5.3-5.3"/></svg>'
};

/* ---------------- 语音 ---------------- */
const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
const V = {rec: null, recording: false, onRec: null, speaking: false, speakKey: '', gen: 0,
  stt: !!SR, tts: 'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window,
  auto: (function(){ try{ return localStorage.getItem('mon_ai_autospeak') === '1'; }catch(e){ return false; } })(),
  autoFns: []};
function voiceLang(){ return L() === 'en' ? 'en-AU' : 'zh-CN'; }
function plainText(t){
  return String(t || '').replace(/```[\s\S]*?```/g, ' ').replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1').replace(/^\s*#{1,6}\s+/gm, '').replace(/^\s*[*-+•]\s+/gm, '')
    .replace(/\|/g, ' ').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\s+/g, ' ').trim();
}
const keyOf = t => plainText(t).slice(0, 120);
/* 朗读按钮 .ai-speak 放在一条回复里（.ai-msg 或 .aid-msg）；朗读的是完整回复：
   .ai-long-full（对话页长回复）、[data-speak-src]（抽屉）或 .ai-md */
function textOf(btn){
  const node = btn && btn.closest('.ai-msg,.aid-msg');
  const t = node && (node.querySelector('.ai-long-full') || node.querySelector('[data-speak-src]') || node.querySelector('.ai-md'));
  return t ? t.textContent : '';
}
function setSpeakBtn(b, on){
  b.classList.toggle('on', on);
  b.setAttribute('aria-label', on ? tt('停止朗读', 'Stop reading') : tt('朗读', 'Read aloud'));
  b.title = b.getAttribute('aria-label');
}
function clearSpeakUI(){
  V.speaking = false; V.speakKey = '';
  document.querySelectorAll('.ai-speak.on').forEach(b => setSpeakBtn(b, false));
}
function markSpeakUI(){
  if(!V.speaking) return;
  document.querySelectorAll('.ai-speak').forEach(b => { if(keyOf(textOf(b)) === V.speakKey) setSpeakBtn(b, true); });
}
function stopSpeak(){ V.gen++; if(V.tts) try{ window.speechSynthesis.cancel(); }catch(e){} clearSpeakUI(); }
function pickVoice(lang){
  try{
    const vs = window.speechSynthesis.getVoices() || [], pre = String(lang || '').slice(0, 2).toLowerCase();
    return vs.find(v => v.lang === lang) || vs.find(v => String(v.lang || '').toLowerCase().slice(0, 2) === pre) || null;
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
function speak(text){
  if(!V.tts){ M.toast(tt('当前浏览器不支持语音朗读', 'Speech playback is not supported in this browser'), 'err'); return; }
  const txt = plainText(text).slice(0, 12000); if(!txt) return;
  const parts = speechChunks(txt); if(!parts.length) return;
  stopSpeak();
  const gen = ++V.gen;
  V.speaking = true; V.speakKey = txt.slice(0, 120);
  let i = 0, started = false;
  const next = () => {
    if(!V.speaking || gen !== V.gen) return;
    if(i >= parts.length){ clearSpeakUI(); return; }
    try{
      const u = new SpeechSynthesisUtterance(parts[i++]);
      u.lang = voiceLang(); u.rate = 1; u.pitch = 1;
      const v = pickVoice(u.lang); if(v) u.voice = v;
      u.onstart = () => { if(gen === V.gen) started = true; };
      u.onend = () => { if(gen === V.gen) next(); };
      u.onerror = ev => { if(gen !== V.gen || (ev && (ev.error === 'canceled' || ev.error === 'interrupted'))) return; clearSpeakUI(); };
      window.speechSynthesis.speak(u);
    }catch(e){ clearSpeakUI(); M.toast(e.message, 'err'); }
  };
  const start = () => {
    try{ window.speechSynthesis.resume(); }catch(e){}
    next(); markSpeakUI();
    setTimeout(() => { if(V.speaking && !started && !window.speechSynthesis.speaking && !window.speechSynthesis.pending){
      clearSpeakUI(); M.toast(tt('浏览器没有开始朗读，请检查系统语音和静音设置', 'The browser did not start reading; check the system voice and silent mode'), 'err');
    } }, 1500);
  };
  if(!(window.speechSynthesis.getVoices() || []).length && 'onvoiceschanged' in window.speechSynthesis){
    let fired = false;
    const h = () => { if(fired) return; fired = true; try{ window.speechSynthesis.onvoiceschanged = null; }catch(e){} start(); };
    try{ window.speechSynthesis.onvoiceschanged = h; }catch(e){}
    setTimeout(h, 600);
  }else start();
}
function speakButton(btn){
  if(V.speaking && btn.classList.contains('on')){ stopSpeak(); return; }
  speak(textOf(btn));
}
function lastAnswer(data){
  const items = (data && data.items) || [];
  for(let i = items.length - 1; i >= 0; i--) if(items[i].t === 'ai' && items[i].text && !items[i].partial) return items[i].text;
  return '';
}
/* 自动朗读：发送后 arm(holder, 对话 id)；每次刷新调用 autoSpeak(holder, data)，这条对话的回复完成（idle）时读一次最新回复 */
function arm(holder, chatId){ holder.armed = chatId || true; }
function autoSpeak(holder, data){
  if(!holder.armed || !data || data.status === 'running') return;
  if(holder.armed !== true && data.id && data.id !== holder.armed) return;
  holder.armed = false;
  if(!V.auto || !V.tts || data.status !== 'idle') return;
  const last = lastAnswer(data);
  if(!last || holder.lastAuto === keyOf(last)) return;
  holder.lastAuto = keyOf(last); speak(last);
}
function setAuto(on, latest){
  V.auto = !!on;
  try{ localStorage.setItem('mon_ai_autospeak', V.auto ? '1' : '0'); }catch(e){}
  V.autoFns.forEach(f => { try{ f(); }catch(e){} });
  if(V.auto){
    if(latest) speak(latest);
    else M.toast(tt('已开启：新回复自动朗读', 'On: new replies are read aloud'));
  }else{
    stopSpeak();
    M.toast(tt('已关闭自动朗读', 'Auto-read off'));
  }
}
function autoButton(b){
  b.classList.toggle('on', V.auto); b.innerHTML = V.auto ? SVG.spk : SVG.spkOff;
  b.setAttribute('aria-label', V.auto ? tt('自动朗读：开', 'Auto-read on') : tt('自动朗读：关', 'Auto-read off')); b.title = b.getAttribute('aria-label');
}
function micButton(b){
  b.classList.toggle('rec', V.recording && V.rec && V.rec._btn === b);
  const on = b.classList.contains('rec');
  b.setAttribute('aria-label', on ? tt('停止录音', 'Stop listening') : tt('语音输入', 'Voice input')); b.title = b.getAttribute('aria-label');
}
function stopListening(){
  if(V.rec){ try{ V.rec.stop(); }catch(e){} }
  V.recording = false; if(V.onRec) V.onRec();
}
/* 语音输入到 textarea；btn 是对应的话筒按钮，onState 在开始 / 结束时调用（用来刷新按钮） */
function listen(ta, btn, onState){
  if(!V.stt){ M.toast(tt('当前浏览器不支持语音输入，请用 Chrome / Edge 并通过 HTTPS 打开', 'Speech input needs Chrome / Edge over HTTPS'), 'err'); return; }
  if(V.recording){ const same = V.rec && V.rec._btn === btn; stopListening(); if(same) return; }
  if(!ta || ta.disabled) return;
  try{
    const r = new SR(); V.rec = r; r._btn = btn; V.onRec = onState || null;
    r.lang = voiceLang(); r.continuous = false; r.interimResults = true; r.maxAlternatives = 1;
    let final = '', interim = '';
    r.onstart = () => { V.recording = true; if(V.onRec) V.onRec(); };
    r.onresult = ev => {
      final = ''; interim = '';
      for(let i = 0; i < ev.results.length; i++){ const x = ev.results[i]; if(x.isFinal) final += x[0].transcript; else interim += x[0].transcript; }
      ta.value = (final + interim).trim();
      ta.dispatchEvent(new Event('input', {bubbles: true}));
    };
    r.onerror = ev => {
      if(ev.error === 'not-allowed' || ev.error === 'service-not-allowed') M.toast(tt('麦克风权限被拒绝，请在浏览器地址栏允许麦克风', 'Microphone permission denied; allow it in the address bar'), 'err');
      else if(ev.error !== 'aborted') M.toast(tt('语音识别失败：', 'Speech recognition failed: ') + ev.error, 'err');
    };
    r.onend = () => { const cb = V.onRec; V.recording = false; V.rec = null; if(cb) cb(); };
    r.start();
  }catch(e){ V.recording = false; V.rec = null; M.toast(e.message, 'err'); if(onState) onState(); }
}

/* ---------------- 附件 ---------------- */
const MAX_FILES = 5, MAX_SIZE = 10 * 1024 * 1024, PIECE = 600 * 1024, IMG_MAX = 1600;
const META = {accept: '', vision: false, loaded: false};
async function meta(){
  if(META.loaded) return META;
  try{ const r = await M.api('/api/ai/chats'); setMeta(r); }catch(e){}
  return META;
}
function setMeta(r){ if(r){ META.accept = r.accept || ''; META.vision = !!r.vision; META.loaded = true; } }
function fmtSize(n){ return n < 1024 ? n + ' B' : n < 1048576 ? Math.round(n / 1024) + ' KB' : (n / 1048576).toFixed(1) + ' MB'; }
function filesHtml(files){
  return files.map(f => `<span class="ai-fchip ${f.err ? 'err' : f.id ? '' : 'busy'}" title="${esc(f.err || f.note || '')}">
      ${f.thumb ? `<img src="${f.thumb}" alt="">` : `<i class="ai-fic">${esc((f.name.split('.').pop() || 'file').slice(0, 4).toUpperCase())}</i>`}
      <span class="ai-fname" data-i18n-skip>${esc(f.name)}</span>
      <span class="ai-fmeta">${f.err ? esc(f.err) : f.id ? fmtSize(f.size) + (f.note ? ' · ⚠' : '') : (f.pct || 0) + '%'}</span>
      <button type="button" data-rmfile="${f.key}" aria-label="${esc(tt('移除', 'Remove'))}" title="${esc(tt('移除', 'Remove'))}">×</button></span>`).join('') +
    (files.some(f => f.kind === 'image') && META.loaded && !META.vision ? `<span class="ai-fwarn">${esc(tt('当前模型不能看图片：管理员可在 AI 助手设置里改用支持图片的模型', 'The current model cannot view pictures; an administrator can switch to a vision model in the AI assistant settings'))}</span>` : '');
}
function readAs(file, how){
  return new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = () => no(new Error(tt('读取文件失败', 'Could not read the file'))); r[how](file); });
}
async function shrinkImage(file){
  if(!/^image\/(png|jpeg|webp)$/.test(file.type)) return file;
  const url = await readAs(file, 'readAsDataURL');
  const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = no; i.src = url; });
  const k = Math.min(1, IMG_MAX / Math.max(img.naturalWidth, img.naturalHeight));
  if(k >= 1 && file.size <= 1.5 * 1048576) return file;
  const c = document.createElement('canvas'); c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(img, 0, 0, c.width, c.height);
  const blob = await new Promise(ok => c.toBlob(ok, 'image/jpeg', 0.85));
  return blob ? new File([blob], file.name.replace(/\.\w+$/, '') + '.jpg', {type: 'image/jpeg'}) : file;
}
function b64(buf){
  let s = ''; const a = new Uint8Array(buf);
  for(let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000));
  return btoa(s);
}
/* 把文件加入 files（数组，原地修改）并逐个上传；render() 在每次进度变化时调用 */
async function addFiles(list, files, render){
  for(const raw of list){
    if(files.length >= MAX_FILES){ M.toast(tt(`一次最多 ${MAX_FILES} 个附件`, `At most ${MAX_FILES} attachments`), 'err'); break; }
    const f = {key: Math.random().toString(36).slice(2), name: raw.name || 'file', size: raw.size, pct: 0,
               kind: /^image\//.test(raw.type) ? 'image' : 'doc'};
    files.push(f); render();
    try{
      if(raw.size > MAX_SIZE) throw new Error(tt('文件不能超过 10 MB', 'Files cannot exceed 10 MB'));
      const file = f.kind === 'image' ? await shrinkImage(raw) : raw;
      if(f.kind === 'image') f.thumb = await readAs(file, 'readAsDataURL');
      f.name = file.name; f.size = file.size;
      const buf = await readAs(file, 'readAsArrayBuffer');
      let id = '', res = null;
      for(let off = 0; off < buf.byteLength || off === 0; off += PIECE){
        res = await M.api('/api/ai/files', {id, name: file.name, size: buf.byteLength, offset: off, data: b64(buf.slice(off, off + PIECE)), lang: L()});
        id = res.id; f.pct = Math.min(99, Math.round((off + PIECE) / buf.byteLength * 100)); render();
        if(res.done) break;
      }
      Object.assign(f, {id: res.id, kind: res.kind, size: res.size, note: res.note || ''});
      if(f.note) M.toast(f.name + '：' + f.note);
    }catch(e){
      if(e instanceof M.AuthError){ M.handleError(e); return; }
      f.err = e.message;
    }
    render();
  }
}
/* 剪贴板里的截图没有文件名时补一个 */
function pasted(e){
  const fs = [...(e.clipboardData && e.clipboardData.files || [])];
  return fs.map((f, i) => f.name && f.name !== 'image.png' ? f : new File([f], `截图-${Date.now()}${i ? '-' + i : ''}.png`, {type: f.type}));
}

M.aiKit = {
  SVG, voice: V, plainText, speak, stopSpeak, speakButton, markSpeakUI, clearSpeakUI, arm, autoSpeak, setAuto, autoButton,
  micButton, listen, stopListening, lastAnswer,
  MAX_FILES, meta, setMeta, filesHtml, addFiles, pasted, fmtSize
};
})();
