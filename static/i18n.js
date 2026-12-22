/* =====================================================================
 * 界面语言（中文 / English） · v2.6
 *
 * 页面源码保持中文；选择 English 时，在浏览器里把显示出来的中文换成英文：
 *   1) 整段文字完全匹配词典（static/lang-en.js，由 i18n/en.tsv 生成）
 *   2) 带数字 / 名称的句子按模板匹配（%s %d）
 *   3) 仍未匹配的，按词典中的短语逐段替换；整句不能全部译出时保留中文原文
 * 新渲染的内容由 MutationObserver 自动翻译，所以 app.js / admin.js 不需要逐处改动。
 * 不翻译：终端、日志 / 代码块（pre、code、.mono）、AI 回答正文、标了 data-i18n-skip 的元素；写了 data-en 的元素直接用其中的英文。
 * 语言保存在浏览器（localStorage）和账号上（/api/me/lang）。
 * ===================================================================== */
(function(){
'use strict';
const KEY = 'monitor_lang';
const CJK = /[㐀-鿿！-～、-】“”]/;
const HAN = /[㐀-鿿]/;
function pick(){
  let v = '';
  try{ v = localStorage.getItem(KEY) || ''; }catch(e){}
  return v === 'en' ? 'en' : 'zh';            // 默认中文（与升级前一致）；选过的语言保存在浏览器和账号上
}
const I18N = window.I18N = {lang: pick(), ready: false};
document.documentElement.lang = I18N.lang === 'en' ? 'en' : 'zh-CN';

/* ---------------- 词典与模板 ---------------- */
let D = {}, TPL = [], PART = null, PARTMAP = {};
const cache = new Map();
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function load(){
  const src = window.I18N_EN || {d:{}, t:[]};
  D = src.d || {};
  TPL = (src.t || []).map(([zh, en])=>{
    const parts = zh.split(/(%[sd])/);
    let re = '^';
    parts.forEach(p=>{ re += p === '%s' ? '(.+?)' : p === '%d' ? '(-?\\d+)' : reEsc(p); });
    return {re: new RegExp(re + '$'), en};
  });
  // 逐段替换用的短语：至少两个字、英文非空；长的优先
  const keys = Object.keys(D).filter(k=>HAN.test(k) && [...k].length >= 2 && D[k] !== '').sort((a,b)=>b.length - a.length);
  keys.forEach(k=>{ PARTMAP[k] = D[k]; });
  PART = keys.length ? new RegExp(keys.map(reEsc).join('|'), 'g') : null;
}
function fill(t, m){ let i = 0; return t.en.replace(/%[sd]/g, ()=>tr(m[++i] || '')); }
const PUNCT = {'：':': ', '，':', ', '；':'; ', '。':'. ', '、':', ', '（':' (', '）':')', '“':'"', '”':'"', '！':'! ', '？':'? ', '～':'~', '　':' '};
function partial(s){
  let out = s;
  if(PART){
    out = s.replace(PART, (k, off, all)=>{
      let en = PARTMAP[k];
      const prev = all[off-1], next = all[off + k.length];
      if(prev && /[A-Za-z0-9)\]%]/.test(prev) && /^[A-Za-z0-9(]/.test(en)) en = ' ' + en;
      if(next && /[A-Za-z0-9(]/.test(next) && /[A-Za-z0-9)]$/.test(en)) en = en + ' ';
      return en;
    });
  }
  // 只有整句都能译出时才用逐段替换的结果；否则保留原文（避免把服务器名等数据译成中英混杂）
  if(HAN.test(out)) return s;
  return out.replace(/[：，；。、（）“”！？～　]/g, c=>PUNCT[c]).replace(/ {2,}/g, ' ').replace(/ ([,.;:)])/g, '$1').trim();
}
function tr(s){
  if(!s || !CJK.test(s)) return s;
  const hit = cache.get(s);
  if(hit !== undefined) return hit;
  const lead = s.match(/^\s*/)[0], trail = s.match(/\s*$/)[0], core = s.trim();
  let r = D[core];
  if(r === undefined && /\s{2,}|\n/.test(core)) r = D[core.replace(/\s+/g, ' ')];   // 2.52.1：HTML 里换行缩进的长段落
  if(r === undefined){
    for(const t of TPL){ const m = core.match(t.re); if(m){ r = fill(t, m); break; } }
  }
  if(r === undefined) r = partial(core);
  r = lead + r + trail;
  if(cache.size > 5000) cache.clear();
  cache.set(s, r);
  return r;
}
I18N.t = s => I18N.lang === 'en' ? tr(String(s == null ? '' : s)) : s;

/* ---------------- DOM 翻译 ---------------- */
const ATTRS = ['placeholder', 'title', 'aria-label', 'data-l', 'alt'];
const SKIP = 'script,style,pre,code,textarea,.mono,.xterm,.term-wrap,[data-i18n-skip],.ai-md';
function skipped(el){ return !!(el && el.closest && el.closest(SKIP)); }
function doText(n){
  const v = n.nodeValue;
  // 2.52.1：同一个中文词在不同位置译法不同时（如侧栏分组“系统”与表格列“系统 / OS”），父元素写 data-en 指定英文
  const p = n.parentElement;
  if(p && p.dataset && p.dataset.en && v && CJK.test(v)){ n.nodeValue = p.dataset.en; return; }
  if(!v || !CJK.test(v) || skipped(n.parentElement)) return;
  const r = tr(v);
  if(r !== v) n.nodeValue = r;
}
function doAttrs(el){
  if(skipped(el)) return;
  for(const a of ATTRS){
    const v = el.getAttribute(a);
    if(v && CJK.test(v)){ const r = tr(v); if(r !== v) el.setAttribute(a, r); }
  }
}
function walk(root){
  if(root.nodeType === 3){ doText(root); return; }
  if(root.nodeType !== 1 && root.nodeType !== 9 && root.nodeType !== 11) return;
  if(root.nodeType === 1){ if(skipped(root)) return; doAttrs(root); }
  const w = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
    acceptNode: n => n.nodeType === 1 && n.matches(SKIP) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT});
  let n;
  while((n = w.nextNode())){ if(n.nodeType === 3) doText(n); else doAttrs(n); }
}
I18N.apply = walk;

function start(){
  if(I18N.lang !== 'en') return;
  load();
  const mo = new MutationObserver(list=>{
    for(const m of list){
      if(m.type === 'characterData') doText(m.target);
      else if(m.type === 'attributes') doAttrs(m.target);
      else m.addedNodes.forEach(walk);
    }
  });
  mo.observe(document.documentElement, {subtree:true, childList:true, characterData:true, attributes:true, attributeFilter: ATTRS});
  walk(document.documentElement);
  I18N.ready = true;
}

/* ---------------- 切换 ---------------- */
I18N.set = async function(lang, persist){
  if(lang !== 'zh' && lang !== 'en') return;
  try{ localStorage.setItem(KEY, lang); }catch(e){}
  if(persist){
    try{ await fetch('/api/me/lang', {method:'POST', credentials:'same-origin', cache:'no-store',
      headers:{'X-Requested-With':'monitor', 'Content-Type':'application/json'}, body: JSON.stringify({lang})}); }catch(e){}
  }
  if(lang !== I18N.lang) location.reload();
};
/* 语言切换按钮：<button data-lang-toggle> —— 显示另一种语言的名字 */
document.addEventListener('click', e=>{
  const b = e.target.closest('[data-lang-toggle]');
  if(!b) return;
  e.preventDefault();
  I18N.set(I18N.lang === 'en' ? 'zh' : 'en', !!(window.Mon && window.Mon.ME && window.Mon.ME.username));
});

function labelToggles(){
  document.querySelectorAll('[data-lang-toggle]').forEach(b=>{ b.textContent = I18N.lang === 'en' ? '中文' : 'EN'; });
}
if(document.readyState === 'loading') document.addEventListener('DOMContentLoaded', labelToggles); else labelToggles();

start();
})();
