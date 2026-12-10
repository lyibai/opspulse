/* =====================================================================
 * OpsPulse digital twin display runtime (1.6.2)
 * Shared by the four display layouts (datacenter / production / branch_room / multicloud).
 *
 * Where the site comes from (decided by the page address):
 *   /twin-view/<site id>                 signed-in console: /api/twins/<id> + /api/twins/<id>/data
 *   /twin-view/s/<token>?screen=twin-<id> share link:      /api/share/<token> + /api/share/<token>/data
 *   /static/twinx/<layout>.html?demo=<key>   design preview: /static/twinx/demo/<key>.json (no live data)
 *
 * Site spec (cfg.spec, schema 1.0 of twin_demo_data.json): layout, name_zh/en, subtitle_zh/en, location{tz,...},
 * dims, kpi[], nav[], devices[], alarms[], views[]. A device may carry "obj" (a monitored object ID): its status
 * and CPU / memory / traffic then come from monitoring instead of the built-in simulation.
 *
 * Language and theme: localStorage twin_lang (zh|en) and twin_theme (dark|light); switching language reloads the
 * page, switching theme does not rebuild the 3D scene (layouts listen to the "twinx-theme" event).
 * ===================================================================== */
export const LANG = (() => { try { return localStorage.getItem('twin_lang') === 'en' ? 'en' : 'zh'; } catch (e) { return 'zh'; } })();
export let THEME = (() => { try { return localStorage.getItem('twin_theme') === 'light' ? 'light' : 'dark'; } catch (e) { return 'dark'; } })();
document.documentElement.dataset.theme = THEME;
document.documentElement.lang = LANG === 'en' ? 'en' : 'zh-CN';

const path = location.pathname;
const qs = new URLSearchParams(location.search);
const mShare = path.match(/^\/twin-view\/s\/([A-Za-z0-9_-]{20,64})/);
const mSite = path.match(/^\/twin-view\/([a-z0-9]{2,20})\/?$/);
export const SOURCE = mShare ? { kind: 'share', token: mShare[1], screen: qs.get('screen') || '' }
  : mSite ? { kind: 'site', id: mSite[1] } : { kind: 'demo', key: qs.get('demo') || '' };
export const EMBED = qs.get('embed') === '1';             // inside the console / big-screen page: no own exit button

async function getJSON(url) {
  const r = await fetch(url, { credentials: 'same-origin', headers: { 'X-Requested-With': 'monitor' } });
  let body = null;
  try { body = await r.json(); } catch (e) { body = null; }
  if (!r.ok) { const e = new Error((body && body.error) || ('HTTP ' + r.status)); e.status = r.status; e.body = body; throw e; }
  return body;
}

function fail(msg) {
  document.body.innerHTML = `<div style="position:fixed;inset:0;display:grid;place-items:center;background:#050a11;color:#6d8aa3;font:13px/2 system-ui,sans-serif;text-align:center">
    <div><div style="color:#22d3ee;font-size:15px;margin-bottom:6px">${LANG === 'en' ? 'Digital twin unavailable' : '数字孪生无法打开'}</div>${String(msg).replace(/[<>&]/g, '')}</div></div>`;
  throw new Error(msg);
}

/* ---------------- load the site ---------------- */
let site = null, liveUrl = null, siteName = '';
try {
  if (SOURCE.kind === 'site') {
    const r = await getJSON('/api/twins/' + SOURCE.id);
    site = (r.site && r.site.cfg && r.site.cfg.spec) || null;
    siteName = r.site && r.site.name;
    liveUrl = '/api/twins/' + SOURCE.id + '/data';
  } else if (SOURCE.kind === 'share') {
    const r = await getJSON('/api/share/' + SOURCE.token);
    if (r.need_password) { location.href = '/s/' + SOURCE.token; throw new Error('locked'); }
    const sc = (r.screens || []).find((x) => x.id === SOURCE.screen) || (r.screens || []).find((x) => x.cfg && x.cfg.site && x.cfg.site.spec);
    site = sc && sc.cfg && sc.cfg.site && sc.cfg.site.spec;
    siteName = sc && sc.name;
    if (sc) liveUrl = '/api/share/' + SOURCE.token + '/data?screen=' + encodeURIComponent(sc.id);
  } else if (SOURCE.key && /^[a-z0-9-]{2,40}$/.test(SOURCE.key)) {
    site = await getJSON('/static/twinx/demo/' + SOURCE.key + '.json');
  }
} catch (e) {
  if (e.status === 401) { location.href = '/#/twin'; }
  fail(e.message);
}
if (!site) fail(LANG === 'en' ? 'This site has no display layout.' : '这个站点没有设置展示布局。');
export const SITE = site;
export const SITE_NAME = siteName;

/* ---------------- language ---------------- */
const COMMON = {
  '星期日': 'Sun', '星期一': 'Mon', '星期二': 'Tue', '星期三': 'Wed', '星期四': 'Thu', '星期五': 'Fri', '星期六': 'Sat',
  '正常': 'Normal', '注意': 'Warning', '异常': 'Fault', '离线': 'Offline', '条': '', '台': '',
};
export function makeZh(dict) {
  const all = Object.assign({}, COMMON, dict || {}, (SITE && SITE.i18n) || {});
  const keys = Object.keys(all).filter((k) => k).sort((a, b) => b.length - a.length);
  return function zh(s) {
    if (LANG !== 'en' || typeof s !== 'string' || !s) return s;
    if (all[s] !== undefined) return all[s];                  /* whole string first */
    let out = s;
    for (const k of keys) { if (out.indexOf(k) >= 0) out = out.split(k).join(all[k]); }
    return out;
  };
}
/* bilingual field: pick(obj, 'role') -> role_en / role_zh */
export function pick(o, f) {
  if (!o) return '';
  if (LANG === 'en') return o[f + '_en'] != null ? o[f + '_en'] : (o[f + '_zh'] != null ? o[f + '_zh'] : (o[f] || ''));
  return o[f + '_zh'] != null ? o[f + '_zh'] : (o[f] != null ? o[f] : (o[f + '_en'] || ''));
}
export const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

/* ---------------- time in the site's city ---------------- */
const TZ = (SITE.location && SITE.location.tz) || 'UTC';
const WD_ZH = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'];
const WD_EN = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
export function cityNow(d = new Date()) {
  let parts;
  try {
    parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', weekday: 'short', hour12: false }).formatToParts(d).map((p) => [p.type, p.value]));
  } catch (e) { return cityNowFallback(d); }
  const wd = WD_EN.indexOf(parts.weekday);
  const hh = parts.hour === '24' ? '00' : parts.hour;
  return { time: `${hh}:${parts.minute}:${parts.second}`, hm: `${hh}:${parts.minute}`,
    date: `${parts.year}-${parts.month}-${parts.day} ${LANG === 'en' ? WD_EN[wd] : WD_ZH[wd]}` };
}
function cityNowFallback(d) {
  const p = (n) => String(n).padStart(2, '0');
  return { time: `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`, hm: `${p(d.getHours())}:${p(d.getMinutes())}`,
    date: `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${LANG === 'en' ? WD_EN[d.getDay()] : WD_ZH[d.getDay()]}` };
}
export function hmAgo(sec) { return cityNow(new Date(Date.now() - sec * 1000)).hm; }

/* ---------------- theme ---------------- */
export const THEMES = {
  dark: { bg: 0x050a11, fog: 0x050a11, amb: 1.0 },
  light: { bg: 0xeaf1f8, fog: 0xeaf1f8, amb: 1.5 },
};
export function setTheme(t) {
  THEME = t === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = THEME;
  try { localStorage.setItem('twin_theme', THEME); } catch (e) { /* private mode */ }
  window.dispatchEvent(new CustomEvent('twinx-theme', { detail: THEME }));
}

/* header buttons (language / theme / back), title */
export function wireHeader(zh) {
  const langBtn = document.getElementById('langBtn');
  if (langBtn) {
    langBtn.textContent = LANG === 'en' ? '中文' : 'EN';
    langBtn.title = LANG === 'en' ? '切换到中文' : 'Switch to English';
    langBtn.onclick = () => { try { localStorage.setItem('twin_lang', LANG === 'en' ? 'zh' : 'en'); } catch (e) { /* ignore */ } location.reload(); };
    const tb = document.createElement('button');
    tb.id = 'themeBtn';
    tb.className = langBtn.className;
    const label = () => { tb.textContent = THEME === 'light' ? (LANG === 'en' ? 'DARK' : '深色') : (LANG === 'en' ? 'LIGHT' : '浅色');
      tb.title = THEME === 'light' ? (LANG === 'en' ? 'Dark theme' : '切换到深色') : (LANG === 'en' ? 'Light glass theme' : '切换到浅色玻璃'); };
    label();
    tb.onclick = () => { setTheme(THEME === 'light' ? 'dark' : 'light'); label(); };
    langBtn.after(tb);
    if (!EMBED && SOURCE.kind === 'site') {
      const back = document.createElement('a');
      back.href = '/#/twin?site=' + SOURCE.id;
      back.className = langBtn.className;
      back.style.textDecoration = 'none';
      back.textContent = LANG === 'en' ? 'CONSOLE' : '控制台';
      back.title = LANG === 'en' ? 'Back to the console' : '返回控制台';
      tb.after(back);
    }
  }
  const name = pick(SITE, 'name') || SITE_NAME || '';
  document.title = name + (LANG === 'en' ? ' · Digital Twin' : ' · 数字孪生');
  return name;
}

/* translate static text once (skips script / style / canvas / data-i18n-skip) */
export function translateAll(zh) {
  if (LANG !== 'en' || !document.body) return;
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n) {
      const p = n.parentElement;
      if (!p || p.closest('[data-i18n-skip]')) return NodeFilter.FILTER_REJECT;
      const tag = p.tagName;
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'TEXTAREA' || tag === 'CANVAS') return NodeFilter.FILTER_REJECT;
      return (n.nodeValue && n.nodeValue.trim()) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    }
  });
  const arr = [];
  while (w.nextNode()) arr.push(w.currentNode);
  arr.forEach((n) => { const o = zh(n.nodeValue); if (o !== n.nodeValue) n.nodeValue = o; });
  document.querySelectorAll('[title]').forEach((el) => { const o = zh(el.title); if (o !== el.title) el.title = o; });
}

/* ---------------- live monitoring ----------------
 * onLive(fn): fn({obj id: {st, cpu, mem, disk, rx, tx, name, alerts}}) every 15 s for devices with "obj".
 * Status mapping: ok -> ok, warn -> warn, crit -> err, offline -> off, maint / pending -> keep. */
export const LIVE = { objects: {}, ts: 0, ok: false };
const liveSubs = [];
export function onLive(fn) { liveSubs.push(fn); if (LIVE.ok) fn(LIVE.objects); }
export function liveStatus(st, fallback) {
  return st === 'crit' ? 'err' : st === 'warn' ? 'warn' : st === 'offline' ? 'off' : st === 'ok' ? 'ok' : fallback;
}
const linked = (SITE.devices || []).some((d) => d.obj || (d.hosts || []).some((h) => h && h.obj));   /* 1.6.2: cloud hosts */
async function pollLive() {
  if (!liveUrl || !linked) return;
  try {
    const d = await getJSON(liveUrl);
    LIVE.objects = d.objects || {};
    LIVE.ts = d.ts || 0;
    LIVE.ok = true;
    liveSubs.forEach((fn) => { try { fn(LIVE.objects); } catch (e) { console.warn(e); } });
  } catch (e) { /* keep the last values */ }
}
if (liveUrl && linked) { pollLive(); setInterval(pollLive, 15000); }

/* apply live values to a layout's device record (rec has .obj; layouts call this inside their 2.5 s update) */
export function overlay(rec) {
  if (!rec || !rec.obj) return false;
  const o = LIVE.objects[rec.obj];
  if (!o) return false;
  rec.status = liveStatus(o.st, rec.status);
  if (typeof o.cpu === 'number') { rec.base = o.cpu; if (rec.cpu == null) rec.cpu = o.cpu; }
  if (typeof o.mem === 'number') { rec.memBase = o.mem; if (rec.mem == null) rec.mem = o.mem; }
  rec.live = o;
  return true;
}

/* alarms: site alarms + alerts of linked objects (live first) */
export function alarmsNow() {
  const out = [];
  (SITE.devices || []).forEach((d) => {
    const o = d.obj && LIVE.objects[d.obj];
    if (!o) return;
    (o.alerts || []).forEach((a) => out.push({ lv: a.lv === 'crit' ? 'err' : 'warn', src: d.id, zone: pick(d, 'role'), msg: a.t, ago: 30, live: true }));
  });
  (SITE.alarms || []).forEach((a) => out.push({ lv: a.level, src: a.src, zone: pick(a, 'zone'), msg: pick(a, 'msg'), ago: a.ago_s || 60 }));
  return out;
}

/* a monitored item value of a linked object, by (part of) the item name: liveNum('bne-ups01', '输出负载', 'load') */
export function liveNum(obj, ...names) {
  const o = obj && LIVE.objects[obj];
  if (!o || !Array.isArray(o.items)) return null;
  for (const n of names) {
    const it = o.items.find((x) => x && typeof x.n === 'string' && x.n.indexOf(n) >= 0);
    if (it) { const v = parseFloat(String(it.v).replace(/,/g, '')); if (v === v) return v; }
  }
  return null;
}

export function devOf(key) { return (SITE.devices || []).find((d) => d.key === key) || null; }
export function devsOf(kind) { return (SITE.devices || []).filter((d) => d.kind === kind); }
export function kpi(key) { return (SITE.kpi || []).find((k) => k.key === key) || null; }
