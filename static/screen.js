'use strict';
/* =====================================================================
 * 运行状态监控中心 · 大屏渲染与拖拽编辑（1.4.0，无第三方依赖）
 *   /screen/<id>           登录后查看（管理员加 ?edit=1 进入拖拽编辑）
 *   /s/<token>             分享链接（可设访问密码；多块大屏可轮播）
 *   ?theme=cyan|violet|emerald|amber|glacier  固定色系    ?rotate=秒  轮播
 * 组件数据来自 /api/screens/<id>/data 或 /api/share/<token>/data，图表全部用 SVG 绘制。
 * ===================================================================== */
(function(){
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pad2 = n => String(n).padStart(2, '0');
const COLS = 24;
const THEMES = ['cyan','violet','emerald','amber','glacier'];
const SWATCH = {cyan:'#00e5ff', violet:'#b27cff', emerald:'#00e88f', amber:'#ffa53a', glacier:'#1a73e8'};
const THEME_NAME = {cyan:'深空青蓝', violet:'赛博紫青', emerald:'矩阵绿', amber:'琥珀暖调', glacier:'冰川浅蓝'};
const DEF_TITLE = 'IT 信息系统运行状态监控中心';
const Q = new URLSearchParams(location.search);
const app = $('#app');

let MODE = 'user', TOKEN = '', SID = '';
/* 1.6.2：固定文字在源头分语言（tt），用户数据（对象名、工单标题、人名）放进 data-i18n-skip，其余由 i18n.js 翻译 */
const EN = !!(window.I18N && window.I18N.lang === 'en');
const tt = (zh, en) => EN ? en : zh;
const sk = v => `<span data-i18n-skip>${esc(v)}</span>`;
(function(){
  const p = location.pathname; let m;
  if((m = p.match(/^\/s\/([A-Za-z0-9_-]{20,64})\/?$/))){ MODE = 'share'; TOKEN = m[1]; }
  else SID = ((p.match(/^\/screen\/([a-z0-9-]{2,32})\/?$/) || [])[1]) || '';
})();

const S = {screens:[], idx:0, cfg:null, br:{}, cat:{}, catList:[], help:'', data:null, canEdit:false, editing:false, sel:null,
  dirty:false, undo:[], timer:0, rot:0, share:null, panel:'screen', last:0, err:''};

/* ------------------------------------------------------------------ 工具 */
async function api(path, body){
  const o = {credentials:'same-origin', cache:'no-store', headers:{'X-Requested-With':'monitor'}};
  if(body !== undefined){ o.method = 'POST'; o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
  const r = await fetch(path, o);
  let d = null; try{ d = await r.json(); }catch(e){}
  if(!r.ok){ const e = new Error((d && d.error) || ('HTTP ' + r.status)); e.status = r.status; e.data = d; throw e; }
  return d;
}
function toast(msg, err){
  const t = document.createElement('div'); t.className = 'toast' + (err ? ' err' : ''); t.textContent = msg;
  $('#toasts').appendChild(t); setTimeout(() => t.remove(), err ? 6000 : 3000);
}
const num = v => v != null && Number.isFinite(+v);
const avg = a => { const v = a.filter(num).map(Number); return v.length ? v.reduce((x, y) => x + y, 0) / v.length : null; };
const sum = a => a.filter(num).reduce((x, y) => x + +y, 0);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
function fmtN(v, d){ if(!num(v)) return '--'; v = +v; return d == null ? (Math.abs(v) >= 100 ? Math.round(v).toLocaleString() : String(+v.toFixed(1))) : v.toFixed(d); }
function fmtBps(Bps){ if(!num(Bps)) return ['--', '']; let b = Bps * 8; const u = ['bps','Kbps','Mbps','Gbps','Tbps']; let i = 0;
  while(b >= 1000 && i < 4){ b /= 1000; i++; } return [b >= 100 ? String(Math.round(b)) : String(+b.toFixed(b < 10 ? 2 : 1)), u[i]]; }
function fmtMin(m){ if(!num(m)) return ['--', '']; m = +m; const en = !!(window.I18N && window.I18N.lang === 'en');
  if(m >= 1440) return [String(+(m/1440).toFixed(1)), en ? 'd' : '天']; if(m >= 120) return [String(+(m/60).toFixed(1)), en ? 'h' : '小时']; return [String(+m.toFixed(1)), en ? 'min' : '分钟']; }
function hm(ts){ const d = new Date(ts * 1000); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
function dm(ts){ const d = new Date(ts * 1000); return pad2(d.getDate()) + '/' + pad2(d.getMonth() + 1); }
const spanLabel = h => h > 24 ? ({168:'7 天', 720:'30 天', 2160:'90 天', 8760:'1 年'}[h] || Math.round(h / 24) + ' 天') : h + ' 小时';
function hms(ts){ const d = new Date(ts * 1000); return hm(ts) + ':' + pad2(d.getSeconds()); }
function ago(ts){ if(!ts) return ''; const s = Date.now()/1000 - ts, en = !!(window.I18N && window.I18N.lang === 'en');
  if(s < 60) return en ? 'just now' : '刚刚'; if(s < 3600) return Math.floor(s/60) + (en ? ' min ago' : ' 分钟前');
  if(s < 86400) return Math.floor(s/3600) + (en ? ' h ago' : ' 小时前'); return Math.floor(s/86400) + (en ? ' d ago' : ' 天前'); }
function lvOf(v, warn, crit){ return !num(v) ? '' : v >= crit ? 'crit' : v >= warn ? 'warn' : ''; }
function goodLv(v, warn, crit){ return !num(v) ? '' : v < crit ? 'crit' : v < warn ? 'warn' : 'ok'; }
const COL = {'' : 'var(--brand)', ok:'var(--ok)', warn:'var(--warn)', crit:'var(--danger)'};
let UID = 0;
function boxSize(el){ const cs = getComputedStyle(el); return {w: Math.max(10, el.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)),
  h: Math.max(10, el.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom))}; }
const K = () => parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--k')) || 1;

/* ------------------------------------------------------------------ 数据派生 */
function servers(D, kind){ return (D.servers || []).filter(s => !kind || kind === 'all' || s.kind === kind); }
function siteObjs(D){ return (D.sites || []).map(s => ({id:'site:' + s.id, name:s.name, kind:'sites',
  status: s.maint ? 'maint' : s.ok === 0 ? 'offline' : s.ok == null ? 'pending' : s.lv === 'crit' ? 'crit' : s.lv === 'warn' ? 'warn' : 'ok'})); }
function objs(D, kind){ kind = kind || 'all'; let o = kind === 'sites' ? [] : servers(D, kind === 'all' ? '' : kind); if(kind === 'all' || kind === 'sites') o = o.concat(siteObjs(D)); return o; }
function stCount(list){ const c = {ok:0, warn:0, crit:0, offline:0, maint:0, pending:0}; list.forEach(o => { c[o.status] = (c[o.status] || 0) + 1; }); return c; }
function online(D, kind){ const l = servers(D, kind); const n = l.filter(s => s.status !== 'offline' && s.status !== 'pending').length; return [n, l.length]; }
function series(D, k, hours){ const t = (hours > 24 && D.trends && D.trends[hours]) || D.trend; if(!t || !t.series) return {vals:[], start:0, step:1200}; let v = t.series[k] || [];
  const n = Math.round((hours || 24) * 3600 / t.step); const cut = Math.max(0, v.length - n); return {vals: v.slice(cut), start: t.start + cut * t.step, step: t.step}; }
function netSeries(D, hours){ const rx = series(D, 'rx', hours), tx = series(D, 'tx', hours);
  return Object.assign({}, rx, {vals: rx.vals.map((v, i) => v == null && tx.vals[i] == null ? null : (v || 0) + (tx.vals[i] || 0))}); }
function gaugeVal(k, D){
  const sv = servers(D);
  if(k === 'cpu' || k === 'mem' || k === 'disk') return avg(sv.map(s => s[k]));
  if(k === 'online'){ const [a, b] = online(D); return b ? 100 * a / b : null; }
  if(k === 'availability') return D.availability;
  if(k === 'sla') return D.tickets && D.tickets.sla_all;
  if(k === 'sec_score') return D.security && D.security.score;
  return null;
}
const USAGE = {cpu:1, mem:1, disk:1};

/* ------------------------------------------------------------------ SVG 图表 */
function spark(vals, color){
  const v = vals.filter(num); if(v.length < 2) return '';
  const mn = Math.min(...v), mx = Math.max(...v), r = mx - mn || 1; let d = '', pen = false;
  vals.forEach((x, i) => { if(!num(x)){ pen = false; return; } const X = (i / (vals.length - 1) * 100).toFixed(2), Y = (28 - (x - mn) / r * 24).toFixed(2); d += (pen ? 'L' : 'M') + X + ' ' + Y; pen = true; });
  return `<svg class="sp" viewBox="0 0 100 30" preserveAspectRatio="none"><path d="${d}" fill="none" style="stroke:${color};stroke-width:1.6" vector-effect="non-scaling-stroke"/></svg>`;
}
function axisTicks(mx){ if(mx <= 0) return [0, 1]; const p = Math.pow(10, Math.floor(Math.log10(mx))); const s = [1, 2, 2.5, 5, 10].map(m => m * p).find(x => mx / x <= 5) || p * 10;
  const out = []; for(let v = 0; v <= mx + 1e-9; v += s) out.push(v); if(out[out.length - 1] < mx) out.push(out[out.length - 1] + s); return out; }
function lineChart(box, lines, opt){
  const k = K(), W = box.w, H = box.h, L = (opt.left || 40) * k, R = 8 * k, T = 8 * k, B = 20 * k;
  const iw = Math.max(10, W - L - R), ih = Math.max(10, H - T - B);
  const n = Math.max(...lines.map(l => l.vals.length), 2);
  let mx = opt.max; if(mx == null){ mx = Math.max(1, ...lines.flatMap(l => l.vals.filter(num))) * 1.12; }
  const ticks = opt.ticks || axisTicks(mx); mx = ticks[ticks.length - 1];
  const x = i => L + i / (n - 1) * iw, y = v => T + ih - v / mx * ih;
  let g = '';
  ticks.forEach(t => { const Y = y(t).toFixed(1); g += `<line x1="${L}" x2="${W - R}" y1="${Y}" y2="${Y}" style="stroke:rgba(var(--brand-rgb),.10)"/>` +
    `<text x="${L - 6 * k}" y="${Y}" text-anchor="end" dominant-baseline="middle">${esc(opt.fmt ? opt.fmt(t) : t)}</text>`; });
  const step = opt.step || 1200, start = opt.start || 0, lab = Math.max(1, Math.round(n / 6));
  for(let i = 0; i < n; i += lab){ if(start) g += `<text x="${x(i).toFixed(1)}" y="${H - 4 * k}" text-anchor="middle">${(n * step > 2 * 86400 ? dm : hm)(start + i * step)}</text>`; }
  let defs = '', paths = '';
  lines.forEach((l, li) => {
    let d = '', a = '', pen = false, first = 0;
    l.vals.forEach((v, i) => { if(!num(v)){ if(pen && l.area) a += `L${x(i - 1).toFixed(1)} ${T + ih}L${x(first).toFixed(1)} ${T + ih}Z`; pen = false; return; }
      const X = x(i).toFixed(1), Y = y(v).toFixed(1);
      if(!pen){ first = i; d += `M${X} ${Y}`; if(l.area) a += `M${X} ${T + ih}L${X} ${Y}`; } else { d += `L${X} ${Y}`; if(l.area) a += `L${X} ${Y}`; }
      pen = true; });
    if(pen && l.area) a += `L${x(l.vals.length - 1).toFixed(1)} ${T + ih}L${x(first).toFixed(1)} ${T + ih}Z`;
    const id = 'g' + (++UID);
    if(l.area){ defs += `<linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" style="stop-color:${l.color};stop-opacity:.38"/><stop offset="1" style="stop-color:${l.color};stop-opacity:0"/></linearGradient>`;
      paths += `<path d="${a}" fill="url(#${id})"/>`; }
    paths += `<path d="${d}" fill="none" style="stroke:${l.color};stroke-width:${(1.8 * k).toFixed(2)};filter:drop-shadow(0 0 ${3 * k}px ${l.color})" stroke-linejoin="round"/>`;
  });
  let hov = '';                                      // 1.6.3: hover shows the values at that time
  const cw = iw / Math.max(1, n - 1);
  for(let i = 0; i < n; i++){
    const vals = lines.map(l => num(l.vals[i]) ? (l.name || '') + ' ' + (opt.fmt ? opt.fmt(+l.vals[i]) : fmtN(l.vals[i])) : null).filter(Boolean);
    if(!vals.length) continue;
    const when = start ? (n * step > 2 * 86400 ? dm(start + i * step) + ' ' : '') + hm(start + i * step) : '';
    hov += `<rect class="hv" x="${(x(i) - cw / 2).toFixed(1)}" y="${T}" width="${cw.toFixed(1)}" height="${ih}" data-tip="${esc((when ? when + ' · ' : '') + vals.join(' · '))}"/>`;
  }
  return `<svg class="svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}"><defs>${defs}</defs>${g}${paths}${hov}</svg>`;
}
function ring(box, pct, color, big, small){
  const k = K(), s = Math.min(box.w, box.h), r = s / 2 - 7 * k, c = 2 * Math.PI * r, p = num(pct) ? clamp(pct, 0, 100) : 0;
  return `<svg class="svg" viewBox="0 0 ${s} ${s}" width="${s}" height="${s}" style="width:${s}px;height:${s}px">
    <circle cx="${s/2}" cy="${s/2}" r="${r}" fill="none" style="stroke:var(--track);stroke-width:${7 * k}"/>
    <circle cx="${s/2}" cy="${s/2}" r="${r}" fill="none" style="stroke:${color};stroke-width:${7 * k};filter:drop-shadow(0 0 ${4 * k}px ${color})"
      stroke-linecap="round" stroke-dasharray="${(c * p / 100).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 ${s/2} ${s/2})"/>
    <text x="${s/2}" y="${s/2}" text-anchor="middle" dominant-baseline="central" style="fill:${color};font-size:${(s * .22).toFixed(1)}px;font-weight:700">${esc(big)}<tspan style="font-size:${(s * .1).toFixed(1)}px;fill:var(--muted)">${esc(small || '')}</tspan></text></svg>`;
}
function donut(size, parts, center, sub){
  const k = K(), s = size, r = s / 2 - 12 * k, c = 2 * Math.PI * r, tot = sum(parts.map(p => p.v)) || 1; let off = 0, segs = '';
  parts.forEach(p => { if(!p.v) return; const l = c * p.v / tot; segs += `<circle cx="${s/2}" cy="${s/2}" r="${r}" fill="none" style="stroke:${p.color};stroke-width:${16 * k}"
    stroke-dasharray="${Math.max(0, l - 2 * k).toFixed(1)} ${c.toFixed(1)}" stroke-dashoffset="${(-off).toFixed(1)}" transform="rotate(-90 ${s/2} ${s/2})"/>`; off += l; });
  return `<svg class="svg" viewBox="0 0 ${s} ${s}" width="${s}" height="${s}" style="width:${s}px;height:${s}px;flex:none">
    <circle cx="${s/2}" cy="${s/2}" r="${r}" fill="none" style="stroke:var(--track);stroke-width:${16 * k}"/>${segs}
    <text x="${s/2}" y="${s/2 - 4 * k}" text-anchor="middle" dominant-baseline="central" style="fill:var(--ink);font-size:${(s * .2).toFixed(1)}px;font-weight:700">${esc(center)}</text>
    <text x="${s/2}" y="${s/2 + s * .15}" text-anchor="middle" style="font-size:${(s * .075).toFixed(1)}px">${esc(sub || '')}</text></svg>`;
}

/* ------------------------------------------------------------------ 指标卡 */
const IC = {
  server:'<path d="M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01"/>', shield:'<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5L15.5 10"/>',
  gauge:'<path d="M4 18a8 8 0 1116 0"/><path d="M12 18l4-6"/>', bell:'<path d="M6 16V11a6 6 0 0112 0v5l2 2H4z"/><path d="M10 20a2 2 0 004 0"/>',
  ticket:'<path d="M3 7h18v3a2 2 0 000 4v3H3v-3a2 2 0 000-4z"/><path d="M14 7v10"/>', user:'<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/>',
  chart:'<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>', clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', globe:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  cpu:'<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>', disk:'<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/>',
  net:'<path d="M3 12h4l3-7 4 14 3-7h4"/>', lock:'<rect x="5" y="11" width="14" height="10" rx="1"/><path d="M8 11V7a4 4 0 018 0v4"/>', sla:'<path d="M5 13l4 4L19 7"/>',
};
const KPI_IC = {online:'server', availability:'shield', resp_ms:'gauge', alerts:'bell', alerts_today:'bell', crit:'bell', tickets_open:'ticket', tickets_today:'ticket',
  mttr:'clock', sla:'sla', oncall:'user', sites_up:'globe', cpu:'cpu', mem:'chart', disk:'disk', net:'net', sec_score:'lock', devices:'server',
  cloud_res:'cloud', cloud_running:'server', cloud_cpu:'cpu', cloud_mem:'chart', cloud_spend:'coin', cloud_expiring:'clock', cloud_idle:'gauge',
  cloud_accounts:'shield', cloud_alerts:'bell', cloud_regions:'globe'};
IC.cloud = '<path d="M7 18h10a4 4 0 00.5-7.97A6 6 0 006.1 9.2 4.5 4.5 0 007 18z"/>';
IC.coin = '<circle cx="12" cy="12" r="9"/><path d="M15 9.5c-.5-1-1.6-1.5-3-1.5-1.7 0-3 .8-3 2s1.3 1.7 3 2 3 .8 3 2-1.3 2-3 2c-1.4 0-2.5-.5-3-1.5M12 6v2M12 16v2"/>';
const CUR = {CNY:'¥', USD:'$', AUD:'A$', EUR:'€', HKD:'HK$', JPY:'¥', SGD:'S$', GBP:'£'};
function money(v, c){ if(!num(v)) return '--'; v = +v; const s = Math.abs(v) >= 10000 ? (v / 1000).toFixed(1) + 'k' : v.toLocaleString(undefined, {maximumFractionDigits: 0}); return (CUR[c] || (c ? c + ' ' : '')) + s; }
function mainCur(cl){ const t = (cl && cl.spend && cl.spend.totals) || {}; return Object.keys(t).sort((a, b) => t[b] - t[a])[0] || ''; }
const PROV_COL = {aliyun:'#ff6a00', tencent:'#0052d9', baidu:'#2468f2', volcengine:'#3370ff', aws:'#ff9900', azure:'#0078d4', oci:'#c74634', generic:'#8b9bb4'};
const provName = (cl, k) => { const p = ((cl && cl.providers) || []).find(x => x.provider === k); return p ? (EN ? p.en : p.zh) : k; };
const CST = {running:'var(--ok)', stopped:'var(--muted)', error:'var(--danger)', pending:'var(--warn)', unknown:'var(--muted)'};
const CSTN = {running:'运行中', stopped:'已停止', error:'异常', pending:'变更中', unknown:'未知'};
function kpi(k, D){
  const sv = servers(D), t = D.tickets || {}, al = D.alerts || [], crit = al.filter(a => a.lv === 'crit').length;
  let v = '--', u = '', s = '', lv = '', sp = null, ic = '';
  if(k === 'online'){ const [a, b] = online(D); v = a; u = '/ ' + b; const off = b - a; s = off ? '离线 ' + off : '全部在线'; lv = off ? 'warn' : ''; }
  else if(k === 'devices'){ const [a, b] = online(D, 'devices'); v = a; u = '/ ' + b; s = b ? (b - a ? '离线 ' + (b - a) : '全部在线') : '未接入设备'; lv = b - a ? 'warn' : ''; }
  else if(k === 'availability'){ v = num(D.availability) ? (+D.availability).toFixed(2) : '--'; u = '%'; s = '近 24 小时'; lv = goodLv(D.availability, 99.9, 99) === 'ok' ? '' : goodLv(D.availability, 99.9, 99); }
  else if(k === 'resp_ms'){ const ms = (D.sites || []).filter(x => x.ok && num(x.ms)).map(x => x.ms); v = ms.length ? Math.round(avg(ms)) : '--'; u = 'ms'; s = (D.sites || []).length + ' 个网站';
    lv = lvOf(avg(ms), 800, 2000); sp = (D.sites || []).length ? null : null; }
  else if(k === 'alerts'){ v = al.length; u = tt('条', ''); s = tt('严重 ' + crit + ' · 警告 ' + (al.length - crit), crit + ' critical · ' + (al.length - crit) + ' warning'); lv = crit ? 'crit' : al.length ? 'warn' : 'ok'; ic = crit ? 'crit' : al.length ? 'warn' : 'ok'; }
  else if(k === 'crit'){ v = crit; u = tt('条', ''); s = crit ? tt('需立即处置', 'Act now') : tt('无严重告警', 'No critical alerts'); lv = crit ? 'crit' : 'ok'; ic = lv; }
  else if(k === 'alerts_today'){ v = D.alerts_today == null ? '--' : D.alerts_today; u = tt('次', ''); s = tt('今日触发', 'Fired today'); }
  else if(k === 'tickets_open'){ v = t.open == null ? '--' : t.open; u = tt('张', ''); s = tt('超时 ' + (t.overdue || 0) + ' · 未分配 ' + (t.unassigned || 0), (t.overdue || 0) + ' overdue · ' + (t.unassigned || 0) + ' unassigned'); lv = t.overdue ? 'warn' : ''; }
  else if(k === 'tickets_today'){ v = t.today == null ? '--' : t.today; u = tt('张', ''); s = tt('今日已解决 ', 'Resolved today ') + (t.resolved_today || 0); }
  else if(k === 'mttr'){ const f = fmtMin(t.mttr); v = f[0]; u = f[1]; s = '近 30 天已解决工单'; }
  else if(k === 'sla'){ v = num(t.sla_all) ? t.sla_all : '--'; u = '%'; s = '近 30 天'; lv = goodLv(t.sla_all, 95, 85) === 'ok' ? '' : goodLv(t.sla_all, 95, 85); }
  else if(k === 'oncall'){ const n = (D.oncall && D.oncall.now) || []; v = n.length; u = tt('人', ''); s = n.map(x => x.name).slice(0, 3).join(tt('、', ', ')) || tt('未排班', 'Nobody on duty'); }
  else if(k === 'sites_up'){ const l = D.sites || []; const a = l.filter(x => x.ok).length; v = a; u = '/ ' + l.length; s = l.length - a ? '异常 ' + (l.length - a) : '全部可用'; lv = l.length - a ? 'warn' : ''; }
  else if(k === 'cpu' || k === 'mem' || k === 'disk'){ const a = avg(sv.map(x => x[k])); v = num(a) ? a.toFixed(1) : '--'; u = '%'; lv = lvOf(a, 70, 85);
    const mx = Math.max(...sv.map(x => x[k]).filter(num), 0); s = '最高 ' + fmtN(mx) + '%'; sp = series(D, k, 24).vals; }
  else if(k === 'net'){ const b = fmtBps(sum(sv.map(x => (x.rx || 0) + (x.tx || 0)))); v = b[0]; u = b[1]; s = '入 + 出合计'; sp = netSeries(D, 24).vals; }
  else if(k.startsWith('cloud_')){ const c = D.cloud; ic = '';
    if(!c){ s = tt('未接入云账号', 'No cloud accounts'); }
    else if(k === 'cloud_res'){ v = c.monitored; u = '/ ' + c.total; s = tt('运行 ' + c.running + ' · 停止 ' + c.stopped + (c.error ? ' · 异常 ' + c.error : ''), c.running + ' running · ' + c.stopped + ' stopped' + (c.error ? ' · ' + c.error + ' failed' : '')); lv = c.error ? 'crit' : ''; }
    else if(k === 'cloud_running'){ const hs = num(c.hosts) && c.hosts > 0; v = hs ? c.hosts_running : c.running; u = '/ ' + (hs ? c.hosts : c.monitored); s = tt(c.regions + ' 个地域', c.regions + ' regions'); }
    else if(k === 'cloud_cpu' || k === 'cloud_mem'){ const m = k === 'cloud_cpu' ? 'cpu' : 'mem'; v = num(c[m]) ? (+c[m]).toFixed(1) : '--'; u = '%'; lv = lvOf(c[m], 70, 85);
      const mx = Math.max(0, ...(c.resources || []).map(r => r[m]).filter(num)); s = tt('最高 ', 'Peak ') + fmtN(mx) + '%'; sp = (c.trend || {})[m]; }
    else if(k === 'cloud_spend'){ const cur = mainCur(c), t = (c.spend.totals || {})[cur], pv = (c.spend.prev || {})[cur]; v = money(t, cur); u = '';
      s = num(pv) && pv ? tt('上月 ', 'Last month ') + money(pv, cur) : tt('本月累计', 'Month to date'); const ser = (c.spend.series || {})[cur]; sp = ser || null;
      lv = (c.spend.budget || []).some(b => (b.pct || 0) >= 100) ? 'warn' : ''; }
    else if(k === 'cloud_expiring'){ v = c.expiring; u = tt('个', ''); const r7 = (c.resources || []).filter(r => r.days_left != null && r.days_left <= 7).length; s = tt('7 天内 ' + r7, r7 + ' within 7 days'); lv = r7 ? 'crit' : c.expiring ? 'warn' : ''; }
    else if(k === 'cloud_idle'){ v = c.idle; u = tt('个', ''); s = tt('24 小时 CPU < 3%', '24 h CPU < 3%'); lv = c.idle ? 'warn' : ''; }
    else if(k === 'cloud_accounts'){ const ok = c.accounts.filter(a => a.health === 'ok').length; v = ok; u = '/ ' + c.accounts.length; s = ok < c.accounts.length ? tt('异常 ' + (c.accounts.length - ok), (c.accounts.length - ok) + ' failing') : tt('全部正常', 'All healthy'); lv = ok < c.accounts.length ? 'warn' : ''; }
    else if(k === 'cloud_alerts'){ v = c.alerts; u = tt('条', ''); s = tt('CPU、到期、状态、连接', 'CPU, expiry, state, connection'); lv = c.alerts ? 'warn' : 'ok'; ic = c.alerts ? 'warn' : 'ok'; }
    else if(k === 'cloud_regions'){ v = c.regions; u = tt('个', ''); s = tt(c.providers.length + ' 家云', c.providers.length + ' providers'); }
  }
  else if(k === 'sec_score'){ const x = D.security; v = x && num(x.score) ? x.score : '--'; u = '/100'; s = x ? '严重 ' + x.crit + ' · 警告 ' + x.warn : '尚未检查'; lv = x ? (x.score < 60 ? 'crit' : x.score < 80 ? 'warn' : '') : ''; }
  const label = (S.cat.kpis && S.cat.kpis.props.metrics.options[k]) || k;
  return `<div class="kpi pn ${lv}" data-d="k:${k}"><div class="l"><span>${esc(label)}</span><span class="ic ${ic || (lv === 'crit' ? 'crit' : lv === 'warn' ? 'warn' : '')}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${IC[KPI_IC[k]] || ''}</svg></span></div>
    <div class="row"><div class="v"><b class="num">${esc(v)}</b><small>${esc(u)}</small></div><div class="s">${sp ? spark(sp, COL[lv] || 'var(--brand)') : ''}<span>${esc(s)}</span></div></div></div>`;
}

/* ------------------------------------------------------------------ 组件 */
const STC = {ok:'var(--ok)', warn:'var(--warn)', crit:'var(--danger)', offline:'rgba(var(--danger-rgb),.55)', maint:'var(--third)', pending:'var(--muted)'};
const STN = {ok:'正常运行', warn:'告警中', crit:'严重', offline:'离线', maint:'维护中', pending:'等待采集'};
function heatColor(v){ if(!num(v)) return 'rgba(var(--muted-rgb),.25)'; const a = (.35 + .65 * v / 100).toFixed(2);
  return v >= 85 ? `rgba(var(--danger-rgb),${a})` : v >= 70 ? `rgba(var(--warn-rgb),${a})` : v >= 40 ? `rgba(var(--ok-rgb),${a})` : `rgba(var(--accent-rgb),${a})`; }
const W = {
  kpis:{en:'', bare:true, r(w, D){ const ms = w.props.metrics || []; return [`<div class="kpis" style="grid-template-columns:repeat(${ms.length || 1},minmax(0,1fr))">${ms.map(k => kpi(k, D)).join('')}</div>`]; }},
  gauges:{en:'Resources', r(w, D, box){
    const ms = w.props.metrics || []; const n = ms.length || 1; const cols = box.w / box.h > 2.2 ? n : Math.ceil(n / 2), rows = Math.ceil(n / cols);
    const cw = box.w / cols, ch = box.h / rows - 18 * K(), s = Math.max(30, Math.min(cw - 10, ch));
    return [`<div style="display:grid;grid-template-columns:repeat(${cols},1fr);height:100%;align-items:center;justify-items:center">${ms.map(k => {
      const v = gaugeVal(k, D), lv = USAGE[k] ? lvOf(v, 70, 85) : (goodLv(v, k === 'sec_score' ? 80 : 99, k === 'sec_score' ? 60 : 95) === 'ok' ? 'ok' : goodLv(v, k === 'sec_score' ? 80 : 99, k === 'sec_score' ? 60 : 95));
      const lab = (S.cat.gauges && S.cat.gauges.props.metrics.options[k]) || k;
      return `<div style="text-align:center" data-d="k:${k}">${ring({w:s, h:s}, v, COL[lv] || 'var(--brand)', num(v) ? (v >= 99.95 && v < 100 ? (+v).toFixed(2) : Math.round(v)) : '--', k === 'sec_score' ? '' : '%')}<div class="c-muted" style="font-size:calc(11.5*var(--u));margin-top:calc(4*var(--u))">${esc(lab)}</div></div>`; }).join('')}</div>`, '集群均值']; }},
  res_trend:{en:'Utilization Trend', r(w, D, box){
    const h = +w.props.hours || 24, C = {cpu:'var(--brand)', mem:'var(--warn)', disk:'var(--accent)'};
    const ls = (w.props.series || []).map((k, i) => Object.assign({color:C[k], name:{cpu:'CPU', mem:'内存', disk:'磁盘'}[k], area:i === 0}, series(D, k, h)));
    if(!ls.length || !ls.some(l => l.vals.some(num))) return ['<div class="empty">暂无趋势数据</div>'];
    const lg = `<div class="lg" style="position:absolute;right:calc(14*var(--u));top:0">${ls.map(l => `<span><i style="background:${l.color}"></i>${l.name}</span>`).join('')}</div>`;
    return [lg + lineChart({w:box.w, h:box.h}, ls, {max:100, ticks:[0, 20, 40, 60, 80, 100], fmt:t => t + '%', start:ls[0].start, step:ls[0].step}), spanLabel(h) + '均值']; }},
  net_trend:{en:'Network Traffic', r(w, D, box){
    const h = +w.props.hours || 24, C = {rx:'var(--brand)', tx:'var(--third)'}, N = {rx:'入流量', tx:'出流量'};
    const ls = (w.props.series || []).map((k, i) => Object.assign({color:C[k], name:N[k], area:true}, series(D, k, h)));
    const sv = servers(D), rx = fmtBps(sum(sv.map(s => s.rx))), tx = fmtBps(sum(sv.map(s => s.tx)));
    const x = `${tt('入口', 'In')} <b class="num c-brand">${rx[0]}</b> ${rx[1]} · ${tt('出口', 'Out')} <b class="num" style="color:var(--third)">${tx[0]}</b> ${tx[1]} <span class="live">LIVE</span>`;
    if(!ls.length || !ls.some(l => l.vals.some(num))) return ['<div class="empty">暂无流量数据</div>', x];
    return [lineChart({w:box.w, h:box.h}, ls.map(l => Object.assign(l, {vals:l.vals.map(v => num(v) ? v * 8 : v)})), {left:52, fmt:t => fmtBps(t / 8).join(''), start:ls[0].start, step:ls[0].step}), x, true]; }},
  status_donut:{en:'Status', r(w, D, box){
    const list = objs(D, w.props.kind), c = stCount(list), tot = list.length;
    const parts = ['ok', 'warn', 'crit', 'offline', 'maint', 'pending'].map(k => ({k, v:c[k] || 0, color:STC[k]}));
    const s = Math.max(40, Math.min(box.h, box.w * .48));
    return [`<div style="display:flex;align-items:center;gap:calc(16*var(--u));height:100%">${donut(s, parts, tot, '监控对象')}
      <div class="stk" style="flex:1;min-width:0">${parts.filter(p => p.v || ['ok', 'warn', 'crit', 'offline'].includes(p.k)).map(p => `<div class="st" data-d="st:${p.k}|${esc(w.props.kind || 'all')}"><div class="h"><span><i class="dot ${p.k}" style="background:${p.color}"></i>${STN[p.k]}</span>
      <span class="num" style="color:${p.color}">${p.v} <small class="c-muted">${tot ? Math.round(100 * p.v / tot) : 0}%</small></span></div><div class="tr"><i style="width:${tot ? 100 * p.v / tot : 0}%;background:${p.color}"></i></div></div>`).join('')}</div></div>`]; }},
  alert_list:{en:'Alert Center', r(w, D){
    let al = D.alerts || []; const cr = al.filter(a => a.lv === 'crit').length;
    const lv = w.props.level || 'all'; if(lv !== 'all') al = al.filter(a => a.lv === lv);
    const items = al.slice(0, w.props.limit || 12);
    const chips = `<div class="chips"><span class="${lv === 'all' ? 'on' : ''}">全部 ${(D.alerts || []).length}</span><span class="crit ${lv === 'crit' ? 'on' : ''}">严重 ${cr}</span><span class="warn ${lv === 'warn' ? 'on' : ''}">警告 ${(D.alerts || []).length - cr}</span></div>`;
    const body = items.length ? items.map(a => `<div class="al ${a.lv}" data-d="a:${esc(a.id + '|' + a.key)}"><div class="top"><span class="tag ${a.lv}">${a.lv === 'crit' ? '严重' : '警告'}</span>${sk(a.target)}
      <span class="tm num">${a.since ? hms(a.since) : ''}</span></div><div class="msg">${esc(a.t)}</div>${a.since ? `<div class="tg">持续 ${esc(ago(a.since).replace('前', ''))}</div>` : ''}</div>`).join('')
      : '<div class="empty" style="position:static;height:80%">当前没有告警，系统运行平稳</div>';
    return [`<div style="display:flex;flex-direction:column;height:100%">${chips}<div class="list scroll" style="flex:1">${body}</div></div>`,
      (D.alerts || []).length ? `<span class="tag crit">${(D.alerts || []).length} 未恢复</span>` : '<span class="tag ok">无告警</span>']; }},
  alert_trend:{en:'Alert Trend', r(w, D, box){
    const t = D.alert_trend; if(!t) return ['<div class="empty">暂无数据</div>'];
    const k = K(), L = 26 * k, B = 20 * k, T = 6 * k, iw = box.w - L - 4 * k, ih = box.h - B - T, n = 24;
    const mx = axisTicks(Math.max(1, ...t.crit.map((c, i) => c + t.warn[i])) * 1.1), top = mx[mx.length - 1], bw = iw / n * .55;
    let g = mx.map(v => `<line x1="${L}" x2="${box.w}" y1="${(T + ih - v / top * ih).toFixed(1)}" y2="${(T + ih - v / top * ih).toFixed(1)}" style="stroke:rgba(var(--brand-rgb),.1)"/><text x="${L - 5 * k}" y="${(T + ih - v / top * ih).toFixed(1)}" text-anchor="end" dominant-baseline="middle">${v}</text>`).join('');
    for(let i = 0; i < n; i++){
      const x = L + (i + .5) * iw / n - bw / 2, hc = t.crit[i] / top * ih, hw = t.warn[i] / top * ih;
      if(hw) g += `<rect x="${x.toFixed(1)}" y="${(T + ih - hw - hc).toFixed(1)}" width="${bw.toFixed(1)}" height="${hw.toFixed(1)}" style="fill:var(--warn)" rx="1"/>`;
      if(hc) g += `<rect x="${x.toFixed(1)}" y="${(T + ih - hc).toFixed(1)}" width="${bw.toFixed(1)}" height="${hc.toFixed(1)}" style="fill:var(--danger)" rx="1"/>`;
      if(i % 3 === 0) g += `<text x="${(L + (i + .5) * iw / n).toFixed(1)}" y="${box.h - 4 * k}" text-anchor="middle">${hm(t.start + i * 3600)}</text>`;
    }
    const tot = sum(t.crit) + sum(t.warn);
    return [`<svg class="svg" viewBox="0 0 ${box.w} ${box.h}" width="${box.w}" height="${box.h}">${g}</svg>`, `<span class="lg"><span><i style="background:var(--danger)"></i>严重 ${sum(t.crit)}</span><span><i style="background:var(--warn)"></i>警告 ${sum(t.warn)}</span></span> · ${tt('共 ' + tot + ' 次', tot + ' in total')}`]; }},
  event_stream:{en:'Event Stream', r(w, D){
    const ev = (D.events || []).slice(0, w.props.limit || 20);
    if(!ev.length) return ['<div class="empty">暂无事件</div>'];
    const tag = e => e.kind === 'ticket' ? ['T', 'TICKET'] : e.lv === 'ok' ? ['O', 'OK   '] : e.lv === 'crit' ? ['E', 'ERROR'] : e.lv === 'warn' ? ['W', 'WARN '] : ['I', 'INFO '];
    return [`<div class="log scroll" style="height:100%">${ev.map(e => { const [c, l] = tag(e); return `<div><span class="t">${hms(e.ts)}</span> <span class="${c}">[${l}]</span> ${sk(e.target)} · ${e.title ? sk(e.title) + ' · ' : ''}<span>${esc(e.text || e.t)}</span></div>`; }).join('')}</div>`,
      '<span class="live">STREAMING</span>']; }},
  topn:{en:'Top Consumers', r(w, D){
    const m = w.props.metric || 'cpu', val = s => m === 'net' ? (s.rx || 0) + (s.tx || 0) : m === 'load' ? s.load : s[m];
    const list = servers(D).filter(s => num(val(s))).sort((a, b) => val(b) - val(a)).slice(0, w.props.limit || 8);
    if(!list.length) return ['<div class="empty">暂无数据</div>'];
    const mx = m === 'net' || m === 'load' ? Math.max(...list.map(val), 1e-9) * (m === 'load' ? 1 : 1.05) : 100;
    return [`<div class="bars">${list.map(s => { const v = val(s), p = clamp(100 * v / (m === 'load' ? Math.max(mx, 1) : mx), 0, 100), lv = m === 'load' ? lvOf(v, 1, 2) : m === 'net' ? '' : lvOf(v, 70, 85);
      const t = m === 'net' ? fmtBps(v).join(' ') : m === 'load' ? (+v).toFixed(2) + '×' : fmtN(v) + '%';
      return `<div class="br" data-d="s:${esc(s.id)}"><span class="n">${esc(s.name)}</span><span class="tr"><i class="${lv}" style="width:${p.toFixed(1)}%"></i></span><span class="v num ${lv ? 'c-' + (lv === 'crit' ? 'danger' : 'warn') : ''}">${esc(t)}</span></div>`; }).join('')}</div>`,
      {cpu:'CPU 使用率', mem:'内存使用率', disk:'磁盘使用率', net:'网络吞吐', load:'负载 / 核数'}[m]]; }},
  heatmap:{en:'Load Heatmap', r(w, D, box){
    const m = w.props.metric || 'cpu', list = servers(D); if(!list.length) return ['<div class="empty">暂无对象</div>'];
    const n = list.length, ar = box.w / Math.max(1, box.h - 20 * K()); let cols = Math.max(1, Math.round(Math.sqrt(n * ar))); const rows = Math.ceil(n / cols);
    const big = (box.w / cols) > 70 * K() && ((box.h - 20 * K()) / rows) > 34 * K();
    return [`<div style="display:flex;flex-direction:column;height:100%"><div class="tiles" style="flex:1;grid-template-columns:repeat(${cols},1fr);grid-template-rows:repeat(${rows},1fr)">${list.map(s => {
      const v = s.status === 'offline' ? null : s[m]; const off = tt('离线', 'Offline'); return `<div class="tile" data-i18n-skip data-d="s:${esc(s.id)}" title="${esc(s.name)} ${num(v) ? fmtN(v) + '%' : s.status === 'offline' ? off : '--'}" style="background:${s.status === 'offline' ? 'rgba(var(--danger-rgb),.35)' : heatColor(v)}">${big ? `<span>${esc(s.name)}</span><span class="num">${num(v) ? fmtN(v) + '%' : s.status === 'offline' ? off : '--'}</span>` : ''}</div>`; }).join('')}</div>
      <div class="lg" style="justify-content:space-between;margin-top:calc(6*var(--u))"><span>低负载</span><span><i style="background:rgba(var(--accent-rgb),.6)"></i><i style="background:rgba(var(--ok-rgb),.7)"></i><i style="background:rgba(var(--warn-rgb),.8)"></i><i style="background:rgba(var(--danger-rgb),.9)"></i></span><span>高负载</span></div></div>`,
      n + ' 个对象 · ' + ({cpu:'CPU', mem:'内存', disk:'磁盘'}[m])]; }},
  group_map:{en:'Node Map', r(w, D, box){
    const list = servers(D); if(!list.length) return ['<div class="empty">暂无对象</div>'];
    const gs = (D.groups || []).slice(); const by = {}; list.forEach(s => { const g = s.group_id || 0; (by[g] = by[g] || []).push(s); });
    let nodes = gs.filter(g => by[g.id]).map(g => ({name:g.name, items:by[g.id]})); if(by[0]) nodes.push({name: nodes.length ? '未分组' : '', items:by[0]});
    if(nodes.length === 1 && !nodes[0].name) nodes = list.slice(0, 16).map(s => ({name:s.name, items:[s], single:true}));
    const k = K(), cx = box.w / 2, cy = box.h / 2, R = Math.min(box.w * .42, box.h * .40), n = nodes.length;
    let g = `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" style="stroke:rgba(var(--brand-rgb),.12)" stroke-dasharray="3 5"/><circle cx="${cx}" cy="${cy}" r="${R * .55}" fill="none" style="stroke:rgba(var(--brand-rgb),.08)"/>`;
    const worst = it => it.some(s => s.status === 'crit' || s.status === 'offline') ? 'crit' : it.some(s => s.status === 'warn') ? 'warn' : 'ok';
    nodes.forEach((nd, i) => { const a = -Math.PI / 2 + i / n * 2 * Math.PI, x = cx + R * Math.cos(a), y = cy + R * Math.sin(a), lv = worst(nd.items), c = COL[lv];
      g += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" style="stroke:${c};stroke-opacity:.45" stroke-dasharray="4 4"/>`;
      g += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(nd.single ? 5 : 7 + Math.min(8, nd.items.length)) * k}" style="fill:${c};filter:drop-shadow(0 0 ${6 * k}px ${c})"/>`;
      g += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(18 + Math.min(8, nd.items.length)) * k}" class="hv" data-d="${nd.single ? 's:' + esc(nd.items[0].id) : 'g:' + esc(nd.name)}"/>`;
      const off = nd.items.filter(s => s.status === 'offline').length;
      g += `<text x="${x.toFixed(1)}" y="${(y - 13 * k - Math.min(8, nd.items.length) * k).toFixed(1)}" text-anchor="middle" style="fill:var(--ink);font-size:${11.5 * k}px">${esc(nd.name)}${nd.single ? '' : ' · ' + nd.items.length}</text>`;
      if(off) g += `<text x="${x.toFixed(1)}" y="${(y + 22 * k).toFixed(1)}" text-anchor="middle" style="fill:var(--danger);font-size:${10 * k}px">离线 ${off}</text>`; });
    g += `<circle cx="${cx}" cy="${cy}" r="${16 * k}" style="fill:rgba(var(--brand-rgb),.18);stroke:var(--brand)"/><circle cx="${cx}" cy="${cy}" r="${6 * k}" style="fill:var(--brand);filter:drop-shadow(0 0 ${8 * k}px var(--brand))"/>`;
    const c = stCount(list);
    return [`<svg class="svg" viewBox="0 0 ${box.w} ${box.h}" width="${box.w}" height="${box.h}">${g}</svg><div class="lg" style="position:absolute;left:calc(14*var(--u));bottom:calc(8*var(--u))"><span><i style="background:var(--ok)"></i>正常 ${c.ok}</span><span><i style="background:var(--warn)"></i>告警 ${c.warn + c.crit}</span><span><i style="background:var(--danger)"></i>离线 ${c.offline}</span></div>`,
      `${tt(nodes.length + ' 个分组 · ' + list.length + ' 个对象', nodes.length + ' groups · ' + list.length + ' objects')} <span class="live">LIVE</span>`]; }},
  site_list:{en:'Websites', r(w, D){
    const l = (D.sites || []).slice(0, w.props.limit || 10); if(!l.length) return ['<div class="empty">尚未添加网站检查</div>'];
    const now = Date.now() / 1000;
    return [`<table class="tbl"><thead><tr><th style="width:40%">网站</th><th class="r">响应</th><th class="r">24h 可用</th><th class="r">证书</th></tr></thead><tbody>${l.map(s => {
      const days = s.cert ? Math.floor((s.cert - now) / 86400) : null, st = s.maint ? 'maint' : s.ok === 0 ? 'offline' : s.lv;
      return `<tr data-d="site:${esc(s.id)}"><td><i class="dot ${st}"></i>${esc(s.name)}</td><td class="r num ${lvOf(s.ms, 800, 2000) ? 'c-warn' : ''}">${num(s.ms) && s.ok ? s.ms + 'ms' : '--'}</td><td class="r num">${num(s.up24) ? (+s.up24).toFixed(2) + '%' : '--'}</td>
        <td class="r num ${days != null && days < 7 ? 'c-danger' : days != null && days < 21 ? 'c-warn' : ''}">${days == null ? '--' : days + ' 天'}</td></tr>`; }).join('')}</tbody></table>`, l.length + ' 个网站']; }},
  storage:{en:'Storage', r(w, D){
    const ds = []; servers(D).forEach(s => (s.disks || []).forEach(d => ds.push({id:s.id, n:s.name + ' · ' + d.mount, p:d.pct, u:d.used, t:d.size})));
    ds.sort((a, b) => b.p - a.p); const l = ds.slice(0, w.props.limit || 6); if(!l.length) return ['<div class="empty">暂无分区数据</div>'];
    return [`<div class="stk">${l.map(d => { const lv = lvOf(d.p, 80, 90); return `<div class="st" data-d="s:${esc(d.id)}"><div class="h"><span>${esc(d.n)}</span><span class="num ${lv ? 'c-' + (lv === 'crit' ? 'danger' : 'warn') : 'c-brand'}">${d.u && d.t ? esc(d.u + ' / ' + d.t) + ' · ' : ''}${fmtN(d.p)}%</span></div><div class="tr"><i class="${lv}" style="width:${d.p}%"></i></div></div>`; }).join('')}</div>`, '使用率最高的分区']; }},
  object_table:{en:'Objects', r(w, D){
    const l = objs(D, w.props.kind).length ? servers(D, w.props.kind === 'all' ? '' : w.props.kind) : [];
    const rows = l.slice(0, w.props.limit || 12); if(!rows.length) return ['<div class="empty">暂无对象</div>'];
    const bar = v => num(v) ? `<span class="mini"><i class="${lvOf(v, 70, 85)}" style="width:${clamp(v, 0, 100)}%"></i></span><span class="num">${fmtN(v)}%</span>` : '--';
    return [`<table class="tbl"><thead><tr><th style="width:28%">名称</th><th>状态</th><th>CPU</th><th>内存</th><th>磁盘</th><th class="r">流量</th></tr></thead><tbody>${rows.map(s =>
      `<tr data-d="s:${esc(s.id)}"><td>${esc(s.name)}</td><td><i class="dot ${s.status}"></i>${STN[s.status]}</td><td>${bar(s.cpu)}</td><td>${bar(s.mem)}</td><td>${bar(s.disk)}</td><td class="r num">${fmtBps((s.rx || 0) + (s.tx || 0)).join(' ')}</td></tr>`).join('')}</tbody></table>`,
      l.length + ' 个对象']; }},
  service_matrix:{en:'Service Health', r(w, D, box){
    const items = []; servers(D).forEach(s => (s.watch || []).forEach(x => items.push({id:s.id, n:x.name.replace(/\.service$/, ''), s:s.name, ok:x.ok && s.status !== 'offline', k:x.kind})));
    let note = '';
    if(!items.length){ servers(D).forEach(s => items.push({id:s.id, n:s.name, s:STN[s.status], ok:s.status === 'ok', st:s.status})); note = '未设置服务监控项，显示对象状态'; }
    if(!items.length) return ['<div class="empty">暂无对象</div>'];
    const n = items.length, ar = box.w / box.h; const cols = Math.max(1, Math.min(n, Math.round(Math.sqrt(n * ar * 1.6)))), rows = Math.ceil(n / cols);
    const bad = items.filter(i => !i.ok).length;
    return [`<div class="tiles" style="grid-template-columns:repeat(${cols},1fr);grid-template-rows:repeat(${rows},1fr)">${items.map(i =>
      `<div class="tile svc ${i.ok ? '' : i.st === 'warn' ? 'warn' : i.st === 'maint' || i.st === 'pending' ? 'mute' : 'bad'}" data-d="s:${esc(i.id)}"><span>${esc(i.n)}</span><small>${esc(i.s)}</small></div>`).join('')}</div>`,
      `${note ? note + ' · ' : ''}<span class="lg"><span><i style="background:var(--ok)"></i>正常 ${n - bad}</span><span><i style="background:var(--danger)"></i>异常 ${bad}</span></span>`]; }},
  ticket_queue:{en:'Ticket Queue', r(w, D){
    const t = D.tickets || {}; let l = (t.items || []); if(w.props.filter === 'mine') l = l.filter(x => !x.assignee); if(w.props.filter === 'all') l = t.recent || [];
    l = l.slice(0, w.props.limit || 10); const ST = {new:'待处理', processing:'处理中', pending:'挂起', resolved:'已解决', closed:'已关闭'};
    if(!l.length) return ['<div class="empty">没有待处理的工单</div>', '<span class="tag ok">0 待处理</span>'];
    return [`<div class="list scroll">${l.map(x => `<div class="tk ${x.overdue ? 'over' : ''}" data-d="t:${esc(x.no)}"><div class="top"><span class="tag ${x.priority}">${x.priority}</span><span class="num">${esc(x.no)}</span>
      <span class="r tag ${x.status === 'new' ? 'mute' : x.status === 'processing' ? 'warn' : x.status === 'resolved' || x.status === 'closed' ? 'ok' : ''}">${ST[x.status] || x.status}</span></div>
      <div class="tt" data-i18n-skip>${esc(x.title)}</div><div class="meta"><span>${x.assignee ? tt('处理：', 'Assignee: ') + sk(x.assignee) : '未分配'}</span><span>${x.overdue ? '<b class="c-danger">已超时</b> · ' : ''}${ago(x.created_at)}</span></div></div>`).join('')}</div>`,
      `<span class="tag ${t.open ? 'warn' : 'ok'}">${t.open || 0} 待处理</span>`]; }},
  ticket_stats:{en:'Tickets & SLA', r(w, D, box){
    const t = D.tickets || {}, b = t.by_status || {}; const C = {new:'var(--danger)', processing:'var(--warn)', pending:'var(--third)', resolved:'var(--ok)', closed:'var(--muted)'};
    const N = {new:'待处理', processing:'处理中', pending:'挂起', resolved:'已解决', closed:'已关闭'};
    const parts = Object.keys(N).map(k => ({k, v:b[k] || 0, color:C[k]})); const s = Math.max(40, Math.min(box.h * .62, box.w * .4));
    const m = fmtMin(t.mttr), sla = t.sla || {};
    return [`<div class="split"><div style="display:flex;flex-direction:column;align-items:center;gap:calc(6*var(--u))">${donut(s, parts, sum(parts.map(p => p.v)), '近 30 天')}
      <div class="lg" style="justify-content:center">${parts.filter(p => p.v).map(p => `<span><i style="background:${p.color}"></i>${N[p.k]} ${p.v}</span>`).join('')}</div></div>
      <div style="display:flex;flex-direction:column;gap:calc(10*var(--u))"><div class="boxes"><div class="box"><span>平均处置时长</span><b class="num c-brand">${m[0]}<small class="c-muted" style="font-size:.5em"> ${m[1]}</small></b></div>
      <div class="box"><span>SLA 达成率</span><b class="num ${goodLv(t.sla_all, 95, 85) === 'ok' ? 'c-ok' : goodLv(t.sla_all, 95, 85) ? 'c-' + (goodLv(t.sla_all, 95, 85) === 'crit' ? 'danger' : 'warn') : ''}">${num(t.sla_all) ? t.sla_all + '%' : '--'}</b></div></div>
      <div class="stk" style="gap:calc(6*var(--u))">${['P1', 'P2', 'P3', 'P4'].map(p => `<div class="st"><div class="h"><span>${p} ${tt('解决时效', 'resolution SLA')}</span><span class="num">${num(sla[p]) ? sla[p] + '%' : '--'}</span></div><div class="tr"><i class="${num(sla[p]) && sla[p] < 85 ? 'crit' : num(sla[p]) && sla[p] < 95 ? 'warn' : 'ok'}" style="width:${num(sla[p]) ? sla[p] : 0}%"></i></div></div>`).join('')}</div></div></div>`,
      '本月目标 ≥ 95%']; }},
  ticket_timeline:{en:'Incident Timeline', r(w, D){
    const top = (D.tickets || {}).top; if(!top) return ['<div class="empty">当前没有未关闭的工单</div>', '<span class="tag ok">无进行中事件</span>'];
    const K2 = {created:'created', status:'status', assign:'assign', comment:'comment', priority:'status', edit:'comment', sync:'comment'};
    const ev = (top.timeline || []).slice(-8);
    return [`<div class="tl-head"><span class="tag ${top.priority}">${top.priority}</span><span class="num c-muted">${esc(top.no)}</span><b data-i18n-skip>${esc(top.title)}</b></div>
      <div class="tl scroll" style="height:calc(100% - 30*var(--u))">${ev.map(e => `<div class="ev ${K2[e.kind] || ''} ${/已解决|resolved/.test(e.text) ? 'done' : ''}"><div class="h"><b>${esc({created:'工单创建', status:'状态变更', assign:'指派处理', comment:'处置记录', priority:'优先级调整', edit:'信息更新', sync:'外部同步'}[e.kind] || e.kind)}${e.user ? ' · ' + sk(e.user) : ''}</b><span class="num">${hms(e.ts)}</span></div><p ${e.kind === 'comment' ? 'data-i18n-skip' : ''}>${esc(e.text)}</p></div>`).join('')}</div>`,
      `<span class="tag ${top.overdue ? 'crit' : 'warn'}">${esc(top.no)} · ${top.overdue ? '已超时' : 'ONGOING'}</span>`]; }},
  oncall:{en:'On-call Team', r(w, D){
    const o = D.oncall || {}, now = o.now || [], up = o.upcoming || [];
    if(!now.length && !up.length) return ['<div class="empty">尚未排班（控制台 → 工单与值班 → 值班）</div>'];
    return [`<div class="list scroll" style="gap:0">${now.map(p => `<div class="oc"><div class="av" data-i18n-skip>${esc(p.name.slice(0, 1))}</div><div class="who"><b data-i18n-skip>${esc(p.name)}${p.role ? ' · ' + esc(p.role) : ''}</b>
      <span>${p.ticket ? tt('处置 ', 'Working on ') + sk(p.ticket.no + ' · ' + p.ticket.title) : (w.props.show_contact && p.contact ? sk(p.contact) : '值班中')}</span></div>
      <span class="stt ${p.ticket ? 'c-danger' : 'c-ok'}"><i class="dot ${p.ticket ? 'crit' : ''}"></i>${p.ticket ? '处理中' : '在岗'}</span></div>`).join('')}
      ${up.map(p => `<div class="oc" style="opacity:.6"><div class="av" data-i18n-skip>${esc(p.name.slice(0, 1))}</div><div class="who"><b data-i18n-skip>${esc(p.name)}${p.role ? ' · ' + esc(p.role) : ''}</b><span>${tt('接班 ', 'From ')}${(d => pad2(d.getDate()) + '/' + pad2(d.getMonth() + 1) + ' ' + hm(p.start))(new Date(p.start * 1000))}</span></div><span class="stt c-muted">待命</span></div>`).join('')}</div>`,
      now.length + ' 在岗']; }},
  security:{en:'Security Posture', r(w, D, box){
    const x = D.security; if(!x) return ['<div class="empty">尚未进行安全检查</div>'];
    const s = Math.max(40, Math.min(box.h * .8, box.w * .38)), lv = x.score < 60 ? 'crit' : x.score < 80 ? 'warn' : 'ok', v = x.vulns || {};
    const mx = Math.max(1, v.CRITICAL || 0, v.HIGH || 0, v.MEDIUM || 0, v.LOW || 0);
    return [`<div class="split"><div style="display:grid;place-items:center">${ring({w:s, h:s}, x.score, COL[lv], num(x.score) ? x.score : '--', '')}</div>
      <div class="stk"><div class="boxes"><div class="box"><span>严重问题</span><b class="num c-danger">${x.crit}</b></div><div class="box"><span>警告</span><b class="num c-warn">${x.warn}</b></div></div>
      ${[['CRITICAL', '严重漏洞', 'crit'], ['HIGH', '高危漏洞', 'warn'], ['MEDIUM', '中危漏洞', ''], ['LOW', '低危漏洞', 'th']].map(([k, n, c]) => `<div class="st"><div class="h"><span>${n}</span><span class="num">${v[k] || 0}</span></div><div class="tr"><i class="${c}" style="width:${100 * (v[k] || 0) / mx}%"></i></div></div>`).join('')}</div></div>`,
      tt(x.assets + ' 个资产', x.assets + ' assets') + (x.kev ? ` · <b class="c-danger">${tt('在野利用', 'Exploited')} ${x.kev}</b>` : '')]; }},
  radar:{en:'Health Radar', r(w, D, box){
    const dims = w.props.dims || []; if(dims.length < 3) return ['<div class="empty">至少选择 3 个维度</div>'];
    const al = D.alerts || [], crit = al.filter(a => a.lv === 'crit').length;
    const val = d => { const v = d === 'alerts' ? Math.max(0, 100 - crit * 15 - (al.length - crit) * 5) : USAGE[d] ? (num(gaugeVal(d, D)) ? 100 - gaugeVal(d, D) : null) : gaugeVal(d, D); return num(v) ? clamp(v, 0, 100) : 0; };
    const k = K(), cx = box.w / 2, cy = box.h / 2 - 6 * k, R = Math.min(box.w, box.h) / 2 - 26 * k, n = dims.length, pt = (i, r) => [cx + r * Math.sin(2 * Math.PI * i / n), cy - r * Math.cos(2 * Math.PI * i / n)];
    let g = ''; [0.25, .5, .75, 1].forEach(f => { g += `<polygon points="${dims.map((d, i) => pt(i, R * f).map(v => v.toFixed(1)).join(',')).join(' ')}" fill="none" style="stroke:rgba(var(--brand-rgb),${f === 1 ? .3 : .12})"/>`; });
    dims.forEach((d, i) => { const [x, y] = pt(i, R), [lx, ly] = pt(i, R + 14 * k); g += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" style="stroke:rgba(var(--brand-rgb),.12)"/><text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle" dominant-baseline="middle" style="fill:var(--ink)">${esc((S.cat.radar && S.cat.radar.props.dims.options[d]) || d)}</text>`; });
    const pts = dims.map((d, i) => pt(i, R * val(d) / 100).map(v => v.toFixed(1)).join(',')).join(' ');
    g += `<polygon points="${pts}" style="fill:rgba(var(--brand-rgb),.22);stroke:var(--brand);stroke-width:${1.6 * k};filter:drop-shadow(0 0 ${5 * k}px var(--brand))"/>`;
    dims.forEach((d, i) => { const [x, y] = pt(i, R * val(d) / 100); g += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${3 * k}" style="fill:var(--brand)"/>`; });
    const score = Math.round(avg(dims.map(val)));
    return [`<svg class="svg" viewBox="0 0 ${box.w} ${box.h}" width="${box.w}" height="${box.h}">${g}</svg>`, tt(`综合 <b class="num c-brand">${score}</b> 分`, `Overall <b class="num c-brand">${score}</b>`)]; }},
  text:{en:'Notice', r(w){ return [`<div class="txt ${w.props.size || 'm'}">${(w.props.content ? sk(w.props.content) : esc(tt('（在编辑器中填写文字内容）', '(Enter the text in the editor)')))}</div>`]; }},
};

/* ------------------------------------------------------------------ 1.6.3 云资源组件 */
const noCloud = () => [`<div class="empty">${tt('未接入云账号或没有监控中的云资源（控制台 → 云资源）', 'No cloud accounts or monitored cloud resources (console → Cloud)')}</div>`];
const crow = r => `data-d="c:${esc(r.id)}"`;
const cstat = st => `<i class="dot" style="background:${CST[st] || CST.unknown}"></i>${esc(tt(CSTN[st] || st, ({running:'Running', stopped:'Stopped', error:'Failed', pending:'Changing', unknown:'Unknown'})[st] || st))}`;
Object.assign(W, {
  cloud_overview:{en:'Cloud Overview', r(w, D, box){
    const c = D.cloud; if(!c) return noCloud();
    const parts = [{k:'running', v:c.running, color:CST.running}, {k:'stopped', v:c.stopped, color:'rgba(var(--muted-rgb),.8)'}, {k:'error', v:c.error, color:CST.error},
      {k:'other', v:Math.max(0, c.monitored - c.running - c.stopped - c.error), color:'var(--third)'}];
    const sz = Math.max(40, Math.min(box.h * .9, box.w * .45));
    const ok = c.accounts.filter(a => a.health === 'ok').length;
    return [`<div style="display:flex;align-items:center;gap:calc(14*var(--u));height:100%"><div data-d="k:cloud_res">${donut(sz, parts, c.monitored, tt('监控中', 'monitored'))}</div>
      <div class="boxes cb" style="flex:1;min-width:0;grid-template-columns:1fr 1fr">
        <div class="box" data-d="k:cloud_running"><span>${tt('运行', 'Running')}</span><b class="num c-ok">${c.running}</b></div>
        <div class="box" data-d="cs:stopped"><span>${tt('停止', 'Stopped')}</span><b class="num">${c.stopped}</b></div>
        <div class="box" data-d="cs:error"><span>${tt('异常', 'Failed')}</span><b class="num ${c.error ? 'c-danger' : ''}">${c.error}</b></div>
        <div class="box" data-d="k:cloud_accounts"><span>${tt('账号正常', 'Accounts OK')}</span><b class="num ${ok < c.accounts.length ? 'c-warn' : ''}">${ok}<small class="c-muted">/${c.accounts.length}</small></b></div>
        <div class="box" data-d="k:cloud_regions"><span>${tt('地域', 'Regions')}</span><b class="num">${c.regions}</b></div>
        <div class="box" data-d="k:cloud_res"><span>${tt('未监控', 'Unmonitored')}</span><b class="num c-muted">${c.total - c.monitored}</b></div></div></div>`,
      tt(c.providers.length + ' 家云 · ' + c.accounts.length + ' 个账号', c.providers.length + ' providers · ' + c.accounts.length + ' accounts')]; }},
  cloud_providers:{en:'Providers', r(w, D){
    const c = D.cloud; if(!c || !c.providers.length) return noCloud();
    const mx = Math.max(1, ...c.providers.map(p => p.total));
    return [`<div class="stk">${c.providers.map(p => { const sp = Object.entries(p.spend || {}).map(([cur, v]) => money(v, cur)).join(' + ');
      return `<div class="st" data-d="cp:${esc(p.provider)}"><div class="h"><span><i class="dot" style="background:${PROV_COL[p.provider] || 'var(--brand)'}"></i>${esc(EN ? p.en : p.zh)}</span>
        <span class="num">${p.running}<small class="c-muted">/${p.total}</small>${sp ? ` · <span class="c-brand">${esc(sp)}</span>` : ''}</span></div>
        <div class="tr stack"><i style="width:${100 * p.running / mx}%;background:${PROV_COL[p.provider] || 'var(--brand)'}"></i><i style="width:${100 * (p.total - p.running) / mx}%;background:rgba(var(--muted-rgb),.45)"></i></div></div>`; }).join('')}</div>`,
      tt('运行 / 总数 · 本月费用', 'Running / total · this month')]; }},
  cloud_trend:{en:'Cloud Load', r(w, D, box){
    const c = D.cloud; if(!c) return noCloud();
    const C = {cpu:'var(--brand)', cpu_max:'var(--danger)', mem:'var(--warn)'}, N = {cpu:tt('CPU 均值', 'CPU avg'), cpu_max:tt('CPU 峰值', 'CPU peak'), mem:tt('内存均值', 'Memory avg')};
    const ls = (w.props.series || ['cpu', 'cpu_max', 'mem']).map(k => ({color:C[k], name:N[k], area:k === 'cpu', vals:(c.trend || {})[k] || [], start:c.trend.start, step:c.trend.step}));
    if(!ls.some(l => l.vals.some(num))) return [`<div class="empty">${tt('暂无云监控数据（每次采集记录一个点）', 'No cloud metrics yet (one point per collection)')}</div>`];
    const lg = `<div class="lg" style="position:absolute;right:calc(14*var(--u));top:0">${ls.map(l => `<span><i style="background:${l.color}"></i>${l.name}</span>`).join('')}</div>`;
    return [lg + lineChart({w:box.w, h:box.h}, ls, {max:100, ticks:[0, 20, 40, 60, 80, 100], fmt:t => Math.round(t) + '%', start:ls[0].start, step:ls[0].step}),
      tt('24 小时均值 · ' + c.running + ' 台运行中', '24 h average · ' + c.running + ' running')]; }},
  cloud_spend:{en:'Cloud Spend', r(w, D, box){
    const c = D.cloud; if(!c) return noCloud();
    const cur = mainCur(c), ser = (c.spend.series || {})[cur] || [], per = c.spend.periods || [];
    if(!cur || !ser.some(num)) return [`<div class="empty">${tt('暂无账单数据（各家云账单有延迟）', 'No billing data yet (cloud bills lag)')}</div>`];
    const k = K(), L = 46 * k, B = 20 * k, T = 8 * k, bh = Math.max(40, box.h - (c.spend.budget.length ? 52 * k : 0)), iw = box.w - L - 6 * k, ih = bh - B - T, n = ser.length;
    const ticks = axisTicks(Math.max(1, ...ser.filter(num)) * 1.1), top = ticks[ticks.length - 1], bw = iw / n * .55;
    let g = ticks.map(v => `<line x1="${L}" x2="${box.w}" y1="${(T + ih - v / top * ih).toFixed(1)}" y2="${(T + ih - v / top * ih).toFixed(1)}" style="stroke:rgba(var(--brand-rgb),.1)"/><text x="${L - 5 * k}" y="${(T + ih - v / top * ih).toFixed(1)}" text-anchor="end" dominant-baseline="middle">${esc(money(v, cur))}</text>`).join('');
    ser.forEach((v, i) => { const h = num(v) ? v / top * ih : 0, x = L + (i + .5) * iw / n - bw / 2, last = i === n - 1;
      g += `<rect x="${x.toFixed(1)}" y="${(T + ih - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(0, h).toFixed(1)}" rx="${2 * k}" style="fill:${last ? 'var(--brand)' : 'rgba(var(--brand-rgb),.45)'}${last ? ';filter:drop-shadow(0 0 ' + 5 * k + 'px var(--brand))' : ''}" data-tip="${esc(per[i] + ' · ' + money(v, cur))}" data-d="cm:${esc(per[i])}"/>`;
      g += `<text x="${(L + (i + .5) * iw / n).toFixed(1)}" y="${bh - 4 * k}" text-anchor="middle">${esc((per[i] || '').slice(5))}${tt('月', '')}</text>`; });
    const bud = (c.spend.budget || []).slice().sort((a, b) => (b.pct || 0) - (a.pct || 0))[0];
    const foot = bud ? `<div class="st" data-d="k:cloud_spend" style="margin-top:calc(4*var(--u))"><div class="h"><span>${tt('预算', 'Budget')} · ${sk(bud.account)}</span><span class="num ${bud.pct >= 100 ? 'c-danger' : bud.pct >= 90 ? 'c-warn' : ''}">${num(bud.pct) ? bud.pct + '%' : '--'}</span></div><div class="tr"><i class="${bud.pct >= 100 ? 'crit' : bud.pct >= 90 ? 'warn' : ''}" style="width:${clamp(bud.pct || 0, 0, 100)}%"></i></div></div>` : '';
    const t = (c.spend.totals || {})[cur], pv = (c.spend.prev || {})[cur];
    return [`<svg class="svg" viewBox="0 0 ${box.w} ${bh}" width="${box.w}" height="${bh}">${g}</svg>${foot}`,
      `${tt('本月至今', 'Month to date')} <b class="num c-brand">${esc(money(t, cur))}</b>${num(pv) && pv ? ` · <span class="c-muted">${tt('上月', 'Last month')} ${esc(money(pv, cur))}</span>` : ''}`]; }},
  cloud_top:{en:'Top Cloud Hosts', r(w, D){
    const c = D.cloud; if(!c) return noCloud();
    const m = w.props.metric || 'cpu', list = (c.resources || []).filter(r => num(r[m])).sort((a, b) => b[m] - a[m]).slice(0, w.props.limit || 8);
    if(!list.length) return [`<div class="empty">${tt('暂无数据', 'No data')}</div>`];
    return [`<div class="bars">${list.map(r => { const lv = lvOf(r[m], 70, 85);
      return `<div class="br" ${crow(r)}><span class="n"><i class="dot" style="background:${PROV_COL[r.provider] || 'var(--brand)'}"></i>${sk(r.name)}</span><span class="tr"><i class="${lv}" style="width:${clamp(r[m], 0, 100).toFixed(1)}%"></i></span><span class="v num ${lv ? 'c-' + (lv === 'crit' ? 'danger' : 'warn') : ''}">${fmtN(r[m])}%</span></div>`; }).join('')}</div>`,
      m === 'cpu' ? tt('CPU 使用率', 'CPU usage') : tt('内存使用率', 'Memory usage')]; }},
  cloud_heat:{en:'Cloud Heatmap', r(w, D, box){
    const c = D.cloud; if(!c || !(c.resources || []).length) return noCloud();
    const m = w.props.metric || 'cpu', ml = c.resources.filter(r => r.metric !== false), list = ml.length ? ml : c.resources, n = list.length, ar = box.w / Math.max(1, box.h - 20 * K());
    const cols = Math.max(1, Math.round(Math.sqrt(n * ar))), rows = Math.ceil(n / cols), big = (box.w / cols) > 70 * K() && ((box.h - 20 * K()) / rows) > 34 * K();
    const bg = r => r.status === 'error' ? 'rgba(var(--danger-rgb),.55)' : r.status !== 'running' ? 'rgba(var(--muted-rgb),.22)' : heatColor(r[m]);
    return [`<div style="display:flex;flex-direction:column;height:100%"><div class="tiles" style="flex:1;grid-template-columns:repeat(${cols},1fr);grid-template-rows:repeat(${rows},1fr)">${list.map(r =>
      `<div class="tile" ${crow(r)} style="background:${bg(r)}">${big ? `<span data-i18n-skip>${esc(r.name)}</span><span class="num">${r.status !== 'running' ? esc(tt(CSTN[r.status] || r.status, r.status)) : num(r[m]) ? fmtN(r[m]) + '%' : '--'}</span>` : ''}</div>`).join('')}</div>
      <div class="lg" style="justify-content:space-between;margin-top:calc(6*var(--u))"><span>${tt('低负载', 'Low')}</span><span><i style="background:rgba(var(--accent-rgb),.6)"></i><i style="background:rgba(var(--ok-rgb),.7)"></i><i style="background:rgba(var(--warn-rgb),.8)"></i><i style="background:rgba(var(--danger-rgb),.9)"></i></span><span>${tt('高负载', 'High')}</span></div></div>`,
      tt(n + ' 个资源 · ', n + ' resources · ') + (m === 'cpu' ? 'CPU' : tt('内存', 'Memory'))]; }},
  cloud_types:{en:'Resource Types', r(w, D, box){
    const c = D.cloud; if(!c || !c.by_type.length) return noCloud();
    const pal = ['var(--brand)', 'var(--third)', 'var(--accent)', 'var(--warn)', 'var(--ok)', 'rgba(var(--muted-rgb),.8)'];
    const parts = c.by_type.slice(0, 6).map(([t, v, zh, en], i) => ({k:t, v, name:tt(zh || t.toUpperCase(), en || t.toUpperCase()), color:pal[i]})), tot = sum(parts.map(p => p.v)), sz = Math.max(40, Math.min(box.h, box.w * .45));
    return [`<div style="display:flex;align-items:center;gap:calc(14*var(--u));height:100%">${donut(sz, parts, tot, tt('资源', 'resources'))}
      <div class="stk" style="flex:1;min-width:0">${parts.map(p => `<div class="st" data-d="ct:${esc(p.k)}"><div class="h"><span><i class="dot" style="background:${p.color}"></i><span data-i18n-skip>${esc(p.name)}</span></span><span class="num" style="color:${p.color}">${p.v} <small class="c-muted">${tot ? Math.round(100 * p.v / tot) : 0}%</small></span></div><div class="tr"><i style="width:${tot ? 100 * p.v / tot : 0}%;background:${p.color}"></i></div></div>`).join('')}</div></div>`]; }},
  cloud_regions:{en:'Regions', r(w, D){
    const c = D.cloud; if(!c || !c.by_region.length) return noCloud();
    const l = c.by_region.slice(0, w.props.limit || 10), mx = Math.max(1, ...l.map(g => g.total));
    return [`<div class="stk">${l.map(g => `<div class="st" data-d="cr:${esc(g.provider + '|' + g.region)}"><div class="h"><span><i class="dot" style="background:${PROV_COL[g.provider] || 'var(--brand)'}"></i><span class="mono" data-i18n-skip>${esc(g.region)}</span></span>
      <span class="num">${g.running}<small class="c-muted">/${g.total}</small>${num(g.cpu) ? ` · <span class="${lvOf(g.cpu, 70, 85) ? 'c-warn' : 'c-brand'}">${fmtN(g.cpu)}%</span>` : ''}</span></div>
      <div class="tr"><i style="width:${100 * g.total / mx}%;background:${PROV_COL[g.provider] || 'var(--brand)'}"></i></div></div>`).join('')}</div>`,
      tt(c.regions + ' 个地域 · 运行 / 总数 · CPU', c.regions + ' regions · running / total · CPU')]; }},
  cloud_accounts:{en:'Cloud Accounts', r(w, D){
    const c = D.cloud; if(!c) return noCloud();
    const H = {ok:['ok', tt('正常', 'OK')], error:['crit', tt('连接失败', 'Failing')], stale:['warn', tt('数据过期', 'Stale')], pending:['mute', tt('等待采集', 'Pending')], disabled:['mute', tt('已停用', 'Disabled')]};
    return [`<div class="list scroll">${c.accounts.map(a => { const h = H[a.health] || ['mute', a.health];
      return `<div class="al ${h[0] === 'crit' ? 'crit' : h[0] === 'warn' ? 'warn' : ''}" data-d="ca:${a.id}"><div class="top"><i class="dot" style="background:${PROV_COL[a.provider] || 'var(--brand)'}"></i>${sk(a.name)}<span class="tag ${h[0]}" style="margin-left:auto">${h[1]}</span></div>
        <div class="msg">${esc(provName(c, a.provider))} · ${tt('资源 ' + a.monitored + '/' + a.resources, a.monitored + '/' + a.resources + ' resources')}${a.regions ? tt(' · ' + a.regions + ' 个地域', ' · ' + a.regions + ' regions') : ''}${a.last_ok ? ' · ' + esc(ago(a.last_ok)) : ''}</div></div>`; }).join('')}</div>`,
      tt(c.accounts.length + ' 个账号', c.accounts.length + ' accounts')]; }},
  cloud_expiry:{en:'Expiring Soon', r(w, D){
    const c = D.cloud; if(!c) return noCloud();
    const days = w.props.days || 30, l = (c.resources || []).filter(r => r.days_left != null && r.days_left <= days).sort((a, b) => a.days_left - b.days_left).slice(0, w.props.limit || 10);
    if(!l.length) return [`<div class="empty">${tt(days + ' 天内没有到期的资源', 'Nothing expires within ' + days + ' days')}</div>`, '<span class="tag ok">OK</span>'];
    return [`<table class="tbl"><thead><tr><th style="width:46%">${tt('资源', 'Resource')}</th><th>${tt('云', 'Cloud')}</th><th class="r">${tt('剩余', 'Left')}</th></tr></thead><tbody>${l.map(r =>
      `<tr ${crow(r)}><td><i class="dot" style="background:${r.days_left <= 3 ? 'var(--danger)' : r.days_left <= 15 ? 'var(--warn)' : 'var(--ok)'}"></i>${sk(r.name)}</td><td>${esc(provName(c, r.provider))}</td>
        <td class="r num ${r.days_left <= 3 ? 'c-danger' : r.days_left <= 15 ? 'c-warn' : ''}">${Math.max(0, r.days_left)} ${tt('天', 'd')}</td></tr>`).join('')}</tbody></table>`,
      `<span class="tag ${l.some(r => r.days_left <= 3) ? 'crit' : 'warn'}">${l.length}</span>`]; }},
  cloud_idle:{en:'Idle Resources', r(w, D){
    const c = D.cloud; if(!c) return noCloud();
    const l = (c.resources || []).filter(r => r.idle).slice(0, w.props.limit || 10);
    if(!l.length) return [`<div class="empty">${tt('没有闲置资源', 'No idle resources')}</div>`];
    return [`<table class="tbl"><thead><tr><th style="width:46%">${tt('资源', 'Resource')}</th><th>${tt('规格', 'Spec')}</th><th class="r">CPU</th></tr></thead><tbody>${l.map(r =>
      `<tr ${crow(r)}><td>${sk(r.name)}</td><td class="mono" data-i18n-skip>${esc(r.spec || '')}</td><td class="r num">${r.idle_why === 'unused' ? esc(tt('未使用', 'Unused')) : fmtN(r.cpu) + '%'}</td></tr>`).join('')}</tbody></table>`,
      tt('可考虑降配或释放', 'Consider downsizing or releasing')]; }},
  cloud_table:{en:'Cloud Resources', r(w, D){
    const c = D.cloud; if(!c) return noCloud();
    const rows = (c.resources || []).slice(0, w.props.limit || 14);
    const bar = v => num(v) ? `<span class="mini"><i class="${lvOf(v, 70, 85)}" style="width:${clamp(v, 0, 100)}%"></i></span><span class="num">${fmtN(v)}%</span>` : '--';
    return [`<table class="tbl"><thead><tr><th style="width:26%">${tt('名称', 'Name')}</th><th>${tt('云 / 地域', 'Cloud / region')}</th><th>${tt('状态', 'State')}</th><th>CPU</th><th>${tt('内存', 'Memory')}</th><th class="r">${tt('到期', 'Expires')}</th></tr></thead><tbody>${rows.map(r =>
      `<tr ${crow(r)}><td>${sk(r.name)}</td><td>${esc(provName(c, r.provider))} <span class="c-muted mono" data-i18n-skip>${esc(r.region)}</span></td><td>${cstat(r.status)}</td><td>${bar(r.cpu)}</td><td>${bar(r.mem)}</td>
        <td class="r num">${r.days_left == null ? '<span class="c-muted">' + tt('按量', 'PAYG') + '</span>' : r.days_left + tt(' 天', ' d')}</td></tr>`).join('')}</tbody></table>`, tt(c.monitored + ' 个资源', c.monitored + ' resources')]; }},
});

/* ------------------------------------------------------------------ 1.6.3 下钻：悬停提示 + 点击详情（只用本页已有的数据，分享页同样受范围限制） */
const DD = {stack:[], el:null, tip:null};
const STN_EN = {ok:'OK', warn:'Warning', crit:'Critical', offline:'Offline', maint:'Maintenance', pending:'Pending'};
const stName = st => tt(STN[st] || st, STN_EN[st] || st);
const kv = (k, v, cls) => v == null || v === '' ? '' : `<div class="dd-kv"><span>${k}</span><b class="${cls || ''}" data-i18n-skip>${v}</b></div>`;
const pctv = v => num(v) ? fmtN(v) + '%' : null;
const ddItem = (d, name, right, lv) => `<div class="dd-it" data-d="${esc(d)}"><i class="dot" style="background:${COL[lv] || STC[lv] || CST[lv] || 'var(--brand)'}"></i><span class="n" data-i18n-skip>${esc(name)}</span><span class="v num" data-i18n-skip>${esc(right == null ? '' : right)}</span><b class="go">›</b></div>`;
function srvItem(s){ return ddItem('s:' + s.id, s.name, s.status === 'offline' ? stName('offline') : [pctv(s.cpu), pctv(s.mem)].filter(Boolean).join(' · '), s.status); }
function resItem(r){ return ddItem('c:' + r.id, r.name, r.status !== 'running' ? tt(CSTN[r.status] || r.status, r.status) : [pctv(r.cpu), pctv(r.mem)].filter(Boolean).join(' · '), r.status === 'running' ? (lvOf(r.cpu, 70, 85) || 'ok') : r.status === 'error' ? 'crit' : 'pending'); }
function siteItem(x){ return ddItem('site:' + x.id, x.name, x.ok ? (num(x.ms) ? x.ms + 'ms' : '') : tt('不可用', 'Down'), x.ok === 0 ? 'crit' : x.lv); }
function alertItem(a){ return ddItem('a:' + a.id + '|' + a.key, a.target + ' · ' + a.t, a.since ? ago(a.since) : '', a.lv); }
function tkItem(x){ return ddItem('t:' + x.no, x.no + ' · ' + x.title, x.priority, x.overdue ? 'crit' : x.status === 'new' ? 'warn' : 'ok'); }
function list(items, max){ return items.length ? `<div class="dd-list">${items.slice(0, max || 40).join('')}</div>${items.length > (max || 40) ? `<div class="c-muted dd-more">${tt('还有 ' + (items.length - (max || 40)) + ' 项', (items.length - (max || 40)) + ' more')}</div>` : ''}` : `<div class="c-muted dd-none">${tt('无', 'None')}</div>`; }
function info(key){
  const D = S.data || {}, c = D.cloud, i = key.indexOf(':'), t = key.slice(0, i), id = key.slice(i + 1);
  const sv = D.servers || [], al = D.alerts || [];
  if(t === 's'){ const x = sv.find(s => String(s.id) === id); if(!x) return null;
    const mine = al.filter(a => String(a.id) === id);
    return {title:x.name, sub:stName(x.status), lv:x.status, tip:[stName(x.status), x.status !== 'offline' ? ['CPU ' + (pctv(x.cpu) || '--'), tt('内存 ', 'Mem ') + (pctv(x.mem) || '--'), tt('磁盘 ', 'Disk ') + (pctv(x.disk) || '--')].join(' · ') : ''].filter(Boolean).join(' · '),
      body:`<div class="dd-g">${kv('CPU', pctv(x.cpu), lvOf(x.cpu, 70, 85) ? 'c-warn' : '')}${kv(tt('内存', 'Memory'), pctv(x.mem))}${kv(tt('磁盘（最高）', 'Disk (max)'), pctv(x.disk))}${kv(tt('负载 / 核', 'Load / core'), num(x.load) ? (+x.load).toFixed(2) : null)}
        ${kv(tt('入流量', 'In'), num(x.rx) ? fmtBps(x.rx).join(' ') : null)}${kv(tt('出流量', 'Out'), num(x.tx) ? fmtBps(x.tx).join(' ') : null)}${kv(tt('最近采集', 'Last sample'), x.ts ? hms(x.ts) : null)}</div>
        ${(x.disks || []).length ? `<h4>${tt('分区', 'Partitions')}</h4><div class="stk">${x.disks.map(d => `<div class="st"><div class="h"><span data-i18n-skip>${esc(d.mount)}</span><span class="num">${d.used && d.size ? esc(d.used + ' / ' + d.size) + ' · ' : ''}${fmtN(d.pct)}%</span></div><div class="tr"><i class="${lvOf(d.pct, 80, 90)}" style="width:${clamp(d.pct, 0, 100)}%"></i></div></div>`).join('')}</div>` : ''}
        ${(x.watch || []).length ? `<h4>${tt('服务 / 容器', 'Services / containers')}</h4><div class="dd-chips">${x.watch.map(w => `<span class="tag ${w.ok ? 'ok' : 'crit'}" data-i18n-skip>${esc(w.name)}</span>`).join('')}</div>` : ''}
        <h4>${tt('当前告警', 'Active alerts')} (${mine.length})</h4>${list(mine.map(alertItem))}`}; }
  if(t === 'site'){ const x = (D.sites || []).find(z => String(z.id) === id); if(!x) return null;
    const days = x.cert ? Math.floor((x.cert - Date.now() / 1000) / 86400) : null, mine = al.filter(a => a.id === 'site:' + id);
    return {title:x.name, sub:x.ok ? tt('可访问', 'Up') : tt('不可用', 'Down'), lv:x.ok === 0 ? 'crit' : x.lv, tip:[x.ok ? tt('可访问', 'Up') : tt('不可用', 'Down'), num(x.ms) ? x.ms + 'ms' : '', days != null ? tt('证书 ' + days + ' 天', 'cert ' + days + ' d') : ''].filter(Boolean).join(' · '),
      body:`<div class="dd-g">${kv(tt('地址', 'URL'), x.url ? esc(x.url) : null)}${kv(tt('响应', 'Response'), num(x.ms) && x.ok ? x.ms + ' ms' : null)}${kv(tt('HTTP 状态', 'HTTP status'), x.status)}${kv(tt('24 小时可用', '24 h uptime'), num(x.up24) ? (+x.up24).toFixed(2) + '%' : null)}${kv(tt('证书剩余', 'Certificate'), days != null ? days + tt(' 天', ' days') : null, days != null && days < 7 ? 'c-danger' : days != null && days < 21 ? 'c-warn' : '')}</div>
        ${(x.series || []).some(num) ? `<h4>${tt('响应时间', 'Response time')}</h4><div class="dd-spark">${spark(x.series, 'var(--brand)')}</div>` : ''}<h4>${tt('当前告警', 'Active alerts')} (${mine.length})</h4>${list(mine.map(alertItem))}`}; }
  if(t === 'a'){ const [oid, ak] = [id.slice(0, id.lastIndexOf('|')), id.slice(id.lastIndexOf('|') + 1)], a = al.find(x => String(x.id) === oid && x.key === ak); if(!a) return null;
    const tgt = oid.startsWith('site:') ? siteItem((D.sites || []).find(z => 'site:' + z.id === oid) || {id:oid.slice(5), name:a.target}) : (sv.find(z => String(z.id) === oid) ? srvItem(sv.find(z => String(z.id) === oid)) : '');
    return {title:a.target, sub:a.lv === 'crit' ? tt('严重告警', 'Critical alert') : tt('警告', 'Warning'), lv:a.lv, tip:a.t + (a.since ? ' · ' + ago(a.since) : ''),
      body:`<div class="dd-msg ${a.lv}" data-i18n-skip>${esc(a.t)}</div><div class="dd-g">${kv(tt('开始', 'Since'), a.since ? hms(a.since) + ' · ' + esc(ago(a.since)) : null)}${kv(tt('告警项', 'Check'), esc(a.key))}</div>${tgt ? `<h4>${tt('对象', 'Object')}</h4><div class="dd-list">${tgt}</div>` : ''}`}; }
  if(t === 't'){ const tk = D.tickets || {}, x = (tk.items || []).concat(tk.recent || [], tk.top ? [tk.top] : []).find(z => z.no === id); if(!x) return null;
    const STK = {new:tt('待处理', 'New'), processing:tt('处理中', 'In progress'), pending:tt('挂起', 'On hold'), resolved:tt('已解决', 'Resolved'), closed:tt('已关闭', 'Closed')};
    return {title:x.no, sub:STK[x.status] || x.status, lv:x.overdue ? 'crit' : 'warn', tip:x.title + ' · ' + (STK[x.status] || x.status),
      body:`<div class="dd-msg" data-i18n-skip>${esc(x.title)}</div><div class="dd-g">${kv(tt('优先级', 'Priority'), esc(x.priority))}${kv(tt('状态', 'Status'), STK[x.status] || esc(x.status))}${kv(tt('处理人', 'Assignee'), x.assignee ? esc(x.assignee) : tt('未分配', 'Unassigned'))}
        ${kv(tt('关联对象', 'Object'), x.target ? esc(x.target) : null)}${kv(tt('创建', 'Created'), x.created_at ? esc(ago(x.created_at)) : null)}${kv(tt('是否超时', 'Overdue'), x.overdue ? tt('已超时', 'Overdue') : tt('否', 'No'), x.overdue ? 'c-danger' : '')}</div>
        ${tk.top && tk.top.no === x.no && (tk.top.timeline || []).length ? `<h4>${tt('处置时间线', 'Timeline')}</h4><div class="dd-tl">${tk.top.timeline.slice(-10).map(e => `<div><span class="num c-muted">${hm(e.ts)}</span> <span data-i18n-skip>${esc(e.text || '')}</span></div>`).join('')}</div>` : ''}`}; }
  if(t === 'c' && c){ const r = (c.resources || []).find(z => z.id === id); if(!r) return null;
    return {title:r.name, sub:provName(c, r.provider) + ' · ' + (r.region || ''), lv:r.status === 'error' ? 'crit' : r.status === 'running' ? (lvOf(r.cpu, 70, 85) || 'ok') : 'pending',
      tip:[tt(CSTN[r.status] || r.status, r.status), r.status === 'running' ? ['CPU ' + (pctv(r.cpu) || '--'), tt('内存 ', 'Mem ') + (pctv(r.mem) || '--')].join(' · ') : '', r.days_left != null ? tt('剩 ' + r.days_left + ' 天', r.days_left + ' d left') : ''].filter(Boolean).join(' · '),
      body:`<div class="dd-g">${kv(tt('状态', 'State'), cstat(r.status) + (r.raw_status ? ' <span class="c-muted">' + esc(r.raw_status) + '</span>' : ''))}${kv('CPU', pctv(r.cpu), lvOf(r.cpu, 70, 85) ? 'c-warn' : '')}${kv(tt('内存', 'Memory'), pctv(r.mem))}
        ${kv(tt('类型', 'Type'), esc((r.type || '').toUpperCase()))}${kv(tt('规格', 'Spec'), esc([r.spec, r.cpus ? r.cpus + ' vCPU' : '', r.mem_gb ? r.mem_gb + ' GB' : ''].filter(Boolean).join(' · ')))}
        ${kv(tt('账号', 'Account'), esc(r.account))}${kv(tt('地域 / 可用区', 'Region / zone'), esc([r.region, r.zone].filter(Boolean).join(' / ')))}${kv(tt('内网 IP', 'Private IP'), r.ip_private ? esc(r.ip_private) : null)}${kv(tt('公网 IP', 'Public IP'), r.ip_public ? esc(r.ip_public) : null)}
        ${kv(tt('到期', 'Expires'), r.days_left == null ? tt('按量付费', 'Pay as you go') : esc((r.expires || '').slice(0, 10)) + ' · ' + r.days_left + tt(' 天', ' d'), r.days_left != null && r.days_left <= 3 ? 'c-danger' : r.days_left != null && r.days_left <= 15 ? 'c-warn' : '')}
        ${kv(tt('资源 ID', 'Resource ID'), esc(r.res_id))}${kv(tt('最近指标', 'Last metrics'), r.metrics_at ? hms(r.metrics_at) : null)}${kv(tt('闲置', 'Idle'), r.idle ? tt('是（24 小时 CPU 均值很低）', 'Yes (very low 24 h CPU)') : null, 'c-warn')}</div>`}; }
  if(t === 'ca' && c){ const a = c.accounts.find(z => String(z.id) === id); if(!a) return null; const rs = (c.resources || []).filter(r => r.account === a.name);
    return {title:a.name, sub:provName(c, a.provider), lv:a.health === 'ok' ? 'ok' : a.health === 'error' ? 'crit' : 'warn', tip:provName(c, a.provider) + ' · ' + tt('资源 ', '') + a.monitored + '/' + a.resources + (a.last_ok ? ' · ' + ago(a.last_ok) : ''),
      body:`<div class="dd-g">${kv(tt('状态', 'Health'), esc(a.health))}${kv(tt('资源（监控 / 全部）', 'Resources (monitored / all)'), a.monitored + ' / ' + a.resources)}${kv(tt('地域', 'Regions'), a.regions || null)}${kv(tt('采集间隔', 'Interval'), a.interval ? Math.round(a.interval / 60) + tt(' 分钟', ' min') : null)}${kv(tt('最近成功', 'Last success'), a.last_ok ? esc(ago(a.last_ok)) : null)}</div>
        ${a.error ? `<div class="dd-msg crit" data-i18n-skip>${esc(a.error)}</div>` : ''}${a.warning ? `<div class="dd-msg warn" data-i18n-skip>${esc(a.warning)}</div>` : ''}<h4>${tt('资源', 'Resources')} (${rs.length})</h4>${list(rs.map(resItem))}`}; }
  const cloudList = (title, rs, sub) => ({title, sub:sub || tt(rs.length + ' 个资源', rs.length + ' resources'), tip:title + ' · ' + rs.length, body:list(rs.map(resItem), 60)});
  if(t === 'cp' && c){ const p = c.providers.find(z => z.provider === id); const rs = (c.resources || []).filter(r => r.provider === id);
    const o = cloudList(provName(c, id), rs); if(p){ o.body = `<div class="dd-g">${kv(tt('运行 / 总数', 'Running / total'), p.running + ' / ' + p.total)}${kv(tt('停止', 'Stopped'), p.stopped)}${kv(tt('异常', 'Failed'), p.error, p.error ? 'c-danger' : '')}${kv(tt('地域', 'Regions'), p.regions)}${kv(tt('本月费用', 'This month'), Object.entries(p.spend || {}).map(([k, v]) => money(v, k)).join(' + ') || null)}</div>` + o.body; } return o; }
  if(t === 'ct' && c) return cloudList((x => x && x[2] ? tt(x[2], x[3] || x[2]) : id.toUpperCase())((c.by_type || []).find(x => x[0] === id)), (c.resources || []).filter(r => (r.type || '-') === id));
  if(t === 'cr' && c){ const [pv, rg] = id.split('|'); return cloudList(rg, (c.resources || []).filter(r => r.provider === pv && (r.region || '-') === rg), provName(c, pv)); }
  if(t === 'cs' && c) return cloudList(tt(CSTN[id] || id, id), (c.resources || []).filter(r => r.status === id));
  if(t === 'cm' && c){ const items = (c.spend.items || []); return {title:id, sub:tt('账单明细（本月前 10 项）', 'Top bill items (this month)'), tip:id,
      body:items.length ? `<div class="dd-list">${items.map(x => `<div class="dd-it"><span class="n" data-i18n-skip>${esc(x.service || x.name || x.product || '')}</span><span class="v num">${esc(money(x.amount, x.currency || mainCur(c)))}</span></div>`).join('')}</div>` : `<div class="c-muted dd-none">${tt('无明细', 'No line items')}</div>`}; }
  if(t === 'st'){ const [st, kind] = id.split('|'); const l = objs(D, kind || 'all').filter(o => o.status === st);
    return {title:stName(st), sub:tt(l.length + ' 个对象', l.length + ' objects'), lv:st, tip:stName(st) + ' · ' + l.length, body:list(l.map(o => String(o.id).startsWith('site:') ? siteItem((D.sites || []).find(z => 'site:' + z.id === o.id) || {id:String(o.id).slice(5), name:o.name}) : srvItem(o)), 60)}; }
  if(t === 'g'){ const g = (D.groups || []).find(z => z.name === id), l = sv.filter(s => g ? s.group_id === g.id : !s.group_id);
    return {title:id || tt('未分组', 'Ungrouped'), sub:tt(l.length + ' 个对象', l.length + ' objects'), tip:(id || tt('未分组', 'Ungrouped')) + ' · ' + l.length, body:list(l.map(srvItem), 60)}; }
  if(t === 'k'){ const lab = (S.cat.kpis && S.cat.kpis.props.metrics.options[id]) || (S.cat.gauges && S.cat.gauges.props.metrics.options[id]) || id;
    const sortBy = m => sv.filter(s => num(s[m])).sort((a, b) => b[m] - a[m]).map(srvItem);
    let body = '';
    if(id === 'online' || id === 'availability') body = list(sv.slice().sort((a, b) => (a.status === 'offline' ? -1 : 0) - (b.status === 'offline' ? -1 : 0)).map(srvItem), 60);
    else if(id === 'devices') body = list(sv.filter(s => s.kind === 'devices').map(srvItem), 60);
    else if(id === 'alerts' || id === 'alerts_today') body = list(al.map(alertItem), 60);
    else if(id === 'crit') body = list(al.filter(a => a.lv === 'crit').map(alertItem), 60);
    else if(/^tickets|mttr|sla$/.test(id)) body = list(((D.tickets || {}).items || []).map(tkItem), 60);
    else if(id === 'sites_up' || id === 'resp_ms') body = list((D.sites || []).map(siteItem), 60);
    else if(id === 'cpu' || id === 'mem' || id === 'disk') body = list(sortBy(id), 60);
    else if(id === 'net') body = list(sv.filter(s => num(s.rx) || num(s.tx)).sort((a, b) => ((b.rx || 0) + (b.tx || 0)) - ((a.rx || 0) + (a.tx || 0))).map(s => ddItem('s:' + s.id, s.name, fmtBps((s.rx || 0) + (s.tx || 0)).join(' '), s.status)), 60);
    else if(id === 'oncall') body = list(((D.oncall || {}).now || []).map(p => `<div class="dd-it"><span class="n" data-i18n-skip>${esc(p.name + (p.role ? ' · ' + p.role : ''))}</span><span class="v" data-i18n-skip>${esc(p.ticket ? p.ticket.no : (p.contact || ''))}</span></div>`));
    else if(id === 'sec_score'){ const x = D.security; body = x ? `<div class="dd-g">${kv(tt('平均评分', 'Average score'), x.score)}${kv(tt('严重', 'Critical'), x.crit, 'c-danger')}${kv(tt('警告', 'Warnings'), x.warn, 'c-warn')}${kv(tt('资产', 'Assets'), x.assets)}</div><h4>${tt('评分最低', 'Lowest scores')}</h4>` + list((x.worst || []).map(w => `<div class="dd-it"><span class="n" data-i18n-skip>${esc(w.name)}</span><span class="v num">${w.score}</span></div>`)) : ''; }
    else if(id.startsWith('cloud_') && c){ const rs = c.resources || [];
      if(id === 'cloud_accounts') body = list(c.accounts.map(a => ddItem('ca:' + a.id, a.name, a.health, a.health === 'ok' ? 'ok' : a.health === 'error' ? 'crit' : 'warn')));
      else if(id === 'cloud_spend') body = `<div class="dd-g">${Object.entries(c.spend.totals || {}).map(([k, v]) => kv(tt('本月 ', 'This month ') + k, money(v, k))).join('')}${Object.entries(c.spend.prev || {}).map(([k, v]) => kv(tt('上月 ', 'Last month ') + k, money(v, k))).join('')}</div>`
        + ((c.spend.budget || []).length ? `<h4>${tt('预算', 'Budgets')}</h4>` + list(c.spend.budget.map(b => `<div class="dd-it"><span class="n" data-i18n-skip>${esc(b.account)}</span><span class="v num ${b.pct >= 100 ? 'c-danger' : ''}">${num(b.pct) ? b.pct + '%' : '--'}</span></div>`)) : '')
        + ((c.spend.items || []).length ? `<h4>${tt('本月费用最高的项目', 'Largest bill items this month')}</h4>` + list(c.spend.items.map(x => `<div class="dd-it"><span class="n" data-i18n-skip>${esc(x.service || x.name || x.product || '')}</span><span class="v num">${esc(money(x.amount, x.currency || mainCur(c)))}</span></div>`)) : '');
      else if(id === 'cloud_expiring') body = list(rs.filter(r => r.days_left != null && r.days_left <= 30).sort((a, b) => a.days_left - b.days_left).map(r => ddItem('c:' + r.id, r.name, r.days_left + tt(' 天', ' d'), r.days_left <= 3 ? 'crit' : 'warn')), 60);
      else if(id === 'cloud_idle') body = list(rs.filter(r => r.idle).map(resItem), 60);
      else if(id === 'cloud_regions') body = list(c.by_region.map(g => ddItem('cr:' + g.provider + '|' + g.region, g.region, g.running + '/' + g.total, 'ok')), 60);
      else if(id === 'cloud_running') body = list(rs.filter(r => r.status === 'running').map(resItem), 60);
      else if(id === 'cloud_alerts') body = list(rs.filter(r => r.status === 'error' || (r.days_left != null && r.days_left <= 15) || lvOf(r.cpu, 70, 85)).map(resItem).concat(c.accounts.filter(a => a.health === 'error').map(a => ddItem('ca:' + a.id, a.name, tt('连接失败', 'Failing'), 'crit'))), 60);
      else if(id === 'cloud_cpu' || id === 'cloud_mem'){ const m = id === 'cloud_cpu' ? 'cpu' : 'mem'; body = list(rs.filter(r => num(r[m])).sort((a, b) => b[m] - a[m]).map(resItem), 60); }
      else body = list(rs.map(resItem), 60); }
    return {title:lab, sub:tt('明细', 'Details'), tip:tt('点击查看明细', 'Click for details'), body}; }
  return null;
}
function ddOpen(key, push){
  const x = info(key); if(!x) return;
  if(!push) DD.stack = [];
  DD.stack.push(key);
  if(!DD.el){ DD.el = document.createElement('aside'); DD.el.className = 'dd'; document.body.appendChild(DD.el);
    DD.el.addEventListener('click', e => { e.stopPropagation(); if(e.target.closest('[data-dd-close]')) return ddClose(); if(e.target.closest('[data-dd-back]')){ DD.stack.pop(); const k = DD.stack.pop(); if(k) ddOpen(k, true); return; }
      const it = e.target.closest('[data-d]'); if(it) ddOpen(it.dataset.d, true); }); }
  DD.el.innerHTML = `<div class="dd-h"><i class="dot" style="background:${COL[x.lv] || STC[x.lv] || 'var(--brand)'}"></i><div class="dd-t"><b data-i18n-skip>${esc(x.title)}</b><span data-i18n-skip>${esc(x.sub || '')}</span></div>
    ${DD.stack.length > 1 ? `<button type="button" class="dd-b" data-dd-back title="${tt('返回', 'Back')}">‹</button>` : ''}<button type="button" class="dd-b" data-dd-close title="${tt('关闭', 'Close')}">×</button></div><div class="dd-body scroll">${x.body}</div>`;
  DD.el.classList.add('on');
  tipHide();
}
function ddClose(){ if(DD.el) DD.el.classList.remove('on'); DD.stack = []; }
function ddRefresh(){ if(DD.el && DD.el.classList.contains('on') && DD.stack.length){ const k = DD.stack.pop(); const keep = DD.stack.slice(); ddOpen(k, true); DD.stack = keep.concat([k]); } }
function tipShow(e, text){
  if(!DD.tip){ DD.tip = document.createElement('div'); DD.tip.className = 'dd-tip'; document.body.appendChild(DD.tip); }
  DD.tip.textContent = text; DD.tip.setAttribute('data-i18n-skip', '');
  const r = DD.tip.getBoundingClientRect(), x = Math.min(innerWidth - r.width - 8, e.clientX + 14), y = e.clientY + 16 + r.height > innerHeight ? e.clientY - r.height - 10 : e.clientY + 16;
  DD.tip.style.transform = `translate(${Math.max(4, x)}px,${Math.max(4, y)}px)`; DD.tip.classList.add('on');
}
function tipHide(){ if(DD.tip) DD.tip.classList.remove('on'); }
document.addEventListener('mousemove', e => {
  if(S.editing){ tipHide(); return; }
  const el = e.target.closest && e.target.closest('[data-tip],[data-d]');
  if(!el || (DD.el && DD.el.contains(el))){ tipHide(); return; }
  let text = el.dataset.tip;
  if(!text && el.dataset.d){ if(el.__tk !== el.dataset.d || !el.__tt){ const x = info(el.dataset.d); el.__tk = el.dataset.d; el.__tt = x ? x.title + (x.tip ? ' · ' + x.tip : '') : ''; } text = el.__tt; }
  if(text) tipShow(e, text); else tipHide();
}, {passive:true});
document.addEventListener('mouseleave', tipHide);
document.addEventListener('click', e => {
  if(S.editing || !e.target.closest) return;
  if(DD.el && DD.el.contains(e.target)) return;
  const el = e.target.closest('#gm [data-d]');
  if(el){ ddOpen(el.dataset.d); return; }
  if(DD.el && DD.el.classList.contains('on') && !e.target.closest('.tools,.hd')) ddClose();
});
document.addEventListener('keydown', e => { if(e.key === 'Escape' && DD.el && DD.el.classList.contains('on')) ddClose(); });

/* ------------------------------------------------------------------ 主题与缩放 */
function themeKey(){ return 'scr_theme:' + (MODE === 'share' ? 's:' + TOKEN.slice(0, 8) : (S.cfg ? S.screens[S.idx].id : '')); }
function themeOf(){
  const q = Q.get('theme'); if(THEMES.includes(q)) return q;
  if(!S.editing){ let p = ''; try{ p = localStorage.getItem(themeKey()) || ''; }catch(e){} if(THEMES.includes(p)) return p; }
  let t = (!S.editing && S.share && S.share.theme) || (S.cfg && S.cfg.theme) || 'auto';
  if(!THEMES.includes(t)) t = S.br.theme_default === 'light' ? 'glacier' : 'cyan';
  return t;
}
function hexRgb(h){ const m = /^#([0-9a-f]{6})$/i.exec(h || ''); if(!m) return ''; const n = parseInt(m[1], 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255].join(','); }
function applyTheme(){
  const el = document.documentElement; el.dataset.theme = themeOf();
  const rgb = S.cfg && hexRgb(S.cfg.accent);
  if(rgb){ el.style.setProperty('--brand', S.cfg.accent); el.style.setProperty('--brand-rgb', rgb); }
  else { el.style.removeProperty('--brand'); el.style.removeProperty('--brand-rgb'); }
  document.querySelectorAll('.themes button').forEach(b => b.classList.toggle('on', b.dataset.t === el.dataset.theme));
}
function fit(){
  const w = innerWidth - (S.editing ? 340 : 0), k = Math.max(.3, Math.min(w / 1920, innerHeight / 1080));
  document.documentElement.style.setProperty('--k', k.toFixed(4));
}

/* ------------------------------------------------------------------ 外框 */
function brandLogo(){ const l = (S.cfg && S.cfg.logo) || S.br.logo; return l ? `<img class="hd-logo img" src="${esc(l)}" alt="">` : '<img class="hd-logo" src="/static/favicon.svg" alt="">'; }
function shell(){
  const c = S.cfg;
  const title = c.title || DEF_TITLE, sub = c.subtitle || [S.br.name, c.name].filter(Boolean).join(' · ');
  const tabs = S.screens.length > 1 ? `<nav class="hd-tabs">${S.screens.map((s, i) => `<a href="${MODE === 'share' ? '#' : '/screen/' + esc(s.id) + location.search.replace(/[?&]edit=1/, '')}" data-i="${i}" class="${i === S.idx ? 'on' : ''}">${esc(s.name)}</a>`).join('')}</nav>` : '<div class="hd-sp"></div>';
  app.innerHTML = `<div class="bg grid"></div><div class="bg glow"></div>
  <div class="scr"><header class="hd"><div class="hd-brand">${brandLogo()}<div class="hd-t"><h1 ${c.title ? 'data-i18n-skip' : ''}>${esc(title)}</h1><p data-i18n-skip>${esc(sub)}</p></div></div>${tabs}
    <div class="hd-right"><div class="themes" title="配色">${THEMES.map(t => `<button type="button" data-t="${t}" title="${THEME_NAME[t]}" style="color:${SWATCH[t]}"><i></i></button>`).join('')}</div>
    <div class="chip-st" id="stChip"><i class="dot"></i><div><b>--</b><span>--</span></div></div>
    <div class="sync"><b>实时同步中</b><span id="syncT">--</span></div>
    <div class="clock"><div class="t num" id="clkT">--:--:--</div><div class="d" id="clkD"></div></div></div></header>
    <main class="grid-main" id="gm"></main>
    <footer class="ft"><span class="st0" id="ftSt"><i></i><span>系统运行正常</span></span><div class="mq" id="mq"><div></div></div><span class="rf num">DATA REFRESH ${c.refresh || 30}s</span></footer></div>
  <div class="tools" id="tools">${MODE === 'user' ? `<a href="/#/${isTwin() ? 'twin' : 'screens'}">返回控制台</a>` : ''}${S.canEdit && !S.editing ? '<button type="button" id="tEdit">编辑大屏</button>' : ''}<button type="button" id="tFs">全屏（F）</button></div>`;
  document.title = (c.name || '') + ' · ' + title;
  $('.themes').addEventListener('click', e => { const b = e.target.closest('button'); if(!b) return;
    try{ localStorage.setItem(themeKey(), b.dataset.t); }catch(x){} if(S.editing){ S.cfg.theme = b.dataset.t; markDirty(); renderEditor(); } applyTheme();
    if(isTwin()){ twMount(); } paint(); });
  const tabsEl = $('.hd-tabs'); if(tabsEl) tabsEl.addEventListener('click', e => { const a = e.target.closest('a[data-i]'); if(!a) return;
    if(MODE === 'share'){ e.preventDefault(); switchTo(+a.dataset.i); } else if(S.dirty && !confirm('有未保存的修改，确定离开？')) e.preventDefault(); });
  $('#tFs').onclick = toggleFs;
  const te = $('#tEdit'); if(te) te.onclick = () => { location.search = (location.search ? location.search + '&' : '?') + 'edit=1'; };
  applyTheme(); fit(); grid(); tick();
}
/* ------------------------------------------------------------------ 1.6.0 数字孪生站点（/screen/twin-<id>、分享链接） */
const TWS = {r3:null, light:null, sel:null, mode:null, view:null};
let tw3P = null;
function twLoad3d(){
  if(window.Twin3D) return Promise.resolve(true);
  if(tw3P) return tw3P;
  const one = src => new Promise((ok, no) => { const x = document.createElement('script'); x.src = src; x.onload = ok; x.onerror = no; document.head.appendChild(x); });
  tw3P = one('/static/three-bundle.js').then(() => one('/static/twin3d.js')).then(() => true).catch(() => false);
  return tw3P;
}
const isTwin = () => S.cfg && S.cfg.kind === 'twin';
/* 1.6.2：设置了展示布局的站点，整页用设计好的布局（/twin-view/...）显示；多个大屏轮播时保留顶部页签 */
const twinLayoutSite = () => isTwin() && S.cfg.site && S.cfg.site.layout && S.cfg.site.layout !== 'custom';
function twinFrameUrl(){
  const id = S.screens[S.idx].id;
  return MODE === 'share' ? `/twin-view/s/${TOKEN}?screen=${encodeURIComponent(id)}&embed=1` : `/twin-view/${encodeURIComponent(id.replace(/^twin-/, ''))}?embed=1`;
}
function twinLayout(){
  return `<div class="tw-scr"><div class="tw-stage" id="twStage"><div class="tw3" id="tw3"></div><svg id="twSvg"></svg>
      <div class="tw-legend">${['ok','warn','crit','offline','maint'].map(k => `<span><i class="tw-dot st-${k}"></i>${TwinCore.ST_LABEL[k]}</span>`).join('')}</div>
      <div class="tw-tip" id="twTip" hidden></div><div id="twCard"></div></div>
    <div class="tw-scr-side">
      <section class="pn"><div class="pn-h"><i class="bar"></i><b>站点概况</b><span class="en">SITE STATUS</span></div><div class="pn-b" id="twK"></div></section>
      <section class="pn"><div class="pn-h"><i class="bar"></i><b>区域状态</b><span class="en">ZONES</span></div><div class="pn-b" id="twZ"></div></section>
      <section class="pn grow"><div class="pn-h"><i class="bar"></i><b>实时告警</b><span class="en">LIVE ALERTS</span></div><div class="pn-b"><div class="tw-scr-list scroll" id="twA"></div></div></section></div></div>`;
}
function twObj(id){ return S.data && S.data.objects && S.data.objects[id]; }
function twMount(){
  const stage = $('#twStage'); if(!stage) return;
  const light = document.documentElement.dataset.theme === 'glacier', c = S.cfg.site;
  const use3d = window.Twin3D && Twin3D.supported() && Q.get('mode') !== '2d';
  if(use3d){
    $('#twSvg').style.display = 'none'; $('#tw3').style.display = '';
    if(TWS.r3 && TWS.light === light && TWS.site === c && TWS.host === $('#tw3')){ TWS.r3.resize(); return; }
    if(TWS.r3) TWS.r3.dispose();
    TWS.light = light; TWS.site = c; TWS.host = $('#tw3');
    TWS.r3 = Twin3D.create($('#tw3'), {light, autoRotate: !S.editing && Q.get('rotate3d') !== '0', roomKinds: S.cfg.room_kinds,
      nameOf: id => (twObj(id) || {}).name || '',
      onPick: h => { TWS.sel = h; TWS.r3.setSel(h); twCard(); },
      onHover: (h, e) => twTip(h, e)});
    TWS.r3.setSite(c);
    if(S.data) TWS.r3.setData(S.data);
  } else {
    $('#tw3').style.display = 'none'; $('#twSvg').style.display = '';
    const W = stage.clientWidth, H = stage.clientHeight;
    TWS.view = TwinCore.fit(c, W, H, 40);
    TwinCore.render($('#twSvg'), {cfg: c, data: S.data, view: TWS.view, sel: TWS.sel, roomKinds: S.cfg.room_kinds, W, H});
  }
}
function twTip(h, e){
  const el = $('#twTip'); if(!el) return;
  if(!h || !(h.obj || h.t === 'item')){ el.hidden = true; return; }
  const c = S.cfg.site, id = h.obj || ((c.items || []).find(i => i.id === h.id) || {}).obj, o = twObj(id);
  if(!o){ el.hidden = true; return; }
  const st = o.maint ? 'maint' : o.st;
  el.innerHTML = `<b>${esc(o.name)}</b> <i class="tw-dot st-${st}"></i> ${TwinCore.ST_LABEL[st]}${o.alerts ? o.alerts.slice(0, 2).map(a => `<div>${esc(a.t)}</div>`).join('') : ''}`;
  el.hidden = false;
  const r = $('#twStage').getBoundingClientRect();
  el.style.left = Math.min(e.clientX - r.left + 14, r.width - el.offsetWidth - 6) + 'px'; el.style.top = Math.max(6, e.clientY - r.top - el.offsetHeight - 10) + 'px';
}
function twCard(){
  const box = $('#twCard'); if(!box) return;
  const h = TWS.sel, c = S.cfg.site;
  if(!h){ box.innerHTML = ''; return; }
  let html = '';
  if(h.t === 'rack' && !h.obj){ const k = (c.racks || []).find(x => x.id === h.id); if(!k){ box.innerHTML = ''; return; }
    html = `<h4>机柜 ${esc(k.name)}</h4><div class="kv">${(k.items || []).map(i => { const o = twObj(i.obj), st = o ? (o.maint ? 'maint' : o.st) : 'none';
      return `<span>${i.u + i.h - 1}U</span><b><i class="tw-dot st-${st}"></i> ${esc(o ? o.name : '—')}</b>`; }).join('') || '<span>空机柜</span><b></b>'}</div>`; }
  else { const id = h.obj || ((c.items || []).find(i => i.id === h.id) || {}).obj, o = twObj(id); if(!o){ box.innerHTML = ''; return; }
    const st = o.maint ? 'maint' : o.st, kv = [];
    if(o.cpu != null) kv.push(['CPU', o.cpu + '%']); if(o.mem != null) kv.push(['内存', o.mem + '%']); if(o.disk != null) kv.push(['磁盘', Math.round(o.disk) + '%']);
    (o.items || []).forEach(i => kv.push([i.n, i.v + (i.u ? ' ' + i.u : '')]));
    html = `<h4><i class="tw-dot st-${st}"></i>${esc(o.name)}</h4><div class="kv">${kv.map(x => `<span>${esc(x[0])}</span><b>${esc(String(x[1]))}</b>`).join('')}</div>
      ${(o.alerts || []).map(a => `<div style="margin-top:6px;color:var(--${a.lv === 'crit' ? 'danger' : 'warn'})">${esc(a.t)}</div>`).join('')}`; }
  box.innerHTML = `<div class="tw-scr-card"><span class="x" id="twX">×</span>${html}</div>`;
  $('#twX').onclick = () => { TWS.sel = null; if(TWS.r3) TWS.r3.setSel(null); twCard(); };
}
function twPaint(){
  const D = S.data, c = S.cfg.site; if(!D) return;
  if(TWS.r3) TWS.r3.setData(D); else if(Q.get('mode') === '2d' || tw3P === null || window.Twin3D) twMount();
  const cnt = D.counts || {}, tot = Object.values(cnt).reduce((a, b) => a + b, 0);
  const kpi = (n, v, st) => `<div class="tw-scr-kpi ${st ? 'st-' + st : ''}"><b class="num">${v}</b><span>${n}</span></div>`;
  $('#twK').innerHTML = `<div class="tw-scr-kpis">${kpi('设备', tot)}${kpi('正常', cnt.ok || 0, 'ok')}${kpi('告警', (cnt.warn || 0) + (cnt.crit || 0), cnt.crit ? 'crit' : cnt.warn ? 'warn' : '')}${kpi('离线', cnt.offline || 0, cnt.offline ? 'offline' : '')}</div>`;
  const inRoom = (r, o) => o.x >= r.x && o.x < r.x + r.w && o.y >= r.y && o.y < r.y + r.h;
  $('#twZ').innerHTML = `<div class="tw-scr-rooms">${(c.rooms || []).map(r => {
    const ids = (c.racks || []).filter(k => inRoom(r, k)).flatMap(k => (k.items || []).map(i => i.obj)).concat((c.items || []).filter(i => inRoom(r, i)).map(i => i.obj));
    const sts = ids.map(id => { const o = twObj(id); return o ? (o.maint ? 'maint' : o.st) : 'none'; }), st = TwinCore.worst(sts);
    return `<div class="tw-scr-room"><i class="tw-dot st-${st}"></i><span>${esc(r.name || S.cfg.room_kinds[r.kind] || '')}</span><b>${ids.length}</b></div>`; }).join('') || '<div class="empty">未划分区域</div>'}</div>`;
  const al = D.alerts || [];
  $('#twA').innerHTML = al.length ? al.map(a => `<div class="tw-scr-li"><i class="tw-dot st-${a.lv}"></i><span>${esc(a.target)}</span><em class="st-${a.lv}">${a.lv === 'crit' ? '严重' : '警告'}</em><small>${esc(a.t)}</small></div>`).join('')
    : '<div class="empty">站点运行正常，暂无告警</div>';
  if(TWS.sel) twCard();
  status();
}
function grid(){
  const c = S.cfg, gm = $('#gm'); gm.style.setProperty('--rows', c.rows || 20);
  document.body.classList.toggle('twx-on', !!twinLayoutSite());
  document.body.classList.toggle('twx-single', !!twinLayoutSite() && S.screens.length < 2);
  if(twinLayoutSite()){
    if(TWS.r3){ TWS.r3.dispose(); TWS.r3 = null; }
    const url = twinFrameUrl(), cur = gm.querySelector('iframe.twx-frame');
    if(!cur || cur.dataset.src !== url) gm.innerHTML = `<iframe class="twx-frame" data-src="${esc(url)}" src="${esc(url)}" title="${esc(S.cfg.name || '')}" allow="fullscreen"></iframe>`;
    return;
  }
  if(isTwin()){
    if(TWS.r3){ TWS.r3.dispose(); TWS.r3 = null; }
    gm.innerHTML = twinLayout(); TWS.sel = null;
    const go = () => { twMount(); if(S.data) twPaint(); };
    if(Q.get('mode') !== '2d') twLoad3d().then(go); else go();
    return;
  }
  if(TWS.r3){ TWS.r3.dispose(); TWS.r3 = null; }
  gm.innerHTML = (c.widgets || []).map(w => { const d = W[w.type] || {}; const cat = S.cat[w.type] || {};
    return `<section class="pn ${d.bare ? 'bare' : ''} ${S.sel === w.id ? 'sel' : ''}" data-id="${esc(w.id)}" style="${place(w)}">${d.bare ? '' :
      `<div class="pn-h"><i class="bar"></i><b ${w.title ? 'data-i18n-skip' : ''}>${esc(w.title || cat.name || w.type)}</b><span class="en">${esc(d.en || '')}</span><span class="x"></span></div>`}
      <div class="pn-b${d.bare ? ' flush' : ''}" ${d.bare ? 'style="padding:0"' : ''}></div><i class="rs"></i><span class="wtag">${esc(cat.name || w.type)} · ${w.w}×${w.h}</span></section>`; }).join('');
  if(S.editing) gridBg();
  paint();
}
function place(w){ return `grid-column:${w.x + 1} / span ${w.w};grid-row:${w.y + 1} / span ${w.h}`; }
function paint(only){
  const D = S.data; if(!D) return;
  if(isTwin()){ if($('#twK')) twPaint(); return; }
  (S.cfg.widgets || []).forEach(w => {
    if(only && only !== w.id) return;
    const sec = document.querySelector(`.pn[data-id="${CSS.escape(w.id)}"]`); if(!sec) return;
    const body = sec.querySelector('.pn-b'), d = W[w.type]; if(!d) return;
    let out;
    try{ out = d.r(w, D, boxSize(body)) || ['']; }catch(e){ console.error(w.type, e); out = ['<div class="empty">组件渲染失败</div>']; }
    if(body.__html !== out[0]){ const st = (body.querySelector('.scroll') || {}).scrollTop || 0; body.innerHTML = out[0]; body.__html = out[0];
      const sc = body.querySelector('.scroll'); if(sc && st) sc.scrollTop = st; }
    const x = sec.querySelector('.pn-h .x'); if(x && x.__html !== (out[1] || '')){ x.innerHTML = out[1] || ''; x.__html = out[1] || ''; }
  });
  status();
  ddRefresh();
}
function status(){
  const D = S.data; if(!D) return;
  const al = D.alerts || [], crit = al.filter(a => a.lv === 'crit').length, c = stCount(objs(D, 'all'));
  const lv = crit ? 'crit' : al.length ? 'warn' : '';
  const chip = $('#stChip'); if(chip){ chip.className = 'chip-st ' + lv;
    chip.querySelector('b').textContent = crit ? '严重告警处置中' : al.length ? '部分服务告警' : '系统运行平稳';
    chip.querySelector('span').textContent = `正常 ${c.ok} · 告警 ${c.warn + c.crit} · 离线 ${c.offline}`; }
  const ft = $('#ftSt'); if(ft){ ft.className = 'st0 ' + lv; ft.querySelector('span').textContent = crit ? '严重告警处置中' : al.length ? '存在告警' : '系统运行正常'; }
  const sy = $('#syncT'); if(sy) sy.textContent = tt('更新 ', 'Updated ') + hms(D.ts);
  if(S.cfg.ticker === false){ $('#mq').innerHTML = ''; return; }
  const t = D.tickets || {}, on = (D.oncall && D.oncall.now) || [], [a, b] = online(D);
  const pieces = [];
  pieces.push(esc(tt(`【运行播报】在线对象 ${a}/${b}，活跃告警 ${al.length} 条（严重 ${crit}）；待处理工单 ${t.open || 0} 张${t.overdue ? '（超时 ' + t.overdue + '）' : ''}；`,
    `[Status] Online ${a}/${b}, active alerts ${al.length} (${crit} critical); open tickets ${t.open || 0}${t.overdue ? ' (' + t.overdue + ' overdue)' : ''}; `)));
  if(on.length) pieces.push(esc(tt('当前值班：', 'On duty: ')) + sk(on.map(p => p.name + (p.role ? (EN ? ' (' + p.role + ')' : '（' + p.role + '）') : '')).join(tt('、', ', '))) + esc(tt('；', '; ')));
  if(num(D.availability)) pieces.push(esc(tt(`近 24 小时可用率 ${(+D.availability).toFixed(2)}%。`, `24-hour availability ${(+D.availability).toFixed(2)}%.`)));
  al.slice(0, 6).forEach(x => { pieces.push(`　<b>${esc(x.lv === 'crit' ? tt('【严重】', '[Critical] ') : tt('【告警】', '[Warning] '))}</b>${sk(x.target)}${esc(tt('：', ': '))}<span>${esc(x.t)}</span>`); });
  const html = pieces.join('');
  const mq = $('#mq'); if(mq.__t !== html){ mq.__t = html; mq.innerHTML = `<div>${html}　　　　${html}</div>`;
    mq.firstChild.style.setProperty('--mqd', Math.max(30, mq.textContent.length * .17) + 's'); }
}
function tick(){
  const d = new Date(), wk = ['星期日','星期一','星期二','星期三','星期四','星期五','星期六'][d.getDay()];
  const t = $('#clkT'); if(t){ t.textContent = pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
    $('#clkD').textContent = pad2(d.getDate()) + '/' + pad2(d.getMonth() + 1) + '/' + d.getFullYear() + ' ' + wk; }
}
/* 长列表缓慢自动滚动（墙面展示时无人操作） */
setInterval(() => {
  if(S.editing) return;
  document.querySelectorAll('.scroll').forEach(el => {
    if(el.scrollHeight <= el.clientHeight + 2){ el.__p = 0; return; }
    const now = Date.now(); if(el.__p === undefined || el.__p === 0){ el.__p = now + 4000; return; } if(now < el.__p) return;
    if(el.scrollTop + el.clientHeight >= el.scrollHeight - 1){ if(el.__end){ el.scrollTop = 0; el.__end = 0; el.__p = now + 3000; } else { el.__end = 1; el.__p = now + 3000; } return; }
    el.scrollTop += 1;
  });
}, 60);
setInterval(tick, 1000);

/* ------------------------------------------------------------------ 数据 */
async function load(){
  const id = S.screens[S.idx].id;
  const url = MODE === 'share' ? `/api/share/${TOKEN}/data?screen=${encodeURIComponent(id)}` : `/api/screens/${encodeURIComponent(id)}/data`;
  try{ S.data = await api(url); S.err = ''; paint(); }
  catch(e){
    if(e.status === 401){ if(MODE === 'share') return gate(); return msg('登录已过期，请<a href="/">重新登录</a>后再打开大屏。'); }
    if(S.err !== e.message){ S.err = e.message; toast('数据刷新失败：' + e.message, true); }
  }
}
function schedule(){ clearInterval(S.timer); S.timer = setInterval(load, Math.max(10, S.cfg.refresh || 30) * 1000); }
function switchTo(i){
  if(i === S.idx || !S.screens[i]) return;
  S.idx = i; S.cfg = S.screens[i].cfg; S.data = null; shell(); load(); schedule();
}
function msg(html){ clearInterval(S.timer); app.innerHTML = `<div class="bg grid"></div><div class="bg glow"></div><div class="msg-full"><div>${html}</div></div>`; }
function gate(){
  clearInterval(S.timer); clearInterval(S.rot);
  const b = S.br || {};
  app.innerHTML = `<div class="bg grid"></div><div class="bg glow"></div><div class="gate"><form id="gf">${b.logo ? `<img src="${esc(b.logo)}" alt="">` : ''}
    <h2>${esc((S.share && S.share.name) || '运行状态监控大屏')}</h2><p>这个大屏需要访问密码</p>
    <input type="password" id="gp" autocomplete="current-password" required><div class="err" id="ge"></div><button type="submit">进入大屏</button></form></div>`;
  $('#gp').focus();
  $('#gf').onsubmit = async e => { e.preventDefault();
    try{ await api(`/api/share/${TOKEN}/unlock`, {password: $('#gp').value}); boot(); }
    catch(x){ $('#ge').textContent = x.message; } };
}
function toggleFs(){ if(document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen().catch(() => toast('浏览器不允许全屏，请按 F11', true)); }

/* ------------------------------------------------------------------ 编辑器 */
const byId = id => S.cfg.widgets.find(w => w.id === id);
function rect(w){ return {x:w.x, y:w.y, w:w.w, h:w.h}; }
function hit(a, b){ return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h; }
function overlaps(w){ return S.cfg.widgets.some(o => o !== w && hit(rect(o), rect(w))); }
function findSpot(wd, ht, skip){
  const rows = S.cfg.rows || 20;
  for(let y = 0; y + ht <= rows; y++) for(let x = 0; x + wd <= COLS; x++){ const r = {x, y, w:wd, h:ht}; if(!S.cfg.widgets.some(o => o !== skip && hit(rect(o), r))) return r; }
  return null;
}
function snapshot(){ S.undo.push(JSON.stringify(S.cfg)); if(S.undo.length > 60) S.undo.shift(); }
function markDirty(){ S.dirty = true; const b = $('#edSave'); if(b) b.disabled = false; const u = $('#edUndo'); if(u) u.disabled = !S.undo.length; }
function gridBg(){ const gm = $('#gm'), g = geom(); gm.style.backgroundSize = `${g.px}px ${g.py}px`; gm.style.backgroundPosition = `0 ${g.top}px`; }
function geom(){
  const gm = $('#gm'), r = gm.getBoundingClientRect(), cs = getComputedStyle(gm), gap = parseFloat(cs.columnGap) || 0, top = parseFloat(cs.paddingTop) || 0;
  const rows = S.cfg.rows || 20, ih = r.height - top - (parseFloat(cs.paddingBottom) || 0);
  return {px:(r.width + gap) / COLS, py:(ih + gap) / rows, left:r.left, top, rtop:r.top + top};
}
function select(id){
  S.sel = id; document.querySelectorAll('.pn[data-id]').forEach(p => p.classList.toggle('sel', p.dataset.id === id));
  S.panel = id ? 'widget' : (S.panel === 'widget' ? 'screen' : S.panel); renderEditor();
}
let drag = null;
function bindEdit(){
  const gm = $('#gm');
  gm.addEventListener('pointerdown', e => {
    if(!S.editing) return;
    const pn = e.target.closest('.pn[data-id]'); if(!pn){ select(null); return; }
    const w = byId(pn.dataset.id); if(S.sel !== w.id) select(w.id);
    drag = {w, pn, rs:e.target.classList.contains('rs'), sx:e.clientX, sy:e.clientY, o:rect(w), g:geom(), moved:false};
    pn.setPointerCapture(e.pointerId); e.preventDefault();
  });
  gm.addEventListener('pointermove', e => {
    if(!drag) return; const {w, o, g} = drag, rows = S.cfg.rows || 20, cat = S.cat[w.type] || {min_w:2, min_h:2};
    const dx = Math.round((e.clientX - drag.sx) / g.px), dy = Math.round((e.clientY - drag.sy) / g.py);
    if(drag.rs){ w.w = clamp(o.w + dx, cat.min_w, COLS - w.x); w.h = clamp(o.h + dy, cat.min_h, rows - w.y); }
    else { w.x = clamp(o.x + dx, 0, COLS - w.w); w.y = clamp(o.y + dy, 0, rows - w.h); }
    if(w.x !== o.x || w.y !== o.y || w.w !== o.w || w.h !== o.h) drag.moved = true;
    drag.pn.setAttribute('style', place(w)); drag.pn.classList.toggle('bad', overlaps(w));
    drag.pn.querySelector('.wtag').textContent = ((S.cat[w.type] || {}).name || w.type) + ' · ' + w.w + '×' + w.h;
  });
  const end = () => {
    if(!drag) return; const {w, o, pn, moved} = drag; drag = null; pn.classList.remove('bad');
    if(!moved) return;
    if(overlaps(w)){ Object.assign(w, o); pn.setAttribute('style', place(w)); toast('与其他组件重叠，已放回原处', true); return; }
    const now = rect(w); Object.assign(w, o); snapshot(); Object.assign(w, now); markDirty(); paint(w.id); renderEditor();
  };
  gm.addEventListener('pointerup', end); gm.addEventListener('pointercancel', end);
  document.addEventListener('keydown', e => {
    if(!S.editing || /INPUT|TEXTAREA|SELECT/.test((e.target.tagName || ''))) return;
    if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z'){ e.preventDefault(); undo(); return; }
    if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's'){ e.preventDefault(); save(); return; }
    const w = S.sel && byId(S.sel); if(!w) return;
    if(e.key === 'Delete' || e.key === 'Backspace'){ e.preventDefault(); removeW(w.id); return; }
    const mv = {ArrowLeft:[-1, 0], ArrowRight:[1, 0], ArrowUp:[0, -1], ArrowDown:[0, 1]}[e.key]; if(!mv) return;
    e.preventDefault(); const o = rect(w), rows = S.cfg.rows || 20;
    if(e.shiftKey){ w.w = clamp(w.w + mv[0], (S.cat[w.type] || {}).min_w || 2, COLS - w.x); w.h = clamp(w.h + mv[1], (S.cat[w.type] || {}).min_h || 2, rows - w.y); }
    else { w.x = clamp(w.x + mv[0], 0, COLS - w.w); w.y = clamp(w.y + mv[1], 0, rows - w.h); }
    if(overlaps(w)){ Object.assign(w, o); return; }
    const now = rect(w); Object.assign(w, o); snapshot(); Object.assign(w, now); markDirty(); grid();
  });
}
function undo(){ if(!S.undo.length) return; S.cfg = JSON.parse(S.undo.pop()); S.screens[S.idx].cfg = S.cfg; if(S.sel && !byId(S.sel)) S.sel = null; markDirty(); applyTheme(); grid(); renderEditor(); }
function removeW(id){ snapshot(); S.cfg.widgets = S.cfg.widgets.filter(w => w.id !== id); S.sel = null; S.panel = 'screen'; markDirty(); grid(); renderEditor(); }
function newWid(){ let i = S.cfg.widgets.length + 1; while(byId('w' + i)) i++; return 'w' + i; }
function addW(type, base){
  const c = S.cat[type]; if(!c) return;
  let w0 = base ? base.w : c.default_w, h0 = base ? base.h : c.default_h;
  let r = findSpot(w0, h0) || findSpot(c.min_w, c.min_h);
  if(!r){ toast('画布没有空位了：先缩小或删除组件，或在“屏幕设置”里增加行数', true); return; }
  const props = {}; Object.entries(c.props).forEach(([k, p]) => { props[k] = Array.isArray(p.default) ? p.default.slice() : p.default; });
  snapshot();
  const w = {id:newWid(), type, x:r.x, y:r.y, w:r.w, h:r.h, title:base ? base.title : '', props:base ? JSON.parse(JSON.stringify(base.props)) : props};
  S.cfg.widgets.push(w); markDirty(); S.sel = w.id; S.panel = 'widget'; grid(); renderEditor();
}
function field(label, html){ return `<label>${label}</label>${html}`; }
function propEditor(w){
  const c = S.cat[w.type]; let h = '';
  Object.entries(c.props).forEach(([k, p]) => {
    const v = w.props[k];
    if(p.kind === 'multi') h += `<label>${PROP_NAME[k] || k}</label>` + Object.entries(p.options).map(([o, n]) => `<label class="ck"><input type="checkbox" data-p="${k}" data-o="${esc(o)}" ${(v || []).includes(o) ? 'checked' : ''}>${esc(n)}</label>`).join('');
    else if(p.kind === 'enum') h += field(PROP_NAME[k] || k, `<select data-p="${k}">${Object.entries(p.options).map(([o, n]) => `<option value="${esc(o)}" ${String(v) === o ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select>`);
    else if(p.kind === 'int') h += field((PROP_NAME[k] || k) + `（${p.min}–${p.max}）`, `<input type="number" data-p="${k}" min="${p.min}" max="${p.max}" value="${esc(v)}">`);
    else if(p.kind === 'bool') h += `<label class="ck"><input type="checkbox" data-p="${k}" data-b="1" ${v ? 'checked' : ''}>${PROP_NAME[k] || k}</label>`;
    else if(p.kind === 'str') h += field(PROP_NAME[k] || k, `<textarea data-p="${k}" maxlength="${p.max}">${esc(v || '')}</textarea>`);
  });
  return h;
}
const PROP_NAME = {metrics:'显示的指标', series:'曲线', hours:'时间范围', kind:'对象范围', level:'告警级别', limit:'显示条数', metric:'排序指标', filter:'工单范围',
  show_contact:'显示联系方式（分享链接需同时允许）', dims:'雷达维度', content:'文字内容', size:'字号'};
function renderEditor(){
  if(!S.editing) return;
  let ed = $('#ed'); if(!ed){ ed = document.createElement('div'); ed.id = 'ed'; ed.className = 'ed'; document.body.appendChild(ed); bindEditor(ed); }
  const c = S.cfg, w = S.sel && byId(S.sel);
  let body = '';
  if(S.panel === 'add'){
    body = `<div class="hint">点击添加到画布第一个空位，再拖动到目标位置、拖右下角调整大小。</div><div class="pal">${S.catList.map(x => `<button type="button" data-add="${x.type}"><b>${esc(x.name)}</b><span>${esc(x.description)}</span></button>`).join('')}</div>`;
  }else if(S.panel === 'widget' && w){
    const cat = S.cat[w.type];
    body = `<div class="sec">${esc(cat.name)}</div><div class="hint">${esc(cat.description)}</div>
      ${field('标题（留空用默认名称）', `<input type="text" id="fTitle" maxlength="40" value="${esc(w.title)}">`)}
      <label>位置与大小（列 x、行 y、宽、高）</label><div class="row4"><input type="number" data-g="x" value="${w.x}" min="0" max="23"><input type="number" data-g="y" value="${w.y}" min="0"><input type="number" data-g="w" value="${w.w}" min="${cat.min_w}" max="24"><input type="number" data-g="h" value="${w.h}" min="${cat.min_h}"></div>
      ${propEditor(w)}
      <div style="display:flex;gap:6px;margin-top:16px"><button type="button" class="btn" id="fDup">复制组件</button><button type="button" class="btn dng" id="fDel">删除组件</button></div>
      <div class="hint">快捷键：方向键移动，Shift+方向键改大小，Delete 删除，Ctrl+Z 撤销，Ctrl+S 保存。</div>`;
  }else{
    S.panel = S.panel === 'json' ? 'json' : 'screen';
    body = `<div class="sec">屏幕设置</div>
      ${field('大屏名称', `<input type="text" id="sName" maxlength="40" value="${esc(c.name)}">`)}
      ${field('大标题（留空：' + DEF_TITLE + '）', `<input type="text" id="sTitle" maxlength="60" value="${esc(c.title)}">`)}
      ${field('副标题（留空：品牌名称 · 大屏名称）', `<input type="text" id="sSub" maxlength="100" value="${esc(c.subtitle)}">`)}
      ${field('色系', `<select id="sTheme">${Object.entries(S.themes).map(([k, n]) => `<option value="${k}" ${c.theme === k ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select>`)}
      <label>主色（留空用色系默认）</label><div class="row2"><input type="color" id="sAccent" value="${c.accent || SWATCH[themeOf()] || '#00e5ff'}"><button type="button" class="btn" id="sAccentClr">${c.accent ? '清除主色 ' + esc(c.accent) : '未设置'}</button></div>
      <label>标志（留空用“品牌与外观”的标志；PNG / JPEG / WebP，≤ 200 KB）</label><div class="row2"><input type="file" id="sLogo" accept="image/png,image/jpeg,image/webp"><button type="button" class="btn" id="sLogoClr" ${c.logo ? '' : 'disabled'}>清除标志</button></div>
      ${field('数据范围', `<select id="sGroup"><option value="0">全部（查看者可见的所有对象）</option>${(S.groups || []).map(g => `<option value="${g.id}" ${+c.group === g.id ? 'selected' : ''}>只看：${esc(g.name)}</option>`).join('')}</select>`)}
      <div class="row2">${field('刷新间隔（秒）', `<input type="number" id="sRefresh" min="10" max="600" value="${c.refresh || 30}">`)}${field('画布行数（8–48）', `<input type="number" id="sRows" min="8" max="48" value="${c.rows || 20}">`)}</div>
      <label class="ck"><input type="checkbox" id="sTicker" ${c.ticker !== false ? 'checked' : ''}>底部滚动播报</label>
      <div class="sec">用 AI 设计</div>
      <div class="hint">“AI 设计”会打开 AI 助手并带上这块大屏，说清你的要求即可，AI 提出的布局要你确认后才保存（保存后刷新本页查看）。 也可以点“JSON”复制给外部 AI 的说明，把它返回的 JSON 粘贴回来；外部 AI 智能体也可以通过“AI 接入”的令牌直接调用 save_screen。</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap"><button type="button" class="btn" id="sAi">AI 设计</button><button type="button" class="btn" id="sJson">JSON / 外部 AI</button></div>`;
  }
  ed.innerHTML = `<div class="ed-h"><b>编辑：${esc(c.name)}</b><button type="button" class="btn ${S.panel === 'add' ? 'pri' : ''}" data-pn="add">＋ 添加组件</button>
      <button type="button" class="btn ${S.panel === 'screen' ? 'pri' : ''}" data-pn="screen">屏幕设置</button></div>
    <div class="ed-b">${body}</div>
    <div class="ed-f"><button type="button" class="btn" id="edUndo" ${S.undo.length ? '' : 'disabled'}>撤销</button><button type="button" class="btn" id="edExit">退出编辑</button>
      <span style="flex:1"></span><button type="button" class="btn pri" id="edSave" ${S.dirty ? '' : 'disabled'}>保存</button></div>`;
}
function bindEditor(ed){
  ed.addEventListener('click', e => {
    const t = e.target.closest('button'); if(!t) return;
    if(t.dataset.pn){ S.panel = t.dataset.pn; if(S.panel !== 'widget'){ S.sel = null; document.querySelectorAll('.pn.sel').forEach(p => p.classList.remove('sel')); } renderEditor(); return; }
    if(t.dataset.add){ addW(t.dataset.add); return; }
    const w = S.sel && byId(S.sel);
    switch(t.id){
      case 'edUndo': undo(); break;
      case 'edSave': save(); break;
      case 'edExit': if(S.dirty && !confirm('有未保存的修改，确定退出编辑？')) return; S.dirty = false; location.search = location.search.replace(/([?&])edit=1&?/, '$1').replace(/[?&]$/, ''); break;
      case 'fDel': if(w) removeW(w.id); break;
      case 'fDup': if(w) addW(w.type, w); break;
      case 'sAccentClr': snapshot(); S.cfg.accent = ''; markDirty(); applyTheme(); paint(); renderEditor(); break;
      case 'sLogoClr': snapshot(); S.cfg.logo = ''; markDirty(); shell(); renderEditor(); break;
      case 'sAi': window.open('/#/ai?q=' + encodeURIComponent(`请帮我调整大屏「${S.cfg.name}」（ID：${S.screens[S.idx].id}）。先用 get_screen 读取当前布局，再按下面的要求用 save_screen 提交完整布局：\n`), '_blank'); break;
      case 'sJson': jsonDlg(); break;
    }
  });
  ed.addEventListener('change', e => {
    const t = e.target, w = S.sel && byId(S.sel);
    if(t.id === 'sLogo'){ const f = t.files[0]; if(!f) return; if(f.size > 200 * 1024){ toast('标志不能超过 200 KB', true); t.value = ''; return; }
      const rd = new FileReader(); rd.onload = () => { snapshot(); S.cfg.logo = rd.result; markDirty(); shell(); renderEditor(); }; rd.readAsDataURL(f); return; }
    if(t.id === 'sTheme'){ snapshot(); S.cfg.theme = t.value; try{ localStorage.removeItem(themeKey()); }catch(x){} markDirty(); applyTheme(); paint(); return; }
    if(t.id === 'sAccent'){ snapshot(); S.cfg.accent = t.value; markDirty(); applyTheme(); paint(); renderEditor(); return; }
    if(t.id === 'sGroup'){ snapshot(); S.cfg.group = +t.value || 0; markDirty(); toast('保存后按新的数据范围刷新'); return; }
    if(t.id === 'sTicker'){ snapshot(); S.cfg.ticker = t.checked; markDirty(); status(); return; }
    if(t.id === 'sRows'){ const n = clamp(parseInt(t.value, 10) || 20, 8, 48); if(S.cfg.widgets.some(x => x.y + x.h > n)){ toast('有组件超出 ' + n + ' 行，请先移动或缩小', true); t.value = S.cfg.rows; return; }
      snapshot(); S.cfg.rows = n; markDirty(); grid(); return; }
    if(t.id === 'sRefresh'){ snapshot(); S.cfg.refresh = clamp(parseInt(t.value, 10) || 30, 10, 600); markDirty(); return; }
    if(t.dataset.g && w){ const o = rect(w), n = parseInt(t.value, 10); if(!Number.isFinite(n)) return; const cat = S.cat[w.type], rows = S.cfg.rows || 20;
      const nw = Object.assign({}, o, {[t.dataset.g]:n}); nw.w = clamp(nw.w, cat.min_w, COLS); nw.h = clamp(nw.h, cat.min_h, rows); nw.x = clamp(nw.x, 0, COLS - nw.w); nw.y = clamp(nw.y, 0, rows - nw.h);
      Object.assign(w, nw); if(overlaps(w)){ Object.assign(w, o); toast('与其他组件重叠', true); renderEditor(); return; }
      Object.assign(w, o); snapshot(); Object.assign(w, nw); markDirty(); grid(); renderEditor(); return; }
    if(t.dataset.p && w){ snapshot(); const k = t.dataset.p, p = S.cat[w.type].props[k];
      if(p.kind === 'multi'){ const on = [...document.querySelectorAll(`#ed input[data-p="${k}"]`)].filter(x => x.checked).map(x => x.dataset.o); w.props[k] = on; }
      else if(p.kind === 'bool') w.props[k] = t.checked;
      else if(p.kind === 'int') w.props[k] = clamp(parseInt(t.value, 10) || p.default, p.min, p.max);
      else w.props[k] = t.value;
      markDirty(); paint(w.id); }
  });
  ed.addEventListener('input', e => {
    const t = e.target, w = S.sel && byId(S.sel);
    const txt = {sName:'name', sTitle:'title', sSub:'subtitle'}[t.id];
    if(txt){ S.cfg[txt] = t.value; markDirty(); const h = $('.hd-t h1'), p = $('.hd-t p'); if(h) h.textContent = S.cfg.title || DEF_TITLE;
      if(p) p.textContent = S.cfg.subtitle || [S.br.name, S.cfg.name].filter(Boolean).join(' · '); return; }
    if(t.id === 'fTitle' && w){ w.title = t.value; markDirty(); const b = document.querySelector(`.pn[data-id="${CSS.escape(w.id)}"] .pn-h b`); if(b) b.textContent = w.title || S.cat[w.type].name; return; }
    if(t.dataset.p === 'content' && w){ w.props.content = t.value; markDirty(); paint(w.id); }
  });
}
function jsonDlg(){
  const cfg = JSON.stringify(S.cfg, (k, v) => k === 'logo' && v ? '(已设置标志，JSON 中省略)' : v, 1);
  const m = document.createElement('div'); m.className = 'dlg-mask';
  m.innerHTML = `<div class="dlg"><h3>布局 JSON / 外部 AI</h3><div class="bd"><div class="hint" style="margin:0 0 8px">复制“给外部 AI 的说明”发给任意 AI，说出你的要求，把它返回的 JSON 粘贴到下面，点“应用”预览，满意后再保存。</div><textarea id="jTxt" spellcheck="false">${esc(cfg)}</textarea></div>
    <div class="ft2"><button type="button" class="btn" id="jPrompt">复制给外部 AI 的说明</button><button type="button" class="btn" id="jCopy">复制 JSON</button><span style="flex:1"></span>
    <button type="button" class="btn" id="jClose">关闭</button><button type="button" class="btn pri" id="jApply">应用</button></div></div>`;
  document.body.appendChild(m);
  const close = () => m.remove();
  m.querySelector('#jClose').onclick = close;
  m.querySelector('#jCopy').onclick = () => copy(m.querySelector('#jTxt').value);
  m.querySelector('#jPrompt').onclick = () => copy('你是“IT 信息系统运行状态监控中心”大屏的布局设计助手。请按下面的规则和组件目录，根据我的要求输出新的完整大屏 JSON（只输出 JSON，不要解释，不要省略组件）。\n\n规则：' + S.help +
    '\n\n组件目录（type、名称、默认 / 最小尺寸、props 选项）：\n' + JSON.stringify(S.catList.map(x => ({type:x.type, name:x.name, default_w:x.default_w, default_h:x.default_h, min_w:x.min_w, min_h:x.min_h, props:x.props, description:x.description}))) +
    '\n\n当前大屏 JSON：\n' + JSON.stringify(Object.assign({}, S.cfg, {logo:undefined})) + '\n\n我的要求：');
  m.querySelector('#jApply').onclick = () => {
    let v; try{ v = JSON.parse(m.querySelector('#jTxt').value.trim().replace(/^```(?:json)?|```$/g, '')); }catch(e){ toast('JSON 格式错误：' + e.message, true); return; }
    if(!v || !Array.isArray(v.widgets)){ toast('缺少 widgets 列表', true); return; }
    const bad = v.widgets.find(w => !S.cat[w.type]); if(bad){ toast('未知的组件类型：' + bad.type, true); return; }
    snapshot(); const logo = S.cfg.logo;
    S.cfg = Object.assign({}, S.cfg, v); if(typeof v.logo !== 'string' || /省略/.test(v.logo)) S.cfg.logo = logo;
    S.cfg.widgets.forEach((w, i) => { w.id = w.id || 'w' + (i + 1); w.props = w.props || {}; w.title = w.title || '';
      Object.entries(S.cat[w.type].props).forEach(([k, p]) => { if(w.props[k] === undefined) w.props[k] = Array.isArray(p.default) ? p.default.slice() : p.default; }); });
    S.screens[S.idx].cfg = S.cfg; S.sel = null; markDirty(); close(); shell(); renderEditor(); toast('已应用，检查无误后点“保存”');
  };
}
function copy(text){
  const done = () => toast('已复制到剪贴板');
  if(navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, () => fallback());
  else fallback();
  function fallback(){                     // 2.52.1：execCommand 失败时返回 false 而不抛异常，按返回值判断；iOS 需要设选区
    if(window.Mon && window.Mon.copyText){ window.Mon.copyText(text, '已复制到剪贴板'); return; }
    const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.cssText = 'position:fixed;top:0;left:0;opacity:0;';
    document.body.appendChild(t); let ok = false;
    try{ t.focus(); t.select(); t.setSelectionRange(0, text.length); ok = document.execCommand('copy'); }catch(e){ ok = false; }
    t.remove(); if(ok) done(); else toast('复制失败，请手动复制', true); }
}
async function save(){
  if(!S.dirty) return;
  const b = $('#edSave'); if(b) b.disabled = true;
  try{
    const r = await api(`/api/admin/screens/${encodeURIComponent(S.screens[S.idx].id)}/update`, S.cfg);
    S.cfg = r.cfg; S.screens[S.idx].cfg = r.cfg; S.screens[S.idx].name = r.cfg.name; S.dirty = false; toast('已保存'); grid(); renderEditor(); load();
  }catch(e){ toast('保存失败：' + e.message, true); if(b) b.disabled = false; }
}
window.addEventListener('beforeunload', e => { if(S.dirty){ e.preventDefault(); e.returnValue = ''; } });

/* ------------------------------------------------------------------ 启动 */
function setCat(list){ S.catList = list || []; S.cat = {}; S.catList.forEach(x => { S.cat[x.type] = x; }); }
async function boot(){
  try{
    if(MODE === 'share'){
      const r = await api(`/api/share/${TOKEN}`);
      S.br = r.branding || {};
      if(r.need_password){ S.share = {name:r.name}; applyTheme(); return gate(); }
      S.share = r.share; S.screens = r.screens; setCat(r.catalog); S.themes = r.themes || {};
      const want = Q.get('screen'); S.idx = Math.max(0, S.screens.findIndex(s => s.id === want));
    }else{
      if(!SID){ const r = await api('/api/screens'); if(!r.screens.length) return msg('还没有大屏，请在控制台“监控大屏”里新建。'); location.replace('/screen/' + r.screens[0].id + location.search); return; }
      const r = await api('/api/screens/' + encodeURIComponent(SID));
      S.br = r.branding || {}; setCat(r.catalog); S.themes = r.themes || {}; S.canEdit = r.can_edit; S.help = r.help || ''; S.groups = r.groups || [];
      S.screens = r.tabs.map(t => t.id === r.screen.id ? {id:t.id, name:t.name, cfg:r.screen.cfg} : {id:t.id, name:t.name});
      S.idx = S.screens.findIndex(s => s.id === r.screen.id);
      S.editing = S.canEdit && Q.get('edit') === '1';
    }
    S.cfg = S.screens[S.idx].cfg;
  }catch(e){
    if(e.status === 401) return msg('请先<a href="/">登录控制台</a>，再打开大屏。');
    return msg(esc(e.message));
  }
  if(S.editing){ document.body.classList.add('editing'); S.cfg.widgets = S.cfg.widgets || []; }
  shell();
  if(S.editing){ bindEdit(); renderEditor(); }
  await load(); schedule();
  const rot = parseInt(Q.get('rotate') || (S.share && S.share.rotate) || 0, 10);
  if(rot >= 10 && S.screens.length > 1 && MODE === 'share'){ clearInterval(S.rot); S.rot = setInterval(() => switchTo((S.idx + 1) % S.screens.length), rot * 1000); }
}
let rz = 0;
window.addEventListener('resize', () => { fit(); clearTimeout(rz); rz = setTimeout(() => { if(isTwin()){ twMount(); return; } if(S.editing) gridBg(); [...document.querySelectorAll('.pn-b')].forEach(b => { b.__html = null; }); paint(); }, 120); });
document.addEventListener('keydown', e => { if((e.key === 'f' || e.key === 'F') && !/INPUT|TEXTAREA|SELECT/.test(e.target.tagName || '') && !e.ctrlKey && !e.metaKey) toggleFs(); });
document.addEventListener('fullscreenchange', () => setTimeout(() => window.dispatchEvent(new Event('resize')), 60));
let idle = 0;
document.addEventListener('mousemove', () => { document.body.classList.remove('idle'); clearTimeout(idle); if(!S.editing) idle = setTimeout(() => document.body.classList.add('idle'), 4000); });
idle = setTimeout(() => { if(!S.editing) document.body.classList.add('idle'); }, 4000);
fit();
boot();
})();
