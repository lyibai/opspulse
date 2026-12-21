'use strict';
/* =====================================================================
 * 运行分析 #/analysis（1.5.0；2.52 改版）
 *   选择任意时间范围（快捷 / 本月 / 本季度 / 本年度 / 按月 / 按季度 / 按年 / 自定义），自动与上一个等长时段对比：
 *   · 总览：整体可用率、未达 99.9% 的对象、告警、平均恢复时长 MTTR、平均确认时长 MTTA、平均 CPU / 内存，均标出较上期变化；
 *   · 重点发现：可用率不达标、资源峰值高、磁盘将满、CPU / 内存比上期明显上升、网站变慢、告警多、资源闲置可降配；
 *   · 每日可用率、告警处置（触发、恢复、未恢复、最长一次、告警最多的规则）、分组汇总；
 *   · 明细：每台服务器和每个网站的可用率、均值与峰值、较上期变化、告警次数；可排序、筛选、导出 CSV，点击打开趋势图；
 *   · AI 分析：把同一份数据交给 AI 助手，生成结论、风险、原因推断、建议动作与容量建议，可转到 AI 助手继续追问。
 *   GET /api/trend/summary?from=&to=（数据与 AI 分析共用 analysis.py）
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const A = {el: null, picker: null, data: null, tab: 'servers', q: '', group: '', sort: {servers: ['av', 1], sites: ['av', 1]}, req: 0, period: null,
  ai: {chat: '', timer: 0, key: '', status: '', text: '', err: ''}};
const EN = () => !!(window.I18N && window.I18N.lang === 'en');

const COLS = {
  servers: [['name', '名称'], ['group', '分组'], ['av', '可用率'], ['cpu_pct', 'CPU 均值'], ['cpu_d', '较上期'], ['cpu_pct!', 'CPU 峰值'], ['mem_pct', '内存均值'],
            ['mem_d', '较上期'], ['mem_pct!', '内存峰值'], ['disk_max!', '磁盘峰值'], ['load1', '负载均值'], ['alerts', '告警（严重 / 警告）']],
  sites: [['name', '名称'], ['group', '分组'], ['av', '可用率'], ['ms', '平均响应'], ['ms_d', '较上期'], ['ms!', '最慢响应'], ['alerts', '告警（严重 / 警告）']],
};
const PREV_OF = {cpu_d: ['cpu_pct', 'cpu'], mem_d: ['mem_pct', 'mem'], ms_d: ['ms', 'ms']};
function val(r, k){
  if(k === 'name' || k === 'group') return String(r[k] || '').toLowerCase();
  if(k === 'av') return r.av == null ? -1 : r.av;
  if(k === 'alerts') return (r.alerts.crit || 0) * 1000 + (r.alerts.warn || 0);
  if(PREV_OF[k]){ const [f, pf] = PREV_OF[k], c = (r.v || {})[f], p = (r.p || {})[pf]; return c && p != null ? c[0] - p : -1e9; }
  const peak = k.endsWith('!'), f = peak ? k.slice(0, -1) : k, v = (r.v || {})[f];
  if(f === 'disk_max' && !v){ const d = (r.v || {}).disk_pct; return d ? d[1] : -1; }
  return v ? v[peak ? 1 : 0] : -1;
}
function delta(d, unit, goodDown){
  if(Math.abs(d) < (unit === 'ms' ? 1 : 0.05)) return '<span class="dim">±0</span>';
  const bad = goodDown ? d > 0 : d < 0;
  const txt = (d > 0 ? '+' : '−') + (unit === 'ms' ? Math.round(Math.abs(d)) + ' ms' : Math.abs(d).toFixed(1));
  return `<span class="an-d ${bad ? 'bad' : 'good'}">${d > 0 ? '▲' : '▼'} ${txt}</span>`;
}
function cell(r, k){
  const v = val(r, k);
  if(k === 'name') return `<td><b>${esc(r.name)}</b>${r.enabled ? '' : ' <span class="badge muted">已停用</span>'}${r.url ? `<div class="dim" style="font-size:11px">${esc(r.url)}</div>` : ''}</td>`;
  if(k === 'group') return `<td>${esc(r.group || '—')}</td>`;
  if(k === 'alerts') return `<td class="num"><span class="${r.alerts.crit ? 'an-err' : ''}">${r.alerts.crit || 0}</span> / <span class="${r.alerts.warn ? 'an-warn' : ''}">${r.alerts.warn || 0}</span></td>`;
  if(PREV_OF[k]) return `<td class="num">${v === -1e9 ? '<span class="dim">—</span>' : delta(v, k === 'ms_d' ? 'ms' : 'pp', true)}</td>`;
  if(v < 0) return '<td class="num dim">—</td>';
  if(k === 'av') return `<td class="num"><span class="${v < 95 ? 'an-err' : v < 99.9 ? 'an-warn' : 'an-ok'}">${fmtAv(v)}</span></td>`;
  if(k.startsWith('ms')) return `<td class="num">${Math.round(v)} ms</td>`;
  if(k === 'load1') return `<td class="num">${v.toFixed(2)}</td>`;
  return `<td class="num"><span class="${k.endsWith('!') && v >= 90 ? 'an-err' : k.endsWith('!') && v >= 80 ? 'an-warn' : ''}">${v.toFixed(1)}%</span></td>`;
}
const fmtAv = v => v == null ? '—' : (v >= 99.9995 ? '100' : v.toFixed(v >= 99 ? 3 : 2)) + '%';
function fmtDur(sec){
  if(sec == null) return '—';
  if(sec < 60) return Math.max(1, Math.round(sec)) + ' 秒';
  if(sec < 3600) return Math.round(sec / 60) + ' 分钟';
  if(sec < 2 * 86400) return String(+(sec / 3600).toFixed(1)) + ' 小时';
  return String(+(sec / 86400).toFixed(1)) + ' 天';
}
/* ---------------- 图标与图表（内置 SVG，不依赖外部库） ---------------- */
const ICON = {
  shield: '<path d="M12 3l7 3v6c0 4.5-3 8-7 9-4-1-7-4.5-7-9V6z"/><path d="M9 12l2 2 4-4"/>',
  warn: '<path d="M12 4L2.5 20h19z"/><path d="M12 10v4M12 17h.01"/>',
  bell: '<path d="M6 16v-5a6 6 0 0112 0v5l1.5 2h-15z"/><path d="M10 20a2 2 0 004 0"/>',
  ring: '<path d="M6 16v-5a6 6 0 0112 0v5l1.5 2h-15z"/><path d="M10 20a2 2 0 004 0M3 8c0-2 1-3.5 2-4.5M21 8c0-2-1-3.5-2-4.5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  user: '<circle cx="9" cy="8" r="3.5"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 11l2 2 4-4"/>',
  chip: '<rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  flame: '<path d="M12 3c1 3 5 5 5 10a5 5 0 01-10 0c0-2.5 1.5-4 2.5-5 0 2 1 3 2 3 0-3-1-5.5.5-8z"/>',
  disk: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 14h.01M11 14h6"/>',
  up: '<path d="M3 17l6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
  timer: '<circle cx="12" cy="13" r="8"/><path d="M12 13l3-3M10 2h4"/>',
  leaf: '<path d="M5 19c0-8 6-14 15-14 0 9-6 15-14 15"/><path d="M5 19l7-7"/>',
  pulse: '<path d="M3 12h4l2-6 4 12 2-6h6"/>',
  spark: '<path d="M12 3l2 5 5 2-5 2-2 5-2-5-5-2 5-2z"/><path d="M19 15l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z"/>',
  cal: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  layers: '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
  bars: '<path d="M4 20V11M10 20V5M16 20v-7M21 20H3"/>',
  pie: '<path d="M12 3v9h9"/><path d="M21 12a9 9 0 11-9-9"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  tool: '<path d="M14.5 6.5a4 4 0 00-5.3 5.3L3 18l3 3 6.2-6.2a4 4 0 005.3-5.3l-2.5 2.5-2.3-.7-.7-2.3z"/>',
};
const ic = (n, cls) => `<svg class="an-ic ${cls || ''}" viewBox="0 0 24 24" aria-hidden="true">${ICON[n] || ''}</svg>`;
const head = (icon, title, extra) => `<div class="section-head"><h3 class="an-h">${ic(icon)}<span>${esc(title)}</span></h3>${extra || ''}</div>`;
function spark(vals, cls){
  const v = vals.filter(x => x != null);
  if(v.length < 2) return '';
  const lo = Math.min(...v), hi = Math.max(...v), r = hi - lo || 1, n = vals.length - 1;
  const pts = vals.map((x, i) => x == null ? null : `${(i / n * 100).toFixed(1)},${(28 - (x - lo) / r * 24).toFixed(1)}`).filter(Boolean);
  return `<svg class="an-spark ${cls || ''}" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts.join(' ')}" vector-effect="non-scaling-stroke"/></svg>`;
}
function donut(parts, center, sub){
  const tot = parts.reduce((a, p) => a + p.v, 0) || 1, R = 15.9155;
  let off = 25;
  const seg = parts.filter(p => p.v).map(p => { const len = p.v / tot * 100, c = `<circle r="${R}" cx="20" cy="20" fill="none" stroke="${p.c}" stroke-width="5" stroke-dasharray="${len.toFixed(3)} ${(100 - len).toFixed(3)}" stroke-dashoffset="${off.toFixed(3)}"><title>${esc(p.label)}：${p.v}</title></circle>`; off -= len; return c; }).join('');
  return `<div class="an-donut"><svg viewBox="0 0 40 40" aria-hidden="true"><circle r="${R}" cx="20" cy="20" fill="none" stroke="var(--panel2)" stroke-width="5"/>${seg}</svg>
    <div class="an-donut-c"><b>${center}</b><span class="dim">${esc(sub)}</span></div></div>`;
}
function legend(parts){
  return `<div class="an-leg">${parts.map(p => `<div><i style="background:${p.c}"></i><span>${esc(p.label)}</span><b>${p.v}</b></div>`).join('')}</div>`;
}

function rows(){
  const d = A.data; if(!d) return [];
  const q = A.q.trim().toLowerCase();
  let list = (d[A.tab] || []).filter(r => (!q || (r.name + ' ' + (r.url || '')).toLowerCase().includes(q)) && (!A.group || r.group === A.group));
  const [k, dir] = A.sort[A.tab];
  list = list.slice().sort((a, b) => { const x = val(a, k), y = val(b, k); return (x < y ? -1 : x > y ? 1 : 0) * dir || String(a.name).localeCompare(String(b.name)); });
  return list;
}

/* ---------------- 总览 ---------------- */
function kpiDelta(cur, prev, unit, goodDown){
  if(!A.data.pkpi || cur == null || prev == null) return '<div class="dim an-kd">上期无数据</div>';
  const d = cur - prev;
  if(unit === 'dur'){
    if(Math.abs(d) < 30) return '<div class="dim an-kd"><span>较上期</span> <span>持平</span></div>';
    return `<div class="an-kd"><span class="dim">较上期</span> <span class="an-d ${d > 0 ? 'bad' : 'good'}">${d > 0 ? '▲' : '▼'} ${fmtDur(Math.abs(d))}</span></div>`;
  }
  if(unit === 'n'){
    if(!d) return '<div class="dim an-kd"><span>较上期</span> <span>持平</span></div>';
    return `<div class="an-kd"><span class="dim">较上期</span> <span class="an-d ${(goodDown ? d > 0 : d < 0) ? 'bad' : 'good'}">${d > 0 ? '▲ +' : '▼ −'}${Math.abs(d)}</span></div>`;
  }
  const ad = Math.abs(d), small = unit === 'av' ? ad < 0.0005 : ad < 0.05;
  if(small) return '<div class="dim an-kd"><span>较上期</span> <span>持平</span></div>';
  return `<div class="an-kd"><span class="dim">较上期</span> <span class="an-d ${(goodDown ? d > 0 : d < 0) ? 'bad' : 'good'}">${d > 0 ? '▲ +' : '▼ −'}${unit === 'av' ? ad.toFixed(ad < 0.1 ? 3 : 2) : ad.toFixed(1)}</span> <span class="dim">个百分点</span></div>`;
}
function kpis(){
  const d = A.data, k = d.kpi, p = d.pkpi || {};
  const alerts = k.crit + k.warn;
  const avs = (d.days || []).map(x => x.av), als = ((d.alert_series || {}).points || []).map(x => x.crit + x.warn);
  const card = (icon, tone, label, value, dl, note, sp) => `<div class="kpi an-kpi"><div class="an-kpi-h"><span class="an-kpi-i ${tone}">${ic(icon)}</span><span class="label">${label}</span></div>
    <div class="value">${value}</div>${dl}<div class="dim an-kn">${note}</div>${sp || ''}</div>`;
  return `<div class="kpis an-kpis">
    ${card('shield', k.av != null && k.av < 99.9 ? 'warn' : 'ok', '整体可用率', fmtAv(k.av), kpiDelta(k.av, p.av, 'av'), `<span>${k.objects}</span> <span>个对象按采样加权</span>`, spark(avs, 'ok'))}
    ${card('warn', k.low ? 'warn' : 'ok', '可用率低于 99.9%', `${k.low}<small> 个</small>`, kpiDelta(k.low, p.low, 'n', true), k.low ? '见“重点发现”' : '全部达标')}
    ${card('bell', k.crit ? 'err' : alerts ? 'warn' : 'ok', '告警（严重 / 警告）', `<span class="an-err">${k.crit}</span><small> / </small><span class="an-warn">${k.warn}</span>`, kpiDelta(alerts, p.alerts, 'n', true), '维护期间的告警不计入', spark(als, 'err'))}
    ${card('tool', 'info', '恢复时长 MTTR', fmtDur(k.mttr), kpiDelta(k.mttr, p.mttr, 'dur'), `<span>已恢复</span> <span>${d.ops.resolved}</span> <span>次</span> · <span>未恢复</span> <span>${d.ops.open}</span>`)}
    ${card('user', 'info', '确认时长 MTTA', fmtDur(k.mtta), kpiDelta(k.mtta, p.mtta, 'dur'), '从触发到有人确认')}
    ${card('chip', 'info', '平均 CPU / 内存', `${k.cpu == null ? '—' : k.cpu.toFixed(1) + '%'}<small> / </small>${k.mem == null ? '—' : k.mem.toFixed(1) + '%'}`, kpiDelta(k.cpu, p.cpu, 'pp', true), '各服务器均值的平均')}</div>`;
}

/* ---------------- 图表：可用率分布、告警走势、资源分布、资源排行 ---------------- */
function charts(){
  const d = A.data, on = d.servers.concat(d.sites).filter(r => r.enabled);
  const b = {a: 0, b: 0, c: 0, d: 0, n: 0};
  on.forEach(r => { const v = r.av; if(v == null) b.n++; else if(v >= 99.9995) b.a++; else if(v >= 99.9) b.b++; else if(v >= 99) b.c++; else b.d++; });
  const parts = [{label: '100%', v: b.a, c: 'var(--ok)'}, {label: '99.9% – 100%', v: b.b, c: 'color-mix(in srgb,var(--ok) 55%,var(--panel2))'},
    {label: '99% – 99.9%', v: b.c, c: 'var(--warn)'}, {label: '低于 99%', v: b.d, c: 'var(--err)'}, {label: '无数据', v: b.n, c: 'var(--border2)'}];
  const good = b.a + b.b, tot = on.length - b.n;
  const donutP = `<div class="panel an-chart"><div class="an-sub-h"><b class="an-h">${ic('pie')}<span>可用率分布</span></b><span class="dim">${on.length} <span>个对象</span></span></div>
    <div class="an-donut-w">${donut(parts, tot ? Math.round(100 * good / tot) + '%' : '—', '达标')}${legend(parts)}</div></div>`;
  const as = d.alert_series || {points: []}, pts = as.points || [];
  const mx = Math.max(1, ...pts.map(x => x.crit + x.warn)), sum = pts.reduce((a, x) => a + x.crit + x.warn, 0);
  const lab = t => { const x = new Date(t * 1000), p2 = n => String(n).padStart(2, '0'); return as.res === 3600 ? `${p2(x.getMonth() + 1)}-${p2(x.getDate())} ${p2(x.getHours())}:00` : `${x.getFullYear()}-${p2(x.getMonth() + 1)}-${p2(x.getDate())}`; };
  const barsP = `<div class="panel an-chart"><div class="an-sub-h"><b class="an-h">${ic('bars')}<span>${as.res === 3600 ? '每小时告警' : '每日告警'}</span></b><span class="an-leg-i"><i class="crit"></i><span>严重</span> <i class="warn"></i><span>警告</span></span></div>
    ${pts.length > 1 ? `<div class="an-cols" style="--n:${pts.length}"><span class="an-cols-y dim">${mx}</span>${pts.map(x => `<span class="an-col" title="${lab(x.t)} · ${x.crit} / ${x.warn}"><i class="warn" style="height:${(100 * x.warn / mx).toFixed(1)}%"></i><i class="crit" style="height:${(100 * x.crit / mx).toFixed(1)}%"></i></span>`).join('')}</div>
      <div class="dim an-days-f"><span>${lab(pts[0].t)}</span><span><span>合计</span> ${sum}</span><span>${lab(pts[pts.length - 1].t)}</span></div>` : '<div class="dim an-empty-c">这段时间太短或没有数据</div>'}</div>`;
  const srv = d.servers.filter(r => r.enabled && r.v && r.v.cpu_pct);
  const hist = f => { const h = new Array(10).fill(0); srv.forEach(r => { const x = (r.v[f] || [])[0]; if(x != null) h[Math.min(9, Math.floor(x / 10))]++; }); return h; };
  const hc = hist('cpu_pct'), hm = hist('mem_pct'), hmx = Math.max(1, ...hc, ...hm);
  const histP = `<div class="panel an-chart"><div class="an-sub-h"><b class="an-h">${ic('chip')}<span>资源使用分布</span></b><span class="an-leg-i"><i class="cpu"></i><span>CPU 均值</span> <i class="mem"></i><span>内存均值</span></span></div>
    ${srv.length ? `<div class="an-hist">${hc.map((c, i) => `<span class="an-hb" title="${i * 10}–${i * 10 + 10}% · CPU ${c} · ${hm[i]}"><i class="cpu" style="height:${(100 * c / hmx).toFixed(1)}%"></i><i class="mem" style="height:${(100 * hm[i] / hmx).toFixed(1)}%"></i></span>`).join('')}</div>
      <div class="an-hist-x dim">${[0, 20, 40, 60, 80, 100].map(x => `<span>${x}%</span>`).join('')}</div><div class="dim an-cap"><span>纵轴为服务器台数；越靠右越繁忙</span></div>` : '<div class="dim an-empty-c">没有服务器资源数据</div>'}</div>`;
  const top = (f, label) => {
    const list = srv.map(r => ({r, v: (r.v[f] || [])[1]})).filter(x => x.v != null).sort((a, b2) => b2.v - a.v).slice(0, 6);
    return `<div class="an-top-l"><div class="an-sub-t dim">${label}</div>${list.map(x => `<button type="button" class="an-tb" data-open="${esc(String(x.r.id))}" data-t="s"><span class="an-tb-n">${esc(x.r.name)}</span><span class="an-bar-t"><i class="${x.v >= 90 ? 'err' : x.v >= 80 ? 'warn' : ''}" style="width:${Math.max(3, x.v).toFixed(1)}%"></i></span><span class="an-bar-v">${x.v.toFixed(1)}%</span></button>`).join('') || '<div class="dim">—</div>'}</div>`;
  };
  const topP = `<div class="panel an-chart an-wide"><div class="an-sub-h"><b class="an-h">${ic('flame')}<span>资源峰值排行</span></b><span class="dim">点击查看趋势</span></div>
    <div class="an-top2">${top('cpu_pct', 'CPU 峰值')}${top('mem_pct', '内存峰值')}${top('disk_max', '磁盘峰值')}</div></div>`;
  return `<div class="section"><div class="an-charts">${donutP}${barsP}${histP}${topP}</div></div>`;
}

/* ---------------- 重点发现 ---------------- */
const INS_ICON = {avail: 'pulse', hot: 'flame', disk: 'disk', cpu_up: 'up', mem_up: 'up', slow: 'timer', noisy: 'ring', idle: 'leaf'};
const INS = {
  avail: ['可用率未达 99.9%', '采集或检查成功的次数占比低于 99.9%'],
  hot: ['资源峰值达到 90% 以上', 'CPU 或内存在这段时间的峰值'],
  disk: ['磁盘使用率峰值达到 85% 以上', '按最满的分区计算'],
  cpu_up: ['CPU 均值比上期明显上升', '比上一个等长时段高 10 个百分点以上'],
  mem_up: ['内存均值比上期明显上升', '比上一个等长时段高 10 个百分点以上'],
  slow: ['网站响应比上期明显变慢', '平均响应慢 50% 以上且至少慢 100 ms'],
  noisy: ['告警较多', '这段时间告警 5 次以上，可检查阈值或根因'],
  idle: ['资源闲置，可考虑降配', 'CPU 峰值低于 20% 且内存峰值低于 40%'],
};
function insVal(type, it){
  const pv = it.pv;
  switch(type){
    case 'avail': return fmtAv(it.v) + (pv != null ? ` <span class="dim">(${fmtAv(pv)})</span>` : '');
    case 'hot': return `${it.m === 'mem' ? '内存' : 'CPU'} ${it.v.toFixed(1)}%`;
    case 'disk': return it.v.toFixed(1) + '%';
    case 'cpu_up': case 'mem_up': return `${pv.toFixed(1)}% → ${it.v.toFixed(1)}%`;
    case 'slow': return `${Math.round(pv)} → ${Math.round(it.v)} ms`;
    case 'noisy': return `${it.v} <span>次</span>` + (pv != null ? ` <span class="dim">(${pv})</span>` : '');
    case 'idle': return `CPU ${it.v.toFixed(0)}% · <span>内存</span> ${it.m.toFixed(0)}%`;
  }
  return '';
}
function insights(){
  const list = A.data.insights || [];
  const LV = {crit: ['err', '严重'], warn: ['warn', '注意'], info: ['muted', '提示']};
  if(!list.length) return `<div class="section">${head('spark', '重点发现')}<div class="panel an-none">${ic('shield', 'ok')}这段时间没有需要关注的问题：可用率全部达标，没有资源峰值过高、明显上升或告警频繁的对象。</div></div>`;
  return `<div class="section">${head('spark', '重点发现', `<span class="dim" style="font-size:12px">${A.data.prev ? '对比上一个等长时段' : '没有上期数据，只显示本期'}</span>`)}
    <div class="an-ins">${list.map(x => { const t = INS[x.type] || [x.type, '']; return `<div class="panel an-ins-card lv-${x.level}">
      <div class="an-ins-h"><span class="an-ins-i lv-${x.level}">${ic(INS_ICON[x.type] || 'pulse')}</span><b>${esc(t[0])}</b><span class="badge ${LV[x.level][0]}">${LV[x.level][1]}</span><span class="dim">${x.total} <span>个</span></span></div>
      <div class="dim an-ins-rule">${esc(t[1])}</div>
      <div class="an-chips">${x.items.map(it => `<button type="button" class="an-chip" data-open="${esc(String(it.id))}" data-t="${it.t}"><span class="nm">${esc(it.name)}</span><span class="v">${insVal(x.type, it)}</span></button>`).join('')}
        ${x.total > x.items.length ? `<span class="dim an-more"><span>另有</span> ${x.total - x.items.length} <span>个，见下方明细</span></span>` : ''}</div></div>`; }).join('')}</div></div>`;
}

/* ---------------- 每日可用率、告警处置、分组 ---------------- */
function days(){
  const ds = A.data.days || [];
  if(ds.length < 2) return '';
  const cls = v => v >= 99.99 ? 'a5' : v >= 99.9 ? 'a4' : v >= 99 ? 'a3' : v >= 95 ? 'a2' : 'a1';
  const f = ts => { const d = new Date(ts * 1000); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); };
  return `<div class="panel an-days-p"><div class="an-sub-h"><b class="an-h">${ic('cal')}<span>每日可用率</span></b><span class="an-legend"><i class="a5"></i>≥99.99% <i class="a4"></i>≥99.9% <i class="a3"></i>≥99% <i class="a2"></i>≥95% <i class="a1"></i>&lt;95%</span></div>
    <div class="an-days">${ds.map(x => `<span class="an-day ${cls(x.av)}" title="${f(x.d)} · ${fmtAv(x.av)}${x.down ? ' · ' + x.down + ' 个对象有失败' : ''}"></span>`).join('')}</div>
    <div class="dim an-days-f"><span>${f(ds[0].d)}</span><span>${f(ds[ds.length - 1].d)}</span></div></div>`;
}
function ops(){
  const o = A.data.ops, max = Math.max(1, ...(o.top_keys || []).map(k => k.n));
  const lg = o.longest;
  let lgName = '';
  if(lg){ const t = String(lg.target), s = t.startsWith('site:') ? A.data.sites.find(x => 'site:' + x.id === t) : A.data.servers.find(x => String(x.id) === t); lgName = s ? s.name : t; }
  return `<div class="panel an-ops"><div class="an-sub-h"><b class="an-h">${ic('tool')}<span>告警处置</span></b></div>
    <div class="an-ops-n"><div><span class="dim">触发</span><b>${o.fires}</b></div><div><span class="dim">已恢复</span><b>${o.resolved}</b></div><div><span class="dim">未恢复</span><b class="${o.open ? 'an-warn' : ''}">${o.open}</b></div></div>
    ${lg ? `<div class="an-ops-lg"><span class="dim">持续最久</span> <b>${esc(lgName)}</b> · ${esc(lg.label)} · ${fmtDur(lg.secs)}</div>` : ''}
    ${(o.top_keys || []).length ? `<div class="an-sub-t dim">告警最多的类型</div>${o.top_keys.map(k => `<div class="an-bar"><span class="an-bar-l">${esc(k.label)}</span><span class="an-bar-t"><i style="width:${Math.max(4, 100 * k.n / max)}%"></i></span><span class="an-bar-v">${k.n}${k.crit ? ` <small class="an-err">${k.crit}</small>` : ''}</span></div>`).join('')}` : '<div class="dim" style="padding:6px 0">这段时间没有告警</div>'}</div>`;
}
function groups(){
  const gs = A.data.groups || [];
  if(!gs.length) return '';
  return `<div class="panel an-grp"><div class="an-sub-h"><b class="an-h">${ic('layers')}<span>分组汇总</span></b></div><div class="table-wrap"><table class="tbl an-tbl"><thead><tr><th>分组</th><th class="num">对象</th><th class="num">可用率</th><th class="num">未达标</th><th class="num">告警</th><th class="num">CPU 均值</th><th class="num">内存均值</th></tr></thead>
    <tbody>${gs.map(g => `<tr class="an-g" data-group="${esc(g.name)}" tabindex="0" title="只看这个分组"><td>${esc(g.name || '未分组')}</td><td class="num">${g.objects}</td><td class="num"><span class="an-gbar"><i class="${g.av == null ? '' : g.av < 99 ? 'err' : g.av < 99.9 ? 'warn' : 'ok'}" style="width:${g.av == null ? 0 : Math.max(4, 100 - Math.min(100, (100 - g.av) * 20)).toFixed(0)}%"></i></span><span class="${g.av == null ? '' : g.av < 95 ? 'an-err' : g.av < 99.9 ? 'an-warn' : 'an-ok'}">${fmtAv(g.av)}</span></td>
      <td class="num">${g.low || '<span class="dim">0</span>'}</td><td class="num"><span class="${g.crit ? 'an-err' : ''}">${g.crit}</span> / <span class="${g.warn ? 'an-warn' : ''}">${g.warn}</span></td>
      <td class="num">${g.cpu == null ? '—' : g.cpu.toFixed(1) + '%'}</td><td class="num">${g.mem == null ? '—' : g.mem.toFixed(1) + '%'}</td></tr>`).join('')}</tbody></table></div></div>`;
}

/* ---------------- 明细表 ---------------- */
/* 2.0: 200 rows per page (the CSV export still contains every row) */
const AN_PAGE = 200;
function pageRows(list){
  const pages = Math.max(1, Math.ceil(list.length / AN_PAGE));
  A.page = Math.min(A.page || 0, pages - 1);
  return list.slice(A.page * AN_PAGE, (A.page + 1) * AN_PAGE);
}
function pagerHtml(n){
  const pages = Math.ceil(n / AN_PAGE);
  if(pages <= 1) return '';
  return `<nav class="pager" aria-label="分页"><button type="button" class="btn sm ghost" data-anpg="${A.page - 1}" ${A.page ? '' : 'disabled'}>‹ 上一页</button>
    <span class="pager-txt"><b>${A.page * AN_PAGE + 1}–${Math.min(n, (A.page + 1) * AN_PAGE)}</b> / ${n}</span>
    <button type="button" class="btn sm ghost" data-anpg="${A.page + 1}" ${A.page < pages - 1 ? '' : 'disabled'}>下一页 ›</button></nav>`;
}
function detail(){
  const d = A.data;
  const groupsAll = [...new Set(d.servers.concat(d.sites).map(r => r.group).filter(Boolean))].sort();
  const list = rows(), cols = COLS[A.tab], [sk, sd] = A.sort[A.tab];
  return `<div class="section" id="anDetail"><div class="section-head"><h3 class="an-h an-h-d">${ic('list')}<span>明细</span></h3>
      <div class="seg" id="anTabs"><button type="button" data-t="servers" class="${A.tab === 'servers' ? 'active' : ''}">服务器与设备（${d.servers.length}）</button>
        <button type="button" data-t="sites" class="${A.tab === 'sites' ? 'active' : ''}">网站（${d.sites.length}）</button></div>
      <div class="tools"><input class="input" id="anQ" value="${esc(A.q)}" style="width:180px">
        ${groupsAll.length ? `<select class="input" id="anGroup" style="width:auto"><option value="">全部分组</option>${groupsAll.map(g => `<option ${g === A.group ? 'selected' : ''}>${esc(g)}</option>`).join('')}</select>` : ''}
        <button class="btn" type="button" id="anCsv">导出 CSV</button></div></div>
    <div class="panel"><div class="table-wrap"><table class="tbl an-tbl"><thead><tr>${cols.map(c => `<th data-k="${c[0]}" class="${c[0] === 'name' || c[0] === 'group' ? '' : 'num'} sortable" aria-sort="${c[0] === sk ? (sd > 0 ? 'ascending' : 'descending') : 'none'}">${esc(c[1])}${c[0] === sk ? (sd > 0 ? ' ↑' : ' ↓') : ''}</th>`).join('')}</tr></thead>
      <tbody>${list.length ? pageRows(list).map(r => `<tr data-id="${esc(String(r.id))}" tabindex="0" title="查看这段时间的趋势">${cols.map(c => cell(r, c[0])).join('')}</tr>`).join('')
        : `<tr><td colspan="${cols.length}" class="empty">没有符合条件的对象</td></tr>`}</tbody></table></div>${pagerHtml(list.length)}</div>
    <p class="dim" style="font-size:12px;margin-top:10px"><span>${esc(A.period ? A.period.label || '' : '')}</span> · <span>${M.fmtPt(d.from, 86400)} 至 ${M.fmtPt(Math.min(d.to, M.nowSec()), 3600)}</span>${d.prev ? ` · <span>上期</span> <span>${M.fmtPt(d.prev.from, 86400)} 至 ${M.fmtPt(d.prev.to, 3600)}</span>` : ''}<br>
      <span>${d.to - d.from > 92 * 86400 ? '可用率 = 采集 / 检查成功的次数占比；平均值和峰值来自日汇总。点击一行查看同一时间范围的趋势图。' : '可用率 = 采集 / 检查成功的次数占比；平均值和峰值来自小时汇总。点击一行查看同一时间范围的趋势图。'}</span>
      <span>“较上期”是本期均值减上期均值。</span></p></div>`;
}
function render(){
  const body = A.el.querySelector('#anBody'), d = A.data;
  if(!d){ body.innerHTML = '<div class="empty">加载中…</div>'; return; }
  body.innerHTML = kpis() + charts() + insights() + `<div class="section"><div class="an-grid2">${days()}${ops()}${groups()}</div></div>` + detail();
}
function renderDetail(){
  const old = A.el.querySelector('#anDetail'); if(!old){ render(); return; }
  const t = document.createElement('div'); t.innerHTML = detail(); old.replaceWith(t.firstElementChild);
}
function csv(){
  const list = rows(), cols = COLS[A.tab];
  const head = cols.map(c => c[0].endsWith('_d') ? c[1] + '（' + COLS[A.tab][cols.indexOf(c) - 1][1] + '）' : c[1]), out = [head];
  list.forEach(r => out.push(cols.map(c => {
    const v = val(r, c[0]);
    if(c[0] === 'name') return r.name; if(c[0] === 'group') return r.group || '';
    if(c[0] === 'alerts') return (r.alerts.crit || 0) + ' / ' + (r.alerts.warn || 0);
    if(PREV_OF[c[0]]) return v === -1e9 ? '' : v.toFixed(2);
    return v < 0 ? '' : c[0] === 'av' ? v.toFixed(3) : v.toFixed(2);
  })));
  const text = '﻿' + out.map(r => r.map(x => /[",\n]/.test(String(x)) ? '"' + String(x).replace(/"/g, '""') + '"' : x).join(',')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], {type: 'text/csv;charset=utf-8'}));
  const d = new Date(A.data.from * 1000), p = n => String(n).padStart(2, '0');
  a.download = `analysis_${A.tab}_${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}.csv`;
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

/* ---------------- AI 分析 ---------------- */
function aiOn(){ return !!(M.ME && M.ME.ai); }
function aiPrompt(){
  const d = A.data, f = M.fmtPt(d.from, 86400), t = M.fmtPt(Math.min(d.to, M.nowSec()), 3600);
  if(EN()) return `Using the attached “Analysis” data (${f} to ${t}, compared with the previous period of the same length), write an operations analysis report:
1. Overall conclusion (2–3 sentences)
2. Main problems and risks, most serious first: name the object, metric and value, and the change from the previous period
3. Likely causes (mark them as inferences)
4. Recommended actions in priority order: what to do and a suggested time frame
5. Capacity and cost: objects that need more capacity and objects that could be downsized
Use only the data provided; where data is missing say "insufficient data" and do not make up numbers. Do not use tools that change configuration or run commands.`;
  return `请根据附带的“运行分析”数据（${f} 至 ${t}，并与上一个等长时段对比），写一份运行分析报告：
1. 总体结论（2–3 句）
2. 主要问题与风险：按严重程度列出，写明具体对象、指标和数值，以及与上期相比的变化
3. 可能原因（标明是推断）
4. 建议动作：按优先级写明做什么、建议的处理时限
5. 容量与成本：需要扩容的对象、可以考虑降配的对象
只依据提供的数据；没有的数据写“数据不足”，不要编造数字。不要调用会修改配置或执行命令的工具。`;
}
function aiBox(){
  const box = A.el.querySelector('#anAiBox'), s = A.ai;
  if(!s.chat && !s.err){ box.hidden = true; box.innerHTML = ''; return; }
  box.hidden = false;
  const running = s.status === 'running' || s.status === 'starting';
  const md = M.md || esc;
  box.innerHTML = `<div class="panel an-ai"><div class="an-ai-h"><b class="an-h">${ic('spark')}<span>AI 分析</span></b>
      <span class="dim">${running ? '<span class="spin"></span> <span>正在分析…</span>' : s.status === 'waiting' ? '有操作等待确认，请到 AI 助手处理' : s.err ? '' : '<span>分析完成</span>'}</span>
      <span class="an-ai-tools">${s.chat ? `<a class="btn sm" href="#/ai?c=${encodeURIComponent(s.chat)}">在 AI 助手中继续</a>` : ''}
        ${running ? '' : '<button class="btn sm" type="button" id="anAiAgain">重新分析</button>'}<button class="btn sm" type="button" id="anAiClose" aria-label="关闭">×</button></span></div>
    <div class="an-ai-b">${s.err ? `<div class="an-err">${esc(s.err)}</div>` : s.text ? `<div class="ai-md">${md(s.text)}</div>` : '<div class="dim">AI 正在读取本期数据…</div>'}</div>
    <div class="dim an-ai-f">AI 根据本页同一时间范围的数据生成，结论供参考；涉及变更请按流程审批。</div></div>`;
}
async function aiPoll(){
  const s = A.ai; clearTimeout(s.timer);
  if(!s.chat) return;
  try{
    const c = await M.api('/api/ai/chats/' + s.chat);
    const ans = (c.items || []).filter(x => x.t === 'ai');
    s.status = c.status; s.text = ans.length ? ans[ans.length - 1].text : ''; s.err = c.status === 'error' ? (c.error || 'AI 分析失败') : '';
  }catch(e){ if(e instanceof M.AuthError) return M.handleError(e); s.err = e.message; s.status = 'error'; }
  if(A.el && A.el.isConnected) aiBox();
  if(s.status === 'running' && Date.now() - s.started < 10 * 60 * 1000) s.timer = setTimeout(aiPoll, document.hidden ? 5000 : 1500);
}
async function aiStart(){
  if(!A.data){ return; }
  const s = A.ai, btn = A.el.querySelector('#anAi');
  clearTimeout(s.timer);
  Object.assign(s, {chat: '', status: 'starting', text: '', err: '', key: A.data.from + '-' + Math.min(A.data.to, M.nowSec()), started: Date.now()});
  aiBox(); A.el.querySelector('#anAiBox').scrollIntoView({block: 'nearest', behavior: 'smooth'});
  if(btn) btn.disabled = true;
  try{
    const r = await M.api('/api/ai/ask', {chat_id: '', message: aiPrompt(), ctx: 'analysis:' + s.key, lang: EN() ? 'en' : 'zh'});
    s.chat = r.chat_id; s.status = 'running';
    aiPoll();
  }catch(e){ if(e instanceof M.AuthError) return M.handleError(e); s.status = 'error'; s.err = e.message; aiBox(); }
  finally{ if(btn) btn.disabled = false; }
}

async function load(r){
  if(!r) return;
  A.period = r;
  const id = ++A.req;
  A.data = null; render();
  try{
    const d = await M.api(`/api/trend/summary?from=${r.from}&to=${r.to}`);
    if(id !== A.req) return;
    A.data = d; A.picker.setOldest(d.oldest); render();
    if(A.ai.chat && A.ai.key.split('-')[0] !== String(d.from)){ clearTimeout(A.ai.timer); Object.assign(A.ai, {chat: '', err: '', text: '', status: ''}); aiBox(); }
  }catch(e){
    if(id !== A.req) return;
    if(M.handleError(e)) return;
    A.el.querySelector('#anBody').innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}
function openRow(id, t, anchor){
  const list = A.data[t === 'w' ? 'sites' : 'servers'] || [], r = list.find(x => String(x.id) === String(id));
  M.openTrend(String(id), t === 'w' ? 'ms' : 'cpu', anchor, A.picker.get(), t === 'w' ? 'w' : 's', r ? r.name : '');
}

M.views.analysis = {
  enter(el){
    A.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head an-top" style="margin-bottom:14px"><div id="anPeriod"></div>
        <div class="tools"><button class="btn primary" type="button" id="anAi" hidden>✦ AI 分析</button></div></div><div id="anAiBox" hidden></div><div id="anBody"></div>`;
      A.picker = M.PERIOD.picker(el.querySelector('#anPeriod'), {value: M.PERIOD.defaults(), onChange: (st, r) => load(r)});
      el.addEventListener('click', e => {
        if(e.target.closest('#anAi') || e.target.closest('#anAiAgain')){ aiStart(); return; }
        if(e.target.closest('#anAiClose')){ clearTimeout(A.ai.timer); Object.assign(A.ai, {chat: '', err: '', text: '', status: ''}); aiBox(); return; }
        const pg = e.target.closest('[data-anpg]'); if(pg && !pg.disabled){ A.page = +pg.dataset.anpg; renderDetail(); return; }
        const t = e.target.closest('#anTabs button'); if(t){ A.tab = t.dataset.t; A.page = 0; renderDetail(); return; }
        const th = e.target.closest('#anDetail th[data-k]');
        if(th){ const k = th.dataset.k, cur = A.sort[A.tab]; A.sort[A.tab] = [k, cur[0] === k ? -cur[1] : (k === 'av' || k === 'name' || k === 'group' ? 1 : -1)]; A.page = 0; renderDetail(); return; }
        if(e.target.closest('#anCsv')){ csv(); return; }
        const chip = e.target.closest('.an-chip[data-open], .an-tb[data-open]'); if(chip){ openRow(chip.dataset.open, chip.dataset.t, chip); return; }
        const g = e.target.closest('tr.an-g'); if(g && g.dataset.group){ A.group = g.dataset.group; A.page = 0; renderDetail(); A.el.querySelector('#anDetail').scrollIntoView({block: 'start', behavior: 'smooth'}); return; }
        const tr = e.target.closest('#anDetail tr[data-id]');
        if(tr){ openRow(tr.dataset.id, A.tab === 'sites' ? 'w' : 's', tr); }
      });
      el.addEventListener('keydown', e => { if(e.key === 'Enter' && e.target.matches('tr[data-id], tr.an-g')) e.target.click(); });
      el.addEventListener('input', e => { if(e.target.id === 'anQ'){ A.q = e.target.value; A.page = 0; const pos = e.target.selectionStart; renderDetail(); const q = A.el.querySelector('#anQ'); q.focus(); q.setSelectionRange(pos, pos); } });
      el.addEventListener('change', e => { if(e.target.id === 'anGroup'){ A.group = e.target.value; A.page = 0; renderDetail(); } });
    }
    el.querySelector('#anAi').hidden = !aiOn();
    load(A.picker.range());
    if(A.ai.chat && A.ai.status === 'running') aiPoll();
  },
};
})();
