'use strict';
/* =====================================================================
 * 运行分析 #/analysis（1.5.0）
 *   选择任意时间范围（快捷 / 本月 / 本季度 / 本年度 / 按月 / 按季度 / 按年 / 自定义），
 *   查看每台服务器和每个网站在这段时间的可用率、CPU / 内存 / 磁盘的平均值与峰值、告警次数；可排序、筛选、导出 CSV，
 *   点击一行打开同一时间范围的趋势图。数据来自小时 / 日汇总，几年范围也能很快打开。
 *   GET /api/trend/summary?from=&to=
 * ===================================================================== */
(function(){
const M = window.Mon, esc = M.esc;
const A = {el: null, picker: null, data: null, tab: 'servers', q: '', group: '', sort: {servers: ['av', 1], sites: ['av', 1]}, req: 0, period: null};

const COLS = {
  servers: [['name', '名称'], ['group', '分组'], ['av', '可用率'], ['cpu_pct', 'CPU 均值'], ['cpu_pct!', 'CPU 峰值'], ['mem_pct', '内存均值'],
            ['mem_pct!', '内存峰值'], ['disk_max!', '磁盘峰值'], ['load1', '负载均值'], ['alerts', '告警（严重 / 警告）']],
  sites: [['name', '名称'], ['group', '分组'], ['av', '可用率'], ['ms', '平均响应'], ['ms!', '最慢响应'], ['alerts', '告警（严重 / 警告）']],
};
function val(r, k){
  if(k === 'name' || k === 'group') return String(r[k] || '').toLowerCase();
  if(k === 'av') return r.av == null ? -1 : r.av;
  if(k === 'alerts') return (r.alerts.crit || 0) * 1000 + (r.alerts.warn || 0);
  const peak = k.endsWith('!'), f = peak ? k.slice(0, -1) : k, v = (r.v || {})[f];
  if(f === 'disk_max' && !v){ const d = (r.v || {}).disk_pct; return d ? d[1] : -1; }
  return v ? v[peak ? 1 : 0] : -1;
}
function cell(r, k){
  const v = val(r, k);
  if(k === 'name') return `<td><b>${esc(r.name)}</b>${r.enabled ? '' : ' <span class="badge muted">已停用</span>'}${r.url ? `<div class="dim" style="font-size:11px">${esc(r.url)}</div>` : ''}</td>`;
  if(k === 'group') return `<td>${esc(r.group || '—')}</td>`;
  if(k === 'alerts') return `<td class="num"><span class="${r.alerts.crit ? 'an-err' : ''}">${r.alerts.crit || 0}</span> / <span class="${r.alerts.warn ? 'an-warn' : ''}">${r.alerts.warn || 0}</span></td>`;
  if(v < 0) return '<td class="num dim">—</td>';
  if(k === 'av') return `<td class="num"><span class="${v < 95 ? 'an-err' : v < 99.9 ? 'an-warn' : 'an-ok'}">${fmtAv(v)}</span></td>`;
  if(k.startsWith('ms')) return `<td class="num">${Math.round(v)} ms</td>`;
  if(k === 'load1') return `<td class="num">${v.toFixed(2)}</td>`;
  return `<td class="num"><span class="${k.endsWith('!') && v >= 90 ? 'an-err' : k.endsWith('!') && v >= 80 ? 'an-warn' : ''}">${v.toFixed(1)}%</span></td>`;
}
const fmtAv = v => v == null ? '—' : (v >= 99.9995 ? '100' : v.toFixed(v >= 99 ? 3 : 2)) + '%';
function rows(){
  const d = A.data; if(!d) return [];
  const q = A.q.trim().toLowerCase();
  let list = (d[A.tab] || []).filter(r => (!q || (r.name + ' ' + (r.url || '')).toLowerCase().includes(q)) && (!A.group || r.group === A.group));
  const [k, dir] = A.sort[A.tab];
  list = list.slice().sort((a, b) => { const x = val(a, k), y = val(b, k); return (x < y ? -1 : x > y ? 1 : 0) * dir || String(a.name).localeCompare(String(b.name)); });
  return list;
}
function kpis(){
  const d = A.data; if(!d) return '';
  const all = d.servers.concat(d.sites).filter(r => r.enabled && r.av != null);
  let n = 0, ok = 0;
  all.forEach(r => { n += r.n; ok += r.n * r.av / 100; });
  const low = all.filter(r => r.av < 99.9).length;
  const crit = d.servers.concat(d.sites).reduce((a, r) => a + (r.alerts.crit || 0), 0), warn = d.servers.concat(d.sites).reduce((a, r) => a + (r.alerts.warn || 0), 0);
  let peak = null;
  d.servers.forEach(r => { const c = (r.v || {}).cpu_pct; if(c && (!peak || c[1] > peak.v)) peak = {v: c[1], name: r.name}; });
  return `<div class="kpis">
    <div class="kpi"><div class="label">整体可用率</div><div class="value">${n ? fmtAv(100 * ok / n) : '—'}</div><div class="dim" style="font-size:11.5px">${all.length} 个对象按采样加权</div></div>
    <div class="kpi"><div class="label">可用率低于 99.9%</div><div class="value">${low}<small> 个</small></div><div class="dim" style="font-size:11.5px">${low ? '按“可用率”排序查看' : '全部达标'}</div></div>
    <div class="kpi"><div class="label">告警</div><div class="value"><span class="an-err">${crit}</span><small> 严重</small> · <span class="an-warn">${warn}</span><small> 警告</small></div><div class="dim" style="font-size:11.5px">维护期间的告警不计入</div></div>
    <div class="kpi"><div class="label">CPU 最高峰值</div><div class="value">${peak ? peak.v.toFixed(1) + '%' : '—'}</div><div class="dim" style="font-size:11.5px">${peak ? esc(peak.name) : ''}</div></div></div>`;
}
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
function render(){
  const body = A.el.querySelector('#anBody'), d = A.data;
  if(!d){ body.innerHTML = '<div class="empty">加载中…</div>'; return; }
  const groups = [...new Set(d.servers.concat(d.sites).map(r => r.group).filter(Boolean))].sort();
  const list = rows(), cols = COLS[A.tab], [sk, sd] = A.sort[A.tab];
  body.innerHTML = kpis() + `<div class="section"><div class="section-head">
      <div class="seg" id="anTabs"><button type="button" data-t="servers" class="${A.tab === 'servers' ? 'active' : ''}">服务器与设备（${d.servers.length}）</button>
        <button type="button" data-t="sites" class="${A.tab === 'sites' ? 'active' : ''}">网站（${d.sites.length}）</button></div>
      <div class="tools"><input class="input" id="anQ" placeholder="搜索名称" value="${esc(A.q)}" style="width:180px">
        ${groups.length ? `<select class="input" id="anGroup" style="width:auto"><option value="">全部分组</option>${groups.map(g => `<option ${g === A.group ? 'selected' : ''}>${esc(g)}</option>`).join('')}</select>` : ''}
        <button class="btn" type="button" id="anCsv">导出 CSV</button></div></div>
    <div class="panel"><div class="table-wrap"><table class="tbl an-tbl"><thead><tr>${cols.map(c => `<th data-k="${c[0]}" class="${c[0] === 'name' || c[0] === 'group' ? '' : 'num'} sortable" aria-sort="${c[0] === sk ? (sd > 0 ? 'ascending' : 'descending') : 'none'}">${esc(c[1])}${c[0] === sk ? (sd > 0 ? ' ↑' : ' ↓') : ''}</th>`).join('')}</tr></thead>
      <tbody>${list.length ? pageRows(list).map(r => `<tr data-id="${esc(String(r.id))}" tabindex="0" title="查看这段时间的趋势">${cols.map(c => cell(r, c[0])).join('')}</tr>`).join('')
        : `<tr><td colspan="${cols.length}" class="empty">没有符合条件的对象</td></tr>`}</tbody></table></div></div>${pagerHtml(list.length)}
    <p class="dim" style="font-size:12px;margin-top:10px"><span>${esc(A.period ? A.period.label || '' : '')}</span> · <span>${M.fmtPt(d.from, 86400)} 至 ${M.fmtPt(Math.min(d.to, M.nowSec()), 3600)}</span><br>
      <span>${d.to - d.from > 92 * 86400 ? '可用率 = 采集 / 检查成功的次数占比；平均值和峰值来自日汇总。点击一行查看同一时间范围的趋势图。' : '可用率 = 采集 / 检查成功的次数占比；平均值和峰值来自小时汇总。点击一行查看同一时间范围的趋势图。'}</span></p></div>`;
}
function csv(){
  const list = rows(), cols = COLS[A.tab];
  const head = cols.map(c => c[1]), out = [head];
  list.forEach(r => out.push(cols.map(c => {
    const v = val(r, c[0]);
    if(c[0] === 'name') return r.name; if(c[0] === 'group') return r.group || '';
    if(c[0] === 'alerts') return (r.alerts.crit || 0) + ' / ' + (r.alerts.warn || 0);
    return v < 0 ? '' : c[0] === 'av' ? v.toFixed(3) : v.toFixed(2);
  })));
  const text = '﻿' + out.map(r => r.map(x => /[",\n]/.test(String(x)) ? '"' + String(x).replace(/"/g, '""') + '"' : x).join(',')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], {type: 'text/csv;charset=utf-8'}));
  const d = new Date(A.data.from * 1000), p = n => String(n).padStart(2, '0');
  a.download = `analysis_${A.tab}_${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}.csv`;
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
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
  }catch(e){
    if(id !== A.req) return;
    if(M.handleError(e)) return;
    A.el.querySelector('#anBody').innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

M.views.analysis = {
  enter(el){
    A.el = el;
    if(!el.__init){
      el.__init = true;
      el.innerHTML = `<div class="section-head" style="margin-bottom:14px"><div id="anPeriod"></div></div><div id="anBody"></div>`;
      A.picker = M.PERIOD.picker(el.querySelector('#anPeriod'), {value: M.PERIOD.defaults(), onChange: (st, r) => load(r)});
      el.addEventListener('click', e => {
        const pg = e.target.closest('[data-anpg]'); if(pg && !pg.disabled){ A.page = +pg.dataset.anpg; render(); return; }
        const t = e.target.closest('#anTabs button'); if(t){ A.tab = t.dataset.t; A.page = 0; render(); return; }
        const th = e.target.closest('th[data-k]');
        if(th){ const k = th.dataset.k, cur = A.sort[A.tab]; A.sort[A.tab] = [k, cur[0] === k ? -cur[1] : (k === 'av' || k === 'name' || k === 'group' ? 1 : -1)]; A.page = 0; render(); return; }
        if(e.target.closest('#anCsv')){ csv(); return; }
        const tr = e.target.closest('tr[data-id]');
        if(tr){ const r = (A.data[A.tab] || []).find(x => String(x.id) === tr.dataset.id);
          M.openTrend(tr.dataset.id, A.tab === 'sites' ? 'ms' : 'cpu', tr, A.picker.get(), A.tab === 'sites' ? 'w' : 's', r ? r.name : ''); }
      });
      el.addEventListener('keydown', e => { if(e.key === 'Enter' && e.target.matches('tr[data-id]')) e.target.click(); });
      el.addEventListener('input', e => { if(e.target.id === 'anQ'){ A.q = e.target.value; A.page = 0; const pos = e.target.selectionStart; render(); const q = A.el.querySelector('#anQ'); q.focus(); q.setSelectionRange(pos, pos); } });
      el.addEventListener('change', e => { if(e.target.id === 'anGroup'){ A.group = e.target.value; A.page = 0; render(); } });
    }
    load(A.picker.range());
  },
};
})();
