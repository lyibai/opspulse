'use strict';
/* =====================================================================
 * 数字孪生绘制核心（1.6.0）：控制台 #/twin（twin.js）和大屏 / 分享页（screen.js）共用。
 *   2.5D 等距投影；房间（玻璃矮墙、按类型着色）、机柜（金属渐变、正面 U 位灯条）、各类现场设备的造型、
 *   状态光晕（严重 / 离线脉冲）、扫描光带。颜色全部来自 twin.css 的 CSS 变量，跟随深色 / 浅色和大屏色系。
 *   window.TwinCore = {render, fit, toGrid, P, worst, ST_LABEL, ST_ORDER, KIND_ICON, RACK_KINDS, statusOf}
 * ===================================================================== */
(function(){
const TW = 56, TH = 28, ZU = 28;
const ST_LABEL = {ok:'正常', warn:'警告', crit:'严重', offline:'离线', maint:'维护中', pending:'等待数据', none:'未关联'};
const ST_ORDER = ['crit','offline','warn','maint','pending','ok','none'];
const RACK_KINDS = {server:2, switch:1, firewall:1, router:1, wlc:1, storage:2, bmc:1};
const HEIGHT = {ups:1.55, crac:2.5, pdu:1.3, sensor:1.1, camera:1.5, door:2.3, plc:1.8, inverter:0.9, meter:1.0, printer:0.95, ap:0.25, generic:0.9,
  server:0.8, switch:0.5, firewall:0.5, router:0.5, wlc:0.5, storage:0.8, bmc:0.4};
const KIND_ICON = {ups:'⚡', crac:'❄', pdu:'⏻', sensor:'🌡', camera:'◉', door:'⛨', plc:'⚙', inverter:'☀', meter:'⌁', printer:'⎙', ap:'◠', generic:'◆',
  server:'▤', switch:'⇄', firewall:'⛊', router:'⇆', wlc:'◠', storage:'▦', bmc:'◫'};
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const P = (x, y, z) => [(x - y) * TW / 2, (x + y) * TH / 2 - (z || 0) * ZU];
const pts = a => a.map(p => p[0].toFixed(1) + ',' + p[1].toFixed(1)).join(' ');
const poly = (a, cls, extra) => `<polygon points="${pts(a)}" class="${cls}"${extra || ''}/>`;
function worst(list){ let w = 'none'; (list || []).forEach(s => { if(ST_ORDER.indexOf(s) < ST_ORDER.indexOf(w)) w = s; }); return w; }
function statusOf(data, id){ if(!id) return 'none'; const o = data && data.objects && data.objects[id]; return o ? (o.maint ? 'maint' : o.st) : 'none'; }

/* 立方体：只画看得见的三面（顶、左前、右前） */
function box(x, y, w, d, h, cls, attrs, z0){
  z0 = z0 || 0;
  const t = [P(x, y, z0 + h), P(x + w, y, z0 + h), P(x + w, y + d, z0 + h), P(x, y + d, z0 + h)];
  const l = [P(x, y + d, z0), P(x + w, y + d, z0), P(x + w, y + d, z0 + h), P(x, y + d, z0 + h)];
  const r = [P(x + w, y, z0), P(x + w, y + d, z0), P(x + w, y + d, z0 + h), P(x + w, y, z0 + h)];
  return `<g class="${cls}"${attrs || ''}>${poly(l, 'f-l')}${poly(r, 'f-r')}${poly(t, 'f-t')}</g>`;
}
/* 左前面上的一条横线 / 一块面板（z 为高度单位） */
function faceL(x, y, w, d, z0, z1, ins, cls, attrs){
  return `<polygon points="${pts([P(x + ins, y + d, z0), P(x + w - ins, y + d, z0), P(x + w - ins, y + d, z1), P(x + ins, y + d, z1)])}" class="${cls}"${attrs || ''}/>`;
}
function faceR(x, y, w, d, z0, z1, ins, cls){
  return `<polygon points="${pts([P(x + w, y + ins, z0), P(x + w, y + d - ins, z0), P(x + w, y + d - ins, z1), P(x + w, y + ins, z1)])}" class="${cls}"/>`;
}
function halo(cx, cy, st, r){
  if(st === 'none') return '';
  const c = P(cx, cy, 0), k = r || 0.62;
  return `<ellipse class="tw-halo st-${st}" cx="${c[0].toFixed(1)}" cy="${c[1].toFixed(1)}" rx="${(TW * k).toFixed(1)}" ry="${(TH * k).toFixed(1)}"/>` +
    (st === 'crit' || st === 'offline' ? `<ellipse class="tw-pulse st-${st}" cx="${c[0].toFixed(1)}" cy="${c[1].toFixed(1)}" rx="${(TW * k).toFixed(1)}" ry="${(TH * k).toFixed(1)}"/>` : '');
}

function drawRack(k, ctx){
  const st = worst((k.items || []).map(i => statusOf(ctx.data, i.obj))), h = 2.7, x = k.x + 0.1, y = k.y + 0.1, w = 0.8, d = 0.8;
  const sel = ctx.sel && ctx.sel.t === 'rack' && ctx.sel.id === k.id;
  let s = `<g class="tw-obj" data-t="rack" data-id="${esc(k.id)}">` + halo(k.x + 0.5, k.y + 0.5, st, 0.7);
  s += box(x, y, w, d, h, `tw-rack st-${st}${sel ? ' sel' : ''}`);
  s += faceL(x, y, w, d, 0.08, h - 0.08, 0.06, 'tw-rack-door');
  const u = k.u || 42;
  (k.items || []).forEach(it => {
    const z0 = 0.1 + (it.u - 1) / u * (h - 0.2), z1 = 0.1 + (it.u - 1 + it.h) / u * (h - 0.2), ist = statusOf(ctx.data, it.obj);
    const on = ctx.sel && ctx.sel.obj === it.obj;
    s += faceL(x, y, w, d, z0 + 0.012, z1 - 0.012, 0.12, `tw-slot st-${ist}${on ? ' on' : ''}`, ` data-t="slot" data-id="${esc(k.id)}" data-obj="${esc(it.obj)}"`);
    const led = P(x + w - 0.16, y + d, (z0 + z1) / 2);
    s += `<circle class="tw-led st-${ist}" cx="${led[0].toFixed(1)}" cy="${led[1].toFixed(1)}" r="1.6"/>`;
  });
  for(let i = 1; i < 6; i++) s += faceR(x, y, w, d, i * h / 6 - 0.02, i * h / 6 + 0.02, 0.1, 'tw-vent');
  const lb = P(k.x + 0.5, k.y + 0.5, h + 0.4);
  s += `<text class="tw-lbl" x="${lb[0].toFixed(1)}" y="${lb[1].toFixed(1)}" text-anchor="middle">${esc(k.name || '')}</text></g>`;
  return s;
}

function shape(kind, it, st, cls){
  const cx = it.x + 0.5, cy = it.y + 0.5;
  const H = HEIGHT[kind] || 0.9;
  const B = (sz, h, c, z0, dd) => box(cx - sz / 2, cy - (dd || sz) / 2, sz, dd || sz, h, c, '', z0);
  switch(kind){
    case 'crac': {
      let s = B(0.88, H, cls + ' k-crac');
      for(let i = 1; i < 7; i++) s += faceL(cx - 0.44, cy - 0.44, 0.88, 0.88, H * 0.2 + i * H * 0.1, H * 0.2 + i * H * 0.1 + 0.03, 0.1, 'tw-grille');
      s += faceL(cx - 0.44, cy - 0.44, 0.88, 0.88, H * 0.88, H * 0.95, 0.25, 'tw-screen st-' + st);
      return s; }
    case 'ups': return B(0.62, H, cls + ' k-ups') + faceL(cx - 0.31, cy - 0.31, 0.62, 0.62, H * 0.72, H * 0.88, 0.12, 'tw-screen st-' + st);
    case 'pdu': return B(0.42, H, cls + ' k-pdu') + faceL(cx - 0.21, cy - 0.21, 0.42, 0.42, H * 0.8, H * 0.9, 0.08, 'tw-screen st-' + st);
    case 'plc': {
      let s = B(0.7, H, cls + ' k-plc', 0, 0.5);
      [0.92, 0.84, 0.76].forEach((z, i) => { const p = P(cx - 0.2 + i * 0.15, cy + 0.25, H * z); s += `<circle class="tw-led st-${i === 0 ? st : 'ok'}" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="2"/>`; });
      return s; }
    case 'inverter': {
      const s0 = box(cx - 0.06, cy - 0.06, 0.12, 0.12, 0.55, 'tw-pole');
      const a = P(cx - 0.55, cy - 0.45, 0.65), b = P(cx + 0.55, cy - 0.45, 0.65), c = P(cx + 0.55, cy + 0.45, 1.1), d = P(cx - 0.55, cy + 0.45, 1.1);
      let s = s0 + `<polygon points="${pts([a, b, c, d])}" class="${cls} k-inverter tw-panel"/>`;
      for(let i = 1; i < 4; i++){ const u = i / 4; const p = [a[0] + (d[0] - a[0]) * u, a[1] + (d[1] - a[1]) * u], q = [b[0] + (c[0] - b[0]) * u, b[1] + (c[1] - b[1]) * u];
        s += `<line class="tw-cell" x1="${p[0].toFixed(1)}" y1="${p[1].toFixed(1)}" x2="${q[0].toFixed(1)}" y2="${q[1].toFixed(1)}"/>`; }
      return s; }
    case 'camera': {
      const head = P(cx, cy, H);
      return box(cx - 0.04, cy - 0.04, 0.08, 0.08, H - 0.1, 'tw-pole') + B(0.32, 0.22, cls + ' k-camera', H - 0.15, 0.22) +
        `<circle class="tw-lens st-${st}" cx="${(head[0] - 5).toFixed(1)}" cy="${(head[1] + 6).toFixed(1)}" r="2.6"/>`; }
    case 'sensor': {
      return box(cx - 0.03, cy - 0.03, 0.06, 0.06, H - 0.15, 'tw-pole') + B(0.28, 0.2, cls + ' k-sensor', H - 0.2); }
    case 'door': {
      return box(cx - 0.45, cy - 0.04, 0.1, 0.08, H, cls + ' k-door') + box(cx + 0.35, cy - 0.04, 0.1, 0.08, H, cls + ' k-door') +
        box(cx - 0.45, cy - 0.04, 0.9, 0.08, 0.12, cls + ' k-door', '', H - 0.12) +
        `<polygon points="${pts([P(cx - 0.35, cy + 0.04, 0), P(cx + 0.35, cy + 0.04, 0), P(cx + 0.35, cy + 0.04, H - 0.12), P(cx - 0.35, cy + 0.04, H - 0.12)])}" class="tw-glass st-${st}"/>`; }
    case 'ap': return B(0.36, H, cls + ' k-ap') + (st === 'ok' ? `<ellipse class="tw-wave" cx="${P(cx, cy, H)[0].toFixed(1)}" cy="${P(cx, cy, H)[1].toFixed(1)}" rx="16" ry="8"/>` : '');
    case 'meter': return B(0.4, H, cls + ' k-meter', 0, 0.3) + faceL(cx - 0.2, cy - 0.15, 0.4, 0.3, H * 0.55, H * 0.85, 0.08, 'tw-screen st-' + st);
    case 'printer': return B(0.6, H * 0.7, cls + ' k-printer') + B(0.52, H * 0.3, cls + ' k-printer', H * 0.7, 0.4);
    default: return B(0.56, H, cls + ' k-' + kind);
  }
}
function drawItem(it, ctx){
  const st = statusOf(ctx.data, it.obj), kind = it.kind || 'generic', H = HEIGHT[kind] || 0.9;
  const sel = ctx.sel && ctx.sel.t === 'item' && ctx.sel.id === it.id;
  let s = `<g class="tw-obj" data-t="item" data-id="${esc(it.id)}">` + halo(it.x + 0.5, it.y + 0.5, st, kind === 'crac' ? 0.72 : 0.55);
  s += shape(kind, it, st, `tw-dev st-${st}${sel ? ' sel' : ''}`);
  const g = P(it.x + 0.5, it.y + 0.5, H + 0.55);
  s += `<g class="tw-pin st-${st}"><circle cx="${g[0].toFixed(1)}" cy="${(g[1] - 4).toFixed(1)}" r="8.5"/><text x="${g[0].toFixed(1)}" y="${(g[1] - 0.5).toFixed(1)}" text-anchor="middle">${KIND_ICON[kind] || '◆'}</text></g>`;
  if(ctx.labels !== false && (ctx.view.s > 0.85 || sel)){
    const o = ctx.data && ctx.data.objects && ctx.data.objects[it.obj];
    const lb = P(it.x + 0.5, it.y + 0.5, H + 1.15);
    s += `<text class="tw-lbl sm" x="${lb[0].toFixed(1)}" y="${lb[1].toFixed(1)}" text-anchor="middle">${esc((it.label || (o && o.name) || ctx.nameOf && ctx.nameOf(it.obj) || '').slice(0, 14))}</text>`;
  }
  return s + '</g>';
}

/* render(svg, {cfg, data, view:{s,tx,ty}, sel, roomKinds, nameOf, labels, W, H}) */
function render(svg, ctx){
  const c = ctx.cfg, W = ctx.W, H = ctx.H, v = ctx.view;
  svg.setAttribute('width', W); svg.setAttribute('height', H); svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const corners = [P(0, 0), P(c.w, 0), P(c.w, c.h), P(0, c.h)];
  let s = `<defs>
    <linearGradient id="twFloorG" x1="0" y1="0" x2="1" y2="1"><stop offset="0" class="tw-fl-a"/><stop offset="1" class="tw-fl-b"/></linearGradient>
    <linearGradient id="twWallG" x1="0" y1="1" x2="0" y2="0"><stop offset="0" class="tw-wl-a"/><stop offset="1" class="tw-wl-b"/></linearGradient>
    <linearGradient id="twSweepG" x1="0" y1="0" x2="1" y2="0"><stop offset="0" class="tw-sw-0"/><stop offset=".5" class="tw-sw-1"/><stop offset="1" class="tw-sw-0"/></linearGradient>
    <radialGradient id="twHaloG"><stop offset="0" stop-color="#fff" stop-opacity=".9"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
    <clipPath id="twFloorClip"><polygon points="${pts(corners)}"/></clipPath></defs>`;
  s += `<g transform="translate(${v.tx.toFixed(1)} ${v.ty.toFixed(1)}) scale(${v.s.toFixed(3)})">`;
  // 底座：地板厚度 + 地板
  const base = [P(0, c.h, 0), P(c.w, c.h, 0), P(c.w, c.h, -0.35), P(0, c.h, -0.35)], base2 = [P(c.w, 0, 0), P(c.w, c.h, 0), P(c.w, c.h, -0.35), P(c.w, 0, -0.35)];
  s += poly(base, 'tw-base-l') + poly(base2, 'tw-base-r');
  s += poly(corners, 'tw-floor', ' data-t="floor"');
  let grid = '';
  for(let i = 0; i <= c.w; i++) grid += `M${P(i, 0).map(n => n.toFixed(1)).join(' ')}L${P(i, c.h).map(n => n.toFixed(1)).join(' ')}`;
  for(let j = 0; j <= c.h; j++) grid += `M${P(0, j).map(n => n.toFixed(1)).join(' ')}L${P(c.w, j).map(n => n.toFixed(1)).join(' ')}`;
  s += `<path class="tw-grid" d="${grid}"/>`;
  s += `<g clip-path="url(#twFloorClip)"><rect class="tw-sweep" x="${(P(0, c.h)[0] - 200).toFixed(0)}" y="${(P(0, 0)[1] - 50).toFixed(0)}" width="160" height="${(P(c.w, c.h)[1] - P(0, 0)[1] + 100).toFixed(0)}"/></g>`;
  s += poly(corners, 'tw-floor-edge');
  (c.rooms || []).forEach(r => {
    const sel = ctx.sel && ctx.sel.t === 'room' && ctx.sel.id === r.id;
    const f = [P(r.x, r.y), P(r.x + r.w, r.y), P(r.x + r.w, r.y + r.h), P(r.x, r.y + r.h)];
    s += poly(f, `tw-room k-${r.kind}${sel ? ' sel' : ''}`, ` data-t="room" data-id="${esc(r.id)}"`);
    const wh = r.kind === 'dc' ? 0.7 : 0.45;
    s += poly([P(r.x, r.y, 0), P(r.x + r.w, r.y, 0), P(r.x + r.w, r.y, wh), P(r.x, r.y, wh)], `tw-wall k-${r.kind}`);
    s += poly([P(r.x, r.y, 0), P(r.x, r.y + r.h, 0), P(r.x, r.y + r.h, wh), P(r.x, r.y, wh)], `tw-wall k-${r.kind}`);
    s += `<polyline class="tw-wall-top k-${r.kind}" points="${pts([P(r.x, r.y + r.h, wh), P(r.x, r.y, wh), P(r.x + r.w, r.y, wh)])}"/>`;
    s += poly(f, `tw-room-edge k-${r.kind}`);
    const lb = P(r.x + 0.25, r.y + r.h - 0.25, 0), name = r.name || (ctx.roomKinds || {})[r.kind] || '';
    s += `<g class="tw-room-tag k-${r.kind}" transform="translate(${lb[0].toFixed(1)} ${lb[1].toFixed(1)})"><rect x="-2" y="-11" rx="5" width="${(name.length * 12 + 14).toFixed(0)}" height="17"/><text x="5" y="2">${esc(name)}</text></g>`;
  });
  const objs = (c.racks || []).map(k => ({o:k, t:'rack', d:k.x + k.y})).concat((c.items || []).map(i => ({o:i, t:'item', d:i.x + i.y})));
  objs.sort((a, b) => a.d - b.d || a.o.x - b.o.x);
  objs.forEach(e => { s += e.t === 'rack' ? drawRack(e.o, ctx) : drawItem(e.o, ctx); });
  s += '</g>';
  svg.innerHTML = s;
}
function fit(c, W, H, pad){
  pad = pad || 40;
  const xs = [P(0, 0)[0], P(c.w, 0)[0], P(0, c.h)[0], P(c.w, c.h)[0]], ys = [P(0, 0, 3.6)[1], P(c.w, c.h, -0.4)[1]];
  const bw = Math.max(...xs) - Math.min(...xs), bh = Math.max(...ys) - Math.min(...ys);
  const s = Math.max(0.2, Math.min(2.4, Math.min((W - pad) / bw, (H - pad) / bh)));
  return {s, tx: W / 2 - (Math.min(...xs) + bw / 2) * s, ty: H / 2 - (Math.min(...ys) + bh / 2) * s};
}
function toGrid(v, sx, sy){ const x = (sx - v.tx) / v.s, y = (sy - v.ty) / v.s, a = x / (TW / 2), b = y / (TH / 2); return [(a + b) / 2, (b - a) / 2]; }

window.TwinCore = {render, fit, toGrid, P, worst, statusOf, ST_LABEL, ST_ORDER, KIND_ICON, RACK_KINDS};
})();
