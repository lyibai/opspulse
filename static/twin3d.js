'use strict';
/* =====================================================================
 * 数字孪生 3D 视图（1.6.0）：three.js（本地文件 three-bundle.js，不访问任何外部网站）
 *   机房地台、玻璃隔墙、金属机柜（正面按 U 位的设备面板与指示灯）、精密空调、UPS、PDU、温湿度、摄像、门禁、
 *   产线 PLC、光伏板、电表、打印机、AP；状态光环（严重 / 离线脉冲）、辉光、柔和阴影、扫描光带；
 *   鼠标旋转 / 平移 / 缩放，点击选中（镜头飞过去），大屏模式缓慢自动旋转。
 *   浏览器不支持 WebGL 时由调用方退回 2.5D（twin-core.js）。
 *   window.Twin3D.supported()；Twin3D.create(container, {roomKinds, nameOf, onPick, onHover, autoRotate, light})
 *     → {setSite(cfg), setData(data), setSel(sel), fit(), resize(), setAutoRotate(on), dispose()}
 * ===================================================================== */
(function(){
const X = window.THREEX;
const ST_COLOR = {ok:0x22d39a, warn:0xffb020, crit:0xff4d5e, offline:0xff3b6b, maint:0x4ea1ff, pending:0x8a93a6, none:0x5b6577};
const ST_ORDER = ['crit','offline','warn','maint','pending','ok','none'];
const ROOM_COLOR = {dc:0x3d8bff, office:0x18c2c9, plant:0xe8923a, energy:0xd9b13a, cloud:0xa476ff, other:0x7f8aa3};
function worst(list){ let w = 'none'; list.forEach(s => { if(ST_ORDER.indexOf(s) < ST_ORDER.indexOf(w)) w = s; }); return w; }
function supported(){
  if(!X) return false;
  try{ const c = document.createElement('canvas'); return !!(window.WebGL2RenderingContext && c.getContext('webgl2')) || !!c.getContext('webgl'); }catch(e){ return false; }
}
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function gridTexture(light){
  const c = document.createElement('canvas'); c.width = c.height = 256;
  const g = c.getContext('2d');
  g.fillStyle = light ? '#e9f0fa' : '#0b1626'; g.fillRect(0, 0, 256, 256);
  g.strokeStyle = light ? 'rgba(60,110,200,.20)' : 'rgba(80,160,255,.22)'; g.lineWidth = 2; g.strokeRect(0, 0, 256, 256);
  g.strokeStyle = light ? 'rgba(60,110,200,.08)' : 'rgba(80,160,255,.08)'; g.lineWidth = 1;
  for(let i = 64; i < 256; i += 64){ g.beginPath(); g.moveTo(i, 0); g.lineTo(i, 256); g.moveTo(0, i); g.lineTo(256, i); g.stroke(); }
  const t = new X.CanvasTexture(c); t.wrapS = t.wrapT = X.RepeatWrapping; t.colorSpace = X.SRGBColorSpace; t.anisotropy = 4;
  return t;
}
function glowTexture(){
  const c = document.createElement('canvas'); c.width = c.height = 128;
  const g = c.getContext('2d'), r = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  r.addColorStop(0, 'rgba(255,255,255,1)'); r.addColorStop(.35, 'rgba(255,255,255,.45)'); r.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = r; g.fillRect(0, 0, 128, 128);
  const t = new X.CanvasTexture(c); t.colorSpace = X.SRGBColorSpace; return t;
}
function grilleTexture(){
  const c = document.createElement('canvas'); c.width = 64; c.height = 256;
  const g = c.getContext('2d'); g.fillStyle = '#1c2533'; g.fillRect(0, 0, 64, 256);
  g.fillStyle = '#0d131c'; for(let y = 4; y < 256; y += 8) g.fillRect(4, y, 56, 4);
  const t = new X.CanvasTexture(c); t.colorSpace = X.SRGBColorSpace; return t;
}

function create(container, opts){
  opts = opts || {};
  const light = !!opts.light;
  const W = () => Math.max(50, container.clientWidth), H = () => Math.max(50, container.clientHeight);
  const renderer = new X.WebGLRenderer({antialias: true, alpha: false, powerPreference: 'high-performance'});
  renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
  renderer.setSize(W(), H());
  renderer.outputColorSpace = X.SRGBColorSpace;
  renderer.toneMapping = X.ACESFilmicToneMapping; renderer.toneMappingExposure = light ? 1.05 : 1.15;
  renderer.shadowMap.enabled = true; renderer.shadowMap.type = X.PCFSoftShadowMap;
  renderer.domElement.className = 'tw3-canvas';
  container.appendChild(renderer.domElement);
  const labels = new X.CSS2DRenderer();
  labels.setSize(W(), H()); labels.domElement.className = 'tw3-labels';
  container.appendChild(labels.domElement);

  const scene = new X.Scene();
  const bg = new X.Color(light ? 0xeaf1fb : 0x060b14);
  scene.background = bg; scene.fog = light ? null : new X.Fog(bg, 70, 240);
  const camera = new X.PerspectiveCamera(38, W() / H(), 0.1, 600);
  camera.position.set(20, 22, 26);
  const controls = new X.OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true; controls.dampingFactor = 0.08; controls.maxPolarAngle = Math.PI * 0.47; controls.minDistance = 3; controls.maxDistance = 160;
  controls.autoRotateSpeed = 0.35; controls.autoRotate = !!opts.autoRotate;
  controls.addEventListener('start', () => { if(state.auto) { controls.autoRotate = false; clearTimeout(state.resume); } });
  controls.addEventListener('end', () => { if(state.auto) { clearTimeout(state.resume); state.resume = setTimeout(() => { controls.autoRotate = true; }, 20000); } });

  scene.add(new X.HemisphereLight(light ? 0xffffff : 0x9fc3ff, light ? 0xb9c6dc : 0x0b1220, light ? 1.4 : 0.9));
  const sun = new X.DirectionalLight(0xffffff, light ? 1.8 : 1.4);
  sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.bias = -0.0004; sun.shadow.radius = 4;
  scene.add(sun); scene.add(sun.target);
  const rim = new X.DirectionalLight(light ? 0xbcd4ff : 0x3b7dff, light ? 0.4 : 0.8); scene.add(rim);

  const composer = new X.EffectComposer(renderer);
  composer.addPass(new X.RenderPass(scene, camera));
  const bloom = new X.UnrealBloomPass(new X.Vector2(W(), H()), light ? 0.35 : 0.85, 0.45, light ? 0.82 : 0.55);
  composer.addPass(bloom); composer.addPass(new X.OutputPass());

  const TEX = {glow: glowTexture(), grille: grilleTexture()};
  const state = {cfg: null, data: null, sel: null, root: null, pick: [], status: [], halos: [], labelsByObj: {}, sweep: null, auto: !!opts.autoRotate,
    raf: 0, fly: null, hover: null, size: [0, 0], disposed: false, t0: performance.now()};
  const mats = {};
  function mat(key, make){ return mats[key] || (mats[key] = make()); }
  const metal = () => mat('metal', () => new X.MeshStandardMaterial({color: light ? 0x3a4558 : 0x1b2433, metalness: 0.75, roughness: 0.38}));
  const metalLight = () => mat('metal2', () => new X.MeshStandardMaterial({color: light ? 0xdfe6f1 : 0x2a3547, metalness: 0.55, roughness: 0.45}));
  const white = () => mat('white', () => new X.MeshStandardMaterial({color: light ? 0xf4f7fb : 0xc9d3e1, metalness: 0.15, roughness: 0.55}));
  const pole = () => mat('pole', () => new X.MeshStandardMaterial({color: 0x7d8899, metalness: 0.8, roughness: 0.3}));
  const glass = () => mat('glass', () => new X.MeshPhysicalMaterial({color: light ? 0xa9c8ff : 0x5aa0ff, metalness: 0, roughness: 0.08, transparent: true,
    opacity: light ? 0.16 : 0.14, depthWrite: false, side: X.DoubleSide}));
  const statusMat = (st, kind) => new X.MeshStandardMaterial({color: ST_COLOR[st], emissive: ST_COLOR[st], emissiveIntensity: kind === 'led' ? 2.2 : 1.1,
    metalness: 0.2, roughness: 0.4, transparent: kind === 'halo', opacity: kind === 'halo' ? 0.85 : 1, depthWrite: kind !== 'halo'});

  function stOf(id){ if(!id) return 'none'; const o = state.data && state.data.objects && state.data.objects[id]; return o ? (o.maint ? 'maint' : o.st) : 'none'; }
  /* 状态驱动的部件：材质随数据刷新 */
  function track(mesh, objs, kind){ state.status.push({mesh, objs, kind}); return mesh; }
  function pickable(mesh, info){ mesh.userData.pick = info; state.pick.push(mesh); return mesh; }
  function label(text, cls, obj){
    const div = document.createElement('div'); div.className = 'tw3-lbl ' + (cls || ''); div.textContent = text;
    const l = new X.CSS2DObject(div); if(obj) (state.labelsByObj[obj] = state.labelsByObj[obj] || []).push(div); return l;
  }
  function addBox(parent, w, h, d, m, x, y, z, shadow){
    const mesh = new X.Mesh(new X.BoxGeometry(w, h, d), m); mesh.position.set(x, y, z);
    if(shadow !== false){ mesh.castShadow = true; mesh.receiveShadow = true; }
    parent.add(mesh); return mesh;
  }
  function halo(parent, x, z, r, objs){
    const st = worst(objs.map(stOf));
    const m = new X.MeshBasicMaterial({map: TEX.glow, color: ST_COLOR[st], transparent: true, opacity: st === 'none' ? 0 : 0.55, depthWrite: false, blending: X.AdditiveBlending});
    const p = new X.Mesh(new X.PlaneGeometry(r * 2.4, r * 2.4), m); p.rotation.x = -Math.PI / 2; p.position.set(x, 0.02, z); parent.add(p);
    const ring = new X.Mesh(new X.RingGeometry(r * 0.92, r, 48), new X.MeshBasicMaterial({color: ST_COLOR[st], transparent: true, opacity: st === 'none' ? 0 : 0.9, depthWrite: false, side: X.DoubleSide}));
    ring.rotation.x = -Math.PI / 2; ring.position.set(x, 0.025, z); parent.add(ring);
    state.halos.push({glow: p, ring, objs, r});
  }

  function buildRack(g, k){
    const grp = new X.Group(); grp.position.set(k.x + 0.5, 0, k.y + 0.5); g.add(grp);
    const H = 2.7, Wd = 0.82;
    const body = new X.Mesh(new X.RoundedBoxGeometry(Wd, H, Wd, 3, 0.04), metal()); body.position.y = H / 2 + 0.05; body.castShadow = true; body.receiveShadow = true;
    grp.add(pickable(body, {t: 'rack', id: k.id}));
    addBox(grp, Wd + 0.04, 0.05, Wd + 0.04, metalLight(), 0, 0.025, 0);
    // 侧面通风格栅
    const grille = mat('grilleM', () => new X.MeshStandardMaterial({map: TEX.grille, metalness: 0.6, roughness: 0.5}));
    const side = new X.Mesh(new X.PlaneGeometry(Wd * 0.8, H * 0.86), grille); side.position.set(Wd / 2 + 0.002, H / 2 + 0.05, 0); side.rotation.y = Math.PI / 2; grp.add(side);
    // 正面（朝 +Z）设备面板
    const u = k.u || 42, inner = H - 0.2;
    (k.items || []).forEach(it => {
      const h = it.h / u * inner - 0.012, y = 0.15 + (it.u - 1) / u * inner + h / 2;
      const face = addBox(grp, Wd * 0.78, h, 0.03, mat('dev', () => new X.MeshStandardMaterial({color: light ? 0x2c3645 : 0x111823, metalness: 0.5, roughness: 0.35})), 0, y, Wd / 2 + 0.01, false);
      pickable(face, {t: 'rack', id: k.id, obj: it.obj});
      const strip = addBox(grp, Wd * 0.5, Math.min(0.022, h * 0.3), 0.012, statusMat(stOf(it.obj), 'led'), -0.08, y, Wd / 2 + 0.03, false);
      track(strip, [it.obj], 'led');
      const dot = addBox(grp, 0.035, 0.035, 0.012, statusMat(stOf(it.obj), 'led'), Wd * 0.33, y, Wd / 2 + 0.03, false);
      track(dot, [it.obj], 'led');
      pickable(strip, {t: 'rack', id: k.id, obj: it.obj});
    });
    const objs = (k.items || []).map(i => i.obj);
    const top = addBox(grp, Wd * 0.9, 0.03, 0.06, statusMat(worst(objs.map(stOf)), 'led'), 0, H + 0.07, Wd / 2 - 0.05, false);
    track(top, objs, 'led');
    halo(grp, 0, 0, 0.62, objs);
    const l = label(k.name || '', 'rack'); l.position.set(0, H + 0.45, 0); grp.add(l);
    return grp;
  }

  function buildItem(g, it){
    const grp = new X.Group(); grp.position.set(it.x + 0.5, 0, it.y + 0.5); g.add(grp);
    const kind = it.kind || 'generic', id = it.obj, info = {t: 'item', id: it.id, obj: id};
    const sm = k => track(statusMat(stOf(id), k || 'led'), [id], 'led');
    const scr = (w, h, x, y, z) => { const m = addBox(grp, w, h, 0.012, statusMat(stOf(id), 'led'), x, y, z, false); track(m, [id], 'led'); return m; };
    let H = 1;
    const P = (m) => pickable(m, info);
    switch(kind){
      case 'crac': H = 2.5;
        P(addBox(grp, 0.92, H, 0.92, white(), 0, H / 2, 0));
        { const gm = mat('grilleM', () => new X.MeshStandardMaterial({map: TEX.grille, metalness: 0.6, roughness: 0.5}));
          const f = new X.Mesh(new X.PlaneGeometry(0.7, 1.4), gm); f.position.set(0, 0.95, 0.462); grp.add(f); }
        scr(0.32, 0.18, 0, H - 0.35, 0.47); break;
      case 'ups': H = 1.55;
        P(addBox(grp, 0.62, H, 0.72, metal(), 0, H / 2, 0)); scr(0.34, 0.16, 0, H - 0.32, 0.37); break;
      case 'pdu': H = 1.3;
        P(addBox(grp, 0.42, H, 0.42, metalLight(), 0, H / 2, 0)); scr(0.22, 0.1, 0, H - 0.2, 0.22); break;
      case 'plc': H = 1.8;
        P(addBox(grp, 0.78, H, 0.5, mat('plc', () => new X.MeshStandardMaterial({color: 0xd9dee6, metalness: 0.3, roughness: 0.5})), 0, H / 2, 0));
        [0, 1, 2].forEach(i => { const m = addBox(grp, 0.07, 0.07, 0.02, i === 0 ? statusMat(stOf(id), 'led') : statusMat('ok', 'led'), -0.2 + i * 0.13, H - 0.2, 0.26, false); if(i === 0) track(m, [id], 'led'); });
        { const lamp = addBox(grp, 0.08, 0.36, 0.08, statusMat(stOf(id), 'led'), 0.3, H + 0.18, 0, false); track(lamp, [id], 'led'); } break;
      case 'inverter': H = 1.0;
        addBox(grp, 0.06, 0.6, 0.06, pole(), 0, 0.3, 0);
        { const panel = new X.Mesh(new X.BoxGeometry(1.1, 0.04, 0.9), mat('pv', () => new X.MeshStandardMaterial({color: 0x163a7a, metalness: 0.85, roughness: 0.18, emissive: 0x0a2a66, emissiveIntensity: 0.35})));
          panel.position.set(0, 0.78, 0); panel.rotation.x = -0.45; panel.castShadow = true; grp.add(P(panel));
          const frame = new X.LineSegments(new X.EdgesGeometry(panel.geometry), mat('pvl', () => new X.LineBasicMaterial({color: 0x9fc0ff}))); frame.position.copy(panel.position); frame.rotation.copy(panel.rotation); grp.add(frame); }
        { const box = addBox(grp, 0.3, 0.22, 0.12, white(), 0.32, 0.25, 0.1); P(box); scr(0.12, 0.05, 0.32, 0.3, 0.17); } break;
      case 'camera': H = 1.5;
        addBox(grp, 0.05, H, 0.05, pole(), 0, H / 2, 0);
        P(addBox(grp, 0.16, 0.14, 0.34, white(), 0, H, 0.1));
        { const lens = addBox(grp, 0.08, 0.08, 0.02, statusMat(stOf(id), 'led'), 0, H, 0.28, false); track(lens, [id], 'led'); } break;
      case 'sensor': H = 1.1;
        addBox(grp, 0.04, H, 0.04, pole(), 0, H / 2, 0);
        P(addBox(grp, 0.24, 0.18, 0.08, white(), 0, H, 0.04)); scr(0.14, 0.06, 0, H + 0.02, 0.085); break;
      case 'door': H = 2.3;
        addBox(grp, 0.08, H, 0.1, metalLight(), -0.46, H / 2, 0); addBox(grp, 0.08, H, 0.1, metalLight(), 0.46, H / 2, 0); addBox(grp, 1.0, 0.1, 0.1, metalLight(), 0, H, 0);
        { const gl = new X.Mesh(new X.PlaneGeometry(0.84, H - 0.1), glass()); gl.position.set(0, (H - 0.1) / 2, 0); grp.add(P(gl)); }
        scr(0.1, 0.14, 0.58, 1.2, 0.06); break;
      case 'ap': H = 0.3;
        { const disc = new X.Mesh(new X.CylinderGeometry(0.22, 0.24, 0.07, 32), white()); disc.position.y = H; disc.castShadow = true; grp.add(P(disc));
          const led = new X.Mesh(new X.CylinderGeometry(0.05, 0.05, 0.02, 16), statusMat(stOf(id), 'led')); led.position.y = H + 0.045; grp.add(led); track(led, [id], 'led'); } break;
      case 'meter': H = 1.0;
        P(addBox(grp, 0.42, 0.55, 0.3, white(), 0, 0.6, 0)); addBox(grp, 0.06, 0.35, 0.06, pole(), 0, 0.17, 0); scr(0.26, 0.12, 0, 0.7, 0.16); break;
      case 'printer': H = 0.95;
        P(addBox(grp, 0.62, 0.68, 0.56, white(), 0, 0.34, 0)); addBox(grp, 0.52, 0.26, 0.42, white(), 0, 0.81, -0.04);
        scr(0.16, 0.08, 0.17, 0.62, 0.29); break;
      default: H = 0.9;
        P(addBox(grp, 0.56, H, 0.56, metal(), 0, H / 2, 0)); scr(0.26, 0.06, 0, H - 0.18, 0.29);
    }
    halo(grp, 0, 0, kind === 'crac' ? 0.75 : 0.55, [id]);
    const o = state.data && state.data.objects && state.data.objects[id];
    const name = it.label || (o && o.name) || (opts.nameOf && opts.nameOf(id)) || '';
    if(name){ const l = label(name, 'dev', id); l.position.set(0, H + 0.38, 0); grp.add(l); }
    return grp;
  }

  function buildRoom(g, r){
    const c = new X.Color(ROOM_COLOR[r.kind] || ROOM_COLOR.other);
    const floor = new X.Mesh(new X.PlaneGeometry(r.w - 0.06, r.h - 0.06), new X.MeshStandardMaterial({color: c, transparent: true, opacity: light ? 0.16 : 0.16, emissive: c, emissiveIntensity: light ? 0.05 : 0.12,
      metalness: 0.2, roughness: 0.6, depthWrite: false}));
    floor.rotation.x = -Math.PI / 2; floor.position.set(r.x + r.w / 2, 0.012, r.y + r.h / 2); floor.receiveShadow = true;
    g.add(pickable(floor, {t: 'room', id: r.id}));
    const edgeM = new X.LineBasicMaterial({color: c.clone().multiplyScalar(light ? 1 : 1.35), transparent: true, opacity: 1});
    const pts = [[r.x, r.y], [r.x + r.w, r.y], [r.x + r.w, r.y + r.h], [r.x, r.y + r.h], [r.x, r.y]].map(p => new X.Vector3(p[0], 0.03, p[1]));
    g.add(new X.Line(new X.BufferGeometry().setFromPoints(pts), edgeM));
    const wh = r.kind === 'dc' ? 1.1 : 0.55, front = 0.28;
    const gm = new X.MeshPhysicalMaterial({color: c, emissive: c, emissiveIntensity: light ? 0.05 : 0.25, transparent: true, opacity: light ? 0.2 : 0.18, roughness: 0.05, metalness: 0, depthWrite: false, side: X.DoubleSide});
    const wall = (len, h, x, z, ry) => { const m = new X.Mesh(new X.PlaneGeometry(len, h), gm); m.position.set(x, h / 2, z); m.rotation.y = ry; g.add(m);
      const top = new X.Line(new X.BufferGeometry().setFromPoints([new X.Vector3(-len / 2, h / 2, 0), new X.Vector3(len / 2, h / 2, 0)]), edgeM); top.position.copy(m.position); top.rotation.copy(m.rotation); g.add(top); };
    wall(r.w, wh, r.x + r.w / 2, r.y, 0); wall(r.h, wh, r.x, r.y + r.h / 2, Math.PI / 2);
    wall(r.w, front, r.x + r.w / 2, r.y + r.h, 0); wall(r.h, front, r.x + r.w, r.y + r.h / 2, Math.PI / 2);
    const name = r.name || (opts.roomKinds || {})[r.kind] || '';
    if(name){ const l = label(name, 'room k-' + r.kind); l.position.set(r.x + 0.6, 0.15, r.y + r.h - 0.4); l.center.set(0, 0.5); g.add(l); }
  }

  function build(){
    if(state.root){ scene.remove(state.root); state.root.traverse(o => { if(o.geometry) o.geometry.dispose(); if(o.material && !Object.values(mats).includes(o.material)) o.material.dispose && o.material.dispose(); if(o.element && o.element.remove) o.element.remove(); }); }
    state.pick = []; state.status = []; state.halos = []; state.labelsByObj = {};
    const c = state.cfg; if(!c) return;
    const g = new X.Group(); state.root = g; scene.add(g);
    // 地台
    const tex = gridTexture(light); tex.repeat.set(c.w, c.h);
    const slab = new X.Mesh(new X.BoxGeometry(c.w, 0.3, c.h), [
      mat('slabSide', () => new X.MeshStandardMaterial({color: light ? 0xc9d6ea : 0x0d1b30, metalness: 0.6, roughness: 0.4})),
      mat('slabSide', null), new X.MeshStandardMaterial({map: tex, metalness: light ? 0.1 : 0.4, roughness: light ? 0.75 : 0.45}),
      mat('slabSide', null), mat('slabSide', null), mat('slabSide', null)]);
    slab.position.set(c.w / 2, -0.15, c.h / 2); slab.receiveShadow = true; g.add(pickable(slab, {t: 'floor'}));
    const accent = new X.Color(light ? 0x2f6df6 : 0x37a2ff);
    const edge = new X.Line(new X.BufferGeometry().setFromPoints([[0, 0], [c.w, 0], [c.w, c.h], [0, c.h], [0, 0]].map(p => new X.Vector3(p[0], 0.005, p[1]))),
      new X.LineBasicMaterial({color: accent}));
    g.add(edge);
    const under = new X.Line(new X.BufferGeometry().setFromPoints([[0, 0], [c.w, 0], [c.w, c.h], [0, c.h], [0, 0]].map(p => new X.Vector3(p[0], -0.3, p[1]))),
      new X.LineBasicMaterial({color: accent, transparent: true, opacity: 0.5}));
    g.add(under);
    // 远处地面光晕
    const ground = new X.Mesh(new X.PlaneGeometry(Math.max(c.w, c.h) * 4, Math.max(c.w, c.h) * 4), new X.MeshBasicMaterial({map: TEX.glow, color: accent, transparent: true,
      opacity: light ? 0.18 : 0.22, depthWrite: false}));
    ground.rotation.x = -Math.PI / 2; ground.position.set(c.w / 2, -0.31, c.h / 2); g.add(ground);
    // 扫描光带
    const sweep = new X.Mesh(new X.PlaneGeometry(1.6, c.h), new X.MeshBasicMaterial({color: accent, transparent: true, opacity: light ? 0.12 : 0.16, depthWrite: false, blending: X.AdditiveBlending}));
    sweep.rotation.x = -Math.PI / 2; sweep.position.set(0, 0.008, c.h / 2); g.add(sweep); state.sweep = sweep;
    (c.rooms || []).forEach(r => buildRoom(g, r));
    (c.racks || []).forEach(k => buildRack(g, k));
    (c.items || []).forEach(i => buildItem(g, i));
    // 阴影相机覆盖整个站点
    const m = Math.max(c.w, c.h);
    sun.position.set(c.w / 2 + m * 0.45, m * 0.9, c.h / 2 + m * 0.7); sun.target.position.set(c.w / 2, 0, c.h / 2);
    Object.assign(sun.shadow.camera, {left: -m, right: m, top: m, bottom: -m, near: 1, far: m * 3}); sun.shadow.camera.updateProjectionMatrix();
    rim.position.set(-m, m * 0.6, -m);
    state.selBox = null;
    applySel();
  }
  function applyStatus(){
    state.status.forEach(s => {
      const st = worst(s.objs.map(stOf)), col = ST_COLOR[st];
      s.mesh.material.color.setHex(col); if(s.mesh.material.emissive) s.mesh.material.emissive.setHex(col);
    });
    state.halos.forEach(h => {
      const st = worst(h.objs.map(stOf));
      h.st = st; h.glow.material.color.setHex(ST_COLOR[st]); h.ring.material.color.setHex(ST_COLOR[st]);
      h.glow.material.opacity = st === 'none' ? 0 : st === 'ok' ? 0.32 : 0.62; h.ring.material.opacity = st === 'none' ? 0 : 0.85;
    });
    Object.entries(state.labelsByObj).forEach(([id, els]) => { const st = stOf(id); els.forEach(el => { el.dataset.st = st; }); });
  }
  function bounds(){
    const c = state.cfg; if(!c) return {cx: 0, cz: 0, w: 10, h: 10};
    let x0 = Infinity, z0 = Infinity, x1 = -Infinity, z1 = -Infinity;
    const add = (x, z, w, h) => { x0 = Math.min(x0, x); z0 = Math.min(z0, z); x1 = Math.max(x1, x + w); z1 = Math.max(z1, z + h); };
    (c.rooms || []).forEach(r => add(r.x, r.y, r.w, r.h)); (c.racks || []).concat(c.items || []).forEach(o => add(o.x, o.y, 1, 1));
    if(!isFinite(x0)){ x0 = 0; z0 = 0; x1 = c.w; z1 = c.h; }
    return {cx: (x0 + x1) / 2, cz: (z0 + z1) / 2, w: x1 - x0 + 1, h: z1 - z0 + 1};
  }
  function fit(animate){
    const b = bounds(), aspect = W() / H(), tan = Math.tan(camera.fov * Math.PI / 360);
    // 斜 45° 俯视时，地面对角线方向占画面宽度，深度方向约压缩一半
    const span = Math.max((b.w + b.h) * 0.72 / aspect, (b.w + b.h) * 0.42, 6);
    const d = span / (2 * tan) * 1.32;
    const dir = new X.Vector3(0.62, 0.62, 0.78).normalize();
    const target = new X.Vector3(b.cx, 0.5, b.cz), pos = target.clone().add(dir.multiplyScalar(d));
    if(animate){ state.fly = {from: camera.position.clone(), to: pos, tf: controls.target.clone(), tt: target, t: 0}; }
    else { camera.position.copy(pos); controls.target.copy(target); controls.update(); }
  }
  function flyTo(x, z){
    const off = camera.position.clone().sub(controls.target), len = Math.min(off.length(), 12);
    off.setLength(Math.max(6, len));
    const tt = new X.Vector3(x, 0.9, z);
    state.fly = {from: camera.position.clone(), to: tt.clone().add(off), tf: controls.target.clone(), tt, t: 0};
  }
  function applySel(){
    if(state.selBox){ state.root && state.root.remove(state.selBox); state.selBox.geometry.dispose(); state.selBox = null; }
    const s = state.sel, c = state.cfg; if(!s || !c || !state.root) return;
    let o = null, h = 1, w = 1;
    if(s.t === 'rack'){ o = (c.racks || []).find(k => k.id === s.id); h = 2.9; w = 0.95; }
    else if(s.t === 'item'){ o = (c.items || []).find(i => i.id === s.id); h = ({crac: 2.6, door: 2.4, plc: 2.2, camera: 1.7, ups: 1.7, pdu: 1.4, sensor: 1.3})[o && o.kind] || 1.2; w = 1.05; }
    if(!o) return;
    const box = new X.LineSegments(new X.EdgesGeometry(new X.BoxGeometry(w, h, w)), mat('selM', () => new X.LineBasicMaterial({color: light ? 0x2f6df6 : 0x7fd3ff})));
    box.position.set(o.x + 0.5, h / 2, o.y + 0.5); state.root.add(box); state.selBox = box;
  }

  // ---------------- 交互
  const ray = new X.Raycaster(), mouse = new X.Vector2();
  function pickAt(ev){
    const r = renderer.domElement.getBoundingClientRect();
    mouse.set((ev.clientX - r.left) / r.width * 2 - 1, -(ev.clientY - r.top) / r.height * 2 + 1);
    ray.setFromCamera(mouse, camera);
    const hit = ray.intersectObjects(state.pick, false)[0];
    return hit ? hit.object.userData.pick : null;
  }
  let down = null;
  renderer.domElement.addEventListener('pointerdown', e => { down = [e.clientX, e.clientY]; });
  renderer.domElement.addEventListener('pointerup', e => {
    if(!down || Math.hypot(e.clientX - down[0], e.clientY - down[1]) > 5){ down = null; return; }
    down = null;
    const p = pickAt(e), info = p && p.t !== 'floor' ? p : null;
    if(opts.onPick) opts.onPick(info);
  });
  renderer.domElement.addEventListener('pointermove', e => {
    if(e.buttons) return;
    const p = pickAt(e), info = p && p.t !== 'floor' && p.t !== 'room' ? p : null;
    renderer.domElement.style.cursor = info ? 'pointer' : '';
    if(opts.onHover) opts.onHover(info, e);
  });
  renderer.domElement.addEventListener('pointerleave', () => { if(opts.onHover) opts.onHover(null); });

  let ro = null;
  function resize(){
    const w = W(), h = H(); if(state.size[0] === w && state.size[1] === h) return;
    state.size = [w, h];
    camera.aspect = w / h; camera.updateProjectionMatrix();
    renderer.setSize(w, h); composer.setSize(w, h); labels.setSize(w, h); bloom.setSize(w, h);
  }
  function frame(now){
    if(state.disposed) return;
    state.raf = requestAnimationFrame(frame);
    if(!container.isConnected || !container.getClientRects().length) return;
    resize();
    const t = (now - state.t0) / 1000;
    if(state.fly){ const f = state.fly; f.t = Math.min(1, f.t + 0.045); const k = 1 - Math.pow(1 - f.t, 3);
      camera.position.lerpVectors(f.from, f.to, k); controls.target.lerpVectors(f.tf, f.tt, k); if(f.t >= 1) state.fly = null; }
    controls.update();
    const pulse = 1 + 0.35 * (0.5 + 0.5 * Math.sin(t * 4));
    state.halos.forEach(h => { if(h.st === 'crit' || h.st === 'offline'){ h.ring.scale.setScalar(pulse); h.ring.material.opacity = 1.25 - pulse * 0.7; }
      else if(h.ring.scale.x !== 1){ h.ring.scale.setScalar(1); } });
    if(state.sweep && state.cfg){ const c = state.cfg; state.sweep.position.x = ((t * 2.2) % (c.w + 6)) - 3; }
    // 远处隐藏设备名，近处显示
    const dist = camera.position.distanceTo(controls.target);
    container.classList.toggle('tw3-far', dist > 16);
    composer.render();
    labels.render(scene, camera);
  }
  state.raf = requestAnimationFrame(frame);
  if('ResizeObserver' in window){ ro = new ResizeObserver(() => resize()); ro.observe(container); }

  return {
    setSite(cfg){ state.cfg = cfg; build(); fit(false); },
    setData(d){ const first = !state.data; state.data = d; if(first) build(); applyStatus(); },
    setSel(s){ state.sel = s; applySel();
      const selObj = s && (s.obj || (s.t === 'item' && state.cfg && ((state.cfg.items || []).find(i => i.id === s.id) || {}).obj));
      Object.entries(state.labelsByObj).forEach(([id, els]) => els.forEach(el => el.classList.toggle('on', id === selObj)));
      if(s && state.cfg){ const o = s.t === 'rack' ? (state.cfg.racks || []).find(k => k.id === s.id) : s.t === 'item' ? (state.cfg.items || []).find(i => i.id === s.id) : null;
        if(o){ flyTo(o.x + 0.5, o.y + 0.5); if(state.auto){ controls.autoRotate = false; clearTimeout(state.resume); state.resume = setTimeout(() => { controls.autoRotate = true; }, 30000); } } } },
    fit(){ fit(true); },
    /* 某个机柜 / 设备在画布上的位置（像素），找不到时为 null */
    screenPos(t, id){ const c = state.cfg; if(!c) return null;
      const o = t === 'rack' ? (c.racks || []).find(k => k.id === id) : (c.items || []).find(i => i.id === id); if(!o) return null;
      const v = new X.Vector3(o.x + 0.5, t === 'rack' ? 1.4 : 0.5, o.y + 0.5).project(camera);
      return [(v.x + 1) / 2 * W(), (1 - v.y) / 2 * H()]; },
    resize,
    setAutoRotate(on){ state.auto = !!on; controls.autoRotate = !!on; },
    dispose(){ state.disposed = true; if(ro) ro.disconnect(); cancelAnimationFrame(state.raf); controls.dispose(); renderer.dispose(); composer.dispose && composer.dispose();
      renderer.domElement.remove(); labels.domElement.remove(); },
  };
}
window.Twin3D = {supported, create};
})();
