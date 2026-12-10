const THREE = window.THREEX;
const { OrbitControls } = window.THREEX;

/* ============ 中英双语 (i18n) ============ */
const LANG = localStorage.getItem('twin_lang') === 'en' ? 'en' : 'zh';
const ZH2EN = {
"拖拽旋转 · 滚轮缩放 · 点击设备查看详情": "Drag rotate · Scroll zoom · Click device for details",
"当前浏览器未启用硬件加速，请开启后刷新页面": "Hardware acceleration is off. Enable it and refresh",
"贴片机 #3 吸嘴堵塞，已停机待处理": "Mounter #3 nozzle clogged, stopped for service",
"库存低于安全水位（42 / 120）": "Stock below safety level (42 / 120)",
"回流焊 3 区温度偏高 4.2℃": "Reflow zone 3 temp high by 4.2℃",
"3D 车间需要 WebGL 支持": "3D workshop requires WebGL",
"UPH 趋势 · 近 2 小时": "UPH Trend · Last 2h",
"避障停车 8s，通道 4 受阻": "Obstacle stop 8s, aisle 4 blocked",
"托盘位占用率 96%，建议移库": "Pallet occupancy 96%, relocate advised",
"老化测试柜 6 号工位超时": "Aging cabinet station 6 timeout",
"一厂 SMT 与总装车间": "Plant 1 SMT & Assembly Hall",
"保安室 Security": "Security",
"当日入库 1 284 箱": "1,284 boxes received today",
"个月台位 · 2 辆在卸": "bays · 2 unloading",
"成品 / 半成品立体库": "FG / Semi High-bay",
"会议室 Meeting": "Meeting Room",
"待机 / 换线，需关注": "Standby / changeover, watch",
"测试 / 烧录工位排": "Test / Flash Bench",
"办公区 Office": "Office",
"食堂 Canteen": "Canteen",
"DIP / 组装线": "DIP / Assembly",
"长线体 A / B": "Long Line A / B",
"多功能贴片机 #3": "Multi-function Mounter #3",
"手工插件工位 #1": "Manual Insertion #1",
"手工插件工位 #2": "Manual Insertion #2",
"EPC 电子料货架": "EPC Component Rack",
"运行正常，节拍稳定": "Running normally, stable cycle",
"故障停机，等待处理": "Fault stop, awaiting action",
"SPI 锡膏检测": "SPI Inspection",
"高速贴片机 #1": "High-speed Mounter #1",
"高速贴片机 #2": "High-speed Mounter #2",
"AOI 光学检测": "AOI Inspection",
"ICT 在线测试": "ICT In-line Test",
"更衣 / 卫生间": "Locker / Washroom",
"数据面板保持在线": "data panels stay online",
"在制品 WIP": "WIP",
"直通率 FPY": "FPY",
"待机 / 换线": "Standby / Changeover",
"SMT 主产线": "SMT Main Line",
"DIP 组装线": "DIP Assembly Line",
"EPC 物料区": "EPC Storage",
"洛阳制造基地": "Luoyang Manufacturing Base",
"产线数字孪生": "Production Line Twin",
"UPH 产出": "UPH Output",
"跟随 AGV": "Follow AGV",
"办公与辅助区": "Office & Support",
"SMT 一线": "SMT Line 1",
"DIP 二线": "DIP Line 2",
"回流焊隧道炉": "Reflow Tunnel Oven",
"组装下线工位": "Assembly Offload",
"原料高位货架": "Raw Material High-bay",
"成品库存储位": "FG Storage Slot",
"大型注塑单元": "Large Injection Cell",
"自动压合单元": "Auto Press Cell",
"气密检测单元": "Airtight Test Cell",
" · 工位 ": " · Station ",
"使用图形加速": "Use graphics acceleration",
"产线与能源": "Production Line & Energy",
"产线运行中": "Line Running",
"设备稼动率": "Utilization",
"节拍 CT": "Cycle CT",
"SMT 线": "SMT Line",
"东侧设备群": "East Equipment",
"托盘存储区": "Pallet Storage",
"测试工位区": "Test Bench",
"长线体 A": "Long Line A",
"长线体 B": "Long Line B",
"自动上板机": "Board Loader",
"锡膏印刷机": "Solder Printer",
"自动下板机": "Board Unloader",
"老化测试柜": "Aging Test Cabinet",
"托盘货架 ": "Pallet Rack ",
"生产经理室": "Production Manager",
"功能测试柜": "Function Test Cabinet",
"自动开箱机": "Case Erector",
"封箱贴标机": "Case Sealer & Labeler",
"称重扫码台": "Weigh & Scan",
"码垛机器人": "Palletizing Robot",
"高速贴片机": "High-speed Mounter",
" 个托盘位": " pallet slots",
" 台云主机": " cloud hosts",
"智能工厂": "Smart Factory",
"采集周期": "Poll Interval",
"设备稼动": "Utilization",
"白班 A": "Day A",
"今日产量": "Output Today",
"分区导航": "Zone Nav",
"产线状态": "Line Status",
"综合效率": "Overall OEE",
"关键指标": "Key Metrics",
"实时告警": "Live Alarms",
"计划达成": "Plan Attainment",
"停机时长": "Downtime",
"当前工单": "Work Order",
"运行正常": "Running Normally",
"故障停机": "Fault Stop",
"长线体区": "Long Line Area",
"装卸月台": "Loading Dock",
"辅助用房": "Support Room",
"高位货架": "High-bay Rack",
"装箱工位": "Packing Station",
"更新于 ": "Updated ",
"电源模块": "Power Module",
"显示模组": "Display Module",
"整机装配": "Unit Assembly",
"成品包装": "FG Packing",
"烧录测试": "Flash Test",
" 个储位": " slots",
" 个货位": " slots",
" 台实例": " instances",
"在制品": "WIP",
"仓储区": "Storage",
"原料库": "Raw Material",
"成品库": "Finished Goods",
"装卸区": "Dock Area",
"主通道": "Main Aisle",
"包装线": "Packing Line",
"波峰焊": "Wave Solder",
"主控板": "Main Board",
"A 区": "Zone A",
"B 区": "Zone B",
"C 区": "Zone C",
"D 区": "Zone D",
"星期一": "Monday",
"星期二": "Tuesday",
"星期三": "Wednesday",
"星期四": "Thursday",
"星期五": "Friday",
"星期六": "Saturday",
"星期日": "Sunday",
"设备": "Devices",
"班次": "Shift",
"在线": "Online",
"良率": "Yield",
"全景": "Overview",
"俯视": "Top",
"运行": "Running",
"待机": "Standby",
"停机": "Stopped",
"设置": "Settings",
"系统": "System",
" 台": " units",
" 组": " groups",
" 区": " zones",
" 位": " bays",
" 间": " rooms",
" 条": "",
"星期": "",
"台": ""
};
const _i18nKeys = Object.keys(ZH2EN).sort((a, b) => b.length - a.length);
/* 片段翻译：先整串查表，再按长词优先替换片段；非英文态原样返回 */
function zh(s) {
  if (LANG !== 'en' || typeof s !== 'string' || !s) return s;
  if (ZH2EN[s] !== undefined) return ZH2EN[s];
  let out = s;
  for (const k of _i18nKeys) { if (out.indexOf(k) >= 0) out = out.split(k).join(ZH2EN[k]); }
  return out;
}
/* 一次性翻译静态 DOM（跳过 script/style/canvas，避免误伤源码） */
function translateAll() {
  if (LANG !== 'en' || !document.body) return;
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(n) {
      const p = n.parentElement;
      if (!p) return NodeFilter.FILTER_REJECT;
      const tag = p.tagName;
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'TEXTAREA' || tag === 'CANVAS') return NodeFilter.FILTER_REJECT;
      return (n.nodeValue && n.nodeValue.trim()) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    }
  });
  const arr = [];
  while (w.nextNode()) arr.push(w.currentNode);
  arr.forEach(n => { const o = zh(n.nodeValue); if (o !== n.nodeValue) n.nodeValue = o; });
}
if (LANG === 'en') document.title = 'Luoyang Manufacturing Base · Production Line & Energy | 3D Digital Twin';
const langBtn = document.getElementById('langBtn');
if (langBtn) {
  langBtn.textContent = LANG === 'en' ? '中文' : 'EN';
  langBtn.title = LANG === 'en' ? 'Switch to Chinese' : 'Switch to English';
  langBtn.onclick = () => { localStorage.setItem('twin_lang', LANG === 'en' ? 'zh' : 'en'); location.reload(); };
}

/* =========================================================
   0. 基础常量 —— 按 CAD 平面图 1:1 建模（单位：米）
   平面 120 × 80；X 向东，Z 向南（平面图向下）
   北侧 = 生产主区，南侧 = 仓储与装卸区，西南角 = 办公辅助
   ========================================================= */
const PLAN_W = 120, PLAN_D = 80;
const CX = -PLAN_W / 2, CZ = -PLAN_D / 2;

const COL = {
  ok: 0x2dd4a7, warn: 0xf5a524, err: 0xef4444,
  cy: 0x22d3ee, cy2: 0x38bdf8, off: 0x5b7285
};

/* =========================================================
   1. 渲染器 / 场景 / 相机
   ========================================================= */
const host = document.getElementById('stage');
let renderer;
try {
  renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
} catch (err) {
  /* WebGL 不可用：保留整块数据大屏，仅 3D 视口降级 */
  const c = document.createElement('canvas');
  c.style.cssText = 'width:100%;height:100%;display:block';
  host.appendChild(c);
  renderer = {
    domElement: c, shadowMap: {}, setPixelRatio() {}, setSize() {}, render() {},
    toneMapping: 0, toneMappingExposure: 1, outputColorSpace: ''
  };
  const note = document.createElement('div');
  note.style.cssText = 'position:absolute;inset:0;display:grid;place-items:center;text-align:center;color:#6d8aa3;font-size:12px;letter-spacing:.15em;line-height:2;pointer-events:none;background:radial-gradient(ellipse at 50% 45%,rgba(8,19,32,.55),rgba(5,10,17,.92))';
  note.innerHTML = '<div><div style="color:#22d3ee;font-size:14px;margin-bottom:6px">3D 车间需要 WebGL 支持</div>' +
    '当前浏览器未启用硬件加速，请开启后刷新页面<br>Chrome 设置 → 系统 → 使用图形加速<br>' +
    '<span style="color:#6d8aa3;font-size:10px;letter-spacing:.3em">DIGITAL TWIN FALLBACK MODE · 数据面板保持在线</span></div>';
  host.appendChild(note);
}
renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
renderer.setSize(host.clientWidth, host.clientHeight);
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = THREE.PCFSoftShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.12;
renderer.outputColorSpace = THREE.SRGBColorSpace;
host.appendChild(renderer.domElement);

const scene = new THREE.Scene();
scene.background = new THREE.Color(0x050a11);
scene.fog = new THREE.FogExp2(0x050a11, 0.0011);

const camera = new THREE.PerspectiveCamera(38, host.clientWidth / host.clientHeight, 0.5, 900);
camera.position.set(67, 192, 117);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.075;
controls.minDistance = 12;
controls.maxDistance = 340;
controls.maxPolarAngle = Math.PI * 0.492;
controls.target.set(0, 0, 2);
controls.update();

try {
  const { RoomEnvironment } = await import("three/addons/environments/RoomEnvironment.js");
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.22;
} catch (e) { /* 无环境贴图也能渲染 */ }

/* =========================================================
   2. 灯光
   ========================================================= */
scene.add(new THREE.AmbientLight(0x9fc6e0, 0.85));
scene.add(new THREE.HemisphereLight(0x63a9d6, 0x04070b, 0.8));

const key = new THREE.DirectionalLight(0xd6efff, 1.9);
key.position.set(58, 108, 44);
key.castShadow = true;
key.shadow.mapSize.set(2048, 2048);
const sc = key.shadow.camera;
sc.left = -92; sc.right = 92; sc.top = 92; sc.bottom = -92; sc.near = 10; sc.far = 320;
key.shadow.bias = -0.0009;
key.shadow.normalBias = 0.05;
scene.add(key);

const fill = new THREE.DirectionalLight(0x2f7fa8, 0.95);
fill.position.set(-70, 58, -66);
scene.add(fill);

/* =========================================================
   3. 程序化贴图
   ========================================================= */
function cvs(w, h) {
  const c = document.createElement('canvas');
  c.width = w; c.height = h;
  return [c, c.getContext('2d')];
}
function tex(c, rx = 1, ry = 1) {
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  t.wrapS = t.wrapT = THREE.RepeatWrapping;
  t.repeat.set(rx, ry);
  t.anisotropy = 4;
  return t;
}

/* 地坪：近白贴图，靠材质 color 压暗，保留分缝与颗粒 */
function floorTexture() {
  const [c, g] = cvs(512, 512);
  g.fillStyle = '#d9dee3'; g.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 2600; i++) {
    const x = Math.random() * 512, y = Math.random() * 512;
    const a = 0.02 + Math.random() * 0.06;
    g.fillStyle = Math.random() > 0.5 ? `rgba(255,255,255,${a})` : `rgba(90,105,120,${a})`;
    g.fillRect(x, y, 2, 2);
  }
  g.strokeStyle = 'rgba(120,140,155,0.5)'; g.lineWidth = 1.5;
  for (let i = 0; i <= 512; i += 128) {
    g.beginPath(); g.moveTo(i, 0); g.lineTo(i, 512); g.stroke();
    g.beginPath(); g.moveTo(0, i); g.lineTo(512, i); g.stroke();
  }
  return tex(c, 15, 10);
}
const FLOOR_TEX = floorTexture();

/* 传送带：深色皮带 + 亮色挡条 */
function beltTexture() {
  const [c, g] = cvs(64, 64);
  g.fillStyle = '#2b3742'; g.fillRect(0, 0, 64, 64);
  g.fillStyle = 'rgba(140,175,195,0.55)';
  g.fillRect(0, 0, 6, 64);
  g.fillStyle = 'rgba(10,16,22,0.9)';
  g.fillRect(30, 0, 4, 64);
  g.fillStyle = 'rgba(120,160,185,0.12)';
  g.fillRect(0, 4, 64, 2);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  t.wrapS = t.wrapT = THREE.RepeatWrapping;
  t.anisotropy = 4;
  return t;
}

/* 地面流向箭头 */
function arrowTexture() {
  const [c, g] = cvs(64, 64);
  g.clearRect(0, 0, 64, 64);
  g.fillStyle = 'rgba(45,212,167,0.9)';
  g.fillRect(6, 27, 28, 10);
  g.beginPath(); g.moveTo(34, 15); g.lineTo(58, 32); g.lineTo(34, 49); g.closePath(); g.fill();
  return tex(c);
}
const ARROW_TEX = arrowTexture();

/* =========================================================
   4. 材质
   ========================================================= */
const MAT = {
  slab: new THREE.MeshStandardMaterial({ color: 0x070c11, roughness: 0.95, metalness: 0.2 }),
  floorProd: new THREE.MeshStandardMaterial({ map: FLOOR_TEX, color: 0x37434f, roughness: 0.95, metalness: 0.04, emissive: 0x060d14, emissiveIntensity: 0.9 }),
  floorStore: new THREE.MeshStandardMaterial({ map: FLOOR_TEX, color: 0x304256, roughness: 0.95, metalness: 0.04, emissive: 0x081520, emissiveIntensity: 1.0 }),
  floorAisle: new THREE.MeshStandardMaterial({ map: FLOOR_TEX, color: 0x4e6376, roughness: 0.92, metalness: 0.05, emissive: 0x0c1c26, emissiveIntensity: 1.0 }),
  floorOffice: new THREE.MeshStandardMaterial({ map: FLOOR_TEX, color: 0x3e4b57, roughness: 0.94, metalness: 0.04, emissive: 0x08131b, emissiveIntensity: 0.9 }),

  wall: new THREE.MeshStandardMaterial({ color: 0x14344a, roughness: 0.35, metalness: 0.1, transparent: true, opacity: 0.22, side: THREE.DoubleSide, depthWrite: false }),
  wallCap: new THREE.MeshBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.8, toneMapped: false }),

  steel: new THREE.MeshStandardMaterial({ color: 0x54646f, roughness: 0.42, metalness: 0.78 }),
  body: new THREE.MeshStandardMaterial({ color: 0x647985, roughness: 0.42, metalness: 0.62, emissive: 0x07131a, emissiveIntensity: 1 }),
  door: new THREE.MeshStandardMaterial({ color: 0x3a4a55, roughness: 0.36, metalness: 0.8 }),
  cap: new THREE.MeshStandardMaterial({ color: 0x7b8f9c, roughness: 0.34, metalness: 0.85 }),
  trim: new THREE.MeshBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.55, toneMapped: false }),
  glass: new THREE.MeshBasicMaterial({ color: 0x0d2b38, transparent: true, opacity: 0.75, toneMapped: false }),

  beam: new THREE.MeshStandardMaterial({ color: 0x66808f, roughness: 0.5, metalness: 0.7 }),
  deckBlue: new THREE.MeshStandardMaterial({ color: 0x2f7196, roughness: 0.6, metalness: 0.5, emissive: 0x08202e, emissiveIntensity: 1 }),
  cellBlue: new THREE.MeshStandardMaterial({ color: 0x4093c2, roughness: 0.55, metalness: 0.45, emissive: 0x12506f, emissiveIntensity: 1 }),
  cellGreen: new THREE.MeshStandardMaterial({ color: 0x33a184, roughness: 0.6, metalness: 0.4, emissive: 0x0f4a3c, emissiveIntensity: 1 }),
  cellWhite: new THREE.MeshStandardMaterial({ color: 0xc0d3de, roughness: 0.65, metalness: 0.35, emissive: 0x22323d, emissiveIntensity: 1 }),
  pallet: new THREE.MeshStandardMaterial({ color: 0x3d8dbe, roughness: 0.65, metalness: 0.3, emissive: 0x0b2a3d, emissiveIntensity: 1 }),
  carton: new THREE.MeshStandardMaterial({ color: 0x93aab5, roughness: 0.8, metalness: 0.2, emissive: 0x101d24, emissiveIntensity: 1 }),

  yellow: new THREE.MeshStandardMaterial({ color: 0xd9a520, roughness: 0.45, metalness: 0.55, emissive: 0x3d2a04, emissiveIntensity: 1 }),
  purple: new THREE.MeshStandardMaterial({ color: 0x7d63b8, roughness: 0.5, metalness: 0.4, emissive: 0x241a42, emissiveIntensity: 1 }),
  officeWall: new THREE.MeshStandardMaterial({ color: 0x3d6377, roughness: 0.5, metalness: 0.2, transparent: true, opacity: 0.55 }),
  desk: new THREE.MeshStandardMaterial({ color: 0x53656f, roughness: 0.6, metalness: 0.4 }),
  truck: new THREE.MeshStandardMaterial({ color: 0x5c7a88, roughness: 0.55, metalness: 0.5 }),
  truckCab: new THREE.MeshStandardMaterial({ color: 0x3c5b6a, roughness: 0.5, metalness: 0.55 }),

  platform: new THREE.MeshStandardMaterial({ map: FLOOR_TEX, color: 0x46596a, roughness: 0.92, metalness: 0.05, emissive: 0x0a1620, emissiveIntensity: 1 }),
  pick: new THREE.MeshBasicMaterial({ colorWrite: false, depthWrite: false, transparent: true, opacity: 0 })
};

const world = new THREE.Group();
world.position.set(CX, 0, CZ);
scene.add(world);

/* =========================================================
   5. 实例化工具（货架/储位/梁柱全部参数化批量生成）
   ========================================================= */
const BOX = new THREE.BoxGeometry(1, 1, 1);
const PLANE = new THREE.PlaneGeometry(1, 1);
const BATCH = new Map();
const _q = new THREE.Quaternion(), _e = new THREE.Euler(), _p = new THREE.Vector3(), _s = new THREE.Vector3();

function inst(geo, mat, x, y, z, w, h, d, ry = 0, rx = 0, rz = 0) {
  const k = geo.uuid + '|' + mat.uuid;
  let b = BATCH.get(k);
  if (!b) { b = { geo, mat, list: [] }; BATCH.set(k, b); }
  _e.set(rx, ry, rz, 'YXZ');
  _q.setFromEuler(_e);
  _p.set(x, y, z);
  _s.set(w, h, d);
  b.list.push(new THREE.Matrix4().compose(_p, _q, _s));
}
function iBox(mat, x, y, z, w, h, d, ry = 0) { inst(BOX, mat, x, y, z, w, h, d, ry); }
function iPlane(mat, x, y, z, w, h, ry = 0) { inst(PLANE, mat, x, y, z, w, h, 1, ry, -Math.PI / 2); }

function flushInstances() {
  for (const b of BATCH.values()) {
    const im = new THREE.InstancedMesh(b.geo, b.mat, b.list.length);
    b.list.forEach((m, i) => im.setMatrixAt(i, m));
    im.instanceMatrix.needsUpdate = true;
    im.castShadow = false;
    im.receiveShadow = true;
    world.add(im);
  }
  BATCH.clear();
}

/* 随机数（固定种子，保证每次打开布局一致） */
let seed = 20261210;
function rnd() { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; }

const LED_MATS = {};
function ledMat(color) {
  const k = color.toString(16);
  if (!LED_MATS[k]) LED_MATS[k] = new THREE.MeshBasicMaterial({ color, toneMapped: false });
  return LED_MATS[k];
}

/* =========================================================
   6. 地坪 / 分区 / 通道
   ========================================================= */
function patch(x0, z0, x1, z1, mat, y = 0.01) {
  const m = new THREE.Mesh(new THREE.PlaneGeometry(x1 - x0, z1 - z0), mat);
  m.rotation.x = -Math.PI / 2;
  m.position.set((x0 + x1) / 2, y, (z0 + z1) / 2);
  m.receiveShadow = true;
  world.add(m);
  return m;
}

/* 底板（外扩一圈，浮在暗场上的模型感） */
const slab = new THREE.Mesh(new THREE.BoxGeometry(PLAN_W + 3, 0.5, PLAN_D + 3), MAT.slab);
slab.position.set(PLAN_W / 2, -0.26, PLAN_D / 2);
slab.receiveShadow = true;
world.add(slab);

/* 生产区 / 仓储区 地坪色差 */
patch(0, 0, PLAN_W, 42.4, MAT.floorProd, 0.008);
patch(0, 42.4, PLAN_W, PLAN_D, MAT.floorStore, 0.008);

/* 主通道（浅一档） */
const AISLES = [
  [3, 41.6, 117, 44.2],      // 东西主通道
  [3, 18.2, 117, 20.6],      // 生产区北通道
  [32, 62.4, 117, 66.2],     // 成品库南通道
  [33, 20.6, 35.2, 62.4],    // 南北 1
  [53, 20.6, 55.4, 62.4],    // 南北 2
  [86, 20.6, 88.4, 66.2],    // 南北 3
  [4, 20.6, 6.6, 66.2]       // 西侧叉车通道
];
AISLES.forEach(([x0, z0, x1, z1]) => patch(x0, z0, x1, z1, MAT.floorAisle, 0.014));

/* 办公区地坪 */
patch(3, 44.2, 31, 67, MAT.floorOffice, 0.016);

/* 地面网格 */
(function grid() {
  const pts = [];
  for (let x = 0; x <= PLAN_W; x += 8) pts.push(x, 0.02, 0, x, 0.02, PLAN_D);
  for (let z = 0; z <= PLAN_D; z += 8) pts.push(0, 0.02, z, PLAN_W, 0.02, z);
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
  world.add(new THREE.LineSegments(g, new THREE.LineBasicMaterial({
    color: 0x1e5a78, transparent: true, opacity: 0.28, toneMapped: false
  })));
})();

/* 分区描边 */
function rect(x0, z0, x1, z1, color, op = 0.42) {
  const pts = [
    new THREE.Vector3(x0, 0.03, z0), new THREE.Vector3(x1, 0.03, z0),
    new THREE.Vector3(x1, 0.03, z1), new THREE.Vector3(x0, 0.03, z1)
  ];
  const g = new THREE.BufferGeometry().setFromPoints(pts);
  const l = new THREE.LineLoop(g, new THREE.LineBasicMaterial({ color, transparent: true, opacity: op, toneMapped: false }));
  world.add(l);
  return l;
}
rect(6, 4, 37, 17.6, COL.ok, 0.45);          // SMT
rect(38, 3.4, 52, 25.6, COL.ok, 0.4);        // DIP
rect(57, 5.4, 87, 17.4, COL.warn, 0.42);     // 长线体
rect(88, 5, 117, 22, COL.cy, 0.32);          // 东侧设备群
rect(96, 37, 117, 58, COL.cy, 0.32);         // 包装线
rect(35.6, 20.8, 52.4, 34.2, COL.cy2, 0.42); // EPC
rect(55.6, 19.8, 75, 34, COL.ok, 0.42);      // 高位货架
rect(11.6, 34.4, 31.4, 41.4, 0xbcd2de, 0.34);// 原料
rect(32.6, 44.4, 55.4, 56.4, COL.cy2, 0.34); // 托盘
rect(32.6, 56.8, 76, 62.4, COL.cy2, 0.3);    // 成品库
rect(2.6, 44.2, 31.2, 67, COL.cy, 0.34);     // 办公
rect(5.6, 27.2, 31, 33.6, 0x9c7fd6, 0.34);   // 测试工位排

/* 通道导引线（浅色双线） */
(function guideLines() {
  for (const [x0, z0, x1, z1] of AISLES) {
    const horiz = (x1 - x0) > (z1 - z0);
    if (horiz) {
      iBox(MAT.trim, (x0 + x1) / 2, 0.035, z0 + 0.16, x1 - x0, 0.012, 0.1);
      iBox(MAT.trim, (x0 + x1) / 2, 0.035, z1 - 0.16, x1 - x0, 0.012, 0.1);
    } else {
      iBox(MAT.trim, x0 + 0.16, 0.035, (z0 + z1) / 2, 0.1, 0.012, z1 - z0);
      iBox(MAT.trim, x1 - 0.16, 0.035, (z0 + z1) / 2, 0.1, 0.012, z1 - z0);
    }
  }
})();

/* 地面绿色流向箭头 */
const arrowMat = new THREE.MeshBasicMaterial({ map: ARROW_TEX, transparent: true, opacity: 0.5, depthWrite: false, toneMapped: false });
for (let x = 12; x <= 108; x += 12) iPlane(arrowMat, x, 0.045, 42.9, 2.0, 2.0, 0);
for (let z = 46; z <= 60; z += 7) {
  iPlane(arrowMat, 44, 0.045, z, 2.0, 2.0, -Math.PI / 2);
  iPlane(arrowMat, 78, 0.045, z, 2.0, 2.0, -Math.PI / 2);
}
for (let x = 16; x <= 88; x += 18) iPlane(arrowMat, x, 0.045, 64.2, 1.8, 1.8, -Math.PI / 2);
for (let x = 12; x <= 80; x += 16) iPlane(arrowMat, x, 0.045, 19.4, 1.6, 1.6, 0);

/* =========================================================
   7. 建筑外壳（半透明矮墙 + 发光压顶 + 四角剖面开口）
   ========================================================= */
const WALL_H = 3.2, T = 0.16;
function wallSeg(x, z, w, d, h) {
  const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), MAT.wall);
  m.position.set(x + w / 2, h / 2, z + d / 2);
  world.add(m);
  const cap = new THREE.Mesh(new THREE.BoxGeometry(w, 0.05, d), MAT.wallCap);
  cap.position.set(x + w / 2, h + 0.02, z + d / 2);
  world.add(cap);
}
/* 四边各留 4m 剖面缺口 */
wallSeg(4, -T / 2, 112, T, WALL_H);        // 北
wallSeg(4, PLAN_D - T / 2, 112, T, WALL_H); // 南
wallSeg(-T / 2, 4, T, 72, WALL_H);          // 西
wallSeg(PLAN_W - T / 2, 4, T, 72, WALL_H);  // 东

/* 角柱 */
[[0, 0], [PLAN_W, 0], [0, PLAN_D], [PLAN_W, PLAN_D]].forEach(([x, z]) => {
  iBox(MAT.trim, x, 1.9, z, 0.24, 3.8, 0.24);
});

/* =========================================================
   8. 记录 / 标签 / 状态灯
   ========================================================= */
const RECS = [];
const PICKABLES = [];
const TOWERS = [];
const labelLayer = document.getElementById('labels');

function makeTower() {
  const g = new THREE.Group();
  const pole = new THREE.Mesh(new THREE.CylinderGeometry(0.028, 0.028, 0.16, 8), MAT.steel);
  pole.position.y = 0.08;
  g.add(pole);
  const cols = [COL.ok, COL.warn, COL.err];
  const mats = cols.map(c => new THREE.MeshBasicMaterial({ color: c, toneMapped: false, transparent: true, opacity: 0.12 }));
  cols.forEach((c, i) => {
    const b = new THREE.Mesh(new THREE.CylinderGeometry(0.058, 0.058, 0.085, 12), mats[i]);
    b.position.y = 0.215 + i * 0.095;
    g.add(b);
  });
  const cap = new THREE.Mesh(new THREE.CylinderGeometry(0.064, 0.064, 0.02, 12), MAT.steel);
  cap.position.y = 0.215 + 3 * 0.095;
  g.add(cap);
  return { g, mats };
}

const STATUS_TXT = {
  ok: ['运行', '#2dd4a7', 'rgba(45,212,167,.16)'],
  warn: ['待机 / 换线', '#f5a524', 'rgba(245,165,36,.16)'],
  err: ['故障停机', '#ef4444', 'rgba(239,68,68,.18)']
};

function addRec(cfg) {
  const rec = Object.assign({
    status: 'ok', ct: 24, oee: 82, yld: 98.4, wo: 'WO-2412-0871', kind: 'machine'
  }, cfg);
  const el = document.createElement('div');
  el.className = 'lbl';
  el.innerHTML = '<div class="lbl-in"><span class="lbl-id"></span><span class="lbl-d"></span></div>';
  labelLayer.appendChild(el);
  rec.el = el;
  rec.elIn = el.querySelector('.lbl-in');
  rec.elId = el.querySelector('.lbl-id');
  rec.elD = el.querySelector('.lbl-d');
  rec._sig = '';
  rec.labelPos = new THREE.Vector3();
  RECS.push(rec);
  return rec;
}

/* 不可见拾取盒（同时作为高亮包围盒） */
function addPicker(rec, x, z, w, h, d, ry = 0, y = 0) {
  const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), MAT.pick);
  m.position.set(x, y + h / 2, z);
  m.rotation.y = ry;
  m.userData.rec = rec;
  world.add(m);
  PICKABLES.push(m);
  rec.pick = m;
  return m;
}

/* =========================================================
   9. 设备（SMT / DIP / 长线体 / 东侧 / 包装）
   ========================================================= */
const MACHINES = [];

function buildMachine(cfg) {
  const {
    id, name, zone, x, z, w, d, h, rotY = 0, status = 'ok',
    shape = 'std', ct = 24, oee = 82, yld = 98.4, wo = 'WO-2412-0871'
  } = cfg;

  const g = new THREE.Group();

  const plinth = new THREE.Mesh(new THREE.BoxGeometry(w + 0.14, 0.12, d + 0.14), MAT.steel);
  plinth.position.y = 0.06;
  plinth.receiveShadow = true;
  g.add(plinth);

  const body = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), MAT.body);
  body.position.y = 0.12 + h / 2;
  body.castShadow = true;
  body.receiveShadow = true;
  g.add(body);

  const cap = new THREE.Mesh(new THREE.BoxGeometry(w * 1.02, 0.09, d * 1.02), MAT.cap);
  cap.position.y = 0.12 + h + 0.045;
  cap.castShadow = true;
  g.add(cap);

  /* 前门板（+Z 为设备正面） */
  const doorW = w * 0.4;
  for (const sx of [-1, 1]) {
    const door = new THREE.Mesh(new THREE.BoxGeometry(doorW, h * 0.84, 0.06), MAT.door);
    door.position.set(sx * w * 0.23, 0.12 + h * 0.44, d / 2 + 0.03);
    g.add(door);
    const handle = new THREE.Mesh(new THREE.BoxGeometry(0.035, h * 0.14, 0.05), MAT.trim);
    handle.position.set(sx * w * 0.23 - sx * (doorW / 2 - 0.09), 0.12 + h * 0.44, d / 2 + 0.07);
    g.add(handle);
  }

  /* 观察窗 */
  const win = new THREE.Mesh(new THREE.PlaneGeometry(w * 0.44, h * 0.2), MAT.glass);
  win.position.set(0, 0.12 + h * 0.78, d / 2 + 0.062);
  g.add(win);

  /* 门板下方状态灯带 */
  const strip = new THREE.Mesh(new THREE.PlaneGeometry(w * 0.66, 0.05), ledMat(COL.ok));
  strip.position.set(0, 0.12 + h * 0.12, d / 2 + 0.062);
  g.add(strip);

  /* 隧道炉：顶部罩体 + 排气 */
  if (shape === 'oven') {
    const hood = new THREE.Mesh(new THREE.BoxGeometry(w * 0.94, 0.5, d * 1.06), MAT.cap);
    hood.position.y = 0.12 + h + 0.33;
    hood.castShadow = true;
    g.add(hood);
    const n = Math.floor(w / 0.55);
    for (let i = 0; i < n; i++) {
      const vent = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.1, d * 1.1), MAT.steel);
      vent.position.set(-w / 2 + 0.4 + i * 0.55, 0.12 + h + 0.62, 0);
      g.add(vent);
    }
    const mouth = new THREE.Mesh(new THREE.PlaneGeometry(0.7, 0.5),
      new THREE.MeshBasicMaterial({ color: 0xff8a3d, transparent: true, opacity: 0.55, toneMapped: false }));
    mouth.position.set(w / 2 + 0.001, 0.12 + h * 0.55, 0);
    mouth.rotation.y = Math.PI / 2;
    g.add(mouth);
  }

  /* 测试/老化柜：侧面屏幕 */
  if (shape === 'test') {
    const scr = new THREE.Mesh(new THREE.PlaneGeometry(w * 0.3, h * 0.24),
      new THREE.MeshBasicMaterial({ color: 0x0f3d4d, toneMapped: false }));
    scr.position.set(-w * 0.3, 0.12 + h * 0.72, d / 2 + 0.064);
    g.add(scr);
  }

  g.position.set(x, 0, z);
  g.rotation.y = rotY;
  world.add(g);

  /* 信号灯（顶部） */
  const tower = makeTower();
  tower.g.position.set(0, 0.12 + h + 0.09, -d / 2 + 0.32);
  g.add(tower.g);

  const rec = addRec({
    id, name, zone, kind: 'machine', status, ct, oee, yld, wo,
    group: g, led: strip, tower
  });
  TOWERS.push({ mats: tower.mats, status, phase: Math.random() * 6.28 });

  /* 拾取盒：覆盖整机 + 灯柱 */
  const pickH = h + 1.0;
  addPicker(rec, x, z, w + 0.24, pickH, d + 0.24, rotY);

  /* 标签锚点 */
  const anchor = new THREE.Object3D();
  anchor.position.set(0, 0.12 + h + 0.85, 0);
  g.add(anchor);
  rec.anchor = anchor;

  MACHINES.push(rec);
  return rec;
}

/* 传送带（皮带贴图滚动） */
const BELTS = [];
function belt(x0, z0, x1, z1, y = 0.86, w = 0.86) {
  const len = Math.hypot(x1 - x0, z1 - z0);
  const t = beltTexture();
  t.repeat.set(Math.max(2, len / 1.1), 1);
  const mat = new THREE.MeshStandardMaterial({
    map: t, color: 0xa8bcc9, roughness: 0.72, metalness: 0.3,
    emissive: 0x0d1e29, emissiveIntensity: 1
  });
  const m = new THREE.Mesh(new THREE.BoxGeometry(len, 0.1, w), mat);
  m.position.set((x0 + x1) / 2, y, (z0 + z1) / 2);
  m.rotation.y = Math.atan2(-(z1 - z0), (x1 - x0));
  m.castShadow = false;
  m.receiveShadow = true;
  world.add(m);
  BELTS.push({ t, speed: 1.0 });

  const ry = Math.atan2(-(z1 - z0), (x1 - x0));
  const px = (z1 - z0) / len, pz = -(x1 - x0) / len;
  for (const s of [-1, 1]) {
    iBox(MAT.steel, (x0 + x1) / 2 + px * s * (w / 2 + 0.04), y - 0.06, (z0 + z1) / 2 + pz * s * (w / 2 + 0.04), len, 0.09, 0.06, ry);
  }
  /* 支腿 */
  const legs = Math.max(2, Math.round(len / 2.2));
  for (let i = 0; i <= legs; i++) {
    const t2 = i / legs;
    const lx = x0 + (x1 - x0) * t2, lz = z0 + (z1 - z0) * t2;
    iBox(MAT.steel, lx, (y - 0.1) / 2, lz, 0.07, y - 0.1, 0.07);
  }
}

/* —— 1. SMT 主产线（左上） —— */
const SMT_Z = 10.6;
const smtSeq = [
  { id: 'LDR-01', name: '自动上板机', w: 1.8, d: 1.6, h: 1.5, ct: 12, x: 9.4 },
  { id: 'PRT-01', name: '锡膏印刷机', w: 2.4, d: 1.8, h: 1.75, ct: 22, x: 12.1 },
  { id: 'SPI-01', name: 'SPI 锡膏检测', w: 1.8, d: 1.55, h: 1.8, ct: 16, x: 15.0 },
  { id: 'MNT-01', name: '高速贴片机 #1', w: 2.2, d: 2.0, h: 1.85, ct: 26, x: 17.9 },
  { id: 'MNT-02', name: '高速贴片机 #2', w: 2.2, d: 2.0, h: 1.85, ct: 26, x: 20.7 },
  { id: 'MNT-03', name: '多功能贴片机 #3', w: 2.2, d: 2.0, h: 1.85, ct: 31, x: 23.5, status: 'err' },
  { id: 'RFL-01', name: '回流焊隧道炉', w: 6.2, d: 1.9, h: 1.55, ct: 34, x: 28.4, shape: 'oven', status: 'warn' },
  { id: 'AOI-01', name: 'AOI 光学检测', w: 2.0, d: 1.6, h: 1.85, ct: 20, x: 32.6 },
  { id: 'ULD-01', name: '自动下板机', w: 1.8, d: 1.6, h: 1.5, ct: 12, x: 35.1 }
];
smtSeq.forEach(m => buildMachine({
  id: m.id, name: m.name, zone: 'SMT 主产线', x: m.x, z: SMT_Z,
  w: m.w, d: m.d, h: m.h, status: m.status || 'ok', shape: m.shape || 'std',
  ct: m.ct, oee: 74 + Math.random() * 18, yld: 96.4 + Math.random() * 3,
  wo: 'WO-2412-0871 · 主控板 A2'
}));
/* SMT 线体 */
for (let i = 0; i < smtSeq.length - 1; i++) {
  const a = smtSeq[i], b = smtSeq[i + 1];
  belt(a.x + a.w / 2, SMT_Z, b.x - b.w / 2, SMT_Z);
}
/* 回板线（U 形回流） */
belt(36.2, SMT_Z + 0.9, 36.2, 16.6, 0.86, 0.7);
belt(36.2, 16.6, 9.4, 16.6, 0.86, 0.7);
belt(9.4, 16.6, 9.4, SMT_Z + 0.9, 0.86, 0.7);

/* —— 2. DIP / 组装线（中上，纵向走向） —— */
const DIP_X = 43.2;
const dipSeq = [
  { id: 'WAV-01', name: '波峰焊', w: 4.6, d: 2.3, h: 1.7, z: 8.2, shape: 'oven' },
  { id: 'ICT-01', name: 'ICT 在线测试', w: 2.4, d: 1.9, h: 1.9, z: 12.4 },
  { id: 'ASM-01', name: '手工插件工位 #1', w: 2.6, d: 1.8, h: 1.4, z: 15.6 },
  { id: 'ASM-02', name: '手工插件工位 #2', w: 2.6, d: 1.8, h: 1.4, z: 18.4 },
  { id: 'AGE-01', name: '老化测试柜', w: 2.2, d: 1.6, h: 2.1, z: 21.4, shape: 'test', status: 'warn' },
  { id: 'ULD-02', name: '组装下线工位', w: 2.2, d: 1.6, h: 1.5, z: 24.2 }
];
dipSeq.forEach(m => buildMachine({
  id: m.id, name: m.name, zone: 'DIP 组装线', x: DIP_X, z: m.z,
  w: m.w, d: m.d, h: m.h, rotY: Math.PI / 2, status: m.status || 'ok',
  shape: m.shape || 'std', ct: 28 + Math.random() * 14, oee: 78 + Math.random() * 14,
  yld: 96 + Math.random() * 3, wo: 'WO-2412-0866 · 电源模块 B1'
}));
for (let i = 0; i < dipSeq.length - 1; i++) {
  belt(DIP_X, dipSeq[i].z + dipSeq[i].w / 2, DIP_X, dipSeq[i + 1].z - dipSeq[i + 1].w / 2);
}
belt(DIP_X + 0.9, 24.9, 49.4, 24.9, 0.86, 0.7);
belt(49.4, 24.9, 49.4, 8.0, 0.86, 0.7);
belt(49.4, 8.0, DIP_X + 0.9, 8.0, 0.86, 0.7);

/* —— 3. 两条长线体（右上，并排 + 黄色围栏） —— */
[8.6, 14.6].forEach((zLine, li) => {
  const prefix = li === 0 ? 'LNA' : 'LNB';
  for (let i = 0; i < 7; i++) {
    buildMachine({
      id: prefix + '-0' + (i + 1),
      name: (li === 0 ? '长线体 A' : '长线体 B') + ' · 工位 ' + (i + 1),
      zone: '长线体区', x: 60.4 + i * 3.55, z: zLine,
      w: 2.9, d: 1.9, h: 1.6 + (i % 2) * 0.15,
      status: (li === 1 && i === 4) ? 'warn' : 'ok',
      ct: 30 + (i % 4) * 3, oee: 79 + Math.random() * 15,
      yld: 97 + Math.random() * 2.6, wo: 'WO-2412-0884 · 显示模组 C3'
    });
  }
  for (let i = 0; i < 6; i++) {
    belt(60.4 + i * 3.55 + 1.45, zLine, 60.4 + (i + 1) * 3.55 - 1.45, zLine);
  }
  belt(81.8, zLine, 81.8, li === 0 ? 11.4 : 11.9, 0.86, 0.7);
});
/* 两条线之间回流段 */
belt(81.8, 8.6, 84.6, 8.6, 0.86, 0.7);
belt(84.6, 8.6, 84.6, 14.6, 0.86, 0.7);
belt(84.6, 14.6, 81.8, 14.6, 0.86, 0.7);
belt(58.0, 14.6, 58.0, 8.6, 0.86, 0.7);
belt(58.0, 8.6, 58.9, 8.6, 0.86, 0.7);

/* 黄色围栏 */
(function fence() {
  const x0 = 57.4, x1 = 86.4, z0 = 5.8, z1 = 17.4;
  const post = (x, z) => iBox(MAT.yellow, x, 0.62, z, 0.09, 1.24, 0.09);
  for (let x = x0; x <= x1 + 0.01; x += 2.9) { post(x, z0); post(x, z1); }
  for (let z = z0; z <= z1 + 0.01; z += 2.9) { post(x0, z); post(x1, z); }
  for (const z of [z0, z1]) iBox(MAT.yellow, (x0 + x1) / 2, 1.2, z, x1 - x0, 0.05, 0.05);
  for (const x of [x0, x1]) iBox(MAT.yellow, x, 1.2, (z0 + z1) / 2, 0.05, 0.05, z1 - z0);
})();

/* —— 4. 东侧设备群 —— */
[8.6, 13.2, 17.8].forEach((z, ri) => {
  for (let i = 0; i < 4; i++) {
    buildMachine({
      id: 'EG-' + (ri * 4 + i + 1 < 10 ? '0' : '') + (ri * 4 + i + 1),
      name: ['大型注塑单元', '自动压合单元', '功能测试柜', '气密检测单元'][ri],
      zone: '东侧设备群', x: 92 + i * 6.4, z,
      w: 3.4, d: 2.6, h: 2.3 + (i % 2) * 0.2,
      status: (ri === 1 && i === 2) ? 'warn' : 'ok',
      ct: 42 + Math.random() * 20, oee: 76 + Math.random() * 16,
      yld: 95.8 + Math.random() * 3, wo: 'WO-2412-0902 · 整机装配 D1'
    });
  }
});

/* —— 5. 包装线（东南） —— */
for (let i = 0; i < 5; i++) {
  buildMachine({
    id: 'PKG-0' + (i + 1),
    name: ['自动开箱机', '装箱工位', '封箱贴标机', '称重扫码台', '码垛机器人'][i],
    zone: '包装线', x: 104, z: 39.5 + i * 3.9,
    w: 2.6, d: 1.9, h: 1.5 + (i === 4 ? 0.9 : 0),
    rotY: -Math.PI / 2, ct: 18 + i * 3, oee: 81 + Math.random() * 12,
    yld: 98.2 + Math.random() * 1.5, wo: 'WO-2412-0915 · 成品包装 E2'
  });
  if (i < 4) belt(104, 39.5 + i * 3.9 + 1.3, 104, 39.5 + (i + 1) * 3.9 - 1.3);
}
/* 包装线白色料架 */
for (let r = 0; r < 3; r++) {
  for (let b = 0; b < 4; b++) {
    iBox(MAT.cellWhite, 110.5, 0.5, 40.4 + r * 1.5, 0.9, 0.9, 1.3);
    iBox(MAT.beam, 110.5, 1.05, 40.4 + r * 1.5, 1.0, 0.08, 1.4);
    iBox(MAT.cellWhite, 110.5, 1.45, 40.4 + r * 1.5, 0.9, 0.7, 1.3);
  }
}

/* =========================================================
   10. 仓储区
   ========================================================= */

/* —— EPC 物料货架：三组 10×5 密集储位 —— */
function epcBlock(id, x0, z0, cols, rows, status) {
  const cw = 0.95, cd = 0.86;
  const W = cols * cw, D = rows * cd;
  const cx = x0 + W / 2, cz = z0 + D / 2;

  for (let i = 0; i <= cols; i++) {
    iBox(MAT.beam, x0 + i * cw, 0.95, z0 - 0.05, 0.07, 1.9, 0.07);
    iBox(MAT.beam, x0 + i * cw, 0.95, z0 + D + 0.05, 0.07, 1.9, 0.07);
  }
  for (const y of [0.12, 1.02, 1.88]) {
    iBox(MAT.deckBlue, cx, y, cz, W + 0.16, 0.06, D + 0.16);
  }
  for (let i = 0; i < cols; i++) {
    for (let j = 0; j < rows; j++) {
      if (rnd() > 0.84) continue;
      iBox(MAT.cellBlue, x0 + (i + 0.5) * cw, 0.42, z0 + (j + 0.5) * cd, cw * 0.8, 0.52, cd * 0.78);
      if (rnd() > 0.3) {
        iBox(MAT.cellBlue, x0 + (i + 0.5) * cw, 1.34, z0 + (j + 0.5) * cd, cw * 0.8, 0.52, cd * 0.78);
      }
    }
  }

  const rec = addRec({
    id, name: 'EPC 电子料货架', zone: 'EPC 物料区', kind: 'rack',
    status, ct: 0, oee: 0, yld: 0, wo: `${cols * rows * 2} 个储位`
  });
  addPicker(rec, cx, cz, W + 0.4, 2.1, D + 0.4);
  const anchor = new THREE.Object3D();
  anchor.position.set(cx, 2.5, cz);
  world.add(anchor);
  rec.anchor = anchor;
  return rec;
}
epcBlock('EPC-101', 36.4, 21.6, 10, 5, 'ok');
epcBlock('EPC-102', 36.4, 26.4, 10, 5, 'warn');
epcBlock('EPC-103', 36.4, 31.2, 10, 5, 'ok');

/* —— A/B/C/D 高位货架 —— */
function highRack(id, x0, z0, bays, rows, levels, cellMat, status) {
  const bw = 1.25, bd = 1.15, lh = 1.28, gap = 0.3;
  const H = levels * lh + 0.3;
  for (let r = 0; r < rows; r++) {
    const rz = z0 + r * (bd + gap);
    for (let b = 0; b <= bays; b++) {
      iBox(MAT.beam, x0 + b * bw, H / 2, rz, 0.09, H, 0.09);
      iBox(MAT.beam, x0 + b * bw, H / 2, rz + bd, 0.09, H, 0.09);
    }
    for (let l = 0; l < levels; l++) {
      const y = 0.24 + l * lh;
      iBox(MAT.beam, x0 + (bays * bw) / 2, y, rz + bd / 2, bays * bw, 0.09, bd * 1.04);
      for (let b = 0; b < bays; b++) {
        if (rnd() > 0.78) continue;
        iBox(cellMat, x0 + (b + 0.5) * bw, y + 0.36, rz + bd / 2, bw * 0.8, 0.62, bd * 0.78);
      }
    }
  }
  const W = bays * bw, D = rows * (bd + gap);
  const rec = addRec({
    id, name: '高位货架', zone: '成品 / 半成品立体库', kind: 'rack',
    status, ct: 0, oee: 0, yld: 0, wo: `${bays * rows * levels} 个货位`
  });
  addPicker(rec, x0 + W / 2, z0 + D / 2, W + 0.4, H, D + 0.4);
  const anchor = new THREE.Object3D();
  anchor.position.set(x0 + W / 2, H + 0.7, z0 + D / 2);
  world.add(anchor);
  rec.anchor = anchor;
  return rec;
}
highRack('A 区', 56.4, 20.4, 5, 3, 5, MAT.cellGreen, 'ok');
highRack('B 区', 64.8, 20.4, 5, 3, 5, MAT.cellGreen, 'ok');
highRack('C 区', 56.4, 26.8, 5, 3, 5, MAT.cellGreen, 'ok');
highRack('D 区', 64.8, 26.8, 5, 3, 5, MAT.cellGreen, 'warn');

/* 半成品暂存（货架东侧地面托盘） */
for (let i = 0; i < 12; i++) {
  const x = 76 + (i % 4) * 2.4, z = 21 + Math.floor(i / 4) * 2.6;
  iBox(MAT.pallet, x, 0.07, z, 1.6, 0.14, 1.2);
  iBox(MAT.carton, x, 0.55, z, 1.4, 0.82, 1.0);
}

/* —— 原料高位货架（白色，货位最多） —— */
(function rawRacks() {
  const x0 = 12.2, z0 = 35.0, bays = 10, rows = 5, levels = 4;
  const bw = 1.22, bd = 1.0, lh = 1.05, gap = 0.36;
  const H = levels * lh + 0.3;
  for (let r = 0; r < rows; r++) {
    const rz = z0 + r * (bd + gap);
    for (let b = 0; b <= bays; b++) {
      iBox(MAT.beam, x0 + b * bw, H / 2, rz, 0.07, H, 0.07);
      iBox(MAT.beam, x0 + b * bw, H / 2, rz + bd, 0.07, H, 0.07);
    }
    for (let l = 0; l < levels; l++) {
      const y = 0.22 + l * lh;
      iBox(MAT.beam, x0 + (bays * bw) / 2, y, rz + bd / 2, bays * bw, 0.07, bd * 1.04);
      for (let b = 0; b < bays; b++) {
        if (rnd() > 0.8) continue;
        iBox(MAT.cellWhite, x0 + (b + 0.5) * bw, y + 0.3, rz + bd / 2, bw * 0.78, 0.5, bd * 0.76);
      }
    }
  }
  const rec = addRec({
    id: 'RAW-A', name: '原料高位货架', zone: '原料库', kind: 'rack',
    status: 'ok', ct: 0, oee: 0, yld: 0, wo: `${bays * rows * levels} 个货位`
  });
  addPicker(rec, x0 + (bays * bw) / 2, z0 + (rows * (bd + gap)) / 2, bays * bw + 0.4, H, rows * (bd + gap) + 0.4);
  const anchor = new THREE.Object3D();
  anchor.position.set(x0 + (bays * bw) / 2, H + 0.7, z0 + 1.5);
  world.add(anchor);
  rec.anchor = anchor;
})();

/* —— 托盘货架阵列（蓝色储位） —— */
const PALLET_GROUPS = [['3#', 33.0, 45.0], ['5#', 40.6, 45.0], ['8#', 48.2, 45.0],
                       ['10#', 33.0, 50.4], ['12#', 40.6, 50.4], ['14#', 48.2, 50.4]];
PALLET_GROUPS.forEach(([gid, x0, z0], gi) => {
  const cols = 5, rows = 2;
  const cw = 1.35, cd = 1.9;
  const H = 2.6;
  for (let r = 0; r < rows; r++) {
    const rz = z0 + r * cd;
    for (let c = 0; c <= cols; c++) {
      iBox(MAT.beam, x0 + c * cw, H / 2, rz, 0.08, H, 0.08);
      iBox(MAT.beam, x0 + c * cw, H / 2, rz + 1.5, 0.08, H, 0.08);
    }
    for (const y of [0.16, 1.32, 2.55]) {
      iBox(MAT.deckBlue, x0 + (cols * cw) / 2, y, rz + 0.75, cols * cw, 0.07, 1.6);
    }
    for (let c = 0; c < cols; c++) {
      for (const y of [0.28, 1.44]) {
        if (rnd() > 0.86) continue;
        iBox(MAT.pallet, x0 + (c + 0.5) * cw, y, rz + 0.75, 1.1, 0.16, 1.3);
        if (rnd() > 0.25) iBox(MAT.carton, x0 + (c + 0.5) * cw, y + 0.62, rz + 0.75, 0.95, 0.86, 1.15);
      }
    }
  }
  const rec = addRec({
    id: 'PLT-' + gid, name: '托盘货架 ' + gid, zone: '托盘存储区', kind: 'rack',
    status: gi === 3 ? 'warn' : 'ok', ct: 0, oee: 0, yld: 0, wo: `${cols * rows * 2} 个托盘位`
  });
  addPicker(rec, x0 + (cols * cw) / 2, z0 + (rows * cd) / 2, cols * cw + 0.3, H, rows * cd + 0.3);
  const anchor = new THREE.Object3D();
  anchor.position.set(x0 + (cols * cw) / 2, H + 0.6, z0 + 0.8);
  world.add(anchor);
  rec.anchor = anchor;
});

/* —— 成品库 / 空托盘 / 充电工位 —— */
(function fgArea() {
  const x0 = 33.4, z0 = 57.2;
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 14; c++) {
      const x = x0 + c * 2.0, z = z0 + r * 1.35;
      if (rnd() > 0.9) continue;
      iBox(MAT.pallet, x, 0.07, z, 1.7, 0.14, 1.1);
      iBox(MAT.carton, x, 0.62, z, 1.55, 0.9, 0.95);
    }
  }
  const rec = addRec({
    id: 'FG-01', name: '成品库存储位', zone: '成品库', kind: 'rack',
    status: 'ok', ct: 0, oee: 0, yld: 0, wo: '当日入库 1 284 箱'
  });
  addPicker(rec, x0 + 13, z0 + 2.0, 28, 1.6, 5.6);
  const a1 = new THREE.Object3D();
  a1.position.set(x0 + 13, 2.2, z0 + 2.0);
  world.add(a1);
  rec.anchor = a1;

  /* 空托盘区 */
  for (let i = 0; i < 5; i++) {
    iBox(MAT.pallet, 78 + (i % 3) * 1.9, 0.28, 57.8 + Math.floor(i / 3) * 2.2, 1.6, 0.5, 1.2);
  }
  /* 充电工位 */
  for (let i = 0; i < 3; i++) {
    iBox(MAT.steel, 80 + i * 2.4, 0.65, 61.2, 0.5, 1.3, 0.5);
    iBox(MAT.trim, 80 + i * 2.4, 1.35, 61.2, 0.3, 0.06, 0.3);
  }
})();

/* =========================================================
   11. 办公与辅助区（西南）
   ========================================================= */
(function office() {
  const P = 0.12, H = 2.7;
  const seg = (x0, z0, x1, z1) => {
    if (x1 - x0 > z1 - z0) iBox(MAT.officeWall, (x0 + x1) / 2, H / 2, (z0 + z1) / 2, x1 - x0, H, P);
    else iBox(MAT.officeWall, (x0 + x1) / 2, H / 2, (z0 + z1) / 2, P, H, z1 - z0);
  };
  /* 外轮廓 */
  seg(3.2, 44.4, 30.8, 44.5);
  seg(3.2, 66.6, 30.8, 66.7);
  seg(3.2, 44.4, 3.3, 66.7);
  seg(30.7, 44.4, 30.8, 66.7);
  /* 内部隔断 */
  seg(16.4, 44.4, 16.5, 53.4);   // 办公 / 会议
  seg(24.6, 44.4, 24.7, 53.4);   // 会议 / 保安
  seg(24.6, 53.4, 24.7, 60.2);   // 保安 / 经理
  seg(3.2, 53.4, 24.7, 53.5);    // 北排 / 南排
  seg(3.2, 60.2, 24.7, 60.3);
  seg(12.0, 53.5, 12.1, 66.7);   // 更衣 / 食堂
  seg(3.2, 62.0, 12.1, 62.1);    // 电梯厅

  /* 办公工位 */
  for (let i = 0; i < 8; i++) {
    const x = 5.4 + (i % 4) * 2.9, z = 46.4 + Math.floor(i / 4) * 2.6;
    iBox(MAT.desk, x, 0.72, z, 1.5, 0.06, 0.8);
    iBox(MAT.steel, x, 0.36, z, 0.06, 0.72, 0.7);
    iBox(MAT.desk, x, 0.46, z + 0.85, 0.5, 0.5, 0.5);
  }
  /* 会议桌 */
  iBox(MAT.desk, 20.2, 0.74, 48.4, 5.2, 0.08, 1.8);
  for (let i = 0; i < 4; i++) {
    iBox(MAT.desk, 18.4 + i * 1.4, 0.45, 47.0, 0.5, 0.5, 0.5);
    iBox(MAT.desk, 18.4 + i * 1.4, 0.45, 49.8, 0.5, 0.5, 0.5);
  }
  /* 食堂长桌 */
  for (let i = 0; i < 3; i++) iBox(MAT.desk, 14.6 + i * 3.4, 0.72, 56.6, 2.4, 0.07, 0.9);
  /* 更衣柜 */
  for (let i = 0; i < 6; i++) iBox(MAT.steel, 4.6 + i * 0.62, 0.9, 55.2, 0.56, 1.8, 0.5);
  /* 电梯 / 楼梯 */
  iBox(MAT.steel, 5.4, 1.4, 64.4, 2.6, 2.8, 2.6);
  iBox(MAT.trim, 5.4, 2.82, 64.4, 2.7, 0.05, 2.7);
  for (let i = 0; i < 6; i++) iBox(MAT.beam, 9.6, 0.2 + i * 0.28, 64.4, 2.2, 0.08, 0.9);

  const rooms = [
    { id: 'OFF-01', name: '办公区 Office', x: 9.8, z: 48.6, w: 12, d: 8.4, st: 'ok' },
    { id: 'OFF-02', name: '会议室 Meeting', x: 20.5, z: 48.6, w: 7.6, d: 8.4, st: 'warn' },
    { id: 'OFF-03', name: '保安室 Security', x: 27.6, z: 48.6, w: 6, d: 8.4, st: 'ok' },
    { id: 'OFF-04', name: '生产经理室', x: 27.6, z: 56.8, w: 6, d: 6.4, st: 'ok' },
    { id: 'OFF-05', name: '更衣 / 卫生间', x: 7.6, z: 56.8, w: 8.6, d: 6.4, st: 'ok' },
    { id: 'OFF-06', name: '食堂 Canteen', x: 18.2, z: 56.8, w: 12.6, d: 6.4, st: 'ok' }
  ];
  rooms.forEach(r => {
    const rec = addRec({
      id: r.id, name: r.name, zone: '办公与辅助区', kind: 'room',
      status: r.st, ct: 0, oee: 0, yld: 0, wo: '辅助用房'
    });
    addPicker(rec, r.x, r.z, r.w, 2.7, r.d);
    const a = new THREE.Object3D();
    a.position.set(r.x, 3.2, r.z);
    world.add(a);
    rec.anchor = a;
  });
})();

/* =========================================================
   12. 装卸月台 + 货车
   ========================================================= */
(function dock() {
  const y0 = 1.0;
  /* 月台台体 */
  const plat = new THREE.Mesh(new THREE.BoxGeometry(92, y0, 7.4), MAT.platform);
  plat.position.set(51, y0 / 2, 71.2);
  plat.receiveShadow = true;
  plat.castShadow = true;
  world.add(plat);
  /* 台沿警示条 */
  iBox(MAT.yellow, 51, y0 + 0.02, 74.9, 92, 0.05, 0.3);
  /* 登车桥 / 门洞 */
  for (const x of [18, 42, 66, 88]) {
    iBox(MAT.door, x, y0 + 1.6, 74.2, 3.4, 3.2, 0.25);
    iBox(MAT.trim, x, y0 + 3.25, 74.2, 3.5, 0.07, 0.3);
    iBox(MAT.steel, x, y0 + 0.03, 73.4, 2.6, 0.06, 1.4);
  }
  const rec = addRec({
    id: 'DOCK-01', name: '装卸月台', zone: '装卸区', kind: 'zone',
    status: 'ok', ct: 0, oee: 0, yld: 0, wo: '4 个月台位 · 2 辆在卸'
  });
  addPicker(rec, 51, 71.2, 92, 3.4, 7.4);
  const a = new THREE.Object3D();
  a.position.set(30, 4.6, 71.2);
  world.add(a);
  rec.anchor = a;

  /* 货车 */
  function truck(x, z, len) {
    const g = new THREE.Group();
    const trailer = new THREE.Mesh(new THREE.BoxGeometry(len, 2.9, 2.6), MAT.truck);
    trailer.position.set(0, 1.0 + 1.45, 0);
    trailer.castShadow = true;
    g.add(trailer);
    const stripe = new THREE.Mesh(new THREE.BoxGeometry(len * 0.98, 0.14, 2.62), MAT.trim);
    stripe.position.set(0, 1.0 + 1.1, 0);
    g.add(stripe);
    const cab = new THREE.Mesh(new THREE.BoxGeometry(2.8, 2.4, 2.5), MAT.truckCab);
    cab.position.set(len / 2 + 1.5, 1.0 + 1.2, 0);
    cab.castShadow = true;
    g.add(cab);
    const wind = new THREE.Mesh(new THREE.BoxGeometry(0.06, 0.9, 2.2), MAT.glass);
    wind.position.set(len / 2 + 2.92, 1.0 + 1.6, 0);
    g.add(wind);
    for (const sx of [-1, 1]) for (const dx of [-len / 2 + 1.6, len / 2 - 1.6]) {
      const wheel = new THREE.Mesh(new THREE.CylinderGeometry(0.52, 0.52, 0.36, 14), MAT.steel);
      wheel.rotation.x = Math.PI / 2;
      wheel.position.set(dx, 0.52, sx * 1.15);
      g.add(wheel);
    }
    g.position.set(x, 0, z);
    world.add(g);
  }
  truck(20, 77.4, 11);
  truck(44, 77.4, 11.5);
  truck(68, 77.4, 10.5);

  /* 月台雨棚立柱 */
  for (let x = 8; x <= 96; x += 8) iBox(MAT.steel, x, 3.6, 68.2, 0.2, 7.2, 0.2);
})();

/* =========================================================
   13. 紫色测试工位排 + 黄色线体（中部西侧）
   ========================================================= */
(function testRow() {
  for (let i = 0; i < 10; i++) {
    const x = 7.2 + i * 2.3;
    iBox(MAT.purple, x, 0.62, 29.2, 1.7, 1.24, 1.1);
    iBox(MAT.steel, x, 1.3, 29.2, 1.5, 0.08, 0.9);
    iBox(MAT.trim, x, 1.12, 29.78, 0.9, 0.05, 0.03);
  }
  /* 黄色线体 */
  for (let x = 6.4; x <= 30; x += 1.2) iBox(MAT.yellow, x, 0.4, 32.2, 0.7, 0.16, 0.8);
  iBox(MAT.yellow, 18.2, 0.28, 32.2, 24.6, 0.1, 0.16);

  const rec = addRec({
    id: 'TST-ROW', name: '测试 / 烧录工位排', zone: '测试工位区', kind: 'zone',
    status: 'ok', ct: 45, oee: 84, yld: 99.1, wo: 'WO-2412-0871 · 烧录测试'
  });
  addPicker(rec, 17.6, 29.6, 24, 1.8, 5.4);
  const a = new THREE.Object3D();
  a.position.set(17.6, 2.4, 29.6);
  world.add(a);
  rec.anchor = a;
})();

/* =========================================================
   14. 在制品 / AGV
   ========================================================= */
function makePath(pts) {
  const segs = [];
  let total = 0;
  for (let i = 0; i < pts.length - 1; i++) {
    const a = pts[i], b = pts[i + 1];
    const len = Math.hypot(b[0] - a[0], b[1] - a[1]);
    if (len < 0.001) continue;
    segs.push({ a, b, len, start: total });
    total += len;
  }
  return {
    total,
    at(s) {
      s = ((s % total) + total) % total;
      for (const g of segs) {
        if (s <= g.start + g.len) {
          const t = (s - g.start) / g.len;
          return {
            x: g.a[0] + (g.b[0] - g.a[0]) * t,
            z: g.a[1] + (g.b[1] - g.a[1]) * t,
            dx: (g.b[0] - g.a[0]) / g.len,
            dz: (g.b[1] - g.a[1]) / g.len
          };
        }
      }
      const l = segs[segs.length - 1];
      return { x: l.b[0], z: l.b[1], dx: 0, dz: 1 };
    }
  };
}

/* 传送带上的料盒 / PCB */
const ITEM_GEO = new THREE.BoxGeometry(0.36, 0.06, 0.28);
const ITEM_MAT = new THREE.MeshStandardMaterial({
  color: 0x1c6a55, roughness: 0.5, metalness: 0.45, emissive: 0x1f9c7a, emissiveIntensity: 0.55
});
const ITEM_MAT2 = new THREE.MeshStandardMaterial({
  color: 0x2a4a5c, roughness: 0.55, metalness: 0.4, emissive: 0x0f3a4a, emissiveIntensity: 0.7
});

const LINES = [];
function makeLine(cfg) {
  const { id, name, pts, count, speed, mat } = cfg;
  const path = cfg.path || makePath(pts);
  const items = [];
  for (let i = 0; i < count; i++) {
    const m = new THREE.Mesh(ITEM_GEO, mat);
    m.castShadow = false;
    world.add(m);
    items.push({ mesh: m, s: (path.total / count) * i });
  }
  const line = { id, name, path, items, speed, wip: count, wipBase: count };
  LINES.push(line);
  return line;
}

const smtPath = makePath([
  [8.4, SMT_Z], [36.6, SMT_Z], [36.6, 16.6], [9.4, 16.6], [9.4, SMT_Z]
]);
makeLine({ id: 'SMT', name: 'SMT 一线', path: smtPath, count: 22, speed: 1.5, mat: ITEM_MAT, y: 0.95 });
makeLine({
  id: 'DIP', name: 'DIP 二线',
  path: makePath([[DIP_X, 7.4], [DIP_X, 25.0], [49.4, 25.0], [49.4, 8.0], [DIP_X, 8.0]]),
  count: 16, speed: 1.2, mat: ITEM_MAT, y: 0.95
});
makeLine({
  id: 'LNA', name: '长线体 A',
  path: makePath([[59.0, 8.6], [84.6, 8.6], [84.6, 14.6], [58.0, 14.6], [58.0, 8.6]]),
  count: 18, speed: 1.35, mat: ITEM_MAT2, y: 0.95
});
makeLine({
  id: 'PKG', name: '包装线',
  path: makePath([[104, 38.6], [104, 57.4], [108, 57.4], [108, 38.6]]),
  count: 10, speed: 1.0, mat: ITEM_MAT2, y: 0.95
});

/* AGV */
const AGV_PATH_A = makePath([
  [7.6, 42.9], [86.6, 42.9], [86.6, 19.4], [7.6, 19.4], [7.6, 42.9]
]);
const AGV_PATH_B = makePath([
  [35.0, 43.0], [35.0, 64.4], [78.0, 64.4], [78.0, 43.0], [35.0, 43.0]
]);

const AGVS = [];
function buildAGV(id, path, s0, speed) {
  const g = new THREE.Group();

  const base = new THREE.Mesh(new THREE.BoxGeometry(1.7, 0.26, 1.15), MAT.steel);
  base.position.y = 0.2;
  base.castShadow = true;
  g.add(base);

  const deck = new THREE.Mesh(new THREE.BoxGeometry(1.5, 0.16, 1.0), MAT.body);
  deck.position.y = 0.4;
  g.add(deck);

  const cargo = new THREE.Mesh(new THREE.BoxGeometry(1.1, 0.5, 0.8), MAT.pallet);
  cargo.position.y = 0.72;
  cargo.castShadow = true;
  g.add(cargo);

  const beacon = new THREE.Mesh(new THREE.CylinderGeometry(0.09, 0.09, 0.1, 10),
    new THREE.MeshBasicMaterial({ color: COL.cy, toneMapped: false }));
  beacon.position.set(0.6, 0.56, 0);
  g.add(beacon);

  const lamp = new THREE.Mesh(new THREE.PlaneGeometry(1.1, 0.05),
    new THREE.MeshBasicMaterial({ color: 0xdff6ff, toneMapped: false }));
  lamp.position.set(0.86, 0.3, 0);
  lamp.rotation.y = Math.PI / 2;
  g.add(lamp);

  for (const sx of [-0.55, 0.55]) for (const sz of [-0.5, 0.5]) {
    const wheel = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.14, 10), MAT.steel);
    wheel.rotation.x = Math.PI / 2;
    wheel.position.set(sx, 0.16, sz);
    g.add(wheel);
  }

  world.add(g);

  const agv = { id, group: g, path, s: s0, speed, cur: speed, heading: 0, beacon };
  AGVS.push(agv);
  return agv;
}
buildAGV('AGV-01', AGV_PATH_A, 0, 1.9);
buildAGV('AGV-02', AGV_PATH_A, AGV_PATH_A.total * 0.52, 1.9);
buildAGV('AGV-03', AGV_PATH_B, AGV_PATH_B.total * 0.2, 1.65);

/* =========================================================
   15. 生成所有实例化几何
   ========================================================= */
flushInstances();

/* =========================================================
   16. 标签定位（HTML 投影）
   ========================================================= */
const zoneLabels = [
  { name: 'SMT 主产线', x: 21, z: 5.4 },
  { name: 'DIP / 组装线', x: 45, z: 4.6 },
  { name: '长线体区', x: 72, z: 4.2 },
  { name: '东侧设备群', x: 103, z: 4.2 },
  { name: 'EPC 物料区', x: 44, z: 19.8 },
  { name: '成品 / 半成品立体库', x: 65, z: 18.6 },
  { name: '原料库', x: 21, z: 33.2 },
  { name: '托盘存储区', x: 44, z: 43.4 },
  { name: '成品库', x: 54, z: 55.8 },
  { name: '装卸月台', x: 30, z: 66.4 },
  { name: '办公与辅助区', x: 16, z: 43.0 },
  { name: '测试工位区', x: 18, z: 26.2 }
];
const zoneEls = zoneLabels.map(d => {
  const el = document.createElement('div');
  el.className = 'lbl lbl-zone';
  el.innerHTML = `<div class="lbl-in"><span>${zh(d.name)}</span></div>`;
  labelLayer.appendChild(el);
  const anchor = new THREE.Object3D();
  anchor.position.set(d.x, 0.6, d.z);
  world.add(anchor);
  return { el, anchor };
});

/* =========================================================
   17. 数据层
   ========================================================= */
function colorOf(s) { return s === 'err' ? COL.err : s === 'warn' ? COL.warn : COL.ok; }

function refreshTowerStatus() {
  TOWERS.length = 0;
  RECS.forEach(r => {
    if (r.tower) TOWERS.push({ mats: r.tower.mats, status: r.status, phase: Math.random() * 6.28 });
  });
}
refreshTowerStatus();

/* 左侧：产线状态 */
const LINE_STATUS = [
  { id: 'SMT', name: 'SMT 一线', en: 'SMT LINE', zone: 'SMT 主产线' },
  { id: 'DIP', name: 'DIP 二线', en: 'DIP LINE', zone: 'DIP 组装线' },
  { id: 'LNA', name: '长线体 A / B', en: 'LONG LINE', zone: '长线体区' },
  { id: 'PKG', name: '包装线', en: 'PACKING', zone: '包装线' }
];
const lineList = document.getElementById('lineList');
lineList.innerHTML = LINE_STATUS.map((l, i) => `
  <div class="flex items-center gap-2">
    <span class="h-1.5 w-1.5 rounded-full shrink-0" id="ld${i}" style="background:#2dd4a7"></span>
    <span class="text-txt/85 w-[74px] shrink-0 truncate">${l.name}</span>
    <span class="num text-[10px] text-mut flex-1">WIP <span id="lw${i}">—</span></span>
    <span class="num text-[10px] text-cy" id="ls${i}">—</span>
  </div>`).join('');

/* 分区导航 */
const ZONES = [
  { key: 'SMT 主产线', en: 'SMT', count: '9 台', x: 21, z: 12, off: [10, 26, 30] },
  { key: 'DIP / 组装线', en: 'DIP ASSEMBLY', count: '6 台', x: 44, z: 15, off: [8, 26, 28] },
  { key: '长线体区', en: 'LONG LINES', count: '14 台', x: 72, z: 11, off: [0, 30, 34] },
  { key: '东侧设备群', en: 'EAST CELLS', count: '12 台', x: 103, z: 13, off: [-6, 28, 30] },
  { key: 'EPC 物料区', en: 'EPC STORAGE', count: '3 组', x: 44, z: 27, off: [0, 26, 26] },
  { key: '成品 / 半成品立体库', en: 'HIGH-BAY', count: '4 区', x: 65, z: 26, off: [4, 26, 26] },
  { key: '原料库', en: 'RAW MATERIAL', count: '1 区', x: 21, z: 38, off: [0, 22, 24] },
  { key: '托盘存储区', en: 'PALLET RACKS', count: '6 组', x: 44, z: 50, off: [0, 22, 24] },
  { key: '成品库', en: 'FINISHED GOODS', count: '1 区', x: 54, z: 59, off: [0, 22, 24] },
  { key: '装卸月台', en: 'DOCK', count: '4 位', x: 50, z: 71, off: [0, 24, 30] },
  { key: '办公与辅助区', en: 'OFFICE', count: '6 间', x: 16, z: 55, off: [4, 24, 26] },
  { key: '测试工位区', en: 'TEST BENCH', count: '10 位', x: 18, z: 30, off: [2, 20, 24] }
];
const zoneNav = document.getElementById('zoneNav');
ZONES.forEach((z, i) => {
  const b = document.createElement('button');
  b.className = 'navitem group flex items-center gap-2 rounded-[2px] border border-transparent px-2 py-[5px] text-left shrink-0';
  b.innerHTML = `
    <span class="num text-[9.5px] text-mut/70 w-3.5 shrink-0">${String(i + 1).padStart(2, '0')}</span>
    <span class="flex-1 min-w-0">
      <span class="block text-[11.5px] text-txt/90 leading-tight truncate">${z.key}</span>
      <span class="block text-[8.5px] text-mut/60 tracking-[.14em] leading-tight truncate">${z.en}</span>
    </span>
    <span class="num text-[9.5px] text-mut shrink-0">${z.count}</span>`;
  b.onclick = () => {
    document.querySelectorAll('#zoneNav .navitem').forEach(n => n.classList.remove('on'));
    b.classList.add('on');
    flyToWorld(z.x + CX + z.off[0], z.off[1], z.z + CZ + z.off[2], z.x + CX, 0, z.z + CZ);
    setViewBtn(null);
    document.getElementById('camInfo').textContent = 'CAM · ' + z.en;
  };
  zoneNav.appendChild(b);
});

/* 告警 */
const ALARMS = [
  { lv: 'err', src: 'MNT-03', zone: 'SMT 主产线', msg: '贴片机 #3 吸嘴堵塞，已停机待处理' },
  { lv: 'warn', src: 'EPC-102', zone: 'EPC 物料区', msg: '库存低于安全水位（42 / 120）' },
  { lv: 'warn', src: 'RFL-01', zone: 'SMT 主产线', msg: '回流焊 3 区温度偏高 4.2℃' },
  { lv: 'warn', src: 'AGV-02', zone: '主通道', msg: '避障停车 8s，通道 4 受阻' },
  { lv: 'warn', src: 'AGE-01', zone: 'DIP 组装线', msg: '老化测试柜 6 号工位超时' },
  { lv: 'warn', src: 'PLT-10#', zone: '托盘存储区', msg: '托盘位占用率 96%，建议移库' }
];
const alarmList = document.getElementById('alarmList');
function renderAlarms() {
  const now = new Date();
  const rows = ALARMS.map((a, i) => {
    const t = new Date(now.getTime() - (i * 173 + 55) * 1000);
    const hh = String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0');
    const c = a.lv === 'err' ? '#ef4444' : '#f5a524';
    return `<div class="alarm flex items-start gap-2 py-[5px]">
      <span class="mt-[5px] h-1.5 w-1.5 rounded-full shrink-0" style="background:${c}"></span>
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-1.5">
          <span class="num text-[10.5px] text-cy">${a.src}</span>
          <span class="text-[9px] text-mut truncate">${zh(a.zone)}</span>
          <span class="ml-auto num text-[9px] text-mut/70 shrink-0">${hh}</span>
        </div>
        <div class="text-[10px] truncate" style="color:${a.lv === 'err' ? 'rgba(239,68,68,.92)' : 'rgba(245,165,36,.86)'}">${zh(a.msg)}</div>
      </div>
    </div>`;
  });
  alarmList.innerHTML = rows.join('');
  const errN = ALARMS.filter(a => a.lv === 'err').length;
  const el = document.getElementById('alarmCount');
  el.textContent = ALARMS.length + zh(' 条');
  el.style.color = errN ? '#ef4444' : '#f5a524';
}
renderAlarms();

/* UPH 迷你折线 */
const SPARK = [];
for (let i = 0; i < 40; i++) SPARK.push(1150 + Math.sin(i * 0.42) * 55 + Math.random() * 40);
function renderSpark() {
  const W = 260, H = 44;
  const min = Math.min(...SPARK) - 20, max = Math.max(...SPARK) + 20;
  const pts = SPARK.map((v, i) => {
    const x = (i / (SPARK.length - 1)) * W;
    const y = H - ((v - min) / (max - min)) * (H - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  document.getElementById('sparkLine').setAttribute('points', pts.join(' '));
  document.getElementById('sparkFill').setAttribute('points', `0,${H} ` + pts.join(' ') + ` ${W},${H}`);
  document.getElementById('sparkNow').textContent = Math.round(SPARK[SPARK.length - 1]).toLocaleString('en-US').replace(',', ' ') + '/h';
}
renderSpark();

/* =========================================================
   18. 交互：拾取 / 高亮 / 信息卡
   ========================================================= */
const raycaster = new THREE.Raycaster();
const pointer = new THREE.Vector2();
const highlightBox = new THREE.LineSegments(
  new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1)),
  new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.95, toneMapped: false })
);
highlightBox.visible = false;
scene.add(highlightBox);

let hovered = null, selected = null, follow = null;
const infoCard = document.getElementById('infoCard');

function boxOf(rec) {
  if (!rec._box) {
    const b = new THREE.Box3().setFromObject(rec.pick);
    rec._box = { size: b.getSize(new THREE.Vector3()), center: b.getCenter(new THREE.Vector3()) };
  }
  return rec._box;
}
function setHighlight(rec) {
  if (!rec) { highlightBox.visible = false; return; }
  const b = boxOf(rec);
  highlightBox.position.copy(b.center);
  highlightBox.scale.set(b.size.x * 1.04, b.size.y * 1.02, b.size.z * 1.04);
  highlightBox.visible = true;
}

function pickAt(cx, cy) {
  const rect = renderer.domElement.getBoundingClientRect();
  pointer.x = ((cx - rect.left) / rect.width) * 2 - 1;
  pointer.y = -((cy - rect.top) / rect.height) * 2 + 1;
  raycaster.setFromCamera(pointer, camera);
  const hit = raycaster.intersectObjects(PICKABLES, false);
  return hit.length ? hit[0].object.userData.rec : null;
}

function showInfo(rec, m) {
  if (!rec) {
    infoCard.style.opacity = 0;
    infoCard.style.transform = 'translateY(6px)';
    infoCard.style.pointerEvents = 'none';
    return;
  }
  const st = STATUS_TXT[rec.status];
  document.getElementById('icId').textContent = rec.id;
  document.getElementById('icZone').textContent = zh(rec.zone);
  document.getElementById('icName').textContent = zh(rec.name);
  const sEl = document.getElementById('icStatus');
  sEl.textContent = zh(st[0]); sEl.style.color = st[1]; sEl.style.background = st[2];

  const isMachine = rec.kind === 'machine';
  document.getElementById('icCt').textContent = isMachine ? rec.ct + ' s' : '—';
  document.getElementById('icOee').textContent = isMachine ? rec.oee.toFixed(1) + '%' : '—';
  document.getElementById('icYld').textContent = isMachine ? rec.yld.toFixed(1) + '%' : '—';
  document.getElementById('icWo').textContent = zh(rec.wo);

  const bar = document.getElementById('icBar');
  const v = isMachine ? rec.oee : (rec.status === 'ok' ? 88 : 62);
  bar.style.width = Math.min(100, v) + '%';
  bar.style.background = rec.status === 'err' ? '#ef4444' : rec.status === 'warn' ? '#f5a524' : '#2dd4a7';
  document.getElementById('icNote').textContent = zh(
    rec.status === 'ok' ? '运行正常，节拍稳定' : rec.status === 'warn' ? '待机 / 换线，需关注' : '故障停机，等待处理');
  document.getElementById('icUpd').textContent = zh('更新于 ') + new Date().toLocaleTimeString(LANG === 'en' ? 'en-GB' : 'zh-CN', { hour12: false });

  const stageRect = host.getBoundingClientRect();
  let x = m.x - stageRect.left + 18;
  let y = m.y - stageRect.top - 20;
  x = Math.max(8, Math.min(x, stageRect.width - 254));
  y = Math.max(8, Math.min(y, stageRect.height - 190));
  infoCard.style.left = x + 'px';
  infoCard.style.top = y + 'px';
  infoCard.style.opacity = 1;
  infoCard.style.transform = 'translateY(0)';
}

renderer.domElement.style.cursor = 'grab';
renderer.domElement.addEventListener('pointermove', (e) => {
  const rec = pickAt(e.clientX, e.clientY);
  if (rec !== hovered) {
    hovered = rec;
    renderer.domElement.style.cursor = rec ? 'pointer' : 'grab';
    setHighlight(rec || selected);
  }
  const shown = rec || selected;
  if (shown) showInfo(shown, e); else showInfo(null);
});

let downPt = null;
renderer.domElement.addEventListener('pointerdown', (e) => {
  downPt = { x: e.clientX, y: e.clientY };
  if (follow) { follow = null; setViewBtn(null); }
});

renderer.domElement.addEventListener('click', (e) => {
  if (downPt && Math.hypot(e.clientX - downPt.x, e.clientY - downPt.y) > 6) return;
  const rec = pickAt(e.clientX, e.clientY);
  selected = rec;
  setHighlight(rec);
  if (rec) showInfo(rec, e); else showInfo(null);
});

/* =========================================================
   19. 视角
   ========================================================= */
let tween = null;
function easeInOut(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }

function aspectScale() {
  const a = host.clientWidth / Math.max(1, host.clientHeight);
  return Math.max(1, Math.min(1.6, 1.12 / Math.max(0.5, a)));
}

function flyToWorld(px, py, pz, tx, ty, tz, dur = 1200) {
  tween = {
    t0: performance.now(), dur,
    p0: camera.position.clone(),
    p1: new THREE.Vector3(px, py, pz),
    q0: controls.target.clone(),
    q1: new THREE.Vector3(tx, ty, tz)
  };
}

/* 基础机位（世界坐标） */
const VIEWS = {
  overview: { pos: [67, 192, 117], target: [0, 0, 2], label: 'CAM · OVERVIEW', k: 1.0 },
  top: { pos: [0, 190, 0.6], target: [0, 0, 0], label: 'CAM · TOP', k: 1.0 },
  smt: { pos: [-34, 26, 22], target: [-40, 1, -28], label: 'CAM · SMT LINE', k: 0.95 },
  storage: { pos: [-6, 34, 44], target: [-6, 0, 2], label: 'CAM · STORAGE', k: 0.95 }
};

function setViewBtn(name) {
  document.querySelectorAll('.btn-view').forEach(b => {
    b.classList.toggle('on', b.dataset.view === name);
    b.classList.toggle('text-mut', b.dataset.view !== name);
  });
}

function applyView(name) {
  const v = VIEWS[name];
  const s = v.k * aspectScale();
  const p = new THREE.Vector3(v.pos[0] - v.target[0], v.pos[1] - v.target[1], v.pos[2] - v.target[2]).multiplyScalar(s).add(new THREE.Vector3(...v.target));
  flyToWorld(p.x, p.y, p.z, v.target[0], v.target[1], v.target[2]);
  document.getElementById('camInfo').textContent = v.label;
  setViewBtn(name);
  document.querySelectorAll('#zoneNav .navitem').forEach(n => n.classList.remove('on'));
}

document.querySelectorAll('.btn-view').forEach(b => {
  b.onclick = () => {
    const name = b.dataset.view;
    if (name === 'agv') {
      tween = null;
      follow = AGVS[0];
      setViewBtn('agv');
      document.getElementById('camInfo').textContent = 'CAM · FOLLOW AGV-01';
      document.querySelectorAll('#zoneNav .navitem').forEach(n => n.classList.remove('on'));
      return;
    }
    follow = null;
    applyView(name);
  };
});

/* =========================================================
   20. 数据刷新
   ========================================================= */
function updateData() {
  /* 设备指标轻微抖动 */
  const n = 6 + Math.floor(Math.random() * 6);
  for (let i = 0; i < n; i++) {
    const r = MACHINES[Math.floor(Math.random() * MACHINES.length)];
    if (!r) continue;
    r.oee = Math.max(58, Math.min(96, r.oee + (Math.random() - 0.5) * 1.8));
    r.yld = Math.max(94, Math.min(99.8, r.yld + (Math.random() - 0.5) * 0.3));
    r.ct = Math.max(8, r.ct + (Math.random() - 0.5) * 0.6);
  }

  /* 线体 WIP（线体上可见料数 × 全流程在制系数 ≈ 全厂在制品） */
  let wipRaw = 0;
  LINES.forEach(l => {
    l.wip = Math.max(4, Math.round(l.wipBase + Math.sin(performance.now() / 4200 + l.wipBase) * 4));
    wipRaw += l.wip;
  });
  const wipTotal = Math.round(wipRaw * 5.6) + 12;
  LINE_STATUS.forEach((l, i) => {
    const line = LINES.find(x => x.id === l.id);
    const wip = line ? line.wip : 0;
    document.getElementById('lw' + i).textContent = String(wip).padStart(2, '0');
    const bad = RECS.some(r => r.zone === l.zone && r.status === 'err');
    const warn = RECS.some(r => r.zone === l.zone && r.status === 'warn');
    const st = bad ? 'err' : warn ? 'warn' : 'ok';
    document.getElementById('ld' + i).style.background = st === 'err' ? '#ef4444' : st === 'warn' ? '#f5a524' : '#2dd4a7';
    document.getElementById('ls' + i).textContent = zh(st === 'err' ? '停机' : st === 'warn' ? '待机' : '运行');
    document.getElementById('ls' + i).style.color = st === 'err' ? '#ef4444' : st === 'warn' ? '#f5a524' : '#22d3ee';
  });

  /* 综合 KPI */
  const errN = RECS.filter(r => r.status === 'err').length;
  const warnN = RECS.filter(r => r.status === 'warn').length;
  const oee = Math.max(62, Math.min(93, 84.2 - errN * 3.4 - warnN * 0.8 + (Math.random() - 0.5) * 0.9));
  const uph = Math.round(1240 + (oee - 82.4) * 12 + (Math.random() - 0.5) * 18);
  const yld = 98.6 - errN * 0.5 + (Math.random() - 0.5) * 0.2;
  const ach = Math.max(60, Math.min(99, 91.4 + (Math.random() - 0.5) * 0.8));
  const util = Math.max(60, Math.min(99, 88.2 - errN * 2.2 + (Math.random() - 0.5) * 0.6));

  document.getElementById('oeeVal').textContent = oee.toFixed(1);
  document.getElementById('oeeRing').style.setProperty('--deg', Math.round((oee / 100) * 360) + 'deg');
  document.getElementById('kUph').textContent = uph.toLocaleString('en-US').replace(',', ' ');
  document.getElementById('bUph').style.width = Math.min(100, (uph / 1500) * 100) + '%';
  document.getElementById('kYld').textContent = yld.toFixed(1) + '%';
  document.getElementById('bYld').style.width = yld + '%';
  document.getElementById('kAch').textContent = ach.toFixed(1) + '%';
  document.getElementById('bAch').style.width = ach + '%';
  document.getElementById('kWip').innerHTML = wipTotal + '<span class="text-[9px] text-mut ml-0.5">pcs</span>';
  document.getElementById('kUtil').innerHTML = util.toFixed(1) + '<span class="text-[9px] text-mut ml-0.5">%</span>';
  document.getElementById('kFpy').innerHTML = (yld - 2.5).toFixed(1) + '<span class="text-[9px] text-mut ml-0.5">%</span>';
  document.getElementById('kDown').innerHTML = Math.round(42 + errN * 18) + '<span class="text-[9px] text-mut ml-0.5">min</span>';

  document.getElementById('kpiOnline').textContent = util.toFixed(1) + '%';
  document.getElementById('kpiWip').textContent = wipTotal;
  document.getElementById('kpiAch').textContent = ach.toFixed(1) + '%';
  document.getElementById('hdrOut').textContent = (6842 + Math.round((Date.now() / 1000) % 300)).toLocaleString('en-US').replace(',', ' ');

  SPARK.push(uph);
  if (SPARK.length > 40) SPARK.shift();
  renderSpark();

  /* 告警列表轻微轮转 */
  if (Math.random() > 0.55) {
    ALARMS.push(ALARMS.shift());
    renderAlarms();
  }

  if (selected) showInfo(selected, lastMouse);
  else if (hovered) showInfo(hovered, lastMouse);
}

let lastMouse = { x: 0, y: 0 };
renderer.domElement.addEventListener('pointermove', (e) => { lastMouse = { x: e.clientX, y: e.clientY }; });

setInterval(updateData, 2500);
updateData();

/* =========================================================
   21. 渲染循环
   ========================================================= */
const clockEl = document.getElementById('clock');
const dateEl = document.getElementById('dateline');
const v3 = new THREE.Vector3();
const tmpV = new THREE.Vector3();

function tickClock() {
  const d = new Date();
  clockEl.textContent = d.toLocaleTimeString(LANG === 'en' ? 'en-GB' : 'zh-CN', { hour12: false });
  const wd = ['日', '一', '二', '三', '四', '五', '六'][d.getDay()];
  dateEl.textContent = zh(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} 星期${wd}`);
}
tickClock();
setInterval(tickClock, 1000);

function updateLabels() {
  const W = host.clientWidth, H = host.clientHeight;
  const dist = camera.position.distanceTo(controls.target);

  for (const r of RECS) {
    r.anchor.getWorldPosition(r.labelPos);
    const camDist = camera.position.distanceTo(r.labelPos);
    v3.copy(r.labelPos).project(camera);
    const onScreen = v3.z < 1 && Math.abs(v3.x) < 1.15 && Math.abs(v3.y) < 1.15;
    const isFocus = (r === hovered || r === selected);

    let show = r.kind === 'machine'
      ? (onScreen && camDist < 145)
      : (onScreen && camDist < 265);
    if (!show && r.status !== 'ok') show = onScreen && camDist < 320;
    if (r.kind === 'room' && camDist > 150 && !isFocus) show = false;

    const x = (v3.x * 0.5 + 0.5) * W;
    const y = (-v3.y * 0.5 + 0.5) * H;

    const detail = isFocus || (camDist < 52 && r.kind === 'machine');
    let dTxt = '';
    if (detail) {
      dTxt = r.kind === 'machine'
        ? `CT ${r.ct.toFixed(0)}s · OEE ${r.oee.toFixed(0)}%`
        : (r.wo || '');
    }
    const sig = r.id + '|' + r.status + '|' + dTxt;
    if (sig !== r._sig) {
      r._sig = sig;
      r.elId.textContent = zh(r.id);
      r.elId.style.color = r.status === 'ok' ? '#dff3ff' : r.status === 'warn' ? '#f5a524' : '#ef4444';
      r.elD.style.display = dTxt ? 'block' : 'none';
      r.elD.textContent = zh(dTxt);
      r.elIn.style.borderColor = r.status === 'ok' ? 'rgba(29,74,104,.85)' : (r.status === 'warn' ? '#f5a524' : '#ef4444');
    }
    r.el.classList.toggle('lbl-hl', isFocus);
    r.el.style.transform = `translate(-50%,-100%) translate3d(${x.toFixed(1)}px,${y.toFixed(1)}px,0)`;
    r.el.style.opacity = show ? (isFocus ? 1 : 0.88) : 0;
    r.el.style.zIndex = isFocus ? 40 : 10;
  }

  for (const z of zoneEls) {
    z.anchor.getWorldPosition(tmpV);
    v3.copy(tmpV).project(camera);
    const x = (v3.x * 0.5 + 0.5) * W;
    const y = (-v3.y * 0.5 + 0.5) * H;
    z.el.style.transform = `translate(-50%,-100%) translate3d(${x.toFixed(1)}px,${y.toFixed(1)}px,0)`;
    z.el.style.opacity = v3.z < 1 ? 0.8 : 0;
  }
}

function stepAGVs(dt, now) {
  /* 同路径避让：后车减速 */
  for (let i = 0; i < AGVS.length; i++) {
    const a = AGVS[i];
    let target = a.speed;
    for (let j = 0; j < AGVS.length; j++) {
      if (i === j) continue;
      const b = AGVS[j];
      if (a.path !== b.path) continue;
      let gap = b.s - a.s;
      const total = a.path.total;
      gap = ((gap % total) + total) % total;
      if (gap < 4.2) target = Math.max(0.15, a.speed * (gap / 4.2));
    }
    a.cur += (target - a.cur) * Math.min(1, dt * 4);
    a.s += a.cur * dt;

    const p = a.path.at(a.s);
    a.group.position.set(p.x, 0, p.z);
    const targetHeading = Math.atan2(-p.dz, p.dx);
    let diff = targetHeading - a.heading;
    while (diff > Math.PI) diff -= Math.PI * 2;
    while (diff < -Math.PI) diff += Math.PI * 2;
    a.heading += diff * Math.min(1, dt * 5.5);
    a.group.rotation.y = a.heading;

    const blink = 0.5 + 0.5 * Math.sin(now / 220 + i);
    a.beacon.scale.setScalar(0.85 + blink * 0.4);
  }
}

function stepItems(dt) {
  for (const line of LINES) {
    for (const it of line.items) {
      it.s += line.speed * dt;
      const p = line.path.at(it.s);
      it.mesh.position.set(p.x, 0.96, p.z);
      it.mesh.rotation.y = Math.atan2(-p.dz, p.dx);
    }
  }
  for (const b of BELTS) b.t.offset.x -= b.speed * dt * 0.9;
}

function updateTowers(t) {
  for (const tw of TOWERS) {
    const idx = tw.status === 'ok' ? 0 : tw.status === 'warn' ? 1 : 2;
    for (let i = 0; i < 3; i++) {
      const m = tw.mats[i];
      if (i !== idx) { m.opacity = 0.09; continue; }
      if (tw.status === 'ok') m.opacity = 0.5 + 0.5 * (0.5 + 0.5 * Math.sin(t * 1.9 + tw.phase));
      else if (tw.status === 'warn') m.opacity = (Math.sin(t * 2.6 + tw.phase) > 0 ? 1 : 0.16);
      else m.opacity = (Math.sin(t * 9 + tw.phase) > 0 ? 1 : 0.14);
    }
  }
}

let last = performance.now();
function animate(now) {
  requestAnimationFrame(animate);
  const dt = Math.min(0.05, (now - last) / 1000);
  last = now;

  if (tween) {
    const t = Math.min(1, (now - tween.t0) / tween.dur);
    const e = easeInOut(t);
    camera.position.lerpVectors(tween.p0, tween.p1, e);
    controls.target.lerpVectors(tween.q0, tween.q1, e);
    if (t >= 1) tween = null;
  }

  if (follow) {
    const p = follow.group.position;
    const desired = new THREE.Vector3(
      p.x - Math.cos(follow.heading) * 10,
      6.4,
      p.z + Math.sin(follow.heading) * 10
    );
    camera.position.lerp(desired, 0.055);
    controls.target.lerp(new THREE.Vector3(p.x, 1.0, p.z), 0.12);
  }

  controls.update();
  stepItems(dt);
  stepAGVs(dt, now);
  updateTowers(now / 1000);
  updateLabels();
  renderer.render(scene, camera);
}
scene.updateMatrixWorld(true);
requestAnimationFrame(animate);

/* =========================================================
   22. 自适应
   ========================================================= */
function onResize() {
  const w = host.clientWidth, h = host.clientHeight;
  if (!w || !h) return;
  camera.aspect = w / h;
  camera.updateProjectionMatrix();
  renderer.setSize(w, h);
}
window.addEventListener('resize', onResize);
new ResizeObserver(onResize).observe(host);
onResize();

/* 初始机位按视口比例自适应 */
(function initCam() {
  const v = VIEWS.overview;
  const s = v.k * aspectScale();
  const p = new THREE.Vector3(
    (v.pos[0] - v.target[0]) * s + v.target[0],
    (v.pos[1] - v.target[1]) * s + v.target[1],
    (v.pos[2] - v.target[2]) * s + v.target[2]
  );
  camera.position.copy(p);
  controls.target.set(v.target[0], v.target[1], v.target[2]);
  controls.update();
})();

/* 一次性翻译静态 DOM（顶栏/面板/按钮/图例/初始列表） */
translateAll();
