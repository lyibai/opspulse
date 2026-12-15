import { SITE, LANG, makeZh, pick as pickF, esc, cityNow, hmAgo, wireHeader, translateAll as translateDom, onLive, overlay,
  alarmsNow, devsOf, kpi, LIVE, liveStatus, liveNum } from './runtime.js';
const ENV_OBJ = (devsOf('env')[0] || {}).obj || '';
import { applyTheme3D } from './theme3d.js';
const THREE = window.THREEX;
const { OrbitControls } = window.THREEX;

/* ============ 中英双语 (i18n) ============ */
const ZH2EN = {
"拖拽旋转 · 滚轮缩放 · 右键平移 · 点击设备查看详情": "Drag rotate · Scroll zoom · Right-drag pan · Click device for details",
"布里斯班总部 · 实时运行态势": "Brisbane HQ · Live Operations",
"弱电机房 · 冷通道温度场": "ELV Room · Cold Aisle Heat Map",
"指标接近阈值，建议关注": "Near threshold, monitor",
"已超阈值，请立即处理": "Over threshold, act now",
"UPS 和蓄电池室": "UPS & Battery",
"温湿度 / 漏水": "Temp/RH · Leak",
"布里斯班总部": "Brisbane HQ",
"数据中心机房": "Data Center Hall",
"在用 U 位": "Used U Slots",
"月均 PUE": "Avg PUE",
"UPS 主机": "UPS Unit",
"总功率 kW": "Total kW",
"暂无活动告警": "No active alarms",
"各项指标正常": "All metrics normal",
"机柜在线率": "Rack Uptime",
"UPS 室": "UPS Room",
"U 位占用": "U Usage",
"IT 负载": "IT Load",
"冷通道封闭": "Cold Aisle",
"强弱电分离": "Power/Data Split",
"可用性 %": "Availability %",
"冷通道 ℃": "Cold ℃",
"热通道 ℃": "Hot ℃",
"% 超阈值": "% over limit",
"回风温度 ": "Return Temp ",
"系统在线": "System Online",
"采集周期": "Poll Interval",
"分区导航": "Zone Nav",
"空间概览": "Overview",
"建筑面积": "Floor Area",
"机柜总数": "Total Racks",
"基础设施": "Infrastructure",
"架空地板": "Raised Floor",
"设计层高": "Clear Height",
"弱电机房": "ELV Room",
"功率负载": "Power Load",
"实时功率": "Live Power",
"运行正常": "Operating Normally",
"实时告警": "Live Alarms",
"环境指标": "Environment",
"能耗效率": "Energy",
"制冷能耗": "Cooling",
"精密空调": "Precision AC",
"双机并联": "Parallel Redundant",
"蓄电池组": "Battery Bank",
"动环监测": "Env Monitor",
"机房温度": "Room Temp",
"相对湿度": "Humidity",
"均温 ℃": "Avg ℃",
"湿度 %": "RH %",
"℃ 超限": "℃ exceeded",
"℃ 偏高": "℃ high",
"% 偏高": "% high",
"更新于 ": "Updated ",
"打开方式": "",
"建筑层": "Floor",
"布线间": "Cabling",
"运维区": "Operations",
"总功率": "Total Power",
"节能率": "Savings",
"列头柜": "Rack PDU",
"敷设中": "Installing",
"负载 ": "Load ",
"温度 ": "Temp ",
"星期一": "Monday",
"星期二": "Tuesday",
"星期三": "Wednesday",
"星期四": "Thursday",
"星期五": "Friday",
"星期六": "Saturday",
"星期日": "Sunday",
"点位": "Data Points",
"室外": "Outdoor",
"市电": "Mains",
"柴发": "Generator",
"待机": "Standby",
"俯视": "Top",
"透视": "Iso",
"漫游": "Walk",
"正常": "Normal",
"告警": "Alarm",
"异常": "Critical",
"离线": "Offline",
"温度": "Temp",
"运行": "Running",
"浮充": "Float",
"密闭": "Sealed",
"桥架": "Cable Tray",
" 条": "",
"星期": "",
"节": "cells",
"列": "rows",
"台": ""
};
function tr(s){ return LANG === 'en' ? (ZH2EN[s] !== undefined ? ZH2EN[s] : s) : s; }
const zh = makeZh(ZH2EN);
function translateAll() { translateDom(zh); }
const SITE_TITLE = wireHeader(zh);
const M = (d, k, v) => (d && d.metrics && d.metrics[k] != null ? d.metrics[k] : v);
const ROWS = {};
devsOf('rack_row').forEach((d) => { ROWS[(d.row || d.id || '').charAt(0).toUpperCase()] = d; });
const rowCount = (row, def, max) => Math.max(0, Math.min(max, Math.round(+M(ROWS[row], 'racks', def))));
/* individual racks linked to monitored objects: devices of kind "rack" whose id matches a rack (e.g. C03) */
const RACK_LINK = {};
devsOf('rack').forEach((d) => { RACK_LINK[d.id] = d; });

/* =========================================================
   0. 基础常量 —— 依据 CAD 平面图 1:1 建模（单位：米）
   平面：22.0 × 14.3，X 向右，Z 向下（平面图纵向）
   分区：布线间(0-8.4) / 弱电机房(8.4-16.44) / UPS室(16.44-22)
   ========================================================= */
const PLAN_W = 22.0, PLAN_D = 14.3;
const X_A = 8.4, X_B = 16.44;      // 两道竖向隔墙
const Z_SPLIT = 6.0;               // 布线间与运维区隔墙
const CX = -PLAN_W / 2, CZ = -PLAN_D / 2;

const COL = {
  ok: 0x34d399, warn: 0xfbbf24, err: 0xf87171, off: 0x5b7285,
  cy: 0x22d3ee, cy2: 0x38bdf8
};

/* =========================================================
   1. 渲染器 / 场景 / 相机
   ========================================================= */
const host = document.getElementById('stage');
let renderer;
try {
  renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: 'high-performance' });
} catch (err) {
  host.innerHTML = '<div style="position:absolute;inset:0;display:grid;place-items:center;text-align:center;color:#6d8aa3;font-size:12px;letter-spacing:.15em;line-height:2">' +
    '<div><div style="color:#22d3ee;font-size:14px;margin-bottom:6px">3D 场景需要 WebGL 支持</div>' +
    '当前浏览器未启用硬件加速，请开启后刷新页面<br>Chrome 设置 → 系统 → 使用图形加速</div></div>';
  throw err;
}
renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
renderer.setSize(host.clientWidth, host.clientHeight);
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = THREE.PCFSoftShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.05;
renderer.outputColorSpace = THREE.SRGBColorSpace;
host.appendChild(renderer.domElement);

const scene = new THREE.Scene();
scene.background = new THREE.Color(0x050a11);
scene.fog = new THREE.FogExp2(0x050a11, 0.0125);

const camera = new THREE.PerspectiveCamera(40, host.clientWidth / host.clientHeight, 0.1, 400);
camera.position.set(21.5, 23, 27.8);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.075;
controls.minDistance = 5;
controls.maxDistance = 62;
controls.maxPolarAngle = Math.PI * 0.495;
controls.target.set(0, -1.0, 0);
controls.update();

/* 环境反射：让金属机柜有质感 */
try {
  const { RoomEnvironment } = await import("three/addons/environments/RoomEnvironment.js");
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.35;
} catch (e) { /* 忽略：无环境贴图也能正常渲染 */ }

/* =========================================================
   2. 灯光
   ========================================================= */
scene.add(new THREE.AmbientLight(0x9fc6e0, 0.42));
const hemi = new THREE.HemisphereLight(0x63a9d6, 0x04070b, 0.55);
scene.add(hemi);

const key = new THREE.DirectionalLight(0xd6efff, 1.45);
key.position.set(14, 26, 16);
key.castShadow = true;
key.shadow.mapSize.set(2048, 2048);
key.shadow.camera.left = -18; key.shadow.camera.right = 18;
key.shadow.camera.top = 18; key.shadow.camera.bottom = -18;
key.shadow.camera.near = 1; key.shadow.camera.far = 70;
key.shadow.bias = -0.0008;
key.shadow.normalBias = 0.02;
scene.add(key);

const fill = new THREE.DirectionalLight(0x2f7fa8, 0.55);
fill.position.set(-16, 12, -12);
scene.add(fill);

const aisleLight = new THREE.PointLight(0x22d3ee, 22, 16, 2);
aisleLight.position.set(-0.6, 3.1, 0.6);
scene.add(aisleLight);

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

/* 架空地板：600×600 方块 + 缝隙 */
function floorTexture() {
  const [c, g] = cvs(256, 256);
  g.fillStyle = '#0a131c'; g.fillRect(0, 0, 256, 256);
  for (let i = 0; i < 2; i++) for (let j = 0; j < 2; j++) {
    g.fillStyle = (i + j) % 2 ? '#0d1a25' : '#0b1620';
    g.fillRect(i * 128 + 2, j * 128 + 2, 124, 124);
    g.strokeStyle = 'rgba(34,211,238,0.10)';
    g.lineWidth = 1;
    g.strokeRect(i * 128 + 2.5, j * 128 + 2.5, 123, 123);
  }
  g.strokeStyle = 'rgba(56,189,248,0.30)';
  g.lineWidth = 2;
  g.strokeRect(0, 0, 256, 256);
  return tex(c, PLAN_W / 1.2, PLAN_D / 1.2);
}

/* 机柜前门：穿孔冷通道门板 */
function ventTexture() {
  const [c, g] = cvs(128, 256);
  const grd = g.createLinearGradient(0, 0, 128, 0);
  grd.addColorStop(0, '#121b24'); grd.addColorStop(0.5, '#1b2833'); grd.addColorStop(1, '#0d151d');
  g.fillStyle = grd; g.fillRect(0, 0, 128, 256);
  for (let y = 8; y < 250; y += 7) {
    g.fillStyle = 'rgba(4,9,14,0.85)';
    g.fillRect(14, y, 100, 3);
    g.fillStyle = 'rgba(90,150,185,0.16)';
    g.fillRect(14, y + 3, 100, 1);
  }
  g.strokeStyle = 'rgba(120,190,220,0.28)'; g.lineWidth = 2;
  g.strokeRect(3, 3, 122, 250);
  g.fillStyle = 'rgba(34,211,238,0.30)';
  g.fillRect(58, 12, 12, 4);
  return tex(c);
}

/* 斜线填充（走线区 / 架空地板区） */
function hatchTexture() {
  const [c, g] = cvs(128, 128);
  g.clearRect(0, 0, 128, 128);
  g.strokeStyle = 'rgba(34,211,238,0.30)';
  g.lineWidth = 1.6;
  for (let i = -128; i < 256; i += 16) {
    g.beginPath(); g.moveTo(i, 0); g.lineTo(i + 128, 128); g.stroke();
  }
  g.strokeStyle = 'rgba(34,211,238,0.55)'; g.lineWidth = 2;
  g.strokeRect(0, 0, 128, 128);
  return tex(c, 6, 10);
}

/* 大屏内容 */
function screenTexture(kind) {
  const [c, g] = cvs(1024, 576);
  g.fillStyle = '#04121c'; g.fillRect(0, 0, 1024, 576);
  const grd = g.createLinearGradient(0, 0, 1024, 576);
  grd.addColorStop(0, 'rgba(34,211,238,0.10)');
  grd.addColorStop(1, 'rgba(34,211,238,0)');
  g.fillStyle = grd; g.fillRect(0, 0, 1024, 576);

  g.fillStyle = 'rgba(34,211,238,0.95)';
  g.font = 'bold 26px sans-serif';
  g.fillText(kind === 'a' ? tr('布里斯班总部 · 实时运行态势') : tr('弱电机房 · 冷通道温度场'), 36, 54);
  g.strokeStyle = 'rgba(34,211,238,0.35)'; g.lineWidth = 1.5;
  g.beginPath(); g.moveTo(36, 74); g.lineTo(988, 74); g.stroke();

  // KPI
  const kpis = kind === 'a' ? ['1.42', '462', '24.6', '99.98'] : ['24.6', '21.8', '48%', '0'];
  const labs = kind === 'a' ? ['PUE', tr('总功率 kW'), tr('均温 ℃'), tr('可用性 %')] : [tr('冷通道 ℃'), tr('热通道 ℃'), tr('湿度 %'), tr('告警')];
  kpis.forEach((v, i) => {
    const x = 36 + i * 240;
    g.fillStyle = 'rgba(34,211,238,0.06)';
    g.fillRect(x, 92, 212, 84);
    g.strokeStyle = 'rgba(34,211,238,0.28)'; g.strokeRect(x + 0.5, 92.5, 211, 83);
    g.fillStyle = '#dff3ff'; g.font = 'bold 38px sans-serif';
    g.fillText(v, x + 16, 146);
    g.fillStyle = 'rgba(140,180,205,0.9)'; g.font = '17px sans-serif';
    g.fillText(labs[i], x + 16, 166);
  });

  // 折线
  g.strokeStyle = 'rgba(52,211,153,0.95)'; g.lineWidth = 3;
  g.beginPath();
  for (let i = 0; i <= 48; i++) {
    const x = 36 + i * 19.8;
    const y = 400 + Math.sin(i * 0.45) * 34 + Math.cos(i * 0.17) * 20;
    i ? g.lineTo(x, y) : g.moveTo(x, y);
  }
  g.stroke();
  g.strokeStyle = 'rgba(56,189,248,0.85)'; g.lineWidth = 2;
  g.beginPath();
  for (let i = 0; i <= 48; i++) {
    const x = 36 + i * 19.8;
    const y = 440 + Math.sin(i * 0.32 + 1.4) * 26;
    i ? g.lineTo(x, y) : g.moveTo(x, y);
  }
  g.stroke();

  // 柱状
  for (let i = 0; i < 24; i++) {
    const h = 24 + ((Math.sin(i * 1.7) + 1) / 2) * 96;
    g.fillStyle = `rgba(56,189,248,${0.25 + (h / 140) * 0.55})`;
    g.fillRect(700 + i * 12, 540 - h, 8, h);
  }
  g.strokeStyle = 'rgba(34,211,238,0.18)';
  g.beginPath(); g.moveTo(690, 200); g.lineTo(690, 546); g.stroke();
  return tex(c);
}

/* =========================================================
   4. 通用材质
   ========================================================= */
const MAT = {
  floor: new THREE.MeshStandardMaterial({
    map: floorTexture(), roughness: 0.82, metalness: 0.18,
    emissive: 0x0a1c28, emissiveIntensity: 0.55, color: 0xffffff
  }),
  rackBody: new THREE.MeshStandardMaterial({
    color: 0x222d38, roughness: 0.4, metalness: 0.62,
    emissive: 0x0a131b, emissiveIntensity: 1
  }),
  rackDoor: new THREE.MeshStandardMaterial({ map: ventTexture(), color: 0xbfd6e2, roughness: 0.5, metalness: 0.7 }),
  rackTop: new THREE.MeshStandardMaterial({ color: 0x2b3a47, roughness: 0.35, metalness: 0.85 }),
  frame: new THREE.MeshStandardMaterial({ color: 0x2a4a60, roughness: 0.45, metalness: 0.6 }),
  wall: new THREE.MeshStandardMaterial({
    color: 0x14344a, roughness: 0.35, metalness: 0.1,
    transparent: true, opacity: 0.34, side: THREE.DoubleSide
  }),
  wallCap: new THREE.MeshBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.85, toneMapped: false }),
  metal: new THREE.MeshStandardMaterial({ color: 0x22303b, roughness: 0.4, metalness: 0.8 }),
  white: new THREE.MeshStandardMaterial({ color: 0x8fa8b8, roughness: 0.55, metalness: 0.35 }),
  desk: new THREE.MeshStandardMaterial({ color: 0x1d2a34, roughness: 0.55, metalness: 0.45 }),
  hatch: new THREE.MeshBasicMaterial({ map: hatchTexture(), transparent: true, opacity: 0.9, depthWrite: false, toneMapped: false })
};

const world = new THREE.Group();
world.position.set(CX, 0, CZ);
scene.add(world);

const pickables = [];
const racks = [];

/* =========================================================
   5. 地面 / 分区
   ========================================================= */
const floor = new THREE.Mesh(new THREE.PlaneGeometry(PLAN_W, PLAN_D), MAT.floor);
floor.rotation.x = -Math.PI / 2;
floor.position.set(PLAN_W / 2, 0, PLAN_D / 2);
floor.receiveShadow = true;
world.add(floor);

/* 建筑底板（外扩一圈，做出"浮在暗场上的模型"感） */
const basePlate = new THREE.Mesh(
  new THREE.BoxGeometry(PLAN_W + 2.4, 0.28, PLAN_D + 2.4),
  new THREE.MeshStandardMaterial({ color: 0x0a141d, roughness: 0.7, metalness: 0.5 })
);
basePlate.position.set(PLAN_W / 2, -0.15, PLAN_D / 2);
basePlate.receiveShadow = true;
world.add(basePlate);

/* 地面网格（发光细线，按平面尺寸精确铺设） */
(function buildGrid() {
  const pts = [];
  for (let x = 0; x <= PLAN_W + 0.001; x += 1.1) pts.push(x, 0.012, 0, x, 0.012, PLAN_D);
  for (let z = 0; z <= PLAN_D + 0.001; z += 1.1) pts.push(0, 0.012, z, PLAN_W, 0.012, z);
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
  const gridLines = new THREE.LineSegments(g, new THREE.LineBasicMaterial({
    color: 0x1e5a78, transparent: true, opacity: 0.55, toneMapped: false
  }));
  world.add(gridLines);
})();

/* 分区地面描边 */
function zoneOutline(x0, z0, x1, z1, color, op) {
  const pts = [
    new THREE.Vector3(x0, 0.02, z0), new THREE.Vector3(x1, 0.02, z0),
    new THREE.Vector3(x1, 0.02, z1), new THREE.Vector3(x0, 0.02, z1),
    new THREE.Vector3(x0, 0.02, z0)
  ];
  const g = new THREE.BufferGeometry().setFromPoints(pts);
  return new THREE.Line(g, new THREE.LineBasicMaterial({ color, transparent: true, opacity: op, toneMapped: false }));
}
world.add(zoneOutline(0.06, 0.06, X_A - 0.06, Z_SPLIT - 0.06, COL.cy, 0.5));
world.add(zoneOutline(0.06, Z_SPLIT + 0.06, X_A - 0.06, PLAN_D - 0.06, COL.cy, 0.5));
world.add(zoneOutline(X_A + 0.06, 0.06, X_B - 0.06, PLAN_D - 0.06, COL.cy2, 0.5));
world.add(zoneOutline(X_B + 0.06, 0.06, PLAN_W - 0.06, PLAN_D - 0.06, COL.cy, 0.5));

/* =========================================================
   6. 墙体（半透明矮墙 + 发光压顶）
   ========================================================= */
const WALL_H = 1.5, INNER_H = 1.15, T = 0.1;

function wallSeg(x, z, w, d, h, mat = MAT.wall) {
  const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), mat);
  m.position.set(x + w / 2, h / 2, z + d / 2);
  m.castShadow = false; m.receiveShadow = true;
  world.add(m);
  const cap = new THREE.Mesh(new THREE.BoxGeometry(w, 0.035, d), MAT.wallCap);
  cap.position.set(x + w / 2, h + 0.018, z + d / 2);
  world.add(cap);
  return m;
}
/* 沿 Z 方向的墙（x 固定），gaps: [[z0,z1],...] */
function wallAlongZ(x, z0, z1, h, gaps = []) {
  let cur = z0;
  gaps.sort((a, b) => a[0] - b[0]);
  for (const [g0, g1] of gaps) {
    if (g0 > cur) wallSeg(x - T / 2, cur, T, g0 - cur, h);
    // 门洞门槛
    const sill = new THREE.Mesh(new THREE.BoxGeometry(T * 1.1, 0.02, g1 - g0),
      new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.45, toneMapped: false }));
    sill.position.set(x, 0.03, (g0 + g1) / 2);
    world.add(sill);
    cur = g1;
  }
  if (cur < z1) wallSeg(x - T / 2, cur, T, z1 - cur, h);
}
/* 沿 X 方向的墙（z 固定） */
function wallAlongX(z, x0, x1, h, gaps = []) {
  let cur = x0;
  gaps.sort((a, b) => a[0] - b[0]);
  for (const [g0, g1] of gaps) {
    if (g0 > cur) wallSeg(cur, z - T / 2, g0 - cur, T, h);
    const sill = new THREE.Mesh(new THREE.BoxGeometry(g1 - g0, 0.02, T * 1.1),
      new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.45, toneMapped: false }));
    sill.position.set((g0 + g1) / 2, 0.03, z);
    world.add(sill);
    cur = g1;
  }
  if (cur < x1) wallSeg(cur, z - T / 2, x1 - cur, T, h);
}

// 外墙
wallAlongX(0, 0, PLAN_W, WALL_H);
wallAlongX(PLAN_D, 0, PLAN_W, WALL_H, [[0.6, 2.3], [19.0, 21.2]]);   // 左下 GM1524 / 右下 GM1524
wallAlongZ(0, 0, PLAN_D, WALL_H);
wallAlongZ(PLAN_W, 0, PLAN_D, WALL_H);
// 内墙
wallAlongZ(X_A, 0, PLAN_D, INNER_H, [[6.15, 7.25]]);                  // 运维区 ↔ 弱电机房
wallAlongX(Z_SPLIT, 0, X_A, INNER_H);                                 // 布线间 ↔ 运维区
wallAlongZ(X_B, 0, PLAN_D, INNER_H, [[0.3, 1.4]]);                    // 弱电机房 ↔ UPS 室

/* 门扇（示意，打开状态） */
function doorLeaf(x, z, w, rotY, h = 2.05) {
  const g = new THREE.Group();
  const leaf = new THREE.Mesh(new THREE.BoxGeometry(w, h, 0.045),
    new THREE.MeshStandardMaterial({ color: 0x1c3547, roughness: 0.5, metalness: 0.5, transparent: true, opacity: 0.85 }));
  leaf.position.set(w / 2, h / 2, 0);
  const edge = new THREE.Mesh(new THREE.BoxGeometry(w, 0.03, 0.05),
    new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.7, toneMapped: false }));
  edge.position.set(w / 2, h, 0);
  g.add(leaf, edge);
  g.position.set(x, 0, z);
  g.rotation.y = rotY;
  world.add(g);
}
doorLeaf(2.3, PLAN_D - 0.06, 1.7, Math.PI / 2.6);
doorLeaf(19.0, PLAN_D - 0.06, 1.1, -Math.PI / 2.8);
doorLeaf(21.2, PLAN_D - 0.06, 1.1, Math.PI - Math.PI / 2.8);
doorLeaf(X_A + 0.06, 6.15, 1.1, Math.PI / 2.6);
doorLeaf(X_B + 0.06, 0.3, 1.1, -Math.PI / 3.1);

/* =========================================================
   7. 机柜（参数化）
   ========================================================= */
const RACK_W = 0.6, RACK_D = 1.2, RACK_H = 2.0;
const boxGeo = new THREE.BoxGeometry(1, 1, 1);
const ledGeo = new THREE.PlaneGeometry(1, 1);

let seed = 20261210;
function rnd() { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; }
function pick(arr) { return arr[Math.floor(rnd() * arr.length)]; }

const LED_MATS = {};
function ledMat(color) {
  const k = color.toString(16);
  if (!LED_MATS[k]) LED_MATS[k] = new THREE.MeshBasicMaterial({ color, toneMapped: false });
  return LED_MATS[k];
}

function buildRack(cfg) {
  const { id, x, z, rotY = 0, zone, w = RACK_W, d = RACK_D, h = RACK_H, dx = 0, dy = 0 } = cfg;
  const g = new THREE.Group();

  // 柜体
  const body = new THREE.Mesh(boxGeo, MAT.rackBody);
  body.scale.set(w, h, d);
  body.position.y = h / 2;
  body.castShadow = true; body.receiveShadow = true;
  g.add(body);

  // 前门板
  const door = new THREE.Mesh(boxGeo, MAT.rackDoor);
  door.scale.set(w * 0.96, h * 0.92, 0.03);
  door.position.set(0, h * 0.47, d / 2 + 0.015);
  g.add(door);

  // 顶盖 + 侧框条（金属质感）
  const top = new THREE.Mesh(boxGeo, MAT.rackTop);
  top.scale.set(w * 1.02, 0.05, d * 1.02);
  top.position.y = h + 0.02;
  g.add(top);
  for (const sx of [-1, 1]) {
    const rail = new THREE.Mesh(boxGeo, MAT.rackTop);
    rail.scale.set(0.035, h, 0.035);
    rail.position.set(sx * (w / 2 - 0.02), h / 2, d / 2 - 0.01);
    g.add(rail);
  }

  // 状态灯带
  const led = new THREE.Mesh(ledGeo, ledMat(COL.ok));
  led.scale.set(w * 0.72, 0.05, 1);
  led.position.set(0, h * 0.885, d / 2 + 0.034);
  g.add(led);

  // 指示灯点
  const dots = [];
  for (let i = 0; i < 3; i++) {
    const dot = new THREE.Mesh(ledGeo, ledMat(COL.ok));
    dot.scale.set(0.028, 0.028, 1);
    dot.position.set(-0.09 + i * 0.055, h * 0.12 + 0.03, d / 2 + 0.034);
    dots.push(dot);
    g.add(dot);
  }

  g.position.set(x, 0, z);
  g.rotation.y = rotY;
  world.add(g);

  // 标签锚点
  const anchor = new THREE.Object3D();
  anchor.position.set(0, h + 0.42, 0);
  g.add(anchor);

  const link = RACK_LINK[id];
  const rowDev = ROWS[id.charAt(0)];
  const rec = {
    kind: 'rack', id, zone, group: g, led, dots, anchor, obj: link ? link.obj || '' : '', row: id.charAt(0),
    rowTemp: +M(rowDev, 'temp', 24.5),
    w, d, h, dx, dy,
    temp: +M(rowDev, 'temp', 24.5) - 2.2 + rnd() * 5.2,
    load: 32 + rnd() * 50,
    uTotal: 42, uUsed: 12 + Math.floor(rnd() * 26),
    basePower: 4.6 + rnd() * 4.2,
    status: 'ok',
    labelPos: new THREE.Vector3()
  };
  [body, door, top].forEach(m => { m.userData.rack = rec; pickables.push(m); });
  racks.push(rec);
  return rec;
}

/* —— 布线间：上下两排，各 9 台（600×1200）—— */
const roomA_x0 = 1.3;
const groupsA = [['A', rowCount('A', 9, 11), 0], ['B', rowCount('B', 9, 11), Math.PI]];
groupsA.forEach(([prefix, count, rot]) => {
  const zc = prefix === 'A' ? 1.85 : 4.1;
  for (let i = 0; i < count; i++) {
    buildRack({
      id: prefix + String(i + 1).padStart(2, '0'),
      x: roomA_x0 + RACK_W / 2 + i * RACK_W,
      z: zc, rotY: rot, zone: '布线间',
      dy: (i % 2) * 17
    });
  }
});

/* —— 弱电机房：两列，各 13 台，面对面，中间冷通道 —— */
const colA_x = 11.06, colB_x = 14.33, colZ0 = 3.55;
const N_C = rowCount('C', 13, 13), N_D = rowCount('D', 13, 13);
for (let i = 0; i < Math.max(N_C, N_D); i++) {
  if (i < N_C) buildRack({
    id: 'C' + String(i + 1).padStart(2, '0'),
    x: colA_x, z: colZ0 + RACK_W / 2 + i * RACK_W,
    rotY: Math.PI / 2, zone: '弱电机房',
    dx: i % 2 ? 20 : -20
  });
  if (i < N_D) buildRack({
    id: 'D' + String(i + 1).padStart(2, '0'),
    x: colB_x, z: colZ0 + RACK_W / 2 + i * RACK_W,
    rotY: -Math.PI / 2, zone: '弱电机房',
    dx: i % 2 ? 20 : -20
  });
}

/* —— 冷通道：斜线地面 + 顶部桥架 —— */
const aisleX0 = colA_x + RACK_D / 2, aisleX1 = colB_x - RACK_D / 2;
const aisleZ0 = colZ0, aisleZ1 = colZ0 + 13 * RACK_W;
const aisleFloor = new THREE.Mesh(new THREE.PlaneGeometry(aisleX1 - aisleX0, aisleZ1 - aisleZ0), MAT.hatch);
aisleFloor.rotation.x = -Math.PI / 2;
aisleFloor.position.set((aisleX0 + aisleX1) / 2, 0.035, (aisleZ0 + aisleZ1) / 2);
world.add(aisleFloor);

// 冷通道封闭框架
const containMat = new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.16, toneMapped: false });
for (const zz of [aisleZ0, aisleZ1]) {
  const end = new THREE.Mesh(new THREE.BoxGeometry(aisleX1 - aisleX0, 2.0, 0.03), containMat);
  end.position.set((aisleX0 + aisleX1) / 2, 1.0, zz);
  world.add(end);
}
// 桥架
function tray(x0, z0, x1, z1, y) {
  const len = Math.hypot(x1 - x0, z1 - z0);
  const g = new THREE.Group();
  for (const off of [-0.42, 0.42]) {
    const rail = new THREE.Mesh(new THREE.BoxGeometry(0.05, 0.09, len), MAT.frame);
    rail.position.set(off, 0, 0);
    g.add(rail);
  }
  const n = Math.floor(len / 0.55);
  for (let i = 0; i <= n; i++) {
    const rung = new THREE.Mesh(new THREE.BoxGeometry(0.9, 0.025, 0.05), MAT.frame);
    rung.position.set(0, -0.03, -len / 2 + (i * len) / n);
    g.add(rung);
  }
  g.position.set((x0 + x1) / 2, y, (z0 + z1) / 2);
  g.rotation.y = Math.atan2(x1 - x0, z1 - z0);
  world.add(g);
}
tray((aisleX0 + aisleX1) / 2, aisleZ0 - 0.2, (aisleX0 + aisleX1) / 2, aisleZ1 + 0.2, 2.62);
tray(roomA_x0, 2.98, roomA_x0 + 9 * RACK_W, 2.98, 2.42);

/* =========================================================
   8. UPS / 精密空调（右区，4 组）
   ========================================================= */
function buildUnit(cfg) {
  const { id, x, z, w, d, h, rotY = 0, zone, louvers = true } = cfg;
  const g = new THREE.Group();
  const body = new THREE.Mesh(boxGeo, MAT.metal);
  body.scale.set(w, h, d);
  body.position.y = h / 2;
  body.castShadow = true; body.receiveShadow = true;
  g.add(body);

  // 前面板
  const panel = new THREE.Mesh(boxGeo, new THREE.MeshStandardMaterial({
    color: 0x16222c, roughness: 0.5, metalness: 0.6
  }));
  panel.scale.set(w * 0.94, h * 0.92, 0.04);
  panel.position.set(0, h * 0.47, d / 2 + 0.02);
  g.add(panel);

  // 百叶
  if (louvers) {
    const n = 14;
    for (let i = 0; i < n; i++) {
      const slat = new THREE.Mesh(boxGeo, new THREE.MeshStandardMaterial({
        color: 0x2c3f4d, roughness: 0.35, metalness: 0.85
      }));
      slat.scale.set(w * 0.74, 0.035, 0.03);
      slat.position.set(0, 0.35 + i * 0.075, d / 2 + 0.045);
      g.add(slat);
    }
  }

  // 顶部状态条
  const led = new THREE.Mesh(ledGeo, ledMat(COL.ok));
  led.scale.set(w * 0.55, 0.06, 1);
  led.position.set(0, h * 0.9, d / 2 + 0.05);
  g.add(led);

  g.position.set(x, 0, z);
  g.rotation.y = rotY;
  world.add(g);

  const anchor = new THREE.Object3D();
  anchor.position.set(0, h + 0.4, 0);
  g.add(anchor);

  const udev = (SITE.devices || []).find((d) => d.id === id);
  const rec = {
    kind: 'unit', id, zone, group: g, led, dots: [], anchor, obj: udev ? udev.obj || '' : '', baseStatus: udev ? udev.status : 'ok',
    w, d, h,
    temp: 20 + rnd() * 5,
    load: 40 + rnd() * 40,
    uTotal: 0, uUsed: 0,
    basePower: 12.5,
    status: 'ok',
    labelPos: new THREE.Vector3()
  };
  [body, panel].forEach(m => { m.userData.rack = rec; pickables.push(m); });
  racks.push(rec);
  return rec;
}

const UPS_X = 20.6, UPS_Z = [5.0, 6.96, 8.93, 10.9];
const UPS_IDS = devsOf('ups').map((d) => d.id), AC_IDS = devsOf('ac').map((d) => d.id), BAT_IDS = devsOf('battery').map((d) => d.id);
const unitId = (list, i, def) => list[i] || def;
buildUnit({ id: unitId(UPS_IDS, 0, 'UPS-01'), x: UPS_X - 0.66, z: UPS_Z[0], w: 1.3, d: 1.15, h: 2.0, rotY: -Math.PI / 2, zone: 'UPS 室' });
buildUnit({ id: unitId(BAT_IDS, 0, 'BAT-01'), x: UPS_X + 0.68, z: UPS_Z[0], w: 1.34, d: 1.15, h: 2.0, rotY: -Math.PI / 2, zone: 'UPS 室', louvers: false });
buildUnit({ id: unitId(UPS_IDS, 1, 'UPS-02'), x: UPS_X - 0.66, z: UPS_Z[1], w: 1.3, d: 1.15, h: 2.0, rotY: -Math.PI / 2, zone: 'UPS 室' });
buildUnit({ id: unitId(BAT_IDS, 1, 'BAT-02'), x: UPS_X + 0.68, z: UPS_Z[1], w: 1.34, d: 1.15, h: 2.0, rotY: -Math.PI / 2, zone: 'UPS 室', louvers: false });
buildUnit({ id: unitId(AC_IDS, 0, 'PAC-01'), x: UPS_X, z: UPS_Z[2], w: 2.66, d: 1.15, h: 2.05, rotY: -Math.PI / 2, zone: 'UPS 室' });
buildUnit({ id: unitId(AC_IDS, 1, 'PAC-02'), x: UPS_X, z: UPS_Z[3], w: 2.66, d: 1.15, h: 2.05, rotY: -Math.PI / 2, zone: 'UPS 室' });

/* =========================================================
   9. 运维区：双 85 寸大屏 + 操作台 + 座椅
   ========================================================= */
const screenA = new THREE.MeshStandardMaterial({
  map: screenTexture('a'), emissive: 0xffffff, emissiveMap: screenTexture('a'),
  emissiveIntensity: 1.15, roughness: 0.3, metalness: 0.1
});
const screenB = new THREE.MeshStandardMaterial({
  map: screenTexture('b'), emissive: 0xffffff, emissiveMap: screenTexture('b'),
  emissiveIntensity: 1.15, roughness: 0.3, metalness: 0.1
});

function bigScreen(z, mat) {
  const g = new THREE.Group();
  const W = 1.9, H = 1.07;
  const bezel = new THREE.Mesh(new THREE.BoxGeometry(0.07, H + 0.08, W + 0.08),
    new THREE.MeshStandardMaterial({ color: 0x11181f, roughness: 0.4, metalness: 0.7 }));
  bezel.position.set(0.035, 0, 0);
  g.add(bezel);
  const face = new THREE.Mesh(new THREE.PlaneGeometry(W, H), mat);
  face.rotation.y = Math.PI / 2;
  face.position.set(0.075, 0, 0);
  g.add(face);
  // 支架
  const arm = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.1, 0.1), MAT.frame);
  arm.position.set(-0.06, 0, 0);
  g.add(arm);
  g.position.set(0.12, 1.72, z);
  world.add(g);
  return g;
}
bigScreen(8.9, screenA);
bigScreen(11.35, screenB);

// 屏幕背光
const glowA = new THREE.PointLight(0x2f9fd0, 6, 7, 2);
glowA.position.set(0.9, 1.7, 10.1);
world.add(glowA);

// 操作台 + 座椅
function desk(z, idx) {
  const g = new THREE.Group();
  const top = new THREE.Mesh(new THREE.BoxGeometry(0.86, 0.05, 0.96), MAT.desk);
  top.position.y = 0.74;
  top.castShadow = true; top.receiveShadow = true;
  g.add(top);
  for (const dz of [-1, 1]) {
    const leg = new THREE.Mesh(new THREE.BoxGeometry(0.06, 0.72, 0.06), MAT.metal);
    leg.position.set(0, 0.36, dz * 0.42);
    g.add(leg);
  }
  const panel = new THREE.Mesh(new THREE.BoxGeometry(0.03, 0.34, 0.9), MAT.metal);
  panel.position.set(-0.4, 0.56, 0);
  g.add(panel);
  // 台面小监视器
  const mon = new THREE.Mesh(new THREE.BoxGeometry(0.04, 0.26, 0.44),
    new THREE.MeshStandardMaterial({ color: 0x0b1620, emissive: 0x1a4e63, emissiveIntensity: 0.9, roughness: 0.4 }));
  mon.position.set(-0.16, 0.9, 0);
  g.add(mon);
  // 座椅
  const seat = new THREE.Mesh(new THREE.BoxGeometry(0.46, 0.07, 0.46), MAT.desk);
  seat.position.set(0.82, 0.45, 0);
  seat.castShadow = true;
  g.add(seat);
  const back = new THREE.Mesh(new THREE.BoxGeometry(0.08, 0.52, 0.44), MAT.desk);
  back.position.set(1.04, 0.72, 0);
  back.castShadow = true;
  g.add(back);
  const post = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.035, 0.42, 8), MAT.metal);
  post.position.set(0.82, 0.22, 0);
  g.add(post);
  const foot = new THREE.Mesh(new THREE.CylinderGeometry(0.22, 0.22, 0.03, 12), MAT.metal);
  foot.position.set(0.82, 0.02, 0);
  g.add(foot);

  g.position.set(3.9, 0, z);
  world.add(g);
}
[8.6, 9.56, 10.52, 11.48].forEach((z, i) => desk(z, i));

// 运维区边柜
const sideCab = new THREE.Mesh(new THREE.BoxGeometry(0.5, 0.9, 2.4), MAT.metal);
sideCab.position.set(6.9, 0.45, 12.2);
sideCab.castShadow = true;
world.add(sideCab);

/* =========================================================
   10. 数据标签（HTML 投影）
   ========================================================= */
const labelLayer = document.getElementById('labels');
const zoneLabelDefs = [
  { name: '布线间', x: 4.2, z: 5.4 },
  { name: '弱电机房', x: 12.4, z: 1.6 },
  { name: 'UPS 和蓄电池室', x: 19.2, z: 2.0 },
  { name: '运维区', x: 4.2, z: 13.4 }
];
const zoneEls = zoneLabelDefs.map(d => {
  const el = document.createElement('div');
  el.className = 'lbl lbl-zone';
  el.innerHTML = `<div class="lbl-in"><span>${zh(d.name)}</span></div>`;
  labelLayer.appendChild(el);
  const anchor = new THREE.Object3D();
  anchor.position.set(d.x, 0.12, d.z);
  world.add(anchor);
  return { el, anchor, pos: new THREE.Vector3() };
});

racks.forEach(r => {
  const el = document.createElement('div');
  el.className = 'lbl';
  el.innerHTML = `<div class="lbl-in"><span class="lbl-id"></span><span class="lbl-d"></span></div>`;
  labelLayer.appendChild(el);
  r.el = el;
  r.elIn = el.querySelector('.lbl-in');
  r.elId = el.querySelector('.lbl-id');
  r.elD = el.querySelector('.lbl-d');
  r._txt = '';
});

/* =========================================================
   11. 数字孪生数据
   ========================================================= */
function statusOf(r) {
  const o = r.obj && LIVE.objects[r.obj];
  if (o) {
    if (typeof o.cpu === 'number') r.load = o.cpu;
    const l = liveNum(r.obj, '输出负载', '负载'); if (l != null) r.load = l;
    const t = liveNum(r.obj, '回风温度', '温度'); if (t != null) r.temp = t;
    return liveStatus(o.st, 'ok');
  }
  if (r.load > 88 || r.temp > 30.4) return 'err';
  if (r.load > 78 || r.temp > 28.6) return 'warn';
  return 'ok';
}
function colorOf(s) {
  return s === 'err' ? COL.err : s === 'warn' ? COL.warn : s === 'ok' ? COL.ok : COL.off;
}
function refreshStatus(r) {
  r.status = statusOf(r);
  const c = colorOf(r.status);
  r.led.material = ledMat(c);
  if (r.dots.length) r.dots.forEach((d, i) => {
    d.material = ledMat(i === 0 ? c : (r.status === 'ok' ? COL.ok : c));
  });
}
racks.forEach(refreshStatus);

function powerOf(r) {
  if (r.kind === 'unit') return r.basePower * (0.6 + r.load / 160);
  return r.basePower * (r.load / 100) + 0.3;
}

function updateLabel(r, showDetail) {
  const c = colorOf(r.status);
  const txt = showDetail
    ? (r.kind === 'unit' ? `${r.temp.toFixed(1)}℃ · ${r.load.toFixed(0)}%` : `${r.temp.toFixed(1)}℃ · ${r.load.toFixed(0)}% · ${r.uUsed}U`)
    : '';
  const sig = r.id + '|' + r.status + '|' + txt;
  if (sig !== r._txt) {
    r._txt = sig;
    r.elId.textContent = r.id;
    r.elId.style.color = r.status === 'ok' ? '#dff3ff' : (r.status === 'warn' ? '#fbbf24' : '#f87171');
    if (txt) { r.elD.style.display = 'block'; r.elD.textContent = txt; }
    else { r.elD.style.display = 'none'; }
    r.elIn.style.borderColor = r.status === 'ok' ? 'rgba(29,74,104,.85)' : c;
  }
}

/* 侧栏：分区导航 */
const ZONE_DEFS = [
  { key: '布线间', en: 'CABLING', count: 18, target: [4.2, 0, 3.0], cam: [4.2, 10.5, 12.5] },
  { key: '弱电机房', en: 'WEAK-CURRENT', count: 26, target: [12.4, 0, 7.4], cam: [12.4, 11.5, 15.5] },
  { key: 'UPS 和蓄电池室', en: 'POWER', count: 6, target: [19.2, 0, 7.9], cam: [14.5, 9.5, 14.0] },
  { key: '运维区', en: 'OPERATION', count: 0, target: [4.2, 0, 10.2], cam: [9.5, 8.5, 16.5] }
];
const NAVZ = (SITE.nav && SITE.nav[0] && SITE.nav[0].items) || [];
ZONE_DEFS.forEach((z, i) => {
  const it = NAVZ[i];
  if (it) { z.label = pickF(it, 'label'); }
  z.count = z.key === '布线间' ? groupsA.reduce((a, g) => a + g[1], 0) : z.key === '弱电机房' ? N_C + N_D : z.count;
});
const zoneNav = document.getElementById('zoneNav');
ZONE_DEFS.forEach((z, i) => {
  const b = document.createElement('button');
  b.className = 'navitem group flex items-center gap-2.5 rounded-[2px] border border-transparent px-2 py-[7px] text-left';
  b.innerHTML = `
    <span class="num text-[10px] text-mut/70 w-3">0${i + 1}</span>
    <span class="flex-1 min-w-0">
      <span class="block text-[12px] text-txt/90 leading-tight truncate">${esc(zh(z.label || z.key))}</span>
      <span class="block text-[9px] text-mut/60 tracking-[.16em] leading-tight">${z.en}</span>
    </span>
    <span class="num text-[10px] text-mut">${z.count ? z.count + ' 台' : '—'}</span>`;
  b.onclick = () => {
    document.querySelectorAll('#zoneNav .navitem').forEach(n => n.classList.remove('on'));
    b.classList.add('on');
    flyTo([z.cam[0] + CX, z.cam[1], z.cam[2] + CZ], [z.target[0] + CX, z.target[1], z.target[2] + CZ]);
    setViewBtn(null);
  };
  zoneNav.appendChild(b);
});

/* 基础设施列表 */
const INFRA = [
  ['UPS 主机', 'Eaton 9PX · A/B', '双机并联', 'ok'],
  ['蓄电池组', '2 × 40 节', '浮充', 'ok'],
  ['动环监测', '温湿度 / 漏水', '正常', 'ok'],
  ['精密空调', 'PAC-01 / 02', '运行', 'ok'],
  ['列头柜', '6 台', '正常', 'ok'],
  ['桥架', '强弱电分离', '敷设中', 'warn']
];
const NAVI = (SITE.nav && SITE.nav[1] && SITE.nav[1].items) || [];
if (NAVI.length) {
  INFRA.length = 0;
  NAVI.forEach((it) => INFRA.push([pickF(it, 'label'), pickF(it, 'sub'), pickF(it, 'metric'), /敷设|告警|注意|偏高/.test(it.metric || '') ? 'warn' : 'ok']));
}
const infraList = document.getElementById('infraList');
infraList.innerHTML = INFRA.map(([a, b, c, s]) => `
  <div class="flex items-center gap-2">
    <span class="h-1 w-1 rounded-full shrink-0" style="background:${s === 'warn' ? '#fbbf24' : s === 'cy' ? '#22d3ee' : '#34d399'}"></span>
    <span class="text-txt/80 w-[62px] shrink-0">${zh(a)}</span>
    <span class="text-mut flex-1 truncate text-[10px]">${esc(zh(b))}</span>
    <span class="num text-[10px]" style="color:${s === 'warn' ? '#fbbf24' : '#7fd6c4'}">${zh(c)}</span>
  </div>`).join('');

/* 环境指标 */
const ENV = [
  { k: '机房温度', unit: '℃', v: +(kpi('temp') || { value: 24.6 }).value, max: 40, color: '#22d3ee', fmt: 1 },
  { k: '相对湿度', unit: '%', v: 48, max: 100, color: '#38bdf8', fmt: 0 },
  { k: '总功率', unit: 'kW', v: +(kpi('power') || { value: 462 }).value, max: Math.max(520, +(kpi('power') || { value: 462 }).value * 1.15), color: '#34d399', fmt: 0 },
  { k: 'PUE', unit: '', v: +(kpi('pue') || { value: 1.42 }).value, max: 2, color: '#fbbf24', fmt: 2 }
];
const envList = document.getElementById('envList');
envList.innerHTML = ENV.map((e, i) => `
  <div>
    <div class="flex items-baseline justify-between">
      <span class="text-[11px] text-txt/80">${zh(e.k)}</span>
      <span class="num text-[13px]" style="color:${e.color}"><span id="envV${i}">${e.v}</span><span class="text-[9px] text-mut ml-0.5">${e.unit}</span></span>
    </div>
    <div class="bar mt-1"><i id="envB${i}" style="width:${(e.v / e.max) * 100}%;background:${e.color}"></i></div>
  </div>`).join('');

/* 告警列表 */
const alarmList = document.getElementById('alarmList');
function renderAlarms() {
  const bad = racks.filter(r => r.status !== 'ok').sort((a, b) => (a.status === 'err' ? -1 : 1) - (b.status === 'err' ? -1 : 1));
  const fixed = alarmsNow().filter((a) => a.lv !== 'info' || a.live).slice(0, 4);
  const head = fixed.map((a, i) => {
    const hh = a.live ? cityNow().hm : hmAgo(a.ago || (i * 137 + 42));
    return `<div class="alarm flex items-start gap-2 py-[6px]">
      <span class="mt-[5px] h-1.5 w-1.5 rounded-full shrink-0" style="background:${a.lv === 'err' ? '#f87171' : a.lv === 'warn' ? '#fbbf24' : '#22d3ee'}"></span>
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-1.5">
          <span class="num text-[11px] text-cy" data-i18n-skip>${esc(zh(a.src))}</span>
          <span class="text-[9.5px] text-mut" data-i18n-skip>${esc(zh(a.zone))}</span>
          <span class="ml-auto num text-[9.5px] text-mut/70">${hh}</span>
        </div>
        <div class="text-[10.5px] ${a.lv === 'err' ? 'text-err/90' : a.lv === 'warn' ? 'text-warn/85' : 'text-mut'} truncate" data-i18n-skip>${esc(zh(a.msg))}</div>
      </div>
    </div>`;
  });
  const rows = head.concat(bad.slice(0, Math.max(0, 6 - head.length)).map((r, i) => {
    const hh = hmAgo(i * 137 + 42 + 300);
    const msg = r.status === 'err'
      ? (r.load > 88 ? zh(`负载 ${r.load.toFixed(0)}% 超阈值`) : zh(`回风温度 ${r.temp.toFixed(1)}℃ 超限`))
      : (r.temp > 28.6 ? zh(`温度 ${r.temp.toFixed(1)}℃ 偏高`) : zh(`负载 ${r.load.toFixed(0)}% 偏高`));
    return `<div class="alarm flex items-start gap-2 py-[6px]">
      <span class="mt-[5px] h-1.5 w-1.5 rounded-full shrink-0" style="background:${r.status === 'err' ? '#f87171' : '#fbbf24'}"></span>
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-1.5">
          <span class="num text-[11px] text-cy">${r.id}</span>
          <span class="text-[9.5px] text-mut">${zh(r.zone)}</span>
          <span class="ml-auto num text-[9.5px] text-mut/70">${hh}</span>
        </div>
        <div class="text-[10.5px] ${r.status === 'err' ? 'text-err/90' : 'text-warn/85'} truncate">${msg}</div>
      </div>
    </div>`;
  }));
  if (!rows.length) rows.push('<div class="py-4 text-center text-[11px] text-mut">'+zh('暂无活动告警')+'</div>');
  alarmList.innerHTML = rows.join('');
  document.getElementById('alarmCount').textContent = (bad.length + head.length) + (LANG === 'en' ? '' : ' 条');
  document.getElementById('alarmCount').style.color = (bad.some(r => r.status === 'err') || fixed.some((a) => a.lv === 'err')) ? '#f87171' : '#fbbf24';
}
renderAlarms();

/* 概览指标刷新 */
function refreshKpi() {
  const online = racks.filter(r => r.status !== 'err').length;
  const rate = (online / racks.length) * 100;
  document.getElementById('kpiOnline').textContent = rate.toFixed(1) + '%';
  document.getElementById('barOnline').style.width = rate + '%';
  document.getElementById('kpiOnline').style.color = rate > 97 ? '#34d399' : '#fbbf24';
  document.getElementById('barOnline').style.background = rate > 97 ? '#34d399' : '#fbbf24';

  const uSum = racks.reduce((s, r) => s + r.uUsed, 0);
  document.getElementById('kpiU').textContent = uSum.toLocaleString('en-US').replace(',', ' ');

  // 能耗：IT 负载 + 制冷 + 输配损耗
  const itLoad = racks.reduce((s, r) => s + powerOf(r), 0);
  const cool = itLoad * 0.31;
  const loss = itLoad * 0.075;
  const totalPower = itLoad + cool + loss;
  const pue = totalPower / itLoad;
  const S = 340; // 显示量程

  document.getElementById('pIt').textContent = itLoad.toFixed(1) + ' kW';
  document.getElementById('pCool').textContent = cool.toFixed(1) + ' kW';
  document.getElementById('barIt').style.width = Math.min(100, (itLoad / S) * 100) + '%';
  document.getElementById('barCool').style.width = Math.min(100, (cool / S) * 100) + '%';
  document.getElementById('sTotal').innerHTML = totalPower.toFixed(0) + '<span class="text-[9px] text-mut ml-0.5">kW</span>';
  document.getElementById('pueVal').textContent = pue.toFixed(2);
  document.getElementById('sPue').textContent = pue.toFixed(2);
  document.getElementById('pueRing').style.setProperty('--deg', Math.max(0, Math.min(360, ((pue - 1) / 0.8) * 360)).toFixed(0) + 'deg');

  const avgT = racks.reduce((s, r) => s + r.temp, 0) / racks.length;
  ENV[0].v = avgT; ENV[2].v = totalPower; ENV[3].v = pue;
  { const t = liveNum(ENV_OBJ, '温度'); if (t != null) ENV[0].v = t; }
  ENV.forEach((e, i) => {
    const el = document.getElementById('envV' + i);
    if (el) el.textContent = e.v.toFixed(e.fmt);
    const b = document.getElementById('envB' + i);
    if (b) b.style.width = Math.min(100, (e.v / e.max) * 100) + '%';
  });
  document.getElementById('sSave').textContent = (18 + (1.45 - pue) * 20).toFixed(1) + '%';
}

/* 让模拟的总功率与站点 KPI 一致（IT 负载 × 1.385 ≈ 总功率） */
(function calibrate() {
  const want = +(kpi('power') || { value: 0 }).value;
  const it = racks.reduce((acc, r) => acc + powerOf(r), 0);
  if (want > 0 && it > 0) { const f = (want / 1.385) / it; racks.forEach((r) => { r.basePower *= f; }); }
})();

/* 定时抖动，制造实时感 */
function tick() {
  const n = 5 + Math.floor(Math.random() * 5);
  for (let i = 0; i < n; i++) {
    const r = racks[Math.floor(Math.random() * racks.length)];
    r.temp = Math.min(34, Math.max(19.5, r.temp + (Math.random() - 0.5) * 1.1));
    r.load = Math.min(96, Math.max(22, r.load + (Math.random() - 0.5) * 9));
    if (r.kind === 'rack' && Math.random() > 0.9) r.uUsed = Math.min(42, Math.max(8, r.uUsed + (Math.random() > 0.5 ? 1 : -1)));
    refreshStatus(r);
  }
  // 环境量小幅波动（关联了动环主机时取实测温湿度）
  ENV[1].v = 47 + Math.sin(Date.now() / 9000) * 2.2;
  { const h = liveNum(ENV_OBJ, '湿度'); if (h != null) ENV[1].v = h; }
  refreshKpi();
  renderAlarms();
  if (selected) showInfo(selected, lastMouse);
}
setInterval(tick, 2400);
refreshKpi();

/* =========================================================
   12. 交互：拾取 / 高亮 / 信息卡
   ========================================================= */
const raycaster = new THREE.Raycaster();
const pointer = new THREE.Vector2();
const highlightBox = new THREE.LineSegments(
  new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1)),
  new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.95, toneMapped: false })
);
highlightBox.visible = false;
scene.add(highlightBox);

let hovered = null, selected = null;
let lastMouse = { x: 0, y: 0 };
const infoCard = document.getElementById('infoCard');

function setHighlight(r) {
  if (!r) { highlightBox.visible = false; return; }
  if (!r._box) {
    r.group.updateMatrixWorld(true);
    const b = new THREE.Box3().setFromObject(r.group);
    r._box = { size: b.getSize(new THREE.Vector3()), center: b.getCenter(new THREE.Vector3()) };
  }
  highlightBox.position.copy(r._box.center);
  highlightBox.scale.set(r._box.size.x * 1.06, r._box.size.y * 1.04, r._box.size.z * 1.06);
  highlightBox.visible = true;
}

function pickAt(cx, cy) {
  const rect = renderer.domElement.getBoundingClientRect();
  pointer.x = ((cx - rect.left) / rect.width) * 2 - 1;
  pointer.y = -((cy - rect.top) / rect.height) * 2 + 1;
  raycaster.setFromCamera(pointer, camera);
  const hit = raycaster.intersectObjects(pickables, false);
  return hit.length ? hit[0].object.userData.rack : null;
}

const STATUS_TXT = { ok: ['正常', '#34d399', 'rgba(52,211,153,.16)'], warn: ['告警', '#fbbf24', 'rgba(251,191,36,.16)'], err: ['异常', '#f87171', 'rgba(248,113,113,.18)'], off: ['离线', '#5b7285', 'rgba(91,114,133,.16)'] };

function showInfo(r, m) {
  if (!r) { infoCard.style.opacity = 0; infoCard.style.transform = 'translateY(6px)'; infoCard.style.pointerEvents = 'none'; return; }
  const st = STATUS_TXT[r.status];
  document.getElementById('icId').textContent = r.id;
  document.getElementById('icZone').textContent = zh(r.zone);
  const sEl = document.getElementById('icStatus');
  sEl.textContent = zh(st[0]); sEl.style.color = st[1]; sEl.style.background = st[2];
  document.getElementById('icTemp').textContent = r.temp.toFixed(1) + ' ℃';
  document.getElementById('icLoad').textContent = r.load.toFixed(0) + ' %';
  document.getElementById('icPower').textContent = powerOf(r).toFixed(2) + ' kW';
  document.getElementById('icU').textContent = r.kind === 'unit' ? '—' : `${r.uUsed} / ${r.uTotal} U`;
  const bar = document.getElementById('icBar');
  bar.style.width = Math.min(100, r.load) + '%';
  bar.style.background = r.status === 'err' ? '#f87171' : r.status === 'warn' ? '#fbbf24' : '#22d3ee';
  document.getElementById('icNote').textContent =
    zh(r.status === 'ok' ? '各项指标正常' : r.status === 'warn' ? '指标接近阈值，建议关注' : '已超阈值，请立即处理');
  document.getElementById('icUpd').textContent = zh('更新于 ') + cityNow().time;

  const stageRect = host.getBoundingClientRect();
  let x = m.x - stageRect.left + 18;
  let y = m.y - stageRect.top - 20;
  x = Math.max(8, Math.min(x, stageRect.width - 244));
  y = Math.max(8, Math.min(y, stageRect.height - 200));
  infoCard.style.left = x + 'px';
  infoCard.style.top = y + 'px';
  infoCard.style.opacity = 1;
  infoCard.style.transform = 'translateY(0)';
}

renderer.domElement.style.cursor = 'grab';
renderer.domElement.addEventListener('pointermove', (e) => {
  lastMouse = { x: e.clientX, y: e.clientY };
  const r = pickAt(e.clientX, e.clientY);
  if (r !== hovered) {
    hovered = r;
    renderer.domElement.style.cursor = r ? 'pointer' : 'grab';
    setHighlight(r || selected);
  }
  const shown = r || selected;
  if (shown) showInfo(shown, e); else showInfo(null);
});

let downPt = null;
renderer.domElement.addEventListener('pointerdown', (e) => { downPt = { x: e.clientX, y: e.clientY }; });

renderer.domElement.addEventListener('click', (e) => {
  if (downPt && Math.hypot(e.clientX - downPt.x, e.clientY - downPt.y) > 6) return; // 拖拽不触发选中
  const r = pickAt(e.clientX, e.clientY);
  selected = r;
  setHighlight(r);
  if (r) showInfo(r, e);
  else showInfo(null);
});

/* =========================================================
   13. 视角切换
   ========================================================= */
let tween = null;
function easeInOut(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }
function flyTo(pos, target, dur = 1150) {
  tween = {
    t0: performance.now(), dur,
    p0: camera.position.clone(), p1: new THREE.Vector3(...pos),
    q0: controls.target.clone(), q1: new THREE.Vector3(...target)
  };
}

const VIEWS = {
  top: { pos: [0, 34, 0.02], target: [0, 0, 0], label: 'CAM · TOP' },
  iso: { pos: [21.5, 23, 27.8], target: [0, -1.0, 0], label: 'CAM · ISO' },
  walk: { pos: [1.7, 1.8, 6.6], target: [1.7, 1.25, -2.5], label: 'CAM · WALK' }
};
function setViewBtn(name) {
  document.querySelectorAll('.btn-view').forEach(b => {
    b.classList.toggle('on', b.dataset.view === name);
    b.classList.toggle('text-mut', b.dataset.view !== name);
  });
}
document.querySelectorAll('.btn-view').forEach(b => {
  b.onclick = () => {
    const v = VIEWS[b.dataset.view];
    flyTo(v.pos, v.target);
    setViewBtn(b.dataset.view);
    document.getElementById('camInfo').textContent = v.label;
    document.querySelectorAll('#zoneNav .navitem').forEach(n => n.classList.remove('on'));
  };
});

/* =========================================================
   14. 渲染循环
   ========================================================= */
const v3 = new THREE.Vector3();
const clockEl = document.getElementById('clock');
const dateEl = document.getElementById('dateline');

function updateLabels() {
  const W = host.clientWidth, H = host.clientHeight;
  const dist = camera.position.distanceTo(controls.target);
  const showDetail = dist < 19;
  const tmp = new THREE.Vector3();

  for (const r of racks) {
    r.anchor.getWorldPosition(r.labelPos);
    v3.copy(r.labelPos).project(camera);
    const visible = v3.z < 1 && Math.abs(v3.x) < 1.25 && Math.abs(v3.y) < 1.25;
    const x = (v3.x * 0.5 + 0.5) * W;
    const y = (-v3.y * 0.5 + 0.5) * H;
    const isFocus = (r === hovered || r === selected);
    const det = showDetail || isFocus;
    updateLabel(r, det);
    r.el.classList.toggle('lbl-hl', isFocus);
    r.el.style.transform = `translate(-50%,-100%) translate3d(${(x + (r.dx || 0)).toFixed(1)}px,${(y - (r.dy || 0)).toFixed(1)}px,0)`;
    r.el.style.opacity = visible ? (isFocus ? 1 : 0.92) : 0;
    r.el.style.zIndex = isFocus ? 40 : 10;
  }
  for (const z of zoneEls) {
    z.anchor.getWorldPosition(tmp);
    v3.copy(tmp).project(camera);
    const x = (v3.x * 0.5 + 0.5) * W;
    const y = (-v3.y * 0.5 + 0.5) * H;
    z.el.style.transform = `translate(-50%,-100%) translate3d(${x.toFixed(1)}px,${y.toFixed(1)}px,0)`;
    z.el.style.opacity = v3.z < 1 ? 0.85 : 0;
  }
}

function animate(now) {
  requestAnimationFrame(animate);
  if (tween) {
    const t = Math.min(1, (now - tween.t0) / tween.dur);
    const e = easeInOut(t);
    camera.position.lerpVectors(tween.p0, tween.p1, e);
    controls.target.lerpVectors(tween.q0, tween.q1, e);
    if (t >= 1) tween = null;
  }
  controls.update();
  aisleLight.intensity = 18 + Math.sin(now / 900) * 5;
  updateLabels();
  renderer.render(scene, camera);
}
scene.updateMatrixWorld(true);
requestAnimationFrame(animate);

/* 时钟 */
function tickClock() {
  const c = cityNow();
  clockEl.textContent = c.time;
  dateEl.textContent = c.date;
}
tickClock();
setInterval(tickClock, 1000);

/* 尺寸自适应 */
function onResize() {
  const w = host.clientWidth, h = host.clientHeight;
  if (!w || !h) return;
  camera.aspect = w / h;
  camera.updateProjectionMatrix();
  renderer.setSize(w, h);
}
window.addEventListener('resize', onResize);
new ResizeObserver(onResize).observe(host);

/* 站点信息 */
(function fillStatic() {
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  set('hdrName', SITE_TITLE); set('hdrSub', pickF(SITE, 'subtitle'));
  const loc = SITE.location || {};
  set('spFloor', loc.floor || '—'); set('spArea', String(loc.area_m2 || '—')); set('spRacks', String(racks.filter((r) => r.kind === 'rack').length));
})();
applyTheme3D({ THREE, scene, renderer });
window.addEventListener('twinx-theme', () => applyTheme3D({ THREE, scene, renderer }));
onLive(() => { racks.forEach(refreshStatus); refreshKpi(); renderAlarms(); });

/* 初次翻译：静态 DOM + 首屏已生成的动态内容 */
translateAll();
