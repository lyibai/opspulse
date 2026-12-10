import { SITE, LANG, makeZh, pick, esc, cityNow, hmAgo, wireHeader, translateAll as translateDom, onLive, overlay,
  alarmsNow, devOf, devsOf, THEMES, THEME, EMBED, liveNum } from './runtime.js';
import { applyTheme3D } from './theme3d.js';
const THREE = window.THREEX;
const { OrbitControls } = window.THREEX;

/* ============ 中英双语 (i18n) ============ */
const ZH2EN = {
"DIGITAL TWIN FALLBACK MODE · 数据面板保持在线": "DIGITAL TWIN FALLBACK MODE · DATA PANELS STAY ONLINE",
"4 服务器 / 2 交换机 / 1 配线架 · 12U 占用": "4 Servers / 2 Switches / 1 Patch Panel · 12U used",
"3kVA / 2.7kW · 塔式 · 内置电池组": "3kVA / 2.7kW · Tower · Internal Battery",
"备份窗口剩余 42 分钟，当前速率 86 MB/s": "42 min left in backup window at 86 MB/s",
"AirEngine 5761 · 吸顶 · 双频": "AirEngine 5761 · Ceiling · Dual-band",
"Chrome 设置 → 系统 → 使用图形加速": "Chrome Settings → System → Use graphics acceleration",
"电池组已使用 3 年 2 个月，建议做容量检测": "Battery in service 3 yr 2 mo — capacity test advised",
"拖拽旋转 · 滚轮缩放 · 点击设备查看详情": "Drag · Scroll · Click a device for details",
"上联口流量突增，5 分钟均值 38 Mbps": "Uplink surge — 5-min avg 38 Mbps",
"4 服务器 / 2 交换机 / 1 配线架": "4 Servers / 2 Switches / 1 Patch Panel",
"当前浏览器未启用硬件加速，请开启后刷新页面": "Hardware acceleration is disabled. Enable it and refresh.",
"KFR-25GW · 单冷 · 壁挂室内机": "KFR-25GW · Cooling Only · Wall Unit",
"进风温度 24.6℃，高于设定值 1.8℃": "Intake 24.6℃, 1.8℃ above setpoint",
"出风温度 16.2℃ · 冷气流向机柜侧": "Supply 16.2℃ · cold aisle toward rack",
"覆盖半径约 1.8 m · 无弱信号终端": "Coverage ~1.8 m · no weak clients",
"3F 弱电间 · 4.5 × 3.6 m": "3F IDF · 4.5 × 3.6 m",
"12 芯单模 · SC/UPC 法兰盘": "12-core SM · SC/UPC Adapter",
"累计运行 1 860 h，建议季度清洗": "1,860 h runtime — quarterly cleaning advised",
"分公司 ↔ 集团总部 · 主用链路正常": "Branch ↔ Group HQ · primary link OK",
"到集团时延 186 ms，链路抖动正常": "HQ latency 186 ms — jitter normal",
"3D 机房场景需要 WebGL 支持": "3D scene requires WebGL support",
"电池组已达使用年限，建议安排容量检测": "Battery past service life — schedule a capacity test",
"光纤经桥架穿顶套管出机房，接集团专线": "Fiber runs via tray and ceiling sleeve to the HQ line",
"无线接入点 · Wi-Fi 6": "Wireless AP · Wi-Fi 6",
"专线出口 · 100 Mbps": "Dedicated Line · 100 Mbps",
"上联口流量突增，端口灯频繁闪烁": "Uplink surge — port LEDs blinking",
"R01 · 42U 标准机柜": "R01 · 42U Standard Rack",
"在线式 UPS · 3kVA": "Online UPS · 3kVA",
"上联流量 · 近 2 分钟": "Uplink Flow · Last 2 min",
"壁挂式空调 · 2.5kW": "Wall-mount AC · 2.5kW",
"堆叠链路正常，双机冗余可用": "Stack link OK, redundancy available",
"专线 100M · 时延 ": "Line 100M · Latency ",
"R01 · 42U 机柜": "R01 · 42U Rack",
"备份任务进行中，负载偏高": "Backup running — load slightly high",
"上行 分公司 → 集团": "Up Branch → HQ",
"下行 集团 → 分公司": "Down HQ → Branch",
"堆叠备 · 上联集团": "Stack Backup · Uplink HQ",
"堆叠主 · 接服务器": "Stack Master · Servers",
"光端盒 · 上联出口": "ODF · Uplink Egress",
"集团总部 · WAN": "Group HQ · WAN",
"光端盒 · 12 芯": "ODF · 12-core",
"吸顶 Wi-Fi 6": "Ceiling Wi-Fi 6",
"1 台 · 42U": "1 × 42U",
"指标平稳，采集正常": "Metrics steady, polling OK",
"在线式 · 双变换": "Online · Double Conversion",
"光端盒 · 出机房": "ODF · Room Egress",
"专线 · 上联集团": "Line · Uplink HQ",
"机柜 U 位占用": "Rack U Usage",
"交换机端口利用率": "Switch Port Util",
"3 年 2 个月": "3 yr 2 mo",
"42U 标准机柜": "42U Standard Rack",
"标准机柜": "Standard Rack",
"制冷 · 自动风": "Cooling · Auto Fan",
"堆叠备 · 上联": "Stack Backup · Uplink",
"域控 / DNS": "DC / DNS",
"上联口 GE25": "Uplink GE25",
"背墙 · 桥架端": "Back Wall · Tray End",
"AP 在线终端": "AP Clients",
"3kVA 塔式": "3kVA Tower",
"UPS 电池组": "UPS Battery",
"背墙 · 居中": "Back Wall · Center",
"制冷 · 自动": "Cooling · Auto",
"1 860 h": "1,860 h",
"关联 SSID": "SSID",
"千兆 · 正常": "Gigabit · OK",
"12 芯 SM": "12-core SM",
"℃ · 回风 ": "℃ · Return ",
"机房数字孪生": "Room Digital Twin",
"3F 弱电间": "3F IDF Room",
"整体运行正常": "All Systems Normal",
"UPS 负载": "UPS Load",
"上联集团专线": "HQ Uplink Line",
"监控 NVR": "NVR Monitoring",
"主 · 正常": "Master · OK",
"备 · 就绪": "Backup · Ready",
"集团 WAN": "Group WAN",
"12U 占用": "12U Used",
" · 续航 ": " · Runtime ",
"休斯敦分公司": "Houston Branch",
"分公司机房": "Branch Room",
"机房运行中": "Room Running",
"到集团时延": "HQ Latency",
"服务器在线": "Servers Online",
"/ 4 台": "/ 4",
"环境与供电": "Environment · Power",
"网络与上联": "Network & Uplink",
"端口利用率": "Port Util",
"U 位占用": "U Usage",
"半透明玻璃": "Tinted Glass",
"在线终端 ": "Clients ",
"数字孪生": "Digital Twin",
"资源导航": "Resource Nav",
"U 占用": "U Used",
"无线终端": "Wireless Clients",
"空间参数": "Room Specs",
"层高 m": "Height m",
"上联专线": "Uplink Line",
"机房全景": "Room View",
"机柜特写": "Rack Close-up",
"上联链路": "Uplink Path",
"环境视图": "Environment",
"机房总览": "Overview",
"专线正常": "Line OK",
"本月可用": "Monthly SLA",
"机房温度": "Room Temp",
"相对湿度": "Humidity",
"剩余续航": "Runtime",
"实时告警": "Live Alarms",
"集团总部": "Group HQ",
"运行正常": "Running Normally",
"专线上联": "Dedicated Uplink",
"机柜设备": "Rack & Devices",
"环境设施": "Facility",
"壁挂空调": "Wall AC",
"6 终端": "6 clients",
"文件服务": "File Service",
"备份归档": "Backup Archive",
"机柜进风": "Rack Intake",
"备份任务": "Backup Job",
"在线时长": "Uptime",
"在线端口": "Active Ports",
"上行速率": "Up Rate",
"下行速率": "Down Rate",
"堆叠状态": "Stack State",
"运行时长": "Uptime",
"在装设备": "Installed",
"进风温度": "Intake Temp",
"机柜功率": "Rack Power",
"输入电压": "Input",
"工作模式": "Mode",
"设定温度": "Set Temp",
"回风温度": "Return Temp",
"运行模式": "Mode",
"在线终端": "Clients",
"信号强度": "RSSI",
"发射功率": "Tx Power",
"上联端口": "Uplink Port",
"专线带宽": "Line BW",
"服务器": "Servers",
"长 m": "Length m",
"宽 m": "Width m",
"丢包率": "Packet Loss",
" 天 ": " d ",
"堆叠主": "Stack Master",
"堆叠备": "Stack Backup",
"U 位": "U Slot",
"7 台": "7 units",
"电池组": "Battery",
"制冷量": "Capacity",
"2 芯": "2 cores",
"设定 ": "Set ",
"采集": "Poll",
"设备": "Devices",
"室内": "Indoor",
"上联": "Uplink",
"机柜": "Rack",
"正常": "Normal",
"注意": "Warning",
"异常": "Critical",
" 条": " alerts",
" 时": " h",
"位置": "Location",
"概览": "Overview",
"出口": "Egress",
"滤网": "Air Filter",
"离线": "Offline",
"内存": "Memory",
"用途": "Role",
"前门": "Front Door",
"负载": "Load",
"输出": "Output",
"风机": "Fan",
"中速": "Medium",
"信道": "Channel",
"回传": "Backhaul",
"芯数": "Cores",
"已用": "Used",
"收光": "Rx",
"发光": "Tx",
"上行": "Up",
"下行": "Down",
"时延": "Latency",
"丢包": "Loss",
"链路": "Link",
"端口": "Port",
"时延": "Latency",
"专线": "Line",
"台": ""
};
const zh = makeZh(ZH2EN);
function translateAll() { translateDom(zh); }
const SITE_TITLE = wireHeader(zh);

/* =========================================================
   0. 基础常量 —— 一间房，1:1 建模（单位：米）
   房间 4.5 × 3.6 × 2.8，X 向右，Z 向镜头
   ========================================================= */
const DIMS = SITE.dims || {};
const ROOM = { w: +DIMS.w || 4.5, d: +DIMS.d || 3.6, h: +DIMS.h || 2.8 };
const HX = ROOM.w / 2, HZ = ROOM.d / 2;
/* racks from the site: side by side along the back wall, the first 1.33 m from the left wall */
const RACK_DEVS = devsOf('rack').length ? devsOf('rack') : [{ key: 'rack', kind: 'rack', id: 'R01', u_total: 42, status: 'ok', metrics: {} }];
const RACKS = RACK_DEVS.map((d, i) => {
  const u = +d.u_total || (DIMS.u_total ? Math.round(DIMS.u_total / RACK_DEVS.length) : 42);
  return { dev: d, key: d.key, u, x: -HX + 1.33 + i * 0.64, z: -HZ + 0.47, w: 0.6, d: 0.9, h: u >= 30 ? 0.09 + u * 0.04445 + 0.043 : 0.09 + u * 0.04445 + 0.05 };
});
const RACK = RACKS[0];
const RACK_LAST = RACKS[RACKS.length - 1];
const DOORZ = HZ - 0.745;                       /* door centre on the left wall */
const SRV_DEVS = devsOf('server'), SW_DEVS = devsOf('switch');
const UPS_DEV = devOf('ups') || devsOf('ups')[0], AC_DEV = devsOf('ac')[0], AP_DEV = devsOf('ap')[0];
const ODF_DEV = devsOf('odf')[0], WAN_DEV = devsOf('wan')[0];
const M = (d, k, v) => (d && d.metrics && d.metrics[k] != null ? d.metrics[k] : v);
const U = 0.04445, U0 = 0.09;
const uY = (u, span = 1) => U0 + (u - 1) * U + (span * U) / 2;

const COL = { ok: 0x2dd4a7, warn: 0xf5a524, err: 0xef4444, cy: 0x22d3ee, cy2: 0x38bdf8, off: 0x5b7285 };
const HEXC = { ok: '#2dd4a7', warn: '#f5a524', err: '#ef4444', cy: '#22d3ee', cy2: '#38bdf8', mut: '#6d8aa3', off: '#5b7285' };
const stColor = (st) => (st === 'err' ? HEXC.err : st === 'warn' ? HEXC.warn : st === 'off' ? HEXC.off : HEXC.ok);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

/* =========================================================
   1. 渲染器 / 场景 / 相机
   ========================================================= */
const host = document.getElementById('stage');
let renderer;
try {
  renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
} catch (err) {
  /* WebGL 不可用：整块数据大屏保留，仅 3D 视口降级 */
  const c = document.createElement('canvas');
  c.style.cssText = 'width:100%;height:100%;display:block';
  host.appendChild(c);
  renderer = {
    domElement: c, shadowMap: {}, setPixelRatio() {}, setSize() {}, render() {},
    toneMapping: 0, toneMappingExposure: 1, outputColorSpace: ''
  };
  const note = document.createElement('div');
  note.style.cssText = 'position:absolute;inset:0;display:grid;place-items:center;text-align:center;color:#6d8aa3;font-size:12px;letter-spacing:.15em;line-height:2;pointer-events:none;background:radial-gradient(ellipse at 50% 45%,rgba(8,19,32,.55),rgba(5,10,17,.92))';
  note.innerHTML = '<div><div style="color:#22d3ee;font-size:14px;margin-bottom:6px">3D 机房场景需要 WebGL 支持</div>' +
    '当前浏览器未启用硬件加速，请开启后刷新页面<br>Chrome 设置 → 系统 → 使用图形加速<br>' +
    '<span style="color:#6d8aa3;font-size:10px;letter-spacing:.3em">DIGITAL TWIN FALLBACK MODE · 数据面板保持在线</span></div>';
  host.appendChild(note);
}
renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
renderer.setSize(host.clientWidth, host.clientHeight);
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = THREE.PCFSoftShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.14;
renderer.outputColorSpace = THREE.SRGBColorSpace;
host.appendChild(renderer.domElement);

const scene = new THREE.Scene();
scene.background = new THREE.Color(0x050a11);
scene.fog = new THREE.FogExp2(0x050a11, 0.014);

const camera = new THREE.PerspectiveCamera(38, host.clientWidth / Math.max(1, host.clientHeight), 0.05, 200);
camera.position.set(7.7, 5.5, 9.0);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.08;
controls.minDistance = 1.1;
controls.maxDistance = 22;
controls.maxPolarAngle = Math.PI * 0.495;
controls.target.set(0.55, 1.3, -0.5);
controls.update();

try {
  const RoomEnvironment = window.THREEX.RoomEnvironment;
  if (!RoomEnvironment) throw new Error('no RoomEnvironment');
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.3;
} catch (e) { /* 无环境贴图也能渲染 */ }

/* =========================================================
   2. 灯光 —— 一盏有光的小房间
   ========================================================= */
scene.add(new THREE.AmbientLight(0x9fc6e0, 0.6));
scene.add(new THREE.HemisphereLight(0x8fbcd8, 0x0a1016, 0.5));

const key = new THREE.DirectionalLight(0xd6efff, 1.0);
key.position.set(4.4, 7.6, 5.2);
key.castShadow = true;
key.shadow.mapSize.set(2048, 2048);
const sc = key.shadow.camera;
sc.left = -Math.max(3.6, HX + 1.4); sc.right = -sc.left; sc.top = Math.max(3.6, HZ + 1.8); sc.bottom = -sc.top; sc.near = 0.5; sc.far = 24;
key.shadow.bias = -0.0007;
key.shadow.normalBias = 0.02;
scene.add(key);

const LAMP_Z = ROOM.d >= 5 ? [-HZ * 0.62, -HZ * 0.2, HZ * 0.22, HZ * 0.62] : [-HZ * 0.545, HZ * 0.02, HZ * 0.555];
const LAMP_X = ROOM.w >= 6 ? [-HX * 0.45, HX * 0.45] : [0];
const lampLights = LAMP_Z.map((z) => {
  const l = new THREE.PointLight(0xe6f3ff, 4.0, 6.4 * Math.max(1, ROOM.w / 4.5), 2);
  l.position.set(0, ROOM.h - 0.22, z);
  scene.add(l);
  return l;
});

/* 机柜内部冷光 + 上联链路补光 */
const rackGlow = new THREE.PointLight(0x22d3ee, 1.6, 2.2, 2);
rackGlow.position.set((RACK.x + RACK_LAST.x) / 2, RACK.h / 2, RACK.z + 0.35);
scene.add(rackGlow);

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
  t.anisotropy = 8;
  return t;
}
function glowTexture() {
  const [c, g] = cvs(128, 128);
  const rg = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  rg.addColorStop(0, 'rgba(255,255,255,1)');
  rg.addColorStop(0.22, 'rgba(255,255,255,0.55)');
  rg.addColorStop(0.55, 'rgba(255,255,255,0.14)');
  rg.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = rg; g.fillRect(0, 0, 128, 128);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  return t;
}
const glowTex = glowTexture();

/* 环氧地坪：600 板缝 + 轻微斑驳 */
function floorTexture() {
  const [c, g] = cvs(512, 512);
  g.fillStyle = '#262c34'; g.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 2400; i++) {
    g.fillStyle = Math.random() > 0.5 ? 'rgba(255,255,255,0.022)' : 'rgba(0,0,0,0.05)';
    g.beginPath(); g.arc(Math.random() * 512, Math.random() * 512, Math.random() * 1.7, 0, 6.283); g.fill();
  }
  for (let i = 0; i <= 2; i++) {
    g.strokeStyle = 'rgba(6,10,15,0.9)'; g.lineWidth = 3;
    g.beginPath(); g.moveTo(i * 256, 0); g.lineTo(i * 256, 512); g.stroke();
    g.beginPath(); g.moveTo(0, i * 256); g.lineTo(512, i * 256); g.stroke();
    g.strokeStyle = 'rgba(130,180,205,0.05)'; g.lineWidth = 1;
    g.beginPath(); g.moveTo(i * 256 + 2, 0); g.lineTo(i * 256 + 2, 512); g.stroke();
  }
  return tex(c, ROOM.w / 1.2, ROOM.d / 1.2);
}

/* 机柜 U 位刻度条 */
function uScaleTexture(n = 42) {
  const [c, g] = cvs(48, 1024);
  g.clearRect(0, 0, 48, 1024);
  g.fillStyle = 'rgba(14,22,30,0.92)'; g.fillRect(0, 0, 48, 1024);
  for (let u = 1; u <= n; u++) {
    const y = 1012 - ((u - 1) / n) * 1000;
    const major = (u - 1) % 5 === 0;
    g.fillStyle = major ? 'rgba(34,211,238,0.8)' : 'rgba(120,170,200,0.34)';
    g.fillRect(0, y, major ? 24 : 13, major ? 3 : 2);
    if (major) {
      g.fillStyle = 'rgba(180,215,235,0.9)';
      g.font = 'bold 14px Rajdhani, Arial, sans-serif';
      g.fillText(String(u), 28, y + 5);
    }
  }
  return tex(c);
}

/* 服务器前面板 */
function serverFaceTexture(s) {
  const [c, g] = cvs(512, 96);
  const grd = g.createLinearGradient(0, 0, 0, 96);
  grd.addColorStop(0, '#333e48'); grd.addColorStop(0.45, '#212a33'); grd.addColorStop(1, '#151b21');
  g.fillStyle = grd; g.fillRect(0, 0, 512, 96);
  /* 挂耳 */
  g.fillStyle = '#0d1318'; g.fillRect(0, 0, 26, 96); g.fillRect(486, 0, 26, 96);
  g.fillStyle = 'rgba(120,170,200,0.25)'; g.fillRect(12, 40, 5, 16); g.fillRect(495, 40, 5, 16);
  /* 4 个硬盘位 */
  for (let i = 0; i < 4; i++) {
    const x = 38 + i * 44;
    g.fillStyle = '#0f161d'; g.fillRect(x, 16, 38, 64);
    g.strokeStyle = 'rgba(120,170,200,0.22)'; g.lineWidth = 1;
    g.strokeRect(x + 0.5, 16.5, 37, 63);
    g.fillStyle = 'rgba(0,0,0,0.55)';
    for (let k = 0; k < 5; k++) g.fillRect(x + 5, 24 + k * 11, 28, 3);
    g.fillStyle = 'rgba(34,211,238,0.5)'; g.fillRect(x + 5, 72, 28, 2);
  }
  /* 中部铭牌 */
  g.fillStyle = '#101820'; g.fillRect(222, 16, 246, 64);
  g.fillStyle = 'rgba(109,138,163,0.85)';
  g.font = '500 13px Rajdhani, Arial, sans-serif';
  g.fillText('2U RACK SERVER', 232, 34);
  g.fillStyle = '#dff3ff';
  g.font = 'bold 23px Rajdhani, Arial, sans-serif';
  g.fillText(s.id, 232, 60);
  g.fillStyle = 'rgba(143,178,201,0.9)';
  g.font = '500 12px "Noto Sans SC", Arial, sans-serif';
  g.fillText(s.role, 232, 74);
  g.fillStyle = 'rgba(109,138,163,0.8)';
  g.font = '400 10px Rajdhani, Arial, sans-serif';
  g.textAlign = 'right';
  g.fillText(s.model, 482, 34);
  g.textAlign = 'left';
  return tex(c);
}

/* 交换机前面板（端口阵列画在贴图里，灯另用发光片） */
function switchFaceTexture(s) {
  const [c, g] = cvs(512, 52);
  const grd = g.createLinearGradient(0, 0, 0, 52);
  grd.addColorStop(0, '#39434d'); grd.addColorStop(0.5, '#232c35'); grd.addColorStop(1, '#161d24');
  g.fillStyle = grd; g.fillRect(0, 0, 512, 52);
  g.fillStyle = '#0d1318'; g.fillRect(0, 0, 22, 52); g.fillRect(490, 0, 22, 52);
  /* 24 口，两排 */
  for (let i = 0; i < 24; i++) {
    const col = i % 12, row = Math.floor(i / 12);
    const x = 62 + col * 21, y = 9 + row * 20;
    g.fillStyle = '#0a1015'; g.fillRect(x, y, 15, 13);
    g.strokeStyle = 'rgba(120,170,200,0.32)'; g.lineWidth = 1;
    g.strokeRect(x + 0.5, y + 0.5, 14, 12);
  }
  /* 4 个 SFP 上联口 */
  for (let i = 0; i < 4; i++) {
    g.fillStyle = '#0a1015'; g.fillRect(330 + i * 24, 12, 18, 28);
    g.strokeStyle = 'rgba(34,211,238,0.4)'; g.strokeRect(330.5 + i * 24, 12.5, 17, 27);
  }
  g.fillStyle = '#dff3ff';
  g.font = 'bold 15px Rajdhani, Arial, sans-serif';
  g.fillText(s.id, 428, 24);
  g.fillStyle = 'rgba(109,138,163,0.85)';
  g.font = '400 10px Rajdhani, Arial, sans-serif';
  g.fillText('24GE + 4SFP', 428, 38);
  return tex(c);
}

/* 配线架 */
function patchPanelTexture() {
  const [c, g] = cvs(512, 52);
  g.fillStyle = '#1a222a'; g.fillRect(0, 0, 512, 52);
  g.fillStyle = '#0d1318'; g.fillRect(0, 0, 22, 52); g.fillRect(490, 0, 22, 52);
  for (let i = 0; i < 24; i++) {
    const x = 34 + i * 19;
    g.fillStyle = '#0a1015'; g.fillRect(x, 12, 13, 26);
    g.strokeStyle = 'rgba(120,170,200,0.3)'; g.lineWidth = 1;
    g.strokeRect(x + 0.5, 12.5, 12, 25);
    g.fillStyle = 'rgba(34,211,238,0.35)'; g.fillRect(x + 4, 17, 5, 4);
  }
  g.fillStyle = 'rgba(180,215,235,0.8)';
  g.font = 'bold 12px Rajdhani, Arial, sans-serif';
  g.fillText('PP-01 · 24P CAT6', 34, 48);
  return tex(c);
}

/* 门观察窗（窗框 + 玻璃反光一张贴图） */
function doorWindowTexture() {
  const [c, g] = cvs(128, 180);
  g.fillStyle = '#39444c'; g.fillRect(0, 0, 128, 180);
  g.fillStyle = '#0b1a22'; g.fillRect(11, 11, 106, 158);
  const grd = g.createLinearGradient(11, 11, 117, 169);
  grd.addColorStop(0, 'rgba(160,210,235,0.26)');
  grd.addColorStop(0.42, 'rgba(160,210,235,0.05)');
  grd.addColorStop(1, 'rgba(160,210,235,0.16)');
  g.fillStyle = grd; g.fillRect(11, 11, 106, 158);
  g.strokeStyle = 'rgba(190,225,240,0.22)'; g.lineWidth = 1;
  g.strokeRect(11.5, 11.5, 105, 157);
  return tex(c);
}

/* 空调面板 */
function acPanelTexture(temp) {
  const [c, g] = cvs(256, 128);
  g.fillStyle = '#111a20'; g.fillRect(0, 0, 256, 128);
  g.strokeStyle = 'rgba(34,211,238,0.35)'; g.lineWidth = 2; g.strokeRect(2, 2, 252, 124);
  g.fillStyle = 'rgba(34,211,238,0.9)';
  g.font = 'bold 62px Rajdhani, Arial, sans-serif';
  g.textAlign = 'center';
  g.fillText(temp + '°', 128, 78);
  g.font = '400 18px Rajdhani, Arial, sans-serif';
  g.fillStyle = 'rgba(143,178,201,0.9)';
  g.fillText('SET TEMP · COOL', 128, 108);
  g.textAlign = 'left';
  return tex(c);
}

/* UPS LCD：常驻画布按需重绘，避免反复新建贴图 */
const lcdCanvas = cvs(256, 160);
const lcdTex = tex(lcdCanvas[0]);
function drawLcd(load, run) {
  const g = lcdCanvas[1];
  g.clearRect(0, 0, 256, 160);
  g.fillStyle = '#06131a'; g.fillRect(0, 0, 256, 160);
  g.strokeStyle = 'rgba(34,211,238,0.3)'; g.lineWidth = 2; g.strokeRect(2, 2, 252, 156);
  g.fillStyle = 'rgba(143,178,201,0.8)';
  g.font = '400 16px Rajdhani, Arial, sans-serif';
  g.fillText('LOAD', 18, 34);
  g.fillStyle = '#22d3ee';
  g.font = 'bold 46px Rajdhani, Arial, sans-serif';
  g.fillText(load + '%', 18, 82);
  g.fillStyle = 'rgba(29,74,104,0.8)'; g.fillRect(18, 94, 220, 10);
  g.fillStyle = '#2dd4a7'; g.fillRect(18, 94, 220 * clamp(load / 100, 0.02, 1), 10);
  g.fillStyle = 'rgba(143,178,201,0.8)';
  g.font = '400 15px Rajdhani, Arial, sans-serif';
  g.fillText('RUNTIME', 18, 130);
  g.fillStyle = '#dff3ff';
  g.font = 'bold 22px Rajdhani, Arial, sans-serif';
  g.textAlign = 'right';
  g.fillText(run + ' min', 238, 132);
  g.textAlign = 'left';
  g.fillStyle = '#2dd4a7';
  g.font = '400 14px Rajdhani, Arial, sans-serif';
  g.fillText('ONLINE · 220V', 18, 152);
  lcdTex.needsUpdate = true;
}
drawLcd(42, 26);

/* =========================================================
   4. 通用材质
   ========================================================= */
const boxGeo = new THREE.BoxGeometry(1, 1, 1);
const planeGeo = new THREE.PlaneGeometry(1, 1);
const ledGeo = new THREE.PlaneGeometry(1, 1);

const MAT = {
  floor: new THREE.MeshStandardMaterial({ map: floorTexture(), roughness: 0.58, metalness: 0.3, color: 0xffffff }),
  wall: new THREE.MeshStandardMaterial({ color: 0x87929c, roughness: 0.94, metalness: 0.03, side: THREE.DoubleSide }),
  wallTop: new THREE.MeshBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.35, toneMapped: false }),
  ceiling: new THREE.MeshStandardMaterial({ color: 0xb6c1ca, roughness: 0.95, metalness: 0.02 }),
  skirting: new THREE.MeshStandardMaterial({ color: 0x5d6a74, roughness: 0.7, metalness: 0.2 }),
  curb: new THREE.MeshStandardMaterial({ color: 0x2c353c, roughness: 0.8, metalness: 0.25 }),
  rackMetal: new THREE.MeshStandardMaterial({ color: 0x2f3a45, roughness: 0.42, metalness: 0.72, emissive: 0x0a141c, emissiveIntensity: 0.8 }),
  rackPanel: new THREE.MeshStandardMaterial({ color: 0x18212a, roughness: 0.55, metalness: 0.5 }),
  rackDark: new THREE.MeshStandardMaterial({ color: 0x0d141a, roughness: 0.6, metalness: 0.4 }),
  serverBody: new THREE.MeshStandardMaterial({ color: 0x27313a, roughness: 0.45, metalness: 0.65 }),
  glass: new THREE.MeshStandardMaterial({
    color: 0xa9d8ea, transparent: true, opacity: 0.1, roughness: 0.06, metalness: 0.2,
    depthWrite: false, side: THREE.DoubleSide
  }),
  doorGlass: new THREE.MeshStandardMaterial({
    color: 0x9fd2e6, transparent: true, opacity: 0.16, roughness: 0.08, metalness: 0.2,
    depthWrite: false, side: THREE.DoubleSide
  }),
  metal: new THREE.MeshStandardMaterial({ color: 0x3a4650, roughness: 0.45, metalness: 0.8 }),
  tray: new THREE.MeshStandardMaterial({ color: 0x4a5763, roughness: 0.5, metalness: 0.75 }),
  plastic: new THREE.MeshStandardMaterial({ color: 0x1b232a, roughness: 0.7, metalness: 0.15 })
};

const LED_MATS = {};
function ledMat(color) {
  const k = color.toString(16);
  if (!LED_MATS[k]) LED_MATS[k] = new THREE.MeshBasicMaterial({ color, toneMapped: false });
  return LED_MATS[k];
}

const world = new THREE.Group();
scene.add(world);

const pickables = [];
const LEDS = [];      // 闪烁的端口灯
const LABELS = [];
const DEV = {};       // key -> rec

function registerPick(mesh, rec) {
  mesh.userData.rec = rec;
  pickables.push(mesh);
}

/* =========================================================
   5. 房间：地面 / 剖切墙 / 顶棚 / 灯带
   ========================================================= */
const floor = new THREE.Mesh(new THREE.PlaneGeometry(ROOM.w, ROOM.d), MAT.floor);
floor.rotation.x = -Math.PI / 2;
floor.receiveShadow = true;
world.add(floor);

const basePlate = new THREE.Mesh(
  new THREE.BoxGeometry(ROOM.w + 1.4, 0.16, ROOM.d + 1.4),
  new THREE.MeshStandardMaterial({ color: 0x0a121a, roughness: 0.85, metalness: 0.4 })
);
basePlate.position.y = -0.09;
basePlate.receiveShadow = true;
world.add(basePlate);

/* 房间外景：极淡的网格，暗示"浮在暗场里的模型" */
(function outGrid() {
  const pts = [], S = 14, step = 0.6;
  for (let i = -S; i <= S; i += step) {
    pts.push(-S, -0.005, i, S, -0.005, i, i, -0.005, -S, i, -0.005, S);
  }
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
  world.add(new THREE.LineSegments(g, new THREE.LineBasicMaterial({
    color: 0x1b4f6b, transparent: true, opacity: 0.16, toneMapped: false
  })));
})();

/* 剖切：保留背墙（-Z）与左墙（-X），近镜头的右墙与前墙只留 9cm 矮坎 */
const T = 0.1;
function wallBox(w, h, d, x, y, z, mat = MAT.wall) {
  const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), mat);
  m.position.set(x, y, z);
  m.receiveShadow = true;
  world.add(m);
  return m;
}
/* 背墙 */
wallBox(ROOM.w + 0.2, ROOM.h, T, 0, ROOM.h / 2, -HZ - T / 2);
/* 左墙（留门洞 z 0.58 → 1.53） */
wallBox(T, ROOM.h, (DOORZ - 0.475) + HZ, -HX - T / 2, ROOM.h / 2, (-HZ + DOORZ - 0.475) / 2);
wallBox(T, ROOM.h, HZ - (DOORZ + 0.475), -HX - T / 2, ROOM.h / 2, (DOORZ + 0.475 + HZ) / 2);
wallBox(T, ROOM.h - 2.05, 0.95, -HX - T / 2, 2.05 + (ROOM.h - 2.05) / 2, DOORZ);

/* 踢脚线 */
wallBox(ROOM.w, 0.09, 0.02, 0, 0.045, -HZ + 0.01, MAT.skirting);
wallBox(0.02, 0.09, ROOM.d, -HX + 0.01, 0.045, 0, MAT.skirting);

/* 矮坎（剖切边缘）+ 发光压边 */
wallBox(ROOM.w + 0.1, 0.09, T, 0, 0.045, HZ + T / 2, MAT.curb);
wallBox(T, 0.09, ROOM.d + 0.1, HX + T / 2, 0.045, 0, MAT.curb);
const edgeA = new THREE.Mesh(new THREE.BoxGeometry(ROOM.w + 0.1, 0.012, 0.014), MAT.wallTop);
edgeA.position.set(0, 0.096, HZ + T / 2);
world.add(edgeA);
const edgeB = new THREE.Mesh(new THREE.BoxGeometry(0.014, 0.012, ROOM.d + 0.1), MAT.wallTop);
edgeB.position.set(HX + T / 2, 0.096, 0);
world.add(edgeB);

/* 墙顶发光压边（示意剖切面） */
const topEdgeA = new THREE.Mesh(new THREE.BoxGeometry(ROOM.w + 0.2, 0.014, 0.016), MAT.wallTop);
topEdgeA.position.set(0, ROOM.h + 0.007, -HZ - T / 2);
world.add(topEdgeA);

/* 顶棚：只留剖切轮廓线（部分顶棚不渲染，任何角度都能看进房间） */
const ceilOutline = (function () {
  const y = ROOM.h;
  const pts = [
    [-HX, y, -HZ], [HX, y, -HZ], [HX, y, HZ], [-HX, y, HZ], [-HX, y, -HZ]
  ].map(([x, yy, z]) => new THREE.Vector3(x, yy, z));
  const l = new THREE.Line(
    new THREE.BufferGeometry().setFromPoints(pts),
    new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.22, toneMapped: false })
  );
  world.add(l);
  return l;
})();

/* 三盏日光灯带（明装灯具，吊杆到剖切面） */
const lampFixtures = [];
LAMP_Z.forEach((z) => LAMP_X.forEach((lx) => {
  const housing = new THREE.Mesh(new THREE.BoxGeometry(1.5, 0.055, 0.13), MAT.metal);
  housing.position.set(lx, ROOM.h - 0.06, z);
  world.add(housing);
  const tube = new THREE.Mesh(
    new THREE.PlaneGeometry(1.42, 0.09),
    new THREE.MeshBasicMaterial({ color: 0xeaf6ff, toneMapped: false })
  );
  tube.rotation.x = Math.PI / 2;
  tube.position.set(lx, ROOM.h - 0.09, z);
  world.add(tube);
  /* 吊杆 + 吸顶盘 */
  for (const dx of [-0.55, 0.55]) {
    const rod = new THREE.Mesh(new THREE.CylinderGeometry(0.006, 0.006, 0.1, 6), MAT.metal);
    rod.position.set(lx + dx, ROOM.h - 0.005, z);
    world.add(rod);
    const cap = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.018, 0.1), MAT.metal);
    cap.position.set(lx + dx, ROOM.h + 0.045, z);
    world.add(cap);
  }
  /* 地面光斑 */
  const pool = new THREE.Mesh(
    new THREE.PlaneGeometry(2.2, 1.4),
    new THREE.MeshBasicMaterial({
      map: glowTex, color: 0xbfe4ff, transparent: true, opacity: 0.13,
      blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
    })
  );
  pool.rotation.x = -Math.PI / 2;
  pool.position.set(lx, 0.008, z);
  world.add(pool);
  lampFixtures.push({ tube, pool });
}));

/* 门（带观察窗） */
(function buildDoor() {
  const g = new THREE.Group();
  const leaf = new THREE.Mesh(new THREE.BoxGeometry(0.05, 2.02, 0.92), new THREE.MeshStandardMaterial({
    color: 0x87929c, roughness: 0.62, metalness: 0.45
  }));
  leaf.position.set(-HX + 0.015, 1.01, DOORZ);
  leaf.castShadow = true;
  g.add(leaf);
  /* 观察窗（窗框 + 玻璃反光画在同一张贴图里） */
  const win = new THREE.Mesh(
    new THREE.PlaneGeometry(0.4, 0.56),
    new THREE.MeshBasicMaterial({ map: doorWindowTexture(), toneMapped: false })
  );
  win.rotation.y = Math.PI / 2;
  win.position.set(-HX + 0.043, 1.46, DOORZ);
  g.add(win);
  /* 门框 */
  const frameMat = new THREE.MeshStandardMaterial({ color: 0x515d66, roughness: 0.6, metalness: 0.5 });
  [DOORZ - 0.455, DOORZ + 0.455].forEach((z) => {
    const p = new THREE.Mesh(new THREE.BoxGeometry(0.1, 2.12, 0.05), frameMat);
    p.position.set(-HX + 0.02, 1.06, z);
    g.add(p);
  });
  const head = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.06, 0.98), frameMat);
  head.position.set(-HX + 0.02, 2.09, DOORZ);
  g.add(head);
  /* 把手 */
  const handle = new THREE.Mesh(new THREE.BoxGeometry(0.03, 0.12, 0.028), MAT.metal);
  handle.position.set(-HX + 0.055, 1.02, DOORZ + 0.365);
  g.add(handle);
  world.add(g);
})();

/* 配电箱（左墙） */
(function buildDistBox() {
  const g = new THREE.Group();
  const body = new THREE.Mesh(new THREE.BoxGeometry(0.11, 0.56, 0.4), new THREE.MeshStandardMaterial({
    color: 0x8a949c, roughness: 0.55, metalness: 0.5
  }));
  body.position.set(-HX + 0.055, 1.5, 0.02);
  body.castShadow = true;
  g.add(body);
  const seam = new THREE.Mesh(new THREE.BoxGeometry(0.005, 0.5, 0.34), MAT.rackDark);
  seam.position.set(-HX + 0.112, 1.5, 0.02);
  g.add(seam);
  const led = new THREE.Mesh(ledGeo, ledMat(COL.ok));
  led.scale.set(0.014, 0.014, 1);
  led.position.set(-HX + 0.114, 1.72, 0.16);
  g.add(led);
  /* 电缆进线 */
  const cable = new THREE.Mesh(new THREE.CylinderGeometry(0.012, 0.012, 0.62, 6), MAT.rackDark);
  cable.position.set(-HX + 0.08, 0.92, -0.1);
  g.add(cable);
  world.add(g);
})();

/* 应急灯（门上方） */
(function buildEmergency() {
  const body = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.16, 0.34), MAT.plastic);
  body.position.set(-HX + 0.05, Math.min(2.36, ROOM.h - 0.2), DOORZ);
  world.add(body);
  for (const dz of [-0.09, 0.09]) {
    const eye = new THREE.Mesh(new THREE.CylinderGeometry(0.036, 0.036, 0.02, 12), ledMat(0x9ff0d8));
    eye.rotation.z = Math.PI / 2;
    eye.position.set(-HX + 0.105, Math.min(2.34, ROOM.h - 0.22), DOORZ + dz);
    world.add(eye);
  }
})();

/* 烟感（顶棚） */
(function buildSmoke() {
  const d = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.075, 0.035, 16), new THREE.MeshStandardMaterial({ color: 0xc8d2d8, roughness: 0.7 }));
  d.position.set(0.7, ROOM.h - 0.02, -0.9);
  world.add(d);
})();

/* 地面尺寸标注（强调"一间房"的尺度） */
(function dims() {
  const mat = new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.4, toneMapped: false });
  const p = (arr) => new THREE.BufferGeometry().setFromPoints(arr.map(([x, z]) => new THREE.Vector3(x, 0.014, z)));
  const zA = HZ + 0.18, xB = HX + 0.17;
  world.add(new THREE.Line(p([[-HX, zA], [HX, zA]]), mat));
  world.add(new THREE.Line(p([[-HX, zA - 0.08], [-HX, zA + 0.08]]), mat));
  world.add(new THREE.Line(p([[HX, zA - 0.08], [HX, zA + 0.08]]), mat));
  world.add(new THREE.Line(p([[xB, -HZ], [xB, HZ]]), mat));
  world.add(new THREE.Line(p([[xB - 0.08, -HZ], [xB + 0.08, -HZ]]), mat));
  world.add(new THREE.Line(p([[xB - 0.08, HZ], [xB + 0.08, HZ]]), mat));
})();

/* =========================================================
   6. 机柜（按站点数据：1–n 台，42U / 24U 等；服务器、交换机按 U 位安装）
   ========================================================= */
const trayY = Math.min(2.42, ROOM.h - 0.38);
const serverRecs = [];
const swRecs = [];
const rackRecs = [];
const doorGlasses = [];

function buildRack(R) {
  const rackG = new THREE.Group();
  rackG.position.set(R.x, 0, R.z);
  world.add(rackG);
  const RW = R.w, RD = R.d, RH = R.h;
  const stripH = R.u * U;

  const plinth = new THREE.Mesh(new THREE.BoxGeometry(RW, 0.07, RD), MAT.rackDark);
  plinth.position.y = 0.035;
  plinth.castShadow = true; plinth.receiveShadow = true;
  rackG.add(plinth);
  const cap = new THREE.Mesh(new THREE.BoxGeometry(RW + 0.02, 0.05, RD + 0.02), MAT.rackMetal);
  cap.position.y = RH - 0.025;
  cap.castShadow = true;
  rackG.add(cap);
  for (const sx of [-1, 1]) for (const sz of [-1, 1]) {
    const post = new THREE.Mesh(new THREE.BoxGeometry(0.03, RH - 0.1, 0.03), MAT.rackMetal);
    post.position.set(sx * (RW / 2 - 0.02), 0.07 + (RH - 0.1) / 2, sz * (RD / 2 - 0.02));
    rackG.add(post);
  }
  for (const sx of [-1, 1]) {
    const side = new THREE.Mesh(new THREE.BoxGeometry(0.014, RH - 0.12, RD - 0.04), MAT.rackPanel);
    side.position.set(sx * (RW / 2 - 0.005), 0.07 + (RH - 0.12) / 2, 0);
    rackG.add(side);
  }
  const backPanel = new THREE.Mesh(new THREE.BoxGeometry(RW - 0.03, RH - 0.12, 0.012), MAT.rackPanel);
  backPanel.position.set(0, 0.07 + (RH - 0.12) / 2, -RD / 2 + 0.01);
  rackG.add(backPanel);

  /* U 位刻度条（左右内侧） */
  const uTex = uScaleTexture(R.u);
  for (const sx of [-1, 1]) {
    const strip = new THREE.Mesh(
      new THREE.PlaneGeometry(0.026, stripH),
      new THREE.MeshBasicMaterial({ map: uTex, transparent: true, toneMapped: false })
    );
    strip.position.set(sx * 0.243, U0 + stripH / 2, RD / 2 - 0.035);
    rackG.add(strip);
  }

  /* 前门：半透明玻璃 + 金属框 + 把手 */
  for (const sx of [-1, 1]) {
    const bar = new THREE.Mesh(new THREE.BoxGeometry(0.028, RH - 0.1, 0.03), MAT.rackMetal);
    bar.position.set(sx * (RW / 2 - 0.014), RH / 2, RD / 2 + 0.005);
    rackG.add(bar);
  }
  for (const sy of [1, -1]) {
    const bar = new THREE.Mesh(new THREE.BoxGeometry(RW - 0.02, 0.03, 0.03), MAT.rackMetal);
    bar.position.set(0, RH / 2 + sy * (RH / 2 - 0.05), RD / 2 + 0.005);
    rackG.add(bar);
  }
  const doorGlass = new THREE.Mesh(new THREE.PlaneGeometry(RW - 0.06, RH - 0.12), MAT.glass);
  doorGlass.position.set(0, RH / 2, RD / 2 + 0.006);
  doorGlass.renderOrder = 3;
  rackG.add(doorGlass);
  doorGlasses.push(doorGlass);
  const doorHandle = new THREE.Mesh(new THREE.BoxGeometry(0.022, 0.16, 0.03), MAT.metal);
  doorHandle.position.set(RW / 2 - 0.055, RH * 0.525, RD / 2 + 0.022);
  rackG.add(doorHandle);

  const rackInner = new THREE.Group();
  rackG.add(rackInner);
  function mountBox(w, h, d, x, y, z, mat) {
    const m = new THREE.Mesh(boxGeo, mat);
    m.scale.set(w, h, d);
    m.position.set(x, y, z);
    m.castShadow = true;
    rackInner.add(m);
    return m;
  }

  /* 底部 2U 理线 */
  mountBox(0.44, 2 * U - 0.004, 0.4, 0, uY(1, 2), 0.16, MAT.rackDark);
  for (let i = 0; i < 4; i++) {
    const loop = new THREE.Mesh(new THREE.TorusGeometry(0.026, 0.005, 5, 14), MAT.metal);
    loop.rotation.y = Math.PI / 2;
    loop.position.set(-0.15 + i * 0.1, uY(1, 2) + 0.012, 0.28);
    rackInner.add(loop);
  }

  /* 服务器（按 U 位；没写 U 位的从 U11 / U5 起依次排） */
  const mine = (d) => (d.rack || RACKS[0].key) === R.key;
  let nextU = R.u >= 30 ? 11 : 5;
  const recs = [];
  SRV_DEVS.filter(mine).forEach((d) => {
    const span = Math.max(1, Math.min(4, +d.h || 2));
    const uu = +d.u || nextU;
    nextU = uu + span;
    const role = pick(d, 'role');
    const s = { id: d.id, role, model: d.model || '' };
    const y = uY(uu, span);
    const hh = span * U - 0.004;
    const body = mountBox(0.44, hh, 0.62, 0, y, 0.05, MAT.serverBody);
    const face = new THREE.Mesh(planeGeo, new THREE.MeshBasicMaterial({ map: serverFaceTexture(s), toneMapped: false }));
    face.scale.set(0.44, hh, 1);
    face.position.set(0, y, 0.362);
    rackInner.add(face);
    const ledMats = [];
    [[-0.196, 0.012], [0.196, 0.012], [0.196, -0.014]].forEach(([lx, ly], i) => {
      const m = new THREE.MeshBasicMaterial({ color: i === 0 ? COL.ok : COL.cy, transparent: true, opacity: 0.9, toneMapped: false });
      const led = new THREE.Mesh(ledGeo, m);
      led.scale.set(0.006, 0.006, 1);
      led.position.set(lx, y + ly, 0.365);
      rackInner.add(led);
      ledMats.push(m);
    });
    const barMat = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 0.6, toneMapped: false });
    const bar = new THREE.Mesh(ledGeo, barMat);
    bar.scale.set(0.36, 0.0035, 1);
    bar.position.set(0, y - hh / 2 + 0.006, 0.364);
    rackInner.add(bar);
    const anchor = new THREE.Object3D();
    anchor.position.set(0, y + 0.045, 0.36);
    rackInner.add(anchor);
    const cpu = +M(d, 'cpu', 30), mem = +M(d, 'mem', 50);
    const rec = {
      kind: 'server', key: d.key, id: d.id, role, model: d.model || '', ip: M(d, 'ip', '—'), up: M(d, 'up', '—'), u: uu, span,
      cpu, mem, base: cpu, memBase: mem, status: d.status || 'ok', statusBase: d.status || 'ok', obj: d.obj || '', rackKey: R.key,
      group: rackG, boxObj: body, anchor, ledMats, barMat,
      center: new THREE.Vector3(R.x, y, R.z + 0.36)
    };
    registerPick(body, rec);
    registerPick(face, rec);
    DEV[d.key] = rec;
    serverRecs.push(rec);
    recs.push(rec);
  });

  /* 交换机（顶部，堆叠） */
  const sws = SW_DEVS.filter(mine).map((d, i) => ({ d, u: +d.u || (R.u >= 30 ? R.u - 11 - i : R.u - 5 - i) }))
    .sort((p, q) => q.u - p.u);
  const myRecs = [];
  sws.forEach(({ d, u: uu }, idx) => {
    const s = { id: d.id };
    const y = uY(uu, 1);
    const hh = U - 0.003;
    const body = mountBox(0.44, hh, 0.5, 0, y, 0.09, MAT.rackDark);
    const face = new THREE.Mesh(planeGeo, new THREE.MeshBasicMaterial({ map: switchFaceTexture(s), toneMapped: false }));
    face.scale.set(0.44, hh, 1);
    face.position.set(0, y, 0.342);
    rackInner.add(face);
    const ports = [];
    for (let i = 0; i < 12; i++) {
      const col = i % 6, row = Math.floor(i / 6);
      const m = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 0.8, toneMapped: false });
      const led = new THREE.Mesh(ledGeo, m);
      led.scale.set(0.0055, 0.0045, 1);
      led.position.set(-0.128 + col * 0.0215, y + 0.009 - row * 0.0145, 0.344);
      rackInner.add(led);
      ports.push({ mat: m, ph: Math.random() * 12 });
    }
    const sfpMats = [];
    for (let i = 0; i < 4; i++) {
      const m = new THREE.MeshBasicMaterial({ color: COL.cy2, transparent: true, opacity: 0.9, toneMapped: false });
      const led = new THREE.Mesh(ledGeo, m);
      led.scale.set(0.005, 0.007, 1);
      led.position.set(0.148 + i * 0.0125, y, 0.344);
      rackInner.add(led);
      sfpMats.push(m);
    }
    const anchor = new THREE.Object3D();
    anchor.position.set(0, y + 0.05, 0.35);
    rackInner.add(anchor);
    const util = +M(d, 'util', 20);
    const rec = {
      kind: 'switch', key: d.key, id: d.id, role: pick(d, 'role'), util, base: util, status: d.status || 'ok', statusBase: d.status || 'ok',
      up: M(d, 'up', '126 天 03 时'), model: d.model || 'S5735S-L24T4S · 24GE + 4SFP', ports: M(d, 'ports', ''), u: uu, obj: d.obj || '',
      stack: sws.length > 1 ? (idx === sws.length - 1 ? 'master' : 'backup') : '', rackKey: R.key,
      group: rackG, boxObj: body, anchor, portLeds: ports, sfpMats,
      center: new THREE.Vector3(R.x, y, R.z + 0.35)
    };
    registerPick(body, rec);
    registerPick(face, rec);
    DEV[d.key] = rec;
    swRecs.push(rec);
    myRecs.push(rec);
    LEDS.push({ ports, sfpMats });
  });
  const topU = sws.length ? sws[0].u : Math.min(R.u - 3, nextU + 2);

  /* 两台交换机之间的堆叠线 */
  if (sws.length > 1) {
    const a = new THREE.Vector3(0.15, uY(sws[0].u, 1), 0.33);
    const b2 = new THREE.Vector3(0.15, uY(sws[sws.length - 1].u, 1), 0.33);
    const curve = new THREE.CatmullRomCurve3([a, a.clone().add(new THREE.Vector3(0.09, 0, 0.05)), b2.clone().add(new THREE.Vector3(0.09, 0, 0.05)), b2]);
    rackInner.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 24, 0.0035, 6, false),
      new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.85, toneMapped: false })));
  }
  /* 配线架 + 理线环（交换机上方） */
  if (topU + 2 <= R.u) {
    const y = uY(topU + 1, 1);
    mountBox(0.44, U - 0.003, 0.28, 0, y, 0.2, MAT.rackDark);
    const face = new THREE.Mesh(planeGeo, new THREE.MeshBasicMaterial({ map: patchPanelTexture(), toneMapped: false }));
    face.scale.set(0.44, U - 0.003, 1);
    face.position.set(0, y, 0.342);
    rackInner.add(face);
    const y2 = uY(topU + 2, 1);
    for (let i = 0; i < 3; i++) {
      const ring = new THREE.Mesh(new THREE.TorusGeometry(0.028, 0.005, 6, 16), MAT.metal);
      ring.position.set(-0.12 + i * 0.12, y2, 0.2);
      rackInner.add(ring);
    }
    const bar = new THREE.Mesh(new THREE.BoxGeometry(0.4, 0.012, 0.03), MAT.metal);
    bar.position.set(0, y2 - 0.03, 0.2);
    rackInner.add(bar);
  }
  /* 机柜顶部线缆 → 桥架 */
  for (let i = 0; i < 3; i++) {
    const x = -0.1 + i * 0.1;
    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(x, RH - 0.02, -0.1 + i * 0.06),
      new THREE.Vector3(x, Math.min(RH + 0.18, trayY - 0.05), -0.05 + i * 0.06),
      new THREE.Vector3(x, trayY, -0.02 + i * 0.05)
    ]);
    rackInner.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 20, 0.007, 5, false),
      new THREE.MeshStandardMaterial({ color: 0x1d2a33, roughness: 0.7, metalness: 0.3 })));
  }

  const d = R.dev;
  const rec = {
    kind: 'rack', key: d.key, id: d.id, role: pick(d, 'role') || zh(R.u + 'U 标准机柜'),
    model: d.model || ('600 × 900 × ' + Math.round(RH * 1000) + ' mm · ' + R.u + 'U'), status: d.status || 'ok', statusBase: d.status || 'ok',
    u: R.u, uUsed: +M(d, 'u_used', recs.reduce((a, r) => a + r.span, 0) + myRecs.length + 4), temp: +M(d, 'temp', 24.2),
    power: +M(d, 'power_kw', 1.2), powerBase: +M(d, 'power_kw', 1.2), nSrv: recs.length, nSw: myRecs.length, obj: d.obj || '',
    rack: R, group: rackG, boxObj: cap, anchor: new THREE.Object3D(),
    center: new THREE.Vector3(R.x, RH / 2, R.z + 0.45)
  };
  rec.anchor.position.set(0, RH + 0.34, 0.1);
  rackG.add(rec.anchor);
  [plinth, cap, backPanel].forEach((m) => registerPick(m, rec));
  DEV[d.key] = rec;
  rackRecs.push(rec);
  return rec;
}
RACKS.forEach(buildRack);
const rackRec = rackRecs[0];
const U_TOTAL = RACKS.reduce((a, r) => a + r.u, 0);

/* =========================================================
   7. UPS / 空调 / AP
   ========================================================= */
/* —— UPS 塔式 —— */
const UPS = { x: RACK_LAST.x + 0.66, z: -HZ + 0.36, w: 0.34, d: 0.5, h: 0.86 };
const upsG = new THREE.Group();
upsG.position.set(UPS.x, 0, UPS.z);
world.add(upsG);

const upsBody = new THREE.Mesh(new THREE.BoxGeometry(UPS.w, UPS.h, UPS.d), new THREE.MeshStandardMaterial({
  color: 0x2a333c, roughness: 0.48, metalness: 0.6, emissive: 0x0a1218, emissiveIntensity: 0.7
}));
upsBody.position.y = UPS.h / 2;
upsBody.castShadow = true; upsBody.receiveShadow = true;
upsG.add(upsBody);

/* 前面板 + LCD */
const upsPanel = new THREE.Mesh(new THREE.BoxGeometry(UPS.w - 0.03, UPS.h - 0.06, 0.012), MAT.rackDark);
upsPanel.position.set(0, UPS.h / 2, UPS.d / 2 + 0.004);
upsG.add(upsPanel);

const upsLcdMat = new THREE.MeshBasicMaterial({ map: lcdTex, toneMapped: false });
const upsLcd = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.125), upsLcdMat);
upsLcd.position.set(0, 0.66, UPS.d / 2 + 0.012);
upsG.add(upsLcd);

/* 电池格栅 */
for (let i = 0; i < 7; i++) {
  const slat = new THREE.Mesh(new THREE.BoxGeometry(UPS.w - 0.08, 0.012, 0.012), MAT.metal);
  slat.position.set(0, 0.16 + i * 0.036, UPS.d / 2 + 0.008);
  upsG.add(slat);
}
/* 顶部状态灯 */
const upsLedMat = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 0.9, toneMapped: false });
const upsLed = new THREE.Mesh(ledGeo, upsLedMat);
upsLed.scale.set(0.05, 0.008, 1);
upsLed.position.set(0, UPS.h - 0.03, UPS.d / 2 + 0.012);
upsG.add(upsLed);

/* 输出电缆 → 机柜 */
(function upsCable() {
  const curve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(UPS.x + 0.1, 0.06, UPS.z + 0.24),
    new THREE.Vector3(UPS.x + 0.16, 0.03, UPS.z + 0.4),
    new THREE.Vector3(RACK_LAST.x + 0.24, 0.03, RACK_LAST.z + 0.5),
    new THREE.Vector3(RACK_LAST.x + 0.24, 0.14, RACK_LAST.z + 0.44)
  ]);
  const tube = new THREE.Mesh(
    new THREE.TubeGeometry(curve, 26, 0.012, 6, false),
    new THREE.MeshStandardMaterial({ color: 0x151d24, roughness: 0.8, metalness: 0.2 })
  );
  world.add(tube);
})();

const upsAnchor = new THREE.Object3D();
upsAnchor.position.set(0, UPS.h + 0.24, 0);
upsG.add(upsAnchor);

const upsRec = {
  kind: 'ups', key: UPS_DEV ? UPS_DEV.key : 'ups', id: UPS_DEV ? UPS_DEV.id : 'UPS-01', role: UPS_DEV ? pick(UPS_DEV, 'role') : '在线式 UPS',
  model: UPS_DEV ? UPS_DEV.model : '', status: UPS_DEV ? UPS_DEV.status : 'ok', obj: UPS_DEV ? UPS_DEV.obj || '' : '',
  load: +M(UPS_DEV, 'load', 42), loadBase: +M(UPS_DEV, 'load', 42), run: +M(UPS_DEV, 'run', 26), vin: +M(UPS_DEV, 'vin', 220),
  batt: M(UPS_DEV, 'batt', '—'),
  group: upsG, boxObj: upsBody, anchor: upsAnchor, ledMat: upsLedMat, lcdMat: upsLcdMat,
  center: new THREE.Vector3(UPS.x, 0.5, UPS.z + 0.25)
};
if (UPS_DEV) { [upsBody, upsPanel].forEach((m) => registerPick(m, upsRec)); DEV[upsRec.key] = upsRec; } else upsG.visible = false;

/* —— 壁挂空调 —— */
const AC = { x: -HX + 0.16, y: 2.02, z: -0.85, w: 0.24, h: 0.32, d: 0.95 };
const acG = new THREE.Group();
acG.position.set(AC.x, AC.y, AC.z);
world.add(acG);

const acBody = new THREE.Mesh(new THREE.BoxGeometry(AC.w, AC.h, AC.d), new THREE.MeshStandardMaterial({
  color: 0xc6cfd6, roughness: 0.5, metalness: 0.25
}));
acBody.castShadow = true;
acG.add(acBody);

/* 出风格栅（朝 +X 与下方） */
const grille = new THREE.Mesh(new THREE.BoxGeometry(0.02, 0.055, AC.d - 0.08), MAT.rackDark);
grille.position.set(AC.w / 2 + 0.005, -AC.h / 2 + 0.06, 0);
acG.add(grille);
for (let i = 0; i < 8; i++) {
  const slat = new THREE.Mesh(new THREE.BoxGeometry(0.008, 0.05, 0.02), MAT.metal);
  slat.position.set(AC.w / 2 + 0.014, -AC.h / 2 + 0.06, -0.36 + i * 0.1);
  acG.add(slat);
}
/* 面板显示 */
const acPanelMat = new THREE.MeshBasicMaterial({ map: acPanelTexture(22), toneMapped: false });
const acPanel = new THREE.Mesh(new THREE.PlaneGeometry(0.17, 0.085), acPanelMat);
acPanel.rotation.y = Math.PI / 2;
acPanel.position.set(AC.w / 2 + 0.004, 0.06, 0.28);
acG.add(acPanel);
/* 运行灯 */
const acLedMat = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 0.9, toneMapped: false });
const acLed = new THREE.Mesh(ledGeo, acLedMat);
acLed.scale.set(0.01, 0.01, 1);
acLed.rotation.y = Math.PI / 2;
acLed.position.set(AC.w / 2 + 0.005, 0.06, 0.14);
acG.add(acLed);

const acAnchor = new THREE.Object3D();
acAnchor.position.set(0.1, AC.h / 2 + 0.14, 0);
acG.add(acAnchor);

const acRec = {
  kind: 'ac', key: AC_DEV ? AC_DEV.key : 'ac', id: AC_DEV ? AC_DEV.id : 'AC-01', role: AC_DEV ? pick(AC_DEV, 'role') : '壁挂式空调',
  model: AC_DEV ? AC_DEV.model : '', status: AC_DEV ? AC_DEV.status : 'ok', obj: AC_DEV ? AC_DEV.obj || '' : '',
  setT: +M(AC_DEV, 'set_t', 22), retT: +M(AC_DEV, 'ret_t', 24.6), acLoad: +M(AC_DEV, 'load', 50), mode: '制冷 · 自动风',
  group: acG, boxObj: acBody, anchor: acAnchor, ledMat: acLedMat, panelMat: acPanelMat,
  center: new THREE.Vector3(AC.x, AC.y, AC.z)
};
if (AC_DEV) { [acBody, grille].forEach((m) => registerPick(m, acRec)); DEV[acRec.key] = acRec; } else acG.visible = false;

/* —— 吸顶 AP —— */
const AP = { x: RACK.x + 1.54, y: ROOM.h - 0.06, z: HZ * 0.13 };
const apG = new THREE.Group();
apG.position.set(AP.x, AP.y, AP.z);
world.add(apG);

const apDisc = new THREE.Mesh(new THREE.CylinderGeometry(0.105, 0.105, 0.028, 28), new THREE.MeshStandardMaterial({
  color: 0xdfe6ea, roughness: 0.55, metalness: 0.2
}));
apG.add(apDisc);
const apRing = new THREE.Mesh(new THREE.TorusGeometry(0.088, 0.005, 6, 28), ledMat(COL.cy));
apRing.rotation.x = Math.PI / 2;
apRing.position.y = -0.016;
apG.add(apRing);

/* 覆盖波纹 */
const apRings = [0, 1, 2].map((i) => {
  const m = new THREE.Mesh(
    new THREE.RingGeometry(0.93, 1, 96),
    new THREE.MeshBasicMaterial({
      color: COL.cy, transparent: true, opacity: 0.4, side: THREE.DoubleSide,
      blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
    })
  );
  m.rotation.x = -Math.PI / 2;
  m.position.set(AP.x, ROOM.h - 0.3, AP.z);
  world.add(m);
  return { m, t: i / 3 };
});
/* 覆盖锥体（极淡） */
const apCone = new THREE.Mesh(
  new THREE.ConeGeometry(1.5, 2.2, 32, 1, true),
  new THREE.MeshBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.045, side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
  })
);
apCone.position.set(AP.x, AP.y - 1.12, AP.z);
world.add(apCone);

const apAnchor = new THREE.Object3D();
apAnchor.position.set(0, -0.14, 0);
apG.add(apAnchor);

const apRec = {
  kind: 'ap', key: AP_DEV ? AP_DEV.key : 'ap', id: AP_DEV ? AP_DEV.id : 'AP-01', role: AP_DEV ? pick(AP_DEV, 'role') : '无线接入点',
  model: AP_DEV ? AP_DEV.model : '', status: AP_DEV ? AP_DEV.status : 'ok', obj: AP_DEV ? AP_DEV.obj || '' : '',
  term: +M(AP_DEV, 'clients', 6), ch: M(AP_DEV, 'ch', '5G · CH 44'), rssi: +M(AP_DEV, 'rssi', -58),
  group: apG, boxObj: apDisc, anchor: apAnchor,
  center: new THREE.Vector3(AP.x, AP.y, AP.z)
};
if (AP_DEV) { registerPick(apDisc, apRec); DEV[apRec.key] = apRec; } else { apG.visible = false; apCone.visible = false; apRings.forEach((r) => { r.m.visible = false; }); }

/* 终端抽象点（覆盖范围内的极简终端） */
const TERMS = AP_DEV ? [
  { x: HX - 0.83, z: HZ * 0.52, kind: 'laptop' },
  { x: -HX + 1.7, z: HZ * 0.76, kind: 'phone' },
  { x: HX - 0.59, z: -HZ * 0.16, kind: 'laptop' }
] : [];
TERMS.forEach((t) => {
  const g = new THREE.Group();
  const mat = new THREE.MeshBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.4, toneMapped: false, wireframe: true
  });
  if (t.kind === 'laptop') {
    const b = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.008, 0.15), mat);
    b.position.y = 0.004;
    g.add(b);
    const s = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.15, 0.006), mat);
    s.position.set(0, 0.075, -0.09);
    s.rotation.x = -0.3;
    g.add(s);
  } else {
    const b = new THREE.Mesh(new THREE.BoxGeometry(0.07, 0.008, 0.14), mat);
    b.position.y = 0.004;
    g.add(b);
  }
  const dot = new THREE.Sprite(new THREE.SpriteMaterial({
    map: glowTex, color: COL.cy, transparent: true, opacity: 0.35,
    blending: THREE.AdditiveBlending, depthWrite: false
  }));
  dot.scale.set(0.24, 0.24, 1);
  dot.position.y = 0.06;
  g.add(dot);
  g.position.set(t.x, 0.01, t.z);
  g.rotation.y = Math.random() * 1.2;
  world.add(g);
});

/* —— 空调冷气流 —— */
const AIR_N = 90;
const airGeo = new THREE.BufferGeometry();
const airPos = new Float32Array(AIR_N * 3);
const airData = [];
function resetAir(d, init) {
  d.z = AC.z - 0.43 + Math.random() * 0.86;
  d.y = init ? 1.9 - Math.random() * 1.7 : 1.9 - Math.random() * 0.12;
  d.x = AC.x + 0.07 + Math.random() * 0.06;
  d.sp = 0.24 + Math.random() * 0.3;
  d.ph = Math.random() * 6.28;
}
for (let i = 0; i < AIR_N; i++) {
  const d = { z: 0, y: 0, x: 0, sp: 0, ph: 0 };
  resetAir(d, true);
  airData.push(d);
}
airGeo.setAttribute('position', new THREE.BufferAttribute(airPos, 3));
const airPoints = new THREE.Points(airGeo, new THREE.PointsMaterial({
  map: glowTex, color: 0x9fe8ff, size: 0.032, transparent: true, opacity: 0.32,
  depthWrite: false, blending: THREE.AdditiveBlending, sizeAttenuation: true, toneMapped: false
}));
world.add(airPoints);
airPoints.visible = !!AC_DEV;

/* =========================================================
   8. 桥架 / 光端盒 / 上联集团专线
   ========================================================= */
/* 桥架：机柜顶 → 背墙右侧 */
const ODF_X = HX - 0.63;
const TRAY = { x0: RACK.x - 0.3, x1: ODF_X, z: RACK.z - 0.02 };
(function buildTray() {
  const len = TRAY.x1 - TRAY.x0;
  for (const dz of [-0.13, 0.13]) {
    const rail = new THREE.Mesh(new THREE.BoxGeometry(len, 0.05, 0.025), MAT.tray);
    rail.position.set((TRAY.x0 + TRAY.x1) / 2, trayY, TRAY.z + dz);
    world.add(rail);
  }
  const n = Math.floor(len / 0.24);
  for (let i = 0; i <= n; i++) {
    const rung = new THREE.Mesh(new THREE.BoxGeometry(0.022, 0.018, 0.28), MAT.tray);
    rung.position.set(TRAY.x0 + (i * len) / n, trayY - 0.03, TRAY.z);
    world.add(rung);
  }
  /* 吊杆 */
  for (const x of [TRAY.x0 + 0.3, TRAY.x0 + len * 0.55, TRAY.x1 - 0.1]) {
    const rod = new THREE.Mesh(new THREE.CylinderGeometry(0.006, 0.006, 0.32, 6), MAT.metal);
    rod.position.set(x, trayY + 0.18, TRAY.z);
    world.add(rod);
  }
  /* 桥架内的线束 */
  for (let i = 0; i < 4; i++) {
    const bundle = new THREE.Mesh(new THREE.CylinderGeometry(0.011, 0.011, len, 6), new THREE.MeshStandardMaterial({
      color: i === 0 ? 0x1f6b7a : 0x18222a, roughness: 0.75, metalness: 0.2
    }));
    bundle.rotation.z = Math.PI / 2;
    bundle.position.set((TRAY.x0 + TRAY.x1) / 2, trayY + 0.005, TRAY.z - 0.06 + i * 0.04);
    world.add(bundle);
  }
})();

/* 光端盒 ODF-01（背墙） */
const ODF = { x: ODF_X, y: Math.min(2.16, ROOM.h - 0.64), z: -HZ + 0.08 };
const odfG = new THREE.Group();
odfG.position.set(ODF.x, ODF.y, ODF.z);
world.add(odfG);

const odfBody = new THREE.Mesh(new THREE.BoxGeometry(0.34, 0.5, 0.13), new THREE.MeshStandardMaterial({
  color: 0x39454f, roughness: 0.5, metalness: 0.65
}));
odfBody.castShadow = true;
odfG.add(odfBody);

/* 适配器阵列 */
const odfFace = new THREE.Mesh(new THREE.PlaneGeometry(0.3, 0.42), new THREE.MeshBasicMaterial({
  map: (() => {
    const [c, g] = cvs(256, 352);
    g.fillStyle = '#1b242c'; g.fillRect(0, 0, 256, 352);
    for (let r = 0; r < 6; r++) for (let i = 0; i < 6; i++) {
      g.fillStyle = '#0a1015';
      g.fillRect(18 + i * 38, 40 + r * 44, 26, 26);
      g.strokeStyle = 'rgba(34,211,238,0.45)'; g.lineWidth = 1.5;
      g.strokeRect(18.5 + i * 38, 40.5 + r * 44, 25, 25);
    }
    g.fillStyle = '#dff3ff'; g.font = 'bold 22px Rajdhani, Arial, sans-serif';
    g.fillText(ODF_DEV ? ODF_DEV.id : 'ODF-01', 18, 30);
    g.fillStyle = 'rgba(143,178,201,0.9)'; g.font = '16px Rajdhani, Arial, sans-serif';
    g.textAlign = 'right'; g.fillText('12C · SM', 238, 30); g.textAlign = 'left';
    return tex(c);
  })(),
  toneMapped: false
}));
odfFace.position.set(0, 0, 0.068);
odfG.add(odfFace);

const odfAnchor = new THREE.Object3D();
odfAnchor.position.set(0, 0.4, 0.05);
odfG.add(odfAnchor);

const odfRec = {
  kind: 'odf', key: ODF_DEV ? ODF_DEV.key : 'odf', id: ODF_DEV ? ODF_DEV.id : 'ODF-01', role: ODF_DEV ? pick(ODF_DEV, 'role') : '光端盒 · 上联出口',
  model: ODF_DEV ? ODF_DEV.model : '12 芯单模 · SC/UPC 法兰盘', status: ODF_DEV ? ODF_DEV.status : 'ok', obj: ODF_DEV ? ODF_DEV.obj || '' : '',
  rx: M(ODF_DEV, 'rx', '-8.6 dBm'), tx: M(ODF_DEV, 'tx', '-2.1 dBm'), used: M(ODF_DEV, 'used', '2 芯'),
  group: odfG, boxObj: odfBody, anchor: odfAnchor,
  center: new THREE.Vector3(ODF.x, ODF.y, ODF.z)
};
registerPick(odfBody, odfRec);
DEV[odfRec.key] = odfRec;

/* 穿顶套管 */
const sleeve = new THREE.Mesh(new THREE.CylinderGeometry(0.038, 0.038, 0.16, 12, 1, true), MAT.metal);
sleeve.position.set(ODF.x, ROOM.h + 0.02, ODF.z - 0.02);
world.add(sleeve);

/* 机柜内光纤：核心交换机 → 桥架 → ODF */
const TOP_SW = swRecs.filter((r) => r.rackKey === RACK.key).sort((a, b) => b.u - a.u)[0];
const fiberIn = new THREE.CatmullRomCurve3([
  new THREE.Vector3(RACK.x + 0.18, TOP_SW ? TOP_SW.center.y : RACK.h - 0.4, RACK.z + 0.3),
  new THREE.Vector3(RACK.x + 0.2, RACK.h + 0.06, RACK.z + 0.16),
  new THREE.Vector3(RACK.x + 0.28, trayY - 0.02, TRAY.z),
  new THREE.Vector3(RACK.x + (ODF.x - RACK.x) * 0.5, trayY - 0.02, TRAY.z),
  new THREE.Vector3(ODF.x - 0.27, trayY - 0.02, TRAY.z),
  new THREE.Vector3(ODF.x - 0.02, trayY - 0.14, TRAY.z + 0.04),
  new THREE.Vector3(ODF.x, ODF.y + 0.24, ODF.z + 0.06)
]);
const fiberInMesh = new THREE.Mesh(
  new THREE.TubeGeometry(fiberIn, 90, 0.008, 6, false),
  new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.55, toneMapped: false })
);
world.add(fiberInMesh);

/* 专线出房间 → 集团总部 */
const WAN_NODE = new THREE.Vector3(HX + 1.73, ROOM.h + 0.36, -HZ + 0.3);
const wanCurve = new THREE.CatmullRomCurve3([
  new THREE.Vector3(ODF.x, ODF.y + 0.24, ODF.z + 0.05),
  new THREE.Vector3(ODF.x, ROOM.h + 0.16, ODF.z - 0.02),
  new THREE.Vector3(ODF.x + 0.43, ROOM.h + 0.22, -HZ + 0.16),
  new THREE.Vector3(HX + 0.5, ROOM.h + 0.5, -HZ + 0.28),
  new THREE.Vector3(HX + 1.15, ROOM.h + 0.5, -HZ + 0.4),
  new THREE.Vector3(WAN_NODE.x - 0.36, WAN_NODE.y, WAN_NODE.z)
]);
const wanTubeMat = new THREE.MeshBasicMaterial({
  color: COL.cy, transparent: true, opacity: 0.95, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
});
const wanTube = new THREE.Mesh(new THREE.TubeGeometry(wanCurve, 140, 0.016, 8, false), wanTubeMat);
world.add(wanTube);
const wanHalo = new THREE.Mesh(new THREE.TubeGeometry(wanCurve, 140, 0.052, 8, false), new THREE.MeshBasicMaterial({
  color: COL.cy, transparent: true, opacity: 0.11, blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
}));
world.add(wanHalo);

/* 数据包光点 */
const wanPackets = [];
for (let i = 0; i < 9; i++) {
  const sp = new THREE.Sprite(new THREE.SpriteMaterial({
    map: glowTex, color: COL.cy, transparent: true, opacity: 0.9,
    blending: THREE.AdditiveBlending, depthWrite: false
  }));
  sp.scale.setScalar(0.13);
  world.add(sp);
  wanPackets.push({ sp, t: i / 9, speed: 0.16 + Math.random() * 0.05 });
}

/* 集团总部节点 */
const wanG = new THREE.Group();
wanG.position.copy(WAN_NODE);
world.add(wanG);

const hexBody = new THREE.Mesh(
  new THREE.CylinderGeometry(0.34, 0.34, 0.1, 6),
  new THREE.MeshStandardMaterial({
    color: 0x0d2b38, roughness: 0.35, metalness: 0.7,
    emissive: 0x1d8ba6, emissiveIntensity: 1.5, transparent: true, opacity: 0.95
  })
);
hexBody.rotation.x = Math.PI / 2;
wanG.add(hexBody);

const hexEdge = new THREE.LineSegments(
  new THREE.EdgesGeometry(new THREE.CylinderGeometry(0.36, 0.36, 0.1, 6)),
  new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.9, toneMapped: false })
);
hexEdge.rotation.x = Math.PI / 2;
wanG.add(hexEdge);

const hexWire = new THREE.Mesh(
  new THREE.CylinderGeometry(0.52, 0.52, 0.52, 6, 1, true),
  new THREE.MeshBasicMaterial({ color: COL.cy, wireframe: true, transparent: true, opacity: 0.18, toneMapped: false })
);
hexWire.rotation.x = Math.PI / 2;
wanG.add(hexWire);

const wanRings = [0, 1].map((i) => {
  const r = new THREE.Mesh(
    new THREE.TorusGeometry(0.46 + i * 0.16, 0.005, 6, 64),
    new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.5 - i * 0.15, toneMapped: false })
  );
  r.rotation.x = Math.PI / 2;
  wanG.add(r);
  return r;
});

const wanGlow = new THREE.Sprite(new THREE.SpriteMaterial({
  map: glowTex, color: COL.cy, transparent: true, opacity: 0.6,
  blending: THREE.AdditiveBlending, depthWrite: false
}));
wanGlow.scale.set(2.4, 2.4, 1);
wanG.add(wanGlow);

const wanAnchor = new THREE.Object3D();
wanAnchor.position.set(0, 0.62, 0);
wanG.add(wanAnchor);

const WAN_BW = (WAN_DEV && WAN_DEV.bw) || (String(WAN_DEV && WAN_DEV.model || '').match(/(\d+(?:\.\d+)?\s*[MG]bps)/) || [, '100 Mbps'])[1];
const wanRec = {
  kind: 'wan', key: WAN_DEV ? WAN_DEV.key : 'wan', id: WAN_DEV ? pick(WAN_DEV, 'role') : '集团总部 · WAN', role: zh('专线出口 · ') + WAN_BW,
  model: (WAN_DEV ? WAN_DEV.model.split(' · ')[0] : 'MPLS VPN') + ' · ' + SITE_TITLE + ' ↔ ' + zh('集团总部'),
  status: WAN_DEV ? WAN_DEV.status : 'ok', obj: WAN_DEV ? WAN_DEV.obj || '' : '', link: WAN_DEV ? WAN_DEV.model.split(' · ')[0] : 'MPLS VPN',
  group: wanG, boxObj: hexBody, anchor: wanAnchor,
  center: WAN_NODE.clone()
};
registerPick(hexBody, wanRec);
DEV[wanRec.key] = wanRec;

/* 专线中段标注 */
const wanMid = wanCurve.getPoint(0.62);
const wanMidAnchor = new THREE.Object3D();
wanMidAnchor.position.copy(wanMid).add(new THREE.Vector3(0, 0.24, 0));
world.add(wanMidAnchor);

/* 墙面出口标记（穿墙点） */
const wallOutlet = new THREE.Mesh(
  new THREE.CylinderGeometry(0.05, 0.05, 0.03, 12),
  new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.45, toneMapped: false })
);
wallOutlet.position.set(ODF.x, ROOM.h + 0.03, ODF.z);
world.add(wallOutlet);

/* =========================================================
   9. HTML 投影标签
   ========================================================= */
const labelLayer = document.getElementById('labels');
function mkLabel(cls = '') {
  const el = document.createElement('div');
  el.className = 'lbl ' + cls;
  el.innerHTML = `<div class="lbl-in"><span class="lbl-id"></span><span class="lbl-d"></span></div>`;
  labelLayer.appendChild(el);
  return {
    el, elIn: el.querySelector('.lbl-in'),
    elId: el.querySelector('.lbl-id'), elD: el.querySelector('.lbl-d'), _sig: ''
  };
}
function addLabel(kind, anchor, rec, cls = '', dx = 0, dy = 0) {
  const L = mkLabel(cls);
  L.kind = kind; L.anchor = anchor; L.rec = rec; L.dx = dx; L.dy = dy;
  LABELS.push(L);
  return L;
}

rackRecs.forEach((r, i) => addLabel('rack', r.anchor, r, '', rackRecs.length > 1 ? (i % 2 ? 34 : -34) : 0, rackRecs.length > 1 ? (i % 2 ? 0 : 14) : 0));
serverRecs.forEach((r, i) => addLabel('server', r.anchor, r, '', i % 2 ? 44 : -44, 0));
swRecs.forEach((r, i) => addLabel('switch', r.anchor, r, '', i % 2 ? 56 : -56, 0));
if (UPS_DEV) addLabel('ups', upsRec.anchor, upsRec, '', 0, 0);
if (AC_DEV) addLabel('ac', acRec.anchor, acRec, '', 0, 0);
if (AP_DEV) addLabel('ap', apRec.anchor, apRec, '', 0, 0);
addLabel('odf', odfRec.anchor, odfRec, '', 0, 0);
addLabel('wan', wanRec.anchor, wanRec, 'lbl-wan', 0, 0);
addLabel('wanmid', wanMidAnchor, null, 'lbl-zone', 0, 0);

/* 尺寸标注 */
const dimA = new THREE.Object3D();
dimA.position.set(0, 0.02, HZ + 0.34);
world.add(dimA);
addLabel('dim', dimA, null, 'lbl-dim', 0, 0);
const dimB = new THREE.Object3D();
dimB.position.set(HX + 0.27, 0.02, 0.1);
world.add(dimB);
addLabel('dim2', dimB, null, 'lbl-dim', 0, 0);
/* 房间名 */
const roomAnchor = new THREE.Object3D();
roomAnchor.position.set(-HX + 0.8, 0.02, HZ - 0.38);
world.add(roomAnchor);
addLabel('room', roomAnchor, null, 'lbl-zone', 0, 0);

/* =========================================================
   10. 左侧导航 / 右侧数据
   ========================================================= */
const navEl = document.getElementById('navList');
const navItems = [];
let activeNav = null;

const NAV = (SITE.nav || []).map((g) => ({
  g: pick(g, 'group'), en: g.group_en || '', view: g.view || (g.items && g.items[0] && g.items[0].view) || 'overview',
  items: (g.items || []).map((it) => ({ key: it.key, label: pick(it, 'label'), sub: pick(it, 'sub'), metric: it.metric || '', view: it.view }))
}));

NAV.forEach((grp) => {
  /* 分组头 */
  const head = document.createElement('button');
  head.className = 'navgrp group flex items-center gap-2 px-1 pt-2 pb-[3px] text-left shrink-0';
  head.innerHTML = `
    <span class="num text-[9px] text-cy/60 tracking-[.16em]">${esc(LANG === 'en' ? grp.en : (grp.en || grp.g))}</span>
    <span class="h-px flex-1 bg-line/70"></span>
    <span class="num text-[9px] text-mut/50">${String(grp.items.length).padStart(2, '0')}</span>`;
  head.onclick = () => {
    setActiveNav(head);
    applyView(grp.view);
    const first = grp.items[0];
    if (first && first.key !== 'overview' && DEV[first.key]) selectRec(DEV[first.key]);
  };
  navEl.appendChild(head);

  grp.items.forEach((it) => {
    const b = document.createElement('button');
    b.className = 'navitem flex items-center gap-2 rounded-[2px] border border-transparent px-2 py-[4px] text-left shrink-0';
    b.innerHTML = `
      <span class="h-1 w-1 rounded-full shrink-0" data-dot style="background:${HEXC.ok}"></span>
      <span class="flex-1 min-w-0">
        <span class="block text-[11px] text-txt/90 leading-tight truncate" data-i18n-skip>${esc(zh(it.label))}</span>
        <span class="block text-[8.5px] text-mut/60 leading-tight truncate" data-i18n-skip>${esc(zh(it.sub))}</span>
      </span>
      <span class="num text-[9.5px] text-mut shrink-0" data-metric data-i18n-skip>${esc(zh(it.metric || ''))}</span>`;
    b.dataset.key = it.key;
    b.dataset.view = it.view || grp.view;
    b.onclick = () => {
      setActiveNav(b);
      const rec = DEV[it.key];
      if (rec && rec.focus) {
        flyTo(rec.focus.pos, rec.focus.target);
        setViewBtn(null);
      } else {
        applyView(it.view || grp.view);
      }
      if (rec) selectRec(rec);
    };
    navEl.appendChild(b);
    navItems.push({ el: b, key: it.key, view: it.view || grp.view });
  });
});
navItems.unshift({ el: null, key: '__none', view: null });

function setActiveNav(el) {
  navItems.forEach((n) => { if (n.el) n.el.classList.toggle('on', n.el === el); });
}

/* 各设备的聚焦机位（相对设备位置） */
rackRecs.forEach((r) => {
  const R = r.rack;
  r.focus = { pos: [R.x + 0.82, R.h * 0.81, R.z + 3.08], target: [R.x, R.h * 0.525, R.z + 0.33] };
});
serverRecs.concat(swRecs).forEach((r) => {
  const R = RACKS.find((k) => k.key === r.rackKey) || RACK;
  r.focus = { pos: [R.x + 1.27, r.center.y + (r.kind === 'server' ? 0.42 : 0.35), R.z + 2.45], target: [R.x, r.center.y, R.z + 0.35] };
});
upsRec.focus = { pos: [UPS.x + 1.16, 1.0, UPS.z + 2.04], target: [UPS.x, 0.5, UPS.z] };
acRec.focus = { pos: [AC.x + 2.69, 2.0, AC.z + 1.75], target: [AC.x, AC.y, AC.z] };
apRec.focus = { pos: [AP.x + 1.48, ROOM.h - 0.9, AP.z + 1.76], target: [AP.x, ROOM.h - 0.4, AP.z] };
odfRec.focus = { pos: [ODF.x + 0.88, ODF.y + 0.34, ODF.z + 2.62], target: [ODF.x, ODF.y + 0.04, ODF.z] };
wanRec.focus = { pos: [WAN_NODE.x + 1.02, WAN_NODE.y + 1.04, WAN_NODE.z + 4.1], target: [WAN_NODE.x - 1.18, WAN_NODE.y - 0.36, WAN_NODE.z + 0.05] };

/* —— 告警 —— */
let ALARMS = alarmsNow();
const alarmList = document.getElementById('alarmList');
function renderAlarms() {
  ALARMS = alarmsNow();
  alarmList.innerHTML = ALARMS.map((a, i) => {
    const hh = a.live ? cityNow().hm : hmAgo(i * 173 + 56);
    const c = a.lv === 'err' ? HEXC.err : a.lv === 'warn' ? HEXC.warn : HEXC.cy;
    return `<div class="alarm flex items-start gap-2 py-[5px]">
      <span class="mt-[5px] h-1.5 w-1.5 rounded-full shrink-0" style="background:${c}"></span>
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-1.5">
          <span class="num text-[10.5px] text-cy truncate" data-i18n-skip>${esc(a.src)}</span>
          <span class="text-[9px] text-mut truncate" data-i18n-skip>${esc(zh(a.zone))}</span>
          <span class="ml-auto num text-[9px] text-mut/70 shrink-0">${hh}</span>
        </div>
        <div class="text-[10px] truncate" data-i18n-skip style="color:${a.lv === 'err' ? 'rgba(239,68,68,.9)' : a.lv === 'warn' ? 'rgba(245,165,36,.86)' : 'rgba(109,138,163,.95)'}">${esc(zh(a.msg))}</div>
      </div>
    </div>`;
  }).join('');
  const w = ALARMS.filter((a) => a.lv === 'warn' || a.lv === 'err').length;
  const el = document.getElementById('alarmCount');
  el.textContent = ALARMS.length + (LANG === 'en' ? '' : ' 条');
  el.style.color = ALARMS.some((a) => a.lv === 'err') ? HEXC.err : w ? HEXC.warn : HEXC.ok;
}
renderAlarms();
setInterval(renderAlarms, 60000);
onLive(() => renderAlarms());

/* —— 上联流量迷你折线 —— */
const SPARK = [];
for (let i = 0; i < 44; i++) SPARK.push(34 + Math.sin(i * 0.42) * 6 + Math.random() * 3);
function renderSpark() {
  const W = 260, H = 34;
  const min = Math.min(...SPARK) - 3, max = Math.max(...SPARK) + 3;
  const pts = SPARK.map((v, i) => {
    const x = (i / (SPARK.length - 1)) * W;
    const y = H - ((v - min) / (max - min)) * (H - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  document.getElementById('sparkLine').setAttribute('points', pts.join(' '));
  document.getElementById('sparkFill').setAttribute('points', `0,${H} ` + pts.join(' ') + ` ${W},${H}`);
  document.getElementById('sparkNow').textContent = SPARK[SPARK.length - 1].toFixed(1) + ' Mbps';
}
renderSpark();

/* =========================================================
   11. 数据刷新
   ========================================================= */
const STATUS_TXT = {
  ok: ['正常', HEXC.ok, 'rgba(45,212,167,.14)'],
  warn: ['注意', HEXC.warn, 'rgba(245,165,36,.16)'],
  err: ['异常', HEXC.err, 'rgba(239,68,68,.18)'],
  off: ['离线', HEXC.off, 'rgba(91,114,133,.16)']
};
const T0 = +M(RACK.dev, 'temp', 24.2);
const LAT0 = +M(WAN_DEV, 'lat', 20);
const BW_MBPS = (() => { const m = String(WAN_BW).match(/([\d.]+)\s*([MG])/); return m ? +m[1] * (m[2] === 'G' ? 1000 : 1) : 100; })();
const ENV = { temp: T0, hum: 48, wanUp: +M(WAN_DEV, 'up', 12.4), wanDown: +M(WAN_DEV, 'down', 38.6), lat: LAT0,
  loss: +M(WAN_DEV, 'loss', 0), portUtil: 18, term: apRec.term };
const UP0 = ENV.wanUp, DOWN0 = ENV.wanDown;

/* static panel values from the site */
(function fillStatic() {
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  set('hdrName', SITE_TITLE);
  set('hdrSub', pick(SITE, 'subtitle'));
  const nDev = (SITE.devices || []).filter((d) => d.kind !== 'wan').length;
  set('hdrDevN', String(nDev));
  set('navCount', nDev + ' DEVICES');
  set('dimW', String(ROOM.w)); set('dimD', String(ROOM.d)); set('dimH', String(ROOM.h));
  set('roomRacks', RACKS.length + (LANG === 'en' ? ' × ' : ' 台 · ') + (RACKS.every((r) => r.u === RACK.u) ? RACK.u + 'U' : RACKS.map((r) => r.u + 'U').join(' + ')));
  set('roomBw', WAN_BW);
  set('kUTot', '/ ' + U_TOTAL + ' U');
  set('kSrvTot', '/ ' + serverRecs.length + (LANG === 'en' ? '' : ' 台'));
  set('rackSumL', RACKS.length > 1 ? RACKS.map((r) => r.dev.id).join(' + ') + ' · ' + RACKS.length + (LANG === 'en' ? ' racks' : ' 台机柜')
    : RACK.dev.id + ' · ' + zh(RACK.u + 'U 标准机柜'));
  set('rackSumR', LANG === 'en' ? `${serverRecs.length} Servers / ${swRecs.length} Switches / ${rackRecs.length} Patch Panel${rackRecs.length > 1 ? 's' : ''}`
    : `${serverRecs.length} 服务器 / ${swRecs.length} 交换机 / ${rackRecs.length} 配线架`);
  if (!AP_DEV) { set('kTerm', '—'); set('navTerm', '—'); }
})();

function applyServerColor(r) {
  const c = r.status === 'err' ? COL.err : r.status === 'warn' ? COL.warn : COL.ok;
  r.ledMats[0].color.setHex(c);
  r.barMat.color.setHex(c);
}

function updateData() {
  /* 服务器（关联了监控对象的取实时值，其余按基线平滑波动） */
  serverRecs.forEach((r) => {
    const live = overlay(r);
    r.cpu = clamp(r.cpu + (r.base - r.cpu) * (live ? 0.6 : 0.25) + (live ? 0 : (Math.random() - 0.5) * 6), 1, 99);
    r.mem = clamp(r.mem + (r.memBase - r.mem) * (live ? 0.6 : 0.25) + (live ? 0 : (Math.random() - 0.5) * 2.4), 5, 99);
    if (!live) r.status = r.statusBase === 'err' ? 'err' : (r.cpu > 88 || r.mem > 90) ? 'warn' : r.statusBase;
    applyServerColor(r);
  });
  /* 交换机 */
  swRecs.forEach((r) => {
    const live = overlay(r);
    r.util = clamp(r.util + (r.base - r.util) * 0.25 + (live ? 0 : (Math.random() - 0.5) * 5), 1, 99);
    if (!live) r.status = r.statusBase === 'err' ? 'err' : r.util > 80 ? 'warn' : r.statusBase;
  });
  /* 环境量 */
  ENV.temp = clamp(ENV.temp + (T0 - ENV.temp) * 0.1 + (Math.random() - 0.5) * 0.35, T0 - 1.2, T0 + 1.6);
  ENV.hum = clamp(ENV.hum + (Math.random() - 0.5) * 1.6, 42, 56);
  ENV.wanUp = clamp(ENV.wanUp + (UP0 - ENV.wanUp) * 0.12 + (Math.random() - 0.5) * 2.6, UP0 * 0.3, Math.min(BW_MBPS, UP0 * 3));
  ENV.wanDown = clamp(ENV.wanDown + (DOWN0 - ENV.wanDown) * 0.12 + (Math.random() - 0.5) * 6, DOWN0 * 0.3, Math.min(BW_MBPS, DOWN0 * 2));
  ENV.lat = Math.round(clamp(ENV.lat + (LAT0 - ENV.lat) * 0.3 + (Math.random() - 0.5) * Math.max(1, LAT0 * 0.02), LAT0 * 0.9, LAT0 * 1.12 + 1));
  ENV.portUtil = swRecs.length ? swRecs.reduce((a, r) => a + r.util, 0) / swRecs.length : 0;
  if (AP_DEV) ENV.term = Math.max(0, Math.round(apRec.term + (Math.random() - 0.5) * 3));
  overlay(wanRec); overlay(odfRec);

  /* UPS（关联了监控对象时取 UPS-MIB 的输出负载 / 剩余供电时间） */
  overlay(upsRec);
  { const l = liveNum(upsRec.obj, '输出负载', 'load'); if (l != null) upsRec.loadBase = l; }
  upsRec.load = clamp(upsRec.load + (upsRec.loadBase - upsRec.load) * 0.2 + (Math.random() - 0.5) * 4, 5, 95);
  upsRec.run = Math.round(clamp((upsRec.loadBase * (+M(UPS_DEV, 'run', 26))) / upsRec.load, 5, 90));
  { const r = liveNum(upsRec.obj, '剩余供电时间', 'runtime'); if (r != null) upsRec.run = Math.round(r); }
  drawLcd(Math.round(upsRec.load), upsRec.run);
  upsLedMat.color.setHex(upsRec.status === 'err' ? COL.err : upsRec.status === 'warn' ? COL.warn : COL.ok);

  /* 空调回风 */
  overlay(acRec);
  { const t = liveNum(acRec.obj, '回风温度'); if (t != null) ENV.temp = t; }
  acRec.retT = ENV.temp;
  acLedMat.color.setHex(acRec.status === 'err' ? COL.err : acRec.status === 'warn' ? COL.warn : COL.ok);

  /* 机柜 */
  rackRecs.forEach((r) => {
    overlay(r);
    r.temp = ENV.temp + (r === rackRec ? 0 : 0.3);
    r.power = r.powerBase * (0.9 + Math.random() * 0.2);
  });

  /* —— 面板 —— */
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  const uUsed = rackRecs.reduce((a, r) => a + r.uUsed, 0);
  const srvOn = serverRecs.filter((r) => r.status !== 'err' && r.status !== 'off').length;
  set('kU', String(uUsed));
  set('kSrv', String(srvOn));
  set('kPort', ENV.portUtil.toFixed(0));
  if (AP_DEV) set('kTerm', String(ENV.term));
  const bU = document.getElementById('bU'); if (bU) bU.style.width = clamp((uUsed / U_TOTAL) * 100, 2, 100) + '%';

  set('wanUp', ENV.wanUp.toFixed(1) + ' Mbps');
  set('wanDown', ENV.wanDown.toFixed(1) + ' Mbps');
  document.getElementById('bUp').style.width = clamp((ENV.wanUp / BW_MBPS) * 100, 2, 100) + '%';
  document.getElementById('bDown').style.width = clamp((ENV.wanDown / BW_MBPS) * 100, 2, 100) + '%';
  set('wanLat', ENV.lat);
  set('wanLoss', ENV.loss.toFixed(1));
  set('navLat', ENV.lat + ' ms');
  const wanBad = wanRec.status === 'err' || wanRec.status === 'off';
  const ws = document.getElementById('wanState');
  if (ws) { ws.textContent = zh(wanBad ? '专线中断' : wanRec.status === 'warn' ? '专线波动' : '专线正常'); ws.style.color = stColor(wanRec.status); }
  const hw = document.getElementById('hdrWan');
  if (hw) { hw.textContent = zh(wanBad ? '中断' : wanRec.status === 'warn' ? '波动' : '正常'); hw.style.color = stColor(wanRec.status); }
  SPARK.push(ENV.wanDown);
  if (SPARK.length > 44) SPARK.shift();
  renderSpark();

  set('envTemp', ENV.temp.toFixed(1));
  set('envHum', ENV.hum.toFixed(0));
  set('upsLoad', UPS_DEV ? upsRec.load.toFixed(0) : '—');
  set('upsRun', UPS_DEV ? upsRec.run : '—');
  document.getElementById('bTemp').style.width = clamp(((ENV.temp - 18) / 12) * 100, 2, 100) + '%';
  document.getElementById('bUps').style.width = clamp(UPS_DEV ? upsRec.load : 0, 2, 100) + '%';

  set('navRack', uUsed + '/' + U_TOTAL);
  set('navSrv', srvOn + '/' + serverRecs.length);
  if (AP_DEV) set('navTerm', String(ENV.term));
  set('hdrTemp', ENV.temp.toFixed(1) + '℃');
  set('hdrUps', UPS_DEV ? upsRec.load.toFixed(0) + '%' : '—');

  /* 导航行指标与状态点 */
  navItems.forEach((n) => {
    if (!n.el) return;
    const dot = n.el.querySelector('[data-dot]');
    const met = n.el.querySelector('[data-metric]');
    const r = DEV[n.key];
    if (r && dot) dot.style.background = stColor(r.status);
    if (met && r) {
      if (r.kind === 'server') met.textContent = r.cpu.toFixed(0) + '%';
      else if (r.kind === 'switch') met.textContent = r.util.toFixed(0) + '%';
      else if (r.kind === 'ups') met.textContent = r.load.toFixed(0) + '%';
      else if (r.kind === 'ap') met.textContent = ENV.term + (LANG === 'en' ? ' clients' : ' 终端');
      else if (r.kind === 'rack') met.textContent = r.power.toFixed(2) + ' kW';
      else if (r.kind === 'wan') met.textContent = ENV.lat + ' ms';
      else if (r.kind === 'ac') met.textContent = r.setT + '℃';
      else if (r.kind === 'odf') met.textContent = LANG === 'en' ? 'Egress' : '出口';
    }
  });

  if (shownRec) showInfo(shownRec, lastMouse);
}
setInterval(updateData, 2500);

/* =========================================================
   12. 交互：拾取 / 高亮 / 信息卡
   ========================================================= */
const raycaster = new THREE.Raycaster();
const pointer = new THREE.Vector2();
const highlightBox = new THREE.LineSegments(
  new THREE.EdgesGeometry(new THREE.BoxGeometry(1, 1, 1)),
  new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.9, toneMapped: false })
);
highlightBox.visible = false;
scene.add(highlightBox);

let hovered = null, selected = null, shownRec = null;
let lastMouse = { x: 0, y: 0 };
const infoCard = document.getElementById('infoCard');

function pickAt(cx, cy) {
  const rect = renderer.domElement.getBoundingClientRect();
  pointer.x = ((cx - rect.left) / rect.width) * 2 - 1;
  pointer.y = -((cy - rect.top) / rect.height) * 2 + 1;
  raycaster.setFromCamera(pointer, camera);
  const hit = raycaster.intersectObjects(pickables, false);
  return hit.length ? hit[0].object.userData.rec : null;
}

const tmpBox = new THREE.Box3();
function updateHighlight() {
  const rec = hovered || selected;
  if (!rec || !rec.boxObj) { highlightBox.visible = false; return; }
  tmpBox.setFromObject(rec.boxObj);
  const size = tmpBox.getSize(new THREE.Vector3());
  const center = tmpBox.getCenter(new THREE.Vector3());
  highlightBox.position.copy(center);
  highlightBox.scale.set(size.x * 1.16, size.y * 1.14, size.z * 1.16);
  highlightBox.material.color.setHex(rec.kind === 'wan' ? COL.cy2 : COL.cy);
  highlightBox.visible = true;
}

function cell(k, v, mono = true) {
  const en = String(v).replace(/"/g, '');
  return `<div><div class="text-mut">${zh(k)}</div><div class="${mono ? 'num' : ''} text-[13px] text-txt truncate" title="${en}">${zh(en)}</div></div>`;
}

function showInfo(rec, m) {
  shownRec = rec;
  if (!rec) {
    infoCard.style.opacity = 0;
    infoCard.style.transform = 'translateY(6px)';
    infoCard.style.pointerEvents = 'none';
    return;
  }
  const st = STATUS_TXT[rec.status] || STATUS_TXT.ok;
  const tEl = document.getElementById('icTitle');
  const sEl = document.getElementById('icStatus');
  const gEl = document.getElementById('icGrid');
  gEl.style.gridTemplateColumns = '';
  infoCard.style.width = '252px';
  let barVal = 30, barColor = HEXC.cy, note = '运行正常';
  document.getElementById('icSub').textContent = zh(rec.role || '');
  document.getElementById('icName').textContent = zh(rec.model || '');
  tEl.style.color = HEXC.cy;

  if (rec.kind === 'server') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('CPU', rec.cpu.toFixed(0) + '%') +
      cell('内存', rec.mem.toFixed(0) + '%') +
      cell('在线时长', rec.up) +
      cell('IP', rec.ip) +
      cell('用途', rec.role, false) +
      cell('U 位', 'U' + rec.u + ' · ' + rec.span + 'U');
    barVal = rec.cpu;
    barColor = stColor(rec.status);
    note = rec.live ? (rec.live.alerts && rec.live.alerts[0] ? rec.live.alerts[0].t : '实时监控数据') :
      rec.status === 'warn' ? '负载偏高，持续关注' : rec.status === 'err' ? '指标异常，请检查' : '指标平稳，采集正常';
  } else if (rec.kind === 'switch') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('端口利用率', rec.util.toFixed(0) + '%') +
      cell('在线端口', rec.ports || (Math.round(24 * (0.3 + rec.util / 140)) + ' / 24')) +
      cell('上行速率', (rec.util * 0.42).toFixed(1) + ' Mbps') +
      cell('下行速率', (rec.util * 1.15).toFixed(1) + ' Mbps') +
      cell('堆叠状态', rec.stack === 'master' ? '主 · 正常' : rec.stack === 'backup' ? '备 · 就绪' : '单机', false) +
      cell('运行时长', rec.up);
    barVal = rec.util;
    barColor = stColor(rec.status);
    note = rec.status === 'warn' ? '上联口流量突增，端口灯频繁闪烁' : rec.stack ? '堆叠链路正常，双机冗余可用' : '端口状态正常';
  } else if (rec.kind === 'rack') {
    tEl.textContent = rec.id + ' · ' + rec.u + 'U';
    gEl.innerHTML =
      cell('U 位占用', rec.uUsed + ' / ' + rec.u + ' U') +
      cell('在装设备', (rec.nSrv + rec.nSw + 1) + ' 台', false) +
      cell('进风温度', rec.temp.toFixed(1) + ' ℃') +
      cell('机柜功率', rec.power.toFixed(2) + ' kW') +
      cell('前门', '半透明玻璃', false) +
      cell('位置', '背墙', false);
    barVal = (rec.uUsed / rec.u) * 100;
    barColor = HEXC.cy;
    note = LANG === 'en' ? `${rec.nSrv} Servers / ${rec.nSw} Switches / 1 Patch Panel · ${rec.uUsed}U used`
      : `${rec.nSrv} 服务器 / ${rec.nSw} 交换机 / 1 配线架 · ${rec.uUsed}U 占用`;
  } else if (rec.kind === 'ups') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('负载', rec.load.toFixed(0) + '%') +
      cell('剩余续航', rec.run + ' min') +
      cell('输入电压', rec.vin + ' V') +
      cell('电池组', rec.batt, false) +
      cell('工作模式', '在线式 · 双变换', false) +
      cell('输出', rec.vin + 'V / 50Hz');
    barVal = rec.load;
    barColor = rec.load > 70 ? HEXC.warn : stColor(rec.status);
    note = /年/.test(String(rec.batt)) && parseInt(rec.batt, 10) >= 3 ? '电池组已达使用年限，建议安排容量检测' : '电池组状态良好';
  } else if (rec.kind === 'ac') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('设定温度', rec.setT + ' ℃') +
      cell('回风温度', rec.retT.toFixed(1) + ' ℃') +
      cell('运行模式', '制冷 · 自动', false) +
      cell('负载', rec.acLoad + '%') +
      cell('风机', '中速') +
      cell('滤网', '1 860 h', false);
    barVal = clamp((rec.retT - 20) * 18, 10, 96);
    barColor = rec.retT > 26 ? HEXC.warn : HEXC.cy;
    note = '出风温度 16.2℃ · 冷气流向机柜侧';
  } else if (rec.kind === 'ap') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('在线终端', ENV.term + ' 台') +
      cell('信道', rec.ch, false) +
      cell('信号强度', rec.rssi + ' dBm') +
      cell('关联 SSID', 'OFFICE', false) +
      cell('发射功率', '17 dBm') +
      cell('回传', '千兆 · 正常', false);
    barVal = clamp(ENV.term * 8, 10, 96);
    barColor = HEXC.cy;
    note = '覆盖半径约 1.8 m · 无弱信号终端';
  } else if (rec.kind === 'odf') {
    tEl.textContent = rec.id;
    gEl.innerHTML =
      cell('芯数', '12 芯 SM') +
      cell('已用', rec.used) +
      cell('收光', rec.rx) +
      cell('发光', rec.tx) +
      cell('上联端口', '集团 WAN', false) +
      cell('位置', '背墙 · 桥架端', false);
    barVal = 22;
    barColor = HEXC.cy;
    note = '光纤经桥架穿顶套管出机房，接集团专线';
  } else if (rec.kind === 'wan') {
    tEl.textContent = zh(rec.id);
    tEl.style.color = HEXC.cy2;
    document.getElementById('icSub').textContent = zh('专线上联');
    gEl.innerHTML =
      cell('上行', ENV.wanUp.toFixed(1) + ' Mbps') +
      cell('下行', ENV.wanDown.toFixed(1) + ' Mbps') +
      cell('时延', ENV.lat + ' ms') +
      cell('丢包', ENV.loss.toFixed(1) + ' %') +
      cell('专线带宽', WAN_BW) +
      cell('链路', rec.link, false);
    barVal = clamp((ENV.wanDown / BW_MBPS) * 100, 4, 100);
    barColor = HEXC.cy2;
    note = '分公司 ↔ 集团总部 · 主用链路正常';
  }

  sEl.textContent = zh(st[0]); sEl.style.color = st[1]; sEl.style.background = st[2];
  const bar = document.getElementById('icBar');
  bar.style.width = clamp(barVal, 2, 100) + '%';
  bar.style.background = barColor;
  document.getElementById('icNote').textContent = zh(note);
  document.getElementById('icUpd').textContent = cityNow().time;

  const stageRect = host.getBoundingClientRect();
  const cw = infoCard.offsetWidth || 262;
  const chh = infoCard.offsetHeight || 226;
  let x = m.x - stageRect.left + 18;
  let y = m.y - stageRect.top - 20;
  x = Math.max(8, Math.min(x, stageRect.width - cw - 8));
  y = Math.max(8, Math.min(y, stageRect.height - chh - 8));
  infoCard.style.left = x + 'px';
  infoCard.style.top = y + 'px';
  infoCard.style.opacity = 1;
  infoCard.style.transform = 'translateY(0)';
}

function selectRec(rec) {
  selected = rec;
  if (rec) {
    if (!lastMouse.x && !lastMouse.y) {
      const r = host.getBoundingClientRect();
      lastMouse = { x: r.left + r.width * 0.52, y: r.top + r.height * 0.46 };
    }
    showInfo(rec, lastMouse);
  } else {
    showInfo(null);
  }
}

renderer.domElement.style.cursor = 'grab';
renderer.domElement.addEventListener('pointermove', (e) => {
  lastMouse = { x: e.clientX, y: e.clientY };
  const rec = pickAt(e.clientX, e.clientY);
  if (rec !== hovered) {
    hovered = rec;
    renderer.domElement.style.cursor = rec ? 'pointer' : 'grab';
  }
  const shown = rec || selected;
  if (shown) showInfo(shown, e); else showInfo(null);
});

let downPt = null;
renderer.domElement.addEventListener('pointerdown', (e) => { downPt = { x: e.clientX, y: e.clientY }; });
renderer.domElement.addEventListener('click', (e) => {
  if (downPt && Math.hypot(e.clientX - downPt.x, e.clientY - downPt.y) > 6) return;
  const rec = pickAt(e.clientX, e.clientY);
  selected = rec;
  if (rec) showInfo(rec, e); else showInfo(null);
});

/* =========================================================
   13. 视角
   ========================================================= */
let tween = null;
function easeInOut(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }
function aspectScale() {
  const a = host.clientWidth / Math.max(1, host.clientHeight);
  return clamp(1.05 / Math.max(0.62, a), 1, 1.28);
}
function flyTo(pos, target, dur = 1200) {
  tween = {
    t0: performance.now(), dur,
    p0: camera.position.clone(), p1: new THREE.Vector3(...pos),
    q0: controls.target.clone(), q1: new THREE.Vector3(...target)
  };
}

const VS = Math.max(1, ROOM.w / 4.5, ROOM.d / 3.6);
const RMID = (RACK.x + RACK_LAST.x) / 2;
const VIEWS = {
  overview: { pos: [7.7 * VS, 5.5 * VS, 9.0 * VS], target: [0.55 * VS, 1.3, -0.5 * VS], label: 'CAM · ROOM OVERVIEW' },
  rack: { pos: [RMID + 0.82 + (RACKS.length - 1) * 0.4, RACK.h * 0.81, RACK.z + 3.08 + (RACKS.length - 1) * 0.6],
    target: [RMID, RACK.h * 0.525, RACK.z + 0.33], label: 'CAM · RACK ' + RACKS.map((r) => r.dev.id).join(' + ') },
  wan: { pos: [HX + 2.95, ROOM.h + 1.5, -HZ + 4.8], target: [HX + 0.1, ROOM.h - 0.05, -HZ + 0.45], label: 'CAM · UPLINK WAN' },
  env: { pos: [4.3 * VS, 2.0, 4.5 * VS], target: [0.0, 1.5, 0.1], label: 'CAM · ENVIRONMENT' }
};
(SITE.views || []).forEach((v) => {
  if (VIEWS[v.key] && v.key !== 'overview' && v.key !== 'wan' && v.cam && Array.isArray(v.cam.pos) && Array.isArray(v.cam.target) && !(v.key === 'rack' && RACKS.length > 1)) {
    VIEWS[v.key].pos = v.cam.pos; VIEWS[v.key].target = v.cam.target;
  }
});
camera.position.set(...VIEWS.overview.pos);
controls.target.set(...VIEWS.overview.target);
controls.maxDistance = 22 * VS;

function setViewBtn(name) {
  document.querySelectorAll('.btn-view').forEach((b) => {
    b.classList.toggle('on', b.dataset.view === name);
    b.classList.toggle('text-mut', b.dataset.view !== name);
  });
}
function applyView(name) {
  const v = VIEWS[name];
  if (!v) return;
  const s = aspectScale();
  const tgt = new THREE.Vector3(...v.target);
  const p = new THREE.Vector3(v.pos[0] - v.target[0], v.pos[1] - v.target[1], v.pos[2] - v.target[2])
    .multiplyScalar(s).add(tgt);
  flyTo([p.x, p.y, p.z], v.target);
  document.getElementById('camInfo').textContent = v.label;
  setViewBtn(name);
  envMode = name === 'env' ? 1 : 0;
}
document.querySelectorAll('.btn-view').forEach((b) => {
  b.onclick = () => {
    applyView(b.dataset.view);
    selected = null;
    showInfo(null);
    setActiveNav(null);
  };
});

/* =========================================================
   14. 标签投影
   ========================================================= */
const projV = new THREE.Vector3();
const tmpV = new THREE.Vector3();

function updateLabels() {
  const W = host.clientWidth, H = host.clientHeight;
  const dist = camera.position.distanceTo(controls.target);
  const act = hovered || selected;

  for (const L of LABELS) {
    L.anchor.getWorldPosition(tmpV);
    projV.copy(tmpV).project(camera);
    const onScreen = projV.z < 1 && Math.abs(projV.x) < 1.3 && Math.abs(projV.y) < 1.3;
    const x = (projV.x * 0.5 + 0.5) * W;
    const y = (-projV.y * 0.5 + 0.5) * H;
    let alpha = onScreen ? 1 : 0;
    let sig = '';

    if (L.kind === 'rack') {
      const r = L.rec;
      sig = 'rack' + r.temp.toFixed(1) + r.power.toFixed(2);
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id + ' · ' + r.u + 'U';
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh(r.uUsed + 'U 占用 · ') + r.power.toFixed(2) + ' kW';
      }
      L.el.classList.toggle('lbl-hl', act === r);
      L.el.style.zIndex = act === r ? 36 : 18;
    } else if (L.kind === 'server') {
      const r = L.rec;
      const show = dist < 3.7 || act === r;
      sig = r.id + r.status + r.cpu.toFixed(0);
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id;
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh(r.role) + ' · CPU ' + r.cpu.toFixed(0) + '%';
        L.elIn.style.borderColor = r.status === 'ok' ? '' : stColor(r.status);
      }
      alpha *= show ? 1 : 0;
      L.el.classList.toggle('lbl-hl', act === r);
      L.el.style.zIndex = act === r ? 38 : 20;
    } else if (L.kind === 'switch') {
      const r = L.rec;
      sig = r.id + r.util.toFixed(0);
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id;
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh('端口 ' + r.util.toFixed(0) + '%' + (r.stack ? ' · ' + (r.stack === 'master' ? '堆叠主' : '堆叠备') : ''));
        L.elIn.style.borderColor = r.status === 'ok' ? '' : stColor(r.status);
      }
      L.el.classList.toggle('lbl-hl', act === r);
      L.el.style.zIndex = act === r ? 38 : 21;
    } else if (L.kind === 'ups') {
      const r = L.rec;
      sig = 'ups' + r.load.toFixed(0) + r.run;
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id;
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh('负载 ' + r.load.toFixed(0) + '% · 续航 ' + r.run + ' min');
      }
      L.el.classList.toggle('lbl-hl', act === r);
    } else if (L.kind === 'ac') {
      const r = L.rec;
      sig = 'ac' + r.retT.toFixed(1);
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id;
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh('设定 ' + r.setT + '℃ · 回风 ' + r.retT.toFixed(1) + '℃');
      }
      L.el.classList.toggle('lbl-hl', act === r);
    } else if (L.kind === 'ap') {
      const r = L.rec;
      sig = 'ap' + ENV.term;
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = r.id;
        L.elId.style.color = r.status === 'ok' ? '' : stColor(r.status);
        L.elD.textContent = zh('在线终端 ' + ENV.term) + ' · ' + String(r.ch).split(' / ')[0].replace('5G · ', '');
      }
      L.el.classList.toggle('lbl-hl', act === r);
    } else if (L.kind === 'odf') {
      L.elId.textContent = L.rec.id;
      L.elD.textContent = zh('光端盒 · 出机房');
      L.el.classList.toggle('lbl-hl', act === L.rec);
    } else if (L.kind === 'wan') {
      L.elId.textContent = zh(L.rec.id);
      { const bw = WAN_BW.replace(/\s*bps/, '').replace(/\s+/g, ''); L.elD.textContent = LANG === 'en' ? `Line ${bw} · Latency ${ENV.lat} ms` : `专线 ${bw} · 时延 ${ENV.lat} ms`; }
      L.el.classList.add('lbl-hl');
      L.el.style.zIndex = 34;
    } else if (L.kind === 'wanmid') {
      L.elId.textContent = zh('专线 · 上联集团');
      L.elD.textContent = '';
      alpha *= 0.95;
    } else if (L.kind === 'dim') {
      L.elId.textContent = ROOM.w.toFixed(2) + ' m';
      alpha *= 0.85;
    } else if (L.kind === 'dim2') {
      L.elId.textContent = ROOM.d.toFixed(2) + ' m';
      alpha *= 0.85;
    } else if (L.kind === 'room') {
      L.elId.textContent = pick(SITE, 'subtitle') + ' · ' + ROOM.w + ' × ' + ROOM.d + ' m';
      alpha *= 0.9;
    }

    L.el.style.transform = `translate(-50%,-100%) translate3d(${(x + L.dx).toFixed(1)}px,${(y - L.dy).toFixed(1)}px,0)`;
    L.el.style.opacity = alpha;
  }
}

/* =========================================================
   15. 渲染循环
   ========================================================= */
const clockEl = document.getElementById('clock');
const dateEl = document.getElementById('dateline');
let tPrev = performance.now();
let envMode = 0;   // 0 = 设备细节，1 = 环境视图

function animate(now) {
  requestAnimationFrame(animate);
  const dt = Math.max(0, Math.min(0.06, (now - tPrev) / 1000 || 0.016));   /* first frame can be stamped before tPrev */
  tPrev = now;
  const t = now / 1000;

  if (tween) {
    const k = Math.min(1, (now - tween.t0) / tween.dur);
    const e = easeInOut(k);
    camera.position.lerpVectors(tween.p0, tween.p1, e);
    controls.target.lerpVectors(tween.q0, tween.q1, e);
    if (k >= 1) tween = null;
  }
  controls.update();

  /* 灯带轻微呼吸 */
  lampLights.forEach((l, i) => { l.intensity = 3.9 + Math.sin(t * 1.4 + i * 2.1) * 0.18; });
  lampFixtures.forEach((f) => { f.pool.material.opacity = 0.13 + Math.sin(t * 1.2) * 0.014; });

  /* 服务器状态灯呼吸 */
  serverRecs.forEach((r, i) => {
    const ph = t * 2.2 + i * 1.7;
    let a;
    if (r.status === 'warn') a = 0.5 + 0.45 * Math.sin(ph * 1.3);
    else if (r.status === 'err') a = Math.sin(t * 14) > 0 ? 1 : 0.12;
    else a = 0.62 + 0.38 * Math.sin(ph * 0.7);
    r.ledMats[0].opacity = a;
    r.ledMats[1].opacity = 0.35 + 0.6 * Math.abs(Math.sin(ph * 2.3));
    r.ledMats[2].opacity = 0.3 + 0.65 * Math.abs(Math.sin(ph * 1.7 + 1.2));
    r.barMat.opacity = 0.35 + 0.25 * Math.sin(ph * 0.7);
  });

  /* 交换机端口灯随机闪烁 */
  LEDS.forEach((set) => {
    set.ports.forEach((p) => {
      const v = Math.sin(t * (7 + (p.ph % 5)) + p.ph * 3.1);
      p.mat.opacity = v > -0.15 ? 1 : 0.12;
    });
    set.sfpMats.forEach((m, i) => {
      m.opacity = Math.sin(t * 3 + i * 1.4) > -0.6 ? 1 : 0.25;
    });
  });

  /* AP 波纹 */
  if (AP_DEV) apRings.forEach((r) => {
    r.t += dt * 0.17;
    if (r.t > 1) r.t -= 1;
    const rad = 0.16 + r.t * 1.75;
    r.m.scale.set(rad, rad, 1);
    r.m.material.opacity = (1 - r.t) * (0.42 + envMode * 0.42);
  });
  apCone.material.opacity = 0.03 + envMode * 0.05;

  /* 冷气流粒子 */
  for (let i = 0; i < AIR_N; i++) {
    const d = airData[i];
    d.y -= d.sp * dt;
    d.x += (0.1 + envMode * 0.05) * dt;
    if (d.y < 0.05) resetAir(d, false);
    airPos[i * 3] = d.x + Math.sin(t * 0.9 + d.ph) * 0.035;
    airPos[i * 3 + 1] = d.y;
    airPos[i * 3 + 2] = d.z + Math.cos(t * 0.7 + d.ph) * 0.025;
  }
  airGeo.attributes.position.needsUpdate = true;
  airPoints.material.opacity = 0.2 + envMode * 0.3;

  /* 上联数据包 */
  wanPackets.forEach((p) => {
    p.t = (p.t + p.speed * dt) % 1;
    p.sp.position.copy(wanCurve.getPointAt(((p.t % 1) + 1) % 1));
    p.sp.material.opacity = (0.25 + 0.75 * Math.sin(Math.PI * p.t)) * 0.95;
  });
  wanTubeMat.opacity = 0.85 + Math.sin(t * 2.2) * 0.1;
  wanHalo.material.opacity = 0.09 + Math.sin(t * 1.6) * 0.03 + envMode * 0.03;
  wanG.rotation.z = Math.sin(t * 0.35) * 0.04;
  wanRings.forEach((r, i) => { r.rotation.z = t * (0.2 + i * 0.12) * (i ? -1 : 1); });

  /* 环境视图：淡化设备细节 */
  const fadeK = 1 - envMode * 0.55;
  doorGlasses.forEach((g) => { g.material.opacity = 0.1 * (0.5 + fadeK * 0.5); });

  updateHighlight();
  updateLabels();
  renderer.render(scene, camera);
}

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

/* 主题：只换背景 / 雾 / 灯光 / 材质，不重建场景 */
applyTheme3D({ THREE, scene, renderer, lights: { amb: scene.children.filter((o) => o.isAmbientLight || o.isHemisphereLight) }, MAT });
window.addEventListener('twinx-theme', () => applyTheme3D({ THREE, scene, renderer, lights: { amb: scene.children.filter((o) => o.isAmbientLight || o.isHemisphereLight) }, MAT }));
onLive(() => updateData());

/* 初始化 */
updateData();
applyView('overview');
scene.updateMatrixWorld(true);
requestAnimationFrame(animate);

/* 一次性翻译静态 DOM（顶栏 / 面板 / 按钮 / 图例 / 初始列表） */
translateAll();
