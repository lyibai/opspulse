import { SITE, LANG, makeZh, pick as pickF, esc, cityNow, hmAgo, wireHeader, translateAll as translateDom, onLive,
  alarmsNow, devsOf, LIVE, liveStatus } from './runtime.js';
import { applyTheme3D } from './theme3d.js';
const THREE = window.THREEX;
const { OrbitControls } = window.THREEX;

/* ============ 中英双语 (i18n) ============ */
const ZH2EN = {
"13 台云主机 + SAP Cloud ERP（CE 版）": "13 Hosts + SAP Cloud ERP (CE)",
"拖拽旋转 · 滚轮缩放 · 点击云平台 / 云主机查看详情": "Drag rotate · Scroll zoom · Click cloud / host for details",
"SAP 托管 SLA · 应用层与数据层均由服务商运维": "SAP Managed SLA · app & data run by provider",
"SaaS · SAP 托管于 Azure · 业务核心": "SaaS · SAP on Azure · Business Core",
"Azure · East Asia · CE 版": "Azure · East Asia · CE",
"SaaS 云版 ERP · SAP 托管运营": "SaaS ERP · SAP managed ops",
"SAP Cloud ERP（CE）托管平台": "SAP Cloud ERP (CE) platform",
"当前浏览器未启用硬件加速，请开启后刷新页面": "Hardware acceleration is off. Enable it and refresh",
"CPU 持续 > 85%，已触发横向扩容": "CPU > 85% sustained, scaling out",
"接口调用时延上升，P95 达 218ms": "API latency up, P95 218ms",
"内存占用 79%，接近 80% 告警线": "Memory 79%, near 80% threshold",
"链路时延 46ms，高于基线 32ms": "Link latency 46ms vs 32ms baseline",
"SAP Cloud ERP（CE 版）": "SAP Cloud ERP (CE)",
"3D 云资源拓扑需要 WebGL 支持": "3D cloud topology requires WebGL",
"阿里 / 腾讯 / 火山 / AWS": "Alibaba / Tencent / Volcano / AWS",
"单点实例，无冗余节点，故障即中断采集": "Single instance, no redundancy",
"批量对账任务排队 24 个，积压上升": "24 batch jobs queued, backlog rising",
"业务库 PostgreSQL 主库": "Business DB PostgreSQL Primary",
"跨云流量趋势 · 近 2 分钟": "Flow Trend · Last 2min",
"开放 API 网关（负载均衡）": "Open API Gateway (LB)",
"边缘采集 / 日志汇聚（单点）": "Edge Collect / Log Agg (single)",
"Microsoft Azure": "Microsoft Azure",
"East Asia · 香港": "East Asia · Hong Kong",
"Redis 集群版 · 8G": "Redis Cluster · 8G",
"门户 Web 前端（双活）": "Portal Web Frontend (Active-Active)",
"SaaS / SAP 托管": "SaaS / SAP managed",
"企业网络枢纽 · 专线网关": "Enterprise Hub · Link Gateway",
"% · 环比 +12.6%": "% · MoM +12.6%",
"Fiori / 业务服务": "Fiori / Business Services",
"会话缓存 / 消息队列": "Session Cache / MQ",
"订单计算 Worker": "Order Compute Worker",
"报表生成 / 数据抽取": "Report / Data Extract",
"数据层（SAP 托管）": "Data Layer (SAP managed)",
"已超阈值，触发扩容策略": "Over threshold, scaling",
"火山云 · 华北 2": "Volcano Cloud · North China 2",
"腾讯云 · 华南 1": "Tencent Cloud · South China 1",
"云连接器 / API": "Cloud Connector / API",
"托管于 Azure": "Hosted on Azure",
"微软云 Azure": "Microsoft Azure",
"华东 2 · 上海": "East China 2 · Shanghai",
"华南 1 · 广州": "South China 1 · Guangzhou",
"华北 2 · 北京": "North China 2 · Beijing",
"门户 Web 前端": "Portal Web Frontend",
"开放 API 网关": "Open API Gateway",
"跨云 API 网关": "Cross-cloud API Gateway",
"上海 ↔ 法兰克福": "Shanghai ↔ Frankfurt",
"平台内实例全部在线": "All instances online",
"存在指标超阈值实例": "Some instances over threshold",
"指标平稳，采集正常": "Metrics stable, collecting",
"负载偏高，建议关注": "Load high, watch",
"SAP 业务链路": "SAP Business Chain",
"Azure 专线": "Azure Link",
"数据面板保持在线": "data panels stay online",
"多云环境运行中": "Multi-Cloud Running",
"夜间批处理调度": "Nightly Batch Scheduler",
"上海 ↔ 香港": "Shanghai ↔ Hong Kong",
"广州 ↔ 上海": "Guangzhou ↔ Shanghai",
"北京 ↔ 上海": "Beijing ↔ Shanghai",
"SaaS 系统": "SaaS System",
"多云资源拓扑": "Multi-Cloud Topology",
"整体运行正常": "All Systems Normal",
"业务模块在线": "Modules Online",
"云连接器通道": "Connector Channel",
"批量对账任务": "Batch Reconciliation",
"客户侧不直连": "No direct client access",
"AWS 专线": "AWS Link",
"SAP 托管": "SAP Managed",
"平均响应时间": "Avg Response",
"平均 CPU": "Avg CPU",
"使用图形加速": "Use graphics acceleration",
"公有云资源": "Public Cloud",
"云平台导航": "Cloud Nav",
"云主机总数": "Total Hosts",
"本月云成本": "Monthly Cost",
"腾讯云专线": "Tencent Link",
"火山云专线": "Volcano Link",
"企业多云": "Enterprise Multi-Cloud",
"跨云流量": "Cross-cloud Flow",
"平台负载": "Platform Load",
"跨云专线": "Direct Link",
"全局拓扑": "Global Topology",
"按云聚焦": "Focus Cloud",
"网络链路": "Network Links",
"多云总览": "Overview",
"平均时延": "Avg Latency",
"平均响应": "Avg Response",
"事务吞吐": "Throughput",
"实时告警": "Live Alarms",
"运行正常": "Running Normally",
"托管正常": "Managed OK",
"华东 2": "East China 2",
"华南 1": "South China 1",
"华北 2": "North China 2",
"托管模式": "Managed Mode",
"CE 版": "CE",
"连接方式": "Connection",
"平均内存": "Avg Memory",
"出网流量": "Egress Flow",
"当日成本": "Daily Cost",
"运行时长": "Uptime",
"承载业务": "Workload",
"所属平台": "Platform",
"全部可达": "All Reachable",
"部分降级": "Partial Degraded",
"全局概览": "Global Overview",
" 台实例": " instances",
"云平台": "Clouds",
"云主机": "Hosts",
"在线率": "Online Rate",
"可用性": "Availability",
"阿里云": "Alibaba Cloud",
"腾讯云": "Tencent Cloud",
"火山云": "Volcano Cloud",
"应用层": "App Layer",
"承载云": "Hosting Cloud",
"实例数": "Instances",
"健康度": "Health",
" 天 ": " d ",
"星期一": "Monday",
"星期二": "Tuesday",
"星期三": "Wednesday",
"星期四": "Thursday",
"星期五": "Friday",
"星期六": "Saturday",
"星期日": "Sunday",
"实例": "Instances",
"采集": "Poll",
"专线": "Links",
"在线": "Online",
"系统": "System",
"正常": "Normal",
"注意": "Warning",
"异常": "Critical",
"离线": "Offline",
"预算": "Budget",
"内存": "Memory",
"状态": "Status",
"抖动": "Jitter",
"版本": "Version",
"托管": "Managed",
" 时": " h",
"设置": "Settings",
" 台": " hosts",
" 条": "",
"星期": "",
"台": ""
};
const zh = makeZh(ZH2EN);
function translateAll() { translateDom(zh); }
const SITE_TITLE = wireHeader(zh);
/* hosts linked to monitored objects: devices of kind "host" ({id, obj}) or cloud devices with hosts[{id, obj}] */
const HOST_LINK = {};
(SITE.devices || []).forEach((d) => {
  if (d.kind === 'host' && d.obj) HOST_LINK[d.id] = d.obj;
  (d.hosts || []).forEach((h) => { if (h && h.id && h.obj) HOST_LINK[h.id] = h.obj; });
});

const COL = {
  ok: 0x2dd4a7, warn: 0xf5a524, err: 0xef4444,
  cy: 0x22d3ee, cy2: 0x38bdf8, off: 0x5b7285
};
const HEXC = { ok: '#2dd4a7', warn: '#f5a524', err: '#ef4444', cy: '#22d3ee', cy2: '#38bdf8', mut: '#6d8aa3' };
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));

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
  note.innerHTML = '<div><div style="color:#22d3ee;font-size:14px;margin-bottom:6px">3D 云资源拓扑需要 WebGL 支持</div>' +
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
scene.fog = new THREE.FogExp2(0x050a11, 0.0072);

const camera = new THREE.PerspectiveCamera(40, host.clientWidth / host.clientHeight, 0.1, 500);
camera.position.set(33.5, 42, 19.4);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.075;
controls.minDistance = 8;
controls.maxDistance = 110;
controls.maxPolarAngle = Math.PI * 0.495;
controls.target.set(1.0, 3.2, 0.6);
controls.update();

try {
  const { RoomEnvironment } = await import("three/addons/environments/RoomEnvironment.js");
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.28;
} catch (e) { /* 无环境贴图也能渲染 */ }

/* =========================================================
   2. 灯光
   ========================================================= */
scene.add(new THREE.AmbientLight(0x9fc6e0, 0.72));
scene.add(new THREE.HemisphereLight(0x63a9d6, 0x04070b, 0.7));

const key = new THREE.DirectionalLight(0xd6efff, 1.55);
key.position.set(28, 52, 32);
key.castShadow = true;
key.shadow.mapSize.set(2048, 2048);
const sc = key.shadow.camera;
sc.left = -30; sc.right = 30; sc.top = 30; sc.bottom = -30; sc.near = 1; sc.far = 140;
key.shadow.bias = -0.0009;
key.shadow.normalBias = 0.04;
scene.add(key);

const fill = new THREE.DirectionalLight(0x2f7fa8, 0.75);
fill.position.set(-30, 22, -26);
scene.add(fill);

const hubLight = new THREE.PointLight(0x22d3ee, 26, 26, 2);
hubLight.position.set(0, 4.2, 0);
scene.add(hubLight);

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

function beamTexture() {
  const [c, g] = cvs(16, 128);
  const lg = g.createLinearGradient(0, 0, 0, 128);
  lg.addColorStop(0, 'rgba(255,255,255,0)');
  lg.addColorStop(0.3, 'rgba(255,255,255,0.6)');
  lg.addColorStop(0.7, 'rgba(255,255,255,0.22)');
  lg.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = lg; g.fillRect(0, 0, 16, 128);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace;
  return t;
}
const beamTex = beamTexture();

/* 平台顶面：分区纹理 + 网格 + 中心环 */
function slabTopTexture() {
  const [c, g] = cvs(512, 512);
  g.fillStyle = '#08161f'; g.fillRect(0, 0, 512, 512);
  const rg = g.createRadialGradient(256, 256, 8, 256, 256, 310);
  rg.addColorStop(0, 'rgba(34,211,238,0.17)');
  rg.addColorStop(0.6, 'rgba(34,211,238,0.05)');
  rg.addColorStop(1, 'rgba(34,211,238,0)');
  g.fillStyle = rg; g.fillRect(0, 0, 512, 512);

  g.strokeStyle = 'rgba(34,211,238,0.10)'; g.lineWidth = 1;
  for (let i = 0; i <= 16; i++) {
    const p = i * 32;
    g.beginPath(); g.moveTo(p, 0); g.lineTo(p, 512); g.stroke();
    g.beginPath(); g.moveTo(0, p); g.lineTo(512, p); g.stroke();
  }
  // 分区块
  for (let i = 0; i < 7; i++) {
    const x = 44 + ((i * 97) % 370), y = 58 + ((i * 141) % 350);
    const w = 56 + ((i * 23) % 46), h = 30 + ((i * 17) % 22);
    g.fillStyle = 'rgba(56,189,248,0.05)';
    g.fillRect(x, y, w, h);
    g.strokeStyle = 'rgba(56,189,248,0.22)'; g.lineWidth = 1.4;
    g.strokeRect(x + 0.5, y + 0.5, w, h);
  }
  // 中心环 + 十字
  g.strokeStyle = 'rgba(34,211,238,0.20)'; g.lineWidth = 2;
  g.beginPath(); g.arc(256, 256, 126, 0, Math.PI * 2); g.stroke();
  g.strokeStyle = 'rgba(34,211,238,0.12)'; g.lineWidth = 1;
  g.beginPath(); g.arc(256, 256, 190, 0, Math.PI * 2); g.stroke();
  g.beginPath(); g.moveTo(256, 60); g.lineTo(256, 452); g.stroke();
  g.beginPath(); g.moveTo(60, 256); g.lineTo(452, 256); g.stroke();
  return tex(c);
}
const slabTopTex = slabTopTexture();

/* 云厂商标识铭牌 */
function plateTexture(c) {
  const [cv, g] = cvs(512, 128);
  g.clearRect(0, 0, 512, 128);
  g.fillStyle = 'rgba(6,17,27,0.90)';
  g.fillRect(0, 0, 512, 128);
  g.strokeStyle = 'rgba(34,211,238,0.55)'; g.lineWidth = 3;
  g.strokeRect(1.5, 1.5, 509, 125);
  g.fillStyle = c.brand;
  g.fillRect(0, 0, 9, 128);
  g.fillStyle = 'rgba(34,211,238,0.35)';
  g.fillRect(9, 0, 1, 128);

  g.textBaseline = 'middle';
  g.fillStyle = c.brand;
  g.font = 'bold 50px Rajdhani, Arial, sans-serif';
  g.fillText(c.short, 34, 50);
  g.fillStyle = '#cfe3f2';
  g.font = '500 26px "Noto Sans SC", Arial, sans-serif';
  g.fillText(zh(c.name), 34, 96);

  g.fillStyle = 'rgba(109,138,163,0.9)';
  g.font = '400 17px Rajdhani, Arial, sans-serif';
  g.textAlign = 'right';
  g.fillText(zh(c.region).replace(' · ', ' / '), 486, 50);
  g.fillStyle = 'rgba(34,211,238,0.55)';
  g.font = '400 15px Rajdhani, Arial, sans-serif';
  g.fillText(c.count === null ? 'SAP CLOUD ERP · CE' : 'REGION · ' + c.count + ' INSTANCES', 486, 96);
  g.textAlign = 'left';
  return tex(cv);
}

/* =========================================================
   4. 资源清单（真实台账：13 台云主机 + 1 套 SAP 系统）
   ========================================================= */
const CLOUDS = [
  {
    key: 'aliyun', name: '阿里云', en: 'ALIBABA CLOUD', short: 'ALI', brand: '#ff8a4c',
    region: '华东 2 · 上海', sr: '华东 2', count: 3, pos: [-13.2, 2.9, 1.4], r: 3.05, h: 0.44,
    cost: 12400, flow: 320, outBw: 1.2,
    hosts: [
      { id: 'aliyun-web-01', spec: 'ecs.c7.2xlarge · 8C / 16G', biz: '门户 Web 前端', cpu: 42, mem: 56, up: '126 天 04 时' },
      { id: 'aliyun-web-02', spec: 'ecs.c7.2xlarge · 8C / 16G', biz: '门户 Web 前端（双活）', cpu: 37, mem: 51, up: '126 天 04 时' },
      { id: 'aliyun-db-01', spec: 'rds.pg.4c.16g · 4C / 16G', biz: '业务库 PostgreSQL 主库', cpu: 58, mem: 72, up: '213 天 11 时' }
    ]
  },
  {
    key: 'tencent', name: '腾讯云', en: 'TENCENT CLOUD', short: 'TX', brand: '#4d9bff',
    region: '华南 1 · 广州', sr: '华南 1', count: 3, pos: [-5.2, 2.7, 11.4], r: 3.05, h: 0.44,
    cost: 9800, flow: 268, outBw: 0.9,
    hosts: [
      { id: 'tencent-api-01', spec: 'S5.MEDIUM8 · 4C / 8G', biz: '开放 API 网关', cpu: 63, mem: 58, up: '88 天 19 时' },
      { id: 'tencent-api-02', spec: 'S5.MEDIUM8 · 4C / 8G', biz: '开放 API 网关（负载均衡）', cpu: 56, mem: 54, up: '88 天 19 时' },
      { id: 'tencent-cache-01', spec: 'Redis 集群版 · 8G', biz: '会话缓存 / 消息队列', cpu: 33, mem: 79, up: '151 天 02 时' }
    ]
  },
  {
    key: 'volcano', name: '火山云', en: 'VOLCENGINE', short: 'VE', brand: '#7c8cff',
    region: '华北 2 · 北京', sr: '华北 2', count: 1, pos: [11.0, 2.5, -9.2], r: 2.5, h: 0.38,
    cost: 3200, flow: 86, outBw: 0.3,
    hosts: [
      { id: 'volcano-edge-01', spec: 'g2i.large · 2C / 8G', biz: '边缘采集 / 日志汇聚（单点）', cpu: 47, mem: 44, up: '62 天 07 时' }
    ]
  },
  {
    key: 'aws', name: 'AWS', en: 'AMAZON WEB SERVICES', short: 'AWS', brand: '#ffb020',
    region: 'us-east-1 · ap-southeast-1', sr: 'us-east-1', count: 6, pos: [11.8, 3.1, 6.2], r: 3.9, h: 0.5,
    cost: 21800, flow: 742, outBw: 2.4,
    hosts: [
      { id: 'aws-worker-01', spec: 'm6i.xlarge · 4C / 16G', biz: '订单计算 Worker', cpu: 61, mem: 63, up: '94 天 12 时' },
      { id: 'aws-worker-02', spec: 'm6i.xlarge · 4C / 16G', biz: '订单计算 Worker', cpu: 57, mem: 60, up: '94 天 12 时' },
      { id: 'aws-worker-03', spec: 'm6i.xlarge · 4C / 16G', biz: '批量对账任务', cpu: 45, mem: 52, up: '94 天 12 时' },
      { id: 'aws-worker-04', spec: 'c6i.2xlarge · 8C / 16G', biz: '报表生成 / 数据抽取', cpu: 84, mem: 69, up: '37 天 08 时' },
      { id: 'aws-gateway-01', spec: 'm6i.large · 2C / 8G', biz: '跨云 API 网关', cpu: 36, mem: 41, up: '140 天 21 时' },
      { id: 'aws-batch-01', spec: 'm6i.large · 2C / 8G', biz: '夜间批处理调度', cpu: 29, mem: 38, up: '140 天 21 时' }
    ]
  },
  {
    key: 'azure', name: '微软云 Azure', en: 'MICROSOFT AZURE', short: 'AZ', brand: '#4cc2ff',
    region: 'East Asia · 香港', sr: 'East Asia', count: null, pos: [-1.2, 3.4, -7.6], r: 3.35, h: 0.9,
    cost: 18600, flow: 486, outBw: 1.6, sap: true,
    hosts: []
  }
];
/* 1.6.2: platforms that come from the polled cloud inventory but have no slab in the template (Baidu AI Cloud,
   Oracle Cloud, Azure virtual machines, private clouds) get one of these free places */
const FREE_SLOTS = [[-12.6, 2.6, -9.4], [3.6, 2.5, 13.6], [-16.2, 2.5, 9.6], [16.4, 2.6, -1.6]];
devsOf('cloud').forEach((d) => {
  let c = CLOUDS.find((x) => x.key === d.key || x.name === d.id || x.en.toLowerCase().indexOf(String(d.id).toLowerCase()) >= 0);
  if (!c && d.live && Array.isArray(d.hosts) && d.hosts.length && FREE_SLOTS.length) {
    const nm = pickF(d, 'name') || d.id;
    c = { key: d.key || d.id, name: nm, en: String(d.name_en || nm).toUpperCase(), short: d.short || String(d.key || d.id).slice(0, 3).toUpperCase(),
          brand: d.brand || '#22d3ee', region: '', sr: '', count: 0, pos: FREE_SLOTS.shift(), r: 2.6, h: 0.4,
          cost: 0, flow: 40 + d.hosts.length * 12, outBw: 0.2, hosts: [] };
    CLOUDS.push(c);
  }
  if (!c) return;
  const reg = pickF(d, 'role').split(' · ').slice(1).join(' · ');
  if (reg) { c.sr = reg; if (d.live) c.region = reg; }
  if (Array.isArray(d.hosts) && d.hosts.length && (d.live || d.hosts[0].spec)) {
    c.hosts = d.hosts.slice(0, 8).map((h) => ({ id: h.id, spec: h.spec || '', biz: h.biz || '', cpu: +h.cpu || (d.live ? 0 : 30),
                                               mem: +h.mem || (d.live ? 0 : 50), up: h.up || '—' }));
    c.count = d.live && d.total ? d.total : c.hosts.length;
  }
  if (typeof d.cost === 'number') c.cost = d.cost;
  if (d.live) c.live = true;
});
const CLOUD_BY_KEY = Object.fromEntries(CLOUDS.map(c => [c.key, c]));
/* 1.6.2: totals follow the platforms actually shown (live inventory counts every instance, not only the 8 drawn) */
(() => {
  const hosts = CLOUDS.reduce((s, c) => s + (c.count || 0), 0), n = CLOUDS.length;
  const set = (id, v) => { const el = document.getElementById(id); if (el && el.firstChild) el.firstChild.nodeValue = String(v); };
  set('hdrHosts', hosts); set('navHosts', hosts); set('kHosts', hosts); set('hdrClouds', n); set('navClouds', n);
  set('navCloudN', String(n).padStart(2, '0') + ' CLOUDS');
})();
CLOUDS.forEach(c => {
  c.hosts.forEach(h => { h.base = h.cpu; h.memBase = h.mem; h.cloud = c; });
  c.cpuAvg = 0; c.memAvg = 0; c.status = 'ok';
});

/* =========================================================
   5. 世界构建
   ========================================================= */
const pickables = [];
const NODES = [];
const SLABS = [];
const LINKS = [];
const SAP_RECS = [];
const LABELS = [];

const world = new THREE.Group();
scene.add(world);

/* —— 星点 —— */
(function stars() {
  const N = 1500;
  const pos = new Float32Array(N * 3), col = new Float32Array(N * 3);
  const c1 = new THREE.Color(0xa8dcf2), c2 = new THREE.Color(0x2a6f8f);
  for (let i = 0; i < N; i++) {
    const r = 60 + Math.random() * 120;
    const th = Math.random() * Math.PI * 2;
    const ph = Math.acos(Math.random() * 1.7 - 0.7);
    pos[i * 3] = r * Math.sin(ph) * Math.cos(th);
    pos[i * 3 + 1] = r * Math.cos(ph) * 0.55 + 8;
    pos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th);
    const cc = Math.random() > 0.78 ? c1 : c2;
    col[i * 3] = cc.r; col[i * 3 + 1] = cc.g; col[i * 3 + 2] = cc.b;
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
  geo.setAttribute('color', new THREE.BufferAttribute(col, 3));
  const mat = new THREE.PointsMaterial({
    size: 1.15, vertexColors: true, transparent: true, opacity: 0.72,
    depthWrite: false, blending: THREE.AdditiveBlending, map: glowTex, toneMapped: false, fog: false
  });
  scene.add(new THREE.Points(geo, mat));
})();

/* —— 远景网格地面 —— */
(function floorGrid() {
  const pts = [], S = 130, step = 4;
  for (let i = -S; i <= S; i += step) {
    pts.push(-S, 0, i, S, 0, i, i, 0, -S, i, 0, S);
  }
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
  const l = new THREE.LineSegments(g, new THREE.LineBasicMaterial({
    color: 0x1b4f6b, transparent: true, opacity: 0.32, toneMapped: false
  }));
  l.position.y = -6.4;
  scene.add(l);
})();

/* —— 悬浮云平台 —— */
function buildSlab(c) {
  const g = new THREE.Group();
  g.position.set(c.pos[0], c.pos[1], c.pos[2]);

  const sideMat = new THREE.MeshStandardMaterial({
    color: 0x0b1a27, metalness: 0.76, roughness: 0.34,
    emissive: 0x08222f, emissiveIntensity: 1.0
  });
  const topMat = new THREE.MeshBasicMaterial({ map: slabTopTex, color: 0xffffff, toneMapped: false });
  const botMat = new THREE.MeshStandardMaterial({ color: 0x07131d, metalness: 0.7, roughness: 0.6 });

  const geo = new THREE.CylinderGeometry(c.r, c.r * 0.9, c.h, 6, 1, false);
  const body = new THREE.Mesh(geo, [sideMat, topMat, botMat]);
  body.receiveShadow = true;
  g.add(body);

  /* 边缘发光（顶沿 + 底沿） */
  const pts = [];
  for (let i = 0; i <= 6; i++) {
    const a = (i / 6) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.sin(a) * c.r * 1.004, c.h / 2, Math.cos(a) * c.r * 1.004));
  }
  const edgeGeo = new THREE.BufferGeometry().setFromPoints(pts);
  const edge = new THREE.Line(edgeGeo, new THREE.LineBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.75, toneMapped: false
  }));
  g.add(edge);
  const edge2 = new THREE.Line(edgeGeo, new THREE.LineBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.3, toneMapped: false
  }));
  edge2.position.y = -c.h;
  g.add(edge2);

  /* 悬浮光晕 + 下方光柱 */
  const halo = new THREE.Mesh(
    new THREE.PlaneGeometry(c.r * 3.4, c.r * 3.4),
    new THREE.MeshBasicMaterial({
      map: glowTex, color: 0x1a7fa0, transparent: true, opacity: 0.32,
      blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
    })
  );
  halo.rotation.x = -Math.PI / 2;
  halo.position.y = -c.h / 2 - 1.5;
  g.add(halo);

  const shaft = new THREE.Mesh(
    new THREE.CylinderGeometry(c.r * 0.66, c.r * 0.16, 3.4, 24, 1, true),
    new THREE.MeshBasicMaterial({
      map: beamTex, color: 0x22d3ee, transparent: true, opacity: 0.13,
      blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide, toneMapped: false
    })
  );
  shaft.position.y = -c.h / 2 - 1.7;
  g.add(shaft);

  /* 云厂商标识铭牌 */
  const plate = new THREE.Mesh(
    new THREE.PlaneGeometry(2.62, 0.655),
    new THREE.MeshBasicMaterial({ map: plateTexture(c), transparent: true, opacity: 0.97, toneMapped: false })
  );
  const camAz = Math.PI / 3; /* 铭牌朝向默认机位 */
  plate.position.set(Math.sin(camAz) * c.r * 0.72, c.h / 2 + 0.62, Math.cos(camAz) * c.r * 0.72);
  plate.rotation.set(-0.13, camAz, 0);
  g.add(plate);

  world.add(g);

  const rec = { kind: 'slab', key: c.key, cloud: c, group: g, body, edge, edge2, plate, halo, boxObj: body, status: 'ok' };
  body.userData.rec = rec;
  pickables.push(body);
  SLABS.push(rec);
  return rec;
}

/* —— 单台云主机节点 —— */
const NODE_H = 1.05;
function buildNode(hostCfg, slabRec, x, z) {
  const c = slabRec.cloud;
  const g = new THREE.Group();
  g.position.set(x, c.h / 2, z);

  const bodyMat = new THREE.MeshStandardMaterial({
    color: 0x1d2b38, metalness: 0.7, roughness: 0.42,
    emissive: 0x0a1a24, emissiveIntensity: 1, transparent: true, opacity: 1
  });
  const body = new THREE.Mesh(new THREE.BoxGeometry(0.26, NODE_H, 0.22), bodyMat);
  body.position.y = NODE_H / 2;
  body.castShadow = true;
  g.add(body);

  const faceMat = new THREE.MeshBasicMaterial({ color: 0x0b1b26, transparent: true, opacity: 1, toneMapped: false });
  const face = new THREE.Mesh(new THREE.PlaneGeometry(0.225, NODE_H * 0.9), faceMat);
  face.position.set(0, NODE_H * 0.47, 0.1115);
  g.add(face);

  const ledMat = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 1, toneMapped: false });
  const led = new THREE.Mesh(new THREE.PlaneGeometry(0.19, 0.052), ledMat);
  led.position.set(0, NODE_H * 0.9, 0.1145);
  g.add(led);

  const dots = [], dotMats = [];
  for (let i = 0; i < 3; i++) {
    const m = new THREE.MeshBasicMaterial({ color: COL.ok, transparent: true, opacity: 1, toneMapped: false });
    const d = new THREE.Mesh(new THREE.PlaneGeometry(0.024, 0.024), m);
    d.position.set(-0.062 + i * 0.062, NODE_H * 0.15, 0.1145);
    dots.push(d); dotMats.push(m); g.add(d);
  }

  const beamMat = new THREE.MeshBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.34,
    blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
  });
  const beam = new THREE.Mesh(new THREE.CylinderGeometry(0.006, 0.006, 0.66, 6), beamMat);
  beam.position.y = NODE_H + 0.33;
  g.add(beam);

  const spriteMat = new THREE.SpriteMaterial({
    map: glowTex, color: COL.ok, transparent: true, opacity: 0.6,
    blending: THREE.AdditiveBlending, depthWrite: false
  });
  const sprite = new THREE.Sprite(spriteMat);
  sprite.scale.set(0.5, 0.5, 1);
  sprite.position.set(0, NODE_H * 0.9, 0.12);
  g.add(sprite);

  const anchor = new THREE.Object3D();
  anchor.position.set(0, NODE_H + 0.52, 0);
  g.add(anchor);

  slabRec.group.add(g);

  const rec = {
    kind: 'node', id: hostCfg.id, spec: hostCfg.spec, biz: hostCfg.biz,
    cloud: c, cpu: hostCfg.cpu, mem: hostCfg.mem, base: hostCfg.base, memBase: hostCfg.memBase,
    up: hostCfg.up, status: 'ok', fade: 1,
    group: g, led, dots, sprite, beam, boxObj: body, anchor,
    mats: [bodyMat, faceMat, ledMat, beamMat, spriteMat, ...dotMats],
    ledMat, dotMats, beamMat, spriteMat, bodyMat, faceMat
  };
  body.userData.rec = rec;
  pickables.push(body);
  NODES.push(rec);
  return rec;
}

/* 平台上的节点排布 */
function layoutNodes(slabRec) {
  const c = slabRec.cloud;
  const list = c.hosts;
  const n = list.length;
  if (!n) return;
  const cols = n <= 1 ? 1 : n <= 4 ? n : 3;
  const rows = Math.ceil(n / cols);
  const sx = 0.78, sz = 0.86;
  list.forEach((h, i) => {
    const r = Math.floor(i / cols), col = i % cols;
    const inRow = Math.min(cols, n - r * cols);
    const x = (col - (inRow - 1) / 2) * sx;
    const z = (r - (rows - 1) / 2) * sz + 0.08;
    buildNode(h, slabRec, x, z);
  });
}

/* —— SAP Cloud ERP（CE 版）：SAP 托管的 SaaS 系统，居中核心体块 + 托管边界 —— */
const sapShellMats = [];
const sapRings = [];
let sapShellA = 1;

function buildSAP(slabRec) {
  const c = slabRec.cloud;
  const y0 = c.h / 2;
  const g = slabRec.group;

  /* —— SAP 托管边界：半透明包络 + 网格 + 缓慢流转光环 —— */
  const boundGeo = new THREE.BoxGeometry(3.15, 2.24, 2.42);
  const shellMat = new THREE.MeshBasicMaterial({
    color: COL.cy, transparent: true, opacity: 0.07, depthWrite: false,
    side: THREE.DoubleSide, toneMapped: false
  });
  shellMat.userData.base = 0.07;
  const shell = new THREE.Mesh(boundGeo, shellMat);
  shell.position.set(0, y0 + 1.12, 0);
  g.add(shell);

  const gridMat = new THREE.MeshBasicMaterial({
    color: COL.cy2, wireframe: true, transparent: true, opacity: 0.11, depthWrite: false, toneMapped: false
  });
  gridMat.userData.base = 0.11;
  const grid = new THREE.Mesh(new THREE.BoxGeometry(3.15, 2.24, 2.42, 4, 3, 3), gridMat);
  grid.position.copy(shell.position);
  g.add(grid);

  const edgeMat = new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.5, toneMapped: false });
  edgeMat.userData.base = 0.5;
  const bEdge = new THREE.LineSegments(new THREE.EdgesGeometry(boundGeo), edgeMat);
  bEdge.position.copy(shell.position);
  g.add(bEdge);
  sapShellMats.push(shellMat, gridMat, edgeMat);

  /* 服务商托管的光环：开口弧缓慢流转 */
  [{ r: 1.9, tilt: 0.26, sp: 0.2 }, { r: 1.66, tilt: -0.55, sp: -0.14 }].forEach(d => {
    const ringMat = new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.62, toneMapped: false });
    const ring = new THREE.Mesh(new THREE.TorusGeometry(d.r, 0.032, 8, 128, Math.PI * 1.18), ringMat);
    ring.rotation.x = Math.PI / 2 + d.tilt;
    ring.position.set(0, y0 + 1.12, 0);
    ring.userData.sp = d.sp;
    g.add(ring);
    sapRings.push(ring);
  });

  /* —— 居中的核心体块：应用层 / 数据层 两层抽象 —— */
  const coreG = new THREE.Group();
  coreG.position.set(0, y0, 0);
  g.add(coreG);

  const plinthMat = new THREE.MeshStandardMaterial({
    color: 0x0a1c28, metalness: 0.78, roughness: 0.36,
    emissive: 0x0a2c3a, emissiveIntensity: 0.9, transparent: true, opacity: 1
  });
  const plinth = new THREE.Mesh(new THREE.BoxGeometry(1.96, 0.16, 1.54), plinthMat);
  plinth.position.y = 0.08;
  plinth.castShadow = true;
  coreG.add(plinth);

  /* 数据层（SAP 托管） */
  const dataMat = new THREE.MeshStandardMaterial({
    color: 0x142a3c, metalness: 0.72, roughness: 0.34,
    emissive: 0x0d3f52, emissiveIntensity: 1.2, transparent: true, opacity: 1
  });
  const dataL = new THREE.Mesh(new THREE.BoxGeometry(1.46, 0.6, 1.16), dataMat);
  dataL.position.y = 0.46;
  dataL.castShadow = true;
  coreG.add(dataL);

  /* 应用层 */
  const appMat = new THREE.MeshStandardMaterial({
    color: 0x17303f, metalness: 0.7, roughness: 0.32,
    emissive: 0x0e3a4a, emissiveIntensity: 1.15, transparent: true, opacity: 1
  });
  const appL = new THREE.Mesh(new THREE.BoxGeometry(1.46, 0.74, 1.16), appMat);
  appL.position.y = 1.18;
  appL.castShadow = true;
  coreG.add(appL);

  /* 层间发光缝 */
  const seamMat = new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.6, toneMapped: false });
  const seam = new THREE.Mesh(new THREE.PlaneGeometry(1.5, 1.2), seamMat);
  seam.rotation.x = -Math.PI / 2;
  seam.position.y = 0.78;
  coreG.add(seam);

  /* 数据层正面通道 */
  const chMat = new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.5, toneMapped: false });
  for (let i = 0; i < 4; i++) {
    const s = new THREE.Mesh(new THREE.PlaneGeometry(0.045, 0.44), chMat);
    s.position.set(-0.48 + i * 0.32, 0.46, 0.582);
    coreG.add(s);
  }

  /* 顶面光板 + 核心辉光 */
  const capMat = new THREE.MeshBasicMaterial({ color: COL.cy2, transparent: true, opacity: 0.8, toneMapped: false });
  const cap = new THREE.Mesh(new THREE.PlaneGeometry(1.3, 1.0), capMat);
  cap.rotation.x = -Math.PI / 2;
  cap.position.y = 1.556;
  coreG.add(cap);

  const coreSpriteMat = new THREE.SpriteMaterial({
    map: glowTex, color: COL.cy, transparent: true, opacity: 0.6,
    blending: THREE.AdditiveBlending, depthWrite: false
  });
  const coreSprite = new THREE.Sprite(coreSpriteMat);
  coreSprite.scale.set(2.8, 2.8, 1);
  coreSprite.position.y = 1.62;
  coreG.add(coreSprite);

  /* 拾取高亮用包围盒（不可见） */
  const hitBox = new THREE.Mesh(
    new THREE.BoxGeometry(1.66, 1.66, 1.36),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  hitBox.position.y = 0.83;
  coreG.add(hitBox);

  /* —— 标签锚点 —— */
  const sysAnchor = new THREE.Object3D();
  sysAnchor.position.set(0, y0 + 3.85, 0);
  g.add(sysAnchor);

  const appAnchor = new THREE.Object3D();
  appAnchor.position.set(0, y0 + 1.5, 0);
  g.add(appAnchor);

  const dataAnchor = new THREE.Object3D();
  dataAnchor.position.set(0, y0 + 0.7, 0);
  g.add(dataAnchor);

  const boundAnchor = new THREE.Object3D();
  boundAnchor.position.set(0, y0 + 1.55, 1.21);
  g.add(boundAnchor);

  const rec = {
    kind: 'sap', id: 'SAP CLOUD ERP', role: 'SAP Cloud ERP（CE 版）',
    cloud: c, cpu: 48, mem: 66, base: 48, memBase: 66,
    status: 'ok', fade: 1, group: coreG, boxObj: hitBox, anchor: sysAnchor,
    mats: [plinthMat, dataMat, appMat], ledMat: capMat, seamMat, chMat, coreSpriteMat
  };
  appL.userData.rec = rec;
  dataL.userData.rec = rec;
  pickables.push(appL, dataL);
  /* 整个托管边界可点选，便于选中 SAP 系统 */
  shell.userData.rec = rec;
  pickables.push(shell);
  SAP_RECS.push(rec);

  return { sysAnchor, appAnchor, dataAnchor, boundAnchor };
}

/* —— 中央企业网络枢纽 —— */
const hub = new THREE.Group();
hub.position.set(0, 3.2, 0);
const hubRings = [];
let hubCore;
(function buildHub() {
  hubCore = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.52, 1),
    new THREE.MeshStandardMaterial({
      color: 0x0d3b4c, metalness: 0.6, roughness: 0.28,
      emissive: 0x1c9fbe, emissiveIntensity: 1.7
    })
  );
  hub.add(hubCore);

  const wire = new THREE.Mesh(
    new THREE.IcosahedronGeometry(0.86, 1),
    new THREE.MeshBasicMaterial({ color: COL.cy, wireframe: true, transparent: true, opacity: 0.28, toneMapped: false })
  );
  hub.add(wire);

  const ringDefs = [
    { r: 1.18, tube: 0.012, rx: 0, rz: 0, op: 0.75 },
    { r: 1.5, tube: 0.008, rx: Math.PI / 2.6, rz: 0.4, op: 0.5 },
    { r: 1.9, tube: 0.006, rx: Math.PI / 2, rz: 0, op: 0.3 }
  ];
  ringDefs.forEach(d => {
    const m = new THREE.Mesh(
      new THREE.TorusGeometry(d.r, d.tube, 8, 96),
      new THREE.MeshBasicMaterial({ color: COL.cy, transparent: true, opacity: d.op, toneMapped: false })
    );
    m.rotation.x = d.rx; m.rotation.z = d.rz;
    hub.add(m);
    hubRings.push(m);
  });

  const halo = new THREE.Sprite(new THREE.SpriteMaterial({
    map: glowTex, color: 0x22d3ee, transparent: true, opacity: 0.55,
    blending: THREE.AdditiveBlending, depthWrite: false
  }));
  halo.scale.set(6, 6, 1);
  hub.add(halo);

  const column = new THREE.Mesh(
    new THREE.CylinderGeometry(0.16, 0.02, 4.2, 12, 1, true),
    new THREE.MeshBasicMaterial({
      map: beamTex, color: COL.cy, transparent: true, opacity: 0.2,
      blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide, toneMapped: false
    })
  );
  column.position.y = 2.1;
  hub.add(column);

  const base = new THREE.Mesh(
    new THREE.CylinderGeometry(2.3, 2.3, 0.06, 6),
    new THREE.MeshStandardMaterial({ color: 0x0a1a26, metalness: 0.7, roughness: 0.5, emissive: 0x0a2c3a, emissiveIntensity: 0.9 })
  );
  base.position.y = -1.7;
  hub.add(base);
  const baseEdge = new THREE.Line(
    new THREE.BufferGeometry().setFromPoints(
      Array.from({ length: 7 }, (_, i) => {
        const a = (i / 6) * Math.PI * 2;
        return new THREE.Vector3(Math.sin(a) * 2.3, -1.66, Math.cos(a) * 2.3);
      })
    ),
    new THREE.LineBasicMaterial({ color: COL.cy, transparent: true, opacity: 0.5, toneMapped: false })
  );
  hub.add(baseEdge);

  const hubAnchor = new THREE.Object3D();
  hubAnchor.position.set(0, 1.5, 0);
  hub.add(hubAnchor);
  hub.userData.anchor = hubAnchor;

  world.add(hub);
})();

/* —— 链路 —— */
const HUB_POINT = new THREE.Vector3(0, 3.55, 0);
function linkCurve(a, b, lift, bend) {
  const mid = a.clone().add(b).multiplyScalar(0.5);
  const dir = b.clone().sub(a);
  const perp = new THREE.Vector3(-dir.z, 0, dir.x).normalize();
  const m1 = a.clone().lerp(mid, 0.6).add(new THREE.Vector3(0, lift, 0)).add(perp.clone().multiplyScalar(bend));
  const m2 = b.clone().lerp(mid, 0.6).add(new THREE.Vector3(0, lift * 0.85, 0)).add(perp.clone().multiplyScalar(bend * 0.55));
  return new THREE.CatmullRomCurve3([a, m1, m2, b]);
}

function buildLink(a, b, opt) {
  const curve = linkCurve(a, b, opt.lift, opt.bend);
  const geo = new THREE.TubeGeometry(curve, 80, opt.radius, 6, false);
  const mat = new THREE.MeshBasicMaterial({
    color: opt.color, transparent: true, opacity: opt.opacity,
    blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false
  });
  const tube = new THREE.Mesh(geo, mat);
  world.add(tube);

  const packets = [];
  for (let i = 0; i < opt.packets; i++) {
    const pm = new THREE.SpriteMaterial({
      map: glowTex, color: opt.color, transparent: true, opacity: 0.9,
      blending: THREE.AdditiveBlending, depthWrite: false
    });
    const sp = new THREE.Sprite(pm);
    sp.scale.setScalar(opt.packetSize);
    world.add(sp);
    packets.push({ sp, t: i / opt.packets, speed: opt.speed * (0.85 + Math.random() * 0.3) });
  }

  const rec = { curve, tube, mat, packets, opt, alpha: opt.opacity, keys: opt.keys, health: 'ok', kind: opt.kind };
  LINKS.push(rec);
  return rec;
}

/* 五块平台与枢纽的汇聚链路 */
function slabEdgePoint(c, toward) {
  const p = new THREE.Vector3(c.pos[0], c.pos[1] + c.h / 2 + 0.05, c.pos[2]);
  const d = new THREE.Vector3(toward.x - p.x, 0, toward.z - p.z).normalize();
  return p.add(d.multiplyScalar(c.r * 0.82));
}

const linkByKey = {};
CLOUDS.forEach(c => {
  const a = slabEdgePoint(c, HUB_POINT);
  const dirToHub = new THREE.Vector3(-a.x, 0, -a.z).normalize();
  const b = HUB_POINT.clone().add(dirToHub.multiplyScalar(1.35));
  const rec = buildLink(a, b, {
    radius: 0.026, opacity: 0.55, color: COL.cy, lift: 1.6, bend: 1.1,
    packets: 3, speed: 0.16, packetSize: 0.28, kind: 'hub', keys: [c.key, 'hub']
  });
  linkByKey[c.key] = rec;
});

/* SAP 业务链路：从 Azure 汇聚到各云，更亮更粗 */
const SAP_LINKS = [];
const azureC = CLOUD_BY_KEY.azure;
CLOUDS.filter(c => c.key !== 'azure').forEach(c => {
  const a = slabEdgePoint(azureC, c.pos ? { x: c.pos[0], z: c.pos[2] } : { x: 0, z: 0 });
  const b = slabEdgePoint(c, { x: azureC.pos[0], z: azureC.pos[2] });
  const rec = buildLink(a, b, {
    radius: 0.048, opacity: 0.9, color: COL.cy2, lift: 3.6, bend: -1.5,
    packets: 4, speed: 0.22, packetSize: 0.38, kind: 'sap', keys: [c.key, 'azure']
  });
  SAP_LINKS.push(rec);
});

/* =========================================================
   6. 建立平台 / 节点 / SAP
   ========================================================= */
const sapAnchors = (() => {
  let out = null;
  CLOUDS.forEach(c => {
    const rec = buildSlab(c);
    if (c.sap) out = buildSAP(rec);
    layoutNodes(rec);
  });
  return out;
})();

/* =========================================================
   7. HTML 投影标签
   ========================================================= */
const labelLayer = document.getElementById('labels');
function mkLabel(cls) {
  const el = document.createElement('div');
  el.className = 'lbl ' + cls;
  el.innerHTML = `<div class="lbl-in"><span class="lbl-id"></span><span class="lbl-d"></span></div>`;
  labelLayer.appendChild(el);
  return { el, elIn: el.querySelector('.lbl-in'), elId: el.querySelector('.lbl-id'), elD: el.querySelector('.lbl-d'), _sig: '' };
}

SLABS.forEach(s => {
  const L = mkLabel('lbl-cloud');
  L.kind = 'slab'; L.anchor = new THREE.Object3D();
  L.anchor.position.set(0, s.cloud.h / 2 + 1.55, 0);
  s.group.add(L.anchor);
  L.rec = s; L.dx = 0; L.dy = 0;
  LABELS.push(L);
});

NODES.forEach((n, i) => {
  const L = mkLabel('');
  L.kind = 'node'; L.anchor = n.anchor; L.rec = n;
  L.dx = 0; L.dy = (i % 2) * 8;
  LABELS.push(L);
});

if (sapAnchors) {
  const l1 = mkLabel('lbl-sap');
  l1.kind = 'sap'; l1.anchor = sapAnchors.sysAnchor; l1.rec = SAP_RECS[0]; l1.dx = 0; l1.dy = 0;
  LABELS.push(l1);

  const l2 = mkLabel('');
  l2.kind = 'sapchild'; l2.anchor = sapAnchors.appAnchor;
  l2.rec = { id: '应用层', sub: 'Fiori / 业务服务' };
  l2.dx = -78; l2.dy = 12;
  LABELS.push(l2);

  const l3 = mkLabel('');
  l3.kind = 'sapchild'; l3.anchor = sapAnchors.dataAnchor;
  l3.rec = { id: '数据层（SAP 托管）', sub: '客户侧不直连' };
  l3.dx = -78; l3.dy = -12;
  LABELS.push(l3);

  /* 托管边界标记 */
  const l4 = mkLabel('lbl-zone lbl-managed');
  l4.kind = 'sapbound'; l4.anchor = sapAnchors.boundAnchor; l4.rec = null; l4.dx = 0; l4.dy = -10;
  LABELS.push(l4);
}

const hubLabel = mkLabel('lbl-zone');
hubLabel.kind = 'hub'; hubLabel.anchor = hub.userData.anchor; hubLabel.rec = null;
hubLabel.dx = 0; hubLabel.dy = 0;
LABELS.push(hubLabel);

/* =========================================================
   8. 侧栏 / 数据层
   ========================================================= */
const navEl = document.getElementById('cloudNav');
const navItems = [];

/* 概览入口 */
const ovBtn = document.createElement('button');
ovBtn.className = 'navitem group flex items-center gap-2 rounded-[2px] border border-transparent px-2 py-[5px] text-left shrink-0';
ovBtn.innerHTML = `
  <span class="num text-[9.5px] text-mut/70 w-3.5 shrink-0">00</span>
  <span class="flex-1 min-w-0">
    <span class="block text-[11.5px] text-txt/90 leading-tight truncate">${zh('全局概览')}</span>
    <span class="block text-[8.5px] text-mut/60 tracking-[.14em] leading-tight truncate">ALL CLOUDS</span>
  </span>
  <span class="num text-[9.5px] text-mut shrink-0">${CLOUDS.reduce((s, c) => s + (c.count || 0), 0)}${zh(' 台')}</span>`;
ovBtn.onclick = () => {
  setActiveNav(ovBtn);
  setViewMode('overview');
  applyView('overview');
};
navEl.appendChild(ovBtn);
navItems.push(ovBtn);

CLOUDS.forEach((c, i) => {
  const b = document.createElement('button');
  b.className = 'navitem group flex items-center gap-2 rounded-[2px] border border-transparent px-2 py-[5px] text-left shrink-0';
  b.innerHTML = `
    <span class="num text-[9.5px] text-mut/70 w-3.5 shrink-0">${String(i + 1).padStart(2, '0')}</span>
    <span class="brandchip shrink-0" style="background:${c.brand}"></span>
    <span class="flex-1 min-w-0">
      <span class="block text-[11.5px] text-txt/90 leading-tight truncate">${zh(c.name)}</span>
      <span class="block text-[8.5px] text-mut/60 tracking-[.14em] leading-tight truncate">${c.en}</span>
    </span>
    <span class="num text-[9.5px] text-mut shrink-0">${c.count === null ? 'SAP' : c.count + zh(' 台')}</span>`;
  b.onclick = () => {
    setActiveNav(b);
    setViewMode('cloud');
    focusCloud(c.key);
  };
  navEl.appendChild(b);
  navItems.push(b);
});
setActiveNav(ovBtn);

function setActiveNav(btn) {
  navItems.forEach(n => n.classList.toggle('on', n === btn));
}

/* 平台负载 */
const loadList = document.getElementById('loadList');
function renderLoadList() {
  loadList.innerHTML = CLOUDS.map(c => {
    const col = c.status === 'err' ? HEXC.err : c.status === 'warn' ? HEXC.warn : HEXC.cy;
    return `<div>
      <div class="flex items-center justify-between text-[10px] text-mut">
        <span class="truncate">${zh(c.name)}</span>
        <span class="num" style="color:${col}">${c.cpuAvg.toFixed(0)}%</span>
      </div>
      <div class="bar mt-[3px]"><i style="width:${clamp(c.cpuAvg, 2, 100)}%;background:${col}"></i></div>
    </div>`;
  }).join('');
}

/* 专线 */
const GW = [
  { a: '上海 ↔ 香港', b: 'Azure 专线', st: 'ok', v: '18 ms' },
  { a: '上海 ↔ 法兰克福', b: 'AWS 专线', st: 'warn', v: '46 ms' },
  { a: '广州 ↔ 上海', b: '腾讯云专线', st: 'ok', v: '12 ms' },
  { a: '北京 ↔ 上海', b: '火山云专线', st: 'ok', v: '24 ms' }
];
document.getElementById('gwList').innerHTML = GW.map(g => `
  <div class="flex items-center gap-2">
    <span class="h-1 w-1 rounded-full shrink-0" style="background:${g.st === 'warn' ? HEXC.warn : HEXC.ok}"></span>
    <span class="text-txt/80 flex-1 truncate">${zh(g.a)}</span>
    <span class="text-mut text-[9.5px] truncate">${zh(g.b)}</span>
    <span class="num text-[10px] shrink-0" style="color:${g.st === 'warn' ? HEXC.warn : '#7fd6c4'}">${g.v}</span>
  </div>`).join('');

/* 告警 */
const ALARMS_SITE = alarmsNow();
const ALARMS = ALARMS_SITE.length ? ALARMS_SITE.map((a) => ({ lv: a.lv === 'info' ? 'warn' : a.lv, info: a.lv === 'info', src: a.src, zone: a.zone, msg: a.msg, live: a.live })) : [
  { lv: 'err', src: 'aws-worker-04', zone: 'AWS · us-east-1', msg: 'CPU 持续 > 85%，已触发横向扩容' },
  { lv: 'warn', src: 'volcano-edge-01', zone: '火山云 · 华北 2', msg: '单点实例，无冗余节点，故障即中断采集' },
  { lv: 'warn', src: 'tencent-cache-01', zone: '腾讯云 · 华南 1', msg: '内存占用 79%，接近 80% 告警线' },
  { lv: 'warn', src: 'aws-worker-03', zone: 'AWS · us-east-1', msg: '批量对账任务排队 24 个，积压上升' },
  { lv: 'warn', src: 'SAP Cloud ERP', zone: 'Azure · East Asia · CE 版', msg: '接口调用时延上升，P95 达 218ms' },
  { lv: 'warn', src: '跨云专线', zone: '上海 ↔ 法兰克福', msg: '链路时延 46ms，高于基线 32ms' }
];
const alarmList = document.getElementById('alarmList');
function renderAlarms() {
  const now = new Date();
  alarmList.innerHTML = ALARMS.map((a, i) => {
    const hh = a.live ? cityNow().hm : hmAgo(i * 167 + 48);
    const c = a.lv === 'err' ? HEXC.err : a.info ? HEXC.cy : HEXC.warn;
    return `<div class="alarm flex items-start gap-2 py-[5px]">
      <span class="mt-[5px] h-1.5 w-1.5 rounded-full shrink-0" style="background:${c}"></span>
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-1.5">
          <span class="num text-[10.5px] text-cy truncate" data-i18n-skip>${esc(zh(a.src))}</span>
          <span class="ml-auto num text-[9px] text-mut/70 shrink-0">${hh}</span>
        </div>
        <div class="text-[9px] text-mut truncate" data-i18n-skip>${esc(zh(a.zone))}</div>
        <div class="text-[10px] truncate" data-i18n-skip style="color:${a.lv === 'err' ? 'rgba(239,68,68,.92)' : a.info ? 'rgba(109,138,163,.95)' : 'rgba(245,165,36,.86)'}">${esc(zh(a.msg))}</div>
      </div>
    </div>`;
  }).join('');
  const errN = ALARMS.filter(a => a.lv === 'err').length;
  const el = document.getElementById('alarmCount');
  el.textContent = ALARMS.length + (LANG === 'en' ? '' : ' 条');
  el.style.color = errN ? HEXC.err : HEXC.warn;
}
renderAlarms();

/* 流量迷你折线 */
const SPARK = [];
for (let i = 0; i < 40; i++) SPARK.push(1.6 + Math.sin(i * 0.4) * 0.18 + Math.random() * 0.12);
function renderSpark() {
  const W = 260, H = 38;
  const min = Math.min(...SPARK) - 0.12, max = Math.max(...SPARK) + 0.12;
  const pts = SPARK.map((v, i) => {
    const x = (i / (SPARK.length - 1)) * W;
    const y = H - ((v - min) / (max - min)) * (H - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  document.getElementById('sparkLine').setAttribute('points', pts.join(' '));
  document.getElementById('sparkFill').setAttribute('points', `0,${H} ` + pts.join(' ') + ` ${W},${H}`);
  document.getElementById('sparkNow').textContent = SPARK[SPARK.length - 1].toFixed(2) + ' Gbps';
}
renderSpark();

/* =========================================================
   9. 数据刷新
   ========================================================= */
function statusOfCpu(cpu, mem) {
  if (cpu > 88 || mem > 90) return 'err';
  if (cpu > 78 || mem > 82) return 'warn';
  return 'ok';
}
const STATUS_TXT = {
  ok: ['正常', HEXC.ok, 'rgba(45,212,167,.14)'],
  warn: ['注意', HEXC.warn, 'rgba(245,165,36,.16)'],
  err: ['异常', HEXC.err, 'rgba(239,68,68,.18)'],
  off: ['离线', HEXC.off, 'rgba(91,114,133,.16)']
};

function applyNodeColor(n) {
  const c = n.status === 'err' ? COL.err : n.status === 'warn' ? COL.warn : COL.ok;
  n.ledMat.color.setHex(c);
  n.dotMats.forEach(m => m.color.setHex(c));
  n.spriteMat.color.setHex(c);
  n.beamMat.color.setHex(n.status === 'ok' ? COL.cy : c);
}

function updateData() {
  /* 云主机指标抖动 */
  NODES.forEach(n => {
    const o = HOST_LINK[n.id] && LIVE.objects[HOST_LINK[n.id]];
    if (n.cloud.live) {                       /* 1.6.2: polled cloud inventory — real values only, no animation noise */
      if (o) { n.cpu = typeof o.cpu === 'number' ? o.cpu : 0; n.mem = typeof o.mem === 'number' ? o.mem : 0; n.status = liveStatus(o.st, 'ok'); }
      applyNodeColor(n);
      return;
    }
    n.cpu = clamp(n.cpu + (n.base - n.cpu) * 0.18 + (Math.random() - 0.5) * 7, 8, 96);
    n.mem = clamp(n.mem + (n.memBase - n.mem) * 0.2 + (Math.random() - 0.5) * 3, 18, 93);
    n.status = statusOfCpu(n.cpu, n.mem);
    if (o) {
      if (typeof o.cpu === 'number') { n.base = o.cpu; n.cpu = o.cpu; }
      if (typeof o.mem === 'number') { n.memBase = o.mem; n.mem = o.mem; }
      n.status = liveStatus(o.st, n.status);
    }
    applyNodeColor(n);
  });

  /* 平台聚合 */
  CLOUDS.forEach(c => {
    if (c.hosts.length) {
      const ns = NODES.filter(n => n.cloud.key === c.key);
      c.cpuAvg = ns.reduce((s, n) => s + n.cpu, 0) / ns.length;
      c.memAvg = ns.reduce((s, n) => s + n.mem, 0) / ns.length;
      c.status = ns.some(n => n.status === 'err') ? 'err' : ns.some(n => n.status === 'warn') ? 'warn' : 'ok';
    } else {
      const sap = SAP_RECS;
      c.cpuAvg = sap.reduce((s, r) => s + r.cpu, 0) / sap.length;
      c.memAvg = sap.reduce((s, r) => s + r.mem, 0) / sap.length;
      c.status = 'ok';
    }
    c.flow = clamp(c.flow + (Math.random() - 0.5) * 22, 40, 1100);
    if (!c.live) c.cost = Math.round(c.cost + (Math.random() - 0.5) * 14);
  });

  /* SAP 指标 */
  SAP_RECS.forEach(r => {
    r.cpu = clamp(r.cpu + (r.base - r.cpu) * 0.2 + (Math.random() - 0.5) * 5, 20, 86);
    r.mem = clamp(r.mem + (r.memBase - r.mem) * 0.2 + (Math.random() - 0.5) * 2, 40, 88);
    r.status = r.cpu > 82 ? 'warn' : 'ok';
  });

  /* 链路健康度 */
  LINKS.forEach(L => {
    const [ka, kb] = L.keys;
    const ca = CLOUD_BY_KEY[ka], cb = kb === 'hub' ? null : CLOUD_BY_KEY[kb];
    const sts = [ca ? ca.status : 'ok', cb ? cb.status : 'ok'];
    const st = sts.includes('err') ? 'err' : sts.includes('warn') ? 'warn' : 'ok';
    L.health = st;
    const col = st === 'err' ? COL.err : st === 'warn' ? COL.warn : (L.opt.kind === 'sap' ? COL.cy2 : COL.cy);
    L.mat.color.setHex(col);
    L.packets.forEach(p => p.sp.material.color.setHex(col));
  });

  /* 顶部 / 右侧 KPI */
  const online = NODES.filter(n => n.status !== 'err').length;
  const rate = (online / NODES.length) * 100;
  const kOnline = document.getElementById('kOnline');
  kOnline.innerHTML = rate.toFixed(1) + '<span class="text-[9px] text-mut ml-0.5">%</span>';
  kOnline.style.color = rate > 99 ? HEXC.ok : HEXC.warn;

  const flow = CLOUDS.reduce((s, c) => s + c.flow, 0) / 1000;
  SPARK.push(flow);
  if (SPARK.length > 40) SPARK.shift();
  renderSpark();

  const lat = 40 + (NODES.filter(n => n.status !== 'ok').length * 3.4) + Math.random() * 4;
  document.getElementById('kFlow').innerHTML = flow.toFixed(2) + '<span class="text-[9px] text-mut ml-0.5">Gbps</span>';
  document.getElementById('kLat').innerHTML = lat.toFixed(0) + '<span class="text-[9px] text-mut ml-0.5">ms</span>';
  document.getElementById('hdrFlow').textContent = flow.toFixed(2) + ' Gbps';

  const cost = CLOUDS.reduce((s, c) => s + c.cost, 0);
  document.getElementById('kCost').textContent = cost.toLocaleString('en-US').replace(',', ' ');
  const pct = (cost / 90000) * 100;
  document.getElementById('bCost').style.width = clamp(pct, 2, 100) + '%';
  document.getElementById('bCost').style.background = pct > 85 ? HEXC.warn : HEXC.cy;
  document.getElementById('kCostPct').textContent = pct.toFixed(1) + zh('% · 环比 +12.6%');

  /* SAP 卡（CE 版：SaaS 托管口径） */
  const reach = SAP_LINKS.filter(l => l.health !== 'err').length;
  const full = reach === SAP_LINKS.length;
  document.getElementById('sapMod').textContent = (full ? 6 : 5) + ' / 6';
  document.getElementById('sapConn').textContent = zh(full ? '在线' : '抖动');
  document.getElementById('sapConn').style.color = full ? HEXC.ok : HEXC.warn;
  document.getElementById('sapLat').textContent = Math.round(158 + Math.random() * 22);
  document.getElementById('sapTps').textContent = Math.round(88 + Math.random() * 18);
  document.getElementById('sapReach').textContent = reach + ' / ' + SAP_LINKS.length;
  document.getElementById('sapState').textContent = zh(full ? '全部可达' : '部分降级');
  document.getElementById('sapState').style.color = full ? HEXC.ok : HEXC.warn;

  renderLoadList();
  renderAlarms();
  if (shownRec) showInfo(shownRec, lastMouse);
}
setInterval(updateData, 2500);

/* =========================================================
   10. 交互：拾取 / 高亮 / 信息卡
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
  highlightBox.scale.set(size.x * 1.18, size.y * 1.08, size.z * 1.18);
  highlightBox.material.color.setHex(rec.kind === 'slab' ? COL.cy2 : COL.cy);
  highlightBox.visible = true;
}

function cell(k, v, mono = true) {
  return `<div><div class="text-mut">${zh(k)}</div><div class="${mono ? 'num' : ''} text-[13px] text-txt truncate" title="${String(v).replace(/"/g, '')}">${v}</div></div>`;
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
  let barVal = 0, barColor = HEXC.cy, note = '运行正常';

  if (rec.kind === 'node') {
    tEl.textContent = rec.id;
    document.getElementById('icSub').textContent = zh(rec.cloud.name);
    tEl.style.color = HEXC.cy;
    document.getElementById('icName').textContent = rec.spec;
    gEl.innerHTML =
      cell('CPU', rec.cpu.toFixed(0) + '%') +
      cell('内存', rec.mem.toFixed(0) + '%') +
      cell('运行时长', rec.up) +
      cell('状态', st[0], false) +
      cell('承载业务', rec.biz, false) +
      cell('所属平台', rec.cloud.name, false);
    barVal = rec.cpu;
    barColor = rec.status === 'err' ? HEXC.err : rec.status === 'warn' ? HEXC.warn : HEXC.ok;
    note = rec.status === 'ok' ? '指标平稳，采集正常' : rec.status === 'warn' ? '负载偏高，建议关注' : '已超阈值，触发扩容策略';
  } else if (rec.kind === 'sap') {
    infoCard.style.width = '286px';
    gEl.style.gridTemplateColumns = 'repeat(2, minmax(0,1fr))';
    tEl.textContent = zh('SAP Cloud ERP（CE 版）');
    document.getElementById('icSub').textContent = zh('SAP 托管');
    tEl.style.color = HEXC.cy2;
    document.getElementById('icName').textContent = zh('SaaS 云版 ERP · SAP 托管运营');
    gEl.innerHTML =
      cell('托管模式', 'SaaS / SAP 托管', false) +
      cell('承载云', 'Microsoft Azure', false) +
      cell('版本', 'CE 版', false) +
      cell('可用性', (99.96 + Math.random() * 0.03).toFixed(2) + '%') +
      cell('平均响应时间', Math.round(152 + Math.random() * 22) + ' ms') +
      cell('连接方式', '云连接器 / API', false);
    barVal = 99.9;
    barColor = HEXC.ok;
    note = zh('SAP 托管 SLA · 应用层与数据层均由服务商运维');
  } else {
    const c = rec.cloud;
    tEl.textContent = zh(c.name);
    document.getElementById('icSub').textContent = zh(c.sap ? 'SAP 托管' : c.count + ' 台实例');
    tEl.style.color = HEXC.cy;
    document.getElementById('icName').textContent = c.en + ' · ' + zh(c.region);
    gEl.innerHTML =
      cell('实例数', c.count === null ? 'SaaS 系统' : c.count + ' 台', false) +
      cell('平均 CPU', c.cpuAvg.toFixed(0) + '%') +
      cell('平均内存', c.memAvg.toFixed(0) + '%') +
      cell('出网流量', (c.flow / 1000).toFixed(2) + ' Gbps') +
      cell('当日成本', '¥' + Math.round(c.cost / 30).toLocaleString('en-US').replace(',', ' ')) +
      cell('健康度', st[0], false);
    barVal = c.cpuAvg;
    barColor = c.status === 'err' ? HEXC.err : c.status === 'warn' ? HEXC.warn : HEXC.cy;
    note = zh(c.sap ? 'SAP Cloud ERP（CE）托管平台' : (c.status === 'ok' ? '平台内实例全部在线' : '存在指标超阈值实例'));
  }

  sEl.textContent = zh(st[0]); sEl.style.color = st[1]; sEl.style.background = st[2];
  const bar = document.getElementById('icBar');
  bar.style.width = clamp(barVal, 2, 100) + '%';
  bar.style.background = barColor;
  document.getElementById('icNote').textContent = zh(note);
  document.getElementById('icUpd').textContent = new Date().toLocaleTimeString(LANG === 'en' ? 'en-GB' : 'zh-CN', { hour12: false });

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
   11. 视角与聚焦
   ========================================================= */
let tween = null;
let viewMode = 'overview';
let focusKey = null;

function easeInOut(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }
function aspectScale() {
  const a = host.clientWidth / Math.max(1, host.clientHeight);
  /* 视口偏窄时才拉远，宽屏保持机位不变 */
  return clamp(0.95 / Math.max(0.55, a), 1, 1.3);
}
function flyTo(pos, target, dur = 1200) {
  tween = {
    t0: performance.now(), dur,
    p0: camera.position.clone(), p1: new THREE.Vector3(...pos),
    q0: controls.target.clone(), q1: new THREE.Vector3(...target)
  };
}

const VIEWS = {
  overview: { pos: [33.5, 42, 19.4], target: [1.0, 3.2, 0.6], label: 'CAM · TOPOLOGY' },
  sap: { pos: [6, 16, 6], target: [-1.2, 4.4, -6.4], label: 'CAM · SAP BUSINESS' },
  net: { pos: [14, 50, 22], target: [1.0, 2.6, 0.6], label: 'CAM · NETWORK' }
};

function setViewBtn(name) {
  document.querySelectorAll('.btn-view').forEach(b => {
    b.classList.toggle('on', b.dataset.view === name);
    b.classList.toggle('text-mut', b.dataset.view !== name);
  });
}

function focusCloud(key) {
  focusKey = key;
  const c = CLOUD_BY_KEY[key];
  const target = new THREE.Vector3(c.pos[0], c.pos[1] + 1.0, c.pos[2]);
  const dir = new THREE.Vector3(0.42, 0.62, 0.86).normalize().multiplyScalar(10.5 + c.r * 1.7);
  const p = target.clone().add(dir);
  flyTo([p.x, p.y, p.z], [target.x, target.y, target.z]);
  document.getElementById('camInfo').textContent = 'CAM · ' + c.en;
}

function setViewMode(mode) {
  viewMode = mode;
  if (mode !== 'cloud') { focusKey = null; }
  if (mode !== 'cloud') setActiveNav(ovBtn);
}

function applyView(name) {
  const v = VIEWS[name];
  if (!v) return;
  const s = aspectScale();
  const tgt = new THREE.Vector3(...v.target);
  const p = new THREE.Vector3(v.pos[0] - v.target[0], v.pos[1] - v.target[1], v.pos[2] - v.target[2]).multiplyScalar(s).add(tgt);
  flyTo([p.x, p.y, p.z], v.target);
  document.getElementById('camInfo').textContent = v.label;
  setViewBtn(name);
}

document.querySelectorAll('.btn-view').forEach(b => {
  b.onclick = () => {
    const name = b.dataset.view;
    if (name === 'cloud') {
      setViewMode('cloud');
      setViewBtn('cloud');
      const key = focusKey || (selected && selected.cloud ? selected.cloud.key : 'aws');
      focusCloud(key);
      const idx = CLOUDS.findIndex(c => c.key === key);
      setActiveNav(navItems[idx + 1]);
      return;
    }
    setViewMode(name);
    setActiveNav(ovBtn);
    applyView(name);
  };
});

/* =========================================================
   12. 标签投影
   ========================================================= */
const projV = new THREE.Vector3();
const tmpV = new THREE.Vector3();

function activeCloudKey() {
  const r = hovered || selected;
  if (r) {
    if (r.kind === 'slab') return r.key;
    if (r.cloud) return r.cloud.key;
  }
  return focusKey;
}

function updateLabels() {
  const W = host.clientWidth, H = host.clientHeight;
  const dist = camera.position.distanceTo(controls.target);
  const act = activeCloudKey();
  /* 拉近时 SAP 内部层级标注按比例外移，避免与云平台标签叠字 */
  const kz = clamp(54 / Math.max(8, dist), 0.9, 1.9);

  for (const L of LABELS) {
    L.anchor.getWorldPosition(tmpV);
    projV.copy(tmpV).project(camera);
    const onScreen = projV.z < 1 && Math.abs(projV.x) < 1.35 && Math.abs(projV.y) < 1.35;
    const x = (projV.x * 0.5 + 0.5) * W;
    const y = (-projV.y * 0.5 + 0.5) * H;

    let alpha = onScreen ? 1 : 0;
    let sig = '';

    if (L.kind === 'slab') {
      const c = L.rec.cloud;
      const isAct = !act || c.key === act;
      L.elId.textContent = zh(c.count === null ? c.name : `${c.name} · ${c.count} 台`);
      L.elD.textContent = zh(c.sap
        ? `SAP Cloud ERP（CE）· 托管 · CPU ${c.cpuAvg.toFixed(0)}%`
        : `${c.sr} · 平均 CPU ${c.cpuAvg.toFixed(0)}%`);
      L.elId.style.color = isAct ? '#dff3ff' : '#7f9db2';
      L.elIn.style.borderColor = isAct ? 'rgba(34,211,238,.55)' : 'rgba(29,74,104,.5)';
      alpha *= isAct ? 1 : 0.55;
      L.el.classList.toggle('lbl-hl', !!act && c.key === act);
      L.el.style.zIndex = isAct ? 30 : 12;
    } else if (L.kind === 'node') {
      const n = L.rec;
      /* 全局视角只标注异常/注意节点，拉近或聚焦时显示全部主机名 */
      const show = viewMode !== 'net' && (dist < 34 || act === n.cloud.key || n.status !== 'ok');
      const col = n.status === 'err' ? HEXC.err : n.status === 'warn' ? HEXC.warn : '#dff3ff';
      sig = n.id + n.status + n.cpu.toFixed(0);
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = n.id;
        L.elId.style.color = col;
        L.elD.textContent = zh(`${STATUS_TXT[n.status][0]} · CPU ${n.cpu.toFixed(0)}%`);
        L.elIn.style.borderColor = n.status === 'ok' ? 'rgba(29,74,104,.85)' : col;
      }
      const isAct = act && n.cloud.key === act;
      alpha *= show ? (isAct ? 1 : 0.5) : 0;
      L.el.classList.toggle('lbl-hl', !!isAct);
      L.el.style.zIndex = isAct ? 36 : 11;
    } else if (L.kind === 'sap') {
      L.elId.textContent = zh('SAP Cloud ERP（CE 版）');
      L.elD.textContent = zh('SaaS · SAP 托管于 Azure · 业务核心');
      alpha *= viewMode === 'net' ? 0.85 : 1;
      L.el.classList.add('lbl-hl');
      L.el.style.zIndex = 34;
    } else if (L.kind === 'sapchild') {
      const r = L.rec;
      sig = r.id;
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = zh(r.id);
        L.elId.style.color = '#dff3ff';
        L.elD.textContent = zh(r.sub);
      }
      alpha *= (dist < 34 || viewMode === 'sap') ? 1 : 0;
      L.el.style.zIndex = 20;
    } else if (L.kind === 'sapbound') {
      sig = 'managed';
      if (sig !== L._sig) {
        L._sig = sig;
        L.elId.textContent = 'SAP MANAGED';
        L.elD.textContent = '';
      }
      alpha *= viewMode === 'net' ? 0.45 : 1;
      L.el.style.zIndex = 22;
    } else if (L.kind === 'hub') {
      L.elId.textContent = zh('企业网络枢纽 · 专线网关');
      L.elD.textContent = '';
      alpha *= 0.95;
    }

    const ldx = L.kind === 'sapchild' ? L.dx * kz : L.dx;
    const ldy = L.kind === 'sapchild' ? L.dy * kz : L.dy;
    L.el.style.transform = `translate(-50%,-100%) translate3d(${(x + ldx).toFixed(1)}px,${(y - ldy).toFixed(1)}px,0)`;
    L.el.style.opacity = alpha;
  }
}

/* =========================================================
   13. 渲染循环
   ========================================================= */
const clockEl = document.getElementById('clock');
const dateEl = document.getElementById('dateline');
let tPrev = performance.now();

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

  const act = activeCloudKey();

  /* 平台轻微浮动 + 微幅自转 */
  SLABS.forEach((s, i) => {
    s.group.position.y = s.cloud.pos[1] + Math.sin(t * 0.55 + i * 1.7) * 0.075;
    s.group.rotation.y = Math.sin(t * 0.16 + i * 1.3) * 0.035;
    const isAct = !act || s.key === act;
    const edgeTarget = (viewMode === 'net' ? 0.95 : 0.72) * (isAct ? 1 : 0.34);
    s.edge.material.opacity += (edgeTarget - s.edge.material.opacity) * Math.min(1, dt * 6);
    s.edge2.material.opacity = s.edge.material.opacity * 0.42;
    s.body.material[0].emissiveIntensity = 0.9 + (isAct ? 0.75 : 0.1) + Math.sin(t * 1.1 + i) * 0.06;
    s.plate.material.opacity += ((isAct ? 0.97 : 0.4) - s.plate.material.opacity) * Math.min(1, dt * 6);
    s.halo.material.opacity = (isAct ? 0.32 : 0.12) + Math.sin(t * 0.8 + i) * 0.03;
  });

  /* 枢纽 */
  hub.rotation.y = t * 0.1;
  hubRings.forEach((r, i) => {
    r.rotation.z += dt * (0.16 + i * 0.07);
    r.rotation.x += dt * 0.05 * (i % 2 ? 1 : -1);
  });
  hubCore.rotation.y -= dt * 0.32;
  hubCore.rotation.x += dt * 0.1;
  hubLight.intensity = 22 + Math.sin(t * 1.6) * 5;

  /* 数据包流动 */
  LINKS.forEach(L => {
    let tgt = L.opt.opacity;
    if (viewMode === 'sap') tgt = L.opt.kind === 'sap' ? L.opt.opacity : L.opt.opacity * 0.2;
    if (viewMode === 'net') tgt = L.opt.opacity * 1.15;
    if (act) {
      const involved = L.keys.includes(act) || (L.keys[1] === 'hub' && L.keys[0] === act);
      if (!involved) tgt *= 0.4;
    }
    if (L.health === 'warn') tgt *= 0.9;
    L.alpha += (tgt - L.alpha) * Math.min(1, dt * 5);
    L.mat.opacity = L.alpha;
    L.packets.forEach(p => {
      p.t = (p.t + p.speed * dt) % 1;
      p.sp.position.copy(L.curve.getPointAt(((p.t % 1) + 1) % 1));
      p.sp.material.opacity = (0.2 + 0.8 * Math.sin(Math.PI * p.t)) * L.alpha;
    });
  });

  /* 节点淡出 / 呼吸灯 */
  NODES.forEach(n => {
    let tgt = 1;
    if (viewMode === 'net') tgt = 0.07;
    else if (act && n.cloud.key !== act) tgt = 0.28;
    n.fade += (tgt - n.fade) * Math.min(1, dt * 6);

    n.bodyMat.opacity = 0.15 + 0.85 * n.fade;
    n.faceMat.opacity = n.fade;
    n.mats.forEach(m => { m.transparent = true; });
    n.dotMats.forEach(m => { m.opacity = n.fade; });

    const phase = t * 2.4 + n.id.length;
    let a;
    if (n.status === 'err') a = Math.sin(t * 14) > 0 ? 1 : 0.12;
    else if (n.status === 'warn') a = 0.55 + 0.45 * Math.sin(phase * 0.8);
    else a = 0.6 + 0.4 * Math.sin(phase * 0.55);
    n.ledMat.opacity = a * n.fade;
    n.spriteMat.opacity = (0.5 + 0.3 * Math.sin(phase * 0.55)) * n.fade;
    n.beamMat.opacity = 0.32 * n.fade;
  });

  /* SAP 核心体块 */
  SAP_RECS.forEach(r => {
    let tgt = 1;
    if (viewMode === 'net') tgt = 0.15;
    r.fade += (tgt - r.fade) * Math.min(1, dt * 5);
    r.mats.forEach(m => { m.opacity = 0.2 + 0.8 * r.fade; });
    if (r.seamMat) r.seamMat.opacity = (0.36 + 0.24 * Math.sin(t * 1.6)) * r.fade;
    if (r.chMat) r.chMat.opacity = 0.5 * r.fade;
    if (r.coreSpriteMat) r.coreSpriteMat.opacity = (0.42 + 0.18 * Math.sin(t * 1.2)) * r.fade;
    if (r.ledMat) r.ledMat.opacity = (0.6 + 0.4 * Math.sin(t * 2.2)) * r.fade;
  });

  /* SAP 托管边界：包络随视角淡出，光环缓慢流转 */
  sapShellA += ((viewMode === 'net' ? 0.3 : 1) - sapShellA) * Math.min(1, dt * 4);
  sapShellMats.forEach(m => { m.opacity = m.userData.base * sapShellA; });
  sapRings.forEach(r => {
    r.rotation.z += dt * r.userData.sp;
    r.material.opacity = 0.62 * sapShellA;
  });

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

/* 初始化数据与视角 */
updateData();
renderLoadList();
scene.updateMatrixWorld(true);
requestAnimationFrame(animate);

/* 一次性翻译静态 DOM（顶栏/面板/按钮/图例/初始列表） */
(function fillStatic() {
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  set('hdrName', SITE_TITLE); set('hdrSub', pickF(SITE, 'subtitle'));
})();
applyTheme3D({ THREE, scene, renderer });
window.addEventListener('twinx-theme', () => applyTheme3D({ THREE, scene, renderer }));
onLive(() => updateData());
translateAll();
