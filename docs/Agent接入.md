# 监控 Agent 接入

有些服务器不方便给监控平台开 SSH 账号（没有管理员账号、只读账号也不允许、或平台不能反向连入）。
从 1.7.0 起，可以在被监控服务器上安装一个很小的 **监控 Agent**：程序在本机只读采集，把操作系统、应用、数据库的运行状态
交给平台。平台不需要登录被监控机，总览、历史、告警、周报、分组权限与 SSH 采集的服务器完全一样。

Agent 是一个 Python 文件（`agent/monitor_agent.py`），只依赖 Python 3.6+ 标准库，Linux、FreeBSD / OpenBSD、macOS、
Windows Server 2016 及以上通用。安装脚本会自动装成开机服务。

## 1. 与其他监控软件的做法对照

| 产品 | 被监控端 | 数据方向 | 本平台的做法 |
|---|---|---|---|
| Zabbix | Zabbix Agent | 主动（agent 连 server）或被动（server 连 agent 的 10050） | 两种都支持：默认主动推送，也可让平台来拉 |
| Prometheus | node_exporter / 各类 exporter | 平台定时拉取 `/metrics` | 拉取模式：Agent 在 9100 提供只读接口，平台每 5 分钟取一次 |
| Datadog / Telegraf | 本机采集器 | 本机采集后推送到服务端 | 推送模式：HTTPS POST，失败本地暂存、恢复补发 |
| 商业 APM 的自动发现 | 本机采集器 + 进程 / 端口 / 协议识别 | 上报后发现清单 | Agent 扫描进程、监听端口、服务、容器，并对数据库做协议探测 |

共同点是：**采集在被监控机本机完成，凭据留在本机，平台只收数据**。区别是本平台把“主机指标、应用、数据库、服务、
容器、端口”放在同一份快照里，接入后不需要逐项配置。

## 2. 工作原理

```
被监控服务器                                    监控平台             
┌──────────────────────────┐    HTTPS POST     ┌──────────────────────────────┐
│ monitor-agent（开机服务）│ ────────────────► │ /api/agent/report（Bearer）  │
│  /proc、sysctl、ps、sc、  │  按采集周期上报    │  → snapshots（与其他服务器同一张表）│
│  netstat、docker、协议探测│                   │  → 告警、趋势、周报、大屏        │
└──────────────────────────┘                   └──────────────────────────────┘
          ▲                                                │
          │  拉取模式：平台每 5 分钟 GET /metrics（Bearer）  │
          └────────────────────────────────────────────────┘
```

* 接入令牌（`agent_tokens`，只存 SHA-256）：一次性，默认 24 小时有效、可安装 1 台；在控制台“监控 Agent”页生成。
* Agent 密钥（`agents`，只存哈希）：注册时返回一次，写在被监控机的 `/etc/monitor-agent/agent.json`（权限 600）。
  拉取模式需要平台持有同一把密钥，因此另外用 `vault.key` 加密保存一份，页面永远不显示。
* 注册时自动在 `servers` 表建一行（`conn_type=agent`），所以监控对象、分组、阈值、通知开关、历史、周报都不需要额外适配。
* 采集器不再主动连这类主机；超过 2 个采集周期（默认 10 分钟）没有上报，会写一条失败快照并按现有“离线”规则告警。
* Agent 上报失败时把数据压缩存到本机（最多 200 条，约 24 小时），下一轮先补发旧的，再报新的。

## 3. 安装

### 3.1 Linux / macOS / BSD / Solaris / AIX（在线）

在控制台“监控 Agent”页生成令牌，复制页面上给出的完整命令，到目标服务器用 root 执行：

```bash
curl -fsSL https://monitor.example.com/agent/install.sh | sh -s -- \
  --server https://monitor.example.com --token agt_xxxxxxxx
```

脚本会：检查 Python 3.6+ → 下载 Agent → 建目录（`/etc/monitor-agent`、`/var/lib/monitor-agent`）→ 注册到平台 →
安装开机服务 → 启动并打印状态。各系统的开机服务：

| 系统 | 开机服务 |
|---|---|
| Linux | systemd；没有 systemd 时 OpenRC |
| macOS | launchd（`/Library/LaunchDaemons/com.monitor.agent.plist`） |
| FreeBSD | rc.d（`/usr/local/etc/rc.d/monitor_agent`） |
| OpenBSD | rcctl（`/etc/rc.d/monitor_agent`） |
| NetBSD | rc.d（`/etc/rc.d/monitor_agent`，`/etc/rc.conf` 里 `monitor_agent=YES`） |
| Solaris / illumos | SMF（`svc:/site/monitor-agent`，日志在 `/var/svc/log/`） |
| AIX | SRC 子系统 `monitor_agent`，`/etc/inittab` 开机启动 |

系统里没有 curl 和 wget 时（AIX 常见），脚本用找到的 Python 下载。

平台拉取模式（Agent 监听 9100，适合服务器不能主动外连、但平台能访问它）：

```bash
curl -fsSL https://monitor.example.com/agent/install.sh | sh -s -- \
  --server https://monitor.example.com --token agt_xxxxxxxx --mode pull
```

### 3.2 Windows（标准版与纯 PowerShell 低配版）

Windows 兼容矩阵：

| 系统 | 免装 OpenSSH | 标准版 Agent（Python 3.6+） | 低配版 Agent（`-Lite`，纯 PowerShell 3.0+） |
|---|---|---|---|
| Windows Server 2019 / 2022 / 2025 | 支持（系统自带） | 支持（完整指标、push / pull） | 支持（基础指标、仅 push） |
| Windows Server 2016 | 需手动安装 OpenSSH | 支持（完整指标、push / pull） | 支持（基础指标、仅 push） |
| Windows Server 2012 / 2012 R2 | 不自带 OpenSSH | 需先装 Python 3.6+ | 支持（免 Python、仅 push） |
| Windows Server 2008 R2 / Windows 7 SP1 | 不支持 | 不建议（Python 兼容受限） | 需 SP1 + WMF 3.0+ + KB3140245（免 Python、仅 push） |
| Windows 10 / 11（台式机 / 笔记本） | 需手动启用 | 支持（自动识别终端设备） | 支持（免 Python、自动识别终端设备） |

在管理员 PowerShell 中运行：

**标准版**（需要 Python 3.6+，安装时勾选 Add Python to PATH；采集服务、端口、应用与数据库等完整指标）：

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$s='https://monitor.example.com'; $t='agt_xxxxxxxx'
iwr "$s/agent/install.ps1" -UseBasicParsing -OutFile "$env:TEMP\monitor-agent-install.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\monitor-agent-install.ps1" -Server $s -Token $t
```

**低配版**（无需 Python，不调用 C# 编译器；优先 CIM 采集、失败回退 WMI；强制 TLS 1.2；仅主动推送；采集 CPU、内存/页面文件、磁盘、网络、TCP 连接数、开机时长、进程数、Top 10 进程和设备类型）：

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$s='https://monitor.example.com'; $t='agt_xxxxxxxx'
iwr "$s/agent/install.ps1" -UseBasicParsing -OutFile "$env:TEMP\monitor-agent-install.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\monitor-agent-install.ps1" -Server $s -Token $t -Lite
```

脚本创建开机计划任务 `MonitorAgent`，以 SYSTEM 运行；程序与配置在 `C:\ProgramData\MonitorAgent`，只有 SYSTEM 和管理员可读。

第一行为旧版 Windows（Windows Server 2012 R2 / 2016、未更新的 Windows 10）启用 TLS 1.2，否则下载会报“无法创建 SSL/TLS 安全通道”。
控制台生成的命令已包含这一行，整段复制粘贴即可。

**原地升级**（保留现有配置、密钥和本地暂存，无需重新生成接入令牌）：

```bash
# Linux / macOS / BSD / Solaris / AIX
curl -fsSL https://monitor.example.com/agent/install.sh | sh -s -- --server https://monitor.example.com --upgrade
```

```powershell
# Windows（标准版；低配版末尾再加 -Lite）
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$s='https://monitor.example.com'
iwr "$s/agent/install.ps1" -UseBasicParsing -OutFile "$env:TEMP\monitor-agent-install.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\monitor-agent-install.ps1" -Server $s -Upgrade
```

常见问题：

| 现象 | 处理 |
|---|---|
| 提示“请以管理员身份打开 PowerShell” | 右键“Windows PowerShell”选择“以管理员身份运行”后重新粘贴 |
| 提示“没有找到 Python 3.6 及以上” | 从 python.org 安装 Python（勾选 Add Python to PATH）或加 `-Python` 指定路径；老旧设备或不想装 Python 时改加 `-Lite` |
| 下载失败：无法创建 SSL/TLS 安全通道 | 确认整段命令都已粘贴（包括第一行）；Win7 / 2008 R2 确认已装 KB3140245 |
| 平台使用自签证书 | 末尾加 `-Insecure`（仅临时使用） |

### 3.3 离线安装

控制台“监控 Agent”页下载离线包（`/agent/offline.tar.gz`），拷到服务器：

```bash
tar xzf offline.tar.gz && cd monitor-agent
sh agent-install.sh --server https://monitor.example.com --token agt_xxxxxxxx --offline-dir .
```

Windows 用 `agent-install.ps1`（文件已放在解压目录，参数相同）。离线包只是把程序与脚本打包，令牌仍然需要联网注册一次。

### 3.4 macOS（笔记本与台式机）

命令与 Linux 相同，在“终端”里用 `sudo` 执行。

* **没有 Python 也能装**：macOS 自带的 `/usr/bin/python3` 要先装“命令行开发者工具”才能用。没有可用的 Python 时，
  安装脚本自动从平台下载独立版 Python（python-build-standalone，PSF 许可），校验 SHA-256 后放到程序目录里使用，
  不影响系统里的其他 Python。平台管理员需要先在平台服务器的程序目录运行一次：

  ```bash
  python3 tools/fetch_agent_python.py
  ```

  它从发布页下载 Apple 芯片与 Intel 两个版本，按发布页的 SHA256SUMS 校验，保存在数据库同目录的 `agent-runtime/`。
  平台服务器不能访问 github.com 时，在别的电脑下载两个 `cpython-3.12.*-{aarch64,x86_64}-apple-darwin-install_only_stripped.tar.gz`
  和 `SHA256SUMS`，拷到平台服务器后用 `--from-dir 目录` 导入。“监控 Agent”页会显示两个版本是否已准备好。
* **采集内容**：CPU、内存（与“活动监视器”口径一致：App 内存 + 联动内存 + 被压缩内存）、内存压力、APFS 磁盘
  （“/” 按容器计算，与“关于本机 → 储存空间”一致，不列系统卷）、磁盘读写、网络、进程、监听端口（带进程名）、
  launchd 服务、远程登录（SSH）状态。另有“Mac”标签：机型、芯片、电池电量 / 健康度 / 循环次数、过热降频、
  FileVault、防火墙、系统完整性保护（SIP）、Gatekeeper、待安装的系统更新（每天查一次）。
* **告警**：内存压力严重、过热降频、SIP 关闭为警告；FileVault 未开启、电池健康度低于 80%、有待安装更新为提示。
* **隐私权限**：Agent 不读取个人文件，不需要“完全磁盘访问权限”。

### 3.5 终端设备（笔记本、台式机）

笔记本和台式机会合盖、关机、带离公司网络，不应按服务器的规则频繁告警离线。Agent 上报设备类型
（笔记本 / 台式机 / 服务器），平台把笔记本和台式机当作**终端设备**：

* 一段时间没上报时显示“休眠中”，只给一条提示，不按旧数据触发 CPU、内存等告警；
* 超过“运行与智能 → 终端设备离线告警”设定的时长（默认 72 小时，可设 1–720 小时）才按离线告警；
* 自动识别不准时，在“监控 Agent”页的“设备类型”列手工指定为终端设备或服务器，下次上报起生效。

许可证带终端设备数量时，终端设备单独计数、不占监控对象数；许可证不带这一项时，终端设备与服务器一样计入监控对象数。

### 3.6 内网、公网与代理

Agent 只需要能访问平台，内网、公网都可以。平台在公司内网、设备会带离公司时，可以设置多个上报地址：

* **备用上报地址**：在“监控 Agent”页设置最多 5 个（如公网入口 `https://agent.example.com`）。Agent 先连主地址，
  连不上（网络不通，或网关返回 502 / 503 / 504）时依次改用备用地址，并记住能连通的那个；平台返回 401 等
  业务错误时不切换。保存后随下一次上报下发给所有 Agent，新生成的安装命令也会带上 `--server-alt`。
* **公网入口只开放 Agent 接口**：公网入口只需转发 `/agent/` 和 `/api/agent/` 两个路径，控制台不对外开放。
  “监控 Agent”页附有 Nginx 配置示例。
* **HTTP 代理**：安装命令末尾加 `--proxy http://代理地址:端口`（Windows 为 `-Proxy`），`direct` 表示不走代理。
  不加时沿用 `http_proxy` / `https_proxy` 环境变量；macOS 上沿用“系统设置 → 网络”里的代理。

### 3.7 常用参数

| 参数 | 说明 |
|---|---|
| `--interval 秒` | 首次连上平台前的上报周期，默认 300；连上后跟随平台“运行与智能”里的采集周期（默认 120 秒，最短 60 秒） |
| `--mode push\|pull` | 主动推送（默认）或平台拉取 |
| `--pull-port 端口` | 拉取模式监听端口，默认 9100 |
| `--user 账号` | 以普通账号运行（采集到的全局信息会少一些；默认 root / SYSTEM） |
| `--python 路径` | 指定 python3（macOS 上没有时自动使用平台提供的独立版 Python） |
| `--server-alt 地址` | 备用上报地址，可多次指定或用逗号分隔（Windows：`-ServerAlt`） |
| `--proxy 地址` | 通过 HTTP 代理访问平台；`direct` 表示不走代理（Windows：`-Proxy`） |
| `--insecure` / `--ca-file` | 自签证书时跳过校验，或用指定 CA 校验 |
| `--no-service` | 只注册，不装开机服务 |
| `--uninstall [--purge]` | 停止并删除程序（`--purge` 同时删除配置与本地暂存） |

安装后可直接使用：

```bash
monitor-agent status        # 配置、最近上报、待补发条数
monitor-agent once --push   # 立即采集并上报一次
monitor-agent discover      # 看识别到了哪些应用和数据库
monitor-agent --help
```

## 4. 采集内容

| 类别 | 指标 |
|---|---|
| 系统 | 主机名、操作系统版本、内核、架构、IP、运行时间、时钟 |
| CPU | 使用率、核数、负载（1 / 5 / 15 分钟） |
| 内存 | 总量、已用、可用、使用率、Swap / 页面文件 |
| 磁盘 | 每个真实分区的总量、已用、使用率；Linux、macOS、FreeBSD、Solaris / illumos、AIX 另有磁盘读写字节数 |
| 网络 | 入 / 出流量（平台按两次快照算速率）、网卡、TCP 已建立连接数 |
| 进程 | 进程数、CPU / 内存占用最高的进程 |
| 服务 | 运行中的 systemd / OpenRC / Windows 服务；启动失败的服务；SSH 服务状态；是否等待重启。勾选的关注服务按各系统检查：launchd、rc.d、rcctl、SMF、AIX SRC |
| 端口 | 监听中的 TCP 端口与对应进程 |
| 容器 | Docker / Podman 容器名称、状态、端口 |
| 用户 | 当前登录用户 |
| 应用 | 常见 Web / 中间件 / 运行时的进程、端口、版本（Nginx、Apache、PHP-FPM、Java、Node.js、Tomcat、HAProxy、Caddy、RabbitMQ、Kafka、Postfix 等） |
| 数据库 | 进程、监听端口、版本、是否需要认证，以及能读到的内部指标（见下） |
| 关注项 | 在监控对象里勾选的服务 / 容器，Agent 每轮检查并随快照上报 |

## 5. 应用与数据库发现

Agent 每轮在本机做三件事：

1. **进程**：读取本机进程名与命令行（Linux 用 `/proc`，其他系统用固定的 `ps` 命令）。
2. **端口**：读取监听中的 TCP 端口与所属进程（Linux 直接读 `/proc`，不需要 `ss` / `netstat`）。
3. **协议探测**：对识别到的数据库端口做只读握手，拿到版本与可读的指标。

内置探测：

| 数据库 | 能拿到什么 | 免密条件 |
|---|---|---|
| MySQL / MariaDB | 握手版本；`Uptime`、连接数、查询数、慢查询、中止连接、Buffer Pool 读次数 | root 以 unix_socket 登录、`/etc/mysql/debian.cnf`、`/root/.my.cnf`，或配置里的只读账号 |
| Redis | 版本、连接数、内存、命中 / 未命中、淘汰、拒绝连接、每秒操作数 | 未设 `requirepass`，或配置里的密码 |
| Memcached | 版本、连接、命中、淘汰、内存、对象数 | 默认无认证 |
| MongoDB | 版本、连接、opcounters、常驻内存 | 本机未开认证，或配置里的只读账号（需要 `mongosh` / `mongo`） |
| PostgreSQL | 是否需要认证、版本、连接数 | 本机 trust 认证，或配置里的只读账号（需要 `psql`） |
| ClickHouse | 版本 | HTTP 接口可匿名查询 |
| Elasticsearch | 版本、集群状态、节点数、分片 | 未开安全认证 |

读不到内部指标不会报错，只会显示“需要认证”。需要指标时，在 Agent 配置里加只读账号（文件权限 600，只存在被监控机上，
不会上传到平台）：

```json
{
  "databases": [
    {"engine": "mysql", "host": "127.0.0.1", "port": 3306, "user": "monitor", "password": "只读账号密码"},
    {"engine": "redis", "host": "127.0.0.1", "port": 6379, "password": "只读密码"},
    {"engine": "postgresql", "port": 5432, "user": "monitor", "password": "只读账号密码", "database": "postgres"}
  ]
}
```

改完执行 `monitor-agent once --push` 或等下一轮即可。Agent 不会尝试猜测口令，也不会把账号密码写进日志或上报数据。

**发现的数据库不会重复创建监控对象**：它们已经包含在 Agent 快照里，页面会显示版本与关键指标；只有监听在公网地址、
希望单独做数据库监控的对象，才需要另外添加（“发现应用”仍可使用，Agent 发现的数据库会被自动排除）。

## 6. 平台侧操作

* **生成接入令牌**：名称、有效期、可安装台数；令牌与完整安装命令只显示一次。
* **查看 Agent**：在线状态、系统、版本、IP、最近上报时间、累计上报次数。
* **吊销密钥**：立即停止接收这台机器的数据，页面显示离线；重新接入需要新令牌、重新安装。
* **监控对象**：Agent 注册后自动出现，可改显示名称、分组、通知开关、阈值，可停用 / 删除；删除时 Agent 记录一并清除。
* **关注的服务 / 容器**：在“监控对象 → 编辑”里勾选，平台会在下一次上报的响应里下发给 Agent，不需要登录服务器改配置。
* **告警**：CPU、内存、磁盘、负载、Swap 阈值与其他服务器一致；磁盘分区、服务未运行、容器停止、数据库不可用都有独立告警；
  Agent 超过 2 个周期没上报按“离线”处理。

### 6.1 文件与容器日志（v2.47 起）

平台管理员在“日志检索 → 采集规则”按服务器配置文件或 Docker 容器规则。注册、上报响应以及 Agent 主动
`POST /api/agent/config` 都会返回 `log_targets`；无规则时 Agent 不读取文件、不执行 Docker，也不创建日志状态文件。

- 文件必须是绝对路径，支持包含 / 排除正则和单轮行数上限；offset 保存在权限 600 的 `log-state.json`，可处理 inode
  轮转、截断与 UTF-8 异常字节。容器规则使用 argv 调用 `docker logs --timestamps`，需要 Agent 运行账号有只读 Docker 权限。
- 日志随 `/api/agent/report` 的 `logs` 数组上报，网络失败时与快照一起进入现有 spool；服务端只接受本机已启用规则，
  并覆盖上报来源，不能用伪造 `source` 写到其他服务器。
- 日志属性或正文中的 `trace_id / span_id` 会入库，控制台可关联调用链、前后 15 分钟告警及最新快照。读取 Docker 的真实
  权限与目标业务日志格式需在对应主机验收，沙盒测试不代替真实容器验收。

## 7. 安全设计

* 接入令牌 256 位随机，只保存 SHA-256，一次性、可设有效期；页面不显示历史令牌。
* Agent 密钥 256 位随机，平台只保存哈希；拉取模式需要的那份用 `vault.key` 加密保存，接口不返回。
* 上报接口使用 `Authorization: Bearer <agent_id>.<secret>`，恒定时间比较；请求体限制 2 MB（压缩）/ 1.2 MB（JSON），
  字段与列表长度有上限，避免一台机器写坏数据库。
* Agent 只使用固定的命令白名单（`systemctl`、`ps`、`df`、`netstat`、`sc`、`docker inspect` 等），全部以参数列表执行，
  不经过 shell，不执行平台下发的任意命令；平台也不能让 Agent 修改被监控机。
* Agent 默认以 root / SYSTEM 运行，才能看到全部进程、端口和本机数据库配置；也可以 `--user` 降权，代价是部分指标缺失。
* 配置与本地暂存权限 600 / 700；日志不记录密钥、令牌、数据库口令。
* 推送模式走 HTTPS，校验证书（可指定 CA）；拉取模式是明文 HTTP + Bearer，**只应在可信网络或 VPN 内使用**，
  并在防火墙限制来源地址；也可以在 Agent 配置里设置 `tls_cert` / `tls_key` 启用 HTTPS。

## 8. 排错

| 现象 | 处理 |
|---|---|
| 安装时提示找不到 Python | 安装 python3（Debian / Ubuntu `apt install python3`，CentOS `yum install python3`，FreeBSD `pkg install python3`，OpenBSD `pkg_add python`，NetBSD `pkg_add python312`，Solaris `pkg install runtime/python-311`），或 `--python` 指定。macOS 见 3.4 |
| 设备带离公司后不再上报 | 设置备用上报地址（见 3.6）；`monitor-agent status` 看最近一次使用的地址 |
| 接入失败 403 | 令牌过期、吊销或用完；重新生成。也可能是服务器时间偏差太大，先校准 NTP |
| 接入失败、连接超时 | 服务器能否访问平台：`curl -I https://monitor.example.com/api/version`；检查代理 / 防火墙 |
| 证书错误 | 平台用自签证书时加 `--insecure`，或 `--ca-file` 指定 CA |
| 页面一直“等待采集” | `monitor-agent status` 看最近上报；`monitor-agent once --push` 手动试一次；看服务日志 |
| 服务没起来 | `journalctl -u monitor-agent -n 100 --no-pager`，或 `/var/log/monitor-agent.log`；老系统用 `--no-service` 自行拉起 |
| 拉取模式平台取不到 | 防火墙是否放行 9100；平台到服务器的网络是否可达；`curl -H "Authorization: Bearer ..." http://服务器:9100/metrics` |
| 数据库显示“需要认证” | 在 Agent 配置的 `databases` 里填只读账号；或安装 `mysql` / `psql` / `mongosh` 客户端 |
| Windows 计划任务没有运行 | 任务计划程序里看 `MonitorAgent` 的历史；确认 Python 路径对 SYSTEM 可见 |

## 9. 已知限制

* 每次修改 Agent 都在 GitHub Actions 上实机运行检查：macOS 15（Apple 芯片、Intel，含独立版 Python）、FreeBSD 15、OpenBSD、
  NetBSD 11、Oracle Solaris 11.4、OmniOS。各项指标都与系统自带工具对照：CPU 核数、内存、磁盘、网络流量、SSH 服务、
  22 端口、已建立连接数、磁盘读写。
* Windows 和 AIX 的采集代码按各系统的固定命令编写，但没有在真实机器上逐项验证。检测不到的项会留空，不会导致整体失败。
  上线前建议先在测试机上执行 `monitor-agent discover` 和 `once` 核对。
* BSD / macOS 没有统一的“运行中服务”清单，服务检查只覆盖在监控对象里勾选的服务；Windows 的进程 CPU 占比取自任务管理器口径的近似值。
* 数据库内部指标依赖本机客户端或可免密读取的配置；没有客户端时只报告进程、端口、版本和是否需要认证。
* 拉取模式需要平台能主动访问被监控机的 9100 端口；推送模式只需要被监控机能访问平台。
* Agent 不替代深度安全扫描（Lynis / Trivy）和网页终端，这些仍然只对配置了 SSH 的服务器可用。

## 10. 卸载

```bash
# Linux / macOS / BSD / Solaris / AIX
curl -fsSL https://monitor.example.com/agent/install.sh | sh -s -- --uninstall          # 保留配置
curl -fsSL https://monitor.example.com/agent/install.sh | sh -s -- --uninstall --purge  # 连配置一起删
```

Windows：

```powershell
powershell -ExecutionPolicy Bypass -File .\agent-install.ps1 -Uninstall [-Purge]
```

平台侧在“监控 Agent”页吊销密钥，或直接删除对应的监控对象（Agent 记录会一并删除，历史数据按“删除监控对象”的规则保留或清理）。
