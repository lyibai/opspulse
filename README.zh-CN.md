# OpsPulse

**一个控制台，看清你的每一台服务器、每一朵云、每一个机房，AI 帮你一起值班。**

自托管的 AI 原生运维监控平台：服务器、网络与机房设备、数据库、多云资源、网站一处监控，内置安全扫描、AI 助手与 AI Agent、监控大屏和 3D 数字孪生。被监控端默认不装任何程序，一条命令部署，数据只保存在你自己的服务器上。

开发者：[Lyibai.com](https://lyibai.com) · [English](README.md) · 当前版本 2.52.8

![全球运营指挥大屏](docs/images/zh-screen-global.webp)

## 先上手体验，再决定

两套在线演示站，内容相同，选离你近的一个打开即可，无需注册：

| 演示站 | 地址 | 适合 |
|---|---|---|
| 广州 | <https://mdemo.can.lyibai.com> | 中国大陆访问 |
| 首尔 | <https://mdemo.sel.lyibai.com> | 海外访问 |

- 演示账号和当天的密码直接显示在登录页上；
- 85 个模拟监控对象、8 个站点、30 天历史和 3 年汇总，覆盖服务器、交换机与防火墙、UPS 与精密空调、50 种数据库中的十余种、多家公有云；
- 所有数据都是模拟数据，演示账号做的修改每天凌晨 3:00（服务器时间）自动清除，可以放心点、放心改。

建议的体验路线：**监控总览 → 智能运维 → 数字孪生 → 监控大屏 → 云资源 → 安全检查 → 右下角“✦ AI”**。

## 为什么值得一试

| | |
|---|---|
| **不装 Agent 也能监控** | 通过 SSH、SNMP、Redfish、Modbus、HTTP 采集，被监控的服务器和设备上不用装任何程序；确实不方便开 SSH 的机器，再选装一个单文件 Agent |
| **多云与本地一起管** | 阿里云、腾讯云、百度智能云、火山引擎、AWS、Azure、Oracle Cloud 和任意 HTTP 接口，与自建机房放在同一张表、同一块大屏里 |
| **AI 原生，不只是聊天框** | 平台每 15 分钟自己巡检并给出证据、根因候选和建议动作；AI Agent 按计划调用平台工具完成配置和排查，改动先经你确认 |
| **大屏与数字孪生开箱即用** | 内置多套指挥大屏，3D / 2.5D 还原机房、机柜和产线，设备按实时状态着色，一条链接挂上电视墙 |
| **安全扫描到修复闭环** | 配置基线、漏洞扫描（标注在野利用）、外部暴露面、安全评分；AI 给出修复计划，批准后执行并自动复查 |
| **数据准、反应快、部署轻** | 采集周期 30 秒到 15 分钟可选，CPU 取区间平均、告警持续超限才触发；后端只用 Python 标准库，2 核 2 GB 就能跑起来 |

## 一屏看清全局

登录后第一眼就是全局：在线数量、活动告警、资源水位、每台服务器的实时卡片。手机上同样好用，值班路上也能处理告警。

![监控总览](docs/images/zh-overview.webp)

<p align="center"><img src="docs/images/zh-mobile.webp" alt="手机端监控总览" width="300"></p>

- 72 小时曲线同时保留平均值和峰值，缩小看也不会丢掉尖峰；
- 告警支持“连续超限 N 次才告警”和“恢复回差”，减少抖动带来的误报；
- 磁盘写满预测、偏离基线检测：还没到阈值的异常升高也能提前发现；短时突增检测：几十分钟内 CPU、内存、磁盘使用率大幅上升时标出问题，新加入的服务器也适用；
- 运行分析覆盖任意时间范围（含财年季度），自动与上一个等长时段对比：可用率、告警、平均恢复与确认时长（MTTR / MTTA）、可用率分布、告警走势、资源分布与峰值排行、分组汇总，按规则列出重点发现（可用率不达标、峰值过高、磁盘将满、明显上升、网站变慢、告警频繁、闲置可降配）；可一键交给 AI 生成分析报告，明细可导出 CSV。

![运行分析](docs/images/zh-analysis.webp)

## 不装 Agent，一样看得全

很多监控工具要求每台机器都先装客户端。OpsPulse 反过来：**能不装就不装**。

- Linux 与 Windows 服务器：通过 SSH 采集 CPU、内存、磁盘、负载、网络、服务、容器、端口和进程；采集命令只读，使用专用密钥并固定主机指纹；
- 网络与机房设备：SNMP v2c / v3（交换机、路由器、防火墙、UPS、空调、PDU、打印机）、Redfish（服务器 BMC）、Modbus TCP；
- 数据库：50 种内置模板，关系型、国产数据库、缓存、文档、时序、搜索、向量数据库都有，附最小权限账号的配置示例；
- 网站与证书：可用性、状态码、响应时间、关键字、证书到期；
- 添加一台主机后，平台会自动发现上面跑着的数据库、Web 服务和容器，提示你一键加入监控；
- 输入一个网段，内网扫描会识别服务器、网络设备和打印机，按无 Agent / Agent / SNMP 方式批量接入。

确实不方便开 SSH 账号的机器，可以选装 Agent：单文件、Python 3.6+ 标准库，支持 Linux、Windows、macOS、BSD 和 Solaris，断网时本地暂存、恢复后补发；老旧 Windows 和 Win10 若不方便安装 Python，可选用纯 PowerShell 3.0+ 低配版 Agent（`-Lite`，仅主动推送）采集基础指标。可设备用上报地址，Mac 笔记本带离公司后经公网入口继续上报，合盖休眠不告警。

![监控对象](docs/images/zh-servers.webp)

## 多云管理：一个控制台管所有云

公有云越用越多，控制台却越开越多。OpsPulse 的思路是**把云当成一个分组，和机房放在一起看**：

- 支持阿里云、腾讯云、百度智能云、火山引擎、AWS、Azure、Oracle Cloud，以及任意 HTTP 接口模板；
- 云主机和云数据库的 CPU、内存、网络，与手动添加的对象自动去重；
- 月度费用与预算、30 天内到期、24 小时几乎不用的闲置资源，一页看完，该续费的、该降配的心里有数；
- 可以按账号、地域、资源类型勾选要监控的资源，只读访问密钥加密保存，界面不回显；
- 内置云资源大屏，费用趋势、厂商分布、负载热力图直接上墙。

![云资源](docs/images/zh-cloud.webp)

![云资源大屏](docs/images/zh-screen-cloud.webp)

## AI 原生：让 AI 进入“发现、定位、处置、验证”整条链路

**AI 助手**：接任意 OpenAI 兼容的模型（内置十余家服务商，也可以接本地模型）。可以问告警原因、让它用只读命令排查、让它帮你填配置页面；支持上传截图、PDF、Word、Excel 和日志，支持语音输入和朗读回复。每个页面右下角都有“✦ AI”，它知道你正在看哪一页。

![AI 助手悬浮窗](docs/images/zh-assistant.webp)

**AI Agent**：交代一个任务，它会先列计划，再一步步调用平台工具完成：查询、添加监控、调整阈值、执行命令。修改按你设定的确认策略执行（可指定确认人、要求验证码或通行密钥），高危操作始终需要人工确认，每一步都写进操作日志。

**智能运维**：平台默认每 15 分钟自动巡检一次，每条发现都附带证据、根因候选、建议动作和置信度；新的严重问题会发通知，也可以勾选后交给 AI 只读分析。开启“告警自动 AI 调查”后，新告警一触发，AI 就先去现场看一眼，把结论随通知一起发给你。

巡检同时把数据库锁等待、死锁、长事务和连接使用率与前几天同一小时比较，连接数将要用满前提醒；管理员可以查看 MySQL、PostgreSQL 实例的锁链（谁阻塞了谁），KILL 只给建议、平台不执行。设备基线覆盖网络设备、防火墙、VPN、网站和摄像头，可按已监控的设备自动开启，也可以手动开关。

![智能运维](docs/images/zh-aiops.webp)

**外部 AI 接入**：提供 MCP、REST 接口和可下载的 Skill，你常用的 AI 助手也能出报告、做日常管理、提交批量漏洞修复和运维申请，经管理员确认后执行。

## 监控大屏与 3D 数字孪生

不用找外包做大屏。内置全球指挥、全局总览、资源与性能、云资源、告警指挥等多套大屏，拖拽就能改，也可以让 AI 根据你的监控清单设计布局；任意分辨率自动铺满，分享链接可设密码、有效期和多屏轮播。

![全局总览大屏](docs/images/zh-screen-overview.webp)

![告警指挥大屏](docs/images/zh-screen-command.webp)

数字孪生把机房、机柜和产线还原成 3D / 2.5D 场景，设备按实时状态变色：哪一列机柜进风温度偏高、哪台 UPS 电池该检测、哪条产线在换线，一眼就能看到。可以按分组一键生成，拖拽编辑，不支持 WebGL 的电脑自动改用 2.5D。

![数据中心数字孪生](docs/images/zh-screen-twin.webp)

![产线数字孪生](docs/images/zh-screen-twin-luoyang.webp)

## 安全扫描与 AI 自动维护

监控平台天然知道你有哪些机器，安全检查顺手就做了：

- **配置基线**：SSH 登录设置、防火墙、高危端口暴露、系统停止维护等，覆盖 Linux、Windows 与网络设备，每天自动检查一次，只读不改动；
- **深度审计**：Lynis / OpenSCAP；
- **漏洞扫描**：Trivy / Grype，标注已被在野利用的漏洞，优先处理真正危险的那几个；
- **外部暴露面**：哪些端口和服务对外可见；
- **安全评分与趋势**：每台机器、每个分组都有分数，评分下降会进入智能运维的发现；
- **修复闭环**：每个问题可以“计划修复”或“接受风险”（记录操作人、时间和说明），AI 给出修复计划，管理员批准后执行，修复后自动复查确认。

![安全检查](docs/images/zh-security.webp)

## 企业运维所需的其余能力

- **日志与调用链**：应用和 Agent 上报日志，按来源、级别、关键字检索并设关键字告警；接入 OpenTelemetry（OTLP/HTTP，可选 gRPC）查看服务错误率、P95 / P99、慢操作和依赖拓扑，日志与调用链可按 `trace_id` 互相跳转；
- **SLO 与错误预算**：按对象设目标可用率，显示预算剩余和燃烧率；
- **工单、值班与审批**：P1–P4 与 SLA、告警自动建单、值班表；AI 和外部智能体提出的变更集中在“待审批”，处理记录可搜索和导出；
- **配置即代码与报表**：监控对象、阈值、通知、大屏等导出为 JSON（不含密钥），导入前先看差异；自定义报表按计划发送 CSV / PDF；
- **恢复演练与高可用**：在隔离目录验证备份能否恢复并出报告；网页层多副本、采集器一主一备自动接管；
- **多租户与账号同步**：租户隔离对象、账号、告警和报表并可设配额；SCIM 2.0 与 IdP 同步账号和分组。

逐项用法见[使用说明](docs/zh/user-guide.md)。

## 你的数据，只在你自己手里

运维平台握着全部服务器的钥匙，安全必须放在第一位。OpsPulse 的做法：

- **自托管**：所有监控数据、账号和设置都保存在你自己的服务器上，供应商无法访问；软件不含遥测、使用统计和广告，许可证离线校验，不联网；
- **最小暴露**：控制台只监听本机，经 Nginx HTTPS 对外，除 443（签发证书时 80）外不开放入站端口；前端资源随产品打包，不从外部网站加载；
- **登录**：默认所有账号强制二次验证（TOTP），支持通行密钥、恢复码，以及 SAML / OIDC、AD / LDAP、RADIUS 统一登录；登录失败限速、新设备登录提醒；
- **密钥保管**：云密钥、设备密码、SNMP 团体字、各类令牌都用 256 位主密钥加密保存，界面只显示“已保存”，配置导出不含密钥；
- **采集只读**：专用 SSH 密钥、每台机器固定主机指纹，部署公钥时输入的密码不保存；
- **AI 有边界**：只读查询自动执行，修改按审批策略执行，高危操作始终需要确认；对话里粘贴的密钥会被替换成占位符，不发给模型；AI 的每个动作都进操作日志；
- **可审计**：登录、配置变更、AI 和外部接入的操作都有记录，默认保留 180 天，最长 10 年；网页终端可录像。

完整说明见 [安全与隐私](docs/zh/security-privacy.md)。

## 三分钟部署

准备一台带 systemd 的 Linux 服务器（RHEL / CentOS 7–9、Rocky、AlmaLinux、Debian、Ubuntu、Anolis、Alibaba Cloud Linux、OpenCloudOS、TencentOS 等），把域名解析过来，执行：

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

按提示输入域名和邮箱，安装程序会自动安装依赖、配置 Nginx（兼容宝塔面板）、申请 Let's Encrypt 证书并启动服务。完成后打开 `https://<你的域名>`，用 `/etc/opspulse/initial-admin.txt` 里的初始密码登录并绑定二次验证。

```bash
# 直接写参数；千台版 / 五千台版加 --line 1000 / 5000
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com

# 升级：自动沿用已安装的产品线，先备份代码，失败可一条命令回退
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade
```

预览加 `--dry-run`，卸载加 `--uninstall`；服务器不能访问 GitHub 时用离线发布包（`--package`）。详见 [安装部署](docs/zh/installation.md) 与 [升级、备份与恢复](docs/zh/upgrade.md)。

## 产品线与版本

| 产品线 | 分支 | 适用规模 | 特点 |
|---|---|---|---|
| 标准版 | `main` | 约 200 个监控对象以内 | 中心按轮次采集，2 核 2–4 GB 即可 |
| 千台版 | `scale-1000` | 1000 个以内 | 调度器即到即写、并发自适应、失败退避、共享缓存 |
| 五千台版 | `scale-5000` | 1000–5000 个、多站点 | 各站点采集节点、读取进程、热备服务器 |

三条产品线当前均为 2.52.8，许可证、账号和配置格式相同，可以原地升级到更高的产品线，数据全部保留。

| 版本 | 监控对象 | 功能 |
|---|---|---|
| 开源版 | 每套最多 20 个设备 | 全部功能，长期可用（Business Source License 1.1） |
| 专业版 | 按许可证 | 全部功能 |
| 企业版 | 按许可证（可不限） | 全部功能 |

网站监控在各版本中都不限数量。20 个设备以内用开源版即可；设备更多时导入商业版（专业版、企业版）许可证，原地生效，数据原样保留。

## 文档

| 文档 | 中文 | English |
|---|---|---|
| 产品介绍（功能、产品线、规格与压测） | [overview](docs/zh/overview.md) | [overview](docs/en/overview.md) |
| 安装部署 | [installation](docs/zh/installation.md) | [installation](docs/en/installation.md) |
| 升级、备份与恢复 | [upgrade](docs/zh/upgrade.md) | [upgrade](docs/en/upgrade.md) |
| 使用说明 | [user-guide](docs/zh/user-guide.md) | [user-guide](docs/en/user-guide.md) |
| AI 接入（MCP / REST / Skill） | [ai-integration](docs/zh/ai-integration.md) | [ai-integration](docs/en/ai-integration.md) |
| 监控 Agent 接入 | [Agent接入](docs/Agent接入.md) | |
| 参与开发 | [CONTRIBUTING.md](CONTRIBUTING.md) · [tests](tests/README.md) | |
| 许可证 | [licensing](docs/zh/licensing.md) | [licensing](docs/en/licensing.md) |
| 安全与隐私 | [security-privacy](docs/zh/security-privacy.md) | [security-privacy](docs/en/security-privacy.md) |
| 价格 | [pricing](docs/zh/pricing.md) | [pricing](docs/en/pricing.md) |
| 技术支持 | [support](docs/zh/support.md) | [support](docs/en/support.md) |
| 架构说明 | [architecture](docs/zh/architecture.md) | [architecture](docs/en/architecture.md) |
| 版本说明 | [CHANGELOG.md](CHANGELOG.md) | |
| 漏洞报告 | [SECURITY.md](SECURITY.md) | |

## 联系与授权

- 价格：[www.lyb-world.com/pricing](https://www.lyb-world.com/pricing/?lang=zh) · [docs/zh/pricing.md](docs/zh/pricing.md)
- 购买许可证、报价、部署与定制咨询：**wwfu@outlook.com**
- 产品问题与建议：在本仓库提交 Issue；安全漏洞请按 [SECURITY.md](SECURITY.md) 私密报告。

OpsPulse 公开全部源代码。开源版按 [Business Source License 1.1](LICENSE) 发布：每套安装 20 个设备以内可免费用于生产环境，全部功能可用；每个版本发布满 4 年后自动转为 Apache 2.0 许可。超过 20 个设备需购买商业版（专业版或企业版）许可证，条款见 [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)。详见 [许可证](docs/zh/licensing.md)。第三方组件见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

截图来自 OpsPulse 在线演示站（模拟数据）。

© 2026 Kai Fu (Lyibai.com)。OpsPulse 由 Lyibai.com 开发。
