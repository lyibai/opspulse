# OpsPulse

**自托管的运维监控平台：服务器、网络与机房设备、数据库、云资源、网站，安全检查，AI 助手，监控大屏与数字孪生。**

开发者：[Lyibai.com](https://lyibai.com) · [English](README.md)

- 以 SSH、SNMP、Redfish、Modbus、HTTP 等方式采集，被监控端默认不安装程序；不方便开 SSH 或只读账号的服务器可选装监控 Agent；
- 2.50.1：每页右下角“✦ AI”悬浮助手与 AI 对话页能力一致：附件（按钮、粘贴截图、拖入）、语音输入、朗读与自动朗读（开关两边共用），共用一份实现 `static/aikit.js`；对话页自动朗读改为回复完成后朗读，“定制大屏与数字孪生”操作显示平台配置确认卡片；
- 2.50.0：围绕数据准确、反应速度和 AI 原生升级，每项新功能都有开关、间隔或上限，集中在「系统设置 → 运行与智能」（`#/tuning`）：采集周期可选（30 秒至 15 分钟，默认 120 秒，采集器约 30 秒内生效）；CPU 取采集间隔平均值；告警持续超限（CPU / 内存 / 负载 2 次，磁盘 / Swap 1 次）与恢复回差；概览历史按时间段汇总平均值与峰值；磁盘写满预测与偏离基线检测；概览接口 ETag 与短缓存；SSH 连接复用；AI 回答边生成边显示；智能运维自动巡检（默认每 15 分钟）、告警自动 AI 只读调查（默认关闭，每天 20 次）和通知合并窗口（默认关闭）；
- 2.47.1：在保留商业许可、品牌、demo 限制和产品线行为的前提下同步开源最新功能：AI 巡检与 SLO、结构化日志与 Agent 日志采集、配置即代码、自定义报表 / PDF、SNMPv3、恢复演练、SCIM、高可用、OTLP Trace / Metrics 与 APM、多租户、Trace 告警与 Tail sampling；同时包含手机端溢出修复和已吊销 Agent 接入记录删除；
- 2.31.2：修复手机端「运行分析」页时间范围选择器撑宽页面导致的横向溢出；已吊销、已过期或用完的 Agent 接入令牌以及已吊销的 Agent 记录可从控制台删除（仍可用的令牌必须先吊销）；
- 2.31.1：精简服务器列表保留外部 AI `get_overview` 必需的维护状态；签名升级包兼容安全的 Unicode 文档路径并继续阻止路径穿越；清理外部 AI、Agent 与分布式旧测试，并在隔离 demo 中完成真实模型大屏生成与审批验收；
- 2.31.0：系统设置重组为五类，定制服务并入“定制与 AI”，修复系统升级 / 对外 API / 平台存储面板并补齐令牌创建二次验证；监控大屏新增 AI 设计，根据真实监控清单生成提示词，复用四块内置参考布局和现有人工审批链；
- 2.30.1：三条产品线的平台与 Agent 统一版本号；回滚可同时恢复数据库（覆盖前自动再备份）、在线升级可验签并下载包、支持包可选指标趋势 CSV、dbstore doctor 量化改造量；
- 1.12 新增：控制台离线升级（签名校验、逐文件哈希、预检、数据库与代码备份、一键回滚、在线检查预留）、对外 API 管理（总开关 / 来源白名单 / 限速 / 令牌 / 接口目录与 OpenAPI 3.1）、一键打包下载支持包；
  一键部署可选择 PostgreSQL / MySQL（`--db`，含连接校验与数据迁移工具，运行时切换见部署文档）；
- 1.11 新增：SQLite 文件数据库发现——Agent 自动扫描常见目录，SSH / 本机对象可在“发现应用”里扫描 SQLite 文件并一键添加为数据库监控（无端口、只读检查）；
- 1.10 新增：内网扫描升级——后台任务与进度 / 取消、历史对比、CSV 导出、定时扫描与变更提醒、设备指纹增强；内网扫描添加——输入网段自动识别服务器、网络设备、打印机等，可按无 Agent / 安装 Agent / SNMP / 通用设备方式批量接入；
  监控对象可一键接入 Agent（经现有 SSH 直接推送安装）、内置使用说明与字段悬浮提示（AI 助手可回答用法）、
  大屏与数字孪生定制包导出 / 预览 / 导入；
- 后端只用 Python 3.6+ 标准库，一条命令部署；
- 标准版（约 200 个对象）、千台版（1000 个）、五千台版（5000 个、多站点、热备）三条产品线，同一许可证，可原地升级。

## 一键部署

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

按提示输入域名和邮箱即可。也可以直接写参数：

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com [--line standard|1000|5000]
```

升级加 `--upgrade`，卸载加 `--uninstall`，预览加 `--dry-run`；服务器不能访问 GitHub 时用离线发布包（`--package`）。安装完成后打开 `https://<域名>`，用 `/etc/opspulse/initial-admin.txt` 中的初始密码登录并绑定二次验证。

## 产品线

| 分支 | 产品线 | 适用规模 |
|---|---|---|
| `main` | 标准版 | 约 200 个监控对象以内 |
| `scale-1000` | 千台版 | 1000 个以内 |
| `scale-5000` | 五千台版 | 1000–5000 个，多站点采集节点、热备 |

三个维护分支（`main`、`scale-1000`、`scale-5000`）当前均为 2.50.1：`scale-1000` 额外保留 API 缓存、上游设备告警抑制、异步采集调度与读取进程；`scale-5000` 还保留采集节点与热备；`release/1.6` 是历史分支。

## 文档

| 文档 | 中文 | English |
|---|---|---|
| 产品介绍（功能、版本、产品线、规格） | [overview](docs/zh/overview.md) | [overview](docs/en/overview.md) |
| 安装部署 | [installation](docs/zh/installation.md) | [installation](docs/en/installation.md) |
| 升级、备份与恢复 | [upgrade](docs/zh/upgrade.md) | [upgrade](docs/en/upgrade.md) |
| 使用说明 | [user-guide](docs/zh/user-guide.md) | [user-guide](docs/en/user-guide.md) |
| AI 接入 | [ai-integration](docs/zh/ai-integration.md) | [ai-integration](docs/en/ai-integration.md) |
| 许可证 | [licensing](docs/zh/licensing.md) | [licensing](docs/en/licensing.md) |
| 安全与隐私 | [security-privacy](docs/zh/security-privacy.md) | [security-privacy](docs/en/security-privacy.md) |
| 技术支持 | [support](docs/zh/support.md) | [support](docs/en/support.md) |
| 架构说明 | [architecture](docs/zh/architecture.md) | [architecture](docs/en/architecture.md) |
| 版本说明 | [CHANGELOG.md](CHANGELOG.md) | |
| 漏洞报告 | [SECURITY.md](SECURITY.md) | |

## 授权

OpsPulse 为商业软件，源代码公开可查阅。免费版每套最多 5 个监控对象、全部功能可用；更多对象需购买专业版或企业版许可证，价格咨询请发邮件到 wwfu@outlook.com。详见 [LICENSE](LICENSE) 和 [许可证](docs/zh/licensing.md)。第三方组件见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

© 2026 Kai Fu (Lyibai.com)。OpsPulse 由 Lyibai.com 开发。
