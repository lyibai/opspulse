# OpsPulse

**服务器监控 · 安全检查 · AI 运维 —— 自托管、轻量、一键部署。**

开发者：[Lyibai.com](https://lyibai.com)

**产品线：** 标准版 1.6（`release/1.6`，约 200 台以内）· 千台版 1.7（`scale-1000`）· 五千台版 2.0（`scale-5000`）—— 见 [docs/commercial](docs/commercial/README.md)。

[English](README.md)

OpsPulse 是一套自托管的运维控制台：监控 Linux / Windows 服务器、网络设备和网站，发现其中的安全问题并加以修复 —— 可以手动处理，也可以交给 AI 助手，所有改动都必须经管理员确认后才执行。

后端只用 Python 3.6+ 标准库，前端无构建步骤；一台 1–2 GB 内存的 Linux 服务器即可运行，一条命令完成安装。

## 功能

| 方面 | 内容 |
|---|---|
| 监控 | CPU、内存、磁盘、负载、网络、服务与容器、端口、进程；24 小时 / 7 天 / 30 天趋势。无需安装客户端：SSH（Linux、Windows OpenSSH）、SNMP v2c（H3C、华为、Cisco、飞塔）、Ping / TCP / HTTP / DNS / NTP、Modbus TCP、Redfish、自定义命令 |
| 网站 | 可用性、状态码、响应时间、关键字、证书到期 |
| 监控大屏 | 22 种组件、拖拽编辑、AI 设计布局、5 套色系（含冰川浅蓝浅色玻璃）且跟随品牌、任意分辨率铺满、带密码与轮播的分享链接 |
| 工单与值班 | 内置工单（P1–P4 与 SLA）、告警自动建单、值班排班、对接外部工单系统（接收 API + 签名 Webhook） |
| 告警 | 阈值（可按服务器覆盖）、维护窗口、企业微信 / 钉钉 / 飞书 / Webhook / 邮件、可用性周报 |
| 安全 | 配置基线、Lynis 深度审计、Trivy 漏洞扫描（标注 CISA KEV 在野利用）、外部暴露面（端口、TLS、SSH 算法、HTTP 安全头）、安全评分、“计划修复 / 接受风险”处置与自动复查、按分组或服务器设置检查计划 |
| AI 助手 | 内置对话，接 OpenAI 兼容模型：解释告警、用只读命令排查、生成监控模板、配置登录方式；任何改动都需确认；可以给助手起昵称（平台默认 + 每人自定义）；对话可附带图片和文档（PDF、Word、Excel、PowerPoint、日志等） |
| AI 接入 | MCP（Streamable HTTP）与 REST 接口，按权限发放令牌，并提供可下载的 Skill。外部 AI（Claude、Cursor、OpenClaw 等）可以出报告、做日常管理、提交**批量漏洞修复**和**服务器运维**（安装软件包、管理服务）申请，管理员一次确认后执行，并出具带回退命令的报告 |
| 运维 | 网页终端（录像）、多台服务器分片上传文件、服务启停 |
| 权限 | 角色（管理员、分组管理员、只读）、多级分组、二次验证（TOTP）与通行密钥、会话管理、完整操作日志 |
| 登录方式 | 本地密码；第三方账号（Google、Microsoft 个人、Microsoft 365 / Entra ID、Apple、微信、支付宝），绑定平台账号后登录，可按可信邮箱自动绑定；企业单点登录 SAML 2.0；AD / LDAP（LDAPS / StartTLS、组映射角色、自动开通）；RADIUS（Message-Authenticator、验证码挑战）；各方式登录后是否仍要平台二次验证可分别设置；AI 助手可协助配置（密钥不经过 AI） |
| 数据 | SQLite，自动保留与清理，磁盘空间保护；可在两套 OpsPulse 之间复制监控对象 |
| 品牌 | 白标：自定义名称、Logo、登录页文字和通知标签；对外网开放时可启用中性登录页 |
| 界面 | 深色 / 浅色玻璃两种风格（每人自选，管理员可设默认）；中文、英文，控制台内切换 |

## 快速开始

```bash
git clone https://github.com/lyibai/opspulse.git && cd opspulse
sudo bash deploy/install.sh --domain monitor.example.com --email admin@example.com
```

以后升级：`sudo bash deploy/install.sh --upgrade`（保留数据、自动备份旧代码并打印回退命令）；同一台服务器再装一套独立平台：加 `--instance <名称>`。

安装脚本自动识别系统（RHEL 系、Debian / Ubuntu）、宝塔或系统 Nginx、firewalld / ufw、SELinux，签发 Let's Encrypt 证书，创建 systemd 服务，并把第一个管理员的密码写入 `/etc/opspulse/initial-admin.txt`（屏幕不显示）。加 `--dry-run` 可先预览。

打开 `https://monitor.example.com`，登录、绑定二次验证，然后添加第一台服务器。

## 版本

| 版本 | 服务器 / 设备 | 功能 |
|---|---|---|
| 免费版 | 5 台 | 全部 |
| 专业版 | 按许可证 | 全部 |
| 企业版 | 按许可证（可不限） | 全部 |

各版本网站监控均不限数量。许可证是签名的文本文件，在控制台导入，离线校验。详见 [docs/zh/licensing.md](docs/zh/licensing.md)。

## 文档

| | 中文 | English |
|---|---|---|
| 部署、升级、回退、备份、重设密码 | [docs/zh/installation.md](docs/zh/installation.md) | [docs/en/installation.md](docs/en/installation.md) |
| 使用说明 | [docs/zh/user-guide.md](docs/zh/user-guide.md) | [docs/en/user-guide.md](docs/en/user-guide.md) |
| AI 接入（MCP / REST / Skill） | [docs/zh/ai-integration.md](docs/zh/ai-integration.md) | [docs/en/ai-integration.md](docs/en/ai-integration.md) |
| 许可证 | [docs/zh/licensing.md](docs/zh/licensing.md) | [docs/en/licensing.md](docs/en/licensing.md) |
| 架构与代码说明 | [docs/zh/architecture.md](docs/zh/architecture.md) | [docs/en/architecture.md](docs/en/architecture.md) |
| 更新日志 | [CHANGELOG.md](CHANGELOG.md) | |
| 安全策略 | [SECURITY.md](SECURITY.md) | |
| 测试 | [tests/README.md](tests/README.md) | |

## 目录结构

```
webapp.py, collector.py     Web 服务与采集器（两个 systemd 服务）
*.py                        各模块：数据库、告警、安全、AI、AI 接入、许可证、品牌……（见 docs/zh/architecture.md）
static/                     前端（原生 JavaScript，内置 xterm.js 是唯一的第三方库）
i18n/en.tsv                 英文词典 → tools/build_i18n.py → static/lang-en.js
deploy/install.sh           安装 / 升级 / 卸载 / 多实例
integrations/opspulse-skill 给 AI 助手的 Skill 包
tools/                      维护工具：重设密码、清除二次验证、配置同步、许可证签发、生成词典
tests/                      沙盒测试
docs/                       文档（zh、en）
```

## 运行要求

带 systemd 的 Linux、Python 3.6+、1 GB 内存（Trivy 与平台放在同一台时需 2 GB 以上）。被监控的服务器只需开放 SSH，不安装任何东西。

## 授权

OpsPulse 为商业软件，源代码公开可查阅。免费版在限额内可免费使用；超出限额需购买许可证。详见 [LICENSE](LICENSE)。内置的 xterm.js 采用 MIT 许可（`static/LICENSE-xterm*.txt`）。

商业版资料（版本、系统要求、激活、技术支持、隐私、安全、升级）：[docs/commercial](docs/commercial/README.md)。

© 2026 Kai Fu (Lyibai.com)。OpsPulse 由 Lyibai.com 开发。
