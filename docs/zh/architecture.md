# 架构与代码说明

适用版本：OpsPulse 2.50.x（标准版、千台版、五千台版）；文中括号里的版本号表示该功能首次加入的版本。面向维护和二次开发：系统由哪些部分组成、每个文件做什么、数据放在哪里、改代码要注意什么。
部署见 [安装部署](installation.md)，功能见 [使用说明](user-guide.md)，AI 接入见 [AI 接入](ai-integration.md)，许可证见 [许可证](licensing.md)。

## 1. 总体结构

```
浏览器 / 手机 / 外部 AI（MCP、REST）
   │ HTTPS 443（Let's Encrypt）
   ▼
Nginx（宝塔或系统 Nginx）── 反向代理 ──▶ 127.0.0.1:8899（--instance 为 8900 起）
                                          │
                              webapp.py（Web 服务，多线程）
                              · 登录、会话、二次验证、通行密钥、权限
                              · 全部 /api 接口、MCP（/mcp）、静态文件
                              · 网页终端（WebSocket）、文件上传、AI 助手
                              · 看门狗线程：采集器 15 分钟无产出时发通知
                                          │ 读写
                                          ▼
                              monitor.db（SQLite，WAL）
                                          ▲ 读服务器清单 / 写快照、告警、安全结果
                              collector.py（采集器，每 5 分钟一轮，最多 8 路并行）
                              · SSH / 本机 / SNMP / 通用探测 → 快照
                              · 告警判断与通知、网站检查、安全检查排期、数据清理
                                          │ SSH（监控专用密钥，StrictHostKeyChecking=yes）
                                          ▼
                              被监控的 Linux / Windows 服务器、网络设备、网站
```

- 两个 systemd 服务：`opspulse-webapp`、`opspulse-collector`（`--instance <名称>` 时为 `opspulse-<名称>-webapp` 等）。两者只通过数据库交换数据，可以分别重启。
- 被监控端不安装任何代理程序：Linux 用 POSIX shell 命令采集，Windows 用 OpenSSH + PowerShell，网络设备用 SNMP v2c 只读。
- 兼容性基线：Python 3.6、SQLite 3.7、OpenSSH 7.4、systemd 219（CentOS 7）。只用标准库，用 `vermin -t=3.6-` 检查；`scan_node.py` 兼容 3.5。

## 2. 代码文件

运行时所有 `.py` 必须在安装目录根下（互相直接 `import`），不要移动。

| 文件 | 作用 |
|---|---|
| `webapp.py` | Web 服务入口：路由（`route_get` / `route_post` / `admin_post` 等）、会话 Cookie（HMAC，12 小时）、CSRF 校验（`X-Requested-With: monitor`）、登录限速、权限与分组范围、静态文件与 gzip、终端 WebSocket、看门狗 |
| `collector.py` | 采集器入口：每轮读取启用的对象（按许可证数量截取）→ 并行采集 → 写 `snapshots` → 调用告警、网站检查、安全检查排期、存储清理 |
| `monitor_db.py` | 数据库表结构与迁移（`init_db`）、`meta` 键值、密码哈希（PBKDF2）、表单校验、SSH 执行与主机指纹、操作日志、`VERSION` |
| `alerts.py` | 阈值判断、告警状态与去重、恢复通知、发送（企业微信 / 钉钉 / 飞书 / Webhook / 邮件） |
| `history.py` | 告警历史、维护窗口 |
| `reports.py` | 可用性周报 |
| `sites.py` | 网站可用性与证书检查 |
| `services.py` | 服务与容器操作（启动 / 重启 / 重载 / 停止），受保护服务清单 |
| `terminal.py` | 网页终端：完整终端（管理员）、只读命令行（白名单）、录像、来源 IP 限制 |
| `uploads.py` | 分片上传、SHA-256 校验、覆盖前备份 |
| `groups.py` | 多级分组、分组成员与管理范围 |
| `snmp_poll.py` / `snmp_probe.py` | SNMP 采集与通用设备探测（Ping、TCP、HTTP、DNS、NTP、Modbus TCP、Redfish、命令） |
| `db_poll.py` / `dbtemplates.py` | 数据库监控（1.6.7）：MySQL / PostgreSQL / Redis / Memcached 原生协议客户端（随采集脚本经 stdin 发到探针）、50 种数据库的内置模板与配置示例 |
| `appdiscover.py` | 新增主机后按监听端口、服务、容器发现数据库与应用，建议单独监控 |
| `netcli.py` | 用设备管理员账号经 SSH 自动配置只读 SNMP（预览命令、确认后执行，密码不保存） |
| `baseline.py` | 配置基线（Linux / Windows / 网络设备）与系统生命周期 |
| `secscan.py` | Lynis、Trivy、外部暴露面扫描，结果写 `sec_state` / `sec_history` |
| `secsched.py` | 安全检查排期：频率、时段、不检查日期、按分组 / 服务器覆盖 |
| `scan_node.py` | 扫描节点上执行 Trivy 的脚本（由平台上传执行，只回传精简结果） |
| `storage.py` | 数据保留、精简、清理、磁盘空间保护 |
| `twin.py` | 数字孪生（1.6）：站点布局（区域、机柜 U 位、现场设备）、设备类型推测、按分组自动布局、实时状态、作为大屏与分享 |
| `static/twin.js`、`twin-core.js`、`twin3d.js`、`three-bundle.js` | 数字孪生页面、2.5D 绘制与编辑、3D 视图（three.js 本地打包，见 THIRD_PARTY_NOTICES.md） |
| `rollup.py` | 长期趋势（1.5）：小时 / 日汇总的生成、补算、清理，按时间跨度自动选精度读取，区间汇总 |
| `ai.py` | 内置 AI 助手：OpenAI 兼容接口、工具调用、只读命令、需确认的变更 |
| `agentapi.py` | 外部 AI 接入：访问令牌、MCP / REST 工具、漏洞修复与运维申请（确认、执行、报告） |
| `branding.py` | 品牌与外观：名称、副标题、登录页文字、中性登录页、登录页 Cookie 提示开关、通知标签、Logo |
| `aifiles.py` | AI 助手附件（1.3.2）：分片接收（每片 600 KB，低于 Nginx 默认请求上限）、按内容识别图片、文本 / Word / Excel / PowerPoint（不用 XML 解析器，防实体攻击和压缩炸弹）/ PDF（有 pdftotext 时用它）转文字、清理 |
| `screens.py` | 监控大屏（1.4）：组件目录（22 种）、内置大屏、布局校验（24 列网格、越界、重叠）、大屏与分享链接、每块大屏一次取数（`collect()`，按查看者范围，缓存 10 秒；分享时不含采集错误、网站地址、工单描述和值班电话） |
| `tickets.py` | 工单与值班（1.4）：工单（编号、状态流转、SLA 期限、处理过程）、值班、告警自动建单与恢复自动解决（由 `alerts.run_notifications` 调用）、外部接收令牌（只存 SHA-256、每分钟 120 次）、推送 Webhook（HMAC-SHA256，接口来的改动不回推） |
| `sso.py` | 第三方账号登录（1.3）：Google、Microsoft 个人、Microsoft 365 / Entra ID、Apple、微信、支付宝的授权码流程，绑定 / 自动绑定，一次性 state / 票据；Apple ES256 和支付宝 RSA2 签名用标准库实现 |
| `saml.py` | SAML 2.0 服务提供方（1.3）：AuthnRequest、IdP 元数据、exc-c14n 规范化与签名校验、防签名包装、受众 / 接收方 / 请求编号 / 有效期 / 一次性校验 |
| `ldapauth.py` | AD / LDAP 登录（1.3）：最小 LDAPv3 客户端（LDAPS、StartTLS、简单绑定、搜索、嵌套组），过滤器按 BER 构造防注入，组映射角色与自动开通 |
| `radius.py` | RADIUS 登录（1.3）：PAP、Message-Authenticator（防 BlastRADIUS）、应答认证码校验、Access-Challenge、主备服务器 |
| `licensing.py` | 许可证解析与 RSA 签名校验（只含公钥）、版本数量限制 |
| `configsync.py` | 在两套平台之间导出 / 导入监控对象（不含任何密钥） |
| `mfa.py` / `qr.py` / `webauthn.py` | 二次验证（TOTP、恢复码）、二维码生成、通行密钥 |
| `static/` | 前端（原生 JavaScript，无构建步骤）：`index.html`、`app.js`（核心、路由、总览、登录、品牌）、`admin.js`（管理页面、许可证、品牌）、`devices.js`、`groups.js`、`security.js`、`terminal.js`、`ai.js`、`upload.js`、`agent.js`、`i18n.js`、`style.css`（深色，基础样式）、`theme-light.css`（浅色玻璃，只在 `<html data-theme="light">` 时叠加，只改颜色与效果）、`theme-boot.js`（页面加载前套用上次的风格）；xterm.js 自托管（MIT） |
| `i18n/en.tsv` | 英文词典源文件（`中文 => English`，支持 `%s` / `%d`），`tools/build_i18n.py` 生成 `static/lang-en.js` |
| `tools/` | `build_i18n.py`、`mfa_reset.py`（清除二次验证）、`password_reset.py`（重设密码）、`config_sync.py`（配置同步） |
| `deploy/install.sh` | 一键安装 / 升级 / 签证书 / 卸载 / `--instance` |
| `integrations/opspulse-skill/` | 给外部 AI 的 Skill：`SKILL.md`、`references/tools.md`、`scripts/monitor.py`（命令行客户端）、`scripts/mcp_stdio.py`（stdio 桥接） |

## 3. 数据

### 3.1 文件

| 位置 | 内容 | 备份 |
|---|---|---|
| `<安装目录>/monitor.db`（+ `-wal`、`-shm`） | 全部业务数据（含许可证和品牌设置） | 需要 |
| `<安装目录>/secret.key` | 会话签名密钥（600）；丢失只会让所有人重新登录 | 建议 |
| 数据库同目录的 `vault.key`（或 `MONITOR_VAULT_KEY`） | 密钥保险箱主密钥（1.6.3 起，600）：数据库里的云密钥、AI / 通知 / 工单对接 / SSO / LDAP / RADIUS 密码、SNMP 团体名和设备密码都用它加密；**丢失后这些密钥只能重新填写** | **必须，与 `monitor.db` 一起备份** |
| `/etc/opspulse/monitor.env` | 环境变量（端口、密钥路径等）；初始密码创建管理员后被删除 | 需要 |
| `/etc/opspulse/ssl/` | 证书 | 可重签 |
| `/root/.ssh/opspulse_ed25519*` | 监控专用 SSH 密钥 | 需要（丢失要重新给每台服务器部署公钥） |
| `/root/.ssh/known_hosts` | 被监控服务器的主机指纹 | 建议 |
| `<安装目录>/term_logs/`、`logs/`、`backups/`、`sectools/` | 终端录像、日志、升级备份、安全工具 | 可选 |

### 3.2 数据库表

| 表 | 内容 |
|---|---|
| `servers`、`templates`、`known_devices` | 监控对象、监控模板、设备识别缓存 |
| `snapshots` | 采集快照（明细 → 精简 → 清理，见 `storage.py`） |
| `twin_sites` | 数字孪生站点（1.6）：名称、排序、布局 JSON |
| `rollups` | 小时 / 日汇总（1.5）：服务器和网站每个时段的样本数、成功数、各指标平均值与峰值 |
| `alert_state`、`alert_events`、`maintenance` | 当前告警、告警历史、维护窗口 |
| `sites`、`site_checks` | 网站与检查结果 |
| `users`、`sessions`、`webauthn_credentials` | 账号（PBKDF2；1.3 加 `email`、登录方式 `auth_source`、目录登录名 `ext_name`、AI 助手昵称 `ai_name`）、登录会话、通行密钥 |
| `user_identities` | 绑定的第三方账号（1.3）：提供方 + 对方用户标识 → 平台账号，含邮箱、最近使用时间 |
| `groups`、`group_members` | 分组与成员 |
| `sec_state`、`sec_history` | 安全检查当前结果与历史 |
| `ai_chats`、`ai_actions` | AI 对话、AI 提出的待确认操作 |
| `screens`、`screen_shares` | 大屏布局（JSON）、分享链接（地址令牌、密码哈希、有效期、轮播、色系、创建人）（1.4） |
| `tickets`、`ticket_events`、`oncall` | 工单、处理过程、值班（1.4）；对接设置在 `meta` 的 `tickets` |
| `api_tokens`、`fix_requests` | AI 接入令牌（只存 SHA-256）、修复 / 运维申请与报告 |
| `uploads`、`upload_targets` | 文件上传记录 |
| `audit_log` | 操作日志（180 天） |
| `meta` | 键值设置：`settings`（阈值与通知）、`security`、`storage`、`branding`、`license`、`sso`、`ldap`、`radius`、AI 设置等 |

表结构在 `monitor_db.init_db()` 中用 `CREATE TABLE IF NOT EXISTS` + 补列迁移，升级时自动执行，不需要手动改库。

## 4. 接口分层

| 类别 | 路径 | 认证 |
|---|---|---|
| 公开 | `/`、`/static/*`、`/api/version`、`/api/branding`（只含登录页文字和 Logo） | 无 |
| 登录 | `/api/login`、`/api/login/*`（二次验证、通行密钥）、`/api/session` | 部分 |
| 已登录 | `/api/*`（总览、历史、AI 助手、个人设置等） | 会话 Cookie + `X-Requested-With` |
| 管理 | `/api/admin/*`（含 `/api/admin/license`、`/api/admin/branding`） | 管理员（分组管理员只能访问自己范围内的对象） |
| AI 接入 | `/mcp`、`/api/agent/v1/*` | `Authorization: Bearer opk_…`，不用 Cookie，拒绝跨域 Origin |
| 终端 | `/api/terminal/ws` | 会话 + 二次身份验证；Nginx 需转发 Upgrade |

请求体上限 64 KB（品牌设置 320 KB；AI 接入约 1.9 MB，用于导入配置；文件上传走分片接口，不受此限）。

## 5. 安全设计要点

- 会话：HMAC 签名 Cookie（Secure、HttpOnly、SameSite=Strict），改密码 / 停用账号时 `session_ver` 加一使旧会话失效。
- 登录限速：同一账号或同一 IP 15 分钟内失败 5 次锁定 15 分钟（IP 来自 Nginx 的 `X-Real-IP`）。
- 页面安全头：严格 CSP（`script-src 'self'`，`img-src 'self' data:`）、`X-Frame-Options: DENY`。
- 写操作需要再次验证身份（10 分钟内不重复）；AI 和外部 AI 提出的变更必须由管理员确认后才执行，全部写入操作日志。
- 平台名称只在登录后下发；可选“中性登录页”，完全不显示产品信息。
- 许可证用内置公钥离线校验，不向厂商发送任何数据。
- SSH：只用监控专用密钥，严格校验主机指纹；部署公钥时输入的密码不保存。

## 6. 前端约定

- 无框架、无构建：直接编辑 `static/*.js`，浏览器刷新即生效；不要引入新的第三方前端依赖。
- 界面文字写中文；英文由 `i18n.js` 在页面上自动替换。新增文字后在 `i18n/en.tsv` 加一行英文并运行 `python3 tools/build_i18n.py`。不需要翻译的内容（服务器名、日志、自定义品牌文字）加 `data-i18n-skip`。
- 管理页面以 `M.views.<路由> = {enter(el){…}}` 注册，路由表在 `app.js` 的 `ROUTES`。

## 7. 开发与发布

1. 从 `main` 建分支，改代码、加测试，更新文档、`CHANGELOG.md` 和 `monitor_db.py` 的 `VERSION`。
2. 在沙盒跑相关测试（见 [tests/README.md](../../tests/README.md)）。
3. 更新各产品线分支并打标签；`deploy/package.sh` 生成离线发布包。客户用一键部署脚本加 `--upgrade` 升级（见 [升级、备份与恢复](upgrade.md)）。

不得提交任何密码、令牌、私钥或厂商许可证私钥。

## 8. 环境变量

由安装脚本写入 `/etc/opspulse/monitor.env`，一般不需要手动修改。

| 变量 | 默认 | 说明 |
|---|---|---|
| `MONITOR_PORT` / `MONITOR_BIND` | 8899 / 127.0.0.1 | Web 服务监听端口与地址 |
| `MONITOR_DB` | `<安装目录>/monitor.db` | 数据库路径 |
| `MONITOR_KEY` / `MONITOR_KNOWN_HOSTS` | `/root/.ssh/opspulse_ed25519` / `/root/.ssh/known_hosts` | 监控密钥与主机指纹文件 |
| `MONITOR_USER` / `MONITOR_PASS` | — | 只在账号表为空时创建第一个管理员 |
| `MONITOR_SECRET` | 自动生成 `secret.key` | 会话签名密钥 |
| `MONITOR_TRUST_LOCAL_IP` | 未设置 | 设为 1 时，即使看不到真实 IP 也按 IP 限速（一般不需要） |
| `MONITOR_SECTOOLS` | `<安装目录>/sectools` | Lynis / Trivy 等安全工具目录 |
| `MONITOR_TERM_LOGS` / `MONITOR_TERM_KNOWN_HOSTS` | `term_logs/` / `known_hosts.terminal` | 终端录像目录、临时连接的主机指纹 |
| `MONITOR_UPLOAD_MAX_MB` | 2048 | 单个上传文件上限 |
| `MONITOR_TMP` | 系统临时目录 | 临时文件位置 |
| `MONITOR_SSH` / `MONITOR_SSH_KEYGEN` | `/usr/bin/ssh` / `/usr/bin/ssh-keygen` | SSH 程序路径 |
