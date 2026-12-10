# Privacy and data handling statement / 隐私与数据处理说明

**Draft — legal review required / 草稿 — 需法律审阅**
Developer / 开发者: Lyibai.com · Applies to OpsPulse 1.6, 1.7 and 2.0 / 适用于 OpsPulse 1.6、1.7、2.0

## 1. Who holds the data / 数据由谁掌握

OpsPulse is self-hosted software. It runs on servers chosen and controlled by the customer, and all monitoring data,
accounts and settings are stored in the customer's own database. Lyibai.com does not operate the installation, has no
access to it and receives no data from it. The customer is responsible for that data under the privacy laws that apply
to it (for example the Australian Privacy Act 1988).
OpsPulse 为自托管软件，运行在客户自己的服务器上，所有数据保存在客户数据库中。Lyibai.com 不运营、无法访问、也不接收任何数据。
数据由客户按适用的隐私法律（如澳大利亚《1988 年隐私法》）负责。

## 2. What the software stores / 软件保存的数据

| Data / 数据 | Examples / 示例 | Retention (default, configurable) / 默认保留 |
|---|---|---|
| Monitoring data / 监控数据 | CPU, memory, disk, network, services, processes, logged-in user names of monitored servers / 指标、服务、进程、被监控服务器的登录用户名 | samples 30 days, detail 3 days, summaries 1 / 5 years / 采样 30 天、明细 3 天、汇总 1/5 年 |
| Console accounts / 控制台账号 | user name, display name, e-mail, role, password hash, MFA factors / 用户名、显示名、邮箱、角色、密码哈希、多因素凭据 | until deleted / 删除为止 |
| Audit log / 操作日志 | sign-ins, IP addresses, changes / 登录、IP、配置变更 | 180 days / 180 天 |
| Terminal recordings (optional) / 终端录像（可选） | web terminal sessions / 网页终端会话 | 30 days / 30 天 |
| AI conversations (optional) / AI 对话（可选） | questions, answers, attached files / 提问、回答、附件 | 90 days / 90 天 |
| Alerts and tickets / 告警与工单 | alert history, ticket text / 告警历史、工单内容 | 3 years / 3 年 |

Console passwords are stored as salted hashes. SNMP communities, device passwords and integration secrets are kept in
the database on the customer's server, masked in the console after saving and left out of configuration exports; protect
the database file and its backups accordingly.
控制台密码以加盐哈希保存。SNMP 团体字、设备密码与集成密钥保存在客户服务器的数据库中，保存后在界面中遮蔽，配置导出不包含它们；
请相应保护数据库文件及其备份。

## 3. Data that leaves the installation / 会离开本系统的数据

Only when the customer configures it. 仅在客户配置后发生：

| Feature / 功能 | Destination / 去向 | Content / 内容 |
|---|---|---|
| Notifications / 通知 | the customer's mail server, webhook, SMS or chat service / 客户自己的邮件、Webhook、短信或聊天服务 | alert texts / 告警内容 |
| AI assistant / AI 助手 | the AI model provider the customer configures (cloud or local) / 客户配置的模型服务商 | the question and the monitoring data needed to answer it / 问题及回答所需的监控数据 |
| Sign-in (SSO / LDAP / RADIUS) / 统一登录 | the customer's identity provider / 客户的身份提供方 | sign-in requests / 登录请求 |
| Certificates / 证书 | Let's Encrypt (when chosen) / 选择时 | the domain name / 域名 |
| Vulnerability database (optional) / 漏洞库（可选） | public vulnerability feeds / 公开漏洞数据源 | download only / 仅下载 |

The software contains no telemetry, usage reporting, advertising or licence check-in; licence verification is local.
软件不含遥测、使用统计、广告或联网授权校验；许可证在本地校验。

The activation request code that an administrator copies and sends to the supplier (1.6.2+) contains only a random
installation ID, hashes of three machine factors (not the values), a hash of a per-installation secret, the software
version and the number of monitored objects. It is sent only when the administrator chooses to send it.
管理员复制并发给供应商的激活请求码（1.6.2 起）只含随机安装编号、三项硬件信息的哈希值（不含原值）、本安装密钥的哈希值、
软件版本和监控对象数量，只在管理员主动发送时才离开服务器。

## 4. Shared links / 分享链接

Big-screen and digital-twin share links show monitoring data to anyone with the link (and password, if set). They leave
out collection error texts, ticket details and on-call contacts, and can expire.
分享链接对持有链接（及密码）者可见，不含采集错误详情、工单内容和值班联系人，可设有效期。

## 5. Support access / 技术支持访问

Lyibai.com accesses an installation only when the customer grants it for a support case (for example a temporary
account or a screen share) and only for that case. 仅在客户为某个支持事项授权时访问，且仅限该事项。

## 6. Contact / 联系

Privacy questions: [待补充：联系邮箱] · https://lyibai.com
