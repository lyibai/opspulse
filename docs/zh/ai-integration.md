# AI 接入

支持 MCP 的外部 AI 助手、开发工具和运维机器人可以通过本平台的接口连接，用来：

- 出报告；
- 日常管理：维护窗口、启停监控、安全扫描、处置决定；
- **漏洞修复**：挑选漏洞，一次性提交，管理员一次性确认后批量执行，完成后自动复查并出具修复报告；
- **服务器运维**：安装软件包、启停服务、运行命令，同样一次性确认、执行并出具报告。

## 1. 工作方式

```
AI 助手 ──(MCP 或 REST，Bearer 令牌)──▶ OpsPulse ──(SSH，平台自己的监控密钥)──▶ 被监控的服务器
                                         │
                       管理员确认（控制台，或对话中提供验证码）
```

- AI 拿不到服务器的密码或密钥。所有对服务器的改动由平台按已确认的方案执行，并记录在操作日志里，标注令牌名称。
- 一个令牌代表一个控制台账号，可见范围与该账号相同。令牌权限如下：

| 权限 | 能做什么 |
|---|---|
| 读取（read） | 总览、服务器详情、告警历史、网站、安全问题、漏洞、报告、申请进度 |
| 管理（manage） | 安排 / 结束维护窗口、启停监控、开关通知、运行安全扫描、记录“计划修复 / 接受风险” |
| 漏洞修复（fix） | 提交漏洞修复申请 |
| 服务器运维（ops） | 提交运维申请：安装软件包、启动 / 停止 / 重启 / 重载 / 开机启动服务、运行命令 |

- 管理、漏洞修复、服务器运维这三项只能授予管理员账号。建议为 AI 单独建一个账号，例如 `ai-agent`。
- 修复和运维申请都必须由管理员确认后才执行，有两种确认方式：
  1. **控制台**：“AI 接入 → 变更申请 → 审阅 → 确认并执行”。需要再次验证身份；10 分钟内验证过的不再重复。
  2. **对话中**：令牌开启了“允许在 AI 对话中确认变更申请”时，管理员可以在对话里把自己的账号和验证器 App 当前的 6 位验证码告诉 AI，由 AI 提交确认。
     - 验证码只能用一次；不接受恢复码。
     - 连续输错 5 次，锁定 15 分钟。
     - 一个验证码可以一次确认多个待确认的申请。控制台也有“一次确认全部待确认”按钮，验证一次即可。
- 申请 24 小时内未确认自动过期。提交和完成时都会通过已配置的通知通道（企业微信 / 钉钉 / 飞书 / Webhook / 邮件）提醒管理员。

## 2. 新建令牌

控制台左侧“管理 → AI 接入 → 新建令牌”：

1. 填名称，如 `ops-assistant`。
2. 选它代表的账号，勾选权限。
3. 按需开启“允许在 AI 对话中确认变更申请”。
4. 设有效期，默认 90 天。
5. 可选：限制来源 IP。
6. 再次验证身份。

令牌**只显示一次**，以 `opk_` 开头。弹窗里同时给出 MCP 配置 JSON 和环境变量写法，可以直接复制。

不用的令牌请及时吊销。吊销立即生效。

## 3. 连接各类 AI

接口地址（把域名换成你的）：

| 方式 | 地址 |
|---|---|
| MCP（Streamable HTTP） | `https://monitor.example.com/mcp` |
| REST 工具列表 | `GET https://monitor.example.com/api/agent/v1/tools` |
| REST 调用 | `POST https://monitor.example.com/api/agent/v1/call`，正文 `{"tool": "get_overview", "arguments": {}}` |
| Prometheus 自身指标 | `GET https://monitor.example.com/api/agent/v1/metrics` |

所有请求都带请求头 `Authorization: Bearer opk_...`。自身指标只读令牌即可使用，输出 Web、采集器、对象数量、活动告警和开放工单等聚合值，
不包含服务器名称 / ID、IP、账号或令牌。Prometheus 在 `scrape_configs` 的 `authorization.credentials` 中填写令牌；
对外 API 总开关、来源白名单和限速同样适用于这个接口，不要把令牌放在 URL 查询参数中。

### 支持远程 MCP 的客户端

在客户端的 MCP 设置中添加（有命令行的客户端，按其说明添加类型为 HTTP 的 MCP 服务器，地址和请求头同下）：

```json
{"mcpServers": {"opspulse": {"url": "https://monitor.example.com/mcp",
  "headers": {"Authorization": "Bearer opk_..."}}}}
```

各客户端的配置入口和字段名可能略有差异（如 `url` / `serverUrl`、`type: "http"`），以客户端说明为准。

### 只支持本地（stdio）MCP 的客户端

使用 Skill 包中的桥接脚本 `scripts/mcp_stdio.py`。它只用 Python 标准库：

```json
{"mcpServers": {"opspulse": {"command": "python3",
  "args": ["/路径/opspulse-skill/scripts/mcp_stdio.py"],
  "env": {"MONITOR_URL": "https://monitor.example.com", "MONITOR_TOKEN": "opk_..."}}}}
```

### Skill（支持 Skill 的 AI 助手）

- **下载**：在控制台“AI 接入”页点“下载 opspulse-skill.zip”（已填好本平台地址）。也可以从仓库的 `integrations/opspulse-skill/` 获取。
- **包含**：
  - `SKILL.md`：何时使用、各场景的步骤和规则；
  - `references/tools.md`：全部工具和参数；
  - `scripts/monitor.py`：命令行客户端，没有 MCP 时由 AI 调用；
  - `scripts/mcp_stdio.py`：stdio 桥接。
- **配置**：设置环境变量 `MONITOR_URL`、`MONITOR_TOKEN`，或把 `config.example.env` 复制为 `config.env` 后填写。`config.env` 不要提交到代码仓库。
- **试用**：`python3 scripts/monitor.py tools`、`python3 scripts/monitor.py report weekly --out 周报.md`。

## 4. 工具一览

| 工具 | 权限 | 说明 |
|---|---|---|
| `get_overview`、`get_server`、`get_alert_history`、`list_sites` | 读取 | 监控数据 |
| `get_security_overview`、`get_security_detail`、`list_vulnerabilities` | 读取 | 安全评分、问题（含 key）、漏洞清单 |
| `generate_report` | 读取 | Markdown 报告：weekly（运行周报 + 安全）、security、fix（某个申请） |
| `list_change_requests`、`get_change_request`、`get_change_report` | 读取 | 变更申请的进度与报告 |
| `export_config` | 读取（管理员账号） | 导出监控配置（不含密码），用于复制到另一套平台 |
| `import_config` | 管理 | 导入另一套平台的配置：默认预览，`apply=true` 写入；只新增 / 更新，不删除 |
| `run_security_scan`、`set_finding_state`、`add_maintenance`、`end_maintenance`、`update_server` | 管理 | 日常管理 |
| `create_fix_request` | 漏洞修复 | 批量漏洞修复申请：平台自动生成软件包升级命令；其他问题由 AI 提出命令 |
| `create_ops_request` | 服务器运维 | 运维申请：安装软件包、服务操作、命令 |
| `confirm_change_request`、`cancel_change_request` | 修复或运维 | 对话中确认（需开启）、撤回 |

参数详见 `integrations/opspulse-skill/references/tools.md`。

## 5. 安全设计

| 项目 | 做法 |
|---|---|
| 令牌 | 随机生成，只保存 SHA-256 摘要；可设有效期、来源 IP；可随时吊销；认证失败 5 次锁定该 IP 15 分钟；每个令牌每分钟最多 120 次调用 |
| 权限 | 不超过绑定账号的角色和分组；只读账号的令牌只能读取 |
| 改动 | 只能通过申请进行，管理员一次性确认整个方案。执行内容就是方案中列出的内容，不会多执行任何东西 |
| 不允许 | 重启 / 关机；停止或禁用 SSH、防火墙、网络、监控服务；格式化、删除系统目录、清空防火墙、删用户、改密码等高危命令 |
| 软件包 | 漏洞修复只升级受影响的软件包，不做整体系统升级；运维只安装列出的软件包 |
| 记录 | 执行前后的软件包版本和服务状态、每条命令的结果、回退命令都写进报告；令牌的每次改动都写进操作日志 |
| 浏览器 | 接口不使用 Cookie，跨站请求（Origin 不同）一律拒绝 |

## 6. 部署注意

- Nginx 不需要额外配置：`/mcp` 和 `/api/agent/` 走原来的 `location /` 反向代理。
- 需要放行访问来源时，在令牌上设置来源 IP 即可，不必改防火墙。
- 修复和运维由平台通过监控 SSH 账号执行。该账号不是 root 时，需要允许 `sudo -n` 免密执行 `apt-get` / `dnf` / `yum` / `systemctl`（按需授权）；否则执行会失败，报告中会写明原因。
