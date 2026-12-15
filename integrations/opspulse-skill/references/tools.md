# 工具清单

MCP 工具与 REST（`POST /api/agent/v1/call`，`{"tool": 名称, "arguments": {...}}`）完全相同。
REST 返回 `{"ok": true, "result": ...}` 或 `{"ok": false, "error": "..."}`；MCP 返回文本内容（JSON），出错时 `isError: true`。

## 读取（read）

| 工具 | 参数 | 返回 |
|---|---|---|
| `get_overview` | 无 | 服务器在线 / 离线、当前告警、CPU / 内存 / 磁盘、网站状态 |
| `get_server` | `server_id` | 单台详情：指标、分区、服务、容器、端口、进程、登录用户 |
| `get_alert_history` | `days`（1–30），`server_id` | 告警事件与统计 |
| `list_sites` | 无 | 网站可用率、响应时间、证书剩余天数 |
| `get_security_overview` | 无 | 每个资产的安全评分、问题数、漏洞统计、待确认的修复申请数 |
| `get_security_detail` | `asset`（服务器 ID 或 `site:<id>`） | 全部问题（含 `key`）、Lynis 建议、漏洞前 40 个、暴露面 |
| `list_vulnerabilities` | `server_id`，`severity[]`，`kev_only`，`fixable_only`，`limit` | 漏洞行：server_id、cve、pkg、installed、fixed、severity、kev |
| `generate_report` | `kind`：weekly / security / fix；`days`；`request_id`（fix 时） | `report_markdown` |
| `list_change_requests` | `status`，`limit` | 修复申请列表 |
| `get_change_request` | `request_id` | 状态、进度、结果摘要；待确认时含 `plan_markdown` |
| `get_change_report` | `request_id` | 完成后的报告 `report_markdown` |

## 管理（manage）

| 工具 | 参数 | 说明 |
|---|---|---|
| `run_security_scan` | `kind`：baseline / lynis / vuln / exposure；`asset`（exposure 以外必填） | 后台运行 |
| `set_finding_state` | `asset`，`keys[]`，`state`：plan / accept / open，`note`，`days` | accept 必须写理由 |
| `add_maintenance` | `target`（服务器 ID、`site:<id>` 或 `*`），`minutes`，`reason` | 维护期间告警只记录不通知 |
| `end_maintenance` | `id` | 提前结束 |
| `update_server` | `server_id`，`enabled`，`notify`，`name`，`note` | 不能改地址和账号 |

## 变更申请（fix / ops）

漏洞修复申请编号以 FX 开头，服务器运维申请以 OP 开头；查看、确认、撤回用同一组工具。

| 工具 | 参数 | 说明 |
|---|---|---|
| `create_fix_request`（fix） | `vulnerabilities[]`、`severity[]`、`kev_only`、`findings[]`、`reason` | 生成修复方案，状态为“待确认”，不会立即执行 |
| `create_ops_request`（ops） | `servers[]`：`{server_id, install[], commands[], services[]}`；`reason` | 生成运维方案，状态为“待确认”，不会立即执行 |
| `confirm_change_request` | `request_id` 或 `request_ids[]` 或 `all_pending`，`approver`，`code` | 仅当令牌允许对话中确认；`code` 是管理员验证器 App 当前的 6 位验证码；一个验证码可一次确认多个申请（最多 50 个） |
| `cancel_change_request` | `request_id` | 撤回待确认的申请 |

### create_fix_request 示例

```json
{
  "reason": "修复总部服务器上已被在野利用的漏洞和全部严重漏洞",
  "vulnerabilities": [
    {"server_id": "hq-01"},
    {"cve": "CVE-2024-6387"}
  ],
  "severity": ["CRITICAL"],
  "kev_only": false,
  "findings": [
    {"asset": "web-02", "key": "b:ssh_root",
     "commands": ["cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak-$(date +%Y%m%d%H%M)",
                  "sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config",
                  "sshd -t && systemctl reload sshd"],
     "rollback": ["cp -a /etc/ssh/sshd_config.bak-<时间> /etc/ssh/sshd_config && systemctl reload sshd"],
     "note": "禁止 root 密码登录，保留密钥登录（监控连接使用密钥）"}
  ]
}
```

- `{"server_id": "hq-01"}`：该服务器上符合 `severity` / `kev_only` 的、有修复版本的全部漏洞。
- `{"cve": "CVE-2024-6387"}`：所有受影响的服务器。
- `{"server_id": "x", "cve": "...", "pkg": "..."}`：精确到一个软件包。
- 没有修复版本、非 Linux 或未给命令的项会列入“需人工处理”，不会执行。
- 多台服务器放在同一个申请里（上限：30 台服务器、20000 个漏洞行、每台 800 个软件包），管理员只需确认一次。

### create_ops_request 示例

```json
{
  "reason": "在测试机上部署 nginx 作为反向代理",
  "servers": [
    {"server_id": "lab",
     "install": ["nginx"],
     "commands": [{"cmds": ["cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak-$(date +%Y%m%d%H%M)", "nginx -t"],
                   "rollback": ["cp -a /etc/nginx/nginx.conf.bak-<时间> /etc/nginx/nginx.conf"],
                   "note": "备份并校验默认配置"}],
     "services": [{"name": "nginx", "action": "enable"}, {"name": "nginx", "action": "start"}]}
  ]
}
```

- 每台服务器按 安装 → 命令 → 服务 的顺序执行，失败即停止该台。
- 不允许：停止 / 禁用 sshd、防火墙、网络、监控服务；重启 / 关机；格式化、删除系统目录等高危命令。
- 执行后检查：软件包是否已安装（版本），服务是否处于预期状态（运行 / 开机启动）。
- 报告中的回退命令：卸载新装的软件包、把服务恢复到执行前的状态，加上命令的 `rollback`。

### 状态

| 状态 | 含义 |
|---|---|
| `pending` | 待确认（24 小时后过期） |
| `approved` | 已确认，排队中 |
| `running` | 执行中 |
| `done` | 全部完成 |
| `partial` | 部分完成 |
| `failed` | 失败 |
| `rejected` / `cancelled` / `expired` | 已拒绝 / 已撤回 / 已过期 |
