# AI Integration

External AI assistants, developer tools and operations bots that support MCP can connect to OpsPulse to:

- produce reports;
- handle routine management: maintenance windows, enabling / disabling monitoring, security scans, finding decisions;
- **fix vulnerabilities**: select vulnerabilities, submit them in one request, have an administrator confirm once, and receive a fix report after automatic re-checks;
- **operate servers**: install packages, control services and run commands, with the same confirm-once, execute and report flow.

## 1. How it works

```
AI assistant ──(MCP or REST, Bearer token)──▶ OpsPulse ──(SSH, OpsPulse's own monitoring key)──▶ monitored servers
                                                │
                     administrator confirmation (console, or a one-time code in the chat)
```

- The assistant never receives server passwords or keys. All changes are executed by OpsPulse from the confirmed plan and recorded in the audit log with the token name.
- A token acts as one console account and sees exactly what that account sees. Scopes:

| Scope | Allows |
|---|---|
| read | Overview, server details, alert history, websites, security findings, vulnerabilities, reports, request status |
| manage | Start / end maintenance windows, enable / disable monitoring, notifications on / off, run security scans, record "Plan fix / Accept risk" |
| fix | Submit vulnerability fix requests |
| ops | Submit operations requests: install packages; start / stop / restart / reload / enable services; run commands |

- manage, fix and ops can only be granted to administrator accounts. Create a dedicated account for AI, e.g. `ai-agent`.
- Fix and operations requests run only after an administrator confirms them, in one of two ways:
  1. **Console**: "AI access → Change requests → Review → Confirm and run". Re-authentication is required (not repeated within 10 minutes).
  2. **In the chat**: if the token allows "confirm change requests in AI conversations", the administrator gives the assistant their account name and the current 6-digit code from their authenticator app, and the assistant submits the confirmation.
     - A code works once; recovery codes are not accepted.
     - Five wrong codes lock confirmation for 15 minutes.
     - One code can confirm several pending requests at once. The console also has "Confirm all pending" with a single verification.
- Requests not confirmed within 24 hours expire. Administrators are notified on submission and completion through the configured channels (WeCom / DingTalk / Feishu / webhook / e-mail).

## 2. Create a token

Console sidebar "Management → AI access → New token":

1. Name it, e.g. `ops-assistant`.
2. Choose the account it acts as and tick the scopes.
3. Optionally allow "confirm change requests in AI conversations".
4. Set the expiry (default 90 days).
5. Optionally restrict source IP addresses.
6. Re-authenticate.

The token is **shown once** and starts with `opk_`. The dialog also shows the MCP configuration JSON and environment variables ready to copy.

Revoke tokens you no longer need; revocation is immediate.

## 3. Connect an assistant

Endpoints (replace the domain with yours):

| Method | Address |
|---|---|
| MCP (Streamable HTTP) | `https://monitor.example.com/mcp` |
| REST tool list | `GET https://monitor.example.com/api/agent/v1/tools` |
| REST call | `POST https://monitor.example.com/api/agent/v1/call`, body `{"tool": "get_overview", "arguments": {}}` |
| Prometheus platform metrics | `GET https://monitor.example.com/api/agent/v1/metrics` |

Every request carries `Authorization: Bearer opk_...`. A read-only token can retrieve platform metrics: aggregate values for web and collector health,
monitored-object counts, active alerts and open tickets. The output contains no server names or IDs, IP addresses, accounts or tokens.
Set the token as `authorization.credentials` in Prometheus `scrape_configs`; the external API master switch, source allow-list and rate limit
apply here too. Never put the token in a URL query parameter.

### Clients that support remote MCP

Add to the client's MCP settings (for a client with a command line, add an MCP server of type HTTP with the same address and header, as its documentation describes):

```json
{"mcpServers": {"opspulse": {"url": "https://monitor.example.com/mcp",
  "headers": {"Authorization": "Bearer opk_..."}}}}
```

Field names vary slightly between clients (`url` / `serverUrl`, `type: "http"`); follow the client's documentation.

### Clients that support only local (stdio) MCP

Use the bridge `scripts/mcp_stdio.py` from the skill package (Python standard library only):

```json
{"mcpServers": {"opspulse": {"command": "python3",
  "args": ["/path/to/opspulse-skill/scripts/mcp_stdio.py"],
  "env": {"MONITOR_URL": "https://monitor.example.com", "MONITOR_TOKEN": "opk_..."}}}}
```

### Skill (assistants that support skills)

- **Download**: "Download opspulse-skill.zip" on the AI access page (this console's address is already filled in), or take `integrations/opspulse-skill/` from the repository.
- **Contents**:
  - `SKILL.md`: when to use it, steps and rules for each scenario;
  - `references/tools.md`: every tool and parameter;
  - `scripts/monitor.py`: command-line client for assistants without MCP;
  - `scripts/mcp_stdio.py`: stdio bridge.
- **Configure**: set `MONITOR_URL` and `MONITOR_TOKEN`, or copy `config.example.env` to `config.env` and fill it in. Never commit `config.env`.
- **Try it**: `python3 scripts/monitor.py tools`, `python3 scripts/monitor.py report weekly --out weekly.md`.

## 4. Tools

| Tool | Scope | Purpose |
|---|---|---|
| `get_overview`, `get_server`, `get_alert_history`, `list_sites` | read | Monitoring data |
| `get_security_overview`, `get_security_detail`, `list_vulnerabilities` | read | Security scores, findings (with keys), vulnerability list |
| `generate_report` | read | Markdown reports: weekly (operations + security), security, fix (one request) |
| `list_change_requests`, `get_change_request`, `get_change_report` | read | Change request status and reports |
| `export_config` | read (administrator account) | Export the monitoring configuration (no secrets) for another OpsPulse |
| `import_config` | manage | Import another OpsPulse's configuration: preview by default, `apply=true` writes; adds / updates only |
| `run_security_scan`, `set_finding_state`, `add_maintenance`, `end_maintenance`, `update_server` | manage | Routine management |
| `create_fix_request` | fix | Batch vulnerability fix: package upgrade commands are generated by OpsPulse; other findings take commands proposed by the assistant |
| `create_ops_request` | ops | Operations request: packages, service actions, commands |
| `confirm_change_request`, `cancel_change_request` | fix or ops | Confirm in the chat (when allowed), withdraw |

Parameters: `integrations/opspulse-skill/references/tools.md`.

## 5. Security design

| Area | Approach |
|---|---|
| Tokens | Random; only a SHA-256 hash is stored; expiry and source IP restriction; revocable at any time; 5 failed authentications lock the IP for 15 minutes; at most 120 calls per minute per token |
| Permissions | Never more than the bound account's role and groups; tokens of read-only accounts can only read |
| Changes | Only through requests that an administrator confirms as a whole. Exactly what the plan lists is executed — nothing more |
| Never allowed | Reboot / shutdown; stopping or disabling SSH, firewall, networking or OpsPulse itself; formatting, deleting system folders, flushing the firewall, deleting users, changing passwords and similar high-risk commands |
| Packages | Fixes upgrade only the affected packages (no full system upgrade); operations install only the listed packages |
| Records | Package versions and service states before and after, the result of every command and rollback commands go into the report; every change made with a token is in the audit log |
| Browsers | The API does not use cookies; cross-origin requests (different Origin) are rejected |

## 6. Deployment notes

- No extra Nginx configuration: `/mcp` and `/api/agent/` use the existing `location /` proxy.
- To restrict where calls come from, set source IP addresses on the token instead of changing the firewall.
- Fixes and operations run over the monitoring SSH account. If it is not root, allow passwordless `sudo -n` for `apt-get` / `dnf` / `yum` / `systemctl` as needed; otherwise execution fails and the report says why.
