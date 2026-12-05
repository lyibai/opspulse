# OpsPulse User Guide

For console users and administrators. Installation: [installation.md](installation.md). Licensing: [licensing.md](licensing.md).

The console is bilingual: switch between 中文 and English at the bottom of the sidebar.

## 1. Sign-in and accounts

| Topic | Details |
|---|---|
| First sign-in | Use the administrator account created by the installer (initial password in `/etc/opspulse/initial-admin.txt` on the server). You must enrol multi-factor authentication: scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, etc.) and **store the recovery codes safely** |
| Passkeys | "My settings → MFA & passkeys" adds a passkey / security key (Windows Hello, Touch ID, YubiKey) that can replace the one-time code |
| Change password | "My settings → Change password"; sessions on other devices are signed out |
| Sessions | "My settings → Active sessions" lists and signs out other devices; a notification is sent when a new device signs in (if a channel is configured) |
| Lost phone | Sign in with a recovery code and enrol again; if the recovery codes are lost too, another administrator resets MFA in "Accounts"; for the only administrator, run `python3 tools/mfa_reset.py <account>` on the server |

### Roles

| Role | Can do |
|---|---|
| Administrator (all objects) | Everything |
| Group administrator | Manages only the groups assigned to them (their servers, devices and websites); cannot see Alerts & notifications, Accounts or Audit log |
| Read-only | Overview, trends and alert history; read-only terminal commands if allowed by an administrator; the AI assistant only gives advice |

## 2. Interface

- **Sidebar**: Monitoring / Management / Account sections; Ctrl+B collapses or expands it (remembered).
- **Search**: Ctrl+K or `/`; type a server name, IP address, website or page name to jump to it.
- **Mobile**: bottom navigation bar (Overview, Alerts, AI, Terminal, More).
- **Group filter**: choose a group at the top of the Overview page; metric cards, alerts, server cards, websites and trends then show that group only (remembered). "Clear" shows everything again.

## 3. Monitoring

### 3.1 Overview

- Headline metrics: online / offline counts, open alerts, website status.
- Server cards (card or list view): CPU, memory, disk, load and network, coloured against thresholds. Click a card for details.
- Detail drawer: partitions, swap, TCP connections, services and containers (administrators can start / restart / reload / stop), signed-in users, listening ports, top processes, 24-hour / 7-day / 30-day trends.
- Websites: availability, response time, days until certificate expiry.

### 3.2 Alert history and maintenance

- **Alert history**: start, recovery and duration of each alert; filter by server and severity.
- **Maintenance windows**: create a window (servers and time range) before planned work. No alerts are sent during the window, and security checks can be skipped.
- **Weekly availability report**: uptime, alert count and resource peaks per server.

### 3.3 AI assistant

- An administrator first enters an OpenAI-compatible endpoint under "Model settings" (DeepSeek, GLM, OpenAI, a local model, etc.).
- The input box sits at the bottom and grows with your text. On a computer, Enter sends and Shift+Enter adds a line; on a phone, Enter adds a line and the arrow button sends. While the assistant answers, the arrow becomes a stop button.
- On a phone, the list button at the left of the chat header opens previous chats and + starts a new one; the bottom navigation hides while you type so the input stays above the keyboard.
- Ask questions such as "Why is CPU high on web-01?" or "Which alerts fired most last week?". The assistant reads monitoring data and, where needed, runs **read-only** commands on the server.
- For changes (adding a device, generating a template, scheduling maintenance, fixing a security finding) the assistant only creates a **confirmation card**; an administrator confirms with a password or one-time code before anything runs. Every action is recorded in the audit log.
- Read-only accounts receive advice only.

### 3.4 Terminal

- Administrators open a full terminal on this server or any added server; read-only accounts get a read-only command line.
- "Alerts & notifications → Web terminal" controls availability, maximum session length and allowed source IP addresses.
- Sessions are recorded; retention is set under "Data retention".

## 4. Management

### 4.1 Servers

| Type | Enter | Preparation on the monitored side |
|---|---|---|
| Linux (SSH) | Address, port, account; enter the account password once and OpsPulse deploys its monitoring key (the password is not stored) | SSH open to the OpsPulse server; or add the displayed "Monitoring public key" to `authorized_keys` yourself |
| This server | Nothing | None |
| Windows | As for Linux | Enable OpenSSH Server and use a dedicated local administrator account (installation guide 6.2) |
| Network device (SNMP) | Address, read-only community, vendor (H3C / Huawei / Cisco / Fortinet) | Enable SNMP v2c read-only, restricted to the OpsPulse IP (installation guide 6.3) |
| Generic device | Choose checks: Ping / TCP / HTTP / DNS / NTP / Modbus TCP / SNMP / command; optional template | Allow the relevant ports |

- **Jump host**: for internal servers, set a monitored Linux server that can reach them (account@address:port).
- **Host key**: recorded on first connection. If it changes, collection stops with a warning; after confirming a legitimate reason (e.g. a rebuild) click "Trust new host key".
- Also available: sort order, disable / enable, test connection, collect now, per-server thresholds, notifications on / off.

### 4.2 Monitoring templates

Define checks (SNMP OIDs, HTTP / Redfish endpoints, Modbus registers, commands) and thresholds for a class of device. Built-in templates: generic SNMP, UPS, printer, Redfish. Copy a built-in template and edit it, or let the AI assistant probe a device and draft one.

### 4.3 Websites and certificates

Add a URL to check reachability, status code, response time, keyword and certificate expiry. An alert fires when the certificate has fewer days left than the configured limit.

### 4.4 Groups and permissions

- Groups can be nested (e.g. East region → Data centre A). Add objects under the group's "Devices & websites", or choose the group when editing a server.
- Under "Members", add accounts with "View" or "Manage"; accounts set to "Assigned groups only" see only those groups.

### 4.5 Security

| Tab | Content |
|---|---|
| Assets | Security score, findings and last check times per server / device; open one for details and score trend |
| Vulnerabilities | Software vulnerabilities found by Trivy, filterable by severity; "Known exploited" means CISA has confirmed exploitation in the wild — fix these first |
| Exposure | Open ports, TLS versions, SSH algorithms, HTTP security headers |
| Decisions | Every "Plan fix / Accept risk" decision with owner, due date and re-check result |
| Tools & settings | Run checks now; Lynis / Trivy / vulnerability database status; scan node; automatic schedule |

**Check types**: baseline (Linux / Windows / network device configuration, end-of-life systems), deep audit (Lynis), vulnerability scan (Trivy), external exposure.

**Handling a finding**:
1. Open the asset, select one or more findings and click "AI analysis" if wanted.
2. Choose **Plan fix** (with a due date) or **Accept risk** (with a reason and a review date).
3. Fix it yourself, or let the AI assistant propose a fix that runs after your confirmation; a re-check follows automatically.
4. Findings that pass the re-check close automatically; every decision is kept under "Decisions".

**Automatic schedule** (Tools & settings): daily / weekly / monthly / manual per check type, with run windows, excluded dates and skipping during maintenance. Frequencies can also be set per group or per server (server first, then the nearest parent group). One heavy check runs per server at a time. If packages, the vulnerability database and KEV have not changed, the previous vulnerability result is reused.

### 4.6 File upload

Choose a file, one or more target servers and a folder. The file is uploaded in chunks and verified with SHA-256; an existing file with the same name is backed up before it is replaced.

### 4.7 Alerts and notifications (administrators)

- **Thresholds**: global defaults (CPU, memory, disk, load, offline, etc.) with per-server overrides.
- **Channels**: WeCom / DingTalk / Feishu bots, generic HTTPS webhook, e-mail (SMTP). Click "Test" after saving. Secrets stay on the server and are masked in the page.
- **Rules**: repeat interval, recovery notices, consecutive failures before "offline"; if the collector stops, the web service raises a fallback alert.
- **Web terminal**, **sign-in security** (MFA required or optional), **data retention** and **licence** are also on this page.

### 4.8 Data retention and storage

| Data | Default |
|---|---|
| Metrics | 30 days; raw samples kept 3 days, then aggregates; one sample per 10 minutes after 7 days |
| Audit log | 180 days |
| AI conversations | 90 days |
| Terminal recordings | 30 days, at most 500 MB in total |

Clean-up runs hourly and space is returned to the disk overnight. When free disk space drops below 10 %, retention is shortened automatically. The page shows usage by data type and has "Clean up now".

### 4.9 AI access (administrators)

Connect external AI assistants (Claude, Cursor, OpenClaw, etc.). Full details: [ai-integration.md](ai-integration.md).

- **Access tokens**: choose the account the token acts as, scopes, expiry and source IP addresses. Scopes: read, manage, fix, ops. A token is shown once, together with ready-to-paste client configuration. Revoke tokens you no longer use.
- **Change requests**: vulnerability fixes (FX…) and operations requests (OP…) submitted by AI appear here and are also sent to notification channels.
  - "Review" shows the complete plan: packages to upgrade / install, commands, service actions.
  - "Confirm and run" requires re-authentication; otherwise reject it and let the assistant revise it.
  - When execution finishes, view or download the report: result per item, execution log and rollback commands.
- **Skill**: download `opspulse-skill.zip` for AI assistants that support skills.

### 4.10 Licence (administrators)

The "Licence" section at the bottom of the settings page shows the edition, licensee, expiry date and enabled count.

- Paste the full licence (including the `-----BEGIN OPSPULSE LICENSE-----` and `-----END OPSPULSE LICENSE-----` lines) and click "Import". It takes effect immediately.
- Over the limit: no further servers / devices can be added or enabled, enabled objects beyond the limit are not collected, and the page shows a warning. Websites are not counted.
- After expiry OpsPulse runs as the Free edition (5 objects); no data is lost. Administrators see a reminder from 30 days before expiry.

### 4.11 Branding (administrators)

The "Branding" section on the settings page applies your own brand (white label):

| Item | Where it appears |
|---|---|
| Platform name | Sidebar and browser tab after sign-in (not on the sign-in page) |
| Sidebar subtitle | Small text under the name; the version is added automatically |
| Sign-in title / subtitle | Main heading of the sign-in page and its browser tab |
| Sign-in notice | Above the sign-in form, e.g. a maintenance notice |
| Notification tag | The text in 【】 at the start of alert, weekly report and test notification titles |
| Logo | Sign-in page, sidebar and browser tab icon (PNG / JPG / WebP, up to 200 KB; large images are scaled down) |

- Every text item has an optional English version, used in the English interface; blank fields use the defaults.
- **Neutral sign-in page**: hides the product name and feature list and uses "Secure Sign-in" as the default title. Recommended when the console is reachable from the internet — and keep the system's purpose, internal names, domains and IP addresses out of the sign-in text and logo.
- "Restore defaults" resets everything. Changes are recorded in the audit log.

### 4.12 Interface style

Two interface styles: **Dark** (default) and **Light glass** (a bright frosted-glass look with an engineering grid, gradient accents and monospaced figures). Only the appearance differs; features and layout are the same.

- Everyone chooses their own under "My account → Interface style", or with the sun / moon button at the bottom of the sidebar (on phones, next to the search button in the top bar). The choice is saved on the account and follows you to any device.
- Platform default: administrators set it under "Branding → Default interface style"; it applies to the sign-in page and to accounts that have not chosen.
- The web terminal stays dark in both styles.

### 4.13 Accounts and audit log (administrators)

- Accounts: add, role, enable / disable, reset password, reset MFA, delete.
- Audit log: every sign-in and administrative action (who, when, source IP, what); actions proposed by AI are marked.

## 5. Troubleshooting

| Symptom | Action |
|---|---|
| Server shows offline | Read the error in the details: authentication rejected → redeploy the key; timeout → check security group / firewall; host key changed → confirm, then trust |
| No alert notifications | Alerts & notifications → test the channel; check whether the server has notifications off or is in a maintenance window |
| Security score dropped | Look for new findings in the asset details; a database update can reveal new vulnerabilities |
| Vulnerability scan fails with "out of memory" | Run Trivy on a scan node with more memory (installation guide section 3, step 5) |
| Page looks wrong | Ctrl+F5 to force a refresh |
| "Exceeds the number allowed by your licence" | Settings → Licence shows used / limit; disable objects you no longer need or import a larger licence |
