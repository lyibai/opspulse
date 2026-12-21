# OpsPulse User Guide

For console users and administrators. Installation: [installation](installation.md). Licensing: [licensing](licensing.md).

The console is bilingual: switch between 中文 and English at the bottom of the sidebar.

## 1. Sign-in and accounts

| Topic | Details |
|---|---|
| First sign-in | Use the administrator account created by the installer (initial password in `/etc/opspulse/initial-admin.txt` on the server). You must enrol multi-factor authentication: scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, etc.) and **store the recovery codes safely** (1.6.8: the codes dialog stays open until you copy or download them and tick "I have saved"; for 15 minutes after a successful verification, new recovery codes, a passkey or a new authenticator need only your password) |
| Passkeys | "My settings → MFA & passkeys" adds a passkey / security key (Windows Hello, Touch ID, YubiKey) that can replace the one-time code |
| Change password | "My settings → Change password"; sessions on other devices are signed out |
| Sessions | "My settings → Active sessions" lists and signs out other devices; a notification is sent when a new device signs in (if a channel is configured) |
| Other sign-in methods (1.3) | When enabled, the sign-in page shows "Other ways to sign in": Google, Microsoft, Microsoft 365, Apple, WeChat, Alipay, enterprise SSO (SAML). Sign in with your user name and password first and bind the account under "My settings → External accounts"; then use its button. Domain (AD) and RADIUS accounts type their domain credentials into the normal fields (see 4.13) |
| AI assistant nickname (1.3) | "My settings → AI assistant nickname" or "Give the assistant a nickname" on the AI page, for yourself only; administrators set the platform default in the AI settings |
| Lost phone | Sign in with a recovery code and enrol again; if the recovery codes are lost too, press "Lost the authenticator and have no recovery codes?" on the sign-in page (or on "My settings → MFA & passkeys") to notify the administrators (1.6.8; audit log, a badge in "Accounts", notification channels), then another administrator resets MFA in "Accounts"; for the only administrator, run `python3 tools/mfa_reset.py <account>` on the server |

### Roles

| Role | Can do |
|---|---|
| Administrator (all objects) | Everything |
| Group administrator | Manages only the groups assigned to them (their servers, devices and websites); cannot see Alerts & notifications, System settings, Accounts or Audit log |
| Read-only | Overview, trends and alert history; read-only terminal commands if allowed by an administrator; the AI assistant only gives advice |

## 2. Interface

- **Sidebar** (1.3.1): grouped by purpose — Overview (overview, alert history & maintenance), Monitoring (monitored objects, websites & certificates, templates, alerts & notifications), Operations (terminal, file upload), Access & security (security, groups & permissions, accounts, AI access), Logs (audit log), System (AI assistant, system settings, my settings). Items and groups you cannot use are hidden. Ctrl+B collapses or expands it (remembered).
- **Search**: Ctrl+K or `/`; type a server name, IP address, website or page name to jump to it.
- **Mobile**: bottom navigation bar (Overview, Alerts, AI, Terminal, More).
- **Group filter**: choose a group at the top of the Overview page; metric cards, alerts, server cards, websites and trends then show that group only (remembered). "Clear" shows everything again.

## 3. Monitoring

### 3.1 Overview

- Headline metrics: online / offline counts, open alerts, website status.
- Server cards (card or list view): CPU, memory, disk, load and network, coloured against thresholds. Click a card for details.
- Detail drawer: partitions, swap, TCP connections, services and containers (administrators can start / restart / reload / stop), signed-in users, listening ports, top processes, 24-hour / 7-day / 30-day trends.
- Websites: availability, response time, days until certificate expiry.

### 3.1a Trends and analysis (1.5)

- **Time range**: above a trend chart choose 6 hours … 3 years, or under "More ranges" this / last month, this / last quarter, this / last year, a month, a quarter, a year or custom dates. The resolution follows the range: raw samples up to 3 days, 10 minutes up to 2 weeks, hours up to 3 months, days beyond; summarised data shows the average (solid) and the peak (dashed), and the availability and alert counts of the period appear under the chart.
- **Analysis** (left navigation): pick a period; it is compared with the previous period of the same length. The top row shows overall availability, objects below 99.9%, alerts, mean time to recover (MTTR), mean time to acknowledge (MTTA) and average CPU / memory, each with the change from the previous period. Charts show availability distribution, alerts per hour or per day, resource usage distribution and top CPU / memory / disk peaks. Key findings list objects that need attention (availability below target, high peaks, disks filling up, clear rises, slower websites, frequent alerts, idle resources). Daily availability, alert handling and a group summary follow (click a group to filter). The detail table lists every server / device and website with availability, average and peak CPU / memory / disk, the change from the previous period and alert counts; sort, filter by group, export CSV, and click a row or an object in Key findings for its trend over the same period. When the AI assistant is available, **AI analysis** (top right) writes a report from the same data (conclusion, risks, likely causes, actions, capacity advice) that you can continue in the AI assistant. Group managers and read-only accounts see only their objects.
- **Big screens**: the "Utilization Trend" and "Network Traffic" widgets can show 7 days, 30 days, 90 days or 1 year.

### 3.2 Alert history and maintenance

- **Alert history**: start, recovery and duration of each alert; filter by server and severity. Administrators and group managers can acknowledge active alerts within their management scope and add a handling note. Acknowledgement stops repeat and timeout-escalation notices, but not recovery notices; a severity change requires a new acknowledgement. History keeps the actor, time, elapsed acknowledgement time and note, and can be exported as CSV.
- **Maintenance windows**: create a window (servers and time range) before planned work. No alerts are sent during the window, and security checks can be skipped.
- **Weekly availability report**: uptime, alert count and resource peaks per server.

### 3.3 AI assistant

- An administrator first enters an OpenAI-compatible endpoint under "Model settings" (DeepSeek, GLM, OpenAI, a local model, etc.).
- The input box sits at the bottom and grows with your text. On a computer, Enter sends and Shift+Enter adds a line; on a phone, Enter adds a line and the arrow button sends. While the assistant answers, the arrow becomes a stop button.
- **Voice** (1.6.10): in Chrome or Edge over HTTPS a microphone button appears at the right of the input box for spoken questions; each answer has a read-aloud button, and auto-read for new replies can be switched on below the input box. Recognition and playback are provided by the browser; the platform does not store recordings.
- On a phone, the list button at the left of the chat header opens previous chats and + starts a new one; the bottom navigation hides while you type so the input stays above the keyboard.
- Ask questions such as "Why is CPU high on web-01?" or "Which alerts fired most last week?". The assistant reads monitoring data and, where needed, runs **read-only** commands on the server.
- For changes (adding a device, generating a template, scheduling maintenance, fixing a security finding) the assistant creates a **confirmation card** by default; what needs confirmation is set by the administrators (see below). Every action, confirmed or automatic, is recorded in the audit log.
- **Agent** (1.6.8): the assistant first lists a plan (shown above the chat and updated as it goes), then calls the platform's tools step by step until the task is done (up to 30 steps per question, set in the AI settings). At the step limit it summarises what was done and what is left; reply "continue". Empty replies, cut-off answers, tool errors and a model that stops responding no longer leave the chat without an answer: the chat ends with a message, and "Retry" / "Answer again" asks the last question again. A backup model can be set for when the main one fails. Chats can be exported as Markdown.
- **Choosing a model** (1.6.8): pick the provider (DeepSeek, MiMo, GLM, OpenAI, Qwen, Kimi, Doubao, Hunyuan, Qianfan, SiliconFlow, OpenRouter, Gemini, Anthropic, local), enter the API key and press "List models" to choose from the models the provider returns, or type a model name.
- **Confirmation policy** (administrators, 1.6.8, AI settings → "Confirmation and execution policy"): every change / only risky changes / none; who confirms (the administrator who started the chat, designated administrators only, or either; optionally approvers may not confirm their own requests, with a notice to approvers through the notification channels); verification when confirming (once per 10 minutes, at every confirmation, or none) and the method (verification code or passkey, either one; or the password for accounts without MFA). Whatever the policy, high-risk commands, accounts / sign-in methods / MFA / web terminal settings, stopping or rebooting cloud servers and anything needing a password or community string always need confirmation.
- **Attachments** (1.3.2): use the paper clip left of the input box, paste a screenshot or drag files into the chat to attach pictures, PDF, Word, Excel, PowerPoint and text files (logs, configuration, CSV, JSON …), up to 5 per question and 10 MB each. Documents are turned into text and sent with the question (up to 30,000 characters each); pictures are scaled to 1,600 px first. Pictures reach the model only when "The model can view pictures" is ticked in its settings; attach a screenshot for scanned documents; PDF reading is better when `pdftotext` is installed on the server. Attachments are kept and deleted with their chat, and their content is sent to the model provider.
- Administrators can ask the assistant to configure sign-in methods (for example "turn on Microsoft 365 sign-in"): it gives the callback URL to register and proposes the non-secret settings; client secrets, private keys, the domain service-account password and the RADIUS shared secret are entered in the approval dialog only and never reach the AI.
- Read-only accounts receive advice only.

### 3.4 Terminal

- Administrators open a full terminal on this server or any added server; read-only accounts get a read-only command line.
- "System settings → Web terminal" controls availability, maximum session length and allowed source IP addresses.
- Sessions are recorded; retention is set under "Data retention".

### 3.5 Big screens (1.4)

Overview → **Big screens** is the "IT Systems Operations Monitoring Center" for meeting-room and NOC displays.

- **Built in**: Global overview, Resources & performance and Alert command. Every account can open them; data follows the account's group scope.
- **Open and full screen**: "Open" shows the screen in a new window; press F (or F11) for full screen. The layout scales to the window and fills it — 4K, 1080p, laptops, ultrawide and portrait displays have no borders or scroll bars. Buttons and the cursor hide after 4 seconds; long lists scroll slowly by themselves.
- **Colour schemes**: Deep Space Cyan, Cyber Violet, Matrix Green, Warm Amber and Glacier Blue (light glass). By default a screen follows Branding (light default → Glacier Blue, otherwise Deep Space Cyan) and uses its logo and name; each screen can set its own title, subtitle, logo, scheme and accent colour. `?theme=glacier` in the address fixes the scheme.
- **Data scope** (1.4.1): a screen can show one group and its sub-groups only (Screen settings → Data scope), e.g. a site or factory screen.
- **Drag & drop editor** (administrators): a 24-column × 20-row canvas (8–48 rows). Add widgets, drag to move, drag the bottom-right corner to resize; widgets cannot overlap. Arrows move, Shift+arrows resize, Delete removes, Ctrl+Z undoes, Ctrl+S saves.
- **Design with AI**: opens the AI assistant with the screen attached; its layout is saved after an administrator approves it. External AI: copy the JSON brief from "JSON / external AI" and paste the answer back, or call `list_screens` / `get_screen` / `save_screen` with an AI access token.
- **Share links** (administrators): one or more screens, optional access password (remembered for 30 days in that browser), expiry, rotation, fixed scheme and on-call phone numbers. Shared data follows the creating administrator's scope but leaves out collection errors, website addresses and ticket descriptions; the link stops working if that administrator is disabled.

### 3.5a Digital twin (1.6)

The "Digital twin" menu item has two tabs: "Digital twin" and "Big screens" (all existing big screens are kept).

- **Sites**: each site is a 3D model of a machine room or plant, made of:
  - areas: machine room, office, production, solar and power, cloud;
  - racks: the front shows each device's panel and indicator light at its rack units;
  - field devices: UPS, precision air conditioning, PDU, temperature and humidity sensor, camera, door access, production-line PLC, solar inverter, energy meter, printer, access point.
  The overview has one card per site with object, rack and status counts.
- **Live status**:
  - devices, indicator lights and floor rings take the monitoring status colour; critical and offline items pulse;
  - hovering shows key metrics;
  - clicking a device or rack flies the camera to it and shows its details, the rack elevation and a "Trend" button on the right;
  - "Needs attention" lists every object with an alert.
- **3D and 2.5D**:
  - 3D is the default; you can rotate, pan and zoom;
  - 2.5D is an isometric plan, used automatically when the browser has no WebGL;
  - the three.js library used for 3D is served by this installation (about 200 KB compressed, downloaded only when 3D opens), so nothing is loaded from external sites.
- **Generate and edit** (administrators):
  - "Generate from groups" creates one site per group: servers, switches and firewalls go into racks; other devices are placed in the machine room, office, production or solar area by type;
  - "Edit layout" lets you drag racks, devices and areas, add or remove racks, areas and devices, mount objects at chosen rack units, and change the site size and group;
  - a layout with overlapping rack units cannot be saved.
- **Design with AI**:
  - "AI design" draws a new site from a description;
  - "AI redraw" redraws the current site.
  The layout is saved after an administrator approves it. External AI tools use `list_twins` / `get_twin` / `save_twin` / `generate_twins` with an AI access token.
- **Wall display and sharing**:
  - "Wall display" opens the site full screen with site status, zones and live alerts beside it; the 3D view turns slowly;
  - "Share" creates a link that opens without signing in, with the same options as big screens: password, expiry, rotation and colour scheme;
  - one link can combine big screens and sites.
- **Permissions**: read-only and group accounts see only their objects; sites without visible objects are hidden.

### 3.6 Tickets and on-call (1.4)

Operations → **Tickets & On-call**.

- **Tickets**: everyone can create tickets and add notes; the assignee, reporter, group administrators and administrators can change status, priority and assignee. P1–P4 set response and resolution targets (defaults P1 15 min / 4 h, P2 30 min / 8 h, P3 2 h / 1 day, P4 8 h / 3 days); overdue tickets are flagged.
- **On-call**: shifts with name, role, contact, start and end (blank = open-ended); people on duty appear on the big screens with the ticket they are working on. E-mail addresses in their contact details can be included in unacknowledged-alert escalation.
- **Integration & SLA** (administrators): SLA targets; tickets from alerts (levels and priorities; no duplicates; none during maintenance; untouched tickets resolve when the alert recovers); an inbound API token for service desks (`POST /api/ext/v1/tickets` with `external_id` upsert, `GET ?since=`, `GET/POST /api/ext/v1/tickets/<no or external_id>`, `GET/POST /api/ext/v1/oncall`); an outbound webhook with an optional HMAC-SHA256 signature (`X-Monitor-Signature`) — changes received through the API are not pushed back.

## 4. Management

### 4.1 Monitored objects (servers, network devices, generic devices and applications)

| Type | Enter | Preparation on the monitored side |
|---|---|---|
| Linux (SSH) | Address, port, account; enter the account password once and OpsPulse deploys its monitoring key (the password is not stored) | SSH open to the OpsPulse server; or add the displayed "Monitoring public key" to `authorized_keys` yourself |
| This server | Nothing | None |
| Windows | As for Linux | Enable OpenSSH Server and use a dedicated local administrator account ([installation](installation.md) 7.2) |
| Network device (SNMP) | Address, read-only community, vendor (H3C / Huawei / Cisco / Fortinet) | Enable SNMP v2c read-only, restricted to the OpsPulse IP ([installation](installation.md) 7.3) |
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
- **Timeout escalation**: off by default. When enabled, an alert left unacknowledged for the configured delay escalates once; recipients can include explicit addresses and e-mail addresses from current on-call contact details. Enable e-mail or webhook first.
- **Weekly availability report**: scheduled weekly; preview it or send one now.
- Platform settings that are not about alerts live on the "System settings" page (1.3.1): sign-in security (MFA policy, new-device notices), sign-in methods, web terminal, branding, licence, data retention, and links to the AI assistant settings and AI access. Buttons at the top jump to each block; sign-in security and the web terminal share the "Save sign-in security and terminal settings" button, the other blocks have their own.

### 4.8 Data retention and storage

| Data | Default |
|---|---|
| Samples | 30 days (up to 1 year); full detail kept 3 days, then trend values only; one sample per 10 minutes after 7 days |
| Hourly summaries (1.5) | 1 year (90 days – 3 years): average, peak and availability per hour |
| Daily summaries (1.5) | 5 years (1 – 10 years): average, peak and availability per day |
| Alert history and maintenance windows | 3 years (30 days – 10 years) |
| Audit log | 180 days (up to 10 years) |
| AI conversations | 90 days |
| Terminal recordings | 30 days, at most 500 MB in total |

Clean-up and summarising run hourly and space is returned to the disk overnight. When free disk space drops below 10 %, retention is shortened automatically (daily summaries are not affected). The page shows usage by data type and has "Clean up now".

The same section sets:
- **Default view**: the time range trend charts and the Analysis page open with (6 hours … 3 years, this month, this quarter, this year).
- **Quarters and years**: calendar year, or a financial year starting in a given month (July = Australian financial year, FY2026 = 07/2025 – 06/2026).

After upgrading to 1.5 the collector builds the hourly and daily summaries from the existing history by itself (up to 90 days per run, done within a few hours).

### 4.9 AI access (administrators)

Connect external AI assistants and operations tools that support MCP. Full details: [ai-integration.md](ai-integration.md).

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

### 4.13 Sign-in methods (administrators, 1.3)

The "Sign-in methods" block on the "System settings" page has five tabs:

| Tab | Contents |
|---|---|
| General | Site address (used for callback URLs; set it behind a reverse proxy or with several domain names); outbound proxy (when the server cannot reach Google / Apple / Microsoft directly); whether platform MFA is still required after an external / SAML sign-in (yes by default); automatic binding by e-mail (off by default) |
| External accounts | Google, Microsoft (personal), Microsoft 365 / Entra ID (work or school), Apple, WeChat (website QR sign-in), Alipay. Each one shows where to register the app, the callback URL to copy and the fields to fill in; "Test connectivity" checks that the server can reach the provider |
| Enterprise SSO (SAML) | For Entra ID, ADFS, Okta and others: enter the SP entity ID and ACS URL shown on the page at the IdP, then paste the IdP metadata XML (fills in the IdP entity ID, sign-in URL and certificate). Keep assertion signing on and assertion encryption off at the IdP. The button text can be customised |
| Domain accounts (AD / LDAP) | Domain controllers, connection (LDAPS 636 recommended / StartTLS / plain for labs only), enterprise root CA, base DN, read-only service account, login attribute; administrator / read-only groups (nested groups included) decide the role; optional automatic account creation for group members. Test with a user name (without a password it only looks the user up) |
| RADIUS | Primary and backup servers, shared secret, NAS identifier; answers must carry Message-Authenticator by default (BlastRADIUS protection). When the server asks for a code (Access-Challenge, e.g. FortiToken) the sign-in page shows a box for it; when RADIUS already checks a one-time code, the platform code can be skipped |

Rules:

- **External accounts only sign in to platform accounts they are bound to**; they never create accounts. Users bind them under "My settings → External accounts" (confirming their password or MFA again), or the administrator turns on automatic binding by e-mail, which applies to Google, Apple, SAML and Microsoft 365 with a fixed tenant only and needs an exact, unique match with the e-mail set under "Accounts". Personal Microsoft accounts, WeChat and Alipay provide no trusted e-mail and must be bound manually.
- **Domain and RADIUS sign-in is set per account**: "Accounts → Edit → Sign-in method", with an optional directory / RADIUS user name (blank = same as the user name). The directory or RADIUS server owns these passwords; the platform keeps none and cannot reset them. Changing the method signs the account out everywhere. With automatic creation on, members of the mapped groups get an account on their first domain sign-in.
- **MFA**: platform MFA is still required after an external, SAML, domain or RADIUS sign-in unless the administrator turns it off for that method; accounts that the policy requires to enrol must still enrol.
- Leavers or compromised accounts: disable the account under "Accounts" or use "Unbind external accounts"; disabling the user in AD blocks domain sign-in immediately.
- WeChat needs a verified "Website application" on the WeChat Open Platform; Alipay needs an Open Platform app with an RSA2 key; Apple needs a paid Apple Developer account and an https callback domain.
- Binding, unbinding, failed sign-ins, configuration changes and tests are all in the audit log; secrets are write-only and only shown as "set".

### 4.14 Accounts and audit log (administrators)

- Accounts: add, role, sign-in method (local password / domain / RADIUS), e-mail, enable / disable, reset password, reset MFA, unbind external accounts, delete.
- Audit log: every sign-in and administrative action (who, when, source IP, what); actions proposed by AI are marked. Filter by time, account, action and keyword on the server, and export CSV with a UTF-8 BOM. The export itself is audited with which filters were enabled and the row count, without recording the search keyword.

## 5. Troubleshooting

| Symptom | Action |
|---|---|
| Server shows offline | Read the error in the details: authentication rejected → redeploy the key; timeout → check security group / firewall; host key changed → confirm, then trust |
| No alert notifications | Alerts & notifications → test the channel; check whether the server has notifications off or is in a maintenance window |
| Security score dropped | Look for new findings in the asset details; a database update can reveal new vulnerabilities |
| Vulnerability scan fails with "out of memory" | Run Trivy on a scan node with more memory ([installation](installation.md) section 4, step 5) |
| Page looks wrong | Ctrl+F5 to force a refresh |
| External sign-in says the account is not bound | Sign in with user name and password, then bind it under "My settings → External accounts"; or ask the administrator to set your e-mail and turn on automatic binding |
| "Cannot connect to the identity provider" | The server cannot reach the provider: set the outbound proxy under "Sign-in methods → General" and use "Test connectivity" |
| redirect_uri mismatch after the callback | The callback URL registered at the provider differs from the one shown on the page; behind a reverse proxy, set the site address under "General" |
| Domain sign-in fails | Test the user name under "Sign-in methods → Domain accounts": not found → check the base DN and login attribute; "TLS handshake failed" → paste the enterprise root CA; "not in a group allowed" → add the user to a mapped group |
| "Exceeds the number allowed by your licence" | System settings → Licence shows used / limit; disable objects you no longer need or import a larger licence |
