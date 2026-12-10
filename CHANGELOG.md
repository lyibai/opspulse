# Changelog

## 2.0.1 — 10/12/2026 (scale-5000 line)

- Includes everything in 1.6.2 of the Standard line (below): AI confirmation cards and "confirm once", installation-bound offline licences, digital twin display layouts, cloud resources, selectable security-scan engines, big screens in English.

## 2.0.0 — 07/12/2026 (scale-5000 line: 1,000 – 5,000 monitored objects)

- Collector nodes: a small service (`node.py`) at each site or network segment collects the objects assigned to it with the same collector code and uploads the results over HTTPS (gzip, batches of 2,000). When the central server cannot be reached the results stay in the node's spool (7 days / 300,000 results by default) and are uploaded in order later; several central URLs can be listed for failover. New SSH host keys are pinned on first contact and their fingerprints shown in the console. One-command install: `deploy/get.sh --node --central URL --token TOKEN` (or `deploy/install-node.sh`).
- System → Collector nodes: create (the token is shown once; only its hash is stored), renew the token, disable, delete (objects go back to the central server), assign whole groups, view each node's status, queued results, version and SSH public key. Each object can be collected by the central server or a node. Results for objects not assigned to a node are rejected.
- A node that stops reporting raises one "collector node offline" alert; its objects are not notified one by one and the overview says why.
- Read workers: `install.sh --readers N|auto` starts extra web processes for the read-only monitoring APIs (overview, history, trends, groups, digital twin, websites); Nginx sends those requests there (least connections, main process as backup); sign-in, the terminal, AI and every change stay on the main process.
- Incremental overview: the console asks only for the objects that changed since its last refresh (`/api/latest?since=`); shared answers are encoded and compressed once.
- Warm standby: `tools/standby.py push` sends a consistent online copy of the database (and the session signing key, monitor key and known hosts) to a second server every 5 minutes; `tools/standby.py promote` takes over there.
- Alert storms: one notification lists at most 40 alerts plus a summary line.
- The admin object list (with search) and the analysis table are paged (200 per page).
- Includes the 1.7.1 fix: a configuration change drops the shared overview cache before the answer is sent.
- Load test (`docs/loadtest/scale-2.0.0-5000.md`): 5,000 objects through 10 collector nodes with 2 read workers and 10 console users.

## 1.7.0 — 07/12/2026 (scale-1000 line: up to 1,000 monitored objects on one server)

- Collection scheduler: every object is collected on a long-lived worker pool and written as soon as its result arrives, so a slow or unreachable object no longer holds back the round, website checks, reports or alert notifications. The pool grows with the number of objects (about one worker per 20 objects, 8–96; `MONITOR_COLLECT_WORKERS` fixes it); an object still running is not started twice; objects that keep failing are tried every third round (always on "Collect now"); the timeout per object is `MONITOR_COLLECT_TIMEOUT` (default 120 s).
- Upstream objects: each server or device can name the switch, firewall or link it depends on. When the upstream object fails, the objects behind it still record their offline alert (marked "upstream … unreachable") but are not notified individually; if they are still down after the upstream recovers, they are notified then. Kept in configuration export / import.
- Faster console with many objects: the overview, the history of all objects and the analysis summary are computed once and shared by every user for a few seconds (filtered per user's groups) and refreshed after configuration changes. The overview history uses hourly summaries for its older part (about a tenth of the data). Overview tiles, table and trend thumbnails are paged (200 per page).
- Storage: after two hours one full snapshot per object and hour is kept (every trend value stays); about 5 GB for 1,000 objects at the default retention. `MONITOR_DETAIL_SAMPLE=300` keeps every snapshot as before.
- Load test tool `tools/loadtest.py` (simulated objects, throw-away database) with reports in `docs/loadtest/`: 1,000 objects pass — 95% of a round written in about 40 s, slowest console API p95 under 0.6 s with 10 users while collection writes.

## 1.6.2 — 10/12/2026 (Standard line, branch `release/1.6`)

- AI assistant: every one of the 21 platform-change actions shows a confirmation card with approve and reject; a test now checks that the page and the server list the same actions. Cards show summaries (canvas, racks, widgets, monitoring items) instead of raw arrays, and the English interface shows no Chinese on any card.
- "Confirm once": when approving a change, an administrator can choose "Confirm and remember similar changes" — for this sign-in, until midnight, or 1–30 days. A later request of the same kind on the same object (only the numbers differ) runs without asking; the transcript says "Applied under an earlier approval" and the audit log records which approval it relied on. Deletions, sign-in settings, high-risk changes, terminal commands and anything needing a password are never remembered; a failed or rejected change of the same kind ends the approval; another administrator never benefits from it. Remembered approvals are listed and can be revoked under AI assistant settings.
- Licences are bound to one installation, offline (no activation server): the licence page shows an activation request code (random installation ID, hashes of three machine factors, version, object count); the supplier signs a licence for it. One hardware change is tolerated; a larger change keeps the licence for 14 days with a warning; a copy on another installation is refused and runs as the Free edition. Subscription or perpetual licences (perpetual licences cover releases within their update period). "Release" gives a release code when moving server; revoked licence IDs are listed in a signed revocation list shipped with each release or imported on the licence page. "Licensed to <customer>" appears in the header, on the sign-in page and at the foot of reports and notifications. Licences from earlier releases keep working until they expire (shown as not bound). `tools/license_tool.py` gains `issue --request`, `release-check` and `revoke`.
- Sending a new message while changes wait for confirmation no longer rejects them silently. The page asks first; skipped changes are marked "Skipped" (not run) and the AI is told they did not happen. The stop button now only appears while the AI is working.
- Digital twin display layouts: data centre, production / energy, branch machine room and multi-cloud, rebuilt as full-page 3D views (three.js, light-glass and dark themes, Chinese / English) with rooms, racks, devices, KPIs, alarms and views driven by each site's layout data; devices link to monitored objects for live status and values. Eight designed demo sites. The console, big screens and share links show them full size; the AI assistant can create and change them (`save_twin` with `layout` and `spec`).
- Cloud resources (new page): accounts on Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure, Oracle Cloud or any HTTP API (template) — servers and databases, CPU / memory / network, monthly costs against a budget, expiry, idle servers, account health — polled in the background, each account isolated. Credentials are never stored: an account holds a reference to an environment variable, a credential file (mode 600) or the server's instance role. Start / stop / reboot always ask for confirmation; stop and reboot ask for the password or code every time, also through the AI assistant, and are never "remembered". Templates can be copied, edited or drafted by the AI assistant (marked AI-drafted, checked so they only call the provider's own API). Cloud alerts (CPU, budget, expiry, connection) use the normal notifications. The multi-cloud twin shows the polled inventory with live values.
- Security checks: the scan engines are selectable and the existing scheme stays the default — vulnerability scan Trivy, Grype or both (merged), deep audit Lynis, OpenSCAP or both, exposure built-in probe, Nmap or both. A tool that is not installed falls back to the default. See THIRD_PARTY_NOTICES.md.
- Big screens in English no longer show Chinese text.

## 1.6.1 — 07/12/2026 (Standard line, branch `release/1.6`)

- Commercial pack in `docs/commercial/`: editions and product lines, system requirements from load tests, ordering and activation, support policy, privacy and data handling, security overview, upgrade and rollback, deployment guide; licence agreement 1.1 (draft for legal review). Developer: Lyibai.com.
- One-command deployment per product line: `deploy/get.sh` downloads the line's code into a new folder and runs the installer (install, `--upgrade`, `--uninstall`, `--dry-run`, `--ref`).
- System → Licence shows the software version and the developer.
- Load test tool `tools/loadtest.py` and the 1.6 baseline reports (`docs/loadtest/`).

## 1.6.0 — 07/12/2026

- Digital twin: a 3D model of every site — machine rooms, offices, production and solar areas, racks with each device at its rack units, and field devices (UPS, precision air conditioning, PDUs, sensors, cameras, door access, PLCs, inverters, meters, printers, access points) — coloured by live monitoring status, with glowing status rings, pulsing critical items, hover metrics, click-to-fly details, rack elevations and trends. A 2.5D isometric view is used for editing and when WebGL is not available.
- Sites are generated from the groups in one click and edited by dragging (racks, devices, areas, rack units, site size); the built-in AI assistant can design or redraw a site (approved by an administrator), and external AI tools can use `list_twins`, `get_twin`, `save_twin` and `generate_twins`.
- Sites open as wall displays (status, zones, live alerts, slow auto-rotation) and can be shared like big screens, with password, expiry, rotation and colour scheme; one link can mix screens and sites.
- The sidebar item "Big screens" becomes "Digital twin", with "Digital twin" and "Big screens" as tabs.
- The 3D view uses three.js 0.187 (MIT), bundled locally (about 800 KB on disk, 200 KB compressed, downloaded only when the 3D view opens); nothing is loaded from external sites. See THIRD_PARTY_NOTICES.md.

## 1.5.0 — 07/12/2026

- Long-term trends: hourly summaries (kept 1 year by default, 90 days – 3 years) and daily summaries (5 years, 1 – 10 years) of every server, device and website — average, peak and availability. They are built by the collector every hour; after an upgrade the existing history is summarised automatically.
- Trend charts open any range: 6 hours to 3 years, this / last month, quarter or year, a chosen month, quarter or year, or custom dates. The resolution follows the range (raw, 10 minutes, hourly, daily), summarised ranges show the average and a dashed peak line, and the availability and alert counts of the period appear under the chart. Websites have response-time trends.
- Quarters and years follow a configurable financial year (e.g. July for Australia); the default range trend charts open with is configurable.
- New "Analysis" page: availability, average and peak CPU / memory / disk, load and alert counts of every server and website for any period, sortable, filterable by group, exportable as CSV; a row opens its trend for the same period. Scoped accounts see only their objects.
- Alert history has its own retention (default 3 years, up to 10); the audit log can be kept up to 10 years; the alert history page offers 1 and 3 years.
- Big-screen utilisation and traffic trends can show 7 days, 30 days, 90 days or 1 year.
- Sidebar groups fold: Overview stays open, the other groups open and close by clicking their title (remembered per browser); the group of the current page always opens; the command palette can expand or collapse all.
- The product no longer contains the showroom (demo) code: `MONITOR_DEMO` has no effect unless the separately distributed showroom add-on is installed.

## 1.4.1 — 06/12/2026

- Demo mode (`MONITOR_DEMO=1`) for public showroom installations: a simulated global company (about 80 servers, network devices, UPS, air conditioning, PDUs, printers, cameras, door controllers, production-line PLCs, solar inverters and meters across seven sites and the cloud), 30 days of history, alerts, tickets, follow-the-sun on-call, security findings and five big screens; the collector simulates instead of connecting, with daily load curves and incidents that start and recover.
- Visitor accounts (`MONITOR_DEMO_USERS`) can explore and change monitoring objects, thresholds, maintenance, groups, templates, screens, tickets and on-call, but cannot use the terminal, uploads, commands, notifications, integrations, accounts, sign-in, passwords, MFA, branding, the licence or the AI model; they cannot be locked out and see masked IP addresses.
- Big screens can be limited to one group and its sub-groups ("Data scope" in the editor), e.g. a site or factory screen; share links follow it.
- `tools/demo_reset.py` rebuilds the demo nightly while keeping the vendor's accounts and platform settings, and can install a licence.

## 1.4.0 — 06/12/2026

- Big screens ("IT Systems Operations Monitoring Center"): three built-in wall displays (Global overview, Resources & performance, Alert command) built from 22 widgets — KPI cards, traffic and utilisation trends, alert center, event stream, load heatmap, node map by group, service health matrix, top consumers, storage, object table, websites and certificates, ticket queue, incident timeline, tickets & SLA, on-call team, security posture, health radar and free text.
- Drag & drop editor on a 24-column grid (move, resize, keyboard shortcuts, undo); layouts can also be designed by the built-in AI assistant (proposals need approval) or by any external AI via a copyable JSON brief or the agent API (`list_screens`, `get_screen`, `save_screen`).
- Five colour schemes: Deep Space Cyan, Cyber Violet, Matrix Green, Warm Amber and the new Glacier Blue light-glass scheme. By default a screen follows Branding (logo, name, dark / light); title, subtitle, logo, scheme and accent colour can be set per screen.
- Screens scale to any window — 4K, 1080p, laptops, ultrawide and portrait — and fill it completely, in or out of full screen (press F).
- Share links `/s/…` open one or several screens without signing in: optional access password (remembered for 30 days, rate-limited), expiry, rotation and fixed scheme. Shared data follows the creating administrator's scope and leaves out collection errors, website addresses, ticket descriptions and (unless allowed) on-call phone numbers.
- Tickets: built-in ticket system with P1–P4 priorities, SLA response / resolution targets, activity timeline and permissions (reporter, assignee, group administrators, administrators); tickets can be created automatically from alerts (no duplicates, none during maintenance) and resolved when the alert recovers.
- On-call roster shown on the big screens, with the ticket each person is working on.
- External ticket systems: inbound REST API with its own token (`/api/ext/v1/tickets`, upsert by `external_id`, incremental sync, on-call roster sync) and an outbound webhook with HMAC-SHA256 signature; changes received through the API are not pushed back.

## 1.3.2 — 06/12/2026

- AI assistant attachments: paper-clip button, paste or drag and drop; pictures, PDF, Word, Excel, PowerPoint and text files (logs, configuration, CSV, JSON …), up to 5 per question and 10 MB each, uploaded in 600 KB pieces.
- Documents become text for the model (30,000 characters each); pictures are scaled to 1,600 px in the browser and sent as image parts when the model profile is marked "can view pictures", otherwise the assistant explains that it cannot see them.
- Attachments are kept and deleted with their chat; uploads not sent within a day are removed. Only the uploader can open their pictures.

## 1.3.1 — 06/12/2026

- Sidebar grouped by purpose: Overview, Monitoring, Operations, Access & security, Logs, System. Items and empty groups the account cannot use are hidden.
- "Servers" is renamed "Monitored objects", since it also holds network devices, generic devices and applications.
- New "System settings" page for platform-wide settings that were on "Alerts & notifications": sign-in security (MFA policy, new-device notices), sign-in methods, web terminal, branding, licence and data retention, plus links to the AI assistant settings and AI access. "Alerts & notifications" now holds thresholds, per-server overrides, channels and the weekly report only.

## 1.3.0 — 06/12/2026

- Sign-in methods: external accounts (Google, Microsoft personal, Microsoft 365 / Entra ID, Apple, WeChat website QR sign-in, Alipay) bound to platform accounts from "My settings", or automatically by a provider-verified e-mail; enterprise single sign-on with SAML 2.0; Active Directory / LDAP (LDAPS or StartTLS, private root CA, group-to-role mapping with nested groups, automatic account creation); RADIUS (PAP with Message-Authenticator, challenge codes such as FortiToken, primary / backup servers).
- Platform MFA still applies after any of these by default; it can be skipped per method. Domain and RADIUS accounts cannot change or reset their password in the console.
- Settings → "Sign-in methods" with set-up guidance, callback URLs, connectivity and directory / RADIUS tests; accounts get a sign-in method, directory name and e-mail; administrators can unbind external accounts.
- The AI assistant can inspect and propose sign-in settings; secrets are typed into the approval dialog and never reach the AI.
- The AI assistant can be given a nickname: a platform default and each user's own.
- Only the Python standard library is used (OAuth / OIDC, SAML signature checks, LDAP, RADIUS, ES256 and RSA2 signing).

## 1.2.3 — 05/12/2026

- Phones and tablets (both styles): lists such as servers, users, security assets, templates and sessions show as cards with the label on the left and the value next to it; empty cells are hidden and long addresses, keys and paths wrap instead of stretching the page.
- Dialogs fit the screen width on phones, with full-width buttons at the bottom.
- Section headers and button rows wrap on narrow screens.

## 1.2.2 — 05/12/2026

- AI assistant layout: chat header, a fixed input box that grows with the text, send / stop button inside the box, and typing is no longer cleared while an answer is refreshing.
- Phones: chat list in a slide-out drawer, Enter adds a line and the arrow sends, the bottom navigation hides while typing and the input stays above the keyboard.

## 1.2.1 — 05/12/2026

- Phones: a style switch button in the top bar (the sidebar button sits inside the "More" drawer on phones).
- Light glass on phones: opaque navigation drawer and a lighter backdrop.

## 1.2.0 — 05/12/2026

- Interface styles: Dark (default) and Light glass, with an engineering grid, gradient accents, monospaced figures and status glows.
- Each user picks a style under "My account" or with the sidebar button; the choice is saved on the account. Administrators set the platform default under "Branding".
- Database: new column `users.ui_theme`, migrated automatically.

## 1.1.0 — 05/12/2026

- Branding (white label): platform name, sidebar subtitle, sign-in page title / subtitle / notice, notification tag and logo, each with an optional English version.
- Redesigned sign-in page: two-panel layout with product overview; responsive on mobile.
- Neutral sign-in page option for consoles reachable from the internet: no product name or feature list, generic security mark.
- The platform name is only sent after sign-in; the public branding endpoint returns sign-in page fields only.
- `tools/password_reset.py`: reset a forgotten password on the server (interactive or one-time temporary password).
- Documentation: architecture and code guide (EN / 中文); upgrade from a release archive, rollback and password reset in the installation guide.

## 1.0.0 — 04/12/2026

First commercial release of OpsPulse.

- Monitoring of Linux / Windows servers (SSH), network devices (SNMP v2c), generic devices (Ping, TCP, HTTP, DNS, NTP, Modbus TCP, Redfish, commands) and websites, with alerts, maintenance windows and reports.
- Security checks: baselines, Lynis deep audit, Trivy vulnerability scanning with CISA KEV, external exposure, scores, decisions and automatic re-checks, scheduling.
- Built-in AI assistant on OpenAI-compatible models, with confirmation for every change.
- AI integration: MCP (Streamable HTTP) and REST API with scoped tokens, skill package, batch vulnerability fixes and server operations confirmed once by an administrator, with reports and rollback commands.
- Web terminal, file upload, roles and groups, MFA and passkeys, audit log, data retention, configuration sync between installations.
- Editions and licensing: Free (5 servers / devices), Pro and Enterprise with signed, offline-verified licence files.
- One-step installer for RHEL and Debian families, BT panel or distribution Nginx, Let's Encrypt, multiple instances per server.
- Chinese and English interface and documentation.
