# Architecture and Code Guide

Applies to OpsPulse 2.50.x (Standard, Scale 1000 and Scale 5000); version numbers in brackets show when a feature was added. For maintainers, integrators and anyone reviewing the code: what the parts are, what each file does, where data lives and how to change things safely.
Installation: [installation](installation.md) · Features: [user guide](user-guide.md) · AI integration: [AI integration](ai-integration.md) · Licensing: [licensing](licensing.md).

## 1. Overview

```
Browser / phone / external AI assistant (MCP, REST)
   │ HTTPS 443 (Let's Encrypt)
   ▼
Nginx (BT panel or distribution) ── reverse proxy ──▶ 127.0.0.1:8899 (8900+ for --instance)
                                          │
                              webapp.py (web service, threaded)
                              · sign-in, sessions, MFA, passkeys, permissions
                              · every /api endpoint, MCP (/mcp), static files
                              · web terminal (WebSocket), file upload, AI assistant
                              · watchdog: notifies if the collector stops producing for 15 minutes
                                          │ read / write
                                          ▼
                              monitor.db (SQLite, WAL)
                                          ▲ server list in, snapshots / alerts / security results out
                              collector.py (every 5 minutes, up to 8 targets in parallel)
                              · SSH / local / SNMP / generic probes → snapshots
                              · alert evaluation and notifications, website checks, security scheduling, retention
                                          │ SSH (dedicated key, StrictHostKeyChecking=yes)
                                          ▼
                              Monitored Linux / Windows servers, network devices, websites
```

- Two systemd services, `opspulse-webapp` and `opspulse-collector` (`opspulse-<name>-…` with `--instance`). They share only the database and can be restarted independently.
- Nothing is installed on monitored systems: Linux is read with POSIX shell commands, Windows with OpenSSH + PowerShell, network devices with read-only SNMP v2c.
- Compatibility baseline: Python 3.6, SQLite 3.7, OpenSSH 7.4, systemd 219 (CentOS 7). Standard library only, checked with `vermin -t=3.6-`; `scan_node.py` runs on 3.5.

## 2. Files

All `.py` files must stay in the root of the install folder (they import each other directly).

| File | Role |
|---|---|
| `webapp.py` | Web service entry point: routing (`route_get` / `route_post` / `admin_post` …), HMAC session cookie (12 h), CSRF check (`X-Requested-With: monitor`), sign-in throttling, permission and group scope, static files and gzip, terminal WebSocket, watchdog |
| `collector.py` | Collector entry point: each cycle reads enabled objects (capped by the licence) → collects in parallel → writes `snapshots` → alerts, website checks, security scheduling, retention |
| `monitor_db.py` | Schema and migrations (`init_db`), `meta` key/value store, PBKDF2 password hashing, form validation, SSH execution and host keys, audit log, `VERSION` |
| `licensing.py` | Licence parsing and RSA signature verification (public key only), edition limits, `can_add` / `allowed` |
| `branding.py` | Branding: name, subtitles, sign-in page text, neutral sign-in option, notification tag, logo |
| `aifiles.py` | AI assistant attachments (1.3.2): chunked upload (600 KB pieces, under Nginx's default body limit), picture detection by content, text / Word / Excel / PowerPoint without an XML parser (no entity attacks, zip-bomb guard) / PDF (pdftotext when present), clean-up |
| `screens.py` | Big screens (1.4): widget catalogue (22 types), built-in screens, layout validation (24-column grid, bounds, overlap), screens and share links, one data call per screen (`collect()`, viewer scope, 10 s cache; shared data without collection errors, website addresses, ticket descriptions and on-call phones) |
| `tickets.py` | Tickets and on-call (1.4): tickets (numbers, status flow, SLA targets, activity), on-call shifts, tickets from alerts and auto-resolve (called by `alerts.run_notifications`), inbound API token (SHA-256 only, 120 calls / min), outbound webhook (HMAC-SHA256, no echo of API changes) |
| `sso.py` | External account sign-in (1.3): authorisation-code flows for Google, Microsoft personal, Microsoft 365 / Entra ID, Apple, WeChat and Alipay; binding and e-mail binding; one-time state and tickets; Apple ES256 client secret and Alipay RSA2 signing in the standard library |
| `saml.py` | SAML 2.0 service provider (1.3): AuthnRequest, IdP metadata, exclusive XML canonicalisation and signature verification, wrapping protection, audience / recipient / request ID / validity / replay checks |
| `ldapauth.py` | AD / LDAP sign-in (1.3): minimal LDAPv3 client (LDAPS, StartTLS, simple bind, search, nested groups), filters built as BER so names cannot inject syntax, group-to-role mapping and automatic accounts |
| `radius.py` | RADIUS sign-in (1.3): PAP, Message-Authenticator (BlastRADIUS), response authenticator, Access-Challenge, primary / backup servers |
| `alerts.py` | Thresholds, alert state and de-duplication, recovery notices, delivery (WeCom / DingTalk / Feishu / webhook / e-mail) |
| `history.py` / `reports.py` / `sites.py` | Alert history and maintenance windows / weekly availability report / website and certificate checks |
| `services.py` | Service and container actions with a protected-service list |
| `terminal.py` | Web terminal: full (administrators) and read-only allow-listed shell, recordings, source IP limits |
| `uploads.py` | Chunked uploads, SHA-256 verification, backup before overwrite |
| `groups.py` | Nested groups, members and management scope |
| `snmp_poll.py` / `snmp_probe.py` | SNMP collection and generic probes (Ping, TCP, HTTP, DNS, NTP, Modbus TCP, Redfish, commands) |
| `db_poll.py` / `dbtemplates.py` | Database monitoring (1.6.7): native MySQL / PostgreSQL / Redis / Memcached clients (sent to the probe with the poller over stdin), built-in templates and configuration examples for 50 engines |
| `appdiscover.py` | Databases and applications found on a newly added host (listening ports, services, containers) |
| `netcli.py` | Read-only SNMP configured over SSH with the device administrator account (previewed, confirmed, password not stored) |
| `baseline.py` / `secscan.py` / `secsched.py` / `scan_node.py` | Configuration baselines and OS lifecycle / Lynis, Trivy, exposure scans / scan scheduling / Trivy runner on a scan node |
| `storage.py` | Retention, down-sampling, clean-up, disk guard |
| `twin.py` | Digital twin (1.6): site layouts (areas, rack units, field devices), device kinds, automatic layout from groups, live status, sites as screens and share links |
| `static/twin.js`, `twin-core.js`, `twin3d.js`, `three-bundle.js` | Digital twin page, 2.5D drawing and editor, 3D view (three.js bundled locally, see THIRD_PARTY_NOTICES.md) |
| `rollup.py` | Long-term trends (1.5): hourly / daily summaries (build, backfill, purge), reads at a resolution picked for the span, period summaries |
| `ai.py` | Built-in AI assistant: OpenAI-compatible API, tool calls, read-only commands, changes that need confirmation |
| `agentapi.py` | External AI access: tokens, MCP / REST tools, fix and operations requests (confirmation, execution, reports) |
| `configsync.py` | Export / import of monitored objects between installations (no secrets) |
| `mfa.py` / `qr.py` / `webauthn.py` | TOTP and recovery codes, QR codes, passkeys |
| `static/` | Front end in plain JavaScript (no build step): `index.html`, `app.js` (core, routing, overview, sign-in, branding), `admin.js` (administration pages, licence, branding), `devices.js`, `groups.js`, `security.js`, `terminal.js`, `ai.js`, `upload.js`, `agent.js`, `i18n.js`, `style.css` (dark, base styles), `theme-light.css` (Light glass, applied only under `<html data-theme="light">`, colours and effects only), `theme-boot.js` (applies the last style before the page renders); bundled xterm.js (MIT) |
| `i18n/en.tsv` | English dictionary source (`中文 => English`, `%s` / `%d` patterns) → `tools/build_i18n.py` → `static/lang-en.js` |
| `tools/` | `build_i18n.py`, `mfa_reset.py`, `password_reset.py`, `config_sync.py` |
| `deploy/install.sh` | Install / upgrade / certificate / uninstall / `--instance` |
| `integrations/opspulse-skill/` | Skill for AI assistants: `SKILL.md`, `references/tools.md`, `scripts/monitor.py` (CLI client), `scripts/mcp_stdio.py` (stdio bridge) |

## 3. Data

### 3.1 Files

| Location | Content | Back up |
|---|---|---|
| `<install folder>/monitor.db` (+ `-wal`, `-shm`) | All data, including the licence and branding | Yes |
| `<install folder>/secret.key` | Session signing key (600); if lost, everyone signs in again | Recommended |
| `vault.key` next to the database (or `MONITOR_VAULT_KEY`) | Master key of the secret vault (1.6.3+, 600): cloud keys, AI / notification / ticket-integration / SSO / LDAP / RADIUS secrets, SNMP communities and device passwords in the database are sealed with it; **if lost, those secrets must be entered again** | **Yes, always together with `monitor.db`** |
| `/etc/opspulse/monitor.env` | Environment (ports, key paths); the initial password is removed after the first administrator is created | Yes |
| `/etc/opspulse/ssl/` | Certificates | Can be reissued |
| `/root/.ssh/opspulse_ed25519*` | Monitoring SSH key | Yes (otherwise redeploy the public key to every server) |
| `/root/.ssh/known_hosts` | Host keys of monitored servers | Recommended |
| `<install folder>/term_logs/`, `logs/`, `backups/`, `sectools/` | Terminal recordings, logs, upgrade backups, security tools | Optional |

### 3.2 Tables

| Table | Content |
|---|---|
| `servers`, `templates`, `known_devices` | Monitored objects, monitoring templates, device detection cache |
| `snapshots` | Collected data (detail → down-sampled → removed, see `storage.py`) |
| `twin_sites` | Digital twin sites (1.6): name, order, layout JSON |
| `rollups` | Hourly / daily summaries (1.5): samples, successes, average and peak per metric for servers and websites |
| `alert_state`, `alert_events`, `maintenance` | Current alerts, history, maintenance windows |
| `sites`, `site_checks` | Websites and results |
| `users`, `sessions`, `webauthn_credentials` | Accounts (PBKDF2; 1.3 adds `email`, `auth_source` local / ldap / radius, `ext_name`, `ai_name`), sessions, passkeys |
| `user_identities` | External accounts bound to platform accounts (1.3): provider + subject → account, e-mail, last used |
| `groups`, `group_members` | Groups and members |
| `sec_state`, `sec_history` | Security results and history |
| `ai_chats`, `ai_actions` | AI conversations and pending AI actions |
| `screens`, `screen_shares` | Big-screen layouts (JSON) and share links (address token, password hash, expiry, rotation, scheme, creator) (1.4) |
| `tickets`, `ticket_events`, `oncall` | Tickets, activity, on-call shifts (1.4); integration settings in `meta` key `tickets` |
| `api_tokens`, `fix_requests` | AI access tokens (SHA-256 only), fix / operations requests and reports |
| `uploads`, `upload_targets` | File uploads |
| `audit_log` | Audit log (180 days) |
| `meta` | Settings: `settings` (thresholds, notifications), `security`, `storage`, `branding`, `license`, `sso`, `ldap`, `radius`, AI settings … |

`init_db()` creates tables with `CREATE TABLE IF NOT EXISTS` and adds missing columns, so upgrades migrate automatically.

## 4. Endpoints

| Class | Paths | Authentication |
|---|---|---|
| Public | `/screen/<id>`, `/s/<token>` (big-screen page shell, no data) | None |
| Share links | `/api/share/<token>`, `/data`, `/unlock` | Address token; with a password an HMAC-signed unlock cookie (30 days, tied to the password), 5 failures lock for 15 minutes |
| External ticket system | `/api/ext/v1/tickets*`, `/api/ext/v1/oncall` | `Authorization: Bearer tkt_…`, no cookies |
| Public | `/`, `/static/*`, `/api/version`, `/api/branding` (sign-in page fields and logo only) | None |
| Sign-in | `/api/login`, `/api/login/*` (MFA, passkeys), `/api/session` | Partly |
| Signed in | `/api/*` (overview, history, AI assistant, own settings …) | Session cookie + `X-Requested-With` |
| Administration | `/api/admin/*` (including `/api/admin/license`, `/api/admin/branding`) | Administrator (group administrators only within their groups) |
| AI access | `/mcp`, `/api/agent/v1/*` | `Authorization: Bearer opk_…`; no cookies; cross-origin requests refused |
| Terminal | `/api/terminal/ws` | Session + re-authentication; Nginx must forward Upgrade |

Request bodies are limited to 64 KB (branding and big-screen layouts 320 KB; AI access about 1.9 MB for configuration import; file uploads use the chunked endpoint).

## 5. Security design

- Sessions: HMAC-signed cookie (Secure, HttpOnly, SameSite=Strict); changing a password or disabling an account increments `session_ver`, which invalidates old sessions.
- Sign-in throttling: 5 failures within 15 minutes for one account or IP lock it for 15 minutes (the IP comes from Nginx's `X-Real-IP`).
- Strict CSP (`script-src 'self'`, `img-src 'self' data:`), `X-Frame-Options: DENY`.
- Write actions require re-authentication (not repeated within 10 minutes). Changes proposed by the built-in or external AI run only after an administrator confirms them; everything is audited.
- The platform name is sent only after sign-in; the optional neutral sign-in page hides the product entirely.
- SSH uses only the dedicated key with strict host-key checking; passwords typed to deploy the key are never stored.
- Licences are verified offline with the embedded public key; nothing is sent to the vendor.

## 6. Front-end conventions

- No framework and no build: edit `static/*.js` and reload. Do not add third-party front-end dependencies.
- Interface text is written in Chinese; `i18n.js` replaces it with English in the page. After adding text, add a line to `i18n/en.tsv` and run `python3 tools/build_i18n.py`. Mark content that must not be translated (server names, logs, custom branding) with `data-i18n-skip`.
- Administration pages register as `M.views.<route> = {enter(el){…}}`; routes are in `ROUTES` in `app.js`.

## 7. Development and release

1. Branch from `main`, change code, add tests, update docs, `CHANGELOG.md` and `VERSION` in `monitor_db.py`.
2. Run the relevant suites in a sandbox ([tests/README.md](../../tests/README.md)).
3. Update each product-line branch and tag the release; `deploy/package.sh` builds the offline release package. Customers upgrade with the one-command script and `--upgrade` ([upgrade](upgrade.md)).

Never commit passwords, tokens, private keys or the vendor licence key.

## 8. Environment variables

Written to `/etc/opspulse/monitor.env` by the installer; normally left as is.

| Variable | Default | Meaning |
|---|---|---|
| `MONITOR_PORT` / `MONITOR_BIND` | 8899 / 127.0.0.1 | Listening port and address |
| `MONITOR_DB` | `<install folder>/monitor.db` | Database path |
| `MONITOR_KEY` / `MONITOR_KNOWN_HOSTS` | `/root/.ssh/opspulse_ed25519` / `/root/.ssh/known_hosts` | Monitoring key and host key file |
| `MONITOR_USER` / `MONITOR_PASS` | — | Used only when there are no accounts, to create the first administrator |
| `MONITOR_SECRET` | generated `secret.key` | Session signing key |
| `MONITOR_TRUST_LOCAL_IP` | unset | Set to 1 to throttle by IP even when the real client IP is not visible (rarely needed) |
| `MONITOR_SECTOOLS` | `<install folder>/sectools` | Lynis / Trivy folder |
| `MONITOR_TERM_LOGS` / `MONITOR_TERM_KNOWN_HOSTS` | `term_logs/` / `known_hosts.terminal` | Terminal recordings; host keys for quick connections |
| `MONITOR_UPLOAD_MAX_MB` | 2048 | Maximum size of one uploaded file |
| `MONITOR_TMP` | system temp | Temporary files |
| `MONITOR_SSH` / `MONITOR_SSH_KEYGEN` | `/usr/bin/ssh` / `/usr/bin/ssh-keygen` | SSH binaries |
