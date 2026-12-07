# OpsPulse

**Server monitoring · Security · AI operations — self-hosted, in one small package.**

Developed by [Lyibai.com](https://lyibai.com).

**Product lines:** Standard 1.6 (`release/1.6`, up to ~200 objects) · Scale 1000 1.7 (`scale-1000`) · Scale 5000 2.0 (`scale-5000`) — see [docs/commercial](docs/commercial/README.md).

[中文说明](README.zh-CN.md)

OpsPulse is a self-hosted console for monitoring Linux / Windows servers, network devices and websites, finding security problems on them, and fixing them — by hand or through an AI assistant that works only with an administrator's confirmation.

The back end uses only the Python 3.6+ standard library and the front end has no build step, so OpsPulse runs on a 1–2 GB Linux server and installs with one command.

## Features

| Area | What you get |
|---|---|
| Monitoring | CPU, memory, disk, load, network, services and containers, ports, processes; 24-hour / 7-day / 30-day trends. Agentless over SSH (Linux, Windows OpenSSH), SNMP v2c (H3C, Huawei, Cisco, Fortinet), Ping / TCP / HTTP / DNS / NTP, Modbus TCP, Redfish, custom commands |
| Websites | Availability, status code, response time, keyword, certificate expiry |
| Big screens | Wall displays with 22 widgets, drag & drop editor, AI-designed layouts, five colour schemes (incl. Glacier Blue light glass) following your branding, fill any resolution, password-protected share links with rotation |
| Tickets & on-call | Built-in tickets with P1–P4 SLA, automatic tickets from alerts, on-call roster, inbound API and signed webhook for external ticket systems |
| Alerts | Thresholds with per-server overrides, maintenance windows, WeCom / DingTalk / Feishu / webhook / e-mail, weekly availability report |
| Security | Configuration baselines, Lynis deep audit, Trivy vulnerability scanning with CISA KEV flags, external exposure (ports, TLS, SSH algorithms, HTTP headers), security scores, "Plan fix / Accept risk" decisions with automatic re-checks, scheduling per group or server |
| AI assistant | Built-in chat on any OpenAI-compatible model: explains alerts, investigates with read-only commands, drafts templates, configures sign-in methods; every change needs confirmation; give the assistant a nickname (platform default plus per user); attach pictures and documents (PDF, Word, Excel, PowerPoint, logs) |
| AI integration | MCP (Streamable HTTP) and REST API with scoped tokens, plus a downloadable skill. External assistants (Claude, Cursor, OpenClaw, …) can report, manage, submit **batch vulnerability fixes** and **server operations** (install packages, manage services) that run after one administrator confirmation and produce a report with rollback commands |
| Operations | Web terminal with recording, chunked file upload to many servers, service control |
| Access control | Roles (administrator, group administrator, read-only), nested groups, MFA (TOTP) and passkeys, session management, full audit log |
| Sign-in methods | Local password; external accounts (Google, Microsoft personal, Microsoft 365 / Entra ID, Apple, WeChat, Alipay) bound to platform accounts, optionally by verified e-mail; enterprise SSO with SAML 2.0; Active Directory / LDAP (LDAPS / StartTLS, group-to-role mapping, automatic account creation); RADIUS (Message-Authenticator, challenge codes); platform MFA after each method is configurable; the AI assistant can set it up without ever seeing secrets |
| Data | SQLite, automatic retention and clean-up, disk-space guard; copy monitored objects between OpsPulse installations |
| Branding | White label: your name, logo, sign-in page text and notification tag; optional neutral sign-in page for internet-facing consoles |
| Interface | Dark and Light glass styles (per user, with an administrator default); Chinese and English, switchable in the console |

## Quick start

```bash
git clone https://github.com/lyibai/opspulse.git && cd opspulse
sudo bash deploy/install.sh --domain monitor.example.com --email admin@example.com
```

Upgrade later with `sudo bash deploy/install.sh --upgrade` (data kept, old code backed up, rollback command printed); a second independent copy on the same server: `--instance <name>`.

The installer detects the OS (RHEL family, Debian / Ubuntu), BT panel or distribution Nginx, firewalld / ufw and SELinux, issues a Let's Encrypt certificate, creates the systemd services and generates the first administrator password into `/etc/opspulse/initial-admin.txt` (never printed). Add `--dry-run` to preview.

Open `https://monitor.example.com`, sign in, enrol MFA and add your first server.

## Editions

| Edition | Servers / devices | Features |
|---|---|---|
| Free | 5 | All |
| Pro | Per licence | All |
| Enterprise | Per licence (up to unlimited) | All |

Websites are unlimited in every edition. A licence is a signed text file imported in the console; verification is offline. See [docs/en/licensing.md](docs/en/licensing.md).

## Documentation

| | English | 中文 |
|---|---|---|
| Installation, upgrade, rollback, backup, password reset | [docs/en/installation.md](docs/en/installation.md) | [docs/zh/installation.md](docs/zh/installation.md) |
| User guide | [docs/en/user-guide.md](docs/en/user-guide.md) | [docs/zh/user-guide.md](docs/zh/user-guide.md) |
| AI integration (MCP / REST / skill) | [docs/en/ai-integration.md](docs/en/ai-integration.md) | [docs/zh/ai-integration.md](docs/zh/ai-integration.md) |
| Licensing | [docs/en/licensing.md](docs/en/licensing.md) | [docs/zh/licensing.md](docs/zh/licensing.md) |
| Architecture and code guide | [docs/en/architecture.md](docs/en/architecture.md) | [docs/zh/architecture.md](docs/zh/architecture.md) |
| Changelog | [CHANGELOG.md](CHANGELOG.md) | |
| Security policy | [SECURITY.md](SECURITY.md) | |
| Tests | [tests/README.md](tests/README.md) | |

## Repository layout

```
webapp.py, collector.py     web service and metrics collector (two systemd services)
*.py                        modules: database, alerts, security, AI, agent API, licensing, …
static/                     front end (plain JavaScript; xterm.js is the only bundled library)
i18n/en.tsv                 English translations → tools/build_i18n.py → static/lang-en.js
deploy/install.sh           installer / upgrader / uninstaller
integrations/opspulse-skill skill package for AI assistants
tools/                      maintenance tools: password reset, MFA reset, config sync, licence tool, i18n build
tests/                      sandbox test suites
docs/                       documentation (en, zh)
```

## Requirements

Linux with systemd, Python 3.6+, 1 GB RAM (2 GB+ if Trivy runs on the same server). Monitored servers need only SSH; nothing is installed on them.

## Licence

OpsPulse is commercial, source-available software. The Free edition may be used at no cost within its limits; larger use requires a paid licence. See [LICENSE](LICENSE). Bundled xterm.js is MIT-licensed (`static/LICENSE-xterm*.txt`).

Commercial pack (editions, requirements, activation, support, privacy, security, upgrade): [docs/commercial](docs/commercial/README.md).

© 2026 Kai Fu (Lyibai.com). OpsPulse is developed by Lyibai.com.
