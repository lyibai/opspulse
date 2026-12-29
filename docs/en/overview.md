# OpsPulse Overview

OpsPulse is a self-hosted operations monitoring platform: it monitors servers, network and facility devices, databases, cloud resources and websites, finds security problems and helps fix them, with a built-in AI assistant, big screens and a digital twin. Developer: [Lyibai.com](https://lyibai.com).

The server side uses only the Python 3.6+ standard library, the front end has no build step, monitored systems need no agent by default, and one command installs it. Current release 2.52.1, the same on all three product lines.

![Global operations screen](../images/en-screen-global.webp)

**Try it online**: Seoul <https://mdemo.sel.lyibai.com> (outside mainland China) and Guangzhou <https://mdemo.can.lyibai.com> (mainland China). The demo account and today's password are on the sign-in page; data is simulated and reset every night at 3:00.

## 0. Highlights

| Highlight | What it means |
|---|---|
| Agentless monitoring | SSH, SNMP, Redfish, Modbus and HTTP collection with nothing installed on monitored machines; a single-file agent when needed |
| Multi-cloud management | Seven public clouds and any HTTP API alongside your own machine rooms, with spend, budgets, expiry and idle resources on one page |
| AI-native | Inspection every 15 minutes with evidence and suggested actions; an AI agent that uses platform tools under your approval policy; automatic AI investigation of alerts; database lock and connection risk warnings; device baselines for network, firewall, VPN, website and camera |
| Big screens and digital twins | Built-in command-centre screens and AI-designed layouts; 3D / 2.5D machine rooms, racks and lines coloured by live status |
| Security scanning and fixes | Baselines, deep audits, vulnerability scanning (exploited-in-the-wild flagged), exposure and scores; AI fix plans run after approval and are re-checked |
| Information security | Self-hosted, no telemetry, offline licensing; MFA enforced; encrypted secrets; read-only collection; audited AI actions |

| | |
|---|---|
| ![Overview](../images/en-overview.webp) | ![Cloud](../images/en-cloud.webp) |
| ![Security checks](../images/en-security.webp) | ![Analysis](../images/en-analysis.webp) |
| ![Data centre digital twin](../images/en-screen-twin.webp) | ![AI assistant](../images/en-assistant.webp) |

## 1. Features

| Area | What you get |
|---|---|
| Servers | CPU, memory, disk, load, network, services and containers, ports, processes; Linux and Windows over SSH with no agent; choose the metrics and thresholds per object |
| Monitoring Agent | For servers that cannot open SSH or a read-only account: a single-file collector (Python 3.6+, standard library) for Linux, macOS, Windows, FreeBSD, OpenBSD, NetBSD, Solaris, illumos and AIX (AIX not yet tested on real hardware); on a Mac without Python it uses a standalone Python served by the platform. It pushes over HTTPS (failed reports spooled and resent; fallback addresses and an HTTP proxy let it report from the office network or the internet) or serves a read-only endpoint on port 9100 for the platform to pull. It discovers the OS, applications, services, containers, ports and databases with read-only probes; one-time enrolment tokens, hashed secrets, laptops and desktops are treated as endpoints that may sleep without raising alerts, and the host becomes a normal monitored object with the same alerts, trends, weekly reports and group permissions. Install online or offline, remove with one command. |
| Network and facility devices | SNMP v2c / v3 (switches, routers, firewalls, UPS, air conditioning, PDUs, printers), Redfish (server BMCs), Modbus TCP, Ping / TCP / HTTP / DNS / NTP, custom commands; read-only SNMP configured on network devices over SSH |
| Databases | 50 built-in templates: relational, Chinese databases, caches, document, wide-column, graph, search, analytics and warehouses, time series, vector databases; least-privilege configuration examples |
| Application discovery | After a host is added, databases, web servers, services and containers on it are found and offered as separate monitors |
| Cloud resources | Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure, Oracle Cloud and any HTTP API template: servers and databases, CPU / memory / network, monthly costs and budgets, expiry, idle resources; choose which resources are monitored; duplicates of manually added objects are detected |
| Websites | Availability, status code, response time, keyword, certificate expiry |
| Trends and analysis | Hourly and daily summaries kept for years, trend charts over any range (including financial-year quarters); analysis compared with the previous period, MTTR / MTTA, key findings and charts, one-click AI analysis |
| Alerts | Thresholds with per-object overrides, maintenance windows, upstream-device suppression, WeCom / DingTalk / Feishu / webhook / e-mail, weekly availability report |
| Tickets and on-call | Built-in tickets with P1–P4 SLA, automatic tickets from alerts, on-call roster, external ticket systems |
| Big screens | Drag-and-drop editor, AI-designed layouts, colour schemes, any resolution, password-protected share links with rotation; built-in cloud screen |
| Digital twin | 3D / 2.5D sites: rooms, racks and field devices coloured by live status; generated from groups in one click, edited by dragging, usable as screens and share links |
| Security | Configuration baselines, deep audit (Lynis / OpenSCAP), vulnerability scanning (Trivy / Grype, exploited-in-the-wild flags), external exposure, security scores, "Plan fix / Accept risk" with automatic re-checks |
| AI assistant | Any OpenAI-compatible model (more than ten providers built in, model list fetched from the provider): explains alerts, investigates with read-only commands, plans and calls platform tools to configure things; changes follow the administrators' confirmation policy (designated approvers, code or passkey), high-risk actions always need confirmation; "AI fill" on every settings page; pictures and documents as attachments |
| External AI access | MCP and REST with scoped tokens, plus a downloadable skill: external AI assistants can report, manage and submit batch vulnerability fixes and server operations that run after administrator confirmation |
| Operations | Web terminal with recording, chunked uploads to many servers, service control |
| Accounts and sign-in | Administrator / group administrator / read-only roles, nested groups; MFA (TOTP), passkeys, recovery codes; external accounts, SAML 2.0, AD / LDAP, RADIUS; full audit log |
| Secrets | Cloud keys, device passwords and communities are sealed at rest and never shown again |
| Branding | Your name, logo and sign-in text; optional neutral sign-in page |
| Interface | Dark and light glass styles; Chinese and English; phone layout |

## 2. Editions

| Edition | Monitored objects | Features |
|---|---|---|
| Open-source | up to 20 devices per installation | all |
| Professional | as licensed | all |
| Enterprise | as licensed (may be unlimited) | all |

Website checks are unlimited in every edition. Licences are activated offline and bound to one installation; see [Licensing](licensing.md). Prices: see [Pricing](pricing.md) or https://www.lyb-world.com/pricing/.

## 3. Product lines

| | Standard (`main`) | Scale 1000 (`scale-1000`) | Scale 5000 (`scale-5000`) |
|---|---|---|---|
| Objects | up to about 200 | up to 1,000 | 1,000–5,000, several sites |
| Collection | central rounds | central scheduler: results written as they arrive, automatic parallelism, back-off for failing objects | central scheduler plus collector nodes per site (local collection, HTTPS upload, buffering during outages) |
| Console | single process | shared cache, paged overview | + read workers behind Nginx, incremental refresh |
| Alert storms | maintenance windows | + upstream-device suppression | + collector-node outage suppression |
| High availability | — | — | warm standby (copied every 5 minutes, one-command takeover) |
| Recommended server | 2 vCPU, 2–4 GB | 4 vCPU, 8 GB, SSD | central 4–8 vCPU, 8–16 GB, SSD; collector node 2 vCPU 2 GB per ~1,000 objects |

All lines use the same licence, accounts and configuration format, and an installation can be upgraded in place to a larger line with all data kept.

## 4. Sizing and load tests

Load tests with `tools/loadtest.py`: simulated objects (50% Linux, 15% Windows, 15% SNMP, 20% facility devices), 3% slow and 1% timing out (120 s each), 10 console users while collection writes; 2-vCPU test machine.

| Version | Objects | One collection round (95% written) | Slowest console API p95 | Result |
|---|---|---|---|---|
| Standard 1.6 | 100 | 132 s | 1.3 s | pass |
| Standard 1.6 | 1,000 | 428 s (longer than the 5-minute interval) | 7.8 s | fail |
| Scale 1000 · 1.7 | 1,000 | 40 s | 0.59 s | pass |
| Scale 5000 · 2.0 | 5,000, central collection, 2 read workers | 135 s | 0.49 s | pass |
| Scale 5000 · 2.0 | 5,000, 10 collector nodes, 2 read workers | nodes upload every result in about 1.5 s | 0.47 s | pass |

| Line | Objects | CPU | RAM | Disk (database) |
|---|---|---|---|---|
| Standard | up to 50 | 2 vCPU | 2 GB | 20 GB (≈0.4 GB) |
| Standard | up to 200 | 2 vCPU | 4 GB | 40 GB (≈1.5 GB) |
| Scale 1000 | up to 500 | 4 vCPU | 8 GB | 40 GB (≈2.6 GB) |
| Scale 1000 | up to 1,000 | 4 vCPU | 8 GB | 60 GB (≈5.1 GB) |
| Scale 5000 | up to 2,500 | central 4 vCPU | 8 GB | 80 GB SSD |
| Scale 5000 | up to 5,000 | central 8 vCPU | 16 GB | 120 GB SSD (≈26 GB) |

- Database sizes at the default retention (5-minute samples 30 days, detail 3 days, hourly summaries 1 year, daily summaries 5 years); keep at least as much again free for backups and maintenance. Servers with many services or containers use more.
- SSD storage is recommended from 200 objects.
- Repeat the test on your own server (simulated objects and a throw-away database; nothing else is touched): `python3 tools/loadtest.py --servers 1000 --users 10 --duration 60 --out report.md`.

## 5. Requirements

| Item | Requirement |
|---|---|
| Operating system | Linux with systemd: RHEL / CentOS 7–9, Rocky, AlmaLinux, Oracle Linux, Anolis, Alibaba Cloud Linux, OpenCloudOS, TencentOS, Debian 10+, Ubuntu 18.04+ |
| Python | 3.6 or later, standard library only |
| Web server | Nginx (installed or reused by the installer; BT panel supported) |
| Certificate | Let's Encrypt (automatic), an existing certificate, or none |
| Ports | inbound 443 (80 for certificate issuing); the console listens on 127.0.0.1 only |
| Monitored servers | Linux: SSH; Windows: OpenSSH and PowerShell 5.1+ |
| Network devices | SNMP (UDP 161), optionally through a probe server |
| Internet | not needed for monitoring; used as configured for notifications, AI models, certificates and cloud monitoring |
| Browser | current Chrome, Edge, Firefox or Safari; the 3D digital twin needs WebGL (falls back to 2.5D) |

## 6. Documents

| Document | Contents |
|---|---|
| [Installation](installation.md) | one-command and offline installation, options, several installations, Scale 5000 nodes and standby, preparing monitored systems, troubleshooting, uninstall |
| [Upgrade, backup and recovery](upgrade.md) | upgrade paths, one-command upgrade, rollback, backup and migration, password recovery, certificates |
| [User guide](user-guide.md) | using the console |
| [AI integration](ai-integration.md) | external AI over MCP / REST / skill |
| [Licensing](licensing.md) | editions, ordering, activation, expiry, moving |
| [Security and privacy](security-privacy.md) | security controls, data handling |
| [Support](support.md) | scope, channels, supported versions |
| [Architecture](architecture.md) | components, data, interfaces, environment variables |
