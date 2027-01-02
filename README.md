# OpsPulse

**One console for every server, every cloud and every machine room, with an AI that shares the on-call shift.**

A self-hosted, AI-native operations monitoring platform: servers, network and facility devices, databases, multi-cloud resources and websites in one place, with built-in security scanning, an AI assistant and AI agent, wall-screen dashboards and 3D digital twins. Nothing needs to be installed on monitored machines by default, deployment is one command, and your data stays on your own server.

Developed by [Lyibai.com](https://lyibai.com) · [中文](README.zh-CN.md) · Current release 2.52.9

![Global operations screen](docs/images/en-screen-global.webp)

## Try it before you decide

Two live demo sites with the same content. Open whichever is closer; no sign-up needed:

| Demo | Address | Best for |
|---|---|---|
| Seoul | <https://mdemo.sel.lyibai.com> | Outside mainland China |
| Guangzhou | <https://mdemo.can.lyibai.com> | Mainland China |

- The demo account and today's password are shown on the sign-in page (switch to English with the **EN** button);
- 85 simulated objects across 8 sites, 30 days of history and 3 years of summaries: servers, switches and firewalls, UPS and precision cooling, more than ten database engines and several public clouds;
- Everything is simulated, and changes made with the demo account are cleared every night at 3:00 (server time), so feel free to click around and change things.

A suggested tour: **Overview → AI Ops → Digital twin → Big screens → Cloud → Security checks → the "✦ AI" button at the bottom right**.

## Why it is worth a look

| | |
|---|---|
| **Monitoring without agents** | Collects over SSH, SNMP, Redfish, Modbus and HTTP, so nothing is installed on monitored servers and devices; a single-file agent is available for machines where SSH is not an option |
| **Multi-cloud and on-premises together** | Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure, Oracle Cloud and any HTTP API sit in the same lists and on the same screens as your own machine rooms |
| **AI-native, not just a chat box** | The platform inspects itself every 15 minutes and reports evidence, likely causes and suggested actions; the AI agent plans and uses platform tools to configure and troubleshoot, with changes confirmed by you first |
| **Big screens and digital twins out of the box** | Several command-centre screens are included, and 3D / 2.5D twins of machine rooms, racks and production lines are coloured by live status; one link puts them on a video wall |
| **From security scan to fix** | Configuration baselines, vulnerability scanning (exploited-in-the-wild flagged), external exposure and a security score; the AI drafts a fix plan, runs it once approved and re-checks afterwards |
| **Accurate, fast and light** | Collection every 30 seconds to 15 minutes, CPU averaged across the interval, alerts only after sustained breaches; the back end uses the Python standard library only and runs on 2 cores and 2 GB |

## The whole picture on one screen

The first screen after signing in shows everything: objects online, active alerts, resource levels and a live card for every server. It works just as well on a phone, so alerts can be handled on the way in.

![Overview](docs/images/en-overview.webp)

<p align="center"><img src="docs/images/en-mobile.webp" alt="Overview on a phone" width="300"></p>

- 72-hour charts keep both the average and the peak, so spikes are not lost when zoomed out;
- Alerts can require N consecutive breaches and a recovery margin, which cuts noise from short spikes;
- Disk-full forecasts and baseline-deviation detection find unusual rises before a threshold is reached; short-term surge detection flags CPU, memory or disk usage that jumps within tens of minutes, including on newly added servers;
- Analysis covers any period (including financial-year quarters) and compares it with the previous period of the same length: availability, alerts, mean time to recover and to acknowledge (MTTR / MTTA), availability distribution, alert trend, resource distribution and top peaks, and groups. Key findings are listed by fixed rules (availability below target, high peaks, disks filling up, clear rises, slower websites, frequent alerts, idle resources to downsize). One click hands the same data to AI for an analysis report; details export to CSV.

![Analysis](docs/images/en-analysis.webp)

## Full visibility, no agents required

Many monitoring tools start by asking for a client on every machine. OpsPulse does the opposite: **install nothing unless you have to**.

- Linux and Windows servers: CPU, memory, disks, load, network, services, containers, ports and processes over SSH, with read-only commands, a dedicated key and a pinned host fingerprint per target;
- Network and facility devices: SNMP v2c / v3 (switches, routers, firewalls, UPS, cooling, PDUs, printers), Redfish (server BMCs) and Modbus TCP;
- Databases: 50 built-in templates covering relational, cache, document, time-series, search and vector databases, with least-privilege account examples;
- Websites and certificates: availability, status codes, response time, keywords and certificate expiry;
- After a host is added, the databases, web services and containers running on it are discovered and offered for monitoring;
- Enter a subnet and the network scan identifies servers, network devices and printers, then adds them in bulk without an agent, with an agent or over SNMP.

Where SSH is not an option, the optional agent is a single file using the Python 3.6+ standard library, runs on Linux, Windows, macOS, BSD and Solaris, and buffers data locally while offline. For older Windows releases and Windows 10 hosts without Python, a pure PowerShell 3.0+ lite agent (`-Lite`, push only) collects core host metrics. With fallback reporting addresses, a MacBook taken out of the office keeps reporting through a public entry point, and a closed lid does not raise alerts.

![Monitored objects](docs/images/en-servers.webp)

## Multi-cloud management: every cloud in one console

Every new cloud account usually means another console to watch. OpsPulse **treats a cloud as just another group, shown next to your machine rooms**:

- Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure and Oracle Cloud, plus a template for any HTTP API;
- CPU, memory and network for cloud servers and databases, de-duplicated against objects added by hand;
- Monthly spend and budgets, resources expiring within 30 days and resources that have been almost idle for 24 hours, all on one page;
- Choose which accounts, regions and resource types to monitor; read-only access keys are stored encrypted and never shown again;
- A built-in cloud screen puts spend trends, provider share and a load heat map on the wall.

![Cloud resources](docs/images/en-cloud.webp)

![Cloud screen](docs/images/en-screen-cloud.webp)

## AI-native: AI across detection, diagnosis, action and verification

**AI assistant**: works with any OpenAI-compatible model (more than ten providers built in, local models too). Ask why an alert fired, have it troubleshoot with read-only commands or fill in a settings page for you. Attach screenshots, PDF, Word, Excel and logs, speak your question and have answers read aloud. The "✦ AI" button on every page knows which page you are on.

![AI assistant drawer](docs/images/en-assistant.webp)

**AI agent**: give it a task and it lists a plan, then works through it with platform tools: queries, adding monitors, adjusting thresholds, running commands. Changes follow the approval policy you set (named approvers, a one-time code or a passkey), high-risk actions always need a person to confirm, and every step is written to the audit log.

**AI Ops**: by default the platform inspects everything every 15 minutes. Each finding carries evidence, likely causes, suggested actions and a confidence level; new critical findings send a notification and can be handed to the AI for read-only analysis. With automatic alert investigation turned on, the AI looks at the scene as soon as an alert fires and sends its conclusion with the notification.

The inspection also compares database lock waits, deadlocks, long transactions and connection usage with the same hour on previous days and warns before the connection limit is reached; administrators can open the lock chain of a MySQL or PostgreSQL instance (who blocks whom), with KILL only suggested. Device baselines cover network devices, firewalls, VPN, websites and cameras, and can follow the monitored devices automatically or be switched on and off by hand.

**External AI access**: MCP, a REST API and a downloadable skill let the AI assistant you already use produce reports, handle routine administration and submit batch vulnerability fixes or change requests, which run after an administrator confirms them.

## Big screens and 3D digital twins

No need to commission a dashboard project. Global command, overview, resources and performance, cloud and alert command screens are included; edit them by dragging, or let the AI design a layout from your own inventory. Screens fill any resolution, and share links can carry a password, an expiry date and a playlist of screens.

![Overview screen](docs/images/en-screen-overview.webp)

![Alert command screen](docs/images/en-screen-command.webp)

Digital twins rebuild machine rooms, racks and production lines as 3D / 2.5D scenes coloured by live status: which rack row has warm inlet air, which UPS battery needs testing, which line is changing over. Generate a site from a group in one step and edit it by dragging; browsers without WebGL fall back to 2.5D.

![Data centre digital twin](docs/images/en-screen-twin.webp)

![Production line digital twin](docs/images/en-screen-twin-luoyang.webp)

## Security scanning and AI-assisted maintenance

The monitoring platform already knows every machine you have, so security checks come naturally:

- **Configuration baselines**: SSH sign-in settings, firewall, risky open ports and operating systems past end of life, for Linux, Windows and network devices, checked daily and read-only;
- **Deep audits**: Lynis / OpenSCAP;
- **Vulnerability scanning**: Trivy / Grype, with vulnerabilities known to be exploited in the wild flagged so the dangerous few come first;
- **External exposure**: which ports and services can be reached from outside;
- **Security score and trend**: every machine and group has a score, and a falling score becomes an AI Ops finding;
- **Closing the loop**: each issue can be planned for a fix or accepted as a risk (with who, when and why recorded); the AI drafts a fix plan, it runs after an administrator approves it, and the issue is re-checked afterwards.

![Security checks](docs/images/en-security.webp)

## Other capabilities for running operations

- **Logs and traces**: logs from applications and agents, searchable by source, level and keyword with keyword alerts; OpenTelemetry ingestion (OTLP/HTTP, optional gRPC) with error rate, P95 / P99, slow operations and a dependency map; logs and traces link through `trace_id`;
- **SLO and error budget**: target availability per object with remaining budget and burn rate;
- **Tickets, on-call and approvals**: P1–P4 with SLAs, tickets from alerts, on-call rota; changes proposed by AI and external agents wait under "Pending approval", with a searchable, exportable decision history;
- **Configuration as code and reports**: export monitored objects, thresholds, notifications, big screens and more as JSON (no secrets) and preview differences before import; scheduled custom reports as CSV / PDF;
- **Restore drills and high availability**: verify in an isolated folder that a backup restores, with a report; multiple web replicas and active / standby collectors with automatic takeover;
- **Multi-tenancy and provisioning**: tenants isolate objects, accounts, alerts and reports with quotas; SCIM 2.0 syncs accounts and groups from your IdP.

See the [user guide](docs/en/user-guide.md) for each feature.

## Your data stays in your hands

An operations platform holds the keys to every server, so security comes first:

- **Self-hosted**: monitoring data, accounts and settings stay on your own server and the vendor cannot reach them; no telemetry, usage statistics or advertising, and licences are verified offline;
- **Minimal exposure**: the console listens on localhost behind Nginx HTTPS, and no inbound port other than 443 (80 while a certificate is issued) is opened; front-end assets ship with the product and nothing loads from third-party sites;
- **Sign-in**: two-factor authentication (TOTP) is required for every account by default, with passkeys, recovery codes and SAML / OIDC, AD / LDAP and RADIUS; failed sign-ins are rate-limited and new devices trigger an alert;
- **Secrets**: cloud keys, device passwords, SNMP communities and tokens are encrypted with a 256-bit master key, shown only as "saved", and left out of configuration exports;
- **Read-only collection**: a dedicated SSH key, a pinned host fingerprint per machine, and the password typed when deploying the public key is never stored;
- **AI with limits**: read-only queries run automatically, changes follow the approval policy, high-risk actions always need confirmation, keys pasted into a chat are replaced with placeholders before anything reaches the model, and every AI action is audited;
- **Auditable**: sign-ins, configuration changes, AI and external access are logged (180 days by default, up to 10 years), and terminal sessions can be recorded.

Details: [Security and privacy](docs/en/security-privacy.md).

## Deploy in a few minutes

Point a domain at a Linux server with systemd (RHEL / CentOS 7–9, Rocky, AlmaLinux, Debian, Ubuntu, Anolis, Alibaba Cloud Linux, OpenCloudOS, TencentOS and others) and run:

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

Enter the domain and an e-mail address when asked. The installer installs what it needs, configures Nginx (BT panel supported), requests a Let's Encrypt certificate and starts the services. Then open `https://<your domain>` and sign in with the initial password in `/etc/opspulse/initial-admin.txt`, binding two-factor authentication on first sign-in.

```bash
# With parameters; add --line 1000 / 5000 for the larger product lines
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com

# Upgrade: keeps the installed product line, backs up the code first, one command to roll back
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade
```

Add `--dry-run` to preview or `--uninstall` to remove; use an offline release package (`--package`) when the server cannot reach GitHub. See [Installation](docs/en/installation.md) and [Upgrade, backup and recovery](docs/en/upgrade.md).

## Product lines and editions

| Product line | Branch | Scale | Highlights |
|---|---|---|---|
| Standard | `main` | Up to about 200 objects | Round-based collection; 2 cores and 2–4 GB |
| Scale 1000 | `scale-1000` | Up to 1,000 | Scheduler writes results as they arrive, adaptive concurrency, back-off, shared cache |
| Scale 5000 | `scale-5000` | 1,000–5,000, multiple sites | Collector nodes per site, reader processes, standby server |

All three product lines are at 2.52.9 and share the same licence, accounts and configuration format; you can upgrade in place to a larger line and keep all data.

| Edition | Monitored objects | Features |
|---|---|---|
| Open-source | Up to 20 devices per installation | All features, no time limit (Business Source License 1.1) |
| Professional | Per licence | All features |
| Enterprise | Per licence (can be unlimited) | All features |

Website monitoring is unlimited in every edition. Up to 20 devices, use the open-source edition; for more, import a commercial (Professional or Enterprise) licence, which applies in place and keeps your data as it is.

## Documentation

| Document | English | 中文 |
|---|---|---|
| Overview (features, product lines, sizing and load tests) | [overview](docs/en/overview.md) | [overview](docs/zh/overview.md) |
| Installation | [installation](docs/en/installation.md) | [installation](docs/zh/installation.md) |
| Upgrade, backup and recovery | [upgrade](docs/en/upgrade.md) | [upgrade](docs/zh/upgrade.md) |
| User guide | [user-guide](docs/en/user-guide.md) | [user-guide](docs/zh/user-guide.md) |
| AI integration (MCP / REST / skill) | [ai-integration](docs/en/ai-integration.md) | [ai-integration](docs/zh/ai-integration.md) |
| Monitoring Agent | | [Agent接入](docs/Agent接入.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) · [tests](tests/README.md) | |
| Licensing | [licensing](docs/en/licensing.md) | [licensing](docs/zh/licensing.md) |
| Security and privacy | [security-privacy](docs/en/security-privacy.md) | [security-privacy](docs/zh/security-privacy.md) |
| Pricing | [pricing](docs/en/pricing.md) | [pricing](docs/zh/pricing.md) |
| Support | [support](docs/en/support.md) | [support](docs/zh/support.md) |
| Architecture | [architecture](docs/en/architecture.md) | [architecture](docs/zh/architecture.md) |
| Release notes | [CHANGELOG.md](CHANGELOG.md) | |
| Reporting vulnerabilities | [SECURITY.md](SECURITY.md) | |

## Contact and licensing

- Pricing: [www.lyb-world.com/pricing](https://www.lyb-world.com/pricing/?lang=en) · [docs/en/pricing.md](docs/en/pricing.md)
- Licences, quotes, deployment and customisation: **wwfu@outlook.com**
- Questions and suggestions: open an issue in this repository; report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

OpsPulse publishes its complete source code. The open-source edition is released under the [Business Source License 1.1](LICENSE): free for production use with up to 20 devices per installation, with all features; each version converts to the Apache License 2.0 four years after its release. More than 20 devices need a commercial (Professional or Enterprise) licence; see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) and [Licensing](docs/en/licensing.md). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Screenshots are from the OpsPulse online demo (simulated data).

© 2026 Kai Fu (Lyibai.com). OpsPulse is developed by Lyibai.com.
