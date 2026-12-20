# OpsPulse

**Self-hosted operations monitoring: servers, network and facility devices, databases, cloud resources and websites, with security checks, an AI assistant, big screens and a digital twin.**

Developer: [Lyibai.com](https://lyibai.com) · [中文](README.zh-CN.md)

- Collection over SSH, SNMP, Redfish, Modbus, HTTP and more, with no programme needed on monitored systems; a small optional Agent covers servers that cannot open SSH or a read-only account;
- Version 2.50.1: the floating “✦ AI” assistant on every page now matches the AI chat page: attachments (button, pasted screenshots or drag and drop), voice input, reading replies aloud and auto-read (one switch shared with the chat page), using one shared implementation (`static/aikit.js`); auto-read on the chat page now waits for the reply to finish, and “customise screens and digital twins” shows the platform-configuration approval card;
- Version 2.50.0: data accuracy, responsiveness and AI-native operations. Every new feature has its own switch, interval or limit under System settings → Runtime & intelligence (`#/tuning`): selectable collection interval (30 s to 15 min, default 120 s, applied by the collector within about 30 s); CPU averaged over the interval; alert persistence (CPU / memory / load 2 consecutive breaches, disk / swap 1) and recovery hysteresis; overview history with per-bucket averages and peaks; disk-full forecast and baseline-deviation detection; overview API ETag with a short cache; SSH connection reuse; AI answers shown as they are generated; scheduled AIOps inspection (default every 15 minutes), automatic read-only AI investigation of new alerts (off by default, 20 per day) and a notification grouping window (off by default);
- Version 2.47.1: synchronises the current server-monitor feature set while retaining commercial licensing, branding, demo restrictions and product-line behaviour: AIOps and SLO, structured logs and Agent log collection, configuration as code, custom reports / PDF, SNMPv3, restore drills, SCIM, HA, OTLP Trace / Metrics and APM, multi-tenancy, Trace alerts and tail sampling; includes the mobile overflow fix and deletion of revoked Agent access records;
- Version 2.31.2: the mobile Analysis page no longer overflows horizontally; revoked, expired or used-up Agent access tokens and revoked Agent records can now be deleted from the console (active tokens must be revoked first);
- Version 2.31.1: compact server lists keep the maintenance field required by external AI `get_overview`; signed upgrade packages accept safe Unicode document paths without allowing traversal; the external-AI, Agent and distributed test suites were brought up to date, and real-model big-screen generation plus approval was verified in an isolated demo;
- Version 2.31.0: system settings are organised into five categories, customization moves under “Customization & AI”, the upgrade / external API / storage panels are repaired, API-token creation includes step-up verification, and the big-screen AI designer builds a prompt from real monitoring inventory with four built-in reference layouts and the existing human-approval flow;
- Version 2.30.1: unified platform and Agent release numbering across all three product lines; rollback can restore the database too (current database is backed up first), online upgrade verifies a signed latest.json and can download the package, the support bundle can include an hourly metrics CSV, and `dbstore doctor` quantifies the remaining SQLite-specific SQL;
- Version 1.12: offline upgrades in the console (signed package, per-file hashes, pre-check, database and code backup, one-click rollback, online check reserved), external API management (master switch, source allow-list, rate limit, tokens, endpoint catalogue and OpenAPI 3.1), and a one-click support bundle with logs and redacted settings; the installer can also target PostgreSQL / MySQL (`--db`, with connection check and data migration tooling);
- Version 1.11: SQLite file databases are discovered too — the Agent scans common directories, and SSH / local objects can run an on-demand scan from "discover applications" and add a file as a database object in one click (no port, read-only checks);
- Version 1.10: discovery jobs with progress and cancel, scan history and new/gone/changed comparison, CSV export, scheduled rescans with change alerts, and richer fingerprints (HTTP title, MAC vendor, SNMP location); network discovery — enter a subnet, identify servers, network gear and printers, then add them in bulk with agentless, Agent, SNMP or generic-device monitoring; also attach the Agent from a monitored object (one-click push over the existing SSH connection), a built-in usage guide with field tooltips that the AI assistant can answer from, and a customization service that exports big-screen / digital-twin packages for review before import;
- Python 3.6+ standard library only on the server; one command to install;
- Three product lines — Standard (about 200 objects), Scale 1000 and Scale 5000 (several sites, warm standby) — with one licence and in-place upgrades.

## One-command installation

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

Answer the questions for the domain and e-mail, or give them directly:

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com [--line standard|1000|5000]
```

Add `--upgrade` to upgrade, `--uninstall` to remove, `--dry-run` to preview; without access to GitHub use a release package (`--package`). Then open `https://<domain>`, sign in with the initial password from `/etc/opspulse/initial-admin.txt` and enrol MFA.

## Product lines

| Branch | Line | Monitored objects |
|---|---|---|
| `main` | Standard | up to about 200 |
| `scale-1000` | Scale 1000 | up to 1,000 |
| `scale-5000` | Scale 5000 | 1,000–5,000, collector nodes per site, warm standby |

All three maintained branches (`main`, `scale-1000`, `scale-5000`) are release 2.50.1: `scale-1000` keeps API caching, upstream-object alert suppression, asynchronous collector scheduling and read workers; `scale-5000` adds collector nodes and warm standby; `release/1.6` remains a legacy branch.

## Documents

| Document | English | 中文 |
|---|---|---|
| Overview (features, editions, lines, sizing) | [overview](docs/en/overview.md) | [overview](docs/zh/overview.md) |
| Installation | [installation](docs/en/installation.md) | [installation](docs/zh/installation.md) |
| Upgrade, backup and recovery | [upgrade](docs/en/upgrade.md) | [upgrade](docs/zh/upgrade.md) |
| User guide | [user-guide](docs/en/user-guide.md) | [user-guide](docs/zh/user-guide.md) |
| AI integration | [ai-integration](docs/en/ai-integration.md) | [ai-integration](docs/zh/ai-integration.md) |
| Licensing | [licensing](docs/en/licensing.md) | [licensing](docs/zh/licensing.md) |
| Security and privacy | [security-privacy](docs/en/security-privacy.md) | [security-privacy](docs/zh/security-privacy.md) |
| Support | [support](docs/en/support.md) | [support](docs/zh/support.md) |
| Architecture | [architecture](docs/en/architecture.md) | [architecture](docs/zh/architecture.md) |
| Release notes | [CHANGELOG.md](CHANGELOG.md) | |
| Reporting vulnerabilities | [SECURITY.md](SECURITY.md) | |

## Licence

OpsPulse is commercial software with source available for review. The Free edition monitors up to 5 objects per installation with every feature; more objects need a Professional or Enterprise licence; for pricing, e-mail wwfu@outlook.com. See [LICENSE](LICENSE) and [Licensing](docs/en/licensing.md). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

© 2026 Kai Fu (Lyibai.com). OpsPulse is developed by Lyibai.com.
