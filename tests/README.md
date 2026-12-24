# Tests

All suites run in a disposable sandbox (temporary database and folders, local ports only). **Never point them at a production server.** They use only the Python standard library, except the UI suites, which drive Chrome through Playwright.

## Suites

The `v232_*` through `v248_*` suites additionally cover alert acknowledgement, AIOps and SLO, structured logs, configuration as code, custom reports, SNMPv3, restore drills, SCIM, HA, Trace / APM, multi-tenancy, telemetry, Agent log collection, enterprise integration and AI approval / AIOps AI handling (`v248_ai_workflow_test.py`).

| Suite | Covers | Needs |
|---|---|---|
| `theme_test.py` | Interface styles: per-user preference API and validation, administrator default, sign-in page default, user choice wins, sidebar switch saved to the account, kept after reload, account page and branding select | Playwright + Chrome |
| `branding_test.py` | Branding settings, public vs signed-in data, sign-in page (product and neutral), logo validation | Playwright + Chrome |
| `license_test.py` | Licence signing / verification, tampering, expiry, open-source edition limit (add / enable / collector), console endpoints | — |
| `agent_test.py` | AI access: tokens, scopes, MCP and REST, fix and operations requests, batch confirmation, kernels, reports | sandbox sshd |
| `sync_test.py` | Configuration export / import / pull between two installations | — |
| `storage_test.py` | Data retention, clean-up and disk guard | sandbox sshd |
| `sched_test.py` | Security check scheduling | sandbox sshd |
| `v215_test.py` | Security checks: baseline, Lynis, Trivy, exposure, KEV | sandbox sshd |
| `install_test.py` | `deploy/install.sh` end to end (OS detection, Nginx / BT panel, certificates, upgrade, `--instance`, uninstall) | root, free ports 80 / 443, nginx |
| `deploy_test.py` | `deploy/` scripts: `bash -n` syntax, `--help`, offline package contents and SHA-256, `get.sh` option checks and local-checkout mode (stubbed installer), `verify.sh` against a temporary SQLite database, a local HTTP stub and an external-database config | root, curl, python3; package / local-checkout cases also need git / systemctl |
| `tools_test.py` | tool / dependency install & uninstall (2.48): GitHub redirect parsing and download, package-manager selection and apt / yum fallback, `pdftotext` / `reportlab` management, Lynis install/uninstall, Nmap install/uninstall, scan-node Trivy install/uninstall, OpenSCAP batch results and job meta, page buttons and route wiring (9 tests, all using stubs, no real pip / apt / GitHub / SSH) | — |
| `ui214.py`, `ui215.py`, `ui216.py` | Console UI (sidebar, search, mobile, security pages, AI access page, English) | Playwright + Chrome, sandbox sshd |
| `v218_test.py` | Big screens and tickets backend: layout validation, built-in screen data, group scope, share links (password, unlock cookie, forgery, password change, throttling, disabled, expiry, new address, disabled creator, redaction), ticket permissions and SLA, on-call, tickets from alerts, inbound API, signed webhook without echo, AI and agent tools (98 checks) | — |
| `ui218.py` | Big screens in five schemes and at 4K / 1366×768 / ultrawide / portrait (fill, no scrolling), drag & drop editor, share-link password page, tickets, on-call, integration settings, English (27 checks) | Playwright + Chrome |
| `v150_test.py` | Long-term trends: hourly / daily summaries from 400 days of data (backfill steps, averages, peaks and availability against the raw data, purge, orphans), resolution by span, retention settings, `/api/trend` and `/api/trend/summary` (scope, bad spans), 3-year alert history, 7-day / 1-year screen trends, product without showroom code (50+ checks) | — |
| `v160_test.py` | Digital twin: device kinds, auto layout from groups, validation (rack-unit overlap, clamping), list / site / live data, scope (other groups' objects left out), create / update / delete, audit, sites as screens, share links with sites (password, public data), AI and agent tools (list / get / save, invalid layout refused), local three.js (46 checks) | — |
| `ui160.py` | Digital twin in the browser: overview, 3D view (canvas, labels, click selects a rack), 2.5D view, editor (add rack, mount an object, drag, save), screen / twin tabs, wall display and share link in 3D (light glass), English (13 checks) | Playwright + Chrome (software WebGL) |
| `ui150_nav.py` | Sidebar groups: Overview always open, folding by click and keyboard, remembered, current page unfolds its group, icon-only sidebar, palette, English (10 checks) | Playwright + Chrome |
| `ui150.py` | Trend chart over 1 year, a quarter, last month, custom dates and a financial year; Analysis page (sort, group filter, CSV, row opens the trend); retention settings; English (19 checks) | Playwright + Chrome |
| `v168_ai_test.py` | AI model list (mock provider, Gemini / Anthropic shapes, errors), empty / cut-off replies, missing tool ids, step limit, retry, orphaned chats, plan and export, confirmation policy (modes, always-confirm floor, designated approvers, four-eyes, verification), MFA grace window and reset requests (45 checks) | — |
| `ui168_ai.py` | Model picker (list, filter, manual), confirmation policy form, plan / export / retry in the chat, recovery codes acknowledgement at enrolment, grace window, lost-factor request on the sign-in page and the badge in "Accounts" (24 checks) | Playwright + Chrome |
| `ui167_ai.py` | AI approvals from the AI drawer (inline, above the drawer), "去确认" closes the drawer, one-click approval of AI changes and agent requests, items needing a secret skipped (15 checks) | Playwright + Chrome |
| `v167_db_test.py` | Database monitoring: 50 built-in templates, settings validation and sealing, chosen metrics / per-object thresholds, live collection against local test databases (skipped when not running), connection-failure alert, AI `add_server` with `db_engine`; metric switches for servers / sites / cloud accounts; application discovery; SNMP over SSH with a stub device | test databases below (optional) |
| `ui167_db.py` | Database form (engines by category, fields per engine, metrics and thresholds, example, real connection test, edit), server metric switches, "发现应用" with prefilled database form | Playwright + Chrome, local MariaDB |
| `v232_alert_test.py` | Alert acknowledgement and escalation: legacy schema migration, initial notification, one-time timeout escalation, on-call e-mail recipients, repeat suppression after acknowledgement, re-acknowledgement after level changes, recovery history and settings validation | — |
| `v232_ops_test.py` | Aggregate platform Prometheus metrics, read-only token and privacy boundaries, OpenAPI, combined audit filtering and CSV export, spreadsheet formula-injection protection, real HTTP alert acknowledgement permissions and escalation settings | — |

Test databases for `v167_db_test.py` / `ui167_db.py` (local, test-only accounts; any of them may be missing): MariaDB on
127.0.0.1:13306 (`mon`), MySQL 8 on 23306 (`mon`, caching_sha2), PostgreSQL on 15432 (`mon`, SCRAM), Redis on 16379 (password),
Memcached on 11311. Passwords default to the values in the test file and can be overridden with `T_MY_PW`, `T_MY8_PW`, `T_PG_PW`,
`T_RD_PW`.

Helpers: `harness.py` (shared environment, HTTP and WebSocket clients, `setup_db`), `mock_llm.py`, `mock_snmp.py`, `stub_trivy.py`, `screen_demo.py` (big-screen demo data).

## Sandbox SSH server

Several suites monitor a local SSH server on `127.0.0.1:2222` with the test account `mon1`:

```bash
useradd -m mon1 && echo 'mon1:<test password>' | chpasswd
mkdir -p /tmp/mt && ssh-keygen -t ed25519 -N '' -f /tmp/mt/opspulse_ed25519
install -d -o mon1 -m 700 ~mon1/.ssh && install -o mon1 -m 600 /tmp/mt/opspulse_ed25519.pub ~mon1/.ssh/authorized_keys
cat > /tmp/mt/sshd_config <<'EOF'
Port 2222
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
PubkeyAuthentication yes
PermitRootLogin no
UsePAM yes
Subsystem sftp internal-sftp
PidFile /tmp/mt/sshd.pid
EOF
/usr/sbin/sshd -f /tmp/mt/sshd_config
```

## Running

```bash
python3 tests/license_test.py
python3 tests/agent_test.py
# … one suite at a time; each prints PASS / FAIL lines and "N / M passed", exit code 0 when all pass
```

After changing `i18n/en.tsv`, rebuild the translations with `python3 tools/build_i18n.py`.
