# Changelog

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
