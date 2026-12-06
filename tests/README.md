# Tests

All suites run in a disposable sandbox (temporary database and folders, local ports only). **Never point them at a production server.** They use only the Python standard library, except the UI suites, which drive Chrome through Playwright.

## Suites

| Suite | Covers | Needs |
|---|---|---|
| `theme_test.py` | Interface styles: per-user preference API and validation, administrator default, sign-in page default, user choice wins, sidebar switch saved to the account, kept after reload, account page and branding select | Playwright + Chrome |
| `branding_test.py` | Branding settings, public vs signed-in data, sign-in page (product and neutral), logo validation | Playwright + Chrome |
| `license_test.py` | Licence signing / verification, tampering, expiry, Free edition limit (add / enable / collector), console endpoints | — |
| `agent_test.py` | AI access: tokens, scopes, MCP and REST, fix and operations requests, batch confirmation, kernels, reports | sandbox sshd |
| `sync_test.py` | Configuration export / import / pull between two installations | — |
| `storage_test.py` | Data retention, clean-up and disk guard | sandbox sshd |
| `sched_test.py` | Security check scheduling | sandbox sshd |
| `v215_test.py` | Security checks: baseline, Lynis, Trivy, exposure, KEV | sandbox sshd |
| `install_test.py` | `deploy/install.sh` end to end (OS detection, Nginx / BT panel, certificates, upgrade, `--instance`, uninstall) | root, free ports 80 / 443, nginx |
| `ui214.py`, `ui215.py`, `ui216.py` | Console UI (sidebar, search, mobile, security pages, AI access page, English) | Playwright + Chrome, sandbox sshd |
| `v218_test.py` | Big screens and tickets backend: layout validation, built-in screen data, group scope, share links (password, unlock cookie, forgery, password change, throttling, disabled, expiry, new address, disabled creator, redaction), ticket permissions and SLA, on-call, tickets from alerts, inbound API, signed webhook without echo, AI and agent tools (98 checks) | — |
| `demo_test.py` | Demo mode: reset (objects of every kind, 30-day history, sites, alerts, tickets, on-call, screens, security, branding, licence), simulated incidents → alert → ticket picked up → resolved, visitor restrictions (22 endpoints), allowed changes, no outbound tests, no lock-out, masked IPs, own session only, reset removes visitor changes and keeps vendor settings (42 checks) | vendor key for the licence check |
| `ui218.py` | Big screens in five schemes and at 4K / 1366×768 / ultrawide / portrait (fill, no scrolling), drag & drop editor, share-link password page, tickets, on-call, integration settings, English (27 checks) | Playwright + Chrome |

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
