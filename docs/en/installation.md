# OpsPulse Installation Guide

Applies to OpsPulse 1.0 and later. Everything is done by one script, `deploy/install.sh`. Run the commands below as root (or with `sudo bash ...`) from the repository folder.

## 1. Requirements

| Item | Requirement |
|---|---|
| Operating system | RHEL / CentOS 7–9, Rocky, AlmaLinux, Oracle Linux, Anolis, Alibaba Cloud Linux, OpenCloudOS / TencentOS, Debian 10+, Ubuntu 18.04+; systemd required |
| Python | 3.6 or later (installed by the script if missing). No third-party Python packages |
| Memory / disk | 1 GB RAM or more; 2 GB free disk (metrics are kept 30 days by default and cleaned automatically) |
| Domain | An A record pointing to the server's public IP (needed for the certificate) |
| Ports | Inbound 80 and 443 open in the cloud security group; the local port (default 8899) is used only by Nginx |

## 2. Install

```bash
git clone https://github.com/lyibai/opspulse.git && cd opspulse
sudo bash deploy/install.sh --domain monitor.example.com --email admin@example.com
```

The script shows what it detected and asks before starting (`-y` skips the question). Add `--dry-run` to list every step without changing anything.

### What the script adapts to

| Situation | Behaviour |
|---|---|
| **BT panel (宝塔) with Nginx** | Uses the panel's Nginx (`/www/server/nginx`); the site file goes to `/www/server/panel/vhost/nginx/<domain>.conf` and the program to `/www/wwwroot/<domain>`. The site does not appear in the panel's website list — this is expected. **Do not create a website with the same name in the panel** (the script stops if it finds one) |
| BT panel with Apache | Stops: switch the panel to Nginx, or use `--web none` and configure a reverse proxy yourself |
| Distribution Nginx installed | Site file `/etc/nginx/conf.d/opspulse-<domain>.conf`; program in `/opt/opspulse` |
| No web server yet | Installs the distribution's Nginx (EPEL first on CentOS 7) and enables it |
| 80 / 443 used by another program (Apache, Caddy, …) | Stops with an explanation |
| firewalld / ufw active | Opens 80 / 443 (`--no-firewall` to leave the firewall alone) |
| SELinux enforcing | Enables `httpd_can_network_connect` so Nginx can proxy to the local port |
| Already installed (database present) | Switches to upgrade: keeps data, replaces code |

### Certificates

| `--ssl` | Meaning |
|---|---|
| `auto` (default) | Let's Encrypt via acme.sh (HTTP-01). An existing acme.sh is reused, otherwise it is installed. If issuing fails, a 30-day self-signed certificate keeps the site reachable; fix DNS / port 80 and run `--renew-cert` |
| `acme` | As above, but stops if issuing fails |
| `existing` | Your own certificate: `--ssl existing --cert /path/fullchain.pem --key /path/privkey.pem` |
| `none` | HTTP only (not recommended: sign-in details travel in clear text) |

Certificates are stored in `/etc/opspulse/ssl/`. acme.sh checks for renewal daily and reloads Nginx after renewal (the BT panel's Nginx when present).

### Common options

| Option | Default | Meaning |
|---|---|---|
| `--domain` | required | Site domain |
| `--email` | empty | Let's Encrypt account e-mail (expiry notices) |
| `--dir` | BT: `/www/wwwroot/<domain>`, otherwise `/opt/opspulse` | Install folder |
| `--port` | 8899 | Local port |
| `--admin` / `--admin-pass` | admin / generated | First administrator; the password is written only to `/etc/opspulse/initial-admin.txt` (mode 600) and never printed |
| `--web` | auto | auto / bt / nginx / none |

`bash deploy/install.sh --help` lists every option.

## 3. After installation

1. **Sign in**: `cat /etc/opspulse/initial-admin.txt`, open `https://<domain>`, and enrol an authenticator app at first sign-in (save the recovery codes). Then store the password in a password manager and delete the file.
2. **Import a licence (optional)**: the Free edition monitors 5 servers / devices with every feature. After purchasing Pro or Enterprise, paste the licence under "System settings → Licence"; no restart is needed. See [licensing.md](licensing.md).
3. **Add servers**: "Monitored objects → Add monitored object". Enter the target account's password once and the monitoring key is deployed automatically; or add `/root/.ssh/opspulse_ed25519.pub` to the target's `authorized_keys` yourself.
4. **Notifications and branding**: configure WeCom / DingTalk / Feishu / webhook / e-mail under "Alerts & notifications"; "System settings → Branding" applies your own name and logo. If the console is reachable from the internet, tick "Neutral sign-in page".
5. **(Optional) security tools**:
   - **Lynis** (deep audit): download the official release and extract it to `<install folder>/sectools/lynis/`; under "Security → Tools & settings → Automatic schedule" set the deep audit to weekly.
   - **Trivy** (vulnerability scan): the vulnerability database is about 2 GB, so **do not run it on a server with less than 2 GB RAM**. Put it on a larger Linux server (scan node) at `/opt/opspulse-sectools/trivy`, run
     `/opt/opspulse-sectools/trivy image --download-db-only --cache-dir /opt/opspulse-sectools/trivy-cache`
     there, then select that server as "Vulnerability scan node" under "Tools & settings". Scanned servers only supply their package list; nothing is installed on them.
6. **Backup**: see section 8.

## 4. Upgrade, certificate, uninstall

```bash
cd opspulse && git pull
sudo bash deploy/install.sh --upgrade                 # finds the install folder; keeps data; old code backed up in <install folder>/backups (last 5)
sudo bash deploy/install.sh --upgrade --reconfigure-web --domain <domain>   # also rewrite the Nginx site from the current template (old file backed up)
sudo bash deploy/install.sh --renew-cert --domain <domain>
sudo bash deploy/install.sh --uninstall --domain <domain>          # remove services and site, keep data
sudo bash deploy/install.sh --uninstall --purge --domain <domain>  # also delete program and data (cannot be undone)
```

An upgrade prints a one-line rollback command (restore the backup and restart the services) — keep it. `--upgrade` does not touch systemd units, Nginx or certificates unless `--rewrite-units` / `--reconfigure-web` is given. The database is migrated automatically; 1.0 → 1.1 needs no extra steps.

#### Upgrading from a release archive (no git on the server)

```bash
# On a machine with the repository: export a version (keep LF line endings)
git -c core.autocrlf=false archive --format=tar.gz -o opspulse-<version>.tar.gz <tag or commit>
# Upload, check the MD5, extract to a new empty folder, preview, then upgrade
mkdir -p /root/opspulse-src && tar -xzf /tmp/opspulse-<version>.tar.gz -C /root/opspulse-src
sudo bash /root/opspulse-src/deploy/install.sh --upgrade --dry-run   # expect only "back up / copy code / restart both services"
sudo bash /root/opspulse-src/deploy/install.sh --upgrade
curl -s https://<domain>/api/version
```

#### Rollback

```bash
tar -xzf <install folder>/backups/code-<time>.tar.gz -C <install folder> && systemctl restart opspulse-webapp opspulse-collector
```

Older versions ignore tables and columns added by newer ones, so restoring the code is enough; data is kept.

### A second copy on the same server (`--instance`)

To run another **independent** OpsPulse on the same server, add `--instance <name>` — for example, one copy per team or customer.

```bash
sudo bash deploy/install.sh --instance b --domain monitor2.example.com --email admin@example.com
sudo bash deploy/install.sh --upgrade --instance b        # use the same --instance for upgrade, certificate and uninstall
```

| Item | Default copy | `--instance b` |
|---|---|---|
| Services | `opspulse-webapp` / `opspulse-collector` | `opspulse-b-webapp` / `opspulse-b-collector` |
| Config folder | `/etc/opspulse` | `/etc/opspulse-b` |
| Install folder | `/opt/opspulse` | `/opt/opspulse-b` |
| Local port | 8899 | 8900 |
| Monitoring key | `opspulse_ed25519` | `opspulse-b_ed25519` |

Each copy has its own domain, accounts, data, alerts and licence; the existing copy is not changed.

### Demo installation (sales showroom)

A demo installation shows the product with a simulated company (泛宸能源科技 / Fanchen Energy: Brisbane head office, Sydney, Beijing,
Shenzhen, Luoyang plant, Houston, Munich and public cloud — about 80 servers, network devices and generic devices, 11 websites,
30 days of history, tickets, on-call and five big screens). Nothing real is contacted: addresses are documentation ranges.

1. Install a separate copy, e.g. `bash deploy/install.sh --instance demo --domain demo.example.com --email you@example.com`.
2. Add to `/etc/opspulse-demo/monitor.env`: `MONITOR_DEMO=1` and `MONITOR_DEMO_USERS=demo` (and optionally `MONITOR_DEMO_RESET_HOUR=3`),
   then `systemctl restart opspulse-demo-webapp opspulse-demo-collector`.
3. Build the data (and install a licence): `set -a; . /etc/opspulse-demo/monitor.env; set +a; python3 /opt/opspulse-demo/tools/demo_reset.py --licence demo.lic`.
4. Schedule `tools/demo_reset.py` nightly (systemd timer). Each run recreates every demo object, all history and the `demo` account,
   and keeps your own accounts and platform settings (licence, AI model, branding, sign-in methods, notification channels, audit log).

In demo mode the collector only simulates: snapshots every five minutes with daily load curves and scripted incidents that start
and recover, website checks, alerts, alert tickets picked up by the on-duty engineer. The `demo` account is an administrator for
viewing and may change objects, thresholds, maintenance, groups, templates, screens, tickets and on-call; it cannot use the
terminal, upload files, run commands, send notifications, call other systems, or change sign-in, accounts, passwords, MFA,
branding, the licence or the AI model. Failed sign-ins never lock it, and it sees masked IP addresses and only its own session.
The demo password is generated once and shown on the sign-in page.

### Copy monitored objects from one OpsPulse to another

`tools/config_sync.py` copies groups, custom templates, servers / devices, websites and alert thresholds:
- accounts, notification channels, AI settings, passwords and SNMP communities are never copied;
- objects are added or updated by server ID / website URL, never deleted;
- it can be run repeatedly.

```bash
# Export on the source, copy the file to the target, then import (preview by default; --apply writes)
python3 tools/config_sync.py export > /root/opspulse-config.json
python3 tools/config_sync.py import /root/opspulse-config.json [--apply]
# Or pull directly from the source (needs an AI access token of an administrator account with the read scope)
python3 tools/config_sync.py pull --url https://source.example.com --token-file /etc/opspulse-b/source.token [--apply]
```

The source's "this server" becomes an SSH server on the target: map it with `--local ID=account@address:port`, otherwise it is skipped.

After importing:
- the monitored servers must trust the target's monitoring public key (the import result lists them);
- SNMP devices are imported disabled — enter the community in the console, then enable them;
- objects beyond the target's licence limit are skipped and listed in the result.

## 5. Troubleshooting

| Symptom | Action |
|---|---|
| Certificate not issued | Check the A record and that port 80 is open; `tail -50 /var/log/opspulse-install.log`; then `--renew-cert` |
| 502 when opening the site | `systemctl status opspulse-webapp`, `journalctl -u opspulse-webapp -n 50` |
| Web terminal does not connect | The Nginx site needs Upgrade forwarding for `/api/terminal/ws` and `Host $host` (already in the generated configuration; copy it if you configure Nginx yourself) |
| Forgotten password / MFA lost | See section 10 |
| Page still looks old after an upgrade | Press Ctrl+F5 to force a refresh |
| "Too many attempts" at sign-in | 5 failures within 15 minutes for one account or IP lock it for 15 minutes; wait |
| Service logs | `journalctl -u opspulse-webapp -n 100`, `journalctl -u opspulse-collector -n 100` |
| Health check | `systemctl is-active opspulse-webapp opspulse-collector`, `curl -s https://<domain>/api/version` |
| Install log | `/var/log/opspulse-install.log` |
| Own web server | `--web none`, then reverse-proxy the domain to `http://127.0.0.1:8899` (use the generated Nginx configuration as a reference) |

## 6. Preparing monitored systems

"OpsPulse IP" below is the public IP of the OpsPulse server (or the probe / jump host IP for internal devices). Try any change on one device first.

### 6.1 Linux

Allow SSH from the OpsPulse IP. When adding the server, enter the account password once and OpsPulse writes its public key to `authorized_keys` (the password is not stored).
Without a password, add `/root/.ssh/opspulse_ed25519.pub` from the OpsPulse server ("Monitored objects → Monitoring public key" has a copy button) to the account's `~/.ssh/authorized_keys`.
Use a normal account; grant sudo rights only for service control and security fixes when needed.

### 6.2 Windows Server (elevated PowerShell; OpenSSH is built into 2019 and later)

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -RemoteAddress <OpsPulse IP>
```

Create a dedicated local account (e.g. `opspulse`) in the Administrators group and use its password when adding the server (the key goes to `C:\ProgramData\ssh\administrators_authorized_keys`).

### 6.3 Network devices (SNMP v2c read-only)

Use a random community of 16+ characters, read-only, allowed from the OpsPulse IP only (UDP 161). Typical syntax (check your firmware manual):

```text
H3C:       acl basic 2099 / rule 0 permit source <OpsPulse IP> 0 / rule 5 deny
           snmp-agent sys-info version v2c
           snmp-agent community read simple <community> acl 2099
Huawei:    acl 2099 / rule 5 permit source <OpsPulse IP> 0 / rule 10 deny
           snmp-agent sys-info version v2c
           snmp-agent community read cipher <community> acl 2099
Cisco:     ip access-list standard SNMP-RO / permit <OpsPulse IP> / deny any
           snmp-server community <community> RO SNMP-RO
Fortinet:  config system snmp community → enable query-v2c only, hosts = <OpsPulse IP>; add snmp to the interface allowaccess
```

### 6.4 Generic devices

| Method | Preparation |
|---|---|
| Ping / TCP / HTTP / DNS / NTP | Allow the OpsPulse IP to the port; nothing to configure on the device |
| SNMP (UPS, printers) | Enable SNMP v2c read-only on the management card; UPS needs the standard UPS-MIB (RFC 1628) |
| Redfish (iDRAC / iLO / XClarity) | Create a read-only BMC account; enter `https://<BMC address>` and the account |
| Modbus TCP | Port 502 open to OpsPulse only; unit ID and registers from the device manual (read-only) |
| Command (IPMI, NUT, …) | Install the tool on the OpsPulse server; store the password under "Device account" and use `$MON_USER` / `$MON_PASSWORD` in the command |

## 7. Manual installation (reference)

What the script does, for environments where it cannot run:

1. Install Python 3.6+, Nginx, openssh-clients and curl.
2. Copy the repository's `*.py`, `static/`, `i18n/`, `tools/` and `integrations/` to the install folder (e.g. `/opt/opspulse`).
3. Write `/etc/opspulse/monitor.env` (mode 600):
   ```text
   MONITOR_USER=admin
   MONITOR_PASS=<used once to create the administrator; delete this line afterwards>
   MONITOR_PORT=8899
   MONITOR_BIND=127.0.0.1
   MONITOR_KEY=/root/.ssh/opspulse_ed25519
   MONITOR_KNOWN_HOSTS=/root/.ssh/known_hosts
   ```
4. Create the monitoring key: `ssh-keygen -t ed25519 -N '' -f /root/.ssh/opspulse_ed25519`.
5. Create two systemd services, `opspulse-webapp` and `opspulse-collector`: `EnvironmentFile=/etc/opspulse/monitor.env`, `WorkingDirectory=<install folder>`, `ExecStart=/usr/bin/python3 <install folder>/webapp.py` (`collector.py` for the collector), `Restart=always`.
6. Nginx: an HTTPS site proxying to `http://127.0.0.1:8899`; `/api/terminal/ws` needs `proxy_http_version 1.1`, `Upgrade`, `Connection "upgrade"`; pass `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`; `client_max_body_size 2m`.
7. Start the services, sign in, then delete the `MONITOR_PASS` line.

## 8. Backup and migration

- Back up: `monitor.db` (database) and `secret.key` (session signing key; if lost, everyone simply signs in again) in the install folder, `/etc/opspulse/`, and the monitoring key `/root/.ssh/opspulse_ed25519*`.
- Migrate: install with the same domain on the new server, stop both services, copy the files above over, start the services. The licence is stored in the database and moves with it.
- The database is SQLite (WAL). Online backup: `sqlite3 monitor.db ".backup /root/monitor-$(date +%Y%m%d).db"`.

## 9. Uninstall and data

`--uninstall` removes the services and the Nginx site but keeps the install folder and `/etc/opspulse/`; only `--purge` deletes program and data (cannot be undone). Remove the monitoring public key from `authorized_keys` on monitored servers yourself.

## 10. Forgotten password or lost MFA

On the server, go to the install folder, load the environment and run (for a second copy use `/etc/opspulse-<name>`):

```bash
cd <install folder> && set -a && . /etc/opspulse/monitor.env && set +a
python3 tools/mfa_reset.py --status                 # roles and MFA state of every account (read-only)
python3 tools/password_reset.py <account>           # type a new password (hidden, not kept in shell history)
python3 tools/password_reset.py <account> --temp    # generate a random temporary password, shown once; change it after signing in
python3 tools/mfa_reset.py <account>                 # phone and recovery codes both lost: clear the account's MFA
```

If another administrator exists, reset it under "Accounts" in the console instead. A password reset signs out the account's other sessions; both tools write to the audit log.
