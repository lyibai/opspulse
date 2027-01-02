# OpsPulse Installation

Applies to Standard (`main`, current version 2.52.8), Scale 1000 (`scale-1000`) and Scale 5000 (`scale-5000`); `release/1.6` is the legacy Standard branch kept at 1.6.x. All three lines use the same one-command script `deploy/get.sh` and installer `deploy/install.sh`; only the product-line option differs. Run the commands below as root (or with `sudo`).

> **See it first**: two live demo sites with the same content, Seoul <https://mdemo.sel.lyibai.com> (outside mainland China) and Guangzhou <https://mdemo.can.lyibai.com> (mainland China). The demo account and today's password are on the sign-in page; data is simulated and reset every night at 3:00. This is what your console will look like once installed.

![Overview](../images/en-overview.webp)

## 1. Before you start

### 1.1 Choose a product line

| Line | Monitored objects | One-command option | Recommended server |
|---|---|---|---|
| Standard (`main`, current 2.52.8) | up to about 200 | `--line standard` (default, downloads `main`) | 2 vCPU, 2–4 GB RAM, 20–40 GB disk |
| Scale 1000 (`scale-1000`) | up to 1,000 | `--line 1000` (downloads `scale-1000`) | 4 vCPU, 8 GB RAM, 40–60 GB SSD |
| Scale 5000 (`scale-5000`) | 1,000–5,000, several sites | `--line 5000` (downloads `scale-5000`) | central 4–8 vCPU, 8–16 GB, 80–120 GB SSD; collector node 2 vCPU 2 GB per ~1,000 objects |

The sizing is explained in the [overview](overview.md), section 4. All lines use the same licence and data format, and an installation can be upgraded in place to a larger line ([upgrade](upgrade.md)).

### 1.2 Server requirements

| Item | Requirement |
|---|---|
| Operating system | RHEL / CentOS 7–9, Rocky, AlmaLinux, Oracle Linux, Anolis, Alibaba Cloud Linux, OpenCloudOS / TencentOS, Debian 10+, Ubuntu 18.04+; systemd required |
| Python | 3.6 or later, standard library only (installed by the installer if missing) |
| Domain | An A record pointing to the server's public IP (needed for the certificate) |
| Ports | Inbound 80 and 443 open in the cloud security group; the local port (default 8899) is used only by Nginx |
| Internet | The one-command install downloads the code from GitHub; without access use a release package (2.3). Monitoring itself needs no internet |

## 2. One-command installation

### 2.1 Online

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

Without options the script asks for the domain and an e-mail for certificate notices, then installs the Standard line. Or give everything on the command line:

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com --line 1000
```

The script:

1. checks root, Linux with systemd and at least 500 MB free under `/root`; warns when the install disk has less than 2 GB free or the memory is below the line's recommendation;
2. downloads the latest version of the chosen line into a new folder under `/root/opspulse-src/` (the last three are kept for rollback) and removes test files;
3. runs the installer: installs into `/opt/opspulse` (BT panel: `/www/wwwroot/<domain>`), creates the services `opspulse-webapp` and `opspulse-collector`, the monitor SSH key, the Nginx site and the certificate;
4. writes the first administrator's password to `/etc/opspulse/initial-admin.txt` (mode 600); it is never printed.

Add `--dry-run` to any command to list the steps without changing anything.

Upgrading is one command too (`--upgrade`): the script recognises the installed product line from the installation folder (Scale 1000 and Scale 5000 are never swapped for Standard), the installer refuses to replace the code with an older version or a lower product line (add `--force` if you really mean it), and the old code is backed up before it is overwritten. See [Upgrade, backup and recovery](upgrade.md).

Inside a git clone of this repository, `sudo bash deploy/get.sh ...` uses the current checkout and calls `deploy/install.sh` directly when `--line`, `--ref`, `--package` and `--url` are all absent; otherwise it fetches from the requested source. Run `bash deploy/get.sh --help` for the entry-script options and see [deploy/README.md](../../deploy/README.md) for examples.

### 2.2 Options of the one-command script

| Option | Meaning |
|---|---|
| `--line standard \| 1000 \| 5000` | product line; Standard for a new installation, and with `--upgrade` the line already installed |
| `--domain`, `--email` | site domain and certificate e-mail (asked when missing) |
| `--ref <tag or commit>` | install that version instead of the line's latest |
| `--package <file>` | install from a release package on the server, no download |
| `--url <address>` | download the package from a mirror instead of GitHub |
| `--sha256 <value>` | expected SHA-256; checked automatically when a `.sha256` file sits next to the package |
| `--keep <N>` | source folders kept under `/root/opspulse-src` (default 3) |
| `--upgrade` / `--uninstall` | upgrade / uninstall ([upgrade](upgrade.md), section 10 below) |
| `-y` | no questions, for automation |
| anything else | passed to the installer, see 3.3 |

### 2.3 Offline (no access to GitHub)

Get the release package on a machine with internet access (from your supplier, or run `bash deploy/package.sh` in the code folder, which writes `dist/opspulse-<line>-<version>.tar.gz`, its `.sha256` and `get.sh`). Copy the three files into one folder on the server, then:

```bash
sudo bash get.sh --package opspulse-standard-2.52.8.tar.gz --domain monitor.example.com --email admin@example.com
```

The script checks the SHA-256 and stops on a mismatch. You can also unpack the package into an empty folder and run `sudo bash deploy/install.sh --domain …` from it.

## 3. The installer

The installer `deploy/install.sh` is run by the one-command script, or directly from an unpacked code folder (`sudo bash deploy/install.sh --help` lists every option). It shows what it detected and asks before it starts (`-y` skips the question).

### 3.1 What the installer adapts to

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

### 3.2 Certificates

| `--ssl` | Meaning |
|---|---|
| `auto` (default) | Let's Encrypt via acme.sh (HTTP-01). An existing acme.sh is reused, otherwise it is installed. If issuing fails, a 30-day self-signed certificate keeps the site reachable; fix DNS / port 80 and run `--renew-cert` |
| `acme` | As above, but stops if issuing fails |
| `existing` | Your own certificate: `--ssl existing --cert /path/fullchain.pem --key /path/privkey.pem` |
| `none` | HTTP only (not recommended: sign-in details travel in clear text) |

Certificates are stored in `/etc/opspulse/ssl/`. acme.sh checks for renewal daily and reloads Nginx after renewal (the BT panel's Nginx when present).

### 3.3 Installer options

| Option | Default | Meaning |
|---|---|---|
| `--domain` | required | Site domain |
| `--email` | empty | Let's Encrypt account e-mail (expiry notices) |
| `--dir` | BT: `/www/wwwroot/<domain>`, otherwise `/opt/opspulse` | Install folder |
| `--port` | 8899 | Local port |
| `--admin` / `--admin-pass` | admin / generated | First administrator; the password is written only to `/etc/opspulse/initial-admin.txt` (mode 600) and never printed |
| `--web` | auto | auto / bt / nginx / none |
| `--ssl` | auto | auto / acme / existing / none (see 3.2) |
| `--instance` | none | a second, independent copy on the same server (section 5) |
| `--readers` | 0 | read workers or auto (Scale 5000 only, section 6) |
| `-y` / `--dry-run` | | no questions / preview only |

`bash deploy/install.sh --help` lists every option.

## 4. After installation

1. **Sign in**: `cat /etc/opspulse/initial-admin.txt`, open `https://<domain>`, and enrol an authenticator app at first sign-in (save the recovery codes). Then store the password in a password manager and delete the file.
2. **Import a licence (optional)**: the open-source edition monitors up to 20 servers / devices with every feature. After purchasing Pro or Enterprise, paste the licence under "System settings → Licence"; no restart is needed. See [Licensing](licensing.md).
3. **Add servers**: "Monitored objects → Add monitored object". Enter the target account's password once and the monitoring key is deployed automatically; or add `/root/.ssh/opspulse_ed25519.pub` to the target's `authorized_keys` yourself.
4. **Notifications and branding**: configure WeCom / DingTalk / Feishu / webhook / e-mail under "Alerts & notifications"; "System settings → Branding" applies your own name and logo. If the console is reachable from the internet, tick "Neutral sign-in page".
5. **(Optional) security tools**:
   - **Lynis** (deep audit): download the official release and extract it to `<install folder>/sectools/lynis/`; under "Security → Tools & settings → Automatic schedule" set the deep audit to weekly.
   - **Trivy** (vulnerability scan): the vulnerability database is about 2 GB, so **do not run it on a server with less than 2 GB RAM**. Put it on a larger Linux server (scan node) at `/opt/opspulse-sectools/trivy`, run
     `/opt/opspulse-sectools/trivy image --download-db-only --cache-dir /opt/opspulse-sectools/trivy-cache`
     there, then select that server as "Vulnerability scan node" under "Tools & settings". Scanned servers only supply their package list; nothing is installed on them.
   - **Optional open-source scanners (1.6.2)**: choose an engine per check under "Security → Tools & settings → Scan engines". The default stays the existing scheme (Trivy / Lynis / built-in exposure probe); a chosen tool that is not installed falls back to the default:
     - **Grype** (Anchore, Apache-2.0): reads the same package list as Trivy; use it alone or "Trivy + Grype (merged)". Put it on the scan node at `/opt/opspulse-sectools/grype`, then click "Update database now" (database in `/opt/opspulse-sectools/grype-db`).
     - **OpenSCAP**: install `openscap-scanner` and `scap-security-guide` on the Linux servers to assess (Debian / Ubuntu: `openscap-scanner` or `libopenscap8` + `ssg-debderived`) and choose OpenSCAP or "Lynis + OpenSCAP" as the deep-audit engine. It only runs `oscap xccdf eval`; nothing is remediated.
     - **Nmap**: `dnf install nmap` / `apt install nmap` on the monitoring server and choose Nmap or "Built-in + Nmap" as the exposure engine to scan the top 1000 ports of public addresses.
6. **Backup**: see [Upgrade, backup and recovery](upgrade.md).
7. **Post-deployment self-check**: from the repository or release-package folder run `sudo bash deploy/verify.sh --domain <domain>` (add `--instance <name>` for a second copy). It is read-only and checks the systemd services, `/healthz`, `/api/version` (matching the installed code), the HTTPS site, database integrity and recent logs; it exits 0 when everything passes and prints `[FAIL]` with exit code 1 otherwise.

## 5. Several installations

### 5.1 A second copy on the same server (`--instance`)

To run another **independent** OpsPulse on the same server, add `--instance <name>` — for example, one copy per team or customer.

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --instance b --domain monitor2.example.com --email admin@example.com
# later: get.sh with --upgrade --instance b
```

| Item | Default copy | `--instance b` |
|---|---|---|
| Services | `opspulse-webapp` / `opspulse-collector` | `opspulse-b-webapp` / `opspulse-b-collector` |
| Config folder | `/etc/opspulse` | `/etc/opspulse-b` |
| Install folder | `/opt/opspulse` | `/opt/opspulse-b` |
| Local port | 8899 | 8900 |
| Monitoring key | `opspulse_ed25519` | `opspulse-b_ed25519` |

Each copy has its own domain, accounts, data, alerts and licence; the existing copy is not changed.

### 5.2 Copy monitored objects from one OpsPulse to another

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

## 6. Scale 5000: read workers, collector nodes and standby

Scale 5000 (`--line 5000`) only.

### 6.1 Architecture

```
              users (HTTPS)                               collector nodes (outbound HTTPS only)
                     │                                    site A ─┐   site B ─┐   cloud VPC ─┐
                     ▼                                            │           │              │
   ┌────────────── central server ──────────────────────┐         │           │              │
   │ Nginx ── overview / history / trends / groups / twins / sites ──► read workers (2–4)   │
   │   └──── everything else (sign-in, changes, terminal, AI, /api/node/*) ──► main process ◄─┘
   │ collector (objects without a node) · SQLite database (WAL)                             │
   └──────── copy every 5 min (SSH) ──► warm standby (services stopped) ──────────────────┘
```

- Sites the central server cannot reach, and large sites, are collected by a collector node there; the central server collects the rest.
- Nodes only open outbound HTTPS to the console; nothing is opened towards the sites.
- If the central server or the link is down, nodes keep collecting and upload later (default up to 7 days or 300,000 results).

### 6.2 Central server

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --line 5000 --domain monitor.example.com --email admin@example.com --readers auto
```

`--readers auto` starts CPUs − 1 read workers (at most 4) on servers with 4 or more CPUs and routes the read-only monitoring APIs to them in Nginx. Change later with `--upgrade --readers N --domain monitor.example.com`.

| Objects | Central server | Collector node | Standby |
|---|---|---|---|
| 1,000–2,500 | 4 vCPU, 8 GB, 80 GB SSD, `--readers 2` | per ~1,000 objects: 2 vCPU, 2 GB, 20 GB | same as central |
| 2,500–5,000 | 8 vCPU, 16 GB, 120 GB SSD, `--readers 4` | same | same as central |

### 6.3 Collector nodes

1. Console → System → Collector nodes → **Add collector node** (ID such as `bne-dc1`). The token and a one-line install command are shown **once**.
2. On the node server (Linux, Python 3.6+, outbound HTTPS to the console, access to the site's devices), as root:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
        --line 5000 --node --central https://monitor.example.com --token opn_…
   ```

   - With a standby list both: `--central https://monitor.example.com,https://standby.example.com`;
   - private CA: `--ca /path/ca.pem`;
   - the installer checks the connection before it starts the service; afterwards run `history -c` to clear the token from the shell history.
3. Collector nodes → **Assign group**: that group (with sub-groups) is collected by the node from now on; a single object can choose its node under "Collection" when edited.
4. After its first contact the node shows a **node public key**: add it to `authorized_keys` on the Linux / Windows servers it collects. SSH host keys are pinned on first contact and listed per node.

Node commands: log `journalctl -u opspulse-node -f`; upgrade (keeps token, key and queued results) with `--node --upgrade`; remove with `--node --uninstall [--purge]`.

### 6.4 Warm standby and failover

1. Install the standby like the central server, with its own name (e.g. `standby.example.com`) and the same version, then stop it: `sudo systemctl disable --now opspulse-webapp opspulse-collector` (and `opspulse-reader@*` if present).
2. On the primary, allow SSH to the standby with a key and create the copy service:

   ```bash
   cat > /etc/systemd/system/opspulse-standby-sync.service <<'UNIT'
   [Unit]
   Description=OpsPulse warm standby copy
   After=network-online.target
   [Service]
   ExecStart=/usr/bin/python3 /opt/opspulse/tools/standby.py push --to root@standby.example.com --every 300
   Restart=always
   RestartSec=60
   [Install]
   WantedBy=multi-user.target
   UNIT
   systemctl daemon-reload && systemctl enable --now opspulse-standby-sync
   ```

   Check the latest copy on the standby: `python3 /opt/opspulse/tools/standby.py status`.
3. When the primary is lost, run `python3 /opt/opspulse/tools/standby.py promote` on the standby (type `PROMOTE` to confirm), then point the domain to the standby or tell users its address. Nodes that list both addresses switch by themselves.
4. Recovery point: up to 5 minutes for data the central server collected itself; node results not yet confirmed are uploaded again. Keep the old primary stopped and rebuild it as the new standby.

### 6.5 Tuning

Optional settings in `/etc/opspulse/monitor.env` (restart the services after a change):

| Setting | Default | Meaning |
|---|---|---|
| `MONITOR_READERS` | set by `--readers` | read workers |
| `MONITOR_COLLECT_WORKERS` | automatic: about one per 20 objects, 8–96 | parallel collections (Scale 1000 and 5000) |
| `MONITOR_COLLECT_TIMEOUT` | 120 | seconds per object (15–600) |
| `MONITOR_DETAIL_SAMPLE` | 3600 | after two hours keep one full snapshot per object every N seconds; 300 keeps all |

Node settings (`/etc/opspulse-node/node.env`): `OPSPULSE_SPOOL_DAYS` (7), `OPSPULSE_SPOOL_ROWS` (300000), `OPSPULSE_NODE_TOFU` (1 = pin new host keys on first contact; 0 = require them in known_hosts first).

For objects behind a switch, firewall or link (Scale 1000 and 5000), set "Upstream device" on each object: a failure upstream then sends one alert.

## 6a. Optional components

### OTLP gRPC

Traces & APM accept OTLP/HTTP JSON at `/v1/traces` and `/v1/metrics` over HTTPS with nothing extra to install. For a standard OTLP gRPC service, run from the repository or the extracted release package (`deploy/` is not in the install folder):

```bash
python3 -m pip install -r deploy/requirements-otlp.txt
sudo cp deploy/monitor-otlp-grpc.service /etc/systemd/system/monitor-otlp-grpc.service
# If the install folder is not /opt/opspulse, or --instance was used, edit WorkingDirectory, EnvironmentFile and ExecStart first
sudo systemctl daemon-reload && sudo systemctl enable --now monitor-otlp-grpc
```

It listens on `127.0.0.1:4317` only and uses the same trace tokens as HTTP ingestion. For remote senders put an Nginx gRPC proxy or firewall rules in front of it and set `MONITOR_OTLP_GRPC_TLS_CERT` and `MONITOR_OTLP_GRPC_TLS_KEY` in `/etc/opspulse/monitor.env`; never expose port 4317 without TLS to the internet.

### High-availability standby

Primary and standby must use the same PostgreSQL or MySQL database (see "Choosing a database" in [Upgrade, backup and restore](upgrade.md)), and the standby must already have the platform installed in the same folder. Keep the database URL in a file with permission 600 on the machine you run the tool from, never on the command line:

```bash
python3 tools/ha_join.py plan  --node standby-b --install-dir /opt/opspulse \
  --primary ops@10.0.0.1 --standby ops@10.0.0.2 --db-url-file /secure/path/monitor-db.env
python3 tools/ha_join.py apply --node standby-b --install-dir /opt/opspulse \
  --primary ops@10.0.0.1 --standby ops@10.0.0.2 --db-url-file /secure/path/monitor-db.env --yes
```

`plan` only prints the steps and connects to nothing; `apply` writes the environment file over SSH, upgrades the standby with the installer and checks its services. Afterwards see node roles, heartbeats and takeovers under "System → High availability". Database high availability, web load balancing and real failover drills must be designed for your own environment; the tool does not build a standby from an empty machine.

## 7. Preparing monitored systems

"OpsPulse IP" below is the public IP of the OpsPulse server (or the probe / jump host IP for internal devices). Try any change on one device first.

### 7.1 Linux

Allow SSH from the OpsPulse IP. When adding the server, enter the account password once and OpsPulse writes its public key to `authorized_keys` (the password is not stored).
Without a password, add `/root/.ssh/opspulse_ed25519.pub` from the OpsPulse server ("Monitored objects → Monitoring public key" has a copy button) to the account's `~/.ssh/authorized_keys`.
Use a normal account; grant sudo rights only for service control and security fixes when needed.

### 7.2 Windows Server (elevated PowerShell; OpenSSH is built into 2019 and later)

> For older Windows Server releases (2016 / 2012 R2 / 2008 R2) and Windows 7 / 10 without built-in OpenSSH, use the Monitoring Agent instead: standard edition requires Python 3.6+, while the `-Lite` edition runs in pure PowerShell 3.0+ with no Python required (push mode only; Win7 SP1 / 2008 R2 require WMF 3.0+ and KB3140245). See `docs/Agent接入.md` (in Chinese).

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -RemoteAddress <OpsPulse IP>
```

Create a dedicated local account (e.g. `opspulse`) in the Administrators group and use its password when adding the server (the key goes to `C:\ProgramData\ssh\administrators_authorized_keys`).

### 7.3 Network devices (SNMP v2c read-only)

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

### 7.4 Generic devices

| Method | Preparation |
|---|---|
| Ping / TCP / HTTP / DNS / NTP | Allow the OpsPulse IP to the port; nothing to configure on the device |
| SNMP (UPS, printers) | Enable SNMP v2c read-only on the management card; UPS needs the standard UPS-MIB (RFC 1628) |
| Redfish (iDRAC / iLO / XClarity) | Create a read-only BMC account; enter `https://<BMC address>` and the account |
| Modbus TCP | Port 502 open to OpsPulse only; unit ID and registers from the device manual (read-only) |
| Command (IPMI, NUT, …) | Install the tool on the OpsPulse server; store the password under "Device account" and use `$MON_USER` / `$MON_PASSWORD` in the command |

## 8. Manual installation (reference)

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

## 9. Troubleshooting

| Symptom | Action |
|---|---|
| One-command download fails | The server cannot reach GitHub: use a release package (2.3), a mirror with `--url`, or run `deploy/get.sh` inside a git clone |
| Post-deployment check | `sudo bash deploy/verify.sh --domain <domain>` (add `--instance <name>`): services, `/healthz`, `/api/version`, database and recent logs in one read-only pass |
| Service down / API version differs from code | Check `journalctl -u <service> -n 100 --no-pager`; new code requires restarting the services of that instance |
| External database connection fails | Check drivers and network; if an older config has no password in the URL, rerun `install.sh --upgrade --db postgres|mysql --db-host ... --db-user ... --db-pass ...` to rewrite `db.json` and `MONITOR_DB_URL` (mode 600) |
| Certificate not issued | Check the A record and that port 80 is open; `tail -50 /var/log/opspulse-install.log`; then `--renew-cert` |
| 502 when opening the site | `systemctl status opspulse-webapp`, `journalctl -u opspulse-webapp -n 50` |
| Web terminal does not connect | The Nginx site needs Upgrade forwarding for `/api/terminal/ws` and `Host $host` (already in the generated configuration; copy it if you configure Nginx yourself) |
| Forgotten password / MFA lost | See [Upgrade, backup and recovery](upgrade.md), section 7 |
| Page still looks old after an upgrade | Press Ctrl+F5 to force a refresh |
| "Too many attempts" at sign-in | 5 failures within 15 minutes for one account or IP lock it for 15 minutes; wait |
| Service logs | `journalctl -u opspulse-webapp -n 100`, `journalctl -u opspulse-collector -n 100` |
| Health check | `systemctl is-active opspulse-webapp opspulse-collector`, `curl -s https://<domain>/api/version` |
| Install log | `/var/log/opspulse-install.log` |
| Own web server | `--web none`, then reverse-proxy the domain to `http://127.0.0.1:8899` (use the generated Nginx configuration as a reference) |

## 10. Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --uninstall           # remove services and site, keep data
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --uninstall --purge   # also delete program and data (irreversible)
```

For a second copy add the same `--instance <name>`.

`--uninstall` removes the services and the Nginx site but keeps the install folder and `/etc/opspulse/`; only `--purge` deletes program and data (cannot be undone). Remove the monitoring public key from `authorized_keys` on monitored servers yourself.

