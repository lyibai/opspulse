# OpsPulse Upgrade, Backup and Recovery

Applies to Standard (`main`, current 2.52.4), Scale 1000 (`scale-1000`) and Scale 5000 (`scale-5000`); `release/1.6` is the legacy Standard branch (1.6.x). An upgrade keeps the database, accounts, settings, keys and licence; the database is extended automatically on first start of the new version. `deploy/get.sh --upgrade` keeps the installed product line (from 2.50.2): Scale 1000 stays on Scale 1000 and Scale 5000 on Scale 5000; when no installation is found it upgrades Standard `main`.

## 1. Upgrade paths

| From | To | How |
|---|---|---|
| 1.x (1.5 or earlier) | Standard 1.6 | in place |
| Standard 1.6 | Scale 1000 · 1.7 | in place (add `--line 1000`) |
| Scale 1000 · 1.7 | Scale 5000 · 2.0 | in place (add `--line 5000`), then collector nodes as needed ([installation](installation.md), section 6) |

Minor versions of the same line upgrade directly; the current Standard `main` line uses one version number (2.52.4) and needs no `--line` when upgrading.

## 2. Before upgrading

1. Back up the database and the master key (online and consistent; adjust the install folder):

   ```bash
   if command -v sqlite3 >/dev/null 2>&1; then
     sqlite3 /opt/opspulse/monitor.db ".backup /root/opspulse-before-upgrade.db"
   else
     python3 -c 'import sqlite3; s=sqlite3.connect("/opt/opspulse/monitor.db"); d=sqlite3.connect("/root/opspulse-before-upgrade.db"); s.backup(d); d.close(); s.close(); print("ok")'   # requires Python 3.7+
   fi
   cp -p /opt/opspulse/vault.key /root/opspulse-before-upgrade.vault.key
   chmod 600 /root/opspulse-before-upgrade.*
   ```

2. Make sure no security scan is running: `ps -eo pid,etimes,args | grep -E "trivy|lynis|oscap" | grep -v grep` prints nothing.

## 3. One-command upgrade

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade                 # latest version of the same line
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --line 1000     # move to Scale 1000
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --dry-run       # preview only
```

- Downgrade protection (from 2.50.2): if the code to be installed is older than the installed version, or belongs to a lower product line (for example Scale 5000 to Standard), the installer stops, explains why and changes nothing. Use the code backup in section 5 to roll back; add `--force` if you really mean it.
- The install folder and product line are found automatically; add `--instance <name>` for a second copy and `--ref <tag or commit>` for a given version.
- The current code is backed up to `<install folder>/backups/code-<time>.tar.gz` (last five kept), the new code is copied, only this installation's services restart, and `/api/version` is checked.
- The upgrade prints a rollback command at the end; keep it.
- To rewrite the Nginx site from the current template as well (the old file is backed up), add `--reconfigure-web --domain <domain>`.

Check afterwards (the read-only self-check is recommended; add `--instance <name>` for a second copy):

```bash
sudo bash deploy/verify.sh --domain <domain>
# or manually:
systemctl is-active opspulse-webapp opspulse-collector
curl -s https://<domain>/api/version
journalctl -u opspulse-webapp -u opspulse-collector --since "-10 min" --no-pager | grep -ci traceback
```

`deploy/verify.sh` ships with the repository and release packages. It checks services, `/healthz`, `/api/version` (matching the installed code), the HTTPS site, database integrity / external database connectivity and the last 15 minutes of logs; it changes nothing and supports `--skip-services`, `--skip-http`, `--skip-db` and `--skip-logs`.

## 4. Upgrading from a release package

Without access to GitHub, copy the package, its `.sha256` and `get.sh` into one folder on the server ([installation](installation.md), 2.3):

```bash
sudo bash get.sh --package opspulse-standard-<version>.tar.gz --upgrade --dry-run   # only "back up / copy code / restart services"
sudo bash get.sh --package opspulse-standard-<version>.tar.gz --upgrade
```

## 5. Rollback

```bash
tar -xzf <install folder>/backups/code-<time>.tar.gz -C <install folder>
systemctl restart opspulse-webapp opspulse-collector
```

- Older versions ignore tables and columns added by newer ones, so rolling back the code is normally enough and the data stays.
- To return to the data as it was before the upgrade, stop both services, replace `monitor.db` with the backup from step 2 (keep `vault.key`), then start them.
- After a rollback, run `sudo bash deploy/verify.sh --domain <domain>` (add `--instance <name>` for a second copy) to confirm services, endpoints and the database.
- Rolling back from 1.6.3 (1.7.3 / 2.0.2) or later to an earlier release needs the pre-upgrade database as well: these releases encrypt the stored secrets with `vault.key` on first start, and earlier releases cannot read them.

## 6. Backup and migration

- Back up: `monitor.db` (database), `vault.key` (1.6.3+, master key of the secrets sealed in the database — always back it up together with the database; without it the cloud keys and other stored secrets must be entered again) and `secret.key` (session signing key; if lost, everyone simply signs in again) in the install folder, `/etc/opspulse/`, and the monitoring key `/root/.ssh/opspulse_ed25519*`.
- Migrate: install with the same domain on the new server, stop both services, copy the files above over, start the services. The licence is stored in the database and moves with it; it is bound to the installation, so before moving click "Release" under System settings → Licence on the old server and send the release code with the new server's activation request code to your supplier ([Licensing](licensing.md)).
- The database is SQLite (WAL). Online backup: `sqlite3 monitor.db ".backup /root/monitor-$(date +%Y%m%d).db"`.

## 7. Forgotten password or lost MFA

On the server, go to the install folder, load the environment and run (for a second copy use `/etc/opspulse-<name>`):

```bash
cd <install folder> && set -a && . /etc/opspulse/monitor.env && set +a
python3 tools/mfa_reset.py --status                 # roles and MFA state of every account (read-only)
python3 tools/password_reset.py <account>           # type a new password (hidden, not kept in shell history)
python3 tools/password_reset.py <account> --temp    # generate a random temporary password, shown once; change it after signing in
python3 tools/mfa_reset.py <account>                 # phone and recovery codes both lost: clear the account's MFA
```

If another administrator exists, reset it under "Accounts" in the console instead. A password reset signs out the account's other sessions; both tools write to the audit log.

## 8. Certificate renewal

acme.sh checks the certificate daily and renews it automatically. To issue it again by hand:

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --renew-cert --domain <domain>
```

## 9. Upgrading from the console (1.12+)

"System → System upgrade" accepts an offline package: the platform verifies the RSA-SHA256 signature and every file hash,
runs pre-checks, asks for the password / authenticator code again, then backs up the database and code, runs the installer,
and restarts the services. Status and log are shown on the same page; "code backups and rollback" restores the previous
version (database backups in `backups/db-*.sqlite`). Online update checking is reserved and disabled by default.

## 10. Choosing a database (installer 1.12+, runtime since 2.30)

`deploy/install.sh --db sqlite|postgres|mysql` (with `--db-host`, `--db-name`, `--db-user`, `--db-pass` or `--db-url`)
validates connectivity, creates the schema, copies existing SQLite data with `python3 dbstore.py migrate --url …`
(row counts verified), and writes the runtime configuration to `/etc/opspulse/db.json` (mode 600) and
`MONITOR_DB_URL` in `monitor.env`; restart Web / Collector to activate it. When `--db-pass` is given separately, the
password is URL-encoded into the connection URL stored in those two mode-600 files (do not share them); rerunning the
same `install.sh --upgrade --db ... --db-pass ...` command rewrites an older config whose URL had no password.
`--upgrade --db sqlite` removes `db.json` and `MONITOR_DB_URL` to switch back to `monitor.db` (data in the external
database is kept). Drivers: `pg8000` / `psycopg2` for PostgreSQL, `PyMySQL` / `mysqlclient` for MySQL. Check
`python3 dbstore.py status` for the active backend.
