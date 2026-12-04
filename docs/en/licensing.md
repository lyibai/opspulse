# OpsPulse Licensing

## 1. Editions

| Edition | Servers / devices | Website monitoring | Features | Term |
|---|---|---|---|---|
| Free | 5 | Unlimited | All | Ongoing |
| Pro | As stated in the licence | Unlimited | All | As stated (may be perpetual) |
| Enterprise | As stated (may be unlimited) | Unlimited | All | As stated (may be perpetual) |

- "Servers / devices" means **enabled** objects under "Servers": Linux / Windows servers, this server, SNMP network devices and generic devices. Disabled objects are not counted.
- All editions have the same features; they differ only in the number of objects.
- A "support until" date (if any) is the end of upgrades and support; the software keeps running afterwards.

## 2. Purchase and import (customers)

1. Contact sales with the licensee (company name), contact e-mail, number of objects and term.
2. You receive a licence file (`.lic`, plain text) like:

   ```text
   -----BEGIN OPSPULSE LICENSE-----
   eyJpZCI6Ik9QLTIwMjYtMDAwMSIs...
   -----END OPSPULSE LICENSE-----
   ```

3. Sign in as an administrator → "Alerts & notifications / Settings" → "Licence" at the bottom of the page → paste the full text → "Import". It takes effect immediately; no restart is needed.
4. The sidebar then shows the edition next to the version (e.g. `v1.0.0 · Pro`).

Importing and removing a licence are recorded in the audit log. The licence is stored in the database and moves with database backups and migrations.

## 3. Expiry and over-use

| Situation | Behaviour |
|---|---|
| Within 30 days of expiry | Administrators see the days remaining at sign-in |
| Expired | Runs as the Free edition (5 objects) and the settings page shows why; history, accounts and configuration are kept. Importing a new licence restores the limit immediately |
| More objects enabled than allowed | No further objects can be added or enabled; the collector collects only the first objects in sort order and the page shows a warning |
| Tampered licence or not issued for this product | Import is refused: "Licence signature is invalid" |

## 4. How it works

- A licence is a JSON payload (ID, licensee, e-mail, edition, object count, issue date, expiry, support until) plus an RSA-2048 signature (PKCS#1 v1.5, SHA-256).
- OpsPulse contains only the **public key** (`licensing.py`): it can verify but not issue. Verification is offline; nothing is sent anywhere.
- Issuing requires the vendor's private key, which is not in the repository.

## 5. Issuing licences (vendor)

> For the OpsPulse vendor only. Keep the private key offline (e.g. an encrypted USB drive plus a password-manager backup). **Never** commit it to a repository or send it to customers.

Tool: `tools/license_tool.py` (Python standard library only).

```bash
# Pro, 20 objects, expires 31/12/2027, support to the same date
python3 tools/license_tool.py issue --key /secure/opspulse-vendor-key.json \
  --licensee "ACME Pty Ltd" --email it@acme.example \
  --edition pro --nodes 20 --expires 2027-12-31 --support 2027-12-31 \
  --id OP-2026-0001 --out ACME_OpsPulse.lic

# Perpetual, unlimited Enterprise: omit --expires, use --nodes 0
python3 tools/license_tool.py issue --key ... --licensee "..." --email ... --edition enterprise --nodes 0 --id OP-2026-0002 --out X.lic

# Verify a licence file against the built-in public key
python3 tools/license_tool.py verify ACME_OpsPulse.lic
```

- Command-line dates use `YYYY-MM-DD`; the console shows DD/MM/YYYY.
- Record licence IDs (e.g. `OP-<year>-<sequence>`) in your sales register.
- Renewal or more objects: issue a new licence; importing it replaces the old one.

### Replacing the key pair (only if the private key is compromised)

```bash
python3 tools/license_tool.py keygen --out /secure/opspulse-vendor-key-new.json
```

Put the printed modulus (n) into `PUBLIC_N` in `licensing.py` and release a new version. **Every licence signed with the old key stops working in that version** and must be reissued.
