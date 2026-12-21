# OpsPulse Support and Maintenance

## 1. Included while support is current

- New versions and security fixes of the purchased product line released before the "support until" date in the licence;
- help with installation, upgrade, licence activation and configuration questions;
- investigation of defects that can be reproduced on a supported version.

## 2. Not included

- Changes to customer systems, networks or monitored devices; on-site work;
- custom development, integrations or reports beyond the documented features (available on request);
- problems caused by modified source code, unsupported operating systems or third-party software.

## 3. Channels and hours

| Channel | Details |
|---|---|
| E-mail | wwfu@outlook.com (support, pricing enquiries, licence orders) |
| Website | https://lyibai.com |
| Security issues | GitHub private vulnerability reporting (see [SECURITY.md](../../SECURITY.md)) |
| Hours | as set in the order or support agreement (Brisbane time) |

## 4. Severity and handling order

Issues are handled in order of severity; first-response times follow the support level in the order or support agreement.

| Severity | Example | Handling |
|---|---|---|
| 1 — Critical | monitoring stopped for every object, console unreachable | handled first |
| 2 — High | a main function fails without a workaround | handled next |
| 3 — Normal | a problem with a workaround, questions | handled in turn |

When reporting a problem include the version (`curl -s https://<domain>/api/version`), the product line, when it started, and the relevant output of `journalctl -u opspulse-webapp -u opspulse-collector --since "-1 hour"` (remove passwords and other secrets first).

## 5. Supported versions

| Line | Version | Status |
|---|---|---|
| Standard (`main`) | 2.50.x | supported |
| Scale 1000 (`scale-1000`) | 2.50.x | supported |
| Scale 5000 (`scale-5000`) | 2.50.x | supported |

A version stays supported for 12 months after the next minor version of the same line is released; the legacy Standard 1.6.x (`release/1.6`) follows the same rule.

## 6. Customer responsibilities

- Back up the database and `vault.key` regularly ([Upgrade, backup and recovery](upgrade.md));
- keep the operating system patched;
- use the console over HTTPS only;
- keep MFA on for administrator accounts (enforced by default) and store the recovery codes safely.
