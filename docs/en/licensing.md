# OpsPulse Licensing

## 1. Editions

| Edition | Monitored objects | Websites | Features | Term |
|---|---|---|---|---|
| Open-source | up to 20 devices per installation | unlimited | all | ongoing; Business Source License 1.1 |
| Professional | as stated in the licence | unlimited | all | as stated (subscription or perpetual) |
| Enterprise | as stated, may be unlimited | unlimited | all | as stated (subscription or perpetual) |

- A "monitored object" is an **enabled** server or device on the Monitored objects page: Linux / Windows servers, this server, SNMP network devices, databases, UPS, air conditioning, PDUs, cameras, door controllers, PLCs, inverters, meters, printers, BMCs and so on. Disabled objects and website / certificate checks are not counted.
- Every edition has every feature; editions differ only in object count and term. Differences between Professional and Enterprise (object count, term, support level) are set in the order.
- The same licence works on Standard, Scale 1000 and Scale 5000 and stays valid after an in-place upgrade to another line.
- A licence is used by one installation at a time.

### Open-source edition licence

The open-source edition is released under the [Business Source License 1.1](../../LICENSE) (BSL 1.1). In summary (the LICENSE text prevails):

| Topic | Terms |
|---|---|
| Permitted | copy, modify, create derivative works, redistribute; non-production use with any number of devices |
| Free production use | up to 20 enabled devices per installation, including internal business use |
| Not permitted | removing, disabling or circumventing the licence check or the device limit; offering the software to third parties as a hosted or managed service |
| Conversion | four years after a version is first publicly released, that version is licensed under the Apache License 2.0 |
| More than 20 devices | a commercial licence; terms in [COMMERCIAL-LICENSE.md](../../COMMERCIAL-LICENSE.md) |

BSL 1.1 is not an OSI-approved open-source licence; the Apache License 2.0 that each version converts to is. Versions released before 2.52.2 remain under the licence they were released with.

## 2. What to send when ordering

Prices are listed on [Pricing](pricing.md) and at https://www.lyb-world.com/pricing/. To order, click “Order by e-mail” under System settings → Licence (the activation request code, version and enabled count are filled in for you), or e-mail wwfu@outlook.com with the details below.

| Item | Example |
|---|---|
| Licensee (legal entity name) | Example Pty Ltd |
| Contact e-mail | it@example.com |
| Edition | Professional / Enterprise |
| Monitored objects | 300 (or unlimited for Enterprise) |
| Licence type | subscription until DD/MM/YYYY, or perpetual with free updates until DD/MM/YYYY |
| Activation request code | `OPREQ2-...` copied from System settings → Licence |

The request code contains only a random installation ID, hashes of three machine factors (machine-id, network card addresses, system disk UUID — hashes, not the values), a hash of a per-installation secret, the software version and the number of monitored objects. It holds no server name, IP address or business data, and leaves the server only when an administrator sends it.

## 3. Activation

1. Sign in as an administrator → System settings → Licence; copy the activation request code and send it to your supplier (wwfu@outlook.com).
2. Paste the whole licence text (`-----BEGIN OPSPULSE LICENSE V2-----` … `-----END OPSPULSE LICENSE V2-----`) and click Import. It applies at once; no restart is needed.
3. The page shows licensee, edition, licence type, expiry or update period, server binding and objects in use. "Licensed to <licensee>" appears in the header, on the sign-in page and at the foot of reports and notifications.

The licence is verified offline with the public key built into the product; nothing is sent anywhere. A copy imported on another installation is refused. Importing, releasing and removing licences are written to the audit log.

## 4. Expiry, over-use and changes

| Case | What happens |
|---|---|
| Within 30 days of expiry | administrators see the remaining days at sign-in |
| Subscription expired | runs as the open-source edition: the first 20 devices stay monitored; history, accounts and settings are kept; a new licence applies at once |
| Perpetual licence, release newer than the update period | that release runs as the open-source edition; keep a release from within the update period or renew updates |
| More objects enabled than licensed | no further objects can be added or enabled; the first N in display order are collected, the rest are marked not collected; nothing is deleted |
| One hardware part replaced (network card, disk, re-created machine-id) | no effect: two of three factors still match |
| Several parts replaced, or the server cloned | the licence keeps working for 14 days with a warning; send the new request code for a replacement |
| Moving to a new server | on the old server click **Release** (re-verification required) to get a release code `OPREL2-...`; send it with the new server's request code for a replacement |
| Renewal or more objects | a new licence for the current request code replaces the old one |
| Licence revoked (leaked, contract ended) | its ID is in the signed revocation list shipped with the next release (or imported on the licence page); the installation then runs as the open-source edition |
| Licence text lost | ask your supplier to send it again |
| Licence altered or not issued for this product | refused: "Licence signature invalid" |

## 5. How it works

- A licence is its content (ID, licensee, e-mail, edition, objects, licence type, dates, bound installation) plus an RSA-2048 signature (SHA-256).
- The product contains only the public key: it can verify licences, not issue them.
