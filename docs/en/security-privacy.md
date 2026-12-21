# OpsPulse Security and Privacy

For customer security reviews and privacy assessments. Applies to Standard (`main`), Scale 1000 (`scale-1000`) and Scale 5000 (`scale-5000`), currently release 2.50.3.

## 1. Security controls

| Area | Control |
|---|---|
| Deployment | Self-hosted on the customer's Linux server; the console listens on 127.0.0.1 behind Nginx with HTTPS; no inbound port other than 443 (80 for certificate issuing) |
| Dependencies | Python standard library only on the server; front-end libraries (xterm.js, three.js — MIT) are bundled, nothing is loaded from external sites |
| Sign-in | PBKDF2 password hashes; MFA (TOTP), passkeys (WebAuthn), recovery codes; MFA required for every account by default; sign-in rate limiting; new-device notices; SAML / OIDC single sign-on, LDAP and RADIUS |
| Lock-out | Recovery codes must be acknowledged as saved; a user who lost both the authenticator and the codes can notify the administrators, who reset MFA after confirming the user's identity (never automatic) |
| Sessions | Secure, HttpOnly, SameSite cookies; revocation per user; re-verification for sensitive actions |
| Web | Strict Content-Security-Policy (`script-src 'self'`), CSRF header check, security headers |
| Authorisation | Administrator, group administrator and read-only roles; group-scoped accounts see and manage only their groups |
| Monitoring access | One dedicated SSH key; host-key pinning for every target; read-only collection commands; SSH passwords used for key deployment are never stored |
| Secrets | Cloud keys, SNMP communities, device passwords and the secrets in notification, ticket, single sign-on and AI settings are sealed with the master key `vault.key` (256-bit, mode 600; encrypt-then-MAC, HMAC-SHA256); the console shows only "saved" or a masked value; configuration exports leave them out |
| AI assistant | Read-only queries run automatically; changes follow the administrators' confirmation policy (by default every change is confirmed; approvers and verification by code or passkey can be required); high-risk commands, accounts and sign-in methods, MFA, web terminal settings, stopping or rebooting cloud servers and anything that needs a secret always need confirmation; keys pasted into a chat are replaced by placeholders and never sent to the model; every action is audited |
| External AI access | Tokens stored as SHA-256 hashes, scoped, optionally IP-restricted and rate-limited; changes to servers need administrator confirmation |
| Audit | Sign-ins, configuration changes, licence, AI and external-access actions go to the audit log (180 days by default, up to 10 years) |
| Licensing | Verified offline with an RSA-2048 public key; no phone-home |
| Vulnerabilities | Private reporting through GitHub ([SECURITY.md](../../SECURITY.md)); fixes for supported versions ([Support](support.md)) |

## 2. Who holds the data

OpsPulse is self-hosted. It runs on servers chosen and controlled by the customer, and all monitoring data, accounts and settings are stored in the customer's own database. Lyibai.com does not operate the installation, has no access to it and receives no data from it. The customer is responsible for that data under the privacy laws that apply to it (for example the Australian Privacy Act 1988).

## 3. What the software stores

| Data | Examples | Default retention (configurable) |
|---|---|---|
| Monitoring data | CPU, memory, disk, network, services, processes, user names logged in on monitored servers | samples 30 days, detail 3 days, summaries 1 / 5 years |
| Console accounts | user name, display name, e-mail, role, password hash, MFA factors | until deleted |
| Audit log | sign-ins, IP addresses, changes | 180 days |
| Terminal recordings (optional) | web terminal sessions | 30 days |
| AI conversations (optional) | questions, answers, attachments | 90 days |
| Alerts and tickets | alert history, ticket text | 3 years |

## 4. Data that leaves the installation

Only when the customer configures it:

| Feature | Destination | Content |
|---|---|---|
| Notifications | the customer's mail server, webhook, SMS or chat service | alert texts |
| AI assistant | the model provider the customer configures (cloud or local) | the question, attachments and the monitoring data needed to answer |
| Sign-in (SSO / LDAP / RADIUS) | the customer's identity provider | sign-in requests |
| Certificates | Let's Encrypt (when chosen) | the domain name |
| Cloud monitoring | the customer's own cloud accounts | API queries |
| Vulnerability databases (optional) | public vulnerability feeds | download only |

The software has no telemetry, usage reporting, advertising or licence check-in. The activation request code an administrator sends to the supplier holds only a random installation ID and hashes of machine factors ([Licensing](licensing.md)).

## 5. Share links

Big-screen and digital-twin share links show monitoring data to anyone with the link (and password, if set). They leave out collection error texts, ticket details and on-call contacts, can expire and can be disabled at any time.

## 6. Support access

Lyibai.com accesses an installation only when the customer grants it for a support case (for example a temporary account or a screen share), and only for that case.

## 7. Contact

Privacy questions: wwfu@outlook.com · https://lyibai.com
