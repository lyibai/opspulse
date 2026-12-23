# Security Policy / 安全策略

## Reporting a vulnerability / 报告漏洞

Please do not open a public issue for security problems. Use GitHub's **private vulnerability reporting** ("Security → Report a vulnerability") on this repository, with the affected version, steps to reproduce and impact. We aim to acknowledge reports within 5 business days.

请不要公开提交安全问题。请使用本仓库的 GitHub **私密漏洞报告**（“Security → Report a vulnerability”），写明受影响的版本、复现步骤和影响。我们会在 5 个工作日内回复。

## Supported versions / 支持的版本

| Version | Supported |
|---|---|
| 2.52.x (Standard, Scale 1000, Scale 5000 / 标准版、千台版、五千台版) | Yes |
| ≤ 1.6.x (including `release/1.6`, former Standard / 含 `release/1.6` 历史标准版) | No longer updated; upgrade to 2.52.x / 停止更新，请升级到 2.52.x |

Security fixes are released in the current 2.52.x versions only. Upgrading keeps your data and settings; see [docs/en/upgrade.md](docs/en/upgrade.md).
安全修复只在当前 2.52.x 版本中发布。升级会保留数据和设置，见 [docs/zh/upgrade.md](docs/zh/upgrade.md)。

## Built-in protections / 内置的安全措施

- Passwords hashed with PBKDF2; MFA (TOTP) and passkeys (WebAuthn); recovery codes; session revocation.
- Strict Content-Security-Policy, CSRF header check, Secure / HttpOnly / SameSite cookies, sign-in rate limiting.
- SSH passwords entered for key deployment are never stored; SNMP communities, channel secrets and AI keys stay in the server-side database (keep `monitor.db` at mode 600 and protect its backups) and are masked in the console.
- AI tokens stored as SHA-256 hashes, scoped, IP-restricted, rate-limited; all server changes require administrator confirmation and are audited.
- Host-key pinning for every SSH target.

- 密码使用 PBKDF2 哈希；支持二次验证（TOTP）与通行密钥（WebAuthn）、恢复码、会话吊销。
- 严格的内容安全策略（CSP）、CSRF 请求头校验、Secure / HttpOnly / SameSite Cookie、登录频率限制。
- 部署公钥时输入的 SSH 密码不保存；SNMP 团体字、通知通道密钥、AI 密钥只保存在服务器端数据库中（`monitor.db` 权限 600，备份需妥善保管），页面上打码显示。
- AI 令牌只保存 SHA-256 摘要，按权限、来源 IP、频率限制；所有对服务器的改动须管理员确认并记录日志。
- 每个 SSH 目标固定主机指纹。
