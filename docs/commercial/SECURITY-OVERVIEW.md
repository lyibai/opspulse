# Security overview for customer reviews / 供客户安全评审的安全说明

Developer / 开发者: Lyibai.com · Applies to OpsPulse 1.6, 1.7 and 2.0 / 适用于 1.6、1.7、2.0

| Area / 领域 | Control / 措施 |
|---|---|
| Deployment / 部署 | Self-hosted on the customer's Linux server; the console listens on 127.0.0.1 behind Nginx with HTTPS; no inbound port other than 443 (80 for certificate issuing) / 客户自托管；控制台只监听本机，经 Nginx HTTPS 访问 |
| Dependencies / 依赖 | Python standard library only on the server; front-end libraries bundled locally (xterm.js, three.js — MIT); nothing loaded from external sites / 服务器端仅标准库；前端库本地打包，不加载外部资源 |
| Sign-in / 登录 | PBKDF2 password hashes; MFA (TOTP), passkeys (WebAuthn), recovery codes; MFA required for every account by default; sign-in rate limiting; new-device notifications; SSO (SAML / OIDC), LDAP and RADIUS / 默认强制多因素认证 |
| Sessions / 会话 | Secure, HttpOnly, SameSite cookies; revocation per user; step-up re-authentication for sensitive actions / 敏感操作需再次验证 |
| Web / 网页 | Strict Content-Security-Policy (`script-src 'self'`), CSRF header check, security headers / 严格 CSP、CSRF 校验 |
| Authorisation / 授权 | Administrator, manager and read-only roles; group-scoped accounts see and manage only their groups / 角色与分组授权 |
| Monitoring access / 采集访问 | One dedicated SSH key; host-key pinning for every target; read-only collection commands; SSH passwords used for key deployment are never stored / 专用密钥、固定主机指纹、只读采集命令 |
| Secrets / 密钥 | SNMP communities, channel secrets and AI keys stay in the server-side database (mode 600), masked in the console, left out of configuration exports / 保存在服务器端数据库，界面遮蔽，导出不含 |
| AI / 人工智能 | AI integration tokens stored as SHA-256 hashes, scoped, IP-restricted and rate-limited; every change proposed by AI needs administrator approval and is audited / AI 改动须管理员批准并记录 |
| Audit / 审计 | Sign-ins, changes, licence issuing and AI actions are written to the audit log (default 180 days, up to 10 years) / 操作日志 |
| Licensing / 许可 | Licences verified offline with an RSA-2048 public key; no phone-home / 离线校验，无回连 |
| Vulnerabilities / 漏洞 | Private reporting through GitHub (SECURITY.md); fixes released for supported versions (SUPPORT.md) / 私密报告与修复政策 |

Independent penetration test: [待补充：测试机构与日期]. 第三方渗透测试：[待补充]。
