# OpsPulse — Commercial Edition Pack / 商业版资料包

**Product / 产品:** OpsPulse — self-hosted server, network and facility monitoring with digital twin, big screens and AI assistant
**Developer / 开发者:** [Lyibai.com](https://lyibai.com)
**Copyright / 版权:** © 2026 Kai Fu (Lyibai.com). All rights reserved.

> Documents marked **Draft — legal review required** are working drafts. They must be reviewed by a qualified Australian
> lawyer before they are offered to customers.
> 标注 **草稿 — 需法律审阅** 的文件为工作草稿，对客户使用前须由具备资质的澳大利亚律师审阅。

## Product lines / 产品线

| Line / 产品线 | Branch / 分支 | Version / 版本 | Designed for / 设计规模 | Deployment / 部署 |
|---|---|---|---|---|
| Standard / 标准版 | `release/1.6` | 1.6.x | up to ~200 objects / 约 200 台以内 | `deploy-1.6.md` (on branch `release/1.6`) |
| Scale 1000 / 千台版 | `scale-1000` | 1.7.x | up to 1,000 objects / 1000 台以内 | [deploy-1.7.md](deploy-1.7.md) (also on branch `scale-1000`) |
| Scale 5000 / 五千台版 | `scale-5000` | 2.0.x | 1,000 – 5,000 objects / 1000–5000 台 | [deploy-2.0.md](deploy-2.0.md) (this branch / 本分支) |

All lines use the same licence files, accounts and configuration format; an installation can move up a line with an
in-place upgrade. 三条产品线使用同一种许可证文件、账号和配置格式，可原地升级到更高的产品线。

## Documents / 文件

**Start here / 先看这里：** [OVERVIEW.zh-CN.md](OVERVIEW.zh-CN.md) — product lines, load tests, one-command deployment, open items (Chinese) / 产品线总览、压测、一键部署、待办事项。

| Document / 文件 | Purpose / 用途 | Status / 状态 |
|---|---|---|
| [../../LICENSE](../../LICENSE) | End-user licence agreement / 最终用户许可协议 | Draft — legal review required / 草稿，需法律审阅 |
| [EDITIONS.md](EDITIONS.md) | Editions, product lines and what each licence covers / 版本、产品线与许可范围 | Final / 定稿 |
| [SYSTEM-REQUIREMENTS.md](SYSTEM-REQUIREMENTS.md) | Hardware, OS and network requirements per line, from load tests / 各产品线的硬件、系统与网络要求（来自压测） | Final / 定稿 |
| [ACTIVATION.md](ACTIVATION.md) | Ordering, licence activation, renewal, transfer, offline sites / 订购、激活、续期、迁移、离线环境 | Final / 定稿 |
| [SUPPORT.md](SUPPORT.md) | Support and maintenance policy, supported versions / 技术支持与维护政策、受支持版本 | Draft — terms to confirm / 草稿，条款待确认 |
| [PRIVACY.md](PRIVACY.md) | Privacy and data handling statement / 隐私与数据处理说明 | Draft — legal review required / 草稿，需法律审阅 |
| [SECURITY-OVERVIEW.md](SECURITY-OVERVIEW.md) | Security controls for customer security reviews / 供客户安全评审的安全措施说明 | Final / 定稿 |
| [UPGRADE.md](UPGRADE.md) | Upgrading between versions and lines, rollback / 版本与产品线之间的升级和回退 | Final / 定稿 |
| [../../SECURITY.md](../../SECURITY.md) | Vulnerability reporting / 漏洞报告 | Final / 定稿 |
| [../../THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md) | Third-party components and their licences / 第三方组件及许可 | Final / 定稿 |
| [../../CHANGELOG.md](../../CHANGELOG.md) | Release notes / 版本说明 | Final / 定稿 |
| [../loadtest/](../loadtest/) | Load test reports / 压测报告 | Final / 定稿 |

## Before the first sale / 首次销售前的事项

| Item / 事项 | Owner / 负责 | Status / 状态 |
|---|---|---|
| Lawyer review of LICENSE, PRIVACY.md, SUPPORT.md / 律师审阅许可协议、隐私说明、支持政策 | Kai Fu + lawyer | [待补充：来源] |
| Business registration and ABN for Lyibai.com sales / Lyibai.com 销售主体的商业登记与 ABN | Kai Fu | [待补充：来源] |
| Trade mark search for "OpsPulse" in target markets / “OpsPulse”在目标市场的商标检索 | Kai Fu | [待补充：来源] |
| Price list and payment method / 价格表与付款方式 | Kai Fu | [待补充：来源] |
| Support e-mail and hours / 支持邮箱与服务时间 | Kai Fu | [待补充：来源] |
| Independent penetration test / 第三方渗透测试 | external provider / 外部服务商 | [待补充：来源] |
| Vendor signing key kept offline only (remove copies from repositories, rotate) / 签发私钥只离线保存（从代码库删除副本并更换） | Kai Fu | recommended / 建议 |
