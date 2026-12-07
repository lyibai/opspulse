# Support and maintenance policy / 技术支持与维护政策

**Draft — terms to confirm before use / 草稿 — 对外使用前须确认条款**
Developer / 开发者: Lyibai.com

## 1. What is included while support is current / 支持期内包含

- New versions and security fixes of the purchased product line, released before the "support until" date in the
  licence. 许可证“技术支持截止”日期之前发布的新版本和安全修复。
- Help with installation, upgrade, licence activation and configuration questions. 安装、升级、激活与配置咨询。
- Investigation of defects that can be reproduced on a supported version. 可在受支持版本上复现的缺陷排查。

## 2. Not included / 不包含

- Changes to customer systems, networks or monitored devices; on-site work. 客户系统、网络、设备的改动；现场服务。
- Custom development, integrations or reports beyond the documented features (available on request). 定制开发。
- Problems caused by modified source code, unsupported operating systems or third-party software.
  因修改源码、不受支持的系统或第三方软件导致的问题。

## 3. Channels and hours / 渠道与时间

| Channel / 渠道 | Details / 说明 |
|---|---|
| E-mail / 邮件 | [待补充：支持邮箱] |
| Website / 网站 | https://lyibai.com |
| Security issues / 安全问题 | GitHub private vulnerability reporting (see SECURITY.md) / GitHub 私密漏洞报告 |
| Hours / 服务时间 | [待补充：服务时间，Brisbane time / 布里斯班时间] |

## 4. Response targets / 响应目标

Targets, not guarantees, unless a separate support agreement states otherwise. 为目标而非保证，另有协议的除外。

| Severity / 严重程度 | Example / 示例 | First response / 首次响应 |
|---|---|---|
| 1 — Critical / 严重 | monitoring stopped for every object, console unreachable / 全部停止采集、控制台无法访问 | [待补充] |
| 2 — High / 高 | a main function fails without a workaround / 主要功能失效且无替代办法 | [待补充] |
| 3 — Normal / 一般 | a function fails with a workaround, questions / 有替代办法的问题、咨询 | [待补充] |

## 5. Supported versions / 受支持版本

| Line / 产品线 | Version / 版本 | Status / 状态 |
|---|---|---|
| Standard / 标准版 | 1.6.x | supported / 支持 |
| Scale 1000 / 千台版 | 1.7.x | supported / 支持 |
| Scale 5000 / 五千台版 | 2.0.x | supported / 支持 |
| earlier / 更早版本 | ≤ 1.5 | security fixes only for 12 months after 07/12/2026 / 自 07/12/2026 起 12 个月内仅提供安全修复 |

A version is supported until 12 months after the next minor version of the same line is released.
同一产品线发布下一个次版本后，原版本继续支持 12 个月。

## 6. Customer responsibilities / 客户责任

Back up the database (System → Storage shows its location), keep the operating system patched, keep the console
behind HTTPS, and keep administrator accounts protected with MFA (enforced by default).
备份数据库、及时更新操作系统、保持 HTTPS 访问、管理员账号启用多因素认证（默认强制）。
