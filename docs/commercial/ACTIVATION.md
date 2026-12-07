# Ordering and licence activation / 订购与许可证激活

Developer / 开发者: Lyibai.com

## 1. What the customer sends / 客户提供的信息

| Item / 项目 | Example / 示例 |
|---|---|
| Licensee (legal entity name) / 被许可人（法定名称） | Example Pty Ltd |
| Contact e-mail / 联系邮箱 | it@example.com |
| Edition / 版本 | Professional / Enterprise |
| Monitored objects / 监控对象数量 | 300 (or unlimited for Enterprise / 企业版可不限) |
| Term / 期限 | perpetual or until DD/MM/YYYY / 永久或到期日 |
| Support and updates until / 技术支持与更新截止 | DD/MM/YYYY |

No hardware ID, server name or IP address is needed. 不需要硬件编号、服务器名或 IP。

## 2. Issuing (vendor) / 签发（厂商）

Licences are signed with the vendor private key (RSA-2048, SHA-256). The private key never leaves the vendor's
licence-issuing console or offline storage, and is never sent to a customer.
许可证由厂商私钥签名；私钥只在厂商签发控制台或离线介质中，绝不发给客户。

- Console: System → Licence issuing (vendor installations only) / 控制台：系统 → 许可证签发（仅厂商自用环境）
- Command line / 命令行: `python3 tools/license_tool.py issue --key KEY.json --licensee "Example Pty Ltd" --email it@example.com --edition pro --nodes 300 --expires 2027-06-30 --support 2027-06-30 --out example.lic` (dates in the tool are YYYY-MM-DD; `--nodes 0` = unlimited; no `--expires` = perpetual / 工具中日期格式为 YYYY-MM-DD)
- Every issued licence is recorded in the issuing register (licensee, edition, objects, dates, fingerprint).
  每份签发的许可证都会记入签发登记表。

## 3. Activation (customer) / 激活（客户）

1. Sign in as an administrator → System → Licence. 管理员登录 → 系统 → 许可证。
2. Paste the whole text from `-----BEGIN OPSPULSE LICENSE-----` to `-----END OPSPULSE LICENSE-----` and click Import.
   粘贴许可证全文并点击“导入”。
3. The page shows the licensee, edition, objects in use / allowed, expiry and support date. 页面显示授权信息。

Activation works offline: the licence is verified locally with the public key built into the product; no call to the
vendor is made. 激活无需联网，产品内置公钥在本地校验，不连接厂商服务器。

## 4. Renewal, upgrade, transfer / 续期、扩容、迁移

| Case / 情形 | What happens / 处理方式 |
|---|---|
| Renewal or more objects / 续期或增加数量 | a new licence file replaces the old one (import it the same way) / 签发新许可证，同样导入即替换 |
| Expiry / 到期 | the installation keeps running as the Free edition (5 objects); data is kept / 按免费版运行，数据保留 |
| Support date passed / 支持期满 | the installed version keeps working; new versions released after the date are not covered / 已装版本继续可用，之后发布的新版本不在范围内 |
| Move to a new server / 迁移到新服务器 | install, restore the database, import the same licence, remove it from the old server / 新服务器安装、恢复数据库、导入同一许可证，并从旧服务器移除 |
| Lost licence text / 许可证文本丢失 | the vendor re-sends it from the register / 厂商按登记表重新发送 |

## 5. Moving between product lines / 更换产品线

The licence is the same for Standard 1.6, Scale 1000 (1.7) and Scale 5000 (2.0). Upgrading the line does not need a new
licence unless the number of objects grows. 三条产品线通用同一许可证，只有数量增加时才需要新许可证。
