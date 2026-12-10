# Ordering and licence activation / 订购与许可证激活

Developer / 开发者: Lyibai.com

From release 1.6.2 every licence is **bound to one installation**, and activation stays **fully offline**: no
activation server, nothing is sent from the customer's server to the vendor.
从 1.6.2 起，许可证**绑定一个安装**，激活仍然**完全离线**：没有激活服务器，客户服务器不会向厂商发送任何数据。

## 1. What the customer sends / 客户提供的信息

| Item / 项目 | Example / 示例 |
|---|---|
| Licensee (legal entity name) / 被许可人（法定名称） | Example Pty Ltd |
| Contact e-mail / 联系邮箱 | it@example.com |
| Edition / 版本 | Professional / Enterprise |
| Monitored objects / 监控对象数量 | 300 (or unlimited for Enterprise / 企业版可不限) |
| Licence type / 授权方式 | subscription until DD/MM/YYYY, or perpetual with free updates until DD/MM/YYYY / 订阅（到期日）或永久授权（免费更新截止日） |
| Activation request code / 激活请求码 | `OPREQ2-...` copied from System → Licence / 从“系统设置 → 许可证”复制 |

The request code contains only: a random installation ID, hashes of three machine factors (machine-id, network card
addresses, system disk UUID — hashed, the values themselves are not included), a hash of a per-installation secret,
the software version and the number of monitored objects. No server name, IP address or business data.
激活请求码只包含：随机安装编号、三项硬件信息的哈希值（machine-id、网卡地址、系统盘 UUID，只含哈希不含原值）、
本安装密钥的哈希值、软件版本和监控对象数量。不含服务器名、IP 或任何业务数据。

## 2. Issuing (vendor) / 签发（厂商）

Licences are signed with the vendor private key (RSA-2048, SHA-256). The private key never leaves the vendor's
licence-issuing console or offline storage, and is never sent to a customer.
许可证由厂商私钥签名；私钥只在厂商签发控制台或离线介质中，绝不发给客户。

- Console: Licence issuing (vendor installations only): paste the request code, choose subscription or perpetual,
  sign. 控制台：许可证签发（仅厂商自用环境）——粘贴激活请求码，选择订阅或永久授权，签发。
- Command line / 命令行:
  `python3 tools/license_tool.py issue --key KEY.json --request OPREQ2-... --licensee "Example Pty Ltd" --email it@example.com --edition pro --nodes 300 --term subscription --expires 2027-06-30 --support 2027-06-30 --out example.lic`
  (perpetual: `--term perpetual --updates 2027-12-31`; dates in the tool are YYYY-MM-DD; `--nodes 0` = unlimited)
- Every issued licence is recorded in the issuing register: licensee, edition, objects, dates, bound installation,
  status (active / released / revoked). 每份许可证记入签发登记表，含绑定的安装和状态（有效 / 已释放 / 已吊销）。
- Customers on 1.6.1 or earlier can still receive a legacy (unbound) licence; tick "Legacy licence" in the console.
  1.6.1 及更早版本的客户仍可签发旧版（不绑定）许可证。

## 3. Activation (customer) / 激活（客户）

1. Sign in as an administrator → System → Licence. Copy the activation request code and send it to the supplier.
   管理员登录 → 系统设置 → 许可证，复制激活请求码发给供应商。
2. Paste the whole licence text (`-----BEGIN OPSPULSE LICENSE V2-----` … `-----END OPSPULSE LICENSE V2-----`) and click
   Import. 粘贴许可证全文并点击“导入”。
3. The page shows licensee, edition, licence type, expiry or update period, server binding and objects in use.
   "Licensed to <licensee>" appears in the header, on the sign-in page and at the foot of reports and notifications.
   页面显示授权信息；页眉、登录页、报告与通知底部显示“授权给 <客户>”。

The licence is verified locally with the public key built into the product. A copy imported on another installation is
refused; if forced into another database it runs as the Free edition.
许可证由产品内置公钥在本地校验；复制到其他安装会被拒绝导入，强行写入数据库也只按免费版运行。

## 4. Hardware changes, renewal, moving server / 硬件变更、续期、迁移

| Case / 情形 | What happens / 处理方式 |
|---|---|
| One hardware part replaced (NIC, disk, re-created machine-id) / 更换一个硬件部件 | no effect: 2 of 3 factors still match / 不受影响（3 项中 2 项一致即可） |
| Several parts replaced, or the whole server cloned / 更换多个部件或整机克隆 | the licence keeps working for 14 days with a warning; send the new request code for a replacement / 继续使用 14 天并提示，期间用新的激活请求码换发 |
| Moving to a new server / 迁移到新服务器 | on the old server click **Release** (re-verification required) → release code `OPREL2-...`; send it with the new server's request code; the vendor checks the release code and issues a replacement / 在旧服务器点“释放”得到释放码，与新服务器的激活请求码一起发给供应商，核对后换发 |
| Renewal or more objects / 续期或增加数量 | a new licence for the current request code replaces the old one / 按当前激活请求码签发新许可证，导入即替换 |
| Subscription expired / 订阅到期 | runs as the Free edition (5 objects); monitoring of the first 5 objects continues, data is kept / 按免费版运行，前 5 个对象继续监控，数据保留 |
| Perpetual licence, newer release than the update period / 永久授权，版本晚于免费更新期 | that release runs as Free; keep using a release from within the update period, or renew updates / 该版本按免费版运行；可继续使用更新期内发布的版本，或续订更新 |
| Licence revoked (leaked, contract ended) / 许可证被吊销 | the ID is listed in the signed revocation list shipped with the next release (or imported on the licence page); the installation then runs as Free / 编号写入签名的吊销清单，随新版本发布或在许可证页面导入后，按免费版运行 |
| Lost licence text / 许可证文本丢失 | the vendor re-sends it from the register / 厂商按登记表重新发送 |

Licences issued before 1.6.2 (legacy, unbound) keep working until they expire; the licence page marks them "not bound"
and they can be exchanged free of charge for a bound licence.
1.6.2 之前签发的旧版许可证继续有效直到到期，页面标注“未绑定服务器”，可免费换发为绑定许可证。

## 5. Moving between product lines / 更换产品线

The licence is the same for Standard 1.6, Scale 1000 (1.7) and Scale 5000 (2.0) and stays bound to the installation, so
upgrading in place keeps it. A new licence is needed only when the number of objects grows or the server changes.
三条产品线通用同一许可证，原地升级保留绑定；只有数量增加或更换服务器时才需要新许可证。
