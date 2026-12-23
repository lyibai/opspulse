# OpsPulse 开发与文字标准

本文件是 OpsPulse 所有开发、文档和发布工作的统一标准，三条产品线（标准版、千台版、五千台版）都要遵守。标准以标准版分支 `main` 中的本文件为准，`scale-1000`、`scale-5000` 保持同一内容；修改标准也走同样的提交流程。

## 1. 对外文字

对外文字指客户能看到的一切内容：界面文字、`docs/` 下的文档、`README*`、`LICENSE`、`SECURITY.md`、`CHANGELOG.md`、`THIRD_PARTY_NOTICES.md`、安装与部署脚本的输出、安装包，以及 GitHub 上的提交说明。

1. **只写确定的内容，不写未完成的状态。** 不出现“草稿”“待补充”“待确认”“需律师审阅”“TBD”“即将推出”这类表述，也不加“草稿”横幅。
2. **没有的信息就不写，或者写“以订单或支持协议约定为准”。** 不能为了填满而编造数字、价格、日期、响应时间、认证、测试报告或客户案例。
3. **不出现任何 AI 编程助手、对话产品或自动化工具的产品名**，包括界面、文档、代码注释、测试数据和提交说明。AI 服务商选择列表只写服务商公司名（如 Anthropic、OpenAI）和它们的接口地址。
4. **示例只用中性名称**：域名 `example.com`，公司 `Example Pty Ltd`，令牌名 `opsbot`、`运维助手`。不使用真实客户或员工的数据。本仓库公开，不写线上服务器的地址、目录、端口、系统版本和内部部署流程，只保留 README 中的演示站点链接。
5. **统一信息：**

   | 项目 | 写法 |
   |---|---|
   | 开发者 | Lyibai.com |
   | 版权 | © 2026 Kai Fu (Lyibai.com) |
   | 网站 | https://lyibai.com |
   | 联系邮箱 | wwfu@outlook.com（技术支持、价格咨询、许可证订购） |
   | 价格 | 不公开价格表，统一写“请发邮件到 wwfu@outlook.com 咨询报价” |
   | 服务时间、响应时间 | 以订单或支持协议约定为准 |

6. **语言与格式。** 中文为主，英文用澳式英语（licence 作名词、license 作动词，organisation、analyse、centre、prioritise）。日期写成 DD/MM/YYYY，货币用 AUD，单位用公制，财年为 7 月至次年 6 月。
7. **中英文同步。** `docs/zh/` 和 `docs/en/` 文件同名、结构相同，一起修改。界面中文改动后，同步修改 `i18n/en.tsv`，再运行 `python3 tools/build_i18n.py` 重新生成 `static/lang-en.js`。
8. **语气。** 专业、简洁、直接，写清楚产品能做什么、怎么做，不夸大，也不自我贬低。

提交前必须运行文字检查，结果为 `clean` 才能提交：

```bash
python3 tools/check_text.py
```

## 2. 分支与版本

| 分支 | 产品线 | 版本号 |
|---|---|---|
| `main` | 标准版 | 与另外两条在维护分支统一（当前 2.52.1） |
| `scale-1000` | 千台版 | 与另外两条在维护分支统一（当前 2.52.1） |
| `scale-5000` | 五千台版 | 与另外两条在维护分支统一（当前 2.52.1） |
| `release/1.6` | 历史标准版 | 1.6.16，停止更新，仅保留历史 |

1. 共有的改动先在 `main` 上完成并通过测试，再分别合入 `scale-1000` 和 `scale-5000`；冲突时保留规模分支专属能力。`release/1.6` 已停止更新，不再合入新改动。
2. 只属于大规模线的改动（如节点、热备、读取进程）只在对应分支上修改。
3. 每次发布同时更新 `monitor_db.py` 的 `VERSION`、`hostagent.py` 的 `AGENT_VERSION`、`agent/monitor_agent.py` 的 `VERSION` 和 `CHANGELOG.md`，三条在维护分支使用同一发布号；`deploy/get.sh` 里的 `LINE=` 每个分支保持自己的值。
4. 不保留临时分支和标签；同步或修复用的临时分支在合并后立即删除，远端只保留上表四个分支。

## 3. 提交

1. 作者和提交人统一为 `Kai Fu <wwfu@outlook.com>`：

   ```bash
   git -c user.name="Kai Fu" -c user.email="wwfu@outlook.com" commit
   ```

   推送前确认本次所有提交的作者和提交人都是这一身份（每行都应是 `Kai Fu <wwfu@outlook.com> | Kai Fu <wwfu@outlook.com>`）：

   ```bash
   git log --format='%an <%ae> | %cn <%ce>' origin/<分支>..HEAD
   ```

2. 提交说明只写改动内容，不附加其他署名行（如 `Co-Authored-By`）或工具链接。
3. 不提交任何密钥和本地数据：`secret.key`、`vault.key`、厂商签发密钥、`*.env`、数据库文件、`dist/`、测试产物（如 `tests/last_sbom.json`）。

## 4. 代码

1. 运行环境为 Linux + systemd + Python 3.6 及以上版本，只用标准库。新代码不能使用 Python 3.6 不支持的语法或模块。
2. 密码、令牌、私钥等敏感信息不写入日志、审计记录、报表，也不发送给 AI 服务商；页面上显示时要脱敏。
3. 会修改服务器或配置的操作（包括 AI 助手和外部接入发起的操作）都必须经过管理员确认和身份再验证，并写入操作日志。
4. 新功能和修复都要配套测试（`tests/*_test.py` 为接口测试，`tests/ui*.py` 为浏览器测试）。提交前，相关测试必须全部通过。

## 5. 发布与部署

1. 一键安装入口为 `deploy/get.sh`（`--line standard|1000|5000`），离线安装包由 `deploy/package.sh` 生成，并附带 `.sha256` 校验文件。
2. 安装包只包含安装需要的文件：`tests/`、`dist/`、`vendor/` 不进入安装包（由 `.gitattributes` 的 `export-ignore` 控制）。新增内部文件时同步更新 `.gitattributes`。
3. 发布前检查：
   - `python3 tools/check_text.py` 结果为 `clean`；
   - 相关测试通过；
   - `bash deploy/get.sh --dry-run` 预览正常；
   - 中英文文档已同步，`CHANGELOG.md` 已更新。
4. 升级线上环境前先备份数据库和代码，按 `docs/zh/upgrade.md` 操作。

## 6. GitHub 协作

1. Issue 使用 `.github/ISSUE_TEMPLATE/` 中的模板（问题报告、功能建议）；安全漏洞只按 [SECURITY.md](SECURITY.md) 私密报告。
2. Pull Request 按 `.github/PULL_REQUEST_TEMPLATE.md` 填写改动、影响范围和测试结果。
3. 推送到 `main`、`scale-1000`、`scale-5000` 和每个 Pull Request 都会自动运行 `.github/workflows/checks.yml`：Python 与 JavaScript 语法、`tools/check_text.py`、英文词典是否已重新生成、`tests/v2521_test.py`、`tests/login_security_test.py` 与 `tests/deploy_test.py`。检查未通过不合并。
