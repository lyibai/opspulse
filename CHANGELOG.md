# Release notes / 版本说明

Versions are released together for the three actively maintained product lines: Standard (branch `main`), Scale 1000 (`scale-1000`) and Scale 5000 (`scale-5000`). From 2.30.1 they share one release number; `release/1.6` remains a legacy branch. Dates are DD/MM/YYYY.
三条在维护的产品线同时发布：标准版（`main`）、千台版（`scale-1000`）、五千台版（`scale-5000`）。从 2.30.1 起共用同一发布号；`release/1.6` 保留为历史分支。日期格式 DD/MM/YYYY。

## 2.52.9 — 02/01/2027

- Platform update notice: open console tabs poll `/api/version` every 5 minutes and on tab focus (`visibilitychange`), showing a dismissible banner (`#verBar`) with a reload button when the server version changes.
  平台版本更新提示：已打开的页面每 5 分钟及切回标签页时检查 `/api/version`，检测到版本变化后显示可关闭提示条（`#verBar`）与“立即刷新”按钮。
- Agent upgrade flow: console and `/api/admin/servers` now mark outdated and lite agents (`outdated`, `lite`, `outdated_count`) with upgrade badges and in-place upgrade commands (`--upgrade` / `-Upgrade` / `-Upgrade -Lite`); `.ps1` downloads return the actual filename in `Content-Disposition`.
  旧版 Agent 标记与原地升级：页面与接口标出 `outdated`、`lite`、`outdated_count` 与“可升级”徽章，并提供原地升级命令（`--upgrade` / `-Upgrade` / `-Upgrade -Lite`）；`.ps1` 下载响应头按实际文件名返回。
- Windows compatibility & lite agent: added pure PowerShell 3.0+ `agent/monitor_agent_lite.ps1` (`2.52.9-lite`, push only, no Python, no `Add-Type`, CIM with WMI fallback, TLS 1.2) covering Windows 7 SP1 (WMF 3.0 + KB3140245), Server 2008 R2 / 2012 R2 / 2016, Windows 10/11 and Server 2019–2025; updated standard Windows agent CPU time and device-type detection; added Windows CI (`windows-2022`, `windows-latest`) and concurrency cancellation to `agent-platforms`.
  Windows 兼容与低配版 Agent：新增纯 PowerShell 3.0+ 低配版 `agent/monitor_agent_lite.ps1`（`2.52.9-lite`，仅主动推送、无 Python、无 `Add-Type`、CIM 优先 WMI 回退、TLS 1.2），覆盖 Windows 7 SP1（需 WMF 3.0 + KB3140245）、Server 2008 R2 / 2012 R2 / 2016、Win10/Win11 与 Server 2019–2025；补齐标准版 Windows CPU 时间与设备类型识别；`agent-platforms` 新增 Windows 实机矩阵与 `concurrency` 取消旧排队。
- AI assistant diagnostics: added 5 read-only diagnostic tools (`agent_overview`, `platform_health`, `server_trend`, `cert_expiry`, and admin-only redacted `audit_recent`), expanded `PS_READ_VERBS` (`group-`, `resolve-dnsname`), updated `RULES`, added the Windows matrix and `troubleshoot` section to `guide.py`, and synced `static/ai.js` tool labels with 3 bilingual quick prompts.
  AI 助手诊断升级：新增 5 个只读诊断工具（`agent_overview`、`platform_health`、`server_trend`、`cert_expiry` 与仅管理员且脱敏的 `audit_recent`），扩展 `PS_READ_VERBS`（`group-`、`resolve-dnsname`），升级 `RULES`，补充 `guide.py` Windows 兼容矩阵与 `troubleshoot` 章节，同步 `static/ai.js` 工具中文标签与 3 个中英快捷提问。
- No database schema or setting changes.
  无数据库结构或设置项变更。

## 2.52.8 — 01/01/2027

- Security: `POST /api/admin/hostagent/*` now enforces administrator privileges and rejects non-admin accounts with HTTP 403 (tokens, fallback reporting addresses, device overrides and agent revoke/delete).
  安全修复：`POST /api/admin/hostagent/*` 补齐管理员权限校验，普通只读账号调用（令牌、备用上报地址、设备类型覆盖、吊销/删除 Agent）一律返回 403。
- Security & licence enforcement: `monitor_agent.py status` and network error messages now mask proxy credentials (`user:pass@`); push-mode agent reports now respect enabled state and licence limits (including `max_endpoints`); `tools/fetch_agent_python.py` rejects unsafe symlinks/hardlinks/device nodes and updates both macOS architectures atomically; `/agent/python/*` streams files in 64 KB chunks instead of loading the archive into memory.
  安全加固与许可证校验：`monitor_agent.py status` 与网络报错对代理口令脱敏；推送模式 Agent 上报纳入对象启用状态与许可证上限校验（含 `max_endpoints`）；`tools/fetch_agent_python.py` 拒绝不安全的软硬链接与设备文件并实现双架构原子落盘；`/agent/python/*` 改为 64 KB 流式发送。
- Monitoring agent & alerts: sleeping endpoints now preserve existing active alerts instead of falsely resolving them and show a sleeping status on the test button; command-line `--server-alt` addresses are preserved separately from platform-pushed fallback addresses (and `enroll` now returns platform fallback addresses); pull-mode agents sync `device_type` and `endpoint` status; Windows `netstat -ano` listening port parsing fixed; Python 3.6 UTF-8 output under C / POSIX locales fixed without closing underlying buffers; ZFS quota datasets, macOS background update caching, FreeBSD memory sysctl guard, installer CA/whitespace/temp-file/direct-proxy handling and Unix service scripts hardened.
  监控 Agent 与告警修复：终端设备休眠期间保留既有活跃告警不再误恢复，“测试”按钮提示休眠状态；命令行 `--server-alt` 与平台下发备用地址分开保存不再被清空（注册接口同步返回平台备用地址）；拉取模式同步 `device_type` 与 `endpoint` 标记；修复 Windows 监听端口解析；修复 Python 3.6 无语言环境打印中文报错；加固 ZFS 配额数据集、macOS 后台更新缓存、FreeBSD 内存校验、安装脚本（`--ca-file`、空格清洗、临时文件校验替换、`-Proxy direct`、TLS 协议保留）及 Unix 服务管理细节。
- TLS certificates (Scale 1000 & Scale 5000): synchronised `ec-384` certificate issuance/re-issuance for `acme.sh` 3.1.8+ across the scale product lines.
  证书兼容（千台版 / 五千台版）：同步新装与重签证书改用 `ec-384`（兼容 `acme.sh` 3.1.8+）。
- No database structure or setting changes.
  无数据库结构或设置项变更。

## 2.52.7 — 30/12/2026

- Monitoring agent for macOS and more Unix systems. Tested on real machines in GitHub Actions on every agent change: macOS 15 (Apple silicon and Intel), FreeBSD, OpenBSD, NetBSD, Oracle Solaris 11.4 and OmniOS; AIX is supported but not tested on a real machine. Each system starts the agent with its own service manager (launchd, rc.d, rcctl, SMF, SRC).
  监控 Agent 支持 macOS 和更多 Unix 系统。每次修改 Agent 都在 GitHub Actions 上实机测试：macOS 15（Apple 芯片、Intel）、FreeBSD、OpenBSD、NetBSD、Oracle Solaris 11.4、OmniOS；AIX 已支持，但未做实机测试。各系统用自带的服务管理开机启动（launchd、rc.d、rcctl、SMF、SRC）。
- macOS: memory follows Activity Monitor, APFS disks follow About This Mac; network traffic, processes and listening ports fixed. New Mac tab: model, chip, battery (charge, health, cycles), thermal throttling, FileVault, firewall, SIP, Gatekeeper and pending software updates, with alerts (memory pressure, throttling and SIP off are warnings; FileVault off, battery health below 80% and pending updates are info).
  macOS：内存与“活动监视器”一致，APFS 磁盘与“关于本机”一致；修正网络流量、进程和监听端口。新增“Mac”标签页：机型、芯片、电池（电量、健康度、循环次数）、过热降频、FileVault、防火墙、SIP、Gatekeeper、待装系统更新，并带告警（内存压力严重、降频、SIP 关闭为警告；FileVault 未开启、电池健康度低于 80%、有待装更新为提示）。
- Laptops and desktops are endpoints: when asleep or shut down they show “Asleep” instead of raising a down alert, and alert only after a set time offline (default 72 hours, under Runtime & intelligence). The device type can be set by hand. When the licence states a number of endpoints, endpoints are counted separately and do not use monitored-object slots; otherwise they count as before.
  笔记本和台式机按终端设备处理：休眠或关机时显示“休眠中”，不按宕机告警，离线超过设定时长才告警（默认 72 小时，在“运行与智能”里设置）；设备类型可以手工指定。许可证写明终端设备数量时，终端设备单独计数、不占监控对象数；没有写明时照旧计数。
- Reporting from any network: up to 5 fallback reporting addresses (Monitoring Agent page); when the primary address cannot be reached the agent tries the next one and remembers the one that works. HTTP proxy support (`--proxy`, or the system proxy). The page includes an Nginx example that exposes only the two agent paths to the internet.
  内网、公网都能上报：“监控 Agent”页可设最多 5 个备用上报地址，主地址连不上时 Agent 自动改用下一个并记住连得上的地址；支持 HTTP 代理（`--proxy`，或沿用系统代理）。页面附 Nginx 示例，公网只开放 Agent 用的两个路径。
- A Mac without Python can still install the agent with one command: the installer downloads a standalone Python (PSF licence) from the platform and checks its SHA-256. The administrator prepares it once with `python3 tools/fetch_agent_python.py` (or `--from-dir` offline); the Monitoring Agent page shows whether it is ready.
  没有 Python 的 Mac 也能一条命令安装 Agent：安装脚本从平台下载独立版 Python（PSF 许可）并校验 SHA-256。管理员在平台上运行一次 `python3 tools/fetch_agent_python.py` 准备（离线时用 `--from-dir`），“监控 Agent”页显示是否已准备好。
- Fixes: the install command showed `--token [object Object]`, and the Windows PowerShell install failed; the macOS installer failed with “unbound variable” under sudo; disks in one ZFS pool are listed once; FreeBSD disk I/O and process list; untranslated texts in the English agent list.
  修复：安装命令显示 `--token [object Object]`、Windows PowerShell 无法安装；macOS 安装脚本在 sudo 下报“变量未定义”；同一 ZFS 池的磁盘只列一项；FreeBSD 磁盘读写与进程列表；英文界面 Agent 列表未翻译的文字。
- Database: new agent columns (device type) are added automatically on first start. Agents of earlier versions keep working; upgrade them to get the new collection.
  数据库：首次启动时自动增加 Agent 设备类型字段。旧版 Agent 继续可用，升级后才有新增的采集项。

## 2.52.6 — 28/12/2026

- Passkeys: deleting an account now also deletes its passkeys, third-party sign-in bindings, group memberships, devices and sessions. Before, an account re-created with the same name was treated as already having two-step verification (it was asked for a passkey it never registered, and the old passkeys still worked for it). Leftovers from accounts deleted by earlier versions are removed when you upgrade.
  通行密钥：删除账号时一并删除其通行密钥、第三方登录绑定、分组成员、设备与会话。原来同名重建的账号会被当成已设置二次验证（登录时要求一个从未登记的通行密钥，旧密钥仍能登录）。升级时清理旧版本删除账号留下的残留。
- Passkeys only work at the address they were registered at. Sign-in, confirmation of sensitive actions and adding a passkey now use only the passkeys registered at the current address; if all of an account's passkeys belong to another address, the message names it. The passkey list shows keys registered at another address. Adding the same device twice gives a clearer message.
  通行密钥只在登记时的网址下有效：登录、敏感操作确认和添加时只使用当前网址登记的密钥；账号的密钥都在其他网址登记时，提示写明是哪个网址；密钥列表标出其他网址登记的密钥；同一设备重复添加时提示更清楚。
- No database structure or setting changes.
  无数据库结构或设置项变更。

## 2.52.5 — 27/12/2026

- New product icon: a blue gradient hexagon with a white pulse line and a teal “online” dot, used for the browser tab, bookmarks, the console logo and the digital twin display pages (which had no tab icon before). Added `favicon.ico` (16, 32 and 48 px) for browsers that do not use SVG icons, now returned at `/favicon.ico`, and a 180 px icon for “Add to Home Screen” on phones. A custom logo set under System settings → Branding still replaces both. No database or setting changes.
  新图标：蓝色渐变六边形配白色脉搏线和青绿色“在线”点，用于浏览器标签、书签、控制台 Logo 和数字孪生大屏页（这些页面原来没有标签图标）。新增 `favicon.ico`（16、32、48 像素），供不使用 SVG 图标的浏览器使用，`/favicon.ico` 现在返回它；新增 180 像素的手机“添加到主屏幕”图标。在“系统设置 → 品牌与外观”上传的自定义 Logo 仍会替换这两处。无数据库或设置变更。
- Third-party notices: THIRD_PARTY_NOTICES.md now also lists xterm.js and xterm-addon-fit (MIT), the Rajdhani font (SIL Open Font License 1.1) and the optional Python libraries that are not shipped; COMMERCIAL-LICENSE.md section 7 lists the font as well.
  第三方声明：THIRD_PARTY_NOTICES.md 补充 xterm.js、xterm-addon-fit（MIT）、Rajdhani 字体（SIL Open Font License 1.1）和不随产品附带的可选 Python 库；COMMERCIAL-LICENSE.md 第 7 条同步列出该字体。

## 2.52.4 — 25/12/2026

- Licence page: “View pricing” now opens the pricing website https://www.lyb-world.com/pricing/ in the interface language (previously the pricing document on GitHub). The README, Overview and Licensing documents also give the website address.
  许可证页：“查看价格”改为按界面语言打开价格网站 https://www.lyb-world.com/pricing/ （原为 GitHub 上的价格文档）；README、产品介绍和许可证文档同时给出网站地址。
- Sign-in page: a cookie notice floats at the bottom the first time a visitor opens it. It states that only essential cookies are used (to keep users signed in and to open shared links; none for advertising or tracking). After “Got it” it is not shown again in that browser (remembered in the browser's local storage, not in a cookie). Administrators can turn it off under System settings → Branding (on by default). No database schema change.
  登录页：访客首次打开时底部悬浮显示 Cookie 提示，说明只使用必要的 Cookie（保持登录状态和打开共享链接，不用于广告或跟踪）；点“知道了”后该浏览器不再显示（记在浏览器本地存储里，不另设 Cookie）。管理员可在“系统设置 → 品牌与外观”关闭（默认开启）。无数据库结构变更。

## 2.52.3 — 25/12/2026

- Licence page: on the open-source edition it now shows how many of the 20 devices are in use (with a notice near and at the limit), a “View pricing” link and an “Order by e-mail” button that opens a message already containing this installation's activation request code, version and enabled count; when a commercial licence expires within 60 days or has expired, it offers “Renew by e-mail” instead. The limit messages shown when adding objects point to this page. No network request is made by the product.
  许可证页：开源版显示 20 台中已启用的数量（接近和达到上限时有提示），并提供“查看价格”链接和“邮件订购”按钮，邮件里已填好本安装的激活请求码、版本和已启用数量；商业版许可证 60 天内到期或已到期时改为“邮件续订”。新增监控对象时的数量上限提示指向该页面。产品本身不发起任何网络请求。
- Pricing: published in docs/zh/pricing.md and docs/en/pricing.md (and a standalone page, site/pricing/index.html), linked from the README, Overview and Licensing documents.
  价格：发布在 docs/zh/pricing.md 与 docs/en/pricing.md（另有独立网页 site/pricing/index.html），README、产品介绍和许可证文档均已链接。

## 2.52.2 — 24/12/2026

- Licensing: the free edition becomes the open-source edition, released under the Business Source License 1.1 (LICENSE). Production use is free with up to 20 devices per installation (previously 5 monitored objects), with every feature; each version converts to the Apache License 2.0 four years after its release. More than 20 devices need a commercial (Professional or Enterprise) licence, whose terms moved to COMMERCIAL-LICENSE.md. Existing licence files keep working unchanged. The licence page, messages and documentation use the new edition name.
  许可：免费版改为开源版，按 Business Source License 1.1（LICENSE）发布。每套安装 20 个设备以内可免费用于生产环境（原为 5 个监控对象），全部功能可用；每个版本发布满 4 年后自动转为 Apache License 2.0。超过 20 个设备需购买商业版（专业版或企业版）许可证，条款移到 COMMERCIAL-LICENSE.md。已签发的许可证不受影响。许可证页面、提示和文档使用新的版本名称。

## 2.52.1 — 22/12/2026

- Custom reports: server availability, check counts and CPU / memory / disk peaks now come from the same daily and hourly summaries as the Analysis page, so long ranges open faster and the figures match that page; "Alerts triggered" now also counts website alerts; alert counts per server use one query. A report ID that is not a number returns "not found" instead of a server error. Report titles, PDFs and notification tags use the configured brand name.
  自定义报表：服务器可用率、采集次数和 CPU / 内存 / 磁盘峰值改为读取与运行分析相同的日 / 小时汇总，长时间范围打开更快，数字与运行分析一致；“告警触发”加上网站告警；每台服务器的告警次数一次查询完成。报表 ID 不是数字时返回“不存在”而不是服务器错误。报表标题、PDF 和通知标签使用已设置的品牌名称。
- Restore drill: only one drill runs at a time (a second request is told to wait); the copy of vault.key used for verification is deleted right after the check; database copies are kept for the latest 2 drills and older ones are removed, while all reports are kept, so repeated drills no longer fill the disk.
  恢复演练：同一时间只运行一次演练（再次发起会提示稍后再试）；校验用的 vault.key 副本校验后立即删除；只保留最近 2 次演练的数据库副本，较早的删除，报告全部保留，多次演练不再占满磁盘。
- Traces (APM): token checks no longer rewrite the whole token list on every upload. Last-used time is written at most every 5 minutes, and only for that token, so a token deleted at the same moment is no longer written back; tokens are compared in constant time. Tail sampling reads only the traces that are due instead of every pending span every 5 seconds; alert rules count errors in SQL and read at most 50,000 durations for percentiles; trace depth is computed without recursion, so very deep traces open; table checks run once per process.
  调用链（APM）：令牌校验不再在每次上报时整份重写令牌列表；最近使用时间最多 5 分钟写一次且只改这一个令牌，同时被删除的令牌不会被写回；令牌比较改为常量时间。尾部采样只读取到期的 Trace，不再每 5 秒读出全部待决策 span；告警规则用 SQL 计数，百分位最多读取 5 万条耗时；调用链层级改为非递归计算，层级很深的调用链也能打开；建表检查每个进程只做一次。
- SCIM: the same token write-back fix as for traces (a token deleted or rotated at the same moment is no longer restored), with constant-time comparison.
  SCIM：与调用链相同的令牌写回修复（同时删除或轮换的令牌不会被写回），并改为常量时间比较。
- SLO: objects of the same type are looked up together for each time window instead of four lookups per objective.
  SLO：同类型对象在每个时间窗内一次查完，不再每个目标单独查 4 次。
- Logs: filtering by source prefix treats `%` and `_` in the source name literally.
  日志：按来源前缀筛选时，来源名里的 `%` 和 `_` 按字面匹配。
- Configuration as code: an import that would add more enabled objects than the licence allows is rejected with the reason, instead of being imported while the collector monitors only the first objects allowed.
  配置即代码：导入会新增的已启用对象超出许可证允许数量时，整体拒绝并说明原因；原来会照常导入，而采集器只采集许可证允许的前若干台。
- Monitored objects list no longer fails with a server error when `ssh-keygen` is missing on the monitoring server; an external command that cannot be started is reported as an error.
  监控服务器上缺少 `ssh-keygen` 时，监控对象列表不再报服务器错误；无法启动的外部命令按错误返回。
- Notification titles from log rules and network discovery use the product's default tag and are replaced by a custom tag when one is set.
  日志规则和网络发现的通知标题使用产品默认标签，设置了自定义标签时替换为自定义标签。
- English interface: the restore drill, high availability, traces, logs, reports, agent install, configuration as code, SCIM, approvals and the section headings, upgrade, support, external API and customisation parts of System settings are translated; paragraphs that span several lines in the page are now matched. The User guide and the long descriptions in the API and MCP tool catalogue are still in Chinese.
  英文界面：补齐恢复演练、高可用、调用链、日志、报表、Agent 接入、配置即代码、SCIM、待审批，以及系统设置的分区标题、系统升级、获取支持、对外 API、定制服务；页面里跨行的长段落现在也能匹配。用户手册以及 API / MCP 工具目录中的长说明仍为中文。
- AIOps: the "Open" filter now lists findings taken over by someone (including those handled by the AI after an inspection), matching the "Open" count at the top. Previously, once the AI had taken over findings, the count showed them but the list said there were none. "Not taken over" lists only findings nobody has taken over. The AI tool `aiops_findings` uses the same default.
  智能运维：“待处理”筛选包含已接手的发现（含巡检后交给 AI 处理的），与顶部“待处理”计数一致；原来 AI 接手后计数有数字、列表却显示“没有发现”。新增“未接手”筛选只看还没人接手的。AI 工具 `aiops_findings` 默认口径同步修改。
- Day-to-day admin pages review: the weekly report preview no longer fails with HTTP 500 when a baseline record is incomplete; copy buttons now fall back from the clipboard API to selection copy and then to a manual-copy box instead of failing silently.
  日常管理页复查：周报预览在基线记录不完整时报 500，改为按检查结果现算；复制按钮在浏览器拒绝剪贴板时报错或无反应，统一改为三级兜底（剪贴板 → 选区复制 → 手动复制浮层）。
- Monitored objects: search, status / type / group filters, and bulk actions on selected rows (enable, disable, notifications off or on, change group, test), with per-object failure reasons. Reordering is hidden while a filter is active.
  监控对象：新增搜索、状态 / 类型 / 分组筛选和勾选批量操作（启用、停用、关闭或恢复通知、改分组、批量测试），失败的逐台列出原因；筛选时隐藏上下移排序。
- Templates: search and filters (in use, unused, built-in, custom, collection method); export a template as JSON and import it on another installation (overwrite is confirmed). Database collection methods now show readable names.
  监控模板：新增搜索与筛选（使用中、未使用、内置、自定义、采集方式），单个模板可导出为 JSON 并在另一套平台导入（同 ID 先确认覆盖）；数据库模板的采集方式显示中文名。
- Alerts and notifications: per-server override inputs show the global default as a grey placeholder, with search and "customised / notifications off" filters. Websites: search and "failing / certificates to watch / disabled" filters.
  告警与通知：“按服务器覆盖”的输入框显示全局默认值作为灰色占位（说明里写了但原来没有），并可搜索、只看已单独设置或不发送通知的服务器。网站与证书：新增搜索和“异常 / 证书需关注 / 已停用”筛选。
- Approvals: new decision history for the last 7 / 30 / 90 days with search and CSV export.
  待审批：新增“处理记录”，列出近 7 / 30 / 90 天已确认、已拒绝的变更和执行结果，可搜索、导出 CSV（原来处理后条目直接消失）。
- Tickets: status counts follow what the account can see; % and _ in search match literally; CSV export and a notice when the list is truncated; the SLA table no longer overflows on phones.
  工单：状态按钮上的数字按可见范围计数（原来是全库数，分组管理员看到的数字比列表多）；搜索里的 % 和 _ 按字面匹配；新增导出 CSV 和“只显示前 N 条”提示；手机上“对接与 SLA”的表格不再撑出屏幕。
- File upload: search target servers, select all shown, clear, and see how many are selected.
  文件上传：目标服务器可搜索、全选显示的、清空，并显示已选数量。
- Security: "Re-check all" now runs as one background job (2 servers at a time) with live progress on the button; before, servers beyond the 4 concurrent scans were rejected while the page reported success.
  安全检查：“全部重新检查”改为一个后台批任务（同时 2 台），按钮显示进度；之前超过 4 个并发的服务器会被拒绝，页面却提示已开始。
- Account: the change-password form checks empty fields and mismatches before sending, and reusing the current password is refused.
  个人设置：修改密码先在页面上检查必填与两次输入一致，且不能与当前密码相同。
- Accounts: search by username, email or note; filter by role and by status (disabled, 2FA off, no sign-in for 90 days, never signed in); CSV export.
  账号管理：按用户名、邮箱、备注搜索，按角色和状态（已停用、未开启二次验证、90 天未登录、从未登录）筛选，可导出 CSV。
- Alert history: content search; the table and CSV export follow the search, the period statistics stay unchanged.
  告警历史：增加内容搜索，表格与导出跟随搜索，上方统计仍按整个时段。
- Audit log: filter by account and by action (the API already supported both); `%` and `_` in the search match literally.
  操作日志：增加按账号、按操作类型筛选（接口原已支持）；搜索中的 `%`、`_` 按字面匹配。
- Groups: the device and site assignment dialog can check or uncheck all shown items and shows the checked count.
  分组：设备与网站分配弹窗可一次勾选 / 取消当前显示的对象，并显示已勾选数量。
- CSV exports (alert history, analysis, custom reports, network discovery, accounts, approvals, tickets) prefix text that starts with `=`, `+`, `-` or `@`, so spreadsheet programs do not run it as a formula; plain numbers are unchanged.
  各处 CSV 导出（告警历史、运行分析、自定义报表、内网发现、账号、审批、工单）对以 `=`、`+`、`-`、`@` 开头的文字加前缀，避免表格软件当作公式执行；纯数字不变。
- Cloud accounts and templates: an `id` of the wrong type now returns 400 instead of an internal error. Long paths in security hints wrap instead of overflowing.
  云账号与云模板：`id` 类型不对时返回 400，不再报服务器内部错误；安全检查提示里的长路径可自动换行。
- Trend charts: down-sampling now returns exactly the requested number of points. Before, a series slightly over the limit (such as 289 five-minute buckets for 24 hours) was halved.
  趋势图：抽样正好返回所需点数；之前点数略超上限（如 24 小时 5 分钟桶因首尾不对齐得到 289 个）时会减半。
- English interface: the sidebar group "系统" shows "System" instead of "OS" (new `data-en` attribute for context-specific wording), and the "使用说明" menu item has an English label.
  英文界面：侧栏分组“系统”不再显示为“OS”（新增 `data-en` 指定写法），“使用说明”菜单补英文。
- Documentation: the user guide now covers Pending approval, Log search, Traces & APM, Cloud, Monitoring Agent, Runtime & intelligence, Configuration as code, Custom reports, Restore drill, High availability, tenants and SCIM, with the current sidebar; the installation guide adds OTLP gRPC and the high-availability standby; the older top-level Chinese documents now point to `docs/zh/`. Added GitHub issue / pull request templates and automated checks; removed a stray `.gitignore.rej`.
  文档：使用说明补齐待审批、日志检索、调用链与 APM、云资源、监控 Agent、运行与智能、配置即代码、自定义报表、恢复演练、高可用、租户与 SCIM，侧栏说明改为当前菜单；安装部署补充 OTLP gRPC 与高可用备机；`docs/` 下旧的中文文档改为指向 `docs/zh/`。新增 GitHub 问题 / 合并请求模板与自动检查；删除误提交的 `.gitignore.rej`。
- Sign-in security review: the failed-login counter keeps only keys that actually failed and is swept regularly (every random user name used to leave an entry, so memory only grew); passkey sign-in no longer uses a counter shared by all users (five invalid credentials from anyone used to block passkey sign-in for everyone for 15 minutes); when Nginx does not pass X-Real-IP, the last X-Forwarded-For entry is used (the first can be forged to bypass per-IP limits and the terminal source allow-list); disabled accounts are checked against the password too, so response time no longer reveals account state; a wrong current password when changing your own password counts as a failure and is audited; third-party sign-in is limited to 30 starts per source IP per minute. Added `tests/login_security_test.py`.
  登录安全复查：登录失败计数只记录真正失败过的键并定期清理；通行密钥登录去掉全站共用的计数键；Nginx 未传 X-Real-IP 时改取 X-Forwarded-For 最后一项；已停用账号同样校验密码；修改自己密码时当前密码错误计入失败次数并写操作日志；第三方登录每个来源 IP 每分钟最多发起 30 次。新增 `tests/login_security_test.py`。
- No database or configuration change. Added `tests/v2521_test.py`.
  无数据库与配置变更；新增 `tests/v2521_test.py`。

## 2.52.0 — 22/12/2026

- Analysis page redesigned. Every range is compared with the previous period of the same length: overall availability, objects below 99.9%, alerts, mean time to recover (MTTR) and to acknowledge (MTTA), average CPU and memory, each with the change from the previous period. Charts show availability distribution, alerts per hour or per day, resource usage distribution, top CPU, memory and disk peaks, and daily availability. Key findings list objects by fixed rules: availability below 99.9%, CPU or memory peak at 90% or higher, disk peak at 85% or higher, CPU or memory average at least 10 points above the previous period, websites at least 50% and 100 ms slower, 5 or more alerts, and idle servers that could be downsized. Alert handling shows triggered, resolved and unresolved alerts, the longest one and the most frequent types; groups have their own summary; the detail table adds “vs previous” columns. Click any object to open its trend for the same range. Whole days are read from the daily summaries, so the page opens faster with many objects.
  运行分析页改版：任意时间范围自动与上一个等长时段对比，显示整体可用率、未达 99.9% 的对象、告警、平均恢复时长（MTTR）、平均确认时长（MTTA）、平均 CPU 与内存，并标出较上期变化；图表包括可用率分布、每小时或每日告警、资源使用分布、CPU / 内存 / 磁盘峰值排行、每日可用率；“重点发现”按固定规则列出可用率低于 99.9%、CPU 或内存峰值 ≥ 90%、磁盘峰值 ≥ 85%、CPU 或内存均值比上期高 10 个百分点以上、网站响应慢 50% 且至少慢 100 ms、告警 5 次以上、闲置可降配的对象；告警处置显示触发、恢复、未恢复、持续最久的一次和告警最多的类型；新增分组汇总；明细表增加“较上期”列。点击任一对象打开同一时间范围的趋势图。整天的数据改读日汇总，对象多时打开更快。
- AI analysis on the Analysis page: one click hands the page's data for the selected range (the same numbers as on the page, without connection details) to the AI assistant, which writes a conclusion, risks, likely causes, prioritised actions and capacity advice. The report appears on the page and can be continued in the AI assistant. The button shows when the AI assistant is enabled for the account.
  运行分析新增“AI 分析”：一键把所选时间范围的数据（与页面数字一致，不含连接信息）交给 AI 助手，生成总体结论、风险、原因推断、按优先级的建议动作和容量建议；报告显示在页面上，可转到 AI 助手继续追问。账号可用 AI 助手时显示按钮。
- High availability: collector leases now use the database server's clock, so a node whose clock runs fast can no longer take the lease early. The active collector renews its lease in the background, so a collection cycle longer than the lease no longer lets the standby start collecting halfway through; if the main loop stalls for 30 minutes renewal stops and the standby takes over; a node that loses the lease during a cycle discards that cycle's results. `systemctl stop` now releases the lease, so the standby takes over within seconds instead of after the lease expires. With several web replicas, the per-minute jobs (collector watchdog, AI inspections, alert investigations, notification queue, log rules) and scheduled network discovery run on one replica only. The HA status page shows the node that took over most recently as active.
  高可用：采集器租约改按数据库服务器时间判断，节点时钟偏快不会提前抢走租约；主节点后台续租，一轮采集超过租约时间时备机不会中途接管造成两边同时采集；主循环卡住 30 分钟则停止续租由备机接管；本轮中途失去租约的节点丢弃本轮结果；`systemctl stop` 时释放租约，备机数秒内接管，不用等租约到期。多个网页副本时，每分钟任务（采集停止检测、AI 巡检、告警自动调查、合并通知补发、日志规则）和定时网络发现只在一个副本执行。高可用状态页以最近一次接管的节点为主节点。
- No database or configuration change. Added `tests/v252_test.py`.
  无数据库与配置变更；新增 `tests/v252_test.py`。

## 2.51.2 — 21/12/2026

- AIOps short-term surge detection: CPU, memory or disk usage that jumps within a window (default: 30 minutes; CPU 40, memory 25, disk 5 percentage points) becomes a finding. It needs no history, so new servers are covered. CPU and memory must stay high for two collections in a row; the evidence lists the top processes from the latest collection; for disks the time to full at the current rate is shown, and under 6 hours is critical. Settings are under Runtime & AI.
  智能巡检新增“短时突增”：时间窗内（默认 30 分钟）CPU、内存、磁盘使用率上升超过设定幅度（默认 CPU 40、内存 25、磁盘 5 个百分点）即产出发现。不需要历史基线，新加入的服务器也能检测；CPU、内存要连续两次采集都偏高，证据附最新进程排行；磁盘同时估算按当前速度多久写满，不到 6 小时为严重。在“运行与智能”中设置。
- AIOps: an ignored finding now stays ignored while the problem persists. It reopens only when its level rises (for example Notice to Critical), or when the problem has been gone for at least an hour and then returns. Ignored findings have a Restore reminders button. Findings ignored before this version reappeared at the next inspection; ignore them once more after upgrading.
  智能运维：点“忽略”后，问题持续存在时保持已忽略，不再在下次巡检时重新出现；只有级别升高（如注意→严重），或问题消失满 1 小时后再次出现，才重新打开。已忽略的发现新增“恢复提醒”按钮。升级前忽略过的发现已被重新打开，升级后需再忽略一次。
- Phone layout: in the trend dialog the metric tabs wrap onto several lines and the dialog no longer scrolls sideways; in the light theme the top bar stays above the page when scrolling (page buttons used to slide over the title).
  手机版：趋势弹窗的指标页签改为换行显示，弹窗不再横向溢出；浅色主题下页面滚动时顶部标题栏保持在最上层（原来页面按钮会压住标题）。
- Long-running processes: command-type monitoring items read output while waiting, so large output no longer stalls the collector, and on timeout the whole process group is stopped and reaped; the agent does the same for its commands; the collector closes its database connection even when a cycle fails; per-token rate counters, the lock-view cache and upload locks are pruned; the discovery scheduler logs errors instead of hiding them.
  长驻进程资源：命令类监控项边等边读输出，输出多也不会卡住采集，超时结束整个进程组并回收；Agent 执行命令超时同样处理；采集一轮出错时也关闭数据库连接；令牌调用计数、锁视图缓存、上传锁定期清理；定时网络发现出错写日志而不是静默。
- No database or configuration change. Added `tests/v2512_test.py`.
  无数据库与配置变更；新增 `tests/v2512_test.py`。

## 2.51.1 — 21/12/2026

- Digital twin site cards now carry buttons like the big-screen cards: Open, Display mode (layout sites), Drag to edit (custom sites), Copy, Share, AI design and Delete. Deleting a site, from the card or inside the site, asks for a verification code, recovery code or passkey every time; accounts without two-step verification enter their login password.
  数字孪生站点卡片新增操作按钮（与监控大屏一致）：打开、大屏模式（展示布局站点）、拖拽编辑（自定义站点）、复制、分享、AI 设计、删除。无论在卡片上还是站点内删除站点，每次都要输入验证码 / 恢复码或使用通行密钥；未开启二次验证的账号输入登录密码。
- Faster page opening: pages that used to wait for one request before sending the next (accounts, system settings, traces, websites, cloud resources, big screens) now send them together, saving one or two network round trips each. Static files referenced by the pages carry a content fingerprint and are cached by the browser for a year; a deployment changes the fingerprint, so reopening the console no longer re-checks about thirty files.
  页面打开提速：账号管理、系统设置、调用链、网站与证书、云资源、监控大屏等原来要等上一批接口返回才发下一批的页面，改为一起发出，各省去一到两次网络往返；页面引用的静态文件带内容指纹，浏览器缓存一年，部署后指纹变化自动换新，重新打开控制台不再逐个确认约 30 个文件。
- No database or configuration change. Added `tests/v2511_test.py`.
  无数据库与配置变更；新增 `tests/v2511_test.py`。

## 2.51.0 — 21/12/2026

- Database lock monitoring: the MySQL, MariaDB, TDSQL and GoldenDB templates add current lock waits, deadlocks (per minute) and the longest transaction (seconds). Existing MySQL and MariaDB objects get these three items and the maximum connections item switched on during the upgrade; TDSQL and GoldenDB connect through a proxy, so the new items stay off there.
  数据库锁监控补齐：MySQL / MariaDB / TDSQL / GoldenDB 模板新增当前锁等待、死锁（次/分）、最长事务（秒）。已有 MySQL / MariaDB 监控对象升级时自动勾选这三项和最大连接数；TDSQL、GoldenDB 经代理接入，新指标默认不勾选。
- Database risk warnings in the AIOps inspection: lock waits, blocked sessions, deadlocks, long transactions, active sessions and slow queries are compared with the same hour over the last 7 days, so rises are found before alert thresholds are reached. Also warns when sessions waiting for locks keep rising, a long transaction keeps holding locks, or connection usage is heading for the limit. Uses collected data only; no extra database connections. Thresholds are under Runtime & AI.
  智能运维巡检新增数据库风险预警：锁等待、被阻塞会话、死锁、长事务、活跃会话、慢查询与过去 7 天同一小时比较，未到告警阈值也能提前发现；等锁会话连续上升、长事务持锁不放、连接使用率按趋势将要用满时提醒。只读取已采集的数据，不额外连接数据库；阈值在“运行与智能”中设置。
- Locks and long transactions: MySQL-family and PostgreSQL objects add a “Locks and long transactions” view for administrators, showing who blocks whom, the blocking sessions and the longest-running transactions. String and number literals in statements are replaced with ?. KILL / pg_terminate_backend is only suggested, never run. Oracle, SQL Server, DB2 and DM8 show a read-only query to run on the database. The AI assistant gains a read-only `db_locks` tool, and automatic investigation of database lock alerts reads the lock chain first. On demo installations the view shows sample data and connects to nothing.
  锁与长事务：MySQL 系与 PostgreSQL 监控对象新增“锁与长事务”（管理员），显示谁阻塞了谁、阻塞源会话、运行最久的事务；语句中的字符串和数字替换为 ?；只给出 KILL / pg_terminate_backend 建议，平台不执行。Oracle、SQL Server、DB2、达梦给出可在库上执行的只读查询。AI 助手新增只读工具 `db_locks`，数据库锁类告警的自动调查会先取锁链。演示环境显示示例数据，不发起连接。
- Device baselines in the AIOps inspection for network devices, firewalls, VPN, websites and applications, and cameras and security devices. Passive checks read collected data only: reboots, interface flapping, rising interface errors, firmware changes, VPN tunnels flapping or fewer tunnels up than usual, firewall sessions away from usual, cameras going offline as a group, dropping repeatedly or drifting in time, and website response time away from usual. Active checks run in the background at an interval and are cached (default 1 day): website security headers and HTTP-to-HTTPS redirect; the clear-text management protocol check (Telnet / FTP / HTTP) is off by default. Each category can be Auto (on when such devices are monitored), On or Off; devices that are not recognised can be tagged in their note with #网络设备, #防火墙, #VPN or #摄像头.
  智能运维巡检新增设备基线：网络设备、防火墙、VPN、网站与应用、摄像头与安防。被动检查只读已采集数据：重启、接口反复上下线、接口错包增加、固件版本变化、隧道反复断开或在线隧道比平时少、防火墙并发会话偏离平时、摄像头成片离线 / 反复掉线 / 时间偏差、网站响应时间偏离平时。主动检查在后台按间隔运行并缓存（默认 1 天）：网站安全响应头与 HTTP 跳转 HTTPS；管理口明文协议（Telnet / FTP / HTTP）检测默认关闭。每类可选“自动（有这类设备时启用）/ 开启 / 关闭”，识别不到的设备可在备注中写 #网络设备、#防火墙、#VPN、#摄像头。
- Interface: Runtime & AI adds Database risk warnings and Device baselines, shown in one column on phones; the locks dialog shows rows as cards on phones.
  界面：“运行与智能”新增数据库风险预警与设备基线，手机端单列显示；锁与长事务弹窗在手机上按卡片显示。
- Database changes: new tables `devbase_state` and `devbase_probe`; the built-in database templates merge the new items once (meta `db_items_2.51`), keeping items the user changed and custom items. Added `tests/v251_test.py`.
  数据库变更：新增表 `devbase_state`、`devbase_probe`；内置数据库模板合并新指标一次（meta `db_items_2.51`），保留用户改过的指标和自定义指标。新增 `tests/v251_test.py`。

## 2.50.3 — 21/12/2026

- Security page opens without waiting: an expired scan-node status (older than 10 minutes) is shown at once and refreshed in the background, so the page no longer waits for an SSH round trip to the scan node; the PDF report status no longer loads the CJK font (it is loaded only when a report is generated); nmap and pdftotext version checks are cached for 10 minutes.
  安全检查页打开不再等待：扫描节点状态超过 10 分钟时先显示上次结果、后台刷新，页面不再等扫描节点的 SSH 往返；PDF 报告状态不再加载中文字体（生成报告时才加载）；nmap、pdftotext 版本检查缓存 10 分钟。
- Phone layout: in the security detail the score and trend share one row, scan and action buttons line up in equal-width groups, the auto-check labels align with their drop-downs, and each finding's level badge sits on the same line as its title.
  手机端排版：安全详情的评分与趋势同行，扫描与处理按钮等宽成组，自动检查各项标签与下拉框对齐，问题级别标签与标题同行。
- Light theme: the floating AI assistant drawer is now near opaque with a blur, so the page behind it no longer shows through.
  浅色主题：悬浮 AI 助手抽屉改为接近不透明并加模糊，不再透出底下的页面。
- No database or configuration change. Added `tests/v2503_test.py`.
  无数据库与配置变更；新增 `tests/v2503_test.py`。

## 2.50.2 — 21/12/2026

- One-command upgrade keeps the installed product line: `get.sh --upgrade` reads the installation folder and downloads Scale 1000 or Scale 5000 again instead of Standard. The installer now refuses to replace the code with an older version or a lower product line and explains why (add `--force` to override); the old code is still backed up first.
  一键升级自动沿用已安装的产品线：`get.sh --upgrade` 按安装目录识别千台版 / 五千台版，不会被换成标准版；安装程序拒绝把代码换成更旧的版本或更低的产品线并说明原因（确需如此加 `--force`），覆盖前照常备份旧代码。
- Fixed: AIOps inspection list showed a wrong “last seen” time; a big screen bound to a group returned an internal error; the auto-read icon in the floating AI drawer stayed empty until it was toggled.
  修复：智能运维巡检列表“最近出现”时间显示错误；绑定分组的大屏打开时报服务器内部错误；悬浮 AI 抽屉的自动朗读图标在切换前显示为空。
- Documentation: README and guides rewritten with screenshots from the public demo sites (Guangzhou and Seoul) and links to them; upgrade guide covers product-line detection and downgrade protection; supported-version table updated to 2.50.x.
  文档：README 与使用文档重写，配在线演示站（广州、首尔）截图并公开地址；升级文档补充产品线识别与防误降级；支持版本表更新为 2.50.x。
- No database or configuration change. Added `tests/v2502_fix_test.py` and deployment tests for the upgrade guards.
  无数据库与配置变更；新增 `tests/v2502_fix_test.py` 与升级保护的部署测试。

## 2.50.1 — 21/12/2026

- The floating “✦ AI” assistant on every page now has the same abilities as the AI chat page: attachments (button, pasted screenshots, drag and drop; pictures, PDF, Word, Excel, logs; 10 MB each, 5 at a time), voice input, a read-aloud button on every reply and auto-read (one switch shared with the chat page). Attachments sent from the drawer appear in the message. Both use one shared implementation, `static/aikit.js`.
  每页右下角“✦ AI”悬浮助手与 AI 对话页能力一致：附件（按钮、粘贴截图、拖入；图片、PDF、Word、Excel、日志等，单个 10 MB、一次 5 个）、语音输入、每条回复可朗读、自动朗读（开关与对话页共用），已发送消息显示附件；两边共用 `static/aikit.js`。
- Fixed: auto-read on the AI chat page only worked when the reply arrived immediately; it now reads the reply once it is finished. Fixed: “customise screens and digital twins” did not show the platform-configuration approval card on the AI chat page.
  修复 AI 对话页自动朗读只在回复很快时生效的问题，改为回复完成后朗读；修复“定制大屏与数字孪生”操作在对话页不显示平台配置确认卡片。
- Front-end only; no database or configuration change. Added `tests/v2501_aid_test.py`.
  仅前端改动，无数据库与配置变更；新增 `tests/v2501_aid_test.py`。

## 2.50.0 — 20/12/2026

- Released on all three maintained lines (`main`, `scale-1000`, `scale-5000`) through file-level three-way merges; licence limits, OpsPulse branding, demo restrictions and the scale lines' scheduling, API caching, read workers and collector nodes are preserved.
  三条在维护产品线（`main`、`scale-1000`、`scale-5000`）同时发布，逐文件三方合并；保留许可上限、OpsPulse 品牌、demo 限制，以及千台版 / 五千台版的调度、接口缓存、读取进程和采集节点。
- New page System settings → Runtime & intelligence (`#/tuning`, platform administrators): every new feature can be switched on or off, with its interval or limit. Collection interval 30 s / 1 / 2 / 3 / 5 / 10 / 15 min, default 120 s; the collector picks up a new interval within about 30 s without a restart; host Agents report at the same interval (minimum 60 s) and the stale-data threshold follows (at least 15 minutes and 3 intervals).
  新增「系统设置 → 运行与智能」（`#/tuning`，平台管理员）：每项新功能可单独开关并设置间隔或上限。采集周期 30 秒 / 1 / 2 / 3 / 5 / 10 / 15 分钟，默认 120 秒，采集器约 30 秒内按新周期运行、无需重启；主机 Agent 上报间隔跟随（最短 60 秒），“数据过期”判定随之调整（至少 15 分钟且不少于 3 个周期）。
- Data accuracy: CPU is averaged between two collections (the 1-second value stays available as `cpu_now`, switchable back); alerts can require N consecutive breaches (default CPU / memory / load 2, disk / swap 1, shown as “observing” until reached) and recover only below the warning value minus a hysteresis (default 5 points, load 0.2); overview history keeps per-bucket averages and peaks, and sparklines draw the peak as a faint dashed line; disk-full forecast (linear fit over 7 days of hourly summaries, default warning at 7 days) and baseline-deviation detection (same hour over the past 7 days) were added to AIOps.
  数据准确：CPU 取两次采集之间的平均使用率（1 秒瞬时值保留为 `cpu_now`，可切回）；告警支持持续超限 N 次才触发（默认 CPU / 内存 / 负载 2 次，磁盘 / Swap 1 次，未达到时显示“观察中”）和恢复回差（默认 5 个百分点、负载 0.2）；概览历史按时间段保留平均值与峰值，火花线用淡色虚线画出峰值；智能运维新增磁盘写满预测（近 7 天小时汇总线性拟合，默认提前 7 天提醒）和偏离基线检测（与过去 7 天同一小时比较）。
- Responsiveness: the overview API returns an ETag with a short per-scope cache (304 when unchanged); 72-hour overview history reads hourly summaries; the collector can reuse SSH connections (ControlMaster, default 300 s, not used for jump hosts or password logins); AI answers are shown as they are generated and fall back to a single response when the model provider does not support streaming, with no reverse-proxy change needed.
  反应速度：概览接口按可见范围短缓存并带 ETag（数据未变返回 304）；72 小时概览历史读小时汇总；采集器可复用 SSH 连接（ControlMaster，默认保留 300 秒，跳板机与密码登录不复用）；AI 回答边生成边显示，模型服务商不支持流式时自动改为整段返回，不需要改反向代理。
- AI-native operations: scheduled AIOps inspection (default every 15 minutes, notifies new critical findings, can hand them to a read-only AI chat); automatic AI investigation of new alerts (off by default; read-only tools, results under AIOps → Alert investigations and sent as notifications, default 20 per day, the same alert at most once an hour); notification grouping window (off by default; critical alerts can be sent at once, alerts that fire and recover inside the window cancel out). Automatic AI chats run as the administrator who switched them on and can use read-only tools only. Added `tests/v250_tuning_test.py` and `tests/v250_autoai_test.py`.
  AI 原生：智能运维自动巡检（默认每 15 分钟，新的严重发现发通知，可交给只读 AI 对话分析）；告警自动 AI 调查（默认关闭；只读工具，结论记录在「智能运维 → 告警自动调查」并作为通知发出，每天默认 20 次，同一告警一小时内不重复）；通知合并窗口（默认关闭；严重告警可立即发送，窗口内触发又恢复的告警自动抵消）。自动 AI 对话以开启开关的管理员身份运行，只能使用只读工具。新增 `tests/v250_tuning_test.py` 与 `tests/v250_autoai_test.py`。
- Upgrade notes: new tables are created automatically at start-up; restart both services after upgrading. Alert persistence changes alert timing (a CPU / memory / load alert now needs two consecutive breaches by default; set persistence to 1 in Alerts & notifications for the previous behaviour).
  升级说明：新表在启动时自动创建；升级后重启两个服务。告警持续超限会改变告警时机（CPU / 内存 / 负载默认需连续 2 次超限；如需旧行为，在「告警与通知」中把次数设为 1）。

## 2.47.1 — 20/12/2026

- Synchronised the current server-monitor feature set into Standard `main` through file-level three-way merges rather than overwriting commercial files. Preserved licence limits, OpsPulse branding, demo masking / write restrictions, product-line configuration and commercial-only modules.
  通过逐文件三方合并把开源最新功能同步到标准版 `main`，不整仓覆盖商业文件；保留许可上限、OpsPulse 品牌、demo 脱敏与写限制、产品线配置和商业专属模块。
- Added AIOps / SLO, structured logs and Agent log collection, configuration as code, custom reports / PDF, SNMPv3, restore drills, SCIM, HA, OTLP Trace / Metrics and APM, multi-tenancy, Trace alerts and tail sampling. Includes the mobile overflow fix and deletion of revoked Agent tokens / records.
  新增 AI 巡检 / SLO、结构化日志与 Agent 日志采集、配置即代码、自定义报表 / PDF、SNMPv3、恢复演练、SCIM、高可用、OTLP Trace / Metrics 与 APM、多租户、Trace 告警与 Tail sampling；包含手机端溢出修复和已吊销 Agent 令牌 / 记录删除。
- Scale branches were not overwritten by this Standard-branch synchronisation.
  本次只同步标准版分支，未覆盖千台版和五千台版分支。
- Fixed the monitoring Agent MySQL handshake version parsing and port selection (prefer classic 3306 over X Protocol 33060), one-click `deploy/get.sh` default Standard branch (`main` rather than legacy `release/1.6`), and `install.sh --db` runtime configuration (`db.json` + `MONITOR_DB_URL`). Added `deploy/README.md` and completed Chinese/English installation, upgrade and deployment documentation.
  修复监控 Agent 的 MySQL 握手包版本解析与端口选择（优先经典 3306，忽略 X Protocol 33060）、一键脚本 `deploy/get.sh` 标准版默认分支（下载 `main` 而不是历史 `release/1.6`）、`install.sh --db` 运行时配置（`db.json` + `MONITOR_DB_URL`）；补充 `deploy/README.md` 并完善中英文安装、升级与部署文档。
- Deployment scripts and documentation: added read-only post-deployment self-check `deploy/verify.sh` (services, `/healthz`, `/api/version`, HTTPS site, SQLite integrity or external database connectivity, recent logs); `deploy/get.sh --help` now works when piped and inside a repository clone (current checkout used directly unless `--line` / `--ref` / `--package` / `--url` is given); `install.sh --db ... --db-pass ...` now embeds the URL-encoded password into the mode-600 runtime configuration so external databases work at runtime; added `tests/deploy_test.py` and refreshed deployment/installation/upgrade documentation.
  部署脚本与说明：新增只读部署后自检 `deploy/verify.sh`（服务、`/healthz`、`/api/version`、HTTPS 站点、SQLite 完整性或外部库连接、最近日志）；`deploy/get.sh --help` 在管道执行和仓库克隆内可用（未指定 `--line` / `--ref` / `--package` / `--url` 时直接使用当前克隆）；`install.sh --db ... --db-pass ...` 会把 URL 编码后的密码写入 600 权限的运行时配置，修复外部库运行时认证；补充 `tests/deploy_test.py` 并更新部署、安装、升级文档。
- Corrected OpsPulse directory references that still pointed at the open-source layout: OTLP gRPC service (`/opt/opspulse`, `/etc/opspulse/monitor.env`), upgrade/feed public-key paths (`/etc/opspulse/upgrade-pub.pem`, `/etc/opspulse/feed-pub.pem`), `dbstore.py` / `ha.py` / `tools/ha_join.py` defaults, skill folder name (`integrations/opspulse-skill`) and deployment/architecture/usage documentation.
  修正沿用开源目录的残留：OTLP gRPC 服务（`/opt/opspulse`、`/etc/opspulse/monitor.env`）、升级/订阅公钥路径（`/etc/opspulse/upgrade-pub.pem`、`/etc/opspulse/feed-pub.pem`）、`dbstore.py` / `ha.py` / `tools/ha_join.py` 默认目录与服务名、Skill 目录名（`integrations/opspulse-skill`）以及部署、架构和使用文档。
- AI approval & AIOps AI handling: under the "risky" confirmation policy every changing server command now waits for approval (including install/upgrade/config edits); only "off" auto-runs non-high-risk commands, while read-only diagnostics such as `passwd -S`, `dpkg -l`, `apt-get -s`, `sshd -T` and `chronyc tracking` run immediately. The AI assistant is more concise and does not repeat failed commands. AIOps "Run inspection" can hand new findings to the AI automatically, the page has per-finding "hand to AI" checkboxes plus "AI handle selected", and the new `aiops_update` tool lets the assistant mark findings acked / resolved / dismissed. Added `tests/v248_ai_workflow_test.py`.
  AI 审批与智能运维 AI 处理：确认策略为“只确认有风险的操作”时，所有修改服务器的命令（含安装 / 升级 / 改配置）均需审批，只有“不需要确认”才自动执行非高危命令；`passwd -S`、`dpkg -l`、`apt-get -s`、`sshd -T`、`chronyc tracking` 等只读诊断仍自动执行。AI 助手回答更精简且不会重复提交失败命令。智能运维“立即巡检”可自动把新发现交给 AI，页面支持逐条勾选“交给 AI 处理”并点“AI 处理所选”，新增 `aiops_update` 工具用于标记接手 / 已恢复 / 忽略；新增 `tests/v248_ai_workflow_test.py`。
- AI workflow & multi-device UI: read-only diagnosis now accepts quotes, `|` inside regex, `2>/dev/null` / `2>&1`, `;` / `&&` between read-only commands, and common tools such as `fuser` / `apt-mark` / `needrestart`, and no longer mis-flags paths or grep patterns as reboot / account / package-removal risks. The assistant batches commands for the same change across servers, stops asking for confirmation the user already gave, reuses an already-pending action instead of stacking duplicate cards, refuses to resubmit an identical failed command, and keeps answers short. The chat page adds an execution status strip (done / running / pending / failed, elapsed time, current step), in-chat approve-all / reject-all, collapsible long replies and plans, live AI progress in AIOps, and responsive layouts for phone, tablet and desktop; the AI drawer shares the collapsible long replies and touch-friendly controls.
  AI 工作流与多端交互：只读诊断支持引号、正则内的 `|`、`2>/dev/null` / `2>&1`、多条只读命令间的 `;` / `&&`，以及 `fuser` / `apt-mark` / `needrestart` 等常用工具，不再把路径或 grep 内容误判为重启 / 账号 / 卸载风险。AI 对多台服务器同一变更按批提交命令，不再重复询问用户已确认的事项，重复请求复用已有待确认操作而不叠加卡片，相同失败命令不重复提交，回答更简短。对话页新增执行状态条（已完成 / 执行中 / 待确认 / 失败、耗时、当前步骤）、对话内全部确认 / 全部拒绝、长回复与计划折叠、智能运维实时 AI 进度，并适配手机 / 平板 / 桌面；AI 大管家抽屉同步支持长回复折叠和触屏操作。
- AI maintenance & approvals centre, security score ignore: when the assistant starts changing a server the chat offers to put it into maintenance with one click and reminds the administrator to restore it when the task ends; a dedicated "待审批" page collects every pending AI assistant action and external AI request with bulk approve / reject; security findings can be ignored (excluded from scoring and critical/warning counts) with operator, time and note recorded, restorable with the score recalculated; added `tests/v249_features_test.py`.
  AI 维护提醒与待审批中心、安全评分忽略：AI 开始修改某台服务器时自动提示是否将该服务器设为维护状态，确认后直接创建维护窗口，维护结束提醒恢复正常状态；新增独立“待审批”页面集中收集 AI 助手与外部 AI 的全部待确认变更，支持全选/批量确认与拒绝；安全检查支持忽略某项问题（不参与评分、严重/警告计数），记录操作人、时间与说明，并可恢复评分，忽略/恢复均保留记录；新增 `tests/v249_features_test.py`。
- Security tools & optional dependencies: added one-click install / uninstall buttons in Security → Tools & Settings for Lynis, Trivy, Grype, Nmap, OpenSCAP (batch per selected Linux server), reportlab (PDF reports) and `pdftotext` (AI PDF attachments), with background jobs, per-tool job results and uninstall confirmation; added install / uninstall for reportlab on the Custom Reports page; downloads use GitHub release redirects (no API quota), package managers and the service Python's pip; added `tests/tools_test.py`.
  安全检查“工具与设置”页支持一键安装 / 卸载 Lynis、Trivy、Grype、Nmap、OpenSCAP（可选 Linux 服务器批量操作），PDF 报表依赖 `reportlab`、AI 附件解析依赖 `pdftotext` 也在该页和自定义报表页提供安装 / 卸载按钮；后台执行并显示上次结果，卸载前确认，下载走 GitHub release 重定向、系统包管理器与服务 Python 的 pip；新增 `tests/tools_test.py`。

## 2.31.1 — 19/12/2026

- Fixed external AI `get_overview`: compact server lists now always include the maintenance field instead of raising `KeyError`. Updated the monitoring-Agent test to the current manual-enrolment behaviour and refreshed the scale-5000 test-only licence fixture without adding a production issuing API.
  修复外部 AI `get_overview`：精简服务器列表始终返回维护状态，不再抛出 `KeyError`。监控 Agent 测试更新为当前手工接入行为，五千台版的测试许可证构造仅在测试内完成，不增加生产签发接口。
- Allowed safe Unicode document paths in signed upgrade packages while continuing to reject absolute paths, backslashes, control characters and `..` traversal. This fixes self-built packages containing documents such as `docs/Agent接入.md` being rejected by the installer.
  签名升级包允许安全的 Unicode 文档路径，同时继续拒绝绝对路径、反斜杠、控制符和 `..` 穿越，修复包含 `docs/Agent接入.md` 等文档的官方构建包被安装端拒绝的问题。
- Added the release and distribution public keyrings to commercial installers. Packages signed by `release-2026a/b` and signed `latest.json` feeds now verify without disabling signature checks, while the legacy release key and operator-supplied keys remain supported.
  商业安装端补齐发布与分发公钥环：`release-2026a/b` 签名的升级包及分发服务签名的 `latest.json` 可正常验签，无需关闭签名校验，同时保留旧发布公钥和运维自定义公钥。
- Completed real-browser mobile checks and a real-provider big-screen test in an isolated demo: component-catalogue read, create, original-ID read, update, two human approvals and audit records all passed.
  完成真实手机视口检查和隔离 demo 的真实模型大屏验收：读取组件目录、创建、读取原 ID、修改、两次人工审批及审计均通过。
- Unified the platform, server-side Agent and client Agent release number to 2.31.1 on all three product lines.
  三条产品线的平台、服务端 Agent 与客户端 Agent 统一为 2.31.1。

## 2.31.0 — 19/12/2026

- Reorganised system settings into Security & access, Appearance & data, Customization & AI, Operations and Integrations. Customization no longer has a separate navigation item. Fixed the frontend API object used by upgrade, external API and storage panels, and added the required step-up verification when creating an API token. Licence and collector-node panels remain product-line specific.
  系统设置重组为安全与访问、外观与数据、定制与 AI、系统运维、接口集成五类，定制服务不再单独占用导航；修复升级、对外 API 和存储面板的前端接口对象，创建 API 令牌补齐二次验证。许可证与采集节点继续保留各产品线差异。
- Added an AI designer for big screens. It builds an editable prompt from real objects, groups, alert counts and websites, removes credentials and sensitive URL parts, and supplies the four built-in demo layouts as validated references. New and update modes use the existing assistant and `save_screen`; an administrator must still approve every change.
  监控大屏新增 AI 设计：根据真实对象、分组、告警数量和网站生成可编辑提示词，剔除凭据和敏感 URL 部分，以四块内置 demo 大屏作为经校验的参考样式；新建与修改均沿用 AI 助手和 `save_screen`，管理员审批后才保存。
- Unified the platform, server-side Agent and client Agent release number to 2.31.0 on all three product lines.
  三条产品线的平台、服务端 Agent 与客户端 Agent 统一为 2.31.0。

## 2.30.1 — 19/12/2026

- Unified the platform and Agent release number to 2.30.1 across Standard, Scale 1000 and Scale 5000. Product-line limits and branch-specific scaling features are unchanged.
  标准版、千台版、五千台版的平台与 Agent 发布号统一为 2.30.1；各产品线的规模限制和分支专属优化保持不变。

## Standard 1.7.0 · Scale 1000 1.8.0 · Scale 5000 2.1.0 — 18/12/2026

- Monitoring Agent for servers that cannot provide an SSH account or a read-only database account: a single-file collector (Python 3.6+ standard library) for Linux, FreeBSD, OpenBSD, macOS and Windows. It pushes over HTTPS every five minutes and spools failed reports locally, or serves a read-only endpoint on port 9100 for the platform to pull; it discovers the operating system, applications, services, containers, listening ports and databases (MySQL / MariaDB / Redis / Memcached / MongoDB / PostgreSQL / ClickHouse / Elasticsearch) with read-only probes, and reports availability, resource use and database metrics. One-time enrolment tokens, secrets stored only as hashes, the pull secret sealed with `vault.key`; the host is created as a normal monitored object, so alerts, trends, weekly reports and group permissions apply unchanged. Install online with one command or from an offline package, and remove it with one command.
  监控 Agent：不方便提供 SSH 或数据库只读账号的服务器，装一个单文件小程序（Python 3.6+ 标准库，Linux / FreeBSD / OpenBSD / macOS / Windows）。每 5 分钟通过 HTTPS 主动上报，失败时本地暂存补发；也可以由平台到 9100 端口拉取。自动发现操作系统、应用、服务、容器、端口和数据库（MySQL / MariaDB / Redis / Memcached / MongoDB / PostgreSQL / ClickHouse / Elasticsearch，只读协议探测），上报可用性、资源占用与数据库指标。一次性接入令牌，密钥只存哈希，拉取密钥用 `vault.key` 加密；注册后自动成为普通监控对象，告警、趋势、周报和分组权限完全一致。支持在线一条命令安装、离线包安装与一键卸载。
- The collector stops probing pushed agents, marks a host offline after two missed cycles and keeps the existing offline alert; database unavailability and failed service starts are alerted on agent hosts too.
  采集器不再探测推送模式的 Agent，连续两个周期未上报按离线告警；Agent 主机上的数据库不可用、服务启动失败也会报警。

## Standard 1.6.16 · Scale 1000 1.7.16 · Scale 5000 2.0.15 — 18/12/2026

- Mobile layout: the analysis (运行分析) table now sits in its scroll container (a wrong class name left it without one, so the whole page widened on phones and server names were squeezed one character per line); wide tables keep one line per row and scroll inside their panel, with the name column pinned. A route sweep on a phone now checks every page, portrait and landscape, for sideways scrolling.
  手机版面：运行分析的表格补上了横向滚动容器（类名写错导致整页被撑宽、服务器名被压成一字一行）；不改成卡片的宽表格保持单行、在面板内横向滑动，名称列固定在左侧。新增手机端逐页检查（竖屏与横屏），确认所有页面都不会横向溢出。
- Long AI answers with a Markdown table, a long code block or a long URL stay inside the phone width (verified by the new browser checks).
  AI 长回答（Markdown 表格、长代码块、长链接）在手机上不会撑破页面（新增浏览器用例验证）。

## Standard 1.6.15 · Scale 1000 1.7.15 · Scale 5000 2.0.14 — 18/12/2026

- AI composer: the input no longer uses a native placeholder at all. Some browsers / translation layers replaced it with a stray "UNKNOWN_TYPE" label; the hint is now a page element (same position, hides as soon as text is typed, restored after send / failed send / prefill / voice input), on phones and desktops alike.
  AI 输入框：完全不再使用浏览器原生 placeholder。部分浏览器或翻译层会把它替换成 “UNKNOWN_TYPE” 之类的标签；提示改为页面内的元素（位置不变，输入后隐藏，发送、发送失败、预填、语音输入后都会同步），手机与电脑一致。

## Standard 1.6.14 · Scale 1000 1.7.14 · Scale 5000 2.0.13 — 18/12/2026

- Mobile: the bottom bar hides while scrolling down and returns when scrolling up, at the top or at the bottom of a page, so content uses the full screen; toasts and the floating assistant button follow it. The tab bar and content keep their normal place, so nothing jumps when it returns.
  手机：底部栏向下滚动时自动收起，向上滚动、回到顶部或页底时出现，内容可用整屏；提示条和悬浮助手按钮跟随移动。底部栏与内容占位不变，回来时页面不跳动。
- Mobile AI page: the page title bar is hidden, the chat is edge to edge and fills the screen above the bottom bar; focusing the composer hides the bottom bar and grows the chat, the visible-area height keeps the composer above the keyboard, the welcome block and quick questions are more compact.
  手机 AI 页面：隐藏页面标题栏，对话铺满整屏并一直延伸到键盘上方的输入框；聚焦输入框时底部栏收起、对话随之变高；按可见区域高度排版，输入框始终在键盘上方；欢迎区和快捷问题更紧凑。
- Mobile composer: on touch devices the hint is a page element instead of the native placeholder, so a browser / translation layer cannot replace it with a strange label; the ready state, voice input, attachment restore all keep it in sync.
  手机输入框：触屏设备改用页面内的提示文字（不再依赖原生 placeholder），浏览器或翻译层不会把它换成奇怪的标签；发送、语音输入、附件还原等场景都会同步这一提示。

## Standard 1.6.13 · Scale 1000 1.7.13 · Scale 5000 2.0.12 — 18/12/2026

- AI assistant: when the newest collection cycle failed, answers and the server list now fall back to the last successful snapshot instead of showing "no data", marked `stale` with the data age; a question that names a server gets the live overview even without page context; ids are matched case-insensitively.
  AI 助手：最新一次采集失败时，回答与服务器列表改用最近一次成功的数据（标记 `stale` 并给出数据时间），不再显示“没有数据”；问题里提到服务器名称时，即使没有页面上下文也会带上实时概览；ID 匹配不再区分大小写。
- Collector: hosts without `ss` fall back to `netstat` for listening ports, and the process name is kept, so discovery still sees databases on older systems.
  采集：没有 `ss` 的主机改用 `netstat` 读取监听端口并保留进程名，老系统上的数据库也能被发现。
- Database monitoring: a device whose database connects but whose monitored items all fail is now reported as failed with the reason, instead of "added successfully" with no data.
  数据库监控：数据库能连接但监控项全部失败时，按失败上报并给出原因，不再出现“添加成功但没有数据”。
- Server form: a failed load of the database engine list can be retried by reopening the form.
  服务器表单：数据库类型列表加载失败时，重新打开表单即可重试。

## Standard 1.6.12 · Scale 1000 1.7.12 · Scale 5000 2.0.11 — 18/12/2026

- AI assistant data: every question without page context now carries a small server / site inventory; data questions carry a live overview (including disks). `list_servers` is brief, `server_status` accepts a display name, and `alert_history` / `security_baseline` / `run_command` resolve names too. Larger tool results and safer argument parsing.
  AI 助手数据：没有页面上下文的问题会带服务器/网站清单；数据类问题带实时概览（含磁盘）。`list_servers` 改为精简列表，`server_status` 支持服务器名称，`alert_history`、`security_baseline`、`run_command` 也会解析名称；放宽工具结果长度并兼容对象形式的参数。
- Database: when connected but every query fails, the connection status now says why; MySQL 2061 / TLS hints; auto TLS retry also matches 2061.
  数据库：连接成功但所有查询失败时显示具体原因；补充 MySQL 2061 / TLS 提示；自动 TLS 重试也匹配 2061。
- Discovery: listening ports and running services are no longer cut at 30 / 60 (now 200), Docker containers at 100; dual-stack databases are not marked local-only; an Erlang process is no longer always called Couchbase; web servers on 8000/8080/8443/8888 get a website check.
  应用发现：监听端口与服务不再截断在 30 / 60 条（改为 200），容器 100 条；双栈数据库不再误判为只监听本机；Erlang 进程不再一律识别为 Couchbase；8000/8080/8443/8888 上的 Web 服务也会给出网站检查建议。
- Database form: selecting no engine no longer throws; the port falls back to the engine default.
  数据库表单：未选择类型时不再报脚本错误；端口为空时回退到引擎默认值。

## Standard 1.6.11 · Scale 1000 1.7.11 · Scale 5000 2.0.10 — 18/12/2026

- AI assistant: the read-aloud control moved to the chat header and reads the current answer immediately; longer replies are read in chunks with a voice that matches the interface language, and playback failures show a clear message. Data questions without page context get a live overview, and the assistant is told to call the matching tool before saying there is no data.
  AI 助手：朗读开关移到对话顶部，开启时立即朗读当前回答；长回答分段朗读并匹配界面语言音色，播放失败会给出提示。没有页面上下文的数据问题会自动带上实时概览，并强制先调用对应工具再回答“没有数据”。
- Discovery: `ss` listening-port parsing keeps the process name (both output layouts), databases on the same engine but different ports are all suggested, and docker-proxy / hidden processes fall back to well-known database ports.
  应用发现：修正 `ss` 监听端口解析并保留进程名；同一引擎不同端口的数据库全部列出；docker-proxy 或隐藏进程按常用数据库端口识别。
- Database: MySQL/MariaDB retry with TLS when the server requires a secure connection, support `sha256_password`, fall back between `SHOW SLAVE STATUS` and `SHOW REPLICA STATUS`, and give clearer hints for access-denied / TLS errors.
  数据库：MySQL/MariaDB 服务器要求安全连接时自动改用 TLS；支持 `sha256_password`；在主从状态语句之间自动回退；账号权限与 TLS 错误给出更明确的提示。
- Database / discovery forms: a missing port falls back to the engine default, discovered monitor IDs include the port, and long names are truncated to the allowed length.
  数据库与发现表单：端口为空时使用引擎默认端口；发现的监控 ID 带端口；过长名称按长度限制截断。

## Standard 1.6.10 · Scale 1000 1.7.10 · Scale 5000 2.0.9 — 18/12/2026

- AI assistant voice: speak a question with the microphone button and have answers read aloud, either one answer at a time or automatically for new replies; the buttons appear only when the browser supports the feature and the page is opened over HTTPS. Audio is handled by the browser and is not stored by the platform.
  AI 助手语音：用输入框旁的麦克风按钮语音提问，回答可逐条朗读，也可对新回复自动朗读；仅在浏览器支持且通过 HTTPS 打开时显示按钮。音频由浏览器处理，平台不保存录音。

## Standard 1.6.9 · Scale 1000 1.7.9 · Scale 5000 2.0.8 — 15/12/2026

- One-command deployment: one script for every line (`--line standard|1000|5000`), asks for the domain and e-mail when they are missing, checks the server first (systemd, disk, memory), installs from a release package without internet (`--package`, SHA-256 checked) or from a mirror (`--url`), and keeps the last three source folders for rollback. `deploy/package.sh` builds the release package.
  一键部署：一个脚本覆盖三条产品线；缺少域名和邮箱时交互询问；安装前检查服务器；支持离线发布包（校验 SHA-256）和镜像地址；保留最近三份源码供回退。`deploy/package.sh` 生成发布包。
- Documentation rewritten as one set in Chinese and English: overview, installation, upgrade / backup / recovery, user guide, AI integration, licensing, security and privacy, support, architecture.
  文档重写为一套中英文说明：产品介绍、安装部署、升级备份与恢复、使用说明、AI 接入、许可证、安全与隐私、技术支持、架构说明。
- The AI access page shows a generic MCP client configuration.
  AI 接入页面改为通用的 MCP 客户端配置。

## Standard 1.6.8 · Scale 1000 1.7.8 · Scale 5000 2.0.7 — 15/12/2026

- AI model settings: "List models" fetches the provider's model list (filterable, or type a name); more built-in providers; a backup model is used when the main one fails.
- AI answers no longer go missing: polling survives errors, empty or cut-off replies and the step limit end with a summary, orphaned chats end with "Retry"; "Retry" / "Answer again" and Markdown export.
- Agent: the assistant keeps a plan and calls the platform's tools step by step (up to 30 steps per question).
- Confirmation policy for AI changes (administrators): every change / only risky changes / none; who confirms (requester, designated administrators, either; optional four-eyes rule and notices); verification (once per 10 minutes, every time, none) by code or passkey. High-risk actions always need confirmation.
- Two-step verification lock-outs: recovery codes must be copied or downloaded and acknowledged; for 15 minutes after a verification, new codes, passkeys or authenticators need only the password; "Lost the authenticator and have no recovery codes?" notifies the administrators, who reset MFA after confirming the user's identity.

## Earlier releases / 更早版本

Features of earlier releases are described in the [overview](docs/en/overview.md) and the [user guide](docs/en/user-guide.md).
更早版本的功能见 [产品介绍](docs/zh/overview.md) 和 [使用说明](docs/zh/user-guide.md)。
