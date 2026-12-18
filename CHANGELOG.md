# Release notes / 版本说明

Versions are released together for the three product lines: Standard (branch `main` / `release/1.6`), Scale 1000 (`scale-1000`) and Scale 5000 (`scale-5000`). Dates are DD/MM/YYYY.
三条产品线同时发布：标准版（`main` / `release/1.6`）、千台版（`scale-1000`）、五千台版（`scale-5000`）。日期格式 DD/MM/YYYY。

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
