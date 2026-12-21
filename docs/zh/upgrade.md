# OpsPulse 升级、备份与恢复

适用于标准版（`main`，当前 2.51.2）、千台版（`scale-1000`）和五千台版（`scale-5000`）；`release/1.6` 为历史标准版分支（1.6.x）。升级保留数据库、账号、设置、密钥和许可证；数据库在新版本首次启动时自动扩展，不需要手动改库。`deploy/get.sh --upgrade` 自动沿用已安装的产品线（2.50.2 起）：千台版继续升级千台版，五千台版继续升级五千台版；识别不到安装时升级标准版 `main`。

## 1. 升级路径

| 从 | 到 | 方式 |
|---|---|---|
| 1.x（1.5 及更早） | 标准版 1.6（历史分支 `release/1.6`） | 原地升级 |
| 标准版 1.6 | 千台版 1.7（`scale-1000`） | 原地升级（加 `--line 1000`） |
| 千台版 1.7 | 五千台版 2.0（`scale-5000`） | 原地升级（加 `--line 5000`），之后按需部署采集节点（[安装部署](installation.md) 第 6 节） |

同一产品线内的小版本直接升级；当前标准版 `main` 统一版本号（2.51.2），升级时不需要 `--line`。

## 2. 升级前

1. 备份数据库和主密钥（在线、一致；路径按你的安装目录修改）：

   ```bash
   if command -v sqlite3 >/dev/null 2>&1; then
     sqlite3 /opt/opspulse/monitor.db ".backup /root/opspulse-before-upgrade.db"
   else
     python3 -c 'import sqlite3; s=sqlite3.connect("/opt/opspulse/monitor.db"); d=sqlite3.connect("/root/opspulse-before-upgrade.db"); s.backup(d); d.close(); s.close(); print("ok")'   # requires Python 3.7+
   fi
   cp -p /opt/opspulse/vault.key /root/opspulse-before-upgrade.vault.key
   chmod 600 /root/opspulse-before-upgrade.*
   ```

2. 确认没有正在进行的安全扫描：`ps -eo pid,etimes,args | grep -E "trivy|lynis|oscap" | grep -v grep` 没有输出。

## 3. 一键升级

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade                 # 同一产品线升级到最新版本
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --line 1000     # 升级到千台版
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --upgrade --dry-run       # 只预览
```

- 自动找到安装目录并识别产品线；第二套平台加 `--instance <名称>`；指定版本加 `--ref <标签或提交>`。
- 防误降级（2.50.2 起）：要安装的代码比已安装的旧，或产品线比已安装的低（如五千台版换成标准版）时，安装程序停止并说明原因，不改动任何文件。回退请用下面第 5 节的代码备份；确认要换时加 `--force`。
- 当前代码备份到 `<安装目录>/backups/code-<时间>.tar.gz`（保留最近 5 份），复制新代码，只重启本实例的服务，然后检查 `/api/version`。
- 结束时打印一行回退命令，请原样记下。
- 同时按新模板重写 Nginx 站点（原文件自动备份）：加 `--reconfigure-web --domain <域名>`。

升级后检查（推荐直接用只读自检脚本，第二套加 `--instance <名称>`）：

```bash
sudo bash deploy/verify.sh --domain <域名>
# 也可手工检查：
systemctl is-active opspulse-webapp opspulse-collector
curl -s https://<域名>/api/version
journalctl -u opspulse-webapp -u opspulse-collector --since "-10 min" --no-pager | grep -ci traceback
```

`deploy/verify.sh` 随仓库和离线发布包提供，检查服务、`/healthz`、`/api/version`（与代码版本一致）、HTTPS 站点、数据库完整性 / 外部库连接和最近 15 分钟日志；不改动数据，可用 `--skip-services`、`--skip-http`、`--skip-db`、`--skip-logs` 跳过某项。

## 4. 用离线发布包升级

服务器不能访问 GitHub 时，把发布包、`.sha256` 和 `get.sh` 传到服务器同一目录（取得方式见 [安装部署](installation.md) 2.3 节）：

```bash
sudo bash get.sh --package opspulse-standard-<版本>.tar.gz --upgrade --dry-run    # 只应有“备份 / 复制代码 / 重启服务”
sudo bash get.sh --package opspulse-standard-<版本>.tar.gz --upgrade
```

## 5. 回退

```bash
tar -xzf <安装目录>/backups/code-<时间>.tar.gz -C <安装目录>
systemctl restart opspulse-webapp opspulse-collector
```

- 新版本增加的表和字段旧版本会忽略，一般只回退代码即可，数据保留。
- 需要回到升级前的数据状态时，停止两个服务，用第 2 步的备份覆盖 `monitor.db`（`vault.key` 保持不变），再启动。
- 回退后运行 `sudo bash deploy/verify.sh --domain <域名>`（第二套加 `--instance <名称>`）确认服务、接口与数据库正常。
- 从 1.6.3（1.7.3 / 2.0.2）及以后回退到更早的版本，必须同时恢复升级前的数据库：这些版本首次启动时会用 `vault.key` 加密库中的密钥，更早的版本读不出来。

## 6. 备份与迁移

- 需要备份：安装目录下的 `monitor.db`（数据库）、`vault.key`（1.6.3 起，数据库中已加密密钥的主密钥，必须与数据库一起备份；丢失后云密钥等需重新填写）、`secret.key`（会话签名密钥；丢失只会让所有人重新登录）和 `/etc/opspulse/`（含 SSH 监控密钥路径配置、证书）。监控密钥在 `/root/.ssh/opspulse_ed25519*`。
- 迁移到新服务器：在新服务器上用同一域名执行安装，停止两个服务，把上述文件复制过去覆盖，再启动服务。许可证保存在数据库中，随数据库迁移；许可证绑定安装，换到新服务器前请先在旧服务器“系统设置 → 许可证”点“释放”，把释放码和新服务器的激活请求码一起发给供应商换发（见 [许可证](licensing.md)）。
- 数据库为 SQLite（WAL 模式），在线备份用 `sqlite3 monitor.db ".backup /root/monitor-$(date +%Y%m%d).db"`。


## 7. 忘记密码 / 二次验证

在服务器上进入安装目录，加载环境变量后执行（第二套把 `/etc/opspulse` 换成 `/etc/opspulse-<名称>`）：

```bash
cd <安装目录> && set -a && . /etc/opspulse/monitor.env && set +a
python3 tools/mfa_reset.py --status                 # 所有账号的角色和二次验证状态（只读）
python3 tools/password_reset.py <账号>              # 交互输入新密码（不显示、不留在命令历史）
python3 tools/password_reset.py <账号> --temp       # 生成随机临时密码并只显示一次；登录后立即在“个人设置”中修改
python3 tools/mfa_reset.py <账号>                    # 手机和恢复码都丢失时，清除该账号的二次验证
```

还有其他管理员时，优先在控制台“账号管理”里重置。重设密码会让该账号的其他会话下线；两个工具的操作都写入操作日志。

## 8. 证书续期

证书由 acme.sh 每天检查并自动续期。需要手动重签时：

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --renew-cert --domain <域名>
```

## 9. 在控制台里升级（1.12 起）

“系统设置 → 系统升级”可以上传离线升级包，不需要登录服务器：平台先验签（manifest.sig，RSA-SHA256）并逐个文件核对 sha256，
再做预检（目录可写、Python 版本、磁盘空间、服务），确认应用时要求再次输入密码 / 验证码；随后自动备份数据库与代码、
调用安装脚本替换程序并重启服务。执行状态与日志在同一页显示；失败时用“代码备份与回滚”回到升级前，
数据库备份在 `backups/db-*.sqlite`。

制作升级包（发布方保管私钥，不要放进仓库或服务器）：

```bash
python3 tools/build_upgrade.py --version <版本> --key /secure/upgrade-signing-key.pem \
    --line <community|1000|5000> --notes "本次更新内容……" --out dist
```

- 平台内置发布公钥；自建包把公钥放到 `/etc/opspulse/upgrade-pub.pem`（或设置 `MONITOR_UPGRADE_PUBKEY`），
  也可由管理员在“高级设置”里明确允许未签名包（只建议在受控环境）。
- 在线升级：打开并填好地址后，平台拉取 `<地址>/latest.json` 并用同一把公钥验签；发现新版本可一键“下载并校验”，安装仍需管理员确认。只允许 https，走系统代理环境变量。发布时用 `--feed --base-url` 生成 latest.json。
- 升级期间服务重启，采集中断约 10~60 秒；建议先在“告警历史与维护”安排维护窗口。

## 10. 选择数据库（1.12 起，2.30 起运行时可用）

```bash
sudo bash deploy/install.sh --domain <域名> --db postgres \
    --db-host 10.0.0.5 --db-name opspulse --db-user opspulse --db-pass '***'
sudo bash deploy/install.sh --upgrade --db mysql --db-host 10.0.0.6 --db-user opspulse --db-pass '***'
sudo bash deploy/install.sh --upgrade --db sqlite     # 切回 SQLite，外部库数据保留
python3 dbstore.py status                     # 驱动、当前运行时后端与说明
python3 dbstore.py test --url postgres://…    # 单独测试连接
python3 dbstore.py migrate --url …            # 把现有 SQLite 数据复制过去并校验行数
```

安装脚本在 `--db postgres|mysql` 时会校验连接、建表、迁移现有 SQLite 数据，并把运行时配置写入
`/etc/opspulse/db.json`（600）和 `monitor.env` 的 `MONITOR_DB_URL`；重启 Web / Collector 后生效。
用 `--db-pass` 分开填写时，密码会 URL 编码后并入连接地址，随上述两个 600 权限文件保存（请勿外传）；
旧配置若因地址中没有密码导致运行时连接失败，用同一条 `install.sh --upgrade --db … --db-pass …` 重跑即可重写。
`--upgrade --db sqlite` 会删除 `db.json` 并去掉 `MONITOR_DB_URL`（外部库中的数据不会被删除）。
PostgreSQL 需要 `pg8000`（纯 Python）或 `psycopg2`，MySQL 需要 `PyMySQL` 或 `mysqlclient`。
