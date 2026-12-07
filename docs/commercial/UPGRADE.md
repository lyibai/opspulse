# Upgrading and rollback / 升级与回退

Developer / 开发者: Lyibai.com

## Paths / 升级路径

| From / 从 | To / 到 | How / 方式 |
|---|---|---|
| 1.x (≤ 1.5) | 1.6 Standard / 标准版 | in-place upgrade / 原地升级 |
| 1.6 Standard / 标准版 | 1.7 Scale 1000 / 千台版 | in-place upgrade / 原地升级 |
| 1.7 Scale 1000 / 千台版 | 2.0 Scale 5000 / 五千台版 | in-place upgrade, then optional collector nodes (see `deploy-2.0.md` on branch `scale-5000`) / 原地升级，之后按需部署采集节点 |

Data, accounts, settings, keys and the licence are kept. The database is extended on first start; older versions
ignore the extra columns, which is why rollback works. 数据、账号、设置、密钥和许可证全部保留；数据库在首次启动时自动扩展。

## Steps / 步骤

```bash
# 1. back up the database (online, consistent) / 备份数据库（在线、一致）
python3 - <<'PY'
import sqlite3
src = sqlite3.connect("/opt/opspulse/monitor.db")            # your install folder / 你的安装目录
dst = sqlite3.connect("/root/opspulse-before-upgrade.db")
src.backup(dst); dst.close(); src.close(); print("ok")
PY

# 2. get the new code into an empty folder / 新代码放入空目录
#    (git clone -b BRANCH https://github.com/lyibai/opspulse.git /root/opspulse-new, or the release archive)

# 3. preview, then upgrade / 先预览再升级
sudo bash /root/opspulse-new/deploy/install.sh --upgrade --dir /opt/opspulse --dry-run
sudo bash /root/opspulse-new/deploy/install.sh --upgrade --dir /opt/opspulse
```

The installer backs up the current code to `<install folder>/backups/code-<time>.tar.gz` (last five kept), copies the
new code, restarts the two services of this installation only and checks `/api/version`.
安装程序会把当前代码备份到 `<安装目录>/backups/code-<时间>.tar.gz`（保留最近 5 份），复制新代码，只重启本实例的两个服务并检查版本。

## Rollback / 回退

```bash
tar -xzf /opt/opspulse/backups/code-<time>.tar.gz -C /opt/opspulse
sudo systemctl restart opspulse-webapp opspulse-collector
```

Restore the database backup only if the newer version has been used for a long time and the older one must see
exactly the old data; otherwise keep the current database. 一般无需恢复数据库；只有需要回到升级前的数据状态时才恢复备份。
