# OpsPulse 1.7 Scale 1000 — deployment guide / 千台版部署说明

Branch / 分支: `scale-1000` · Developer / 开发者: Lyibai.com
Designed for up to 1,000 monitored objects on one server (load test: `docs/loadtest/scale-1.7.0-1000.md`).
设计规模：单台服务器 1000 个监控对象以内（压测报告见 `docs/loadtest/scale-1.7.0-1000.md`）。

## 1. Before you start / 准备

| Item / 项目 | Requirement / 要求 |
|---|---|
| Server / 服务器 | Linux with systemd, Python 3.6+; 4 vCPU, 8 GB RAM, 40–60 GB SSD (see SYSTEM-REQUIREMENTS.md) |
| Domain / 域名 | an A record pointing to the server, e.g. `monitor.example.com` / 已解析到本机 |
| Firewall / 防火墙 | inbound 80 and 443 open in the cloud security group / 云安全组放行 80、443 |
| Access / 权限 | root or sudo / root 或 sudo |

## 2. One-command install / 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-1000/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com
```

What it does / 执行内容:
1. downloads the `scale-1000` code into a new folder under `/root/opspulse-src/` / 下载代码到新目录；
2. installs into `/opt/opspulse` (BT panel: `/www/wwwroot/<domain>`), creates the two services `opspulse-webapp` and
   `opspulse-collector`, the monitor SSH key, Nginx site and certificate / 安装、创建服务、密钥、Nginx 站点与证书；
3. writes the initial administrator password to `/etc/opspulse/initial-admin.txt` (mode 600, never printed) /
   初始管理员密码只写入该文件，不在屏幕显示。

Preview first with `--dry-run`. 可先加 `--dry-run` 预览。
Without internet access to GitHub, copy the release archive to the server, unpack it into an empty folder and run
`sudo bash deploy/install.sh --domain …` from there. 服务器无法访问 GitHub 时，上传发布包到空目录后直接运行 install.sh。

## 3. First sign-in / 首次登录

1. Open `https://<domain>`, sign in as `admin` with the password from `/etc/opspulse/initial-admin.txt`.
2. Set up MFA (required by default) and change the password; then delete `initial-admin.txt`.
3. System → Licence: import the licence file (ACTIVATION.md). Without one the Free edition (5 objects) runs.
4. Servers → Add: add objects; the console shows the monitor public key to place on Linux servers.

## 4. Upgrade / 升级

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-1000/deploy/get.sh | sudo bash -s -- --upgrade
```

Keeps the database, accounts, settings and keys; backs up the code to `<install folder>/backups/`; restarts only this
installation's two services. Rollback: UPGRADE.md. 保留数据，备份旧代码，只重启本实例两个服务；回退见 UPGRADE.md。

## 5. Upgrading from Standard 1.6 / 从标准版升级

Run the upgrade command above on the 1.6 server. The database gains one column (`servers.parent`) and the collector
switches to the scheduler; data, accounts, settings and the licence stay. 在 1.6 服务器上运行上面的升级命令即可，数据保留。

## 6. Tuning for many objects / 大规模调优

Optional lines in `/etc/opspulse/monitor.env` (restart both services after a change). 可选设置，修改后重启两个服务：

| Setting / 设置 | Default / 默认 | Meaning / 含义 |
|---|---|---|
| `MONITOR_COLLECT_WORKERS` | automatic: about one per 20 objects, 8–96 / 自动 | parallel collections / 并发采集数 |
| `MONITOR_COLLECT_TIMEOUT` | 120 | seconds per object before it counts as failed (15–600) / 单台超时秒数 |
| `MONITOR_DETAIL_SAMPLE` | 3600 | after two hours keep one full snapshot per object per N seconds; 300 keeps all / 两小时后明细保留间隔 |

- Objects behind a switch, firewall or link: set "Upstream device" on each so one failure sends one alert.
  在交换机、防火墙、链路后面的设备设置“上游设备”，一处故障只发一条告警。
- The overview pages lists at 200 objects per page; use groups and search to narrow it. 概览每页 200 个，可按分组和搜索筛选。
- Beyond 1,000 objects, or with sites that the central server cannot reach directly, move to Scale 5000 (branch
  `scale-5000`). 超过 1000 台，或有中心无法直连的站点时，升级到五千台版。

## 7. Load test on your own hardware / 在自己的硬件上压测

```bash
python3 /root/opspulse-src/<folder>/tools/loadtest.py --servers 1000 --hours 24 --users 10 --duration 60 --out report.md
```

Uses a throw-away database in a temporary folder and simulated objects; it does not touch the installation or any
monitored server. 使用临时数据库和模拟设备，不影响现有安装和任何被监控服务器。

## 8. Uninstall / 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-1000/deploy/get.sh | sudo bash -s -- --uninstall
```

Removes the services and the Nginx site and keeps the data; add `--purge` to delete the data too.
删除服务与 Nginx 站点、保留数据；加 `--purge` 同时删除数据。
