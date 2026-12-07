# OpsPulse 1.6 Standard — deployment guide / 标准版部署说明

Branch / 分支: `release/1.6` · Developer / 开发者: Lyibai.com
Designed for up to about 200 monitored objects on one server. 设计规模：单台服务器约 200 个监控对象以内。

## 1. Before you start / 准备

| Item / 项目 | Requirement / 要求 |
|---|---|
| Server / 服务器 | Linux with systemd, Python 3.6+; 2 vCPU, 2–4 GB RAM, 20–40 GB disk (see SYSTEM-REQUIREMENTS.md) |
| Domain / 域名 | an A record pointing to the server, e.g. `monitor.example.com` / 已解析到本机 |
| Firewall / 防火墙 | inbound 80 and 443 open in the cloud security group / 云安全组放行 80、443 |
| Access / 权限 | root or sudo / root 或 sudo |

## 2. One-command install / 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/release/1.6/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com
```

What it does / 执行内容:
1. downloads the `release/1.6` code into a new folder under `/root/opspulse-src/` / 下载代码到新目录；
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
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/release/1.6/deploy/get.sh | sudo bash -s -- --upgrade
```

Keeps the database, accounts, settings and keys; backs up the code to `<install folder>/backups/`; restarts only this
installation's two services. Rollback: UPGRADE.md. 保留数据，备份旧代码，只重启本实例两个服务；回退见 UPGRADE.md。

## 5. When to move up / 何时升级产品线

Move to Scale 1000 (branch `scale-1000`, 1.7) before going beyond about 200 objects: the 1.6 load test shows the
"all objects history" API at 4 s with 300 objects and a collection round longer than its 5-minute interval with 1,000
(`docs/loadtest/baseline-1.6.0-*.md`). 超过约 200 台前请升级到千台版：1.6 在 300 台时历史接口约 4 秒，1000 台时一轮采集超过 5 分钟。

## 6. Uninstall / 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/release/1.6/deploy/get.sh | sudo bash -s -- --uninstall
```

Removes the services and the Nginx site and keeps the data; add `--purge` to delete the data too.
删除服务与 Nginx 站点、保留数据；加 `--purge` 同时删除数据。
