# OpsPulse 安装部署

适用于标准版（`main`，当前版本 2.52.9）、千台版（`scale-1000`）和五千台版（`scale-5000`）；`release/1.6` 为历史标准版分支，保留 1.6.x。三条产品线用同一个一键部署脚本 `deploy/get.sh` 和安装程序 `deploy/install.sh`，命令相同，只有产品线参数不同。下面的命令都以 root 执行（或加 `sudo`）。

> **装之前先看看**：广州 <https://mdemo.can.lyibai.com>（中国大陆）和首尔 <https://mdemo.sel.lyibai.com>（海外）两套在线演示站内容相同，演示账号和当天密码显示在登录页，数据为模拟数据，每天凌晨 3:00 重置。装好后的控制台就是这个样子。

![监控总览](../images/zh-overview.webp)

## 1. 准备

### 1.1 选择产品线

| 产品线 | 适用规模 | 一键部署参数 | 推荐配置 |
|---|---|---|---|
| 标准版（`main`，当前 2.52.9） | 约 200 个监控对象以内 | `--line standard`（默认，下载 `main`） | 2 核、2–4 GB 内存、20–40 GB 磁盘 |
| 千台版（`scale-1000`） | 1000 个以内 | `--line 1000`（下载 `scale-1000`） | 4 核、8 GB 内存、40–60 GB SSD |
| 五千台版（`scale-5000`） | 1000–5000 个，多站点 | `--line 5000`（下载 `scale-5000`） | 中心 4–8 核、8–16 GB、80–120 GB SSD；采集节点每约 1000 台 2 核 2 GB |

规模和配置的依据见 [产品介绍](overview.md) 第 4 节。三条产品线使用同一种许可证和数据格式，以后可以原地升级到更高的产品线（见 [升级、备份与恢复](upgrade.md)）。

### 1.2 服务器要求

| 项 | 要求 |
|---|---|
| 系统 | RHEL / CentOS 7–9、Rocky、AlmaLinux、Oracle Linux、Anolis、Alibaba Cloud Linux、OpenCloudOS / TencentOS、Debian 10+、Ubuntu 18.04+；需要 systemd |
| Python | 3.6 及以上，只用标准库（系统没有时安装程序自动安装 `python3`） |
| 域名 | 已添加 A 记录指向本机公网 IP（签发证书需要） |
| 端口 | 云安全组放行 80、443（入方向）；本地端口默认 8899，只供 Nginx 访问 |
| 外网 | 一键部署需要访问 GitHub 下载代码；不能访问时用离线发布包（2.3 节）。监控本身不需要外网 |

## 2. 一键部署

### 2.1 在线安装

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
```

不带参数时，脚本会提示输入域名和证书通知邮箱，然后安装标准版。也可以把参数写全：

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com --line 1000
```

脚本依次完成：

1. 检查：root 权限、Linux 与 systemd、`/root` 至少 500 MB 可用空间；安装目录所在磁盘少于 2 GB、内存低于该产品线建议值时给出提示；
2. 下载所选产品线的最新版本到 `/root/opspulse-src/` 下的新目录（保留最近 3 份，供回退使用），去掉测试文件；
3. 运行安装程序：安装到 `/opt/opspulse`（宝塔：`/www/wwwroot/<域名>`），创建 `opspulse-webapp` 和 `opspulse-collector` 两个服务、监控用 SSH 密钥、Nginx 站点和证书；
4. 把第一个管理员的密码写入 `/etc/opspulse/initial-admin.txt`（权限 600），屏幕上不显示。

任何命令都可以先加 `--dry-run` 预览，只列出步骤，不做改动。

升级同样一条命令（`--upgrade`）：脚本按已安装目录识别产品线（千台版、五千台版不会被换成标准版），安装程序会拒绝把代码换成更旧的版本或更低的产品线（确需如此时加 `--force`），并在覆盖前备份旧代码，详见 [升级、备份与恢复](upgrade.md)。

在仓库克隆目录内执行 `sudo bash deploy/get.sh …`，且未指定 `--line`、`--ref`、`--package`、`--url` 时，直接使用当前克隆的代码并调用 `deploy/install.sh`，不再下载；指定了这些参数时按对应来源获取。入口脚本的参数（含 `--help`）与本地克隆模式见 [deploy/README.md](../../deploy/README.md)。

### 2.2 一键部署的参数

| 参数 | 说明 |
|---|---|
| `--line standard \| 1000 \| 5000` | 产品线；新安装默认标准版，`--upgrade` 时默认沿用已安装的产品线 |
| `--domain`、`--email` | 网站域名、证书通知邮箱（不填时交互询问） |
| `--ref <标签或提交>` | 安装指定版本，而不是该产品线的最新版本 |
| `--package <文件>` | 用服务器上的离线发布包安装，不下载 |
| `--url <地址>` | 从镜像地址下载发布包，代替 GitHub |
| `--sha256 <值>` | 发布包的 SHA-256；离线包旁有 `.sha256` 文件时自动校验 |
| `--keep <N>` | `/root/opspulse-src` 下保留的源码份数，默认 3 |
| `--upgrade` / `--uninstall` | 升级 / 卸载（见 [升级、备份与恢复](upgrade.md) 和第 10 节） |
| `-y` | 不询问，适合自动化 |
| 其他参数 | 原样交给安装程序，见第 3.3 节 |

### 2.3 离线安装（服务器不能访问 GitHub）

在能上网的电脑上取得发布包（向供应商索取，或在代码目录执行 `bash deploy/package.sh`，生成 `dist/opspulse-<产品线>-<版本>.tar.gz`、同名 `.sha256` 和 `get.sh`），把这三个文件传到服务器同一目录，然后：

```bash
sudo bash get.sh --package opspulse-standard-2.52.9.tar.gz --domain monitor.example.com --email admin@example.com
```

脚本先校验 SHA-256，不一致就停止。也可以把发布包解压到一个空目录，直接运行其中的 `sudo bash deploy/install.sh --domain …`。

## 3. 安装程序说明

安装程序 `deploy/install.sh` 由一键部署脚本调用，也可以在解压后的代码目录中直接运行（`sudo bash deploy/install.sh --help` 查看全部参数）。安装前会显示识别结果并询问是否开始（`-y` 不询问）。

### 3.1 安装程序会自动适配

| 情况 | 处理 |
|---|---|
| **宝塔面板（已装 Nginx）** | 用宝塔的 Nginx（`/www/server/nginx`），站点文件写入宝塔的站点目录 `/www/server/panel/vhost/nginx/<域名>.conf`，程序默认装在 `/www/wwwroot/<域名>`。宝塔“网站”列表里不会出现这个站点，属正常；**不要在面板里再建同名网站**（脚本检测到同名站点会停止并提示） |
| 宝塔面板用的是 Apache | 停止并提示：在宝塔里改装 Nginx，或用 `--web none` 自行配置反向代理 |
| 已装系统 Nginx | 站点文件写入 `/etc/nginx/conf.d/opspulse-<域名>.conf`，程序装在 `/opt/opspulse` |
| 还没有 Web 服务器 | 安装系统 Nginx（CentOS 7 先装 EPEL）并开机启动 |
| 80 / 443 被其他程序占用（Apache、Caddy 等） | 停止并提示 |
| firewalld / ufw 已启用 | 放行 80 / 443（不想动防火墙加 `--no-firewall`） |
| SELinux 为 Enforcing | 打开 `httpd_can_network_connect`，允许 Nginx 反向代理到本机端口 |
| 已经装过（安装目录有数据库） | 自动改为升级：保留数据，只更新代码 |

### 3.2 证书

| `--ssl` | 说明 |
|---|---|
| `auto`（默认） | Let's Encrypt（acme.sh，HTTP 验证）。服务器上已有 acme.sh 会直接用；没有则自动安装。签发失败时先用 30 天自签名证书让网站可用，修好域名解析 / 80 端口后执行 `--renew-cert` |
| `acme` | 同上，但签发失败就停止 |
| `existing` | 用已有证书：`--ssl existing --cert /path/fullchain.pem --key /path/privkey.pem` |
| `none` | 只用 HTTP（不建议，登录信息会明文传输） |

证书放在 `/etc/opspulse/ssl/`，acme.sh 每天检查续期，续期后自动重载 Nginx（宝塔用宝塔的 Nginx 重载）。

### 3.3 安装程序参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--domain` | 必填 | 网站域名 |
| `--email` | 空 | Let's Encrypt 账号邮箱（到期提醒） |
| `--dir` | 宝塔 `/www/wwwroot/<域名>`，否则 `/opt/opspulse` | 安装目录 |
| `--port` | 8899 | 本地端口 |
| `--admin` / `--admin-pass` | admin / 自动生成 | 第一个管理员；密码只写入 `/etc/opspulse/initial-admin.txt`（600），屏幕不显示 |
| `--web` | auto | auto / bt / nginx / none |
| `--ssl` | auto | auto / acme / existing / none（见 3.2） |
| `--instance` | 无 | 同一台服务器再装一套独立平台（第 5 节） |
| `--db` | sqlite | sqlite / postgres / mysql。外部库会校验连接、建表、迁移并写入 `/etc/opspulse/db.json`（600）与 `monitor.env` 的 `MONITOR_DB_URL`；`--db-pass` 的密码会 URL 编码后一并保存 |
| `--readers` | 0 | 读取进程数或 auto（仅五千台版，第 6 节） |
| `-y` / `--dry-run` | | 不询问 / 只预览 |

## 4. 安装后

1. **登录**：`cat /etc/opspulse/initial-admin.txt` 查看初始密码，浏览器打开 `https://<域名>`，首次登录按提示绑定验证器 App（Microsoft Authenticator 等）并保存恢复码。之后把密码存入密码管理器，删除该文件。
2. **导入许可证（可选）**：开源版可监控 20 个服务器 / 设备，全部功能可用；购买专业版 / 企业版后，在“系统设置 → 许可证”粘贴许可证文本即可生效，无需重启。详见 [许可证](licensing.md)。
3. **添加服务器**：控制台“监控对象” → 添加监控对象，输入目标服务器的密码即可自动部署监控公钥；或手动把 `/root/.ssh/opspulse_ed25519.pub` 加到目标服务器 `authorized_keys`。
4. **告警通知与品牌**：“告警与通知”里配置企业微信 / 钉钉 / 飞书 / Webhook / 邮件；“系统设置 → 品牌与外观”可换成你自己的名称和 Logo。控制台对外网开放时，建议勾选“中性登录页”。
5. **（可选）安全检查工具**：
   - **Lynis / Trivy / Grype / Nmap**：可直接在“安全检查 → 工具与设置”的对应卡片点“安装”/“卸载”（后台下载或调用系统包管理器，结果显示在卡片上；Trivy/Grype 安装在所选扫描节点并同时更新漏洞库，Nmap 安装到监控服务器）；OpenSCAP 可在该页选择 Linux 服务器批量安装/卸载。PDF 报表（reportlab）、AI 附件 PDF 解析（pdftotext）也配置了同样的安装/卸载按钮。也可以按下面方式手工放置/安装：
   - **Lynis**（深度审计）：下载官方发布包，解压到 `<安装目录>/sectools/lynis/`；在“安全检查 → 工具与设置 → 自动检查计划”把深度审计设为每周一次。
   - **Trivy**（漏洞扫描）：漏洞库约 2 GB，**内存 2 GB 以下的服务器不要放在本机**。放到一台内存更大的 Linux 服务器（扫描节点）的 `/opt/opspulse-sectools/trivy`，在该服务器上执行
     `/opt/opspulse-sectools/trivy image --download-db-only --cache-dir /opt/opspulse-sectools/trivy-cache`，
     然后在“工具与设置”里把“漏洞扫描节点”选为这台服务器。扫描时被检查的服务器只提供软件包清单，不安装任何东西。
   - **可选的开源扫描器（1.6.2）**：在“安全检查 → 工具与设置 → 扫描引擎”里为每类检查选择引擎，默认仍是原有方案（Trivy / Lynis / 内置暴露面探测），所选工具未安装时自动回到默认引擎：
     - **Grype**（Anchore，Apache-2.0）：与 Trivy 读取同一份软件包清单，可单独用或“Trivy + Grype 合并去重”。放到扫描节点的 `/opt/opspulse-sectools/grype`，再点“立即更新漏洞库”（漏洞库在 `/opt/opspulse-sectools/grype-db`）。
     - **OpenSCAP**：在需要合规评估的 Linux 服务器上安装 `openscap-scanner` 和 `scap-security-guide`（Debian / Ubuntu：`openscap-scanner` 或 `libopenscap8` + `ssg-debderived`），深度审计引擎选 OpenSCAP 或“Lynis + OpenSCAP”。只做 `oscap xccdf eval` 评估，不做任何修复。
     - **Nmap**：在监控服务器上 `dnf install nmap` / `apt install nmap`，暴露面引擎选 Nmap 或“内置 + Nmap”，扫描公网地址的前 1000 个常用端口。
6. **备份**：见 [升级、备份与恢复](upgrade.md)。
7. **部署后自检**：在仓库或离线发布包目录执行 `sudo bash deploy/verify.sh --domain <域名>`（第二套加 `--instance <名称>`）。脚本只读检查 systemd 服务、`/healthz`、`/api/version` 是否与代码版本一致、HTTPS 站点、数据库完整性与最近日志；全部通过退出码 0，有失败项标出 `[FAIL]` 并返回 1。

## 5. 多套平台

### 5.1 同一台服务器再装一套（`--instance`）

需要在一台服务器上再部署一套**独立**的平台时，加 `--instance <名称>`。典型场景：同一台服务器为两个团队 / 客户各提供一套。

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --instance b --domain monitor2.example.com --email admin@example.com
# 以后升级、签证书、卸载都在 get.sh 命令后带上同一个 --instance b
```

两套的区别：

| 项目 | 默认那套 | `--instance b` |
|---|---|---|
| 服务名 | `opspulse-webapp` / `opspulse-collector` | `opspulse-b-webapp` / `opspulse-b-collector` |
| 配置目录 | `/etc/opspulse` | `/etc/opspulse-b` |
| 安装目录 | `/opt/opspulse` | `/opt/opspulse-b` |
| 本地端口 | 8899 | 8900 |
| 监控密钥 | `opspulse_ed25519` | `opspulse-b_ed25519` |

两套各有自己的域名、账号、数据和告警，互不影响；已有的那套不会被改动。两套分别按各自的许可证计数。

### 5.2 把一套平台的监控对象复制到另一套

`tools/config_sync.py` 可以复制分组、自定义模板、服务器 / 设备、网站和告警阈值：
- 不复制账号、通知通道、AI 设置，也不复制任何密码或团体字；
- 按服务器 ID、网站网址新增或更新，从不删除；
- 可以反复执行。

```bash
# 在源平台导出，复制到目标平台后导入（默认只预览，加 --apply 才写入）
python3 tools/config_sync.py export > /root/opspulse-config.json
python3 tools/config_sync.py import /root/opspulse-config.json [--apply]
# 或在目标平台直接从源平台拉取（需要源平台“管理员账号 + 读取权限”的 AI 访问令牌）
python3 tools/config_sync.py pull --url https://源平台域名 --token-file /etc/opspulse-b/source.token [--apply]
```

源平台上的“本机”在目标平台上要变成 SSH 服务器：用 `--local ID=账号@地址:端口` 指定，不指定则跳过。

导入后有两件事要做：
- 被监控的服务器需要信任目标平台的监控公钥。导入结果会列出这些服务器。
- SNMP 设备导入后处于停用状态，在控制台补填团体字后再启用。
- 超出目标平台许可证数量的对象会被跳过，导入结果中会列出。

## 6. 五千台版：读取进程、采集节点和热备

只适用于五千台版（`--line 5000`）。

### 6.1 架构

```
           用户（HTTPS）                                    采集节点（只出站 HTTPS）
                │                                     站点 A ─┐   站点 B ─┐   云上 VPC ─┐
                ▼                                             │           │             │
   ┌──────────── 中心服务器 ──────────────────────────┐        │           │             │
   │ Nginx ── 概览 / 历史 / 趋势 / 分组 / 孪生 / 网站 ──► 读取进程（2–4 个）  │             │
   │   └──── 其他请求（登录、修改、终端、AI、/api/node/*）──► 主进程 ◄────────┘─────────────┘
   │ 采集器（未分配给节点的对象）· SQLite 数据库（WAL）                    │
   └──────── 每 5 分钟复制（SSH）──► 热备服务器（服务停止）─────────────┘
```

- 中心连不到的站点或大站点由当地的采集节点采集，其余对象由中心直接采集。
- 节点只需出站访问中心的 HTTPS，不需要对站点开放任何端口。
- 中心或线路中断时，节点继续采集，恢复后补传（默认最多 7 天或 30 万条）。

### 6.2 中心服务器

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
     --line 5000 --domain monitor.example.com --email admin@example.com --readers auto
```

`--readers auto` 在 4 核及以上的服务器上启动“CPU 数减 1”个读取进程（最多 4 个），并在 Nginx 中把只读监控接口分给它们。以后调整：`--upgrade --readers N --domain monitor.example.com`。

| 规模 | 中心服务器 | 采集节点 | 热备 |
|---|---|---|---|
| 1000–2500 | 4 核、8 GB、80 GB SSD，`--readers 2` | 每约 1000 台：2 核、2 GB、20 GB | 与中心相同 |
| 2500–5000 | 8 核、16 GB、120 GB SSD，`--readers 4` | 同上 | 与中心相同 |

### 6.3 采集节点

1. 控制台“系统 → 采集节点 → 添加采集节点”（编号如 `bne-dc1`）。令牌和一行安装命令**只显示一次**。
2. 在节点服务器上（Linux、Python 3.6+、能出站访问控制台 HTTPS、能访问该站点的设备）以 root 执行：

   ```bash
   curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
        --line 5000 --node --central https://monitor.example.com --token opn_…
   ```

   - 有热备时列出两个地址：`--central https://monitor.example.com,https://standby.example.com`；
   - 私有 CA：`--ca /path/ca.pem`；
   - 安装程序先检查连接再启动服务；安装后执行 `history -c` 清除含令牌的命令记录。
3. “采集节点 → 分配分组”：该分组（含子分组）从此由这个节点采集；单个对象可在编辑时的“采集方式”中选择节点。
4. 节点首次连接后显示“节点公钥”：把它加到该节点要采集的 Linux / Windows 服务器的 `authorized_keys`。SSH 主机指纹在首次连接时固定，按节点列出。

节点命令：查看日志 `journalctl -u opspulse-node -f`；升级（保留令牌、密钥和待上传数据）在一键命令后加 `--node --upgrade`；卸载加 `--node --uninstall [--purge]`。

### 6.4 热备与切换

1. 按中心服务器的方式安装热备（用自己的域名，如 `standby.example.com`，版本与中心相同），然后停用它的服务：
   `sudo systemctl disable --now opspulse-webapp opspulse-collector`（有读取进程时还有 `opspulse-reader@*`）。
2. 在主机上配置到热备的 SSH 密钥登录，然后创建复制服务：

   ```bash
   cat > /etc/systemd/system/opspulse-standby-sync.service <<'UNIT'
   [Unit]
   Description=OpsPulse warm standby copy
   After=network-online.target
   [Service]
   ExecStart=/usr/bin/python3 /opt/opspulse/tools/standby.py push --to root@standby.example.com --every 300
   Restart=always
   RestartSec=60
   [Install]
   WantedBy=multi-user.target
   UNIT
   systemctl daemon-reload && systemctl enable --now opspulse-standby-sync
   ```

   在热备上检查最近一份副本：`python3 /opt/opspulse/tools/standby.py status`。
3. 主机故障时，在热备上执行 `python3 /opt/opspulse/tools/standby.py promote`（需输入 `PROMOTE` 确认），再把域名指向热备，或通知用户使用热备地址。配置了两个中心地址的节点会自动切换。
4. 恢复点：中心自己采集的数据最多丢失 5 分钟；节点尚未得到确认的数据会重新上传。原主机保持停用，重建为新的热备。

### 6.5 调优

`/etc/opspulse/monitor.env` 中的可选设置（修改后重启服务）：

| 设置 | 默认 | 含义 |
|---|---|---|
| `MONITOR_READERS` | 由 `--readers` 设置 | 读取进程数 |
| `MONITOR_COLLECT_WORKERS` | 自动：约每 20 个对象一个，8–96 | 并发采集数（千台版、五千台版） |
| `MONITOR_COLLECT_TIMEOUT` | 120 | 单个对象的超时秒数（15–600） |
| `MONITOR_DETAIL_SAMPLE` | 3600 | 两小时后每个对象每 N 秒保留一份完整明细；300 表示全部保留 |

节点设置（`/etc/opspulse-node/node.env`）：`OPSPULSE_SPOOL_DAYS`（7）、`OPSPULSE_SPOOL_ROWS`（300000）、`OPSPULSE_NODE_TOFU`（1 = 首次连接时固定新主机指纹；0 = 必须先写入 known_hosts）。

在交换机、防火墙或链路后面的设备（千台版、五千台版），在设备上设置“上游设备”：上游故障时只发一条告警。

## 6a. 可选组件

### OTLP gRPC

调用链与 APM 默认通过 HTTPS 的 `/v1/traces`、`/v1/metrics` 接入（OTLP/HTTP JSON），不需要额外安装。需要标准 OTLP gRPC 服务时，在仓库或离线发布包解压目录执行（`deploy/` 不在安装目录内）：

```bash
python3 -m pip install -r deploy/requirements-otlp.txt
sudo cp deploy/monitor-otlp-grpc.service /etc/systemd/system/monitor-otlp-grpc.service
# 安装目录不是 /opt/opspulse 或使用 --instance 时，先修改单元里的 WorkingDirectory、EnvironmentFile 与 ExecStart
sudo systemctl daemon-reload && sudo systemctl enable --now monitor-otlp-grpc
```

默认只监听 `127.0.0.1:4317`，认证与 HTTP 接入使用同一批调用链令牌。远程接入时用 Nginx gRPC 反向代理或防火墙限制可信来源，并在 `/etc/opspulse/monitor.env` 配置 `MONITOR_OTLP_GRPC_TLS_CERT`、`MONITOR_OTLP_GRPC_TLS_KEY`；不要把没有 TLS 的 4317 端口直接开放到公网。

### 高可用备机

主备必须连接同一个 PostgreSQL 或 MySQL（见[升级、备份与恢复](upgrade.md)“选择数据库”），备机上已用同一安装目录装好平台。数据库连接串放在发布机上权限为 600 的文件里，不要写在命令行：

```bash
python3 tools/ha_join.py plan  --node standby-b --install-dir /opt/opspulse \
  --primary ops@10.0.0.1 --standby ops@10.0.0.2 --db-url-file /secure/path/monitor-db.env
python3 tools/ha_join.py apply --node standby-b --install-dir /opt/opspulse \
  --primary ops@10.0.0.1 --standby ops@10.0.0.2 --db-url-file /secure/path/monitor-db.env --yes
```

`plan` 只显示步骤、不连接远端；`apply` 通过 SSH 写入环境文件、调用安装程序升级备机并检查服务。完成后在控制台“系统 → 高可用”查看节点角色、心跳和接管记录。数据库本身的高可用、网页层负载均衡和真实的故障切换演练需要按机房环境另行设计；该工具不会把一台空机器从零装成备机。

## 7. 被监控端准备

以下“平台 IP”指运行本平台的服务器公网 IP（内网设备经探针 / 跳板机时填探针 IP）。设备上的改动建议先在一台上试。

### 7.1 Linux

开放 SSH 给平台 IP 即可。添加服务器时输入一次该账号密码，平台自动把监控公钥写入 `authorized_keys`（密码不保存）。
不想给密码时，手动把平台服务器上 `/root/.ssh/opspulse_ed25519.pub`（页面“监控对象 → 监控公钥”可复制）加入目标账号的 `~/.ssh/authorized_keys`。
建议使用普通账号；需要服务启停、安全修复时再给该账号相应的 sudo 权限。

### 7.2 Windows Server（管理员 PowerShell；2019 及以上自带 OpenSSH）

> Windows Server 2016 / 2012 R2 / 2008 R2 或 Windows 7 / 10 等没有自带 OpenSSH 的设备，推荐改用监控 Agent：有 Python 3.6+ 时装标准版，不便安装 Python 时在安装命令末尾加 `-Lite` 安装纯 PowerShell 低配版（仅主动推送，覆盖 Win7 SP1+WMF3+KB3140245 至 Win11 / Server 2025）。详见 `docs/Agent接入.md`。

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -RemoteAddress <平台 IP>
```

建一个专用本地账号（如 `opspulse`）加入 Administrators 组；添加服务器时用它的密码自动部署公钥（写入 `C:\ProgramData\ssh\administrators_authorized_keys`）。

### 7.3 网络设备（SNMP v2c 只读）

团体字用 16 位以上随机字符串，只读，只允许平台 IP（UDP 161）。各厂商通行写法（以设备版本手册为准）：

```text
H3C:     acl basic 2099 / rule 0 permit source <平台IP> 0 / rule 5 deny
         snmp-agent sys-info version v2c
         snmp-agent community read simple <团体字> acl 2099
华为:    acl 2099 / rule 5 permit source <平台IP> 0 / rule 10 deny
         snmp-agent sys-info version v2c
         snmp-agent community read cipher <团体字> acl 2099
Cisco:   ip access-list standard SNMP-RO / permit <平台IP> / deny any
         snmp-server community <团体字> RO SNMP-RO
飞塔:    config system snmp community → 只开 query-v2c，hosts 设为 <平台IP>；接口 allowaccess 追加 snmp
```

### 7.4 通用设备

| 方式 | 准备 |
|---|---|
| Ping / TCP / HTTP / DNS / NTP | 放行平台 IP 到对应端口，设备无需配置 |
| SNMP（UPS、打印机） | 在网络管理卡开启 SNMP v2c 只读；UPS 需启用标准 UPS-MIB（RFC 1628） |
| Redfish（iDRAC / iLO / XClarity） | 新建 BMC 只读账号，填写 `https://<BMC 地址>` 和账号 |
| Modbus TCP | 502 端口只对平台开放；按设备手册填写从站地址和寄存器（平台只读） |
| 命令（IPMI、NUT 等） | 在平台服务器安装对应工具；密码填在“设备账号”，命令里用 `$MON_USER` / `$MON_PASSWORD` |

## 8. 不用脚本手动部署（参考）

一键脚本做的事情如下，特殊环境可照此手动完成：

1. 安装 Python 3.6+、Nginx、openssh-clients、curl。
2. 把仓库根目录的 `*.py` 和 `static/`、`i18n/`、`tools/`、`integrations/` 复制到安装目录（如 `/opt/opspulse`）。
3. 写 `/etc/opspulse/monitor.env`（权限 600）：
   ```text
   MONITOR_USER=admin
   MONITOR_PASS=<首次启动时创建管理员用，创建后删除此行>
   MONITOR_PORT=8899
   MONITOR_BIND=127.0.0.1
   MONITOR_KEY=/root/.ssh/opspulse_ed25519
   MONITOR_KNOWN_HOSTS=/root/.ssh/known_hosts
   ```
4. 生成监控密钥：`ssh-keygen -t ed25519 -N '' -f /root/.ssh/opspulse_ed25519`。
5. 建两个 systemd 服务 `opspulse-webapp`、`opspulse-collector`：`EnvironmentFile=/etc/opspulse/monitor.env`，`WorkingDirectory=<安装目录>`，`ExecStart=/usr/bin/python3 <安装目录>/webapp.py`（采集器为 `collector.py`），`Restart=always`。
6. Nginx：HTTPS 站点反向代理到 `http://127.0.0.1:8899`，`/api/terminal/ws` 需加 `proxy_http_version 1.1`、`Upgrade`、`Connection "upgrade"`，并传 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`；`client_max_body_size 2m`。
7. 启动服务，登录后删除 `MONITOR_PASS` 行。

## 9. 常见问题

| 现象 | 处理 |
|---|---|
| 一键部署下载失败 | 服务器不能访问 GitHub：用离线发布包（2.3 节）、`--url` 镜像地址，或在仓库克隆目录内直接运行 `deploy/get.sh` |
| 部署后检查 | `sudo bash deploy/verify.sh --domain <域名>`（第二套加 `--instance <名称>`）：服务、`/healthz`、`/api/version`、数据库与最近日志一次检查；失败项按提示处理 |
| 服务未运行 / 接口版本与代码不一致 | 查看 `journalctl -u <服务名> -n 100 --no-pager`；新代码复制后需重启对应实例的服务 |
| 外部数据库连接失败 | 确认驱动与网络；旧配置地址缺密码时重跑 `install.sh --upgrade --db postgres|mysql --db-host … --db-user … --db-pass …` 重写 600 权限的 `db.json` 与 `MONITOR_DB_URL` |
| 证书签发失败 | 确认域名 A 记录指向本机、云安全组放行 80；`tail -50 /var/log/opspulse-install.log`；修好后 `--renew-cert` |
| 打开网站 502 | `systemctl status opspulse-webapp`、`journalctl -u opspulse-webapp -n 50` |
| 网页终端连接失败 | Nginx 站点需要 `/api/terminal/ws` 的 Upgrade 转发和 `Host $host`（脚本生成的配置已包含；自行配置时照抄） |
| 忘记密码 / 二次验证 | 见 [升级、备份与恢复](upgrade.md) 第 7 节 |
| 升级后页面还是旧样式 | 浏览器按 Ctrl+F5 强制刷新 |
| 登录提示“尝试次数过多” | 同一账号或 IP 15 分钟内失败 5 次被锁，等 15 分钟 |
| 运行日志 | `journalctl -u opspulse-webapp -n 100`、`journalctl -u opspulse-collector -n 100` |
| 健康检查 | `systemctl is-active opspulse-webapp opspulse-collector`、`curl -s https://<域名>/api/version` |
| 安装日志 | `/var/log/opspulse-install.log` |
| 只想要服务、自己配 Web | `--web none`，然后把域名反向代理到 `http://127.0.0.1:8899`（参考脚本生成的 Nginx 配置） |

## 10. 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --uninstall           # 删除服务和站点，保留数据
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- --uninstall --purge   # 连同程序与数据一起删除（不可恢复）
```

第二套平台加同样的 `--instance <名称>`。`--uninstall` 只删除服务和 Nginx 站点，保留安装目录和 `/etc/opspulse/`；`--purge` 才会删除程序与数据（不可恢复）。被监控服务器上的 `authorized_keys` 里的监控公钥需要自行删除。

