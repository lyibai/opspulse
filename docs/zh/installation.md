# OpsPulse 部署指南

适用版本：OpsPulse 1.0 及以上。一键脚本：`deploy/install.sh`。下面的命令都在仓库目录里以 root 执行（或 `sudo bash ...`）。

## 1. 准备

| 项 | 要求 |
|---|---|
| 系统 | RHEL / CentOS 7–9、Rocky、AlmaLinux、Oracle Linux、Anolis、Alibaba Cloud Linux、OpenCloudOS / TencentOS、Debian 10+、Ubuntu 18.04+；需要 systemd |
| Python | 3.6 及以上（系统没有时脚本自动安装 `python3`） |
| 内存 / 磁盘 | 1 GB 内存以上；磁盘 2 GB 以上可用（数据默认保留 30 天并自动清理） |
| 域名 | 已添加 A 记录指向本机公网 IP（签发证书需要） |
| 端口 | 云安全组放行 80、443（入方向）；本地端口默认 8899，只供 Nginx 访问 |

## 2. 安装

```bash
git clone https://github.com/lyibai/opspulse.git && cd opspulse
sudo bash deploy/install.sh --domain monitor.example.com --email admin@example.com
```

脚本会先显示识别结果并询问是否开始（加 `-y` 不询问）。想先看看会做什么：加 `--dry-run`，只列出步骤，不改动任何文件。

### 脚本会自动适配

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

### 证书

| `--ssl` | 说明 |
|---|---|
| `auto`（默认） | Let's Encrypt（acme.sh，HTTP 验证）。服务器上已有 acme.sh 会直接用；没有则自动安装。签发失败时先用 30 天自签名证书让网站可用，修好域名解析 / 80 端口后执行 `--renew-cert` |
| `acme` | 同上，但签发失败就停止 |
| `existing` | 用已有证书：`--ssl existing --cert /path/fullchain.pem --key /path/privkey.pem` |
| `none` | 只用 HTTP（不建议，登录信息会明文传输） |

证书放在 `/etc/opspulse/ssl/`，acme.sh 每天检查续期，续期后自动重载 Nginx（宝塔用宝塔的 Nginx 重载）。

### 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--domain` | 必填 | 网站域名 |
| `--email` | 空 | Let's Encrypt 账号邮箱（到期提醒） |
| `--dir` | 宝塔 `/www/wwwroot/<域名>`，否则 `/opt/opspulse` | 安装目录 |
| `--port` | 8899 | 本地端口 |
| `--admin` / `--admin-pass` | admin / 自动生成 | 第一个管理员；密码只写入 `/etc/opspulse/initial-admin.txt`（600），屏幕不显示 |
| `--web` | auto | auto / bt / nginx / none |

## 3. 安装后

1. **登录**：`cat /etc/opspulse/initial-admin.txt` 查看初始密码，浏览器打开 `https://<域名>`，首次登录按提示绑定验证器 App（Microsoft Authenticator 等）并保存恢复码。之后把密码存入密码管理器，删除该文件。
2. **导入许可证（可选）**：免费版可监控 5 台服务器 / 设备，全部功能可用；购买专业版 / 企业版后，在“系统设置 → 许可证”粘贴许可证文本即可生效，无需重启。详见 [licensing.md](licensing.md)。
3. **添加服务器**：控制台“监控对象” → 添加监控对象，输入目标服务器的密码即可自动部署监控公钥；或手动把 `/root/.ssh/opspulse_ed25519.pub` 加到目标服务器 `authorized_keys`。
4. **告警通知与品牌**：“告警与通知”里配置企业微信 / 钉钉 / 飞书 / Webhook / 邮件；“系统设置 → 品牌与外观”可换成你自己的名称和 Logo。控制台对外网开放时，建议勾选“中性登录页”。
5. **（可选）安全检查工具**：
   - **Lynis**（深度审计）：下载官方发布包，解压到 `<安装目录>/sectools/lynis/`；在“安全检查 → 工具与设置 → 自动检查计划”把深度审计设为每周一次。
   - **Trivy**（漏洞扫描）：漏洞库约 2 GB，**内存 2 GB 以下的服务器不要放在本机**。放到一台内存更大的 Linux 服务器（扫描节点）的 `/opt/opspulse-sectools/trivy`，在该服务器上执行
     `/opt/opspulse-sectools/trivy image --download-db-only --cache-dir /opt/opspulse-sectools/trivy-cache`，
     然后在“工具与设置”里把“漏洞扫描节点”选为这台服务器。扫描时被检查的服务器只提供软件包清单，不安装任何东西。
6. **备份**：见第 8 节。

## 4. 升级、证书、卸载

```bash
cd opspulse && git pull
sudo bash deploy/install.sh --upgrade                 # 自动找到安装目录；保留数据；旧代码备份在 <安装目录>/backups（保留 5 份）
sudo bash deploy/install.sh --upgrade --reconfigure-web --domain <域名>   # 同时按新模板重写 Nginx 站点（原文件自动备份）
sudo bash deploy/install.sh --renew-cert --domain <域名>
sudo bash deploy/install.sh --uninstall --domain <域名>          # 删除服务和站点，保留数据
sudo bash deploy/install.sh --uninstall --purge --domain <域名>  # 连同程序与数据一起删除（不可恢复）
```

升级完成时会打印一行回退命令（解压备份并重启服务），请原样记下。升级会自动迁移数据库，不需要手动改库；1.0 → 1.1 无需任何额外操作。

#### 服务器上没有 git 时：用代码包升级

```bash
# 在有仓库的电脑上导出指定版本（换行符保持 LF）
git -c core.autocrlf=false archive --format=tar.gz -o opspulse-<版本>.tar.gz <标签或提交>
# 上传到服务器，核对 MD5 后解压到新的空目录，先预览再升级
mkdir -p /root/opspulse-src && tar -xzf /tmp/opspulse-<版本>.tar.gz -C /root/opspulse-src
sudo bash /root/opspulse-src/deploy/install.sh --upgrade --dry-run   # 只应有“备份 / 复制代码 / 重启两个服务”
sudo bash /root/opspulse-src/deploy/install.sh --upgrade
curl -s https://<域名>/api/version
```

#### 回退

```bash
tar -xzf <安装目录>/backups/code-<时间>.tar.gz -C <安装目录> && systemctl restart opspulse-webapp opspulse-collector
```

新版本增加的表和字段旧版本会忽略，回退代码即可，数据保留。

### 同一台服务器再装一套（`--instance`）

需要在一台服务器上再部署一套**独立**的平台时，加 `--instance <名称>`。典型场景：同一台服务器为两个团队 / 客户各提供一套。

```bash
sudo bash deploy/install.sh --instance b --domain monitor2.example.com --email admin@example.com
sudo bash deploy/install.sh --upgrade --instance b        # 以后升级、签证书、卸载都带上同一个 --instance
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

### 演示环境（售前展示）

演示环境用一家模拟企业（泛宸能源科技：布里斯班总部、悉尼、北京、深圳、洛阳制造基地、休斯敦、慕尼黑和公有云，约 80 台服务器、
网络设备和通用设备，11 个网站，30 天历史，工单、值班和 5 块大屏）展示产品，不连接任何真实设备（地址都是文档保留网段）。

1. 单独安装一套，例如 `bash deploy/install.sh --instance demo --domain demo.example.com --email you@example.com`。
2. 在 `/etc/opspulse-demo/monitor.env` 加上 `MONITOR_DEMO=1`、`MONITOR_DEMO_USERS=demo`（可选 `MONITOR_DEMO_RESET_HOUR=3`），
   然后 `systemctl restart opspulse-demo-webapp opspulse-demo-collector`。
3. 生成数据（同时安装授权）：`set -a; . /etc/opspulse-demo/monitor.env; set +a; python3 /opt/opspulse-demo/tools/demo_reset.py --licence demo.lic`。
4. 用 systemd 定时器每晚运行 `tools/demo_reset.py`：重建全部演示对象、历史数据和 `demo` 账号，保留你自己的账号和平台设置
   （授权、AI 模型、品牌、登录方式、通知通道、操作日志）。

演示模式下采集器只做模拟：每 5 分钟生成快照（按地区作息的负载曲线，以及会自动发生和恢复的故障）、网站检查、告警，告警工单由
当班工程师自动接单。`demo` 账号可以查看全部页面，并修改监控对象、阈值、维护、分组、模板、大屏、工单和值班；不能使用终端、文件上传、
执行命令、发送通知、对接外部系统，也不能修改登录方式、账号、密码、二次验证、品牌、授权和 AI 模型。登录失败不会锁定该账号；
它看到的 IP 地址做了遮挡，只能看到自己的会话。演示密码首次生成后显示在登录页。

### 把一套平台的监控对象复制到另一套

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

## 5. 常见问题

| 现象 | 处理 |
|---|---|
| 证书签发失败 | 确认域名 A 记录指向本机、云安全组放行 80；`tail -50 /var/log/opspulse-install.log`；修好后 `--renew-cert` |
| 打开网站 502 | `systemctl status opspulse-webapp`、`journalctl -u opspulse-webapp -n 50` |
| 网页终端连接失败 | Nginx 站点需要 `/api/terminal/ws` 的 Upgrade 转发和 `Host $host`（脚本生成的配置已包含；自行配置时照抄） |
| 忘记密码 / 二次验证 | 见第 10 节 |
| 升级后页面还是旧样式 | 浏览器按 Ctrl+F5 强制刷新 |
| 登录提示“尝试次数过多” | 同一账号或 IP 15 分钟内失败 5 次被锁，等 15 分钟 |
| 运行日志 | `journalctl -u opspulse-webapp -n 100`、`journalctl -u opspulse-collector -n 100` |
| 健康检查 | `systemctl is-active opspulse-webapp opspulse-collector`、`curl -s https://<域名>/api/version` |
| 安装日志 | `/var/log/opspulse-install.log` |
| 只想要服务、自己配 Web | `--web none`，然后把域名反向代理到 `http://127.0.0.1:8899`（参考脚本生成的 Nginx 配置） |

## 6. 被监控端准备

以下“平台 IP”指运行本平台的服务器公网 IP（内网设备经探针 / 跳板机时填探针 IP）。设备上的改动建议先在一台上试。

### 6.1 Linux

开放 SSH 给平台 IP 即可。添加服务器时输入一次该账号密码，平台自动把监控公钥写入 `authorized_keys`（密码不保存）。
不想给密码时，手动把平台服务器上 `/root/.ssh/opspulse_ed25519.pub`（页面“监控对象 → 监控公钥”可复制）加入目标账号的 `~/.ssh/authorized_keys`。
建议使用普通账号；需要服务启停、安全修复时再给该账号相应的 sudo 权限。

### 6.2 Windows Server（管理员 PowerShell；2019 及以上自带 OpenSSH）

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
Set-NetFirewallRule -Name OpenSSH-Server-In-TCP -RemoteAddress <平台 IP>
```

建一个专用本地账号（如 `opspulse`）加入 Administrators 组；添加服务器时用它的密码自动部署公钥（写入 `C:\ProgramData\ssh\administrators_authorized_keys`）。

### 6.3 网络设备（SNMP v2c 只读）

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

### 6.4 通用设备

| 方式 | 准备 |
|---|---|
| Ping / TCP / HTTP / DNS / NTP | 放行平台 IP 到对应端口，设备无需配置 |
| SNMP（UPS、打印机） | 在网络管理卡开启 SNMP v2c 只读；UPS 需启用标准 UPS-MIB（RFC 1628） |
| Redfish（iDRAC / iLO / XClarity） | 新建 BMC 只读账号，填写 `https://<BMC 地址>` 和账号 |
| Modbus TCP | 502 端口只对平台开放；按设备手册填写从站地址和寄存器（平台只读） |
| 命令（IPMI、NUT 等） | 在平台服务器安装对应工具；密码填在“设备账号”，命令里用 `$MON_USER` / `$MON_PASSWORD` |

## 7. 不用脚本手动部署（参考）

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

## 8. 备份与迁移

- 需要备份：安装目录下的 `monitor.db`（数据库）、`secret.key`（会话签名密钥；丢失只会让所有人重新登录）和 `/etc/opspulse/`（含 SSH 监控密钥路径配置、证书）。监控密钥在 `/root/.ssh/opspulse_ed25519*`。
- 迁移到新服务器：在新服务器上用同一域名执行安装，停止两个服务，把上述文件复制过去覆盖，再启动服务。许可证保存在数据库中，随数据库迁移。
- 数据库为 SQLite（WAL 模式），在线备份用 `sqlite3 monitor.db ".backup /root/monitor-$(date +%Y%m%d).db"`。

## 9. 卸载与数据

`--uninstall` 只删除服务和 Nginx 站点，保留安装目录和 `/etc/opspulse/`；`--purge` 才会删除程序与数据（不可恢复）。被监控服务器上的 `authorized_keys` 里的监控公钥需要自行删除。

## 10. 忘记密码 / 二次验证

在服务器上进入安装目录，加载环境变量后执行（第二套把 `/etc/opspulse` 换成 `/etc/opspulse-<名称>`）：

```bash
cd <安装目录> && set -a && . /etc/opspulse/monitor.env && set +a
python3 tools/mfa_reset.py --status                 # 所有账号的角色和二次验证状态（只读）
python3 tools/password_reset.py <账号>              # 交互输入新密码（不显示、不留在命令历史）
python3 tools/password_reset.py <账号> --temp       # 生成随机临时密码并只显示一次；登录后立即在“个人设置”中修改
python3 tools/mfa_reset.py <账号>                    # 手机和恢复码都丢失时，清除该账号的二次验证
```

还有其他管理员时，优先在控制台“账号管理”里重置。重设密码会让该账号的其他会话下线；两个工具的操作都写入操作日志。
