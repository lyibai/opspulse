# System requirements / 系统要求

Developer / 开发者: Lyibai.com

## Common to every line / 各产品线通用

| Item / 项目 | Requirement / 要求 |
|---|---|
| Operating system / 操作系统 | Linux with systemd: RHEL / CentOS 7–9, Rocky, AlmaLinux, Oracle Linux, Anolis, Alibaba Cloud Linux, OpenCloudOS, TencentOS, Debian 10+, Ubuntu 18.04+ |
| Python | 3.6 or later, standard library only (no pip packages) / 3.6 及以上，仅标准库 |
| Web server / 网站 | Nginx (installed or reused by the installer; BT panel supported) / Nginx（安装程序自动安装或沿用，支持宝塔） |
| Certificate / 证书 | Let's Encrypt (automatic), an existing certificate, or none / 自动申请、已有证书或不用 |
| Ports / 端口 | 443 (and 80 for certificate issuing) inbound; the console listens on 127.0.0.1 only / 入站 443（申请证书需 80）；控制台只监听本机 |
| Monitored servers / 被监控服务器 | SSH (Linux, port 22 or custom) with the dedicated monitor key; Windows: OpenSSH + PowerShell 5.1+ / SSH 专用密钥；Windows 需 OpenSSH 与 PowerShell 5.1+ |
| Network devices / 网络设备 | SNMP v2c / v3 (UDP 161), optionally through a probe server / SNMP，可经探针服务器 |
| Outbound internet / 外网访问 | not required for monitoring; optional for e-mail / webhook notifications, AI models and certificate issuing / 监控本身不需要；通知、AI、申请证书时可选 |
| Browser / 浏览器 | current Chrome, Edge, Firefox or Safari; the 3D digital twin needs WebGL (falls back to 2.5D) / 3D 数字孪生需 WebGL，不支持时自动改用 2.5D |

## Sizing per line / 各产品线规格

Measured with `tools/loadtest.py` (simulated objects: 50% Linux, 15% Windows, 15% SNMP, 20% facility devices; 3% slow,
1% timing out; 10 console users while collection writes). Disk = database at the default retention (30 days of
5-minute samples, 3 days of detail, 1 year hourly and 5 years daily summaries). Plan at least twice the database size
for backups and maintenance.
测试条件见上；磁盘为默认保留设置下的数据库大小，另需预留至少一倍空间用于备份与整理。

| Line / 产品线 | Objects / 规模 | CPU | RAM / 内存 | Disk / 磁盘 (database / 数据库) |
|---|---|---|---|---|
| Standard 1.6 / 标准版 | up to 50 | 2 vCPU | 2 GB | 20 GB (≈0.4 GB) |
| Standard 1.6 / 标准版 | up to 200 | 2 vCPU | 4 GB | 40 GB (≈1.5 GB) |
| Scale 1000 · 1.7 / 千台版 | up to 500 | 4 vCPU | 8 GB | 40 GB (≈2.6 GB) |
| Scale 1000 · 1.7 / 千台版 | up to 1,000 | 4 vCPU | 8 GB | 60 GB (≈5.1 GB) |
| Scale 5000 · 2.0 / 五千台版 | up to 2,500 | 4 vCPU | 8 GB | 80 GB SSD (≈13 GB) |
| Scale 5000 · 2.0 / 五千台版 | up to 5,000 | 8 vCPU | 16 GB | 120 GB SSD (≈26 GB) |
| Collector node / 采集节点 (2.0) | per ~1,000 objects / 每约 1000 台 | 2 vCPU | 2 GB | 20 GB |

- SSD storage is recommended from 200 objects. 200 台以上建议使用 SSD。
- Per object about 7.4 MB on 1.6 (full detail for 3 days) and 5.1 MB on 1.7 (detail hourly after two hours), measured
  with 2.3 KB snapshots; servers with many services or containers have larger snapshots.
  每个对象约 7.4 MB（1.6，保留 3 天全部明细）/ 5.1 MB（1.7，两小时后按小时保留明细）；服务和容器很多的服务器快照更大。
- The load tests ran on a 2-vCPU sandbox; the CPU column adds headroom for SSH sessions and the operating system.
  压测在 2 核环境完成，表中 CPU 已为 SSH 会话和系统留出余量。
- Reports: `docs/loadtest/baseline-1.6.0-*.md` (this branch) and `docs/loadtest/scale-*.md` (scale branches).
