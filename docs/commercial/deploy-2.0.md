# OpsPulse 2.0 Scale 5000 — deployment guide / 五千台版部署说明

Branch / 分支: `scale-5000` · Developer / 开发者: Lyibai.com
Designed for 1,000 – 5,000 monitored objects across several sites (load test: `docs/loadtest/scale-2.0.0-5000.md`).
设计规模：多站点 1000–5000 个监控对象（压测报告见 `docs/loadtest/scale-2.0.0-5000.md`）。

## 1. Architecture / 架构

```
              users / 用户 (HTTPS)                          collector nodes / 采集节点 (HTTPS, outbound only)
                     │                                        site A ─┐   site B ─┐   cloud VPC ─┐
                     ▼                                                │           │              │
   ┌────────────── central server / 中心服务器 ────────────────┐       │           │              │
   │ Nginx ── /api/latest|history|trend|groups|twins|sites ──► read workers (2–4)  │              │
   │   └──── everything else (sign-in, changes, terminal, AI, /api/node/*) ──► main web process ◄─┘
   │ collector (objects without a node) · SQLite database (WAL)                                │
   └──────────── copy every 5 min (SSH) ──► warm standby / 热备服务器 (services stopped) ──────┘
```

- Objects at sites the central server cannot reach, or large sites, are collected by a **collector node** there; the
  central server collects the rest itself. 中心连不到的站点或大站点由当地采集节点采集，其余由中心直接采集。
- Nodes only open outbound HTTPS to the central console; nothing is opened towards the sites.
  节点只需出站访问中心的 HTTPS，不需要对站点开放任何端口。
- If the central server or the link is down, nodes keep collecting and upload later (default up to 7 days).
  中心或线路中断时节点继续采集，恢复后补传（默认最多 7 天）。

## 2. Sizing / 规格

| Role / 角色 | 1,000–2,500 objects | 2,500–5,000 objects |
|---|---|---|
| Central server / 中心 | 4 vCPU, 8 GB, 80 GB SSD, `--readers 2` | 8 vCPU, 16 GB, 120 GB SSD, `--readers 4` |
| Collector node / 采集节点 | 2 vCPU, 2 GB, 20 GB per ~1,000 objects / 每约 1000 台 | same / 同左 |
| Standby / 热备 | same as the central server / 与中心相同 | same / 同左 |

Database at the default retention: about 5.1 MB per object (≈ 26 GB for 5,000); keep at least twice that free for
backups and maintenance. 默认保留设置下每个对象约 5.1 MB（5000 台约 26 GB），另留至少一倍空间。

## 3. Central server / 中心服务器

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- \
     --domain monitor.example.com --email admin@example.com --readers auto
```

`--readers auto` starts CPUs−1 read workers (at most 4) on servers with 4 or more CPUs and routes the read-only
monitoring APIs to them in Nginx. Change later with `--upgrade --readers N --domain monitor.example.com`.
`--readers auto` 在 4 核及以上的服务器上启动 CPU 数减 1 个读取进程（最多 4 个），并在 Nginx 中把只读监控接口转给它们。

First sign-in, MFA, licence and adding objects: as in the Standard guide (ACTIVATION.md).

## 4. Collector nodes / 采集节点

1. Console → System → Collector nodes → **Add collector node** (ID such as `bne-dc1`). The token and the one-line
   install command are shown **once**. 控制台 → 系统 → 采集节点 → 添加，令牌和安装命令只显示一次。
2. On the node server (Linux, Python 3.6+, outbound HTTPS to the console and access to the site's devices), as root:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- \
        --node --central https://monitor.example.com --token opn_…
   ```

   With a standby: `--central https://monitor.example.com,https://standby.example.com`. Private CA: `--ca /path/ca.pem`.
   The installer checks the connection before it starts the service; clear the shell history afterwards (`history -c`).
   有热备时列出两个地址；安装程序先检查连接再启动服务；之后清除含令牌的 shell 历史。
3. Console → Collector nodes → **Assign group**: the group (with sub-groups) is collected by the node from now on.
   Single objects: edit the object → "Collection". 分配分组，或在单个对象的“采集方式”中选择节点。
4. **Node public key** (shown after the node's first contact): add it to `authorized_keys` of the Linux / Windows
   servers it collects. SSH host keys are pinned on first contact and listed per node.
   把“节点公钥”加到它采集的服务器；SSH 主机指纹在首次连接时固定。

Node commands / 节点命令: `journalctl -u opspulse-node -f` (log) · `… --node --upgrade` (upgrade, keeps token, key and
queued results) · `… --node --uninstall [--purge]`.

## 5. Warm standby and failover / 热备与切换

1. Install the standby like the central server, with its own name (e.g. `standby.example.com`) and the same version;
   then stop it: `sudo systemctl disable --now opspulse-webapp opspulse-collector` (and `opspulse-reader@*`).
   按中心服务器方式安装热备（用自己的域名、相同版本），然后停用其服务。
2. On the primary, allow SSH from the primary to the standby with a key, then create the copy service:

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

   Check on the standby: `python3 /opt/opspulse/tools/standby.py status`. 在热备上检查最近一份副本。
3. Failover / 切换 (primary lost / 主机故障):
   `python3 /opt/opspulse/tools/standby.py promote` on the standby (asks for `PROMOTE`), then point
   `monitor.example.com` to the standby or tell users the standby URL. Nodes listing both URLs switch by themselves.
   在热备上执行 promote，然后把域名指向热备或通知用户新地址；配置了两个地址的节点自动切换。
4. Recovery point: up to 5 minutes for data the central server collected itself; node results not yet confirmed are
   uploaded again. Keep the old primary stopped; rebuild it as the new standby.
   恢复点：中心自采数据最多丢失 5 分钟；节点未确认的数据会重新上传。原主机保持停用，重建为新的热备。

## 6. Upgrading from Scale 1000 (1.7) / 从千台版升级

```bash
curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- \
     --upgrade --readers auto --domain monitor.example.com
```

The database gains the node tables and columns; existing objects stay with the central collector until they are
assigned to a node. 数据库自动增加节点相关的表和列；已有对象仍由中心采集，分配给节点后才改由节点采集。

## 7. Tuning / 调优

| Setting (`/etc/opspulse/monitor.env`) | Default | Meaning / 含义 |
|---|---|---|
| `MONITOR_READERS` | set by `--readers` | read workers / 读取进程数 |
| `MONITOR_COLLECT_WORKERS` | auto (≈ objects / 20, 8–96) | central collector parallelism / 中心并发采集数 |
| `MONITOR_COLLECT_TIMEOUT` | 120 | seconds per object / 单台超时秒数 |
| `MONITOR_DETAIL_SAMPLE` | 3600 | full detail kept per object after two hours / 两小时后明细保留间隔 |

Node settings (`/etc/opspulse-node/node.env`): `OPSPULSE_SPOOL_DAYS` (7), `OPSPULSE_SPOOL_ROWS` (300000),
`OPSPULSE_NODE_TOFU` (1 = pin new host keys on first contact; 0 = require them in known_hosts first).

## 8. Load test on your hardware / 在自己的硬件上压测

```bash
python3 tools/loadtest.py --servers 5000 --hours 24 --users 10 --duration 90 --nodes 10 --readers 2 --out report.md
```

Simulated objects and a throw-away database; nothing else is touched. 使用模拟设备和临时数据库，不影响任何系统。
