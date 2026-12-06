# -*- coding: utf-8 -*-
"""
Demo mode (1.4.1): a public showroom installation with simulated data.

Turned on by the environment (monitor.env):
    MONITOR_DEMO=1              this installation is a demo
    MONITOR_DEMO_USERS=demo     shared visitor account(s), comma separated (default "demo")

In demo mode
  * the collector does not connect to anything: tick() writes realistic snapshots for every enabled object every five
    minutes (daily load curves per region, scripted incidents that start and recover through the day), website checks,
    then runs the normal alert engine, so alerts, tickets, history and the big screens keep moving;
  * visitor accounts are administrators for viewing, but may only change things that are safe on a shared, public
    system (objects, thresholds, maintenance, groups, templates, screens, tickets, on-call, security decisions). They
    cannot open the terminal, upload files, run commands, send notifications, call out to other systems, change sign-in,
    accounts, passwords, MFA, branding, licence or the AI model, and they see no visitor IP addresses;
  * reset() (tools/demo_reset.py, nightly) rebuilds every demo object and all history from scratch, keeping only the
    vendor's own accounts and platform settings (licence, AI model, branding, sign-in methods, notification channels).

The fictional company is 泛宸能源科技 (Fanchen Energy Technology): head office in Brisbane, offices in Sydney, Beijing,
Shenzhen, a manufacturing base in Luoyang, Houston and Munich, plus public cloud. Addresses are documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and domains end in .example, so nothing real is ever contacted.
Python 3.6, standard library only.
"""
import json
import math
import os
import re
import secrets
import time

import monitor_db as mdb

DEMO = os.environ.get("MONITOR_DEMO") == "1"
DEMO_USERS = {u.strip() for u in (os.environ.get("MONITOR_DEMO_USERS") or "demo").split(",") if u.strip()}
INTERVAL = 300
DAY = 86400
RESET_HOUR = int(os.environ.get("MONITOR_DEMO_RESET_HOUR") or 3)


def is_demo_user(username):
    return DEMO and username in DEMO_USERS


# ------------------------------------------------------------------ what visitors may change
_ALLOW = [re.compile(p) for p in (
    r"^/api/logout$", r"^/api/me/(theme|lang|ai-name)$",
    r"^/api/ai/ask$", r"^/api/ai/files$", r"^/api/ai/chats/[0-9a-f]{16}/(stop|delete)$", r"^/api/ai/actions/\d+/(approve|reject)$",
    r"^/api/admin/servers$", r"^/api/admin/servers/reorder$", r"^/api/admin/servers/[a-z0-9-]+/(update|delete|watch)$",
    r"^/api/admin/sites$", r"^/api/admin/sites/\d+/(update|delete)$",
    r"^/api/admin/maintenance$", r"^/api/admin/maintenance/\d+/end$",
    r"^/api/admin/templates$", r"^/api/admin/templates/[a-z0-9-]{2,32}/(update|delete)$",
    r"^/api/admin/groups$", r"^/api/admin/groups/\d+/(update|delete|members|assign)$",
    r"^/api/admin/settings$", r"^/api/admin/security/(state|policy)$",
    r"^/api/tickets$", r"^/api/tickets/[A-Z]{3}-\d{8}-\d{3,5}/update$",
    r"^/api/admin/oncall$", r"^/api/admin/oncall/\d+/(update|delete)$",
    r"^/api/admin/tickets/settings$",
    r"^/api/admin/screens$", r"^/api/admin/screens/reorder$", r"^/api/admin/screens/[a-z0-9-]{2,32}/(update|delete)$",
    r"^/api/admin/screens/shares$", r"^/api/admin/screens/shares/[0-9a-f]{12}/(update|delete)$",
)]
_DENY_GET = [re.compile(p) for p in (r"^/api/terminal/", r"^/api/admin/sessions", r"^/api/admin/agent/skill\.zip$")]
DENIED = "演示环境不开放此功能（数据为模拟数据，每天凌晨自动重置）"


def post_denied(username, path, data):
    """Message when a visitor may not do this POST, else None."""
    if not is_demo_user(username):
        return None
    if not any(p.match(path) for p in _ALLOW):
        return DENIED
    if data is None:
        return None
    if path == "/api/admin/settings" and set(data or {}) - {"alerts", "server_notify"}:
        return "演示环境只能修改告警阈值，通知通道等设置不开放"
    if path == "/api/admin/tickets/settings" and set(data or {}) - {"sla", "auto"}:
        return "演示环境不开放外部工单系统对接"
    return None


def get_denied(username, path):
    if is_demo_user(username) and any(p.match(path) for p in _DENY_GET):
        return DENIED
    return None


def mask_ip(ip):
    ip = str(ip or "")
    if ip in ("", "AI", "127.0.0.1", "::1"):
        return ip
    if ":" in ip:
        return ":".join(ip.split(":")[:2]) + ":…"
    p = ip.split(".")
    return ".".join(p[:2] + ["*", "*"]) if len(p) == 4 else "*"


# ------------------------------------------------------------------ the company
GROUPS = [  # id, name, parent
    (1, "澳大利亚", None), (2, "布里斯班总部", 1), (3, "悉尼办公室", 1),
    (4, "中国", None), (5, "北京研发中心", 4), (6, "深圳运营中心", 4), (7, "洛阳制造基地", 4),
    (8, "美国 · 休斯敦", None), (9, "德国 · 慕尼黑", None), (10, "公有云", None),
]
TZ = {2: 10, 3: 10, 5: 8, 6: 8, 7: 8, 8: -6, 9: 1, 10: 8}           # local UTC offset for the load curve
NET = {2: "192.0.2", 3: "192.0.2", 5: "198.51.100", 6: "198.51.100", 7: "198.51.100", 8: "203.0.113", 9: "203.0.113",
       10: "203.0.113"}

UBU = "Ubuntu 22.04.4 LTS"
RHEL = "Rocky Linux 9.4 (Blue Onyx)"
WIN = "Microsoft Windows Server 2022 Standard"
BASE_LINUX = ["sshd.service", "chronyd.service", "crond.service", "rsyslog.service", "auditd.service", "firewalld.service",
              "node_exporter.service", "systemd-journald.service", "systemd-logind.service", "tuned.service"]
BASE_WIN = ["W32Time", "WinRM", "sshd", "EventLog", "Dnscache", "LanmanWorkstation", "MpsSvc", "WinDefend", "Schedule"]

# role: os, cpus, mem GB, disks [(mount, GB, pct)], services, containers, ports, top processes, cpu, mem, net B/s, tcp
ROLES = {
    "ad": (WIN, 4, 8, [("C:", 120, 41), ("D:", 200, 23)], ["NTDS", "DNS", "DFSR", "Netlogon", "KDC", "ADWS"], [],
           [53, 88, 389, 445, 636, 3268], ["lsass", "dns", "dfsrs", "svchost"], 14, 46, 2.2e6, 420),
    "file": (WIN, 8, 32, [("C:", 120, 52), ("D:", 8000, 74), ("E:", 4000, 66)], ["LanmanServer", "DFSR", "SRMSVC", "VSS"], [],
             [445, 135, 5985], ["System", "dfsrs", "srmhost", "MsMpEng"], 22, 61, 18e6, 860),
    "print": (WIN, 2, 8, [("C:", 100, 47)], ["Spooler", "PrintNotify"], [], [445, 631, 9100], ["spoolsv", "svchost"], 6, 38, 4e5, 80),
    "backup": (WIN, 16, 64, [("C:", 200, 44), ("R:", 60000, 77)], ["VeeamBackupSvc", "VeeamTransportSvc", "VeeamDeploySvc"], [],
               [9392, 10005, 6160], ["Veeam.Backup.Service", "VeeamAgent", "sqlservr"], 31, 58, 42e6, 220),
    "biz": (WIN, 4, 16, [("C:", 150, 49)], ["W3SVC", "PBIEgwService"], [], [80, 443], ["w3wp", "Microsoft.PowerBI.EnterpriseGateway"],
            19, 55, 3e6, 320),
    "mssql": (WIN, 16, 128, [("C:", 200, 38), ("D:", 2000, 64), ("L:", 500, 41)], ["MSSQLSERVER", "SQLSERVERAGENT"], [],
              [1433, 5022], ["sqlservr", "SQLAGENT"], 38, 70, 9e6, 640),
    "scada": (WIN, 8, 32, [("C:", 200, 44), ("D:", 4000, 58)], ["PISNSS", "PIArchss", "OPCServer"], [], [5450, 5457, 4840],
              ["piarchss", "pisnss", "opcua-server"], 27, 63, 6e6, 510),
    "aadc": (WIN, 4, 16, [("C:", 120, 51)], ["ADSync", "AzureADConnectHealthSyncMonitor"], [], [443], ["miiserver", "sqlservr"],
             9, 49, 8e5, 120),
    "erp_app": (RHEL, 16, 64, [("/", 100, 46), ("/app", 500, 63), ("/var/log", 200, 38)], ["nginx.service", "erp-api.service", "erp-worker.service"],
                [], [80, 443, 8080, 9100], ["java", "nginx", "erp-worker", "node_exporter"], 41, 68, 12e6, 980),
    "oracle": (RHEL, 32, 256, [("/", 100, 39), ("/u01", 2000, 71), ("/u02", 4000, 66), ("/arch", 2000, 58)], ["oracle-ohasd.service", "oracle-db.service"],
               [], [1521, 5500], ["ora_pmon_ERP", "ora_lgwr_ERP", "ora_dbw0_ERP", "tnslsnr"], 47, 72, 15e6, 760),
    "k8s_master": (UBU, 8, 16, [("/", 200, 42), ("/var/lib/etcd", 100, 31)], ["kubelet.service", "containerd.service", "etcd.service"],
                   ["kube-apiserver", "kube-scheduler", "kube-controller-manager", "coredns"], [6443, 2379, 10250], ["kube-apiserver", "etcd", "kubelet"],
                   23, 54, 5e6, 1200),
    "k8s_node": (UBU, 32, 128, [("/", 200, 48), ("/var/lib/containerd", 1000, 62)], ["kubelet.service", "containerd.service"],
                 ["plm-web", "plm-search", "rd-portal", "api-gateway", "prometheus", "grafana"], [10250, 30080, 30443], ["containerd", "java", "node", "kubelet"],
                 52, 71, 22e6, 2100),
    "gitlab": (UBU, 16, 64, [("/", 200, 41), ("/var/opt/gitlab", 4000, 68)], ["gitlab-runsvdir.service", "docker.service"], ["gitlab-runner"],
               [22, 80, 443, 5050], ["puma", "sidekiq", "gitaly", "postgres"], 33, 72, 9e6, 640),
    "jenkins": (UBU, 16, 32, [("/", 200, 44), ("/var/lib/jenkins", 2000, 74)], ["jenkins.service", "docker.service"], ["sonarqube", "nexus"],
                [8080, 9000, 8081], ["java", "dockerd", "sonar"], 45, 66, 7e6, 380),
    "postgres": (UBU, 16, 64, [("/", 100, 36), ("/var/lib/pgsql", 2000, 61)], ["postgresql-15.service", "pgbouncer.service"], [],
                 [5432, 6432], ["postgres", "pgbouncer"], 36, 74, 8e6, 520),
    "redis": (UBU, 8, 32, [("/", 100, 33)], ["redis.service", "redis-sentinel.service"], [], [6379, 26379], ["redis-server"], 18, 63, 14e6, 1600),
    "kafka": (UBU, 16, 64, [("/", 100, 35), ("/data/kafka", 4000, 57)], ["kafka.service", "zookeeper.service"], [], [9092, 2181, 9999],
              ["java"], 34, 67, 28e6, 900),
    "elk": (UBU, 16, 64, [("/", 100, 38), ("/var/lib/elasticsearch", 6000, 72)], ["elasticsearch.service", "kibana.service", "logstash.service"], [],
            [9200, 9300, 5601, 5044], ["java", "node"], 48, 71, 19e6, 760),
    "plm": (RHEL, 16, 64, [("/", 100, 42), ("/vault", 8000, 64)], ["plm-server.service", "httpd.service"], [], [443, 7001, 8443],
            ["java", "httpd"], 29, 64, 6e6, 340),
    "crm": (UBU, 8, 32, [("/", 200, 45)], ["nginx.service", "crm.service"], ["crm-web", "crm-worker", "redis"], [80, 443], ["node", "nginx"],
            27, 58, 7e6, 820),
    "web": (UBU, 8, 16, [("/", 200, 39)], ["nginx.service", "php-fpm.service"], ["shop-web", "shop-api"], [80, 443], ["nginx", "php-fpm", "node"],
            32, 52, 24e6, 3100),
    "mysql": (RHEL, 16, 64, [("/", 100, 34), ("/var/lib/mysql", 2000, 66)], ["mysqld.service"], [], [3306, 33060], ["mysqld"], 39, 76, 11e6, 640),
    "gateway": (UBU, 8, 16, [("/", 100, 31)], ["kong.service", "nginx.service"], [], [8000, 8443, 8001], ["nginx", "kong"], 28, 41, 26e6, 2600),
    "mes": (RHEL, 16, 64, [("/", 100, 43), ("/opt/mes", 1000, 57)], ["mes-server.service", "mes-andon.service", "nginx.service"], [],
            [80, 443, 8080], ["java", "nginx"], 37, 66, 9e6, 720),
    "wms": (UBU, 8, 32, [("/", 200, 41)], ["wms.service", "rabbitmq-server.service"], ["wms-api", "wms-rf"], [443, 5672, 15672], ["java", "beam.smp"],
            26, 57, 5e6, 480),
    "agv": (UBU, 4, 16, [("/", 200, 37)], ["agv-dispatch.service", "mosquitto.service"], [], [1883, 8080], ["agv-dispatch", "mosquitto"],
            22, 44, 3e6, 260),
    "bastion": (UBU, 2, 4, [("/", 50, 29)], ["sshd.service", "teleport.service"], [], [22, 3080], ["teleport", "sshd"], 7, 32, 6e5, 60),
    "proxy": (UBU, 2, 4, [("/", 50, 27)], ["squid.service", "chronyd.service"], [], [3128, 123], ["squid"], 9, 35, 4e6, 210),
    "vpn": (UBU, 4, 8, [("/", 50, 31)], ["ocserv.service", "strongswan.service"], [], [443, 4500, 500], ["ocserv", "charon"], 16, 38, 9e6, 380),
    "mail": (RHEL, 4, 16, [("/", 200, 46)], ["postfix.service", "rspamd.service", "clamd@scan.service"], [], [25, 587, 993], ["rspamd", "clamd", "postfix"],
             17, 61, 2e6, 190),
}

# id, name, type, group, role-or-vendor, host number, extras
OBJECTS = [
    # Brisbane head office
    ("bne-dc01", "域控制器 DC01", "windows", 2, "ad", 11, {}),
    ("bne-dc02", "域控制器 DC02", "windows", 2, "ad", 12, {}),
    ("bne-file01", "文件服务器", "windows", 2, "file", 13, {"watch": ["LanmanServer", "DFSR"]}),
    ("bne-print01", "打印服务器", "windows", 2, "print", 14, {"watch": ["Spooler"]}),
    ("bne-veeam01", "备份服务器（Veeam）", "windows", 2, "backup", 15, {"watch": ["VeeamBackupSvc"]}),
    ("bne-bi01", "BI 报表网关", "windows", 2, "biz", 16, {}),
    ("bne-erp-app01", "ERP 应用服务器 01", "ssh", 2, "erp_app", 21, {"watch": ["erp-api.service", "nginx.service"]}),
    ("bne-erp-app02", "ERP 应用服务器 02", "ssh", 2, "erp_app", 22, {"watch": ["erp-api.service", "nginx.service"]}),
    ("bne-erp-db01", "ERP 数据库（Oracle）", "ssh", 2, "oracle", 23, {"watch": ["oracle-db.service"]}),
    ("bne-mail01", "邮件安全网关", "ssh", 2, "mail", 24, {"watch": ["postfix.service"]}),
    ("bne-core-sw", "核心交换机（Cisco 9500）", "snmp", 2, "cisco", 2, {"ifaces": ["TenGigabitEthernet1/1/1", "TenGigabitEthernet1/1/2"]}),
    ("bne-fw01", "边界防火墙（FortiGate 600F）", "snmp", 2, "fortinet", 1, {"vpns": ["VPN-BNE-SYD", "VPN-BNE-BJS", "VPN-BNE-HOU", "VPN-BNE-MUC"]}),
    ("bne-wlc01", "无线控制器（Cisco 9800）", "snmp", 2, "cisco_wlc", 3, {}),
    ("bne-esxi01", "虚拟化主机 ESXi-01", "device", 2, "generic-snmp", 31, {}),
    ("bne-esxi02", "虚拟化主机 ESXi-02", "device", 2, "generic-snmp", 32, {}),
    ("bne-idrac01", "ESXi-01 带外管理（iDRAC）", "device", 2, "redfish-bmc", 41, {}),
    ("bne-nas01", "NAS 存储（Synology）", "device", 2, "generic-snmp", 33, {}),
    ("bne-ups01", "机房 UPS-A（Eaton 9PX）", "device", 2, "ups-rfc1628", 51, {}),
    ("bne-ups02", "机房 UPS-B（Eaton 9PX）", "device", 2, "ups-rfc1628", 52, {}),
    ("bne-pdu01", "机柜 PDU A01", "device", 2, "fc-pdu", 53, {}),
    ("bne-crac01", "精密空调 CRAC-01", "device", 2, "fc-crac", 54, {}),
    ("bne-env01", "机房温湿度与漏水", "device", 2, "fc-env", 55, {}),
    ("bne-pv01", "楼顶光伏逆变器", "device", 2, "fc-pv", 56, {}),
    ("bne-mfp01", "总部 3 楼多功能打印机", "device", 2, "printer", 61, {}),
    ("bne-nvr01", "总部视频监控录像机", "device", 2, "fc-nvr", 62, {}),
    ("bne-door01", "总部门禁控制器", "device", 2, "fc-door", 63, {}),
    # Sydney
    ("syd-fs01", "悉尼文件缓存服务器", "windows", 3, "file", 111, {}),
    ("syd-sw01", "悉尼接入交换机（Cisco 9300）", "snmp", 3, "cisco", 102, {}),
    ("syd-fw01", "悉尼防火墙（FortiGate 100F）", "snmp", 3, "fortinet_branch", 101, {"vpns": ["VPN-SYD-BNE"]}),
    ("syd-mfp01", "悉尼办公室打印机", "device", 3, "printer", 161, {}),
    # Beijing R&D
    ("bjs-k8s-m01", "研发 K8s 控制节点", "ssh", 5, "k8s_master", 11, {"watch": ["kubelet.service", "etcd.service"]}),
    ("bjs-k8s-n01", "研发 K8s 工作节点 01", "ssh", 5, "k8s_node", 12, {"watch": ["kubelet.service"]}),
    ("bjs-k8s-n02", "研发 K8s 工作节点 02", "ssh", 5, "k8s_node", 13, {"watch": ["kubelet.service"]}),
    ("bjs-k8s-n03", "研发 K8s 工作节点 03", "ssh", 5, "k8s_node", 14, {"watch": ["kubelet.service"]}),
    ("bjs-gitlab01", "GitLab 代码仓库", "ssh", 5, "gitlab", 21, {"watch": ["gitlab-runsvdir.service"]}),
    ("bjs-ci01", "Jenkins 持续集成", "ssh", 5, "jenkins", 22, {"watch": ["jenkins.service"]}),
    ("bjs-plm01", "PLM 产品数据管理", "ssh", 5, "plm", 23, {"watch": ["plm-server.service"]}),
    ("bjs-pg01", "研发数据库（PostgreSQL）", "ssh", 5, "postgres", 24, {"watch": ["postgresql-15.service"]}),
    ("bjs-kafka01", "Kafka 消息集群 01", "ssh", 5, "kafka", 31, {"watch": ["kafka.service"]}),
    ("bjs-kafka02", "Kafka 消息集群 02", "ssh", 5, "kafka", 32, {"watch": ["kafka.service"]}),
    ("bjs-kafka03", "Kafka 消息集群 03", "ssh", 5, "kafka", 33, {"watch": ["kafka.service"]}),
    ("bjs-elk01", "日志平台（Elasticsearch）", "ssh", 5, "elk", 34, {"watch": ["elasticsearch.service"]}),
    ("bjs-core-sw", "北京核心交换机（H3C S6850）", "snmp", 5, "h3c", 2, {"ifaces": ["HundredGigE1/0/49"]}),
    ("bjs-fw01", "北京防火墙（FortiGate 200F）", "snmp", 5, "fortinet_branch", 1, {"vpns": ["VPN-BJS-BNE"]}),
    ("bjs-ups01", "北京机房 UPS（APC）", "device", 5, "ups-rfc1628", 51, {}),
    # Shenzhen operations
    ("szx-crm01", "CRM 客户关系管理", "ssh", 6, "crm", 11, {"watch": ["crm.service"]}),
    ("szx-web01", "电商平台 Web 01", "ssh", 6, "web", 12, {"watch": ["nginx.service"]}),
    ("szx-web02", "电商平台 Web 02", "ssh", 6, "web", 13, {"watch": ["nginx.service"]}),
    ("szx-db01", "电商数据库主库（MySQL）", "ssh", 6, "mysql", 14, {"watch": ["mysqld.service"]}),
    ("szx-db02", "电商数据库从库（MySQL）", "ssh", 6, "mysql", 15, {"watch": ["mysqld.service"]}),
    ("szx-redis01", "缓存集群（Redis）", "ssh", 6, "redis", 16, {"watch": ["redis.service"]}),
    ("szx-gw01", "API 网关（Kong）", "ssh", 6, "gateway", 17, {"watch": ["kong.service"]}),
    ("szx-cc01", "呼叫中心服务器", "windows", 6, "biz", 18, {}),
    ("szx-core-sw", "深圳核心交换机（华为 S6730）", "snmp", 6, "huawei", 2, {}),
    ("szx-fw01", "深圳防火墙（FortiGate 200F）", "snmp", 6, "fortinet_branch", 1, {}),
    ("szx-mfp01", "深圳客服中心打印机", "device", 6, "printer", 61, {}),
    # Luoyang manufacturing
    ("lyg-mes01", "MES 制造执行系统", "ssh", 7, "mes", 11, {"watch": ["mes-server.service", "mes-andon.service"]}),
    ("lyg-mesdb01", "MES 数据库（SQL Server）", "windows", 7, "mssql", 12, {"watch": ["MSSQLSERVER"]}),
    ("lyg-wms01", "WMS 仓储管理", "ssh", 7, "wms", 13, {"watch": ["wms.service"]}),
    ("lyg-scada01", "SCADA 实时数据库", "windows", 7, "scada", 14, {}),
    ("lyg-agv01", "AGV 调度服务器", "ssh", 7, "agv", 15, {"watch": ["agv-dispatch.service"]}),
    ("lyg-ind-sw", "工业环网交换机（H3C）", "snmp", 7, "h3c_ind", 2, {}),
    ("lyg-plc-l1", "电池组件产线 1 PLC", "device", 7, "fc-plc", 71, {}),
    ("lyg-plc-l2", "电池组件产线 2 PLC", "device", 7, "fc-plc", 72, {}),
    ("lyg-pv01", "厂房屋顶光伏逆变器 01", "device", 7, "fc-pv", 73, {}),
    ("lyg-pv02", "厂房屋顶光伏逆变器 02", "device", 7, "fc-pv", 74, {}),
    ("lyg-meter01", "总进线电能表", "device", 7, "fc-meter", 75, {}),
    ("lyg-crac01", "洛阳机房精密空调", "device", 7, "fc-crac", 76, {}),
    ("lyg-ups01", "洛阳机房 UPS", "device", 7, "ups-rfc1628", 51, {}),
    ("lyg-nvr01", "厂区视频监控录像机", "device", 7, "fc-nvr", 62, {}),
    # Houston
    ("hou-fs01", "休斯敦文件服务器", "windows", 8, "file", 211, {}),
    ("hou-sw01", "休斯敦交换机（Cisco 9300）", "snmp", 8, "cisco", 202, {}),
    ("hou-fw01", "休斯敦防火墙（FortiGate 100F）", "snmp", 8, "fortinet_branch", 201, {"vpns": ["VPN-HOU-BNE"]}),
    ("hou-ups01", "休斯敦 UPS", "device", 8, "ups-rfc1628", 251, {}),
    # Munich
    ("muc-fs01", "慕尼黑文件服务器", "windows", 9, "file", 111, {}),
    ("muc-sw01", "慕尼黑交换机（Cisco 9300）", "snmp", 9, "cisco", 102, {}),
    ("muc-fw01", "慕尼黑防火墙（FortiGate 100F）", "snmp", 9, "fortinet_branch", 101, {"vpns": ["VPN-MUC-BNE"]}),
    ("muc-door01", "慕尼黑门禁控制器", "device", 9, "fc-door", 163, {}),
    # Public cloud
    ("aws-portal01", "官网与客户门户（AWS）", "ssh", 10, "web", 11, {"watch": ["nginx.service"]}),
    ("aws-bastion", "云堡垒机", "ssh", 10, "bastion", 12, {}),
    ("ali-proxy01", "出口代理（阿里云）", "ssh", 10, "proxy", 21, {}),
    ("ali-vpn01", "远程办公 VPN 网关", "ssh", 10, "vpn", 22, {"watch": ["ocserv.service"]}),
    ("azure-aadc", "Entra ID 同步服务器", "windows", 10, "aadc", 31, {"watch": ["ADSync"]}),
]

SITES = [  # name, url, group, base ms, cert days
    ("集团官网", "https://www.fanchen-energy.example", 10, 180, 211),
    ("客户服务门户", "https://service.fanchen-energy.example", 10, 260, 211),
    ("泛宸商城", "https://shop.fanchen-energy.example", 6, 320, 88),
    ("供应商协同平台", "https://supplier.fanchen-energy.example", 2, 410, 134),
    ("OA 与流程平台", "https://oa.fanchen-energy.example", 2, 290, 57),
    ("企业邮箱 Webmail", "https://mail.fanchen-energy.example", 2, 230, 12),
    ("开放 API 网关", "https://api.fanchen-energy.example", 6, 95, 88),
    ("澳洲官网", "https://www.fanchen-energy.com.au.example", 2, 150, 176),
    ("美国官网", "https://us.fanchen-energy.example", 8, 210, 176),
    ("德国官网", "https://de.fanchen-energy.example", 9, 240, 176),
    ("MES 车间看板", "https://mes.ly.fanchen-energy.example", 7, 140, 301),
]

# scripted incidents: object, kind, arg, period (hours), duration (minutes), offset (minutes); kind see _apply_incident
INCIDENTS = [
    ("bne-file01", "disk", ("D:", 87), 0, 0, 0),            # period 0 = always (D: filling up, warning)
    ("bne-mfp01", "toner", 9, 0, 0, 0),                     # toner low, warning
    ("bne-erp-db01", "cpu", 96, 6, 75, 50),
    ("bjs-kafka02", "offline", "Connection timed out", 8, 55, 170),
    ("muc-fw01", "vpn", "VPN-MUC-BNE", 7, 60, 290),
    ("bne-fw01", "vpn", "VPN-BNE-MUC", 7, 60, 290),
    ("szx-web02", "svc", "nginx.service", 9, 45, 410),
    ("lyg-ups01", "ups", None, 11, 40, 100),
    ("lyg-plc-l2", "plc", None, 5, 35, 230),
    ("szx-db02", "mem", 93, 6, 80, 330),
    ("bjs-elk01", "disk", ("/var/lib/elasticsearch", 93), 10, 150, 520),
    ("lyg-crac01", "crac", 29.5, 12, 70, 600),
    ("bne-erp-app02", "svc", "erp-api.service", 13, 30, 650),
    ("hou-fw01", "cpu", 91, 8, 50, 40),
    ("aws-portal01", "cpu", 88, 4, 60, 200),
    ("bjs-k8s-n02", "cpu", 96, 7, 60, 90),
    ("syd-fw01", "vpn", "VPN-SYD-BNE", 10, 40, 480),
    ("bne-fw01", "vpn", "VPN-BNE-SYD", 10, 40, 480),
    ("szx-redis01", "mem", 94, 9, 50, 15),
    ("lyg-mes01", "svc", "mes-andon.service", 8, 25, 380),
]
SITE_INCIDENTS = [("供应商协同平台", "down", 9, 22, 140), ("泛宸商城", "slow", 5, 40, 260)]


# ------------------------------------------------------------------ deterministic curves
def _seed(s):
    return sum((i + 1) * ord(c) for i, c in enumerate(s)) % 997


def _hour(t, gid):
    return ((t / 3600.0) + TZ.get(gid, 8)) % 24


def _busy(t, gid):
    """0 (night) .. 1 (busy afternoon), weekends lighter."""
    h = _hour(t, gid)
    wd = time.gmtime(t + TZ.get(gid, 8) * 3600).tm_wday
    v = max(0.0, math.sin((h - 7) / 13.0 * math.pi)) if 7 <= h <= 20 else 0.0
    return v * (0.55 if wd >= 5 else 1.0)


def _noise(t, k, a=1.0):
    return a * (math.sin(t * 0.00131 + k) * 0.6 + math.sin(t * 0.0073 + k * 3.1) * 0.3 + math.sin(t * 0.031 + k * 7.7) * 0.1)


def active(period, dur, offset, t):
    if period == 0:
        return True, 0
    p = period * 3600
    pos = (t - offset * 60) % p
    return pos < dur * 60, t - pos


def incidents_at(oid, t):
    return [(kind, arg) for o, kind, arg, per, dur, off in INCIDENTS if o == oid and active(per, dur, off, t)[0]]


def metrics(o, t):
    """Trend metrics for one object at time t (also the basis of the full snapshot)."""
    oid, name, typ, gid = o[0], o[1], o[2], o[3]
    k = _seed(oid)
    b = _busy(t, gid)
    if typ in ("ssh", "windows"):
        role = ROLES[o[4]]
        cpu = role[8] * (0.45 + 0.75 * b) + _noise(t, k, 6)
        mem = role[9] + 6 * b + _noise(t, k + 1, 2)
        rx = role[10] * (0.25 + 1.1 * b) * (1 + _noise(t, k + 2, 0.25))
        disks = [[m, sz, pct + 0.3 * math.sin(t / 86400.0 + k)] for m, sz, pct in role[3]]
        load = cpu / 100.0 * role[1] * 0.8
        tcp = role[11] * (0.5 + 0.8 * b) * (1 + _noise(t, k + 3, 0.15))
    elif typ == "snmp":
        cpu = 12 + 28 * b + _noise(t, k, 5)
        mem = 38 + 8 * b + _noise(t, k + 1, 2)
        rx = (90e6 if "core" in oid else 22e6) * (0.2 + 1.2 * b) * (1 + _noise(t, k + 2, 0.2))
        disks, load, tcp = [], None, None
    else:
        cpu = mem = None
        rx = 0
        disks, load, tcp = [], None, None
    out = {"cpu": cpu, "mem": mem, "rx": rx, "tx": rx * (0.42 + 0.1 * math.sin(k)), "disks": disks, "load": load, "tcp": tcp, "ok": True}
    for kind, arg in incidents_at(oid, t):
        if kind == "cpu":
            out["cpu"] = arg + _noise(t, k, 1.5)
            if out["load"] is not None:
                out["load"] = out["load"] * 2.6
        elif kind == "mem":
            out["mem"] = arg + _noise(t, k, 0.8)
        elif kind == "disk":
            for d in out["disks"]:
                if d[0] == arg[0]:
                    d[2] = arg[1]
        elif kind == "offline":
            out["ok"] = False
            out["error"] = "ssh: connect to host %s port 22: %s" % (host_of(o), arg)
    for v in ("cpu", "mem"):
        if out[v] is not None:
            out[v] = round(max(0.5, min(99.5, out[v])), 1)
    return out


def host_of(o):
    return "%s.%d" % (NET[o[3]], o[5])


# ------------------------------------------------------------------ snapshots
def _uptime(t, k):
    days = 20 + k % 140
    return "up %d weeks, %d days, %d hours" % (days // 7, days % 7, k % 24)


def _disk_rows(disks):
    out = []
    for m, sz, pct in disks:
        p = max(1, min(99, int(round(pct))))
        used = sz * p / 100.0
        fmt = (lambda g: "%.1fT" % (g / 1024.0)) if sz >= 1024 else (lambda g: "%dG" % g)
        out.append({"mount": m, "size": fmt(sz), "used": fmt(used), "pct": "%d%%" % p})
    return out


def host_snapshot(o, t, m):
    oid, name, typ, gid, rk, num, ex = o
    role = ROLES[rk]
    k = _seed(oid)
    memt = role[2] * 1024
    disks = _disk_rows(m["disks"])
    inc = dict(incidents_at(oid, t))
    services = (BASE_WIN if typ == "windows" else BASE_LINUX) + list(role[4])
    watch = []
    for s in ex.get("watch", []):
        st = "failed" if inc.get("svc") == s else "active"
        watch.append({"kind": "svc", "name": s, "state": st})
    d = {"hostname": oid, "os": role[0], "uptime": _uptime(t, k), "cpus": role[1], "procs": 180 + k % 140, "ip": host_of(o),
         "mem_total": memt, "mem_used": int(memt * m["mem"] / 100), "mem_free": int(memt * (100 - m["mem"]) / 100), "mem_pct": m["mem"],
         "swap_total": 4096 if typ == "ssh" else 8192, "swap_used": int(40 + k % 200), "cpu_pct": m["cpu"],
         "net_rx_rate": int(m["rx"]), "net_tx_rate": int(m["tx"]), "tcp_est": int(m["tcp"] or 0), "ssh": "active", "disks": disks,
         "disk_total": disks[0]["size"], "disk_used": disks[0]["used"], "disk_pct": disks[0]["pct"],
         "services": services, "watch": watch,
         "ports": [{"addr": "0.0.0.0:%d" % p, "proc": ""} for p in role[6]],
         "top_procs": [{"pid": str(1000 + i * 137 + k), "name": p, "cpu": "%.1f" % max(0.1, m["cpu"] * (0.5 / (i + 1))),
                        "mem": "%.1f" % max(0.1, m["mem"] * (0.35 / (i + 1)))} for i, p in enumerate(role[7])],
         "users": [], "containers": [{"name": c, "status": "Up %d days (healthy)" % (3 + (k + i) % 40), "ports": ""} for i, c in enumerate(role[5])]}
    d["swap_pct"] = round(d["swap_used"] * 100.0 / d["swap_total"], 1)
    if typ == "windows":
        d.update(kind="windows", load1=0, load5=0, load15=0, stopped_auto=[], reboot_pending=(k % 9 == 0))
        if role[5]:
            d["containers"] = []
    else:
        ld = round(m["load"] or 0, 2)
        d.update(load1=ld, load5=round(ld * 0.9, 2), load15=round(ld * 0.8, 2), auth="passwordauthentication no;pubkeyauthentication yes;",
                 last_logins=["opsadmin pts/0        %s.10     still logged in" % NET[gid]])
    return d


VENDOR = {"cisco": ("cisco", "Cisco IOS XE Software, Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a"),
          "cisco_wlc": ("cisco", "Cisco IOS XE Software, C9800 Wireless LAN Controller, Version 17.9.4a"),
          "h3c": ("h3c", "H3C Comware Platform Software, Software Version 7.1.070, Release 6635P07, H3C S6850-56HF"),
          "h3c_ind": ("h3c", "H3C Comware Platform Software, Software Version 7.1.070, H3C IE4320-10S Industrial Switch"),
          "huawei": ("huawei", "Huawei Versatile Routing Platform Software VRP (R) software, Version 8.191 (S6730 V200R022C00SPC500)"),
          "fortinet": ("fortinet", "FortiGate-600F v7.4.4,build2662,240514 (GA.M)"),
          "fortinet_branch": ("fortinet", "FortiGate-100F v7.4.4,build2662,240514 (GA.M)")}


def net_snapshot(o, t, m):
    oid, name, typ, gid, vk, num, ex = o
    vendor, descr = VENDOR[vk]
    k = _seed(oid)
    inc = incidents_at(oid, t)
    vpn_down = {a for kk, a in inc if kk == "vpn"}
    if vendor == "fortinet":
        names = ["wan1", "wan2", "port1", "port2", "port3", "port4", "internal1", "dmz"]
    elif vendor == "huawei":
        names = ["XGigabitEthernet0/0/%d" % i for i in range(1, 9)] + ["MEth0/0/1"]
    elif vendor == "h3c":
        names = ["GigabitEthernet1/0/%d" % i for i in range(1, 9)] + (["HundredGigE1/0/49", "HundredGigE1/0/50"] if vk == "h3c" else [])
    else:
        names = ["GigabitEthernet1/0/%d" % i for i in range(1, 9)] + ["TenGigabitEthernet1/1/1", "TenGigabitEthernet1/1/2"]
    ifs = []
    for i, n in enumerate(names):
        unused = i in (5, 6) and "Ten" not in n and "Hundred" not in n
        share = (0.32 if i == 0 or "Ten" in n or "Hundred" in n or n == "wan1" else 0.06) * (1 + 0.3 * math.sin(k + i))
        sp = 100000 if "Hundred" in n else 10000 if "Ten" in n or "XGig" in n else 1000
        ifs.append({"idx": i + 1, "name": n, "alias": "" if unused else ("Uplink" if share > 0.2 else "Access"), "type": 6,
                    "admin": "down" if unused else "up", "oper": "down" if unused else "up", "speed": sp,
                    "in_bps": 0 if unused else int(m["rx"] * share), "out_bps": 0 if unused else int(m["tx"] * share), "in_err": 0, "out_err": 0})
    d = {"kind": "net", "vendor": vendor, "hostname": oid.upper(), "os": descr[:120], "sys_descr": descr, "sys_oid": "",
         "location": [g[1] for g in GROUPS if g[0] == gid][0], "contact": "it-noc@fanchen-energy.example", "uptime": _uptime(t, k).replace("up ", ""),
         "uptime_s": (20 + k % 140) * 86400, "rtt_ms": 1 + k % 9, "ifs": ifs, "if_total": len(ifs),
         "if_up": sum(1 for x in ifs if x["oper"] == "up"), "if_down": 0, "cpu_pct": m["cpu"], "mem_pct": m["mem"],
         "net_rx_rate": int(m["rx"]), "net_tx_rate": int(m["tx"])}
    watch = [{"kind": "if", "name": n, "state": "up"} for n in ex.get("ifaces", [])]
    if vendor == "fortinet":
        vpns = ex.get("vpns", [])
        d["fgt"] = {"version": descr.split(" ")[1].split(",")[0], "sessions": int(1800 + 9000 * _busy(t, gid) + k * 7),
                    "disk_pct": 21.0 + k % 30, "vpn": [{"name": v, "state": "down" if v in vpn_down else "up"} for v in vpns], "phase2": len(vpns)}
        d["disks"] = [{"mount": "disk", "pct": "%g%%" % d["fgt"]["disk_pct"], "size": "", "used": ""}]
        watch += [{"kind": "vpn", "name": v, "state": "down" if v in vpn_down else "up"} for v in vpns]
    d["watch"] = watch
    return d


# ------------------------------------------------------------------ templates for devices
def _st(key, name, m, ok, level="warn", proto="http", path="/api/status", expr=None):
    return {"key": key, "name": name, "proto": proto, "path": path, "parse": "json", "expr": expr or key, "verify": False,
            "table": False, "type": "status", "unit": "", "map": m, "ok": ok, "level": level}


def _ga(key, name, unit, warn=None, crit=None, cmp=">", proto="modbus", addr=0, scale=1.0):
    it = {"key": key, "name": name, "proto": proto, "table": False, "type": "gauge", "unit": unit, "scale": scale, "cmp": cmp, "warn": warn, "crit": crit}
    if proto == "modbus":
        it.update(fc=3, addr=addr, dtype="u16", order="big")
    else:
        it.update(path="/api/status", parse="json", expr=key, verify=False)
    return it


TEMPLATES = [
    {"id": "fc-pv", "name": "光伏逆变器（Modbus TCP）", "descr": "组串式逆变器：运行状态、交流功率、今日发电量、累计发电量、机内温度、绝缘阻抗", "items": [
        {"key": "state", "name": "运行状态", "proto": "modbus", "fc": 3, "addr": 32089, "dtype": "u16", "order": "big", "table": False, "type": "status",
         "unit": "", "map": {"0": "待机", "1": "并网发电", "2": "限功率运行", "3": "故障停机"}, "ok": ["0", "1", "2"], "level": "crit"},
        _ga("power", "交流有功功率", "kW", addr=32080, scale=0.001), _ga("today", "今日发电量", "kWh", addr=32114, scale=0.01),
        _ga("total", "累计发电量", "MWh", addr=32106, scale=0.001), _ga("temp", "机内温度", "°C", 65, 75, addr=32087, scale=0.1),
        _ga("iso", "绝缘阻抗", "MΩ", 0.5, 0.1, "<", addr=32088, scale=0.001)]},
    {"id": "fc-plc", "name": "产线 PLC（Modbus TCP）", "descr": "光伏组件产线 PLC：运行状态、节拍、当班产量、良率、层压机温度、真空度、急停", "items": [
        {"key": "run", "name": "产线状态", "proto": "modbus", "fc": 3, "addr": 100, "dtype": "u16", "order": "big", "table": False, "type": "status",
         "unit": "", "map": {"0": "停机", "1": "运行", "2": "换型", "3": "故障"}, "ok": ["1", "2"], "level": "crit"},
        _ga("takt", "节拍", "秒/片", 48, 60, addr=101, scale=0.1), _ga("output", "当班产量", "片", addr=102),
        _ga("yield", "良率", "%", 97, 95, "<", addr=103, scale=0.1), _ga("lam_temp", "层压机温度", "°C", 152, 158, addr=104, scale=0.1),
        _ga("vacuum", "层压真空度", "Pa", 120, 200, addr=105),
        {"key": "estop", "name": "急停", "proto": "modbus", "fc": 1, "addr": 10, "dtype": "bool", "order": "big", "table": False, "type": "status",
         "unit": "", "map": {"0": "正常", "1": "已按下"}, "ok": ["0"], "level": "crit"}]},
    {"id": "fc-crac", "name": "精密空调（Modbus TCP）", "descr": "机房精密空调：回风温度、湿度、送风温度、压缩机与风机状态、告警", "items": [
        _ga("ret_temp", "回风温度", "°C", 27, 30, addr=1, scale=0.1), _ga("humidity", "回风湿度", "%", 65, 75, addr=2, scale=0.1),
        _ga("sup_temp", "送风温度", "°C", 22, 25, addr=3, scale=0.1),
        {"key": "comp", "name": "压缩机", "proto": "modbus", "fc": 1, "addr": 20, "dtype": "bool", "order": "big", "table": False, "type": "status",
         "unit": "", "map": {"0": "停止", "1": "运行"}, "ok": ["0", "1"], "level": "warn"},
        {"key": "alarm", "name": "综合告警", "proto": "modbus", "fc": 1, "addr": 30, "dtype": "bool", "order": "big", "table": False, "type": "status",
         "unit": "", "map": {"0": "无", "1": "有告警"}, "ok": ["0"], "level": "crit"}]},
    {"id": "fc-env", "name": "机房环境（HTTP）", "descr": "动环主机：各点位温湿度、漏水、烟感、市电", "items": [
        {"key": "temp", "name": "温度", "proto": "http", "path": "/api/sensors", "parse": "json", "expr": "temp", "verify": False, "table": False,
         "type": "gauge", "unit": "°C", "scale": 1.0, "cmp": ">", "warn": 27, "crit": 32},
        {"key": "hum", "name": "湿度", "proto": "http", "path": "/api/sensors", "parse": "json", "expr": "hum", "verify": False, "table": False,
         "type": "gauge", "unit": "%", "scale": 1.0, "cmp": ">", "warn": 65, "crit": 80},
        _st("leak", "漏水检测", {"0": "正常", "1": "漏水"}, ["0"], "crit", path="/api/sensors"),
        _st("smoke", "烟感", {"0": "正常", "1": "报警"}, ["0"], "crit", path="/api/sensors"),
        _st("mains", "市电", {"1": "正常", "0": "断电"}, ["1"], "crit", path="/api/sensors")]},
    {"id": "fc-pdu", "name": "机柜 PDU（HTTP）", "descr": "智能 PDU：总电流、总功率、累计电量", "items": [
        _ga("current", "总电流", "A", 24, 28, proto="http"), _ga("power", "总功率", "kW", proto="http"), _ga("energy", "累计电量", "kWh", proto="http")]},
    {"id": "fc-nvr", "name": "网络录像机（HTTP）", "descr": "NVR：在线通道、录像状态、硬盘使用率与健康", "items": [
        _ga("online", "在线通道", "路", proto="http"), _ga("offline", "离线通道", "路", 1, 4, proto="http"),
        _ga("disk", "硬盘使用率", "%", 92, 97, proto="http"), _st("record", "录像状态", {"1": "正常录像", "0": "录像中断"}, ["1"], "crit"),
        _st("hdd", "硬盘健康", {"ok": "正常", "warn": "告警", "fail": "故障"}, ["ok"], "crit")]},
    {"id": "fc-door", "name": "门禁控制器（HTTP）", "descr": "门禁：控制器状态、在线门数、今日通行次数、强行开门告警", "items": [
        _st("state", "控制器状态", {"online": "在线", "offline": "离线"}, ["online"], "crit"), _ga("doors", "在线门数", "个", proto="http"),
        _ga("passes", "今日通行", "次", proto="http"), _ga("forced", "强行开门（24h）", "次", 1, 3, proto="http")]},
    {"id": "fc-meter", "name": "电能表（Modbus TCP）", "descr": "多功能电能表：三相电压、总有功功率、功率因数、今日用电", "items": [
        _ga("ua", "A 相电压", "V", 245, 253, addr=0, scale=0.1), _ga("p", "总有功功率", "kW", addr=10, scale=0.01),
        _ga("pf", "功率因数", "", 0.9, 0.85, "<", addr=12, scale=0.001), _ga("today", "今日用电", "kWh", addr=20, scale=0.1)]},
]


def _pv_kw(t, gid, peak):
    h = _hour(t, gid)
    return max(0.0, math.sin((h - 6) / 12.0 * math.pi)) * peak if 6 <= h <= 18 else 0.0


def item_values(o, t, tpl):
    """{key: value or rows} for every item of the device's template."""
    oid, gid, k = o[0], o[3], _seed(o[0])
    inc = dict(incidents_at(oid, t))
    b = _busy(t, gid)
    h = _hour(t, gid)
    v = {}
    tid = tpl["id"]
    if tid == "ups-rfc1628":
        onbat = "ups" in inc
        start = active(11, 24, 100, t)[1]
        mins = (t - start) / 60.0 if onbat else 0
        v.update(battery="2" if not onbat or mins < 18 else "3", charge=max(12, 100 - mins * 4) if onbat else 100,
                 runtime=max(4, 46 - mins * 1.8) if onbat else 52 + k % 20, temp=26 + k % 4 + _noise(t, k, 0.5),
                 in_volt=[("1", 0 if onbat else 229 + _noise(t, k, 2))], source="5" if onbat else "3",
                 load=[("1", 38 + 10 * b + _noise(t, k, 2))], alarms=1 if onbat else 0)
    elif tid == "printer":
        toner = inc.get("toner")
        v.update(device="3" if toner else "2", printer="4" if b > 0.4 else "3",
                 supplies=[("黑色碳粉", toner or 46 + k % 40), ("青色碳粉", 58 + k % 30), ("品红碳粉", 63 + k % 25), ("黄色碳粉", 71 + k % 20)],
                 pages=[("1", 182000 + k * 97 + int((t % 864000) / 60))])
    elif tid == "generic-snmp":
        v.update(cpu=[("CPU %d" % (i + 1), 20 + 45 * b + _noise(t, k + i, 8)) for i in range(4)],
                 storage=[("datastore1", 64 + k % 12), ("datastore2", 51 + k % 20)] if "esxi" in oid else [("/volume1", 72 + k % 10), ("/volume2", 48)],
                 procs=180 + k % 90)
    elif tid == "redfish-bmc":
        v.update(health="OK", power="On", model="PowerEdge R760")
    elif tid == "fc-pv":
        peak = 100 if gid == 7 else 60
        p = _pv_kw(t, gid, peak) * (0.9 + 0.1 * math.sin(t / 900.0 + k))
        dayfrac = max(0.0, min(1.0, (h - 6) / 12.0))
        v.update(state="1" if p > 0.5 else "0", power=round(p, 2), today=round(peak * 6.2 * (0.5 - 0.5 * math.cos(dayfrac * math.pi)), 1),
                 total=round(1800 + k * 13 + (t % 31536000) / 86400.0 * peak * 0.0055, 1), temp=34 + p / peak * 22 if peak else 34, iso=2.6 + k % 3 * 0.4)
    elif tid == "fc-plc":
        fault = "plc" in inc
        shift_h = (h - 8) % 12
        v.update(run="3" if fault else "1", takt=round(42 + _noise(t, k, 2), 1), output=int(shift_h * 75 + k % 30),
                 **{"yield": round(98.4 + _noise(t, k, 0.4), 1)}, lam_temp=round(146 + _noise(t, k + 2, 2.5), 1),
                 vacuum=int(85 + _noise(t, k + 3, 12)), estop="1" if fault else "0")
    elif tid == "fc-crac":
        hot = inc.get("crac")
        v.update(ret_temp=hot or round(23.6 + 1.2 * b + _noise(t, k, 0.4), 1), humidity=round(46 + _noise(t, k + 1, 3), 1),
                 sup_temp=round(17.5 + (4 if hot else 0) + _noise(t, k + 2, 0.4), 1), comp="1", alarm="1" if hot else "0")
    elif tid == "fc-env":
        v.update(temp=round(23.2 + _noise(t, k, 0.6), 1), hum=round(47 + _noise(t, k + 1, 4), 1), leak="0", smoke="0", mains="1")
    elif tid == "fc-pdu":
        cur = 14 + 4 * b + _noise(t, k, 1)
        v.update(current=round(cur, 1), power=round(cur * 0.23, 2), energy=round(8800 + k * 7 + (t % 2592000) / 3600.0 * 3.1, 1))
    elif tid == "fc-nvr":
        v.update(online=64 if gid == 7 else 32, offline=0, disk=84 + k % 5, record="1", hdd="ok")
    elif tid == "fc-door":
        v.update(state="online", doors=12 if gid == 2 else 4, passes=int(1400 * (0.5 - 0.5 * math.cos(max(0, min(1, (h - 7) / 11.0)) * math.pi)) + k % 30),
                 forced=0)
    elif tid == "fc-meter":
        p = 1600 + 1300 * b + _noise(t, k, 60) - _pv_kw(t, gid, 200)
        v.update(ua=round(229.5 + _noise(t, k, 1.5), 1), p=round(p, 1), pf=round(0.95 + _noise(t, k, 0.01), 3),
                 today=round(p * max(0.5, (h % 24)) * 0.9, 1))
    return v


def device_items(o, t, tpl):
    vals = item_values(o, t, tpl)
    items = []
    for it in tpl["items"]:
        x = {"key": it["key"], "name": it["name"], "type": it["type"], "unit": it.get("unit", ""), "proto": it.get("proto", "snmp")}
        val = vals.get(it["key"])
        if val is None and it["key"] not in vals:                      # visitor-made templates: a plausible healthy value
            if it["type"] == "status":
                val = (it.get("ok") or list((it.get("map") or {"1": ""}).keys()))[0]
            elif it["type"] == "gauge":
                w = it.get("warn")
                val = (w * (1.3 if it.get("cmp") == "<" else 0.6)) if isinstance(w, (int, float)) else 40 + _seed(o[0] + it["key"]) % 50
            elif it["type"] == "text":
                val = "正常"
        if isinstance(val, list):
            x["rows"] = []
            for i, (label, rv) in enumerate(val):
                r = {"idx": str(i + 1), "label": str(label)}
                r.update({"value": round(rv, 2)} if isinstance(rv, (int, float)) else {"value": rv})
                x["rows"].append(r)
        elif val is None:
            x.update(value=None, missing=True)
        elif it["type"] == "status":
            x.update(value=str(val), text=(it.get("map") or {}).get(str(val), str(val)))
        elif it["type"] == "text":
            x["value"] = str(val)
        else:
            x["value"] = round(float(val), 3)
        items.append(x)
    return items


def device_snapshot(o, t, tpl):
    import snmp_probe
    k = _seed(o[0])
    d = {"kind": "device", "hostname": o[0].upper(), "os": tpl["name"] if tpl else "", "sys_descr": "", "sys_oid": "", "location": "",
         "contact": "", "uptime": _uptime(t, k).replace("up ", ""), "rtt_ms": 1 + k % 12, "uptime_s": (20 + k % 140) * 86400,
         "ping": {"ok": True, "rtt_ms": 1 + k % 12, "loss": 0}}
    if tpl:
        d["template"], d["template_name"] = tpl["id"], tpl["name"]
        d["items"] = device_items(o, t, tpl)
        d["_tpl"] = tpl["items"]
        snmp_probe.grade(d)
    return d


# ------------------------------------------------------------------ seeding
def _templates(conn):
    return {t["id"]: t for t in mdb.list_templates(conn)}


def _server_row(o, now):
    oid, name, typ, gid, rk, num, ex = o
    host = host_of(o)
    if typ == "snmp":
        snmp = {"community": "", "probe": "", "vendor": VENDOR[rk][0]}
        port, user = 161, ""
    elif typ == "device":
        snmp = {"probe": "", "vendor": "", "snmp_on": rk in ("ups-rfc1628", "printer", "generic-snmp"), "community": "",
                "template": rk, "ping": True, "tcp": [], "http": {}, "http_base": "https://%s" % host if rk in ("redfish-bmc",) else "",
                "dns": "", "ntp": False, "modbus": {"port": 502, "unit": 1}, "auth": {}}
        port, user = 161, ""
    else:
        snmp, port, user = "", 22, "opsmon" if typ == "ssh" else "Administrator"
    watch = {"services": ex.get("watch", []), "containers": [], "ifaces": ex.get("ifaces", []), "vpns": ex.get("vpns", [])}
    return (oid, name, typ, host, port, user, "", 1, 0, "", now - 90 * DAY, now - 3 * DAY, 1,
            json.dumps(snmp) if snmp else "", json.dumps(watch), gid)


def snapshot_for(conn, o, t, tpls):
    m = metrics(o, t)
    if not m["ok"]:
        return False, None, m["error"]
    if o[2] in ("ssh", "windows"):
        return True, host_snapshot(o, t, m), None
    if o[2] == "snmp":
        return True, net_snapshot(o, t, m), None
    return True, device_snapshot(o, t, tpls.get(o[4])), None


def _trend_only(o, t):
    m = metrics(o, t)
    if not m["ok"]:
        return 0, None
    d = {"cpu_pct": m["cpu"], "mem_pct": m["mem"], "net_rx_rate": int(m["rx"]), "net_tx_rate": int(m["tx"])}
    if m["load"] is not None:
        d["load1"] = round(m["load"], 2)
    if m["tcp"] is not None:
        d["tcp_est"] = int(m["tcp"])
    if m["disks"]:
        d["disk_max"] = max(x[2] for x in m["disks"])
        d["disk_pct"] = "%d%%" % m["disks"][0][2]
    return 1, json.dumps({k: v for k, v in d.items() if v is not None}, separators=(",", ":"))


def seed_history(conn, now, days=30):
    """Trend rows: 5 minutes for the last 7 days, 30 minutes before that."""
    rows = []
    for o in OBJECTS:
        t = now - days * DAY
        while t < now - 300:
            step = 300 if t >= now - 7 * DAY else 1800
            ok, mm = _trend_only(o, t)
            rows.append((t, o[0], ok, None, None if ok else "Connection timed out", mm))
            t += step
        if len(rows) > 20000:
            conn.executemany("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)", rows)
            rows = []
    conn.executemany("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)", rows)


def site_check(site, t, sid):
    name, url, gid, ms, cert = site
    k = _seed(name)
    down = slow = False
    for n, kind, per, dur, off in SITE_INCIDENTS:
        if n == name and active(per, dur, off, t)[0]:
            down, slow = kind == "down", kind == "slow"
    b = _busy(t, gid)
    lat = int(ms * (0.8 + 0.6 * b) * (1 + _noise(t, k, 0.2)) * (6 if slow else 1))
    return (t, sid, 0 if down else 1, 0 if down else 200, None if down else max(20, lat), None, "Read timed out" if down else None)


def seed_sites(conn, now, cert_base):
    conn.execute("DELETE FROM sites")
    for i, s in enumerate(SITES):
        conn.execute("INSERT INTO sites(id,name,url,enabled,notify,cert_warn,cert_crit,keyword,sort,created_at,updated_at,group_id) "
                     "VALUES(?,?,?,1,1,21,7,'',?,?,?,?)", (i + 1, s[0], s[1], (i + 1) * 10, now - 90 * DAY, now - 3 * DAY, s[2]))
    rows = []
    for i, s in enumerate(SITES):
        t = now - 30 * DAY
        while t <= now:
            r = list(site_check(s, t, i + 1))
            r[5] = cert_base + s[4] * DAY
            rows.append(tuple(r))
            t += 600 if t >= now - 7 * DAY else 3600
    conn.executemany("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,?,?,?,?,?)", rows)


def seed_events(conn, now, days=30):
    """Fire / resolve pairs for every scripted incident that ended in the last `days` days."""
    rows = []
    msg = {"cpu": ("cpu", "crit", "CPU 使用率 %.1f%%（阈值 95%%）"), "mem": ("mem", "crit", "内存使用率 %.1f%%（阈值 90%%）"),
           "offline": ("offline", "crit", "采集失败：%s"), "svc": (None, "crit", "服务 %s 未运行（状态：failed）"),
           "vpn": (None, "crit", "VPN 隧道 %s 已断开"), "disk": (None, "crit", "磁盘 %s 使用率 %d%%（阈值 90%%）"),
           "ups": ("tpl:source", "crit", "供电来源：电池"), "plc": ("tpl:run", "crit", "产线状态：故障"), "crac": ("tpl:ret_temp", "warn", "回风温度：%.1f °C")}
    for o, kind, arg, per, dur, off in INCIDENTS:
        if per == 0:
            continue
        p = per * 3600
        start = now - days * DAY - ((now - days * DAY - off * 60) % p) + p
        while start + dur * 60 < now:
            key, lv, t = msg[kind]
            if kind == "svc":
                key, text = "svc:" + arg, t % arg.replace(".service", "")
            elif kind == "vpn":
                key, text = "vpn:" + arg, t % arg
            elif kind == "disk":
                key, text = "disk:" + arg[0], t % (arg[0], arg[1])
            elif kind == "offline":
                text = t % arg
            else:
                text = t % arg if "%" in t else t
            rows.append((start, o, key, lv, "fire", text, 0))
            rows.append((start + dur * 60, o, key, lv, "resolve", text, 0))
            start += p
    for name, kind, per, dur, off in SITE_INCIDENTS:
        sid = "site:%d" % ([s[0] for s in SITES].index(name) + 1)
        p = per * 3600
        start = now - days * DAY - ((now - days * DAY - off * 60) % p) + p
        while start + dur * 60 < now:
            if kind == "down":
                rows.append((start, sid, "down", "crit", "fire", "网站异常：Read timed out", 0))
                rows.append((start + dur * 60, sid, "down", "crit", "resolve", "网站异常：Read timed out", 0))
            start += p
    conn.executemany("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,?)", rows)


VULNS = [("CVE-2024-6387", "CRITICAL", True, "openssh-server", "1:8.9p1-3ubuntu0.6", "1:8.9p1-3ubuntu0.10", "regreSSHion：OpenSSH 远程代码执行"),
         ("CVE-2024-3094", "CRITICAL", False, "xz-utils", "5.4.1-0.2", "5.4.1-1", "xz 后门"),
         ("CVE-2023-4911", "HIGH", True, "glibc", "2.35-0ubuntu3.1", "2.35-0ubuntu3.4", "Looney Tunables 本地提权"),
         ("CVE-2024-1086", "HIGH", True, "linux-image-generic", "5.15.0-91", "5.15.0-102", "nf_tables 本地提权"),
         ("CVE-2023-38545", "HIGH", False, "curl", "7.81.0-1ubuntu1.14", "7.81.0-1ubuntu1.15", "curl SOCKS5 堆溢出"),
         ("CVE-2024-2961", "HIGH", False, "glibc", "2.35-0ubuntu3.4", "2.35-0ubuntu3.7", "iconv 越界写"),
         ("CVE-2023-44487", "MEDIUM", True, "nginx", "1.18.0-6ubuntu14.3", "1.18.0-6ubuntu14.4", "HTTP/2 Rapid Reset"),
         ("CVE-2024-0727", "MEDIUM", False, "openssl", "3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.14", "PKCS12 空指针"),
         ("CVE-2023-48795", "MEDIUM", False, "openssh-client", "1:8.9p1-3ubuntu0.6", "1:8.9p1-3ubuntu0.7", "Terrapin 攻击"),
         ("CVE-2024-28182", "LOW", False, "libnghttp2-14", "1.43.0-1build3", "1.43.0-1ubuntu0.2", "nghttp2 资源耗尽")]
FINDINGS = [("ssh_root", "warn", "允许 root 直接 SSH 登录", "PermitRootLogin yes", "设为 PermitRootLogin no 或 prohibit-password"),
            ("pw_age", "warn", "密码最长有效期过长", "PASS_MAX_DAYS 99999", "在 /etc/login.defs 设置 90 天"),
            ("updates", "warn", "有 27 个安全更新未安装", "apt list --upgradable", "按维护窗口安装安全更新"),
            ("auditd", "info", "auditd 规则较少", "仅 3 条规则", "启用 CIS 建议的审计规则"),
            ("fw", "crit", "防火墙未启用", "firewalld inactive", "启用防火墙并只放行业务端口"),
            ("smb1", "crit", "SMBv1 仍启用", "Get-SmbServerConfiguration EnableSMB1Protocol=True", "关闭 SMBv1"),
            ("rdp_nla", "warn", "远程桌面未要求 NLA", "UserAuthentication=0", "开启网络级别身份验证"),
            ("eol", "info", "系统将在 18 个月内停止支持", "", "规划升级")]


def seed_security(conn, now):
    import secscan
    secscan.ensure_schema(conn)
    conn.execute("DELETE FROM meta WHERE k LIKE 'baseline:%' OR k LIKE 'vuln:%' OR k LIKE 'lynis:%'")
    conn.execute("DELETE FROM sec_history")
    for o in OBJECTS:
        if o[2] not in ("ssh", "windows"):
            continue
        k = _seed(o[0])
        pick = [f for i, f in enumerate(FINDINGS) if (k + i * 7) % 5 == 0 and (o[2] == "windows") == (f[0] in ("smb1", "rdp_nla"))
                or (f[0] == "updates" and o[2] == "ssh" and k % 3 == 0)]
        findings = [{"id": f[0], "lv": f[1], "title": f[2], "detail": f[3], "advice": f[4], "cat": "配置"} for f in pick[:4]]
        mdb.set_meta(conn, "baseline:" + o[0], json.dumps({"ok": True, "ts": now - (k % 20) * 3600, "findings": findings}, ensure_ascii=False))
        if o[2] == "ssh":
            vs = [v for i, v in enumerate(VULNS) if (k + i * 3) % 4 == 0]
            vul = [{"id": v[0], "sev": v[1], "kev": v[2] and k % 3 == 0, "ransomware": False, "pkg": v[3], "installed": v[4], "fixed": v[5],
                    "title": v[6], "url": "https://nvd.nist.gov/vuln/detail/" + v[0]} for v in vs]
            counts = {s: sum(1 for v in vul if v["sev"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            mdb.set_meta(conn, "vuln:" + o[0], json.dumps({"ok": True, "ts": now - (k % 30) * 3600, "vulns": vul, "counts": counts,
                                                          "kev": sum(1 for v in vul if v["kev"]), "total": len(vul),
                                                          "fixable": len(vul), "eosl": False}, ensure_ascii=False))
    conn.commit()
    scores = {}
    for a in secscan.assets(conn):
        scores[a["id"]] = (a["score"], a["crit"], a["warn"])
    for aid, (sc, c, w) in scores.items():
        for d in range(30, -1, -1):
            day = time.strftime("%Y-%m-%d", time.localtime(now - d * DAY))
            conn.execute("INSERT OR REPLACE INTO sec_history(asset, day, score, crit, warn) VALUES(?,?,?,?,?)",
                         (aid, day, max(0, min(100, sc - int(d * 0.6) + (_seed(aid) % 5))), c + (1 if d > 20 else 0), w + d // 10))


PEOPLE = [  # name, role, contact, username, group (for the shift's time zone)
    ("Jack Wilson", "SRE · 布里斯班", "+61 400 000 101", "", 2), ("Emily Zhang", "网络 · 布里斯班", "+61 400 000 102", "", 2),
    ("王磊", "SRE · 北京", "+86 138 0000 0101", "", 5), ("刘洋", "DBA · 北京", "+86 138 0000 0102", "", 5),
    ("陈晓", "应用支持 · 深圳", "+86 138 0000 0103", "", 6), ("赵刚", "工控 · 洛阳", "+86 138 0000 0104", "", 7),
    ("Lukas Becker", "SRE · 慕尼黑", "+49 151 0000 0101", "", 9), ("Michael Brown", "SRE · 休斯敦", "+1 713 000 0101", "", 8),
]


def seed_oncall(conn, now):
    import tickets
    tickets.ensure_schema(conn)
    conn.execute("DELETE FROM oncall")
    for day in range(-1, 4):
        for name, role, contact, user, gid in PEOPLE:
            off = TZ[gid] * 3600
            local_mid = ((now + off) // DAY + day) * DAY - off
            start, end = local_mid + 8 * 3600, local_mid + 18 * 3600
            if name in ("赵刚",):                               # factory: 24 h duty
                start, end = local_mid, local_mid + DAY
            conn.execute("INSERT INTO oncall(name,role,contact,username,start,end,note,source,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                         (name, role, contact, user, start, end, "跟随太阳值班", "manual", now))


TICKETS = [  # title, priority, category, status, assignee, target, hours ago, notes
    ("ERP 月结期间报表导出超时", "P2", "incident", "processing", "刘洋", "bne-erp-db01", 5,
     ["确认为月结报表全表扫描，已建索引 IDX_GL_PERIOD", "报表耗时从 14 分钟降到 2 分钟，观察中"]),
    ("新员工入职：开通 AD 账号、邮箱和 VPN（5 人）", "P3", "request", "processing", "Emily Zhang", "", 20, ["AD 和邮箱已开通，等待 VPN 证书"]),
    ("洛阳 2 号线 PLC 偶发通讯中断", "P2", "incident", "pending", "赵刚", "lyg-plc-l2", 30, ["已更换交换机端口跳线，待产线停机窗口更换 PLC 通讯模块"]),
    ("深圳电商大促前扩容 Web 节点", "P3", "change", "new", "陈晓", "szx-web01", 8, []),
    ("慕尼黑办公室打印机卡纸", "P4", "request", "new", "", "", 3, []),
    ("GitLab 存储使用率超过 70%，规划扩容", "P3", "problem", "processing", "王磊", "bjs-gitlab01", 50, ["已清理过期 CI 产物 1.2 TB"]),
    ("休斯敦 FortiGate 固件升级到 7.4.5", "P3", "change", "pending", "Michael Brown", "hou-fw01", 70, ["已在测试设备验证，计划周末维护窗口执行"]),
    ("供应商协同平台登录偶尔超时", "P2", "incident", "processing", "陈晓", "site:4", 12, ["负载均衡健康检查间隔过短，已调整"]),
    ("Kafka 集群节点 02 磁盘 IO 延迟偏高", "P3", "problem", "new", "", "bjs-kafka02", 6, []),
]


def _renumber(conn):
    import tickets
    seq = {}
    rows = conn.execute("SELECT id, no, category, created_at FROM tickets ORDER BY created_at, id").fetchall()
    conn.execute("UPDATE tickets SET no = 'TMP-' || id")
    for r in rows:
        prefix = "%s-%s-" % (tickets.CATEGORIES[r["category"]][0], time.strftime("%Y%m%d", time.localtime(r["created_at"])))
        seq[prefix] = seq.get(prefix, 0) + 1
        conn.execute("UPDATE tickets SET no=? WHERE id=?", (prefix + "%03d" % seq[prefix], r["id"]))


def seed_tickets(conn, now):
    import tickets
    tickets.ensure_schema(conn)
    conn.execute("DELETE FROM ticket_events")
    conn.execute("DELETE FROM tickets")
    cfg = tickets.load_settings(conn)
    cfg["auto"].update(enabled=True, levels=["crit"], priority={"crit": "P2", "warn": "P3"}, auto_resolve=True, assignee="")
    tickets._store(conn, cfg)
    hist = ["打印机驱动更新", "会议室投屏无法连接", "共享盘权限申请", "VPN 证书过期", "ERP 用户锁定", "邮件退信排查", "交换机端口扩容",
            "防火墙策略变更", "备份作业失败重跑", "笔记本更换", "Teams 会议室设备故障", "MES 报表字段新增", "AD 组策略调整", "证书续期",
            "服务器内存扩容", "门禁卡开通", "数据库只读账号申请", "Wi-Fi 信号弱排查", "SAP 接口超时", "光伏监控数据缺失"]
    for i, title in enumerate(hist * 2):
        created = now - (2 + (i * 37) % 28) * DAY - (i * 3571) % 40000
        pri = ["P3", "P4", "P3", "P2", "P3", "P4", "P1", "P3"][i % 8]
        res = created + (20 + (i * 53) % 600) * 60 * (3 if pri == "P4" else 1)
        r = tickets.create(conn, {"title": title, "priority": pri, "category": ["request", "incident", "change", "problem"][i % 4],
                                  "assignee": PEOPLE[i % len(PEOPLE)][0]}, "admin", push=False)
        sla = cfg["sla"][pri]
        conn.execute("UPDATE tickets SET created_at=?, updated_at=?, status='closed', responded_at=?, resolved_at=?, closed_at=?, respond_due=?, "
                     "resolve_due=?, resolution=? WHERE id=?", (created, res, created + 600, res, res + 3600, created + sla[0] * 60,
                                                              created + sla[1] * 60, "已处理完成并与用户确认", r["id"]))
        conn.execute("UPDATE ticket_events SET ts=? WHERE ticket_id=?", (created, r["id"]))
    for title, pri, cat, st, who, tgt, ago, notes in TICKETS:
        created = now - ago * 3600
        src = "api" if cat == "request" else "manual"
        r = tickets.create(conn, {"title": title, "priority": pri, "category": cat, "assignee": who, "target": tgt,
                                  "descr": "演示数据：%s" % title, "external_id": "SNOW-INC%07d" % (1000 + ago) if src == "api" else ""},
                           "admin", source=src, push=False)
        sla = cfg["sla"][pri]
        conn.execute("UPDATE tickets SET created_at=?, updated_at=?, status=?, responded_at=?, respond_due=?, resolve_due=? WHERE id=?",
                     (created, created + 600, st, created + 900 if st != "new" else 0, created + sla[0] * 60, created + sla[1] * 60, r["id"]))
        conn.execute("UPDATE ticket_events SET ts=? WHERE ticket_id=?", (created, r["id"]))
        for j, n in enumerate(notes):
            conn.execute("INSERT INTO ticket_events(ticket_id,ts,username,kind,text) VALUES(?,?,?,?,?)", (r["id"], created + (j + 1) * 1800,
                                                                                                         who or "admin", "comment", n))
        if st != "new":
            conn.execute("INSERT INTO ticket_events(ticket_id,ts,username,kind,text) VALUES(?,?,?,?,?)",
                         (r["id"], created + 900, who or "admin", "status", "状态：待处理 → %s" % tickets.STATUSES[st]))
    _renumber(conn)


GLOBAL_SCREEN = {"name": "全球运营指挥", "title": "泛宸能源科技 · 全球 IT 运营指挥中心", "subtitle": "BRISBANE · SYDNEY · BEIJING · SHENZHEN · LUOYANG · HOUSTON · MUNICH",
                 "theme": "glacier", "rows": 20, "refresh": 30, "ticker": True, "widgets": [
                     {"type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2, "props": {"metrics": ["online", "availability", "alerts", "tickets_open", "sla", "oncall"]}},
                     {"type": "group_map", "x": 0, "y": 2, "w": 8, "h": 9, "title": "全球节点分布"},
                     {"type": "net_trend", "x": 8, "y": 2, "w": 10, "h": 5, "title": "全球网络吞吐"},
                     {"type": "alert_list", "x": 18, "y": 2, "w": 6, "h": 9},
                     {"type": "res_trend", "x": 8, "y": 7, "w": 10, "h": 4},
                     {"type": "oncall", "x": 0, "y": 11, "w": 6, "h": 9, "title": "跟随太阳值班"},
                     {"type": "ticket_timeline", "x": 6, "y": 11, "w": 7, "h": 9},
                     {"type": "site_list", "x": 13, "y": 11, "w": 5, "h": 9, "props": {"limit": 11}},
                     {"type": "ticket_stats", "x": 18, "y": 11, "w": 6, "h": 9}]}
FACTORY_SCREEN = {"name": "洛阳制造基地", "title": "洛阳制造基地 · 生产 IT 与能源看板", "subtitle": "MES · SCADA · PLC · 光伏 · 动环", "theme": "emerald", "group": 7,
                  "rows": 20, "refresh": 30, "ticker": True, "widgets": [
                      {"type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2, "props": {"metrics": ["online", "devices", "alerts", "tickets_open", "cpu", "net"]}},
                      {"type": "service_matrix", "x": 0, "y": 2, "w": 12, "h": 6},
                      {"type": "heatmap", "x": 12, "y": 2, "w": 6, "h": 6, "props": {"metric": "cpu"}},
                      {"type": "alert_list", "x": 18, "y": 2, "w": 6, "h": 12},
                      {"type": "object_table", "x": 0, "y": 8, "w": 12, "h": 6, "props": {"kind": "all", "limit": 12}},
                      {"type": "gauges", "x": 12, "y": 8, "w": 6, "h": 6},
                      {"type": "event_stream", "x": 0, "y": 14, "w": 12, "h": 6},
                      {"type": "text", "x": 12, "y": 14, "w": 6, "h": 6, "props": {"content": "安全生产 1286 天\n今日计划：组件 3200 片\n值班电话：+86 138 0000 0104", "size": "l"}},
                      {"type": "status_donut", "x": 18, "y": 14, "w": 6, "h": 6, "props": {"kind": "all"}}]}


def seed_screens(conn, now):
    import screens
    conn.execute("DELETE FROM screens")
    conn.execute("DELETE FROM screen_shares")
    conn.execute("DELETE FROM meta WHERE k='screens_seeded'")
    screens.ensure_schema(conn)
    for sid, cfg in (("global", GLOBAL_SCREEN), ("luoyang", FACTORY_SCREEN)):
        c = screens.clean_screen(dict(cfg))
        conn.execute("INSERT INTO screens(id,name,cfg,builtin,sort,created_by,created_at,updated_by,updated_at) VALUES(?,?,?,0,?,?,?,?,?)",
                     (sid, c["name"], json.dumps(c, ensure_ascii=False), 5 if sid == "global" else 40, "admin", now, "admin", now))
    conn.execute("UPDATE screens SET sort=1 WHERE id='global'")


# ------------------------------------------------------------------ reset
KEEP_META = {"license", "ai", "branding", "security", "sso", "ldap", "radius", "terminal", "term_hosts", "notify_settings", "report",
             "report_sent", "storage", "storage_last", "storage_low", "demo", "servers_seeded"}
WIPE = ["snapshots", "site_checks", "sites", "alert_state", "alert_events", "maintenance", "servers", "templates", "group_members", "groups",
        "known_devices", "screens", "screen_shares", "tickets", "ticket_events", "oncall", "sec_state", "sec_history", "uploads",
        "upload_targets"]


def demo_password(conn):
    try:
        d = json.loads(mdb.get_meta(conn, "demo") or "{}")
    except ValueError:
        d = {}
    if not d.get("password"):
        d["password"] = "Demo-%04d-%s" % (secrets.randbelow(10000), secrets.choice(["Sun", "Wind", "Grid", "Volt", "Cell"]))
        mdb.set_meta(conn, "demo", json.dumps(d))
    return d["password"]


def set_branding(conn, password):
    import branding
    b = {}
    try:
        b = json.loads(mdb.get_meta(conn, "branding") or "{}")
    except ValueError:
        pass
    try:
        d = json.loads(mdb.get_meta(conn, "demo") or "{}")
    except ValueError:
        d = {}
    if d.get("branding_seeded"):                                       # set once; afterwards the vendor's own edits win
        return
    d["branding_seeded"] = 1
    mdb.set_meta(conn, "demo", json.dumps(d))
    b.update({"name": "泛宸能源科技", "name_en": "Fanchen Energy", "tagline": "全球 IT 运营监控平台", "tagline_en": "Global IT Operations",
              "login_title": "泛宸能源科技 · IT 运营中心", "login_title_en": "Fanchen Energy · IT Operations",
              "login_sub": "OpsPulse 在线演示", "login_sub_en": "OpsPulse live demo",
              "login_note": "演示账号：demo　密码：%s\n所有数据均为模拟数据，演示账号所做的修改每天凌晨 %d:00（服务器时间）自动清除。" % (password, RESET_HOUR),
              "login_note_en": "Demo account: demo   Password: %s\nAll data is simulated; changes made with the demo account are cleared every night at %d:00 (server time)." % (password, RESET_HOUR),
              "notify_tag": "泛宸 IT", "theme_default": "dark", "updated": int(time.time())})
    mdb.set_meta(conn, branding.KEY, json.dumps(b, ensure_ascii=False))


def reset(now=None, licence_text=None, log=print):
    """Rebuild the demo data in place. Vendor accounts and platform settings are kept."""
    now = int(now or time.time())
    now -= now % INTERVAL
    mdb.init_db()
    conn = mdb.connect()
    try:
        import tickets
        import screens
        tickets.ensure_schema(conn)
        screens.ensure_schema(conn)
        import secscan
        secscan.ensure_schema(conn)
        for t in WIPE:
            try:
                conn.execute("DELETE FROM %s" % t)
            except Exception:
                pass
        keep = ",".join("?" * len(KEEP_META))
        conn.execute("DELETE FROM meta WHERE k NOT IN (%s)" % keep, list(KEEP_META))
        mdb.set_meta(conn, "servers_seeded", str(now))
        users = DEMO_USERS or {"demo"}
        q = ",".join("?" * len(users))
        for tbl, col in (("sessions", "username"), ("ai_chats", "username"), ("ai_files", "username"), ("ai_actions", "username"),
                         ("webauthn_credentials", "username"), ("user_identities", "username"), ("group_members", "username")):
            try:
                conn.execute("DELETE FROM %s WHERE %s IN (%s)" % (tbl, col, q), list(users))
            except Exception:
                pass
        conn.execute("DELETE FROM users WHERE username IN (%s)" % q, list(users))
        pw = demo_password(conn)
        for u in users:
            conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,lang,ui_theme,auth_source,ai_name) "
                         "VALUES(?,?,?,1,?,?,?,1,'','','local','小泛')",
                         (u, mdb.hash_password(pw), "admin", int(now % 100000) + 1, "演示账号（每天凌晨自动重置）", now))
        if mdb.get_meta(conn, "security") is None:
            mdb.set_meta(conn, "security", json.dumps({"mfa": "optional", "new_device_notify": False}))
        set_branding(conn, pw)
        if licence_text:
            import licensing
            licensing.install(conn, licence_text)
        conn.commit()
        mdb.init_db()                                                     # built-in templates and screens again
        for t in TEMPLATES:
            c = mdb.clean_template(dict(t))
            conn.execute("INSERT OR REPLACE INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) VALUES(?,?,?,?,0,?,?,?)",
                         (c["id"], c["name"], c["descr"], json.dumps(c["items"], ensure_ascii=False), "admin", now - 60 * DAY, now - 60 * DAY))
        for gid, name, parent in GROUPS:
            conn.execute("INSERT INTO groups(id,name,parent_id,note,sort,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                         (gid, name, parent, "", gid * 10, now - 90 * DAY, now - 90 * DAY))
        for i, o in enumerate(OBJECTS):
            conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp,watch,group_id) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", _server_row(o, now)[:8] + ((i + 1) * 10,) + _server_row(o, now)[9:])
        conn.commit()
        log("objects: %d, groups: %d" % (len(OBJECTS), len(GROUPS)))
        seed_history(conn, now)
        seed_sites(conn, now, now)
        seed_events(conn, now)
        conn.commit()
        log("history done")
        seed_security(conn, now)
        seed_oncall(conn, now)
        seed_tickets(conn, now)
        seed_screens(conn, now)
        conn.commit()
    finally:
        conn.close()
    import screens
    screens._CACHE.clear()
    tick(now, first=True)
    log("reset complete")
    return pw


# ------------------------------------------------------------------ live simulation
def objects_now(conn):
    """Seed objects plus anything a visitor added (simulated with a generic profile)."""
    known = {o[0]: o for o in OBJECTS}
    out = []
    for s in mdb.list_servers(conn, enabled_only=True):
        o = known.get(s["id"])
        if o:
            o = (o[0], s["name"], o[2], s.get("group_id") or o[3], o[4], o[5], dict(o[6], watch=mdb.watch_of(s)["services"] or o[6].get("watch", [])))
        else:
            gid = s.get("group_id") or 10
            if gid not in NET:
                gid = 10
            ct = s["conn_type"]
            if ct in ("ssh", "local"):
                o = (s["id"], s["name"], "ssh", gid, "crm", 200 + _seed(s["id"]) % 50, {"watch": mdb.watch_of(s)["services"]})
            elif ct == "windows":
                o = (s["id"], s["name"], "windows", gid, "biz", 200 + _seed(s["id"]) % 50, {"watch": mdb.watch_of(s)["services"]})
            elif ct == "snmp":
                vend = mdb.snmp_of(s).get("vendor") or "cisco"
                o = (s["id"], s["name"], "snmp", gid, {"h3c": "h3c", "huawei": "huawei", "fortinet": "fortinet_branch"}.get(vend, "cisco"), 250, {})
            else:
                tpl = mdb.snmp_of(s).get("template") or ""
                o = (s["id"], s["name"], "device", gid, tpl, 250, {})
        out.append(o)
    return out


def tick(now=None, first=False):
    """One collection cycle: snapshots, website checks, alerts (and tickets)."""
    import alerts
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        tpls = _templates(conn)
        objs = objects_now(conn)
        for o in objs:
            if o[2] == "device" and o[4] not in tpls:
                ok, data, err = True, device_snapshot(o, now, None), None
            else:
                ok, data, err = snapshot_for(conn, o, now, tpls)
            conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)",
                         (now, o[0], 1 if ok else 0, json.dumps(data, ensure_ascii=False, separators=(",", ":")) if data else None, err,
                          mdb.trend_metrics(data) if data else None))
        names = [s[0] for s in SITES]
        for r in conn.execute("SELECT id, name, url, group_id FROM sites WHERE enabled=1").fetchall():
            if r["name"] in names:
                site = SITES[names.index(r["name"])]
            else:
                site = (r["name"], r["url"], r["group_id"] or 10, 250, 120)
            c = list(site_check(site, now, r["id"]))
            prev = conn.execute("SELECT cert_expiry FROM site_checks WHERE site_id=? AND cert_expiry IS NOT NULL ORDER BY ts DESC LIMIT 1",
                                (r["id"],)).fetchone()
            c[5] = prev[0] if prev else now + site[4] * DAY
            conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,?,?,?,?,?)", tuple(c))
        mdb.set_meta(conn, "last_cycle", str(now))
        conn.commit()
    finally:
        conn.close()
    alerts.run_notifications(now)
    _progress_tickets(now, backdate=first)


def _progress_tickets(now, backdate=False):
    """Make alert tickets look handled: the on-duty person picks them up after a few minutes."""
    import tickets
    conn = mdb.connect()
    try:
        tickets.ensure_schema(conn)
        if backdate:                                                  # first cycle after a reset: alerts started earlier
            for r in conn.execute("SELECT server_id, key FROM alert_state").fetchall():
                start = None
                for o, kind, arg, per, dur, off in INCIDENTS:
                    if o == r["server_id"] and per:
                        on, st = active(per, dur, off, now)
                        if on:
                            start = st
                if start:
                    conn.execute("UPDATE alert_state SET since=?, last_notified=? WHERE server_id=? AND key=?", (start, start, r["server_id"], r["key"]))
                    conn.execute("UPDATE alert_events SET ts=? WHERE server_id=? AND key=? AND kind='fire' AND ts=?", (start, r["server_id"], r["key"], now))
                    for t in conn.execute("SELECT id FROM tickets WHERE alert_key=?", ("%s|%s" % (r["server_id"], r["key"]),)).fetchall():
                        conn.execute("UPDATE tickets SET created_at=?, respond_due=?+900, resolve_due=?+28800 WHERE id=?", (start, start, start, t["id"]))
                        conn.execute("UPDATE ticket_events SET ts=? WHERE ticket_id=? AND kind='created'", (start, t["id"]))
            _renumber(conn)
            conn.commit()
        live = {"%s|%s" % (r["server_id"], r["key"]) for r in conn.execute("SELECT server_id, key FROM alert_state")}
        for r in conn.execute("SELECT * FROM tickets WHERE source='alert' AND status='processing' AND updated_at<?", (now - 600,)).fetchall():
            if r["alert_key"] and r["alert_key"] not in live:              # recovered: the engineer confirms and resolves
                tickets.update(conn, r["id"], {"status": "resolved", "resolution": "告警已恢复，已确认业务正常",
                                               "comment": "已确认恢复，后续在问题单中跟进根因"}, r["assignee"] or "system", source="alert", push=False)
        on = [p for p in tickets.list_oncall(conn) if p["now"]]
        for r in conn.execute("SELECT * FROM tickets WHERE source='alert' AND status='new' AND assignee='' AND created_at<?", (now - 240,)).fetchall():
            gid = None
            o = next((x for x in OBJECTS if r["target"] == x[0]), None)
            if o:
                gid = o[3]
            p = next((x for x in on if any(pp[0] == x["name"] and (pp[4] == gid or (gid in (5, 6, 7) and pp[4] in (5, 6, 7))) for pp in PEOPLE)), None) \
                or (on[0] if on else None)
            if not p:
                continue
            tickets.update(conn, r["id"], {"assignee": p["name"], "status": "processing", "comment": "已接单，正在排查（%s）" % p["role"]},
                           p["name"], source="alert", push=False)
    finally:
        conn.close()


def loop():
    """Collector replacement in demo mode."""
    import storage
    print("demo mode: simulated collection every %ds" % INTERVAL, flush=True)
    last = 0
    while True:
        now = time.time()
        if now - last >= INTERVAL:
            last = now - now % INTERVAL
            try:
                tick(int(last))
            except Exception as e:
                print("demo tick error:", type(e).__name__, e, flush=True)
            try:
                storage.run_due()
            except Exception as e:
                print("storage error:", e, flush=True)
        time.sleep(5)
