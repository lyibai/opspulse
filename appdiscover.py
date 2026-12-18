# -*- coding: utf-8 -*-
"""Databases and applications found on a monitored host (1.6.7).

Reads the latest snapshot of a Linux / Windows server (listening ports with their processes, running services,
containers; no extra login) and suggests what could be monitored separately:
  db    a database monitor (built-in template db-<engine>), through this host as the probe when it only listens locally
  svc   watch the systemd service (nginx, apache, php-fpm, tomcat, haproxy ...)
  site  an HTTP(S) website check for a web server listening on 80 / 443
  ctr   watch a running container
Things already monitored are left out.
"""
import re

import dbtemplates
import monitor_db as mdb

# process name (lower case, as ss / Get-NetTCPConnection show it) -> engine id
PROC_DB = {
    "mysqld": "mysql", "mariadbd": "mariadb", "postgres": "postgresql", "postmaster": "postgresql",
    "redis-server": "redis", "redis-serve": "redis", "memcached": "memcached", "mongod": "mongodb", "tnslsnr": "oracle",
    "sqlservr": "sqlserver", "clickhouse-serv": "clickhouse", "clickhouse": "clickhouse", "influxd": "influxdb",
    "prometheus": "prometheus", "taosd": "tdengine", "taosadapter": "tdengine", "dmserver": "dm8", "gaussdb": "opengauss",
    "tidb-server": "tidb", "observer": "oceanbase", "qdrant": "qdrant", "milvus": "milvus", "db2sysc": "db2",
    "beam.smp": "couchbase", "dgraph": "dgraph", "iotdb": "iotdb", "scylla": "scylladb", "gbased": "gbase8a",
    "oninit": "gbase8s",
}
# port -> engine id, when the process name is not visible (ss without root)
PORT_DB = {3306: "mysql", 5432: "postgresql", 6379: "redis", 11211: "memcached", 27017: "mongodb", 1521: "oracle",
           1433: "sqlserver", 9200: "elasticsearch", 8123: "clickhouse", 8086: "influxdb", 9090: "prometheus",
           6041: "tdengine", 5236: "dm8", 4000: "tidb", 2881: "oceanbase", 7474: "neo4j", 6333: "qdrant", 19530: "milvus",
           8091: "couchbase", 9042: "cassandra", 50000: "db2", 9030: "doris", 8030: "doris", 26000: "opengauss",
           8182: "janusgraph", 6667: "iotdb", 9091: "milvus"}
# Java processes: told apart by port
JAVA_PORT_DB = {9200: "elasticsearch", 7474: "neo4j", 9042: "cassandra", 7199: "cassandra", 16010: "hbase",
                10002: "hive", 8182: "janusgraph", 9030: "doris", 8030: "doris", 6667: "iotdb"}
# process -> (service unit, label)
PROC_APP = {"nginx": ("nginx.service", "Nginx"), "httpd": ("httpd.service", "Apache"), "apache2": ("apache2.service", "Apache"),
            "php-fpm": ("php-fpm.service", "PHP-FPM"), "haproxy": ("haproxy.service", "HAProxy"),
            "caddy": ("caddy.service", "Caddy"), "traefik": ("traefik.service", "Traefik"),
            "rabbitmq-server": ("rabbitmq-server.service", "RabbitMQ"), "kafka": ("kafka.service", "Kafka"),
            "tomcat": ("tomcat.service", "Tomcat"), "keepalived": ("keepalived.service", "Keepalived"),
            "varnishd": ("varnish.service", "Varnish"), "squid": ("squid.service", "Squid"),
            "postfix": ("postfix.service", "Postfix"), "dovecot": ("dovecot.service", "Dovecot"),
            "vsftpd": ("vsftpd.service", "vsftpd"), "jenkins": ("jenkins.service", "Jenkins")}
WEB_PROCS = ("nginx", "httpd", "apache2", "caddy", "traefik", "haproxy", "w3wp", "system")
WEB_PORTS = {80: "http", 443: "https", 8000: "http", 8080: "http", 8443: "https", 8888: "http"}
RE_PROC = re.compile(r'\(\("([^"]+)"')


def _port_of(addr):
    m = re.search(r":(\d+)$", str(addr or ""))
    return int(m.group(1)) if m else 0


def _local_only(addr):
    a = str(addr or "")
    return a.startswith("127.") or a.startswith("[::1]") or a.startswith("::1")


def _procname(p):
    m = RE_PROC.search(str(p or ""))
    n = (m.group(1) if m else str(p or "")).strip().lower()
    return n[:-4] if n.endswith(".exe") else n


def suggest(server, data, servers, sites=()):
    """Suggestions for one server from its latest snapshot data."""
    if not data or server.get("conn_type") not in ("ssh", "local", "windows", "agent"):
        return []
    sid, host = server["id"], server["host"] if server.get("conn_type") != "local" else "127.0.0.1"
    watched = mdb.watch_of(server)
    have_db = set()
    if server.get("conn_type") == "agent":                      # 1.7: the agent already reports these databases
        for db in data.get("databases") or []:
            try:
                have_db.add(("127.0.0.1", int(db.get("port") or 0)))
                have_db.add((host, int(db.get("port") or 0)))
            except (TypeError, ValueError):
                continue
    for s in servers:                                           # databases already monitored (direct or via this probe)
        sn = mdb.snmp_of(s) if s.get("conn_type") == "device" else {}
        db = sn.get("db") or {}
        if db.get("engine"):
            have_db.add((s["host"], int(db.get("port") or 0)))
            if sn.get("probe") == sid:
                have_db.add(("127.0.0.1", int(db.get("port") or 0)))
    out, seen = [], set()
    services = [str(x).lower() for x in data.get("services") or []]
    # a port usually has an IPv4 and an IPv6 listener; look at the public one first so a dual-stack database is not
    # reported as local-only just because 127.0.0.1 came first.
    ports = sorted(data.get("ports") or [], key=lambda x: _local_only(x.get("addr")))
    for p in ports:
        port, proc = _port_of(p.get("addr")), _procname(p.get("proc"))
        if not port:
            continue
        app = PROC_APP.get(proc) or (PROC_APP.get("php-fpm") if proc.startswith("php-fpm") else None)
        eng = PROC_DB.get(proc) or (JAVA_PORT_DB.get(port) if proc in ("java", "") else None)
        if proc == "beam.smp" and port not in (8091, 8092, 11210, 11211):
            eng = None                              # Erlang: RabbitMQ, not only Couchbase
        if not eng and not app:                     # docker-proxy / hidden process: fall back to the well-known DB port
            eng = PORT_DB.get(port)
        if proc == "mysqld" and any(x.startswith("mariadb") for x in services):
            eng = "mariadb"
        if eng and dbtemplates.engine(eng) and ("db", eng, port) not in seen:
            e = dbtemplates.engine(eng)
            local = _local_only(p.get("addr"))
            via_probe = local and server.get("conn_type") in ("ssh", "local")
            target = "127.0.0.1" if via_probe else host
            if (target, port) in have_db or (host, port) in have_db:
                continue
            seen.add(("db", eng, port))
            out.append({"kind": "db", "engine": eng, "name": e["name"], "port": port, "local_only": local,
                        "host": target, "probe": sid if (via_probe or e["proto"] == "command") and server.get("conn_type") != "windows" else "",
                        "proc": proc, "text": "%s（端口 %d%s）" % (e["name"], port, "，只监听本机" if local else "")})
            continue
        if app and ("svc", app[0]) not in seen:
            seen.add(("svc", app[0]))
            unit = next((x for x in services if x == app[0] or x.startswith(app[0].split(".")[0])), app[0])
            if unit not in watched["services"] and server.get("conn_type") != "windows":
                out.append({"kind": "svc", "name": unit, "label": app[1], "port": port,
                            "text": "%s 服务（%s）" % (app[1], unit)})
        if (port in WEB_PORTS and proc in WEB_PROCS + ("", "java", "node", "python", "python3", "dotnet")
                and not _local_only(p.get("addr")) and ("site", port) not in seen):
            seen.add(("site", port))
            sch = WEB_PORTS[port]
            web_host = host if port in (80, 443) else "%s:%d" % (host, port)
            url = "%s://%s/" % (sch, web_host)
            if not any(str(x.get("url") or "").rstrip("/") == url.rstrip("/") for x in sites):
                out.append({"kind": "site", "url": url, "port": port, "text": "网站 %s" % url})
    for c in data.get("containers") or []:
        n = str(c.get("name") or "")
        if n and n not in watched["containers"] and mdb.RE_WATCH_CTR.match(n) and len([x for x in out if x["kind"] == "ctr"]) < 10:
            out.append({"kind": "ctr", "name": n, "text": "容器 %s" % n})
    return out
