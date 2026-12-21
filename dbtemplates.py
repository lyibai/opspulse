# -*- coding: utf-8 -*-
"""Built-in database monitoring templates (1.6.7).

Each engine: how to connect (native protocol, HTTP API, or a client command run on the probe), which metrics with which
default thresholds, which metrics are off by default, and a configuration example (monitoring account with the least
privileges, network, notes). The items are ordinary monitoring-template items (monitor_db.clean_template) and are seeded
as built-in templates "db-<engine>" that can be copied and edited like any other template.

Connection kinds
  mysql / pg / redis / memcached   native protocol from the monitoring server or a probe (db_poll.py)
  http                             the engine's HTTP API (Basic / Bearer / Token / API-key header)
  command                          the engine's own client on the probe (usually the database host itself, added as a
                                   monitored Linux server); the password reaches the client through an environment
                                   variable or stdin, never a command line
Placeholders in queries, URLs and commands: {host} {port} {database} {user}. Never the password.
"""
from urllib.parse import quote

NUM = r"^\s*(-?\d+(?:\.\d+)?)\s*$"          # first line that is only a number (CLI output with banners)

CATS = [("rel", "关系型"), ("cn", "国产数据库"), ("kv", "缓存与键值"), ("doc", "文档型"), ("wide", "宽列型"), ("graph", "图数据库"),
        ("search", "搜索引擎"), ("olap", "分析型与数仓"), ("ts", "时序数据库"), ("vector", "向量数据库")]


# ------------------------------------------------------------------ item helpers
def _it(key, name, proto, t="gauge", unit="", warn=None, crit=None, cmp_=">", scale=1.0, **kw):
    x = {"key": key, "name": name, "proto": proto, "table": False, "type": t, "unit": unit}
    if t in ("gauge", "counter"):
        x.update(scale=scale, cmp=cmp_, warn=warn, crit=crit)
    x.update(kw)
    return x


def Q(key, name, query, parse="value", expr="", **kw):                 # SQL over the native protocol
    return _it(key, name, "sql", query=query, parse=parse, expr=expr, **kw)


def ST(key, name, query, parse="value", expr="", ok=("1",), level="warn", mp=None, proto="sql"):
    return {"key": key, "name": name, "proto": proto, "table": False, "type": "status", "unit": "", "query": query, "parse": parse,
            "expr": expr, "map": mp or {}, "ok": list(ok), "level": level}


def R(key, name, field, **kw):                                         # Redis INFO field
    return _it(key, name, "redis", query="INFO", parse="kv", expr=field, **kw)


def MC(key, name, field, **kw):                                        # Memcached stats field
    return _it(key, name, "memcached", query="stats", parse="kv", expr=field, **kw)


def H(key, name, path, parse="json", expr="", body="", hdr="", **kw):  # HTTP API
    x = _it(key, name, "http", path=path, parse=parse, verify=True, **kw)
    if expr:
        x["expr"] = expr
    if body:
        x["body"] = body
    if hdr:
        x["hdr"] = hdr
    return x


def HS(key, name, path, expr="", ok=("200",), level="crit", mp=None, parse="status", body="", hdr=""):
    x = {"key": key, "name": name, "proto": "http", "table": False, "type": "status", "unit": "", "path": path, "parse": parse,
         "verify": True, "map": mp or ({"200": "正常"} if parse == "status" else {}), "ok": list(ok), "level": level}
    if expr:
        x["expr"] = expr
    if body:
        x["body"] = body
    if hdr:
        x["hdr"] = hdr
    return x


def C(key, name, cmd, parse="regex", expr=NUM, timeout=30, **kw):      # client command on the probe
    return _it(key, name, "command", cmd=cmd, parse=parse, expr=expr, timeout=timeout, **kw)


def CS(key, name, cmd, ok, parse="text", expr="", level="crit", mp=None, timeout=30):
    x = {"key": key, "name": name, "proto": "command", "table": False, "type": "status", "unit": "", "cmd": cmd, "parse": parse,
         "timeout": timeout, "map": mp or {}, "ok": list(ok), "level": level}
    if expr:
        x["expr"] = expr
    return x


UP = {"key": "up", "name": "连接状态", "proto": "meta", "table": False, "type": "status", "unit": "", "query": "", "parse": "meta",
      "expr": "up", "map": {"1": "正常"}, "ok": ["1"], "level": "crit"}
CONN_MS = _it("conn_ms", "连接耗时", "meta", unit="ms", warn=500, crit=2000, query="", parse="meta", expr="conn_ms")
VERSION = {"key": "version", "name": "版本", "proto": "meta", "table": False, "type": "text", "unit": "", "query": "", "parse": "meta",
           "expr": "version"}
NATIVE = [UP, CONN_MS, VERSION]


def ch(sql):                                                           # ClickHouse HTTP query path
    return "/?query=" + quote(sql, safe="")


def prom_q(q):                                                         # Prometheus instant query path
    return "/api/v1/query?query=" + quote(q, safe="")


# ------------------------------------------------------------------ command builders (password never on a command line)
def sqlplus(q):
    return ("printf 'set heading off feedback off pagesize 0 verify off\\nconnect %s/\"%s\"@//{host}:{port}/{database}\\n%s\\nexit\\n' "
            "\"$MON_USER\" \"$MON_PASSWORD\" \"" + q + ";\" | sqlplus -s /nolog")


def disql(q):
    return ("printf 'conn %s/\"%s\"@{host}:{port}\\nset heading off\\nset feedback off\\nset timing off\\n%s\\nexit\\n' "
            "\"$MON_USER\" \"$MON_PASSWORD\" \"" + q + ";\" | disql /nolog")


def sqlcmd(q):
    return ('SQLCMDPASSWORD="$MON_PASSWORD" sqlcmd -S {host},{port} -U "$MON_USER" -C -h -1 -W -b -Q "SET NOCOUNT ON; ' + q + '"')


def db2(q):
    return "su - {user} -c 'db2 connect to {database} >/dev/null && db2 -x \"" + q + "\"; db2 terminate >/dev/null'"


def dbaccess(q):
    return "su - {user} -c 'echo \"" + q + "\" | dbaccess sysmaster - 2>/dev/null'"


MONGO_CONN = ('const d=connect("mongodb://"+encodeURIComponent(process.env.MON_USER)+":"+encodeURIComponent(process.env.MON_PASSWORD)'
              '+"@{host}:{port}/admin");')


def mongosh(js):
    return "mongosh --quiet --nodb --eval '" + MONGO_CONN + js + "'"


MONGO_STAT = mongosh("const s=d.serverStatus();print(JSON.stringify({c:s.connections.current,a:s.connections.available,"
                     "q:Number(s.opcounters.query),i:Number(s.opcounters.insert),u:Number(s.opcounters.update),"
                     "x:Number(s.opcounters.delete),r:s.mem.resident,t:s.uptime}))")


def nodetool(sub, awk):
    return "nodetool -h {host} -p {port} " + sub + " | awk " + awk


def cw(metric, stat="Sum", period=300, extra=""):
    """AWS CloudWatch (DynamoDB) over the AWS CLI on the probe."""
    return ("aws cloudwatch get-metric-statistics --namespace AWS/DynamoDB --metric-name %s --dimensions Name=TableName,Value={database}%s "
            "--start-time $(date -u -d '-%d sec' +%%FT%%TZ) --end-time $(date -u +%%FT%%TZ) --period %d --statistics %s "
            "--query 'Datapoints[0].%s' --output text | sed 's/None/0/'" % (metric, extra, period, period, stat, stat))


def bq(sql):
    return "bq query --nouse_legacy_sql --format=csv --quiet '" + sql + "'"


def gmon(metric, aligner="ALIGN_SUM"):
    """Google Cloud Monitoring (Firestore) with gcloud's token on the probe."""
    flt = quote('metric.type="firestore.googleapis.com/%s"' % metric, safe="")
    return ('curl -s -H "Authorization: Bearer $(gcloud auth print-access-token)" "https://monitoring.googleapis.com/v3/projects/{database}/timeSeries'
            '?filter=%s&interval.startTime=$(date -u -d -10min +%%FT%%TZ)&interval.endTime=$(date -u +%%FT%%TZ)'
            '&aggregation.alignmentPeriod=600s&aggregation.perSeriesAligner=%s&aggregation.crossSeriesReducer=REDUCE_SUM"' % (flt, aligner))


# ------------------------------------------------------------------ shared item sets
def mysql_items(extra=(), status=True):
    base = list(NATIVE)
    if status:
        base += [Q("threads", "当前连接数", "SHOW GLOBAL STATUS", "kv", "Threads_connected", warn=300, crit=800),
                 Q("running", "活跃线程", "SHOW GLOBAL STATUS", "kv", "Threads_running", warn=30, crit=80),
                 Q("max_used", "历史最大连接", "SHOW GLOBAL STATUS", "kv", "Max_used_connections"),
                 Q("max_conn", "最大连接数设置", "SHOW VARIABLES LIKE 'max_connections'", "kv", "max_connections"),
                 Q("qps", "每秒查询（QPS）", "SHOW GLOBAL STATUS", "kv", "Questions", t="counter", unit="次/秒"),
                 Q("tps", "每秒提交（TPS）", "SHOW GLOBAL STATUS", "kv", "Com_commit", t="counter", unit="次/秒"),
                 Q("slow", "慢查询", "SHOW GLOBAL STATUS", "kv", "Slow_queries", t="counter", unit="次/分", scale=60, warn=5, crit=30),
                 Q("aborted", "失败连接", "SHOW GLOBAL STATUS", "kv", "Aborted_connects", t="counter", unit="次/分", scale=60, warn=10, crit=60),
                 Q("rx", "接收流量", "SHOW GLOBAL STATUS", "kv", "Bytes_received", t="counter", unit="KB/s", scale=1 / 1024.0),
                 Q("tx", "发送流量", "SHOW GLOBAL STATUS", "kv", "Bytes_sent", t="counter", unit="KB/s", scale=1 / 1024.0),
                 Q("disk_reads", "缓冲池未命中读盘", "SHOW GLOBAL STATUS", "kv", "Innodb_buffer_pool_reads", t="counter", unit="次/秒"),
                 Q("lock_waits", "行锁等待", "SHOW GLOBAL STATUS", "kv", "Innodb_row_lock_waits", t="counter", unit="次/分", scale=60, warn=30, crit=300),
                 Q("lock_cur", "当前锁等待", "SHOW GLOBAL STATUS", "kv", "Innodb_row_lock_current_waits", warn=5, crit=20),
                 Q("long_tx", "最长事务", "SELECT COALESCE(MAX(TIMESTAMPDIFF(SECOND, trx_started, NOW())), 0) FROM information_schema.innodb_trx",
                   unit="秒", warn=300, crit=1800),
                 Q("uptime", "运行时长", "SHOW GLOBAL STATUS", "kv", "Uptime", unit="天", scale=1 / 86400.0, warn=0.01, cmp_="<")]
    return base + list(extra)


# 2.51: 死锁计数。MySQL 5.7+ 在 INNODB_METRICS 的 lock_deadlocks（默认开启）；MariaDB 在全局状态 Innodb_deadlocks。
MYSQL_DEADLOCK = Q("deadlocks", "死锁", "SELECT COUNT FROM information_schema.INNODB_METRICS WHERE NAME='lock_deadlocks'",
                   t="counter", unit="次/分", scale=60, warn=0.1, crit=1)
MARIA_DEADLOCK = Q("deadlocks", "死锁", "SHOW GLOBAL STATUS", "kv", "Innodb_deadlocks", t="counter", unit="次/分", scale=60, warn=0.1, crit=1)
# 2.51: 新增指标。MySQL / MariaDB 已有的监控对象升级后自动勾选（AUTO_ON）；经代理接入的 TDSQL / GoldenDB 默认不勾选
# （代理可能不转发这些视图），需要时在监控对象里手动勾选。
MYSQL_NEW = ["lock_cur", "long_tx", "deadlocks"]
MYSQL_REPL = [Q("repl_lag", "复制延迟", "SHOW SLAVE STATUS", "value", "Seconds_Behind_Master", unit="秒", warn=30, crit=300),
              ST("repl_io", "复制 IO 线程", "SHOW SLAVE STATUS", "value", "Slave_IO_Running", ok=("Yes",), level="crit"),
              ST("repl_sql", "复制 SQL 线程", "SHOW SLAVE STATUS", "value", "Slave_SQL_Running", ok=("Yes",), level="crit")]
MYSQL_OFF = ["max_used", "max_conn", "rx", "tx", "disk_reads", "repl_lag", "repl_io", "repl_sql"]
MYSQL_OFF_251 = [k for k in MYSQL_OFF if k != "max_conn"]       # MySQL / MariaDB 默认勾选最大连接数（连接数用满预测）
MYSQL_EX = """-- 1) 在数据库上创建只读监控账号（只需进程与复制状态权限，不能读业务数据）
CREATE USER 'monitor'@'监控服务器或探针IP' IDENTIFIED BY '强密码';
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'monitor'@'监控服务器或探针IP';
-- MySQL 8：默认 caching_sha2_password 可直接使用（无 TLS 时会用服务器公钥加密密码）
-- 2) 防火墙放行监控服务器（或探针）到数据库端口
-- 3) 在此页选择“{name}”，填写地址、端口、账号与密码，点“测试连接”；
--    复制延迟等指标在从库上勾选即可（主库没有复制状态）。"""

PG_ITEMS = NATIVE + [
    Q("conns", "当前连接数", "SELECT count(*) FROM pg_stat_activity", warn=300, crit=800),
    Q("conn_pct", "连接使用率", "SELECT round(100.0*count(*)/current_setting('max_connections')::int, 2) FROM pg_stat_activity",
      unit="%", warn=80, crit=90),
    Q("active", "执行中的会话", "SELECT count(*) FROM pg_stat_activity WHERE state='active'", warn=50, crit=150),
    Q("idle_tx", "事务中空闲", "SELECT count(*) FROM pg_stat_activity WHERE state LIKE 'idle in transaction%'", warn=10, crit=50),
    Q("long_tx", "最长事务", "SELECT COALESCE(round(EXTRACT(EPOCH FROM max(now()-xact_start))::numeric, 0), 0) FROM pg_stat_activity "
      "WHERE state<>'idle' AND xact_start IS NOT NULL", unit="秒", warn=300, crit=1800),
    Q("waiting", "锁等待", "SELECT count(*) FROM pg_locks WHERE NOT granted", warn=10, crit=50),
    Q("tps", "每秒事务（TPS）", "SELECT sum(xact_commit+xact_rollback) FROM pg_stat_database", t="counter", unit="次/秒"),
    Q("rollback", "回滚", "SELECT sum(xact_rollback) FROM pg_stat_database", t="counter", unit="次/分", scale=60, warn=30, crit=300),
    Q("hit", "缓存命中率", "SELECT COALESCE(round(100.0*sum(blks_hit)/nullif(sum(blks_hit)+sum(blks_read), 0), 2), 100) FROM pg_stat_database",
      unit="%", warn=95, crit=90, cmp_="<"),
    Q("deadlocks", "死锁", "SELECT sum(deadlocks) FROM pg_stat_database", t="counter", unit="次/分", scale=60, warn=0.1, crit=1),
    Q("size", "当前库大小", "SELECT round(pg_database_size(current_database())/1048576.0, 1)", unit="MB"),
    Q("replicas", "流复制从库数", "SELECT count(*) FROM pg_stat_replication"),
    Q("repl_lag", "复制延迟（从库）", "SELECT COALESCE(round(EXTRACT(EPOCH FROM now()-pg_last_xact_replay_timestamp())::numeric, 0), 0)",
      unit="秒", warn=60, crit=600)]
PG_OFF = ["size", "replicas", "repl_lag"]
PG_EX = """-- 1) 创建监控账号（pg_monitor 角色只能读统计视图，不能读业务表）
CREATE ROLE monitor LOGIN PASSWORD '强密码';
GRANT pg_monitor TO monitor;          -- PostgreSQL 10+；9.x 用超级用户只读视图或 pg_stat_statements 授权
-- 2) pg_hba.conf 为监控服务器（或探针）IP 允许 scram-sha-256 或 md5：
--    host  postgres  monitor  10.0.0.5/32  scram-sha-256
--    然后 SELECT pg_reload_conf();
-- 3) 在此页选择“{name}”，库名填 postgres（或任一可连接的库），点“测试连接”。"""


# ------------------------------------------------------------------ the catalogue
ENGINES = [
    # ---------------- relational
    {"id": "mysql", "name": "MySQL", "cat": "rel", "proto": "mysql", "port": 3306, "items": mysql_items([MYSQL_DEADLOCK] + MYSQL_REPL),
     "off": MYSQL_OFF_251, "example": MYSQL_EX},
    {"id": "mariadb", "name": "MariaDB", "cat": "rel", "proto": "mysql", "port": 3306,
     "items": mysql_items([MARIA_DEADLOCK] + MYSQL_REPL + [Q("galera_size", "Galera 集群节点数", "SHOW GLOBAL STATUS", "kv", "wsrep_cluster_size", warn=2, crit=1, cmp_="<"),
                                        ST("galera_state", "Galera 节点状态", "SHOW GLOBAL STATUS", "kv", "wsrep_local_state_comment",
                                           ok=("Synced",), level="crit")]),
     "off": MYSQL_OFF_251 + ["galera_size", "galera_state"], "example": MYSQL_EX},
    {"id": "postgresql", "name": "PostgreSQL", "cat": "rel", "proto": "pg", "port": 5432, "db_hint": "postgres",
     "items": PG_ITEMS, "off": PG_OFF, "example": PG_EX},
    {"id": "oracle", "name": "Oracle", "cat": "rel", "proto": "command", "port": 1521, "db_label": "服务名", "db_hint": "ORCLPDB1",
     "items": [CS("status", "实例状态", sqlplus("SELECT status FROM v\\$instance"), ok=("OPEN",), parse="regex", expr=r"^\s*(OPEN|MOUNTED|STARTED)\s*$",
                  mp={"OPEN": "打开"}),
               C("sessions", "会话数", sqlplus("SELECT COUNT(*) FROM v\\$session")),
               C("sess_pct", "会话使用率", sqlplus("SELECT ROUND(COUNT(*)*100/(SELECT value FROM v\\$parameter WHERE name='sessions'),2) FROM v\\$session"),
                 unit="%", warn=80, crit=90),
               C("active", "活跃用户会话", sqlplus("SELECT COUNT(*) FROM v\\$session WHERE status='ACTIVE' AND type='USER'"), warn=50, crit=150),
               C("blocked", "被阻塞会话", sqlplus("SELECT COUNT(*) FROM v\\$session WHERE blocking_session IS NOT NULL"), warn=1, crit=10),
               C("tbs_pct", "表空间最大使用率", sqlplus("SELECT ROUND(MAX(used_percent),2) FROM dba_tablespace_usage_metrics"),
                 unit="%", warn=85, crit=95),
               C("invalid", "失效对象", sqlplus("SELECT COUNT(*) FROM dba_objects WHERE status='INVALID'"), warn=1),
               C("arch_err", "归档目的地错误", sqlplus("SELECT COUNT(*) FROM v\\$archive_dest WHERE status='ERROR'"), warn=1, crit=1),
               C("dg_lag", "Data Guard 应用延迟", sqlplus("SELECT NVL(MAX(EXTRACT(DAY FROM TO_DSINTERVAL(value))*86400+EXTRACT(HOUR FROM "
                                                            "TO_DSINTERVAL(value))*3600+EXTRACT(MINUTE FROM TO_DSINTERVAL(value))*60+EXTRACT(SECOND FROM "
                                                            "TO_DSINTERVAL(value))),0) FROM v\\$dataguard_stats WHERE name='apply lag'"),
                 unit="秒", warn=60, crit=600)],
     "off": ["invalid", "arch_err", "dg_lag"],
     "example": """-- 1) 创建只读监控账号（只授予字典视图读取权限）
CREATE USER monitor IDENTIFIED BY "强密码";
GRANT CREATE SESSION, SELECT_CATALOG_ROLE TO monitor;     -- 或单独 GRANT SELECT ON v_$session 等
-- 2) 探针：把装有 Oracle 客户端（sqlplus / Instant Client）的 Linux 主机加入监控，作为此对象的“探针”；
--    探针上 sqlplus 需在 PATH 中（可在 /etc/profile.d/ 设置 ORACLE_HOME、PATH、LD_LIBRARY_PATH）。
-- 3) 地址填监听地址，端口 1521，“服务名”填 PDB / 服务名（如 ORCLPDB1）。
--    密码通过环境变量和标准输入交给 sqlplus，不会出现在任何命令行里。"""},
    {"id": "sqlserver", "name": "SQL Server", "cat": "rel", "proto": "command", "port": 1433,
     "items": [C("conns", "用户连接数", sqlcmd("SELECT cntr_value FROM sys.dm_os_performance_counters WHERE counter_name='User Connections'"),
                 warn=500, crit=1500),
               C("batch", "每秒批处理请求", sqlcmd("SELECT cntr_value FROM sys.dm_os_performance_counters WHERE counter_name='Batch Requests/sec'"),
                 t="counter", unit="次/秒"),
               C("blocked", "被阻塞请求", sqlcmd("SELECT COUNT(*) FROM sys.dm_exec_requests WHERE blocking_session_id<>0"), warn=1, crit=10),
               C("deadlocks", "死锁", sqlcmd("SELECT cntr_value FROM sys.dm_os_performance_counters WHERE counter_name='Number of Deadlocks/sec' "
                                             "AND instance_name='_Total'"), t="counter", unit="次/分", scale=60, warn=0.1, crit=1),
               C("ple", "页面预期寿命", sqlcmd("SELECT TOP 1 cntr_value FROM sys.dm_os_performance_counters WHERE counter_name='Page life expectancy'"),
                 unit="秒", warn=300, crit=60, cmp_="<"),
               C("hit", "缓冲区命中率", sqlcmd("SELECT CAST(a.cntr_value*100.0/NULLIF(b.cntr_value,0) AS DECIMAL(6,2)) FROM sys.dm_os_performance_counters a "
                                             "JOIN sys.dm_os_performance_counters b ON a.object_name=b.object_name WHERE a.counter_name='Buffer cache hit ratio' "
                                             "AND b.counter_name='Buffer cache hit ratio base'"), unit="%", warn=95, crit=90, cmp_="<"),
               C("offline", "非在线数据库", sqlcmd("SELECT COUNT(*) FROM sys.databases WHERE state_desc<>'ONLINE'"), warn=1, crit=1),
               C("log_pct", "事务日志最大使用率", sqlcmd("SELECT MAX(cntr_value) FROM sys.dm_os_performance_counters WHERE counter_name='Percent Log Used'"),
                 unit="%", warn=80, crit=90),
               C("ag_bad", "可用性组副本异常", sqlcmd("SELECT COUNT(*) FROM sys.dm_hadr_availability_replica_states WHERE synchronization_health<>2"),
                 warn=1, crit=1)],
     "off": ["ag_bad"],
     "example": """-- 1) 创建只读监控登录（VIEW SERVER STATE 只能看运行状态，不能读业务数据）
CREATE LOGIN monitor WITH PASSWORD = '强密码', CHECK_POLICY = ON;
GRANT VIEW SERVER STATE TO monitor;
GRANT VIEW ANY DEFINITION TO monitor;
-- 2) 探针：一台装有 sqlcmd（mssql-tools18）的 Linux 主机，加入监控后设为此对象的探针；
--    密码通过 SQLCMDPASSWORD 环境变量传给 sqlcmd，不出现在命令行里。
-- 3) 防火墙放行探针到 1433；命名实例请填实际 TCP 端口。"""},
    {"id": "sqlite", "name": "SQLite", "cat": "rel", "proto": "command", "port": 0, "db_label": "数据库文件路径",
     "db_hint": "/var/lib/app/data.db", "no_user": True,
     "items": [CS("check", "完整性快速检查", "sqlite3 -readonly {database} 'PRAGMA quick_check;' | head -1", ok=("ok",), mp={"ok": "正常"}),
               C("size", "文件大小", "stat -c %s {database}", parse="number", expr="", unit="MB", scale=1 / 1048576.0),
               C("wal", "WAL 文件大小", "stat -c %s {database}-wal 2>/dev/null || echo 0", parse="number", expr="", unit="MB",
                 scale=1 / 1048576.0, warn=512, crit=2048),
               C("free_pct", "空闲页比例", "sqlite3 -readonly {database} 'SELECT round(100.0*(SELECT freelist_count FROM pragma_freelist_count)"
                 "/(SELECT page_count FROM pragma_page_count),2);'", unit="%", warn=30),
               C("age", "距最后写入", "echo $(( $(date +%s) - $(stat -c %Y {database}) ))", parse="number", expr="", unit="分钟",
                 scale=1 / 60.0)],
     "off": ["free_pct", "age"],
     "example": """# SQLite 是一个文件，在文件所在的主机上检查：
# 1) 把这台 Linux 主机加入监控（SSH），在此对象中把它设为“探针”；地址填该主机地址即可。
# 2) 主机上安装 sqlite3 命令行（apt install sqlite3 / yum install sqlite），监控账号要能读这个文件。
# 3) “数据库文件路径”填绝对路径；检查以只读方式打开，不会锁库或写入。
# “距最后写入”可用来发现应用停止写入（例如采集程序挂了）。"""},
    {"id": "db2", "name": "IBM Db2", "cat": "rel", "proto": "command", "port": 50000, "user_label": "实例用户（操作系统）",
     "user_hint": "db2inst1", "db_label": "数据库名", "db_hint": "SAMPLE", "no_password": True,
     "items": [C("apps", "应用连接数", db2("SELECT COUNT(*) FROM SYSIBMADM.APPLICATIONS"), warn=500, crit=1500),
               C("lock_waits", "锁等待", db2("SELECT SUM(LOCK_WAITS) FROM TABLE(MON_GET_DATABASE(-2))"), t="counter", unit="次/分", scale=60,
                 warn=30, crit=300),
               C("deadlocks", "死锁", db2("SELECT SUM(DEADLOCKS) FROM TABLE(MON_GET_DATABASE(-2))"), t="counter", unit="次/分", scale=60,
                 warn=0.1, crit=1),
               C("tbs_pct", "表空间最大使用率", db2("SELECT MAX(TBSP_UTILIZATION_PERCENT) FROM SYSIBMADM.TBSP_UTILIZATION"), unit="%", warn=85, crit=95),
               C("log_pct", "日志使用率", db2("SELECT MAX(LOG_UTILIZATION_PERCENT) FROM SYSIBMADM.LOG_UTILIZATION"), unit="%", warn=70, crit=90),
               C("hit", "缓冲池命中率", db2("SELECT MIN(DATA_HIT_RATIO_PERCENT) FROM SYSIBMADM.BP_HITRATIO"), unit="%", warn=95, crit=90, cmp_="<")],
     "off": [],
     "example": """# Db2 用实例用户的操作系统认证，不需要数据库密码：
# 1) 把 Db2 服务器（Linux）加入监控（SSH，监控账号为 root 或可 su 到实例用户），并设为此对象的“探针”。
# 2) “实例用户”填 db2inst1 之类，“数据库名”填要监控的库。
# 3) 需要 Db2 9.7+（MON_GET_DATABASE 需 10.5+）；如只想给只读权限，可给实例用户授予 SYSMON 权限组。"""},
    # ---------------- domestic
    {"id": "tidb", "name": "TiDB", "cat": "cn", "proto": "mysql", "port": 4000,
     "items": NATIVE + [Q("conns", "当前连接数", "SELECT COUNT(*) FROM information_schema.processlist", warn=500, crit=1500),
                        Q("tikv_up", "TiKV 在线节点", "SELECT COUNT(*) FROM information_schema.tikv_store_status WHERE store_state_name='Up'"),
                        Q("tikv_down", "TiKV 异常节点", "SELECT COUNT(*) FROM information_schema.tikv_store_status WHERE store_state_name<>'Up'",
                          warn=1, crit=1),
                        Q("tidb_nodes", "集群组件数", "SELECT COUNT(*) FROM information_schema.cluster_info"),
                        Q("tikv_cap", "TiKV 最大容量使用率", "SELECT ROUND(MAX(100-100*available/NULLIF(capacity,0)),2) FROM "
                          "(SELECT CAST(REPLACE(REPLACE(available,'GiB',''),'TiB','') AS DECIMAL(20,4)) available, "
                          "CAST(REPLACE(REPLACE(capacity,'GiB',''),'TiB','') AS DECIMAL(20,4)) capacity FROM information_schema.tikv_store_status) t",
                          unit="%", warn=80, crit=90),
                        Q("regions", "Region 数", "SELECT SUM(region_count) FROM information_schema.tikv_store_status"),
                        Q("slow", "最近 1 小时慢查询", "SELECT COUNT(*) FROM information_schema.cluster_slow_query WHERE time > NOW() - INTERVAL 1 HOUR",
                          warn=50, crit=500)],
     "off": ["regions", "tikv_cap", "slow"],
     "example": """-- 1) 创建监控账号（PROCESS 读进程列表，information_schema 状态表默认可读）
CREATE USER 'monitor'@'%' IDENTIFIED BY '强密码';
GRANT PROCESS ON *.* TO 'monitor'@'%';
-- 2) 地址填任一 TiDB Server（或负载均衡）地址，端口 4000。
-- 3) PD / TiKV 的详细指标仍建议看 TiDB Dashboard / Grafana；这里给出集群可用性与容量的关键项。"""},
    {"id": "oceanbase", "name": "OceanBase（MySQL 模式）", "cat": "cn", "proto": "mysql", "port": 2881, "user_hint": "monitor@sys",
     "items": NATIVE + [Q("conns", "当前连接数", "SELECT COUNT(*) FROM information_schema.processlist", warn=500, crit=1500),
                        Q("active", "执行中的会话", "SELECT COUNT(*) FROM information_schema.processlist WHERE command<>'Sleep'", warn=100, crit=300),
                        Q("servers_bad", "非 ACTIVE 节点", "SELECT COUNT(*) FROM oceanbase.DBA_OB_SERVERS WHERE STATUS<>'ACTIVE'", warn=1, crit=1),
                        Q("servers", "OBServer 节点数", "SELECT COUNT(*) FROM oceanbase.DBA_OB_SERVERS"),
                        Q("disk_pct", "数据盘最大使用率", "SELECT ROUND(MAX(100*DATA_DISK_IN_USE/NULLIF(DATA_DISK_CAPACITY,0)),2) FROM oceanbase.GV$OB_SERVERS",
                          unit="%", warn=80, crit=90),
                        Q("mem_pct", "内存最大使用率", "SELECT ROUND(MAX(100*MEM_ASSIGNED/NULLIF(MEM_CAPACITY,0)),2) FROM oceanbase.GV$OB_SERVERS",
                          unit="%", warn=85, crit=95)],
     "off": ["servers", "mem_pct"],
     "example": """-- 适用 OceanBase 4.x。集群状态视图在 sys 租户中：
-- 1) 用 root@sys 登录后创建只读账号：
CREATE USER monitor IDENTIFIED BY '强密码';
GRANT SELECT ON oceanbase.* TO monitor;
-- 2) 账号填 monitor@sys（经 OBProxy 时填 monitor@sys#集群名，端口 2883）；直连 OBServer 用 2881。
-- 3) 业务租户的连接数，可再加一个对象，用 用户@业务租户 只勾选“当前连接数”。"""},
    {"id": "tdsql", "name": "TDSQL（MySQL 版）", "cat": "cn", "proto": "mysql", "port": 3306,
     "items": mysql_items([MYSQL_DEADLOCK]), "off": MYSQL_OFF + MYSQL_NEW,
     "example": MYSQL_EX + "\n-- TDSQL 通过网关（Proxy）接入时，地址与端口填网关的；分片的详细状态请在赤兔管理台查看。"},
    {"id": "goldendb", "name": "GoldenDB", "cat": "cn", "proto": "mysql", "port": 3306,
     "items": mysql_items([MYSQL_DEADLOCK]), "off": MYSQL_OFF + MYSQL_NEW,
     "example": MYSQL_EX + "\n-- GoldenDB 通过计算节点（DBProxy）接入，地址与端口填计算节点的；数据节点主备状态请在管理平台查看。"},
    {"id": "opengauss", "name": "GaussDB / openGauss", "cat": "cn", "proto": "pg", "port": 5432, "db_hint": "postgres",
     "items": [x for x in PG_ITEMS if x["key"] not in ("repl_lag",)], "off": ["size", "replicas"],
     "example": """-- openGauss / GaussDB 兼容 PostgreSQL 协议。默认的 sha256 认证本平台不支持，请为监控账号使用 md5：
-- 1) postgresql.conf：password_encryption_type = 1（同时生成 md5 和 sha256）后重设密码
CREATE USER monitor PASSWORD '强密码';
GRANT gs_role_read_all_stats TO monitor;   -- 或 monadmin，按版本选择只读监控角色
-- 2) pg_hba.conf：host all monitor 监控服务器IP/32 md5   然后 gs_ctl reload
-- 3) GaussDB（华为云）端口常为 8000；地址填主节点或负载均衡。"""},
    {"id": "dm8", "name": "达梦 DM8", "cat": "cn", "proto": "command", "port": 5236, "user_hint": "MONITOR",
     "items": [CS("status", "实例状态", disql("select status\\$ from v\\$instance"), ok=("OPEN",), parse="regex", expr=r"^\s*(OPEN|MOUNT|SUSPEND)\s*$",
                  mp={"OPEN": "打开"}),
               C("sessions", "会话数", disql("select count(*) from v\\$sessions"), warn=500, crit=1500),
               C("sess_pct", "会话使用率", disql("select round(count(*)*100.0/(select para_value from v\\$dm_ini where para_name='MAX_SESSIONS'),2) "
                                                "from v\\$sessions"), unit="%", warn=80, crit=90),
               C("active", "活跃会话", disql("select count(*) from v\\$sessions where state='ACTIVE'"), warn=50, crit=150),
               C("blocked", "锁等待", disql("select count(*) from v\\$lock where blocked=1"), warn=1, crit=10),
               C("tbs_pct", "表空间最大使用率", disql("select round(max(100-f.fr*100.0/d.tt),2) from (select tablespace_name tn, sum(bytes) tt from "
                                                    "dba_data_files group by tablespace_name) d, (select tablespace_name tn, sum(bytes) fr from "
                                                    "dba_free_space group by tablespace_name) f where d.tn=f.tn"), unit="%", warn=85, crit=95)],
     "off": [],
     "example": """-- 1) 创建只读监控用户（达梦）
CREATE USER MONITOR IDENTIFIED BY "强密码";
GRANT VTI, SELECT ANY DICTIONARY TO MONITOR;
-- 2) 探针：一台装有达梦客户端 disql 的 Linux 主机（可以就是数据库服务器），加入监控后设为此对象的探针；
--    disql 需在 PATH 中（如 /home/dmdba/dmdbms/bin），密码经标准输入交给 disql，不出现在命令行里。
-- 3) 地址与端口填实例的（默认 5236）。密码请避免使用双引号。"""},
    {"id": "gbase8a", "name": "南大通用 GBase 8a", "cat": "cn", "proto": "mysql", "port": 5258,
     "items": NATIVE + [Q("threads", "当前连接数", "SHOW STATUS", "kv", "Threads_connected", warn=300, crit=800),
                        Q("running", "活跃线程", "SHOW STATUS", "kv", "Threads_running", warn=30, crit=80),
                        Q("qps", "每秒查询", "SHOW STATUS", "kv", "Questions", t="counter", unit="次/秒"),
                        Q("uptime", "运行时长", "SHOW STATUS", "kv", "Uptime", unit="天", scale=1 / 86400.0)],
     "off": [],
     "example": """-- GBase 8a MPP 兼容 MySQL 协议（默认端口 5258）：
CREATE USER monitor IDENTIFIED BY '强密码';
GRANT PROCESS ON *.* TO monitor;
-- 地址填任一 gcluster 节点（或负载均衡）；集群节点状态（gcadmin）可在节点上用命令方式补充。"""},
    {"id": "gbase8s", "name": "南大通用 GBase 8s", "cat": "cn", "proto": "command", "port": 9088, "user_label": "实例用户（操作系统）",
     "user_hint": "gbasedbt", "no_password": True,
     "items": [CS("mode", "实例模式", "su - {user} -c 'onstat -' 2>/dev/null", ok=("On-Line",), parse="regex", expr=r"--\s*(On-Line|Quiescent|"
                  r"Single-User|Fast Recovery|Read-Only|Off-Line)[^-]*--", mp={"On-Line": "在线"}),
               C("sessions", "会话数", dbaccess("select count(*) from syssessions"), warn=500, crit=1500),
               C("lock_waits", "锁等待会话", dbaccess("select count(*) from syssessions where is_wlock=1"), warn=1, crit=10),
               C("chk_down", "离线 chunk", dbaccess("select count(*) from syschunks where is_offline=1"), warn=1, crit=1)],
     "off": [],
     "example": """# GBase 8s（兼容 Informix）用实例用户的操作系统认证：
# 1) 把数据库服务器加入监控（SSH，监控账号为 root 或可 su 到实例用户），设为此对象的“探针”。
# 2) “实例用户”填 gbasedbt（其 profile 中需已设置 GBASEDBTDIR / GBASEDBTSERVER / PATH）。
# 3) 只读取 sysmaster 系统库与 onstat 输出，不访问业务库。"""},
    # ---------------- cache / key-value
    {"id": "redis", "name": "Redis（缓存 / Session / 排行榜）", "cat": "kv", "proto": "redis", "port": 6379, "user_label": "ACL 用户（可留空）",
     "items": NATIVE + [R("clients", "客户端连接", "connected_clients", warn=2000, crit=8000),
                        R("blocked", "阻塞客户端", "blocked_clients", warn=10, crit=100),
                        R("mem", "已用内存", "used_memory", unit="MB", scale=1 / 1048576.0),
                        R("mem_pct", "内存使用率（maxmemory）", "mem_pct", unit="%", warn=80, crit=90),
                        R("frag", "内存碎片率", "mem_fragmentation_ratio", warn=1.5, crit=3),
                        R("ops", "每秒命令", "instantaneous_ops_per_sec", unit="次/秒"),
                        R("hit", "命中率", "hit_rate", unit="%", warn=80, crit=50, cmp_="<"),
                        R("evicted", "淘汰的 key", "evicted_keys", t="counter", unit="个/分", scale=60, warn=10, crit=1000),
                        R("expired", "过期的 key", "expired_keys", t="counter", unit="个/分", scale=60),
                        R("keys", "key 总数", "keys_total"),
                        R("rejected", "拒绝的连接", "rejected_connections", t="counter", unit="次/分", scale=60, warn=1, crit=10),
                        ST("role", "角色", "INFO", "kv", "role", ok=("master", "slave"), proto="redis",
                           mp={"master": "主", "slave": "从"}),
                        R("slaves", "已连接从库", "connected_slaves"),
                        ST("link", "主从链路（从库）", "INFO", "kv", "master_link_status", ok=("up",), level="crit", proto="redis"),
                        ST("rdb", "最近一次 RDB 持久化", "INFO", "kv", "rdb_last_bgsave_status", ok=("ok",), proto="redis"),
                        ST("aof", "AOF 写入", "INFO", "kv", "aof_last_write_status", ok=("ok",), proto="redis"),
                        ST("cluster", "集群状态（Cluster 模式）", "CLUSTER INFO", "kv", "cluster_state", ok=("ok",), level="crit", proto="redis")],
     "off": ["expired", "slaves", "link", "aof", "cluster", "frag"],
     "example": """# Redis 6+ 建议用 ACL 创建只读监控用户（只允许 INFO / PING 等命令）：
ACL SETUSER monitor on >强密码 -@all +info +ping +cluster|info +config|get
# Redis 5 及以下：账号留空，只填 requirepass 的密码。
# 云 Redis（腾讯云 / 阿里云）通常只允许 VPC 内访问：用同一 VPC 内的主机作探针。
# “排行榜 / Session” 场景重点看：内存使用率、淘汰的 key、命中率、阻塞客户端。"""},
    {"id": "memcached", "name": "Memcached", "cat": "kv", "proto": "memcached", "port": 11211, "no_user": True, "no_password": True,
     "items": NATIVE + [MC("conns", "当前连接", "curr_connections", warn=2000, crit=8000),
                        MC("items", "缓存条目数", "curr_items"),
                        MC("mem_pct", "内存使用率", "mem_pct", unit="%", warn=90, crit=98),
                        MC("hit", "命中率", "hit_rate", unit="%", warn=80, crit=50, cmp_="<"),
                        MC("gets", "每秒读取", "cmd_get", t="counter", unit="次/秒"),
                        MC("evictions", "淘汰", "evictions", t="counter", unit="个/分", scale=60, warn=100, crit=5000),
                        MC("rejected", "拒绝的连接", "rejected_connections", t="counter", unit="次/分", scale=60, warn=1)],
     "off": [],
     "example": """# Memcached 文本协议没有认证：只读执行 stats 命令。
# 1) 确认 memcached 只监听内网地址（-l 10.x.x.x），防火墙仅放行应用服务器和监控服务器（或探针）。
# 2) 启用了 SASL 的实例请用同网段探针 + 命令方式（memcstat）监控。"""},
    {"id": "dynamodb", "name": "Amazon DynamoDB", "cat": "kv", "proto": "command", "port": 0, "db_label": "表名", "db_hint": "orders",
     "no_user": True, "no_password": True,
     "items": [CS("status", "表状态", "aws dynamodb describe-table --table-name {database} --query Table.TableStatus --output text",
                  ok=("ACTIVE",), mp={"ACTIVE": "可用"}),
               C("rcu", "读容量消耗", cw("ConsumedReadCapacityUnits"), parse="number", expr="", unit="RCU/秒", scale=1 / 300.0),
               C("wcu", "写容量消耗", cw("ConsumedWriteCapacityUnits"), parse="number", expr="", unit="WCU/秒", scale=1 / 300.0),
               C("throttled", "限流请求（5 分钟）", cw("ThrottledRequests"), parse="number", expr="", warn=1, crit=100),
               C("sys_err", "系统错误（5 分钟）", cw("SystemErrors"), parse="number", expr="", warn=1, crit=20),
               C("user_err", "客户端错误（5 分钟）", cw("UserErrors", extra=""), parse="number", expr="", warn=50),
               C("latency", "GetItem 平均延迟", cw("SuccessfulRequestLatency", "Average", extra=" Name=Operation,Value=GetItem"),
                 parse="number", expr="", unit="ms", warn=20, crit=100),
               C("items", "条目数（约每 6 小时更新）", "aws dynamodb describe-table --table-name {database} --query Table.ItemCount --output text",
                 parse="number", expr="")],
     "off": ["user_err", "items"],
     "example": """# DynamoDB 是托管服务，通过 AWS CLI 读取 CloudWatch 指标（只读）：
# 1) 在探针（可访问 AWS API 的 Linux 主机）上安装 AWS CLI v2，用只读 IAM 用户或角色配置：
#    aws configure   （或 EC2 实例角色）；默认区域设为表所在区域。
# 2) IAM 最小权限：cloudwatch:GetMetricStatistics、dynamodb:DescribeTable。
# 3) “表名”填要监控的表；每张表一个监控对象。CloudWatch 指标有 1–5 分钟延迟。"""},
    # ---------------- document
    {"id": "mongodb", "name": "MongoDB", "cat": "doc", "proto": "command", "port": 27017,
     "items": [C("conns", "当前连接", MONGO_STAT,
                 parse="json", expr="c", warn=2000, crit=8000),
               C("avail", "剩余可用连接", MONGO_STAT,
                 parse="json", expr="a", warn=500, crit=100, cmp_="<"),
               C("query", "每秒查询", MONGO_STAT,
                 parse="json", expr="q", t="counter", unit="次/秒"),
               C("insert", "每秒插入", MONGO_STAT,
                 parse="json", expr="i", t="counter", unit="次/秒"),
               C("update", "每秒更新", MONGO_STAT,
                 parse="json", expr="u", t="counter", unit="次/秒"),
               C("resident", "常驻内存", MONGO_STAT,
                 parse="json", expr="r", unit="MB"),
               C("rs_bad", "副本集异常成员", mongosh('const r=d.adminCommand({replSetGetStatus:1});print(r.ok?r.members.filter(m=>m.health!==1).length:0)'),
                 warn=1, crit=1),
               C("rs_lag", "最大复制延迟", mongosh('const r=d.adminCommand({replSetGetStatus:1});if(!r.ok){print(0)}else{const p=r.members.find('
                                                  'm=>m.stateStr==="PRIMARY");print(p?Math.max(0,...r.members.map(m=>(p.optimeDate-m.optimeDate)/1000)):0)}'),
                 unit="秒", warn=30, crit=300)],
     "off": ["update", "rs_lag"],
     "example": """// 1) 创建只读监控用户（clusterMonitor 只能读状态，不能读业务数据）
use admin
db.createUser({user: "monitor", pwd: "强密码", roles: [{role: "clusterMonitor", db: "admin"}]})
// 2) 探针：一台装有 mongosh 的 Linux 主机，加入监控后设为此对象的探针；
//    账号密码通过环境变量交给 mongosh（脚本里用 process.env 读取），不出现在命令行里。
// 3) 副本集 / 分片集群：为每个 mongod / mongos 各建一个对象，或只监控主节点并勾选副本集两项。"""},
    {"id": "couchbase", "name": "Couchbase", "cat": "doc", "proto": "http", "port": 8091,
     "items": [HS("up", "集群接口", "/pools/default"),
               H("nodes", "节点数", "/pools/default", expr="count:nodes.*.status"),
               H("unhealthy", "不健康节点", "/pools/default", expr="countif:nodes.*.status!=healthy", warn=1, crit=1),
               H("ram_used", "数据内存占用", "/pools/default", expr="storageTotals.ram.usedByData", unit="MB", scale=1 / 1048576.0),
               H("disk_used", "数据磁盘占用", "/pools/default", expr="storageTotals.hdd.usedByData", unit="GB", scale=1 / 1073741824.0),
               H("ops", "每秒操作", "/pools/default/buckets", expr="sum:*.basicStats.opsPerSec", unit="次/秒"),
               H("items", "文档总数", "/pools/default/buckets", expr="sum:*.basicStats.itemCount"),
               H("quota_pct", "桶内存最大使用率", "/pools/default/buckets", expr="max:*.basicStats.quotaPercentUsed", unit="%", warn=85, crit=95)],
     "off": ["disk_used"],
     "example": """# 1) 在 Couchbase 控制台 Security → Users 新建用户，角色选 “External Stats Reader”（或 Read-Only Admin）。
# 2) 防火墙放行监控服务器（或探针）到 8091（HTTPS 为 18091，勾选 TLS）。
# 3) 地址填任一集群节点。"""},
    {"id": "firestore", "name": "Google Firestore", "cat": "doc", "proto": "command", "port": 0, "db_label": "GCP 项目 ID",
     "db_hint": "my-project", "no_user": True, "no_password": True,
     "items": [C("reads", "文档读取（10 分钟）", gmon("document/read_count"), parse="json", expr="sum:timeSeries.*.points.*.value.int64Value"),
               C("writes", "文档写入（10 分钟）", gmon("document/write_count"), parse="json", expr="sum:timeSeries.*.points.*.value.int64Value"),
               C("deletes", "文档删除（10 分钟）", gmon("document/delete_count"), parse="json", expr="sum:timeSeries.*.points.*.value.int64Value"),
               C("conns", "活跃连接", gmon("network/active_connections", "ALIGN_MEAN"), parse="json",
                 expr="sum:timeSeries.*.points.*.value.int64Value", warn=5000),
               C("listeners", "实时监听数", gmon("network/snapshot_listeners", "ALIGN_MEAN"), parse="json",
                 expr="sum:timeSeries.*.points.*.value.int64Value")],
     "off": ["deletes"],
     "example": """# Firestore 是托管服务，通过 Cloud Monitoring API 读取指标（只读）：
# 1) 在探针上安装 Google Cloud SDK，用服务账号登录：
#    gcloud auth activate-service-account --key-file=/etc/opspulse/gcp-ro.json
# 2) 服务账号只授予 “Monitoring Viewer”（roles/monitoring.viewer）。
# 3) “GCP 项目 ID”填 Firestore 所在项目；指标约有 1–4 分钟延迟。"""},
    # ---------------- wide column
    {"id": "cassandra", "name": "Apache Cassandra", "cat": "wide", "proto": "command", "port": 7199, "no_user": True, "no_password": True,
     "items": [C("down", "宕机节点", nodetool("status", "'/^D[NLJM] /{n++} END{print n+0}'"), warn=1, crit=1),
               C("up", "正常节点", nodetool("status", "'/^U[NLJM] /{n++} END{print n+0}'")),
               C("heap_pct", "堆内存使用率", nodetool("info", "-F: '/^Heap Memory/{split($2,a,\"/\"); printf \"%.2f\\n\", a[1]*100/a[2]}'"),
                 unit="%", warn=80, crit=90),
               C("pending", "待压缩任务", nodetool("compactionstats", "'/pending tasks/{print $3}'"), warn=50, crit=500),
               C("dropped", "丢弃的写入", nodetool("tpstats", "'/^MUTATION /{print $2}'"), t="counter", unit="次/分", scale=60, warn=1, crit=100),
               C("hints", "待投递 Hint", nodetool("tpstats", "'/^HintsDispatcher /{print $3}'"), warn=100)],
     "off": ["hints"],
     "example": """# Cassandra 通过 nodetool（JMX，默认 7199）读取状态：
# 1) 探针：任一 Cassandra 节点（或装有同版本 nodetool 的主机），加入监控后设为此对象的探针。
# 2) JMX 默认只监听本机：地址填 127.0.0.1（探针就是该节点时）或节点内网地址并开启远程 JMX。
# 3) JMX 开启了认证时，在探针的 ~/.cassandra/nodetool-ssl.properties / jmxremote.password 中配置，本平台不在命令行传密码。"""},
    {"id": "hbase", "name": "Apache HBase", "cat": "wide", "proto": "http", "port": 16010, "no_user": True, "no_password": True,
     "items": [HS("up", "Master 接口", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server"),
               H("rs", "RegionServer 数", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server", expr="beans.0.numRegionServers", warn=2, crit=1, cmp_="<"),
               H("rs_dead", "宕机 RegionServer", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server", expr="beans.0.numDeadRegionServers", warn=1, crit=1),
               H("load", "平均 Region 负载", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server", expr="beans.0.averageLoad"),
               H("rit", "迁移中的 Region（RIT）", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=AssignmentManager", expr="beans.0.ritCount", warn=10, crit=100),
               H("rit_old", "超时 RIT", "/jmx?qry=Hadoop:service=HBase,name=Master,sub=AssignmentManager", expr="beans.0.ritCountOverThreshold",
                 warn=1, crit=5),
               H("heap", "Master 堆内存", "/jmx?qry=java.lang:type=Memory", expr="beans.0.HeapMemoryUsage.used", unit="MB", scale=1 / 1048576.0)],
     "off": ["load", "heap"],
     "example": """# HBase Master 的 Web UI（默认 16010）提供 /jmx 接口，只读：
# 1) 地址填活动 Master（或用负载均衡 / 两个 Master 各建一个对象）。
# 2) 开启了 Kerberos / SPNEGO 的集群：用集群内探针 + 命令方式（curl --negotiate）监控。
# 3) 防火墙放行监控服务器（或探针）到 16010。"""},
    {"id": "scylladb", "name": "ScyllaDB", "cat": "wide", "proto": "http", "port": 9180, "no_user": True, "no_password": True,
     "items": [HS("up", "指标接口", "/metrics", parse="status"),
               H("load", "Reactor 平均利用率", "/metrics", parse="prom", expr="avg:scylla_reactor_utilization", unit="%", warn=80, crit=95),
               H("reqs", "CQL 请求", "/metrics", parse="prom", expr="sum:scylla_transport_requests_served", t="counter", unit="次/秒"),
               H("rd_to", "读超时", "/metrics", parse="prom", expr="sum:scylla_storage_proxy_coordinator_read_timeouts", t="counter",
                 unit="次/分", scale=60, warn=1, crit=30),
               H("wr_to", "写超时", "/metrics", parse="prom", expr="sum:scylla_storage_proxy_coordinator_write_timeouts", t="counter",
                 unit="次/分", scale=60, warn=1, crit=30),
               H("conns", "CQL 连接", "/metrics", parse="prom", expr="sum:scylla_transport_current_connections", warn=5000),
               H("pending", "待压缩任务", "/metrics", parse="prom", expr="sum:scylla_compaction_manager_pending_compactions", warn=50, crit=500)],
     "off": [],
     "example": """# ScyllaDB 每个节点在 9180 端口提供 Prometheus 指标（只读，无需账号）：
# 1) 每个节点建一个对象，地址填节点内网地址；或用集群内主机作探针。
# 2) 确认 scylla.yaml 中 prometheus_address 不是 127.0.0.1（或改用该节点作探针、地址填 127.0.0.1）。"""},
    # ---------------- graph
    {"id": "neo4j", "name": "Neo4j", "cat": "graph", "proto": "http", "port": 7474, "db_hint": "neo4j",
     "items": [HS("up", "HTTP 接口", "/"),
               H("version", "版本", "/db/{database}/tx/commit", expr="results.0.data.0.row.0", t="text",
                 body='{"statements":[{"statement":"CALL dbms.components() YIELD versions RETURN versions[0]"}]}'),
               H("nodes", "节点数", "/db/{database}/tx/commit", expr="results.0.data.0.row.0",
                 body='{"statements":[{"statement":"MATCH (n) RETURN count(n)"}]}'),
               H("rels", "关系数", "/db/{database}/tx/commit", expr="results.0.data.0.row.0",
                 body='{"statements":[{"statement":"MATCH ()-[r]->() RETURN count(r)"}]}'),
               H("tx", "活动事务", "/db/{database}/tx/commit", expr="results.0.data.0.row.0", warn=100, crit=500,
                 body='{"statements":[{"statement":"SHOW TRANSACTIONS YIELD transactionId RETURN count(*)"}]}'),
               H("latency", "查询响应", "/db/{database}/tx/commit", parse="time", unit="ms", warn=500, crit=3000,
                 body='{"statements":[{"statement":"RETURN 1"}]}')],
     "off": [],
     "example": """// 适用 Neo4j 4.x / 5.x（“活动事务” 使用 5.x 语法 SHOW TRANSACTIONS）
// 1) 创建只读监控用户（企业版可用角色 reader；社区版只有一个账号，请设置强密码）
CREATE USER monitor SET PASSWORD '强密码' CHANGE NOT REQUIRED;
GRANT ROLE reader TO monitor;
// 2) 数据库名默认 neo4j；HTTPS（7473）请勾选 TLS。
// “节点数 / 关系数” 用 Neo4j 的计数存储，大图上也很快。"""},
    {"id": "dgraph", "name": "Dgraph", "cat": "graph", "proto": "http", "port": 8080, "no_user": True, "no_password": True,
     "items": [HS("health", "Alpha 健康", "/health", parse="json", expr="0.status", ok=("healthy",), mp={"healthy": "健康"}),
               H("version", "版本", "/health", expr="0.version", t="text"),
               H("pending", "排队中的查询", "/debug/prometheus_metrics", parse="prom", expr="sum:dgraph_pending_queries_total", warn=50, crit=500),
               H("queries", "查询", "/debug/prometheus_metrics", parse="prom", expr="sum:dgraph_num_queries_total", t="counter", unit="次/秒"),
               H("mem", "内存占用", "/debug/prometheus_metrics", parse="prom", expr="sum:dgraph_memory_inuse_bytes", unit="MB", scale=1 / 1048576.0),
               H("alpha_ok", "Alpha 健康状态指标", "/debug/prometheus_metrics", parse="prom", expr="min:dgraph_alpha_health_status", warn=1, crit=1, cmp_="<")],
     "off": ["alpha_ok"],
     "example": """# Dgraph Alpha 的 HTTP 端口（默认 8080）提供 /health 和 Prometheus 指标：
# 1) 每个 Alpha 建一个对象；开启 ACL 时 /health 仍可匿名访问，指标接口如受限请用集群内探针。
# 2) Zero（6080）可另建一个对象只用 TCP 检查端口。"""},
    {"id": "janusgraph", "name": "JanusGraph", "cat": "graph", "proto": "http", "port": 8182, "no_user": True, "no_password": True,
     "items": [HS("up", "Gremlin Server", "/", body='{"gremlin":"1+1"}'),
               H("latency", "Gremlin 响应", "/", parse="time", unit="ms", warn=500, crit=3000, body='{"gremlin":"1+1"}'),
               H("traversal", "简单遍历响应", "/", parse="time", unit="ms", warn=1000, crit=5000, body='{"gremlin":"g.V().limit(1).count()"}')],
     "off": [],
     "example": """# JanusGraph 通过 Gremlin Server 的 HTTP 通道检查（需在 gremlin-server.yaml 中启用 HttpChannelizer
# 或 WsAndHttpChannelizer）：
#   channelizer: org.apache.tinkerpop.gremlin.server.channel.WsAndHttpChannelizer
# 只执行 1+1 和 g.V().limit(1).count() 两个只读查询；后端存储（Cassandra / HBase）请分别建对象监控。"""},
    # ---------------- search
    {"id": "elasticsearch", "name": "Elasticsearch", "cat": "search", "proto": "http", "port": 9200,
     "items": [HS("status", "集群状态", "/_cluster/health", parse="json", expr="status", ok=("green",), level="warn",
                  mp={"green": "绿", "yellow": "黄（副本未分配）", "red": "红（主分片缺失）"}),
               H("nodes", "节点数", "/_cluster/health", expr="number_of_nodes"),
               H("unassigned", "未分配分片", "/_cluster/health", expr="unassigned_shards", warn=1, crit=50),
               H("active_pct", "活跃分片比例", "/_cluster/health", expr="active_shards_percent_as_number", unit="%", warn=99.9, crit=90, cmp_="<"),
               H("pending", "待处理任务", "/_cluster/health", expr="number_of_pending_tasks", warn=10, crit=100),
               H("heap", "节点最大堆使用率", "/_nodes/stats/jvm", expr="max:nodes.*.jvm.mem.heap_used_percent", unit="%", warn=80, crit=90),
               H("disk", "节点最大磁盘使用率", "/_cat/allocation?format=json&h=disk.percent", expr="max:*.disk.percent", unit="%", warn=80, crit=90),
               H("search", "查询", "/_nodes/stats/indices/search", expr="sum:nodes.*.indices.search.query_total", t="counter", unit="次/秒"),
               H("index", "写入", "/_nodes/stats/indices/indexing", expr="sum:nodes.*.indices.indexing.index_total", t="counter", unit="条/秒"),
               H("rejected", "写入线程池拒绝", "/_nodes/stats/thread_pool", expr="sum:nodes.*.thread_pool.write.rejected", t="counter",
                 unit="次/分", scale=60, warn=1, crit=100)],
     "off": ["rejected"],
     "example": """# 1) 创建只读监控角色和用户（Kibana → Stack Management → Roles，或 API）：
POST /_security/role/monitor_ro   {"cluster": ["monitor"], "indices": [{"names": ["*"], "privileges": ["monitor"]}]}
POST /_security/user/monitor      {"password": "强密码", "roles": ["monitor_ro"]}
# 2) 8.x 默认 HTTPS：勾选 TLS（自签名证书可用）；地址填任一节点或负载均衡。
# 3) API Key 方式：认证方式选“Header: Authorization”，密码填 ApiKey <base64编码的key>。"""},
    {"id": "opensearch", "name": "OpenSearch", "cat": "search", "proto": "http", "port": 9200, "tls": True,
     "items": [HS("status", "集群状态", "/_cluster/health", parse="json", expr="status", ok=("green",), level="warn",
                  mp={"green": "绿", "yellow": "黄（副本未分配）", "red": "红（主分片缺失）"}),
               H("nodes", "节点数", "/_cluster/health", expr="number_of_nodes"),
               H("unassigned", "未分配分片", "/_cluster/health", expr="unassigned_shards", warn=1, crit=50),
               H("pending", "待处理任务", "/_cluster/health", expr="number_of_pending_tasks", warn=10, crit=100),
               H("heap", "节点最大堆使用率", "/_nodes/stats/jvm", expr="max:nodes.*.jvm.mem.heap_used_percent", unit="%", warn=80, crit=90),
               H("disk", "节点最大磁盘使用率", "/_cat/allocation?format=json&h=disk.percent", expr="max:*.disk.percent", unit="%", warn=80, crit=90),
               H("search", "查询", "/_nodes/stats/indices/search", expr="sum:nodes.*.indices.search.query_total", t="counter", unit="次/秒"),
               H("index", "写入", "/_nodes/stats/indices/indexing", expr="sum:nodes.*.indices.indexing.index_total", t="counter", unit="条/秒")],
     "off": [],
     "example": """# 1) Security 插件中新建内部用户，映射到内置角色 cluster_monitor（只读集群状态）：
#    OpenSearch Dashboards → Security → Internal users / Roles → cluster_monitor → Mapped users
# 2) 默认 HTTPS（自签名证书可用），勾选 TLS。
# 3) 云上托管（腾讯云 ES / 阿里云 OpenSearch）：地址填 VPC 内网地址，用同 VPC 探针。"""},
    # ---------------- analytics / warehouses
    {"id": "clickhouse", "name": "ClickHouse（实时分析）", "cat": "olap", "proto": "http", "port": 8123,
     "items": [HS("up", "HTTP 接口", "/ping"),
               H("version", "版本", ch("SELECT version()"), parse="text", t="text"),
               H("queries", "执行中的查询", ch("SELECT count() FROM system.processes"), parse="text", warn=50, crit=200),
               H("conns", "连接数", ch("SELECT sum(value) FROM system.metrics WHERE metric IN ('TCPConnection','HTTPConnection','MySQLConnection')"),
                 parse="text", warn=500, crit=2000),
               H("qps", "查询", ch("SELECT value FROM system.events WHERE event='Query'"), parse="text", t="counter", unit="次/秒"),
               H("failed", "失败查询", ch("SELECT sum(value) FROM system.events WHERE event IN ('FailedQuery','FailedSelectQuery','FailedInsertQuery')"),
                 parse="text", t="counter", unit="次/分", scale=60, warn=5, crit=60),
               H("parts", "单分区最多 part 数", ch("SELECT max(c) FROM (SELECT count() c FROM system.parts WHERE active GROUP BY database, table, partition)"),
                 parse="text", warn=300, crit=1000),
               H("disk", "磁盘最大使用率", ch("SELECT round(100 - 100 * min(free_space / total_space), 2) FROM system.disks"),
                 parse="text", unit="%", warn=80, crit=90),
               H("mem", "内存占用", ch("SELECT value FROM system.metrics WHERE metric='MemoryTracking'"), parse="text", unit="GB",
                 scale=1 / 1073741824.0),
               H("repl", "复制队列", ch("SELECT count() FROM system.replication_queue"), parse="text", warn=100, crit=1000),
               H("ro_replicas", "只读副本", ch("SELECT count() FROM system.replicas WHERE is_readonly"), parse="text", warn=1, crit=1)],
     "off": ["mem", "repl", "ro_replicas"],
     "example": """-- 1) 创建只读监控用户（readonly=1 只能查询，system 库为状态表）
CREATE USER monitor IDENTIFIED WITH sha256_password BY '强密码' SETTINGS readonly = 1;
GRANT SELECT ON system.* TO monitor;
-- 2) 使用 HTTP 接口 8123（HTTPS 8443 勾选 TLS），以 Basic 认证发送账号密码。
-- 3) 副本表集群请勾选“复制队列 / 只读副本”。"""},
    {"id": "doris", "name": "Apache Doris", "cat": "olap", "proto": "mysql", "port": 9030,
     "items": NATIVE + [Q("be_alive", "存活 BE", "SHOW BACKENDS", "countif", "Alive=true"),
                        Q("be_dead", "宕机 BE", "SHOW BACKENDS", "countif", "Alive!=true", warn=1, crit=1),
                        Q("fe_dead", "宕机 FE", "SHOW FRONTENDS", "countif", "Alive!=true", warn=1, crit=1),
                        Q("be_disk", "BE 最大磁盘使用率", "SHOW BACKENDS", "max", "MaxDiskUsedPct", unit="%", warn=80, crit=90),
                        Q("conns", "当前连接", "SHOW PROCESSLIST", "count", warn=500, crit=1500)],
     "off": [],
     "example": """-- 1) 创建监控用户（只需 SHOW BACKENDS / FRONTENDS 等管理信息）
CREATE USER 'monitor'@'%' IDENTIFIED BY '强密码';
GRANT NODE_PRIV ON *.*.* TO 'monitor'@'%';        -- 2.x 也可用 GRANT 'operator' 角色的只读部分
-- 2) 地址填任一 FE，端口为 FE 的 query_port（默认 9030，MySQL 协议）。"""},
    {"id": "starrocks", "name": "StarRocks", "cat": "olap", "proto": "mysql", "port": 9030,
     "items": NATIVE + [Q("be_alive", "存活 BE / CN", "SHOW BACKENDS", "countif", "Alive=true"),
                        Q("be_dead", "宕机 BE", "SHOW BACKENDS", "countif", "Alive!=true", warn=1, crit=1),
                        Q("fe_dead", "宕机 FE", "SHOW FRONTENDS", "countif", "Alive!=true", warn=1, crit=1),
                        Q("be_disk", "BE 最大磁盘使用率", "SHOW BACKENDS", "max", "MaxDiskUsedPct", unit="%", warn=80, crit=90),
                        Q("conns", "当前连接", "SHOW PROCESSLIST", "count", warn=500, crit=1500)],
     "off": [],
     "example": """-- 1) 创建监控用户（3.x 角色模型）
CREATE USER 'monitor'@'%' IDENTIFIED BY '强密码';
GRANT OPERATE ON SYSTEM TO USER 'monitor'@'%';
-- 2) 地址填任一 FE，端口 9030（MySQL 协议）。"""},
    {"id": "snowflake", "name": "Snowflake（云数仓）", "cat": "olap", "proto": "http", "port": 443, "tls": True, "scheme": "bearer",
     "no_user": True, "db_label": "仓库（Warehouse）", "db_hint": "MONITOR_WH",
     "items": [HS("up", "SQL API", "/api/v2/statements", body='{"statement":"SELECT 1","warehouse":"{database}","timeout":30}',
                  hdr="X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN"),
               H("running", "执行中的查询", "/api/v2/statements", expr="data.0.0", warn=50,
                 body='{"statement":"SELECT COUNT(*) FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(RESULT_LIMIT=>10000)) WHERE EXECUTION_STATUS=\'RUNNING\'",'
                      '"warehouse":"{database}","timeout":30}', hdr="X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN"),
               H("queued", "排队中的查询", "/api/v2/statements", expr="data.0.0", warn=5, crit=50,
                 body='{"statement":"SELECT COUNT(*) FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(RESULT_LIMIT=>10000)) WHERE EXECUTION_STATUS LIKE \'QUEUED%\'",'
                      '"warehouse":"{database}","timeout":30}', hdr="X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN"),
               H("failed", "近 1 小时失败查询", "/api/v2/statements", expr="data.0.0", warn=10, crit=100,
                 body='{"statement":"SELECT COUNT(*) FROM TABLE(INFORMATION_SCHEMA.QUERY_HISTORY(END_TIME_RANGE_START=>DATEADD(\'hour\',-1,'
                      'CURRENT_TIMESTAMP()),RESULT_LIMIT=>10000)) WHERE EXECUTION_STATUS LIKE \'FAIL%\'","warehouse":"{database}","timeout":30}',
                 hdr="X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN"),
               H("credits", "近 24 小时消耗积分", "/api/v2/statements", expr="data.0.0", unit="credits",
                 body='{"statement":"SELECT COALESCE(SUM(CREDITS_USED),0) FROM SNOWFLAKE.ACCOUNT_USAGE.WAREHOUSE_METERING_HISTORY WHERE START_TIME >= '
                      'DATEADD(\'day\',-1,CURRENT_TIMESTAMP())","warehouse":"{database}","timeout":60}',
                 hdr="X-Snowflake-Authorization-Token-Type: PROGRAMMATIC_ACCESS_TOKEN")],
     "off": ["credits"],
     "example": """-- Snowflake 通过 SQL API（HTTPS）查询，使用“程序化访问令牌”（PAT）：
-- 1) 建一个只读监控角色和用户，并给一个 XS 仓库（自动挂起）用于这些小查询：
CREATE ROLE monitor_ro;  GRANT USAGE ON WAREHOUSE MONITOR_WH TO ROLE monitor_ro;
GRANT IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE TO ROLE monitor_ro;   -- 仅“消耗积分”需要
CREATE USER monitor DEFAULT_ROLE = monitor_ro TYPE = SERVICE;  GRANT ROLE monitor_ro TO USER monitor;
ALTER USER monitor ADD PROGRAMMATIC ACCESS TOKEN mon_pat ROLE_RESTRICTION = 'MONITOR_RO';
-- 2) 地址填 <账户标识>.snowflakecomputing.com，端口 443，密码栏填 PAT（Bearer 方式发送）。
-- 3) 查询会唤醒仓库并计费：采集间隔建议 10 分钟以上，并设置仓库 AUTO_SUSPEND = 60。"""},
    {"id": "bigquery", "name": "Google BigQuery", "cat": "olap", "proto": "command", "port": 0, "db_label": "区域", "db_hint": "us",
     "no_user": True, "no_password": True,
     "items": [C("running", "执行中的作业", bq('SELECT COUNT(*) FROM `region-{database}`.INFORMATION_SCHEMA.JOBS WHERE state = "RUNNING"'), warn=50),
               C("pending", "排队中的作业", bq('SELECT COUNT(*) FROM `region-{database}`.INFORMATION_SCHEMA.JOBS WHERE state = "PENDING"'), warn=10, crit=100),
               C("failed", "近 1 小时失败作业", bq('SELECT COUNT(*) FROM `region-{database}`.INFORMATION_SCHEMA.JOBS WHERE creation_time > '
                                                 'TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR) AND error_result IS NOT NULL'), warn=5, crit=50),
               C("tb_billed", "近 24 小时计费扫描量", bq('SELECT ROUND(IFNULL(SUM(total_bytes_billed),0)/POW(1024,4),3) FROM `region-{database}`.'
                                                     'INFORMATION_SCHEMA.JOBS WHERE creation_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)'),
                 unit="TB"),
               C("slots", "近 1 小时平均槽位", bq('SELECT ROUND(IFNULL(SUM(total_slot_ms),0)/3600000,1) FROM `region-{database}`.INFORMATION_SCHEMA.JOBS '
                                                'WHERE creation_time > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)'), unit="slots")],
     "off": ["slots"],
     "example": """# BigQuery 通过 bq 命令行查询 INFORMATION_SCHEMA.JOBS（只读元数据，扫描量很小）：
# 1) 在探针上安装 Google Cloud SDK，用服务账号登录：
#    gcloud auth activate-service-account --key-file=/etc/opspulse/gcp-ro.json
#    gcloud config set project 你的项目ID
# 2) 服务账号授予 “BigQuery Resource Viewer”（roles/bigquery.resourceViewer）+ “BigQuery Job User”。
# 3) “区域”填数据集所在区域，如 us、eu、asia-east1。"""},
    {"id": "redshift", "name": "Amazon Redshift", "cat": "olap", "proto": "pg", "port": 5439, "db_hint": "dev",
     "items": NATIVE + [Q("sessions", "会话数", "SELECT count(*) FROM stv_sessions", warn=300, crit=450),
                        Q("running", "执行中的查询", "SELECT count(*) FROM stv_inflight", warn=50),
                        Q("queued", "WLM 排队查询", "SELECT count(*) FROM stv_wlm_query_state WHERE state LIKE 'Queued%'", warn=5, crit=50),
                        Q("disk", "磁盘使用率", "SELECT round(100.0*sum(used)/sum(capacity), 2) FROM stv_partitions", unit="%", warn=80, crit=90),
                        Q("aborted", "近 1 小时中止查询", "SELECT count(*) FROM stl_query WHERE aborted=1 AND starttime > dateadd(hour,-1,getdate())",
                          warn=10, crit=100)],
     "off": ["disk"],
     "example": """-- Redshift 兼容 PostgreSQL 协议（端口 5439，md5 认证）：
CREATE USER monitor PASSWORD '强密码';
GRANT ROLE sys:monitor TO monitor;      -- 可查看系统表的预置角色（“磁盘使用率”需超级用户，默认关闭）
-- 地址填集群终端节点（VPC 内网地址时用同 VPC 探针），库名填任一库（如 dev），建议勾选 TLS。"""},
    {"id": "databricks", "name": "Databricks", "cat": "olap", "proto": "http", "port": 443, "tls": True, "scheme": "bearer", "no_user": True,
     "db_label": "集群 ID", "db_hint": "0123-456789-abcdef12",
     "items": [HS("state", "集群状态", "/api/2.0/clusters/get?cluster_id={database}", parse="json", expr="state", ok=("RUNNING",),
                  level="warn", mp={"RUNNING": "运行", "TERMINATED": "已终止", "PENDING": "启动中", "RESTARTING": "重启中", "ERROR": "错误"}),
               H("executors", "工作节点", "/api/2.0/clusters/get?cluster_id={database}", parse="jcount", expr="executors"),
               H("cores", "集群核数", "/api/2.0/clusters/get?cluster_id={database}", expr="cluster_cores"),
               H("mem", "集群内存", "/api/2.0/clusters/get?cluster_id={database}", expr="cluster_memory_mb", unit="GB", scale=1 / 1024.0),
               H("warehouses_off", "未运行的 SQL 仓库", "/api/2.0/sql/warehouses", expr="countif:warehouses.*.state!=RUNNING")],
     "off": ["warehouses_off", "mem"],
     "example": """# Databricks 通过工作区 REST API 读取（只读）：
# 1) 用服务主体（Service Principal）或个人访问令牌（PAT），只授予目标集群的 “Can Attach To / Can View” 权限。
# 2) 地址填工作区地址，如 adb-1234567890123456.7.azuredatabricks.net（或 *.cloud.databricks.com），端口 443。
# 3) “集群 ID”在集群页面 URL 或 JSON 中查看；密码栏填令牌（Bearer 方式发送）。"""},
    {"id": "spark", "name": "Spark SQL（Standalone）", "cat": "olap", "proto": "http", "port": 8080, "no_user": True, "no_password": True,
     "items": [HS("status", "Master 状态", "/json/", parse="json", expr="status", ok=("ALIVE",), mp={"ALIVE": "正常", "STANDBY": "备用"}),
               H("workers", "存活 Worker", "/json/", expr="aliveworkers", warn=1, crit=0, cmp_="<"),
               H("cores_used", "已用核数", "/json/", expr="coresused"),
               H("cores", "总核数", "/json/", expr="cores"),
               H("mem_used", "已用内存", "/json/", expr="memoryused", unit="GB", scale=1 / 1024.0),
               H("apps", "运行中的应用", "/json/", parse="jcount", expr="activeapps")],
     "off": ["cores"],
     "example": """# Spark Standalone Master 的 Web UI（默认 8080）提供 /json/ 状态接口：
# 1) 地址填 Master；Thrift Server（Spark SQL JDBC，默认 10000）可在同一对象中加 TCP 端口检查。
# 2) YARN / K8s 上运行的 Spark 请监控 YARN ResourceManager 或 K8s，本模板只适用 Standalone。"""},
    {"id": "hive", "name": "Apache Hive（HiveServer2）", "cat": "olap", "proto": "http", "port": 10002, "no_user": True, "no_password": True,
     "items": [HS("up", "HS2 Web 接口", "/jmx?qry=java.lang:type=Memory"),
               H("conns", "打开的连接", "/jmx?qry=metrics:name=open_connections", expr="beans.0.Count", warn=200, crit=500),
               H("sessions", "打开的会话", "/jmx?qry=metrics:name=hs2_open_sessions", expr="beans.0.Value", warn=200, crit=500),
               H("active", "活跃会话", "/jmx?qry=metrics:name=hs2_active_sessions", expr="beans.0.Value"),
               H("heap", "堆内存", "/jmx?qry=java.lang:type=Memory", expr="beans.0.HeapMemoryUsage.used", unit="MB", scale=1 / 1048576.0),
               H("heap_max", "堆内存上限", "/jmx?qry=java.lang:type=Memory", expr="beans.0.HeapMemoryUsage.max", unit="MB", scale=1 / 1048576.0)],
     "off": ["heap_max"],
     "example": """<!-- HiveServer2 Web UI（默认 10002）的 /jmx 接口：需开启指标 -->
<property><name>hive.server2.metrics.enabled</name><value>true</value></property>
<!-- 1) 地址填 HiveServer2；开启 Kerberos / SPNEGO 时请用集群内探针 + 命令方式。
     2) Metastore（9083）可另建对象只做 TCP 检查。指标名以 Hive 2.x / 3.x 为准。 -->"""},
    # ---------------- time series
    {"id": "influxdb", "name": "InfluxDB 2.x", "cat": "ts", "proto": "http", "port": 8086, "scheme": "token", "no_user": True,
     "items": [HS("health", "健康状态", "/health", parse="json", expr="status", ok=("pass",), mp={"pass": "正常"}),
               H("version", "版本", "/health", expr="version", t="text"),
               H("buckets", "Bucket 数", "/metrics", parse="prom", expr="sum:influxdb_buckets_total"),
               H("series", "序列数", "/metrics", parse="prom", expr="sum:storage_bucket_series_num"),
               H("disk", "存储占用", "/metrics", parse="prom", expr="sum:storage_shard_disk_size", unit="GB", scale=1 / 1073741824.0),
               H("writes", "写入请求", "/metrics", parse="prom", expr='sum:http_api_requests_total{path="/api/v2/write"}', t="counter", unit="次/秒"),
               H("errors", "写入失败", "/metrics", parse="prom", expr='sum:http_api_requests_total{path="/api/v2/write",status="5XX"}',
                 t="counter", unit="次/分", scale=60, warn=1, crit=30),
               H("mem", "Go 堆内存", "/metrics", parse="prom", expr="sum:go_memstats_alloc_bytes", unit="MB", scale=1 / 1048576.0)],
     "off": ["errors", "mem"],
     "example": """# 1) 在 InfluxDB UI → Load Data → API Tokens 新建只读令牌（Read: 所有 bucket 可选，/metrics 需要 read:orgs）。
# 2) 认证方式为 Token：密码栏只填令牌本身（发送为 Authorization: Token xxx）。
# 3) InfluxDB 1.x：/health 和 /metrics 在 1.8+ 可用，认证方式改为 Basic。"""},
    {"id": "timescaledb", "name": "TimescaleDB", "cat": "ts", "proto": "pg", "port": 5432, "db_hint": "tsdb",
     "items": PG_ITEMS + [Q("hypertables", "Hypertable 数", "SELECT count(*) FROM timescaledb_information.hypertables"),
                          Q("jobs_failed", "最近失败的后台任务", "SELECT count(*) FROM timescaledb_information.job_stats WHERE last_run_status='Failed'",
                            warn=1, crit=5),
                          Q("chunks", "Chunk 数", "SELECT count(*) FROM timescaledb_information.chunks")],
     "off": PG_OFF + ["chunks"],
     "example": PG_EX + "\n-- TimescaleDB：库名填装了 timescaledb 扩展的库，monitor 账号需能读 timescaledb_information 视图。"},
    {"id": "prometheus", "name": "Prometheus（指标监控）", "cat": "ts", "proto": "http", "port": 9090, "no_user": True, "no_password": True,
     "items": [HS("healthy", "健康", "/-/healthy"),
               HS("ready", "就绪", "/-/ready"),
               H("targets", "抓取目标", prom_q("count(up)"), expr="data.result.0.value.1"),
               H("down", "抓取失败的目标", prom_q("count(up == 0) or vector(0)"), expr="data.result.0.value.1", warn=1, crit=10),
               H("series", "头块序列数", prom_q("prometheus_tsdb_head_series"), expr="data.result.0.value.1", warn=5000000),
               H("rule_fail", "规则执行失败（5 分钟）", prom_q("sum(increase(prometheus_rule_evaluation_failures_total[5m])) or vector(0)"),
                 expr="data.result.0.value.1", warn=1, crit=10),
               HS("reload", "最近一次配置加载", prom_q("prometheus_config_last_reload_successful"), parse="json", expr="data.result.0.value.1",
                  ok=("1",), mp={"1": "成功", "0": "失败"}, level="warn"),
               H("dropped", "告警通知丢弃（5 分钟）", prom_q("sum(increase(prometheus_notifications_dropped_total[5m])) or vector(0)"),
                 expr="data.result.0.value.1", warn=1)],
     "off": ["series"],
     "example": """# Prometheus 自身的健康与抓取情况，只读调用 /api/v1/query：
# 1) 地址填 Prometheus 服务（默认 9090）；启用了 basic_auth（web.yml）时填账号和密码。
# 2) 防火墙放行监控服务器（或探针）到 9090。
# “抓取失败的目标” 可作为 exporter 掉线的统一告警。"""},
    {"id": "tdengine", "name": "TDengine（物联网时序）", "cat": "ts", "proto": "http", "port": 6041, "user_hint": "root",
     "items": [HS("up", "REST 接口", "/rest/sql", body="select server_version()"),
               H("version", "版本", "/rest/sql", expr="data.0.0", t="text", body="select server_version()"),
               H("dnodes", "dnode 数", "/rest/sql", expr="data.0.0", body="select count(*) from information_schema.ins_dnodes"),
               H("dnodes_bad", "离线 dnode", "/rest/sql", expr="data.0.0", warn=1, crit=1,
                 body="select count(*) from information_schema.ins_dnodes where status <> 'ready'"),
               H("mnodes_bad", "异常 mnode", "/rest/sql", expr="data.0.0", warn=1, crit=1,
                 body="select count(*) from information_schema.ins_mnodes where status <> 'ready'"),
               H("conns", "连接数", "/rest/sql", expr="data.0.0", warn=1000, body="select count(*) from performance_schema.perf_connections"),
               H("queries", "执行中的查询", "/rest/sql", expr="data.0.0", warn=100, body="select count(*) from performance_schema.perf_queries"),
               H("dbs", "数据库数", "/rest/sql", expr="data.0.0", body="select count(*) from information_schema.ins_databases")],
     "off": ["dbs"],
     "example": """-- 适用 TDengine 3.x，经 taosAdapter 的 REST 接口（默认 6041，Basic 认证）：
CREATE USER monitor PASS '强密码' SYSINFO 1;      -- SYSINFO 1 允许读取系统信息
-- 1) 地址填任一 taosAdapter 节点；每个 dnode 的资源指标可配合 taosKeeper 或主机监控。
-- 2) 只执行 select 查询，不写数据。"""},
    {"id": "iotdb", "name": "Apache IoTDB（工业时序）", "cat": "ts", "proto": "http", "port": 18080, "user_hint": "root",
     "items": [HS("up", "REST 接口", "/ping", parse="json", expr="code", ok=("200",), mp={"200": "正常"}),
               H("version", "版本", "/rest/v2/query", expr="values.0.0", t="text", body='{"sql":"show version"}'),
               H("nodes", "集群节点数", "/rest/v2/query", expr="count:values.2.*", body='{"sql":"show cluster"}'),
               H("nodes_bad", "非 Running 节点", "/rest/v2/query", expr="countif:values.2.*!=Running", warn=1, crit=1, body='{"sql":"show cluster"}'),
               H("dbs", "数据库数", "/rest/v2/query", expr="values.0.0", body='{"sql":"count databases"}'),
               H("series", "时间序列数", "/rest/v2/query", expr="values.0.0", body='{"sql":"count timeseries"}')],
     "off": ["series"],
     "example": """# IoTDB 1.x 通过 REST 服务（需在 iotdb-common.properties 开启 enable_rest_service=true，默认端口 18080）：
# 1) 创建只读用户并授权：CREATE USER monitor '强密码';  GRANT READ_SCHEMA ON root.** TO USER monitor;
#    （“集群节点数” 需要 MAINTAIN 权限：GRANT MAINTAIN ON root.** TO USER monitor;）
# 2) 地址填任一 DataNode 的 REST 地址，Basic 认证。"""},
    # ---------------- vector
    {"id": "milvus", "name": "Milvus", "cat": "vector", "proto": "http", "port": 9091, "no_user": True, "no_password": True,
     "items": [HS("health", "健康检查", "/healthz", parse="status"),
               H("collections", "集合数", "/metrics", parse="prom", expr="max:milvus_rootcoord_collection_num"),
               H("entities", "实体数", "/metrics", parse="prom", expr="sum:milvus_rootcoord_entity_num"),
               H("reqs", "代理请求", "/metrics", parse="prom", expr="sum:milvus_proxy_req_count", t="counter", unit="次/秒"),
               H("fail", "失败请求", "/metrics", parse="prom", expr='sum:milvus_proxy_req_count{status="fail"}', t="counter", unit="次/分",
                 scale=60, warn=1, crit=30),
               H("mem", "常驻内存", "/metrics", parse="prom", expr="sum:process_resident_memory_bytes", unit="MB", scale=1 / 1048576.0)],
     "off": ["entities"],
     "example": """# Milvus 2.x 的健康与指标在 9091 端口（/healthz、/metrics，只读，无需账号）：
# 1) 单机版地址填 Milvus 主机；集群版填 Proxy（或每个组件各建对象）。
# 2) K8s 部署：用集群内节点作探针，或通过 Service / Ingress 暴露 9091 给监控服务器。
# 指标名以 Milvus 2.3+ 为准，旧版本请在模板副本中调整。"""},
    {"id": "pinecone", "name": "Pinecone", "cat": "vector", "proto": "http", "port": 443, "tls": True, "scheme": "header:Api-Key", "no_user": True,
     "db_label": "索引名", "db_hint": "my-index",
     "items": [HS("ready", "索引状态", "https://api.pinecone.io/indexes/{database}", parse="json", expr="status.state", ok=("Ready",),
                  mp={"Ready": "就绪"}, hdr="X-Pinecone-API-Version: 2025-01"),
               H("vectors", "向量总数", "/describe_index_stats", expr="totalVectorCount", body="{}", hdr="X-Pinecone-API-Version: 2025-01"),
               H("fullness", "容量占用（Pod 索引）", "/describe_index_stats", expr="indexFullness", unit="", warn=0.8, crit=0.95, body="{}",
                 hdr="X-Pinecone-API-Version: 2025-01"),
               H("namespaces", "命名空间数", "/describe_index_stats", parse="jcount", expr="namespaces", body="{}",
                 hdr="X-Pinecone-API-Version: 2025-01"),
               H("latency", "统计接口响应", "/describe_index_stats", parse="time", unit="ms", warn=1000, crit=5000, body="{}",
                 hdr="X-Pinecone-API-Version: 2025-01")],
     "off": ["fullness"],
     "example": """# Pinecone 是托管服务，用 API Key（建议单独建一个只用于监控的 Key）：
# 1) 地址填索引的数据面主机，如 my-index-abc123.svc.us-east-1-aws.pinecone.io（控制台 → 索引 → Host），端口 443。
# 2) “索引名”填索引名称（用于读取状态）；密码栏填 API Key（以 Api-Key 请求头发送）。"""},
    {"id": "weaviate", "name": "Weaviate", "cat": "vector", "proto": "http", "port": 8080, "scheme": "bearer", "no_user": True,
     "items": [HS("ready", "就绪", "/v1/.well-known/ready"),
               H("version", "版本", "/v1/meta", expr="version", t="text"),
               H("nodes", "节点数", "/v1/nodes", expr="count:nodes.*.status"),
               H("unhealthy", "不健康节点", "/v1/nodes", expr="countif:nodes.*.status!=HEALTHY", warn=1, crit=1),
               H("objects", "对象数", "/v1/nodes?output=verbose", expr="sum:nodes.*.stats.objectCount"),
               H("shards", "分片数", "/v1/nodes?output=verbose", expr="sum:nodes.*.stats.shardCount")],
     "off": ["shards"],
     "example": """# 1) 启用了 API Key 认证时，为监控单独建一个只读 Key（AUTHENTICATION_APIKEY_ALLOWED_KEYS + 授权为 viewer），
#    密码栏填该 Key（Bearer 方式发送）；匿名访问可留空。
# 2) 地址填 Weaviate 服务（默认 8080；Weaviate Cloud 用 443 + TLS）。"""},
    {"id": "qdrant", "name": "Qdrant", "cat": "vector", "proto": "http", "port": 6333, "scheme": "header:api-key", "no_user": True,
     "items": [HS("health", "健康检查", "/healthz"),
               H("collections", "集合数", "/collections", parse="jcount", expr="result.collections"),
               H("vectors", "向量数", "/metrics", parse="prom", expr="sum:collections_vector_total"),
               H("fail", "失败的 REST 请求", "/metrics", parse="prom", expr="sum:rest_responses_fail_total", t="counter", unit="次/分", scale=60,
                 warn=1, crit=30),
               HS("cluster", "集群状态", "/cluster", parse="json", expr="result.status", ok=("enabled", "disabled"), level="warn"),
               H("peers", "集群节点", "/cluster", parse="jcount", expr="result.peers")],
     "off": ["cluster", "peers"],
     "example": """# 1) 配置了 api_key（或只读 read_only_api_key）时，密码栏填只读 Key，以 api-key 请求头发送。
# 2) 地址填 Qdrant 服务（REST 默认 6333；Qdrant Cloud 用 443 + TLS）。
# 3) /metrics 需要 Qdrant 1.x；集群模式请勾选“集群状态 / 集群节点”。"""},
    {"id": "pgvector", "name": "pgvector（PostgreSQL 扩展）", "cat": "vector", "proto": "pg", "port": 5432, "db_hint": "app",
     "items": PG_ITEMS + [Q("ext", "pgvector 版本", "SELECT COALESCE((SELECT extversion FROM pg_extension WHERE extname='vector'), '未安装')", t="text"),
                          Q("vindexes", "向量索引数", "SELECT count(*) FROM pg_indexes WHERE indexdef ILIKE '%USING hnsw%' OR indexdef ILIKE '%USING ivfflat%'"),
                          Q("vidx_size", "向量索引大小", "SELECT COALESCE(round(sum(pg_relation_size(format('%I.%I', schemaname, indexname)::regclass))/1048576.0, 1), 0) "
                            "FROM pg_indexes WHERE indexdef ILIKE '%USING hnsw%' OR indexdef ILIKE '%USING ivfflat%'", unit="MB")],
     "off": PG_OFF,
     "example": PG_EX + "\n-- pgvector：库名填装了 vector 扩展的业务库；向量索引大小需要 monitor 对这些索引有读取元数据的权限（pg_monitor 即可）。"},
    {"id": "tencent-vdb", "name": "腾讯云向量数据库", "cat": "vector", "proto": "http", "port": 80, "scheme": "bearer", "no_user": True,
     "db_label": "数据库名", "db_hint": "db-test",
     "items": [HS("up", "接口", "/database/list", body="{}"),
               H("dbs", "数据库数", "/database/list", parse="jcount", expr="databases", body="{}"),
               H("collections", "集合数", "/collection/list", parse="jcount", expr="collections", body='{"database":"{database}"}'),
               H("docs", "文档总数", "/collection/list", expr="sum:collections.*.documentCount", body='{"database":"{database}"}'),
               H("latency", "接口响应", "/database/list", parse="time", unit="ms", warn=500, crit=3000, body="{}")],
     "off": [],
     "example": """# 腾讯云向量数据库（Tencent Cloud VectorDB）HTTP 接口：
# 1) 控制台 → 实例 → 密钥管理：建议新建只读账号；密码栏填  account=账号&api_key=密钥  （以 Bearer 方式发送）。
# 2) 地址填实例内网地址（同 VPC 探针）或外网地址，端口 80（HTTPS 443 勾选 TLS）。
# 3) 实例的 CPU / 内存 / 存储使用率也可以在“公有云”中接入腾讯云账号后查看。"""},
    {"id": "aliyun-vector", "name": "阿里云向量检索服务（DashVector）", "cat": "vector", "proto": "http", "port": 443, "tls": True,
     "scheme": "header:dashvector-auth-token", "no_user": True, "db_label": "集合名", "db_hint": "my-collection",
     "items": [HS("up", "集合状态", "/v1/collections/{database}", parse="json", expr="output.status", ok=("SERVING",), mp={"SERVING": "服务中"}),
               H("collections", "集合数", "/v1/collections", parse="jcount", expr="output"),
               H("docs", "文档总数", "/v1/collections/{database}/stats", expr="output.total_doc_count"),
               H("fullness", "存储占用比例", "/v1/collections/{database}/stats", expr="output.index_completeness"),
               H("latency", "接口响应", "/v1/collections/{database}/stats", parse="time", unit="ms", warn=500, crit=3000)],
     "off": ["fullness"],
     "example": """# 阿里云向量检索服务 DashVector：
# 1) 控制台 → API-KEY 管理：新建一个只用于监控的 API-KEY；密码栏填该 Key（以 dashvector-auth-token 请求头发送）。
# 2) 地址填 Cluster Endpoint（控制台 → Cluster 详情），端口 443。
# 3) 阿里云 OpenSearch 向量检索版 / Milvus 版请分别使用 OpenSearch / Milvus 模板。"""},
]

BY_ID = {e["id"]: e for e in ENGINES}
SEED_VERSION = "1"
# 2.51: 升级时给内置数据库模板补上的新指标，以及已有监控对象自动勾选的新指标（引擎 → 指标标识）
UPGRADE_ITEMS = {"2.51": {"mysql": MYSQL_NEW, "mariadb": MYSQL_NEW, "tdsql": MYSQL_NEW, "goldendb": MYSQL_NEW}}
AUTO_ON = {"2.51": {"mysql": MYSQL_NEW + ["max_conn"], "mariadb": MYSQL_NEW + ["max_conn"]}}   # max_conn：连接数用满预测需要


def engine(eid):
    return next((e for e in ENGINES if e["id"] == eid), None)


def template_id(engine):
    return "db-" + engine


def builtin_templates():
    """[{id, name, descr, items}] for monitor_db's built-in seeding."""
    out = []
    cat = dict(CATS)
    for e in ENGINES:
        how = {"mysql": "MySQL 协议", "pg": "PostgreSQL 协议", "redis": "Redis 协议", "memcached": "Memcached 协议", "http": "HTTP 接口",
               "command": "探针上的客户端命令"}[e["proto"]]
        out.append({"id": template_id(e["id"]), "name": ("数据库 · " + e["name"])[:40],
                    "descr": ("%s · %s。只读查询，指标与阈值可在添加时选择和调整。" % (cat[e["cat"]], how))[:300], "items": e["items"]})
    return out


def public(e):
    """What the add-monitor form needs about one engine."""
    return {"id": e["id"], "name": e["name"], "cat": e["cat"], "proto": e["proto"], "port": e.get("port") or 0, "tls": bool(e.get("tls")),
            "scheme": e.get("scheme", ""), "template": template_id(e["id"]), "no_user": bool(e.get("no_user")),
            "no_password": bool(e.get("no_password")), "user_label": e.get("user_label", ""), "user_hint": e.get("user_hint", "monitor"),
            "db_label": e.get("db_label", ""), "db_hint": e.get("db_hint", ""), "probe": e["proto"] == "command",
            "example": e["example"].replace("{name}", e["name"]),
            "off": [k for k in e.get("off") or [] if any(i["key"] == k for i in e["items"])],
            "items": [{"key": i["key"], "name": i["name"], "type": i["type"], "unit": i.get("unit", ""), "warn": i.get("warn"),
                       "crit": i.get("crit"), "cmp": i.get("cmp", ">")} for i in e["items"]]}


def catalogue():
    cat = dict(CATS)
    return {"cats": [{"id": k, "name": v} for k, v in CATS], "engines": [dict(public(e), cat_name=cat[e["cat"]]) for e in ENGINES]}
