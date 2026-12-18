"""1.6.7 database monitoring: built-in templates, connection settings, selected metrics, per-object thresholds, alerts.
Runs the real collector path (snmp_probe.collect_device -> snmp_poll + db_poll) against local test servers when they are
up (see tests/README.md: MariaDB 13306, MySQL 8 23306, PostgreSQL 15432, Redis 16379, Memcached 11311); a server that is
not running is skipped, not failed.
Run: python3 tests/v167_db_test.py"""
import json
import os
import socket
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v167db_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import alerts  # noqa: E402
import dbtemplates  # noqa: E402
import snmp_probe  # noqa: E402

R = []
SKIP = []

# Local test-only accounts (created for this sandbox, not used anywhere else)
LOCAL = {
    "mariadb": dict(port=13306, user="mon", password=os.environ.get("T_MY_PW", "My-test-1")),
    "mysql": dict(port=23306, user="mon", password=os.environ.get("T_MY8_PW", "My8-test-1")),
    "postgresql": dict(port=15432, user="mon", password=os.environ.get("T_PG_PW", "Pg-test-1"), database="postgres"),
    "redis": dict(port=16379, user="", password=os.environ.get("T_RD_PW", "Rp-test-1")),
    "memcached": dict(port=11311, user="", password=""),
}


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def up(port):
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def server(sid, engine, items_on=None, thr=None, **over):
    e = next(x for x in dbtemplates.catalogue()["engines"] if x["id"] == engine)
    c = dict(LOCAL[engine], **over)
    v = {"template": e["template"], "db": {"engine": engine, "proto": e["proto"], "port": c["port"], "user": c.get("user", ""),
                                           "password": c.get("password", ""), "database": c.get("database", "")}}
    if items_on:
        v["items_on"] = items_on
    if thr:
        v["thr"] = thr
    return {"id": sid, "name": sid, "conn_type": "device", "host": "127.0.0.1", "port": 161, "user": "", "jump": "",
            "snmp": mdb.clean_device(v)}


def main():
    cat = dbtemplates.catalogue()
    check("50 engines in 10 categories", len(cat["engines"]) == 50 and len(cat["cats"]) == 10, len(cat["engines"]))
    conn = mdb.connect()
    tpls = {t["id"]: t for t in mdb.list_templates(conn)}
    conn.close()
    missing = [e["template"] for e in cat["engines"] if e["template"] not in tpls]
    check("every engine has a seeded built-in template", not missing, missing)
    for t in dbtemplates.builtin_templates():
        try:
            mdb.clean_template(dict(t))
        except mdb.ValidationError as e:
            check("template %s valid" % t["id"], False, str(e))
    check("every example has content", all(len(e["example"]) > 40 for e in cat["engines"]))
    check("examples never carry a real-looking secret",
          not any("password=" in e["example"].lower() and "强密码" not in e["example"] and "<" not in e["example"]
                  for e in cat["engines"] if "password=" in e["example"].lower()))

    # settings validation
    try:
        mdb.clean_device({"template": "db-mysql", "db": {"engine": "mysql", "proto": "mysql", "port": 3306, "user": "a",
                                                         "database": "x; rm -rf /"}})
        check("database name with shell characters refused", False)
    except mdb.ValidationError:
        check("database name with shell characters refused", True)
    s1 = server("db1", "mariadb", items_on=["up", "threads", "bogus key!"], thr={"threads": [1, 2]})
    sn = mdb.snmp_of(s1)
    check("password sealed at rest", "My-test-1" not in s1["snmp"], s1["snmp"][:80])
    check("password readable for the collector", sn["db"]["password"] == LOCAL["mariadb"]["password"])
    check("invalid metric keys dropped", sn.get("items_on") == ["up", "threads"], sn.get("items_on"))
    pub = mdb.public_server(dict(s1))
    check("admin list never returns the password", pub["snmp"]["db"]["password"] == "" and pub["snmp"]["db"]["has_password"])
    kept = mdb.snmp_of({"snmp": mdb.clean_device({"template": "db-mariadb", "db": dict(sn["db"], password="")}, s1["snmp"])})
    check("blank password keeps the saved one", kept["db"]["password"] == LOCAL["mariadb"]["password"])
    other = mdb.snmp_of({"snmp": mdb.clean_device({"template": "db-mariadb", "db": dict(sn["db"], user="x", password="")}, s1["snmp"])})
    check("changing the account drops the old password", other["db"]["password"] == "")

    tpl = tpls["db-mariadb"]
    p = snmp_probe.device_params(s1, tpl)
    check("only the chosen metrics are polled", sorted(i["key"] for i in p.get("db_items", [])) == ["threads", "up"],
          p.get("db_items"))
    check("password not on the command line (poller via stdin)", "My-test-1" not in json.dumps(p.get("subst")))

    # live collection
    for engine, items in (("mariadb", None), ("mysql", None), ("postgresql", None), ("redis", None), ("memcached", None)):
        port = LOCAL[engine]["port"]
        if not up(port):
            SKIP.append(engine)
            continue
        s = server("t-" + engine, engine)
        ok, data, err = snmp_probe.collect_device(s)
        check("%s collected" % engine, ok and data.get("db", {}).get("ok"), err or (data or {}).get("db"))
        if not ok:
            continue
        vals = [i for i in data.get("items") or [] if i.get("value") not in (None, "")]
        check("%s returns values (%d of %d)" % (engine, len(vals), len(data.get("items") or [])), len(vals) >= 3,
              [(i["key"], i.get("value"), i.get("error")) for i in data.get("items") or []])
        check("%s version reported" % engine, bool(data["db"].get("version")), data["db"])
        al = alerts.device_alerts(data)
        check("%s healthy: no connection alert" % engine, not any(a["key"] == "db" for a in al), al)

    if up(13306):
        s = server("t-thr", "mariadb", items_on=["up", "threads"], thr={"threads": [0, 0]})
        ok, data, err = snmp_probe.collect_device(s)
        tp = {i["key"]: i for i in data.get("_tpl") or []}
        check("per-object threshold applied", tp.get("threads", {}).get("crit") == 0, tp.get("threads"))
        check("unselected metrics not shown", sorted(i["key"] for i in data.get("items") or []) == ["threads", "up"],
              [i["key"] for i in data.get("items") or []])
        bad = server("t-bad", "mariadb", password="wrong-pass")
        ok, data, err = snmp_probe.collect_device(bad)
        al = alerts.device_alerts(data or {})
        check("wrong password -> collection fails with the reason", not ok and "1045" in (err or ""), (ok, err))
        check("no per-item noise when the connection fails",
              not any(a["key"] not in ("db",) and "sql" in a.get("t", "") for a in al), al)
        okt, msg = snmp_probe.test_device(server("t-test", "mariadb"))
        check("connection test reports the database", "数据库连接正常" in msg, msg)
    down = server("t-down", "redis", port=1)
    ok, data, err = snmp_probe.collect_device(down)
    check("refused connection -> collection fails with the reason", not ok and "无法连接" in (err or ""), (ok, err))
    import socket
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)
    tcp_ok = server("t-tcp", "redis", port=1)
    sn2 = mdb.snmp_of(tcp_ok)
    sn2["tcp"] = [ls.getsockname()[1]]                   # some other port that answers
    tcp_ok["snmp"] = mdb.clean_device(sn2)
    ok, data, err = snmp_probe.collect_device(tcp_ok)
    ls.close()
    check("host reachable but database down -> one crit db alert",
          ok and [a["lv"] for a in alerts.device_alerts(data) if a["key"] == "db"] == ["crit"]
          and not any(a["key"].startswith("tpl:") for a in alerts.device_alerts(data)), (ok, err, data and alerts.device_alerts(data)))

    import db_poll
    class FakeMy(object):
        def __init__(self, host, port, user, password, database, tls, timeout):
            self.tls = tls
            self.conn_ms = 1
            self.version = "8.0"
            if not tls:
                raise db_poll.DbError("Authentication requires secure connection.")
        def query(self, q):
            return []
        def close(self):
            pass
    real = db_poll.CLIENTS["mysql"]
    db_poll.CLIENTS["mysql"] = FakeMy
    try:
        res = db_poll.db_values({"host": "h", "db": {"proto": "mysql", "host": "h", "port": 3306, "user": "u", "password": "p", "tls": False},
                                 "db_items": [{"key": "up", "parse": "meta", "expr": "up"}]})
    finally:
        db_poll.CLIENTS["mysql"] = real
    check("db: a MySQL server that requires TLS is retried with TLS automatically",
          res["_db"]["ok"] and res["_db"].get("tls_auto") and res["up"] == 1, res)

    # AI assistant: database monitors through add_server
    import ai
    import webapp
    a = {"conn_type": "device", "host": "10.0.0.5", "db_engine": "mysql", "db_user": "monitor", "items_on": ["up", "threads"],
         "thresholds": {"threads": [100, 200]}}
    check("AI: database password is asked in the approval dialog", ai.needs_input("add_server", a))
    check("AI: memcached needs no password", not ai.needs_input("add_server", {"conn_type": "device", "db_engine": "memcached"}))
    v = webapp.device_settings(a, {"_host": "10.0.0.5"}, {"db_password": "x-secret"})
    cfg = mdb.snmp_of({"snmp": mdb.clean_device(v)})
    check("AI: settings map to template, connection, metrics, thresholds",
          cfg["template"] == "db-mysql" and cfg["db"]["port"] == 3306 and cfg["db"]["password"] == "x-secret"
          and cfg["items_on"] == ["up", "threads"] and cfg["thr"] == {"threads": [100.0, 200.0]}, cfg)
    v = webapp.device_settings({"conn_type": "device", "host": "es1", "db_engine": "elasticsearch"}, {"_host": "es1"}, {})
    check("AI: HTTP engines get the API base URL and a port check", v["http_base"] == "http://es1:9200" and v["tcp"] == [9200], v)
    up_ = webapp.device_settings({"db_user": "monitor"}, dict(cfg, _host="10.0.0.5"), {})
    try:
        webapp.device_settings({"db_engine": "nosuchdb"}, {}, {})
        check("AI: unknown engine refused", False)
    except mdb.ValidationError:
        check("AI: unknown engine refused", True)
    ov = webapp.config_overview()
    short = [t for t in ov["templates"] if t["id"].startswith("db-") and "items" not in t]
    check("AI: unused database templates listed briefly", len(short) >= 45, len(short))
    check("AI: no database password in the configuration overview", "x-secret" not in json.dumps(ov, ensure_ascii=False))

    # selectable metrics on the other add pages
    blk = alerts.clean_alert_block({"off": ["cpu", "disk", "bogus"], "mem": [70, 80]}, partial=True)
    check("server: switched-off metrics validated", blk == {"off": ["cpu", "disk"], "mem": [70.0, 80.0]}, blk)
    acfg = {"defaults": dict(alerts.DEFAULT_ALERTS), "overrides": {"s1": blk}}
    snap = {"ts": __import__("time").time(), "ok": 1, "data": {"cpu_pct": 99, "mem_pct": 75, "disks": [{"mount": "/", "pct": 99}],
                                                                "load1": 0.1, "cpus": 2}}
    keys = [a["key"] for a in alerts.evaluate({"id": "s1", "conn_type": "ssh"}, snap, alerts.thresholds_for(acfg, "s1"))]
    check("server: no alert for switched-off metrics, own threshold used", keys == ["mem"], keys)
    import sites
    st = sites.clean_site({"name": "a", "url": "https://a.example/", "cert_warn": 0, "cert_crit": 0})
    check("site: certificate reminders can be switched off", st["cert_warn"] == 0)
    import cloudmon
    try:
        ca = cloudmon.clean_account({"name": "x", "provider": "aliyun", "cred_ref": "env:ALIYUN_RO", "metrics_off": ["mem", "net_in", "zz"]})
        check("cloud: switched-off metrics validated", ca["metrics_off"] == "mem,net_in", ca.get("metrics_off"))
    except cloudmon.ValidationError as e:
        check("cloud: switched-off metrics validated", False, str(e))
    from clouds import providers
    ad = providers.Aliyun.__new__(providers.Aliyun)
    ad.regions = ["cn-hangzhou"]
    ad.rtypes = lambda: [{"type": "ecs", "metrics": {"names": {"cpu": "CPUUtilization", "mem": "memory_usedutilization"}}}]
    ad.metrics_off = {"mem"}
    check("cloud: switched-off metrics are not queried", list(ad._rt({"type": "ecs"})["metrics"]["names"]) == ["cpu"])

    # databases / applications found on a host
    import appdiscover
    host = {"id": "web9", "conn_type": "ssh", "host": "10.1.1.9", "watch": json.dumps({"services": ["sshd.service"]})}
    data = {"services": ["nginx.service", "mariadb.service", "sshd.service"],
            "ports": [{"addr": "127.0.0.1:3306", "proc": 'users:(("mysqld",pid=1,fd=20))'},
                      {"addr": "0.0.0.0:80", "proc": 'users:(("nginx",pid=2,fd=6))'},
                      {"addr": "0.0.0.0:6379", "proc": ""},
                      {"addr": "[::]:9200", "proc": 'users:(("java",pid=3,fd=1))'},
                      {"addr": "0.0.0.0:22", "proc": 'users:(("sshd",pid=4,fd=3))'}],
            "containers": [{"name": "app1", "status": "Up"}]}
    sg = appdiscover.suggest(host, data, [])
    by = {(x["kind"], x.get("engine") or x.get("name") or x.get("url")): x for x in sg}
    check("discover: local-only MariaDB through this host as probe",
          by.get(("db", "mariadb"), {}).get("host") == "127.0.0.1" and by[("db", "mariadb")]["probe"] == "web9", sg)
    check("discover: Redis by port, Elasticsearch by Java + port", ("db", "redis") in by and ("db", "elasticsearch") in by, list(by))
    check("discover: nginx service + website + container", ("svc", "nginx.service") in by and ("site", "http://10.1.1.9/") in by
          and ("ctr", "app1") in by, list(by))
    check("discover: nothing for sshd", not any("sshd" in str(x) for x in sg))
    mon = {"id": "db9", "conn_type": "device", "host": "127.0.0.1",
           "snmp": mdb.clean_device({"probe": "web9", "template": "db-mariadb", "db": {"engine": "mariadb", "proto": "mysql", "port": 3306}})}
    sg2 = appdiscover.suggest(host, data, [mon], [{"url": "http://10.1.1.9/"}])
    check("discover: already monitored things left out", not any(x.get("engine") == "mariadb" or x["kind"] == "site" for x in sg2), sg2)
    win = appdiscover.suggest({"id": "w1", "conn_type": "windows", "host": "10.1.1.8"},
                              {"ports": [{"addr": "0.0.0.0:1433", "proc": "sqlservr.exe"}]}, [])
    check("discover: Windows SQL Server (client on a Linux probe)", win and win[0]["engine"] == "sqlserver" and win[0]["probe"] == "", win)
    multi = appdiscover.suggest({"id": "web10", "conn_type": "ssh", "host": "10.1.1.10"},
                                {"ports": [{"addr": "0.0.0.0:3306", "proc": "mysqld"},
                                           {"addr": "0.0.0.0:3307", "proc": "mysqld"},
                                           {"addr": "0.0.0.0:6379", "proc": "docker-proxy"}]}, [])
    check("discover: every database instance on its own port (same engine included)",
          len([x for x in multi if x["kind"] == "db" and x["engine"] == "mysql"]) == 2, multi)
    check("discover: docker-proxy on a database port is recognised", any(x.get("engine") == "redis" and x["port"] == 6379 for x in multi), multi)
    dual = appdiscover.suggest({"id": "db11", "conn_type": "ssh", "host": "10.1.1.11"},
                               {"ports": [{"addr": "127.0.0.1:5432", "proc": "postgres"},
                                          {"addr": "0.0.0.0:5432", "proc": "postgres"}]}, [])
    check("discover: a dual-stack database is not reported as local-only",
          len(dual) == 1 and not dual[0]["local_only"] and dual[0]["host"] == "10.1.1.11", dual)
    beam = appdiscover.suggest({"id": "mq12", "conn_type": "ssh", "host": "10.1.1.12"},
                               {"ports": [{"addr": "0.0.0.0:25672", "proc": "beam.smp"}]}, [])
    check("discover: an Erlang process outside Couchbase ports is not called Couchbase",
          not any(x.get("engine") == "couchbase" for x in beam), beam)
    web = appdiscover.suggest({"id": "web13", "conn_type": "ssh", "host": "10.1.1.13"},
                              {"ports": [{"addr": "0.0.0.0:8080", "proc": "nginx"}]}, [])
    check("discover: a web server on 8080 gets a website check",
          any(x["kind"] == "site" and x["url"] == "http://10.1.1.13:8080/" for x in web), web)
    import collector
    raw = ("@@BEGIN@@\n@@KV@@\nKV|cpus|2\n@@PORTS@@\n"
           "State Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
           "LISTEN 0 4096 127.0.0.1:3306 0.0.0.0:* users:((\"mysqld\",pid=1,fd=20))\n"
           "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=2,fd=6))\n"
           "@@END@@")
    cp = collector.parse_remote(raw)
    check("collector: listening ports keep the address and process name (both ss layouts)",
          cp and [(x["addr"], x["proc"]) for x in cp["ports"]] == [("127.0.0.1:3306", "mysqld"), ("0.0.0.0:80", "nginx")], cp and cp.get("ports"))
    raw_ns = ("@@BEGIN@@\n@@KV@@\nKV|cpus|2\n@@PORTS@@\n"
              "Active Internet connections (only servers)\n"
              "tcp 0 0 127.0.0.1:3306 0.0.0.0:* LISTEN 1234/mysqld\n"
              "@@END@@")
    cp_ns = collector.parse_remote(raw_ns)
    check("collector: netstat layout also keeps the process name",
          cp_ns and cp_ns["ports"] == [{"addr": "127.0.0.1:3306", "proc": "mysqld"}], cp_ns and cp_ns.get("ports"))

    # network devices: SNMP configured over SSH with the administrator's account
    import netcli
    stub = os.path.join(WORK, "fake-ssh")
    log = os.path.join(WORK, "fake-ssh.log")
    with open(stub, "w") as f:
        f.write("""#!/bin/sh
# fake network device: checks the password from SSH_ASKPASS, echoes the CLI session
echo "ARGV $*" >> %s
pw=$("$SSH_ASKPASS")
if [ "$pw" != "Dev-Admin-9" ]; then echo "Permission denied (password)." >&2; exit 255; fi
echo "<SW1>"
while IFS= read -r line; do
  echo "[SW1]$line"
  case "$line" in *badcmd*) echo "Error: Unrecognized command found at '^' position.";; esac
done
""" % log)
    os.chmod(stub, 0o755)
    old_bin = mdb.SSH_BIN
    mdb.SSH_BIN = stub
    try:
        c = netcli.clean({"vendor": "huawei", "host": "10.9.9.1", "user": "admin", "community": "opTestComm12345",
                          "sources": "10.0.0.5, 10.0.0.6"})
        pv = netcli.preview(c)
        check("netcli: preview masks the community, ACL limits sources",
              "opTestComm12345" not in "\n".join(pv) and "rule permit source 10.0.0.5 0" in pv and pv[-2:] == ["save", "y"], pv)
        ok, msg, out = netcli.apply(c, "Dev-Admin-9")
        check("netcli: applied through the CLI", ok and "snmp-agent community read cipher" in out, (msg, out[-300:]))
        check("netcli: community and password scrubbed from the output", "opTestComm12345" not in out and "Dev-Admin-9" not in out)
        argv_log = open(log).read()
        check("netcli: password never on the command line", "Dev-Admin-9" not in argv_log and "opTestComm12345" not in argv_log)
        ok, msg, out = netcli.apply(c, "wrong")
        check("netcli: wrong password reported", not ok and "密码" in msg, msg)
        probe = {"conn_type": "ssh", "user": "mon", "host": "10.0.0.5", "port": 22}
        netcli.apply(c, "Dev-Admin-9", probe)
        check("netcli: through the probe as a jump host", "ProxyCommand=" in open(log).read().splitlines()[-1])
        orig = netcli.commands
        netcli.commands = lambda v, cm, src: ["badcmd"]
        ok, msg, out = netcli.apply(c, "Dev-Admin-9")
        netcli.commands = orig
        check("netcli: device errors reported", not ok and "拒绝" in msg, msg)
        for v in netcli.VENDORS:
            assert netcli.commands(v, "opTestComm12345", ["10.0.0.5"])
        try:
            netcli.clean({"vendor": "cisco", "host": "10.9.9.1", "user": "admin", "community": "opTestComm12345", "sources": ""})
            check("netcli: refuses without an ACL source", False)
        except mdb.ValidationError:
            check("netcli: refuses without an ACL source", True)
    finally:
        mdb.SSH_BIN = old_bin

    if SKIP:
        print("SKIP (server not running): " + ", ".join(SKIP))
    print("%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
