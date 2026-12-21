#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.51 regression checks:
  - MySQL family templates: current lock waits, longest transaction, deadlocks; upgrade adds them to built-in templates
    and switches them on for existing MySQL / MariaDB objects (not for proxy-based TDSQL / GoldenDB);
  - database metrics go into the trend column and hourly rollups;
  - AIOps database risk: deviation from the 7-day baseline, lock waits piling up, long transaction holding locks,
    connection usage forecast;
  - lock chain: table parsing, literal masking, blocking roots, manual hint for client-command engines, AI tool;
  - device baselines: classification, auto / on / off, reboot, interface flapping and errors, VPN tunnels,
    camera group offline, firewall sessions, website response time and security headers (local HTTP server);
  - settings validation and UI wiring.
  python3 tests/v251_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v251_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_PASS": "Pass-v251-test"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
sys.path.insert(0, ROOT)
R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:400]))


def add_server(conn, sid, name, conn_type="device", snmp=None, note="", group_id=None, parent=""):
    now = int(time.time())
    conn.execute("INSERT INTO servers(id, name, conn_type, host, port, user, enabled, note, created_at, updated_at, snmp) "
                 "VALUES(?,?,?,?,?,?,1,?,?,?,?)", (sid, name, conn_type, "127.0.0.1", 161, "", note, now, now,
                                                   json.dumps(snmp or {})))
    if group_id is not None:
        conn.execute("UPDATE servers SET group_id=? WHERE id=?", (group_id, sid))
    if parent:
        try:
            conn.execute("UPDATE servers SET parent=? WHERE id=?", (parent, sid))
        except Exception:
            pass


def add_snap(conn, sid, ts, data, ok=1):
    import monitor_db as mdb
    conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)",
                 (ts, sid, ok, json.dumps(data) if data is not None else None, "" if ok else "timeout",
                  mdb.trend_metrics(data) if data else None))


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "nginx/1.18.0")
        self.end_headers()
        self.wfile.write(b"<html><title>t</title>ok</html>")

    def log_message(self, *a):
        pass


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    import dbtemplates
    import rollup
    import aiops
    import devbase
    import dblocks
    import tuning
    import db_poll
    conn = mdb.connect()
    rollup.ensure_schema(conn)
    aiops.ensure_schema(conn)
    now = int(time.time())

    # ---------- 1. templates
    my = {i["key"] for i in dbtemplates.engine("mysql")["items"]}
    check("mysql template has lock_cur / long_tx / deadlocks", {"lock_cur", "long_tx", "deadlocks"} <= my, my)
    ma = {i["key"]: i for i in dbtemplates.engine("mariadb")["items"]}
    check("mariadb deadlocks from Innodb_deadlocks", ma["deadlocks"]["expr"] == "Innodb_deadlocks", ma.get("deadlocks"))
    td = dbtemplates.engine("tdsql")
    check("tdsql new items off by default", {"lock_cur", "long_tx", "deadlocks"} <= set(td["off"]))
    check("template item count within limit", all(len(e["items"]) <= 40 for e in dbtemplates.ENGINES))

    # ---------- 2. upgrade of an existing installation
    for tid in ("db-mysql", "db-mariadb", "db-tdsql"):
        items = json.loads(conn.execute("SELECT items FROM templates WHERE id=?", (tid,)).fetchone()[0])
        old = [i for i in items if i["key"] not in dbtemplates.MYSQL_NEW]
        if tid == "db-mysql":
            for i in old:
                if i["key"] == "threads":
                    i["warn"] = 123                                  # user-edited threshold must survive
            old.append({"key": "custom_x", "name": "自定义", "proto": "sql", "query": "SELECT 1", "type": "gauge"})
        conn.execute("UPDATE templates SET items=? WHERE id=?", (json.dumps(old), tid))
    add_server(conn, "my1", "订单库", snmp={"template": "db-mysql", "items_on": ["up", "threads"], "db": {"engine": "mysql", "proto": "mysql"}})
    add_server(conn, "td1", "TDSQL", snmp={"template": "db-tdsql", "items_on": ["up", "threads"], "db": {"engine": "tdsql", "proto": "mysql"}})
    add_server(conn, "my2", "默认项", snmp={"template": "db-mysql", "db": {"engine": "mysql", "proto": "mysql"}})
    conn.execute("DELETE FROM meta WHERE k='db_items_2.51'")
    conn.commit()
    mdb._upgrade_db_items(conn.cursor(), dbtemplates)
    conn.commit()
    items = json.loads(conn.execute("SELECT items FROM templates WHERE id='db-mysql'").fetchone()[0])
    keys = [i["key"] for i in items]
    check("upgrade adds new items to built-in template", {"lock_cur", "long_tx", "deadlocks"} <= set(keys), keys)
    check("upgrade keeps user thresholds and custom items",
          any(i["key"] == "threads" and i.get("warn") == 123 for i in items) and "custom_x" in keys, items[:3])
    sn = json.loads(conn.execute("SELECT snmp FROM servers WHERE id='my1'").fetchone()[0])
    check("existing mysql object gets new items switched on", {"lock_cur", "long_tx", "deadlocks"} <= set(sn["items_on"]), sn)
    sn = json.loads(conn.execute("SELECT snmp FROM servers WHERE id='td1'").fetchone()[0])
    check("tdsql object not switched on automatically", "lock_cur" not in sn["items_on"], sn)
    sn = json.loads(conn.execute("SELECT snmp FROM servers WHERE id='my2'").fetchone()[0])
    check("object without explicit selection untouched", "items_on" not in sn, sn)
    mdb._upgrade_db_items(conn.cursor(), dbtemplates)               # second run is a no-op
    check("upgrade runs once", conn.execute("SELECT v FROM meta WHERE k='db_items_2.51'").fetchone() is not None)

    # ---------- 3. trend column / rollups
    data = {"kind": "device", "db": {"ok": True, "engine": "mysql"},
            "items": [{"key": "lock_cur", "name": "当前锁等待", "value": 4}, {"key": "threads", "name": "当前连接数", "value": 80},
                      {"key": "qps", "name": "QPS", "value": 9}, {"key": "long_tx", "name": "最长事务", "error": "x"}]}
    m = json.loads(mdb.trend_metrics(data))
    check("trend column keeps db items", m.get("i.lock_cur") == 4 and m.get("i.threads") == 80 and "i.qps" not in m
          and "i.long_tx" not in m, m)
    check("rollup reads db items", rollup.server_values(json.dumps(m)).get("i.lock_cur") == 4.0)
    fw = {"kind": "net", "fgt": {"sessions": 1200, "vpn": [{"name": "a", "state": "up"}, {"name": "b", "state": "down"}]}}
    m = json.loads(mdb.trend_metrics(fw))
    check("trend column keeps firewall sessions / vpn up", m.get("i.fw_sess") == 1200 and m.get("i.vpn_up") == 1, m)

    # ---------- 4. table parse + masking
    t = db_poll.pick(["waiting_pid", "waiting_query"], [[1, "UPDATE t SET a='secret' WHERE id=42"]] * 25, "table", "")
    check("table parse caps rows", len(t["rows"]) == 20 and t["cols"][0] == "waiting_pid")
    masked = dblocks.mask_sql("UPDATE orders SET phone='13800000000', amt=12.5 WHERE id=42 AND name='O''Brien'")
    check("literals masked", "13800000000" not in masked and "42" not in masked and "Brien" not in masked and "orders" in masked, masked)
    check("blocking roots", dblocks._roots([{"waiting_pid": 2, "blocking_pid": 1}, {"waiting_pid": 3, "blocking_pid": 1},
                                             {"waiting_pid": 4, "blocking_pid": 3}]) == [{"pid": "1", "blocked": 2}])
    add_server(conn, "ora1", "Oracle", snmp={"db": {"engine": "oracle", "proto": "command"}})
    conn.commit()
    r = dblocks.lock_chain(mdb.get_server(conn, "ora1"))
    check("client-command engine gets a manual query", r["hint"].startswith("SELECT") and not r["supported"], r)
    import snmp_probe
    orig = snmp_probe.run_poller

    def fake(server, params, quick=False):
        assert all(i["parse"] == "table" for i in params["db_items"])
        return True, {"db": {"ok": True}, "values": {
            "w1": {"error": "sys schema missing"},
            "w2": {"cols": ["waiting_pid", "waiting_query", "wait_age_secs", "blocking_pid", "blocking_query", "blocking_trx_secs"],
                   "rows": [[11, "UPDATE acc SET bal=bal-100 WHERE id=7", 35, 10, None, 400]]},
            "trx": {"cols": ["pid", "trx_secs", "state", "rows_locked", "query"], "rows": [[10, 400, "RUNNING", 3, None]]}}}, ""
    snmp_probe.run_poller = fake
    try:
        r = dblocks.lock_chain(mdb.get_server(conn, "my1"), use_cache=False)
    finally:
        snmp_probe.run_poller = orig
    check("lock chain falls back to the older query", len(r["waits"]) == 1 and r["waits"][0]["blocking_pid"] == 10, r)
    check("lock chain masks statements", "100" not in str(r["waits"][0]["waiting_query"]) and r["root"][0]["pid"] == "10", r)
    try:
        import demo
    except ImportError:                                 # 自用版没有演示模块
        import types
        demo = sys.modules["demo"] = types.SimpleNamespace(DEMO=False)
    calls = []
    snmp_probe.run_poller = lambda *a, **k: calls.append(1) or (False, {}, "x")
    old_demo, demo.DEMO = demo.DEMO, True
    try:
        r = dblocks.lock_chain(mdb.get_server(conn, "my1"), use_cache=False)
    finally:
        demo.DEMO = old_demo
        snmp_probe.run_poller = orig
    check("demo installs show a sample lock chain without connecting", r.get("demo") and r["waits"] and not calls
          and r["root"][0]["pid"] == "4170", r)
    import ai
    check("AI tool db_locks registered", any(t["function"]["name"] == "db_locks" for t in ai.DEVICE_TOOLS)
          and ai.DB_LOCK_TOOL["function"]["name"] == "db_locks")
    res, _ = ai.device_tool("db_locks", {"server_id": "my-none"})
    check("AI tool rejects unknown object", "error" in res)

    # ---------- 5. AIOps database risk
    add_server(conn, "pg1", "账务库", snmp={"template": "db-postgresql", "db": {"engine": "postgresql", "proto": "pg"}})
    hour0 = now - now % 3600
    for k in range(1, 8):
        v = {"i.waiting": [1, 2], "i.active": [10, 12], "i.long_tx": [5, 9]}
        conn.execute("INSERT INTO rollups(kind, obj, res, ts, n, ok, v) VALUES('s','pg1',3600,?,10,10,?)",
                     (hour0 - k * 86400, json.dumps(v)))
    base = {"kind": "device", "db": {"ok": True, "engine": "postgresql"}}
    # 8 collections 10 minutes apart: connection usage grows ~15 points per hour; the last 4 show lock waits piling up
    # and the same long transaction still running
    seq = [(1, 40, 5), (1, 43, 5), (1, 45, 5), (1, 48, 5), (1, 50, 30), (3, 53, 150), (5, 55, 270), (8, 58, 390)]
    for i, (w, cp, lt) in enumerate(seq):
        d = dict(base, items=[{"key": "waiting", "name": "锁等待", "value": w}, {"key": "conn_pct", "name": "连接使用率", "value": cp},
                              {"key": "long_tx", "name": "最长事务", "value": lt}, {"key": "active", "name": "执行中的会话", "value": 11}])
        add_snap(conn, "pg1", now - (len(seq) - 1 - i) * 600, d)
    conn.commit()
    servers = aiops._server_rows(conn)
    latest = aiops._latest(conn, servers)
    f = aiops._detect_db(conn, now, servers, latest, {"enabled": True, "sigma": 3, "ratio": 2, "hours": 6})
    fps = {x["target"].split("|", 1)[1] for x in f if x["target"].startswith("pg1|")}
    check("db baseline deviation (lock waits)", "base|waiting" in fps, [x["title"] for x in f])
    check("db lock waits piling up", any(x.startswith("lockup|") for x in fps), fps)
    check("long transaction holding locks", "holdlock" in fps, fps)
    check("connection usage forecast", "connfull" in fps, [x["title"] for x in f])
    check("normal metric not reported", "base|active" not in fps, fps)
    f2 = aiops._detect_db(conn, now, servers, latest, {"enabled": False})
    check("db risk can be switched off", f2 == [])

    # ---------- 6. device baselines
    conn.execute("INSERT INTO groups(name, sort) VALUES('一号仓库', 1)")
    gid = conn.execute("SELECT id FROM groups WHERE name='一号仓库'").fetchone()[0]
    add_server(conn, "sw1", "核心交换机", conn_type="snmp", snmp={"community": "x"})
    add_server(conn, "fw1", "出口防火墙", conn_type="snmp", snmp={"community": "x"})
    for i in range(3):
        add_server(conn, "cam%d" % i, "仓库摄像头%d" % i, snmp={"ping": True}, group_id=gid)
    add_server(conn, "box1", "无名设备", snmp={"ping": True}, note="#摄像头 门口")
    add_server(conn, "lin1", "vpn-gw", conn_type="ssh")
    conn.commit()
    srv = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM servers")}
    check("classify switch", devbase.categories(srv["sw1"], {"kind": "net", "vendor": "h3c"}) == {"network"})
    check("classify firewall + vpn", devbase.categories(srv["fw1"], {"kind": "net", "vendor": "fortinet",
                                                                      "fgt": {"vpn": [{"name": "a"}]}}) == {"firewall", "vpn"})
    check("classify camera by name", devbase.categories(srv["cam0"], {}) == {"camera"})
    check("classify by note tag", devbase.categories(srv["box1"], {}) == {"camera"})
    check("ssh server not classified without a tag", devbase.categories(srv["lin1"], {"os": "Linux"}) == set())

    def net(up, oper, err, vpn="up", sess=1000):
        return {"kind": "net", "vendor": "fortinet", "uptime_s": up, "sys_descr": "FortiGate v7.2",
                "ifs": [{"idx": 1, "name": "port1", "type": 6, "admin": "up", "oper": oper, "in_err": err, "out_err": 0}],
                "fgt": {"version": "v7.2.5", "sessions": sess, "vpn": [{"name": "branch-a", "state": vpn}, {"name": "branch-b", "state": "up"}]}}
    t0 = now - 3000
    states = [(9000, "up", 0, "up"), (9600, "down", 50, "down"), (10200, "up", 120, "up"), (60, "down", 300, "down"),
              (660, "up", 400, "up"), (1260, "down", 500, "down")]
    for i, (up, oper, err, vpn) in enumerate(states):
        add_snap(conn, "fw1", t0 + i * 500, net(up, oper, err, vpn, sess=30000 if i == len(states) - 1 else 1000))
        add_snap(conn, "sw1", t0 + i * 500, dict(net(100000 + i * 500, "up", 0), vendor="h3c", fgt=None, sys_descr="H3C Comware S6850"))
    for k in range(1, 8):
        conn.execute("INSERT OR REPLACE INTO rollups(kind, obj, res, ts, n, ok, v) VALUES('s','fw1',3600,?,10,10,?)",
                     (hour0 - k * 86400, json.dumps({"i.fw_sess": [1000, 1200], "i.vpn_up": [2, 2]})))
    for i in range(3):
        add_snap(conn, "cam%d" % i, now - 60, None if i < 2 else {"kind": "device"}, ok=0 if i < 2 else 1)
    add_snap(conn, "box1", now - 60, {"kind": "device"})
    devbase.ensure_schema(conn)
    # website with a local HTTP server (missing headers, version disclosure)
    httpd = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/" % httpd.server_address[1]
    conn.execute("INSERT INTO sites(name, url, enabled) VALUES('官网', ?, 1)", (url,))
    site_id = conn.execute("SELECT id FROM sites WHERE name='官网'").fetchone()[0]
    for k in range(1, 8):
        conn.execute("INSERT OR REPLACE INTO rollups(kind, obj, res, ts, n, ok, v) VALUES('w',?,3600,?,10,10,?)",
                     (str(site_id), hour0 - k * 86400, json.dumps({"ms": [100, 140]})))
    for j in range(5):
        conn.execute("INSERT INTO site_checks(ts, site_id, ok, status, ms) VALUES(?,?,1,200,900)", (now - 300 * j, site_id))
    conn.commit()
    servers = aiops._server_rows(conn)
    latest = aiops._latest(conn, servers)
    cfg = dict(tuning.DEFAULTS["devbase"])
    inv = devbase.inventory(conn)
    check("inventory", inv["camera"] and "fw1" in inv["firewall"] and "fw1" in inv["vpn"] and inv["network"] == ["sw1"]
          and inv["web"] == ["site:%d" % site_id], inv)
    check("auto mode follows inventory", devbase.active_cats(cfg, dict(inv, network=[])) == {"firewall", "vpn", "camera", "web"})
    check("on / off modes", devbase.active_cats(dict(cfg, network="on", web="off"), dict(inv, network=[])) ==
          {"firewall", "vpn", "camera", "network"})
    conn.execute("DELETE FROM devbase_state")
    conn.execute("INSERT INTO devbase_state(sid, ts, v) VALUES('fw1', ?, '{}')", (t0 - 1,))
    conn.execute("INSERT INTO devbase_state(sid, ts, v) VALUES('sw1', ?, '{}')", (t0 - 1,))
    conn.commit()
    f = devbase.detect(conn, now, servers, latest, cfg, aiops._finding, block=True)
    fps = {x["target"] for x in f}
    titles = [x["title"] for x in f]
    check("reboot detected", "fw1|reboot" in fps, titles)
    check("interface flapping", "fw1|ifflap" in fps, titles)
    check("interface errors", "fw1|iferr" in fps, titles)
    check("vpn tunnel flapping", "fw1|vpnflap" in fps, titles)
    check("vpn fewer tunnels than usual", "fw1|vpnless" in fps, titles)
    check("firewall sessions above baseline", "fw1|fwsess" in fps, titles)
    check("healthy switch has no finding", not any(x.startswith("sw1|") for x in fps), fps)
    check("camera group offline", any(x.startswith("cam|") for x in fps), titles)
    check("website slower than usual", "site:%d|slow" % site_id in fps, titles)
    check("website security headers", "site:%d|headers" % site_id in fps, titles)
    hd = next(x for x in f if x["target"] == "site:%d|headers" % site_id)
    check("headers finding names missing headers and version", "X-Content-Type-Options" in " ".join(hd["evidence"])
          and "nginx/1.18.0" in " ".join(hd["evidence"]), hd["evidence"])
    check("expose check off by default", not any(x.endswith("|expose") for x in fps))
    f = devbase.detect(conn, now, servers, latest, dict(cfg, enabled=False), aiops._finding, block=True)
    check("device baselines can be switched off", f == [])
    st = devbase.status(conn, cfg)
    check("status for settings page", [x["id"] for x in st] == ["network", "firewall", "vpn", "web", "camera"]
          and next(x for x in st if x["id"] == "camera")["count"] == 4, st)
    httpd.shutdown()

    # ---------- 7. settings
    t = tuning.clean(tuning.load(conn), {"devbase": {"camera": "off", "expose": True, "probe_hours": 72},
                                         "db_watch": {"ratio": 3, "hours": 12}})
    check("settings accepted", t["devbase"]["camera"] == "off" and t["devbase"]["expose"] and t["db_watch"]["hours"] == 12)
    for bad in ({"devbase": {"vpn": "maybe"}}, {"devbase": {"probe_hours": 5}}, {"db_watch": {"ratio": 0.5}}):
        try:
            tuning.clean(tuning.load(conn), bad)
            check("bad setting rejected %s" % bad, False)
        except mdb.ValidationError:
            check("bad setting rejected %s" % list(bad)[0], True)
    check("aiops kinds", aiops.KIND_LABEL.get("dbrisk") and aiops.KIND_LABEL.get("baseline"))

    # ---------- 8. UI wiring
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    adm = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    css = open(os.path.join(ROOT, "static", "style.css"), encoding="utf-8").read()
    web = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
    check("lock dialog in detail drawer", "data-dblocks" in app and "/db-locks" in app)
    check("device baseline settings", "tu_dv_camera" in adm and "devbase_status" in adm and "tu_db" in adm)
    check("mobile css for new screens", ".dbl-table td::before" in css and ".dvb-row" in css)
    check("api route", "/db-locks$" in web and "devbase.status" in web)
    conn.close()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
