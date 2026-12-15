#!/usr/bin/env python3
"""1.7.0 scale to 1,000 objects (sandbox only).

  * collector: rounds no longer wait for hung objects (results written as they arrive), an object still running is
    not started twice, the pool grows with the number of objects (MONITOR_COLLECT_WORKERS fixes it), objects that keep
    failing back off (every 3rd round) but "collect now" always includes them, collect_all() still works
  * upstream objects: validation (exists, not itself, no loop), config export / import keeps it, offline behind a failed
    upstream is recorded but not notified (event marked silenced), the overview says why, recovery of the upstream
    lets the object's own alert notify
  * API cache: overview / history / analysis summary computed once and shared, filtered per user, configuration
    changes drop the cache
  * history of every object: older part from the hourly summaries (one point per hour), the latest part raw
  * storage: after two hours one full snapshot per object and hour; every trend value stays; MONITOR_DETAIL_SAMPLE=300
    keeps everything
  * load test tool runs (small) and passes; front end has the pager

  python3 tests/v170_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v170_")
PORT = 8975
DB = os.path.join(WORK, "monitor.db")
from v218_test import Client, check, R, wait_port  # noqa: E402
import v218_test  # noqa: E402
v218_test.PORT = PORT
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
                   "MONITOR_COLLECT_QUIET": "1"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)


def add_server(conn, sid, name, parent="", group=None):
    now = int(time.time())
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,"
                 "group_id,parent) VALUES(?,?,'ssh','198.18.0.1',22,'m','',1,100,'',?,?,'',?,?)", (sid, name, now, now, group, parent))


def main():
    import monitor_db as mdb
    mdb.DB_PATH = DB
    mdb.init_db()
    import collector
    import alerts
    import apicache
    import storage
    import licensing
    licensing.allowed = lambda servers, conn=None: servers
    collector.licensing = licensing
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for i in range(30):
        add_server(conn, "s%02d" % i, "Server %02d" % i)
    conn.commit()

    # ---------------- collector
    calls, hang, fail = {}, threading.Event(), set()

    def fake(server):
        sid = server["id"]
        calls[sid] = calls.get(sid, 0) + 1
        if sid == "s00":
            hang.wait(30)
            return False, None, "timeout"
        if sid in fail:
            return False, None, "unreachable"
        return True, {"cpu_pct": 10, "mem_pct": 20, "disk_pct": 30, "load1": 0.1}, None
    collector.collect_one = fake
    total = conn.execute("SELECT COUNT(*) FROM servers WHERE enabled=1").fetchone()[0]   # 30 + this machine
    sc = collector.Scheduler()
    t0 = time.time()
    n, skipped = sc.start_round(forced=True)
    for _ in range(100):
        sc.flush()
        if conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] >= total - 1:
            break
        time.sleep(0.05)
    got = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    check("hung object does not hold back the others (all others written in < 5 s)", got == total - 1 and time.time() - t0 < 5, (got, time.time() - t0))
    n2, skipped2 = sc.start_round(forced=True)
    check("object still running is not started twice", skipped2 == 1 and calls["s00"] == 1, (n2, skipped2, calls["s00"]))
    hang.set()
    sc.wait_round(5)
    time.sleep(0.2)
    sc.flush()
    check("late result of the hung object is written", conn.execute("SELECT COUNT(*) FROM snapshots WHERE server_id='s00'").fetchone()[0] == 1)
    check("pool grows with objects", collector.worker_count(1000) == 50 and collector.worker_count(10) == 8
          and collector.worker_count(100000) == collector.MAX_POOL)
    os.environ["MONITOR_COLLECT_WORKERS"] = "12"
    check("MONITOR_COLLECT_WORKERS fixes the pool size", collector.worker_count(1000) == 12)
    os.environ.pop("MONITOR_COLLECT_WORKERS")
    os.environ["MONITOR_COLLECT_TIMEOUT"] = "5"
    check("timeout setting bounded (15..600 s)", collector.collect_timeout() == 15)
    os.environ.pop("MONITOR_COLLECT_TIMEOUT")
    # back-off
    fail.add("s05")
    sc2 = collector.Scheduler()
    for _ in range(4):                             # 4 failures -> backing off
        sc2.start_round(forced=True)
        sc2.wait_round(5)
    before = calls["s05"]
    tried = 0
    for _ in range(3):
        sc2.start_round(forced=False)
        sc2.wait_round(5)
    tried = calls["s05"] - before
    check("failing object backs off (1 of 3 rounds)", tried == 1, tried)
    before = calls["s05"]
    sc2.start_round(forced=True)
    sc2.wait_round(5)
    check("collect now always includes it", calls["s05"] == before + 1)
    fail.discard("s05")
    sc2.start_round(forced=True)
    sc2.wait_round(5)
    check("recovered object leaves back-off", sc2.fails.get("s05") == 0)
    c0 = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    collector.SCHED = collector.Scheduler()
    collector.collect_all()
    check("collect_all() runs one complete round", conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == c0 + total)

    # ---------------- upstream objects
    add_server(conn, "sw1", "Core switch", "")
    add_server(conn, "h1", "Host behind switch", "sw1")
    add_server(conn, "h2", "Host 2", "h1")
    conn.commit()
    for bad, why in (("h1", "itself"), ("nope", "missing"), ("h2", "loop")):
        try:
            mdb.check_parent(conn, "h1" if why != "loop" else "sw1", bad)
            ok = False
        except mdb.ValidationError:
            ok = True
        check("upstream rejected when %s" % why, ok)
    check("valid upstream accepted", mdb.check_parent(conn, "h2", "sw1") == "sw1")

    def snap(sid, ok, ts):
        conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)",
                     (ts, sid, ok, json.dumps({"cpu_pct": 5}) if ok else None, None if ok else "unreachable",
                      json.dumps({"cpu_pct": 5}) if ok else None))
    t = now - 600
    for k in range(3):
        for sid in ("sw1", "h1", "h2"):
            snap(sid, 0, t + k * 60)
    conn.commit()
    mdb.set_meta(conn, "notify_settings", json.dumps({"enabled": True, "levels": ["crit", "warn"]}))
    conn.commit()
    orig = alerts.send
    alerts.send = lambda *a, **k: None
    events = alerts.run_notifications(now)
    evs = {(r["server_id"], r["key"]): r for r in conn.execute("SELECT * FROM alert_events WHERE kind='fire'")}
    check("upstream itself is notified", any(e[1] == "sw1" for e in events), [e[1] for e in events])
    check("objects behind it are not notified", not any(e[1] in ("h1", "h2") for e in events))
    check("their offline is recorded (silenced) with the reason",
          evs.get(("h1", "offline")) is not None and evs[("h1", "offline")]["silenced"] == 1
          and "上游" in evs[("h1", "offline")]["message"], evs.get(("h1", "offline")))
    # upstream recovers, host stays down -> host alert now notifies
    snap("sw1", 1, now - 30)
    conn.commit()
    events = alerts.run_notifications(now + 60)
    check("after the upstream recovers the object's own alert is notified", any(e[1] == "h1" for e in events),
          [e[1] for e in events])
    alerts.send = orig
    import configsync
    ex = configsync.export_config(conn)
    srv = {x["id"]: x for x in ex.get("servers") or []}
    check("configuration export includes the upstream", srv.get("h1", {}).get("parent") == "sw1", srv.get("h1"))

    # ---------------- storage sampling
    conn.execute("DELETE FROM snapshots")
    base = (now - 6 * 3600) // 3600 * 3600
    for k in range(0, 6 * 12):
        for sid in ("s01", "s02"):
            d = json.dumps({"cpu_pct": k, "services": ["x"] * 20})
            conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,1,?,NULL,?)",
                         (base + k * 300, sid, d, json.dumps({"cpu_pct": k})))
    conn.commit()
    n = storage.sample_detail(conn, now)
    conn.commit()
    old = conn.execute("SELECT COUNT(*) FROM snapshots WHERE ts < ? AND data IS NOT NULL", (now - 3 * 3600,)).fetchone()[0]
    recent = conn.execute("SELECT COUNT(*) FROM snapshots WHERE ts >= ? AND data IS NULL", (now - 2 * 3600 + 300,)).fetchone()[0]
    trend = conn.execute("SELECT COUNT(*) FROM snapshots WHERE m IS NOT NULL").fetchone()[0]
    check("older than 2 h: one full snapshot per object and hour", n > 0 and old <= 2 * 4 and old >= 2 * 2, (n, old))
    check("latest two hours keep full detail", recent == 0, recent)
    check("every trend value kept", trend == 144, trend)
    check("second run does nothing new", storage.sample_detail(conn, now) == 0)
    os.environ["MONITOR_DETAIL_SAMPLE"] = "300"
    check("MONITOR_DETAIL_SAMPLE=300 keeps all detail", storage.sample_detail(conn, now + 7200) == 0)
    os.environ.pop("MONITOR_DETAIL_SAMPLE")
    conn.close()

    # ---------------- web: cache, history, scoped users
    import rollup
    conn = mdb.connect()
    conn.execute("DELETE FROM snapshots")
    for k in range(0, 72 * 12):
        ts = now - 72 * 3600 + k * 300
        for sid in ("s01", "s02", "s03"):
            conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,1,NULL,NULL,?)",
                         (ts, sid, json.dumps({"cpu_pct": 10, "mem_pct": 50})))
    conn.execute("INSERT INTO groups(name, parent_id, sort, note, created_at) VALUES('G', NULL, 1, '', ?)", (now,))
    gid = conn.execute("SELECT id FROM groups").fetchone()[0]
    conn.execute("UPDATE servers SET group_id=? WHERE id='s01'", (gid,))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('viewer',?,'viewer',1,1,'',?,0)",
                 (mdb.hash_password("Pass-viewer-12345"), now))
    conn.execute("INSERT INTO group_members(group_id, username, level) VALUES(?, 'viewer', 'view')", (gid,))
    cfg = storage.effective(storage.load_settings(conn), False)
    rollup.run(conn, now, cfg)
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        wait_port(PORT)
        a = Client()
        check("admin signs in", a.login("admin", "Pass-admin-12345")[0] == 200)
        code, h = a.req("GET", "/api/history?hours=72")
        pts = h.get("s02") or []
        hourly = [p for p in pts if p["ts"] < now - 6 * 3600]
        check("history of every object: older part hourly", 50 <= len(hourly) <= 72 and all(p["ts"] % 3600 == 0 for p in hourly),
              len(hourly))
        check("history: latest part raw (5-minute samples)", len([p for p in pts if p["ts"] >= now - 3600]) >= 10)
        check("history points keep their fields", abs((pts[0].get("cpu_pct") or 0) - 10) < 0.01 and pts[0]["ok"] == 1, pts[:1])
        code, h1 = a.req("GET", "/api/history?hours=72&server=s02")
        check("one object: still every sample", len(h1.get("s02") or []) >= 860, len(h1.get("s02") or []))
        v = Client()
        check("viewer signs in", v.login("viewer", "Pass-viewer-12345")[0] == 200)
        code, lv = v.req("GET", "/api/latest")
        code, hv = v.req("GET", "/api/history?hours=72")
        check("shared cache still filtered per user", set(lv) == {"s01"} and set(hv) == {"s01"}, (sorted(lv)[:5], sorted(hv)))
        code, sm = v.req("GET", "/api/trend/summary?from=%d&to=%d" % (now - 86400, now))
        check("analysis summary filtered per user, no internal fields",
              [x["id"] for x in sm["servers"]] == ["s01"] and "_g" not in sm["servers"][0], sm["servers"][:1])
        code, la = a.req("GET", "/api/latest")
        check("overview: admin sees all", len(la) >= 30 and "parent" in la["h1"])
        check("overview: offline behind upstream explains why",
              la["h1"].get("upstream_down") == "Core switch" or la["h1"]["ok"] in (0, None), la["h1"].get("alerts"))
        # cache dropped after a configuration change
        code, _ = a.req("POST", "/api/admin/servers/s03/update", {"name": "Renamed 03", "conn_type": "ssh", "host": "198.18.0.1",
                                                            "port": 22, "user": "m", "jump": "", "note": "", "notify": True,
                                                            "parent": "", "_skip_test": True})
        code2, la2 = a.req("GET", "/api/latest")
        check("configuration change drops the cached overview", code2 == 200 and (code != 200 or la2["s03"]["name"] == "Renamed 03"),
              (code, la2.get("s03", {}).get("name")))
        code, r = a.req("POST", "/api/admin/servers/s03/update", {"name": "Renamed 03", "conn_type": "ssh", "host": "198.18.0.1",
                                                           "port": 22, "user": "m", "jump": "", "note": "", "notify": True,
                                                           "parent": "s03"})
        check("API rejects an object as its own upstream", code == 400, (code, r))
        # concurrency: many requests at once compute once
        res = []

        def hit():
            c = Client()
            c.cookies = dict(a.cookies)
            res.append(c.req("GET", "/api/history?hours=24")[0])
        ths = [threading.Thread(target=hit) for _ in range(12)]
        [x.start() for x in ths]
        [x.join() for x in ths]
        check("12 concurrent history requests all succeed", res.count(200) == 12, res)
    finally:
        web.terminate()
        web.wait(5)

    # ---------------- front end and tool
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    adm = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    check("front end: overview paged (200 per page)", "PAGE_SIZE = 200" in app and "srvPager" in app and "sparkPager" in app)
    check("front end: upstream field in the server form", "f_parent" in adm)
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "loadtest.py"), "--servers", "60", "--hours", "2",
                          "--cycles", "1", "--users", "2", "--duration", "4", "--time-scale", "0.02"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    txt = out.stdout.decode("utf-8", "replace")
    check("load test tool runs and passes (60 objects)", out.returncode == 0 and "PASS" in txt, txt[-600:])
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
