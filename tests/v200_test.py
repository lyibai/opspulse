#!/usr/bin/env python3
"""2.0 scale to 5,000 objects (sandbox only).

  * collector nodes: create (token shown once, only its hash stored), assignment by group, the central collector skips
    node objects, node API needs the token (wrong token 401, throttled), assignments carry the objects (secrets
    included) and their templates, the node collects with the shared scheduler and uploads (gzip), results of objects
    not assigned to the node are rejected, rates computed on the node, heartbeat / version / backlog / public key /
    host-key fingerprints reported, token renewal locks the old one out, disabling a node locks it out
  * outage: central unreachable -> results stay in the node spool; failover to the second URL; replay in order once
    reachable; spool limits
  * node offline: one "collector node offline" alert, its objects not notified individually, overview says why
  * alert storm: one notification lists at most 40 lines plus a summary line
  * incremental overview: /api/latest?since= returns only changed objects, unknown build -> full, scoped users filtered
  * read workers: MONITOR_ROLE=reader answers the read APIs with the same session and nothing else
  * deleting a node hands its objects back to the central collector

  python3 tests/v200_test.py
"""
import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v200_")
PORT, RPORT = 8977, 8978
DB = os.path.join(WORK, "monitor.db")
NODE_DIR = os.path.join(WORK, "node")
from v218_test import Client, check, R, wait_port  # noqa: E402
import v218_test  # noqa: E402
v218_test.PORT = PORT
CENTRAL_ENV = {"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
               "MONITOR_SECRET": "v200-secret-" + "x" * 30, "MONITOR_COLLECT_QUIET": "1"}
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
# this process plays the node: its own database
os.environ.update({"OPSPULSE_NODE_DIR": NODE_DIR, "MONITOR_DB": os.path.join(NODE_DIR, "node.db"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(NODE_DIR, "known_hosts"), "MONITOR_KEY": os.path.join(NODE_DIR, "id"),
                   "OPSPULSE_NODE_TOFU": "0", "MONITOR_COLLECT_QUIET": "1"})


def central_db():
    import sqlite3
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def seed():
    env = dict(os.environ, **CENTRAL_ENV)
    code = r'''
import json, sys, time
sys.path.insert(0, %r)
VKEY = %r
import monitor_db as mdb
mdb.init_db()
conn = mdb.connect()
now = int(time.time())
conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
             (mdb.hash_password("Pass-admin-12345"), now))
conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('viewer',?,'viewer',1,1,'',?,0)",
             (mdb.hash_password("Pass-viewer-12345"), now))
mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
import licensing
key = json.load(open(VKEY))
# 仅构造本测试用的 v1 许可证，不给生产模块增加签发接口。
def test_license(payload, n, d):
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    k = (n.bit_length() + 7) // 8
    sig = pow(int.from_bytes(licensing._emsa(body, k), "big"), d, n).to_bytes(k, "big")
    text = licensing._b64e(body) + "." + licensing._b64e(sig)
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "-----BEGIN OPSPULSE LICENSE-----\n" + "\n".join(lines) + "\n-----END OPSPULSE LICENSE-----\n"
licensing.install(conn, test_license({"id": "T-200", "licensee": "Test", "email": "t@example.com", "edition": "enterprise",
                  "max_nodes": 0, "issued": "2026-12-07", "expires": "", "support_until": ""}, int(key["n"]), int(key["d"])))
for g in ("Site A", "Site B"):
    conn.execute("INSERT INTO groups(name, parent_id, sort, note, created_at) VALUES(?, NULL, 1, '', ?)", (g, now))
ga, gb = [r[0] for r in conn.execute("SELECT id FROM groups ORDER BY id")]
conn.execute("INSERT INTO group_members(group_id, username, level) VALUES(?, 'viewer', 'view')", (gb,))
for i in range(6):
    sid = "a%%d" %% i
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,group_id) "
                 "VALUES(?,?,'ssh',?,22,'m','',1,?,'',?,?,'',?)", (sid, "A-%%d" %% i, "198.18.1.%%d" %% (i + 1), i, now, now, ga))
conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,group_id) "
             "VALUES('ups1','UPS A','device','198.18.1.50',161,'','',1,50,'',?,?,?,?)",
             (now, now, json.dumps({"template": "ups-rfc1628", "community": "s3cret", "probe": "local"}), ga))
for i in range(3):
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,group_id) "
                 "VALUES(?,?,'ssh',?,22,'m','',1,?,'',?,?,'',?)", ("b%%d" %% i, "B-%%d" %% i, "198.18.2.%%d" %% (i + 1), 60 + i, now, now, gb))
conn.commit()
print(ga, gb)
''' % (ROOT, os.environ.get("VENDOR_KEY", "vendor/opspulse-vendor-key.json"))
    out = subprocess.run([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    txt = out.stdout.decode().strip().splitlines()
    return [int(x) for x in txt[-1].split()]


def start(env_extra=None, port=PORT):
    env = dict(os.environ, **CENTRAL_ENV)
    env.update({"MONITOR_PORT": str(port)})
    env.update(env_extra or {})
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], env=env, cwd=ROOT,
                         stdout=open(os.path.join(WORK, "web%d.log" % port), "w"), stderr=subprocess.STDOUT)
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.25)
    return p


def raw_req(method, path, body=None, headers=None, port=PORT):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request(method, path, body, headers or {})
    r = c.getresponse()
    data = r.read()
    try:
        return r.status, json.loads(data.decode())
    except ValueError:
        return r.status, data


def main():
    ga, gb = seed()
    web = start()
    try:
        a = Client()
        check("admin signs in", a.login("admin", "Pass-admin-12345")[0] == 200)
        code, r = a.req("POST", "/api/admin/nodes", {"id": "site-a", "name": "Site A node"})
        tok = r.get("token", "")
        check("node created, token shown once", code == 200 and tok.startswith("opn_"), r)
        c = central_db()
        row = dict(c.execute("SELECT * FROM collector_nodes WHERE id='site-a'").fetchone())
        check("only the token hash is stored", tok not in json.dumps(row) and len(row["token_hash"]) == 64)
        code, lst = a.req("GET", "/api/admin/nodes")
        check("node list hides the hash", code == 200 and "token_hash" not in json.dumps(lst) and lst["nodes"][0]["online"] is False)
        code, r = a.req("POST", "/api/admin/nodes", {"id": "Bad ID!", "name": "x"})
        check("invalid node id rejected", code == 400)
        code, r = a.req("POST", "/api/admin/nodes/site-a/assign", {"group_id": ga})
        check("group assigned to the node", code == 200 and r["assigned"] == 7, r)
        # central collector skips node objects
        env_backup = dict(os.environ)
        os.environ.update(CENTRAL_ENV)
        import importlib
        import monitor_db as mdb
        mdb.DB_PATH = DB
        import collector
        import licensing
        licensing.allowed = lambda s, conn=None: s
        collector.licensing = licensing
        due = {s["id"] for s in collector.due_servers()}
        check("central collector skips node objects", not any(x.startswith("a") or x == "ups1" for x in due) and "b0" in due, sorted(due))
        os.environ.clear()
        os.environ.update(env_backup)

        # ---------------- node API authentication
        code, _ = raw_req("GET", "/api/node/assignments", headers={"Authorization": "Bearer opn_wrong"})
        check("wrong token: 401", code == 401)
        code, _ = raw_req("GET", "/api/node/assignments")
        check("no token: 401", code == 401)
        hdr = {"Authorization": "Bearer " + tok}
        code, asg = raw_req("GET", "/api/node/assignments", headers=hdr)
        ids = {s["id"] for s in asg.get("servers") or []}
        check("assignments: the node's objects only", code == 200 and ids == {"a0", "a1", "a2", "a3", "a4", "a5", "ups1"}, ids)
        ups = [s for s in asg["servers"] if s["id"] == "ups1"][0]
        check("assignments carry the device secrets and template",
              "s3cret" in ups["snmp"] and any(t["id"] == "ups-rfc1628" for t in asg.get("templates") or []))

        # ---------------- the node itself (this process)
        mdb.DB_PATH = os.environ["MONITOR_DB"]
        import node as nodeapp
        importlib.reload(nodeapp)
        nodeapp.init_local()
        central = nodeapp.Central(["http://127.0.0.1:9", "http://127.0.0.1:%d" % PORT], tok)   # first URL is dead
        a1 = nodeapp.sync(central)
        lc = mdb.connect()
        local_ids = {r[0] for r in lc.execute("SELECT id FROM servers")}
        snmp_local = json.loads(lc.execute("SELECT snmp FROM servers WHERE id='ups1'").fetchone()[0])
        lc.close()
        check("failover: the second central URL answered", central.good == 1)
        check("node mirrors its objects locally (this machine removed)", local_ids == ids, local_ids)
        check("probe setting dropped on the node (polls locally)", "probe" not in snmp_local)
        col = nodeapp.install_collector()
        counter = {"n": 0}

        def fake(server):
            counter["n"] += 1
            if server["id"] == "a5":
                return False, None, "unreachable"
            return True, {"cpu_pct": 10, "mem_pct": 20, "disk_pct": 30, "net_rx_bytes": 1000 * counter["n"],
                          "net_tx_bytes": 500 * counter["n"], "load1": 0.2}, None
        col.collect_one = fake
        col.SCHED = col.Scheduler()
        col.SCHED.start_round(forced=True)
        col.SCHED.wait_round(10)
        lc = mdb.connect()
        spooled = lc.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
        lc.close()
        check("node collects into its spool", spooled == 7, spooled)
        up = nodeapp.Uploader(central)
        up.hostkeys = {"a0": "SHA256:test"}
        n = up.once()
        c = central_db()
        got = c.execute("SELECT COUNT(*) FROM snapshots WHERE server_id IN ('a0','a1','a2','a3','a4','a5','ups1')").fetchone()[0]
        nrow = dict(c.execute("SELECT * FROM collector_nodes WHERE id='site-a'").fetchone())
        check("upload stored on the central server", n == 7 and got == 7, (n, got))
        check("node reported version, backlog and host-key fingerprints",
              nrow["version"] and nrow["last_seen"] > 0 and "SHA256:test" in nrow["hostkeys"])
        lc = mdb.connect()
        left = lc.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
        lc.close()
        check("spool emptied after the central server confirmed", left == 0)
        # second round: rates computed on the node
        time.sleep(1.1)
        col.SCHED.start_round(forced=True)
        col.SCHED.wait_round(10)
        up.once()
        d = json.loads(c.execute("SELECT data FROM snapshots WHERE server_id='a0' ORDER BY id DESC LIMIT 1").fetchone()[0])
        check("network rates computed on the node", d.get("net_rx_rate") is not None, d)
        # results for objects not assigned to this node are rejected
        code, r = raw_req("POST", "/api/node/results", json.dumps({"results": [
            {"sid": "b0", "ts": int(time.time()), "ok": 1, "data": {"cpu_pct": 99}},
            {"sid": "a0", "ts": int(time.time()), "ok": 1, "data": {"cpu_pct": 11}}]}),
            dict(hdr, **{"Content-Type": "application/json"}))
        check("results of other objects rejected", code == 200 and r["stored"] == 1 and r["rejected"] == 1, r)
        body = gzip.compress(json.dumps({"results": [{"sid": "a1", "ts": int(time.time()), "ok": 1, "data": {"cpu_pct": 12}}]}).encode())
        code, r = raw_req("POST", "/api/node/results", body, dict(hdr, **{"Content-Encoding": "gzip"}))
        check("gzip upload accepted", code == 200 and r["stored"] == 1, r)

        # ---------------- outage and replay
        dead = nodeapp.Central(["http://127.0.0.1:9"], tok)
        up_dead = nodeapp.Uploader(dead)
        for _ in range(3):
            time.sleep(1.05)
            col.SCHED.start_round(forced=True)
            col.SCHED.wait_round(10)
        try:
            up_dead.once()
            failed = False
        except Exception:  # noqa: BLE001
            failed = True
        lc = mdb.connect()
        kept = lc.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
        lc.close()
        check("central unreachable: results kept in the spool", failed and kept == 21, (failed, kept))
        before = c.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        nodeapp.BATCH = 8
        n1 = up.once()
        n_all = n1
        while True:
            k = up.once()
            if not k:
                break
            n_all += k
        after = c.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        ts_order = [r[0] for r in c.execute("SELECT ts FROM snapshots WHERE server_id='a0' ORDER BY id")]
        check("replayed in batches and in order once reachable", n1 == 8 and n_all == 21 and after - before == 21
              and ts_order == sorted(ts_order), (n1, n_all, after - before))
        lc = mdb.connect()
        now = int(time.time())
        lc.execute("INSERT INTO node_spool(ts, sid, ok, data, error) VALUES(?, 'a0', 1, '{}', NULL)", (now - 9 * 86400,))
        nodeapp.SPOOL_ROWS = 3
        for _ in range(5):
            lc.execute("INSERT INTO node_spool(ts, sid, ok, data, error) VALUES(?, 'a0', 1, '{}', NULL)", (now,))
        lc.commit()
        nodeapp.trim(lc, now)
        left = lc.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
        lc.execute("DELETE FROM node_spool")
        lc.commit()
        lc.close()
        check("spool limits: older than 7 days dropped, oldest beyond the row limit dropped", left == 3, left)

        # ---------------- token renewal / disable
        code, r = a.req("POST", "/api/admin/nodes/site-a/token", {})
        tok2 = r.get("token", "")
        code1, _ = raw_req("GET", "/api/node/assignments", headers=hdr)
        code2, _ = raw_req("GET", "/api/node/assignments", headers={"Authorization": "Bearer " + tok2})
        check("renewed token works, old token locked out", code1 == 401 and code2 == 200, (code1, code2))
        a.req("POST", "/api/admin/nodes/site-a/update", {"enabled": False})
        code3, _ = raw_req("GET", "/api/node/assignments", headers={"Authorization": "Bearer " + tok2})
        check("disabled node locked out", code3 == 401)
        a.req("POST", "/api/admin/nodes/site-a/update", {"enabled": True})

        # ---------------- node offline: alerts
        c.execute("UPDATE collector_nodes SET last_seen=? WHERE id='site-a'", (int(time.time()) - 3600,))
        c.commit()
        os.environ.update(CENTRAL_ENV)
        mdb.DB_PATH = DB
        import alerts
        mdb.set_meta_conn = None
        cc = mdb.connect()
        mdb.set_meta(cc, "notify_settings", json.dumps({"enabled": True, "levels": ["crit", "warn"]}))
        cc.commit()
        cc.close()
        alerts.send = lambda *x, **k: None
        ev = alerts.run_notifications()
        fired = [e[1] for e in ev]
        check("one alert for the offline node", fired.count("node:site-a") == 1, fired)
        check("its objects are not notified one by one", not any(x.startswith("a") or x == "ups1" for x in fired), fired)
        code, lat = a.req("GET", "/api/latest")
        check("overview says the node is offline", lat["a0"].get("node_down") == "Site A node", lat["a0"].get("node_down"))
        # storm cap
        evs = [("fire", "x%d" % i, {"lv": "crit", "t": "down"}) for i in range(100)]
        title, lines, _ = alerts.format_events(evs, {}, {}, int(time.time()))
        check("alert storm: 40 lines plus a summary", len(lines) == 41 and "60" in lines[-1], (len(lines), lines[-1]))

        # ---------------- incremental overview
        code, f1 = a.req("GET", "/api/latest?since=0")
        check("incremental overview: first answer is complete", code == 200 and f1["full"] and len(f1["items"]) >= 10, list(f1)[:4])
        time.sleep(5.2)
        code, f2 = a.req("GET", "/api/latest?since=" + f1["build"])
        check("nothing changed: empty delta", code == 200 and not f2["full"] and f2["items"] == {}, (f2.get("full"), list(f2.get("items", {}))[:5]))
        c.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?, 'b1', 1, ?, NULL, ?)",
                  (int(time.time()), json.dumps({"cpu_pct": 77}), json.dumps({"cpu_pct": 77})))
        c.commit()
        time.sleep(5.2)
        code, f3 = a.req("GET", "/api/latest?since=" + f2["build"])
        check("one object changed: only it is sent", list(f3["items"]) == ["b1"], list(f3["items"]))
        code, f4 = a.req("GET", "/api/latest?since=unknown")
        check("unknown build: complete answer", f4["full"])
        v = Client()
        v.login("viewer", "Pass-viewer-12345")
        code, fv = v.req("GET", "/api/latest?since=0")
        check("incremental overview filtered per user", set(fv["items"]) == {"b0", "b1", "b2"}, sorted(fv["items"]))

        # ---------------- read worker
        reader = start({"MONITOR_ROLE": "reader"}, RPORT)
        try:
            ck = "; ".join("%s=%s" % kv for kv in a.cookies.items())
            h = {"Cookie": ck, "X-Requested-With": "monitor"}
            s1, r1 = raw_req("GET", "/api/latest?since=0", headers=h, port=RPORT)
            s2, _ = raw_req("GET", "/api/admin/nodes", headers=h, port=RPORT)
            s3, _ = raw_req("POST", "/api/admin/nodes", json.dumps({"id": "x", "name": "x"}), dict(h, **{"Content-Type": "application/json"}), port=RPORT)
            s4, _ = raw_req("GET", "/api/latest", port=RPORT)
            check("read worker answers the read APIs with the same session", s1 == 200 and r1["full"], s1)
            check("read worker refuses everything else", s2 == 404 and s3 == 405 and s4 == 401, (s2, s3, s4))
        finally:
            reader.terminate()
            reader.wait(5)

        # ---------------- delete node
        code, r = a.req("POST", "/api/admin/nodes/site-a/delete", {})
        back = c.execute("SELECT COUNT(*) FROM servers WHERE node<>''").fetchone()[0]
        check("deleting a node hands its objects back", code == 200 and r["released"] == 7 and back == 0, r)
        code, au = a.req("GET", "/api/admin/audit?limit=200")
        acts = json.dumps(au)
        check("node actions audited", "node_create" in acts and "node_assign" in acts and "node_delete" in acts)
    finally:
        web.terminate()
        web.wait(5)
    # front end
    adm = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    check("front end: collector nodes section and node choice", "nodesSection" in adm and "f_node" in adm)
    check("front end: incremental overview refresh", "/api/latest?since=" in app and "latestBuild" in app)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
