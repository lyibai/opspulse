#!/usr/bin/env python3
"""1.4.1 demo mode (sandbox only): nightly reset (objects, history, alerts, tickets, on-call, screens, security), licence
installation, simulated collection ticks (incidents, alert tickets picked up and closed), visitor restrictions (allow-list,
data checks, no outbound tests, no lock-out, masked IPs, own session only), vendor admin unrestricted, reset keeps the vendor's
account and settings and removes visitor changes and sessions.

  python3 tests/demo_test.py
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="demo_")
PORT = 8983
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
                   "MONITOR_DEMO": "1", "MONITOR_DEMO_USERS": "demo"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:400]))


class Client(object):
    def __init__(self, ip=None):
        self.cookie, self.ip = "", ip

    def req(self, method, path, body=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
        h = {"X-Requested-With": "monitor", "Content-Type": "application/json"}
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.ip:
            h["X-Real-IP"] = self.ip
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        if sc and "monitor_session=" in sc:
            self.cookie = sc.split(";")[0]
        try:
            return r.status, json.loads(data.decode("utf-8"))
        except ValueError:
            return r.status, data

    def login(self, u, p):
        return self.req("POST", "/api/login", {"username": u, "password": p})


def _target(no):
    import monitor_db as mdb
    conn = mdb.connect()
    try:
        r = conn.execute("SELECT target FROM tickets WHERE no=?", (no,)).fetchone()
        return r[0] if r else ""
    finally:
        conn.close()


def start():
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "a"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.2)
    return web


def main():
    import monitor_db as mdb
    mdb.DB_PATH = DB
    mdb.init_db()
    import webapp
    webapp.bootstrap_admin()
    import demo
    import licensing
    lic = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "license_tool.py"), "issue", "--key",
                          os.environ.get("VENDOR_KEY", "/home/claude/vendor/opspulse-vendor-key.json"), "--licensee", "测试演示",
                          "--edition", "enterprise", "--nodes", "0", "--out", os.path.join(WORK, "demo.lic")],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    have_lic = lic.returncode == 0
    t0 = time.time()
    pw = demo.reset(licence_text=open(os.path.join(WORK, "demo.lic")).read() if have_lic else None, log=lambda *a: None)
    check("reset runs in under 30 s", time.time() - t0 < 30, time.time() - t0)
    conn = mdb.connect()
    n_obj = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
    n_snap = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    kinds = {r[0] for r in conn.execute("SELECT DISTINCT conn_type FROM servers")}
    check("objects of every kind", n_obj >= 80 and kinds == {"ssh", "windows", "snmp", "device"}, (n_obj, kinds))
    check("30 days of history", n_snap > 150000 and conn.execute("SELECT MIN(ts) FROM snapshots").fetchone()[0] < time.time() - 29 * 86400)
    check("websites and checks", conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0] == 11 and
          conn.execute("SELECT COUNT(*) FROM site_checks").fetchone()[0] > 5000)
    check("alert history", conn.execute("SELECT COUNT(*) FROM alert_events WHERE kind='fire'").fetchone()[0] > 300)
    check("tickets (open and closed)", conn.execute("SELECT COUNT(*) FROM tickets WHERE status='closed'").fetchone()[0] >= 40 and
          conn.execute("SELECT COUNT(*) FROM tickets WHERE status IN ('new','processing','pending')").fetchone()[0] >= 8)
    nos = [r[0] for r in conn.execute("SELECT no FROM tickets")]
    check("ticket numbers unique and dated", len(set(nos)) == len(nos) and any(not n.endswith(time.strftime("%Y%m%d") + "-001") for n in nos))
    check("on-call roster now", any(r["now"] for r in __import__("tickets").list_oncall(conn)))
    check("five screens", [r[0] for r in conn.execute("SELECT id FROM screens ORDER BY sort")] == ["global", "overview", "resources", "command", "luoyang"])
    check("templates incl. Modbus / HTTP devices", {"fc-pv", "fc-plc", "fc-crac", "ups-rfc1628"} <= {r[0] for r in conn.execute("SELECT id FROM templates")})
    import secscan
    assets = secscan.assets(conn)
    check("security data", len(assets) > 40 and any(a["crit"] for a in assets) and conn.execute("SELECT COUNT(*) FROM sec_history").fetchone()[0] > 500)
    b = json.loads(mdb.get_meta(conn, "branding"))
    check("branding and demo password on the sign-in page", b["name"] == "泛宸能源科技" and pw in b["login_note"])
    st = licensing.status(conn) if hasattr(licensing, "status") else None
    conn.close()
    if have_lic:
        check("licence installed (enterprise, unlimited)", st and st["edition"] == "enterprise" and st["max_nodes"] == 0, st)
    # ---------- simulation
    import alerts
    hit = None
    now = int(time.time()) // 300 * 300
    for t in range(now, now + 86400, 300):
        if demo.active(6, 75, 50, t)[0]:
            hit = t
            break
    demo.tick(hit)
    conn = mdb.connect()
    st_ = {(r["server_id"], r["key"]): r for r in conn.execute("SELECT * FROM alert_state")}
    check("scripted incident raises an alert", ("bne-erp-db01", "cpu") in st_, list(st_)[:10])
    tk = conn.execute("SELECT * FROM tickets WHERE alert_key='bne-erp-db01|cpu' ORDER BY id DESC").fetchone()
    check("alert creates a ticket", tk is not None and tk["source"] == "alert")
    conn.close()
    demo.tick(hit + 300)
    conn = mdb.connect()
    tk = conn.execute("SELECT * FROM tickets WHERE alert_key='bne-erp-db01|cpu' ORDER BY id DESC").fetchone()
    check("on-duty engineer picks it up", tk["status"] == "processing" and tk["assignee"], dict(tk))
    conn.close()
    end = hit
    while demo.active(6, 75, 50, end)[0]:
        end += 300
    demo.tick(end)
    demo.tick(end + 900)
    conn = mdb.connect()
    tk = conn.execute("SELECT * FROM tickets WHERE id=?", (tk["id"],)).fetchone()
    check("recovered alert: ticket resolved", tk["status"] == "resolved", dict(tk))
    conn.close()
    demo.tick()
    # ---------- web
    web = start()
    try:
        adm, v1, v2 = Client("203.0.113.50"), Client("203.0.113.61"), Client("198.51.100.77")
        check("vendor admin signs in", adm.login("admin", "Bootstrap-Pass-1")[0] == 200)
        for _ in range(7):
            Client("198.51.100.99").login("demo", "wrong-password")
        check("failed attempts cannot lock the demo account", v1.login("demo", pw)[0] == 200)
        v2.login("demo", pw)
        st, r = v1.req("GET", "/api/session")
        check("visitor is an administrator for viewing", r["user"]["role"] == "admin")
        for sid in ("global", "overview", "resources", "command"):
            st, d = v1.req("GET", "/api/screens/%s/data" % sid)
            check("screen %s data" % sid, st == 200 and len(d.get("servers", [])) >= 80, st)
        st, d = v1.req("GET", "/api/screens/luoyang/data")
        check("group screen shows only its group", st == 200 and d["servers"] and all(x["id"].startswith("lyg-") for x in d["servers"])
              and all(t["target"].startswith("lyg-") for t in d["tickets"]["items"])
              and all(e["kind"] != "ticket" or _target(e["target"]).startswith("lyg-") for e in d["events"]), sorted({x["id"][:4] for x in d.get("servers", [])}))
        denied = [("POST", "/api/me/password", {"old": pw, "new": "x" * 12}), ("POST", "/api/me/mfa/setup", {}),
                  ("POST", "/api/admin/users", {"username": "x", "password": "Xx-123456789", "role": "admin"}),
                  ("POST", "/api/admin/branding", {"name": "hacked"}), ("POST", "/api/admin/settings", {"notify": {"webhook": "http://x"}}),
                  ("POST", "/api/admin/settings/test-notify", {}), ("POST", "/api/admin/agent/tokens", {}),
                  ("POST", "/api/admin/servers/bne-dc01/test", {}), ("POST", "/api/admin/servers/bne-dc01/deploy", {"password": "x"}),
                  ("POST", "/api/admin/sites/1/check", {}), ("POST", "/api/admin/tickets/token", {}),
                  ("POST", "/api/admin/tickets/settings", {"outbound": {"enabled": True, "url": "http://x"}}),
                  ("POST", "/api/admin/storage/run", {}), ("POST", "/api/admin/license", {"text": "x"}), ("POST", "/api/admin/auth", {}),
                  ("POST", "/api/admin/security/run", {}), ("POST", "/api/admin/uploads", {}), ("POST", "/api/terminal/ticket", {}),
                  ("POST", "/api/admin/collect-now", {}), ("POST", "/api/ai/test", {}), ("GET", "/api/admin/sessions", None),
                  ("GET", "/api/terminal/ws", None)]
        bad = [(m, p, v1.req(m, p, b)[0]) for m, p, b in denied]
        check("visitor restrictions (%d endpoints)" % len(denied), all(c == 403 for _, _, c in bad), [x for x in bad if x[2] != 403])
        st, r = v1.req("POST", "/api/admin/settings", {"alerts": {"defaults": {"cpu": [80, 92]}}})
        check("visitor may change thresholds", st == 200, r)
        st, r = v1.req("POST", "/api/admin/servers", {"id": "visitor-srv", "name": "访客添加的服务器", "conn_type": "ssh", "host": "192.0.2.200",
                                                       "port": 22, "user": "root", "password": "secret", "group_id": 2})
        check("visitor adds a server without contacting it", st == 200 and r.get("ok") and "演示" in json.dumps(r, ensure_ascii=False), r)
        demo.tick()
        st, d = v1.req("GET", "/api/latest")
        check("simulator fills in the new server", st == 200 and (d.get("visitor-srv") or {}).get("ok") == 1, (d.get("visitor-srv") or {}))
        st, r = v1.req("POST", "/api/tickets", {"title": "访客工单", "priority": "P3"})
        check("visitor creates a ticket", st == 200, r)
        st, r = v1.req("POST", "/api/admin/screens/global/update", {"theme": "violet"})
        check("visitor edits a screen", st == 200, r)
        st, r = v1.req("POST", "/api/admin/oncall", {"name": "访客值班", "start": int(time.time())})
        check("visitor adds on-call", st == 200, r)
        st, r = adm.req("POST", "/api/admin/branding", {"login_note": "管理员改过的登录提示 " + pw})
        check("vendor admin is not restricted", st == 200, r)
        adm.req("POST", "/api/admin/settings", {"ai": {"enabled": False}})
        st, r = v1.req("GET", "/api/admin/audit")
        ips = {x["ip"] for x in r.get("items", [])}
        check("visitor sees masked IPs in the audit log", st == 200 and not any(i.startswith("203.0.113.") and not i.endswith("*") for i in ips)
              and any(i.endswith(".*.*") for i in ips), ips)
        st, r = adm.req("GET", "/api/admin/audit")
        check("vendor admin sees full IPs", any(x["ip"] == "203.0.113.61" for x in r["items"]))
        st, r = v1.req("GET", "/api/me/sessions")
        check("visitor sees only the own session", st == 200 and len(r["sessions"]) == 1, r)
        # ---------- nightly reset
        demo.reset(log=lambda *a: None)
        conn = mdb.connect()
        gone = not conn.execute("SELECT 1 FROM servers WHERE id='visitor-srv'").fetchone() and \
            not conn.execute("SELECT 1 FROM tickets WHERE title='访客工单'").fetchone() and \
            not conn.execute("SELECT 1 FROM oncall WHERE name='访客值班'").fetchone()
        theme = json.loads(conn.execute("SELECT cfg FROM screens WHERE id='global'").fetchone()[0])["theme"]
        thr = json.loads(mdb.get_meta(conn, "alert_settings") or "{}")
        note = json.loads(mdb.get_meta(conn, "branding"))["login_note"]
        lic_kept = bool(mdb.get_meta(conn, "license"))
        conn.close()
        check("reset removes visitor changes", gone and theme == "glacier" and not (thr.get("defaults") or {}).get("cpu") == [80, 92], (gone, theme, thr))
        check("reset keeps vendor settings (branding, licence)", note.startswith("管理员改过") and (lic_kept or not have_lic))
        check("reset signs visitors out", v1.req("GET", "/api/session")[1].get("auth") is False)
        check("vendor admin session survives", adm.req("GET", "/api/session")[1].get("auth") is True)
        check("demo password unchanged after reset", Client().login("demo", pw)[0] == 200)
        check("demo off: no restrictions", (setattr(demo, "DEMO", False) or demo.post_denied("demo", "/api/me/password", {}) is None)
              and (setattr(demo, "DEMO", True) or True))
    finally:
        web.terminate()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
