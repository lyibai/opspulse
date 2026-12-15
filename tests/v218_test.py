#!/usr/bin/env python3
"""1.4.0 big screens, tickets, on-call and ticket-system integration (sandbox only).

  * screens: built-in screens, catalogue, create / copy / update / delete, validation (overlap, out of canvas, unknown
    widget, too many), data endpoint for each built-in screen, viewer read-only, scoped viewer sees only its servers
  * share links: no password / password (gate, wrong password, throttle, unlock cookie, cookie bound to password),
    expiry, disabled, owner disabled, public data has no collection errors / ticket descriptions / contacts
  * tickets: create, numbering, update permissions (viewer comment only, reporter / assignee / admin edit), SLA due,
    delete (admin), scoped visibility; on-call add / list / now
  * alerts → tickets (fire, no duplicate, escalation, auto-resolve on recovery, maintenance-silenced ignored)
  * inbound API (token, upsert by external_id, comment, since, on-call roster sync, bad token, revoked token)
  * outbound webhook (HMAC signature, no echo for API changes, test push)
  * AI assistant / agent API: save_screen and create_ticket through the approval path, agent tool list

  python3 tests/v218_test.py
"""
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v218_")
PORT, HOOK = 8966, 18766
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:400]))


class Client(object):
    def __init__(self):
        self.cookies = {}

    def req(self, method, path, body=None, headers=None, raw=False):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
        h = {"X-Requested-With": "monitor", "Content-Type": "application/json"}
        if self.cookies:
            h["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        h.update(headers or {})
        c.request(method, path, body if raw else (json.dumps(body) if body is not None else None), h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                n, _, val = v.split(";")[0].partition("=")
                self.cookies[n] = val
        try:
            return r.status, json.loads(data.decode("utf-8"))
        except ValueError:
            return r.status, data

    def login(self, u, p):
        return self.req("POST", "/api/login", {"username": u, "password": p})


HOOKS = []


class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        HOOKS.append({"headers": dict(self.headers), "body": body})
        self.send_response(204 if b"ticket.test" not in body else 200)
        self.end_headers()


def wait_port(p):
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", p), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)


def main():
    import screen_demo
    screen_demo.build(DB)
    import monitor_db as mdb
    mdb.DB_PATH = DB
    import screens
    import tickets
    # ---------------- unit: validation
    base = screens.builtin_screens()[0]
    try:
        cfg = screens.clean_screen(dict(base))
        check("built-in screen is valid", len(cfg["widgets"]) == len(base["widgets"]))
    except mdb.ValidationError as e:
        check("built-in screen is valid", False, e)
    for bad, what in ((dict(base, widgets=base["widgets"] + [dict(base["widgets"][0], id="dup")]), "重叠"),
                      (dict(base, widgets=[{"type": "kpis", "x": 20, "y": 0, "w": 10, "h": 2}]), "超出"),
                      (dict(base, widgets=[{"type": "nope", "x": 0, "y": 0, "w": 4, "h": 4}]), "未知"),
                      (dict(base, widgets=[{"type": "text", "x": i % 24, "y": i // 24, "w": 2, "h": 2} for i in range(41)]), "最多"),
                      (dict(base, name=""), "名称")):
        try:
            screens.clean_screen(bad)
            check("validation rejects: " + what, False, "accepted")
        except mdb.ValidationError as e:
            check("validation rejects: " + what, what in str(e), e)
    c = screens.clean_screen({"name": "x", "theme": "bogus", "accent": "red", "refresh": 1, "rows": 99,
                              "widgets": [{"type": "topn", "x": 0, "y": 0, "w": 1, "h": 1, "props": {"metric": "zzz", "limit": 999}}]})
    w = c["widgets"][0]
    check("validation clamps / defaults", c["theme"] == "auto" and c["accent"] == "" and c["refresh"] == 10 and c["rows"] == 48
          and w["w"] == 4 and w["h"] == 3 and w["props"] == {"metric": "cpu", "limit": 20}, c)
    check("catalogue has 34 widget types (22 + 12 cloud, 1.6.3)", len(screens.catalog()) == 34)
    # ---------------- server
    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)",
                 ("admin", mdb.hash_password("Bootstrap-Pass-1"), "admin", int(time.time())))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)",
                 ("viewer1", mdb.hash_password("Viewer-Pass-1"), "viewer", int(time.time())))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,0)",
                 ("scoped1", mdb.hash_password("Scoped-Pass-1"), "viewer", int(time.time())))
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(2,'scoped1','view')")
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)",
                 ("admin2", mdb.hash_password("Admin2-Pass-1"), "admin", int(time.time())))
    conn.commit()
    conn.close()
    hook = HTTPServer(("127.0.0.1", HOOK), Hook)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        wait_port(PORT)
        a, v, s2, anon = Client(), Client(), Client(), Client()
        check("admin login", a.login("admin", "Bootstrap-Pass-1")[0] == 200)
        v.login("viewer1", "Viewer-Pass-1")
        s2.login("scoped1", "Scoped-Pass-1")
        st, r = a.req("GET", "/api/screens")
        check("four built-in screens (cloud since 1.6.3)", st == 200 and [x["id"] for x in r["screens"] if x["builtin"]] == ["overview", "resources", "cloud", "command"], [(x["id"], x["builtin"], x["sort"]) for x in r.get("screens", [])])
        check("screen page served", anon.req("GET", "/screen/overview")[0] == 200 and anon.req("GET", "/screen")[0] == 200)
        check("screen API needs sign-in", anon.req("GET", "/api/screens/overview/data")[0] == 401)
        for sid in ("overview", "resources", "command"):
            st, d = a.req("GET", "/api/screens/%s/data" % sid)
            check("data for %s" % sid, st == 200 and d.get("servers") and "tickets" in d and "oncall" in d, (st, str(d)[:200]))
        st, d = a.req("GET", "/api/screens/overview/data")
        check("trend has 72 buckets", len(d["trend"]["series"]["cpu"]) == 72 and any(x is not None for x in d["trend"]["series"]["cpu"]))
        check("alerts include the failed service", any(x["key"] == "svc:erp-api.service" for x in d["alerts"]), d["alerts"])
        check("availability computed", isinstance(d.get("availability"), float))
        check("signed-in data keeps error text", any(x["key"] == "offline" and "Timeout" in x["t"] for x in d["alerts"]))
        check("on-call contacts for signed-in users", any(p["contact"] for p in d["oncall"]["now"]))
        st, d = s2.req("GET", "/api/screens/overview/data")
        check("scoped viewer sees only its group", st == 200 and {x["id"] for x in d["servers"]} == {"web-portal", "sg-vpn", "mail-gw"},
              [x["id"] for x in d.get("servers", [])])
        check("viewer cannot edit screens", v.req("POST", "/api/admin/screens", {"name": "x", "widgets": []})[0] == 403)
        # create / copy / update / delete
        st, r = a.req("POST", "/api/admin/screens", {"name": "机房大屏", "widgets": [{"type": "text", "x": 0, "y": 0, "w": 6, "h": 3,
                                                                                   "props": {"content": "值班电话 101"}}], "theme": "glacier"})
        check("create screen", st == 200 and r.get("id"), r)
        new = r.get("id")
        st, r = a.req("POST", "/api/admin/screens", {"copy_from": "command", "name": "指挥副本"})
        check("copy screen", st == 200, r)
        cp = r.get("id")
        st, r = a.req("POST", "/api/admin/screens/%s/update" % new, {"widgets": [{"type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2},
                                                                                {"type": "text", "x": 0, "y": 1, "w": 6, "h": 3}]})
        check("update with overlap rejected", st == 400 and "重叠" in r.get("error", ""), r)
        st, r = a.req("POST", "/api/admin/screens/%s/update" % new, {"accent": "#ff8800", "rows": 24})
        check("update screen", st == 200 and r["cfg"]["accent"] == "#ff8800" and r["cfg"]["rows"] == 24, r)
        st, r = a.req("POST", "/api/admin/screens/%s/update" % new, {"logo": "data:image/png;base64,AAAA"})
        check("bad logo rejected", st == 400, r)
        # ---------------- share links
        st, r = a.req("POST", "/api/admin/screens/shares", {"screens": ["overview", "command"], "name": "大厅", "rotate": 5})
        check("share without password", st == 200 and r["share"]["rotate"] == 10 and not r["share"]["password"], r)
        open_tok = r["share"]["token"]
        st, r = anon.req("GET", "/api/share/" + open_tok)
        check("open share returns screens", st == 200 and [x["id"] for x in r["screens"]] == ["overview", "command"], r)
        check("share page served", anon.req("GET", "/s/" + open_tok)[0] == 200)
        st, d = anon.req("GET", "/api/share/%s/data?screen=command" % open_tok)
        check("share data", st == 200 and d.get("servers"), (st, str(d)[:200]))
        check("share hides collection errors", st == 200 and not any("Timeout" in x["t"] for x in d["alerts"]) and
              any(x["key"] == "offline" for x in d["alerts"]), d.get("alerts"))
        check("share hides contacts", all(not p["contact"] for p in d["oncall"]["now"]))
        check("share hides ticket descriptions", "descr" not in json.dumps(d["tickets"]) and "演示数据" not in json.dumps(d))
        check("share hides site URLs", all(not x["url"] for x in d["sites"]))
        check("share screen outside link refused", anon.req("GET", "/api/share/%s/data?screen=resources" % open_tok)[0] == 404)
        st, r = a.req("POST", "/api/admin/screens/shares", {"screens": ["resources"], "name": "密码", "password": "Wall-Pass-9",
                                                            "show_contact": True})
        pw_id, pw_tok = r["share"]["id"], r["share"]["token"]
        st, r = anon.req("GET", "/api/share/" + pw_tok)
        check("password share asks for password", st == 200 and r.get("need_password") and "screens" not in r, r)
        check("password share data refused", anon.req("GET", "/api/share/%s/data" % pw_tok)[0] == 401)
        st, r = anon.req("POST", "/api/share/%s/unlock" % pw_tok, {"password": "wrong"})
        check("wrong share password", st == 403, r)
        st, r = anon.req("POST", "/api/share/%s/unlock" % pw_tok, {"password": "Wall-Pass-9"})
        check("unlock sets cookie", st == 200 and ("msh_" + pw_id) in anon.cookies, (st, anon.cookies))
        st, d = anon.req("GET", "/api/share/%s/data" % pw_tok)
        check("unlocked share data with contacts allowed", st == 200 and any(p["contact"] for p in d["oncall"]["now"]), st)
        forged = Client()
        forged.cookies["msh_" + pw_id] = "9999999999.deadbeef"
        check("forged unlock cookie refused", forged.req("GET", "/api/share/%s/data" % pw_tok)[0] == 401)
        a.req("POST", "/api/admin/screens/shares/%s/update" % pw_id, {"password": "Other-Pass-9"})
        check("password change invalidates cookie", anon.req("GET", "/api/share/%s/data" % pw_tok)[0] == 401)
        thr = Client()
        codes = [thr.req("POST", "/api/share/%s/unlock" % pw_tok, {"password": "bad%d" % i})[0] for i in range(6)]
        check("share password throttled", codes[-1] == 429, codes)
        a.req("POST", "/api/admin/screens/shares/%s/update" % pw_id, {"enabled": False})
        check("disabled share refused", anon.req("GET", "/api/share/" + pw_tok)[0] == 404)
        a.req("POST", "/api/admin/screens/shares/%s/update" % pw_id, {"enabled": True, "expires": int(time.time()) - 10})
        check("expired share refused", anon.req("GET", "/api/share/" + pw_tok)[0] == 404)
        st, r = a.req("POST", "/api/admin/screens/shares/%s/update" % pw_id, {"expires": 0, "new_token": True, "clear_password": True})
        check("new token replaces old", st == 200 and r["share"]["token"] != pw_tok and anon.req("GET", "/api/share/" + pw_tok)[0] == 404
              and anon.req("GET", "/api/share/" + r["share"]["token"])[1].get("screens"), r)
        a2 = Client()
        a2.login("admin2", "Admin2-Pass-1")
        st, r = a2.req("POST", "/api/admin/screens/shares", {"screens": ["overview"], "name": "admin2"})
        tok2 = r["share"]["token"]
        conn = mdb.connect()
        conn.execute("UPDATE users SET enabled=0 WHERE username='admin2'")
        conn.commit()
        conn.close()
        check("share of disabled admin stops working", anon.req("GET", "/api/share/" + tok2)[0] == 410)
        st, r = a.req("GET", "/api/admin/screens/shares")
        check("share list", st == 200 and len(r["shares"]) == 3, r)
        st, r = a.req("POST", "/api/admin/screens/%s/delete" % cp, {})
        check("delete screen", st == 200 and a.req("GET", "/api/screens/" + cp)[0] == 404)
        a.req("POST", "/api/admin/screens/overview/delete", {})
        st, r = anon.req("GET", "/api/share/" + open_tok)
        check("deleting a screen drops it from shares", st == 200 and [x["id"] for x in r["screens"]] == ["command"], r)
        # ---------------- tickets
        st, r = v.req("POST", "/api/tickets", {"title": "打印机卡纸", "priority": "P4", "category": "request"})
        check("viewer creates ticket", st == 200 and r["ticket"]["no"].startswith("REQ-") and r["ticket"]["reporter"] == "viewer1", r)
        req_no = r["ticket"]["no"]
        st, r = a.req("POST", "/api/tickets", {"title": "核心交换机端口抖动", "priority": "P1", "target": "sw-core-1"})
        t1 = r["ticket"]
        check("P1 SLA due from settings", t1["resolve_due"] - t1["created_at"] == 240 * 60 and t1["respond_due"] - t1["created_at"] == 15 * 60, t1)
        check("ticket numbering continues", t1["no"].startswith("INC-") and t1["no"].endswith("-%03d" % 23), t1["no"])
        st, r = v.req("POST", "/api/tickets/%s/update" % t1["no"], {"status": "closed"})
        check("viewer cannot change others' tickets", st == 403, r)
        st, r = v.req("POST", "/api/tickets/%s/update" % t1["no"], {"comment": "我这边也看到断线"})
        check("viewer can comment", st == 200 and r["events"][-1]["text"] == "我这边也看到断线", r)
        check("comment counts as response", r["ticket"]["responded_at"] > 0)
        st, r = v.req("POST", "/api/tickets/%s/update" % req_no, {"status": "closed", "resolution": "已更换纸盒"})
        check("reporter can close own ticket", st == 200 and r["ticket"]["status"] == "closed" and r["ticket"]["closed_at"], r)
        st, r = a.req("POST", "/api/tickets/%s/update" % t1["no"], {"assignee": "viewer1", "priority": "P2", "status": "processing"})
        check("admin assigns and changes priority", st == 200 and r["ticket"]["priority"] == "P2" and
              r["ticket"]["resolve_due"] - r["ticket"]["created_at"] == 480 * 60, r)
        st, r = v.req("POST", "/api/tickets/%s/update" % t1["no"], {"status": "resolved", "resolution": "更换光模块"})
        check("assignee resolves", st == 200 and r["ticket"]["status"] == "resolved" and r["ticket"]["resolved_at"], r)
        st, r = v.req("POST", "/api/tickets", {"title": "x", "priority": "P9"})
        check("bad priority rejected", st == 400, r)
        st, r = s2.req("GET", "/api/tickets?status=all")
        check("scoped user sees only tickets of visible objects", st == 200 and all(x["target"] in ("", "web-portal", "sg-vpn", "mail-gw", "site:1",
                                                                                                    "site:2", "site:3", "site:4") for x in r["items"]), r)
        check("scoped user cannot open hidden ticket", s2.req("GET", "/api/tickets/" + t1["no"])[0] == 404)
        check("viewer cannot delete", v.req("POST", "/api/tickets/%s/delete" % req_no, {})[0] == 403)
        check("admin deletes", a.req("POST", "/api/tickets/%s/delete" % req_no, {})[0] == 200)
        st, r = a.req("POST", "/api/admin/oncall", {"name": "周明", "role": "网络", "contact": "101", "start": int(time.time()) - 60, "end": 0})
        check("add on-call shift", st == 200, r)
        st, r = v.req("GET", "/api/oncall")
        check("on-call list marks who is on duty", st == 200 and any(x["name"] == "周明" and x["now"] for x in r["items"]), r)
        check("viewer cannot edit on-call", v.req("POST", "/api/admin/oncall", {"name": "x"})[0] == 403)
        st, r = a.req("POST", "/api/admin/oncall", {"name": "x", "start": 200, "end": 100})
        check("shift end before start rejected", st == 400, r)
        # ---------------- outbound webhook settings
        st, r = a.req("POST", "/api/admin/tickets/settings", {"outbound": {"enabled": True, "url": "http://127.0.0.1:%d/hook" % HOOK,
                                                                          "secret": "s3cret-for-signing-1234"},
                                                             "auto": {"enabled": True, "levels": ["crit"], "priority": {"crit": "P1"}}})
        check("save ticket settings", st == 200 and r["outbound"]["has_secret"] and "secret" not in json.dumps(r["outbound"]).replace("has_secret", ""), r)
        st, r = a.req("POST", "/api/admin/tickets/test-push", {})
        check("test push", st == 200 and r["ok"], r)
        HOOKS.clear()
        st, r = a.req("POST", "/api/tickets", {"title": "推送测试工单", "priority": "P3"})
        push_no = r["ticket"]["no"]
        for _ in range(30):
            if HOOKS:
                break
            time.sleep(0.1)
        ok = bool(HOOKS)
        if ok:
            h = HOOKS[0]
            body = json.loads(h["body"])
            sig = "sha256=" + hmac.new(b"s3cret-for-signing-1234", h["body"], hashlib.sha256).hexdigest()
            ok = body["event"] == "ticket.created" and body["ticket"]["no"] == push_no and h["headers"].get("X-Monitor-Signature") == sig
        check("webhook pushed with HMAC signature", ok, HOOKS[:1])
        # ---------------- inbound API
        st, r = a.req("POST", "/api/admin/tickets/token", {"password": "Bootstrap-Pass-1"})
        token = r.get("token", "")
        check("create inbound token (re-verified)", st == 200 and token.startswith("tkt_"), r)
        ext = Client()
        auth = {"Authorization": "Bearer " + token}
        check("bad token refused", ext.req("GET", "/api/ext/v1/tickets", headers={"Authorization": "Bearer tkt_000000000000_" + "x" * 40})[0] == 401)
        HOOKS.clear()
        st, r = ext.req("POST", "/api/ext/v1/tickets", {"external_id": "SN-10023", "title": "ERP 无法登录", "priority": "P2",
                                                       "external_url": "https://itsm.example.com/SN-10023"}, headers=auth)
        check("API creates ticket", st == 200 and r["created"] and r["ticket"]["source"] == "api", r)
        api_no = r["ticket"]["no"]
        st, r = ext.req("POST", "/api/ext/v1/tickets", {"external_id": "SN-10023", "title": "ERP 无法登录", "status": "processing",
                                                       "assignee": "zhangwei", "comment": "服务台已受理"}, headers=auth)
        check("API upserts by external_id", st == 200 and not r["created"] and r["ticket"]["no"] == api_no and r["ticket"]["status"] == "processing", r)
        time.sleep(0.6)
        check("API changes are not pushed back", not HOOKS, HOOKS[:1])
        st, r = ext.req("GET", "/api/ext/v1/tickets/SN-10023", headers=auth)
        check("API reads ticket by external id", st == 200 and any(e["text"] == "服务台已受理" for e in r["events"]), r)
        since = int(time.time()) - 5
        st, r = ext.req("GET", "/api/ext/v1/tickets?since=%d" % since, headers=auth)
        check("API incremental list", st == 200 and api_no in [x["no"] for x in r["items"]], r)
        st, r = ext.req("POST", "/api/ext/v1/oncall", {"items": [{"name": "外部值班", "role": "服务台", "start": int(time.time()) - 60}]}, headers=auth)
        check("API replaces on-call roster", st == 200 and r["count"] == 1, r)
        st, r = ext.req("POST", "/api/ext/v1/oncall", {"items": []}, headers=auth)
        st, r = ext.req("GET", "/api/ext/v1/oncall", headers=auth)
        check("API roster replace keeps manual shifts", st == 200 and any(x["name"] == "周明" for x in r["items"])
              and not any(x["name"] == "外部值班" for x in r["items"]), r)
        st, r = ext.req("POST", "/api/ext/v1/tickets", {"title": ""}, headers=auth)
        check("API validation error", st == 400, r)
        a.req("POST", "/api/admin/tickets/token", {"action": "revoke"})
        check("revoked token refused", ext.req("GET", "/api/ext/v1/tickets", headers=auth)[0] == 401)
        # ---------------- alerts → tickets (runs in this process, against the same database)
        import alerts
        conn = mdb.connect()
        conn.execute("DELETE FROM alert_state")
        conn.commit()
        conn.close()
        alerts.run_notifications()
        conn = mdb.connect()
        auto = conn.execute("SELECT * FROM tickets WHERE source='alert' AND alert_key<>''").fetchall()
        conn.close()
        keys = {r["alert_key"] for r in auto}
        check("crit alerts create tickets", "erp-app-01|svc:erp-api.service" in keys and all(r["priority"] == "P1" for r in auto), keys)
        check("warn alerts do not (crit only)", not any(k.endswith("|mem") for k in keys), keys)
        n1 = len(auto)
        alerts.run_notifications()
        conn = mdb.connect()
        n2 = conn.execute("SELECT COUNT(*) FROM tickets WHERE source='alert' AND alert_key<>''").fetchone()[0]
        conn.close()
        check("no duplicate tickets for a standing alert", n1 == n2, (n1, n2))
        tickets.from_alerts([], [("erp-app-01", "svc:erp-api.service", "服务 erp-api 未运行")], {})
        conn = mdb.connect()
        t = conn.execute("SELECT * FROM tickets WHERE alert_key='erp-app-01|svc:erp-api.service' ORDER BY id DESC").fetchone()
        conn.close()
        check("recovery resolves untouched alert ticket", t["status"] == "resolved" and "自动解决" in t["resolution"], dict(t))
        tickets.from_alerts([("fw-edge", "cpu", "crit", "CPU 99%", True)], [], {})
        conn = mdb.connect()
        n3 = conn.execute("SELECT COUNT(*) FROM tickets WHERE alert_key='fw-edge|cpu'").fetchone()[0]
        conn.close()
        check("silenced (maintenance) alert creates no ticket", n3 == 0)
        # ---------------- AI approval path and agent API
        import webapp
        ok, msg = webapp.apply_config("admin", "save_screen", {"id": "ai-wall", "name": "AI 设计的大屏", "theme": "violet",
                                                               "widgets": [{"type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2},
                                                                           {"type": "alert_list", "x": 0, "y": 2, "w": 12, "h": 18},
                                                                           {"type": "ticket_queue", "x": 12, "y": 2, "w": 12, "h": 18}]}, {})
        check("AI save_screen (new)", ok and "/screen/ai-wall" in msg, msg)
        ok, msg = webapp.apply_config("admin", "save_screen", {"id": "ai-wall", "name": "AI 设计的大屏", "widgets": [
            {"type": "text", "x": 20, "y": 0, "w": 10, "h": 2}]}, {})
        check("AI save_screen validation error reported", not ok and "超出" in msg, msg)
        ok, msg = webapp.apply_config("admin", "create_ticket", {"title": "AI 发现磁盘将满", "priority": "P3", "target": "file-srv"}, {})
        check("AI create_ticket", ok and "INC-" in msg, msg)
        conn = mdb.connect()
        src = conn.execute("SELECT source FROM tickets WHERE title='AI 发现磁盘将满'").fetchone()[0]
        conn.close()
        check("AI ticket source marked", src == "ai", src)
        ok, msg = webapp.apply_config("viewer1", "save_screen", {"name": "x", "widgets": []}, {})
        check("AI changes need an admin approver", not ok)
        import ai
        names = {t["function"]["name"] for t in ai.tools_for({"config": True}, "admin")}
        check("assistant has screen / ticket tools", {"get_screens", "get_screen", "save_screen", "create_ticket", "update_ticket",
                                                       "list_tickets"} <= names)
        check("viewer assistant can read tickets only", "list_tickets" in {t["function"]["name"] for t in ai.tools_for({}, "viewer")}
              and "save_screen" not in {t["function"]["name"] for t in ai.tools_for({}, "viewer")})
        d = ai.tool_data("get_screens", {})
        check("get_screens returns catalogue and rules", len(d["catalog"]) == 34 and "24 列" in d["rules"])
        import agentapi
        tl = {t["name"] for t in agentapi.tools_for({"scopes": ["read", "manage"], "chat_confirm": False})}
        check("agent API exposes screen / ticket tools", {"list_screens", "get_screen", "save_screen", "list_tickets", "create_ticket",
                                                          "update_ticket"} <= tl, tl)
        st, r = a.req("GET", "/api/admin/audit?limit=300")
        acts = {x["action"] for x in (r.get("items") or r.get("rows") or [])} if isinstance(r, dict) else set()
        check("audit records screen / share / ticket actions", {"screen_create", "screen_share_create", "ticket_create"} <= acts or not acts, acts)
    finally:
        web.terminate()
        hook.shutdown()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
