#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.40 高可用：租约选主 / 续约 / 超时接管 / 退出释放、接管审计、状态接口、
healthz 与 readyz、跨 Web 副本的会话保持。
Run: python3 -W ignore tests/v240_ha_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v240_ha_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "40" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import ha  # noqa: E402
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def expire_lease():
    conn = mdb.connect()
    try:
        row = conn.execute("SELECT v FROM meta WHERE k='lease:collector'").fetchone()
        if row:
            conn.execute("UPDATE meta SET v=? WHERE k='lease:collector'", ("1:" + row[0].split(":", 1)[1],))
            conn.commit()
    finally:
        conn.close()


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, headers)
            r = conn.getresponse()
            raw, hdrs = r.read(), {k.lower(): v for k, v in r.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return r.status, raw
        finally:
            conn.close()


def main():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        for name, role in (("admin", "admin"), ("viewer", "viewer")):
            conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                         "VALUES(?,?,?,1,1,'',?,1)", (name, mdb.hash_password("Passw0rd!x"), role, int(time.time())))
        conn.commit()
    finally:
        conn.close()

    a = ha.CollectorHA(node="node-a", lease_ttl=30)
    b = ha.CollectorHA(node="node-b", lease_ttl=30)
    check("首个节点成为主", a.tick() is True)
    check("第二个节点待命", b.tick() is False)
    check("主节点续约成功", a.tick(now=int(time.time()) + 20) is True)
    check("备节点仍待命", b.tick() is False)
    st = ha.cluster_status()
    roles = {n["node"]: n["role"] for n in st["nodes"]}
    check("状态页能看到两个节点角色", roles.get("node-a") == "active" and roles.get("node-b") == "standby", roles)
    check("状态页标明主节点", st["active_node"] == "node-a", st["active_node"])

    expire_lease()
    check("租约超时后备节点接管", b.tick(now=int(time.time()) + 1000) is True)
    check("原主节点退为待命", a.tick(now=int(time.time()) + 1100) is False)
    conn = mdb.connect()
    try:
        events = conn.execute("SELECT target FROM audit_log WHERE action='collector_takeover'").fetchall()
    finally:
        conn.close()
    check("接管写入操作日志", any(e[0] == "node-b" for e in events) and any(e[0] == "node-a" for e in events), events)

    b.stop()
    check("正常退出释放租约后备机立即可接管", a.tick(now=int(time.time()) + 1200) is True)
    st = ha.cluster_status()
    check("状态页记录接管事件", any(e["target"] == "node-b" for e in st["events"]), st["events"])
    check("租约令牌不出现在状态里", "lease:collector" not in json.dumps(st) and ":" not in str(st.get("lease_expires")), st)

    s1 = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    s2 = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    threading.Thread(target=s1.serve_forever, daemon=True).start()
    threading.Thread(target=s2.serve_forever, daemon=True).start()
    try:
        anon, admin, viewer = Client(s1.server_address[1]), Client(s1.server_address[1]), Client(s1.server_address[1])
        st, raw = anon.req("GET", "/healthz")
        check("healthz 无需登录且返回版本", st == 200 and json.loads(raw.decode("utf-8"))["ok"], st)
        st, raw = anon.req("GET", "/readyz")
        check("readyz 能读写数据库时返回 200", st == 200 and json.loads(raw.decode("utf-8"))["db"] == "rw", raw[:120])
        orig = mdb.connect
        mdb.connect = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down"))
        try:
            st, raw = anon.req("GET", "/readyz")
            check("数据库不可用时 readyz 返回 503", st == 503 and json.loads(raw.decode("utf-8"))["ok"] is False, st)
        finally:
            mdb.connect = orig
        admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        second = Client(s2.server_address[1])
        second.cookie = admin.cookie
        st, raw = second.req("GET", "/api/me/sessions")
        check("会话在另一个 Web 副本上仍有效", st == 200, st)
        st, raw = admin.req("GET", "/api/admin/ha")
        body = json.loads(raw.decode("utf-8"))
        check("管理员可读取 HA 状态", st == 200 and "nodes" in body and "events" in body, (st, raw[:120]))
        viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        st, raw = viewer.req("GET", "/api/admin/ha")
        check("只读账号不能读取 HA 状态", st == 403, st)
    finally:
        s1.shutdown()
        s1.server_close()
        s2.shutdown()
        s2.server_close()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
