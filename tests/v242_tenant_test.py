#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.42 多租户：对象 / 告警 / 审计 / 报表 / AI 隔离、分组双重过滤、配额、
租户管理员边界、通知邮件路由、启停与会话撤销、旧数据兼容。
Run: python3 -W ignore tests/v242_tenant_test.py
"""
import copy
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v242_tenant_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "42" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import aiops  # noqa: E402
import alerts  # noqa: E402
import reportdefs  # noqa: E402
import tenants  # noqa: E402
import webapp  # noqa: E402
import licensing  # noqa: E402

# 多租户功能回归使用不限量测试许可；生产环境仍执行 licensing.can_add 的开源版与许可证上限。
licensing.can_add = lambda conn: (True, "")

R = []
NOW = int(time.time())


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, headers)
            response = conn.getresponse()
            raw = response.read()
            hdrs = {k.lower(): v for k, v in response.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return response.status, raw
        finally:
            conn.close()

    def json(self, method, path, body=None):
        status, raw = self.req(method, path, body)
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            data = {"raw": raw.decode("utf-8", "replace")}
        return status, data

    def login(self, username):
        return self.json("POST", "/api/login", {"username": username, "password": "Passw0rd!x"})


def user_body(username, role, tenant_id, all_groups=True):
    return {"username": username, "password": "Passw0rd!x", "role": role, "tenant_id": tenant_id,
            "all_groups": all_groups, "note": "v242"}


def seed_objects(t1, t2):
    conn = mdb.connect()
    try:
        now = int(time.time())
        cur = conn.execute("INSERT INTO groups(name,parent_id,note,created_at,updated_at) VALUES('共享组',NULL,'',?,?)", (now, now))
        g1 = cur.lastrowid
        cur = conn.execute("INSERT INTO groups(name,parent_id,note,created_at,updated_at) VALUES('另一组',NULL,'',?,?)", (now, now))
        g2 = cur.lastrowid
        for sid, name, tid, gid in (("a-one", "甲-1", t1, g1), ("a-two", "甲-2", t1, g2), ("b-one", "乙-1", t2, g1)):
            conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id,tenant_id,created_at,updated_at) "
                         "VALUES(?,?, 'agent','',22,'',1,?,?,?,?)", (sid, name, gid, tid, now, now))
        # 模拟旧版本写入：不显式给 tenant_id，默认值必须是平台 0。
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id,created_at,updated_at) "
                     "VALUES('old-row','旧平台对象','agent','',22,'',1,NULL,?,?)", (now, now))
        for name, tid, gid in (("甲网站", t1, g1), ("乙网站", t2, g1), ("旧平台网站", 0, None)):
            conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,group_id,tenant_id,created_at,updated_at) "
                         "VALUES(?, 'https://example.invalid/',1,1,21,7,'',?,?,?,?)", (name, gid, tid, now, now))
        site_ids = {r["name"]: r["id"] for r in conn.execute("SELECT id,name FROM sites")}
        conn.execute("INSERT INTO group_members(group_id,username,level,added_by,added_at) VALUES(?,?,?,?,?)",
                     (g1, "t1viewer", "view", "admin", now))
        for target, tid in (("a-one", t1), ("a-two", t1), ("b-one", t2), ("local", 0),
                            ("site:%d" % site_ids["甲网站"], t1), ("site:%d" % site_ids["乙网站"], t2)):
            conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,tenant_id) "
                         "VALUES(?,?,?,?,?,?,0,?)", (now, target, "cpu", "crit", "fire", target + " 告警", tid))
        aiops.ensure_schema(conn)
        for target, title in (("a-one", "甲一发现"), ("a-two", "甲二发现"), ("b-one", "乙发现")):
            aiops._save(conn, aiops._finding("capacity", target, title, target_name=target), now)
        conn.commit()
        return g1, g2, site_ids
    finally:
        conn.close()


def main():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        for name, role in (("admin", "admin"), ("pviewer", "viewer")):
            conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,tenant_id) "
                         "VALUES(?,?,?,1,1,'',?,1,0)", (name, mdb.hash_password("Passw0rd!x"), role, int(time.time())))
        conn.commit()
    finally:
        conn.close()

    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    admin, pviewer = Client(port), Client(port)
    try:
        st, body = admin.login("admin")
        check("平台管理员登录", st == 200 and body.get("ok"), (st, body))
        st, body = pviewer.login("pviewer")
        check("平台只读账号登录", st == 200, (st, body))
        st, body = Client(port).json("GET", "/api/admin/tenants")
        check("匿名不能读取租户", st == 401, (st, body))
        st, body = pviewer.json("GET", "/api/admin/tenants")
        check("只读账号不能管理租户", st == 403, (st, body))

        ids = {}
        for key, name, quota, email in (("t1", "甲租户", 5, "a-alerts@example.com"),
                                       ("t2", "乙租户", 0, "b-alerts@example.com"),
                                       ("t3", "配额租户", 1, ""), ("t4", "空租户", 0, "")):
            st, body = admin.json("POST", "/api/admin/tenants", {"name": name, "quota": quota, "notify_email": email})
            ids[key] = (body.get("tenant") or {}).get("id")
            check("创建租户 " + name, st == 200 and bool(ids[key]), (st, body))
        t1, t2, t3, t4 = (ids[k] for k in ("t1", "t2", "t3", "t4"))
        st, body = admin.json("POST", "/api/admin/tenants", {"name": "甲租户"})
        check("同名租户被拒绝", st == 400, (st, body))
        st, body = admin.json("GET", "/api/admin/tenants")
        check("租户列表含对象统计与平台统计", st == 200 and len(body.get("tenants", [])) == 4 and "platform" in body, body)

        for username, role, tid, allg in (("t1admin", "admin", t1, True), ("t1viewer", "viewer", t1, False),
                                          ("t2admin", "admin", t2, True), ("t3admin", "admin", t3, True)):
            st, body = admin.json("POST", "/api/admin/users", user_body(username, role, tid, allg))
            check("创建租户账号 " + username, st == 200, (st, body))
        clients = {}
        for username in ("t1admin", "t1viewer", "t2admin", "t3admin"):
            client = Client(port)
            st, body = client.login(username)
            clients[username] = client
            check("租户账号登录 " + username, st == 200, (st, body))
        a, av, b, c = (clients[k] for k in ("t1admin", "t1viewer", "t2admin", "t3admin"))

        st, body = a.json("GET", "/api/session")
        scope = ((body.get("user") or {}).get("scope") or {})
        check("会话标识租户管理员而非平台管理员", scope.get("tenant_id") == t1 and not scope.get("platform_admin"), scope)
        st, body = a.json("GET", "/api/admin/tenants")
        check("租户管理员不能读取租户列表", st == 403, (st, body))
        st, body = a.json("GET", "/api/admin/settings")
        check("租户管理员不能改平台级设置", st == 403, (st, body))
        st, body = a.json("POST", "/api/admin/tenants", {"name": "越权租户"})
        check("租户管理员不能创建租户", st == 403, (st, body))
        st, body = a.json("GET", "/api/logs")
        check("租户管理员看不到全局日志设置", st == 200 and body.get("can_edit") is False
              and "settings" not in body and "rules" not in body, (st, body))
        st, body = a.json("POST", "/api/admin/logs", {"enabled": True})
        check("租户管理员不能修改全局日志设置", st == 403, (st, body))
        st, body = admin.json("GET", "/api/logs")
        check("平台管理员可读取全局日志设置", st == 200 and body.get("can_edit") is True
              and "settings" in body and "rules" in body, (st, body))

        g1, g2, site_ids = seed_objects(t1, t2)
        mdb.audit("t1admin", "127.0.0.1", "server_update", "a-one", "甲审计")
        mdb.audit("t2admin", "127.0.0.1", "server_update", "b-one", "乙审计")
        mdb.audit("admin", "127.0.0.1", "server_update", "local", "平台审计")

        st, body = a.json("GET", "/api/latest")
        check("租户管理员只看本租户服务器", st == 200 and set(body) == {"a-one", "a-two"}, list(body))
        st, body = av.json("GET", "/api/latest")
        check("viewer 分组与租户双重过滤", st == 200 and set(body) == {"a-one"}, list(body))
        st, body = admin.json("GET", "/api/latest")
        check("平台管理员看全部服务器", st == 200 and {"local", "old-row", "a-one", "a-two", "b-one"}.issubset(set(body)), list(body))
        st, body = pviewer.json("GET", "/api/latest")
        check("旧数据默认平台租户且行为不变", st == 200 and set(body) == {"local", "old-row"}, list(body))
        st, body = a.json("GET", "/api/admin/servers")
        check("管理列表同样隔离", st == 200 and {s["id"] for s in body["servers"]} == {"a-one", "a-two"}, body)
        st, body = a.json("GET", "/api/trend?kind=s&id=b-one")
        check("跨租户服务器详情按 404 隐藏", st == 404, (st, body))
        st, body = a.json("POST", "/api/admin/servers/b-one/update", {"name": "越权修改"})
        check("跨租户服务器不能修改", st == 404, (st, body))
        st, body = a.json("POST", "/api/admin/servers", {"id": "local-cross", "name": "越权本机", "conn_type": "local"})
        check("租户管理员不能添加本机采集对象", st == 403, (st, body))
        conn = mdb.connect()
        try:
            conn.execute("UPDATE servers SET host='192.0.2.2' WHERE id='b-one'")
            conn.commit()
        finally:
            conn.close()
        st, body = a.json("POST", "/api/admin/servers", {"id": "cross-jump", "name": "越权跳板", "conn_type": "ssh",
            "host": "192.0.2.1", "port": 22, "user": "root", "jump": "root@192.0.2.2:22", "save_anyway": True})
        check("不能引用其他租户跳板机", st == 403, (st, body))
        st, body = a.json("POST", "/api/admin/groups/%d/assign" % g1,
                          {"servers": ["a-one"], "sites": [site_ids["甲网站"], site_ids["乙网站"]]})
        check("分组保存不能移出其他租户服务器", st == 403, (st, body))
        st, body = a.json("POST", "/api/admin/groups/%d/assign" % g1,
                          {"servers": ["a-one", "b-one"], "sites": [site_ids["甲网站"]]})
        check("分组保存不能移出其他租户网站", st == 403, (st, body))
        conn = mdb.connect()
        try:
            foreign_group = conn.execute("SELECT group_id FROM servers WHERE id='b-one'").fetchone()[0]
            foreign_site_group = conn.execute("SELECT group_id FROM sites WHERE id=?", (site_ids["乙网站"],)).fetchone()[0]
        finally:
            conn.close()
        check("越权分组保存失败后对象归属不变", foreign_group == g1 and foreign_site_group == g1,
              (foreign_group, foreign_site_group, g1))
        st, body = a.json("POST", "/api/admin/slo", {"name": "甲 SLO", "kind": "s", "obj": "a-one",
                                                     "objective": 99.9, "window_days": 30})
        slo_id = (body.get("slo") or {}).get("id")
        check("租户管理员可创建本租户 SLO", st == 200 and bool(slo_id), (st, body))
        st, body = a.json("POST", "/api/admin/slo/%d" % slo_id, {"name": "越权 SLO", "kind": "s", "obj": "b-one",
                                                                "objective": 99.9, "window_days": 30})
        check("SLO 不能改绑其他租户对象", st == 404, (st, body))

        st, body = av.json("GET", "/api/sites")
        check("viewer 只看本租户且已分组的网站", st == 200 and [s["name"] for s in body["sites"]] == ["甲网站"], body)
        st, body = pviewer.json("GET", "/api/sites")
        check("平台 viewer 不看租户网站", st == 200 and [s["name"] for s in body["sites"]] == ["旧平台网站"], body)
        st, body = admin.json("GET", "/api/sites")
        check("平台管理员看全部网站", st == 200 and len(body["sites"]) == 3, body)

        st, body = a.json("GET", "/api/alerts/history?days=7")
        targets = {i["server_id"] for i in body.get("incidents", [])}
        check("租户告警历史隔离", st == 200 and targets == {"a-one", "a-two", "site:%d" % site_ids["甲网站"]}, targets)
        st, body = av.json("GET", "/api/alerts/history?days=7")
        targets = {i["server_id"] for i in body.get("incidents", [])}
        check("viewer 告警再按分组过滤", st == 200 and targets == {"a-one", "site:%d" % site_ids["甲网站"]}, targets)

        st, body = a.json("GET", "/api/admin/audit")
        audit_text = json.dumps(body, ensure_ascii=False)
        check("租户审计只含本租户记录", st == 200 and "甲审计" in audit_text and "乙审计" not in audit_text
              and "平台审计" not in audit_text, body)
        st, body = admin.json("GET", "/api/admin/audit")
        audit_text = json.dumps(body, ensure_ascii=False)
        check("平台管理员可看全部审计", st == 200 and all(x in audit_text for x in ("甲审计", "乙审计", "平台审计")), body)

        st, body = av.json("GET", "/api/aiops?status=all")
        targets = {f["target"] for f in body.get("findings", [])}
        check("AI 工具数据按租户和分组过滤", st == 200 and targets == {"a-one"}, targets)
        st, body = a.json("GET", "/api/aiops?status=all")
        targets = {f["target"] for f in body.get("findings", [])}
        check("租户管理员 AI 只看本租户", st == 200 and targets == {"a-one", "a-two"}, targets)

        report_ids = {}
        for key, client, name in (("t1", a, "甲报表"), ("t2", b, "乙报表"), ("platform", admin, "平台报表")):
            st, body = client.json("POST", "/api/admin/reports/save", {"name": name, "days": 7,
                "groups": [], "components": ["summary", "servers", "sites", "alerts"], "formats": ["csv"]})
            report_ids[key] = (body.get("report") or {}).get("id")
            check("创建隔离报表 " + name, st == 200 and bool(report_ids[key]), (st, body))
        st, body = a.json("GET", "/api/admin/reports/%d/preview" % report_ids["t1"])
        sections = {s["id"]: s for s in (body.get("report") or {}).get("sections", [])}
        check("报表只统计本租户服务器和网站", st == 200 and len(sections["servers"]["rows"]) == 2
              and len(sections["sites"]["rows"]) == 1 and "乙-1" not in json.dumps(body, ensure_ascii=False), body)
        st, body = a.json("GET", "/api/admin/reports")
        check("租户只列自己的报表", st == 200 and [d["name"] for d in body["defs"]] == ["甲报表"], body)
        st, body = b.json("GET", "/api/admin/reports/%d/preview" % report_ids["t1"])
        check("跨租户报表预览按 404 隐藏", st == 404, (st, body))
        st, body = admin.json("GET", "/api/admin/reports")
        check("平台管理员可列全部报表", st == 200 and len(body["defs"]) == 3, body)
        st, body = av.json("GET", "/api/admin/reports")
        check("viewer 不能管理报表", st == 403, (st, body))

        st, body = a.json("GET", "/api/admin/users")
        names = {u["username"] for u in body.get("users", [])}
        check("账号列表按租户隔离", st == 200 and names == {"t1admin", "t1viewer"}, names)
        st, body = a.json("POST", "/api/admin/users/t2admin/update", {"note": "越权"})
        check("跨租户账号不能修改", st == 404, (st, body))
        st, body = a.json("POST", "/api/admin/users", user_body("crossuser", "viewer", t2))
        check("租户管理员不能替他租户建账号", st == 403, (st, body))
        st, body = admin.json("GET", "/api/admin/users")
        check("平台管理员可看全部账号", st == 200 and {"admin", "pviewer", "t1admin", "t2admin"}.issubset(
            {u["username"] for u in body["users"]}), body)

        st, body = a.json("POST", "/api/admin/servers", {"id": "cross-server", "name": "越权对象", "conn_type": "agent", "tenant_id": t2})
        check("跨租户创建对象被拒绝", st == 403, (st, body))
        st, body = c.json("POST", "/api/admin/servers", {"id": "c-one", "name": "配额对象一", "conn_type": "agent"})
        check("配额内创建成功并继承当前租户", st == 200 and body.get("ok"), (st, body))
        st, body = c.json("POST", "/api/admin/servers", {"id": "c-two", "name": "配额对象二", "conn_type": "agent"})
        check("超配额返回明确中文提示", st == 400 and "配额" in body.get("error", "") and "当前已有" in body.get("error", ""), (st, body))
        st, body = admin.json("POST", "/api/admin/tenants/%d/update" % t1, {"quota": 2})
        check("配额不能降到当前对象数以下", st == 400 and "当前对象数" in body.get("error", ""), (st, body))
        st, body = admin.json("POST", "/api/admin/tenants/%d/delete" % t3, {})
        check("非空租户不能删除", st == 400, (st, body))
        st, body = admin.json("POST", "/api/admin/tenants/%d/delete" % t4, {})
        check("空租户可以删除", st == 200, (st, body))

        sent = []
        original_send = alerts.send

        def fake_send(cfg, title, lines, stamp, only=None, attachments=None):
            sent.append({"to": list(cfg["email"].get("to") or []), "lines": lines, "only": only})
            return [{"channel": only or "all", "ok": True, "message": "测试"}]

        alerts.send = fake_send
        try:
            ncfg = copy.deepcopy(alerts.DEFAULT_NOTIFY)
            ncfg["email"].update({"enabled": True, "to": ["platform@example.com"]})
            events = [("fire", "a-one", {"key": "cpu", "lv": "crit", "t": "甲告警", "since": NOW}),
                      ("fire", "b-one", {"key": "cpu", "lv": "crit", "t": "乙告警", "since": NOW}),
                      ("fire", "local", {"key": "cpu", "lv": "crit", "t": "平台告警", "since": NOW})]
            servers = {"a-one": {"name": "甲-1", "tenant_id": t1}, "b-one": {"name": "乙-1", "tenant_id": t2},
                       "local": {"name": "本机", "tenant_id": 0}}
            alerts.send_event_batch(ncfg, events, servers, NOW)
        finally:
            alerts.send = original_send
        by_recipient = {tuple(x["to"]): "\n".join(x["lines"]) for x in sent if x["only"] == "email"}
        check("告警邮件按三个租户分别路由", set(by_recipient) == {("a-alerts@example.com",), ("b-alerts@example.com",),
              ("platform@example.com",)}, by_recipient)
        check("租户邮件正文不夹带其他租户告警", "甲告警" in by_recipient.get(("a-alerts@example.com",), "")
              and "乙告警" not in by_recipient.get(("a-alerts@example.com",), "")
              and "平台告警" not in by_recipient.get(("a-alerts@example.com",), ""), by_recipient)

        st, body = admin.json("POST", "/api/admin/tenants/%d/update" % t2, {"enabled": False})
        check("平台管理员可停用租户", st == 200 and not body["tenant"]["enabled"], (st, body))
        st, body = b.json("GET", "/api/latest")
        check("停用后现有会话立即失效", st == 401, (st, body))
        st, body = Client(port).login("t2admin")
        check("停用后不能重新登录", st == 403 and "租户已停用" in body.get("error", ""), (st, body))
        st, body = admin.json("POST", "/api/admin/tenants/%d/update" % t2, {"enabled": True})
        check("平台管理员可重新启用租户", st == 200 and body["tenant"]["enabled"], (st, body))
        st, body = b.json("GET", "/api/latest")
        check("重新启用不复活已撤销的旧会话", st == 401, (st, body))
        fresh = Client(port)
        st, body = fresh.login("t2admin")
        check("重新启用后可用密码建立新会话", st == 200, (st, body))

        conn = mdb.connect()
        try:
            core = {table: "tenant_id" in [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)] for table in tenants.TENANT_TABLES}
            report_col = "tenant_id" in [r[1] for r in conn.execute("PRAGMA table_info(report_defs)")]
            c_tenant = conn.execute("SELECT tenant_id FROM servers WHERE id='c-one'").fetchone()[0]
        finally:
            conn.close()
        check("核心对象审计告警表都有租户字段", all(core.values()) and report_col, core)
        check("新建对象自动继承租户", c_tenant == t3, c_tenant)
        appjs = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
        adminjs = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
        html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
        check("控制台注册租户页与平台权限", "tenants:{title:'租户管理'" in appjs and "isPlatformAdmin" in appjs
              and 'id="view-tenants"' in html and "M.views.tenants" in adminjs)
        check("对象与账号表单都有租户归属", all(x in adminjs for x in ("tenantField('f_tenant'", "tenantField('w_tenant'", "tenantField('u_tenant'")))
    finally:
        server.shutdown()
        server.server_close()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
