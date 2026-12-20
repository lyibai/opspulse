#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.35 配置即代码：导出不含凭据、校验和、差异预览、整体回滚导入、重复导入幂等、HTTP 权限。
Run: python3 -W ignore tests/v235_config_test.py
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v235_config_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "35" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import alerts  # noqa: E402
import configcode  # noqa: E402
import screens  # noqa: E402
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def data(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, AttributeError):
        return {}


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
            raw = r.read()
            sc = {k.lower(): v for k, v in r.getheaders()}.get("set-cookie", "")
            if sc:
                self.cookie = sc.split(";", 1)[0]
            return r.status, raw
        finally:
            conn.close()


def seed():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for user, role in (("admin", "admin"), ("viewer", "viewer")):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", (user, mdb.hash_password("Passw0rd!x"), role, now))
    g1 = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at) "
                      "VALUES('生产',NULL,'核心业务',10,?,?)", (now, now)).lastrowid
    g2 = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at) "
                      "VALUES('数据库',?, '',20,?,?)", (g1, now, now)).lastrowid
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,note,notify,snmp,group_id) "
                 "VALUES('web1','Web 一号','ssh','10.0.0.11',22,'root',1,10,'',1,'',?)", (g2,))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,note,notify,snmp,group_id) "
                 "VALUES('sw1','核心交换机','snmp','10.0.0.2',161,'',1,20,'',1,?,?)",
                 (mdb.clean_snmp({"community": "CommunitySecret", "probe": "", "vendor": "h3c"}), g1))
    conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,sort,group_id,created_at,updated_at) "
                 "VALUES('官网','https://example.test/',1,1,21,7,'ok',10,?,?,?)", (g1, now, now))
    good = [{"key": "load", "name": "负载", "proto": "snmp", "oid": "1.3.6.1.2.1.1.1.0", "type": "gauge",
             "warn": 80, "crit": 90}]
    conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                 "VALUES('my-ups','UPS','',?,0,'admin',?,?)", (json.dumps(good, ensure_ascii=False), now, now))
    secret_tpl = [{"key": "api", "name": "接口", "proto": "http", "type": "gauge", "path": "/status",
                   "hdr": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"}]
    conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                 "VALUES('with-secret','带凭据','',?,0,'admin',?,?)", (json.dumps(secret_tpl), now, now))
    conn.execute("INSERT INTO oncall(name,role,contact,username,start,end,note,source,created_at) "
                 "VALUES('张三','一线值班','13800000000','',0,0,'','manual',?)", (now,))
    mdb.set_meta(conn, "alert_settings", json.dumps({
        "defaults": {"cpu": [80, 90], "mem": [80, 90], "disk": [85, 95], "load": [4, 8], "swap": [50, 80],
                     "offline_after": 3},
        "overrides": {"web1": {"disk": [70, 80]}}}))
    _, n = alerts.load_settings(conn)
    n2 = alerts.clean_notify(n, {
        "enabled": True, "levels": ["crit"], "repeat_minutes": 120,
        "email": {"enabled": True, "host": "smtp.example.com", "port": 465, "security": "ssl",
                  "username": "ops", "sender": "ops@example.com", "to": ["oncall@example.com"],
                  "password": "MailPass123"},
        "webhook": {"enabled": True, "type": "wecom",
                    "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=HookSecretKey"}})
    mdb.set_meta(conn, "notify_settings", json.dumps(n2))
    screens.save_screen(conn, "custom-wall", screens.clean_screen({
        "name": "机房大屏", "title": "机房", "rows": 20,
        "widgets": [{"id": "w1", "type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2,
                     "props": {"metrics": ["online", "alerts"]}}]}), "admin")
    conn.commit()
    conn.close()
    return g1, g2


def main():
    g1, g2 = seed()
    conn = mdb.connect()
    try:
        # ---------------- 导出
        pkg = configcode.export_bundle(conn, "admin")
        sec = pkg["sections"]
        check("导出结构包含全部配置分段",
              pkg["format"] == "opspulse-config/1" and pkg["product"] == "server-monitor"
              and set(configcode.SECTIONS) <= set(sec), list(sec))
        check("校验和与分段内容一致", pkg["checksum"] == configcode.checksum(sec), pkg["checksum"])
        blob = json.dumps(pkg, ensure_ascii=False)
        leaked = [x for x in ("MailPass123", "HookSecretKey", "CommunitySecret", "abcdefghijklmnopqrstuvwxyz", "enc1:")
                  if x in blob]
        check("导出文件里没有明文凭据", not leaked, leaked)
        check("被去掉的凭据路径有记录",
              {"notify.email.password", "notify.webhook.url", "servers.sw1.snmp.community"} <=
              set(pkg["secrets_stripped"]), pkg["secrets_stripped"])
        check("分组按路径导出且包含两级",
              ["生产"] in [g["path"] for g in sec["groups"]] and ["生产", "数据库"] in [g["path"] for g in sec["groups"]],
              [g["path"] for g in sec["groups"]])
        sw = [s for s in sec["servers"] if s["id"] == "sw1"][0]
        check("SNMP 对象保留厂商、去掉团体字",
              sw["snmp"].get("vendor") == "h3c" and "community" not in sw["snmp"], sw["snmp"])
        check("对象带分组路径与监控开关",
              [s["id"] for s in sec["servers"] if s["group"] == ["生产", "数据库"]] == ["web1"]
              and all("notify" in s and "enabled" in s for s in sec["servers"]), sec["servers"])
        check("阈值导出默认值与单对象覆盖",
              isinstance(sec["thresholds"]["defaults"].get("cpu"), list)
              and sec["thresholds"]["overrides"].get("web1", {}).get("disk") == [70, 80], sec["thresholds"])
        check("通知策略导出通道与级别但不含凭据",
              sec["notify"]["email"]["host"] == "smtp.example.com" and sec["notify"]["email"]["to"]
              and "url" not in sec["notify"]["webhook"] and "password" not in sec["notify"]["email"], sec["notify"])
        check("值班与大屏被导出",
              any(x["name"] == "张三" for x in sec["oncall"]) and any(s["id"] == "custom-wall" for s in sec["screens"]),
              (len(sec["oncall"]), [s["id"] for s in sec["screens"]]))
        check("含明文凭据的模板不导出并给出提示",
              "with-secret" not in [t["id"] for t in sec["templates"]]
              and any("with-secret" in w for w in pkg["warnings"]), pkg["warnings"])
        check("内置模板不进入导出文件",
              all(t["id"] != "db-mongodb" for t in sec["templates"]), [t["id"] for t in sec["templates"]])

        # ---------------- 校验和与格式
        bad = json.loads(blob)
        bad["sections"]["servers"][0]["name"] = "被改过"
        try:
            configcode.preview(conn, bad)
            check("手工改动后校验和不匹配被拒绝", False, "no error")
        except mdb.ValidationError as e:
            check("手工改动后校验和不匹配被拒绝", "校验和" in str(e), str(e))
        try:
            configcode.preview(conn, {"format": "other", "sections": {}})
            check("非本系统格式被拒绝", False, "no error")
        except mdb.ValidationError as e:
            check("非本系统格式被拒绝", "format" in str(e), str(e))
        try:
            sec2 = dict(sec, unknown=[])
            configcode.preview(conn, {"format": configcode.FORMAT, "sections": sec2,
                                      "checksum": configcode.checksum(sec2)})
            check("未知分段被拒绝", False, "no error")
        except mdb.ValidationError as e:
            check("未知分段被拒绝", "未知分段" in str(e), str(e))
        rt = json.loads(json.dumps(pkg))                      # 浏览器 JSON.parse / stringify 往返
        check("经浏览器往返后校验和仍然通过", configcode.preview(conn, rt)["totals"]["update"] == 0)

        # ---------------- 预览
        pv = configcode.preview(conn, pkg)
        check("同库预览没有多余变更", pv["totals"]["add"] == 0 and pv["totals"]["update"] == 0, pv["totals"])
        check("预览提示不会删除现有对象", any("不会删除" in w for w in pv["warnings"]), pv["warnings"])
        check("预览展示未导出的凭据", "notify.email.password" in pv["secrets_stripped"], pv["secrets_stripped"])
        addpkg = json.loads(blob)
        addpkg["sections"]["servers"].append({"id": "new9", "name": "新机器", "conn_type": "local",
                                              "host": "127.0.0.1", "port": 22, "user": "root", "jump": "",
                                              "enabled": 1, "notify": 1, "note": "", "sort": 30,
                                              "group": ["生产"], "snmp": {}})
        addpkg["checksum"] = configcode.checksum(addpkg["sections"])
        pv2 = configcode.preview(conn, addpkg)
        check("预览能识别新增对象与字段",
              pv2["sections"]["servers"]["add"] == 1
              and [x for x in pv2["sections"]["servers"]["items"] if x["key"] == "new9"][0]["action"] == "add",
              pv2["sections"]["servers"]["items"][-3:])
        check("预览不写入数据库", not conn.execute("SELECT 1 FROM servers WHERE id='new9'").fetchone())
        modpkg = json.loads(blob)
        [x for x in modpkg["sections"]["servers"] if x["id"] == "sw1"][0]["name"] = "改名后的对象"
        modpkg["checksum"] = configcode.checksum(modpkg["sections"])
        pv3 = configcode.preview(conn, modpkg)
        item = [x for x in pv3["sections"]["servers"]["items"] if x["key"] == "sw1"][0]
        check("预览列出变更字段", item["action"] == "update" and item["fields"] == ["name"], item)

        # ---------------- 回滚
        rollback = json.loads(blob)
        rollback["sections"]["servers"].append({"id": "rollback1", "name": "回滚对象", "conn_type": "local",
                                                "host": "127.0.0.1", "port": 22, "user": "root", "jump": "",
                                                "enabled": 1, "notify": 1, "note": "", "sort": 40,
                                                "group": ["回滚组"], "snmp": {}})
        rollback["sections"]["groups"].append({"path": ["回滚组"], "note": "", "sort": 30})
        rollback["sections"]["screens"].append({"id": "bad-wall", "name": "坏大屏", "sort": 5,
                                                "cfg": {"widgets": [{"type": "nope", "x": 0, "y": 0, "w": 1, "h": 1}]}})
        rollback["checksum"] = configcode.checksum(rollback["sections"])
        try:
            configcode.apply(conn, rollback)
            check("非法大屏导致导入失败", False, "no error")
        except mdb.ValidationError as e:
            check("非法大屏导致导入失败", "已回滚" in str(e), str(e))
        check("失败后新增对象与分组都已回滚",
              not conn.execute("SELECT 1 FROM servers WHERE id='rollback1'").fetchone()
              and not conn.execute("SELECT 1 FROM groups WHERE name='回滚组'").fetchone())
        check("失败后原有配置未被改动",
              conn.execute("SELECT name FROM servers WHERE id='sw1'").fetchone()["name"] == "核心交换机")

        # ---------------- 原库导入：凭据保持
        out = configcode.apply(conn, pkg)
        check("同库重复导入全部为未变", out["totals"]["add"] == 0 and out["totals"]["update"] == 0, out["totals"])
        st = mdb.connect()
        try:
            check("原库导入后通知凭据未被清空",
                  alerts.load_settings(st)[1]["email"]["password"] == "MailPass123"
                  and "HookSecretKey" in alerts.load_settings(st)[1]["webhook"]["url"])
            check("原库导入后 SNMP 团体字未被清空",
                  mdb.snmp_of(mdb.get_server(st, "sw1")).get("community") == "CommunitySecret")
        finally:
            st.close()

        # ---------------- 新库导入：行为一致
        DB2 = os.path.join(WORK, "fresh.db")
        mdb.DB_PATH = DB2
        mdb.init_db()
        fresh = mdb.connect()
        try:
            pv = configcode.preview(fresh, pkg)
            check("新库预览以新增为主",
                  pv["totals"]["add"] >= 4 and pv["sections"]["groups"]["add"] == 2, pv["totals"])
            res = configcode.apply(fresh, pkg)
            check("新库导入成功并统计数量", res["ok"] and res["totals"]["add"] >= 6, res["totals"])
            check("新库分组层级正确",
                  fresh.execute("SELECT g.name FROM groups g JOIN groups p ON g.parent_id=p.id "
                                "WHERE p.name='生产'").fetchone()["name"] == "数据库")
            web = mdb.get_server(fresh, "web1")
            check("新库对象落在正确的分组里",
                  web and web["group_id"] == fresh.execute("SELECT id FROM groups WHERE name='数据库'").fetchone()["id"],
                  web and web["group_id"])
            check("新库 SNMP 对象提示补填凭据",
                  any("sw1" in w and "团体字" in w for w in res["warnings"])
                  and mdb.snmp_of(mdb.get_server(fresh, "sw1")).get("vendor") == "h3c", res["warnings"])
            check("新库网站与模板已导入",
                  fresh.execute("SELECT 1 FROM sites WHERE url='https://example.test/'").fetchone()
                  and fresh.execute("SELECT 1 FROM templates WHERE id='my-ups'").fetchone())
            ta, _ = alerts.load_settings(fresh)
            check("新库阈值默认值与覆盖一致",
                  ta["defaults"]["cpu"] == [80.0, 90.0] and ta["overrides"].get("web1", {}).get("disk") == [70, 80],
                  (ta["defaults"].get("cpu"), ta["overrides"]))
            nn = alerts.load_settings(fresh)[1]
            check("新库通知策略导入但没有凭据",
                  nn["email"]["host"] == "smtp.example.com" and not nn["email"]["password"]
                  and not nn["webhook"]["url"] and any("Webhook" in w for w in res["warnings"]), nn["webhook"])
            check("新库值班与大屏已导入",
                  fresh.execute("SELECT 1 FROM oncall WHERE name='张三'").fetchone()
                  and screens.get_screen(fresh, "custom-wall"))
            again = configcode.export_bundle(fresh, "x")
            same = all(configcode._canon(sec[k]) == configcode._canon(again["sections"][k])
                       for k in ("groups", "servers", "sites", "templates", "thresholds", "tickets", "oncall"))
            check("导入后重新导出与原文件一致", same,
                  [k for k in ("groups", "servers", "sites", "templates", "thresholds", "tickets", "oncall")
                   if configcode._canon(sec[k]) != configcode._canon(again["sections"][k])])
            res2 = configcode.apply(fresh, pkg)
            check("新库再次导入是幂等的", res2["totals"]["add"] == 0 and res2["totals"]["update"] == 0, res2["totals"])
            bad_tpl = json.loads(blob)
            bad_tpl["sections"]["templates"].append({"id": "noitems", "name": "空模板", "descr": "", "items": []})
            bad_tpl["checksum"] = configcode.checksum(bad_tpl["sections"])
            try:
                configcode.apply(fresh, bad_tpl)
                check("没有监控项的模板被拒绝", False, "no error")
            except mdb.ValidationError as e:
                check("没有监控项的模板被拒绝", "监控项" in str(e), str(e))
        finally:
            fresh.close()
            mdb.DB_PATH = DB

        # ---------------- HTTP 权限
        webapp.SECRET = "v235-config-secret"
        server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        anonymous, admin, viewer = Client(port), Client(port), Client(port)
        try:
            st, _ = anonymous.req("POST", "/api/admin/config/export", {})
            check("未登录导出配置返回 401", st == 401, st)
            for c, user in ((admin, "admin"), (viewer, "viewer")):
                c.req("POST", "/api/login", {"username": user, "password": "Passw0rd!x"})
            st, _ = viewer.req("POST", "/api/admin/config/export", {})
            check("只读账号不能导出配置", st == 403, st)
            st, raw = admin.req("POST", "/api/admin/config/export", {})
            body = data(raw)
            check("管理员可导出配置", st == 200 and body.get("bundle", {}).get("checksum")
                  and body.get("filename", "").endswith(".json"), (st, raw[:200]))
            st, raw = admin.req("POST", "/api/admin/config/preview", {"bundle": bad})
            check("预览时校验和不匹配返回 400", st == 400 and "校验和" in data(raw).get("error", ""), (st, raw[:200]))
            st, raw = admin.req("POST", "/api/admin/config/preview", {"bundle": pkg})
            check("管理员可预览配置差异", st == 200 and data(raw).get("totals"), (st, raw[:150]))
            st, raw = admin.req("POST", "/api/admin/config/apply", {"bundle": pkg})
            check("管理员可应用配置", st == 200 and data(raw).get("ok"), (st, raw[:200]))
            st, _ = admin.req("POST", "/api/admin/config/nope", {})
            check("未知配置接口返回 404", st == 404, st)
            conn2 = mdb.connect()
            try:
                acts = [r["action"] for r in conn2.execute("SELECT action FROM audit_log ORDER BY id").fetchall()]
            finally:
                conn2.close()
            check("导出与导入都写入操作日志",
                  "config_export" in acts and "config_import" in acts, acts[-6:])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
    finally:
        conn.close()

    # ---------------- 前端与词条
    ui = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    tsv = open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
    check("前端注册配置视图并含导出 / 预览 / 应用",
          "M.views.config" in ui and all(x in ui for x in ("/api/admin/config/export", "/api/admin/config/preview",
                                                           "/api/admin/config/apply", "cfApply")), "static/admin.js")
    check("左侧导航与页面区块已接入配置即代码",
          'data-route="config"' in html and 'id="view-config"' in html, "static/index.html")
    check("路由表包含配置即代码", "config:{title:" in app.replace(" ", ""), "static/app.js")
    check("英文词条包含配置即代码相关标签",
          all(x in tsv for x in ("配置即代码 => Configuration as code", "差异预览 => Preview changes",
                                 "导出配置 => Export configuration")), "i18n/en.tsv")

    shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
