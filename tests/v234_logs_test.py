#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.34 结构化日志接入与关键字告警：脱敏入库、检索与隔离、保留清理、规则命中、上报接口与 AI 工具。
Run: python3 -W ignore tests/v234_logs_test.py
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
WORK = tempfile.mkdtemp(prefix="v234_logs_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "34" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import agentapi  # noqa: E402
import ai  # noqa: E402
import logstore  # noqa: E402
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
    """浏览器会话（Cookie）。"""

    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None, token=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        if token:
            headers["Authorization"] = "Bearer " + token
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
    for user, role, allg in (("admin", "admin", 1), ("viewer", "viewer", 0)):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,?)", (user, mdb.hash_password("Passw0rd!x"), role, now, allg))
    g1 = conn.execute("INSERT INTO groups(name,parent_id,sort) VALUES('生产一组',0,1)").lastrowid
    g2 = conn.execute("INSERT INTO groups(name,parent_id,sort) VALUES('生产二组',0,2)").lastrowid
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(?,?,'view')", (g2, "viewer"))
    conn.execute("DELETE FROM servers")
    for sid, name, gid in (("web1", "Web 一号", g1), ("other1", "二组机器", g2)):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id) "
                     "VALUES(?,?,'local','',22,'root',1,?)", (sid, name, gid))
    conn.execute("DELETE FROM sites")
    site = conn.execute("INSERT INTO sites(name,url,enabled,cert_warn,cert_crit,group_id) "
                        "VALUES('官网','https://example.test',1,21,7,?)", (g1,)).lastrowid
    conn.commit()
    conn.close()
    return g1, g2, site


def main():
    g1, g2, site = seed()
    conn = mdb.connect()
    now = int(time.time())
    try:
        # ---------------- 入库与字段清洗
        out = logstore.ingest(conn, [
            {"ts": now, "source": "web1/nginx", "level": "ERROR", "message": "upstream timed out after 30s",
             "attrs": {"status": 504, "app": "nginx", "unknown_key": "x", "nested": {"a": 1}}},
            {"ts": now - 60, "source": "web1/nginx", "level": "warning", "message": "client closed request"},
            {"ts": now - 120, "source": "site:%d/cdn" % site, "level": "crit", "message": "edge node down"},
            {"ts": now - 180, "source": "freeapp", "level": "info", "message": "started worker 4"},
            {"source": "other1", "level": "error", "message": "disk full on /data"},
        ], now=now)
        check("整批写入并统计接受条数", out["accepted"] == 5 and out["skipped"] == 0, out)
        rows = [dict(r) for r in conn.execute("SELECT * FROM log_events ORDER BY id").fetchall()]
        check("级别别名归一化（ERROR/warning → error/warn）",
              [r["level"] for r in rows[:2]] == ["error", "warn"], [r["level"] for r in rows])
        check("来源带应用后缀时归属到监控对象",
              rows[0]["owner"] == "web1" and rows[2]["owner"] == "site:%d" % site
              and rows[3]["owner"] == "" and rows[4]["owner"] == "other1",
              [(r["source"], r["owner"]) for r in rows])
        attrs = json.loads(rows[0]["attrs"])
        check("attrs 只保留白名单键且拒绝嵌套值",
              attrs.get("status") == 504 and attrs.get("app") == "nginx" and "unknown_key" not in attrs
              and "nested" not in attrs, attrs)
        check("缺少时间戳时按当前时间入库", rows[4]["ts"] > 0 and abs(rows[4]["ts"] - now) < 5, rows[4]["ts"])

        # ---------------- 脱敏
        logstore.ingest(conn, [
            {"ts": now, "source": "web1", "level": "error",
             "message": "login failed password=Hunter2 token=abc123 Authorization: Bearer abcdefghijklmnop"},
            {"ts": now, "source": "web1", "level": "error",
             "message": "db_url https://root:S3cret@db.internal/app smk_0123456789ab_abcdefghijklmnopqrstuvwxyz12"},
        ], now=now)
        secrets = [dict(r)["message"] for r in conn.execute(
            "SELECT message FROM log_events WHERE source='web1' AND id > ? ORDER BY id", (rows[-1]["id"],)).fetchall()]
        blob = " ".join(secrets)
        check("入库前脱敏密码与令牌",
              "Hunter2" not in blob and "abc123" not in blob and "abcdefghijklmnop" not in blob
              and "S3cret" not in blob and "smk_0123456789ab" not in blob, secrets)
        check("脱敏后仍保留可读上下文", "login failed" in blob and "db_url" in blob, secrets)

        # ---------------- 丢弃与上限
        out = logstore.ingest(conn, [
            {"ts": now, "level": "info", "message": "no source here"},
            {"ts": now - 90 * 86400, "source": "web1", "message": "too old"},
            {"ts": now + 7200, "source": "web1", "message": "clock ahead"},
            "not a dict",
        ], now=now)
        check("无来源、超保留期、时间超前与非对象都被丢弃",
              out["accepted"] == 0 and out["skipped"] == 4, out)
        try:
            logstore.ingest(conn, [{"ts": now, "source": "web1", "message": "x"}] * (logstore.DEFAULTS["max_batch"] + 1),
                            now=now)
            check("超过单批上限被拒绝", False, "no error")
        except mdb.ValidationError as e:
            check("超过单批上限被拒绝", "最多" in str(e), str(e))
        logstore.save_settings(conn, {"enabled": False})
        try:
            logstore.ingest(conn, [{"ts": now, "source": "web1", "message": "x"}], now=now)
            check("关闭接入后拒绝写入", False, "no error")
        except mdb.ValidationError as e:
            check("关闭接入后拒绝写入", "停用" in str(e), str(e))
        logstore.save_settings(conn, {"enabled": True})
        try:
            logstore.save_settings(conn, {"retention_days": 999})
            check("保留天数越界被拒绝", False, "no error")
        except mdb.ValidationError as e:
            check("保留天数越界被拒绝", "保留天数" in str(e), str(e))

        # ---------------- 检索
        hit = logstore.search(conn, {"hours": 1, "q": "upstream"}, now=now)
        check("关键词检索命中", hit["total"] >= 1 and all("upstream" in e["message"] for e in hit["events"]), hit["total"])
        check("检索结果带级别名称与解析后的 attrs",
              all(e["level_label"] and isinstance(e["attrs"], dict) for e in hit["events"]), hit["events"][:1])
        check("来源前缀过滤（web1 命中 web1/nginx）",
              logstore.search(conn, {"hours": 1, "source": "web1"}, now=now)["total"] >= 2, "")
        check("级别过滤", all(e["level"] == "crit" for e in
                            logstore.search(conn, {"hours": 1, "level": "crit"}, now=now)["events"]), "")
        check("时间范围过滤", logstore.search(conn, {"from": now - 90, "to": now}, now=now)["total"] >= 1, "")
        page = logstore.search(conn, {"hours": 1, "limit": 2, "offset": 0}, now=now)
        check("分页返回总数与截断标记", page["total"] > 2 and len(page["events"]) == 2 and page["truncated"], page["total"])
        check("关键词里的 SQL 通配符被转义",
              logstore.search(conn, {"hours": 1, "q": "100%"}, now=now)["total"] == 0, "100%")

        # ---------------- 可见性
        only_g2 = logstore.search(conn, {"hours": 1}, allowed={"other1"}, now=now)
        check("按可见对象过滤只返回本组来源",
              only_g2["total"] == 1 and only_g2["events"][0]["source"] == "other1", only_g2["total"])
        check("自由来源不在对象集合内时不可见",
              all(e["source"] != "freeapp" for e in logstore.search(conn, {"hours": 1},
                                                                   allowed={"web1", "other1"}, now=now)["events"]), "")
        check("空可见集合不返回任何日志", logstore.search(conn, {"hours": 1}, allowed=set(), now=now)["total"] == 0, "")
        check("统计同样遵守可见性",
              logstore.stats(conn, allowed={"other1"}, now=now)["total"] == 1
              and logstore.stats(conn, allowed=None, now=now)["total"] > 1, "")

        # ---------------- 容量：1 万条写入
        t0 = time.time()
        accepted = 0
        for batch in range(10):
            out = logstore.ingest(conn, [{"ts": now - j, "source": "web1/load", "level": "info",
                                          "message": "load test line %d-%d" % (batch, j)} for j in range(1000)], now=now)
            accepted += out["accepted"]
        cost = time.time() - t0
        stored = conn.execute("SELECT COUNT(*) FROM log_events WHERE source='web1/load'").fetchone()[0]
        check("单来源 1 万条写入不丢（10 批 × 1000）", accepted == 10000 and stored == 10000, (accepted, stored))
        check("1 万条写入耗时可控（< 60 秒）", cost < 60, "%.2fs" % cost)
        t0 = time.time()
        res = logstore.search(conn, {"hours": 2, "source": "web1/load", "limit": 100}, now=now)
        check("1 万条规模下检索可用（< 5 秒）", res["total"] == 10000 and time.time() - t0 < 5,
              (res["total"], "%.2fs" % (time.time() - t0)))

        # ---------------- 规则
        try:
            logstore.save_rule(conn, {"name": "", "keyword": "x"})
            check("规则名称必填", False, "no error")
        except mdb.ValidationError as e:
            check("规则名称必填", "名称" in str(e), str(e))
        try:
            logstore.save_rule(conn, {"name": "空条件"})
            check("规则至少需要一个条件", False, "no error")
        except mdb.ValidationError as e:
            check("规则至少需要一个条件", "至少" in str(e), str(e))
        rule = logstore.save_rule(conn, {"name": "上游超时", "source": "web1", "level": "error",
                                         "keyword": "upstream", "window_sec": 300, "threshold": 1})
        check("规则保存并返回标签", rule["id"] and rule["level_label"] == "错误", rule)
        fired = logstore.run_rules(conn, now=now)
        check("命中阈值的规则触发通知", any(x["id"] == rule["id"] and x["count"] >= 1 for x in fired),
              [(x["name"], x["count"]) for x in fired])
        fired2 = logstore.run_rules(conn, now=now + 60)
        check("同一窗口内不重复通知", not any(x["id"] == rule["id"] for x in fired2),
              [(x["name"], x["count"]) for x in fired2])
        conn.execute("UPDATE log_rules SET threshold=99999 WHERE id=?", (rule["id"],))
        conn.commit()
        fired3 = logstore.run_rules(conn, now=now + 400)
        check("未达阈值不通知", not any(x["id"] == rule["id"] for x in fired3), fired3)
        check("删除规则", logstore.delete_rule(conn, rule["id"]) == 1 and not logstore.list_rules(conn), "")

        # ---------------- AI 工具
        tool = ai.tool_data("log_search", {"hours": 1, "q": "upstream", "limit": 5}, None)
        check("AI 工具可检索日志", tool.get("total", 0) >= 1 and tool.get("events"), str(tool)[:200])
        check("AI 工具返回级别统计与窗口", isinstance(tool.get("levels"), dict) and tool.get("window"), "")
        tool2 = ai.tool_data("log_search", {"hours": 1}, ai.user_scope("viewer", "viewer"))
        check("AI 工具遵守分组可见性",
              isinstance(tool2, dict) and "events" in tool2
              and all(e["source"].startswith("other1") for e in tool2["events"]), str(tool2)[:200])
        check("AI 工具表包含 log_search", any(t["function"]["name"] == "log_search" for t in ai.TOOLS), "")
        check("对外接口工具表包含 search_logs",
              any(t[0] == "search_logs" and t[1] == "read" for t in agentapi.TOOLS), "")

        # ---------------- 保留期与条数上限（放最后，避免影响上面的检索断言）
        conn.execute("INSERT INTO log_events(ts,source,owner,level,message,attrs,fingerprint) "
                     "VALUES(?,?,?,?,?,'{}','')", (now - 10 * 86400, "web1", "web1", "info", "ancient",))
        conn.commit()
        before = conn.execute("SELECT COUNT(*) FROM log_events WHERE message='ancient'").fetchone()[0]
        logstore.trim(conn, now=now, force=True)
        after = conn.execute("SELECT COUNT(*) FROM log_events WHERE message='ancient'").fetchone()[0]
        check("超过保留期的日志被清理", before == 1 and after == 0, (before, after))
        total_before = conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
        logstore.trim(conn, {"retention_days": 7, "max_rows": 5}, now=now, force=True)
        total_after = conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
        newest = conn.execute("SELECT COUNT(*) FROM log_events WHERE message LIKE 'load test line 9-%'").fetchone()[0]
        check("条数上限按最旧优先裁剪", total_before > 5 and total_after == 5 and newest >= 1,
              (total_before, total_after, newest))
        logstore.ingest(conn, [
            {"ts": now, "source": "web1", "level": "error", "message": "post-trim web1 line"},
            {"ts": now, "source": "other1", "level": "error", "message": "post-trim other1 line"},
            {"ts": now, "source": "freeapp", "level": "info", "message": "post-trim free line"},
        ], now=now)
    finally:
        conn.close()

    # ---------------- HTTP 权限与上报接口
    webapp.SECRET = "v234-logs-secret"
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()
    anonymous, admin, viewer = Client(port), Client(port), Client(port)
    try:
        st, _ = anonymous.req("GET", "/api/logs")
        check("未登录读取日志返回 401", st == 401, st)
        for c, user in ((admin, "admin"), (viewer, "viewer")):
            c.req("POST", "/api/login", {"username": user, "password": "Passw0rd!x"})
        st, raw = admin.req("GET", "/api/logs?hours=24&limit=5")
        body = data(raw)
        check("管理员可检索日志", st == 200 and body.get("events") is not None, (st, raw[:200]))
        check("接口返回统计、来源、级别与设置", body.get("stats") and body.get("sources") is not None
              and body.get("levels") and body.get("settings") and body.get("rules") is not None, list(body)[:8])
        st, raw = viewer.req("GET", "/api/logs?hours=24&limit=200")
        vbody = data(raw)
        check("只读账号只看到本组对象的日志",
              st == 200 and len(vbody.get("events", [])) >= 1
              and all(e["owner"] == "other1" for e in vbody.get("events", []))
              and not vbody.get("settings"), [(e["source"], e["owner"]) for e in vbody.get("events", [])][:5])
        st, _ = viewer.req("POST", "/api/admin/logs", {"retention_days": 3})
        check("非管理员不能改日志设置", st == 403, st)
        st, raw = admin.req("POST", "/api/admin/logs", {"retention_days": 14, "max_batch": 500})
        check("管理员可保存日志设置", st == 200 and data(raw).get("settings", {}).get("retention_days") == 14, raw[:200])
        st, raw = admin.req("POST", "/api/admin/logs", {"retention_days": 0})
        check("非法设置返回 400", st == 400, st)
        st, raw = admin.req("POST", "/api/admin/logs/rules", {"name": "CDN 故障", "keyword": "edge node",
                                                              "level": "crit", "threshold": 1, "window_sec": 300})
        rule_id = data(raw).get("rule", {}).get("id")
        check("管理员可新建日志规则", st == 200 and rule_id, (st, raw[:200]))
        st, _ = viewer.req("POST", "/api/admin/logs/rules", {"name": "x", "keyword": "y"})
        check("非管理员不能建规则", st == 403, st)
        st, raw = admin.req("POST", "/api/admin/logs/rules/%d" % rule_id, {"action": "delete"})
        check("管理员可删除日志规则", st == 200 and data(raw).get("deleted") == 1, (st, raw[:150]))

        # 上报接口：令牌权限
        conn = mdb.connect()
        try:
            _, read_only = agentapi.create_token(conn, {"name": "只读", "account": "viewer", "scopes": ["read"]},
                                                 "admin")
            _, ingest = agentapi.create_token(conn, {"name": "日志采集", "account": "viewer",
                                                     "scopes": ["read", "ingest"]}, "admin")
        finally:
            conn.close()
        st, _ = anonymous.req("POST", "/api/agent/v1/logs", {"events": []})
        check("上报接口无令牌返回 401", st == 401, st)
        st, _ = Client(port).req("POST", "/api/agent/v1/logs", {"events": []}, token=read_only)
        check("没有日志上报权限的令牌返回 403", st == 403, st)
        st, raw = Client(port).req("POST", "/api/agent/v1/logs", {"events": "bad"}, token=ingest)
        check("请求体不是数组返回 400", st == 400, (st, raw[:150]))
        st, raw = Client(port).req("POST", "/api/agent/v1/logs", {"events": [
            {"ts": int(time.time()), "source": "web1/nginx", "level": "error",
             "message": "upstream timed out again password=nope", "attrs": {"status": 502}}]}, token=ingest)
        out = data(raw)
        check("有权限的令牌可上报日志", st == 200 and out.get("accepted") == 1, (st, raw[:200]))
        st, raw = admin.req("GET", "/api/logs?hours=1&q=upstream&limit=20")
        msgs = [e["message"] for e in data(raw).get("events", [])]
        check("上报内容可被检索且已脱敏",
              any("upstream timed out again" in m for m in msgs) and not any("nope" in m for m in msgs), msgs[:3])
        st, raw = Client(port).req("POST", "/api/agent/v1/logs", {"events": [
            {"ts": int(time.time()), "source": "web1", "message": "x"}] * 501}, token=ingest)
        check("上报超过单批上限返回 400", st == 400, (st, raw[:150]))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)

    # ---------------- 前端与文档静态检查
    ui = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    tsv = open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
    check("前端注册日志视图并含检索与规则控件",
          "M.views.logs" in ui and all(x in ui for x in ("/api/logs?", "/api/admin/logs", "lgRules", "lgStats")),
          "static/admin.js")
    check("左侧导航与页面区块已接入日志检索",
          'data-route="logs"' in html and 'id="view-logs"' in html, "static/index.html")
    check("路由表包含日志检索与智能运维",
          "logs:{title:" in app.replace(" ", "") and "aiops:{title:" in app.replace(" ", ""), "static/app.js")
    check("英文词条包含日志检索标签",
          all(x in tsv for x in ("日志检索 => Log search", "保留天数 => Retention days", "命中条数 => Matching rows")),
          "i18n/en.tsv")
    shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
