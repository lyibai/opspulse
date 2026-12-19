# -*- coding: utf-8 -*-
"""2.32 operations: authenticated self-metrics, audit search/export and alert acknowledgement history.
Run: python3 -W ignore tests/v232_ops_test.py
"""
import csv
import http.client
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v232ops_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "32" * 32,
                   "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts"),
                   "MONITOR_PRODUCT_LINE": "commercial-test"})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import agentapi  # noqa: E402
import alerts  # noqa: E402
import apiadmin  # noqa: E402
import history  # noqa: E402
import tickets  # noqa: E402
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

    def req(self, method, path, body=None, token=""):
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
            response = conn.getresponse()
            raw = response.read()
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            set_cookie = response_headers.get("set-cookie", "")
            if set_cookie:
                self.cookie = set_cookie.split(";", 1)[0]
            return response.status, raw, response_headers
        finally:
            conn.close()


def add_event(conn, ts, server_id, key, kind, actor="", note=""):
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,actor,detail) "
                 "VALUES(?,?,?,?,?,?,0,?,?)", (ts, server_id, key, "crit", kind, "message", actor, note))


def main():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for username, role in (("admin", "admin"), ("viewer", "viewer"), ("manager", "viewer"), ("metrics-user", "admin")):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) "
                     "VALUES(?,?,?,1,1,'',?)", (username, mdb.hash_password("Passw0rd!x"), role, now))
    conn.execute("DELETE FROM servers")
    conn.execute("DELETE FROM sites")
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled) VALUES(?,?,?,?,?,?,1)",
                 ("secret-server-id", "Secret Server Name", "local", "192.0.2.55", 22, "secret-account"))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled) VALUES('disabled','Disabled','local','',22,'root',0)")
    conn.execute("INSERT INTO sites(name,url,enabled) VALUES('Secret Site','https://192.0.2.56',1)")
    conn.execute("INSERT INTO sites(name,url,enabled) VALUES('Disabled Site','https://example.invalid',0)")
    conn.execute("DELETE FROM alert_state")
    for sid, key, level in (("secret-server-id", "cpu", "crit"), ("secret-server-id", "disk", "crit"),
                            ("secret-server-id", "mem", "warn")):
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?,?,?,?,0)",
                     (sid, key, level, "private alert", now))
    conn.execute("DELETE FROM tickets")
    for number, status in (("INC-20261219-001", "new"), ("INC-20261219-002", "processing"),
                           ("INC-20261219-003", "resolved")):
        conn.execute("INSERT INTO tickets(no,title,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                     (number, "private ticket", status, now, now))
    last_cycle = now - 60
    mdb.set_meta(conn, "last_cycle", str(last_cycle))
    conn.commit()
    _read_row, read_token = agentapi.create_token(conn, {"name": "metrics read", "account": "metrics-user",
                                                         "scopes": ["read"], "expires_days": 1}, "admin")
    no_read_row, no_read_token = agentapi.create_token(conn, {"name": "legacy manage only", "account": "metrics-user",
                                                              "scopes": ["manage"], "expires_days": 1}, "admin")
    # create_token deliberately adds read for new tokens; retain a real legacy manage-only row to test the endpoint guard.
    conn.execute("UPDATE api_tokens SET scopes='manage' WHERE id=?", (no_read_row["id"],))
    conn.commit()
    conn.close()

    webapp.SECRET = "v232-ops-test-secret"
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()
    anonymous = Client(port)
    bearer = Client(port)
    admin = Client(port)
    viewer = Client(port)
    manager = Client(port)
    try:
        check("真实 Web 服务在临时端口启动", port > 0, port)

        # ---------------------------------------------------------- self Prometheus metrics
        st, raw, headers = anonymous.req("GET", "/api/agent/v1/metrics")
        check("指标无令牌返回 401", st == 401 and "Bearer" in headers.get("www-authenticate", ""), (st, raw))
        st, _, _ = anonymous.req("GET", "/api/agent/v1/metrics?access_token=" + read_token)
        check("指标不接受 URL 中的令牌", st == 401, st)
        st, raw, headers = bearer.req("GET", "/api/agent/v1/metrics", token=read_token)
        text = raw.decode("utf-8")
        check("read 令牌读取指标且 Content-Type 正确", st == 200 and
              headers.get("content-type") == "text/plain; version=0.0.4; charset=utf-8", (st, headers, raw[:100]))
        st, raw403, _ = bearer.req("GET", "/api/agent/v1/metrics", token=no_read_token)
        check("无 read 范围的令牌返回 403", st == 403, (st, raw403))
        expected = ["server_monitor_up 1", 'server_monitor_build_info{version="%s",product_line="commercial-test"} 1' % mdb.VERSION,
                    "server_monitor_collector_up 1",
                    "server_monitor_collector_last_cycle_timestamp_seconds %d" % last_cycle,
                    'server_monitor_monitored_objects{kind="servers"} 1', 'server_monitor_monitored_objects{kind="sites"} 1',
                    'server_monitor_active_alerts{level="crit"} 2', 'server_monitor_active_alerts{level="warn"} 1',
                    "server_monitor_open_tickets 2"]
        check("指标关键聚合值正确", all(line in text.splitlines() for line in expected), text)
        secrets = ["secret-server-id", "Secret Server Name", "Secret Site", "192.0.2.55", "192.0.2.56",
                   "secret-account", "metrics-user", "private alert", "private ticket", read_token, no_read_token]
        check("指标不含对象、账号、IP 或令牌", not any(value in text for value in secrets), text)
        label_names = set()
        for labels in re.findall(r"\{([^}]*)\}", text):
            label_names.update(re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=", labels))
        check("指标只允许白名单标签", label_names <= {"version", "product_line", "kind", "level"}, label_names)

        conn = mdb.connect()
        mdb.set_meta(conn, "last_cycle", str(now - alerts.STALE_AFTER - 1))
        conn.commit()
        conn.close()
        st, raw, _ = bearer.req("GET", "/api/agent/v1/metrics", token=read_token)
        check("采集器按 last_cycle 与 STALE_AFTER 判定停止", st == 200 and
              "server_monitor_collector_up 0" in raw.decode("utf-8").splitlines(), (st, raw))
        conn = mdb.connect()
        conn.execute("DROP TABLE tickets")
        conn.commit()
        conn.close()
        st, raw, _ = bearer.req("GET", "/api/agent/v1/metrics", token=read_token)
        check("可选工单表缺失时仅该计数降级", st == 200 and
              "server_monitor_open_tickets 0" in raw.decode("utf-8").splitlines() and
              "server_monitor_up 1" in raw.decode("utf-8").splitlines(), (st, raw))
        conn = mdb.connect()
        tickets.ensure_schema(conn)
        conn.commit()
        conn.close()
        st, raw, _ = bearer.req("GET", "/api/openapi.json", token=read_token)
        check("OpenAPI 包含指标端点", st == 200 and "/api/agent/v1/metrics" in data(raw).get("paths", {}), (st, raw[:200]))

        # ---------------------------------------------------------- acknowledgement history
        conn = mdb.connect()
        conn.execute("DELETE FROM alert_events")
        conn.execute("DELETE FROM alert_state")
        base = now - 10000
        for sid in ("ack-a", "ack-b"):
            add_event(conn, base, sid, "cpu", "fire")
            add_event(conn, base + 100, sid, "cpu", "ack", "operator", "已接手")
            add_event(conn, base + 200, sid, "cpu", "resolve")
        add_event(conn, base + 300, "ack-c", "cpu", "fire")
        add_event(conn, base + 350, "ack-c", "cpu", "ack", "operator-c", "处理中")
        add_event(conn, base + 300, "ack-d", "cpu", "fire")
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified,ack_at,ack_by,ack_note) "
                     "VALUES('ack-c','cpu','crit','message',?,0,?,?,?)", (base + 300, base + 350, "operator-c", "处理中"))
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) "
                     "VALUES('ack-d','cpu','crit','message',?,0)", (base + 300,))
        conn.commit()
        items = history.incidents(conn, base - 1, until=base + 1000)
        by_id = {i["server_id"]: i for i in items}
        check("ack 不产生恢复或额外 incident", len(items) == 4 and by_id["ack-c"]["end"] is None and
              by_id["ack-a"]["end"] == base + 200, items)
        check("已恢复历史保留确认信息", by_id["ack-a"]["ack_at"] == base + 100 and
              by_id["ack-a"]["ack_by"] == "operator" and by_id["ack-a"]["ack_note"] == "已接手", by_id.get("ack-a"))
        cross = history.incidents(conn, base + 150, until=base + 1000, server="ack-b")
        check("区间从 ack 后开始仍补回 fire 与最近 ack", len(cross) == 1 and cross[0]["start"] == base and
              cross[0]["ack_at"] == base + 100 and cross[0]["end"] == base + 200, cross)
        check("活动 state 的确认字段合并进 incident", by_id["ack-c"]["ack_at"] == base + 350 and
              by_id["ack-c"]["ack_by"] == "operator-c" and by_id["ack-c"]["ack_note"] == "处理中", by_id.get("ack-c"))
        summary = history.summary(items)
        check("历史汇总包含未确认活动数与平均确认耗时", summary["open_unacked"] == 1 and
              summary["avg_ack_seconds"] == 83, summary)
        check("无确认记录时平均确认耗时为 None", history.summary([by_id["ack-d"]])["avg_ack_seconds"] is None,
              history.summary([by_id["ack-d"]]))
        conn.execute("DELETE FROM alert_events")
        conn.execute("DELETE FROM alert_state")
        conn.commit()
        conn.close()

        # ---------------------------------------------------------- audit search and export
        st, raw, _ = admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        check("管理员真实登录", st == 200 and admin.cookie, (st, raw))
        st, raw, _ = viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        check("只读账号真实登录", st == 200 and viewer.cookie, (st, raw))

        # ---------------------------------------------------------- acknowledgement HTTP and permissions
        conn = mdb.connect()
        conn.execute("UPDATE users SET all_groups=0 WHERE username='manager'")
        gid = conn.execute("INSERT INTO groups(name,parent_id,sort) VALUES('值守组',0,1)").lastrowid
        conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(?,?, 'manage')", (gid, "manager"))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id) "
                     "VALUES('ack-target','Ack Target','local','',22,'root',1,?)", (gid,))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled) "
                     "VALUES('other-target','Other Target','local','',22,'root',1)")
        for sid, key in (("ack-target", "cpu"), ("ack-target", "disk"), ("other-target", "cpu")):
            conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?, 'crit', 'active', ?, ?)",
                         (sid, key, now - 100, now - 90))
            add_event(conn, now - 100, sid, key, "fire")
        conn.commit()
        conn.close()
        st, raw, _ = manager.req("POST", "/api/login", {"username": "manager", "password": "Passw0rd!x"})
        check("分组管理员真实登录", st == 200 and manager.cookie, (st, raw))
        ack_body = {"server_id": "ack-target", "key": "cpu", "note": "值守已接手"}
        st, _, _ = anonymous.req("POST", "/api/alerts/ack", ack_body)
        check("匿名确认返回 401", st == 401, st)
        st, _, _ = viewer.req("POST", "/api/alerts/ack", ack_body)
        check("只读账号不能确认告警", st == 403, st)
        st, raw, _ = manager.req("POST", "/api/alerts/ack", ack_body)
        check("分组管理员确认管理范围内告警", st == 200 and data(raw).get("ack", {}).get("ack_by") == "manager" and
              data(raw).get("ack", {}).get("ack_note") == "值守已接手", (st, raw))
        st, _, _ = manager.req("POST", "/api/alerts/ack", ack_body)
        check("重复确认返回 400", st == 400, st)
        st, _, _ = manager.req("POST", "/api/alerts/ack", {"server_id": "other-target", "key": "cpu"})
        check("越组对象不泄露且不能确认", st == 404, st)
        st, raw, _ = admin.req("POST", "/api/alerts/ack", {"server_id": "ack-target", "key": "disk", "note": "管理员接手"})
        check("全局管理员可确认其他活动告警", st == 200 and data(raw).get("ack", {}).get("ack_by") == "admin", (st, raw))
        st, raw, _ = manager.req("GET", "/api/alerts/history?days=1&server=ack-target&status=open")
        incidents = data(raw).get("incidents", [])
        check("历史接口显示确认信息且已确认不再出现确认操作", st == 200 and len(incidents) == 2 and
              all(not i.get("can_ack") for i in incidents) and
              any(i.get("ack_by") == "manager" and i.get("ack_note") == "值守已接手" for i in incidents), (st, incidents))

        conn = mdb.connect()
        conn.execute("INSERT INTO collector_nodes(id,name,token_hash,enabled) VALUES('edge-a','Edge A','not-a-token',1)")
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) "
                     "VALUES('node:edge-a','offline','crit','collector offline',?,?)", (now - 100, now - 90))
        add_event(conn, now - 100, "node:edge-a", "offline", "fire")
        conn.commit()
        conn.close()
        st, raw, _ = admin.req("GET", "/api/alerts/history?days=1&server=node%3Aedge-a&status=open")
        node_items = data(raw).get("incidents", [])
        check("节点历史显示名称且管理员可确认", st == 200 and len(node_items) == 1 and
              node_items[0].get("server_name") == "采集节点 Edge A" and node_items[0].get("can_ack"), (st, node_items))
        st, _, _ = manager.req("POST", "/api/alerts/ack", {"server_id": "node:edge-a", "key": "offline"})
        check("分组管理员不能探测或确认节点告警", st == 404, st)
        st, raw, _ = admin.req("POST", "/api/alerts/ack", {"server_id": "node:edge-a", "key": "offline", "note": "节点值守接手"})
        check("全局管理员可确认采集节点告警", st == 200 and data(raw).get("ack", {}).get("ack_by") == "admin" and
              data(raw).get("ack", {}).get("ack_note") == "节点值守接手", (st, raw))
        st, raw, _ = admin.req("GET", "/api/alerts/history?days=1&server=node%3Aedge-a&status=open")
        node_items = data(raw).get("incidents", [])
        check("节点确认在历史中留痕且不再重复确认", st == 200 and len(node_items) == 1 and
              node_items[0].get("ack_by") == "admin" and not node_items[0].get("can_ack"), (st, node_items))

        conn = mdb.connect()
        audit_ack = conn.execute("SELECT username,target,detail FROM audit_log WHERE action='alert_ack' AND target='ack-target' "
                                 "ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        check("确认写入 alert_ack 操作日志", audit_ack and audit_ack["username"] == "admin" and
              audit_ack["target"] == "ack-target" and "管理员接手" in audit_ack["detail"], dict(audit_ack) if audit_ack else None)

        st, raw, _ = admin.req("GET", "/api/admin/settings")
        check("升级设置默认关闭且兼容旧配置", st == 200 and data(raw).get("notify", {}).get("escalation", {}).get("enabled") is False,
              (st, data(raw).get("notify", {}).get("escalation")))
        esc = {"enabled": True, "after_minutes": 15, "levels": ["crit", "warn"],
               "to": ["escalation@example.com"], "include_oncall": True}
        st, raw, _ = admin.req("POST", "/api/admin/settings", {"notify": {
            "email": {"enabled": True, "host": "smtp.invalid", "sender": "monitor@example.com", "to": ["normal@example.com"]},
            "escalation": esc}})
        check("保存升级通知配置", st == 200, (st, raw))
        st, raw, _ = admin.req("GET", "/api/admin/settings")
        saved_esc = data(raw).get("notify", {}).get("escalation", {})
        check("升级配置读取一致", st == 200 and saved_esc == esc, (st, saved_esc))

        st, _, _ = viewer.req("GET", "/api/admin/audit")
        check("审计检索仍仅管理员", st == 403, st)
        st, _, _ = viewer.req("GET", "/api/admin/audit/export.csv")
        check("审计导出仍仅管理员", st == 403, st)
        st, _, _ = anonymous.req("GET", "/api/admin/audit")
        check("审计匿名请求返回 401", st == 401, st)

        conn = mdb.connect()
        conn.execute("DELETE FROM audit_log")
        audit_rows = [
            (now - 10, "alice", "10.0.0.1", "login", "alpha", "ordinary needle"),
            (now - 20, "alice", "10.0.0.1", "settings_update", "beta", "changed"),
            (now - 30, "bob", "10.0.0.2", "logout", "gamma", "private-search safe"),
            (now - 40, "csvuser", "@10.0.0.3", "csv_test", "+target", "=1+1 private-search"),
            (now - 50, "csvuser", "10.0.0.4", "csv_test", "-target", "@cmd private-search"),
            (now - 10 * 86400, "alice", "10.0.0.9", "login", "old", "old record"),
        ]
        conn.executemany("INSERT INTO audit_log(ts,username,ip,action,target,detail) VALUES(?,?,?,?,?,?)", audit_rows)
        conn.commit()
        conn.close()

        st, raw, _ = admin.req("GET", "/api/admin/audit?limit=2")
        body = data(raw)
        check("兼容原 limit-only 调用且返回真实 total/filters", st == 200 and len(body.get("items", [])) == 2 and
              body.get("total") == 6 and body.get("filters", {}).get("limit") == 2 and
              body.get("filters", {}).get("days") == 0, (st, body))
        st, raw, _ = admin.req("GET", "/api/admin/audit?days=7&username=alice&action=login")
        body = data(raw)
        check("时间、账号与 action 服务端组合筛选", st == 200 and body.get("total") == 1 and
              body["items"][0]["target"] == "alpha" and body["filters"]["username"] == "alice", body)
        st, raw, _ = admin.req("GET", "/api/admin/audit?q=private-search")
        body = data(raw)
        check("q 在服务端检索详情等字段", st == 200 and body.get("total") == 3 and
              all("private-search" in json.dumps(i, ensure_ascii=False) for i in body["items"]), body)
        st, raw, _ = admin.req("GET", "/api/admin/audit?action=csv_test&limit=1")
        body = data(raw)
        check("limit 只截断 items 不截断 total", st == 200 and len(body["items"]) == 1 and body["total"] == 2, body)
        st, raw, _ = admin.req("GET", "/api/admin/audit?q=%27%20OR%201%3D1%20--")
        check("搜索值保持参数化而非拼接 SQL", st == 200 and data(raw).get("total") == 0, (st, raw))
        for query in ("days=-1", "days=3651", "days=nope", "limit=0", "limit=1001", "limit=nope"):
            st, _, _ = admin.req("GET", "/api/admin/audit?" + query)
            check("非法审计参数返回 400：%s" % query, st == 400, st)
        st, _, _ = admin.req("GET", "/api/admin/audit/export.csv?days=3651")
        check("导出同样校验非法参数", st == 400, st)
        st, _, _ = admin.req("GET", "/api/admin/audit?q=" + "x" * 201)
        check("审计关键词长度有边界", st == 400, st)

        st, raw, headers = admin.req("GET", "/api/admin/audit/export.csv?q=private-search")
        check("CSV 状态、BOM 与 Content-Type 正确", st == 200 and raw.startswith(b"\xef\xbb\xbf") and
              headers.get("content-type") == "text/csv; charset=utf-8", (st, headers, raw[:30]))
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
        check("CSV 使用标准表头并导出全部匹配记录", rows and rows[0] == ["时间", "账号", "IP", "action", "target", "detail"] and
              len(rows) == 4 and headers.get("x-audit-exported") == "3" and headers.get("x-audit-total") == "3" and
              headers.get("x-audit-truncated") == "false", (rows, headers))
        flattened = [cell for row in rows[1:] for cell in row]
        check("CSV 公式注入单元格全部加前导单引号", not any(cell.startswith(("=", "+", "-", "@")) for cell in flattened) and
              all(value in flattened for value in ("'+target", "'-target", "'=1+1 private-search",
                                                   "'@cmd private-search", "'@10.0.0.3")), rows)
        disposition = headers.get("content-disposition", "")
        check("CSV 下载文件名为安全 ASCII", re.match(r'^attachment; filename="audit-[0-9]{8}-[0-9]{6}\.csv"$', disposition) is not None,
              disposition)
        conn = mdb.connect()
        exported = conn.execute("SELECT detail FROM audit_log WHERE action='audit_export' ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        export_detail = json.loads(exported["detail"]) if exported else {}
        check("导出写入 audit_export 且含筛选和条数", exported is not None and export_detail.get("count") == 3 and
              export_detail.get("total") == 3 and export_detail.get("filters", {}).get("q") is True and
              export_detail.get("filters", {}).get("days") == 0, export_detail)
        check("导出审计不记录搜索敏感值", "private-search" not in (exported["detail"] if exported else "") and
              "csvuser" not in (exported["detail"] if exported else ""), exported["detail"] if exported else "")

        st, raw, headers = admin.req("GET", "/api/admin/audit/export.csv?q=private-search&limit=1")
        check("显式导出截断在响应头中明确标注", st == 200 and headers.get("x-audit-truncated") == "true" and
              headers.get("x-audit-exported") == "1" and headers.get("x-audit-total") == "3" and
              len(list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))) == 2, (st, headers, raw))
        st, raw, _ = admin.req("GET", "/api/admin/api/catalog")
        groups = data(raw).get("groups", [])
        check("接口目录包含指标端点", st == 200 and any(item.get("path") == "/api/agent/v1/metrics"
                                                       for group in groups for item in group.get("items", [])), (st, groups))

        js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
        check("审计 UI 使用时间范围、服务端搜索和导出", all(x in js for x in ("auditDays", "auditExport", "auditSummary",
                                                                            "/api/admin/audit/export.csv", "X-Audit-Truncated")) and
              "保留最近 180 天，最多显示 500 条。" not in js, "static/admin.js")
        check("告警 UI 包含确认与升级配置", all(x in js for x in ("/api/alerts/ack", "ackForm", "n_esc_after",
                                                                    "n_esc_oncall", "avg_ack_seconds")), "static/admin.js")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
        shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
