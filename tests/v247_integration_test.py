#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.47 集成：遥测管理、日志采集关联、Agent 配置、SCIM 轮换与周期任务。
Run: python3 -W ignore tests/v247_integration_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v247_integration_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "47" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import collector  # noqa: E402
import hostagent  # noqa: E402
import logstore  # noqa: E402
import traces  # noqa: E402
import webapp  # noqa: E402

R = []
NOW = int(time.time())
TRACE_ID = "7af7651916cd43dd8448eb211c803197"


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:600]))


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def request(self, method, path, body=None, token=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        if body is not None:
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
            hdrs = {k.lower(): v for k, v in response.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError:
                data = {"raw": raw.decode("utf-8", "replace")}
            return response.status, data
        finally:
            conn.close()

    def login(self, username):
        return self.request("POST", "/api/login", {"username": username, "password": "Passw0rd!x"})


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        for name in ("甲租户", "乙租户"):
            conn.execute("INSERT INTO tenants(name,enabled,created_at) VALUES(?,1,?)", (name, NOW))
        for username, role, tid in (("admin", "admin", 0), ("t1admin", "admin", 1),
                                    ("t2admin", "admin", 2), ("viewer", "viewer", 0)):
            conn.execute("""INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,tenant_id)
                            VALUES(?,?,?,1,1,'',?,1,?)""",
                         (username, mdb.hash_password("Passw0rd!x"), role, NOW, tid))
        for sid, tid in (("s1", 1), ("s2", 2)):
            conn.execute("""INSERT INTO servers(id,name,conn_type,host,port,user,enabled,tenant_id,created_at,updated_at)
                            VALUES(?,?,'agent','',22,'',1,?,?,?)""", (sid, sid, tid, NOW, NOW))
        conn.execute("INSERT INTO agents(id,server_id,name,secret_hash) VALUES(?,?,?,?)",
                     ("b" * 16, "s1", "s1", hostagent._hash("s" * 32)))
        conn.commit()
    finally:
        conn.close()


def trace_doc():
    start = NOW * 1000000000
    return {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}}]},
        "scopeSpans": [{"spans": [{"traceId": TRACE_ID, "spanId": "aaaa2470", "name": "GET /orders", "kind": 2,
                                   "startTimeUnixNano": str(start), "endTimeUnixNano": str(start + 120000000),
                                   "status": {"code": 2}}]}]}]}


def metric_doc():
    return {"resourceMetrics": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}}]},
        "scopeMetrics": [{"metrics": [{"name": "orders.inflight", "unit": "1", "gauge": {"dataPoints": [
            {"timeUnixNano": str(NOW * 1000000000), "asInt": "3"}]}}]}]}]}


def main():
    seed()
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    admin, one, two, viewer, api = (Client(port) for _ in range(5))
    try:
        for client, username in ((admin, "admin"), (one, "t1admin"), (two, "t2admin"), (viewer, "viewer")):
            st, body = client.login(username)
            check("登录 " + username, st == 200, (st, body))
        st, body = admin.request("POST", "/api/admin/traces/tokens", {"name": "bad", "tenant_id": 999})
        check("Trace 令牌拒绝不存在租户", st == 400, (st, body))
        st, body = admin.request("POST", "/api/admin/traces/tokens", {"name": "orders", "tenant_id": 1})
        token = body.get("token") or ""
        check("平台管理员创建租户 Trace 令牌", st == 200 and token.startswith("trace_"), (st, body))
        st, body = one.request("GET", "/api/admin/traces/tokens")
        check("本租户可见 Trace 令牌", st == 200 and [t["name"] for t in body.get("tokens", [])] == ["orders"], body)
        st, body = two.request("GET", "/api/admin/traces/tokens")
        check("其他租户不可见 Trace 令牌", st == 200 and body.get("tokens") == [], body)

        st, body = one.request("POST", "/api/admin/traces/rules", {"name": "越权", "metric": "error_count",
                                                                   "threshold": 1, "tenant_id": 2})
        check("租户管理员不能替他租户建 Trace 规则", st == 403, (st, body))
        st, body = one.request("POST", "/api/admin/traces/rules", {"name": "订单错误", "service": "orders",
                                                                   "metric": "error_count", "threshold": 1,
                                                                   "window_sec": 300, "cooldown_sec": 60})
        rule = body.get("rule") or {}
        check("租户管理员创建本租户 Trace 规则", st == 200 and rule.get("tenant_id") == 1, (st, body))
        st, body = two.request("POST", "/api/admin/traces/rules", {"id": rule.get("id"), "enabled": False})
        check("跨租户更新 Trace 规则按 404 隐藏", st == 404, (st, body))
        st, body = admin.request("POST", "/api/admin/traces/rules", {"name": "不存在租户", "metric": "error_count",
                                                                     "threshold": 1, "tenant_id": 999})
        check("平台 Trace 规则校验租户存在", st == 400, (st, body))

        st, body = api.request("POST", "/v1/metrics", metric_doc(), token)
        check("OTLP Metrics HTTP 入库", st == 200 and body.get("accepted") == 1, (st, body))
        st, body = one.request("GET", "/api/traces/metrics")
        check("本租户读取 OTLP Metrics", st == 200 and body.get("metrics", [{}])[0].get("latest") == 3, body)
        st, body = two.request("GET", "/api/traces/metrics")
        check("Metrics 不跨租户泄露", st == 200 and body.get("metrics") == [], body)
        st, body = api.request("POST", "/v1/traces", trace_doc(), token)
        check("错误 Trace 入库", st == 200 and body.get("accepted") == 1, (st, body))
        events = traces.run_rules()
        check("Trace 规则由周期核心触发", any(e[1] == "trace:%s" % rule.get("id") for e in events), events)
        st, body = one.request("GET", "/api/alerts/history")
        check("告警历史包含本租户 Trace 告警", st == 200 and any(i["server_id"] == "trace:%s" % rule.get("id")
                                                               for i in body.get("incidents", [])), body)
        st, body = two.request("GET", "/api/alerts/history")
        check("告警历史不包含他租户 Trace 告警", st == 200 and not any(str(i["server_id"]).startswith("trace:")
                                                                     for i in body.get("incidents", [])), body)
        st, body = two.request("POST", "/api/alerts/ack", {"server_id": "trace:%s" % rule.get("id"), "key": "error_count"})
        check("跨租户确认 Trace 告警按 404 隐藏", st == 404, (st, body))
        st, body = one.request("POST", "/api/alerts/ack", {"server_id": "trace:%s" % rule.get("id"),
                                                           "key": "error_count", "note": "处理中"})
        check("本租户确认 Trace 告警", st == 200, (st, body))
        st, body = one.request("POST", "/api/admin/traces/sampling", {"name": "orders", "policy": {
            "mode": "tail", "wait_sec": 10, "keep_errors": True, "slow_ms": 500, "ratio": 0.2}})
        check("本租户配置 Tail sampling", st == 200 and body.get("policy", {}).get("ratio") == 0.2, (st, body))
        st, body = two.request("POST", "/api/admin/traces/sampling", {"name": "orders", "policy": {"mode": "keep_all"}})
        check("跨租户采样配置按 404 隐藏", st == 404, (st, body))

        target_data = {"server_id": "s1", "name": "app", "kind": "file", "path": "/var/log/app.log",
                       "include": "", "exclude": "", "max_lines": 200, "enabled": True}
        st, body = one.request("POST", "/api/admin/logs/targets", target_data)
        check("租户管理员不能修改全局日志采集规则", st == 403, (st, body))
        st, body = admin.request("POST", "/api/admin/logs/targets", target_data)
        target = body.get("target") or {}
        check("平台管理员创建 Agent 文件日志规则", st == 200 and target.get("source") == "s1/app", (st, body))
        st, body = api.request("POST", "/api/agent/config", {"agent_id": "b" * 16, "ts": NOW, "version": "2.47.0"},
                               "b" * 16 + "." + "s" * 32)
        check("Agent 主动配置返回日志采集规则", st == 200 and body.get("log_targets", [{}])[0].get("id") == target.get("id"), body)
        st, body = api.request("POST", "/api/agent/config", {"agent_id": "b" * 16})
        check("Agent 配置拒绝无密钥请求", st == 401, (st, body))
        conn = mdb.connect()
        try:
            accepted = logstore.ingest(conn, [{"ts": NOW, "source": "s1/app", "level": "error",
                                               "message": "order failed", "attrs": {"trace_id": TRACE_ID}}])
            event_id = conn.execute("SELECT id FROM log_events ORDER BY id DESC LIMIT 1").fetchone()[0]
        finally:
            conn.close()
        check("写入带 Trace 关联的日志", accepted["accepted"] == 1, accepted)
        st, body = one.request("GET", "/api/logs/correlate?id=%s" % event_id)
        check("本租户读取日志关联上下文", st == 200 and body.get("spans", [{}])[0].get("trace_id") == TRACE_ID, body)
        st, body = two.request("GET", "/api/logs/correlate?id=%s" % event_id)
        check("跨租户日志关联按 404 隐藏", st == 404, (st, body))
        st, body = one.request("GET", "/api/logs?trace_id=" + TRACE_ID)
        check("日志按 trace_id 检索", st == 200 and body.get("total") == 1, body)

        st, body = admin.request("POST", "/api/admin/scim/tokens", {"name": "okta", "expires_days": 1})
        old_token = body.get("token") or ""
        check("SCIM 创建带有效期令牌", st == 200 and old_token.startswith("scim_"), (st, body))
        st, body = admin.request("POST", "/api/admin/scim/tokens/rotate", {"name": "okta", "expires_days": 30})
        check("SCIM 轮换返回全新令牌", st == 200 and body.get("token", "").startswith("scim_")
              and body.get("token") != old_token, (st, body))
        st, body = admin.request("GET", "/api/admin/scim/tokens")
        check("SCIM 列表包含有效期状态", st == 200 and body.get("tokens", [{}])[0].get("expires_at"), body)
        st, body = viewer.request("POST", "/api/admin/scim/tokens/rotate", {"name": "okta"})
        check("只读账号不能轮换 SCIM 令牌", st == 403, (st, body))
        st, body = admin.request("GET", "/api/admin/ha")
        check("HA 状态提供备机编排计划", st == 200 and body.get("deployment_plan", {}).get("helper") == "tools/ha_join.py", body)

        calls = []
        old_flush, old_rules = traces.flush_sampling, traces.run_rules
        try:
            traces.flush_sampling = lambda now=None: calls.append(("flush", now)) or {
                "kept": 1, "dropped": 0, "kept_spans": 1, "dropped_spans": 0, "pending_spans": 0}
            traces.run_rules = lambda now=None: calls.append(("rules", now)) or ["event"]
            sampled, events = collector.maintain_traces(12345, True)
            check("采集周期接入采样与 Trace 告警", sampled["kept"] == 1 and events == ["event"]
                  and calls == [("flush", 12345), ("rules", 12345)], calls)
        finally:
            traces.flush_sampling, traces.run_rules = old_flush, old_rules
    finally:
        server.shutdown()
        server.server_close()
    passed = sum(R)
    print("%d/%d passed" % (passed, len(R)))
    return 0 if passed == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
