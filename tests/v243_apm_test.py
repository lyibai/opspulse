#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.43 基础 APM：入口请求 RED、操作分解、慢操作 TOP、跨服务依赖、筛选与扫描上限。
Run: python3 -W ignore tests/v243_apm_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v243_apm_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "43" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import traces  # noqa: E402
import webapp  # noqa: E402

R = []
NOW_US = int(time.time()) * 1000000
T1 = "1af7651916cd43dd8448eb211c803191"
T2 = "2af7651916cd43dd8448eb211c803192"
T3 = "3af7651916cd43dd8448eb211c803193"


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def add_span(conn, tid, sid, parent, service, name, offset_ms, duration_ms, status=0, kind=2):
    start = NOW_US + offset_ms * 1000
    conn.execute("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts) "
                 "VALUES(?,?,?,?,?,?,?,?,?,'{}','{}',?)",
                 (tid, sid, parent, service, name, kind, start, start + duration_ms * 1000, status, int(time.time())))


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES('viewer',?, 'viewer',1,1,'',?,1)", (mdb.hash_password("Passw0rd!x"), int(time.time())))
        add_span(conn, T1, "aaaaaaa1", "", "web", "GET /orders", 0, 100)
        add_span(conn, T1, "aaaaaaa2", "aaaaaaa1", "web", "SELECT db", 10, 40, kind=3)
        add_span(conn, T1, "bbbbbbb1", "aaaaaaa1", "billing", "POST /charge", 20, 80, status=2)
        add_span(conn, T1, "bbbbbbb2", "bbbbbbb1", "billing", "deduct", 30, 30, kind=0)
        add_span(conn, T2, "aaaaaaa3", "", "web", "GET /orders", 1000, 200, status=2)
        add_span(conn, T2, "bbbbbbb3", "aaaaaaa3", "billing", "POST /charge", 1020, 20)
        add_span(conn, T3, "aaaaaaa4", "", "web", "GET /orders", 2000, 300)
        add_span(conn, T3, "bbbbbbb4", "aaaaaaa4", "billing", "POST /charge", 2020, 60)
        conn.commit()
    finally:
        conn.close()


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
            set_cookie = response.getheader("Set-Cookie")
            if set_cookie:
                self.cookie = set_cookie.split(";", 1)[0]
            return response.status, raw
        finally:
            conn.close()


def main():
    seed()
    conn = mdb.connect()
    try:
        indexes = set(r[1] for r in conn.execute("PRAGMA index_list(spans)"))
    finally:
        conn.close()
    check("总览时间扫描有 start_us 索引", "idx_spans_start" in indexes, indexes)
    data = traces.overview(1)
    services = {s["service"]: s for s in data["services"]}
    check("总览扫描全部测试 span", data["scanned"] == 8 and not data["truncated"] and data["scan_limit"] == traces.MAX_SCAN, data)
    check("服务选项不受当前筛选影响", data["service_options"] == ["billing", "web"], data["service_options"])
    check("同服务子 span 不重复计为入口请求", services["web"]["requests"] == 3 and services["web"]["spans"] == 4
          and services["billing"]["requests"] == 3 and services["billing"]["spans"] == 4, services)
    web = services["web"]
    check("入口请求错误数与错误率", web["request_errors"] == 1 and web["errors"] == 1 and web["error_rate"] == 33.33, web)
    check("服务平均与 P50 / P95 / P99 / 最大耗时", web["avg_ms"] == 200 and web["p50_ms"] == 200
          and web["p95_ms"] == 300 and web["p99_ms"] == 300 and web["max_ms"] == 300, web)
    check("吞吐按窗口分钟数计算", web["rpm"] == 0.05, web["rpm"])
    check("兼容原服务统计字段", web["hours"] == 1 and web["last_ts"] >= NOW_US and "p95_ms" in web, web)
    check("services() 保持原调用方式", {s["service"]: s["requests"] for s in traces.services(1)} == {"web": 3, "billing": 3})

    operations = {(o["service"], o["name"]): o for o in data["operations"]}
    root_op = operations[("web", "GET /orders")]
    check("操作按服务和名称聚合", root_op["count"] == 3 and root_op["errors"] == 1 and root_op["error_rate"] == 33.33, root_op)
    check("操作延迟分布", root_op["avg_ms"] == 200 and root_op["p50_ms"] == 200 and root_op["p95_ms"] == 300
          and root_op["p99_ms"] == 300 and root_op["max_ms"] == 300, root_op)
    charge = operations[("billing", "POST /charge")]
    check("乱序耗时也按 nearest-rank 计算", charge["avg_ms"] == 53.33 and charge["p50_ms"] == 60
          and charge["p95_ms"] == 80 and charge["p99_ms"] == 80 and charge["max_ms"] == 80, charge)
    check("慢操作按 P95 降序排列", data["operations"][0]["name"] == "GET /orders"
          and data["operations"][0]["p95_ms"] >= data["operations"][1]["p95_ms"], data["operations"])
    check("操作总数与返回列表同时提供", data["operation_count"] == 4 and len(data["operations"]) == 4, data["operation_count"])

    edges = data["topology"]["edges"]
    check("跨服务父子关系生成一条依赖", len(edges) == 1 and edges[0]["source"] == "web" and edges[0]["target"] == "billing", edges)
    check("依赖调用量、错误率与 P95", edges[0]["calls"] == 3 and edges[0]["errors"] == 1
          and edges[0]["error_rate"] == 33.33 and edges[0]["p95_ms"] == 80, edges[0])
    check("拓扑节点不加入孤立服务", data["topology"]["nodes"] == ["billing", "web"] and not data["topology"]["truncated"], data["topology"])
    check("同服务内部调用不产生自环", all(e["source"] != e["target"] for e in edges), edges)

    filtered = traces.overview(1, "billing")
    check("服务筛选只返回所选服务指标", [s["service"] for s in filtered["services"]] == ["billing"]
          and filtered["service_options"] == ["billing", "web"], filtered)
    check("服务筛选同时过滤操作", set(o["service"] for o in filtered["operations"]) == {"billing"}, filtered["operations"])
    check("服务筛选保留相关依赖边", len(filtered["topology"]["edges"]) == 1
          and filtered["topology"]["edges"][0]["source"] == "web", filtered["topology"])
    check("不存在的服务返回空指标", traces.overview(1, "missing")["services"] == []
          and traces.overview(1, "missing")["topology"]["edges"] == [])
    check("错误分析支持服务筛选", len(traces.errors(1, "billing")) == 1
          and traces.errors(1, "billing")[0]["name"] == "POST /charge", traces.errors(1, "billing"))

    old_limit = traces.MAX_SCAN
    try:
        traces.MAX_SCAN = 5
        limited = traces.overview(1)
        check("扫描上限生效且明确标记截断", limited["scanned"] == 5 and limited["truncated"] and limited["scan_limit"] == 5, limited)
    finally:
        traces.MAX_SCAN = old_limit

    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        viewer = Client(port)
        st, _ = viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        check("只读账号登录成功", st == 200, st)
        st, raw = viewer.req("GET", "/api/traces/overview?hours=1&service=billing")
        body = json.loads(raw.decode("utf-8"))
        check("APM 总览 HTTP 返回服务、操作与拓扑", st == 200 and len(body["services"]) == 1
              and len(body["operations"]) == 2 and len(body["topology"]["edges"]) == 1 and "stats" in body, (st, body))
        st, raw = viewer.req("GET", "/api/traces/errors?hours=1&service=billing")
        check("错误分析 HTTP 服务筛选", st == 200 and [e["service"] for e in json.loads(raw.decode("utf-8"))["errors"]] == ["billing"])
        st, _ = Client(port).req("GET", "/api/traces/overview")
        check("匿名访问 APM 数据被拒绝", st == 401, st)
    finally:
        server.shutdown()
        server.server_close()

    adminjs = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    check("控制台包含 APM 指标、慢操作与拓扑", all(x in adminjs for x in
          ("调用链与 APM", "慢操作 TOP", "服务依赖拓扑", "renderTraceTopology", "trOperations", "trTopology")))
    check("控制台服务筛选同时刷新总览和错误分析", "overview?hours=' + TRC.hours + '&service=" in adminjs
          and "errors?hours=' + TRC.hours + '&service=" in adminjs)
    agent = open(os.path.join(ROOT, "agent", "monitor_agent.py"), encoding="utf-8").read()
    hostagent = open(os.path.join(ROOT, "hostagent.py"), encoding="utf-8").read()
    check("三处版本号统一（平台、主机 Agent、监控 Agent）", ('VERSION = "%s"' % mdb.VERSION) in agent
          and ('AGENT_VERSION = "%s"' % mdb.VERSION) in hostagent, mdb.VERSION)

    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
