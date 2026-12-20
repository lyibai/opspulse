#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.41 调用链：OTLP/HTTP JSON 接入与鉴权、字段解析、服务统计、Trace 列表与瀑布、
错误分析、保留清理、权限与页面注册。
Run: python3 -W ignore tests/v241_traces_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v241_traces_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "41" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import traces  # noqa: E402
import webapp  # noqa: E402

R = []
TRACE_A = "0af7651916cd43dd8448eb211c80319c"
TRACE_B = "1bf7651916cd43dd8448eb211c80319d"
NOW_US = int(time.time()) * 1000000


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def span(tid, sid, parent, name, offset_ms, dur_ms, status=0):
    return {"traceId": tid, "spanId": sid, "parentSpanId": parent, "name": name, "kind": 2,
            "startTimeUnixNano": str((NOW_US + offset_ms * 1000) * 1000),
            "endTimeUnixNano": str((NOW_US + (offset_ms + dur_ms) * 1000) * 1000),
            "status": {"code": status}, "attributes": [{"key": "http.method", "value": {"stringValue": "GET"}}]}


def otlp_doc():
    return {"resourceSpans": [
        {"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "order-api"}}]},
         "scopeSpans": [{"spans": [
             span(TRACE_A, "aaaaaaa1", "", "GET /orders", 0, 120),
             span(TRACE_A, "aaaaaaa2", "aaaaaaa1", "query mysql", 10, 40),
             span(TRACE_A, "aaaaaaa3", "aaaaaaa2", "lock wait", 20, 10, status=2),
         ]}]},
        {"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "billing"}}]},
         "scopeSpans": [{"spans": [span(TRACE_B, "bbbbbbb1", "", "POST /charge", 0, 60)]}]},
    ]}


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None, raw=None, token=""):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = raw if raw is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
        if body is not None and raw is None:
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, headers)
            r = conn.getresponse()
            data = r.read()
            hdrs = {k.lower(): v for k, v in r.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return r.status, data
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

    parsed = traces.parse_otlp(otlp_doc())
    check("OTLP 解析出 4 个 span", len(parsed) == 4, len(parsed))
    root = [s for s in parsed if s["span_id"] == "aaaaaaa1"][0]
    check("服务名与字段映射正确", root["service"] == "order-api" and root["name"] == "GET /orders"
          and root["attrs"]["http.method"] == "GET" and root["parent_id"] == "", root)
    check("纳秒转微秒", root["end_us"] - root["start_us"] == 120000, root["end_us"] - root["start_us"])

    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        admin, viewer, api = Client(port), Client(port), Client(port)
        admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        st, raw = api.req("POST", "/v1/traces", body=otlp_doc())
        check("无令牌上报返回 401", st == 401, st)
        st, raw = viewer.req("POST", "/api/admin/traces/tokens", {"name": "otel"})
        check("只读账号不能创建 Trace 令牌", st == 403, st)
        st, raw = admin.req("POST", "/api/admin/traces/tokens", {"name": "otel"})
        token = json.loads(raw.decode("utf-8")).get("token") or ""
        check("管理员创建 Trace 令牌", st == 200 and token.startswith("trace_"), raw[:120])
        st, raw = api.req("POST", "/v1/traces", body=otlp_doc(), token=token)
        body = json.loads(raw.decode("utf-8"))
        check("OTLP 上报成功", st == 200 and body["accepted"] == 4 and body["traces"] == 2, (st, raw[:150]))
        st, raw = api.req("POST", "/v1/traces", raw=b"not json", token=token)
        check("非法 JSON 返回 400", st == 400, st)
        st, raw = api.req("POST", "/v1/traces", body={"foo": 1}, token=token)
        check("非 OTLP 结构返回 400", st == 400, st)
        st, raw = api.req("POST", "/v1/traces", body={"resourceSpans": []}, token=token)
        check("空 span 返回 400", st == 400, st)
        bad = otlp_doc()
        bad["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"] = "xyz"
        st, raw = api.req("POST", "/v1/traces", body=bad, token=token)
        check("非法 traceId 返回 400", st == 400, st)
        big = {"resourceSpans": [{"resource": {"attributes": []}, "scopeSpans": [
            {"spans": [span(TRACE_A, "%08x" % i, "", "s%d" % i, 0, 1) for i in range(1001)]}]}]}
        st, raw = api.req("POST", "/v1/traces", body=big, token=token)
        check("超过 1000 个 span 被拒绝", st == 400, st)

        st, raw = viewer.req("GET", "/api/traces/overview")
        body = json.loads(raw.decode("utf-8"))
        svcs = {s["service"]: s for s in body["services"]}
        check("只读账号可查看调用链", st == 200 and len(svcs) == 2, (st, raw[:120]))
        check("服务统计含错误数与 P95", svcs["order-api"]["spans"] == 3 and svcs["order-api"]["errors"] == 1
              and svcs["order-api"]["p95_ms"] >= 100, svcs)
        st, raw = viewer.req("GET", "/api/traces/list")
        rows = json.loads(raw.decode("utf-8"))["traces"]
        check("Trace 列表聚合正确", len(rows) == 2 and any(t["trace_id"] == TRACE_A and t["spans"] == 3
              and t["errors"] == 1 and t["duration_ms"] == 120 for t in rows), rows)
        st, raw = viewer.req("GET", "/api/traces/list?error=1")
        rows = json.loads(raw.decode("utf-8"))["traces"]
        check("只看错误过滤", len(rows) == 1 and rows[0]["trace_id"] == TRACE_A, rows)
        st, raw = viewer.req("GET", "/api/traces/list?service=billing")
        rows = json.loads(raw.decode("utf-8"))["traces"]
        check("按服务过滤", len(rows) == 1 and rows[0]["service"] == "billing", rows)
        st, raw = viewer.req("GET", "/api/traces/detail/" + TRACE_A)
        detail = json.loads(raw.decode("utf-8"))
        depths = {s["span_id"]: s["depth"] for s in detail["spans"]}
        check("瀑布层级与时长", detail["total_ms"] == 120 and depths["aaaaaaa1"] == 0
              and depths["aaaaaaa2"] == 1 and depths["aaaaaaa3"] == 2 and detail["errors"] == 1, detail)
        check("瀑布含偏移与耗时", abs(detail["spans"][1]["offset_ms"] - 10) < 0.01
              and detail["spans"][1]["duration_ms"] == 40, detail["spans"][1])
        st, raw = viewer.req("GET", "/api/traces/errors")
        errs = json.loads(raw.decode("utf-8"))["errors"]
        check("错误分析聚合", len(errs) == 1 and errs[0]["service"] == "order-api"
              and errs[0]["name"] == "lock wait" and errs[0]["trace_id"] == TRACE_A, errs)
        st, raw = viewer.req("GET", "/api/traces/detail/" + "f" * 32)
        check("不存在的调用链返回 404", st == 404, st)
        st, raw = Client(port).req("GET", "/api/traces/overview")
        check("匿名访问控制台数据被拒绝", st == 401, st)

        conn = mdb.connect()
        try:
            conn.execute("UPDATE spans SET ts=? WHERE span_id='bbbbbbb1'", (int(time.time()) - 10 * 86400,))
            conn.commit()
        finally:
            conn.close()
        removed = traces.prune(days=7)
        check("保留清理只删过期 span", removed == 1 and traces.stats()["spans"] == 3, (removed, traces.stats()))
        st, raw = admin.req("POST", "/api/admin/traces/tokens/delete", {"name": "otel"})
        check("删除 Trace 令牌", st == 200, st)
        st, raw = api.req("POST", "/v1/traces", body=otlp_doc(), token=token)
        check("删除后上报被拒绝", st == 401, st)
    finally:
        server.shutdown()
        server.server_close()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
