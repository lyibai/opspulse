#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.44 遥测核心：迁移、多租户、OTLP Metrics、Trace 告警与 Tail sampling。
Run: python3 -W ignore tests/v244_telemetry_test.py
"""
import copy
import hashlib
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v244_telemetry_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "44" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import alerts  # noqa: E402
import tenants  # noqa: E402
import traces  # noqa: E402

R = []
NOW = int(time.time())
NOW_US = NOW * 1000000
T1_ERROR = "1af7651916cd43dd8448eb211c803191"
T1_OK = "2af7651916cd43dd8448eb211c803192"
T2_ERROR = "3af7651916cd43dd8448eb211c803193"
SHARED = "4af7651916cd43dd8448eb211c803194"
TAIL_ERROR = "5af7651916cd43dd8448eb211c803195"
TAIL_SLOW = "6af7651916cd43dd8448eb211c803196"
TAIL_DROP = "7af7651916cd43dd8448eb211c803197"
TAIL_KEEP_ALL = "8af7651916cd43dd8448eb211c803198"


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def raises(status, fn, *args):
    try:
        fn(*args)
        return False
    except traces.TraceError as exc:
        return exc.status == status


def span(trace_id, span_id, duration_ms=10, status=0, offset_ms=0, name="GET /", parent=""):
    start = NOW_US + offset_ms * 1000
    return {"traceId": trace_id, "spanId": span_id, "parentSpanId": parent, "name": name, "kind": 2,
            "startTimeUnixNano": str(start * 1000), "endTimeUnixNano": str((start + duration_ms * 1000) * 1000),
            "status": {"code": status}, "attributes": [{"key": "http.method", "value": {"stringValue": "GET"}}]}


def trace_doc(service, items, spoof=0):
    attrs = [{"key": "service.name", "value": {"stringValue": service}}]
    if spoof:
        attrs.append({"key": "tenant_id", "value": {"intValue": str(spoof)}})
    return {"resourceSpans": [{"resource": {"attributes": attrs}, "scopeSpans": [{"spans": items}]}]}


def raw(doc):
    return json.dumps(doc).encode("utf-8")


def metric_doc(service="shop", points=None, spoof=0):
    if points is None:
        points = [{"timeUnixNano": str((NOW_US - 1000) * 1000), "asDouble": 1.5,
                   "attributes": [{"key": "region", "value": {"stringValue": "cn"}}]},
                  {"timeUnixNano": str(NOW_US * 1000), "asInt": "3",
                   "attributes": [{"key": "region", "value": {"stringValue": "cn"}}]}]
    attrs = [{"key": "service.name", "value": {"stringValue": service}}]
    if spoof:
        attrs.append({"key": "tenant_id", "value": {"intValue": str(spoof)}})
    return {"resourceMetrics": [{"resource": {"attributes": attrs}, "scopeMetrics": [{"metrics": [
        {"name": "shop.temperature", "unit": "C", "gauge": {"dataPoints": points}},
        {"name": "shop.requests", "unit": "1", "sum": {"dataPoints": [
            {"timeUnixNano": str(NOW_US * 1000), "asInt": "7"},
            {"timeUnixNano": str((NOW_US + 1000) * 1000), "asDouble": 8.5}]}},
        {"name": "ignored.histogram", "histogram": {"dataPoints": [{"count": "3"}]}}
    ]}]}]}


def seed_legacy():
    mdb.init_db()
    conn = mdb.connect()
    try:
        # 模拟 v241 表结构和旧令牌：插入时尚无 tenant_id。
        conn.execute("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts) "
                     "VALUES('af7651916cd43dd8448eb211c803190','aaaa0000','','legacy','old',2,?,?,0,'{}','{}',?)",
                     (NOW_US - 1000, NOW_US, NOW))
        mdb.set_meta(conn, "trace_tokens", json.dumps({"legacy": {
            "sha256": hashlib.sha256(b"trace_legacy").hexdigest(), "created_at": NOW, "created_by": "old", "enabled": 1}}))
        conn.commit()
    finally:
        conn.close()
    conn = mdb.connect()
    try:
        traces.ensure_schema(conn)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        old_tenant = conn.execute("SELECT tenant_id FROM spans WHERE service='legacy'").fetchone()[0]
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(spans)")}
    finally:
        conn.close()
    check("schema 创建指标、pending、决策和规则表",
          {"metric_points", "pending_spans", "sampling_decisions", "trace_rules"}.issubset(tables), tables)
    check("旧 span 自动归平台租户 0", old_tenant == 0, old_tenant)
    check("spans 有租户索引", "idx_spans_tenant" in indexes and "idx_spans_tenant_start" in indexes, indexes)
    legacy = traces.list_tokens(0)
    check("旧令牌默认平台租户且 keep_all", len(legacy) == 1 and legacy[0]["tenant_id"] == 0
          and legacy[0]["sampling"] == {"mode": "keep_all"}, legacy)


def main():
    seed_legacy()
    conn = mdb.connect()
    try:
        t1 = tenants.save(conn, {"name": "甲租户", "notify_email": "a-trace@example.com"})["id"]
        t2 = tenants.save(conn, {"name": "乙租户", "notify_email": "b-trace@example.com"})["id"]
    finally:
        conn.close()
    tok1 = traces.create_token("tenant-a", "test", t1)
    tok2 = traces.create_token("tenant-b", "test", t2)
    tok0 = traces.create_token("platform", "test")
    check("令牌列表区分平台全量与严格租户", {t["name"] for t in traces.list_tokens()} ==
          {"legacy", "tenant-a", "tenant-b", "platform"} and
          [t["name"] for t in traces.list_tokens(t1)] == ["tenant-a"] and
          [t["name"] for t in traces.list_tokens(0)] == ["legacy", "platform"])
    check("跨租户删除令牌按 404 隐藏", raises(404, traces.delete_token, "tenant-a", t2) and
          traces.token_name("Bearer " + tok1) == "tenant-a")

    result = traces.ingest(raw(trace_doc("shop-a", [span(T1_ERROR, "aaaa1001", 120, 2)], spoof=t2)), "Bearer " + tok1)
    traces.ingest(raw(trace_doc("shop-a", [span(T1_OK, "aaaa1002", 20)])), "Bearer " + tok1)
    traces.ingest(raw(trace_doc("shop-b", [span(T2_ERROR, "bbbb1001", 80, 2)], spoof=t1)), "Bearer " + tok2)
    traces.ingest(raw(trace_doc("shop-a", [span(SHARED, "aaaa1003", 30, name="tenant-a-root")])), "Bearer " + tok1)
    traces.ingest(raw(trace_doc("shop-b", [span(SHARED, "bbbb1003", 40, name="tenant-b-root")])), "Bearer " + tok2)
    check("keep_all 仍同步落库且返回原结构", result == {"accepted": 1, "traces": 1}, result)
    conn = mdb.connect()
    try:
        tenants_in_db = {r["trace_id"]: r["tenant_id"] for r in conn.execute(
            "SELECT trace_id,tenant_id FROM spans WHERE trace_id IN (?,?,?)", (T1_ERROR, T1_OK, T2_ERROR))}
    finally:
        conn.close()
    check("ingest 只信任令牌租户，资源属性不能伪造", tenants_in_db == {T1_ERROR: t1, T1_OK: t1, T2_ERROR: t2}, tenants_in_db)
    a_overview = traces.overview(24, tenant_id=t1)
    check("overview / services 严格租户过滤", [s["service"] for s in a_overview["services"]] == ["shop-a"] and
          [s["service"] for s in traces.services(24, t2)] == ["shop-b"] and a_overview["scanned"] == 3, a_overview)
    check("list_traces 相同 trace_id 不跨租户混合", len(traces.list_traces(tenant_id=t1)) == 3 and
          len(traces.list_traces(tenant_id=t2)) == 2)
    a_detail = traces.trace_detail(SHARED, t1)
    b_detail = traces.trace_detail(SHARED, t2)
    check("trace_detail 对相同 ID 仍按租户隔离", a_detail["spans"][0]["name"] == "tenant-a-root" and
          b_detail["spans"][0]["name"] == "tenant-b-root" and len(a_detail["spans"]) == len(b_detail["spans"]) == 1)
    check("跨租户 detail 返回 404", raises(404, traces.trace_detail, T1_ERROR, t2))
    check("errors 与 stats 严格租户过滤", [e["service"] for e in traces.errors(24, tenant_id=t1)] == ["shop-a"] and
          traces.stats(t1)["spans"] == 3 and traces.stats(t2)["spans"] == 2 and traces.stats(0)["spans"] == 1)

    check("Metrics 无令牌返回 401", raises(401, traces.ingest_metrics, raw(metric_doc()), ""))
    accepted = traces.ingest_metrics(raw(metric_doc(spoof=t2)), "Bearer " + tok1)
    check("gauge / sum 的 int / double 点全部摄入", accepted["accepted"] == 4 and accepted["metrics"] == 2, accepted)
    metrics = traces.metric_overview(24, tenant_id=t1)
    by_name = {m["name"]: m for m in metrics["metrics"]}
    check("指标最新值与窗口聚合", by_name["shop.temperature"]["latest"] == 3 and
          by_name["shop.temperature"]["avg"] == 2.25 and by_name["shop.temperature"]["min"] == 1.5 and
          by_name["shop.temperature"]["count"] == 2 and by_name["shop.requests"]["max"] == 8.5, by_name)
    check("指标类型、单位、属性与服务聚合保留", by_name["shop.temperature"]["type"] == "gauge" and
          by_name["shop.temperature"]["unit"] == "C" and by_name["shop.temperature"]["attrs"]["region"] == "cn" and
          metrics["services"][0]["service"] == "shop")
    check("指标租户不可伪造且服务筛选生效", traces.metric_overview(24, tenant_id=t2)["metrics"] == [] and
          traces.metric_overview(24, "missing", t1)["metrics"] == [])
    check("overview 附带 metrics", a_overview["metrics"]["hours"] == 24 and "metrics" in traces.overview(24, tenant_id=t1))
    check("无 gauge / sum 点被拒绝", raises(400, traces.ingest_metrics, raw({"resourceMetrics": []}), "Bearer " + tok1))
    old_limit = traces.MAX_METRIC_POINTS
    try:
        traces.MAX_METRIC_POINTS = 1
        check("指标点数限制明确生效", raises(400, traces.ingest_metrics, raw(metric_doc()), "Bearer " + tok1))
    finally:
        traces.MAX_METRIC_POINTS = old_limit

    rule_a = traces.save_rule({"name": "甲错误告警", "service": "shop-a", "metric": "error_count", "threshold": 1,
                               "window_sec": 300, "cooldown_sec": 60, "tenant_id": t1})
    rule_b = traces.save_rule({"name": "乙错误告警", "service": "shop-b", "metric": "error_count", "threshold": 1,
                               "window_sec": 300, "cooldown_sec": 60}, tenant_id=t2)
    check("规则 CRUD 与租户列表", traces.list_rules(t1)[0]["name"] == "甲错误告警" and
          traces.list_rules(t2)[0]["name"] == "乙错误告警" and len(traces.list_rules()) == 2)
    check("租户不能改绑规则或读取他租户规则", raises(403, traces.save_rule, {"tenant_id": t2}, rule_a["id"], t1) and
          raises(404, traces.delete_rule, rule_a["id"], t2))

    notify = copy.deepcopy(alerts.DEFAULT_NOTIFY)
    notify.update({"enabled": True, "recovery": True})
    notify["email"].update({"enabled": True, "to": ["platform-trace@example.com"]})
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "notify_settings", json.dumps(notify))
        conn.commit()
    finally:
        conn.close()
    sent = []
    original_send = alerts.send

    def fake_send(cfg, title, lines, stamp, only=None, attachments=None):
        sent.append({"to": list(cfg["email"].get("to") or []), "text": "\n".join(lines), "only": only})
        return [{"channel": only or "all", "ok": True, "message": "test"}]

    alerts.send = fake_send
    try:
        fired = traces.run_rules(NOW + 1)
        check("规则基于真实 span 触发 fire", len(fired) == 2 and all(e[0] == "fire" for e in fired), fired)
        check("冷却期内不重复告警", traces.run_rules(NOW + 2) == [])
        repeated = traces.run_rules(NOW + 62)
        check("冷却到期可重复提醒", len(repeated) == 2 and all(e[0] == "repeat" for e in repeated), repeated)
        resolved = traces.run_rules(NOW + 400)
        check("窗口无数据后写 resolve 并清状态", len(resolved) == 2 and all(e[0] == "resolve" for e in resolved), resolved)
    finally:
        alerts.send = original_send
    recipients = {tuple(x["to"]): x["text"] for x in sent if x["only"] == "email"}
    check("Trace 告警邮件按租户路由", ("a-trace@example.com",) in recipients and
          ("b-trace@example.com",) in recipients, recipients)
    a_text = recipients.get(("a-trace@example.com",), "")
    check("Trace 告警正文不夹带他租户内容", "甲错误告警" in a_text and "乙错误告警" not in a_text and
          "shop-b" not in a_text, a_text)
    conn = mdb.connect()
    try:
        events = conn.execute("SELECT server_id,kind,tenant_id FROM alert_events WHERE server_id LIKE 'trace:%'").fetchall()
        states = conn.execute("SELECT COUNT(*) FROM alert_state WHERE server_id LIKE 'trace:%'").fetchone()[0]
    finally:
        conn.close()
    check("alert_events 使用 trace 伪目标并写准租户", len(events) == 6 and
          {r["tenant_id"] for r in events} == {t1, t2} and {r["kind"] for r in events} == {"fire", "resolve"} and states == 0,
          [dict(e) for e in events])
    latency = traces.save_rule({"name": "甲 P95", "service": "shop-a", "metric": "p95_ms", "threshold": 100,
                                "window_sec": 300, "cooldown_sec": 0}, tenant_id=t1)
    check("P95 规则使用真实耗时聚合", any(e[2]["key"] == "p95_ms" for e in traces.run_rules(NOW + 1)))
    traces.delete_rule(latency["id"], t1)
    check("规则删除生效", traces.delete_rule(rule_a["id"], t1) == 1 and traces.delete_rule(rule_b["id"], t2) == 1 and
          traces.list_rules() == [])

    tail_tok = traces.create_token("tail", "test", t1)
    policy = traces.configure_sampling("tail", t1, {"mode": "tail", "wait_sec": 5, "keep_errors": True,
                                                    "slow_ms": 100, "ratio": 0})
    tail_listed = next(t for t in traces.list_tokens(t1) if t["name"] == "tail")
    check("Tail 策略规范保存", policy["wait_sec"] == 5 and policy["keep_errors"] and policy["ratio"] == 0 and
          tail_listed["sampling"]["mode"] == "tail", policy)
    auth = "Bearer " + tail_tok
    pending_result = traces.ingest(raw(trace_doc("tail-a", [span(TAIL_ERROR, "cccc1001", 1, 2)])), auth)
    traces.ingest(raw(trace_doc("tail-a", [span(TAIL_SLOW, "cccc1002", 200)])), auth)
    traces.ingest(raw(trace_doc("tail-a", [span(TAIL_DROP, "cccc1003", 1)])), auth)
    check("Tail 上报只进入 pending，不立即落 spans", pending_result["accepted"] == 1 and pending_result["pending"] == 1 and
          traces.stats(t1)["pending_spans"] == 3 and raises(404, traces.trace_detail, TAIL_ERROR, t1), pending_result)
    check("等待窗口未到不决策", traces.flush_sampling(int(time.time()))["pending_spans"] == 3)
    flushed = traces.flush_sampling(int(time.time()) + 6)
    check("到期保留错误与慢 Trace，比例 0 丢弃普通 Trace", flushed["kept"] == 2 and flushed["dropped"] == 1 and
          flushed["kept_spans"] == 2 and flushed["dropped_spans"] == 1, flushed)
    check("Tail 决策落库且保留原租户", traces.trace_detail(TAIL_ERROR, t1)["errors"] == 1 and
          traces.trace_detail(TAIL_SLOW, t1)["total_ms"] == 200 and raises(404, traces.trace_detail, TAIL_DROP, t1))
    late_keep = traces.ingest(raw(trace_doc("tail-a", [span(TAIL_ERROR, "cccc1004", 1, parent="cccc1001")])), auth)
    late_drop = traces.ingest(raw(trace_doc("tail-a", [span(TAIL_DROP, "cccc1005", 1)])), auth)
    check("晚到 span 复用原决策", late_keep["accepted"] == 1 and late_keep["pending"] == 0 and
          late_drop["dropped"] == 1 and len(traces.trace_detail(TAIL_ERROR, t1)["spans"]) == 2)
    check("采样丢弃持久计数", traces.stats(t1)["sampling_dropped"] >= 2, traces.stats(t1))

    deterministic = traces._ratio_keep("0123456789abcdef0123456789abcdef", 0.37)
    check("比例采样使用 trace_id 稳定哈希", deterministic == traces._ratio_keep("0123456789abcdef0123456789abcdef", 0.37) and
          traces._ratio_keep("0123456789abcdef0123456789abcdef", 1) and
          not traces._ratio_keep("0123456789abcdef0123456789abcdef", 0))
    old_pending_limit = traces.MAX_PENDING_SPANS
    try:
        traces.MAX_PENDING_SPANS = 0
        limited = traces.ingest(raw(trace_doc("tail-a", [span(TAIL_KEEP_ALL, "cccc1006", 1)])), auth)
        check("pending 超限明确丢弃且不阻塞采集", limited["accepted"] == 0 and limited["dropped"] == 1 and
              limited["dropped_pending"] == 0, limited)
    finally:
        traces.MAX_PENDING_SPANS = old_pending_limit
    traces.configure_sampling("tail", t1, {"mode": "keep_all"})
    immediate = traces.ingest(raw(trace_doc("tail-a", [span("9af7651916cd43dd8448eb211c803199", "cccc1007", 1)])), auth)
    check("切回 keep_all 后立即恢复旧行为", immediate == {"accepted": 1, "traces": 1} and traces.stats(t1)["pending_spans"] == 0)

    conn = mdb.connect()
    try:
        conn.execute("UPDATE metric_points SET ts=? WHERE id=(SELECT MIN(id) FROM metric_points)", (NOW - 10 * 86400,))
        conn.execute("UPDATE spans SET ts=? WHERE service='legacy'", (NOW - 10 * 86400,))
        conn.commit()
    finally:
        conn.close()
    before_metrics = traces.stats()["metrics"]
    removed = traces.prune(7)
    check("prune 同步清理指标且保留返回兼容", removed == 1 and traces.stats()["metrics"] == before_metrics - 1 and
          traces.stats(0)["spans"] == 0, (removed, traces.stats()))
    traces.delete_token("tenant-a", t1)
    check("严格租户删除令牌成功", traces.token_name("Bearer " + tok1) == "" and traces.token_name("Bearer " + tok2) == "tenant-b")

    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
