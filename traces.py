# -*- coding: utf-8 -*-
"""分布式调用链与 APM：OTLP Trace / Metrics、租户隔离、告警规则与 Tail sampling。

接入使用 OTLP/HTTP JSON 和 `Authorization: Bearer <Trace 令牌>`；gRPC 不在本模块范围内。
令牌只存 SHA-256，上报对象的租户归属始终来自令牌，不能使用报文字段覆盖。
默认保留 7 天（MONITOR_TRACE_DAYS），默认采样策略为 keep_all，完全保留原有采集行为。
"""
import hashlib
import hmac
import json
import os
import math
import re
import secrets
import time

import monitor_db as mdb

MAX_SPANS = 1000
MAX_BODY = 8 * 1024 * 1024
MAX_SCAN = 50000
MAX_METRIC_POINTS = 10000
MAX_METRIC_SCAN = 50000
MAX_METRIC_ATTRS = 64
MAX_PENDING_SPANS = 50000
MAX_RULES = 500
META_KEY = "trace_tokens"
TOKEN_PREFIX = "trace_"
RULE_METRICS = ("error_count", "error_rate", "p95_ms", "p99_ms")
LAST_USED_EVERY = 300                # 2.52.1：令牌最近使用时间最多 5 分钟写一次，上报请求不必每次写库
_SCHEMA_DONE = set()


class TraceError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status, self.message = status, message


def _tenant_id(value, allow_none=False):
    if value is None and allow_none:
        return None
    try:
        tid = int(value or 0)
    except (TypeError, ValueError):
        raise TraceError(400, "租户归属无效")
    if tid < 0:
        raise TraceError(400, "租户归属无效")
    return tid


def _schema_key():
    try:
        ino = os.stat(mdb.DB_PATH).st_ino if mdb.db_backend() == "sqlite" else 0
    except OSError:
        ino = -1
    return (mdb.db_backend(), mdb.DB_PATH, os.environ.get("MONITOR_DB_URL", ""), ino)


def ensure_schema(conn):
    """创建 / 迁移本模块的所有表；旧行由数据库默认值归到平台租户 0。
    2.52.1：每个进程每个数据库只执行一次（原来每次上报、每次查询都执行约 20 条建表语句）。"""
    key = _schema_key()
    if key in _SCHEMA_DONE:
        return
    _ensure_schema(conn)
    _SCHEMA_DONE.add(key)


def _ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS spans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, trace_id TEXT NOT NULL, span_id TEXT NOT NULL,
        parent_id TEXT NOT NULL DEFAULT '', service TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
        kind INTEGER NOT NULL DEFAULT 0, start_us INTEGER NOT NULL, end_us INTEGER NOT NULL,
        status INTEGER NOT NULL DEFAULT 0, attrs TEXT NOT NULL DEFAULT '{}', resource TEXT NOT NULL DEFAULT '{}',
        ts INTEGER NOT NULL, tenant_id INTEGER NOT NULL DEFAULT 0)""")
    if "tenant_id" not in [r[1] for r in conn.execute("PRAGMA table_info(spans)").fetchall()]:
        conn.execute("ALTER TABLE spans ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_trace ON spans(trace_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_service ON spans(service, start_us)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_start ON spans(start_us)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_ts ON spans(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_tenant ON spans(tenant_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_spans_tenant_start ON spans(tenant_id, start_us)")

    conn.execute("""CREATE TABLE IF NOT EXISTS metric_points (
        id INTEGER PRIMARY KEY AUTOINCREMENT, service TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
        unit TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, time_us INTEGER NOT NULL,
        value REAL NOT NULL, attrs TEXT NOT NULL DEFAULT '{}', tenant_id INTEGER NOT NULL DEFAULT 0,
        ts INTEGER NOT NULL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_metric_points_time ON metric_points(time_us)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_metric_points_ts ON metric_points(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_metric_points_lookup ON metric_points(tenant_id, service, name, time_us)")

    # Tail sampling 按 token + tenant + trace_id 决策。decisions 同时处理晚到 span，避免抽样结果反复变化。
    conn.execute("""CREATE TABLE IF NOT EXISTS pending_spans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, token_name TEXT NOT NULL, tenant_id INTEGER NOT NULL DEFAULT 0,
        trace_id TEXT NOT NULL, span_id TEXT NOT NULL, parent_id TEXT NOT NULL DEFAULT '',
        service TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', kind INTEGER NOT NULL DEFAULT 0,
        start_us INTEGER NOT NULL, end_us INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0,
        attrs TEXT NOT NULL DEFAULT '{}', resource TEXT NOT NULL DEFAULT '{}', first_ts INTEGER NOT NULL,
        ts INTEGER NOT NULL, policy TEXT NOT NULL DEFAULT '{}')""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_trace ON pending_spans(tenant_id, token_name, trace_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_first ON pending_spans(first_ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_ts ON pending_spans(ts)")
    conn.execute("""CREATE TABLE IF NOT EXISTS sampling_decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, token_name TEXT NOT NULL DEFAULT '',
        tenant_id INTEGER NOT NULL DEFAULT 0, trace_id TEXT NOT NULL, decision TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '', span_count INTEGER NOT NULL DEFAULT 0, decided_at INTEGER NOT NULL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sampling_decision_trace ON sampling_decisions(tenant_id, token_name, trace_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sampling_decision_ts ON sampling_decisions(decided_at)")

    conn.execute("""CREATE TABLE IF NOT EXISTS trace_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, service TEXT NOT NULL DEFAULT '',
        metric TEXT NOT NULL, threshold REAL NOT NULL, window_sec INTEGER NOT NULL DEFAULT 300,
        cooldown_sec INTEGER NOT NULL DEFAULT 300, enabled INTEGER NOT NULL DEFAULT 1,
        tenant_id INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_trace_rules_tenant ON trace_rules(tenant_id, enabled)")
    conn.commit()


def _tenant_condition(tid, prefix=" AND "):
    return (prefix + "tenant_id=?", [tid]) if tid is not None else ("", [])


# ------------------------------------------------------------------ 令牌
def _tokens(conn):
    raw = mdb.get_meta(conn, META_KEY)
    try:
        out = json.loads(raw) if raw else {}
        return out if isinstance(out, dict) else {}
    except ValueError:
        return {}


def _authenticate(authorization):
    parts = str(authorization or "").split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    tok = parts[1].strip()
    if not tok.startswith(TOKEN_PREFIX):
        return None
    digest = hashlib.sha256(tok.encode("utf-8")).hexdigest()
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        for name, item in _tokens(conn).items():
            if not isinstance(item, dict):
                continue
            if hmac.compare_digest(str(item.get("sha256") or ""), digest) and item.get("enabled", 1):
                record = dict(item)
                record["tenant_id"] = _tenant_id(item.get("tenant_id", 0))
                now = int(time.time())
                if now - int(item.get("last_used") or 0) >= LAST_USED_EVERY:
                    # 2.52.1：写回前重新读取，只改这一个令牌，且仍存在、未被替换时才写；
                    # 原来写回整份旧副本，会把同时被删除的令牌写回来
                    fresh = _tokens(conn)
                    cur = fresh.get(name)
                    if isinstance(cur, dict) and cur.get("sha256") == item.get("sha256"):
                        cur["last_used"] = now
                        mdb.set_meta(conn, META_KEY, json.dumps(fresh, ensure_ascii=False))
                        conn.commit()
                    record["last_used"] = now
                return dict(record, name=name)
    finally:
        conn.close()
    return None


def token_name(authorization):
    record = _authenticate(authorization)
    return record["name"] if record else ""


def list_tokens(tenant_id=None):
    tid = _tenant_id(tenant_id, True)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        out = []
        for name, item in sorted(_tokens(conn).items()):
            if not isinstance(item, dict):
                continue
            owner = _tenant_id(item.get("tenant_id", 0))
            if tid is not None and owner != tid:
                continue
            out.append({"name": name, "created_at": item.get("created_at"),
                        "created_by": item.get("created_by", ""), "last_used": item.get("last_used"),
                        "tenant_id": owner, "sampling": _public_sampling(item.get("sampling"))})
        return out
    finally:
        conn.close()


def create_token(name, by, tenant_id=0):
    tid = _tenant_id(tenant_id)
    name = str(name or "").strip()
    if not re.match(r"^[\w\-一-鿿]{1,32}$", name):
        raise TraceError(400, "令牌名称需为 1–32 个字母、数字、中文或 _ -")
    tok = TOKEN_PREFIX + secrets.token_urlsafe(24)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        ts = _tokens(conn)
        if name in ts:
            raise TraceError(400, "令牌名称已存在")
        ts[name] = {"sha256": hashlib.sha256(tok.encode("utf-8")).hexdigest(),
                    "created_at": int(time.time()), "created_by": by, "enabled": 1, "tenant_id": tid}
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    return tok


def delete_token(name, tenant_id=None):
    tid = _tenant_id(tenant_id, True)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        ts = _tokens(conn)
        item = ts.get(name)
        if not isinstance(item, dict) or (tid is not None and _tenant_id(item.get("tenant_id", 0)) != tid):
            raise TraceError(404, "令牌不存在")
        del ts[name]
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ OTLP 解析
def _attr_value(v):
    if not isinstance(v, dict):
        return v
    for k in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if k in v:
            return v[k]
    if "arrayValue" in v:
        return json.dumps(v["arrayValue"], ensure_ascii=False)
    if "kvlistValue" in v:
        return json.dumps(v["kvlistValue"], ensure_ascii=False)
    return ""


def _attrs(items):
    out = {}
    for a in items or []:
        if isinstance(a, dict) and a.get("key"):
            out[str(a["key"])] = _attr_value(a.get("value"))
    return out


def parse_otlp(doc):
    """OTLP/HTTP JSON → [(trace_id, span_id, parent, service, name, kind, start_us, end_us, status, attrs, resource)]"""
    if not isinstance(doc, dict) or "resourceSpans" not in doc:
        raise TraceError(400, "不是 OTLP/HTTP JSON（需要 resourceSpans）")
    out = []
    for rs in doc.get("resourceSpans") or []:
        resource = _attrs((rs.get("resource") or {}).get("attributes"))
        service = str(resource.get("service.name") or "unknown")
        scopes = rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []
        for ss in scopes:
            for sp in ss.get("spans") or []:
                try:
                    trace_id = str(sp["traceId"]).lower()
                    span_id = str(sp["spanId"]).lower()
                    start = int(sp["startTimeUnixNano"]) // 1000
                    end = int(sp.get("endTimeUnixNano") or sp["startTimeUnixNano"]) // 1000
                except (KeyError, TypeError, ValueError):
                    raise TraceError(400, "span 缺少 traceId / spanId / startTimeUnixNano 或格式不正确")
                if not re.match(r"^[0-9a-f]{16,32}$", trace_id) or not re.match(r"^[0-9a-f]{8,16}$", span_id):
                    raise TraceError(400, "traceId / spanId 必须是十六进制字符串")
                status = int((sp.get("status") or {}).get("code") or 0)
                out.append({"trace_id": trace_id, "span_id": span_id,
                            "parent_id": str(sp.get("parentSpanId") or "").lower(),
                            "service": service, "name": str(sp.get("name") or "")[:200],
                            "kind": int(sp.get("kind") or 0), "start_us": start, "end_us": max(end, start),
                            "status": status, "attrs": _attrs(sp.get("attributes")), "resource": resource})
    if not out:
        raise TraceError(400, "没有任何 span")
    if len(out) > MAX_SPANS:
        raise TraceError(400, "单次最多 %d 个 span（本次 %d）" % (MAX_SPANS, len(out)))
    return out


def _json_body(raw):
    if len(raw) > MAX_BODY:
        raise TraceError(413, "请求体超过 8 MB")
    try:
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TraceError(400, "请求体不是合法 JSON")


def _span_values(span, tenant_id, now):
    return (span["trace_id"], span["span_id"], span["parent_id"], span["service"], span["name"], span["kind"],
            span["start_us"], span["end_us"], span["status"], json.dumps(span["attrs"], ensure_ascii=False),
            json.dumps(span["resource"], ensure_ascii=False), now, tenant_id)


def ingest(raw, authorization):
    record = _authenticate(authorization)
    if not record:
        raise TraceError(401, "需要 Authorization: Bearer <Trace 令牌>")
    doc = _json_body(raw)
    spans = parse_otlp(doc)
    now = int(time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        policy = _public_sampling(record.get("sampling"))
        if policy["mode"] == "keep_all":
            conn.executemany("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts,tenant_id) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             [_span_values(s, record["tenant_id"], now) for s in spans])
            conn.commit()
            return {"accepted": len(spans), "traces": len(set(s["trace_id"] for s in spans))}
        return _ingest_tail(conn, spans, record, policy, now)
    finally:
        conn.close()


# ------------------------------------------------------------------ OTLP Metrics
def _metric_number(point):
    if "asInt" in point:
        value = point.get("asInt")
    elif "asDouble" in point:
        value = point.get("asDouble")
    else:
        raise TraceError(400, "metric data point 缺少 asInt / asDouble")
    if isinstance(value, bool):
        raise TraceError(400, "metric data point 数值无效")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise TraceError(400, "metric data point 数值无效")
    if not math.isfinite(number):
        raise TraceError(400, "metric data point 数值必须有限")
    return number


def _metric_attrs(resource, point):
    merged = dict(resource)
    merged.update(_attrs(point.get("attributes")))
    out = {}
    for key, value in merged.items():
        key = str(key)[:128]
        if isinstance(value, str):
            value = value[:1024]
        out[key] = value
        if len(out) >= MAX_METRIC_ATTRS:
            break
    encoded = json.dumps(out, ensure_ascii=False)
    if len(encoded.encode("utf-8")) > 16384:
        raise TraceError(400, "单个 metric data point 的属性不能超过 16 KB")
    return encoded


def parse_metrics(doc):
    """解析 OTLP gauge / sum data points；未知 metric 类型忽略，至少需有一个有效点。"""
    if not isinstance(doc, dict) or "resourceMetrics" not in doc:
        raise TraceError(400, "不是 OTLP/HTTP Metrics JSON（需要 resourceMetrics）")
    out = []
    fallback_us = int(time.time()) * 1000000
    for rs in doc.get("resourceMetrics") or []:
        resource = _attrs((rs.get("resource") or {}).get("attributes"))
        service = str(resource.get("service.name") or "unknown")[:200]
        scopes = rs.get("scopeMetrics") or rs.get("instrumentationLibraryMetrics") or []
        for ss in scopes:
            for metric in ss.get("metrics") or []:
                kind = "gauge" if "gauge" in metric else ("sum" if "sum" in metric else "")
                if not kind:
                    continue
                name = str(metric.get("name") or "").strip()[:200]
                if not name:
                    raise TraceError(400, "metric 缺少 name")
                unit = str(metric.get("unit") or "")[:64]
                for point in (metric.get(kind) or {}).get("dataPoints") or []:
                    value = _metric_number(point)
                    nano = point.get("timeUnixNano") or point.get("startTimeUnixNano")
                    try:
                        time_us = int(nano) // 1000 if nano is not None else fallback_us
                    except (TypeError, ValueError):
                        raise TraceError(400, "metric timeUnixNano 格式不正确")
                    if time_us < 0:
                        raise TraceError(400, "metric timeUnixNano 不能为负数")
                    out.append({"service": service, "name": name, "unit": unit, "type": kind,
                                "time_us": time_us, "value": value, "attrs": _metric_attrs(resource, point)})
                    if len(out) > MAX_METRIC_POINTS:
                        raise TraceError(400, "单次最多 %d 个 metric data points" % MAX_METRIC_POINTS)
    if not out:
        raise TraceError(400, "没有 gauge / sum metric data points")
    return out


def ingest_metrics(raw, authorization):
    record = _authenticate(authorization)
    if not record:
        raise TraceError(401, "需要 Authorization: Bearer <Trace 令牌>")
    points = parse_metrics(_json_body(raw))
    now = int(time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        conn.executemany("INSERT INTO metric_points(service,name,unit,type,time_us,value,attrs,tenant_id,ts) "
                         "VALUES(?,?,?,?,?,?,?,?,?)",
                         [(p["service"], p["name"], p["unit"], p["type"], p["time_us"], p["value"],
                           p["attrs"], record["tenant_id"], now) for p in points])
        conn.commit()
    finally:
        conn.close()
    return {"accepted": len(points), "metrics": len(set((p["service"], p["name"], p["unit"], p["type"]) for p in points)),
            "services": len(set(p["service"] for p in points))}


def metric_overview(hours=24, service="", tenant_id=None):
    tid = _tenant_id(tenant_id, True)
    since, h = _window(hours)
    service = str(service or "")
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tid)
        rows = conn.execute("SELECT service,name,unit,type,time_us,value,attrs FROM metric_points "
                            "WHERE time_us>=?" + condition + " ORDER BY time_us DESC LIMIT ?",
                            [since] + args + [MAX_METRIC_SCAN + 1]).fetchall()
    finally:
        conn.close()
    truncated = len(rows) > MAX_METRIC_SCAN
    rows = list(reversed(rows[:MAX_METRIC_SCAN]))
    available = sorted(set(r["service"] for r in rows))
    grouped = {}
    for row in rows:
        if service and row["service"] != service:
            continue
        key = (row["service"], row["name"], row["unit"], row["type"])
        item = grouped.setdefault(key, {"service": row["service"], "name": row["name"], "unit": row["unit"],
                                       "type": row["type"], "values": [], "latest": row["value"],
                                       "latest_time_us": row["time_us"], "attrs": row["attrs"]})
        item["values"].append(float(row["value"]))
        if row["time_us"] >= item["latest_time_us"]:
            item["latest"], item["latest_time_us"] = float(row["value"]), row["time_us"]
            item["attrs"] = row["attrs"]
    services = {}
    flat = []
    for key in sorted(grouped):
        item = grouped[key]
        values = item.pop("values")
        item.update({"value": item["latest"], "count": len(values), "avg": round(sum(values) / len(values), 6),
                     "min": min(values), "max": max(values)})
        try:
            item["attrs"] = json.loads(item["attrs"] or "{}")
        except ValueError:
            item["attrs"] = {}
        flat.append(item)
        services.setdefault(item["service"], {"service": item["service"], "metrics": []})["metrics"].append(item)
    return {"hours": h, "services": [services[k] for k in sorted(services)], "metrics": flat,
            "service_options": available, "points": sum(i["count"] for i in flat),
            "scanned": len(rows), "scan_limit": MAX_METRIC_SCAN, "truncated": truncated}


# ------------------------------------------------------------------ 查询
def _window(hours):
    try:
        h = min(24 * 7, max(1, int(hours or 24)))
    except (TypeError, ValueError):
        h = 24
    return (int(time.time()) - h * 3600) * 1000000, h


def _duration_stats(durations):
    if not durations:
        return {"avg_ms": 0, "p50_ms": 0, "p95_ms": 0, "p99_ms": 0, "max_ms": 0}
    values = sorted(max(0, int(d)) for d in durations)

    def percentile(num, den):
        # nearest-rank：排名从 1 开始，避免小样本的 P50 直接变成最大值。
        index = (len(values) * num + den - 1) // den - 1
        return values[min(len(values) - 1, max(0, index))]

    return {"avg_ms": round(sum(values) / float(len(values)) / 1000.0, 2),
            "p50_ms": round(percentile(50, 100) / 1000.0, 2),
            "p95_ms": round(percentile(95, 100) / 1000.0, 2),
            "p99_ms": round(percentile(99, 100) / 1000.0, 2),
            "max_ms": round(values[-1] / 1000.0, 2)}


def overview(hours=24, service="", tenant_id=None):
    """从同一批 span 计算服务 RED、操作分解和跨服务依赖，并附带 OTLP 指标总览。

    入口请求是无父级、父级不在当前窗口，或父级属于另一服务的 span；同服务内部子 span
    只进入操作统计，不重复计为请求。单窗口最多扫描最近 MAX_SCAN 个 span，超出会明确标记。
    """
    tenant = _tenant_id(tenant_id, True)
    since, h = _window(hours)
    service = str(service or "")
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tenant)
        rows = conn.execute("SELECT trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status "
                            "FROM spans WHERE start_us>=?" + condition + " ORDER BY start_us DESC LIMIT ?",
                            [since] + args + [MAX_SCAN + 1]).fetchall()
    finally:
        conn.close()
    truncated = len(rows) > MAX_SCAN
    rows = rows[:MAX_SCAN]
    available = sorted(set(r["service"] for r in rows))
    parents = {(r["trace_id"], r["span_id"]): r for r in rows}
    svc, ops, edges = {}, {}, {}
    for r in rows:
        parent = parents.get((r["trace_id"], r["parent_id"])) if r["parent_id"] else None
        if parent is not None and parent["service"] != r["service"]:
            if not service or service in (parent["service"], r["service"]):
                key = (parent["service"], r["service"])
                edge = edges.setdefault(key, {"calls": 0, "errors": 0, "durations": []})
                edge["calls"] += 1
                edge["errors"] += 1 if r["status"] == 2 else 0
                edge["durations"].append(r["end_us"] - r["start_us"])
        if service and r["service"] != service:
            continue
        s = svc.setdefault(r["service"], {"spans": 0, "errors": 0, "requests": 0, "request_errors": 0,
                                          "last_ts": 0, "durations": []})
        s["spans"] += 1
        s["errors"] += 1 if r["status"] == 2 else 0
        s["last_ts"] = max(s["last_ts"], r["start_us"])
        if not r["parent_id"] or parent is None or parent["service"] != r["service"]:
            s["requests"] += 1
            s["request_errors"] += 1 if r["status"] == 2 else 0
            s["durations"].append(r["end_us"] - r["start_us"])
        op = ops.setdefault((r["service"], r["name"]), {"count": 0, "errors": 0, "durations": []})
        op["count"] += 1
        op["errors"] += 1 if r["status"] == 2 else 0
        op["durations"].append(r["end_us"] - r["start_us"])

    service_rows = []
    for name, item in svc.items():
        durations = item.pop("durations")
        row = {"service": name, "hours": h}
        row.update(item)
        row.update(_duration_stats(durations))
        row["error_rate"] = round(item["request_errors"] * 100.0 / item["requests"], 2) if item["requests"] else 0
        row["rpm"] = round(item["requests"] / float(h * 60), 2)
        service_rows.append(row)
    service_rows.sort(key=lambda x: (-x["requests"], -x["spans"], x["service"]))

    operation_rows = []
    for (svc_name, op_name), item in ops.items():
        durations = item.pop("durations")
        row = {"service": svc_name, "name": op_name, "count": item["count"], "errors": item["errors"]}
        row.update(_duration_stats(durations))
        row["error_rate"] = round(item["errors"] * 100.0 / item["count"], 2) if item["count"] else 0
        operation_rows.append(row)
    operation_rows.sort(key=lambda x: (-x["p95_ms"], -x["count"], x["service"], x["name"]))

    edge_rows = []
    for (source, target), item in edges.items():
        row = {"source": source, "target": target, "calls": item["calls"], "errors": item["errors"]}
        row.update(_duration_stats(item["durations"]))
        row["error_rate"] = round(item["errors"] * 100.0 / item["calls"], 2) if item["calls"] else 0
        edge_rows.append(row)
    edge_rows.sort(key=lambda x: (-x["calls"], x["source"], x["target"]))
    topology_truncated = len(edge_rows) > 100
    edge_rows = edge_rows[:100]
    nodes = sorted(set(e["source"] for e in edge_rows) | set(e["target"] for e in edge_rows))
    return {"hours": h, "services": service_rows, "service_options": available,
            "operations": operation_rows[:50], "operation_count": len(operation_rows),
            "topology": {"nodes": nodes, "edges": edge_rows, "truncated": topology_truncated},
            "metrics": metric_overview(h, service, tenant), "scanned": len(rows),
            "scan_limit": MAX_SCAN, "truncated": truncated}


def services(hours=24, tenant_id=None):
    return overview(hours, tenant_id=tenant_id)["services"]


def list_traces(service="", hours=24, limit=50, error_only=False, tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    since, _ = _window(hours)
    try:
        limit = min(200, max(1, int(limit or 50)))
    except (TypeError, ValueError):
        limit = 50
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        where, args = "start_us>=?", [since]
        condition, tenant_args = _tenant_condition(tenant)
        where += condition
        args += tenant_args
        if service:
            where += " AND service=?"
            args.append(service)
        if error_only:
            where += " AND status=2"
        ids = [r[0] for r in conn.execute(
            "SELECT trace_id FROM spans WHERE %s GROUP BY trace_id ORDER BY MAX(start_us) DESC LIMIT ?" % where,
            args + [limit * 4])]
        out = []
        for trace_id in ids:
            rows = conn.execute("SELECT span_id,parent_id,service,name,start_us,end_us,status FROM spans "
                                "WHERE trace_id=?" + condition + " ORDER BY start_us", [trace_id] + tenant_args).fetchall()
            if not rows:
                continue
            root = next((r for r in rows if not r["parent_id"]), rows[0])
            errs = sum(1 for r in rows if r["status"] == 2)
            if error_only and not errs:
                continue
            out.append({"trace_id": trace_id, "root": root["name"], "service": root["service"],
                        "start_us": root["start_us"], "duration_ms": round((max(r["end_us"] for r in rows) -
                                                                            root["start_us"]) / 1000.0, 1),
                        "spans": len(rows), "errors": errs,
                        "services": sorted(set(r["service"] for r in rows))})
            if len(out) >= limit:
                break
        return out
    finally:
        conn.close()


def trace_detail(trace_id, tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    if not re.match(r"^[0-9a-fA-F]{16,32}$", str(trace_id or "")):
        raise TraceError(400, "trace_id 格式不正确")
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tenant)
        rows = conn.execute("SELECT * FROM spans WHERE trace_id=?" + condition + " ORDER BY start_us, span_id",
                            [trace_id] + args).fetchall()
        if not rows:
            raise TraceError(404, "调用链不存在或已过期")
        base = min(r["start_us"] for r in rows)
        out, depth = [], {}
        by_id = {}
        for r in rows:
            by_id.setdefault(r["span_id"], r)

        def level(r, _seen=None):
            """2.52.1：非递归计算层级（原递归在超长调用链上可能超出栈深，且逐个线性查找父级）。
            语义不变：根 0；父级不在本链中为 1；父子成环处为 1；其余为父级 + 1。"""
            chain, cur, seen = [], r, set()
            while True:
                sid = cur["span_id"]
                if sid in depth:
                    d = depth[sid]
                    break
                if not cur["parent_id"]:
                    d = depth[sid] = 0
                    break
                parent = by_id.get(cur["parent_id"])
                if parent is None or parent["span_id"] in seen or parent["span_id"] == sid:
                    d = depth[sid] = 1
                    break
                seen.add(sid)
                chain.append(cur)
                cur = parent
            for x in reversed(chain):
                d += 1
                depth[x["span_id"]] = d
            return depth[r["span_id"]]

        for r in rows:
            out.append({"span_id": r["span_id"], "parent_id": r["parent_id"], "service": r["service"],
                        "name": r["name"], "kind": r["kind"], "status": r["status"],
                        "offset_ms": round((r["start_us"] - base) / 1000.0, 2),
                        "duration_ms": round(max(0, r["end_us"] - r["start_us"]) / 1000.0, 2),
                        "depth": level(r), "attrs": json.loads(r["attrs"] or "{}"),
                        "resource": json.loads(r["resource"] or "{}")})
        return {"trace_id": trace_id, "spans": out, "total_ms": round((max(r["end_us"] for r in rows) - base) / 1000.0, 2),
                "errors": sum(1 for r in rows if r["status"] == 2)}
    finally:
        conn.close()


def errors(hours=24, service="", tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    since, _ = _window(hours)
    where, args = "status=2 AND start_us>=?", [since]
    condition, tenant_args = _tenant_condition(tenant)
    where += condition
    args += tenant_args
    if service:
        where += " AND service=?"
        args.append(service)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        rows = conn.execute("SELECT service, name, COUNT(*), MAX(start_us) FROM spans WHERE %s "
                            "GROUP BY service, name ORDER BY 3 DESC LIMIT 100" % where, args).fetchall()
        out = []
        for svc, name, n, last in rows:
            sample = conn.execute("SELECT trace_id FROM spans WHERE service=? AND name=? AND status=2 AND start_us>=?" +
                                  condition + " ORDER BY start_us DESC LIMIT 1",
                                  [svc, name, since] + tenant_args).fetchone()
            out.append({"service": svc, "name": name, "count": n, "last_us": last,
                        "trace_id": sample[0] if sample else ""})
        return out
    finally:
        conn.close()


def prune(days=None):
    """同时清理 span、metric、pending 和采样决策；返回值保持为删除的 span 行数。"""
    try:
        d = int(days or os_env_days())
    except (TypeError, ValueError):
        d = 7
    cutoff = int(time.time()) - d * 86400
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        n = conn.execute("DELETE FROM spans WHERE ts<?", (cutoff,)).rowcount
        conn.execute("DELETE FROM metric_points WHERE ts<?", (cutoff,))
        conn.execute("DELETE FROM pending_spans WHERE ts<?", (cutoff,))
        conn.execute("DELETE FROM sampling_decisions WHERE decided_at<?", (cutoff,))
        conn.commit()
        return n
    finally:
        conn.close()


def os_env_days():
    import os
    return os.environ.get("MONITOR_TRACE_DAYS") or 7


def stats(tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tenant)
        spans = conn.execute("SELECT COUNT(*) FROM spans WHERE 1=1" + condition, args).fetchone()[0]
        metrics = conn.execute("SELECT COUNT(*) FROM metric_points WHERE 1=1" + condition, args).fetchone()[0]
        pending = conn.execute("SELECT COUNT(*) FROM pending_spans WHERE 1=1" + condition, args).fetchone()[0]
        dropped = conn.execute("SELECT COALESCE(SUM(span_count),0) FROM sampling_decisions "
                               "WHERE decision='drop'" + condition, args).fetchone()[0]
        return {"spans": spans, "metrics": metrics, "metric_points": metrics, "pending_spans": pending,
                "sampling_dropped": int(dropped), "retention_days": int(os_env_days())}
    finally:
        conn.close()


# ------------------------------------------------------------------ Trace 告警规则
def _rule_dict(row):
    if not row:
        return None
    out = dict(row)
    out["enabled"] = bool(out.get("enabled", 1))
    out["tenant_id"] = int(out.get("tenant_id") or 0)
    return out


def list_rules(tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tenant, " WHERE ")
        return [_rule_dict(r) for r in conn.execute("SELECT * FROM trace_rules" + condition + " ORDER BY id", args)]
    finally:
        conn.close()


def _rule_input(data, current, owner):
    if not isinstance(data, dict):
        raise TraceError(400, "告警规则格式无效")
    cur = current or {"name": "", "service": "", "metric": "error_count", "threshold": 1,
                      "window_sec": 300, "cooldown_sec": 300, "enabled": 1}
    name = str(data.get("name", cur["name"]) or "").strip()
    if not 1 <= len(name) <= 100:
        raise TraceError(400, "规则名称需为 1–100 个字符")
    service = str(data.get("service", cur["service"]) or "").strip()
    if len(service) > 200:
        raise TraceError(400, "服务名最长 200 个字符")
    metric = str(data.get("metric", cur["metric"]) or "")
    if metric not in RULE_METRICS:
        raise TraceError(400, "规则指标必须是 %s" % " / ".join(RULE_METRICS))
    try:
        threshold = float(data.get("threshold", cur["threshold"]))
        if not math.isfinite(threshold) or threshold < 0:
            raise ValueError()
        window = int(data.get("window_sec", cur["window_sec"]))
        cooldown = int(data.get("cooldown_sec", cur["cooldown_sec"]))
    except (TypeError, ValueError):
        raise TraceError(400, "阈值、统计窗口或冷却时间无效")
    if not 1 <= window <= 86400 or not 0 <= cooldown <= 86400:
        raise TraceError(400, "统计窗口为 1–86400 秒，冷却时间为 0–86400 秒")
    enabled = 1 if data.get("enabled", cur["enabled"]) in (True, 1, "1", "true", "on") else 0
    return {"name": name, "service": service, "metric": metric, "threshold": threshold,
            "window_sec": window, "cooldown_sec": cooldown, "enabled": enabled, "tenant_id": owner}


def save_rule(data, rule_id=None, tenant_id=None):
    """新建或更新规则。data.id 与第二个参数均可指定更新对象，租户内更新按 404 隐藏越权对象。"""
    tenant = _tenant_id(tenant_id, True)
    if rule_id is None and isinstance(data, dict) and data.get("id") not in (None, ""):
        rule_id = data.get("id")
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        current = None
        if rule_id not in (None, ""):
            try:
                rid = int(rule_id)
            except (TypeError, ValueError):
                raise TraceError(400, "规则 ID 无效")
            condition, args = _tenant_condition(tenant)
            current = conn.execute("SELECT * FROM trace_rules WHERE id=?" + condition, [rid] + args).fetchone()
            if not current:
                raise TraceError(404, "告警规则不存在")
            current = _rule_dict(current)
        if tenant is not None:
            owner = tenant
            if "tenant_id" in data and _tenant_id(data.get("tenant_id")) != owner:
                raise TraceError(403, "只能管理本租户的告警规则")
        elif current:
            owner = current["tenant_id"]
        else:
            owner = _tenant_id(data.get("tenant_id", 0))
        if current and owner != current["tenant_id"]:
            raise TraceError(400, "规则创建后不能变更租户")
        cleaned = _rule_input(data, current, owner)
        now = int(time.time())
        if current:
            conn.execute("UPDATE trace_rules SET name=?,service=?,metric=?,threshold=?,window_sec=?,cooldown_sec=?,"
                         "enabled=?,updated_at=? WHERE id=?",
                         (cleaned["name"], cleaned["service"], cleaned["metric"], cleaned["threshold"],
                          cleaned["window_sec"], cleaned["cooldown_sec"], cleaned["enabled"], now, current["id"]))
            rid = current["id"]
            if cleaned["metric"] != current["metric"]:
                conn.execute("DELETE FROM alert_state WHERE server_id=?", ("trace:%d" % rid,))
        else:
            if conn.execute("SELECT COUNT(*) FROM trace_rules WHERE tenant_id=?", (owner,)).fetchone()[0] >= MAX_RULES:
                raise TraceError(400, "该租户告警规则数量已达上限")
            cur = conn.execute("INSERT INTO trace_rules(name,service,metric,threshold,window_sec,cooldown_sec,enabled,"
                               "tenant_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (cleaned["name"], cleaned["service"], cleaned["metric"], cleaned["threshold"],
                                cleaned["window_sec"], cleaned["cooldown_sec"], cleaned["enabled"], owner, now, now))
            rid = cur.lastrowid
        conn.commit()
        return _rule_dict(conn.execute("SELECT * FROM trace_rules WHERE id=?", (rid,)).fetchone())
    finally:
        conn.close()


def delete_rule(rule_id, tenant_id=None):
    tenant = _tenant_id(tenant_id, True)
    try:
        rid = int(rule_id)
    except (TypeError, ValueError):
        raise TraceError(400, "规则 ID 无效")
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        condition, args = _tenant_condition(tenant)
        row = conn.execute("SELECT id FROM trace_rules WHERE id=?" + condition, [rid] + args).fetchone()
        if not row:
            raise TraceError(404, "告警规则不存在")
        conn.execute("DELETE FROM trace_rules WHERE id=?", (rid,))
        conn.execute("DELETE FROM alert_state WHERE server_id=?", ("trace:%d" % rid,))
        conn.commit()
        return 1
    finally:
        conn.close()


def _rule_value(conn, rule, now):
    where, args = "start_us>=? AND start_us<=?", [(now - rule["window_sec"]) * 1000000, now * 1000000]
    condition, tenant_args = _tenant_condition(rule["tenant_id"])
    where += condition
    args += tenant_args
    if rule["service"]:
        where += " AND service=?"
        args.append(rule["service"])
    # 2.52.1：计数用 SQL 聚合；百分位只取窗口内最近 MAX_SCAN 条（原来把整个窗口的 span 全部读进内存）
    agg = conn.execute("SELECT COUNT(*), COALESCE(SUM(CASE WHEN status=2 THEN 1 ELSE 0 END),0) FROM spans WHERE " + where,
                       args).fetchone()
    total, errors_count = int(agg[0] or 0), int(agg[1] or 0)
    if rule["metric"] == "error_count":
        value = errors_count
    elif rule["metric"] == "error_rate":
        value = round(errors_count * 100.0 / total, 2) if total else 0
    else:
        rows = conn.execute("SELECT end_us-start_us AS duration FROM spans WHERE " + where +
                            " ORDER BY start_us DESC LIMIT ?", args + [MAX_SCAN]).fetchall()
        value = _duration_stats([r["duration"] for r in rows])[rule["metric"]]
    return float(value), total


def _rule_message(rule, value):
    unit = "%" if rule["metric"] == "error_rate" else ("ms" if rule["metric"].startswith("p9") else "次")
    return "%s｜服务 %s｜%s=%g%s，阈值 %g%s" % (rule["name"], rule["service"] or "全部", rule["metric"],
                                               value, unit, rule["threshold"], unit)


def run_rules(now=None):
    """评估真实 span 聚合，写共享 alert_state / alert_events，并复用现有租户通知路由。"""
    now = int(now or time.time())
    events, servers = [], {}
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        import alerts
        _, ncfg = alerts.load_settings(conn)
        rules = [_rule_dict(r) for r in conn.execute("SELECT * FROM trace_rules ORDER BY id")]
        for rule in rules:
            target = "trace:%d" % rule["id"]
            key = rule["metric"]
            servers[target] = {"id": target, "name": "Trace " + rule["name"], "tenant_id": rule["tenant_id"]}
            state = conn.execute("SELECT * FROM alert_state WHERE server_id=? AND key=?", (target, key)).fetchone()
            value, samples = _rule_value(conn, rule, now) if rule["enabled"] else (0, 0)
            firing = bool(rule["enabled"] and samples and value >= rule["threshold"])
            if firing:
                message = _rule_message(rule, value)
                due = not state or not rule["cooldown_sec"] or now - int(state["last_notified"] or 0) >= rule["cooldown_sec"]
                if not state:
                    conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?,?,?,?,?)",
                                 (target, key, "crit", message, now, now))
                    kind = "fire"
                else:
                    conn.execute("UPDATE alert_state SET level='crit',message=?,last_notified=? WHERE server_id=? AND key=?",
                                 (message, now if due else state["last_notified"], target, key))
                    kind = "repeat"
                if due:
                    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,tenant_id) "
                                 "VALUES(?,?,?,?,?,?,0,?)", (now, target, key, "crit", "fire", message, rule["tenant_id"]))
                    events.append((kind, target, {"key": key, "lv": "crit", "t": message, "since": state["since"] if state else now}))
            elif state:
                conn.execute("DELETE FROM alert_state WHERE server_id=? AND key=?", (target, key))
                conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,tenant_id) "
                             "VALUES(?,?,?,?,?,?,0,?)", (now, target, key, state["level"], "resolve", state["message"], rule["tenant_id"]))
                events.append(("resolve", target, {"key": key, "lv": "ok", "t": state["message"], "since": state["since"]}))
        conn.commit()
    finally:
        conn.close()
    if events and ncfg["enabled"]:
        delivery = [e for e in events if (e[0] == "resolve" and ncfg["recovery"]) or
                    (e[0] != "resolve" and "crit" in set(ncfg["levels"]))]
        if delivery:
            alerts.send_event_batch(ncfg, delivery, servers, now)
    return events


# ------------------------------------------------------------------ Tail sampling
def _clean_sampling(policy):
    if policy is None or policy == "keep_all" or (isinstance(policy, dict) and policy.get("enabled") is False):
        return {"mode": "keep_all"}
    if isinstance(policy, str):
        policy = {"mode": policy}
    if not isinstance(policy, dict):
        raise TraceError(400, "采样策略格式无效")
    mode = str(policy.get("mode", policy.get("type", "keep_all")) or "keep_all").lower()
    if mode == "keep_all":
        return {"mode": "keep_all"}
    if mode != "tail":
        raise TraceError(400, "采样策略只支持 keep_all / tail")
    try:
        wait = int(policy.get("wait_sec", policy.get("window_sec", 10)))
        slow_ms = float(policy.get("slow_ms", policy.get("slow_threshold_ms", policy.get("threshold_ms", 0))) or 0)
        ratio = float(policy.get("ratio", policy.get("sample_rate", 1)))
    except (TypeError, ValueError):
        raise TraceError(400, "采样等待窗口、慢 Trace 阈值或比例无效")
    if not 0 <= wait <= 3600:
        raise TraceError(400, "采样等待窗口为 0–3600 秒")
    if not math.isfinite(slow_ms) or not 0 <= slow_ms <= 86400000:
        raise TraceError(400, "慢 Trace 阈值无效")
    if not math.isfinite(ratio) or not 0 <= ratio <= 1:
        raise TraceError(400, "采样比例必须在 0–1 之间")
    keep_errors = policy.get("keep_errors", True) in (True, 1, "1", "true", "on")
    return {"mode": "tail", "wait_sec": wait, "keep_errors": keep_errors, "slow_ms": slow_ms, "ratio": ratio}


def _public_sampling(policy):
    if isinstance(policy, str) and policy.lstrip().startswith("{"):
        try:
            policy = json.loads(policy)
        except ValueError:
            pass
    try:
        return _clean_sampling(policy)
    except TraceError:
        return {"mode": "keep_all"}


def configure_sampling(name, tenant_id, policy):
    tenant = _tenant_id(tenant_id, True)
    cleaned = _clean_sampling(policy)
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        ts = _tokens(conn)
        item = ts.get(name)
        if not isinstance(item, dict) or (tenant is not None and _tenant_id(item.get("tenant_id", 0)) != tenant):
            raise TraceError(404, "令牌不存在")
        item = dict(item, sampling=cleaned, tenant_id=_tenant_id(item.get("tenant_id", 0)))
        ts[name] = item
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
        return cleaned
    finally:
        conn.close()


def _record_decision(conn, token_name, tenant_id, trace_id, decision, reason, span_count, now):
    conn.execute("INSERT INTO sampling_decisions(token_name,tenant_id,trace_id,decision,reason,span_count,decided_at) "
                 "VALUES(?,?,?,?,?,?,?)", (token_name, tenant_id, trace_id, decision, reason, span_count, now))


def _ingest_tail(conn, spans, record, policy, now):
    """等待完整 Trace 后决策；容量按 Trace 为单位降级丢弃，绝不阻塞或反压采集请求。"""
    tenant, token_name = record["tenant_id"], record["name"]
    groups = {}
    for span in spans:
        groups.setdefault(span["trace_id"], []).append(span)
    room = max(0, int(MAX_PENDING_SPANS) - conn.execute("SELECT COUNT(*) FROM pending_spans").fetchone()[0])
    accepted = pending = dropped = dropped_pending = 0
    encoded_policy = json.dumps(policy, ensure_ascii=False)
    for trace_id, items in groups.items():
        previous = conn.execute("SELECT id,decision FROM sampling_decisions WHERE tenant_id=? AND token_name=? AND trace_id=? "
                                "ORDER BY id DESC LIMIT 1", (tenant, token_name, trace_id)).fetchone()
        if previous and previous["decision"] == "keep":
            conn.executemany("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts,tenant_id) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", [_span_values(s, tenant, now) for s in items])
            accepted += len(items)
            continue
        if previous and previous["decision"] == "drop":
            conn.execute("UPDATE sampling_decisions SET span_count=span_count+?,decided_at=? WHERE id=?",
                         (len(items), now, previous["id"]))
            dropped += len(items)
            continue
        old = conn.execute("SELECT COUNT(*) FROM pending_spans WHERE tenant_id=? AND token_name=? AND trace_id=?",
                           (tenant, token_name, trace_id)).fetchone()[0]
        if len(items) > room:
            if old:
                conn.execute("DELETE FROM pending_spans WHERE tenant_id=? AND token_name=? AND trace_id=?",
                             (tenant, token_name, trace_id))
            _record_decision(conn, token_name, tenant, trace_id, "drop", "limit", len(items) + old, now)
            dropped += len(items)
            dropped_pending += old
            room += old
            continue
        conn.executemany("INSERT INTO pending_spans(token_name,tenant_id,trace_id,span_id,parent_id,service,name,kind,"
                         "start_us,end_us,status,attrs,resource,first_ts,ts,policy) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         [(token_name, tenant, s["trace_id"], s["span_id"], s["parent_id"], s["service"], s["name"], s["kind"],
                           s["start_us"], s["end_us"], s["status"], json.dumps(s["attrs"], ensure_ascii=False),
                           json.dumps(s["resource"], ensure_ascii=False), now, now, encoded_policy) for s in items])
        accepted += len(items)
        pending += len(items)
        room -= len(items)
    conn.commit()
    return {"accepted": accepted, "traces": len(groups), "pending": pending, "dropped": dropped,
            "dropped_pending": dropped_pending}


def _ratio_keep(trace_id, ratio):
    if ratio >= 1:
        return True
    if ratio <= 0:
        return False
    number = int(hashlib.sha256(str(trace_id).lower().encode("ascii")).hexdigest()[:16], 16)
    return number / float(1 << 64) < ratio


def flush_sampling(now=None):
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        # 2.52.1：先按 Trace 汇总判断是否到期，只读取到期 Trace 的 span（原来每 5 秒读出全部待决策 span）
        heads = conn.execute("SELECT tenant_id, token_name, trace_id, MIN(first_ts) AS first_ts, MIN(policy) AS policy "
                             "FROM pending_spans GROUP BY tenant_id, token_name, trace_id ORDER BY 4").fetchall()
        kept = dropped = kept_spans = dropped_spans = 0
        for h in heads:
            tenant, token_name, trace_id = h["tenant_id"], h["token_name"], h["trace_id"]
            policy = _public_sampling(h["policy"])
            if policy["mode"] == "tail" and int(h["first_ts"]) + policy["wait_sec"] > now:
                continue
            items = conn.execute("SELECT * FROM pending_spans WHERE tenant_id=? AND token_name=? AND trace_id=? "
                                 "ORDER BY first_ts, id", (tenant, token_name, trace_id)).fetchall()
            if not items:
                continue
            keep = policy["mode"] == "keep_all"
            reason = "keep_all" if keep else ""
            if not keep and policy["keep_errors"] and any(r["status"] == 2 for r in items):
                keep, reason = True, "error"
            duration_ms = (max(r["end_us"] for r in items) - min(r["start_us"] for r in items)) / 1000.0
            if not keep and policy["slow_ms"] and duration_ms >= policy["slow_ms"]:
                keep, reason = True, "slow"
            if not keep and _ratio_keep(trace_id, policy["ratio"]):
                keep, reason = True, "ratio"
            if keep:
                conn.executemany("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts,tenant_id) "
                                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                 [(r["trace_id"], r["span_id"], r["parent_id"], r["service"], r["name"], r["kind"],
                                   r["start_us"], r["end_us"], r["status"], r["attrs"], r["resource"], r["ts"], tenant) for r in items])
                kept += 1
                kept_spans += len(items)
            else:
                dropped += 1
                dropped_spans += len(items)
                reason = "ratio"
            _record_decision(conn, token_name, tenant, trace_id, "keep" if keep else "drop", reason, len(items), now)
            conn.execute("DELETE FROM pending_spans WHERE tenant_id=? AND token_name=? AND trace_id=?",
                         (tenant, token_name, trace_id))
        remaining = conn.execute("SELECT COUNT(*) FROM pending_spans").fetchone()[0]
        conn.commit()
        return {"kept": kept, "dropped": dropped, "kept_spans": kept_spans, "dropped_spans": dropped_spans,
                "pending_spans": remaining}
    finally:
        conn.close()
