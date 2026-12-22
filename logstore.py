#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.34 结构化日志接入与关键字告警（可观测信号补齐的第一期）。

为什么单独做一层
  指标回答"资源够不够"，日志回答"到底报了什么错"。两者存储与查询路径不同：日志按时间顺序写入、
  按关键词检索、条数可能比指标高几个数量级，塞进 snapshots 会拖慢采集链路。所以这里用独立表
  log_events，只保留最近 N 天，写入与查询都不影响现有监控。

边界（写清楚，避免被当成通用日志平台）
  * 只接收结构化事件：ts / source / level / message / attrs，attrs 只保留白名单键；
  * 不承诺全文检索性能：关键词走 LIKE + 时间范围 + 来源过滤，命中量大时按时间截断；
  * source 若对应监控对象（服务器 ID、site:<id>，可用 "web1/nginx" 形式带应用后缀），
    按分组可见性隔离；其余自由来源只有管理员可见；
  * 入库前统一脱敏（密码、令牌、Bearer、URL 里的凭据、私钥），审计与查询结果里不会出现明文。

表
  log_events(id, ts, source, owner, level, message, attrs, fingerprint)
  log_rules(id, name, source, level, keyword, window_sec, threshold, enabled, note, last_fire, fires, created_at)
  设置存 meta.log_settings：enabled / retention_days / max_rows / max_batch / max_message

Python 3.6+，仅标准库。
"""
import hashlib
import json
import re
import time

import monitor_db as mdb

LEVELS = ("debug", "info", "warn", "error", "crit")
LEVEL_LABEL = {"debug": "调试", "info": "信息", "warn": "警告", "error": "错误", "crit": "严重"}
LEVEL_ALIAS = {"debug": "debug", "trace": "debug", "verbose": "debug",
               "info": "info", "information": "info", "notice": "info",
               "warn": "warn", "warning": "warn",
               "error": "error", "err": "error", "exception": "error",
               "crit": "crit", "critical": "crit", "fatal": "crit", "alert": "crit",
               "emerg": "crit", "emergency": "crit", "panic": "crit"}
ATTR_KEYS = ("app", "service", "container", "unit", "host", "pid", "ip", "user", "method", "path", "url",
             "status", "code", "duration_ms", "bytes", "count", "version", "env", "region", "trace", "span",
             "request", "tenant", "trace_id", "traceId", "span_id", "spanId")
MAX_ATTRS = 12
MAX_ATTR_LEN = 200
MAX_SOURCE = 64
MAX_BYTES = 2 * 1024 * 1024          # 单次上报请求体上限（webapp 读取时使用，支持 gzip）
MAX_RULES = 100
RETENTION_MIN, RETENTION_MAX = 1, 90
ROWS_MIN, ROWS_MAX = 10000, 2000000
BATCH_MIN, BATCH_MAX = 10, 5000
MSG_MIN, MSG_MAX = 200, 8192
WINDOW_MIN, WINDOW_MAX = 60, 86400
THRESHOLD_MIN, THRESHOLD_MAX = 1, 100000
SEARCH_MAX = 500
TRIM_INTERVAL = 60
MAX_TARGETS = 100
MAX_TARGETS_PER_SERVER = 20
TARGET_LINES_MIN, TARGET_LINES_MAX = 1, 2000
MAX_TARGET_PATH = 512
MAX_TARGET_PATTERN = 200
CORRELATE_SPANS_MAX = 500

DEFAULTS = {"enabled": True, "retention_days": 7, "max_rows": 200000, "max_batch": 1000, "max_message": 2048}

_SOURCE_RE = re.compile(u"^[^\\x00-\\x1f\\x7f<>\"'`]{1,%d}$" % MAX_SOURCE)
_CTRL_RE = re.compile(u"[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]")
# 脱敏规则：顺序有意义（先处理令牌与 Bearer，再处理 key=value，最后处理 URL 里的凭据）
_SECRETS = (
    (re.compile(r"\bsmk_[0-9a-f]{12}_[A-Za-z0-9_-]{20,}"), "smk_***"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*"), "Bearer ***"),
    (re.compile(r"(?i)(^|[^A-Za-z0-9])(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|"
                r"private[_-]?key|authorization|session[_-]?key)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2\3***"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]{1,64}:[^/\s@]{1,128}@"), r"\1***@"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"), "*** 私钥已隐藏 ***"),
)


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS log_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, source TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '', level TEXT NOT NULL DEFAULT 'info', message TEXT NOT NULL DEFAULT '',
        attrs TEXT NOT NULL DEFAULT '{}', fingerprint TEXT NOT NULL DEFAULT '',
        trace_id TEXT NOT NULL DEFAULT '', span_id TEXT NOT NULL DEFAULT '')""")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(log_events)").fetchall()}
    for col in ("trace_id", "span_id"):
        if col not in cols:
            conn.execute("ALTER TABLE log_events ADD COLUMN %s TEXT NOT NULL DEFAULT ''" % col)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_ts ON log_events(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_source ON log_events(source)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_owner ON log_events(owner, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_trace ON log_events(trace_id, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_span ON log_events(span_id, ts)")
    conn.execute("""CREATE TABLE IF NOT EXISTS log_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL, name TEXT NOT NULL,
        kind TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', container TEXT NOT NULL DEFAULT '',
        include TEXT NOT NULL DEFAULT '', exclude TEXT NOT NULL DEFAULT '',
        max_lines INTEGER NOT NULL DEFAULT 200, enabled INTEGER NOT NULL DEFAULT 1,
        created INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_targets_server ON log_targets(server_id, enabled)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_log_targets_name ON log_targets(server_id, name)")
    conn.execute("""CREATE TABLE IF NOT EXISTS log_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
        level TEXT NOT NULL DEFAULT '', keyword TEXT NOT NULL DEFAULT '', window_sec INTEGER NOT NULL DEFAULT 300,
        threshold INTEGER NOT NULL DEFAULT 10, enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '',
        last_fire INTEGER NOT NULL DEFAULT 0, fires INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0)""")
    rule_cols = {r[1] for r in conn.execute("PRAGMA table_info(log_rules)").fetchall()}
    if "tenant_id" not in rule_cols:
        conn.execute("ALTER TABLE log_rules ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_rules ON log_rules(enabled)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_log_rules_tenant ON log_rules(tenant_id, enabled)")
    conn.commit()


# ------------------------------------------------------------------ 脱敏与字段清洗
def redact(text):
    """去掉明文密码、令牌与私钥；查询与告警里都用脱敏后的内容。"""
    out = str(text if text is not None else "")
    for rx, rep in _SECRETS:
        out = rx.sub(rep, out)
    return re.sub(r"\*{3}(?:[\s:]+\*{3})+", "***", out)


def _text(v, limit):
    s = _CTRL_RE.sub("", str(v if v is not None else "")).strip()
    return s[:limit]


def clean_source(v):
    s = _text(v, MAX_SOURCE)
    if not _SOURCE_RE.match(s):
        return ""
    return s


def clean_level(v):
    return LEVEL_ALIAS.get(str(v or "").strip().lower(), "info")


def _attrs(v):
    if not isinstance(v, dict):
        return {}
    out = {}
    for k in ATTR_KEYS:
        if k not in v or len(out) >= MAX_ATTRS:
            continue
        x = v[k]
        if isinstance(x, bool) or x is None:
            continue
        if isinstance(x, (int, float)):
            out[k] = x
        elif isinstance(x, str):
            s = _text(redact(x), MAX_ATTR_LEN)
            if s:
                out[k] = s
    return out


def fingerprint(source, level, message):
    norm = re.sub(r"\d+", "#", message[:400])
    raw = "%s|%s|%s" % (source, level, norm)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:20]


def extract_correlation(attrs, message, event=None):
    """attrs 优先，其次从 message 提取；只接受定界后的十六进制 ID。"""
    attrs = attrs if isinstance(attrs, dict) else {}
    event = event if isinstance(event, dict) else {}
    trace_id, span_id = "", ""
    for key in ("trace_id", "traceId", "trace"):
        value = str(attrs.get(key) or event.get(key) or "").strip().lower()
        if _TRACE_RE.match(value):
            trace_id = value
            break
    for key in ("span_id", "spanId", "span"):
        value = str(attrs.get(key) or event.get(key) or "").strip().lower()
        if _SPAN_RE.match(value):
            span_id = value
            break
    if not trace_id:
        match = _TRACE_TEXT_RE.search(str(message or ""))
        trace_id = match.group(1).lower() if match else ""
    if not span_id:
        match = _SPAN_TEXT_RE.search(str(message or ""))
        span_id = match.group(1).lower() if match else ""
    return trace_id, span_id


def _owner_maps(conn):
    try:
        servers = {r["id"] for r in conn.execute("SELECT id FROM servers").fetchall()}
    except Exception:
        servers = set()
    try:
        sites = {str(r["id"]) for r in conn.execute("SELECT id FROM sites").fetchall()}
    except Exception:
        sites = set()
    return servers, sites


def owner_of(source, servers, sites):
    """日志来源对应的监控对象：服务器 ID 或 site:<id>；带后缀时取第一段（web1/nginx → web1）。"""
    head = str(source or "").split("/", 1)[0]
    if head in servers:
        return head
    if head.startswith("site:") and head[5:] in sites:
        return head
    return ""


# ------------------------------------------------------------------ Agent 日志采集规则
_TARGET_NAME_BAD = re.compile(r"[\x00-\x1f\x7f/\\<>\"'`]")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_TRACE_RE = re.compile(r"^[0-9a-f]{16,32}$")
_SPAN_RE = re.compile(r"^[0-9a-f]{8,16}$")
_TRACE_TEXT_RE = re.compile(r"(?i)(?:^|[^a-z0-9_])trace(?:_id|id)?\s*[:=]\s*[\"']?([0-9a-f]{16,32})(?![0-9a-f])")
_SPAN_TEXT_RE = re.compile(r"(?i)(?:^|[^a-z0-9_])span(?:_id|id)?\s*[:=]\s*[\"']?([0-9a-f]{8,16})(?![0-9a-f])")


def target_source(server_id, name):
    return "%s/%s" % (server_id, name)


def _clean_target_path(value):
    path = _text(value, MAX_TARGET_PATH + 1)
    if not path or len(path) > MAX_TARGET_PATH:
        raise mdb.ValidationError("日志文件路径不能为空且最长 512 个字符")
    if not re.match(r"^(?:/|[A-Za-z]:[\\/]|\\\\)", path):
        raise mdb.ValidationError("日志文件路径必须是绝对路径")
    if re.search(r"[\x00-\x1f\x7f<>\"'`|;&$*?]", path):
        raise mdb.ValidationError("日志文件路径包含非法字符")
    if ".." in re.split(r"[\\/]+", path):
        raise mdb.ValidationError("日志文件路径不能包含 ..")
    return path


def _clean_target_pattern(value, label):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise mdb.ValidationError(label + "必须是正则表达式字符串")
    pattern = _text(value, MAX_TARGET_PATTERN + 1)
    if len(pattern) > MAX_TARGET_PATTERN:
        raise mdb.ValidationError(label + "最长 200 个字符")
    if pattern:
        try:
            re.compile(pattern)
        except re.error:
            raise mdb.ValidationError(label + "不是有效的正则表达式")
    return pattern


def _clean_target(conn, data):
    if not isinstance(data, dict):
        raise mdb.ValidationError("采集规则格式不正确")
    server_id = _text(data.get("server_id"), 64)
    if not server_id or not conn.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone():
        raise mdb.ValidationError("监控服务器不存在")
    name = _text(data.get("name"), 60)
    if not name or _TARGET_NAME_BAD.search(name):
        raise mdb.ValidationError("规则名称需为 1–60 个字符，且不能包含控制字符或路径分隔符")
    if len(target_source(server_id, name)) > MAX_SOURCE:
        raise mdb.ValidationError("服务器 ID 与规则名称合计过长")
    kind = str(data.get("kind") or "").strip().lower()
    if kind not in ("file", "container"):
        raise mdb.ValidationError("采集类型只能是 file 或 container")
    path, container = "", ""
    if kind == "file":
        path = _clean_target_path(data.get("path"))
    else:
        container = _text(data.get("container"), 129)
        if not _CONTAINER_RE.match(container):
            raise mdb.ValidationError("容器名称或 ID 格式不正确")
    raw_lines = data.get("max_lines", 200)
    try:
        max_lines = int(200 if raw_lines is None or raw_lines == "" else raw_lines)
    except (TypeError, ValueError):
        raise mdb.ValidationError("单轮行数必须是整数")
    if not TARGET_LINES_MIN <= max_lines <= TARGET_LINES_MAX:
        raise mdb.ValidationError("单轮行数需在 %d~%d 之间" % (TARGET_LINES_MIN, TARGET_LINES_MAX))
    return {"server_id": server_id, "name": name, "kind": kind, "path": path, "container": container,
            "include": _clean_target_pattern(data.get("include"), "包含规则"),
            "exclude": _clean_target_pattern(data.get("exclude"), "排除规则"),
            "max_lines": max_lines,
            "enabled": 1 if data.get("enabled", True) in (True, 1, "1", "true", "on") else 0}


def _target_dict(row):
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["max_lines"] = int(d.get("max_lines") or 200)
    d["created"] = int(d.get("created") or 0)
    d["updated"] = int(d.get("updated") or 0)
    d["source"] = target_source(d["server_id"], d["name"])
    return d


def targets_for_server(conn, server_id):
    """Agent 只取得本服务器已启用的规则；source 始终由服务端生成。"""
    ensure_schema(conn)
    rows = conn.execute("SELECT * FROM log_targets WHERE server_id=? AND enabled=1 ORDER BY id",
                        (str(server_id or ""),)).fetchall()
    return [_target_dict(r) for r in rows]


def list_targets(conn, server_id=None, tenant_id=None):
    ensure_schema(conn)
    where, params = [], []
    if server_id is not None:
        where.append("t.server_id=?")
        params.append(str(server_id))
    if tenant_id is not None:
        try:
            tid = int(tenant_id)
        except (TypeError, ValueError):
            return []
        where.append("COALESCE(s.tenant_id,0)=?")
        params.append(tid)
    rows = conn.execute("SELECT t.* FROM log_targets t LEFT JOIN servers s ON s.id=t.server_id" +
                        (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY t.server_id,t.id",
                        params).fetchall()
    return [_target_dict(r) for r in rows]


def save_target(conn, data, target_id=None, now=None):
    ensure_schema(conn)
    if not isinstance(data, dict):
        raise mdb.ValidationError("采集规则格式不正确")
    if target_id is None and data.get("id"):
        target_id = data.get("id")
    existing = None
    if target_id is not None:
        try:
            target_id = int(target_id)
        except (TypeError, ValueError):
            raise mdb.ValidationError("采集规则不存在")
        existing = conn.execute("SELECT * FROM log_targets WHERE id=?", (target_id,)).fetchone()
        if not existing:
            raise mdb.ValidationError("采集规则不存在")
        merged = dict(existing)
        merged.update(data if isinstance(data, dict) else {})
        data = merged
    row = _clean_target(conn, data)
    duplicate = conn.execute("SELECT id FROM log_targets WHERE server_id=? AND lower(name)=lower(?) AND id<>?",
                             (row["server_id"], row["name"], int(target_id or 0))).fetchone()
    if duplicate:
        raise mdb.ValidationError("这台服务器已有同名采集规则")
    count = conn.execute("SELECT COUNT(*) FROM log_targets WHERE server_id=? AND id<>?",
                         (row["server_id"], int(target_id or 0))).fetchone()[0]
    if count >= MAX_TARGETS_PER_SERVER:
        raise mdb.ValidationError("单台服务器最多 %d 条采集规则" % MAX_TARGETS_PER_SERVER)
    stamp = int(now or time.time())
    if existing is None:
        if conn.execute("SELECT COUNT(*) FROM log_targets").fetchone()[0] >= MAX_TARGETS:
            raise mdb.ValidationError("采集规则数量已达上限（%d）" % MAX_TARGETS)
        cur = conn.execute("""INSERT INTO log_targets(server_id,name,kind,path,container,include,exclude,max_lines,enabled,created,updated)
                              VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                           (row["server_id"], row["name"], row["kind"], row["path"], row["container"],
                            row["include"], row["exclude"], row["max_lines"], row["enabled"], stamp, stamp))
        target_id = cur.lastrowid
    else:
        conn.execute("""UPDATE log_targets SET server_id=?,name=?,kind=?,path=?,container=?,include=?,exclude=?,
                        max_lines=?,enabled=?,updated=? WHERE id=?""",
                     (row["server_id"], row["name"], row["kind"], row["path"], row["container"],
                      row["include"], row["exclude"], row["max_lines"], row["enabled"], stamp, target_id))
    conn.commit()
    return _target_dict(conn.execute("SELECT * FROM log_targets WHERE id=?", (target_id,)).fetchone())


def delete_target(conn, target_id):
    ensure_schema(conn)
    try:
        target_id = int(target_id)
    except (TypeError, ValueError):
        return 0
    n = conn.execute("DELETE FROM log_targets WHERE id=?", (target_id,)).rowcount
    conn.commit()
    return n


# ------------------------------------------------------------------ 设置
def load_settings(conn):
    out = dict(DEFAULTS)
    raw = mdb.get_meta(conn, "log_settings")
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                out.update({k: data[k] for k in DEFAULTS if k in data})
        except ValueError:
            pass
    return out


def save_settings(conn, data):
    cur = load_settings(conn)
    if "enabled" in data:
        cur["enabled"] = bool(data["enabled"])
    for key, name, lo, hi in (("retention_days", "保留天数", RETENTION_MIN, RETENTION_MAX),
                              ("max_rows", "条数上限", ROWS_MIN, ROWS_MAX),
                              ("max_batch", "单批上限", BATCH_MIN, BATCH_MAX),
                              ("max_message", "单条长度上限", MSG_MIN, MSG_MAX)):
        if key not in data:
            continue
        try:
            n = int(data[key])
        except (TypeError, ValueError):
            raise mdb.ValidationError("%s无效" % name)
        if not lo <= n <= hi:
            raise mdb.ValidationError("%s需在 %d~%d 之间" % (name, lo, hi))
        cur[key] = n
    mdb.set_meta(conn, "log_settings", json.dumps(cur, ensure_ascii=False))
    conn.commit()
    return cur


# ------------------------------------------------------------------ 写入
def ingest(conn, events, now=None, actor=""):
    """写入一批日志。返回 {accepted, skipped, sources, retention_days}；越界字段被裁剪而不是整批失败。"""
    ensure_schema(conn)
    cfg = load_settings(conn)
    if not cfg["enabled"]:
        raise mdb.ValidationError("日志接入已停用（系统设置 → 日志接入）")
    now = int(now or time.time())
    if not isinstance(events, list):
        raise mdb.ValidationError("events 必须是数组")
    if len(events) > int(cfg["max_batch"]):
        raise mdb.ValidationError("单次上报最多 %d 条，请分批发送" % int(cfg["max_batch"]))
    servers, sites = _owner_maps(conn)
    actor_owners = None
    if actor:
        try:
            account = conn.execute("SELECT tenant_id FROM users WHERE username=?", (actor,)).fetchone()
            if account and int(account[0] or 0):
                actor_owners = _tenant_owners(conn, int(account[0] or 0))
        except Exception:
            actor_owners = set()
    oldest = now - int(cfg["retention_days"]) * 86400
    rows, skipped, seen = [], 0, set()
    for ev in events:
        if not isinstance(ev, dict):
            skipped += 1
            continue
        try:
            ts = int(ev.get("ts") or now)
        except (TypeError, ValueError):
            ts = now
        if ts < oldest or ts > now + 300:                 # 超出保留期或时间明显超前：丢弃，不污染时间轴
            skipped += 1
            continue
        source = clean_source(ev.get("source") or ev.get("app") or "")
        message = _text(redact(ev.get("message") if ev.get("message") is not None else ev.get("msg")), int(cfg["max_message"]))
        if not source or not message:
            skipped += 1
            continue
        level = clean_level(ev.get("level") or ev.get("severity"))
        raw_attrs = ev.get("attrs")
        attrs = _attrs(raw_attrs)
        trace_id, span_id = extract_correlation(raw_attrs, message, ev)
        owner = owner_of(source, servers, sites)
        if actor_owners is not None and owner not in actor_owners:
            skipped += 1
            continue
        key = (ts, source, level, message, trace_id, span_id)
        if key in seen:                                   # 同一批里的完全重复行只存一次
            skipped += 1
            continue
        seen.add(key)
        rows.append((ts, source, owner, level, message,
                     json.dumps(attrs, ensure_ascii=False) if attrs else "{}",
                     fingerprint(source, level, message), trace_id, span_id))
    if rows:
        conn.executemany("INSERT INTO log_events(ts, source, owner, level, message, attrs, fingerprint, trace_id, span_id) "
                         "VALUES(?,?,?,?,?,?,?,?,?)", rows)
        conn.commit()
        trim(conn, cfg, now)
    return {"accepted": len(rows), "skipped": skipped, "retention_days": int(cfg["retention_days"]),
            "max_batch": int(cfg["max_batch"]), "actor": actor}


def trim(conn, cfg=None, now=None, force=False):
    """保留期与条数上限：先删过期，再按条数删最旧的。"""
    ensure_schema(conn)
    cfg = cfg or load_settings(conn)
    now = int(now or time.time())
    cutoff = now - int(cfg["retention_days"]) * 86400
    removed = conn.execute("DELETE FROM log_events WHERE ts < ?", (cutoff,)).rowcount or 0
    last = 0
    try:
        last = int(mdb.get_meta(conn, "log_last_trim") or 0)
    except (TypeError, ValueError):
        last = 0
    if force or now - last >= TRIM_INTERVAL:
        total = conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
        over = int(total) - int(cfg["max_rows"])
        if over > 0:
            ids = [r["id"] for r in conn.execute("SELECT id FROM log_events ORDER BY id LIMIT ?", (over,)).fetchall()]
            for i in range(0, len(ids), 400):
                chunk = ids[i:i + 400]
                conn.execute("DELETE FROM log_events WHERE id IN (%s)" % ",".join("?" * len(chunk)), chunk)
            removed += len(ids)
        mdb.set_meta(conn, "log_last_trim", str(now))
        conn.commit()
    return removed


# ------------------------------------------------------------------ 查询
def _like(v):
    return "%" + re.sub(r"([%_\\])", r"\\\1", str(v)) + "%"


def _scope_sql(allowed, column="owner"):
    """按可见对象过滤：allowed=None 不限；否则 (owner IN (...) OR owner IN (...))。"""
    if allowed is None:
        return "", []
    ids = sorted(str(x) for x in allowed)
    if not ids:
        return " AND 1=0", []
    parts, params = [], []
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        parts.append("%s IN (%s)" % (column, ",".join("?" * len(chunk))))
        params.extend(chunk)
    return " AND (" + " OR ".join(parts) + ")", params


def _tenant_owners(conn, tenant_id):
    """通过当前 servers/sites 归属计算可见 owner；自由日志不属于任何租户。"""
    try:
        tid = int(tenant_id)
    except (TypeError, ValueError):
        return set()
    owners = set()
    try:
        owners.update(str(r[0]) for r in conn.execute("SELECT id FROM servers WHERE COALESCE(tenant_id,0)=?", (tid,)))
        owners.update("site:%s" % r[0] for r in conn.execute("SELECT id FROM sites WHERE COALESCE(tenant_id,0)=?", (tid,)))
    except Exception:
        return set()
    return owners


def _effective_allowed(conn, allowed, tenant_id=None):
    if allowed is None and tenant_id is None:
        return None
    limited = None if allowed is None else {str(x) for x in allowed}
    if tenant_id is not None:
        owners = _tenant_owners(conn, tenant_id)
        limited = owners if limited is None else limited & owners
    return limited if limited is not None else set()


def _where(args, now, allowed):
    where, params = ["ts >= ?", "ts <= ?"], []
    try:
        frm = int(args.get("from") or 0)
    except (TypeError, ValueError):
        frm = 0
    try:
        to = int(args.get("to") or 0)
    except (TypeError, ValueError):
        to = 0
    if not frm:
        try:
            hours = max(1, min(int(args.get("hours") or 24), 24 * 90))
        except (TypeError, ValueError):
            hours = 24
        frm = now - hours * 3600
    if not to or to < frm:
        to = now
    params = [frm, to]
    source = str(args.get("source") or "").strip()
    if source:
        where.append("(source = ? OR source LIKE ? ESCAPE '\\')")       # 2.52.1：来源里的 % _ 按字面匹配
        params.extend([source, re.sub(r"([%_\\])", r"\\\1", source) + "/%"])
    level = str(args.get("level") or "").strip().lower()
    if level in LEVELS:
        where.append("level = ?")
        params.append(level)
    kw = str(args.get("q") or args.get("keyword") or "").strip()
    if kw:
        where.append("(message LIKE ? ESCAPE '\\' OR attrs LIKE ? ESCAPE '\\')")
        params.extend([_like(kw), _like(kw)])
    for key, pattern, column in (("trace_id", _TRACE_RE, "trace_id"), ("span_id", _SPAN_RE, "span_id")):
        value = str(args.get(key) or "").strip().lower()
        if value:
            if pattern.match(value):
                where.append(column + "=?")
                params.append(value)
            else:
                where.append("1=0")
    scope_sql, scope_params = _scope_sql(allowed)
    return " WHERE " + " AND ".join(where) + scope_sql, params + scope_params, frm, to


def _event_dict(row):
    try:
        attrs = json.loads(row["attrs"] or "{}")
    except (ValueError, TypeError):
        attrs = {}
    return {"id": row["id"], "ts": row["ts"], "source": row["source"], "owner": row["owner"] or "",
            "level": row["level"], "level_label": LEVEL_LABEL.get(row["level"], row["level"]),
            "message": row["message"], "attrs": attrs if isinstance(attrs, dict) else {},
            "fingerprint": row["fingerprint"] or "", "trace_id": row["trace_id"] or "",
            "span_id": row["span_id"] or ""}


def search(conn, args, allowed=None, now=None, tenant_id=None):
    ensure_schema(conn)
    now = int(now or time.time())
    allowed = _effective_allowed(conn, allowed, tenant_id)
    where, params, frm, to = _where(args, now, allowed)
    try:
        limit = max(1, min(int(args.get("limit") or 100), SEARCH_MAX))
    except (TypeError, ValueError):
        limit = 100
    try:
        offset = max(0, min(int(args.get("offset") or 0), 100000))
    except (TypeError, ValueError):
        offset = 0
    total = conn.execute("SELECT COUNT(*) FROM log_events" + where, params).fetchone()[0]
    rows = conn.execute("SELECT * FROM log_events" + where + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                        params + [limit, offset]).fetchall()
    events = [_event_dict(r) for r in rows]
    return {"events": events, "total": int(total), "limit": limit, "offset": offset,
            "from": frm, "to": to, "truncated": int(total) > offset + len(events)}


def stats(conn, allowed=None, hours=24, now=None, tenant_id=None):
    ensure_schema(conn)
    now = int(now or time.time())
    allowed = _effective_allowed(conn, allowed, tenant_id)
    scope_sql, scope_params = _scope_sql(allowed)
    where = " WHERE ts >= ?" + scope_sql
    params = [now - int(hours) * 3600] + scope_params
    total = conn.execute("SELECT COUNT(*) FROM log_events" + where, params).fetchone()[0]
    levels = {k: 0 for k in LEVELS}
    for r in conn.execute("SELECT level, COUNT(*) FROM log_events" + where + " GROUP BY level", params).fetchall():
        levels[r[0]] = int(r[1])
    top = [{"source": r[0], "count": int(r[1])} for r in conn.execute(
        "SELECT source, COUNT(*) AS c FROM log_events" + where + " GROUP BY source ORDER BY c DESC LIMIT 8",
        params).fetchall()]
    last = conn.execute("SELECT MAX(ts) FROM log_events" + where, params).fetchone()[0]
    return {"total": int(total), "levels": levels, "top_sources": top, "latest": int(last or 0), "hours": int(hours)}


def sources(conn, allowed=None, limit=100, tenant_id=None):
    ensure_schema(conn)
    allowed = _effective_allowed(conn, allowed, tenant_id)
    scope_sql, scope_params = _scope_sql(allowed)
    rows = conn.execute("SELECT source, COUNT(*) AS c FROM log_events WHERE 1=1" + scope_sql +
                        " GROUP BY source ORDER BY c DESC LIMIT ?", scope_params + [max(1, min(limit, 500))]).fetchall()
    return [{"source": r[0], "count": int(r[1])} for r in rows]


# ------------------------------------------------------------------ 日志与调用链 / 告警 / 快照关联
def _object_tenant(conn, owner):
    owner = str(owner or "").split("/", 1)[0]
    try:
        if owner.startswith("site:"):
            row = conn.execute("SELECT tenant_id FROM sites WHERE id=?", (int(owner[5:]),)).fetchone()
        elif owner:
            row = conn.execute("SELECT tenant_id FROM servers WHERE id=?", (owner,)).fetchone()
        else:
            row = None
    except (TypeError, ValueError):
        row = None
    return int(row[0] or 0) if row else None


def _json_object(raw):
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


def _span_tenant(conn, row):
    """span 本身历史版本没有租户列，只接受显式 tenant 或可映射的 host/server 资源。"""
    try:
        keys = row.keys()
    except AttributeError:
        keys = []
    if "tenant_id" in keys and row["tenant_id"] is not None:
        try:
            return int(row["tenant_id"] or 0)
        except (TypeError, ValueError):
            return None
    resource = _json_object(row["resource"])
    attrs = _json_object(row["attrs"])
    for obj in (resource, attrs):
        for key in ("tenant_id", "monitor.tenant_id"):
            if key in obj:
                try:
                    return int(obj[key] or 0)
                except (TypeError, ValueError):
                    return None
    for obj in (resource, attrs):
        for key in ("server_id", "host.id", "host.name", "hostname", "monitor.owner"):
            value = str(obj.get(key) or "").strip()
            if value:
                tid = _object_tenant(conn, value)
                if tid is not None:
                    return tid
    service = str(row["service"] or "")
    return _object_tenant(conn, service)


def _redact_value(value, key=""):
    if re.match(r"(?i)(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
                r"authorization|session[_-]?key)$", str(key or "")):
        return "***"
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_value(x) for x in value]
    if isinstance(value, dict):
        return {str(k): _redact_value(v, str(k)) for k, v in value.items()}
    return value


def correlate(conn, event_id, allowed=None, tenant_id=None):
    """返回一条可见日志的关联上下文；无权限与不存在一样返回 None。"""
    ensure_schema(conn)
    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        return None
    row = conn.execute("SELECT * FROM log_events WHERE id=?", (event_id,)).fetchone()
    if not row:
        return None
    effective = _effective_allowed(conn, allowed, tenant_id)
    if effective is not None and (not row["owner"] or row["owner"] not in effective):
        return None
    event = _event_dict(row)
    owner = event["owner"]
    restricted = effective is not None
    event_tenant = int(tenant_id) if tenant_id is not None else _object_tenant(conn, owner)
    spans, spans_truncated = [], False
    if event["trace_id"]:
        try:
            span_cols = {r[1] for r in conn.execute("PRAGMA table_info(spans)").fetchall()}
            span_where, span_params = "trace_id=?", [event["trace_id"]]
            if restricted and "tenant_id" in span_cols:
                if event_tenant is None:
                    span_where += " AND 1=0"
                else:
                    span_where += " AND tenant_id=?"
                    span_params.append(event_tenant)
            rows = conn.execute("SELECT * FROM spans WHERE " + span_where + " ORDER BY start_us,span_id LIMIT ?",
                                span_params + [CORRELATE_SPANS_MAX + 1]).fetchall()
        except Exception:
            rows = []
        spans_truncated = len(rows) > CORRELATE_SPANS_MAX
        for span in rows[:CORRELATE_SPANS_MAX]:
            if restricted and _span_tenant(conn, span) != event_tenant:
                continue
            spans.append({"trace_id": span["trace_id"], "span_id": span["span_id"],
                          "parent_id": span["parent_id"], "service": span["service"], "name": span["name"],
                          "kind": span["kind"], "status": span["status"], "start_us": span["start_us"],
                          "end_us": span["end_us"],
                          "duration_ms": round(max(0, span["end_us"] - span["start_us"]) / 1000.0, 2)})
    alerts = []
    if owner:
        try:
            rows = conn.execute("SELECT * FROM alert_events WHERE server_id=? AND ts>=? AND ts<=? "
                                "ORDER BY ts DESC,id DESC LIMIT 100", (owner, event["ts"] - 900, event["ts"] + 900)).fetchall()
            for alert in rows:
                item = {"id": alert["id"], "ts": alert["ts"], "owner": alert["server_id"], "key": alert["key"],
                        "level": alert["level"], "kind": alert["kind"], "message": redact(alert["message"])}
                alerts.append(item)
        except Exception:
            pass
    snapshot, site_check = None, None
    if owner.startswith("site:"):
        try:
            site_id = int(owner[5:])
            found = conn.execute("SELECT * FROM site_checks WHERE site_id=? ORDER BY id DESC LIMIT 1", (site_id,)).fetchone()
            if found:
                site_check = {"id": found["id"], "ts": found["ts"], "site_id": found["site_id"], "ok": bool(found["ok"]),
                              "status": found["status"], "ms": found["ms"], "cert_expiry": found["cert_expiry"],
                              "error": redact(found["error"])}
        except Exception:
            site_check = None
    elif owner:
        try:
            found = conn.execute("SELECT * FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1", (owner,)).fetchone()
            if found:
                data = _json_object(found["data"]) if "data" in found.keys() and found["data"] else {}
                metrics = _json_object(found["m"]) if "m" in found.keys() and found["m"] else {}
                snapshot = {"id": found["id"], "ts": found["ts"], "server_id": found["server_id"],
                            "ok": bool(found["ok"]), "error": redact(found["error"]),
                            "data": _redact_value(data), "m": _redact_value(metrics)}
        except Exception:
            snapshot = None
    return {"event": event, "trace_id": event["trace_id"], "span_id": event["span_id"],
            "spans": spans, "spans_truncated": spans_truncated, "alerts": alerts,
            "snapshot": snapshot, "site_check": site_check}


# ------------------------------------------------------------------ 关键字告警规则
def _clean_rule(conn, data, existing=None):
    row = {"name": _text(data.get("name"), 60)}
    if not row["name"]:
        raise mdb.ValidationError("请填写规则名称")
    src = _text(data.get("source"), MAX_SOURCE)
    if src and not _SOURCE_RE.match(src):
        raise mdb.ValidationError("来源格式不正确")
    row["source"] = src
    level = str(data.get("level") or "").strip().lower()
    row["level"] = level if level in LEVELS else ""
    row["keyword"] = _text(data.get("keyword"), 100)
    if not row["keyword"] and not row["level"] and not row["source"]:
        raise mdb.ValidationError("来源、级别、关键词至少填写一项")
    for key, name, lo, hi, dflt in (("window_sec", "统计窗口", WINDOW_MIN, WINDOW_MAX, 300),
                                    ("threshold", "命中条数", THRESHOLD_MIN, THRESHOLD_MAX, 10)):
        try:
            n = int(data.get(key) or dflt)
        except (TypeError, ValueError):
            raise mdb.ValidationError("%s无效" % name)
        if not lo <= n <= hi:
            raise mdb.ValidationError("%s需在 %d~%d 之间" % (name, lo, hi))
        row[key] = n
    row["enabled"] = 1 if data.get("enabled", True) in (True, 1, "1", "true", "on") else 0
    row["note"] = _text(data.get("note"), 200)
    try:
        tid = int(data.get("tenant_id", (existing["tenant_id"] if existing else 0)) or 0)
    except (TypeError, ValueError):
        raise mdb.ValidationError("日志规则租户无效")
    if tid < 0:
        raise mdb.ValidationError("日志规则租户无效")
    if tid:
        import tenants
        if not tenants.get(conn, tid):
            raise mdb.ValidationError("日志规则租户不存在")
    row["tenant_id"] = tid
    return row


def list_rules(conn, enabled_only=False, tenant_id=None):
    ensure_schema(conn)
    where, params = [], []
    if enabled_only:
        where.append("enabled=1")
    if tenant_id is not None:
        try:
            tid = int(tenant_id)
        except (TypeError, ValueError):
            return []
        where.append("tenant_id=?")
        params.append(tid)
    sql = "SELECT * FROM log_rules" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id"
    out = []
    for r in conn.execute(sql, params).fetchall():
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        d["level_label"] = LEVEL_LABEL.get(d["level"], "全部级别") if d["level"] else "全部级别"
        out.append(d)
    return out


def save_rule(conn, data, rid=None):
    ensure_schema(conn)
    existing = conn.execute("SELECT * FROM log_rules WHERE id=?", (rid,)).fetchone() if rid else None
    if rid and not existing:
        raise mdb.ValidationError("规则不存在")
    row = _clean_rule(conn, data, existing)
    if rid:
        conn.execute("UPDATE log_rules SET name=?, source=?, level=?, keyword=?, window_sec=?, threshold=?, "
                     "enabled=?, note=?, tenant_id=? WHERE id=?",
                     (row["name"], row["source"], row["level"], row["keyword"], row["window_sec"],
                      row["threshold"], row["enabled"], row["note"], row["tenant_id"], rid))
    else:
        if conn.execute("SELECT COUNT(*) FROM log_rules").fetchone()[0] >= MAX_RULES:
            raise mdb.ValidationError("规则数量已达上限（%d）" % MAX_RULES)
        cur = conn.execute("INSERT INTO log_rules(name, source, level, keyword, window_sec, threshold, enabled, "
                           "note, created_at, tenant_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (row["name"], row["source"], row["level"], row["keyword"], row["window_sec"],
                            row["threshold"], row["enabled"], row["note"], int(time.time()), row["tenant_id"]))
        rid = cur.lastrowid
    conn.commit()
    return [r for r in list_rules(conn) if r["id"] == rid][0]


def delete_rule(conn, rid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM log_rules WHERE id=?", (rid,)).rowcount
    conn.commit()
    return n


def run_rules(conn, now=None):
    """每分钟执行一次：窗口内命中条数达到阈值的规则发一条通知（同一窗口内不重复发）。"""
    ensure_schema(conn)
    now = int(now or time.time())
    cfg = load_settings(conn)
    if not cfg["enabled"]:
        return []
    import alerts
    ncfg = alerts.load_settings(conn)[1]
    fired = []
    for rule in list_rules(conn, enabled_only=True):
        span = int(rule["window_sec"])
        since = now - span
        where, params = "ts >= ? AND ts <= ?", [since, now]
        if rule["tenant_id"]:
            scope_sql, scope_params = _scope_sql(_tenant_owners(conn, rule["tenant_id"]))
            where += scope_sql
            params += scope_params
        if rule["source"]:
            where += " AND (source = ? OR source LIKE ?)"
            params.extend([rule["source"], rule["source"] + "/%"])
        if rule["level"]:
            where += " AND level = ?"
            params.append(rule["level"])
        if rule["keyword"]:
            where += " AND message LIKE ? ESCAPE '\\'"
            params.append(_like(rule["keyword"]))
        try:
            n = conn.execute("SELECT COUNT(*) FROM log_events WHERE " + where, params).fetchone()[0]
        except Exception as e:
            print("log rule count error:", e, flush=True)
            continue
        if int(n) < int(rule["threshold"]):
            continue
        if rule["last_fire"] and now - int(rule["last_fire"]) < span:
            continue                                   # 冷却期 = 统计窗口，避免每条事件都发一次
        samples = conn.execute("SELECT ts, source, level, message FROM log_events WHERE " + where +
                               " ORDER BY id DESC LIMIT 5", params).fetchall()
        icon = alerts.LV_ICON["crit"] if (rule["level"] in ("crit", "error") or int(n) >= int(rule["threshold"]) * 10) \
            else alerts.LV_ICON["warn"]
        lines = ["%s %s｜日志规则 %s｜%d 秒内匹配 %d 条（阈值 %d）" %
                 (icon, LEVEL_LABEL.get(rule["level"], "日志"), rule["name"], span, int(n), int(rule["threshold"]))]
        for s in samples:
            lines.append("%s %s｜%s" % (time.strftime("%m-%d %H:%M:%S", time.localtime(int(s["ts"]))),
                                        s["source"], (s["message"] or "")[:200]))
        import branding
        title = "【%s】日志规则命中：%s" % (branding.DEFAULTS["notify_tag"], rule["name"])
        stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime(now))
        if rule["tenant_id"]:
            import copy
            import tenants
            address = tenants.notification_email(conn, rule["tenant_id"])
            results = []
            if address:
                tenant_cfg = copy.deepcopy(ncfg)
                tenant_cfg["email"]["to"] = [address]
                results = alerts.send(tenant_cfg, title, lines, stamp, only="email")
        else:
            results = alerts.send(ncfg, title, lines, stamp)
        conn.execute("UPDATE log_rules SET last_fire=?, fires=fires+1 WHERE id=?", (now, rule["id"]))
        conn.commit()
        mdb.audit("system", "", "log_rule_fire", str(rule["id"]),
                  {"name": rule["name"], "count": int(n), "threshold": int(rule["threshold"]),
                   "tenant_id": rule["tenant_id"], "channels": [r["channel"] for r in results if r["ok"]]})
        fired.append({"id": rule["id"], "name": rule["name"], "count": int(n), "results": results,
                      "tenant_id": rule["tenant_id"]})
    return fired
