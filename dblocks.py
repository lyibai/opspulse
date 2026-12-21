#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.51 数据库锁与长事务（只读）：谁阻塞了谁、对应语句、等待与持有时长，以及运行最久的事务。

用监控对象已保存的监控账号连接（与日常采集相同，经探针时也经探针），只执行下面固定的 SELECT；
语句里的字符串与数字字面量替换为 ?，避免把业务数据带到页面、日志或 AI 对话里。
结束会话（KILL / pg_terminate_backend）只作为建议给出，平台不执行。

支持：MySQL / MariaDB / TDSQL / GoldenDB（MySQL 协议），PostgreSQL / openGauss / TimescaleDB（PostgreSQL 协议）。
Oracle、SQL Server 等通过客户端命令采集的引擎给出可在库上执行的只读查询。

Python 3.6+，仅标准库。
"""
import re
import time
import threading

import monitor_db as mdb

CACHE_SECONDS = 15
_CACHE = {}
_LOCK = threading.Lock()

MYSQL_WAITS = ("SELECT waiting_pid, LEFT(waiting_query, 300) AS waiting_query, wait_age_secs, blocking_pid, "
               "LEFT(blocking_query, 300) AS blocking_query, locked_table, locked_type FROM sys.innodb_lock_waits "
               "ORDER BY wait_age_secs DESC LIMIT 20")
MYSQL_WAITS_OLD = ("SELECT r.trx_mysql_thread_id AS waiting_pid, LEFT(r.trx_query, 300) AS waiting_query, "
                   "TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_age_secs, b.trx_mysql_thread_id AS blocking_pid, "
                   "LEFT(b.trx_query, 300) AS blocking_query, TIMESTAMPDIFF(SECOND, b.trx_started, NOW()) AS blocking_trx_secs "
                   "FROM information_schema.innodb_lock_waits w "
                   "JOIN information_schema.innodb_trx b ON b.trx_id = w.blocking_trx_id "
                   "JOIN information_schema.innodb_trx r ON r.trx_id = w.requesting_trx_id LIMIT 20")
MYSQL_TRX = ("SELECT trx_mysql_thread_id AS pid, TIMESTAMPDIFF(SECOND, trx_started, NOW()) AS trx_secs, trx_state AS state, "
             "trx_rows_locked AS rows_locked, LEFT(trx_query, 300) AS query FROM information_schema.innodb_trx "
             "ORDER BY trx_started LIMIT 10")
PG_WAITS = ("SELECT a.pid AS waiting_pid, left(a.query, 300) AS waiting_query, "
            "round(extract(epoch FROM now() - a.query_start))::int AS wait_secs, b.pid AS blocking_pid, "
            "left(b.query, 300) AS blocking_query, b.state AS blocking_state, "
            "round(extract(epoch FROM now() - b.xact_start))::int AS blocking_trx_secs "
            "FROM pg_stat_activity a JOIN LATERAL unnest(pg_blocking_pids(a.pid)) AS bp(pid) ON true "
            "JOIN pg_stat_activity b ON b.pid = bp.pid ORDER BY wait_secs DESC NULLS LAST LIMIT 20")
PG_WAITS_OLD = ("SELECT w.pid AS waiting_pid, left(wa.query, 300) AS waiting_query, "
                "round(extract(epoch FROM now() - wa.query_start))::int AS wait_secs, h.pid AS blocking_pid, "
                "left(ha.query, 300) AS blocking_query, ha.state AS blocking_state "
                "FROM pg_locks w JOIN pg_locks h ON h.granted AND NOT w.granted AND h.pid <> w.pid "
                "AND h.locktype = w.locktype AND h.database IS NOT DISTINCT FROM w.database "
                "AND h.relation IS NOT DISTINCT FROM w.relation AND h.transactionid IS NOT DISTINCT FROM w.transactionid "
                "JOIN pg_stat_activity wa ON wa.pid = w.pid JOIN pg_stat_activity ha ON ha.pid = h.pid LIMIT 20")
PG_TRX = ("SELECT pid, usename AS user_name, state, round(extract(epoch FROM now() - xact_start))::int AS trx_secs, "
          "left(query, 300) AS query FROM pg_stat_activity WHERE xact_start IS NOT NULL AND state <> 'idle' "
          "AND pid <> pg_backend_pid() ORDER BY xact_start LIMIT 10")
MANUAL = {
    "oracle": "SELECT s.sid, s.serial#, s.username, s.blocking_session, s.seconds_in_wait, q.sql_text FROM v$session s "
              "LEFT JOIN v$sql q ON q.sql_id = s.sql_id WHERE s.blocking_session IS NOT NULL;",
    "sqlserver": "SELECT r.session_id, r.blocking_session_id, r.wait_type, r.wait_time, t.text FROM sys.dm_exec_requests r "
                 "CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t WHERE r.blocking_session_id <> 0;",
    "db2": "SELECT * FROM SYSIBMADM.MON_LOCKWAITS;",
    "dm8": "SELECT * FROM v$lock WHERE blocked = 1;",
}
KILL_HINT = {"mysql": "KILL <blocking_pid>;", "pg": "SELECT pg_terminate_backend(<blocking_pid>);"}
RE_STR = re.compile(r"'(?:[^'\\]|\\.|'')*'")
RE_NUM = re.compile(r"(?<![\w$.])-?\d+(?:\.\d+)?(?![\w$])")


def mask_sql(q):
    """把字符串与数字字面量替换为 ?（只保留语句结构）。"""
    if q is None:
        return None
    q = str(q)
    q = RE_STR.sub("?", q)
    q = RE_NUM.sub("?", q)
    return re.sub(r"\s+", " ", q).strip()[:300]


def _table(v):
    if not isinstance(v, dict) or "cols" not in v:
        return None
    cols = v["cols"]
    rows = []
    for r in v.get("rows") or []:
        row = {}
        for c, x in zip(cols, r):
            row[c] = mask_sql(x) if c.endswith("query") else x
        rows.append(row)
    return rows


def lock_chain(server, use_cache=True):
    """{"engine", "supported", "waits": [...], "trx": [...], "error", "hint", "kill_hint", "ts"}"""
    import snmp_probe
    sn = mdb.snmp_of(server)
    db = sn.get("db") or {}
    engine = db.get("engine") or ""
    proto = db.get("proto") or ""
    key = server["id"]
    now = time.time()
    with _LOCK:
        hit = _CACHE.get(key)
        if use_cache and hit and now - hit["ts"] < CACHE_SECONDS:
            return hit
    out = {"engine": engine, "supported": proto in ("mysql", "pg"), "waits": [], "trx": [], "error": "", "ts": int(now),
           "kill_hint": KILL_HINT.get(proto, "")}
    if not db:
        out.update(supported=False, error="该监控对象没有配置数据库监控")
        return out
    if proto not in ("mysql", "pg"):
        out["hint"] = MANUAL.get(engine, "")
        out["error"] = "该数据库通过客户端命令采集，平台不直接查询锁链；可在库上执行下面的只读查询。" if out["hint"] else "该数据库类型暂不支持查看锁链"
        return out
    if _demo():                                        # 演示环境：数据库是模拟的，给出示例锁链，不发起连接
        out.update(_demo_sample(proto), demo=True)
        out["root"] = _roots(out["waits"])
        return out
    if proto == "mysql":
        items = [{"key": "w1", "query": MYSQL_WAITS, "parse": "table"}, {"key": "w2", "query": MYSQL_WAITS_OLD, "parse": "table"},
                 {"key": "trx", "query": MYSQL_TRX, "parse": "table"}]
    else:
        items = [{"key": "w1", "query": PG_WAITS, "parse": "table"}, {"key": "w2", "query": PG_WAITS_OLD, "parse": "table"},
                 {"key": "trx", "query": PG_TRX, "parse": "table"}]
    params = {"mode": "device", "host": server["host"], "port": server.get("port"), "snmp_on": False, "ping": False,
              "tcp": [], "http": None, "dns": "", "ntp": False, "get": [], "walk": [], "timeout": 2, "retries": 1,
              "db_items": items,
              "db": {"proto": proto, "host": server["host"], "port": db.get("port"), "user": db.get("user") or "",
                     "password": db.get("password") or "", "database": db.get("database") or "", "tls": bool(db.get("tls")),
                     "timeout": 8}}
    ok, d, err = snmp_probe.run_poller(server, params, quick=True)
    vals = (d or {}).get("values") or {}
    if not (d or {}).get("db", {}).get("ok"):
        out["error"] = err or ((d or {}).get("db") or {}).get("error") or "连接数据库失败"
        return out
    w = _table(vals.get("w1"))
    if w is None:
        w = _table(vals.get("w2"))
    trx = _table(vals.get("trx"))
    if w is None and trx is None:
        e = vals.get("w1") or vals.get("trx") or {}
        out["error"] = "查询失败（监控账号可能缺少权限：MySQL 需要 PROCESS 及 sys / performance_schema 读取权限，PostgreSQL 需要 pg_monitor）：%s" % (
            e.get("error") if isinstance(e, dict) else "")
        return out
    out["waits"] = w or []
    out["trx"] = trx or []
    out["root"] = _roots(out["waits"])
    with _LOCK:
        for k in [k for k, v in _CACHE.items() if now - v.get("ts", 0) > 3600]:
            _CACHE.pop(k, None)                   # 2.51.2：已删除或不再查看的设备不常驻内存
        _CACHE[key] = out
    return out


def _demo():
    try:
        import demo
        return bool(demo.DEMO)
    except Exception:                                   # noqa: BLE001
        return False


def _demo_sample(proto):
    """演示环境的示例锁链（模拟数据）。"""
    if proto == "mysql":
        return {"waits": [
            {"waiting_pid": 4213, "waiting_query": "UPDATE orders SET status = ? WHERE id = ?", "wait_age_secs": 38,
             "blocking_pid": 4170, "blocking_query": None, "locked_table": "`shop`.`orders`", "locked_type": "RECORD"},
            {"waiting_pid": 4220, "waiting_query": "UPDATE orders SET paid_at = NOW() WHERE id = ?", "wait_age_secs": 21,
             "blocking_pid": 4170, "blocking_query": None, "locked_table": "`shop`.`orders`", "locked_type": "RECORD"}],
            "trx": [
            {"pid": 4170, "trx_secs": 412, "state": "RUNNING", "rows_locked": 2, "query": None},
            {"pid": 4213, "trx_secs": 38, "state": "LOCK WAIT", "rows_locked": 1, "query": "UPDATE orders SET status = ? WHERE id = ?"},
            {"pid": 4220, "trx_secs": 21, "state": "LOCK WAIT", "rows_locked": 1, "query": "UPDATE orders SET paid_at = NOW() WHERE id = ?"}]}
    return {"waits": [
        {"waiting_pid": 30512, "waiting_query": "UPDATE tasks SET state = ? WHERE id = ?", "wait_secs": 44,
         "blocking_pid": 30477, "blocking_query": "SELECT * FROM tasks WHERE id = ? FOR UPDATE", "blocking_state": "idle in transaction",
         "blocking_trx_secs": 655}],
        "trx": [
        {"pid": 30477, "user_name": "app", "state": "idle in transaction", "trx_secs": 655, "query": "SELECT * FROM tasks WHERE id = ? FOR UPDATE"},
        {"pid": 30512, "user_name": "app", "state": "active", "trx_secs": 44, "query": "UPDATE tasks SET state = ? WHERE id = ?"}]}


def _roots(waits):
    """阻塞源：自己没在等锁、却阻塞了别人的会话（按被阻塞数排序）。"""
    waiting = {str(w.get("waiting_pid")) for w in waits}
    cnt = {}
    for w in waits:
        b = str(w.get("blocking_pid"))
        if b and b != "None" and b not in waiting:
            cnt[b] = cnt.get(b, 0) + 1
    return [{"pid": p, "blocked": n} for p, n in sorted(cnt.items(), key=lambda x: -x[1])][:5]
