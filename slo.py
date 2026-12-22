#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.33 服务等级目标（SLO）与错误预算。

为什么需要它
  告警回答"现在坏没坏"，SLO 回答"这个月还允不允许再坏"。商业化交付里客户问的通常是后者：
  可用率承诺、还剩多少错误预算、按当前速度多久会用完。没有这三个数字，SLA 只能靠口头承诺。

数据来源
  rollups（小时 / 天汇总，由 rollup.py 维护）与 snapshots、site_checks —— 都是平台已有数据，
  不新增采集、不引入第三方依赖，也不改变现有告警行为。

口径
  availability = 成功采集（或网站检查成功）次数 / 总次数，按时间窗口加权；
  error budget = (100 - objective)% 的失败次数；
  burn rate    = 实际失败率 / 允许失败率，1 表示刚好按目标消耗，>1 表示超速；
  eta_seconds  = 按最近 24 小时燃烧速度，剩余预算预计还能撑多久（估算，不是承诺）。

Python 3.6+，仅标准库。
"""
import time

import monitor_db as mdb
import rollup
import storage

KINDS = {"s": "服务器 / 设备", "w": "网站"}
MIN_OBJECTIVE = 90.0
MAX_OBJECTIVE = 99.999
WINDOWS = (7, 30, 90, 365)
BURN_WINDOWS = (("1h", 3600), ("6h", 6 * 3600), ("24h", 86400))
BURN_WARN = 2.0
BURN_CRIT = 6.0
REMAIN_WARN = 20.0
MAX_TARGETS = 500


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS slo_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, kind TEXT NOT NULL, obj TEXT NOT NULL,
        objective REAL NOT NULL, window_days INTEGER NOT NULL DEFAULT 30, enabled INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_slo_obj ON slo_targets(kind, obj)")
    conn.commit()


def clean(conn, data, sid=None):
    ensure_schema(conn)
    out = {}
    kind = str(data.get("kind") or "s")
    if kind not in KINDS:
        raise mdb.ValidationError("监控类型无效")
    obj = str(data.get("obj") or "").strip()
    if not obj:
        raise mdb.ValidationError("请选择监控对象")
    if kind == "s":
        if not conn.execute("SELECT 1 FROM servers WHERE id=?", (obj,)).fetchone():
            raise mdb.ValidationError("监控对象不存在")
    else:
        try:
            int(obj)
        except ValueError:
            raise mdb.ValidationError("网站不存在")
        if not conn.execute("SELECT 1 FROM sites WHERE id=?", (int(obj),)).fetchone():
            raise mdb.ValidationError("网站不存在")
    out["kind"], out["obj"] = kind, obj
    name = str(data.get("name") or "").strip()[:60]
    out["name"] = name or obj
    try:
        objective = float(data.get("objective"))
    except (TypeError, ValueError):
        raise mdb.ValidationError("目标可用率须为数字，例如 99.9")
    if not MIN_OBJECTIVE <= objective <= MAX_OBJECTIVE:
        raise mdb.ValidationError("目标可用率需在 %.0f%% ~ %.3f%% 之间" % (MIN_OBJECTIVE, MAX_OBJECTIVE))
    out["objective"] = round(objective, 3)
    try:
        days = int(data.get("window_days") or 30)
    except (TypeError, ValueError):
        raise mdb.ValidationError("统计窗口无效")
    if days not in WINDOWS:
        raise mdb.ValidationError("统计窗口只能是 %s 天" % " / ".join(str(x) for x in WINDOWS))
    out["window_days"] = days
    out["enabled"] = 1 if data.get("enabled", True) in (True, 1, "1", "true", "on") else 0
    out["note"] = str(data.get("note") or "").strip()[:200]
    return out


def list_targets(conn, enabled_only=False):
    ensure_schema(conn)
    sql = "SELECT * FROM slo_targets" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY kind, obj"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def get(conn, tid):
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM slo_targets WHERE id=?", (tid,)).fetchone()
    return dict(r) if r else None


def save(conn, data, sid=None):
    f = clean(conn, data, sid)
    if sid:
        if not get(conn, sid):
            raise mdb.ValidationError("SLO 不存在")
        conn.execute("UPDATE slo_targets SET name=?, kind=?, obj=?, objective=?, window_days=?, enabled=?, note=? WHERE id=?",
                     (f["name"], f["kind"], f["obj"], f["objective"], f["window_days"], f["enabled"], f["note"], sid))
        conn.commit()
        return get(conn, sid)
    dup = conn.execute("SELECT id FROM slo_targets WHERE kind=? AND obj=?", (f["kind"], f["obj"])).fetchone()
    if dup:
        raise mdb.ValidationError("该对象已有 SLO，请直接编辑")
    if conn.execute("SELECT COUNT(*) FROM slo_targets").fetchone()[0] >= MAX_TARGETS:
        raise mdb.ValidationError("SLO 数量已达上限（%d）" % MAX_TARGETS)
    cur = conn.execute("INSERT INTO slo_targets(name, kind, obj, objective, window_days, enabled, note, created_at) "
                       "VALUES(?,?,?,?,?,?,?,?)",
                       (f["name"], f["kind"], f["obj"], f["objective"], f["window_days"], f["enabled"], f["note"],
                        int(time.time())))
    conn.commit()
    return get(conn, cur.lastrowid)


def delete(conn, tid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM slo_targets WHERE id=?", (tid,)).rowcount
    conn.commit()
    return n


def _avail(conn, kind, obj, start, end, now, cfg, cache=None, objs=None):
    """2.52.1：传入 cache / objs 时同一类型、同一时间窗的所有 SLO 对象一次查完（原来每个目标单独查 4 次）。"""
    try:
        if cache is None:
            summ = rollup.summary(conn, kind, [obj], start, end, now, cfg).get(obj) or {}
        else:
            key = (kind, start, end)
            if key not in cache:
                cache[key] = rollup.summary(conn, kind, sorted(objs.get(kind) or [obj]), start, end, now, cfg)
            summ = cache[key].get(obj) or {}
    except Exception:
        return None, 0
    return summ.get("av"), int(summ.get("n") or 0)


def evaluate(conn, now=None, targets=None):
    """每个 SLO 的可用率、预算消耗、燃烧率与预计耗尽时间。"""
    now = int(now or time.time())
    ensure_schema(conn)
    cfg = storage.current(conn)
    rows = targets if targets is not None else list_targets(conn, enabled_only=True)
    out = []
    cache, objs = {}, {}
    for t in rows:
        objs.setdefault(t["kind"], set()).add(str(t["obj"]))
    for t in rows:
        objective = float(t["objective"])
        allowed = (100.0 - objective) / 100.0
        start = now - int(t["window_days"]) * 86400
        av, n = _avail(conn, t["kind"], str(t["obj"]), start, now, now, cfg, cache, objs)
        item = {"id": t["id"], "name": t["name"], "kind": t["kind"], "kind_label": KINDS.get(t["kind"], t["kind"]),
                "obj": t["obj"], "objective": objective, "window_days": int(t["window_days"]),
                "samples": n, "availability": av, "budget_total": round(100.0, 2),
                "consumed": None, "remaining": None, "burns": {}, "status": "nodata",
                "eta_seconds": None, "note": t.get("note") or "", "enabled": bool(t.get("enabled", 1))}
        if av is None or not n:
            item["status_label"] = "暂无数据"
            out.append(item)
            continue
        bad = (100.0 - max(0.0, min(100.0, float(av)))) / 100.0
        consumed = 100.0 if not allowed else min(100.0, bad / allowed * 100.0)
        remaining = max(0.0, 100.0 - consumed)
        item["consumed"] = round(consumed, 2)
        item["remaining"] = round(remaining, 2)
        worst = 0.0
        for label, span in BURN_WINDOWS:
            av_w, n_w = _avail(conn, t["kind"], str(t["obj"]), now - span, now, now, cfg, cache, objs)
            if av_w is None or not n_w:
                item["burns"][label] = None
                continue
            b = ((100.0 - float(av_w)) / 100.0) / allowed if allowed else 0.0
            item["burns"][label] = round(b, 2)
            worst = max(worst, b)
        b24 = item["burns"].get("24h")
        if remaining <= 0:
            item["status"], item["status_label"] = "exhausted", "预算已用尽"
        elif worst >= BURN_CRIT:
            item["status"], item["status_label"] = "crit", "快速消耗"
        elif worst >= BURN_WARN or remaining <= REMAIN_WARN:
            item["status"], item["status_label"] = "warn", "需要关注"
        else:
            item["status"], item["status_label"] = "ok", "健康"
        if b24 and b24 > 0 and remaining > 0:
            eta = (remaining / 100.0) * int(t["window_days"]) * 86400 / b24
            item["eta_seconds"] = int(min(eta, 365 * 86400))
        out.append(item)
    order = {"exhausted": 0, "crit": 1, "warn": 2, "ok": 3, "nodata": 4}
    out.sort(key=lambda x: (order.get(x["status"], 5), x["name"]))
    return out


def summary(items):
    return {"total": len(items),
            "exhausted": sum(1 for i in items if i["status"] == "exhausted"),
            "crit": sum(1 for i in items if i["status"] == "crit"),
            "warn": sum(1 for i in items if i["status"] == "warn"),
            "ok": sum(1 for i in items if i["status"] == "ok"),
            "nodata": sum(1 for i in items if i["status"] == "nodata")}
