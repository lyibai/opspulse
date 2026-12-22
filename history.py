#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Alert history and maintenance windows (v2.5). Python 3.6, standard library only.

incidents()   pairs "fire" / "resolve" rows of alert_events into incidents (start, end, duration, level, message);
              alert_events exists since v2.4, so history starts at the v2.4 deployment.
maintenance   windows during which alerts are still recorded but not notified (alerts.run_notifications);
              target = a server id, "site:<id>", or "*" for everything.
"""
import csv
import re
import io
import time

import monitor_db as mdb

MAX_WINDOW = 7 * 86400
MAX_INCIDENTS = 3000
MAX_AUDIT_DAYS = 3650
MAX_AUDIT_LIMIT = 1000


# ------------------------------------------------------------------ audit search and export
def _audit_int(args, key, default, minimum, maximum):
    raw = args.get(key)
    if raw in (None, ""):
        raw = default
    if raw is None:
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise mdb.ValidationError("%s 参数无效" % key)
    if not minimum <= value <= maximum:
        raise mdb.ValidationError("%s 参数无效" % key)
    return value


def _audit_text(args, key, maximum):
    value = str(args.get(key) or "").strip()
    if len(value) > maximum:
        raise mdb.ValidationError("%s 参数过长" % key)
    return value


def audit_filters(args, export=False):
    return {
        "days": _audit_int(args, "days", 0, 0, MAX_AUDIT_DAYS),
        "q": _audit_text(args, "q", 200),
        "username": _audit_text(args, "username", 40),
        "action": _audit_text(args, "action", 80),
        # Exports are unlimited by default. An explicitly requested limit is reported in response headers.
        "limit": _audit_int(args, "limit", None if export else 500, 1, MAX_AUDIT_LIMIT),
    }


def audit_search(conn, filters, now=None, tenant_id=None):
    where, params = [], []
    if tenant_id is not None:
        where.append("tenant_id=?")
        params.append(int(tenant_id))
    if filters["days"]:
        now = int(now or time.time())
        where.append("ts>=?")
        params.append(now - filters["days"] * 86400)
    if filters["q"]:                                                   # 2.52.1：% _ 按字面匹配
        like = "%" + filters["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(" + " OR ".join("%s LIKE ? ESCAPE '\\'" % c for c in ("username", "ip", "action", "target", "detail")) + ")")
        params.extend([like] * 5)
    if filters["username"]:
        where.append("username=?")
        params.append(filters["username"])
    if filters["action"]:
        where.append("action=?")
        params.append(filters["action"])
    condition = (" WHERE " + " AND ".join(where)) if where else ""
    total = int(conn.execute("SELECT COUNT(*) FROM audit_log" + condition, params).fetchone()[0])
    sql = "SELECT ts, username, ip, action, target, detail FROM audit_log" + condition + " ORDER BY id DESC"
    row_params = list(params)
    if filters["limit"] is not None:
        sql += " LIMIT ?"
        row_params.append(filters["limit"])
    rows = [dict(r) for r in conn.execute(sql, row_params)]
    return rows, total


_NUM = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?%?$")


def _csv_cell(value):
    """防 CSV 公式注入：以 = + - @ 制表符 回车开头的文字前加 '（2.52.1：纯数字如 -3.5、+12% 不加，免得数值变文本）。"""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = "" if value is None else str(value)
    s = text.lstrip(" ")
    if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NUM.match(s.strip()):
        return "'" + text
    return text


def csv_row(values):
    return [_csv_cell(v) for v in values]


_FACETS = {}


def audit_facets(conn, tenant_id=None, limit=300, days=180, ttl=60):
    """2.52.1：操作日志筛选下拉用的账号与操作类型（按次数从多到少）。
    只统计近 days 天（走 ts 索引），结果缓存 ttl 秒，日志很大时也不拖慢页面。"""
    now = time.time()
    hit = _FACETS.get(tenant_id)
    if hit and now - hit[0] < ttl:
        return hit[1]
    where, p = ["ts>=?"], [int(now) - days * 86400]
    if tenant_id is not None:
        where.append("tenant_id=?")
        p.append(int(tenant_id))
    cond = "WHERE " + " AND ".join(where)
    users = [r[0] for r in conn.execute("SELECT username FROM audit_log %s GROUP BY username ORDER BY COUNT(*) DESC LIMIT %d" % (cond, limit), p) if r[0]]
    actions = [r[0] for r in conn.execute("SELECT action FROM audit_log %s GROUP BY action ORDER BY COUNT(*) DESC LIMIT %d" % (cond, limit), p) if r[0]]
    out = {"users": sorted(users), "actions": actions}
    if len(_FACETS) > 200:
        _FACETS.clear()
    _FACETS[tenant_id] = (now, out)
    return out


def audit_csv(rows):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(["时间", "账号", "IP", "action", "target", "detail"])
    for row in rows:
        values = [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(row["ts"]))),
                  row["username"], row["ip"], row["action"], row["target"], row["detail"]]
        writer.writerow([_csv_cell(v) for v in values])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


# ------------------------------------------------------------------ names
def target_names(conn):
    names = {"*": "全部服务器与网站"}
    for s in mdb.list_servers(conn):
        names[s["id"]] = s["name"]
    for r in conn.execute("SELECT id, name FROM sites"):
        names["site:%d" % r["id"]] = "网站 " + r["name"]
    try:
        for r in conn.execute("SELECT id, name FROM trace_rules"):
            names["trace:%d" % r["id"]] = "Trace " + r["name"]
    except Exception:
        pass
    return names


# ------------------------------------------------------------------ incidents
def _incident(event):
    tenant_id = event["tenant_id"] if "tenant_id" in event.keys() else 0
    return {"server_id": event["server_id"], "key": event["key"], "level": event["level"],
            "message": event["message"], "start": event["ts"], "end": None, "tenant_id": int(tenant_id or 0),
            "silenced": bool(event["silenced"]), "ack_at": None, "ack_by": "", "ack_note": ""}


def _set_ack(inc, ts, actor, note):
    inc["ack_at"], inc["ack_by"], inc["ack_note"] = ts, actor or "", note or ""


def _prior_incident(conn, event, since):
    # The fire (and possibly the acknowledgement) can precede the requested window.
    f = conn.execute("SELECT * FROM alert_events WHERE server_id=? AND key=? AND kind='fire' AND ts<? "
                     "ORDER BY ts DESC, id DESC LIMIT 1", (event["server_id"], event["key"], since)).fetchone()
    return _incident(f) if f else None


def _fill_prior_ack(conn, inc, before):
    if inc.get("ack_at") or not inc.get("start"):
        return
    a = conn.execute("SELECT * FROM alert_events WHERE server_id=? AND key=? AND kind='ack' AND ts>=? AND ts<=? "
                     "ORDER BY ts DESC, id DESC LIMIT 1",
                     (inc["server_id"], inc["key"], inc["start"], before)).fetchone()
    if a:
        _set_ack(inc, a["ts"], a["actor"], a["detail"])


def incidents(conn, since, until=None, server="", level="", status=""):
    until = int(until or time.time())
    rows = conn.execute("SELECT * FROM alert_events WHERE ts>=? AND ts<=? ORDER BY ts, id", (since, until)).fetchall()
    open_, out = {}, []
    for e in rows:
        k = (e["server_id"], e["key"])
        if e["kind"] == "fire":
            if k in open_:                             # fired again without a resolve (should not happen): close it
                out.append(open_.pop(k))
            open_[k] = _incident(e)
        elif e["kind"] == "ack":
            inc = open_.get(k)
            if inc is None:
                inc = _prior_incident(conn, e, since)
                if inc is None:
                    continue                         # an ack alone must never invent or resolve an incident
                open_[k] = inc
            _set_ack(inc, e["ts"], e["actor"], e["detail"])
        elif e["kind"] == "resolve":
            inc = open_.pop(k, None)
            if inc is None:                            # started before the range: find its fire
                inc = _prior_incident(conn, e, since)
                if inc is None:                        # preserve legacy orphan resolves (no matching fire was stored)
                    inc = _incident(e)
                    inc["start"], inc["silenced"] = None, False
            _fill_prior_ack(conn, inc, e["ts"])
            inc["end"] = e["ts"]
            out.append(inc)
        # Other event kinds (for example escalation) annotate operations, not incident recovery.
    # still open: those in the range, plus older ones still in alert_state
    out.extend(open_.values())
    seen = {(i["server_id"], i["key"]) for i in out if i["end"] is None}
    for st in conn.execute("SELECT * FROM alert_state WHERE since<?", (since,)):
        k = (st["server_id"], st["key"])
        if k not in seen:
            event = conn.execute("SELECT tenant_id FROM alert_events WHERE server_id=? AND key=? ORDER BY ts DESC,id DESC LIMIT 1",
                                 (k[0], k[1])).fetchone()
            inc = {"server_id": k[0], "key": k[1], "level": st["level"], "message": st["message"],
                   "start": st["since"], "end": None, "tenant_id": int(event[0] or 0) if event else 0,
                   "silenced": False, "ack_at": None, "ack_by": "", "ack_note": ""}
            if st["ack_at"]:
                _set_ack(inc, st["ack_at"], st["ack_by"], st["ack_note"])
            out.append(inc)
    # the level, message and acknowledgement of a still-open incident may have changed since it fired
    cur = {(r["server_id"], r["key"]): r for r in conn.execute("SELECT * FROM alert_state")}
    names = target_names(conn)
    now = int(time.time())
    res = []
    for i in out:
        if i["end"] is None and (i["server_id"], i["key"]) in cur:
            c = cur[(i["server_id"], i["key"])]
            i["level"], i["message"] = c["level"], c["message"]
            if c["ack_at"]:
                _set_ack(i, c["ack_at"], c["ack_by"], c["ack_note"])
            else:
                _set_ack(i, None, "", "")
        i["server_name"] = names.get(i["server_id"], i["server_id"])
        i["duration"] = ((i["end"] or now) - i["start"]) if i["start"] else None
        if server and i["server_id"] != server:
            continue
        if level and i["level"] != level:
            continue
        if status == "open" and i["end"] is not None or status == "resolved" and i["end"] is None:
            continue
        res.append(i)
    res.sort(key=lambda i: -(i["start"] or 0))
    return res[:MAX_INCIDENTS]


def summary(items):
    done = [i["duration"] for i in items if i["end"] and i["duration"] is not None]
    acked = [i["ack_at"] - i["start"] for i in items
             if i.get("ack_at") and i.get("start") is not None]
    by = {}
    for i in items:
        by[i["server_name"]] = by.get(i["server_name"], 0) + 1
    return {"total": len(items), "crit": sum(1 for i in items if i["level"] == "crit"),
            "warn": sum(1 for i in items if i["level"] == "warn"), "open": sum(1 for i in items if i["end"] is None),
            "open_unacked": sum(1 for i in items if i["end"] is None and not i.get("ack_at")),
            "silenced": sum(1 for i in items if i["silenced"]),
            "avg_duration": int(sum(done) / len(done)) if done else None,
            "avg_ack_seconds": int(sum(acked) / len(acked)) if acked else None,
            "top": sorted(by.items(), key=lambda x: -x[1])[:5]}


# ------------------------------------------------------------------ maintenance windows
def clean_window(conn, data, now=None):
    now = int(now or time.time())
    target = str(data.get("target", "")).strip()
    if target not in target_names(conn):
        raise mdb.ValidationError("请选择服务器或网站")
    try:
        start = int(data.get("start") or now)
        end = int(data.get("end") or 0)
        if not end and data.get("minutes"):
            end = start + int(data["minutes"]) * 60
    except (TypeError, ValueError):
        raise mdb.ValidationError("时间格式无效")
    if start < now - 300:
        start = now
    if end <= start:
        raise mdb.ValidationError("结束时间必须晚于开始时间")
    if end - start > MAX_WINDOW:
        raise mdb.ValidationError("维护窗口最长 7 天")
    if start > now + 30 * 86400:
        raise mdb.ValidationError("最多提前 30 天安排")
    reason = str(data.get("reason", "")).strip()[:200]
    if not reason:
        raise mdb.ValidationError("请填写原因（如：系统升级、重启）")
    return {"target": target, "start": start, "end": end, "reason": reason}


def windows(conn, include_past_days=7, now=None):
    now = int(now or time.time())
    names = target_names(conn)
    out = []
    for r in conn.execute("SELECT * FROM maintenance WHERE end>=? ORDER BY start DESC", (now - include_past_days * 86400,)):
        w = dict(r)
        w["target_name"] = names.get(w["target"], w["target"])
        w["state"] = "active" if w["start"] <= now < w["end"] else ("upcoming" if w["start"] > now else "ended")
        out.append(w)
    return out


def active_map(conn, now=None):
    """{target: {"until", "reason"}} for windows active now."""
    now = int(now or time.time())
    out = {}
    for r in conn.execute("SELECT target, end, reason FROM maintenance WHERE start<=? AND end>? ORDER BY end", (now, now)):
        out[r["target"]] = {"until": r["end"], "reason": r["reason"]}
    return out


def in_range(conn, since, until):
    names = target_names(conn)
    return [dict(r, target_name=names.get(r["target"], r["target"])) for r in conn.execute(
        "SELECT * FROM maintenance WHERE start<? AND end>? ORDER BY start", (until, since))]
