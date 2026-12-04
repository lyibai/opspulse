#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Alert history and maintenance windows (v2.5). Python 3.6, standard library only.

incidents()   pairs "fire" / "resolve" rows of alert_events into incidents (start, end, duration, level, message);
              alert_events exists since v2.4, so history starts at the v2.4 deployment.
maintenance   windows during which alerts are still recorded but not notified (alerts.run_notifications);
              target = a server id, "site:<id>", or "*" for everything.
"""
import time

import monitor_db as mdb

MAX_WINDOW = 7 * 86400
MAX_INCIDENTS = 3000


# ------------------------------------------------------------------ names
def target_names(conn):
    names = {"*": "全部服务器与网站"}
    for s in mdb.list_servers(conn):
        names[s["id"]] = s["name"]
    for r in conn.execute("SELECT id, name FROM sites"):
        names["site:%d" % r["id"]] = "网站 " + r["name"]
    return names


# ------------------------------------------------------------------ incidents
def incidents(conn, since, until=None, server="", level="", status=""):
    until = int(until or time.time())
    rows = conn.execute("SELECT * FROM alert_events WHERE ts>=? AND ts<=? ORDER BY ts, id", (since, until)).fetchall()
    open_, out = {}, []
    for e in rows:
        k = (e["server_id"], e["key"])
        if e["kind"] == "fire":
            if k in open_:                             # fired again without a resolve (should not happen): close it
                out.append(open_.pop(k))
            open_[k] = {"server_id": e["server_id"], "key": e["key"], "level": e["level"], "message": e["message"],
                        "start": e["ts"], "end": None, "silenced": bool(e["silenced"])}
        else:
            inc = open_.pop(k, None)
            if inc is None:                            # started before the range: find its fire
                f = conn.execute("SELECT * FROM alert_events WHERE server_id=? AND key=? AND kind='fire' AND ts<? "
                                 "ORDER BY ts DESC LIMIT 1", (e["server_id"], e["key"], since)).fetchone()
                inc = {"server_id": e["server_id"], "key": e["key"], "level": e["level"], "message": e["message"],
                       "start": f["ts"] if f else None, "end": None, "silenced": bool(f["silenced"]) if f else False}
            inc["end"] = e["ts"]
            out.append(inc)
    # still open: those in the range, plus older ones still in alert_state
    out.extend(open_.values())
    seen = {(i["server_id"], i["key"]) for i in out if i["end"] is None}
    for st in conn.execute("SELECT * FROM alert_state WHERE since<?", (since,)):
        k = (st["server_id"], st["key"])
        if k not in seen:
            out.append({"server_id": k[0], "key": k[1], "level": st["level"], "message": st["message"],
                         "start": st["since"], "end": None, "silenced": False})
    # the level of a still-open incident may have changed since it fired
    cur = {(r["server_id"], r["key"]): r for r in conn.execute("SELECT * FROM alert_state")}
    names = target_names(conn)
    now = int(time.time())
    res = []
    for i in out:
        if i["end"] is None and (i["server_id"], i["key"]) in cur:
            c = cur[(i["server_id"], i["key"])]
            i["level"], i["message"] = c["level"], c["message"]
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
    by = {}
    for i in items:
        by[i["server_name"]] = by.get(i["server_name"], 0) + 1
    return {"total": len(items), "crit": sum(1 for i in items if i["level"] == "crit"),
            "warn": sum(1 for i in items if i["level"] == "warn"), "open": sum(1 for i in items if i["end"] is None),
            "silenced": sum(1 for i in items if i["silenced"]),
            "avg_duration": int(sum(done) / len(done)) if done else None,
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
