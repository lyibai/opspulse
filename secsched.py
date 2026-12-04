#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
When automatic security checks may run (v2.15.2). Pure decisions: secscan.run_due() asks these functions and
keeps doing the work one server at a time.

  schedule   per check type (baseline / lynis / vuln / exposure):
             mode daily | weekly (chosen weekdays) | monthly (day of month) | manual (never automatic),
             time window start–end hour (monitoring server time).
  blackout   dates with no automatic checks at all, e.g. month-end close or a busy season.
  skip_maint no automatic checks for a server (or everything) inside an active maintenance window.
  policy     per server or per group (inherited by subgroups) for lynis / vuln / baseline:
             "" follow the schedule, "weekly" / "monthly" at most once per 7 / 28 days, "manual" never automatic.
             The server's own setting wins, then the nearest group up the tree.
Manual checks on the page and AI re-scans are never limited by any of this.
Python 3.6+, standard library only.
"""
import json
import re
import time

import monitor_db as mdb

KINDS = ("baseline", "lynis", "vuln", "exposure")
POLICY_KINDS = ("baseline", "lynis", "vuln")
MODES = ("daily", "weekly", "monthly", "manual")
POLICY = {"": 1, "weekly": 7, "monthly": 28, "manual": None}
ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]                 # Monday = 0
DEFAULT_SCHEDULE = {
    "baseline": {"mode": "daily", "days": ALL_DAYS, "mday": 1, "start": 0, "end": 24},
    "lynis": {"mode": "manual", "days": [6], "mday": 1, "start": 3, "end": 6},       # heavy: weekly at most
    "vuln": {"mode": "daily", "days": ALL_DAYS, "mday": 1, "start": 2, "end": 5},
    "exposure": {"mode": "daily", "days": ALL_DAYS, "mday": 1, "start": 0, "end": 24},
}
GAP_SAME_SERVER = 1800                            # Lynis and the CVE scan of one server never back to back


def schedule_from(raw):
    """Schedule from stored settings; settings saved before v2.15.2 (three switches + one window) are converted."""
    sch = {k: dict(v) for k, v in DEFAULT_SCHEDULE.items()}
    stored = raw.get("schedule") if isinstance(raw.get("schedule"), dict) else None
    if stored:
        for k in KINDS:
            if isinstance(stored.get(k), dict):
                try:
                    sch[k] = clean_kind(stored[k])
                except mdb.ValidationError:
                    pass
        return sch
    ws, we = raw.get("window_start", 2), raw.get("window_end", 6)
    if "lynis" in raw:
        sch["lynis"].update(mode="daily" if raw["lynis"] else "manual", start=ws, end=we)
    if "vuln" in raw:
        sch["vuln"].update(mode="daily" if raw["vuln"] else "manual", start=ws, end=we)
    if "exposure" in raw:
        sch["exposure"]["mode"] = "daily" if raw["exposure"] else "manual"
    return sch


def clean_kind(d):
    mode = str(d.get("mode") or "daily")
    if mode not in MODES:
        raise mdb.ValidationError("未知的检查频率")
    try:
        days = sorted({int(x) for x in (d.get("days") if d.get("days") is not None else ALL_DAYS)})
        mday, start, end = int(d.get("mday", 1)), int(d.get("start", 0)), int(d.get("end", 24))
    except (TypeError, ValueError):
        raise mdb.ValidationError("检查时间格式不正确")
    if any(x < 0 or x > 6 for x in days) or (mode == "weekly" and not days):
        raise mdb.ValidationError("每周检查须至少选择一天")
    if not 1 <= mday <= 28:
        raise mdb.ValidationError("每月检查日须在 1–28 号之间")
    if not (0 <= start <= 23 and 1 <= end <= 24 and start < end):
        raise mdb.ValidationError("检查时段：开始时间须早于结束时间（0–24 点）")
    return {"mode": mode, "days": days or ALL_DAYS, "mday": mday, "start": start, "end": end}


def clean_schedule(data):
    out = {}
    for k in KINDS:
        out[k] = clean_kind(data.get(k) or DEFAULT_SCHEDULE[k])
    return out


_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def clean_blackout(rows):
    out = []
    for r in rows or []:
        a, b = str(r.get("from") or "").strip(), str(r.get("to") or r.get("from") or "").strip()
        if not _DATE.match(a) or not _DATE.match(b):
            raise mdb.ValidationError("不检查的日期格式应为 YYYY-MM-DD")
        try:
            time.strptime(a, "%Y-%m-%d")
            time.strptime(b, "%Y-%m-%d")
        except ValueError:
            raise mdb.ValidationError("不检查的日期无效")
        if b < a:
            raise mdb.ValidationError("不检查的日期：结束日期不能早于开始日期")
        out.append({"from": a, "to": b, "note": str(r.get("note") or "").strip()[:60]})
    if len(out) > 50:
        raise mdb.ValidationError("不检查的日期最多 50 段")
    return out


def in_blackout(blackout, now):
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    return any(r["from"] <= day <= r["to"] for r in blackout or [])


def slot_open(sch, now):
    """Does the kind's schedule allow an automatic run at this moment (ignoring intervals)?"""
    if sch["mode"] == "manual":
        return False
    t = time.localtime(now)
    if not sch["start"] <= t.tm_hour < sch["end"]:
        return False
    if sch["mode"] == "weekly" and t.tm_wday not in sch["days"]:
        return False
    if sch["mode"] == "monthly" and t.tm_mday != sch["mday"]:
        return False
    return True


def next_slot(sch, blackout, now, horizon_days=62):
    """Start of the next hour in which the kind may run automatically (None = manual / nothing within the horizon)."""
    if sch["mode"] == "manual":
        return None
    t = int(now) - int(now) % 3600
    for _ in range(horizon_days * 24):
        if slot_open(sch, max(t, now)) and not in_blackout(blackout, t):
            return max(t, int(now))
        t += 3600
    return None


# ------------------------------------------------------------------ per server / group policy
def load_policy(conn):
    try:
        raw = json.loads(mdb.get_meta(conn, "secscan_policy") or "{}")
    except ValueError:
        raw = {}
    return {"servers": raw.get("servers") or {}, "groups": raw.get("groups") or {}}


def clean_policy(data):
    out = {}
    for k in POLICY_KINDS:
        v = str(data.get(k) or "")
        if v not in POLICY:
            raise mdb.ValidationError("未知的自动检查设置")
        if v:
            out[k] = v
    return out


def set_policy(conn, target, values):
    pol = load_policy(conn)
    kind, _, key = target.partition(":")
    if kind not in ("server", "group") or not key:
        raise mdb.ValidationError("对象不正确")
    bucket = pol["servers" if kind == "server" else "groups"]
    if values:
        bucket[key] = values
    else:
        bucket.pop(key, None)
    mdb.set_meta(conn, "secscan_policy", json.dumps(pol))
    return pol


def effective(policy, server, groups_by_id, kind):
    """(value, source) for one server and kind: own setting, else nearest group up the tree, else ""."""
    own = policy["servers"].get(server["id"], {})
    if kind in own:
        return own[kind], "server"
    gid, seen = server.get("group_id"), set()
    while gid and gid not in seen:
        seen.add(gid)
        g = policy["groups"].get(str(gid), {})
        if kind in g:
            return g[kind], "group:%s" % gid
        gid = (groups_by_id.get(gid) or {}).get("parent_id")
    return "", ""


def interval_days(value):
    return POLICY.get(value, 1)


def maint_targets(conn, now):
    return {r[0] for r in conn.execute("SELECT target FROM maintenance WHERE start<=? AND end>?", (int(now), int(now)))}


def due(kind, server, last, cfg, policy, groups_by_id, now, maint):
    """Should `kind` run automatically for `server` now? last = the stored result dict (or None)."""
    sch = cfg["schedule"][kind]
    if not slot_open(sch, now) or in_blackout(cfg.get("blackout"), now):
        return False
    if cfg.get("skip_maint", True) and server is not None and ("*" in maint or server["id"] in maint):
        return False
    days = 1
    if server is not None and kind in POLICY_KINDS:
        days = interval_days(effective(policy, server, groups_by_id, kind)[0])
        if days is None:
            return False
    if not last:
        return True
    age = now - (last.get("failed_ts") or last.get("ts") or 0) if last.get("error") else now - last.get("ts", 0)
    if not last.get("ok") or last.get("error"):
        return age >= 6 * 3600                    # failed recently: retry after 6 hours (inside the window)
    return age >= days * 86400 - 7200             # a little early so a fixed daily slot does not drift
