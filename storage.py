#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Data retention and disk space (v2.15). Runs from the collector about once an hour; heavier steps once a day.

  * snapshots   full detail (processes, ports, disks ...) is kept for `detail_days`; after that only the compact trend
                metrics (column m) stay. After 7 days the trend is thinned to one row per server per 10 minutes.
                Rows older than `snapshot_days` are deleted.
  * summaries   (1.5.0) hourly summaries of servers and websites for `hourly_days`, daily ones for `daily_years`
                (rollup.py), so trends and availability stay viewable for years.
  * logs        audit log, alert history, finished maintenance, upload records: `audit_days`; AI chats: `ai_days`;
                terminal recordings: `term_days` and at most `term_mb` in total; website checks: `snapshot_days`;
                alert history and maintenance: `alert_days`; daily security scores: `daily_years`.
  * orphans     data of deleted servers / sites (alert state, scan results, decisions, snapshots).
  * files       Trivy scan cache (everything except the vulnerability database), stale temporary SBOM files.
  * database    WAL checkpoint daily; SQLite never gives deleted space back by itself, so the file is switched to
                incremental auto-vacuum once (a VACUUM at night, only when there is room for it) and then trimmed daily.
  * low disk    when the disk holding the database is below `min_free_pct` free (or 1 GB), retention is tightened
                automatically (detail 1 day, history 14 days, recordings 7 days) until there is room again.

Nothing here touches the monitored servers. Python 3.6+, standard library only.
"""
import glob
import json
import os
import shutil
import tempfile
import time

import monitor_db as mdb

DAY = 86400
DEFAULTS = {"snapshot_days": 30, "detail_days": 3, "audit_days": 180, "ai_days": 90, "term_days": 30, "term_mb": 500,
            "min_free_pct": 10, "hourly_days": 365, "daily_years": 5, "alert_days": 1095, "fy_start": 1}
LIMITS = {"snapshot_days": (7, 365), "detail_days": (1, 30), "audit_days": (30, 3650), "ai_days": (7, 365),
          "term_days": (3, 180), "term_mb": (50, 20000), "min_free_pct": (3, 50), "hourly_days": (90, 1095),
          "daily_years": (1, 10), "alert_days": (30, 3650), "fy_start": (1, 12)}
# 1.5.0 / v2.19: how far back the trend views open by default ("24h", "7d", "mtd" ...); see VIEWS
VIEWS = ("6h", "24h", "72h", "7d", "30d", "90d", "mtd", "qtd", "ytd", "1y", "3y")
VIEW_DEFAULT = "72h"
THIN_AFTER_DAYS = 7
THIN_BUCKET = 600                      # seconds
HOURLY = 3600


def load_settings(conn):
    try:
        raw = json.loads(mdb.get_meta(conn, "storage") or "{}")
    except ValueError:
        raw = {}
    out = dict(DEFAULTS)
    out["view_default"] = VIEW_DEFAULT
    for k, v in raw.items():
        if k in DEFAULTS:
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                pass
    if raw.get("view_default") in VIEWS:
        out["view_default"] = raw["view_default"]
    if "alert_days" not in raw and "audit_days" in raw:      # before 1.5.0 alert history followed the audit days
        out["alert_days"] = max(out["audit_days"], DEFAULTS["alert_days"])
    return out


def clean_settings(data):
    out = dict(DEFAULTS)
    for k, (lo, hi) in LIMITS.items():
        try:
            v = int(data.get(k, DEFAULTS[k]))
        except (TypeError, ValueError):
            raise mdb.ValidationError("数值格式不正确")
        if not lo <= v <= hi:
            raise mdb.ValidationError("取值超出范围：%s 应在 %d–%d 之间" % (LABEL.get(k, k), lo, hi))
        out[k] = v
    view = data.get("view_default", VIEW_DEFAULT)
    if view not in VIEWS:
        raise mdb.ValidationError("默认查看范围无效")
    out["view_default"] = view
    if out["detail_days"] > out["snapshot_days"]:
        raise mdb.ValidationError("完整明细的保留天数不能超过监控数据的保留天数")
    return out


LABEL = {"snapshot_days": "监控数据保留天数", "detail_days": "完整明细保留天数", "audit_days": "日志保留天数",
         "ai_days": "AI 对话保留天数", "term_days": "终端录像保留天数", "term_mb": "终端录像总量上限",
         "min_free_pct": "磁盘剩余空间下限", "hourly_days": "小时汇总保留天数", "daily_years": "日汇总保留年数",
         "alert_days": "告警历史保留天数", "fy_start": "财年起始月份"}


def effective(cfg, low_disk):
    """Settings actually applied: tightened while the disk is short of space."""
    if not low_disk:
        return dict(cfg)
    e = dict(cfg)
    e["detail_days"] = 1
    e["snapshot_days"] = min(cfg["snapshot_days"], 14)
    e["term_days"] = min(cfg["term_days"], 7)
    e["term_mb"] = min(cfg["term_mb"], 100)
    e["ai_days"] = min(cfg["ai_days"], 30)
    e["hourly_days"] = min(cfg["hourly_days"], 90)     # the daily summaries are small and stay
    return e


def current(conn=None):
    """Settings in force now (tightened while the disk is short of space)."""
    own = conn is None
    conn = conn or mdb.connect()
    try:
        cfg = load_settings(conn)
        low = mdb.get_meta(conn, "storage_low") == "1"
    finally:
        if own:
            conn.close()
    return effective(cfg, low)


def snapshot_days():
    return current()["snapshot_days"]


# ------------------------------------------------------------------ measurements
def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def dir_size(path):
    total = 0
    for root, dirs, files in os.walk(path):
        for f in files:
            total += _size(os.path.join(root, f))
    return total


def disk(path):
    try:
        st = os.statvfs(os.path.dirname(os.path.abspath(path)) or "/")
    except OSError:
        return None
    total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
    return {"total": total, "free": free, "pct_free": round(100.0 * free / total, 1) if total else None}


def low_disk(cfg, d=None):
    d = d or disk(mdb.DB_PATH)
    if not d or not d["total"]:
        return False
    return d["pct_free"] < cfg["min_free_pct"] or d["free"] < 1024 ** 3


def _tools_dir():
    import secscan
    return secscan.TOOLS_DIR


def _term_dir():
    import terminal
    return terminal.LOG_DIR


def _stage_dir():
    import uploads
    return uploads.STAGE_DIR


def usage(conn):
    page = conn.execute("PRAGMA page_size").fetchone()[0]
    pages = conn.execute("PRAGMA page_count").fetchone()[0]
    free = conn.execute("PRAGMA freelist_count").fetchone()[0]
    counts = {}
    for t in ("snapshots", "site_checks", "rollups", "audit_log", "alert_events", "ai_chats", "uploads", "sec_history",
              "sec_state", "tickets"):
        try:
            counts[t] = conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
        except Exception:
            counts[t] = None
    detail = conn.execute("SELECT COUNT(*) FROM snapshots WHERE data IS NOT NULL").fetchone()[0]
    oldest = conn.execute("SELECT MIN(ts) FROM snapshots").fetchone()[0]
    return {"db": _size(mdb.DB_PATH), "wal": _size(mdb.DB_PATH + "-wal"), "db_free": page * free, "db_pages": page * pages,
            "auto_vacuum": conn.execute("PRAGMA auto_vacuum").fetchone()[0], "rows": counts, "detail_rows": detail,
            "oldest": oldest, "term_logs": dir_size(_term_dir()), "staging": dir_size(_stage_dir()),
            "sectools": dir_size(_tools_dir()), "disk": disk(mdb.DB_PATH)}


# ------------------------------------------------------------------ the steps
def compact_snapshots(conn, cfg, now):
    """Drop the full JSON of snapshots older than detail_days, keeping (or deriving) the trend metrics."""
    cut = now - cfg["detail_days"] * DAY
    for _ in range(50):                              # rows from before v2.13 have no trend column yet (batches of 5000)
        rows = conn.execute("SELECT id, data FROM snapshots WHERE ts < ? AND m IS NULL AND data IS NOT NULL LIMIT 5000",
                            (cut,)).fetchall()
        if not rows:
            break
        for r in rows:
            try:
                m = mdb.trend_metrics(json.loads(r["data"]))
            except (ValueError, TypeError, AttributeError):
                m = "{}"
            conn.execute("UPDATE snapshots SET m=? WHERE id=?", (m, r["id"]))
        conn.commit()
    n = conn.execute("UPDATE snapshots SET data=NULL WHERE ts < ? AND data IS NOT NULL AND m IS NOT NULL", (cut,)).rowcount
    return n


DETAIL_FULL_SECS = 2 * 3600        # 1.7.0: every sample keeps its full detail for the latest two hours ...
def detail_sample():
    """... after that one full snapshot per object per DETAIL_SAMPLE seconds (default an hour; 300 = keep all).
    The trend metrics (column m) of every sample are kept regardless."""
    try:
        v = int(os.environ.get("MONITOR_DETAIL_SAMPLE") or 3600)
    except ValueError:
        v = 3600
    return max(300, min(86400, v))


def sample_detail(conn, now):
    """1.7.0: drop the full JSON of all but one snapshot per object and hour once it is older than two hours, an
    hour at a time from where the last run stopped. With 1,000 objects this keeps ~2.4 GB of detail per three days
    down to ~0.2 GB; the latest snapshot, the hourly detail and every trend value stay."""
    step = detail_sample()
    if step <= 300:
        return 0
    cut = (now - DETAIL_FULL_SECS) // step * step
    start = int(mdb.get_meta(conn, "detail_upto") or 0)
    if not start:
        first = conn.execute("SELECT MIN(ts) FROM snapshots WHERE data IS NOT NULL").fetchone()[0]
        start = (first or cut) // step * step
    done, steps = 0, 0
    while start < cut and steps < 200:
        end = start + step
        done += conn.execute(
            "UPDATE snapshots SET data=NULL WHERE ts >= ? AND ts < ? AND data IS NOT NULL AND m IS NOT NULL AND id NOT IN "
            "(SELECT MIN(id) FROM snapshots WHERE ts >= ? AND ts < ? AND data IS NOT NULL GROUP BY server_id)",
            (start, end, start, end)).rowcount
        start, steps = end, steps + 1
        if steps % 20 == 0:
            conn.commit()
    mdb.set_meta(conn, "detail_upto", str(int(start)))
    return done


def thin_snapshots(conn, now):
    """One row per server per 10 minutes (per ok / failed) for data older than 7 days, a day at a time."""
    cut = now - THIN_AFTER_DAYS * DAY
    start = int(mdb.get_meta(conn, "thin_upto") or 0)
    if not start:
        first = conn.execute("SELECT MIN(ts) FROM snapshots").fetchone()[0]
        start = first or cut
    removed, steps = 0, 0
    while start < cut and steps < 40:
        end = min(start + DAY, cut)
        removed += conn.execute(
            "DELETE FROM snapshots WHERE ts >= ? AND ts < ? AND id NOT IN (SELECT MIN(id) FROM snapshots "
            "WHERE ts >= ? AND ts < ? GROUP BY server_id, ts / %d, ok)" % THIN_BUCKET, (start, end, start, end)).rowcount
        start, steps = end, steps + 1
    mdb.set_meta(conn, "thin_upto", str(int(start)))
    return removed


def purge(conn, cfg, now):
    n = {}
    a = now - cfg["audit_days"] * DAY
    n["snapshots"] = conn.execute("DELETE FROM snapshots WHERE ts < ?", (now - cfg["snapshot_days"] * DAY,)).rowcount
    n["site_checks"] = conn.execute("DELETE FROM site_checks WHERE ts < ?", (now - cfg["snapshot_days"] * DAY,)).rowcount
    n["audit_log"] = conn.execute("DELETE FROM audit_log WHERE ts < ?", (a,)).rowcount
    al = now - cfg["alert_days"] * DAY                  # 1.5.0: alert history has its own (longer) retention
    n["alert_events"] = conn.execute("DELETE FROM alert_events WHERE ts < ?", (al,)).rowcount
    conn.execute("DELETE FROM sessions WHERE expires < ?", (now - 7 * DAY,))
    conn.execute("DELETE FROM maintenance WHERE end < ?", (al,))
    ai_cut = now - cfg["ai_days"] * DAY
    conn.execute("DELETE FROM ai_actions WHERE chat_id IN (SELECT id FROM ai_chats WHERE updated_at < ?)", (ai_cut,))
    n["ai_chats"] = conn.execute("DELETE FROM ai_chats WHERE updated_at < ? AND status NOT IN ('running','waiting')",
                                 (ai_cut,)).rowcount
    try:                                               # v2.17.2: attachments go with their chat; unused ones after a day
        n["ai_files"] = conn.execute("DELETE FROM ai_files WHERE (chat_id='' AND created_at < ?) OR (chat_id<>'' AND "
                                     "chat_id NOT IN (SELECT id FROM ai_chats))", (now - DAY,)).rowcount
    except Exception:
        pass
    try:
        conn.execute("DELETE FROM upload_targets WHERE upload_id IN (SELECT id FROM uploads WHERE created_at < ?)", (a,))
        conn.execute("DELETE FROM uploads WHERE created_at < ? AND status NOT IN ('uploading','transferring')", (a,))
    except Exception:
        pass
    try:
        conn.execute("DELETE FROM sec_history WHERE day < ?",          # daily scores: as long as the daily summaries
                     (time.strftime("%Y-%m-%d", time.localtime(now - cfg["daily_years"] * 366 * DAY)),))
        conn.execute("DELETE FROM sec_state WHERE state='fixed' AND at < ?", (now - 365 * DAY,))
    except Exception:
        pass                                         # tables appear with the first security scan
    try:                                             # 1.4.0: closed tickets and past on-call shifts follow the audit days
        import tickets
        n["tickets"] = tickets.cleanup(conn, cfg["audit_days"])
    except Exception:
        pass
    return n


def orphans(conn):
    """Leftovers of deleted servers and sites."""
    servers = {r[0] for r in conn.execute("SELECT id FROM servers")}
    sites = {"site:%d" % r[0] for r in conn.execute("SELECT id FROM sites")}
    alive = servers | sites
    n = 0
    for (sid,) in conn.execute("SELECT DISTINCT server_id FROM alert_state").fetchall():
        if sid not in alive:
            n += conn.execute("DELETE FROM alert_state WHERE server_id=?", (sid,)).rowcount
    for (k,) in conn.execute("SELECT k FROM meta WHERE k LIKE 'baseline:%' OR k LIKE 'lynis:%' OR k LIKE 'vuln:%'").fetchall():
        if k.split(":", 1)[1] not in servers:
            n += conn.execute("DELETE FROM meta WHERE k=?", (k,)).rowcount
    for t in ("sec_state", "sec_history"):
        try:
            for (asset,) in conn.execute("SELECT DISTINCT asset FROM %s" % t).fetchall():
                if asset not in alive:
                    n += conn.execute("DELETE FROM %s WHERE asset=?" % t, (asset,)).rowcount
        except Exception:
            pass
    for (sid,) in conn.execute("SELECT DISTINCT server_id FROM snapshots").fetchall():
        if sid not in servers:
            n += conn.execute("DELETE FROM snapshots WHERE server_id=?", (sid,)).rowcount
    for (sid,) in conn.execute("SELECT DISTINCT site_id FROM site_checks").fetchall():
        if "site:%d" % sid not in sites:
            n += conn.execute("DELETE FROM site_checks WHERE site_id=?", (sid,)).rowcount
    try:                                             # 1.5.0: long-term summaries
        for kind, obj in conn.execute("SELECT DISTINCT kind, obj FROM rollups").fetchall():
            if (kind == "s" and obj not in servers) or (kind == "w" and "site:" + obj not in sites):
                n += conn.execute("DELETE FROM rollups WHERE kind=? AND obj=?", (kind, obj)).rowcount
    except Exception:
        pass
    return n


def clean_files(cfg, now):
    out = {"term_logs": 0, "tmp": 0, "trivy_cache": 0}
    d = _term_dir()
    try:
        files = sorted((os.path.getmtime(os.path.join(d, f)), os.path.join(d, f)) for f in os.listdir(d) if f.endswith(".log"))
    except OSError:
        files = []
    cut = now - cfg["term_days"] * DAY
    keep, total = [], 0
    for mt, p in files:
        if mt < cut:
            out["term_logs"] += _rm(p)
        else:
            keep.append((mt, p))
            total += _size(p)
    cap = cfg["term_mb"] * 1024 * 1024
    for mt, p in keep:                               # oldest first until under the cap
        if total <= cap:
            break
        total -= _size(p)
        out["term_logs"] += _rm(p)
    for p in glob.glob(os.path.join(tempfile.gettempdir(), "sbom-*.cdx.json")):
        if now - os.path.getmtime(p) > DAY:
            out["tmp"] += _rm(p)
    cache = os.path.join(_tools_dir(), "trivy-cache")
    if os.path.isdir(cache):
        for name in os.listdir(cache):
            if name in ("db",):
                continue                             # the vulnerability database itself
            p = os.path.join(cache, name)
            if now - os.path.getmtime(p) > DAY:
                out["trivy_cache"] += dir_size(p) if os.path.isdir(p) else _size(p)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else _rm(p)
    return out


def _rm(p):
    s = _size(p)
    try:
        os.remove(p)
        return s
    except OSError:
        return 0


def reclaim(conn, now, force=False):
    """Give deleted space back to the disk. Returns a short description of what was done."""
    done = []
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        done.append("checkpoint")
    except Exception:
        pass
    av = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
    page = conn.execute("PRAGMA page_size").fetchone()[0]
    free = conn.execute("PRAGMA freelist_count").fetchone()[0] * page
    size = _size(mdb.DB_PATH)
    d = disk(mdb.DB_PATH)
    night = 1 <= time.localtime(now).tm_hour < 5
    if av != 2:
        # one-time switch to incremental auto-vacuum needs a full VACUUM (temporary copy of the database)
        if (force or night) and d and d["free"] > size * 1.5 + 50 * 1024 * 1024:
            conn.commit()
            try:
                conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
                conn.execute("VACUUM")                  # waits up to the busy timeout for readers to finish
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                done.append("vacuum")
            except Exception as e:
                done.append("vacuum skipped: %s" % e)
        elif free:
            done.append("vacuum waits for the night window / enough free disk")
        return done
    if free > 0:
        try:
            conn.execute("PRAGMA incremental_vacuum").fetchall()
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            done.append("trim")
        except Exception as e:
            done.append("trim skipped: %s" % e)
    return done


# ------------------------------------------------------------------ entry points
def run(force=False, now=None):
    """Full maintenance pass. Returns a summary dict (also stored in meta 'storage_last').
    1.6.5: one pass at a time across processes (hourly in the collector, "Run now" in the console)."""
    tok = mdb.try_lease("storage", 3 * 3600)
    if not tok:
        return {"busy": True, "freed": 0, "error": "清理正在进行（另一个进程）"}
    try:
        return _run(force, now)
    finally:
        mdb.release_lease("storage", tok)


def _run(force=False, now=None):
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
        d = disk(mdb.DB_PATH)
        low = low_disk(cfg, d)
        mdb.set_meta(conn, "storage_low", "1" if low else "0")
        eff = effective(cfg, low)
        before = _size(mdb.DB_PATH) + _size(mdb.DB_PATH + "-wal")
        res = {"ts": now, "low_disk": low, "applied": eff}
        res["deleted"] = purge(conn, eff, now)          # cheapest first: less left to thin and compact
        conn.commit()
        res["orphans"] = orphans(conn)
        conn.commit()
        res["thinned"] = thin_snapshots(conn, now)
        conn.commit()
        res["sampled"] = sample_detail(conn, now)        # 1.7.0
        conn.commit()
        res["compacted"] = compact_snapshots(conn, eff, now)
        conn.commit()
        try:                                            # 1.5.0: hourly / daily summaries for the long-term trends
            import rollup
            res["rollup"] = rollup.run(conn, now, eff)
        except Exception as e:                          # never let the summaries stop the clean-up
            res["rollup"] = {"error": str(e)[:200]}
        res["files"] = clean_files(eff, now)
        res["reclaim"] = reclaim(conn, now, force=force or low)
        conn.commit()
        res["freed"] = max(0, before - _size(mdb.DB_PATH) - _size(mdb.DB_PATH + "-wal")) + sum(res["files"].values())
        mdb.set_meta(conn, "storage_last", json.dumps(res, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    if low:
        print("storage: low disk space, retention tightened: %s" % json.dumps(eff), flush=True)
    return res


def run_due(now=None):
    now = now or time.time()
    conn = mdb.connect()
    try:
        last = _meta_json(conn, "storage_last") or {}
    finally:
        conn.close()
    if now - last.get("ts", 0) < HOURLY:
        return None
    return run(now=now)


def _meta_json(conn, k):
    try:
        raw = mdb.get_meta(conn, k)
        return json.loads(raw) if raw else None
    except ValueError:
        return None
