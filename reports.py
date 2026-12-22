#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Weekly availability report (v2.4), sent through the notification channels already configured (webhook / e-mail).

Settings (meta "report"): {enabled, weekday 0=Mon…6=Sun, hour 0–23} in the monitoring server's local time.
The collector calls send_if_due() each cycle; a report is sent once per ISO week.
Python 3.6, standard library only.
"""
import json
import time

import alerts
import baseline
import monitor_db as mdb
import sites as sitesmod

DEFAULT_REPORT = {"enabled": False, "weekday": 0, "hour": 9}
WEEKDAYS = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]


def load_settings(conn):
    cfg = dict(DEFAULT_REPORT)
    raw = mdb.get_meta(conn, "report")
    if raw:
        try:
            cfg.update({k: v for k, v in json.loads(raw).items() if k in DEFAULT_REPORT})
        except ValueError:
            pass
    return cfg


def clean_settings(d):
    try:
        wd, hr = int(d.get("weekday", 0)), int(d.get("hour", 9))
    except (TypeError, ValueError):
        raise mdb.ValidationError("周报时间无效")
    if not (0 <= wd <= 6 and 0 <= hr <= 23):
        raise mdb.ValidationError("周报时间无效")
    return {"enabled": bool(d.get("enabled")), "weekday": wd, "hour": hr}


def _fmt_dur(sec):
    sec = int(sec)
    if sec < 3600:
        return "%d 分钟" % max(1, sec // 60)
    return "%.1f 小时" % (sec / 3600.0)


def build(now=None, days=7):
    """Return (title, lines, data). Lines are plain text, one fact per line, for webhook markdown and e-mail."""
    now = int(now or time.time())
    since = now - days * 86400
    conn = mdb.connect()
    try:
        servers = mdb.list_servers(conn, enabled_only=True)
        lines, data = [], {"servers": [], "sites": []}
        stamp = "%s – %s" % (time.strftime("%d/%m", time.localtime(since)), time.strftime("%d/%m/%Y", time.localtime(now)))
        lines.append("统计周期：%s（%d 天）" % (stamp, days))
        lines.append("")
        lines.append("【服务器】")
        total_ok = total_n = 0
        for s in servers:
            rows = conn.execute("SELECT ts, ok, m, CASE WHEN m IS NULL THEN data END AS data FROM snapshots "
                                "WHERE server_id=? AND ts>=? ORDER BY ts", (s["id"], since)).fetchall()
            n = len(rows)
            ok = sum(1 for r in rows if r["ok"])
            cpu = mem = disk = 0.0
            for r in rows:
                if not r["ok"] or not (r["m"] or r["data"]):
                    continue
                try:
                    d = json.loads(r["m"] or r["data"])
                except ValueError:
                    continue
                cpu = max(cpu, float(d.get("cpu_pct") or 0))
                mem = max(mem, float(d.get("mem_pct") or 0))
                if d.get("disk_max") is not None:
                    disk = max(disk, float(d["disk_max"]))
                for dk in d.get("disks") or []:
                    try:
                        disk = max(disk, float(str(dk.get("pct", "0")).rstrip("%")))
                    except ValueError:
                        pass
            fired = conn.execute("SELECT COUNT(*) FROM alert_events WHERE server_id=? AND ts>=? AND kind='fire'",
                                 (s["id"], since)).fetchone()[0]
            pct = 100.0 * ok / n if n else None
            total_ok += ok
            total_n += n
            item = {"id": s["id"], "name": s["name"], "availability": pct, "checks": n, "cpu_max": cpu, "mem_max": mem,
                    "disk_max": disk, "alerts": fired}
            data["servers"].append(item)
            if n:
                lines.append("%s %s｜可用率 %.2f%%｜CPU 峰值 %.0f%%｜内存峰值 %.0f%%｜磁盘最高 %.0f%%｜告警 %d 次" % (
                    "✅" if pct >= 99.9 else ("🟡" if pct >= 99 else "🔴"), s["name"], pct, cpu, mem, disk, fired))
            else:
                lines.append("⚪ %s｜本周无采集数据" % s["name"])
        sites = sitesmod.list_sites(conn, enabled_only=True)
        if sites:
            lines.append("")
            lines.append("【网站与证书】")
            last = sitesmod.latest(conn)
            for st in sites:
                u = sitesmod.uptime(conn, st["id"], since)
                l = last.get(st["id"]) or {}
                days_left = int((l["cert_expiry"] - now) / 86400) if l.get("cert_expiry") else None
                data["sites"].append({"name": st["name"], "url": st["url"], "availability": u["pct"], "avg_ms": u["avg_ms"],
                                      "cert_days": days_left})
                cert = "｜证书剩 %d 天" % days_left if days_left is not None else ""
                if u["pct"] is None:
                    lines.append("⚪ %s｜本周无检查数据" % st["name"])
                else:
                    lines.append("%s %s｜可用率 %.2f%%｜平均响应 %s ms%s" % (
                        "✅" if u["pct"] >= 99.9 else ("🟡" if u["pct"] >= 99 else "🔴"), st["name"], u["pct"],
                        u["avg_ms"] if u["avg_ms"] is not None else "-", cert))
        # longest incidents of the week
        ev = conn.execute("SELECT server_id, key, ts, kind, message FROM alert_events WHERE ts>=? ORDER BY ts", (since,)).fetchall()
        opened, incidents = {}, []
        for e in ev:
            k = (e["server_id"], e["key"])
            if e["kind"] == "fire":
                opened[k] = e
            elif k in opened:
                incidents.append((e["ts"] - opened[k]["ts"], opened.pop(k)))
        for k, e in opened.items():
            incidents.append((now - e["ts"], e))
        if incidents:
            names = {s["id"]: s["name"] for s in servers}
            names.update({"site:%d" % st["id"]: "网站 " + st["name"] for st in sites})
            lines.append("")
            lines.append("【持续最久的告警】")
            for dur, e in sorted(incidents, key=lambda x: -x[0])[:5]:
                lines.append("· %s｜%s｜%s%s" % (names.get(e["server_id"], e["server_id"]), e["message"], _fmt_dur(dur),
                                                 "（仍未恢复）" if (e["server_id"], e["key"]) in opened else ""))
        import history
        mw = history.in_range(conn, since, now)
        if mw:
            lines.append("")
            lines.append("【维护窗口】（期间的告警只记录不通知）")
            for w in mw[:10]:
                lines.append("· %s｜%s – %s｜%s" % (w["target_name"], time.strftime("%d/%m %H:%M", time.localtime(w["start"])),
                                                   time.strftime("%d/%m %H:%M", time.localtime(w["end"])), w["reason"]))
        crit = warn = 0
        for s in servers:
            b = baseline.last(conn, s["id"])
            if b and b.get("ok"):
                # 2.52.1：缺 summary 的记录（旧版本或导入数据）按 findings 现算，不再让整份周报 500
                sm = b.get("summary")
                if not isinstance(sm, dict):
                    sm = {}
                    for f in b.get("findings") or []:
                        lv = f.get("lv") if isinstance(f, dict) else None
                        if lv:
                            sm[lv] = sm.get(lv, 0) + 1
                crit += int(sm.get("crit", 0) or 0)
                warn += int(sm.get("warn", 0) or 0)
        lines.append("")
        lines.append("【安全基线】%s" % ("严重 %d 项、警告 %d 项，详见控制台“安全检查”" % (crit, warn) if crit or warn else "未发现严重或警告项"))
        overall = 100.0 * total_ok / total_n if total_n else None
        title = "【OpsPulse】周报 %s%s" % (stamp, "｜整体可用率 %.2f%%" % overall if overall is not None else "")
        data["overall"] = overall
    finally:
        conn.close()
    return title, lines, data


def send_now(now=None, only=None):
    conn = mdb.connect()
    try:
        _, ncfg = alerts.load_settings(conn)
    finally:
        conn.close()
    title, lines, _ = build(now)
    stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime(now or time.time()))
    return alerts.send(ncfg, title, lines, stamp, only=only)


def send_if_due(now=None):
    now = now or time.time()
    lt = time.localtime(now)
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
        _, ncfg = alerts.load_settings(conn)
        week = time.strftime("%G-W%V", lt)
        if not (cfg["enabled"] and ncfg["enabled"]) or lt.tm_wday != cfg["weekday"] or lt.tm_hour < cfg["hour"]:
            return None
        if mdb.get_meta(conn, "report_sent") == week:
            return None
        mdb.set_meta(conn, "report_sent", week)
        conn.commit()
    finally:
        conn.close()
    return send_now(now)
