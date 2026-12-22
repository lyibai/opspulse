#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自定义报表（v2.36.0）：时间范围 + 对象集合 + 组件 + 收件人 + 计划。

- 定义存在表 report_defs；组件只能从 COMPONENTS 里选，每一项复用控制台同一份数据函数
  （snapshots / site_checks / alert_state / slo / aiops / logstore / baseline / history），
  所以报表里的数字与页面上看到的一致。
- 导出三种：CSV（Excel 直接打开）、PDF（可选依赖 reportlab，见 pdfreport.py，未安装时明确报错，不会拿 HTML
  冒充 PDF）、打印页 HTML（A4 版式，浏览器「打印 / 另存为 PDF」）。
- 计划：采集器每个周期调用 run_due()，按日 / 周 / 月判断是否到点，同一周期只发一次；
  发送失败写进最近状态并单独告警，不静默。
- 收件人留空时沿用「告警与通知」里配置的通道；填了收件人只改邮件收件人，Webhook 仍按原配置发送。

Python 3.6+，仅标准库（PDF 见 pdfreport.py）。
"""
import csv
import io
import json
import re
import time

import aiops
import alerts
import baseline
import branding
import groups as grp
import history
import logstore
import monitor_db as mdb
import rollup
import sites as sitesmod
import slo

MAX_DEFS = 30
MAX_DAYS = 365
MAX_ROWS = 500                       # 单个组件最多导出行数（防止一次导出过大）
RE_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")

COMPONENTS = [
    ("summary", "概览"),
    ("servers", "服务器可用率"),
    ("sites", "网站与证书"),
    ("alerts", "告警统计"),
    ("slo", "SLO 与错误预算"),
    ("ai", "AI 巡检发现"),
    ("security", "安全基线"),
    ("logs", "日志统计"),
    ("maintenance", "维护窗口"),
]
COMPONENT_LABEL = dict(COMPONENTS)
COMPONENT_IDS = [c[0] for c in COMPONENTS]
FREQS = {"daily": "每天", "weekly": "每周", "monthly": "每月"}
FORMATS = {"pdf": "PDF 附件", "csv": "CSV 附件"}
DEFAULT_SCHEDULE = {"freq": "weekly", "weekday": 0, "hour": 9, "day": 1}
DEFAULTS = {"name": "", "enabled": 0, "days": 7, "groups": [], "components": ["summary", "servers", "sites", "alerts"],
            "recipients": [], "schedule": dict(DEFAULT_SCHEDULE), "formats": ["pdf", "csv"]}
WEEKDAYS = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]
DEFAULT_TAG = branding.DEFAULTS["notify_tag"]   # 通知标题前缀；品牌里改了标签时由 alerts.tag_title 替换（2.52.1：随产品线默认标签）
LEVEL_LABEL = {"fatal": "严重", "error": "错误", "warn": "警告", "warning": "警告", "info": "信息", "debug": "调试"}


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS report_defs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
        days INTEGER NOT NULL DEFAULT 7, groups TEXT NOT NULL DEFAULT '[]', components TEXT NOT NULL DEFAULT '[]',
        recipients TEXT NOT NULL DEFAULT '[]', schedule TEXT NOT NULL DEFAULT '{}',
        formats TEXT NOT NULL DEFAULT '["pdf","csv"]', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
        last_run INTEGER, last_status TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '',
        last_period TEXT NOT NULL DEFAULT '', tenant_id INTEGER NOT NULL DEFAULT 0)""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(report_defs)").fetchall()]
    if "tenant_id" not in cols:
        conn.execute("ALTER TABLE report_defs ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_report_defs_tenant ON report_defs(tenant_id)")


def _json(text, default):
    try:
        v = json.loads(text)
        return v if isinstance(v, type(default)) else default
    except (ValueError, TypeError):
        return default


def _row(r):
    d = dict(r)
    d["groups"] = [int(x) for x in _json(d.get("groups"), []) if str(x).isdigit()]
    d["components"] = [c for c in _json(d.get("components"), []) if c in COMPONENT_LABEL]
    d["recipients"] = [str(x) for x in _json(d.get("recipients"), [])]
    sched = _json(d.get("schedule"), {})
    d["schedule"] = dict(DEFAULT_SCHEDULE)
    for k in DEFAULT_SCHEDULE:
        if k in sched:
            d["schedule"][k] = sched[k]
    if d["schedule"].get("freq") not in FREQS:
        d["schedule"]["freq"] = "weekly"
    d["formats"] = [f for f in _json(d.get("formats"), []) if f in FORMATS] or ["csv"]
    d["enabled"] = bool(d.get("enabled"))
    return d


def list_defs(conn, tenant_id=None):
    ensure_schema(conn)
    if tenant_id is None:
        rows = conn.execute("SELECT * FROM report_defs ORDER BY id").fetchall()
    else:
        rows = conn.execute("SELECT * FROM report_defs WHERE tenant_id=? ORDER BY id", (int(tenant_id),)).fetchall()
    return [_row(r) for r in rows]


def get_def(conn, rid):
    ensure_schema(conn)
    try:
        rid = int(rid)
    except (TypeError, ValueError):                     # 2.52.1：接口传入非数字 ID 时按“不存在”处理，不再 500
        return None
    r = conn.execute("SELECT * FROM report_defs WHERE id=?", (rid,)).fetchone()
    return _row(r) if r else None


def _clean_schedule(d, cur):
    sched = d if isinstance(d, dict) else cur
    if not isinstance(sched, dict):
        raise mdb.ValidationError("发送计划无效")
    freq = str(sched.get("freq", cur["freq"]))
    if freq not in FREQS:
        raise mdb.ValidationError("发送频率需为每天 / 每周 / 每月")
    try:
        hour = int(sched.get("hour", cur["hour"]))
        weekday = int(sched.get("weekday", cur["weekday"]))
        day = int(sched.get("day", cur["day"]))
    except (TypeError, ValueError):
        raise mdb.ValidationError("发送时间无效")
    if not 0 <= hour <= 23:
        raise mdb.ValidationError("发送小时需为 0–23")
    if not 0 <= weekday <= 6:
        raise mdb.ValidationError("发送星期需为周一到周日")
    if not 1 <= day <= 28:
        raise mdb.ValidationError("每月发送日需为 1–28（避免小月缺日）")
    return {"freq": freq, "weekday": weekday, "hour": hour, "day": day}


def clean(conn, data, existing=None):
    """校验并归一化一份报表定义；existing 为编辑前的定义（dict），新建时为 None。"""
    cur = dict(DEFAULTS)
    cur["schedule"] = dict(DEFAULT_SCHEDULE)
    if existing:
        cur.update({k: existing[k] for k in DEFAULTS if k in existing})
    name = str(data.get("name", cur["name"]) or "").strip()
    if not 1 <= len(name) <= 60:
        raise mdb.ValidationError("报表名称需为 1–60 个字符")
    if re.search(r"[\x00-\x1f]", name):
        raise mdb.ValidationError("报表名称不能包含控制字符")
    try:
        days = int(data.get("days", cur["days"]))
    except (TypeError, ValueError):
        raise mdb.ValidationError("时间范围需为 1–%d 天" % MAX_DAYS)
    if not 1 <= days <= MAX_DAYS:
        raise mdb.ValidationError("时间范围需为 1–%d 天" % MAX_DAYS)
    comps = data.get("components", cur["components"])
    if not isinstance(comps, list) or not comps:
        raise mdb.ValidationError("至少选择一个报表组件")
    out_comps = []
    for c in comps:
        c = str(c)
        if c not in COMPONENT_LABEL:
            raise mdb.ValidationError("未知报表组件：%s" % c[:20])
        if c not in out_comps:
            out_comps.append(c)
    if len(out_comps) > len(COMPONENTS):
        raise mdb.ValidationError("报表组件过多")
    gids = data.get("groups", cur["groups"])
    if not isinstance(gids, list):
        raise mdb.ValidationError("对象范围无效")
    known = {g["id"] for g in grp.list_groups(conn)}
    out_groups = []
    for g in gids:
        try:
            gid = int(g)
        except (TypeError, ValueError):
            raise mdb.ValidationError("分组无效")
        if gid not in known:
            raise mdb.ValidationError("分组不存在或已删除")
        if gid not in out_groups:
            out_groups.append(gid)
    if len(out_groups) > 50:
        raise mdb.ValidationError("最多选择 50 个分组")
    rec = data.get("recipients", cur["recipients"])
    if isinstance(rec, str):
        rec = re.split(r"[,;，；\s]+", rec.strip()) if rec.strip() else []
    if not isinstance(rec, list):
        raise mdb.ValidationError("收件人格式无效")
    out_rec, bad = [], []
    for e in rec:
        e = str(e or "").strip()
        if not e:
            continue
        if not RE_EMAIL.match(e):
            bad.append(e[:40])
            continue
        if e not in out_rec:
            out_rec.append(e)
    if bad:
        raise mdb.ValidationError("收件人邮箱格式不正确：%s" % "、".join(bad[:3]))
    if len(out_rec) > 10:
        raise mdb.ValidationError("最多 10 个收件人")
    sched = _clean_schedule(data.get("schedule", cur["schedule"]), cur["schedule"])
    fmts = data.get("formats", cur["formats"])
    if not isinstance(fmts, list):
        raise mdb.ValidationError("附件格式无效")
    out_fmts = [f for f in FORMATS if str(f) in [str(x) for x in fmts]]
    if not out_fmts:
        raise mdb.ValidationError("至少选择一种附件格式（PDF / CSV）")
    return {"name": name, "enabled": 1 if data.get("enabled", cur["enabled"]) else 0, "days": days,
            "groups": out_groups, "components": out_comps, "recipients": out_rec,
            "schedule": sched, "formats": out_fmts}


def save_def(conn, data, rid=None, username="", tenant_id=0):
    ensure_schema(conn)
    existing = get_def(conn, rid) if rid else None
    if rid and not existing:
        raise mdb.ValidationError("报表不存在")
    cfg = clean(conn, data, existing)
    now = int(time.time())
    if existing:
        conn.execute("UPDATE report_defs SET name=?, enabled=?, days=?, groups=?, components=?, recipients=?, "
                     "schedule=?, formats=?, updated_at=? WHERE id=?",
                     (cfg["name"], cfg["enabled"], cfg["days"], json.dumps(cfg["groups"]),
                      json.dumps(cfg["components"]), json.dumps(cfg["recipients"]),
                      json.dumps(cfg["schedule"]), json.dumps(cfg["formats"]), now, existing["id"]))
        nid = existing["id"]
    else:
        if conn.execute("SELECT COUNT(*) FROM report_defs").fetchone()[0] >= MAX_DEFS:
            raise mdb.ValidationError("最多 %d 份报表" % MAX_DEFS)
        cur = conn.execute("INSERT INTO report_defs(name, enabled, days, groups, components, recipients, schedule, "
                           "formats, created_at, updated_at, tenant_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (cfg["name"], cfg["enabled"], cfg["days"], json.dumps(cfg["groups"]),
                            json.dumps(cfg["components"]), json.dumps(cfg["recipients"]),
                            json.dumps(cfg["schedule"]), json.dumps(cfg["formats"]), now, now, int(tenant_id or 0)))
        nid = cur.lastrowid
    conn.commit()
    return get_def(conn, nid)


def delete_def(conn, rid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM report_defs WHERE id=?", (int(rid),)).rowcount
    conn.commit()
    return n


# ------------------------------------------------------------------ 对象范围
def _scope_ids(conn, group_ids, tenant_id=None):
    """分组为空表示本租户全部对象；否则包含这些分组及其子分组下的服务器与网站。"""
    tenant_id = None if tenant_id is None else int(tenant_id or 0)
    all_servers = {s["id"] for s in mdb.list_servers(conn)
                   if tenant_id is None or int(s.get("tenant_id") or 0) == tenant_id}
    all_sites = {s["id"] for s in sitesmod.list_sites(conn)
                 if tenant_id is None or int(s.get("tenant_id") or 0) == tenant_id}
    if not group_ids:
        return all_servers, all_sites
    gs = grp.list_groups(conn)
    ch = grp.children_map(gs)
    sub = set()
    for gid in group_ids:
        sub |= grp.descendants(gid, ch)
    servers = {s["id"] for s in mdb.list_servers(conn)
               if s.get("group_id") in sub and (tenant_id is None or int(s.get("tenant_id") or 0) == tenant_id)}
    sites = {s["id"] for s in sitesmod.list_sites(conn)
             if s.get("group_id") in sub and (tenant_id is None or int(s.get("tenant_id") or 0) == tenant_id)}
    return servers, sites


def _dur(sec):
    sec = int(sec)
    if sec < 3600:
        return "%d 分钟" % max(1, sec // 60)
    if sec < 2 * 86400:
        return "%.1f 小时" % (sec / 3600.0)
    return "%.1f 天" % (sec / 86400.0)


def _pct(v):
    return "-" if v is None else "%.2f%%" % float(v)


def _num(v, unit="%", digits=0):
    if v is None:
        return "-"
    return ("%." + str(digits) + "f%s") % (float(v), unit)


# ------------------------------------------------------------------ 数据块
def _server_stats(conn, ctx):
    """2.52.1: 可用率与峰值读 rollup 汇总（与运行分析页同一来源；未汇总的部分 rollup 自动读原始数据），
    一年范围也不用逐条解析快照；告警次数一次分组查询。"""
    if "server_stats" in ctx:
        return ctx["server_stats"]
    ids = [s["id"] for s in ctx["servers"]]
    per = rollup.summary_raw(conn, "s", ids, ctx["since"], ctx["now"], ctx["now"], None)[0] if ids else {}
    fired = {r["server_id"]: int(r["c"]) for r in conn.execute(
        "SELECT server_id, COUNT(*) AS c FROM alert_events WHERE ts>=? AND kind='fire' GROUP BY server_id",
        (ctx["since"],)).fetchall()}
    out = []
    for s in ctx["servers"]:
        r = per.get(str(s["id"])) or {"n": 0, "av": None, "v": {}}
        v = r.get("v") or {}

        def peak(f):
            x = v.get(f)
            return float(x[1]) if x and x[1] is not None else 0.0
        n = int(r.get("n") or 0)
        out.append({"id": s["id"], "name": s["name"], "checks": n,
                    "ok": int(r.get("ok") or 0),
                    "availability": round(float(r["av"]), 2) if r.get("av") is not None else None,
                    "cpu_max": peak("cpu_pct"), "mem_max": peak("mem_pct"),
                    "disk_max": max(peak("disk_max"), peak("disk_pct")), "alerts": fired.get(s["id"], 0)})
    ctx["server_stats"] = out
    ctx["fired_by_target"] = fired
    return out


def _site_stats(conn, ctx):
    if "site_stats" in ctx:
        return ctx["site_stats"]
    last = ctx["site_last"]
    out = []
    for st in ctx["sites"]:
        u = sitesmod.uptime(conn, st["id"], ctx["since"])
        l = last.get(st["id"]) or {}
        days_left = int((l["cert_expiry"] - ctx["now"]) / 86400) if l.get("cert_expiry") else None
        out.append({"id": st["id"], "name": st["name"], "url": st["url"], "availability": u["pct"],
                    "avg_ms": u["avg_ms"], "checks": u["checks"], "cert_days": days_left})
    ctx["site_stats"] = out
    return out


def _b_summary(conn, ctx):
    ss = _server_stats(conn, ctx)
    st = _site_stats(conn, ctx)
    checks = sum(x["checks"] for x in ss)
    ok = sum(x["ok"] for x in ss)
    fired = sum(x["alerts"] for x in ss) + sum(
        c for t, c in (ctx.get("fired_by_target") or {}).items()
        if t.startswith("site:") and t[5:].isdigit() and int(t[5:]) in ctx["site_ids"])
    unacked = 0
    for r in conn.execute("SELECT server_id FROM alert_state WHERE ack_at=0").fetchall():
        if grp.target_visible(r["server_id"], ctx["server_ids"], ctx["site_ids"]):
            unacked += 1
    rows = [
        ["监控对象", "%d 台服务器 / 设备，%d 个网站" % (len(ss), len(st))],
        ["采集样本", "%d 次检查，成功 %d 次" % (checks, ok)],
        ["整体可用率", _pct(100.0 * ok / checks if checks else None)],
        ["告警触发", "%d 次" % fired],
        ["未确认告警", "%d 条" % unacked],
        ["统计周期", "%s – %s（%d 天）" % (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(ctx["since"])),
            time.strftime("%Y-%m-%d %H:%M", time.localtime(ctx["now"])), ctx["days"])],
    ]
    return {"id": "summary", "title": COMPONENT_LABEL["summary"], "columns": ["指标", "数值"], "rows": rows,
            "note": "" if checks or st else "统计周期内没有采集数据，请先确认采集器是否在运行。"}


def _b_servers(conn, ctx):
    rows = []
    for x in _server_stats(conn, ctx):
        rows.append([x["name"], _pct(x["availability"]), str(x["checks"]), _num(x["cpu_max"]),
                     _num(x["mem_max"]), _num(x["disk_max"]), str(x["alerts"])])
    rows.sort(key=lambda r: r[0])
    note = "" if rows else "所选范围内没有启用的服务器 / 设备。"
    return {"id": "servers", "title": COMPONENT_LABEL["servers"],
            "columns": ["名称", "可用率", "检查数", "CPU 峰值", "内存峰值", "磁盘最高", "告警次数"],
            "rows": rows[:MAX_ROWS], "note": note}


def _b_sites(conn, ctx):
    rows = []
    for x in _site_stats(conn, ctx):
        rows.append([x["name"], x["url"], _pct(x["availability"]),
                     ("%d ms" % x["avg_ms"]) if x["avg_ms"] is not None else "-",
                     ("%d 天" % x["cert_days"]) if x["cert_days"] is not None else "-"])
    note = "" if rows else "所选范围内没有启用的网站。"
    return {"id": "sites", "title": COMPONENT_LABEL["sites"],
            "columns": ["名称", "地址", "可用率", "平均响应", "证书剩余"], "rows": rows[:MAX_ROWS], "note": note}


def _b_alerts(conn, ctx):
    state = {}
    for r in conn.execute("SELECT server_id, ack_at, since FROM alert_state").fetchall():
        st = state.setdefault(r["server_id"], {"open": 0, "longest": 0})
        if not int(r["ack_at"] or 0):
            st["open"] += 1
            if int(r["since"]) >= ctx["since"]:
                st["longest"] = max(st["longest"], ctx["now"] - int(r["since"]))
    counts = conn.execute("SELECT server_id, COUNT(*) AS c FROM alert_events WHERE ts>=? AND kind='fire' "
                          "GROUP BY server_id ORDER BY c DESC", (ctx["since"],)).fetchall()
    rows, hidden = [], 0
    for r in counts:
        tid = r["server_id"]
        if tid not in ctx["all_names"]:
            continue
        if not grp.target_visible(tid, ctx["server_ids"], ctx["site_ids"]):
            hidden += 1
            continue
        st = state.get(tid) or {"open": 0, "longest": 0}
        rows.append([ctx["all_names"][tid], str(int(r["c"])), str(st["open"]),
                     _dur(st["longest"]) if st["longest"] else "-"])
    note = "按触发次数排序，最多 20 行；「未确认」是当前仍未确认的活动告警。"
    if not rows:
        note = "统计周期内没有告警。"
    return {"id": "alerts", "title": COMPONENT_LABEL["alerts"], "columns": ["对象", "告警次数", "未确认", "最长持续"],
            "rows": rows[:20], "note": note}


def _b_slo(conn, ctx):
    rows = []
    for it in slo.evaluate(conn, ctx["now"]):
        tid = str(it["obj"])
        if it["kind"] == "s" and tid not in ctx["server_ids"]:
            continue
        if it["kind"] == "w" and tid.isdigit() and int(tid) not in ctx["site_ids"]:
            continue
        rows.append([it["name"], it["kind_label"], "%.3f%%" % it["objective"], _pct(it["availability"]),
                     _num(it["remaining"]), it["status_label"]])
    note = "" if rows else "还没有配置 SLO 目标（见「智能运维」里的 SLO）。"
    return {"id": "slo", "title": COMPONENT_LABEL["slo"],
            "columns": ["名称", "对象类型", "目标", "可用率", "预算剩余", "状态"], "rows": rows[:MAX_ROWS], "note": note}


def _b_ai(conn, ctx):
    items = aiops.list_findings(conn, status="", limit=200, now=ctx["now"])
    live = [f for f in items if f["status"] in ("open", "acked")]
    live = [f for f in live if grp.target_visible(str(f.get("target") or ""), ctx["server_ids"], ctx["site_ids"])]
    by_level = {lv: sum(1 for f in live if f["level"] == lv) for lv in aiops.LEVELS}
    rows = []
    for f in live[:15]:
        rows.append([f["kind_label"], f["target_name"] or f.get("target") or "-",
                     str(f.get("title") or "")[:80], aiops.LEVEL_LABEL.get(f["level"], f["level"]),
                     "%d%%" % int(round(float(f.get("confidence") or 0) * 100))])
    note = "待处理 %d 项（严重 %d、注意 %d、提示 %d）。" % (
        len(live), by_level.get("crit", 0), by_level.get("warn", 0), by_level.get("info", 0)) if live else \
        "统计时没有待处理的 AI 巡检发现。"
    return {"id": "ai", "title": COMPONENT_LABEL["ai"], "columns": ["类型", "对象", "问题", "级别", "置信度"],
            "rows": rows, "note": note}


def _b_security(conn, ctx):
    rows = []
    for s in ctx["servers"]:
        b = baseline.last(conn, s["id"])
        if not b or not b.get("ok"):
            continue
        sm = b.get("summary") or {}
        rows.append([s["name"], str(int(sm.get("crit") or 0)), str(int(sm.get("warn") or 0)),
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(int(b.get("ts") or 0)))
                     if b.get("ts") else "-"])
    note = "" if rows else "所选对象还没有安全检查结果（可在「安全检查」里执行一次）。"
    return {"id": "security", "title": COMPONENT_LABEL["security"], "columns": ["服务器", "严重", "警告", "检查时间"],
            "rows": rows[:MAX_ROWS], "note": note}


def _b_logs(conn, ctx):
    allowed = set()
    for sid in ctx["server_ids"]:
        allowed.add(str(sid))
    for sid in ctx["site_ids"]:
        allowed.add("site:%d" % sid)
    try:
        st = logstore.stats(conn, allowed=allowed, hours=max(1, ctx["days"] * 24), now=ctx["now"])
    except Exception:                      # 日志表尚未建立或结构变化时不拖垮整份报表
        return {"id": "logs", "title": COMPONENT_LABEL["logs"], "columns": ["指标", "数值"], "rows": [],
                "note": "日志库暂不可用，已跳过这一块。"}
    levels = st.get("levels") or {}
    rows = [["日志总量", "%d 条" % st.get("total", 0)]]
    for lv in ("fatal", "error", "warn", "info", "debug"):
        if lv in levels:
            rows.append([LEVEL_LABEL.get(lv, lv), "%d 条" % levels[lv]])
    top = st.get("top_sources") or []
    note = ("来源 TOP：" + "、".join("%s %d 条" % (t["source"], t["count"]) for t in top[:5])) if top else \
        "统计周期内没有日志。"
    return {"id": "logs", "title": COMPONENT_LABEL["logs"], "columns": ["指标", "数值"], "rows": rows, "note": note}


def _b_maintenance(conn, ctx):
    rows = []
    for w in history.in_range(conn, ctx["since"], ctx["now"]):
        if not grp.target_visible(str(w.get("target") or ""), ctx["server_ids"], ctx["site_ids"]):
            continue
        rows.append([w.get("target_name") or w.get("target") or "-",
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(int(w["start"]))),
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(int(w["end"]))),
                     str(w.get("reason") or "")[:60]])
    note = "维护窗口内的告警只记录不通知。" if rows else "统计周期内没有维护窗口。"
    return {"id": "maintenance", "title": COMPONENT_LABEL["maintenance"],
            "columns": ["对象", "开始", "结束", "原因"], "rows": rows[:MAX_ROWS], "note": note}


BUILDERS = {"summary": _b_summary, "servers": _b_servers, "sites": _b_sites, "alerts": _b_alerts, "slo": _b_slo,
            "ai": _b_ai, "security": _b_security, "logs": _b_logs, "maintenance": _b_maintenance}


def brand_name(conn):
    """2.52.1：PDF / 打印页署名用品牌设置里的平台名称，未设置时用产品默认名称。"""
    try:
        return branding.load(conn).get("name") or branding.DEFAULTS["name"]
    except Exception:
        return branding.DEFAULTS["name"]


def render(conn, d, now=None):
    """渲染一份报表；返回 {title, period, sections, generated_at, days, scope}，供 CSV / PDF / HTML / 通知共用。"""
    now = int(now or time.time())
    since = now - int(d["days"]) * 86400
    sids, siteids = _scope_ids(conn, d["groups"], d.get("tenant_id", 0))
    servers = [s for s in mdb.list_servers(conn, enabled_only=True) if s["id"] in sids]
    sites = [s for s in sitesmod.list_sites(conn, enabled_only=True) if s["id"] in siteids]
    all_names = {s["id"]: s["name"] for s in mdb.list_servers(conn) if s["id"] in sids}
    all_names.update({"site:%d" % s["id"]: "网站 " + s["name"] for s in sitesmod.list_sites(conn) if s["id"] in siteids})
    ctx = {"now": now, "since": since, "days": int(d["days"]), "servers": servers, "sites": sites,
           "server_ids": sids, "site_ids": siteids, "all_names": all_names, "site_last": sitesmod.latest(conn)}
    sections = []
    for cid in d["components"]:
        fn = BUILDERS.get(cid)
        if not fn:
            continue
        try:
            sec = fn(conn, ctx)
        except Exception as e:              # 单个组件失败不影响其他块，但要在报表里说清楚
            sec = {"id": cid, "title": COMPONENT_LABEL.get(cid, cid), "columns": ["提示"], "rows": [],
                   "note": "这一块生成失败（%s），其余内容不受影响。" % type(e).__name__}
        if sec:
            sections.append(sec)
    title = "%s｜%s – %s" % (d["name"], time.strftime("%Y-%m-%d", time.localtime(since)),
                            time.strftime("%Y-%m-%d", time.localtime(now)))
    return {"title": title, "generated_at": now, "days": int(d["days"]), "brand": brand_name(conn),
            "period": {"start": since, "end": now, "days": int(d["days"])},
            "scope": {"servers": len(ctx["server_ids"]), "sites": len(ctx["site_ids"]),
                      "groups": d.get("groups") or []},
            "sections": sections}


def text_lines(result):
    """通知正文：每个组件一段，最多 20 行，超出提示看附件。"""
    out = ["统计周期：%s – %s（%d 天）" % (
        time.strftime("%Y-%m-%d", time.localtime(result["period"]["start"])),
        time.strftime("%Y-%m-%d", time.localtime(result["period"]["end"])), result["days"]), ""]
    for sec in result["sections"]:
        out.append("【%s】" % sec["title"])
        cols = sec["columns"]
        for row in sec["rows"][:20]:
            rest = "｜".join("%s %s" % (cols[i], row[i]) for i in range(1, len(row)) if row[i] not in ("", None))
            out.append("· %s%s" % (row[0], ("｜" + rest) if rest else ""))
        if len(sec["rows"]) > 20:
            out.append("· …另有 %d 行，见附件" % (len(sec["rows"]) - 20))
        if sec.get("note"):
            out.append(sec["note"])
        out.append("")
    return out


def csv_bytes(result):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    wr = lambda row: w.writerow(history.csv_row(row))     # 2.52.1：防 CSV 公式注入
    wr(["报表", result["title"]])
    wr(["统计周期", time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["start"])),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["end"]))])
    wr(["生成时间", time.strftime("%Y-%m-%d %H:%M", time.localtime(result["generated_at"]))])
    for sec in result["sections"]:
        wr([])
        wr(["### " + sec["title"]])
        wr(sec["columns"])
        for row in sec["rows"]:
            wr(row)
        if sec.get("note"):
            wr(["说明", sec["note"]])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


def _esc(v):
    return (str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


HTML_HEAD = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
  @page { size: A4; margin: 14mm 12mm; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 16px; color: #1f2328; background: #fff;
    font: 13px/1.5 -apple-system, "Segoe UI", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif; }
  header { border-bottom: 2px solid #1f2328; padding-bottom: 8px; margin-bottom: 14px; }
  h1 { font-size: 18px; margin: 0 0 4px; }
  .meta { color: #5a6472; font-size: 12px; }
  section { margin: 0 0 16px; break-inside: avoid; page-break-inside: avoid; }
  h2 { font-size: 14px; margin: 0 0 6px; padding-left: 8px; border-left: 3px solid #2f6feb; }
  table { width: 100%%; border-collapse: collapse; font-size: 12px; }
  th, td { border: 1px solid #d5dae1; padding: 4px 6px; text-align: left; vertical-align: top; }
  th { background: #f2f5f9; font-weight: 600; }
  tr:nth-child(even) td { background: #fafbfc; }
  .note { color: #5a6472; font-size: 11.5px; margin-top: 4px; }
  .hint { background: #eef4ff; border: 1px solid #cfe0ff; color: #1b4bb8; padding: 8px 10px;
    font-size: 12px; border-radius: 6px; margin-bottom: 12px; }
  footer { color: #8a94a1; font-size: 11px; margin-top: 18px; border-top: 1px solid #e3e7ec; padding-top: 6px; }
  @media print { .hint { display: none; } body { padding: 0; } th { background: #f2f5f9 !important; } }
</style></head><body>
"""


def html_bytes(result, brand=None):
    """打印页：A4 版式，浏览器「打印 / 另存为 PDF」。这不是服务端 PDF，页面上会写明。"""
    brand = brand or result.get("brand") or branding.DEFAULTS["name"]
    parts = [HTML_HEAD % {"title": _esc(result["title"])}]
    parts.append('<div class="hint">这一页是打印版式：用浏览器「打印」（Ctrl/Cmd + P）选择“另存为 PDF”即可得到 PDF 文件。'
                 '服务端 PDF 导出见同一份报表的「导出 PDF」按钮。</div>')
    parts.append("<header><h1>%s</h1><div class=\"meta\">统计周期 %s – %s（%d 天） · 生成时间 %s · %s</div></header>" % (
        _esc(result["title"]),
        time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["start"])),
        time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["end"])), result["days"],
        time.strftime("%Y-%m-%d %H:%M", time.localtime(result["generated_at"])), _esc(brand)))
    for sec in result["sections"]:
        parts.append("<section><h2>%s</h2>" % _esc(sec["title"]))
        if sec["rows"]:
            parts.append("<table><thead><tr>%s</tr></thead><tbody>" % "".join(
                "<th>%s</th>" % _esc(c) for c in sec["columns"]))
            for row in sec["rows"]:
                parts.append("<tr>%s</tr>" % "".join("<td>%s</td>" % _esc(v) for v in row))
            parts.append("</tbody></table>")
        else:
            parts.append('<div class="note">（本块没有数据）</div>')
        if sec.get("note"):
            parts.append('<div class="note">%s</div>' % _esc(sec["note"]))
        parts.append("</section>")
    parts.append("<footer>由 %s 生成 · 数据与控制台同一份来源</footer></body></html>" % _esc(brand))
    return "".join(parts).encode("utf-8")


# ------------------------------------------------------------------ 计划与发送
def period_key(freq, now):
    if freq == "daily":
        return time.strftime("%Y-%m-%d", time.localtime(now))
    if freq == "monthly":
        return time.strftime("%Y-%m", time.localtime(now))
    return time.strftime("%G-W%V", time.localtime(now))


def scheduled_ts(sched, now):
    """当前周期内应发送的时间点（本地时区）。"""
    lt = time.localtime(now)
    if sched["freq"] == "daily":
        return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, sched["hour"], 0, 0, 0, 0, -1)))
    if sched["freq"] == "monthly":
        return int(time.mktime((lt.tm_year, lt.tm_mon, sched["day"], sched["hour"], 0, 0, 0, 0, -1)))
    delta = (lt.tm_wday - sched["weekday"]) % 7
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - delta, sched["hour"], 0, 0, 0, 0, -1)))


def is_due(d, now=None):
    now = int(now or time.time())
    if not d.get("enabled"):
        return False
    return now >= scheduled_ts(d["schedule"], now)


def _ncfg(conn, d):
    ncfg = alerts.load_settings(conn)[1]
    if d.get("recipients"):
        ncfg = json.loads(json.dumps(ncfg))
        ncfg["email"]["to"] = list(d["recipients"])
    return ncfg


def attachments_of(d, result):
    """生成附件 [(filename, mime, bytes)]；PDF 依赖缺失时抛 RuntimeError，由调用方如实报告。"""
    out = []
    stamp = time.strftime("%Y%m%d", time.localtime(result["period"]["end"]))
    base = "report-%s" % stamp
    if "csv" in d["formats"]:
        out.append((base + ".csv", "text/csv", csv_bytes(result)))
    if "pdf" in d["formats"]:
        import pdfreport
        out.append((base + ".pdf", "application/pdf", pdfreport.render(result)))
    return out


def _record(conn, rid, status, error=""):
    conn.execute("UPDATE report_defs SET last_run=?, last_status=?, last_error=? WHERE id=?",
                 (int(time.time()), status, error[:300], int(rid)))
    conn.commit()


def send(conn, d, result, only=None):
    """发送一份已渲染的报表；返回 alerts.send 的结果列表。"""
    ncfg = _ncfg(conn, d)
    lines = text_lines(result)
    stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime(result["generated_at"]))
    try:
        atts = attachments_of(d, result)
    except Exception as e:
        _record(conn, d["id"], "failed", "附件生成失败：%s" % e)
        raise RuntimeError("附件生成失败：%s" % e)
    # 标题以「【默认标签】…」开头，alerts.send 会按品牌设置替换其中的标签
    return alerts.send(ncfg, "【%s】%s" % (DEFAULT_TAG, result["title"]), lines, stamp, only=only,
                       attachments=atts)


def run(conn, d, now=None, only=None):
    """渲染并发送一份报表，记录最近状态；异常原样抛出，由调用方决定是否告警。"""
    result = render(conn, d, now)
    try:
        res = send(conn, d, result, only=only)
    except Exception as e:
        _record(conn, d["id"], "failed", str(e))
        raise
    ok = any(r["ok"] for r in res)
    _record(conn, d["id"], "sent" if ok else "failed",
            "" if ok else "；".join("%s：%s" % (r["channel"], r["message"]) for r in res))
    return result, res


def run_due(now=None):
    """采集器每个周期调用：到点就发，同一周期只发一次；失败单独告警（不会无限重试）。"""
    now = int(now or time.time())
    conn = mdb.connect()
    sent = []
    try:
        for d in list_defs(conn):
            if not is_due(d, now):
                continue
            key = period_key(d["schedule"]["freq"], now)
            if d.get("last_period") == key:
                continue
            conn.execute("UPDATE report_defs SET last_period=? WHERE id=?", (key, d["id"]))
            conn.commit()
            try:
                _, res = run(conn, d, now)
                sent.append({"id": d["id"], "name": d["name"], "ok": any(r["ok"] for r in res)})
                mdb.audit("system", "", "report_run", d["name"],
                          [r["channel"] + ("：成功" if r["ok"] else "：失败") for r in res])
            except Exception as e:
                mdb.audit("system", "", "report_failed", d["name"], str(e)[:200])
                _fail_notice(conn, d, e)
                sent.append({"id": d["id"], "name": d["name"], "ok": False, "error": str(e)[:200]})
    finally:
        conn.close()
    return sent


def _fail_notice(conn, d, err):
    """报表失败单独通知一次；通知通道本身失败时只留审计，不重试。"""
    try:
        ncfg = _ncfg(conn, d)
        alerts.send(ncfg, "【%s】报表生成失败：%s" % (DEFAULT_TAG, d["name"]),
                    ["报表「%s」本次没有发出。" % d["name"], "原因：%s" % str(err)[:200],
                     "处理：在「自定义报表」里检查组件与收件人，或点「立即发送」重试。"],
                    time.strftime("%d/%m/%Y %H:%M"), only="email" if d.get("recipients") else None)
    except Exception:
        pass
