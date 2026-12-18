# -*- coding: utf-8 -*-
"""
Big screens (1.4.0): "IT 信息系统运行状态监控中心" wall displays.

  * A screen is a grid layout (24 columns x N rows) of widgets, stored in table `screens` as JSON. Three screens are
    created on first start (全局总览 / 资源与性能 / 告警指挥); administrators add, copy, edit (drag & drop in the
    browser, the AI assistant, or an external AI through JSON / the agent API) and delete screens.
  * The look follows 系统设置 → 品牌与外观 by default (logo, platform name, dark / light style); every screen may set
    its own title, subtitle, logo, colour scheme and accent colour.
  * Data: one call returns everything the widgets of a screen need (collect()), computed with the access scope of the
    viewer (a shared link uses the scope of the administrator who created it) and cached for a few seconds.
  * Sharing (table `screen_shares`): a link /s/<token> opens one or more screens without signing in, with or without
    a password, optionally expiring. Shared data leaves out collection error texts, ticket details and on-call contacts
    (unless the link allows contacts).

Python 3.6, standard library only.
"""
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit, urlunsplit

import monitor_db as mdb

COLS = 24
ROWS_DEFAULT, ROWS_MIN, ROWS_MAX = 20, 8, 48
MAX_WIDGETS = 40
MAX_SCREENS = 50
MAX_SHARES = 100
THEMES = ("auto", "cyan", "violet", "emerald", "amber", "glacier")
THEME_LABEL = {"auto": "跟随品牌与外观", "cyan": "深空青蓝", "violet": "赛博紫青", "emerald": "矩阵绿", "amber": "琥珀暖调",
               "glacier": "冰川浅蓝（浅色玻璃）"}
RE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
RE_WID = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
RE_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
RE_TOKEN = re.compile(r"^[A-Za-z0-9_-]{20,64}$")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
CACHE_TTL = 10

KPI = {   # key: (label, unit)
    "online": ("在线对象", "台"), "availability": ("24 小时可用率", "%"), "resp_ms": ("网站平均响应", "ms"),
    "alerts": ("活跃告警", "条"), "alerts_today": ("今日告警", "次"), "crit": ("严重告警", "条"),
    "tickets_open": ("待处理工单", "张"), "tickets_today": ("今日工单", "张"), "mttr": ("平均处置时长", "分钟"),
    "sla": ("SLA 达成率", "%"), "oncall": ("值班在岗", "人"), "sites_up": ("网站在线", "个"),
    "cpu": ("CPU 均值", "%"), "mem": ("内存均值", "%"), "disk": ("磁盘均值", "%"), "net": ("网络吞吐", ""),
    "sec_score": ("安全评分", "/100"), "devices": ("网络设备在线", "台"),
    # 1.6.3 cloud
    "cloud_res": ("云资源", "个"), "cloud_running": ("云主机运行", "台"), "cloud_cpu": ("云主机 CPU 均值", "%"),
    "cloud_mem": ("云主机内存均值", "%"), "cloud_spend": ("本月云费用", ""), "cloud_expiring": ("30 天内到期", "个"),
    "cloud_idle": ("闲置资源", "个"), "cloud_accounts": ("云账号正常", ""), "cloud_alerts": ("云告警", "条"),
    "cloud_regions": ("云地域", "个"),
}
CLOUD_KPI = tuple(k for k in KPI if k.startswith("cloud_"))
GAUGE = {"cpu": "CPU 使用率", "mem": "内存占用", "disk": "磁盘空间", "online": "在线率", "availability": "可用率",
         "sla": "SLA 达成", "sec_score": "安全评分"}
RES_SERIES = {"cpu": "CPU", "mem": "内存", "disk": "磁盘"}
NET_SERIES = {"rx": "入流量", "tx": "出流量"}
TOP_METRIC = {"cpu": "CPU", "mem": "内存", "disk": "磁盘", "net": "网络", "load": "负载"}
HEAT_METRIC = {"cpu": "CPU", "mem": "内存", "disk": "磁盘"}
OBJ_KIND = {"all": "全部", "servers": "服务器", "devices": "网络与设备", "sites": "网站"}
LEVELS = {"all": "全部", "crit": "严重", "warn": "警告"}
TICKET_FILTER = {"open": "未关闭", "mine": "未分配", "all": "全部"}
RADAR_DIMS = {"cpu": "CPU", "mem": "内存", "disk": "磁盘", "online": "在线", "availability": "可用率", "alerts": "告警",
              "sla": "SLA", "sec_score": "安全"}

# type: name, default w, h, min w, h, props spec {key: (kind, arg, default)}, data sources, description
# 1.5.0: trend widgets can show weeks to a year (hourly / daily summaries)
HOURS_OPTS = {"6": "6 小时", "12": "12 小时", "24": "24 小时", "168": "7 天", "720": "30 天", "2160": "90 天", "8760": "1 年"}
LONG_STEP = {168: 3600, 720: 3 * 3600, 2160: 6 * 3600, 8760: 86400}
WIDGETS = {
    "kpis": ("核心指标卡", 24, 2, 4, 2, {"metrics": ("multi", {k: v[0] for k, v in KPI.items()}, ["online", "availability", "resp_ms", "alerts", "tickets_open", "oncall"])},
             ("latest", "sites", "tickets", "oncall", "avail", "trend", "events", "security"),
             "一行指标卡（最多 8 个），带 24 小时迷你曲线"),
    "gauges": ("资源环形仪表", 7, 4, 4, 3, {"metrics": ("multi", GAUGE, ["cpu", "mem", "disk", "online"])},
               ("latest", "avail", "tickets", "security"), "2–4 个环形仪表：资源均值、在线率、可用率、SLA、安全评分"),
    "res_trend": ("资源利用率趋势", 10, 5, 5, 3, {"series": ("multi", RES_SERIES, ["cpu", "mem", "disk"]),
                                              "hours": ("enum", HOURS_OPTS, "24")},
                  ("trend",), "CPU / 内存 / 磁盘均值曲线"),
    "net_trend": ("网络流量监控", 10, 5, 5, 3, {"series": ("multi", NET_SERIES, ["rx", "tx"]),
                                            "hours": ("enum", HOURS_OPTS, "24")},
                  ("trend",), "全部对象入 / 出流量合计曲线"),
    "status_donut": ("对象状态分布", 7, 5, 4, 3, {"kind": ("enum", OBJ_KIND, "all")}, ("latest", "sites"),
                     "正常 / 告警 / 严重 / 离线 / 维护 环形图"),
    "alert_list": ("告警中心", 7, 8, 4, 3, {"level": ("enum", LEVELS, "all"), "limit": ("int", (3, 50), 12)},
                   ("latest", "sites"), "当前活跃告警，严重在前"),
    "alert_trend": ("告警趋势（24 小时）", 10, 4, 5, 3, {}, ("alert_trend",), "按小时统计的告警次数（严重 / 警告）"),
    "event_stream": ("实时事件流", 7, 6, 4, 3, {"limit": ("int", (5, 60), 20)}, ("events",),
                     "告警触发 / 恢复和工单动态"),
    "topn": ("高负载对象 TOP N", 7, 5, 4, 3, {"metric": ("enum", TOP_METRIC, "cpu"), "limit": ("int", (3, 20), 8)},
             ("latest",), "按指标排序的横向条形图"),
    "heatmap": ("负载热力图", 7, 5, 4, 3, {"metric": ("enum", HEAT_METRIC, "cpu")}, ("latest",), "每个对象一个格子，按负载着色"),
    "group_map": ("节点分组分布", 7, 5, 4, 3, {}, ("latest", "groups"), "按分组展示的节点星图（分组即区域 / 机房）"),
    "site_list": ("网站与证书", 7, 5, 4, 3, {"limit": ("int", (3, 30), 10)}, ("sites",), "网站可用性、响应时间、证书剩余天数"),
    "storage": ("存储容量分布", 7, 5, 4, 3, {"limit": ("int", (3, 20), 6)}, ("latest",), "使用率最高的分区"),
    "object_table": ("监控对象列表", 10, 6, 6, 3, {"kind": ("enum", OBJ_KIND, "all"), "limit": ("int", (3, 60), 12)},
                     ("latest",), "对象名、状态、CPU / 内存 / 磁盘、流量"),
    "service_matrix": ("服务健康矩阵", 10, 5, 5, 3, {}, ("latest",), "被监控的服务 / 容器 / 接口 / VPN 运行状态"),
    "ticket_queue": ("工单处置队列", 7, 8, 4, 3, {"filter": ("enum", TICKET_FILTER, "open"), "limit": ("int", (3, 40), 10)},
                     ("tickets",), "待处理工单，按优先级与时间排序"),
    "ticket_stats": ("工单与 SLA", 7, 5, 4, 3, {}, ("tickets",), "工单状态分布、平均处置时长、各优先级 SLA 达成率"),
    "ticket_timeline": ("重大事件处置时间线", 10, 5, 5, 3, {}, ("tickets",), "最高优先级未关闭工单的处置过程"),
    "oncall": ("值班响应矩阵", 7, 5, 4, 3, {"show_contact": ("bool", None, False)}, ("oncall", "tickets"),
               "当前值班人员和处理中的工单"),
    "security": ("安全态势", 7, 5, 4, 3, {}, ("security",), "平均安全评分、严重 / 警告问题、漏洞统计"),
    "radar": ("运行健康雷达", 7, 5, 4, 3, {"dims": ("multi", RADAR_DIMS, ["cpu", "mem", "disk", "online", "availability", "alerts"])},
              ("latest", "avail", "tickets", "security"), "多维健康评分（越外越健康）"),
    # 1.6.3 cloud resources (monitored resources only)
    "cloud_overview": ("云资源概览", 7, 5, 4, 3, {}, ("cloud",), "云账号、资源、运行 / 停止 / 异常、地域与云厂商数量"),
    "cloud_providers": ("各云厂商分布", 7, 6, 4, 3, {}, ("cloud",), "每家云的资源数、运行数和本月费用"),
    "cloud_trend": ("云主机负载趋势", 10, 5, 5, 3, {"series": ("multi", {"cpu": "CPU 均值", "cpu_max": "CPU 峰值", "mem": "内存均值"},
                                                                ["cpu", "cpu_max", "mem"])}, ("cloud",),
                    "最近 24 小时云主机 CPU 均值、峰值和内存均值"),
    "cloud_spend": ("云费用趋势", 10, 5, 5, 3, {}, ("cloud",), "近 6 个月费用、本月与上月对比、预算使用"),
    "cloud_top": ("云主机负载 TOP N", 7, 5, 4, 3, {"metric": ("enum", {"cpu": "CPU", "mem": "内存"}, "cpu"), "limit": ("int", (3, 20), 8)},
                  ("cloud",), "按 CPU 或内存排序的云主机"),
    "cloud_heat": ("云资源热力图", 7, 5, 4, 3, {"metric": ("enum", {"cpu": "CPU", "mem": "内存"}, "cpu")}, ("cloud",),
                   "每个云资源一个格子，按负载着色，停止 / 异常单独标色"),
    "cloud_types": ("资源类型分布", 7, 5, 4, 3, {}, ("cloud",), "云服务器、轻量服务器、数据库等各类型数量"),
    "cloud_regions": ("地域分布", 7, 5, 4, 3, {"limit": ("int", (3, 24), 10)}, ("cloud",), "各地域资源数、运行数和 CPU 均值"),
    "cloud_accounts": ("云账号健康", 7, 5, 4, 3, {}, ("cloud",), "每个云账号的连接状态、资源数和最近同步时间"),
    "cloud_expiry": ("即将到期资源", 7, 5, 4, 3, {"days": ("int", (7, 90), 30), "limit": ("int", (3, 30), 10)}, ("cloud",),
                     "包年包月资源的剩余天数"),
    "cloud_idle": ("闲置资源", 7, 5, 4, 3, {"limit": ("int", (3, 30), 10)}, ("cloud",), "24 小时 CPU 均值很低、可考虑降配或释放的资源"),
    "cloud_table": ("云资源列表", 10, 6, 6, 3, {"limit": ("int", (3, 60), 14)}, ("cloud",), "名称、云厂商、地域、状态、规格、CPU / 内存、到期"),
    "text": ("文字公告", 7, 3, 2, 2, {"content": ("str", 500, ""), "size": ("enum", {"s": "小", "m": "中", "l": "大"}, "m")},
             (), "自定义文字，例如值班电话、通知"),
}
SOURCES = ("latest", "sites", "trend", "avail", "alert_trend", "events", "tickets", "oncall", "groups", "security", "cloud")


# ------------------------------------------------------------------ default screens
def _w(i, t, x, y, w, h, title="", **props):
    return {"id": "w%d" % i, "type": t, "x": x, "y": y, "w": w, "h": h, "title": title, "props": props}


CLOUD_SCREEN = {"id": "cloud", "name": "云资源", "rows": 20, "widgets": [
    _w(1, "kpis", 0, 0, 24, 2, metrics=["cloud_res", "cloud_running", "cloud_cpu", "cloud_mem", "cloud_spend", "cloud_expiring", "cloud_idle", "cloud_alerts"]),
    _w(2, "cloud_overview", 0, 2, 6, 6),
    _w(3, "cloud_trend", 6, 2, 12, 6),
    _w(4, "cloud_accounts", 18, 2, 6, 6),
    _w(5, "cloud_providers", 0, 8, 6, 6),
    _w(6, "cloud_heat", 6, 8, 6, 6),
    _w(7, "cloud_spend", 12, 8, 6, 6),
    _w(8, "cloud_types", 18, 8, 6, 6),
    _w(9, "cloud_top", 0, 14, 6, 6, metric="cpu", limit=8),
    _w(10, "cloud_regions", 6, 14, 6, 6),
    _w(11, "cloud_expiry", 12, 14, 6, 6),
    _w(12, "cloud_idle", 18, 14, 6, 6),
]}


def builtin_screens():
    return [
        {"id": "overview", "name": "全局总览", "rows": 20, "widgets": [
            _w(1, "kpis", 0, 0, 24, 2, metrics=["online", "availability", "resp_ms", "alerts", "tickets_open", "oncall"]),
            _w(2, "group_map", 0, 2, 7, 6),
            _w(3, "net_trend", 7, 2, 11, 6),
            _w(4, "alert_list", 18, 2, 6, 9),
            _w(5, "gauges", 0, 8, 7, 6),
            _w(6, "service_matrix", 7, 8, 11, 6),
            _w(7, "status_donut", 0, 14, 7, 6),
            _w(8, "topn", 7, 14, 11, 6, metric="cpu", limit=10),
            _w(9, "event_stream", 18, 11, 6, 9),
        ]},
        {"id": "resources", "name": "资源与性能", "rows": 20, "widgets": [
            _w(1, "kpis", 0, 0, 24, 2, metrics=["cpu", "mem", "disk", "net", "resp_ms", "sec_score"]),
            _w(2, "gauges", 0, 2, 7, 6, metrics=["cpu", "mem", "disk", "online"]),
            _w(3, "res_trend", 7, 2, 11, 6),
            _w(4, "topn", 18, 2, 6, 6, title="高负载对象 TOP 8", metric="cpu", limit=8),
            _w(5, "heatmap", 0, 8, 7, 6, metric="cpu"),
            _w(6, "radar", 7, 8, 5, 6),
            _w(7, "topn", 12, 8, 6, 6, title="网络吞吐 TOP 8", metric="net", limit=8),
            _w(8, "storage", 18, 8, 6, 6),
            _w(9, "object_table", 0, 14, 12, 6),
            _w(10, "site_list", 12, 14, 6, 6),
            _w(11, "security", 18, 14, 6, 6),
        ]},
        CLOUD_SCREEN,
        {"id": "command", "name": "告警指挥", "rows": 20, "widgets": [
            _w(1, "kpis", 0, 0, 24, 2, metrics=["alerts", "alerts_today", "mttr", "crit", "tickets_open", "oncall"]),
            _w(2, "alert_list", 0, 2, 8, 18, title="告警处置队列", limit=20),
            _w(3, "alert_trend", 8, 2, 10, 6),
            _w(4, "oncall", 18, 2, 6, 6),
            _w(5, "ticket_timeline", 8, 8, 10, 6),
            _w(6, "event_stream", 18, 8, 6, 6),
            _w(7, "ticket_queue", 8, 14, 5, 6),
            _w(8, "ticket_stats", 13, 14, 5, 6),
            _w(9, "status_donut", 18, 14, 6, 6, title="告警分级 / 对象状态"),
        ]},
    ]


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS screens (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, cfg TEXT NOT NULL DEFAULT '{}', builtin INTEGER NOT NULL DEFAULT 0,
        sort INTEGER NOT NULL DEFAULT 100, created_by TEXT, created_at INTEGER, updated_by TEXT, updated_at INTEGER)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS screen_shares (
        id TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', screens TEXT NOT NULL DEFAULT '[]',
        rotate INTEGER NOT NULL DEFAULT 0, pw_hash TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL DEFAULT 0,
        theme TEXT NOT NULL DEFAULT '', show_contact INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL, created_at INTEGER, last_used INTEGER NOT NULL DEFAULT 0, views INTEGER NOT NULL DEFAULT 0)""")
    if mdb.get_meta(conn, "screens_seeded") is None:
        now = int(time.time())
        for i, s in enumerate(builtin_screens()):
            cfg = clean_screen(dict(s, theme="auto"))
            conn.execute("INSERT OR IGNORE INTO screens(id,name,cfg,builtin,sort,created_by,created_at,updated_by,updated_at) "
                         "VALUES(?,?,?,1,?,'system',?,'system',?)",
                         (s["id"], s["name"], json.dumps(cfg, ensure_ascii=False), (i + 1) * 10, now, now))
        mdb.set_meta(conn, "screens_seeded", str(now))
        conn.commit()
    if mdb.get_meta(conn, "screens_cloud_seeded") is None:              # 1.6.3: built-in cloud screen for existing installs
        now = int(time.time())
        if not conn.execute("SELECT 1 FROM screens WHERE id='cloud'").fetchone():
            cfg = clean_screen(dict(CLOUD_SCREEN, theme="auto"))
            sort = (conn.execute("SELECT MAX(sort) FROM screens WHERE builtin=1").fetchone()[0] or 20) + 5
            conn.execute("INSERT OR IGNORE INTO screens(id,name,cfg,builtin,sort,created_by,created_at,updated_by,updated_at) "
                         "VALUES('cloud',?,?,1,?,'system',?,'system',?)", (CLOUD_SCREEN["name"], json.dumps(cfg, ensure_ascii=False), sort, now, now))
        mdb.set_meta(conn, "screens_cloud_seeded", str(now))
        conn.commit()


# ------------------------------------------------------------------ validation
def _text(v, n, what, required=False):
    s = _CTRL.sub("", str(v if v is not None else "")).strip()
    if required and not s:
        raise mdb.ValidationError("请填写%s" % what)
    if len(s) > n:
        raise mdb.ValidationError("%s不能超过 %d 个字" % (what, n))
    return s


def _int(v, lo, hi, default):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def clean_props(t, props):
    spec = WIDGETS[t][5]
    props = props if isinstance(props, dict) else {}
    out = {}
    for k, (kind, arg, default) in spec.items():
        v = props.get(k, default)
        if kind == "multi":
            v = [x for x in (v if isinstance(v, list) else default) if x in arg]
            seen = []
            for x in v:
                if x not in seen:
                    seen.append(x)
            out[k] = seen[:8] or list(default)
        elif kind == "enum":
            v = str(v)
            out[k] = v if v in arg else default
        elif kind == "int":
            out[k] = _int(v, arg[0], arg[1], default)
        elif kind == "bool":
            out[k] = bool(v)
        elif kind == "str":
            out[k] = _text(v, arg, "文字内容")
    return out


def clean_screen(data, logo_check=None):
    """Validated screen configuration. Raises mdb.ValidationError with a message for the user / AI."""
    if not isinstance(data, dict):
        raise mdb.ValidationError("大屏配置格式错误")
    out = {"name": _text(data.get("name"), 40, "大屏名称", required=True),
           "title": _text(data.get("title"), 60, "大屏标题"),
           "subtitle": _text(data.get("subtitle"), 100, "副标题"),
           "theme": data.get("theme") if data.get("theme") in THEMES else "auto",
           "accent": data.get("accent") if RE_COLOR.match(str(data.get("accent") or "")) else "",
           "refresh": _int(data.get("refresh"), 10, 600, 30),
           "ticker": bool(data.get("ticker", True)),
           "rows": _int(data.get("rows"), ROWS_MIN, ROWS_MAX, ROWS_DEFAULT),
           "group": _int(data.get("group"), 0, 10 ** 9, 0)}                   # 1.4.1: 0 = everything the viewer sees
    logo = str(data.get("logo") or "")
    if logo and logo_check:
        logo_check(logo)
    out["logo"] = logo if logo.startswith("data:image/") else ""
    ws = data.get("widgets")
    if not isinstance(ws, list):
        raise mdb.ValidationError("widgets 必须是列表")
    if len(ws) > MAX_WIDGETS:
        raise mdb.ValidationError("一块大屏最多 %d 个组件" % MAX_WIDGETS)
    rows, used, widgets, ids = out["rows"], {}, [], set()
    for i, w in enumerate(ws):
        if not isinstance(w, dict):
            raise mdb.ValidationError("第 %d 个组件格式错误" % (i + 1))
        t = str(w.get("type") or "")
        if t not in WIDGETS:
            raise mdb.ValidationError("未知的组件类型：%s（可用：%s）" % (t[:30], "、".join(WIDGETS)))
        name, _dw, _dh, mw, mh = WIDGETS[t][:5]
        wid = str(w.get("id") or "")
        if not RE_WID.match(wid) or wid in ids:
            wid = "w%d" % (i + 1)
            while wid in ids:
                wid += "x"
        ids.add(wid)
        try:
            x, y, ww, hh = int(w.get("x")), int(w.get("y")), int(w.get("w")), int(w.get("h"))
        except (TypeError, ValueError):
            raise mdb.ValidationError("组件 %s（%s）的位置或大小不是整数" % (wid, name))
        ww, hh = max(mw, min(COLS, ww)), max(mh, min(rows, hh))
        if x < 0 or y < 0 or x + ww > COLS or y + hh > rows:
            raise mdb.ValidationError("组件 %s（%s）超出画布：x+w 不能超过 %d，y+h 不能超过 %d" % (wid, name, COLS, rows))
        for cx in range(x, x + ww):
            for cy in range(y, y + hh):
                other = used.get((cx, cy))
                if other:
                    raise mdb.ValidationError("组件 %s（%s）与 %s 重叠（格子 %d,%d）" % (wid, name, other, cx, cy))
                used[(cx, cy)] = wid
        widgets.append({"id": wid, "type": t, "x": x, "y": y, "w": ww, "h": hh,
                        "title": _text(w.get("title"), 40, "组件标题"), "props": clean_props(t, w.get("props"))})
    out["widgets"] = widgets
    return out


def catalog():
    """Widget catalogue for the editor, the AI assistant and external AI."""
    out = []
    for t, (name, dw, dh, mw, mh, spec, src, desc) in WIDGETS.items():
        props = {}
        for k, (kind, arg, default) in spec.items():
            p = {"kind": kind, "default": default}
            if kind in ("multi", "enum"):
                p["options"] = dict(arg)
            elif kind == "int":
                p["min"], p["max"] = arg
            elif kind == "str":
                p["max"] = arg
            props[k] = p
        out.append({"type": t, "name": name, "default_w": dw, "default_h": dh, "min_w": mw, "min_h": mh,
                    "props": props, "description": desc})
    return out


SCHEMA_HELP = ("大屏为 24 列 × rows 行（默认 20，范围 %d–%d）的网格，左上角为 (0,0)。每个组件：{id, type, x, y, w, h, title, props}；"
               "x+w ≤ 24、y+h ≤ rows，组件之间不能重叠，空白处会留空。title 为空时用组件默认名称。"
               "屏幕字段：name（名称，必填）、title（大标题，空=IT 信息系统运行状态监控中心）、subtitle（空=品牌名称·大屏名称）、"
               "theme（auto 跟随品牌与外观 / cyan / violet / emerald / amber / glacier 浅色玻璃）、accent（主色 #RRGGBB，空=色系默认）、"
               "refresh（刷新秒数 10–600）、ticker（底部滚动播报）、rows、group（只显示某个分组及其子分组的数据，0 = 全部）、widgets。" % (ROWS_MIN, ROWS_MAX))


# ------------------------------------------------------------------ AI design
def design_templates():
    """Four complete, validated reference layouts for the AI-design dialog."""
    return [{"id": s["id"], "name": s["name"], "cfg": clean_screen(dict(s, theme="auto"))} for s in builtin_screens()]


def _design_text(value, limit):
    return re.sub(r"\s+", " ", _CTRL.sub("", str(value or ""))).strip()[:limit]


def _design_url(value):
    """A useful website address without userinfo, query strings or fragments (which may contain credentials)."""
    try:
        p = urlsplit(str(value or ""))
        host = p.hostname or ""
        if not host:
            return ""
        if ":" in host:
            host = "[" + host + "]"
        netloc = host + (":%d" % p.port if p.port else "")
        return urlunsplit((p.scheme, netloc, p.path, "", ""))[:240]
    except (TypeError, ValueError):
        return ""


def design_context(conn, latest, sites):
    """Only the non-secret inventory fields needed to write a useful screen-design prompt."""
    groups = [{"id": r["id"], "name": _design_text(r["name"], 60)}
              for r in conn.execute("SELECT id, name FROM groups ORDER BY sort, id")]
    group_names = {g["id"]: g["name"] for g in groups}
    objects, sites_out = [], []
    summary = {"objects": 0, "online": 0, "offline": 0, "pending": 0, "alerting": 0, "alerts": 0,
               "sites": 0, "sites_online": 0, "sites_offline": 0, "sites_pending": 0, "sites_alerting": 0, "sites_alerts": 0}
    rows = sorted((latest or {}).values(), key=lambda x: (x.get("sort", 0), str(x.get("id") or "")))
    for s in rows:
        alerts = [a for a in s.get("alerts") or [] if a.get("lv") in ("crit", "warn")]
        offline = bool(s.get("ts")) and (s.get("ok") == 0 or any(a.get("key") == "offline" for a in alerts))
        state = "offline" if offline else "online" if s.get("ts") else "pending"
        summary["objects"] += 1
        summary[state] += 1
        summary["alerting"] += bool(alerts)
        summary["alerts"] += len(alerts)
        gid = s.get("group_id")
        objects.append({"id": _design_text(s.get("id"), 40), "name": _design_text(s.get("name"), 60),
                        "type": _design_text(s.get("conn_type"), 24), "group": group_names.get(gid, "未分组"),
                        "status": _status(s), "alerts": len(alerts)})
    for st in (sites or {}).get("sites") or []:
        if not st.get("enabled", 1):
            continue
        alerts = [a for a in st.get("alerts") or [] if a.get("lv") in ("crit", "warn")]
        last = st.get("last") or {}
        state = "pending" if last.get("ok") is None else "offline" if last.get("ok") == 0 else "online"
        summary["sites"] += 1
        summary["sites_" + state] += 1
        summary["sites_alerting"] += bool(alerts)
        summary["sites_alerts"] += len(alerts)
        status = "crit" if any(a.get("lv") == "crit" for a in alerts) else "warn" if alerts else state
        sites_out.append({"id": st.get("id"), "name": _design_text(st.get("name"), 60), "url": _design_url(st.get("url")),
                          "status": status, "alerts": len(alerts)})
    return {"summary": summary, "groups": groups, "objects": objects, "sites": sites_out}


def design_prompt(ctx):
    """Compact Chinese default prompt; long inventories are summarised without inventing entries."""
    s = ctx["summary"]
    lines = ["请依据以下当前真实监控内容设计大屏，突出在线、离线、告警概况和重点对象；不得编造对象、网站、状态、指标或告警。",
             "对象共 %(objects)d 个：在线 %(online)d，离线 %(offline)d，待采集 %(pending)d；%(alerting)d 个有告警，共 %(alerts)d 条活跃告警。" % s,
             "网站共 %(sites)d 个：在线 %(sites_online)d，离线 %(sites_offline)d，待检查 %(sites_pending)d；%(sites_alerting)d 个有告警，共 %(sites_alerts)d 条活跃告警。" % s]
    if not s["objects"] and not s["sites"]:
        lines.append("当前没有监控对象或网站；按真实空状态设计，不要填入演示对象或虚假指标。")
    if ctx["groups"]:
        names = [g["name"] for g in ctx["groups"]]
        group_line = "分组（%d）：%s" % (len(names), "、".join(names[:16]))
        if len(names) > 16:
            group_line += "；其余 %d 个分组未展开" % (len(names) - 16)
        lines.append(group_line[:260])
    status_label = {"ok": "正常", "warn": "警告", "crit": "严重", "offline": "离线", "maint": "维护", "pending": "待采集",
                    "online": "在线"}

    def clipped(items):
        out, size = [], 0
        for line in items:
            if out and size + len(line) + 1 > 720:
                break
            out.append(line)
            size += len(line) + 1
        return out

    if ctx["objects"]:
        objects = ["- %s / %s / %s / %s / %s / 告警 %d 条" %
                   (o["name"], o["id"], o["type"], o["group"], status_label.get(o["status"], o["status"]), o["alerts"])
                   for o in ctx["objects"]]
        shown = clipped(objects)
        lines.append("真实对象（名称 / ID / 类型 / 分组 / 状态 / 告警数）：")
        lines.extend(shown)
        if len(shown) < len(objects):
            lines.append("- 其余 %d 个对象未展开，上方概况仍统计全部对象" % (len(objects) - len(shown)))
    if ctx["sites"]:
        sites = ["- %s / %s / %s / 告警 %d 条" % (w["name"], w["url"] or "未配置 URL", status_label.get(w["status"], w["status"]),
                                               w["alerts"]) for w in ctx["sites"]]
        shown = clipped(sites)
        lines.append("真实网站（名称 / URL / 状态 / 告警数）：")
        lines.extend(shown)
        if len(shown) < len(sites):
            lines.append("- 其余 %d 个网站未展开，上方概况仍统计全部网站" % (len(sites) - len(shown)))
    lines.append("充分利用 24 列画布，组件不得重叠；没有数据时使用正常空状态。以上清单仅用于选择展示内容。")
    return "\n".join(lines)


# ------------------------------------------------------------------ storage
def list_screens(conn):
    ensure_schema(conn)
    out = []
    for r in conn.execute("SELECT * FROM screens ORDER BY sort, created_at, id"):
        try:
            cfg = json.loads(r["cfg"] or "{}")
        except ValueError:
            cfg = {}
        out.append({"id": r["id"], "name": r["name"], "builtin": bool(r["builtin"]), "sort": r["sort"],
                    "updated_at": r["updated_at"], "updated_by": r["updated_by"], "cfg": cfg})
    return out


def get_screen(conn, sid):
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM screens WHERE id=?", (sid,)).fetchone()
    if not r:
        return None
    try:
        cfg = json.loads(r["cfg"] or "{}")
    except ValueError:
        cfg = {}
    return {"id": r["id"], "name": r["name"], "builtin": bool(r["builtin"]), "updated_at": r["updated_at"],
            "updated_by": r["updated_by"], "cfg": cfg}


def new_id(conn, name):
    base = re.sub(r"[^a-z0-9-]+", "-", str(name or "").lower()).strip("-")[:20]
    if not RE_ID.match(base or ""):
        base = "screen"
    sid, n = base, 1
    while conn.execute("SELECT 1 FROM screens WHERE id=?", (sid,)).fetchone():
        n += 1
        sid = "%s-%d" % (base, n)
    return sid


def save_screen(conn, sid, cfg, username):
    """Insert or update; cfg already cleaned. Returns the id."""
    ensure_schema(conn)
    now = int(time.time())
    if sid and conn.execute("SELECT 1 FROM screens WHERE id=?", (sid,)).fetchone():
        conn.execute("UPDATE screens SET name=?, cfg=?, updated_by=?, updated_at=? WHERE id=?",
                     (cfg["name"], json.dumps(cfg, ensure_ascii=False), username, now, sid))
    else:
        if conn.execute("SELECT COUNT(*) FROM screens").fetchone()[0] >= MAX_SCREENS:
            raise mdb.ValidationError("最多 %d 块大屏" % MAX_SCREENS)
        if sid and not RE_ID.match(sid):
            raise mdb.ValidationError("大屏 ID 只能用小写字母、数字和连字符（2–32 位）")
        sid = sid or new_id(conn, cfg["name"])
        top = conn.execute("SELECT COALESCE(MAX(sort), 0) FROM screens").fetchone()[0]
        conn.execute("INSERT INTO screens(id,name,cfg,builtin,sort,created_by,created_at,updated_by,updated_at) "
                     "VALUES(?,?,?,0,?,?,?,?,?)", (sid, cfg["name"], json.dumps(cfg, ensure_ascii=False), top + 10,
                                                    username, now, username, now))
    conn.commit()
    _CACHE.clear()
    return sid


def delete_screen(conn, sid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM screens WHERE id=?", (sid,)).rowcount
    for r in conn.execute("SELECT id, screens FROM screen_shares").fetchall():     # drop it from share links
        try:
            ids = [x for x in json.loads(r["screens"] or "[]") if x != sid]
        except ValueError:
            ids = []
        if ids:
            conn.execute("UPDATE screen_shares SET screens=? WHERE id=?", (json.dumps(ids), r["id"]))
        else:
            conn.execute("DELETE FROM screen_shares WHERE id=?", (r["id"],))
    conn.commit()
    return n


def reorder(conn, ids):
    ensure_schema(conn)
    for i, sid in enumerate(ids[:MAX_SCREENS]):
        conn.execute("UPDATE screens SET sort=? WHERE id=?", ((i + 1) * 10, str(sid)))
    conn.commit()


# ------------------------------------------------------------------ share links
def public_share(r, base=""):
    try:
        ids = json.loads(r["screens"] or "[]")
    except ValueError:
        ids = []
    return {"id": r["id"], "name": r["name"], "screens": ids, "rotate": r["rotate"], "password": bool(r["pw_hash"]),
            "expires": r["expires"], "theme": r["theme"], "show_contact": bool(r["show_contact"]),
            "enabled": bool(r["enabled"]), "created_by": r["created_by"], "created_at": r["created_at"],
            "last_used": r["last_used"], "views": r["views"], "token": r["token"],
            "url": "%s/s/%s" % (base, r["token"])}


def list_shares(conn, base=""):
    ensure_schema(conn)
    return [public_share(r, base) for r in conn.execute("SELECT * FROM screen_shares ORDER BY created_at DESC")]


def clean_share(conn, data, old=None):
    if not isinstance(data, dict):
        raise mdb.ValidationError("格式错误")
    ids = data.get("screens", None if old is None else json.loads(old["screens"]))
    if not isinstance(ids, list) or not ids:
        raise mdb.ValidationError("请至少选择一块大屏或一个数字孪生站点")
    known = {r["id"] for r in conn.execute("SELECT id FROM screens")}
    try:                                                     # 1.6.0: digital twin sites can be shared too
        import twin
        known |= {twin.screen_id(x) for x in twin.list_sites(conn)}
    except Exception:
        pass
    ids = [str(x) for x in ids if str(x) in known][:12]
    if not ids:
        raise mdb.ValidationError("选择的大屏不存在")
    out = {"screens": ids, "name": _text(data.get("name", old["name"] if old else ""), 40, "分享名称"),
           "rotate": _int(data.get("rotate", old["rotate"] if old else 0), 0, 3600, 0),
           "theme": data.get("theme", old["theme"] if old else "") if data.get("theme", old["theme"] if old else "") in THEMES + ("",) else "",
           "show_contact": bool(data.get("show_contact", old["show_contact"] if old else False)),
           "enabled": bool(data.get("enabled", old["enabled"] if old else True))}
    if out["rotate"] and out["rotate"] < 10:
        out["rotate"] = 10
    exp = data.get("expires", old["expires"] if old else 0)
    out["expires"] = _int(exp, 0, 4102444800, 0)
    return out


def create_share(conn, data, password, username):
    ensure_schema(conn)
    if conn.execute("SELECT COUNT(*) FROM screen_shares").fetchone()[0] >= MAX_SHARES:
        raise mdb.ValidationError("分享链接最多 %d 个" % MAX_SHARES)
    d = clean_share(conn, data)
    pw = _share_password(password)
    shid, token = secrets.token_hex(6), secrets.token_urlsafe(24)
    conn.execute("INSERT INTO screen_shares(id,token,name,screens,rotate,pw_hash,expires,theme,show_contact,enabled,"
                 "created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                 (shid, token, d["name"], json.dumps(d["screens"]), d["rotate"], pw, d["expires"], d["theme"],
                  1 if d["show_contact"] else 0, 1 if d["enabled"] else 0, username, int(time.time())))
    conn.commit()
    return shid


def _share_password(password):
    if password in (None, ""):
        return ""
    p = str(password)
    if len(p) < 4 or len(p) > 64:
        raise mdb.ValidationError("访问密码为 4–64 个字符")
    return mdb.hash_password(p)


def update_share(conn, shid, data, password=None, clear_password=False, new_token=False):
    ensure_schema(conn)
    old = conn.execute("SELECT * FROM screen_shares WHERE id=?", (shid,)).fetchone()
    if not old:
        raise mdb.ValidationError("分享链接不存在")
    d = clean_share(conn, data, old)
    pw = old["pw_hash"]
    if clear_password:
        pw = ""
    elif password:
        pw = _share_password(password)
    token = secrets.token_urlsafe(24) if new_token else old["token"]
    conn.execute("UPDATE screen_shares SET token=?, name=?, screens=?, rotate=?, pw_hash=?, expires=?, theme=?, "
                 "show_contact=?, enabled=? WHERE id=?",
                 (token, d["name"], json.dumps(d["screens"]), d["rotate"], pw, d["expires"], d["theme"],
                  1 if d["show_contact"] else 0, 1 if d["enabled"] else 0, shid))
    conn.commit()


def delete_share(conn, shid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM screen_shares WHERE id=?", (shid,)).rowcount
    conn.commit()
    return n


def share_by_token(conn, token):
    """The share row if the token is valid, enabled and not expired; else None."""
    if not RE_TOKEN.match(str(token or "")):
        return None
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM screen_shares WHERE token=?", (token,)).fetchone()
    if not r or not r["enabled"] or (r["expires"] and r["expires"] < time.time()):
        return None
    return r


# ------------------------------------------------------------------ data
PROVIDERS = {}            # webapp registers latest(scope), sites(scope)
_CACHE = {}
_lock = threading.Lock()


def register(**funcs):
    PROVIDERS.update(funcs)


class Within(object):
    """Limits a viewer's scope to one group and its sub-groups (a site / region screen)."""
    def __init__(self, base, gids):
        self.base, self.gids, self.everything, self.strict = base, set(gids), False, True
        self.username = getattr(base, "username", "")

    def sees(self, obj):
        return (self.base is None or self.base.sees(obj)) and (obj.get("group_id") or 0) in self.gids


def group_scope(conn, base, gid):
    if not gid:
        return base
    ids, todo = set(), [int(gid)]
    rows = [(r["id"], r["parent_id"]) for r in conn.execute("SELECT id, parent_id FROM groups")]
    while todo:
        g = todo.pop()
        if g in ids:
            continue
        ids.add(g)
        todo += [i for i, p in rows if p == g]
    if base is not None and getattr(base, "everything", False):
        base = None
    return Within(base, ids)


def groups_list(conn):
    rows = {r["id"]: dict(r) for r in conn.execute("SELECT id, name, parent_id FROM groups ORDER BY sort, id")}

    def path(g, depth=0):
        p = rows.get(g["parent_id"]) if g["parent_id"] else None
        return (path(p, depth + 1) + " / " if p and depth < 8 else "") + g["name"]
    return [{"id": g["id"], "name": path(g)} for g in rows.values()]


def sources_of(cfgs):
    need = set()
    for cfg in cfgs:
        for w in cfg.get("widgets") or []:
            if w.get("type") in WIDGETS:
                need.update(WIDGETS[w["type"]][6])
                if w["type"] == "kpis" and any(m in CLOUD_KPI for m in (w.get("props") or {}).get("metrics") or []):
                    need.add("cloud")
                try:
                    h = int((w.get("props") or {}).get("hours") or 0)
                except (TypeError, ValueError):
                    h = 0
                if h in LONG_STEP:
                    need.add("trend:%d" % h)
    need.add("latest")            # header status, ticker
    need.add("tickets")
    need.add("oncall")
    return need


def _pct(v):
    try:
        return max(0.0, min(100.0, float(str(v).rstrip("%"))))
    except (TypeError, ValueError):
        return None


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _status(item):
    if item.get("maint"):
        return "maint"
    if not item.get("ts"):
        return "pending"
    if item.get("ok") == 0 or any(a["key"] == "offline" for a in item.get("alerts") or []):
        return "offline"
    lv = [a["lv"] for a in item.get("alerts") or [] if a["lv"] in ("crit", "warn") and a["key"] != "stale"]
    if "crit" in lv:
        return "crit"
    if lv or any(a["key"] == "stale" for a in item.get("alerts") or []):
        return "warn"
    return "ok"


def _kind(item):
    return "devices" if item.get("conn_type") in mdb.PROBED_TYPES else "servers"


def _servers(latest, public):
    out = []
    for s in sorted(latest.values(), key=lambda x: (x.get("sort", 0), x["id"])):
        d = s.get("data") or {}
        disks = []
        for dk in d.get("disks") or []:
            p = _pct(dk.get("pct"))
            if p is not None:
                disks.append({"mount": str(dk.get("mount") or "")[:40], "pct": p, "size": str(dk.get("size") or "")[:12],
                              "used": str(dk.get("used") or "")[:12]})
        if not disks and _pct(d.get("disk_pct")) is not None:
            disks.append({"mount": "/", "pct": _pct(d.get("disk_pct")), "size": str(d.get("disk_total") or ""),
                          "used": str(d.get("disk_used") or "")})
        try:
            load = float(d.get("load1") or 0) / max(1, int(d.get("cpus") or 1))
        except (TypeError, ValueError):
            load = None
        watch = []
        for w in d.get("watch") or []:
            if isinstance(w, dict) and w.get("name"):
                st = str(w.get("state") or "")
                watch.append({"kind": str(w.get("kind") or ""), "name": str(w["name"])[:40],
                              "ok": st in ("active", "running", "up")})
        out.append({"id": s["id"], "name": s["name"], "kind": _kind(s), "group_id": s.get("group_id"),
                    "status": _status(s), "ts": s.get("ts") or 0,
                    "cpu": _num(d.get("cpu_pct")), "mem": _num(d.get("mem_pct")),
                    "disk": max([x["pct"] for x in disks]) if disks else None, "load": load,
                    "rx": _num(d.get("net_rx_rate")), "tx": _num(d.get("net_tx_rate")),
                    "disks": disks[:8], "watch": watch[:40]})
    return out


def _alerts(latest, sites, public):
    out = []
    for s in latest.values():
        if s.get("maint"):
            continue
        for a in s.get("alerts") or []:
            if a["lv"] not in ("crit", "warn"):
                continue
            t = a["t"]
            if public and a["key"] == "offline":
                t = "采集失败，对象离线或无法连接"
            out.append({"target": s["name"], "id": s["id"], "key": a["key"], "lv": a["lv"], "t": t})
    for st in (sites or {}).get("sites") or []:
        if st.get("maint"):
            continue
        for a in st.get("alerts") or []:
            if a["lv"] in ("crit", "warn"):
                t = a["t"]
                if public and a["key"] == "down":
                    t = "网站无法访问"
                out.append({"target": st["name"], "id": "site:%d" % st["id"], "key": a["key"], "lv": a["lv"], "t": t})
    out.sort(key=lambda a: (0 if a["lv"] == "crit" else 1, a["target"]))
    return out


def _since_map(conn):
    try:
        return {(r["server_id"], r["key"]): r["since"] for r in conn.execute("SELECT server_id, key, since FROM alert_state")}
    except Exception:
        return {}


def _trend(conn, ids, now, step=1200):
    since = now - 86400
    buckets = {}
    if ids:
        q = "SELECT server_id, ts, m FROM snapshots WHERE ts>=? AND server_id IN (%s)" % ",".join("?" * len(ids))
        for r in conn.execute(q, [since] + list(ids)):
            if not r["m"]:
                continue
            try:
                m = json.loads(r["m"])
            except ValueError:
                continue
            b = buckets.setdefault(int((r["ts"] - since) // step), {})
            per = b.setdefault(r["server_id"], {"cpu": [], "mem": [], "disk": [], "rx": [], "tx": []})
            for k, f in (("cpu", "cpu_pct"), ("mem", "mem_pct"), ("rx", "net_rx_rate"), ("tx", "net_tx_rate")):
                v = _num(m.get(f))
                if v is not None:
                    per[k].append(v)
            v = _num(m.get("disk_max")) if m.get("disk_max") is not None else _pct(m.get("disk_pct"))
            if v is not None:
                per["disk"].append(v)
    n = int(86400 // step)
    series = {k: [] for k in ("cpu", "mem", "disk", "rx", "tx")}
    for i in range(n):
        b = buckets.get(i) or {}
        for k in series:
            vals = [sum(p[k]) / len(p[k]) for p in b.values() if p[k]]
            if not vals:
                series[k].append(None)
            elif k in ("rx", "tx"):
                series[k].append(round(sum(vals), 1))
            else:
                series[k].append(round(sum(vals) / len(vals), 1))
    return {"start": since, "step": step, "series": series}


def _trend_long(conn, ids, now, hours):
    """1.5.0: weeks to a year from the hourly / daily summaries (average over servers; traffic summed)."""
    import rollup
    import storage
    step = LONG_STEP[hours]
    start = now - hours * 3600
    start -= start % step if step < 86400 else 0
    if step >= 86400:
        start = rollup.day_start(start)
    cfg = storage.current(conn)
    res = rollup.DAY if step >= 86400 or start < now - cfg["hourly_days"] * 86400 else rollup.HOUR
    per = rollup._collect(conn, "s", [str(i) for i in ids], start, now, res) if ids else {}
    n = int((now - start) // step) + 1
    acc = [dict() for _ in range(n)]
    for (obj, ts), a in per.items():
        i = int((ts - start) // step)
        if not 0 <= i < n:
            continue
        v = a.values()
        b = acc[i].setdefault(obj, {"cpu": [], "mem": [], "disk": [], "rx": [], "tx": []})
        for k, f in (("cpu", "cpu_pct"), ("mem", "mem_pct"), ("rx", "net_rx_rate"), ("tx", "net_tx_rate")):
            if f in v:
                b[k].append(v[f][0])
        d = v.get("disk_max") or v.get("disk_pct")
        if d:
            b["disk"].append(d[0])
    series = {k: [] for k in ("cpu", "mem", "disk", "rx", "tx")}
    for b in acc:
        for k in series:
            vals = [sum(p[k]) / len(p[k]) for p in b.values() if p[k]]
            if not vals:
                series[k].append(None)
            elif k in ("rx", "tx"):
                series[k].append(round(sum(vals), 1))
            else:
                series[k].append(round(sum(vals) / len(vals), 1))
    return {"start": start, "step": step, "series": series}


def _avail(conn, ids, sites, now):
    vals = []
    if ids:
        q = ("SELECT server_id, SUM(ok) AS g, COUNT(*) AS n FROM snapshots WHERE ts>=? AND server_id IN (%s) GROUP BY server_id"
             % ",".join("?" * len(ids)))
        for r in conn.execute(q, [now - 86400] + list(ids)):
            if r["n"]:
                vals.append(100.0 * r["g"] / r["n"])
    for st in (sites or {}).get("sites") or []:
        pct = (st.get("up24") or {}).get("pct")
        if st.get("enabled") and pct is not None:
            vals.append(float(pct))
    return round(sum(vals) / len(vals), 2) if vals else None


def _alert_trend(conn, visible, now):
    start = now - 23 * 3600 - now % 3600
    crit, warn = [0] * 24, [0] * 24
    for r in conn.execute("SELECT ts, server_id, level FROM alert_events WHERE kind='fire' AND ts>=?", (start,)):
        if visible is not None and r["server_id"] not in visible:
            continue
        i = int((r["ts"] - start) // 3600)
        if 0 <= i < 24:
            if r["level"] == "crit":
                crit[i] += 1
            elif r["level"] == "warn":
                warn[i] += 1
    return {"start": start, "crit": crit, "warn": warn}


def _events(conn, visible, names, now, public, tickets_mod, strict=False):
    out = []
    for r in conn.execute("SELECT ts, server_id, key, level, kind, message FROM alert_events WHERE ts>=? "
                          "ORDER BY ts DESC LIMIT 200", (now - 7 * 86400,)):
        if visible is not None and r["server_id"] not in visible:
            continue
        msg = r["message"] or ""
        if public and r["key"] == "offline":
            msg = "采集失败，对象离线或无法连接"
        elif public and r["key"] == "down":
            msg = "网站无法访问"
        out.append({"ts": r["ts"], "lv": "ok" if r["kind"] == "resolve" else r["level"],
                    "kind": "resolve" if r["kind"] == "resolve" else "fire",
                    "target": names.get(r["server_id"], r["server_id"]), "t": msg})
        if len(out) >= 60:
            break
    if tickets_mod is not None:
        out += tickets_mod.recent_events(conn, now - 7 * 86400, 40, public, visible, strict)
    out.sort(key=lambda e: -e["ts"])
    return out[:60]


def _groups(conn, visible_gids):
    out = []
    for r in conn.execute("SELECT id, name, parent_id FROM groups ORDER BY sort, id"):
        if visible_gids is None or r["id"] in visible_gids:
            out.append({"id": r["id"], "name": r["name"], "parent_id": r["parent_id"]})
    return out


def _security(conn, scope):
    try:
        import secscan
        secscan.ensure_schema(conn)
        rows = [x for x in secscan.assets(conn) if scope is None or scope.sees(x)]
    except Exception:
        return None
    if not rows:
        return None
    scores = [x["score"] for x in rows if x.get("score") is not None]
    vc = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    kev = 0
    for x in rows:
        v = x.get("vuln") or {}
        for k, n in (v.get("counts") or {}).items():
            if k in vc:
                vc[k] += int(n or 0)
        kev += int(v.get("kev") or 0)
    worst = sorted(rows, key=lambda x: x.get("score", 100))[:5]
    return {"score": round(sum(scores) / len(scores)) if scores else None, "crit": sum(x.get("crit", 0) for x in rows),
            "warn": sum(x.get("warn", 0) for x in rows), "assets": len(rows), "vulns": vc, "kev": kev,
            "worst": [{"name": x["name"], "score": x.get("score"), "crit": x.get("crit", 0)} for x in worst]}


def _cloud(conn, public):
    try:
        import cloudmon
        return cloudmon.screen_feed(conn, public)
    except Exception:
        return None


def collect(scope, need, public=False, show_contact=False, cache_key=""):
    """Everything the widgets need. scope: groups.Scope or None (everything)."""
    key = (cache_key, tuple(sorted(need)), public, show_contact)
    now = time.time()
    with _lock:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    out = _collect(scope, need, public, show_contact)
    with _lock:
        if len(_CACHE) > 200:
            _CACHE.clear()
        _CACHE[key] = (now, out)
    return out


def _collect(scope, need, public, show_contact):
    import tickets as tk
    if scope is not None and getattr(scope, "everything", False):
        scope = None
    now = int(time.time())
    latest = PROVIDERS["latest"](scope) if "latest" in need or "trend" in need or "avail" in need else {}
    sites = PROVIDERS["sites"](scope) if need & {"sites", "latest", "avail"} else {"sites": []}
    out = {"ts": now}
    servers = _servers(latest, public)
    ids = [s["id"] for s in servers]
    visible = None if scope is None else set(ids) | {"site:%d" % st["id"] for st in sites.get("sites") or []}
    conn = mdb.connect()
    try:
        if "latest" in need:
            out["servers"] = servers
            alerts = _alerts(latest, sites, public)
            since = _since_map(conn)
            for a in alerts:
                a["since"] = since.get((a["id"], a["key"]), 0)
            out["alerts"] = alerts
        if "sites" in need or "latest" in need:
            out["sites"] = [{"id": st["id"], "name": st["name"], "url": "" if public else st["url"],
                             "ok": (st.get("last") or {}).get("ok"), "ms": (st.get("last") or {}).get("ms"),
                             "status": (st.get("last") or {}).get("status"), "cert": (st.get("last") or {}).get("cert_expiry"),
                             "up24": (st.get("up24") or {}).get("pct"), "enabled": st.get("enabled"), "maint": bool(st.get("maint")),
                             "lv": ("crit" if any(a["lv"] == "crit" for a in st.get("alerts") or []) else
                                    "warn" if any(a["lv"] == "warn" for a in st.get("alerts") or []) else "ok"),
                             "series": [x[2] for x in (st.get("series") or [])[-48:]]}
                            for st in sites.get("sites") or [] if st.get("enabled")]
        if "trend" in need:
            out["trend"] = _trend(conn, ids, now)
        longs = sorted(int(x[6:]) for x in need if x.startswith("trend:") and x[6:].isdigit() and int(x[6:]) in LONG_STEP)
        if longs:
            out["trends"] = {str(h): _trend_long(conn, ids, now, h) for h in longs}
        if "avail" in need:
            out["availability"] = _avail(conn, ids, sites, now)
        if "alert_trend" in need:
            out["alert_trend"] = _alert_trend(conn, visible, now)
        names = {s["id"]: s["name"] for s in servers}
        names.update({"site:%d" % st["id"]: "网站 " + st["name"] for st in sites.get("sites") or []})
        if "events" in need:
            out["events"] = _events(conn, visible, names, now, public, tk, getattr(scope, "strict", False))
            lt = time.localtime(now)
            start = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
            out["alerts_today"] = conn.execute("SELECT COUNT(*) FROM alert_events WHERE kind='fire' AND ts>=?" +
                                               ("" if visible is None else " AND server_id IN (%s)" % ",".join("?" * len(visible))),
                                               [start] + ([] if visible is None else list(visible))).fetchone()[0] \
                if visible is None or visible else 0
        if "tickets" in need:
            out["tickets"] = tk.summary(conn, scope, public)
        if "oncall" in need:
            out["oncall"] = tk.oncall_now(conn, contacts=(not public) or show_contact)
        if "groups" in need:
            gids = {s["group_id"] for s in servers if s.get("group_id")}
            out["groups"] = _groups(conn, None if scope is None or scope.everything else gids)
        if "security" in need:
            out["security"] = _security(conn, scope)
        if "cloud" in need:                       # cloud accounts are not tied to groups: only for unrestricted viewers
            out["cloud"] = _cloud(conn, public) if scope is None else None
    finally:
        conn.close()
    return out
