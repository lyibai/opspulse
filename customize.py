# -*- coding: utf-8 -*-
"""定制服务（2.24）：把“哪些系统要上大屏、哪些要做数字孪生”导出成一个可传递的定制包。

定制包格式 opspulse-custom/1
  {
    "format": "opspulse-custom/1",
    "product": "server-monitor", "version": "2.24.0", "created_at": 1700000000,
    "request": {"contact", "phone", "notes", "screen_size", "refresh", "language"},
    "servers": [{"id","name","conn_type","kind","group","group_id","host","note"}],
    "screens": [{"name","title","subtitle","theme","refresh","rows","widgets":[...]}],
    "twins":   [{"name","group","cfg":{w,h,rooms,racks,items}}]
  }

流程：定制服务页面勾选系统 → 导出（已带一套基线布局）→ 发给定制方，用 skills/twin-screen-designer
生成更贴合现场的布局 → 用户上传 → 预览 → 应用。预览只校验和展示，不写库；应用才保存。

只使用标准库；不包含任何密码、密钥或 SNMP 团体字。
"""
import io
import json
import os
import time
import zipfile

import monitor_db as mdb
import screens
import twin

FORMAT = "opspulse-custom/1"
PRODUCT = "server-monitor"
MAX_SERVERS = 500
MAX_SCREENS = 12
MAX_TWINS = 40
SKILL_DIR = os.path.join(mdb.BASE_DIR, "skills", "twin-screen-designer")
REQ_KEYS = ("contact", "phone", "notes", "screen_size", "refresh", "language")


def _text(v, n):
    return str(v if v is not None else "").strip()[:n]


def _wall(title, subtitle, theme="auto", refresh=30):
    """一块基线大屏：指标卡 + 对象列表 + 资源 + 告警，24×20。"""
    def w(i, t, x, y, ww, hh, props=None, name=""):
        return {"id": "w%d" % i, "type": t, "x": x, "y": y, "w": ww, "h": hh,
                "title": name, "props": props or {}}
    return {
        "name": _text(title, 40) or "定制大屏",
        "title": _text(subtitle, 60) or "IT 信息系统运行状态监控中心",
        "subtitle": _text(subtitle, 100),
        "theme": theme if theme in screens.THEMES else "auto",
        "accent": "", "refresh": max(10, min(600, int(refresh or 30))), "ticker": True, "rows": 20,
        "widgets": [
            w(1, "kpis", 0, 0, 24, 2, {"metrics": ["online", "availability", "resp_ms", "alerts", "tickets_open", "oncall"]}),
            w(2, "object_table", 0, 2, 10, 7, {"kind": "servers", "limit": 12}, "监控对象"),
            w(3, "gauges", 10, 2, 7, 4, {"metrics": ["cpu", "mem", "disk", "online"]}),
            w(4, "topn", 17, 2, 7, 5, {"metric": "cpu", "limit": 8}),
            w(5, "alert_list", 0, 9, 7, 7, {"level": "all", "limit": 10}),
            w(6, "res_trend", 7, 9, 10, 7, {"series": ["cpu", "mem", "disk"], "hours": "24"}),
            w(7, "status_donut", 17, 9, 7, 7, {"kind": "all"}),
            w(8, "text", 0, 16, 24, 4, {"content": "", "size": "s"}, "本屏覆盖的系统"),
        ],
    }


def _selected(conn, ids=None):
    rows = mdb.list_servers(conn)
    if ids:
        keep = {str(x) for x in ids}
        rows = [s for s in rows if s["id"] in keep]
    return rows


def _group_names(conn):
    try:
        return {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM groups")}
    except Exception:                                      # noqa: BLE001
        return {}


def _server_brief(s, groups):
    return {"id": s["id"], "name": s["name"], "conn_type": s.get("conn_type") or "",
            "kind": twin.kind_of(s), "group": groups.get(s.get("group_id")) or "",
            "group_id": s.get("group_id"), "host": s.get("host") or "", "note": (s.get("note") or "")[:120]}


def build_screens(servers, groups, title="", theme="auto", refresh=30):
    """每个分组一块大屏（未分组单独一块），并在文字组件里列出覆盖的系统。"""
    by = {}
    for s in servers:
        by.setdefault(s.get("group_id") or 0, []).append(s)
    out = []
    for gid in sorted(by, key=lambda g: (groups.get(g, ""), g)):
        lst = by[gid]
        gname = groups.get(gid) or "未分组"
        cfg = _wall(gname + " 定制大屏", title or "IT 信息系统运行状态监控中心", theme, refresh)
        cfg["subtitle"] = "%s · %d 个系统" % (gname, len(lst))
        names = "、".join(s["name"] for s in lst[:24])
        cfg["widgets"][-1]["props"]["content"] = ("%s：%s" % (gname, names))[:500]
        out.append(screens.clean_screen(cfg))
        if len(out) >= MAX_SCREENS:
            break
    return out


def build_twins(servers, groups):
    """每个分组一个站点：服务器进机柜，其余设备按类型放到机房 / 办公区 / 车间 / 能源区。"""
    by = {}
    for s in servers:
        by.setdefault(s.get("group_id") or 0, []).append(s)
    out = []
    for gid in sorted(by, key=lambda g: (groups.get(g, ""), g)):
        lst = by[gid]
        for s in lst:
            s["_kind"] = twin.kind_of(s)
        gname = groups.get(gid) or "未分组"
        name, cfg = twin.layout_for(gname, lst, gid or 0)
        out.append({"name": name, "group": gid or 0, "cfg": cfg})
        if len(out) >= MAX_TWINS:
            break
    return out


def export_package(conn, ids=None, want_screen=True, want_twin=True, title="", theme="auto",
                   refresh=30, request=None, username="", screen_ids=None, twin_ids=None):
    """ids 为整体范围；screen_ids / twin_ids 可按对象分别指定（不传则沿用 ids）。"""
    servers = _selected(conn, ids)[:MAX_SERVERS]
    screen_servers = _selected(conn, screen_ids)[:MAX_SERVERS] if screen_ids is not None else servers
    twin_servers = _selected(conn, twin_ids)[:MAX_SERVERS] if twin_ids is not None else servers
    seen, union = set(), []
    for s in screen_servers + twin_servers:
        if s["id"] not in seen:
            seen.add(s["id"])
            union.append(s)
    servers = union or servers
    groups = _group_names(conn)
    req = {k: _text((request or {}).get(k), 500) for k in REQ_KEYS}
    req["refresh"] = max(10, min(600, int(refresh or req.get("refresh") or 30)))
    req["screen_size"] = req.get("screen_size") or "1920x1080"
    pkg = {"format": FORMAT, "product": PRODUCT, "version": mdb.VERSION, "created_at": int(time.time()),
           "created_by": _text(username, 40), "request": req,
           "servers": [_server_brief(s, groups) for s in servers],
           "wanted": {"screen": bool(want_screen and screen_servers), "twin": bool(want_twin and twin_servers)},
           "screens": [], "twins": []}
    if want_screen and screen_servers:
        pkg["screens"] = build_screens(screen_servers, groups, title, theme, refresh)
    if want_twin and twin_servers:
        pkg["twins"] = build_twins(twin_servers, groups)
    return pkg


# ------------------------------------------------------------------ preview / apply
def _clean_pkg(pkg):
    if not isinstance(pkg, dict) or pkg.get("format") != FORMAT:
        raise mdb.ValidationError("不是本系统的定制包（format 应为 %s）" % FORMAT)
    if not isinstance(pkg.get("servers"), list):
        raise mdb.ValidationError("定制包缺少 servers 列表")
    if len(pkg.get("servers") or []) > MAX_SERVERS:
        raise mdb.ValidationError("定制包里的对象超过 %d 个" % MAX_SERVERS)
    out_screens, out_twins = [], []
    for i, sc in enumerate((pkg.get("screens") or [])[:MAX_SCREENS]):
        if not isinstance(sc, dict):
            raise mdb.ValidationError("第 %d 块大屏格式不正确" % (i + 1))
        try:
            out_screens.append(screens.clean_screen(sc))
        except mdb.ValidationError as e:
            raise mdb.ValidationError("第 %d 块大屏「%s」：%s" % (i + 1, _text(sc.get("name"), 40), e))
    for i, st in enumerate((pkg.get("twins") or [])[:MAX_TWINS]):
        if not isinstance(st, dict):
            raise mdb.ValidationError("第 %d 个数字孪生站点格式不正确" % (i + 1))
        name, cfg = twin.clean_site({"name": _text(st.get("name"), 40) or ("站点 %d" % (i + 1)),
                                     "cfg": st.get("cfg") if isinstance(st.get("cfg"), dict) else st})
        out_twins.append({"name": name, "cfg": cfg})
    if not out_screens and not out_twins:
        raise mdb.ValidationError("定制包里没有大屏或数字孪生内容")
    return out_screens, out_twins


def preview(pkg, conn=None):
    scr, tw = _clean_pkg(pkg)
    servers = pkg.get("servers") or []
    ids = [s.get("id") for s in servers if isinstance(s, dict)]
    known = set()
    if conn is not None:
        try:
            known = {s["id"] for s in mdb.list_servers(conn)}
        except Exception:                              # noqa: BLE001
            known = set()
    missing = [x for x in ids if known and x not in known]
    return {
        "ok": True,
        "format": FORMAT,
        "version": _text(pkg.get("version"), 20),
        "created_at": pkg.get("created_at"),
        "request": pkg.get("request") if isinstance(pkg.get("request"), dict) else {},
        "servers": [{"id": _text(s.get("id"), 64), "name": _text(s.get("name"), 40),
                     "group": _text(s.get("group"), 40), "kind": _text(s.get("kind"), 20)}
                    for s in servers if isinstance(s, dict)],
        "missing": missing,
        "screens": [{"name": s["name"], "title": s["title"], "subtitle": s["subtitle"], "theme": s["theme"],
                     "widgets": [{"type": w["type"], "x": w["x"], "y": w["y"], "w": w["w"], "h": w["h"],
                                  "title": w["title"] or screens.WIDGETS[w["type"]][0]} for w in s["widgets"]]}
                    for s in scr],
        "twins": [{"name": t["name"], "w": t["cfg"]["w"], "h": t["cfg"]["h"],
                   "rooms": len(t["cfg"].get("rooms") or []), "racks": len(t["cfg"].get("racks") or []),
                   "rack_objects": sum(len(k.get("items") or []) for k in t["cfg"].get("racks") or []),
                   "floor_objects": len([x for x in t["cfg"].get("items") or [] if x.get("obj")])} for t in tw],
    }


def apply(conn, pkg, username):
    scr, tw = _clean_pkg(pkg)
    out_s, out_t = [], []
    for cfg in scr:
        sid = screens.save_screen(conn, None, cfg, username)
        out_s.append({"id": sid, "name": cfg["name"]})
    for site in tw:
        sid = twin.save_site(conn, {"name": site["name"], "cfg": site["cfg"]}, username)
        out_t.append({"id": sid, "name": site["name"]})
    return {"ok": True, "screens": out_s, "twins": out_t}


# ------------------------------------------------------------------ skill 下载
def skill_files():
    out = {}
    for root, _dirs, files in os.walk(SKILL_DIR):
        for f in files:
            path = os.path.join(root, f)
            rel = os.path.relpath(path, os.path.dirname(SKILL_DIR))
            try:
                with open(path, "rb") as fh:
                    out[rel] = fh.read()
            except OSError:
                pass
    return out


def skill_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, data in sorted(skill_files().items()):
            z.writestr(rel, data)
    return buf.getvalue()


def json_bytes(pkg):
    return json.dumps(pkg, ensure_ascii=False, indent=2).encode("utf-8")
