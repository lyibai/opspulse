#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把服务器监控平台的定制包（opspulse-custom/1）生成可导入的大屏和数字孪生。

只依赖 Python 3.6+ 标准库。典型用法：
    python3 build_package.py --in request.json --out custom.json
    python3 build_package.py --in request.json --out custom.json --title "XX 监控中心" --theme cyan
"""
import argparse
import json
import re
import sys

RACK_KINDS = {"server": 2, "switch": 1, "firewall": 1, "router": 1, "wlc": 1, "storage": 2, "bmc": 1}
ZONE_OF = {"ups": "dc", "crac": "dc", "pdu": "dc", "sensor": "dc", "camera": "dc", "door": "dc",
           "printer": "office", "ap": "office", "generic": "office",
           "plc": "plant", "inverter": "energy", "meter": "energy"}
ROOM_NAME = {"dc": "机房", "office": "办公区", "plant": "生产车间", "energy": "光伏与配电"}
THEMES = ("auto", "cyan", "violet", "emerald", "amber", "glacier")


def kind_of(s):
    k = str(s.get("kind") or "").strip()
    if k:
        return k
    ct = str(s.get("conn_type") or "")
    if ct in ("snmp", "device"):
        return "switch" if ct == "snmp" else "generic"
    return "server"


def slug(v):
    v = re.sub(r"[^a-z0-9_-]+", "-", str(v or "").lower()).strip("-")
    return v[:30] or "obj"


def widget(i, t, x, y, w, h, props=None, title=""):
    return {"id": "w%d" % i, "type": t, "x": x, "y": y, "w": w, "h": h, "title": title, "props": props or {}}


def build_screen(gname, count, title, theme, refresh):
    return {
        "name": (gname + " 定制大屏")[:40],
        "title": (title or "IT 信息系统运行状态监控中心")[:60],
        "subtitle": ("%s · %d 个系统" % (gname, count))[:100],
        "theme": theme if theme in THEMES else "auto",
        "accent": "", "refresh": max(10, min(600, int(refresh or 30))), "ticker": True, "rows": 20,
        "widgets": [
            widget(1, "kpis", 0, 0, 24, 2, {"metrics": ["online", "availability", "resp_ms", "alerts", "tickets_open", "oncall"]}),
            widget(2, "object_table", 0, 2, 10, 7, {"kind": "servers", "limit": 12}, "监控对象"),
            widget(3, "gauges", 10, 2, 7, 4, {"metrics": ["cpu", "mem", "disk", "online"]}),
            widget(4, "topn", 17, 2, 7, 5, {"metric": "cpu", "limit": 8}),
            widget(5, "alert_list", 0, 9, 7, 7, {"level": "all", "limit": 10}),
            widget(6, "res_trend", 7, 9, 10, 7, {"series": ["cpu", "mem", "disk"], "hours": "24"}),
            widget(7, "status_donut", 17, 9, 7, 7, {"kind": "all"}),
            widget(8, "text", 0, 16, 24, 4, {"content": "", "size": "s"}, "本屏覆盖的系统"),
        ],
    }


def build_twin(gname, servers):
    """按类型自动排布：机柜成排，地面设备沿墙。"""
    racked = [s for s in servers if kind_of(s) in RACK_KINDS]
    floor = [s for s in servers if kind_of(s) not in RACK_KINDS]
    zones = {}
    for s in floor:
        zones.setdefault(ZONE_OF.get(kind_of(s), "office"), []).append(s)

    def order(s):
        return ({"firewall": 0, "router": 1, "switch": 2, "wlc": 3, "storage": 5}.get(kind_of(s), 4),
                str(s.get("name") or ""))

    racked.sort(key=order)
    rack_lists, units = ([[]] if racked else []), 0
    for s in racked:
        h = RACK_KINDS[kind_of(s)]
        if units + h > 22:
            rack_lists.append([])
            units = 0
        rack_lists[-1].append((s, h))
        units += h
    n = len(rack_lists)
    dc_floor = zones.pop("dc", [])
    x0 = y0 = 1
    dc_w = dc_h = 0
    rooms, racks, items = [], [], []
    if n or dc_floor:
        per_row = min(6, max(2, n))
        rows = max(1, (n + per_row - 1) // per_row)
        dc_w = max(7, per_row + 4)
        dc_h = max(6, rows * 3 + 3)
        rooms.append({"id": "dc", "name": "机房", "kind": "dc", "x": x0, "y": y0, "w": dc_w, "h": dc_h})
        for i, lst in enumerate(rack_lists):
            r, c = divmod(i, per_row)
            its, u = [], 40
            for s, h in lst:
                its.append({"obj": s["id"], "u": u - h + 1, "h": h})
                u -= h + (1 if h > 1 else 0)
            racks.append({"id": "k%d" % (i + 1), "name": "%s%02d" % (chr(65 + r), c + 1), "u": 42,
                          "x": x0 + 2 + c, "y": y0 + 2 + r * 3, "items": its})
        spots = ([(x0 + 1 + i, y0) for i in range(dc_w - 2)] +
                 [(x0 + dc_w - 1, y0 + 1 + j) for j in range(dc_h - 2)] +
                 [(x0 + 1 + i, y0 + dc_h - 1) for i in range(dc_w - 2)])
        pref = {"crac": 0, "ups": 1, "pdu": 2, "sensor": 3, "camera": 4, "door": 5}
        for s, (x, y) in zip(sorted(dc_floor, key=lambda s: pref.get(kind_of(s), 9)), spots):
            items.append({"id": "d-" + slug(s["id"]), "obj": s["id"], "kind": kind_of(s), "x": x, "y": y, "label": ""})
    zx, zy, widest = x0 + dc_w + (1 if dc_w else 0), y0, 0
    for zone in ("office", "plant", "energy"):
        lst = zones.get(zone) or []
        if not lst:
            continue
        per = 3 if zone == "plant" else 4
        rw = max(6, min(per, len(lst)) * 2 + 2)
        rh = max(4, ((len(lst) + per - 1) // per) * 2 + 2)
        rooms.append({"id": zone, "name": ROOM_NAME[zone], "kind": zone, "x": zx, "y": zy, "w": rw, "h": rh})
        for i, s in enumerate(lst):
            r, c = divmod(i, per)
            items.append({"id": "d-" + slug(s["id"]), "obj": s["id"], "kind": kind_of(s),
                          "x": zx + 1 + c * 2, "y": zy + 1 + r * 2, "label": ""})
        zy += rh + 1
        widest = max(widest, rw)
    w = max(10, zx + widest + 1)
    h = max(8, max(y0 + dc_h, zy) + 1)
    return {"name": gname[:40] or "站点", "group": None, "cfg": {
        "w": w, "h": h, "group": None, "rooms": rooms, "racks": racks, "items": items}}


def main():
    ap = argparse.ArgumentParser(description="生成监控大屏与数字孪生定制包")
    ap.add_argument("--in", dest="src", required=True, help="平台导出的定制包")
    ap.add_argument("--out", dest="dst", required=True, help="输出文件")
    ap.add_argument("--title", default="", help="大屏主标题")
    ap.add_argument("--theme", default="auto", choices=list(THEMES))
    ap.add_argument("--refresh", type=int, default=0, help="刷新秒数 10-600，默认沿用定制包")
    ap.add_argument("--no-screen", action="store_true", help="只生成数字孪生")
    ap.add_argument("--no-twin", action="store_true", help="只生成大屏")
    args = ap.parse_args()

    with open(args.src, "r", encoding="utf-8") as f:
        pkg = json.load(f)
    if pkg.get("format") != "opspulse-custom/1":
        sys.exit("不是 opspulse-custom/1 定制包")
    servers = [s for s in pkg.get("servers") or [] if isinstance(s, dict) and s.get("id")]
    if not servers:
        sys.exit("定制包里没有监控对象")
    req = pkg.get("request") if isinstance(pkg.get("request"), dict) else {}
    refresh = args.refresh or int(req.get("refresh") or 30)
    title = args.title or req.get("title") or ""

    groups = {}
    for s in servers:
        key = s.get("group_id") or 0
        groups.setdefault(key, {"name": s.get("group") or "未分组", "servers": []})["servers"].append(s)

    out = dict(pkg)
    out["screens"], out["twins"] = [], []
    for key in sorted(groups, key=lambda k: (groups[k]["name"], k)):
        g = groups[key]
        if not args.no_screen:
            sc = build_screen(g["name"], len(g["servers"]), title, args.theme, refresh)
            names = "、".join(str(s.get("name") or s["id"]) for s in g["servers"][:24])
            sc["widgets"][-1]["props"]["content"] = ("%s：%s" % (g["name"], names))[:500]
            out["screens"].append(sc)
        if not args.no_twin:
            t = build_twin(g["name"], g["servers"])
            t["group"] = key or 0
            t["cfg"]["group"] = key or 0
            out["twins"].append(t)
    out["generated_by"] = "twin-screen-designer"
    out["generated_at"] = int(__import__("time").time())
    with open(args.dst, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print("已生成：%d 块大屏，%d 个数字孪生站点" % (len(out["screens"]), len(out["twins"])))
    for t in out["twins"]:
        print("  · %s：%d 个机柜，%d 台机柜设备，%d 台地面设备" % (
            t["name"], len(t["cfg"]["racks"]), sum(len(k["items"]) for k in t["cfg"]["racks"]),
            len([x for x in t["cfg"]["items"] if x.get("obj")])))
    print("下一步：在平台“定制服务 → 导入定制包”上传 %s，预览确认后应用。" % args.dst)


if __name__ == "__main__":
    main()
