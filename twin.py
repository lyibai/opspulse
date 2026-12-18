#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Digital twin (1.6.0 / v2.20.0): a 2.5D model of each site — rooms, racks with devices in their U positions, and floor
devices (UPS, air conditioning, PDUs, sensors, cameras, doors, PLCs, inverters, meters, printers, access points) —
coloured live by the monitoring status of the objects they stand for.

    twin_sites(id, name, cfg, sort, created_by, created_at, updated_by, updated_at)
        cfg = {"w", "h"            floor size in grid cells (one cell ≈ 0.6 m)
               "group"             optional group the site stands for (overview counts, auto layout)
               "rooms":  [{"id", "name", "kind" (dc / office / plant / energy / cloud / other), "x", "y", "w", "h"}]
               "racks":  [{"id", "name", "x", "y", "u" (rack units), "items": [{"obj", "u" (lowest unit, 1 = bottom), "h"}]}]
               "items":  [{"id", "obj", "kind", "x", "y", "label"}]}

generate() builds a first layout from the groups: one site per group that holds objects, servers / network gear /
storage in racks, the rest on the floor in a machine room, office, production or energy area. Administrators then move
things around in the editor (static/twin.js). data() returns the live state of every object a site shows, limited to
what the viewer may see.

1.6.2: display layouts. A site can instead be shown with one of the designed full-screen layouts (static/twinx/):
        cfg.layout = "datacenter" | "production" | "branch_room" | "multicloud"   ("custom" = the editor model above)
        cfg.spec   = site spec (schema 1.1 of the twin demo dataset): name_zh/en, subtitle_zh/en, location{tz, floor,
                     area_m2}, dims, kpi[], nav[], devices[{key, kind, id, role_zh/en, model, status, metrics, rack, u,
                     h, obj}], alarms[], views[]. devices[].obj (and hosts[].obj) link to monitored objects: their status
                     and metrics are shown live. Templates: static/twinx/demo/<site>.json.
    The display page is /twin-view/<site id> (console, framed by the twin tab) and /twin-view/s/<token>?screen=twin-<id>
    (share links).

Python 3.6+, standard library only.
"""
import json
import os
import re
import secrets
import threading
import time

import monitor_db as mdb

PROVIDERS = {}                       # webapp registers latest(scope)
KINDS = {"server": "服务器", "switch": "交换机", "firewall": "防火墙", "router": "路由器", "wlc": "无线控制器", "storage": "存储",
         "bmc": "带外管理", "ups": "UPS", "crac": "精密空调", "pdu": "PDU", "sensor": "温湿度", "camera": "录像 / 摄像",
         "door": "门禁", "plc": "产线 PLC", "inverter": "光伏逆变器", "meter": "电能表", "printer": "打印机", "ap": "无线 AP",
         "generic": "设备"}
RACK_KINDS = {"server": 2, "switch": 1, "firewall": 1, "router": 1, "wlc": 1, "storage": 2, "bmc": 1}
ROOM_KINDS = {"dc": "机房", "office": "办公区", "plant": "生产车间", "energy": "光伏与配电", "cloud": "云资源", "other": "区域"}
ZONE_OF = {"ups": "dc", "crac": "dc", "pdu": "dc", "sensor": "dc", "door": "dc", "camera": "dc", "printer": "office", "ap": "office",
           "generic": "office", "plc": "plant", "inverter": "energy", "meter": "energy"}
LIMITS = {"w": (8, 120), "h": (6, 90), "rooms": 40, "racks": 300, "items": 800, "rack_u": (4, 52)}
RE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
SCHEMA_HELP = (
    "数字孪生站点 cfg：w、h 为地面大小（格，一格约 0.6 m，w 8–120、h 6–90）；group 为对应分组 ID（可选）。"
    "rooms：区域 [{id, name, kind: dc 机房 / office 办公区 / plant 生产车间 / energy 光伏与配电 / cloud 云资源 / other, x, y, w, h}]，"
    "x、y 为左上角格子坐标，区域不能超出地面。racks：机柜 [{id, name, x, y, u: 机柜高度（默认 42）, items: [{obj: 监控对象 ID, u: 最下面一格（1 = 底部）, h: 占用 U 数}]}]，"
    "同一机柜内 U 位不能重叠，一个机柜占一格。items：地面设备 [{id, obj, kind, x, y, label}]，kind 见 kinds；一个对象只放一处。"
    "机柜放服务器、交换机、防火墙、存储；UPS、精密空调、PDU、温湿度、摄像、门禁放在机房区域；打印机、AP 放办公区；PLC 放生产车间；"
    "逆变器、电表放光伏与配电区。机柜成排摆放，排与排之间留一格通道。")
LAYOUTS = {"custom": "自定义（编辑器）", "datacenter": "数据中心机房", "production": "产线与能源", "branch_room": "分支机房",
           "multicloud": "多云资源拓扑"}
TEMPLATES = {"datacenter": "brisbane-hq-dc", "production": "luoyang-mfg", "branch_room": "houston-branch", "multicloud": "public-cloud"}
SPEC_MAX = 512 * 1024
TWINX_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "twinx")
CACHE_TTL = 10
_CACHE, _lock = {}, threading.Lock()


def register(**funcs):
    PROVIDERS.update(funcs)


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS twin_sites (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, cfg TEXT NOT NULL, sort INTEGER NOT NULL DEFAULT 100,
        created_by TEXT, created_at INTEGER, updated_by TEXT, updated_at INTEGER)""")


# ------------------------------------------------------------------ kinds
def kind_of(server):
    """Best guess of what a monitored object physically is."""
    ct = server.get("conn_type")
    text = " ".join(str(server.get(k) or "") for k in ("id", "name", "note")).lower()
    tpl = str(mdb.snmp_of(server).get("template") or "").lower() if ct == "device" else ""
    probe = tpl + " " + text

    def has(*words):
        return any(w in probe for w in words)
    if ct in ("ssh", "windows", "agent"):
        return "server"
    if ct == "snmp":
        if has("fw", "firewall", "防火墙", "fortigate", "asa"):
            return "firewall"
        if has("wlc", "无线控制", "controller"):
            return "wlc"
        if has("router", "路由", "rtr"):
            return "router"
        if has("-ap", "ap0", "无线 ap", "access point"):
            return "ap"
        return "switch"
    if has("ups"):
        return "ups"
    if has("crac", "空调", "aircon", "hvac"):
        return "crac"
    if has("pdu"):
        return "pdu"
    if has("env", "温湿度", "sensor", "temp"):
        return "sensor"
    if has("nvr", "camera", "摄像", "录像", "cctv"):
        return "camera"
    if has("door", "门禁", "access-ctl"):
        return "door"
    if has("plc", "产线", "line"):
        return "plc"
    if has("pv", "inverter", "逆变", "solar", "光伏"):
        return "inverter"
    if has("meter", "电表", "电能"):
        return "meter"
    if has("printer", "mfp", "打印"):
        return "printer"
    if has("idrac", "ilo", "bmc", "redfish", "ipmi"):
        return "bmc"
    if has("nas", "san", "storage", "存储"):
        return "storage"
    if has("esxi", "hyper", "vmware", "proxmox"):
        return "server"
    if has("ap", "无线"):
        return "ap"
    return "generic"


# ------------------------------------------------------------------ validation
def _int(v, lo, hi, default):
    try:
        v = int(round(float(v)))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _sid():
    return "x" + secrets.token_hex(4)


def _clean_value(v, depth=0):
    """Spec values: plain JSON, strings without markup characters, bounded size."""
    if depth > 8:
        return None
    if isinstance(v, dict):
        return {str(k)[:40]: _clean_value(x, depth + 1) for k, x in list(v.items())[:200]}
    if isinstance(v, list):
        return [_clean_value(x, depth + 1) for x in v[:400]]
    if isinstance(v, str):
        return v.replace("<", "‹").replace(">", "›")[:600]
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v if v == v and abs(v) < 1e12 else 0
    return str(v)[:200]


def clean_spec(spec, layout):
    if isinstance(spec, str):
        try:
            spec = json.loads(spec)
        except ValueError:
            raise mdb.ValidationError("展示布局数据不是有效的 JSON")
    if not isinstance(spec, dict):
        raise mdb.ValidationError("展示布局数据必须是一个 JSON 对象")
    if len(json.dumps(spec, ensure_ascii=False)) > SPEC_MAX:
        raise mdb.ValidationError("展示布局数据过大（最多 512 KB）")
    spec = _clean_value(spec)
    spec["layout"] = layout
    if not isinstance(spec.get("devices"), list):
        spec["devices"] = []
    tz = str((spec.get("location") or {}).get("tz") or "")
    if tz and not re.match(r"^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$|^UTC$", tz):
        raise mdb.ValidationError("时区格式不对，例如 Asia/Shanghai、Australia/Brisbane、UTC")
    return spec


def template(layout):
    """A designed starting spec for a layout (the demo site of that layout)."""
    key = TEMPLATES.get(layout)
    if not key:
        return None
    try:
        with open(os.path.join(TWINX_DIR, "demo", key + ".json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def objs_of(cfg):
    """Monitored objects a site shows: rack items, floor items and (display layouts) devices / hosts with obj."""
    out = {it["obj"] for k in cfg.get("racks") or [] for it in k.get("items") or [] if it.get("obj")} | \
        {it["obj"] for it in cfg.get("items") or [] if it.get("obj")}
    for d in (cfg.get("spec") or {}).get("devices") or []:
        if isinstance(d, dict):
            if d.get("obj"):
                out.add(str(d["obj"]))
            for h in d.get("hosts") or []:
                if isinstance(h, dict) and h.get("obj"):
                    out.add(str(h["obj"]))
    return out


def clean_site(data):
    name = str(data.get("name") or "").strip()[:40]
    if not name:
        raise mdb.ValidationError("请填写站点名称")
    cfg = data.get("cfg") if isinstance(data.get("cfg"), dict) else data
    w = _int(cfg.get("w"), LIMITS["w"][0], LIMITS["w"][1], 30)
    h = _int(cfg.get("h"), LIMITS["h"][0], LIMITS["h"][1], 20)
    out = {"w": w, "h": h, "group": _int(cfg.get("group"), 0, 10 ** 9, 0) or None, "rooms": [], "racks": [], "items": [],
           "note": str(cfg.get("note") or "")[:200]}
    layout = cfg.get("layout") if cfg.get("layout") in LAYOUTS else "custom"
    if layout != "custom":
        spec = cfg.get("spec")
        if spec in (None, "", {}):
            spec = template(layout)
            if spec:
                spec = dict(spec, name_zh=name, name_en=spec.get("name_en") if name == spec.get("name_zh") else name)
        out["layout"] = layout
        out["spec"] = clean_spec(spec or {}, layout)
    seen = set()

    def ident(v):
        v = str(v or "").strip().lower()
        if not RE_ID.match(v) or v in seen:
            v = _sid()
        seen.add(v)
        return v
    for r in (cfg.get("rooms") or [])[:LIMITS["rooms"]]:
        if not isinstance(r, dict):
            continue
        rw, rh = _int(r.get("w"), 2, w, 6), _int(r.get("h"), 2, h, 4)
        out["rooms"].append({"id": ident(r.get("id")), "name": str(r.get("name") or "")[:30],
                             "kind": r.get("kind") if r.get("kind") in ROOM_KINDS else "other",
                             "x": _int(r.get("x"), 0, w - rw, 0), "y": _int(r.get("y"), 0, h - rh, 0), "w": rw, "h": rh})
    placed = set()
    for k in (cfg.get("racks") or [])[:LIMITS["racks"]]:
        if not isinstance(k, dict):
            continue
        u = _int(k.get("u"), LIMITS["rack_u"][0], LIMITS["rack_u"][1], 42)
        items, used = [], set()
        for it in sorted((k.get("items") or [])[:u], key=lambda x: -_int(x.get("u") if isinstance(x, dict) else 0, 1, u, 1)):
            if not isinstance(it, dict) or not it.get("obj"):
                continue
            hh = _int(it.get("h"), 1, 10, 1)
            lo = _int(it.get("u"), 1, max(1, u - hh + 1), 1)
            span = set(range(lo, lo + hh))
            if span & used:
                raise mdb.ValidationError("机柜 %s 的 U 位重叠：第 %d U" % (str(k.get("name") or "")[:20], min(span & used)))
            used |= span
            obj = str(it["obj"])[:64]
            placed.add(obj)
            items.append({"obj": obj, "u": lo, "h": hh})
        items.sort(key=lambda x: -x["u"])
        out["racks"].append({"id": ident(k.get("id")), "name": str(k.get("name") or "")[:20], "u": u,
                             "x": _int(k.get("x"), 0, w - 1, 0), "y": _int(k.get("y"), 0, h - 1, 0), "items": items})
    for it in (cfg.get("items") or [])[:LIMITS["items"]]:
        if not isinstance(it, dict):
            continue
        kind = it.get("kind") if it.get("kind") in KINDS else "generic"
        out["items"].append({"id": ident(it.get("id")), "obj": str(it.get("obj") or "")[:64], "kind": kind,
                             "x": _int(it.get("x"), 0, w - 1, 0), "y": _int(it.get("y"), 0, h - 1, 0),
                             "label": str(it.get("label") or "")[:30]})
    return name, out


# ------------------------------------------------------------------ storage
def list_sites(conn):
    ensure_schema(conn)
    out = []
    for r in conn.execute("SELECT * FROM twin_sites ORDER BY sort, created_at, id"):
        d = dict(r)
        try:
            d["cfg"] = json.loads(d["cfg"])
        except ValueError:
            d["cfg"] = {}
        out.append(d)
    return out


def get_site(conn, sid):
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM twin_sites WHERE id=?", (sid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["cfg"] = json.loads(d["cfg"] or "{}")
    return d


def save_site(conn, data, username, sid=None):
    ensure_schema(conn)
    name, cfg = clean_site(data)
    now = int(time.time())
    if sid:
        if not conn.execute("SELECT 1 FROM twin_sites WHERE id=?", (sid,)).fetchone():
            raise mdb.ValidationError("站点不存在")
        conn.execute("UPDATE twin_sites SET name=?, cfg=?, updated_by=?, updated_at=? WHERE id=?",
                     (name, json.dumps(cfg, ensure_ascii=False), username, now, sid))
    else:
        if conn.execute("SELECT COUNT(*) FROM twin_sites").fetchone()[0] >= 100:
            raise mdb.ValidationError("最多 100 个站点")
        sid = "t" + secrets.token_hex(4)
        sort = (conn.execute("SELECT MAX(sort) FROM twin_sites").fetchone()[0] or 0) + 10
        conn.execute("INSERT INTO twin_sites(id,name,cfg,sort,created_by,created_at,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                     (sid, name, json.dumps(cfg, ensure_ascii=False), sort, username, now, username, now))
    conn.commit()
    _CACHE.clear()
    return sid


def delete_site(conn, sid):
    ensure_schema(conn)
    n = conn.execute("DELETE FROM twin_sites WHERE id=?", (sid,)).rowcount
    conn.commit()
    _CACHE.clear()
    return n


def reorder(conn, ids):
    for i, sid in enumerate(ids or []):
        conn.execute("UPDATE twin_sites SET sort=? WHERE id=?", ((i + 1) * 10, str(sid)))
    conn.commit()


# ------------------------------------------------------------------ auto layout
def layout_for(name, servers, group=None):
    """A first layout for one site: a machine room with rows of racks (cold aisle between rows) and its floor gear along
    the walls; office, production and energy areas stacked beside it. Kept compact so the 3D view fills the screen."""
    racked = [s for s in servers if s["_kind"] in RACK_KINDS]
    floor = [s for s in servers if s["_kind"] not in RACK_KINDS]
    zones = {}
    for s in floor:
        zones.setdefault(ZONE_OF.get(s["_kind"], "office"), []).append(s)
    rooms, racks, items = [], [], []
    order = sorted(racked, key=lambda s: ({"firewall": 0, "router": 1, "switch": 2, "wlc": 3, "storage": 5}.get(s["_kind"], 4), s["sort"], s["id"]))
    rack_lists, units = ([[]] if order else []), 0
    for s in order:                                         # about half full: room to grow, and a richer room
        hh = RACK_KINDS[s["_kind"]]
        if units + hh > 22:
            rack_lists.append([])
            units = 0
        rack_lists[-1].append((s, hh))
        units += hh
    n_racks = len(rack_lists)
    dc_floor = zones.pop("dc", [])
    x0, y0 = 1, 1
    dc_w = dc_h = 0
    if n_racks or dc_floor:
        per_row = min(6, max(2, n_racks))
        rows = max(1, (n_racks + per_row - 1) // per_row)
        dc_w = max(7, per_row + 4)
        dc_h = max(6, rows * 3 + 3)
        rooms.append({"id": "dc", "name": "机房", "kind": "dc", "x": x0, "y": y0, "w": dc_w, "h": dc_h})
        for i, lst in enumerate(rack_lists):
            r, c = divmod(i, per_row)
            its, u = [], 40
            for s, hh in lst:
                its.append({"obj": s["id"], "u": u - hh + 1, "h": hh})
                u -= hh + (1 if hh > 1 else 0)               # a blank unit between servers, like a real rack
            racks.append({"id": "k%d" % (i + 1), "name": "%s%02d" % (chr(65 + r), c + 1), "u": 42,
                          "x": x0 + 2 + c, "y": y0 + 2 + r * 3, "items": its})
        # floor gear: back wall (UPS, air conditioning, PDU …), then the right-hand wall, then the front
        spots = [(x0 + 1 + i, y0) for i in range(dc_w - 2)] + [(x0 + dc_w - 1, y0 + 1 + j) for j in range(dc_h - 2)] + \
                [(x0 + 1 + i, y0 + dc_h - 1) for i in range(dc_w - 2)]
        pref = {"crac": 0, "ups": 1, "pdu": 2, "sensor": 3, "camera": 4, "door": 5}
        for s, (x, y) in zip(sorted(dc_floor, key=lambda s: pref.get(s["_kind"], 9)), spots):
            items.append({"id": "d-" + re.sub(r"[^a-z0-9_-]", "-", s["id"].lower())[:30], "obj": s["id"], "kind": s["_kind"], "x": x, "y": y, "label": ""})
    zx = x0 + dc_w + (1 if dc_w else 0)
    zy = y0
    widest = 0
    for zone in ("office", "plant", "energy"):
        lst = zones.get(zone) or []
        if not lst:
            continue
        per = 3 if zone == "plant" else 4
        rw = max(6, min(per, len(lst)) * 2 + 2)
        rh = max(4, ((len(lst) + per - 1) // per) * 2 + 2)
        rooms.append({"id": zone, "name": ROOM_KINDS[zone], "kind": zone, "x": zx, "y": zy, "w": rw, "h": rh})
        for i, s in enumerate(lst):
            r, c = divmod(i, per)
            items.append({"id": "d-" + re.sub(r"[^a-z0-9_-]", "-", s["id"].lower())[:30], "obj": s["id"], "kind": s["_kind"],
                          "x": zx + 1 + c * 2, "y": zy + 1 + r * 2, "label": ""})
        zy += rh + 1
        widest = max(widest, rw)
    w = max(10, zx + widest + 1)
    h = max(8, max(y0 + dc_h, zy) + 1)
    return clean_site({"name": name, "cfg": {"w": w, "h": h, "group": group, "rooms": rooms, "racks": racks, "items": items}})


def generate(conn, username, replace=False):
    """One site per group that directly holds objects (plus one for objects without a group). Existing sites for the
    same group are kept unless replace=True. Returns the ids written."""
    ensure_schema(conn)
    servers = mdb.list_servers(conn, enabled_only=True)
    for s in servers:
        s["_kind"] = kind_of(s)
    groups = {r["id"]: dict(r) for r in conn.execute("SELECT id, name, parent_id, sort FROM groups")}
    by = {}
    for s in servers:
        by.setdefault(s.get("group_id") if s.get("group_id") in groups else 0, []).append(s)
    have = {}
    for site in list_sites(conn):
        g = (site["cfg"] or {}).get("group")
        if g is not None:
            have[g] = site["id"]
    written = []
    for gid in sorted(by, key=lambda g: (groups[g]["sort"] if g in groups else 10 ** 6, g)):
        name = groups[gid]["name"] if gid in groups else "未分组"
        key = gid or 0
        if key in have and not replace:
            continue
        nm, cfg = layout_for(name, by[gid], gid or 0)
        cfg["group"] = gid or 0
        if key in have:
            conn.execute("UPDATE twin_sites SET name=?, cfg=?, updated_by=?, updated_at=? WHERE id=?",
                         (nm, json.dumps(cfg, ensure_ascii=False), username, int(time.time()), have[key]))
            written.append(have[key])
        else:
            written.append(save_site(conn, {"name": nm, "cfg": cfg}, username))
    conn.commit()
    _CACHE.clear()
    return written


# ------------------------------------------------------------------ live data
def _num(v):
    try:
        f = float(str(v).rstrip("%"))
        return f if f == f else None
    except (TypeError, ValueError):
        return None


def _status(item):
    import screens
    return screens._status(item)


def _summary(item, public=False):
    d = item.get("data") or {}
    out = {"name": item["name"], "st": _status(item), "kind": None, "ts": item.get("ts") or 0}
    for k, f in (("cpu", "cpu_pct"), ("mem", "mem_pct"), ("rx", "net_rx_rate"), ("tx", "net_tx_rate")):
        v = _num(d.get(f))
        if v is not None:
            out[k] = round(v, 1)
    disks = [_num(x.get("pct")) for x in d.get("disks") or [] if isinstance(x, dict)]
    disks = [x for x in disks if x is not None] or ([_num(d.get("disk_pct"))] if _num(d.get("disk_pct")) is not None else [])
    if disks:
        out["disk"] = max(disks)
    vals = []
    for it in d.get("items") or []:
        if not isinstance(it, dict) or it.get("missing") or it.get("rows"):
            continue
        v = it.get("text") if it.get("type") == "status" else it.get("value")
        if v is None:
            continue
        if isinstance(v, float):
            v = round(v, 1)
        vals.append({"n": str(it.get("name") or it.get("key"))[:24], "v": str(v)[:24], "u": str(it.get("unit") or "")[:8],
                     "lv": it.get("lv") or ""})
        if len(vals) >= 6:
            break
    if vals:
        out["items"] = vals
    al = [{"lv": a["lv"], "t": ("采集失败，对象离线或无法连接" if public and a["key"] == "offline" else a["t"])[:120]}
          for a in item.get("alerts") or [] if a.get("lv") in ("crit", "warn")]
    if al:
        out["alerts"] = al[:4]
    if item.get("maint"):
        out["maint"] = True
    return out


def data(scope, site, cache_key="", public=False):
    """Live state of the objects a site shows (those the viewer may see)."""
    key = (cache_key, site["id"], site.get("updated_at"), public)
    now = time.time()
    with _lock:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    latest = PROVIDERS["latest"](scope)
    cfg = site["cfg"]
    objs = objs_of(cfg)
    out = {"ts": int(now), "objects": {}}
    for oid in objs:
        it = latest.get(oid)
        if it is not None:
            s = _summary(it, public)
            out["objects"][oid] = s
    if cfg.get("layout") == "multicloud" and scope is None:       # 1.6.2: cloud hosts (accounts that see everything)
        try:
            out["objects"].update(cloud_objects(live_cfg(cfg, True)))
        except Exception as e:
            print("twin cloud objects:", type(e).__name__, e, flush=True)
    counts = {"ok": 0, "warn": 0, "crit": 0, "offline": 0, "maint": 0, "pending": 0}
    for s in out["objects"].values():
        counts[s["st"]] = counts.get(s["st"], 0) + 1
    out["counts"] = counts
    with _lock:
        if len(_CACHE) > 300:
            _CACHE.clear()
        _CACHE[key] = (now, out)
    return out


def overview(scope, sites):
    latest = PROVIDERS["latest"](scope)
    out = []
    for site in sites:
        cfg = site["cfg"]
        objs = objs_of(cfg)
        counts = {"ok": 0, "warn": 0, "crit": 0, "offline": 0, "maint": 0, "pending": 0}
        vis = 0
        for oid in objs:
            it = latest.get(oid)
            if it is None:
                continue
            vis += 1
            st = _status(it)
            counts[st] = counts.get(st, 0) + 1
        out.append({"id": site["id"], "name": site["name"], "racks": len(cfg.get("racks") or []), "objects": vis,
                    "layout": cfg.get("layout") or "custom",
                    "rooms": [r["name"] for r in cfg.get("rooms") or []][:6], "counts": counts, "updated_at": site.get("updated_at")})
    return out


def visible_sites(scope, sites):
    """Sites with at least one object the viewer may see (or no objects at all, for administrators)."""
    if scope is None:
        return sites
    latest = PROVIDERS["latest"](scope)
    out = []
    for site in sites:
        cfg = site["cfg"]
        objs = objs_of(cfg)
        if any(o in latest for o in objs):
            out.append(site)
    return out


def groups_list(conn):
    """Groups with their full path, for the site settings."""
    rows = {r["id"]: dict(r) for r in conn.execute("SELECT id, name, parent_id FROM groups ORDER BY sort, id")}

    def path(g, depth=0):
        p = rows.get(g["parent_id"]) if g["parent_id"] else None
        return (path(p, depth + 1) + " / " if p and depth < 8 else "") + g["name"]
    return [{"id": g["id"], "name": path(g)} for g in rows.values()]


def catalog(conn, scope=None):
    """Objects that can be placed, with their guessed kind."""
    out = []
    for s in mdb.list_servers(conn, enabled_only=True):
        if scope is not None and not scope.sees(s):
            continue
        out.append({"id": s["id"], "name": s["name"], "kind": kind_of(s), "group_id": s.get("group_id"),
                    "conn_type": s["conn_type"]})
    return out


# ------------------------------------------------------------------ as a big screen (/screen/twin-<id>, share links)
SCREEN_PREFIX = "twin-"


def screen_id(site):
    return SCREEN_PREFIX + site["id"]


def as_screen(site):
    """A site wrapped as a big-screen entry: the screen page draws it full size with a status column."""
    return {"id": screen_id(site), "name": site["name"],
            "cfg": {"kind": "twin", "name": site["name"], "title": "", "subtitle": "", "theme": "auto", "refresh": 15, "rows": 20,
                    "widgets": [], "site": site["cfg"], "room_kinds": ROOM_KINDS, "kinds": KINDS}}


def site_for_screen(conn, sid):
    if not str(sid).startswith(SCREEN_PREFIX):
        return None
    return get_site(conn, str(sid)[len(SCREEN_PREFIX):])


def screen_data(scope, site, cache_key="", public=False):
    """data() plus the header / ticker fields the screen page expects (servers with status, active alerts)."""
    d = dict(data(scope, site, cache_key, public))
    d["servers"] = [{"id": k, "name": v["name"], "status": v["st"], "kind": "servers"} for k, v in d["objects"].items()]
    al = []
    for k, v in d["objects"].items():
        if v.get("maint"):
            continue
        for a in v.get("alerts") or []:
            al.append({"target": v["name"], "id": k, "lv": a["lv"], "t": a["t"]})
    al.sort(key=lambda a: 0 if a["lv"] == "crit" else 1)
    d["alerts"] = al[:50]
    return d


# ------------------------------------------------------------------ 1.6.2: cloud inventory in the multi-cloud layout
CLOUD_SLAB = {"aliyun": "aliyun", "tencent": "tencent", "volcengine": "volcano", "aws": "aws", "azure": "azure_vm",
              "baidu": "baidu", "oci": "oci", "generic": "generic"}
CLOUD_BRAND = {"azure_vm": "#4cc2ff", "baidu": "#5b6cff", "oci": "#f0644a", "generic": "#94a3b8"}
CLOUD_SHORT = {"azure_vm": "AZ", "baidu": "BCE", "oci": "OCI", "generic": "PVT"}
_ST_ZH = {"running": "运行中", "stopped": "已停止", "starting": "启动中", "stopping": "停止中", "error": "异常", "unknown": "未知"}


def _cloud_feed(everything):
    if not everything:
        return []
    try:
        import cloudmon
        conn = mdb.connect()
        try:
            cloudmon.ensure_schema(conn)
            return cloudmon.twin_feed(conn)
        finally:
            conn.close()
    except Exception as e:                       # the twin must open even if the cloud tables are broken
        print("twin cloud feed:", type(e).__name__, e, flush=True)
        return []


def live_cfg(cfg, everything=True):
    """Site cfg as served: a multi-cloud display layout gets the polled cloud inventory (hosts linked as
    "cloud:<account>:<resource>" objects) unless its spec sets cloud_live=false."""
    spec = cfg.get("spec") if isinstance(cfg, dict) else None
    if cfg.get("layout") != "multicloud" or not isinstance(spec, dict) or spec.get("cloud_live") is False:
        return cfg
    feed = _cloud_feed(everything)
    if not feed:
        return cfg
    devs = [dict(d) for d in spec.get("devices") or [] if isinstance(d, dict)]
    for p in feed:
        key = CLOUD_SLAB.get(p["provider"], p["provider"])
        hosts, names = [], set()
        allh = [dict(h, region=r["region"]) for r in p["regions"] for h in r["hosts"]]
        allh.sort(key=lambda h: (h["status"] != "running", -(h.get("cpu") or 0)))
        for h in allh[:8]:
            nm = h["name"] or h["id"]
            while nm in names:
                nm += "*"
            names.add(nm)
            hosts.append({"id": nm, "obj": "cloud:" + h["id"], "spec": h.get("spec") or "", "biz": h["region"] + (" · 闲置" if h.get("idle") else ""),
                          "cpu": h.get("cpu") if h.get("cpu") is not None else 0, "mem": h.get("mem") if h.get("mem") is not None else 0,
                          "up": _ST_ZH.get(h["status"], h["status"])})
        regions = [r["region"] for r in p["regions"]]
        d = next((x for x in devs if x.get("kind") == "cloud" and (x.get("key") == key or (key == "volcano" and x.get("key") == "volcengine"))), None)
        if d is None:
            d = {"key": key, "kind": "cloud", "id": key, "name_zh": p["name_zh"] + (" 虚拟机" if key == "azure_vm" else ""),
                 "name_en": p["name_en"] + (" VMs" if key == "azure_vm" else ""),
                 "brand": CLOUD_BRAND.get(key, "#22d3ee"), "short": CLOUD_SHORT.get(key, key[:3].upper())}
            devs.append(d)
        d.update({"hosts": hosts, "live": True, "total": sum(len(r["hosts"]) for r in p["regions"]),
                  "role_zh": "%s · %s" % (p["name_zh"], ", ".join(regions[:2])), "role_en": "%s · %s" % (p["name_en"], ", ".join(regions[:2]))})
        cny = (p.get("spend") or {}).get("CNY")
        if cny is not None:
            d["cost"] = cny
    out = dict(spec, devices=devs, cloud_live=True)
    total = sum(d.get("total") or len(d.get("hosts") or []) for d in devs if d.get("kind") == "cloud")
    out["dims"] = dict(spec.get("dims") or {}, hosts=total, clouds=sum(1 for d in devs if d.get("kind") == "cloud"))
    for k in ("subtitle_zh", "subtitle_en"):
        if isinstance(spec.get(k), str):
            out[k] = re.sub(r"\d+(\s*(台云主机|hosts))", lambda m: str(total) + m.group(1), spec[k])
    out["kpi"] = [dict(x, value=total) if isinstance(x, dict) and x.get("key") == "hosts" else x for x in spec.get("kpi") or []]
    return dict(cfg, spec=out)


def cloud_objects(cfg):
    """Live values for the "cloud:<account>:<resource>" hosts of a multi-cloud layout (merged into data())."""
    ids = set()
    for d in (cfg.get("spec") or {}).get("devices") or []:
        for h in d.get("hosts") or [] if isinstance(d, dict) else []:
            if isinstance(h, dict) and str(h.get("obj") or "").startswith("cloud:"):
                ids.add(h["obj"][6:])
    if not ids:
        return {}
    import cloudmon
    conn = mdb.connect()
    try:
        rows = cloudmon.resources(conn)
        warn = {a["id"]: a["cpu_warn"] for a in cloudmon.list_accounts(conn)}
    finally:
        conn.close()
    out = {}
    for r in rows:
        k = "%d:%s" % (r["account_id"], r["res_id"])
        if k not in ids:
            continue
        cpu = r["cpu"]
        st = ("crit" if r["status"] == "error" else "offline" if r["status"] in ("stopped", "stopping") else
              "crit" if (cpu or 0) >= 95 else "warn" if (cpu or 0) >= warn.get(r["account_id"], 85) else "ok")
        o = {"name": r["name"], "st": st, "kind": "cloud", "ts": r["updated_at"]}
        if cpu is not None:
            o["cpu"] = round(cpu, 1)
        if r["mem"] is not None:
            o["mem"] = round(r["mem"], 1)
        out["cloud:" + k] = o
    return out
