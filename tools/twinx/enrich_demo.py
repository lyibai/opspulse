#!/usr/bin/env python3
"""Developer tool: turn the design hand-off dataset (twin_demo_data.json, schema 1.0) into the demo site specs the
display pages use: static/twinx/demo/<site>.json and one combined file for the demo add-on.

What it adds (the hand-off data was summary-level and in places inconsistent with its own KPIs):
  * branch_room: every rack, server and switch with its rack and U position, as many servers as the KPIs say,
    UPS / AC / AP / ODF / WAN where the room has them; U usage and server counts recomputed; navigation rebuilt
    from the devices (bilingual).
  * datacenter: rack rows keep their rack counts; navigation zones and infrastructure kept.
  * all: nav item labels / subs get _zh / _en; a small per-site dictionary ("i18n") for text that only exists in
    Chinese.
Deterministic (fixed seed) so the nightly demo reset always produces the same numbers.

  python3 tools/twinx/enrich_demo.py path/to/twin_demo_data.json
"""
import copy
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "static", "twinx", "demo")

ROLES = [("文件服务", "File Service"), ("域控 / DNS", "DC / DNS"), ("备份归档", "Backup Archive"), ("监控 NVR", "NVR Monitoring"),
         ("应用服务", "App Server"), ("数据库", "Database"), ("虚拟化宿主", "Virtualisation Host"), ("CI 构建", "CI Build"),
         ("测试环境", "Test Env"), ("日志汇聚", "Log Aggregation"), ("代码仓库", "Code Repository"), ("打印 / 扫描", "Print / Scan")]
MODELS = ["R450 · 8C/32G", "R450 · 16C/64G", "R350 · 6C/16G", "R350 · 4C/16G", "R650 · 24C/128G", "R750 · 32C/256G"]

# per-site design: racks [(key, id, u)], servers per rack, switches per rack, extra devices kept from the hand-off
BRANCH = {
    "beijing-rd": {"racks": [("rack1", "R01", 42), ("rack2", "R02", 42)], "srv": [6, 2], "sw": [2, 1], "prefix": "BJ-SRV", "ip": "10.20.5.",
                   "storage": "rack2", "lat": 12, "wan_bw": "1 Gbps", "wan_model": "SD-WAN · 1 Gbps"},
    "shenzhen-ops": {"racks": [("rack", "R01", 42)], "srv": [4], "sw": [2], "prefix": "SZ-SRV", "ip": "10.36.2.", "lat": 6,
                     "wan_bw": "500 Mbps", "wan_model": "MPLS VPN · 500 Mbps"},
    "sydney-office": {"racks": [("rack", "R01", 24)], "srv": [2], "sw": [1], "prefix": "SY-SRV", "ip": "10.48.1.", "lat": 14,
                      "wan_bw": "100 Mbps", "wan_model": "IPsec VPN · 100 Mbps"},
    "houston-branch": {"racks": [("rack", "R01", 42)], "srv": [4], "sw": [2], "prefix": "BR-SRV", "ip": "10.32.8.", "lat": 186,
                       "wan_bw": "100 Mbps", "wan_model": "MPLS VPN · 100 Mbps"},
    "munich-branch": {"racks": [("rack", "R01", 42)], "srv": [4], "sw": [2], "prefix": "MU-SRV", "ip": "10.40.3.", "lat": 232,
                      "wan_bw": "100 Mbps", "wan_model": "MPLS VPN · 100 Mbps"},
}


def branch(site, rnd):
    cfg = BRANCH[site["id"]]
    old = {d["key"]: d for d in site["devices"]}
    old_by_kind = {}
    for d in site["devices"]:
        old_by_kind.setdefault(d["kind"], []).append(d)
    devs, n = [], 0
    for ri, (rk, rid, ru) in enumerate(cfg["racks"]):
        prev = (old_by_kind.get("rack") or [{}])[min(ri, len(old_by_kind.get("rack") or [{}]) - 1)]
        devs.append({"key": rk, "kind": "rack", "id": rid, "role_zh": "%dU 标准机柜" % ru, "role_en": "%dU Standard Rack" % ru,
                     "model": "600×900×%d · %dU" % (2000 if ru >= 42 else 1200, ru), "status": prev.get("status", "ok"), "u_total": ru,
                     "metrics": {"u_used": 0, "power_kw": (prev.get("metrics") or {}).get("power_kw", 1.2),
                                 "temp": (prev.get("metrics") or {}).get("temp", 24.0)}})
    old_srv = old_by_kind.get("server") or []
    for ri, (rk, rid, ru) in enumerate(cfg["racks"]):
        u = 11 if ru >= 42 else 5
        for i in range(cfg["srv"][ri]):
            o = old_srv[n] if n < len(old_srv) else {}
            role = ROLES[(n + len(site["id"])) % len(ROLES)]
            m = o.get("metrics") or {}
            cpu = m.get("cpu", rnd.randint(18, 66))
            devs.append({"key": o.get("key") or "srv%d" % (n + 1), "kind": "server", "id": o.get("id") or "%s-%02d" % (cfg["prefix"], n + 1),
                         "role_zh": o.get("role_zh") or role[0], "role_en": o.get("role_en") or role[1],
                         "model": o.get("model") or MODELS[(n * 3 + ri) % len(MODELS)], "status": o.get("status", "warn" if cpu > 70 else "ok"),
                         "rack": rk, "u": u, "h": 2,
                         "metrics": {"cpu": cpu, "mem": m.get("mem", rnd.randint(36, 74)),
                                     "up": m.get("up") or "%d 天 %02d 时" % (rnd.randint(12, 260), rnd.randint(0, 23)),
                                     "ip": m.get("ip") or "%s%d" % (cfg["ip"], 11 + n)}})
            u += 2
            n += 1
        if cfg.get("storage") == rk:
            devs.append({"key": "nas1", "kind": "server", "id": "BJ-NAS-01", "role_zh": "存储 · NAS", "role_en": "Storage · NAS",
                         "model": "PowerVault ME5 · 24×8T", "status": "warn", "rack": rk, "u": u, "h": 2,
                         "metrics": {"cpu": 58, "mem": 66, "up": "301 天 02 时", "ip": cfg["ip"] + "40"}})
            u += 2
    old_sw = old_by_kind.get("switch") or []
    k = 0
    for ri, (rk, rid, ru) in enumerate(cfg["racks"]):
        top = ru - 11 if ru >= 42 else ru - 5
        for i in range(cfg["sw"][ri]):
            o = old_sw[k] if k < len(old_sw) else {}
            stack = cfg["sw"][ri] > 1
            rz = (("堆叠主 · 接服务器", "Stack Master · Servers") if i == 0 else ("堆叠备 · 上联集团", "Stack Backup · Uplink HQ")) if stack \
                else (("核心交换 · 上联", "Core Switch · Uplink") if ri == 0 else ("接入交换", "Access Switch"))
            m = o.get("metrics") or {}
            devs.append({"key": o.get("key") or "sw%d" % (k + 1), "kind": "switch", "id": o.get("id") or ("CORE-SW-%02d" % (k + 1) if ri == 0 else "ACC-SW-%02d" % (k + 1)),
                         "role_zh": o.get("role_zh") or rz[0], "role_en": o.get("role_en") or rz[1],
                         "model": o.get("model") or "S5735 · 24GE + 4SFP", "status": o.get("status", "ok"), "rack": rk, "u": top - i, "h": 1,
                         "metrics": {"util": m.get("util", rnd.randint(12, 32)), "ports": m.get("ports") or "%d / 24" % rnd.randint(5, 16)}})
            k += 1
    # facility devices from the hand-off, with defaults where the room has them physically
    for kind in ("odf", "ups", "ac", "ap", "wan"):
        for o in old_by_kind.get(kind) or []:
            devs.append(copy.deepcopy(o))
    have = {d["kind"] for d in devs}
    if "wan" not in have:
        devs.append({"key": "wan", "kind": "wan", "id": "WAN-HQ", "role_zh": "集团总部 · WAN", "role_en": "Group HQ · WAN",
                     "model": cfg["wan_model"], "status": "ok",
                     "metrics": {"up": round(rnd.uniform(6, 30), 1), "down": round(rnd.uniform(18, 60), 1), "lat": cfg["lat"], "loss": 0.0}})
    if "odf" not in have:
        devs.append({"key": "odf", "kind": "odf", "id": "ODF-01", "role_zh": "光端盒 · 上联出口", "role_en": "ODF · Uplink Egress",
                     "model": "12 芯单模 · SC/UPC", "status": "ok", "metrics": {"rx": "-8.9 dBm", "tx": "-2.2 dBm", "used": "2 芯"}})
    for d in devs:
        if d["kind"] == "wan":
            d["metrics"]["lat"] = cfg["lat"]
            d["model"] = cfg["wan_model"]
            d["bw"] = cfg["wan_bw"]
    # U usage per rack: servers + switches + patch panel and cable ring (2U) + 2U cable management at the bottom
    for r in [d for d in devs if d["kind"] == "rack"]:
        used = sum(d.get("h", 1) for d in devs if d.get("rack") == r["key"]) + 4
        r["metrics"]["u_used"] = used
    site["devices"] = devs
    site["dims"]["racks"] = len(cfg["racks"])
    site["dims"]["u_total"] = sum(r[2] for r in cfg["racks"])
    srv = [d for d in devs if d["kind"] == "server"]
    u_used = sum(d["metrics"]["u_used"] for d in devs if d["kind"] == "rack")
    for kp in site["kpi"]:
        if kp["key"] == "u":
            kp["value"], kp["unit"] = u_used, "/%d" % site["dims"]["u_total"]
        if kp["key"] == "srv":
            kp["value"], kp["unit"] = len([d for d in srv if d["status"] != "err"]), "/%d" % len(srv)
        if kp["key"] == "lat":
            kp["value"] = cfg["lat"]
    # navigation rebuilt from the devices
    racks = [d for d in devs if d["kind"] == "rack"]
    nav = [{"group_zh": "概览", "group_en": "OVERVIEW", "view": "overview",
            "items": [{"key": "overview", "label_zh": "机房全景", "label_en": "Room Overview",
                       "sub": "ROOM · %g×%g×%g" % (site["dims"]["w"], site["dims"]["d"], site["dims"]["h"]), "view": "overview"}]}]
    for r in racks:
        items = [{"key": r["key"], "label_zh": "%s · %dU 机柜" % (r["id"], r["u_total"]), "label_en": "%s · %dU Rack" % (r["id"], r["u_total"]),
                  "sub": "%dU / %dU" % (r["metrics"]["u_used"], r["u_total"])}]
        for d in sorted([d for d in devs if d.get("rack") == r["key"]], key=lambda x: (x["kind"] != "server", x["u"])):
            items.append({"key": d["key"], "label_zh": d["id"], "label_en": d["id"], "sub_zh": d["role_zh"], "sub_en": d["role_en"]})
        nav.append({"group_zh": "机柜设备", "group_en": "RACK " + r["id"], "view": "rack", "items": items})
    net = [d for d in devs if d["kind"] in ("odf", "wan")]
    nav.append({"group_zh": "网络与上联", "group_en": "NETWORK", "view": "wan",
                "items": [{"key": d["key"], "label_zh": d["id"] if d["kind"] == "odf" else "上联集团专线",
                           "label_en": d["id"] if d["kind"] == "odf" else "Uplink to HQ",
                           "sub_zh": d["role_zh"] if d["kind"] == "odf" else d["model"],
                           "sub_en": d["role_en"] if d["kind"] == "odf" else d["model"]} for d in net]})
    fac = [d for d in devs if d["kind"] in ("ups", "ac", "ap")]
    nav.append({"group_zh": "环境设施", "group_en": "FACILITY", "view": "env",
                "items": [{"key": d["key"], "label_zh": d["id"], "label_en": d["id"], "sub_zh": d["role_zh"], "sub_en": d["role_en"]} for d in fac]})
    site["nav"] = nav
    return site


def datacenter(site):
    """Rack rows follow the room plan: cabling room rows A / B (9 each), equipment room rows C / D (13 each, cold aisle)."""
    plan = {"A": (9, "布线间", "Cabling Room"), "B": (9, "布线间", "Cabling Room"), "C": (13, "弱电机房", "Equipment Room"),
            "D": (13, "弱电机房", "Equipment Room")}
    for d in site["devices"]:
        if d["kind"] == "rack_row":
            row = d["id"][0]
            n, zz, ze = plan.get(row, (10, "", ""))
            d["row"] = row
            d["metrics"]["racks"] = n
            d["role_zh"], d["role_en"] = "机柜列 · %d 台 · %s" % (n, zz), "Rack Row · %d racks · %s" % (n, ze)
    site["dims"]["racks"] = sum(p[0] for p in plan.values())
    return site


def main():
    src = sys.argv[1]
    data = json.load(open(src, encoding="utf-8"))
    rnd = random.Random(20261210)
    os.makedirs(OUT, exist_ok=True)
    sites = []
    for s in data["sites"]:
        s = copy.deepcopy(s)
        if s["layout"] == "branch_room":
            s = branch(s, rnd)
        if s["layout"] == "datacenter":
            s = datacenter(s)
        s["schema_version"] = "1.1"
        sites.append(s)
        with open(os.path.join(OUT, s["id"] + ".json"), "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=1)
        print("%-16s %-12s devices %3d" % (s["id"], s["layout"], len(s["devices"])))
    out = dict(data, schema_version="1.1", sites=sites, generator="tools/twinx/enrich_demo.py")
    with open(os.path.join(OUT, "all.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
