# -*- coding: utf-8 -*-
"""运行分析（2.52）：一段时间内的可用率、资源、告警与处置效率，并与上一个等长时段对比。

页面 #/analysis 与 AI 分析共用这里的结果，保证两边看到的数字一致：
  - 每个服务器 / 网站：可用率、CPU / 内存 / 磁盘均值与峰值、告警次数，以及上期的同类数值（p）；
  - 总览指标（kpi）：整体可用率、未达 99.9% 的对象数、告警、平均恢复时长 MTTR、平均确认时长 MTTA、平均 CPU / 内存；
  - 每日可用率（days）、分组汇总（groups）、告警最多的规则（top_keys）；
  - 重点发现（insights）：按固定规则挑出需要关注的对象（结构化返回，文字由页面生成，便于中英文切换）。
只读取已有的汇总与告警记录，不连接被监控对象。Python 3.6+，仅标准库。
"""
import time

import rollup

DAY = 86400
LOOKBACK = 7 * DAY                 # 计算恢复时长时，往前找触发记录的范围
DAY_STRIP_MAX = 400 * DAY          # 超过这个跨度不返回每日可用率
AV_GOAL = 99.9
UP_PP = 10.0                       # CPU / 内存均值比上期上升多少个百分点算明显
HOT = 90.0
DISK_HOT = 85.0
SLOW_RATIO, SLOW_MS = 1.5, 100.0   # 网站平均响应比上期慢 50% 且至少慢 100 ms
NOISY = 5                          # 告警次数达到多少才列入“告警最多”
IDLE_CPU, IDLE_MEM = 20.0, 40.0    # CPU 峰值、内存峰值都低于这个值算闲置
MAX_ITEMS = 8

KEY_LABEL = {
    "offline": "离线", "stale": "数据未更新", "pending": "等待首次数据", "cpu": "CPU", "mem": "内存", "swap": "交换分区",
    "load": "负载", "disk": "磁盘", "svc": "服务", "ctr": "容器", "if": "网络接口", "vpn": "VPN 隧道", "failed": "失败的系统服务",
    "reboot": "重启", "sshpw": "SSH 密码登录", "ping": "Ping", "ntp_offset": "时间偏差", "snmp": "SNMP", "db": "数据库",
    "agentdb": "数据库", "tcp": "TCP 端口", "tpl": "模板监控项", "down": "网站不可用", "cert": "证书", "slow": "响应慢",
}


def key_label(key):
    k = str(key or "")
    base, _, rest = k.partition(":")
    lab = KEY_LABEL.get(base, base or "其他")
    return lab + ("（%s）" % rest if rest else "")


def _avg(v, f):
    x = (v or {}).get(f)
    return x[0] if x else None


def _peak(v, f):
    x = (v or {}).get(f)
    return x[1] if x else None


def _disk_peak(v):
    p = _peak(v, "disk_max")
    return p if p is not None else _peak(v, "disk_pct")


def alert_counts(conn, start, end):
    out = {}
    for r in conn.execute("SELECT server_id, level, COUNT(*) AS n FROM alert_events WHERE kind='fire' AND silenced=0 "
                          "AND ts>=? AND ts<? GROUP BY server_id, level", (start, end)):
        c = out.setdefault(r["server_id"], {"crit": 0, "warn": 0})
        if r["level"] in c:
            c[r["level"]] += r["n"]
    return out


def alert_series(conn, start, end, targets):
    """每小时（跨度不超过 3 天）或每天的告警触发次数（严重 / 警告），缺的时段补 0，供柱状图使用。"""
    res = 3600 if end - start <= 3 * DAY + 3600 else DAY
    if end - start > DAY_STRIP_MAX:
        return {"res": res, "points": []}
    bucket = (lambda t: t - t % 3600) if res == 3600 else rollup.day_start
    cnt = {}
    for r in conn.execute("SELECT server_id, level, ts - ts % 3600 AS h, COUNT(*) AS n FROM alert_events WHERE kind='fire' "
                          "AND silenced=0 AND ts>=? AND ts<? GROUP BY server_id, level, ts - ts % 3600", (start, end)):
        if r["server_id"] not in targets or r["level"] not in ("crit", "warn"):
            continue
        c = cnt.setdefault(bucket(int(r["h"])), {"crit": 0, "warn": 0})
        c[r["level"]] += int(r["n"])
    pts, t = [], bucket(start)
    stop = min(end, int(time.time()) + 60)
    while t < stop and len(pts) < 500:
        c = cnt.get(t, {"crit": 0, "warn": 0})
        pts.append({"t": t, "crit": c["crit"], "warn": c["warn"]})
        t = t + 3600 if res == 3600 else rollup.next_day(t)
    return {"res": res, "points": pts}


def incident_stats(conn, start, end, targets):
    """告警处置效率：本期触发次数、已恢复次数、平均恢复时长、平均确认时长、期末仍未恢复的数量、按规则统计。
    恢复时长 = 恢复时间 - 对应的触发时间（只统计在本期内恢复的告警）；确认时长同理（第一次确认）。"""
    opened, acked = {}, set()
    rec, ack, fires, keys = [], [], 0, {}
    longest = None
    rows = conn.execute("SELECT ts, server_id, key, level, kind, silenced FROM alert_events WHERE ts>=? AND ts<? "
                        "AND kind IN ('fire','resolve','ack') ORDER BY ts, id", (start - LOOKBACK, end))
    for r in rows:
        sid = r["server_id"]
        if sid not in targets:
            continue
        k = (sid, r["key"])
        ts, kind = int(r["ts"]), r["kind"]
        if kind == "fire":
            opened[k] = ts
            acked.discard(k)
            if ts >= start and not r["silenced"]:
                fires += 1
                base = str(r["key"] or "").split(":", 1)[0]
                c = keys.setdefault(base, {"key": base, "label": KEY_LABEL.get(base, base or "其他"), "n": 0, "crit": 0})
                c["n"] += 1
                c["crit"] += 1 if r["level"] == "crit" else 0
        elif kind == "ack":
            if k in opened and k not in acked:
                acked.add(k)
                if ts >= start:
                    ack.append(ts - opened[k])
        elif kind == "resolve":
            t0 = opened.pop(k, None)
            acked.discard(k)
            if t0 is not None and ts >= start:
                d = ts - t0
                rec.append(d)
                if longest is None or d > longest["secs"]:
                    longest = {"target": sid, "key": r["key"], "label": key_label(r["key"]), "secs": d}
    still = sum(1 for (sid, _k), t in opened.items() if t < end)
    return {"fires": fires, "resolved": len(rec), "open": still,
            "mttr": int(sum(rec) / len(rec)) if rec else None, "mtta": int(sum(ack) / len(ack)) if ack else None,
            "longest": longest, "top_keys": sorted(keys.values(), key=lambda x: (-x["n"], -x["crit"], x["key"]))[:6]}


def _weighted_av(rows):
    n = ok = 0.0
    for r in rows:
        if r.get("enabled") and r.get("av") is not None and r.get("n"):
            n += r["n"]
            ok += r["n"] * r["av"] / 100.0
    return round(100.0 * ok / n, 3) if n else None


def _mean(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 2) if xs else None


def _summ(conn, kind, ids, start, end, now, cfg, days, source):
    if source is None:
        return rollup.summary(conn, kind, ids, start, end, now, cfg, days=days)
    per, pday = source(kind, start, end)                   # 全部对象（调用方缓存），这里按可见对象过滤
    objs = {str(i) for i in ids}
    if days is not None:
        rollup.add_days(days, pday, objs)
    return {k: v for k, v in per.items() if k in objs}


def summarize(conn, servers, sites, gnames, start, end, now, cfg, compare=True, source=None):
    """servers / sites：调用方已按权限过滤的对象（dict）；gnames：{分组 id: 名称}。
    source(kind, start, end)：可选，返回全部对象的 rollup.summary_raw 结果（大规模版本按时间段缓存后按用户过滤）。"""
    sdays, wdays = {}, {}
    strip = end - start <= DAY_STRIP_MAX
    sids = [s["id"] for s in servers]
    wids = [str(x["id"]) for x in sites]
    ss = _summ(conn, "s", sids, start, end, now, cfg, sdays if strip else None, source)
    ws = _summ(conn, "w", wids, start, end, now, cfg, wdays if strip else None, source)
    alerts = alert_counts(conn, start, end)
    span = end - start
    pstart = start - span
    oldest = rollup.oldest(conn)
    prev_ok = compare and oldest is not None and oldest < start
    if prev_ok:
        ps = _summ(conn, "s", sids, pstart, start, now, cfg, None, source)
        pw = _summ(conn, "w", wids, pstart, start, now, cfg, None, source)
        palerts = alert_counts(conn, pstart, start)
    else:
        ps, pw, palerts = {}, {}, {}
    none = {"n": 0, "av": None, "v": {}}
    z = {"crit": 0, "warn": 0}

    def prev(summ, al):
        if not prev_ok:
            return None
        if not summ or not summ.get("n"):
            return {"av": None, "alerts": (al or z)["crit"] + (al or z)["warn"]}
        v = summ.get("v") or {}
        return {"av": summ.get("av"), "n": summ.get("n"), "cpu": _avg(v, "cpu_pct"), "mem": _avg(v, "mem_pct"), "ms": _avg(v, "ms"),
                "alerts": (al or z)["crit"] + (al or z)["warn"]}

    srows = [dict(ss.get(s["id"]) or none, id=s["id"], name=s["name"], enabled=bool(s.get("enabled", 1)),
                  group=gnames.get(s.get("group_id"), ""), alerts=alerts.get(s["id"], dict(z)),
                  p=prev(ps.get(s["id"]), palerts.get(s["id"])))
             for s in servers]
    wrows = [dict(ws.get(str(x["id"])) or none, id=x["id"], name=x["name"], url=x["url"], enabled=bool(x["enabled"]),
                  group=gnames.get(x.get("group_id"), ""), alerts=alerts.get("site:%d" % x["id"], dict(z)),
                  p=prev(pw.get(str(x["id"])), palerts.get("site:%d" % x["id"])))
             for x in sites]
    targets = set(sids) | {"site:%d" % x["id"] for x in sites}
    ops = incident_stats(conn, start, end, targets)
    aseries = alert_series(conn, start, end, targets)
    pops = incident_stats(conn, pstart, start, targets) if prev_ok else None
    allrows = srows + wrows
    live = [r for r in srows if r["enabled"] and r.get("n")]

    def total(rows, f):
        return sum(r["alerts"][f] for r in rows)

    prow = [dict(r["p"], enabled=r["enabled"]) for r in allrows if r.get("p")]
    kpi = {"av": _weighted_av(allrows), "low": sum(1 for r in allrows if r["enabled"] and r.get("av") is not None
                                                   and r["av"] < AV_GOAL),
           "objects": sum(1 for r in allrows if r["enabled"] and r.get("av") is not None),
           "crit": total(allrows, "crit"), "warn": total(allrows, "warn"),
           "cpu": _mean([_avg(r.get("v"), "cpu_pct") for r in live]),
           "mem": _mean([_avg(r.get("v"), "mem_pct") for r in live]),
           "mttr": ops["mttr"], "mtta": ops["mtta"], "open": ops["open"], "fires": ops["fires"]}
    pkpi = None
    if prev_ok:
        pl = [r["p"] for r in srows if r["enabled"] and r.get("p")]
        pkpi = {"av": _weighted_av(prow),
                "low": sum(1 for p in prow if p.get("enabled") and p.get("av") is not None and p["av"] < AV_GOAL),
                "alerts": sum(p.get("alerts") or 0 for p in prow),
                "cpu": _mean([p.get("cpu") for p in pl]), "mem": _mean([p.get("mem") for p in pl]),
                "mttr": pops["mttr"], "mtta": pops["mtta"]}
    days = []
    if strip:
        for d in sorted(set(sdays) | set(wdays)):
            a, b = sdays.get(d, [0, 0, 0]), wdays.get(d, [0, 0, 0])
            n, ok = a[0] + b[0], a[1] + b[1]
            if n:
                days.append({"d": d, "av": round(100.0 * ok / n, 3), "down": a[2] + b[2]})
    groups = {}
    for r in allrows:
        if not r["enabled"]:
            continue
        g = groups.setdefault(r["group"] or "", {"name": r["group"] or "", "objects": 0, "rows": [], "crit": 0, "warn": 0,
                                                  "cpu": [], "mem": []})
        g["objects"] += 1
        g["rows"].append(r)
        g["crit"] += r["alerts"]["crit"]
        g["warn"] += r["alerts"]["warn"]
        g["cpu"].append(_avg(r.get("v"), "cpu_pct"))
        g["mem"].append(_avg(r.get("v"), "mem_pct"))
    glist = []
    for g in groups.values():
        glist.append({"name": g["name"], "objects": g["objects"], "av": _weighted_av(g["rows"]), "crit": g["crit"],
                      "warn": g["warn"], "cpu": _mean(g["cpu"]), "mem": _mean(g["mem"]),
                      "low": sum(1 for r in g["rows"] if r.get("av") is not None and r["av"] < AV_GOAL)})
    glist.sort(key=lambda g: (g["av"] if g["av"] is not None else 101, g["name"]))
    return {"from": start, "to": end, "oldest": oldest, "fy_start": cfg["fy_start"], "prev": {"from": pstart, "to": start}
            if prev_ok else None, "servers": srows, "sites": wrows, "kpi": kpi, "pkpi": pkpi, "ops": ops, "days": days, "alert_series": aseries,
            "groups": glist if len(glist) > 1 or (glist and glist[0]["name"]) else [],
            "insights": insights(srows, wrows)}


def _item(r, t, v, pv=None):
    return {"id": r["id"], "t": t, "name": r["name"], "v": round(v, 2) if isinstance(v, float) else v,
            "pv": round(pv, 2) if isinstance(pv, float) else pv}


def _pack(kind, level, items):
    return {"type": kind, "level": level, "total": len(items), "items": items[:MAX_ITEMS]} if items else None


def insights(srows, wrows):
    """固定规则挑出需要关注的对象；按严重程度排序。"""
    on = [r for r in srows + wrows if r["enabled"] and r.get("n")]
    srv = [r for r in srows if r["enabled"] and r.get("n")]
    web = [r for r in wrows if r["enabled"] and r.get("n")]
    out = []
    low = sorted([r for r in on if r.get("av") is not None and r["av"] < AV_GOAL], key=lambda r: r["av"])
    out.append(_pack("avail", "crit" if any(r["av"] < 99 for r in low) else "warn",
                     [_item(r, "w" if r in web else "s", r["av"], (r.get("p") or {}).get("av")) for r in low]))
    hot = []
    for r in srv:
        c, m = _peak(r.get("v"), "cpu_pct"), _peak(r.get("v"), "mem_pct")
        top = max(x for x in (c, m, -1) if x is not None)
        if top >= HOT:
            hot.append((top, r, "cpu" if (c or -1) >= (m or -1) else "mem"))
    hot.sort(key=lambda x: -x[0])
    out.append(_pack("hot", "warn", [dict(_item(r, "s", v), m=f) for v, r, f in hot]))
    disk = sorted([(d, r) for r in srv for d in [_disk_peak(r.get("v"))] if d is not None and d >= DISK_HOT],
                  key=lambda x: -x[0])
    out.append(_pack("disk", "crit" if any(d >= 95 for d, _r in disk) else "warn", [_item(r, "s", d) for d, r in disk]))
    for f, kind in (("cpu_pct", "cpu_up"), ("mem_pct", "mem_up")):
        up = []
        for r in srv:
            a, p = _avg(r.get("v"), f), (r.get("p") or {}).get("cpu" if f == "cpu_pct" else "mem")
            if a is not None and p is not None and a - p >= UP_PP:
                up.append((a - p, r, a, p))
        up.sort(key=lambda x: -x[0])
        out.append(_pack(kind, "warn", [_item(r, "s", a, p) for _d, r, a, p in up]))
    slow = []
    for r in web:
        a, p = _avg(r.get("v"), "ms"), (r.get("p") or {}).get("ms")
        if a is not None and p and a >= p * SLOW_RATIO and a - p >= SLOW_MS:
            slow.append((a / p, r, a, p))
    slow.sort(key=lambda x: -x[0])
    out.append(_pack("slow", "warn", [_item(r, "w", a, p) for _x, r, a, p in slow]))
    noisy = sorted([r for r in on if r["alerts"]["crit"] + r["alerts"]["warn"] >= NOISY],
                   key=lambda r: -(r["alerts"]["crit"] * 1000 + r["alerts"]["warn"]))
    out.append(_pack("noisy", "warn" if any(r["alerts"]["crit"] for r in noisy) else "info",
                     [_item(r, "w" if r in web else "s", r["alerts"]["crit"] + r["alerts"]["warn"],
                            (r.get("p") or {}).get("alerts")) for r in noisy]))
    idle = []
    for r in srv:
        c, m = _peak(r.get("v"), "cpu_pct"), _peak(r.get("v"), "mem_pct")
        if c is not None and m is not None and c < IDLE_CPU and m < IDLE_MEM and (r.get("av") or 0) >= AV_GOAL:
            idle.append((c + m, r, c, m))
    idle.sort(key=lambda x: x[0])
    out.append(_pack("idle", "info", [dict(_item(r, "s", c), m=m) for _x, r, c, m in idle]))
    rank = {"crit": 0, "warn": 1, "info": 2}
    return sorted([x for x in out if x], key=lambda x: rank[x["level"]])


def ai_brief(d):
    """交给 AI 的精简数据：总览、对比、重点发现、分组、处置效率，以及问题最多的对象（不含任何连接信息）。"""
    def row(r, site=False):
        v = r.get("v") or {}
        x = {"name": r["name"], "group": r["group"] or "", "availability_pct": r.get("av"),
             "alerts_crit": r["alerts"]["crit"], "alerts_warn": r["alerts"]["warn"]}
        if site:
            x.update({"resp_ms_avg": _avg(v, "ms"), "resp_ms_max": _peak(v, "ms")})
        else:
            x.update({"cpu_avg": _avg(v, "cpu_pct"), "cpu_peak": _peak(v, "cpu_pct"), "mem_avg": _avg(v, "mem_pct"),
                      "mem_peak": _peak(v, "mem_pct"), "disk_peak": _disk_peak(v), "load_avg": _avg(v, "load1")})
        if r.get("p"):
            x["previous"] = {k: val for k, val in r["p"].items() if val is not None}
        return x

    def score(r):
        v = r.get("v") or {}
        av = r.get("av")
        return ((100 - av) * 50 if av is not None else 0) + r["alerts"]["crit"] * 10 + r["alerts"]["warn"] * 3 + \
            max(_peak(v, "cpu_pct") or 0, _peak(v, "mem_pct") or 0, _disk_peak(v) or 0) / 10.0

    srv = sorted([r for r in d["servers"] if r["enabled"] and r.get("n")], key=score, reverse=True)
    web = sorted([r for r in d["sites"] if r["enabled"] and r.get("n")], key=score, reverse=True)
    names = {"s": {str(r["id"]): r["name"] for r in d["servers"]}, "w": {str(r["id"]): r["name"] for r in d["sites"]}}
    ops = dict(d["ops"])
    if ops.get("longest"):
        t = str(ops["longest"]["target"])
        ops["longest"] = dict(ops["longest"], target=names["w"].get(t[5:], t) if t.startswith("site:")
                              else names["s"].get(t, t))
    fmt = lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    return {"period": {"from": fmt(d["from"]), "to": fmt(min(d["to"], int(time.time())))},
            "previous_period": {"from": fmt(d["prev"]["from"]), "to": fmt(d["prev"]["to"])} if d.get("prev") else None,
            "kpi": d["kpi"], "previous_kpi": d.get("pkpi"), "incident_handling": ops,
            "insights": [{"type": i["type"], "level": i["level"], "total": i["total"],
                          "objects": [{k: v for k, v in it.items() if k not in ("id", "t")} for it in i["items"]]}
                         for i in d["insights"]],
            "groups": d["groups"], "daily_availability": [{"day": time.strftime("%Y-%m-%d", time.localtime(x["d"])),
                                                           "av": x["av"], "objects_with_downtime": x["down"]}
                                                          for x in d["days"] if x["av"] < 100][-40:],
            "servers_most_attention": [row(r) for r in srv[:40]], "servers_total": len(srv),
            "sites_most_attention": [row(r, True) for r in web[:20]], "sites_total": len(web),
            "notes": {"availability": "采集或检查成功的次数占比",
                      "kpi_fields": "av 整体可用率（%）；low 可用率低于 99.9% 的对象数；objects 参与统计的对象数；crit / warn 严重 / 警告告警次数；"
                                    "cpu / mem 各服务器均值的平均（%）；mttr / mtta 平均恢复 / 确认时长（秒）；open 期末仍未恢复的告警数；fires 触发次数",
                      "incident_fields": "secs、mttr、mtta 的单位是秒；top_keys 按告警类型统计（n 次数，crit 其中严重）",
                      "insight_rules": {
                "avail": "可用率低于 99.9%", "hot": "CPU 或内存峰值 >= 90%", "disk": "磁盘峰值 >= 85%",
                "cpu_up": "CPU 均值比上期高 10 个百分点以上", "mem_up": "内存均值比上期高 10 个百分点以上",
                "slow": "网站平均响应比上期慢 50% 且至少慢 100 ms", "noisy": "告警 >= 5 次",
                "idle": "CPU 峰值 < 20% 且内存峰值 < 40%，可考虑降配"}}}
