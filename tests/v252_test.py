#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52：运行分析改版（对比上期、处置效率、每日可用率与告警、分组、重点发现、AI 分析数据）与高可用加固
（租约按数据库时间、后台续租、主循环卡死时交出租约、失去租约丢弃本轮结果、网页定时任务单实例执行）。
Run: python3 -W ignore tests/v252_test.py
"""
import json
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v252_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "52" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
mdb.init_db()
import analysis  # noqa: E402
import ha  # noqa: E402
import rollup  # noqa: E402
import storage  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def src(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


def lease_raw(name):
    conn = mdb.connect()
    try:
        return mdb.get_meta(conn, "lease:" + name) or "0:"
    finally:
        conn.close()


# ------------------------------------------------------------------ 高可用
conn = mdb.connect()
check("db_now 返回数据库当前时间", abs(mdb.db_now(conn) - time.time()) < 5, mdb.db_now(conn))
conn.close()

a = ha.CollectorHA(node="node-a", lease_ttl=6)
b = ha.CollectorHA(node="node-b", lease_ttl=6)
check("A 取得租约", a.tick() is True)
check("B 待命", b.tick() is False)
a.start_keepalive()
time.sleep(10)                                   # 模拟一轮采集超过租约时间，期间 A 不调用 tick
check("长时间采集期间后台续租，B 不能接管", b.tick() is False, lease_raw("collector"))
check("A 仍是主节点", a.active is True)

real_time = time.time
mdb.time.time = lambda: real_time() + 1000       # B 所在机器时钟快 1000 秒
try:
    check("节点时钟偏快也不会误判租约过期（按数据库时间）", mdb.try_lease("collector", 6) is None, lease_raw("collector"))
finally:
    mdb.time.time = real_time

a.alive = time.time() - 4000                     # 主循环卡死：后台不再续租
time.sleep(10)
check("主循环卡死后租约到期，B 接管", b.tick() is True, lease_raw("collector"))
a.alive = time.time()
check("A 恢复后发现租约易主，退为待命", a.tick() is False and a.active is False)
a.stop()
b.stop()
check("退出时释放租约", lease_raw("collector").endswith(":") or lease_raw("collector").startswith("0:"), lease_raw("collector"))

conn = mdb.connect()
try:
    beat = json.loads(mdb.get_meta(conn, ha.NODE_PREFIX + "node-b"))
    check("心跳时间用数据库时间", abs(beat["ts"] - mdb.db_now(conn)) < 5, beat)
finally:
    conn.close()

conn = mdb.connect()
try:
    t = mdb.db_now(conn)
    for node, since in (("old-main", t - 100), ("new-main", t - 5)):      # 接管后旧主节点心跳尚未过期
        mdb.set_meta(conn, ha.NODE_PREFIX + node, json.dumps({"node": node, "role": "active", "ts": t, "since": since, "ttl": 45}))
    conn.commit()
finally:
    conn.close()
st = ha.cluster_status()
old = next(n for n in st["nodes"] if n["node"] == "old-main")
check("状态页以最近接管的节点为主", st["active_node"] == "new-main" and old["stale"] is True, st["active_node"])
check("systemctl stop（SIGTERM）时释放租约", "signal.signal(signal.SIGTERM" in src("collector.py"))

l1, l2 = ha.Leader("web_tasks_t", 3), ha.Leader("web_tasks_t", 3)
check("两个网页副本：只有一个执行定时任务", l1.held() is True and l2.held() is False)
check("持有者续租后继续执行", l1.held() is True and l2.held() is False)
time.sleep(4.2)
check("持有者停止后，另一个副本接手", l2.held() is True)
check("原持有者不再执行", l1.held() is False)

import collector  # noqa: E402

conn = mdb.connect()
mdb.set_meta(conn, "last_cycle", "123")
conn.commit()
conn.close()


class Lost(object):
    active = False


collector.HA_NODE = Lost()
collector.collect_all()
conn = mdb.connect()
check("本轮中途失去租约：不写入结果", mdb.get_meta(conn, "last_cycle") == "123", mdb.get_meta(conn, "last_cycle"))
conn.close()
collector.HA_NODE = None
collector.collect_all()
conn = mdb.connect()
check("单机运行时照常写入", mdb.get_meta(conn, "last_cycle") != "123")
conn.close()

w = src("webapp.py")
wd = w[w.index("def watchdog():"):w.index("def main():")]
check("网页每分钟任务由 web_tasks 租约控制", 'ha.Leader("web_tasks"' in wd and "if not leader.held():" in wd
      and wd.index("leader.held()") < wd.index("autoai.tick()"))
check("本机文件清理仍在每个副本执行", wd.index("uploads.cleanup()") < wd.index("leader.held()"))
nd = src("netdiscover.py")
check("定时网络发现由租约控制", 'ha.Leader("discovery_scheduler"' in nd and "if leader.held():" in nd)
c = src("collector.py")
check("采集器启动后台续租", "node.start_keepalive()" in c)

# ------------------------------------------------------------------ 运行分析
now = int(time.time())
H = 3600
span = 24 * H
start, end = now - span, now
pstart = start - span


def snap(conn, sid, ts, ok, cpu, mem, disk):
    m = json.dumps({"cpu_pct": cpu, "mem_pct": mem, "disk_pct": disk, "disk_max": disk}) if ok else None
    conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)",
                 (ts, sid, ok, json.dumps({"cpu_pct": cpu}) if ok else None, "" if ok else "timeout", m))


conn = mdb.connect()
for i in range(48):                              # 上期与本期各 24 个点（每小时一次）
    t = pstart + i * H + 60
    cur = t >= start
    snap(conn, "busy", t, 1, 95 if cur and i % 6 == 0 else (60 if cur else 40), 70, 88 if cur else 80)
    snap(conn, "idle", t, 1, 5, 20, 30)
    snap(conn, "flaky", t, 0 if cur and i % 4 == 0 else 1, 30, 50, 40)
for i in range(24):
    conn.execute("INSERT INTO site_checks(ts, site_id, ok, status, ms) VALUES(?,?,?,?,?)", (pstart + i * H + 30, 1, 1, 200, 100))
    conn.execute("INSERT INTO site_checks(ts, site_id, ok, status, ms) VALUES(?,?,?,?,?)", (start + i * H + 30, 1, 1, 200, 400))


def ev(ts, sid, key, level, kind):
    conn.execute("INSERT INTO alert_events(ts, server_id, key, level, kind, message, silenced) VALUES(?,?,?,?,?,?,0)",
                 (ts, sid, key, level, kind, "m"))


ev(start + 2 * H, "busy", "cpu", "crit", "fire")
ev(start + 2 * H + 300, "busy", "cpu", "crit", "ack")
ev(start + 2 * H + 1800, "busy", "cpu", "crit", "resolve")          # 恢复 30 分钟，确认 5 分钟
ev(start + 5 * H, "flaky", "offline", "crit", "fire")
ev(start + 5 * H + 600, "flaky", "offline", "crit", "resolve")      # 恢复 10 分钟
for k in range(5):
    ev(start + (8 + k) * H, "flaky", "disk:/data", "warn", "fire")
    ev(start + (8 + k) * H + 120, "flaky", "disk:/data", "warn", "resolve")
ev(start + 20 * H, "busy", "mem", "warn", "fire")                    # 期末仍未恢复
ev(pstart + 3 * H, "busy", "cpu", "crit", "fire")
ev(pstart + 3 * H + 3600, "busy", "cpu", "crit", "resolve")          # 上期恢复 60 分钟
ev(start + 3 * H, "other-tenant", "cpu", "crit", "fire")             # 无权查看的对象，不计入
conn.commit()

servers = [{"id": "busy", "name": "业务库", "enabled": 1, "group_id": 1}, {"id": "idle", "name": "备用机", "enabled": 1, "group_id": 1},
           {"id": "flaky", "name": "边缘节点", "enabled": 1, "group_id": 2}]
sites = [{"id": 1, "name": "官网", "url": "https://example.invalid", "enabled": 1, "group_id": 2}]
cfg = storage.current(conn)
d = analysis.summarize(conn, servers, sites, {1: "总部", 2: "分支"}, start, end, now, cfg)
conn.close()

k = d["kpi"]
check("对比上一个等长时段", d["prev"] == {"from": pstart, "to": start}, d["prev"])
check("可用率不达标的对象数", k["low"] == 1, k)
check("告警计数只含可见对象", k["crit"] == 2 and k["warn"] == 6, k)
check("MTTR = 已恢复告警的平均时长", d["ops"]["resolved"] == 7 and k["mttr"] == int((1800 + 600 + 5 * 120) / 7), d["ops"])
check("MTTA = 首次确认的平均时长", k["mtta"] == 300, k)
check("期末未恢复的告警", d["ops"]["open"] == 1, d["ops"])
check("持续最久的一次", d["ops"]["longest"]["target"] == "busy" and d["ops"]["longest"]["secs"] == 1800, d["ops"]["longest"])
check("告警最多的类型", d["ops"]["top_keys"][0]["key"] == "disk" and d["ops"]["top_keys"][0]["n"] == 5, d["ops"]["top_keys"])
check("上期 MTTR", d["pkpi"]["mttr"] == 3600, d["pkpi"])
busy = next(r for r in d["servers"] if r["id"] == "busy")
check("每个对象带上期数值", busy["p"]["cpu"] == 40.0 and busy["p"]["alerts"] == 1, busy["p"])
types = {i["type"]: i for i in d["insights"]}
check("重点发现：可用率不达标", "avail" in types and types["avail"]["items"][0]["id"] == "flaky", types.get("avail"))
check("重点发现：峰值 >= 90%", "hot" in types and types["hot"]["items"][0]["id"] == "busy", types.get("hot"))
check("重点发现：磁盘 >= 85%", "disk" in types and types["disk"]["items"][0]["v"] == 88.0, types.get("disk"))
check("重点发现：CPU 均值比上期明显上升", "cpu_up" in types and types["cpu_up"]["items"][0]["pv"] == 40.0, types.get("cpu_up"))
check("重点发现：网站变慢", "slow" in types and types["slow"]["items"][0]["v"] == 400.0, types.get("slow"))
check("重点发现：告警较多", "noisy" in types and types["noisy"]["items"][0]["id"] == "flaky", types.get("noisy"))
check("重点发现：闲置可降配", "idle" in types and types["idle"]["items"][0]["id"] == "idle", types.get("idle"))
check("重点发现按严重程度排序", [i["level"] for i in d["insights"]] == sorted([i["level"] for i in d["insights"]],
                                                                    key={"crit": 0, "warn": 1, "info": 2}.get))
check("每日可用率", d["days"] and all(0 <= x["av"] <= 100 for x in d["days"]) and any(x["down"] for x in d["days"]), d["days"])
pts = d["alert_series"]["points"]
check("告警走势按小时补齐", d["alert_series"]["res"] == 3600 and 23 <= len(pts) <= 26
      and sum(p["crit"] + p["warn"] for p in pts) == 8, (len(pts), sum(p["crit"] + p["warn"] for p in pts)))
check("分组汇总", sorted(g["name"] for g in d["groups"]) == ["分支", "总部"], d["groups"])
d2 = analysis.summarize(mdb.connect(), servers, sites, {}, start, end, now, cfg, compare=False)
check("关闭对比时不返回上期", d2["prev"] is None and d2["pkpi"] is None and busy["p"] and
      next(r for r in d2["servers"] if r["id"] == "busy")["p"] is None)

allsrv = servers + [{"id": "other-tenant", "name": "其他租户", "enabled": 1, "group_id": 3}]
c3 = mdb.connect()
raw_cache = {}
def source(kind, a, b):                                    # 大规模版本：全部对象算一次，按用户过滤
    ids = [x["id"] for x in allsrv] if kind == "s" else [str(x["id"]) for x in sites]
    return raw_cache.setdefault((kind, a, b), rollup.summary_raw(c3, kind, ids, a, b, now, cfg))
sub = [x for x in servers if x["group_id"] == 1]
d3 = analysis.summarize(c3, sub, [], {1: "总部"}, start, end, now, cfg, source=source)
d4 = analysis.summarize(c3, sub, [], {1: "总部"}, start, end, now, cfg)
c3.close()
check("source 缓存全量后按用户过滤，与直接计算一致", json.dumps(d3, sort_keys=True) == json.dumps(d4, sort_keys=True)
      and len(raw_cache) == 4)

brief = analysis.ai_brief(d)
raw = json.dumps(brief, ensure_ascii=False)
check("AI 数据：总览、上期、处置、发现、对象", all(x in brief for x in ("kpi", "previous_kpi", "incident_handling", "insights",
                                                         "servers_most_attention", "sites_most_attention", "notes")))
check("AI 数据：最需关注的对象排前", brief["servers_most_attention"][0]["name"] == "边缘节点", brief["servers_most_attention"][:2])
check("AI 数据：持续最久的对象用名称", brief["incident_handling"]["longest"]["target"] == "业务库")
check("AI 数据：说明了时长单位", "秒" in brief["notes"]["kpi_fields"])
check("AI 数据不含连接信息", not re.search(r"password|api_key|MONITOR_DB|ssh_key", raw, re.I))
check("AI 数据大小受控", len(raw) < 24000, len(raw))

import ai  # noqa: E402

seen = {}
ai.register(analysis=lambda a_, b_, scope=None: seen.update(a=a_, b=b_) or {"ok": 1})
check("AI 页面上下文 analysis:<起>-<止>", ai.context_data("analysis:%d-%d" % (start, end)) == {"ok": 1} and seen == {"a": start, "b": end})
check("错误的时间范围", "error" in (ai.context_data("analysis:x-y") or {}))

js = src("static/analysis.js")
check("页面：AI 分析按钮与上下文", "id=\"anAi\"" in js and "'analysis:' + s.key" in js and "/api/ai/chats/" in js)
check("页面：图表与图标", all(x in js for x in ("function donut(", "function spark(", "an-cols", "an-hist", "资源峰值排行", "const ICON")))
check("页面：较上期列", "'cpu_d'" in js and "'ms_d'" in js)
css = src("static/style.css")
check("样式：手机单列", ".an-ins,.an-grid2,.an-charts{grid-template-columns:minmax(0,1fr)}" in css)

print("%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
