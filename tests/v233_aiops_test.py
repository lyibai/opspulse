#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.33 AI 原生运维（AIOps）与 SLO：发现引擎、去重与自动恢复、错误预算、HTTP 权限。
Run: python3 -W ignore tests/v233_aiops_test.py
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v233_aiops_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "33" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import aiops  # noqa: E402
import slo  # noqa: E402
import tickets  # noqa: E402
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def data(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, AttributeError):
        return {}


def kinds(items):
    return sorted({x["kind"] for x in items})


def by_kind(items, kind):
    return [x for x in items if x["kind"] == kind]


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, headers)
            r = conn.getresponse()
            raw = r.read()
            sc = {k.lower(): v for k, v in r.getheaders()}.get("set-cookie", "")
            if sc:
                self.cookie = sc.split(";", 1)[0]
            return r.status, raw
        finally:
            conn.close()


def seed():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for user, role, allg in (("admin", "admin", 1), ("viewer", "viewer", 0), ("manager", "viewer", 0)):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,?)", (user, mdb.hash_password("Passw0rd!x"), role, now, allg))
    g1 = conn.execute("INSERT INTO groups(name,parent_id,sort) VALUES('生产一组',0,1)").lastrowid
    g2 = conn.execute("INSERT INTO groups(name,parent_id,sort) VALUES('生产二组',0,2)").lastrowid
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(?,?,'manage')", (g1, "manager"))
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(?,?,'view')", (g2, "viewer"))
    conn.execute("DELETE FROM servers")
    for sid, name, gid in (("web1", "Web 一号", g1), ("db1", "DB 一号", g1),
                           ("busy1", "繁忙机", g1), ("other1", "二组机器", g2), ("silent1", "无数据机", g1)):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id) "
                     "VALUES(?,?,'local','',22,'root',1,?)", (sid, name, gid))
    conn.execute("DELETE FROM sites")
    sid = conn.execute("INSERT INTO sites(name,url,enabled,cert_warn,cert_crit,group_id) "
                       "VALUES('官网','https://example.test',1,21,7,?)", (g1,)).lastrowid
    conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,?,NULL,?)",
                 (now, "busy1", json.dumps({"disk_pct": 85, "cpu_pct": 31, "mem_pct": 32}),
                  json.dumps({"disk_pct": 85, "cpu_pct": 31, "mem_pct": 32})))
    for sid_ in ("web1", "db1", "other1"):
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,?,NULL,?)",
                     (now, sid_, json.dumps({"disk_pct": 40, "cpu_pct": 20, "mem_pct": 30}),
                      json.dumps({"disk_pct": 40, "cpu_pct": 20, "mem_pct": 30})))
    # 7 天同时段的磁盘基线（每小时一条，值 40）
    hour = time.localtime(now).tm_hour
    base = now - now % 3600
    for d in range(1, 8):
        ts = base - d * 86400
        if time.localtime(ts).tm_hour != hour:
            ts += 3600
        conn.execute("INSERT OR REPLACE INTO rollups(kind,obj,res,ts,n,ok,v) VALUES('s','busy1',3600,?,10,10,?)",
                     (int(ts) - int(ts) % 3600, json.dumps({"disk_pct": [40.0, 42.0]})))
    # 网站：10 次检查 8 次成功，证书 10 天后到期
    for i in range(10):
        conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,?,200,120,?,'')",
                     (now - 600 * (i + 1), sid, 1 if i < 8 else 0, now + 10 * 86400))
    # 告警风暴：web1 与 db1（同一拓扑根）5 条告警
    conn.execute("DELETE FROM alert_events")
    for i, s in enumerate(("web1", "db1", "db1", "web1", "db1")):
        conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     (now - 60 * i, s, "cpu", "crit", "fire", "CPU 高"))
    # 反复告警：other1 的 mem 24 小时内 4 次
    for i in range(4):
        conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     (now - 3600 * (i + 1), "other1", "mem", "warn", "fire", "内存高"))
    # 未确认严重告警
    conn.execute("DELETE FROM alert_state")
    conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES('db1','disk','crit','磁盘满',?,0)",
                 (now - 3600,))
    # 安全评分下降
    import secscan
    secscan.ensure_schema(conn)
    conn.execute("DELETE FROM sec_history")
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    prev = time.strftime("%Y-%m-%d", time.localtime(now - 86400))
    conn.execute("INSERT INTO sec_history(asset,day,score,crit,warn) VALUES('db1',?,60,2,3)", (day,))
    conn.execute("INSERT INTO sec_history(asset,day,score,crit,warn) VALUES('db1',?,80,0,4)", (prev,))
    mdb.set_meta(conn, "last_cycle", str(now))
    conn.commit()
    conn.close()
    return g1, g2, sid


def main():
    g1, g2, site_id = seed()
    conn = mdb.connect()
    try:
        now = int(time.time())
        items = aiops.scan(conn, now)
        found = kinds(items)
        check("巡检产出预期的发现类型",
              {"storm", "flapping", "unacked", "capacity", "availability", "cert"} <= set(found), found)
        check("同一分组的对象同时告警合并为一条风暴发现",
              len(by_kind(items, "storm")) == 1 and by_kind(items, "storm")[0]["target"].startswith("group:"),
              [(x["target"], x["title"]) for x in by_kind(items, "storm")])
        storm = by_kind(items, "storm")[0]
        check("风暴发现带证据、根因候选与建议动作",
              bool(storm["evidence"]) and bool(storm["causes"]) and bool(storm["actions"]) and 0 < storm["confidence"] <= 1,
              storm)
        cap = [x for x in by_kind(items, "capacity") if x["target"] == "busy1|disk_pct"]
        check("容量发现与 7 天同时段基线对比", bool(cap) and "7 天同时段" in cap[0]["title"], cap[:1])
        check("容量发现写明当前值与基线值", bool(cap) and any("85.0%" in e for e in cap[0]["evidence"]), cap[:1])
        un = by_kind(items, "unacked")
        check("未确认严重告警生成发现", bool(un) and un[0]["target"] == "db1", un[:1])
        av = by_kind(items, "availability")
        check("网站可用率低于目标生成发现", bool(av) and "80.00%" in av[0]["title"], [x["title"] for x in av])
        ce = by_kind(items, "cert")
        check("证书临近到期生成发现", bool(ce) and ce[0]["level"] in ("warn", "crit"), ce[:1])
        sec = by_kind(items, "security")
        check("安全评分下降生成发现", bool(sec) and "下降" in sec[0]["title"], [x["title"] for x in sec])
        check("发现按严重级别排序", items[0]["level"] == "crit", items[0]["level"])

        # 去重：再跑一次不应新增
        first_ids = sorted(x["id"] for x in items)
        again = aiops.scan(conn, now + 60)
        a_ids = sorted(x["id"] for x in again if x["status"] in ("open", "acked"))
        b_ids = sorted(x["id"] for x in items if x["status"] in ("open", "acked"))
        check("重复巡检不重复建记录", a_ids == b_ids, (a_ids, b_ids, [(x["kind"], x["status"]) for x in again]))
        row = conn.execute("SELECT seen_count FROM aiops_findings WHERE fp=?", (storm["fp"],)).fetchone()
        check("重复巡检累加次数", row and int(row[0]) >= 2, row)

        # 状态流转
        ack = aiops.set_status(conn, storm["id"], "acked", "manager", "值守接手")
        check("确认写入处理人与备注", ack["status"] == "acked" and ack["ack_by"] == "manager" and ack["note"] == "值守接手", ack)
        re_scan = aiops.scan(conn, now + 120)
        keep = [x for x in re_scan if x["id"] == storm["id"]][0]
        check("已接手的发现不会被巡检覆盖回待处理", keep["status"] == "acked", keep["status"])
        try:
            aiops.set_status(conn, storm["id"], "bogus", "manager")
            check("非法状态被拒绝", False, "no error")
        except mdb.ValidationError:
            check("非法状态被拒绝", True)

        # 自动恢复：告警事件消失后再次巡检
        conn.execute("DELETE FROM alert_events")
        conn.execute("DELETE FROM alert_state")
        conn.commit()
        after = aiops.scan(conn, now + 300)
        still = [x for x in after if x["fp"] == storm["fp"]]
        check("问题消失后自动置为已恢复", still and still[0]["status"] == "resolved", still[:1])
        check("恢复的发现带恢复时间", still and still[0]["resolved_at"] > 0, still[:1])

        # 采集器
        mdb.set_meta(conn, "last_cycle", str(now - 3600))
        conn.commit()
        stale = aiops.scan(conn, now + 400)
        col = by_kind(stale, "collector")
        check("采集器停止上报生成严重发现", bool(col) and col[0]["level"] == "crit" and col[0]["target"] == "_platform", col[:1])
        mdb.set_meta(conn, "last_cycle", str(now + 400))
        conn.commit()
        aiops.scan(conn, now + 420)

        dg = aiops.digest(conn, now + 420)
        check("值班摘要包含发现与告警概况", "findings" in dg and "alerts" in dg and "headline" in dg and dg["headline"], dg)
        check("摘要统计严重级别", dg["findings"]["by_level"]["crit"] >= 0, dg["findings"])

        # ---------------- SLO
        slo.ensure_schema(conn)
        for i in range(168):
            ok = 0 if i in (10, 40, 41) else 1
            conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,NULL,NULL,NULL)",
                         (now - i * 3600, "web1", ok))
        conn.commit()
        t1 = slo.save(conn, {"name": "Web 可用率", "kind": "s", "obj": "web1", "objective": 99.9, "window_days": 7})
        check("创建 SLO", t1["objective"] == 99.9 and t1["window_days"] == 7, t1)
        try:
            slo.save(conn, {"name": "重复", "kind": "s", "obj": "web1", "objective": 99.0, "window_days": 7})
            check("同一对象不能重复设 SLO", False, "no error")
        except mdb.ValidationError:
            check("同一对象不能重复设 SLO", True)
        for bad in ({"objective": 100}, {"objective": 89.9}, {"window_days": 45}):
            d = {"name": "x", "kind": "s", "obj": "web1", "objective": 99.5, "window_days": 7}
            d.update(bad)
            try:
                slo.clean(conn, d)
                check("非法 SLO 参数被拒绝：%s" % bad, False, "no error")
            except mdb.ValidationError:
                check("非法 SLO 参数被拒绝：%s" % bad, True)
        ev = slo.evaluate(conn, now + 420)[0]
        expect_av = 100.0 * 165 / 168
        check("可用率按成功比例计算", abs(ev["availability"] - expect_av) < 0.05, (ev["availability"], expect_av))
        check("目标 99.9 时错误预算已用尽", ev["remaining"] == 0 and ev["status"] == "exhausted", ev)
        check("燃烧率包含 1h/6h/24h", set(ev["burns"]) == {"1h", "6h", "24h"}, ev["burns"])
        t2 = slo.save(conn, {"name": "Web 宽松", "kind": "s", "obj": "db1", "objective": 95.0, "window_days": 7})
        slo.save(conn, {"name": "无数据对象", "kind": "s", "obj": "silent1", "objective": 95.0, "window_days": 30})
        evs = {x["obj"]: x for x in slo.evaluate(conn, now + 420)}
        check("较宽目标仍有预算", evs["db1"]["remaining"] == 100 and evs["db1"]["status"] == "ok", evs.get("db1"))
        check("无数据对象标记为暂无数据", evs["silent1"]["status"] == "nodata" and evs["silent1"]["samples"] == 0,
              evs.get("silent1"))
        check("SLO 汇总计数", slo.summary(list(evs.values()))["total"] == 3, slo.summary(list(evs.values())))
        check("删除 SLO", slo.delete(conn, t2["id"]) == 1 and len(slo.list_targets(conn)) == 2)

        # ---------------- HTTP
        webapp.SECRET = "v233-aiops-secret"
        server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        anonymous, admin, viewer, manager = Client(port), Client(port), Client(port), Client(port)
        try:
            st, raw = anonymous.req("GET", "/api/aiops")
            check("未登录读取 AI 巡检返回 401", st == 401, st)
            for c, user in ((admin, "admin"), (viewer, "viewer"), (manager, "manager")):
                c.req("POST", "/api/login", {"username": user, "password": "Passw0rd!x"})
            st, raw = admin.req("POST", "/api/aiops/scan", {})
            body = data(raw)
            check("管理员可触发巡检", st == 200 and body.get("ok") and "digest" in body, (st, raw[:200]))
            st, _ = viewer.req("POST", "/api/aiops/scan", {})
            check("只读账号不能触发巡检", st == 403, st)
            st, raw = admin.req("GET", "/api/aiops?status=all&limit=200")
            allitems = data(raw).get("findings", [])
            check("管理员看到全部发现（含已恢复）", st == 200 and len(allitems) >= 8, (st, len(allitems)))
            check("发现接口返回字典与摘要", data(raw).get("digest") and data(raw).get("kinds"), list(data(raw))[:6])
            check("发现接口返回 AI 可用标记", "ai_ready" in data(raw) and data(raw).get("ai_ready") is False,
                  data(raw).get("ai_ready"))
            aid = [x for x in allitems if x["target"] == "busy1|disk_pct"][0]["id"]
            st, _ = viewer.req("POST", "/api/aiops/ai-handle", {"ids": [aid]})
            check("只读账号不能使用 AI 处理", st == 403, st)
            st, _ = admin.req("POST", "/api/aiops/ai-handle", {"ids": []})
            check("AI 处理需选择发现", st == 400, st)
            st, raw = admin.req("POST", "/api/aiops/ai-handle", {"ids": [aid]})
            check("AI 未开启时 AI 处理返回明确提示", st == 400 and "AI" in (data(raw).get("error") or ""), (st, raw[:150]))
            st, raw = admin.req("POST", "/api/aiops/scan", {"ai_auto": True})
            body = data(raw)
            check("巡检自动 AI 未开启时不影响巡检结果", st == 200 and body.get("ok") and body.get("ai_count") == 0
                  and body.get("ai_note"), (st, raw[:150]))
            st, raw = viewer.req("GET", "/api/aiops?status=all")
            vitems = data(raw).get("findings", [])
            check("二组只读账号看不到一组的发现", not any(x["target"].startswith(("web1", "db1", "busy1")) for x in vitems),
                  [(x["target"], x["title"]) for x in vitems][:5])
            st, raw = manager.req("GET", "/api/aiops?status=all")
            mitems = data(raw).get("findings", [])
            check("一组管理员能看到本组发现", any(x["target"].startswith(("db1", "busy1", "site:")) for x in mitems),
                  [(x["target"], x["title"]) for x in mitems][:5])
            st, raw = admin.req("GET", "/api/aiops/digest")
            check("摘要接口可用", st == 200 and data(raw).get("headline"), (st, raw[:120]))
            target = [x for x in mitems if x["target"] == "busy1|disk_pct"][0]
            st, _ = viewer.req("POST", "/api/aiops/status", {"id": target["id"], "status": "acked"})
            check("非本组对象不能处理", st in (403, 404), st)
            st, raw = manager.req("POST", "/api/aiops/status", {"id": target["id"], "status": "acked", "note": "处理中"})
            check("分组管理员可接手本组发现", st == 200 and data(raw).get("finding", {}).get("ack_by") == "manager", (st, raw[:200]))
            st, raw = admin.req("POST", "/api/aiops/ticket", {"id": target["id"], "priority": "P2"})
            no = data(raw).get("ticket", {}).get("no", "")
            check("发现可转工单", st == 200 and no.startswith("INC-"), (st, raw[:200]))
            conn2 = mdb.connect()
            try:
                trow = conn2.execute("SELECT source, descr FROM tickets WHERE no=?", (no,)).fetchone()
                frow = conn2.execute("SELECT ticket_no FROM aiops_findings WHERE id=?", (target["id"],)).fetchone()
            finally:
                conn2.close()
            check("工单来源标记为 AI 巡检且带证据",
                  trow and trow["source"] == "aiops" and "证据" in (trow["descr"] or ""), dict(trow) if trow else None)
            check("发现记录关联工单号", frow and frow["ticket_no"] == no, frow["ticket_no"] if frow else None)
            st, raw = admin.req("GET", "/api/slo")
            check("SLO 列表接口计算预算", st == 200 and data(raw).get("targets") and data(raw).get("summary"), (st, raw[:200]))
            st, _ = viewer.req("POST", "/api/admin/slo", {"name": "x", "kind": "s", "obj": "web1", "objective": 99})
            check("只读账号不能新建 SLO", st == 403, st)
            st, raw = admin.req("POST", "/api/admin/slo", {"name": "DB 可用率", "kind": "s", "obj": "db1",
                                                           "objective": 99.5, "window_days": 30})
            newid = data(raw).get("slo", {}).get("id")
            check("管理员可新建 SLO", st == 200 and newid, (st, raw[:200]))
            st, _ = admin.req("POST", "/api/admin/slo", {"name": "DB 可用率", "kind": "s", "obj": "db1",
                                                         "objective": 150, "window_days": 30})
            check("非法目标返回 400", st == 400, st)
            st, raw = admin.req("POST", "/api/admin/slo/%d" % newid, {"action": "delete"})
            check("管理员可删除 SLO", st == 200 and data(raw).get("deleted") == 1, (st, raw[:150]))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
    finally:
        conn.close()
        shutil.rmtree(WORK, ignore_errors=True)
    check("AI 原生运维前端入口存在",
          "aiops" in open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read().lower(), "static/admin.js")
    ui = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    check("前端注册智能运维视图且含巡检与 SLO 控件",
          "M.views.aiops" in ui and all(x in ui for x in ("aoScan", "aoList", "aoStats", "sloTable", "sloForm",
                                                          "/api/aiops/scan", "/api/aiops/status", "/api/aiops/ticket",
                                                          "/api/admin/slo", "/api/slo")), "static/admin.js")
    check("左侧导航与页面区块已接入智能运维",
          'data-route="aiops"' in html and 'id="view-aiops"' in html, "static/index.html")
    check("英文词条包含智能运维与 SLO 标签",
          all(x in open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
              for x in ("智能运维 => AI Ops", "SLO 与错误预算 => SLO and error budget", "根因候选 => Likely causes")),
          "i18n/en.tsv")
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
