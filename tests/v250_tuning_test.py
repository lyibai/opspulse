#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.50 数据准确与运行设置：CPU 区间平均、告警持续次数与恢复回差、概览历史保留峰值、磁盘写满预测、
低负载偏离基线、运行与智能设置的校验与接口权限、采集周期联动。
Run: python3 -W ignore tests/v250_tuning_test.py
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
WORK = tempfile.mkdtemp(prefix="v250_tuning_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "50" * 32,
                   "MONITOR_SSH_CTL": os.path.join(WORK, "cm")})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import aiops  # noqa: E402
import alerts  # noqa: E402
import collector  # noqa: E402
import hostagent  # noqa: E402
import rollup  # noqa: E402
import tuning  # noqa: E402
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
    for user, role in (("admin", "admin"), ("viewer", "viewer")):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", (user, mdb.hash_password("Passw0rd!x"), role, now))
    conn.execute("DELETE FROM servers")
    for sid in ("s1", "s2", "disk1", "calm1"):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,notify) "
                     "VALUES(?,?,'local','',22,'root',1,1)", (sid, sid.upper()))
    conn.commit()
    conn.close()


def t_tuning():
    conn = mdb.connect()
    try:
        cfg = tuning.load(conn)
        check("默认采集周期 120 秒", cfg["collect_interval"] == 120 and tuning.collect_interval(conn) == 120, cfg)
        check("默认开关：CPU 平均、AI 巡检开、告警自动调查关", cfg["cpu_mode"] == "avg" and cfg["aiops_auto"]["enabled"]
              and not cfg["ai_investigate"]["enabled"] and not cfg["notify_group"]["enabled"], cfg)
        bad = 0
        for b in ({"collect_interval": 45}, {"cpu_mode": "max"}, {"ssh_persist": 5}, {"forecast": {"days": 0}},
                  {"anomaly": {"sigma": 0.5}}, {"aiops_auto": {"minutes": 7}}, {"ai_investigate": {"levels": ["x"]}},
                  {"ai_investigate": {"daily_limit": 9999}}, {"notify_group": {"minutes": 99}}):
            try:
                tuning.clean(cfg, b)
            except mdb.ValidationError:
                bad += 1
        check("非法设置全部被拒绝", bad == 9, bad)
        new = tuning.clean(cfg, {"collect_interval": 60, "aiops_auto": {"enabled": False}})
        check("只改提交的项", new["collect_interval"] == 60 and not new["aiops_auto"]["enabled"]
              and new["aiops_auto"]["minutes"] == 15 and new["cpu_mode"] == "avg", new)
        tuning.save(conn, new)
        conn.commit()
        check("保存后缓存失效，Agent 上报间隔跟随采集周期", tuning.agent_interval() == 60 and hostagent.interval() == 60)
        check("数据过期判定至少 15 分钟", tuning.stale_after() == 900)
        tuning.save(conn, tuning.clean(new, {"collect_interval": 900}))
        conn.commit()
        check("采集周期 15 分钟时过期判定为 3 个周期", tuning.stale_after() == 2700 and hostagent.stale_after() == 1860,
              (tuning.stale_after(), hostagent.stale_after()))
        tuning.save(conn, tuning.clean(tuning.load(conn), {"collect_interval": 120, "aiops_auto": {"enabled": True}}))
        conn.commit()
        pub = tuning.public(tuning.load(conn))
        check("接口返回可选项", 120 in pub["options"]["intervals"] and 15 in pub["options"]["aiops_minutes"], pub.get("options"))
    finally:
        conn.close()


def t_cpu():
    prev = {"cpu_ticks": [1000, 800]}
    cur = {"cpu_ticks": [2000, 1300]}
    check("CPU 区间平均 = 1 - 空闲增量/总增量", collector.cpu_average(prev, cur) == 50.0, collector.cpu_average(prev, cur))
    check("计数器回绕或缺失时不计算", collector.cpu_average({"cpu_ticks": [5000, 100]}, cur) is None
          and collector.cpu_average({}, cur) is None)
    conn = mdb.connect()
    try:
        now = int(time.time())
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now - 120, "s1", json.dumps({"cpu_pct": 5, "cpu_ticks": [10000, 9000]})))
        conn.commit()
        d = {"cpu_pct": 3.0, "cpu_ticks": [22000, 15000]}      # 120 秒内总 12000、空闲 6000 → 50%
        collector.add_rates(conn, "s1", now, d, cpu_mode="avg")
        check("平均模式：cpu_pct 为区间平均，瞬时值保留在 cpu_now", d.get("cpu_pct") == 50.0 and d.get("cpu_now") == 3.0
              and d.get("cpu_avg") == 1, d)
        d2 = {"cpu_pct": 3.0, "cpu_ticks": [22000, 15000]}
        collector.add_rates(conn, "s1", now, d2, cpu_mode="instant")
        check("瞬时模式：cpu_pct 不变", d2.get("cpu_pct") == 3.0 and "cpu_avg" not in d2, d2)
    finally:
        conn.close()


def t_rules():
    conn = mdb.connect()
    try:
        acfg, _ = alerts.load_settings(conn)
        thr = alerts.thresholds_for(acfg, "s2")
        check("告警默认：CPU 持续 2 次、磁盘 1 次、回差 5 个百分点",
              thr["persist"]["enabled"] and thr["persist"]["cpu"] == 2 and thr["persist"]["disk"] == 1
              and thr["hysteresis"]["pct"] == 5, thr.get("persist"))
        warn = float(thr["cpu"][0])
        now = int(time.time())
        server = {"id": "s2", "name": "S2"}

        def snap(ts, cpu, disk=30):
            return {"ts": ts, "ok": 1, "error": "", "data": {"cpu_pct": cpu, "mem_pct": 10, "disk_pct": disk,
                                                             "disks": [{"mount": "/", "pct": disk}], "load1": 0.1, "cpus": 4}}

        def step(sn, active=None):
            raw = alerts.evaluate(server, sn, thr, now)
            alerts.update_streaks(conn, "s2", sn, raw)
            st = {r["key"]: int(r["n"]) for r in conn.execute("SELECT key, n FROM alert_streak WHERE server_id='s2'")}
            return {a["key"]: a for a in alerts.apply_rules(raw, sn, thr, st, active)}

        a1 = step(snap(now - 240, warn + 5))
        check("CPU 第一次超限只显示“观察中 1/2”", a1["cpu"]["lv"] == "info" and a1["cpu"].get("pending") == [1, 2]
              and "观察中" in a1["cpu"]["t"], a1.get("cpu"))
        again = step(snap(now - 240, warn + 5))
        check("同一快照重复判断不重复计数", again["cpu"].get("pending") == [1, 2], again.get("cpu"))
        a2 = step(snap(now - 120, warn + 5))
        check("连续第二次超限才告警", a2["cpu"]["lv"] in ("warn", "crit") and "pending" not in a2["cpu"], a2.get("cpu"))
        a3 = step(snap(now - 120, warn + 5, disk=99))
        check("磁盘超限立即告警（持续 1 次）", a3["disk:/"]["lv"] == "crit", a3.get("disk:/"))
        active = {"cpu": ("warn", "CPU 使用率高")}
        a4 = step(snap(now - 60, warn - 2), active)
        check("回落到阈值以下但在回差内：告警保持", "cpu" in a4 and a4["cpu"].get("held") and "恢复回差内" in a4["cpu"]["t"], a4)
        n_streak = conn.execute("SELECT COUNT(*) FROM alert_streak WHERE server_id='s2' AND key='cpu'").fetchone()[0]
        check("回落后连续计数清零", n_streak == 0, n_streak)
        a5 = step(snap(now, warn - 6), active)
        check("低于阈值减回差后恢复", "cpu" not in a5, a5)
        off = dict(thr, persist=dict(thr["persist"], enabled=False), hysteresis=dict(thr["hysteresis"], enabled=False))
        raw = alerts.evaluate(server, snap(now, warn + 1), off, now)
        eff = {a["key"]: a for a in alerts.apply_rules(raw, snap(now, warn + 1), off, {}, {})}
        check("关闭持续与回差：一次超限立即告警", eff["cpu"]["lv"] == "warn", eff.get("cpu"))
        conn.commit()
        # 表单不带新字段时保留原值；带了就校验
        saved = alerts.clean_alert_block({"cpu": [80, 90], "mem": [85, 95], "disk": [85, 95], "load": [1.5, 3],
                                          "swap": [50, 80], "offline_after": 2}, cur=acfg["defaults"])
        check("旧表单保存不丢持续与回差设置", saved.get("persist", {}).get("cpu") == 2 and saved.get("hysteresis", {}).get("enabled"),
              saved.get("persist"))
        try:
            alerts.clean_alert_block(dict(saved, persist={"enabled": True, "cpu": 0}), cur=acfg["defaults"])
            check("持续次数 0 被拒绝", False)
        except mdb.ValidationError:
            check("持续次数 0 被拒绝", True)
    finally:
        conn.close()


def t_notify_persist():
    """端到端：采集器跑两轮通知，第一轮不发 CPU 告警，第二轮才记录。"""
    conn = mdb.connect()
    try:
        acfg, _ = alerts.load_settings(conn)
        warn = float(alerts.thresholds_for(acfg, "calm1")["cpu"][0])
        now = int(time.time())
        conn.execute("DELETE FROM alert_state")
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now - 120, "calm1", json.dumps({"cpu_pct": warn + 3, "mem_pct": 10, "disk_pct": 20, "load1": 0.1, "cpus": 4})))
        conn.commit()
    finally:
        conn.close()
    alerts.run_notifications(now - 110)
    conn = mdb.connect()
    try:
        n1 = conn.execute("SELECT COUNT(*) FROM alert_state WHERE server_id='calm1' AND key='cpu'").fetchone()[0]
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now, "calm1", json.dumps({"cpu_pct": warn + 3, "mem_pct": 10, "disk_pct": 20, "load1": 0.1, "cpus": 4})))
        conn.commit()
    finally:
        conn.close()
    alerts.run_notifications(now + 5)
    conn = mdb.connect()
    try:
        n2 = conn.execute("SELECT COUNT(*) FROM alert_state WHERE server_id='calm1' AND key='cpu'").fetchone()[0]
    finally:
        conn.close()
    check("通知引擎：CPU 第一轮超限不告警、第二轮才告警", n1 == 0 and n2 == 1, (n1, n2))


def t_history():
    conn = mdb.connect()
    try:
        now = int(time.time())
        conn.execute("DELETE FROM snapshots WHERE server_id='s1'")
        for i in range(30 * 72):                        # 72 小时，每 120 秒一条
            ts = now - (30 * 72 - i) * 120
            cpu = 95.0 if i == 1000 else 10.0           # 一个尖峰
            m = {"cpu_pct": cpu, "mem_pct": 40.0, "disk_pct": 50.0, "load1": 0.5}
            conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,?,NULL,?)",
                         (ts, "s1", json.dumps(m), json.dumps(m)))
        conn.commit()
        rollup.ensure_schema(conn)
        rollup.build_hours(conn, now)
        conn.commit()
    finally:
        conn.close()
    h = webapp.get_history(72, "s1", None, 288).get("s1") or []
    peak = max((p.get("mx") or {}).get("cpu_pct") or 0 for p in h) if h else 0
    check("72 小时概览：按小时汇总，点数受控", 60 <= len(h) <= 80, len(h))
    check("汇总点保留尖峰峰值 95%", peak == 95.0, peak)
    avg = [p.get("cpu_pct") for p in h if (p.get("mx") or {}).get("cpu_pct") == 95.0]
    check("汇总点的平均值不被尖峰拉成峰值", avg and avg[0] < 20, avg)
    h24 = webapp.get_history(24, "s1", None, 288).get("s1") or []
    check("24 小时概览：5 分钟一个点", 250 <= len(h24) <= 300 and all(p["ts"] % 300 == 0 for p in h24), len(h24))
    conn = mdb.connect()
    try:
        tuning.save(conn, tuning.clean(tuning.load(conn), {"history_peak": False}))
        conn.commit()
    finally:
        conn.close()
    h_old = webapp.get_history(72, "s1", None, 288).get("s1") or []
    check("关闭“保留峰值”后退回旧的抽样方式", h_old and "mx" not in h_old[0] and len(h_old) <= 288, len(h_old))
    conn = mdb.connect()
    try:
        tuning.save(conn, tuning.clean(tuning.load(conn), {"history_peak": True}))
        conn.commit()
    finally:
        conn.close()


def t_forecast_anomaly():
    conn = mdb.connect()
    try:
        now = int(time.time())
        hour0 = now - now % 3600
        conn.execute("DELETE FROM rollups WHERE obj IN ('disk1','calm1')")
        for k in range(1, 24 * 6):                      # 6 天，磁盘每天涨 5 个百分点，当前约 90%
            ts = hour0 - k * 3600
            v = 90.0 - 5.0 * k / 24.0
            conn.execute("INSERT OR REPLACE INTO rollups(kind,obj,res,ts,n,ok,v) VALUES('s','disk1',3600,?,30,30,?)",
                         (ts, json.dumps({"disk_max": [v, v + 0.2], "disk_pct": [v, v + 0.2]})))
        for k, cpu in zip(range(1, 8), (8, 10, 9, 11, 10, 9, 10)):   # calm1 同一小时 CPU 平时 ~10%
            conn.execute("INSERT OR REPLACE INTO rollups(kind,obj,res,ts,n,ok,v) VALUES('s','calm1',3600,?,30,30,?)",
                         (hour0 - k * 86400, json.dumps({"cpu_pct": [cpu, cpu + 3], "mem_pct": [30, 31]})))
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now, "disk1", json.dumps({"disk_pct": 90.0, "disks": [{"mount": "/", "pct": 90.0}], "cpu_pct": 5, "mem_pct": 20})))
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now + 1, "calm1", json.dumps({"disk_pct": 20, "cpu_pct": 55.0, "mem_pct": 31})))
        conn.commit()
        fit = aiops.linear_fit([(0, 1), (1, 3), (2, 5)])
        check("线性拟合", fit and abs(fit[0] - 1) < 1e-9 and abs(fit[1] - 2) < 1e-9, fit)
        servers = {s["id"]: s for s in mdb.list_servers(conn)}
        latest = {}
        for sid in ("disk1", "calm1"):
            r = conn.execute("SELECT ts, ok, data FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
            latest[sid] = {"ts": r["ts"], "ok": r["ok"], "data": json.loads(r["data"])}
        fc = aiops._detect_forecast(conn, now, servers, latest, {"enabled": True, "days": 7})
        check("磁盘写满预测：每天涨 5 点、当前 90% → 约 2 天", len(fc) == 1 and fc[0]["kind"] == "forecast"
              and "2.0 天" in fc[0]["title"], [f.get("title") for f in fc])
        check("预测关闭时不产出", aiops._detect_forecast(conn, now, servers, latest, {"enabled": False, "days": 7}) == [])
        check("预测天数小于剩余天数时不提醒", aiops._detect_forecast(conn, now, servers, latest, {"enabled": True, "days": 1}) == [])
        an = aiops._detect_anomaly(conn, now, servers, latest, {"enabled": True, "sigma": 3.0, "min_delta": 15})
        check("低负载区间的异常升高被发现（10% → 55%）", len(an) == 1 and an[0]["target"] == "calm1|cpu_pct",
              [(f.get("target"), f.get("title")) for f in an])
        an2 = aiops._detect_anomaly(conn, now, servers, latest, {"enabled": True, "sigma": 3.0, "min_delta": 50})
        check("最小幅度未达到时不报", an2 == [], an2)
        found = aiops.scan(conn, now)
        kinds = {f["kind"] for f in found}
        check("巡检包含容量预测与偏离基线", {"forecast", "anomaly"} <= kinds, kinds)
        tuning.save(conn, tuning.clean(tuning.load(conn), {"forecast": {"enabled": False}, "anomaly": {"enabled": False}}))
        conn.commit()
        kinds2 = {f["kind"] for f in aiops.scan(conn, now + 60) if f.get("status", "open") == "open"}
        check("关闭开关后巡检不再产出这两类", not ({"forecast", "anomaly"} & kinds2), kinds2)
        tuning.save(conn, tuning.clean(tuning.load(conn), {"forecast": {"enabled": True}, "anomaly": {"enabled": True}}))
        conn.commit()
    finally:
        conn.close()


def t_http():
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever)
    th.daemon = True
    th.start()
    try:
        anon = Client(port)
        st, raw = anon.req("GET", "/api/session")
        check("未登录时会话接口正常", st == 200 and data(raw).get("auth") is False, (st, raw[:200]))
        adm, vw = Client(port), Client(port)
        adm.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        vw.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        st, raw = adm.req("GET", "/api/session")
        ses = data(raw)
        check("会话下发采集周期与流式开关", ses.get("collect_interval") == 120 and ses.get("ai_stream") is True, ses.get("collect_interval"))
        st, raw = adm.req("GET", "/api/admin/tuning")
        check("管理员读取运行与智能设置", st == 200 and data(raw).get("collect_interval") == 120, (st, raw[:200]))
        st, _ = vw.req("GET", "/api/admin/tuning")
        check("只读账号不能读取", st == 403, st)
        st, _ = vw.req("POST", "/api/admin/tuning", {"collect_interval": 60})
        check("只读账号不能修改", st == 403, st)
        st, raw = adm.req("POST", "/api/admin/tuning", {"collect_interval": 45})
        check("非法采集周期返回 400", st == 400, (st, raw[:200]))
        st, raw = adm.req("POST", "/api/admin/tuning", {"collect_interval": 300, "ai_investigate": {"enabled": True}})
        out = data(raw)
        check("保存成功并返回新设置", st == 200 and out.get("tuning", {}).get("collect_interval") == 300
              and out["tuning"]["ai_investigate"]["enabled"], (st, raw[:300]))
        conn = mdb.connect()
        try:
            n = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='tuning_save'").fetchone()[0]
        finally:
            conn.close()
        check("保存写入操作日志", n >= 1, n)
        st, raw = adm.req("GET", "/api/session")
        check("会话里的采集周期随之更新", data(raw).get("collect_interval") == 300, raw[:200])
        st, raw = adm.req("GET", "/api/latest")
        check("概览接口正常", st == 200 and "calm1" in data(raw) and "alerts" in data(raw)["calm1"], (st, raw[:300]))
        adm.req("POST", "/api/admin/tuning", {"collect_interval": 120, "ai_investigate": {"enabled": False}})
    finally:
        server.shutdown()
        server.server_close()


def t_stream():
    """AI 流式：SSE 拼接正文与工具调用、过程中回调、服务商拒绝流式时自动退回整段返回。"""
    import ai
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
            seen.append(body)
            mode = self.path.split("/")[1]
            if mode == "reject" and body.get("stream"):
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"message":"stream not supported"}}')
                return
            if body.get("stream") and mode == "sse":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                chunks = [{"choices": [{"delta": {"content": "磁盘"}}]},
                          {"choices": [{"delta": {"content": "使用率正常"}}]},
                          {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "get_overview", "arguments": "{\"a\""}}]}}]},
                          {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": ":1}"}}]}, "finish_reason": "tool_calls"}]},
                          {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}}]
                for c in chunks:
                    self.wfile.write(("data: " + json.dumps(c, ensure_ascii=False) + "\n\n").encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(0.2)
                self.wfile.write(b"data: [DONE]\n\n")
                return
            out = json.dumps({"choices": [{"message": {"role": "assistant", "content": "整段回答"}, "finish_reason": "stop"}],
                              "usage": {"total_tokens": 5}}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = HTTPServer(("127.0.0.1", 0), H)
    th = threading.Thread(target=srv.serve_forever)
    th.daemon = True
    th.start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    try:
        parts = []
        msg, usage = ai.chat_completion({"base_url": base + "/sse", "model": "m", "timeout": 20},
                                        [{"role": "user", "content": "hi"}], None, parts.append)
        check("流式：正文拼接完整", msg["content"] == "磁盘使用率正常", msg)
        check("流式：生成过程中回调了部分正文", parts and parts[0] == "磁盘" and parts[-1] == "磁盘使用率正常", parts)
        tc = (msg.get("tool_calls") or [{}])[0]
        check("流式：工具调用参数分片拼接", tc.get("id") == "c1" and tc["function"]["name"] == "get_overview"
              and json.loads(tc["function"]["arguments"]) == {"a": 1} and msg["_finish"] == "tool_calls", msg)
        check("流式：用量统计", usage.get("total_tokens") == 10 and seen[-1].get("stream") is True, usage)
        msg, _ = ai.chat_completion({"base_url": base + "/reject", "model": "m", "timeout": 20},
                                    [{"role": "user", "content": "hi"}], None, parts.append)
        check("服务商拒绝流式时自动改为整段返回", msg["content"] == "整段回答" and seen[-2].get("stream") is True
              and seen[-1].get("stream") is False, [x.get("stream") for x in seen[-2:]])
        msg, _ = ai.chat_completion({"base_url": base + "/plain", "model": "m", "timeout": 20},
                                    [{"role": "user", "content": "hi"}], None, parts.append)
        check("服务商忽略 stream 参数时照常解析", msg["content"] == "整段回答", msg)
        msg, _ = ai.chat_completion({"base_url": base + "/sse", "model": "m", "timeout": 20}, [{"role": "user", "content": "hi"}])
        check("不传回调时不请求流式", seen[-1].get("stream") is False and msg["content"] == "整段回答", seen[-1].get("stream"))
        ai._running["chatX"] = {"stop": False}
        ai._set_partial("chatX", "正在生成")
        check("生成中的正文可供页面轮询读取", ai._partial("chatX") == "正在生成")
        ai._running.pop("chatX", None)
    finally:
        srv.shutdown()
        srv.server_close()


def t_latest_cache():
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever)
    th.daemon = True
    th.start()
    import http.client
    try:
        adm = Client(port)
        adm.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})

        def get(etag=None):
            h = {"X-Requested-With": "monitor", "Cookie": adm.cookie}
            if etag:
                h["If-None-Match"] = etag
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            c.request("GET", "/api/latest", None, h)
            r = c.getresponse()
            body = r.read()
            hd = {k.lower(): v for k, v in r.getheaders()}
            c.close()
            return r.status, hd, body

        st, hd, body = get()
        etag = hd.get("etag")
        check("概览接口返回 ETag，可被浏览器重新验证", st == 200 and etag and "no-store" not in hd.get("cache-control", ""), hd)
        st2, hd2, body2 = get(etag)
        check("数据未变化时返回 304 且不带正文", st2 == 304 and body2 == b"", (st2, len(body2)))
        adm.req("POST", "/api/admin/tuning", {"collect_interval": 120})       # 任何修改都清空缓存
        conn = mdb.connect()
        try:
            conn.execute("UPDATE servers SET name='改名后' WHERE id='s1'")
            conn.commit()
        finally:
            conn.close()
        webapp.latest_cache_clear()
        st3, hd3, body3 = get(etag)
        check("数据变化后返回新内容和新 ETag", st3 == 200 and hd3.get("etag") != etag and "改名后" in body3.decode("utf-8"), st3)
        adm.req("POST", "/api/admin/tuning", {"api_cache": False})
        st4, hd4, _ = get()
        check("关闭缓存开关后不再带 ETag", st4 == 200 and not hd4.get("etag"), hd4)
        adm.req("POST", "/api/admin/tuning", {"api_cache": True})
    finally:
        server.shutdown()
        server.server_close()


def t_ssh_reuse():
    srv = {"port": 22, "user": "root", "host": "10.0.0.1"}
    a = mdb.ssh_cmd(srv, "true", reuse=300)
    check("SSH 复用：密钥登录带 ControlMaster / ControlPersist", "ControlMaster=auto" in a and "ControlPersist=300" in a
          and any(x.startswith("ControlPath=") and x.endswith("%C") for x in a), a)
    check("SSH 复用：关闭时不带", not any("ControlMaster" in x for x in mdb.ssh_cmd(srv, "true")))
    check("SSH 复用：跳板机与密码登录不复用", not any("ControlMaster" in x for x in mdb.ssh_cmd(dict(srv, jump="u@j"), "true", reuse=300))
          and not any("ControlMaster" in x for x in mdb.ssh_cmd(srv, "true", use_key=False, reuse=300)))
    st = os.stat(mdb.SSH_CTL_DIR)
    check("控制连接目录权限 0700", st.st_mode & 0o777 == 0o700, oct(st.st_mode))


def main():
    try:
        seed()
        t_tuning()
        t_cpu()
        t_rules()
        t_notify_persist()
        t_history()
        t_forecast_anomaly()
        t_http()
        t_stream()
        t_latest_cache()
        t_ssh_reuse()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
