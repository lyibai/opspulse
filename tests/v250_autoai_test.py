#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.50 AI 原生：定时自动巡检（间隔、多进程只跑一次、严重发现通知、交给 AI 只读分析）、告警自动 AI 调查
（只读工具、结论回写与通知、每天上限、同一告警一小时内不重复、运行账号失效时跳过）、通知合并窗口
（等待合并、严重立即发送、窗口内恢复的告警抵消）、接口与权限。
Run: python3 -W ignore tests/v250_autoai_test.py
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
WORK = tempfile.mkdtemp(prefix="v250_autoai_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "51" * 32,
                   "MONITOR_SSH_CTL": os.path.join(WORK, "cm")})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import ai  # noqa: E402
import aiops  # noqa: E402
import alerts  # noqa: E402
import autoai  # noqa: E402
import tuning  # noqa: E402
import webapp  # noqa: E402

R = []
SENT = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def capture(ncfg, title, lines, stamp, only=None, attachments=None):
    SENT.append({"title": title, "lines": list(lines)})
    return [{"channel": "test", "ok": True, "message": ""}]


alerts.send = capture


class FakeModel(object):
    def __init__(self):
        self.queue, self.seen = [], []

    def __call__(self, profile, msgs, tools, on_delta=None):
        self.seen.append({"tools": sorted((t.get("function") or {}).get("name") for t in tools or []), "msgs": msgs})
        step = self.queue.pop(0) if self.queue else {"content": "结论：磁盘被日志写满。\n依据：/var/log 占 40G\n建议：配置日志轮转"}
        if on_delta and step.get("content"):
            on_delta(step["content"][:4])
        return {"content": step.get("content", "")}, {"total_tokens": 3}


MODEL = FakeModel()
ai.chat_completion = MODEL


def seed():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for user, role in (("admin", "admin"), ("viewer", "viewer"), ("admin2", "admin")):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", (user, mdb.hash_password("Passw0rd!x"), role, now))
    conn.execute("DELETE FROM servers")
    for sid, name in (("web1", "Web 一号"), ("db1", "DB 一号")):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,notify) VALUES(?,?,'local','',22,'root',1,1)",
                     (sid, name))
    ncfg = alerts.clean_notify(alerts.DEFAULT_NOTIFY, {
        "enabled": True, "levels": ["crit", "warn"], "repeat_minutes": 0, "recovery": True,
        "email": {"enabled": True, "host": "smtp.invalid", "to": ["ops@example.com"], "sender": "m@example.com"},
        "webhook": {"enabled": False}, "escalation": {"enabled": False}})
    mdb.set_meta(conn, "notify_settings", json.dumps(ncfg))
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "viewer": False, "profiles": [
        {"id": "aaaa0001", "kind": "custom", "name": "主", "base_url": "https://model.example", "model": "m1", "api_key": ""}],
        "active": "aaaa0001"}))
    mdb.set_meta(conn, "last_cycle", str(now))
    conn.commit()
    conn.close()


def set_tuning(**kw):
    conn = mdb.connect()
    try:
        cfg = tuning.load(conn)
        for k, v in kw.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
        tuning.save(conn, cfg)
        conn.commit()
    finally:
        conn.close()


def wait_idle(chat_id, owner="admin", secs=20):
    for _ in range(secs * 20):
        conn = mdb.connect()
        try:
            c = ai.get_chat(conn, chat_id, owner)
        finally:
            conn.close()
        if c and c["status"] in ("idle", "error", "waiting") and chat_id not in ai._running:
            return c
        time.sleep(0.05)
    return None


def t_notify_group():
    SENT[:] = []
    now = int(time.time())
    _, ncfg = alerts.load_settings(mdb.connect())
    grp = {"enabled": True, "minutes": 2, "crit_now": True}
    servers = {"web1": {"name": "Web 一号", "tenant_id": 0}, "db1": {"name": "DB 一号", "tenant_id": 0}}
    alerts.group_events([("fire", "web1", {"key": "mem", "lv": "warn", "t": "内存 91%"})], servers, now, grp, ncfg)
    check("合并窗口内的警告先排队不发送", not SENT, SENT)
    alerts.flush_notify_queue(now + 60, grp, ncfg)
    check("未到窗口时间不发送", not SENT, SENT)
    alerts.group_events([("fire", "db1", {"key": "disk:/", "lv": "warn", "t": "磁盘 88%"})], servers, now + 60, grp, ncfg)
    alerts.flush_notify_queue(now + 121, grp, ncfg)
    check("到期后合并为一条通知", len(SENT) == 1 and "2 条告警" in SENT[0]["title"] and len(SENT[0]["lines"]) == 2, SENT)
    SENT[:] = []
    alerts.group_events([("fire", "web1", {"key": "cpu", "lv": "warn", "t": "CPU 90%"})], servers, now + 200, grp, ncfg)
    alerts.group_events([("resolve", "web1", {"key": "cpu", "lv": "ok", "t": "CPU 90%", "since": now + 200})],
                        servers, now + 260, grp, ncfg)
    alerts.group_events([("fire", "db1", {"key": "load", "lv": "warn", "t": "负载高"})], servers, now + 261, grp, ncfg)
    alerts.flush_notify_queue(now + 330, grp, ncfg)
    check("窗口内触发又恢复的告警互相抵消，只发其余告警", len(SENT) == 1 and len([x for x in SENT[0]["lines"] if "CPU" in x]) == 0
          and any("合并窗口内已恢复" in x for x in SENT[0]["lines"]) and any("负载高" in x for x in SENT[0]["lines"]), SENT)
    SENT[:] = []
    alerts.group_events([("fire", "web1", {"key": "mem", "lv": "warn", "t": "内存 92%"})], servers, now + 400, grp, ncfg)
    alerts.group_events([("fire", "db1", {"key": "offline", "lv": "crit", "t": "采集失败"})], servers, now + 410, grp, ncfg)
    check("严重告警立即发送，并带上排队中的告警", len(SENT) == 1 and len(SENT[0]["lines"]) == 2 and "严重" in SENT[0]["title"], SENT)
    SENT[:] = []
    alerts.group_events([("fire", "db1", {"key": "offline", "lv": "crit", "t": "采集失败"})], servers, now + 500,
                        dict(grp, crit_now=False), ncfg)
    check("关闭“严重立即发送”后严重告警也等待合并", not SENT, SENT)
    check("关闭合并后补发队列中剩余通知", len(alerts.flush_notify_queue(now + 501, {"enabled": False}, ncfg)) == 1 and len(SENT) == 1, SENT)
    conn = mdb.connect()
    try:
        left = conn.execute("SELECT COUNT(*) FROM notify_queue").fetchone()[0]
    finally:
        conn.close()
    check("发送后队列清空", left == 0, left)
    # 端到端：开启合并后，通知引擎把告警放进队列
    SENT[:] = []
    set_tuning(notify_group={"enabled": True, "minutes": 5, "crit_now": True})
    conn = mdb.connect()
    try:
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,1,?,NULL)",
                     (now, "web1", json.dumps({"cpu_pct": 5, "mem_pct": 10, "disk_pct": 87, "disks": [{"mount": "/", "pct": 87}],
                                               "load1": 0.1, "cpus": 2})))
        conn.commit()
    finally:
        conn.close()
    alerts.run_notifications(now)
    conn = mdb.connect()
    try:
        q = conn.execute("SELECT COUNT(*) FROM notify_queue").fetchone()[0]
    finally:
        conn.close()
    check("通知引擎：警告进入合并队列而不是立即发送", q == 1 and not SENT, (q, SENT))
    autoai.tick(now + 301)
    check("Web 服务每分钟任务补发到期的合并通知", len(SENT) == 1 and "磁盘" in "".join(SENT[0]["lines"]), SENT)
    set_tuning(notify_group={"enabled": False})


def t_aiops_auto():
    SENT[:] = []
    conn = mdb.connect()
    now = int(time.time())
    try:
        aiops.ensure_schema(conn)
        conn.execute("DELETE FROM alert_state")
        conn.execute("DELETE FROM meta WHERE k='aiops_auto_last'")
        conn.execute("DELETE FROM aiops_findings")
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES('db1','disk:/','crit','磁盘满',?,0)",
                     (now - 3600,))
        mdb.set_meta(conn, "last_cycle", str(now - 3600))           # 采集器停止 → 严重发现
        conn.commit()
    finally:
        conn.close()
    set_tuning(aiops_auto={"enabled": True, "minutes": 15, "notify": True, "ai_handle": False}, run_as="admin")
    r = autoai.tick(now)
    a = r.get("aiops") or {}
    check("自动巡检按开关执行", a.get("findings", 0) >= 1 and a.get("new", 0) >= 1, r)
    check("新出现的严重发现发送通知", a.get("notified", 0) >= 1 and SENT and "自动巡检" in SENT[0]["title"], SENT)
    r2 = autoai.tick(now + 60)
    check("未到间隔不重复巡检", r2.get("aiops") is None, r2)
    conn = mdb.connect()
    try:
        ok_once = autoai._claim(conn, "test_job", now, 60)
        again = autoai._claim(conn, "test_job", now, 60)
    finally:
        conn.close()
    check("多进程只有一个能领取同一轮任务", ok_once and not again)
    SENT[:] = []
    r3 = autoai.tick(now + 15 * 60)
    check("到间隔再次巡检，已存在的发现不重复通知", (r3.get("aiops") or {}).get("new") == 0 and not SENT, (r3, SENT))
    set_tuning(aiops_auto={"enabled": False})
    check("关闭后不再巡检", autoai.tick(now + 40 * 60).get("aiops") is None)
    # 交给 AI 分析（只读）
    conn = mdb.connect()
    try:
        conn.execute("DELETE FROM aiops_findings")
        conn.commit()
    finally:
        conn.close()
    set_tuning(aiops_auto={"enabled": True, "minutes": 5, "notify": False, "ai_handle": True})
    MODEL.seen[:] = []
    MODEL.queue = [{"content": "已核实：磁盘满，建议清理日志。"}]
    r4 = autoai.tick(now + 50 * 60)
    cid = (r4.get("aiops") or {}).get("ai_chat")
    check("新发现交给 AI 分析", bool(cid), r4)
    c = wait_idle(cid) if cid else None
    tools = MODEL.seen[0]["tools"] if MODEL.seen else []
    check("自动分析只提供只读工具（不含任何配置修改工具）", c and c["status"] == "idle" and tools
          and not (set(tools) & set(ai.CONFIG_NAMES)) and not (set(tools) & (set(ai.DEVICE_NAMES) - {"db_locks"})), tools)     # 2.51：只读锁链例外
    set_tuning(aiops_auto={"enabled": False, "ai_handle": False})


def t_investigate():
    SENT[:] = []
    now = int(time.time())
    set_tuning(ai_investigate={"enabled": True, "levels": ["crit"], "daily_limit": 2}, run_as="admin")
    conn = mdb.connect()
    try:
        conn.execute("DELETE FROM meta WHERE k IN ('ai_investigate_seen','ai_investigate_day','ai_investigate_lock')")
        conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     (now - 600, "web1", "cpu", "crit", "fire", "旧告警"))
        conn.commit()
    finally:
        conn.close()
    r = autoai.tick(now)
    check("首次开启不回放历史告警", (r.get("investigate") or {}).get("started") == 0, r)

    def fire(ts, sid, key, lv="crit", msg="磁盘使用率 97%"):
        conn = mdb.connect()
        try:
            conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                         (ts, sid, key, lv, "fire", msg))
            conn.commit()
        finally:
            conn.close()

    fire(now + 10, "web1", "disk:/")
    fire(now + 11, "db1", "mem", "warn", "内存 90%")
    MODEL.seen[:] = []
    r = autoai.tick(now + 60)
    inv = r.get("investigate") or {}
    check("新的严重告警自动开始调查，警告级别按设置不调查", inv.get("started") == 1, r)
    conn = mdb.connect()
    try:
        row = dict(conn.execute("SELECT * FROM ai_investigations ORDER BY id DESC LIMIT 1").fetchone())
    finally:
        conn.close()
    c = wait_idle(row["chat_id"])
    tools = MODEL.seen[0]["tools"] if MODEL.seen else []
    check("调查对话只能用只读工具（不含任何配置修改工具）", tools and not (set(tools) & set(ai.CONFIG_NAMES)), tools)
    acts = []
    conn = mdb.connect()
    try:
        acts = [dict(x) for x in conn.execute("SELECT * FROM ai_actions WHERE chat_id=?", (row["chat_id"],))]
    finally:
        conn.close()
    check("调查过程没有产生待执行的修改", not acts, acts)
    prompt = MODEL.seen[0]["msgs"][-1]["content"] if MODEL.seen else ""
    check("调查提示包含服务器名与告警内容", "Web 一号" in prompt and "磁盘使用率 97%" in prompt, prompt[:200])
    SENT[:] = []
    r = autoai.tick(now + 120)
    conn = mdb.connect()
    try:
        row = dict(conn.execute("SELECT * FROM ai_investigations WHERE id=?", (row["id"],)).fetchone())
    finally:
        conn.close()
    check("调查结束后结论写回记录", row["status"] == "done" and "日志" in row["summary"], row)
    check("调查结论作为通知发出", SENT and "AI 调查" in SENT[0]["title"] and any("日志" in x for x in SENT[0]["lines"]), SENT)
    fire(now + 130, "web1", "disk:/")
    r = autoai.tick(now + 180)
    check("同一告警一小时内不重复调查", (r.get("investigate") or {}).get("started") == 0, r)
    fire(now + 190, "db1", "offline", "crit", "采集失败")
    fire(now + 191, "web1", "offline", "crit", "采集失败")
    r = autoai.tick(now + 240)
    inv = r.get("investigate") or {}
    check("达到每天上限后停止调查并说明原因", inv.get("started") == 1 and "上限" in inv.get("skipped", ""), r)
    conn = mdb.connect()
    try:
        for x in conn.execute("SELECT chat_id FROM ai_investigations WHERE status='running'"):
            wait_idle(x["chat_id"])
        conn.execute("UPDATE users SET enabled=0 WHERE username='admin2'")
        conn.commit()
    finally:
        conn.close()
    set_tuning(ai_investigate={"daily_limit": 50}, run_as="admin2")
    fire(now + 300, "db1", "disk:/", "crit", "磁盘 99%")
    r = autoai.tick(now + 360)
    inv = r.get("investigate") or {}
    check("运行账号停用时跳过并记录原因", inv.get("started") == 0 and "停用" in inv.get("skipped", ""), r)
    conn = mdb.connect()
    try:
        n = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ai_investigate_skip'").fetchone()[0]
    finally:
        conn.close()
    check("跳过写入操作日志", n >= 1, n)
    set_tuning(ai_investigate={"enabled": False}, run_as="admin")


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
            return r.status, json.loads(raw.decode("utf-8") or "{}")
        finally:
            conn.close()


def t_http():
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever)
    th.daemon = True
    th.start()
    try:
        adm, vw = Client(port), Client(port)
        adm.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        vw.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        set_tuning(run_as="")
        st, out = adm.req("POST", "/api/admin/tuning", {"ai_investigate": {"enabled": True}})
        check("开启告警自动调查时记录运行账号为当前管理员", st == 200 and out["tuning"].get("run_as") == "admin", out)
        st, out = adm.req("POST", "/api/admin/tuning", {"run_as": "viewer"})
        check("运行账号不能由表单指定", st == 200 and out["tuning"].get("run_as") == "admin", out.get("tuning", {}).get("run_as"))
        st, out = adm.req("GET", "/api/aiops")
        check("智能运维页返回调查记录与自动巡检设置", st == 200 and isinstance(out.get("investigations"), list)
              and len(out["investigations"]) >= 2 and out.get("auto", {}).get("ai_investigate", {}).get("enabled"),
              (st, list(out)[:10]))
        check("调查记录带服务器名称", any(x.get("server_name") == "Web 一号" for x in out.get("investigations") or []))
        st, out = vw.req("GET", "/api/aiops")
        check("只读账号看不到运行设置", st == 200 and out.get("auto") is None, (st, out.get("auto")))
        adm.req("POST", "/api/admin/tuning", {"ai_investigate": {"enabled": False}})
    finally:
        server.shutdown()
        server.server_close()


def main():
    try:
        seed()
        t_notify_group()
        t_aiops_auto()
        t_investigate()
        t_http()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
