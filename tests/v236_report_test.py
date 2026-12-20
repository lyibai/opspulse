#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.36 自定义报表：定义校验、对象范围、组件数据、CSV / 打印页 / PDF 导出、邮件附件、计划发送与失败告警、HTTP 权限。
Run: python3 -W ignore tests/v236_report_test.py
"""
import csv
import email
import io
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v236_report_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "36" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import alerts  # noqa: E402
import aiops  # noqa: E402
import logstore  # noqa: E402
import pdfreport  # noqa: E402
import reportdefs  # noqa: E402
import reports  # noqa: E402
import slo  # noqa: E402
import webapp  # noqa: E402

R = []
NOW = int(time.time())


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
            raw, hdrs = r.read(), {k.lower(): v for k, v in r.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return r.status, raw, hdrs
        finally:
            conn.close()


def seed():
    mdb.init_db()
    conn = mdb.connect()
    now = NOW
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for user, role in (("admin", "admin"), ("viewer", "viewer")):
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", (user, mdb.hash_password("Passw0rd!x"), role, now))
    g1 = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at) "
                      "VALUES('生产',NULL,'',10,?,?)", (now, now)).lastrowid
    g2 = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at) "
                      "VALUES('数据库',?,'',20,?,?)", (g1, now, now)).lastrowid
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,note,notify,snmp,group_id) "
                 "VALUES('web1','Web 一号','ssh','10.0.0.11',22,'root',1,10,'',1,'',?)", (g2,))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,note,notify,snmp,group_id) "
                 "VALUES('sw1','核心交换机','snmp','10.0.0.2',161,'',1,20,'',1,'',?)", (g1,))
    for i, ok in enumerate((1, 1, 1, 0)):
        snap = json.dumps({"cpu_pct": 20 + i * 30, "mem_pct": 40 + i, "disk_max": 61 + i})
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data) VALUES(?,?,?,?)",
                     (now - 3600 * (i + 1), "web1", ok, snap if ok else None))
    sid = conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,sort,group_id,created_at,updated_at) "
                       "VALUES('官网','https://example.test/',1,1,21,7,'ok',10,?,?,?)", (g1, now, now)).lastrowid
    conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry) VALUES(?,?,?,?,?,?)",
                 (now - 600, sid, 1, 200, 120, now + 20 * 86400))
    conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry) VALUES(?,?,?,?,?,?)",
                 (now - 300, sid, 1, 200, 180, now + 20 * 86400))
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message) VALUES(?,?,?,?,?,?)",
                 (now - 3000, "web1", "cpu", "crit", "fire", "CPU 使用率 96%"))
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message) VALUES(?,?,?,?,?,?)",
                 (now - 5400, "web1", "cpu", "crit", "fire", "CPU 使用率 95%"))
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message) VALUES(?,?,?,?,?,?)",
                 (now - 2000, "web1", "cpu", "crit", "resolve", "已恢复"))
    conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?,?,?,?,0)",
                 ("web1", "cpu", "crit", "CPU 使用率 96%", now - 3600))
    slo.save(conn, {"kind": "s", "obj": "web1", "name": "Web 一号可用性", "objective": 99.9,
                    "window_days": 7, "enabled": 1, "note": ""})
    aiops.ensure_schema(conn)
    conn.execute("INSERT INTO aiops_findings(fp,kind,level,title,target,target_name,evidence,causes,actions,"
                 "confidence,first_seen,last_seen,seen_count,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 ("fp-1", "capacity", "crit", "磁盘使用率接近上限", "web1", "Web 一号", "[]", "[]", "[]",
                  0.8, now - 7200, now - 600, 3, "open"))
    mdb.set_meta(conn, "baseline:web1", json.dumps({"ok": True, "ts": now - 3600,
                                                    "summary": {"crit": 1, "warn": 2}}))
    conn.execute("INSERT INTO maintenance(target,start,end,reason,created_by,created_at) VALUES(?,?,?,?,?,?)",
                 ("web1", now - 7200, now - 3600, "系统升级", "admin", now - 8000))
    logstore.ingest(conn, [{"ts": now - 120, "source": "web1/app", "level": "error", "message": "连接超时"},
                           {"ts": now - 60, "source": "web1/app", "level": "info", "message": "启动完成"}], now=now)
    _, n = alerts.load_settings(conn)
    n2 = alerts.clean_notify(n, {"enabled": False, "email": {"enabled": False}, "webhook": {"enabled": False}})
    mdb.set_meta(conn, "notify_settings", json.dumps(n2))
    conn.commit()
    conn.close()
    return g1, g2, sid


def main():
    g1, g2, sid = seed()
    conn = mdb.connect()
    try:
        # ---------------- 定义校验
        def bad(name, payload, expect):
            try:
                reportdefs.clean(conn, payload)
                check(name, False, "没有报错")
            except mdb.ValidationError as e:
                check(name, expect in str(e), str(e))

        bad("报表名称必填", {"name": "  ", "components": ["summary"]}, "名称")
        bad("时间范围上限 365 天", {"name": "x", "days": 366, "components": ["summary"]}, "1–365")
        bad("时间范围下限 1 天", {"name": "x", "days": 0, "components": ["summary"]}, "1–365")
        bad("未知组件被拒绝", {"name": "x", "components": ["nope"]}, "未知报表组件")
        bad("组件不能为空", {"name": "x", "components": []}, "至少选择一个")
        bad("收件人邮箱格式校验", {"name": "x", "components": ["summary"], "recipients": ["not-an-email"]}, "邮箱")
        bad("附件格式不能为空", {"name": "x", "components": ["summary"], "formats": []}, "附件格式")
        bad("发送频率校验", {"name": "x", "components": ["summary"],
                            "schedule": {"freq": "hourly"}}, "发送频率")
        bad("每月日期限制 1–28", {"name": "x", "components": ["summary"],
                                  "schedule": {"freq": "monthly", "day": 29}}, "1–28")
        bad("分组必须存在", {"name": "x", "components": ["summary"], "groups": [9999]}, "分组不存在")

        d = reportdefs.save_def(conn, {"name": "每周运维报表", "enabled": 1, "days": 7, "groups": [],
                                       "components": ["summary", "servers", "sites", "alerts", "slo", "ai",
                                                      "security", "logs", "maintenance"],
                                       "recipients": ["ops@example.com", "ops@example.com"],
                                       "schedule": {"freq": "daily", "hour": 0, "weekday": 0, "day": 1},
                                       "formats": ["pdf", "csv"]}, None, "admin")
        check("保存报表并去重收件人", d["id"] and d["recipients"] == ["ops@example.com"], d)
        check("组件顺序按提交顺序保存", d["components"][:3] == ["summary", "servers", "sites"], d["components"])
        again = reportdefs.save_def(conn, {"name": "每周运维报表（改）", "days": 14}, d["id"], "admin")
        check("编辑保留 ID 并更新字段", again["id"] == d["id"] and again["days"] == 14
              and again["name"] == "每周运维报表（改）", again)
        reportdefs.save_def(conn, {"name": "每周运维报表", "enabled": 1, "days": 7,
                                   "components": d["components"], "formats": ["csv"]}, d["id"], "admin")
        check("列表返回已保存报表", len(reportdefs.list_defs(conn)) == 1, reportdefs.list_defs(conn))

        # ---------------- 对象范围
        d = reportdefs.get_def(conn, d["id"])
        sids, siteids = reportdefs._scope_ids(conn, [])
        check("不选分组时覆盖全部对象", sids == {s["id"] for s in mdb.list_servers(conn)} and siteids == {sid},
              (sids, siteids))
        sids2, siteids2 = reportdefs._scope_ids(conn, [g2])
        check("选择子分组只覆盖其下对象", sids2 == {"web1"} and siteids2 == set(), (sids2, siteids2))
        sids3, _ = reportdefs._scope_ids(conn, [g1])
        check("选择父分组包含子分组对象", sids3 == {"web1", "sw1"}, sids3)

        # ---------------- 组件数据
        rep = reportdefs.render(conn, d, NOW)
        ids = [s["id"] for s in rep["sections"]]
        check("组件全部生成且顺序一致", ids == d["components"], ids)
        check("报表标题含名称与周期", "每周运维报表" in rep["title"] and rep["days"] == 7, rep["title"])
        sec = {s["id"]: s for s in rep["sections"]}
        web = [r for r in sec["servers"]["rows"] if r[0] == "Web 一号"][0]
        check("服务器可用率按快照计算（3/4）", web[1] == "75.00%" and web[2] == "4", web)
        check("服务器峰值取统计周期内最大值", web[3] == "80%" and web[4] == "42%", web)
        check("概览整体可用率与服务器一致", ["整体可用率", "75.00%"] in sec["summary"]["rows"], sec["summary"]["rows"])
        site_row = sec["sites"]["rows"][0]
        check("网站可用率与证书剩余天数", site_row[2] == "100.00%" and site_row[3] == "150 ms"
              and site_row[4] == "20 天", site_row)
        alert_row = [r for r in sec["alerts"]["rows"] if r[0] == "Web 一号"][0]
        check("告警统计含次数、未确认与最长持续", alert_row[1] == "2" and alert_row[2] == "1"
              and alert_row[3] == "1.0 小时", alert_row)
        slo_row = [r for r in sec["slo"]["rows"] if r[0] == "Web 一号可用性"][0]
        check("SLO 组件给目标、可用率与状态", slo_row[2] == "99.900%" and slo_row[5], slo_row)
        check("AI 巡检组件列出严重发现", any(r[3] == "严重" and "磁盘" in r[2] for r in sec["ai"]["rows"]),
              sec["ai"]["rows"])
        check("AI 巡检组件带待处理统计", "待处理 1 项" in sec["ai"]["note"], sec["ai"]["note"])
        sec_row = [r for r in sec["security"]["rows"] if r[0] == "Web 一号"][0]
        check("安全基线组件读取最近一次结果", sec_row[1] == "1" and sec_row[2] == "2", sec_row)
        log_row = [r for r in sec["logs"]["rows"] if r[0] == "日志总量"][0]
        check("日志组件统计总量与来源", log_row[1] == "2 条" and "web1/app" in sec["logs"]["note"],
              (log_row, sec["logs"]["note"]))
        check("维护窗口组件列出窗口", any(r[0] == "Web 一号" and r[3] == "系统升级" for r in sec["maintenance"]["rows"]),
              sec["maintenance"]["rows"])
        check("报表记录对象范围数量", rep["scope"]["servers"] == len(mdb.list_servers(conn, enabled_only=True))
              and rep["scope"]["sites"] == 1, rep["scope"])

        # 同一份数据口径：与内置周报一致
        _, _, weekly = reports.build(NOW, 7)
        wk = [x for x in weekly["servers"] if x["id"] == "web1"][0]
        check("可用率与内置周报同一口径", round(wk["availability"], 2) == 75.0
              and wk["checks"] == 4 and round(wk["cpu_max"], 0) == 80.0, wk)
        check("网站可用率与内置周报同一口径", weekly["sites"][0]["availability"] == 100.0, weekly["sites"])

        # ---------------- 导出
        blob = reportdefs.csv_bytes(rep)
        check("CSV 带 BOM 便于 Excel 打开", blob.startswith(b"\xef\xbb\xbf"), blob[:6])
        text = blob.decode("utf-8-sig")
        check("CSV 含标题、分段与列头", "### 服务器可用率" in text and "名称,可用率,检查数" in text, text[:200])
        parsed = list(csv.reader(io.StringIO(text)))
        head = [i for i, r in enumerate(parsed) if r and r[0] == "名称"][0]
        block = []
        for r in parsed[head + 1:]:
            if not r or r[0].startswith("###") or r[0] == "说明":
                break
            block.append(r)
        check("CSV 每个分段内字段数一致", block and all(len(r) == 7 for r in block), [len(r) for r in block])

        evil = reportdefs.save_def(conn, {"name": "<img src=x onerror=alert(1)>", "days": 7,
                                          "components": ["summary"], "formats": ["csv"]}, None, "admin")
        html = reportdefs.html_bytes(reportdefs.render(conn, evil, NOW)).decode("utf-8")
        check("打印页是 A4 版式并说明不是服务端 PDF", "@page { size: A4" in html and "另存为 PDF" in html, html[:200])
        check("打印页转义 HTML 特殊字符", "<img src=x" not in html and "&lt;img src=x" in html, "")
        check("打印页包含组件表格", "<table>" in html and "统计周期" in html, "")
        reportdefs.delete_def(conn, evil["id"])

        atts = reportdefs.attachments_of({"formats": ["csv"]}, rep)
        check("附件生成 CSV", len(atts) == 1 and atts[0][1] == "text/csv" and atts[0][2][:3] == b"\xef\xbb\xbf", atts[0][:2])
        status = pdfreport.status()
        if status["available"]:
            blob_pdf = pdfreport.render(rep)
            check("PDF 生成成功且是合法文件头", blob_pdf[:5] == b"%PDF-" and b"/Page" in blob_pdf
                  and len(blob_pdf) > 2000, (len(blob_pdf), blob_pdf[:8]))
            atts2 = reportdefs.attachments_of({"formats": ["pdf", "csv"]}, rep)
            check("报表同时导出两个附件", len(atts2) == 2 and {a[1] for a in atts2} == {"application/pdf", "text/csv"},
                  [a[:2] for a in atts2])
            check("PDF 状态里说明字体来源", bool(status["font"]), status)
        else:
            try:
                pdfreport.render(rep)
                check("缺少 reportlab 时明确报错", False, "没有报错")
            except pdfreport.PdfUnavailable as e:
                check("缺少 reportlab 时明确报错", "reportlab" in str(e), str(e))

        # ---------------- 邮件附件
        sent_msgs = []

        class FakeSMTP(object):
            def __init__(self, *a, **k):
                pass

            def login(self, *a, **k):
                pass

            def sendmail(self, frm, to, msg):
                sent_msgs.append(msg)

            def quit(self):
                pass

        import smtplib
        orig_smtp = smtplib.SMTP_SSL
        smtplib.SMTP_SSL = FakeSMTP
        try:
            alerts.send_email({"host": "smtp.test", "port": 465, "security": "ssl", "username": "ops",
                               "password": "x", "sender": "ops@test", "to": ["a@test"]},
                              "报表", "正文", attachments=[("report.csv", "text/csv", b"a,b\r\n1,2\r\n")])
        finally:
            smtplib.SMTP_SSL = orig_smtp
        msg = email.message_from_string(sent_msgs[0]) if sent_msgs else None
        names = [p.get_filename() for p in (msg.walk() if msg else []) if p.get_filename()]
        check("邮件带附件且正文保留", bool(msg) and "report.csv" in names and msg.is_multipart(), names)

        # ---------------- 计划发送
        orig_send = alerts.send
        calls = []

        def fake_send(ncfg, title, lines, stamp, only=None, attachments=None):
            calls.append({"title": title, "to": (ncfg.get("email") or {}).get("to"), "lines": lines,
                          "attachments": attachments})
            return [{"channel": "email", "ok": True, "message": "发送成功"}]

        def fake_fail(ncfg, title, lines, stamp, only=None, attachments=None):
            calls.append({"title": title})
            raise RuntimeError("SMTP 连接超时")

        try:
            alerts.send = fake_send
            reportdefs.save_def(conn, {"name": d["name"], "enabled": 0}, d["id"], "admin")   # 只验证下面这份
            d2 = reportdefs.save_def(conn, {"name": "每日晨报", "enabled": 1, "days": 1,
                                            "components": ["summary"], "recipients": ["ops@example.com"],
                                            "schedule": {"freq": "daily", "hour": 0},
                                            "formats": ["csv"]}, None, "admin")
            check("停用的报表不会到点触发", not reportdefs.is_due(dict(d2, enabled=False), NOW))
            check("每天到点后 is_due 为真", reportdefs.is_due(d2, NOW))
            check("每日计划时间是当天已过去的时间点", reportdefs.scheduled_ts(d2["schedule"], NOW) <= NOW,
                  reportdefs.scheduled_ts(d2["schedule"], NOW))
            check("周期键按频率区分",
                  len(reportdefs.period_key("daily", NOW)) == 10
                  and "-W" in reportdefs.period_key("weekly", NOW)
                  and len(reportdefs.period_key("monthly", NOW)) == 7,
                  (reportdefs.period_key("daily", NOW), reportdefs.period_key("weekly", NOW)))
            out = reportdefs.run_due(NOW)
            check("到点发送一次并带附件", len(out) == 1 and out[0]["ok"] and calls
                  and calls[0]["to"] == ["ops@example.com"] and calls[0]["attachments"], (out, calls))
            check("通知标题带报表名", "每日晨报" in calls[0]["title"], calls[0]["title"])
            before = len(calls)
            reportdefs.run_due(NOW + 60)
            check("同一周期不会重复发送", len(calls) == before, len(calls) - before)
            nd = reportdefs.get_def(conn, d2["id"])
            check("发送成功后记录最近状态", nd["last_status"] == "sent" and nd["last_run"], nd)
            nd["schedule"] = {"freq": "daily", "hour": 0, "weekday": 0, "day": 1}
            alerts.send = fake_fail
            conn.execute("UPDATE report_defs SET last_period='' WHERE id=?", (d2["id"],))
            conn.commit()
            out2 = reportdefs.run_due(NOW + 120)
            nd = reportdefs.get_def(conn, d2["id"])
            check("发送失败不抛异常但记录失败原因", out2 and not out2[0]["ok"] and nd["last_status"] == "failed"
                  and "SMTP" in nd["last_error"], (out2, nd["last_status"], nd["last_error"]))
            acts = [r["action"] for r in conn.execute("SELECT action FROM audit_log ORDER BY id").fetchall()]
            check("成功与失败都写审计", "report_run" in acts and "report_failed" in acts, acts[-5:])
        finally:
            alerts.send = orig_send
            reportdefs.delete_def(conn, d2["id"])

        # ---------------- HTTP
        webapp.SECRET = "v236-report-secret"
        server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        anonymous, admin, viewer = Client(port), Client(port), Client(port)
        try:
            st, _, _ = anonymous.req("GET", "/api/admin/reports")
            check("未登录访问报表接口返回 401", st == 401, st)
            for c, user in ((admin, "admin"), (viewer, "viewer")):
                c.req("POST", "/api/login", {"username": user, "password": "Passw0rd!x"})
            st, _, _ = viewer.req("GET", "/api/admin/reports")
            check("只读账号不能查看报表定义", st == 403, st)
            st, raw, _ = admin.req("GET", "/api/admin/reports")
            body = data(raw)
            check("管理员可读取报表列表与目录", st == 200 and body.get("components") and body.get("defs") is not None
                  and "pdf" in body, (st, raw[:200]))
            check("接口返回分组与频率字典", body.get("groups") and body.get("freqs", {}).get("daily"), body.get("freqs"))
            rid = body["defs"][0]["id"]
            st, raw, _ = admin.req("POST", "/api/admin/reports/save",
                                   {"name": "", "components": ["summary"]})
            check("保存非法定义返回 400", st == 400 and "名称" in data(raw).get("error", ""), (st, raw[:150]))
            st, raw, _ = admin.req("GET", "/api/admin/reports/%d/preview" % rid)
            check("预览接口返回组件数据", st == 200 and data(raw).get("report", {}).get("sections"), (st, raw[:150]))
            st, raw, hdrs = admin.req("GET", "/api/admin/reports/%d/export?format=csv" % rid)
            check("导出 CSV 带下载头", st == 200 and hdrs.get("content-type", "").startswith("text/csv")
                  and "attachment" in hdrs.get("content-disposition", "") and raw.startswith(b"\xef\xbb\xbf"),
                  (st, hdrs.get("content-type")))
            st, raw, hdrs = admin.req("GET", "/api/admin/reports/%d/export?format=html" % rid)
            check("打印页以内联方式打开", st == 200 and "inline" in hdrs.get("content-disposition", "")
                  and b"@page" in raw, (st, hdrs.get("content-disposition")))
            st, raw, hdrs = admin.req("GET", "/api/admin/reports/%d/export?format=pdf" % rid)
            if pdfreport.status()["available"]:
                check("导出 PDF 返回 application/pdf", st == 200 and hdrs.get("content-type") == "application/pdf"
                      and raw[:5] == b"%PDF-", (st, raw[:8]))
            else:
                check("PDF 依赖缺失时返回 503 并说明原因", st == 503 and "reportlab" in data(raw).get("error", ""),
                      (st, raw[:200]))
            st, raw, _ = admin.req("GET", "/api/admin/reports/%d/export?format=xlsx" % rid)
            check("不支持的导出格式返回 400", st == 400, st)
            st, raw, _ = admin.req("GET", "/api/admin/reports/9999/preview")
            check("不存在的报表返回 404", st == 404, st)
            st, raw, _ = admin.req("POST", "/api/admin/reports/run", {"id": rid})
            check("没有启用通道时立即发送返回 400", st == 400 and "通道" in data(raw).get("error", ""),
                  (st, raw[:150]))
            st, _, _ = admin.req("POST", "/api/admin/reports/delete", {"id": rid})
            check("管理员可删除报表", st == 200, st)
        finally:
            server.shutdown()
            server.server_close()
    finally:
        conn.close()

    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
