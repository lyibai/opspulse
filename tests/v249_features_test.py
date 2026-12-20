#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.48/2.49: security score ignore/restore + AI maintenance reminders + approvals centre.
Run: python3 -W ignore tests/v249_features_test.py"""
import json
import os
import re
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="mon249-")
os.environ["MONITOR_DB"] = os.path.join(WORK, "monitor.db")
sys.path.insert(0, ROOT)

import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()

import secscan                # noqa: E402
import ai                     # noqa: E402
import webapp                 # noqa: E402

RESULTS = []


def check(name, cond, info=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:500]))


def main():
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                 "VALUES('s1','测试服务器','ssh','127.0.0.1',22,'root','',1,10,'',?,?,1)", (now, now))
    conn.commit()
    base = {"ts": now, "ok": 1, "findings": [
        {"id": "ssh_pw", "lv": "warn", "title": "SSH 允许密码登录", "detail": "PasswordAuthentication yes",
         "advice": "改用密钥登录"}]}
    mdb.set_meta(conn, "baseline:s1", json.dumps(base, ensure_ascii=False))
    conn.commit()
    conn.close()

    def one_asset():
        c = mdb.connect()
        try:
            return next(x for x in secscan.assets(c) if x["id"] == "s1")
        finally:
            c.close()

    def one_detail():
        c = mdb.connect()
        try:
            return secscan.detail(c, "s1")
        finally:
            c.close()

    # ---- 安全检查：忽略问题不参与评分，记录操作人，可恢复并重新评分
    a0 = one_asset()
    d0 = one_detail()
    check("忽略前：警告 1 条，评分 94", a0["warn"] == 1 and a0["score"] == 94, (a0, d0["score"]))
    secscan.set_state("s1", "b:ssh_pw", "ignore", "业务需要密码登录", "alice", "SSH 允许密码登录")
    a1, d1 = one_asset(), one_detail()
    iss1 = {x["key"]: x for x in d1["issues"]}["b:ssh_pw"]
    check("忽略后：不参与评分（满分）", a1["score"] == 100 and a1["crit"] == 0 and a1["warn"] == 0 and a1["ignored"] == 1,
          (a1, d1["score"]))
    check("忽略后：问题保留并显示状态/操作人/说明",
          iss1.get("state") == "ignore" and iss1.get("state_by") == "alice" and iss1.get("state_note") == "业务需要密码登录"
          and iss1.get("state_at", 0) > 0, iss1)
    c = mdb.connect()
    logs = secscan.ignore_log(c, "s1")
    igs = secscan.ignored(c, "s1")
    c.close()
    check("忽略记录：记录操作人、时间、说明", logs and logs[0]["action"] == "ignore" and logs[0]["by_user"] == "alice"
          and "业务需要密码登录" in logs[0]["note"] and logs[0]["at"] > 0 and igs and igs[0]["by_user"] == "alice",
          (logs, igs))
    check("忽略后评分历史更新为 100", d1["history"] and d1["history"][-1]["score"] == 100, d1["history"])
    secscan.set_state("s1", "b:ssh_pw", "", "", "bob", "SSH 允许密码登录")
    a2, d2 = one_asset(), one_detail()
    iss2 = {x["key"]: x for x in d2["issues"]}["b:ssh_pw"]
    c = mdb.connect()
    logs2 = secscan.ignore_log(c, "s1")
    igs2 = secscan.ignored(c, "s1")
    left = c.execute("SELECT COUNT(*) FROM sec_state WHERE asset='s1' AND key='b:ssh_pw'").fetchone()[0]
    c.close()
    check("恢复评分：重新计入评分（回落到 94）", a2["score"] == 94 and a2["warn"] == 1 and iss2.get("state") == ""
          and left == 0 and not igs2, (a2, iss2, left, igs2))
    check("恢复记录：保留操作人与记录", logs2 and logs2[0]["action"] == "restore" and logs2[0]["by_user"] == "bob"
          and len(logs2) >= 2, logs2)

    # ---- AI 维护提醒：提示进入维护 -> 确认后创建窗口 -> 任务结束提示恢复 -> 结束维护
    chat_id = "0123456789abcdef"
    c = mdb.connect()
    c.execute("INSERT INTO ai_chats(id, username, title, created_at, updated_at, status, messages) "
              "VALUES(?,?,?,?,?,?,?)", (chat_id, "admin", "更新测试服务器", now - 20, now - 10, "waiting", "[]"))
    c.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, risk, status, created_at, kind, reason) "
              "VALUES(?,?,?,?,?,?,?,?,?)", (chat_id, "admin", "s1", "apt-get update", "", "pending", now - 5, "cmd", ""))
    c.commit()
    chat = ai._load(c, chat_id)
    v = ai.view(c, chat)
    c.close()
    m0 = v.get("maint") or []
    check("AI 开始修改服务器时提醒进入维护状态",
          m0 and m0[0]["server_id"] == "s1" and m0[0]["server_name"] == "测试服务器" and m0[0]["state"] == "suggest", m0)
    res = ai.maint_apply(chat_id, "s1", "start", "admin", 120)
    c = mdb.connect()
    mw = c.execute("SELECT * FROM maintenance WHERE target='s1' AND end>?", (int(time.time()),)).fetchone()
    link = c.execute("SELECT * FROM ai_maint WHERE chat_id=? AND server_id=?", (chat_id, "s1")).fetchone()
    c.close()
    check("确认后直接进入维护状态并创建维护窗口", res.get("state") == "active" and mw and mw["id"] == res.get("window_id")
          and mw["end"] - mw["start"] == 120 * 60 and link and link["state"] == "active_run", (res, dict(mw) if mw else None))
    c = mdb.connect()
    v = ai.view(c, ai._load(c, chat_id))
    c.close()
    check("维护进行中：显示维护状态（不提前催促结束）",
          v["maint"] and v["maint"][0]["state"] == "active" and v["maint"][0]["owned"], v.get("maint"))
    c = mdb.connect()
    c.execute("UPDATE ai_chats SET status='idle', updated_at=? WHERE id=?", (int(time.time()), chat_id))
    c.commit()
    v = ai.view(c, ai._load(c, chat_id))
    c.close()
    check("AI 维护结束：提醒恢复正常状态",
          v["maint"] and v["maint"][0]["state"] == "end_prompt" and v["maint"][0]["owned"], v.get("maint"))
    res = ai.maint_apply(chat_id, "s1", "end", "admin")
    c = mdb.connect()
    mw2 = c.execute("SELECT * FROM maintenance WHERE target='s1' ORDER BY id DESC LIMIT 1").fetchone()
    link2 = c.execute("SELECT state FROM ai_maint WHERE chat_id=? AND server_id=?", (chat_id, "s1")).fetchone()
    v = ai.view(c, ai._load(c, chat_id))
    c.close()
    check("恢复后结束维护窗口并隐藏提醒", res.get("state") == "ended" and mw2["end"] <= int(time.time())
          and link2["state"] == "ended" and not v.get("maint"), (res, dict(mw2), link2 and link2["state"], v.get("maint")))
    # dismiss
    c = mdb.connect()
    c.execute("INSERT INTO ai_chats(id, username, title, created_at, updated_at, status, messages) "
              "VALUES(?,?,?,?,?,?,?)", ("fedcba9876543210", "admin", "维护测试", now, now, "idle", "[]"))
    c.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, risk, status, created_at, kind, reason) "
              "VALUES(?,?,?,?,?,?,?,?,?)", ("fedcba9876543210", "admin", "s1", "systemctl restart nginx", "", "done", now, "cmd", ""))
    c.commit()
    c.close()
    res = ai.maint_apply("fedcba9876543210", "s1", "dismiss", "admin")
    c = mdb.connect()
    v = ai.view(c, ai._load(c, "fedcba9876543210"))
    c.close()
    check("暂不进入维护：本对话不再重复提示", res.get("state") == "dismissed" and not v.get("maint"), (res, v.get("maint")))

    # ---- 前端/接口接线检查
    idx = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    aijs = open(os.path.join(ROOT, "static", "ai.js"), encoding="utf-8").read()
    secjs = open(os.path.join(ROOT, "static", "security.js"), encoding="utf-8").read()
    appjs = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    web = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
    check("独立待审批页面：导航/路由/列表/批量确认拒绝",
          'href="#/approvals"' in idx and "approvals:{title:'待审批'" in appjs and "M.views.approvals" in aijs
          and "data-ap-sel" in aijs and "data-ap-approve" in aijs and "data-ap-reject" in aijs, "")
    check("AI 维护提醒按钮与维护接口",
          'id="aiMaint"' in aijs and "data-maint-start" in aijs and "data-maint-end" in aijs
          and "data-maint-dismiss" in aijs and '"/api/ai/maintenance"' in web and "def maint_apply" in open(
              os.path.join(ROOT, "ai.py"), encoding="utf-8").read(), "")
    check("安全检查忽略 UI：忽略/恢复评分/忽略记录",
          'data-state="ignore"' in secjs and "恢复评分" in secjs and "忽略 / 恢复记录" in secjs
          and "已忽略（不参与评分" in secjs and "ignored" in web and "sec_ignore_log" in open(
              os.path.join(ROOT, "secscan.py"), encoding="utf-8").read(), "")
    m = re.search(r"const ROUTES\s*=\s*\{(.*?)\n\};", appjs, re.S)
    route_keys = re.findall(r"(?:^|\s)([a-z0-9]+):\{title", m.group(1) if m else "")
    view_keys = set(re.findall(r'id="view-([a-z0-9]+)"', idx))
    missing_views = [k for k in route_keys if k not in view_keys]
    check("所有前端路由都有对应视图容器（防止切换页面空指针卡死）",
          bool(route_keys) and not missing_views and "if(v) v.hidden" in appjs, missing_views)
    adminjs = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    lm = re.search(r"async function loadServers\(\)\{.*?\n\}", adminjs, re.S)
    lb = lm.group(0) if lm else ""
    check("监控对象页先渲染列表再异步加载模板/引擎目录",
          "renderServerTable();" in lb and "loadServerAux();" in lb
          and lb.index("renderServerTable();") < lb.index("loadServerAux();"), "")
    inst = open(os.path.join(ROOT, "deploy", "install.sh"), encoding="utf-8").read()
    check("部署脚本生成的 Nginx 配置启用 gzip（文本/JS/CSS/JSON/SVG）",
          "gzip_proxied any;" in inst and "gzip_types text/plain text/css application/json application/javascript" in inst
          and "image/svg+xml;" in inst, "")
    raw = [{"ts": i, "ok": 0 if i == 4 else 1, "v": i} for i in range(20)]
    sampled = webapp._sample_series(raw, 5)
    route_src = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
    check("历史接口支持 max_points 采样并保留离线点/末点，概览使用采样请求",
          len(sampled) <= 5 and sampled[-1] is raw[-1] and any(p["ok"] == 0 for p in sampled)
          and "max_points=288" in appjs and "histSampled" in appjs and "get_history(hours, q.get(\"server\")" in route_src, sampled)

    n = sum(RESULTS)
    print("\n%d/%d passed" % (n, len(RESULTS)))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(0 if n == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
