# -*- coding: utf-8 -*-
"""2.47 修复与增强：AI 审批一致性、只读诊断命令、AIOps AI 处理与界面接线。
Run: python3 -W ignore tests/v248_ai_workflow_test.py
"""
import json
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v248_aiwf_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "48" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import ai  # noqa: E402
import aiops  # noqa: E402
import terminal  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


# ---------------- 只读命令与风险判定
for cmd in ("passwd -S root", "passwd --status root", "dpkg -l nginx", "dpkg -s nginx",
            "apt-get -s upgrade", "apt-cache policy nginx", "sshd -T", "chronyc tracking"):
    try:
        terminal.check_readonly(cmd)
        ok = True
    except terminal.Denied as e:
        ok = False
    check("readonly allows %s" % cmd, ok)
for cmd in ("passwd root", "dpkg -i a.deb", "apt-get install nginx", "apt-get -y upgrade",
            "sshd -R", "chronyc makestep"):
    try:
        terminal.check_readonly(cmd)
        ok = False
    except terminal.Denied:
        ok = True
    check("readonly denies %s" % cmd, ok)
check("passwd -S is not high risk", terminal.risk_of("passwd -S root") == "")
check("passwd password change is still high risk", bool(terminal.risk_of("passwd root")))

# ---------------- 审批策略：risky 下修改命令也必须确认，只有 off 才自动执行
risky = {"approval": dict(ai.APPROVAL_DEFAULT, mode="risky")}
off = {"approval": dict(ai.APPROVAL_DEFAULT, mode="off")}
check("risky: changing command needs approval", not ai.command_auto(risky, "systemctl restart nginx"))
check("risky: apt-get install needs approval", not ai.command_auto(risky, "apt-get install -y nginx"))
check("off: non-high-risk command runs at once", ai.command_auto(off, "systemctl restart nginx"))
check("off: high-risk command still waits", not ai.command_auto(off, "rm -rf /var/www/old"))

# ---------------- AIOps 模型、AI 处理标记与提示词
conn = sqlite3.connect(":memory:")
conn.row_factory = sqlite3.Row
aiops.ensure_schema(conn)
cols = [r[1] for r in conn.execute("PRAGMA table_info(aiops_findings)").fetchall()]
check("aiops schema has ai_chat / ai_at", "ai_chat" in cols and "ai_at" in cols, cols)
now = int(time.time())
fp = aiops.fingerprint("degraded", "web1", "")
conn.execute("INSERT INTO aiops_findings(fp,kind,level,title,target,target_name,evidence,causes,actions,confidence,"
             "first_seen,last_seen,seen_count,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,'open')",
             (fp, "degraded", "warn", "磁盘使用率 91%", "web1", "Web 一号",
              json.dumps(["disk_pct=91"]), json.dumps(["日志增长"]), json.dumps(["清理日志"]), 0.8, now, now))
conn.commit()
fid = conn.execute("SELECT id FROM aiops_findings WHERE fp=?", (fp,)).fetchone()["id"]
f = aiops.get(conn, fid)
msg_zh = aiops.handle_prompt([f], "zh")
msg_en = aiops.handle_prompt([f], "en")
check("handle_prompt includes finding id and only-selected rule", str(fid) in msg_zh and "未列出的发现不要动" in msg_zh)
check("handle_prompt asks aiops_update + concise report", "aiops_update" in msg_zh and "简短" in msg_zh)
check("handle_prompt english variant", "Handle ONLY" in msg_en and str(fid) in msg_en)
check("mark_ai records chat id", aiops.mark_ai(conn, [fid], "chat-abc") == 1)
f2 = aiops.get(conn, fid)
check("mark_ai persisted", f2["ai_chat"] == "chat-abc" and int(f2["ai_at"]) > 0, f2)
# 问题恢复后再次出现时，应允许重新交给 AI 处理
aiops.set_status(conn, fid, "resolved", "admin", "已清理")
row = conn.execute("SELECT * FROM aiops_findings WHERE id=?", (fid,)).fetchone()
aiops._save(conn, aiops._finding("degraded", "web1", "磁盘使用率 91%", "warn", ["disk_pct=91"], ["日志增长"],
                                 ["清理日志"], 0.8, "Web 一号", ""), now + 5)
conn.commit()
re = aiops.get(conn, fid)
check("reopened finding resets ai handoff", re["status"] == "open" and re["ai_chat"] == "" and re["ai_at"] == 0, re)

# ---------------- aiops_update 工具
audited = []
ai._tool_call(conn, {"config": True}, {"id": "chat-x"},
              {"id": "t1", "function": {"name": "aiops_update",
                                        "arguments": json.dumps({"id": fid, "status": "resolved", "note": "已清理日志"})}},
              "admin", "admin", lambda a, t="", d="": audited.append((a, t, d)))
f3 = aiops.get(conn, fid)
check("aiops_update resolves finding with note", f3["status"] == "resolved" and f3["note"] == "已清理日志", f3)
check("aiops_update audited", any(x[0] == "ai_aiops_update" for x in audited), audited)
aiops.set_status(conn, fid, "open", "admin", "")
ai._tool_call(conn, {"config": True}, {"id": "chat-x"},
              {"id": "t2", "function": {"name": "aiops_update",
                                        "arguments": json.dumps({"id": fid, "status": "resolved"})}},
              "viewer", "viewer", lambda a, t="", d="": None)
f4 = conn.execute("SELECT status FROM aiops_findings WHERE id=?", (fid,)).fetchone()[0]
check("aiops_update denied for viewer", f4 == "open")
bad = ai._tool_call(conn, {"config": True}, {"id": "chat-x"},
                    {"id": "t3", "function": {"name": "aiops_update",
                                              "arguments": json.dumps({"id": fid, "status": "bogus"})}},
                    "admin", "admin", lambda a, t="", d="": None)
check("aiops_update rejects invalid status", "error" in (bad.get("content") or ""), bad.get("content"))

# ---------------- 2.48: 只读诊断命令（引号/管道/重定向/多条命令）与风险误判
for cmd in ('ps aux | grep -E "apt|dpkg"', "cat /var/run/reboot-required.pkgs 2>/dev/null",
            'ls /boot | grep -E "vmlinuz|config-"', "systemctl --failed --no-pager; journalctl -u nginx -n 20 --no-pager",
            "fuser -v /var/lib/dpkg/lock-frontend 2>&1", "apt-mark showhold", 'grep -E "(nginx|php)" /var/log/syslog 2>/dev/null | wc -l'):
    try:
        q = terminal.check_readonly(cmd)
        ok = bool(q) and ("timeout 20" in q)
    except terminal.Denied as e:
        ok, q = False, str(e)
    check("workflow readonly allows %s" % cmd, ok, q)
for cmd in ("cat /var/log/x > /tmp/out", "cat /var/log/x 2>/tmp/err", "ps aux &", "ls; rm x", "fuser -k /var/log/x"):
    try:
        terminal.check_readonly(cmd)
        ok = False
    except terminal.Denied:
        ok = True
    check("workflow readonly denies %s" % cmd, ok)
check("reboot-required file is not high risk", terminal.risk_of("cat /var/run/reboot-required.pkgs") == "")
check("reading passwd path is not high risk", terminal.risk_of("cat /etc/passwd") == "")
check("grep pattern apt purge is not high risk", terminal.risk_of('grep "apt purge" /var/log/x') == "")
check("systemctl reboot is still high risk", bool(terminal.risk_of("systemctl reboot")))
check("apt-get purge is still high risk", bool(terminal.risk_of("apt-get purge nginx")))

# ---------------- 2.48: 重复待确认动作合并、失败命令不重复提交、会话执行摘要
wconn = sqlite3.connect(":memory:")
wconn.row_factory = sqlite3.Row
wconn.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
wconn.execute("CREATE TABLE ai_chats(id TEXT PRIMARY KEY, username TEXT, title TEXT, secrets TEXT DEFAULT '', status TEXT, error TEXT, created_at INTEGER, updated_at INTEGER)")
wconn.execute("CREATE TABLE ai_actions(id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT, username TEXT, server_id TEXT, "
              "command TEXT, reason TEXT DEFAULT '', risk TEXT DEFAULT '', status TEXT DEFAULT 'pending', created_at INTEGER, "
              "decided_by TEXT, decided_at INTEGER, rc INTEGER, output TEXT, kind TEXT DEFAULT 'cmd', args TEXT DEFAULT '', fingerprint TEXT DEFAULT '')")
wconn.execute("CREATE TABLE ai_grants(id INTEGER PRIMARY KEY AUTOINCREMENT, tool TEXT, args TEXT)")
wconn.execute("INSERT INTO ai_chats(id, username, title) VALUES('c1','admin','批量更新')")
wconn.execute("INSERT INTO ai_actions(id, chat_id, username, server_id, command, status, created_at) "
              "VALUES(1,'c1','admin','s1','apt-get -y upgrade','pending',100)")
wconn.commit()
v = ai.view(wconn, {"id": "c1", "username": "admin", "title": "批量更新", "status": "waiting", "created_at": 100,
                    "updated_at": 160, "messages": [
    {"role": "user", "content": "更新所有服务器"},
    {"role": "assistant", "content": "", "tool_calls": [
        {"id": "t1", "function": {"name": "run_command", "arguments": json.dumps({"server_id": "s1", "command": "apt-get -y upgrade"})}},
        {"id": "t2", "function": {"name": "run_command", "arguments": json.dumps({"server_id": "s1", "command": "apt-get -y upgrade"})}}]},
    {"role": "tool", "tool_call_id": "t1", "_pending": 1, "content": ""},
    {"role": "tool", "tool_call_id": "t2", "_pending": 1, "content": ""},
    {"role": "assistant", "content": "x" * 2000},
]})
check("view dedupes repeated pending action into one card",
      len([x for x in v["items"] if x.get("t") == "tool" and x.get("action") == 1]) == 1, v["items"])
check("view summary reports pending/elapsed",
      v["summary"]["pending"] == 1 and v["summary"]["elapsed"] == 60 and v["summary"]["tools"] == 1, v["summary"])

orig_get, orig_list, orig_scope = ai.mdb.get_server, ai.mdb.list_servers, ai.user_scope
fake_srv = {"id": "s1", "name": "web1", "enabled": 1, "conn_type": "ssh", "host": "10.0.0.1", "user": "root", "port": 22}
ai.mdb.get_server = lambda conn, sid: fake_srv if sid == "s1" else None
ai.mdb.list_servers = lambda conn: [fake_srv]
ai.user_scope = lambda username, role: None
try:
    tc = {"id": "c1", "function": {"name": "run_command", "arguments": json.dumps({"server_id": "s1", "command": "systemctl restart nginx", "reason": "应用配置"})}}
    m1 = ai._tool_call(wconn, {"write": True, "approval": dict(ai.APPROVAL_DEFAULT)}, {"id": "c1", "username": "admin"}, tc, "admin", "admin", lambda *a, **k: None)
    m2 = ai._tool_call(wconn, {"write": True, "approval": dict(ai.APPROVAL_DEFAULT)}, {"id": "c1", "username": "admin"}, tc, "admin", "admin", lambda *a, **k: None)
    check("first command request waits", m1.get("_pending") and "already_pending" not in (m1.get("content") or ""), m1)
    check("duplicate command request reuses the same pending action", m2.get("_pending") == m1.get("_pending")
          and "already_pending" in (m2.get("content") or ""), m2)
    n_act = wconn.execute("SELECT COUNT(*) FROM ai_actions WHERE chat_id='c1' AND command='systemctl restart nginx'").fetchone()[0]
    check("duplicate command did not insert another action", n_act == 1, n_act)
    wconn.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, status, rc, output, created_at) "
                  "VALUES('c1','admin','s1','apt-get install -y nginx','done',100,'E: Could not get lock /var/lib/dpkg/lock-frontend',1)")
    wconn.commit()
    tc2 = {"id": "c2", "function": {"name": "run_command", "arguments": json.dumps({"server_id": "s1", "command": "apt-get install -y nginx", "reason": "重试"})}}
    m3 = ai._tool_call(wconn, {"write": True, "approval": dict(ai.APPROVAL_DEFAULT)}, {"id": "c1", "username": "admin"}, tc2, "admin", "admin", lambda *a, **k: None)
    n2 = wconn.execute("SELECT COUNT(*) FROM ai_actions WHERE chat_id='c1' AND command='apt-get install -y nginx'").fetchone()[0]
    check("identical failed command is not resubmitted", "duplicate_failed" in (m3.get("content") or "") and n2 == 1, (m3.get("content"), n2))
finally:
    ai.mdb.get_server, ai.mdb.list_servers, ai.user_scope = orig_get, orig_list, orig_scope

# ---------------- 前端/接线静态检查
def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()

admin_js = read("static/admin.js")
webapp_py = read("webapp.py")
ai_py = read("ai.py")
ai_js = read("static/ai.js")
check("aiops page has auto AI toggle & selected AI button",
      "巡检后自动 AI 处理" in admin_js and "AI 处理所选" in admin_js and "data-ao-sel" in admin_js)
check("aiops page calls ai-handle and scan ai_auto", "/api/aiops/ai-handle" in admin_js
      and "ai_auto: auto" in admin_js and "aoAiBanner" in admin_js)
check("webapp has ai-handle, ai_ready and auto AI on scan", "/api/aiops/ai-handle" in webapp_py
      and '"ai_ready"' in webapp_py and '"ai_auto"' in webapp_py and "aiops_ai_start" in webapp_py)
check("ai.py registers aiops_update tool and handler", '"name": "aiops_update"' in ai_py
      and 'if name == "aiops_update"' in ai_py)
check("ai risky policy copy updated", "修改服务器的命令（安装/升级/改配置等）" in ai_js)

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
