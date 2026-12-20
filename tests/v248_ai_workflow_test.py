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
