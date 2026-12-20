#!/usr/bin/env python3
"""1.6.8 AI assistant and two-step verification (sandbox only).

  M  model list: GET {base_url}/models (OpenAI / Ollama / Gemini shapes), the stored key is used when the form leaves it
     empty, Anthropic headers, clear messages for 401 / 404; new providers carry no invented model name
  N  "no answer" fixes: empty reply -> one more call without tools -> text (or a clear note), tool calls without id /
     with object arguments are repaired, the step limit ends with a summary, a broken tool / provider / approval never
     leaves the chat without an answer, heal() turns an orphaned "running" chat into a retryable error, retry() re-runs,
     the backup model takes over when the main one fails, a background approval returns at once and the chat continues;
     server_status / list_servers accept the display name, brief lists and, after a failed cycle, fall back to the last
     successful snapshot with stale=yes
  G  agent plan (update_plan) is shown as a checklist and not as a tool card; export as Markdown
  P  confirmation policy: each (default) / risky / off, the always-confirm floor, changing commands under the policy
  A  designated approvers: listed administrators see and confirm, the requester does not (no_self), the chat continues as
     its owner, validation of the settings
  F  two-step verification: 15-minute window after proving a factor, reset request (rate limited, cleared by a reset)

  python3 tests/v168_ai_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import check, R  # noqa: E402

WORK = tempfile.mkdtemp(prefix="v168_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "v168-" + "s" * 30,
                   "MONITOR_PORT": "8982"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import ai  # noqa: E402
import mfa  # noqa: E402
import webapp  # noqa: E402,F401  (registers the platform-change provider)

SEEN = {}


class Models(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SEEN["path"], SEEN["auth"], SEEN["xkey"] = self.path, self.headers.get("Authorization"), self.headers.get("x-api-key")
        if self.path.startswith("/v1/models"):
            body, code = {"data": [{"id": "zeta-1"}, {"id": "alpha-2"}, {"id": "models/gemini-x"}, {"id": "bad name!"}]}, 200
        elif self.path.startswith("/ollama/models"):
            body, code = {"models": [{"name": "qwen2.5:7b"}]}, 200
        elif self.path.startswith("/deny/models"):
            body, code = {"error": {"message": "invalid key"}}, 401
        else:
            body, code = {"error": "not found"}, 404
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class FakeModel(object):
    def __init__(self):
        self.queue, self.seen = [], []

    def __call__(self, profile, msgs, tools, on_delta=None):
        self.seen.append((profile.get("id"), msgs, tools))
        step = self.queue.pop(0) if self.queue else {"content": "好的。"}
        if isinstance(step, Exception):
            raise step
        if "raw" in step:
            return step["raw"], {}
        if "tool" in step:
            return {"content": "", "tool_calls": [{"id": "c%d" % len(self.seen), "type": "function",
                                                   "function": {"name": step["tool"], "arguments": json.dumps(step["args"])}}]}, {}
        return {"content": step["content"]}, {}


def wait_status(chat_id, want, owner="admin", secs=20):
    for _ in range(int(secs * 20)):
        conn = mdb.connect()
        try:
            c = ai.get_chat(conn, chat_id, owner)
        finally:
            conn.close()
        if c and c["status"] in want and chat_id not in ai._running:
            return c["status"]
        time.sleep(0.05)
    return None


def last_ai(chat_id, owner="admin"):
    conn = mdb.connect()
    try:
        c = ai.get_chat(conn, chat_id, owner)
    finally:
        conn.close()
    return [m for m in c["messages"] if m["role"] == "assistant"][-1].get("content") or ""


def set_cfg(**kw):
    conn = mdb.connect()
    cfg = ai.load_settings(conn)
    cfg.update(kw)
    mdb.set_meta(conn, "ai", json.dumps(cfg))
    conn.commit()
    conn.close()


def actions(chat_id):
    conn = mdb.connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM ai_actions WHERE chat_id=? ORDER BY id", (chat_id,))]
    finally:
        conn.close()


def main():
    # ---------------- M: model list
    srv = HTTPServer(("127.0.0.1", 0), Models)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    prev = {"aaaa0001": {"id": "aaaa0001", "api_key": "sk-stored-123456"}}
    p = ai.listing_profile({"id": "aaaa0001", "kind": "openai", "base_url": base + "/v1"}, prev)
    names = ai.list_models(p)
    check("M1 models listed, sorted, Gemini prefix removed, invalid names dropped", names == ["alpha-2", "gemini-x", "zeta-1"], names)
    check("M2 the stored key is used when the form leaves it empty", SEEN.get("auth") == "Bearer sk-stored-123456")
    p = ai.listing_profile({"id": "aaaa0001", "kind": "openai", "base_url": base + "/v1", "api_key": "sk-new-999999"}, prev)
    ai.list_models(p)
    check("M2 a key typed in the form wins", SEEN.get("auth") == "Bearer sk-new-999999")
    ai.list_models(ai.listing_profile({"kind": "anthropic", "base_url": base + "/v1", "api_key": "k-ant-1234567"}, {}))
    check("M3 Anthropic: x-api-key and a high limit", SEEN.get("xkey") == "k-ant-1234567" and "limit=1000" in SEEN.get("path", ""))
    check("M4 Ollama shape", ai.list_models(ai.listing_profile({"kind": "local", "base_url": base + "/ollama"}, {})) == ["qwen2.5:7b"])
    for path, word in (("/deny", "API Key"), ("/none", "手动输入")):
        try:
            ai.list_models(ai.listing_profile({"kind": "custom", "base_url": base + path}, {}))
            msg = ""
        except ai.AIError as e:
            msg = str(e)
        check("M5 clear message for %s" % path, word in msg, msg)
    try:
        ai.listing_profile({"kind": "openai", "base_url": "http://8.8.8.8/v1"}, {})
        ok = False
    except mdb.ValidationError:
        ok = True
    check("M6 public http address refused (https only)", ok)
    kinds = {x["kind"]: x for x in ai.PRESETS}
    new = ("qwen", "moonshot", "doubao", "hunyuan", "qianfan", "siliconflow", "openrouter", "gemini", "anthropic")
    check("M7 new providers present, no invented model names", all(k in kinds and kinds[k]["model"] == "" for k in new))
    srv.shutdown()

    # ---------------- setup
    conn = mdb.connect()
    now = int(time.time())
    for u in ("admin", "admin2", "admin3"):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,'admin',1,1,'',?,1)",
                     (u, mdb.hash_password("Pass-admin-12345"), now))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp) "
                 "VALUES('s1','Server 1','ssh','198.18.0.1',22,'m','',1,1,'',?,?,'')", (now, now))
    conn.commit()
    conn.close()
    model = FakeModel()
    ai.chat_completion = model
    ai.available_for = lambda cfg, role: True
    orig_active = ai.active_profile
    ai.active_profile = lambda cfg: {"id": "p", "name": "fake", "model": "fake", "vision": False}
    ran = []
    ai.run_write_cmd = lambda server, command, timeout=None: (ran.append(command), (0, "ok"))[1]
    log = []
    audit = lambda action, target="", detail="": log.append((action, target, detail))  # noqa: E731

    # ---------------- N: no answer
    model.queue = [{"content": "   "}, {"content": "这是总结。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "你好", None, audit)
    wait_status(cid, ("idle",))
    check("N1 empty reply -> one more call without tools -> text", last_ai(cid) == "这是总结。" and model.seen[-1][2] is None,
          last_ai(cid))
    model.queue = [{"content": ""}, {"content": ""}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "你好", None, audit)
    wait_status(cid, ("idle",))
    check("N1 still empty -> a clear note instead of nothing", "没有返回文字" in last_ai(cid))
    model.queue = [{"raw": {"content": None, "tool_calls": [{"function": {"name": "list_servers", "arguments": {}}}]}},
                   {"content": "共 1 台。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "多少台", None, audit)
    st = wait_status(cid, ("idle", "error"))
    conn = mdb.connect()
    msgs = ai.get_chat(conn, cid, "admin")["messages"]
    conn.close()
    call = [m for m in msgs if m.get("tool_calls")][0]["tool_calls"][0]
    tm = [m for m in msgs if m["role"] == "tool"][0]
    check("N2 tool call without id / with object arguments repaired",
          st == "idle" and call["id"] and call["type"] == "function" and isinstance(call["function"]["arguments"], str)
          and tm["tool_call_id"] == call["id"] and last_ai(cid) == "共 1 台。", (st, call))
    model.queue = [{"content": "共 1 台。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "巡检所有服务器", None, audit)
    wait_status(cid, ("idle",))
    um = [m for m in model.seen[-1][1] if m["role"] == "user"][-1]["content"]
    check("N2b a data question without page context still gets the live overview",
          "[Page data, JSON]" in um and "Server 1" in um, um[:300])
    st = ai.tool_data("server_status", {"server_id": "Server 1"})
    check("N2c server_status accepts the display name", st.get("id") == "s1", st)
    lst = ai.tool_data("list_servers", {})
    check("N2d list_servers is brief and names the connection type",
          lst and "disks" not in lst[0] and lst[0].get("conn_type") == "ssh", lst[:1])
    now2 = int(time.time())
    conn = mdb.connect()
    conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?, 's1', 1, ?, '')",
                 (now2 - 600, json.dumps({"hostname": "web-1", "cpu_pct": 12.5, "mem_pct": 33.0})))
    conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?, 's1', 0, NULL, 'SSH 连接超时')", (now2,))
    conn.commit()
    conn.close()
    if hasattr(webapp, "apicache"):
        webapp.apicache.bump()                        # the fleet view is cached for a short time
    st = ai.tool_data("server_status", {"server_id": "s1"})
    check("N2e a failed newest cycle falls back to the last successful snapshot, marked stale",
          st.get("stale") is True and (st.get("metrics") or {}).get("cpu_pct") == 12.5 and st.get("online") is False, st)
    inv = ai.tool_data("list_servers", {"overview": True})
    check("N2e ... and the list shows it too", inv and inv[0].get("stale") is True and inv[0]["metrics"].get("cpu_pct") == 12.5,
          inv[:1])
    conn = mdb.connect()
    conn.execute("DELETE FROM snapshots WHERE server_id='s1'")
    conn.commit()
    conn.close()
    if hasattr(webapp, "apicache"):
        webapp.apicache.bump()
    set_cfg(max_steps=2)
    model.queue = [{"tool": "list_servers", "args": {}}, {"tool": "list_servers", "args": {}}, {"content": "做了两步，还差一步。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "慢慢查", None, audit)
    wait_status(cid, ("idle",))
    check("N3 step limit ends with a written summary", last_ai(cid).startswith("做了两步") and "最多步数 2" in last_ai(cid), last_ai(cid))
    set_cfg(max_steps=8)
    model.queue = [ai.AIError("模型接口返回 HTTP 502：bad gateway")]
    cid = ai.start("admin", "admin", "sA", "zh", "", "你好", None, audit)
    check("N4 provider failure -> error state with the reason", wait_status(cid, ("error",)) == "error")
    conn = mdb.connect()
    v = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    conn.close()
    check("N4 ... and it can be retried", v["can_retry"] and "502" in v["error"])
    model.queue = [{"content": "重试成功。"}]
    ai.retry("admin", "admin", "sA", "zh", cid, audit)
    check("N5 retry runs the last turn again", wait_status(cid, ("idle",)) == "idle" and last_ai(cid) == "重试成功。")
    conn = mdb.connect()
    conn.execute("UPDATE ai_chats SET status='running', updated_at=? WHERE id=?", (int(time.time()) - 120, cid))
    conn.commit()
    c = ai.get_chat(conn, cid, "admin")
    ai.heal(conn, c)
    c = ai.get_chat(conn, cid, "admin")
    conn.close()
    check("N6 orphaned running chat becomes a retryable error", c["status"] == "error" and "重试" in c["error"])
    # backup model
    set_cfg(profiles=[{"id": "aaaa0001", "kind": "custom", "name": "主", "base_url": "https://a.example", "model": "m1", "api_key": ""},
                      {"id": "bbbb0002", "kind": "custom", "name": "备", "base_url": "https://b.example", "model": "m2", "api_key": ""}],
            active="aaaa0001", fallback="bbbb0002")
    ai.active_profile = orig_active

    def flaky(profile, msgs, tools, on_delta=None):
        if profile["id"] == "aaaa0001":
            raise ai.AIError("无法连接模型接口：timed out")
        return {"content": "备用模型回答。"}, {}
    ai.chat_completion = flaky
    cid = ai.start("admin", "admin", "sA", "zh", "", "你好", None, audit)
    wait_status(cid, ("idle", "error"))
    check("N7 backup model answers when the main one fails, and says so",
          last_ai(cid).startswith("备用模型回答。") and "备用模型 备" in last_ai(cid), last_ai(cid))
    ai.chat_completion = model
    ai.active_profile = lambda cfg: {"id": "p", "name": "fake", "model": "fake", "vision": False}

    # broken approval provider / background approval
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s1", "cpu": [80, 90], "reason": "r"}}, {"content": "已处理。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "改阈值", None, audit)
    check("P1 default policy: the change waits", wait_status(cid, ("waiting",)) == "waiting")
    aid = actions(cid)[-1]["id"]
    real = ai.PROVIDERS["config"]
    ai.PROVIDERS["config"] = lambda *a: (_ for _ in ()).throw(RuntimeError("boom"))
    ai.decide(aid, "admin", "sA", "zh", True, audit)
    st = wait_status(cid, ("idle", "error"))
    check("N8 an error while applying an approved change is recorded and the chat still answers",
          st == "idle" and actions(cid)[-1]["status"] == "failed" and last_ai(cid) == "已处理。", (st, actions(cid)[-1]["status"]))
    ai.PROVIDERS["config"] = real
    model.queue = [{"tool": "run_command", "args": {"server_id": "s1", "command": "systemctl restart nginx", "reason": "r"}},
                   {"content": "已重启。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "重启 nginx", None, audit)
    wait_status(cid, ("waiting",))
    aid = actions(cid)[-1]["id"]
    slow = threading.Event()
    ai.run_write_cmd = lambda server, command, timeout=None: (slow.wait(5), (0, "restarted"))[1]
    t0 = time.time()
    res = ai.decide(aid, "admin", "sA", "zh", True, audit, background=True)
    quick = time.time() - t0 < 1
    conn = mdb.connect()
    mid = ai.get_chat(conn, cid, "admin")["status"]
    conn.close()
    slow.set()
    check("N9 background approval returns at once, chat shows running", quick and res.get("queued") and mid == "running", (res, mid))
    check("N9 ... then runs and the chat answers", wait_status(cid, ("idle",)) == "idle" and last_ai(cid) == "已重启。"
          and actions(cid)[-1]["status"] == "done")
    ai.run_write_cmd = lambda server, command, timeout=None: (ran.append(command), (0, "ok"))[1]

    # ---------------- G: plan + export
    model.queue = [{"tool": "update_plan", "args": {"steps": [{"text": "读取服务器", "status": "doing"}, {"text": "给出结论", "status": "pending"}]}},
                   {"tool": "list_servers", "args": {}},
                   {"tool": "update_plan", "args": {"steps": [{"text": "读取服务器", "status": "done"}, {"text": "给出结论", "status": "doing"}]}},
                   {"content": "结论：一切正常。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "检查一下", None, audit)
    wait_status(cid, ("idle",))
    conn = mdb.connect()
    chat = ai.get_chat(conn, cid, "admin")
    v = ai.view(conn, chat)
    md = ai.export_md(conn, chat)
    conn.close()
    check("G1 plan shown as a checklist (latest version, finished chat -> done)",
          [p["status"] for p in v["plan"]] == ["done", "done"] and v["plan"][0]["text"] == "读取服务器", v["plan"])
    check("G1 plan calls are not tool cards", not any(it.get("name") == "update_plan" for it in v["items"]))
    check("G2 export: title, plan, user question and answer", md.startswith("# 检查一下") and "- [x] 读取服务器" in md
          and "检查一下" in md and "结论：一切正常。" in md)
    check("G3 the plan tool is offered to every role", any(t["function"]["name"] == "update_plan" for t in ai.tools_for({}, "viewer")))

    # ---------------- P: policy
    def run(msg, step, owner="admin"):
        model.queue = [step, {"content": "完成。"}]
        c = ai.start(owner, "admin", "sA", "zh", "", msg, None, audit)
        return c, wait_status(c, ("idle", "waiting"), owner)
    set_cfg(approval=dict(ai.APPROVAL_DEFAULT, mode="risky"))
    cid, st = run("改阈值", {"tool": "set_thresholds", "args": {"server_id": "s1", "cpu": [70, 90], "reason": "r"}})
    a = actions(cid)[-1]
    check("P2 risky mode: a change without a risk note runs at once, audited", st == "idle" and a["status"] == "done"
          and any(x[0] == "ai_config_policy" for x in log), (st, a["status"]))
    conn = mdb.connect()
    it = [x for x in ai.view(conn, ai.get_chat(conn, cid, "admin"))["items"] if x.get("action") == a["id"]][0]
    conn.close()
    check("P2 ... marked as run under the policy", it.get("policy") is True and it["state"] == "done")
    cid, st = run("全局阈值", {"tool": "set_thresholds", "args": {"server_id": "default", "cpu": [70, 90], "reason": "r"}})
    check("P3 risky mode: a change with a risk note waits", st == "waiting")
    ai.stop(mdb.connect(), cid, "admin")
    n0 = len(ran)
    cid, st = run("重启", {"tool": "run_command", "args": {"server_id": "s1", "command": "systemctl restart nginx", "reason": "r"}})
    check("P4 risky mode: every changing command waits for approval", st == "waiting" and len(ran) == n0)
    ai.stop(mdb.connect(), cid, "admin")
    cid, st = run("删", {"tool": "run_command", "args": {"server_id": "s1", "command": "rm -rf /var/www/old", "reason": "r"}})
    check("P5 high-risk command always waits", st == "waiting" and len(ran) == n0)
    ai.stop(mdb.connect(), cid, "admin")
    set_cfg(approval=dict(ai.APPROVAL_DEFAULT, mode="off"))
    cid, st = run("重启", {"tool": "run_command", "args": {"server_id": "s1", "command": "systemctl restart nginx", "reason": "r"}})
    check("P5b off mode: a changing, not high-risk command runs at once", st == "idle" and len(ran) == n0 + 1
          and any(x[0] == "ai_command_policy" for x in log))
    cid, st = run("删", {"tool": "run_command", "args": {"server_id": "s1", "command": "rm -rf /var/www/old", "reason": "r"}})
    check("P5c off mode: high-risk command still waits", st == "waiting" and len(ran) == n0 + 1)
    ai.stop(mdb.connect(), cid, "admin")
    cid, st = run("全局阈值", {"tool": "set_thresholds", "args": {"server_id": "default", "cpu": [70, 90], "reason": "r"}})
    check("P6 off: even a change with a risk note runs", st == "idle" and actions(cid)[-1]["status"] == "done")
    cid, st = run("新账号", {"tool": "manage_user", "args": {"action": "update", "username": "admin3", "note": "x", "reason": "r"}})
    check("P7 off: account changes still wait (floor)", st == "waiting")
    ai.stop(mdb.connect(), cid, "admin")
    cid, st = run("停机", {"tool": "cloud_action", "args": {"account_id": 1, "res_id": "i-1", "action": "stop", "reason": "r"}})
    check("P7 off: stopping a cloud server still waits (floor)", st == "waiting")
    ai.stop(mdb.connect(), cid, "admin")

    # ---------------- A: designated approvers
    for bad, why in ((dict(who="designated", approvers=[]), "no approver"), (dict(who="designated", approvers=["nobody"]), "unknown")):
        try:
            ai.clean_approval(bad, {}, ["admin", "admin2"])
            ok = False
        except mdb.ValidationError:
            ok = True
        check("A1 settings refused: %s" % why, ok)
    set_cfg(approval=dict(ai.APPROVAL_DEFAULT, who="designated", approvers=["admin", "admin2"], no_self=True))
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s1", "cpu": [60, 90], "reason": "r"}}, {"content": "已由他人确认。"}]
    cid = ai.start("admin", "admin", "sA", "zh", "", "改阈值", None, audit)
    wait_status(cid, ("waiting",))
    aid = actions(cid)[-1]["id"]
    conn = mdb.connect()
    mine, theirs, third = ai.pending_list(conn, "admin"), ai.pending_list(conn, "admin2"), ai.pending_list(conn, "admin3")
    v = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    conn.close()
    check("A2 the approver sees the request, the requester (no_self) and others do not",
          not [x for x in mine if x["id"] == aid] and [x for x in theirs if x["id"] == aid] and not third)
    check("A2 the chat says who confirms", v["approvers"] == "admin2", v["approvers"])
    try:
        ai.decide(aid, "admin", "sA", "zh", True, audit)
        refused = False
    except mdb.ValidationError:
        refused = True
    check("A3 the requester cannot confirm their own change", refused)
    ai.decide(aid, "admin2", "sB", "zh", True, audit)
    check("A4 the approver confirms, the chat continues as its owner",
          wait_status(cid, ("idle",)) == "idle" and last_ai(cid) == "已由他人确认。" and actions(cid)[-1]["decided_by"] == "admin2")
    check("A4 audit names the approver", any(x[0] == "ai_config_approved" and "由 admin2 确认" in x[2] for x in log))
    check("A5 can_decide: either = owner or listed",
          ai.can_decide({"approval": dict(ai.APPROVAL_DEFAULT, who="either", approvers=["admin2"])}, "admin", "admin")
          and ai.can_decide({"approval": dict(ai.APPROVAL_DEFAULT, who="either", approvers=["admin2"])}, "admin", "admin2")
          and not ai.can_decide({"approval": dict(ai.APPROVAL_DEFAULT, who="either", approvers=["admin2"])}, "admin", "admin3")
          and not ai.can_decide({}, "admin", "admin2", "viewer"))
    set_cfg(approval=ai.APPROVAL_DEFAULT)

    # ---------------- F: two-step verification
    mfa.grace_mark("sid-1")
    check("F1 window after proving a factor: ~15 minutes, per session",
          880 < mfa.grace_left("sid-1") <= 900 and mfa.grace_left("sid-2") == 0)
    conn = mdb.connect()
    ok1 = mfa.request_reset(conn, "admin3", "198.51.100.7", "Chrome / Windows")
    ok2 = mfa.request_reset(conn, "admin3", "198.51.100.7", "Chrome / Windows")
    conn.commit()
    check("F2 reset request recorded once an hour", ok1 == (True, 0) and ok2[0] is False and ok2[1] > 3500
          and mfa.reset_requested(conn, "admin3") > 0)
    mfa.clear(conn, "admin3")
    conn.commit()
    check("F3 resetting two-step verification closes the request", mfa.reset_requested(conn, "admin3") == 0)
    conn.close()

    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
