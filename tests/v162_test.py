#!/usr/bin/env python3
"""1.6.2 AI assistant fixes and "confirm once" (sandbox only).

  * A1  the 17 translations of the confirmation-card fix are in i18n/en.tsv (the source) and in the generated pack
  * A2  static/ai.js CONFIG_TOOLS == ai.CONFIG_NAMES (both directions), so a new write tool can never miss its card
  * A3/A4/A5  every one of the write tools renders a pending card with approve / reject (and "remember" where allowed);
        auto-applied, skipped and done states render; the visible text of every card translates to English with no
        Chinese left; twin / screen / template cards are summarised instead of dumping their arrays
  * A6  a new message while changes wait is refused with a clear message unless the user chooses to skip them; skipped
        changes are marked "skipped" (not run, not silently rejected) and the model is told they were not executed
  * 13.2 fingerprint: same tool + same object = same, numbers differ = same, other object / other tool = different,
        free text ignored; grants per scope (session tied to the sign-in session, day until midnight, persistent
        1-30 days), revoke one / all, other administrators never match, never for deletions / sign-in changes / risky /
        dropped secrets, a failure or rejection ends the grant; end to end: approve + remember -> the next request of
        the same kind (different numbers) runs without a card, recorded with dedup_of and audited; another object still
        asks; commands are never remembered

  python3 tests/v162_test.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import check, R  # noqa: E402

WORK = tempfile.mkdtemp(prefix="v162_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "v162-" + "s" * 30,
                   "MONITOR_PORT": "8981"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import ai  # noqa: E402
import aigrants  # noqa: E402
import webapp  # noqa: E402,F401  (registers the platform-change provider)

AIJS = open(os.path.join(ROOT, "static", "ai.js"), encoding="utf-8").read()


def js_config_tools():
    m = re.search(r"const CONFIG_TOOLS\s*=\s*\{([^}]*)\}", AIJS, re.S)
    return set(re.findall(r"([a-z_][a-z0-9_]*)\s*:", m.group(1)))


def render_cards():
    """Render pending / remember / auto / skipped / done cards with node and translate their text to English."""
    lines = AIJS.splitlines()
    a = next(i for i, l in enumerate(lines) if l.startswith("const TOOL_LABEL"))
    b = next(i for i, l in enumerate(lines) if l.startswith("function itemHtml"))
    seg = "\n".join(lines[a:b])
    names = sorted(ai.CONFIG_NAMES)
    tools = {t["function"]["name"]: t["function"] for t in ai.CONFIG_TOOLS}
    samples = {}
    for n in names:
        props = tools[n].get("parameters", {}).get("properties", {})
        args = {}
        for k, v in props.items():
            t = v.get("type")
            args[k] = 3 if t in ("integer", "number") else True if t == "boolean" else [] if t == "array" else {} if t == "object" else "x1"
        samples[n] = args
    harness = r"""
const fs = require('fs');
global.window = global; global.localStorage = {getItem: () => 'en', setItem(){}};
global.MutationObserver = class { observe(){} }; global.NodeFilter = {};
global.document = {documentElement: {lang: '', nodeType: 1, closest: () => null, getAttribute: () => null, matches: () => false},
  addEventListener(){}, querySelectorAll: () => [], createTreeWalker: () => ({nextNode: () => null}), readyState: 'loading'};
eval(fs.readFileSync(%(lang)r, 'utf8'));
eval(fs.readFileSync(%(i18n)r, 'utf8').replace("I18N.apply = walk;", "I18N.apply = walk; I18N._tr = tr; I18N._load = load;"));
I18N._load();
const M = {isAdmin: () => true, esc: s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'), latest: () => ({})};
const esc = M.esc; const tt = (zh, en) => zh; const L = () => 'zh';
%(seg)s
const SAMPLES = %(samples)s;
const out = {cards: {}, extra: {}};
for (const n of Object.keys(SAMPLES)) {
  const it = {name: n, state: 'pending', action: 7, args: Object.assign({reason: 'smoke'}, SAMPLES[n]), can_remember: true};
  out.cards[n] = CONFIG_TOOLS[n] ? configCard(it) : 'NO CARD';
}
out.extra.auto = configCard({name: 'set_thresholds', state: 'done', action: 9, args: {server_id: 's1', cpu: [80, 90]}, auto: {scope: '本次登录期间', grant: 1}});
out.extra.skipped = configCard({name: 'set_thresholds', state: 'skipped', action: 10, args: {server_id: 's1'}});
out.extra.norem = configCard({name: 'delete_server', state: 'pending', action: 11, args: {server_id: 's1'}, can_remember: false, risk: '从监控中删除'});
out.extra.twin = configCard({name: 'save_twin', state: 'pending', action: 12, args: {w: 40, h: 24, rooms: [{}], racks: [{h: 42}], items: [{obj: 'a'}]}});
// English: translate every visible text fragment the way the console does
const untranslated = new Set();
for (const html of Object.values(out.cards).concat(Object.values(out.extra))) {
  const text = html.replace(/<span[^>]*data-i18n-skip[^>]*>[\s\S]*?<\/span>/g, ' ').replace(/<dd[^>]*data-i18n-skip[^>]*>[\s\S]*?<\/dd>/g, ' ');
  for (const frag of text.split(/<[^>]+>/)) {
    const f = frag.replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
    if (!f || !/[一-鿿]/.test(f)) continue;
    if (/[一-鿿]/.test(I18N._tr(f))) untranslated.add(f);
  }
}
out.untranslated = [...untranslated];
console.log(JSON.stringify(out));
""" % {"lang": os.path.join(ROOT, "static", "lang-en.js"), "i18n": os.path.join(ROOT, "static", "i18n.js"), "seg": seg,
       "samples": json.dumps(samples)}
    path = os.path.join(WORK, "render.js")
    open(path, "w", encoding="utf-8").write(harness)
    r = subprocess.run(["node", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if r.returncode:
        raise RuntimeError(r.stderr.decode()[-800:])
    return json.loads(r.stdout.decode())


class FakeModel(object):
    """Stands in for chat_completion: each call pops the next scripted reply."""
    def __init__(self):
        self.queue, self.seen = [], []

    def __call__(self, profile, msgs, tools, on_delta=None):
        self.seen.append(msgs)
        step = self.queue.pop(0) if self.queue else {"content": "好的。"}
        if "tool" in step:
            return {"content": "", "tool_calls": [{"id": "c%d" % len(self.seen), "type": "function",
                                                   "function": {"name": step["tool"], "arguments": json.dumps(step["args"])}}]}, {}
        return {"content": step["content"]}, {}


def wait_status(chat_id, want, secs=20):
    for _ in range(int(secs * 20)):
        conn = mdb.connect()
        try:
            c = ai.get_chat(conn, chat_id, "admin")
        finally:
            conn.close()
        if c and c["status"] in want and chat_id not in ai._running:
            return c["status"]
        time.sleep(0.05)
    return None


def main():
    # ---------------- A1 / A2
    tsv = open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
    lang = open(os.path.join(ROOT, "static", "lang-en.js"), encoding="utf-8").read()
    v3 = ["保存大屏布局", "修改工单", "刷新（秒）", "副标题", "处理结论", "宽度（格）", "工单号", "工单类别", "强调色", "查看安全详情",
          "查看工单列表", "滚动条", "行数", "负责人", "配色", "重新安全扫描", "高度（格）"]
    check("A1 the 17 confirmation-card translations are in the source table and the pack",
          all(("\n%s => " % k) in tsv and json.dumps(k, ensure_ascii=False) in lang for k in v3),
          [k for k in v3 if ("\n%s => " % k) not in tsv])
    js = js_config_tools()
    check("A2 ai.js CONFIG_TOOLS == backend CONFIG_NAMES", js == set(ai.CONFIG_NAMES),
          {"missing_in_js": sorted(set(ai.CONFIG_NAMES) - js), "extra_in_js": sorted(js - set(ai.CONFIG_NAMES))})

    # ---------------- A3 / A4 / A5 rendering
    out = render_cards()
    cards = out["cards"]
    good = [n for n, h in cards.items() if 'data-approve="7"' in h and 'data-reject="7"' in h and 'data-approve-remember="7"' in h]
    check("A3 every write tool renders a pending card with approve / remember / reject (%d tools)" % len(cards),
          len(good) == len(cards) == len(ai.CONFIG_NAMES), sorted(set(cards) - set(good)))
    check("A3 no raw argument key shown as a label", not any(re.search(r"<dt>[a-z_]+</dt>", h) for h in cards.values()))
    ex = out["extra"]
    check("auto-applied card: badge and earlier-approval note, no buttons",
          "已自动执行" in ex["auto"] and "已按此前授权执行" in ex["auto"] and "data-approve" not in ex["auto"])
    check("skipped card: badge and 'not run' note", "已跳过" in ex["skipped"] and "未执行" in ex["skipped"])
    check("delete / risky card: no remember button", "data-approve-remember" not in ex["norem"] and "data-approve=" in ex["norem"])
    check("A5 twin card summarised, arrays not dumped", "机柜</span> <span data-i18n-skip>1" in ex["twin"] and "<table" not in ex["twin"])
    check("A4 English: no Chinese left in any card", not out["untranslated"], out["untranslated"][:12])

    # ---------------- 13.2 fingerprint
    fp = aigrants.fingerprint
    a1 = fp("set_thresholds", {"server_id": "s1", "cpu": [80, 90]})
    check("same tool, same object, other numbers: same fingerprint", a1 == fp("set_thresholds", {"server_id": "s1", "cpu": [85, 95]}))
    check("free text ignored", a1 == fp("set_thresholds", {"server_id": "s1", "cpu": [80, 90], "note": "whatever"}))
    check("other object: different", a1 != fp("set_thresholds", {"server_id": "s2", "cpu": [80, 90]}))
    check("other tool: different", a1 != fp("set_watch", {"server_id": "s1", "cpu": [80, 90]}))
    check("other field set: different", a1 != fp("set_thresholds", {"server_id": "s1", "mem": [80, 90]}))
    check("never remembered: deletions, sign-in changes, risky, dropped secrets",
          not aigrants.can_remember("delete_server") and not aigrants.can_remember("configure_ldap")
          and not aigrants.can_remember("set_thresholds", "修改全局告警阈值") and not aigrants.can_remember("add_server", "", ["password"])
          and aigrants.can_remember("set_thresholds"))

    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin2',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    for sid in ("sessA", "sessB"):
        conn.execute("INSERT INTO sessions(id, username, created_at, last_seen, expires, ver) VALUES(?, 'admin', ?, ?, ?, 1)",
                     (sid, now, now, now + 3600))
    for i in (1, 2):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp) "
                     "VALUES(?,?,'ssh','198.18.0.1',22,'m','',1,?,'',?,?,'')", ("s%d" % i, "Server %d" % i, i, now, now))
    conn.commit()
    g = aigrants.create(conn, "admin", "set_thresholds", a1, "session", 0, "sessA", 1, "x")
    check("session grant: same session matches", aigrants.match(conn, "admin", "set_thresholds", a1, "sessA") is not None)
    check("session grant: other session does not", aigrants.match(conn, "admin", "set_thresholds", a1, "sessB") is None)
    conn.execute("UPDATE sessions SET revoked=1 WHERE id='sessA'")
    check("session grant ends when the session ends", aigrants.match(conn, "admin", "set_thresholds", a1, "sessA") is None)
    conn.execute("UPDATE sessions SET revoked=0 WHERE id='sessA'")
    check("other administrator never matches", aigrants.match(conn, "admin2", "set_thresholds", a1, "sessA") is None)
    gd = aigrants.create(conn, "admin", "set_watch", "fpday", "day", 0, "", 2)
    lt = time.localtime(gd["expires_at"])
    check("day grant expires at midnight", lt.tm_hour == 0 and lt.tm_min == 0 and gd["expires_at"] - now <= 86400)
    gp = aigrants.create(conn, "admin", "set_watch", "fpp", "persistent", 90, "", 3)
    check("persistent grant capped at 30 days", abs(gp["expires_at"] - now - 30 * 86400) < 5)
    check("expired grant does not match", aigrants.match(conn, "admin", "set_watch", "fpp", "", now + 31 * 86400) is None)
    check("revoke one", aigrants.revoke(conn, "admin", gd["id"]) == 1 and aigrants.match(conn, "admin", "set_watch", "fpday", "") is None)
    check("revoke all of mine", aigrants.revoke(conn, "admin") == 2 and not aigrants.list_active(conn, "admin"))
    conn.commit()
    conn.close()

    # ---------------- end to end with a scripted model
    model = FakeModel()
    ai.chat_completion = model
    ai.available_for = lambda cfg, role: True
    ai.active_profile = lambda cfg: {"id": "p", "name": "fake", "model": "fake", "vision": False}
    audit_log = []
    audit = lambda action, target="", detail="": audit_log.append((action, target, detail))  # noqa: E731
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s1", "cpu": [80, 90], "reason": "first"}}]
    cid = ai.start("admin", "admin", "sessA", "zh", "", "把 s1 的 CPU 阈值设为 80/90", None, audit)
    check("first change waits for approval", wait_status(cid, ("waiting",)) == "waiting")
    conn = mdb.connect()
    act = dict(conn.execute("SELECT * FROM ai_actions WHERE chat_id=? AND status='pending'", (cid,)).fetchone())
    view = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    conn.close()
    item = [x for x in view["items"] if x.get("action") == act["id"]][0]
    check("pending card offers remember", item.get("can_remember") is True and act["fingerprint"] == a1)
    # A6: a new message while waiting
    try:
        ai.start("admin", "admin", "sessA", "zh", cid, "另外一个问题", None, audit)
        refused = False
    except mdb.ValidationError as e:
        refused = "待确认" in str(e)
    check("A6 new message while waiting is refused with a clear message (nothing rejected)", refused)
    model.queue = [{"content": "好的"}]
    res = ai.decide(act["id"], "admin", "sessA", "zh", True, audit, {}, {"scope": "session", "days": 0})
    wait_status(cid, ("idle",))
    conn = mdb.connect()
    st = conn.execute("SELECT status FROM ai_actions WHERE id=?", (act["id"],)).fetchone()[0]
    grants = aigrants.list_active(conn, "admin")
    thr = conn.execute("SELECT v FROM meta WHERE v LIKE '%overrides%' AND v LIKE '%s1%'").fetchone()
    conn.close()
    check("approve + remember: applied and a session grant created", res["ok"] and st == "done" and len(grants) == 1
          and grants[0]["scope"] == "session", (st, grants))
    check("the change really applied (thresholds of s1)", thr is not None and '"s1"' in thr[0], thr)
    # same kind, other numbers -> runs without a card
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s1", "cpu": [85, 95], "reason": "second"}}, {"content": "已完成"}]
    ai.start("admin", "admin", "sessA", "zh", cid, "改成 85/95", None, audit)
    s2 = wait_status(cid, ("idle", "waiting"))
    conn = mdb.connect()
    last = dict(conn.execute("SELECT * FROM ai_actions WHERE chat_id=? ORDER BY id DESC LIMIT 1", (cid,)).fetchone())
    view = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    conn.close()
    auto = [x for x in view["items"] if x.get("action") == last["id"]][0]
    check("same kind with other numbers: applied without a card", s2 == "idle" and last["status"] == "done"
          and last["dedup_of"] == act["id"] and last["grant_id"] == grants[0]["id"], (s2, last["status"], last["dedup_of"]))
    check("auto run visible in the transcript with its scope", auto.get("auto", {}).get("scope") == "本次登录期间" and auto["state"] == "done")
    check("auto run audited", any(a[0] == "ai_config_auto" and "#%d" % act["id"] in a[2] for a in audit_log))
    check("model told it ran under the earlier approval", any("applied_under_earlier_approval" in json.dumps(m, ensure_ascii=False)
                                                              for m in model.seen[-1]))
    # other object still asks
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s2", "cpu": [85, 95], "reason": "third"}}]
    ai.start("admin", "admin", "sessA", "zh", cid, "s2 也一样", None, audit)
    check("other object: confirmation card again", wait_status(cid, ("waiting", "idle")) == "waiting")
    # A6: skip pending and send
    model.queue = [{"content": "好的"}]
    ai.start("admin", "admin", "sessA", "zh", cid, "算了，先不改 s2", None, audit, skip_pending=True)
    wait_status(cid, ("idle",))
    conn = mdb.connect()
    sk = conn.execute("SELECT status FROM ai_actions WHERE chat_id=? AND server_id='s2'", (cid,)).fetchone()[0]
    conn.close()
    told = any('"skipped"' in (m.get("content") or "") for m in model.seen[-1] if m.get("role") == "tool")
    check("A6 skipped (not rejected, not run) and the model is told", sk == "skipped" and told, (sk, told))
    check("A6 skipping audited", any(a[0] == "ai_actions_skipped" for a in audit_log))
    # rejection of the same kind ends the grant
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s2", "cpu": [70, 80], "reason": "fourth"}}]
    ai.start("admin", "admin", "sessA", "zh", cid, "s2 设为 70/80", None, audit)
    wait_status(cid, ("waiting",))
    conn = mdb.connect()
    p2 = conn.execute("SELECT id FROM ai_actions WHERE chat_id=? AND status='pending'", (cid,)).fetchone()[0]
    conn.close()
    model.queue = [{"content": "好"}]
    ai.decide(p2, "admin", "sessA", "zh", True, audit, {}, {"scope": "day"})
    wait_status(cid, ("idle",))
    model.queue = [{"tool": "set_thresholds", "args": {"server_id": "s2", "cpu": [60, 70], "reason": "fifth"}}]
    ai.start("admin", "admin", "sessA", "zh", cid, "s2 再改", None, audit)
    check("s2 remembered for the day: next change runs without a card", wait_status(cid, ("idle", "waiting")) == "idle")
    conn = mdb.connect()
    fp2 = aigrants.fingerprint("set_thresholds", {"server_id": "s2", "cpu": [1, 2]})
    conn.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, status, created_at, decided_at, kind, args, fingerprint) "
                 "VALUES(?, 'admin', 's2', 'set_thresholds', 'rejected', ?, ?, 'config', '{}', ?)", (cid, int(time.time()) + 1, int(time.time()) + 1, fp2))
    conn.commit()
    ok_after = aigrants.match(conn, "admin", "set_thresholds", fp2, "sessA", int(time.time()) + 2)
    conn.close()
    check("a rejection of the same kind ends the grant", ok_after is None)
    # commands are never remembered
    check("terminal commands never remembered (no fingerprint path)", "run_command" not in ai.CONFIG_NAMES)
    # web API
    check("grants endpoint and revoke route present", "/api/ai/grants" in open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read())
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
