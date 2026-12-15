#!/usr/bin/env python3
"""1.6.7 browser test (Playwright + Chrome): approving AI changes from the AI drawer (the approval used to open
underneath the drawer, so it could not be confirmed), dialogs opened while the drawer is open stay on top, the
"去确认" link closes the drawer, and the one-click approval of everything the AI is waiting on (all chats + external
agent requests).

  python3 tests/ui167_ai.py [--shots DIR]
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
WORK = tempfile.mkdtemp(prefix="ui167_")
PORT, LLM = 8971, 8972
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui167-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui167-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})

BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
PW = "Pass-admin-12345"


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


def queue(items):
    json.dump(items, open(os.path.join(WORK, "queue.json"), "w"))


def meta(k):
    import monitor_db as mdb
    conn = mdb.connect()
    try:
        r = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return json.loads(r[0]) if r else {}
    finally:
        conn.close()


async def wait(pg, js, n=60):
    for _ in range(n):
        if await pg.evaluate(js):
            return True
        await pg.wait_for_timeout(250)
    return False


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 900})
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(BASE + "/")
        await pg.fill("#u", "admin")
        await pg.fill("#p", PW)
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1200)

        # ---- 1. approve inside the drawer
        await pg.goto(BASE + "/#/servers")
        await pg.wait_for_timeout(800)
        queue([{"tool": "set_retention", "args": {"snapshot_days": 60, "reason": "保留两个月"}}, {"content": "已改好。"}])
        await pg.click("#aidFab")
        await pg.wait_for_selector("#aiDrawer:not([hidden])")
        await pg.fill("#aidText", "把快照保留改成 60 天")
        await pg.click("#aidSend")
        ok = await wait(pg, "!!document.querySelector('#aiDrawer [data-aid-ok]')")
        check("drawer: pending change shows approve / reject buttons", ok, await pg.evaluate("document.getElementById('aidBody').innerHTML.slice(0,1500)"))
        check("drawer: one-click bar shows the waiting count", await wait(pg, "!document.getElementById('aidPend').hidden && /2/.test(document.getElementById('aidPend').textContent)"),
              await pg.evaluate("fetch('/api/ai/pending').then(r=>r.text())"))
        await pg.click("#aiDrawer [data-aid-ok]")
        await pg.wait_for_selector("#aidApprove .aid-approve")
        top = await pg.evaluate("""(()=>{const e=document.querySelector('#aidApprove .aid-approve [data-x="1"]');const r=e.getBoundingClientRect();
            const hit=document.elementFromPoint(r.left+r.width/2, r.top+r.height/2);return !!hit && (hit===e || e.contains(hit))})()""")
        check("drawer: approval shown inside the drawer and clickable (not underneath it)", top)
        await shot(pg, "drawer_approve.png")
        await pg.fill("#aidApprove #ai_pw", PW)
        await pg.click('#aidApprove [data-x="1"]')
        ok = await wait(pg, "!document.querySelector('#aidApprove .aid-approve') && !document.querySelector('#aiDrawer [data-aid-ok]')")
        check("drawer: approved, buttons gone", ok)
        await pg.wait_for_timeout(500)
        check("change applied", meta("storage").get("snapshot_days") == 60, meta("storage"))
        # ---- 2. a dialog opened while the drawer is open sits on top of it
        await pg.evaluate("void window.Mon.confirmDlg('t', 'x', 'OK')")
        await pg.wait_for_selector("#dlg:not([hidden])")
        z = await pg.evaluate("[+getComputedStyle(document.getElementById('dlg')).zIndex, +getComputedStyle(document.getElementById('aiDrawer')).zIndex]")
        check("dialog above the drawer while it is open", z[0] > z[1], z)
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(200)
        # ---- 3. a pending change, then "open in the AI page" closes the drawer
        queue([{"tool": "set_weekly_report", "args": {"enabled": True, "weekday": 1, "hour": 9, "reason": "周一早上"}}, {"content": "好的"}])
        await pg.click("#aiDrawer #aidNew")
        await pg.fill("#aidText", "周报改成周一 9 点")
        await pg.click("#aidSend")
        await wait(pg, "!!document.querySelector('#aiDrawer .aid-go')")
        await pg.click("#aiDrawer .aid-go")
        await pg.wait_for_timeout(900)
        check("'open in the AI page' closes the drawer", await pg.evaluate("document.getElementById('aiDrawer').hidden && /#\\/ai/.test(location.hash)"))
        await wait(pg, "!!document.querySelector('#view-ai [data-approve]') || !!document.querySelector('[data-approve]')")
        await pg.click("[data-approve]")
        await pg.wait_for_selector("#dlg:not([hidden])")
        check("AI page approval dialog is visible", await pg.evaluate("""(()=>{const e=document.querySelector('#dlgFoot .primary,#dlgFoot .danger');const r=e.getBoundingClientRect();
            const hit=document.elementFromPoint(r.left+r.width/2, r.top+r.height/2);return !!hit && (hit===e||e.contains(hit))})()"""))
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(200)
        # ---- 4. one-click approval of several chats + an external agent request
        queue([{"tool": "set_retention", "args": {"snapshot_days": 90, "reason": "三个月"}}, {"content": "ok"}])
        await pg.click("[data-new]")
        await pg.fill("#aiText", "快照保留 90 天")
        await pg.press("#aiText", "Enter")
        await wait(pg, "document.querySelectorAll('[data-approve]').length >= 1")
        queue([{"tool": "add_server", "args": {"name": "sw1", "conn_type": "snmp", "host": "10.0.0.9", "reason": "交换机"}}, {"content": "ok"}])
        await pg.click("[data-new]")
        await pg.fill("#aiText", "添加交换机 10.0.0.9")
        await pg.press("#aiText", "Enter")
        await wait(pg, "document.querySelectorAll('[data-approve]').length >= 1")
        await pg.wait_for_timeout(500)
        await pg.evaluate("location.hash='#/servers'")
        await pg.wait_for_timeout(300)
        await pg.evaluate("location.hash='#/ai'")
        ok = await wait(pg, "!document.querySelector('[data-pending]').hidden && /4/.test(document.querySelector('[data-pending]').textContent)")
        check("AI page: '4 waiting · approve all' (three AI changes in three chats + one agent request)", ok,
              await pg.evaluate("document.querySelector('[data-pending]').textContent"))
        await pg.click("[data-pending]")
        await pg.wait_for_selector(".ai-bulk")
        st = await pg.evaluate("[document.querySelectorAll('.ai-bulk [data-id]').length, document.querySelectorAll('.ai-bulk [data-id]:disabled').length, document.querySelectorAll('.ai-bulk [data-fix]').length]")
        check("approve-all lists every item; the one needing a community is not selectable; agent request listed", st == [3, 1, 1], st)
        await shot(pg, "approve_all.png")
        await pg.locator("#dlgFoot button", has_text="确认所选").click()
        ok = await wait(pg, "document.getElementById('dlg').hidden")
        check("approve-all done (within the 10-minute verification window)", ok, await pg.evaluate("(document.getElementById('ai_err')||{}).textContent"))
        await pg.wait_for_timeout(1500)
        r = await pg.evaluate("fetch('/api/ai/pending').then(r=>r.json())")
        check("only the item needing a community is still waiting", len(r["items"]) == 1 and r["items"][0]["name"] == "add_server" and not r["fixes"], r)
        import monitor_db as mdb
        conn = mdb.connect()
        try:
            st = conn.execute("SELECT status FROM fix_requests WHERE id='FX-TEST1'").fetchone()[0]
            au = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ai_approve_all'").fetchone()[0]
        finally:
            conn.close()
        check("agent request approved", st not in ("pending",), st)
        check("audited", au == 1, au)
        # mobile: approve-all dialog fits
        await pg.set_viewport_size({"width": 390, "height": 800})
        await pg.wait_for_timeout(300)
        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password(PW), now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "active": "abcd1234", "profiles": [
        {"id": "abcd1234", "kind": "custom", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "api_key": "test-key-123", "model": "mock"}]}))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('web1','web1','ssh','10.0.0.1',22,'r','',1,1,'',?,?)", (now, now))
    import agentapi
    agentapi.ensure_schema(conn)
    plan = {"kind": "ops", "title": "重启 nginx", "summary": "重启 web1 上的 nginx", "servers": []}
    conn.execute("INSERT INTO fix_requests(id, kind, plan, status, created_at, token_name, reason) VALUES('FX-TEST1','ops',?,'pending',?,'opsbot','测试')",
                 (json.dumps(plan), now))
    conn.commit()
    conn.close()
    llm = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT)
    try:
        wait_port(PORT)
        wait_port(LLM)
        asyncio.run(run())
    finally:
        web.terminate()
        llm.terminate()
    print("%d/%d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
