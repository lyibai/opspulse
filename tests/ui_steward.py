#!/usr/bin/env python3
"""1.6.3 AI steward coverage (Playwright + Chrome): every page of the console shows the floating "✦ AI" button, every page
whose settings are a form lets the drawer read that form, and every "add / new" dialog with a form has "✦ AI 帮填" in its
header. Prints the pages and dialogs it visited so a new page without the assistant shows up here.

  python3 tests/ui_steward.py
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
WORK = tempfile.mkdtemp(prefix="uistw_")
PORT = 8966
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "uistw-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "uistw-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})
BASE = "http://127.0.0.1:%d" % PORT
# buttons that open a form dialog for something new (not actions with side effects)
ADD_RE = r"^\s*(＋|\+|添加|新建|新增)"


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
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1500)
        routes = await pg.evaluate("[...new Set([...document.querySelectorAll('nav a[href^=\"#/\"], .nav a[href^=\"#/\"], #nav a[href^=\"#/\"]')]"
                                   ".map(a=>a.getAttribute('href').split('?')[0]))]")
        routes = [r for r in routes if r not in ("#/ai",)]
        check("navigation found", len(routes) >= 10, routes)
        no_fab, no_read, dialogs, no_btn = [], [], [], []
        for r in routes:
            await pg.goto(BASE + "/" + r)
            await pg.wait_for_timeout(1300)
            fab = await pg.evaluate("(()=>{const b=document.getElementById('aidFab');return !!b && !b.hidden})()")
            if not fab:
                no_fab.append(r)
            n = await pg.evaluate("(()=>{const v=document.querySelector('.view:not([hidden])');return v?v.querySelectorAll("
                                  "'input:not([type=hidden]):not([type=checkbox]),select,textarea').length:0})()")
            if n >= 3 and fab:
                await pg.click("#aidFab")
                await pg.wait_for_timeout(400)
                txt = await pg.evaluate("document.getElementById('aidBody').textContent")
                if not ("个字段" in txt or "fields of this form" in txt):
                    no_read.append(r)
                await pg.click("#aidClose")
            # "add" dialogs
            labels = await pg.evaluate("(re=>[...document.querySelectorAll('.view:not([hidden]) button')].filter(b=>b.offsetParent && new RegExp(re).test(b.textContent))"
                                       ".map(b=>b.textContent.trim()).slice(0,6))(%s)" % json.dumps(ADD_RE))
            for lab in labels:
                btn = pg.locator(".view:not([hidden]) button", has_text=lab).first
                try:
                    await btn.click(timeout=3000)
                except Exception:  # noqa: BLE001
                    continue
                await pg.wait_for_timeout(500)
                st = await pg.evaluate("""(()=>{const m=document.getElementById('dlg');if(!m||m.closest('[hidden]')||m.hidden)return null;
                    const body=document.getElementById('dlgBody');const n=body.querySelectorAll('input:not([type=hidden]):not([type=checkbox]),select,textarea').length;
                    const a=document.getElementById('dlgAi');return [document.getElementById('dlgTitle').textContent, n, !!a && !a.hidden]})()""")
                if st:
                    dialogs.append("%s → %s" % (r, st[0]))
                    if st[1] >= 2 and not st[2]:
                        no_btn.append("%s → %s" % (r, st[0]))
                    await pg.keyboard.press("Escape")
                    await pg.wait_for_timeout(300)
        print("pages:", " ".join(routes))
        print("dialogs:", " | ".join(dialogs))
        check("every page shows the floating AI button", not no_fab, no_fab)
        check("every settings form can be read by the drawer", not no_read, no_read)
        check("several add / new dialogs visited", len(dialogs) >= 6, dialogs)
        check("every add / new dialog with a form has ✦ AI 帮填", not no_btn, no_btn)
        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "active": "abcd1234", "profiles": [
        {"id": "abcd1234", "kind": "custom", "name": "mock", "base_url": "http://127.0.0.1:9/v1", "api_key": "test-key-123", "model": "mock"}]}))
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT)
    try:
        wait_port(PORT)
        asyncio.run(run())
    finally:
        web.terminate()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
