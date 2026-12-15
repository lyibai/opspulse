#!/usr/bin/env python3
"""2.0 browser test (Playwright + Chrome): System → Collector nodes (create, token shown once with the install command,
assign a group, status), the object form offers the node, the admin object list has search and pages, the overview
refreshes incrementally (a changed object updates without a full reload), English.

  python3 tests/ui200.py [--shots DIR]
"""
import asyncio
import json
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v200_test as V  # noqa: E402

SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
BASE = "http://127.0.0.1:%d" % V.PORT
R, check = V.R, V.check


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        pg = await (await b.new_context(viewport={"width": 1500, "height": 950})).new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(BASE + "/")
        await pg.fill("#u", "admin")
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1500)
        # ---- collector nodes
        await pg.goto(BASE + "/#/system")
        await pg.wait_for_selector("#nodesSec")
        await pg.click("#nodeAdd")
        await pg.fill("#nd_id", "bne-dc1")
        await pg.fill("#nd_name", "Brisbane DC")
        await pg.click("#dlgFoot .btn.primary")
        await pg.wait_for_timeout(1200)
        cmd = await pg.evaluate("(document.querySelector('#dlgBody textarea')||{}).value || ''")
        check("token shown once with the one-line install command", "--node --central" in cmd and "opn_" in cmd, cmd[:120])
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "node_token.png"))
        await pg.click("#dlgFoot .btn")
        await pg.wait_for_timeout(600)
        row = await pg.evaluate("[...document.querySelectorAll('#nodesSec tr[data-node]')].map(t=>t.textContent)")
        check("node listed (offline until it reports)", len(row) == 1 and "Brisbane DC" in row[0], row)
        await pg.click('#nodesSec tr[data-node="bne-dc1"] [data-na="assign"]')
        await pg.wait_for_timeout(800)
        await pg.select_option("#nd_grp", index=0)
        await pg.click("#dlgFoot .btn.primary")
        await pg.wait_for_timeout(1200)
        objs = await pg.evaluate("document.querySelector('#nodesSec tr[data-node=\"bne-dc1\"] td[data-l=\"监控对象\"]').textContent")
        check("group assigned from the console", int(objs) == 7, objs)
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "nodes.png"))
        # ---- object form and list
        await pg.goto(BASE + "/#/servers")
        await pg.wait_for_selector("#srvAdminTable tr[data-id]")
        await pg.click('#srvAdminTable tr[data-id="a0"] [data-act="edit"]')
        await pg.wait_for_selector("#f_node")
        sel = await pg.evaluate("document.querySelector('#f_node').value")
        opts = await pg.evaluate("[...document.querySelectorAll('#f_node option')].map(o=>o.value)")
        check("object form: collection by the node", sel == "bne-dc1" and "" in opts, (sel, opts))
        await pg.click("#dlgClose")
        # many objects -> search and pages
        c = sqlite3.connect(V.DB)
        now = int(time.time())
        c.executemany("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp) "
                      "VALUES(?,?,'ssh','198.18.9.9',22,'m','',0,?,'',?,?,'')", [("x%03d" % i, "Extra %03d" % i, 900 + i, now, now) for i in range(300)])
        c.commit()
        await pg.goto(BASE + "/#/overview")
        await pg.goto(BASE + "/#/servers")
        await pg.wait_for_selector("#srvAdminQ")
        n = await pg.evaluate("document.querySelectorAll('#srvAdminTable tr[data-id]').length")
        check("admin list: 200 per page", n == 200, n)
        await pg.click('#srvAdminTable [data-pg="1"]')
        await pg.wait_for_timeout(300)
        n2 = await pg.evaluate("document.querySelectorAll('#srvAdminTable tr[data-id]').length")
        total = c.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
        check("admin list: second page", n2 == total - 200, (n2, total))
        await pg.fill("#srvAdminQ", "Extra 12")
        await pg.wait_for_timeout(600)
        n3 = await pg.evaluate("document.querySelectorAll('#srvAdminTable tr[data-id]').length")
        check("admin list: search", n3 == 10, n3)
        # ---- incremental overview
        reqs = []
        pg.on("request", lambda r: reqs.append(r.url) if "/api/latest" in r.url else None)
        await pg.goto(BASE + "/#/overview")
        await pg.wait_for_timeout(2500)
        c.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?, 'b2', 1, ?, NULL, ?)",
                  (int(time.time()), json.dumps({"cpu_pct": 42, "mem_pct": 33, "hostname": "renamed-host"}), json.dumps({"cpu_pct": 42})))
        c.commit()
        await pg.wait_for_timeout(6000)
        await pg.evaluate("window.Mon.refresh && window.Mon.refresh()")
        await pg.wait_for_timeout(2500)
        host = await pg.evaluate("((window.Mon.latest()['b2']||{}).data||{}).hostname || ''")
        check("overview asks for changes only", any("since=" in u and not u.endswith("since=0") for u in reqs), reqs[-3:])
        check("changed object updated without a full reload", host == "renamed-host", host)
        # ---- English
        await pg.evaluate("I18N.set('en', false)")
        await pg.wait_for_timeout(1500)
        await pg.goto(BASE + "/#/system")
        await pg.wait_for_selector("#nodesSec tr[data-node]")
        h = await pg.evaluate("document.querySelector('#nodesSec h2').textContent")
        check("English: Collector nodes", h.strip() == "Collector nodes", h)
        check("no script errors", not errs, errs[:3])
        await b.close()


def main():
    V.seed()
    web = V.start()
    try:
        asyncio.run(run())
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
