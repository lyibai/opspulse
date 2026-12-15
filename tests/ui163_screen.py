#!/usr/bin/env python3
"""1.6.3 big screens: built-in "云资源" screen (every cloud widget has data), hover tooltips and click-to-drill details on
the cloud and the existing screens, drill inside the panel and back, a shared link (no IP addresses, nothing outside its
scope), phone width.

  python3 tests/ui163_screen.py [--shots DIR]
"""
import asyncio
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import v218_test as V  # noqa: E402
from v218_test import check, R  # noqa: E402

PORT = 8962
V.PORT = PORT
WORK = tempfile.mkdtemp(prefix="ui163s_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_PORT": str(PORT), "MONITOR_SECRET": "ui163s-" + "s" * 30})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
CLOUD_W = ["cloud_overview", "cloud_trend", "cloud_accounts", "cloud_providers", "cloud_heat", "cloud_spend", "cloud_types",
           "cloud_top", "cloud_regions", "cloud_expiry", "cloud_idle"]


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


async def run(cookies, share_tok):
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1920, "height": 1080})
        await ctx.add_cookies([{"name": k, "value": v, "url": BASE} for k, v in cookies.items()])
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(BASE + "/screen/cloud")
        await pg.wait_for_selector('.pn[data-id] .pn-b')
        await pg.wait_for_timeout(3000)
        types = await pg.evaluate("""(()=>{const out={};document.querySelectorAll('.pn[data-id]').forEach(p=>{const t=(p.querySelector('.wtag')||{}).textContent||'';
            out[p.dataset.id]=[t, !!p.querySelector('.pn-b .empty'), p.querySelector('.pn-b').innerHTML.length]});return out})()""")
        empty = {k: v for k, v in types.items() if v[1] or v[2] < 40}
        check("cloud screen: all %d panels have data" % len(types), len(types) == 12 and not empty, empty)
        kp = await pg.evaluate("[...document.querySelectorAll('.kpi .v b')].map(b=>b.textContent)")
        check("cloud KPIs filled", len(kp) == 8 and all(x not in ("--", "") for x in kp), kp)
        await shot(pg, "screen_cloud.png")
        # hover tooltip on a heat tile
        tile = pg.locator('.tile[data-d^="c:"]').first
        await tile.hover()
        await pg.wait_for_timeout(250)
        tip = await pg.evaluate("[document.querySelector('.dd-tip.on') ? document.querySelector('.dd-tip').textContent : '']")
        check("hover shows a tooltip with name and load", tip[0] and ("CPU" in tip[0] or "停止" in tip[0]), tip)
        # hover on the trend chart shows the values at that time
        box = await pg.locator('.pn:has(.wtag:text-matches("云主机负载趋势")) svg').bounding_box()
        await pg.mouse.move(box["x"] + box["width"] * .6, box["y"] + box["height"] * .5)
        await pg.wait_for_timeout(250)
        tip = await pg.evaluate("document.querySelector('.dd-tip.on') ? document.querySelector('.dd-tip').textContent : ''")
        check("hover on the trend shows time and values", ":" in tip and "%" in tip, tip)
        # click -> details
        await tile.click()
        await pg.wait_for_selector(".dd.on")
        d = await pg.evaluate("[document.querySelector('.dd-t b').textContent, document.querySelectorAll('.dd-kv').length, document.querySelector('.dd-body').textContent]")
        check("click opens the resource details", d[1] >= 8 and ("规格" in d[2] or "Spec" in d[2]), d[:2])
        await shot(pg, "screen_cloud_detail.png")
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        # account -> resources -> one resource -> back
        await pg.click('.al[data-d^="ca:"]')
        await pg.wait_for_selector(".dd.on .dd-it[data-d]")
        n = await pg.evaluate("document.querySelectorAll('.dd.on .dd-it[data-d]').length")
        check("account details list its resources", n >= 3, n)
        await pg.click(".dd.on .dd-it[data-d]")
        await pg.wait_for_timeout(300)
        check("drill into a resource inside the panel", await pg.evaluate("!!document.querySelector('.dd.on [data-dd-back]') && document.querySelectorAll('.dd-kv').length >= 8"))
        await pg.click("[data-dd-back]")
        await pg.wait_for_timeout(300)
        check("back returns to the account", await pg.evaluate("document.querySelectorAll('.dd.on .dd-it[data-d]').length") == n)
        await pg.click("[data-dd-close]")
        # KPI drill
        await pg.click('.kpi[data-d="k:cloud_spend"]')
        await pg.wait_for_selector(".dd.on")
        body = await pg.evaluate("document.querySelector('.dd-body').textContent")
        check("spend KPI shows this / last month, budgets and bill items", ("上月" in body or "Last month" in body) and ("预算" in body or "Budget" in body), body[:200])
        await pg.keyboard.press("Escape")
        await pg.click('.kpi[data-d="k:cloud_expiring"]')
        await pg.wait_for_timeout(300)
        check("expiring KPI lists resources with days left", await pg.evaluate("document.querySelectorAll('.dd.on .dd-it[data-d^=\"c:\"]').length") >= 1)
        await pg.keyboard.press("Escape")
        # existing screens: object, alert, ticket, KPI
        await pg.goto(BASE + "/screen/overview")
        await pg.wait_for_selector('.br[data-d^="s:"]')
        await pg.wait_for_timeout(1500)
        await pg.click('.br[data-d^="s:"]')
        await pg.wait_for_selector(".dd.on")
        check("TOP N bar opens the object (CPU, memory, alerts)", await pg.evaluate("/CPU/.test(document.querySelector('.dd-body').textContent) && document.querySelectorAll('.dd-kv').length >= 3"))
        await pg.keyboard.press("Escape")
        if await pg.evaluate("!!document.querySelector('.al[data-d^=\"a:\"]')"):
            await pg.click('.al[data-d^="a:"]')
            await pg.wait_for_selector(".dd.on")
            check("alert opens with its object", await pg.evaluate("!!document.querySelector('.dd.on .dd-msg') && !!document.querySelector('.dd.on .dd-it[data-d]')"))
            await pg.keyboard.press("Escape")
        await pg.click('.kpi[data-d="k:online"]')
        await pg.wait_for_selector(".dd.on")
        check("online KPI lists the objects", await pg.evaluate("document.querySelectorAll('.dd.on .dd-it[data-d^=\"s:\"]').length") >= 3)
        await shot(pg, "screen_overview_drill.png")
        await pg.keyboard.press("Escape")
        await pg.goto(BASE + "/screen/command")
        await pg.wait_for_timeout(2500)
        if await pg.evaluate("!!document.querySelector('.tk[data-d]')"):
            await pg.click('.tk[data-d]')
            await pg.wait_for_selector(".dd.on")
            check("ticket opens its details", await pg.evaluate("/P[1-4]/.test(document.querySelector('.dd-body').textContent)"))
        # shared link: public data, no IP addresses
        sp = await ctx.new_page()
        await sp.goto(BASE + "/s/" + share_tok)
        await sp.wait_for_selector('.tile[data-d^="c:"]', timeout=20000)
        await sp.wait_for_timeout(1500)
        await sp.click('.tile[data-d^="c:"]')
        await sp.wait_for_selector(".dd.on")
        body = await sp.evaluate("document.querySelector('.dd-body').textContent")
        check("shared link: details without IP addresses", "IP" not in body and "10." not in body, body[:300])
        await sp.close()
        # phone width
        await pg.set_viewport_size({"width": 400, "height": 820})
        await pg.goto(BASE + "/screen/cloud")
        await pg.wait_for_timeout(2500)
        await pg.click('.kpi[data-d="k:cloud_res"]')
        await pg.wait_for_timeout(400)
        r = await pg.evaluate("(()=>{const e=document.querySelector('.dd.on');if(!e)return null;const b=e.getBoundingClientRect();return [b.left,b.right,innerWidth]})()")
        check("phone: details panel fits the screen", r and r[0] >= 0 and r[1] <= r[2], r)
        await shot(pg, "screen_cloud_phone.png")
        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import screen_demo
    screen_demo.build(DB)
    import monitor_db as mdb
    mdb.DB_PATH = DB
    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("DELETE FROM users WHERE username='admin'")
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), int(time.time())))
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        V.wait_port(PORT)
        a = V.Client()
        check("login", a.login("admin", "Pass-admin-12345")[0] == 200)
        st, r = a.req("GET", "/api/screens")
        check("built-in cloud screen listed", "cloud" in [x["id"] for x in r.get("screens", [])], r)
        st, r = a.req("POST", "/api/admin/screens/shares", {"screens": ["cloud"], "name": "Cloud"})
        tok = r.get("share", {}).get("token", "")
        check("share created", bool(tok), r)
        asyncio.run(run(a.cookies, tok))
    finally:
        web.terminate()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
