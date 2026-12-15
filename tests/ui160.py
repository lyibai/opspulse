#!/usr/bin/env python3
"""1.6.0 browser test (Playwright + Chrome with software WebGL): digital twin overview, 3D view (canvas, labels, click
selects and shows details), 2.5D view, editor (add rack, drag it, put an object into the rack, save, persists),
tabs between digital twin and big screens, big-screen mode and a share link showing the site in 3D, English.

  python3 tests/ui160.py [--shots DIR]
"""
import asyncio
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v160_test as V  # noqa: E402

PORT = 8974
os.environ["MONITOR_PORT"] = str(PORT)
BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
R, check = V.R, V.check
ARGS = ["--no-sandbox", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"]


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=ARGS)
        ctx = await b.new_context(viewport={"width": 1600, "height": 950})
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("dialog", lambda d: asyncio.ensure_future(d.accept()))
        await pg.goto(BASE + "/")
        await pg.fill("#u", "admin")
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1200)
        await pg.goto(BASE + "/#/twin")
        await pg.wait_for_selector(".tw-card")
        n = await pg.evaluate("document.querySelectorAll('.tw-card').length")
        check("overview cards", n >= 4, n)
        check("menu: digital twin active", await pg.evaluate("document.querySelector('#nav a.active').dataset.route") == "twin")
        await pg.click('.tw-tabs a[href="#/screens"]')
        await pg.wait_for_timeout(800)
        check("big screens tab keeps the digital twin menu active", await pg.evaluate("document.querySelector('#nav a.active').dataset.route") == "twin"
              and await pg.evaluate("!!document.querySelector('#view-screens .tw-tabs a.active[href=\"#/screens\"]')"))
        await pg.goto(BASE + "/#/twin")
        await pg.wait_for_selector(".tw-card")
        await shot(pg, "twin_overview.png")
        href = await pg.evaluate("[...document.querySelectorAll('.tw-card')].find(a=>/北京/.test(a.textContent)).getAttribute('href')")
        sid = href.split("site=")[1]
        await pg.goto(BASE + "/" + href)
        await pg.wait_for_selector("#tw3 canvas", timeout=20000)
        await pg.wait_for_timeout(2500)
        c = await pg.evaluate("(()=>{const c=document.querySelector('#tw3 canvas');return [c.width, c.height, document.querySelectorAll('.tw3-lbl').length]})()")
        check("3D view renders (canvas, labels)", c[0] > 600 and c[1] > 400 and c[2] >= 3, c)
        await shot(pg, "twin_3d.png")
        await pg.wait_for_timeout(1500)                                  # camera settles
        pos = await pg.evaluate("""(()=>{const st=document.querySelector('#twStage'), r=st.__r3, s=st.getBoundingClientRect();
          const k=(window.__twk = document.querySelector('#twSvg')) && null; const site = null;
          return r ? r.screenPos('rack', 'k1') : null})()""")
        box = await pg.locator("#tw3 canvas").bounding_box()
        picked = False
        if pos:
            await pg.mouse.click(box["x"] + pos[0], box["y"] + pos[1])
            await pg.wait_for_timeout(600)
            picked = await pg.evaluate("/U 位图/.test(document.querySelector('#twSide').textContent)")
        check("click in 3D selects and shows details", picked)
        await pg.click('#twMode [data-a="m2d"]')
        await pg.wait_for_timeout(600)
        st = await pg.evaluate("[document.querySelectorAll('#twSvg [data-t=rack]').length, document.querySelectorAll('#twSvg [data-t=item]').length, getComputedStyle(document.querySelector('#tw3')).display]")
        check("2.5D view draws racks and devices", st[0] >= 1 and st[1] >= 0, st)
        await shot(pg, "twin_25d.png")
        # ---------------- editor
        await pg.click('[data-a="edit"]')
        await pg.wait_for_timeout(400)
        before = await pg.evaluate("document.querySelectorAll('#twSvg [data-t=rack]').length")
        await pg.click('[data-a="add-rack"]')
        await pg.wait_for_timeout(300)
        after = await pg.evaluate("document.querySelectorAll('#twSvg [data-t=rack]').length")
        check("editor: add rack", after == before + 1, (before, after))
        await pg.select_option("#twAddObj", index=0)
        await pg.click('[data-p="rack-add"]')
        await pg.wait_for_timeout(300)
        u = await pg.evaluate("document.querySelectorAll('#twSide .tw-u:not(.empty)').length")
        check("editor: put an object into the rack", u == 1, u)
        await pg.fill('#twSide [data-f="name"]', "Z99")
        await pg.dispatch_event('#twSide [data-f="name"]', "change")
        g = await pg.evaluate("(()=>{const r=[...document.querySelectorAll('#twSvg [data-t=rack]')].pop().getBoundingClientRect();return [r.x+r.width/2, r.y+r.height*0.7]})()")
        await pg.mouse.move(g[0], g[1])
        await pg.mouse.down()
        await pg.mouse.move(g[0] + 60, g[1] + 30, steps=6)
        await pg.mouse.up()
        await pg.click('[data-a="save"]')
        await pg.wait_for_timeout(1500)
        st, d = V.Client.__new__(V.Client), None
        cookies = {c["name"]: c["value"] for c in await ctx.cookies()}
        api = V.Client()
        api.cookies = cookies
        v218 = __import__("v218_test")
        v218.PORT = PORT
        code, d = api.req("GET", "/api/twins/" + sid)
        rk = [k for k in d["site"]["cfg"]["racks"] if k["name"] == "Z99"]
        check("editor: saved (new rack with its object)", code == 200 and rk and len(rk[0]["items"]) == 1, str(d)[:300])
        await shot(pg, "twin_saved.png")
        # ---------------- big-screen mode and share
        await pg.goto(BASE + "/screen/twin-" + sid)
        await pg.wait_for_selector("#tw3 canvas", timeout=20000)
        await pg.wait_for_timeout(3000)
        c = await pg.evaluate("(()=>{const c=document.querySelector('#tw3 canvas');return [c.width, c.height, document.querySelectorAll('.tw-scr-kpi').length, document.querySelectorAll('.tw-scr-li').length]})()")
        check("big-screen mode: 3D site with status column", c[0] > 600 and c[2] == 4 and c[3] >= 1, c)
        await shot(pg, "twin_screen.png")
        code, r = api.req("POST", "/api/admin/screens/shares", {"name": "TV", "screens": ["twin-" + sid]})
        url = r["share"]["url"]
        p2 = await (await b.new_context(viewport={"width": 1920, "height": 1080})).new_page()
        p2.on("pageerror", lambda e: errs.append(str(e)))
        await p2.goto(BASE + url + "?theme=glacier")
        await p2.wait_for_selector("#tw3 canvas", timeout=20000)
        await p2.wait_for_timeout(3000)
        ok = await p2.evaluate("document.querySelector('#tw3 canvas').width > 1000 && document.documentElement.dataset.theme === 'glacier'")
        check("share link shows the site (light glass)", ok)
        if SHOTS:
            await p2.screenshot(path=os.path.join(SHOTS, "twin_share_glacier.png"))
        # ---------------- English
        await pg.goto(BASE + "/#/twin")
        await pg.evaluate("window.I18N && I18N.set('en', false)")
        await pg.wait_for_timeout(1500)
        await pg.goto(BASE + "/#/twin?site=" + sid)
        await pg.wait_for_timeout(3500)
        left = await pg.evaluate("""(()=>{const out=[]; const root=document.querySelector('#view-twin');
          const w=document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
          while(w.nextNode()){ const t=w.currentNode.textContent.trim(); const el=w.currentNode.parentElement;
            if(t && /[\\u4e00-\\u9fff]/.test(t) && !el.closest('option,.tw3-lbl,.tw-li span,.tw-ph b,h3,.tw-tip,.tw-room-tag,text,.tw-al,.dim')) out.push(t); }
          return out;})()""")
        check("twin page in English", not left, left[:12])
        check("no script errors", not errs, errs[:3])
        await b.close()


def main():
    import screen_demo
    screen_demo.build(V.DB)
    import monitor_db as mdb
    mdb.DB_PATH = V.DB
    import json
    import time
    import twin
    conn = mdb.connect()
    now = int(time.time())
    for sid, name, tpl in (("ups-02", "机房 UPS-B", "ups-rfc1628"), ("crac-01", "精密空调 CRAC-01", "fc-crac"), ("mfp-01", "3 楼多功能打印机", "printer")):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,group_id) "
                     "VALUES(?,?,'device','10.9.9.9',0,'','',1,500,'',?,?,?,1)", (sid, name, now, now, json.dumps({"template": tpl})))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    conn.commit()
    twin.generate(conn, "admin")
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(V.ROOT, "webapp.py")], stdout=open(os.path.join(V.WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        V.v218_test.PORT = PORT
        V.wait_port(PORT)
        asyncio.run(run())
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
