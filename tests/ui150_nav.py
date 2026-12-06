#!/usr/bin/env python3
"""v2.19 sidebar groups (Playwright + Chrome): Overview always open, other groups fold by clicking their title, first visit
opens only the current page's group, choices survive a reload, opening a page unfolds its group, icon-only sidebar shows
every item, keyboard (Enter), command palette "expand / collapse all", English.

  python3 tests/ui150_nav.py [--shots DIR]
"""
import asyncio
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v150_test as V  # noqa: E402

PORT = 8990
os.environ["MONITOR_PORT"] = str(PORT)
BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
R, check = V.R, V.check
STATE = """[...document.querySelectorAll('#nav .nav-group')].filter(g=>!g.hidden).map(g=>({sec:(g.querySelector('.nav-sec')||{}).textContent.trim(),
  foldable:g.classList.contains('foldable'), folded:g.classList.contains('folded'),
  shown:[...g.querySelectorAll('a[data-route]')].filter(a=>a.offsetParent!==null).length}))"""


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 900})
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(BASE + "/")
        await pg.evaluate("localStorage.setItem('monitor_theme','light')")
        await pg.fill("#u", "admin")
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1500)
        st = await pg.evaluate(STATE)
        check("Overview always open, not foldable", not st[0]["foldable"] and st[0]["shown"] >= 3, st[0])
        check("first visit: other groups folded", all(g["folded"] and g["shown"] == 0 for g in st[1:]) and len(st) >= 5, st)
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "nav_folded.png"), clip={"x": 0, "y": 0, "width": 260, "height": 900})
        await pg.click("#nav .nav-group:nth-child(2) .nav-sec")
        st = await pg.evaluate(STATE)
        check("click a title: the group opens", not st[1]["folded"] and st[1]["shown"] >= 3, st[1])
        await pg.focus("#nav .nav-group:nth-child(3) .nav-sec")
        await pg.keyboard.press("Enter")
        st = await pg.evaluate(STATE)
        check("keyboard Enter toggles", not st[2]["folded"], st[2])
        await pg.reload()
        await pg.wait_for_timeout(1200)
        st2 = await pg.evaluate(STATE)
        check("choices kept after reload", [g["folded"] for g in st2] == [g["folded"] for g in st], (st, st2))
        await pg.goto(BASE + "/#/system")
        await pg.wait_for_timeout(600)
        st = await pg.evaluate(STATE)
        grp = [g for g in st if g["shown"] and g["foldable"] and not g["folded"]]
        check("opening a page unfolds its group", await pg.evaluate("document.querySelector('#nav a.active').offsetParent !== null"), st)
        await pg.click("#sideToggle")
        await pg.wait_for_timeout(300)
        hid = await pg.evaluate("[...document.querySelectorAll('#nav a[data-route]:not([hidden])')].filter(a=>a.offsetParent===null).length")
        check("icon-only sidebar shows every item", hid == 0, hid)
        await pg.click("#sideToggle")
        await pg.keyboard.press("Control+k")
        await pg.wait_for_timeout(300)
        await pg.keyboard.type("收起全部菜单")
        await pg.wait_for_timeout(300)
        await pg.keyboard.press("Enter")
        await pg.wait_for_timeout(300)
        st = await pg.evaluate(STATE)
        check("palette: collapse all (current page's group stays open)",
              sum(1 for g in st if g["foldable"] and not g["folded"]) == 1 and await pg.evaluate("document.querySelector('#nav a.active').offsetParent !== null"), st)
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "nav_one_open.png"), clip={"x": 0, "y": 0, "width": 260, "height": 900})
        await pg.evaluate("window.I18N && I18N.set('en', false)")
        await pg.wait_for_timeout(1500)
        t = await pg.evaluate("document.querySelector('#nav .nav-group.foldable .nav-sec').title")
        check("English tooltip", t == "Click to collapse / expand", t)
        check("no script errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    V.seed(mdb)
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
