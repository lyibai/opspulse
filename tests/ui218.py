#!/usr/bin/env python3
"""1.4.0 browser test (Playwright + Chrome): big screens render without errors in every colour scheme and at
1920x1080 / 3840x2160 / 1366x768 / 2560x1080 / portrait (fills the window, no scroll bars), drag & drop editor (move,
resize, add, save, undo), share link with password gate, console pages (screens, tickets: create / comment, on-call,
integration settings), English interface.

  python3 tests/ui218.py
"""
import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="ui218_")
PORT = 8967
DB = os.path.join(WORK, "monitor.db")
BASE = "http://127.0.0.1:%d" % PORT
R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:300]))


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1920, "height": 1080})
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("dialog", lambda d: asyncio.ensure_future(d.accept()))
        await pg.goto(BASE + "/")
        await pg.fill("#u", "admin")
        await pg.fill("#p", "Bootstrap-Pass-1")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1500)
        # ---------- render every built-in screen in every scheme
        for sid in ("overview", "resources", "command"):
            for th in ("cyan", "violet", "emerald", "amber", "glacier"):
                await pg.goto("%s/screen/%s?theme=%s" % (BASE, sid, th))
                for _ in range(60):
                    if await pg.evaluate("document.querySelectorAll('.pn[data-id] .pn-b').length>0 && "
                                         "[...document.querySelectorAll('.pn[data-id] .pn-b')].every(b=>b.innerHTML.length>0)"):
                        break
                    await pg.wait_for_timeout(250)
            st = await pg.evaluate("""({theme:document.documentElement.dataset.theme, n:document.querySelectorAll('.pn[data-id]').length,
              failed:[...document.querySelectorAll('.empty')].filter(e=>/渲染失败/.test(e.textContent)).length})""")
            check("screen %s renders (%d widgets)" % (sid, st["n"]), st["n"] >= 9 and st["failed"] == 0 and st["theme"] == "glacier", st)
        check("no script errors on screens", not errs, errs[:3])
        # ---------- sizes: fills the window, no scrolling
        for w, h in ((3840, 2160), (1366, 768), (2560, 1080), (1080, 1920)):
            await pg.set_viewport_size({"width": w, "height": h})
            await pg.goto(BASE + "/screen/overview")
            await pg.wait_for_timeout(1500)
            m = await pg.evaluate("""(()=>{const g=document.querySelector('#gm').getBoundingClientRect(), f=document.querySelector('.ft').getBoundingClientRect();
              return {sw:document.documentElement.scrollWidth, sh:document.documentElement.scrollHeight, ft:f.bottom, gw:g.width, k:getComputedStyle(document.documentElement).getPropertyValue('--k')}})()""")
            check("%dx%d fills the window without scrolling" % (w, h), m["sw"] <= w and m["sh"] <= h and abs(m["ft"] - h) < 2 and m["gw"] > w * 0.9, m)
        await pg.set_viewport_size({"width": 1920, "height": 1080})
        # ---------- editor
        await pg.goto(BASE + "/screen/command?edit=1")
        await pg.wait_for_selector("#ed")
        await pg.wait_for_timeout(800)
        w9 = pg.locator('.pn[data-id="w9"]')
        bx = await w9.bounding_box()
        await pg.mouse.move(bx["x"] + bx["width"] - 4, bx["y"] + bx["height"] - 4)
        await pg.mouse.down()
        await pg.mouse.move(bx["x"] + bx["width"] * 0.55, bx["y"] + bx["height"] - 4, steps=6)
        await pg.mouse.up()
        await pg.wait_for_timeout(300)
        size = await pg.evaluate("document.querySelector('.pn[data-id=\"w9\"]').getAttribute('style')")
        check("resize by dragging the corner", "span 3" in size or "span 4" in size, size)
        bx = await w9.bounding_box()
        await pg.mouse.move(bx["x"] + bx["width"] / 2, bx["y"] + bx["height"] / 2)
        await pg.mouse.down()
        await pg.mouse.move(bx["x"] + bx["width"] / 2 + bx["width"] * 0.5, bx["y"] + bx["height"] / 2, steps=6)
        await pg.mouse.up()
        await pg.wait_for_timeout(300)
        pos = await pg.evaluate("document.querySelector('.pn[data-id=\"w9\"]').getAttribute('style')")
        check("move by dragging", "grid-column:20" in pos or "grid-column:21" in pos or "grid-column:22" in pos, pos)
        await pg.mouse.move(bx["x"] + 20, bx["y"] + 20)
        await pg.mouse.down()
        await pg.mouse.move(bx["x"] - 500, bx["y"] - 300, steps=6)
        await pg.mouse.up()
        await pg.wait_for_timeout(300)
        back = await pg.evaluate("document.querySelector('.pn[data-id=\"w9\"]').getAttribute('style')")
        check("overlapping drop is reverted", back == pos, (pos, back))
        await pg.click('[data-pn="add"]')
        await pg.click('[data-add="text"]')
        await pg.wait_for_timeout(300)
        await pg.fill('textarea[data-p="content"]', "值班电话 0412 000 101")
        await pg.click("#edUndo")
        await pg.wait_for_timeout(200)
        await pg.click("#edSave")
        await pg.wait_for_timeout(1000)
        toasts = await pg.evaluate("[...document.querySelectorAll('.toast')].map(t=>t.textContent)")
        check("save from the editor", "已保存" in toasts, toasts)
        await pg.goto(BASE + "/screen/command")
        await pg.wait_for_timeout(1200)
        saved = await pg.evaluate("[...document.querySelectorAll('.pn[data-id]')].map(p=>p.dataset.id+':'+p.getAttribute('style'))")
        check("saved layout reloads", any(x.startswith("w9:") and ("span 3" in x or "span 4" in x) for x in saved), saved)
        # ---------- console: screens page + share link
        await pg.goto(BASE + "/#/screens")
        await pg.wait_for_selector(".sc-card")
        check("screens page lists cards", await pg.locator(".sc-card").count() == 4)                      # overview, resources, cloud (1.6.3), command
        await pg.click("#scShareNew")
        await pg.fill("#sh_name", "值班室电视")
        await pg.fill("#sh_pw", "Wall-Pass-9")
        await pg.click("#dlgFoot .btn.primary")
        await pg.wait_for_selector(".agent-copy code")
        url = await pg.locator(".agent-copy code").text_content()
        check("share link created", "/s/" in url, url)
        await pg.keyboard.press("Escape")
        # ---------- share link in a clean browser
        c2 = await b.new_context(viewport={"width": 1600, "height": 900})
        p2 = await c2.new_page()
        e2 = []
        p2.on("pageerror", lambda e: e2.append(str(e)))
        await p2.goto(BASE + "/s/" + url.split("/s/")[1])
        await p2.wait_for_selector("#gp")
        await p2.fill("#gp", "nope")
        await p2.click(".gate button")
        await p2.wait_for_timeout(500)
        check("wrong password message", "不正确" in (await p2.locator("#ge").text_content()))
        await p2.fill("#gp", "Wall-Pass-9")
        await p2.click(".gate button")
        await p2.wait_for_selector(".pn[data-id]", timeout=10000)
        await p2.wait_for_timeout(1200)
        check("share opens after password", await p2.locator(".pn[data-id]").count() >= 9)
        check("share has no edit button", await p2.locator("#tEdit").count() == 0)
        await p2.reload()
        await p2.wait_for_selector(".pn[data-id]", timeout=10000)
        check("unlocked browser is not asked again", await p2.locator("#gp").count() == 0)
        check("no script errors on share", not e2, e2[:3])
        await c2.close()
        # ---------- tickets
        await pg.goto(BASE + "/#/tickets")
        await pg.wait_for_selector("tr[data-no]")
        n0 = await pg.locator("tr[data-no]").count()
        await pg.click("#tkNew")
        await pg.fill("#tf_title", "UI 测试工单")
        await pg.select_option("#tf_pri", "P2")
        await pg.click("#dlgFoot .btn.primary")
        await pg.wait_for_timeout(800)
        check("create ticket in the console", await pg.locator("tr[data-no]").count() == n0 + 1)
        await pg.locator("tr[data-no]", has_text="UI 测试工单").click()
        await pg.wait_for_selector("#td_cm")
        await pg.fill("#td_cm", "已联系用户")
        await pg.select_option("#td_st", "processing")
        await pg.click("#dlgFoot .btn.primary")
        await pg.wait_for_timeout(800)
        await pg.locator("tr[data-no]", has_text="UI 测试工单").click()
        await pg.wait_for_selector(".tk-tl")
        tl = await pg.locator(".tk-tl").text_content()
        check("note and status change in the timeline", "已联系用户" in tl and "处理中" in tl, tl)
        await pg.keyboard.press("Escape")
        await pg.click('#tkTabs [data-t="oncall"]')
        await pg.wait_for_selector("#ocList table")
        check("on-call tab", await pg.locator("#ocList tbody tr").count() >= 5)
        await pg.click('#tkTabs [data-t="cfg"]')
        await pg.wait_for_selector("#tcSave")
        await pg.check("#ta_on")
        await pg.click("#tcSave")
        await pg.wait_for_timeout(800)
        check("integration settings saved", await pg.locator("#ta_on").is_checked())
        check("no script errors in the console", not errs, errs[:3])
        # ---------- English
        await pg.evaluate("localStorage.setItem('monitor_lang','en')")
        await pg.goto(BASE + "/screen/overview")
        await pg.wait_for_timeout(1800)
        txt = await pg.evaluate("document.body.innerText")
        check("screen in English", "Alert center" in txt and "Objects online" in txt, txt[:300])
        await pg.goto(BASE + "/#/tickets")
        await pg.wait_for_timeout(1200)
        txt = await pg.evaluate("document.body.innerText")
        check("tickets page in English", "Tickets & On-call" in txt and "New ticket" in txt, txt[:300])
        await pg.evaluate("localStorage.setItem('monitor_lang','zh')")
        await b.close()


def main():
    import screen_demo
    screen_demo.build(DB)
    env = dict(os.environ, MONITOR_DB=DB, MONITOR_PASS="Bootstrap-Pass-1", MONITOR_PORT=str(PORT), MONITOR_TMP=WORK)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(k, None)
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], env=env,
                           stdout=open(os.path.join(WORK, "web.log"), "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        asyncio.run(run())
    finally:
        web.terminate()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
