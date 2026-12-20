#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.14 UI test: collapsible sidebar (persisted, Ctrl+B), search palette (Ctrl+K, "/", arrows, Enter opens a server),
mobile bottom tab bar, no horizontal overflow on phone width for every page, English.

v2.11 UI test: AI platform-configuration proposal card, secret field in the approval dialog, settings switch,
English rendering. Based on ui26.

v2.6 UI test (Playwright + Chrome, sandbox only): language switch (login page and console, saved per account),
English coverage of every page (prints any Chinese left), AI assistant (model settings with a mock provider, chat with
an automatic read-only command, approval of a changing command, overview "AI summary", viewer view), mobile,
no CSP / console errors."""
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="ui214_")
SH = os.path.join(WORK, "shots")
os.makedirs(SH)
PORT, LLM, SNMP = 8961, 18641, 17495
BASE = "http://localhost:%d" % PORT
ENV = dict(os.environ, MONITOR_DB=WORK + "/monitor.db", MONITOR_KEY="/tmp/mt/opspulse_ed25519",
           MONITOR_KNOWN_HOSTS="/tmp/mt/known_hosts", MONITOR_TMP=WORK, MONITOR_PASS="Bootstrap-Pass-1",
           MONITOR_PORT=str(PORT), MONITOR_TERM_LOGS=WORK + "/term_logs")
os.environ.update(ENV)
import monitor_db as mdb  # noqa: E402

res, errs = [], []
HAN = re.compile(r"[一-鿿]")


def check(n, c, x=""):
    res.append(bool(c))
    print(("PASS " if c else "FAIL ") + n + ("" if c else "  ← " + str(x)[:300]))


def queue(*items):
    json.dump(list(items), open(os.path.join(WORK, "queue.json"), "w"))


async def wait_text(pg, sel, needle, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if needle in await pg.inner_text(sel):
                return True
        except Exception:
            pass
        await pg.wait_for_timeout(200)
    return False


async def login(pg, u, p):
    await pg.goto(BASE + "/")
    await pg.fill("#u", u)
    await pg.fill("#p", p)
    await pg.click("#loginBtn")
    await pg.wait_for_selector("#shell:not([hidden])")


LEFT_JS = """() => {
  const out = new Set();
  const skip = 'script,style,pre,code,textarea,.mono,.xterm,[data-i18n-skip],.ai-md,[hidden]';
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let n;
  while((n = w.nextNode())){
    const p = n.parentElement;
    if(!p || p.closest(skip) || !p.offsetParent && p.tagName !== 'OPTION') continue;
    if(/[\\u4e00-\\u9fff]/.test(n.nodeValue)) out.add(n.nodeValue.trim());
  }
  document.querySelectorAll('[placeholder],[title],[aria-label]').forEach(e=>{
    if(e.closest(skip)) return;
    ['placeholder','title','aria-label'].forEach(a=>{ const v = e.getAttribute(a); if(v && /[\\u4e00-\\u9fff]/.test(v)) out.add('@'+a+': '+v); });
  });
  return [...out];
}"""
USER_DATA = re.compile(r"本机|测试机|系统升级|服务器离线|CPU 使用率 88%|(腾讯云|阿里云|火山云)-\d \S+")       # names / messages typed by people (data)


async def main():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("UPDATE servers SET enabled=0")
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                 "VALUES('loc','本机','local','',22,'root','',1,1,'',?,?,1)", (now, now))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                 "VALUES('lab','测试机','ssh','127.0.0.1',2222,'mon1','',1,2,'',?,?,1)", (now, now))
    for u, pw, role in (("admin", "Bootstrap-Pass-1", "admin"), ("viewer1", "Viewer-Pass-1", "viewer")):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES(?,?,?,1,'',?)",
                     (u, mdb.hash_password(pw), role, now))
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                 (now - 900, "loc", "cpu", "warn", "fire", "CPU 使用率 88%"))
    conn.commit()
    conn.close()
    llm = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, "webapp.py"], cwd=ROOT, env=ENV, stdout=open(WORK + "/web.log", "w"),
                           stderr=subprocess.STDOUT)
    col = subprocess.Popen([sys.executable, "collector.py"], cwd=ROOT, env=ENV, stdout=open(WORK + "/col.log", "w"),
                           stderr=subprocess.STDOUT)
    for p in (PORT, LLM):
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", p), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
    try:
        async with async_playwright() as p:
            b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
            ctx = await b.new_context(viewport={"width": 1440, "height": 900})
            pg = await ctx.new_page()
            pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
            pg.on("pageerror", lambda e: errs.append(str(e)))
            await login(pg, "admin", "Bootstrap-Pass-1")
            await pg.wait_for_selector("#srvTiles .tile", timeout=30000)
            await pg.screenshot(path=SH + "/01_desktop.png")
            w0 = await pg.evaluate("document.getElementById('sidebar').getBoundingClientRect().width")
            await pg.click("#sideToggle")
            await pg.wait_for_timeout(400)
            w1 = await pg.evaluate("document.getElementById('sidebar').getBoundingClientRect().width")
            tip = await pg.get_attribute("#nav a[data-route=history]", "title")
            check("收起侧边栏：变为图标栏，悬停显示名称", w0 > 200 and w1 < 80 and tip and "告警历史" in tip, (w0, w1, tip))
            await pg.screenshot(path=SH + "/02_collapsed.png")
            await pg.evaluate("r => { const g = document.querySelector('#nav a[data-route=' + r + ']').closest('.nav-group.folded'); if(g) g.querySelector('.nav-sec').click(); }", "history")   # 菜单分组折叠后先展开
            await pg.click("#nav a[data-route=history]")
            await pg.wait_for_timeout(300)
            check("收起状态下仍可导航", "history" in pg.url and await pg.is_visible("#view-history"))
            await pg.reload()
            await pg.wait_for_selector("#shell:not([hidden])")
            check("刷新后保持收起", await pg.evaluate("document.body.classList.contains('side-collapsed')"))
            await pg.keyboard.press("Control+b")
            await pg.wait_for_timeout(300)
            check("Ctrl+B 展开", not await pg.evaluate("document.body.classList.contains('side-collapsed')"))

            # ---- palette
            await pg.goto(BASE + "/#/overview")
            await pg.wait_for_selector("#srvTiles .tile")
            await pg.keyboard.press("Control+k")
            await pg.wait_for_selector("#palette:not([hidden]) #palList .pal-item")
            t = await pg.inner_text("#palList")
            check("Ctrl+K 打开搜索：服务器、页面、操作", "测试机" in t and "监控对象" in t and "立即刷新数据" in t, t[:300])
            await pg.screenshot(path=SH + "/03_palette.png")
            await pg.fill("#palInput", "lab")
            await pg.wait_for_timeout(150)
            check("按 ID 过滤", await pg.locator("#palList .pal-item").count() >= 1 and "测试机" in await pg.inner_text("#palList .pal-item.sel"))
            await pg.keyboard.press("Enter")
            await pg.wait_for_selector("#drawer:not([hidden])")
            check("Enter 打开服务器详情", "测试机" in await pg.inner_text("#drawerBody") or "lab" in await pg.inner_text("#drawer"))
            await pg.keyboard.press("Escape")
            await pg.wait_for_timeout(300)
            await pg.keyboard.press("/")
            await pg.wait_for_selector("#palette:not([hidden])")
            await pg.fill("#palInput", "监控对象")
            await pg.keyboard.press("ArrowDown")
            await pg.keyboard.press("ArrowUp")
            await pg.keyboard.press("Enter")
            await pg.wait_for_timeout(500)
            check("“/” 打开，键盘选择页面跳转", "#/servers" in pg.url, pg.url)
            await pg.keyboard.press("Control+k")
            await pg.wait_for_selector("#palette:not([hidden])")
            await pg.keyboard.press("Escape")
            await pg.wait_for_timeout(200)
            check("Esc 关闭搜索", await pg.is_hidden("#palette"))
            await pg.click("#paletteBtn")
            await pg.fill("#palInput", "zzzz-none")
            check("无结果提示", "没有匹配的结果" in await pg.inner_text("#palList"))
            await pg.keyboard.press("Escape")

            # ---- mobile
            m = await b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
            mp = await m.new_page()
            mp.on("pageerror", lambda e: errs.append(str(e)))
            await login(mp, "admin", "Bootstrap-Pass-1")
            await mp.wait_for_selector("#srvTiles .tile", timeout=30000)
            check("手机：显示底部导航，侧边栏收在抽屉里", await mp.is_visible("#tabbar") and
                  await mp.evaluate("document.getElementById('sidebar').getBoundingClientRect().right <= 0"))
            check("手机：搜索按钮只显示图标", await mp.is_visible("#paletteBtn") and not await mp.is_visible("#paletteBtn .pb-txt"))
            await mp.screenshot(path=SH + "/04_mobile_overview.png")
            await mp.tap("#tabbar a[data-tab=history]")
            await mp.wait_for_timeout(400)
            check("底部导航切换并高亮", "history" in mp.url and await mp.locator("#tabbar a[data-tab=history].active").count() == 1)
            await mp.tap("#tabMore")
            await mp.wait_for_timeout(400)
            check("“更多”打开完整菜单", await mp.evaluate("document.body.classList.contains('nav-open')"))
            await mp.screenshot(path=SH + "/05_mobile_more.png")
            await mp.tap("#navMask", position={"x": 370, "y": 400})
            await mp.wait_for_timeout(300)
            over = []
            for r in ("overview", "history", "servers", "templates", "sites", "groups", "security", "uploads", "settings", "users", "audit", "account", "terminal", "ai", "aiops", "logs", "reports", "config", "restore", "ha", "traces", "tenants", "analysis", "cloud", "hostagent", "agent", "system", "tickets", "twin", "guide"):
                await mp.goto(BASE + "/#/" + r)
                await mp.wait_for_timeout(900)
                sw = await mp.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                if sw[0] > sw[1] + 1:
                    over.append((r, sw))
            check("手机：所有页面都没有横向溢出", not over, over)
            await mp.goto(BASE + "/#/overview")
            await mp.wait_for_selector("#srvTiles .tile")
            await mp.tap("#srvTiles .tile .tile-head")
            await mp.wait_for_selector("#drawer:not([hidden])")
            await mp.wait_for_timeout(400)
            dw = await mp.evaluate("[document.getElementById('drawer').getBoundingClientRect().width, innerWidth]")
            check("手机：服务器详情全宽", dw[0] >= dw[1] - 1, dw)
            await mp.screenshot(path=SH + "/06_mobile_drawer.png")
            await mp.keyboard.press("Escape")

            # ---- English
            await pg.evaluate("""async () => { await fetch('/api/me/lang', {method:'POST', headers:{'Content-Type':'application/json',
              'X-Requested-With':'monitor'}, body: JSON.stringify({lang:'en'})}); localStorage.setItem('monitor_lang','en'); }""")
            await pg.goto(BASE + "/#/overview")
            await pg.reload()
            await pg.wait_for_selector("#srvTiles .tile")
            await pg.keyboard.press("Control+k")
            await pg.wait_for_selector("#palette:not([hidden]) .pal-item")
            await pg.wait_for_timeout(300)
            left = [x for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            check("英文：搜索面板无残留中文", not left, left)
            await pg.screenshot(path=SH + "/07_palette_en.png")
            await pg.keyboard.press("Escape")
            await mp.reload()
            await mp.wait_for_selector("#tabbar")
            await mp.wait_for_timeout(600)
            tb = await mp.inner_text("#tabbar")
            check("英文：底部导航", "Overview" in tb and "More" in tb, tb)
            await b.close()
    finally:
        web.terminate()
        llm.terminate()
        col.terminate()
    check("无控制台 / CSP 错误", not errs, errs[:5])
    print("\nshots:", SH)
    print("%d / %d passed" % (sum(res), len(res)))
    sys.exit(0 if all(res) else 1)


asyncio.run(main())
