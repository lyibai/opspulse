#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
界面风格（深色 / 浅色玻璃）测试：账号偏好接口、平台默认、登录页默认风格、侧边栏切换、跨浏览器保持、个人设置选择。
沙盒运行（Playwright + Chrome）：python3 tests/theme_test.py
"""
import asyncio, json, os, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request
from http import cookiejar
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
W = tempfile.mkdtemp(prefix="theme_"); PORT = 8957
ENV = dict(os.environ, MONITOR_DB=W + "/monitor.db", MONITOR_TMP=W, MONITOR_PASS="Bootstrap-Pass-1", MONITOR_PORT=str(PORT))
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    ENV.pop(k, None)
os.environ.update(ENV)
import monitor_db as mdb  # noqa: E402
mdb.init_db(); c = mdb.connect(); mdb.set_meta(c, "security", '{"mfa": "optional"}')
for u in ("admin", "bob"):
    c.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES(?,?,?,1,'',?)",
              (u, mdb.hash_password("Bootstrap-Pass-1"), "admin" if u == "admin" else "viewer", int(time.time())))
c.commit(); c.close()
web = subprocess.Popen([sys.executable, "webapp.py"], cwd=ROOT, env=ENV, stdout=open(W + "/web.log", "w"), stderr=subprocess.STDOUT)
for _ in range(60):
    try:
        socket.create_connection(("127.0.0.1", PORT), timeout=1).close(); break
    except OSError:
        time.sleep(0.2)
res = []


def check(n, ok, info=""):
    ok = bool(ok); res.append(ok); print(("PASS " if ok else "FAIL ") + n + ("" if ok else "  <- " + str(info)[:300]))


def client():
    cj = cookiejar.CookieJar(); cookiejar.DefaultCookiePolicy.return_ok_secure = lambda self, c, r: True
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj))

    def api(m, p, b=None):
        rq = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, p), method=m, data=json.dumps(b).encode() if b is not None else None,
                                    headers={"Content-Type": "application/json", "X-Requested-With": "monitor"})
        try:
            with op.open(rq, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    return api


A = client(); B = client()
st, b = A("GET", "/api/branding"); check("public default theme is dark", b.get("theme_default") == "dark", b)
st, b = A("POST", "/api/me/theme", {"theme": "light"}); check("theme needs sign-in", st == 401, st)
A("POST", "/api/login", {"username": "admin", "password": "Bootstrap-Pass-1"})
B("POST", "/api/login", {"username": "bob", "password": "Bootstrap-Pass-1"})
st, b = A("GET", "/api/session"); check("no personal theme yet", b["user"]["theme"] == "", b["user"])
st, b = A("POST", "/api/me/theme", {"theme": "neon"}); check("invalid theme refused", st == 400, (st, b))
st, b = A("POST", "/api/me/theme", {"theme": "light"}); check("set light", st == 200, (st, b))
st, b = A("GET", "/api/session"); check("session carries theme", b["user"]["theme"] == "light", b["user"])
st, b = B("GET", "/api/session"); check("other account unaffected", b["user"]["theme"] == "", b["user"])
st, b = B("POST", "/api/me/theme", {"theme": "dark"}); check("read-only account can set own theme", st == 200, (st, b))
st, b = B("POST", "/api/admin/branding", {"theme_default": "light"}); check("only admin sets platform default", st == 403, (st, b))
st, b = A("POST", "/api/admin/branding", {"theme_default": "blue"}); check("invalid default refused", st == 400, (st, b))
st, b = A("POST", "/api/admin/branding", {"theme_default": "light"}); check("admin sets default light", st == 200 and b["branding"]["theme_default"] == "light", (st, b))
st, b = A("GET", "/api/branding"); check("public shows default light", b["theme_default"] == "light", b)
st, b = A("POST", "/api/me/theme", {"theme": ""}); check("back to platform default", st == 200, (st, b))
A("POST", "/api/admin/branding", {"theme_default": "dark"})

from playwright.async_api import async_playwright  # noqa: E402


async def main():
    async with async_playwright() as p:
        br = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await br.new_context(viewport={"width": 1280, "height": 860}); pg = await ctx.new_page(); errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto("http://localhost:%d/" % PORT); await pg.wait_for_selector("#login:not([hidden])"); await asyncio.sleep(0.8)
        check("sign-in page dark by default", await pg.evaluate("document.documentElement.dataset.theme") == "dark")
        A("POST", "/api/admin/branding", {"theme_default": "light"})
        ctx2 = await br.new_context(viewport={"width": 1280, "height": 860}); pg2 = await ctx2.new_page()
        await pg2.goto("http://localhost:%d/" % PORT); await pg2.wait_for_selector("#login:not([hidden])"); await asyncio.sleep(0.8)
        check("new browser follows platform default (light)", await pg2.evaluate("document.documentElement.dataset.theme") == "light")
        bg = await pg2.evaluate("getComputedStyle(document.querySelector('.login-wrap>.login-card')).backgroundColor")
        check("light stylesheet applied", "255, 255, 255" in bg, bg)
        await pg2.fill("#u", "bob"); await pg2.fill("#p", "Bootstrap-Pass-1"); await pg2.click("#loginBtn")
        await pg2.wait_for_selector("#shell:not([hidden])"); await asyncio.sleep(0.8)
        check("bob's own dark choice wins over light default", await pg2.evaluate("document.documentElement.dataset.theme") == "dark")
        await pg.fill("#u", "admin"); await pg.fill("#p", "Bootstrap-Pass-1"); await pg.click("#loginBtn")
        await pg.wait_for_selector("#shell:not([hidden])"); await asyncio.sleep(0.8)
        check("admin without choice follows default light", await pg.evaluate("document.documentElement.dataset.theme") == "light")
        await pg.click("#themeBtn"); await asyncio.sleep(0.8)
        check("sidebar button switches to dark", await pg.evaluate("document.documentElement.dataset.theme") == "dark")
        st, b = A("GET", "/api/session"); check("choice saved on the account", b["user"]["theme"] == "dark", b["user"])
        await pg.reload(); await pg.wait_for_selector("#shell:not([hidden])"); await asyncio.sleep(0.8)
        check("kept after reload", await pg.evaluate("document.documentElement.dataset.theme") == "dark")
        await pg.goto("http://localhost:%d/#/account" % PORT); await pg.wait_for_selector("input[name=uiTheme]"); await asyncio.sleep(0.5)
        await pg.click("input[name=uiTheme][value=light]"); await asyncio.sleep(0.8)
        check("account page picks light", await pg.evaluate("document.documentElement.dataset.theme") == "light")
        await pg.goto("http://localhost:%d/#/settings" % PORT); await pg.wait_for_selector("#br_theme"); await asyncio.sleep(0.3)
        check("branding has default theme select", await pg.eval_on_selector("#br_theme", "e=>e.value") == "light")
        st, b = A("GET", "/api/admin/audit?limit=20")
        mctx = await br.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True); mp = await mctx.new_page()
        await mp.goto("http://localhost:%d/" % PORT); await mp.fill("#u", "admin"); await mp.fill("#p", "Bootstrap-Pass-1"); await mp.click("#loginBtn")
        await mp.wait_for_selector("#shell:not([hidden])"); await asyncio.sleep(0.8)
        check("phone: switch button visible in the top bar", await mp.is_visible("#themeBtnTop"))
        before = await mp.evaluate("document.documentElement.dataset.theme")
        await mp.tap("#themeBtnTop"); await asyncio.sleep(0.8)
        after = await mp.evaluate("document.documentElement.dataset.theme")
        check("phone: top bar button switches style", before != after, (before, after))
        check("desktop: top bar button hidden", not await pg.is_visible("#themeBtnTop"))
        check("no page errors", not errs, errs)
        await br.close()

asyncio.run(main()); web.terminate()
print("\n%d / %d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
