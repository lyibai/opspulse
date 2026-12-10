#!/usr/bin/env python3
"""1.6.2 digital twin display layouts (sandbox only).

  * model: layouts, templates for all four, spec sanitising (markup characters, size, time zone), objects linked through
    spec devices / hosts count for data and visibility
  * pages: /twin-view/<id> needs a sign-in (redirect), serves the layout page; only this page may be framed and only by
    the same origin; the rest of the site still refuses framing; static/twinx assets (module, CSS, fonts, demo specs)
    served with the right types; no path traversal
  * console API: create each layout from its template, edit spec, link a device to a monitored object -> live data
  * share links: a twin site shared -> /twin-view/s/<token> page + spec in the share API
  * AI / external tools accept layout + spec
  * browser (headless Chromium): every demo site renders in Chinese and English with no page errors, no external
    requests, no Chinese left in English (the language switch button excepted), the console tab embeds the display,
    light theme switches without rebuilding the scene

  python3 tests/twinx_test.py
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v218_test as V  # noqa: E402
from v218_test import check, R  # noqa: E402

PORT = 8968
V.PORT = PORT
WORK = tempfile.mkdtemp(prefix="twinx_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
SITES = ["brisbane-hq-dc", "luoyang-mfg", "beijing-rd", "shenzhen-ops", "sydney-office", "houston-branch", "munich-branch", "public-cloud"]


def main():
    import screen_demo
    screen_demo.build(DB)
    import monitor_db as mdb
    mdb.DB_PATH = DB
    import twin
    # ---------------- model
    check("four display layouts + custom", set(twin.LAYOUTS) == {"custom", "datacenter", "production", "branch_room", "multicloud"})
    check("every layout has a template", all(twin.template(k) and twin.template(k).get("devices") for k in twin.TEMPLATES))
    sp = twin.clean_spec({"name_zh": "<img src=x onerror=alert(1)>", "devices": [{"id": "<b>x</b>", "obj": "erp-app-01"}]}, "branch_room")
    check("spec strings lose markup characters", "<" not in json.dumps(sp, ensure_ascii=False) and sp["layout"] == "branch_room")
    for bad, what in (([1, 2], "JSON 对象"), ("{nope", "JSON"), ({"location": {"tz": "Asia/Shanghai; rm"}}, "时区"),
                      ({"x": "a" * 600, "devices": [{"k": "b" * 500}] * 2000}, "过大")):
        try:
            twin.clean_spec(bad, "datacenter")
            check("spec rejected: " + what, False, "accepted")
        except mdb.ValidationError as e:
            check("spec rejected: " + what, what in str(e), e)
    check("objects linked through devices and hosts", twin.objs_of({"spec": {"devices": [{"obj": "a"}, {"hosts": [{"obj": "b"}]}]}}) == {"a", "b"})

    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES('admin',?,'admin',1,1,'',?)",
                 (mdb.hash_password("Bootstrap-Pass-1"), int(time.time())))
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        V.wait_port(PORT)
        a, anon = V.Client(), V.Client()
        check("login", a.login("admin", "Bootstrap-Pass-1")[0] == 200)
        ids = {}
        for lay in ("datacenter", "production", "branch_room", "multicloud"):
            st, r = a.req("POST", "/api/admin/twins", {"name": "测试 " + lay, "cfg": {"w": 24, "h": 16, "layout": lay}})
            ids[lay] = r.get("id")
            check("create %s from its template" % lay, st == 200 and ids[lay], r)
        st, r = a.req("GET", "/api/twins/" + ids["branch_room"])
        spec = r["site"]["cfg"]["spec"]
        check("template spec stored, site name applied", spec["layout"] == "branch_room" and spec["name_zh"] == "测试 branch_room"
              and any(d["kind"] == "server" for d in spec["devices"]), spec.get("name_zh"))
        st, r = a.req("GET", "/api/twins")
        check("overview lists layouts", st == 200 and r.get("layouts") and
              {x["layout"] for x in r["sites"]} >= {"datacenter", "production", "branch_room", "multicloud"})
        # link a device
        srv = next(d for d in spec["devices"] if d["kind"] == "server")
        srv["obj"] = "erp-app-01"
        st, r = a.req("POST", "/api/admin/twins/" + ids["branch_room"], {"name": "测试 branch_room",
                                                                          "cfg": {"w": 24, "h": 16, "layout": "branch_room", "spec": spec}})
        check("spec saved", st == 200, r)
        st, r = a.req("GET", "/api/twins/%s/data" % ids["branch_room"])
        check("linked object in live data", st == 200 and "erp-app-01" in r.get("objects", {}), list(r.get("objects", {}))[:5])
        st, r = a.req("POST", "/api/admin/twins/" + ids["branch_room"], {"name": "x", "cfg": {"w": 24, "h": 16, "layout": "branch_room", "spec": "{bad"}})
        check("invalid spec refused", st == 400, r)
        # pages
        st, body = anon.req("GET", "/twin-view/" + ids["branch_room"])
        check("display page needs a sign-in", st == 302)
        import http.client

        def raw(path, cookies=None):
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
            c.request("GET", path, headers={"Cookie": "; ".join("%s=%s" % kv for kv in (cookies or {}).items())})
            r = c.getresponse()
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
        st, h, body = raw("/twin-view/" + ids["branch_room"], a.cookies)
        check("display page served (branch_room layout)", st == 200 and b"/static/twinx/branch_room.js" in body, st)
        check("display page framable by this site only", h.get("x-frame-options") == "SAMEORIGIN" and "frame-ancestors 'self'" in h.get("content-security-policy", "")
              and h.get("x-frame-options", "").count("SAMEORIGIN") == 1, h)
        st, h, body = raw("/", a.cookies)
        check("console still refuses framing", h.get("x-frame-options") == "DENY" and "frame-ancestors 'none'" in h.get("content-security-policy", ""))
        for lay in ("datacenter", "production", "multicloud"):
            st, h, body = raw("/twin-view/" + ids[lay], a.cookies)
            check("display page for " + lay, st == 200 and ("/static/twinx/%s.js" % lay).encode() in body)
        st, h, body = raw("/twin-view/nosuch", a.cookies)
        check("unknown site 404", st == 404)
        for path, ctype in (("/static/twinx/runtime.js", "javascript"), ("/static/twinx/branch_room.css", "text/css"),
                            ("/static/twinx/fonts/rajdhani-latin-500-normal.woff2", "font/woff2"),
                            ("/static/twinx/demo/houston-branch.json", "application/json"), ("/static/three-bundle.js", "javascript")):
            st, h, body = raw(path)
            check("asset " + path, st == 200 and ctype in h.get("content-type", ""), (st, h.get("content-type")))
        for path in ("/static/twinx/../webapp.py", "/static/twinx/demo/../../../monitor_db.py", "/static/twinx/x/y/z.js"):
            check("no traversal " + path, raw(path)[0] == 404)
        # share link
        st, r = a.req("POST", "/api/admin/screens/shares", {"screens": ["twin-" + ids["datacenter"]], "name": "孪生"})
        tok = r.get("share", {}).get("token", "")
        check("share a layout site", st == 200 and tok, r)
        st, h, body = raw("/twin-view/s/%s?screen=twin-%s" % (tok, ids["datacenter"]))
        check("shared display page", st == 200 and b"/static/twinx/datacenter.js" in body)
        st, r = anon.req("GET", "/api/share/" + tok)
        check("share API carries the spec", st == 200 and r["screens"][0]["cfg"]["site"]["spec"]["layout"] == "datacenter")
        # AI / external tools
        import ai
        import agentapi
        sch = next(t for t in ai.CONFIG_TOOLS if t["function"]["name"] == "save_twin")["function"]["parameters"]["properties"]
        check("AI save_twin takes layout + spec", "layout" in sch and "spec" in sch)
        ext = [t for t in agentapi.TOOLS if t[0] == "save_twin"][0] if hasattr(agentapi, "TOOLS") else None
        check("external save_twin takes layout + spec", ext is None or ("layout" in ext[4] and "spec" in ext[4]))
        # browser
        browser(a.cookies, ids)
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


def browser(cookies, ids):
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        print("SKIP browser checks: playwright not installed")
        return
    base = "http://127.0.0.1:%d" % PORT

    async def run():
        async with async_playwright() as p:
            b = await p.chromium.launch(args=["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader", "--ignore-gpu-blocklist"])
            ctx = await b.new_context(viewport={"width": 1600, "height": 900})
            await ctx.add_cookies([{"name": k, "value": v, "url": base} for k, v in cookies.items()])
            for lang in ("zh", "en"):
                for key in SITES:
                    lay = json.load(open(os.path.join(ROOT, "static", "twinx", "demo", key + ".json"), encoding="utf-8"))["layout"]
                    pg = await ctx.new_page()
                    await pg.add_init_script("try{localStorage.setItem('twin_lang','%s');localStorage.setItem('twin_theme','dark')}catch(e){}" % lang)
                    errs, ext = [], []
                    pg.on("pageerror", lambda e, errs=errs: errs.append(str(e)[:200]))
                    pg.on("request", lambda r, ext=ext: ext.append(r.url) if not r.url.startswith(base) and not r.url.startswith("data:") else None)
                    await pg.goto("%s/static/twinx/%s.html?demo=%s" % (base, lay, key))
                    await pg.wait_for_timeout(3200)
                    st = await pg.evaluate("""(()=>{const out=new Set();const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
                      while(w.nextNode()){const n=w.currentNode,p=n.parentElement;if(!p||['SCRIPT','STYLE'].includes(p.tagName)||p.id==='langBtn')continue;
                      const t=n.nodeValue.trim();if(t&&/[\\u4e00-\\u9fff]/.test(t))out.add(t);}
                      document.querySelectorAll('[title]').forEach(e=>{if(e.id!=='langBtn'&&/[\\u4e00-\\u9fff]/.test(e.title))out.add('title:'+e.title)});
                      return {cjk:[...out], labels:document.querySelectorAll('#labels .lbl').length, canvas:!!document.querySelector('#stage canvas'),
                              clock:(document.getElementById('clock')||{}).textContent||''};})()""")
                    ok = not errs and not ext and st["canvas"] and st["labels"] > 3 and st["clock"] != "00:00:00"
                    check("%s %s renders (labels %d)" % (key, lang, st["labels"]), ok, {"errors": errs[:2], "external": ext[:2], "st": {k: v for k, v in st.items() if k != "cjk"}})
                    if lang == "en":
                        check("%s English: no Chinese left" % key, not st["cjk"], st["cjk"][:8])
                    await pg.close()
            # light theme switch without rebuilding the scene
            pg = await ctx.new_page()
            await pg.goto("%s/static/twinx/branch_room.html?demo=houston-branch" % base)
            await pg.wait_for_timeout(2500)
            n0 = await pg.evaluate("document.querySelectorAll('#stage canvas').length")
            await pg.click("#themeBtn")
            await pg.wait_for_timeout(500)
            th = await pg.evaluate("[document.documentElement.dataset.theme, localStorage.getItem('twin_theme'), document.querySelectorAll('#stage canvas').length]")
            check("light theme switches in place", th[0] == "light" and th[1] == "light" and th[2] == n0 == 1, th)
            await pg.close()
            # live site through the server + console embedding
            pg = await ctx.new_page()
            errs = []
            pg.on("pageerror", lambda e: errs.append(str(e)[:200]))
            await pg.goto("%s/twin-view/%s" % (base, ids["branch_room"]))
            await pg.wait_for_timeout(3500)
            t = await pg.evaluate("document.getElementById('hdrName').textContent")
            check("signed-in display shows the site", t == "测试 branch_room" and not errs, (t, errs[:2]))
            await pg.goto("%s/#/twin?site=%s" % (base, ids["branch_room"]))
            await pg.wait_for_timeout(4000)
            fr = await pg.evaluate("(()=>{const f=document.querySelector('#twX');return f?[f.getAttribute('src'),!!(f.contentDocument&&f.contentDocument.querySelector('#stage canvas'))]:null;})()")
            check("console tab embeds the display", fr and fr[0].startswith("/twin-view/") and fr[1], fr)
            await b.close()
    asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
