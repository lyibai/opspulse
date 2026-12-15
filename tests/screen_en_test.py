#!/usr/bin/env python3
"""1.6.2 big screens in English: no Chinese left (sandbox only).

Renders every built-in big screen (and a screen holding every widget type, each theme, the password gate and a shared
link) in headless Chromium with the language set to English, waits for data, and lists every visible text node that
still contains Chinese (titles and object names typed by users are data and are marked data-i18n-skip / excluded by
the demo names list). Expected: none.

  python3 tests/screen_en_test.py [--dump]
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

PORT = 8969
V.PORT = PORT
WORK = tempfile.mkdtemp(prefix="scren_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
DUMP = "--dump" in sys.argv
DEMO = os.environ.get("DEMO_ADDON")          # path to the opspulse-demo repo: run against a full demo installation
APP = ROOT

FIND_CJK = """(()=>{
  const out = new Set(), han = /[\\u3400-\\u9fff]/;
  const names = new Set(window.__userNames || []);
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) {
    const n = w.currentNode, p = n.parentElement;
    if (!p || ['SCRIPT', 'STYLE'].includes(p.tagName) || p.closest('[data-i18n-skip],iframe')) continue;
    if (p.offsetParent === null && getComputedStyle(p).position !== 'fixed') continue;
    const t = n.nodeValue.trim();
    if (!t || !han.test(t)) continue;
    let rest = t;
    names.forEach((x) => { if (x && rest.indexOf(x) >= 0) rest = rest.split(x).join(''); });
    if (han.test(rest)) out.add(t.length <= 2 ? t + ' @' + p.className + '<' + (p.parentElement || {}).className : t);
  }
  document.querySelectorAll('[title],[placeholder],[aria-label]').forEach((e) => {
    if (e.closest('[data-i18n-skip]')) return;
    ['title', 'placeholder', 'aria-label'].forEach((a) => { const v = e.getAttribute(a); if (!v || !han.test(v)) return;
      let rest = v; names.forEach((x) => { if (x && rest.indexOf(x) >= 0) rest = rest.split(x).join(''); });
      if (han.test(rest)) out.add(a + ':' + v); });
  });
  return [...out];
})()"""


def main():
    global APP
    import monitor_db as mdb
    mdb.DB_PATH = DB
    if DEMO:
        import shutil
        APP = os.path.join(WORK, "app")
        shutil.copytree(ROOT, APP, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__", "*.db"))
        os.makedirs(os.path.join(APP, "addons", "demo"))
        for f in ("demo_addon.py", "demo_reset.py"):
            shutil.copy(os.path.join(DEMO, "addon", f), os.path.join(APP, "addons", "demo", f))
        env = dict(os.environ, MONITOR_DEMO="1", MONITOR_DEMO_USERS="demo")
        subprocess.run([sys.executable, os.path.join(APP, "addons", "demo", "demo_reset.py")], cwd=APP, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=900)
        os.environ.update(MONITOR_DEMO="1", MONITOR_DEMO_USERS="demo")
    else:
        import screen_demo
        screen_demo.build(DB)
    import screens
    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("DELETE FROM users WHERE username='admin'")
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,lang) VALUES('admin',?,'admin',1,1,'',?,'en')",
                 (mdb.hash_password("Bootstrap-Pass-1"), int(time.time()))) if "lang" in [r[1] for r in conn.execute("PRAGMA table_info(users)")] else \
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES('admin',?,'admin',1,1,'',?)",
                     (mdb.hash_password("Bootstrap-Pass-1"), int(time.time())))
    # user data: object / group / site names stay as typed
    names = [r[0] for r in conn.execute("SELECT name FROM servers")] + [r[0] for r in conn.execute("SELECT name FROM groups")]
    for q in ("SELECT name FROM sites", "SELECT title FROM tickets", "SELECT name FROM oncall", "SELECT role FROM oncall",
              "SELECT text FROM ticket_events WHERE kind='comment'", "SELECT assignee FROM tickets", "SELECT reporter FROM tickets",
              "SELECT name FROM screens"):
        try:
            names += [r[0] for r in conn.execute(q) if r[0]]
        except Exception:
            pass
    try:                                     # device template item names and status texts are data too
        for (items,) in conn.execute("SELECT items FROM templates"):
            for it in json.loads(items or "[]"):
                names.append(it.get("name") or "")
                names += [str(v) for v in (it.get("map") or {}).values()]
    except Exception:
        pass
    try:                                     # labels reported by devices (e.g. printer supplies) are data
        import re as _re
        for (raw,) in conn.execute("SELECT data FROM snapshots ORDER BY ts DESC LIMIT 2000"):
            for lab in _re.findall(r'"(?:label|name|n)":\s*"([^"]{1,40})"', raw or ""):
                names.append(lab)
    except Exception:
        pass
    names = sorted({x for x in names if x}, key=len, reverse=True)
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(APP, "webapp.py")], cwd=APP, stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        V.wait_port(PORT)
        a = V.Client()
        check("login", a.login("admin", "Bootstrap-Pass-1")[0] == 200)
        st, r = a.req("GET", "/api/screens")
        ids = [x["id"] for x in r.get("screens", [])]
        check("built-in screens listed", len(ids) >= 3, r)
        # a screen with every widget type
        cat = screens.catalog()
        ws, x, y = [], 0, 0
        for t in cat:
            ww, hh = max(4, t.get("w", 6) if isinstance(t, dict) else 6), max(3, t.get("h", 4) if isinstance(t, dict) else 4)
            ww = min(ww, 24)
            if x + ww > 24:
                x, y = 0, y + 6
            ws.append({"type": t["type"] if isinstance(t, dict) else t, "x": x, "y": y, "w": ww, "h": min(hh, 6)})
            x += ww
        parts = []                                   # 1.6.3: more widgets than one 48-row canvas holds
        for w in ws:
            if not parts or w["y"] - parts[-1][0] + w["h"] > 48:
                parts.append([w["y"], []])
            parts[-1][1].append(dict(w, y=w["y"] - parts[-1][0]))
        ok = True
        for n, (_, part) in enumerate(parts):
            st, r = a.req("POST", "/api/admin/screens", {"name": "All widgets %d" % (n + 1), "rows": 48, "widgets": part})
            if st == 200:
                ids.append(r["id"])
            ok = ok and st == 200
        check("screens with every widget type saved (%d)" % len(parts), ok, r)
        st, r = a.req("POST", "/api/admin/screens/shares", {"screens": ids[:2], "name": "Lobby", "password": "Share-Pass-123"})
        tok = r.get("share", {}).get("token", "")
        st, r2 = a.req("POST", "/api/admin/screens/shares", {"screens": ids[:1], "name": "Open"})
        tok_open = r2.get("share", {}).get("token", "")
        problems = run_browser(a.cookies, ids, tok, tok_open, names)
        total = sum(len(v) for v in problems.values())
        for k, v in problems.items():
            check("English, no Chinese: " + k, not v, v[:12])
        if DUMP:
            print(json.dumps(sorted({t for v in problems.values() for t in v}), ensure_ascii=False, indent=0))
        print("left in total: %d" % total)
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


def run_browser(cookies, ids, tok, tok_open, names):
    from playwright.async_api import async_playwright
    base = "http://127.0.0.1:%d" % PORT
    out = {}

    async def go():
        async with async_playwright() as p:
            b = await p.chromium.launch(args=["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader", "--ignore-gpu-blocklist"])
            ctx = await b.new_context(viewport={"width": 1920, "height": 1080})
            await ctx.add_cookies([{"name": k, "value": v, "url": base} for k, v in cookies.items()])
            await ctx.add_init_script("try{localStorage.setItem('monitor_lang','en')}catch(e){}; window.__userNames=%s;" % json.dumps(names, ensure_ascii=False))
            async def visit(key, url, wait=3500, after=None):
                pg = await ctx.new_page()
                errs = []
                pg.on("pageerror", lambda e: errs.append(str(e)[:160]))
                await pg.goto(base + url)
                await pg.wait_for_timeout(wait)
                if after:
                    await after(pg)
                    await pg.wait_for_timeout(1200)
                out[key] = await pg.evaluate(FIND_CJK) + ["ERROR " + e for e in errs]
                await pg.close()
            for sid in ids:
                await visit("screen " + sid, "/screen/" + sid)
            for theme in ("glacier", "aurora"):
                async def pick_theme(pg, theme=theme):
                    await pg.evaluate("(t)=>{const b=document.querySelector('.themes button[data-t=\"'+t+'\"]'); if(b) b.click();}", theme)
                await visit("theme " + theme, "/screen/" + ids[0], after=pick_theme)
            if ids:
                async def edit(pg):
                    pass
                async def open_widget(pg):
                    box = await pg.evaluate("(()=>{const p=document.querySelector('.pn[data-id]'); if(!p) return null; const r=p.getBoundingClientRect(); return [r.x+r.width/2, r.y+r.height/2];})()")
                    if box:
                        await pg.mouse.click(box[0], box[1])
                await visit("editor", "/screen/" + ids[-1] + "?edit=1", wait=4000, after=open_widget)
            if tok:
                await visit("share password gate", "/s/" + tok, wait=2500)
            if tok_open:
                await visit("share open", "/s/" + tok_open)
            await b.close()
    asyncio.run(go())
    return out


if __name__ == "__main__":
    sys.exit(main())
