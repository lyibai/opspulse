#!/usr/bin/env python3
"""1.6.7 browser test (Playwright + Chrome): adding a database monitor from the "添加监控对象" form: engine picker grouped
by category, connection fields that follow the engine, metric checkboxes with per-object thresholds, the configuration
example, saving through the real connection test against the local MariaDB (tests/README.md), editing it again.

  python3 tests/ui167_db.py [--shots DIR]
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
WORK = tempfile.mkdtemp(prefix="ui167db_")
PORT = 8973
ENV = {"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui167db-" + "s" * 30,
       "MONITOR_PORT": str(PORT)}
os.environ.update(ENV)
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update(ENV)

BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
PW = "Pass-admin-12345"
DB_PW = os.environ.get("T_MY_PW", "My-test-1")          # local test-only MariaDB account


def mariadb_up():
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(("127.0.0.1", 13306))
        return True
    except OSError:
        return False
    finally:
        s.close()


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


def row(sid):
    import monitor_db as mdb
    conn = mdb.connect()
    try:
        s = mdb.get_server(conn, sid)
        return dict(s, cfg=mdb.snmp_of(s)) if s else None
    finally:
        conn.close()


async def wait(pg, js, n=80):
    for _ in range(n):
        if await pg.evaluate("() => !!(" + js + ")"):
            return True
        await pg.wait_for_timeout(250)
    return False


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
        await pg.fill("#p", PW)
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1200)
        await pg.goto(BASE + "/#/servers")
        await pg.wait_for_selector("#addSrv")
        await pg.click("#addSrv")
        await pg.wait_for_selector("#srvForm")
        await pg.fill("#f_name", "订单库")
        await pg.fill("#f_id", "db-order")
        await pg.check("input[name=f_ct][value=db]")
        await wait(pg, "document.querySelectorAll('#f_beng option').length > 40")
        groups = await pg.eval_on_selector_all("#f_beng optgroup", "g => g.map(x => x.label)")
        check("engines grouped by category", len(groups) == 10 and "国产数据库" in groups and "向量数据库" in groups, groups)
        n = await pg.eval_on_selector_all("#f_beng option[value]:not([value=''])", "o => o.length")
        check("50 engines offered", n == 50, n)
        check("ssh fields hidden", await pg.eval_on_selector("#sshFields", "e => e.hidden"))
        # switching engines updates the form
        await pg.select_option("#f_beng", "redis")
        check("redis default port", await pg.input_value("#f_bport") == "6379")
        await pg.select_option("#f_beng", "oracle")
        hint = await pg.text_content("#f_bprobeHint")
        check("command engines ask for a probe with the client", "客户端" in hint, hint)
        check("oracle asks for the service name", "服务名" in await pg.text_content("#f_bdbL"))
        await pg.select_option("#f_beng", "pinecone")
        check("API-key engines hide the account field", await pg.eval_on_selector("#f_buserF", "e => e.hidden"))
        await pg.select_option("#f_beng", "mariadb")
        check("mariadb default port", await pg.input_value("#f_bport") == "3306")
        total = await pg.eval_on_selector_all("#f_bitems input[data-on]", "x => x.length")
        on = await pg.eval_on_selector_all("#f_bitems input[data-on]:checked", "x => x.length")
        check("metrics listed, optional ones unticked by default", total > 10 and 0 < on < total, (on, total))
        await pg.click("[data-bsel=none]")
        check("select none", await pg.eval_on_selector_all("#f_bitems input[data-on]:checked", "x => x.length") == 0)
        await pg.click("[data-bsel=def]")
        await pg.uncheck("#f_bitems input[data-on=slow]")
        await pg.fill("#f_bitems tr[data-k=threads] input[data-w]", "50")
        await pg.fill("#f_bitems tr[data-k=threads] input[data-c]", "90")
        await pg.click("#f_bex summary")
        ex = await pg.text_content("#f_bexText")
        check("configuration example shown", "CREATE USER" in ex and "GRANT" in ex, ex[:80])
        await pg.fill("#f_bhost", "127.0.0.1")
        await pg.fill("#f_bport", "13306")
        await pg.fill("#f_buser", "mon")
        await pg.fill("#f_bpw", DB_PW)
        await shot(pg, "db_form.png")
        await pg.click(".modal button.primary, .dialog button.primary >> text=连接并添加")
        ok = False
        for _ in range(120):
            if await pg.locator("button", has_text="完成").count():
                ok = True
                break
            await pg.wait_for_timeout(250)
        steps = await pg.text_content("#f_steps")
        check("added after a real connection test", ok and "数据库连接正常" in steps, steps)
        await shot(pg, "db_added.png")
        if ok:
            await pg.click("button >> text=完成")
        s = row("db-order")
        cfg = (s or {}).get("cfg") or {}
        check("saved as a device with the built-in template", s and s["conn_type"] == "device" and cfg.get("template") == "db-mariadb", s)
        check("connection saved", (cfg.get("db") or {}).get("port") == 13306 and cfg["db"].get("user") == "mon"
              and cfg["db"].get("password") == DB_PW, {k: v for k, v in (cfg.get("db") or {}).items() if k != "password"})
        check("chosen metrics saved", cfg.get("items_on") and "slow" not in cfg["items_on"] and "threads" in cfg["items_on"],
              cfg.get("items_on"))
        check("thresholds saved", cfg.get("thr", {}).get("threads") == [50, 90], cfg.get("thr"))
        api = await pg.evaluate("fetch('/api/admin/servers').then(r => r.text())")
        check("password never sent to the browser", DB_PW not in api)
        await wait(pg, "document.querySelector('#srvAdminTable') && document.querySelector('#srvAdminTable').textContent.includes('MariaDB')")
        check("listed as a database", "数据库" in await pg.text_content("tr[data-id=db-order]"))
        # edit again
        await pg.click("tr[data-id=db-order] button[data-act=edit]")
        await pg.wait_for_selector("#srvForm")
        await wait(pg, "document.querySelector('#f_beng').value === 'mariadb'")
        check("edit opens on the database tab", await pg.is_checked("input[name=f_ct][value=db]"))
        check("password shown as set, not filled", (await pg.get_attribute("#f_bpw", "placeholder")).startswith("已设置")
              and await pg.input_value("#f_bpw") == "")
        check("metric choice restored", not await pg.is_checked("#f_bitems input[data-on=slow]")
              and await pg.input_value("#f_bitems tr[data-k=threads] input[data-c]") == "90")
        await pg.check("#f_bitems input[data-on=slow]")
        await pg.click("button >> text=保存")
        await pg.wait_for_timeout(1200)
        cfg = row("db-order")["cfg"]
        check("edit keeps the password and adds the metric", cfg["db"].get("password") == DB_PW and "slow" in cfg["items_on"],
              cfg.get("items_on"))
        # selectable metrics for an ordinary server (stored as its own alert overrides)
        await wait(pg, "!document.querySelector('#srvForm')")
        await pg.click("tr[data-id=web1] button[data-act=edit]")
        await pg.wait_for_selector("#metricFields tr[data-m=cpu]")
        check("server form offers metric choice", not await pg.eval_on_selector("#metricFields", "e => e.hidden"))
        await pg.uncheck("#metricFields input[data-mon=cpu]")
        await pg.fill("#metricFields tr[data-m=mem] input[data-mw]", "70")
        await pg.fill("#metricFields tr[data-m=mem] input[data-mc]", "85")
        await pg.check("input[name=f_ct][value=windows]")
        check("load average hidden for Windows", await pg.eval_on_selector("#metricFields tr[data-m=load]", "e => e.hidden"))
        await pg.check("input[name=f_ct][value=ssh]")
        await pg.click("button >> text=保存")
        await pg.wait_for_timeout(1200)
        import monitor_db as mdb
        conn = mdb.connect()
        a = json.loads(mdb.get_meta(conn, "alert_settings") or "{}")
        conn.close()
        ov = (a.get("overrides") or {}).get("web1") or {}
        check("metric choice saved as overrides", ov.get("off") == ["cpu"] and ov.get("mem") == [70, 85], ov)
        # databases / applications found on a host
        await wait(pg, "!document.querySelector('#srvForm')")
        await pg.click("tr[data-id=web1] button[data-act=discover]")
        await pg.wait_for_selector("[data-disc]")
        txt = await pg.text_content(".modal, .dialog") if await pg.locator(".modal, .dialog").count() == 1 else await pg.content()
        check("discover lists MySQL, nginx and the website", "MySQL" in txt and "Nginx" in txt and "http://10.0.0.1/" in txt, txt[:300])
        await pg.click("button[data-disc] >> text=监控此服务")
        await pg.wait_for_timeout(800)
        conn = mdb.connect()
        w = json.loads(mdb.get_server(conn, "web1")["watch"] or "{}")
        conn.close()
        check("service watch added from the suggestion", "nginx.service" in (w.get("services") or []), w)
        await pg.click("button[data-disc] >> text=添加数据库监控")
        await pg.wait_for_selector("#srvForm")
        await wait(pg, "document.querySelector('#f_beng') && document.querySelector('#f_beng').value === 'mysql'")
        check("database form prefilled (engine, 127.0.0.1, this host as probe)",
              await pg.is_checked("input[name=f_ct][value=db]") and await pg.input_value("#f_bhost") == "127.0.0.1"
              and await pg.input_value("#f_bprobe") == "web1" and await pg.input_value("#f_bport") == "3306"
              and await pg.input_value("#f_buser") != "", await pg.input_value("#f_bprobe"))
        await pg.keyboard.press("Escape")
        await pg.set_viewport_size({"width": 390, "height": 800})
        await pg.click("tr[data-id=db-order] button[data-act=edit]")
        await pg.wait_for_selector("#f_bitems input[data-on]")
        await shot(pg, "db_form_mobile.png")
        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    if not mariadb_up():
        print("SKIP: local MariaDB on 13306 not running")
        return
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password(PW), now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) "
                 "VALUES('web1','web1','ssh','10.0.0.1',22,'root','',1,1,'',?,?)", (now, now))
    snap = {"cpu_pct": 3, "mem_pct": 20, "services": ["nginx.service", "mysql.service"],
            "ports": [{"addr": "127.0.0.1:3306", "proc": 'users:(("mysqld",pid=9,fd=20))'},
                      {"addr": "0.0.0.0:80", "proc": 'users:(("nginx",pid=7,fd=6))'}]}
    conn.execute("INSERT INTO snapshots(server_id, ts, ok, data, error) VALUES('web1', ?, 1, ?, '')", (now, json.dumps(snap)))
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT)
    try:
        wait_port(PORT)
        asyncio.run(run())
    finally:
        web.terminate()
    print("%d/%d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
