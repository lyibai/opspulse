#!/usr/bin/env python3
"""1.5.0 browser test (Playwright + Chrome): trend chart over 1 year / a month / a quarter / a financial year / custom
dates (resolution, peak line, period summary), Analysis page (rows, sort, group filter, CSV, row opens the trend),
retention settings (new fields, default view, financial year), English interface without untranslated text.

  python3 tests/ui150.py [--shots DIR]
"""
import asyncio
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import v150_test as V  # noqa: E402  (seed data, environment, helpers)

PORT = 8972
os.environ["MONITOR_PORT"] = str(PORT)
BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
R = V.R
check = V.check
CJK = re.compile(r"[一-鿿]")


async def chart_state(pg):
    return await pg.evaluate("""(()=>{const s=document.querySelector('#bigSvg');
      return {lines:s?s.querySelectorAll('.tc-line:not(.tc-peak), circle[r="2.5"]').length:0, peaks:s?s.querySelectorAll('.tc-peak').length:0,
        meta:document.querySelector('#trendMeta').textContent, sum:document.querySelector('#trendSum').textContent,
        label:document.querySelector('#rangeSeg [data-plabel]').textContent,
        ticks:[...document.querySelectorAll('#bigSvg .tc-lbl')].map(x=>x.textContent).slice(-6)}})()""")


async def wait_chart(pg):
    for _ in range(40):
        if await pg.evaluate("!!document.querySelector('#bigSvg') && !/加载中|Loading/.test(document.querySelector('#trendMeta').textContent)"):
            break
        await pg.wait_for_timeout(200)
    await pg.wait_for_timeout(200)


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1600, "height": 1000})
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(BASE + "/")
        await pg.fill("#u", "admin")
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1500)
        # ---------- trend chart
        await pg.evaluate("Mon.openTrend('syd-db','cpu',null)")
        await wait_chart(pg)
        st = await chart_state(pg)
        check("trend opens with the default 3 days (raw samples)", st["lines"] >= 1 and st["peaks"] == 0 and "采集成功率" in st["sum"], st)
        await pg.click('#rangeSeg [data-pk="1y"]')
        await wait_chart(pg)
        st = await chart_state(pg)
        check("1 year: daily points with peak line", st["peaks"] >= 1 and "每日汇总" in st["meta"], st)
        check("1 year: month / year ticks", any(re.match(r"^\d{2}/\d{2}$|^\d{4}", t) for t in st["ticks"]), st["ticks"])
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "trend_1y.png"))
        await pg.select_option('#rangeSeg [data-pmode]', 'quarter')
        await wait_chart(pg)
        st = await chart_state(pg)
        check("quarter picker: hourly points, quarter label", "Q" in st["label"] and "每小时汇总" in st["meta"], st)
        await pg.select_option('#rangeSeg [data-pmode]', 'lastm')
        await wait_chart(pg)
        st = await chart_state(pg)
        check("last month", "上月" in st["label"] and st["lines"] >= 1, st)
        await pg.select_option('#rangeSeg [data-pmode]', 'custom')
        await pg.fill('#rangeSeg [data-pd0]', time.strftime("%Y-%m-%d", time.localtime(time.time() - 200 * 86400)))
        await pg.fill('#rangeSeg [data-pd1]', time.strftime("%Y-%m-%d", time.localtime(time.time() - 20 * 86400)))
        await pg.click('#rangeSeg [data-papply]')
        await wait_chart(pg)
        st = await chart_state(pg)
        check("custom dates", "–" in st["label"] and "每日汇总" in st["meta"], st)
        await pg.mouse.move(800, 600)
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        # ---------- retention settings + financial year
        await pg.goto(BASE + "/#/system")
        await pg.wait_for_selector("#sto_hourly_days")
        await pg.wait_for_timeout(500)
        f = await pg.evaluate("['hourly_days','daily_years','alert_days','snapshot_days'].map(k=>document.querySelector('#sto_'+k).value)")
        check("retention fields shown", f == ["365", "5", "1095", "365"], f)
        await pg.select_option("#sto_view", "ytd")
        await pg.select_option("#sto_fy", "7")
        await pg.click("#stoSave")
        await pg.wait_for_timeout(800)
        if SHOTS:
            await pg.evaluate("document.querySelector('#sysStorage').scrollIntoView()")
            await pg.screenshot(path=os.path.join(SHOTS, "retention.png"))
        await pg.evaluate("Mon.openTrend('bj-app','mem',null)")
        await wait_chart(pg)
        st = await chart_state(pg)
        check("default view now this financial year (FY label)", "本年度 FY" in st["label"], st)
        await pg.select_option('#rangeSeg [data-pmode]', 'year')
        await wait_chart(pg)
        opts = await pg.evaluate("[...document.querySelectorAll('#rangeSeg [data-pfy] option')].map(o=>o.textContent)")
        check("year list goes back to the oldest data (FY)", len(opts) >= 2 and all(o.startswith("FY") for o in opts), opts)
        await pg.keyboard.press("Escape")
        # ---------- analysis page
        await pg.goto(BASE + "/#/analysis")
        for _ in range(40):
            if await pg.evaluate("document.querySelectorAll('#view-analysis tr[data-id]').length > 0"):
                break
            await pg.wait_for_timeout(200)
        n = await pg.evaluate("document.querySelectorAll('#view-analysis tr[data-id]').length")
        check("analysis lists servers", n >= 3, n)
        k = await pg.evaluate("[...document.querySelectorAll('#view-analysis .kpi .value')].map(x=>x.textContent)")
        check("analysis KPIs", len(k) == 4 and "%" in k[0], k)
        await pg.click('#view-analysis th[data-k="cpu_pct!"]')
        first = await pg.evaluate("document.querySelector('#view-analysis tbody tr').dataset.id")
        check("sort by CPU peak (highest first)", first == "syd-db", first)
        await pg.select_option("#anGroup", "北京")
        n2 = await pg.evaluate("document.querySelectorAll('#view-analysis tr[data-id]').length")
        check("group filter", 0 < n2 < n, (n2, n))
        async with pg.expect_download() as dl:
            await pg.click("#anCsv")
        d = await dl.value
        path = await d.path()
        txt = open(path, encoding="utf-8-sig").read()
        check("CSV export", txt.startswith("名称,分组,可用率") and "BJ-APP" in txt, txt[:120])
        await pg.click('#anTabs button[data-t="sites"]')
        await pg.click('#view-analysis tr[data-id="1"]')
        await wait_chart(pg)
        st = await chart_state(pg)
        check("row opens the website trend over the same period", st["lines"] >= 1 and "网站可用率" in st["sum"], st)
        await pg.keyboard.press("Escape")
        await pg.click('#anTabs button[data-t="servers"]')
        await pg.select_option("#anGroup", "")
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "analysis.png"), full_page=True)
        check("no script errors", not errs, errs[:3])
        # ---------- English
        await pg.evaluate("window.I18N && I18N.set('en', false)")
        await pg.wait_for_timeout(1500)
        await pg.goto(BASE + "/#/analysis")
        await pg.wait_for_timeout(1500)
        left = await pg.evaluate("""(()=>{const out=[]; const w=document.createTreeWalker(document.querySelector('#view-analysis'), NodeFilter.SHOW_TEXT);
          while(w.nextNode()){ const t=w.currentNode.textContent.trim(); if(t && /[\\u4e00-\\u9fff]/.test(t) && !w.currentNode.parentElement.closest('[data-i18n-skip],td b,td:nth-child(2),option')) out.push(t); }
          return out;})()""")
        check("analysis page fully English", not left, left[:12])
        await pg.evaluate("Mon.openTrend('bj-app','cpu',null,{key:'quarter',fy:%s,q:2})" % time.strftime("%Y"))
        await wait_chart(pg)
        if SHOTS:
            await pg.screenshot(path=os.path.join(SHOTS, "trend_en.png"))
        left = await pg.evaluate("""(()=>{const out=[]; const w=document.createTreeWalker(document.querySelector('#trendModal'), NodeFilter.SHOW_TEXT);
          while(w.nextNode()){ const t=w.currentNode.textContent.trim(); if(t && /[\\u4e00-\\u9fff]/.test(t) && !/BJ-APP/.test(t)) out.push(t); }
          return out;})()""")
        check("trend chart fully English", not left, left[:12])
        await pg.keyboard.press("Escape")
        await pg.goto(BASE + "/#/system")
        await pg.wait_for_selector("#sto_hourly_days")
        await pg.wait_for_timeout(800)
        left = await pg.evaluate("""(()=>{const out=[]; const w=document.createTreeWalker(document.querySelector('#sysStorage'), NodeFilter.SHOW_TEXT);
          while(w.nextNode()){ const t=w.currentNode.textContent.trim(); if(t && /[\\u4e00-\\u9fff]/.test(t)) out.push(t); }
          return out;})()""")
        check("retention settings fully English", not left, left[:12])
        await b.close()


def main():
    import monitor_db as mdb
    import rollup
    import storage
    now = V.seed(mdb)
    conn = mdb.connect()
    cfg = storage.current(conn)
    for _ in range(8):
        if not rollup.run(conn, now, cfg)["hours"]:
            break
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
