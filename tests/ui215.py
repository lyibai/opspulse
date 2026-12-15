#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v2.15 UI test: security page — KPIs, assets, detail with findings / Lynis / CVEs / exposure, accept-risk and plan
decisions, "AI analyse and fix" handing the finding to the AI assistant, vulnerability / exposure / decisions / tools tabs,
settings, phone width, English.

v2.14 UI test: collapsible sidebar (persisted, Ctrl+B), search palette (Ctrl+K, "/", arrows, Enter opens a server),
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
WORK = tempfile.mkdtemp(prefix="ui215_")
SH = os.path.join(WORK, "shots")
os.makedirs(SH)
PORT, LLM, SNMP = 8981, 18661, 17531
BASE = "http://localhost:%d" % PORT
ENV = dict(os.environ, MONITOR_DB=WORK + "/monitor.db", MONITOR_KEY="/tmp/mt/opspulse_ed25519",
           MONITOR_KNOWN_HOSTS="/tmp/mt/known_hosts", MONITOR_TMP=WORK, MONITOR_PASS="Bootstrap-Pass-1",
           MONITOR_PORT=str(PORT), MONITOR_TERM_LOGS=WORK + "/term_logs",
           MONITOR_SECTOOLS=WORK + "/sectools")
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
USER_DATA = re.compile(r"已由安全组限制来源|^本机$|本机|测试机|系统升级|服务器离线|CPU 使用率 88%|(腾讯云|阿里云|火山云)-\d \S+")       # names / messages typed by people (data)



def tools():
    import shutil
    t = WORK + "/sectools"
    ld = t + "/lynis/lynis-3.1.8"
    os.makedirs(ld + "/include")
    open(ld + "/include/functions", "w").write("#\n")
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    import v215_test
    open(ld + "/lynis", "w").write(v215_test.STUB_LYNIS.replace("../runs", "/var/tmp/monitor-lynis/runs"))
    shutil.copy(os.path.join(ROOT, "tests", "stub_trivy.py"), t + "/trivy")
    os.chmod(t + "/trivy", 0o755)
    json.dump({"vulnerabilities": [{"cveID": "CVE-2014-6271", "vulnerabilityName": "GNU Bash OS Command Injection",
                                    "dateAdded": "2022-01-28", "knownRansomwareCampaignUse": "Unknown"}]}, open(t + "/kev.json", "w"))


API = """async ([path, body]) => { const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json',
  'X-Requested-With':'monitor'}, body: JSON.stringify(body)}); return [r.status, await r.json()]; }"""
IDLE = """async () => { for(let i=0;i<120;i++){ const r = await (await fetch('/api/admin/security')).json(); if(!r.running.length) return true;
  await new Promise(x=>setTimeout(x, 500)); } return false; }"""


async def main():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("UPDATE servers SET enabled=0")
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                 "VALUES('lab','测试机','ssh','127.0.0.1',2222,'mon1','',1,2,'',?,?,1)", (now, now))
    conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,created_at,updated_at) "
                 "VALUES('本机','http://127.0.0.1:%d/',1,1,21,7,'',?,?)" % PORT, (now, now))
    for u, pw, role in (("admin", "Bootstrap-Pass-1", "admin"), ("viewer1", "Viewer-Pass-1", "viewer")):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES(?,?,?,1,'',?)",
                     (u, mdb.hash_password(pw), role, now))
    conn.commit()
    conn.close()
    tools()
    subprocess.run(["ssh", "-i", "/tmp/mt/opspulse_ed25519", "-o", "UserKnownHostsFile=/tmp/mt/known_hosts", "-p", "2222",
                    "mon1@127.0.0.1", "rm -rf /var/tmp/monitor-lynis"], timeout=20)
    llm = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, "webapp.py"], cwd=ROOT, env=ENV, stdout=open(WORK + "/web.log", "w"),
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
            prof = {"kind": "local", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "model": "mock-1", "api_key": "test-key-123"}
            await pg.evaluate(API, ["/api/admin/settings", {"ai": {"enabled": True, "profiles": [prof], "viewer": True}}])
            for kind in ("db", "exposure"):
                await pg.evaluate(API, ["/api/admin/security/run", {"kind": kind}])
                await pg.evaluate(IDLE)
            for kind in ("baseline", "lynis", "vuln"):
                await pg.evaluate(API, ["/api/admin/security/run", {"asset": "lab", "kind": kind}])
                await pg.evaluate(IDLE)
            await pg.goto(BASE + "/#/security")
            await pg.reload()
            await pg.wait_for_selector("#secAssets tr[data-asset=lab]", timeout=20000)
            k = await pg.inner_text("#secKpis")
            check("指标卡：平均评分、严重、已被利用漏洞", "平均安全评分" in k and "已被利用的漏洞" in k, k)
            row = await pg.inner_text("#secAssets tr[data-asset=lab]")
            check("资产表：评分、深度审计 67、漏洞 KEV", "67" in row and "KEV 1" in row, row)
            check("网站作为资产列出", await pg.locator("#secAssets tr[data-asset='site:1']").count() == 1)
            await pg.screenshot(path=SH + "/01_assets.png")
            await pg.click("#secAssets tr[data-asset=lab]")
            await pg.wait_for_selector("#secDetail .sec-big")
            t = await pg.inner_text("#secDetail")
            check("详情：待处理、深度审计、漏洞、已被利用排第一", "待处理" in t and "加固评分" in t and "CVE-2014-6271" in t, t[:400])
            check("详情：每个问题有“AI 分析与修复 / 计划修复 / 接受风险”", await pg.locator("#secDetail [data-ai]").count() >= 2
                  and await pg.locator("#secDetail [data-state=accept]").count() >= 1)
            await pg.select_option("#vulnSev", "kev")
            await pg.wait_for_timeout(200)
            check("漏洞筛选：仅已被利用", await pg.locator("#vulnTable tbody tr").count() == 1)
            await pg.screenshot(path=SH + "/02_detail.png", full_page=True)
            # accept risk via dialog
            key = await pg.get_attribute("#secDetail .sec-find [data-state=accept][data-key^='l:AUTH']", "data-key")
            await pg.click("#secDetail [data-state=accept][data-key='%s']" % key)
            await pg.wait_for_selector("#accNote")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_timeout(400)
            check("接受风险：理由为空时提示", await pg.is_visible("#accNote"))
            await pg.fill("#accNote", "已由安全组限制来源")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_selector("#secDetail .sec-find.accepted", timeout=10000)
            check("接受风险后单独列出并显示理由", "已由安全组限制来源" in await pg.inner_text("#secDetail"))
            await pg.click("#secDetail [data-state=plan]")
            await pg.wait_for_timeout(800)
            check("计划修复", "计划修复（修复后复查会自动关闭）" in await pg.inner_text("#secDetail"))
            # select findings, then AI
            check("选择栏：未勾选时按钮不可用", await pg.is_disabled("#secDetail [data-aisel]"))
            picks = pg.locator("#secDetail [data-pick]")
            await picks.nth(0).check()
            await picks.nth(1).check()
            check("勾选两项后按钮显示数量", "（2）" in await pg.inner_text("#secDetail [data-aisel]")
                  and await pg.locator("#secDetail .sec-find.picked").count() == 2)
            await pg.click("#secDetail [data-selnone]")
            check("清除选择", await pg.is_disabled("#secDetail [data-aisel]"))
            await pg.click("#secDetail [data-selall]")
            nsel = await pg.locator("#secDetail [data-pick]:checked").count()
            check("全选待处理", nsel >= 2, nsel)
            await pg.screenshot(path=SH + "/02b_select.png")
            queue({"content": "已分析所选问题。"})
            await pg.click("#secDetail [data-aisel]")
            ok = await wait_text(pg, "#view-ai", "已分析所选问题", 20)
            reqs = [json.loads(x) for x in open(WORK + "/requests.jsonl").read().splitlines()]
            last = json.dumps(reqs[-1]["body"]["messages"], ensure_ascii=False) if reqs else ""
            check("AI 分析所选问题：提示含选中数量、问题与“等我逐项审核”", ok and ("我选中的 %d 个安全问题" % nsel) in last
                  and "findings_selected" in last and "逐项审核" in last, last[-500:])
            await pg.goto(BASE + "/#/security")
            await pg.wait_for_selector("#secAssets tr[data-asset=lab]")
            await pg.click("#secAssets tr[data-asset=lab]")
            await pg.wait_for_selector("#secDetail .sec-big")
            # AI
            queue({"content": "**结论**：建议升级 bash。等你确认后执行。"})
            await pg.click("#secDetail .sec-find [data-ai^='v:CVE-2014-6271']")
            await pg.wait_for_selector(".ai-msg, #aiMsgs", timeout=15000)
            ok = await wait_text(pg, "#view-ai", "建议升级 bash", 20)
            reqs = [json.loads(x) for x in open(WORK + "/requests.jsonl").read().splitlines()]
            first = json.dumps(reqs[-1]["body"]["messages"], ensure_ascii=False) if reqs else ""
            check("AI 分析与修复：带着该问题打开 AI 助手，先分析、等审核", ok and "CVE-2014-6271" in first and "等我审核同意" in first
                  and "finding_in_question" in first, first[-600:])
            await pg.screenshot(path=SH + "/03_ai.png")
            # tabs
            await pg.goto(BASE + "/#/security")
            await pg.wait_for_selector("#secAssets tr")
            for tab, needle in (("vulns", "CVE-2014-6271"), ("exposure", "本机"), ("decisions", "已由安全组限制来源"), ("tools", "Lynis 3.1.8")):
                await pg.click("#secTabs [data-tab=%s]" % tab)
                await pg.wait_for_timeout(300)
                check("标签页：%s" % tab, needle in await pg.inner_text("#secBody"), (await pg.inner_text("#secBody"))[:300])
                await pg.screenshot(path=SH + "/04_%s.png" % tab, full_page=True)
            GET_S = "async()=> (await (await fetch('/api/admin/security')).json()).settings.schedule"
            await pg.fill("[data-sk=vuln][data-f=start]", "9")
            await pg.fill("[data-sk=vuln][data-f=end]", "3")
            await pg.click("[data-act=save]")
            await pg.wait_for_timeout(500)
            r = await pg.evaluate(GET_S)
            check("计划校验：时段不合法不保存", r["vuln"]["start"] == 2, r["vuln"])
            await pg.select_option("[data-sk=lynis][data-f=mode]", "weekly")
            check("选“每周”后显示星期选择", await pg.is_visible("tr[data-k=lynis] .sk-weekly") and not await pg.is_visible("tr[data-k=vuln] .sk-weekly"))
            for i in range(7):
                await pg.set_checked("[data-sk=lynis][data-wd='%d']" % i, i == 5)
            await pg.fill("[data-sk=vuln][data-f=start]", "1")
            await pg.fill("[data-sk=vuln][data-f=end]", "4")
            await pg.click("[data-act=black-add]")
            await pg.fill("#blackList .sec-brow:last-child [data-b=from]", "2026-12-24")
            await pg.fill("#blackList .sec-brow:last-child [data-b=to]", "2026-12-26")
            await pg.fill("#blackList .sec-brow:last-child [data-b=note]", "圣诞")
            await pg.click("[data-act=save]")
            await pg.wait_for_timeout(800)
            r = await pg.evaluate("async()=> (await (await fetch('/api/admin/security')).json()).settings")
            check("保存计划：深度审计每周六、漏洞扫描 1–4 点、不检查日期", r["schedule"]["lynis"]["mode"] == "weekly"
                  and r["schedule"]["lynis"]["days"] == [5] and r["schedule"]["vuln"]["start"] == 1 and r["blackout"][0]["to"] == "2026-12-26", r)
            await pg.wait_for_selector("#secBody tr[data-k=lynis]")
            nx = await pg.inner_text("#secBody tr[data-k=lynis] td:last-child")
            check("显示下次可运行时间", re.search(r"\d{4}-\d\d-\d\d", nx), nx)
            await pg.screenshot(path=SH + "/04_schedule.png", full_page=True)
            await pg.click("#secTabs [data-tab=assets]")
            await pg.click("#secAssets tr[data-asset=lab]")
            await pg.wait_for_selector("#secDetail [data-spol][data-pk=vuln]")
            await pg.select_option("#secDetail [data-spol][data-pk=vuln]", "manual")
            await pg.wait_for_timeout(800)
            pol = await pg.evaluate("async()=> (await (await fetch('/api/admin/security/asset?id=lab')).json()).policy.vuln")
            check("服务器详情：单独设置漏洞扫描为仅手动", pol == {"value": "manual", "source": "server"}, pol)
            await pg.keyboard.press("Escape")

            # ---- mobile
            m = await b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
            mp = await m.new_page()
            mp.on("pageerror", lambda e: errs.append(str(e)))
            await login(mp, "admin", "Bootstrap-Pass-1")
            over = []
            for tab in ("assets", "vulns", "exposure", "decisions", "tools"):
                await mp.goto(BASE + "/#/security")
                await mp.wait_for_selector("#secTabs")
                await mp.tap("#secTabs [data-tab=%s]" % tab)
                await mp.wait_for_timeout(500)
                sw = await mp.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
                if sw[0] > sw[1] + 1:
                    over.append((tab, sw))
            await mp.tap("#secTabs [data-tab=assets]")
            await mp.wait_for_selector("#secAssets tr[data-asset=lab]")
            await mp.screenshot(path=SH + "/05_mobile.png", full_page=True)
            await mp.tap("#secAssets tr[data-asset=lab] [data-open]")
            await mp.wait_for_selector("#secDetail .sec-big")
            await mp.wait_for_timeout(300)
            sw = await mp.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            if sw[0] > sw[1] + 1:
                over.append(("detail", sw))
            check("手机：安全页面各标签与详情无横向溢出", not over, over)
            await mp.screenshot(path=SH + "/06_mobile_detail.png")

            # ---- English
            await pg.evaluate("""async () => { await fetch('/api/me/lang', {method:'POST', headers:{'Content-Type':'application/json',
              'X-Requested-With':'monitor'}, body: JSON.stringify({lang:'en'})}); localStorage.setItem('monitor_lang','en'); }""")
            await pg.goto(BASE + "/#/security")
            await pg.reload()
            await pg.wait_for_selector("#secAssets tr")
            left = []
            for tab in ("assets", "vulns", "exposure", "decisions", "tools"):
                await pg.click("#secTabs [data-tab=%s]" % tab)
                await pg.wait_for_timeout(400)
                left += [(tab, x) for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            await pg.click("#secTabs [data-tab=assets]")
            await pg.click("#secAssets tr[data-asset=lab]")
            await pg.wait_for_selector("#secDetail .sec-big")
            await pg.click("#secDetail [data-showok]")
            await pg.wait_for_timeout(300)
            left += [("detail", x) for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            await pg.screenshot(path=SH + "/07_detail_en.png", full_page=True)
            await pg.keyboard.press("Escape")
            await pg.click("#secAssets tr[data-asset='site:1']")
            await pg.wait_for_selector("#secDetail .sec-big")
            left += [("site", x) for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            check("英文：安全页面无残留中文", not left, len(set(x[1] for x in left)))
            open(WORK + "/left.json", "w").write(json.dumps(sorted(set(x[1] for x in left)), ensure_ascii=False, indent=0))
            await b.close()
    finally:
        web.terminate()
        llm.terminate()
    errs[:] = [e for e in errs if "status of 400" not in e]          # validation answers the test provokes on purpose
    check("无控制台 / CSP 错误", not errs, errs[:5])
    print("\nshots:", SH)
    print("%d / %d passed" % (sum(res), len(res)))
    sys.exit(0 if all(res) else 1)


asyncio.run(main())
