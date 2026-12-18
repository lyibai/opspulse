#!/usr/bin/env python3
"""1.6.8 browser test (Playwright + Chrome).

  AI   "查询模型" lists the provider's models in the model dialog, a model is picked (or typed by hand) and saved;
       the confirmation policy section saves mode / verification / designated approvers; the agent plan checklist;
       an error shows "重试" and the retry answers; the conversation downloads as Markdown
  MFA  sign-in enrolment: the recovery codes must be acknowledged; right afterwards new codes need only the password;
       the codes dialog does not close on Esc; "验证器和恢复码都用不了？" notifies the administrators, who see a badge
  M    mobile: the bottom bar hides while scrolling down and returns at the top; the AI page has no page title bar,
       fills the screen above the bottom bar and grows when the composer is focused; its hint is a page element;
       every page fits the phone width (no sideways scrolling), portrait and landscape; a long answer (table, code,
       URL) stays inside it

  python3 tests/ui168_ai.py [--shots DIR]
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
WORK = tempfile.mkdtemp(prefix="ui168_")
PORT, LLM = 8975, 8976
ENV = {"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui168-" + "s" * 30,
       "MONITOR_PORT": str(PORT)}
os.environ.update(ENV)
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update(ENV)

BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
PW = "Pass-admin-12345"


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


def queue(items):
    json.dump(items, open(os.path.join(WORK, "queue.json"), "w"))


def meta(k):
    import monitor_db as mdb
    conn = mdb.connect()
    try:
        if k == "ai":                                  # sealed in the database (holds API keys)
            import ai
            return ai.load_settings(conn)
        r = mdb.get_meta(conn, k)
        return json.loads(r) if r else {}
    finally:
        conn.close()


async def wait(pg, js, n=60):
    for _ in range(n):
        if await pg.evaluate(js):
            return True
        await pg.wait_for_timeout(250)
    return False


async def login(pg, user, pw=PW):
    await pg.goto(BASE + "/")
    await pg.wait_for_timeout(300)
    await pg.fill("#u", user)
    await pg.fill("#p", pw)
    await pg.press("#p", "Enter")
    await pg.wait_for_timeout(1200)


async def run():
    import mfa
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await login(pg, "admin")

        # ---- AI settings: model list
        await pg.goto(BASE + "/#/ai")
        await pg.wait_for_timeout(900)
        await pg.click("[data-settings]")
        await pg.wait_for_timeout(800)
        await pg.evaluate("document.querySelector(\"[data-pedit='0']\").click()")
        await pg.wait_for_timeout(400)
        await pg.click("#pf_list")
        ok = await wait(pg, "document.querySelector('#pf_msel') && !document.querySelector('#pf_msel').hidden && document.querySelector('#pf_msel').options.length === 4")
        opts = await pg.evaluate("[...document.querySelectorAll('#pf_msel option')].map(o=>o.textContent)")
        check("AI1 查询模型 lists the provider's models plus manual entry", ok and opts[:3] == ["mock", "mock-large", "mock-vision"]
              and "手动" in opts[3], opts)
        check("AI1 the saved model is selected, text box hidden", await pg.evaluate(
            "document.querySelector('#pf_msel').value === 'mock' && document.querySelector('#pf_model').hidden"))
        await shot(pg, "1-models.png")
        await pg.select_option("#pf_msel", "mock-large")
        last = await pg.evaluate("[...document.querySelectorAll('#pf_msel option')].pop().value")
        await pg.select_option("#pf_msel", last)
        check("AI2 manual entry shows the text box", await pg.evaluate("!document.querySelector('#pf_model').hidden"))
        await pg.select_option("#pf_msel", "mock-large")
        await pg.click(".modal-foot .btn.primary")
        await pg.wait_for_timeout(400)
        # policy
        await pg.check("input[name=ap_mode][value=risky]")
        await pg.select_option("#ap_verify", "every")
        await pg.select_option("#ap_factor", "mfa")
        await pg.select_option("#ap_who", "either")
        await pg.check("[data-appr='admin2']")
        await pg.check("#ap_notify")
        await shot(pg, "2-policy.png")
        await pg.click("#ai_save")
        await pg.wait_for_timeout(1200)
        cfg = meta("ai")
        ap = cfg.get("approval") or {}
        check("AI3 picked model saved", cfg["profiles"][0]["model"] == "mock-large", cfg["profiles"][0].get("model"))
        check("AI4 policy saved", ap.get("mode") == "risky" and ap.get("verify") == "every" and ap.get("factor") == "mfa"
              and ap.get("who") == "either" and ap.get("approvers") == ["admin2"] and ap.get("notify") is True, ap)
        await pg.select_option("#ap_who", "designated")
        for c in await pg.query_selector_all("[data-appr]:checked"):
            await c.uncheck()
        await pg.click("#ai_save")
        await pg.wait_for_timeout(800)
        err = await pg.evaluate("document.querySelector('#ai_serr').textContent")
        check("AI5 designated without an approver is refused with a clear message", "至少选一位确认人" in err, err)
        import monitor_db as mdb
        conn = mdb.connect()
        import ai
        c2 = ai.load_settings(conn)
        c2["approval"] = {}
        c2["profiles"][0]["model"] = "mock"
        mdb.set_meta(conn, "ai", json.dumps(c2))
        conn.commit()
        conn.close()

        # ---- plan, error + retry, export
        await pg.goto(BASE + "/#/ai")
        await pg.wait_for_timeout(900)
        await pg.click("[data-new]")
        queue([{"tool": "update_plan", "args": {"steps": [{"text": "读取服务器列表", "status": "doing"}, {"text": "给出结论", "status": "pending"}]}},
               {"tool": "list_servers", "args": {}}, {"content": "结论：web1 正常。"}])
        await pg.fill("#aiText", "检查一下")
        await pg.press("#aiText", "Enter")
        ok = await wait(pg, "document.querySelector('.ai-plan') && /web1 正常/.test(document.querySelector('#aiMsgs').textContent)")
        check("G1 plan checklist shown and the answer arrives", ok)
        check("G1 finished plan: the running step is marked done, the untouched one stays open", await pg.evaluate(
            "document.querySelectorAll('.ai-plan li.done').length === 1 && document.querySelectorAll('.ai-plan li.pending').length === 1"))
        await shot(pg, "3-plan.png")
        async with pg.expect_download() as dl:
            await pg.click("[data-export]")
        d = await dl.value
        path = os.path.join(WORK, "chat.md")
        await d.save_as(path)
        md = open(path, encoding="utf-8").read()
        check("G2 export downloads the conversation as Markdown", md.startswith("# 检查一下") and "web1 正常" in md)
        queue([{"http": 500, "error": "upstream overloaded"}])
        await pg.fill("#aiText", "再看一次")
        await pg.press("#aiText", "Enter")
        ok = await wait(pg, "!!document.querySelector('#aiMsgs .callout.danger [data-retry]')")
        check("N1 provider error shows the reason and a retry button", ok and await pg.evaluate(
            "/upstream overloaded/.test(document.querySelector('#aiMsgs').textContent)"))
        queue([{"content": "重试后的回答。"}])
        await pg.click("#aiMsgs .callout.danger [data-retry]")
        ok = await wait(pg, "/重试后的回答/.test(document.querySelector('#aiMsgs').textContent)")
        check("N2 retry answers", ok)
        await shot(pg, "4-retry.png")

        # ---- MFA: sign-in enrolment for mfauser (policy: everyone)
        conn = mdb.connect()
        mdb.set_meta(conn, "security", '{"mfa": "all"}')
        conn.commit()
        conn.close()
        ctx2 = await b.new_context(viewport={"width": 1280, "height": 860}, accept_downloads=True)
        q = await ctx2.new_page()
        q.on("pageerror", lambda e: errs.append(str(e)))
        await login(q, "mfauser")
        ok = await wait(q, "!document.querySelector('#stepSetup').hidden")
        secret = (await q.evaluate("document.querySelector('#setupSecret').textContent")).replace(" ", "")
        code = mfa.code_at(secret, int(time.time() // 30))
        await q.fill("#setupCode", code)
        await q.click("#loginBtn")
        ok = await wait(q, "!document.querySelector('#stepRecovery').hidden")
        check("F1 enrolment reaches the recovery-code step with a download button", ok and await q.is_visible("#saveRecovery"))
        await q.click("#loginBtn")
        await q.wait_for_timeout(300)
        err = await q.evaluate("document.querySelector('#loginErr').textContent")
        check("F1 cannot continue without ticking 我已保存", "勾选" in err and await q.evaluate("!document.querySelector('#stepRecovery').hidden"), err)
        async with q.expect_download() as dl:
            await q.click("#saveRecovery")
        d = await dl.value
        rc = os.path.join(WORK, "codes.txt")
        await d.save_as(rc)
        n_codes = len([ln for ln in open(rc, encoding="utf-8").read().splitlines() if len(ln) == 11 and ln[5] == "-"])
        check("F2 the codes download as a text file", n_codes == 8, n_codes)
        await q.check("#recoverySaved")
        await q.click("#loginBtn")
        ok = await wait(q, "!document.querySelector('#shell').hidden")
        check("F2 acknowledged -> console", ok)
        await q.goto(BASE + "/#/account")
        ok = await wait(q, "/刚完成了二次验证/.test(document.body.textContent)")
        check("F3 account page: the 15-minute window is explained", ok)
        await q.click("[data-m=recovery]")
        await q.wait_for_timeout(400)
        check("F3 new codes need only the password inside the window", await q.evaluate(
            "!!document.querySelector('#m_pw') && !document.querySelector('#su_code')"))
        await q.fill("#m_pw", PW)
        await q.click(".modal-foot .btn.primary")
        ok = await wait(q, "!!document.querySelector('#rc_ok')")
        check("F3 new recovery codes issued", ok)
        await q.keyboard.press("Escape")
        await q.wait_for_timeout(300)
        check("F4 the codes dialog does not close on Esc", await q.evaluate("!!document.querySelector('#rc_ok') && !document.querySelector('#dlg').hidden"))
        await q.click(".modal-foot .btn.primary")
        await q.wait_for_timeout(200)
        check("F4 ... nor on 我已保存 before ticking", await q.evaluate("!document.querySelector('#dlg').hidden && /勾选/.test(document.querySelector('#rc_err').textContent)"))
        await q.check("#rc_ok")
        await q.click(".modal-foot .btn.primary")
        await q.wait_for_timeout(300)
        check("F4 ticked -> closes", await q.evaluate("document.querySelector('#dlg').hidden"))
        await shot(q, "5-account.png")
        await ctx2.close()

        # ---- lost factor at sign-in: notify the administrators
        ctx3 = await b.new_context(viewport={"width": 1280, "height": 860})
        r = await ctx3.new_page()
        r.on("pageerror", lambda e: errs.append(str(e)))
        await login(r, "mfauser")
        ok = await wait(r, "!document.querySelector('#stepCode').hidden")
        await r.click("#lostFactor")
        await r.click("#lostFactorReq")
        ok = ok and await wait(r, "/已通知管理员/.test(document.querySelector('#lostFactorMsg').textContent)")
        check("F5 sign-in: 'notify administrators' after the password", ok)
        await shot(r, "6-lost.png")
        await ctx3.close()
        conn = mdb.connect()                            # admin has no second factor: policy back to optional
        mdb.set_meta(conn, "security", '{"mfa": "optional"}')
        conn.commit()
        conn.close()
        await ctx.clear_cookies()
        await login(pg, "admin")
        await pg.goto(BASE + "/#/users")
        ok = await wait(pg, "/申请重置/.test(document.body.textContent)")
        await shot(pg, "7-users.png")
        check("F6 administrators see the request on the account list", ok)

        # ---- mobile: the bottom bar makes way, the AI page uses the whole screen
        await pg.goto(BASE + "/#/ai")
        await pg.wait_for_timeout(800)
        check("M0 the composer never uses a native placeholder (browsers had replaced it with a stray label)",
              await pg.evaluate("""() => { const ta = document.querySelector('#aiText'), ph = document.querySelector('#aiPh');
                return !!ta && !ta.hasAttribute('placeholder') && !!ph && !ph.hidden && ph.textContent.indexOf('输入问题') === 0; }"""))
        await pg.fill("#aiText", "测试")
        check("M0 typing hides the hint", await pg.evaluate("document.querySelector('#aiPh').hidden"))
        await pg.fill("#aiText", "")
        check("M0 clearing the box brings the hint back", await pg.evaluate("!document.querySelector('#aiPh').hidden"))
        mctx = await b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True, device_scale_factor=2)
        mp = await mctx.new_page()
        mp.on("pageerror", lambda e: errs.append(str(e)))
        await login(mp, "admin")
        await mp.goto(BASE + "/#/ai")
        await mp.wait_for_timeout(900)
        v = await mp.evaluate("""() => {
          const r = s => { const e = document.querySelector(s); const b = e ? e.getBoundingClientRect() : {width:0, height:0};
            return {w: Math.round(b.width), h: Math.round(b.height)} };
          const ta = document.querySelector('#aiText'), ph = document.querySelector('#aiPh');
          return {topW: r('.topbar').w, wrapW: r('.ai-wrap').w, wrapH: r('.ai-wrap').h, tabH: r('.tabbar').h,
                  vh: innerHeight, ph: !!ph && !ph.hidden, placeholder: ta ? ta.hasAttribute('placeholder') : null};
        }""")
        check("M1 mobile AI page: no page title bar, the chat is full width", v["topW"] == 0 and v["wrapW"] == 390, v)
        check("M2 mobile AI page: the chat fills the screen above the bottom bar",
              abs(v["wrapH"] - (v["vh"] - v["tabH"])) <= 2, v)
        check("M3 the composer hint is a page element, with no native placeholder to be replaced", v["ph"] and v["placeholder"] is False, v)
        await mp.click("#aiText")
        await mp.wait_for_timeout(500)
        v2 = await mp.evaluate("""() => ({
          tab: getComputedStyle(document.querySelector('.tabbar')).display,
          wrapH: Math.round(document.querySelector('.ai-wrap').getBoundingClientRect().height), vh: innerHeight})""")
        check("M4 focusing the composer hides the bottom bar and grows the chat",
              v2["tab"] == "none" and v2["wrapH"] >= v2["vh"] - 2, v2)
        await mp.evaluate("document.querySelector('#aiText').blur()")
        await mp.goto(BASE + "/#/overview")
        await mp.wait_for_timeout(1500)
        await mp.evaluate("window.scrollTo(0, 300)")
        await mp.wait_for_timeout(450)
        check("M5 scrolling down hides the bottom bar", await mp.evaluate("document.body.classList.contains('tab-hidden')"))
        await mp.evaluate("window.scrollTo(0, 0)")
        await mp.wait_for_timeout(450)
        check("M6 back at the top it returns", await mp.evaluate("!document.body.classList.contains('tab-hidden')"))
        bad = []
        for r in ("overview", "servers", "groups", "settings", "users", "audit", "account", "sites", "security",
                  "history", "uploads", "agent", "templates", "system", "screens", "twin", "tickets", "analysis", "cloud"):
            await mp.goto(BASE + "/#/" + r)
            await mp.wait_for_timeout(650)
            q = await mp.evaluate("({sw: document.documentElement.scrollWidth, iw: innerWidth, vw: visualViewport.width})")
            if q["sw"] > q["vw"] + 2 or q["iw"] > q["vw"] + 2:
                bad.append((r, q))
        check("M7 every page fits the phone width (no sideways scrolling)", not bad, bad[:4])
        queue([{"content": "| 服务器 | 数值 |\n|---|---|\n| 一台名字非常长的生产服务器用于检查换行 | 1234567890 |\n\n```\n"
                           + "x" * 300 + "\n```\n\nhttps://example.com/" + "a" * 120}])
        await mp.goto(BASE + "/#/ai")
        await mp.wait_for_timeout(800)
        await mp.click(".ai-head [data-new]")
        await mp.fill("#aiText", "给我一个表格")
        await mp.click("#aiSend")
        ok = await wait(mp, "!!document.querySelector('.ai-md table')")
        m8 = await mp.evaluate("""() => {
          const md = document.querySelector('.ai-md'), b = md && md.getBoundingClientRect();
          const tw = document.querySelector('.ai-md .table-wrap');
          return {right: b && Math.round(b.right), sw: document.documentElement.scrollWidth, vw: visualViewport.width,
                  box: tw ? [tw.clientWidth, tw.scrollWidth] : null, code: !!document.querySelector('.ai-md .ai-code')};
        }""")
        check("M8 an answer with a table, a long code block and a long URL stays inside the phone width",
              ok and m8["right"] <= m8["vw"] and m8["sw"] <= m8["vw"] + 2 and m8["box"] and m8["code"], m8)
        badl = []
        await mp.set_viewport_size({"width": 844, "height": 390})
        for r in ("overview", "servers", "analysis", "system", "ai"):
            await mp.goto(BASE + "/#/" + r)
            await mp.wait_for_timeout(650)
            q = await mp.evaluate("({sw: document.documentElement.scrollWidth, iw: innerWidth, vw: visualViewport.width})")
            if q["sw"] > q["vw"] + 2 or q["iw"] > q["vw"] + 2:
                badl.append((r, q))
        check("M9 the same pages also fit a phone turned sideways", not badl, badl[:3])
        await mp.set_viewport_size({"width": 390, "height": 844})
        await mctx.close()

        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    for u, role in (("admin", "admin"), ("admin2", "admin"), ("mfauser", "viewer")):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,1)",
                     (u, mdb.hash_password(PW), role, now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "active": "abcd1234", "profiles": [
        {"id": "abcd1234", "kind": "custom", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "api_key": "test-key-123", "model": "mock"}]}))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('web1','web1','ssh','10.0.0.1',22,'r','',1,1,'',?,?)", (now, now))
    conn.commit()
    conn.close()
    llm = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT)
    try:
        wait_port(PORT)
        wait_port(LLM)
        asyncio.run(run())
    finally:
        web.terminate()
        llm.terminate()
    print("%d/%d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
