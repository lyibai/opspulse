#!/usr/bin/env python3
"""1.6.3 browser test (Playwright + Chrome): cloud account dialog with per-provider key fields, "✦ AI 帮填" in the
dialog header, AI drawer fills the form with keys pasted into the chat (resolved in the browser), redaction notice and
"delete chat", floating AI button, mobile width.

  python3 tests/ui163.py [--shots DIR]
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
WORK = tempfile.mkdtemp(prefix="ui163_")
PORT, LLM = 8963, 8964
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui163-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui163-" + "s" * 30,
                   "MONITOR_PORT": str(PORT)})

BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
AK, SK = "LTAI5tQ8vKpZ3mW9xYbN2cRd", "Zx9Kq2Lm7Pw4Rt8Vb3Nc6Hj1Df5Gs0Ae"


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


def queue(items):
    json.dump(items, open(os.path.join(WORK, "queue.json"), "w"))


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
        await pg.fill("#p", "Pass-admin-12345")
        await pg.press("#p", "Enter")
        await pg.wait_for_timeout(1200)
        await pg.goto(BASE + "/#/cloud")
        await pg.wait_for_selector("#clTabs")
        await pg.click('#clTabs [data-t="accounts"]')
        await pg.wait_for_selector("#clAdd")
        check("floating AI button shown", await pg.evaluate("!document.getElementById('aidFab').hidden"))
        await pg.click("#clAdd")
        await pg.wait_for_selector("#cak_access_key_id")
        st = await pg.evaluate("""[!!document.querySelector('#cak_access_key_secret[type=password]'), document.getElementById('ca_refbox').hidden,
          !document.getElementById('ca_reg').placeholder, !document.getElementById('dlgAi').hidden]""")
        check("aliyun key fields (secret is a password input), reference box hidden, regions no placeholder, AI button", st[0] and st[1] and st[2] and st[3], st)
        await pg.select_option("#ca_prov", "oci")
        check("OCI: multiline private key", await pg.evaluate("!!document.querySelector('textarea#cak_private_key')"))
        await pg.select_option("#ca_prov", "aliyun")
        await pg.click('input[name=ca_mode][value=ref]')
        check("reference mode shows the reference box", await pg.evaluate("!document.getElementById('ca_refbox').hidden && document.getElementById('ca_keys').hidden"))
        await pg.click('input[name=ca_mode][value=vault]')
        await shot(pg, "cloud_account_dialog.png")
        # AI drawer fills the form
        queue([{"tool": "fill_form", "args": {"values": {"ca_name": "阿里云-生产", "cak_access_key_id": "[[secret#1]]",
                                                         "cak_access_key_secret": "[[secret#2]]"}, "note": "已按你给的密钥填写"}},
               {"content": "已填好，请检查后点保存。配置完成后建议删除这条对话。"}])
        await pg.click("#dlgAi")
        await pg.wait_for_selector("#aiDrawer:not([hidden])")
        check("drawer sees the form fields", await pg.evaluate("/表单的 \\d+ 个字段|fields of this form/.test(document.getElementById('aidBody').textContent)"))
        await pg.fill("#aidText", "帮我填好：AccessKey ID: %s AccessKey Secret: %s" % (AK, SK))
        await pg.click("#aidSend")
        await pg.wait_for_selector("#aiDrawer .aid-warn")          # 1.6.3: warned first, the form dialog stays open
        check("pasting keys: warning inside the drawer, form still open", await pg.evaluate(
            "!!document.getElementById('cak_access_key_secret') && /仍然发送|Send anyway/.test(document.querySelector('.aid-warn').textContent)"))
        await pg.click('#aiDrawer .aid-warn [data-w="1"]')
        for _ in range(60):
            if await pg.evaluate("document.getElementById('cak_access_key_secret').value.length > 0"):
                break
            await pg.wait_for_timeout(250)
        vals = await pg.evaluate("[document.getElementById('ca_name').value, document.getElementById('cak_access_key_id').value, document.getElementById('cak_access_key_secret').value]")
        check("form filled with the real keys (resolved in the browser)", vals == ["阿里云-生产", AK, SK], [vals[0], len(vals[1]), len(vals[2])])
        await pg.wait_for_timeout(600)
        body = await pg.evaluate("document.getElementById('aidBody').innerHTML")
        check("drawer shows placeholders, never the keys", AK not in body and SK not in body and "密钥 #1" in body)
        check("drawer suggests deleting the chat", "data-del-chat" in body and "删除对话" in body)
        reqs = open(os.path.join(WORK, "requests.jsonl")).read()
        check("model requests carry no key", AK not in reqs and SK not in reqs and "[[secret#2]]" in reqs)
        await shot(pg, "ai_drawer_fill.png")
        await pg.click("[data-del-chat]")
        await pg.wait_for_timeout(800)
        check("chat deleted", await pg.evaluate("!document.querySelector('[data-del-chat]')"))
        await pg.click("#aidClose")
        # save through the dialog -> encrypted
        btn = pg.locator("#dlgFoot button", has_text="保存")
        await btn.click()
        await pg.wait_for_timeout(1500)
        txt = await pg.evaluate("document.querySelector('#view-cloud') ? document.querySelector('#view-cloud').textContent : document.body.textContent")
        check("account row shows encrypted credentials", "已加密保存" in txt and AK not in txt)
        for _ in range(40):                                   # first collection after a new account (fails: no network) then picker / toast
            if await pg.evaluate("!document.getElementById('dlg').hidden"):
                break
            await pg.wait_for_timeout(250)
        await pg.keyboard.press("Escape")
        import monitor_db as mdb
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT cred_ref, secret_enc FROM cloud_accounts WHERE name='阿里云-生产'").fetchone()
        finally:
            conn.close()
        check("stored as vault: with sealed keys", row and row[0] == "vault:" and row[1].startswith("enc1:") and AK not in row[1], row and row[0])
        # edit: saved indicators
        await pg.click('tr:has-text("阿里云-生产") [data-edit]')
        await pg.wait_for_selector("#cak_access_key_id")
        ph = await pg.evaluate("[document.getElementById('cak_access_key_secret').placeholder, document.getElementById('cak_access_key_secret').value, document.querySelectorAll('.cl-saved').length]")
        check("edit: saved keys not sent back, 'saved' shown", "已保存" in ph[0] and ph[1] == "" and ph[2] == 2, ph)
        await pg.keyboard.press("Escape")
        # resources: overlap banner, picker, phone cards
        await pg.click('#clTabs [data-t="resources"]')
        await pg.wait_for_selector("#clDup")
        check("overlap banner on the resources tab", "同一台机器" in await pg.evaluate("document.querySelector('.cl-dupbar').textContent"))
        await pg.click("#clDup")
        await pg.wait_for_selector(".cl-pick")
        n = await pg.evaluate("[document.querySelectorAll('.cl-pickrow').length, document.querySelectorAll('select.cl-dupsel').length]")
        check("'review' opens only the overlapping resources", n == [1, 1], n)
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        await pg.click("#clPick")
        await pg.wait_for_selector(".cl-pick")
        n = await pg.evaluate("[document.querySelectorAll('.cl-pickrow').length, document.querySelectorAll('select.cl-dupsel').length, document.querySelectorAll('input[data-k]:checked').length]")
        check("picker lists resources with overlap choices", n[0] == 3 and n[1] == 1 and n[2] == 3, n)
        await pg.select_option("select.cl-dupsel", "replace")
        check("replace shows what will happen", await pg.evaluate("!document.getElementById('pkRep').hidden && /停用 1 个/.test(document.getElementById('pkRep').textContent)"))
        await pg.click('.cl-pickrow:has-text("cache-09") input[data-k]')
        await shot(pg, "cloud_pick.png")
        await pg.locator("#dlgFoot button", has_text="保存").click()
        await pg.wait_for_timeout(1200)
        st = await pg.evaluate("[!!document.querySelector('.cl-dupbar'), document.querySelectorAll('tr.cl-off').length]")
        check("after saving: no banner, one unmonitored row", st == [False, 1], st)
        conn = mdb.connect()
        try:
            check("manual server disabled by replace", conn.execute("SELECT enabled FROM servers WHERE id='man1'").fetchone()[0] == 0)
        finally:
            conn.close()
        # 1.6.3 review: adding a website that is the same machine as a cloud resource asks first
        await pg.goto(BASE + "/#/sites")
        await pg.wait_for_selector("#addSite")
        await pg.click("#addSite")
        await pg.fill("#w_name", "DB 健康检查")
        await pg.fill("#w_url", "https://43.0.0.2/health")
        await pg.locator("#dlgFoot button", has_text="添加并检查").click()
        await pg.wait_for_selector(".cloud-ov")
        t = await pg.evaluate("document.querySelector('.cloud-ov').textContent")
        btns = await pg.evaluate("[...document.querySelectorAll('#dlgFoot button')].map(b=>b.textContent.trim())")
        check("website form: overlap with a cloud resource is asked", "db-02" in t and "监控中" in t and btns == ["返回修改", "只用云资源（不添加）", "只监控这个网站", "两者都保留"], [t[:80], btns])
        await shot(pg, "site_overlap.png")
        await pg.locator("#dlgFoot button", has_text="两者都保留").click()
        await pg.wait_for_timeout(1500)
        conn = mdb.connect()
        try:
            n = conn.execute("SELECT COUNT(*) FROM sites WHERE url='https://43.0.0.2/health'").fetchone()[0]
            ch = conn.execute("SELECT dup_choice, monitored FROM cloud_resources WHERE res_id='ins-02'").fetchone()
            check("keep both: website saved and the pair is not asked about again", n == 1 and ch[0] == "both", [n, tuple(ch)])
        finally:
            conn.close()
        await pg.goto(BASE + "/#/cloud")
        await pg.wait_for_selector("#clTabs")
        await pg.click('#clTabs [data-t="resources"]')
        await pg.wait_for_timeout(800)
        await pg.set_viewport_size({"width": 390, "height": 800})
        await pg.wait_for_timeout(400)
        ov = await pg.evaluate("""(()=>{const v=document.querySelector('#view-cloud')||document.body;const tr=document.querySelector('.cl-restbl tbody tr');
          return [document.documentElement.scrollWidth, getComputedStyle(tr).display, [...document.querySelectorAll('.cl-restbl td')].filter(td=>td.getBoundingClientRect().right>392).length,
                  getComputedStyle(document.querySelector('.cl-restbl thead')).display]})()""")
        check("phone: resource rows are cards, nothing wider than the screen", ov[0] <= 392 and ov[1] == "block" and ov[2] == 0 and ov[3] == "none", ov)
        await shot(pg, "cloud_mobile.png")
        fit = """(()=>{const b=document.querySelector('#dlg > *');const r=b.getBoundingClientRect();
          return [Math.round(r.left), Math.round(r.right), document.documentElement.scrollWidth,
                  [...document.querySelectorAll('#dlgBody *')].filter(e=>e.getBoundingClientRect().right>r.right+1).length]})()"""
        await pg.click("#clPick")
        await pg.wait_for_selector(".cl-pick")
        ov = await pg.evaluate(fit)
        check("phone: resource picker fits the screen", ov[0] >= 0 and ov[1] <= 392 and ov[2] <= 392 and ov[3] == 0, ov)
        check("picker groups show type names", await pg.evaluate("[...document.querySelectorAll('.cl-pickgrp h4')].some(h=>/云服务器|ECS/.test(h.textContent))"))
        await shot(pg, "cloud_pick_mobile.png")
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        await pg.click(".cl-restbl tr.cl-row")
        await pg.wait_for_selector(".cl-kv")
        await pg.wait_for_timeout(500)
        ov = await pg.evaluate(fit)
        check("phone: resource details fit the screen", ov[0] >= 0 and ov[1] <= 392 and ov[2] <= 392 and ov[3] == 0, ov)
        await shot(pg, "cloud_detail_mobile.png")
        await pg.keyboard.press("Escape")
        await pg.wait_for_timeout(300)
        await pg.click('#clTabs [data-t="accounts"]')
        await pg.wait_for_timeout(500)
        ov = await pg.evaluate("[document.documentElement.scrollWidth, [...document.querySelectorAll('.cl-tbl td')].filter(td=>td.getBoundingClientRect().right>392).length]")
        check("phone: accounts table fits", ov[0] <= 392 and ov[1] == 0, ov)
        await shot(pg, "cloud_mobile_accounts.png")
        for tab in ("overview", "billing", "templates", "ops"):
            await pg.click('#clTabs [data-t="%s"]' % tab)
            await pg.wait_for_timeout(600)
            w = await pg.evaluate("document.documentElement.scrollWidth")
            check("phone: %s tab fits the screen" % tab, w <= 392, w)
        # mobile drawer
        await pg.click("#aidFab")
        await pg.wait_for_selector("#aiDrawer:not([hidden])")
        w = await pg.evaluate("document.getElementById('aiDrawer').getBoundingClientRect().width")
        check("mobile: drawer is full width", abs(w - 390) < 2, w)
        await shot(pg, "ai_drawer_mobile.png")
        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "active": "abcd1234", "profiles": [
        {"id": "abcd1234", "kind": "custom", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "api_key": "test-key-123", "model": "mock"}]}))
    import cloudmon
    cloudmon.ensure_schema(conn)
    conn.execute("INSERT INTO cloud_accounts(name,provider,cred_ref,created_at,last_ok,interval) VALUES('腾讯云-生产环境-华南地区-长名称测试账号','tencent','env:NOPE',?,?,86400)", (now, now))
    aid = conn.execute("SELECT id FROM cloud_accounts WHERE provider='tencent'").fetchone()[0]
    for rid, name, ip in (("ins-aaaaaaaaaaaaaaaaaaaaaaaaaa01", "web-01-very-long-instance-name-for-overflow-check", "43.0.0.1"),
                          ("ins-02", "db-02", "43.0.0.2"), ("lhins-09", "cache-09", "43.0.0.9")):
        conn.execute("INSERT INTO cloud_resources(account_id,res_id,type,name,region,status,ip_public,ip_private,spec,cpu,mem,updated_at,first_seen) "
                     "VALUES(?,?,'cvm',?,'ap-guangzhou-very-long-region','running',?,'10.10.10.10, 10.10.10.11, 10.10.10.12','S5.LARGE16-EXTRA',12.5,40,?,?)",
                     (aid, rid, name, ip, now, now))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('man1','手动 Web','ssh','43.0.0.1',22,'r','',1,1,'',?,?)", (now, now))
    conn.commit()
    conn.close()
    llm = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT,
                           env=dict(os.environ, HTTPS_PROXY="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9",
                                    NO_PROXY="127.0.0.1,localhost"))        # cloud APIs unreachable on purpose
    try:
        wait_port(PORT)
        wait_port(LLM)
        asyncio.run(run())
    finally:
        web.terminate()
        llm.terminate()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
