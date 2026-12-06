#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.16 UI tests (sandbox only): the "AI 接入" page — connection info, create a token (re-verification, shown once,
config snippets), revoke, fix requests table, review dialog (plan), approve with re-verification, report view and
download link, audit labels, phone width without horizontal overflow, English rendering.
  python3 tests/ui216.py
"""
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="ui216_")
SH = os.path.join(WORK, "shots")
os.makedirs(SH)
PORT = 8983
BASE = "http://localhost:%d" % PORT
STUB = os.path.join(WORK, "stubbin")
os.makedirs(STUB)
for name, body in (("dpkg-query", "#!/bin/sh\necho 1.0\n"), ("apt-get", "#!/bin/sh\nexit 0\n")):
    open(os.path.join(STUB, name), "w").write(body)
    os.chmod(os.path.join(STUB, name), 0o755)
ENV = dict(os.environ, MONITOR_DB=WORK + "/monitor.db", MONITOR_KEY="/tmp/mt/opspulse_ed25519",
           MONITOR_KNOWN_HOSTS="/tmp/mt/known_hosts", MONITOR_TMP=WORK, MONITOR_PASS="Bootstrap-Pass-1",
           MONITOR_PORT=str(PORT), MONITOR_TERM_LOGS=WORK + "/term_logs", MONITOR_SECTOOLS=WORK + "/sectools",
           PATH=STUB + ":" + os.environ["PATH"])
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    ENV.pop(k, None)
os.environ.update(ENV)
import monitor_db as mdb   # noqa: E402
import secscan             # noqa: E402

res, errs = [], []


def check(n, c, x=""):
    res.append(bool(c))
    print(("PASS " if c else "FAIL ") + n + ("" if c else "  ← " + str(x)[:300]))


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
USER_DATA = re.compile(r"^本机$|OpsAgent|修复测试")


def mcp(token, method, params=None, mid=1):
    body = json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request("http://127.0.0.1:%d/mcp" % PORT, data=body, method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
        return json.loads(r.read())


async def login(pg, u, p):
    await pg.goto(BASE + "/")
    await pg.fill("#u", u)
    await pg.fill("#p", p)
    await pg.click("#loginBtn")
    await pg.wait_for_selector("#shell:not([hidden])")


async def main():
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES('admin',?,'admin',1,'',?)",
                 (mdb.hash_password("Bootstrap-Pass-1"), now))
    conn.commit()
    conn.close()
    vulns = [{"id": "CVE-2024-6387", "pkg": "openssh-server", "installed": "1:9.6p1-3ubuntu13", "fixed": "1:9.6p1-3ubuntu13.3",
              "sev": "CRITICAL", "kev": True, "title": "regreSSHion", "url": "", "status": "fixed"}]
    secscan._save_meta("vuln:local", {"ok": 1, "error": "", "ts": now, "os": "Ubuntu 24.04", "vulns": vulns, "total": 1,
                                      "counts": {"CRITICAL": 1}, "kev": 1, "fixable": 1})
    web = subprocess.Popen([sys.executable, "webapp.py"], cwd=ROOT, env=ENV, stdout=open(WORK + "/web.log", "w"),
                           stderr=subprocess.STDOUT)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.2)
    try:
        async with async_playwright() as p:
            b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
            ctx = await b.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            pg = await ctx.new_page()
            pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
            pg.on("pageerror", lambda e: errs.append(str(e)))
            await login(pg, "admin", "Bootstrap-Pass-1")
            check("侧边栏有“AI 接入”", await pg.locator('#nav a[data-route=agent]').count() == 1)
            await pg.evaluate("r => { const g = document.querySelector('#nav a[data-route=' + r + ']').closest('.nav-group.folded'); if(g) g.querySelector('.nav-sec').click(); }", "agent")   # 菜单分组折叠后先展开
            await pg.click('#nav a[data-route=agent]')
            await pg.wait_for_selector("#agConn code")
            t = await pg.inner_text("#agConn")
            check("连接信息：MCP 地址与 REST 接口", "/mcp" in t and "/api/agent/v1/call" in t, t)
            check("空状态提示", "还没有访问令牌" in await pg.inner_text("#agTokens") and "还没有变更申请" in await pg.inner_text("#agFixes"))
            await pg.screenshot(path=SH + "/01_empty.png", full_page=True)

            await pg.click("#agNew")
            await pg.wait_for_selector("#tk_name")
            await pg.fill("#tk_name", "OpsAgent")
            await pg.check("[data-scope=manage]")
            await pg.check("[data-scope=fix]")
            check("勾选“漏洞修复”后出现“允许在对话中确认”", await pg.is_visible("#tk_cc"))
            await pg.check("#tk_cc")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_timeout(400)
            check("未输入密码时提示错误", "密码" in await pg.inner_text("#tk_err"), await pg.inner_text("#tk_err"))
            await pg.fill("#tk_pw", "Bootstrap-Pass-1")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_selector(".agent-copy code")
            token = await pg.inner_text(".agent-copy code")
            dt = await pg.inner_text("#dlgBody")
            check("令牌只显示一次，附 Claude Code / MCP JSON / 环境变量配置", token.startswith("opk_") and "claude mcp add --transport http" in dt
                  and '"mcpServers"' in dt and "MONITOR_TOKEN=" in dt, dt[:300])
            await pg.screenshot(path=SH + "/02_token.png")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_selector("#agTokens tbody tr")
            row = await pg.inner_text("#agTokens tbody tr")
            check("令牌列表：名称、权限、对话中确认、有效", "OpsAgent" in row and "漏洞修复" in row and "允许在对话中确认" in row
                  and "有效" in row and token not in row, row)

            # an AI submits a fix request through MCP
            out = mcp(token, "tools/call", {"name": "create_fix_request", "arguments": {
                "reason": "修复测试：在野利用漏洞", "vulnerabilities": [{"server_id": "local"}]}})
            rid = json.loads(out["result"]["content"][0]["text"])["request_id"]
            await pg.reload()
            await pg.wait_for_selector("#agFixes tbody tr")
            row = await pg.inner_text("#agFixes tbody tr")
            check("修复申请列表：编号、来源、范围、待确认", rid in row and "OpsAgent" in row and "1 个漏洞" in row and "待确认" in row, row)
            check("只有一个待确认时不显示批量按钮", await pg.is_hidden("#agBatch"))
            await pg.click("#agFixes [data-fix]")
            await pg.wait_for_selector(".agent-report")
            d = await pg.inner_text("#dlgBody")
            check("审阅弹窗：方案（Markdown 渲染为表格）、提示、下载方案", "openssh-server" in d and "确认后平台会按下面的方案" in d
                  and await pg.locator(".agent-report table").count() >= 1 and "下载方案" in d, d[:300])
            await pg.screenshot(path=SH + "/03_review.png")
            check("10 分钟内已验证过（刚创建令牌）：不再要求密码", await pg.locator("#fx_pw").count() == 0
                  and "10 分钟内已验证过" in d, d[-200:])
            await pg.click("#dlgFoot .btn.primary")
            ok = False
            for _ in range(60):
                await pg.wait_for_timeout(500)
                row = await pg.inner_text("#agFixes tbody tr")
                if "部分完成" in row or "已完成" in row or "失败" in row:
                    ok = True
                    break
            check("确认后执行，列表自动刷新到结束状态", ok, row)
            await pg.click("#agFixes [data-fix]")
            await pg.wait_for_selector(".agent-report")
            d = await pg.inner_text("#dlgBody")
            check("查看报告：结论、回退方案、下载报告", "漏洞修复报告" in d and "回退方案" in d and "下载报告" in d, d[:300])
            async with pg.expect_download() as dl:
                await pg.click(".agent-fixhead a")
            path = await (await dl.value).path()
            check("下载报告为 Markdown", open(path, encoding="utf-8").read().startswith("# 漏洞修复报告"))
            await pg.screenshot(path=SH + "/04_report.png")
            await pg.click("#dlgClose")

            for i in range(2):
                mcp(token, "tools/call", {"name": "create_fix_request", "arguments": {
                    "reason": "修复测试：批量 %d" % i, "vulnerabilities": [{"server_id": "local"}]}})
            await pg.reload()
            await pg.wait_for_selector("#agBatch:not([hidden])")
            check("两个以上待确认时显示“一次确认全部待确认”", "2 个" in await pg.inner_text("#agBatch"))
            await pg.click("#agBatch")
            await pg.wait_for_selector(".agent-batch")
            check("批量确认弹窗列出全部待确认申请", await pg.locator(".agent-batch [data-id]").count() == 2)
            await pg.screenshot(path=SH + "/04b_batch.png")
            await pg.click("#dlgFoot .btn.primary")
            await pg.wait_for_timeout(1500)
            st = await pg.evaluate("async () => (await (await fetch('/api/admin/agent')).json()).requests.filter(x=>x.status==='pending').length")
            check("一次确认后不再有待确认申请", st == 0, st)
            await pg.goto(BASE + "/#/audit")
            await pg.wait_for_timeout(1200)
            a = await pg.inner_text("#view-audit")
            check("操作日志：AI 接入相关操作有中文名称", "新建 AI 访问令牌" in a and "AI 提交修复申请" in a and "确认 AI 变更申请" in a, a[:500])

            # ---- mobile
            m = await b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
            mp = await m.new_page()
            mp.on("pageerror", lambda e: errs.append(str(e)))
            await login(mp, "admin", "Bootstrap-Pass-1")
            await mp.goto(BASE + "/#/agent")
            await mp.wait_for_selector("#agFixes tbody tr")
            sw = await mp.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            check("手机：AI 接入页无横向溢出", sw[0] <= sw[1] + 1, sw)
            await mp.screenshot(path=SH + "/05_mobile.png", full_page=True)

            # ---- English
            await pg.evaluate("""async () => { await fetch('/api/me/lang', {method:'POST', headers:{'Content-Type':'application/json',
              'X-Requested-With':'monitor'}, body: JSON.stringify({lang:'en'})}); localStorage.setItem('monitor_lang','en'); }""")
            await pg.goto(BASE + "/#/agent")
            await pg.reload()
            await pg.wait_for_selector("#agFixes tbody tr")
            await pg.wait_for_timeout(500)
            left = [x for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            await pg.click("#agNew")
            await pg.wait_for_selector("#tk_name")
            await pg.check("[data-scope=fix]")
            left += [x for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            await pg.screenshot(path=SH + "/06_en_form.png")
            await pg.click("#dlgClose")
            await pg.click("#agFixes [data-fix]")
            await pg.wait_for_selector(".agent-report")
            left += [x for x in await pg.evaluate(LEFT_JS) if not USER_DATA.search(x)]
            await pg.screenshot(path=SH + "/07_en_report.png")
            open(WORK + "/left.json", "w").write(json.dumps(sorted(set(left)), ensure_ascii=False, indent=0))
            check("英文：AI 接入页无残留中文", not left, sorted(set(left)))
            await b.close()
    finally:
        web.terminate()
    check("无控制台 / CSP 错误", not [e for e in errs if "status of 4" not in e], errs[:5])
    print("\nshots:", SH)
    print("%d / %d passed" % (sum(res), len(res)))
    sys.exit(0 if all(res) else 1)


asyncio.run(main())
