#!/usr/bin/env python3
"""1.6.10 browser test (Playwright + Chrome).

  Voice  the microphone and auto-read buttons appear when the browser exposes the speech APIs;
         the microphone toggles recording; an answer can be read aloud and stops at the end;
         the auto-read switch is remembered; no page errors

  python3 tests/ui1610_voice.py [--shots DIR]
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
WORK = tempfile.mkdtemp(prefix="ui1610_")
PORT, LLM = 8980, 8981
ENV = {"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "ui1610-" + "s" * 30,
       "MONITOR_PORT": str(PORT)}
os.environ.update(ENV)
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import check, R, wait_port  # noqa: E402
os.environ.update(ENV)

BASE = "http://127.0.0.1:%d" % PORT
SHOTS = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else ""
PW = "Pass-admin-12345"

# 浏览器语音能力由测试注入，避免依赖真实麦克风和语音服务
SPEECH_STUB = """
Object.defineProperty(window, 'speechSynthesis', {configurable: true, value: {
  getVoices(){ return []; },
  speak(u){ window.__spoken = (window.__spoken || []).concat(u.text); window.__last = u;
    setTimeout(()=>{ if(u.onend) u.onend(); }, 250); },
  cancel(){ const u = window.__last; if(u && u.onend) u.onend(); }
}});
window.SpeechRecognition = class {
  constructor(){ this.lang = ''; this.continuous = false; this.interimResults = true; }
  start(){ setTimeout(()=>{ if(this.onstart) this.onstart(); }, 10); }
  stop(){ setTimeout(()=>{ if(this.onend) this.onend(); }, 10); }
};
"""


async def shot(pg, name):
    if SHOTS:
        await pg.screenshot(path=os.path.join(SHOTS, name))


def queue(items):
    json.dump(items, open(os.path.join(WORK, "queue.json"), "w"))


async def wait(pg, js, n=60):
    for _ in range(n):
        if await pg.evaluate(js):
            return True
        await pg.wait_for_timeout(250)
    return False


async def login(pg, user, pw=PW):
    await pg.goto(BASE + "/")
    await pg.wait_for_timeout(800)
    await pg.fill("#u", user)
    await pg.fill("#p", pw)
    await pg.press("#p", "Enter")
    await pg.wait_for_timeout(2500)


async def run():
    from playwright.async_api import async_playwright
    async with async_playwright() as p:
        exe = "/usr/bin/google-chrome"
        b = await p.chromium.launch(executable_path=exe if os.path.exists(exe) else None, args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 900})
        await ctx.add_init_script(SPEECH_STUB)
        pg = await ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        await login(pg, "admin")

        await pg.goto(BASE + "/#/ai")
        await pg.wait_for_timeout(900)
        await pg.click("[data-new]")
        queue([{"content": "语音测试回答。"}])
        await pg.fill("#aiText", "测试语音")
        await pg.press("#aiText", "Enter")
        ok = await wait(pg, "!!document.querySelector('.ai-msg.bot .ai-md') && /语音测试回答/.test(document.querySelector('#aiMsgs').textContent)")
        check("V1 answer arrives", ok)

        check("V2 microphone and auto-read buttons are shown when the browser exposes the APIs",
              await pg.is_visible("#aiMic") and await pg.is_visible("#aiAutoToggle"))
        check("V3 each answer has a read-aloud button", await pg.is_visible(".ai-msg.bot .ai-speak"))
        await shot(pg, "1-voice-buttons.png")

        await pg.click("#aiMic")
        ok = await wait(pg, "document.querySelector('#aiMic').classList.contains('rec')")
        check("V4 microphone starts recording", ok)
        await pg.click("#aiMic")
        ok = await wait(pg, "!document.querySelector('#aiMic').classList.contains('rec')")
        check("V5 microphone stops recording", ok)

        await pg.click(".ai-msg.bot .ai-speak")
        ok = await wait(pg, "(window.__spoken || []).some(t => t.indexOf('语音测试回答') >= 0)")
        check("V6 the answer is sent to speech playback", ok)
        check("V6 the read-aloud button shows the speaking state", await pg.evaluate(
            "document.querySelector('.ai-msg.bot .ai-speak').classList.contains('on')"))
        ok = await wait(pg, "!document.querySelector('.ai-msg.bot .ai-speak').classList.contains('on')")
        check("V6 the speaking state clears when playback ends", ok)

        before = await pg.evaluate("(window.__spoken || []).length")
        await pg.click("#aiAutoToggle")
        check("V7 turning auto-read on reads the current answer at once",
              await pg.evaluate("(window.__spoken || []).length > %d" % before))
        check("V7 auto-read is remembered", await pg.evaluate(
            "localStorage.getItem('mon_ai_autospeak') === '1' && /自动朗读：开/.test(document.querySelector('#aiAutoToggle').getAttribute('aria-label'))"))
        await pg.click("#aiAutoToggle")
        check("V8 auto-read can be switched off", await pg.evaluate(
            "localStorage.getItem('mon_ai_autospeak') === '0' && /自动朗读：关/.test(document.querySelector('#aiAutoToggle').getAttribute('aria-label'))"))
        await shot(pg, "2-voice-state.png")

        check("no page errors", not errs, errs[:3])
        await b.close()


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,1)",
                 ("admin", mdb.hash_password(PW), "admin", now))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    mdb.set_meta(conn, "ai", json.dumps({"enabled": True, "active": "abcd1234", "profiles": [
        {"id": "abcd1234", "kind": "custom", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "api_key": "test-key-123", "model": "mock"}]}))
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
