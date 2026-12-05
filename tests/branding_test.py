#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Branding and sign-in page tests (sandbox only; Playwright + Chrome). python3 tests/branding_test.py"""
import asyncio, os, sys, subprocess, tempfile, time, socket, json, base64, zlib, struct, urllib.request, urllib.error
from http import cookiejar
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); OUT=tempfile.mkdtemp(prefix="brandshots_"); PORT=8971; sys.path.insert(0,ROOT)
W=tempfile.mkdtemp(prefix="brand_")
ENV=dict(os.environ,MONITOR_DB=W+"/monitor.db",MONITOR_TMP=W,MONITOR_PASS="Bootstrap-Pass-1",MONITOR_PORT=str(PORT))
for k in ("HTTP_PROXY","HTTPS_PROXY","http_proxy","https_proxy"): ENV.pop(k,None)
os.environ.update(ENV)
import monitor_db as mdb
mdb.init_db(); c=mdb.connect(); mdb.set_meta(c,"security",'{"mfa": "optional"}')
c.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES('admin',?,'admin',1,'',?)",(mdb.hash_password("Bootstrap-Pass-1"),int(time.time())))
c.commit(); c.close()
web=subprocess.Popen([sys.executable,"webapp.py"],cwd=ROOT,env=ENV,stdout=open(W+"/web.log","w"),stderr=subprocess.STDOUT)
for _ in range(60):
    try: socket.create_connection(("127.0.0.1",PORT),timeout=1).close(); break
    except OSError: time.sleep(0.2)
res=[]
def check(n,ok,info=""): ok=bool(ok); res.append(ok); print(("PASS " if ok else "FAIL ")+n+("" if ok else "  <- "+str(info)[:300]))
cj=cookiejar.CookieJar(); cookiejar.DefaultCookiePolicy.return_ok_secure=lambda self,c,r: True
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(cj))
def api(m,p,b=None,raw=None):
    data=raw if raw is not None else (json.dumps(b).encode() if b is not None else None)
    rq=urllib.request.Request("http://127.0.0.1:%d%s"%(PORT,p),method=m,data=data,headers={"Content-Type":"application/json","X-Requested-With":"monitor"})
    try:
        with op.open(rq,timeout=30) as r: return r.status,json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read() or b"{}")
def png(w,h,extra=0):
    rows=b"".join(b"\x00"+bytes([40,120,240,255])*w for _ in range(h))
    def ch(t,d): return struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+ch(b"IHDR",struct.pack(">IIBBBBB",w,h,8,6,0,0,0))+ch(b"IDAT",zlib.compress(rows))+(ch(b"tEXt",os.urandom(extra)) if extra else b"")+ch(b"IEND",b"")
st,b=api("GET","/api/branding")
pub=json.dumps(b,ensure_ascii=False)
check("public branding has no platform name", st==200 and "login_neutral" in b and "name" not in b and "tagline" not in b and "notify_tag" not in b, b)
st,b=api("GET","/api/session"); check("anonymous session has no branding", b.get("branding") is None, b)
api("POST","/api/login",{"username":"admin","password":"Bootstrap-Pass-1"})
st,b=api("GET","/api/session"); check("signed-in session carries branding", b.get("branding") and b["branding"]["defaults"]["name"], b.get("branding"))
st,b=api("POST","/api/admin/branding",{"name":"x"*41}); check("too long refused", st==400, (st,b))
st,b=api("POST","/api/admin/branding",{"notify_tag":"【A】"}); check("brackets refused", st==400, (st,b))
st,b=api("POST","/api/admin/branding",{"logo":"data:image/png;base64,"+base64.b64encode(b"GIF89a....").decode()}); check("fake png refused", st==400 and "不符" in b.get("error",""), (st,b))
st,b=api("POST","/api/admin/branding",{"logo":"data:image/svg+xml;base64,PHN2Zz4="}); check("svg refused", st==400, (st,b))
big=png(4,4,210*1024); st,b=api("POST","/api/admin/branding",{"logo":"data:image/png;base64,"+base64.b64encode(big).decode()}); check("logo >200KB refused", st in (400,413), (st,b))
logo="data:image/png;base64,"+base64.b64encode(png(64,64)).decode()
st,b=api("POST","/api/admin/branding",{"name":"测试平台","name_en":"Test Platform","login_title":"Acme 统一门户","login_title_en":"Acme Portal","login_sub":"员工专用","login_note":"今晚 22:00 维护","notify_tag":"Acme","logo":logo})
check("save branding", st==200 and b["branding"]["login_title"]=="Acme 统一门户", (st,b))
st,b=api("GET","/api/branding"); check("public shows custom sign-in text and logo, no name", b["login_title"]=="Acme 统一门户" and b["logo"].startswith("data:image/png") and "测试平台" not in json.dumps(b,ensure_ascii=False), b)
import alerts, branding
check("notification tag swapped", branding.tag_title("【%s】测试"%branding.DEFAULTS["notify_tag"])=="【Acme】测试")
st,b=api("GET","/api/admin/audit?limit=5"); check("audit recorded", st==200 and "branding_update" in json.dumps(b), str(b)[:200])
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as p:
        br=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
        async def shot(name, vp, lang=None, custom=True):
            ctx=await br.new_context(viewport=vp)
            pg=await ctx.new_page(); errs=[]
            pg.on("pageerror",lambda e: errs.append(str(e)))
            if lang: await ctx.add_init_script("try{localStorage.setItem('monitor_lang','%s')}catch(e){}"%lang)
            await pg.goto("http://localhost:%d/"%PORT); await pg.wait_for_selector("#login:not([hidden])"); await asyncio.sleep(1.2)
            await pg.screenshot(path=OUT+"/"+name+".png")
            t=await pg.title(); body=await pg.inner_text("#login")
            await ctx.close(); return t, body, errs
        # default (neutral) first: reset
        api("POST","/api/admin/branding",{"reset":True})
        t,body,errs=await shot("01_login_default",{"width":1440,"height":900})
        check("default login shows product", "OpsPulse" in body and "漏洞扫描" in body and t=="OpsPulse" and not errs, (t,body[:300],errs))
        t,body,errs=await shot("02_login_default_en",{"width":1440,"height":900},"en")
        check("english login translated", "Vulnerability scanning" in body and "Sign in with your account" in body and not errs, (t,body[:300],errs))
        api("POST","/api/admin/branding",{"login_neutral":True})
        t,body,errs=await shot("03b_login_neutral",{"width":1440,"height":900})
        check("neutral login hides product", not any(w in body+t for w in ("监控","OpsPulse","漏洞")) and "安全登录" in body and not errs, (t,body[:300],errs))
        t,body,errs=await shot("03c_login_neutral_en",{"width":1440,"height":900},"en")
        check("neutral english", "Secure Sign-in" in body and "OpsPulse" not in body, (t,body[:300]))
        api("POST","/api/admin/branding",{"login_neutral":False})
        await shot("03_login_mobile",{"width":390,"height":844})
        api("POST","/api/admin/branding",{"login_title":"Acme 统一门户","login_title_en":"Acme Portal","login_sub":"员工专用","login_note":"今晚 22:00 维护","logo":logo,"name":"测试平台"})
        t,body,errs=await shot("04_login_custom",{"width":1440,"height":900})
        check("custom login text + title", "Acme 统一门户" in body and t=="Acme 统一门户" and "测试平台" not in body, (t,body[:200]))
        ctx=await br.new_context(viewport={"width":1440,"height":900}); pg=await ctx.new_page(); errs=[]
        pg.on("pageerror",lambda e: errs.append(str(e)))
        await pg.goto("http://localhost:%d/"%PORT); await pg.fill("#u","admin"); await pg.fill("#p","Bootstrap-Pass-1"); await pg.click("#loginBtn")
        await pg.wait_for_selector("#shell:not([hidden])"); await asyncio.sleep(1)
        side=await pg.inner_text(".brand"); t=await pg.title()
        check("sidebar shows platform name after sign-in", "测试平台" in side and "测试平台" in t, (side,t))
        await pg.goto("http://localhost:%d/#/settings"%PORT); await pg.wait_for_selector("#brandSec .brand-form"); await asyncio.sleep(0.5)
        await pg.locator("#brandSec").screenshot(path=OUT+"/05_settings.png")
        check("no page errors in console", not errs, errs)
        await br.close()
asyncio.run(main()); web.terminate()
print("\n%d / %d passed"%(sum(res),len(res))); print("screenshots:", OUT); sys.exit(0 if all(res) else 1)
