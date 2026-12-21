#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.51.1 tests: digital twin site cards (copy, delete with verification), page prefetch, fingerprinted static files.
  python3 tests/v2511_test.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http import cookiejar

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v2511_")
PORT = 8979
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb        # noqa: E402
import mfa                      # noqa: E402
import twin                     # noqa: E402

R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:300]))


mdb.init_db()
conn = mdb.connect()
conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('security', '{\"mfa\": \"optional\"}')")
if not conn.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
    conn.execute("INSERT INTO users(username, pw_hash, role, enabled, created_at) VALUES('admin',?,'admin',1,?)",
                 (mdb.hash_password("Bootstrap-Pass-1"), int(time.time())))
conn.commit()
sid = twin.save_site(conn, {"name": "测试机房", "cfg": {"w": 20, "h": 12, "rooms": [], "racks": [], "items": []}}, "admin")
conn.close()

web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], cwd=ROOT, env=dict(os.environ),
                       stdout=open(os.path.join(WORK, "web.log"), "w"), stderr=subprocess.STDOUT)
BASE = "http://127.0.0.1:%d" % PORT
cj = cookiejar.CookieJar()
cookiejar.DefaultCookiePolicy.return_ok_secure = lambda self, c, r: True
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def call(method, path, body=None, headers=None, raw=False):
    h = {"Content-Type": "application/json", "X-Requested-With": "monitor"}
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers=h)
    try:
        with op.open(req, timeout=30) as r:
            b = r.read()
            return r.status, (b if raw else json.loads(b)), r.headers
    except urllib.error.HTTPError as e:
        b = e.read()
        return e.code, (b if raw else json.loads(b or b"{}")), e.headers


try:
    for _ in range(60):
        try:
            if call("GET", "/api/version")[0] == 200:
                break
        except Exception:
            time.sleep(0.2)
    st, b, _ = call("POST", "/api/login", {"username": "admin", "password": "Bootstrap-Pass-1"})
    check("login", st == 200, b)

    # ---------- 1. copy
    st, b, _ = call("POST", "/api/admin/twins/%s/copy" % sid, {"name": "测试机房 副本"})
    check("copy a site", st == 200 and b.get("id") and b["id"] != sid, b)
    cid = b.get("id")
    st, lst, _ = call("GET", "/api/twins")
    names = [s["name"] for s in lst.get("sites", [])]
    check("copy appears in the list", "测试机房 副本" in names, names)
    st, b, _ = call("POST", "/api/admin/twins/nosuch/copy", {})
    check("copy of a missing site is 404", st == 404, b)

    # ---------- 2. delete needs verification (password when no second factor)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {})
    check("delete without verification refused", st == 403, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"password": "wrong-password"})
    check("delete with a wrong password refused", st == 403, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"password": "Bootstrap-Pass-1"})
    check("delete with the password", st == 200, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"password": "Bootstrap-Pass-1"})
    check("deleting again is 404", st == 404, b)

    # ---------- 3. delete with an authenticator: password is not enough, a fresh code is needed every time
    secret = mfa.new_secret()
    conn = mdb.connect()
    conn.execute("UPDATE users SET totp_enabled=1, totp_secret=?, totp_last=0 WHERE username='admin'", (secret,))
    conn.commit()
    conn.close()
    st, b, _ = call("POST", "/api/admin/twins/%s/copy" % sid, {})
    cid = b.get("id")
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"password": "Bootstrap-Pass-1"})
    check("with an authenticator the password alone is refused", st == 403, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"code": "000000"})
    check("wrong code refused", st == 403, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid, {"code": mfa.code_at(secret, int(time.time() // 30))})
    check("delete with a valid code", st == 200, b)
    st, b, _ = call("POST", "/api/admin/twins/%s/copy" % sid, {})
    cid2 = b.get("id")
    st, b, _ = call("POST", "/api/admin/twins/%s/delete" % cid2, {})
    check("each delete asks again (no 10-minute grace)", st == 403, b)
    conn = mdb.connect()
    left = [r[0] for r in conn.execute("SELECT id FROM twin_sites")]
    conn.close()
    check("original site kept", sid in left and cid not in left, left)

    # ---------- 4. fingerprinted static files
    st, html, _ = call("GET", "/", raw=True)
    m = re.search(rb'/static/app\.js\?v=([0-9a-f]{16})"', html)
    check("index references app.js with a fingerprint", st == 200 and m, html[:300])
    v = m.group(1).decode() if m else ""
    st, _, h = call("GET", "/static/app.js?v=" + v, raw=True)
    check("fingerprinted file cached for a year", st == 200 and "immutable" in (h.get("Cache-Control") or ""), dict(h))
    st, _, h = call("GET", "/static/app.js?v=0000000000000000", raw=True)
    check("stale fingerprint revalidates", st == 200 and h.get("Cache-Control") == "no-cache", dict(h))
    st, _, h = call("GET", "/static/app.js", raw=True)
    check("plain URL revalidates", h.get("Cache-Control") == "no-cache", dict(h))
    etag = h.get("ETag")
    st, _, h = call("GET", "/static/app.js?v=" + v, headers={"If-None-Match": etag}, raw=True)
    check("304 keeps the long cache header", st == 304 and "immutable" in (h.get("Cache-Control") or ""), (st, dict(h)))
    st, _, h = call("GET", "/", raw=True)
    check("page itself revalidates", h.get("Cache-Control") == "no-cache", dict(h))
finally:
    web.terminate()
    web.wait()

# ---------- 5. front end
app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
tw = open(os.path.join(ROOT, "static", "twin.js"), encoding="utf-8").read()
check("route prefetch table", "ROUTE_PREFETCH" in app and "'/api/admin/scim/tokens'" in app and "prefetch(pf())" in app)
check("api reuses a prefetched GET", "PREF.get(path)" in app)
check("verification dialog exported", "verifyAction," in app and "function verifyAction" in app)
check("site cards have actions", "data-tw-copy" in tw and "data-tw-del" in tw and "大屏模式" in tw)
check("every site delete is verified", tw.count("/delete'") == 1 and "M.verifyAction('删除站点'" in tw)
print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
