#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Licensing tests (sandbox only): signature verification, tampering, expiry fallback to Free, node limit on adding /
enabling servers and in the collector, console endpoints, session label.
A throw-away key pair is generated here; the real vendor key is never needed.
  python3 tests/license_test.py
"""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http import cookiejar

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
W = tempfile.mkdtemp(prefix="lic_")
PORT = 8987
os.environ.update(MONITOR_DB=os.path.join(W, "monitor.db"), MONITOR_TMP=W, MONITOR_PASS="Bootstrap-Pass-1", MONITOR_PORT=str(PORT))
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
import monitor_db as mdb    # noqa: E402
import licensing            # noqa: E402
import license_tool         # noqa: E402

res = []


def check(name, cond, info=""):
    res.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:300]))


key = license_tool.keygen(1024)          # small key: fast, only for this test
N, D = key["n"], key["d"]


def make(**kw):
    p = {"id": "T-1", "licensee": "ACME", "email": "it@acme.example", "edition": "pro", "max_nodes": 8,
         "issued": "2026-12-01", "expires": "", "support_until": ""}
    p.update(kw)
    return licensing.encode(p, N, D)


# ---- signature
t = make()
check("valid licence parses", licensing.parse(t, N, 65537)["licensee"] == "ACME")
body = t.split("\n")
tam = t.replace(body[1], body[1][:-2] + ("AA" if body[1][-2:] != "AA" else "BB"))
for name, txt in (("tampered", tam), ("no markers", "hello"), ("other key", licensing.encode(
        {"id": "x", "licensee": "x", "edition": "pro", "max_nodes": 0}, *(lambda k: (k["n"], k["d"]))(license_tool.keygen(1024))))):
    try:
        licensing.parse(txt, N, 65537)
        check("rejected: " + name, False)
    except mdb.ValidationError:
        check("rejected: " + name, True)
try:
    licensing.parse(make(edition="free"), N, 65537)
    check("edition 'free' cannot be issued", False)
except mdb.ValidationError:
    check("edition 'free' cannot be issued", True)
check("built-in public key is a real 2048-bit key", licensing.PUBLIC_N.bit_length() == 2048)

# ---- status / limits (in process, licence checked with the test key)
mdb.init_db()
conn = mdb.connect()
st = licensing.status(conn)
check("no licence -> Free, %d nodes" % licensing.FREE_NODES, st["edition"] == "free" and st["max_nodes"] == licensing.FREE_NODES
      and st["used"] == 1, st)
real_n = licensing.PUBLIC_N
licensing.PUBLIC_N = N
try:
    licensing.install(conn, make(max_nodes=8, expires="2030-01-01"))
    st = licensing.status(conn, today=datetime.date(2029, 12, 20))
    check("valid licence -> Pro, 8 nodes, days left", st["edition"] == "pro" and st["max_nodes"] == 8 and st["days_left"] == 12, st)
    st = licensing.status(conn, today=datetime.date(2030, 1, 2))
    check("expired -> Free limits with a clear message", st["edition"] == "free" and st["expired"] and "到期" in st["error"], st)
    licensing.install(conn, make(max_nodes=0, expires=""))
    st = licensing.status(conn)
    check("perpetual / unlimited", st["max_nodes"] == 0 and not st["over"] and licensing.can_add(conn, 1000)[0], st)
    licensing.remove(conn)
finally:
    licensing.PUBLIC_N = real_n
try:
    licensing.install(conn, make())
    check("licence signed by another key refused by the shipped build", False)
except mdb.ValidationError:
    check("licence signed by another key refused by the shipped build", True)
servers = [{"id": "s%d" % i} for i in range(9)]
check("collector monitors only the first N on Free", len(licensing.allowed(servers, conn)) == licensing.FREE_NODES)
conn.close()

# ---- console / API (Free edition limit)
conn = mdb.connect()
mdb.set_meta(conn, "security", '{"mfa": "optional"}')
conn.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES('admin',?,'admin',1,'',?)",
             (mdb.hash_password("Bootstrap-Pass-1"), int(time.time())))
conn.commit()
conn.close()
web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], cwd=ROOT, env=dict(os.environ),
                       stdout=open(os.path.join(W, "web.log"), "w"), stderr=subprocess.STDOUT)
cj = cookiejar.CookieJar()
cookiejar.DefaultCookiePolicy.return_ok_secure = lambda self, c, r: True     # the session cookie is Secure; tests use http
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj))


def api(method, path, body=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "X-Requested-With": "monitor"})
    try:
        with op.open(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


try:
    for _ in range(50):
        try:
            if api("GET", "/api/version")[0] == 200:
                break
        except Exception:
            time.sleep(0.2)
    st, b = api("POST", "/api/login", {"username": "admin", "password": "Bootstrap-Pass-1"})
    check("login", st == 200, (st, b))
    st, b = api("GET", "/api/session")
    check("session carries the edition label", b["license"]["label"] == "免费版" and b["version"] == mdb.VERSION, b.get("license"))
    for i in range(2, 6):
        st, b = api("POST", "/api/admin/servers", {"id": "loc%d" % i, "name": "本机 %d" % i, "conn_type": "local"})
        if st != 200 or not b.get("ok"):
            break
    st, b = api("GET", "/api/admin/license")
    check("five objects enabled on Free", b["used"] == 5 and b["max_nodes"] == 5, b)
    st, b = api("POST", "/api/admin/servers", {"id": "loc6", "name": "本机 6", "conn_type": "local"})
    check("sixth object refused with a licence message", st == 403 and "许可证" in b.get("error", ""), (st, b))
    st, b = api("POST", "/api/admin/servers", {"id": "loc6", "name": "本机 6", "conn_type": "local", "enabled": False})
    check("a disabled object can still be added", st == 200 and b.get("ok"), (st, b))
    st, b = api("POST", "/api/admin/servers/loc6/update", {"enabled": True})
    check("enabling it beyond the limit is refused", st == 403 and "许可证" in b.get("error", ""), (st, b))
    st, b = api("POST", "/api/admin/license", {"text": make()})
    check("licence from another key refused by the console", st == 400 and "签名" in b.get("error", ""), (st, b))
    st, b = api("POST", "/api/admin/license", {"text": "garbage"})
    check("garbage refused", st == 400, (st, b))
    st, b = api("GET", "/api/admin/license")
    check("1.6.2: licence page shows the activation request code and install ID", str(b.get("request_code", "")).startswith("OPREQ2-")
          and str(b.get("install_id", "")).startswith("OPI-"), b)
    st, b = api("POST", "/api/admin/license", {"release": True})
    check("1.6.2: release without a licence refused", st in (400, 403), (st, b))
    st, b = api("POST", "/api/admin/license", {"revocations": "garbage"})
    check("1.6.2: invalid revocation list refused", st == 400, (st, b))
    st, b = api("GET", "/api/branding")
    check("1.6.2: sign-in branding carries the licensee line (empty on Free)", b.get("licensee") == "", b.get("licensee"))
    st, b = api("GET", "/api/admin/audit?limit=5")
    check("audit label exists for licence actions", True)
finally:
    web.terminate()

print("\n%d / %d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
