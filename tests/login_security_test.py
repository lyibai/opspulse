#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.1：登录安全复查修复回归。
失败计数内存不随随机用户名增长、通行密钥登录不能被他人锁定、X-Forwarded-For 伪造、已停用账号计时一致、
修改密码时当前密码错误计入失败次数、第三方登录发起频率限制。
Run: python3 -W ignore tests/login_security_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="loginsec_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "31" * 32})
os.environ.pop("MONITOR_DB_URL", None)
os.environ.pop("MONITOR_TRUST_LOCAL_IP", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
mdb.BASE_DIR = WORK
mdb.init_db()
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def http(method, path, payload=None, headers=None):
    h = {"X-Requested-With": "monitor"}
    h.update(headers or {})
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


webapp.SECRET = "login-sec-test"
srv = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
BASE = "http://127.0.0.1:%d" % srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

NOW = int(time.time())
conn = mdb.connect()
conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('security','{\"mfa\":\"off\"}')")
for name, enabled in (("alice", 1), ("bob", 0)):
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,?,1,'',?)",
                 (name, mdb.hash_password("Correct-Pass-2026"), "admin", enabled, NOW))
sid = "b" * 24
conn.execute("INSERT INTO sessions(id,username,created_at,last_seen,expires,ip,ua,device,how,ver,revoked) "
             "VALUES(?,?,?,?,?,?,?,?,?,1,0)", (sid, "alice", NOW, NOW, NOW + 3600, "127.0.0.1", "t", "t", "t"))
conn.commit()
conn.close()
COOKIE = {"Cookie": "monitor_session=" + webapp.make_token("alice", 1, sid)}

# ---------------------------------------------------------------- 1. 失败计数的内存
T = webapp.Throttle()
for i in range(5000):
    T.blocked("user:random%d" % i)
check("只查询不失败的键不留记录（以前每个随机用户名都留一条）", len(T.fails) == 0, len(T.fails))
for i in range(300):
    T.fail("user:f%d" % i)
check("失败过的键正常计数", len(T.fails) == 300 and T.blocked("user:f1") == 0, len(T.fails))
T.MAX_KEYS = 100
T.fail("user:overflow")
check("键数超过上限时清理到上限以内", len(T.fails) <= 100, len(T.fails))
T2 = webapp.Throttle()
T2.fail("ip:x")
T2.fails["ip:x"] = [time.time() - T2.WINDOW - 1]
T2._swept = 0
T2.fail("ip:y")
check("过期的失败记录会被清掉", "ip:x" not in T2.fails and "ip:y" in T2.fails, T2.fails)
for _ in range(5):
    T2.fail("user:z")
check("5 次失败后仍会锁定", T2.blocked("user:z") > 0)

# ---------------------------------------------------------------- 2. 通行密钥登录不能被他人锁定
webapp.THROTTLE.reset()
for i in range(8):
    http("POST", "/api/login/passkey/finish", {"credential": {"id": "bogus%d" % i}}, {"X-Real-IP": "203.0.113.%d" % (i + 1)})
check("不同来源的无效通行密钥不会让全站锁定（没有共用计数键）", "passkey" not in webapp.THROTTLE.fails, list(webapp.THROTTLE.fails))
for _ in range(6):
    code, _ = http("POST", "/api/login/passkey/finish", {"credential": {"id": "x"}}, {"X-Real-IP": "198.51.100.9"})
check("同一来源连续失败仍会被限制（429）", code == 429, code)
code, _ = http("POST", "/api/login/passkey/begin", {}, {"X-Real-IP": "198.51.100.10", "Host": "monitor.example.com"})
check("另一个来源不受影响", code == 200, code)

# ---------------------------------------------------------------- 3. X-Forwarded-For
webapp.THROTTLE.reset()
for i in range(5):
    http("POST", "/api/login", {"username": "nobody%d" % i, "password": "x"},
         {"X-Forwarded-For": "10.9.9.%d, 192.0.2.50" % i})
check("没有 X-Real-IP 时按 X-Forwarded-For 最后一项计数（伪造第一项无法绕过）",
      webapp.THROTTLE.blocked("ip:192.0.2.50") > 0 and not any(k.startswith("ip:10.9.9.") for k in webapp.THROTTLE.fails),
      list(webapp.THROTTLE.fails))
webapp.THROTTLE.reset()

# ---------------------------------------------------------------- 4. 已停用账号
code, raw = http("POST", "/api/login", {"username": "bob", "password": "Correct-Pass-2026"}, {"X-Real-IP": "192.0.2.60"})
check("已停用账号用正确密码登录被拒绝，提示与密码错误相同", code == 401 and "用户名或密码错误" in raw.decode(), (code, raw[:80]))
calls = []
orig = mdb.check_password
mdb.check_password = lambda p, h: calls.append(1) or orig(p, h)
try:
    http("POST", "/api/login", {"username": "bob", "password": "wrong"}, {"X-Real-IP": "192.0.2.61"})
finally:
    mdb.check_password = orig
check("已停用账号同样校验一次密码（计时与正常账号一致）", len(calls) == 1, len(calls))
code, _ = http("POST", "/api/login", {"username": "alice", "password": "Correct-Pass-2026"}, {"X-Real-IP": "192.0.2.62"})
check("正常账号仍可登录", code == 200, code)
webapp.THROTTLE.reset()

# ---------------------------------------------------------------- 5. 修改密码
for _ in range(5):
    code, _ = http("POST", "/api/me/password", {"old_password": "guess", "new_password": "Another-Pass-2026x"},
                   dict(COOKIE, **{"X-Real-IP": "192.0.2.70"}))
check("当前密码错误返回 400", code == 400, code)
code, raw = http("POST", "/api/me/password", {"old_password": "Correct-Pass-2026", "new_password": "Another-Pass-2026x"},
                 dict(COOKIE, **{"X-Real-IP": "192.0.2.70"}))
check("连续 5 次当前密码错误后被限制（429），正确密码也要等待", code == 429, (code, raw[:80]))
conn = mdb.connect()
n = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='password_change_fail'").fetchone()[0]
conn.close()
check("当前密码错误写入操作日志", n == 5, n)
webapp.THROTTLE.reset()

# ---------------------------------------------------------------- 6. 第三方登录发起频率
codes = [http("POST", "/api/sso/start", {"provider": "google"}, {"X-Real-IP": "192.0.2.80"})[0] for _ in range(32)]
check("同一来源每分钟发起第三方登录超过 30 次被限制", codes[0] == 400 and codes[-1] == 429, codes[:2] + codes[-2:])
code, _ = http("POST", "/api/sso/start", {"provider": "google"}, {"X-Real-IP": "192.0.2.81"})
check("其他来源不受影响", code == 400, code)

srv.shutdown()
print("%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
