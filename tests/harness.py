#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Shared test harness: temporary database and environment, HTTP client with session cookie, minimal WebSocket client,
setup_db() with a sandbox SSH server ('lab' = sshd on 127.0.0.1:2222, account mon1) and this machine ('loc').
Imported by v215_test, sched_test and storage_test; see tests/README.md for the sandbox set-up.
"""
import base64
import http.client
import json
import os
import socket
import struct
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="harness_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_TERM_LOGS": os.path.join(WORK, "term_logs"), "MONITOR_PORT": "8932",
                   "MONITOR_TMP": WORK})
os.environ.setdefault("MONITOR_KEY", "/tmp/mt/opspulse_ed25519")
os.environ.setdefault("MONITOR_KNOWN_HOSTS", "/tmp/mt/known_hosts")
import monitor_db as mdb      # noqa: E402

PORT = 8932
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:300]))


# ------------------------------------------------------------------ HTTP helpers
class Client(object):
    def __init__(self):
        self.cookie = ""

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
        h = {"X-Requested-With": "monitor", "Content-Type": "application/json"}
        if self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        if sc and "monitor_session=" in sc:
            self.cookie = sc.split(";")[0]
        try:
            return r.status, json.loads(data.decode("utf-8"))
        except ValueError:
            return r.status, data

    def login(self, u, p):
        return self.req("POST", "/api/login", {"username": u, "password": p})


# ------------------------------------------------------------------ minimal WebSocket client
class WS(object):
    def __init__(self, client, ticket, origin="http://127.0.0.1:%d" % PORT, raw_status=False):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode()
        hdr = ["GET /api/terminal/ws?ticket=%s HTTP/1.1" % ticket, "Host: 127.0.0.1:%d" % PORT,
               "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: " + key, "Sec-WebSocket-Version: 13",
               "Cookie: " + client.cookie]
        if origin:
            hdr.append("Origin: " + origin)
        self.s.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            ch = self.s.recv(4096)
            if not ch:
                break
            resp += ch
        head, _, self.buf = resp.partition(b"\r\n\r\n")
        self.status = int(head.split()[1]) if head else 0
        self.body = self.buf
        self.out = b""
        self.ctls = []

    def send(self, obj, op=1):
        data = json.dumps(obj).encode() if not isinstance(obj, bytes) else obj
        mask = os.urandom(4)
        n = len(data)
        head = struct.pack("!BB", 0x80 | op, 0x80 | n) if n < 126 else struct.pack("!BBH", 0x80 | op, 0x80 | 126, n)
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.buf) < n:
            ch = self.s.recv(65536)
            if not ch:
                raise EOFError()
            self.buf += ch
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def frame(self):
        h = self._read(2)
        op, ln = h[0] & 0x0F, h[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", self._read(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", self._read(8))[0]
        return op, self._read(ln)

    def until(self, pred, timeout=15):
        end = time.time() + timeout
        self.s.settimeout(1)
        while time.time() < end:
            if pred():
                return True
            try:
                op, data = self.frame()
            except socket.timeout:
                continue
            except EOFError:
                return pred()
            if op == 2:
                self.out += data
            elif op == 1:
                self.ctls.append(json.loads(data.decode()))
            elif op == 8:
                return pred()
        return pred()

    def ctl(self, t):
        return [c for c in self.ctls if c.get("t") == t]

    def text(self):
        return self.out.decode("utf-8", "replace")

    def type(self, s):
        for ch in s:                     # like a human: one key per message, so the echo arrives first
            self.send({"t": "i", "d": ch, "line": ""})
            time.sleep(0.02)

    def close(self):
        try:
            self.send(struct.pack("!H", 1000), 8)
        except OSError:
            pass
        self.s.close()


def audit_rows(action):
    conn = mdb.connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM audit_log WHERE action=? ORDER BY id", (action,))]
    finally:
        conn.close()



def setup_db():
    mdb.init_db()
    conn = mdb.connect()
    try:
        conn.execute("UPDATE servers SET enabled=0")
        mdb.set_meta(conn, "security", '{"mfa": "optional"}')      # v2.3 default is mandatory; this suite tests v2.2 flows
        now = int(time.time())
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                     "VALUES('lab','测试机','ssh','127.0.0.1',2222,'mon1','',1,1,'',?,?,1)", (now, now))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                     "VALUES('loc','本机','local','',22,'root','',1,2,'',?,?,1)", (now, now))
        conn.commit()
    finally:
        conn.close()


def ticket(c, sid, pw):
    return c.req("POST", "/api/terminal/ticket", {"server": sid, "password": pw})
