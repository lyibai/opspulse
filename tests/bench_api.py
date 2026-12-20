#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.50 性能基准（只在测试环境运行，不连接任何真实服务器）。

    python3 -W ignore tests/bench_api.py [servers=85] [hours=96]

1. 在临时目录生成与线上同结构的数据：完整快照 JSON + 精简指标列 m + 小时汇总（rollup.build_hours）。
2. 进程内测量 get_latest / get_history（72 小时概览采样、单台 30 天）/ get_trend，取中位数。
3. 启动本地 webapp，经 HTTP（带 gzip）测量 /api/latest、/api/history 的耗时与响应体大小，并检查 ETag 是否生效。
输出一行一项，便于前后对比；退出码恒为 0（这是测量，不是断言）。"""
import gzip
import json
import os
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import http.cookiejar
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = int(sys.argv[1]) if len(sys.argv) > 1 else 85
HOURS = int(sys.argv[2]) if len(sys.argv) > 2 else 96
WORK = tempfile.mkdtemp(prefix="bench250-")
DB = os.path.join(WORK, "monitor.db")
os.environ["MONITOR_DB"] = DB
os.environ.setdefault("MONITOR_PASS", "Bench-Pass-2050")
sys.path.insert(0, ROOT)

import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = DB
mdb.init_db()
import rollup                 # noqa: E402
import webapp                 # noqa: E402

http.cookiejar.DefaultCookiePolicy.return_ok_secure = lambda self, c, r: True   # Secure cookie over local http

STEP = 120 if os.environ.get("BENCH_STEP") == "120" else 300


def build():
    random.seed(7)
    conn = mdb.connect()
    now = int(time.time())
    now -= now % STEP
    for i in range(N):
        conn.execute("INSERT OR IGNORE INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,"
                     "updated_at,notify) VALUES(?,?,'ssh',?,22,'root','',1,?,'',?,?,1)",
                     ("srv-%03d" % i, "服务器 %03d" % i, "10.0.%d.%d" % (i // 250, i % 250 + 1), i, now, now))
    procs = [{"pid": p, "name": "daemon%d" % p, "cpu": "1.2", "mem": "0.8"} for p in range(15)]
    svcs = [{"name": "svc%02d.service" % k, "state": "active"} for k in range(40)]
    rows = []
    for ts in range(now - HOURS * 3600, now + 1, STEP):
        for i in range(N):
            d = {"hostname": "srv-%03d" % i, "os": "Ubuntu 24.04 LTS", "uptime": "up 3 days", "cpus": 4,
                 "load1": round(random.random() * 2, 2), "load5": 0.5, "load15": 0.4,
                 "mem_total": 8000, "mem_used": 3000, "mem_pct": round(30 + random.random() * 40, 1),
                 "disk_pct": "%d%%" % random.randint(30, 90), "cpu_pct": round(random.random() * 100, 1),
                 "net_rx_rate": random.randint(0, 10 ** 7), "net_tx_rate": random.randint(0, 10 ** 6),
                 "tcp_est": random.randint(10, 400), "top": procs, "services": svcs,
                 "disks": [{"mount": "/", "pct": "55%", "used": "20G", "size": "40G"}]}
            ok = 0 if random.random() < 0.003 else 1
            rows.append((ts, "srv-%03d" % i, ok, json.dumps(d, separators=(",", ":")) if ok else None,
                         None if ok else "timeout", mdb.trend_metrics(d) if ok else None))
        if len(rows) > 20000:
            conn.executemany("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)", rows)
            conn.commit()
            rows = []
    conn.executemany("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)", rows)
    conn.commit()
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off"}))   # 测试库：关闭二次验证以便脚本登录
    rollup.ensure_schema(conn)
    rollup.build_hours(conn, now + 3600)
    conn.commit()
    n = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    conn.close()
    return n


def measure(name, fn, n=5):
    xs, r = [], None
    for _ in range(n):
        t0 = time.perf_counter()
        r = fn()
        xs.append((time.perf_counter() - t0) * 1000)
    raw = json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode()
    print("%-36s median %8.1f ms  %6d KB (gzip %5d KB)" % (name, statistics.median(xs), len(raw) // 1024,
                                                          len(gzip.compress(raw)) // 1024))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_bench():
    port = free_port()
    env = dict(os.environ, MONITOR_PORT=str(port))
    log = open(os.path.join(WORK, "web.log"), "w")
    proc = subprocess.Popen([sys.executable, "-W", "ignore", os.path.join(ROOT, "webapp.py")], cwd=ROOT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(base + "/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        req = urllib.request.Request(base + "/api/login", data=json.dumps(
            {"username": "admin", "password": os.environ["MONITOR_PASS"]}).encode(),
            headers={"Content-Type": "application/json", "X-Requested-With": "monitor"})
        opener.open(req, timeout=10).read()

        def get(path, etag=None):
            h = {"X-Requested-With": "monitor", "Accept-Encoding": "gzip"}
            if etag:
                h["If-None-Match"] = etag
            t0 = time.perf_counter()
            try:
                r = opener.open(urllib.request.Request(base + path, headers=h), timeout=60)
                body, code, tag = r.read(), r.status, r.headers.get("ETag")
            except urllib.error.HTTPError as e:
                body, code, tag = e.read(), e.code, e.headers.get("ETag")
            return (time.perf_counter() - t0) * 1000, code, len(body), tag

        for path in ("/api/latest", "/api/history?hours=72&max_points=288", "/api/history?hours=24"):
            xs = []
            for _ in range(5):
                ms, code, size, tag = get(path)
                xs.append(ms)
            print("HTTP %-31s median %8.1f ms  %6d KB on wire  status %s  etag %s"
                  % (path, statistics.median(xs), size // 1024, code, "yes" if tag else "no"))
            if tag:
                ms, code, size, _ = get(path, tag)
                print("HTTP %-31s revalidate %6.1f ms  status %s  %d bytes" % (path, ms, code, size))
    finally:
        proc.terminate()
        proc.wait(10)
        log.close()


def main():
    t0 = time.time()
    rows = build()
    print("data: %d servers, %d h, step %ds, %d snapshots, db %d MB, built in %.0fs"
          % (N, HOURS, STEP, rows, os.path.getsize(DB) // 1048576, time.time() - t0))
    measure("get_latest()", lambda: webapp.get_latest())
    measure("get_history(72h, max_points=288)", lambda: webapp.get_history(72, max_points=288), 3)
    measure("get_history(24h, all)", lambda: webapp.get_history(24), 3)
    measure("get_history(72h, one server)", lambda: webapp.get_history(72, "srv-000"), 3)
    now = int(time.time())
    measure("get_trend(72h, one server)", lambda: webapp.get_trend({"id": "srv-000", "from": str(now - 72 * 3600),
                                                                    "to": str(now)}), 3)
    http_bench()
    shutil.rmtree(WORK, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
