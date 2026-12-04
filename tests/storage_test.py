#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.15 data retention / disk space tests (sandbox only, no SSH needed).
  40 days of 1-minute snapshots with full JSON -> storage.run():
  full detail kept 3 days (trend metrics kept / derived), thinned to 10-minute rows after 7 days, deleted after 30 days;
  history and weekly report still work from the trend column; orphans of deleted servers / sites; AI chats (running kept);
  terminal recordings by age and total size; temporary SBOMs; Trivy scan cache (database kept); incremental auto-vacuum
  switch shrinks the file; low-disk mode tightens retention; settings validation; API + audit.
  python3 tests/storage_test.py
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="sto_")
PORT = 8991
import harness as V          # noqa: E402  (sets its own environment on import; ours below wins)
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_TERM_LOGS": os.path.join(WORK, "term_logs"), "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
                   "MONITOR_SECTOOLS": os.path.join(WORK, "sectools"), "TMPDIR": WORK})
import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
import storage                # noqa: E402
import reports                # noqa: E402
import terminal               # noqa: E402
terminal.LOG_DIR = os.environ["MONITOR_TERM_LOGS"]     # the harness may have imported it with its own folder

V.PORT = PORT
RESULTS = []
DAY = 86400


def check(name, cond, info=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:500]))


def fill(now):
    conn = mdb.connect()
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                 "VALUES('s1','S1','ssh','127.0.0.1',22,'root','',1,1,'',?,?,1)", (now, now))
    procs = [{"pid": i, "cmd": "/usr/bin/some-long-process-name --flag %d" % i, "cpu": 1.5, "mem": 2.5} for i in range(40)]
    rows = []
    for t in range(now - 40 * DAY, now, 60):
        d = {"cpu_pct": 12.5, "mem_pct": 40.0, "load1": 0.3, "disk_pct": 55, "disks": [{"mount": "/", "pct": "55%"},
             {"mount": "/data", "pct": "81%"}], "procs": procs, "ports": list(range(30))}
        m = mdb.trend_metrics(d) if t > now - 20 * DAY else None          # rows from before v2.13: no trend column
        for sid in ("s1", "gone"):
            rows.append((t, sid, 1, json.dumps(d), "", m))
    conn.executemany("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)", rows)
    conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES('gone','cpu','warn','x',?,?)", (now, now))
    conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES('s1','cpu','warn','x',?,?)", (now, now))
    for k in ("baseline:gone", "vuln:gone", "lynis:gone", "baseline:s1"):
        mdb.set_meta(conn, k, '{"ts": 1}')
    conn.execute("CREATE TABLE IF NOT EXISTS sec_state(asset TEXT NOT NULL, key TEXT NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',"
                 " title TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL, until INTEGER NOT NULL DEFAULT 0,"
                 " PRIMARY KEY(asset, key))")
    conn.execute("CREATE TABLE IF NOT EXISTS sec_history(asset TEXT NOT NULL, day TEXT NOT NULL, score INTEGER NOT NULL,"
                 " crit INTEGER NOT NULL, warn INTEGER NOT NULL, PRIMARY KEY(asset, day))")
    conn.execute("INSERT INTO sec_state VALUES('gone','b:x','plan','','','a',?,0)", (now,))
    conn.execute("INSERT INTO sec_state VALUES('s1','b:y','fixed','','','a',?,0)", (now - 400 * DAY,))
    conn.execute("INSERT INTO sec_history VALUES('s1','2020-01-01',50,1,1)")
    conn.execute("INSERT INTO sec_history VALUES('s1',?,90,0,1)", (time.strftime("%Y-%m-%d"),))
    conn.execute("INSERT INTO ai_chats(id, username, title, created_at, updated_at, status, messages) VALUES('old','admin','t',?,?,'idle','[]')",
                 (now - 200 * DAY, now - 200 * DAY))
    conn.execute("INSERT INTO ai_chats(id, username, title, created_at, updated_at, status, messages) VALUES('run','admin','t',?,?,'running','[]')",
                 (now - 200 * DAY, now - 200 * DAY))
    conn.execute("INSERT INTO audit_log(ts, username, ip, action, target, detail) VALUES(?, 'a', '', 'x', '', '')", (now - 400 * DAY,))
    conn.commit()
    conn.close()
    # files
    td = os.environ["MONITOR_TERM_LOGS"]
    os.makedirs(td, exist_ok=True)
    for i, age in enumerate((40, 10, 5, 1, 0)):
        p = os.path.join(td, "t%d.log" % i)
        open(p, "wb").write(b"x" * (3 * 1024 * 1024))
        os.utime(p, (now - age * DAY, now - age * DAY))
    sb = os.path.join(tempfile.gettempdir(), "sbom-old.cdx.json")
    open(sb, "w").write("{}")
    os.utime(sb, (now - 2 * DAY, now - 2 * DAY))
    cache = os.path.join(os.environ["MONITOR_SECTOOLS"], "trivy-cache")
    os.makedirs(os.path.join(cache, "db"))
    os.makedirs(os.path.join(cache, "fanal"))
    open(os.path.join(cache, "db", "trivy.db"), "w").write("db")
    open(os.path.join(cache, "fanal", "fanal.db"), "w").write("x" * 100000)
    for p in (os.path.join(cache, "fanal"), os.path.join(cache, "fanal", "fanal.db")):
        os.utime(p, (now - 2 * DAY, now - 2 * DAY))


PLENTY = lambda p: {"total": 100 * 1024 ** 3, "free": 60 * 1024 ** 3, "pct_free": 60.0}


def main():
    storage.disk = PLENTY                   # the sandbox disk itself is nearly full; low-disk mode is tested on its own below
    V.setup_db()
    now = int(time.time())
    fill(now)
    size0 = os.path.getsize(mdb.DB_PATH)
    conn = mdb.connect()
    check("初始数据库未开启自动回收", conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 0)
    conn.close()

    # ---- settings validation
    for bad in ({"snapshot_days": 3}, {"detail_days": 40}, {"snapshot_days": 10, "detail_days": 20}, {"term_mb": "x"}):
        try:
            storage.clean_settings(dict(storage.DEFAULTS, **bad))
            ok = False
        except mdb.ValidationError:
            ok = True
        check("设置校验 %s" % json.dumps(bad), ok)

    res = storage.run(force=True, now=now)
    conn = mdb.connect()
    q = lambda sql, *a: conn.execute(sql, a).fetchone()[0]
    check("超过 30 天的监控数据删除", q("SELECT MIN(ts) FROM snapshots") >= now - 30 * DAY, q("SELECT MIN(ts) FROM snapshots"))
    check("3 天内保留完整明细", q("SELECT COUNT(*) FROM snapshots WHERE ts >= ? AND data IS NULL", now - 3 * DAY + 60) == 0,
          [tuple(x) for x in conn.execute("SELECT server_id, COUNT(*), MIN(ts)-?, MAX(ts)-?, SUM(data IS NULL), SUM(m IS NULL) "
                                          "FROM snapshots GROUP BY server_id", (now, now))])
    check("3 天前只保留趋势数值（明细清空）", q("SELECT COUNT(*) FROM snapshots WHERE ts < ? AND data IS NOT NULL", now - 3 * DAY) == 0
          and q("SELECT COUNT(*) FROM snapshots WHERE ts < ? AND m IS NULL", now - 3 * DAY) == 0)
    m_old = json.loads(conn.execute("SELECT m FROM snapshots WHERE ts < ? ORDER BY ts LIMIT 1", (now - 25 * DAY,)).fetchone()[0])
    check("v2.13 之前的旧行：先补算趋势再清明细（含 disk_max）", m_old.get("cpu_pct") == 12.5 and m_old.get("disk_max") == 81.0, m_old)
    per_day_old = q("SELECT COUNT(*) FROM snapshots WHERE server_id='s1' AND ts >= ? AND ts < ?", now - 20 * DAY, now - 19 * DAY)
    per_day_new = q("SELECT COUNT(*) FROM snapshots WHERE server_id='s1' AND ts >= ? AND ts < ?", now - 2 * DAY, now - DAY)
    check("7 天前精简为每 10 分钟一条；近 7 天保留每分钟", 140 <= per_day_old <= 146 and per_day_new >= 1439, (per_day_old, per_day_new))
    check("已删除服务器的快照、告警状态、扫描结果、处置记录清除", q("SELECT COUNT(*) FROM snapshots WHERE server_id='gone'") == 0
          and q("SELECT COUNT(*) FROM alert_state WHERE server_id='gone'") == 0 and q("SELECT COUNT(*) FROM alert_state") == 1
          and mdb.get_meta(conn, "vuln:gone") is None and mdb.get_meta(conn, "baseline:s1")
          and q("SELECT COUNT(*) FROM sec_state WHERE asset='gone'") == 0)
    check("安全评分历史与已修复记录保留一年", q("SELECT COUNT(*) FROM sec_history") == 1 and q("SELECT COUNT(*) FROM sec_state") == 0)
    check("AI 对话 90 天：旧对话删除，进行中的保留", q("SELECT COUNT(*) FROM ai_chats WHERE id='old'") == 0
          and q("SELECT COUNT(*) FROM ai_chats WHERE id='run'") == 1)
    check("操作日志 180 天", q("SELECT COUNT(*) FROM audit_log WHERE ts < ?", now - 180 * DAY) == 0)
    check("数据库切换为增量自动回收", q("PRAGMA auto_vacuum") == 2 and "vacuum" in res["reclaim"], res["reclaim"])
    size1 = os.path.getsize(mdb.DB_PATH)
    check("数据库文件明显缩小（空间归还磁盘）", size1 < size0 * 0.4, (size0, size1))
    left = sorted(os.listdir(os.environ["MONITOR_TERM_LOGS"]))
    check("终端录像：超过 30 天删除", "t0.log" not in left and "t1.log" in left, left)
    check("临时 SBOM 与 Trivy 扫描缓存清除，漏洞库保留", not os.path.exists(os.path.join(WORK, "sbom-old.cdx.json"))
          and not os.path.exists(os.path.join(os.environ["MONITOR_SECTOOLS"], "trivy-cache", "fanal"))
          and os.path.exists(os.path.join(os.environ["MONITOR_SECTOOLS"], "trivy-cache", "db", "trivy.db")), res["files"])
    check("记录本次清理结果", json.loads(mdb.get_meta(conn, "storage_last"))["freed"] > 0)
    conn.close()

    # ---- weekly report and history still work from the trend column
    title, lines, data = reports.build()
    srv = [x for x in data["servers"] if x["id"] == "s1"][0]
    check("周报：明细清空后仍能统计 CPU / 内存 / 磁盘最高（disk_max）", srv["cpu_max"] == 12.5 and srv["disk_max"] == 81.0 and srv["checks"] > 0, srv)

    # ---- incremental trim afterwards
    conn = mdb.connect()
    conn.execute("DELETE FROM snapshots WHERE ts < ?", (now - 15 * DAY,))
    conn.commit()
    free = conn.execute("PRAGMA freelist_count").fetchone()[0]
    conn.close()
    res = storage.run(now=now + 3600)
    conn = mdb.connect()
    free2 = conn.execute("PRAGMA freelist_count").fetchone()[0]
    conn.close()
    check("之后每次清理增量回收空闲页", free > 0 and free2 == 0 and "trim" in res["reclaim"], (free, free2, res["reclaim"]))

    # ---- terminal size cap + low disk
    conn = mdb.connect()
    mdb.set_meta(conn, "storage", json.dumps(dict(storage.DEFAULTS, term_mb=50)))
    conn.commit()
    conn.close()
    td = os.environ["MONITOR_TERM_LOGS"]
    for i in range(20):
        p = os.path.join(td, "big%02d.log" % i)
        open(p, "wb").write(b"y" * (4 * 1024 * 1024))
        os.utime(p, (now - 3600 * (20 - i), now - 3600 * (20 - i)))
    storage.run(now=now + 7200)
    total = sum(os.path.getsize(os.path.join(td, f)) for f in os.listdir(td))
    check("终端录像总量超过上限时从最早的删除", total <= 50 * 1024 * 1024 and os.path.exists(os.path.join(td, "big19.log")), total)
    storage.disk = lambda p: {"total": 100 * 1024 ** 3, "free": 5 * 1024 ** 3, "pct_free": 5.0}
    res = storage.run(now=now + 3 * 3600)
    storage.disk = PLENTY
    conn = mdb.connect()
    check("磁盘不足：自动收紧（明细 1 天、监控数据 14 天）", res["low_disk"] and res["applied"]["detail_days"] == 1
          and res["applied"]["snapshot_days"] == 14 and conn.execute("SELECT MIN(ts) FROM snapshots").fetchone()[0] >= now - 14 * DAY + 3 * 3600
          and conn.execute("SELECT COUNT(*) FROM snapshots WHERE ts < ? AND data IS NOT NULL", (now + 3 * 3600 - DAY,)).fetchone()[0] == 0)
    conn.close()
    check("磁盘不足时历史查询范围随之收紧", storage.snapshot_days() == 14)
    res = storage.run(now=now + 4 * 3600)
    check("空间恢复后还原设置", not res["low_disk"] and storage.snapshot_days() == 30)
    check("每小时最多执行一次", storage.run_due(now=now + 4 * 3600 + 60) is None)

    # ---- API
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        a = V.Client()
        a.login("admin", "Bootstrap-Pass-1")
        st, r = a.req("GET", "/api/admin/storage")
        check("存储接口：用量、设置、上次清理", st == 200 and r["usage"]["db"] > 0 and r["settings"]["snapshot_days"] == 30
              and r["usage"]["auto_vacuum"] == 2 and r["last"], r if st != 200 else r["usage"])
        st, r = a.req("POST", "/api/admin/storage", dict(storage.DEFAULTS, detail_days=40))
        check("存储设置校验", st == 400, r)
        st, r = a.req("POST", "/api/admin/storage", dict(storage.DEFAULTS, snapshot_days=60, detail_days=5))
        check("保存存储设置", st == 200 and r["settings"]["snapshot_days"] == 60)
        st, h = a.req("GET", "/api/history?hours=1440&server=s1")
        pts = (h.get("servers") or h).get("s1") if isinstance(h, dict) else None
        check("历史接口可查看 60 天（以设置为准），旧数据来自趋势列", st == 200 and pts and pts[0]["cpu_pct"] == 12.5, (st, str(h)[:200]))
        st, r = a.req("POST", "/api/admin/storage/run", {})
        st2, r2 = a.req("POST", "/api/admin/storage/run", {})
        check("立即清理（后台执行，不重复启动）", st == 200 and st2 in (200, 429))
        for _ in range(50):
            st, r = a.req("GET", "/api/admin/storage")
            if not r["running"]:
                break
            time.sleep(0.2)
        st, au = a.req("GET", "/api/admin/audit?limit=50")
        txt = json.dumps(au, ensure_ascii=False)
        check("操作日志记录存储设置与清理", "storage_settings" in txt and "storage_run" in txt, txt[:300])
        v = V.Client()
        a.req("POST", "/api/admin/users", {"username": "viewer1", "password": "Viewer-Pass-1", "role": "viewer"})
        v.login("viewer1", "Viewer-Pass-1")
        st, r = v.req("GET", "/api/admin/storage")
        check("只读账号不能访问存储设置", st in (401, 403))
    finally:
        web.terminate()
    print("\n%d / %d passed" % (sum(RESULTS), len(RESULTS)))
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
