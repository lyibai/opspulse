#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.51.2 tests: ignored AI-ops findings stay ignored, long-running processes release what they start,
mobile trend dialog and light-theme top bar.
  python3 tests/v2512_test.py
"""
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "agent"))
WORK = tempfile.mkdtemp(prefix="v2512_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK})

import monitor_db as mdb        # noqa: E402
import aiops                    # noqa: E402

R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:300]))


mdb.init_db()
conn = mdb.connect()
aiops.ensure_schema(conn)


def finding(level="warn"):
    return aiops._finding("devbase", "w:9", "网站「测试」安全响应头不完整", level=level, evidence=["缺少响应头"],
                          target_name="测试")


def status():
    return conn.execute("SELECT status, level FROM aiops_findings WHERE fp=?", (finding()["fp"],)).fetchone()


def scan_with(found, now):
    for f in found:
        aiops._save(conn, f, now)
    aiops._resolve_missing(conn, now, {f["fp"] for f in found})
    conn.commit()


# ---------- 1. ignore
t = 1000000
scan_with([finding()], t)
fid = conn.execute("SELECT id FROM aiops_findings WHERE fp=?", (finding()["fp"],)).fetchone()[0]
check("new finding is open", status()["status"] == "open", dict(status()))
aiops.set_status(conn, fid, "dismissed", "admin")
scan_with([finding()], t + 900)
scan_with([finding()], t + 1800)
check("ignored finding stays ignored while the problem persists", status()["status"] == "dismissed", dict(status()))
scan_with([finding("info")], t + 2700)
check("lower level keeps the ignored level as baseline", tuple(status()) == ("dismissed", "warn"), dict(status()))
scan_with([finding("crit")], t + 3600)
check("higher level reopens", status()["status"] == "open", dict(status()))
aiops.set_status(conn, fid, "dismissed", "admin")
scan_with([], t + 4000)
check("gone: still ignored, time noted",
      conn.execute("SELECT status, resolved_at FROM aiops_findings WHERE id=?", (fid,)).fetchone()[1] == t + 4000)
scan_with([finding("crit")], t + 4500)
check("back within 1 hour stays ignored", status()["status"] == "dismissed", dict(status()))
scan_with([], t + 5000)
scan_with([finding("crit")], t + 5000 + 3600)
check("back after 1 hour reopens", status()["status"] == "open", dict(status()))
aiops.set_status(conn, fid, "dismissed", "admin")
aiops.set_status(conn, fid, "open", "admin")
check("restore reminder sets open", status()["status"] == "open")
aiops.set_status(conn, fid, "resolved", "admin")
scan_with([finding("crit")], t + 9000)
check("resolved finding reopens when seen again", status()["status"] == "open")

# ---------- 2. child processes
import snmp_poll                # noqa: E402

big = snmp_poll.run_command("head -c 400000 /dev/zero | tr '\\\\0' a", None, timeout=10)
check("large command output does not block", len(big) == 262144, len(big))
t0 = time.time()
try:
    snmp_poll.run_command("sleep 37 & sleep 37", None, timeout=1)
    check("command timeout raises", False)
except ValueError as e:
    check("command timeout raises", "超时" in str(e), e)
check("timeout returns promptly (whole group killed)", time.time() - t0 < 4, time.time() - t0)

import monitor_agent           # noqa: E402

t0 = time.time()
rc, out, err = monitor_agent.run(["/bin/sh", "-c", "sleep 38 & sleep 38"], timeout=1)
check("agent command timeout", rc == 124, (rc, err))
check("agent timeout returns promptly", time.time() - t0 < 4, time.time() - t0)
time.sleep(0.3)
zombies = [l for l in os.popen("ps -o pid=,stat=,ppid= --ppid %d" % os.getpid()).read().splitlines() if " Z" in l]
check("no zombie children left", not zombies, zombies)
left = os.popen("pgrep -f '^sleep 3[78]$'").read().strip()
check("no orphaned grandchildren from this test", not left, left)

# ---------- 3. long-running in-memory tables
src = open(os.path.join(ROOT, "agentapi.py"), encoding="utf-8").read()
check("token rate counters are pruned", "len(_calls) > 256" in src)
src = open(os.path.join(ROOT, "tickets.py"), encoding="utf-8").read()
check("ticket rate counters are pruned", "len(_calls) > 256" in src)
src = open(os.path.join(ROOT, "dblocks.py"), encoding="utf-8").read()
check("lock cache drops old devices", "now - v.get(\"ts\", 0) > 3600" in src)
src = open(os.path.join(ROOT, "uploads.py"), encoding="utf-8").read()
check("upload locks pruned in cleanup", "not v.locked()" in src)
import ast                      # noqa: E402

open_ok = []
for fn in ast.walk(ast.parse(open(os.path.join(ROOT, "collector.py"), encoding="utf-8").read())):
    if not isinstance(fn, ast.FunctionDef):
        continue
    opens = sum(1 for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "connect")
    fin = sum(1 for n in ast.walk(fn) if isinstance(n, ast.Try) for s in n.finalbody for m in ast.walk(s)
              if isinstance(m, ast.Call) and getattr(m.func, "attr", "") == "close")
    if opens and fin < opens:
        open_ok.append(fn.name)
check("collector closes every connection in finally", not open_ok, open_ok)

# ---------- 4. front end
css = open(os.path.join(ROOT, "static", "style.css"), encoding="utf-8").read()
light = open(os.path.join(ROOT, "static", "theme-light.css"), encoding="utf-8").read()
adm = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
check("mobile tab strips stay inside the screen", ".seg{overflow-x:auto;max-width:100%;min-width:0" in css)
check("trend metric tabs wrap", ".modal-controls>.seg{width:100%;flex-wrap:wrap}" in css)
check("light theme keeps the top bar above content", re.search(r'\.topbar\{position:sticky;z-index:20\}', light))
check("ignored findings can be restored", 'data-act="open"' in adm and "恢复提醒" in adm)
check("ignore explains when it reopens", "消失满 1 小时后再次出现" in adm)
# ---------- 5. short-window surge
import json as _json            # noqa: E402
import tuning                   # noqa: E402

def put(sid, ts, **m):
    data = {"top_procs": [{"pid": "1", "name": "java", "cpu": "88.0", "mem": "41.0"},
                          {"pid": "2", "name": "nginx", "cpu": "2.0", "mem": "1.0"}]}
    conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,1,?,NULL,?)",
                 (ts, sid, _json.dumps(data), _json.dumps(m)))

now = int(time.time())
servers = {k: {"name": k} for k in ("cpu-up", "spike", "mem-up", "disk-up", "calm")}
for i in range(15):                                  # 每 2 分钟一次，共 30 分钟
    ts = now - 1800 + i * 120 + 60
    late = i >= 13
    put("cpu-up", ts, cpu_pct=75 if late else 10, mem_pct=30, disk_max=40)
    put("spike", ts, cpu_pct=95 if i == 14 else 10, mem_pct=30, disk_max=40)
    put("mem-up", ts, cpu_pct=10, mem_pct=30 + (35 if i >= 10 else 0), disk_max=40)
    put("disk-up", ts, cpu_pct=10, mem_pct=30, disk_max=50 + i * 0.6)
    put("calm", ts, cpu_pct=12 + i % 3, mem_pct=40 + i % 2, disk_max=60)
conn.commit()
cfg = tuning.DEFAULTS["surge"]
found = {f["target"]: f for f in aiops._detect_surge(conn, now, servers, cfg)}
check("CPU jump held for two samples is found", "cpu-up|cpu" in found, list(found))
check("a single CPU spike is not reported", "spike|cpu" not in found, list(found))
check("memory jump is found", "mem-up|mem" in found, list(found))
check("disk growth is found with time to full", "disk-up|disk" in found
      and any("写满" in e for e in found["disk-up|disk"]["evidence"]), found.get("disk-up|disk"))
check("disk filling within 6 hours is critical", found.get("disk-up|disk", {}).get("level") == "crit")
check("steady server has no finding", not [k for k in found if k.startswith("calm|")], list(found))
check("evidence names the top process", any("java" in e for e in found.get("cpu-up|cpu", {}).get("evidence", [])))
check("kind label", aiops.KIND_LABEL.get("surge") == "短时突增")
check("off switch", aiops._detect_surge(conn, now, servers, dict(cfg, enabled=False)) == [])
t2 = tuning.clean(tuning.DEFAULTS, {"surge": {"minutes": 60, "cpu": 50, "mem": 30, "disk": 8, "enabled": False}})
check("settings saved", t2["surge"] == {"enabled": False, "minutes": 60, "cpu": 50, "mem": 30, "disk": 8}, t2["surge"])
try:
    tuning.clean(tuning.DEFAULTS, {"surge": {"minutes": 5}})
    check("window below 10 minutes refused", False)
except mdb.ValidationError:
    check("window below 10 minutes refused", True)
check("settings row in the console", "短时突增检测" in adm and "surge:{enabled:on('tu_sg')" in adm)
conn.close()
print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
