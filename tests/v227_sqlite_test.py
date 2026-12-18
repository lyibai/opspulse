"""2.27: SQLite 文件数据库发现（Agent 扫描、按需 SSH 扫描、一键建议）。
Run: python3 -W ignore tests/v227_sqlite_test.py"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v227sqlite_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "27" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts")})
import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = os.environ["MONITOR_DB"]
import appdiscover  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


# ---- 造一个扫描目录：真库、假库（文本文件）、需要跳过的 node_modules
SCAN = os.path.join(WORK, "scan")
os.makedirs(os.path.join(SCAN, "app", "node_modules"), exist_ok=True)
REAL = os.path.join(SCAN, "app", "orders.db")
c = sqlite3.connect(REAL)
c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
c.execute("INSERT INTO t (v) VALUES ('x')")
c.commit(); c.close()
with open(os.path.join(SCAN, "app", "notadb.db"), "w") as f:
    f.write("this is not sqlite\n")
node_db = os.path.join(SCAN, "app", "node_modules", "cache.db")
c = sqlite3.connect(node_db); c.execute("CREATE TABLE c (id INTEGER)"); c.commit(); c.close()

# ---- 1) Agent 自带发现
cfg = os.path.join(WORK, "agent.json")
with open(cfg, "w") as f:
    json.dump({"agent_id": "test-agent", "secret": "x" * 32, "sqlite_dirs": [SCAN], "sqlite_interval": 60}, f)
p = subprocess.run([sys.executable, "-W", "ignore", os.path.join(ROOT, "agent", "monitor_agent.py"),
                    "--config", cfg, "discover", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
try:
    out = json.loads(p.stdout.decode("utf-8", "replace"))
except ValueError:
    out = {}
files = out.get("sqlite") or []
paths = [x.get("path") for x in files]
check("Agent 发现 SQLite 文件", p.returncode == 0 and paths == [REAL], (p.returncode, p.stderr[-300:], paths))
check("Agent 校验文件头，忽略同名文本文件", os.path.join(SCAN, "app", "notadb.db") not in paths, paths)
check("Agent 跳过 node_modules", node_db not in paths, paths)
check("Agent 只读统计表数量", files and files[0].get("ok") is True and files[0].get("tables") == 1, files)
check("Agent 上报文件大小", files and files[0].get("size", 0) > 0, files)

# ---- 2) 按需 SSH 扫描脚本（用本地目录模拟远端）
env = dict(os.environ, SQLITE_SCAN_ROOTS=SCAN)
p2 = subprocess.run([sys.executable, "-"], input=appdiscover.SQLITE_SCAN_PY.encode("utf-8"),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env=env)
try:
    rows = json.loads(p2.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
except (ValueError, IndexError):
    rows = []
check("SSH 扫描脚本返回 SQLite 文件", p2.returncode == 0 and [x.get("path") for x in rows] == [REAL], (p2.returncode, p2.stderr[-300:], rows))

# ---- 3) 一键建议：主机自身作为探针
srv = {"id": "web-1", "name": "Web 1", "host": "10.0.0.5", "conn_type": "ssh", "enabled": 1}
items = appdiscover.sqlite_items(srv, rows, [])
check("生成 SQLite 数据库建议", len(items) == 1 and items[0]["engine"] == "sqlite"
      and items[0]["database"] == REAL and items[0]["probe"] == "web-1", items)
check("建议文案带路径与大小", REAL in items[0]["text"] and "SQLite" in items[0]["text"], items[0].get("text"))

# ---- 4) 已在监控的 SQLite 文件不重复建议
mon = {"id": "db-1", "name": "订单库", "host": "10.0.0.5", "port": 161, "conn_type": "device",
       "snmp": json.dumps({"db": {"engine": "sqlite", "database": REAL, "port": 0}})}
check("已在监控的 SQLite 不再建议", appdiscover.sqlite_items(srv, rows, [mon]) == [])

# ---- 5) Agent 快照里的 sqlite 也进入应用发现
snap = {"sqlite": rows}
sug = appdiscover.suggest(dict(srv, conn_type="agent"), snap, [])
check("Agent 快照中的 SQLite 进入应用发现", any(x.get("engine") == "sqlite" and x.get("database") == REAL for x in sug), sug)

# ---- 6) 平台侧按需扫描（本机对象，走真实 subprocess + 解析）
os.environ["SQLITE_SCAN_ROOTS"] = SCAN
import webapp  # noqa: E402
h = object.__new__(webapp.Handler)
local_files = h.scan_sqlite_files({"conn_type": "local"})
check("平台按需扫描返回文件列表", [x.get("path") for x in local_files] == [REAL], local_files)

print("\n%d/%d 通过" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
