#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.17 tests (sandbox only): copy monitored objects from one platform to another (configsync.py, tools/config_sync.py,
AI tools export_config / import_config). Two databases in temporary folders; nothing connects anywhere.
  python3 tests/sync_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
W = tempfile.mkdtemp(prefix="sync_")
SRC, DST = os.path.join(W, "src.db"), os.path.join(W, "dst.db")
os.environ.update(MONITOR_DB=SRC, MONITOR_TMP=W, MONITOR_PASS="Bootstrap-Pass-1")
import monitor_db as mdb    # noqa: E402
import configsync           # noqa: E402

res = []


def check(name, cond, info=""):
    res.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:400]))


def use(path):
    mdb.DB_PATH = path
    mdb.init_db()
    return mdb.connect()


# ---- source platform
conn = use(SRC)
now = int(time.time())
conn.execute("INSERT INTO groups(name, parent_id, note, created_at, updated_at) VALUES('国内', NULL, '', ?, ?)", (now, now))
cn = conn.execute("SELECT id FROM groups WHERE name='国内'").fetchone()[0]
conn.execute("INSERT INTO groups(name, parent_id, note, created_at, updated_at) VALUES('上海', ?, '', ?, ?)", (cn, now, now))
bj = conn.execute("SELECT id FROM groups WHERE name='上海'").fetchone()[0]
rows = [("hq-01", "总部服务器", "local", "127.0.0.1", 22, "root", "", bj, ""),
        ("web-01", "Web 服务器 1", "ssh", "43.1.2.3", 22, "root", "", cn, ""),
        ("inner-1", "内网机", "ssh", "10.0.0.8", 22, "monitor", "root@jump.example.com:22", None, ""),
        ("sw-1", "核心交换机", "snmp", "10.0.0.1", 161, "", "", None,
         json.dumps({"community": "Secr3tComm", "probe": "", "vendor": "h3c"})),
        ("ups-1", "UPS", "device", "10.0.0.9", 161, "", "", None,
         json.dumps({"snmp_on": True, "community": "UpsComm1", "probe": "", "template": "ups-x", "ping": True, "tcp": [],
                     "http": {}, "auth": {"user": "ro", "password": "DevPass99"}}))]
for i, r in enumerate(rows):
    conn.execute("DELETE FROM servers WHERE id=?", (r[0],))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp,group_id,watch) "
                 "VALUES(?,?,?,?,?,?,?,1,?,'',?,?,1,?,?,?)", (r[0], r[1], r[2], r[3], r[4], r[5], r[6], (i + 1) * 10, now, now, r[8], r[7],
                                                              json.dumps({"services": ["nginx"], "containers": []})))
conn.execute("DELETE FROM servers WHERE id='local'")
conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,created_at,updated_at,group_id) "
             "VALUES('监控平台','https://monitor.example.com/',1,1,21,7,'',?,?,?)", (now, now, cn))
conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) VALUES('ups-x','UPS 自定义','',?,0,'a',?,?)",
             (json.dumps(mdb.BUILTIN_TEMPLATES[0]["items"], ensure_ascii=False), now, now))
mdb.set_meta(conn, "alert_settings", json.dumps({"defaults": {"cpu": [70, 90]}, "overrides": {"web-01": {"cpu": [80, 95]}}}))
conn.commit()
exp = configsync.export_config(conn)
conn.close()
raw = json.dumps(exp, ensure_ascii=False)
check("export: no secrets (communities, device passwords)", "Secr3tComm" not in raw and "UpsComm1" not in raw and "DevPass99" not in raw, raw[:300])
check("export: secrets listed as removed", {(x["id"], x["what"]) for x in exp["secrets_removed"]} >=
      {("sw-1", "SNMP 团体字"), ("ups-1", "SNMP 团体字"), ("ups-1", "设备账号密码")}, exp["secrets_removed"])
check("export: groups as paths, custom templates, sites, thresholds", "国内 / 上海" in exp["groups"] and exp["templates"][0]["id"] == "ups-x"
      and exp["sites"][0]["group"] == "国内" and exp["thresholds"]["overrides"]["web-01"]["cpu"] == [80, 95], exp["groups"])

# ---- target platform: preview
conn = use(DST)
before = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
rep = configsync.import_config(conn, exp, {})
after = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
check("preview writes nothing", not rep["applied"] and before == after and conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0] == 0
      and conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0] == 0, rep)
check("preview report: local server skipped without a mapping", any(x["id"] == "hq-01" and "本机" in x["why"] for x in rep["servers"]["skipped"])
      and set(rep["servers"]["created"]) == {"web-01", "inner-1", "sw-1", "ups-1"}, rep["servers"])
# apply with a mapping for the source's own machine
rep = configsync.import_config(conn, exp, {"apply": True, "local_map": {"hq-01": {"host": "203.0.113.10", "port": 22, "user": "root"}}})
s = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM servers")}
check("apply: servers created, source 'this machine' became SSH to its address", rep["applied"] and s["hq-01"]["conn_type"] == "ssh"
      and s["hq-01"]["host"] == "203.0.113.10" and "local" in s, (sorted(s), s.get("hq-01")))
check("apply: jump host, watch list kept", s["inner-1"]["jump"] == "root@jump.example.com:22"
      and json.loads(s["web-01"]["watch"])["services"] == ["nginx"])
check("apply: SNMP objects imported disabled, flagged to re-enter the secret", s["sw-1"]["enabled"] == 0 and s["ups-1"]["enabled"] == 0
      and json.loads(s["sw-1"]["snmp"])["community"] == "" and {x["id"] for x in rep["need_secret"]} == {"sw-1", "ups-1"}, rep["need_secret"])
paths = configsync._group_paths(conn)
check("apply: groups created by path and assigned", paths.get(s["hq-01"]["group_id"]) == "国内 / 上海"
      and paths.get(s["web-01"]["group_id"]) == "国内", paths)
site = conn.execute("SELECT * FROM sites").fetchone()
check("apply: website and its group", site["url"] == "https://monitor.example.com/" and paths.get(site["group_id"]) == "国内")
check("apply: custom template", mdb.get_template(conn, "ups-x") is not None)
import alerts   # noqa: E402
cfg, _ = alerts.load_settings(conn)
check("apply: per-server thresholds copied, global defaults untouched unless asked", cfg["overrides"].get("web-01", {}).get("cpu") == [80, 95]
      and cfg["defaults"]["cpu"] != [70, 90], cfg)
check("apply: keys to trust listed (SSH servers only)", {k["id"] for k in rep["keys"]} == {"hq-01", "web-01", "inner-1"}, rep["keys"])

# re-run: nothing changes; a secret entered here survives a later re-import
v = json.loads(s["sw-1"]["snmp"])
v["community"] = "EnteredHere"
conn.execute("UPDATE servers SET snmp=?, enabled=1 WHERE id='sw-1'", (json.dumps(v),))
conn.commit()
rep = configsync.import_config(conn, exp, {"apply": True, "local_map": {"hq-01": {"host": "203.0.113.10", "port": 22, "user": "root"}}})
check("re-import: unchanged objects stay unchanged", not rep["servers"]["created"] and "web-01" in rep["servers"]["unchanged"]
      and not rep["sites"]["created"] and not rep["groups_created"], configsync.summary(rep))
sw = mdb.get_server(conn, "sw-1")
check("re-import keeps a community entered on this platform and its enabled state", mdb.snmp_of(sw)["community"] == "EnteredHere" and "EnteredHere" not in sw["snmp"]
      and sw["enabled"] == 1, sw)
# source renames a server and adds a site
exp2 = json.loads(json.dumps(exp))
exp2["servers"][1]["name"] = "Web 1（新名）"
exp2["sites"].append({"name": "新站", "url": "https://new.example.com/", "enabled": True, "notify": True, "cert_warn": 21,
                      "cert_crit": 7, "keyword": "", "sort": 100, "group": "海外 / 日本"})
rep = configsync.import_config(conn, exp2, {"apply": True, "update": False, "skip": ["hq-01"]})
check("--no-update: existing server not renamed; new site and new group added", mdb.get_server(conn, "web-01")["name"] == "Web 服务器 1"
      and rep["sites"]["created"] == ["https://new.example.com/"] and "海外 / 日本" in rep["groups_created"], configsync.summary(rep))
rep = configsync.import_config(conn, exp2, {"apply": True, "skip": ["hq-01"]})
check("update (default): server renamed", mdb.get_server(conn, "web-01")["name"] == "Web 1（新名）" and "web-01" in rep["servers"]["updated"])
check("skip: listed as skipped", any(x["id"] == "hq-01" for x in rep["servers"]["skipped"]))
try:
    configsync.import_config(conn, {"format": "other"}, {})
    check("wrong file refused", False)
except mdb.ValidationError:
    check("wrong file refused", True)
local_before = mdb.get_server(conn, "local")
bad = json.loads(json.dumps(exp))
bad["servers"].append({"id": "local", "name": "x", "conn_type": "ssh", "host": "1.2.3.4", "port": 22, "user": "root", "jump": "",
                       "enabled": True, "notify": True, "sort": 1, "note": "", "snmp": None, "watch": {}, "group": ""})
rep = configsync.import_config(conn, bad, {"apply": True, "skip": ["hq-01"]})
check("this platform's own 'local' server is never overwritten", mdb.get_server(conn, "local")["conn_type"] == "local"
      and any(x["id"] == "local" for x in rep["servers"]["skipped"]), rep["servers"]["skipped"])
conn.close()

# ---- command-line tool (export on one, import on the other)
env = dict(os.environ, MONITOR_DB=SRC)
p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "config_sync.py"), "export"], env=env, stdout=subprocess.PIPE, timeout=60)
open(os.path.join(W, "exp.json"), "wb").write(p.stdout)
check("CLI export", p.returncode == 0 and json.loads(p.stdout.decode())["format"] == "opspulse-config")
dst2 = os.path.join(W, "dst2.db")
env2 = dict(os.environ, MONITOR_DB=dst2)
p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "config_sync.py"), "import", os.path.join(W, "exp.json"),
                    "--local", "hq-01=root@203.0.113.10:22"], env=env2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
out = p.stdout.decode()
check("CLI import preview (default)", p.returncode == 0 and out.startswith("预览") and "新增服务器" in out, out + p.stderr.decode())
p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "config_sync.py"), "import", os.path.join(W, "exp.json"),
                    "--local", "hq-01=root@203.0.113.10:22", "--apply"], env=env2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
out = p.stdout.decode()
c2 = sqlite_ids = None
import sqlite3   # noqa: E402
c2 = sqlite3.connect(dst2)
ids = {r[0] for r in c2.execute("SELECT id FROM servers")}
aud = c2.execute("SELECT action FROM audit_log WHERE action='config_import'").fetchall()
c2.close()
check("CLI import --apply writes, audits and lists keys to trust", p.returncode == 0 and out.startswith("已写入") and "hq-01" in ids
      and aud and "需要信任本平台的监控公钥" in out, out)

# ---- AI tools (export on the source, import on the target)
mdb.DB_PATH = SRC
import agentapi   # noqa: E402
import webapp     # noqa: E402,F401
conn = use(SRC)
conn.execute("INSERT OR IGNORE INTO users(username,pw_hash,role,enabled,created_at) VALUES('ai-agent',?,'admin',1,?)",
             (mdb.hash_password("x-Pass-1234"), now))
conn.execute("INSERT OR IGNORE INTO users(username,pw_hash,role,enabled,created_at) VALUES('viewer1',?,'viewer',1,?)",
             (mdb.hash_password("x-Pass-1234"), now))
conn.commit()
_, tok = agentapi.create_token(conn, {"name": "sync", "account": "ai-agent", "scopes": ["read"]}, "admin")
_, vtok = agentapi.create_token(conn, {"name": "v", "account": "viewer1", "scopes": ["read"]}, "admin")
conn.close()
ctx = agentapi.authenticate("Bearer " + tok, "1.2.3.4")
ok, e1 = agentapi.call_tool(ctx, "export_config", {})
check("AI export_config with a read token of an administrator account", ok and len(e1["servers"]) == 5, e1 if not ok else "")
ok, msg = agentapi.call_tool(agentapi.authenticate("Bearer " + vtok, "1.2.3.4"), "export_config", {})
check("AI export_config refused for a viewer account", not ok, msg)
ok, msg = agentapi.call_tool(ctx, "import_config", {"config": e1})
check("AI import_config needs the manage scope", not ok and "权限" in msg, msg)
dst3 = os.path.join(W, "dst3.db")
conn = use(dst3)
conn.execute("INSERT OR IGNORE INTO users(username,pw_hash,role,enabled,created_at) VALUES('ai-agent',?,'admin',1,?)",
             (mdb.hash_password("x-Pass-1234"), now))
conn.commit()
_, mtok = agentapi.create_token(conn, {"name": "m", "account": "ai-agent", "scopes": ["read", "manage"]}, "admin")
conn.close()
mctx = agentapi.authenticate("Bearer " + mtok, "1.2.3.4")
ok, r = agentapi.call_tool(mctx, "import_config", {"config": e1, "local_map": {"hq-01": {"host": "203.0.113.10"}}})
check("AI import_config preview", ok and not r["applied"] and "服务器：新增 5" in r["summary"], r.get("summary") if ok else r)
ok, r = agentapi.call_tool(mctx, "import_config", {"config": e1, "apply": True, "local_map": {"hq-01": {"host": "203.0.113.10"}}})
conn = use(dst3)
check("AI import_config apply", ok and r["applied"] and mdb.get_server(conn, "hq-01") is not None, r.get("summary") if ok else r)
conn.close()

print("\n%d / %d passed" % (sum(res), len(res)))
sys.exit(0 if all(res) else 1)
