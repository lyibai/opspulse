"""1.12：系统升级 / 获取支持 / 对外 API 管理 / 可选数据库。
Run: python3 -W ignore tests/v228_ops_test.py"""
import base64
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v228ops_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "28" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts"),
                   "MONITOR_UPGRADES": os.path.join(WORK, "upgrades")})
import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = os.environ["MONITOR_DB"]
import upgrade  # noqa: E402
import diag  # noqa: E402
import apiadmin  # noqa: E402
import agentapi  # noqa: E402
import dbstore  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


mdb.init_db()
CONN = mdb.connect()
CONN.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) "
             "VALUES(?,?,?,1,1,'',?)", ("admin", mdb.hash_password("Passw0rd!x"), "admin", int(time.time())))
CONN.commit()

# ---------------------------------------------------------------- 签名与升级包
KEYDIR = os.path.join(WORK, "keys")
os.makedirs(KEYDIR)
KEY = os.path.join(KEYDIR, "sign.pem")
PUB = os.path.join(KEYDIR, "sign.pub")
subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", KEY],
               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["openssl", "pkey", "-in", KEY, "-pubout", "-out", PUB], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.environ["MONITOR_UPGRADE_PUBKEY"] = PUB
os.environ["MONITOR_FEED_PUBKEY"] = PUB


def make_package(version="1.12.1", extra=None, tamper=False):
    files = {"webapp.py": b"# fake webapp\n", "monitor_db.py": ('VERSION = "%s"\n' % version).encode(),
             "static/index.html": b"<html>ok</html>\n"}
    files.update(extra or {})
    entries = [{"path": p, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for p, b in files.items()]
    man = {"format": 1, "version": version, "line": "opspulse", "min_from": "2.0.0",
           "created_at": int(time.time()), "notes": "测试包", "files": entries}
    mbytes = json.dumps(man, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    mp = os.path.join(KEYDIR, "manifest.json")
    with open(mp, "wb") as f:
        f.write(mbytes)
    sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", KEY, mp])
    if tamper:
        sig = bytes([sig[0] ^ 1]) + sig[1:]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, blob in [("manifest.json", mbytes), ("manifest.sig", sig)] + sorted(files.items()):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(blob), 0o644
            tf.addfile(ti, io.BytesIO(blob))
    return buf.getvalue()


GOOD = make_package()
out = upgrade.save_package(CONN, GOOD, "monitor-1.12.1.tar.gz")
check("升级包验签与解包", out["manifest"]["version"] == "1.12.1" and out["file_count"] == 3, out)
check("staging 内是 manifest 列出的文件",
      os.path.isfile(os.path.join(upgrade.STAGING, "webapp.py")), os.listdir(upgrade.STAGING))
check("预检结果包含磁盘与 Python", any("Python" in i["text"] for i in out["precheck"]["items"]), out["precheck"])
check("状态文件记录已校验", (upgrade.read_status() or {}).get("state") == "verified", upgrade.read_status())
out = upgrade.save_package(CONN, make_package(extra={"docs/AI接入.md": "# 接入说明\n".encode("utf-8")}), "unicode.tar.gz")
check("签名包允许安全的中文文档路径", out["file_count"] == 4
      and os.path.isfile(os.path.join(upgrade.STAGING, "docs", "AI接入.md")), out)

try:
    upgrade.save_package(CONN, make_package(tamper=True), "bad.tar.gz")
    check("签名被篡改时拒绝", False)
except upgrade.UpgradeError as e:
    check("签名被篡改时拒绝", "签名" in str(e), str(e))

try:
    upgrade.save_package(CONN, b"not a tar", "x.tar.gz")
    check("非 tar.gz 被拒绝", False)
except upgrade.UpgradeError:
    check("非 tar.gz 被拒绝", True)

# 路径穿越：manifest 本身合法，但包里夹带 ../evil.py
buf = io.BytesIO()
base_files = {"webapp.py": b"# fake webapp\n", "monitor_db.py": b'VERSION = "9.9.9"\n',
              "static/index.html": b"<html>ok</html>\n"}
man = {"format": 1, "version": "9.9.9", "line": "any",
       "files": [{"path": p, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}
                 for p, b in base_files.items()]}
mb = json.dumps(man).encode()
mp2 = os.path.join(KEYDIR, "evil-manifest.json")
with open(mp2, "wb") as f:
    f.write(mb)
esig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", KEY, mp2])
with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    for name, blob in [("manifest.json", mb), ("manifest.sig", esig)] + sorted(base_files.items()) + \
            [("../evil.py", b"x")]:
        ti = tarfile.TarInfo(name)
        ti.size = len(blob)
        tf.addfile(ti, io.BytesIO(blob))
try:
    upgrade.save_package(CONN, buf.getvalue(), "evil.tar.gz")
    check("包内路径穿越被拒绝", False)
except upgrade.UpgradeError as e:
    check("包内路径穿越被拒绝", "路径" in str(e), str(e))

# 允许未签名（管理员显式打开）
UNSIGNED = {"webapp.py": b"# fake webapp\n", "monitor_db.py": b'VERSION = "1.12.2"\n',
            "static/index.html": b"<html>ok</html>\n"}
man2 = dict(man, version="1.12.2", line="opspulse",
            files=[{"path": p, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}
                   for p, b in UNSIGNED.items()])
mb2 = json.dumps(man2).encode()
buf2 = io.BytesIO()
with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
    for name, blob in [("manifest.json", mb2), ("manifest.sig", b"")] + sorted(UNSIGNED.items()):
        ti = tarfile.TarInfo(name)
        ti.size = len(blob)
        tf.addfile(ti, io.BytesIO(blob))
try:
    upgrade.save_package(CONN, buf2.getvalue(), "unsigned.tar.gz")
    check("默认拒绝未签名包", False)
except upgrade.UpgradeError as e:
    check("默认拒绝未签名包", "签名" in str(e), str(e))
upgrade.save_settings(CONN, {"allow_unsigned": True})
ok = upgrade.save_package(CONN, buf2.getvalue(), "unsigned.tar.gz")
check("明确允许后可安装未签名包", ok["manifest"]["version"] == "1.12.2", ok)
upgrade.save_settings(CONN, {"allow_unsigned": False})

st = upgrade.status(CONN)
check("升级状态列出当前版本与备份", st["current"] == mdb.VERSION and isinstance(st["backups"], list), st)
check("在线升级默认关闭", upgrade.online_check(CONN)["enabled"] is False, upgrade.online_check(CONN))

# ---------------------------------------------------------------- 支持包
CONN.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",
             ("alerts", json.dumps({"email": {"smtp_pass": "TOPSECRET"}, "token": "abc123"})))
CONN.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", ("plain_note", "keepme"))
CONN.commit()
name, blob = diag.bundle(CONN, "测试问题描述", "admin")
zf = zipfile.ZipFile(io.BytesIO(blob))
names = set(zf.namelist())
check("支持包含 README / meta / 日志 / 设置", {"README.txt", "meta.json", "errors.txt", "config/settings.json",
                                              "db/schema.txt", "db/counts.json"} <= names, sorted(names))
settings = json.loads(zf.read("config/settings.json").decode("utf-8"))
check("支持包不泄露密码与令牌", "TOPSECRET" not in json.dumps(settings) and '"token": "***"' in json.dumps(settings),
      settings.get("alerts"))
check("支持包保留非敏感设置", settings.get("plain_note") == "keepme", settings.get("plain_note"))
check("支持包不带数据库正文", "users" in json.loads(zf.read("db/counts.json").decode("utf-8")), zf.read("db/counts.json")[:200])
check("支持包文件名可读", name.startswith("monitor-support-") and name.endswith(".zip"), name)
meta = json.loads(zf.read("meta.json").decode("utf-8"))
check("支持包记录版本与运行环境", meta["version"] == mdb.VERSION and meta["install_dir"], meta)

# ---------------------------------------------------------------- 对外 API 管理
cfg = apiadmin.load(CONN)
check("API 默认启用且不限来源", cfg["enabled"] is True and cfg["allow_ips"] == "" and cfg["rate_limit"] == 120, cfg)
row, token = agentapi.create_token(CONN, {"name": "测试", "account": "admin", "scopes": ["read"], "expires_days": 30}, "admin")
ctx = agentapi.authenticate("Bearer " + token, "127.0.0.1")
check("令牌鉴权可用", ctx["account"] == "admin" and ctx["scopes"] == ["read"], ctx)
check("令牌记录调用次数", agentapi.list_tokens(CONN)[0]["calls"] >= 1, agentapi.list_tokens(CONN)[0])

apiadmin.save(CONN, {"enabled": False})
try:
    agentapi.authenticate("Bearer " + token, "127.0.0.1")
    check("总开关关闭后令牌失效", False)
except agentapi.AuthError as e:
    check("总开关关闭后令牌失效", e.code == 403 and "停用" in e.msg, (e.code, e.msg))
apiadmin.save(CONN, {"enabled": True, "allow_ips": "10.0.0.0/8", "rate_limit": 30})
try:
    agentapi.authenticate("Bearer " + token, "127.0.0.1")
    check("全局限速与来源白名单生效", False)
except agentapi.AuthError as e:
    check("全局限速与来源白名单生效", e.code == 403 and "来源 IP" in e.msg, (e.code, e.msg))
ctx = agentapi.authenticate("Bearer " + token, "10.1.2.3")
check("白名单内地址可用", ctx["account"] == "admin", ctx)
apiadmin.save(CONN, {"enabled": True, "allow_ips": "", "rate_limit": 120})

doc = apiadmin.openapi("https://monitor.example.com")
check("OpenAPI 3.1 结构", doc["openapi"].startswith("3.1") and "/api/agent/v1/call" in doc["paths"], list(doc["paths"]))
check("OpenAPI 含 MCP 工具定义", "get_overview" in doc["x-mcp-tools"] and "/mcp" in doc["paths"], doc.get("x-mcp-tools", {}).keys())
cat = apiadmin.catalog()
check("接口目录覆盖 AI / 工单 / 工具", len(cat) == 3 and all(g["items"] for g in cat), [g["group"] for g in cat])
check("每个接口都有说明与示例",
      all(it.get("summary") and it.get("curl") for g in cat for it in g["items"]), cat[0]["items"][0])
ov = apiadmin.overview(CONN)
check("API 概览含令牌与工单令牌", "tokens" in ov and "ticket_token" in ov, list(ov))
agentapi.revoke_token(CONN, row["id"])

# ---------------------------------------------------------------- 可选数据库
u = dbstore.parse_url("postgres://monitor:pw@10.0.0.5:5432/ops")
check("解析 PostgreSQL 地址", u["backend"] == "postgres" and u["port"] == 5432 and u["db"] == "ops", u)
u2 = dbstore.parse_url("mysql://monitor@10.0.0.6/ops")
check("解析 MySQL 地址并取默认端口", u2["backend"] == "mysql" and u2["port"] == 3306, u2)
check("SQLite 默认地址", dbstore.parse_url("")["backend"] == "sqlite", dbstore.parse_url(""))
ddl = "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, data BLOB, val REAL)"
pg = dbstore.translate(ddl, "postgres")
my = dbstore.translate(ddl, "mysql")
check("PostgreSQL 方言转换", "BIGSERIAL PRIMARY KEY" in pg and "BYTEA" in pg and "DOUBLE PRECISION" in pg, pg)
check("MySQL 方言转换", "BIGINT PRIMARY KEY AUTO_INCREMENT" in my and "LONGBLOB" in my and "ENGINE=InnoDB" in my, my)
check("MySQL 索引列不用 TEXT", "VARCHAR(191) PRIMARY KEY" in dbstore.translate(
    "CREATE TABLE u (code TEXT PRIMARY KEY, v TEXT)", "mysql"), dbstore.translate("CREATE TABLE u (code TEXT PRIMARY KEY, v TEXT)", "mysql"))
bpath = dbstore.backup(os.path.join(WORK, "backup.sqlite"))
check("SQLite 在线备份", os.path.isfile(bpath) and sqlite3.connect(bpath).execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 1, bpath)
check("存储状态如实标注运行时为 SQLite", dbstore.status()["runtime"] == "sqlite" and "SQLite" in dbstore.status()["note"], dbstore.status())

# ---------------------------------------------------------------- 回滚与在线升级（第二轮）
try:
    upgrade.rollback(CONN, "admin", "code-20261218120000.tar.gz", db_name="../../etc/passwd")
    check("回滚拒绝非法数据库备份名", False)
except upgrade.UpgradeError as e:
    check("回滚拒绝非法数据库备份名", "数据库备份" in str(e), str(e))
try:
    upgrade.rollback(CONN, "admin", "code-20261218120000.tar.gz", db_name="db-20261218120000.sqlite")
    check("回滚拒绝不存在的备份", False)
except upgrade.UpgradeError as e:
    check("回滚拒绝不存在的备份", "不存在" in str(e), str(e))
check("版本比较", upgrade._ver_tuple("1.12.10") > upgrade._ver_tuple("1.12.9"), upgrade._ver_tuple("1.12.10"))

_cur = [int(x) for x in mdb.VERSION.split(".")]
NEXT = "%d.%d.%d" % (_cur[0], _cur[1], _cur[2] + 1)   # 用于在线下载测试（始终高于当前版本）
FEED_PKG = make_package(NEXT)
FEED = {"version": NEXT, "url": "https://example.com/monitor-%s.tar.gz" % NEXT,
        "sha256": hashlib.sha256(FEED_PKG).hexdigest(), "line": "opspulse", "notes": "在线测试"}
_payload = json.dumps(FEED, ensure_ascii=False, sort_keys=True).encode("utf-8")
_fp = os.path.join(KEYDIR, "feed.json")
with open(_fp, "wb") as f:
    f.write(_payload)
_feed_sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", KEY, _fp])
FEED_JSON = dict(FEED, sig=base64.b64encode(_feed_sig).decode())

_orig_get = upgrade._http_get
def fake_get(url, limit, timeout=20):
    if url.endswith("/latest.json"):
        return json.dumps(FEED_JSON).encode()
    return FEED_PKG
upgrade._http_get = fake_get
upgrade.save_settings(CONN, {"online_enabled": True, "online_url": "https://updates.example.com"})
info = upgrade.online_check(CONN)
check("在线检查发现新版本", info["enabled"] and info["newer"] and info["latest"] == NEXT, info)
out = upgrade.download_online(CONN)
check("在线下载并校验后进入待应用", out["manifest"]["version"] == NEXT and out.get("online"), out)
bad = dict(FEED_JSON, notes="被改动")
upgrade._http_get = lambda url, limit, timeout=20: json.dumps(bad).encode()
try:
    upgrade.online_check(CONN)
    check("在线信息被篡改时拒绝", False)
except upgrade.UpgradeError as e:
    check("在线信息被篡改时拒绝", "签名" in str(e), str(e))
upgrade._http_get = _orig_get
upgrade.save_settings(CONN, {"online_enabled": False, "online_url": ""})

# 指标趋势 CSV
CONN.execute("INSERT INTO snapshots(ts, server_id, ok, data, error) VALUES(?,?,1,?,'')",
             (int(time.time()) - 60, "s1", json.dumps({"cpu_pct": 10.0, "mem_pct": 20.0, "disk_pct": 30.0, "load1": 0.5})))
CONN.commit()
name2, blob2 = diag.bundle(CONN, "带趋势", "admin", with_metrics=True, days=3)
zf2 = zipfile.ZipFile(io.BytesIO(blob2))
csv_text = zf2.read("data/metrics-hourly.csv").decode("utf-8")
check("支持包可选指标趋势 CSV", "server_id,server_name,hour,cpu_pct,mem_pct,disk_pct,load1" in csv_text and ",10.0,20.0,30.0,0.5" in csv_text, csv_text[:200])
check("未勾选时不带指标文件", "data/metrics-hourly.csv" not in zf.namelist(), sorted(zf.namelist())[:6])

doc = dbstore.doctor(ROOT)
check("存储改造清单可量化", doc["sqlite_only_hits"] > 0 and len(doc["patterns"]) == 8 and doc["checklist"], doc["sqlite_only_hits"])

# ---------------------------------------------------------------- 安装脚本参数
help_txt = subprocess.run(["bash", os.path.join(ROOT, "deploy", "install.sh"), "--help"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode("utf-8", "replace")
check("安装脚本提供 --db 选项", "--db TYPE" in help_txt and "--db-url" in help_txt, help_txt[:200])
sh = open(os.path.join(ROOT, "deploy", "install.sh"), encoding="utf-8").read()
check("安装脚本写入 db-target 与运行时 db.json", "db-target" in sh and "configure_db" in sh
      and "db.json" in sh and "MONITOR_DB_URL=" in sh, "configure_db" in sh)

# 2.31：系统设置分组与运维面板必须真正加载接口，不再只剩空标题。
ops_js = open(os.path.join(ROOT, "static", "opsadmin.js"), encoding="utf-8").read()
admin_js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
index_html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
check("系统升级与对外 API 使用正确前端接口对象", "M.Mon.api" not in ops_js and
      all(x in ops_js for x in ("M.api('/api/admin/upgrade/status')", "M.api('/api/admin/api')")))
check("定制服务并入分组系统设置", 'data-sys-pane="customize"' in admin_js and 'id="sysCustom"' in admin_js and
      "M.views.custom.enter" in admin_js and 'data-route="custom"' not in index_html)

CONN.close()
shutil.rmtree(WORK, ignore_errors=True)
print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
