#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.38 恢复预检与隔离恢复演练：完整性 / 表结构 / vault.key 配套 / 磁盘空间、
缺钥匙与错钥匙、真实隔离恢复、报告归档、生产库不被修改、HTTP 权限与路径安全。
Run: python3 -W ignore tests/v238_restore_test.py
"""
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v238_restore_")
DB = os.path.join(WORK, "monitor.db")
KEY = "38" * 32
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": KEY})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
mdb.BASE_DIR = WORK                       # 数据目录重定向到沙盒；restorecheck 的代码目录仍是仓库
import restorecheck as rc  # noqa: E402
import webapp  # noqa: E402

R = []
SNMP = {"version": "3", "v3_user": "monitor", "auth_proto": "sha", "auth_key": "authpass123",
        "priv_proto": "aes", "priv_key": "privpass123", "vendor": "cisco", "probe": ""}


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", ("admin", mdb.hash_password("Passw0rd!x"), "admin", int(time.time())))
        sn = mdb.clean_snmp(SNMP, None)
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,note,notify,snmp) "
                     "VALUES('sw1','核心交换机','snmp','10.0.0.2',161,'',1,10,'',1,?)", (sn,))
        conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,sort) "
                     "VALUES('官网','https://example.test/',1,1,21,7,'ok',10)")
        conn.commit()
    finally:
        conn.close()


def make_backup(name="db-20261219120000.sqlite"):
    src = sqlite3.connect(DB)
    dst_path = os.path.join(rc.backups_dir(), name)
    dst = sqlite3.connect(dst_path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    return name


def filehash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request(method, path, payload, headers)
            r = conn.getresponse()
            raw, hdrs = r.read(), {k.lower(): v for k, v in r.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return r.status, raw, hdrs
        finally:
            conn.close()


def t_precheck(name):
    r = rc.precheck(name)
    by = {c["key"]: c for c in r["checks"]}
    check("正常备份预检通过", r["ok"] and not r["blocking"], r["checks"])
    check("完整性检查通过", by["integrity"]["ok"] and by["integrity"]["detail"] == "ok", by["integrity"])
    check("表结构检查通过", by["schema"]["ok"], by["schema"])
    check("vault.key 实际解密验证通过", by["vault"]["ok"] and "可解密" in by["vault"]["detail"], by["vault"])
    check("备份里有加密字段", "1/" in by["vault"]["detail"] or "处密文" in by["vault"]["detail"], by["vault"])
    check("统计备份对象数", (r.get("counts") or {}).get("servers") == 2 and r["counts"].get("users") == 1,
          r.get("counts"))          # 本机（init_db 预置）+ sw1
    check("磁盘空间检查通过", by["space"]["ok"], by["space"])
    check("后端提示为 SQLite", by["backend"]["ok"] and "SQLite" in by["backend"]["detail"], by["backend"])

    r2 = rc.precheck(name, KEY)
    check("显式提供正确 vault.key 也通过", r2["ok"], r2["checks"])

    bad = rc.precheck(name, "00" * 32)
    vb = {c["key"]: c for c in bad["checks"]}["vault"]
    check("错误的 vault.key 被识别", bad["blocking"] and not vb["ok"] and "不配套" in vb["detail"], vb)

    saved = os.environ.pop("MONITOR_VAULT_KEY")
    try:
        miss = rc.precheck(name)
        mb = {c["key"]: c for c in miss["checks"]}["vault"]
        check("缺少 vault.key 明确说明且阻止继续", miss["blocking"] and not mb["ok"] and "vault.key" in mb["detail"], mb)
        check("缺钥匙时不错误生成新密钥", not os.path.isfile(os.path.join(rc.backups_dir(), "vault.key")))
        dr = rc.drill(name)
        check("预检失败时演练不继续", dr["blocking"] and not dr["ok"], dr.get("notes"))
        wd = os.path.join(rc.drills_dir(), dr["id"])
        check("预检失败时不产生恢复副本", not os.path.isfile(os.path.join(wd, "restored.sqlite")))
        check("失败也有可归档报告", os.path.isfile(os.path.join(wd, "report.json")))
    finally:
        os.environ["MONITOR_VAULT_KEY"] = saved

    orig_du = rc.shutil.disk_usage
    rc.shutil.disk_usage = lambda p: type("U", (), {"free": 1024, "total": 1, "used": 0})()
    try:
        low = rc.precheck(name)
        sb = {c["key"]: c for c in low["checks"]}["space"]
        check("磁盘空间不足被识别", low["blocking"] and not sb["ok"], sb)
    finally:
        rc.shutil.disk_usage = orig_du


def t_bad_files():
    with open(os.path.join(rc.backups_dir(), "notdb.sqlite"), "w") as f:
        f.write("this is not a sqlite database")
    r = rc.precheck("notdb.sqlite")
    check("非 SQLite 文件被拒绝", r["blocking"] and any(c["key"] == "sqlite" and not c["ok"] for c in r["checks"]), r["checks"])

    empty = os.path.join(rc.backups_dir(), "empty.sqlite")
    conn = sqlite3.connect(empty)
    conn.execute("CREATE TABLE t(x)")
    conn.close()
    r = rc.precheck("empty.sqlite")
    sb = {c["key"]: c for c in r["checks"]}["schema"]
    check("缺表被识别", r["blocking"] and not sb["ok"] and "servers" in sb["detail"], sb)

    truncated = os.path.join(rc.backups_dir(), "trunc.sqlite")
    with open(os.path.join(rc.backups_dir(), "db-20261219120000.sqlite"), "rb") as f:
        blob = f.read()
    with open(truncated, "wb") as f:
        f.write(blob[:max(2048, len(blob) // 2)])
    try:
        r = rc.precheck("trunc.sqlite")
        check("截断的备份无法通过预检", r["blocking"], r["checks"])
    except rc.RestoreError as e:
        check("截断的备份无法通过预检", True)

    for bad in ("../monitor.sqlite", "../../etc/passwd", "db-x.txt", "", "a/b.sqlite"):
        try:
            rc.precheck(bad)
            check("非法备份名被拒绝：%s" % (bad or "空"), False, "没有报错")
        except rc.RestoreError:
            check("非法备份名被拒绝：%s" % (bad or "空"), True)


def t_drill(name):
    before = filehash(DB)
    r = rc.drill(name, by="tester")
    check("演练成功", r["ok"] and not r["blocking"], r.get("notes"))
    check("演练编号规范", re.match(r"^drill-\d{14}-[a-z0-9]{4}$", r.get("id") or ""), r.get("id"))
    check("副本完整性通过", (r.get("restored") or {}).get("integrity") == "ok", r.get("restored"))
    check("副本密文全部可解", r["restored"]["sealed"] == r["restored"]["unsealed"] and r["restored"]["sealed"] > 0,
          r.get("restored"))
    wd = os.path.join(rc.drills_dir(), r["id"])
    check("恢复副本已生成，校验用的 vault.key 副本已删除（2.52.1）", os.path.isfile(os.path.join(wd, "restored.sqlite"))
          and not os.path.exists(os.path.join(wd, "vault.key")))
    check("恢复产物权限收紧", oct(os.stat(os.path.join(wd, "restored.sqlite")).st_mode & 0o777) == "0o600"
          and oct(os.stat(wd).st_mode & 0o777) == "0o700")
    conn = sqlite3.connect(os.path.join(wd, "restored.sqlite"))
    try:
        n = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
        snmp = conn.execute("SELECT snmp FROM servers WHERE id='sw1'").fetchone()[0]
    finally:
        conn.close()
    check("副本里能读到监控对象", n == 2 and "enc1:" in snmp, n)
    check("生产数据库未被修改", filehash(DB) == before)
    check("现网对比已记录", (r.get("live_counts") or {}).get("servers") == 2, r.get("live_counts"))
    check("报告含 SHA-256 与耗时", len(r.get("backup_sha256") or "") == 64 and r.get("duration_ms") is not None)
    path = os.path.join(wd, "report.json")
    text = open(path, encoding="utf-8").read()
    check("报告已归档", os.path.isfile(path) and json.loads(text)["id"] == r["id"])
    check("报告不含密钥明文", "authpass123" not in text and "privpass123" not in text and KEY not in text)
    back = rc.get_report(r["id"])
    check("报告可按编号读回", back["backup"] == name and back["ok"])
    check("历史列表包含本次演练", any(x["id"] == r["id"] and x["ok"] for x in rc.list_reports()))
    for bad in ("../x", "drill-1", ""):
        try:
            rc.get_report(bad)
            check("非法报告编号被拒绝：%s" % (bad or "空"), False, "没有报错")
        except rc.RestoreError:
            check("非法报告编号被拒绝：%s" % (bad or "空"), True)


def t_http(name):
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        anon, admin, viewer = Client(port), Client(port), Client(port)
        st, _, _ = anon.req("GET", "/api/admin/restore")
        check("匿名访问被拒绝", st in (401, 403), st)
        admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        conn = mdb.connect()
        try:
            conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                         "VALUES('viewer',?, 'viewer',1,1,'',?,1)", (mdb.hash_password("Passw0rd!x"), int(time.time())))
            conn.commit()
        finally:
            conn.close()
        viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})
        st, _, _ = viewer.req("GET", "/api/admin/restore")
        check("只读账号被拒绝", st == 403, st)
        st, raw, _ = admin.req("GET", "/api/admin/restore")
        body = json.loads(raw.decode("utf-8"))
        check("管理员获取备份与演练列表", st == 200 and any(b["name"] == name for b in body["backups"])
              and body["has_vault_key"], (st, raw[:150]))
        st, raw, _ = admin.req("POST", "/api/admin/restore/precheck", {"backup": name})
        body = json.loads(raw.decode("utf-8"))
        check("HTTP 预检通过", st == 200 and body["report"]["ok"], (st, raw[:200]))
        st, raw, _ = admin.req("POST", "/api/admin/restore/drill", {"backup": name, "vault_key": KEY})
        body = json.loads(raw.decode("utf-8"))
        rid = (body.get("report") or {}).get("id")
        check("HTTP 演练成功", st == 200 and body["report"]["ok"] and rid, (st, raw[:200]))
        st, raw, hdrs = admin.req("GET", "/api/admin/restore/report/%s?download=1" % rid)
        check("报告可下载", st == 200 and "attachment" in hdrs.get("content-disposition", "")
              and json.loads(raw.decode("utf-8"))["id"] == rid, (st, hdrs.get("content-disposition")))
        st, raw, _ = admin.req("POST", "/api/admin/restore/precheck", {"backup": "../x.sqlite"})
        check("HTTP 拒绝路径穿越", st == 400, st)
        st, _, _ = admin.req("GET", "/api/admin/restore/report/drill-1")
        check("非法报告编号返回 404", st == 404, st)
        st, raw, _ = admin.req("POST", "/api/admin/restore/precheck", {"backup": name, "vault_key": "bad"})
        check("非法 vault.key 格式返回 400", st == 400, st)
        conn = mdb.connect()
        try:
            rows = [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'restore_%'")]
        finally:
            conn.close()
        check("预检与演练写入操作日志", "restore_precheck" in rows and "restore_drill" in rows, rows)
    finally:
        server.shutdown()
        server.server_close()


def t_static():
    js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    tsv = open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
    check("恢复演练视图已注册", "M.views.restore" in js and 'data-route="restore"' in html and "restore:{title:" in app)
    check("页面不暗示会修改生产库", "不修改生产数据库" in js)
    check("英文词条包含恢复演练标签",
          all(x in tsv for x in ("恢复演练 =>", "恢复预检 =>", "执行恢复演练 =>", "历史演练 =>")), "i18n/en.tsv")


def main():
    seed()
    name = make_backup()
    t_precheck(name)
    t_bad_files()
    t_drill(name)
    t_http(name)
    t_static()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
