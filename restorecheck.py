# -*- coding: utf-8 -*-
"""备份恢复预检与隔离恢复演练（v2.38.0）。

要回答的问题不是"有没有备份文件"，而是"这份备份拿出来到底能不能恢复"。两件事：

1. 预检 `precheck()`：只读检查备份文件本身（SQLite 头、integrity_check、必备表与列）、
   vault.key 是否配套（拿备份里的密文实际解一遍）、磁盘空间是否够、当前后端是否需要注意。
   任何一项必需检查失败都会明确写出缺什么，调用方不得静默继续。
2. 演练 `drill()`：预检通过后，把备份复制到 `backups/drills/<id>/`（0700），配上 vault.key（0600），
   在**副本**上再跑一遍完整性与解密验证，统计对象数并与现网对比，最后把报告写成 `report.json` 供归档下载。
   生产数据库与生产 vault.key 全程不被修改：副本在独立目录，子进程用独立环境变量运行。

备份来源与升级流程一致：`backups/db-<时间戳>.sqlite`（SQLite 在线备份；外部库导出成 SQLite 快照）。
报告里只有计数与结论，没有任何解密后的明文。
"""
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time

import monitor_db as mdb

CODE_DIR = os.path.dirname(os.path.abspath(__file__))       # 代码目录（子进程从这里 import vault）
BACKUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.sqlite$")
REPORT_RE = re.compile(r"^drill-[0-9]{14}(-[a-z0-9]{4})?$")
REQUIRED_TABLES = {
    "servers": ("id", "name", "conn_type", "host", "snmp"),
    "users": ("username", "pw_hash", "role"),
    "meta": ("k", "v"),
}
COUNT_TABLES = ("servers", "users", "sites", "snapshots", "groups", "templates")
SEAL_RE = re.compile(r"enc1:[A-Za-z0-9_\-=]{10,}")
KEEP_COPIES = 2                      # 2.52.1：只保留最近 2 次演练的数据库副本（报告全部保留），避免多次演练占满磁盘
_DRILL_LOCK = threading.Lock()       # 同一时间只跑一次演练

# 在子进程里跑：独立的 MONITOR_DB / MONITOR_VAULT_KEY，绝不影响本进程的 vault 缓存与生产连接。
# refuse_create 保证"缺 vault.key"会报错而不是在备份旁边生成一把新钥匙。
PROBE = r'''
import json, os, re, sqlite3, sys
base, db = json.loads(sys.argv[1]), json.loads(sys.argv[2])
sys.path.insert(0, base)
out = {"integrity": "", "counts": {}, "sealed": 0, "unsealed": 0, "errors": [], "tables": {}}
try:
    uri = "file:" + db.replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10)
except Exception as e:
    print("@@RESTORE@@" + json.dumps({"fatal": "无法打开数据库：%s" % e}))
    sys.exit(0)
try:
    out["integrity"] = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
    names = set(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"))
    for t in ("servers", "users", "meta", "groups", "sites", "snapshots", "templates"):
        if t in names:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % t)]
            out["tables"][t] = cols
            try:
                out["counts"][t] = conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
            except sqlite3.DatabaseError:
                pass
    samples = []
    pat = re.compile(r"enc1:[A-Za-z0-9_\-=]{10,}")
    for sql in ("SELECT snmp FROM servers WHERE snmp LIKE '%enc1:%' LIMIT 20",
                "SELECT v FROM meta WHERE v LIKE '%enc1:%' LIMIT 20"):
        try:
            for (text,) in conn.execute(sql):
                samples += pat.findall(text or "")[:5]
        except sqlite3.DatabaseError:
            pass
    samples = samples[:20]
    out["sealed"] = len(samples)
    if samples:
        import vault
        vault.refuse_create("恢复预检：缺少 vault.key，且不允许在演练时生成新密钥")
        for s in samples:
            try:
                vault.unseal(s)
                out["unsealed"] += 1
            except Exception as e:
                if len(out["errors"]) < 2:
                    out["errors"].append(str(e)[:120])
except sqlite3.DatabaseError as e:
    out["fatal"] = "数据库读取失败：%s" % e
finally:
    conn.close()
print("@@RESTORE@@" + json.dumps(out))
'''


class RestoreError(Exception):
    pass


def backups_dir():
    d = os.path.join(mdb.BASE_DIR, "backups")
    if not os.path.isdir(d):
        os.makedirs(d)
    return d


def drills_dir():
    d = os.path.join(backups_dir(), "drills")
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o700)
    return d


def _resolve(name):
    """备份文件名 → 绝对路径。只允许 backups 目录下的 .sqlite 文件，拒绝路径穿越。"""
    name = str(name or "").strip()
    if not BACKUP_RE.match(name):
        raise RestoreError("备份文件名不正确（应选择 backups 目录下的 .sqlite 文件）")
    path = os.path.realpath(os.path.join(backups_dir(), name))
    if not path.startswith(os.path.realpath(backups_dir()) + os.sep) or not os.path.isfile(path):
        raise RestoreError("备份文件不存在：%s" % name)
    return path


def list_backups():
    out = []
    d = backups_dir()
    for name in sorted(os.listdir(d), reverse=True):
        if not BACKUP_RE.match(name):
            continue
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.append({"name": name, "bytes": st.st_size, "mtime": int(st.st_mtime)})
    return out[:50]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _probe(db_path, key_hex=None, timeout=90):
    """在子进程里打开（只读）数据库并验证密文。返回解析后的字典。"""
    env = dict(os.environ)
    env["MONITOR_DB"] = db_path
    env.pop("MONITOR_DB_URL", None)
    if key_hex:
        env["MONITOR_VAULT_KEY"] = key_hex
    else:
        env.pop("MONITOR_VAULT_KEY", None)
    p = subprocess.Popen([sys.executable, "-c", PROBE, json.dumps(CODE_DIR), json.dumps(db_path)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=drills_dir())
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        raise RestoreError("恢复校验超时（数据库可能过大或已损坏）")
    text = out.decode("utf-8", "replace")
    if "@@RESTORE@@" not in text:
        raise RestoreError("恢复校验失败：%s" % (err.decode("utf-8", "replace") or text)[-300:])
    return json.loads(text.split("@@RESTORE@@", 1)[1].splitlines()[0])


def _key_hex(provided):
    """页面粘贴的 vault.key 优先；否则用服务器上的 vault.key / MONITOR_VAULT_KEY。返回 (hex, 来源说明)。"""
    text = str(provided or "").strip()
    if text:
        if not re.match(r"^[0-9a-fA-F]{64}$", text):
            raise RestoreError("vault.key 格式不正确：应是 64 个十六进制字符")
        return text.lower(), "页面提供的 vault.key"
    env = os.environ.get("MONITOR_VAULT_KEY", "").strip()
    if env:
        return env.lower(), "环境变量 MONITOR_VAULT_KEY"
    import vault
    p = vault.key_path()
    if os.path.isfile(p):
        with open(p) as f:
            raw = f.read().strip()
        if re.match(r"^[0-9a-fA-F]{64}$", raw):
            return raw.lower(), "服务器上的 vault.key"
        raise RestoreError("服务器上的 vault.key 已损坏（不是 64 个十六进制字符）")
    return "", ""


def has_server_key():
    """服务器上是否有可用的 vault.key（用于页面提示"缺钥匙时先粘贴"）。"""
    if os.environ.get("MONITOR_VAULT_KEY", "").strip():
        return True
    import vault
    return os.path.isfile(vault.key_path())


def precheck(name, key=None):
    """只读预检。返回报告字典；blocking=True 表示有必需项失败，不能继续演练。"""
    path = _resolve(name)
    size = os.path.getsize(path)
    report = {"backup": os.path.basename(path), "backup_bytes": size, "ts": int(time.time()),
              "current_version": mdb.VERSION, "checks": [], "blocking": False, "ok": False}

    def add(key_, label, ok, detail, required=True):
        report["checks"].append({"key": key_, "name": label, "ok": bool(ok), "required": required, "detail": detail})
        if required and not ok:
            report["blocking"] = True

    with open(path, "rb") as f:
        head = f.read(16)
    add("sqlite", "备份是 SQLite 数据库", head == b"SQLite format 3\x00",
        "文件头正确" if head == b"SQLite format 3\x00" else "文件头不是 SQLite（可能上传错了文件，或备份已损坏）")

    key_hex, key_from = _key_hex(key)
    probe = {}
    if head == b"SQLite format 3\x00":
        probe = _probe(path, key_hex or None)
    if probe.get("fatal"):
        add("integrity", "数据库完整性", False, probe["fatal"])
    else:
        integ = probe.get("integrity") or "未执行"
        add("integrity", "数据库完整性（PRAGMA integrity_check）", integ == "ok", integ)
        tables = probe.get("tables") or {}
        missing = []
        for t, cols in REQUIRED_TABLES.items():
            if t not in tables:
                missing.append("缺表 %s" % t)
            else:
                lack = [c for c in cols if c not in tables[t]]
                if lack:
                    missing.append("%s 缺列 %s" % (t, ",".join(lack)))
        add("schema", "表结构与当前版本兼容", not missing,
            "必备表与列齐全（备份不记录版本号，按结构判断）" if not missing else "；".join(missing))
        sealed, unsealed = probe.get("sealed", 0), probe.get("unsealed", 0)
        if not sealed:
            add("vault", "vault.key 配套", True, "备份里没有加密字段，恢复后无需解密", required=False)
        elif not key_hex:
            add("vault", "vault.key 配套", False,
                "备份里有 %d 处加密字段，但服务器上没有 vault.key；请提供备份时同一把 vault.key，"
                "否则恢复后团体字、密码、密钥全部无法解密" % sealed)
        else:
            ok = unsealed == sealed
            add("vault", "vault.key 配套（实际解密验证）", ok,
                ("%s：%d/%d 处密文可解密" % (key_from, unsealed, sealed)) if ok else
                ("%s 只能解开 %d/%d 处密文：这把钥匙与备份不配套%s" %
                 (key_from, unsealed, sealed, "（%s）" % "；".join(probe.get("errors") or []) if probe.get("errors") else "")))
    report["counts"] = probe.get("counts") or {}

    need = size * 2 + 16 * 1024 * 1024
    try:
        free = shutil.disk_usage(drills_dir()).free
        add("space", "磁盘空间", free >= need,
            "可用 %s，演练约需 %s（备份副本 + 校验临时文件）" % (_mb(free), _mb(need)))
    except OSError as e:
        add("space", "磁盘空间", False, "无法读取磁盘空间：%s" % e)
    add("backend", "当前数据库后端", True,
        "当前使用外部数据库：这份 SQLite 快照恢复后需用 dbstore.py migrate 导回外部库"
        if mdb.db_backend() != "sqlite" else "当前使用 SQLite，可直接替换数据库文件恢复", required=False)
    report["ok"] = not report["blocking"]
    return report


def _mb(n):
    return "%.1f MB" % (n / 1048576.0) if n < 1073741824 else "%.2f GB" % (n / 1073741824.0)


def _live_counts():
    conn = mdb.connect()
    out = {}
    try:
        for t in ("servers", "users", "sites"):
            try:
                out[t] = conn.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]
            except sqlite3.DatabaseError:
                pass
    finally:
        conn.close()
    return out


def drill(name, key=None, by=""):
    """隔离目录里的真实恢复演练。预检有阻塞项时直接返回报告，不做任何恢复动作。"""
    if not _DRILL_LOCK.acquire(False):
        raise RestoreError("已有一次恢复演练在进行，请稍后再试")
    try:
        return _drill(name, key, by)
    finally:
        _DRILL_LOCK.release()


def _drill(name, key, by):
    report = precheck(name, key)
    rid = time.strftime("drill-%Y%m%d%H%M%S") + "-" + hashlib.sha256(os.urandom(8)).hexdigest()[:4]
    report.update({"id": rid, "by": by, "kind": "restore-drill"})
    if report["blocking"]:
        report["notes"] = ["预检未通过，未执行恢复；请先解决上面标记为失败的必需项"]
        _save_report(rid, report)
        return report
    started = time.time()
    workdir = os.path.join(drills_dir(), rid)
    os.makedirs(workdir, mode=0o700)
    src = _resolve(name)
    dst = os.path.join(workdir, "restored.sqlite")
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)
    key_hex, key_from = _key_hex(key)
    if key_hex:
        kpath = os.path.join(workdir, "vault.key")
        with open(kpath, "w") as f:
            f.write(key_hex)
        os.chmod(kpath, 0o600)
    report["workdir"] = os.path.join("backups", "drills", rid)
    report["key_source"] = key_from or "未提供"
    try:
        # 在副本上再验证一次：这次用的是恢复产物自己的 vault.key 文件，证明"库 + 钥匙"放在一起就能用
        probe = _probe(dst)
        report["restored"] = {"integrity": probe.get("integrity"), "counts": probe.get("counts"),
                              "sealed": probe.get("sealed"), "unsealed": probe.get("unsealed"),
                              "fatal": probe.get("fatal", "")}
        bad = probe.get("fatal") or probe.get("integrity") != "ok" or \
            (probe.get("sealed", 0) > 0 and probe.get("unsealed") != probe.get("sealed"))
        report["ok"] = not bad
        if bad:
            report["blocking"] = True
            report["notes"] = ["副本校验失败：%s" % (probe.get("fatal") or "完整性或解密验证未通过")]
        else:
            live = _live_counts()
            report["live_counts"] = live
            notes = ["恢复副本位于服务器 %s（权限 0700），保留最近 %d 次演练的副本；校验用的 vault.key 副本已删除；"
                     "生产数据库与 vault.key 未被修改" % (report["workdir"], KEEP_COPIES)]
            cur = (probe.get("counts") or {}).get("servers", 0)
            if live.get("servers") is not None and cur != live["servers"]:
                notes.append("备份中有 %d 个监控对象，现网有 %d 个：恢复后对象数量会回到备份时点" % (cur, live["servers"]))
            if probe.get("sealed"):
                notes.append("加密字段 %d 处全部可解密（%s）" % (probe["sealed"], key_from))
            report["notes"] = notes
    except RestoreError as e:
        report["ok"] = False
        report["blocking"] = True
        report["notes"] = [str(e)]
    finally:
        # 2.52.1：vault.key 只用于当次校验，校验完立即删除副本目录里的钥匙，不在磁盘上多留一份
        try:
            os.remove(os.path.join(workdir, "vault.key"))
        except OSError:
            pass
    report["duration_ms"] = int((time.time() - started) * 1000)
    report["backup_sha256"] = _sha256(src)
    _save_report(rid, report)
    prune()
    return report


def prune(keep=KEEP_COPIES):
    """2.52.1：较早演练只留 report.json；删除其数据库副本和旧版本留下的 vault.key 副本。"""
    d = drills_dir()
    ids = sorted((x for x in os.listdir(d) if REPORT_RE.match(x)), reverse=True)
    removed = 0
    for i, rid in enumerate(ids):
        for fn in (["vault.key"] if i < keep else ["vault.key", "restored.sqlite", "restored.sqlite-wal",
                                                    "restored.sqlite-shm", "restored.sqlite-journal"]):
            try:
                os.remove(os.path.join(d, rid, fn))
                removed += 1
            except OSError:
                pass
    return removed


def _save_report(rid, report):
    path = os.path.join(drills_dir(), rid, "report.json")
    if not os.path.isdir(os.path.dirname(path)):
        os.makedirs(os.path.dirname(path), mode=0o700)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    os.rename(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def list_reports():
    out = []
    d = drills_dir()
    for rid in sorted(os.listdir(d), reverse=True):
        if not REPORT_RE.match(rid):
            continue
        try:
            with open(os.path.join(d, rid, "report.json"), encoding="utf-8") as f:
                r = json.load(f)
        except (OSError, ValueError):
            continue
        out.append({"id": rid, "ts": r.get("ts"), "backup": r.get("backup"), "ok": r.get("ok"),
                    "by": r.get("by") or "", "duration_ms": r.get("duration_ms")})
    return out[:30]


def get_report(rid):
    if not REPORT_RE.match(str(rid or "")):
        raise RestoreError("演练编号不正确")
    path = os.path.realpath(os.path.join(drills_dir(), rid, "report.json"))
    if not path.startswith(os.path.realpath(drills_dir()) + os.sep) or not os.path.isfile(path):
        raise RestoreError("演练报告不存在")
    with open(path, encoding="utf-8") as f:
        return json.load(f)
