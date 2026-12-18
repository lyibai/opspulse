#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1.12 平台存储：数据库连接测试、备份与 SQLite → PostgreSQL / MySQL 迁移工具。

现状（必须如实说明）
  本版本的运行时仍然使用 SQLite（monitor.db）：平台内部有数百处 SQLite 方言的 SQL、PRAGMA 和
  “INSERT OR REPLACE”等写法，全部改写成 PostgreSQL / MySQL 方言并完成回归验证是一个独立阶段。
  本次提供的是“部署时可以选择数据库”的完整配套：
    * deploy/install.sh --db postgres|mysql 记录目标数据库、校验连通性、创建库与表结构；
    * 本工具可以把现有 SQLite 数据迁移到 PostgreSQL / MySQL 并校验行数；
    * 运行时切换在下一阶段完成，切换前系统继续以 SQLite 为准（不会静默切走，也不会假装已切换）。

驱动
  PostgreSQL：pg8000（纯 Python，推荐）或 psycopg2
  MySQL：PyMySQL（纯 Python，推荐）或 mysqlclient（MySQLdb）
  两者都是可选的；没装驱动时本工具给出明确提示，不影响平台本身运行。

命令行
  python3 dbstore.py status
  python3 dbstore.py test --url postgres://user:pass@127.0.0.1:5432/monitor
  python3 dbstore.py migrate --url mysql://user:pass@127.0.0.1:3306/monitor [--only table1,table2]
  python3 dbstore.py backup --out /root/monitor-backup.sqlite
"""
import argparse
import os
import re
import sqlite3
import sys
import time
from urllib.parse import unquote, urlsplit

import monitor_db as mdb

BACKENDS = ("sqlite", "postgres", "mysql")
LABEL = {"sqlite": "SQLite（默认，单文件）", "postgres": "PostgreSQL 13+", "mysql": "MySQL 8 / MariaDB 10.6+"}
PREFIX = {"postgres": ("postgres://", "postgresql://"), "mysql": ("mysql://", "mariadb://")}
BATCH = 500


class DBError(Exception):
    pass


# ------------------------------------------------------------------ 连接
def parse_url(url):
    """sqlite:///path 或 postgres://user:pass@host:port/db。空值表示默认 SQLite。"""
    url = str(url or "").strip()
    if not url or url.startswith("sqlite:"):
        path = url[len("sqlite://"):] if url.startswith("sqlite://") else (url[len("sqlite:"):] if url.startswith("sqlite:") else "")
        return {"backend": "sqlite", "path": os.path.abspath(path or mdb.DB_PATH)}
    for be, prefixes in PREFIX.items():
        for p in prefixes:
            if url.startswith(p):
                u = urlsplit(url)
                if not u.hostname:
                    raise DBError("数据库地址缺少主机名")
                return {"backend": be, "host": u.hostname, "port": u.port or (5432 if be == "postgres" else 3306),
                        "user": unquote(u.username or ""),
                        "password": unquote(u.password or "") or os.environ.get("MONITOR_DB_PASSWORD", ""),
                        "db": (u.path or "/").lstrip("/") or "monitor"}
    raise DBError("不支持的数据库地址：%s（支持 sqlite / postgres / mysql）" % url[:40])


def connect_target(cfg):
    be = cfg["backend"]
    if be == "sqlite":
        c = sqlite3.connect(cfg["path"], timeout=20)
        c.row_factory = sqlite3.Row
        return c
    if be == "postgres":
        try:
            import pg8000.dbapi as drv                       # 纯 Python
            return drv.connect(user=cfg["user"], password=cfg["password"], host=cfg["host"],
                               port=cfg["port"], database=cfg["db"])
        except ImportError:
            try:
                import psycopg2
                return psycopg2.connect(host=cfg["host"], port=cfg["port"], user=cfg["user"],
                                        password=cfg["password"], dbname=cfg["db"])
            except ImportError:
                raise DBError("缺少 PostgreSQL 驱动：请 pip3 install pg8000（纯 Python，无需编译）")
    if be == "mysql":
        try:
            import pymysql
            return pymysql.connect(host=cfg["host"], port=cfg["port"], user=cfg["user"],
                                   password=cfg["password"], database=cfg["db"], charset="utf8mb4")
        except ImportError:
            try:
                import MySQLdb
                return MySQLdb.connect(host=cfg["host"], port=cfg["port"], user=cfg["user"],
                                       passwd=cfg["password"], db=cfg["db"], charset="utf8mb4")
            except ImportError:
                raise DBError("缺少 MySQL 驱动：请 pip3 install PyMySQL（纯 Python，无需编译）")
    raise DBError("不支持的数据库类型")


def driver_available(backend):
    if backend == "sqlite":
        return True, "内置"
    if backend == "postgres":
        for m in ("pg8000", "psycopg2"):
            try:
                __import__(m)
                return True, m
            except ImportError:
                continue
        return False, "未安装（pip3 install pg8000）"
    for m in ("pymysql", "MySQLdb"):
        try:
            __import__(m)
            return True, m
        except ImportError:
            continue
    return False, "未安装（pip3 install PyMySQL）"


def test(url):
    """测试连接并返回概要。"""
    cfg = parse_url(url)
    ok, drv = driver_available(cfg["backend"])
    out = {"backend": cfg["backend"], "label": LABEL.get(cfg["backend"], cfg["backend"]), "driver": drv,
           "ok": False, "message": ""}
    if not ok:
        out["message"] = "驱动不可用：%s" % drv
        return out
    if cfg["backend"] == "sqlite":
        p = cfg["path"]
        out["ok"] = True
        out["message"] = "SQLite 文件：%s（%s）" % (p, "存在" if os.path.isfile(p) else "将在首次启动时创建")
        return out
    try:
        conn = connect_target(cfg)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        cur.close()
        conn.close()
        out["ok"] = True
        out["message"] = "连接成功：%s:%d/%s" % (cfg["host"], cfg["port"], cfg["db"])
    except DBError as e:
        out["message"] = str(e)
    except Exception as e:
        out["message"] = "连接失败：%s" % str(e)[:300]
    return out


# ------------------------------------------------------------------ SQL 方言
def _split_cols(body):
    """按顶层逗号切分列定义（不切括号里的逗号）。"""
    out, depth, cur = [], 0, ""
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def translate(sql, backend):
    s = re.sub(r"\s+", " ", str(sql or "")).strip()
    if not s:
        return ""
    if backend == "postgres":
        s = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGSERIAL PRIMARY KEY", s, flags=re.I)
        s = re.sub(r"\bAUTOINCREMENT\b", "", s, flags=re.I)
        s = re.sub(r"\bBLOB\b", "BYTEA", s, flags=re.I)
        s = re.sub(r"\bREAL\b", "DOUBLE PRECISION", s, flags=re.I)
        s = re.sub(r"\bDATETIME\b", "TIMESTAMP", s, flags=re.I)
        return s
    # mysql / mariadb
    s = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGINT PRIMARY KEY AUTO_INCREMENT", s, flags=re.I)
    s = re.sub(r"\bAUTOINCREMENT\b", "", s, flags=re.I)
    s = re.sub(r"\bBLOB\b", "LONGBLOB", s, flags=re.I)
    s = re.sub(r"\bREAL\b", "DOUBLE", s, flags=re.I)
    s = re.sub(r"\bDATETIME\b", "DATETIME", s, flags=re.I)
    s = re.sub(r"\bCREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\b", "CREATE INDEX", s, flags=re.I)
    s = re.sub(r"\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", "CREATE TABLE IF NOT EXISTS", s, flags=re.I)
    if s.upper().startswith("CREATE TABLE"):
        m = re.match(r"(CREATE TABLE\s+)(\S+)\s*\((.*)\)$", s, re.S | re.I)
        if m:
            cols = []
            for col in _split_cols(m.group(3)):
                if re.match(r"^(PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT|KEY)\b", col, re.I):
                    cols.append(col)
                    continue
                # 索引列不能用 TEXT / LONGTEXT
                if re.search(r"\bTEXT\b", col, re.I) and re.search(r"\bPRIMARY\s+KEY\b", col, re.I):
                    col = re.sub(r"\bTEXT\b", "VARCHAR(191)", col, flags=re.I)
                cols.append(col)
            s = "%s%s (%s)" % (m.group(1), m.group(2), ", ".join(cols))
        s = re.sub(r"\bTEXT\s+PRIMARY\s+KEY\b", "VARCHAR(191) PRIMARY KEY", s, flags=re.I)
        s += " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
    return s


def _ph(sql, backend):
    return sql if backend == "sqlite" else sql.replace("?", "%s")


def sqlite_schema(conn):
    tables, indexes = [], []
    for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        if r["sql"]:
            tables.append((r["name"], r["sql"]))
    for r in conn.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL "
                          "AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        indexes.append((r["name"], r["tbl_name"], r["sql"]))
    return tables, indexes


# ------------------------------------------------------------------ 迁移
def migrate(url, only=None, drop=False, log=print):
    cfg = parse_url(url)
    if cfg["backend"] == "sqlite":
        raise DBError("目标库已经是 SQLite，无需迁移")
    ok, drv = driver_available(cfg["backend"])
    if not ok:
        raise DBError("驱动不可用：%s" % drv)
    src = sqlite3.connect(mdb.DB_PATH, timeout=20)
    src.row_factory = sqlite3.Row
    dst = connect_target(cfg)
    cur = dst.cursor()
    report = {"backend": cfg["backend"], "tables": [], "ok": True}
    try:
        tables, indexes = sqlite_schema(src)
        want = set(x.strip() for x in (only or "").split(",") if x.strip())
        for name, sql in tables:
            if want and name not in want:
                continue
            if drop:
                cur.execute("DROP TABLE IF EXISTS `%s`" % name if cfg["backend"] == "mysql" else
                            'DROP TABLE IF EXISTS "%s"' % name)
            try:
                cur.execute(translate(sql, cfg["backend"]))
            except Exception as e:
                report["ok"] = False
                report["tables"].append({"table": name, "state": "schema_failed", "error": str(e)[:300],
                                         "sql": translate(sql, cfg["backend"])[:800]})
                log("× %s 建表失败：%s" % (name, str(e)[:200]))
                continue
            cols = [r[1] for r in src.execute("PRAGMA table_info(%s)" % name)]
            collist = ", ".join(('`%s`' if cfg["backend"] == "mysql" else '"%s"') % c for c in cols)
            ph = ", ".join(["%s"] * len(cols)) if cfg["backend"] != "sqlite" else ", ".join(["?"] * len(cols))
            ins = "INSERT INTO %s (%s) VALUES (%s)" % (
                ("`%s`" % name) if cfg["backend"] == "mysql" else '"%s"' % name, collist, ph)
            n = 0
            rows = src.execute("SELECT %s FROM %s" % (", ".join('"%s"' % c for c in cols), name))
            buf = []
            for r in rows:
                buf.append(tuple(r[c] for c in cols))
                if len(buf) >= BATCH:
                    cur.executemany(ins, buf)
                    n += len(buf)
                    buf = []
            if buf:
                cur.executemany(ins, buf)
                n += len(buf)
            dst.commit()
            try:
                cur.execute("SELECT COUNT(*) FROM %s" % (("`%s`" % name) if cfg["backend"] == "mysql" else '"%s"' % name))
                got = cur.fetchone()[0]
            except Exception:
                got = -1
            good = got == n
            if not good:
                report["ok"] = False
            report["tables"].append({"table": name, "rows": n, "copied": got, "ok": good,
                                     "state": "ok" if good else "count_mismatch"})
            log("%s %s：%d 行%s" % ("√" if good else "×", name, n, "" if good else "（目标库 %s 行）" % got))
        for name, tname, sql in indexes:
            if want and tname not in want:
                continue
            try:
                cur.execute(translate(sql, cfg["backend"]))
                dst.commit()
            except Exception as e:
                if "already exists" not in str(e).lower() and "Duplicate" not in str(e):
                    log("! 索引 %s 未创建：%s" % (name, str(e)[:160]))
        report["finished"] = int(time.time())
        return report
    finally:
        src.close()
        try:
            cur.close()
            dst.close()
        except Exception:
            pass


# ------------------------------------------------------------------ 备份
def backup(out):
    """SQLite 在线备份（WAL 下也一致）。"""
    out = os.path.abspath(out)
    d = os.path.dirname(out)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    src = sqlite3.connect(mdb.DB_PATH, timeout=20)
    dst = sqlite3.connect(out)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(out, 0o600)
    return out


def doctor(base=None):
    """扫描代码里 SQLite 专有写法，给“运行时切换外部库”的改造量一个可量化的清单。"""
    base = base or mdb.BASE_DIR
    pats = [
        ("PRAGMA（表结构 / 设置）", re.compile(r"\bPRAGMA\b")),
        ("INSERT OR REPLACE / IGNORE", re.compile(r"INSERT\s+OR\s+(REPLACE|IGNORE)", re.I)),
        ("sqlite_master", re.compile(r"sqlite_master")),
        ("AUTOINCREMENT", re.compile(r"AUTOINCREMENT", re.I)),
        ("日期函数 julianday / strftime", re.compile(r"\b(julianday|strftime)\s*\(", re.I)),
        ("GROUP_CONCAT", re.compile(r"GROUP_CONCAT", re.I)),
        ("lastrowid", re.compile(r"lastrowid")),
        ("问号占位符 ?", re.compile(r"\?")),
    ]
    files = []
    for name in sorted(os.listdir(base)):
        if name.endswith(".py") and not name.startswith("."):
            files.append(os.path.join(base, name))
    for d in ("agent", "clouds", "integrations"):
        p = os.path.join(base, d)
        if os.path.isdir(p):
            for n in sorted(os.listdir(p)):
                if n.endswith(".py"):
                    files.append(os.path.join(p, n))
    stats = {name: {"count": 0, "files": {}} for name, _ in pats}
    scanned = 0
    for p in files:
        try:
            if os.path.getsize(p) > 2 * 1024 * 1024:
                continue
            with open(p, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        scanned += 1
        for name, rx in pats:
            n = len(rx.findall(text))
            if n:
                stats[name]["count"] += n
                stats[name]["files"][os.path.relpath(p, base)] = n
    out = {"scanned_files": scanned, "patterns": [], "runtime_backend": "sqlite"}
    heavy = 0
    for name, _ in pats:
        files_sorted = sorted(stats[name]["files"].items(), key=lambda x: -x[1])[:5]
        out["patterns"].append({"pattern": name, "count": stats[name]["count"],
                                "top_files": [{"file": f, "count": c} for f, c in files_sorted]})
        if name != "问号占位符 ?":
            heavy += stats[name]["count"]
    out["sqlite_only_hits"] = heavy
    out["verdict"] = ("SQLite 专有写法共 %d 处，运行时切换外部库需要先做方言层并全量回归；"
                      "当前版本只提供安装参数、连接校验、建表、迁移与备份。" % heavy)
    out["checklist"] = [
        "把 monitor_db.connect() 改为按 MONITOR_DB_URL 选择驱动（当前只读 MONITOR_DB）",
        "在 dbstore.translate() 里补齐 PRAGMA / INSERT OR REPLACE / 日期函数的替代写法",
        "逐模块替换问号占位符与 sqlite3.Row 的用法，保持 row[\"col\"] 访问方式",
        "对告警、工单、审计、报表各做一轮回归，再灰度切换",
    ]
    return out


def status():
    out = {"runtime": "sqlite", "db_path": mdb.DB_PATH,
           "db_size": os.path.getsize(mdb.DB_PATH) if os.path.isfile(mdb.DB_PATH) else 0,
           "target": os.environ.get("MONITOR_DB_TARGET") or "",
           "drivers": {b: driver_available(b) for b in BACKENDS}}
    out["note"] = ("运行时使用 SQLite。部署时可用 deploy/install.sh --db postgres|mysql 配置外部库并迁移数据；"
                   "运行时切换在下一阶段完成，切换前以 SQLite 为准。")
    return out


def main():
    ap = argparse.ArgumentParser(description="平台存储工具：连接测试 / 迁移 / 备份")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("status")
    p = sub.add_parser("test")
    p.add_argument("--url", required=True)
    p = sub.add_parser("migrate")
    p.add_argument("--url", required=True)
    p.add_argument("--only", default="")
    p.add_argument("--drop", action="store_true", help="先删除目标库同名表（危险）")
    p = sub.add_parser("backup")
    p.add_argument("--out", required=True)
    p = sub.add_parser("doctor")
    args = ap.parse_args()
    try:
        if args.cmd == "test":
            r = test(args.url)
            print(("✔ " if r["ok"] else "✘ ") + r["message"])
            return 0 if r["ok"] else 1
        if args.cmd == "migrate":
            r = migrate(args.url, args.only, args.drop)
            print("迁移%s：%d 张表" % ("完成" if r["ok"] else "有失败项", len(r["tables"])))
            return 0 if r["ok"] else 1
        if args.cmd == "backup":
            print("已备份到 %s" % backup(args.out))
            return 0
        if args.cmd == "doctor":
            import json
            print(json.dumps(doctor(), ensure_ascii=False, indent=2))
            return 0
        import json
        print(json.dumps(status(), ensure_ascii=False, indent=2))
        return 0
    except DBError as e:
        print("✘ %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
