#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.28 平台存储：数据库连接测试、备份与 SQLite → PostgreSQL / MySQL 迁移工具。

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
import json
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


class DBError(sqlite3.Error):
    """数据库错误。继承 sqlite3.Error：平台里有几处 `except sqlite3.Error` 的兼容分支（如表还没建），
    外部库模式抛出的错误同样应该被它们接住。"""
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
    # export_sqlite 生成的快照会带 SQLite 双引号标识符；MySQL 默认不把双引号当标识符。
    s = re.sub(r'"([A-Za-z_][A-Za-z0-9_]*)"', r"\1", s)
    s = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGINT PRIMARY KEY AUTO_INCREMENT", s, flags=re.I)
    s = re.sub(r"\bAUTOINCREMENT\b", "", s, flags=re.I)
    s = re.sub(r"\bBLOB\b", "LONGBLOB", s, flags=re.I)
    s = re.sub(r"\bREAL\b", "DOUBLE", s, flags=re.I)
    s = re.sub(r"\bDATETIME\b", "DATETIME", s, flags=re.I)
    s = re.sub(r"\bCREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\b", r"CREATE \1INDEX", s, flags=re.I)
    s = re.sub(r"\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", "CREATE TABLE IF NOT EXISTS", s, flags=re.I)
    # TEXT / BLOB 列上不能直接写 DEFAULT 'x'（MySQL 8 与 MariaDB 都支持表达式默认值）
    s = re.sub(r"(\b(?:TEXT|MEDIUMTEXT|LONGTEXT|TINYTEXT|BLOB|LONGBLOB|MEDIUMBLOB)\b[^,()]*?)"
               r"\bDEFAULT\s+(?!\()('(?:[^']|'')*'|\d+)", r"\1DEFAULT (\2)", s, flags=re.I)
    if s.upper().startswith("CREATE TABLE"):
        m = re.match(r"(CREATE TABLE\s+(?:IF NOT EXISTS\s+)?)(\S+)\s*\((.*)\)(\s+ENGINE=\S+)?$", s, re.S | re.I)
        if m:
            cols = _split_cols(m.group(3))
            # 表级 PRIMARY KEY / UNIQUE 里的列在 MySQL 里不能是 TEXT，改用 VARCHAR(191)
            short = set()
            for col in cols:
                mm = re.match(r"^(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]*)\)", col, re.I)
                if mm:
                    short |= {c.strip().strip('`"[] ').lower() for c in mm.group(1).split(",") if c.strip()}
            out = []
            for col in cols:
                if re.match(r"^(PRIMARY\s+KEY|UNIQUE|FOREIGN\s+KEY|CHECK|CONSTRAINT|INDEX|KEY\s*\()", col, re.I):
                    out.append(col)
                    continue
                nm = re.match(r"\s*[`\"]?([A-Za-z_][A-Za-z0-9_]*)[`\"]?", col)
                name = nm.group(1).lower() if nm else ""
                if (name in short or re.search(r"\bPRIMARY\s+KEY\b", col, re.I)
                        or re.search(r"\bUNIQUE\b", col, re.I)) and re.search(r"\bTEXT\b", col, re.I):
                    col = re.sub(r"\bTEXT\b", "VARCHAR(191)", col, flags=re.I)
                out.append(col)
            s = "%s%s (%s)" % (m.group(1), m.group(2), ", ".join(out))
        s = re.sub(r"\bTEXT\s+PRIMARY\s+KEY\b", "VARCHAR(191) PRIMARY KEY", s, flags=re.I)
        s = s.rstrip() + " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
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


# ------------------------------------------------------------------ 运行时外部库（2.30）
# 各模块继续按 SQLite 的习惯写 SQL（? 占位符、row["col"]、lastrowid、PRAGMA table_info、
# INSERT OR REPLACE / IGNORE、instr / group_concat / IFNULL / 两参数 MAX），由这一层翻译成
# PostgreSQL / MySQL 方言；monitor_db.connect() 按 MONITOR_DB_URL 或 /etc/opspulse/db.json 选择。
RUNTIME_CONF = os.path.join(os.environ.get("MONITOR_ETC") or "/etc/opspulse", "db.json")
_LIT = re.compile(r"'(?:[^']|'')*'")
# 平台里被当作列名 / 表名、但它本身是 SQL 保留字的几个（都写成小写；SQL 关键字在平台里都是大写）
_RESERVED = ("key", "groups", "read", "release", "rank", "condition", "window", "system", "empty", "optional",
             "lateral", "user", "end", "interval", "change", "usage")


_CONF_CACHE = {"key": None, "url": ""}
_BE_CACHE = {}


def runtime_url():
    """运行时数据库地址：MONITOR_DB_URL 优先，其次 /etc/opspulse/db.json；空字符串表示 SQLite。"""
    url = str(os.environ.get("MONITOR_DB_URL") or "").strip()
    if url:
        return url
    try:
        st = os.stat(RUNTIME_CONF)
        key = (st.st_mtime, st.st_size)
    except OSError:
        return ""
    if _CONF_CACHE["key"] != key:
        try:
            with open(RUNTIME_CONF) as f:
                val = str((json.load(f) or {}).get("url") or "").strip()
        except (OSError, ValueError):
            val = ""
        _CONF_CACHE.update(key=key, url=val)
    return _CONF_CACHE["url"]


def runtime_backend():
    url = runtime_url()
    if not url:
        return "sqlite"
    if url not in _BE_CACHE:
        try:
            _BE_CACHE[url] = parse_url(url)["backend"]
        except DBError:
            _BE_CACHE[url] = "sqlite"
    return _BE_CACHE[url]


def _sync_env(url):
    """把 MONITOR_DB_URL 同步到服务的环境文件（存在时），避免环境变量把 db.json 覆盖回去。"""
    p = os.path.join(os.environ.get("MONITOR_ETC") or "/etc/opspulse", "monitor.env")
    if not os.path.isfile(p):
        return
    try:
        with open(p) as f:
            lines = [l.rstrip("\n") for l in f]
        lines = [l for l in lines if not l.startswith("MONITOR_DB_URL=")]
        if url:
            lines.append("MONITOR_DB_URL=%s" % url)
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except OSError:
        pass


def save_runtime(url):
    """保存运行时数据库地址（600，同时更新 monitor.env）。url 为空 = 回到 SQLite。返回实际写入的路径。"""
    url = str(url or "").strip()
    if not url:
        try:
            os.remove(RUNTIME_CONF)
        except OSError:
            pass
        _CONF_CACHE.update(key=None, url="")
        _sync_env("")
        return ""
    cfg = parse_url(url)
    if cfg["backend"] == "sqlite":
        raise DBError("切回 SQLite 请传空地址")
    d = os.path.dirname(RUNTIME_CONF)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    tmp = RUNTIME_CONF + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"url": url, "backend": cfg["backend"], "saved_at": int(time.time())}, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, RUNTIME_CONF)
    _CONF_CACHE.update(key=None, url=url)
    _sync_env(url)
    return RUNTIME_CONF


def mask_url(url):
    """把地址里的密码换成 ***，用于页面与日志。"""
    url = str(url or "")
    try:
        u = urlsplit(url)
        if u.password:
            return url.replace(u.password, "***", 1)
    except ValueError:
        pass
    return url


def _lit_map(sql, fn):
    """只把引号外的代码段交给 fn，字符串原样保留。"""
    out, last = [], 0
    for m in _LIT.finditer(sql):
        out.append(fn(sql[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(fn(sql[last:]))
    return "".join(out)


def _bind(sql, has_params):
    """? -> %s；有参数时字符串里的 % 要转义成 %%（pg8000 / PyMySQL 都用 % 占位）。"""
    out, last = [], 0
    for m in _LIT.finditer(sql):
        out.append(sql[last:m.start()].replace("?", "%s"))
        lit = m.group(0)
        out.append(lit.replace("%", "%%") if has_params else lit)
        last = m.end()
    out.append(sql[last:].replace("?", "%s"))
    return "".join(out)


def _scalar_minmax(seg, name, repl):
    """SQLite 的两参数标量 MAX(a,b) / MIN(a,b) -> GREATEST / LEAST；聚合 MAX(col) 不动。"""
    low, out, i, key = seg.lower(), [], 0, name.lower() + "("
    while True:
        j = low.find(key, i)
        if j < 0:
            out.append(seg[i:])
            break
        if j > 0 and (seg[j - 1].isalnum() or seg[j - 1] == "_"):
            out.append(seg[i:j + len(key)])
            i = j + len(key)
            continue
        depth, k, comma = 1, j + len(key), -1
        while k < len(seg):
            ch = seg[k]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1 and comma < 0:
                comma = k
            k += 1
        if comma < 0 or k >= len(seg):
            out.append(seg[i:j + len(key)])
            i = j + len(key)
            continue
        out.append(seg[i:j])
        out.append(repl)
        i = j + len(name)
    return "".join(out)


def _group_concat(seg):
    """GROUP_CONCAT(x) -> string_agg(x, ',')；GROUP_CONCAT(x, sep) -> string_agg(x, sep)。"""
    low, out, i, key = seg.lower(), [], 0, "group_concat("
    while True:
        j = low.find(key, i)
        if j < 0:
            out.append(seg[i:])
            break
        depth, k, comma = 1, j + len(key), -1
        while k < len(seg):
            ch = seg[k]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1 and comma < 0:
                comma = k
            k += 1
        out.append(seg[i:j])
        out.append("string_agg(")
        body = seg[j + len(key):k]
        out.append(body if comma >= 0 else (body.rstrip() + ", ','"))
        if k < len(seg):
            out.append(")")
        i = k + 1 if k < len(seg) else k
    return "".join(out)


def _date_funcs(sql, backend):
    now = "CAST(EXTRACT(EPOCH FROM NOW()) AS BIGINT)" if backend == "postgres" else "UNIX_TIMESTAMP()"
    sql = re.sub(r"strftime\s*\(\s*'%s'\s*,\s*'now'\s*\)", now, sql, flags=re.I)
    sql = re.sub(r"datetime\s*\(\s*'now'\s*\)", "NOW()", sql, flags=re.I)
    sql = re.sub(r"date\s*\(\s*'now'\s*\)", "CURRENT_DATE", sql, flags=re.I)
    return sql


class Row(object):
    """sqlite3.Row 的最小替身：r[0]、r["col"]、dict(r)、len(r)、迭代。"""
    __slots__ = ("_k", "_v")

    def __init__(self, keys, values):
        self._k = tuple(keys)
        self._v = tuple(values)

    def keys(self):
        return list(self._k)

    def __getitem__(self, k):
        if isinstance(k, int):
            return self._v[k]
        try:
            return self._v[self._k.index(k)]
        except ValueError:
            raise KeyError(k)

    def __len__(self):
        return len(self._v)

    def __iter__(self):
        return iter(self._v)

    def __contains__(self, k):
        return k in self._k

    def __repr__(self):
        return "Row(%r)" % dict(zip(self._k, self._v))


def _ident(c):
    return '"%s"' % str(c).strip().strip('"`[] ')


class _Cursor(object):
    def __init__(self, conn):
        self._conn = conn
        self._raw = None
        self._rows = None
        self._pos = 0
        self._desc = None
        self.lastrowid = None
        self.rowcount = -1

    # -- 内部
    def _sp(self, action):
        """PostgreSQL 每条语句一个 SAVEPOINT：语句失败时只回滚它自己，不影响同一事务里前面的写入
        （SQLite 的语义；否则一次被上层 catch 的失败会连带丢掉未提交的数据）。"""
        cur = self._conn._raw.cursor()
        try:
            cur.execute("SAVEPOINT opspulse_stmt" if action == "begin" else
                        ("RELEASE SAVEPOINT opspulse_stmt" if action == "release"
                         else "ROLLBACK TO SAVEPOINT opspulse_stmt"))
        finally:
            cur.close()

    def _local(self, rows):
        self._rows = list(rows)
        self._pos = 0
        self._raw = None
        self.lastrowid = None
        self.rowcount = len(self._rows)
        self._desc = ([(k, None, None, None, None, None, None) for k in self._rows[0].keys()]
                      if self._rows else None)
        return self

    @property
    def description(self):
        return self._raw.description if self._raw is not None else self._desc

    # -- dbapi
    def execute(self, sql, params=None):
        params = tuple(params or ())
        sql = str(sql or "")
        low = " ".join(sql.split()).lower()
        if low.startswith("pragma "):
            return self._local(self._conn._pragma(low, params))
        if "sqlite_master" in low:
            return self._local(self._conn._master(sql, params))
        plan = self._conn._prepare(sql, params)
        use_sp = self._conn.backend == "postgres"
        if use_sp:
            try:
                self._sp("begin")
            except Exception:
                use_sp = False
        cur = self._conn._raw.cursor()
        try:
            if params:
                cur.execute(plan["sql"], list(params))
            else:
                cur.execute(plan["sql"])
        except Exception as e:
            if self._conn.backend == "mysql" and _mysql_ignorable(e):
                return self._local([])
            if use_sp:
                try:
                    self._sp("rollback")
                except Exception:
                    pass
            elif self._conn.backend == "postgres":
                try:
                    self._conn._raw.rollback()
                except Exception:
                    pass
            raise DBError("%s（%s）" % (str(e)[:300], plan["sql"][:200]))
        if use_sp:
            try:
                self._sp("release")
            except Exception:
                pass
        self._raw = cur
        self._rows = None
        self._pos = 0
        self._desc = cur.description
        self.rowcount = cur.rowcount
        self.lastrowid = None
        if plan.get("returning"):
            row = cur.fetchone()
            self.lastrowid = row[0] if row else None
        elif self._conn.backend == "mysql":
            self.lastrowid = getattr(cur, "lastrowid", None)
        return self

    def executemany(self, sql, seq):
        seq = [tuple(x) for x in seq]
        if not seq:
            return self._local([])
        plan = self._conn._prepare(str(sql), seq[0], want_returning=False)
        use_sp = self._conn.backend == "postgres"
        if use_sp:
            try:
                self._sp("begin")
            except Exception:
                use_sp = False
        cur = self._conn._raw.cursor()
        try:
            cur.executemany(plan["sql"], seq)
        except Exception as e:
            if self._conn.backend == "mysql" and _mysql_ignorable(e):
                return self._local([])
            if use_sp:
                try:
                    self._sp("rollback")
                except Exception:
                    pass
            elif self._conn.backend == "postgres":
                try:
                    self._conn._raw.rollback()
                except Exception:
                    pass
            raise DBError("%s（%s）" % (str(e)[:300], plan["sql"][:200]))
        if use_sp:
            try:
                self._sp("release")
            except Exception:
                pass
        self._raw = cur
        self._rows = None
        self._desc = cur.description
        self.rowcount = cur.rowcount
        self.lastrowid = getattr(cur, "lastrowid", None)
        return self

    def fetchone(self):
        if self._rows is not None:
            if self._pos >= len(self._rows):
                return None
            r = self._rows[self._pos]
            self._pos += 1
            return r
        row = self._raw.fetchone()
        if row is None:
            return None
        return Row([d[0] for d in (self._raw.description or [])], row)

    def fetchall(self):
        if self._rows is not None:
            rows, self._pos = self._rows[self._pos:], len(self._rows)
            return rows
        keys = [d[0] for d in (self._raw.description or [])]
        return [Row(keys, r) for r in (self._raw.fetchall() or [])]

    def fetchmany(self, n=1):
        out = []
        for _ in range(n):
            r = self.fetchone()
            if r is None:
                break
            out.append(r)
        return out

    def __iter__(self):
        while True:
            r = self.fetchone()
            if r is None:
                return
            yield r

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if self._raw is not None:
            try:
                self._raw.close()
            except Exception:
                pass
        self._raw = None


def _mysql_ignorable(e):
    """MySQL：索引 / 表已存在这类幂等 DDL 的错误可以直接忽略。"""
    code = e.args[0] if getattr(e, "args", None) else None
    return code in (1050, 1061, 1091, 1826)


class _Conn(object):
    """外部库连接：对外表现得像 sqlite3.Connection。"""

    def __init__(self, raw, backend, cfg):
        self._raw = raw
        self.backend = backend
        self.cfg = cfg
        self.row_factory = None
        self.is_external = True
        self._pk_cache = {}
        self._col_cache = {}

    # -- dbapi
    def cursor(self):
        return _Cursor(self)

    def execute(self, sql, params=None):
        return self.cursor().execute(sql, params)

    def executemany(self, sql, seq):
        return self.cursor().executemany(sql, seq)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        try:
            self._raw.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.commit() if exc_type is None else self.rollback()
        return False

    # -- 元数据
    def _raw_rows(self, sql, params=()):
        cur = self._raw.cursor()
        try:
            if params:
                cur.execute(sql, list(params))
            else:
                cur.execute(sql)
        except Exception as e:
            raise DBError(str(e)[:300])
        return (cur.fetchall() or []), cur.description

    def _pk_cols(self, table):
        t = str(table).strip('"`[] ')
        if t in self._pk_cache:
            return self._pk_cache[t]
        if self.backend == "postgres":
            rows, _ = self._raw_rows(
                "SELECT kcu.column_name FROM information_schema.table_constraints tc "
                "JOIN information_schema.key_column_usage kcu ON tc.constraint_name=kcu.constraint_name "
                "AND tc.table_schema=kcu.table_schema "
                "WHERE tc.constraint_type='PRIMARY KEY' AND tc.table_schema=current_schema() "
                "AND tc.table_name=%s ORDER BY kcu.ordinal_position", (t,))
        else:
            rows, _ = self._raw_rows(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() "
                "AND table_name=%s AND column_key='PRI' ORDER BY ordinal_position", (t,))
        pk = [str(r[0]) for r in rows]
        self._pk_cache[t] = pk
        return pk

    def _columns(self, table):
        t = str(table).strip('"`[] ')
        if t in self._col_cache:
            return self._col_cache[t]
        if self.backend == "postgres":
            rows, _ = self._raw_rows(
                "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_schema=current_schema() AND table_name=%s ORDER BY ordinal_position", (t,))
        else:
            rows, _ = self._raw_rows(
                "SELECT column_name, column_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_schema=DATABASE() AND table_name=%s ORDER BY ordinal_position", (t,))
        pk = [p.lower() for p in self._pk_cols(t)]
        out = []
        for i, r in enumerate(rows):
            name, typ = str(r[0]), str(r[1])
            out.append((i, name, typ, 0 if str(r[2]).upper() == "YES" else 1, r[3],
                        1 if name.lower() in pk else 0))
        self._col_cache[t] = out
        return out

    def _col_types(self, table):
        return {str(r[1]).lower(): str(r[2]).lower() for r in self._columns(table)}

    def _pk_is_int(self, table, col):
        t = self._col_types(table).get(str(col).lower(), "")
        return "int" in t and "interval" not in t and "point" not in t

    def _auto_inc_cols(self, table):
        """自增列，用于把外部库快照导出成仍可恢复自增行为的 SQLite 表。"""
        t = str(table).strip('"`[] ')
        if self.backend == "postgres":
            rows, _ = self._raw_rows("SELECT column_name FROM information_schema.columns "
                                     "WHERE table_schema=current_schema() AND table_name=%s "
                                     "AND column_default LIKE 'nextval%%'", (t,))
        else:
            rows, _ = self._raw_rows("SELECT column_name FROM information_schema.columns "
                                     "WHERE table_schema=DATABASE() AND table_name=%s "
                                     "AND extra LIKE '%%auto_increment%%'", (t,))
        return set(str(r[0]).lower() for r in rows)

    def _sqlite_indexes(self, table):
        """(索引名, 是否 UNIQUE, 列名列表)。只导出普通列索引，表达式 / 部分索引另行处理。"""
        t = str(table).strip('"`[] ')
        out = []
        if self.backend == "postgres":
            rows, _ = self._raw_rows("SELECT indexname, indexdef FROM pg_indexes "
                                     "WHERE schemaname=current_schema() AND tablename=%s ORDER BY indexname", (t,))
            for name, ddl in rows:
                name, ddl = str(name), str(ddl or "")
                if name.lower().endswith("_pkey"):
                    continue
                m = re.search(r"\(([^()]*)\)\s*$", ddl)
                if not m or " WHERE " in ddl.upper():
                    continue
                cols = []
                for part in m.group(1).split(","):
                    c = part.strip().split()[0].strip('"') if part.strip() else ""
                    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c):
                        cols = []
                        break
                    cols.append(c)
                if cols:
                    out.append((name, ddl.upper().startswith("CREATE UNIQUE"), cols))
        else:
            rows, _ = self._raw_rows("SELECT index_name, non_unique, seq_in_index, column_name "
                                     "FROM information_schema.statistics WHERE table_schema=DATABASE() "
                                     "AND table_name=%s ORDER BY index_name, seq_in_index", (t,))
            grouped = {}
            for name, non_unique, seq, col in rows:
                if str(name).upper() == "PRIMARY" or col is None:
                    continue
                key = str(name)
                grouped.setdefault(key, {"unique": not int(non_unique), "cols": []})["cols"].append(str(col))
            for name in sorted(grouped):
                item = grouped[name]
                if item["cols"]:
                    out.append((name, item["unique"], item["cols"]))
        return out

    # -- PRAGMA / sqlite_master
    def _pragma(self, low, params):
        m = re.match(r"pragma\s+([a-z_]+)\s*(?:\(\s*([^)]*)\s*\)|=\s*(\S+))?", low)
        if not m:
            return []
        name = m.group(1)
        arg = (m.group(2) or m.group(3) or "").strip().strip("'\"")
        if name == "table_info" and arg:
            return [Row(("cid", "name", "type", "notnull", "dflt_value", "pk"), r) for r in self._columns(arg)]
        if name == "journal_mode":
            return [Row(("journal_mode",), ("wal",))]
        if name == "page_size":
            return [Row(("page_size",), (8192,))]
        if name in ("page_count", "freelist_count", "auto_vacuum", "user_version", "busy_timeout",
                    "wal_autocheckpoint", "foreign_keys"):
            return [Row((name,), (0,))]
        return []

    def _tables(self):
        if self.backend == "postgres":
            rows, _ = self._raw_rows("SELECT table_name FROM information_schema.tables "
                                     "WHERE table_schema=current_schema() AND table_type='BASE TABLE' "
                                     "ORDER BY table_name")
        else:
            rows, _ = self._raw_rows("SELECT table_name FROM information_schema.tables "
                                     "WHERE table_schema=DATABASE() AND table_type='BASE TABLE' "
                                     "ORDER BY table_name")
        return [str(r[0]) for r in rows]

    def _indexes(self):
        if self.backend == "postgres":
            rows, _ = self._raw_rows("SELECT indexname, tablename, indexdef FROM pg_indexes "
                                     "WHERE schemaname=current_schema() ORDER BY indexname")
        else:
            rows, _ = self._raw_rows("SELECT index_name, table_name, '' FROM information_schema.statistics "
                                     "WHERE table_schema=DATABASE() GROUP BY index_name, table_name "
                                     "ORDER BY index_name")
        return [(str(r[0]), str(r[1]), str(r[2] or "")) for r in rows]

    def _master(self, sql, params):
        low = " ".join(sql.lower().split())
        flat = low.replace(" ", "")
        if "typein('table','index')" in flat or "typein('index','table')" in flat:
            want = ("table", "index")
        elif "type='table'" in flat:
            want = ("table",)
        elif "type='index'" in flat:
            want = ("index",)
        else:
            want = ("table", "index")
        rows = []
        if "table" in want:
            rows += [("table", t, t, "") for t in self._tables()]
        if "index" in want:
            rows += [("index", n, tbl, ddl) for n, tbl, ddl in self._indexes()]
        m = re.search(r"\bname\s*=\s*'([^']*)'", sql)
        if m:
            rows = [r for r in rows if r[1] == m.group(1)]
        elif re.search(r"\bname\s*=\s*\?", sql) and params:
            rows = [r for r in rows if r[1] == str(params[0])]
        if "name not like 'sqlite_%'" in low:
            rows = [r for r in rows if not r[1].startswith("sqlite_")]
        if "order by name" in low:
            rows = sorted(rows, key=lambda r: r[1])
        sel = re.search(r"select\s+(.+?)\s+from\s+sqlite_master", low, re.S)
        cols = [c.strip() for c in sel.group(1).split(",")] if sel else ["name"]
        out = []
        for r in rows:
            vals = []
            for c in cols:
                c = c.split(" as ")[-1].strip() if " as " in c else c
                vals.append({"type": r[0], "name": r[1], "tbl_name": r[2], "sql": r[3]}.get(c, ""))
            out.append(Row(cols, vals))
        return out

    # -- SQL 翻译
    _UPSERT = re.compile(r"^\s*INSERT\s+OR\s+(REPLACE|IGNORE)\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*"
                         r"\(([^)]*)\)\s*VALUES\s*(.+?)\s*$", re.I | re.S)

    def _upsert(self, sql):
        m = self._UPSERT.match(sql)
        if not m:
            return sql
        kind, table, cols, values = m.group(1).upper(), m.group(2), m.group(3), m.group(4)
        names = [c.strip() for c in cols.split(",")]
        pk = self._pk_cols(table)
        pk_low = [p.lower() for p in pk]
        sets = [c for c in names if c.strip().strip('"`[] ').lower() not in pk_low]
        if self.backend == "postgres":
            if kind == "IGNORE" or not pk:
                tail = "ON CONFLICT DO NOTHING"
            elif sets:
                tail = "ON CONFLICT (%s) DO UPDATE SET %s" % (
                    ", ".join(_ident(p) for p in pk),
                    ", ".join("%s=EXCLUDED.%s" % (_ident(c), _ident(c)) for c in sets))
            else:
                tail = "ON CONFLICT DO NOTHING"
            return "INSERT INTO %s (%s) VALUES %s %s" % (table, cols, values, tail)
        if kind == "IGNORE":
            return "INSERT IGNORE INTO %s (%s) VALUES %s" % (table, cols, values)
        if sets:
            tail = "ON DUPLICATE KEY UPDATE " + ", ".join("%s=VALUES(%s)" % (c, c) for c in sets)
        elif pk:
            tail = "ON DUPLICATE KEY UPDATE %s=%s" % (pk[0], pk[0])
        else:
            tail = ""
        return "INSERT INTO %s (%s) VALUES %s %s" % (table, cols, values, tail)

    def _kw(self, seg):
        if self.backend == "postgres":
            seg = re.sub(r"\bIFNULL\s*\(", "COALESCE(", seg, flags=re.I)
            seg = re.sub(r"\binstr\s*\(", "strpos(", seg, flags=re.I)
            seg = _group_concat(seg)
            seg = re.sub(r"\bLIKE\b", "ILIKE", seg)
            seg = _scalar_minmax(seg, "MAX", "GREATEST")
            seg = _scalar_minmax(seg, "MIN", "LEAST")
            seg = re.sub(r"\bCAST\s*\(([^()]*?)\s+AS\s+INTEGER\s*\)", r"CAST(\1 AS BIGINT)", seg, flags=re.I)
            seg = re.sub(r"\bCAST\s*\(([^()]*?)\s+AS\s+REAL\s*\)", r"CAST(\1 AS DOUBLE PRECISION)", seg, flags=re.I)
            quote = '"%s"'
        else:
            seg = re.sub(r"\bCAST\s*\(([^()]*?)\s+AS\s+INTEGER\s*\)", r"CAST(\1 AS SIGNED)", seg, flags=re.I)
            seg = re.sub(r"\bCAST\s*\(([^()]*?)\s+AS\s+TEXT\s*\)", r"CAST(\1 AS CHAR)", seg, flags=re.I)
            seg = _scalar_minmax(seg, "MAX", "GREATEST")
            seg = _scalar_minmax(seg, "MIN", "LEAST")
            quote = "`%s`"
        for w in _RESERVED:
            seg = re.sub(r"(?<![\"'`\w])%s(?![\"'`\w])" % w, quote % w, seg)
        return seg

    def _mysql_index(self, s):
        m = re.match(r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+[^\s(]+\s+ON\s+([^\s(]+)\s*\((.+)\)\s*$", s, re.I | re.S)
        if not m:
            return s
        types = self._col_types(m.group(1))
        cols = []
        for c in _split_cols(m.group(2)):
            nm = re.sub(r"\(.*\)$", "", c).strip().strip("`\"")
            t = types.get(nm.lower(), "")
            cols.append("%s(64)" % c.strip() if "(" not in c and any(k in t for k in ("text", "blob")) else c.strip())
        return s[:m.start(2)] + ", ".join(cols) + ")"

    def _prepare(self, sql, params, want_returning=True):
        s = _date_funcs(str(sql or ""), self.backend)
        s = self._upsert(s)
        if s.lstrip().upper().startswith(("CREATE ", "ALTER ")):
            s = translate(s, self.backend)
            if self.backend == "mysql":
                s = self._mysql_index(s)
        s = _lit_map(s, self._kw)
        s = _bind(s, bool(params))
        ret = False
        if (want_returning and self.backend == "postgres" and re.match(r"^\s*INSERT\s+INTO\b", s, re.I)
                and "RETURNING" not in s.upper()):
            m = re.match(r"^\s*INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", s, re.I)
            if m:
                cols = [c.strip().strip('"`[] ').lower() for c in m.group(2).split(",")]
                pk = self._pk_cols(m.group(1))
                if len(pk) == 1 and pk[0].lower() not in cols and self._pk_is_int(m.group(1), pk[0]):
                    s = s.rstrip() + " RETURNING %s" % _ident(pk[0])
                    ret = True
        return {"sql": s, "returning": ret}


def connect_runtime(url=None):
    """按地址建立外部库连接（返回适配后的连接对象）。url 为空时返回 None。"""
    url = url if url is not None else runtime_url()
    if not url:
        return None
    cfg = parse_url(url)
    if cfg["backend"] == "sqlite":
        return None
    ok, drv = driver_available(cfg["backend"])
    if not ok:
        raise DBError("缺少数据库驱动：%s" % drv)
    raw = connect_target(cfg)
    if cfg["backend"] == "mysql":
        cur = raw.cursor()
        try:
            cur.execute("SET SESSION sql_mode=CONCAT(@@sql_mode,',PIPES_AS_CONCAT')")
        finally:
            cur.close()
    return _Conn(raw, cfg["backend"], cfg)


def db_size(conn=None):
    """当前数据库占用（字节）。"""
    be = runtime_backend()
    if be == "sqlite":
        try:
            return os.path.getsize(mdb.DB_PATH)
        except OSError:
            return 0
    own = conn is None
    conn = conn or mdb.connect()
    try:
        if be == "postgres":
            r = conn.execute("SELECT pg_database_size(current_database())").fetchone()
        else:
            r = conn.execute("SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables "
                             "WHERE table_schema=DATABASE()").fetchone()
        return int((r[0] if r else 0) or 0)
    finally:
        if own:
            conn.close()


def _sqlite_default(value):
    """把常见的 PostgreSQL / MySQL 默认值还原成 SQLite DDL；复杂表达式不猜测。"""
    if value is None:
        return ""
    s = str(value).strip()
    if not s or "nextval" in s.lower():
        return ""
    if s.startswith("(") and s.endswith(")"):
        inner = s[1:-1].strip()
        if re.match(r"^(?:'(?:[^']|'')*'|-?\d+(?:\.\d+)?)$", inner):
            s = inner
    s = re.sub(r"::[A-Za-z_][A-Za-z0-9_ ]*(?:\([^)]*\))?$", "", s).strip()
    if re.match(r"^(?:'(?:[^']|'')*'|-?\d+(?:\.\d+)?)$", s):
        return " DEFAULT " + s
    if s.upper() in ("CURRENT_TIMESTAMP", "NOW()"):
        return " DEFAULT CURRENT_TIMESTAMP"
    return ""


def export_sqlite(out, url=None):
    """把运行时数据库导出成一个 SQLite 文件（外部库升级前的备份；可再用 migrate 导回）。"""
    url = url if url is not None else runtime_url()
    if not url:
        return backup(out)
    out = os.path.abspath(out)
    d = os.path.dirname(out)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    src = connect_runtime(url)
    if os.path.isfile(out):
        os.remove(out)                       # 同名快照必须重建，避免旧表结构或重复数据残留
    dst = sqlite3.connect(out)
    try:
        tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        used_indexes = set()
        for t in tables:
            if t.startswith("sqlite_"):
                continue
            types = src._col_types(t)
            info = list(src.execute("PRAGMA table_info(%s)" % t).fetchall())
            cols = [r[1] for r in info]
            pk = src._pk_cols(t)
            auto = src._auto_inc_cols(t)
            defs = []
            for r in info:
                c, ct = r[1], types.get(r[1].lower(), "")
                if "int" in ct:
                    decl = "INTEGER"
                elif any(k in ct for k in ("real", "double", "numeric", "decimal", "float")):
                    decl = "REAL"
                elif any(k in ct for k in ("blob", "bytea")):
                    decl = "BLOB"
                else:
                    decl = "TEXT"
                single_pk = len(pk) == 1 and c.lower() == pk[0].lower()
                line = '"%s" %s' % (c, decl)
                if single_pk:
                    line += " PRIMARY KEY"
                    if decl == "INTEGER" and c.lower() in auto:
                        line += " AUTOINCREMENT"
                elif r[3]:
                    line += " NOT NULL"
                if not single_pk or c.lower() not in auto:
                    line += _sqlite_default(r[4])
                defs.append(line)
            if len(pk) > 1:
                defs.append("PRIMARY KEY (%s)" % ", ".join('"%s"' % c for c in pk))
            dst.execute('CREATE TABLE IF NOT EXISTS "%s" (%s)' % (t, ", ".join(defs)))
            ph = ", ".join(["?"] * len(cols))
            q = _ident(t) if src.backend == "postgres" else "`%s`" % t
            buf = []
            for r in src.execute("SELECT * FROM %s" % q):
                buf.append(tuple(_plain(v) for v in r))
                if len(buf) >= BATCH:
                    dst.executemany('INSERT INTO "%s" VALUES (%s)' % (t, ph), buf)
                    buf = []
            if buf:
                dst.executemany('INSERT INTO "%s" VALUES (%s)' % (t, ph), buf)
            for name, unique, index_cols in src._sqlite_indexes(t):
                base = name if name not in used_indexes else (t + "_" + name)
                name = base
                n = 2
                while name in used_indexes:
                    name = "%s_%d" % (base, n)
                    n += 1
                used_indexes.add(name)
                dst.execute('CREATE %sINDEX "%s" ON "%s" (%s)' % (
                    "UNIQUE " if unique else "", name, t, ", ".join('"%s"' % c for c in index_cols)))
            dst.commit()
        return out
    finally:
        dst.close()
        src.close()


def _plain(v):
    """外部库的日期 / Decimal 等值转成 SQLite 能存的基本类型。"""
    if v is None or isinstance(v, (str, int, float, bytes)):
        return v
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (bytearray, memoryview)):
        return bytes(v)
    try:
        import decimal
        if isinstance(v, decimal.Decimal):
            return float(v)
    except ImportError:
        pass
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return str(v)


# ------------------------------------------------------------------ 迁移
def migrate(url, only=None, drop=False, log=print, source=None, drop_extra=False):
    """把 SQLite 数据复制到外部库。

    source 可指定备份快照；drop_extra=True 用于回滚恢复：先清空目标库，使恢复结果与快照一致，
    而不是只覆盖快照里已有的同名表。
    """
    cfg = parse_url(url)
    if cfg["backend"] == "sqlite":
        raise DBError("目标库已经是 SQLite，无需迁移")
    ok, drv = driver_available(cfg["backend"])
    if not ok:
        raise DBError("驱动不可用：%s" % drv)
    source_path = os.path.abspath(str(source or mdb.DB_PATH))
    if not os.path.isfile(source_path):
        raise DBError("SQLite 源文件不存在：%s" % source_path)
    src = sqlite3.connect(source_path, timeout=20)
    src.row_factory = sqlite3.Row
    raw = connect_target(cfg)
    dst = _Conn(raw, cfg["backend"], cfg)
    if cfg["backend"] == "mysql":
        mc = raw.cursor()
        try:
            mc.execute("SET SESSION sql_mode=CONCAT(@@sql_mode,',PIPES_AS_CONCAT')")
        finally:
            mc.close()

    def q(name):
        return _ident(name) if cfg["backend"] == "postgres" else "`%s`" % name

    report = {"backend": cfg["backend"], "source": source_path, "tables": [], "ok": True}
    try:
        tables, indexes = sqlite_schema(src)
        want = set(x.strip() for x in (only or "").split(",") if x.strip())
        if drop_extra:
            if want:
                raise DBError("完整恢复不能同时使用 --only")
            for existing in dst._tables():
                dst.execute("DROP TABLE IF EXISTS %s%s" % (q(existing), " CASCADE" if cfg["backend"] == "postgres" else ""))
            dst.commit()
        for name, sql in tables:
            if want and name not in want:
                continue
            if drop and not drop_extra:
                try:
                    dst.execute("DROP TABLE IF EXISTS %s%s" % (q(name), " CASCADE" if cfg["backend"] == "postgres" else ""))
                except Exception:
                    pass
            try:
                dst.execute(sql)                       # 适配层负责方言（自增、TEXT 主键、保留字）
            except Exception as e:
                report["ok"] = False
                report["tables"].append({"table": name, "state": "schema_failed", "error": str(e)[:300],
                                         "sql": translate(sql, cfg["backend"])[:800]})
                log("× %s 建表失败：%s" % (name, str(e)[:200]))
                continue
            cols = [r[1] for r in src.execute("PRAGMA table_info(%s)" % name)]
            ins = "INSERT INTO %s (%s) VALUES (%s)" % (q(name), ", ".join(q(c) for c in cols),
                                                      ", ".join(["?"] * len(cols)))
            n = 0
            rows = src.execute("SELECT %s FROM %s" % (", ".join('"%s"' % c for c in cols), name))
            buf = []
            for r in rows:
                buf.append(tuple(r[c] for c in cols))
                if len(buf) >= BATCH:
                    dst.executemany(ins, buf)
                    n += len(buf)
                    buf = []
            if buf:
                dst.executemany(ins, buf)
                n += len(buf)
            dst.commit()
            if cfg["backend"] == "postgres":        # 显式写入过 id，序列要跟上，否则以后自增会冲突
                try:
                    seq = dst.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() "
                                      "AND table_name=? AND column_default LIKE 'nextval%'", (name,)).fetchall()
                    for r in seq:
                        dst.execute('SELECT setval(pg_get_serial_sequence(?::text, ?::text), '
                                    'GREATEST(COALESCE(MAX(%s), 1), 1)) FROM %s' % (q(r[0]), q(name)),
                                    (name, r[0]))
                    dst.commit()
                except Exception as e:
                    log("! %s 序列修正失败：%s" % (name, str(e)[:160]))
            try:
                got = int(dst.execute("SELECT COUNT(*) FROM %s" % q(name)).fetchone()[0])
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
                dst.execute(sql)
                dst.commit()
            except Exception as e:
                if "already exists" not in str(e).lower() and "Duplicate" not in str(e):
                    log("! 索引 %s 未创建：%s" % (name, str(e)[:160]))
        report["finished"] = int(time.time())
        return report
    finally:
        src.close()
        try:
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
    out = {"scanned_files": scanned, "patterns": [], "runtime_backend": runtime_backend()}
    heavy = 0
    for name, _ in pats:
        files_sorted = sorted(stats[name]["files"].items(), key=lambda x: -x[1])[:5]
        out["patterns"].append({"pattern": name, "count": stats[name]["count"],
                                "top_files": [{"file": f, "count": c} for f, c in files_sorted]})
        if name != "问号占位符 ?":
            heavy += stats[name]["count"]
    out["sqlite_only_hits"] = heavy
    out["verdict"] = ("SQLite 专有写法共 %d 处：2.30 起由 dbstore 的运行时适配层统一翻译"
                      "（? 占位符、row[\"col\"]、lastrowid、PRAGMA table_info、INSERT OR REPLACE / IGNORE、"
                      "instr / group_concat / IFNULL / 两参数 MAX），业务模块不用改写法。" % heavy)
    out["checklist"] = [
        "monitor_db.connect() 已按 MONITOR_DB_URL 或 /etc/opspulse/db.json 选择驱动",
        "方言翻译集中在 dbstore._Conn._prepare / translate（PRAGMA、UPSERT、日期函数、保留字）",
        "切换前用 python3 dbstore.py test --url … 校验连接与驱动",
        "切换时先迁移数据（系统设置 → 平台存储，或 dbstore.py migrate），重启服务后生效",
        "回归：python3 tests/v230_db_test.py（真实 PostgreSQL / MySQL），日常功能另有 v228 等测试",
    ]
    return out


def status():
    be = runtime_backend()
    url = runtime_url()
    size = 0
    if be == "sqlite":
        size = os.path.getsize(mdb.DB_PATH) if os.path.isfile(mdb.DB_PATH) else 0
    else:
        try:
            size = db_size()
        except DBError:
            size = 0
    out = {"runtime": be, "db_path": mdb.DB_PATH, "db_size": size,
           "url": mask_url(url), "config": RUNTIME_CONF if os.path.isfile(RUNTIME_CONF) else "",
           "target": os.environ.get("MONITOR_DB_TARGET") or "",
           "drivers": {b: driver_available(b) for b in BACKENDS}}
    if be == "sqlite":
        out["note"] = ("运行时使用 SQLite（monitor.db）。可在系统设置 → 平台存储里切换为 PostgreSQL / MySQL，"
                       "切换会先校验连接、按需迁移数据，重启服务后生效。")
    else:
        out["note"] = ("运行时使用 %s（%s），SQLite 文件不再写入。切回 SQLite 时清空地址并重启服务即可，"
                       "外部库里的数据不会被删除。" % (LABEL.get(be, be), mask_url(url)))
    return out


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")     # LANG=C 的服务器上也能输出中文
    except (AttributeError, ValueError):
        try:                                                          # Python 3.6
            import io
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="平台存储工具：连接测试 / 迁移 / 备份 / 运行时状态（2.30）")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("status")
    p = sub.add_parser("test")
    p.add_argument("--url", required=True)
    p = sub.add_parser("migrate")
    p.add_argument("--url", required=True)
    p.add_argument("--only", default="")
    p.add_argument("--drop", action="store_true", help="先删除目标库同名表（危险）")
    p.add_argument("--source", default="", help="SQLite 源文件 / 升级备份快照（默认当前 monitor.db）")
    p.add_argument("--drop-extra", action="store_true", help="完整恢复：清空目标库后按快照重建（危险）")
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
            r = migrate(args.url, args.only, args.drop, source=args.source or None, drop_extra=args.drop_extra)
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
