# -*- coding: utf-8 -*-
"""1.12 获取支持：把排障需要的运行信息打成 zip，由使用人员下载后发给厂商。

包含（不包含业务数据正文）
  meta.json          版本、产品线、安装目录、Python / 系统、运行时长、数据库大小、服务状态
  logs/*.log         journalctl 最近 2000 行（按服务），以及安装目录 logs/ 下最近的日志文件
  errors.txt         日志中 traceback / ERROR 摘要，便于快速定位
  config/settings.json  平台设置（密码、令牌、密钥、团体字、云凭据全部替换为 ***）
  config/servers.json   监控对象清单（不含账号、口令、团体字）
  config/users.txt   账号名、角色、是否启用（不含密码哈希）
  db/schema.txt      表结构（只结构，不含数据）
  db/counts.json     每张表的行数
  README.txt         包内容说明与隐私提示

Compatibility: Python 3.6+ standard library only.
"""
import csv
import io
import json
import os
import re
import subprocess
import time
import zipfile

import alerts
import tuning
import monitor_db as mdb

SECRET_KEY = re.compile(r"(pass|passwd|password|secret|token|hash|key|credential|snmp|community|"
                        r"api_key|access_key|private)", re.I)
SECRET_TEXT = re.compile(r"(enc1:[A-Za-z0-9+/=]+)")
MAX_LOG_BYTES = 4 * 1024 * 1024
MAX_TAIL = 2000


def _mask(obj, depth=0):
    """递归替换敏感字段。"""
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        return {k: ("***" if SECRET_KEY.search(str(k)) else _mask(v, depth + 1)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask(x, depth + 1) for x in obj[:200]]
    if isinstance(obj, str):
        if SECRET_TEXT.search(obj):
            return SECRET_TEXT.sub("enc1:***", obj)
        return obj if len(obj) <= 4000 else obj[:4000] + "…"
    return obj


def _units(base_dir):
    out = []
    d = "/etc/systemd/system"
    try:
        names = os.listdir(d)
    except OSError:
        return out
    base = os.path.realpath(base_dir)
    for n in names:
        if not re.match(r"^(monitor|opspulse)[\w.-]*-(webapp|collector)\.service$", n):
            continue
        try:
            with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                if base in f.read() or os.path.basename(base) in n:
                    out.append(n[: -len(".service")])
        except OSError:
            continue
    return sorted(out)


def _service_states(units):
    out = []
    for u in units:
        try:
            p = subprocess.run(["systemctl", "is-active", u], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=5)
            active = p.stdout.decode("utf-8", "replace").strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            active = "unknown"
        out.append({"unit": u, "active": active})
    return out


def _journal(units):
    text = []
    for u in units:
        try:
            p = subprocess.run(["journalctl", "-u", u, "-n", str(MAX_TAIL), "--no-pager", "-o", "short-iso"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25)
            body = p.stdout.decode("utf-8", "replace")
            if body.strip():
                text.append("===== %s =====\n%s" % (u, body[-MAX_LOG_BYTES:]))
        except (OSError, subprocess.SubprocessError):
            continue
    return "\n".join(text)


def _log_files(base_dir):
    out = []
    d = os.path.join(base_dir, "logs")
    try:
        names = sorted(os.listdir(d), key=lambda n: os.path.getmtime(os.path.join(d, n)), reverse=True)
    except OSError:
        return out
    for n in names[:10]:
        p = os.path.join(d, n)
        if not os.path.isfile(p) or not re.search(r"\.(log|txt|out)$", n, re.I):
            continue
        try:
            size = os.path.getsize(p)
            with open(p, "rb") as f:
                if size > MAX_LOG_BYTES:
                    f.seek(-MAX_LOG_BYTES, os.SEEK_END)
                out.append((n, f.read()))
        except OSError:
            continue
    return out


def _db_info(conn):
    schema, counts = [], {}
    try:
        for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table','index') "
                              "AND name NOT LIKE 'sqlite_%' ORDER BY type DESC, name"):
            schema.append("%s\n%s;\n" % (r["name"], (r["sql"] or "").strip()))
        tables = [r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            try:
                counts[t] = conn.execute('SELECT COUNT(*) FROM "%s"' % t.replace('"', '""')).fetchone()[0]
            except Exception:
                counts[t] = -1
    except Exception as e:
        schema.append("读取表结构失败：%s" % type(e).__name__)
    return "\n\n".join(schema), counts


def _config(conn, base_dir):
    settings = {}
    try:
        for r in conn.execute("SELECT k, v FROM meta ORDER BY k"):
            k, v = r["k"], r["v"]
            if k.startswith("lease:"):
                continue
            val = v
            if isinstance(v, str) and v[:1] in "{[":
                try:
                    val = json.loads(v)
                except ValueError:
                    val = v
            settings[k] = "***" if SECRET_KEY.search(k) else _mask(val)
    except Exception as e:
        settings["_error"] = "读取设置失败：%s" % type(e).__name__
    servers = []
    try:
        for r in conn.execute("SELECT id, name, conn_type, host, port, enabled, group_id, note FROM servers ORDER BY sort, id"):
            servers.append({k: r[k] for k in r.keys()})
    except Exception:
        pass
    users = []
    try:
        cols = "username, role, enabled, auth_source, totp_enabled, created_at, last_login" if \
            (_has_col(conn, "users", "auth_source") and _has_col(conn, "users", "totp_enabled")) else \
            "username, role, enabled, created_at, last_login"
        for r in conn.execute("SELECT %s FROM users ORDER BY username" % cols):
            users.append("|".join(str(r[k]) for k in r.keys()))
    except Exception:
        pass
    return settings, servers, users


def _has_col(conn, table, col):
    try:
        return col in [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)]
    except Exception:
        return False


def _errors(log_text):
    out = []
    for line in log_text.splitlines():
        if re.search(r"Traceback \(most recent call last\)|CRITICAL|\bERROR\b|Exception|错误|失败", line):
            out.append(line[:400])
    return "\n".join(out[-200:])


def _db_size(path):
    out = {}
    for suffix in ("", "-wal", "-shm"):
        p = path + suffix
        try:
            out[os.path.basename(p)] = os.path.getsize(p)
        except OSError:
            pass
    return out


def _metrics_csv(conn, days=3):
    """把最近几天的快照聚合成按小时一行的 CSV（只用于看趋势，不含告警与工单内容）。"""
    since = int(time.time()) - max(1, min(int(days), 30)) * 86400
    names = {}
    try:
        for r in conn.execute("SELECT id, name FROM servers"):
            names[r["id"]] = r["name"]
    except Exception:
        pass
    buckets = {}
    try:
        rows = conn.execute("SELECT server_id, ts, data FROM snapshots WHERE ok=1 AND ts>=? "
                            "ORDER BY ts LIMIT 80000", (since,))
        for r in rows:
            try:
                d = json.loads(r["data"] or "{}")
            except (ValueError, TypeError):
                continue
            key = (r["server_id"], int(r["ts"]) // 3600 * 3600)
            acc = buckets.setdefault(key, {})
            for k in ("cpu_pct", "mem_pct", "disk_pct", "load1"):
                v = d.get(k)
                if isinstance(v, (int, float)):
                    acc.setdefault(k, []).append(float(v))
    except Exception:
        return ""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["server_id", "server_name", "hour", "cpu_pct", "mem_pct", "disk_pct", "load1"])
    for (sid, hour) in sorted(buckets, key=lambda x: (x[0], x[1])):
        acc = buckets[(sid, hour)]
        def avg(k):
            vals = acc.get(k) or []
            return "%.1f" % (sum(vals) / len(vals)) if vals else ""
        w.writerow([sid, names.get(sid, ""), time.strftime("%Y-%m-%d %H:00", time.localtime(hour)),
                    avg("cpu_pct"), avg("mem_pct"), avg("disk_pct"), avg("load1")])
    return buf.getvalue()


def _prom_label(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _open_ticket_count(conn):
    """The tickets table is optional for a minimal installation; real database errors still propagate."""
    try:
        return int(conn.execute("SELECT COUNT(*) FROM tickets WHERE status IN ('new','processing','pending')").fetchone()[0])
    except Exception as e:
        msg = str(e).lower()
        if "tickets" in msg and ("no such table" in msg or "does not exist" in msg or "doesn't exist" in msg):
            return 0
        raise


def prometheus(conn, now=None):
    """Aggregate process/collector health without object, account or network labels."""
    now = int(now or time.time())
    try:
        last_cycle = int(mdb.get_meta(conn, "last_cycle") or 0)
    except (TypeError, ValueError):
        last_cycle = 0
    collector_up = int(bool(last_cycle and 0 <= now - last_cycle <= tuning.stale_after()))
    servers = int(conn.execute("SELECT COUNT(*) FROM servers WHERE enabled=1").fetchone()[0])
    sites = int(conn.execute("SELECT COUNT(*) FROM sites WHERE enabled=1").fetchone()[0])
    levels = {"crit": 0, "warn": 0}
    for r in conn.execute("SELECT level, COUNT(*) AS n FROM alert_state WHERE level IN ('crit','warn') GROUP BY level"):
        levels[r["level"]] = int(r["n"])
    tickets_n = _open_ticket_count(conn)
    import upgrade
    product_line = upgrade.product_line()
    lines = [
        "# HELP server_monitor_up Whether the monitor web service is responding.",
        "# TYPE server_monitor_up gauge",
        "server_monitor_up 1",
        "# HELP server_monitor_build_info Monitor build information.",
        "# TYPE server_monitor_build_info gauge",
        'server_monitor_build_info{version="%s",product_line="%s"} 1' % (
            _prom_label(mdb.VERSION), _prom_label(product_line)),
        "# HELP server_monitor_collector_up Whether the latest collector cycle is fresh.",
        "# TYPE server_monitor_collector_up gauge",
        "server_monitor_collector_up %d" % collector_up,
        "# HELP server_monitor_collector_last_cycle_timestamp_seconds Unix timestamp of the latest collector cycle.",
        "# TYPE server_monitor_collector_last_cycle_timestamp_seconds gauge",
        "server_monitor_collector_last_cycle_timestamp_seconds %d" % last_cycle,
        "# HELP server_monitor_monitored_objects Number of enabled monitored objects.",
        "# TYPE server_monitor_monitored_objects gauge",
        'server_monitor_monitored_objects{kind="servers"} %d' % servers,
        'server_monitor_monitored_objects{kind="sites"} %d' % sites,
        "# HELP server_monitor_active_alerts Number of currently active alerts.",
        "# TYPE server_monitor_active_alerts gauge",
        'server_monitor_active_alerts{level="crit"} %d' % levels["crit"],
        'server_monitor_active_alerts{level="warn"} %d' % levels["warn"],
        "# HELP server_monitor_open_tickets Number of open tickets.",
        "# TYPE server_monitor_open_tickets gauge",
        "server_monitor_open_tickets %d" % tickets_n,
    ]
    return "\n".join(lines) + "\n"


def bundle(conn, note="", actor="", with_metrics=False, days=3):
    """生成支持包，返回 (文件名, zip 字节)。"""
    import platform
    import sys
    base = mdb.BASE_DIR
    units = _units(base)
    journal = _journal(units)
    meta = {
        "generated_at": int(time.time()),
        "generated_at_text": time.strftime("%Y-%m-%d %H:%M:%S"),
        "version": mdb.VERSION,
        "product_line": (os.environ.get("MONITOR_PRODUCT_LINE") or "").strip() or "community",
        "install_dir": base,
        "db_path": mdb.DB_PATH,
        "db_files": _db_size(mdb.DB_PATH),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "timezone": time.strftime("%Z %z"),
        "pid": os.getpid(),
        "hostname": platform.node(),
        "services": _service_states(units),
        "requested_by": actor,
        "note": str(note or "")[:2000],
        "metrics_included": bool(with_metrics),
        "env_flags": {k: v for k, v in os.environ.items()
                      if k.startswith("MONITOR_") and not SECRET_KEY.search(k)},
    }
    try:
        with open("/proc/uptime") as f:
            meta["uptime_hours"] = round(float(f.read().split()[0]) / 3600.0, 2)
    except (OSError, ValueError):
        pass

    schema, counts = _db_info(conn)
    settings, servers, users = _config(conn, base)

    readme = """服务器监控平台 · 支持包

这个压缩包由控制台“系统设置 → 获取支持”生成，用于把排障信息交给厂商或运维支持。
包含：版本与运行环境、服务状态、最近日志、错误摘要、设置（敏感项已替换为 ***）、
      监控对象清单（不含账号口令）、账号名单（不含密码）、数据库结构与各表行数。
      勾选“包含指标趋势”时，另有 data/metrics-hourly.csv（最近 3 天按小时聚合的 CPU / 内存 / 磁盘 / 负载）。
不包含：服务器指标原始明细、告警正文、工单内容、文件上传内容、任何明文密码 / 令牌 / 密钥。

如果环境对主机名、IP 或对象名称敏感，请在发送前自行确认，或只发送其中的 errors.txt
和 logs/ 目录。厂商仅用这些信息定位问题，不会用于其他用途。
"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", readme)
        z.writestr("meta.json", json.dumps(meta, ensure_ascii=False, indent=2))
        z.writestr("errors.txt", _errors(journal) or "（日志中没有匹配到错误行）\n")
        z.writestr("config/settings.json", json.dumps(settings, ensure_ascii=False, indent=2))
        z.writestr("config/servers.json", json.dumps(servers, ensure_ascii=False, indent=2))
        z.writestr("config/users.txt", "\n".join(users) + ("\n" if users else ""))
        z.writestr("db/schema.txt", schema)
        z.writestr("db/counts.json", json.dumps(counts, ensure_ascii=False, indent=2))
        if journal:
            z.writestr("logs/journal.log", journal)
        for name, blob in _log_files(base):
            z.writestr("logs/" + name, blob)
        if with_metrics:
            z.writestr("data/metrics-hourly.csv", _metrics_csv(conn, days) or "（没有可用的指标数据）\n")
    name = "monitor-support-%s-%s.zip" % (re.sub(r"[^A-Za-z0-9.-]", "", meta["hostname"])[:40] or "host",
                                          time.strftime("%Y%m%d-%H%M%S"))
    return name, buf.getvalue()
