#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Shared storage + SSH helpers for the monitor (used by webapp.py and collector.py).

Compatibility: Python 3.6 (CentOS 7), SQLite 3.7 (no UPSERT), OpenSSH 7.4 (no StrictHostKeyChecking=accept-new).

Tables
  snapshots  collected data (unchanged from v1)
  servers    monitored servers, managed from the web console
  users      console accounts (role: admin | viewer), PBKDF2 password hashes
  audit_log  who did what, when, from where
  meta       small key/value flags (seed markers, collect-now requests)
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import sqlite3
import subprocess

import vault
import tempfile
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("MONITOR_DB", os.path.join(BASE_DIR, "monitor.db"))
KEY_PATH = os.environ.get("MONITOR_KEY", "/root/.ssh/opspulse_ed25519")
KNOWN_HOSTS = os.environ.get("MONITOR_KNOWN_HOSTS", "/root/.ssh/known_hosts")
SSH_BIN = os.environ.get("MONITOR_SSH", "/usr/bin/ssh")
SSH_CTL_DIR = os.environ.get("MONITOR_SSH_CTL") or os.path.join(os.path.dirname(KNOWN_HOSTS) or "/tmp", "monitor-cm")
SSH_KEYGEN = os.environ.get("MONITOR_SSH_KEYGEN", "/usr/bin/ssh-keygen")

VERSION = "2.52.7"
RETENTION_DAYS = 30
AUDIT_RETENTION_DAYS = 180
ROLES = ("admin", "viewer")
CONN_TYPES = ("ssh", "local", "windows", "snmp", "device", "agent")
PROBED_TYPES = ("snmp", "device")       # polled from here or through a probe; settings in the `snmp` column
SSH_TYPES = ("ssh", "windows")          # reached over SSH with the monitoring key (jump host, host key, deploy key)
SNMP_VENDORS = ("", "h3c", "huawei", "cisco", "fortinet", "other")

# What a brand-new database starts with: this machine only (more servers are added in the console).
LOCAL_SERVER = {"id": "local", "name": "本机", "conn_type": "local", "host": "127.0.0.1", "port": 22, "user": "root", "jump": ""}


class ValidationError(Exception):
    pass


# ------------------------------------------------------------------ database
# 2.51: 数据库模板中参与趋势与基线的指标（各引擎同名标识含义一致：连接、会话、锁、慢查询、事务）
DB_TREND_ITEMS = ("threads", "running", "conns", "conn_pct", "sessions", "sess_pct", "active", "idle_tx", "long_tx",
                  "waiting", "blocked", "lock_waits", "lock_cur", "deadlocks", "slow", "max_conn")
TREND_KEYS = ("mem_pct", "load1", "disk_pct", "cpu_pct", "net_rx_rate", "net_tx_rate", "tcp_est")


def trend_metrics(d):
    """The fields the trend charts and the weekly report use, stored beside each snapshot (v2.13; disk_max v2.15)."""
    out = {k: d.get(k) for k in TREND_KEYS if d.get(k) is not None}
    mx = None
    for dk in d.get("disks") or []:
        try:
            v = float(str(dk.get("pct", "")).rstrip("%"))
        except (TypeError, ValueError, AttributeError):
            continue
        mx = v if mx is None else max(mx, v)
    if mx is not None:
        out["disk_max"] = mx
    fgt = d.get("fgt") if isinstance(d.get("fgt"), dict) else {}
    if isinstance(fgt.get("sessions"), (int, float)):     # 2.51: 防火墙会话数、VPN 在线隧道数进 7 天基线（设备基线）
        out["i.fw_sess"] = fgt["sessions"]
    if fgt.get("vpn"):
        out["i.vpn_up"] = sum(1 for v in fgt["vpn"] if isinstance(v, dict) and v.get("state") == "up")
    for x in d.get("items") or []:                       # 2.51: 数据库关键指标进趋势与 7 天基线（偏离基线、趋势预测）
        if not isinstance(x, dict) or x.get("key") not in DB_TREND_ITEMS or x.get("error") or "rows" in x:
            continue
        v = x.get("value")
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out["i." + x["key"]] = round(float(v), 3)
    return json.dumps(out, separators=(",", ":"))


def db_backend():
    """运行时数据库类型：sqlite（默认）/ postgres / mysql。由 dbstore 读取 MONITOR_DB_URL 或 db.json。"""
    try:
        import dbstore
        return dbstore.runtime_backend()
    except Exception:
        return "sqlite"


def connect():
    """SQLite（默认）或外部 PostgreSQL / MySQL（2.30，适配层在 dbstore）。"""
    if db_backend() != "sqlite":
        import dbstore
        conn = dbstore.connect_runtime()
        if conn is not None:
            return conn
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA synchronous=NORMAL")      # safe with WAL; fewer fsyncs per write
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-8000")        # 8 MB page cache per connection
    except sqlite3.DatabaseError:
        pass
    return conn


def _upgrade_db_items(c, dbtemplates):
    """2.51: 给已存在的内置数据库模板补上新增指标（保留用户改过的阈值与自定义项），
    并为已在监控的对象自动勾选新指标；每个版本只做一次。"""
    for ver, engines in sorted(dbtemplates.UPGRADE_ITEMS.items()):
        mk = "db_items_" + ver
        if c.execute("SELECT v FROM meta WHERE k=?", (mk,)).fetchone() is not None:
            continue
        for eid, keys in engines.items():
            e = dbtemplates.engine(eid)
            tid = dbtemplates.template_id(eid)
            row = c.execute("SELECT items FROM templates WHERE id=? AND builtin=1", (tid,)).fetchone()
            if not e or not row:
                continue
            try:
                cur = json.loads(row[0] or "[]")
            except ValueError:
                continue
            have = {i.get("key"): i for i in cur if isinstance(i, dict)}
            if all(k in have for k in keys):
                continue
            want = [i["key"] for i in e["items"]]
            merged = [have.get(k) or i for k, i in zip(want, e["items"]) if k in have or k in keys]
            merged += [i for i in cur if isinstance(i, dict) and i.get("key") not in want]
            c.execute("UPDATE templates SET items=?, updated_at=? WHERE id=?",
                      (json.dumps(merged, ensure_ascii=False), int(time.time()), tid))
        auto = dbtemplates.AUTO_ON.get(ver) or {}
        for r in c.execute("SELECT id, snmp FROM servers").fetchall():
            try:
                sn = json.loads(r[1] or "{}")
            except (ValueError, TypeError):
                continue
            if not isinstance(sn, dict):
                continue
            eng = (sn.get("db") or {}).get("engine") if isinstance(sn.get("db"), dict) else None
            keys = auto.get(eng or "")
            on = sn.get("items_on")
            if not keys or not on or sn.get("template") != dbtemplates.template_id(eng):
                continue
            add = [k for k in keys if k not in on]
            if add:
                sn["items_on"] = list(on) + add
                c.execute("UPDATE servers SET snmp=? WHERE id=?", (json.dumps(sn, ensure_ascii=False), r[0]))
        c.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, '1')", (mk,))


def init_db():
    conn = connect()
    c = conn.cursor()
    try:
        c.execute("PRAGMA journal_mode=WAL")      # collector and webapp write concurrently
    except sqlite3.DatabaseError:
        pass
    guard_vault_key(conn)                         # 1.6.3: before anything could create a fresh vault.key
    c.execute("""CREATE TABLE IF NOT EXISTS snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, server_id TEXT NOT NULL,
        ok INTEGER NOT NULL, data TEXT, error TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_snap_server_ts ON snapshots(server_id, ts)")
    c.execute("""CREATE TABLE IF NOT EXISTS servers (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, conn_type TEXT NOT NULL DEFAULT 'ssh',
        host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 22, user TEXT NOT NULL DEFAULT 'root',
        jump TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, sort INTEGER NOT NULL DEFAULT 100,
        note TEXT NOT NULL DEFAULT '', created_at INTEGER, updated_at INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, role TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1, session_ver INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '', created_at INTEGER, last_login INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, username TEXT, ip TEXT,
        action TEXT NOT NULL, target TEXT, detail TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts)")
    c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("""CREATE TABLE IF NOT EXISTS alert_state (
        server_id TEXT NOT NULL, key TEXT NOT NULL, level TEXT NOT NULL, message TEXT,
        since INTEGER NOT NULL, last_notified INTEGER NOT NULL DEFAULT 0, ack_at INTEGER NOT NULL DEFAULT 0,
        ack_by TEXT NOT NULL DEFAULT '', ack_note TEXT NOT NULL DEFAULT '', escalated_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (server_id, key))""")
    c.execute("""CREATE TABLE IF NOT EXISTS alert_streak (
        server_id TEXT NOT NULL, key TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (server_id, key))""")                     # 2.50: consecutive over-threshold collections
    c.execute("""CREATE TABLE IF NOT EXISTS notify_queue (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, server_id TEXT NOT NULL,
        alert TEXT NOT NULL, server TEXT NOT NULL DEFAULT '{}')""")   # 2.50: notifications held for the merge window
    c.execute("""CREATE TABLE IF NOT EXISTS ai_investigations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, server_id TEXT NOT NULL, key TEXT NOT NULL,
        level TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', chat_id TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'running', summary TEXT NOT NULL DEFAULT '',
        done_at INTEGER NOT NULL DEFAULT 0, tenant_id INTEGER NOT NULL DEFAULT 0)""")   # 2.50: alert → AI investigation
    c.execute("CREATE INDEX IF NOT EXISTS idx_ai_inv_ts ON ai_investigations(ts)")
    acols = [r[1] for r in c.execute("PRAGMA table_info(alert_state)").fetchall()]
    for col, definition in (("ack_at", "INTEGER NOT NULL DEFAULT 0"), ("ack_by", "TEXT NOT NULL DEFAULT ''"),
                            ("ack_note", "TEXT NOT NULL DEFAULT ''"), ("escalated_at", "INTEGER NOT NULL DEFAULT 0")):
        if col not in acols:                                     # 2.32: acknowledgement and escalation state
            c.execute("ALTER TABLE alert_state ADD COLUMN %s %s" % (col, definition))
    cols = [r[1] for r in c.execute("PRAGMA table_info(servers)").fetchall()]
    if "notify" not in cols:                                   # v2.1: per-server notification switch
        c.execute("ALTER TABLE servers ADD COLUMN notify INTEGER NOT NULL DEFAULT 1")
    if "snmp" not in cols:                                     # v2.10: SNMP settings {community, probe, vendor}
        c.execute("ALTER TABLE servers ADD COLUMN snmp TEXT NOT NULL DEFAULT ''")
    if "watch" not in cols:                                    # v2.4: services / containers that must stay running
        c.execute("ALTER TABLE servers ADD COLUMN watch TEXT NOT NULL DEFAULT '{}'")
    if "parent" not in cols:                                   # 1.7.0: upstream object (alert suppression)
        c.execute("ALTER TABLE servers ADD COLUMN parent TEXT NOT NULL DEFAULT ''")
    c.execute("""CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id TEXT PRIMARY KEY, username TEXT NOT NULL, public_key TEXT NOT NULL, alg INTEGER NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', transports TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL DEFAULT 'key', rp_id TEXT NOT NULL, created_at INTEGER, last_used INTEGER)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(username)")
    c.execute("""CREATE TABLE IF NOT EXISTS sites (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        notify INTEGER NOT NULL DEFAULT 1, cert_warn INTEGER NOT NULL DEFAULT 21, cert_crit INTEGER NOT NULL DEFAULT 7,
        keyword TEXT NOT NULL DEFAULT '', sort INTEGER NOT NULL DEFAULT 100, created_at INTEGER, updated_at INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS site_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, site_id INTEGER NOT NULL, ok INTEGER NOT NULL,
        status INTEGER, ms INTEGER, cert_expiry INTEGER, error TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_site_checks ON site_checks(site_id, ts)")
    c.execute("""CREATE TABLE IF NOT EXISTS alert_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, server_id TEXT NOT NULL, key TEXT NOT NULL,
        level TEXT NOT NULL, kind TEXT NOT NULL, message TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_alert_events_ts ON alert_events(ts)")
    ecols = [r[1] for r in c.execute("PRAGMA table_info(alert_events)").fetchall()]
    if "silenced" not in ecols:                                # v2.5: fired during a maintenance window
        c.execute("ALTER TABLE alert_events ADD COLUMN silenced INTEGER NOT NULL DEFAULT 0")
    for col, definition in (("actor", "TEXT NOT NULL DEFAULT ''"), ("detail", "TEXT NOT NULL DEFAULT ''")):
        if col not in ecols:                                     # 2.32: acknowledgement audit trail
            c.execute("ALTER TABLE alert_events ADD COLUMN %s %s" % (col, definition))
    c.execute("CREATE INDEX IF NOT EXISTS idx_alert_events_key ON alert_events(server_id, key, ts)")
    c.execute("""CREATE TABLE IF NOT EXISTS maintenance (
        id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
        reason TEXT NOT NULL DEFAULT '', created_by TEXT, created_at INTEGER, ended_by TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS templates (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, descr TEXT NOT NULL DEFAULT '', items TEXT NOT NULL DEFAULT '[]',
        builtin INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at INTEGER, updated_at INTEGER)""")
    if c.execute("SELECT v FROM meta WHERE k='templates_seeded'").fetchone() is None:     # v2.12: editable examples
        now = int(time.time())
        for t in BUILTIN_TEMPLATES:
            c.execute("INSERT OR IGNORE INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                      "VALUES(?,?,?,?,1,'system',?,?)", (t["id"], t["name"], t["descr"], json.dumps(t["items"], ensure_ascii=False),
                                                         now, now))
        c.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('templates_seeded', '1')")
    import dbtemplates                                          # 1.6.7: database templates, added once per catalogue version
    seeded = c.execute("SELECT v FROM meta WHERE k='db_templates_seeded'").fetchone()
    if seeded is None or seeded[0] != dbtemplates.SEED_VERSION:
        now = int(time.time())
        for t in dbtemplates.builtin_templates():
            c.execute("INSERT OR IGNORE INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                      "VALUES(?,?,?,?,1,'system',?,?)", (t["id"], t["name"], t["descr"], json.dumps(t["items"], ensure_ascii=False), now, now))
        c.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('db_templates_seeded', ?)", (dbtemplates.SEED_VERSION,))
    _upgrade_db_items(c, dbtemplates)
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, username TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        expires INTEGER NOT NULL, ip TEXT, ua TEXT, device TEXT, how TEXT, ver INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_by TEXT, revoked_at INTEGER)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username)")
    c.execute("""CREATE TABLE IF NOT EXISTS known_devices (
        username TEXT NOT NULL, device TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, last_ip TEXT,
        PRIMARY KEY (username, device))""")
    c.execute("""CREATE TABLE IF NOT EXISTS ai_chats (
        id TEXT PRIMARY KEY, username TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', created_at INTEGER,
        updated_at INTEGER, status TEXT NOT NULL DEFAULT 'idle', error TEXT NOT NULL DEFAULT '',
        messages TEXT NOT NULL DEFAULT '[]', usage TEXT NOT NULL DEFAULT '{}')""")       # v2.6: AI assistant
    c.execute("CREATE INDEX IF NOT EXISTS idx_ai_chats_user ON ai_chats(username, updated_at)")
    # 2.41: distributed tracing spans (OTLP/HTTP JSON ingest, see traces.py)
    c.execute("""CREATE TABLE IF NOT EXISTS spans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, trace_id TEXT NOT NULL, span_id TEXT NOT NULL,
        parent_id TEXT NOT NULL DEFAULT '', service TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
        kind INTEGER NOT NULL DEFAULT 0, start_us INTEGER NOT NULL, end_us INTEGER NOT NULL,
        status INTEGER NOT NULL DEFAULT 0, attrs TEXT NOT NULL DEFAULT '{}', resource TEXT NOT NULL DEFAULT '{}',
        ts INTEGER NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_spans_trace ON spans(trace_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_spans_service ON spans(service, start_us)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_spans_start ON spans(start_us)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_spans_ts ON spans(ts)")
    if "secrets" not in {r[1] for r in c.execute("PRAGMA table_info(ai_chats)")}:     # 1.6.3: keys pasted into a chat (sealed)
        c.execute("ALTER TABLE ai_chats ADD COLUMN secrets TEXT NOT NULL DEFAULT ''")
    # 1.3.2: documents and pictures attached to AI assistant questions (see aifiles.py)
    c.execute("""CREATE TABLE IF NOT EXISTS ai_files (
        id TEXT PRIMARY KEY, username TEXT NOT NULL, chat_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
        kind TEXT NOT NULL, mime TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, text TEXT NOT NULL DEFAULT '',
        data BLOB, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ai_files_chat ON ai_files(chat_id)")
    c.execute("""CREATE TABLE IF NOT EXISTS ai_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, username TEXT NOT NULL, server_id TEXT NOT NULL,
        command TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', risk TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER, decided_by TEXT, decided_at INTEGER,
        rc INTEGER, output TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ai_actions_chat ON ai_actions(chat_id)")
    acols = [r[1] for r in c.execute("PRAGMA table_info(ai_actions)").fetchall()]
    if "kind" not in acols:                                    # v2.11: AI-proposed platform changes
        c.execute("ALTER TABLE ai_actions ADD COLUMN kind TEXT NOT NULL DEFAULT 'cmd'")
        c.execute("ALTER TABLE ai_actions ADD COLUMN args TEXT NOT NULL DEFAULT ''")
    import aigrants                                            # 1.6.2: "confirm once" grants
    aigrants.ensure_schema(c)
    c.execute("""CREATE TABLE IF NOT EXISTS ai_maint (
        chat_id TEXT NOT NULL, server_id TEXT NOT NULL, window_id INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
        PRIMARY KEY(chat_id, server_id))""")
    c.execute("""CREATE TABLE IF NOT EXISTS uploads (
        id TEXT PRIMARY KEY, username TEXT NOT NULL, filename TEXT NOT NULL, size INTEGER NOT NULL,
        received INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '', dir TEXT NOT NULL,
        overwrite INTEGER NOT NULL DEFAULT 0, mode TEXT NOT NULL DEFAULT '644', status TEXT NOT NULL,
        created_at INTEGER, updated_at INTEGER)""")                                          # v2.7: file upload
    c.execute("""CREATE TABLE IF NOT EXISTS upload_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, upload_id TEXT NOT NULL, server_id TEXT NOT NULL,
        status TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
        backup TEXT NOT NULL DEFAULT '', started_at INTEGER, finished_at INTEGER)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_upload_targets ON upload_targets(upload_id)")
    ucols = [r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()]
    for col, ddl in (("totp_secret", "TEXT NOT NULL DEFAULT ''"), ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                     ("totp_last", "INTEGER NOT NULL DEFAULT 0"), ("totp_pending", "TEXT NOT NULL DEFAULT ''"),
                     ("totp_recovery", "TEXT NOT NULL DEFAULT '[]'"), ("lang", "TEXT NOT NULL DEFAULT ''"),
                     ("all_groups", "INTEGER NOT NULL DEFAULT 1"), ("ui_theme", "TEXT NOT NULL DEFAULT ''"),
                     ("email", "TEXT NOT NULL DEFAULT ''"), ("auth_source", "TEXT NOT NULL DEFAULT 'local'"),
                     ("ext_name", "TEXT NOT NULL DEFAULT ''"), ("ai_name", "TEXT NOT NULL DEFAULT ''")):
        if col not in ucols:                                   # v2.3: two-step verification; v2.6: lang; v2.13: scope
            c.execute("ALTER TABLE users ADD COLUMN %s %s" % (col, ddl))
    # 1.3: external accounts (Google / Microsoft / Apple / WeChat / Alipay / SAML) bound to platform accounts
    c.execute("""CREATE TABLE IF NOT EXISTS user_identities (
        provider TEXT NOT NULL, subject TEXT NOT NULL, username TEXT NOT NULL, email TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '', created_at INTEGER, last_used INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (provider, subject))""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_identities_user ON user_identities(username)")
    # v2.13: groups (hierarchical) and who may see / manage them
    c.execute("""CREATE TABLE IF NOT EXISTS groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, parent_id INTEGER, note TEXT NOT NULL DEFAULT '',
        sort INTEGER NOT NULL DEFAULT 100, created_at INTEGER, updated_at INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS group_members (
        group_id INTEGER NOT NULL, username TEXT NOT NULL, level TEXT NOT NULL DEFAULT 'view',
        added_by TEXT, added_at INTEGER, PRIMARY KEY (group_id, username))""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_group_members_user ON group_members(username)")
    if "scim_managed" not in [r[1] for r in c.execute("PRAGMA table_info(groups)").fetchall()]:
        # 2.39: 只有 SCIM 创建的分组才允许被 SCIM 改 / 删，本地手工分组不受 IdP 同步影响
        c.execute("ALTER TABLE groups ADD COLUMN scim_managed INTEGER NOT NULL DEFAULT 0")
    for tbl in ("servers", "sites"):
        if "group_id" not in [r[1] for r in c.execute("PRAGMA table_info(%s)" % tbl).fetchall()]:
            c.execute("ALTER TABLE %s ADD COLUMN group_id INTEGER" % tbl)
    import tenants                                # 2.42: 逻辑多租户；旧行默认 tenant_id=0（平台）
    tenants.ensure_schema(conn)
    # v2.13 performance: a small copy of the trend metrics per snapshot (history no longer parses the full JSON)
    if "m" not in [r[1] for r in c.execute("PRAGMA table_info(snapshots)").fetchall()]:
        c.execute("ALTER TABLE snapshots ADD COLUMN m TEXT")
    # v2.13 performance: latest snapshot per server and retention cleanup use these
    c.execute("CREATE INDEX IF NOT EXISTS idx_snap_server_id ON snapshots(server_id, id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_snap_ts ON snapshots(ts)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_site_checks_ts ON site_checks(ts)")
    conn.commit()
    if get_meta(conn, "servers_seeded") is None:
        now = int(time.time())
        seed = [LOCAL_SERVER]
        for i, s in enumerate(seed):
            if not c.execute("SELECT 1 FROM servers WHERE id=?", (s["id"],)).fetchone():
                c.execute("""INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at)
                             VALUES(?,?,?,?,?,?,?,1,?,?,?,?)""",
                          (s["id"], s["name"], s["conn_type"], s["host"], s["port"], s["user"], s["jump"],
                           (i + 1) * 10, "", now, now))
        set_meta(conn, "servers_seeded", str(now))
        conn.commit()
    import screens                                # 1.4.0: big screens, tickets and on-call
    import tickets
    tickets.ensure_schema(conn)
    screens.ensure_schema(conn)
    import hostagent                              # 1.7: installed agents, tokens
    hostagent.ensure_schema(conn)
    try:
        import nodes
        nodes.ensure_schema(conn)
    except Exception:
        pass
    import rollup                                 # 1.5.0: long-term trend summaries
    rollup.ensure_schema(conn)
    import twin                                   # 1.6.0: digital twin
    twin.ensure_schema(conn)
    try:
        migrate_secrets(conn)                     # 1.6.3: encrypt secrets saved by earlier versions
    except vault.VaultError as e:
        print("secrets not migrated:", e, flush=True)
    purge_orphans(conn)                           # 2.52.6: rows left by accounts deleted in earlier versions
    conn.commit()
    conn.close()


USER_TABLES = ("webauthn_credentials", "user_identities", "group_members", "known_devices", "sessions")


def delete_user(conn, username):
    """2.52.6: delete an account with its passkeys, sign-in bindings, group memberships, devices and sessions.
    Earlier versions kept the passkeys, so an account re-created with the same name counted as having two-step
    verification set up (and the old keys still worked for it)."""
    conn.execute("DELETE FROM users WHERE username=?", (username,))
    for t in USER_TABLES:
        conn.execute("DELETE FROM %s WHERE username=?" % t, (username,))


def purge_orphans(conn):
    for t in USER_TABLES:
        try:
            conn.execute("DELETE FROM %s WHERE username NOT IN (SELECT username FROM users)" % t)
        except Exception as e:                    # a table this edition does not have
            print("purge %s skipped: %s" % (t, e), flush=True)


def get_meta(conn, k):
    row = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    if not row:
        return None
    if k in vault.SEALED_META and vault.is_sealed(row[0]):       # 1.6.3: settings holding secrets are encrypted
        try:
            return vault.unseal(row[0])
        except vault.VaultError:
            return None
    return row[0]


def db_now(conn):
    """2.52: 数据库服务器的当前时间（秒）。主备节点的租约都按它判断，避免各节点时钟不一致时误判租约过期。"""
    try:
        return int(float(conn.execute("SELECT strftime('%s','now')").fetchone()[0]))
    except Exception:                                   # noqa: BLE001
        return int(time.time())


def try_lease(name, ttl):
    """1.6.5: cross-process "only one at a time" (collector and web console are separate processes, an in-process lock
    does not see the other one). Returns a token, or None while someone else holds an unexpired lease."""
    import uuid
    key, tok = "lease:" + name, uuid.uuid4().hex[:12]
    conn = connect()
    try:
        now = db_now(conn)
        conn.execute("INSERT OR IGNORE INTO meta(k, v) VALUES(?, '0:')", (key,))
        n = conn.execute("UPDATE meta SET v=? WHERE k=? AND CAST(substr(v, 1, instr(v, ':') - 1) AS INTEGER) < ?",
                         ("%d:%s" % (now + int(ttl), tok), key, now)).rowcount
        conn.commit()
        return tok if n == 1 else None
    finally:
        conn.close()


def release_lease(name, tok):
    if not tok:
        return
    conn = connect()
    try:
        conn.execute("UPDATE meta SET v='0:' WHERE k=? AND substr(v, instr(v, ':') + 1)=?", ("lease:" + name, tok))
        conn.commit()
    finally:
        conn.close()


def renew_lease(name, tok, ttl):
    """2.40: 采集器主备续租。只有持有当前 token 的节点才能续期；租约易主后返回 False。"""
    if not tok:
        return False
    conn = connect()
    try:
        now = db_now(conn)
        n = conn.execute("UPDATE meta SET v=? WHERE k=? AND substr(v, instr(v, ':') + 1)=?",
                         ("%d:%s" % (now + int(ttl), tok), "lease:" + name, tok)).rowcount
        conn.commit()
        return n == 1
    finally:
        conn.close()


def set_meta(conn, k, v):
    if k in vault.SEALED_META and isinstance(v, str) and v:
        v = vault.seal(v)
    conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (k, v))


MSG_VAULT_LOST = "vault.key 不存在，但数据库里已有加密的密钥，请从备份恢复 vault.key（数据库同目录，权限 600）后重启服务"


def has_sealed(conn):
    q = ["SELECT 1 FROM meta WHERE v LIKE 'enc1:%' LIMIT 1",
         "SELECT 1 FROM servers WHERE snmp LIKE '%enc1:%' LIMIT 1",
         "SELECT 1 FROM cloud_accounts WHERE secret_enc<>'' LIMIT 1",
         "SELECT 1 FROM ai_chats WHERE secrets<>'' LIMIT 1",
         "SELECT 1 FROM users WHERE totp_secret LIKE 'enc1:%' OR totp_pending LIKE 'enc1:%' LIMIT 1"]
    for sql in q:
        try:
            if conn.execute(sql).fetchone():
                return True
        except sqlite3.Error:                     # table / column not there (yet)
            pass
    return False


def guard_vault_key(conn):
    """1.6.3: a missing vault.key next to sealed data means it was lost: refuse to create a new one (that would make
    every stored secret unreadable for good) and say how to recover."""
    if os.environ.get("MONITOR_VAULT_KEY", "").strip() or os.path.isfile(vault.key_path()):
        return
    if has_sealed(conn):
        vault.refuse_create(MSG_VAULT_LOST)
        print("!!! " + MSG_VAULT_LOST, flush=True)


def migrate_secrets(conn):
    """Seal settings and SNMP / device secrets saved by earlier versions (idempotent)."""
    n = 0
    for k in vault.SEALED_META:
        row = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        if row and row[0] and not vault.is_sealed(row[0]):
            conn.execute("UPDATE meta SET v=? WHERE k=?", (vault.seal(row[0]), k))
            n += 1
    for r in conn.execute("SELECT id, snmp FROM servers WHERE snmp IS NOT NULL AND snmp<>''").fetchall():
        try:
            v = json.loads(r[1])
        except ValueError:
            continue
        if not isinstance(v, dict):
            continue
        plain = (v.get("community") and not vault.is_sealed(v["community"])) or (
            isinstance(v.get("auth"), dict) and v["auth"].get("password") and not vault.is_sealed(v["auth"]["password"]))
        if plain:
            w = _snmp_seal(v)
            conn.execute("UPDATE servers SET snmp=? WHERE id=?", (json.dumps(w), r[0]))
            n += 1
    for col in ("totp_secret", "totp_pending"):              # 1.6.3: two-factor seeds
        for r in conn.execute("SELECT username, %s FROM users WHERE %s<>'' AND %s NOT LIKE 'enc1:%%'" % (col, col, col)).fetchall():
            conn.execute("UPDATE users SET %s=? WHERE username=?" % col, (vault.seal(r[1]), r[0]))
            n += 1
    return n


def audit(username, ip, action, target="", detail=""):
    conn = connect()
    try:
        import tenants
        tenant_id = tenants.audit_tenant(conn, username, action, target)
        conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail,tenant_id) VALUES(?,?,?,?,?,?,?)",
                     (int(time.time()), username or "", ip or "", action, target or "",
                      detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False), tenant_id))
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ passwords
PBKDF2_ITER = 200000


def hash_password(password):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITER)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITER, salt, dk.hex())


def check_password(password, stored):
    try:
        algo, it, salt, digest = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:
        return False


def password_problem(password, username=""):
    """Return a Chinese message if the password is too weak, else None."""
    if len(password) < 10:
        return "密码至少 10 位"
    if username and password.lower() == username.lower():
        return "密码不能与用户名相同"
    kinds = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if kinds < 2:
        return "密码需包含字母、数字、符号中的至少两类"
    return None


# ------------------------------------------------------------------ validation
RE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
RE_HOST = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
RE_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
RE_JUMP = re.compile(r"^([a-z_][a-z0-9_.-]{0,31})@([A-Za-z0-9.:-]{1,253}?)(?::(\d{1,5}))?$")
RE_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
RE_WINUSER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,63}$")
RE_COMMUNITY = re.compile(r"^[\x21-\x7e]{1,64}$")
RE_V3_USER = re.compile(r"^[A-Za-z0-9_.@:+-]{1,32}$")
V3_AUTH = ("", "md5", "sha")
V3_PRIV = ("", "des", "aes")


def clean_server(data, existing_id=None):
    """Validate a server form; returns a dict ready for the DB. Raises ValidationError."""
    s = {}
    sid = existing_id or str(data.get("id", "")).strip().lower()
    if not RE_ID.match(sid):
        raise ValidationError("服务器 ID 只能用小写字母、数字和连字符，2~32 位，如 tx-hk")
    s["id"] = sid
    name = str(data.get("name", "")).strip()
    if not name or len(name) > 40:
        raise ValidationError("显示名称不能为空，最长 40 个字")
    s["name"] = name
    ct = str(data.get("conn_type", "ssh"))
    if ct not in CONN_TYPES:
        raise ValidationError("连接方式无效")
    s["conn_type"] = ct
    host = str(data.get("host", "")).strip()
    if ct == "local":
        host = host or "127.0.0.1"
    if ct in PROBED_TYPES and not data.get("port"):
        data = dict(data, port=161)
    if ct == "agent" and not host:                     # 2.24: 地址由 Agent 注册时自己上报
        s["host"] = ""
    else:
        if not RE_HOST.match(host):
            raise ValidationError("服务器地址格式不正确（域名或 IP）")
        s["host"] = host
    try:
        port = int(data.get("port", 22))
    except (TypeError, ValueError):
        port = -1
    if not 1 <= port <= 65535:
        raise ValidationError("端口必须在 1~65535 之间")
    s["port"] = port
    user = str(data.get("user", "root") or "").strip()
    if ct == "agent":
        user = ""                                 # 1.7: the agent reports on its own, no login account is stored
    elif ct in PROBED_TYPES:
        user = ""
    elif ct == "windows":
        user = user or "Administrator"
        if not RE_WINUSER.match(user):
            raise ValidationError("Windows 登录账号格式不正确（本地账号名，如 Administrator 或 monitor）")
    elif not RE_USER.match(user):
        raise ValidationError("登录账号格式不正确")
    s["user"] = user
    jump = str(data.get("jump", "") or "").strip()
    if jump and ct in SSH_TYPES:
        m = RE_JUMP.match(jump)
        if not m or (m.group(3) and not 1 <= int(m.group(3)) <= 65535):
            raise ValidationError("跳板机格式应为 账号@地址:端口，如 root@jump.example.com:22")
    else:
        jump = ""
    if ct == "agent":
        jump = ""
    s["jump"] = jump
    note = str(data.get("note", "") or "").strip()
    if len(note) > 200:
        raise ValidationError("备注最长 200 个字")
    s["note"] = note
    s["enabled"] = 1 if data.get("enabled", True) in (True, 1, "1", "true") else 0
    s["notify"] = 1 if data.get("notify", True) in (True, 1, "1", "true") else 0
    s["parent"] = str(data.get("parent") or "").strip()[:64]      # 1.7.0: checked against the list by check_parent
    s["node"] = str(data.get("node") or "").strip()[:32]          # 2.0: collector node, checked by nodes.check_node
    s["snmp"] = (clean_snmp(data.get("snmp"), data.get("_old_snmp")) if ct == "snmp"
                 else clean_device(data.get("snmp"), data.get("_old_snmp")) if ct == "device" else "")
    return s


def check_parent(conn, sid, parent):
    """1.7.0: the upstream object must exist, must not be the object itself and must not lead back to it."""
    if not parent:
        return ""
    if parent == sid:
        raise ValidationError("上游设备不能是它自己")
    rows = {r[0]: r[1] for r in conn.execute("SELECT id, parent FROM servers")}
    if parent not in rows:
        raise ValidationError("上游设备不存在：%s" % parent)
    seen, cur = set(), parent
    while cur and cur not in seen:
        if cur == sid:
            raise ValidationError("上游设备形成了循环（%s 最终又依赖回 %s）" % (parent, sid))
        seen.add(cur)
        cur = rows.get(cur) or ""
    return parent


def _snmp_seal(v):
    """1.6.3: SNMP community and device password are stored encrypted (vault)."""
    v = dict(v)
    if v.get("community"):
        v["community"] = vault.seal(v["community"])
    for k in ("auth_key", "priv_key"):                                     # 2.37.0: SNMPv3 USM 密钥
        if v.get(k):
            v[k] = vault.seal(v[k])
    if isinstance(v.get("auth"), dict) and v["auth"].get("password"):
        v["auth"] = dict(v["auth"], password=vault.seal(v["auth"]["password"]))
    if isinstance(v.get("db"), dict) and v["db"].get("password"):          # 1.6.7 database monitoring
        v["db"] = dict(v["db"], password=vault.seal(v["db"]["password"]))
    return v


def _snmp_unseal(v):
    if not isinstance(v, dict):
        return {}
    v = dict(v)
    if vault.is_sealed(v.get("community")):
        v["community"] = vault.safe_unseal(v["community"])
    for k in ("auth_key", "priv_key"):
        if vault.is_sealed(v.get(k)):
            v[k] = vault.safe_unseal(v[k])
    if isinstance(v.get("auth"), dict) and vault.is_sealed(v["auth"].get("password")):
        v["auth"] = dict(v["auth"], password=vault.safe_unseal(v["auth"]["password"]))
    if isinstance(v.get("db"), dict) and vault.is_sealed(v["db"].get("password")):
        v["db"] = dict(v["db"], password=vault.safe_unseal(v["db"]["password"]))
    return v


def snmp_of(server):
    try:
        v = json.loads(server.get("snmp") or "{}")
        return _snmp_unseal(v) if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _clean_v3(v, prev):
    """2.37.0: SNMPv3 USM 用户与密钥。留空的密钥沿用已保存的值，密钥由 vault 加密后入库。

    认证 / 加密协议「出现在提交内容里」就以提交为准（这样能降级到 noAuthNoPriv），没出现则沿用旧值，
    供 AI 助手这类只改一个字段的调用使用。
    """
    user = str(v.get("v3_user") or prev.get("v3_user") or "").strip()
    if not RE_V3_USER.match(user):
        raise ValidationError("请填写 SNMPv3 用户名（1–32 个字母、数字或 _ . @ : + -）")
    auth_proto = str((v.get("auth_proto") if "auth_proto" in v else prev.get("auth_proto")) or "").strip().lower()
    if auth_proto not in V3_AUTH:
        raise ValidationError("SNMPv3 认证协议只能是 MD5 或 SHA")
    priv_proto = str((v.get("priv_proto") if "priv_proto" in v else prev.get("priv_proto")) or "").strip().lower()
    if priv_proto not in V3_PRIV:
        raise ValidationError("SNMPv3 加密协议只能是 DES 或 AES")
    auth_key_in = str(v.get("auth_key") or "")
    priv_key_in = str(v.get("priv_key") or "")
    auth_key = auth_key_in or str(prev.get("auth_key") or "")
    priv_key = priv_key_in or str(prev.get("priv_key") or "")
    if not auth_proto:
        if auth_key_in:
            raise ValidationError("填写了认证密钥就要选择认证协议（MD5 或 SHA）")
        auth_key = ""
    elif len(auth_key) < 8:
        raise ValidationError("SNMPv3 认证密钥至少 8 个字符（设备上一般要求 8 位以上）")
    if not priv_proto:
        if priv_key_in:
            raise ValidationError("填写了加密密钥就要选择加密协议（DES 或 AES）")
        priv_key = ""
    elif not auth_proto:
        raise ValidationError("SNMPv3 加密必须同时启用认证（先选 MD5 或 SHA）")
    elif len(priv_key) < 8:
        raise ValidationError("SNMPv3 加密密钥至少 8 个字符")
    if len(auth_key) > 64 or len(priv_key) > 64:
        raise ValidationError("SNMPv3 密钥最长 64 个字符")
    if any(ch in auth_key + priv_key for ch in "\r\n\x00"):
        raise ValidationError("SNMPv3 密钥不能包含换行或控制字符")
    return {"v3_user": user, "auth_proto": auth_proto, "auth_key": auth_key,
            "priv_proto": priv_proto, "priv_key": priv_key}


def clean_snmp(v, old=None):
    """{version, community | v3_user / auth / priv, probe, vendor} as a JSON string.

    A blank community or blank v3 key keeps the saved one. Version 3 does not use a community.
    """
    if isinstance(v, str):
        try:
            v = json.loads(v or "{}")
        except ValueError:
            v = {}
    v = _snmp_unseal(v if isinstance(v, dict) else {})
    prev = {}
    if old:
        try:
            prev = _snmp_unseal(json.loads(old) if isinstance(old, str) else dict(old))
        except ValueError:
            prev = {}
    version = "3" if str(v.get("version") or prev.get("version") or "") == "3" else "2c"
    community = ""
    if version == "2c":
        community = str(v.get("community") or "").strip() or str(prev.get("community") or "")
        if not RE_COMMUNITY.match(community):
            raise ValidationError("请填写 SNMP 只读团体字（1–64 个可见字符，不含空格）")
    probe = str(v.get("probe") or "").strip()
    if probe and not RE_ID.match(probe):
        raise ValidationError("探针服务器无效")
    vendor = str(v.get("vendor") or "")
    if vendor not in SNMP_VENDORS:
        raise ValidationError("设备厂商无效")
    out = {"version": version, "community": community, "probe": probe, "vendor": vendor}
    if version == "3":
        out.update(_clean_v3(v, prev))
    return json.dumps(_snmp_seal(out))


RE_TPL_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")


RE_URL = re.compile(r"^https?://[^\s/$.?#][^\s]{0,300}$", re.I)
RE_DNSNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}\.?$")


def _b(v):
    return v in (True, 1, "1", "true")


def clean_device(v, old=None):
    """Generic multi-protocol device (v2.12) as a JSON string:
    {snmp_on, community, probe, template, ping, tcp, http, http_base, dns, ntp, modbus, auth}.
    Secrets (community, auth.password) left blank keep the saved values."""
    if isinstance(v, str):
        try:
            v = json.loads(v or "{}")
        except ValueError:
            v = {}
    v = _snmp_unseal(v if isinstance(v, dict) else {})
    try:
        prev = _snmp_unseal((json.loads(old) if isinstance(old, str) else dict(old)) if old else {})
    except ValueError:
        prev = {}
    snmp_on = _b(v.get("snmp_on"))
    version = "3" if str(v.get("version") or prev.get("version") or "") == "3" else "2c"
    community = ""
    if snmp_on and version == "2c":
        community = str(v.get("community") or "").strip() or str(prev.get("community") or "")
        if not RE_COMMUNITY.match(community):
            raise ValidationError("请填写 SNMP 只读团体字（1–64 个可见字符，不含空格）")
    template = str(v.get("template") or "").strip()
    if template and not RE_TPL_ID.match(template):
        raise ValidationError("监控模板无效")
    tcp = v.get("tcp") or []
    if isinstance(tcp, str):
        tcp = [x for x in re.split(r"[\s,，]+", tcp) if x]
    ports = []
    for x in tcp if isinstance(tcp, list) else []:
        try:
            n = int(x)
        except (TypeError, ValueError):
            raise ValidationError("TCP 端口格式不正确：%s" % x)
        if not 1 <= n <= 65535:
            raise ValidationError("TCP 端口必须在 1~65535 之间")
        if n not in ports:
            ports.append(n)
    if len(ports) > 10:
        raise ValidationError("TCP 端口最多 10 个")
    http = v.get("http") or {}
    if isinstance(http, str):
        http = {"url": http} if http.strip() else {}
    if http.get("url"):
        url = str(http["url"]).strip()
        if not RE_URL.match(url):
            raise ValidationError("HTTP 检查地址格式不正确（http:// 或 https:// 开头）")
        try:
            st = int(http.get("status") or 0)
        except (TypeError, ValueError):
            st = -1
        if st and not 100 <= st <= 599:
            raise ValidationError("期望的 HTTP 状态码无效")
        kw = str(http.get("keyword") or "")[:100]
        http = {"url": url, "status": st, "keyword": kw, "verify": http.get("verify", True) not in (False, 0, "0", "false")}
    else:
        http = {}
    base = str(v.get("http_base") or "").strip().rstrip("/")
    if base and not RE_URL.match(base):
        raise ValidationError("HTTP 接口地址格式不正确（http:// 或 https:// 开头）")
    dns = str(v.get("dns") or "").strip()
    if dns and not RE_DNSNAME.match(dns):
        raise ValidationError("DNS 检查的域名格式不正确")
    mb = v.get("modbus") or {}
    if mb:
        try:
            mport, unit = int(mb.get("port") or 502), int(mb.get("unit") if mb.get("unit") not in (None, "") else 1)
        except (TypeError, ValueError):
            raise ValidationError("Modbus 端口或从站地址格式不正确")
        if not (1 <= mport <= 65535 and 0 <= unit <= 255):
            raise ValidationError("Modbus 端口 1~65535，从站地址 0~255")
        mb = {"port": mport, "unit": unit}
    auth = v.get("auth") or {}
    pauth = prev.get("auth") or {}
    user = str(auth.get("user") or "").strip()
    if len(user) > 64 or any(ch in user for ch in "\r\n\x00"):
        raise ValidationError("设备账号格式不正确")
    password = str(auth.get("password") or "") or (str(pauth.get("password") or "") if user and user == pauth.get("user") else "")
    if len(password) > 128:
        raise ValidationError("设备密码太长")
    auth = {"user": user, "password": password} if user else {}
    if user and auth.get("user") is not None:
        sch = str((v.get("auth") or {}).get("scheme") or "").strip()
        if sch and not RE_AUTH_SCHEME.match(sch):
            raise ValidationError("HTTP 认证方式无效（basic、bearer 或 header:请求头名）")
        if sch:
            auth["scheme"] = sch
    db = clean_db(v.get("db"), prev.get("db"))
    items_on = v.get("items_on")
    if items_on is None:                                                # not sent: keep the choice, or the engine's defaults
        items_on = prev.get("items_on")
        if items_on is None and db and db.get("engine") and template == "db-" + db["engine"]:
            import dbtemplates
            e = dbtemplates.engine(db["engine"])
            if e and e.get("off"):
                items_on = [i["key"] for i in e["items"] if i["key"] not in e["off"]]
    if isinstance(items_on, str):
        items_on = [x for x in re.split(r"[\s,，]+", items_on) if x]
    items_on = [str(x).strip().lower() for x in (items_on or []) if RE_ITEM_KEY.match(str(x).strip().lower())][:60]
    thr = {}
    for k, pair in ((v.get("thr") or {}) if isinstance(v.get("thr"), dict) else {}).items():
        k = str(k).strip().lower()
        if not RE_ITEM_KEY.match(k) or not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        w, c = _num(pair[0], "警告值"), _num(pair[1], "严重值")
        if w is not None or c is not None:
            thr[k] = [w, c]
    ping, ntp = _b(v.get("ping")), _b(v.get("ntp"))
    if not (snmp_on or ping or ports or http or dns or ntp or template):
        raise ValidationError("请至少选择一种检测方式（SNMP、Ping、TCP、HTTP、DNS、NTP）或一个监控模板")
    probe = str(v.get("probe") or "").strip()
    if probe and not RE_ID.match(probe):
        raise ValidationError("探针服务器无效")
    out = {"snmp_on": snmp_on, "version": version, "community": community, "probe": probe, "template": template,
           "ping": ping, "tcp": ports, "http": http, "http_base": base, "dns": dns, "ntp": ntp, "modbus": mb,
           "auth": auth}
    if version == "3":                                                      # 2.37.0: USM 用户与密钥
        if snmp_on:
            out.update(_clean_v3(v, prev))
        else:                                                              # 关掉 SNMP 时保留已保存的 v3 配置
            for k in ("v3_user", "auth_proto", "auth_key", "priv_proto", "priv_key"):
                if prev.get(k):
                    out[k] = prev[k]
    if db:
        out["db"] = db
    if items_on:
        out["items_on"] = items_on
    if thr:
        out["thr"] = thr
    for k in ("vendor_cli", "cli_on"):                                  # 1.6.7 network devices over SSH
        if v.get(k) not in (None, ""):
            out[k] = str(v[k])[:20] if k == "vendor_cli" else _b(v[k])
    return json.dumps(_snmp_seal(out))


DB_PROTOS = ("mysql", "pg", "redis", "memcached", "http", "command", "cloud")
RE_AUTH_SCHEME = re.compile(r"^(basic|bearer|token|header:[A-Za-z0-9-]{1,40})$")


def clean_db(v, prev=None):
    """1.6.7 database connection of a monitored database: {engine, proto, port, user, password, database, tls, scheme}.
    A blank password keeps the saved one (same user)."""
    if not isinstance(v, dict) or not v.get("engine"):
        return {}
    prev = prev if isinstance(prev, dict) else {}
    engine = str(v.get("engine") or "").strip().lower()
    if not RE_TPL_ID.match(engine):
        raise ValidationError("数据库类型无效")
    proto = str(v.get("proto") or "").strip()
    if proto not in DB_PROTOS:
        raise ValidationError("数据库连接协议无效")
    try:
        port = int(v.get("port") or 0)
    except (TypeError, ValueError):
        port = -1
    if not 0 <= port <= 65535:
        raise ValidationError("数据库端口必须在 1~65535 之间")
    user = str(v.get("user") or "").strip()
    if len(user) > 64 or any(ch in user for ch in "\r\n\x00\"'`$\\"):
        raise ValidationError("数据库账号格式不正确")
    password = str(v.get("password") or "") or (str(prev.get("password") or "") if user == prev.get("user") else "")
    if len(password) > 256 or any(ch in password for ch in "\r\n\x00"):
        raise ValidationError("数据库密码太长或含换行")
    database = str(v.get("database") or "").strip()
    if len(database) > 200 or any(ch in database for ch in "\r\n\x00\"'`$;|&<>\\"):
        raise ValidationError("数据库名 / 服务名 / 文件路径格式不正确（不能含引号、$ ; | & < > 等字符）")
    scheme = str(v.get("scheme") or "").strip()
    if scheme and not RE_AUTH_SCHEME.match(scheme):
        raise ValidationError("HTTP 认证方式无效（basic、bearer 或 header:请求头名）")
    out = {"engine": engine, "proto": proto, "port": port, "user": user, "password": password, "database": database,
           "tls": _b(v.get("tls"))}
    if scheme:
        out["scheme"] = scheme
    return out


# ------------------------------------------------------------------ monitoring templates (v2.12)
ITEM_TYPES = ("gauge", "counter", "text", "status")
RE_OID = re.compile(r"^\.?1(\.\d{1,10}){2,40}$")
RE_ITEM_KEY = re.compile(r"^[a-z0-9_]{1,24}$")


def _num(v, what):
    if v in (None, ""):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise ValidationError("%s 必须是数字" % what)
    if f != f or abs(f) > 1e15:
        raise ValidationError("%s 超出范围" % what)
    return f


def clean_template(data, existing_id=None):
    """Validate a monitoring template. Raises ValidationError."""
    tid = existing_id or str(data.get("id", "")).strip().lower()
    if not RE_TPL_ID.match(tid):
        raise ValidationError("模板 ID 只能用小写字母、数字和连字符，2~32 位，如 ups-apc")
    name = str(data.get("name", "")).strip()
    if not name or len(name) > 40:
        raise ValidationError("模板名称不能为空，最长 40 个字")
    descr = str(data.get("descr", "") or "").strip()
    if len(descr) > 300:
        raise ValidationError("模板说明最长 300 个字")
    items = data.get("items")
    if not isinstance(items, list) or not items:
        raise ValidationError("模板至少需要 1 个监控项")
    if len(items) > 40:
        raise ValidationError("模板最多 40 个监控项")
    out, keys = [], set()
    for n, it in enumerate(items, 1):
        if not isinstance(it, dict):
            raise ValidationError("第 %d 个监控项格式错误" % n)
        key = str(it.get("key") or "").strip().lower()
        if not RE_ITEM_KEY.match(key):
            raise ValidationError("第 %d 个监控项的标识只能用小写字母、数字和下划线（最长 24 位）" % n)
        if key in keys:
            raise ValidationError("监控项标识重复：%s" % key)
        keys.add(key)
        nm = str(it.get("name") or "").strip()
        if not nm or len(nm) > 40:
            raise ValidationError("监控项 %s 的名称不能为空，最长 40 个字" % key)
        proto = str(it.get("proto") or "snmp")
        if proto not in ITEM_PROTOS:
            raise ValidationError("监控项 %s 的协议无效（snmp / http / modbus / command / sql / redis / memcached）" % key)
        x = {"key": key, "name": nm, "proto": proto, "table": False}
        if proto == "snmp":
            for f, what in (("oid", "OID"), ("label_oid", "名称列 OID"), ("pct_of", "百分比分母 OID")):
                o = str(it.get(f) or "").strip()
                if f == "oid" and not o:
                    raise ValidationError("监控项 %s 缺少 OID" % key)
                if o and not RE_OID.match(o):
                    raise ValidationError("监控项 %s 的%s格式不正确（数字点分，如 1.3.6.1.2.1.1.3.0）" % (key, what))
                if o:
                    x[f] = o.strip(".")
            x["table"] = _b(it.get("table"))
            if not x["table"]:
                x.pop("label_oid", None)
        else:
            x.update(_clean_proto_item(key, proto, it))
        t = str(it.get("type") or "gauge")
        if t not in ITEM_TYPES:
            raise ValidationError("监控项 %s 的类型无效" % key)
        x["type"] = t
        unit = str(it.get("unit") or "").strip()
        if len(unit) > 12:
            raise ValidationError("监控项 %s 的单位最长 12 个字" % key)
        x["unit"] = unit
        if t in ("gauge", "counter"):
            scale = _num(it.get("scale"), "监控项 %s 的倍数" % key)
            x["scale"] = 1.0 if scale in (None, 0) else scale
            warn, crit = _num(it.get("warn"), "警告值"), _num(it.get("crit"), "严重值")
            cmp_ = str(it.get("cmp") or ">")
            if cmp_ not in (">", "<"):
                raise ValidationError("监控项 %s 的比较方式无效" % key)
            if warn is not None and crit is not None and ((cmp_ == ">" and warn > crit) or (cmp_ == "<" and warn < crit)):
                raise ValidationError("监控项 %s：%s" % (key, "警告值不能大于严重值" if cmp_ == ">" else "“低于”比较时警告值不能小于严重值"))
            x.update(cmp=cmp_, warn=warn, crit=crit)
        else:
            x.pop("pct_of", None)
        if t == "status":
            m = it.get("map") or {}
            if isinstance(m, str):
                m = dict(p.split("=", 1) for p in re.split(r"[,，;；]\s*", m) if "=" in p)
            if not isinstance(m, dict) or len(m) > 30:
                raise ValidationError("监控项 %s 的状态说明格式错误" % key)
            x["map"] = {str(k).strip()[:20]: str(v).strip()[:24] for k, v in m.items() if str(k).strip()}
            ok = it.get("ok") or []
            if isinstance(ok, str):
                ok = [p for p in re.split(r"[\s,，]+", ok) if p]
            x["ok"] = [str(o)[:20] for o in ok][:20]
            lv = str(it.get("level") or "warn")
            if lv not in ("warn", "crit"):
                raise ValidationError("监控项 %s 的告警级别无效" % key)
            x["level"] = lv
        out.append(x)
    return {"id": tid, "name": name, "descr": descr, "items": out}


ITEM_PROTOS = ("snmp", "http", "modbus", "command", "sql", "redis", "memcached", "meta")
HTTP_PARSE = ("json", "regex", "status", "time", "text", "prom", "jcount")
CMD_PARSE = ("number", "regex", "json", "text", "lines", "prom")
SQL_PARSE = ("value", "kv", "count", "sum", "countif", "max", "meta")
MODBUS_TYPES = ("u16", "i16", "u32", "i32", "f32", "bool")


def _clean_proto_item(key, proto, it):
    x = {}
    if proto == "http":
        path = str(it.get("path") or "").strip()
        if not path or len(path) > 300 or not (path.startswith("/") or RE_URL.match(path)) or any(c in path for c in " \r\n"):
            raise ValidationError("监控项 %s 的 HTTP 路径应以 / 开头（相对设备的接口地址）或为完整网址" % key)
        parse = str(it.get("parse") or "json")
        if parse not in HTTP_PARSE:
            raise ValidationError("监控项 %s 的解析方式无效" % key)
        x.update(path=path, parse=parse, verify=it.get("verify", True) not in (False, 0, "0", "false"))
        hdr = str(it.get("hdr") or "").strip()
        if hdr:
            if len(hdr) > 200 or ":" not in hdr or any(c in hdr for c in "\r\n\x00"):
                raise ValidationError("监控项 %s 的附加请求头格式应为 名称: 值" % key)
            x["hdr"] = hdr
        body = str(it.get("body") or "")
        if body:
            if len(body) > 2000 or "\x00" in body:
                raise ValidationError("监控项 %s 的请求内容最长 2000 字" % key)
            x["body"] = body
    elif proto == "modbus":
        try:
            fc, addr = int(it.get("fc") or 3), int(it.get("addr"))
        except (TypeError, ValueError):
            raise ValidationError("监控项 %s 的 Modbus 功能码或地址格式不正确" % key)
        if fc not in (1, 2, 3, 4):
            raise ValidationError("监控项 %s：只允许读功能码 1（线圈）、2（离散输入）、3（保持寄存器）、4（输入寄存器）" % key)
        if not 0 <= addr <= 65535:
            raise ValidationError("监控项 %s 的寄存器地址应在 0~65535" % key)
        dt = str(it.get("dtype") or ("bool" if fc in (1, 2) else "u16"))
        if dt not in MODBUS_TYPES:
            raise ValidationError("监控项 %s 的数据类型无效" % key)
        order = str(it.get("order") or "big")
        if order not in ("big", "little"):
            raise ValidationError("监控项 %s 的字序无效" % key)
        x.update(fc=fc, addr=addr, dtype=dt, order=order)
    elif proto in ("sql", "redis", "memcached", "meta"):
        q = str(it.get("query") or "").strip()
        parse = str(it.get("parse") or ("meta" if proto == "meta" else "value"))
        if parse not in SQL_PARSE:
            raise ValidationError("监控项 %s 的解析方式无效" % key)
        if proto != "meta" and parse != "meta":
            if not q or len(q) > 2000 or "\x00" in q:
                raise ValidationError("监控项 %s 的查询语句不能为空、最长 2000 字" % key)
            first = q.split(None, 1)[0].upper()
            if proto == "sql" and first not in ("SELECT", "SHOW", "WITH", "VALUES"):
                raise ValidationError("监控项 %s：只允许只读查询（SELECT / SHOW / WITH）" % key)
            if proto == "sql" and ";" in q.rstrip().rstrip(";"):
                raise ValidationError("监控项 %s：一次只能写一条语句" % key)
            if proto == "redis" and first not in ("INFO", "DBSIZE", "PING", "CLUSTER", "CONFIG", "MEMORY", "LATENCY", "SLOWLOG"):
                raise ValidationError("监控项 %s：Redis 只允许 INFO / DBSIZE / PING / CLUSTER INFO 等只读命令" % key)
            if proto == "redis" and first == "CONFIG" and (len(q.split()) < 2 or q.split()[1].upper() != "GET"):
                raise ValidationError("监控项 %s：Redis CONFIG 只允许 GET" % key)
        x.update(query=q if proto != "meta" else "", parse="meta" if proto == "meta" else parse)
        expr = str(it.get("expr") or "").strip()
        if len(expr) > 200:
            raise ValidationError("监控项 %s 的取值字段最长 200 字" % key)
        if parse in ("kv", "countif") and not expr:
            raise ValidationError("监控项 %s 需要填写取值字段" % key)
        x["expr"] = expr
        return x
    else:
        cmd = str(it.get("cmd") or "").strip()
        if not cmd or len(cmd) > 500 or "\n" in cmd or "\x00" in cmd:
            raise ValidationError("监控项 %s 的命令不能为空、最长 500 字、只能一行" % key)
        parse = str(it.get("parse") or "number")
        if parse not in CMD_PARSE:
            raise ValidationError("监控项 %s 的解析方式无效" % key)
        try:
            to = int(it.get("timeout") or 30)
        except (TypeError, ValueError):
            to = 30
        x.update(cmd=cmd, parse=parse, timeout=max(1, min(to, 60)))
    if x.get("parse") in ("prom", "jcount"):
        x["expr"] = str(it.get("expr") or "").strip()[:200]
        if x["parse"] == "prom" and not x["expr"]:
            raise ValidationError("监控项 %s 需要填写指标名" % key)
    if x.get("parse") in ("json", "regex"):
        expr = str(it.get("expr") or "").strip()
        if not expr or len(expr) > 200:
            raise ValidationError("监控项 %s 需要填写%s（最长 200 字）" % (key, "JSON 路径" if x["parse"] == "json" else "正则表达式"))
        if x["parse"] == "regex":
            try:
                re.compile(expr)
            except re.error as e:
                raise ValidationError("监控项 %s 的正则表达式有误：%s" % (key, e))
        x["expr"] = expr
    return x


def template_has_command(t):
    return any(i.get("proto") == "command" for i in (t or {}).get("items") or [])


def get_template(conn, tid):
    r = conn.execute("SELECT * FROM templates WHERE id=?", (tid,)).fetchone()
    if not r:
        return None
    t = dict(r)
    try:
        t["items"] = json.loads(t["items"] or "[]")
    except ValueError:
        t["items"] = []
    return t


def list_templates(conn):
    out = []
    for r in conn.execute("SELECT * FROM templates ORDER BY builtin DESC, name").fetchall():
        t = dict(r)
        try:
            t["items"] = json.loads(t["items"] or "[]")
        except ValueError:
            t["items"] = []
        out.append(t)
    return out


def template_users(conn, tid):
    return [s["id"] for s in list_servers(conn) if s["conn_type"] == "device" and snmp_of(s).get("template") == tid]


def _g(key, name, oid, unit="", warn=None, crit=None, cmp_=">", table=False, label_oid="", pct_of="", scale=1.0, t="gauge"):
    x = {"key": key, "name": name, "proto": "snmp", "oid": oid, "table": table, "type": t, "unit": unit, "scale": scale, "cmp": cmp_,
         "warn": warn, "crit": crit}
    if label_oid:
        x["label_oid"] = label_oid
    if pct_of:
        x["pct_of"] = pct_of
    return x


def _st(key, name, oid, m, ok, level="warn"):
    return {"key": key, "name": name, "proto": "snmp", "oid": oid, "table": False, "type": "status", "unit": "", "map": m, "ok": ok, "level": level}


BUILTIN_TEMPLATES = [
    {"id": "generic-snmp", "name": "通用 SNMP 设备（HOST-RESOURCES）",
     "descr": "支持 HOST-RESOURCES-MIB 的设备（多数 NAS、Linux 设备、部分存储）：CPU 各核负载、存储使用率、进程数",
     "items": [_g("cpu", "CPU 负载", "1.3.6.1.2.1.25.3.3.1.2", "%", 80, 95, table=True),
               _g("storage", "存储使用率", "1.3.6.1.2.1.25.2.3.1.6", "%", 85, 95, table=True,
                  label_oid="1.3.6.1.2.1.25.2.3.1.3", pct_of="1.3.6.1.2.1.25.2.3.1.5"),
               _g("procs", "进程数", "1.3.6.1.2.1.25.1.6.0")]},
    {"id": "ups-rfc1628", "name": "UPS（标准 UPS-MIB）",
     "descr": "支持 RFC 1628 UPS-MIB 的 UPS（多数品牌的网络管理卡可开启）：电池状态、剩余电量与时间、输入电压、负载、供电来源、告警数",
     "items": [_st("battery", "电池状态", "1.3.6.1.2.1.33.1.2.1.0", {"1": "未知", "2": "正常", "3": "电量低", "4": "电量耗尽"}, ["2"], "crit"),
               _g("charge", "剩余电量", "1.3.6.1.2.1.33.1.2.4.0", "%", 50, 20, "<"),
               _g("runtime", "剩余供电时间", "1.3.6.1.2.1.33.1.2.3.0", "分钟", 15, 5, "<"),
               _g("temp", "电池温度", "1.3.6.1.2.1.33.1.2.7.0", "°C", 40, 50),
               _g("in_volt", "输入电压", "1.3.6.1.2.1.33.1.3.3.1.3", "V", table=True),
               _st("source", "供电来源", "1.3.6.1.2.1.33.1.4.1.0",
                   {"1": "其他", "2": "无输出", "3": "市电", "4": "旁路", "5": "电池", "6": "升压", "7": "降压"}, ["3"], "crit"),
               _g("load", "输出负载", "1.3.6.1.2.1.33.1.4.4.1.5", "%", 80, 95, table=True),
               _g("alarms", "当前告警数", "1.3.6.1.2.1.33.1.6.1.0", "", 1, None)]},
    {"id": "printer", "name": "打印机（Printer-MIB）",
     "descr": "支持 Printer-MIB 的网络打印机：设备与打印机状态、各耗材剩余百分比、累计打印页数",
     "items": [_st("device", "设备状态", "1.3.6.1.2.1.25.3.2.1.5.1", {"1": "未知", "2": "运行", "3": "警告", "4": "测试", "5": "停机"}, ["2"]),
               _st("printer", "打印机状态", "1.3.6.1.2.1.25.3.5.1.1.1", {"1": "其他", "2": "未知", "3": "空闲", "4": "打印中", "5": "预热"},
                   ["3", "4", "5"]),
               _g("supplies", "耗材剩余", "1.3.6.1.2.1.43.11.1.1.9", "%", 15, 5, "<", table=True,
                  label_oid="1.3.6.1.2.1.43.11.1.1.6", pct_of="1.3.6.1.2.1.43.11.1.1.8"),
               _g("pages", "累计打印页数", "1.3.6.1.2.1.43.10.2.1.4", "页", table=True)]},
    {"id": "redfish-bmc", "name": "服务器带外管理（Redfish）",
     "descr": "iDRAC / iLO / XClarity 等支持 Redfish 的服务器带外管理口。设备上填 HTTPS 接口地址和只读账号；"
              "系统路径因厂商不同（Dell 为 System.Embedded.1，HPE / 联想多为 1），请按实际修改",
     "items": [{"key": "health", "name": "整机健康状态", "proto": "http", "path": "/redfish/v1/Systems/1", "parse": "json",
                "expr": "Status.HealthRollup", "verify": False, "table": False, "type": "status", "unit": "",
                "map": {"OK": "正常", "Warning": "警告", "Critical": "严重"}, "ok": ["OK"], "level": "crit"},
               {"key": "power", "name": "电源状态", "proto": "http", "path": "/redfish/v1/Systems/1", "parse": "json",
                "expr": "PowerState", "verify": False, "table": False, "type": "status", "unit": "",
                "map": {"On": "开机", "Off": "关机"}, "ok": ["On"], "level": "crit"},
               {"key": "model", "name": "型号", "proto": "http", "path": "/redfish/v1/Systems/1", "parse": "json",
                "expr": "Model", "verify": False, "table": False, "type": "text", "unit": ""}]},
]


def public_server(s):
    """Server row for the admin list: SNMP community masked."""
    out = dict(s)
    if s.get("snmp"):
        sn = snmp_of(s)
        c = sn.get("community") or ""
        sn["community"] = ""
        sn["community_hint"] = ((c[:1] + "…" + c[-1:]) if len(c) > 3 else "…") if c else ""
        for k in ("auth_key", "priv_key"):                              # 2.37.0: 只回报是否已设置，不回传密钥
            sn["has_" + k] = bool(sn.get(k))
            sn[k] = ""
        if isinstance(sn.get("auth"), dict) and sn["auth"]:
            sn["auth"] = {"user": sn["auth"].get("user", ""), "password": "", "has_password": bool(sn["auth"].get("password"))}
        if isinstance(sn.get("db"), dict) and sn["db"]:                  # 1.6.7: never send the database password back
            db = dict(sn["db"])
            db["has_password"] = bool(db.get("password"))
            db["password"] = ""
            sn["db"] = db
        if isinstance(sn.get("cli"), dict) and sn["cli"]:
            cli = dict(sn["cli"])
            cli["has_password"] = bool(cli.get("password"))
            cli["password"] = ""
            sn["cli"] = cli
        out["snmp"] = sn
    else:
        out["snmp"] = {}
    return out


# ------------------------------------------------------------------ Windows (OpenSSH + PowerShell), v2.10
def ps_command(script):
    """powershell -EncodedCommand ... (works whether the Windows sshd default shell is cmd or PowerShell)."""
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc


# small bootstrap: the real script arrives on stdin (long scripts would exceed the 8191-char cmd.exe limit)
PS_STDIN = ps_command("$OutputEncoding=[Text.Encoding]::UTF8;[Console]::InputEncoding=[Text.Encoding]::UTF8;"
                      "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                      "Invoke-Expression ([Console]::In.ReadToEnd())")


def run_input(argv, data, timeout=60):
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE)
    try:
        out, err = p.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out.decode("utf-8", "replace"), "timeout after %ds" % timeout
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


WIN_DEPLOY = r"""$k='%s'
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($admin){ $f=Join-Path $env:ProgramData 'ssh\administrators_authorized_keys' } else { $d=Join-Path $env:USERPROFILE '.ssh'; New-Item -ItemType Directory -Force -Path $d | Out-Null; $f=Join-Path $d 'authorized_keys' }
if(!(Test-Path $f)){ New-Item -ItemType File -Force -Path $f | Out-Null }
if(-not (Select-String -Path $f -SimpleMatch -Quiet -Pattern $k.Split(' ')[1])){ Add-Content -Path $f -Value $k -Encoding ascii }
if($admin){ icacls.exe $f /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null }
Write-Output ('MONITOR_DEPLOY_OK ' + $f)
"""
WIN_REMOVE = r"""$b='%s'
foreach($f in @((Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'),(Join-Path $env:USERPROFILE '.ssh\authorized_keys'))){
  if(Test-Path $f){ Copy-Item $f ($f + '.bak_monitor_%d') -Force; $l=Get-Content $f | Where-Object { $_ -notlike ('*' + $b + '*') }; Set-Content -Path $f -Value $l -Encoding ascii }
}
Write-Output MONITOR_REMOVED
"""


# ------------------------------------------------------------------ servers
RE_WATCH_SVC = re.compile(r"^[A-Za-z0-9@._:-]{1,120}$")
RE_WATCH_CTR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
RE_WATCH_IF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./:()-]{0,63}$")       # v2.10: interface / VPN tunnel names


def watch_of(server):
    """{"services": [...], "containers": [...]} — names were validated when saved; re-checked here."""
    try:
        w = json.loads(server.get("watch") or "{}")
    except ValueError:
        w = {}
    return {"services": [x for x in w.get("services", []) if RE_WATCH_SVC.match(str(x))][:50],
            "containers": [x for x in w.get("containers", []) if RE_WATCH_CTR.match(str(x))][:50],
            "ifaces": [x for x in w.get("ifaces", []) if RE_WATCH_IF.match(str(x))][:100],
            "vpns": [x for x in w.get("vpns", []) if RE_WATCH_IF.match(str(x))][:50]}


def list_servers(conn, enabled_only=False):
    sql = "SELECT * FROM servers" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY sort, id"
    return [dict(r) for r in conn.execute(sql).fetchall()]


def get_server(conn, sid):
    row = conn.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    return dict(row) if row else None


def jump_users_of(conn, server):
    """Other servers that use this server as their jump host."""
    out = []
    for s in list_servers(conn):
        m = RE_JUMP.match(s["jump"] or "")
        if s["id"] != server["id"] and m and m.group(2) == server["host"]:
            out.append(s["id"])
    return out


def probe_users_of(conn, server):
    """Network devices that are polled through this server (v2.10)."""
    return [s["id"] for s in list_servers(conn) if s["conn_type"] in PROBED_TYPES and snmp_of(s).get("probe") == server["id"]]


def request_collect(conn):
    set_meta(conn, "collect_now", str(int(time.time())))
    conn.commit()


# ------------------------------------------------------------------ ssh
def _jump_parts(jump):
    m = RE_JUMP.match(jump)
    return m.group(1), m.group(2), int(m.group(3) or 22)


def _ssh_ctl_dir():
    """2.50: directory for SSH control sockets (0700); None when it cannot be used, then no reuse."""
    try:
        os.makedirs(SSH_CTL_DIR, mode=0o700, exist_ok=True)
        st = os.stat(SSH_CTL_DIR)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            os.chmod(SSH_CTL_DIR, 0o700)
        return SSH_CTL_DIR if os.access(SSH_CTL_DIR, os.W_OK) else None
    except OSError:
        return None


def ssh_cmd(server, remote_cmd, use_key=True, strict=True, timeout=15, reuse=0):
    """Build an ssh argv. The jump host (if any) is reached with the monitor key via ProxyCommand,
    so no ~/.ssh/config entry is needed.
    reuse (2.50): keep the connection open for that many idle seconds and share it between commands
    (ControlMaster/ControlPersist, OpenSSH 5.6+). Only for key logins without a jump host: a ProxyCommand
    started by a persistent master would keep the caller's stderr pipe open."""
    hk = "yes" if strict else "no"
    argv = [SSH_BIN, "-o", "ConnectTimeout=%d" % timeout, "-o", "ServerAliveInterval=5",
            "-o", "StrictHostKeyChecking=" + hk, "-o", "UserKnownHostsFile=" + KNOWN_HOSTS,
            "-p", str(server["port"])]
    if use_key:
        argv += ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", KEY_PATH]
    if reuse and use_key and strict and not server.get("jump"):
        ctl = _ssh_ctl_dir()
        if ctl:
            argv += ["-o", "ControlMaster=auto", "-o", "ControlPath=" + os.path.join(ctl, "%C"),
                     "-o", "ControlPersist=%d" % max(30, min(int(reuse), 3600))]
    if server.get("jump"):
        ju, jh, jp = _jump_parts(server["jump"])
        proxy = " ".join([shlex.quote(SSH_BIN), "-i", shlex.quote(KEY_PATH), "-o", "IdentitiesOnly=yes",
                          "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=" + hk,
                          "-o", "UserKnownHostsFile=" + shlex.quote(KNOWN_HOSTS),
                          "-o", "ConnectTimeout=%d" % timeout, "-p", str(jp),
                          "-W", "%h:%p", shlex.quote("%s@%s" % (ju, jh))])
        argv += ["-o", "ProxyCommand=" + proxy]
    argv += ["%s@%s" % (server["user"], server["host"]), remote_cmd]
    return argv


def run(argv, timeout=60, env=None, stdin_devnull=True, new_session=False, input=None):
    """input (1.6.7): bytes written to stdin, e.g. a script with secrets that must not appear in any argv."""
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL if stdin_devnull else None,
                             env=env, start_new_session=new_session)
    except OSError as e:                                 # 2.52.1：程序未安装（如 ssh-keygen）时按返回码报告，不让页面 500
        return 127, "", "%s: %s" % (argv[0] if argv else "", e.strerror or e)
    try:
        out, err = p.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out.decode("utf-8", "replace"), "timeout after %ds" % timeout
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def explain_ssh_error(err):
    e = (err or "").lower()
    if "host key verification failed" in e or "remote host identification has changed" in e:
        return "主机指纹不匹配或尚未信任（可在“监控对象”中点“信任指纹”）"
    if "permission denied" in e:
        return "认证被拒绝：密码错误，或该账号不允许此方式登录"
    if "timed out" in e or "timeout" in e:
        return "连接超时：检查地址、端口、防火墙或跳板机"
    if "connection refused" in e:
        return "连接被拒绝：端口不对或 SSH 服务未运行"
    if "could not resolve" in e or "name or service not known" in e:
        return "域名无法解析"
    if "no route to host" in e or "network is unreachable" in e:
        return "网络不可达"
    return (err or "未知错误").strip().splitlines()[-1][:200] if (err or "").strip() else "未知错误"


def public_key():
    path = KEY_PATH + ".pub"
    if os.path.isfile(path):
        with open(path) as f:
            return f.read().strip()
    rc, out, _ = run([SSH_KEYGEN, "-y", "-f", KEY_PATH], timeout=10)
    return out.strip() if rc == 0 else ""


def test_connection(server):
    if server["conn_type"] == "agent":                 # 1.7: online means "reported recently", no SSH involved
        import hostagent
        return hostagent.agent_status(server)
    if server["conn_type"] == "device":
        import snmp_probe
        return snmp_probe.test_device(server)
    if server["conn_type"] == "snmp":
        import snmp_probe
        ok, d, err = snmp_probe.poll_server(server, quick=True)
        if not ok:
            return False, err
        return True, "SNMP 正常（%s%s，响应 %d ms）" % (d.get("sys_name") or "-", "，" + snmp_probe.VENDOR_LABEL.get(d.get("vendor"), "")
                                                     if d.get("vendor") else "", d.get("rtt_ms") or 0)
    if server["conn_type"] == "windows":
        rc, out, err = run(ssh_cmd(server, ps_command("Write-Output ('MONITOR_OK ' + $env:COMPUTERNAME)")), timeout=40)
        if rc == 0 and "MONITOR_OK" in out:
            return True, "连接正常（Windows 主机名 %s）" % out.replace("MONITOR_OK", "").strip()
        return False, explain_ssh_error(err) or (out.strip()[:200] or "PowerShell 无输出")
    if server["conn_type"] == "local":
        rc, out, err = run(["/bin/sh", "-c", "hostname"], timeout=10)
        return rc == 0, ("本机：" + out.strip()) if rc == 0 else explain_ssh_error(err)
    rc, out, err = run(ssh_cmd(server, "echo MONITOR_OK; hostname"), timeout=40)
    if rc == 0 and "MONITOR_OK" in out:
        return True, "连接正常（主机名 %s）" % out.replace("MONITOR_OK", "").strip()
    return False, explain_ssh_error(err)


def deploy_key(server, password):
    """Log in once with the given password and append the monitor public key to authorized_keys.
    The password is passed to ssh through SSH_ASKPASS (never on a command line, never stored or logged)."""
    pub = public_key()
    if not pub or len(pub.split()) < 2:
        return False, "找不到监控公钥（%s.pub）" % KEY_PATH
    body = pub.split()[1]
    if server["conn_type"] == "windows":
        remote = ps_command(WIN_DEPLOY % pub.replace("'", ""))
    else:
        remote = None
    remote = remote or ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && chmod 700 ~/.ssh && "
              "chmod 600 ~/.ssh/authorized_keys && "
              "(grep -qF %s ~/.ssh/authorized_keys || echo %s >> ~/.ssh/authorized_keys) && "
              "(command -v restorecon >/dev/null 2>&1 && restorecon -R ~/.ssh >/dev/null 2>&1; true) && "
              "echo MONITOR_DEPLOY_OK") % (shlex.quote(body), shlex.quote(pub))
    fd, askpass = tempfile.mkstemp(prefix="monitor-askpass-", dir=os.environ.get("MONITOR_TMP") or None)
    try:
        with os.fdopen(fd, "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$MONITOR_DEPLOY_PW"\n')
        os.chmod(askpass, 0o700)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": os.environ.get("HOME", "/root"),
               "DISPLAY": ":0", "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force",
               "MONITOR_DEPLOY_PW": password}
        argv = ssh_cmd(server, remote, use_key=False, strict=False)
        argv[1:1] = ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=keyboard-interactive,password",
                     "-o", "NumberOfPasswordPrompts=1"]
        # new session = no controlling terminal, so ssh asks SSH_ASKPASS for the password (OpenSSH 7.4+)
        rc, out, err = run(argv, timeout=60, env=env, new_session=True)
    finally:
        try:
            os.remove(askpass)
        except OSError:
            pass
    if rc == 0 and "MONITOR_DEPLOY_OK" in out:
        return True, "监控公钥已写入 %s@%s 的 authorized_keys" % (server["user"], server["host"])
    return False, explain_ssh_error(err)


def remove_key(server):
    """Remove the monitor public key from the target (uses the key itself). Keeps a backup."""
    pub = public_key()
    if not pub:
        return False, "找不到监控公钥"
    body = pub.split()[1]
    if server["conn_type"] == "windows":
        rc, out, err = run(ssh_cmd(server, ps_command(WIN_REMOVE % (body.replace("'", ""), int(time.time())))), timeout=40)
        if "MONITOR_REMOVED" in out:
            return True, "已从 Windows 服务器移除监控公钥（原文件已备份）"
        return False, explain_ssh_error(err)
    f = "~/.ssh/authorized_keys"
    remote = ("f=%s; cp -p $f $f.bak_monitor_%d && grep -vF %s $f.bak_monitor_%d > $f; "
              "echo MONITOR_REMOVED") % (f, int(time.time()), shlex.quote(body), int(time.time()))
    rc, out, err = run(ssh_cmd(server, remote), timeout=40)
    if "MONITOR_REMOVED" in out:
        return True, "已从目标服务器移除监控公钥（原文件已备份）"
    return False, explain_ssh_error(err)


def _kh_names(server):
    return [server["host"]] if server["port"] == 22 else ["[%s]:%d" % (server["host"], server["port"])]


def host_fingerprint(server):
    for name in _kh_names(server):
        rc, out, _ = run([SSH_KEYGEN, "-F", name, "-l", "-f", KNOWN_HOSTS], timeout=10)
        lines = [l for l in out.splitlines() if l and not l.startswith("#")]
        if rc == 0 and lines:
            return " ; ".join(" ".join(l.split()[1:3]) for l in lines)
    return ""


def ssh_ctl_reset():
    """2.50: drop the shared SSH connections (sockets only; an idle master exits after ControlPersist)."""
    try:
        for name in os.listdir(SSH_CTL_DIR):
            try:
                os.unlink(os.path.join(SSH_CTL_DIR, name))
            except OSError:
                pass
    except OSError:
        pass


def trust_host_key(server):
    """Forget the stored host key and accept the one the server presents now (trust on first use)."""
    ssh_ctl_reset()                                   # a host key change must not ride on an old connection
    for name in _kh_names(server):
        run([SSH_KEYGEN, "-R", name, "-f", KNOWN_HOSTS], timeout=10)
    rc, out, err = run(ssh_cmd(server, "echo MONITOR_OK", strict=False), timeout=40)
    fp = host_fingerprint(server)
    if fp:
        return True, "已信任当前主机指纹：" + fp + ("" if rc == 0 else "（但登录失败：%s）" % explain_ssh_error(err))
    return False, explain_ssh_error(err)
