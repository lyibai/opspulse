#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""逻辑多租户（v2.42）：租户档案、归属校验、对象配额与审计归属。

tenant_id=0 始终表示平台对象，旧数据库升级后保持原有行为。平台管理员可跨租户管理；
其他账号（包括租户管理员）只能访问自己的租户。
"""
import re
import time

import monitor_db as mdb

RE_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")
TENANT_TABLES = ("users", "servers", "sites", "audit_log", "alert_events")


class TenantError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status, self.message = status, message


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS tenants (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
        quota INTEGER NOT NULL DEFAULT 0, notify_email TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)""")
    for table in TENANT_TABLES:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table).fetchall()]
        if "tenant_id" not in cols:
            conn.execute("ALTER TABLE %s ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0" % table)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_%s_tenant ON %s(tenant_id)" % (table, table))


def _row(row):
    d = dict(row)
    d["tenant_id"] = int(d.get("tenant_id") or 0)
    d["quota"] = int(d.get("quota") or 0)
    d["enabled"] = bool(d.get("enabled", 1))
    return d


def get(conn, tenant_id):
    try:
        tid = int(tenant_id or 0)
    except (TypeError, ValueError):
        return None
    if tid <= 0:
        return None
    row = conn.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()
    return _row(row) if row else None


def usage(conn, tenant_id):
    tid = int(tenant_id or 0)
    servers = conn.execute("SELECT COUNT(*) FROM servers WHERE tenant_id=?", (tid,)).fetchone()[0]
    sites = conn.execute("SELECT COUNT(*) FROM sites WHERE tenant_id=?", (tid,)).fetchone()[0]
    users = conn.execute("SELECT COUNT(*) FROM users WHERE tenant_id=?", (tid,)).fetchone()[0]
    return {"servers": int(servers), "sites": int(sites), "objects": int(servers + sites), "users": int(users)}


def list_tenants(conn, with_usage=True):
    ensure_schema(conn)
    out = []
    for row in conn.execute("SELECT * FROM tenants ORDER BY name, id").fetchall():
        item = _row(row)
        if with_usage:
            item.update(usage(conn, item["id"]))
        out.append(item)
    return out


def options(conn):
    return [{"id": t["id"], "name": t["name"], "enabled": t["enabled"]} for t in list_tenants(conn, False)]


def clean(data, existing=None):
    cur = existing or {"name": "", "note": "", "quota": 0, "notify_email": "", "enabled": 1}
    name = str(data.get("name", cur["name"]) or "").strip()
    if not 1 <= len(name) <= 60 or re.search(r"[\x00-\x1f/\\]", name):
        raise mdb.ValidationError("租户名称需为 1–60 个字符，不能包含控制字符或斜杠")
    note = str(data.get("note", cur["note"]) or "").strip()
    if len(note) > 200:
        raise mdb.ValidationError("租户备注最长 200 个字")
    try:
        quota = int(data.get("quota", cur["quota"]))
    except (TypeError, ValueError):
        raise mdb.ValidationError("对象配额必须是整数")
    if not 0 <= quota <= 1000000:
        raise mdb.ValidationError("对象配额范围为 0–1000000，0 表示不限")
    email = str(data.get("notify_email", cur["notify_email"]) or "").strip()
    if email and not RE_EMAIL.match(email):
        raise mdb.ValidationError("租户通知邮箱格式不正确")
    enabled = 1 if data.get("enabled", cur["enabled"]) in (True, 1, "1", "true") else 0
    return {"name": name, "note": note, "quota": quota, "notify_email": email, "enabled": enabled}


def save(conn, data, tenant_id=None):
    ensure_schema(conn)
    existing = get(conn, tenant_id) if tenant_id else None
    if tenant_id and not existing:
        raise TenantError(404, "租户不存在")
    cfg = clean(data, existing)
    duplicate = conn.execute("SELECT id FROM tenants WHERE lower(name)=lower(?) AND id<>?",
                             (cfg["name"], existing["id"] if existing else 0)).fetchone()
    if duplicate:
        raise mdb.ValidationError("已有同名租户")
    if existing and cfg["quota"] and cfg["quota"] < usage(conn, existing["id"])["objects"]:
        raise mdb.ValidationError("新配额低于当前对象数，请先移出或删除对象")
    if existing:
        conn.execute("UPDATE tenants SET name=?, note=?, quota=?, notify_email=?, enabled=? WHERE id=?",
                     (cfg["name"], cfg["note"], cfg["quota"], cfg["notify_email"], cfg["enabled"], existing["id"]))
        tid = existing["id"]
        if existing["enabled"] and not cfg["enabled"]:
            conn.execute("UPDATE sessions SET revoked=1 WHERE username IN (SELECT username FROM users WHERE tenant_id=?)", (tid,))
    else:
        cur = conn.execute("INSERT INTO tenants(name,note,quota,notify_email,enabled,created_at) VALUES(?,?,?,?,?,?)",
                           (cfg["name"], cfg["note"], cfg["quota"], cfg["notify_email"], cfg["enabled"], int(time.time())))
        tid = cur.lastrowid
    conn.commit()
    return get(conn, tid)


def delete(conn, tenant_id):
    tenant = get(conn, tenant_id)
    if not tenant:
        raise TenantError(404, "租户不存在")
    use = usage(conn, tenant["id"])
    if use["objects"] or use["users"]:
        raise mdb.ValidationError("租户内还有 %d 个对象、%d 个账号，请先移走或删除" % (use["objects"], use["users"]))
    try:
        reports = conn.execute("SELECT COUNT(*) FROM report_defs WHERE tenant_id=?", (tenant["id"],)).fetchone()[0]
    except Exception:
        reports = 0
    if reports:
        raise mdb.ValidationError("租户内还有 %d 份报表，请先删除" % reports)
    conn.execute("DELETE FROM tenants WHERE id=?", (tenant["id"],))
    conn.commit()


def is_platform_admin(user):
    return bool(user and user.get("role") == "admin" and int(user.get("tenant_id") or 0) == 0)


def assignment(conn, user, data, current=None):
    """返回对象 / 账号应属的租户；只有平台管理员能指定或改变归属。"""
    old = int((current or {}).get("tenant_id") or 0)
    own = int(user.get("tenant_id") or 0)
    given = data.get("tenant_id", old if current is not None else own)
    try:
        tid = int(given or 0)
    except (TypeError, ValueError):
        raise TenantError(400, "租户归属无效")
    if tid < 0:
        raise TenantError(400, "租户归属无效")
    if not is_platform_admin(user):
        if tid != own or (current is not None and old != own):
            raise TenantError(403, "只能管理本租户的对象和账号")
        tid = own
    if tid:
        tenant = get(conn, tid)
        if not tenant:
            raise TenantError(400, "所选租户不存在")
        if not tenant["enabled"] and (not current or old != tid):
            raise TenantError(400, "所选租户已停用，不能移入新对象或账号")
    return tid


def check_quota(conn, tenant_id, current=None, changing=False):
    """创建或跨租户移入一个服务器 / 网站时校验配额；同租户编辑不重复计数。"""
    tid = int(tenant_id or 0)
    if not tid or (current is not None and not changing):
        return
    tenant = get(conn, tid)
    if not tenant or not tenant["quota"]:
        return
    used = usage(conn, tid)["objects"]
    if used + 1 > tenant["quota"]:
        raise mdb.ValidationError("租户「%s」对象配额为 %d，当前已有 %d 个；请提高配额或先移出对象" %
                                  (tenant["name"], tenant["quota"], used))


def target_tenant(conn, target):
    target = str(target or "")
    try:
        if target.startswith("site:"):
            row = conn.execute("SELECT tenant_id FROM sites WHERE id=?", (int(target[5:]),)).fetchone()
        elif target.startswith("trace:"):
            row = conn.execute("SELECT tenant_id FROM trace_rules WHERE id=?", (int(target[6:]),)).fetchone()
        elif target and not target.startswith(("cloud:", "node:", "_", "*")):
            row = conn.execute("SELECT tenant_id FROM servers WHERE id=?", (target,)).fetchone()
            if not row:
                row = conn.execute("SELECT tenant_id FROM users WHERE username=?", (target,)).fetchone()
        else:
            row = None
    except (TypeError, ValueError):
        row = None
    return int(row[0] or 0) if row else 0


def audit_tenant(conn, username, action, target):
    row = conn.execute("SELECT tenant_id FROM users WHERE username=?", (username or "",)).fetchone()
    if row and int(row[0] or 0):
        return int(row[0] or 0)
    tid = target_tenant(conn, target)
    if tid:
        return tid
    if str(action or "").startswith("tenant_") and str(target or "").isdigit():
        return int(target)
    return 0


def notification_email(conn, tenant_id):
    tenant = get(conn, tenant_id)
    return tenant["notify_email"] if tenant and tenant["enabled"] else ""
