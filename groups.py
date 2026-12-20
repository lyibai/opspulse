# -*- coding: utf-8 -*-
"""Groups and access scope (v2.13).

Groups form a tree. Servers / devices and website checks can be put in a group. Access is granted per group and
covers all of its subgroups:
  - global administrators (role admin) see and manage everything;
  - "manage" members (group administrators) see their groups and manage the servers, devices, website checks,
    watches, maintenance windows, subgroups and read-only members inside them;
  - "view" members only see their groups;
  - users.all_groups = 1 (the default, as before v2.13) lets a non-admin account see everything, including objects
    that are in no group. Objects in no group are visible only to such accounts and to administrators.
"""
import re
import time

import monitor_db as mdb

LEVELS = ("view", "manage")
MAX_DEPTH = 5


class Scope(object):
    """分组权限与租户边界的交集。tenant_id=0 是平台；只有平台管理员可跨租户。"""

    def __init__(self, username, is_admin, all_view, view, manage, tree, tenant_id=0):
        self.username, self.is_admin, self.all_view = username, is_admin, all_view
        self.view, self.manage, self.tree = view, manage, tree
        self.tenant_id = int(tenant_id or 0)

    @property
    def platform_admin(self):
        return self.is_admin and self.tenant_id == 0

    @property
    def everything(self):
        """旧接口里的“平台内全量”语义；对象查询仍应优先使用 platform_admin 判断是否省略过滤。"""
        return self.tenant_id == 0 and (self.is_admin or self.all_view)

    @property
    def is_manager(self):
        return self.is_admin or bool(self.manage)

    def _tenant_ok(self, obj):
        return self.platform_admin or int(obj.get("tenant_id") or 0) == self.tenant_id

    def sees_group(self, gid):
        return self.is_admin or self.all_view or gid in self.view

    def sees(self, obj):
        """obj: a server or site row (dict with group_id and tenant_id)."""
        return self._tenant_ok(obj) and (self.is_admin or self.all_view or (obj.get("group_id") or 0) in self.view)

    def manages_group(self, gid):
        return self.is_admin or (gid in self.manage)

    def manages(self, obj):
        return self._tenant_ok(obj) and (self.is_admin or (obj.get("group_id") or 0) in self.manage)

    def summary(self):
        return {"all": self.is_admin or self.all_view, "admin": self.is_admin,
                "platform_admin": self.platform_admin, "tenant_id": self.tenant_id,
                "view": sorted(self.view), "manage": sorted(self.manage)}


def list_groups(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM groups ORDER BY sort, name, id").fetchall()]


def children_map(groups):
    ch = {}
    for g in groups:
        ch.setdefault(g["parent_id"] or 0, []).append(g["id"])
    return ch


def descendants(gid, ch):
    out, stack = set(), [gid]
    while stack:
        x = stack.pop()
        if x in out:
            continue
        out.add(x)
        stack.extend(ch.get(x, []))
    return out


def paths(groups):
    """{id: "A / B / C"}"""
    by = {g["id"]: g for g in groups}
    out = {}
    for g in groups:
        names, cur, seen = [], g, set()
        while cur and cur["id"] not in seen:
            seen.add(cur["id"])
            names.append(cur["name"])
            cur = by.get(cur["parent_id"])
        out[g["id"]] = " / ".join(reversed(names))
    return out


def depth(gid, by):
    d, cur, seen = 0, by.get(gid), set()
    while cur and cur["id"] not in seen:
        seen.add(cur["id"])
        d += 1
        cur = by.get(cur["parent_id"])
    return d


def scope_for(conn, user):
    """user: dict with username and role (from the session)."""
    row = conn.execute("SELECT all_groups, tenant_id FROM users WHERE username=?", (user["username"],)).fetchone()
    tenant_id = int((row["tenant_id"] if row else user.get("tenant_id")) or 0)
    if user.get("role") == "admin":
        return Scope(user["username"], True, True, set(), set(), None, tenant_id)
    groups = list_groups(conn)
    ch = children_map(groups)
    view, manage = set(), set()
    for m in conn.execute("SELECT group_id, level FROM group_members WHERE username=?", (user["username"],)).fetchall():
        sub = descendants(m["group_id"], ch)
        view |= sub
        if m["level"] == "manage":
            manage |= sub
    known = {g["id"] for g in groups}
    return Scope(user["username"], False, bool(row and row["all_groups"]), view & known, manage & known, groups, tenant_id)


def visible_server_ids(conn, scope):
    return {s["id"] for s in mdb.list_servers(conn) if scope.sees(s)}


def visible_site_ids(conn, scope):
    return {r["id"] for r in conn.execute("SELECT id, group_id, tenant_id FROM sites").fetchall() if scope.sees(dict(r))}


def target_visible(target, server_ids, site_ids):
    """Maintenance / alert target: server id, 'site:<id>' or '*'."""
    if target == "*":
        return True
    if str(target).startswith("site:"):
        try:
            return int(str(target)[5:]) in site_ids
        except ValueError:
            return False
    return target in server_ids


# ------------------------------------------------------------------ validation
def clean_group(conn, data, existing=None):
    name = str(data.get("name", existing["name"] if existing else "")).strip()
    if not name or len(name) > 40 or re.search(r"[/\\\r\n]", name):
        raise mdb.ValidationError("分组名称不能为空，最长 40 个字，不能包含 / 或 \\")
    note = str(data.get("note", existing["note"] if existing else "") or "").strip()
    if len(note) > 200:
        raise mdb.ValidationError("备注最长 200 个字")
    parent = data.get("parent_id", existing["parent_id"] if existing else None)
    try:
        parent = int(parent) if parent not in (None, "", 0, "0") else None
    except (TypeError, ValueError):
        raise mdb.ValidationError("上级分组无效")
    groups = list_groups(conn)
    by = {g["id"]: g for g in groups}
    if parent is not None and parent not in by:
        raise mdb.ValidationError("上级分组不存在")
    if existing and parent is not None:
        if parent in descendants(existing["id"], children_map(groups)):
            raise mdb.ValidationError("不能把分组移到它自己或它的子分组下面")
    d = (depth(parent, by) if parent else 0) + 1
    if existing:
        sub_depth = max(depth(x, by) for x in descendants(existing["id"], children_map(groups))) - depth(existing["id"], by)
        d += sub_depth
    if d > MAX_DEPTH:
        raise mdb.ValidationError("分组最多 %d 级" % MAX_DEPTH)
    sib = [g for g in groups if (g["parent_id"] or None) == parent and g["name"] == name and (not existing or g["id"] != existing["id"])]
    if sib:
        raise mdb.ValidationError("同一级下已有同名分组：%s" % name)
    return {"name": name, "note": note, "parent_id": parent}


def group_usage(conn, gid):
    """(servers, sites, subgroups) directly in the group."""
    s = conn.execute("SELECT COUNT(*) FROM servers WHERE group_id=?", (gid,)).fetchone()[0]
    t = conn.execute("SELECT COUNT(*) FROM sites WHERE group_id=?", (gid,)).fetchone()[0]
    g = conn.execute("SELECT COUNT(*) FROM groups WHERE parent_id=?", (gid,)).fetchone()[0]
    return s, t, g


def tree_view(conn, scope):
    """Groups the user can see, with path, counts, members (members only for groups the user manages)."""
    groups = list_groups(conn)
    p = paths(groups)
    servers = [s for s in mdb.list_servers(conn) if scope.sees(s)]
    sites = [dict(r) for r in conn.execute("SELECT id, group_id, tenant_id FROM sites").fetchall() if scope.sees(dict(r))]
    members = {}
    for m in conn.execute("SELECT m.group_id, m.username, m.level, u.role, u.enabled, u.tenant_id FROM group_members m "
                          "LEFT JOIN users u ON u.username = m.username ORDER BY m.username").fetchall():
        if not scope.platform_admin and int(m["tenant_id"] or 0) != scope.tenant_id:
            continue
        members.setdefault(m["group_id"], []).append({"username": m["username"], "level": m["level"],
                                                       "role": m["role"] or "", "enabled": m["enabled"]})
    ch = children_map(groups)
    out = []
    for g in groups:
        if not scope.sees_group(g["id"]):
            continue
        sub = descendants(g["id"], ch)
        x = {"id": g["id"], "name": g["name"], "parent_id": g["parent_id"], "note": g["note"], "path": p[g["id"]],
             "servers": sum(1 for s in servers if s.get("group_id") == g["id"]),
             "servers_total": sum(1 for s in servers if s.get("group_id") in sub),
             "sites": sum(1 for s in sites if s.get("group_id") == g["id"]),
             "can_manage": scope.manages_group(g["id"]),
             "can_edit": scope.is_admin or (g["parent_id"] in scope.manage if g["parent_id"] else False)}
        if scope.manages_group(g["id"]):
            x["members"] = members.get(g["id"], [])
        out.append(x)
    out.sort(key=lambda x: x["path"])
    return out


def set_member(conn, gid, username, level, by):
    if level not in LEVELS:
        raise mdb.ValidationError("权限级别无效")
    row = conn.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        raise mdb.ValidationError("账号不存在")
    if row["role"] == "admin":
        raise mdb.ValidationError("管理员本来就能看到和管理全部分组，无需加入")
    conn.execute("INSERT OR REPLACE INTO group_members(group_id, username, level, added_by, added_at) VALUES(?,?,?,?,?)",
                 (gid, username, level, by, int(time.time())))
