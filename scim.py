# -*- coding: utf-8 -*-
"""SCIM 2.0 最小子集（v2.39.0）：让 IdP 自动开通 / 停用账号与同步分组。

路由（webapp 转发到这里）：/scim/v2/Users、/scim/v2/Users/<userName>、/scim/v2/Groups、/scim/v2/Groups/<id>。
- 认证：只接受 `Authorization: Bearer <SCIM 令牌>`，令牌由管理员在控制台创建，库里只存 SHA-256。
- 用户映射：userName → users.username，displayName → users.ext_name，active → users.enabled，
  roles[0].value → users.role（admin / viewer，缺省 viewer）。禁用或降权时 session_ver + 1 并撤销会话，
  所以 IdP 侧停用会立即生效。
- 分组映射：displayName → groups.name，members → group_members。
  只有 SCIM 创建的分组（groups.scim_managed=1）允许被 SCIM 修改 / 删除，本地手工分组不会被同步误删。
- 创建幂等：重复 POST 同一个 userName / displayName 不报错，按更新处理并返回 200。
- 支持 GET（分页 startIndex/count、filter 仅 `userName eq` / `displayName eq`）、POST、PUT、PATCH、DELETE，
  ETag 与 If-Match（不匹配返回 412）。全部写操作写操作日志。
明确不做：批量 Bulk、复杂 filter、跨资源事务、Me 端点。
"""
import hashlib
import hmac
import json
import re
import secrets
import time

import monitor_db as mdb

CTYPE = "application/scim+json; charset=utf-8"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
USER_EXTENSION = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
ENTERPRISE_USER_SCHEMA = USER_EXTENSION
MONITOR_USER_EXTENSION = "urn:ops:params:scim:schemas:extension:monitor:2.0:User"
USER_EXTENSION_URIS = (USER_EXTENSION, MONITOR_USER_EXTENSION)
GROUP_EXTENSION = "urn:ops:params:scim:schemas:extension:monitor:2.0:Group"
GROUP_EXTENSION_SCHEMA = GROUP_EXTENSION
FILTER_RE = re.compile(r'^\s*(userName|displayName)\s+eq\s+"([^"]{1,128})"\s*$', re.I)
META_KEY = "scim_tokens"
LAST_USED_EVERY = 300                # 2.52.1：令牌最近使用时间最多 5 分钟写一次


class ScimError(Exception):
    def __init__(self, status, detail, scim_type=None):
        Exception.__init__(self, detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


def error(status, detail, scim_type=None):
    out = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        out["scimType"] = scim_type
    return out


# ------------------------------------------------------------------ 令牌
def _tokens(conn):
    raw = mdb.get_meta(conn, META_KEY)
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def _expiry(expires_days, now=None):
    """0 仅用于兼容旧的永不过期令牌；新令牌默认 30 天。"""
    if isinstance(expires_days, float) and not expires_days.is_integer():
        raise ScimError(400, "有效期必须是整数：0 或 1–365 天", "invalidValue")
    try:
        days = int(expires_days)
    except (TypeError, ValueError, OverflowError):
        raise ScimError(400, "有效期必须是整数：0 或 1–365 天", "invalidValue")
    if days != 0 and not 1 <= days <= 365:
        raise ScimError(400, "有效期必须是 0（兼容永不过期）或 1–365 天", "invalidValue")
    return (int(now or time.time()) + days * 86400) if days else None


def _expires_at(token):
    value = token.get("expires_at")
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0                                      # 损坏的到期时间按已过期处理，失败关闭


def token_name(authorization):
    """Bearer 令牌 → 令牌名（校验通过）；否则空串。库里只存哈希。"""
    parts = str(authorization or "").split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    tok = parts[1].strip()
    if not tok.startswith("scim_"):
        return ""
    digest = hashlib.sha256(tok.encode("utf-8")).hexdigest()
    conn = mdb.connect()
    try:
        now = int(time.time())
        for name, t in _tokens(conn).items():
            if not isinstance(t, dict) or not hmac.compare_digest(str(t.get("sha256") or ""), digest):
                continue
            expires = _expires_at(t)
            expired = expires is not None and now >= expires
            if not t.get("enabled", 1):
                return ""
            if expired or now - int(t.get("last_used") or 0) >= LAST_USED_EVERY:
                # 2.52.1：写回前重新读取，只改这一个令牌（原来写回整份旧副本，会把同时删除 / 轮换的令牌写回去）；
                # 最近使用时间最多 5 分钟写一次
                fresh = _tokens(conn)
                cur = fresh.get(name)
                if isinstance(cur, dict) and cur.get("sha256") == t.get("sha256"):
                    if expired:
                        cur["enabled"] = 0                # 持久化拒绝状态；轮换时可重新启用
                    else:
                        cur["last_used"] = now
                    mdb.set_meta(conn, META_KEY, json.dumps(fresh, ensure_ascii=False))
                    conn.commit()
            return "" if expired else name
    finally:
        conn.close()
    return ""


def list_tokens():
    now = int(time.time())
    conn = mdb.connect()
    try:
        out = []
        for k, v in sorted(_tokens(conn).items()):
            expires = _expires_at(v)
            out.append({"name": k, "created_at": v.get("created_at"), "created_by": v.get("created_by", ""),
                        "last_used": v.get("last_used"), "enabled": v.get("enabled", 1),
                        "expires_at": expires, "expired": expires is not None and now >= expires})
        return out
    finally:
        conn.close()


def create_token(name, by, expires_days=30):
    name = str(name or "").strip()
    if not re.match(r"^[\w\-一-鿿]{1,32}$", name):
        raise ScimError(400, "令牌名称需为 1–32 个字母、数字、中文或 _ -")
    now = int(time.time())
    expires = _expiry(expires_days, now)
    tok = "scim_" + secrets.token_urlsafe(24)
    conn = mdb.connect()
    try:
        ts = _tokens(conn)
        if name in ts:
            raise ScimError(400, "令牌名称已存在")
        ts[name] = {"sha256": hashlib.sha256(tok.encode("utf-8")).hexdigest(),
                    "created_at": now, "created_by": by, "enabled": 1, "expires_at": expires}
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    return tok                                             # 只在创建时返回一次


def rotate_token(name, by, expires_days=30):
    """原子替换同名令牌。返回的新明文只出现本次，旧哈希随事务提交立即失效。"""
    now = int(time.time())
    expires = _expiry(expires_days, now)
    tok = "scim_" + secrets.token_urlsafe(24)
    conn = mdb.connect()
    try:
        ts = _tokens(conn)
        if name not in ts:
            raise ScimError(404, "令牌不存在")
        ts[name] = {"sha256": hashlib.sha256(tok.encode("utf-8")).hexdigest(),
                    "created_at": now, "created_by": by, "enabled": 1, "expires_at": expires}
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    return tok


def delete_token(name):
    conn = mdb.connect()
    try:
        ts = _tokens(conn)
        if name not in ts:
            raise ScimError(404, "令牌不存在")
        del ts[name]
        mdb.set_meta(conn, META_KEY, json.dumps(ts, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ 资源映射
def _user_resource(row, base):
    name = row["username"]
    return {"schemas": [USER_SCHEMA, USER_EXTENSION], "id": name, "userName": name,
            "displayName": row["ext_name"] or name, "active": bool(row["enabled"]),
            "roles": [{"value": row["role"]}],
            USER_EXTENSION: {"tenantId": int(row["tenant_id"] or 0)},
            "meta": {"resourceType": "User", "created": _iso(row["created_at"]),
                     "lastModified": _iso(row["last_login"] or row["created_at"]),
                     "location": "%s/Users/%s" % (base, name)}}


def _group_resource(conn, row, base):
    gid = row["id"]
    members = []
    for r in conn.execute("SELECT group_members.username, users.ext_name FROM group_members "
                          "LEFT JOIN users ON users.username=group_members.username WHERE group_id=? "
                          "ORDER BY group_members.username", (gid,)):
        members.append({"value": r[0], "display": r[1] or r[0]})
    servers = [r[0] for r in conn.execute("SELECT id FROM servers WHERE group_id=? ORDER BY id", (gid,))]
    sites = [r[0] for r in conn.execute("SELECT id FROM sites WHERE group_id=? ORDER BY id", (gid,))]
    parent = row["parent_id"]
    return {"schemas": [GROUP_SCHEMA, GROUP_EXTENSION], "id": str(gid), "displayName": row["name"], "members": members,
            GROUP_EXTENSION: {"parent": str(parent) if parent is not None else None,
                              "servers": servers, "sites": sites},
            "meta": {"resourceType": "Group", "created": _iso(row["created_at"]),
                     "lastModified": _iso(row["updated_at"] or row["created_at"]),
                     "location": "%s/Groups/%s" % (base, gid)}}


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None


def _etag(resource):
    return 'W/"%s"' % hashlib.sha256(json.dumps(resource, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _check_if_match(headers, resource):
    tag = headers.get("If-Match") or headers.get("if-match")
    if tag and tag.strip() != "*" and tag.strip() != _etag(resource):
        raise ScimError(412, "资源已被修改（If-Match 不匹配），请重新获取后再提交")


def _list(resources, query):
    try:
        start = max(1, int((query.get("startIndex") or ["1"])[0]))
        count = min(500, max(1, int((query.get("count") or ["100"])[0])))
    except ValueError:
        raise ScimError(400, "startIndex / count 必须是整数", "invalidValue")
    total = len(resources)
    page = resources[start - 1:start - 1 + count]
    return {"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start,
            "itemsPerPage": len(page), "Resources": page}


def _filtered(rows, query, kind):
    raw = (query.get("filter") or [""])[0]
    if not raw:
        return rows
    m = FILTER_RE.match(raw)
    if not m or (kind == "Groups" and m.group(1).lower() != "displayname"):
        raise ScimError(400, "filter 只支持 userName eq \"...\" 或 displayName eq \"...\"", "invalidFilter")
    attr, val = m.group(1).lower(), m.group(2)
    out = []
    for r in rows:
        if kind == "Users":
            cur = r["username"] if attr == "username" else (r["ext_name"] or r["username"])
        else:
            cur = r["name"]
        if cur == val:
            out.append(r)
    return out


# ------------------------------------------------------------------ 用户写操作
def _extension(body, uris):
    """读取扩展对象，同时区分“未提交扩展”和“提交了空扩展”。"""
    for uri in uris:
        if uri in body:
            value = body.get(uri)
            if not isinstance(value, dict):
                raise ScimError(400, "扩展属性必须是 JSON 对象", "invalidValue")
            return value, True
    return {}, False


def _user_tenant(conn, value):
    if isinstance(value, bool):
        raise ScimError(400, "tenantId 必须是非负整数", "invalidValue")
    try:
        tid = int(0 if value is None else value)
    except (TypeError, ValueError, OverflowError):
        raise ScimError(400, "tenantId 必须是非负整数", "invalidValue")
    if tid < 0 or (isinstance(value, float) and not value.is_integer()):
        raise ScimError(400, "tenantId 必须是非负整数", "invalidValue")
    if tid:
        tenant = conn.execute("SELECT enabled FROM tenants WHERE id=?", (tid,)).fetchone()
        if not tenant:
            raise ScimError(400, "tenantId 对应的租户不存在", "invalidValue")
        if not tenant[0]:
            raise ScimError(400, "tenantId 对应的租户已停用", "invalidValue")
    return tid


def _apply_user(conn, body, row, operator):
    """按 SCIM 属性更新 users 行。返回 (username, 是否新建)。"""
    username = str(body.get("userName") or (row["username"] if row else "")).strip()
    if not re.match(r"^[A-Za-z0-9_.@:+\-]{1,64}$", username):
        raise ScimError(400, "userName 需为 1–64 个字母、数字或 _ . @ : + -", "invalidValue")
    display = str(body.get("displayName") or "").strip()[:64]
    active = body.get("active")
    roles = body.get("roles") or []
    role = str(roles[0].get("value")) if roles and isinstance(roles[0], dict) else ""
    if role and role not in mdb.ROLES:
        raise ScimError(400, "roles 只支持 admin 或 viewer", "invalidValue")
    ext, ext_given = _extension(body, USER_EXTENSION_URIS)
    old_tenant = int(row["tenant_id"] or 0) if row is not None else 0
    tenant = _user_tenant(conn, ext.get("tenantId")) if ext_given and "tenantId" in ext else old_tenant
    now = int(time.time())
    if row is None:
        password = str(body.get("password") or "") or secrets.token_urlsafe(18)
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,ext_name,tenant_id) "
                     "VALUES(?,?,?,?,1,'',?,1,?,?)",
                     (username, mdb.hash_password(password), role or "viewer",
                      1 if active is None or active else 0, now, display or username, tenant))
        return username, True
    username = row["username"]                         # SCIM id 不可通过 PUT 改名
    enabled = row["enabled"] if active is None else (1 if active else 0)
    new_role = role or row["role"]
    tenant_changed = tenant != old_tenant
    if row["role"] == "admin" and (not enabled or new_role != "admin" or tenant_changed):
        left = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1 AND username<>? AND tenant_id=?",
                            (username, old_tenant)).fetchone()[0]
        if not left:
            raise ScimError(400, "不能禁用、降权或移出原租户最后一个管理员账号", "invalidValue")
    ver = row["session_ver"] + (1 if (not enabled or new_role != row["role"] or tenant_changed) else 0)
    conn.execute("UPDATE users SET enabled=?, role=?, session_ver=?, ext_name=?, tenant_id=? WHERE username=?",
                 (enabled, new_role, ver, display or row["ext_name"] or username, tenant, username))
    if not enabled or tenant_changed:
        conn.execute("UPDATE sessions SET revoked=1, revoked_by=?, revoked_at=? WHERE username=? AND revoked=0",
                     (operator, now, username))
    return username, False


def _patch_ops(body):
    ops = body.get("Operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "PATCH 需要非空 Operations 数组", "invalidValue")
    return ops


def _user_patch(conn, row, ops, operator):
    cur = {"userName": row["username"], "displayName": row["ext_name"] or row["username"],
           "active": bool(row["enabled"]), "roles": [{"value": row["role"]}]}
    for op in ops:
        action = str(op.get("op") or "").lower()
        path = op.get("path")
        value = op.get("value")
        if action not in ("add", "replace", "remove"):
            raise ScimError(400, "不支持的 PATCH 操作：%s" % action, "invalidValue")
        if path is None:
            if not isinstance(value, dict):
                raise ScimError(400, "无 path 的 PATCH 需要对象 value", "invalidValue")
            for k in ("displayName", "active", "roles"):
                if k in value:
                    cur[k] = value[k]
            for uri in USER_EXTENSION_URIS:
                if uri in value:
                    ext, _ = _extension(value, (uri,))
                    if "tenantId" in ext:
                        cur[USER_EXTENSION] = {"tenantId": ext["tenantId"]}
            continue
        p = str(path)
        if p == "userName":
            raise ScimError(400, "不允许通过 PATCH 修改 userName", "invalidPath")
        if p in ("displayName", "active", "roles"):
            cur[p] = None if action == "remove" else value
            continue
        matched = False
        for uri in USER_EXTENSION_URIS:
            if p == uri:
                if not isinstance(value, dict):
                    raise ScimError(400, "用户扩展 PATCH 需要对象 value", "invalidValue")
                if "tenantId" in value:
                    cur[USER_EXTENSION] = {"tenantId": value["tenantId"]}
                matched = True
                break
            if p == uri + ":tenantId":
                cur[USER_EXTENSION] = {"tenantId": 0 if action == "remove" else value}
                matched = True
                break
        if not matched:
            raise ScimError(400, "不支持的 path：%s" % p, "invalidPath")
    return _apply_user(conn, cur, row, operator)


# ------------------------------------------------------------------ 分组写操作
def _managed_group(conn, gid):
    try:
        row = conn.execute("SELECT * FROM groups WHERE id=?", (int(gid),)).fetchone()
    except (TypeError, ValueError):
        row = None
    if not row:
        raise ScimError(404, "分组不存在")
    if not row["scim_managed"]:
        raise ScimError(403, "本地手工分组不受 SCIM 管理，不会被 IdP 同步修改或删除")
    return row


def _member_names(conn, members):
    if not isinstance(members or [], list):
        raise ScimError(400, "members 必须是数组", "invalidValue")
    names = []
    for m in members or []:
        name = str(m.get("value") or "") if isinstance(m, dict) else str(m)
        if not name:
            continue
        if not conn.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
            raise ScimError(400, "成员账号不存在：%s" % name, "invalidValue")
        names.append(name)
    return list(dict.fromkeys(names))


def _set_members(conn, gid, members, operator, replace=True):
    names = _member_names(conn, members)
    now = int(time.time())
    if replace:
        conn.execute("DELETE FROM group_members WHERE group_id=?", (gid,))
    for n in names:
        conn.execute("INSERT OR REPLACE INTO group_members(group_id,username,level,added_by,added_at) "
                     "VALUES(?,?,'view',?,?)", (gid, n, operator, now))
    conn.execute("UPDATE groups SET updated_at=? WHERE id=?", (now, gid))


def _group_parent(conn, value, gid=None):
    if value in (None, "", 0, "0"):
        return None
    if isinstance(value, bool):
        raise ScimError(400, "parent 必须是父分组 ID", "invalidValue")
    try:
        requested = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ScimError(400, "parent 必须是父分组 ID", "invalidValue")
    if requested <= 0 or (isinstance(value, float) and not value.is_integer()):
        raise ScimError(400, "parent 必须是父分组 ID", "invalidValue")
    parent, seen = requested, set()
    while parent is not None:
        if parent in seen or (gid is not None and parent == gid):
            raise ScimError(400, "分组层级不能形成环", "invalidValue")
        seen.add(parent)
        row = conn.execute("SELECT id,parent_id,scim_managed FROM groups WHERE id=?", (parent,)).fetchone()
        if not row:
            raise ScimError(400, "父分组不存在", "invalidValue")
        if not row["scim_managed"]:
            raise ScimError(400, "父分组必须是 SCIM managed 分组", "invalidValue")
        parent = row["parent_id"]
    return requested


def _object_ids(value, kind):
    if not isinstance(value, list):
        raise ScimError(400, "%s 必须是对象 ID 数组" % kind, "invalidValue")
    out = []
    for item in value:
        if isinstance(item, dict):
            item = item.get("value")
        if kind == "servers":
            if item is None or isinstance(item, bool) or not str(item).strip():
                raise ScimError(400, "服务器对象 ID 无效", "invalidValue")
            item = str(item).strip()
        else:
            if isinstance(item, bool) or (isinstance(item, float) and not item.is_integer()):
                raise ScimError(400, "网站对象 ID 无效", "invalidValue")
            try:
                item = int(item)
            except (TypeError, ValueError, OverflowError):
                raise ScimError(400, "网站对象 ID 无效", "invalidValue")
            if item <= 0:
                raise ScimError(400, "网站对象 ID 无效", "invalidValue")
        if item not in out:
            out.append(item)
    return set(out)


def _object_moves(conn, gid, parent, ext, creating=False):
    """在任何写操作前校验所有对象与来源分组，返回 (类型, ID, 目标, 是否当前组)。"""
    wanted = {}
    for kind in ("servers", "sites"):
        if kind in ext:
            wanted[kind] = _object_ids(ext.get(kind), kind)
    moves = []
    for kind in ("servers", "sites"):
        if kind not in wanted:
            continue                              # 未明确给列表的类型绝不分配或移出
        table = kind
        rows = conn.execute("SELECT id,group_id FROM %s" % table).fetchall()
        objects = {r["id"]: r["group_id"] for r in rows}
        unknown = wanted[kind] - set(objects)
        if unknown:
            raise ScimError(400, "对象不存在：%s" % "、".join(str(x) for x in sorted(unknown)), "invalidValue")
        for oid, current in objects.items():
            if oid in wanted[kind] and (creating or current != gid):
                if current is not None:
                    source = conn.execute("SELECT scim_managed FROM groups WHERE id=?", (current,)).fetchone()
                    if source and not source[0]:
                        raise ScimError(403, "不能从本地手工分组移出对象：%s" % oid)
                moves.append((table, oid, None, True))
            elif gid is not None and oid not in wanted[kind] and current == gid:
                moves.append((table, oid, parent, False))
    return moves


def _apply_group(conn, body, row, operator):
    name = str(body.get("displayName") or (row["name"] if row else "")).strip()
    if not name or len(name) > 64:
        raise ScimError(400, "displayName 需为 1–64 个字符", "invalidValue")
    gid = row["id"] if row is not None else None
    duplicate = conn.execute("SELECT id FROM groups WHERE name=? AND id<>?", (name, gid or 0)).fetchone()
    if duplicate:
        raise ScimError(409, "已有同名分组，跨层级名称也必须唯一", "uniqueness")
    ext, ext_given = _extension(body, (GROUP_EXTENSION,))
    if ext_given and "parent" in ext:
        requested_parent = ext.get("parent")
    else:
        requested_parent = row["parent_id"] if row is not None else None
    parent = _group_parent(conn, requested_parent, gid)
    members = _member_names(conn, body.get("members")) if "members" in body else None
    moves = _object_moves(conn, gid, parent, ext, creating=row is None) if ext_given else []
    now = int(time.time())
    if row is None:
        cur = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at,scim_managed) "
                           "VALUES(?,?,'',100,?,?,1)", (name, parent, now, now))
        gid = cur.lastrowid
    else:
        conn.execute("UPDATE groups SET name=?, parent_id=?, updated_at=? WHERE id=?", (name, parent, now, gid))
    if members is not None:
        _set_members(conn, gid, members, operator)
    for table, oid, destination, to_current in moves:
        conn.execute("UPDATE %s SET group_id=?, updated_at=? WHERE id=?" % table,
                     (gid if to_current else destination, now, oid))
    return gid, row is None


# ------------------------------------------------------------------ 入口
def handle(method, path, query, raw, operator, ip, headers=None):
    """返回 (status, 资源或错误对象, 额外响应头)。所有写操作在这里写操作日志。"""
    headers = headers or {}
    """返回 (status, 资源或错误对象, 额外响应头)。所有写操作在这里写操作日志。"""
    base = "/scim/v2"
    parts = [p for p in path[len(base):].split("/") if p] if path.startswith(base) else []
    kind = parts[0] if parts else ""
    rid = parts[1] if len(parts) > 1 else None
    try:
        body = {}
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise ScimError(400, "请求体不是合法 JSON", "invalidSyntax")
            if not isinstance(body, dict):
                raise ScimError(400, "请求体必须是 JSON 对象", "invalidSyntax")
        if kind == "ServiceProviderConfig" and method == "GET":
            return 200, {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                         "patch": {"supported": True}, "bulk": {"supported": False},
                         "filter": {"supported": True, "maxResults": 500},
                         "changePassword": {"supported": False}, "sort": {"supported": False},
                         "etag": {"supported": True},
                         "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer Token",
                                                    "description": "管理员创建的 SCIM 令牌"}]}, {}
        if kind not in ("Users", "Groups"):
            raise ScimError(404, "资源不存在")
        conn = mdb.connect()
        try:
            if method == "GET":
                if rid:
                    res = _one(conn, kind, rid, base)
                    return 200, res, {"ETag": _etag(res)}
                rows = _all(conn, kind)
                rows = _filtered(rows, query, kind)
                base2 = base + "/" + kind
                resources = [(_user_resource(r, base2) if kind == "Users" else _group_resource(conn, r, base2))
                             for r in rows]
                return 200, _list(resources, query), {}
            if rid is None and method == "POST":
                res, created, target = _create(conn, kind, body, base, operator)
                action = "scim_%s_%s" % (kind.lower()[:-1], "create" if created else "update")
                mdb.audit(operator, ip, action, target, "SCIM 同步")
                return (201 if created else 200), res, {"ETag": _etag(res)}
            if rid is not None and method in ("PUT", "PATCH", "DELETE"):
                return _write(conn, kind, rid, method, body, base, operator, ip, headers)
            raise ScimError(405, "不支持的方法：%s" % method)
        except Exception:
            conn.rollback()                       # 任一成员 / 对象校验失败都不留下半同步事务
            raise
        finally:
            conn.close()
    except ScimError as e:
        return e.status, error(e.status, e.detail, e.scim_type), {}


def _all(conn, kind):
    if kind == "Users":
        return conn.execute("SELECT * FROM users ORDER BY username").fetchall()
    return conn.execute("SELECT * FROM groups ORDER BY id").fetchall()


def _one(conn, kind, rid, base):
    if kind == "Users":
        row = conn.execute("SELECT * FROM users WHERE username=?", (rid,)).fetchone()
        if not row:
            raise ScimError(404, "用户不存在")
        return _user_resource(row, base + "/Users")
    row = conn.execute("SELECT * FROM groups WHERE id=?", (rid,)).fetchone() if str(rid).isdigit() else None
    if not row:
        raise ScimError(404, "分组不存在")
    return _group_resource(conn, row, base + "/Groups")


def _create(conn, kind, body, base, operator):
    if kind == "Users":
        username = str(body.get("userName") or "").strip()
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone() if username else None
        name, created = _apply_user(conn, body, row, operator)
        conn.commit()
        return _user_resource(conn.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone(),
                              base + "/Users"), created, name
    name = str(body.get("displayName") or "").strip()
    row = conn.execute("SELECT * FROM groups WHERE name=? AND scim_managed=1", (name,)).fetchone() if name else None
    if name and conn.execute("SELECT 1 FROM groups WHERE name=? AND scim_managed=0", (name,)).fetchone():
        raise ScimError(409, "已存在同名本地手工分组，SCIM 不会接管", "uniqueness")
    gid, created = _apply_group(conn, body, row, operator)
    conn.commit()
    return _group_resource(conn, conn.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone(),
                           base + "/Groups"), created, str(gid)


def _write(conn, kind, rid, method, body, base, operator, ip, headers):
    row = conn.execute("SELECT * FROM users WHERE username=?", (rid,)).fetchone() if kind == "Users" else None
    if kind == "Groups":
        row = _managed_group(conn, rid)
    elif not row:
        raise ScimError(404, "用户不存在")
    current = _one(conn, kind, rid, base)
    _check_if_match(headers, current)
    if method == "DELETE":
        if kind == "Users":
            _apply_user(conn, {"active": False}, row, operator)      # 先停用并撤销会话，保护最后一个管理员
            conn.execute("DELETE FROM users WHERE username=?", (rid,))
            conn.execute("DELETE FROM group_members WHERE username=?", (rid,))
        else:
            children = conn.execute("SELECT COUNT(*) FROM groups WHERE parent_id=?", (row["id"],)).fetchone()[0]
            if children:
                raise ScimError(400, "分组还有 %d 个子分组，请先移走或删除" % children, "invalidValue")
            conn.execute("DELETE FROM groups WHERE id=?", (row["id"],))
            conn.execute("DELETE FROM group_members WHERE group_id=?", (row["id"],))
        conn.commit()
        mdb.audit(operator, ip, "scim_%s_delete" % kind.lower()[:-1], rid, "SCIM 同步")
        return 204, {}, {}
    if kind == "Users":
        if method == "PATCH":
            _user_patch(conn, row, _patch_ops(body), operator)
        else:
            _apply_user(conn, body, row, operator)
    else:
        if method == "PATCH":
            # 不把 current 的扩展对象列表直接送回 _apply_group：只有请求明确出现的列表才可同步对象。
            merged = {"displayName": current["displayName"]}
            for op in _patch_ops(body):
                path, value = op.get("path"), op.get("value")
                action = str(op.get("op") or "").lower()
                if action not in ("add", "replace", "remove"):
                    raise ScimError(400, "不支持的 PATCH 操作：%s" % action, "invalidValue")
                if path is None:
                    if not isinstance(value, dict):
                        raise ScimError(400, "无 path 的 PATCH 需要对象 value", "invalidValue")
                    for k in ("displayName", "members"):
                        if k in value:
                            merged[k] = value[k]
                    if GROUP_EXTENSION in value:
                        ext, _ = _extension(value, (GROUP_EXTENSION,))
                        merged[GROUP_EXTENSION] = ext
                    continue
                p = str(path)
                if p in ("displayName", "members"):
                    merged[p] = ([] if p == "members" else "") if action == "remove" else value
                    continue
                if p == GROUP_EXTENSION:
                    if not isinstance(value, dict):
                        raise ScimError(400, "分组扩展 PATCH 需要对象 value", "invalidValue")
                    merged[GROUP_EXTENSION] = value
                    continue
                prefix = GROUP_EXTENSION + ":"
                if p.startswith(prefix) and p[len(prefix):] in ("parent", "servers", "sites"):
                    key = p[len(prefix):]
                    ext = dict(merged.get(GROUP_EXTENSION) or {})
                    ext[key] = (None if key == "parent" else []) if action == "remove" else value
                    merged[GROUP_EXTENSION] = ext
                    continue
                raise ScimError(400, "不支持的 path：%s" % path, "invalidPath")
            _apply_group(conn, merged, row, operator)
        else:
            _apply_group(conn, body, row, operator)
    conn.commit()
    mdb.audit(operator, ip, "scim_%s_update" % kind.lower()[:-1], rid, "SCIM 同步")
    res = _one(conn, kind, rid, base)
    return 200, res, {"ETag": _etag(res)}
