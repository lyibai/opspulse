#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.39 SCIM 2.0：令牌管理、用户 / 分组同步、幂等创建、filter 与分页、ETag / If-Match、
停用即会话失效、本地手工分组保护、最后管理员保护、错误格式。
Run: python3 -W ignore tests/v239_scim_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v239_scim_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "39" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None, headers=None):
        import http.client
        hdrs = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/scim+json" if path.startswith("/scim/") else "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        hdrs.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, hdrs)
            r = conn.getresponse()
            raw, rh = r.read(), {k.lower(): v for k, v in r.getheaders()}
            if rh.get("set-cookie"):
                self.cookie = rh["set-cookie"].split(";", 1)[0]
            return r.status, raw, rh
        finally:
            conn.close()

    def scim(self, method, path, token, body=None, headers=None):
        h = dict(headers or {})
        if token:
            h["Authorization"] = "Bearer " + token
        st, raw, rh = self.req(method, "/scim/v2" + path, body, h)
        try:
            obj = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            obj = {"_raw": raw[:200].decode("utf-8", "replace")}
        return st, obj, rh


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        for name, role in (("admin", "admin"), ("viewer", "viewer")):
            conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                         "VALUES(?,?,?,1,1,'',?,1)", (name, mdb.hash_password("Passw0rd!x"), role, int(time.time())))
        cur = conn.execute("INSERT INTO groups(name,parent_id,note,sort,created_at,updated_at) VALUES('本地运维组',NULL,'',100,?,?)",
                           (int(time.time()), int(time.time())))
        conn.execute("INSERT INTO group_members(group_id,username,level,added_by,added_at) VALUES(?,?,'view','admin',?)",
                     (cur.lastrowid, "viewer", int(time.time())))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def main():
    gid = seed()
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        admin, viewer, api = Client(port), Client(port), Client(port)
        admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        viewer.req("POST", "/api/login", {"username": "viewer", "password": "Passw0rd!x"})

        st, obj0, _ = api.scim("GET", "/Users", None)
        check("无令牌访问返回 401 与 SCIM 错误格式", st == 401 and "schemas" in obj0, (st, obj0))
        st, obj, rh = api.scim("GET", "/Users", "scim_wrong")
        check("错误令牌返回 401", st == 401 and obj.get("status") == "401", (st, obj))
        st, raw, _ = viewer.req("POST", "/api/admin/scim/tokens", {"name": "idp"})
        check("只读账号不能创建令牌", st == 403, st)
        st, raw, _ = admin.req("POST", "/api/admin/scim/tokens", {"name": "idp"})
        body = json.loads(raw.decode("utf-8"))
        token = body.get("token") or ""
        check("管理员创建 SCIM 令牌", st == 200 and token.startswith("scim_"), (st, raw[:150]))
        st, raw, _ = admin.req("GET", "/api/admin/scim/tokens")
        listed = json.loads(raw.decode("utf-8"))["tokens"]
        check("令牌列表不含明文与哈希", listed and "sha256" not in listed[0] and "token" not in listed[0]
              and listed[0]["name"] == "idp", listed)

        st, obj, rh = api.scim("GET", "/ServiceProviderConfig", token)
        check("ServiceProviderConfig 可读取", st == 200 and obj.get("patch", {}).get("supported") is True, obj)
        st, obj, rh = api.scim("GET", "/Users", token)
        check("用户列表为 ListResponse", st == 200 and obj.get("totalResults") == 2
              and obj.get("startIndex") == 1 and len(obj.get("Resources")) == 2, obj)
        check("响应为 application/scim+json", "application/scim+json" in rh.get("content-type", ""), rh.get("content-type"))

        st, obj, rh = api.scim("POST", "/Users", token,
                               {"userName": "zhang.wei", "displayName": "张伟", "active": True,
                                "roles": [{"value": "viewer"}], "password": "Init-pass-123"})
        check("SCIM 创建用户返回 201 与字段映射", st == 201 and obj["id"] == "zhang.wei"
              and obj["displayName"] == "张伟" and obj["active"] is True and obj["roles"][0]["value"] == "viewer", obj)
        etag = rh.get("etag", "")
        check("响应带 ETag", etag.startswith('W/"'), etag)
        st, obj2, _ = api.scim("POST", "/Users", token, {"userName": "zhang.wei", "displayName": "张伟（新）"})
        check("重复创建按幂等更新处理", st == 200 and obj2["displayName"] == "张伟（新）", (st, obj2))
        st, obj3, _ = api.scim("GET", "/Users?filter=userName%20eq%20%22zhang.wei%22", token)
        check("filter userName eq 精确匹配", obj3.get("totalResults") == 1, obj3)
        from urllib.parse import quote
        st, obj4, _ = api.scim("GET", '/Users?filter=' + quote('displayName eq "张伟（新）"'), token)
        check("filter displayName eq 精确匹配", obj4.get("totalResults") == 1, obj4)
        st, obj5, _ = api.scim("GET", '/Users?filter=' + quote('userName co "zhang"'), token)
        check("不支持的 filter 返回 400 invalidFilter", st == 400 and obj5.get("scimType") == "invalidFilter", obj5)
        st, obj6, _ = api.scim("GET", "/Users?startIndex=2&count=1", token)
        check("分页 startIndex/count 生效", obj6.get("startIndex") == 2 and obj6.get("itemsPerPage") == 1
              and obj6.get("totalResults") == 3, obj6)

        st, obj7, rh = api.scim("GET", "/Users/zhang.wei", token)
        check("按 userName 读取单个用户", st == 200 and obj7["userName"] == "zhang.wei", obj7)
        etag = rh.get("etag", "")
        st, obj8, _ = api.scim("PUT", "/Users/zhang.wei", token,
                               {"userName": "zhang.wei", "displayName": "张伟", "roles": [{"value": "viewer"}]},
                               headers={"If-Match": 'W/"deadbeef"'})
        check("If-Match 不匹配返回 412", st == 412, (st, obj8))
        st, obj9, _ = api.scim("PUT", "/Users/zhang.wei", token,
                               {"userName": "zhang.wei", "displayName": "张伟", "roles": [{"value": "viewer"}]},
                               headers={"If-Match": etag})
        check("If-Match 匹配时允许更新", st == 200 and obj9["displayName"] == "张伟", (st, obj9))

        login = Client(port)
        st, raw, _ = login.req("POST", "/api/login", {"username": "zhang.wei", "password": "Init-pass-123"})
        check("SCIM 创建的账号可以登录", st == 200 and json.loads(raw.decode("utf-8")).get("ok"), (st, raw[:120]))
        st, raw, _ = login.req("GET", "/api/me/sessions")
        check("登录后的会话可用", st == 200, (st, raw[:120]))
        st, obj10, _ = api.scim("PATCH", "/Users/zhang.wei", token,
                                {"Operations": [{"op": "replace", "path": "active", "value": False}]})
        check("PATCH 停用账号", st == 200 and obj10["active"] is False, (st, obj10))
        st, raw, _ = login.req("GET", "/api/me/sessions")
        check("停用后旧会话立即失效", st == 401, st)
        st, obj11, _ = api.scim("PATCH", "/Users/zhang.wei", token,
                                {"Operations": [{"op": "replace", "path": "userName", "value": "other"}]})
        check("PATCH 不允许改 userName", st == 400 and obj11.get("scimType") == "invalidPath", obj11)
        st, obj12, _ = api.scim("PATCH", "/Users/admin", token,
                                {"Operations": [{"op": "replace", "path": "active", "value": False}]})
        check("不能停用最后一个管理员", st == 400 and "最后一个管理员" in obj12.get("detail", ""), obj12)

        st, obj13, _ = api.scim("POST", "/Groups", token,
                                {"displayName": "IdP-运维", "members": [{"value": "viewer"}, {"value": "zhang.wei"}]})
        gid_scim = obj13.get("id")
        check("SCIM 创建分组并同步成员", st == 201 and gid_scim and len(obj13.get("members")) == 2, obj13)
        st, obj14, _ = api.scim("POST", "/Groups", token, {"displayName": "IdP-运维", "members": [{"value": "viewer"}]})
        check("重复创建同名分组按幂等更新", st == 200 and obj14["id"] == gid_scim and len(obj14["members"]) == 1, obj14)
        st, obj15, _ = api.scim("POST", "/Groups", token, {"displayName": "本地运维组"})
        check("不能接管同名本地手工分组", st == 409 and obj15.get("scimType") == "uniqueness", (st, obj15))
        st, obj16, _ = api.scim("PATCH", "/Groups/%s" % gid_scim, token,
                                {"Operations": [{"op": "replace", "path": "members", "value": [{"value": "admin"}]}]})
        check("PATCH 替换分组成员", st == 200 and [m["value"] for m in obj16["members"]] == ["admin"], obj16)
        st, obj17, _ = api.scim("PATCH", "/Groups/%s" % gid, token,
                                {"Operations": [{"op": "replace", "path": "displayName", "value": "被同步覆盖"}]})
        check("本地手工分组拒绝 SCIM 修改", st == 403, (st, obj17))
        st, obj18, _ = api.scim("DELETE", "/Groups/%s" % gid, token)
        check("本地手工分组拒绝 SCIM 删除", st == 403, (st, obj18))
        conn = mdb.connect()
        try:
            local = conn.execute("SELECT name FROM groups WHERE id=?", (gid,)).fetchone()[0]
            member = conn.execute("SELECT COUNT(*) FROM group_members WHERE group_id=?", (gid,)).fetchone()[0]
        finally:
            conn.close()
        check("本地分组与成员保持原样", local == "本地运维组" and member == 1, (local, member))
        st, obj19, _ = api.scim("DELETE", "/Groups/%s" % gid_scim, token)
        check("SCIM 分组可删除", st == 204, (st, obj19))
        st, obj20, _ = api.scim("GET", "/Groups/%s" % gid_scim, token)
        check("删除后读取返回 404", st == 404, (st, obj20))

        st, obj21, _ = api.scim("DELETE", "/Users/zhang.wei", token)
        check("SCIM 删除用户", st == 204, (st, obj21))
        st, obj22, _ = api.scim("GET", "/Users/zhang.wei", token)
        check("删除后用户不存在", st == 404, (st, obj22))
        conn = mdb.connect()
        try:
            actions = [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'scim_%'")]
            leftover = conn.execute("SELECT COUNT(*) FROM group_members WHERE username='zhang.wei'").fetchone()[0]
        finally:
            conn.close()
        check("SCIM 写操作全部记录日志", {"scim_user_create", "scim_user_update", "scim_user_delete",
                                          "scim_group_create", "scim_group_delete"} <= set(actions), actions)
        check("删除用户时清理分组成员关系", leftover == 0)

        st, raw, _ = admin.req("POST", "/api/admin/scim/tokens/delete", {"name": "idp"})
        check("删除令牌", st == 200, st)
        st, obj23, _ = api.scim("GET", "/Users", token)
        check("删除后令牌立即失效", st == 401, st)
    finally:
        server.shutdown()
        server.server_close()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
