#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HA/SCIM 企业能力：令牌到期与轮换、组层级与对象事务、租户保护、备机 plan/apply。
Run: python3 -W ignore tests/v246_enterprise_test.py
"""
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v246_enterprise_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "46" * 32})
os.environ.pop("MONITOR_DB_URL", None)
os.environ.pop("MONITOR_DB_PASSWORD", None)

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = DB
import scim  # noqa: E402
import ha  # noqa: E402
from tools import ha_join  # noqa: E402

R = []
NOW = int(time.time())


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def call(method, path, body=None):
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else b""
    return scim.handle(method, "/scim/v2" + path, {}, raw, "scim:test", "127.0.0.1", {})


def seed_user(username, role="viewer", tenant=0):
    conn = mdb.connect()
    try:
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,ext_name,tenant_id) "
                     "VALUES(?,?,?,1,1,'',?,1,?,?)",
                     (username, mdb.hash_password("Passw0rd!x"), role, NOW, username, tenant))
        conn.commit()
    finally:
        conn.close()


def seed_session(username, token):
    conn = mdb.connect()
    try:
        row = conn.execute("SELECT session_ver FROM users WHERE username=?", (username,)).fetchone()
        conn.execute("INSERT INTO sessions(id,username,created_at,last_seen,expires,ip,ua,device,how,ver,revoked) "
                     "VALUES(?,?,?,?,?,'127.0.0.1','test','test','password',?,0)",
                     (token, username, NOW, NOW, NOW + 3600, row[0]))
        conn.commit()
    finally:
        conn.close()


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        for name in ("甲租户", "乙租户", "停用租户"):
            conn.execute("INSERT INTO tenants(name,enabled,created_at) VALUES(?,?,?)",
                         (name, 0 if name == "停用租户" else 1, NOW))
        tenants = {r["name"]: r["id"] for r in conn.execute("SELECT id,name FROM tenants")}
        cur = conn.execute("INSERT INTO groups(name,parent_id,note,created_at,updated_at,scim_managed) "
                           "VALUES('本地受保护组',NULL,'',?,?,0)", (NOW, NOW))
        local_group = cur.lastrowid
        for sid, gid in (("srv-a", None), ("srv-b", None), ("srv-new", None), ("srv-local", local_group)):
            conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,group_id,tenant_id,created_at,updated_at) "
                         "VALUES(?,?, 'agent','',22,'',1,?,?,?,?)", (sid, sid, gid, tenants["甲租户"], NOW, NOW))
        for name, gid in (("site-a", None), ("site-new", None)):
            conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,group_id,tenant_id,created_at,updated_at) "
                         "VALUES(?, 'https://example.invalid/',1,1,21,7,'',?,?,?,?)",
                         (name, gid, tenants["甲租户"], NOW, NOW))
        sites = {r["name"]: r["id"] for r in conn.execute("SELECT id,name FROM sites")}
        conn.commit()
        return local_group, tenants, sites
    finally:
        conn.close()


def user_row(username):
    conn = mdb.connect()
    try:
        return dict(conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())
    finally:
        conn.close()


def object_groups():
    conn = mdb.connect()
    try:
        servers = {r[0]: r[1] for r in conn.execute("SELECT id,group_id FROM servers")}
        sites = {r[0]: r[1] for r in conn.execute("SELECT id,group_id FROM sites")}
        members = {r[0]: r[1] for r in conn.execute("SELECT id,name FROM groups")}
        return servers, sites, members
    finally:
        conn.close()


def token_tests():
    tok = scim.create_token("default", "admin")
    item = next(x for x in scim.list_tokens() if x["name"] == "default")
    check("新 SCIM 令牌默认 30 天有效期", item["expires_at"] is not None
          and abs(item["expires_at"] - NOW - 30 * 86400) < 10 and item["expired"] is False, item)
    check("有效令牌可认证", scim.token_name("Bearer " + tok) == "default")
    legacy = scim.create_token("legacy", "admin", expires_days=0)
    legacy_item = next(x for x in scim.list_tokens() if x["name"] == "legacy")
    check("显式 0 保留旧永不过期行为", legacy_item["expires_at"] is None and not legacy_item["expired"]
          and scim.token_name("Bearer " + legacy) == "legacy", legacy_item)
    bad = []
    for days in (-1, 366, "bad"):
        try:
            scim.create_token("bad%s" % days, "admin", days)
        except scim.ScimError as e:
            bad.append(e.status == 400)
    check("令牌有效期只接受 0 或 1–365 天", bad == [True, True, True], bad)
    expired = scim.create_token("expired", "admin", 1)
    conn = mdb.connect()
    try:
        ts = scim._tokens(conn)
        ts["expired"]["expires_at"] = int(time.time()) - 1
        mdb.set_meta(conn, scim.META_KEY, json.dumps(ts))
        conn.commit()
    finally:
        conn.close()
    check("过期令牌认证被拒绝", scim.token_name("Bearer " + expired) == "")
    expired_item = next(x for x in scim.list_tokens() if x["name"] == "expired")
    check("过期认证持久化禁用状态且列表标识 expired", expired_item["expired"] is True
          and expired_item["enabled"] == 0, expired_item)
    rotated = scim.rotate_token("expired", "ops", 60)
    check("轮换后旧令牌立即失效", scim.token_name("Bearer " + expired) == "")
    check("轮换返回全新一次性明文且可认证", rotated != expired and scim.token_name("Bearer " + rotated) == "expired")
    item = next(x for x in scim.list_tokens() if x["name"] == "expired")
    check("轮换恢复启用并设置新有效期", item["created_by"] == "ops" and item["enabled"] == 1
          and abs(item["expires_at"] - time.time() - 60 * 86400) < 10, item)
    check("令牌列表不回显新旧明文或哈希", all("token" not in x and "sha256" not in x for x in scim.list_tokens()))


def group_tests(local_group, sites):
    ext = scim.GROUP_EXTENSION
    st, root, _ = call("POST", "/Groups", {"displayName": "根组", ext: {
        "parent": None, "servers": ["srv-a"], "sites": [sites["site-a"]]}})
    root_id = int(root.get("id") or 0)
    check("Group extension 创建根组并分配对象", st == 201 and root.get("schemas") == [scim.GROUP_SCHEMA, ext]
          and root[ext]["servers"] == ["srv-a"] and root[ext]["sites"] == [sites["site-a"]], root)
    st, child, _ = call("POST", "/Groups", {"displayName": "子组", ext: {"parent": str(root_id)}})
    child_id = int(child.get("id") or 0)
    check("parent 映射 groups.parent_id 并在资源返回", st == 201 and child[ext]["parent"] == str(root_id), child)
    st, other, _ = call("POST", "/Groups", {"displayName": "另一根组"})
    other_id = int(other.get("id") or 0)
    st, conflict, _ = call("PUT", "/Groups/%d" % other_id, {"displayName": "根组"})
    check("跨层级同名分组被拒绝", st == 409 and conflict.get("scimType") == "uniqueness", conflict)
    st, bad_parent, _ = call("POST", "/Groups", {"displayName": "错误父组", ext: {"parent": local_group}})
    check("父组必须是 SCIM managed", st == 400 and "SCIM managed" in bad_parent.get("detail", ""), bad_parent)
    st, cycle, _ = call("PUT", "/Groups/%d" % root_id, {"displayName": "根组", ext: {"parent": child_id}})
    conn = mdb.connect()
    try:
        actual_parent = conn.execute("SELECT parent_id FROM groups WHERE id=?", (root_id,)).fetchone()[0]
    finally:
        conn.close()
    check("把父组移到子组下形成环时整体拒绝", st == 400 and actual_parent is None, (st, cycle, actual_parent))
    st, delete, _ = call("DELETE", "/Groups/%d" % root_id)
    check("有子组时拒绝删除父组", st == 400 and "子分组" in delete.get("detail", ""), delete)

    call("PATCH", "/Groups/%d" % root_id,
         {"Operations": [{"op": "replace", "path": "displayName", "value": "根组新名"}]})
    servers, site_map, _ = object_groups()
    check("未提交扩展列表时 PATCH 不分配或移出对象", servers["srv-a"] == root_id
          and site_map[sites["site-a"]] == root_id, (servers, site_map))
    call("PUT", "/Groups/%d" % child_id, {"displayName": "子组"})
    servers, site_map, _ = object_groups()
    check("无 extension 的 PUT 保持父级和对象同步状态", child[ext]["parent"] == str(root_id)
          and servers["srv-a"] == root_id and site_map[sites["site-a"]] == root_id)

    st, changed, _ = call("PATCH", "/Groups/%d" % root_id, {"Operations": [
        {"op": "replace", "path": ext + ":servers", "value": ["srv-b"]}]})
    servers, site_map, _ = object_groups()
    check("明确 servers 列表只同步服务器，网站保持不变", st == 200 and servers["srv-a"] is None
          and servers["srv-b"] == root_id and site_map[sites["site-a"]] == root_id, (changed, servers, site_map))
    st, child, _ = call("PATCH", "/Groups/%d" % child_id, {"Operations": [{"op": "replace", "value": {
        ext: {"servers": ["srv-a"], "sites": [sites["site-a"]]}}}]})
    servers, site_map, _ = object_groups()
    check("无 path PATCH 可显式同步两类对象", st == 200 and servers["srv-a"] == child_id
          and site_map[sites["site-a"]] == child_id, child)

    before = object_groups()
    st, rollback, _ = call("PUT", "/Groups/%d" % child_id, {
        "displayName": "不应落库", "members": [{"value": "t2admin"}],
        ext: {"servers": ["srv-new", "missing-server"], "sites": []}})
    after = object_groups()
    check("对象列表含未知 ID 时名称成员对象全部回滚", st == 400 and before == after, (rollback, before, after))
    st, local, _ = call("POST", "/Groups", {"displayName": "不应接管本地对象", ext: {"servers": ["srv-local"]}})
    servers, _, groups = object_groups()
    check("不能从本地手工组移出对象且新组不落库", st == 403 and servers["srv-local"] == local_group
          and "不应接管本地对象" not in groups.values(), (local, servers["srv-local"]))


def tenant_tests(tenants):
    t1, t2, disabled = tenants["甲租户"], tenants["乙租户"], tenants["停用租户"]
    for name, role, tid in (("admin", "admin", 0), ("t1admin", "admin", t1),
                            ("t2admin", "admin", t2), ("t1viewer", "viewer", t1)):
        seed_user(name, role, tid)
    seed_session("t1admin", "session-t1-admin")
    seed_session("t1viewer", "session-t1-viewer")
    ext = scim.USER_EXTENSION
    st, created, _ = call("POST", "/Users", {"userName": "tenant.created", "roles": [{"value": "viewer"}],
                                             ext: {"tenantId": t1}})
    check("User extension tenantId 创建租户账号", st == 201 and created[ext]["tenantId"] == t1
          and user_row("tenant.created")["tenant_id"] == t1, created)
    st, noext, _ = call("POST", "/Users", {"userName": "legacy.scim"})
    check("无 User extension 仍默认平台租户", st == 201 and noext[ext]["tenantId"] == 0, noext)
    st, missing, _ = call("POST", "/Users", {"userName": "missing.tenant", ext: {"tenantId": 999999}})
    st2, off, _ = call("POST", "/Users", {"userName": "disabled.tenant", ext: {"tenantId": disabled}})
    check("不存在或停用租户不能开通账号", st == 400 and st2 == 400, (missing, off))

    st, blocked, _ = call("PUT", "/Users/t1admin", {"userName": "t1admin", "active": True,
                                                    "roles": [{"value": "admin"}], ext: {"tenantId": t2}})
    row = user_row("t1admin")
    check("跨租户移动不能绕过原租户最后管理员保护", st == 400 and row["tenant_id"] == t1 and row["role"] == "admin", blocked)
    st, per_tenant, _ = call("PATCH", "/Users/t2admin",
                             {"Operations": [{"op": "replace", "path": "active", "value": False}]})
    check("最后管理员保护按租户计算而非全局计算", st == 400 and "最后一个管理员" in per_tenant.get("detail", ""), per_tenant)
    st, second, _ = call("POST", "/Users", {"userName": "t1admin2", "active": True,
                                           "roles": [{"value": "admin"}], ext: {"tenantId": t1}})
    st, moved, _ = call("PUT", "/Users/t1admin", {"userName": "t1admin", "active": True,
                                                  "roles": [{"value": "viewer"}], ext: {"tenantId": t2}})
    row = user_row("t1admin")
    conn = mdb.connect()
    try:
        session = conn.execute("SELECT revoked,ver FROM sessions WHERE id='session-t1-admin'").fetchone()
    finally:
        conn.close()
    check("有继任管理员时允许移动并撤销全部旧会话", st == 200 and row["tenant_id"] == t2 and row["role"] == "viewer"
          and row["session_ver"] == 2 and session["revoked"] == 1, (moved, row, session))
    st, disabled_move, _ = call("PATCH", "/Users/t1viewer", {"Operations": [
        {"op": "replace", "path": ext + ":tenantId", "value": disabled}]})
    check("PATCH tenantId 同样校验租户启用状态", st == 400 and user_row("t1viewer")["tenant_id"] == t1, disabled_move)
    st, moved_viewer, _ = call("PATCH", "/Users/t1viewer", {"Operations": [
        {"op": "replace", "path": ext + ":tenantId", "value": t2}]})
    conn = mdb.connect()
    try:
        revoked = conn.execute("SELECT revoked FROM sessions WHERE id='session-t1-viewer'").fetchone()[0]
    finally:
        conn.close()
    check("普通用户跨租户移动也递增版本并撤销会话", st == 200 and moved_viewer[ext]["tenantId"] == t2
          and user_row("t1viewer")["session_ver"] == 2 and revoked == 1, moved_viewer)


class Result(object):
    def __init__(self, returncode=0):
        self.returncode = returncode


class FakeRunner(object):
    def __init__(self, fail_on=""):
        self.fail_on = fail_on
        self.calls = []

    def run(self, target, command, input_data=None):
        self.calls.append({"target": target, "command": command, "input_data": input_data})
        return Result(1 if self.fail_on and self.fail_on in command else 0)


def ha_tests():
    secret = "postgres://monitor:UrlSecret246@db.internal:5432/monitor"
    password = "PasswordSecret246"
    args = ["--node", "node-b", "--install-dir", "/opt/opspulse", "--primary", "ops@192.0.2.1",
            "--standby", "ops@192.0.2.2"]
    environ = {"MONITOR_DB_URL": secret, "MONITOR_DB_PASSWORD": password}
    fake = FakeRunner()
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = ha_join.main(["plan"] + args, runner=fake, environ=environ)
    output = stdout.getvalue() + stderr.getvalue()
    check("HA plan dry-run 不连接 SSH", rc == 0 and not fake.calls and json.loads(stdout.getvalue())["dry_run"] is True)
    check("HA plan 不输出 URL 或密码", secret not in output and password not in output and "UrlSecret246" not in output, output)
    plan = ha_join.build_plan("node-b", "/opt/opspulse", "ops@192.0.2.1", "ops@192.0.2.2", secret)
    try:
        ha_join.apply_plan(plan, fake, secret, password, yes=False)
        confirmed = False
    except ha_join.JoinError:
        confirmed = not fake.calls
    check("apply 必须显式 yes", confirmed)

    fake = FakeRunner()
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = ha_join.main(["apply", "--yes"] + args, runner=fake, environ=environ)
    output = stdout.getvalue() + stderr.getvalue()
    env_calls = [c for c in fake.calls if c["input_data"] is not None]
    commands = "\n".join(c["command"] for c in fake.calls)
    check("HA apply fake 全步骤真实返回 0 才成功", rc == 0 and json.loads(stdout.getvalue())["ok"] is True
          and len(fake.calls) == 11, (rc, len(fake.calls), output))
    check("HA 只通过 stdin 生成节点 env", len(env_calls) == 1 and "MONITOR_NODE_ID=node-b" in env_calls[0]["input_data"]
          and secret in env_calls[0]["input_data"] and password in env_calls[0]["input_data"])
    check("SSH 命令参数和 apply 输出均无敏感信息", secret not in commands and password not in commands
          and "UrlSecret246" not in commands and secret not in output and password not in output, output)
    check("apply 调用既有 install.sh 升级并重写服务单元", "deploy/install.sh" in commands
          and "--upgrade" in commands and "--rewrite-units" in commands)
    check("apply 验收商业版服务与配置目录", "opspulse-webapp" in commands and "opspulse-collector" in commands
          and "/etc/opspulse/monitor.env" in commands and "monitor-webapp" not in commands
          and "/etc/monitor/" not in commands, commands[-300:])
    failed = FakeRunner(fail_on=" --upgrade ")
    try:
        ha_join.apply_plan(plan, failed, secret, password, yes=True)
        explicit_failure = False
    except ha_join.JoinError as e:
        explicit_failure = "install.sh" in str(e) and secret not in str(e) and password not in str(e)
    check("安装器失败时明确报错且不虚假成功", explicit_failure)

    secret_file = os.path.join(WORK, "db.env")
    with open(secret_file, "w", encoding="utf-8") as f:
        f.write("MONITOR_DB_URL=%s\nMONITOR_DB_PASSWORD=%s\n" % (secret, password))
    os.chmod(secret_file, 0o644)
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
        rc = ha_join.main(["plan", "--db-url-file", secret_file] + args, environ={})
    check("权限过宽的数据库配置文件被拒绝", rc == 1 and secret not in stdout.getvalue())
    os.chmod(secret_file, 0o600)
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
        rc = ha_join.main(["plan", "--db-url-file", secret_file] + args, environ={})
    check("安全的本机配置来源可用于 dry-run", rc == 0 and secret not in stdout.getvalue()
          and password not in stdout.getvalue())

    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "collector_node:safe", json.dumps({"node": "safe", "role": "standby", "ts": int(time.time()),
            "ttl": 45, "config": {"database_backend": "postgres", "shared_database": True,
                                  "db_url": secret, "password": password}}))
        conn.commit()
    finally:
        conn.close()
    original_connect = mdb.connect
    mdb.connect = lambda: sqlite3.connect(DB)
    try:
        os.environ["MONITOR_DB_URL"] = secret
        os.environ["MONITOR_DB_PASSWORD"] = password
        os.environ["MONITOR_NODE_ID"] = "status-node"
        status = ha.cluster_status()
        text = json.dumps(status, ensure_ascii=False)
        check("cluster_status 返回共享库与节点配置状态", status["deployment"]["shared_database"] is True
              and status["deployment"]["database_backend"] == "postgres"
              and status["nodes"][0]["config"]["database_backend"] == "postgres", status)
        check("HA 状态不泄露 URL、密码或异常心跳额外字段", secret not in text and password not in text
              and "UrlSecret246" not in text and "db_url" not in text, text)
        check("HA 暴露 plan 元数据接口", ha.deployment_plan()["helper"] == "tools/ha_join.py"
              and status["deployment_plan"]["shared_database_required"] is True)
    finally:
        os.environ.pop("MONITOR_DB_URL", None)
        os.environ.pop("MONITOR_DB_PASSWORD", None)
        os.environ.pop("MONITOR_NODE_ID", None)
        mdb.connect = original_connect


def main():
    local_group, tenants, sites = seed()
    token_tests()
    tenant_tests(tenants)
    group_tests(local_group, sites)
    ha_tests()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
