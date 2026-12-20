#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""内置日志采集、轮转、容器去重、日志关联、租户隔离与 Agent 配置协议。
Run: python3 -W ignore tests/v245_logging_test.py
"""
import gzip
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v245_logging_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "45" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import hostagent  # noqa: E402
import logstore  # noqa: E402

spec = importlib.util.spec_from_file_location("monitor_agent_v245", os.path.join(ROOT, "agent", "monitor_agent.py"))
agentmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agentmod)

R = []
NOW = int(time.time())
TRACE1 = "1af7651916cd43dd8448eb211c803191"
TRACE2 = "2af7651916cd43dd8448eb211c803192"


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def target_file(tid, path, name="app", lines=200, enabled=True):
    return {"id": tid, "server_id": "s1", "name": name, "kind": "file", "path": path,
            "source": "s1/" + name, "include": "", "exclude": "", "max_lines": lines, "enabled": enabled}


def add_span(conn, trace, span, tid, service):
    start = NOW * 1000000
    conn.execute("INSERT INTO spans(trace_id,span_id,parent_id,service,name,kind,start_us,end_us,status,attrs,resource,ts) "
                 "VALUES(?,?,? ,?, 'GET /orders',2,?,?,0,'{}',?,?)",
                 (trace, span, "", service, start, start + 25000,
                  json.dumps({"tenant_id": tid}), NOW))


def seed():
    mdb.init_db()
    conn = mdb.connect()
    try:
        for tid, name, email in ((1, "甲", "one@example.invalid"), (2, "乙", "two@example.invalid")):
            conn.execute("INSERT INTO tenants(id,name,note,quota,notify_email,enabled,created_at) VALUES(?,?, '',0,?,1,?)",
                         (tid, name, email, NOW))
        for sid, tid in (("s1", 1), ("s2", 2), ("platform", 0)):
            conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,tenant_id,created_at,updated_at) "
                         "VALUES(?,?, 'agent','',22,'',1,?,?,?)", (sid, sid, tid, NOW, NOW))
        conn.execute("INSERT INTO sites(name,url,enabled,cert_warn,cert_crit,tenant_id,created_at,updated_at) "
                     "VALUES('站点','https://example.invalid',1,21,7,2,?,?)", (NOW, NOW))
        site_id = conn.execute("SELECT id FROM sites WHERE name='站点'").fetchone()[0]
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,tenant_id) VALUES('tenant-reporter','x','viewer',1,1)")
        conn.execute("INSERT INTO agents(id,server_id,name,secret_hash) VALUES(?,?,?,?)",
                     ("a" * 16, "s1", "s1", "x" * 64))
        conn.commit()
        return site_id
    finally:
        conn.close()


def expect_validation(name, fn, needle=""):
    try:
        fn()
        check(name, False, "no validation error")
    except mdb.ValidationError as e:
        check(name, not needle or needle in str(e), str(e))


def main():
    site_id = seed()
    # 旧版 log_events 能就地添加关联列，且索引在迁移后创建。
    old = sqlite3.connect(":memory:")
    old.row_factory = sqlite3.Row
    old.execute("CREATE TABLE log_events(id INTEGER PRIMARY KEY,ts INTEGER,source TEXT,owner TEXT,level TEXT,"
                "message TEXT,attrs TEXT,fingerprint TEXT)")
    logstore.ensure_schema(old)
    cols = {r[1] for r in old.execute("PRAGMA table_info(log_events)")}
    indexes = {r[1] for r in old.execute("PRAGMA index_list(log_events)")}
    check("旧日志表迁移关联列与索引", {"trace_id", "span_id"} <= cols
          and {"idx_log_trace", "idx_log_span"} <= indexes, (cols, indexes))
    old.close()

    conn = mdb.connect()
    try:
        rule = logstore.save_target(conn, {"server_id": "s1", "name": "app", "kind": "file",
                                           "path": "/var/log/app.log", "source": "s2/forged", "max_lines": 20}, now=NOW)
        check("规则 source 强制由服务器与名称生成", rule["source"] == "s1/app" and rule["created"] == NOW, rule)
        other = logstore.save_target(conn, {"server_id": "s2", "name": "other", "kind": "container",
                                            "container": "orders-api_1", "max_lines": 30}, now=NOW)
        disabled = logstore.save_target(conn, {"server_id": "s1", "name": "disabled", "kind": "container",
                                               "container": "old", "enabled": False}, now=NOW)
        check("按服务器只下发启用规则", [x["id"] for x in logstore.targets_for_server(conn, "s1")] == [rule["id"]], "")
        check("list_targets 支持可选服务器与租户", len(logstore.list_targets(conn)) == 3
              and len(logstore.list_targets(conn, "s1")) == 2
              and {x["id"] for x in logstore.list_targets(conn, tenant_id=2)} == {other["id"]}, "")
        changed = logstore.save_target(conn, {"source": "s2/again", "max_lines": 25}, rule["id"], now=NOW + 1)
        check("局部更新仍不能伪造来源", changed["source"] == "s1/app" and changed["max_lines"] == 25
              and changed["updated"] == NOW + 1, changed)
        for label, data in (
                ("相对路径", {"path": "var/log/a"}),
                ("路径穿越", {"path": "/var/log/../secret"}),
                ("shell 元字符", {"path": "/var/log/a;rm -rf x"})):
            expect_validation("拒绝" + label, lambda data=data: logstore.save_target(conn, dict(
                {"server_id": "s1", "name": "bad" + label, "kind": "file"}, **data)))
        expect_validation("拒绝容器参数注入", lambda: logstore.save_target(conn, {
            "server_id": "s1", "name": "bad-container", "kind": "container", "container": "--help;rm"}), "容器")
        expect_validation("拒绝非法过滤正则", lambda: logstore.save_target(conn, {
            "server_id": "s1", "name": "bad-re", "kind": "file", "path": "/tmp/a", "include": "("}), "正则")
        expect_validation("拒绝零行上限", lambda: logstore.save_target(conn, {
            "server_id": "s1", "name": "zero", "kind": "file", "path": "/tmp/a", "max_lines": 0}))
        expect_validation("拒绝同名规则", lambda: logstore.save_target(conn, {
            "server_id": "s1", "name": "APP", "kind": "file", "path": "/tmp/other"}), "同名")
        old_cap = logstore.MAX_TARGETS_PER_SERVER
        logstore.MAX_TARGETS_PER_SERVER = 2
        try:
            expect_validation("单服务器规则数上限", lambda: logstore.save_target(conn, {
                "server_id": "s1", "name": "third", "kind": "file", "path": "/tmp/third"}), "最多")
        finally:
            logstore.MAX_TARGETS_PER_SERVER = old_cap
        check("删除采集规则", logstore.delete_target(conn, disabled["id"]) == 1
              and logstore.delete_target(conn, 999999) == 0, "")
    finally:
        conn.close()

    # 本地文件：UTF-8 replace、增量 offset、行数上限、截断和 rename 轮转。
    files = os.path.join(WORK, "files")
    os.makedirs(files)
    path = os.path.join(files, "app.log")
    with open(path, "wb") as f:
        f.write("INFO 启动\n".encode("utf-8") + b"ERROR invalid=\xff\n[WARN] low disk\n")
    cfg = {"state_dir": os.path.join(WORK, "state"), "log_targets": []}
    events = agentmod.collect_logs(cfg, [target_file(1, path)])
    check("文件增量采集识别级别与 UTF-8 replace", len(events) == 3
          and [e["level"] for e in events] == ["info", "error", "warn"] and "" in events[1]["message"], events)
    state = agentmod.load_log_state(cfg)["targets"]["1"]
    check("offset 与文件身份持久化", state["offset"] == os.path.getsize(path) and state["identity"]
          and (os.stat(agentmod._log_state_path(cfg)).st_mode & 0o777) == 0o600, state)
    check("无新内容不重复上报", agentmod.collect_logs(cfg, [target_file(1, path)]) == [], "")
    with open(path, "ab") as f:
        f.write(b"CRIT after restart\n")
    events = agentmod.collect_logs(cfg, [target_file(1, path)])
    check("追加后只读取新行并识别 crit", len(events) == 1 and events[0]["message"] == "CRIT after restart"
          and events[0]["level"] == "crit", events)
    with open(path, "wb") as f:
        f.write(b"INFO truncated\n")
    events = agentmod.collect_logs(cfg, [target_file(1, path)])
    check("截断后从头读取", [e["message"] for e in events] == ["INFO truncated"], events)
    os.rename(path, path + ".1")
    with open(path, "wb") as f:
        f.write(b"ERROR rotated\n")
    events = agentmod.collect_logs(cfg, [target_file(1, path)])
    check("rename 轮转通过 inode 复位 offset", [e["message"] for e in events] == ["ERROR rotated"], events)

    capped = os.path.join(files, "capped.log")
    with open(path, "wb") as f:
        f.write(b"")
    with open(capped, "wb") as f:
        f.write(b"INFO one\nINFO two\nINFO three\n")
    limited = target_file(2, capped, lines=2)
    first = agentmod.collect_logs(cfg, [limited])
    second = agentmod.collect_logs(cfg, [limited])
    check("单轮行数限制且下轮继续 offset", [len(first), len(second)] == [2, 2 - 1]
          and second[0]["message"] == "INFO three", (first, second))
    filtered = target_file(3, capped, lines=1)
    filtered["include"] = "two|three"
    filtered["exclude"] = "three"
    filtered_events = agentmod.collect_logs(cfg, [filtered])
    filtered_events += agentmod.collect_logs(cfg, [filtered])
    check("include/exclude 且过滤行仍占行数额度", len(filtered_events) == 1
          and filtered_events[0]["message"] == "INFO two", filtered_events)

    def no_command(*args, **kwargs):
        raise AssertionError("无规则不应执行命令")

    empty_state = os.path.join(WORK, "empty-state")
    empty_cfg = {"state_dir": empty_state, "log_targets": []}
    check("无规则不执行 Docker 也不建状态文件", agentmod.collect_logs(empty_cfg, [], runner=no_command) == []
          and not os.path.exists(agentmod._log_state_path(empty_cfg)), "")

    # 容器 fake subprocess：argv 列表、时间戳、--since 与边界去重。
    calls = []

    def docker_fake(cmd, timeout=0):
        calls.append(list(cmd))
        if len(calls) == 1:
            return 0, ("2026-01-02T03:04:05.000000001Z ERROR first\n"
                       "2026-01-02T03:04:06.000000001Z INFO second\n"), ""
        return 0, ("2026-01-02T03:04:06.000000001Z INFO second\n"
                   "2026-01-02T03:04:07+00:00 FATAL third\n"), ""

    ctr = {"id": 8, "server_id": "s1", "name": "docker", "kind": "container", "container": "orders-api_1",
           "source": "s1/docker", "include": "", "exclude": "", "max_lines": 20, "enabled": True}
    docker_cfg = {"state_dir": os.path.join(WORK, "docker-state"), "log_targets": [ctr]}
    d1 = agentmod.collect_logs(docker_cfg, runner=docker_fake)
    d2 = agentmod.collect_logs(docker_cfg, runner=docker_fake)
    check("Docker 使用只读 argv 与 --timestamps/--tail", d1[0]["message"] == "ERROR first"
          and calls[0][1:3] == ["logs", "--timestamps"] and "--tail" in calls[0] and calls[0][-1] == "orders-api_1", calls)
    check("Docker 时间戳解析与级别识别", d1[0]["ts"] == 1767323045 and d2[0]["level"] == "crit", (d1, d2))
    check("Docker --since 边界摘要去重", len(d1) == 2 and len(d2) == 1 and d2[0]["message"] == "FATAL third"
          and "--since" in calls[1], (d1, d2, calls))

    # 关联提取、检索与严格租户 span 过滤。
    conn = mdb.connect()
    try:
        out = logstore.ingest(conn, [
            {"ts": NOW, "source": "s1/app", "level": "error", "message": "request failed",
             "attrs": {"trace": TRACE1, "span": "aaaaaaa1"}},
            {"ts": NOW, "source": "s2/other", "message": "traceId=%s span_id=bbbbbbb2 failed" % TRACE2},
            {"ts": NOW, "source": "free", "message": "trace_id=%s free" % TRACE1},
            {"ts": NOW, "source": "site:%d" % site_id, "message": "trace_id=%s site failed" % TRACE2},
        ], now=NOW)
        check("关联日志写入", out["accepted"] == 4, out)
        e1 = logstore.search(conn, {"trace_id": TRACE1, "source": "s1"}, now=NOW)["events"][0]
        e2 = logstore.search(conn, {"span_id": "bbbbbbb2"}, now=NOW)["events"][0]
        check("attrs trace/span 与 message traceId/span_id 均入库", e1["trace_id"] == TRACE1
              and e1["span_id"] == "aaaaaaa1" and e2["trace_id"] == TRACE2 and e2["span_id"] == "bbbbbbb2", (e1, e2))
        check("trace/span 检索条件与结果字段可用", e1["id"] and e2["source"] == "s2/other", "")
        add_span(conn, TRACE1, "aaaaaaa1", 1, "orders")
        add_span(conn, TRACE1, "ccccccc1", 2, "foreign")
        for ts, msg in ((NOW - 800, "before in window"), (NOW + 800, "after in window"), (NOW + 1000, "outside")):
            conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,tenant_id) VALUES(?,?,?,?,?,?,1)",
                         (ts, "s1", "cpu", "crit", "fire", msg))
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,?,NULL,'{}')",
                     (NOW, "s1", json.dumps({"cpu_pct": 9, "note": "password=hidden"})))
        conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,0,500,20,NULL,'down')",
                     (NOW, site_id))
        conn.commit()
        linked = logstore.correlate(conn, e1["id"], allowed={"s1"}, tenant_id=1)
        check("关联返回前后15分钟告警与最新快照", len(linked["alerts"]) == 2
              and linked["snapshot"]["data"]["cpu_pct"] == 9 and linked["site_check"] is None, linked)
        check("快照沿用脱敏", linked["snapshot"]["data"]["note"] != "password=hidden"
              and "hidden" not in linked["snapshot"]["data"]["note"], linked["snapshot"])
        check("租户只见本租户 span 摘要", [s["span_id"] for s in linked["spans"]] == ["aaaaaaa1"], linked["spans"])
        platform_view = logstore.correlate(conn, e1["id"])
        check("platform_admin 全量上下文可含同 trace 全部 span", len(platform_view["spans"]) == 2, platform_view["spans"])
        check("跨租户关联按不存在隐藏", logstore.correlate(conn, e1["id"], tenant_id=2) is None
              and logstore.correlate(conn, e1["id"], allowed={"s2"}) is None, "")
        site_event = logstore.search(conn, {"source": "site:%d" % site_id}, now=NOW)["events"][0]
        site_linked = logstore.correlate(conn, site_event["id"], tenant_id=2)
        check("网站日志关联最近检查", site_linked["site_check"]["status"] == 500
              and site_linked["snapshot"] is None, site_linked)
        check("租户日志检索不泄露自由日志或其他租户", logstore.search(conn, {"hours": 1}, tenant_id=1, now=NOW)["total"] == 1
              and logstore.search(conn, {"hours": 1}, tenant_id=2, now=NOW)["total"] == 2, "")
        check("租户统计与来源同样过滤", logstore.stats(conn, tenant_id=1, now=NOW)["total"] == 1
              and [x["source"] for x in logstore.sources(conn, tenant_id=1)] == ["s1/app"], "")
        injected = logstore.ingest(conn, [{"source": "s2/other", "message": "cross tenant"},
                                          {"source": "free", "message": "free injection"},
                                          {"source": "s1/app", "message": "own injection"}], now=NOW,
                                   actor="tenant-reporter")
        check("外部租户 actor 不能伪造其他租户或自由来源", injected["accepted"] == 1 and injected["skipped"] == 2,
              injected)
        tenant_rule = logstore.save_rule(conn, {"name": "甲日志告警", "keyword": "failed", "threshold": 1,
                                                "window_sec": 300, "tenant_id": 1})
        check("关键字规则保存并按租户列举", tenant_rule["tenant_id"] == 1
              and [x["id"] for x in logstore.list_rules(conn, tenant_id=1)] == [tenant_rule["id"]], tenant_rule)
        import alerts
        sent = []
        real_send = alerts.send

        def fake_send(cfg, title, lines, stamp, only=None, attachments=None):
            sent.append({"to": list(cfg["email"].get("to") or []), "lines": list(lines), "only": only})
            return [{"channel": only or "all", "ok": True}]

        alerts.send = fake_send
        try:
            fired = logstore.run_rules(conn, now=NOW)
        finally:
            alerts.send = real_send
        delivered = sent[0] if sent else {}
        check("租户规则统计与通知不夹带其他租户日志", fired[0]["count"] == 1
              and delivered.get("to") == ["one@example.invalid"] and delivered.get("only") == "email"
              and any("s1/app" in line for line in delivered.get("lines", []))
              and not any("s2/other" in line for line in delivered.get("lines", [])), (fired, sent))
        logstore.delete_rule(conn, tenant_rule["id"])
    finally:
        conn.close()

    # hostagent report/config：伪造 source、他人规则与错误名称都不能写库。
    conn = mdb.connect()
    try:
        target = logstore.save_target(conn, {"path": path, "max_lines": 50, "enabled": True}, rule["id"], now=NOW)
        foreign = logstore.save_target(conn, {"server_id": "s2", "name": "foreign", "kind": "file",
                                              "path": path, "max_lines": 50}, now=NOW)
        ar = dict(conn.execute("SELECT * FROM agents WHERE server_id='s1'").fetchone())
        sr = dict(conn.execute("SELECT * FROM servers WHERE id='s1'").fetchone())
        conf = hostagent.pull_config(ar, sr, conn)
        check("pull_config 返回本服务器启用日志规则", [x["id"] for x in conf["log_targets"]] == [target["id"]], conf)
        payload = {"ts": NOW, "data": {"cpu_pct": 1}, "logs": [
            {"target_id": target["id"], "name": "app", "source": "s2/forged", "ts": NOW,
             "level": "ERROR", "message": "agent accepted password=hide"},
            {"target_id": foreign["id"], "name": "foreign", "source": "s2/foreign", "message": "foreign"},
            {"target_id": target["id"], "name": "wrong", "message": "wrong name"},
        ]}
        reply = hostagent.report(conn, ar, sr, payload, "127.0.0.1")
        check("report 返回规则与接收/跳过统计", reply["logs_accepted"] == 1 and reply["logs_skipped"] == 2
              and [x["id"] for x in reply["log_targets"]] == [target["id"]], reply)
        stored = conn.execute("SELECT source,owner,message FROM log_events WHERE message LIKE 'agent accepted%'").fetchone()
        check("report 覆盖伪造 source 且 owner 属于本机", stored["source"] == "s1/app" and stored["owner"] == "s1"
              and "hide" not in stored["message"], dict(stored))
        logstore.save_target(conn, {"enabled": False}, target["id"])
        check("禁用后配置不再下发且日志被跳过", hostagent.pull_config(ar, sr, conn)["log_targets"] == []
              and hostagent.report(conn, ar, sr, {"data": {}, "logs": [payload["logs"][0]]}, "127.0.0.1")["logs_accepted"] == 0, "")
    finally:
        conn.close()

    # fetch_config 复用鉴权/TLS 入口；上报失败时 logs 随原 payload 进入 spool。
    config_path = os.path.join(WORK, "agent.json")
    acfg = {"server_url": "https://monitor.invalid", "agent_id": "a" * 16, "secret": "not-logged-secret",
            "state_dir": os.path.join(WORK, "spool-state"), "_path": config_path, "interval": 300}
    captured = {}
    real_http = agentmod._http_json_request

    def fake_http(url, payload, headers=None, **kwargs):
        captured.update({"url": url, "payload": payload, "headers": headers, "kwargs": kwargs})
        return 200, b'{"ok":true,"log_targets":[]}'

    agentmod._http_json_request = fake_http
    try:
        code, body = agentmod.fetch_config(acfg)
    finally:
        agentmod._http_json_request = real_http
    check("fetch_config POST 协议复用 Bearer 鉴权", code == 200 and body["ok"]
          and captured["url"].endswith("/api/agent/config") and captured["payload"]["agent_id"] == "a" * 16
          and captured["headers"] == agentmod.auth_header(acfg) and "not-logged-secret" not in captured["url"], captured)

    startup = {}
    real_load, real_fetch = agentmod.load_config, agentmod.fetch_config
    real_apply, real_spool = agentmod.apply_server_config, agentmod.spool_flush
    agentmod.load_config = lambda path: dict(acfg)
    def startup_fetch(cfg):
        startup["fetch"] = cfg["agent_id"]
        return 200, {"interval": 300, "log_targets": []}
    agentmod.fetch_config = startup_fetch
    agentmod.apply_server_config = lambda cfg, body: startup.setdefault("apply", body)
    def stop_after_config(cfg, limit=3):
        raise KeyboardInterrupt()
    agentmod.spool_flush = stop_after_config
    try:
        agentmod.cmd_run(config_path)
    except KeyboardInterrupt:
        pass
    finally:
        agentmod.load_config, agentmod.fetch_config = real_load, real_fetch
        agentmod.apply_server_config, agentmod.spool_flush = real_apply, real_spool
    check("推送 Agent 启动即同步平台配置", startup.get("fetch") == "a" * 16
          and startup.get("apply", {}).get("log_targets") == [], startup)

    class OnceArgs(object):
        config = config_path
        push = True

    agentmod.save_config(config_path, acfg)
    real_collect, real_logs, real_send = agentmod.collect, agentmod.collect_logs, agentmod.send_report
    agentmod.collect = lambda cfg: {"hostname": "h", "os": "o", "arch": "a", "kernel": "k"}
    agentmod.collect_logs = lambda cfg: [{"target_id": 1, "name": "app", "message": "offline log"}]
    agentmod.send_report = lambda cfg, payload: (0, {"error": "offline"})
    try:
        rc = agentmod.cmd_once(OnceArgs())
    finally:
        agentmod.collect, agentmod.collect_logs, agentmod.send_report = real_collect, real_logs, real_send
    spools = agentmod.spool_list(acfg)
    spooled = json.loads(gzip.open(spools[0], "rb").read().decode("utf-8")) if spools else {}
    check("上报失败沿用 spool 且保留 logs", rc == 1 and len(spools) == 1
          and spooled.get("logs", [{}])[0].get("message") == "offline log", spooled)
    state_text = open(agentmod._log_state_path(acfg), encoding="utf-8").read() if os.path.exists(
        agentmod._log_state_path(acfg)) else ""
    check("状态与 spool 不写入 Agent 密钥", "not-logged-secret" not in json.dumps(spooled)
          and "not-logged-secret" not in state_text, "")

    shutil.rmtree(WORK, ignore_errors=True)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
