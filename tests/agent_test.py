#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.16 tests (sandbox only): AI agent access — API tokens, MCP (Streamable HTTP) and REST endpoints, tools,
batch vulnerability fix requests (plan -> one approval -> execution -> rescan -> report) and the skill scripts.

  Part A (in process): tokens, scopes, plan building, execution with a simulated package manager and rescan,
                       chat confirmation with an authenticator code, report content.
  Part B (webapp process): MCP protocol, auth errors, console approval, real execution on the 'local' server with
                       stub apt-get / dpkg-query on PATH, report download, skill zip, CLI client and stdio bridge.
  python3 tests/agent_test.py
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="agent_")
PORT = 8977
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK, "MONITOR_TERM_LOGS": os.path.join(WORK, "term_logs"),
                   "MONITOR_KEY": "/tmp/mt/opspulse_ed25519", "MONITOR_KNOWN_HOSTS": "/tmp/mt/known_hosts",
                   "MONITOR_SECTOOLS": os.path.join(WORK, "sectools")})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb        # noqa: E402
import agentapi                 # noqa: E402
import ai                       # noqa: E402
import mfa                      # noqa: E402
import secscan                  # noqa: E402
import webapp                   # noqa: E402,F401  registers the data providers used by the tools

res = []


def check(name, cond, info=""):
    res.append((bool(cond), name, "" if cond else str(info)[:400]))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:400]))


mdb.init_db()
conn = mdb.connect()
conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('security', '{\"mfa\": \"optional\"}')")
for u, role in (("admin", "admin"), ("viewer1", "viewer"), ("ops2", "admin")):
    if not conn.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
        conn.execute("INSERT INTO users(username, pw_hash, role, enabled, created_at) VALUES(?,?,?,1,?)",
                     (u, mdb.hash_password("Bootstrap-Pass-1"), role, int(time.time())))
conn.commit()
# a second Linux "server" (another id for the same local machine) and a network device
for sid, name, ct in (("lnx2", "测试二", "local"), ("sw1", "交换机", "snmp")):
    conn.execute("INSERT OR IGNORE INTO servers(id, name, conn_type, host, port, user, enabled, sort) VALUES(?,?,?,?,22,'root',1,9)",
                 (sid, name, ct, "127.0.0.1"))
conn.commit()
conn.close()


def vuln_meta(vulns):
    return {"ok": 1, "error": "", "ts": int(time.time()), "os": "Ubuntu 24.04", "vulns": vulns, "total": len(vulns),
            "counts": {"CRITICAL": sum(v["sev"] == "CRITICAL" for v in vulns), "HIGH": sum(v["sev"] == "HIGH" for v in vulns)},
            "kev": sum(v["kev"] for v in vulns), "fixable": sum(bool(v["fixed"]) for v in vulns)}


def V(cid, pkg, inst, fixed, sev="HIGH", kev=False):
    return {"id": cid, "pkg": pkg, "installed": inst, "fixed": fixed, "sev": sev, "kev": kev, "title": cid + " test",
            "url": "", "status": "fixed" if fixed else "affected"}


BASE_VULNS = [V("CVE-2024-6387", "openssh-server", "1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", "CRITICAL", True),
              V("CVE-2024-1111", "openssl", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.2", "HIGH"),
              V("CVE-2024-2222", "libfoo", "1.0", "", "CRITICAL"),
              V("CVE-2024-3333", "zlib1g", "1:1.3", "1:1.3-1ubuntu1", "MEDIUM")]
secscan._save_meta("vuln:local", vuln_meta(BASE_VULNS))
secscan._save_meta("vuln:lnx2", vuln_meta([V("CVE-2024-6387", "openssh-server", "1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", "CRITICAL", True)]))

# =========================================================== Part A
print("== Part A: tokens, plans, execution (in process)")
conn = mdb.connect()
row, tok_admin = agentapi.create_token(conn, {"name": "OpsAgent", "account": "admin", "scopes": ["read", "manage", "fix"],
                                             "chat_confirm": True, "expires_days": 30}, "admin")
check("token shown once, starts with opk_ and is not stored in clear",
      tok_admin.startswith("opk_") and tok_admin not in json.dumps([dict(r) for r in conn.execute("SELECT * FROM api_tokens")]))
check("token row: scopes, chat confirm, expiry", row["scopes"] == ["read", "manage", "fix"] and row["chat_confirm"] == 1
      and row["expires_at"] > time.time() + 29 * 86400, row)
try:
    agentapi.create_token(conn, {"name": "x", "account": "viewer1", "scopes": ["fix"]}, "admin")
    check("viewer account cannot get fix scope", False)
except mdb.ValidationError as e:
    check("viewer account cannot get fix scope", "只读" in str(e), e)
_, tok_view = agentapi.create_token(conn, {"name": "只读 AI", "account": "viewer1", "scopes": ["read"]}, "admin")
r_ip, tok_ip = agentapi.create_token(conn, {"name": "限 IP", "account": "admin", "scopes": ["read"], "ips": "10.9.0.0/16"}, "admin")
try:
    agentapi.create_token(conn, {"name": "bad", "account": "admin", "ips": "999.1.1.1"}, "admin")
    check("invalid IP rejected", False)
except mdb.ValidationError:
    check("invalid IP rejected", True)
conn.close()

ctx = agentapi.authenticate("Bearer " + tok_admin, "203.0.113.5")
check("authenticate: account, scopes, no group restriction for admin", ctx["account"] == "admin" and ctx["scopes"] == ["read", "manage", "fix"]
      and ctx["scope"] is None, ctx)
for hdr, code in (("Bearer opk_000000000000_" + "a" * 43, 401), ("Basic abc", 401), ("Bearer " + tok_admin[:-1] + "Z", 401)):
    try:
        agentapi.authenticate(hdr, "1.2.3.4")
        check("bad token rejected (%s…)" % hdr[:14], False)
    except agentapi.AuthError as e:
        check("bad token rejected (%s…)" % hdr[:14], e.code == code, e.msg)
try:
    agentapi.authenticate("Bearer " + tok_ip, "203.0.113.5")
    check("IP allowlist enforced", False)
except agentapi.AuthError as e:
    check("IP allowlist enforced", e.code == 403, e.msg)
check("IP allowlist allows inside the range", agentapi.authenticate("Bearer " + tok_ip, "10.9.3.4")["account"] == "admin")
vctx = agentapi.authenticate("Bearer " + tok_view, "203.0.113.5")
names = {t["name"] for t in agentapi.tools_for(vctx)}
check("read-only token sees only read tools", "get_overview" in names and "create_fix_request" not in names
      and "add_maintenance" not in names, names)
ok, msg = agentapi.call_tool(vctx, "create_fix_request", {"reason": "test"})
check("read-only token cannot call fix tools", not ok and "权限" in msg, msg)
check("confirm tool listed only when the token allows chat confirmation",
      "confirm_change_request" in {t["name"] for t in agentapi.tools_for(ctx)})

ok, ov = agentapi.call_tool(ctx, "get_overview", {})
check("get_overview", ok and ov["servers_total"] >= 2 and any(s["id"] == "local" for s in ov["servers"]), ov)
ok, vl = agentapi.call_tool(ctx, "list_vulnerabilities", {"kev_only": True})
check("list_vulnerabilities kev_only across servers", ok and {(v["server_id"], v["cve"]) for v in vl["vulnerabilities"]} ==
      {("local", "CVE-2024-6387"), ("lnx2", "CVE-2024-6387")}, vl)
ok, vl = agentapi.call_tool(ctx, "list_vulnerabilities", {"server_id": "local", "fixable_only": True})
check("list_vulnerabilities fixable_only", ok and len(vl["vulnerabilities"]) == 3, vl)
ok, so = agentapi.call_tool(ctx, "get_security_overview", {})
check("get_security_overview", ok and any(a["asset"] == "local" and a["vulnerabilities"]["known_exploited"] == 1 for a in so["assets"]), so)
ok, rep = agentapi.call_tool(ctx, "generate_report", {"kind": "security"})
check("security report (markdown, KEV table)", ok and rep["report_markdown"].startswith("# 安全报告") and "CVE-2024-6387" in rep["report_markdown"], rep)
ok, rep = agentapi.call_tool(ctx, "generate_report", {"kind": "weekly", "days": 7})
check("weekly report", ok and "统计周期" in rep["report_markdown"] and "## 安全状况" in rep["report_markdown"], str(rep)[:300])

# plan building
ok, msg = agentapi.call_tool(ctx, "create_fix_request", {"reason": "x"})
check("reason required", not ok and "reason" in msg, msg)
ok, msg = agentapi.call_tool(ctx, "create_fix_request", {"reason": "修复测试", "vulnerabilities": [{"server_id": "nope"}]})
check("unknown server rejected", not ok and "nope" in msg, msg)
ok, msg = agentapi.call_tool(ctx, "create_fix_request", {"reason": "修复测试", "findings": [
    {"asset": "local", "key": "b:ssh_root", "commands": ["reboot"]}]})
check("finding must exist on the asset", not ok and "b:ssh_root" in msg, msg)
plan = agentapi.build_plan(ctx, {"vulnerabilities": [{"server_id": "local"}, {"cve": "CVE-2024-6387"}]})
loc = next(e for e in plan["servers"] if e["id"] == "local")
check("server-wide selection = fixable vulns; CVE selection = all affected servers",
      {v["cve"] for v in loc["vulns"]} == {"CVE-2024-6387", "CVE-2024-1111", "CVE-2024-3333"}
      and {e["id"] for e in plan["servers"]} == {"local", "lnx2"}, plan)
check("no fixed version -> manual list", any(m["cve"] == "CVE-2024-2222" and "暂无修复版本" in m["why"] for m in plan["manual"]), plan["manual"])
check("packages de-duplicated and counted", loc["packages"] == ["openssh-server", "openssl", "zlib1g"] and plan["counts"]["kev"] == 2, plan["counts"])
plan2 = agentapi.build_plan(ctx, {"vulnerabilities": [{"server_id": "local"}], "severity": ["CRITICAL"]})
check("severity filter on server-wide selection", [v["cve"] for v in plan2["servers"][0]["vulns"]] == ["CVE-2024-6387"], plan2)
try:
    agentapi._check_cmd("systemctl stop sshd")
    check("dangerous command refused", False)
except agentapi.ToolError:
    check("dangerous command refused", True)
for c in ("rm -rf / ", "shutdown -r now", "iptables -F", "mkfs.ext4 /dev/sdb"):
    try:
        agentapi._check_cmd(c)
        check("dangerous: " + c, False)
    except agentapi.ToolError:
        pass
check("ordinary config command accepted", agentapi._check_cmd("sshd -t && systemctl reload sshd").startswith("sshd"))

# a real baseline-style finding for 'local' so the findings path can be tested

conn = mdb.connect()
baseline_res = {"ok": 1, "ts": int(time.time()), "summary": {"crit": 1, "warn": 0}, "findings": [
    {"id": "ssh_root", "lv": "crit", "title": "root 远程登录", "detail": "PermitRootLogin yes", "advice": ""}]}
mdb.set_meta(conn, "baseline:local", json.dumps(baseline_res))
conn.commit()
conn.close()
check("baseline finding visible", any(i["key"] == "b:ssh_root" for i in secscan.asset_issues(mdb.connect(), "local")))

ok, fx = agentapi.call_tool(ctx, "create_fix_request", {
    "reason": "修复在野利用漏洞和 SSH root 登录",
    "vulnerabilities": [{"server_id": "local"}, {"cve": "CVE-2024-6387"}],
    "findings": [{"asset": "local", "key": "b:ssh_root", "commands": ["echo backup-ok", "echo PermitRootLogin-fixed"],
                  "rollback": ["echo restore"], "note": "测试"},
                 {"asset": "sw1", "key": "b:snmp_default", "commands": ["x"]}]})
check("findings on unknown key of a device rejected", not ok, fx)
ok, fx = agentapi.call_tool(ctx, "create_fix_request", {
    "reason": "修复在野利用漏洞和 SSH root 登录",
    "vulnerabilities": [{"server_id": "local"}, {"cve": "CVE-2024-6387"}],
    "findings": [{"asset": "local", "key": "b:ssh_root", "commands": ["echo backup-ok", "echo PermitRootLogin-fixed"],
                  "rollback": ["echo restore"], "note": "测试"}]})
rid = fx.get("request_id") if ok else None
check("create_fix_request -> pending with plan markdown and confirm instructions",
      ok and fx["status"] == "pending" and "openssh-server" in fx["plan_markdown"] and len(fx["how_to_confirm"]) == 2, fx)
check("plan markdown lists the agent's commands and the manual item",
      ok and "echo PermitRootLogin-fixed" in fx["plan_markdown"] and "CVE-2024-2222" in fx["plan_markdown"], fx.get("plan_markdown", "")[:500])
ok, g = agentapi.call_tool(ctx, "get_change_request", {"request_id": rid})
check("get_change_request pending", ok and g["status"] == "pending" and g["counts"]["servers"] == 2, g)

# chat confirmation with an authenticator code
secret = mfa.new_secret()
conn = mdb.connect()
conn.execute("UPDATE users SET totp_enabled=1, totp_secret=?, totp_last=0 WHERE username='ops2'", (secret,))
conn.commit()
conn.close()
ok, msg = agentapi.call_tool(ctx, "confirm_change_request", {"request_id": rid, "approver": "ops2", "code": "000000"})
check("wrong code refused", not ok and "确认失败" in msg, msg)
ok, msg = agentapi.call_tool(ctx, "confirm_change_request", {"request_id": rid, "approver": "admin",
                                                          "code": mfa.code_at(secret, int(time.time() // 30))})
check("approver without authenticator refused", not ok, msg)

# simulated execution: package manager + rescan
STATE = {"openssh-server": "1:9.6p1-3ubuntu13", "openssl": "3.0.13-0ubuntu3", "zlib1g": "1:1.3"}
CMDS = []


def fake_run(server, command, timeout=None):
    CMDS.append((server["id"], command))
    if "dpkg-query -W" in command and "for p in" in command:
        pk = command.split("for p in ", 1)[1].split("; do", 1)[0].split()
        return 0, "\n".join("deb|%s|%s" % (p, STATE.get(p, "")) for p in pk)
    if "--only-upgrade" in command:
        pk = command.split("force-confold ", 1)[1].split("\n", 1)[0].split()
        for p in pk:
            if p != "zlib1g":                       # zlib1g: the repository has no newer version yet
                STATE[p] = STATE[p] + ".fixed"
        return 0, "upgraded"
    return 0, "ok: " + command


def fake_scan(server, kind):
    if kind == "vuln":
        vu = secscan._meta_json(mdb.connect(), "vuln:" + server["id"])
        vu["vulns"] = [v for v in vu["vulns"] if not STATE.get(v["pkg"], "").endswith(".fixed")]
        vu["ts"] = int(time.time()) + 1
        secscan._save_meta("vuln:" + server["id"], vu)
    if kind == "baseline":
        conn = mdb.connect()
        mdb.set_meta(conn, "baseline:" + server["id"], json.dumps(dict(baseline_res, findings=[], summary={"crit": 0, "warn": 0})))
        conn.commit()
        conn.close()
    secscan.after_scan(server["id"])
    return {kind: {"ok": 1}}


real_run, real_scan = ai.run_write_cmd, secscan.scan
ai.run_write_cmd, secscan.scan = fake_run, fake_scan
code = mfa.code_at(secret, int(time.time() // 30))
started = []
real_thread_start = agentapi.threading.Thread.start
agentapi.threading.Thread.start = lambda self: started.append(self)     # run synchronously below
try:
    ok, msg = agentapi.call_tool(ctx, "confirm_change_request", {"request_id": rid, "approver": "ops2", "code": code})
    check("chat confirmation with a fresh authenticator code", ok and msg["status"] == "approved", msg)
    ok2, msg2 = agentapi.call_tool(ctx, "confirm_change_request", {"request_id": rid, "approver": "ops2", "code": code})
    check("cannot confirm twice / code not reusable", not ok2, msg2)
    conn = mdb.connect()
    st = {r["key"]: r["state"] for r in conn.execute("SELECT key, state FROM sec_state WHERE asset='local'")}
    conn.close()
    check("approval records 'planned fix' for KEV and finding keys", st.get("b:ssh_root") == "plan"
          and st.get("v:CVE-2024-6387:openssh-server") == "plan", st)
    for t in started:
        t._target(*t._args)
finally:
    agentapi.threading.Thread.start = real_thread_start
    ai.run_write_cmd, secscan.scan = real_run, real_scan
conn = mdb.connect()
r = agentapi.get_request(conn, rid)
st = {r2["key"]: r2["state"] for r2 in conn.execute("SELECT key, state FROM sec_state WHERE asset='local'")}
conn.close()
check("execution: partial (zlib1g has no newer version in the repository)", r["status"] == "partial"
      and r["result"]["fixed"] == 4 and r["result"]["still_open"] == 1, r["result"].get("summary"))
check("commands ran in order: query, upgrade, query, then the agent's commands",
      [c[1][:12] for c in CMDS if c[0] == "local"][:3] == ["for p in ope", 'SUDO=""; [ "', "for p in ope"]
      and any(c[1] == "echo PermitRootLogin-fixed" for c in CMDS), CMDS[:5])
check("planned items closed as fixed after the rescan", st.get("b:ssh_root") == "fixed"
      and st.get("v:CVE-2024-6387:openssh-server") == "fixed", st)
rep = r["report"]
check("report: conclusion, versions before/after, per-item result", rep.startswith("# 漏洞修复报告") and "## 结论" in rep
      and "1:9.6p1-3ubuntu13.fixed" in rep and "❌ 仍存在" in rep and "✅ 已修复" in rep, rep[:600])
check("report: rollback commands", "apt-get install -y --allow-downgrades" in rep and "openssh-server=1:9.6p1-3ubuntu13" in rep
      and "echo restore" in rep, rep[-1500:])
check("report: approver and how", "ops2" in rep and "验证码" in rep)
ok, fr = agentapi.call_tool(ctx, "get_change_report", {"request_id": rid})
check("get_change_report returns the stored report", ok and fr["report_markdown"] == rep)
ok, lst = agentapi.call_tool(ctx, "list_change_requests", {})
check("list_change_requests", ok and lst[0]["id"] == rid and "已修复" in lst[0]["summary"], lst)

# viewer scope: group-limited account must not see other servers' requests
conn = mdb.connect()
conn.execute("UPDATE users SET all_groups=0 WHERE username='viewer1'")
conn.commit()
conn.close()
vctx = agentapi.authenticate("Bearer " + tok_view, "203.0.113.5")
ok, lst = agentapi.call_tool(vctx, "list_change_requests", {})
check("group-limited account sees no servers and no fix requests", ok and lst == [], lst)
ok, ov = agentapi.call_tool(vctx, "get_overview", {})
check("group-limited overview is empty", ok and ov["servers_total"] == 0, ov)
ok, msg = agentapi.call_tool(vctx, "generate_report", {"kind": "weekly"})
check("weekly report needs an all-groups account", not ok, msg)

# cancel / reject / expiry
secscan._save_meta("vuln:lnx2", vuln_meta([V("CVE-2024-6387", "openssh-server", "1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", "CRITICAL", True)]))
ok, fx2 = agentapi.call_tool(ctx, "create_fix_request", {"reason": "第二个申请", "vulnerabilities": [{"server_id": "lnx2"}]})
ok, c = agentapi.call_tool(ctx, "cancel_change_request", {"request_id": fx2["request_id"]})
check("cancel pending request", ok and c["status"] == "cancelled", c)
ok, c = agentapi.call_tool(ctx, "cancel_change_request", {"request_id": fx2["request_id"]})
check("cannot cancel twice", not ok)
ok, fx3 = agentapi.call_tool(ctx, "create_fix_request", {"reason": "第三个申请", "vulnerabilities": [{"server_id": "lnx2"}]})
conn = mdb.connect()
conn.execute("UPDATE fix_requests SET created_at=created_at-90000 WHERE id=?", (fx3["request_id"],))
conn.commit()
check("request expires after 24 h", agentapi.get_request(conn, fx3["request_id"])["status"] == "expired")
conn.close()

# ---- server operation requests (install packages / services / commands)
conn = mdb.connect()
conn.execute("INSERT OR IGNORE INTO servers(id, name, conn_type, host, port, user, enabled, sort) VALUES('win1','Windows 测试','windows','10.0.0.5',22,'monitor',1,9)")
conn.commit()
conn.close()
names = {t["name"] for t in agentapi.tools_for(ctx)}
check("token without 'ops' scope does not see create_ops_request", "create_ops_request" not in names)
conn = mdb.connect()
_, tok_ops = agentapi.create_token(conn, {"name": "运维 AI", "account": "admin", "scopes": ["read", "ops"], "chat_confirm": True}, "admin")
conn.close()
octx = agentapi.authenticate("Bearer " + tok_ops, "203.0.113.5")
names = {t["name"] for t in agentapi.tools_for(octx)}
check("'ops' token: create_ops_request + generic request tools, no fix tool", {"create_ops_request", "confirm_change_request",
      "cancel_change_request"} <= names and "create_fix_request" not in names, names)
for bad, why in (({"servers": [{"server_id": "local", "services": [{"name": "sshd", "action": "stop"}]}]}, "sshd"),
                 ({"servers": [{"server_id": "local", "services": [{"name": "firewalld", "action": "disable"}]}]}, "firewalld"),
                 ({"servers": [{"server_id": "local", "install": ["-y; rm"]}]}, "软件包名称"),
                 ({"servers": [{"server_id": "win1", "install": ["nginx"]}]}, "Windows"),
                 ({"servers": [{"server_id": "sw1", "services": [{"name": "x", "action": "start"}]}]}, "网络设备"),
                 ({"servers": [{"server_id": "local", "services": [{"name": "nginx", "action": "explode"}]}]}, "服务操作"),
                 ({"servers": [{"server_id": "local", "commands": ["reboot"]}]}, "命令被拒绝"),
                 ({"servers": [{"server_id": "local"}]}, "没有要执行")):
    ok, msg = agentapi.call_tool(octx, "create_ops_request", dict(bad, reason="运维测试"))
    check("ops plan refused: " + why, not ok and why in msg, msg)
ok, op = agentapi.call_tool(octx, "create_ops_request", {"reason": "安装并启用 nginx", "servers": [
    {"server_id": "local", "install": ["nginx", "curl"], "commands": [{"cmds": ["echo configured"], "rollback": ["echo unconfigure"], "note": "写入站点配置"}],
     "services": [{"name": "nginx", "action": "enable"}, {"name": "nginx", "action": "start"}, {"name": "cron", "action": "restart"}]},
    {"server_id": "win1", "services": [{"name": "Spooler", "action": "stop"}]}]})
orid = op.get("request_id") if ok else ""
check("create_ops_request -> OP… pending, plan lists install / commands / services in order", ok and orid.startswith("OP")
      and op["kind"] == "ops" and op["counts"] == {"servers": 2, "install": 2, "services": 4, "commands": 1}
      and op["plan_markdown"].index("安装软件包") < op["plan_markdown"].index("运行命令") < op["plan_markdown"].index("设为开机启动服务"), op)
ok, msg = agentapi.call_tool(vctx, "get_change_request", {"request_id": orid})
check("group-limited account cannot read the ops request", not ok, msg)

PK = {"curl": "8.5.0-2ubuntu10"}
SV = {"nginx": ["inactive", "disabled"], "cron": ["active", "enabled"], "Spooler": ["Running", "Automatic"]}
OCMDS = []


def ops_run(server, command, timeout=None):
    OCMDS.append((server["id"], command))
    if "for p in" in command:
        pk = command.split("for p in ", 1)[1].split("; do", 1)[0].split()
        return 0, "\n".join("deb|%s|%s" % (p, PK.get(p, "")) for p in pk)
    if "apt-get install" in command:
        for p in command.split("force-confold ", 1)[1].split("\n", 1)[0].split():
            PK.setdefault(p, "1.24.0-2ubuntu7")
        return 0, "installed"
    if "for s in" in command:
        sv = command.split("for s in ", 1)[1].split("; do", 1)[0].split()
        return 0, "\n".join("svc|%s|%s|%s" % (x, SV[x][0], SV[x][1]) for x in sv)
    if "Get-Service" in command and "foreach" in command:
        return 0, "svc|Spooler|%s|%s" % tuple(SV["Spooler"])
    if "systemctl" in command:
        act, name = command.split("systemctl ", 1)[1].split()[:2]
        SV[name] = [{"start": "active", "restart": "active", "reload": "active", "stop": "inactive"}.get(act, SV[name][0]),
                    {"enable": "enabled", "disable": "disabled"}.get(act, SV[name][1])]
        return 0, ""
    if command.startswith("Stop-Service"):
        SV["Spooler"][0] = "Stopped"
        return 0, ""
    return 0, "ok"


real_run = ai.run_write_cmd
ai.run_write_cmd = ops_run
started = []
agentapi.threading.Thread.start = lambda self: started.append(self)
try:
    code = mfa.code_at(secret, int(time.time() // 30) + 1)
    ok, msg = agentapi.call_tool(octx, "confirm_change_request", {"request_id": orid, "approver": "ops2", "code": code})
    check("ops request confirmed in chat", ok, msg)
    for t in started:
        t._target(*t._args)
finally:
    agentapi.threading.Thread.start = real_thread_start
    ai.run_write_cmd = real_run
conn = mdb.connect()
r = agentapi.get_request(conn, orid)
conn.close()
order = [c[1].split("\n")[0][:30] for c in OCMDS if c[0] == "local"]
check("ops execution order: query, service state, install, command, services, then checks",
      "apt-get install" in OCMDS[2][1] and OCMDS[3][1] == "echo configured" and "systemctl enable nginx" in OCMDS[4][1]
      and "systemctl start nginx" in OCMDS[5][1] and "systemctl restart cron" in OCMDS[6][1], order)
check("ops result: all items checked OK -> done", r["status"] == "done" and r["result"]["ok_items"] == r["result"]["total_items"] == 6,
      (r["status"], r["result"].get("summary")))
rep2 = r["report"]
check("ops report: items, state after, rollback (remove new package, stop/disable nginx, Windows start + command rollback)",
      rep2.startswith("# 服务器运维报告") and "安装 nginx" in rep2 and "运行状态 active，开机启动 enabled" in rep2
      and "apt-get remove -y nginx" in rep2 and "curl" not in rep2.split("## 回退方案")[1].split("```")[1].split("apt-get remove")[1].split("\n")[0]
      and "systemctl disable nginx" in rep2 and "systemctl stop nginx" in rep2 and "Start-Service -Name 'Spooler'" in rep2
      and "echo unconfigure" in rep2, rep2[-1200:])
ok, msg = agentapi.call_tool(octx, "create_fix_request", {"reason": "无权限"})
check("'ops' token cannot create fix requests", not ok)

# ---- kernels (v2.16.2): Ubuntu ABI packages -> meta-package upgrade, "pending reboot" instead of "still open"
KV = [V("CVE-2025-1000", "linux-headers-6.8.0-101", "6.8.0-101.101", "6.8.0-110.110", "HIGH"),
      V("CVE-2025-1000", "linux-modules-6.8.0-101-generic", "6.8.0-101.101", "6.8.0-110.110", "HIGH"),
      V("CVE-2024-50302", "linux-image-6.8.0-101-generic", "6.8.0-101.101", "6.8.0-110.110", "HIGH", True),
      V("CVE-2025-2000", "libbrotli1", "1.1.0-2", "1.1.0-2ubuntu1", "MEDIUM")]
secscan._save_meta("vuln:lnx2", vuln_meta(KV))
kp = agentapi.build_plan(ctx, {"vulnerabilities": [{"server_id": "lnx2"}]})
ke = kp["servers"][0]
check("kernel ABI packages are not upgraded by name; meta-package step planned", ke["packages"] == ["libbrotli1"]
      and ke["kernel"] == "deb" and len(ke["kernel_abi"]) == 3, ke)
ok, kx = agentapi.call_tool(ctx, "create_fix_request", {"reason": "内核测试", "vulnerabilities": [{"server_id": "lnx2"}]})
check("plan explains the kernel step and the reboot", ok and "更新内核" in kx["plan_markdown"] and "重启服务器" in kx["plan_markdown"], kx)
KCMDS = []


def k_run(server, command, timeout=None):
    KCMDS.append(command)
    if "for p in" in command:
        pk = command.split("for p in ", 1)[1].split("; do", 1)[0].split()
        return 0, "\n".join("deb|%s|1.1.0-2" % p for p in pk)
    if "kernel meta-packages" in command:
        return 0, "running kernel: 6.8.0-101-generic\nkernel meta-packages: linux-generic linux-image-generic\n@@NEWEST@@ 6.8.0-110-generic"
    return 0, "ok"


def k_scan(server, kind):
    vu = secscan._meta_json(mdb.connect(), "vuln:" + server["id"])
    vu["vulns"] = [v for v in vu["vulns"] if v["pkg"] != "libbrotli1"]     # old kernel packages are still installed
    secscan._save_meta("vuln:" + server["id"], vu)
    return {kind: {"ok": 1}}


real_run, real_scan = ai.run_write_cmd, secscan.scan
ai.run_write_cmd, secscan.scan = k_run, k_scan
try:
    agentapi.threading.Thread.start = lambda self: self._target(*self._args)
    agentapi.approve(kx["request_id"], "admin", "测试", "127.0.0.1")
finally:
    agentapi.threading.Thread.start = real_thread_start
    ai.run_write_cmd, secscan.scan = real_run, real_scan
conn = mdb.connect()
kr = agentapi.get_request(conn, kx["request_id"])
conn.close()
check("kernel: meta-package step ran after the normal upgrade", any("kernel meta-packages" in c for c in KCMDS)
      and any("--only-upgrade" in c and "libbrotli1" in c and "linux-headers" not in c for c in KCMDS), KCMDS[:4])
check("kernel vulns count as 'pending reboot', not 'still open'; status done", kr["status"] == "done"
      and kr["result"]["reboot"] == 3 and kr["result"]["fixed"] == 1 and kr["result"]["still_open"] == 0, kr["result"].get("summary"))
check("report: new kernel, reboot needed, cleanup command", "6.8.0-110-generic" in kr["report"] and "需要重启服务器才生效" in kr["report"]
      and "apt-get autoremove --purge -y" in kr["report"] and "⏳ 待重启生效" in kr["report"], kr["report"][:1500])

# ---- one authenticator code confirms several requests (v2.16.1)
secscan._save_meta("vuln:lnx2", vuln_meta([V("CVE-2024-6387", "openssh-server", "1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", "CRITICAL", True)]))
secscan._save_meta("vuln:local", vuln_meta(BASE_VULNS))
ids = []
for sid in ("local", "lnx2"):
    ok, x = agentapi.call_tool(ctx, "create_fix_request", {"reason": "批量确认测试", "vulnerabilities": [{"server_id": sid}]})
    ids.append(x["request_id"])
ok, x = agentapi.call_tool(octx, "create_ops_request", {"reason": "批量确认测试", "servers": [{"server_id": "local", "install": ["htop"]}]})
ids.append(x["request_id"])
started = []
agentapi.threading.Thread.start = lambda self: started.append(self)
try:
    def fresh_code():
        c = mdb.connect()
        c.execute("UPDATE users SET totp_last=0 WHERE username='ops2'")
        c.commit()
        c.close()
        return mfa.code_at(secret, int(time.time() // 30))
    code = fresh_code()
    ok, msg = agentapi.call_tool(ctx, "confirm_change_request", {"request_ids": ids, "approver": "ops2", "code": code})
    check("fix-only token cannot confirm a batch containing an ops request", not ok and "服务器运维" in msg, msg)
    ok, msg = agentapi.call_tool(ctx, "confirm_change_request", {"request_ids": ids[:2], "approver": "ops2", "code": code})
    check("one code confirms two requests", ok and msg["approved"] == ids[:2] and len(started) == 2, msg)
    code = fresh_code()
    ok, msg = agentapi.call_tool(octx, "confirm_change_request", {"all_pending": True, "approver": "ops2", "code": code})
    check("all_pending confirms the remaining request the token may handle (ops only)", ok and msg["approved"] == [ids[2]], msg)
finally:
    agentapi.threading.Thread.start = real_thread_start
conn = mdb.connect()
check("batch: all three approved", all(agentapi.get_request(conn, i)["status"] == "approved" for i in ids))
conn.execute("UPDATE fix_requests SET status='cancelled' WHERE id IN (?,?,?)", ids)
conn.commit()
conn.close()
big = [V("CVE-2025-%05d" % i, "pkg%d" % (i % 300), "1", "2") for i in range(3000)]
secscan._save_meta("vuln:lnx2", vuln_meta(big))
ok, x = agentapi.call_tool(ctx, "create_fix_request", {"reason": "大批量测试", "vulnerabilities": [{"server_id": "lnx2"}, {"server_id": "local"}]})
check("one request may hold thousands of vulnerability rows (limit is per package count)", ok and x["counts"]["vulns"] >= 3000
      and x["counts"]["packages"] >= 300, x if not ok else x["counts"])

# revoke
conn = mdb.connect()
agentapi.revoke_token(conn, row["id"])
conn.close()
try:
    agentapi.authenticate("Bearer " + tok_admin, "203.0.113.5")
    check("revoked token rejected", False)
except agentapi.AuthError as e:
    check("revoked token rejected", e.code == 401 and "吊销" in e.msg, e.msg)

# MCP message handling (in process)
ctx2 = agentapi.authenticate("Bearer " + tok_view, "203.0.113.5")
ini = agentapi.handle_mcp(ctx2, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t"}}})
check("initialize negotiates a supported protocol version", ini["result"]["protocolVersion"] == "2025-03-26"
      and ini["result"]["capabilities"]["tools"] == {"listChanged": False}, ini)
check("notification gets no response", agentapi.handle_mcp(ctx2, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None)
check("unknown method -> -32601", agentapi.handle_mcp(ctx2, {"jsonrpc": "2.0", "id": 2, "method": "foo"})["error"]["code"] == -32601)
tc = agentapi.handle_mcp(ctx2, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "create_fix_request", "arguments": {}}})
check("tool error reported with isError", tc["result"]["isError"] is True, tc)

# =========================================================== Part B
print("== Part B: webapp process")
STUB = os.path.join(WORK, "stubbin")
os.makedirs(STUB)
PKGSTATE = os.path.join(WORK, "pkgstate.json")
json.dump({"openssh-server": "1:9.6p1-3ubuntu13", "openssl": "3.0.13-0ubuntu3", "zlib1g": "1:1.3"}, open(PKGSTATE, "w"))
open(os.path.join(STUB, "dpkg-query"), "w").write('''#!/usr/bin/env python3
import json, sys
st = json.load(open(%r))
p = sys.argv[-1]
if p in st: sys.stdout.write(st[p])
else: sys.exit(1)
''' % PKGSTATE)
open(os.path.join(STUB, "apt-get"), "w").write('''#!/usr/bin/env python3
import json, sys
open(%r, "a").write(" ".join(sys.argv[1:]) + "\\n")
if "update" in sys.argv and "Acquire::AllowReleaseInfoChange::Label=true" not in " ".join(sys.argv):
    sys.stderr.write("E: Repository changed its 'Label' value\\n"); sys.exit(100)
if "update" in sys.argv:
    sys.stderr.write("E: Failed to fetch https://ppa.example/ubuntu/dists/noble/InRelease\\n"); sys.exit(100)
if "install" in sys.argv:
    st = json.load(open(%r))
    up = "--only-upgrade" in sys.argv
    for p in sys.argv[sys.argv.index("install") + 1:]:
        if p.startswith("-") or "::" in p:
            continue
        if p in st and up: st[p] += ".fixed"
        elif p not in st and not up: st[p] = "1.0"
    json.dump(st, open(%r, "w"))
''' % (os.path.join(WORK, "apt.log"), PKGSTATE, PKGSTATE))
SVSTATE = os.path.join(WORK, "svcstate.json")
json.dump({"nginx": ["inactive", "disabled"]}, open(SVSTATE, "w"))
open(os.path.join(STUB, "systemctl"), "w").write('''#!/usr/bin/env python3
import json, sys
st = json.load(open(%r))
a, n = sys.argv[1], sys.argv[2]
cur = st.setdefault(n, ["inactive", "disabled"])
if a == "is-active": print(cur[0]); sys.exit(0 if cur[0] == "active" else 3)
if a == "is-enabled": print(cur[1]); sys.exit(0 if cur[1] == "enabled" else 1)
if a in ("start", "restart", "reload"): cur[0] = "active"
if a == "stop": cur[0] = "inactive"
if a == "enable": cur[1] = "enabled"
if a == "disable": cur[1] = "disabled"
json.dump(st, open(%r, "w"))
''' % (SVSTATE, SVSTATE))
for f in ("dpkg-query", "apt-get", "systemctl"):
    os.chmod(os.path.join(STUB, f), 0o755)
secscan._save_meta("vuln:local", vuln_meta(BASE_VULNS))
env = dict(os.environ, PATH=STUB + ":" + os.environ["PATH"])
web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], cwd=ROOT, env=env,
                       stdout=open(os.path.join(WORK, "web.log"), "w"), stderr=subprocess.STDOUT)
BASE = "http://127.0.0.1:%d" % PORT


def http(method, path, body=None, headers=None, raw=False):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            b = r.read()
            return r.status, (b if raw else (json.loads(b) if b else None)), r.headers
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            b = json.loads(b)
        except ValueError:
            pass
        return e.code, b, e.headers


for _ in range(50):
    try:
        if http("GET", "/api/version")[0] == 200:
            break
    except Exception:
        time.sleep(0.2)
try:
    from http import cookiejar
    cj = cookiejar.CookieJar()
    cookiejar.DefaultCookiePolicy.return_ok_secure = lambda self, c, r: True
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def console(method, path, body=None, raw=False, opener=None):
        req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                     headers={"Content-Type": "application/json", "X-Requested-With": "monitor"})
        try:
            with (opener or op).open(req, timeout=60) as r:
                b = r.read()
                return r.status, (b if raw else json.loads(b)), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers

    st, b, _ = console("POST", "/api/login", {"username": "admin", "password": "Bootstrap-Pass-1"})
    check("console login", st == 200, b)
    st, b, _ = console("POST", "/api/admin/agent/tokens", {"name": "Ops assistant", "account": "admin", "scopes": ["read", "manage", "fix"]})
    check("creating a token needs re-verification", st == 403, b)
    st, b, _ = console("POST", "/api/admin/agent/tokens", {"name": "Ops assistant", "account": "admin", "scopes": ["read", "manage", "fix"],
                                                          "password": "Bootstrap-Pass-1"})
    tok = b.get("token", "")
    check("console creates a token (shown once)", st == 200 and tok.startswith("opk_"), b)
    st, b, _ = console("GET", "/api/admin/agent")
    check("console lists tokens without secrets, MCP URL", st == 200 and tok not in json.dumps(b) and b["mcp_url"].endswith("/mcp"), b)
    AUTH = {"Authorization": "Bearer " + tok, "Accept": "application/json, text/event-stream"}

    st, b, h = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    check("MCP without token -> 401 + WWW-Authenticate", st == 401 and "Bearer" in (h.get("WWW-Authenticate") or ""), (st, b))
    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, dict(AUTH, Origin="https://evil.example"))
    check("cross-site Origin refused", st == 403, b)
    st, b, h = http("GET", "/mcp", None, AUTH)
    check("GET /mcp -> 405 (no SSE stream)", st == 405 and h.get("Allow") == "POST", st)
    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}, AUTH)
    check("MCP initialize", st == 200 and b["result"]["serverInfo"]["name"] == "opspulse"
          and b["result"]["protocolVersion"] == "2025-06-18", b)
    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, AUTH)
    check("MCP notification -> 202", st == 202, st)
    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, AUTH)
    tl = [t["name"] for t in b["result"]["tools"]]
    check("MCP tools/list (fix tools, no confirm tool without the option)", "create_fix_request" in tl
          and "confirm_change_request" not in tl and all("inputSchema" in t for t in b["result"]["tools"]), tl)
    st, b, _ = http("POST", "/mcp", [{"jsonrpc": "2.0", "id": 3, "method": "ping"},
                                     {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_overview", "arguments": {}}}], AUTH)
    check("MCP batch: ping + tools/call", st == 200 and len(b) == 2 and b[1]["result"]["isError"] is False
          and "servers_total" in b[1]["result"]["content"][0]["text"], b)
    st, b, _ = http("POST", "/mcp", b"{bad json", AUTH)
    check("MCP parse error -> -32700", st == 400 and b["error"]["code"] == -32700, b)
    st, b, _ = http("GET", "/api/agent/v1/tools", None, AUTH)
    check("REST tool list", st == 200 and b["account"] == "admin" and len(b["tools"]) >= 15, b)
    st, b, _ = http("POST", "/api/agent/v1/call", {"tool": "list_vulnerabilities", "arguments": {"server_id": "local", "kev_only": True}}, AUTH)
    check("REST call", st == 200 and b["ok"] and b["result"]["vulnerabilities"][0]["cve"] == "CVE-2024-6387", b)
    st, b, _ = http("POST", "/api/agent/v1/call", {"tool": "add_maintenance", "arguments": {"target": "lnx2", "minutes": 30, "reason": "AI 测试维护"}}, AUTH)
    check("manage tool: add_maintenance", st == 200 and b["ok"], b)
    st, b, _ = console("GET", "/api/admin/audit?limit=20")
    check("audit shows the AI access token name", any(i["action"] == "agent_add_maintenance" and "Ops assistant" in i["detail"] for i in b["items"]), b["items"][:3])

    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "create_fix_request", "arguments": {
        "reason": "通过 MCP 修复测试机漏洞", "vulnerabilities": [{"server_id": "local"}]}}}, AUTH)
    out = json.loads(b["result"]["content"][0]["text"])
    rid = out.get("request_id")
    check("MCP create_fix_request", not b["result"]["isError"] and rid and out["status"] == "pending", out)
    st, b, _ = console("GET", "/api/admin/agent")
    check("console shows the pending request", any(x["id"] == rid and x["status"] == "pending" for x in b["requests"]), b["requests"][:2])
    st, b, _ = console("GET", "/api/admin/agent/fixes/" + rid)
    check("console request detail with plan markdown", st == 200 and "openssh-server" in b["plan_markdown"], b)
    op2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookiejar.CookieJar()))   # a fresh sign-in
    console("POST", "/api/login", {"username": "admin", "password": "Bootstrap-Pass-1"}, opener=op2)
    st, b, _ = console("POST", "/api/admin/agent/fixes/%s/approve" % rid, {}, opener=op2)
    check("approval needs re-verification", st == 403, b)
    st, b, _ = console("POST", "/api/admin/agent/fixes/%s/approve" % rid, {"password": "Bootstrap-Pass-1"}, opener=op2)
    check("console approval", st == 200, b)
    for _ in range(120):
        st, b, _ = console("GET", "/api/admin/agent/fixes/" + rid)
        if b["status"] not in ("approved", "running"):
            break
        time.sleep(0.5)
    check("execution finished with a report (rescan cannot run here -> partial, not failed)", b["status"] == "partial" and b["report"].startswith("# 漏洞修复报告"), b.get("status"))
    applog = open(os.path.join(WORK, "apt.log")).read() if os.path.exists(os.path.join(WORK, "apt.log")) else ""
    check("apt-get update errors (e.g. a broken PPA) do not stop the upgrade; the warning is in the report",
          "WARNING: apt-get update reported errors" in b["report"] and "Failed to fetch" in b["report"], b["report"][-1500:])
    check("real run on 'local': apt-get update + only-upgrade of the selected packages",
          "update -qq" in applog and "--only-upgrade" in applog and "openssh-server openssl zlib1g" in applog, applog)
    check("versions recorded before/after in the report", "1:9.6p1-3ubuntu13.fixed" in b["report"], b["report"][:800])
    st, raw, h = console("GET", "/api/admin/agent/fixes/%s/report.md" % rid, raw=True)
    check("report download (markdown attachment)", st == 200 and "attachment" in h.get("Content-Disposition", "")
          and raw.decode("utf-8").startswith("# 漏洞修复报告"), h)
    st, raw, h = console("GET", "/api/admin/agent/skill.zip", raw=True)
    z = zipfile.ZipFile(io.BytesIO(raw)) if st == 200 else None
    names = z.namelist() if z else []
    check("skill zip: SKILL.md in one folder, scripts, filled config example", "opspulse/SKILL.md" in names
          and "opspulse/scripts/monitor.py" in names and "opspulse/scripts/mcp_stdio.py" in names
          and "127.0.0.1:%d" % PORT in z.read("opspulse/config.example.env").decode(), names)

    # CLI client and stdio bridge (environment variables, as an agent would run them)
    cenv = dict(os.environ, MONITOR_URL=BASE, MONITOR_TOKEN=tok)
    p = subprocess.run([sys.executable, os.path.join(ROOT, "integrations/opspulse-skill/scripts/monitor.py"), "fix-report", rid],
                       env=cenv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    check("CLI fix-report prints the report, never the token", p.stdout.decode().startswith("# 漏洞修复报告")
          and tok not in p.stdout.decode() + p.stderr.decode(), p.stderr.decode()[:300])
    p = subprocess.run([sys.executable, os.path.join(ROOT, "integrations/opspulse-skill/scripts/monitor.py"), "call",
                        "get_server", '{"server_id": "nope"}'], env=cenv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    check("CLI tool error -> exit 1 with message", p.returncode == 1 and "nope" in p.stderr.decode(), (p.returncode, p.stderr.decode()))
    p = subprocess.run([sys.executable, os.path.join(ROOT, "integrations/opspulse-skill/scripts/monitor.py"), "tools"],
                       env=dict(os.environ, MONITOR_URL=BASE, MONITOR_TOKEN="opk_000000000000_" + "q" * 43),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    check("CLI bad token -> exit 2, HTTP 401", p.returncode == 2 and "401" in p.stderr.decode(), p.stderr.decode())
    lines = "\n".join(json.dumps(m) for m in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "d"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_change_request", "arguments": {"request_id": rid}}})) + "\n"
    p = subprocess.run([sys.executable, os.path.join(ROOT, "integrations/opspulse-skill/scripts/mcp_stdio.py")], input=lines.encode(),
                       env=cenv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    outs = [json.loads(x) for x in p.stdout.decode().splitlines() if x.strip()]
    check("stdio bridge: one reply per request, none for the notification", [o["id"] for o in outs] == [1, 2]
          and rid in outs[1]["result"]["content"][0]["text"], p.stdout.decode()[:300] + p.stderr.decode()[:300])

    # server operations through REST: install nginx, enable + start it, approve in the console
    st, b, _ = console("POST", "/api/admin/agent/tokens", {"name": "运维", "account": "admin", "scopes": ["read", "ops"],
                                                          "password": "Bootstrap-Pass-1"})
    OAUTH = {"Authorization": "Bearer " + b["token"]}
    st, b, _ = http("POST", "/api/agent/v1/call", {"tool": "create_ops_request", "arguments": {
        "reason": "安装 nginx 并开机启动", "servers": [{"server_id": "local", "install": ["nginx"],
                                                     "services": [{"name": "nginx", "action": "enable"}, {"name": "nginx", "action": "start"}]}]}}, OAUTH)
    orid = b["result"]["request_id"] if b.get("ok") else ""
    check("REST create_ops_request", orid.startswith("OP"), b)
    st, b, _ = console("POST", "/api/admin/agent/fixes/%s/approve" % orid, {"password": "Bootstrap-Pass-1"}, opener=op2)
    for _ in range(60):
        st, b, _ = console("GET", "/api/admin/agent/fixes/" + orid)
        if b["status"] not in ("approved", "running"):
            break
        time.sleep(0.5)
    check("real ops run on 'local' (stub apt-get / systemctl): done, nginx installed, active and enabled",
          b["status"] == "done" and json.load(open(SVSTATE))["nginx"] == ["active", "enabled"]
          and json.load(open(PKGSTATE)).get("nginx") == "1.0" and "运行状态 active，开机启动 enabled" in b.get("report", ""),
          (b["status"], b.get("result", {}).get("summary"), b.get("report", "")[:600]))

    st, b, _ = console("POST", "/api/admin/agent/tokens/%s/revoke" % tok[4:16], {})
    check("console revokes the token", st == 200, b)
    st, b, _ = http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, AUTH)
    check("revoked token can no longer connect", st == 401, b)
finally:
    web.terminate()
    web.wait(10)

failed = [r for r in res if not r[0]]
print("\n%d / %d passed" % (len(res) - len(failed), len(res)))
for r in failed:
    print("FAIL", r[1], "←", r[2])
sys.exit(1 if failed else 0)
