#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.1：最近功能全面复查后的修复回归。
报表统计走汇总表与品牌名、报表 ID 非数字、外部命令不存在、恢复演练（并发锁、钥匙副本删除、旧副本清理）、
调用链（令牌并发删除不被写回、最近使用节流、层级非递归、规则计数、只读到期 Trace）、SCIM 令牌、SLO 批量查询、
日志来源前缀转义、配置导入许可证余量、英文包空白归一。
Run: python3 -W ignore tests/v2521_test.py
"""
import json
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v2521_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "21" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
mdb.BASE_DIR = WORK                       # 演练目录等数据目录放到沙盒，不写进仓库
mdb.init_db()
import branding  # noqa: E402
import logstore  # noqa: E402
import reportdefs  # noqa: E402
import rollup  # noqa: E402
import scim  # noqa: E402
import slo  # noqa: E402
import traces  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:400]))


def src(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


NOW = int(time.time())
conn = mdb.connect()
for i in range(3):
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,enabled,sort,created_at,updated_at) "
                 "VALUES(?,?,?,?,?,1,?,?,?)", ("s%d" % i, "S%d" % i, "ssh", "10.0.0.%d" % (i + 1), 22, i + 1, NOW, NOW))
conn.commit()

# ---------------------------------------------------------------- 1. 外部命令不存在
rc, out, err = mdb.run(["/nonexistent/ssh-keygen-xyz", "-y"])
check("外部命令不存在时返回 127 而不是抛异常", rc == 127 and "ssh-keygen-xyz" in err, (rc, err))

# ---------------------------------------------------------------- 2. 报表
check("报表 ID 非数字返回空", reportdefs.get_def(conn, "abc") is None and reportdefs.get_def(conn, None) is None)
check("报表默认通知标签取品牌默认值", reportdefs.DEFAULT_TAG == branding.DEFAULTS["notify_tag"])
check("报表结果带品牌名", reportdefs.brand_name(conn) == (branding.load(conn).get("name") or branding.DEFAULTS["name"]))
s = src("reportdefs.py")
check("报表服务器统计走 rollup.summary_raw", "rollup.summary_raw(" in s)
summ = rollup.summary_raw(conn, "s", ["s0"], NOW - 86400, NOW, NOW, None)[0]
check("summary_raw 输出含成功次数 ok", all("ok" in v for v in summ.values()) or summ == {}, summ)

# ---------------------------------------------------------------- 3. 调用链令牌
tok_a = traces.create_token("svc-a", "admin")
tok_b = traces.create_token("svc-b", "admin")
rec = traces._authenticate("Bearer " + tok_a)
check("Trace 令牌校验通过", rec and rec["name"] == "svc-a", rec)
first = json.loads(mdb.get_meta(conn, traces.META_KEY))["svc-a"].get("last_used")
check("首次使用记录最近使用时间", bool(first))
meta_before = mdb.get_meta(conn, traces.META_KEY)
traces._authenticate("Bearer " + tok_a)
check("5 分钟内再次使用不写库", mdb.get_meta(conn, traces.META_KEY) == meta_before)

# 模拟并发：认证读到旧副本后，另一请求删除了 svc-b；写回时不得把 svc-b 写回来
orig_tokens = traces._tokens
state = {"n": 0}


def racing_tokens(c):
    data = orig_tokens(c)
    state["n"] += 1
    if state["n"] == 1:                      # 认证第一次读之后删除 svc-b
        traces.delete_token("svc-b")
    return data


ts = json.loads(mdb.get_meta(conn, traces.META_KEY))
ts["svc-a"]["last_used"] = 1
mdb.set_meta(conn, traces.META_KEY, json.dumps(ts))
conn.commit()
traces._tokens = racing_tokens
try:
    traces._authenticate("Bearer " + tok_a)
finally:
    traces._tokens = orig_tokens
after = json.loads(mdb.get_meta(conn, traces.META_KEY))
check("认证写回不会恢复并发删除的令牌", "svc-b" not in after and after["svc-a"]["last_used"] > 1, list(after))
check("已删除的令牌认证失败", traces._authenticate("Bearer " + tok_b) is None)
check("错误令牌认证失败", traces._authenticate("Bearer trace_wrong") is None)

# ---------------------------------------------------------------- 4. 调用链写入、层级、规则、采样
tid = "ab" * 16


def span(sid, parent, status=1, dur_ms=10, start_off=0):
    st = (NOW - 30) * 10 ** 9 + start_off * 10 ** 6
    return {"traceId": tid, "spanId": sid, "parentSpanId": parent, "name": "op-" + sid, "kind": 2,
            "startTimeUnixNano": str(st), "endTimeUnixNano": str(st + dur_ms * 10 ** 6), "status": {"code": status}}


chain = [span("%016x" % 1, "")] + [span("%016x" % (i + 2), "%016x" % (i + 1), start_off=i + 1) for i in range(1500)]
chain.append(span("%016x" % 9999, "%016x" % 8888, status=2))           # 父级不在本链中
acc = 0
for part in (chain[:800], chain[800:]):                                # 单次上限 1000 个 span，分两批
    doc = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "api"}}]},
                              "scopeSpans": [{"spans": part}]}]}
    acc += traces.ingest(json.dumps(doc).encode(), "Bearer " + tok_a)["accepted"]
check("写入 1502 个 span", acc == 1502, acc)
lim = sys.getrecursionlimit()
sys.setrecursionlimit(400)
try:
    det = traces.trace_detail(tid)
    depth = {x["span_id"]: x["depth"] for x in det["spans"]}
    check("1500 层调用链不触发递归深度错误", depth["%016x" % 1501] == 1500, depth.get("%016x" % 1501))
    check("根层级为 0、父级缺失为 1", depth["%016x" % 1] == 0 and depth["%016x" % 9999] == 1)
except RecursionError as e:
    check("1500 层调用链不触发递归深度错误", False, e)
finally:
    sys.setrecursionlimit(lim)

rule = {"name": "错误数", "service": "api", "metric": "error_count", "op": ">=", "threshold": 1, "window_sec": 600, "tenant_id": 0}
c2 = mdb.connect()
c2.row_factory = conn.row_factory
v, n = traces._rule_value(c2, rule, NOW)
check("规则错误数用 SQL 聚合", v == 1.0 and n == 1502, (v, n))
v, n = traces._rule_value(c2, dict(rule, metric="error_rate"), NOW)
check("规则错误率", abs(v - round(100.0 / 1502, 2)) < 0.01, v)
v, n = traces._rule_value(c2, dict(rule, metric="p95_ms"), NOW)
check("规则 p95 耗时", 9 <= v <= 11, v)
c2.close()

traces.configure_sampling("svc-a", None, {"mode": "tail", "wait_sec": 60, "keep_errors": True, "ratio": 0})
t_due, t_wait = "cd" * 16, "ef" * 16
for t, off in ((t_due, -120), (t_wait, 0)):
    d2 = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "api"}}]},
                             "scopeSpans": [{"spans": [dict(span("%016x" % 1, ""), traceId=t, status={"code": 2})]}]}]}
    traces.ingest(json.dumps(d2).encode(), "Bearer " + tok_a)
conn.execute("UPDATE pending_spans SET first_ts=? WHERE trace_id=?", (NOW - 120, t_due))
conn.commit()
traces.flush_sampling(NOW)
left = [r[0] for r in conn.execute("SELECT DISTINCT trace_id FROM pending_spans")]
kept = [r[0] for r in conn.execute("SELECT DISTINCT trace_id FROM spans WHERE trace_id IN (?,?)", (t_due, t_wait))]
check("尾部采样只处理到期 Trace", left == [t_wait] and kept == [t_due], (left, kept))
check("采样先按 Trace 汇总再取到期组", "GROUP BY tenant_id, token_name, trace_id" in src("traces.py"))

traces._SCHEMA_DONE.clear()
calls = {"n": 0}
orig_ensure = traces._ensure_schema


def counting(c):
    calls["n"] += 1
    return orig_ensure(c)


traces._ensure_schema = counting
try:
    for _ in range(5):
        traces.stats()
finally:
    traces._ensure_schema = orig_ensure
check("建表语句每个进程每个库只执行一次", calls["n"] == 1, calls)

# ---------------------------------------------------------------- 5. SCIM 令牌
sa = scim.create_token("idp-a", "admin")
sb = scim.create_token("idp-b", "admin")
ts = json.loads(mdb.get_meta(conn, scim.META_KEY))
ts["idp-a"]["last_used"] = 1
mdb.set_meta(conn, scim.META_KEY, json.dumps(ts))
conn.commit()
orig_scim = scim._tokens
state2 = {"n": 0}


def racing_scim(c):
    data = orig_scim(c)
    state2["n"] += 1
    if state2["n"] == 1:
        scim.delete_token("idp-b")
    return data


scim._tokens = racing_scim
try:
    name = scim.token_name("Bearer " + sa)
finally:
    scim._tokens = orig_scim
after = json.loads(mdb.get_meta(conn, scim.META_KEY))
check("SCIM 令牌校验通过", name == "idp-a", name)
check("SCIM 认证写回不会恢复并发删除的令牌", "idp-b" not in after, list(after))
meta_before = mdb.get_meta(conn, scim.META_KEY)
scim.token_name("Bearer " + sa)
check("SCIM 5 分钟内再次使用不写库", mdb.get_meta(conn, scim.META_KEY) == meta_before)
check("SCIM 已删除令牌失败", scim.token_name("Bearer " + sb) == "")

# ---------------------------------------------------------------- 6. SLO 批量查询
slo.ensure_schema(conn)
for i in range(3):
    slo.save(conn, {"name": "SLO%d" % i, "kind": "s", "obj": "s%d" % i, "objective": 99.5, "window_days": 30})
orig_summary = rollup.summary
cnt = {"n": 0}


def counting_summary(*a, **k):
    cnt["n"] += 1
    return orig_summary(*a, **k)


rollup.summary = counting_summary
try:
    items = slo.evaluate(conn, NOW)
finally:
    rollup.summary = orig_summary
check("SLO 3 个同类型目标一次查完（原每个目标各查一次）", cnt["n"] == 1 and len(items) == 3, cnt)

# ---------------------------------------------------------------- 7. 日志来源前缀转义
logstore.ensure_schema(conn)
logstore.ingest(conn, [{"source": "app_1", "message": "a"}, {"source": "app_1/x", "message": "b"},
                       {"source": "appX1/y", "message": "c"}], now=NOW)
got = sorted(e["source"] for e in logstore.search(conn, {"source": "app_1", "hours": 1}, now=NOW)["events"])
check("来源前缀里的 _ 按字面匹配", got == ["app_1", "app_1/x"], got)

# ---------------------------------------------------------------- 8. 恢复演练
import restorecheck  # noqa: E402

d = restorecheck.drills_dir()
for i in range(4):
    rid = os.path.join(d, "drill-2026122200000%d" % i)
    os.makedirs(rid)
    for fn in ("report.json", "restored.sqlite", "vault.key"):
        open(os.path.join(rid, fn), "w").close()
restorecheck.prune(2)
state3 = {x: sorted(os.listdir(os.path.join(d, x))) for x in sorted(os.listdir(d))}
check("最近 2 次保留数据库副本、删除钥匙副本",
      state3["drill-20261222000003"] == ["report.json", "restored.sqlite"]
      and state3["drill-20261222000002"] == ["report.json", "restored.sqlite"], state3)
check("较早演练只留报告", state3["drill-20261222000000"] == ["report.json"]
      and state3["drill-20261222000001"] == ["report.json"], state3)
restorecheck._DRILL_LOCK.acquire()
try:
    try:
        restorecheck.drill("x.sqlite")
        check("演练进行中再次发起被拒绝", False)
    except restorecheck.RestoreError as e:
        check("演练进行中再次发起被拒绝", "进行" in str(e), e)
finally:
    restorecheck._DRILL_LOCK.release()

# ---------------------------------------------------------------- 9. 配置导入许可证余量（商业版）
try:
    import licensing  # noqa: F401
    HAS_LIC = True
except ImportError:
    HAS_LIC = False
if HAS_LIC:
    import configcode  # noqa: E402
    rows = [{"id": "n%d" % i, "enabled": 1} for i in range(licensing.FREE_NODES + 5)]
    try:
        configcode._licence_check(conn, rows)
        check("导入新增对象超出许可证余量被拒绝", False)
    except mdb.ValidationError as e:
        check("导入新增对象超出许可证余量被拒绝", str(licensing.FREE_NODES + 5) in str(e), e)
    configcode._licence_check(conn, [{"id": "s0", "enabled": 1}, {"id": "n1", "enabled": 0}])
    check("已有对象与停用对象不占余量", True)
else:
    check("开源版没有许可证限制", "licensing" in src("configcode.py"))

# ---------------------------------------------------------------- 9b. 智能运维“待处理”口径
import aiops  # noqa: E402

aiops.ensure_schema(conn)
for i, st in enumerate(("open", "acked", "acked", "resolved", "dismissed")):
    conn.execute("INSERT INTO aiops_findings(fp,kind,target,level,title,status,first_seen,last_seen) "
                 "VALUES(?,?,?,?,?,?,?,?)", ("fp%d" % i, "capacity", "s0", "crit", "t%d" % i, st, NOW, NOW))
conn.commit()
live = aiops.list_findings(conn, status="live")
dg = aiops.digest(conn, now=NOW)
check("待处理列表包含已接手，与摘要计数一致", len(live) == 3 == dg["findings"]["live"], (len(live), dg["findings"]["live"]))
check("未接手筛选只含 open", [f["status"] for f in aiops.list_findings(conn, status="open")] == ["open"])
w = src("webapp.py")
check("接口默认按待处理（live）查询", 'status = str(q.get("status") or "live")' in w)
check("页面默认筛选为待处理（live）", '<option value="live">待处理</option><option value="open">未接手</option>' in src("static/admin.js"))
check("AI 工具默认按待处理（live）查询", 'status = str(args.get("status") or "live")' in src("ai.py"))

# ---------------------------------------------------------------- 9c. 侧栏 11 页复查
import baseline  # noqa: E402
import reports  # noqa: E402
import tickets  # noqa: E402

mdb.set_meta(conn, "baseline:s0", json.dumps({"ok": 1, "ts": NOW, "findings": [{"lv": "crit"}, {"lv": "warn"}, {"lv": "warn"}, {"bad": 1}, "x"]}))
conn.commit()
try:
    _t, _lines, _d = reports.build()
    check("周报：基线记录缺 summary 时按 findings 现算，不再报错", any("严重 1 项、警告 2 项" in x for x in _lines), [x for x in _lines if "安全基线" in x])
except Exception as e:  # noqa: BLE001
    check("周报：基线记录缺 summary 时按 findings 现算，不再报错", False, repr(e))

tickets.ensure_schema(conn)
for i, (st, tgt, title) in enumerate((("new", "s0", "磁盘 100%满"), ("new", "s-other", "别组的"), ("processing", "", "通用 a_b"))):
    conn.execute("INSERT INTO tickets(no,title,priority,status,category,source,target,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                 ("INC-20261222-%03d" % (i + 1), title, "P3", st, "incident", "manual", tgt, NOW, NOW))
conn.commit()


class _Scope:
    everything = False
    strict = False


cnt = tickets.counts(conn, _Scope(), {"s0"})
check("工单状态计数按可见范围（看不到的对象不计入）", cnt.get("new") == 1 and cnt.get("processing") == 1, cnt)
check("平台管理员工单计数为全库", tickets.counts(conn).get("new") == 2)
check("工单搜索 % 按字面匹配", [t["title"] for t in tickets.list_tickets(conn, "all", "100%")] == ["磁盘 100%满"])
check("工单搜索 _ 按字面匹配", [t["title"] for t in tickets.list_tickets(conn, "all", "a_b")] == ["通用 a_b"])

import ai  # noqa: E402
for i, st in enumerate(("pending", "done", "rejected", "failed")):
    conn.execute("INSERT INTO ai_actions(chat_id,username,server_id,command,status,created_at,decided_by,decided_at,kind) VALUES(?,?,?,?,?,?,?,?,?)",
                 ("c1", "admin", "s0", "uptime %d" % i, st, NOW - 60, "" if st == "pending" else "admin", 0 if st == "pending" else NOW, "cmd"))
conn.commit()
hist = ai.decided_list(conn, "admin")
check("待审批处理记录：列出已处理、不含待确认", sorted(h["status"] for h in hist) == ["done", "failed", "rejected"], [h["status"] for h in hist])
check("待审批处理记录：带处理人和结果文字", all(h["decided_by"] == "admin" and h["status_label"] for h in hist))
check("处理记录接口已注册", '"/api/ai/decided"' in src("webapp.py") and "loadApHist" in src("static/ai.js"))

app = src("static/app.js")
check("复制统一入口带兜底并导出", "async function copyText(text, okMsg)" in app and "copyManual(text)" in app and "AuthError, copyText," in app)
_raw = [f for f in ("static/admin.js", "static/agent.js", "static/tickets.js", "static/bigscreen.js", "static/authcfg.js", "static/opsadmin.js", "static/upload.js")
        if "navigator.clipboard.writeText" in src(f)]
check("各页面不再各自直接调用剪贴板接口", not _raw, _raw)
adm = src("static/admin.js")
check("监控对象：搜索、筛选与批量操作", all(k in adm for k in ('id="srvQ"', 'id="srvSt"', 'id="srvCt"', 'data-bulk="disable"', 'data-bulk="group"', "function onServerBulk")))
check("监控对象：筛选时不显示上下移排序", "const canSort = M.isAdmin() && !filtering;" in adm)
check("按服务器覆盖：全局默认显示为占位数字，可搜索筛选", "placeholder=\"${d[k][i]}\"" in adm and 'id="ovQ"' in adm and 'value="has"' in adm)
check("网站：搜索与证书需关注筛选", 'id="siteQ"' in adm and 'value="cert"' in adm)
dev = src("static/devices.js")
check("监控模板：搜索筛选、导出、导入", all(k in dev for k in ('id="tplQ"', 'id="tplF"', 'data-act="export"', "async function importTpl")))
tk = src("static/tickets.js")
check("工单：导出 CSV 与截断提示", "function exportCsv()" in tk and "只显示前 ${r.limit} 条" in tk and 'placeholder="搜索编号、标题、处理人"' in tk)
check("工单 SLA 表手机不溢出", 'panel panel-pad table-wrap"><table class="tbl"><thead><tr><th>优先级</th>' in tk and "max-width:120px" in tk)
up = src("static/upload.js")
check("上传：目标服务器搜索 / 全选 / 清空", 'id="upSrvQ"' in up and 'id="upSrvAll"' in up and 'id="upSrvNone"' in up)

# ---------------------------------------------------------------- 9d. 其余菜单复查
import history  # noqa: E402

check("CSV 防公式注入：文字前加 '，纯数字不变", history.csv_row(["=1+1", "-cmd", "@x", "-3.5", "+12%", -2, "ok"]) == ["'=1+1", "'-cmd", "'@x", "-3.5", "+12%", -2, "ok"])
try:
    import netdiscover  # noqa: E402
    _csv = netdiscover.scan_csv({"hosts": [{"host": "10.0.0.9", "http": {"title": "=HYPERLINK(1)"}, "ports": [80]}]})
    check("内网扫描导出：设备上报的标题按文字导出", "'=HYPERLINK(1)" in _csv and ",=HYPERLINK" not in _csv)
except ImportError:
    check("内网扫描导出：设备上报的标题按文字导出", True)
_rep = reportdefs.csv_bytes({"title": "=x", "period": {"start": NOW - 3600, "end": NOW}, "generated_at": NOW,
                             "sections": [{"title": "t", "columns": ["a"], "rows": [["@cmd"], [-1.5]]}]}).decode("utf-8-sig")
check("自定义报表 CSV：防公式注入", "'=x" in _rep and "'@cmd" in _rep and "\r\n-1.5" in _rep)

for i, (who, act) in enumerate((("alice", "login"), ("alice", "login"), ("bob", "server_update"), ("carol", "a_b"))):
    conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail) VALUES(?,?,?,?,?,?)", (NOW - i, who, "10.0.0.1", act, "t%d" % i, "100%done" if i == 0 else ""))
conn.commit()
history._FACETS.clear()
fc = history.audit_facets(conn)
check("操作日志：账号与操作类型下拉（按次数排序）", {"alice", "bob", "carol"} <= set(fc["users"]) and fc["actions"][0] == "login", fc)
_rows, _tot = history.audit_search(conn, history.audit_filters({"q": "a_b"}))
check("操作日志搜索 _ 按字面匹配", [r["action"] for r in _rows] == ["a_b"], [r["action"] for r in _rows])
_rows, _tot = history.audit_search(conn, history.audit_filters({"q": "100%"}))
check("操作日志搜索 % 按字面匹配", _tot == 1)
_rows, _tot = history.audit_search(conn, history.audit_filters({"username": "bob"}))
check("操作日志按账号筛选", _tot == 1 and _rows[0]["username"] == "bob")

import cloudmon  # noqa: E402
try:
    cloudmon._id_arg({"id": [1]})
    check("云账号 id 类型不对时报参数无效", False)
except cloudmon.ValidationError:
    check("云账号 id 类型不对时报参数无效", cloudmon._id_arg({"id": "7"}) == 7 and cloudmon._id_arg({}) == 0)

w = src("webapp.py")
sec = src("static/security.js")
check("安全检查：全部重新检查改为后台批任务", "def start_baseline_all(" in w and 'kind == "baseline-all"' in w and "kind:'baseline-all'" in sec
      and "Promise.all(S.data.assets" not in sec and '"batch": dict(BASELINE_ALL)' in w)
check("修改密码：新旧相同被拒，前端先校验", '"新密码不能与当前密码相同"' in w and "请输入当前密码" in src("static/admin.js"))
adm = src("static/admin.js")
check("账号管理：搜索、筛选、导出", all(k in adm for k in ('id="userQ"', 'id="userRole"', 'value="idle"', "function usersCsv()")))
check("告警历史：内容搜索，导出跟随搜索", 'id="h_q"' in adm and "histShown().map(i=>[" in adm and "const q = M.csvCell;" in adm)
check("操作日志：账号 / 操作类型下拉", 'id="auditUser"' in adm and 'id="auditAction"' in adm and '"facets": facets' in w)
check("前端统一 CSV 转义", "function csvCell(v)" in src("static/app.js") and "M.csvCell(x)" in src("static/analysis.js"))
check("分组设备与网站：批量勾选", 'id="as_all"' in src("static/groups.js"))
check("提示里的长路径可断行", ".sec-hint .mono" in src("static/style.css"))
import webapp  # noqa: E402
_ss = [{"ts": k, "ok": 1} for k in range(289)]
_ss[100]["ok"] = 0
_r = webapp._sample_series(_ss, 288)
check("趋势抽样：289 个点抽到 288 个，不再减半；保留离线点与最后一点", len(_r) == 288 and _r[-1] is _ss[-1] and any(p["ok"] == 0 for p in _r), len(_r))

# ---------------------------------------------------------------- 10. 英文包
i18n = src("static/i18n.js")
check("英文包对换行缩进的段落做空白归一", "core.replace(/\\s+/g, ' ')" in i18n)
lang = src("static/lang-en.js")
check("恢复演练说明有英文", "can this backup really be restored?" in lang)
check("HA 租约说明有英文", "Lease TTL %ss" in lang)

# ---------------------------------------------------------------- 11. 2.52.3 许可证页购买入口与价格页
import licensing as _lic  # noqa: E402
_st = _lic.status(conn)
check("2.52.4 许可证状态带价格链接（独立站）与订购邮箱", _st["pricing_url"]["zh"] == "https://www.lyb-world.com/pricing/?lang=zh" and _st["pricing_url"]["en"] == "https://www.lyb-world.com/pricing/?lang=en"
      and _st["sales_email"] == _lic.SALES_EMAIL)
adm = src("static/admin.js")
check("2.52.3 许可证页：开源版用量、查看价格、邮件订购 / 续订", "function licBuyPanel(" in adm and "function licMailto(" in adm and "${buy}" in adm
      and "'邮件订购'" in adm and "'邮件续订'" in adm and "优惠码（如有）" in adm and "Offer code (if any)" in adm)
check("2.52.3 数量上限提示指向许可证页的价格与订购", "价格与订购方式见" in src("licensing.py") and "价格与订购方式见" in src("webapp.py"))
check("2.52.3 价格页存在且被文档链接", os.path.exists(os.path.join(ROOT, "docs/zh/pricing.md")) and os.path.exists(os.path.join(ROOT, "docs/en/pricing.md"))
      and os.path.exists(os.path.join(ROOT, "site/pricing/index.html")) and "pricing.md" in src("docs/zh/licensing.md") and "pricing.md" in src("README.md"))
check("2.52.3 产品不请求外部价格数据（只给链接）", "fetch(" not in adm[adm.index("function licMailto("):adm.index("async function licenseSection")])
check("2.52.3 英文包含订购按钮", '"邮件订购":"Order by e-mail"' in lang and '"查看价格":"View pricing"' in lang)

# ---------------------------------------------------------------- 12. 2.52.4 登录页 Cookie 提示（可开关）
import branding as _br  # noqa: E402
check("2.52.4 Cookie 提示默认开启并对登录页公开", _br.load(conn)["cookie_notice"] is True and _br.public(conn).get("cookie_notice") is True)
_br.save(conn, {"cookie_notice": False}, 1)
check("2.52.4 关闭 Cookie 提示后登录页拿到 false", _br.public(conn)["cookie_notice"] is False)
_br.save(conn, {"login_note": ""}, 2)
check("2.52.4 保存其他品牌项不改变 Cookie 提示开关", _br.public(conn)["cookie_notice"] is False)
_ch = _br.save(conn, {"cookie_notice": True}, 3)
check("2.52.4 重新开启并记入变更", _br.public(conn)["cookie_notice"] is True and "cookie_notice" in _ch, _ch)
_br.save(conn, {"cookie_notice": False}, 4); _br.save(conn, {"reset": True}, 5)
check("2.52.4 恢复默认时 Cookie 提示回到开启", _br.public(conn)["cookie_notice"] is True)
idx, app = src("static/index.html"), src("static/app.js")
check("2.52.4 登录页有悬浮 Cookie 提示与“知道了”", 'id="cookieBar"' in idx and 'id="cookieOk"' in idx and idx.index('id="cookieBar"') > idx.index('<div id="login"')
      and "不用于广告或跟踪" in idx and "cookie-bar" in src("static/style.css"))
check("2.52.4 点击后记在浏览器、开关为 false 时不显示", "cookie_notice_ack" in app and "localStorage.setItem(COOKIE_ACK" in app
      and "BRAND.b.cookie_notice === true" in app and "'cookie_notice'" in app)
check("2.52.4 品牌与外观里有开关，AI 品牌工具可设置", "br_cookie" in adm and "body.cookie_notice" in adm
      and '"cookie_notice"' in src("webapp.py") and '"cookie_notice": _B' in src("ai.py"))
check("2.52.4 Cookie 提示有英文", "This site uses only essential cookies" in lang and '"知道了":"Got it"' in lang)

# ---------------------------------------------------------------- 13. 新图标（浏览器标签页、手机主屏幕）
_fav = src("static/favicon.svg")
check("新图标：SVG 为渐变六边形与脉搏线", "linearGradient" in _fav and 'viewBox="0 0 64 64"' in _fav and "stroke=\"#fff\"" in _fav)
_ico = open(os.path.join(ROOT, "static/favicon.ico"), "rb").read()
_png = open(os.path.join(ROOT, "static/apple-touch-icon.png"), "rb").read()
check("新图标：favicon.ico 含 3 个尺寸、apple-touch-icon 为 180×180 PNG", _ico[:4] == b"\x00\x00\x01\x00" and int.from_bytes(_ico[4:6], "little") == 3
      and _png[:8] == b"\x89PNG\r\n\x1a\n" and int.from_bytes(_png[16:20], "big") == 180 and int.from_bytes(_png[20:24], "big") == 180)
check("新图标：页面引用与 /favicon.ico 路由", all('rel="apple-touch-icon"' in src(f) for f in ("static/index.html", "static/screen.html"))
      and all('rel="icon"' in src("static/twinx/%s.html" % n) for n in ("datacenter", "branch_room", "multicloud", "production"))
      and 'return self.serve_static("favicon.ico")' in src("webapp.py") and "link[rel=\"apple-touch-icon\"]" in src("static/app.js"))

# ---------------------------------------------------------------- 14. 2.52.6 通行密钥：删除账号清理、按登记网址区分
import webauthn as _wa  # noqa: E402
import mfa as _mfa  # noqa: E402
_now = int(time.time())
def _mkuser(n):
    conn.execute("DELETE FROM users WHERE username=?", (n,))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)", (n, "x", "viewer", _now))
def _mkpk(cid, n, rp):
    conn.execute("INSERT INTO webauthn_credentials(id,username,public_key,alg,sign_count,name,transports,kind,rp_id,created_at,last_used) "
                 "VALUES(?,?,?,?,0,?,'','passkey',?,?,0)", (cid, n, "pk", -7, "k", rp, _now))
_mkuser("pk_del"); _mkpk("pkdel1", "pk_del", "a.example.com")
conn.execute("INSERT OR REPLACE INTO known_devices(username,device,first_seen,last_seen,last_ip) VALUES('pk_del','d1',1,1,'')")
conn.commit()
mdb.delete_user(conn, "pk_del"); conn.commit()
check("2.52.6 删除账号同时删除通行密钥与设备记录",
      conn.execute("SELECT COUNT(*) FROM webauthn_credentials WHERE username='pk_del'").fetchone()[0] == 0
      and conn.execute("SELECT COUNT(*) FROM known_devices WHERE username='pk_del'").fetchone()[0] == 0)
_mkuser("pk_del"); conn.commit()
_r = conn.execute("SELECT * FROM users WHERE username='pk_del'").fetchone()
check("2.52.6 同名重建的账号不再被当成已设置二次验证", _mfa.factors(conn, _r)["enrolled"] is False)
_mkpk("pkorphan", "pk_gone", "a.example.com"); conn.commit()
mdb.purge_orphans(conn); conn.commit()
check("2.52.6 升级时清理已删除账号残留的通行密钥",
      conn.execute("SELECT COUNT(*) FROM webauthn_credentials WHERE id='pkorphan'").fetchone()[0] == 0)
_mkpk("pk_here", "pk_del", "a.example.com"); _mkpk("pk_there", "pk_del", "b.example.com"); conn.commit()
_ids, _oth = _wa.site_ids(conn, "pk_del", "a.example.com")
check("2.52.6 只使用当前网址登记的通行密钥", _ids == ["pk_here"] and _oth == ["b.example.com"], (_ids, _oth))
_ids, _oth = _wa.site_ids(conn, "pk_del", "c.example.com")
check("2.52.6 当前网址没有时提示在哪个网址登记", _ids == [] and "a.example.com" in _wa.elsewhere_msg("c.example.com", _oth)
      and "c.example.com" in _wa.elsewhere_msg("c.example.com", _oth))
check("2.52.6 列表带登记网址", all("rp_id" in c for c in _wa.user_credentials(conn, "pk_del")))
mdb.delete_user(conn, "pk_del"); conn.commit()
_wsrc = src("webapp.py")
check("2.52.6 登录、二次确认、添加都按网址取密钥；删除账号走统一清理",
      _wsrc.count("webauthn.site_ids(") == 3 and "mdb.delete_user(conn, username)" in _wsrc
      and "mdb.delete_user(conn, rid)" in src("scim.py") and "purge_orphans(conn)" in src("monitor_db.py"))
check("2.52.6 列表标出其他网址登记的密钥，并有英文", "c.rp_id !== location.hostname" in src("static/admin.js")
      and "it can't be used at this address" in src("static/lang-en.js"))

conn.close()
print("%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
