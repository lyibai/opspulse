#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归测试：版本更新提示、旧版 Agent 标记/低配版 Windows Agent 与 AI 助手能力升级。

  python3 -W ignore tests/agent_lite_ai_test.py
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="liteai_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "33" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts")})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import ai  # noqa: E402
import guide  # noqa: E402
import hostagent  # noqa: E402
import webapp  # noqa: E402,F401  (registers PROVIDERS)

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def main():
    # -------------------------------------------------- 1. 版本比较与 lite 判定
    cur = hostagent.AGENT_VERSION
    check("is_outdated: 同版本为 False", not hostagent.is_outdated(cur, cur))
    check("is_outdated: 2.52.8-lite 对比 2.52.8 为 False", not hostagent.is_outdated("2.52.8-lite", "2.52.8"))
    check("is_outdated: 2.52.7-lite 对比 2.52.8 为 True", hostagent.is_outdated("2.52.7-lite", "2.52.8"))
    check("is_outdated: 2.52.7 对比 2.52.8 为 True", hostagent.is_outdated("2.52.7", "2.52.8"))
    check("is_outdated: 2.52.10 对比 2.52.8 为 False", not hostagent.is_outdated("2.52.10", "2.52.8"))
    check("is_outdated: 空串与非法值为 False",
          not hostagent.is_outdated("", "2.52.8") and not hostagent.is_outdated("dev", "2.52.8"))
    check("is_lite: -lite 后缀识别", hostagent.is_lite("2.52.8-lite") and not hostagent.is_lite("2.52.8"))

    # -------------------------------------------------- 2. hostagent 下载、命令、overview
    cmds = hostagent.install_commands("https://monitor.example.com")
    check("install_commands 包含 windows_lite 与原地升级命令",
          "-Lite" in cmds.get("windows_lite", "")
          and "--upgrade" in cmds.get("upgrade_linux", "")
          and "-Upgrade" in cmds.get("upgrade_windows", "")
          and "-Upgrade -Lite" in cmds.get("upgrade_windows_lite", ""), cmds)
    cfor = hostagent.commands_for("https://monitor.example.com", "agt_" + "a" * 24, mode="pull")
    check("commands_for 包含 windows_lite 且不带 -Mode pull",
          "-Lite" in cfor.get("windows_lite", "") and "-Mode pull" not in cfor.get("windows_lite", ""), cfor)
    data = hostagent.agent_file("monitor_agent_lite.ps1")
    check("agent_file 白名单允许 monitor_agent_lite.ps1 且含 BOM", bool(data) and data.startswith(b"\xef\xbb\xbf"))
    pkg = hostagent.offline_package("https://monitor.example.com")
    with tarfile.open(fileobj=io.BytesIO(pkg), mode="r:gz") as tar:
        tnames = tar.getnames()
    check("offline_package 包含低配版脚本", "monitor-agent/monitor_agent_lite.ps1" in tnames, tnames)

    # -------------------------------------------------- 3. PowerShell AST 与 BOM 校验
    for fn in ("install.ps1", "monitor_agent_lite.ps1"):
        fp = os.path.join(ROOT, "agent", fn)
        raw = open(fp, "rb").read()
        check("agent/%s 带 UTF-8 BOM" % fn, raw.startswith(b"\xef\xbb\xbf"))
    pwsh = shutil.which("pwsh") or ("/tmp/pwsh/pwsh" if os.path.isfile("/tmp/pwsh/pwsh") else "")
    if pwsh:
        cmd = ("foreach($f in @('%s','%s')){ $e=$null; "
               "[void][System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$null,[ref]$e); "
               "if($e.Count -gt 0){ Write-Error $e[0].Message; exit 1 } }"
               % (os.path.join(ROOT, "agent", "install.ps1"), os.path.join(ROOT, "agent", "monitor_agent_lite.ps1")))
        pr = subprocess.run([pwsh, "-NoProfile", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        check("pwsh AST 校验 install.ps1 与 monitor_agent_lite.ps1", pr.returncode == 0, pr.stderr.decode()[:300])
        # 单元素数组 JSON 序列化不解包
        ser_cmd = (
            "$h=@{disks=[object[]]@(@{mount='C:';size='50G';used='20G';pct='40%'});"
            "top_procs=[object[]]@(@{pid='1';name='sys.exe';cpu='0.0';mem='1.0'})};"
            "$h|ConvertTo-Json -Depth 6 -Compress"
        )
        ps = subprocess.run([pwsh, "-NoProfile", "-c", ser_cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        obj = json.loads(ps.stdout.decode("utf-8"))
        check("PowerShell 单元素数组 JSON 保持为列表",
              isinstance(obj.get("disks"), list) and isinstance(obj.get("top_procs"), list), obj)

    # -------------------------------------------------- 4. 前端接线与版本更新横幅
    html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    appjs = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    adminjs = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    stylecss = open(os.path.join(ROOT, "static", "style.css"), encoding="utf-8").read()
    check("index.html 包含 verBar 容器", 'id="verBar"' in html)
    check("style.css 包含 .ver-bar 样式", ".ver-bar{" in stylecss)
    check("app.js 包含 /api/version 轮询与 visibilitychange 检查",
          "fetch('/api/version'" in appjs and "startVersionCheck" in appjs and "checkVersion(false)" in appjs)
    check("admin.js 包含可升级、低配版与升级命令弹窗",
          "data-upgrade=" in adminjs and "haShowUpgrade" in adminjs and "windows_lite" in adminjs and "低配版" in adminjs)

    # -------------------------------------------------- 5. AI 工具映射与 i18n 一致性
    aijs = open(os.path.join(ROOT, "static", "ai.js"), encoding="utf-8").read()
    m = re.search(r"const TOOL_LABEL\s*=\s*\{([^}]*)\}", aijs, re.S)
    js_labels = dict(re.findall(r"([a-z_][a-z0-9_]*)\s*:\s*'([^']+)'", m.group(1))) if m else {}
    all_tools = {t["function"]["name"] for t in (ai.TOOLS + ai.SEC_TOOLS + ai.DEVICE_TOOLS + ai.FORM_TOOLS)}
    need_label = all_tools - {"run_command"}
    missing_lbl = sorted(need_label - set(js_labels))
    check("ai.js TOOL_LABEL 覆盖全部非 run_command 工具", not missing_lbl, missing_lbl)

    tsv = open(os.path.join(ROOT, "i18n", "en.tsv"), encoding="utf-8").read()
    langjs = open(os.path.join(ROOT, "static", "lang-en.js"), encoding="utf-8").read()
    missing_en = [zh for zh in sorted(set(js_labels.values())) if ("\n%s => " % zh) not in tsv or json.dumps(zh, ensure_ascii=False) not in langjs]
    check("所有 TOOL_LABEL 中文标签均有英文翻译", not missing_en, missing_en)

    # -------------------------------------------------- 6. 模拟数据验证 5 个新工具 + 权限隔离
    now = int(time.time())
    conn = mdb.connect()
    try:
        conn.execute("INSERT INTO groups(name, parent_id) VALUES('G1', NULL)")
        g1 = conn.execute("SELECT id FROM groups WHERE name='G1'").fetchone()[0]
        conn.execute("INSERT INTO groups(name, parent_id) VALUES('G2', NULL)")
        g2 = conn.execute("SELECT id FROM groups WHERE name='G2'").fetchone()[0]
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,group_id,created_at,updated_at,notify) "
                     "VALUES('s1','Web1','agent','10.0.0.1',22,'',1,1,?,?,?,1)", (g1, now, now))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,group_id,created_at,updated_at,notify) "
                     "VALUES('s2','WinOld','agent','10.0.0.2',22,'',1,2,?,?,?,1)", (g2, now, now))
        conn.execute("INSERT INTO agents(id,server_id,name,os,arch,kernel,agent_version,ip,mode,secret_hash,first_seen,last_seen,reports,revoked) "
                     "VALUES('1111111111111111','s1','Web1','Ubuntu 24.04','x86_64','6.8','2.52.7','10.0.0.1','push','h1',?,?,5,0)", (now, now))
        conn.execute("INSERT INTO agents(id,server_id,name,os,arch,kernel,agent_version,ip,mode,secret_hash,first_seen,last_seen,reports,revoked) "
                     "VALUES('2222222222222222','s2','WinOld','Windows 10 Pro','AMD64','10.0',?,'10.0.0.2','push','h2',?,?,3,0)", (cur + "-lite", now, now))
        conn.execute("INSERT INTO agents(id,server_id,name,os,arch,kernel,agent_version,ip,mode,secret_hash,first_seen,last_seen,reports,revoked) "
                     "VALUES('3333333333333333','s2','Revoked','Windows 2012','AMD64','6.3','2.52.0','10.0.0.3','push','h3',?,?,1,1)", (now, now))
        # 快照趋势（CPU 从 20% 升到 60%）
        for i, cpu in enumerate([20, 22, 24, 55, 58, 62]):
            mdata = json.dumps({"cpu_pct": cpu, "mem_pct": 45 + i, "disk_max": 50, "load1": 0.5 + i * 0.2})
            conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,'{}',NULL,?)",
                         (now - (6 - i) * 300, "s1", mdata))
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,0,NULL,'timeout',NULL)",
                     (now - 60, "s1"))
        # 维护窗口与告警
        conn.execute("INSERT INTO maintenance(target,start,end,reason,created_by,created_at) VALUES('s1',?,?,?, 'admin', ?)",
                     (now - 60, now + 3600, "测试维护", now - 60))
        conn.execute("INSERT INTO alert_state(server_id,key,level,message,since) VALUES('s1','cpu','crit','CPU 高',?)", (now - 300,))
        mdb.set_meta(conn, "last_cycle", str(now - 20))
        # 审计日志（含秘密与 ai_ask）
        conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (now - 10, "admin", "127.0.0.1", "settings", "cfg", "password=SuperSecretValue123456"))
        conn.execute("INSERT INTO audit_log(ts,username,ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (now - 5, "admin", "127.0.0.1", "ai_ask", "c1", "私密对话正文"))
        # 网站证书
        conn.execute("INSERT INTO sites(name,url,enabled,created_at) VALUES('Expiring','https://exp.example.com',1,?)", (now,))
        sid_exp = conn.execute("SELECT id FROM sites WHERE name='Expiring'").fetchone()[0]
        conn.execute("INSERT INTO sites(name,url,enabled,created_at) VALUES('OkSite','https://ok.example.com',1,?)", (now,))
        sid_ok = conn.execute("SELECT id FROM sites WHERE name='OkSite'").fetchone()[0]
        conn.execute("INSERT INTO site_checks(site_id,ts,ok,status,ms,cert_expiry,error) VALUES(?,?,1,200,50,?,'')",
                     (sid_exp, now, now + 10 * 86400))
        conn.execute("INSERT INTO site_checks(site_id,ts,ok,status,ms,cert_expiry,error) VALUES(?,?,1,200,40,?,'')",
                     (sid_ok, now, now + 90 * 86400))
        # 受限用户（仅可见 G1）
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,all_groups,created_at) VALUES('u1','x','viewer',1,0,?)", (now,))
        conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(?,'u1','view')", (g1,))
        conn.commit()
    finally:
        conn.close()

    conn = mdb.connect()
    try:
        ov = hostagent.overview(conn, "https://monitor.example.com")
    finally:
        conn.close()
    check("hostagent.overview 标记 outdated=1（不含已吊销）与 lite=1",
          ov["outdated_count"] == 1
          and any(a["id"] == "1111111111111111" and a["outdated"] and not a["lite"] for a in ov["agents"])
          and any(a["id"] == "2222222222222222" and not a["outdated"] and a["lite"] for a in ov["agents"])
          and any(a["id"] == "3333333333333333" and not a["outdated"] for a in ov["agents"]), ov["agents"])

    ao = ai.tool_data("agent_overview", {}, scope=None)
    check("agent_overview 工具返回汇总、lite 与 outdated",
          ao["total"] == 3 and ao["outdated_count"] == 1 and ao["windows_lite_count"] == 1 and "alt_urls" in ao, ao)

    import groups
    conn = mdb.connect()
    try:
        sc_u1 = groups.scope_for(conn, {"username": "u1", "role": "viewer"})
    finally:
        conn.close()
    ao_u1 = ai.tool_data("agent_overview", {}, scope=sc_u1)
    check("agent_overview 受分组隔离且不返回 alt_urls",
          ao_u1["total"] == 1 and ao_u1["agents"][0]["server_id"] == "s1" and "alt_urls" not in ao_u1, ao_u1)

    ph = ai.tool_data("platform_health", {}, scope=None)
    check("platform_health 返回版本、对象分组、告警与维护窗口",
          ph["version"] == mdb.VERSION and ph["by_type"]["agent"]["total"] == 2
          and ph["active_alerts"]["crit"] == 1 and len(ph["maintenance_active"]) == 1, ph)

    tr = ai.tool_data("server_trend", {"server_id": "s1", "hours": 24}, scope=None)
    check("server_trend 计算在线率与上升趋势",
          tr["samples"] == 7 and tr["fail_count"] == 1 and tr["cpu_pct"]["trend"] == "rising", tr)
    tr_deny = ai.tool_data("server_trend", {"server_id": "s2", "hours": 24}, scope=sc_u1)
    check("server_trend 拒绝越权对象", "error" in tr_deny, tr_deny)

    ce = ai.tool_data("cert_expiry", {"days": 30}, scope=None)
    check("cert_expiry 识别临期与正常站点并排序",
          ce["summary"]["expiring"] == 1 and ce["summary"]["ok"] == 1 and ce["sites"][0]["name"] == "Expiring", ce)

    ar = ai.tool_data("audit_recent", {"hours": 24}, scope=None)
    check("audit_recent 脱敏秘密并隐去 ai_ask 正文",
          ar["total_shown"] == 2
          and all("SuperSecretValue" not in r["detail"] for r in ar["records"])
          and all("私密对话正文" not in r["detail"] for r in ar["records"]), ar)
    ar_u1 = ai.tool_data("audit_recent", {"hours": 24}, scope=sc_u1)
    check("audit_recent 拒绝非管理员范围", "error" in ar_u1, ar_u1)

    # 通过 _tool_call 检查 viewer 权限门控
    conn = mdb.connect()
    try:
        msg = ai._tool_call(conn, {"write": True, "config": True}, {"id": "c1"},
                            {"id": "tc1", "function": {"name": "audit_recent", "arguments": "{}"}},
                            "u1", "viewer", lambda *a: None)
    finally:
        conn.close()
    check("_tool_call 拒绝 viewer 调用 audit_recent", msg["_meta"]["state"] == "denied", msg)
    check("tools_for 不向 viewer 下发 audit_recent",
          all(t["function"]["name"] != "audit_recent" for t in ai.tools_for({}, "viewer"))
          and any(t["function"]["name"] == "audit_recent" for t in ai.tools_for({}, "admin")))

    # -------------------------------------------------- 7. PowerShell 只读动词与排障知识库
    check("ps_readonly 允许 Group-Object 与 Resolve-DnsName",
          ai.ps_readonly("Get-WinEvent -LogName System -MaxEvents 20 | Group-Object Id")[0]
          and ai.ps_readonly("Resolve-DnsName example.com")[0])
    check("ps_readonly 仍拦截 Remove-Item 与 Stop-Service",
          not ai.ps_readonly("Remove-Item C:\\temp\\a.txt")[0]
          and not ai.ps_readonly("Stop-Service Spooler")[0])
    check("guide.search 命中 Windows 低配版与故障排查章节",
          any(s["id"] == "mode-windows" for s in guide.search("Windows 低配"))
          and any(s["id"] == "troubleshoot" for s in guide.search("故障排查 证书")))

    # -------------------------------------------------- 8. 模拟模型端到端对话验证
    orig_cc = ai.chat_completion
    queue = [
        {"content": "", "tool_calls": [{"id": "t1", "type": "function",
                                        "function": {"name": "agent_overview", "arguments": "{}"}}]},
        {"content": "", "tool_calls": [{"id": "t2", "type": "function",
                                        "function": {"name": "cert_expiry", "arguments": '{"days":30}'}}]},
        {"content": "共 1 台 Agent 可升级，1 个网站证书即将到期。"},
    ]
    seen_msgs = []

    def fake_cc(profile, msgs, tools, on_delta=None):
        seen_msgs.append(msgs)
        return queue.pop(0), {}

    ai.chat_completion = fake_cc
    try:
        conn = mdb.connect()
        try:
            mdb.set_meta(conn, "ai", json.dumps({
                "enabled": True, "active": "1234abcd",
                "profiles": [{"id": "1234abcd", "name": "Mock", "kind": "custom", "base_url": "http://127.0.0.1:9/v1",
                              "model": "mock-1", "api_key": ""}],
                "viewer": True, "write": True, "config": True, "max_steps": 8,
            }))
            conn.commit()
        finally:
            conn.close()
        cid = ai.start("admin", "admin", "sid1", "zh", "", "检查 Agent 与证书", "", lambda *a: None)
        for _ in range(100):
            conn = mdb.connect()
            try:
                c = ai.get_chat(conn, cid, "admin")
            finally:
                conn.close()
            if c and c["status"] in ("idle", "error") and cid not in ai._running:
                break
            time.sleep(0.05)
        check("模拟模型调用 agent_overview 与 cert_expiry 并正常回复",
              c and c["status"] == "idle"
              and any("1111111111111111" in str(m.get("content", "")) for m in c["messages"] if m.get("role") == "tool")
              and any("exp.example.com" in str(m.get("content", "")) for m in c["messages"] if m.get("role") == "tool")
              and any("可升级" in str(m.get("content", "")) for m in c["messages"] if m.get("role") == "assistant"),
              c["status"] if c else None)
    finally:
        ai.chat_completion = orig_cc
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
    ok = sum(R)
    print("\n%d 项通过，%d 项失败" % (ok, len(R) - ok))
    sys.exit(0 if all(R) else 1)
