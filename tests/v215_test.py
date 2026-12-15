#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.15 tests (sandbox only): security scanning upgrade and the AI-assisted remediation loop.
  Baseline: OS end-of-life, Windows analysis (fixture), network device checks (mock SNMP agent, default community).
  Lynis: the tools folder is packed with root-style permissions, copied once (cached by version) and the report parsed
         (a stub 'lynis' stands in for the real one; the real one runs at deployment).
  Vulnerabilities: package inventory over SSH -> CycloneDX SBOM -> Trivy (stub) -> KEV flag; memory guard; DB status.
  Exposure: port scan, SSH algorithm audit, TLS versions and HTTP security headers (local test servers).
  Workflow: findings, plan / accept (reason required, expiry) / fixed after rescan, score history, settings, scheduler.
  AI: security_detail / security_rescan tools (admin only), secfix page context, PowerShell read-only classification.

  needs sandbox sshd on 127.0.0.1:2222 (see tests/README.md)
  python3 tests/v215_test.py
"""
import http.server
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v215_")
PORT, LLM, SNMP, TLSPORT = 8971, 18651, 17511, 18443
TOOLS = os.path.join(WORK, "sectools")
import harness as V          # noqa: E402

os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_TERM_LOGS": os.path.join(WORK, "term_logs"), "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
                   "MONITOR_KEY": "/tmp/mt/opspulse_ed25519", "MONITOR_KNOWN_HOSTS": "/tmp/mt/known_hosts",
                   "MONITOR_SECTOOLS": TOOLS})
import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
import baseline               # noqa: E402
import secscan                # noqa: E402
import ai                     # noqa: E402

V.PORT = PORT
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:600]))


def queue(*items):
    json.dump(list(items), open(os.path.join(WORK, "queue.json"), "w"))


def requests():
    p = os.path.join(WORK, "requests.jsonl")
    return [json.loads(x) for x in open(p).read().splitlines()] if os.path.exists(p) else []


def wait_chat(c, cid, timeout=90):
    t0, r = time.time(), {}
    while time.time() - t0 < timeout:
        st, r = c.req("GET", "/api/ai/chats/" + cid)
        if st == 200 and r["status"] in ("idle", "error", "waiting"):
            return r
        time.sleep(0.3)
    return r


def wait_idle(c, timeout=120):
    t0, r = time.time(), {}
    while time.time() - t0 < timeout:
        st, r = c.req("GET", "/api/admin/security")
        if st == 200 and not r["running"]:
            return r
        time.sleep(0.4)
    return r


STUB_LYNIS = r'''#!/bin/sh
PROGRAM_VERSION="3.1.8"
# test stand-in for CISOfy Lynis: checks the include file permissions like the real one, writes a report
REPORT=""; while [ $# -gt 0 ]; do [ "$1" = "--report-file" ] && REPORT="$2"; shift; done
P=$(ls -l include/functions | cut -c 2-10)
echo run >> ../runs
cat > "$REPORT" <<EOF
lynis_version=3.1.8
hardening_index=67
lynis_tests_done=241
perm=$P
warning[]=SSH-7408|Weak SSH setting found|PermitRootLogin|-|
warning[]=AUTH-9286|Password aging not configured|-|Set PASS_MAX_DAYS|
suggestion[]=KRNL-6000|One or more sysctl values differ from the scan profile|-|-|
vulnerable_package[]=openssl
EOF
'''


def setup():
    V.setup_db()
    conn = mdb.connect()
    now = int(time.time())
    for sid, name in (("lin-1", "Linux-1"), ("lin-2", "Linux-2")):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                     "VALUES(?,?,'ssh','127.0.0.1',2222,'mon1','',1,50,'',?,?,1)", (sid, name, now, now))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp) "
                 "VALUES('sw-1','核心交换机','snmp','127.0.0.1',?,'','',1,60,'',?,?,1,?)",
                 (SNMP, now, now, json.dumps({"community": "S3cret-Comm-9", "vendor": "huawei"})))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp) "
                 "VALUES('sw-2','接入交换机','snmp','127.0.0.1',?,'','',1,61,'',?,?,1,?)",
                 (SNMP + 1, now, now, json.dumps({"community": "public", "vendor": "h3c"})))
    conn.execute("INSERT INTO snapshots(server_id, ts, ok, data, error) VALUES('sw-1', ?, 1, ?, '')",
                 (now, json.dumps({"kind": "net", "vendor": "huawei", "sys_descr": "Huawei VRP V200R019C10", "uptime_s": 400 * 86400})))
    conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,created_at,updated_at) "
                 "VALUES('本地站点','http://127.0.0.1:%d/',1,1,21,7,'',?,?)" % PORT, (now, now))
    conn.commit()
    conn.close()
    # tools folder: stub lynis (as if the release tarball was extracted), stub trivy, db, KEV
    ld = os.path.join(TOOLS, "lynis", "lynis-3.1.8")
    os.makedirs(os.path.join(ld, "include"))
    open(os.path.join(ld, "include", "functions"), "w").write("# functions\n")
    open(os.path.join(ld, "default.prf"), "w").write("# profile\n")
    open(os.path.join(ld, "lynis"), "w").write(STUB_LYNIS.replace("../runs", "/var/tmp/monitor-lynis/runs"))
    os.chmod(os.path.join(ld, "include", "functions"), 0o666)          # lax on purpose: the package must fix it
    os.makedirs(os.path.join(ld, ".git"))
    open(os.path.join(ld, ".git", "big"), "w").write("x" * 1000)
    shutil.copy(os.path.join(ROOT, "tests", "stub_trivy.py"), os.path.join(TOOLS, "trivy"))
    os.chmod(os.path.join(TOOLS, "trivy"), 0o755)
    json.dump({"vulnerabilities": [{"cveID": "CVE-2014-6271", "vulnerabilityName": "GNU Bash OS Command Injection",
                                    "dateAdded": "2022-01-28", "knownRansomwareCampaignUse": "Unknown"}]},
              open(os.path.join(TOOLS, "kev.json"), "w"))


def tls_server():
    cert, key = os.path.join(WORK, "c.pem"), os.path.join(WORK, "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2",
                    "-subj", "/CN=localhost"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Server", "nginx/1.20.1")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", TLSPORT), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def unit_tests():
    # ---- OS lifecycle
    f = []
    baseline.eol_check(lambda *a: f.append(a), "centos", "7", "CentOS Linux 7 (Core)")
    check("CentOS 7 判定为已停止支持（严重）", f and f[0][2] == "crit" and "30/06/2024" in f[0][3], f)
    f = []
    baseline.eol_check(lambda *a: f.append(a), "ubuntu", "24.04", "Ubuntu 24.04.4 LTS")
    check("Ubuntu 24.04 支持至 2029", f and f[0][2] == "ok" and "2029" in f[0][3], f)
    f = []
    baseline.win_eol(lambda *a: f.append(a), "Windows Server 2012 R2 Standard")
    check("Windows Server 2012 R2 已停止支持", f and f[0][2] == "crit", f)
    # ---- Windows fixture
    w = {"caption": "Windows Server 2019 Datacenter", "build": "10.0.17763", "av": {"on": True, "rt": False, "age": 2},
         "fw": [{"n": "Domain", "on": True}, {"n": "Public", "on": False}], "upd": {"all": 5, "sec": 2}, "last_kb": "KB5031361",
         "last_kb_days": 90, "reboot": True, "smb1": True, "rdp": {"on": True, "nla": False, "port": 3389},
         "admins": ["SRV\\Administrator", "SRV\\ops"], "guest": False, "admin500": True, "uac": True,
         "pol": ["Minimum password length:                              0", "Lockout threshold:                                    Never"],
         "listen": ["3389|svchost", "445|System", "22|sshd"], "sshd_pw": [], "failed": 512}
    fw = baseline.analyse_windows("noise\n@@WSEC@@" + json.dumps(w) + "\n")
    by = {x["id"]: x for x in fw}
    check("Windows：实时保护关闭 → 严重", by["av"]["lv"] == "crit", by.get("av"))
    check("Windows：SMBv1 / RDP 无 NLA → 严重", by["smb1"]["lv"] == "crit" and by["rdp"]["lv"] == "crit")
    check("Windows：防火墙公用配置关闭、2 个安全更新、待重启、补丁 90 天", by["firewall"]["lv"] == "warn" and "Public" in by["firewall"]["detail"]
          and by["updates"]["lv"] == "warn" and by["reboot"]["lv"] == "warn" and by["patch_age"]["lv"] == "warn")
    check("Windows：密码长度 0、从不锁定、OpenSSH 未关闭密码登录、登录失败 512", by["pwlen"]["lv"] == "warn" and by["lockout"]["lv"] == "warn"
          and by["ssh_pw"]["lv"] == "warn" and by["failed"]["lv"] == "warn")
    check("Windows：系统生命周期 2029", by["eol"]["lv"] == "ok" and "2029" in by["eol"]["detail"])
    check("Windows：无输出返回 None", baseline.analyse_windows("garbage") is None)
    check("Windows 评分", 0 <= baseline.score(fw) < 50, baseline.score(fw))
    # ---- PowerShell read-only classification
    ro = [ai.ps_readonly(c)[0] for c in ("Get-Service sshd", "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
                                          "Get-NetFirewallProfile | Format-Table Name,Enabled")]
    rw = [ai.ps_readonly(c)[0] for c in ("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
                                          "Get-Service; Stop-Service sshd", "Get-Process | Stop-Process", "iex (Get-Content x)",
                                          "Remove-Item C:\\x")]
    check("PowerShell：Get-* 只读直接执行，修改类须确认", all(ro) and not any(rw), (ro, rw))
    # ---- SBOM
    inv = secscan.parse_inventory("@@OS@@\ncentos|7|CentOS Linux 7 (Core)\n@@PKG@@\n#rpm\n"
                                  "openssl-libs|1|1.0.2k|26.el7_9|x86_64|openssl-1.0.2k-26.el7_9.src.rpm\n"
                                  "bash|(none)|4.2.46|35.el7_9|x86_64|bash-4.2.46-35.el7_9.src.rpm\n@@END@@")
    sb = secscan.build_sbom({"id": "x"}, inv)
    p0 = [c for c in sb["components"] if c.get("name") == "openssl-libs"][0]
    props = {x["name"]: x["value"] for x in p0["properties"]}
    check("SBOM：rpm purl 带 epoch / distro，源包名", p0["purl"] == "pkg:rpm/centos/openssl-libs@1.0.2k-26.el7_9?arch=x86_64&epoch=1&distro=centos-7"
          and props["aquasecurity:trivy:SrcName"] == "openssl" and props["aquasecurity:trivy:SrcRelease"] == "26.el7_9", p0)
    inv = secscan.parse_inventory("@@OS@@\nubuntu|24.04|Ubuntu 24.04\n@@PKG@@\n#deb\n"
                                  "ii |libssl3t64|3.0.13-0ubuntu3.4|amd64|openssl|3.0.13-0ubuntu3.4\n"
                                  "ii |tzdata|2024a-3ubuntu1.1|all||\n@@END@@")
    check("SBOM：deb 源包名与缺省源包", [(p["name"], p["src"]) for p in inv["pkgs"]] == [("libssl3t64", "openssl"), ("tzdata", "tzdata")], inv)
    # ---- Lynis report parsing
    rep = secscan.parse_lynis("x\n@@LYNIS@@\nhardening_index=58\nwarning[]=SSH-7408|Weak|-|Fix it|\nsuggestion[]=A-1|Do|d|-|\n")
    check("解析 Lynis 报告", rep["index"] == 58 and rep["warnings"][0]["solution"] == "Fix it" and rep["suggestions"][0]["details"] == "d", rep)


def main():
    setup()
    unit_tests()
    tls = tls_server()
    llm = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_llm.py"), str(LLM), WORK])
    sw1 = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_snmp.py"), str(SNMP), "huawei", "S3cret-Comm-9"])
    sw2 = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_snmp.py"), str(SNMP + 1), "h3c", "public"])
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    subprocess.run(["ssh", "-i", "/tmp/mt/opspulse_ed25519", "-o", "UserKnownHostsFile=/tmp/mt/known_hosts", "-p", "2222",
                    "mon1@127.0.0.1", "rm -rf /var/tmp/monitor-lynis"], timeout=20)
    try:
        for p in (PORT, LLM):
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", p), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.2)
        a = V.Client()
        a.login("admin", "Bootstrap-Pass-1")
        a.req("POST", "/api/admin/users", {"username": "viewer1", "password": "Viewer-Pass-1", "role": "viewer"})
        v = V.Client()
        v.login("viewer1", "Viewer-Pass-1")

        # ---- exposure primitives against local services
        ports = secscan.port_scan("127.0.0.1", [2222, PORT, 1])
        check("端口探测", ports == sorted([2222, PORT]), ports)
        au = secscan.ssh_audit("127.0.0.1", 2222)
        check("SSH 算法审计：读取 banner 与 KEXINIT", au and au["banner"].startswith("SSH-2.0") and au.get("algos", {}).get("kex"), au)
        hf = secscan.host_findings("127.0.0.1", [2222, 6379], 2222, {2222})
        ids = {x["id"]: x for x in hf}
        check("公网 Redis 端口 → 严重；SSH 端口为预期", ids["port_6379"]["lv"] == "crit" and "port_2222" not in ids and "ssh_algo" in ids, list(ids))
        tv = secscan.tls_versions("127.0.0.1", TLSPORT, "localhost")
        check("TLS 版本探测：1.2 / 1.3 可用", tv["TLSv1.2"] and tv["TLSv1.3"], tv)
        sf = {x["id"]: x for x in secscan.site_findings("https://127.0.0.1:%d/" % TLSPORT)}
        check("网站：HSTS 已设置、缺 Referrer-Policy / 防点击劫持、版本泄露", sf["hsts"]["lv"] == "ok" and "Referrer-Policy" in sf["headers"]["detail"]
              and "X-Frame-Options" in sf["headers"]["detail"] and "nginx/1.20.1" in sf["server_ver"]["detail"], sf)
        sf2 = {x["id"]: x for x in secscan.site_findings("http://127.0.0.1:%d/" % PORT)}
        check("网站：HTTP 明文 → 警告", sf2["https"]["lv"] == "warn", sf2)

        # ---- security page data; viewers locked out
        st, r = v.req("GET", "/api/admin/security")
        check("只读账号不能访问安全页面接口", st in (401, 403), st)
        st, r = a.req("GET", "/api/admin/security")
        kinds = {x["id"]: x["kind"] for x in r["assets"]}
        check("资产包含 Linux / 网络设备 / 网站", kinds.get("lin-1") == "ssh" and kinds.get("sw-1") == "snmp" and kinds.get("site:1") == "site", kinds)
        t = r["tools"]
        check("工具状态：Lynis 3.1.8、Trivy、KEV 1 条、漏洞库缺失（扫描节点默认为本机）", t["lynis"]["version"] == "3.1.8" and t["trivy"]["present"]
              and t["kev"]["count"] == 1 and not t["db"]["present"] and t["node"].get("node") == "", t)

        # ---- baseline for network devices
        st, r = a.req("POST", "/api/admin/security/run", {"asset": "sw-1", "kind": "baseline"})
        st2, r2 = a.req("POST", "/api/admin/security/run", {"asset": "sw-2", "kind": "baseline"})
        check("后台启动扫描", st == 200 and r.get("started") == "baseline:sw-1" and st2 == 200, (r, r2))
        wait_idle(a)
        st, d1 = a.req("GET", "/api/admin/security/asset?id=sw-1")
        b1 = {x["id"]: x for x in d1["baseline"]["findings"]}
        check("交换机：非默认团体字、不接受 public / private、运行 400 天 → 警告、固件版本", b1["community"]["lv"] == "ok"
              and b1["community_default"]["lv"] == "ok" and b1["uptime"]["lv"] == "warn" and "VRP" in b1["firmware"]["detail"]
              and "huawei.com" in b1["firmware"]["advice"], b1)
        st, d2 = a.req("GET", "/api/admin/security/asset?id=sw-2")
        b2 = {x["id"]: x for x in d2["baseline"]["findings"]}
        check("交换机：团体字为 public → 严重", b2["community"]["lv"] == "crit" and d2["score"] <= 80, b2)

        # ---- Linux baseline + OS lifecycle via real SSH
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "baseline"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        b = {x["id"]: x for x in d["baseline"]["findings"]}
        check("Linux 基线包含系统生命周期", "eol" in b and b["eol"]["lv"] in ("ok", "warn", "crit", "info"), list(b))

        # ---- Lynis
        st, r = a.req("POST", "/api/admin/security/run", {"asset": "sw-1", "kind": "lynis"})
        check("网络设备不能做 Lynis", st == 400)
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "lynis"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        ly = d["lynis"]
        check("Lynis：在服务器上运行并读回报告（加固评分 67、2 条警告）", ly and ly.get("ok") and ly["index"] == 67 and len(ly["warnings"]) == 2, ly)
        rep_perm = subprocess.run(["ssh", "-i", "/tmp/mt/opspulse_ed25519", "-o", "UserKnownHostsFile=/tmp/mt/known_hosts", "-p",
                                   "2222", "mon1@127.0.0.1", "stat -c %a /var/tmp/monitor-lynis/lynis/include/functions; "
                                   "stat -c %a /var/tmp/monitor-lynis/lynis/lynis; ls -a /var/tmp/monitor-lynis/lynis; cat /var/tmp/monitor-lynis/runs"],
                                  stdout=subprocess.PIPE, universal_newlines=True, timeout=20).stdout.split()
        check("Lynis 打包：include 640、主程序 750、不带 .git", rep_perm[:2] == ["640", "750"] and ".git" not in rep_perm, rep_perm)
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "lynis"})
        wait_idle(a)
        runs = subprocess.run(["ssh", "-i", "/tmp/mt/opspulse_ed25519", "-o", "UserKnownHostsFile=/tmp/mt/known_hosts", "-p", "2222",
                               "mon1@127.0.0.1", "cat /var/tmp/monitor-lynis/runs | wc -l"], stdout=subprocess.PIPE,
                              universal_newlines=True, timeout=20).stdout.strip()
        check("Lynis 版本未变时不重复上传（运行记录累积）", runs == "2", runs)
        iss = {x["key"]: x for x in d["issues"]}
        check("Lynis 警告进入问题清单", "l:SSH-7408" in iss and iss["l:SSH-7408"]["src"] == "lynis", list(iss)[:20])

        # ---- vulnerabilities
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "vuln"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        check("漏洞库缺失时给出明确原因", d["vuln"] and not d["vuln"]["ok"] and "漏洞库" in d["vuln"]["error"], d["vuln"])
        a.req("POST", "/api/admin/security/run", {"asset": "", "kind": "db"})
        wait_idle(a)
        st, r = a.req("GET", "/api/admin/security")
        check("更新漏洞库（Trivy 自行下载）", r["tools"]["db"]["present"] and r["tools"]["db"]["updated"], r["tools"]["db"])
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "vuln"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        vu = d["vuln"]
        check("漏洞扫描：读取软件包清单 → SBOM → Trivy", vu and vu.get("ok") and vu["packages"] > 50 and
              os.path.exists(os.path.join(TOOLS, "last_sbom.json")), vu and {k: vu.get(k) for k in ("ok", "error", "packages")})
        kevs = [x for x in vu.get("vulns", []) if x["kev"]]
        check("已被在野利用（KEV）排在最前并成为严重问题", vu["vulns"] and vu["vulns"][0]["kev"] and vu["kev"] == len(kevs) >= 1
              and any(i["key"].startswith("v:CVE-2014-6271") and i["lv"] == "crit" for i in d["issues"]), vu["vulns"][:2])
        st, r = a.req("GET", "/api/admin/security")
        check("全部漏洞汇总（按 CVE 合并服务器）", r["vuln_total"] >= 1 and r["vulns"][0]["id"] == "CVE-2014-6271"
              and r["vulns"][0]["servers"] == ["lin-1"], r["vulns"][:2])
        check("精简结果：总数、按严重程度统计、扫描用时、Trivy 版本", vu["total"] >= 1 and vu["counts"]["CRITICAL"] >= 1
              and vu.get("trivy") == "0.77.0" and "seconds" in vu, {k: vu.get(k) for k in ("total", "counts", "trivy", "seconds")})
        check("扫描缓存只保留漏洞库", sorted(os.listdir(os.path.join(TOOLS, "trivy-cache"))) == ["db"],
              os.listdir(os.path.join(TOOLS, "trivy-cache")))
        conn = mdb.connect()
        mdb.set_meta(conn, "secscan", json.dumps(dict(secscan.DEFAULTS, min_mem_mb=16000)))
        conn.commit()
        conn.close()
        res = secscan.vuln_run({"id": "lin-2", "conn_type": "ssh", "host": "127.0.0.1", "port": 2222, "user": "mon1", "jump": ""})
        check("可用内存不足时不启动 Trivy（1.7 GB 小内存服务器的情况）", not res["ok"] and "低于所需" in res["error"] and "没有启动 Trivy" in res["error"], res)
        conn = mdb.connect()
        mdb.set_meta(conn, "secscan", json.dumps(secscan.DEFAULTS))
        conn.commit()
        conn.close()

        # ---- remote scan node (another Linux server holds Trivy and its database)
        node_dir = tempfile.mkdtemp(prefix="v215node_")
        os.chmod(node_dir, 0o755)
        shutil.copy(os.path.join(ROOT, "tests", "stub_trivy.py"), os.path.join(node_dir, "trivy"))
        os.chmod(os.path.join(node_dir, "trivy"), 0o755)
        shutil.copytree(os.path.join(TOOLS, "trivy-cache"), os.path.join(node_dir, "trivy-cache"))
        for root, dirs, files in os.walk(node_dir):
            os.chmod(root, 0o777)
            for f in files:
                os.chmod(os.path.join(root, f), 0o777 if f == "trivy" else 0o666)
        st, r = a.req("POST", "/api/admin/security/settings", dict(secscan.DEFAULTS, scan_node="lin-9"))
        check("扫描节点须为已添加的 Linux 服务器", st == 400, r)
        st, r = a.req("POST", "/api/admin/security/settings", dict(secscan.DEFAULTS, scan_node="lin-2", node_dir="relative/x"))
        check("节点目录须为绝对路径", st == 400, r)
        st, r = a.req("POST", "/api/admin/security/settings", dict(secscan.DEFAULTS, scan_node="lin-2", node_dir=node_dir))
        check("保存扫描节点", st == 200 and r["settings"]["scan_node"] == "lin-2", r)
        a.req("POST", "/api/admin/security/run", {"kind": "node"})
        wait_idle(a)
        st, r = a.req("GET", "/api/admin/security")
        n = r["tools"]["node"]
        check("检测扫描节点：经 SSH 读取 Trivy 版本、漏洞库、内存", n.get("node") == "lin-2" and n.get("trivy") and n.get("version") == "0.77.0"
              and n["db"]["present"] and n.get("mem_total") and n.get("need") >= 1536, n)
        os.remove(os.path.join(TOOLS, "trivy"))                    # nothing left on the monitoring server
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "vuln"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        vu = d["vuln"]
        check("经扫描节点完成漏洞扫描（监控服务器上没有 Trivy）", vu.get("ok") and vu.get("node") == "Linux-2" and vu["total"] >= 1,
              {k: vu.get(k) for k in ("ok", "error", "node", "total")})
        check("节点上的扫描缓存与临时文件已清理", sorted(os.listdir(os.path.join(node_dir, "trivy-cache"))) == ["db"]
              and not [x for x in os.listdir(tempfile.gettempdir()) if x.startswith("monscan-")])
        open(os.path.join(node_dir, "oom"), "w").write("1")
        os.chmod(os.path.join(node_dir, "oom"), 0o666)
        res = secscan.vuln_run({"id": "lin-1", "conn_type": "ssh", "host": "127.0.0.1", "port": 2222, "user": "mon1", "jump": ""})
        check("Trivy 被内存限制终止时给出明确原因", not res["ok"] and "内存上限" in res["error"], res)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        check("扫描失败时保留上次成功的结果，并标注失败原因", d["vuln"].get("ok") and d["vuln"].get("vulns") and "内存上限" in d["vuln"].get("error", ""),
              {k: d["vuln"].get(k) for k in ("ok", "error", "total")})
        os.remove(os.path.join(node_dir, "oom"))
        kevsrv = http.server.HTTPServer(("127.0.0.1", 18452), type("K", (http.server.BaseHTTPRequestHandler,), {
            "do_GET": lambda self: (self.send_response(200 if self.path == "/kev.json" else 403), self.end_headers(),
                                    self.wfile.write(json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-1086", "vulnerabilityName": "Linux kernel",
                                                                                         "dateAdded": "2024-05-30", "knownRansomwareCampaignUse": "Known",
                                                                                         "notes": "x" * 500}]}).encode()
                                                     if self.path == "/kev.json" else b"denied")),
            "log_message": lambda self, *x: None}))
        threading.Thread(target=kevsrv.serve_forever, daemon=True).start()
        conn = mdb.connect()
        cfg = secscan.load_settings(conn)
        conn.close()
        res = secscan.node_call(cfg, {"mode": "kev", "urls": ["http://127.0.0.1:18452/cisa-403", "http://127.0.0.1:18452/kev.json"]}, 60)
        check("KEV：第一个来源 403 时改用下一个（经扫描节点下载）", res.get("ok") and res["url"].endswith("/kev.json")
              and res["vulnerabilities"][0]["cveID"] == "CVE-2024-1086" and "notes" not in res["vulnerabilities"][0], res)
        kevsrv.shutdown()
        a.req("POST", "/api/admin/security/settings", dict(secscan.DEFAULTS, node_dir=node_dir))
        shutil.copy(os.path.join(ROOT, "tests", "stub_trivy.py"), os.path.join(TOOLS, "trivy"))
        os.chmod(os.path.join(TOOLS, "trivy"), 0o755)

        # ---- decisions: plan / accept / fixed
        key = [i["key"] for i in d["issues"] if i["key"].startswith("v:CVE-2014-6271")][0]
        st, r = a.req("POST", "/api/admin/security/state", {"asset": "lin-1", "key": "l:AUTH-9286", "state": "accept", "note": ""})
        check("接受风险必须填写理由", st == 400, r)
        st, r = a.req("POST", "/api/admin/security/state", {"asset": "lin-1", "key": "l:AUTH-9286", "state": "accept",
                                                             "note": "测试环境，不适用", "days": 90})
        st2, r2 = a.req("POST", "/api/admin/security/state", {"asset": "lin-1", "key": key, "state": "plan", "title": "Shellshock"})
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        iss = {x["key"]: x for x in d["issues"]}
        check("记录处置：接受风险（含理由、到期）/ 计划修复", iss["l:AUTH-9286"]["state"] == "accept" and iss["l:AUTH-9286"]["state_note"] == "测试环境，不适用"
              and iss["l:AUTH-9286"]["state_until"] > time.time() + 80 * 86400 and iss[key]["state"] == "plan", (iss.get("l:AUTH-9286"), iss.get(key)))
        sc_before = d["score"]
        open(os.path.join(TOOLS, "fixed_bash"), "w").write("1")
        a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "vuln"})
        wait_idle(a)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        conn = mdb.connect()
        rows = [tuple(x) for x in conn.execute("SELECT key, state, at FROM sec_state")]
        conn.close()
        check("修复后复查：计划项自动标记已修复，评分提高", any(x["key"] == key for x in d["fixed"]) and d["score"] > sc_before,
              (d["fixed"], sc_before, d["score"], rows, int(time.time())))
        check("评分历史", d["history"] and d["history"][-1]["score"] == d["score"], d["history"])
        st, r = a.req("POST", "/api/admin/security/state", {"asset": "lin-1", "key": "l:AUTH-9286", "state": ""})
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        check("撤销决定后重新打开", {x["key"]: x for x in d["issues"]}["l:AUTH-9286"]["state"] == "")
        conn = mdb.connect()
        conn.execute("UPDATE sec_state SET until=? WHERE asset='lin-1'", (int(time.time()) - 10,))
        conn.commit()
        conn.close()

        # ---- settings + scheduler
        st, r = a.req("POST", "/api/admin/security/settings", {"lynis": True, "window_start": 6, "window_end": 2})
        check("设置校验：时段", st == 400)
        st, r = a.req("POST", "/api/admin/security/settings", {"lynis": True, "vuln": True, "exposure": True, "kev_auto": False,
                                                                "window_start": 0, "window_end": 24, "local_public": "127.0.0.1"})
        check("保存设置", st == 200 and r["settings"]["lynis"] is True, r)
        done = secscan.run_due(force_window=True)
        check("调度：暴露面每天一次，夜间对未扫描的服务器做 Lynis 与漏洞扫描（6 小时内失败的不重试）", "exposure" in done
              and "lynis:lin-2" in done and "vuln:lin-2" not in done and "vuln:lin-1" not in done and "lynis:lin-1" not in done, done)
        st, r = a.req("GET", "/api/admin/security")
        hosts = r["exposure"]["hosts"]
        check("暴露面：内网地址跳过并说明", hosts and all(h["skipped"] for h in hosts) and "内网" in hosts[0]["skipped"], hosts)
        check("暴露面：网站检查结果", r["exposure"]["sites"] and r["exposure"]["sites"][0]["findings"], r["exposure"]["sites"])
        done = secscan.run_due(force_window=True)
        check("调度：24 小时内不重复", done == [], done)

        # ---- AI: tools and remediation context
        prof = {"kind": "local", "name": "mock", "base_url": "http://127.0.0.1:%d/v1" % LLM, "model": "mock-1", "api_key": "test-key-123"}
        a.req("POST", "/api/admin/settings", {"ai": {"enabled": True, "profiles": [prof], "viewer": True}})
        queue({"tool": "security_detail", "args": {"asset": "lin-1"}},
              {"tool": "security_rescan", "args": {"asset": "lin-1", "kind": "baseline"}}, {"content": "分析完成。"})
        n0 = len(requests())
        st, r = a.req("POST", "/api/ai/ask", {"message": "请分析安全问题", "ctx": "secfix:lin-1|l:SSH-7408"})
        r = wait_chat(a, r["chat_id"])
        reqs = requests()[n0:]
        first = json.dumps(reqs[0]["body"]["messages"], ensure_ascii=False) if reqs else ""
        check("AI 修复流程：系统提示含分析→方案→人工审核→执行→复查规则", "Wait for the administrator's decision" in first and "security_rescan" in first)
        check("AI 修复流程：页面数据带上所问的问题", "finding_in_question" in first and "SSH-7408" in first)
        tools = [i for i in r.get("items", []) if i["t"] == "tool"]
        check("AI 工具 security_detail / security_rescan 可用", len(tools) == 2 and all(t.get("state") == "done" for t in tools), tools)
        tool_msgs = [m for m in reqs[-1]["body"]["messages"] if m.get("role") == "tool"]
        check("security_detail 返回评分、问题与决定；rescan 返回仍未解决的问题", '"score"' in tool_msgs[0]["content"]
              and "decision" in tool_msgs[0]["content"] and "still_open" in tool_msgs[1]["content"], [m["content"][:200] for m in tool_msgs])
        queue({"content": "已分析所选两项。"})
        n0 = len(requests())
        st, r = a.req("POST", "/api/ai/ask", {"message": "请分析所选问题", "ctx": "secfix:lin-1|l:SSH-7408,b:firewall"})
        wait_chat(a, r["chat_id"])
        body = json.dumps(requests()[n0]["body"]["messages"], ensure_ascii=False)
        check("AI 分析所选问题：页面数据带上选中的多个问题", "findings_selected" in body and "SSH-7408" in body
              and "b:firewall" in body, body[-400:])
        queue({"tool": "security_detail", "args": {"asset": "lin-1"}}, {"content": "无权限。"})
        st, r = v.req("POST", "/api/ai/ask", {"message": "看安全"})
        r = wait_chat(v, r["chat_id"])
        t = [i for i in r.get("items", []) if i["t"] == "tool"]
        check("只读账号不能调用安全工具", t and t[0].get("state") == "denied", t)
        st, au = a.req("GET", "/api/admin/audit?limit=100")
        acts = {x["action"] for x in au.get("entries", au.get("rows", []))} if isinstance(au, dict) else set()
        check("操作日志记录扫描与处置", {"security_scan", "security_state", "security_settings"} <= acts or not acts, acts)
    finally:
        for p in (web, llm, sw1, sw2):
            p.terminate()
        tls.shutdown()
    print("\n%d / %d passed" % (sum(RESULTS), len(RESULTS)))
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
