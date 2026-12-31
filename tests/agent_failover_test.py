#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.7: Agent 多个上报地址自动切换、HTTP 代理、平台下发备用地址、安装命令带备用地址。"""
import http.server
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
spec = importlib.util.spec_from_file_location("monitor_agent", os.path.join(ROOT, "agent", "monitor_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
R = []
HITS = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (info,)))


class H(http.server.BaseHTTPRequestHandler):
    status = 200

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        HITS.append((self.server.server_port, self.path))
        body = json.dumps({"ok": True, "stored": True, "server_urls": ["https://agent.example.com"]}).encode()
        self.send_response(self.server.code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve(code=200):
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    s.code = code
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def dead_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
    os.environ.pop(k, None)
os.environ["no_proxy"] = ""
good, bad502, proxy = serve(200), serve(502), serve(200)
dead = "http://127.0.0.1:%d" % dead_port()
ok_url = "http://127.0.0.1:%d" % good.server_port
cfg = {"server_url": dead, "server_urls": ["http://127.0.0.1:%d" % bad502.server_port, ok_url],
       "agent_id": "a" * 16, "secret": "s", "_path": os.path.join(tempfile.mkdtemp(), "agent.json")}
code, body = A.send_report(cfg, {"ts": 1, "data": {}})
check("主地址不通、备用 1 返回 502 时改用备用 2", code == 200 and cfg.get("_active_url") == ok_url, (code, cfg.get("_active_url")))
HITS.clear()
A.send_report(cfg, {"ts": 2, "data": {}})
check("记住连通的地址，下次直接用它", [h[0] for h in HITS] == [good.server_port], HITS)

c2 = dict(cfg, server_url=ok_url, server_urls=[], _active_url="")
c2.pop("_active_url")
h401 = serve(401)
c3 = {"server_url": "http://127.0.0.1:%d" % h401.server_port, "server_urls": [ok_url], "agent_id": "a" * 16, "secret": "s"}
code, _ = A.send_report(c3, {"ts": 3, "data": {}})
check("平台返回 401（密钥被吊销）不换地址", code == 401 and c3.get("_active_url") == c3["server_url"], (code, c3.get("_active_url")))

HITS.clear()
c4 = {"server_url": "http://platform.invalid", "agent_id": "a" * 16, "secret": "s",
      "proxy": "http://127.0.0.1:%d" % proxy.server_port}
code, _ = A.send_report(c4, {"ts": 4, "data": {}})
check("经显式代理上报（请求发到代理，路径是完整地址）", code == 200 and HITS and HITS[0][0] == proxy.server_port
      and HITS[0][1] == "http://platform.invalid/api/agent/report", HITS)

changed = A.apply_server_config(cfg, {"server_urls": ["https://agent.example.com/", "ftp://bad", dead]})
check("平台下发的备用地址写入配置（过滤非法地址和主地址）", changed and cfg["server_urls"] == ["https://agent.example.com"], cfg["server_urls"])
check("地址清洗：逗号分隔、去重、最多 5 个",
      A.clean_urls(["https://a.example.com,https://b.example.com/", "https://a.example.com"] + ["https://h%d.example.com" % i for i in range(9)])
      == ["https://a.example.com", "https://b.example.com", "https://h0.example.com", "https://h1.example.com", "https://h2.example.com"])

os.environ.update({"MONITOR_DB": os.path.join(tempfile.mkdtemp(), "m.db"), "MONITOR_VAULT_KEY": "33" * 32})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import hostagent  # noqa: E402
conn = mdb.connect()
try:
    hostagent.set_alt_urls(conn, ["javascript:alert(1)"])
    check("备用地址格式校验", False)
except hostagent.AgentError:
    check("备用地址格式校验", True)
saved = hostagent.set_alt_urls(conn, "https://agent.example.com/\nhttps://agent2.example.com:8443")
check("保存备用地址", saved == ["https://agent.example.com", "https://agent2.example.com:8443"], saved)
cmds = hostagent.install_commands("https://monitor.example.com")
check("Linux 安装命令带 --server-alt", cmds["linux"].endswith("--server-alt https://agent.example.com,https://agent2.example.com:8443"), cmds["linux"])
check("Windows 安装命令带 -ServerAlt", cmds["windows"].endswith("-ServerAlt 'https://agent.example.com,https://agent2.example.com:8443'"), cmds["windows"][-120:])
one = hostagent.commands_for("https://monitor.example.com", "agt_" + "x" * 24, "pull", 9100)
check("绑定对象的一次性命令也带备用地址", "--mode pull --pull-port 9100 --server-alt" in one["linux"] and "-ServerAlt" in one["windows"], one["linux"])
hostagent.set_alt_urls(conn, ["https://alt-from-server.example.com"])
tok_e = hostagent.issue_token(conn, "enroll-alt", hours=1, uses=1, created_by="t")
enr_e = hostagent.enroll(conn, tok_e["token"], {"hostname": "alt-host", "os": "Linux", "version": "2.52.7"}, "192.0.2.9")
check("enroll 返回平台备用上报地址", enr_e.get("server_urls") == ["https://alt-from-server.example.com"], enr_e.get("server_urls"))
hostagent.set_alt_urls(conn, [])
check("清空后安装命令不带备用地址", "--server-alt" not in hostagent.install_commands("https://monitor.example.com")["linux"])
conn.close()

c_local = {"server_url": "https://internal.example.com", "local_server_urls": ["https://backup.example.com"],
           "agent_id": "a" * 16, "secret": "s", "_path": os.path.join(tempfile.mkdtemp(), "agent.json")}
A.apply_server_config(c_local, {"server_urls": []})
check("平台返回空 server_urls 不清空本地 --server-alt",
      "https://backup.example.com" in A.server_candidates(c_local) and c_local.get("local_server_urls") == ["https://backup.example.com"],
      A.server_candidates(c_local))

sh = open(os.path.join(ROOT, "agent", "install.sh"), encoding="utf-8").read()
check("install.sh 支持 --server-alt / --proxy 并在下载时依次尝试", "--server-alt)" in sh and "--proxy)" in sh and "尝试下一个地址" in sh)
check("install.sh 下载时传递 --ca-file 且去除备用地址首尾空格", "--cacert \"$CA_FILE\"" in sh and "--ca-certificate=\"$CA_FILE\"" in sh and "trim_url" in sh)
ps1 = open(os.path.join(ROOT, "agent", "install.ps1"), encoding="utf-8-sig").read()
check("install.ps1 支持 -ServerAlt / -Proxy", "[string]$ServerAlt" in ps1 and "[string]$Proxy" in ps1 and "--server-alt" in ps1)
check("install.ps1 下载走临时文件校验再替换且 -Proxy direct 清空系统代理",
      "$TmpAgentPath" in ps1 and "Move-Item -Force $TmpAgentPath $AgentPath" in ps1 and "DefaultWebProxy" in ps1 and "-bor [Net.SecurityProtocolType]::Tls12" in ps1)
print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
