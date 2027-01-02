#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Windows 低配版 Agent（agent/monitor_agent_lite.ps1）静态与实机端到端测试。

Linux / macOS 上运行：检查 BOM、版本号、HTTP /agent/monitor_agent_lite.ps1 下载与响应头、离线包包含关系；
Windows 上运行（CI windows-2022 / windows-latest）：额外用 Windows PowerShell 5.1 解析 AST、
起本地临时 HTTP 服务完成 enroll -> once -Push -> status 全流程并核对入库快照。

  python3 -W ignore tests/agent_win_test.py
"""
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request

for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="agentwin_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "22" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts")})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import hostagent  # noqa: E402
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    lite_ps1 = os.path.join(ROOT, "agent", "monitor_agent_lite.ps1")
    inst_ps1 = os.path.join(ROOT, "agent", "install.ps1")
    for p in (lite_ps1, inst_ps1):
        raw = open(p, "rb").read()
        check("%s 带 UTF-8 BOM" % os.path.basename(p), raw.startswith(b"\xef\xbb\xbf"), raw[:6])

    lite_txt = open(lite_ps1, encoding="utf-8-sig").read()
    m = re.search(r'\$SCRIPT:AGENT_VERSION\s*=\s*"([^"]+)"', lite_txt)
    want_ver = hostagent.AGENT_VERSION + "-lite"
    check("monitor_agent_lite.ps1 版本号与 AGENT_VERSION-lite 一致", bool(m) and m.group(1) == want_ver,
          (m.group(1) if m else None, want_ver))
    code_lines = [l for l in lite_txt.splitlines() if not l.lstrip().startswith("#")]
    check("monitor_agent_lite.ps1 不调用 Add-Type", not any("Add-Type" in l for l in code_lines))

    # HTTP 服务验证下载与离线包
    port = free_port()
    srv = webapp.ThreadedHTTPServer(("127.0.0.1", port), webapp.Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = "http://127.0.0.1:%d" % port
    try:
        with urllib.request.urlopen(base + "/agent/monitor_agent_lite.ps1", timeout=15) as r:
            body = r.read()
            cd = r.headers.get("Content-Disposition") or ""
            check("HTTP /agent/monitor_agent_lite.ps1 返回 200 且文件名正确",
                  r.status == 200 and 'filename="monitor_agent_lite.ps1"' in cd and body.startswith(b"\xef\xbb\xbf"),
                  (r.status, cd, len(body)))
        with urllib.request.urlopen(base + "/agent/offline.tar.gz", timeout=15) as r:
            tar_bytes = r.read()
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
            names = tar.getnames()
        check("offline.tar.gz 包含 monitor_agent_lite.ps1", "monitor-agent/monitor_agent_lite.ps1" in names, names)

        if sys.platform != "win32":
            print("SKIP Windows 实机端到端测试（当前平台：%s）" % sys.platform)
            return

        ps_exe = shutil.which("powershell.exe") or shutil.which("powershell") or "powershell.exe"
        # 1. Windows PowerShell 5.1 AST 语法解析
        ast_cmd = (
            "foreach ($f in @('%s','%s')) { "
            "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$null,[ref]$e); "
            "if ($e.Count -gt 0) { Write-Error ($f + ': ' + $e[0].Message); exit 1 } }; 'OK'"
            % (inst_ps1.replace("'", "''"), lite_ps1.replace("'", "''"))
        )
        p = subprocess.run([ps_exe, "-NoProfile", "-Command", ast_cmd],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        check("Windows PowerShell 5.1 AST 解析 install.ps1 与 monitor_agent_lite.ps1",
              p.returncode == 0, p.stderr.decode("utf-8", "replace")[:400])

        # 2. enroll -> once -Push -> status
        conn = mdb.connect()
        try:
            tok = hostagent.issue_token(conn, "win-lite-ci", hours=1, uses=1, created_by="ci")["token"]
        finally:
            conn.close()
        cfg_path = os.path.join(WORK, "agent.json")
        p = subprocess.run([ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", lite_ps1,
                            "-Action", "enroll", "-NoService", "-Config", cfg_path,
                            "-Server", base, "-Token", tok],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        out_en = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
        check("lite agent enroll 成功", p.returncode == 0 and os.path.isfile(cfg_path), out_en[-500:])

        p = subprocess.run([ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", lite_ps1,
                            "-Action", "once", "-Push", "-Config", cfg_path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
        out_once = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
        check("lite agent once -Push 成功", p.returncode == 0, out_once[-500:])

        conn = mdb.connect()
        try:
            ov = hostagent.overview(conn, base)
            ag = (ov.get("agents") or [None])[0]
            check("overview 收到 lite agent 且未标过期",
                  bool(ag) and ag.get("agent_version") == want_ver and ag.get("lite") is True and ag.get("outdated") is False,
                  ag)
            row = conn.execute("SELECT data FROM snapshots WHERE ok=1 ORDER BY id DESC LIMIT 1").fetchone()
            snap = json.loads(row["data"]) if row else {}
        finally:
            conn.close()
        check("快照包含 cpu/mem/disk/uptime/procs/top_procs/device_type",
              (snap.get("cpus") or 0) > 0
              and (snap.get("mem_total") or 0) > 0
              and (snap.get("mem_used") or 0) > 0
              and (snap.get("uptime_sec") or 0) > 0
              and (snap.get("procs") or 0) > 10
              and bool(snap.get("top_procs"))
              and any(str(d.get("mount") or "").upper() == "C:" for d in (snap.get("disks") or []))
              and snap.get("device_type") in ("server", "desktop", "laptop"),
              {k: snap.get(k) for k in ("cpus", "mem_total", "mem_used", "uptime_sec", "procs", "disks", "device_type")})

        p = subprocess.run([ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", lite_ps1,
                            "-Action", "status", "-Config", cfg_path],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        out_st = p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
        check("lite agent status 退出 0", p.returncode == 0 and want_ver in out_st, out_st[-300:])
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
    ok = sum(R)
    print("\n%d 项通过，%d 项失败" % (ok, len(R) - ok))
    sys.exit(0 if all(R) else 1)
