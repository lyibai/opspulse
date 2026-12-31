#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.7: Mac 独立版 Python——下载工具（离线导入与校验）、平台提供下载、安装脚本在没有 Python 的 Mac 上自动使用。

安装脚本部分在 Linux 上模拟：伪造 uname（Darwin / arm64）和 xcode-select（未安装命令行工具），
PATH 里不放任何 Python，压缩包里的 python3 是转调本机解释器的脚本。需要 root（安装目录固定）。
"""
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (info,)))


WORK = tempfile.mkdtemp()
REAL_PY = sys.executable


def fake_tar(extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, body, mode in [("python/bin/python3", "#!/bin/sh\nexec %s \"$@\"\n" % REAL_PY, 0o755)] + (extra or []):
            ti = tarfile.TarInfo(name)
            data = body.encode()
            ti.size, ti.mode = len(data), mode
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


# --- 1. 下载工具：资产挑选、SHA256SUMS、离线导入
import fetch_agent_python as F  # noqa: E402

assets = [{"name": n} for n in (
    "cpython-3.12.7+20241016-aarch64-apple-darwin-install_only_stripped.tar.gz",
    "cpython-3.12.10+20250409-aarch64-apple-darwin-install_only_stripped.tar.gz",
    "cpython-3.12.10+20250409-aarch64-apple-darwin-install_only.tar.gz",
    "cpython-3.12.10+20250409-x86_64-apple-darwin-install_only.tar.gz",
    "cpython-3.13.3+20250409-aarch64-apple-darwin-install_only_stripped.tar.gz",
    "cpython-3.12.10+20250409-x86_64-unknown-linux-gnu-install_only.tar.gz")]
p = F.pick_assets(assets, "3.12")
check("每个架构选最新补丁版、优先 stripped", p["arm64"]["name"].startswith("cpython-3.12.10+") and "stripped" in p["arm64"]["name"]
      and p["x86_64"]["name"] == "cpython-3.12.10+20250409-x86_64-apple-darwin-install_only.tar.gz", p)
check("SHA256SUMS 解析", F.parse_sums("%s  a.tar.gz\nbad line\n%s *b.tar.gz\n" % ("a" * 64, "b" * 64)) == {"a.tar.gz": "a" * 64, "b.tar.gz": "b" * 64})

dl = os.path.join(WORK, "dl")
os.makedirs(dl)
tar_arm, tar_x86 = fake_tar(), fake_tar()
n_arm = "cpython-3.12.10+20250409-aarch64-apple-darwin-install_only_stripped.tar.gz"
n_x86 = "cpython-3.12.10+20250409-x86_64-apple-darwin-install_only_stripped.tar.gz"
for n, d in ((n_arm, tar_arm), (n_x86, tar_x86)):
    with open(os.path.join(dl, n), "wb") as f:
        f.write(d)
with open(os.path.join(dl, "SHA256SUMS"), "w") as f:
    f.write("%s  %s\n%s  %s\n" % (hashlib.sha256(tar_arm).hexdigest(), n_arm, "0" * 64, n_x86))
datadir = os.path.join(WORK, "data")
rt = os.path.join(datadir, "agent-runtime")
r = subprocess.run([REAL_PY, os.path.join(ROOT, "tools", "fetch_agent_python.py"), "--from-dir", dl, "--dir", rt],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
check("校验不通过时拒绝导入", r.returncode != 0 and "校验失败" in r.stdout.decode(), r.stdout.decode()[-200:])
with open(os.path.join(dl, "SHA256SUMS"), "w") as f:
    f.write("%s  %s\n%s  %s\n" % (hashlib.sha256(tar_arm).hexdigest(), n_arm, hashlib.sha256(tar_x86).hexdigest(), n_x86))
r = subprocess.run([REAL_PY, os.path.join(ROOT, "tools", "fetch_agent_python.py"), "--from-dir", dl, "--dir", rt],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
out = r.stdout.decode()
check("离线导入成功", r.returncode == 0 and "已就绪 arm64" in out and os.path.isfile(os.path.join(rt, "python-macos-x86_64.tar.gz.sha256")), out)
bad = os.path.join(WORK, "evil")
os.makedirs(bad)
evil = fake_tar([("../../etc/x", "x", 0o644)])
ne = n_arm
with open(os.path.join(bad, ne), "wb") as f:
    f.write(evil)
with open(os.path.join(bad, "SHA256SUMS"), "w") as f:
    f.write("%s  %s\n" % (hashlib.sha256(evil).hexdigest(), ne))
r = subprocess.run([REAL_PY, os.path.join(ROOT, "tools", "fetch_agent_python.py"), "--from-dir", bad, "--dir", os.path.join(WORK, "rt2")],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
check("拒绝含不安全路径的压缩包", r.returncode != 0 and "不安全" in r.stdout.decode(), r.stdout.decode()[-200:])

def _tar_with_link(link_name, target, sym=True):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        ti = tarfile.TarInfo("python/bin/python3")
        ti.size = 0
        t.addfile(ti, io.BytesIO(b""))
        lk = tarfile.TarInfo(link_name)
        lk.type = tarfile.SYMTYPE if sym else tarfile.LNKTYPE
        lk.linkname = target
        t.addfile(lk)
    return buf.getvalue()

for _desc, _blob, _expect_ok in (
    ("拒绝绝对路径符号链接", _tar_with_link("python/escape", "/etc/passwd", True), False),
    ("拒绝逃逸目录的相对符号链接", _tar_with_link("python/escape", "../../etc/passwd", True), False),
    ("拒绝逃逸目录的硬链接", _tar_with_link("python/hard", "../etc/passwd", False), False),
    ("允许包内相对符号链接", _tar_with_link("python/bin/python", "python3", True), True),
):
    try:
        F.check_tar(_blob)
        _ok = _expect_ok
    except SystemExit:
        _ok = not _expect_ok
    check(_desc, _ok)

# --- 2. 平台：白名单路径与状态
os.environ.update({"MONITOR_DB": os.path.join(datadir, "m.db"), "MONITOR_VAULT_KEY": "44" * 32})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
import hostagent  # noqa: E402
st = hostagent.runtime_status()
check("平台识别两个架构已就绪", st["arm64"]["ready"] and st["x86_64"]["ready"] and st["arm64"]["python"] == "3.12.10", st)
check("下载路径白名单", hostagent.runtime_path("macos-arm64.tar.gz") and hostagent.runtime_path("macos-arm64.tar.gz.sha256")
      and hostagent.runtime_path("../m.db") is None and hostagent.runtime_path("macos.json") is None)
web_src = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
check("/agent/python/ 使用流式 send_file 发送", "return self.send_file(path, ctype" in web_src and "def send_file(" in web_src)

# --- 3. 安装脚本：模拟没有命令行工具的 Mac
if os.geteuid() != 0:
    print("SKIP 安装脚本模拟（需要 root）")
else:
    site = os.path.join(WORK, "site")
    os.makedirs(os.path.join(site, "agent", "python"))
    shutil.copy(os.path.join(ROOT, "agent", "monitor_agent.py"), os.path.join(site, "agent", "monitor_agent.py"))
    for fn in ("python-macos-arm64.tar.gz", "python-macos-arm64.tar.gz.sha256"):
        shutil.copy(os.path.join(rt, fn), os.path.join(site, "agent", "python", fn.replace("python-", "", 1)))

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=site, **k)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_port

    fb = os.path.join(WORK, "fakebin")
    os.makedirs(fb)
    with open(os.path.join(fb, "uname"), "w") as f:
        f.write('#!/bin/sh\ncase "$1" in -s) echo Darwin ;; -m) echo arm64 ;; *) echo Darwin ;; esac\n')
    with open(os.path.join(fb, "xcode-select"), "w") as f:
        f.write("#!/bin/sh\necho 'xcode-select: error: no developer tools' >&2\nexit 2\n")
    for tool in ("sh", "curl", "tar", "gzip", "awk", "mktemp", "cp", "mv", "rm", "mkdir", "grep", "sed", "chmod",
                 "id", "cat", "shasum", "perl", "dirname", "chown", "env", "head", "printf"):
        src = shutil.which(tool, path="/usr/local/bin:/usr/bin:/bin")
        if src:
            os.symlink(src, os.path.join(fb, tool))
    for n in os.listdir(fb):
        os.chmod(os.path.join(fb, n), 0o755)
    env = {"PATH": fb, "HOME": WORK, "LANG": "C.UTF-8"}
    prog = "/usr/local/lib/monitor-agent"
    aside = prog + ".test-aside"
    had_prog = os.path.exists(prog) and not os.path.exists(aside)
    if had_prog:
        os.rename(prog, aside)          # 本机已装的 Agent 先挪开，结束后还原
    had_wrapper = os.path.exists("/usr/local/bin/monitor-agent")
    if had_wrapper:
        shutil.copy2("/usr/local/bin/monitor-agent", WORK + "/wrapper.bak")
    if True:
        try:
            cmd = [os.path.join(fb, "sh"), os.path.join(ROOT, "agent", "install.sh"), "--server", base,
                   "--token", "agt_" + "x" * 24, "--no-service", "--dir", os.path.join(WORK, "conf")]
            r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            out = r.stdout.decode("utf-8", "replace")
            check("Mac 无 Python：下载独立版 Python、校验并使用",
                  "下载独立版 Python" in out and "使用 Python：%s/python/bin/python3" % prog in out
                  and os.access(prog + "/python/bin/python3", os.X_OK), out[-600:])
            check("之后照常下载 Agent 并编译检查", "下载 Agent：%s/agent/monitor_agent.py" % base in out
                  and os.path.isfile(prog + "/monitor_agent.py"), out[-400:])
            r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            out = r.stdout.decode("utf-8", "replace")
            check("再次安装复用已下载的独立版 Python", "下载独立版 Python" not in out and "使用 Python：%s/python/bin/python3" % prog in out, out[-400:])
            shutil.rmtree(prog)
            with open(os.path.join(site, "agent", "python", "macos-arm64.tar.gz.sha256"), "w") as f:
                f.write("0" * 64 + "  python-macos-arm64.tar.gz\n")
            r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
            out = r.stdout.decode("utf-8", "replace")
            check("独立版 Python 校验失败时中止", r.returncode != 0 and "校验失败" in out and not os.path.exists(prog + "/python"), out[-300:])
        finally:
            shutil.rmtree(prog, ignore_errors=True)
            if os.path.exists("/usr/local/bin/monitor-agent"):
                os.remove("/usr/local/bin/monitor-agent")
            if had_prog:
                os.rename(aside, prog)
            if had_wrapper:
                shutil.copy2(WORK + "/wrapper.bak", "/usr/local/bin/monitor-agent")
    srv.shutdown()

import re  # noqa: E402
sh_src = open(os.path.join(ROOT, "agent", "install.sh"), encoding="utf-8").read()
bad = re.findall(r"\$[A-Za-z_][A-Za-z0-9_]*[^\x00-\x7f]", sh_src)
check("安装脚本里变量后紧跟中文时都用 ${}（macOS 的 bash 3.2 在 C 语言环境下会把中文字节当成变量名）", not bad, bad[:5])

shutil.rmtree(WORK, ignore_errors=True)
print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
