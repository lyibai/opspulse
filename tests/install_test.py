#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
End-to-end test of deploy/install.sh in the sandbox (root; ports 80 / 443 free; real nginx; no systemd as PID 1).
A stand-in `systemctl` starts the units the installer writes (reading EnvironmentFile / WorkingDirectory / ExecStart),
and a stand-in `acme.sh` performs a real HTTP-01 round trip through nginx before handing out a certificate.

Covers: OS detection (CentOS 7 / Rocky 9 / Ubuntu / Debian / unknown) and dry-run; distribution-nginx install with
Let's Encrypt flow (HTTP first, challenge served, then HTTPS + HSTS + redirect + WebSocket location); initial password
only in a root-only file (never printed, removed from the service environment once the account exists, and it logs
in); re-run becomes an upgrade (data kept, code backup); upgrade to a newer code version; certificate failure falls back
to a self-signed certificate; --renew-cert; domain conflicts; --web none; BT panel (宝塔) nginx layout; uninstall keeps
data, --purge removes it.
  python3 tests/install_test.py
"""
import json
import os
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = tempfile.mkdtemp(prefix="inst_")
os.chmod(W, 0o755)                     # nginx workers run as an unprivileged user and must reach the challenge folder
RESULTS = []
DOMAIN = "monitor.test.example"


def check(name, cond, info=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[-1500:]))


STUB_SYSTEMCTL = r'''#!/usr/bin/env python3
import os, signal, subprocess, sys, time
W = os.environ["STUB_W"]; UNITS = os.environ["SYSTEMD_DIR"]
args = [a for a in sys.argv[1:] if not a.startswith("-")]
cmd, names = (args[0] if args else ""), args[1:]
open(os.path.join(W, "systemctl.log"), "a").write(" ".join(sys.argv[1:]) + "\n")
def pidfile(n): return os.path.join(W, "pid." + n)
def stop(n):
    try:
        pid = int(open(pidfile(n)).read()); os.kill(pid, signal.SIGTERM); time.sleep(0.5)
    except Exception: pass
    try: os.remove(pidfile(n))
    except OSError: pass
def start(n):
    unit = os.path.join(UNITS, n if n.endswith(".service") else n + ".service")
    inst = ""
    if not os.path.exists(unit) and "@" in n:          # template unit: name@instance -> name@.service, %i = instance
        inst = n.split("@", 1)[1].replace(".service", "")
        unit = os.path.join(UNITS, n.split("@", 1)[0] + "@.service")
    if not os.path.exists(unit): sys.exit("unit not found: " + n)
    env, cwd, execs = dict(os.environ), "/", ""
    for line in open(unit):
        line = line.replace("%i", inst)
        k, _, v = line.strip().partition("=")
        if k == "EnvironmentFile":
            for l2 in open(v):
                a, _, b = l2.strip().partition("=")
                if a: env[a] = b
        elif k == "Environment": a, _, b = v.partition("="); env[a] = b
        elif k == "WorkingDirectory": cwd = v
        elif k == "ExecStart": execs = v
    env.update(MONITOR_DB=os.path.join(cwd, "monitor.db"))
    p = subprocess.Popen(execs.split(), cwd=cwd, env=env, stdout=open(os.path.join(W, n + ".out"), "a"), stderr=subprocess.STDOUT,
                         start_new_session=True)
    open(pidfile(n), "w").write(str(p.pid))
if cmd in ("daemon-reload", "enable") and "--now" not in sys.argv: sys.exit(0)
if cmd == "is-active":
    sys.exit(0 if all(os.path.exists(pidfile(n)) for n in names) else 3)
for n in names:
    n = n.replace(".service", "")
    if n == "nginx":
        conf = os.environ["STUB_NGINX_CONF"]
        if cmd in ("reload",): subprocess.call(["nginx", "-c", conf, "-s", "reload"])
        continue
    if cmd in ("restart", "start"): stop(n); start(n)
    elif cmd == "stop" or (cmd == "disable" and "--now" in sys.argv): stop(n)
'''

STUB_ACME = r'''#!/usr/bin/env python3
# acme.sh stand-in: --issue does a real HTTP-01 round trip through nginx, --install-cert writes a certificate
import os, subprocess, sys, urllib.request, json
a = sys.argv[1:]
log = os.path.join(os.environ["STUB_W"], "acme.log"); open(log, "a").write(" ".join(a) + "\n")
def arg(k): return a[a.index(k) + 1] if k in a else ""
if "--register-account" in a: sys.exit(0)
if "--issue" in a:
    if os.environ.get("ACME_FAIL") == "1": sys.exit(1)
    if arg("--keylength") == "ec-256" and "--force" not in a:      # as acme.sh 3.1.8 does: refused before any challenge
        print("ec-256 is deprecated, use --force to continue"); sys.exit(1)
    d, wr = arg("-d"), arg("-w")
    tok = "tok123"
    p = os.path.join(wr, ".well-known", "acme-challenge"); os.makedirs(p, exist_ok=True)
    open(os.path.join(p, tok), "w").write("challenge-ok")
    r = subprocess.run(["curl", "--noproxy", "*", "-fsS", "--resolve", "%s:80:127.0.0.1" % d, "http://%s/.well-known/acme-challenge/%s" % (d, tok)],
                       stdout=subprocess.PIPE, universal_newlines=True)
    os.remove(os.path.join(p, tok))
    sys.exit(0 if r.stdout == "challenge-ok" else 1)
if "--install-cert" in a:
    d, kf, cf, rc = arg("-d"), arg("--key-file"), arg("--fullchain-file"), arg("--reloadcmd")
    subprocess.check_call(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "90", "-subj", "/CN=LE-" + d,
                           "-addext", "subjectAltName=DNS:" + d, "-keyout", kf, "-out", cf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    open(os.path.join(os.environ["STUB_W"], "reloadcmd"), "w").write(rc)
    sys.exit(0)
sys.exit(2)
'''


def write(p, text, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(text)
    os.chmod(p, mode)


def nginx_main(path, include_dir, prefix):
    write(path, """worker_processes 1;
pid %s/nginx.pid;
error_log %s/error.log;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path %s/tmp_body; proxy_temp_path %s/tmp_proxy; fastcgi_temp_path %s/tmp_fcgi;
    uwsgi_temp_path %s/tmp_uwsgi; scgi_temp_path %s/tmp_scgi;
    include %s/*.conf;
}
""" % ((prefix,) * 7 + (include_dir,)))


def setup_env(name, bt=False):
    base = os.path.join(W, name)
    env = dict(os.environ, STUB_W=base, MON_ETC=base + "/etc/opspulse", SYSTEMD_DIR=base + "/systemd", NGINX_ETC=base + "/nginx",
               WEBROOT_BASE=base + "/www", SSH_DIR=base + "/ssh", ACME_HOME=base + "/acme", LOG_FILE=base + "/install.log",
               SKIP_PKG="1", SKIP_SYSTEMD_CHECK="1", BT_ROOT=base + "/bt", HOME=base + "/home",
               PATH=base + "/bin:" + os.environ["PATH"])
    os.makedirs(base + "/bin")
    os.makedirs(base + "/home")
    write(base + "/bin/systemctl", STUB_SYSTEMCTL, 0o755)
    write(base + "/acme/acme.sh", STUB_ACME, 0o755)
    for d in ("tmp_body", "tmp_proxy", "tmp_fcgi", "tmp_uwsgi", "tmp_scgi"):
        os.makedirs(base + "/run/" + d)
    if bt:
        nginx_main(base + "/bt/nginx/conf/nginx.conf", base + "/bt/panel/vhost/nginx", base + "/run")
        os.makedirs(base + "/bt/panel/vhost/nginx")
        write(base + "/bt/nginx/sbin/nginx", "#!/bin/sh\nexec /usr/sbin/nginx \"$@\"\n", 0o755)
        env["STUB_NGINX_CONF"] = base + "/bt/nginx/conf/nginx.conf"
    else:
        nginx_main(base + "/nginx/nginx.conf", base + "/nginx/conf.d", base + "/run")
        os.makedirs(base + "/nginx/conf.d")
        env["STUB_NGINX_CONF"] = base + "/nginx/nginx.conf"
        write(base + "/bin/nginx", "#!/bin/sh\nexec /usr/sbin/nginx -c %s \"$@\"\n" % env["STUB_NGINX_CONF"], 0o755)
    return base, env


def sh(env, *args, inp=None):
    r = subprocess.run(["bash", os.path.join(ROOT, "deploy", "install.sh")] + list(args), env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, universal_newlines=True, input=inp, timeout=300)
    return r.returncode, r.stdout


def start_nginx(env):
    subprocess.call(["/usr/sbin/nginx", "-c", env["STUB_NGINX_CONF"]])


def stop_all(base, env):
    for n in ("opspulse-webapp", "opspulse-collector", "opspulse-sg-webapp", "opspulse-sg-collector"):
        try:
            pid = int(open(os.path.join(base, "pid." + n)).read())
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except Exception:
            pass
    subprocess.call(["/usr/sbin/nginx", "-c", env["STUB_NGINX_CONF"], "-s", "stop"], stderr=subprocess.DEVNULL)
    time.sleep(1)


def get(url, port, data=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    host = url.split("/")[2]
    r = subprocess.run(["curl", "--noproxy", "*", "-sk", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "--resolve",
                        "%s:%d:127.0.0.1" % (host, port), url], stdout=subprocess.PIPE, universal_newlines=True)
    return r.stdout


def curl_body(url, port, *extra):
    host = url.split("/")[2]
    return subprocess.run(["curl", "--noproxy", "*", "-sk", "--resolve", "%s:%d:127.0.0.1" % (host, port)] + list(extra) + [url],
                          stdout=subprocess.PIPE, universal_newlines=True).stdout


def detection():
    base, env = setup_env("detect")
    cases = {"centos7": ('ID="centos"\nVERSION_ID="7"\nID_LIKE="rhel fedora"\nPRETTY_NAME="CentOS Linux 7 (Core)"\n', "rhel", "yum"),
             "rocky9": ('ID="rocky"\nVERSION_ID="9.3"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux 9.3"\n', "rhel", None),
             "ubuntu": ('ID=ubuntu\nVERSION_ID="24.04"\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04 LTS"\n', "debian", "apt-get"),
             "debian": ('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n', "debian", "apt-get"),
             "alinux": ('ID="alinux"\nVERSION_ID="3"\nID_LIKE="rhel fedora centos anolis"\nPRETTY_NAME="Alibaba Cloud Linux 3"\n', "rhel", None)}
    for name, (text, fam, pkg) in cases.items():
        write(base + "/os-" + name, text)
        e = dict(env, OS_RELEASE=base + "/os-" + name)
        rc, out = sh(e, "--domain", DOMAIN, "--dry-run", "--yes", "--port", "18999")
        okfam = "（%s，软件包管理：" % fam in out and (pkg is None or ("软件包管理：%s）" % pkg) in out)
        check("系统识别：%s → %s" % (name, fam), rc == 0 and okfam, out[-800:])
    write(base + "/os-x", 'ID=alpine\nVERSION_ID=3.19\nPRETTY_NAME="Alpine Linux"\n')
    rc, out = sh(dict(env, OS_RELEASE=base + "/os-x"), "--domain", DOMAIN, "--dry-run", "--yes")
    check("不支持的系统给出明确提示", rc != 0 and "暂不支持的系统" in out, out[-300:])
    rc, out = sh(env, "--domain", DOMAIN, "--dry-run", "--yes", "--port", "18999")
    created = [p for p in ("/etc/opspulse", "/systemd", "/nginx/conf.d/opspulse-%s.conf" % DOMAIN) if os.path.exists(base + p)]
    check("预览模式不改动任何文件，只列出步骤", rc == 0 and "预览模式" in out and "[dry-run]" in out and not created
          and not os.path.exists("/opt/opspulse/webapp.py"), (created, out[-500:]))
    rc, out = sh(env, "--domain", "bad_domain", "--yes", "--dry-run")
    check("域名格式校验", rc != 0 and "域名格式不正确" in out)


def nginx_flow():
    base, env = setup_env("ng")
    start_nginx(env)
    d = base + "/app"
    try:
        rc, out = sh(env, "--domain", DOMAIN, "--email", "ops@example.com", "--dir", d, "--port", "18901", "--yes")
        check("系统 Nginx：安装成功", rc == 0 and "安装完成" in out, out[-2500:])
        envf = open(base + "/etc/opspulse/monitor.env").read()
        note = open(base + "/etc/opspulse/initial-admin.txt").read()
        pw = [l.split("：", 1)[1] for l in note.splitlines() if l.startswith("密码：")][0]
        check("初始密码只写入 root 可读文件，屏幕不显示", len(pw) >= 16 and pw not in out
              and stat.S_IMODE(os.stat(base + "/etc/opspulse/initial-admin.txt").st_mode) == 0o600
              and stat.S_IMODE(os.stat(base + "/etc/opspulse/monitor.env").st_mode) == 0o600)
        check("账号建好后从服务环境中删除初始密码", "MONITOR_PASS" not in envf and "MONITOR_PORT=18901" in envf, envf)
        unit = open(base + "/systemd/opspulse-webapp.service").read()
        check("systemd 服务：目录、环境文件、Python", "WorkingDirectory=%s" % d in unit and "EnvironmentFile=%s/etc/opspulse/monitor.env" % base in unit
              and "/python3" in unit and "append:" not in unit, unit)
        check("生成监控专用 SSH 密钥", os.path.exists(base + "/ssh/opspulse_ed25519") and os.path.exists(base + "/ssh/opspulse_ed25519.pub"))
        check("数据库与签名密钥为 600", stat.S_IMODE(os.stat(d + "/monitor.db").st_mode) == 0o600
              and stat.S_IMODE(os.stat(d + "/secret.key").st_mode) == 0o600)
        acme = open(base + "/acme.log").read()
        check("Let's Encrypt：先开 HTTP，经 Nginx 完成验证，再安装证书", "--issue -d %s" % DOMAIN in acme and "--install-cert" in acme
              and "letsencrypt" in acme and "ops@example.com" in acme, acme)
        subj = subprocess.run(["openssl", "x509", "-noout", "-subject", "-in", base + "/etc/opspulse/ssl/" + DOMAIN + ".crt"],
                              stdout=subprocess.PIPE, universal_newlines=True).stdout
        check("网站使用签发的证书，没有退回自签名", "LE-" + DOMAIN in subj and "自签名" not in out, subj)
        conf = open(base + "/nginx/conf.d/opspulse-%s.conf" % DOMAIN).read()
        check("站点配置：HTTPS、HSTS、终端 WebSocket、真实 IP", "listen 443 ssl" in conf and "Strict-Transport-Security" in conf
              and "location /api/terminal/ws" in conf and "Upgrade $http_upgrade" in conf and "X-Real-IP $remote_addr" in conf
              and "proxy_pass http://127.0.0.1:18901" in conf, conf)
        r = ""
        for _ in range(10):
            r = get("http://%s/" % DOMAIN, 80)
            if r.startswith("301 "):
                break
            time.sleep(0.5)
        check("HTTP 自动跳转 HTTPS", r.startswith("301 https://%s/" % DOMAIN), r)
        v = curl_body("https://%s/api/version" % DOMAIN, 443)
        check("经 Nginx（HTTPS）访问平台", '"version"' in v, v)
        lg = curl_body("https://%s/api/login" % DOMAIN, 443, "-H", "Content-Type: application/json", "-H", "X-Requested-With: monitor",
                       "-H", "Origin: https://%s" % DOMAIN, "-d", json.dumps({"username": "admin", "password": pw}))
        check("初始密码可以登录（进入二次验证设置）", "error" not in lg.lower() or "mfa" in lg.lower(), lg[:300])
        check("证书续期后重载 Nginx 的命令已登记", "reload" in open(base + "/reloadcmd").read())
        # re-run: becomes an upgrade, data kept
        open(d + "/marker", "w").write("keep")
        users_before = subprocess.run(["sqlite3", d + "/monitor.db", "SELECT COUNT(*) FROM users"], stdout=subprocess.PIPE,
                                      universal_newlines=True).stdout.strip()
        rc, out = sh(env, "--domain", DOMAIN, "--dir", d, "--port", "18901", "--yes")
        check("重复安装自动改为升级：保留数据并备份代码", rc == 0 and "按升级处理" in out and os.path.exists(d + "/marker")
              and os.listdir(d + "/backups") and users_before == "1", out[-800:])
        # upgrade to newer code
        src = base + "/src"
        shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__", "*.db", "sectools"))
        mdbp = src + "/monitor_db.py"
        txt = open(mdbp).read()
        import re
        txt = re.sub(r'^VERSION = ".*"$', 'VERSION = "9.9.9"', txt, flags=re.M)
        open(mdbp, "w").write(txt)
        conf_mtime = os.path.getmtime(base + "/nginx/conf.d/opspulse-%s.conf" % DOMAIN)
        rc, out = sh(env, "--upgrade", "--source", src, "--yes")
        v = curl_body("https://%s/api/version" % DOMAIN, 443)
        check("升级：找到安装目录、换新代码、重启、不改 Nginx", rc == 0 and "9.9.9" in v and "回退" in out
              and os.path.getmtime(base + "/nginx/conf.d/opspulse-%s.conf" % DOMAIN) == conf_mtime, (v, out[-600:]))
        # 2.0: read workers
        rc, out = sh(env, "--upgrade", "--source", src, "--readers", "2", "--domain", DOMAIN, "--yes")
        conf = open(base + "/nginx/conf.d/opspulse-%s.conf" % DOMAIN).read()
        envf = open(base + "/etc/opspulse/monitor.env").read()
        check("读取进程：模板服务、两个实例、端口记入配置", rc == 0 and os.path.exists(base + "/systemd/opspulse-reader@.service")
              and "MONITOR_READERS=2" in envf and "Environment=MONITOR_ROLE=reader" in open(base + "/systemd/opspulse-reader@.service").read(),
              (rc, out[-900:]))
        check("读取进程：Nginx 把监控读取接口转给它们，其余仍到主进程", "upstream " in conf and "least_conn" in conf
              and "server 127.0.0.1:18902;" in conf and "server 127.0.0.1:18903;" in conf and "backup" in conf
              and "location ~ ^/api/(latest|history|trend|groups|twins|sites)" in conf, conf[:1500])
        time.sleep(2)
        r1 = curl_body("https://%s/api/latest" % DOMAIN, 443)
        v = curl_body("https://%s/api/version" % DOMAIN, 443)
        logs = "".join(open(os.path.join(base, f)).read() for f in os.listdir(base) if f.startswith("opspulse-reader@") and f.endswith(".out"))
        check("读取进程：经 Nginx 应答（未登录 401），版本接口仍由主进程应答", "unauthorized" in r1 and '"version"' in v
              and "read worker listening" in logs, (r1[:200], v[:100], logs[-300:]))
        rc, out = sh(env, "--upgrade", "--source", src, "--yes")
        check("读取进程：之后的升级沿用设置并一起重启", rc == 0 and "MONITOR_READERS=2" in open(base + "/etc/opspulse/monitor.env").read()
              and "opspulse-reader@18902" in open(base + "/systemctl.log").read(), out[-500:])
        # domain conflict
        write(base + "/nginx/conf.d/other.conf", "server { listen 80; server_name other.example %s; }\n" % DOMAIN)
        rc, out = sh(env, "--renew-cert", "--domain", DOMAIN, "--yes")
        check("其他站点已用同一域名时停止并说明", rc != 0 and "已使用域名" in out and "other.conf" in out, out[-400:])
        os.remove(base + "/nginx/conf.d/other.conf")
        rc, out = sh(env, "--renew-cert", "--domain", DOMAIN, "--yes")
        check("重新签发证书", rc == 0 and open(base + "/acme.log").read().count("--issue") >= 2, (rc, out[-900:], open(base + "/acme.log").read()))
        # uninstall keeps data, purge removes
        rc, out = sh(env, "--uninstall", "--domain", DOMAIN, "--yes")
        check("卸载：删除服务与站点，保留数据", rc == 0 and not os.path.exists(base + "/systemd/opspulse-webapp.service")
              and not os.path.exists(base + "/nginx/conf.d/opspulse-%s.conf" % DOMAIN) and os.path.exists(d + "/monitor.db"), out[-500:])
        rc, out = sh(env, "--uninstall", "--purge", "--dir", d, "--yes")
        check("--purge 删除程序与数据", rc == 0 and not os.path.exists(d) and not os.path.exists(base + "/etc/opspulse"), out[-300:])
    finally:
        stop_all(base, env)


def instance_flow():
    """v2.16.3: a second, independent copy (--instance sg) beside an existing one on the same server."""
    base, env = setup_env("inst")
    start_nginx(env)
    d1, d2, dom2 = base + "/app", base + "/app-sg", "monitor-sg.test.example"
    try:
        rc, out = sh(dict(env, MON_ETC=""), "--instance", "sg", "--domain", dom2, "--dry-run", "--yes")
        check("实例预览：默认目录、配置、服务名、端口、密钥都带实例名", rc == 0 and "/opt/opspulse-sg" in out and "/etc/opspulse-sg" in out
              and "opspulse-sg-webapp" in out and "本地端口：8900" in out and "opspulse-sg_ed25519" in out, out[-1500:])
        rc, out = sh(env, "--domain", DOMAIN, "--dir", d1, "--port", "18911", "--yes")
        check("实例：先装默认的一套", rc == 0 and "安装完成" in out, out[-1200:])
        unit1 = base + "/systemd/opspulse-webapp.service"
        m1, env1 = os.path.getmtime(unit1), open(base + "/etc/opspulse/monitor.env").read()
        e2 = dict(env, MON_ETC=base + "/etc/opspulse-sg")
        rc, out = sh(e2, "--instance", "sg", "--domain", dom2, "--dir", d2, "--yes")
        check("实例：第二套安装成功", rc == 0 and "安装完成" in out and "systemctl status opspulse-sg-webapp opspulse-sg-collector" in out, out[-1500:])
        envf = open(base + "/etc/opspulse-sg/monitor.env").read()
        check("实例：独立的服务、端口 8900、监控密钥与 known_hosts", os.path.exists(base + "/systemd/opspulse-sg-webapp.service")
              and os.path.exists(base + "/systemd/opspulse-sg-collector.service") and "MONITOR_PORT=8900" in envf
              and "opspulse-sg_ed25519" in envf and "opspulse-sg_known_hosts" in envf and os.path.exists(base + "/ssh/opspulse-sg_ed25519")
              and os.path.exists(base + "/ssh/opspulse-sg_known_hosts"), envf)
        check("实例：默认那套的服务和配置没有被改动", os.path.getmtime(unit1) == m1 and open(base + "/etc/opspulse/monitor.env").read() == env1)
        v1, v2 = curl_body("https://%s/api/version" % DOMAIN, 443), curl_body("https://%s/api/version" % dom2, 443)
        check("实例：两套各自通过自己的域名访问", '"version"' in v1 and '"version"' in v2, (v1, v2))
        src = base + "/src"
        shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__", "*.db", "sectools"))
        import re
        mdbp = src + "/monitor_db.py"
        txt = re.sub(r'^VERSION = ".*"$', 'VERSION = "8.8.8"', open(mdbp).read(), flags=re.M)
        open(mdbp, "w").write(txt)
        rc, out = sh(e2, "--upgrade", "--instance", "sg", "--dir", d2, "--source", src, "--yes")
        v1, v2 = curl_body("https://%s/api/version" % DOMAIN, 443), curl_body("https://%s/api/version" % dom2, 443)
        check("实例：只升级第二套", rc == 0 and "8.8.8" in v2 and "8.8.8" not in v1 and "opspulse-sg-webapp opspulse-sg-collector" in out, (v1, v2, out[-400:]))
        rc, out = sh(e2, "--uninstall", "--instance", "sg", "--domain", dom2, "--dir", d2, "--yes")
        v1 = curl_body("https://%s/api/version" % DOMAIN, 443)
        check("实例：卸载第二套不影响默认那套", rc == 0 and not os.path.exists(base + "/systemd/opspulse-sg-webapp.service")
              and os.path.exists(unit1) and '"version"' in v1, (out[-400:], v1))
    finally:
        stop_all(base, env)


def fallback_and_none():
    base, env = setup_env("fb")
    start_nginx(env)
    d = base + "/app"
    try:
        rc, out = sh(dict(env, ACME_FAIL="1"), "--domain", DOMAIN, "--dir", d, "--port", "18902", "--yes")
        crt = base + "/etc/opspulse/ssl/%s.crt" % DOMAIN
        subj = subprocess.run(["openssl", "x509", "-noout", "-subject", "-in", crt], stdout=subprocess.PIPE, universal_newlines=True).stdout
        v = curl_body("https://%s/api/version" % DOMAIN, 443)
        check("证书签发失败：先用自签名证书启用 HTTPS，并提示如何重试", rc == 0 and "自签名" in out and "--renew-cert" in out
              and "CN = %s" % DOMAIN in subj.replace("CN=", "CN = ") and '"version"' in v, (subj, out[-600:]))
        rc, out = sh(env, "--renew-cert", "--domain", DOMAIN, "--yes")
        subj = subprocess.run(["openssl", "x509", "-noout", "-subject", "-in", crt], stdout=subprocess.PIPE, universal_newlines=True).stdout
        check("之后 --renew-cert 换成正式证书", rc == 0 and "LE-" in subj, (rc, subj, out[-900:]))
        sh(env, "--uninstall", "--purge", "--dir", d, "--domain", DOMAIN, "--yes")
    finally:
        stop_all(base, env)
    base, env = setup_env("none")
    d = base + "/app"
    try:
        rc, out = sh(env, "--domain", DOMAIN, "--dir", d, "--port", "18903", "--web", "none", "--yes")
        check("--web none：只装服务，提示自行配置反向代理", rc == 0 and "反向代理到 http://127.0.0.1:18903" in out
              and not os.listdir(base + "/nginx/conf.d"), out[-500:])
        v = subprocess.run(["curl", "--noproxy", "*", "-s", "http://127.0.0.1:18903/api/version"], stdout=subprocess.PIPE, universal_newlines=True).stdout
        check("--web none：本地端口可访问", '"version"' in v, v)
    finally:
        stop_all(base, env)


def bt_flow():
    base, env = setup_env("bt", bt=True)
    start_nginx(env)
    d = base + "/wwwroot/" + DOMAIN
    try:
        rc, out = sh(env, "--domain", DOMAIN, "--dir", d, "--port", "18904", "--yes")
        site = base + "/bt/panel/vhost/nginx/%s.conf" % DOMAIN
        check("宝塔面板：识别宝塔 Nginx 并写入面板的站点目录", rc == 0 and "宝塔面板 Nginx" in out and os.path.exists(site), out[-1500:])
        conf = open(site).read() if os.path.exists(site) else ""
        check("宝塔：证书验证目录放在网站目录下", "%s/.acme-webroot" % d in conf, conf[:400])
        v = curl_body("https://%s/api/version" % DOMAIN, 443)
        check("宝塔：经宝塔 Nginx（HTTPS）访问平台", '"version"' in v, v)
        rc2 = open(base + "/reloadcmd").read()
        check("宝塔：续期后用宝塔 Nginx 重载", "/bt/nginx/sbin/nginx -s reload -c" in rc2, rc2)
        write(base + "/bt/panel/vhost/nginx/other.conf", "server { listen 80; server_name %s; }\n" % DOMAIN)
        rc, out = sh(env, "--renew-cert", "--domain", DOMAIN, "--yes")
        check("宝塔：面板里已有同名网站时提示先删除", rc != 0 and "宝塔面板请先在面板里删除同名网站" in out, out[-300:])
        os.remove(base + "/bt/panel/vhost/nginx/other.conf")
    finally:
        stop_all(base, env)


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    detection()
    nginx_flow()
    instance_flow()
    fallback_and_none()
    bt_flow()
    print("\n%d / %d passed   (work dir %s)" % (sum(RESULTS), len(RESULTS), W))
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
