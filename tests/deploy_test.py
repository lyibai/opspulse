#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests of the deployment scripts (deploy/*.sh) without touching a real installation:
syntax, --help, offline package contents/checksum, one-command parameter checks,
local checkout mode of get.sh (stubbed installer), and deploy/verify.sh against a
temporary SQLite database and a local stand-in HTTP server.
  python3 tests/deploy_test.py
"""
import hashlib
import http.server
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEPLOY = os.path.join(ROOT, "deploy")
PRODUCT = "OpsPulse"
SVC = "opspulse"
PKG_PREFIX = "opspulse-standard"


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


VERSION = ""
for _line in read(os.path.join(ROOT, "monitor_db.py")).splitlines():
    if _line.startswith('VERSION = "'):
        VERSION = _line.split('"')[1]
        break


def run(args, cwd=None, env=None, input_text=None, timeout=60):
    p = subprocess.run(args, cwd=cwd or ROOT, env=env, input=input_text, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class StandIn(http.server.BaseHTTPRequestHandler):
    version = VERSION

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            body = '{"ok": true, "version": "%s"}' % self.version
        elif path == "/api/version":
            body = '{"version": "%s"}' % self.version
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class DeployScriptsTest(unittest.TestCase):
    def test_syntax(self):
        for name in ("get.sh", "install.sh", "package.sh", "verify.sh"):
            path = os.path.join(DEPLOY, name)
            self.assertTrue(os.path.isfile(path), name)
            self.assertTrue(os.access(path, os.X_OK), "not executable: " + name)
            rc, out, err = run(["bash", "-n", path])
            self.assertEqual(rc, 0, name + ": " + err)

    def test_help(self):
        rc, out, err = run(["bash", os.path.join(DEPLOY, "get.sh"), "--help"])
        self.assertEqual(rc, 0, err)
        self.assertIn("一键部署", out)
        self.assertIn("--package", out)
        self.assertIn("--line", out)
        self.assertNotIn("set -Eeuo", out)
        self.assertNotIn("BRANCH=", out)
        # --help also works when the script is piped to bash, like the documented curl | bash usage
        rc, out, err = run(["bash", "-s", "--", "--help"], input_text=read(os.path.join(DEPLOY, "get.sh")))
        self.assertEqual(rc, 0, err)
        self.assertIn("--package", out)
        for script in ("install.sh", "verify.sh"):
            rc, out, err = run(["bash", os.path.join(DEPLOY, script), "--help"])
            self.assertEqual(rc, 0, script + ": " + err)
            self.assertIn("--help", out)
        rc, out, _ = run(["bash", os.path.join(DEPLOY, "install.sh"), "--help"])
        self.assertIn("verify.sh", out)
        self.assertIn("--db", out)

    def test_get_parameter_errors(self):
        rc, out, err = run(["bash", os.path.join(DEPLOY, "get.sh"), "--keep", "0"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--keep", err)
        rc, out, err = run(["bash", os.path.join(DEPLOY, "get.sh"), "--keep", "100"])
        self.assertNotEqual(rc, 0)
        rc, out, err = run(["bash", os.path.join(DEPLOY, "get.sh"), "--line", "nope"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--line", err)

    def test_commercial_directories(self):
        service = read(os.path.join(DEPLOY, "monitor-otlp-grpc.service"))
        self.assertIn("WorkingDirectory=/opt/opspulse", service)
        self.assertIn("EnvironmentFile=-/etc/opspulse/monitor.env", service)
        self.assertIn("ExecStart=/usr/bin/python3 /opt/opspulse/otlpgrpc.py", service)
        self.assertNotIn("/opt/server-monitor", service)
        self.assertNotIn("/etc/monitor", service)
        for name in ("upgrade.py", "dbstore.py", "ha.py", "cloudmon.py", "guide.py"):
            text = read(os.path.join(ROOT, name))
            self.assertNotIn("/etc/monitor/", text, name)
            self.assertNotIn('"/etc/monitor"', text, name)
        ha_join = read(os.path.join(ROOT, "tools", "ha_join.py"))
        self.assertIn("/etc/opspulse", ha_join)
        self.assertIn("opspulse-webapp", ha_join)
        self.assertNotIn("monitor-webapp", ha_join)
        self.assertNotIn('"/etc/monitor"', ha_join)
        guide = read(os.path.join(ROOT, "docs", "部署指南.md"))
        self.assertNotIn("/opt/monitor-sectools", guide)
        self.assertNotIn("/opt/server-monitor", guide.split("## 8.")[0])
        doc = read(os.path.join(ROOT, "docs", "架构与代码说明.md"))
        self.assertNotIn("/etc/monitor/", doc)
        self.assertNotIn("monitor-webapp", doc)
        self.assertNotIn("server-monitor-skill", doc)

    def test_install_summary_uses_runtime_db_config(self):
        text = read(os.path.join(DEPLOY, "install.sh"))
        self.assertIn("db.json", text)
        self.assertNotIn("配置见 $MON_ETC/db-target", text)
        self.assertIn("verify.sh", text)

    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, ".git")) and shutil.which("git"), "need a git checkout")
    def test_offline_package(self):
        tmp = tempfile.mkdtemp(prefix="pkg_")
        try:
            rc, out, err = run(["bash", os.path.join(DEPLOY, "package.sh"), "--out", tmp])
            self.assertEqual(rc, 0, err)
            name = "%s-%s.tar.gz" % (PKG_PREFIX, VERSION)
            pkg = os.path.join(tmp, name)
            self.assertTrue(os.path.isfile(pkg), out + err)
            self.assertTrue(os.path.isfile(pkg + ".sha256"))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "get.sh")))
            with open(pkg, "rb") as f:
                got = hashlib.sha256(f.read()).hexdigest()
            with open(pkg + ".sha256") as f:
                self.assertEqual(f.read().split()[0], got)
            self.assertEqual(read(os.path.join(tmp, "get.sh")), read(os.path.join(DEPLOY, "get.sh")))
            with tarfile.open(pkg, "r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
                self.assertIn(name[:-7] + "/monitor_db.py", members)
                self.assertIn(name[:-7] + "/deploy/install.sh", members)
                self.assertIn(name[:-7] + "/deploy/verify.sh", members)
                self.assertIn(name[:-7] + "/deploy/get.sh", members)
                for mname, m in members.items():
                    self.assertNotIn("/tests/", mname)
                    self.assertNotIn("/.git/", mname)
                self.assertTrue(members[name[:-7] + "/deploy/verify.sh"].mode & 0o111)
            rc, out, err = run(["bash", os.path.join(DEPLOY, "package.sh"), "--ref", "no-such-ref-xyz", "--out", tmp])
            self.assertNotEqual(rc, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_local_checkout_mode(self):
        if os.geteuid() != 0 or not shutil.which("systemctl") or shutil.disk_usage("/root").free < 600 * 1024 * 1024:
            self.skipTest("local checkout test needs root, systemctl and 500 MB under /root")
        tmp = tempfile.mkdtemp(prefix="local_")
        try:
            clone = os.path.join(tmp, "clone")
            os.makedirs(os.path.join(clone, ".git"))
            os.makedirs(os.path.join(clone, "deploy"))
            shutil.copy2(os.path.join(DEPLOY, "get.sh"), os.path.join(clone, "deploy", "get.sh"))
            with open(os.path.join(clone, "monitor_db.py"), "w") as f:
                f.write('VERSION = "9.9.9"\n')
            stub = os.path.join(clone, "deploy", "install.sh")
            with open(stub, "w") as f:
                f.write('#!/usr/bin/env bash\nprintf \'STUB %s\\n\' "$*"\n')
            rc, out, err = run(["bash", os.path.join(clone, "deploy", "get.sh"), "--domain", "monitor.test.example",
                                "--email", "a@b.example", "--dry-run"])
            self.assertEqual(rc, 0, out + err)
            self.assertIn("使用当前仓库克隆", out)
            self.assertIn("9.9.9", out)
            self.assertIn("STUB --domain monitor.test.example --email a@b.example --dry-run", out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _fake_install(self, tmp, version, extra=()):
        inst = os.path.join(tmp, "inst")
        os.makedirs(inst)
        open(os.path.join(inst, "webapp.py"), "w").close()
        with open(os.path.join(inst, "monitor_db.py"), "w") as f:
            f.write('VERSION = "%s"\n' % version)
        for name in extra:
            open(os.path.join(inst, name), "w").close()
        return inst

    def _installer_upgrade(self, inst):
        tmp = os.path.dirname(inst)
        osr = os.path.join(tmp, "os-release")
        with open(osr, "w") as f:
            f.write('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04"\n')
        env = dict(os.environ, REQUIRE_ROOT="0", SKIP_PKG="1", OS_RELEASE=osr, MON_ETC=os.path.join(tmp, "etc"),
                   SYSTEMD_DIR=os.path.join(tmp, "systemd"), LOG_FILE=os.path.join(tmp, "install.log"))
        return run(["bash", os.path.join(DEPLOY, "install.sh"), "--upgrade", "--dir", inst, "-y"], env=env)

    def test_upgrade_refuses_older_version(self):
        tmp = tempfile.mkdtemp(prefix="downgrade_")
        try:
            inst = self._fake_install(tmp, "99.0.0", ("apicache.py", "nodes.py") if os.path.isfile(os.path.join(ROOT, "nodes.py")) else
                                      (("apicache.py",) if os.path.isfile(os.path.join(ROOT, "apicache.py")) else ()))
            rc, out, err = self._installer_upgrade(inst)
            self.assertNotEqual(rc, 0, out + err)
            self.assertIn("比已安装的（99.0.0）旧", out + err)
            self.assertIn("--force", out + err)
            self.assertFalse(os.path.isdir(os.path.join(inst, "backups")), "must stop before any change")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_upgrade_refuses_lower_product_line(self):
        if os.path.isfile(os.path.join(ROOT, "nodes.py")):
            self.skipTest("the 5000 line is the highest product line")
        higher = ("apicache.py", "nodes.py") if os.path.isfile(os.path.join(ROOT, "apicache.py")) else ("apicache.py",)
        tmp = tempfile.mkdtemp(prefix="lineguard_")
        try:
            inst = self._fake_install(tmp, VERSION, higher)
            rc, out, err = self._installer_upgrade(inst)
            self.assertNotEqual(rc, 0, out + err)
            self.assertIn("低一级产品线", out + err)
            self.assertIn("--line", out + err)
            self.assertFalse(os.path.isdir(os.path.join(inst, "backups")), "must stop before any change")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_get_upgrade_keeps_installed_line(self):
        if os.geteuid() != 0 or not shutil.which("systemctl") or shutil.disk_usage("/root").free < 600 * 1024 * 1024:
            self.skipTest("needs root, systemctl and 500 MB under /root")
        for extra, branch in (((), "main"), (("apicache.py",), "scale-1000"), (("apicache.py", "nodes.py"), "scale-5000")):
            tmp = tempfile.mkdtemp(prefix="getline_")
            try:
                inst = self._fake_install(tmp, VERSION, extra)
                unitdir = os.path.join(tmp, "systemd")
                os.makedirs(unitdir)
                with open(os.path.join(unitdir, "opspulse-webapp.service"), "w") as f:
                    f.write("[Service]\nWorkingDirectory=%s\n" % inst)
                bindir = os.path.join(tmp, "bin")
                os.makedirs(bindir)
                log = os.path.join(tmp, "curl.log")
                with open(os.path.join(bindir, "curl"), "w") as f:      # stand-in: record the address, download fails
                    f.write('#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> %s\nexit 22\n' % log)
                os.chmod(os.path.join(bindir, "curl"), 0o755)
                script = os.path.join(tmp, "get.sh")                    # outside a git clone: download mode
                shutil.copy2(os.path.join(DEPLOY, "get.sh"), script)
                env = dict(os.environ, SYSTEMD_DIR=unitdir, PATH=bindir + os.pathsep + os.environ.get("PATH", ""))
                rc, out, err = run(["bash", script, "--upgrade", "-y"], env=env)
                self.assertNotEqual(rc, 0)
                self.assertIn("按", out)
                self.assertIn("/tar.gz/%s" % branch, read(log), out + err)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("curl") and shutil.which("python3"), "need root, curl, python3")
    def test_verify_script(self):
        tmp = tempfile.mkdtemp(prefix="verify_")
        srv = None
        try:
            code = os.path.join(tmp, "code")
            etc = os.path.join(tmp, "etc")
            os.makedirs(code)
            os.makedirs(etc)
            open(os.path.join(code, "webapp.py"), "w").close()
            with open(os.path.join(code, "monitor_db.py"), "w") as f:
                f.write('VERSION = "%s"\n' % VERSION)
            dbp = os.path.join(code, "monitor.db")
            c = sqlite3.connect(dbp)
            c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
            c.execute("CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT)")
            c.execute("CREATE TABLE sites (id INTEGER PRIMARY KEY, url TEXT)")
            c.execute("INSERT INTO users(name) VALUES ('admin')")
            c.commit()
            c.close()

            port = free_port()
            srv = http.server.HTTPServer(("127.0.0.1", port), StandIn)
            t = threading.Thread(target=srv.serve_forever)
            t.daemon = True
            t.start()
            verify = os.path.join(DEPLOY, "verify.sh")

            rc, out, err = run(["bash", verify, "--dir", code, "--etc", etc, "--port", str(port),
                                "--skip-services", "--skip-logs"])
            self.assertEqual(rc, 0, out + err)
            self.assertIn("[PASS] /healthz", out)
            self.assertIn("[PASS] /api/version", out)
            self.assertIn("integrity_check = ok", out)
            self.assertIn("users=1", out)
            self.assertIn("自检通过", out)

            # instance mode reads MONITOR_PORT from /etc/<name>-<instance>/monitor.env
            etc_sg = os.path.join(tmp, "etc-sg")
            os.makedirs(etc_sg)
            with open(os.path.join(etc_sg, "monitor.env"), "w") as f:
                f.write("MONITOR_PORT=%d\n" % port)
            rc, out, err = run(["bash", verify, "--instance", "sg", "--dir", code, "--etc", etc_sg,
                                "--skip-services", "--skip-logs"])
            self.assertEqual(rc, 0, out + err)
            self.assertIn("实例 sg", out)

            # version mismatch must fail
            with open(os.path.join(code, "monitor_db.py"), "w") as f:
                f.write('VERSION = "0.0.0"\n')
            rc, out, err = run(["bash", verify, "--dir", code, "--etc", etc, "--port", str(port),
                                "--skip-services", "--skip-logs"])
            self.assertEqual(rc, 1, out + err)
            self.assertIn("不一致", out)
            with open(os.path.join(code, "monitor_db.py"), "w") as f:
                f.write('VERSION = "%s"\n' % VERSION)

            # a damaged SQLite file must fail
            with open(dbp, "wb") as f:
                f.write(b"not a sqlite database")
            rc, out, err = run(["bash", verify, "--dir", code, "--etc", etc, "--port", str(port),
                                "--skip-services", "--skip-logs"])
            self.assertEqual(rc, 1, out + err)
            self.assertIn("SQLite", out)

            # external database config is detected and checked
            os.remove(dbp)
            shutil.copy2(os.path.join(ROOT, "dbstore.py"), os.path.join(code, "dbstore.py"))
            with open(os.path.join(etc, "db.json"), "w") as f:
                f.write('{"url": "postgres://u@127.0.0.1:1/x", "backend": "postgres"}\n')
            rc, out, err = run(["bash", verify, "--dir", code, "--etc", etc, "--port", str(port),
                                "--skip-services", "--skip-logs", "--skip-http"])
            self.assertEqual(rc, 1, out + err)
            self.assertIn("外部数据库", out)
        finally:
            if srv:
                srv.shutdown()
                srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
