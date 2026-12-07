#!/usr/bin/env python3
"""2.0 collector node installer (sandbox only): deploy/install-node.sh against a real central web app.

  * refuses a wrong token / missing central URL with a clear message, writes nothing
  * install: code copied (without webapp.py), node.env mode 600 with the token (never printed), SSH key generated,
    systemd unit, connection check through node.py --check
  * the installed node runs, reports to the central console (version, public key) and uploads its results
  * upgrade keeps the token and key; uninstall removes the service and keeps data; --purge removes everything

  python3 tests/node_install_test.py
"""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import Client, check, R  # noqa: E402
import v218_test  # noqa: E402

W = tempfile.mkdtemp(prefix="nodeinst_")
PORT = 8979
v218_test.PORT = PORT
CENV = {"MONITOR_DB": W + "/central.db", "MONITOR_PORT": str(PORT), "MONITOR_TMP": W, "MONITOR_SECRET": "n" * 40}
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)


def sh(args, env):
    r = subprocess.run(["bash", os.path.join(ROOT, "deploy", "install-node.sh")] + args, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=300)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def main():
    seed = r'''
import json, sys, time
sys.path.insert(0, %r)
import monitor_db as mdb, licensing
mdb.init_db()
c = mdb.connect(); now = int(time.time())
c.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)", (mdb.hash_password("Pass-admin-12345"), now))
mdb.set_meta(c, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
c.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,node) VALUES('n1','Node box','local','127.0.0.1',22,'root','',1,1,'',?,?,'','')", (now, now))
c.commit()
''' % ROOT
    subprocess.run([sys.executable, "-c", seed], env=dict(os.environ, **CENV), check=True, stdout=subprocess.DEVNULL)
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], env=dict(os.environ, **CENV),
                           stdout=open(W + "/web.log", "w"), stderr=subprocess.STDOUT)
    node_proc = None
    try:
        for _ in range(80):
            try:
                socket.create_connection(("127.0.0.1", PORT), 1).close()
                break
            except OSError:
                time.sleep(0.25)
        a = Client()
        a.login("admin", "Pass-admin-12345")
        code, r = a.req("POST", "/api/admin/nodes", {"id": "lab", "name": "Lab node"})
        tok = r["token"]
        # stub systemctl
        bin_dir = W + "/bin"
        os.makedirs(bin_dir)
        with open(bin_dir + "/systemctl", "w") as f:
            f.write("#!/bin/sh\necho \"$@\" >> %s/systemctl.log\nexit 0\n" % W)
        os.chmod(bin_dir + "/systemctl", 0o755)
        env = dict(os.environ, PATH=bin_dir + ":" + os.environ["PATH"], NODE_ETC=W + "/etc", NODE_STATE=W + "/state",
                   SYSTEMD_DIR=W + "/systemd", SSH_DIR=W + "/ssh", REQUIRE_ROOT="0")
        os.makedirs(W + "/systemd")
        central = "http://127.0.0.1:%d" % PORT
        rc, out = sh(["--central", central, "--token", "opn_wrong", "--dir", W + "/app"], env)
        check("wrong token: stops with a clear message", rc != 0 and "令牌无效" in out and "opn_wrong" not in out, out[-400:])
        rc, out = sh(["--token", tok], env)
        check("missing central URL: stops", rc != 0 and "--central" in out)
        rc, out = sh(["--central", central, "--token", tok, "--dir", W + "/app"], env)
        envf = W + "/etc/node.env"
        check("install succeeds and checks the connection", rc == 0 and "连接中心" in out and "1 object" not in out, out[-800:])
        check("token only in node.env (mode 600), never printed", tok not in out and tok in open(envf).read()
              and stat.S_IMODE(os.stat(envf).st_mode) == 0o600)
        check("code copied without the web console", os.path.exists(W + "/app/node.py") and not os.path.exists(W + "/app/webapp.py"))
        check("node SSH key generated", os.path.exists(W + "/ssh/opspulse-node_ed25519.pub"))
        unit = open(W + "/systemd/opspulse-node.service").read()
        check("systemd unit runs node.py with node.env", "node.py" in unit and "EnvironmentFile=%s" % envf in unit)
        # run the installed node like systemd would
        nenv = dict(os.environ)
        for line in open(envf):
            k, _, v = line.strip().partition("=")
            if k:
                nenv[k] = v
        a.req("POST", "/api/admin/nodes/lab/assign", {"servers": ["n1"]})
        import sqlite3
        cdb = sqlite3.connect(CENV["MONITOR_DB"])
        cdb.execute("UPDATE servers SET conn_type='ssh', host='127.0.0.1', port=1 WHERE id='n1'")   # unreachable on purpose
        cdb.execute("UPDATE servers SET node='lab' WHERE id='n1'")
        cdb.commit()
        node_proc = subprocess.Popen([sys.executable, W + "/app/node.py"], env=nenv, cwd=W + "/app",
                                     stdout=open(W + "/node.log", "w"), stderr=subprocess.STDOUT)
        seen = None
        for _ in range(90):
            time.sleep(1)
            row = cdb.execute("SELECT last_seen, version, pubkey FROM collector_nodes WHERE id='lab'").fetchone()
            snaps = cdb.execute("SELECT COUNT(*) FROM snapshots WHERE server_id='n1'").fetchone()[0]
            if row and row[0] and row[2] and snaps:
                seen = (row, snaps)
                break
        check("installed node reports in (version, public key) and uploads its results", seen is not None,
              open(W + "/node.log").read()[-800:])
        code, ln = a.req("GET", "/api/admin/nodes")
        n = ln["nodes"][0]
        check("console shows the node online with its object", n["online"] and n["objects"] == 1 and n["pubkey"].startswith("ssh-ed25519"))
        node_proc.terminate()
        node_proc.wait(5)
        node_proc = None
        key_before = open(W + "/ssh/opspulse-node_ed25519.pub").read()
        rc, out = sh(["--upgrade", "--dir", W + "/app"], env)
        check("upgrade keeps token and key", rc == 0 and tok in open(envf).read() and open(W + "/ssh/opspulse-node_ed25519.pub").read() == key_before,
              out[-500:])
        rc, out = sh(["--uninstall", "--dir", W + "/app"], env)
        check("uninstall removes the service, keeps data", rc == 0 and not os.path.exists(W + "/systemd/opspulse-node.service")
              and os.path.exists(envf))
        rc, out = sh(["--uninstall", "--purge", "--dir", W + "/app"], env)
        check("--purge removes program, configuration and spool", rc == 0 and not os.path.exists(envf) and not os.path.exists(W + "/app"))
    finally:
        if node_proc:
            node_proc.terminate()
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
