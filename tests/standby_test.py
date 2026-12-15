#!/usr/bin/env python3
"""2.0 warm standby (sandbox only): tools/standby.py push / status / promote with a stand-in ssh that runs the remote
command locally.

  * push: consistent copy of a live database (writes continue during the copy), compressed, written atomically with
    the signing key, monitor key and known hosts; stamp written last
  * status: age, rows and size; promote: refuses without a copy, checks integrity, keeps the previous database,
    puts the keys in place with mode 600, the promoted database has the primary's data

  python3 tests/standby_test.py
"""
import gzip
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import check, R  # noqa: E402

W = tempfile.mkdtemp(prefix="standby_")


def run(args, env):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "standby.py")] + args, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=600)
    return r.returncode, r.stdout.decode("utf-8", "replace")


def main():
    prim, stby, inbox = W + "/primary", W + "/standby", W + "/inbox"
    for d in (prim, stby, W + "/bin", W + "/pkeys", W + "/skeys"):
        os.makedirs(d)
    with open(W + "/bin/ssh", "w") as f:          # stand-in: run the remote command here
        f.write('#!/bin/sh\nfor last; do :; done\nexec sh -c "$last"\n')
    os.chmod(W + "/bin/ssh", 0o755)
    db = prim + "/monitor.db"
    c = sqlite3.connect(db)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE snapshots(id INTEGER PRIMARY KEY, ts INTEGER, server_id TEXT, ok INTEGER, data TEXT, error TEXT, m TEXT)")
    c.executemany("INSERT INTO snapshots(ts, server_id, ok, data) VALUES(?,?,?,?)", [(i, "s%d" % (i % 50), 1, "x" * 300) for i in range(20000)])
    c.commit()
    open(prim + "/secret.key", "w").write("primary-secret")
    open(prim + "/vault.key", "w").write("ab" * 32)                     # 2.0.2: vault master key next to the database
    open(W + "/pkeys/k", "w").write("PRIVATE")
    open(W + "/pkeys/k.pub", "w").write("ssh-ed25519 AAA")
    open(W + "/pkeys/kh", "w").write("host ssh-ed25519 BBB\n")
    open(W + "/primary.env", "w").write("MONITOR_KEY=%s/pkeys/k\nMONITOR_KNOWN_HOSTS=%s/pkeys/kh\n" % (W, W))
    open(W + "/standby.env", "w").write("MONITOR_KEY=%s/skeys/k\nMONITOR_KNOWN_HOSTS=%s/skeys/kh\nMONITOR_PORT=18950\n" % (W, W))
    base = dict(os.environ, PATH=W + "/bin:" + os.environ["PATH"], OPSPULSE_STANDBY_DIR=inbox)
    pe = dict(base, OPSPULSE_ENV_FILE=W + "/primary.env", MONITOR_DB=db)
    se = dict(base, OPSPULSE_ENV_FILE=W + "/standby.env", MONITOR_DB=stby + "/monitor.db")
    rc, out = run(["status"], se)
    check("status without a copy says so", rc == 1 and "no copy" in out)
    rc, out = run(["promote", "--dir", stby, "--yes", "--no-systemctl"], se)
    check("promote without a copy refuses", rc == 1 and "nothing to promote" in out)
    # writes continue during the copy
    stop = threading.Event()

    def writer():
        cw = sqlite3.connect(db, timeout=30)
        i = 0
        while not stop.is_set():
            cw.execute("INSERT INTO snapshots(ts, server_id, ok, data) VALUES(?, 'live', 1, 'y')", (100000 + i,))
            cw.commit()
            i += 1
            time.sleep(0.005)
        cw.close()
    t = threading.Thread(target=writer)
    t.start()
    rc, out = run(["push", "--to", "root@standby", "--once", "--dir", prim], pe)
    stop.set()
    t.join()
    check("push: copy sent while the primary keeps writing", rc == 0 and "copy sent" in out, out[-500:])
    names = sorted(os.listdir(inbox))
    check("push: database, keys and stamp written (no temporary files left)",
          names == ["known_hosts", "monitor.db.gz", "monitor_key", "monitor_key.pub", "secret.key", "stamp", "vault.key"], names)
    check("push: secrets mode 600 on the standby", stat.S_IMODE(os.stat(inbox + "/monitor_key").st_mode) == 0o600
          and stat.S_IMODE(os.stat(inbox + "/secret.key").st_mode) == 0o600
          and stat.S_IMODE(os.stat(inbox + "/vault.key").st_mode) == 0o600)
    with gzip.open(inbox + "/monitor.db.gz") as g:
        head = g.read(16)
    check("push: compressed SQLite copy", head.startswith(b"SQLite format 3"))
    rc, out = run(["status"], se)
    check("status: age, rows and size", rc == 0 and "samples" in out and "min ago" in out, out)
    open(stby + "/monitor.db", "w").write("old standby database")
    rc, out = run(["promote", "--dir", stby, "--yes", "--no-systemctl"], se)
    check("promote succeeds", rc == 0 and "promoted" in out, out[-500:])
    cs = sqlite3.connect(stby + "/monitor.db")
    n = cs.execute("SELECT COUNT(*) FROM snapshots WHERE server_id<>'live'").fetchone()[0]
    cs.close()
    check("promoted database holds the primary's data", n == 20000, n)
    kept = [f for f in os.listdir(stby) if f.startswith("monitor.db.before-promote-")]
    check("previous standby database kept", len(kept) == 1)
    check("keys in place on the standby (600)", open(W + "/skeys/k").read() == "PRIVATE"
          and stat.S_IMODE(os.stat(W + "/skeys/k").st_mode) == 0o600 and open(stby + "/secret.key").read() == "primary-secret")
    check("vault key in place next to the promoted database (600)", open(stby + "/vault.key").read() == "ab" * 32
          and stat.S_IMODE(os.stat(stby + "/vault.key").st_mode) == 0o600)
    # a damaged copy is refused
    with gzip.open(inbox + "/monitor.db.gz", "wb") as g:
        g.write(b"SQLite format 3\x00" + b"\x00" * 200)
    rc, out = run(["promote", "--dir", stby, "--yes", "--no-systemctl"], se)
    check("damaged copy refused", rc != 0, out[-300:])
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
