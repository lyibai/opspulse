#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpsPulse warm standby (2.0) - a second server that can take over when the primary fails.

  On the PRIMARY (as the service opspulse-standby-sync, or once by hand):
      python3 tools/standby.py push --to root@standby.example.com [--every 300] [--once] [--identity KEY]
        every N seconds: a consistent online copy of the database (SQLite backup API, the console keeps running),
        compressed and streamed over SSH into /var/lib/opspulse-standby/ on the standby (written to a temporary file
        and renamed, so the standby never sees half a copy); with it the session signing key, the vault key (2.0.2:
        vault.key next to the database, needed to read the sealed secrets) and the monitor SSH key and known hosts, so
        the standby can collect, read its stored secrets and keep everybody signed in after it takes over.
        An installation that uses MONITOR_VAULT_KEY instead of the file needs the same value on the standby.

  On the STANDBY:
      python3 tools/standby.py status                 age and size of the latest copy
      python3 tools/standby.py promote [--dir /opt/opspulse] [--yes]
        checks the latest copy, stops the services of this installation, puts the copy (and keys) in place, keeps the
        previous database as monitor.db.before-promote-<time>, starts the services. Then point the domain (DNS) or the
        users to this server; collector nodes switch by themselves when their OPSPULSE_CENTRAL lists both servers.

Recovery point: the push interval (default 5 minutes) for data collected by the central server; collector nodes keep
results that were not confirmed, and results confirmed by the old primary after the last copy are lost.
The standby is a normal installation (deploy/get.sh) whose web console and collector are stopped until promotion.
Standard library only (Python 3.6+); uses the ssh client.
"""
import argparse
import gzip
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INBOX = os.environ.get("OPSPULSE_STANDBY_DIR") or "/var/lib/opspulse-standby"
ENV_FILE = os.environ.get("OPSPULSE_ENV_FILE") or "/etc/opspulse/monitor.env"     # monitor.env of this installation


def log(*a):
    print("[standby %s]" % time.strftime("%d/%m/%Y %H:%M:%S"), *a, flush=True)


def install_paths(d):
    """Database, signing key, monitor key and known hosts of the installation in folder d (from monitor.env when present)."""
    env = {}
    for f in (ENV_FILE,):
        try:
            for line in open(f):
                k, _, v = line.strip().partition("=")
                if k:
                    env[k] = v
        except OSError:
            pass
    db = os.environ.get("MONITOR_DB") or os.path.join(d, "monitor.db")
    return {"db": db,
            "secret": os.path.join(d, "secret.key"),
            "vault": os.path.join(os.path.dirname(os.path.abspath(db)), "vault.key"),     # 2.0.2: same place as vault.key_path()
            "key": env.get("MONITOR_KEY") or "/root/.ssh/opspulse_ed25519",
            "known_hosts": env.get("MONITOR_KNOWN_HOSTS") or "/root/.ssh/known_hosts"}


# ------------------------------------------------------------------ primary
def ssh_base(args):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15"]
    if args.identity:
        cmd += ["-i", args.identity]
    if args.port:
        cmd += ["-p", str(args.port)]
    return cmd + [args.to]


def send_file(args, local, name, mode="600"):
    remote = "%s/%s" % (INBOX, name)
    sh = "umask 077; mkdir -p %s && cat > %s.tmp && chmod %s %s.tmp && mv -f %s.tmp %s" % (INBOX, remote, mode, remote, remote, remote)
    with open(local, "rb") as f:
        p = subprocess.run(ssh_base(args) + [sh], stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
    if p.returncode != 0:
        raise RuntimeError("ssh %s: %s" % (args.to, p.stderr.decode("utf-8", "replace").strip()[-300:]))


def snapshot(db, out_gz):
    """Consistent copy of a live database, compressed. Returns (rows in snapshots, seconds)."""
    t0 = time.time()
    tmp = out_gz + ".db"
    src = sqlite3.connect(db, timeout=60)
    dst = sqlite3.connect(tmp)
    try:
        src.backup(dst)
        n = dst.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    finally:
        dst.close()
        src.close()
    with open(tmp, "rb") as f, gzip.open(out_gz, "wb", 6) as g:
        shutil.copyfileobj(f, g, 1 << 20)
    os.remove(tmp)
    return n, time.time() - t0


def push_once(args):
    p = install_paths(args.dir)
    work = tempfile.mkdtemp(prefix="opspulse-standby-")
    try:
        gz = os.path.join(work, "monitor.db.gz")
        rows, secs = snapshot(p["db"], gz)
        size = os.path.getsize(gz)
        stamp = os.path.join(work, "stamp")
        open(stamp, "w").write("%d %d %d\n" % (int(time.time()), rows, size))
        for local, name in ((p["secret"], "secret.key"), (p["vault"], "vault.key"), (p["key"], "monitor_key"), (p["key"] + ".pub", "monitor_key.pub"),
                            (p["known_hosts"], "known_hosts")):
            if os.path.exists(local):
                send_file(args, local, name)
        send_file(args, gz, "monitor.db.gz")
        send_file(args, stamp, "stamp", "644")               # last: marks a complete copy
        log("copy sent to %s: %d samples, %.1f MB compressed, %.1f s" % (args.to, rows, size / 1048576.0, secs))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def cmd_push(args):
    while True:
        try:
            push_once(args)
        except Exception as e:  # noqa: BLE001
            log("copy failed: %s" % e)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(max(60, args.every))


# ------------------------------------------------------------------ standby
def latest():
    try:
        ts, rows, size = open(os.path.join(INBOX, "stamp")).read().split()
        return int(ts), int(rows), int(size)
    except (OSError, ValueError):
        return None


def cmd_status(args):
    st = latest()
    if not st:
        print("no copy received yet in %s" % INBOX)
        return 1
    age = int(time.time()) - st[0]
    print("latest copy: %s (%d min ago), %d samples, %.1f MB compressed" % (
        time.strftime("%d/%m/%Y %H:%M", time.localtime(st[0])), age // 60, st[1], st[2] / 1048576.0))
    return 0 if age < 3 * 3600 else 2


def services(svc, readers):
    out = [svc + "-webapp", svc + "-collector"]
    return out + ["%s-reader@%d" % (svc, p) for p in readers]


def cmd_promote(args):
    st = latest()
    if not st:
        print("no copy received yet in %s - nothing to promote" % INBOX)
        return 1
    p = install_paths(args.dir)
    age = int(time.time()) - st[0]
    print("promote the copy from %s (%d min old) into %s" % (time.strftime("%d/%m/%Y %H:%M", time.localtime(st[0])), age // 60, args.dir))
    if not args.yes:
        if input("type PROMOTE to continue: ").strip() != "PROMOTE":
            print("cancelled")
            return 1
    tmp = p["db"] + ".promote-tmp"
    with gzip.open(os.path.join(INBOX, "monitor.db.gz"), "rb") as g, open(tmp, "wb") as f:
        shutil.copyfileobj(g, f, 1 << 20)
    try:
        c = sqlite3.connect(tmp)
        try:
            ok = c.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            c.close()
    except sqlite3.DatabaseError as e:
        ok = str(e)
    if ok != "ok":
        os.remove(tmp)
        print("the copy failed its integrity check (%s) - not promoted" % ok)
        return 1
    readers = []
    try:
        lines = open(ENV_FILE).read().splitlines()
        port = int([ln.split("=", 1)[1] for ln in lines if ln.startswith("MONITOR_PORT=")][0])
        n = int([ln.split("=", 1)[1] for ln in lines if ln.startswith("MONITOR_READERS=")][0])
        readers = [port + i for i in range(1, n + 1)]
    except (OSError, IndexError, ValueError):
        pass
    units = services(args.service, readers)
    if not args.no_systemctl:
        subprocess.call(["systemctl", "stop"] + units)
    stamp = time.strftime("%Y%m%d%H%M%S")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(p["db"] + suffix):
            os.replace(p["db"] + suffix, p["db"] + suffix + ".before-promote-" + stamp)
    os.replace(tmp, p["db"])
    os.chmod(p["db"], 0o600)
    for name, dest in (("secret.key", p["secret"]), ("vault.key", p["vault"]), ("monitor_key", p["key"]), ("monitor_key.pub", p["key"] + ".pub"),
                       ("known_hosts", p["known_hosts"])):
        src = os.path.join(INBOX, name)
        if os.path.exists(src):
            os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
            shutil.copy2(src, dest)
            os.chmod(dest, 0o644 if dest.endswith(".pub") else 0o600)
    if not args.no_systemctl:
        subprocess.call(["systemctl", "enable", "--now"] + units)
    print("promoted. Next: point the domain (DNS) or the users to this server; collector nodes that list this server in")
    print("OPSPULSE_CENTRAL switch by themselves. Keep the old primary stopped until it is rebuilt as the new standby.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="OpsPulse warm standby")
    sub = ap.add_subparsers(dest="cmd")
    pp = sub.add_parser("push", help="primary: send copies to the standby")
    pp.add_argument("--to", required=True, help="user@standby-host")
    pp.add_argument("--port", type=int, default=0)
    pp.add_argument("--identity", default="", help="SSH private key for the standby")
    pp.add_argument("--every", type=int, default=300, help="seconds between copies (minimum 60)")
    pp.add_argument("--once", action="store_true")
    pp.add_argument("--dir", default=ROOT, help="install folder of the primary")
    sub.add_parser("status", help="standby: age of the latest copy")
    pr = sub.add_parser("promote", help="standby: take over")
    pr.add_argument("--dir", default=ROOT, help="install folder of the standby")
    pr.add_argument("--service", default="opspulse", help="service name prefix (opspulse, opspulse-<instance>)")
    pr.add_argument("--yes", action="store_true")
    pr.add_argument("--no-systemctl", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.cmd == "push":
        return cmd_push(args)
    if args.cmd == "status":
        return cmd_status(args)
    if args.cmd == "promote":
        return cmd_promote(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
