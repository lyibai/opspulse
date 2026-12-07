#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpsPulse collector node (2.0) - runs at a site or in a network segment and collects the objects the central console
assigned to it, with the same collector code as the central server, then uploads the results over HTTPS.

  * assignments: every minute GET /api/node/assignments (objects and device templates) into a small local database
  * collection:  the 1.7 scheduler (pool, no waiting for hung objects, back-off), rates computed locally
  * upload:      results go into a local spool first and are uploaded in batches (gzip) every few seconds; when the
                 central server cannot be reached they stay in the spool (default up to 7 days / 300,000 results) and
                 are uploaded in order once it can - nothing is lost during a link or central outage
  * failover:    OPSPULSE_CENTRAL may list several URLs (primary, standby); the first that answers is used
  * host keys:   SSH host keys of new objects are pinned on first contact (trust on first use, reported to the console
                 with their fingerprints); set OPSPULSE_NODE_TOFU=0 to require them in the known_hosts file beforehand

Configuration (environment, normally /etc/opspulse-node/node.env written by deploy/install-node.sh):
  OPSPULSE_CENTRAL       https://monitor.example.com[,https://standby.example.com]
  OPSPULSE_NODE_TOKEN    token shown once in the console (System → Collector nodes)
  OPSPULSE_NODE_DIR      state folder (default /var/lib/opspulse-node): node.db with the spool
  MONITOR_KEY / MONITOR_KNOWN_HOSTS   SSH key and known_hosts of this node
  OPSPULSE_CA            CA bundle for a private certificate authority (optional)
  OPSPULSE_SPOOL_DAYS / OPSPULSE_SPOOL_ROWS   spool limits (7 / 300000)

  python3 node.py            run (systemd service opspulse-node)
  python3 node.py --check    one assignment request: prints the node, number of objects and whether it worked
Standard library only, Python 3.6+.
"""
import gzip
import hashlib
import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("OPSPULSE_NODE_DIR") or "/var/lib/opspulse-node"
os.environ.setdefault("MONITOR_DB", os.path.join(STATE, "node.db"))
os.environ.setdefault("MONITOR_COLLECT_QUIET", "1")
sys.path.insert(0, HERE)

import monitor_db as mdb  # noqa: E402

CENTRAL = [u.strip().rstrip("/") for u in (os.environ.get("OPSPULSE_CENTRAL") or "").split(",") if u.strip()]
TOKEN = os.environ.get("OPSPULSE_NODE_TOKEN") or ""
TOFU = os.environ.get("OPSPULSE_NODE_TOFU", "1") != "0"
SPOOL_DAYS = int(os.environ.get("OPSPULSE_SPOOL_DAYS") or 7)
SPOOL_ROWS = int(os.environ.get("OPSPULSE_SPOOL_ROWS") or 300000)
SYNC_EVERY = 60
UPLOAD_EVERY = 5
BATCH = 2000
HEARTBEAT = 30
TIMEOUT = 60


def log(*a):
    print("[node %s]" % time.strftime("%H:%M:%S"), *a, flush=True)


# ------------------------------------------------------------------ local database
def init_local():
    os.makedirs(STATE, exist_ok=True)
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS node_spool (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, sid TEXT NOT NULL, ok INTEGER NOT NULL,
            data TEXT, error TEXT)""")
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ talking to the central server
_ctx = None


def ssl_context():
    global _ctx
    if _ctx is None:
        _ctx = ssl.create_default_context(cafile=os.environ.get("OPSPULSE_CA") or None)
    return _ctx


class Central(object):
    def __init__(self, urls, token):
        self.urls, self.token, self.good = urls, token, 0

    def call(self, method, path, body=None):
        """Try the last working URL first, then the others. Returns parsed JSON; raises the last error."""
        last = None
        order = list(range(len(self.urls)))
        order = order[self.good:] + order[:self.good]
        data = None
        headers = {"Authorization": "Bearer " + self.token, "X-Requested-With": "monitor", "User-Agent": "opspulse-node"}
        if body is not None:
            data = gzip.compress(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 5)
            headers.update({"Content-Type": "application/json", "Content-Encoding": "gzip"})
        for i in order:
            url = self.urls[i] + path
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                ctx = ssl_context() if url.startswith("https:") else None
                with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
                    raw = r.read()
                    if r.headers.get("Content-Encoding") == "gzip":
                        raw = gzip.decompress(raw)
                self.good = i
                return json.loads(raw.decode("utf-8") or "{}")
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):                 # a wrong token is not fixed by trying the standby
                    raise
                last = e
            except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
                last = e
        raise last or OSError("no central URL configured")


# ------------------------------------------------------------------ assignments
def sync(central):
    a = central.call("GET", "/api/node/assignments")
    conn = mdb.connect()
    try:
        keep = set()
        for s in a.get("servers") or []:
            sn = s.get("snmp") or ""
            if sn:
                try:
                    d = json.loads(sn)
                    d.pop("probe", None)               # the node polls its devices itself
                    sn = json.dumps(d, ensure_ascii=False)
                except ValueError:
                    pass
            keep.add(s["id"])
            conn.execute("DELETE FROM servers WHERE id=?", (s["id"],))
            conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,"
                         "notify,snmp,group_id,watch) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (s["id"], s["name"], s["conn_type"], s["host"], s["port"], s["user"], s["jump"] or "",
                          s["enabled"], s.get("sort") or 100, s.get("note") or "", s.get("created_at"), s.get("updated_at"),
                          s.get("notify", 1), sn, None, s.get("watch") or "{}"))
        for (sid,) in conn.execute("SELECT id FROM servers").fetchall():
            if sid not in keep:
                conn.execute("DELETE FROM servers WHERE id=?", (sid,))
        for t in a.get("templates") or []:
            conn.execute("DELETE FROM templates WHERE id=?", (t["id"],))
            conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                         (t["id"], t["name"], t.get("descr") or "", t.get("items") or "[]", t.get("builtin") or 0,
                          t.get("created_by"), t.get("created_at"), t.get("updated_at")))
        conn.commit()
    finally:
        conn.close()
    return a


# ------------------------------------------------------------------ SSH host keys (trust on first use)
def _fingerprint(line):
    try:
        blob = base64.b64decode(line.split()[2])
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception:
        return ""


def pin_host_keys():
    """Pin the host key of SSH objects that are not in known_hosts yet. Returns {sid: fingerprint} of all SSH objects."""
    kh = mdb.KNOWN_HOSTS
    try:
        known = open(kh).read()
    except OSError:
        known = ""
    conn = mdb.connect()
    try:
        rows = [dict(r) for r in conn.execute("SELECT id, host, port, conn_type FROM servers WHERE conn_type IN ('ssh','windows')")]
    finally:
        conn.close()
    out = {}
    for r in rows:
        tag = r["host"] if int(r["port"] or 22) == 22 else "[%s]:%d" % (r["host"], int(r["port"]))
        lines = [ln for ln in known.splitlines() if ln.split(" ", 1)[0].split(",")[0] == tag]
        if not lines and TOFU:
            try:
                p = subprocess.run(["ssh-keyscan", "-T", "8", "-p", str(int(r["port"] or 22)), "-t", "ed25519,ecdsa,rsa", r["host"]],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
                got = [ln for ln in p.stdout.decode("utf-8", "replace").splitlines() if ln and not ln.startswith("#")]
            except (OSError, subprocess.SubprocessError):
                got = []
            if got:
                os.makedirs(os.path.dirname(kh) or ".", exist_ok=True)
                with open(kh, "a") as f:
                    f.write("\n".join(got) + "\n")
                os.chmod(kh, 0o600)
                known += "\n".join(got) + "\n"
                lines = got
                log("pinned host key of %s (%s)" % (r["id"], _fingerprint(got[0])))
        if lines:
            out[r["id"]] = _fingerprint(lines[0])
    return out


# ------------------------------------------------------------------ collection into the spool
def install_collector():
    import collector
    import licensing
    licensing.allowed = lambda servers, conn=None: servers      # the central server applies the licence
    collector.licensing = licensing
    local_write = collector.write_results

    def write_and_spool(results):
        if not results:
            return
        local_write(results)                                      # local snapshots: rates from the previous sample
        conn = mdb.connect()
        try:
            conn.executemany("INSERT INTO node_spool(ts, sid, ok, data, error) VALUES(?,?,?,?,?)",
                             [(ts, s["id"], 1 if ok else 0,
                               json.dumps(data, ensure_ascii=False, separators=(",", ":")) if data else None, err)
                              for s, ts, (ok, data, err) in results])
            conn.commit()
        finally:
            conn.close()
    collector.write_results = write_and_spool
    return collector


def trim(conn, now):
    conn.execute("DELETE FROM snapshots WHERE ts < ?", (now - 3 * 3600,))
    conn.execute("DELETE FROM node_spool WHERE ts < ?", (now - SPOOL_DAYS * 86400,))
    n = conn.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
    if n > SPOOL_ROWS:
        conn.execute("DELETE FROM node_spool WHERE id IN (SELECT id FROM node_spool ORDER BY id LIMIT ?)", (n - SPOOL_ROWS,))
        log("spool full: dropped the oldest %d results" % (n - SPOOL_ROWS))
    conn.commit()


def pubkey():
    try:
        return open(mdb.KEY_PATH + ".pub").read().strip()
    except OSError:
        return ""


# ------------------------------------------------------------------ upload
class Uploader(threading.Thread):
    def __init__(self, central):
        threading.Thread.__init__(self, daemon=True)
        self.central, self.hostkeys, self.sent_keys = central, {}, None
        self.stop, self.last_beat, self.down_since = threading.Event(), 0, 0

    def once(self):
        conn = mdb.connect()
        try:
            rows = conn.execute("SELECT id, ts, sid, ok, data, error FROM node_spool ORDER BY id LIMIT ?", (BATCH,)).fetchall()
            backlog = conn.execute("SELECT COUNT(*) FROM node_spool").fetchone()[0]
        finally:
            conn.close()
        now = time.time()
        if not rows and now - self.last_beat < HEARTBEAT:
            return 0
        body = {"version": mdb.VERSION, "backlog": backlog, "pubkey": pubkey(),
                "results": [{"sid": r["sid"], "ts": r["ts"], "ok": r["ok"], "data": json.loads(r["data"]) if r["data"] else None,
                             "error": r["error"]} for r in rows]}
        if self.hostkeys != self.sent_keys:
            body["hostkeys"] = self.hostkeys
        res = self.central.call("POST", "/api/node/results", body)
        self.sent_keys = dict(self.hostkeys)
        self.last_beat = now
        if rows:
            conn = mdb.connect()
            try:
                conn.execute("DELETE FROM node_spool WHERE id <= ?", (rows[-1]["id"],))
                conn.commit()
            finally:
                conn.close()
        if res.get("rejected"):
            log("central rejected %d result(s) (objects no longer assigned to this node)" % res["rejected"])
        return len(rows)

    def run(self):
        while not self.stop.is_set():
            try:
                n = self.once()
                if self.down_since:
                    log("central reachable again after %ds" % (time.time() - self.down_since))
                    self.down_since = 0
                if n == BATCH:
                    continue                                 # catching up after an outage
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    log("central refused the token (HTTP %d) - renew it in the console" % e.code)
                elif not self.down_since:
                    log("upload failed: HTTP %d" % e.code)
                    self.down_since = time.time()
            except Exception as e:  # noqa: BLE001
                if not self.down_since:
                    log("central unreachable (%s): keeping results in the spool" % type(e).__name__)
                    self.down_since = time.time()
            self.stop.wait(UPLOAD_EVERY)


# ------------------------------------------------------------------ main
def check():
    central = Central(CENTRAL, TOKEN)
    try:
        a = central.call("GET", "/api/node/assignments")
    except Exception as e:  # noqa: BLE001
        print("FAILED: %s" % e)
        return 1
    print("OK: node %s, %d object(s), central %s" % (a.get("node"), len(a.get("servers") or []), central.urls[central.good]))
    return 0


def main(argv):
    if not CENTRAL or not TOKEN:
        print("OPSPULSE_CENTRAL and OPSPULSE_NODE_TOKEN must be set", file=sys.stderr)
        return 2
    if "--check" in argv:
        return check()
    init_local()
    central = Central(CENTRAL, TOKEN)
    collector = install_collector()
    up = Uploader(central)
    interval, last_sync, last_round, last_flush, last_trim, open_round = 300, 0, 0, 0, 0, False
    log("OpsPulse collector node %s, central %s" % (mdb.VERSION, ", ".join(CENTRAL)))
    up.start()
    while True:
        now = time.time()
        if now - last_sync >= SYNC_EVERY:
            last_sync = now
            try:
                a = sync(central)
                interval = int(a.get("interval") or 300)
                up.hostkeys = pin_host_keys()
            except urllib.error.HTTPError as e:
                log("assignments: HTTP %d" % e.code)
            except Exception as e:  # noqa: BLE001
                log("assignments unavailable (%s): collecting the last known objects" % type(e).__name__)
        if now - last_round >= interval:
            last_round = now
            try:
                n, skipped = collector.SCHED.start_round(forced=collector.SCHED.round_no == 0)
                open_round = True
                log("round %d: %d object(s), %d still running, pool %d" % (collector.SCHED.round_no, n, skipped, collector.SCHED.size))
            except Exception as e:  # noqa: BLE001
                log("collect error: %s" % e)
        if now - last_flush >= 2:
            last_flush = now
            try:
                collector.SCHED.flush()
            except Exception as e:  # noqa: BLE001
                log("write error: %s" % e)
        if open_round and collector.SCHED.round_finished():
            open_round = False
        if now - last_trim >= 600:
            last_trim = now
            conn = mdb.connect()
            try:
                trim(conn, int(now))
            finally:
                conn.close()
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
