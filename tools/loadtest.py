#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpsPulse load test: how many monitored objects one installation can carry.

Builds a throw-away installation (its own database in a temporary folder; nothing on this machine or any monitored
server is touched), fills it with N simulated objects and H hours of history, then measures:

  1. collection cycles  - every object is "collected" by a simulator that stands in for SSH / SNMP / Windows
                          (realistic latency per kind, a share of slow and timed-out objects, realistic payloads);
                          the real collector code writes the results, computes rates and runs the alert engine;
  2. summaries          - building the hourly / daily summaries for the history;
  3. web console        - the web app runs as its own process; U simulated users call the APIs the console uses
                          (overview, history, trends, groups, digital twin) for D seconds; latency p50 / p95 / max;
  4. database size.

Latencies can be time-compressed (--time-scale 0.1 = ten times faster); the report projects real-world times.
Standard library only (Python 3.6+).

  python3 tools/loadtest.py --servers 1000 --hours 24 --cycles 2 --users 10 --duration 30 --out report.md
"""
import argparse
import copy
import json
import math
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PAYLOADS = os.path.join(HERE, "loadtest_payloads.json")
ADMIN_PW = "LoadTest-Pass-12345"

# share of each kind (similar to a mixed enterprise estate) and median collection time in seconds
MIX = [("ssh", 0.50, 1.6), ("windows", 0.15, 2.8), ("snmp", 0.15, 0.6), ("device", 0.20, 0.5)]


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="OpsPulse load test (simulated objects, throw-away database)")
    p.add_argument("--servers", type=int, default=200, help="number of simulated objects")
    p.add_argument("--hours", type=int, default=24, help="hours of history to pre-fill (5-minute samples)")
    p.add_argument("--cycles", type=int, default=2, help="collection cycles to run and time")
    p.add_argument("--users", type=int, default=5, help="concurrent console users")
    p.add_argument("--duration", type=int, default=20, help="seconds of web load")
    p.add_argument("--slow", type=float, default=0.03, help="share of slow objects (10x median)")
    p.add_argument("--timeouts", type=float, default=0.01, help="share of objects that time out")
    p.add_argument("--timeout-secs", type=float, default=120.0, help="collection timeout per object (real seconds)")
    p.add_argument("--time-scale", type=float, default=0.1, help="multiply simulated latencies (0.1 = 10x faster)")
    p.add_argument("--payload-kb", type=float, default=3.0, help="target size of a Linux snapshot in KB")
    p.add_argument("--groups", type=int, default=10, help="number of groups")
    p.add_argument("--keep", action="store_true", help="keep the temporary folder")
    p.add_argument("--out", default="", help="write a Markdown report here")
    p.add_argument("--json", default="", help="write the raw results as JSON here")
    p.add_argument("--port", type=int, default=0, help="port for the web app (default: a free one)")
    p.add_argument("--nodes", type=int, default=0, help="2.0+: objects split over N simulated collector nodes that upload "
                   "through the node API during the web load (instead of the central collector writing)")
    p.add_argument("--readers", type=int, default=0, help="extra read-worker processes (2.0+), routed like Nginx does")
    p.add_argument("--bg-every", type=float, default=60.0,
                   help="during the web load start a collection round every N seconds (real interval 300; default 60 = 5x)")
    return p.parse_args(argv)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def pct(values, q):
    if not values:
        return 0.0
    v = sorted(values)
    k = max(0, min(len(v) - 1, int(math.ceil(q / 100.0 * len(v))) - 1))
    return v[k]


# ---------------------------------------------------------------- simulated estate
class Estate(object):
    def __init__(self, args):
        self.args = args
        self.tpl = json.load(open(PAYLOADS, encoding="utf-8"))
        self.devices = sorted(k for k in self.tpl if k.startswith("device:"))
        self.rng = random.Random(42)
        self.objects = []

    def make_objects(self):
        n, rng = self.args.servers, self.rng
        kinds = []
        for kind, share, _ in MIX:
            kinds += [kind] * int(round(n * share))
        while len(kinds) < n:
            kinds.append("ssh")
        kinds = kinds[:n]
        rng.shuffle(kinds)
        slow_n, to_n = int(n * self.args.slow), int(n * self.args.timeouts)
        flags = ["timeout"] * to_n + ["slow"] * slow_n + [""] * (n - to_n - slow_n)
        rng.shuffle(flags)
        for i, kind in enumerate(kinds):
            key = kind if kind != "device" else self.devices[i % len(self.devices)]
            self.objects.append({"id": "lt%05d" % i, "name": "%s-%05d" % (kind.upper(), i), "kind": kind, "tpl": key,
                                 "group": i % self.args.groups, "flag": flags[i],
                                 "median": dict((k, m) for k, _, m in MIX)[kind]})

    def _base(self, key):
        """Template snapshot of one kind, padded once to the target size (kept as JSON text)."""
        cache = self.__dict__.setdefault("_bases", {})
        if key not in cache:
            d = copy.deepcopy(self.tpl[key]["data"])
            if not key.startswith("device:") and key == "ssh":
                target = int(self.args.payload_kb * 1024)
                svc = list(d.get("services") or [])
                i = 0
                while len(json.dumps(d, separators=(",", ":"))) < target and i < 400:
                    svc.append({"name": "app-%03d.service" % i, "state": "active"} if not svc or isinstance(svc[0], dict)
                               else "app-%03d.service" % i)
                    d["services"] = svc
                    i += 1
            cache[key] = json.dumps(d, separators=(",", ":"))
        return cache[key]

    def payload(self, obj, ts):
        """A snapshot like the real collector produces, with values that move over time."""
        d = json.loads(self._base(obj["tpl"]))
        h = (hash(obj["id"]) % 1000) / 1000.0
        wave = 0.5 + 0.5 * math.sin(ts / 3600.0 / 4 + h * 6.28)
        for k in ("cpu_pct", "mem_pct", "disk_pct"):
            if k in d:
                d[k] = round(min(99.0, 5 + 70 * wave * (0.6 + 0.4 * h) + (10 if k == "disk_pct" else 0)), 1)
        for k in ("net_rx_bytes", "net_tx_bytes"):
            if k in d:
                d[k] = int(ts * (1000 + 4000 * h))
        if "load1" in d:
            d["load1"] = round(4 * wave, 2)
        if obj["kind"] == "ssh":
            d["hostname"] = obj["name"].lower()
        return d


# ---------------------------------------------------------------- installation
def setup_env(work, port):
    db = os.path.join(work, "monitor.db")
    os.environ.update({"MONITOR_DB": db, "MONITOR_TMP": work, "MONITOR_PORT": str(port), "MONITOR_PASS": ADMIN_PW,
                       "MONITOR_SECRET": "loadtest-" + str(os.getpid()) * 4, "MONITOR_BIND": "127.0.0.1"})
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "MONITOR_DEMO"):
        os.environ.pop(k, None)
    sys.path.insert(0, ROOT)
    return db


def seed(estate, log):
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    # a console account without the first-sign-in MFA enrolment (throw-away database only)
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                 "VALUES('admin',?,'admin',1,1,'load test',?,1)", (mdb.hash_password(ADMIN_PW), now))
    mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
    for g in range(estate.args.groups):
        conn.execute("INSERT INTO groups(name, parent_id, sort, note, created_at) VALUES(?,?,?,?,?)",
                     ("Site %02d" % (g + 1), None, g, "", now))
    gids = [r[0] for r in conn.execute("SELECT id FROM groups ORDER BY id")]
    for i, o in enumerate(estate.objects):
        tpl = estate.tpl[o["tpl"]]
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,"
                     "snmp,group_id) VALUES(?,?,?,?,?,?,?,1,?,?,?,?,?,?)",
                     (o["id"], o["name"], o["kind"], "198.18.%d.%d" % (i // 250, i % 250 + 1),
                      22 if o["kind"] in ("ssh", "windows") else 161, "monitor", "", i, "", now, now,
                      json.dumps(tpl.get("snmp") or {}), gids[o["group"]] if gids else None))
    conn.commit()
    if estate.args.nodes:                                   # 2.0: simulated collector nodes
        import nodes as nodesmod
        nodesmod.ensure_schema(conn)
        estate.node_tokens = {}
        for k in range(estate.args.nodes):
            nid, tok = nodesmod.create(conn, "lt-node-%d" % k, "Load test node %d" % k)
            estate.node_tokens[nid] = tok
        nids = sorted(estate.node_tokens)
        for i, o in enumerate(estate.objects):
            o["node"] = nids[i % len(nids)]
            conn.execute("UPDATE servers SET node=? WHERE id=?", (o["node"], o["id"]))
        conn.commit()
    t0 = time.time()
    rows, hours = 0, estate.args.hours
    start = (now - hours * 3600) // 300 * 300
    batch = []
    for ts in range(start, now - 300, 300):
        for o in estate.objects:
            if o["flag"] == "timeout":
                batch.append((ts, o["id"], 0, None, "simulated timeout", None))
            else:
                d = estate.payload(o, ts)
                batch.append((ts, o["id"], 1, json.dumps(d, separators=(",", ":")), None, mdb.trend_metrics(d)))
        if len(batch) >= 5000:
            conn.executemany("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)", batch)
            rows += len(batch)
            batch = []
    if batch:
        conn.executemany("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)", batch)
        rows += len(batch)
    conn.commit()
    t_hist = time.time() - t0
    t0 = time.time()
    import rollup
    import storage
    cfg = storage.load_settings(conn)
    cfg = cfg[0] if isinstance(cfg, tuple) else cfg
    roll = rollup.run(conn, now, storage.effective(cfg, False))
    t_roll = time.time() - t0
    conn.close()
    log("seeded %d objects, %d history rows in %.1fs, summaries in %.1fs" % (len(estate.objects), rows, t_hist, t_roll))
    return {"history_rows": rows, "history_secs": round(t_hist, 1), "rollup_secs": round(t_roll, 1),
            "rollup": {k: v for k, v in (roll or {}).items() if isinstance(v, (int, float))}}


def patch_collector(estate):
    """Replace the network part of collection with the simulator; everything after it is the real code."""
    import collector
    import licensing
    by_id = {o["id"]: o for o in estate.objects}
    scale, args = estate.args.time_scale, estate.args
    rng = random.Random(7)
    lock = threading.Lock()

    def collect_one(server):
        o = by_id.get(server["id"])
        if not o:
            return False, None, "unknown"
        with lock:
            jitter = rng.lognormvariate(0, 0.35)
        if o["flag"] == "timeout":
            time.sleep(args.timeout_secs * scale)
            return False, None, "TimeoutExpired: simulated timeout after %ds" % args.timeout_secs
        secs = o["median"] * jitter * (10 if o["flag"] == "slow" else 1)
        time.sleep(secs * scale)
        return True, estate.payload(o, int(time.time())), None

    collector.collect_one = collect_one
    os.environ["MONITOR_COLLECT_QUIET"] = "1"
    collector.QUIET = True
    licensing.allowed = lambda servers, conn=None: servers
    return collector


def storage_estimate(n):
    """Projected database size at the default retention for n objects, from the measured row sizes."""
    import monitor_db as mdb
    import storage
    conn = mdb.connect()
    try:
        r = conn.execute("SELECT AVG(LENGTH(data)), AVG(LENGTH(m)) FROM snapshots WHERE ok=1").fetchone()
        rr = conn.execute("SELECT AVG(LENGTH(v)) FROM rollups").fetchone()
    finally:
        conn.close()
    payload, m = float(r[0] or 0), float(r[1] or 0)
    roll = float((rr[0] if rr else 0) or 200) + 60
    d = getattr(storage, "DEFAULTS", {})
    keep, detail = d.get("snapshot_days", 30), d.get("detail_days", 3)
    hourly, years = d.get("hourly_days", 365), d.get("daily_years", 5)
    per_day = 288
    sampled = hasattr(storage, "sample_detail")
    detail_rows = (24 * detail + 24) if sampled else per_day * detail
    b = n * (per_day * keep * (m + 70) + detail_rows * payload + hourly * 24 * roll + years * 366 * roll)
    return {"payload_bytes": int(payload), "trend_bytes": int(m), "snapshot_days": keep, "detail_days": detail,
            "detail_hourly": sampled, "projected_gb": round(b * 1.3 / 1e9, 1)}       # +30% indexes and free pages


def run_cycles(estate, log):
    import alerts
    import monitor_db as mdb
    collector = patch_collector(estate)
    out, scale = [], estate.args.time_scale
    sched = getattr(collector, "SCHED", None)
    for i in range(estate.args.cycles):
        conn = mdb.connect()
        servers = mdb.list_servers(conn, enabled_only=True)
        conn.close()
        t0 = time.time()
        if sched is not None:                       # 1.7.0+: scheduler writes as results arrive
            n, _ = sched.start_round(forced=True)
            workers = sched.size
            done_at, written, t_write = [], 0, 0.0
            while True:
                pending = [f for f in sched.round_futs if not f.done()]
                tw = time.time()
                k = sched.flush()
                t_write += time.time() - tw
                if k:
                    written += k
                    done_at += [time.time() - t0] * k
                if not pending:
                    break
                time.sleep(0.05)
            tw = time.time()
            k = sched.flush()
            t_write += time.time() - tw
            done_at += [time.time() - t0] * k
            t_net = max(done_at) if done_at else time.time() - t0
            t_95 = pct(done_at, 95)
        else:                                       # 1.6 and earlier: one blocking round
            import concurrent.futures as cf
            workers = getattr(collector, "MAX_WORKERS", 8)
            orig_map, marks = cf.ThreadPoolExecutor.map, {}

            def timed_map(self, fn, *it, **kw):
                res = list(orig_map(self, fn, *it, **kw))
                marks["net"] = time.time()
                return res
            cf.ThreadPoolExecutor.map = timed_map
            try:
                collector.collect_all()
            finally:
                cf.ThreadPoolExecutor.map = orig_map
            t_end = time.time()
            t_net = marks.get("net", t_end) - t0
            t_write = t_end - marks.get("net", t_end)
            t_95 = t_net                            # nothing is written before the whole round is back
        t1 = time.time()
        try:
            alerts.run_notifications()
        except Exception as e:  # noqa: BLE001
            log("alert engine error: %s" % e)
        t_alert = time.time() - t1
        out.append({"cycle": i + 1, "objects": len(servers), "workers": workers,
                    "net_secs_real": round(t_net / scale, 1), "p95_written_real": round(t_95 / scale, 1),
                    "write_secs": round(t_write, 2), "alert_secs": round(t_alert, 2),
                    "total_secs_real": round(t_net / scale + t_alert, 1)})
        log("cycle %d: %s" % (i + 1, out[-1]))
    return out


# ---------------------------------------------------------------- web load
def proc_cpu(pid):
    """CPU seconds used by a process (Linux /proc; 0 elsewhere)."""
    try:
        f = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / float(os.sysconf("SC_CLK_TCK"))
    except Exception:  # noqa: BLE001
        return 0.0


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=300)
        h = {"X-Requested-With": "monitor", "Content-Type": "application/json", "Accept-Encoding": "gzip"}
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                part = v.split(";")[0]
                self.cookie = (self.cookie + "; " if self.cookie else "") + part
        c.close()
        return r.status, data


READ_PATHS = ("/api/latest", "/api/history", "/api/trend", "/api/groups", "/api/twins", "/api/sites")


def web_load(estate, port, log):
    env = dict(os.environ)
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], env=env, cwd=ROOT,
                           stdout=open(os.path.join(os.environ["MONITOR_TMP"], "web.log"), "w"), stderr=subprocess.STDOUT)
    readers, rports = [], []
    for i in range(estate.args.readers):
        rp = free_port()
        renv = dict(env, MONITOR_PORT=str(rp), MONITOR_ROLE="reader")
        readers.append(subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], env=renv, cwd=ROOT,
                                        stdout=open(os.path.join(os.environ["MONITOR_TMP"], "reader%d.log" % i), "w"),
                                        stderr=subprocess.STDOUT))
        rports.append(rp)
    try:
        for pt in [port] + rports:
            for _ in range(120):
                try:
                    socket.create_connection(("127.0.0.1", pt), 1).close()
                    break
                except OSError:
                    time.sleep(0.25)
        one, now = estate.objects[0]["id"], int(time.time())
        paths = [("overview /api/latest (incremental)", "/api/latest?since=", 4),
                 ("groups /api/groups", "/api/groups", 1),
                 ("history 72h, one object", "/api/history?hours=72&server=" + one, 2),
                 ("history 24h, all objects", "/api/history?hours=24", 1),
                 ("trend 30 days, one object", "/api/trend?kind=server&id=%s&from=%d&to=%d" % (one, now - 30 * 86400, now), 1),
                 ("trend summary 1 year", "/api/trend/summary?from=%d&to=%d" % (now - 365 * 86400, now), 1),
                 ("digital twin list", "/api/twins", 1)]
        weighted = [p for p in paths for _ in range(p[2])]
        stats = {p[0]: [] for p in paths}
        sizes, errors = {}, {}
        stop = time.time() + estate.args.duration
        lock = threading.Lock()

        rr = [0]

        def route(path):
            """Like the Nginx site of 2.0: read-only monitoring APIs go to the read workers (round robin)."""
            if rports and any(path == x or path.startswith(x + "?") or path.startswith(x + "/") for x in READ_PATHS):
                with lock:
                    rr[0] += 1
                    return rports[rr[0] % len(rports)]
            return port

        def user(n):
            c = Client(port)
            st, _ = c.req("POST", "/api/login", {"username": "admin", "password": ADMIN_PW})
            if st != 200:
                with lock:
                    errors["login"] = errors.get("login", 0) + 1
                return
            rng = random.Random(n)
            build = "0"
            while time.time() < stop:
                name, path, _ = rng.choice(weighted)
                if path.endswith("since="):                 # the console keeps the last build and asks for changes
                    path += build
                t0 = time.time()
                try:
                    c.port = route(path)
                    st, data = c.req("GET", path)
                except Exception as e:  # noqa: BLE001
                    st, data = 0, b""
                    with lock:
                        errors[name + " " + type(e).__name__] = errors.get(name + " " + type(e).__name__, 0) + 1
                dt = time.time() - t0
                if name.startswith("overview") and data[:9] == b'{"build":':
                    build = data[10:data.index(b'"', 10)].decode()
                with lock:
                    stats[name].append(dt)
                    sizes[name] = len(data)
                    if st != 200:
                        errors["%s HTTP %s" % (name, st)] = errors.get("%s HTTP %s" % (name, st), 0) + 1
        threads = [threading.Thread(target=user, args=(i,)) for i in range(estate.args.users)]
        cpu0 = proc_cpu(web.pid) + sum(proc_cpu(r.pid) for r in readers)
        t0 = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall = time.time() - t0
        cpu = (proc_cpu(web.pid) + sum(proc_cpu(r.pid) for r in readers) - cpu0) / wall if wall else 0
        out = {}
        total = 0
        for name, v in stats.items():
            total += len(v)
            out[name] = {"requests": len(v), "p50_ms": int(pct(v, 50) * 1000), "p95_ms": int(pct(v, 95) * 1000),
                         "max_ms": int(max(v) * 1000) if v else 0, "kb": round(sizes.get(name, 0) / 1024.0, 1)}
        log("web: %d requests in %.0fs, errors %s" % (total, wall, errors or "none"))
        return {"web_cpu_pct": round(cpu * 100), "endpoints": out, "requests": total, "seconds": round(wall, 1), "rps": round(total / wall, 1) if wall else 0,
                "errors": errors}
    finally:
        for w in [web] + readers:
            w.terminate()
            try:
                w.wait(10)
            except Exception:  # noqa: BLE001
                w.kill()


# ---------------------------------------------------------------- report
def verdict(res, interval=300):
    # a round must not overrun the interval; with the 1.7.0 scheduler the hung objects (timeouts) no longer delay
    # anyone else, so the 95% mark is what decides; before 1.7.0 the whole round does
    worst = max([c.get("p95_written_real", c["total_secs_real"]) if c.get("p95_written_real") is not None
                 else c["total_secs_real"] for c in res["cycles"]] or [0])
    p95 = max([e["p95_ms"] for e in res["web"]["endpoints"].values()] or [0])
    ok_cycle = worst < interval * 0.8
    ok_web = p95 < 3000 and not res["web"]["errors"]
    return {"cycle_fits": ok_cycle, "web_ok": ok_web, "worst_cycle_secs": worst, "worst_p95_ms": p95,
            "pass": ok_cycle and ok_web}


def markdown(res):
    a, v = res["args"], res["verdict"]
    L = ["# OpsPulse load test - %d objects" % a["servers"], "",
         "Version %s | %s | Python %s | %s" % (res["version"], time.strftime("%d/%m/%Y %H:%M"), res["python"], res["host"]), "",
         "Result: **%s** - collection cycle (projected) %.0f s of a %d s interval; slowest console API p95 %d ms." %
         ("PASS" if v["pass"] else "FAIL", v["worst_cycle_secs"], 300, v["worst_p95_ms"]), "",
         "## Settings", "",
         "| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load | Rounds during web load |",
         "|---|---|---|---|---|---|---|---|---|",
         "| %d | %d h | %.0f%% | %.0f%% | %ds | %s | %d | %ds | every %ds (real: 300 s) |" % (
             a["servers"], a["hours"], a["slow"] * 100, a["timeouts"] * 100, a["timeout_secs"], a["time_scale"], a["users"],
             a["duration"], a.get("bg_every", 0)), "",
         "## Collection cycles", "",
         "| Cycle | Workers | 95% of objects written (projected) | Whole round (projected) | Write | Alerts |",
         "|---|---|---|---|---|---|"]
    for c in res["cycles"]:
        L.append("| %d | %d | %.1f s | %.1f s | %.2f s | %.2f s |" % (c["cycle"], c["workers"], c.get("p95_written_real", c["net_secs_real"]),
                                                                     c["net_secs_real"], c["write_secs"], c["alert_secs"]))
    L += ["", "## Console APIs while collection is writing (%d users, %.0f req/s, web processes CPU %d%% of one core, %d read workers)" % (
        a["users"], res["web"]["rps"], res["web"].get("web_cpu_pct", 0), a.get("readers", 0)), "",
          "| API | Requests | p50 | p95 | Max | Response |", "|---|---|---|---|---|---|"]
    for name, e in res["web"]["endpoints"].items():
        L.append("| %s | %d | %d ms | %d ms | %d ms | %.1f KB |" % (name, e["requests"], e["p50_ms"], e["p95_ms"], e["max_ms"], e["kb"]))
    if res["web"]["errors"]:
        L += ["", "Errors: " + ", ".join("%s x%d" % kv for kv in res["web"]["errors"].items())]
    L += ["", "## Database", "", "| Size | History rows | Seed time | Summaries |", "|---|---|---|---|",
          "| %.1f MB | %d | %.1f s | %.1f s |" % (res["db_mb"], res["seed"]["history_rows"], res["seed"]["history_secs"],
                                                 res["seed"]["rollup_secs"]), "",
          ] + ([("", "Collector nodes: %d, each object uploaded once per round through the node API; upload of all %d objects took "
                 "%.1f s on average, %.1f s at most (%d rounds during the web load)." % (a["nodes"], a["servers"], res["ingest"]["avg_secs"] or 0,
                                                                                       res["ingest"]["max_secs"] or 0, res["ingest"]["rounds"]))[1]]
                if res.get("ingest") else []) + [
          "", "Projected size at the default retention (%d days of samples, %d days of detail%s): **%.1f GB** "
          "(snapshot %d B, trend values %d B per sample)." % (res["storage"]["snapshot_days"], res["storage"]["detail_days"],
                                                             ", detail hourly after 2 h" if res["storage"]["detail_hourly"] else "",
                                                             res["storage"]["projected_gb"], res["storage"]["payload_bytes"],
                                                             res["storage"]["trend_bytes"]), "",
          "Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.", ""]
    return "\n".join(L)


def main(argv=None):
    args = parse_args(argv)
    work = tempfile.mkdtemp(prefix="opspulse-loadtest-")
    port = args.port or free_port()
    log = lambda s: print("[loadtest] " + s, flush=True)  # noqa: E731
    try:
        setup_env(work, port)
        estate = Estate(args)
        estate.make_objects()
        res = {"args": vars(args), "python": sys.version.split()[0], "host": "%d CPU" % (os.cpu_count() or 0)}
        import monitor_db as mdb
        res["version"] = getattr(mdb, "VERSION", "?")
        res["seed"] = seed(estate, log)
        res["storage"] = storage_estimate(args.servers)
        res["cycles"] = run_cycles(estate, log)
        # web load while collection keeps writing (as in production)
        bg_stop = threading.Event()

        ingest = []

        def node_round():
            """Every node uploads one result per object in batches of 2000, like node.py does."""
            import gzip as gz
            t0 = time.time()
            by = {}
            for o in estate.objects:
                if o["flag"] == "timeout":
                    by.setdefault(o["node"], []).append({"sid": o["id"], "ts": int(time.time()), "ok": 0, "error": "timeout"})
                else:
                    by.setdefault(o["node"], []).append({"sid": o["id"], "ts": int(time.time()), "ok": 1,
                                                         "data": estate.payload(o, int(time.time()))})
            for nid, res in by.items():
                for i in range(0, len(res), 2000):
                    body = gz.compress(json.dumps({"version": "loadtest", "backlog": 0, "results": res[i:i + 2000]}).encode(), 5)
                    import http.client
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=300)
                    c.request("POST", "/api/node/results", body, {"Authorization": "Bearer " + estate.node_tokens[nid],
                                                                  "Content-Encoding": "gzip", "Content-Type": "application/json"})
                    r = c.getresponse()
                    r.read()
                    c.close()
                    if r.status != 200:
                        log("node upload HTTP %d" % r.status)
            ingest.append(time.time() - t0)

        def background():
            import collector
            while not bg_stop.is_set():
                t_round = time.time()
                if estate.args.nodes:
                    try:
                        node_round()
                    except Exception as e:  # noqa: BLE001
                        if not bg_stop.is_set():
                            log("node upload error: %s" % e)
                    bg_stop.wait(max(0.0, args.bg_every - (time.time() - t_round)))
                    continue
                try:
                    if getattr(collector, "SCHED", None) is not None:
                        collector.SCHED.start_round(forced=True)
                        collector.SCHED.wait_round(timeout=60)
                    else:
                        collector.collect_all()
                except Exception as e:  # noqa: BLE001
                    log("background collection error: %s" % e)
                bg_stop.wait(max(0.0, args.bg_every - (time.time() - t_round)))
        bg = threading.Thread(target=background, daemon=True)
        if args.nodes:                    # node uploads need the web app: start them once it listens
            def delayed():
                for _ in range(240):
                    try:
                        socket.create_connection(("127.0.0.1", port), 1).close()
                        break
                    except OSError:
                        time.sleep(0.25)
                background()
            bg = threading.Thread(target=delayed, daemon=True)
        bg.start()
        try:
            res["web"] = web_load(estate, port, log)
        finally:
            bg_stop.set()
            bg.join(300)                 # let the last round finish before the temporary folder goes
        if args.nodes:
            res["ingest"] = {"rounds": len(ingest), "max_secs": round(max(ingest), 1) if ingest else None,
                             "avg_secs": round(sum(ingest) / len(ingest), 1) if ingest else None}
        res["db_mb"] = round(sum(os.path.getsize(os.path.join(work, f)) for f in os.listdir(work)
                                 if f.startswith("monitor.db")) / 1048576.0, 1)
        res["verdict"] = verdict(res)
        text = markdown(res)
        print(text)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(text)
        if args.json:
            json.dump(res, open(args.json, "w"), indent=1)
        return 0 if res["verdict"]["pass"] else 1
    finally:
        if args.keep:
            print("kept: " + work)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
