"""1.6.5 cloud polling must not block the console: a poll keeps no database write lock while it waits for the cloud
(regions, inventory, metrics, bills), so adding a second account of the same cloud saves at once; a refresh of an account
the collector is already polling waits for that round instead of running a second one; regions x resource types are
queried in parallel.
Run: python3 tests/v165_cloud_test.py"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v165cloud_")
os.makedirs(os.path.join(WORK, "etc", "cloud"), mode=0o700)
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_ETC": os.path.join(WORK, "etc"),
                   "MONITOR_CLOUD_TEST_HTTP": "1", "V165_TC": "AKIDtest:sk-test-value"})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import cloudmon  # noqa: E402

R = []
SLOW = {"metric": 0.0, "list": 0.0}
CALLS = []
REGIONS = ["ap-guangzhou", "ap-shanghai", "ap-beijing", "ap-chengdu", "ap-singapore", "ap-tokyo", "ap-seoul", "ap-hongkong"]


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def out(self, body):
        b = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        j = json.loads(self.rfile.read(n) or b"{}")
        a, region = self.headers.get("X-TC-Action"), self.headers.get("X-TC-Region")
        auth = self.headers.get("Authorization") or ""
        svc = auth.split("/")[2] if auth.count("/") >= 2 else ""
        CALLS.append((time.time(), svc, a, region))
        if a == "DescribeRegions":
            return self.out({"Response": {"RegionSet": [{"Region": r, "RegionState": "AVAILABLE"} for r in REGIONS]}})
        if a == "GetMonitorData":
            time.sleep(SLOW["metric"])
            return self.out({"Response": {"DataPoints": [{"Values": [10.0]}]}})
        if a == "DescribeBillSummaryByProduct":
            time.sleep(SLOW["metric"])
            return self.out({"Response": {"SummaryOverview": [{"BusinessCodeName": "轻量应用服务器", "RealTotalCost": "99.5"}]}})
        time.sleep(SLOW["list"])
        if a == "DescribeInstances" and svc == "lighthouse" and region == "ap-singapore":
            return self.out({"Response": {"TotalCount": 1, "InstanceSet": [{"InstanceId": "lhins-sg", "InstanceName": "TXCloud-SG",
                             "Zone": "ap-singapore-1", "CPU": 2, "Memory": 2, "InstanceState": "RUNNING"}]}})
        return self.out({"Response": {"TotalCount": 0, "InstanceSet": [], "Items": [], "LoadBalancerSet": [], "DiskSet": [], "AddressSet": []}})


class TS(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def can_write(timeout=1.0):
    """What the console does when an administrator saves a form: a short write with a short wait."""
    c = sqlite3.connect(mdb.DB_PATH, timeout=timeout)
    try:
        c.execute("UPDATE cloud_accounts SET note=note WHERE id=0")
        c.commit()
        return True
    except sqlite3.OperationalError as e:
        return str(e)
    finally:
        c.close()


def main():
    srv = TS(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ep = "http://127.0.0.1:%d" % srv.server_address[1]
    conn = mdb.connect()
    cloudmon.ensure_schema(conn)
    a1 = cloudmon.save_account(conn, {"name": "腾讯云1", "provider": "tencent", "cred_ref": "env:V165_TC", "regions": "",
                                      "endpoint": ep, "interval": 300}, "admin")
    conn.close()

    # 1) slow monitoring / billing answers: the console can still write while the poll waits
    SLOW.update({"metric": 2.5, "list": 0.0})
    box = {}
    th = threading.Thread(target=lambda: box.update(r=cloudmon.poll_account(a1, billing=True)))
    th.start()
    deadline = time.time() + 20
    while time.time() < deadline and not any(c[2] == "GetMonitorData" for c in CALLS):
        time.sleep(0.05)
    time.sleep(0.3)
    w1 = can_write()
    while time.time() < deadline and not any(c[2] == "DescribeBillSummaryByProduct" for c in CALLS):
        time.sleep(0.05)
    time.sleep(0.3)
    w2 = can_write()
    th.join(60)
    check("poll ok", (box.get("r") or {}).get("ok"), box.get("r"))
    check("console can write while metrics are fetched", w1 is True, w1)
    check("console can write while bills are fetched", w2 is True, w2)
    conn = mdb.connect()
    row = conn.execute("SELECT cpu FROM cloud_resources WHERE account_id=? AND res_id='lhins-sg'", (a1,)).fetchone()
    check("resource and metric stored", row and row[0] == 10.0, row and tuple(row))
    check("bill stored", conn.execute("SELECT COUNT(*) FROM cloud_billing WHERE account_id=?", (a1,)).fetchone()[0] >= 1)
    check("poll lease released", conn.execute("SELECT poll_until FROM cloud_accounts WHERE id=?", (a1,)).fetchone()[0] == 0)
    conn.close()

    # 2) slow inventory with automatic regions: adding a second Tencent account saves at once during the sweep
    SLOW.update({"metric": 0.0, "list": 0.4})
    th = threading.Thread(target=lambda: box.update(r=cloudmon.poll_account(a1)))
    t0 = time.time()
    th.start()
    time.sleep(0.8)
    conn = mdb.connect()
    conn.execute("PRAGMA busy_timeout=1000")
    t1 = time.time()
    try:
        a2 = cloudmon.save_account(conn, {"name": "腾讯云2", "provider": "tencent", "cred_ref": "env:V165_TC", "regions": "ap-seoul",
                                          "endpoint": ep, "interval": 300}, "admin")
        err = None
    except sqlite3.OperationalError as e:
        a2, err = None, str(e)
    took = time.time() - t1
    conn.close()
    th.join(120)
    sweep = time.time() - t0
    check("second account of the same cloud saved during a poll", a2 and err is None, err)
    check("saving did not wait for the poll", took < 0.8, round(took, 2))
    n_calls = len(REGIONS) * len(cloudmon.clouds.BUILTIN["tencent"]["resources"])
    check("regions x types queried in parallel", sweep < n_calls * SLOW["list"] / 3, (round(sweep, 1), n_calls))

    # 3) refresh while another process is polling the same account: no second round, the caller gets that round's result
    SLOW.update({"metric": 0.0, "list": 1.5})
    CALLS[:] = []
    res = {}
    t1 = threading.Thread(target=lambda: res.update(a=cloudmon.poll_account(a1)))
    t2 = threading.Thread(target=lambda: res.update(b=cloudmon.poll_account(a1)))
    t1.start()
    time.sleep(0.5)
    t2.start()
    t1.join(120)
    t2.join(120)
    sg = [c for c in CALLS if c[2] == "DescribeInstances" and c[1] == "lighthouse" and c[3] == "ap-singapore"]
    check("one round only for two simultaneous refreshes", len(sg) == 1, len(sg))
    check("both callers get a result", (res.get("a") or {}).get("ok") and (res.get("b") or {}).get("ok"), res)
    check("the waiting caller is told it joined a running round", (res.get("b") or {}).get("joined") is True, res.get("b"))

    # 4) a lease left by a crashed process expires
    conn = mdb.connect()
    conn.execute("UPDATE cloud_accounts SET poll_until=? WHERE id=?", (int(time.time()) - 5, a1))
    conn.commit()
    conn.close()
    SLOW.update({"list": 0.0})
    r = cloudmon.poll_account(a1)
    check("stale lease does not block polling", r.get("ok") and not r.get("joined"), r)
    # 5) blank regions: sweep once, then only the regions in use; daily / manual sweep; quick connection test
    SLOW.update({"list": 0.0, "metric": 0.0})
    conn = mdb.connect()
    a3 = cloudmon.save_account(conn, {"name": "腾讯云3", "provider": "tencent", "cred_ref": "env:V165_TC", "regions": "",
                                      "endpoint": ep, "interval": 300}, "admin")
    conn.close()
    lh = lambda: sorted({c[3] for c in CALLS if c[2] == "DescribeInstances" and c[1] == "lighthouse"})  # noqa: E731
    CALLS[:] = []
    t0 = int(time.time())
    r = cloudmon.poll_account(a3, now=t0)
    conn = mdb.connect()
    acc = cloudmon.get_account(conn, a3)
    check("first poll sweeps every discovered region", r.get("ok") and lh() == sorted(REGIONS), lh())
    check("regions in use remembered", acc["regions_active"] == "ap-singapore" and acc["sweep_at"] == t0, (acc["regions_active"], acc["sweep_at"]))
    conn.close()
    CALLS[:] = []
    r = cloudmon.poll_account(a3, now=t0 + 300)
    check("next poll only asks the regions in use", r.get("ok") and lh() == ["ap-singapore"], lh())
    conn = mdb.connect()
    g = conn.execute("SELECT gone FROM cloud_resources WHERE account_id=? AND res_id='lhins-sg'", (a3,)).fetchone()[0]
    check("resource still listed after a narrowed poll", g == 0, g)
    conn.close()
    CALLS[:] = []
    cloudmon.poll_account(a3, now=t0 + 600, full=True)
    check("manual refresh sweeps every region", lh() == sorted(REGIONS), lh())
    CALLS[:] = []
    cloudmon.poll_account(a3, now=t0 + 600 + cloudmon.REGION_TTL + 1)
    check("daily sweep", lh() == sorted(REGIONS), lh())
    conn = mdb.connect()
    CALLS[:] = []
    t1 = time.time()
    tr = cloudmon.test_account(conn, {"name": "t", "provider": "tencent", "cred_ref": "env:V165_TC", "regions": "", "endpoint": ep})
    check("blank-region connection test is quick (no sweep)", tr.get("ok") and not any(c[2] == "DescribeInstances" for c in CALLS)
          and time.time() - t1 < 3, (tr, len(CALLS)))
    check("connection test names the regions", "%d 个可用地域" % len(REGIONS) in tr.get("message", ""), tr.get("message"))
    tr = cloudmon.test_account(conn, {"name": "t", "provider": "tencent", "cred_ref": "env:V165_TC", "regions": "ap-singapore", "endpoint": ep})
    check("named regions still list resources in the test", tr.get("ok") and tr.get("resources") == 1, tr)
    cloudmon.save_account(conn, {"id": a3, "name": "腾讯云3", "provider": "tencent", "cred_ref": "env:V165_OTHER", "regions": "",
                                 "endpoint": ep, "interval": 300}, "admin")
    acc = cloudmon.get_account(conn, a3)
    check("changing the account forgets the regions in use", acc["sweep_at"] == 0 and acc["regions_active"] == "", (acc["sweep_at"], acc["regions_active"]))
    conn.close()
    print("%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
