"""1.6.4 cloud metrics: a custom Tencent template made before Lighthouse had metrics (the 11/12 hand-made copy) still gets
CPU / memory from the built-in definition; failed or empty monitoring calls are shown with the account instead of being
swallowed; the cloud big screen counts hosts (types with metrics), not disks, as "cloud hosts".
Run: python3 tests/v164_cloud_test.py"""
import copy
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v164cloud_")
os.makedirs(os.path.join(WORK, "etc", "cloud"), mode=0o700)
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_ETC": os.path.join(WORK, "etc"),
                   "MONITOR_CLOUD_TEST_HTTP": "1", "V164_TC": "AKIDtest:sk-test-value"})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import clouds  # noqa: E402
import cloudmon  # noqa: E402

R = []
MODE = {"mem": "empty", "cpu": "ok"}
CALLS = []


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
        svc = (self.headers.get("Authorization") or "").split("/")[2] if "/" in (self.headers.get("Authorization") or "") else ""
        CALLS.append((svc, a, region, j.get("Namespace"), j.get("MetricName")))
        if a == "DescribeInstances" and svc == "lighthouse" and region == "ap-singapore":
            return self.out({"Response": {"TotalCount": 1, "InstanceSet": [{"InstanceId": "lhins-sg", "InstanceName": "TXCloud-SG",
                             "Zone": "ap-singapore-1", "BundleId": "b2c", "CPU": 2, "Memory": 2, "InstanceState": "RUNNING",
                             "ExpiredTime": "2027-06-01T00:00:00Z"}]}})
        if a == "DescribeDisks" and svc == "cbs" and region == "ap-singapore":
            return self.out({"Response": {"TotalCount": 1, "DiskSet": [{"DiskId": "disk-sg", "DiskName": "data", "DiskState": "ATTACHED",
                             "Placement": {"Zone": "ap-singapore-1"}}]}})
        if a == "GetMonitorData":
            k = "cpu" if j.get("MetricName") == "CpuUsage" else "mem"
            if MODE[k] == "denied":
                return self.out({"Response": {"Error": {"Code": "AuthFailure.UnauthorizedOperation", "Message": "no monitor:GetMonitorData"}}})
            if MODE[k] == "empty":
                return self.out({"Response": {"DataPoints": [{"Values": []}]}})
            return self.out({"Response": {"DataPoints": [{"Values": [21.0, 23.5]}]}})
        if a in ("DescribeInstances", "DescribeDBInstances", "DescribeLoadBalancers", "DescribeDisks", "DescribeAddresses"):
            return self.out({"Response": {"TotalCount": 0, "InstanceSet": [], "Items": [], "LoadBalancerSet": [], "DiskSet": [], "AddressSet": []}})
        return self.out({"Response": {"RequestId": "x"}})


class TS(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def main():
    srv = TS(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ep = "http://127.0.0.1:%d" % srv.server_address[1]

    # the custom template exactly as written on 11/12: built-in copy + Lighthouse without metrics
    tpl = copy.deepcopy(clouds.BUILTIN["tencent"])
    tpl["resources"] = [r for r in tpl["resources"] if r["type"] != "lighthouse"]
    tpl["resources"].append({"type": "lighthouse", "name_zh": "轻量应用服务器 Lighthouse", "name_en": "Lighthouse", "service": "lighthouse",
                             "host": "lighthouse.tencentcloudapi.com", "version": "2020-03-24", "action": "DescribeInstances",
                             "params": {"Limit": 100}, "items": "Response.InstanceSet",
                             "page": {"offset": "Offset", "total": "Response.TotalCount", "size": 100},
                             "fields": {"id": "InstanceId", "name": "InstanceName", "zone": "Zone", "raw_status": "InstanceState"}})
    conn = mdb.connect()
    cloudmon.ensure_schema(conn)
    tid = cloudmon.save_template(conn, {"name": "腾讯云增强", "provider": "tencent", "body": tpl}, "opsbot", origin="builtin_copy")
    stored = json.loads(conn.execute("SELECT body FROM cloud_templates WHERE id=?", (tid,)).fetchone()[0])
    lh_stored = [r for r in stored["resources"] if r["type"] == "lighthouse"][0]
    check("stored custom Lighthouse has no metrics (as on the servers)", "metrics" not in lh_stored)
    got = cloudmon.get_template(conn, tid, "tencent")
    lh = [r for r in got["resources"] if r["type"] == "lighthouse"][0]
    check("custom template inherits Lighthouse metrics", (lh.get("metrics") or {}).get("namespace") == "QCE/LIGHTHOUSE", lh.get("metrics"))
    check("custom template inherits missing fields (expiry, cpus)", lh["fields"].get("expires") == "ExpiredTime" and lh["fields"].get("cpus") == "CPU")
    check("write actions are not inherited", "actions" not in lh)
    other = copy.deepcopy(tpl)
    other["resources"][-1]["host"] = "lighthouse.internal-gw.tencentcloudapi.com"
    other["resources"][-1]["metrics"] = {"service": "monitor", "host": "monitor.tencentcloudapi.com", "version": "2018-07-24",
                                         "action": "GetMonitorData", "namespace": "QCE/MINE", "dim": "InstanceId", "names": {"cpu": "X"}}
    t2 = cloudmon.fill_from_builtin(other, "tencent")
    check("a custom metrics block wins", t2["resources"][-1]["metrics"]["namespace"] == "QCE/MINE")

    aid = cloudmon.save_account(conn, {"name": "腾讯云1", "provider": "tencent", "cred_ref": "env:V164_TC", "regions": "ap-singapore",
                                       "endpoint": ep, "template_id": tid, "interval": 300}, "admin")
    conn.close()

    r = cloudmon.poll_account(aid)
    check("poll ok", r.get("ok"), r)
    conn = mdb.connect()
    row = dict(conn.execute("SELECT * FROM cloud_resources WHERE account_id=? AND res_id='lhins-sg'", (aid,)).fetchone())
    check("Singapore Lighthouse has CPU", row["cpu"] == 23.5, row["cpu"])
    check("Lighthouse expiry filled from built-in fields", str(row["expires"]).startswith("2027-06-01"), row["expires"])
    check("monitor call used the instance region", any(c[1] == "GetMonitorData" and c[2] == "ap-singapore" for c in CALLS))
    acc = cloudmon.get_account(conn, aid)
    check("empty memory reported with a hint", "内存" in (acc.get("last_warning") or "") and "插件" in acc["last_warning"], acc.get("last_warning"))
    check("account stays healthy", (acc.get("health") or cloudmon._health(acc)) == "ok", acc.get("health"))
    conn.close()

    MODE.update({"cpu": "denied", "mem": "denied"})
    cloudmon.poll_account(aid)
    conn = mdb.connect()
    acc = cloudmon.get_account(conn, aid)
    w = acc.get("last_warning") or ""
    check("monitoring error shown, not swallowed", "取数失败" in w and "UnauthorizedOperation" in w, w)
    check("no key in the warning", "sk-test-value" not in w)
    ov = cloudmon.overview(conn)
    check("overview health carries the warning", any("取数失败" in (h.get("warning") or "") for h in ov["health"]), ov["health"])

    feed = cloudmon.screen_feed(conn)
    check("disk is listed but not a host", feed["monitored"] == 2 and feed["hosts"] == 1, (feed["monitored"], feed.get("hosts")))
    flags = {x["res_id"]: x["metric"] for x in feed["resources"]}
    check("screen items flag metric-capable types", flags.get("lhins-sg") is True and flags.get("disk-sg") is False, flags)
    conn.close()

    js = open(os.path.join(ROOT, "static", "screen.js"), encoding="utf-8").read()
    check("screen KPI uses hosts", "c.hosts_running" in js)
    check("heatmap skips types without metrics", "r.metric !== false" in js)
    print("%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
