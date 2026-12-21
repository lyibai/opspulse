#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.50.3 regression checks:
  - the security page does not wait for the scan node: an expired scan-node status is returned at once and refreshed in the background;
  - the PDF report status does not load the CJK font (the font is registered only when a report is generated);
  - nmap / pdftotext version probes are cached and do not start a process on every page load;
  - phone layout of the security detail and the near-opaque AI assistant drawer in the light theme are in the stylesheets.
  python3 tests/v2503_test.py
"""
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v2503_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_PASS": "Pass-v2503-test"})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
sys.path.insert(0, ROOT)
R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:300]))


def main():
    import monitor_db as mdb
    mdb.DB_PATH = os.environ["MONITOR_DB"]
    mdb.init_db()
    import secscan
    import pdfreport
    import toolmgr

    # 1. stale scan-node status: returned at once, refreshed in the background
    conn = mdb.connect()
    cfg = secscan.load_settings(conn)
    conn.close()
    key = "%s|%s" % (cfg["scan_node"], cfg["node_dir"])
    secscan._save_meta("scan_node_status", {"key": key, "ts": int(time.time()) - 3600, "marker": "old"})
    calls = []

    def slow_call(c, req, timeout=1200):
        calls.append(req.get("mode"))
        time.sleep(1.5)
        return {"ok": True, "marker": "new"}
    orig = secscan.node_call
    secscan.node_call = slow_call
    try:
        t0 = time.time()
        st = secscan.node_status()
        dt = time.time() - t0
        check("stale node status returned without waiting", dt < 0.5 and st.get("marker") == "old", "%.2fs %s" % (dt, st))
        st2 = secscan.node_status()
        check("second call while refreshing does not wait", st2.get("marker") == "old")
        for _ in range(40):
            if not secscan._NODE_REFRESH.locked() and calls:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        check("background refresh ran once", calls == ["status"], calls)
        st3 = secscan.node_status()
        check("refreshed status is cached", st3.get("marker") == "new" and time.time() - st3.get("ts", 0) < 60, st3)
        calls[:] = []
        secscan._save_meta("scan_node_status", {"key": "other|x", "ts": int(time.time())})
        t0 = time.time()
        st4 = secscan.node_status()
        check("no usable cache: waits for the node (first check only)", calls == ["status"] and time.time() - t0 >= 1.4, calls)
    finally:
        secscan.node_call = orig

    # 2. PDF status does not register the font
    reg = []
    orig_reg = pdfreport._register_font
    pdfreport._register_font = lambda *a, **k: reg.append(1) or orig_reg(*a, **k)
    try:
        pdfreport.status()
        check("pdf status does not load the font", not reg, reg)
    finally:
        pdfreport._register_font = orig_reg

    # 3. version probes are cached
    nb = secscan.nmap_bin()
    if nb:
        secscan._NMAP_VER.update(ts=time.time(), bin=nb, v="cached-v")
        check("nmap version cached", secscan.nmap_version() == "cached-v")
    else:
        secscan._NMAP_VER.update(ts=time.time(), bin=None, v="cached-none")
        check("nmap version cached (no nmap)", secscan.nmap_version() == "cached-none")
    probes = []
    orig_probe = toolmgr._pdftotext_probe
    toolmgr._pdftotext_probe = lambda b: probes.append(b) or orig_probe(b)
    try:
        a = toolmgr.pdftotext_status()
        b = toolmgr.pdftotext_status()
        check("pdftotext probe at most once", len(probes) <= 1 and a == b, probes)
    finally:
        toolmgr._pdftotext_probe = orig_probe

    # 4. stylesheets
    css = open(os.path.join(ROOT, "static", "style.css"), encoding="utf-8").read()
    light = open(os.path.join(ROOT, "static", "theme-light.css"), encoding="utf-8").read()
    block = "".join(css.split("@media (max-width:640px)")[1:])    # 2.51 起后面还有其它手机端样式块
    check("phone layout for security detail", ".sec-head{display:grid" in block and ".sec-acts{display:grid" in block
          and ".sec-polk{display:grid" in block)
    check("light theme assistant drawer is near opaque",
          'html[data-theme="light"] .aid{background:rgba(255,255,255,.97)' in light and "backdrop-filter:blur(24px)" in light)

    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
