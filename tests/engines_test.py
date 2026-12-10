#!/usr/bin/env python3
"""1.6.2 selectable security-scan engines (sandbox only).

  * settings: defaults keep the earlier scheme (Trivy / Lynis / built-in exposure); invalid choices rejected; saved
  * scan node: Trivy only, Grype only, both (merged by CVE + package: GHSA mapped to its CVE, higher severity kept,
    "only Trivy / only Grype" counted), auto, missing Grype / its database reported; db update covers both engines
  * OpenSCAP: read-only evaluation (never --remediate) on a local server with a stand-in oscap, profile picked
    (standard first), ARF parsed (score, pass / fail, failed rules by severity), issues in the security score;
    missing oscap explained with the install command
  * Nmap: ports from Nmap merged with the built-in probe; when Nmap is missing the built-in probe is used and the
    result says so
  * vuln_run stores the engines used; a cached result is not reused after the engine choice changes

  python3 tests/engines_test.py
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from v218_test import check, R  # noqa: E402

WORK = tempfile.mkdtemp(prefix="eng_")
TOOLS = os.path.join(WORK, "sectools")
os.makedirs(TOOLS)
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECTOOLS": TOOLS})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import secscan  # noqa: E402
import scan_node  # noqa: E402


def wrapper(path, stub):
    with open(path, "w") as f:
        f.write("#!/bin/sh\nexec %s %s \"$@\"\n" % (sys.executable, os.path.join(HERE, stub)))
    os.chmod(path, 0o755)


def node(engines_present):
    """Point the in-process scan_node module at a fresh tools folder with the chosen engines."""
    d = tempfile.mkdtemp(prefix="node_", dir=WORK)
    if "trivy" in engines_present:
        wrapper(os.path.join(d, "trivy"), "stub_trivy.py")
        os.makedirs(os.path.join(d, "trivy-cache", "db"))
        open(os.path.join(d, "trivy-cache", "db", "trivy.db"), "w").write("x")
    if "grype" in engines_present:
        wrapper(os.path.join(d, "grype"), "stub_grype.py")
    if "grypedb" in engines_present:
        os.makedirs(os.path.join(d, "grype-db", "6"))
        open(os.path.join(d, "grype-db", "6", "vulnerability.db"), "w").write("x")
    scan_node.DIR, scan_node.TRIVY, scan_node.CACHE = d, os.path.join(d, "trivy"), os.path.join(d, "trivy-cache")
    scan_node.DBFILE = os.path.join(scan_node.CACHE, "db", "trivy.db")
    scan_node.GRYPE, scan_node.GRYPE_CACHE = os.path.join(d, "grype"), os.path.join(d, "grype-db")
    return d


INV = {"os_id": "debian", "os_version": "12", "os_name": "Debian 12", "kind": "deb",
       "pkgs": [{"name": n, "epoch": "", "version": v, "release": "", "arch": "amd64", "src": n, "src_version": v, "src_release": ""}
                for n, v in (("bash", "4.2-1"), ("openssl", "3.0.1"), ("curl", "7.88"), ("libc6", "2.36"))]}
SBOM = secscan.build_sbom({"id": "t1"}, INV)


def by(res):
    return {(v["id"], v["pkg"]): v for v in res.get("vulns") or []}


def main():
    # ---------------- settings
    conn = mdb.connect()
    cfg = secscan.load_settings(conn)
    conn.close()
    check("defaults keep the earlier scheme", cfg["engines"] == {"vuln": "trivy", "audit": "lynis", "exposure": "builtin"}, cfg["engines"])
    try:
        secscan.clean_settings({"engines": {"vuln": "clamav"}})
        check("invalid engine rejected", False)
    except mdb.ValidationError:
        check("invalid engine rejected", True)
    c2 = secscan.clean_settings({"engines": {"vuln": "both", "audit": "openscap", "exposure": "nmap"}})
    check("engine choices accepted", c2["engines"] == {"vuln": "both", "audit": "openscap", "exposure": "nmap"})

    # ---------------- scan node engines
    req = {"mode": "scan", "sbom": SBOM, "kev": ["CVE-2014-6271"], "min_mem": 512, "max": 100}
    node(["trivy"])
    r = scan_node.scan(dict(req, engine="trivy"))
    check("Trivy only (earlier scheme)", r.get("ok") and r["engines"] == ["trivy"] and ("CVE-2014-6271", "bash") in by(r)
          and ("CVE-2099-2001", "curl") not in by(r), r)
    r = scan_node.scan(dict(req, engine="grype"))
    check("Grype chosen but not present -> clear error", r.get("error") == "nogrype", r)
    node(["trivy", "grype"])
    r = scan_node.scan(dict(req, engine="grype"))
    check("Grype without database -> clear error", r.get("error") == "nogrypedb", r)
    st = scan_node.update({"mode": "update"})
    check("database update covers Trivy and Grype", st.get("ok") and st["grype_db"]["present"] and st["db"]["present"], st)
    check("status shows Grype", scan_node.status({})["grype"] and scan_node.status({})["grype_version"] == "0.86.1")
    r = scan_node.scan(dict(req, engine="grype"))
    v = by(r)
    check("Grype only: GHSA mapped to its CVE, severities normalised", r.get("ok") and r["engines"] == ["grype"]
          and v[("CVE-2014-6271", "bash")]["sev"] == "CRITICAL" and v[("CVE-2014-6271", "bash")]["kev"]
          and v[("CVE-2099-1001", "openssl")]["sev"] == "MEDIUM" and ("CVE-2099-2001", "curl") in v, r)
    r = scan_node.scan(dict(req, engine="both"))
    v = by(r)
    check("both: merged without duplicates", r.get("ok") and r["engines"] == ["trivy", "grype"]
          and len([k for k in v if k[0] == "CVE-2014-6271"]) == 1 and r["total"] == 4, (r.get("total"), sorted(v)))
    check("both: higher severity kept, sources recorded", v[("CVE-2099-1001", "openssl")]["sev"] == "HIGH"
          and v[("CVE-2099-1001", "openssl")]["src"] == ["trivy", "grype"] and v[("CVE-2099-2001", "curl")]["src"] == ["grype"]
          and v[("CVE-2099-1002", "libc6")]["src"] == ["trivy"], v)
    check("both: only-Trivy / only-Grype counts", r["only_trivy"] == 1 and r["only_grype"] == 1, r)
    r = scan_node.scan(dict(req, engine="auto"))
    check("auto uses what is installed", r.get("ok") and r["engines"] == ["trivy", "grype"])
    node(["grype", "grypedb"])
    r = scan_node.scan(dict(req, engine="auto"))
    check("auto with Grype only", r.get("ok") and r["engines"] == ["grype"], r)
    r = scan_node.scan(dict(req, engine="trivy"))
    check("Trivy chosen but missing -> clear error", r.get("error") == "notrivy", r)
    check("error texts", "Grype" in secscan.node_error({"error": "nogrype"}, "/x") and "/x/grype-db" in secscan.node_error({"error": "nogrypedb"}, "/x"))

    # ---------------- vuln_run end to end (local scan node = this machine's TOOLS folder)
    shutil.rmtree(TOOLS)
    os.makedirs(TOOLS)
    wrapper(os.path.join(TOOLS, "trivy"), "stub_trivy.py")
    os.makedirs(os.path.join(TOOLS, "trivy-cache", "db"))
    open(os.path.join(TOOLS, "trivy-cache", "db", "trivy.db"), "w").write("x")
    wrapper(os.path.join(TOOLS, "grype"), "stub_grype.py")
    os.makedirs(os.path.join(TOOLS, "grype-db", "6"))
    open(os.path.join(TOOLS, "grype-db", "6", "vulnerability.db"), "w").write("x")
    fake_inv = "@@OS@@\ndebian|12|Debian 12\n@@PKG@@\n#deb\n" + "\n".join(
        "ii |%s|%s|amd64|%s|%s" % (p["name"], p["version"], p["name"], p["version"]) for p in INV["pkgs"]) + "\n@@END@@\n"
    orig = secscan._exec_script
    secscan._exec_script = lambda server, script, stdin=b"", timeout=900: (0, fake_inv, "") if "@@PKG@@" in script else orig(server, script, stdin, timeout)
    secscan._save_meta("secscan", secscan.clean_settings({"engines": {"vuln": "trivy"}}))
    srv = {"id": "loc", "conn_type": "local", "name": "loc", "host": "127.0.0.1", "port": 22, "user": "root"}
    a = secscan.vuln_run(srv, force=True)
    check("vuln_run with Trivy", a.get("ok") and a["engines"] == ["trivy"], a)
    secscan._save_meta("secscan", secscan.clean_settings({"engines": {"vuln": "both"}}))
    b = secscan.vuln_run(srv, force=False)
    check("engine change -> not reused, scanned again with both", b.get("ok") and not b.get("reused") and b["engines"] == ["trivy", "grype"]
          and b["engine_choice"] == "both" and b["total"] == 4, b)
    c = secscan.vuln_run(srv, force=False)
    check("same choice, nothing changed -> reused", c.get("reused"))
    secscan._exec_script = orig

    # ---------------- OpenSCAP
    r = secscan.oscap_run(srv)
    have_real = shutil.which("oscap")
    if not have_real:
        check("no oscap on the server -> install hint", not r.get("ok") and "openscap-scanner" in r.get("error", ""), r)
    bindir = os.path.join(WORK, "bin")
    os.makedirs(bindir)
    wrapper(os.path.join(bindir, "oscap"), "stub_oscap.py")
    osr = {}
    for line in open("/etc/os-release"):
        k, _, v = line.strip().partition("=")
        osr[k] = v.strip('"')
    ssg_dir = "/usr/share/xml/scap/ssg/content"
    ds = os.path.join(ssg_dir, "ssg-%s%s-ds.xml" % (osr.get("ID"), osr.get("VERSION_ID", "").replace(".", "")))
    made = not os.path.exists(ds)
    try:
        os.makedirs(ssg_dir, exist_ok=True)
        if made:
            open(ds, "w").write("<ds/>")
        os.environ["PATH"] = bindir + os.pathsep + os.environ["PATH"]
        r = secscan.oscap_run(srv)
        check("OpenSCAP evaluated (profile, score, pass / fail)", r.get("ok") and r["profile"].endswith("_standard") and r["score"] == 61.5
              and r["pass"] == 1 and r["fail"] == 4 and r["content"] == os.path.basename(ds), r)
        check("failed rules sorted by severity with titles", [f["severity"] for f in r["failed"]] == ["high", "medium", "medium", "low"]
              and r["failed"][0]["title"] == "Disable SSH Root Login" and r["failed"][0]["id"] == "sshd_disable_root_login", r["failed"])
        check("OpenSCAP script never remediates", "--remediate" not in secscan.OSCAP_RUN and "xccdf eval" in secscan.OSCAP_RUN)
        conn = mdb.connect()
        iss = secscan.asset_issues(conn, "loc")
        conn.close()
        o = [i for i in iss if i["src"] == "oscap"]
        check("OpenSCAP findings in the security score (high = warning, mediums grouped)",
              any(i["key"] == "o:sshd_disable_root_login" and i["lv"] == "warn" for i in o)
              and any(i["key"] == "o:medium" and "2 项" in i["detail"] for i in o) and len(o) == 2, o)
        secscan._save_meta("secscan", secscan.clean_settings({"engines": {"audit": "openscap"}}))
        a = secscan.audit_run(srv)
        check("deep audit with the OpenSCAP engine", a.get("ok") and a["engine"] == "openscap" and a["oscap"]["fail"] == 4, a)
        conn = mdb.connect()
        d = secscan.detail(conn, "loc")
        conn.close()
        check("server detail carries the OpenSCAP result", d.get("oscap", {}).get("fail") == 4)
    finally:
        if made and os.path.exists(ds):
            os.remove(ds)

    # ---------------- Nmap
    secscan.TOOLS_DIR = TOOLS
    wrapper(os.path.join(TOOLS, "nmap"), "stub_nmap.py")
    check("Nmap detected", secscan.nmap_bin() and secscan.nmap_version() == "7.95")
    check("Nmap ports parsed", secscan.nmap_ports("198.51.100.7") == [22, 6379, 8443])
    conn = mdb.connect()
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) "
                 "VALUES('pub','pub','ssh','198.51.100.7',22,'root','',1,1,'',0,0)")
    conn.commit()
    conn.close()
    secscan._public_ip = lambda host: ("198.51.100.7", "")
    secscan.port_scan = lambda ip, ports, timeout=1.5: [22, 443]
    secscan.ssh_audit = lambda ip, port, timeout=5: None
    secscan.site_findings = lambda url: []
    for eng, want_ports, want_used in (("builtin", [22, 443], ["builtin"]), ("nmap", [22, 6379, 8443], ["nmap"]),
                                       ("both", [22, 443, 6379, 8443], ["builtin", "nmap"])):
        secscan._save_meta("secscan", secscan.clean_settings({"engines": {"exposure": eng}}))
        h = [x for x in secscan.exposure_run()["hosts"] if "pub" in x["servers"]][0]
        check("exposure engine %s" % eng, h["ports"] == want_ports and h["engines"] == want_used and not h["fallback"], h)
    risky = [f for f in h["findings"] if f["id"] == "port_6379"]
    check("Nmap-found port judged like the built-in ones", risky and risky[0]["lv"] in ("crit", "warn"), h["findings"])
    os.remove(os.path.join(TOOLS, "nmap"))
    secscan.nmap_bin = lambda: None
    secscan._save_meta("secscan", secscan.clean_settings({"engines": {"exposure": "nmap"}}))
    h = [x for x in secscan.exposure_run()["hosts"] if "pub" in x["servers"]][0]
    check("Nmap missing -> built-in probe, marked as fallback", h["ports"] == [22, 443] and h["engines"] == ["builtin"] and h["fallback"], h)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
