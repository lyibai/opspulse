#!/usr/bin/env python3
"""Stand-in for the Trivy binary in tests (the real binary is placed on the monitoring server at deployment).
Implements: trivy sbom ... <file>  and  trivy image --download-db-only ...
Validates the SBOM shape the platform sends (OS component + purls + Trivy source properties) and reports:
  bash      -> CVE-2014-6271 CRITICAL (fixed) — in the KEV fixture
  openssl*  -> CVE-2099-1001 HIGH (fixed)
  any glibc -> CVE-2099-1002 CRITICAL (no fix)
A file named 'fixed_bash' next to this script makes bash look patched.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
if args[:1] == ["image"] and "--download-db-only" in args:
    cache = args[args.index("--cache-dir") + 1]
    os.makedirs(os.path.join(cache, "db"), exist_ok=True)
    open(os.path.join(cache, "db", "trivy.db"), "w").write("db")
    json.dump({"Version": 2, "UpdatedAt": "2026-12-03T00:00:00Z"}, open(os.path.join(cache, "db", "metadata.json"), "w"))
    sys.exit(0)
if args[:1] == ["--version"]:
    print("Version: 0.77.0")
    sys.exit(0)
if args[:1] != ["sbom"]:
    sys.stderr.write("unsupported\n")
    sys.exit(2)
for need in ("--skip-db-update", "--offline-scan", "--cache-dir"):
    if need not in args:
        sys.stderr.write("missing %s\n" % need)
        sys.exit(2)
doc = json.load(open(args[-1]))
comps = doc.get("components") or []
oscomp = [c for c in comps if c.get("type") == "operating-system"]
pk = [c for c in comps if c.get("type") == "library"]
if not oscomp or not pk or not all(c.get("purl", "").startswith(("pkg:rpm/", "pkg:deb/")) for c in pk):
    sys.stderr.write("bad sbom\n")
    sys.exit(3)
if not all(any(p["name"] == "aquasecurity:trivy:SrcName" for p in c.get("properties", [])) for c in pk):
    sys.stderr.write("no SrcName\n")
    sys.exit(3)
json.dump({"sbom_ok": True}, open(os.path.join(HERE, "last_sbom.json"), "w"))
vulns = []
for c in pk:
    n = c["name"]
    if n == "bash" and not os.path.exists(os.path.join(HERE, "fixed_bash")):
        vulns.append({"VulnerabilityID": "CVE-2014-6271", "PkgName": n, "InstalledVersion": c["version"],
                      "FixedVersion": "4.3-30", "Status": "fixed", "Severity": "CRITICAL", "Title": "Shellshock",
                      "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2014-6271"})
    if n.startswith(("openssl", "libssl")):
        vulns.append({"VulnerabilityID": "CVE-2099-1001", "PkgName": n, "InstalledVersion": c["version"],
                      "FixedVersion": "9.9", "Status": "fixed", "Severity": "HIGH", "Title": "test high"})
    if n.startswith(("glibc", "libc6", "libc-bin")):
        vulns.append({"VulnerabilityID": "CVE-2099-1002", "PkgName": n, "InstalledVersion": c["version"],
                      "FixedVersion": "", "Status": "affected", "Severity": "CRITICAL", "Title": "test unfixed"})
for need in ("--scanners", "--list-all-pkgs=false"):
    if need not in args:
        sys.stderr.write("missing %s\n" % need)
        sys.exit(2)
if os.path.exists(os.path.join(HERE, "oom")):            # simulate the kernel killing Trivy
    sys.exit(137)
out = args[args.index("--output") + 1] if "--output" in args else None
if "template" in args:
    tpl = args[args.index("--template") + 1]
    if "range .Vulnerabilities" not in tpl or 'printf "%q"' not in tpl:
        sys.stderr.write("bad template\n")
        sys.exit(2)
    q = json.dumps
    text = "".join("V\t" + "\t".join(q(v.get(k, "")) for k in ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion",
                                                               "Status", "Severity", "Title", "PrimaryURL")) + "\n" for v in vulns)
else:
    text = json.dumps({"SchemaVersion": 2, "Metadata": {"OS": {"Family": oscomp[0]["name"], "Name": oscomp[0]["version"]}},
                       "Results": [{"Target": "os", "Class": "os-pkgs", "Vulnerabilities": vulns}]})
os.makedirs(os.path.join(args[args.index("--cache-dir") + 1], "fanal"), exist_ok=True)   # scan cache the runner trims
if out:
    open(out, "w").write(text)
else:
    print(text)
