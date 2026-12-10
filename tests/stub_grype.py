#!/usr/bin/env python3
"""Stand-in for Anchore Grype in tests. Implements: grype version | grype db update | grype sbom:<file> -o json --file F -q
Reports from the CycloneDX SBOM the platform sends:
  bash      -> GHSA-shellshock (related CVE-2014-6271) Critical, fix 4.3-30   (also found by the Trivy stub)
  openssl*  -> CVE-2099-1001 Medium, fix 9.9                                   (Trivy stub says HIGH: merge keeps HIGH)
  curl      -> CVE-2099-2001 High, fix 8.0                                     (only Grype)
The database must be under $GRYPE_DB_CACHE_DIR and auto update must be off for scans."""
import json
import os
import sys

args = sys.argv[1:]
cache = os.environ.get("GRYPE_DB_CACHE_DIR", "")
if args[:1] == ["version"]:
    print("Application:   grype\nVersion:       0.86.1")
    sys.exit(0)
if args[:2] == ["db", "update"]:
    os.makedirs(os.path.join(cache, "6"), exist_ok=True)
    open(os.path.join(cache, "6", "vulnerability.db"), "w").write("db")
    json.dump({"built": "2026-12-09T00:00:00Z"}, open(os.path.join(cache, "6", "import.json"), "w"))
    sys.exit(0)
if not args or not args[0].startswith("sbom:"):
    sys.stderr.write("unsupported\n")
    sys.exit(2)
if os.environ.get("GRYPE_DB_AUTO_UPDATE") != "false" or not os.path.isfile(os.path.join(cache, "6", "vulnerability.db")):
    sys.stderr.write("db missing or auto update on\n")
    sys.exit(3)
doc = json.load(open(args[0][5:]))
m = []
for c in doc.get("components") or []:
    if c.get("type") != "library":
        continue
    n, v = c["name"], c["version"]
    art = {"name": n, "version": v, "type": "deb"}
    if n == "bash":
        m.append({"vulnerability": {"id": "GHSA-xxxx-shell", "severity": "Critical", "fix": {"versions": ["4.3-30"], "state": "fixed"},
                                    "dataSource": "https://github.com/advisories/GHSA-xxxx-shell", "description": "Shellshock"},
                  "relatedVulnerabilities": [{"id": "CVE-2014-6271"}], "artifact": art})
    if n.startswith(("openssl", "libssl")):
        m.append({"vulnerability": {"id": "CVE-2099-1001", "severity": "Medium", "fix": {"versions": ["9.9"], "state": "fixed"},
                                    "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2099-1001"}, "artifact": art})
    if n == "curl":
        m.append({"vulnerability": {"id": "CVE-2099-2001", "severity": "High", "fix": {"versions": ["8.0"], "state": "fixed"},
                                    "description": "only grype"}, "artifact": art})
out = args[args.index("--file") + 1]
json.dump({"matches": m, "descriptor": {"name": "grype"}}, open(out, "w"))
