# -*- coding: utf-8 -*-
"""
Runner executed ON the vulnerability-scan node (v2.15.1): the monitoring server itself, or another Linux server with
enough memory (e.g. a second cloud server). The monitoring server sends this file's source over SSH and a JSON request on stdin;
the runner answers with one line  @@SCAN@@<json>.  Python 3.5+, standard library only. Read-only apart from its own
temporary files under /tmp and, for "update", the Trivy database in <dir>/trivy-cache.

Requests: {"mode": "status"} | {"mode": "scan", "sbom": {...}, "kev": [...], "min_mem": MB, "max": N, "engine": E}
          {"mode": "update"} | {"mode": "kev", "urls": [...]}
Engines (1.6.2): "trivy" (default), "grype" (Anchore Grype, <dir>/grype + <dir>/grype-db), "both" (results merged by
CVE + package), "auto" (whatever is present). Both read the same CycloneDX SBOM; nothing runs on the scanned server.
Why: Trivy maps its 1.9 GB database into memory; on a 1.7 GB server that exhausted RAM (03/12/2026). The scan now
refuses to start below the memory floor, runs inside a memory-capped systemd scope where available (only Trivy is
killed when it overruns), and Trivy prints a compact template instead of a 200+ MB JSON report.
"""
import ast
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

DIR = sys.argv[1] if len(sys.argv) > 1 else "/opt/opspulse-sectools"
TRIVY = os.path.join(DIR, "trivy")
CACHE = os.path.join(DIR, "trivy-cache")
GRYPE = os.path.join(DIR, "grype")                     # 1.6.2: Anchore Grype (optional second / alternative engine)
GRYPE_CACHE = os.path.join(DIR, "grype-db")
DBFILE = os.path.join(CACHE, "db", "trivy.db")
SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
TEMPLATE = ('{{- range . }}{{- range .Vulnerabilities }}V\t{{ printf "%q" .VulnerabilityID }}\t{{ printf "%q" .PkgName }}'
            '\t{{ printf "%q" .InstalledVersion }}\t{{ printf "%q" .FixedVersion }}\t{{ printf "%q" .Status }}'
            '\t{{ printf "%q" .Severity }}\t{{ printf "%q" .Title }}\t{{ printf "%q" .PrimaryURL }}\n{{ end }}{{ end }}')


def say(obj):
    sys.stdout.write("@@SCAN@@" + json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def meminfo():
    out = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("MemTotal", "MemAvailable"):
                    out[k] = int(v.split()[0]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return out.get("MemTotal"), out.get("MemAvailable")


def db_info():
    meta = {}
    try:
        with open(os.path.join(CACHE, "db", "metadata.json")) as f:
            meta = json.load(f)
    except (OSError, ValueError):
        pass
    size = os.path.getsize(DBFILE) if os.path.isfile(DBFILE) else 0
    return {"present": bool(size), "size_mb": size // (1024 * 1024), "updated": meta.get("UpdatedAt") or meta.get("DownloadedAt")}


def run(argv, timeout, stdin=None):
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL if stdin is None else stdin)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out, b"timeout after %ds" % timeout
    return p.returncode, out, err


def version():
    if not os.access(TRIVY, os.X_OK):
        return None
    rc, out, err = run([TRIVY, "--version"], 30)
    line = (out or b"").decode("utf-8", "replace").strip().splitlines()
    return line[0].replace("Version:", "").strip()[:40] if line else "?"


def capped(cap_mb):
    """Command prefix that runs Trivy at low priority inside a memory-capped scope when systemd allows it."""
    pre = ["nice", "-n", "19"]
    if os.geteuid() == 0 and shutil.which("systemd-run"):
        probe = ["systemd-run", "--scope", "--quiet", "-p", "MemoryMax=%dM" % cap_mb, "true"]
        if run(probe, 20)[0] == 0:
            return ["systemd-run", "--scope", "--quiet", "-p", "MemoryMax=%dM" % cap_mb] + pre, True
        probe[4] = "MemoryLimit=%dM" % cap_mb                       # older systemd (CentOS 7)
        if run(probe, 20)[0] == 0:
            return ["systemd-run", "--scope", "--quiet", "-p", "MemoryLimit=%dM" % cap_mb] + pre, True
    return pre, False


def need_mb(min_mem):
    db = db_info()["size_mb"]
    return max(int(min_mem or 1536), 512 + db // 2)


def lock():
    f = open(os.path.join(tempfile.gettempdir(), "monitor-trivy-%d.lock" % os.geteuid()), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def grype_env():
    env = dict(os.environ)
    env.update({"GRYPE_DB_CACHE_DIR": GRYPE_CACHE, "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                "GRYPE_DB_VALIDATE_AGE": "false"})
    return env


def grype_version():
    if not os.access(GRYPE, os.X_OK):
        return None
    rc, out, err = run_env([GRYPE, "version"], 30, grype_env())
    for line in (out or b"").decode("utf-8", "replace").splitlines():
        if line.lower().startswith("version:"):
            return line.split(":", 1)[1].strip()[:40]
    return "?"


def grype_db():
    """Grype keeps <cache>/<schema>/vulnerability.db (+ metadata.json / import.json)."""
    best = None
    try:
        for d in os.listdir(GRYPE_CACHE):
            f = os.path.join(GRYPE_CACHE, d, "vulnerability.db")
            if os.path.isfile(f) and (best is None or os.path.getmtime(f) > os.path.getmtime(best)):
                best = f
    except OSError:
        pass
    if not best:
        return {"present": False, "size_mb": 0, "updated": None}
    meta = {}
    for name in ("metadata.json", "import.json"):
        try:
            with open(os.path.join(os.path.dirname(best), name)) as f:
                meta = json.load(f)
                break
        except (OSError, ValueError):
            continue
    upd = meta.get("built") or meta.get("Built") or meta.get("timestamp")
    if not upd:
        upd = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime(best)))
    return {"present": True, "size_mb": os.path.getsize(best) // (1024 * 1024), "updated": upd}


def run_env(argv, timeout, env):
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out, b"timeout after %ds" % timeout
    return p.returncode, out, err


def status(req):
    total, avail = meminfo()
    return {"ok": True, "trivy": os.access(TRIVY, os.X_OK), "version": version(), "db": db_info(), "mem_total": total,
            "mem_avail": avail, "need": need_mb(req.get("min_mem")), "python": sys.version.split()[0], "dir": DIR,
            "grype": os.access(GRYPE, os.X_OK), "grype_version": grype_version(), "grype_db": grype_db()}


def engines_for(want):
    """Engines to run for the requested choice, or an error code."""
    t_ok = os.access(TRIVY, os.X_OK) and db_info()["present"]
    g_ok = os.access(GRYPE, os.X_OK) and grype_db()["present"]
    want = want or "trivy"
    if want == "auto":
        out = [e for e, ok in (("trivy", t_ok), ("grype", g_ok)) if ok]
        return out or None, None if out else ("notrivy" if not os.access(TRIVY, os.X_OK) and not os.access(GRYPE, os.X_OK) else "nodb")
    need = ["trivy", "grype"] if want == "both" else [want]
    for e in need:
        if e == "trivy" and not os.access(TRIVY, os.X_OK):
            return None, "notrivy"
        if e == "trivy" and not db_info()["present"]:
            return None, "nodb"
        if e == "grype" and not os.access(GRYPE, os.X_OK):
            return None, "nogrype"
        if e == "grype" and not grype_db()["present"]:
            return None, "nogrypedb"
    return need, None


GSEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "LOW", "UNKNOWN": "UNKNOWN"}


def parse_grype(doc):
    """Grype JSON -> rows (cid, pkg, installed, fixed, status, sev, title, url)."""
    rows = []
    for m in (doc or {}).get("matches") or []:
        v = m.get("vulnerability") or {}
        a = m.get("artifact") or {}
        vid = str(v.get("id") or "")
        cve = vid if vid.startswith("CVE-") else next((str(r.get("id")) for r in m.get("relatedVulnerabilities") or []
                                                       if str(r.get("id") or "").startswith("CVE-")), vid)
        fx = v.get("fix") or {}
        st = {"fixed": "fixed", "not-fixed": "affected", "wont-fix": "will_not_fix"}.get(fx.get("state"), fx.get("state") or "")
        urls = v.get("urls") or []
        rows.append((cve, str(a.get("name") or ""), str(a.get("version") or ""), ", ".join(fx.get("versions") or []), st,
                     GSEV.get(str(v.get("severity") or "Unknown").upper(), "UNKNOWN"), str(v.get("description") or "")[:200],
                     str(v.get("dataSource") or (urls[0] if urls else ""))))
    return rows


def _unq(s):
    try:
        v = ast.literal_eval(s)
        return v if isinstance(v, str) else str(v)
    except (ValueError, SyntaxError):
        return s.strip('"')


def scan(req):
    engines, err_code = engines_for(req.get("engine"))
    if not engines:
        return {"error": err_code}
    total, avail = meminfo()
    need = need_mb(req.get("min_mem"))
    if avail is not None and avail < need:
        return {"error": "lowmem", "mem_avail": avail, "mem_total": total, "need": need}
    lk = lock()
    if lk is None:
        return {"error": "busy"}
    work = tempfile.mkdtemp(prefix="monscan-")
    try:
        sbom = os.path.join(work, "sbom.cdx.json")
        with open(sbom, "w") as f:
            json.dump(req["sbom"], f)
        cap = max(512, (avail or need) - 256)
        pre, scoped = capped(cap)
        t0 = time.time()
        merged, order, used = {}, [], []
        for eng in engines:
            if eng == "trivy":
                out = os.path.join(work, "out.txt")
                argv = pre + [TRIVY, "sbom", "--cache-dir", CACHE, "--skip-db-update", "--offline-scan", "--scanners", "vuln",
                              "--list-all-pkgs=false", "--format", "template", "--template", TEMPLATE, "--quiet",
                              "--timeout", "10m", "--output", out, sbom]
                rc, o, err = run(argv, 900)
                if rc != 0:
                    msg = (err or o or b"").decode("utf-8", "replace").strip().splitlines()
                    killed = rc in (137, -9) or any("oom" in x.lower() or "killed" in x.lower() for x in msg[-3:])
                    if len(engines) == 1:
                        return {"error": "killed" if killed else "trivy", "rc": rc, "detail": (msg[-1] if msg else "")[:300],
                                "scoped": scoped, "cap": cap}
                    continue
                rows = []
                with open(out, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if not line.startswith("V\t"):
                            continue
                        p = line.rstrip("\n").split("\t")[1:]
                        if len(p) >= 8:
                            rows.append(tuple(_unq(x) for x in p[:8]))
            else:
                out = os.path.join(work, "grype.json")
                argv = pre + [GRYPE, "sbom:" + sbom, "-o", "json", "--file", out, "-q"]
                rc, o, err = run_env(argv, 900, grype_env())
                if rc != 0 or not os.path.isfile(out):
                    msg = (err or o or b"").decode("utf-8", "replace").strip().splitlines()
                    if len(engines) == 1:
                        return {"error": "grype", "rc": rc, "detail": (msg[-1] if msg else "")[:300], "scoped": scoped, "cap": cap}
                    continue
                with open(out, encoding="utf-8", errors="replace") as f:
                    rows = parse_grype(json.load(f))
            used.append(eng)
            for cid, pkg, inst, fixed, st, sev, title, url in rows:
                if not cid:
                    continue
                key = (cid, pkg)
                sev = sev.upper() or "UNKNOWN"
                cur = merged.get(key)
                if cur is None:
                    merged[key] = [cid, pkg, inst, fixed, st, sev, title, url, [eng]]
                    order.append(key)
                else:                                        # same finding from the other engine: keep the more severe /
                    if SEV.get(sev, 9) < SEV.get(cur[5], 9):  # the one with a fix, remember both sources
                        cur[5] = sev
                    if not cur[3] and fixed:
                        cur[3], cur[4] = fixed, st
                    if not cur[6] and title:
                        cur[6] = title
                    if eng not in cur[8]:
                        cur[8].append(eng)
        if not used:
            return {"error": "engines", "detail": ", ".join(engines)}
        kevs = set(req.get("kev") or [])
        rows = [tuple(merged[k][:8]) + (merged[k][0] in kevs, merged[k][8]) for k in order]
        counts = {s: 0 for s in SEV}
        for r in rows:
            counts[r[5] if r[5] in counts else "UNKNOWN"] += 1
        rows.sort(key=lambda r: (not r[8], SEV.get(r[5], 9), not r[3], r[0]))
        top = [{"id": r[0], "pkg": r[1][:80], "installed": r[2][:60], "fixed": r[3][:80], "status": r[4][:20],
                "sev": r[5], "title": r[6][:160], "url": r[7][:200], "kev": r[8], "src": r[9]} for r in rows[:int(req.get("max") or 2000)]]
        return {"ok": True, "vulns": top, "total": len(rows), "counts": counts, "kev": sum(1 for r in rows if r[8]),
                "fixable": sum(1 for r in rows if r[3]), "seconds": int(time.time() - t0), "scoped": scoped,
                "version": version() if "trivy" in used else None, "db": db_info().get("updated") if "trivy" in used else None,
                "grype_version": grype_version() if "grype" in used else None,
                "grype_db": grype_db().get("updated") if "grype" in used else None, "engines": used,
                "only_trivy": sum(1 for r in rows if r[9] == ["trivy"]), "only_grype": sum(1 for r in rows if r[9] == ["grype"])}
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _trim_cache()
        lk.close()


def _trim_cache():
    """Keep only the vulnerability database in the cache folder (scan caches grow otherwise)."""
    try:
        for name in os.listdir(CACHE):
            if name != "db":
                p = os.path.join(CACHE, name)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
    except OSError:
        pass


def update(req):
    """Download / refresh the databases of the engines that are present (Trivy, Grype)."""
    has_t, has_g = os.access(TRIVY, os.X_OK), os.access(GRYPE, os.X_OK)
    if not has_t and not has_g:
        return {"error": "notrivy"}
    lk = lock()
    if lk is None:
        return {"error": "busy"}
    try:
        ok, details = True, []
        if has_t:
            rc, o, err = run(["nice", "-n", "19", TRIVY, "image", "--download-db-only", "--cache-dir", CACHE, "--quiet"], 1200)
            msg = (err or o or b"").decode("utf-8", "replace").strip().splitlines()
            ok = ok and rc == 0
            if rc != 0:
                details.append("Trivy: " + (msg[-1] if msg else "")[:240])
        if has_g:
            env = grype_env()
            env["GRYPE_DB_AUTO_UPDATE"] = "true"
            rc, o, err = run_env(["nice", "-n", "19", GRYPE, "db", "update"], 1200, env)
            msg = (err or o or b"").decode("utf-8", "replace").strip().splitlines()
            ok = ok and rc == 0
            if rc != 0:
                details.append("Grype: " + (msg[-1] if msg else "")[:240])
        return {"ok": ok, "error": "" if ok else "update", "detail": "; ".join(details)[:300], "db": db_info(), "grype_db": grype_db()}
    finally:
        lk.close()


def kev(req):
    for url in req.get("urls") or []:
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "opspulse"}), timeout=40)
            data = json.loads(r.read(40 * 1024 * 1024).decode("utf-8"))
            v = data.get("vulnerabilities") or []
            if v:
                return {"ok": True, "url": url, "vulnerabilities": [
                    {k: x.get(k) for k in ("cveID", "vulnerabilityName", "dateAdded", "knownRansomwareCampaignUse")} for x in v]}
        except Exception:
            continue
    return {"error": "kev"}


def main():
    try:
        req = json.loads(sys.stdin.read() or "{}")
        say({"status": status, "scan": scan, "update": update, "kev": kev}[req.get("mode", "status")](req))
    except Exception as e:                       # always answer in the protocol
        say({"error": "runner", "detail": "%s: %s" % (type(e).__name__, e)})


if __name__ == "__main__":
    main()
