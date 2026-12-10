#!/usr/bin/env python3
"""Licence v2 (1.6.2): bound offline to one installation.

  request code round trip, typo detection; v2 licence verifies with the domain prefix and is unreadable as v1;
  bound on the right install + factors; 1 changed factor tolerated; 2 changed -> 14-day grace then Free; another
  install refused on import and Free if forced into the database; subscription expiry; perpetual covers releases up
  to updates_until only; built-in and imported revocation lists (signed, older list refused, forged refused);
  release: licence removed, code verified by vendor against the request's secret hash, released ID cannot be
  re-imported, a later request carries a new secret hash; v1 licences still work (unbound warning); licensee line;
  CLI issue --request / release-check / revoke; console API: request code, release needs re-verification.

  python3 tests/license2_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import check, R  # noqa: E402

WORK = tempfile.mkdtemp(prefix="lic2_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "lic2-" + "s" * 30,
                   "MONITOR_LICENSE_FACTORS": "mid-A,mac-A,disk-A"})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import licensing as L  # noqa: E402
import license_tool  # noqa: E402

key = license_tool.keygen(1024)
N, D = key["n"], key["d"]
L.PUBLIC_N = N
KEYFILE = os.path.join(WORK, "k.json")
json.dump({"type": "opspulse-vendor-key", "n": str(N), "e": 65537, "d": str(D)}, open(KEYFILE, "w"))


def lic2(req, **kw):
    r = L.decode_code(req, "OPREQ2-")
    p = {"id": kw.pop("id", "T-1"), "licensee": "ACME Pty Ltd", "email": "", "edition": "pro", "max_nodes": 50,
         "issued": "2026-12-10", "expires": "", "support_until": "", "v": 2, "install": r["install"], "factors": r["factors"],
         "term": "perpetual", "updates_until": "2027-12-10"}
    p.update(kw)
    return L.encode_v2(p, N, D)


def factors(s):
    os.environ["MONITOR_LICENSE_FACTORS"] = s


def main():
    conn = mdb.connect()
    req = L.request_code(conn)
    r = L.decode_code(req, "OPREQ2-")
    check("request code carries only install, factor hashes, secret hash, version, object count",
          set(r) == {"install", "factors", "sh", "version", "nodes"} and len(r["factors"]) == 3 and r["install"].startswith("OPI-"), r)
    check("request code typo detected", _raises(lambda: L.decode_code(req[:-3] + "zzz", "OPREQ2-")))
    check("install identity stable", L.request_code(conn) == req)

    t = lic2(req)
    check("v2 licence parses with v=2", L.parse(t).get("v") == 2)
    check("v2 licence is not a v1 block (older releases cannot read it)", "BEGIN OPSPULSE LICENSE V2" in t
          and _raises(lambda: L.parse(t.replace(" V2-----", "-----"))))
    check("a v2 signature cannot be reused under the v1 header", _raises(lambda: L.parse(
        t.replace(" V2-----", "-----").split("\n")[0] + "\n" + "\n".join(t.split("\n")[1:-2]) + "\n-----END OPSPULSE LICENSE-----")))
    L.install(conn, t)
    st = L.status(conn)
    check("bound licence active", st["edition"] == "pro" and st["bound"] and st["format"] == 2 and not st["error"], st)
    check("licensee line", L.licensee_line(conn) == "授权给 ACME Pty Ltd")

    factors("mid-A,mac-B,disk-A")
    st = L.status(conn)
    check("one hardware change tolerated", st["edition"] == "pro" and st["bound"] and not st["warn"], st)
    factors("mid-A,mac-B,disk-B")
    now = time.time()
    st = L.status(conn, now=now)
    check("two changes: grace period with warning", st["edition"] == "pro" and st.get("grace_days_left") == 14 and "14 天" in st["warn"], st)
    st = L.status(conn, now=now + 15 * 86400)
    check("after grace: Free edition, monitoring continues for 5", st["edition"] == "free" and st["max_nodes"] == 5 and "宽限期已过" in st["error"])
    factors("mid-A,mac-A,disk-A")
    st = L.status(conn, now=now + 16 * 86400)
    check("hardware back: licence active again, grace reset", st["edition"] == "pro" and not mdb.get_meta(conn, "license_mismatch_since"))

    # another installation
    other = _other_request()
    t_other = lic2(other, id="T-OTHER")
    check("licence for another installation refused on import", _raises(lambda: L.install(conn, t_other), "另一个安装"))
    mdb.set_meta(conn, "license", t_other)
    conn.commit()
    st = L.status(conn)
    check("copied into the database anyway: Free edition", st["edition"] == "free" and "不是签发给这个安装" in st["error"])
    factors("mid-X,mac-X,disk-B")
    check("wrong hardware refused on import", _raises(lambda: L.install(conn, t), "硬件"))
    factors("mid-A,mac-A,disk-A")

    # terms
    L.install(conn, lic2(req, id="T-SUB", term="subscription", expires="2026-12-31", updates_until=""))
    check("subscription active before expiry", L.status(conn, today=_d("2026-12-30"))["edition"] == "pro")
    check("subscription expired -> Free", L.status(conn, today=_d("2027-01-01"))["edition"] == "free")
    L.install(conn, lic2(req, id="T-OLDUPD", updates_until="2026-06-30"))
    st = L.status(conn)
    check("perpetual: release newer than updates_until -> Free with explanation", st["edition"] == "free" and "更新期" in st["error"])
    L.install(conn, lic2(req, id="T-PERP"))
    check("perpetual within updates period", L.status(conn)["edition"] == "pro" and L.status(conn)["term"] == "perpetual")

    # revocation
    L.REVOKED_BUILTIN.add("T-PERP")
    check("built-in revocation -> Free", "吊销" in L.status(conn)["error"])
    L.REVOKED_BUILTIN.discard("T-PERP")
    rl = L.encode_revocations(["T-PERP", "X"], N, D, issued="2026-12-10")
    L.import_revocations(conn, rl)
    check("imported signed revocation list -> Free", L.status(conn)["edition"] == "free")
    check("revoked licence cannot be imported", _raises(lambda: L.install(conn, lic2(req, id="T-PERP")), "吊销"))
    check("older revocation list refused", _raises(lambda: L.import_revocations(conn, L.encode_revocations([], N, D, issued="2026-12-01")), "旧"))
    forged = L.encode_revocations([], *(lambda k: (k["n"], k["d"]))(license_tool.keygen(1024)))
    check("forged revocation list refused", _raises(lambda: L.import_revocations(conn, forged), "签名"))
    L.import_revocations(conn, L.encode_revocations([], N, D, issued="2026-12-11"))     # newer, empty

    # release
    L.install(conn, lic2(req, id="T-MOVE"))
    code, lid = L.release(conn)
    check("release removes the licence, Free edition", lid == "T-MOVE" and L.status(conn)["edition"] == "free" and code.startswith("OPREL2-"))
    rr = L.verify_release(code, r["sh"], r["install"], "T-MOVE")
    check("vendor verifies the release code against the request", rr["id"] == "T-MOVE")
    check("release code against another request's hash refused", _raises(lambda: L.verify_release(code, "0" * 32), "不匹配"))
    check("released licence cannot be re-imported here", _raises(lambda: L.install(conn, lic2(req, id="T-MOVE")), "释放"))
    r2 = L.decode_code(L.request_code(conn), "OPREQ2-")
    check("after release the request carries a new secret hash (same install)", r2["sh"] != r["sh"] and r2["install"] == r["install"])
    check("old release code no longer matches the new secret", _raises(lambda: L.verify_release(code, r2["sh"])))

    # v1 compatibility
    v1 = L.encode({"id": "OLD-1", "licensee": "Old Co", "email": "", "edition": "enterprise", "max_nodes": 0,
                   "issued": "2026-01-01", "expires": "", "support_until": ""}, N, D)
    L.install(conn, v1)
    st = L.status(conn)
    check("v1 licence still works, marked unbound", st["edition"] == "enterprise" and st["format"] == 1 and not st["bound"] and "旧版" in st["warn"])

    # CLI
    req3 = L.request_code(conn)
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "license_tool.py"), "issue", "--key", KEYFILE, "--request", req3,
                          "--licensee", "CLI Co", "--edition", "pro", "--nodes", "10", "--id", "CLI-1"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ))
    text = out.stdout.decode()
    p = L.parse(text) if "V2" in text else {}
    check("CLI issue --request signs a v2 perpetual licence with one year of updates", p.get("v") == 2 and p.get("term") == "perpetual"
          and p.get("updates_until", "") > "2027", out.stderr.decode()[-300:])
    L.install(conn, text)
    code3, _ = L.release(conn)
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "license_tool.py"), "release-check", "--code", code3, "--request", req3],
                         stdout=subprocess.PIPE, env=dict(os.environ))
    check("CLI release-check", out.returncode == 0 and "通过" in out.stdout.decode())
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "license_tool.py"), "revoke", "--key", KEYFILE, "--ids", "A,B"],
                         stdout=subprocess.PIPE, env=dict(os.environ))
    check("CLI revoke signs a list", L.parse_revocations(out.stdout.decode())["count"] == 2)
    conn.close()
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


def _other_request():
    """A request code from a different installation (fresh database)."""
    db = os.path.join(WORK, "other.db")
    code = ("import os,sys;sys.path.insert(0,%r);os.environ['MONITOR_DB']=%r;import monitor_db as m;m.DB_PATH=%r;m.init_db();"
            "import licensing as L;c=m.connect();print(L.request_code(c))") % (ROOT, db, db)
    return subprocess.run([sys.executable, "-c", code], stdout=subprocess.PIPE, env=dict(os.environ)).stdout.decode().strip()


def _d(s):
    import datetime
    return datetime.datetime.strptime(s, "%Y-%m-%d").date()


def _raises(fn, text=""):
    try:
        fn()
    except mdb.ValidationError as e:
        return text in str(e)
    return False


if __name__ == "__main__":
    sys.exit(main())
