"""1.6.5 cross-process leases: a heavy security check started from the console while the collector runs the same check
on the same server (or the other way round) is refused as "busy" instead of running twice; leases expire.
Run: python3 tests/v165_lease_test.py"""
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v165lease_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import secscan  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def main():
    t1 = mdb.try_lease("vuln:s1", 60)
    check("first lease granted", bool(t1))
    check("second holder refused", mdb.try_lease("vuln:s1", 60) is None)
    check("other name independent", bool(mdb.try_lease("vuln:s2", 60)))
    mdb.release_lease("vuln:s1", "not-mine")
    check("release needs the holder's token", mdb.try_lease("vuln:s1", 60) is None)
    mdb.release_lease("vuln:s1", t1)
    t2 = mdb.try_lease("vuln:s1", 60)
    check("free again after release", bool(t2))
    conn = mdb.connect()
    conn.execute("UPDATE meta SET v=? WHERE k='lease:vuln:s1'", ("%d:%s" % (int(time.time()) - 1, t2),))
    conn.commit()
    conn.close()
    check("expired lease can be taken (crashed holder)", bool(mdb.try_lease("vuln:s1", 60)))

    calls = []
    secscan._vuln_run = lambda server, force=True: calls.append(server["id"]) or {"ok": 1}
    srv = {"id": "lin-9", "conn_type": "ssh"}
    hold = mdb.try_lease("vuln:lin-9", 60)
    r = secscan.vuln_run(srv)
    check("scan refused while the same check runs elsewhere", r.get("busy") and not calls, (r, calls))
    conn = mdb.connect()
    stored = mdb.get_meta(conn, "vuln:lin-9")
    conn.close()
    check("refusal does not overwrite the last result", stored is None, stored)
    mdb.release_lease("vuln:lin-9", hold)
    r = secscan.vuln_run(srv)
    check("runs once the other run is done", r.get("ok") == 1 and calls == ["lin-9"], (r, calls))
    check("lease released after the run", bool(mdb.try_lease("vuln:lin-9", 60)))
    secscan._audit_run = lambda server: (_ for _ in ()).throw(RuntimeError("boom"))
    try:
        secscan.audit_run(srv)
    except RuntimeError:
        pass
    check("lease released when the check fails", bool(mdb.try_lease("lynis:lin-9", 60)))
    import storage
    hold = mdb.try_lease("storage", 60)
    r = storage.run(force=True)
    check("storage clean-up refused while another pass runs", r.get("busy") and r.get("freed") == 0, r)
    mdb.release_lease("storage", hold)
    r = storage.run(force=True)
    check("storage clean-up runs afterwards", not r.get("busy") and "deleted" in r, sorted(r)[:5])
    print("%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
