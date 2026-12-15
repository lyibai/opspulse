"""1.6.3 cloud templates: every built-in template passes the template validator, each resource type has a display name,
"paid but unused" states (unattached disks, unbound IPs) count as idle, and the cloud big screen gets type names.
Run: python3 tests/cloudtpl_test.py"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="cloudtpl_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import clouds  # noqa: E402
import cloudmon  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def main():
    for p, t in clouds.BUILTIN.items():
        try:
            b = cloudmon.clean_template(json.loads(json.dumps(t)), p)
            err = None
        except Exception as e:  # noqa: BLE001
            b, err = {}, e
        check("builtin %s passes the validator" % p, err is None, err)
        types = [r.get("type") for r in b.get("resources") or []]
        check("builtin %s: unique types" % p, len(types) == len(set(types)), types)
        check("builtin %s: every type named zh+en" % p, all(r.get("name_zh") and r.get("name_en") for r in b.get("resources") or []))
        check("builtin %s: idle_status kept" % p,
              [r.get("idle_status") for r in b.get("resources") or []] == [r.get("idle_status") for r in t["resources"]])
    for p, need in (("aliyun", {"ecs", "rds", "redis", "slb", "disk", "eip"}), ("tencent", {"cvm", "cdb", "redis", "clb", "cbs", "eip"}),
                    ("aws", {"ec2", "rds", "elb", "elasticache", "ebs"}), ("azure", {"vm", "disk", "publicip", "lb", "redis", "sql"}),
                    ("baidu", {"bcc", "cds", "eip"}), ("oci", {"instance", "volume", "adb"})):
        have = {r["type"] for r in clouds.BUILTIN[p]["resources"]}
        check("builtin %s covers %s" % (p, sorted(need)), need <= have, sorted(have))
    for p in ("aliyun", "tencent", "aws"):
        db = [r for r in clouds.BUILTIN[p]["resources"] if r["type"] in ("rds", "cdb")][0]
        check("%s database type has metrics" % p, bool(db.get("metrics")))

    conn = mdb.connect()
    cloudmon.ensure_schema(conn)
    aid = cloudmon.save_account(conn, {"name": "tpl", "provider": "aliyun", "cred_ref": "role:", "regions": "cn-hangzhou"}, "admin")
    now = int(time.time())
    for rid, typ, raw, st in (("i-1", "ecs", "Running", "running"), ("d-1", "disk", "Available", "unknown"),
                              ("d-2", "disk", "In_use", "running"), ("e-1", "eip", "Available", "unknown"), ("e-2", "eip", "InUse", "running")):
        cloudmon._upsert_res(conn, aid, rid, {"type": typ, "name": rid, "region": "cn-hangzhou", "status": st, "raw_status": raw}, None, now)
    conn.commit()
    meta = cloudmon.type_meta(conn, cloudmon.list_accounts(conn))
    check("type_meta names disk", meta.get((aid, "disk"), {}).get("zh") == "云盘", meta.get((aid, "disk")))
    check("type_meta idle states", meta.get((aid, "eip"), {}).get("idle") == ("Available",), meta.get((aid, "eip")))
    res = {r["res_id"]: r for r in cloudmon.resources(conn)}
    check("unattached disk is idle", res["d-1"]["idle"] is True)
    check("attached disk is not idle", res["d-2"]["idle"] is False)
    check("unbound EIP is idle", res["e-1"]["idle"] is True)
    check("bound EIP is not idle", res["e-2"]["idle"] is False)
    check("resource carries type names", res["d-1"]["type_name"] == "云盘" and res["d-1"]["type_name_en"] == "Disks",
          (res["d-1"]["type_name"], res["d-1"]["type_name_en"]))
    feed = cloudmon.screen_feed(conn, now=now)
    bt = {x[0]: x for x in feed["by_type"]}
    check("screen by_type carries names", bt.get("disk", [None] * 4)[2:] == ["云盘", "Disks"], bt.get("disk"))
    check("screen resources carry type names", all(r.get("type_name") for r in feed["resources"]), feed["resources"][:1])
    ov = cloudmon.overview(conn) if hasattr(cloudmon, "overview") else None
    if ov is not None:
        check("overview lists idle disks/IPs", {x["res_id"] for x in ov["idle"]} >= {"d-1", "e-1"}, ov["idle"])
    print("%d/%d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
