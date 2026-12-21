#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.50.2 regression checks:
  - a monitoring screen bound to a group (screens.Within scope) returns data instead of a 500 (AttributeError);
  - the floating assistant draws its auto-read icon when it opens;
  - the AI Ops list shows how long ago a finding was last seen (elapsed seconds), not the age of the Unix epoch.
  python3 tests/v2502_fix_test.py
"""
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v2502_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_PASS": "Pass-v2502-test"})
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
    import webapp
    import screens
    conn = mdb.connect()
    conn.execute("INSERT INTO groups(name, parent_id, sort) VALUES('站点甲', NULL, 1)")
    gid = conn.execute("SELECT id FROM groups WHERE name='站点甲'").fetchone()[0]
    conn.execute("INSERT INTO groups(name, parent_id, sort) VALUES('站点甲-机房', ?, 2)", (gid,))
    conn.commit()
    if hasattr(screens, "group_scope"):           # group-bound screens (commercial edition)
        scope = screens.group_scope(conn, None, gid)
        check("group scope is a Within limited to the group and its sub-groups",
              isinstance(scope, screens.Within) and len(scope.gids) == 2, getattr(scope, "gids", scope))
    else:                                         # any scope object without platform_admin
        class Scope(object):
            everything, strict, username = False, True, ""

            def sees(self, obj):
                return True
        scope = Scope()
    conn.close()
    try:
        sites = webapp.get_sites(scope)
        ok, err = isinstance(sites, dict) and "sites" in sites and sites.get("tenants") == [], ""
    except Exception as e:          # before 2.50.2: AttributeError: 'Within' object has no attribute 'platform_admin'
        ok, err = False, "%s: %s" % (type(e).__name__, e)
    check("websites for a group-bound screen load (no AttributeError)", ok, err)
    try:
        data = screens.collect(scope, {"sites", "latest", "avail"}, cache_key="t:g%d" % gid)
        ok, err = isinstance(data, dict), ""
    except Exception as e:
        ok, err = False, "%s: %s" % (type(e).__name__, e)
    check("screen data for a group-bound screen collects", ok, err)
    src = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
    check("get_sites reads platform_admin safely", 'getattr(scope, "platform_admin", False)' in src)

    js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
    check("AI Ops list passes elapsed seconds to fmtAgo", "M.fmtAgo(M.nowSec() - x.last_seen))}</span>" in js)
    check("no fmtAgo call passes a raw timestamp", not re.search(r"fmtAgo\(x\.last_seen\)", js))
    aid = open(os.path.join(ROOT, "static", "aiassist.js"), encoding="utf-8").read()
    build = aid[aid.index("function build()"):aid.index("function voiceButtons()")]
    check("drawer is registered before its voice buttons are drawn (auto-read icon not empty)",
          "S.el = el;" in build and build.index("S.el = el;") < build.index("  voiceButtons();"))
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    check("fmtAgo still formats elapsed seconds", "function fmtAgo(sec)" in app)

    v = mdb.VERSION
    for path, pat in (("hostagent.py", r'^AGENT_VERSION = "([^"]+)"'), (os.path.join("agent", "monitor_agent.py"), r'^VERSION = "([^"]+)"')):
        p = os.path.join(ROOT, path)
        if os.path.exists(p):
            m = re.search(pat, open(p, encoding="utf-8").read(), re.M)
            check("%s version matches the platform (%s)" % (path, v), m and m.group(1) == v, m and m.group(1))
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
