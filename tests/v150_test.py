#!/usr/bin/env python3
"""1.5.0 long-term trends (sandbox only).

  * rollups: hourly / daily summaries built from 400 days of snapshots and website checks, backfill in steps,
    averages and peaks match the raw data, availability, purge by hourly_days / daily_years, orphans removed
  * reading: resolution picked by span (raw / 10 min / hour / day), coarser data when the finer kind has expired,
    the unsummarised tail reaches "now", summary over a span
  * settings: new limits, view_default / fy_start validation, session carries the default view
  * API: /api/trend (server, website, summary only, bad span, scope), /api/trend/summary (scope), alert history 3 years,
    big-screen trend widgets for 7 days / 1 year
  * front end: analysis page and period picker are served and wired

  python3 tests/v150_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="v150_")
PORT = 8971
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
from v218_test import Client, check, R, wait_port  # noqa: E402
import v218_test  # noqa: E402
v218_test.PORT = PORT
os.environ.update({"MONITOR_DB": DB, "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})   # the import set its own

DAY = 86400


def seed(mdb):
    mdb.DB_PATH = DB
    if os.path.exists(DB):
        os.remove(DB)
    mdb.init_db()
    conn = mdb.connect()
    now = int(time.time())
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.execute("INSERT INTO groups(id,name,parent_id,sort,created_at,updated_at) VALUES(1,'北京',NULL,10,?,?)", (now, now))
    conn.execute("INSERT INTO groups(id,name,parent_id,sort,created_at,updated_at) VALUES(2,'悉尼',NULL,20,?,?)", (now, now))
    for sid, g in (("bj-app", 1), ("syd-db", 2), ("gone", 1)):
        conn.execute("INSERT INTO servers(id,name,host,group_id,created_at,updated_at) VALUES(?,?,?,?,?,?)", (sid, sid.upper(), "h", g, now, now))
    conn.execute("INSERT INTO sites(id,name,url,group_id,enabled,notify,created_at) VALUES(1,'门户','https://a.example',1,1,0,?)", (now,))
    rows, checks = [], []
    t = now - 400 * DAY
    while t < now:
        h = (t // 3600) % 24
        for sid, base in (("bj-app", 30), ("syd-db", 60), ("gone", 10)):
            ok = 0 if (sid == "syd-db" and (t // 3600) % 97 == 0) else 1
            m = {"cpu_pct": base + h, "mem_pct": base / 2.0, "disk_pct": "71%", "net_rx_rate": 1000.0 * h, "load1": 0.5}
            rows.append((t, sid, ok, json.dumps(m) if ok else None))
        checks.append((t, 1, 0 if (t // 3600) % 50 == 0 else 1, 200, 100 + h, None, ""))
        t += 1800
    conn.executemany("INSERT INTO snapshots(ts,server_id,ok,m) VALUES(?,?,?,?)", rows)
    conn.executemany("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,?,?,?,?,?)", checks)
    conn.executemany("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     [(now - d * DAY, "bj-app", "cpu", "crit" if d % 2 else "warn", "fire", "CPU") for d in range(1, 900, 7)])
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                 (now - 3 * DAY, "site:1", "down", "crit", "fire", "down"))
    for u, role, allg in (("admin", "admin", 1), ("bjv", "viewer", 0)):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,?)",
                     (u, mdb.hash_password("Pass-%s-12345" % u), role, now, allg))
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(1,'bjv','view')")
    mdb.set_meta(conn, "storage", json.dumps({"snapshot_days": 365}))
    conn.commit()
    conn.close()
    return now


def main():
    import monitor_db as mdb
    import rollup
    import storage
    now = seed(mdb)
    conn = mdb.connect()
    # ---------------- the product carries no showroom
    r = subprocess.run([sys.executable, "-c", "import demo, json; print(json.dumps([demo.DEMO, demo.status(), demo.post_denied('demo', '/api/me/password', {})]))"],
                       cwd=ROOT, env=dict(os.environ, MONITOR_DEMO="1"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    check("MONITOR_DEMO=1 without the add-on changes nothing", r.stdout.strip() == json.dumps([False, {"installed": False, "on": False, "wanted": True}, None])
          and "not installed" in r.stderr, (r.stdout, r.stderr))
    check("no showroom code or data in the product", not os.path.exists(os.path.join(ROOT, "tools", "demo_reset.py")) and
          "泛宸" not in open(os.path.join(ROOT, "demo.py"), encoding="utf-8").read())
    # ---------------- settings
    cfg = storage.load_settings(conn)
    check("defaults: hourly 365 d, daily 5 y, alerts 1095 d, view 72h, calendar year",
          (cfg["hourly_days"], cfg["daily_years"], cfg["alert_days"], cfg["view_default"], cfg["fy_start"]) == (365, 5, 1095, "72h", 1), cfg)
    for bad, word in (({"daily_years": 11}, "日汇总"), ({"hourly_days": 30}, "小时汇总"), ({"view_default": "9y"}, "默认查看"),
                      ({"fy_start": 13}, "财年")):
        try:
            storage.clean_settings(dict(cfg, **bad))
            check("settings reject " + word, False, "accepted")
        except mdb.ValidationError as e:
            check("settings reject " + word, word in str(e), e)
    ok = storage.clean_settings(dict(cfg, view_default="qtd", fy_start=7, daily_years=10, alert_days=3650, audit_days=3650))
    check("settings accept 10 years / FY July / quarter view", ok["daily_years"] == 10 and ok["fy_start"] == 7 and ok["view_default"] == "qtd")
    # ---------------- build
    cfg = storage.current(conn)
    runs = []
    for _ in range(8):
        runs.append(rollup.run(conn, now, cfg))
        if not runs[-1]["hours"] and not runs[-1]["days"]:
            break
    check("backfill runs in steps of at most 90 days", len(runs) >= 5 and runs[0]["hours"] <= 3 * 2 * 90 * 24 + 10, runs[:2])
    nh = conn.execute("SELECT COUNT(*) FROM rollups WHERE res=3600 AND kind='s' AND obj='bj-app'").fetchone()[0]
    nd = conn.execute("SELECT COUNT(*) FROM rollups WHERE res=86400 AND kind='s' AND obj='bj-app'").fetchone()[0]
    check("hourly summaries kept for 365 days", 364 * 24 <= nh <= 366 * 24, nh)
    check("daily summaries cover 400 days", 398 <= nd <= 401, nd)
    check("website summaries built", conn.execute("SELECT COUNT(*) FROM rollups WHERE kind='w' AND res=86400").fetchone()[0] >= 398)
    again = rollup.run(conn, now, cfg)
    check("second run has nothing to do", again["hours"] == 0 and again["days"] == 0 and again["purged"] == 0, again)
    # correctness against raw data: last 30 days
    a, b = now - 30 * DAY, now
    raw = conn.execute("SELECT COUNT(*), SUM(ok) FROM snapshots WHERE server_id='syd-db' AND ts>=? AND ts<?", (a, b)).fetchone()
    vals = [json.loads(r[0])["cpu_pct"] for r in conn.execute("SELECT m FROM snapshots WHERE server_id='syd-db' AND ok=1 AND ts>=? AND ts<?", (a, b))]
    sm = rollup.summary(conn, "s", ["syd-db"], a, b, now, cfg)["syd-db"]
    check("summary sample count matches raw", sm["n"] == raw[0], (sm["n"], raw[0]))
    check("availability matches raw", abs(sm["av"] - 100.0 * raw[1] / raw[0]) < 0.01, (sm["av"], raw))
    check("average matches raw", abs(sm["v"]["cpu_pct"][0] - sum(vals) / len(vals)) < 0.05, (sm["v"]["cpu_pct"], sum(vals) / len(vals)))
    check("peak matches raw", sm["v"]["cpu_pct"][1] == max(vals))
    check("disk '71%' strings parsed", sm["v"]["disk_pct"] == [71.0, 71.0])
    long = rollup.summary(conn, "s", ["bj-app"], now - 390 * DAY, now, now, cfg)["bj-app"]
    rawn = conn.execute("SELECT COUNT(*) FROM snapshots WHERE server_id='bj-app' AND ts>=?", (now - 390 * DAY,)).fetchone()[0]
    # the first partial day is older than the hourly retention: at most one day of samples (48) is not counted
    check("390-day summary (days + hours + raw tail) counts the samples", 0 <= rawn - long["n"] <= 48, (long["n"], rawn))
    # ---------------- resolution
    for span, want in ((DAY, 0), (3 * DAY, 0), (7 * DAY, 600), (60 * DAY, 3600), (365 * DAY, 86400)):
        s = rollup.series(conn, "s", "bj-app", now - span, now, now, cfg)
        check("span %d d -> resolution %d" % (span // DAY, want), s["res"] == want and s["points"], (s["res"], len(s["points"])))
    s = rollup.series(conn, "s", "bj-app", now - 30 * DAY, now, now, cfg)
    check("hourly series reaches the current hour", s["points"][-1]["ts"] >= now - 2 * 3600, s["points"][-1])
    check("rolled-up points carry average, peak and availability", "mx" in s["points"][0] and "av" in s["points"][0])
    old = rollup.series(conn, "s", "bj-app", now - 395 * DAY, now - 380 * DAY, now, cfg)
    check("span older than the hourly retention uses days", old["res"] == 86400 and len(old["points"]) >= 14, (old["res"], len(old["points"])))
    w = rollup.series(conn, "w", "1", now - 90 * DAY, now, now, cfg)
    check("website series has response time", w["res"] == 3600 and "ms" in w["points"][5], w["points"][5])
    # ---------------- purge / orphans
    small = dict(cfg, hourly_days=90, daily_years=1)
    rollup.run(conn, now, small)
    check("hourly purge follows hourly_days", conn.execute("SELECT MIN(ts) FROM rollups WHERE res=3600").fetchone()[0] >= now - 91 * DAY)
    check("daily purge follows daily_years", conn.execute("SELECT MIN(ts) FROM rollups WHERE res=86400").fetchone()[0] >= now - 367 * DAY)
    conn.execute("DELETE FROM servers WHERE id='gone'")
    conn.commit()
    storage.orphans(conn)
    conn.commit()
    check("summaries of a deleted server are removed", not conn.execute("SELECT 1 FROM rollups WHERE obj='gone'").fetchone())
    conn.close()
    # rebuild full data for the API part
    now = seed(mdb)
    conn = mdb.connect()
    cfg = storage.current(conn)
    for _ in range(8):
        r = rollup.run(conn, now, cfg)
        if not r["hours"]:
            break
    conn.close()
    # ---------------- API
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        wait_port(PORT)
        a, v, anon = Client(), Client(), Client()
        check("admin login", a.login("admin", "Pass-admin-12345")[0] == 200)
        v.login("bjv", "Pass-bjv-12345")
        st, ses = a.req("GET", "/api/session")
        check("session carries default view and year start", ses["user"]["trend"] == {"view": "72h", "fy_start": 1}, ses["user"].get("trend"))
        check("trend needs sign-in", anon.req("GET", "/api/trend?id=bj-app")[0] == 401)
        st, d = a.req("GET", "/api/trend?kind=server&id=bj-app&from=%d&to=%d" % (now - 365 * DAY, now))
        check("1-year trend: daily points", st == 200 and d["res"] == 86400 and 360 <= len(d["points"]) <= 367, (st, d.get("res"), len(d.get("points", []))))
        check("trend summary with alert counts", d["summary"]["alerts"]["crit"] + d["summary"]["alerts"]["warn"] >= 50 and d["summary"]["av"] == 100.0, d["summary"])
        check("trend reports oldest data and retention", d["oldest"] and d["oldest"] < now - 399 * DAY and d["kept"]["daily_years"] == 5)
        st, d = a.req("GET", "/api/trend?kind=site&id=1&from=%d&to=%d&points=0" % (now - 30 * DAY, now))
        check("website summary only", st == 200 and d["points"] == [] and 97 < d["summary"]["av"] < 99.5 and d["summary"]["alerts"]["crit"] == 1, d)
        check("bad span rejected", a.req("GET", "/api/trend?id=bj-app&from=%d&to=%d" % (now, now - 10))[0] == 400)
        check("scoped viewer cannot read another group's server", v.req("GET", "/api/trend?id=syd-db")[0] == 404)
        check("scoped viewer reads its own server", v.req("GET", "/api/trend?id=bj-app")[0] == 200)
        st, d = v.req("GET", "/api/trend/summary?from=%d&to=%d" % (now - 90 * DAY, now))
        check("summary page scoped", st == 200 and {x["id"] for x in d["servers"]} == {"bj-app", "gone"} and [x["id"] for x in d["sites"]] == [1],
              (st, str(d)[:300]))
        st, d = a.req("GET", "/api/trend/summary?from=%d&to=%d" % (now - 3 * 365 * DAY, now))
        check("3-year summary for everything", st == 200 and len([x for x in d["servers"] if x["n"]]) == 3 and all(x["av"] is not None for x in d["servers"] if x["n"]), str(d)[:300])
        st, d = a.req("GET", "/api/alerts/history?days=1095")
        check("alert history reaches 3 years", st == 200 and d["days"] == 1095 and len(d["incidents"]) >= 100, (st, d.get("days"), len(d.get("incidents", []))))
        st, d = a.req("GET", "/api/admin/storage")
        check("storage page lists views and summary rows", st == 200 and "qtd" in d["views"] and d["usage"]["rows"]["rollups"] > 1000, str(d)[:200])
        st, r = a.req("POST", "/api/admin/storage", dict(d["settings"], view_default="ytd", fy_start=7))
        check("save default view / financial year", st == 200, r)
        st, ses = a.req("GET", "/api/session")
        check("session follows the new default", ses["user"]["trend"] == {"view": "ytd", "fy_start": 7}, ses["user"].get("trend"))
        # big screens: long trend widgets
        st, r = a.req("POST", "/api/admin/screens", {"name": "年度趋势", "widgets": [
            {"type": "res_trend", "x": 0, "y": 0, "w": 12, "h": 6, "props": {"series": ["cpu", "mem"], "hours": "8760"}},
            {"type": "net_trend", "x": 12, "y": 0, "w": 12, "h": 6, "props": {"series": ["rx"], "hours": "168"}}]})
        check("screen with 1-year / 7-day trends saved", st == 200, r)
        st, d = a.req("GET", "/api/screens/%s/data" % r.get("id"))
        tr = d.get("trends") or {}
        check("screen data has 1-year daily trend", st == 200 and tr.get("8760", {}).get("step") == 86400 and
              sum(1 for x in tr["8760"]["series"]["cpu"] if x is not None) >= 360, str(tr)[:200])
        check("screen data has 7-day hourly trend", tr.get("168", {}).get("step") == 3600 and
              sum(1 for x in tr["168"]["series"]["rx"] if x is not None) >= 160)
        # front end wiring
        st, html = anon.req("GET", "/")
        html = html.decode("utf-8") if isinstance(html, bytes) else str(html)
        check("analysis page in navigation and loaded", 'data-route="analysis"' in html and "/static/analysis.js" in html and 'id="view-analysis"' in html)
        st, js = anon.req("GET", "/static/app.js")
        js = js.decode("utf-8")
        check("period picker covers month / quarter / year / custom / financial year",
              all(x in js for x in ("按月…", "按季度…", "按年…", "自定义…", "fyStart", "/api/trend?kind=")))
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
