#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v2.15.2 scheduling tests (sandbox; SSH on 127.0.0.1:2222 for the scan run at the end).
  schedule per check type (daily / weekly days / monthly day / manual, time window), blackout dates, maintenance
  windows, per-server and per-group policy (server wins, nearest group up the tree), next-run preview, conversion of
  v2.15.0/1 settings, validation, API + audit, one heavy check per server per pass with a gap, unchanged-system reuse.
  python3 tests/sched_test.py
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="sched_")
PORT = 8993
TOOLS = os.path.join(WORK, "sectools")
import harness as V          # noqa: E402
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_TERM_LOGS": os.path.join(WORK, "term_logs"), "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK,
                   "MONITOR_KEY": "/tmp/mt/opspulse_ed25519", "MONITOR_KNOWN_HOSTS": "/tmp/mt/known_hosts",
                   "MONITOR_SECTOOLS": TOOLS})
import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
import secsched as S          # noqa: E402
import secscan                # noqa: E402

V.PORT = PORT
RESULTS = []


def check(name, cond, info=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  ← " + str(info)[:500]))


def at(y, m, d, h):
    return time.mktime((y, m, d, h, 30, 0, 0, 0, -1))


def raises(fn, *a):
    try:
        fn(*a)
        return False
    except mdb.ValidationError:
        return True


def unit():
    wk = {"mode": "weekly", "days": [0, 3], "mday": 1, "start": 2, "end": 5}            # Mon, Thu 02–05
    mon = at(2026, 12, 7, 3)                      # Monday 03:30
    check("每周：周一 3 点可运行", S.slot_open(wk, mon))
    check("每周：周二不运行", not S.slot_open(wk, at(2026, 12, 8, 3)))
    check("时段外不运行", not S.slot_open(wk, at(2026, 12, 7, 6)))
    mo = {"mode": "monthly", "days": [], "mday": 15, "start": 0, "end": 24}
    check("每月 15 号", S.slot_open(mo, at(2026, 12, 15, 10)) and not S.slot_open(mo, at(2026, 12, 16, 10)))
    check("仅手动从不自动运行", not S.slot_open({"mode": "manual", "days": [], "mday": 1, "start": 0, "end": 24}, mon))
    nx = S.next_slot(wk, [], at(2026, 12, 8, 10))   # Tuesday → Thursday 02:00
    check("下次可运行：周四 2 点", time.localtime(nx).tm_wday == 3 and time.localtime(nx).tm_hour == 2, time.ctime(nx))
    bl = [{"from": "2026-12-10", "to": "2026-12-14", "note": "结账"}]
    nx = S.next_slot(wk, bl, at(2026, 12, 8, 10))   # Thursday 10th is blacked out → Monday 14th too → Thursday 17th
    check("不检查的日期会跳过", time.strftime("%Y-%m-%d", time.localtime(nx)) == "2026-12-17", time.ctime(nx))
    check("不检查的日期内不运行", S.in_blackout(bl, at(2026, 12, 12, 3)) and not S.in_blackout(bl, at(2026, 12, 15, 3)))
    # validation
    check("校验：每周须选一天", raises(S.clean_kind, {"mode": "weekly", "days": [], "start": 1, "end": 2}))
    check("校验：开始须早于结束", raises(S.clean_kind, {"mode": "daily", "start": 5, "end": 5}))
    check("校验：每月 1–28 号", raises(S.clean_kind, {"mode": "monthly", "mday": 31, "start": 1, "end": 2}))
    check("校验：日期格式与先后", raises(S.clean_blackout, [{"from": "2026/12/01"}]) and raises(S.clean_blackout, [{"from": "2026-12-05", "to": "2026-12-01"}]))
    check("校验：未知频率 / 设置", raises(S.clean_kind, {"mode": "hourly"}) and raises(S.clean_policy, {"lynis": "yearly"}))
    # conversion of older settings
    old = S.schedule_from({"lynis": True, "vuln": False, "exposure": True, "window_start": 1, "window_end": 4})
    check("旧设置自动换算：深度审计每天 1–4 点、漏洞扫描仅手动", old["lynis"]["mode"] == "daily" and old["lynis"]["start"] == 1
          and old["lynis"]["end"] == 4 and old["vuln"]["mode"] == "manual" and old["exposure"]["mode"] == "daily", old)
    dflt = S.schedule_from({})
    check("默认：深度审计仅手动（较重），漏洞扫描每天 2–5 点，基线与暴露面每天", dflt["lynis"]["mode"] == "manual"
          and dflt["vuln"]["start"] == 2 and dflt["baseline"]["mode"] == "daily")
    # policy resolution
    pol = {"servers": {"a": {"lynis": "manual"}}, "groups": {"1": {"vuln": "weekly", "lynis": "monthly"}, "2": {"vuln": "monthly"}}}
    gby = {1: {"id": 1, "parent_id": None}, 2: {"id": 2, "parent_id": 1}, 3: {"id": 3, "parent_id": 2}}
    srv_a = {"id": "a", "group_id": 3}
    check("服务器自己的设置优先", S.effective(pol, srv_a, gby, "lynis") == ("manual", "server"))
    check("其次是最近的上级分组", S.effective(pol, srv_a, gby, "vuln") == ("monthly", "group:2"))
    check("没有设置时跟随计划", S.effective(pol, {"id": "b", "group_id": None}, gby, "vuln") == ("", ""))
    # due()
    cfg = {"schedule": {k: dict(v, mode="daily", start=0, end=24, days=S.ALL_DAYS) for k, v in S.DEFAULT_SCHEDULE.items()},
           "blackout": [], "skip_maint": True}
    now = at(2026, 12, 7, 3)
    b = {"id": "b", "group_id": 2}
    check("从未检查：到期", S.due("vuln", b, None, cfg, pol, gby, now, set()))
    check("分组设为每月：25 天前检查过不到期", not S.due("vuln", b, {"ok": 1, "ts": now - 25 * 86400}, cfg, pol, gby, now, set()))
    check("分组设为每月：29 天前检查过到期", S.due("vuln", b, {"ok": 1, "ts": now - 29 * 86400}, cfg, pol, gby, now, set()))
    check("每天：22 小时前检查过到期（固定时段不漂移）", S.due("baseline", b, {"ok": 1, "ts": now - 22 * 3600}, cfg, pol, gby, now, set()))
    check("维护窗口内不自动检查", not S.due("baseline", b, None, cfg, pol, gby, now, {"b"})
          and not S.due("baseline", b, None, cfg, pol, gby, now, {"*"}))
    check("可关闭“维护窗口不检查”", S.due("baseline", b, None, dict(cfg, skip_maint=False), pol, gby, now, {"b"}))
    check("失败 6 小时内不重试", not S.due("vuln", {"id": "c"}, {"ok": 0, "ts": now - 3600, "error": "x"}, cfg, pol, gby, now, set())
          and S.due("vuln", {"id": "c"}, {"ok": 0, "ts": now - 7 * 3600, "error": "x"}, cfg, pol, gby, now, set()))
    check("失败但保留旧结果：按失败时间判断", not S.due("vuln", {"id": "c"}, {"ok": 1, "ts": now - 3 * 86400, "error": "x",
                                                         "failed_ts": now - 3600}, cfg, pol, gby, now, set()))


def main():
    V.setup_db()
    unit()
    conn = mdb.connect()
    now = int(time.time())
    for sid in ("lin-1", "lin-2"):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify) "
                     "VALUES(?,?,'ssh','127.0.0.1',2222,'mon1','',1,50,'',?,?,1)", (sid, sid, now, now))
    conn.execute("UPDATE servers SET enabled=0 WHERE id NOT IN ('lin-1','lin-2')")
    conn.commit()
    conn.close()
    # stub tools as in v215
    os.makedirs(os.path.join(TOOLS, "trivy-cache", "db"))
    shutil.copy(os.path.join(ROOT, "tests", "stub_trivy.py"), os.path.join(TOOLS, "trivy"))
    os.chmod(os.path.join(TOOLS, "trivy"), 0o755)
    open(os.path.join(TOOLS, "trivy-cache", "db", "trivy.db"), "w").write("db")
    json.dump({"UpdatedAt": "2026-12-03T00:00:00Z"}, open(os.path.join(TOOLS, "trivy-cache", "db", "metadata.json"), "w"))
    json.dump({"vulnerabilities": []}, open(os.path.join(TOOLS, "kev.json"), "w"))

    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        a = V.Client()
        a.login("admin", "Bootstrap-Pass-1")
        conn = mdb.connect()
        mdb.set_meta(conn, "secscan", json.dumps({"lynis": True, "vuln": True, "exposure": False, "window_start": 1, "window_end": 3}))
        conn.commit()
        conn.close()
        st, r = a.req("GET", "/api/admin/security")
        sch = r["settings"]["schedule"]
        check("升级后旧设置保留（换算为计划）", sch["lynis"]["mode"] == "daily" and sch["lynis"]["start"] == 1
              and sch["exposure"]["mode"] == "manual" and r["next"]["exposure"] is None and r["next"]["vuln"], (sch, r.get("next")))
        new = {k: dict(v) for k, v in sch.items()}
        new["lynis"] = {"mode": "weekly", "days": [5], "mday": 1, "start": 3, "end": 6}
        new["vuln"] = {"mode": "daily", "days": S.ALL_DAYS, "mday": 1, "start": 1, "end": 2}
        body = dict(r["settings"], schedule=new, blackout=[{"from": "2026-12-24", "to": "2026-12-26", "note": "圣诞"}], skip_maint=True)
        st, res = a.req("POST", "/api/admin/security/settings", dict(body, schedule=dict(new, vuln={"mode": "daily", "start": 4, "end": 2})))
        check("保存校验：时段不合法", st == 400, res)
        st, res = a.req("POST", "/api/admin/security/settings", body)
        check("保存计划、不检查日期", st == 200 and res["settings"]["schedule"]["lynis"]["days"] == [5]
              and res["settings"]["blackout"][0]["note"] == "圣诞" and res["settings"]["lynis"] is True, res)
        st, r = a.req("GET", "/api/admin/security")
        nl = r["next"]["lynis"]
        check("下次可运行：深度审计为周六 3 点后", nl and time.localtime(nl).tm_wday == 5 and 3 <= time.localtime(nl).tm_hour < 6, nl)
        # groups + policy
        st, g = a.req("POST", "/api/admin/groups", {"name": "生产"})
        gid = g["id"]
        a.req("POST", "/api/admin/servers/lin-1/update", {"group_id": gid})
        st, res = a.req("POST", "/api/admin/security/policy", {"target": "group:%d" % gid, "lynis": "manual", "vuln": "weekly"})
        st2, res2 = a.req("POST", "/api/admin/security/policy", {"target": "server:lin-1", "vuln": "monthly"})
        st3, _ = a.req("POST", "/api/admin/security/policy", {"target": "server:nope", "vuln": "monthly"})
        st4, _ = a.req("POST", "/api/admin/security/policy", {"target": "server:lin-1", "vuln": "sometimes"})
        check("分组 / 服务器设置保存与校验", st == 200 and st2 == 200 and st3 == 404 and st4 == 400, (res, res2))
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        check("服务器详情显示生效的设置与来源", d["policy"]["vuln"] == {"value": "monthly", "source": "server"}
              and d["policy"]["lynis"] == {"value": "manual", "source": "group:%d" % gid} and d["policy"]["baseline"]["value"] == "", d.get("policy"))
        st, r = a.req("GET", "/api/admin/security")
        check("分组列表与设置", any(x["id"] == gid for x in r["groups"]) and r["policy"]["groups"][str(gid)]["vuln"] == "weekly")
        st, au = a.req("GET", "/api/admin/audit?limit=50")
        check("操作日志记录", "security_policy" in json.dumps(au))

        # scheduler: one heavy check per server per pass, gap, reuse when nothing changed
        conn = mdb.connect()
        cfg = secscan.load_settings(conn)
        cfg["schedule"]["lynis"]["mode"] = "daily"
        mdb.set_meta(conn, "secscan", json.dumps(dict(cfg, schedule=cfg["schedule"])))
        mdb.set_meta(conn, "secscan_policy", json.dumps({"servers": {}, "groups": {}}))
        conn.commit()
        conn.close()
        subprocess.run(["ssh", "-i", "/tmp/mt/opspulse_ed25519", "-o", "UserKnownHostsFile=/tmp/mt/known_hosts", "-p", "2222",
                        "mon1@127.0.0.1", "rm -rf /var/tmp/monitor-lynis"], timeout=20)
        ld = os.path.join(TOOLS, "lynis", "lynis-x")
        os.makedirs(os.path.join(ld, "include"))
        open(os.path.join(ld, "include", "functions"), "w").write("#")
        keep_db, keep_env = mdb.DB_PATH, dict(os.environ)
        import v215_test                                  # only for its stub Lynis; it sets its own paths on import
        mdb.DB_PATH = keep_db
        V.PORT = PORT
        os.environ.clear()
        os.environ.update(keep_env)
        open(os.path.join(ld, "lynis"), "w").write(v215_test.STUB_LYNIS.replace("../runs", "/var/tmp/monitor-lynis/runs"))
        done = secscan.run_due(force_window=True)
        heavy = [x for x in done if x.startswith(("vuln:", "lynis:"))]
        check("每台服务器每轮只做一项重检查", sorted(heavy) == ["vuln:lin-1", "vuln:lin-2"], done)
        done2 = secscan.run_due(force_window=True)
        check("刚做完漏洞扫描的服务器，30 分钟内不接着做深度审计", not [x for x in done2 if x.startswith("lynis:")], done2)
        conn = mdb.connect()
        for sid in ("lin-1", "lin-2"):
            v = json.loads(mdb.get_meta(conn, "vuln:" + sid))
            v["ts"] -= 3600
            mdb.set_meta(conn, "vuln:" + sid, json.dumps(v))
        conn.commit()
        conn.close()
        done3 = secscan.run_due(force_window=True)
        check("间隔够了再做深度审计", sorted(x for x in done3 if x.startswith("lynis:")) == ["lynis:lin-1", "lynis:lin-2"], done3)
        conn = mdb.connect()
        v = json.loads(mdb.get_meta(conn, "vuln:lin-1"))
        v["ts"] -= 2 * 86400
        mdb.set_meta(conn, "vuln:lin-1", json.dumps(v))
        ly = json.loads(mdb.get_meta(conn, "lynis:lin-1"))
        ly["ts"] -= 3600
        mdb.set_meta(conn, "lynis:lin-1", json.dumps(ly))
        conn.commit()
        conn.close()
        os.remove(os.path.join(TOOLS, "trivy"))          # a real scan would now fail: proves the result is reused
        secscan.run_due(force_window=True)
        conn = mdb.connect()
        v2 = json.loads(mdb.get_meta(conn, "vuln:lin-1"))
        conn.close()
        check("软件包、漏洞库、KEV 都没变化时沿用上次结果（不启动 Trivy）", v2.get("reused") and v2.get("ok") and not v2.get("error")
              and v2["ts"] > time.time() - 120, {k: v2.get(k) for k in ("reused", "ok", "error")})
        st, r = a.req("POST", "/api/admin/security/run", {"asset": "lin-1", "kind": "vuln"})
        for _ in range(60):
            st, rr = a.req("GET", "/api/admin/security")
            if not rr["running"]:
                break
            time.sleep(0.5)
        st, d = a.req("GET", "/api/admin/security/asset?id=lin-1")
        check("手动扫描不沿用旧结果（总是实际扫描）", d["vuln"].get("error") and "Trivy" in d["vuln"]["error"], d["vuln"].get("error"))
    finally:
        web.terminate()
    print("\n%d / %d passed" % (sum(RESULTS), len(RESULTS)))
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
