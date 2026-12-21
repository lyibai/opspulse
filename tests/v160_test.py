#!/usr/bin/env python3
"""1.6.0 digital twin (sandbox only).

  * kinds: servers, switches, firewalls, UPS, air conditioning, PDUs, printers … guessed from type / template / name
  * auto layout: one site per group, rack gear in racks (no U overlaps), floor gear in machine room / office areas,
    sites fit their size; regenerate keeps / replaces
  * validation: U overlap, out of range values clamped, too many, names
  * API: list (counts), site (catalog for admins only), live data (status, metrics, alerts), scoped viewer sees only its
    objects (rack items of other groups removed, sites without visible objects hidden), viewer cannot edit,
    create / update / delete, audit
  * big screen: /screen/twin-<id> page, /api/screens/twin-<id> and its data (servers, alerts for the header)
  * share links: twin sites can be shared, password gate, public data hides collection error text
  * front end: navigation shows "数字孪生" (screens are a tab), three.js is local (no CDN), twin page wired

  python3 tests/v160_test.py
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
WORK = tempfile.mkdtemp(prefix="v160_")
PORT = 8973
DB = os.path.join(WORK, "monitor.db")
from v218_test import Client, check, R, wait_port  # noqa: E402
import v218_test  # noqa: E402
v218_test.PORT = PORT
os.environ.update({"MONITOR_DB": DB, "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)


def main():
    import screen_demo
    screen_demo.build(DB)
    import monitor_db as mdb
    mdb.DB_PATH = DB
    import twin
    conn = mdb.connect()
    now = int(time.time())
    # extra physical devices
    for sid, name, tpl in (("ups-02", "机房 UPS-B", "ups-rfc1628"), ("crac-01", "精密空调 CRAC-01", "fc-crac"), ("pdu-01", "机柜 PDU A01", "fc-pdu"),
                           ("mfp-01", "3 楼多功能打印机", "printer"), ("pv-01", "楼顶光伏逆变器", "fc-pv"), ("plc-01", "产线 1 PLC", "fc-plc")):
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp,group_id) "
                     "VALUES(?,?,'device','10.9.9.9',0,'','',1,500,'',?,?,?,3)", (sid, name, now, now, json.dumps({"template": tpl})))
    for u, role, allg in (("admin", "admin", 1), ("viewer1", "viewer", 1), ("scoped1", "viewer", 0)):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,?)",
                     (u, mdb.hash_password("Pass-%s-12345" % u), role, now, allg))
    conn.execute("INSERT INTO group_members(group_id,username,level) VALUES(2,'scoped1','view')")
    conn.commit()
    # ---------------- kinds
    kinds = {s["id"]: twin.kind_of(s) for s in mdb.list_servers(conn)}
    check("kinds guessed", kinds["erp-app-01"] == "server" and kinds["file-srv"] == "server" and kinds["sw-core-1"] == "switch" and
          kinds["fw-edge"] == "firewall" and kinds["ups-01"] == "ups" and kinds["crac-01"] == "crac" and kinds["pdu-01"] == "pdu" and
          kinds["mfp-01"] == "printer" and kinds["pv-01"] == "inverter" and kinds["plc-01"] == "plc", kinds)
    # ---------------- validation
    try:
        twin.clean_site({"name": "x", "cfg": {"w": 10, "h": 10, "racks": [{"name": "A", "u": 42, "x": 1, "y": 1,
                                                                          "items": [{"obj": "a", "u": 10, "h": 2}, {"obj": "b", "u": 11, "h": 1}]}]}})
        check("U overlap refused", False, "accepted")
    except mdb.ValidationError as e:
        check("U overlap refused", "重叠" in str(e), e)
    name, c = twin.clean_site({"name": "y", "cfg": {"w": 999, "h": -5, "rooms": [{"name": "r", "kind": "zzz", "x": 500, "y": 2, "w": 6, "h": 4}],
                                                   "items": [{"obj": "a", "kind": "nope", "x": 400, "y": 1}]}})
    check("values clamped", c["w"] == 120 and c["h"] == 6 and c["rooms"][0]["kind"] == "other" and c["rooms"][0]["x"] == 114 and
          c["items"][0]["kind"] == "generic" and c["items"][0]["x"] == 119, c)
    try:
        twin.clean_site({"name": "", "cfg": {}})
        check("name required", False, "accepted")
    except mdb.ValidationError as e:
        check("name required", "名称" in str(e))
    # ---------------- generate
    ids = twin.generate(conn, "admin")
    sites = twin.list_sites(conn)
    check("one site per group with objects", len(ids) == 4 and {s["cfg"]["group"] for s in sites} == {1, 2, 3, 4}, [(s["name"], s["cfg"]["group"]) for s in sites])
    bne = next(s for s in sites if s["cfg"]["group"] == 3)
    rk = {i["obj"] for k in bne["cfg"]["racks"] for i in k["items"]}
    fl = {i["obj"]: i["kind"] for i in bne["cfg"]["items"]}
    check("servers in racks, devices on the floor", {"file-srv", "ad-dc01", "print-srv"} <= rk and fl.get("ups-02") == "ups" and fl.get("crac-01") == "crac"
          and fl.get("mfp-01") == "printer" and fl.get("pv-01") == "inverter", (rk, fl))
    rooms = {r["kind"] for r in bne["cfg"]["rooms"]}
    check("machine room, office, plant and energy areas", {"dc", "office", "plant", "energy"} <= rooms, rooms)
    inside = all(0 <= o["x"] < bne["cfg"]["w"] and 0 <= o["y"] < bne["cfg"]["h"] for o in bne["cfg"]["racks"] + bne["cfg"]["items"])
    check("everything inside the site", inside)
    again = twin.generate(conn, "admin")
    check("generate again keeps existing sites", again == [] and len(twin.list_sites(conn)) == 4)
    conn.close()
    # ---------------- API
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        wait_port(PORT)
        a, v, s2, anon = Client(), Client(), Client(), Client()
        check("admin login", a.login("admin", "Pass-admin-12345")[0] == 200)
        v.login("viewer1", "Pass-viewer1-12345")
        s2.login("scoped1", "Pass-scoped1-12345")
        st, r = a.req("GET", "/api/twins")
        check("list with counts", st == 200 and len(r["sites"]) == 4 and r["can_edit"] and all("counts" in x for x in r["sites"]), str(r)[:300])
        bj = next(x for x in r["sites"] if x["name"] == "北京机房")
        check("counts reflect alerts", bj["counts"]["crit"] + bj["counts"]["warn"] >= 1, bj["counts"])
        st, d = a.req("GET", "/api/twins/%s" % bne["id"])
        check("site with catalog for admins", st == 200 and len(d["catalog"]) >= 10 and d["site"]["cfg"]["racks"], str(d)[:200])
        st, d = v.req("GET", "/api/twins/%s" % bne["id"])
        check("viewer: no catalog, cannot edit", st == 200 and "catalog" not in d and not d["can_edit"])
        st, d = a.req("GET", "/api/twins/%s/data" % bj["id"])
        objs = d.get("objects", {})
        check("live data: status, metrics, alerts", st == 200 and objs.get("erp-db-01", {}).get("st") in ("crit", "warn") and
              objs["erp-db-01"].get("cpu") is not None and objs["erp-db-01"].get("alerts"), str(objs.get("erp-db-01"))[:300])
        st, r = s2.req("GET", "/api/twins")
        check("scoped viewer sees only its sites", st == 200 and [x["name"] for x in r["sites"]] == ["新加坡节点"], [x["name"] for x in r.get("sites", [])])
        check("scoped viewer cannot open another site", s2.req("GET", "/api/twins/%s" % bj["id"])[0] == 404)
        check("viewer cannot edit", v.req("POST", "/api/admin/twins/%s" % bj["id"], {"name": "x", "cfg": {}})[0] == 403)
        # mixed site: one rack with objects of two groups, scoped viewer sees only its own
        st, r = a.req("POST", "/api/admin/twins", {"name": "混合机房", "cfg": {"w": 12, "h": 8, "rooms": [{"name": "机房", "kind": "dc", "x": 1, "y": 1, "w": 8, "h": 5}],
            "racks": [{"name": "M01", "u": 42, "x": 3, "y": 3, "items": [{"obj": "web-portal", "u": 30, "h": 2}, {"obj": "erp-app-01", "u": 20, "h": 2}]}],
            "items": [{"obj": "ups-01", "kind": "ups", "x": 2, "y": 1}]}})
        check("create site", st == 200 and r.get("id"), r)
        mixed = r.get("id")
        st, d = s2.req("GET", "/api/twins/%s" % mixed)
        objs = [i["obj"] for k in d["site"]["cfg"]["racks"] for i in k["items"]] + [i["obj"] for i in d["site"]["cfg"]["items"]]
        check("scoped viewer: other groups' objects left out", st == 200 and objs == ["web-portal"], objs)
        st, r = a.req("POST", "/api/admin/twins/%s" % mixed, {"name": "混合机房 2", "cfg": {"w": 12, "h": 8, "racks": [], "items": []}})
        check("update site", st == 200 and a.req("GET", "/api/twins/%s" % mixed)[1]["site"]["name"] == "混合机房 2")
        st, r = a.req("POST", "/api/admin/twins/%s" % mixed, {"name": "bad", "cfg": {"w": 12, "h": 8, "racks": [{"name": "X", "u": 42, "x": 1, "y": 1,
            "items": [{"obj": "a", "u": 5, "h": 3}, {"obj": "b", "u": 6, "h": 1}]}]}})
        check("update refuses U overlap", st == 400 and "重叠" in r.get("error", ""), r)
        check("delete site", a.req("POST", "/api/admin/twins/%s/delete" % mixed, {})[0] == 403                     # 2.51.1: 删除需验证
              and a.req("POST", "/api/admin/twins/%s/delete" % mixed, {"password": "Pass-admin-12345"})[0] == 200 and a.req("GET", "/api/twins/%s" % mixed)[0] == 404)
        st, r = a.req("POST", "/api/admin/twins/generate", {"replace": True})
        check("regenerate (replace)", st == 200 and len(r["ids"]) == 4, r)
        st, d = a.req("GET", "/api/admin/audit")
        acts = {x["action"] for x in d.get("items", [])}
        check("changes audited", {"twin_create", "twin_update", "twin_delete", "twin_generate"} <= acts, acts)
        # ---------------- as a big screen
        scr = "twin-" + bj["id"]
        check("screen page served", anon.req("GET", "/screen/" + scr)[0] == 200)
        st, d = a.req("GET", "/api/screens/" + scr)
        check("screen entry for a site", st == 200 and d["screen"]["cfg"]["kind"] == "twin" and d["screen"]["cfg"]["site"]["racks"] and
              any(t["id"] == scr for t in d["tabs"]), str(d)[:200])
        st, d = a.req("GET", "/api/screens/%s/data" % scr)
        check("screen data: objects, servers, alerts", st == 200 and d["objects"] and d["servers"] and any(x["lv"] == "crit" for x in d["alerts"]), str(d)[:200])
        check("scoped viewer cannot open another site's screen", s2.req("GET", "/api/screens/" + scr)[0] == 404)
        st, r = a.req("GET", "/api/screens")
        check("screens list offers twin sites for sharing", st == 200 and scr in [x["id"] for x in r.get("twins", [])])
        # ---------------- share
        st, r = a.req("POST", "/api/admin/screens/shares", {"name": "机房电视", "screens": [scr, "overview"], "password": "Tv-1234"})
        check("share link with a twin site", st == 200, r)
        token = r["share"]["url"].rsplit("/", 1)[1]
        st, d = anon.req("GET", "/api/share/" + token)
        check("password gate", st == 200 and d.get("need_password"))
        st, _ = anon.req("POST", "/api/share/%s/unlock" % token, {"password": "Tv-1234"})
        st, d = anon.req("GET", "/api/share/" + token)
        check("shared screens include the site", st == 200 and [x["id"] for x in d["screens"]] == [scr, "overview"] and d["screens"][0]["cfg"]["kind"] == "twin",
              str(d)[:200])
        st, d = anon.req("GET", "/api/share/%s/data?screen=%s" % (token, scr))
        txt = json.dumps(d, ensure_ascii=False)
        check("public twin data", st == 200 and d["objects"] and "Timeout" not in txt, txt[:300])
        st, r = a.req("POST", "/api/admin/screens/shares", {"name": "x", "screens": ["twin-tdeadbeef"]})
        check("unknown site refused", st == 400, r)
        # ---------------- AI assistant / external AI (agent API)
        import ai
        d = ai.tool_data("get_twins", {})
        check("AI: get_twins lists sites, kinds, rules, objects", len(d["sites"]) == 4 and "ups" in d["kinds"] and "U 位" in d["rules"] and
              any(o["id"] == "crac-01" and o["kind"] == "crac" for o in d["objects"]), str(d)[:200])
        d = ai.tool_data("get_twin", {"id": bj["id"]})
        check("AI: get_twin returns the layout", d.get("racks") and d["name"] == "北京机房", str(d)[:200])
        check("AI: save_twin / generate_twins need approval", "save_twin" in ai.CONFIG_NAMES and "generate_twins" in ai.CONFIG_NAMES and
              "get_twin" not in ai.CONFIG_NAMES)
        st, r = a.req("POST", "/api/admin/agent/tokens", {"name": "twin-ai", "account": "admin", "scopes": ["read", "manage"],
                                                          "password": "Pass-admin-12345"})
        hdr = {"Authorization": "Bearer %s" % r.get("token", "")}
        st, r = anon.req("POST", "/api/agent/v1/call", {"tool": "list_twins", "arguments": {}}, headers=hdr)
        check("agent API: list_twins", st == 200 and len((r.get("result") or {}).get("sites", [])) == 4, (st, str(r)[:200]))
        layout = {"name": "AI 设计的机房", "w": 14, "h": 9, "rooms": [{"name": "主机房", "kind": "dc", "x": 1, "y": 1, "w": 9, "h": 6}],
                  "racks": [{"name": "A01", "u": 42, "x": 3, "y": 3, "items": [{"obj": "erp-app-01", "u": 30, "h": 2}, {"obj": "sw-core-1", "u": 40, "h": 1}]}],
                  "items": [{"obj": "crac-01", "kind": "crac", "x": 2, "y": 1}, {"obj": "ups-02", "kind": "ups", "x": 4, "y": 1}]}
        st, r = anon.req("POST", "/api/agent/v1/call", {"tool": "save_twin", "arguments": layout}, headers=hdr)
        res = r.get("result") or r
        check("agent API: save_twin creates a site", st == 200 and "已创建数字孪生站点" in json.dumps(res, ensure_ascii=False), (st, str(r)[:300]))
        st, l = a.req("GET", "/api/twins")
        new = [x for x in l["sites"] if x["name"] == "AI 设计的机房"]
        check("AI-designed site appears with its objects", new and new[0]["objects"] == 4 and new[0]["racks"] == 1, new)
        bad = dict(layout, id=new[0]["id"] if new else "x", racks=[{"name": "B", "u": 42, "x": 1, "y": 1, "items": [{"obj": "a", "u": 5, "h": 3}, {"obj": "b", "u": 6, "h": 1}]}])
        st, r = anon.req("POST", "/api/agent/v1/call", {"tool": "save_twin", "arguments": bad}, headers=hdr)
        check("agent API: invalid layout refused with the reason", st != 200 or not (r.get("result") or {}).get("ok"), (st, str(r)[:200]))
        # ---------------- front end
        st, html = anon.req("GET", "/")
        html = html.decode("utf-8")
        check("navigation: digital twin replaces big screens", 'data-route="twin" data-also="screens"' in html and "数字孪生</a>" in html and
              'href="#/screens" data-route="screens"' not in html and "/static/twin.js" in html and "/static/twin.css" in html)
        st, js = anon.req("GET", "/static/three-bundle.js")
        check("three.js served locally", st == 200 and len(js) > 300000 and b"Three.js Authors" in js)
        check("no CDN references", all(b"cdn" not in anon.req("GET", "/static/" + f)[1].lower() for f in ("twin.js", "twin3d.js", "twin-core.js", "screen.js")))
        st, sh = anon.req("GET", "/screen/" + scr)
        check("screen page loads the twin core", b"twin-core.js" in sh and b"twin.css" in sh)
    finally:
        web.terminate()
        web.wait(5)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
