"""2.24: 监控对象接入 Agent、系统使用说明、定制包导出 / 预览 / 应用、定制 skill。
Run: python3 -W ignore tests/v224_custom_test.py"""
import io
import json
import os
import sys
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v224custom_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "22" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts")})
import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import customize  # noqa: E402
import guide  # noqa: E402
import hostagent  # noqa: E402
import screens  # noqa: E402
import twin  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def add_server(sid, name, ct="ssh", host="10.0.0.8", group=None):
    now = int(time.time())
    c = mdb.connect()
    try:
        c.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,"
                  "notify,snmp,watch,group_id) VALUES(?,?,?,?,?,?,?,1,?,?,?,?,1,'','{}',?)",
                  (sid, name, ct, host, 22, "root", "", 10, "", now, now, group))
        c.commit()
    finally:
        c.close()


# ---------------------------------------------------------------- guide
g = guide.public()
check("使用说明有章节且分组完整", len(g["sections"]) >= 12 and len(g["groups"]) >= 6, len(g["sections"]))
check("搜索 Agent 命中 Agent 章节", any(s["id"] == "agent" for s in guide.search("Agent 怎么安装")),
      [s["id"] for s in guide.search("Agent 怎么安装")])
check("搜索告警命中告警章节", any(s["id"] == "alerts" for s in guide.search("告警没有通知")),
      [s["id"] for s in guide.search("告警没有通知")])
check("AI 目录包含各分组", "接入方式" in guide.for_ai() and "定制服务" in guide.for_ai())

# ---------------------------------------------------------------- agent 绑定对象
add_server("srv-a", "测试服务器 A")
c = mdb.connect()
try:
    srv = mdb.get_server(c, "srv-a")
    tok = hostagent.attach(c, srv, "pull", 9100, "tester")
    check("attach 返回绑定对象的令牌", tok["server_id"] == "srv-a" and tok["token"].startswith("agt_") and tok["mode"] == "pull")
    out = hostagent.enroll(c, tok["token"], {"hostname": "real-host-a", "os": "Linux", "mode": "push", "version": "1.0.0"}, "10.0.0.9")
    check("注册后沿用原对象 ID", out["server_id"] == "srv-a", out)
    s2 = mdb.get_server(c, "srv-a")
    check("原对象改为 Agent 且保留名称", s2["conn_type"] == "agent" and s2["name"] == "测试服务器 A", s2)
    check("地址更新为上报来源", s2["host"] == "10.0.0.9", s2["host"])
    again = c.execute("SELECT COUNT(*) FROM servers WHERE id='srv-a'").fetchone()[0]
    check("没有重复创建对象", again == 1, again)
    row = c.execute("SELECT mode FROM agents WHERE server_id='srv-a'").fetchone()
    check("Agent 记录使用上报里的模式", row and row["mode"] == "push", dict(row) if row else None)
finally:
    c.close()

# ---------------------------------------------------------------- 定制包
add_server("srv-b", "数据库服务器", group=1)
add_server("srv-c", "交换机", ct="snmp", host="10.0.0.10")
add_server("srv-d", "UPS", ct="device", host="10.0.0.11")
c = mdb.connect()
try:
    c.execute("INSERT OR IGNORE INTO groups(id,name,parent_id,sort) VALUES(1,'北京机房',NULL,10)")
    c.commit()
    pkg = customize.export_package(c, ["srv-a", "srv-b", "srv-c", "srv-d"], True, True, "测试监控中心", "cyan", 30,
                                   {"contact": "张三", "notes": "1920x1080"}, "tester")
    check("定制包格式正确", pkg["format"] == customize.FORMAT and len(pkg["servers"]) == 4, len(pkg["servers"]))
    check("按分组生成大屏", len(pkg["screens"]) >= 1, len(pkg["screens"]))
    check("按分组生成孪生", len(pkg["twins"]) >= 1, len(pkg["twins"]))
    check("孪生机柜包含对象", any(k["items"] for t in pkg["twins"] for k in t["cfg"]["racks"]), pkg["twins"])
    pv = customize.preview(pkg, c)
    check("预览通过且对象齐全", pv["ok"] and len(pv["servers"]) == 4, pv.get("missing"))
    res = customize.apply(c, pkg, "tester")
    check("应用后写入大屏和孪生", len(res["screens"]) == len(pkg["screens"]) and len(res["twins"]) == len(pkg["twins"]), res)
    check("大屏可以再次读出", screens.get_screen(c, res["screens"][0]["id"]) is not None)
    check("孪生可以再次读出", twin.get_site(c, res["twins"][0]["id"]) is not None)
    bad = dict(pkg, format="other/1")
    try:
        customize.preview(bad, c)
        check("错误格式被拒绝", False)
    except mdb.ValidationError:
        check("错误格式被拒绝", True)
    over = json.loads(json.dumps(pkg))
    over["screens"][0]["widgets"].append({"id": "x", "type": "kpis", "x": 0, "y": 0, "w": 4, "h": 2, "props": {}})
    try:
        customize.preview(over, c)
        check("重叠组件被拒绝", False)
    except mdb.ValidationError:
        check("重叠组件被拒绝", True)
finally:
    c.close()

# ---------------------------------------------------------------- skill
files = customize.skill_files()
check("skill 文件齐全", "twin-screen-designer/SKILL.md" in files and
      "twin-screen-designer/scripts/build_package.py" in files and "twin-screen-designer/schema.md" in files, sorted(files))
z = customize.skill_zip()
with zipfile.ZipFile(io.BytesIO(z)) as zf:
    check("skill 压缩包可解", "twin-screen-designer/SKILL.md" in zf.namelist(), zf.namelist())

# ---------------------------------------------------------------- AI 工具
import ai  # noqa: E402
names = {t["function"]["name"] for t in ai.TOOLS + ai.CONFIG_TOOLS}
check("AI 有使用说明工具", "usage_guide" in names)
check("AI 有定制生成工具", "apply_customization" in names and "apply_customization" in ai.CONFIG_LABEL)
res2 = ai.tool_data("usage_guide", {"query": "Agent"})
check("AI 能取到使用说明", bool(res2.get("sections")), res2.get("note"))

print("\n%d/%d 通过" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
