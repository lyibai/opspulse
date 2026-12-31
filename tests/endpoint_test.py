#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.7: 终端设备（Mac 笔记本等）——休眠不告警、超过设定时长才告警、手工指定类型、许可证单独计数。"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="endpoint_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "22" * 32, "MONITOR_KEY": os.path.join(WORK, "k"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "kh")})
import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import alerts  # noqa: E402
import hostagent  # noqa: E402
try:
    import licensing  # noqa: E402
except ImportError:                    # 自用版没有许可证模块
    licensing = None


def endpoint_ids(conn):
    return set(r["server_id"] for r in conn.execute("SELECT server_id, device_type, device_override FROM agents WHERE revoked=0")
               if hostagent.is_endpoint(r["device_type"], r["device_override"]))
import tuning  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (info,)))


conn = mdb.connect()
hostagent.ensure_schema(conn)
cols = [r[1] for r in conn.execute("PRAGMA table_info(agents)").fetchall()]
check("agents 表新增 device_type / device_override", "device_type" in cols and "device_override" in cols, cols)

now = int(time.time())


def enroll(name, dtype):
    tok = hostagent.issue_token(conn, name, hours=1, uses=1, created_by="t")
    r = hostagent.enroll(conn, tok["token"], {"hostname": name, "os": "macOS 15.2", "version": "2.52.7"}, "192.0.2.9")
    agent = dict(conn.execute("SELECT * FROM agents WHERE id=?", (r["agent_id"],)).fetchone())
    server = dict(conn.execute("SELECT * FROM servers WHERE id=?", (agent["server_id"],)).fetchone())
    payload = {"ts": now, "data": {"cpu_pct": 5, "mem_pct": 99.5, "device_type": dtype, "disks": []}}
    hostagent.report(conn, agent, server, payload, "192.0.2.9")
    return dict(conn.execute("SELECT * FROM agents WHERE id=?", (agent["id"],)).fetchone()), server


lap, lap_srv = enroll("mbp-01", "laptop")
srv, srv_srv = enroll("db-01", "server")
check("上报后记录设备类型", lap["device_type"] == "laptop" and srv["device_type"] == "server", (lap["device_type"], srv["device_type"]))
snap = json.loads(conn.execute("SELECT data FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1", (lap_srv["id"],)).fetchone()[0])
check("笔记本快照标记 endpoint", snap.get("endpoint") is True, snap.get("endpoint"))

thr = alerts.thresholds_for(alerts.load_settings(conn)[0], lap_srv["id"])
s_lap = {"ts": now, "ok": 1, "data": snap}
later = now + 6 * 3600
a = alerts.evaluate(lap_srv, s_lap, thr, later)
check("终端设备 6 小时未上报：只有一条“休眠”提示，不告警", [x["key"] for x in a] == ["asleep"] and a[0]["lv"] == "info", a)
check("休眠时不按旧数据报内存告警", not any(x["key"] == "mem" for x in a), a)
snap_srv = json.loads(conn.execute("SELECT data FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1", (srv_srv["id"],)).fetchone()[0])
b = alerts.evaluate(srv_srv, {"ts": now, "ok": 1, "data": snap_srv}, thr, later)
check("服务器 6 小时未上报仍按过期告警", any(x["key"] == "stale" for x in b), b)

c = conn.cursor()
check("终端设备 6 小时内不写离线快照", hostagent.maybe_mark_offline(c, lap_srv, later) is None)
msg = hostagent.maybe_mark_offline(c, srv_srv, later)
check("服务器超过 2 个周期写离线快照", bool(msg) and "分钟前" in msg, msg)
msg = hostagent.maybe_mark_offline(c, lap_srv, now + 73 * 3600)
check("终端设备超过 72 小时写离线快照", bool(msg) and "终端设备" in msg, msg)
conn.commit()

cfg = tuning.load(conn)
cfg2 = tuning.clean(cfg, {"endpoint_offline_hours": 8})
check("离线告警时长可设置", cfg2["endpoint_offline_hours"] == 8)
try:
    tuning.clean(cfg, {"endpoint_offline_hours": 0})
    check("离线告警时长下限校验", False)
except mdb.ValidationError:
    check("离线告警时长下限校验", True)

hostagent.set_device_override(conn, srv["id"], "endpoint")
check("手工指定为终端设备", hostagent.is_endpoint("server", "endpoint"))
hostagent.set_device_override(conn, lap["id"], "server")
check("手工指定为服务器", not hostagent.is_endpoint("laptop", "server"))
try:
    hostagent.set_device_override(conn, lap["id"], "phone")
    check("设备类型取值校验", False)
except hostagent.AgentError:
    check("设备类型取值校验", True)
check("终端设备集合（手工指定生效）", endpoint_ids(conn) == {srv_srv["id"]}, endpoint_ids(conn))
if licensing:
    check("许可证按同一规则统计终端设备", licensing.endpoint_ids(conn) == endpoint_ids(conn), licensing.endpoint_ids(conn))
hostagent.set_device_override(conn, lap["id"], "")
hostagent.set_device_override(conn, srv["id"], "")
check("恢复自动识别后终端设备是笔记本", endpoint_ids(conn) == {lap_srv["id"]}, endpoint_ids(conn))

# ---- licence: separate counting only when the licence carries max_endpoints (signature check replaced here)
if licensing:
    orig_parse, orig_bind = licensing.parse, licensing._binding
    licensing._binding = lambda c_, p, n: (True, "", None)
    mdb.set_meta(conn, "license", "x")
    conn.commit()
    N = licensing.node_count(conn)                 # 含初始化时自带的“本机”
    licensing.parse = lambda t: {"v": 2, "edition": "pro", "max_nodes": N - 1, "licensee": "T", "id": "OP-T"}
    st = licensing.status(conn)
    check("许可证没有 max_endpoints：终端设备照常占监控对象数", st["used"] == N and "max_endpoints" not in st and st["over"], st)
    servers = mdb.list_servers(conn, enabled_only=True)
    check("沿用旧规则：只采集前 N-1 台", len(licensing.allowed(servers, conn)) == N - 1)
    licensing.parse = lambda t: {"v": 2, "edition": "pro", "max_nodes": N - 1, "max_endpoints": 5, "licensee": "T", "id": "OP-T"}
    st = licensing.status(conn)
    check("许可证带 max_endpoints：服务器与终端设备分别计数", st["used"] == N - 1 and st["endpoints_used"] == 1 and not st["over"], st)
    check("分别限制后全部采集", len(licensing.allowed(servers, conn)) == N)
    licensing.parse = lambda t: {"v": 2, "edition": "pro", "max_nodes": N - 1, "max_endpoints": 0, "licensee": "T", "id": "OP-T"}
    check("max_endpoints 为 0 表示终端设备不限", licensing.status(conn)["max_endpoints"] == 0 and len(licensing.allowed(servers, conn)) == N)
    licensing.parse = lambda t: {"v": 2, "edition": "pro", "max_nodes": N - 1, "max_endpoints": None, "licensee": "T", "id": "OP-T"}
    check("max_endpoints 为 null 时按旧口径处理", "max_endpoints" not in licensing.status(conn), licensing.status(conn))
    # R7: 推送模式 Agent 超出许可证上限时不写入快照
    licensing.parse = lambda t: {"v": 2, "edition": "pro", "max_nodes": 10, "max_endpoints": 1, "licensee": "T", "id": "OP-T"}
    tok_o = hostagent.issue_token(conn, "mbp-over", hours=1, uses=1, created_by="t")
    enr_o = hostagent.enroll(conn, tok_o["token"], {"hostname": "mbp-over", "os": "macOS 15.2", "version": "2.52.7"}, "192.0.2.11")
    ag_o = dict(conn.execute("SELECT * FROM agents WHERE id=?", (enr_o["agent_id"],)).fetchone())
    sv_o = dict(conn.execute("SELECT * FROM servers WHERE id=?", (enr_o["server_id"],)).fetchone())
    rep_o = hostagent.report(conn, ag_o, sv_o, {"ts": now, "data": {"cpu_pct": 10, "device_type": "laptop", "disks": []}}, "192.0.2.11")
    cnt_o = conn.execute("SELECT COUNT(*) FROM snapshots WHERE server_id=?", (sv_o["id"],)).fetchone()[0]
    check("超出 max_endpoints 的推送终端不写入快照", rep_o["stored"] is False and cnt_o == 0, (rep_o["stored"], cnt_o))
    conn.execute("DELETE FROM agents WHERE id=?", (enr_o["agent_id"],))
    conn.execute("DELETE FROM servers WHERE id=?", (sv_o["id"],))
    mdb.set_meta(conn, "license", "")
    conn.commit()
    licensing.parse, licensing._binding = orig_parse, orig_bind

# R3: 终端设备休眠时保留既有非阈值告警，不误发 resolve
tok_s = hostagent.issue_token(conn, "mbp-sleep", hours=1, uses=1, created_by="t")
enr_s = hostagent.enroll(conn, tok_s["token"], {"hostname": "mbp-sleep", "os": "macOS 15.2", "version": "2.52.7"}, "192.0.2.12")
ag_s = dict(conn.execute("SELECT * FROM agents WHERE id=?", (enr_s["agent_id"],)).fetchone())
sv_s = dict(conn.execute("SELECT * FROM servers WHERE id=?", (enr_s["server_id"],)).fetchone())
hostagent.report(conn, ag_s, sv_s, {"ts": now, "data": {
    "cpu_pct": 5, "mem_pct": 20, "device_type": "laptop", "disks": [],
    "mac": {"security": {"sip": "off"}, "thermal": {"speed_limit": 70}, "battery": {"condition": "failure"}}
}}, "192.0.2.12")
conn.commit()
alerts.run_notifications(now=now + 10)
st_before = sorted(r["key"] for r in conn.execute("SELECT key FROM alert_state WHERE server_id=?", (sv_s["id"],)))
alerts.run_notifications(now=now + 1800)
st_asleep = sorted(r["key"] for r in conn.execute("SELECT key FROM alert_state WHERE server_id=?", (sv_s["id"],)))
res_cnt = conn.execute("SELECT COUNT(*) FROM alert_events WHERE server_id=? AND kind='resolve'", (sv_s["id"],)).fetchone()[0]
check("终端设备休眠期间保留活跃 Mac 告警，不误判恢复",
      st_before == ["battery", "mac_sip", "thermal"] and st_asleep == st_before and res_cnt == 0, (st_before, st_asleep, res_cnt))

# R5: 拉取模式 poll_agent 同步 device_type 并写入 data["endpoint"]
import urllib.request as _ur  # noqa: E402
tok_p = hostagent.issue_token(conn, "mac-pull", hours=1, uses=1, created_by="t")
enr_p = hostagent.enroll(conn, tok_p["token"], {"hostname": "mac-pull", "os": "macOS 15.2", "mode": "pull",
                                                "pull_port": 19100, "version": "2.52.7"}, "127.0.0.1")
sv_p = dict(conn.execute("SELECT * FROM servers WHERE id=?", (enr_p["server_id"],)).fetchone())
class _FakePullResp:
    headers = {}
    def __init__(self, b): self._b = b
    def read(self, n=-1): return self._b
    def __enter__(self): return self
    def __exit__(self, *a): pass
_orig_uopen = _ur.urlopen
_ur.urlopen = lambda req, timeout=25: _FakePullResp(json.dumps({
    "agent_id": enr_p["agent_id"], "ts": now, "version": "2.52.7",
    "data": {"kind": "agent", "device_type": "laptop", "cpu_pct": 5.0}
}).encode())
try:
    _pok, _pdata, _perr = hostagent.poll_agent(sv_p)
finally:
    _ur.urlopen = _orig_uopen
_ag_p = dict(conn.execute("SELECT device_type FROM agents WHERE id=?", (enr_p["agent_id"],)).fetchone())
check("拉取模式同步 device_type 并标记 endpoint", _pok and _pdata.get("endpoint") is True and _ag_p["device_type"] == "laptop",
      (_pok, _pdata.get("endpoint") if _pdata else None, _ag_p))

# R12: agent_status 对休眠中的终端设备返回正常休眠提示
conn.execute("UPDATE agents SET last_seen=? WHERE id=?", (now - 3600, lap["id"]))
conn.commit()
_as_ok, _as_msg = hostagent.agent_status(lap_srv)
check("测试按钮识别休眠中的终端设备", _as_ok and "休眠中" in _as_msg, (_as_ok, _as_msg))

# R1: 非管理员账号（viewer）调用 POST /api/admin/hostagent/* 全部返回 403
import http.server as _hs, secrets as _sec, socketserver as _ss, threading as _th, urllib.error as _ue  # noqa: E402
import webapp  # noqa: E402
webapp.SECRET_FILE = os.path.join(WORK, "secret.key")
webapp.SECRET = _sec.token_hex(32)
conn.execute("INSERT OR REPLACE INTO users(username, pw_hash, role, enabled, created_at, totp_enabled) VALUES(?,?,?,1,?,1)",
             ("v_user", mdb.hash_password("Pass1234!@#"), "viewer", now))
_vu = dict(conn.execute("SELECT * FROM users WHERE username='v_user'").fetchone())
_sid = _sec.token_hex(16)
conn.execute("INSERT INTO sessions(id, username, created_at, last_seen, expires, ip, ua) VALUES(?,?,?,?,?,?,?)",
             (_sid, "v_user", now, now, now + 3600, "127.0.0.1", "test"))
conn.commit()
_vtok = webapp.make_token("v_user", _vu["session_ver"], _sid)
class _TSrv(_ss.ThreadingMixIn, _hs.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
_srv = _TSrv(("127.0.0.1", 0), webapp.Handler)
_th.Thread(target=_srv.serve_forever, daemon=True).start()
_v_codes = []
try:
    for _p, _b in (
        ("/api/admin/hostagent/urls", {"urls": ["https://evil.example.com"]}),
        ("/api/admin/hostagent/tokens", {"name": "rogue"}),
        ("/api/admin/hostagent/agents/%s/device" % lap["id"], {"device": "server"}),
        ("/api/admin/hostagent/agents/%s/revoke" % lap["id"], {}),
    ):
        _req = _ur.Request("http://127.0.0.1:%d%s" % (_srv.server_address[1], _p), data=json.dumps(_b).encode(),
                           headers={"Content-Type": "application/json", "X-Requested-With": "monitor",
                                    "Cookie": "%s=%s" % (webapp.SESSION_COOKIE, _vtok)}, method="POST")
        try:
            with _ur.urlopen(_req, timeout=5) as _resp:
                _v_codes.append(_resp.status)
        except _ue.HTTPError as _e:
            _v_codes.append(_e.code)
finally:
    _srv.shutdown()
check("普通只读用户调用 POST /api/admin/hostagent/* 全部返回 403", _v_codes == [403, 403, 403, 403], _v_codes)

ma = alerts.mac_alerts({"mem_pressure": "critical", "mac": {"thermal": {"speed_limit": 70}, "security": {"sip": "off", "filevault": "off"},
                                                                "battery": {"health_pct": 72, "cycles": 900}, "updates": {"count": 2}}})
lv = dict((x["key"], x["lv"]) for x in ma)
check("Mac 告警：内存压力、降频、SIP 为警告，FileVault、电池、更新为提示",
      lv == {"mempressure": "warn", "thermal": "warn", "mac_sip": "warn", "mac_fv": "info", "battery": "info", "mac_updates": "info"}, lv)
check("Mac 正常时没有告警", alerts.mac_alerts({"mem_pressure": "normal", "mac": {"thermal": {"warning": False}, "security": {"sip": "on", "filevault": "on"},
                                                                          "battery": {"health_pct": 95}}}) == [])
check("非 Mac 主机没有 Mac 告警", alerts.mac_alerts({"cpu_pct": 1}) == [])
ov = hostagent.overview(conn, "https://m.example.com")
row = [x for x in ov["agents"] if x["id"] == lap["id"]][0]
check("Agent 列表带 endpoint / asleep 字段与离线时长", "endpoint" in row and "asleep" in row and ov["endpoint_offline_hours"] >= 1, row)
js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
check("界面：休眠中状态、设备类型下拉、离线告警时长设置",
      "休眠中" in js and "data-dev=" in js and "tu_epo" in js and ("已启用的终端设备" in js or licensing is None))
conn.close()
print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
