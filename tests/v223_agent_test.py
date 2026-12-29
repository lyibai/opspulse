"""2.23 monitoring agent: tokens, enrollment, report, pull mode, offline marking and downloads.
Runs the real web server in-process and the real agent as a subprocess (no mocks).
The local test MySQL on 127.0.0.1:23306 is used when it is up; otherwise that check is skipped.
Run: python3 -W ignore tests/v223_agent_test.py"""
import importlib.machinery
import importlib.util
import io
import json
import re
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v223agent_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK,
                   "MONITOR_VAULT_KEY": "11" * 32, "MONITOR_KEY": os.path.join(WORK, "monitor_ed25519"),
                   "MONITOR_KNOWN_HOSTS": os.path.join(WORK, "known_hosts")})
import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import hostagent  # noqa: E402
import webapp  # noqa: E402

R, SKIP = [], []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def skip(name, why):
    SKIP.append(name)
    print("SKIP " + name + "（%s）" % why)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run_agent(args, timeout=120):
    p = subprocess.Popen([sys.executable, "-W", "ignore", agent_py] + args, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return p.returncode, out.decode("utf-8", "replace") + err.decode("utf-8", "replace")


def http(method, url, payload=None, headers=None, timeout=25):
    body = None
    h = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


# ---------------------------------------------------------------- web server
webapp.SECRET = "test-secret"
srv = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
PORT = srv.server_address[1]
BASE = "http://127.0.0.1:%d" % PORT
threading.Thread(target=srv.serve_forever, daemon=True).start()
check("测试用 Web 服务已启动", PORT > 0, PORT)

conn = mdb.connect()
conn.execute("UPDATE servers SET enabled=0")                    # 本机采集不参与这个测试
conn.commit()
tok = hostagent.issue_token(conn, "测试令牌", hours=1, uses=1, created_by="test")
conn.close()

# ---------------------------------------------------------------- enroll
code, raw = http("POST", BASE + "/api/agent/enroll", {"token": "agt_bad_token_000000000000000", "hostname": "x"})
check("无效令牌注册被拒绝（403）", code == 403, code)

cfg_path = os.path.join(WORK, "agent.json")
agent_py = os.path.join(ROOT, "agent", "monitor_agent.py")
env = dict(os.environ, PYTHONIOENCODING="utf-8")
rc, msg = run_agent(["--config", cfg_path, "enroll", "--server", BASE, "--token", tok["token"], "--no-service"], 60)
check("Agent enroll 成功", rc == 0, msg)
check("配置文件权限 600", os.path.exists(cfg_path) and (os.stat(cfg_path).st_mode & 0o777) == 0o600,
      oct(os.stat(cfg_path).st_mode) if os.path.exists(cfg_path) else "missing")
cfg = json.load(open(cfg_path)) if os.path.exists(cfg_path) else {}
check("配置中保存了 agent_id / secret", bool(cfg.get("agent_id")) and bool(cfg.get("secret")), cfg)

conn = mdb.connect()
agent = conn.execute("SELECT * FROM agents WHERE id=?", (cfg.get("agent_id"),)).fetchone()
server = conn.execute("SELECT * FROM servers WHERE id=?", (agent["server_id"],)).fetchone() if agent else None
conn.close()
check("注册后自动建立监控对象（conn_type=agent）", bool(server) and server["conn_type"] == "agent",
      dict(server) if server else None)

code, raw = http("POST", BASE + "/api/agent/enroll", {"token": tok["token"], "hostname": "again"})
check("一次性令牌不能重复使用（403）", code == 403, code)

# ---------------------------------------------------------------- report
rc, msg = run_agent(["--config", cfg_path, "once", "--push"], 180)
check("Agent 采集并上报成功", rc == 0, msg)
conn = mdb.connect()
snap = conn.execute("SELECT ts, ok, data, m FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                    (server["id"],)).fetchone()
conn.close()
data = json.loads(snap["data"] or "{}") if snap else {}
check("快照已入库且成功", bool(snap) and snap["ok"] == 1, dict(snap) if snap else None)
check("快照里有系统与资源数据", bool(data.get("hostname")) and data.get("mem_total") and data.get("disks"),
      {k: data.get(k) for k in ("hostname", "mem_total", "disks")})
check("快照带 Agent 标记与版本", (data.get("kind") == "agent") and (data.get("agent") or {}).get("version"),
      data.get("agent"))
check("趋势字段已写入", bool(snap and snap["m"]), snap["m"] if snap else None)

code, raw = http("POST", BASE + "/api/agent/report", {"data": {"cpu_pct": 1}},
                 {"Authorization": "Bearer %s.wrongsecretwrongsecretwrong" % cfg.get("agent_id", "")})
check("错误密钥上报被拒绝（401）", code == 401, code)


# MySQL 握手包版本解析：即使需要登录也应能免密读到服务端版本。
class _HandshakeSocket(object):
    def __init__(self, data):
        self.data = data

    def settimeout(self, *a):
        pass

    def recv(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out

    def close(self):
        pass


_loader = importlib.machinery.SourceFileLoader("monitor_agent_probe_test", agent_py)
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
_agent_mod = importlib.util.module_from_spec(_spec)
_loader.exec_module(_agent_mod)
_payload = b"\x0a8.0.99-test\x00" + b"\x00" * 24
_packet = struct.pack("<I", len(_payload))[:3] + b"\x00" + _payload
_orig_connect, _orig_which, _orig_run = (
    _agent_mod.socket.create_connection, _agent_mod.which, _agent_mod.run)
try:
    _agent_mod.socket.create_connection = lambda *a, **k: _HandshakeSocket(_packet)
    _agent_mod.which = lambda name: "/usr/bin/mysql"
    _agent_mod.run = lambda *a, **k: (1, "", "ERROR 1045 (28000): Access denied")
    _entry = {}
    _agent_mod._probe_mysql("127.0.0.1", 33060, _entry, [])
finally:
    _agent_mod.socket.create_connection, _agent_mod.which, _agent_mod.run = (
        _orig_connect, _orig_which, _orig_run)
check("MySQL 握手包可免密读到版本", _entry.get("version") == "8.0.99-test"
      and _entry.get("auth") == "required", _entry)

# 同一 mysqld 同时监听 33060（X Protocol）和 3306 时，应优先探测经典端口。
_orig_probe = _agent_mod._probe_mysql
_probe_ports = []
try:
    _agent_mod._probe_mysql = lambda host, port, entry, cfg: _probe_ports.append(port)
    _agent_mod.discover_databases(
        [{"name": "mysqld", "cmdline": "/usr/sbin/mysqld", "pid": 1}],
        [{"proc": "mysqld", "addr": "0.0.0.0:33060"}, {"proc": "mysqld", "addr": "0.0.0.0:3306"}], {})
finally:
    _agent_mod._probe_mysql = _orig_probe
check("MySQL 进程优先探测经典端口 3306", _probe_ports == [3306], _probe_ports)

# 本机 MySQL 23306：协议探测能读到版本
mydb = [d for d in data.get("databases") or [] if d.get("engine") == "mysql"]
if mydb:
    check("发现本机 MySQL 并读到版本", bool(mydb[0].get("version")), mydb[0])
else:
    skip("发现本机 MySQL 并读到版本", "本机没有运行 23306 测试库")

# ---------------------------------------------------------------- pull mode
pull_port = free_port()
_c = mdb.connect()
tok2 = hostagent.issue_token(_c, "拉取令牌", hours=1, uses=1, created_by="test")
_c.close()
cfg2 = os.path.join(WORK, "agent-pull.json")
rc, msg = run_agent(["--config", cfg2, "enroll", "--server", BASE, "--token", tok2["token"], "--mode", "pull",
                     "--pull-port", str(pull_port), "--no-service"], 60)
check("拉取模式注册成功", rc == 0, msg)
proc = subprocess.Popen([sys.executable, "-W", "ignore", agent_py, "--config", cfg2, "run"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
try:
    up = False
    for _ in range(40):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/health" % pull_port, timeout=2) as r:
                up = r.getcode() == 200
                break
        except Exception:
            time.sleep(0.5)
    check("拉取模式监听 9100 类接口", up, pull_port)
    conn = mdb.connect()
    row = conn.execute("SELECT * FROM agents WHERE mode='pull' ORDER BY first_seen DESC LIMIT 1").fetchone()
    pull_agent_id = row["id"]
    srv_row = mdb.get_server(conn, row["server_id"])
    conn.close()
    ok, pulled, err = hostagent.poll_agent(srv_row)
    check("平台拉取到完整数据", ok and (pulled or {}).get("mem_total"), err)
    code, raw = http("GET", "http://127.0.0.1:%d/metrics" % pull_port)
    check("拉取接口要求密钥（401）", code == 401, code)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()

# ---------------------------------------------------------------- offline + collector behaviour
conn = mdb.connect()
c = conn.cursor()
old = int(time.time()) - 4 * hostagent.DEFAULT_INTERVAL
# 在 Mac 上运行时 Agent 会上报为终端设备（离线按小时计）；这里验证服务器的离线判定，先指定为服务器
c.execute("UPDATE agents SET device_override='server' WHERE server_id=?", (server["id"],))
c.execute("UPDATE snapshots SET ts=? WHERE server_id=?", (old, server["id"]))
conn.commit()
before = c.execute("SELECT COUNT(*) FROM snapshots WHERE server_id=?", (server["id"],)).fetchone()[0]
msg = hostagent.maybe_mark_offline(c, dict(server), int(time.time()))
conn.commit()
after = c.execute("SELECT COUNT(*) FROM snapshots WHERE server_id=?", (server["id"],)).fetchone()[0]
conn.close()
check("超过 2 个周期未上报会记失败快照", bool(msg) and after == before + 1, (msg, before, after))

import collector  # noqa: E402
conn = mdb.connect()
conn.execute("UPDATE servers SET enabled=0 WHERE id=(SELECT server_id FROM agents WHERE mode='pull')")
conn.commit()
before = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
conn.close()
collector.collect_all()                                      # 推送模式的 Agent 不应被主动探测
conn = mdb.connect()
after = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
conn.close()
check("采集器不主动探测推送模式的 Agent", after == before, (before, after))

# ---------------------------------------------------------------- revoke
conn = mdb.connect()
hostagent.revoke_agent(conn, cfg["agent_id"])
conn.close()
code, raw = http("POST", BASE + "/api/agent/report", {"data": {}},
                 {"Authorization": "Bearer %s.%s" % (cfg["agent_id"], cfg["secret"])})
check("吊销后上报被拒绝（401）", code == 401, code)

# ---------------------------------------------------------------- downloads + overview
for name, needle in (("install.sh", b"--server"), ("monitor_agent.py", b"VERSION = ")):
    code, raw = http("GET", BASE + "/agent/" + name)
    check("下载 /agent/%s" % name, code == 200 and needle in raw, (code, raw[:80]))
code, raw = http("GET", BASE + "/agent/offline.tar.gz")
names = []
if code == 200 and raw[:2] == b"\x1f\x8b":
    import tarfile as _tarfile
    with _tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as _tf:
        names = _tf.getnames()
check("下载离线包（含中文安装说明）", code == 200 and raw[:2] == b"\x1f\x8b"
      and "monitor-agent/安装说明.txt" in names, (code, raw[:20], names))
conn = mdb.connect()
view = hostagent.overview(conn, BASE)
conn.close()
check("控制台概览包含 Agent 与令牌", len(view["agents"]) >= 2 and len(view["tokens"]) >= 2, view["agents"])
check("安装命令里带平台地址", "/agent/install.sh" in view["install"]["linux"], view["install"]["linux"])

# 2.30.1: 自动推送使用已上传的本地文件，不再把 /tmp/... 交给 curl 当 URL。
from unittest import mock  # noqa: E402
calls = []


def fake_run(cmd, timeout=0, input=None):
    calls.append((cmd, input))
    return 0, b"", b""


with open(os.path.join(ROOT, "agent", "monitor_agent.py"), "rb") as f:
    agent_py_bytes = f.read()
with open(os.path.join(ROOT, "agent", "install.sh"), "rb") as f:
    install_sh_bytes = f.read()
with mock.patch.object(mdb, "ssh_cmd", side_effect=lambda server, cmd: cmd), \
        mock.patch.object(mdb, "run", side_effect=fake_run):
    ok, msg, output = hostagent.push_install({"conn_type": "ssh"}, BASE, "agt_" + "x" * 24)
install_cmd = calls[-1][0] if calls else ""
check("自动推送改用离线目录安装", ok and "--offline-dir /tmp/monitor-agent-install" in install_cmd
      and "--source" not in install_cmd, (ok, msg, install_cmd))
check("自动推送仍上传 Agent 与安装脚本", len(calls) == 4 and calls[1][1] == agent_py_bytes
      and calls[2][1] == install_sh_bytes, len(calls))

bad_src = os.path.join(WORK, "not-an-agent.py")
with open(bad_src, "w") as f:
    f.write("not an agent\n")
p = subprocess.run(["sh", os.path.join(ROOT, "agent", "install.sh"), "--server", "http://127.0.0.1:9",
                    "--token", "agt_" + "x" * 24, "--source", bad_src, "--no-service"],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
out = p.stdout.decode("utf-8", "replace")
check("安装脚本识别本地 --source 文件", p.returncode != 0 and "使用已上传的 Agent" in out
      and "No host part" not in out and "curl:" not in out, out[-500:])
p = subprocess.run(["sh", "-n", os.path.join(ROOT, "agent", "install.sh")],
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
check("Agent 安装脚本语法检查", p.returncode == 0, p.stdout.decode("utf-8", "replace"))

# ---------------------------------------------------------------- admin API（真实会话）
conn = mdb.connect()
conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('security','{\"mfa\":\"off\"}')")
conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) "
             "VALUES('admin',?, 'admin',1,1,'测试',?)", (mdb.hash_password("Admin-test-1"), int(time.time())))
sid = "a" * 24
conn.execute("INSERT OR REPLACE INTO sessions(id,username,created_at,last_seen,expires,ip,ua,device,how,ver,revoked) "
             "VALUES(?,?,?,?,?,?,?,?,?,1,0)", (sid, "admin", int(time.time()), int(time.time()),
                                               int(time.time()) + 3600, "127.0.0.1", "test", "test", "test"))
conn.commit()
conn.close()
cookie = {"Cookie": "monitor_session=" + webapp.make_token("admin", 1, sid)}
code, raw = http("GET", BASE + "/api/admin/hostagent", headers=cookie)
view = json.loads(raw or b"{}")
check("控制台 Agent 页面接口可用", code == 200 and "agents" in view and "install" in view, (code, raw[:120]))
code, raw = http("GET", BASE + "/api/admin/servers", headers=cookie)
rows = json.loads(raw or b"{}").get("servers") or []
agent_rows = [x for x in rows if x.get("conn_type") == "agent"]
check("监控对象列表带 Agent 在线状态", bool(agent_rows) and "agent" in agent_rows[0], agent_rows[:1])
hdr = dict(cookie, **{"X-Requested-With": "monitor"})
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens", {"name": "页面生成", "hours": 2, "uses": 1}, headers=hdr)
made = json.loads(raw or b"{}")
check("页面生成接入令牌", code == 200 and str((made.get("token") or {}).get("token", "")).startswith("agt_"), (code, raw[:120]))
tid = (made.get("token") or {}).get("id", "0" * 12)
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens/%s/revoke" % tid, {}, headers=hdr)
check("页面吊销接入令牌", code == 200, (code, raw[:120]))
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens/%s/delete" % tid, {}, headers=hdr)
check("页面删除已吊销接入令牌", code == 200, (code, raw[:120]))
code, raw = http("GET", BASE + "/api/admin/hostagent", headers=cookie)
check("删除后令牌不再出现在列表", all(t.get("id") != tid for t in json.loads(raw or b"{}").get("tokens", [])), raw[:160])
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens", {"name": "不可删除", "hours": 2, "uses": 1}, headers=hdr)
active_tid = (json.loads(raw or b"{}").get("token") or {}).get("id", "0" * 12)
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens/%s/delete" % active_tid, {}, headers=hdr)
check("未吊销令牌不能删除并提示先吊销", code == 400 and "吊销" in raw.decode("utf-8", "replace"), (code, raw[:200]))
code, raw = http("POST", BASE + "/api/admin/hostagent/agents/%s/delete" % pull_agent_id, {}, headers=hdr)
check("在用 Agent 不能直接删除并提示先吊销或删监控对象", code == 400 and "吊销" in raw.decode("utf-8", "replace")
      and "监控对象" in raw.decode("utf-8", "replace"), (code, raw[:240]))
code, raw = http("POST", BASE + "/api/admin/hostagent/agents/%s/delete" % cfg["agent_id"], {}, headers=hdr)
check("页面删除已吊销 Agent 记录", code == 200, (code, raw[:120]))
check("删除后 Agent 记录已从数据库移除",
      mdb.connect().execute("SELECT 1 FROM agents WHERE id=?", (cfg["agent_id"],)).fetchone() is None)
code, raw = http("POST", BASE + "/api/admin/servers", {"id": "agent-manual", "name": "手工", "conn_type": "agent",
                                                      "host": ""}, headers=hdr)
body = json.loads(raw or b"{}")
check("2.24 起可以在监控对象里新增 Agent 接入对象并拿到安装命令",
      code == 200 and body.get("ok") and (body.get("agent") or {}).get("token", "").startswith("agt_"),
      (code, raw[:200]))
bound_tid = (body.get("agent") or {}).get("token_id") or (body.get("agent") or {}).get("id")
if not bound_tid:
    conn = mdb.connect()
    row = conn.execute("SELECT id FROM agent_tokens WHERE server_id='agent-manual' ORDER BY created_at DESC LIMIT 1").fetchone()
    conn.close()
    bound_tid = row["id"] if row else ""
code, raw = http("POST", BASE + "/api/admin/hostagent/tokens/%s/delete" % bound_tid, {}, headers=hdr)
check("绑定在用监控对象的令牌不能直接删除并提示删除监控对象", code == 400
      and "监控对象" in raw.decode("utf-8", "replace"), (code, raw[:240]))
code, raw = http("POST", BASE + "/api/admin/servers/agent-manual/delete", {"remove_key": False, "purge_history": False}, headers=hdr)
check("删除监控对象成功", code == 200 and json.loads(raw or b"{}").get("ok"), (code, raw[:160]))
conn = mdb.connect()
left_tok = conn.execute("SELECT 1 FROM agent_tokens WHERE id=?", (bound_tid,)).fetchone()
conn.close()
check("删除监控对象后绑定令牌自动清理", left_tok is None, bound_tid)
admin_js = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
ha_block = admin_js.split("监控 Agent（", 1)[-1].split("2.24 定制服务", 1)[0]
check("Agent 页面事件绑定使用独立变量且无占位符", "HAZ.el" not in ha_block and "HAU.el" in ha_block
      and 'id="ha_name" maxlength="40" placeholder' not in admin_js, "HAZ/HAU/placeholder")

# 2.52.7: 生成令牌后显示的安装命令必须填入令牌字符串，不能是对象（曾显示 [object Object]）
check("令牌弹窗取 token 字段填入命令", "haShowToken((r.token && r.token.token) || r.token, r.install)" in admin_js, "haShowToken")
inst = hostagent.install_commands("https://m.example.com")
check("Windows 一行命令先启用 TLS 1.2", inst["windows"].startswith("[Net.ServicePointManager]::SecurityProtocol")
      and "-bor 3072" in inst["windows"], inst["windows"][:80])
ps1 = open(os.path.join(ROOT, "agent", "install.ps1"), "rb").read()
check("install.ps1 以 UTF-8 BOM 保存（Windows PowerShell 5.1 中文系统按 GBK 读无 BOM 文件）", ps1[:3] == b"\xef\xbb\xbf", ps1[:3])
ps1_text = ps1.decode("utf-8-sig")
check("install.ps1 不覆盖自动变量 $args", not re.search(r"\$args\b", ps1_text), "args")
check("install.ps1 卸载时不因原生命令 stderr 中断", 'if ($Uninstall) {\n  $ErrorActionPreference = "Continue"' in ps1_text, "uninstall")
srv.shutdown()
print("\n%d 项通过，%d 项跳过，%d 项失败" % (sum(R), len(SKIP), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
