# -*- coding: utf-8 -*-
"""监控 Agent 的服务端（1.7）：被监控服务器装一个小程序，主动上报，不需要管理员或只读账号。

为什么要有它
  有些服务器不方便给监控平台开 SSH 账号。装上 Agent 后，程序在服务器本机采集，按固定周期把数据推给平台；
  平台只接收数据，不登录被监控机。Agent 也可以改用“平台拉取”模式：它在 9100 端口提供一个只读接口，
  由平台每 5 分钟取一次，适合平台能访问、服务器不能外连的网络。

数据流
  POST /api/agent/enroll   一次性接入令牌换 agent_id + 密钥（令牌只存哈希，用一次即作废）
  POST /api/agent/report   Bearer 密钥上报快照；失败时 Agent 本地暂存、下一轮补发
  GET  /api/agent/pull     Bearer 密钥取上报周期与要关注的服务 / 容器清单
  GET  /agent/...          Agent 程序、Linux / Windows 安装脚本、离线包

平台侧
  注册时自动在 servers 表建一行（conn_type = agent），所以总览、历史、告警、周报、分组权限都直接复用。
  采集器不再主动探测 agent 类型的主机；超过 2 个周期没有上报时写一条失败快照，离线告警沿用现有规则。

安全
  接入令牌只保存 SHA-256，页面只显示一次；Agent 密钥同样只存哈希，反向拉取需要的那份用 vault 加密保存。
  上报接口校验恒定时间比较密钥、限制请求体大小、只在固定路径接收 JSON，不读取任何 URL 参数。
"""
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shlex
import tarfile
import time
import urllib.error
import urllib.request

import monitor_db as mdb
import logstore
import tuning
import vault

AGENT_DIR = os.path.join(mdb.BASE_DIR, "agent")
AGENT_VERSION = "2.52.8"
DEFAULT_INTERVAL = 300                  # 旧版默认值；2.50 起上报间隔跟随采集周期，见 interval()
MIN_STORE_GAP = 50                      # 同一台机器两次上报间隔更短时只保留一条快照（Agent 最短 60 秒一次）
STALE_AFTER = 2 * DEFAULT_INTERVAL + 60


def interval():
    return tuning.agent_interval()


def stale_after():
    """Agent 超过 2 个上报周期加 60 秒没有联系算离线，至少 11 分钟（与旧版一致）。"""
    return max(STALE_AFTER, 2 * interval() + 60)
MAX_REPORT_COMPRESSED = 2 * 1024 * 1024
MAX_REPORT_JSON = 1200 * 1024
MAX_BODY_READ = 2000 * 1024

RE_AGENT_ID = re.compile(r"^[0-9a-f]{16}$")
RE_TOKEN = re.compile(r"^agt_[A-Za-z0-9_-]{20,80}$")
RE_KEY = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
RE_TID = re.compile(r"^[0-9a-f]{12}$")

LIST_CAP = {"disks": 24, "services": 300, "ports": 300, "containers": 100, "users": 30,
            "top_procs": 20, "apps": 60, "databases": 40, "watch": 100, "stopped_auto": 60,
            "failed_services": 60, "net_ifaces": 20, "disk_io": 60}


class AgentError(Exception):
    """带 HTTP 状态码的错误，由 webapp 转成 JSON 响应。"""

    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


# ------------------------------------------------------------------ schema
def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS agent_tokens (
        id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', token_hash TEXT NOT NULL,
        created_by TEXT NOT NULL DEFAULT '', created_at INTEGER, expires INTEGER,
        uses INTEGER NOT NULL DEFAULT 1, used INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0, last_used INTEGER,
        server_id TEXT NOT NULL DEFAULT '')""")
    tcols = [r[1] for r in conn.execute("PRAGMA table_info(agent_tokens)").fetchall()]
    if "server_id" not in tcols:               # 2.24: 令牌绑定已有监控对象，注册后就地转成 Agent 接入
        conn.execute("ALTER TABLE agent_tokens ADD COLUMN server_id TEXT NOT NULL DEFAULT ''")
    conn.execute("""CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY, server_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
        os TEXT NOT NULL DEFAULT '', arch TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '',
        agent_version TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
        mode TEXT NOT NULL DEFAULT 'push', pull_port INTEGER NOT NULL DEFAULT 9100,
        secret_hash TEXT NOT NULL, secret_enc TEXT NOT NULL DEFAULT '',
        first_seen INTEGER, last_seen INTEGER, last_report_ts INTEGER,
        reports INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agents_server ON agents(server_id)")
    acols = [r[1] for r in conn.execute("PRAGMA table_info(agents)").fetchall()]
    if "device_type" not in acols:             # 2.52.7: Agent 上报的设备类型 laptop / desktop / server
        conn.execute("ALTER TABLE agents ADD COLUMN device_type TEXT NOT NULL DEFAULT ''")
    if "device_override" not in acols:         # 管理员手工指定：'' 自动 / endpoint 终端设备 / server 服务器
        conn.execute("ALTER TABLE agents ADD COLUMN device_override TEXT NOT NULL DEFAULT ''")
    logstore.ensure_schema(conn)
    conn.commit()


# ------------------------------------------------------------------ helpers
ENDPOINT_TYPES = ("laptop", "desktop")
DEVICE_OVERRIDES = ("", "endpoint", "server")
DEVICE_LABELS = {"laptop": "笔记本", "desktop": "台式机", "server": "服务器"}


def is_endpoint(device_type, override=""):
    """2.52.7: 终端设备（会休眠、关机、离开公司网络）离线时不按宕机告警。管理员手工指定优先，其次看 Agent 上报的设备类型。"""
    if override == "endpoint":
        return True
    if override == "server":
        return False
    return device_type in ENDPOINT_TYPES


def version_tuple(v):
    """提取版本号数字元组（如 '2.52.8-lite' → (2, 52, 8)），无法解析返回 None。"""
    m = re.match(r"^(\d+(?:\.\d+)*)", str(v or "").strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def is_outdated(agent_ver, target=None):
    """Agent 数字版本是否低于平台当前 AGENT_VERSION（'-lite' 后缀不视为旧版）。"""
    av = version_tuple(agent_ver)
    tv = version_tuple(target or AGENT_VERSION)
    if not av or not tv:
        return False
    n = max(len(av), len(tv))
    return av + (0,) * (n - len(av)) < tv + (0,) * (n - len(tv))


def is_lite(agent_ver):
    """是否为纯 PowerShell 低配版 Windows Agent（版本号以 -lite 结尾）。"""
    return str(agent_ver or "").strip().lower().endswith("-lite")


ENDPOINT_SQL = ("(a.device_override='endpoint' OR (a.device_override='' AND a.device_type IN ('laptop','desktop')))")


def set_device_override(conn, aid, value):
    if value not in DEVICE_OVERRIDES:
        raise AgentError(400, "设备类型只能是 自动 / 终端设备 / 服务器")
    n = conn.execute("UPDATE agents SET device_override=? WHERE id=?", (value, aid)).rowcount
    if not n:
        raise AgentError(404, "Agent 不存在")
    conn.commit()
    return True


def _hash(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _text(v, limit):
    s = str(v if v is not None else "").strip()
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return s[:limit]


def _int(v, lo, hi, default):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _clean_list(v, cap, depth=0):
    if not isinstance(v, list):
        return []
    out = []
    for x in v[:cap]:
        if isinstance(x, dict):
            out.append({str(k)[:32]: _clean_value(y, depth + 1) for k, y in list(x.items())[:24]
                        if RE_KEY.match(str(k))})
        elif isinstance(x, (str, int, float, bool)) or x is None:
            out.append(_text(x, 300) if isinstance(x, str) else x)
    return out


def _clean_value(v, depth=0):
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return _text(v, 400)
    if depth >= 3:
        return None
    if isinstance(v, list):
        return [_clean_value(x, depth + 1) for x in v[:60]]
    if isinstance(v, dict):
        return {str(k)[:32]: _clean_value(x, depth + 1) for k, x in list(v.items())[:40]
                if RE_KEY.match(str(k))}
    return None


def sanitize_data(data):
    """只保留约定的字段形状，限制列表长度与字符串长度，避免一台机器写坏整个数据库。"""
    if not isinstance(data, dict):
        raise AgentError(400, "上报数据格式不正确")
    out = {}
    for k, v in data.items():
        k = str(k)
        if not RE_KEY.match(k):
            continue
        if k in LIST_CAP:
            out[k] = _clean_list(v, LIST_CAP[k])
        else:
            out[k] = _clean_value(v)
    raw = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > MAX_REPORT_JSON:
        raise AgentError(413, "上报数据过大")
    return out


def _srv_id_for(conn, name):
    base = re.sub(r"[^a-z0-9-]+", "-", str(name or "").lower()).strip("-")[:24]
    base = base or "host"
    if len(base) < 2:
        base = "host"
    sid = "agent-" + base
    n = 2
    while conn.execute("SELECT 1 FROM servers WHERE id=?", (sid,)).fetchone():
        suffix = "-%d" % n
        sid = "agent-" + base[:32 - len(suffix) - 6] + suffix
        n += 1
        if n > 99:
            sid = "agent-" + secrets.token_hex(6)
            break
    return sid


def _agent_rows(conn, where="", args=()):
    sql = ("SELECT a.*, s.name AS server_name, s.enabled AS server_enabled, s.host AS server_host, "
           "s.notify AS server_notify FROM agents a LEFT JOIN servers s ON s.id=a.server_id " + where +
           " ORDER BY a.last_seen DESC")
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


# ------------------------------------------------------------------ tokens
def issue_token(conn, name, hours=24, uses=1, created_by="", server_id=""):
    name = _text(name, 40) or "Agent 接入"
    hours = _int(hours, 1, 24 * 90, 24)
    uses = _int(uses, 1, 50, 1)
    token = "agt_" + secrets.token_urlsafe(32)
    tid = secrets.token_hex(6)
    now = int(time.time())
    conn.execute("INSERT INTO agent_tokens(id,name,token_hash,created_by,created_at,expires,uses,used,revoked,server_id) "
                 "VALUES(?,?,?,?,?,?,?,0,0,?)",
                 (tid, name, _hash(token), _text(created_by, 40), now, now + hours * 3600, uses,
                  _text(server_id, 64)))
    conn.commit()
    return {"id": tid, "token": token, "name": name, "expires": now + hours * 3600, "uses": uses,
            "server_id": _text(server_id, 64)}


def list_tokens(conn):
    now = int(time.time())
    out = []
    for r in conn.execute("SELECT t.*, s.id AS linked_server_id, s.name AS server_name "
                          "FROM agent_tokens t LEFT JOIN servers s ON s.id=t.server_id "
                          "ORDER BY t.created_at DESC LIMIT 100"):
        d = dict(r)
        d.pop("token_hash", None)
        d["server_exists"] = bool(not d.get("server_id") or d.get("linked_server_id"))
        d.pop("linked_server_id", None)
        d["expired"] = bool(d.get("expires") and d["expires"] < now)
        d["exhausted"] = d["used"] >= d["uses"]
        d["active"] = not (d["revoked"] or d["expired"] or d["exhausted"])
        out.append(d)
    return out


def revoke_token(conn, tid):
    if not RE_TID.match(str(tid or "")):
        raise AgentError(404, "令牌不存在")
    n = conn.execute("UPDATE agent_tokens SET revoked=1 WHERE id=? AND revoked=0", (tid,)).rowcount
    conn.commit()
    if not n:
        raise AgentError(404, "令牌不存在或已吊销")
    return True


def delete_token(conn, tid):
    """删除已吊销、已过期、已用完或绑定对象已删除的令牌；仍可用的令牌必须先吊销或先删除对应监控对象。"""
    if not RE_TID.match(str(tid or "")):
        raise AgentError(404, "令牌不存在")
    row = conn.execute("SELECT * FROM agent_tokens WHERE id=?", (tid,)).fetchone()
    if not row:
        raise AgentError(404, "令牌不存在")
    now = int(time.time())
    inactive = bool(row["revoked"] or (row["expires"] and row["expires"] < now) or row["used"] >= row["uses"])
    if not inactive:
        bound = _text(row.get("server_id") if hasattr(row, "get") else row["server_id"], 64)
        orphan = bool(bound and not conn.execute("SELECT 1 FROM servers WHERE id=?", (bound,)).fetchone())
        if not orphan:
            if bound:
                raise AgentError(400, "该令牌仍可使用并绑定了监控对象：请先吊销令牌后再删除；"
                                      "如不再监控对应对象，也可先删除该监控对象，绑定令牌会自动清理")
            raise AgentError(400, "该令牌仍可使用，请先吊销令牌后再删除")
    conn.execute("DELETE FROM agent_tokens WHERE id=?", (tid,))
    conn.commit()
    return True


# ------------------------------------------------------------------ enroll / auth
def enroll(conn, token, payload, ip):
    token = str(token or "").strip()
    if not RE_TOKEN.match(token):
        raise AgentError(403, "接入令牌无效")
    now = int(time.time())
    row = conn.execute("SELECT * FROM agent_tokens WHERE token_hash=?", (_hash(token),)).fetchone()
    if not row:
        raise AgentError(403, "接入令牌无效")
    if row["revoked"]:
        raise AgentError(403, "接入令牌已吊销")
    if row["expires"] and row["expires"] < now:
        raise AgentError(403, "接入令牌已过期，请重新生成")
    if row["used"] >= row["uses"]:
        raise AgentError(403, "接入令牌已用完，请重新生成")
    claimed = conn.execute("UPDATE agent_tokens SET used=used+1, last_used=? WHERE id=? AND revoked=0 "
                           "AND used<uses AND (expires IS NULL OR expires>?)", (now, row["id"], now)).rowcount
    if not claimed:                                  # 并发注册时只有一个请求能拿到令牌
        conn.rollback()
        raise AgentError(403, "接入令牌已用完，请重新生成")
    hostname = _text(payload.get("hostname"), 64) or ip
    os_name = _text(payload.get("os"), 80)
    arch = _text(payload.get("arch"), 20)
    kernel = _text(payload.get("kernel"), 80)
    version = _text(payload.get("version"), 20)
    mode = payload.get("mode") if payload.get("mode") in ("push", "pull") else "push"
    pull_port = _int(payload.get("pull_port"), 1024, 65535, 9100)
    agent_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    bound = _text(row["server_id"], 64)
    existing = conn.execute("SELECT * FROM servers WHERE id=?", (bound,)).fetchone() if bound else None
    if existing:                                       # 2.24: 令牌绑定已有监控对象 —— 就地改成 Agent 接入，保留 ID、名称、分组
        sid = existing["id"]
        name = existing["name"]
        note = existing["note"] or ("Agent 接入" + ("（%s）" % os_name if os_name else ""))
        conn.execute("UPDATE servers SET conn_type='agent', host=?, port=22, user='', jump='', enabled=1, "
                     "note=?, updated_at=? WHERE id=?", (ip, note, now, sid))
    else:
        sid = _srv_id_for(conn, hostname)
        name = hostname[:40] or ("Agent " + agent_id[:6])
        note = "Agent 接入" + ("（%s）" % os_name if os_name else "")
        sort = (conn.execute("SELECT MAX(sort) FROM servers").fetchone()[0] or 0) + 10
        conn.execute("""INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp,watch,group_id)
                        VALUES(?,?,?,?,?,?,?,1,?,?,?,?,1,'','{}',NULL)""",
                     (sid, name, "agent", ip, 22, "", "", sort, note, now, now))
    conn.execute("DELETE FROM agents WHERE server_id=?", (sid,))     # 重新安装时旧密钥立即失效
    try:
        sealed = vault.seal(secret)
    except Exception:
        sealed = ""                       # 没有可用的 vault.key 时只能推送；反向拉取会提示重新接入
    conn.execute("""INSERT INTO agents(id,server_id,name,os,arch,kernel,agent_version,ip,mode,pull_port,
                    secret_hash,secret_enc,first_seen,last_seen,last_report_ts,reports,revoked)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,0)""",
                 (agent_id, sid, hostname, os_name, arch, kernel, version, ip, mode, pull_port,
                  _hash(secret), sealed, now))
    conn.commit()
    return {"agent_id": agent_id, "secret": secret, "server_id": sid, "name": name, "mode": mode,
            "interval": interval(), "pull_port": pull_port, "version": AGENT_VERSION,
            "watch": {"services": [], "containers": []}, "log_targets": logstore.targets_for_server(conn, sid),
            "server_urls": alt_urls(conn)}


def authenticate(conn, header):
    """Authorization: Bearer <agent_id>.<secret> —— 返回 (agent, server)。"""
    h = str(header or "").strip()
    if not h.lower().startswith("bearer "):
        raise AgentError(401, "缺少 Agent 密钥")
    raw = h[7:].strip()
    if "." not in raw:
        raise AgentError(401, "Agent 密钥格式不正确")
    aid, secret = raw.split(".", 1)
    if not RE_AGENT_ID.match(aid) or not 20 <= len(secret) <= 100:
        raise AgentError(401, "Agent 密钥格式不正确")
    row = conn.execute("SELECT * FROM agents WHERE id=?", (aid,)).fetchone()
    if not row or row["revoked"]:
        raise AgentError(401, "Agent 未接入或已吊销")
    if not hmac.compare_digest(_hash(secret), row["secret_hash"]):
        raise AgentError(401, "Agent 密钥不正确")
    server = conn.execute("SELECT * FROM servers WHERE id=?", (row["server_id"],)).fetchone()
    if not server:
        raise AgentError(410, "这台服务器已从监控平台移除，请重新接入")
    return dict(row), dict(server)


# ------------------------------------------------------------------ report / pull
def _enabled_log_targets(conn, server_id):
    if not logstore.load_settings(conn)["enabled"]:
        return []
    return logstore.targets_for_server(conn, server_id)


def _ingest_agent_logs(conn, agent, server, logs, now):
    """忽略伪造的规则与 source；Agent 只能写本服务器、已启用且名称匹配的规则。"""
    if logs is None:
        return {"accepted": 0, "skipped": 0}
    if not isinstance(logs, list):
        raise AgentError(400, "logs 必须是数组")
    targets = _enabled_log_targets(conn, server["id"])
    by_id = {str(t["id"]): t for t in targets}
    by_name = {t["name"]: t for t in targets}
    events, skipped = [], 0
    max_batch = int(logstore.load_settings(conn)["max_batch"])
    if len(logs) > max_batch:
        raise AgentError(400, "单次最多上报 %d 条日志" % max_batch)
    for item in logs:
        if not isinstance(item, dict):
            skipped += 1
            continue
        target_id = item.get("target_id", item.get("rule_id"))
        name = _text(item.get("name"), 60)
        target = by_id.get(str(target_id)) if target_id is not None else by_name.get(name)
        if not target or target["name"] != name:
            skipped += 1
            continue
        event = {k: item.get(k) for k in ("ts", "level", "severity", "message", "msg", "attrs", "trace_id", "span_id")
                 if k in item}
        event["source"] = target["source"]
        events.append(event)
    if not events:
        return {"accepted": 0, "skipped": skipped}
    try:
        out = logstore.ingest(conn, events, now=now, actor="agent:" + str(agent.get("id") or ""))
    except mdb.ValidationError as e:
        raise AgentError(400, str(e))
    out["skipped"] += skipped
    return out


def _license_allows(conn, server_id):
    """商业版检查对象是否在许可证允许采集的范围内（无 licensing 模块的自用版始终放行）。"""
    try:
        import licensing
    except ImportError:
        return True
    allowed = licensing.allowed(mdb.list_servers(conn, enabled_only=True), conn)
    return any(s["id"] == server_id for s in allowed)


def report(conn, agent, server, payload, ip):
    now = int(time.time())
    data = sanitize_data(payload.get("data") or {})
    try:
        ts = int(payload.get("ts") or now)
    except (TypeError, ValueError):
        ts = now
    ts = max(now - 86400, min(now + 300, ts))           # 允许补发，但不接受明显错误的时间
    hostname = _text(payload.get("hostname"), 64)
    os_name = _text(payload.get("os"), 80)
    arch = _text(payload.get("arch"), 20)
    kernel = _text(payload.get("kernel"), 80)
    version = _text(payload.get("version"), 20)
    dtype = data.get("device_type") if data.get("device_type") in ("laptop", "desktop", "server") else ""
    data["endpoint"] = is_endpoint(dtype or agent.get("device_type") or "", agent.get("device_override") or "")
    sets = ["last_seen=?", "last_report_ts=MAX(IFNULL(last_report_ts,0), ?)", "reports=reports+1", "ip=?"]
    args = [now, ts, ip]
    for col, val in (("name", hostname), ("os", os_name), ("arch", arch), ("kernel", kernel),
                     ("agent_version", version), ("device_type", dtype)):
        if val:
            sets.append(col + "=?")
            args.append(val)
    args.append(agent["id"])
    conn.execute("UPDATE agents SET " + ", ".join(sets) + " WHERE id=?", args)
    if ip and (not server.get("host") or server["host"] == agent.get("ip") or server.get("conn_type") == "agent"):
        if server["host"] != ip:
            conn.execute("UPDATE servers SET host=?, updated_at=? WHERE id=?", (ip, now, server["id"]))
    permitted = bool(server.get("enabled", 1)) and _license_allows(conn, server["id"])
    log_result = _ingest_agent_logs(conn, agent, server, payload.get("logs"), now) if permitted else {"accepted": 0, "skipped": 0}
    last = conn.execute("SELECT ts FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                        (server["id"],)).fetchone()
    stored = permitted and (not last or ts - last["ts"] >= MIN_STORE_GAP or ts < last["ts"])
    if stored:
        try:                                              # 网络速率要靠上一条快照，与采集器同一套算法
            import collector
            collector.add_rates(conn, server["id"], ts, data)
        except Exception:
            pass
        conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,1,?,NULL,?)",
                     (ts, server["id"], json.dumps(data, ensure_ascii=False, separators=(",", ":")),
                      mdb.trend_metrics(data)))
    conn.commit()
    return {"ok": True, "stored": stored, "server_id": server["id"], "name": server["name"],
            "interval": interval(), "watch": mdb.watch_of(server), "version": AGENT_VERSION,
            "log_targets": _enabled_log_targets(conn, server["id"]), "server_urls": alt_urls(conn),
            "logs_accepted": log_result["accepted"], "logs_skipped": log_result["skipped"]}


def pull_config(agent, server, conn=None):
    own = conn is None
    conn = conn or mdb.connect()
    try:
        return {"ok": True, "interval": interval(), "watch": mdb.watch_of(server),
                "server_id": server["id"], "name": server["name"], "version": AGENT_VERSION,
                "mode": agent.get("mode") or "push", "log_targets": _enabled_log_targets(conn, server["id"]),
                "server_urls": alt_urls(conn)}
    finally:
        if own:
            conn.close()


def poll_agent(server):
    """采集器用：拉取模式（agent 监听 9100），或返回 False 表示这台是推送模式、不用平台探测。"""
    conn = mdb.connect()
    try:
        row = conn.execute("SELECT * FROM agents WHERE server_id=? AND revoked=0",
                           (server["id"],)).fetchone()
    finally:
        conn.close()
    if not row:
        return False, None, "Agent 未接入或已吊销"
    agent = dict(row)
    if agent.get("mode") != "pull":
        return False, None, "agent-push"
    secret = ""
    try:
        secret = vault.safe_unseal(agent.get("secret_enc") or "")
    except Exception:
        secret = ""
    if not secret:
        return False, None, "Agent 密钥不可用，请在控制台重新生成接入令牌并重新安装"
    port = int(agent.get("pull_port") or 9100)
    host = server.get("host") or "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"                               # IPv6 字面量
    url = "http://%s:%d/metrics" % (host, port)
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer %s.%s" % (agent["id"], secret),
        "Accept": "application/gzip, application/json", "User-Agent": "monitor-agent-pull/" + AGENT_VERSION})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read(MAX_REPORT_COMPRESSED + 1)
            if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
                raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_BODY_READ + 1)
    except urllib.error.HTTPError as e:
        return False, None, "Agent 返回 %d（检查密钥与拉取端口）" % e.code
    except Exception as e:
        return False, None, "连接 Agent 失败：%s" % e
    if len(raw) > MAX_BODY_READ:
        return False, None, "Agent 返回的数据过大"
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False, None, "Agent 返回的不是 JSON"
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        return False, None, "Agent 返回的数据不完整"
    try:
        data = sanitize_data(data)
    except AgentError as e:
        return False, None, e.message
    dtype = data.get("device_type") if data.get("device_type") in ("laptop", "desktop", "server") else ""
    data["endpoint"] = is_endpoint(dtype or agent.get("device_type") or "", agent.get("device_override") or "")
    conn = mdb.connect()
    try:
        now = int(time.time())
        sets = ["last_seen=?", "last_report_ts=?", "reports=reports+1"]
        args = [now, now]
        for col, val in (("name", _text(data.get("hostname"), 64)), ("os", _text(data.get("os"), 80)),
                         ("arch", _text(data.get("arch"), 20)), ("kernel", _text(data.get("kernel"), 80)),
                         ("agent_version", _text(body.get("version"), 20)), ("device_type", dtype)):
            if val:
                sets.append(col + "=?")
                args.append(val)
        args.append(agent["id"])
        conn.execute("UPDATE agents SET " + ", ".join(sets) + " WHERE id=?", args)
        conn.commit()
    finally:
        conn.close()
    return True, data, None


def maybe_mark_offline(c, server, now):
    """推送模式的 Agent 由它自己写快照；超过 2 个周期没有上报时补一条失败快照，离线告警照常工作。"""
    last = c.execute("SELECT ts, ok, error FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                     (server["id"],)).fetchone()
    if last and now - last["ts"] < interval() - 30:
        return None                                   # 一个周期内只判断一次
    last_ok = c.execute("SELECT ts FROM snapshots WHERE server_id=? AND ok=1 ORDER BY ts DESC LIMIT 1",
                        (server["id"],)).fetchone()
    ag = c.execute("SELECT device_type, device_override FROM agents WHERE server_id=? AND revoked=0", (server["id"],)).fetchone()
    endpoint = bool(ag) and is_endpoint(ag["device_type"], ag["device_override"])
    if last_ok:
        if now - last_ok["ts"] <= (tuning.endpoint_offline_after() if endpoint else stale_after()):
            return None                               # 2.52.7: 终端设备在设定时长内视为休眠，不写失败快照
        if endpoint:
            msg = "Agent 未上报（终端设备，最近一次 %d 小时前，可能长时间关机或离开网络）" % int((now - last_ok["ts"]) / 3600)
        else:
            msg = "Agent 未上报（最近一次 %d 分钟前）" % int((now - last_ok["ts"]) / 60)
    else:
        created = server.get("created_at") or now
        if now - created <= stale_after():
            return None
        msg = "Agent 已接入，但还没有上报任何数据"
    if last and not last["ok"] and "Agent 未上报" not in (last["error"] or ""):
        return None                                   # 已有别的失败原因，不覆盖
    c.execute("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,0,NULL,?,NULL)",
              (now, server["id"], msg))
    return msg


def agent_status(server):
    """控制台“测试”按钮：看最近一次上报时间，而不是去连 SSH。"""
    conn = mdb.connect()
    try:
        row = conn.execute("SELECT * FROM agents WHERE server_id=?", (server["id"],)).fetchone()
        last = conn.execute("SELECT ts, ok, error FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                            (server["id"],)).fetchone()
    finally:
        conn.close()
    if not row:
        return False, "这台服务器没有 Agent 接入记录"
    a = dict(row)
    if a["revoked"]:
        return False, "Agent 已吊销，需要重新生成接入令牌并安装"
    now = int(time.time())
    ago = now - (a.get("last_seen") or 0)
    if not a.get("last_seen"):
        return False, "Agent 已注册，还没有上报过数据"
    if ago > stale_after():
        if is_endpoint(a.get("device_type") or "", a.get("device_override") or "") and ago <= tuning.endpoint_offline_after():
            return True, "终端设备休眠中，%d 分钟前最后上报（上次 %s；超过 %d 小时未上报才告警）" % (
                ago // 60, time.strftime("%m-%d %H:%M", time.localtime(a["last_seen"])),
                int(tuning.endpoint_offline_after() // 3600))
        return False, "Agent 已 %d 分钟没有上报（上次 %s）" % (ago // 60, time.strftime(
            "%m-%d %H:%M", time.localtime(a["last_seen"])))
    ver = a.get("agent_version") or "?"
    msg = "Agent 在线，%d 秒前上报（版本 %s，%s 模式）" % (ago, ver, "平台拉取" if a.get("mode") == "pull" else "主动推送")
    if last and not last["ok"]:
        msg += "；最近一次采集失败：" + (last["error"] or "")
    return True, msg


# ------------------------------------------------------------------ admin views
def overview(conn, base_url):
    now = int(time.time())
    agents = []
    for a in _agent_rows(conn):
        a.pop("secret_hash", None)
        a.pop("secret_enc", None)
        a["online"] = bool(a.get("last_seen") and now - a["last_seen"] <= stale_after() and not a.get("revoked"))
        a["ago"] = (now - a["last_seen"]) if a.get("last_seen") else None
        a["endpoint"] = is_endpoint(a.get("device_type") or "", a.get("device_override") or "")
        a["asleep"] = bool(a["endpoint"] and not a["online"] and a.get("last_seen") and not a.get("revoked")
                           and now - a["last_seen"] <= tuning.endpoint_offline_after())
        a["lite"] = is_lite(a.get("agent_version"))
        a["outdated"] = (not a.get("revoked")) and is_outdated(a.get("agent_version"))
        agents.append(a)
    return {"agents": agents, "tokens": list_tokens(conn), "install": install_commands(base_url, alt_urls(conn)),
            "alt_urls": alt_urls(conn), "base_url": (base_url or "").rstrip("/"), "mac_python": runtime_status(),
            "interval": interval(), "stale_after": stale_after(), "version": AGENT_VERSION,
            "outdated_count": sum(1 for a in agents if a["outdated"]),
            "endpoint_offline_hours": int(tuning.endpoint_offline_after() // 3600),
            "downloads": {"script": (base_url or "") + "/agent/monitor_agent.py",
                          "linux": (base_url or "") + "/agent/install.sh",
                          "windows": (base_url or "") + "/agent/install.ps1",
                          "windows_lite": (base_url or "") + "/agent/monitor_agent_lite.ps1",
                          "offline": (base_url or "") + "/agent/offline.tar.gz"}}


def revoke_agent(conn, aid):
    if not RE_AGENT_ID.match(str(aid or "")):
        raise AgentError(404, "Agent 不存在")
    n = conn.execute("UPDATE agents SET revoked=1 WHERE id=? AND revoked=0", (aid,)).rowcount
    conn.commit()
    if not n:
        raise AgentError(404, "Agent 不存在或已吊销")
    return True


def delete_agent(conn, aid):
    """删除已吊销的 Agent 记录；仍可用的 Agent 需先吊销密钥或先删除对应监控对象。"""
    if not RE_AGENT_ID.match(str(aid or "")):
        raise AgentError(404, "Agent 不存在")
    row = conn.execute("SELECT revoked, server_id FROM agents WHERE id=?", (aid,)).fetchone()
    if not row:
        raise AgentError(404, "Agent 不存在")
    if not row["revoked"]:
        bound = _text(row["server_id"], 64)
        orphan = bool(bound and not conn.execute("SELECT 1 FROM servers WHERE id=?", (bound,)).fetchone())
        if not orphan:
            raise AgentError(400, "该 Agent 仍在使用：请先吊销密钥后再删除；"
                                  "如需彻底移除，请先在“监控对象”中删除对应对象，Agent 记录会自动清理")
    conn.execute("DELETE FROM agents WHERE id=?", (aid,))
    conn.commit()
    return True


RE_ALT_URL = re.compile(r"^https?://[A-Za-z0-9._:\[\]-]{3,200}(/[A-Za-z0-9._~/-]{0,100})?$")


def alt_urls(conn=None):
    """2.52.7: 备用上报地址（如内网平台对外开放的公网 Agent 入口）。Agent 主地址不通时依次尝试。"""
    own = conn is None
    conn = conn or mdb.connect()
    try:
        raw = mdb.get_meta(conn, "agent_alt_urls")
    finally:
        if own:
            conn.close()
    try:
        v = json.loads(raw) if raw else []
    except ValueError:
        v = []
    return [u for u in v if isinstance(u, str) and RE_ALT_URL.match(u)][:5]


def set_alt_urls(conn, values):
    out = []
    for v in values if isinstance(values, list) else str(values or "").replace(",", "\n").split("\n"):
        u = str(v or "").strip().rstrip("/")
        if not u:
            continue
        if not RE_ALT_URL.match(u):
            raise AgentError(400, "地址格式不正确：%s（需要 https://域名[:端口]）" % u[:80])
        if u not in out:
            out.append(u)
    if len(out) > 5:
        raise AgentError(400, "备用上报地址最多 5 个")
    mdb.set_meta(conn, "agent_alt_urls", json.dumps(out))
    conn.commit()
    return out


def _alt_args(alts, win=False):
    alts = [u for u in (alts if alts is not None else alt_urls())]
    if not alts:
        return ""
    return (" -ServerAlt '%s'" if win else " --server-alt %s") % ",".join(alts)


def install_commands(base_url, alts=None):
    base = (base_url or "").rstrip("/")
    alts = [u for u in (alts if alts is not None else alt_urls()) if u != base]
    a, aw = _alt_args(alts), _alt_args(alts, win=True)
    return {
        "linux": "curl -fsSL %s/agent/install.sh | sh -s -- --server %s --token __TOKEN__%s" % (base, base, a),
        "linux_pull": "curl -fsSL %s/agent/install.sh | sh -s -- --server %s --token __TOKEN__ --mode pull%s" % (base, base, a),
        "windows": ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; $t='__TOKEN__'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
                    "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
                    "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Token $t%s"
                    % (base, aw)),
        "windows_lite": ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; $t='__TOKEN__'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
                         "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
                         "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Token $t -Lite%s"
                         % (base, aw)),
        "upgrade_linux": "curl -fsSL %s/agent/install.sh | sh -s -- --server %s --upgrade%s" % (base, base, a),
        "upgrade_windows": ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
                            "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
                            "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Upgrade%s"
                            % (base, aw)),
        "upgrade_windows_lite": ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
                                 "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
                                 "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Upgrade -Lite%s"
                                 % (base, aw)),
        "offline": ("# 在能上网的电脑下载 %s/agent/offline.tar.gz ，拷到服务器后执行：\n"
                    "tar xzf offline.tar.gz && cd monitor-agent && sh install.sh --server %s --token __TOKEN__%s"
                    % (base, base, a)),
    }


def commands_for(base_url, token, mode="push", pull_port=9100):
    """2.24: 绑定某一台监控对象的一次性安装命令（令牌已填好，页面只显示一次）。"""
    base = (base_url or "").rstrip("/")
    alts = [u for u in alt_urls() if u != base]
    mode_arg = " --mode pull --pull-port %d" % _int(pull_port, 1024, 65535, 9100) if mode == "pull" else ""
    mode_arg += _alt_args(alts)
    win = ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; $t='%s'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
           "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
           "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Token $t%s"
           % (base, token, (" -Mode pull -PullPort %d" % _int(pull_port, 1024, 65535, 9100) if mode == "pull" else "")
              + _alt_args(alts, win=True)))
    win_lite = ("[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $s='%s'; $t='%s'; iwr \"$s/agent/install.ps1\" -UseBasicParsing "
                "-OutFile \"$env:TEMP\\monitor-agent-install.ps1\"; "
                "powershell -ExecutionPolicy Bypass -File \"$env:TEMP\\monitor-agent-install.ps1\" -Server $s -Token $t -Lite%s"
                % (base, token, _alt_args(alts, win=True)))
    return {
        "linux": "curl -fsSL %s/agent/install.sh | sh -s -- --server %s --token %s%s" % (base, base, token, mode_arg),
        "windows": win,
        "windows_lite": win_lite,
        "offline": ("# 在能上网的电脑下载 %s/agent/offline.tar.gz ，拷到服务器后执行：\n"
                    "tar xzf offline.tar.gz && cd monitor-agent && sh install.sh --server %s --token %s%s"
                    % (base, base, token, mode_arg)),
    }


def attach(conn, server, mode="push", pull_port=9100, created_by="", hours=24):
    """2.24: 为一个已有监控对象生成接入令牌，注册时沿用这个对象而不是新建一台。"""
    mode = "pull" if mode == "pull" else "push"
    pull_port = _int(pull_port, 1024, 65535, 9100)
    tok = issue_token(conn, "接入 " + server["name"], hours=hours, uses=1, created_by=created_by,
                      server_id=server["id"])
    tok["mode"] = mode
    tok["pull_port"] = pull_port
    tok["server_name"] = server["name"]
    return tok


def push_install(server, base_url, token, mode="push", pull_port=9100):
    """2.24: 用现有的 SSH 连接把 Agent 推到被监控服务器并直接安装（不需要用户再敲命令）。

    返回值 (ok, message, output)。失败时调用方仍应展示手动安装命令，不会影响现有 SSH 采集。"""
    if server.get("conn_type") != "ssh":
        return False, "只有 Linux（SSH）对象可以自动推送，请按命令手动安装", ""
    src = agent_file("monitor_agent.py")
    sh = agent_file("install.sh")
    if not src or not sh:
        return False, "平台缺少 Agent 安装文件，请重新部署后再试", ""
    base = (base_url or "").rstrip("/")
    if not base:
        return False, "平台对外地址未知，请按命令手动安装", ""
    tmp = "/tmp/monitor-agent-install"
    rc, out, err = mdb.run(mdb.ssh_cmd(server, "mkdir -p " + tmp), timeout=30)
    if rc != 0:
        return False, "远端创建临时目录失败：" + mdb.explain_ssh_error(err), out
    for fname, data in (("monitor_agent.py", src), ("install.sh", sh)):
        rc, out, err = mdb.run(mdb.ssh_cmd(server, "cat > %s/%s" % (tmp, fname)), timeout=90, input=data)
        if rc != 0:
            return False, "上传 %s 失败：%s" % (fname, mdb.explain_ssh_error(err)), out
    mode_arg = " --mode pull --pull-port %d" % _int(pull_port, 1024, 65535, 9100) if mode == "pull" else ""
    cmd = ("sh %s/install.sh --server %s --token %s%s --offline-dir %s"
           % (tmp, shlex.quote(base), token, mode_arg, tmp))
    rc, out, err = mdb.run(mdb.ssh_cmd(server, cmd), timeout=240)
    if rc != 0:
        return False, "远端安装失败：" + mdb.explain_ssh_error(err), (out or "")[-2000:]
    return True, "Agent 已安装并注册，约 1 分钟内出现第一份数据", (out or "")[-2000:]


# ------------------------------------------------------------------ downloads
def agent_file(name):
    """agent/ 下允许下载的文件（白名单，避免任意文件读取）。"""
    if name not in ("monitor_agent.py", "monitor_agent_lite.ps1", "install.sh", "install.ps1", "README.txt"):
        return None
    path = os.path.join(AGENT_DIR, name)
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        return f.read()


RUNTIME_FILES = ("python-macos-arm64.tar.gz", "python-macos-x86_64.tar.gz",
                 "python-macos-arm64.tar.gz.sha256", "python-macos-x86_64.tar.gz.sha256")


def runtime_dir():
    """2.52.7: Mac 独立版 Python 放在数据库同目录的 agent-runtime/（tools/fetch_agent_python.py 下载），不进代码包。"""
    return os.path.join(os.path.dirname(os.path.abspath(mdb.DB_PATH)), "agent-runtime")


def runtime_path(name):
    """/agent/python/macos-<arch>.tar.gz[.sha256] → 文件路径；白名单，不存在返回 None。"""
    fname = "python-" + name
    if fname not in RUNTIME_FILES:
        return None
    path = os.path.join(runtime_dir(), fname)
    return path if os.path.isfile(path) else None


def runtime_status():
    try:
        with open(os.path.join(runtime_dir(), "python-macos.json"), encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        meta = {}
    out = {}
    for arch in ("arm64", "x86_64"):
        m = meta.get(arch) if isinstance(meta.get(arch), dict) else {}
        out[arch] = {"ready": runtime_path("macos-%s.tar.gz" % arch) is not None,
                     "python": str(m.get("python") or "")[:20], "release": str(m.get("release") or "")[:20]}
    return out


def offline_package(base_url):
    """内存里打包：四个文件 + 一页安装说明，不落盘。"""
    files = [("monitor_agent.py", "monitor_agent.py"), ("monitor_agent_lite.ps1", "monitor_agent_lite.ps1"),
             ("install.sh", "agent-install.sh"), ("install.ps1", "agent-install.ps1")]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, encoding="utf-8") as tar:
        for src, dst in files:
            data = agent_file(src)
            if data is None:
                continue
            info = tarfile.TarInfo("monitor-agent/" + dst)
            info.size = len(data)
            info.mode = 0o755
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))
        readme = _offline_readme(base_url).encode("utf-8")
        info = tarfile.TarInfo("monitor-agent/安装说明.txt")
        info.size = len(readme)
        info.mode = 0o644
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(readme))
    return buf.getvalue()


def _offline_readme(base_url):
    base = (base_url or "").rstrip("/")
    return """服务器监控 Agent · 离线安装包

适用：Linux（systemd / OpenRC）、FreeBSD / OpenBSD / NetBSD、Solaris / AIX、macOS、Windows（标准版与纯 PowerShell 低配版）。
依赖：标准版需 Python 3.6 及以上（Windows 安装时勾选 Add to PATH）；低配版 Windows Agent（-Lite）仅需 PowerShell 3.0+，不依赖 Python，适用 Win7 / 2008 R2 / 2012 R2 / 2016 / Win10。

一、Linux / BSD / macOS
  tar xzf offline.tar.gz && cd monitor-agent
  sh agent-install.sh --server %s --token 你的接入令牌
  只用平台拉取模式（Agent 监听 9100，平台每 5 分钟来取）：
  sh agent-install.sh --server %s --token 你的接入令牌 --mode pull

二、Windows（管理员 PowerShell）
  标准版（需 Python 3.6+）：
  powershell -ExecutionPolicy Bypass -File .\\agent-install.ps1 -Server %s -Token 你的接入令牌
  低配版（纯 PowerShell，无需 Python，仅主动推送）：
  powershell -ExecutionPolicy Bypass -File .\\agent-install.ps1 -Server %s -Token 你的接入令牌 -Lite

三、原地升级（保留配置与本地暂存，无需新令牌）
  sh agent-install.sh --server %s --upgrade --offline-dir .
  Windows：powershell -ExecutionPolicy Bypass -File .\\agent-install.ps1 -Server %s -Upgrade （低配版再加 -Lite）

四、没有 systemd 的老系统
  加 --no-service 只安装程序，然后按启动说明自行拉起：
  python3 /usr/local/lib/monitor-agent/monitor_agent.py --config /etc/monitor-agent/agent.json run

五、卸载
  sh agent-install.sh --uninstall
  Windows：powershell -ExecutionPolicy Bypass -File .\\agent-install.ps1 -Uninstall

六、排错
  python3 /usr/local/lib/monitor-agent/monitor_agent.py --config /etc/monitor-agent/agent.json status
  python3 /usr/local/lib/monitor-agent/monitor_agent.py --config /etc/monitor-agent/agent.json once
  journalctl -u monitor-agent -n 100 --no-pager   （或 /var/log/monitor-agent.log）
""" % (base, base, base, base, base, base)


def modes(conn):
    """{server_id: push|pull}，采集器一次读出，避免每台再查一次库。"""
    return {r["server_id"]: r["mode"] for r in conn.execute(
        "SELECT server_id, mode FROM agents WHERE revoked=0")}
