# -*- coding: utf-8 -*-
"""采集器主备（v2.40.0）：数据库租约选主 + 心跳 + 接管审计。

做法：同一批对象只由持有 `lease:collector` 租约的节点采集；其余节点待命，仅定时尝试抢租约。
主节点按 TTL/3 续约；进程被杀或机器宕机后租约到期，备节点在下一轮拿到租约并接管，
接管写入操作日志（`collector_takeover`），节点角色与心跳写在 `collector_node:<节点名>`。

不做自研共识：租约就是 meta 表里的一行，数据库高可用交给 PostgreSQL / MySQL 自身方案。
Web 层无状态（会话在 sessions 表），多副本由 Nginx 负载均衡，健康检查用 /healthz 与 /readyz。

环境变量：MONITOR_NODE_ID（节点名，默认主机名）、MONITOR_LEASE_TTL（租约秒数，默认 45，最小 15）。
"""
import json
import os
import socket
import threading
import time

import monitor_db as mdb

LEASE = "collector"
NODE_PREFIX = "collector_node:"


def node_id():
    return os.environ.get("MONITOR_NODE_ID") or socket.gethostname()


def deployment_status():
    """当前进程可公开的节点配置元数据；绝不返回数据库 URL、账号或密码。"""
    backend = mdb.db_backend()
    if backend not in ("sqlite", "postgres", "mysql"):
        backend = "unknown"
    env_url = bool(str(os.environ.get("MONITOR_DB_URL") or "").strip())
    etc = os.environ.get("MONITOR_ETC") or "/etc/opspulse"
    return {"node": node_id(), "node_id_configured": bool(os.environ.get("MONITOR_NODE_ID")),
            "install_dir": os.path.dirname(os.path.abspath(__file__)),
            "database_backend": backend, "database_configured": backend != "sqlite" or env_url,
            "shared_database": backend in ("postgres", "mysql"),
            "database_config_source": "environment" if env_url else ("runtime" if backend != "sqlite" else "sqlite"),
            "environment_file_present": os.path.isfile(os.path.join(etc, "monitor.env")),
            "systemd_available": os.path.isdir("/run/systemd/system")}


def deployment_plan():
    """备机编排能力描述，供状态页或自动化调用方发现；不包含连接信息。"""
    return {"helper": "tools/ha_join.py", "modes": ["plan", "apply"],
            "requires_existing_install": True, "shared_database_required": True,
            "shared_backends": ["postgres", "mysql"],
            "steps": ["primary-preflight", "standby-preflight", "write-environment",
                      "upgrade-standby", "verify-services"]}


def _public_config(value):
    """心跳来自数据库，只透传白名单字段，避免旧/异常记录夹带连接秘密。"""
    value = value if isinstance(value, dict) else {}
    backend = value.get("database_backend")
    source = value.get("database_config_source")
    return {"node_id_configured": bool(value.get("node_id_configured")),
            "install_dir": str(value.get("install_dir") or ""),
            "database_backend": backend if backend in ("sqlite", "postgres", "mysql") else "unknown",
            "database_configured": bool(value.get("database_configured")),
            "shared_database": bool(value.get("shared_database")),
            "database_config_source": source if source in ("environment", "runtime", "sqlite") else "unknown",
            "environment_file_present": bool(value.get("environment_file_present")),
            "systemd_available": bool(value.get("systemd_available"))}


def ttl():
    try:
        return max(15, int(os.environ.get("MONITOR_LEASE_TTL") or 45))
    except ValueError:
        return 45


MAX_STALL = 1800                 # 主循环超过这么久没有前进（卡死），后台续租停止，让备机接管


class CollectorHA(object):
    """每个采集进程一个实例。tick() 返回本轮是否应当采集；备节点只心跳不采集。
    2.52：主节点另有后台续租线程，一轮采集耗时超过租约时间也不会丢失租约（否则备机会在本轮中途接管，两边同时采集）；
    主循环卡住超过 MAX_STALL 秒则停止续租。续租失败立即退为待命，采集器据此丢弃本轮结果。"""

    def __init__(self, name=LEASE, node=None, lease_ttl=None):
        self.name = name
        self.node = node or node_id()
        self.ttl = lease_ttl or ttl()
        self.tok = None
        self.active = False
        self.since = 0
        self.last_beat = 0
        self.alive = time.time()
        self._lock = threading.RLock()
        self._keeper = None
        self._stop = threading.Event()

    def start_keepalive(self):
        if self._keeper is None:
            self._keeper = threading.Thread(target=self._keepalive, name="collector-lease", daemon=True)
            self._keeper.start()

    def _keepalive(self):
        while not self._stop.wait(max(3, self.ttl // 3)):
            try:
                with self._lock:
                    if not (self.active and self.tok) or time.time() - self.alive > max(MAX_STALL, 10 * self.ttl):
                        continue
                    if mdb.renew_lease(self.name, self.tok, self.ttl):
                        self.last_beat = int(time.time())
                        self._beat("active", self.last_beat)
                    else:
                        self.active, self.tok = False, None       # 租约已易主
            except Exception as e:                                # noqa: BLE001
                print("ha keepalive error:", type(e).__name__, e, flush=True)

    def tick(self, now=None):
        with self._lock:
            self.alive = time.time()
            return self._tick(now)

    def _tick(self, now=None):
        now = int(now or time.time())
        if self.active and self.tok:
            if now - self.last_beat < max(3, self.ttl // 3):
                return True
            if mdb.renew_lease(self.name, self.tok, self.ttl):
                self.last_beat = now
                self._beat("active", now)
                return True
            self.active, self.tok = False, None            # 租约已易主，退为待命
        tok = mdb.try_lease(self.name, self.ttl)
        if tok:
            took_over = not self.active
            self.tok, self.active, self.last_beat = tok, True, now
            if took_over:
                self.since = now
                self._beat("active", now)
                mdb.audit("collector", "127.0.0.1", "collector_takeover", self.node,
                          "节点接管采集（租约超时或首次启动）")
            return True
        self.active = False
        self.last_beat = now
        self._beat("standby", now)
        return False

    def stop(self):
        """进程正常退出时释放租约，备机可以立刻接管而不用等 TTL。"""
        self._stop.set()
        if self.tok:
            mdb.release_lease(self.name, self.tok)
        self.tok, self.active = None, False
        self._beat("stopped", int(time.time()))

    def _beat(self, role, ts):
        conn = mdb.connect()
        try:
            ts = mdb.db_now(conn)                     # 2.52：心跳时间用数据库时间，状态页判断是否失联不受节点时钟影响
            mdb.set_meta(conn, NODE_PREFIX + self.node,
                         json.dumps({"node": self.node, "role": role, "ts": ts, "since": self.since,
                                     "ttl": self.ttl, "version": mdb.VERSION,
                                     "config": deployment_status()}, ensure_ascii=False))
            conn.commit()
        finally:
            conn.close()


class Leader(object):
    """2.52：多副本时只让一个进程执行的周期任务（网页进程里的每分钟巡检、定时网络发现）。
    held() 每轮调用一次：持有者续租，其他进程在租约过期后接手。"""

    def __init__(self, name, lease_ttl):
        self.name, self.ttl, self.tok = name, int(lease_ttl), None

    def held(self):
        try:
            if self.tok and mdb.renew_lease(self.name, self.tok, self.ttl):
                return True
            self.tok = mdb.try_lease(self.name, self.ttl)
        except Exception as e:                                    # noqa: BLE001
            print("lease %s error:" % self.name, type(e).__name__, e, flush=True)
            self.tok = None
        return bool(self.tok)


def cluster_status():
    """状态页数据：各节点角色与心跳、租约到期时间、最近接管事件。令牌不输出。"""
    conn = mdb.connect()
    try:
        now = mdb.db_now(conn)                        # 心跳与租约按数据库时间比较（2.52）
        nodes = []
        for k, v in conn.execute("SELECT k, v FROM meta WHERE k LIKE ? ORDER BY k", (NODE_PREFIX + "%",)):
            try:
                d = json.loads(v)
            except ValueError:
                continue
            age = now - int(d.get("ts") or 0)
            nodes.append({"node": d.get("node") or k[len(NODE_PREFIX):], "role": d.get("role") or "unknown",
                          "ts": d.get("ts"), "age_s": age, "since": d.get("since"),
                          "version": d.get("version") or "", "stale": age > 2 * int(d.get("ttl") or 45),
                          "config": _public_config(d.get("config"))})
        lease = mdb.get_meta(conn, "lease:" + LEASE) or "0:"
        expires = int(lease.split(":", 1)[0] or 0)
        events = [{"ts": r[0], "target": r[1], "detail": r[2]} for r in conn.execute(
            "SELECT ts, target, detail FROM audit_log WHERE action='collector_takeover' ORDER BY ts DESC LIMIT 10")]
        # 2.52：接管后旧主节点的心跳在过期前仍显示“active”；以最近一次接管的节点为准，其余标为失联
        live = sorted([n for n in nodes if n["role"] == "active" and not n["stale"]], key=lambda n: -(n["since"] or 0))
        for n in live[1:]:
            n["stale"] = True
        return {"nodes": nodes, "lease_expires": expires, "lease_expired": expires < now,
                "active_node": live[0]["node"] if live else "",
                "events": events, "ttl": ttl(), "node": node_id(),
                "deployment": deployment_status(), "deployment_plan": deployment_plan()}
    finally:
        conn.close()
