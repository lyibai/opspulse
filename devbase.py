#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.51 设备基线（智能运维巡检的一部分）：网络设备、防火墙、VPN、网站与应用、摄像头与安防设备。

每类基线有三种模式：auto（监控里有这类设备时自动启用）、on（始终启用）、off（关闭）。
  被动检查：只读已采集的数据（重启、接口抖动与错包、隧道抖动、会话数偏离、固件变化、离线成片、时间偏差、
            网站响应时间偏离），不产生额外网络流量，开销很小。
  主动检查：网站安全响应头与 HTTP 跳转 HTTPS（每个网站每天一次 GET），设备管理口暴露（Telnet / FTP / 仅 HTTP
            管理，默认关闭，开启后每台设备每天一次 TCP 连接测试，可能被设备的入侵防御记录）。
            主动检查在后台线程运行，结果缓存，巡检本身不等待网络。

设备分类：按 SNMP 厂商与系统描述、对象名称、备注、模板与检测端口自动识别；识别不到的在监控对象备注里写
#网络设备 / #防火墙 / #VPN / #摄像头（或 #安防）即可。

Python 3.6+，仅标准库。
"""
import json
import re
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener
from urllib.error import HTTPError, URLError

import monitor_db as mdb

CATS = (("network", "网络设备"), ("firewall", "防火墙"), ("vpn", "VPN"), ("web", "网站与应用"), ("camera", "摄像头与安防"))
CAT_LABEL = dict(CATS)
MODES = ("auto", "on", "off")
WINDOW = 6 * 3600                 # 抖动统计窗口
EVENT_KEEP = 86400                # 事件保留 24 小时
FLAP_MIN = 3                      # 6 小时内状态变化次数
ERR_MIN = 100                     # 1 小时内新增错包数
RECENT_ROWS = 40                  # 每轮最多读取的新快照数
NTP_WARN_MS = 60000               # 摄像头时间偏差超过 60 秒
CAM_OFF_MIN = 2                   # 同一分组至少 2 台、且不少于 30% 的摄像头同时离线
CAM_OFF_PCT = 30.0
PROBE_PER_ROUND = 30              # 每轮后台主动检查的最多对象数
PROBE_WORKERS = 8
EXPOSE_PORTS = (23, 21, 80, 443)
WEB_SLOW_RATIO = 2.0              # 网站响应时间为平时 2 倍以上、且至少多 300 ms
WEB_SLOW_MS = 300

KW = {
    "camera": ("camera", "ipc", "nvr", "dvr", "hikvision", "dahua", "uniview", "axis", "ezviz", "摄像", "录像", "球机", "枪机",
               "门禁", "安防", "监控点", "#安防", "#摄像头"),
    "firewall": ("firewall", "fortigate", "fortios", "cisco asa", "adaptive security", "palo alto", "pan-os", "usg", "hillstone",
                 "山石", "sangfor", "深信服", "topsec", "天融信", "junos srx", "srx", "sonicwall", "check point", "checkpoint", "防火墙",
                 "ngfw", "#防火墙"),
    "vpn": ("vpn", "ipsec", "openvpn", "anyconnect", "wireguard", "sslvpn", "#vpn"),
    "network": ("switch", "router", "交换机", "路由", "access point", "wireless controller", "#网络设备", "#网络"),
}
NET_VENDORS = ("cisco", "huawei", "h3c", "juniper", "ruijie", "arista", "aruba", "netgear", "tp-link", "fortinet")
CAM_PORTS = (554, 37777)
TAGS = {"camera": ("#摄像头", "#安防"), "firewall": ("#防火墙",), "vpn": ("#vpn",), "network": ("#网络设备", "#网络")}
VPN_PORTS = (500, 1194, 1701, 1723, 4500, 10443)

_PROBE_LOCK = threading.Lock()
try:
    from snmp_probe import PHYS_TYPES as PHYS
except Exception:                                                # noqa
    PHYS = (6, 62, 69, 117)


def ensure_schema(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS devbase_state (sid TEXT PRIMARY KEY, ts INTEGER NOT NULL, v TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS devbase_probe (target TEXT PRIMARY KEY, ts INTEGER NOT NULL, v TEXT NOT NULL)")


def _json(text, default):
    try:
        v = json.loads(text)
        return v if isinstance(v, type(default)) else default
    except (TypeError, ValueError):
        return default


def _num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if x == x else None


# ------------------------------------------------------------------ 分类
def categories(server, data):
    """监控对象属于哪些基线类别（可多个，例如 FortiGate 既是防火墙也是 VPN）。"""
    sn = mdb.snmp_of(server) if server.get("snmp") is not None else {}
    d = data or {}
    text = " ".join(str(x or "") for x in (server.get("name"), server.get("note"), d.get("sys_descr"), d.get("os"),
                                             d.get("hostname"), sn.get("template"), d.get("template_name"))).lower()
    vendor = str(d.get("vendor") or "").lower()
    ports = set()
    for p in sn.get("tcp") or []:
        try:
            ports.add(int(p))
        except (TypeError, ValueError):
            continue
    out = set()
    if any(k in text for k in KW["camera"]) or ports & set(CAM_PORTS):
        out.add("camera")
    if vendor == "fortinet" or any(k in text for k in KW["firewall"]):
        out.add("firewall")
    fgt = d.get("fgt") if isinstance(d.get("fgt"), dict) else {}
    if fgt.get("vpn") or any(k in text for k in KW["vpn"]) or (ports & set(VPN_PORTS)):
        out.add("vpn")
    if "camera" not in out and "firewall" not in out and (
            d.get("kind") == "net" or vendor in NET_VENDORS or any(k in text for k in KW["network"])):
        out.add("network")
    if server.get("conn_type") not in mdb.PROBED_TYPES:
        # 服务器（SSH / Agent / Windows）只在备注或名称里明确打了标签时才按设备基线处理
        out = {c for c in TAGS if any(t in text for t in TAGS[c])}
    return out


def inventory(conn):
    """{类别: [对象 ID]}，网站类为启用的网站 ID（字符串 site:<id>）。"""
    inv = {c: [] for c, _l in CATS}
    for r in conn.execute("SELECT * FROM servers WHERE enabled=1").fetchall():
        s = dict(r)
        snap = conn.execute("SELECT data FROM snapshots WHERE server_id=? AND ok=1 ORDER BY id DESC LIMIT 1", (s["id"],)).fetchone()
        for c in categories(s, _json(snap["data"], {}) if snap and snap["data"] else {}):
            inv[c].append(s["id"])
    try:
        inv["web"] = ["site:%d" % r[0] for r in conn.execute("SELECT id FROM sites WHERE enabled=1")]
    except Exception:
        inv["web"] = []
    return inv


def active_cats(cfg, inv):
    """按模式与已识别的设备决定启用哪些类别。"""
    on = set()
    for c, _l in CATS:
        mode = (cfg or {}).get(c, "auto")
        if mode == "on" or (mode == "auto" and inv.get(c)):
            on.add(c)
    return on


def status(conn, cfg):
    """设置页显示：每类识别到几台、当前是否启用。"""
    ensure_schema(conn)
    inv = inventory(conn)
    act = active_cats(cfg, inv)
    return [{"id": c, "name": label, "count": len(inv.get(c) or []), "mode": (cfg or {}).get(c, "auto"), "active": c in act}
            for c, label in CATS]


# ------------------------------------------------------------------ 被动检查：从快照提取紧凑状态
def _compact(d, ok):
    c = {"ok": 1 if ok else 0}
    if not ok or not d:
        return c
    if _num(d.get("uptime_s")) is not None:
        c["up"] = int(_num(d.get("uptime_s")))
    ifs = {}
    for x in d.get("ifs") or []:
        if not isinstance(x, dict) or x.get("admin") != "up" or x.get("type") not in PHYS:
            continue
        ifs[str(x.get("idx"))] = [x.get("oper"), x.get("in_err"), x.get("out_err"), str(x.get("name") or x.get("idx"))[:40]]
    if ifs:
        c["ifs"] = ifs
    fgt = d.get("fgt") if isinstance(d.get("fgt"), dict) else {}
    if fgt.get("vpn"):
        c["vpn"] = {str(v.get("name"))[:60]: v.get("state") for v in fgt["vpn"] if isinstance(v, dict)}
    ver = fgt.get("version") or (str(d.get("sys_descr") or "").splitlines() or [""])[0]
    if ver:
        c["ver"] = str(ver)[:120]
    ntp = d.get("ntp") if isinstance(d.get("ntp"), dict) else {}
    if ntp.get("ok") and _num(ntp.get("offset_ms")) is not None:
        c["ntp"] = _num(ntp.get("offset_ms"))
    return c


def _advance(state, ts, cur):
    """用一次新采集更新状态：记录重启、接口与隧道状态变化、错包增量、版本变化、在线状态变化。"""
    prev = state.get("last") or {}
    ev = state.setdefault("events", [])
    if prev:
        if prev.get("ok") != cur.get("ok"):
            ev.append([ts, "online" if cur.get("ok") else "offline", ""])
        if cur.get("ok") and prev.get("ok"):
            if "up" in cur and "up" in prev and cur["up"] + 120 < prev["up"]:
                ev.append([ts, "reboot", ""])
            for idx, v in (cur.get("ifs") or {}).items():
                p = (prev.get("ifs") or {}).get(idx)
                if not p:
                    continue
                if p[0] and v[0] and p[0] != v[0]:
                    ev.append([ts, "ifflap", v[3]])
                for i, kind in ((1, "in"), (2, "out")):
                    a, b = _num(p[i]), _num(v[i])
                    if a is not None and b is not None and b > a:
                        ev.append([ts, "iferr", "%s|%s|%d" % (v[3], kind, int(b - a))])
            for name, st in (cur.get("vpn") or {}).items():
                p = (prev.get("vpn") or {}).get(name)
                if p and st and p != st:
                    ev.append([ts, "vpnflap", name])
            if cur.get("ver") and prev.get("ver") and cur["ver"] != prev["ver"]:
                ev.append([ts, "version", "%s → %s" % (prev["ver"], cur["ver"])])
    if cur.get("ok"):
        state["last"] = cur
    else:
        state["last"] = dict(prev, ok=0) if prev else cur
    state["ts"] = ts


def update_states(conn, now, sids):
    """读取上次巡检之后的新快照，更新每台设备的紧凑状态（每台最多 RECENT_ROWS 行）。"""
    ensure_schema(conn)
    states = {}
    for sid in sids:
        row = conn.execute("SELECT ts, v FROM devbase_state WHERE sid=?", (sid,)).fetchone()
        st = _json(row["v"], {}) if row else {}
        since = int(st.get("ts") or (now - 3600))
        rows = conn.execute("SELECT ts, ok, data FROM snapshots WHERE server_id=? AND ts>? ORDER BY ts DESC LIMIT ?",
                            (sid, since, RECENT_ROWS)).fetchall()
        for r in reversed(rows):
            _advance(st, int(r["ts"]), _compact(_json(r["data"], {}) if r["data"] else {}, r["ok"]))
        st["events"] = [e for e in st.get("events") or [] if e[0] >= now - EVENT_KEEP][-500:]
        if rows:
            conn.execute("INSERT OR REPLACE INTO devbase_state(sid, ts, v) VALUES(?,?,?)",
                         (sid, now, json.dumps(st, ensure_ascii=False, separators=(",", ":"))))
        states[sid] = st
    return states


# ------------------------------------------------------------------ 主动检查（后台线程，结果缓存）
def _tcp_open(server, ports):
    import snmp_probe
    stub = dict(server)
    if server.get("conn_type") not in mdb.PROBED_TYPES:
        stub = {"id": "ext", "name": server["host"], "host": server["host"], "port": 161, "conn_type": "device", "snmp": "{}"}
    ok, d, err = snmp_probe.run_tool(stub, "discover", {"ports": list(ports)})
    if not ok:
        return {"error": err or "检测失败"}
    return {"open": d.get("tcp_open") or []}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def web_headers(url):
    """网站安全响应头与 HTTP 跳转 HTTPS（只读 GET，读取不超过 64 KB）。"""
    import sites
    out = {"url": url}
    ctx = ssl.create_default_context()
    try:
        req = Request(url, headers={"User-Agent": sites.UA, "Accept": "text/html,*/*"})
        try:
            r = build_opener(HTTPSHandler(context=ctx)).open(req, timeout=10)
            hdr, code = r.headers, (r.status if hasattr(r, "status") else r.getcode())
            r.read(65536)
            r.close()
        except HTTPError as e:
            hdr, code = e.headers, e.code
        out["status"] = code
        out["h"] = {k.lower(): str(v)[:200] for k, v in (hdr or {}).items()
                    if k.lower() in ("strict-transport-security", "x-content-type-options", "x-frame-options",
                                     "content-security-policy", "server", "x-powered-by")}
    except (URLError, OSError, ValueError) as e:
        out["error"] = str(getattr(e, "reason", e))[:160]
        return out
    u = urlsplit(url)
    if u.scheme == "https":
        plain = "http://%s%s" % (u.hostname, u.path or "/")
        try:
            r = build_opener(_NoRedirect()).open(Request(plain, headers={"User-Agent": sites.UA}), timeout=8)
            out["http_redirect"] = False            # 明文 HTTP 直接返回了页面
            r.close()
        except HTTPError as e:
            loc = str(e.headers.get("Location") or "") if e.headers else ""
            out["http_redirect"] = e.code in (301, 302, 307, 308) and loc.lower().startswith("https://")
        except (URLError, OSError, ValueError):
            out["http_redirect"] = None             # 80 端口未开放：不提供明文访问，视为正常
    return out


def _probe_jobs(conn, now, cats, inv, cfg, servers):
    hours = int((cfg or {}).get("probe_hours") or 24)
    jobs = []
    expose = bool((cfg or {}).get("expose"))
    for c in ("firewall", "vpn", "network", "camera"):
        if not expose or c not in cats:
            continue
        for sid in inv.get(c) or []:
            jobs.append(("dev:" + sid, sid))
    if "web" in cats:
        for t in inv.get("web") or []:
            jobs.append((t, t))
    seen, due = set(), []
    for target, ref in jobs:
        if target in seen:
            continue
        seen.add(target)
        row = conn.execute("SELECT ts FROM devbase_probe WHERE target=?", (target,)).fetchone()
        if row and now - int(row["ts"]) < hours * 3600:
            continue
        due.append((target, ref))
    return due[:PROBE_PER_ROUND]


def _run_probe(target, ref):
    conn = mdb.connect()
    try:
        if target.startswith("site:"):
            r = conn.execute("SELECT url FROM sites WHERE id=?", (int(target[5:]),)).fetchone()
            return web_headers(r["url"]) if r else {"error": "网站已删除"}
        s = mdb.get_server(conn, ref)
    finally:
        conn.close()
    if not s:
        return {"error": "对象已删除"}
    return _tcp_open(s, EXPOSE_PORTS)


def _demo():
    try:
        import demo
        return bool(demo.DEMO)
    except Exception:                                   # noqa: BLE001
        return False


def _probe_bg(due):
    if not due or not _PROBE_LOCK.acquire(False):
        return False

    def run():
        try:
            with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
                res = list(pool.map(lambda j: (j[0], _safe(_run_probe, j[0], j[1])), due))
            conn = mdb.connect()
            try:
                ensure_schema(conn)
                now = int(time.time())
                for target, v in res:
                    conn.execute("INSERT OR REPLACE INTO devbase_probe(target, ts, v) VALUES(?,?,?)",
                                 (target, now, json.dumps(v, ensure_ascii=False, separators=(",", ":"))))
                conn.commit()
            finally:
                conn.close()
        finally:
            _PROBE_LOCK.release()
    threading.Thread(target=run, name="devbase-probe", daemon=True).start()
    return True


def _safe(fn, *a):
    try:
        return fn(*a)
    except Exception as e:                                       # noqa
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


# ------------------------------------------------------------------ 发现
def _count(events, kind, since, detail=None):
    return sum(1 for e in events if e[1] == kind and e[0] >= since and (detail is None or e[2] == detail))


def detect(conn, now, servers, latest, cfg, finding, block=False):
    """产出设备基线发现。finding 为 aiops._finding。block=True 时主动检查同步执行（测试用）。"""
    cfg = cfg or {}
    if not cfg.get("enabled", True):
        return []
    ensure_schema(conn)
    inv = inventory(conn)
    cats = active_cats(cfg, inv)
    if not cats:
        return []
    out = []
    dev_ids = sorted({sid for c in ("network", "firewall", "vpn", "camera") if c in cats for sid in inv.get(c) or []})
    states = update_states(conn, now, dev_ids)
    cat_of = {}
    for c in ("network", "firewall", "vpn", "camera"):
        for sid in inv.get(c) or []:
            cat_of.setdefault(sid, set()).add(c)
    for sid in dev_ids:
        st = states.get(sid) or {}
        ev = st.get("events") or []
        cs = cat_of.get(sid, set()) & cats
        name = (servers.get(sid) or {}).get("name") or sid
        label = "、".join(CAT_LABEL[c] for c in ("firewall", "vpn", "network", "camera") if c in cs)
        if cs & {"network", "firewall", "vpn", "camera"}:
            rb = [e for e in ev if e[1] == "reboot"]
            if rb:
                when = time.strftime("%m-%d %H:%M", time.localtime(rb[-1][0]))
                out.append(finding("baseline", "%s|reboot" % sid, "「%s」%s 时发生过重启" % (name, when), "warn",
                                   evidence=["类别：%s" % label, "运行时间归零（SNMP sysUpTime 变小），24 小时内 %d 次" % len(rb)],
                                   causes=["断电或电源故障", "固件崩溃或看门狗重启", "有人执行了重启或升级"],
                                   actions=["查看设备日志与告警记录，确认重启原因", "核对是否有计划内变更", "检查供电与 UPS"],
                                   confidence=0.85, target_name=name))
        if cs & {"network", "firewall", "vpn"}:
            flaps = {}
            for e in ev:
                if e[1] == "ifflap" and e[0] >= now - WINDOW:
                    flaps[e[2]] = flaps.get(e[2], 0) + 1
            bad = sorted(((n, k) for k, n in flaps.items() if n >= FLAP_MIN), reverse=True)[:5]
            if bad:
                out.append(finding("baseline", "%s|ifflap" % sid, "「%s」接口反复上下线（%s）" % (name, "、".join(k for _n, k in bad)),
                                   "warn", evidence=["6 小时内状态变化：" + "，".join("%s %d 次" % (k, n) for n, k in bad)],
                                   causes=["线缆、光模块或对端端口故障", "自协商速率 / 双工不一致", "对端设备反复重启或生成树收敛"],
                                   actions=["查看接口错包与光功率", "更换线缆或光模块后观察", "检查对端设备与生成树日志"],
                                   confidence=0.75, target_name=name))
            errs = {}
            for e in ev:
                if e[1] == "iferr" and e[0] >= now - 3600:
                    try:
                        ifn, _k, n = e[2].rsplit("|", 2)
                        errs[ifn] = errs.get(ifn, 0) + int(n)
                    except ValueError:
                        continue
            bad = sorted(((n, k) for k, n in errs.items() if n >= ERR_MIN), reverse=True)[:5]
            if bad:
                out.append(finding("baseline", "%s|iferr" % sid, "「%s」接口错包持续增加（%s）" % (name, "、".join(k for _n, k in bad)),
                                   "warn", evidence=["最近 1 小时新增错包：" + "，".join("%s %d 个" % (k, n) for n, k in bad)],
                                   causes=["线缆或光模块劣化", "双工不匹配", "电磁干扰或接口硬件故障"],
                                   actions=["对照接口速率与双工设置", "更换线缆 / 光模块", "持续增加时安排更换端口"],
                                   confidence=0.75, target_name=name))
            vers = [e for e in ev if e[1] == "version"]
            if vers:
                out.append(finding("baseline", "%s|version" % sid, "「%s」固件 / 系统版本发生变化" % name, "info",
                                   evidence=[vers[-1][2][:240]], causes=["计划内升级", "设备被更换或回滚"],
                                   actions=["确认与变更记录一致", "升级后复查配置与安全策略"], confidence=0.9, target_name=name))
        if "vpn" in cs:
            flaps = {}
            for e in ev:
                if e[1] == "vpnflap" and e[0] >= now - WINDOW:
                    flaps[e[2]] = flaps.get(e[2], 0) + 1
            bad = sorted(((n, k) for k, n in flaps.items() if n >= FLAP_MIN), reverse=True)[:5]
            if bad:
                out.append(finding("baseline", "%s|vpnflap" % sid, "「%s」VPN 隧道反复断开（%s）" % (name, "、".join(k for _n, k in bad)),
                                   "warn", evidence=["6 小时内状态变化：" + "，".join("%s %d 次" % (k, n) for n, k in bad)],
                                   causes=["对端公网线路不稳定", "IKE / IPsec 参数或生存时间不一致", "对端设备重启或地址变化"],
                                   actions=["查看两端 VPN 日志中的协商失败原因", "核对两端加密参数与 DPD 设置", "检查对端公网线路质量"],
                                   confidence=0.75, target_name=name))
        if "camera" in cs and "ntp" in (st.get("last") or {}) and abs(st["last"]["ntp"]) >= NTP_WARN_MS:
            out.append(finding("baseline", "%s|camtime" % sid, "「%s」时间与标准时间相差 %d 秒" % (name, abs(st["last"]["ntp"]) / 1000),
                               "warn", evidence=["NTP 偏差 %d ms" % st["last"]["ntp"]],
                               causes=["设备未配置 NTP 或 NTP 服务器不可达", "设备时钟电池老化"],
                               actions=["在设备或 NVR 上配置可达的 NTP 服务器", "时间不准会影响录像检索与取证"],
                               confidence=0.8, target_name=name))
        if "camera" in cs and _count(ev, "offline", now - WINDOW) >= FLAP_MIN:
            out.append(finding("baseline", "%s|camflap" % sid, "「%s」6 小时内掉线 %d 次" % (name, _count(ev, "offline", now - WINDOW)),
                               "warn", evidence=["在线状态反复变化"],
                               causes=["PoE 供电不足或交换机端口故障", "网线 / 水晶头接触不良", "设备过热或老化"],
                               actions=["检查 PoE 交换机端口功率与日志", "重新压制网线或更换端口", "观察是否集中在同一台交换机下"],
                               confidence=0.7, target_name=name))
    # 摄像头成片离线：同一分组（或同一上级设备）
    if "camera" in cats:
        groups = {}
        for sid in inv.get("camera") or []:
            row = servers.get(sid) or {}
            key = row.get("parent") or ("g%s" % row["group_id"] if row.get("group_id") else "")
            if not key:
                continue
            g = groups.setdefault(key, [0, []])
            g[0] += 1
            snap = latest.get(sid) or {}
            if snap and not snap.get("ok"):
                g[1].append(row.get("name") or sid)
        for key, (total, off) in groups.items():
            if len(off) >= CAM_OFF_MIN and 100.0 * len(off) / total >= CAM_OFF_PCT:
                where = (servers.get(key) or {}).get("name") if not key.startswith("g") else None
                if not where:
                    try:
                        r = conn.execute("SELECT name FROM groups WHERE id=?", (int(key[1:]),)).fetchone()
                        where = r["name"] if r else key
                    except (ValueError, Exception):
                        where = key
                out.append(finding("baseline", "cam|%s" % key, "「%s」下 %d / %d 台摄像头同时离线" % (where, len(off), total),
                                   "crit" if 100.0 * len(off) / total >= 60 else "warn",
                                   evidence=["离线：" + "、".join(off[:10]) + ("等" if len(off) > 10 else "")],
                                   causes=["上联交换机、PoE 供电或 NVR 故障", "该区域断电或光纤中断", "IP 地址冲突或 VLAN 变更"],
                                   actions=["先检查共同的上联交换机与供电", "确认 NVR 是否在线", "核对最近的网络变更"],
                                   confidence=0.8, target_name=where))
    # 防火墙会话数、VPN 在线隧道数与 7 天同时段比较
    hour0 = int(now) - int(now) % 3600
    slots = [hour0 - k * 86400 for k in range(1, 8)]
    for sid in sorted(set(inv.get("firewall") or []) | set(inv.get("vpn") or [])):
        cs = cat_of.get(sid, set()) & cats
        snap = (latest.get(sid) or {}).get("data") or {}
        fgt = snap.get("fgt") if isinstance(snap.get("fgt"), dict) else {}
        if not fgt:
            continue
        q = "SELECT v FROM rollups WHERE kind='s' AND res=3600 AND obj=? AND ts IN (%s)" % ",".join("?" * len(slots))
        try:
            rows = conn.execute(q, [sid] + slots).fetchall()
        except Exception:
            rows = []
        base = {}
        for r in rows:
            for k, pair in _json(r["v"], {}).items():
                if k in ("i.fw_sess", "i.vpn_up"):
                    try:
                        base.setdefault(k, []).append(float(pair[0]))
                    except (TypeError, ValueError, IndexError):
                        continue
        name = (servers.get(sid) or {}).get("name") or sid
        sess = _num(fgt.get("sessions"))
        vals = base.get("i.fw_sess") or []
        if "firewall" in cs and sess is not None and len(vals) >= 4:
            mean = sum(vals) / len(vals)
            std = (sum((x - mean) ** 2 for x in vals) / len(vals)) ** 0.5
            if sess >= mean * 3 and sess - mean >= max(1000, 3 * std):
                out.append(finding("baseline", "%s|fwsess" % sid, "「%s」并发会话数明显高于平时（%d → 平时 %d）" % (name, sess, mean),
                                   "warn", evidence=["过去 %d 天同一小时均值 %d、标准差 %d" % (len(vals), mean, std)],
                                   causes=["访问量突增", "内网主机异常外联（扫描、挖矿、蠕虫）", "受到外部连接型攻击"],
                                   actions=["在防火墙上查看会话数最多的源地址与目的地址", "确认是否有异常外联主机",
                                            "必要时按策略限制单源会话数（需走变更流程）"], confidence=0.7, target_name=name))
        ups = base.get("i.vpn_up") or []
        if "vpn" in cs and fgt.get("vpn") and len(ups) >= 4:
            now_up = sum(1 for v in fgt["vpn"] if isinstance(v, dict) and v.get("state") == "up")
            usual = sorted(ups)[len(ups) // 2]
            if usual - now_up >= 1 and now_up < usual:
                down = [v.get("name") for v in fgt["vpn"] if isinstance(v, dict) and v.get("state") != "up"][:8]
                out.append(finding("baseline", "%s|vpnless" % sid, "「%s」在线 VPN 隧道比平时少 %d 条" % (name, usual - now_up), "warn",
                                   evidence=["当前在线 %d 条，过去 7 天同一小时通常 %d 条" % (now_up, usual),
                                             "未连接：" + "、".join(str(x) for x in down)],
                                   causes=["分支机构断网或对端设备故障", "证书 / 预共享密钥过期或被修改", "对端公网地址变化"],
                                   actions=["联系对应分支确认线路与设备", "查看 VPN 协商日志"], confidence=0.75, target_name=name))
    # 网站响应时间偏离（7 天同时段）
    if "web" in cats:
        for t in inv.get("web") or []:
            site_id = int(t[5:])
            try:
                srow = conn.execute("SELECT name FROM sites WHERE id=?", (site_id,)).fetchone()
                cur = conn.execute("SELECT AVG(ms), COUNT(*) FROM site_checks WHERE site_id=? AND ok=1 AND ts>=?",
                                   (site_id, now - 3600)).fetchone()
                rows = conn.execute("SELECT v FROM rollups WHERE kind='w' AND res=3600 AND obj=? AND ts IN (%s)"
                                    % ",".join("?" * len(slots)), [str(site_id)] + slots).fetchall()
            except Exception:
                continue
            if not srow or not cur or not cur[1] or cur[0] is None:
                continue
            vals = []
            for r in rows:
                try:
                    vals.append(float(_json(r["v"], {})["ms"][0]))
                except (KeyError, TypeError, ValueError, IndexError):
                    continue
            if len(vals) < 4:
                continue
            mean = sum(vals) / len(vals)
            ms = float(cur[0])
            if ms >= mean * WEB_SLOW_RATIO and ms - mean >= WEB_SLOW_MS:
                out.append(finding("baseline", "%s|slow" % t, "网站「%s」响应变慢（%d ms → 平时 %d ms）" % (srow["name"], ms, mean),
                                   "warn", evidence=["最近 1 小时 %d 次检查平均 %d ms" % (cur[1], ms),
                                                     "过去 %d 天同一小时平均 %d ms" % (len(vals), mean)],
                                   causes=["后端服务或数据库变慢", "带宽或 CDN 问题", "流量突增"],
                                   actions=["查看应用服务器与数据库的负载、慢查询", "对照最近的发布记录"],
                                   confidence=0.7, target_name=srow["name"]))
    # 主动检查：启动后台任务；发现基于缓存结果
    due = [] if (_demo() and not block) else _probe_jobs(conn, now, cats, inv, cfg, servers)   # 演示环境的网站与设备是模拟的，不主动连接
    if due:
        if block:
            for target, ref in due:
                v = _safe(_run_probe, target, ref)
                conn.execute("INSERT OR REPLACE INTO devbase_probe(target, ts, v) VALUES(?,?,?)",
                             (target, now, json.dumps(v, ensure_ascii=False, separators=(",", ":"))))
        else:
            conn.commit()
            _probe_bg(due)
    out += _probe_findings(conn, now, cats, inv, cfg, servers, cat_of, finding)
    return out


def _probe_findings(conn, now, cats, inv, cfg, servers, cat_of, finding):
    out = []
    keep = int((cfg or {}).get("probe_hours") or 24) * 3600 * 2
    if "web" in cats:
        for t in inv.get("web") or []:
            row = conn.execute("SELECT ts, v FROM devbase_probe WHERE target=?", (t,)).fetchone()
            if not row or now - int(row["ts"]) > keep:
                continue
            v = _json(row["v"], {})
            if v.get("error") or not v.get("h") and "status" not in v:
                continue
            srow = conn.execute("SELECT name FROM sites WHERE id=?", (int(t[5:]),)).fetchone()
            name = srow["name"] if srow else t
            h = v.get("h") or {}
            https = str(v.get("url") or "").lower().startswith("https://")
            miss = []
            if https and "strict-transport-security" not in h:
                miss.append("Strict-Transport-Security（强制 HTTPS）")
            if "x-content-type-options" not in h:
                miss.append("X-Content-Type-Options")
            if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
                miss.append("X-Frame-Options 或 CSP frame-ancestors（防点击劫持）")
            ev = []
            lv = "info"
            if miss:
                ev.append("缺少响应头：" + "；".join(miss))
            if re.search(r"\d", h.get("server", "")) or h.get("x-powered-by"):
                ev.append("暴露了软件版本：" + "；".join(x for x in (h.get("server", ""), h.get("x-powered-by", "")) if x))
            if https and v.get("http_redirect") is False:
                ev.append("明文 HTTP 可以直接访问页面，没有跳转到 HTTPS")
                lv = "warn"
            if ev:
                out.append(finding("baseline", "%s|headers" % t, "网站「%s」安全响应头不完整" % name if miss else
                                   "网站「%s」安全配置可以加强" % name, lv,
                                   evidence=ev + ["检查时间：%s（每 %d 小时检查一次）" % (
                                       time.strftime("%m-%d %H:%M", time.localtime(int(row["ts"]))), int((cfg or {}).get("probe_hours") or 24))],
                                   causes=["Web 服务器或反向代理未配置安全响应头"],
                                   actions=["在 Nginx / Apache / 网关上补充缺少的响应头（行业通行做法，需走变更流程）",
                                            "隐藏 Server / X-Powered-By 中的版本号", "配置 HTTP 301 跳转到 HTTPS"],
                                   confidence=0.9, target_name=name))
    if (cfg or {}).get("expose"):
        for sid, cs in cat_of.items():
            cs = cs & cats
            if not cs:
                continue
            row = conn.execute("SELECT ts, v FROM devbase_probe WHERE target=?", ("dev:" + sid,)).fetchone()
            if not row or now - int(row["ts"]) > keep:
                continue
            v = _json(row["v"], {})
            opened = set(v.get("open") or [])
            if not opened:
                continue
            name = (servers.get(sid) or {}).get("name") or sid
            ev, lv = [], "info"
            if 23 in opened:
                ev.append("Telnet（23）开放：账号密码明文传输")
                lv = "crit" if cs & {"firewall", "vpn", "network"} else "warn"
            if 21 in opened:
                ev.append("FTP（21）开放：账号密码明文传输")
                lv = "warn" if lv == "info" else lv
            if 80 in opened and 443 not in opened:
                ev.append("只开放了 HTTP（80）管理，没有 HTTPS")
                lv = "warn" if lv == "info" else lv
            if ev:
                out.append(finding("baseline", "%s|expose" % sid, "「%s」管理口存在明文协议" % name, lv,
                                   evidence=ev + ["从监控服务器（或探针）测试 TCP 连接，类别：%s" % "、".join(CAT_LABEL[c] for c in cs)],
                                   causes=["出厂默认开启了明文管理协议", "临时维护后未关闭"],
                                   actions=["关闭 Telnet / FTP，改用 SSH / SFTP", "管理口只允许运维网段访问（ACL）",
                                            "启用 HTTPS 管理并关闭 HTTP（需走变更流程）"],
                                   confidence=0.9, target_name=name))
    return out
