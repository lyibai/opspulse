#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Alert rules, thresholds, notification state machine and senders (email / webhook).

- evaluate()      one server's current alerts from its latest snapshot (used by the web UI and by notifications)
- run_notifications()  called by collector.py after each cycle: fire / escalate / repeat / resolve → one batched message
- watchdog_check()     called by webapp.py every minute: notifies when the collector itself stops producing data
- send()          deliver a message to the enabled channels; every delivery is written to audit_log (user "system")

Settings live in the meta table:
  alert_settings   {"defaults": {...}, "overrides": {server_id: {...}}}
  notify_settings  {"enabled", "levels", "repeat_minutes", "recovery", "site_url", "email": {...}, "webhook": {...},
                    "escalation": {"enabled", "after_minutes", "levels", "to", "include_oncall"}}
Active alerts can be acknowledged once; acknowledgement stops repeat / escalation notices until the level changes.
Secrets (SMTP password, webhook URL) are stored only there and are never returned to the browser in full.

Python 3.6 compatible, standard library only.
"""
import copy
import json
import re
import smtplib
import ssl
import time
import urllib.request
from email import encoders
from email.header import Header
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

import branding
import monitor_db as mdb
import tenants
import tuning

STALE_AFTER = 15 * 60
LEVELS = ("crit", "warn", "info")
LV_NAME = {"crit": "严重", "warn": "警告", "info": "提示"}
LV_ICON = {"crit": "🔴", "warn": "🟡", "info": "🔵", "ok": "✅"}

DEFAULT_ALERTS = {
    "cpu": [85, 95],          # % warn / crit
    "mem": [80, 90],          # %
    "disk": [80, 90],         # % (every mounted filesystem)
    "load": [1.0, 2.0],       # × CPU cores
    "swap": [50, 80],         # % (only when swap exists)
    "offline_after": 2,       # consecutive failed collections before an offline notification
    # 2.50: an over-threshold value must last this many consecutive collections before it alerts (1 = at once)
    "persist": {"enabled": True, "cpu": 2, "mem": 2, "load": 2, "disk": 1, "swap": 1},
    # 2.50: an active alert clears only once the value is this far below the warning threshold (stops flapping)
    "hysteresis": {"enabled": True, "pct": 5, "load": 0.2},
}
PERSIST_KEYS = ("cpu", "mem", "load", "disk", "swap")
DEFAULT_NOTIFY = {
    "enabled": False,
    "levels": ["crit"],             # which levels send notifications
    "repeat_minutes": 240,          # remind again while still firing; 0 = never
    "recovery": True,               # send a message when an alert clears
    "site_url": "https://monitor.example.com/",
    "email": {"enabled": False, "host": "", "port": 465, "security": "ssl", "username": "", "password": "",
              "sender": "", "to": []},
    "webhook": {"enabled": False, "type": "wecom", "url": ""},
    "escalation": {"enabled": False, "after_minutes": 30, "levels": ["crit"], "to": [], "include_oncall": True},
}
WEBHOOK_TYPES = ("wecom", "dingtalk", "feishu", "generic")
METRIC_KEYS = ("cpu", "mem", "disk", "load", "swap")


# ------------------------------------------------------------------ settings
def _merge(base, upd):
    out = copy.deepcopy(base)
    for k, v in (upd or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_settings(conn):
    a = json.loads(mdb.get_meta(conn, "alert_settings") or "{}")
    n = json.loads(mdb.get_meta(conn, "notify_settings") or "{}")
    alerts = {"defaults": _merge(DEFAULT_ALERTS, a.get("defaults")), "overrides": a.get("overrides") or {}}
    return alerts, _merge(DEFAULT_NOTIFY, n)


def thresholds_for(alerts, sid):
    t = copy.deepcopy(alerts["defaults"])
    for k, v in (alerts["overrides"].get(sid) or {}).items():
        t[k] = v
    return t


def _pair(v, lo, hi, name):
    try:
        w, c = float(v[0]), float(v[1])
    except Exception:
        raise mdb.ValidationError("%s 阈值格式错误" % name)
    if not (lo <= w <= hi and lo <= c <= hi) or w > c:
        raise mdb.ValidationError("%s 阈值需在 %s~%s 之间，且警告值不大于严重值" % (name, lo, hi))
    return [round(w, 2), round(c, 2)]


def _clean_persist(d, cur):
    out = copy.deepcopy(cur or DEFAULT_ALERTS["persist"])
    if not isinstance(d, dict):
        return out
    if "enabled" in d:
        out["enabled"] = bool(d["enabled"])
    for k in PERSIST_KEYS:
        if k in d and d[k] not in (None, ""):
            try:
                n = int(d[k])
            except (TypeError, ValueError):
                n = 0
            if not 1 <= n <= 30:
                raise mdb.ValidationError("持续次数需在 1~30 之间")
            out[k] = n
    return out


def _clean_hyst(d, cur):
    out = copy.deepcopy(cur or DEFAULT_ALERTS["hysteresis"])
    if not isinstance(d, dict):
        return out
    if "enabled" in d:
        out["enabled"] = bool(d["enabled"])
    for k, hi, name in (("pct", 50, "恢复回差"), ("load", 5, "负载恢复回差")):
        if k in d and d[k] not in (None, ""):
            try:
                v = float(d[k])
            except (TypeError, ValueError):
                v = -1
            if not 0 <= v <= hi:
                raise mdb.ValidationError("%s需在 0~%g 之间" % (name, hi))
            out[k] = round(v, 2)
    return out


def clean_alert_block(d, partial=False, cur=None):
    """Validate a thresholds dict. partial=True for per-server overrides (only given keys).
    cur: the stored defaults; persist / hysteresis keep their stored values when the form does not send them."""
    names = {"cpu": "CPU", "mem": "内存", "disk": "磁盘", "load": "负载倍数", "swap": "Swap"}
    out = {}
    for k in METRIC_KEYS:
        if k in d and d[k] not in (None, "", []):
            out[k] = _pair(d[k], 0, 20 if k == "load" else 100, names[k])
    if partial and isinstance(d.get("off"), list):                      # 1.6.7: metrics not monitored on this server
        off = [k for k in METRIC_KEYS if k in d["off"]]
        if off:
            out["off"] = off
    if "offline_after" in d and d["offline_after"] not in (None, ""):
        try:
            n = int(d["offline_after"])
        except (TypeError, ValueError):
            n = 0
        if not 1 <= n <= 12:
            raise mdb.ValidationError("离线判定次数需在 1~12 之间")
        out["offline_after"] = n
    if not partial:
        cur = cur or {}
        out["persist"] = _clean_persist(d.get("persist"), cur.get("persist"))
        out["hysteresis"] = _clean_hyst(d.get("hysteresis"), cur.get("hysteresis"))
        for k, v in DEFAULT_ALERTS.items():
            out.setdefault(k, copy.deepcopy(v))
    return out


def public_notify(n):
    """Settings as shown to the admin page: secrets masked."""
    p = copy.deepcopy(n)
    pw = p["email"].pop("password", "")
    p["email"]["password_set"] = bool(pw)
    url = p["webhook"].pop("url", "")
    p["webhook"]["url_set"] = bool(url)
    p["webhook"]["url_masked"] = (url[:38] + "…" + url[-4:]) if len(url) > 46 else ("已设置" if url else "")
    return p


def clean_notify(cur, d):
    """Merge a submitted notify form into the current settings. Empty secret fields keep the stored value."""
    n = copy.deepcopy(cur)
    if "enabled" in d:
        n["enabled"] = bool(d["enabled"])
    if "levels" in d:
        lv = [x for x in (d["levels"] or []) if x in ("crit", "warn")]
        if not lv:
            raise mdb.ValidationError("至少选择一个通知级别")
        n["levels"] = lv
    if "repeat_minutes" in d:
        try:
            r = int(d["repeat_minutes"])
        except (TypeError, ValueError):
            r = -1
        if not 0 <= r <= 10080:
            raise mdb.ValidationError("重复提醒间隔需在 0~10080 分钟之间")
        n["repeat_minutes"] = r
    if "recovery" in d:
        n["recovery"] = bool(d["recovery"])
    if "site_url" in d:
        u = str(d["site_url"] or "").strip()
        if u and not u.startswith(("https://", "http://")):
            raise mdb.ValidationError("站点地址需以 https:// 开头")
        n["site_url"] = u[:200]
    e = d.get("email")
    if isinstance(e, dict):
        em = n["email"]
        for k in ("host", "username", "sender"):
            if k in e:
                em[k] = str(e[k] or "").strip()[:200]
        if "enabled" in e:
            em["enabled"] = bool(e["enabled"])
        if "port" in e:
            try:
                em["port"] = int(e["port"])
            except (TypeError, ValueError):
                raise mdb.ValidationError("SMTP 端口无效")
            if not 1 <= em["port"] <= 65535:
                raise mdb.ValidationError("SMTP 端口无效")
        if "security" in e:
            if e["security"] not in ("ssl", "starttls", "none"):
                raise mdb.ValidationError("SMTP 加密方式无效")
            em["security"] = e["security"]
        if "to" in e:
            to = e["to"] if isinstance(e["to"], list) else str(e["to"] or "").replace(";", ",").replace("\n", ",").split(",")
            to = [x.strip() for x in to if x.strip()]
            if any("@" not in x or len(x) > 120 for x in to) or len(to) > 20:
                raise mdb.ValidationError("收件人格式不正确（最多 20 个）")
            em["to"] = to
        if e.get("password"):
            em["password"] = str(e["password"])
        if e.get("clear_password"):
            em["password"] = ""
        if em["enabled"] and (not em["host"] or not em["to"] or not (em["sender"] or em["username"])):
            raise mdb.ValidationError("启用邮件通知需填写 SMTP 服务器、发件人和收件人")
    w = d.get("webhook")
    if isinstance(w, dict):
        wh = n["webhook"]
        if "enabled" in w:
            wh["enabled"] = bool(w["enabled"])
        if "type" in w:
            if w["type"] not in WEBHOOK_TYPES:
                raise mdb.ValidationError("Webhook 类型无效")
            wh["type"] = w["type"]
        if w.get("url"):
            u = str(w["url"]).strip()
            if not u.startswith("https://") or len(u) > 500 or any(c in u for c in " \r\n"):
                raise mdb.ValidationError("Webhook 地址必须以 https:// 开头")
            wh["url"] = u
        if w.get("clear_url"):
            wh["url"] = ""
        if wh["enabled"] and not wh["url"]:
            raise mdb.ValidationError("启用 Webhook 需填写地址")
    esc = d.get("escalation")
    if isinstance(esc, dict):
        es = n["escalation"]
        if "enabled" in esc:
            es["enabled"] = bool(esc["enabled"])
        if "after_minutes" in esc:
            try:
                minutes = int(esc["after_minutes"])
            except (TypeError, ValueError):
                minutes = 0
            if not 5 <= minutes <= 10080:
                raise mdb.ValidationError("升级等待时间需在 5~10080 分钟之间")
            es["after_minutes"] = minutes
        if "levels" in esc:
            lv = [x for x in (esc["levels"] or []) if x in ("crit", "warn")]
            if not lv:
                raise mdb.ValidationError("至少选择一个升级级别")
            es["levels"] = lv
        if "to" in esc:
            to = esc["to"] if isinstance(esc["to"], list) else str(esc["to"] or "").replace(";", ",").replace("\n", ",").split(",")
            to = [x.strip() for x in to if x.strip()]
            if any("@" not in x or len(x) > 120 for x in to) or len(to) > 20:
                raise mdb.ValidationError("升级收件人格式不正确（最多 20 个）")
            es["to"] = to
        if "include_oncall" in esc:
            es["include_oncall"] = bool(esc["include_oncall"])
        if es["enabled"] and not (n["email"]["enabled"] or n["webhook"]["enabled"]):
            raise mdb.ValidationError("启用升级通知前需先启用邮件或 Webhook")
        if es["enabled"] and not n["webhook"]["enabled"] and not es["include_oncall"] and not es["to"]:
            raise mdb.ValidationError("未启用 Webhook 时，升级通知需填写收件人或纳入值班邮箱")
    return n


# ------------------------------------------------------------------ evaluation
def _pct(v):
    try:
        return float(str(v).rstrip("%"))
    except (TypeError, ValueError):
        return None


def _grade(v, pair):
    if v is None:
        return None
    return "crit" if v >= pair[1] else "warn" if v >= pair[0] else None


def _ago_text(sec):
    sec = int(sec)
    if sec >= 86400:
        return "%d 天 %d 小时" % (sec // 86400, sec % 86400 // 3600)
    if sec >= 3600:
        return "%d 小时 %d 分钟" % (sec // 3600, sec % 3600 // 60)
    return "%d 分钟" % max(1, sec // 60)


def evaluate(server, snap, thr, now=None):
    """Current alerts for one server. snap: {ts, ok, data, error} or None. Returns a list of
    {key, lv, t}; keys are stable so the notification engine can track them across cycles."""
    now = now or time.time()
    out = []
    if not snap or not snap.get("ts"):
        return [{"key": "pending", "lv": "info", "t": "已加入监控，等待首次采集"}]
    d = snap.get("data") or {}
    age = now - snap["ts"]
    if d.get("endpoint") and snap.get("ok") and age > tuning.stale_after():
        if age <= tuning.endpoint_offline_after():     # 2.52.7: 终端设备休眠 / 关机 / 离开网络，提示但不告警
            return [{"key": "asleep", "lv": "info", "t": "终端设备休眠、关机或离开网络（%s前最后上报）" % _ago_text(age)}]
    if now - snap["ts"] > tuning.stale_after():
        out.append({"key": "stale", "lv": "warn", "t": "已 %d 分钟没有新数据，采集服务可能停止" % ((now - snap["ts"]) // 60)})
    if not snap.get("ok"):
        out.append({"key": "offline", "lv": "crit", "t": "采集失败：" + (snap.get("error") or "未知错误")})
        return out
    off = set(thr.get("off") or [])                                    # 1.6.7: metrics switched off for this server
    cpu = d.get("cpu_pct")
    lv = _grade(cpu, thr["cpu"]) if "cpu" not in off else None
    if lv:
        out.append({"key": "cpu", "lv": lv, "t": "CPU 使用率 %.1f%%（阈值 %g%%）" % (cpu, thr["cpu"][0 if lv == "warn" else 1])})
    mem = d.get("mem_pct")
    lv = _grade(mem, thr["mem"]) if "mem" not in off else None
    if lv:
        out.append({"key": "mem", "lv": lv, "t": "内存使用率 %.1f%%（阈值 %g%%）" % (mem, thr["mem"][0 if lv == "warn" else 1])})
    disks = d.get("disks") or ([{"mount": "/", "pct": d.get("disk_pct")}] if d.get("disk_pct") else [])
    if "disk" in off:
        disks = []
    for dk in disks:
        v = _pct(dk.get("pct"))
        lv = _grade(v, thr["disk"])
        if lv:
            out.append({"key": "disk:" + str(dk.get("mount")), "lv": lv,
                        "t": "磁盘 %s 使用率 %g%%（阈值 %g%%）" % (dk.get("mount"), v, thr["disk"][0 if lv == "warn" else 1])})
    swap_total = d.get("swap_total") or 0
    if swap_total and "swap" not in off:
        lv = _grade(d.get("swap_pct"), thr["swap"])
        if lv:
            out.append({"key": "swap", "lv": lv, "t": "Swap 使用率 %.1f%%（阈值 %g%%）" % (d["swap_pct"], thr["swap"][0 if lv == "warn" else 1])})
    try:
        load, cores = float(d.get("load1") or 0), max(1, int(d.get("cpus") or 1))
    except (TypeError, ValueError):
        load, cores = 0.0, 1
    ratio = load / cores
    lv = _grade(ratio, thr["load"]) if server.get("conn_type") in ("ssh", "local", "agent", None) and "load" not in off else None
    if lv:
        out.append({"key": "load", "lv": lv, "t": "负载 %.2f，为 CPU 核数的 %.1f 倍（%d 核，阈值 %g 倍）" % (load, ratio, cores, thr["load"][0 if lv == "warn" else 1])})
    watched = mdb.watch_of(server)
    states = {(w["kind"], w["name"]): w["state"] for w in d.get("watch") or []}
    for kind, names in (("svc", watched["services"]), ("ctr", watched["containers"])):
        for name in names:
            st = states.get((kind, name))
            if st is None:
                continue                                   # added after this snapshot; next cycle checks it
            if kind == "svc" and st != "active":
                lv = "warn" if st in ("activating", "reloading") else "crit"
                out.append({"key": "svc:" + name, "lv": lv, "t": "服务 %s 未运行（状态：%s）" % (name.replace(".service", ""), st)})
            elif kind == "ctr" and st != "running":
                out.append({"key": "ctr:" + name, "lv": "crit", "t": "容器 %s 未运行（状态：%s）" % (name, st)})
    for kind, names in (("if", watched["ifaces"]), ("vpn", watched["vpns"])):          # v2.10 network devices
        for name in names:
            st = states.get((kind, name))
            if st is None or st == "up":
                continue
            if kind == "if":
                out.append({"key": "if:" + name, "lv": "crit", "t": "接口 %s 断开（状态：%s）" % (name, st)})
            else:
                out.append({"key": "vpn:" + name, "lv": "crit", "t": "VPN 隧道 %s 已断开" % name if st == "down"
                            else "VPN 隧道 %s 不存在（状态：%s）" % (name, st)})
    if d.get("kind") == "device":                                                       # v2.12 generic devices
        out += device_alerts(d)
    for db in d.get("databases") or []:                                                 # 1.7: databases found by the agent
        if db.get("ok") is False:
            out.append({"key": "agentdb:%s:%s" % (db.get("engine"), db.get("port")), "lv": "crit",
                        "t": "数据库 %s（端口 %s）不可用：%s" % (db.get("label") or db.get("engine"), db.get("port"),
                                                          db.get("error") or "连接失败")})
    for name in (d.get("failed_services") or [])[:10]:                                  # 1.7: systemd units in failed state
        out.append({"key": "failed:" + str(name), "lv": "warn", "t": "服务 %s 启动失败" % str(name).replace(".service", "")})
    if d.get("reboot_pending"):
        out.append({"key": "reboot", "lv": "info", "t": "Windows 更新后等待重启"})
    if "passwordauthentication yes" in str(d.get("auth") or "").lower():
        out.append({"key": "sshpw", "lv": "info", "t": "SSH 允许密码登录，建议改为仅密钥"})
    out.extend(mac_alerts(d, off))
    return out


def mac_alerts(d, off=()):
    """2.52.7: Mac 专属状态。内存压力、过热降频、SIP 为警告；FileVault、电池老化、待装更新为提示（不发通知）。"""
    out = []
    if d.get("mem_pressure") == "critical" and "mem" not in off:
        out.append({"key": "mempressure", "lv": "warn", "t": "内存压力严重（系统正在大量压缩内存或使用交换）"})
    m = d.get("mac")
    if not isinstance(m, dict):
        return out
    t = m.get("thermal") or {}
    if isinstance(t.get("speed_limit"), int) and t["speed_limit"] < 100:
        out.append({"key": "thermal", "lv": "warn", "t": "过热降频，CPU 限速 %d%%" % t["speed_limit"]})
    sec = m.get("security") or {}
    if sec.get("sip") == "off":
        out.append({"key": "mac_sip", "lv": "warn", "t": "系统完整性保护（SIP）已关闭"})
    if sec.get("filevault") == "off":
        out.append({"key": "mac_fv", "lv": "info", "t": "FileVault 磁盘加密未开启，设备丢失时数据可能被读取"})
    b = m.get("battery") or {}
    if b.get("condition") == "failure":
        out.append({"key": "battery", "lv": "warn", "t": "电池故障，建议送修"})
    elif isinstance(b.get("health_pct"), int) and b["health_pct"] < 80:
        out.append({"key": "battery", "lv": "info", "t": "电池健康度 %d%%（循环 %s 次），建议检查或更换" % (b["health_pct"], b.get("cycles", "?"))})
    u = m.get("updates") or {}
    if u.get("count"):
        out.append({"key": "mac_updates", "lv": "info", "t": "有 %d 个系统更新待安装" % u["count"]})
    return out


def _fmt(v):
    return ("%.2f" % v).rstrip("0").rstrip(".") if isinstance(v, float) else str(v)


def device_alerts(d):
    out = []
    p = d.get("ping")
    if p is not None and not p.get("ok"):
        out.append({"key": "ping", "lv": "crit", "t": "Ping 不通" + ("（%s）" % p["error"] if p.get("error") else "")})
    elif p and (p.get("loss") or 0) >= 50:
        out.append({"key": "ping", "lv": "warn", "t": "Ping 丢包 %g%%" % p["loss"]})
    for t in d.get("tcp") or []:
        if not t.get("ok"):
            out.append({"key": "tcp:%s" % t.get("port"), "lv": "crit", "t": "TCP 端口 %s 不通（%s）" % (t.get("port"), t.get("error") or "")})
    for k, label in (("http", "HTTP 检查"), ("dns", "DNS 查询"), ("ntp", "NTP 查询")):
        r = d.get(k)
        if r is not None and not r.get("ok"):
            out.append({"key": k, "lv": "crit", "t": "%s失败：%s" % (label, r.get("error") or "")})
    if (d.get("ntp") or {}).get("ok") and abs(d["ntp"].get("offset_ms") or 0) >= 1000:
        out.append({"key": "ntp_offset", "lv": "warn", "t": "NTP 时间偏差 %s ms" % d["ntp"]["offset_ms"]})
    if d.get("snmp_error"):
        out.append({"key": "snmp", "lv": "warn", "t": "SNMP 无响应：" + d["snmp_error"]})
    db = d.get("db")
    if db is not None and not db.get("ok"):                   # 1.6.7: one alert, not one per metric
        out.append({"key": "db", "lv": "crit", "t": "数据库连接失败：%s" % (db.get("error") or "")})
    for x in d.get("items") or []:
        if x.get("error") and db is not None and not db.get("ok") and x.get("proto") in ("sql", "redis", "memcached", "meta"):
            continue
        if x.get("error"):
            out.append({"key": "tpl:" + x["key"], "lv": "warn", "t": "%s 取值失败：%s" % (x["name"], x["error"])})
            continue
        rows = x.get("rows") if "rows" in x else [x]
        for r in rows or []:
            lv = r.get("lv")
            if not lv:
                continue
            name = x["name"] + (" " + r["label"] if "rows" in x else "")
            key = "tpl:" + x["key"] + (":" + str(r.get("idx")) if "rows" in x else "")
            if x.get("type") == "status":
                t = "%s：%s" % (name, r.get("text") or r.get("value"))
            else:
                thr = x.get("thr") or [None, None, ">"]
                lim = thr[1] if lv == "crit" and thr[1] is not None else thr[0]
                t = "%s %s%s（阈值%s %s%s）" % (name, _fmt(r.get("value")), x.get("unit") or "",
                                             "低于" if thr[2] == "<" else "", _fmt(lim), x.get("unit") or "")
            out.append({"key": key, "lv": lv, "t": t})
    return out


# ------------------------------------------------------------------ 2.50: persistence and hysteresis
def metric_base(key):
    """'cpu' / 'mem' / 'load' / 'swap' / 'disk' for threshold alerts, None for every other alert key."""
    if key in ("cpu", "mem", "load", "swap"):
        return key
    if key.startswith("disk:"):
        return "disk"
    return None


def metric_value(data, key):
    """The value a threshold alert compares (for the hysteresis check)."""
    d = data or {}
    base = metric_base(key)
    if base == "cpu":
        return _pct(d.get("cpu_pct"))
    if base == "mem":
        return _pct(d.get("mem_pct"))
    if base == "swap":
        return _pct(d.get("swap_pct")) if d.get("swap_total") else None
    if base == "load":
        try:
            return float(d.get("load1") or 0) / max(1, int(d.get("cpus") or 1))
        except (TypeError, ValueError):
            return None
    if base == "disk":
        mount = key[5:]
        disks = d.get("disks") or ([{"mount": "/", "pct": d.get("disk_pct")}] if d.get("disk_pct") else [])
        for dk in disks:
            if str(dk.get("mount")) == mount:
                return _pct(dk.get("pct"))
    return None


def load_rule_state(conn, sids=None):
    """(streaks, active): streaks {sid: {key: n}}, active {sid: {key: (level, message)}} in two queries."""
    streaks, active = {}, {}
    for r in conn.execute("SELECT server_id, key, n FROM alert_streak"):
        streaks.setdefault(r["server_id"], {})[r["key"]] = int(r["n"])
    for r in conn.execute("SELECT server_id, key, level, message FROM alert_state"):
        active.setdefault(r["server_id"], {})[r["key"]] = (r["level"], r["message"] or "")
    if sids is not None:
        streaks = {k: v for k, v in streaks.items() if k in sids}
        active = {k: v for k, v in active.items() if k in sids}
    return streaks, active


def update_streaks(conn, sid, snap, evaluated):
    """Count consecutive collections per threshold alert. A snapshot is counted once, however often this runs."""
    if not snap or not snap.get("ts") or not snap.get("ok"):
        return
    ts = int(snap["ts"])
    rows = {r["key"]: (int(r["n"]), int(r["ts"])) for r in
            conn.execute("SELECT key, n, ts FROM alert_streak WHERE server_id=?", (sid,))}
    over = {a["key"] for a in evaluated if metric_base(a["key"]) and a["lv"] in ("warn", "crit")}
    for key in over:
        n, last = rows.get(key, (0, 0))
        if ts > last:
            conn.execute("INSERT OR REPLACE INTO alert_streak(server_id, key, n, ts) VALUES(?,?,?,?)",
                         (sid, key, n + 1, ts))
    for key, (_n, last) in rows.items():
        if key not in over and ts > last:
            conn.execute("DELETE FROM alert_streak WHERE server_id=? AND key=?", (sid, key))


def apply_rules(evaluated, snap, thr, streak=None, active=None):
    """Turn raw threshold results into effective alerts.
    - persistence: an alert that has not lasted `persist[metric]` collections becomes info 「观察中 n/N」;
    - hysteresis: an active alert whose value dropped below the threshold but not yet by the margin stays active."""
    streak, active = streak or {}, active or {}
    per = thr.get("persist") or {}
    hy = thr.get("hysteresis") or {}
    out, seen = [], set()
    for a in evaluated:
        base = metric_base(a["key"])
        seen.add(a["key"])
        if base and per.get("enabled") and a["lv"] in ("warn", "crit") and a["key"] not in active:
            need = max(1, int(per.get(base) or 1))
            n = int(streak.get(a["key"]) or 0)
            if n < need:
                a = dict(a, lv="info", t="%s（观察中 %d/%d 次）" % (a["t"], n, need), pending=[n, need], raw_lv=a["lv"])
        out.append(a)
    if hy.get("enabled") and snap and snap.get("ok"):
        data = snap.get("data") or {}
        for key, (level, message) in active.items():
            base = metric_base(key)
            if not base or key in seen or level not in ("warn", "crit"):
                continue
            if base in (thr.get("off") or []):
                continue
            v = metric_value(data, key)
            try:
                warn = float((thr.get(base) or [None])[0])
            except (TypeError, ValueError):
                continue
            margin = float(hy.get("load" if base == "load" else "pct") or 0)
            if v is not None and margin > 0 and v > warn - margin:
                msg = message if "（恢复回差内）" in message else message + "（恢复回差内）"
                out.append({"key": key, "lv": level, "t": msg, "held": True})
    return out


# ------------------------------------------------------------------ notification engine
def _consecutive_failures(conn, sid, n):
    rows = conn.execute("SELECT ok FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT ?", (sid, n)).fetchall()
    c = 0
    for r in rows:
        if r["ok"]:
            break
        c += 1
    return c


def _latest(conn):
    """Latest snapshot per server: one indexed lookup each (v2.13; the GROUP BY scanned the whole table)."""
    out = {}
    for s in mdb.list_servers(conn):
        r = conn.execute("SELECT ts, ok, data, error FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                         (s["id"],)).fetchone()
        if r:
            out[s["id"]] = {"ts": r["ts"], "ok": r["ok"], "error": r["error"] or "",
                            "data": json.loads(r["data"]) if r["data"] else {}}
    return out


def upstream_down(servers, latest, sid, depth=8):
    """1.7.0: name of the nearest upstream object (servers[sid]["parent"], then its parent ...) whose latest collection
    failed, or "" - an object behind a failed switch / firewall / link is then not notified on its own."""
    cur, seen = (servers.get(sid) or {}).get("parent") or "", {sid}
    while cur and cur not in seen and depth > 0:
        seen.add(cur)
        snap = latest.get(cur)
        if snap is not None and snap.get("ok") == 0:
            return (servers.get(cur) or {}).get("name") or cur
        cur, depth = (servers.get(cur) or {}).get("parent") or "", depth - 1
    return ""


def silenced_targets(conn, now=None):
    """Targets (server ids, "site:<id>", or "*" = everything) inside an active maintenance window."""
    now = int(now or time.time())
    return {r[0] for r in conn.execute("SELECT target FROM maintenance WHERE start<=? AND end>?", (now, now))}


def is_silenced(targets, sid):
    return "*" in targets or sid in targets


def acknowledge(conn, server_id, key, username, note="", now=None):
    """Acknowledge an active alert once; repeat and escalation notices stop until its level changes."""
    now = int(now or time.time())
    server_id, key = str(server_id or ""), str(key or "")
    note = str(note or "").strip()[:200]
    if not server_id or not key or len(key) > 300:
        raise mdb.ValidationError("告警对象或项目无效")
    st = conn.execute("SELECT * FROM alert_state WHERE server_id=? AND key=?", (server_id, key)).fetchone()
    if not st:
        raise mdb.ValidationError("告警已恢复或不存在")
    if st["ack_at"]:
        raise mdb.ValidationError("这条告警已经由 %s 确认" % (st["ack_by"] or "其他处理人"))
    cur = conn.execute("UPDATE alert_state SET ack_at=?, ack_by=?, ack_note=? WHERE server_id=? AND key=? AND ack_at=0",
                       (now, str(username or "")[:40], note, server_id, key))
    if cur.rowcount != 1:
        raise mdb.ValidationError("告警状态已变化，请刷新后重试")
    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,actor,detail,tenant_id) "
                 "VALUES(?,?,?,?,?,?,0,?,?,?)", (now, server_id, key, st["level"], "ack", st["message"], username, note,
                                                 tenants.target_tenant(conn, server_id)))
    conn.commit()
    row = conn.execute("SELECT * FROM alert_state WHERE server_id=? AND key=?", (server_id, key)).fetchone()
    return dict(row)


def _escalation_config(conn, ncfg, now):
    """Additional email recipients are explicit addresses plus current on-call contacts containing an email."""
    esc = ncfg["escalation"]
    if not esc.get("enabled"):
        return ncfg, False
    recipients = list(esc.get("to") or [])
    if esc.get("include_oncall"):
        for r in conn.execute("SELECT contact FROM oncall WHERE (start=0 OR start<=?) AND (end=0 OR end>?)", (now, now)):
            recipients.extend(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", r["contact"] or ""))
    unique, seen = [], set()
    for addr in recipients:
        if addr.lower() not in seen:
            seen.add(addr.lower())
            unique.append(addr)
    cfg = copy.deepcopy(ncfg)
    cfg["email"]["to"] = unique[:20]
    cfg["email"]["enabled"] = bool(ncfg["email"]["enabled"] and cfg["email"]["to"])
    ready = bool(cfg["email"]["enabled"] or ncfg["webhook"]["enabled"])
    return cfg, ready


def run_notifications(now=None):
    """Compare current alerts with alert_state and send one batched message. Returns the events."""
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        alerts_cfg, ncfg = load_settings(conn)
        servers = {s["id"]: s for s in mdb.list_servers(conn, enabled_only=True)}
        latest = _latest(conn)
        state = {(r["server_id"], r["key"]): dict(r) for r in conn.execute("SELECT * FROM alert_state")}
        current = {}
        try:                                                  # 2.0: collector nodes that stopped reporting
            import nodes as nodesmod
            node_down = nodesmod.offline_map(conn, now)
        except Exception:
            node_down = {}
        for nid, nname in node_down.items():
            servers["node:" + nid] = {"id": "node:" + nid, "name": "采集节点 " + nname, "notify": 1, "tenant_id": 0}
            current[("node:" + nid, "offline")] = {"key": "offline", "lv": "crit",
                                                   "t": "采集节点 %s 超过 %d 分钟未上报" % (nname, nodesmod.ONLINE_SECS // 60)}
        active_by_sid = {}
        asleep = set()
        for (sid0, key0), st0 in state.items():
            active_by_sid.setdefault(sid0, {})[key0] = (st0["level"], st0["message"] or "")
        for sid, s in servers.items():
            thr = thresholds_for(alerts_cfg, sid)
            snap = latest.get(sid)
            raw = evaluate(s, snap, thr, now)
            if any(a.get("key") == "asleep" for a in raw):
                asleep.add(sid)
                continue
            update_streaks(conn, sid, snap, raw)
            if not s.get("notify", 1):
                continue
            streak = {r["key"]: int(r["n"]) for r in
                      conn.execute("SELECT key, n FROM alert_streak WHERE server_id=?", (sid,))}
            for a in apply_rules(raw, snap, thr, streak, active_by_sid.get(sid)):
                if a["lv"] == "info" or a["key"] == "stale":          # stale is handled by the watchdog
                    continue
                if a["key"] == "offline" and _consecutive_failures(conn, sid, thr["offline_after"]) < thr["offline_after"]:
                    continue
                if a["key"] == "offline":
                    nd = s.get("node") or ""
                    if nd and nd in node_down:                        # 2.0: its collector node is offline
                        a = dict(a, t=a["t"] + "（采集节点 %s 离线）" % node_down[nd], upstream=node_down[nd])
                if a["key"] == "offline" and not a.get("upstream"):  # 1.7.0: suppressed behind a failed upstream
                    up = upstream_down(servers, latest, sid)
                    if up:
                        a = dict(a, t=a["t"] + "（上游 %s 不可达）" % up, upstream=up)
                current[(sid, a["key"])] = a
        # v2.4: websites and certificates, tracked as pseudo-servers "site:<id>"
        import sites as sitesmod
        site_last = sitesmod.latest(conn)
        off_after = thresholds_for(alerts_cfg, "")["offline_after"]
        for st in sitesmod.list_sites(conn, enabled_only=True):
            sid = "site:%d" % st["id"]
            servers[sid] = {"id": sid, "name": "网站 " + st["name"], "notify": st["notify"],
                            "tenant_id": int(st.get("tenant_id") or 0)}
            if not st["notify"]:
                continue
            fails = sitesmod.consecutive_failures(conn, st["id"], off_after)
            for a in sitesmod.evaluate(st, site_last.get(st["id"]), fails, off_after, now):
                if a["lv"] == "info" or (a["key"] == "down" and fails < off_after):
                    continue
                current[(sid, a["key"])] = a
        # 1.6.2: cloud accounts and their resources, tracked as pseudo-servers "cloud:<id>"
        cloud_failed = False
        try:
            import cloudmon
            for sid, name, notify, lst in cloudmon.alert_targets(conn, now):
                servers[sid] = {"id": sid, "name": name, "notify": notify}
                if notify:
                    for a in lst:
                        if a["lv"] in ("warn", "crit"):
                            current[(sid, a["key"])] = a
        except Exception as e:                     # a cloud problem must never stop server alerts
            cloud_failed = True
            print("cloud alerts:", type(e).__name__, e, flush=True)
        events, escalations = [], []
        fired, resolved = [], []                   # v2.18: for alert → ticket
        quiet = silenced_targets(conn, now)        # v2.5: maintenance — record, but do not notify (yet)
        levels = set(ncfg["levels"]) if ncfg["enabled"] else set()   # 总开关关闭时不记“已通知”，开启后会补发当前告警
        repeat = int(ncfg["repeat_minutes"] or 0) * 60
        esc = ncfg["escalation"]
        esc_cfg, esc_ready = _escalation_config(conn, ncfg, now)
        esc_levels = set(esc["levels"]) if esc["enabled"] and esc_ready else set()
        for key, a in current.items():
            st = state.get(key)
            silenced = is_silenced(quiet, key[0]) or bool(a.get("upstream"))   # 1.7.0: recorded, not notified
            notify_it = a["lv"] in levels and not silenced   # still alerting after the window → notified then
            if not st:
                conn.execute("INSERT INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?,?,?,?,?)",
                             (key[0], key[1], a["lv"], a["t"], now, now if notify_it else 0))
                conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,tenant_id) VALUES(?,?,?,?,?,?,?,?)",
                             (now, key[0], key[1], a["lv"], "fire", a["t"], 1 if silenced else 0,
                              tenants.target_tenant(conn, key[0])))
                fired.append((key[0], key[1], a["lv"], a["t"], silenced))
                if notify_it:
                    events.append(("fire", key[0], a))
            else:
                changed = st["level"] != a["lv"]
                if changed and a["lv"] == "crit":
                    fired.append((key[0], key[1], a["lv"], a["t"], silenced))   # escalated warn → crit
                ack_at = 0 if changed else int(st["ack_at"] or 0)
                escalated_at = 0 if changed else int(st["escalated_at"] or 0)
                if changed:
                    notify_it = a["lv"] in levels and not silenced
                elif ack_at:
                    notify_it = False
                due = st["last_notified"] and repeat and now - st["last_notified"] >= repeat
                first = not st["last_notified"]
                regular = notify_it and (changed or first or due)
                if regular:
                    kind = "repeat" if (due and not changed) else ("fire" if first else "change")
                    events.append((kind, key[0], a))
                esc_due = (a["lv"] in esc_levels and a["lv"] in levels and not silenced and not ack_at and
                           not escalated_at and not regular and st["last_notified"] and st["last_notified"] < now and
                           now - st["since"] >= int(esc["after_minutes"]) * 60)
                if esc_due:
                    escalated_at = now
                    escalations.append(("escalate", key[0], a))
                    conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,actor,detail,tenant_id) "
                                 "VALUES(?,?,?,?,?,?,0,'system','超时未确认',?)",
                                 (now, key[0], key[1], a["lv"], "escalate", a["t"], tenants.target_tenant(conn, key[0])))
                conn.execute("UPDATE alert_state SET level=?, message=?, last_notified=?, ack_at=?, ack_by=?, ack_note=?, "
                             "escalated_at=? WHERE server_id=? AND key=?",
                             (a["lv"], a["t"], now if regular else st["last_notified"], ack_at,
                              "" if changed else st["ack_by"], "" if changed else st["ack_note"], escalated_at,
                              key[0], key[1]))
        # 采集失败或终端设备休眠时拿不到新指标：保留原有的指标告警，不能当作“已恢复”
        failing = {sid for sid, snap in latest.items() if snap and not snap.get("ok")}
        for key, st in state.items():
            if key in current:
                continue
            if key[0].startswith("trace:"):
                continue                              # Trace 告警由 traces.run_rules 自己评估与恢复
            if (key[0] in failing or key[0] in asleep) and key[1] != "offline" and key[0] in servers:
                continue
            if cloud_failed and str(key[0]).startswith("cloud:"):
                continue
            conn.execute("DELETE FROM alert_state WHERE server_id=? AND key=?", key)
            conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced,tenant_id) VALUES(?,?,?,?,?,?,?,?)",
                         (now, key[0], key[1], st["level"], "resolve", st["message"],
                          1 if is_silenced(quiet, key[0]) else 0, tenants.target_tenant(conn, key[0])))
            resolved.append((key[0], key[1], st["message"]))
            s = servers.get(key[0])
            if s and s.get("notify", 1) and st["last_notified"] and ncfg["recovery"]:
                events.append(("resolve", key[0], {"key": key[1], "lv": "ok", "t": st["message"], "since": st["since"]}))
        conn.commit()
    finally:
        conn.close()
    if fired or resolved:
        try:
            import tickets
            tickets.from_alerts(fired, resolved, {k: v.get("name", k) for k, v in servers.items()})
        except Exception as e:                     # a ticket problem must never stop alerting
            print("tickets from alerts:", type(e).__name__, e, flush=True)
    if ncfg["enabled"]:
        grp_cfg = tuning.load().get("notify_group") or {}
        if grp_cfg.get("enabled"):
            group_events(events, servers, now, grp_cfg, ncfg)
        elif events:
            send_event_batch(ncfg, events, servers, now)
    if escalations and ncfg["enabled"]:
        send_event_batch(esc_cfg, escalations, servers, now)
    return events + escalations


# ------------------------------------------------------------------ 2.50 notification merge window
def group_events(events, servers, now, grp_cfg, ncfg):
    """Hold notifications for grp_cfg["minutes"] and send them as one message. A critical alert goes out at once
    (with everything held) when crit_now is set. An alert that fires and recovers inside the window is dropped."""
    conn = mdb.connect()
    try:
        for kind, sid, a in events:
            s = servers.get(sid) or {}
            conn.execute("INSERT INTO notify_queue(ts, kind, server_id, alert, server) VALUES(?,?,?,?,?)",
                         (now, kind, sid, json.dumps(a, ensure_ascii=False),
                          json.dumps({"name": s.get("name") or sid, "tenant_id": int(s.get("tenant_id") or 0)},
                                     ensure_ascii=False)))
        conn.commit()
    finally:
        conn.close()
    urgent = bool(grp_cfg.get("crit_now", True)) and any(e[0] != "resolve" and e[2].get("lv") == "crit" for e in events)
    return flush_notify_queue(now, grp_cfg, ncfg, force=urgent)


def flush_notify_queue(now=None, grp_cfg=None, ncfg=None, force=False):
    """Send what has waited long enough (or everything when force / the window was switched off). Safe to call from
    the collector and the web process: rows are claimed in one transaction."""
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        if grp_cfg is None:
            grp_cfg = tuning.load(conn).get("notify_group") or {}
        if ncfg is None:
            _, ncfg = load_settings(conn)
        wait = int(grp_cfg.get("minutes") or 2) * 60
        first = conn.execute("SELECT MIN(ts) FROM notify_queue").fetchone()[0]
        if first is None or not (force or not grp_cfg.get("enabled") or now - int(first) >= wait):
            return []
        rows = [dict(r) for r in conn.execute("SELECT * FROM notify_queue ORDER BY id")]
        cur = conn.execute("DELETE FROM notify_queue WHERE id<=?", (rows[-1]["id"],))
        conn.commit()
        if cur.rowcount != len(rows):           # another process took (some of) them first and sends them
            return []
    finally:
        conn.close()
    if not ncfg.get("enabled"):
        return []
    events, servers = [], {}
    for r in rows:
        try:
            a = json.loads(r["alert"])
            servers[r["server_id"]] = json.loads(r["server"] or "{}")
        except ValueError:
            continue
        events.append((r["kind"], r["server_id"], a))
    fired = {(sid, a.get("key")) for kind, sid, a in events if kind == "fire"}
    gone = {(sid, a.get("key")) for kind, sid, a in events if kind == "resolve"} & fired
    events = [e for e in events if (e[1], e[2].get("key")) not in gone]
    if not events:
        return []
    title, lines, stamp = format_events(events, servers, ncfg, now)
    if gone:
        lines.append("另有 %d 条告警在 %d 分钟合并窗口内已恢复，未单独通知" % (len(gone), max(1, wait // 60)))
    if {int((v or {}).get("tenant_id") or 0) for v in servers.values()} == {0}:
        return send(ncfg, title, lines, stamp)
    return send_event_batch(ncfg, events, servers, now)


def send_event_batch(ncfg, events, servers, now):
    """按租户拆分邮件，避免一个租户的告警出现在另一个租户的收件箱。

    全部属于平台时沿用原来的单次发送；多租户时 Webhook 仍发送一份平台汇总，邮件按租户分送。
    租户未配置 notify_email 时回退到全局邮件收件人。
    """
    buckets = {}
    for event in events:
        target = event[1]
        tid = int((servers.get(target) or {}).get("tenant_id") or 0)
        buckets.setdefault(tid, []).append(event)
    if set(buckets) == {0}:
        return send(ncfg, *format_events(events, servers, ncfg, now))
    results = []
    if ncfg["webhook"]["enabled"]:
        results.extend(send(ncfg, *format_events(events, servers, ncfg, now), only="webhook"))
    if ncfg["email"]["enabled"]:
        conn = mdb.connect()
        try:
            for tid, bucket in sorted(buckets.items()):
                cfg = copy.deepcopy(ncfg)
                if tid:
                    address = tenants.notification_email(conn, tid)
                    if address:
                        cfg["email"]["to"] = [address]
                if cfg["email"].get("to"):
                    results.extend(send(cfg, *format_events(bucket, servers, cfg, now), only="email"))
        finally:
            conn.close()
    return results


def format_events(events, servers, ncfg, now):
    fire = [e for e in events if e[0] != "resolve"]
    ok = [e for e in events if e[0] == "resolve"]
    crit = sum(1 for e in fire if e[2]["lv"] == "crit")
    head = []
    if fire:
        head.append("%d 条告警" % len(fire) + ("（%d 严重）" % crit if crit else ""))
    if ok:
        head.append("%d 条恢复" % len(ok))
    title = "【OpsPulse】" + ("告警升级，" if any(e[0] == "escalate" for e in fire) else "") + "，".join(head)
    lines = []
    order = {"crit": 0, "warn": 1, "ok": 2}
    for kind, sid, a in sorted(events, key=lambda e: (order.get(e[2]["lv"], 3), e[1])):
        name = servers[sid]["name"] if sid in servers else sid
        if kind == "resolve":
            dur = max(1, (now - int(a.get("since") or now)) // 60)
            lines.append("%s 恢复｜%s｜%s（持续约 %d 分钟）" % (LV_ICON["ok"], name, a["t"], dur))
        else:
            tag = ("（超时未确认，已升级）" if kind == "escalate" else "（仍未恢复）" if kind == "repeat" else
                   "（级别变化）" if kind == "change" else "")
            lines.append("%s %s｜%s｜%s%s" % (LV_ICON[a["lv"]], LV_NAME[a["lv"]], name, a["t"], tag))
    if len(lines) > MAX_LINES:                    # 2.0: an alert storm becomes one readable message
        rest = lines[MAX_LINES:]
        more_crit = sum(1 for x in rest if x.startswith(LV_ICON["crit"]))
        lines = lines[:MAX_LINES] + ["…… 另有 %d 条（其中严重 %d 条），请在控制台“告警”中查看全部" % (len(rest), more_crit)]
    stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime(now))
    return title, lines, stamp


MAX_LINES = 40


def watchdog_check(now=None):
    """Notify when the collector has produced nothing for STALE_AFTER (and when it comes back)."""
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        _, ncfg = load_settings(conn)
        last = int(mdb.get_meta(conn, "last_cycle") or 0)
        flagged = mdb.get_meta(conn, "collector_down_since")
        if not last:
            return None
        down = now - last > tuning.stale_after()
        if down and not flagged:
            mdb.set_meta(conn, "collector_down_since", str(now))
            conn.commit()
            event = ("down", last)
        elif not down and flagged:
            conn.execute("DELETE FROM meta WHERE k='collector_down_since'")
            conn.commit()
            event = ("up", int(flagged))
        else:
            return None
    finally:
        conn.close()
    if ncfg["enabled"]:
        stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime(now))
        if event[0] == "down":
            send(ncfg, "【OpsPulse】采集服务可能已停止",
                 ["%s 严重｜监控平台｜已 %d 分钟没有新的采集数据，请检查 opspulse-collector 服务" % (LV_ICON["crit"], (now - event[1]) // 60)], stamp)
        elif ncfg["recovery"]:
            send(ncfg, "【OpsPulse】采集服务已恢复", ["%s 恢复｜监控平台｜采集服务已恢复" % LV_ICON["ok"]], stamp)
    return event


# ------------------------------------------------------------------ senders
def send(ncfg, title, lines, stamp, only=None, attachments=None):
    """Send to enabled channels (or `only` channel for tests). Returns [{channel, ok, message}].

    v2.36: `attachments` = [(filename, mime, bytes)] 只用于邮件（报表 PDF / CSV）；Webhook 只发正文。
    """
    results = []
    title = branding.tag_title(title)                      # v2.16.4: custom notification tag
    body_lines = lines + ["", "时间：" + stamp] + (["查看：" + ncfg["site_url"]] if ncfg.get("site_url") else []) + _licensee()
    if (only in (None, "email")) and (ncfg["email"]["enabled"] or only == "email"):
        results.append(_try("email", lambda: send_email(ncfg["email"], title, "\n".join(body_lines),
                                                        attachments=attachments)))
    if (only in (None, "webhook")) and (ncfg["webhook"]["enabled"] or only == "webhook"):
        results.append(_try("webhook", lambda: send_webhook(ncfg["webhook"], title, body_lines)))
    for r in results:
        mdb.audit("system", "", "notify_sent" if r["ok"] else "notify_failed", r["channel"],
                  {"title": title, "result": r["message"]})
    return results


def _licensee():
    """1.6.2: 'OpsPulse · 授权给 XX' footer on every notification and report."""
    try:
        import licensing
        conn = mdb.connect()
        try:
            line = licensing.licensee_line(conn)
        finally:
            conn.close()
        return ["OpsPulse · " + line] if line else []
    except Exception:
        return []


def _try(channel, fn):
    try:
        fn()
        return {"channel": channel, "ok": True, "message": "发送成功"}
    except Exception as e:
        return {"channel": channel, "ok": False, "message": "%s: %s" % (type(e).__name__, str(e)[:200])}


def send_email(cfg, subject, text, attachments=None):
    if not cfg["host"] or not cfg["to"]:
        raise ValueError("SMTP 未配置")
    sender = cfg["sender"] or cfg["username"]
    if attachments:
        msg = MIMEMultipart()
        msg.attach(MIMEText(text, "plain", "utf-8"))
        for name, mime, blob in attachments:
            maintype, _, subtype = (mime or "application/octet-stream").partition("/")
            part = MIMEBase(maintype, subtype or "octet-stream")
            part.set_payload(blob)
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", "attachment", filename=("utf-8", "", name))
            msg.attach(part)
    else:
        msg = MIMEText(text, "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = formataddr((str(Header("OpsPulse", "utf-8")), sender))
    msg["To"] = ", ".join(cfg["to"])
    ctx = ssl.create_default_context()
    if cfg["security"] == "ssl":
        s = smtplib.SMTP_SSL(cfg["host"], int(cfg["port"]), timeout=15, context=ctx)
    else:
        s = smtplib.SMTP(cfg["host"], int(cfg["port"]), timeout=15)
        if cfg["security"] == "starttls":
            s.starttls(context=ctx)
    try:
        if cfg["username"]:
            s.login(cfg["username"], cfg["password"])
        s.sendmail(sender, cfg["to"], msg.as_string())
    finally:
        try:
            s.quit()
        except Exception:
            pass


def send_webhook(cfg, title, lines):
    if not cfg["url"]:
        raise ValueError("Webhook 地址未设置")
    text = "\n".join(lines)
    t = cfg["type"]
    if t == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": "**%s**\n%s" % (title, text)}}
    elif t == "dingtalk":
        payload = {"msgtype": "markdown", "markdown": {"title": title, "text": "### %s\n\n%s" % (title, "\n\n".join(lines))}}
    elif t == "feishu":
        payload = {"msg_type": "text", "content": {"text": title + "\n" + text}}
    else:
        payload = {"title": title, "text": text, "lines": lines}
    req = urllib.request.Request(cfg["url"], data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read(2000).decode("utf-8", "replace")
    try:
        j = json.loads(body)
    except ValueError:
        j = {}
    code = j.get("errcode", j.get("code", j.get("StatusCode", 0)))
    if code not in (0, None, "0"):
        raise RuntimeError("接口返回错误：%s" % (j.get("errmsg") or j.get("msg") or body[:200]))
