#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.50 运行与智能设置：采集周期、数据口径、提速选项、智能运维自动巡检、告警自动 AI 调查、通知合并。

每一项功能都有开关，能调的都给出间隔或上限，管理员在「系统设置 → 运行与智能」里修改；
保存在 meta 键 tuning（JSON），未设置的项使用 DEFAULTS。采集器每轮重新读取，修改后下一轮生效，无需重启。

Python 3.6+，仅标准库。
"""
import copy
import json
import time

import monitor_db as mdb

INTERVALS = (30, 60, 120, 180, 300, 600, 900)          # 采集周期可选值（秒）
AIOPS_MINUTES = (5, 10, 15, 30, 60, 120, 240, 720, 1440)
PROBE_HOURS = (6, 12, 24, 72, 168)                      # 2.51: 设备基线主动检查间隔

DEFAULTS = {
    "collect_interval": 120,          # 采集周期（秒）；主机 Agent 的上报间隔跟随它（最短 60 秒）
    "endpoint_offline_hours": 72,     # 2.52.7: 笔记本等终端设备超过 N 小时没有上报才告警（之前视为休眠、关机或离开网络）
    "cpu_mode": "avg",                # avg = 两次采集之间的平均使用率；instant = 采集瞬间 1 秒的使用率
    "history_peak": True,             # 概览趋势按时间段汇总时保留平均值与峰值（关闭 = 每段取一个样本）
    "history_fast": True,             # 超过 24 小时的概览历史改读小时汇总
    "api_cache": True,                # 监控总览接口短缓存 + ETag（数据未变化时返回 304）
    "ssh_reuse": True,                # SSH 连接复用（ControlMaster），同一台服务器的多次命令共用一个连接
    "ssh_persist": 300,               # 空闲连接保留秒数
    "ai_stream": True,                # AI 助手边生成边显示（服务商不支持时自动退回整段返回）
    "forecast": {"enabled": True, "days": 7},                     # 磁盘写满预测：预计少于 N 天时提醒
    "anomaly": {"enabled": True, "sigma": 3.0, "min_delta": 15},   # 偏离 7 天同时段基线 N 倍标准差且至少相差 M 个百分点
    # 2.51.2: 短时突增。N 分钟内 CPU / 内存 / 磁盘使用率上升超过对应百分点（CPU、内存要连续两次采集都偏高）
    "surge": {"enabled": True, "minutes": 30, "cpu": 40, "mem": 25, "disk": 5},
    "db_watch": {"enabled": True, "sigma": 3.0, "ratio": 2.0, "hours": 6},   # 2.51: 数据库偏离基线、锁累积、连接数用满预测
    # 2.51: 设备基线。各类 auto = 监控里有这类设备时自动启用；expose = 管理口明文协议探测（主动连接，默认关闭）
    "devbase": {"enabled": True, "network": "auto", "firewall": "auto", "vpn": "auto", "web": "auto", "camera": "auto",
                "expose": False, "probe_hours": 24},
    "aiops_auto": {"enabled": True, "minutes": 15, "notify": True, "ai_handle": False},
    "ai_investigate": {"enabled": False, "levels": ["crit"], "daily_limit": 20},
    "notify_group": {"enabled": False, "minutes": 2, "crit_now": True},   # 通知合并等待窗口
    "run_as": "",                     # 自动 AI 对话以哪个管理员身份运行（开启相关开关的管理员，服务端写入）
}


def _merge(base, upd):
    out = copy.deepcopy(base)
    for k, v in (upd or {}).items():
        if k not in out:
            continue
        if isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load(conn=None):
    own = conn is None
    if own:
        conn = mdb.connect()
    try:
        raw = mdb.get_meta(conn, "tuning")
    finally:
        if own:
            conn.close()
    try:
        cur = json.loads(raw) if raw else {}
    except ValueError:
        cur = {}
    return _merge(DEFAULTS, cur if isinstance(cur, dict) else {})


def _bool(v):
    return bool(v) and v not in ("0", "false", "off")


def _int(v, lo, hi, name):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise mdb.ValidationError("%s 需为整数" % name)
    if not lo <= n <= hi:
        raise mdb.ValidationError("%s 需在 %d~%d 之间" % (name, lo, hi))
    return n


def _float(v, lo, hi, name):
    try:
        n = float(v)
    except (TypeError, ValueError):
        raise mdb.ValidationError("%s 需为数字" % name)
    if not lo <= n <= hi:
        raise mdb.ValidationError("%s 需在 %g~%g 之间" % (name, lo, hi))
    return round(n, 2)


def clean(cur, d):
    """把提交的表单合并进当前设置并校验；只改提交了的项。"""
    if not isinstance(d, dict):
        raise mdb.ValidationError("设置格式错误")
    t = copy.deepcopy(cur)
    if "collect_interval" in d:
        n = _int(d["collect_interval"], 1, 86400, "采集周期")
        if n not in INTERVALS:
            raise mdb.ValidationError("采集周期只能选 %s 秒" % " / ".join(str(x) for x in INTERVALS))
        t["collect_interval"] = n
    if "cpu_mode" in d:
        if d["cpu_mode"] not in ("avg", "instant"):
            raise mdb.ValidationError("CPU 口径只能是 avg 或 instant")
        t["cpu_mode"] = d["cpu_mode"]
    for k in ("history_peak", "history_fast", "api_cache", "ssh_reuse", "ai_stream"):
        if k in d:
            t[k] = _bool(d[k])
    if "ssh_persist" in d:
        t["ssh_persist"] = _int(d["ssh_persist"], 30, 3600, "SSH 连接保留时间")
    if "endpoint_offline_hours" in d:
        t["endpoint_offline_hours"] = _int(d["endpoint_offline_hours"], 1, 720, "终端设备离线告警时长")
    f = d.get("forecast")
    if isinstance(f, dict):
        if "enabled" in f:
            t["forecast"]["enabled"] = _bool(f["enabled"])
        if "days" in f:
            t["forecast"]["days"] = _int(f["days"], 1, 90, "磁盘预测提醒天数")
    a = d.get("anomaly")
    if isinstance(a, dict):
        if "enabled" in a:
            t["anomaly"]["enabled"] = _bool(a["enabled"])
        if "sigma" in a:
            t["anomaly"]["sigma"] = _float(a["sigma"], 1.5, 10, "异常判定倍数")
        if "min_delta" in a:
            t["anomaly"]["min_delta"] = _int(a["min_delta"], 1, 100, "异常最小幅度")
    x = d.get("surge")
    if isinstance(x, dict):
        if "enabled" in x:
            t["surge"]["enabled"] = _bool(x["enabled"])
        if "minutes" in x:
            t["surge"]["minutes"] = _int(x["minutes"], 10, 180, "突增检测时间窗")
        for k, label in (("cpu", "CPU 突增幅度"), ("mem", "内存突增幅度"), ("disk", "磁盘突增幅度")):
            if k in x:
                t["surge"][k] = _int(x[k], 1, 100, label)
    x = d.get("db_watch")
    if isinstance(x, dict):
        if "enabled" in x:
            t["db_watch"]["enabled"] = _bool(x["enabled"])
        if "sigma" in x:
            t["db_watch"]["sigma"] = _float(x["sigma"], 1.5, 10, "数据库异常判定倍数")
        if "ratio" in x:
            t["db_watch"]["ratio"] = _float(x["ratio"], 1.2, 20, "数据库异常最小倍数")
        if "hours" in x:
            t["db_watch"]["hours"] = _int(x["hours"], 1, 72, "连接数用满提醒小时数")
    x = d.get("devbase")
    if isinstance(x, dict):
        for k in ("enabled", "expose"):
            if k in x:
                t["devbase"][k] = _bool(x[k])
        for k in ("network", "firewall", "vpn", "web", "camera"):
            if k in x:
                if x[k] not in ("auto", "on", "off"):
                    raise mdb.ValidationError("设备基线模式只能是 auto / on / off")
                t["devbase"][k] = x[k]
        if "probe_hours" in x:
            n = _int(x["probe_hours"], 1, 168, "主动检查间隔")
            if n not in PROBE_HOURS:
                raise mdb.ValidationError("主动检查间隔只能选 %s 小时" % " / ".join(str(h) for h in PROBE_HOURS))
            t["devbase"]["probe_hours"] = n
    x = d.get("aiops_auto")
    if isinstance(x, dict):
        for k in ("enabled", "notify", "ai_handle"):
            if k in x:
                t["aiops_auto"][k] = _bool(x[k])
        if "minutes" in x:
            n = _int(x["minutes"], 1, 1440, "自动巡检间隔")
            if n not in AIOPS_MINUTES:
                raise mdb.ValidationError("自动巡检间隔只能选 %s 分钟" % " / ".join(str(m) for m in AIOPS_MINUTES))
            t["aiops_auto"]["minutes"] = n
    x = d.get("ai_investigate")
    if isinstance(x, dict):
        if "enabled" in x:
            t["ai_investigate"]["enabled"] = _bool(x["enabled"])
        if "levels" in x:
            lv = [v for v in (x["levels"] or []) if v in ("crit", "warn")]
            if not lv:
                raise mdb.ValidationError("至少选择一个告警级别")
            t["ai_investigate"]["levels"] = lv
        if "daily_limit" in x:
            t["ai_investigate"]["daily_limit"] = _int(x["daily_limit"], 1, 500, "每天自动调查上限")
    x = d.get("notify_group")
    if isinstance(x, dict):
        for k in ("enabled", "crit_now"):
            if k in x:
                t["notify_group"][k] = _bool(x[k])
        if "minutes" in x:
            t["notify_group"]["minutes"] = _int(x["minutes"], 1, 30, "通知合并等待时间")
    return t


def save(conn, cfg):
    mdb.set_meta(conn, "tuning", json.dumps(cfg, ensure_ascii=False, separators=(",", ":")))
    reset_cache()


_CACHE = {"t": 0.0, "cfg": None}
CACHE_TTL = 30


def reset_cache():
    _CACHE["t"], _CACHE["cfg"] = 0.0, None


def cached():
    """进程内缓存 30 秒，供每台服务器都要判断的地方（数据过期、Agent 上报间隔）使用，避免反复读库。"""
    now = time.time()
    if _CACHE["cfg"] is None or now - _CACHE["t"] > CACHE_TTL:
        try:
            _CACHE["cfg"] = load()
        except Exception:
            _CACHE["cfg"] = copy.deepcopy(DEFAULTS)
        _CACHE["t"] = now
    return _CACHE["cfg"]


def stale_after():
    """多久没有新数据算“数据过期”：至少 15 分钟，且不少于 3 个采集周期。"""
    return max(15 * 60, 3 * int(cached()["collect_interval"]))


def endpoint_offline_after():
    """2.52.7: 终端设备（笔记本 / 台式机）多久没有上报才按离线告警，单位秒。"""
    return max(stale_after(), 3600 * int(cached().get("endpoint_offline_hours") or 72))


def agent_interval():
    """主机 Agent 的上报间隔跟随采集周期，Agent 端最短 60 秒。"""
    return max(60, int(cached()["collect_interval"]))


def collect_interval(conn=None):
    return int(load(conn)["collect_interval"])


def public(cfg):
    out = copy.deepcopy(cfg)
    out["options"] = {"intervals": list(INTERVALS), "aiops_minutes": list(AIOPS_MINUTES), "probe_hours": list(PROBE_HOURS)}
    return out
