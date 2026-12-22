#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.33 AI 原生运维（AIOps）：主动巡检、根因候选、处置建议与值班摘要。

定位
  AI 不是聊天框里的外挂，而是运维闭环里的一层：先由确定性引擎把"值得处理的问题"找出来，
  给出证据、根因候选和建议动作；AI 助手再负责解释、排序、追问和代为处置（写操作仍走审批）。

为什么先规则、再 AI
  告警、采集、安全、容量都必须可解释、可复现、可审计。模型不适合做"是否真的异常"的判定，
  但非常适合做"为什么可能这样、下一步查什么、要不要建单"的解释与编排。所以这里只产出
  结构化发现（findings），AI 与页面对同一份数据说话，不会出现"AI 说了但系统里没有"的情况。

数据来源（全部是平台已有数据，不新增采集）
  alert_events / alert_state   告警风暴、反复告警、长时间未确认
  snapshots / rollups          当前指标与 7 天同时段基线（rate 与 day 汇总由 rollup.py 维护）
  site_checks / sites          可用率、证书到期
  sec_history                  安全评分下降
  meta.last_cycle / collector_nodes  采集器与采集节点是否还在上报

表 aiops_findings
  fp 指纹唯一：同一问题反复巡检只更新 last_seen 与次数，不会每天堆出一条新记录。
  状态：open 待处理 / acked 已接手 / resolved 已恢复 / dismissed 已忽略。
  恢复判定：本轮全局巡检没有再产出该指纹，自动置为 resolved（只对 open/acked 生效）。
  忽略（2.51.2）：问题持续存在时保持“已忽略”，不再提醒；级别升高（如注意→严重），或问题消失满 1 小时后再次出现，才重新打开。

Python 3.6+，仅标准库。
"""
import hashlib
import json
import time

import monitor_db as mdb

STATUSES = ("open", "acked", "resolved", "dismissed")
LEVELS = ("crit", "warn", "info")
LEVEL_LABEL = {"crit": "严重", "warn": "注意", "info": "提示"}
STATUS_LABEL = {"open": "待处理", "acked": "已接手", "resolved": "已恢复", "dismissed": "已忽略"}
LEVEL_RANK = {"crit": 0, "warn": 1, "info": 2}
DISMISS_REARM = 3600             # 已忽略的问题消失满 1 小时后再出现，才重新打开
KIND_LABEL = {
    "collector": "采集链路",
    "storm": "告警风暴",
    "flapping": "反复告警",
    "unacked": "长时间未确认",
    "capacity": "容量与负载",
    "degraded": "指标越界",
    "availability": "可用性",
    "cert": "证书到期",
    "security": "安全风险",
    "forecast": "容量预测",
    "anomaly": "偏离基线",
    "surge": "短时突增",
    "dbrisk": "数据库风险",
    "baseline": "设备基线",
}

MAX_FINDINGS = 200               # 单次巡检最多产出（超出按严重级别与时间截断）
STORM_WINDOW = 900               # 15 分钟内的告警算同一波
STORM_TOTAL = 8
STORM_GROUP = 4
FLAP_WINDOW = 86400
FLAP_COUNT = 3
UNACK_SECONDS = 1800
BUSY_PCT = 80.0                  # 超过它才做基线对比，避免全量扫描
CAP_DELTA = 15.0                 # 比 7 天同时段高出 15 个百分点
CAP_BASELINE_MIN = 3
CAP_OBJECTS = 200
AVAIL_WINDOW = 86400
AVAIL_MIN_PCT = 99.0
AVAIL_MIN_SAMPLE = 6
COLLECT_FAIL_PCT = 5.0
COLLECT_MIN_SAMPLE = 20
CERT_WARN_DAYS = 14
SEC_SCORE_LOW = 70
SEC_SCORE_DROP = 10
ACTIVE_ALERT_WINDOW = 86400
FORECAST_MIN_PCT = 40.0          # 2.50: 磁盘低于它不做写满预测
FORECAST_MIN_HOURS = 24          # 至少 24 个小时汇总点、跨度 2 天以上才拟合
FORECAST_MIN_SLOPE = 0.05        # 每天增长低于 0.05 个百分点视为不增长
ANOMALY_FIELDS = (("cpu_pct", "CPU"), ("mem_pct", "内存"))
ANOMALY_MIN_SAMPLES = 4


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS aiops_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT, fp TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
        level TEXT NOT NULL DEFAULT 'warn', title TEXT NOT NULL, target TEXT NOT NULL DEFAULT '',
        target_name TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '[]',
        causes TEXT NOT NULL DEFAULT '[]', actions TEXT NOT NULL DEFAULT '[]',
        confidence REAL NOT NULL DEFAULT 0.5, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        seen_count INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'open',
        ack_by TEXT NOT NULL DEFAULT '', ack_at INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
        ticket_no TEXT NOT NULL DEFAULT '', resolved_at INTEGER NOT NULL DEFAULT 0,
        ai_chat TEXT NOT NULL DEFAULT '', ai_at INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_aiops_status ON aiops_findings(status, level, last_seen)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_aiops_target ON aiops_findings(target)")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(aiops_findings)").fetchall()]
    for name, ddl in (("note", "TEXT NOT NULL DEFAULT ''"), ("ticket_no", "TEXT NOT NULL DEFAULT ''"),
                      ("resolved_at", "INTEGER NOT NULL DEFAULT 0"), ("ai_chat", "TEXT NOT NULL DEFAULT ''"),
                      ("ai_at", "INTEGER NOT NULL DEFAULT 0")):
        if cols and name not in cols:
            conn.execute("ALTER TABLE aiops_findings ADD COLUMN %s %s" % (name, ddl))
    conn.commit()


# ------------------------------------------------------------------ helpers
def _num(v):
    if v is None or v == "" or v == "?":
        return None
    try:
        x = float(str(v).rstrip("%"))
    except (TypeError, ValueError):
        return None
    return x if x == x else None


def _json(text, default):
    try:
        v = json.loads(text)
        return v if isinstance(v, type(default)) else default
    except (TypeError, ValueError):
        return default


def fingerprint(kind, target, extra=""):
    raw = "%s|%s|%s" % (kind, target, extra)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:20]


def _finding(kind, target, title, level="warn", evidence=None, causes=None, actions=None,
             confidence=0.6, target_name="", extra=""):
    return {"fp": fingerprint(kind, target, extra), "kind": kind, "level": level, "title": title,
            "target": str(target or ""), "target_name": str(target_name or target or ""),
            "evidence": evidence or [], "causes": causes or [], "actions": actions or [],
            "confidence": round(float(confidence), 2)}


def _server_rows(conn):
    try:
        return {r["id"]: dict(r) for r in conn.execute("SELECT * FROM servers").fetchall()}
    except Exception:
        return {}


def _group_names(conn):
    try:
        return {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM groups").fetchall()}
    except Exception:
        return {}


def _root(servers, sid):
    """拓扑根对象：用于把"同一交换机下的失败"归成一条发现。"""
    cur, seen = sid, set()
    while cur and cur not in seen:
        seen.add(cur)
        parent = (servers.get(cur) or {}).get("parent") or ""
        if not parent or parent not in servers:
            return cur
        cur = parent
    return sid


def _latest(conn, servers):
    out = {}
    for sid in servers:
        r = conn.execute("SELECT ts, ok, data, error FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1",
                         (sid,)).fetchone()
        if r:
            out[sid] = {"ts": r["ts"], "ok": r["ok"], "error": r["error"] or "",
                        "data": _json(r["data"], {}) if r["data"] else {}}
    return out


def _active_alerts(conn):
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM alert_state").fetchall()]
    except Exception:
        return []


def _events(conn, since):
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM alert_events WHERE ts>=?", (since,)).fetchall()]
    except Exception:
        return []


# ------------------------------------------------------------------ detectors
def _detect_collector(conn, now):
    out = []
    stale = 0
    try:
        import tuning
        stale = int(tuning.stale_after())
    except Exception:
        stale = 15 * 60
    try:
        last = int(mdb.get_meta(conn, "last_cycle") or 0)
    except (TypeError, ValueError):
        last = 0
    if last and now - last > stale:
        mins = max(1, (now - last) // 60)
        out.append(_finding("collector", "_platform", "采集器已停止上报 %d 分钟" % mins, "crit",
                            evidence=["最后一次采集周期：%s" % time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last)),
                                      "判定阈值：%d 分钟" % (stale // 60)],
                            causes=["采集进程退出或卡死", "监控服务器负载过高、数据库被锁",
                                    "系统时间跳变", "升级或重启后服务未拉起"],
                            actions=["在监控服务器执行 systemctl status opspulse-collector 并查看最近日志",
                                     "检查数据库连接与磁盘空间", "恢复后在“监控总览”确认数据开始更新"],
                            confidence=0.95))
    try:
        rows = conn.execute("SELECT id, name, enabled, last_seen FROM collector_nodes").fetchall()
    except Exception:
        rows = []
    for r in rows:
        if not r["enabled"]:
            continue
        gap = now - int(r["last_seen"] or 0)
        if gap <= stale:
            continue
        out.append(_finding("collector", "node:%s" % r["id"], "采集节点「%s」已 %d 分钟未上报" % (r["name"], gap // 60),
                            "crit", evidence=["节点 ID：%s" % r["id"],
                                              "从未上报" if not r["last_seen"] else
                                              "最后上报：%s" % time.strftime("%Y-%m-%d %H:%M:%S",
                                                                          time.localtime(int(r["last_seen"])))],
                            causes=["节点主机宕机或断网", "节点服务未启动", "节点到中心的 HTTPS 被阻断",
                                    "令牌被吊销或节点被停用（停用不会告警）"],
                            actions=["在节点主机执行 systemctl status opspulse-node",
                                     "检查节点到中心的网络与证书", "确认节点令牌未更换"],
                            confidence=0.9, target_name="采集节点 " + r["name"]))
    return out


def _detect_storm(conn, now, servers, gnames):
    evs = [e for e in _events(conn, now - STORM_WINDOW) if e.get("kind") == "fire"]
    if len(evs) < STORM_GROUP:
        return []
    buckets = {}
    for e in evs:
        sid = str(e.get("server_id") or "")
        row = servers.get(sid) or {}
        if sid.startswith(("site:", "cloud:", "node:", "_")):
            key, label = "platform", "平台与外部对象"
        elif row.get("parent"):
            key = _root(servers, sid)
            label = (servers.get(key) or {}).get("name") or key
        elif row.get("group_id"):
            key = "group:%s" % row["group_id"]
            label = gnames.get(row["group_id"]) or "分组 %s" % row["group_id"]
        else:
            key, label = sid, row.get("name") or sid
        buckets.setdefault(key, {"label": label, "items": []})["items"].append(e)
    out = []
    for key, b in buckets.items():
        items = b["items"]
        if len(items) < STORM_GROUP and not (len(evs) >= STORM_TOTAL and len(items) >= 2):
            continue
        crit = sum(1 for e in items if e.get("level") == "crit")
        names, seen = [], set()
        for e in items:
            nm = (servers.get(str(e.get("server_id"))) or {}).get("name") or str(e.get("server_id"))
            if nm not in seen:
                seen.add(nm)
                names.append(nm)
        gid = (servers.get(key) or {}).get("group_id")
        if key.startswith("group:"):
            try:
                gid = int(key[6:])
            except ValueError:
                gid = None
        causes = []
        if len(items) >= 4 and len(names) == 1:
            causes.append("同一对象的多个指标同时越界，优先怀疑该对象自身资源耗尽")
        if len(names) > 1:
            causes.append("多个对象在 %d 分钟内同时告警，优先怀疑上游网络、交换机或共享依赖" % (STORM_WINDOW // 60))
        if gid and gnames.get(gid):
            causes.append("相关对象都在分组「%s」内，可先检查该分组的公共链路" % gnames[gid])
        if not causes:
            causes.append("告警集中在同一拓扑根对象下，存在共同上游的可能性较大")
        out.append(_finding("storm", str(key), "%d 分钟内 %d 条告警（%d 条严重）" % (STORM_WINDOW // 60, len(items), crit),
                            "crit" if crit else "warn",
                            evidence=["涉及对象：%s" % "、".join(names[:8]) + ("…" if len(names) > 8 else ""),
                                      "告警级别分布：严重 %d，其余 %d" % (crit, len(items) - crit)],
                            causes=causes,
                            actions=["先看拓扑根对象与上游设备当前状态", "确认是否为计划变更或维护窗口遗漏",
                                     "对已接手的告警做确认，避免重复提醒"],
                            confidence=0.75 if len(names) > 1 else 0.65,
                            target_name=b["label"]))
    return out


def _detect_flapping(conn, now, servers):
    evs = _events(conn, now - FLAP_WINDOW)
    fired, resolved = {}, {}
    for e in evs:
        k = (str(e.get("server_id") or ""), str(e.get("key") or ""))
        if e.get("kind") == "fire":
            fired[k] = fired.get(k, 0) + 1
        elif e.get("kind") == "resolve":
            resolved[k] = resolved.get(k, 0) + 1
    out = []
    for k, n in sorted(fired.items(), key=lambda x: -x[1]):
        if n < FLAP_COUNT or len(out) >= 20:
            continue
        sid, key = k
        out.append(_finding("flapping", "%s|%s" % (sid, key),
                            "「%s」的 %s 告警 24 小时内反复 %d 次" % ((servers.get(sid) or {}).get("name") or sid, key, n),
                            "warn",
                            evidence=["触发 %d 次，恢复 %d 次" % (n, resolved.get(k, 0)),
                                      "反复抖动通常意味着阈值贴着正常波动，或问题从未真正解决"],
                            causes=["阈值过紧，正常波动反复越界", "对象间歇性不可达（网络抖动、连接数打满）",
                                    "采集间隔与超时设置不匹配"],
                            actions=["查看该对象的趋势，确认峰值是否长期贴近阈值",
                                     "必要时通过 AI 助手调整阈值或改为持续时长判定",
                                     "若是网络抖动，检查链路质量与丢包"],
                            confidence=0.8, target_name=(servers.get(sid) or {}).get("name") or sid))
    return out


def _detect_unacked(conn, now, servers):
    out = []
    groups = {}
    for a in _active_alerts(conn):
        if int(a.get("ack_at") or 0):
            continue
        if a.get("level") != "crit":
            continue
        waited = now - int(a.get("since") or now)
        if waited < UNACK_SECONDS:
            continue
        sid = str(a.get("server_id") or "")
        g = groups.setdefault(sid, [])
        g.append((str(a.get("key") or ""), waited))
    for sid, items in groups.items():
        worst = max(w for _k, w in items)
        name = (servers.get(sid) or {}).get("name") or sid
        out.append(_finding("unacked", sid, "「%s」有 %d 条严重告警超过 %d 分钟未确认" % (name, len(items), worst // 60),
                            "warn",
                            evidence=["未确认告警：%s" % "、".join("%s（%d 分钟）" % (k, w // 60) for k, w in items[:8]),
                                      "确认后会停止重复提醒与超时升级，恢复通知不受影响"],
                            causes=["值守未覆盖当前时段", "通知通道未送达（SMTP / Webhook 失败）",
                                    "告警过多导致遗漏"],
                            actions=["先在告警历史里确认并填写处理备注",
                                     "检查通知通道最近是否发送失败",
                                     "确认值班表是否覆盖当前时段"],
                            confidence=0.7, target_name=name))
    return out


def _hour_baseline(conn, sid, field, hour, now):
    try:
        rows = conn.execute("SELECT ts, v FROM rollups WHERE kind='s' AND res=? AND obj=? AND ts>=? AND ts<?",
                            (3600, sid, now - 7 * 86400, now)).fetchall()
    except Exception:
        return None
    vals = []
    for r in rows:
        try:
            if time.localtime(int(r["ts"])).tm_hour != hour:
                continue
            pair = _json(r["v"], {}).get(field)
            if pair and pair[0] is not None:
                vals.append(float(pair[0]))
        except (TypeError, ValueError, IndexError, KeyError):
            continue
    if len(vals) < CAP_BASELINE_MIN:
        return None
    return sum(vals) / len(vals), len(vals)


def _detect_capacity(conn, now, servers, latest):
    busy = []
    for sid, snap in latest.items():
        if not snap.get("ok"):
            continue
        d = snap.get("data") or {}
        vals = {}
        for f in ("disk_pct", "cpu_pct", "mem_pct"):
            v = _num(d.get(f))
            if v is not None:
                vals[f] = v
        if not vals:
            continue
        top = max(vals.values())
        if top >= BUSY_PCT:
            busy.append((top, sid, vals))
    busy.sort(reverse=True)
    hour = time.localtime(now).tm_hour
    out = []
    for top, sid, vals in busy[:CAP_OBJECTS]:
        name = (servers.get(sid) or {}).get("name") or sid
        for field, v in sorted(vals.items(), key=lambda x: -x[1]):
            if v < BUSY_PCT:
                continue
            base = _hour_baseline(conn, sid, field, hour, now)
            if base is None:
                if v >= 95:
                    out.append(_finding("degraded", "%s|%s" % (sid, field),
                                        "「%s」%s 已达 %.0f%%" % (name, field, v), "warn",
                                        evidence=["当前值：%.1f%%" % v, "暂无足够的 7 天同时段基线可对比"],
                                        causes=["容量接近上限", "存在异常进程或未清理的日志 / 临时文件"],
                                        actions=["清理磁盘或扩容", "查看进程排行确认异常占用"],
                                        confidence=0.6, target_name=name))
                continue
            avg, n = base
            if v - avg >= CAP_DELTA:
                out.append(_finding("capacity", "%s|%s" % (sid, field),
                                    "「%s」%s 比 7 天同时段高 %.0f 个百分点" % (name, field, v - avg),
                                    "warn" if v < 90 else "crit",
                                    evidence=["当前 %.1f%%，7 天同时段均值 %.1f%%（%d 个样本）" % (v, avg, n),
                                              "判断标准：高出 %.0f 个百分点以上" % CAP_DELTA],
                                    causes=["业务量或并发真实增长", "慢查询 / 死循环 / 内存泄漏",
                                            "备份、扫描等定时任务与业务高峰重叠", "容量本身已接近上限"],
                                    actions=["对比同组其他对象的同期趋势，区分全局增长与单机异常",
                                             "检查最近变更与定时任务时间", "按需扩容或错峰"],
                                    confidence=0.72, target_name=name))
    return out


def _detect_availability(conn, now, servers):
    out = []
    try:
        sites = [dict(r) for r in conn.execute("SELECT * FROM sites WHERE enabled=1").fetchall()]
    except Exception:
        sites = []
    for s in sites:
        try:
            rows = conn.execute("SELECT ok, ms, cert_expiry FROM site_checks WHERE site_id=? AND ts>=?",
                                (s["id"], now - AVAIL_WINDOW)).fetchall()
        except Exception:
            rows = []
        n = len(rows)
        if n >= AVAIL_MIN_SAMPLE:
            ok = sum(1 for r in rows if r["ok"])
            pct = 100.0 * ok / n
            if pct < AVAIL_MIN_PCT:
                out.append(_finding("availability", "site:%d" % s["id"],
                                    "网站「%s」24 小时可用率 %.2f%%" % (s["name"], pct), "warn",
                                    evidence=["成功 %d / 共 %d 次检查（%.2f%%）" % (ok, n, pct),
                                              "判断阈值：低于 %.1f%%" % AVAIL_MIN_PCT],
                                    causes=["源站不稳定或超时", "DNS / CDN 间歇性失败",
                                            "证书或 TLS 握手问题", "关键字校验过于严格"],
                                    actions=["查看该网站的响应时间趋势与失败原因",
                                             "确认最近是否有发布或证书变更",
                                             "必要时调整检查间隔与超时"],
                                    confidence=0.78, target_name=s["name"]))
        cert = None
        for r in rows:
            try:
                if r["cert_expiry"]:
                    cert = int(r["cert_expiry"])
                    break
            except (TypeError, ValueError):
                continue
        if cert:
            days = (cert - now) // 86400
            if days <= CERT_WARN_DAYS:
                out.append(_finding("cert", "site:%d" % s["id"],
                                    "网站「%s」证书 %s 到期" % (s["name"], "已" if days < 0 else "将在 %d 天内" % days),
                                    "crit" if days < 3 else "warn",
                                    evidence=["到期时间：%s" % time.strftime("%Y-%m-%d", time.localtime(cert)),
                                              "剩余 %d 天" % days],
                                    causes=["证书未续期", "自动续期任务失败", "换证后未部署到全部节点"],
                                    actions=["检查证书续期任务与到期时间", "续期后验证全链路 HTTPS"],
                                    confidence=0.9, target_name=s["name"]))
    return out


def _detect_collect_failures(conn, now, servers):
    out = []
    for sid, s in servers.items():
        if not s.get("enabled"):
            continue
        try:
            row = conn.execute("SELECT COUNT(*), SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) FROM snapshots "
                               "WHERE server_id=? AND ts>=?", (sid, now - ACTIVE_ALERT_WINDOW)).fetchone()
        except Exception:
            continue
        if not row:
            continue
        n, bad = int(row[0] or 0), int(row[1] or 0)
        if n < COLLECT_MIN_SAMPLE:
            continue
        pct = 100.0 * bad / n
        if pct < COLLECT_FAIL_PCT:
            continue
        out.append(_finding("degraded", "%s|collect" % sid,
                            "「%s」24 小时采集失败 %.1f%%" % (s.get("name") or sid, pct), "warn",
                            evidence=["失败 %d / 共 %d 个采集周期" % (bad, n),
                                      "判断阈值：失败率高于 %.0f%%" % COLLECT_FAIL_PCT],
                            causes=["网络或跳板机不稳", "凭据过期、主机密钥变更", "对象负载过高导致 SSH 超时"],
                            actions=["在对象详情里查看最近一次采集错误", "检查凭据与主机密钥", "必要时延长超时"],
                            confidence=0.7, target_name=s.get("name") or sid))
    return out


def _detect_security(conn, now):
    try:
        rows = conn.execute("SELECT asset, day, score, crit, warn FROM sec_history ORDER BY day DESC").fetchall()
    except Exception:
        return []
    seen, series = set(), {}
    for r in rows:
        a = str(r["asset"])
        if a in seen and len(series[a]) >= 2:
            continue
        seen.add(a)
        series.setdefault(a, []).append((r["day"], int(r["score"]), int(r["crit"] or 0)))
    out = []
    for asset, items in series.items():
        cur = items[0]
        drop = None
        if len(items) >= 2:
            drop = items[1][1] - cur[1]
        if cur[1] >= SEC_SCORE_LOW and (drop is None or drop < SEC_SCORE_DROP):
            continue
        out.append(_finding("security", asset,
                            "「%s」安全评分 %d%s" % (asset, cur[1],
                                                  "，较上次下降 %d 分" % drop if drop and drop > 0 else ""),
                            "crit" if cur[2] else "warn",
                            evidence=["评分 %d（%s），严重问题 %d 项" % (cur[1], cur[0], cur[2]),
                                      "判断标准：低于 %d 分或下降 %d 分以上" % (SEC_SCORE_LOW, SEC_SCORE_DROP)],
                            causes=["新增暴露端口或弱配置", "出现已知被利用漏洞", "基线项因系统变更重新失败"],
                            actions=["打开安全检查查看新增项", "优先处理严重项与被利用漏洞", "修复后复扫确认"],
                            confidence=0.68, target_name=asset))
    return out


# ------------------------------------------------------------------ scan / persistence
def _tuning(conn):
    try:
        import tuning
        return tuning.load(conn)
    except Exception:
        return {"forecast": {"enabled": False, "days": 7}, "anomaly": {"enabled": False, "sigma": 3.0, "min_delta": 15}}


def linear_fit(points):
    """Least squares y = a + b·x over [(x, y)]; returns (a, b) or None."""
    n = len(points)
    if n < 2:
        return None
    sx = sum(p[0] for p in points)
    sy = sum(p[1] for p in points)
    sxx = sum(p[0] * p[0] for p in points)
    sxy = sum(p[0] * p[1] for p in points)
    den = n * sxx - sx * sx
    if not den:
        return None
    b = (n * sxy - sx * sy) / den
    return (sy - b * sx) / n, b


def _detect_forecast(conn, now, servers, latest, cfg):
    """2.50: 磁盘写满预测。用 7 天小时汇总的最高分区使用率做线性拟合，预计少于 N 天写满时提醒。"""
    if not cfg.get("enabled"):
        return []
    days_warn = int(cfg.get("days") or 7)
    out = []
    for sid, snap in latest.items():
        if not snap.get("ok"):
            continue
        d = snap.get("data") or {}
        cur = None
        for dk in d.get("disks") or []:
            v = _num(dk.get("pct"))
            if v is not None and (cur is None or v > cur):
                cur = v
        if cur is None:
            cur = _num(d.get("disk_pct"))
        if cur is None or cur < FORECAST_MIN_PCT or cur >= 100:
            continue
        pts = []
        for r in conn.execute("SELECT ts, v FROM rollups WHERE kind='s' AND res=3600 AND obj=? AND ts>=? ORDER BY ts",
                              (sid, now - 7 * 86400)):
            pair = _json(r["v"], {}).get("disk_max") or _json(r["v"], {}).get("disk_pct")
            try:
                pts.append(((int(r["ts"]) - now) / 86400.0, float(pair[0])))
            except (TypeError, ValueError, IndexError):
                continue
        if len(pts) < FORECAST_MIN_HOURS or pts[-1][0] - pts[0][0] < 2:
            continue
        fit = linear_fit(pts)
        if not fit or fit[1] < FORECAST_MIN_SLOPE:
            continue
        slope = fit[1]
        left = (100.0 - cur) / slope
        if left >= days_warn:
            continue
        name = (servers.get(sid) or {}).get("name") or sid
        out.append(_finding("forecast", "%s|disk" % sid, "「%s」磁盘预计 %.1f 天后写满" % (name, left),
                            "crit" if left < 2 else "warn",
                            evidence=["当前最高分区使用率 %.1f%%" % cur,
                                      "近 %.0f 天平均每天增长 %.2f 个百分点（%d 个小时汇总点线性拟合）"
                                      % (pts[-1][0] - pts[0][0], slope, len(pts)),
                                      "提醒条件：预计少于 %d 天写满" % days_warn],
                            causes=["日志、备份或临时文件持续增长且未清理", "业务数据真实增长", "数据库或容器卷膨胀"],
                            actions=["查找增长最快的目录（du -xh --max-depth=2）", "配置日志轮转与备份保留",
                                     "按需扩容"],
                            confidence=0.7, target_name=name))
    return out


def _detect_anomaly(conn, now, servers, latest, cfg):
    """2.50: 偏离基线。当前值比过去 7 天同一小时的均值高出 sigma 倍标准差、且至少高 min_delta 个百分点。
    不要求先超过繁忙阈值，所以 5% → 60% 这类低负载区间的异常也能发现；超过繁忙阈值的由容量检查负责。"""
    if not cfg.get("enabled"):
        return []
    sigma = float(cfg.get("sigma") or 3.0)
    min_delta = float(cfg.get("min_delta") or 15)
    hour0 = int(now) - int(now) % 3600
    slots = [hour0 - k * 86400 for k in range(1, 8)]
    base = {}
    q = "SELECT obj, v FROM rollups WHERE kind='s' AND res=3600 AND ts IN (%s)" % ",".join("?" * len(slots))
    try:
        rows = conn.execute(q, slots).fetchall()
    except Exception:
        return []
    for r in rows:
        v = _json(r["v"], {})
        for field, _label in ANOMALY_FIELDS:
            pair = v.get(field)
            try:
                base.setdefault((r["obj"], field), []).append(float(pair[0]))
            except (TypeError, ValueError, IndexError):
                continue
    out = []
    for sid, snap in latest.items():
        if not snap.get("ok"):
            continue
        d = snap.get("data") or {}
        name = (servers.get(sid) or {}).get("name") or sid
        for field, label in ANOMALY_FIELDS:
            cur = _num(d.get(field))
            vals = base.get((sid, field)) or []
            if cur is None or len(vals) < ANOMALY_MIN_SAMPLES or cur >= BUSY_PCT:
                continue
            mean = sum(vals) / len(vals)
            std = (sum((x - mean) ** 2 for x in vals) / len(vals)) ** 0.5
            delta = cur - mean
            if delta < min_delta or delta < sigma * std:
                continue
            out.append(_finding("anomaly", "%s|%s" % (sid, field),
                                "「%s」%s 明显高于平时（%.0f%% → 平时 %.0f%%）" % (name, label, cur, mean), "warn",
                                evidence=["当前 %.1f%%，过去 %d 天同一小时均值 %.1f%%、标准差 %.1f" % (cur, len(vals), mean, std),
                                          "判断标准：高出 %.1f 倍标准差且至少 %.0f 个百分点" % (sigma, min_delta)],
                                causes=["新上线或异常的进程", "定时任务、备份或扫描", "访问量突增或被攻击"],
                                actions=["查看进程排行，确认占用来源", "对照最近的变更与定时任务"],
                                confidence=0.65, target_name=name))
    return out


# ------------------------------------------------------------------ 2.51.2: 短时突增
SURGE_FIELDS = (("cpu_pct", "cpu", "CPU"), ("mem_pct", "mem", "内存"), ("disk_max", "disk", "磁盘"))
SURGE_MIN_SAMPLES = 4
SURGE_CAUSES = {
    "cpu": ["新启动或失控的进程（死循环、批处理、挖矿程序）", "访问量突增或被攻击", "备份、压缩、扫描等定时任务"],
    "mem": ["应用内存泄漏或缓存突然变大", "新启动的大内存进程或批处理", "并发连接数突增"],
    "disk": ["日志暴涨（调试日志、错误刷屏）", "备份、导出或临时文件写在本盘", "数据库或容器镜像快速增长"],
}
SURGE_ACTIONS = {
    "cpu": ["在服务器详情查看进程排行，确认占用来源", "对照最近的发布、定时任务与访问量"],
    "mem": ["在服务器详情查看进程排行，确认哪个进程在增长", "检查应用的内存与缓存配置，必要时重启前先保留现场"],
    "disk": ["查找最近写入的大文件（如 du -xh --max-depth=2 / 与 find -mmin -60 -size +100M）", "检查日志轮转与备份路径",
             "按增长速度预留处理时间，必要时先清理或扩容"],
}


def _median(vals):
    s = sorted(vals)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def _top_procs(conn, sid, key):
    """最新一次采集的进程排行（CPU 或内存前 3 个），作为证据；没有就返回空字符串。"""
    try:
        r = conn.execute("SELECT data FROM snapshots WHERE server_id=? AND ok=1 ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
        procs = (_json(r["data"], {}) if r and r["data"] else {}).get("top_procs") or []
    except Exception:                               # noqa: BLE001
        return ""
    def val(p):
        try:
            return float(str(p.get(key) or "0").rstrip("%s"))
        except ValueError:
            return 0.0
    top = sorted((p for p in procs if isinstance(p, dict)), key=val, reverse=True)[:3]

    def shown(p):
        v = str(p.get(key) or "")
        return v if v.endswith(("s", "%")) else v + "%"      # Windows 的 CPU 是累计秒数（如 12s）
    return "、".join("%s（%s %s）" % (p.get("name") or p.get("pid"), "内存" if key == "mem" else "CPU", shown(p))
                    for p in top if p.get("name") or p.get("pid"))


def _detect_surge(conn, now, servers, cfg):
    """2.51.2: 短时突增。时间窗前半段的中位数作为起点，与最近的值比较：
    CPU、内存取最近两次采集中较低的一个（连续两次都高才算，避免单次尖峰）；磁盘取最近一次并估算写满时间。
    只读已有的采集记录（snapshots.m），不额外连接被监控对象。"""
    if not cfg.get("enabled"):
        return []
    win = max(10, min(int(cfg.get("minutes") or 30), 180)) * 60
    limit = {"cpu": float(cfg.get("cpu") or 40), "mem": float(cfg.get("mem") or 25), "disk": float(cfg.get("disk") or 5)}
    series = {}
    try:
        rows = conn.execute("SELECT server_id, ts, m FROM snapshots WHERE ts>=? AND ok=1 AND m IS NOT NULL ORDER BY ts",
                            (int(now) - win,)).fetchall()
    except Exception:                               # noqa: BLE001
        return []
    for r in rows:
        if r["server_id"] in servers:
            series.setdefault(r["server_id"], []).append((int(r["ts"]), _json(r["m"], {})))
    out = []
    for sid, pts in series.items():
        if len(pts) < SURGE_MIN_SAMPLES:
            continue
        name = (servers.get(sid) or {}).get("name") or sid
        start = pts[0][0]
        for field, key, label in SURGE_FIELDS:
            def num(m):
                v = _num(m.get(field))
                return _num(m.get("disk_pct")) if v is None and field == "disk_max" else v
            vals = [(t, num(m)) for t, m in pts]
            vals = [(t, v) for t, v in vals if v is not None]
            if len(vals) < SURGE_MIN_SAMPLES:
                continue
            half = [v for t, v in vals if t <= start + win / 2] or [vals[0][1]]
            base = _median(half)
            cur = vals[-1][1] if key == "disk" else min(v for _t, v in vals[-2:])
            delta = cur - base
            if delta < limit[key]:
                continue
            span = max(60, vals[-1][0] - vals[0][0])
            mins = max(1, int(round(span / 60.0)))
            level = "crit" if cur >= 90 else "warn"
            ev = ["%d 分钟内从 %.1f%% 升到 %.1f%%（上升 %.1f 个百分点）" % (mins, base, cur, delta),
                  "判断标准：%d 分钟内上升 %.0f 个百分点以上%s" % (win // 60, limit[key],
                                                     "" if key == "disk" else "，且最近两次采集都偏高")]
            if key == "disk":
                per_hour = delta / (span / 3600.0)
                if per_hour > 0:
                    hours = (100 - cur) / per_hour
                    ev.append("按这个速度约 %s后写满" % ("%.0f 分钟" % (hours * 60) if hours < 1 else "%.1f 小时" % hours))
                    if hours < 6:
                        level = "crit"
            procs = _top_procs(conn, sid, "mem" if key == "mem" else "cpu") if key != "disk" else ""
            if procs:
                ev.append("最新进程排行：%s" % procs)
            out.append(_finding("surge", "%s|%s" % (sid, key), "「%s」%s 短时间内突增 %.0f 个百分点" % (name, label, delta),
                                level, evidence=ev, causes=SURGE_CAUSES[key], actions=SURGE_ACTIONS[key],
                                confidence=0.75 if key == "disk" else 0.7, target_name=name))
    return out


# ------------------------------------------------------------------ 2.51: 数据库风险（偏离基线、锁累积、连接数趋势）
# 指标标识 → (最小绝对差, 类别)。类别决定原因与建议。
DB_WATCH = {"lock_cur": (3, "lock"), "waiting": (3, "lock"), "blocked": (2, "lock"), "lock_waits": (5, "lock"),
            "deadlocks": (0.2, "lock"), "long_tx": (120, "tx"), "idle_tx": (3, "tx"), "active": (10, "load"),
            "running": (10, "load"), "threads": (50, "load"), "conns": (50, "load"), "sessions": (50, "load"),
            "slow": (3, "slow")}
DB_LOCK_NOW = ("lock_cur", "waiting", "blocked")          # 当前在等锁的会话数
DB_PCT = (("conn_pct", "连接使用率"), ("sess_pct", "会话使用率"))
DB_CAUSES = {
    "lock": ["长事务或未提交的事务持有行锁 / 表锁", "批量更新、DDL 或备份与业务写入冲突", "应用并发写同一批热点行"],
    "tx": ["应用开启事务后未及时提交或回滚（连接池泄漏、异常分支没有回滚）", "大批量操作放在一个事务里", "人工会话忘记提交"],
    "load": ["访问量突增或批处理任务启动", "慢查询拖住连接，连接越积越多", "连接池配置过大或连接泄漏"],
    "slow": ["新上线的 SQL 缺少索引", "数据量增长导致执行计划变化", "锁等待让语句变慢"],
}
DB_ACTIONS = {
    "lock": ["在监控对象详情点“锁与长事务”，查看谁阻塞了谁和对应语句（只读）", "确认阻塞源会话后，由 DBA 决定提交、回滚或结束会话",
             "排查长事务与批量任务的执行时间，必要时拆分事务"],
    "tx": ["在监控对象详情点“锁与长事务”，找出最长事务的会话与语句", "检查应用连接池与事务超时设置",
           "与业务确认后再结束会话"],
    "load": ["对比慢查询与活跃会话，确认是否被个别语句拖住", "对照最近的发布、定时任务与访问量变化"],
    "slow": ["查看慢查询日志或 pg_stat_statements，找出新增的慢语句", "检查执行计划与索引"],
}


def _db_items(d):
    """{key: (value, name, lv)}：最新一次采集里的数据库模板数值指标。"""
    out = {}
    for x in d.get("items") or []:
        if not isinstance(x, dict) or x.get("error") or "rows" in x:
            continue
        v = _num(x.get("value"))
        if v is not None:
            out[x.get("key")] = (v, x.get("name") or x.get("key"), x.get("lv") or "")
    return out


def _detect_db(conn, now, servers, latest, cfg):
    """2.51: 数据库风险。
    1) 偏离基线：锁、事务、会话、慢查询与过去 7 天同一小时比较，明显偏高但还没到告警阈值时提前提醒；
    2) 锁在累积：最近几次采集等锁会话持续增加，或同一长事务一直不结束且已有锁等待；
    3) 连接数趋势：按最近 2 小时的连接 / 会话使用率线性拟合，预计 N 小时内用满时提醒。
    只读取已采集的数据，不额外连接数据库。"""
    if not cfg.get("enabled"):
        return []
    sigma = float(cfg.get("sigma") or 3.0)
    ratio = float(cfg.get("ratio") or 2.0)
    hours_warn = float(cfg.get("hours") or 6)
    hour0 = int(now) - int(now) % 3600
    slots = [hour0 - k * 86400 for k in range(1, 8)]
    out = []
    for sid, snap in latest.items():
        d = snap.get("data") or {}
        if not snap.get("ok") or not isinstance(d.get("db"), dict) or not d["db"].get("ok"):
            continue
        cur = _db_items(d)
        if not cur:
            continue
        name = (servers.get(sid) or {}).get("name") or sid
        # 1) 偏离基线
        base = {}
        q = "SELECT v FROM rollups WHERE kind='s' AND res=3600 AND obj=? AND ts IN (%s)" % ",".join("?" * len(slots))
        try:
            rows = conn.execute(q, [sid] + slots).fetchall()
        except Exception:
            rows = []
        for r in rows:
            for k, pair in _json(r["v"], {}).items():
                if k.startswith("i."):
                    try:
                        base.setdefault(k[2:], []).append(float(pair[0]))
                    except (TypeError, ValueError, IndexError):
                        continue
        for key, (min_abs, cat) in DB_WATCH.items():
            if key not in cur:
                continue
            v, label, lv = cur[key]
            vals = base.get(key) or []
            if lv or len(vals) < ANOMALY_MIN_SAMPLES:
                continue
            mean = sum(vals) / len(vals)
            std = (sum((x - mean) ** 2 for x in vals) / len(vals)) ** 0.5
            if v - mean < min_abs or v < mean * ratio or v - mean < sigma * std:
                continue
            out.append(_finding("dbrisk", "%s|base|%s" % (sid, key),
                                "「%s」%s 明显高于平时（%s → 平时 %s）" % (name, label, _fmt_n(v), _fmt_n(mean)), "warn",
                                evidence=["当前 %s，过去 %d 天同一小时均值 %s、标准差 %s" % (_fmt_n(v), len(vals), _fmt_n(mean), _fmt_n(std)),
                                          "还没有达到告警阈值；判断标准：至少为平时的 %.1f 倍、高出 %.1f 倍标准差" % (ratio, sigma)],
                                causes=DB_CAUSES[cat], actions=DB_ACTIONS[cat], confidence=0.6, target_name=name))
        # 2) 锁在累积 / 长事务持锁
        recent = []
        for r in conn.execute("SELECT ts, m FROM snapshots WHERE server_id=? AND ok=1 AND ts>=? ORDER BY ts DESC LIMIT 4",
                              (sid, now - 7200)).fetchall():
            recent.append(_json(r["m"], {}) if r["m"] else {})
        recent.reverse()
        for key in DB_LOCK_NOW:
            seq = [_num(m.get("i." + key)) for m in recent]
            seq = [x for x in seq if x is not None]
            if key not in cur or cur[key][2] or len(seq) < 3:
                continue
            last3 = seq[-3:]
            if last3[0] < last3[1] < last3[2] and last3[2] >= 2:
                out.append(_finding("dbrisk", "%s|lockup|%s" % (sid, key),
                                    "「%s」%s 连续上升（%s）" % (name, cur[key][1], " → ".join(_fmt_n(x) for x in last3)),
                                    "warn", evidence=["最近 3 次采集持续增加，还没有达到告警阈值",
                                                      "锁等待持续累积时，后续请求会排队，连接数和响应时间随之上升"],
                                    causes=DB_CAUSES["lock"], actions=DB_ACTIONS["lock"], confidence=0.7, target_name=name))
                break
        if "long_tx" in cur and not cur["long_tx"][2]:
            seq = [_num(m.get("i.long_tx")) for m in recent]
            seq = [x for x in seq if x is not None]
            waits = max([cur[k][0] for k in DB_LOCK_NOW if k in cur] or [0])
            if len(seq) >= 3 and seq[-1] >= 120 and seq[-3] < seq[-2] < seq[-1] and waits >= 1:
                out.append(_finding("dbrisk", "%s|holdlock" % sid,
                                    "「%s」有事务已运行 %s 秒仍未结束，同时有 %s 个会话在等锁" % (name, _fmt_n(seq[-1]), _fmt_n(waits)),
                                    "warn", evidence=["最长事务时长连续 3 次采集增长：%s 秒" % " → ".join(_fmt_n(x) for x in seq[-3:]),
                                                      "同一事务持续不结束并伴随锁等待，常见于事务持有锁后应用未提交"],
                                    causes=DB_CAUSES["tx"], actions=DB_ACTIONS["lock"], confidence=0.75, target_name=name))
        # 3) 连接 / 会话使用率趋势
        pct_key = next((k for k, _l in DB_PCT if k in cur), None)
        series, label = [], ""
        if pct_key:
            label = dict(DB_PCT)[pct_key]
            for r in conn.execute("SELECT ts, m FROM snapshots WHERE server_id=? AND ok=1 AND ts>=? ORDER BY ts",
                                  (sid, now - 7200)).fetchall():
                v = _num(_json(r["m"], {}).get("i." + pct_key)) if r["m"] else None
                if v is not None:
                    series.append(((int(r["ts"]) - now) / 3600.0, v))
        elif "max_conn" in cur and ("threads" in cur or "conns" in cur):
            ck = "threads" if "threads" in cur else "conns"
            label, mx = "连接使用率", cur["max_conn"][0]
            if mx > 0:
                for r in conn.execute("SELECT ts, m FROM snapshots WHERE server_id=? AND ok=1 AND ts>=? ORDER BY ts",
                                      (sid, now - 7200)).fetchall():
                    v = _num(_json(r["m"], {}).get("i." + ck)) if r["m"] else None
                    if v is not None:
                        series.append(((int(r["ts"]) - now) / 3600.0, v * 100.0 / mx))
        if len(series) >= 6 and series[-1][0] - series[0][0] >= 0.5:
            fit = linear_fit(series)
            last = series[-1][1]
            if fit and fit[1] > 0.5 and 40 <= last < 100:
                left = (100.0 - last) / fit[1]
                if left < hours_warn:
                    out.append(_finding("dbrisk", "%s|connfull" % sid,
                                        "「%s」%s预计 %.1f 小时后用满" % (name, label, left), "crit" if left < 1 else "warn",
                                        evidence=["当前 %.1f%%，最近 %.1f 小时平均每小时增加 %.1f 个百分点（%d 个采集点线性拟合）"
                                                  % (last, series[-1][0] - series[0][0], fit[1], len(series)),
                                                  "提醒条件：预计少于 %g 小时用满" % hours_warn],
                                        causes=DB_CAUSES["load"],
                                        actions=["查看活跃会话与锁等待，确认是否有语句拖住连接", "检查应用连接池上限与连接泄漏",
                                                 "必要时临时调高最大连接数（需走变更流程）"],
                                        confidence=0.7, target_name=name))
    return out


def _detect_devbase(conn, now, servers, latest, cfg):
    """2.51: 设备基线（网络设备、防火墙、VPN、网站与应用、摄像头与安防），见 devbase.py。"""
    import devbase
    return devbase.detect(conn, now, servers, latest, cfg, _finding)


def _fmt_n(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    return ("%d" % v) if abs(v - round(v)) < 0.05 else ("%.1f" % v)


def scan(conn, now=None, full=True):
    """跑一轮巡检并落库。返回本轮产出的发现（含数据库中的最新状态）。"""
    now = int(now or time.time())
    ensure_schema(conn)
    servers = _server_rows(conn)
    gnames = _group_names(conn)
    latest = _latest(conn, servers)
    tune = _tuning(conn)
    found = []
    for fn in (lambda: _detect_collector(conn, now),
               lambda: _detect_storm(conn, now, servers, gnames),
               lambda: _detect_flapping(conn, now, servers),
               lambda: _detect_unacked(conn, now, servers),
               lambda: _detect_capacity(conn, now, servers, latest),
               lambda: _detect_availability(conn, now, servers),
               lambda: _detect_collect_failures(conn, now, servers),
               lambda: _detect_security(conn, now),
               lambda: _detect_forecast(conn, now, servers, latest, tune.get("forecast") or {}),
               lambda: _detect_anomaly(conn, now, servers, latest, tune.get("anomaly") or {}),
               lambda: _detect_surge(conn, now, servers, tune.get("surge") or {}),
               lambda: _detect_db(conn, now, servers, latest, tune.get("db_watch") or {}),
               lambda: _detect_devbase(conn, now, servers, latest, tune.get("devbase") or {})):
        try:
            found.extend(fn())
        except Exception as e:                      # 单项失败不能拖垮整轮巡检
            print("aiops detect:", type(e).__name__, e, flush=True)
    order = {"crit": 0, "warn": 1, "info": 2}
    found.sort(key=lambda f: (order.get(f["level"], 3), f["kind"], f["target"]))
    found = found[:MAX_FINDINGS]
    fps = []
    for f in found:
        fps.append(f["fp"])
        _save(conn, f, now)
    if full:
        _resolve_missing(conn, now, set(fps))
    conn.commit()
    return list_findings(conn, status="", limit=MAX_FINDINGS, now=now)


def _save(conn, f, now):
    row = conn.execute("SELECT id, status, level, seen_count, first_seen, resolved_at FROM aiops_findings WHERE fp=?",
                       (f["fp"],)).fetchone()
    payload = (f["level"], f["title"], f["target"], f["target_name"],
               json.dumps(f["evidence"], ensure_ascii=False), json.dumps(f["causes"], ensure_ascii=False),
               json.dumps(f["actions"], ensure_ascii=False), f["confidence"])
    if row:
        status, count, first = row["status"], int(row["seen_count"] or 1), int(row["first_seen"] or now)
        reopen = status == "resolved"
        if status == "dismissed":                    # 2.51.2：忽略后持续存在的问题不再重新打开
            gone = int(row["resolved_at"] or 0)      # 已忽略的发现在全局巡检中消失的时间
            reopen = (LEVEL_RANK.get(f["level"], 3) < LEVEL_RANK.get(row["level"], 3)
                      or (gone > 0 and now - gone >= DISMISS_REARM))
        if reopen:
            status, first = "open", now      # 问题再次出现：重新打开，但保留原记录
        elif status == "dismissed" and LEVEL_RANK.get(f["level"], 3) > LEVEL_RANK.get(row["level"], 3):
            payload = (row["level"],) + payload[1:]  # 忽略时的级别作为“升高”的比较基准，不随降级下调
        conn.execute("UPDATE aiops_findings SET kind=?, level=?, title=?, target=?, target_name=?, evidence=?, "
                     "causes=?, actions=?, confidence=?, last_seen=?, seen_count=?, status=?, resolved_at=0"
                     + (", ai_chat='', ai_at=0" if reopen else "") + " WHERE fp=?",
                     (f["kind"],) + payload + (now, count + 1, status, f["fp"]))
    else:
        conn.execute("INSERT INTO aiops_findings(fp, kind, level, title, target, target_name, evidence, causes, actions, "
                     "confidence, first_seen, last_seen, seen_count, status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,'open')",
                     (f["fp"], f["kind"]) + payload + (now, now))


def _resolve_missing(conn, now, fps):
    rows = conn.execute("SELECT id, fp, status, resolved_at FROM aiops_findings "
                        "WHERE status IN ('open','acked') OR (status='dismissed' AND resolved_at=0)").fetchall()
    for r in rows:
        if r["fp"] in fps:
            continue
        if r["status"] == "dismissed":               # 只记下消失时间，状态仍为已忽略
            conn.execute("UPDATE aiops_findings SET resolved_at=? WHERE id=?", (now, r["id"]))
        else:
            conn.execute("UPDATE aiops_findings SET status='resolved', resolved_at=? WHERE id=?", (now, r["id"]))


def _row(r):
    d = dict(r)
    for k in ("evidence", "causes", "actions"):
        d[k] = _json(d.get(k), [])
    d["level_label"] = LEVEL_LABEL.get(d["level"], d["level"])
    d["status_label"] = STATUS_LABEL.get(d["status"], d["status"])
    d["kind_label"] = KIND_LABEL.get(d["kind"], d["kind"])
    d["age_seconds"] = max(0, int(d.get("last_seen") or 0) - int(d.get("first_seen") or 0))
    return d


def list_findings(conn, status="open", kind="", target="", limit=200, now=None):
    ensure_schema(conn)
    where, params = [], []
    if status == "live":                     # 2.52.1：待处理 = 未接手 + 已接手（与摘要里的“待处理”计数同一口径）
        where.append("status IN ('open','acked')")
    elif status:
        where.append("status=?")
        params.append(status)
    if kind:
        where.append("kind=?")
        params.append(kind)
    if target:
        where.append("target=?")
        params.append(target)
    sql = "SELECT * FROM aiops_findings" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY CASE level WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, last_seen DESC"
    sql += " LIMIT ?"
    params.append(max(1, min(int(limit or 200), 1000)))
    return [_row(r) for r in conn.execute(sql, params).fetchall()]


def get(conn, fid):
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM aiops_findings WHERE id=?", (fid,)).fetchone()
    return _row(r) if r else None


def set_status(conn, fid, status, username="", note=""):
    if status not in STATUSES:
        raise mdb.ValidationError("状态无效")
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM aiops_findings WHERE id=?", (fid,)).fetchone()
    if not r:
        raise mdb.ValidationError("发现不存在")
    now = int(time.time())
    note = str(note or "").strip()[:200]
    ack_by = username if status == "acked" else (r["ack_by"] or "")
    ack_at = now if status == "acked" and not r["ack_at"] else int(r["ack_at"] or 0)
    resolved = now if status == "resolved" else 0
    conn.execute("UPDATE aiops_findings SET status=?, ack_by=?, ack_at=?, note=?, resolved_at=? WHERE id=?",
                 (status, ack_by, ack_at, note or (r["note"] or ""), resolved, fid))
    conn.commit()
    return get(conn, fid)


def attach_ticket(conn, fid, ticket_no):
    ensure_schema(conn)
    conn.execute("UPDATE aiops_findings SET ticket_no=? WHERE id=?", (ticket_no, fid))
    conn.commit()


def mark_ai(conn, ids, chat_id, now=None):
    """2.47: remember that a finding was handed to the AI assistant (avoids re-batching it on the next scan)."""
    ids = [int(x) for x in (ids or []) if str(x).isdigit()]
    if not ids:
        return 0
    ensure_schema(conn)
    now = int(now or time.time())
    q = ",".join("?" * len(ids))
    cur = conn.execute("UPDATE aiops_findings SET ai_chat=?, ai_at=? WHERE id IN (%s)" % q, [str(chat_id or ""), now] + ids)
    conn.commit()
    return cur.rowcount


def handle_prompt(findings, lang="zh"):
    """2.47: concise brief sent to the AI assistant for the findings selected on the AIOps page."""
    items = []
    for f in findings:
        items.append({"id": f["id"], "level": f.get("level_label") or f.get("level"), "kind": f.get("kind_label") or f.get("kind"),
                      "title": f.get("title"), "target": f.get("target_name") or f.get("target"),
                      "evidence": (f.get("evidence") or [])[:4], "causes": (f.get("causes") or [])[:3],
                      "actions": (f.get("actions") or [])[:4], "confidence": f.get("confidence")})
    data = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    if lang == "en":
        return ("Handle ONLY these selected AIOps findings (ids: %s). Do not touch any other finding.\n"
                "For each: verify the current state with read-only tools first; if a fix is needed, submit it through "
                "the normal tools (the platform asks for confirmation according to the approval policy; never resubmit "
                "the same failing command); then call aiops_update with acked / resolved / dismissed and a one-sentence "
                "note. Mark resolved only after verification shows the issue is gone. Keep the reply concise: one "
                "sentence per finding plus remaining blockers; no long report.\nFindings JSON:\n%s"
                % (",".join(str(f["id"]) for f in findings), data))
    return ("请只处理以下选中的智能运维发现（id：%s），未列出的发现不要动。\n"
            "逐条要求：先用只读工具核实当前状态；需要修复时通过常规工具提交修改（平台会按确认策略请求确认，"
            "不要重复提交同一条失败命令）；核实后调用 aiops_update 标记 acked（已接手）/ resolved（已恢复）/ "
            "dismissed（无需处理）并写一句 note；未验证修复前不要标记 resolved。\n"
            "回复保持简短：每条最多一句话结论，最后列一句未解决项及原因，不要长篇报告。\n发现 JSON：\n%s"
            % (",".join(str(f["id"]) for f in findings), data))


def digest(conn, now=None, keep=None):
    """值班摘要：给人和 AI 共用的一份"现在最该看什么"。keep(target) 用于按分组权限过滤。"""
    now = int(now or time.time())
    ensure_schema(conn)
    open_items = list_findings(conn, status="", limit=200, now=now)
    if keep is not None:
        open_items = [f for f in open_items if keep(f["target"])]
    live = [f for f in open_items if f["status"] in ("open", "acked")]
    by_level = {lv: sum(1 for f in live if f["level"] == lv) for lv in LEVELS}
    by_kind = {}
    for f in live:
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    alerts = _active_alerts(conn)
    if keep is not None:
        alerts = [a for a in alerts if keep(str(a.get("server_id") or ""))]
    unacked = [a for a in alerts if not int(a.get("ack_at") or 0)]
    top = [{"id": f["id"], "kind": f["kind"], "kind_label": f["kind_label"], "level": f["level"],
            "title": f["title"], "target_name": f["target_name"], "confidence": f["confidence"],
            "ticket_no": f["ticket_no"]} for f in live[:10]]
    return {"version": mdb.VERSION, "generated_at": now,
            "findings": {"total": len(open_items), "live": len(live), "by_level": by_level, "by_kind": by_kind},
            "alerts": {"active": len(alerts), "unacked": len(unacked),
                       "crit": sum(1 for a in alerts if a.get("level") == "crit")},
            "top": top,
            "headline": _headline(by_level, len(live), len(unacked))}


def _headline(by_level, total, unacked):
    if by_level.get("crit"):
        return "有 %d 项严重问题需要优先处理" % by_level["crit"]
    if unacked:
        return "有 %d 条活动告警尚未确认" % unacked
    if total:
        return "有 %d 项待处理发现" % total
    return "当前没有需要处理的发现"
