#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
2.50 自动智能运维：由 Web 服务每分钟的后台任务调用 tick()。

- AI 自动巡检（运行与智能 → aiops_auto）：按设定间隔执行一轮智能运维扫描（与页面“立即扫描”相同）；
  新出现的严重发现可发通知；可选把新发现交给 AI 分析（只读工具）。
- 告警自动调查（ai_investigate）：新触发且级别匹配的告警交给 AI 用只读工具查看现场，结论写回调查记录，
  并作为一条通知发出；每天有上限。
- 通知合并（notify_group）：到期的合并通知由这里补发，采集器停止时也不会一直压着。

多副本部署时用 meta 里的时间戳做“比较后写入”，同一轮只有一个进程执行。
AI 对话以保存设置的管理员（tuning.run_as）名义运行；该账号停用或不再是管理员时不启动，记录原因。

Python 3.6+，仅标准库。
"""
import json
import time

import monitor_db as mdb
import tuning

INVESTIGATE_BATCH = 3            # 每分钟最多新开的调查数
INVESTIGATE_TIMEOUT = 30 * 60    # 调查超过 30 分钟仍未结束记为超时
SUMMARY_MAX = 1500


def _claim(conn, key, now, every):
    """True when this process may run the job now (at most once per `every` seconds across processes)."""
    raw = mdb.get_meta(conn, key)
    try:
        last = int(raw or 0)
    except ValueError:
        last = 0
    if last and now - last < every - 5:
        return False
    if raw is None:
        conn.execute("INSERT OR IGNORE INTO meta(k, v) VALUES(?, ?)", (key, "0"))
        raw = mdb.get_meta(conn, key)
    cur = conn.execute("UPDATE meta SET v=? WHERE k=? AND v=?", (str(now), key, raw))
    conn.commit()
    return cur.rowcount == 1


def run_as(conn, cfg):
    """The administrator the automatic AI chats run as, or (None, reason)."""
    name = str(cfg.get("run_as") or "")
    if not name:
        return None, "尚未指定以哪个管理员身份运行（请管理员在“运行与智能”重新保存一次）"
    row = conn.execute("SELECT username, role, enabled FROM users WHERE username=?", (name,)).fetchone()
    if not row or not row["enabled"] or row["role"] != "admin":
        return None, "运行账号 %s 已停用或不再是管理员" % name
    return {"username": row["username"], "role": "admin"}, ""


def _audit(user):
    name = (user or {}).get("username") or ""
    return lambda action, target="", detail="": mdb.audit(name, "", action, target, detail)


def _ai_ready(conn):
    import ai
    cfg = ai.load_settings(conn)
    return ai.available_for(cfg, "admin")


def _send(conn, title, lines):
    import alerts
    _, ncfg = alerts.load_settings(conn)
    if not ncfg.get("enabled"):
        return []
    stamp = time.strftime("%d/%m/%Y %H:%M", time.localtime())
    try:
        return alerts.send(ncfg, title, lines, stamp)
    except Exception as e:                                   # noqa: BLE001 - notification problems must not stop the job
        print("autoai notify:", type(e).__name__, e, flush=True)
        return []


# ------------------------------------------------------------------ AI 自动巡检
def aiops_tick(conn, cfg, now):
    import aiops
    auto = cfg.get("aiops_auto") or {}
    if not auto.get("enabled"):
        return None
    if not _claim(conn, "aiops_auto_last", now, int(auto.get("minutes") or 15) * 60):
        return None
    aiops.ensure_schema(conn)
    before = {r["id"] for r in conn.execute("SELECT id FROM aiops_findings WHERE status IN ('open','acked')")}
    items = aiops.scan(conn, now)
    live = [f for f in items if f["status"] in ("open", "acked")]
    new = [f for f in live if f["id"] not in before]
    out = {"findings": len(items), "live": len(live), "new": len(new), "notified": 0, "ai_chat": ""}
    crit = [f for f in new if f.get("level") == "crit"]
    if auto.get("notify") and crit:
        lines = ["%s｜%s" % (f.get("target_name") or f.get("target") or "-", f.get("title")) for f in crit[:20]]
        _send(conn, "【智能运维】自动巡检发现 %d 项严重问题" % len(crit), lines)
        out["notified"] = len(crit)
    if auto.get("ai_handle") and new:
        picks = [f for f in new if not int(f.get("ai_at") or 0)][:8]
        user, why = run_as(conn, cfg)
        if picks and user and _ai_ready(conn):
            import ai
            try:
                text = aiops.handle_prompt(picks, "zh") + "\n（自动巡检触发，只能使用只读工具：只核实与分析，给出建议，不做修改。）"
                cid = ai.start(user["username"], "admin", "", "zh", "", text, "aiops", _audit(user), readonly=True)
                aiops.mark_ai(conn, [f["id"] for f in picks], cid, now)
                out["ai_chat"] = cid
            except mdb.ValidationError as e:
                out["ai_error"] = str(e)
        elif picks and not user:
            out["ai_error"] = why
    mdb.audit("", "", "aiops_auto_scan", "", out)
    return out


# ------------------------------------------------------------------ 告警自动调查
def investigate_prompt(server_name, ev):
    return ("监控平台刚刚触发了一条告警，请用只读工具查看现场并给出结论。\n"
            "告警：%s｜%s｜%s（触发时间 %s）\n"
            "要求：1) 先核实告警是否仍然存在、当前数值；2) 查看相关的进程、服务、日志或磁盘目录，找出最可能的原因；"
            "3) 给出处理建议（只建议，不执行任何修改）。\n"
            "如果是数据库的锁等待、被阻塞会话、死锁或长事务告警，先调用 db_locks 查看谁阻塞了谁和对应语句（server_id 为该对象 ID：%s），"
            "结束会话只作为建议，写明要结束的会话号。\n"
            "回复格式：第一行一句话结论；然后“依据”最多 3 条；“建议”最多 3 条。保持简短。"
            % (server_name, ev["level"], ev["message"], time.strftime("%d/%m/%Y %H:%M", time.localtime(ev["ts"])),
               ev.get("server_id", "")))


def _day_count(conn, now):
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    raw = mdb.get_meta(conn, "ai_investigate_day") or ""
    d, _, n = raw.partition(":")
    try:
        return day, (int(n) if d == day else 0)
    except ValueError:
        return day, 0


def investigate_tick(conn, cfg, now):
    inv = cfg.get("ai_investigate") or {}
    out = {"started": 0, "finished": 0, "skipped": ""}
    out["finished"] = collect_results(conn, now)
    if not inv.get("enabled"):
        mdb.set_meta(conn, "ai_investigate_seen", str(now))       # turning it on later does not replay old alerts
        conn.commit()
        return out
    seen_raw = mdb.get_meta(conn, "ai_investigate_seen")
    if seen_raw is None:
        mdb.set_meta(conn, "ai_investigate_seen", str(now))
        conn.commit()
        return out
    seen = int(seen_raw or 0)
    levels = [lv for lv in (inv.get("levels") or ["crit"]) if lv in ("crit", "warn")] or ["crit"]
    rows = [dict(r) for r in conn.execute(
        "SELECT id, ts, server_id, key, level, message, tenant_id FROM alert_events WHERE kind='fire' AND silenced=0 "
        "AND ts>? AND ts<=? AND level IN (%s) ORDER BY ts, id" % ",".join("?" * len(levels)), [seen, now] + levels)]
    rows = [r for r in rows if not str(r["server_id"]).startswith(("cloud:", "trace:"))]
    if not rows:
        return out
    if not _claim(conn, "ai_investigate_lock", now, 50):
        return out
    user, why = run_as(conn, cfg)
    if not user or not _ai_ready(conn):
        out["skipped"] = why or "AI 助手未开启或未配置模型"
        mdb.set_meta(conn, "ai_investigate_seen", str(rows[-1]["ts"]))
        conn.commit()
        mdb.audit("", "", "ai_investigate_skip", "", {"alerts": len(rows), "reason": out["skipped"]})
        return out
    day, used = _day_count(conn, now)
    limit = int(inv.get("daily_limit") or 20)
    import ai
    names = {s["id"]: s["name"] for s in mdb.list_servers(conn)}
    last_ts = seen
    for ev in rows:
        if out["started"] >= INVESTIGATE_BATCH:
            break
        last_ts = ev["ts"]
        busy = conn.execute("SELECT 1 FROM ai_investigations WHERE server_id=? AND key=? AND (status='running' OR ts>?)",
                            (ev["server_id"], ev["key"], now - 3600)).fetchone()
        if busy:                                              # the same alert was investigated within the hour
            continue
        if used >= limit:
            out["skipped"] = "已达到每天自动调查上限 %d 次" % limit
            last_ts = rows[-1]["ts"]
            break
        name = names.get(ev["server_id"]) or ev["server_id"]
        try:
            cid = ai.start(user["username"], "admin", "", "zh", "", investigate_prompt(name, ev), "", _audit(user),
                           readonly=True)
        except mdb.ValidationError as e:                      # AI busy: retry this alert next minute
            out["skipped"] = str(e)
            last_ts = ev["ts"] - 1
            break
        conn.execute("INSERT INTO ai_investigations(ts, server_id, key, level, message, chat_id, owner, status, tenant_id) "
                     "VALUES(?,?,?,?,?,?,?,'running',?)", (now, ev["server_id"], ev["key"], ev["level"], ev["message"],
                                                           cid, user["username"], int(ev.get("tenant_id") or 0)))
        used += 1
        out["started"] += 1
    mdb.set_meta(conn, "ai_investigate_seen", str(last_ts))
    mdb.set_meta(conn, "ai_investigate_day", "%s:%d" % (day, used))
    conn.commit()
    return out


def collect_results(conn, now):
    """Finished investigations: store the conclusion and send it as a notification."""
    import ai
    done = 0
    names = None
    for r in [dict(x) for x in conn.execute("SELECT * FROM ai_investigations WHERE status='running' ORDER BY id LIMIT 20")]:
        chat = ai._load(conn, r["chat_id"])
        st = (chat or {}).get("status")
        if chat and st in ("running", "waiting") and now - r["ts"] < INVESTIGATE_TIMEOUT:
            continue
        if not chat:
            status, summary = "failed", "调查对话已被删除"
        elif st == "idle":
            status, summary = "done", ai.last_answer(chat)[:SUMMARY_MAX] or "AI 没有给出结论"
        elif st == "error":
            status, summary = "failed", "调查失败：%s" % (chat.get("error") or "未知错误")[:300]
        else:
            status, summary = "failed", "调查超过 %d 分钟未结束" % (INVESTIGATE_TIMEOUT // 60)
        cur = conn.execute("UPDATE ai_investigations SET status=?, summary=?, done_at=? WHERE id=? AND status='running'",
                           (status, summary, now, r["id"]))
        conn.commit()
        if cur.rowcount != 1:
            continue
        done += 1
        if status == "done":
            if names is None:
                names = {s["id"]: s["name"] for s in mdb.list_servers(conn)}
            name = names.get(r["server_id"]) or r["server_id"]
            _send(conn, "【AI 调查】%s｜%s" % (name, r["message"][:60]),
                  ["告警：%s｜%s" % (name, r["message"])] + summary.splitlines()[:20])
    return done


def list_investigations(conn, keep=None, limit=50):
    out = []
    names = {s["id"]: s["name"] for s in mdb.list_servers(conn)}
    for r in conn.execute("SELECT * FROM ai_investigations ORDER BY id DESC LIMIT ?", (int(limit) * 3,)):
        d = dict(r)
        if keep is not None and not keep(d["server_id"]):
            continue
        d["server_name"] = names.get(d["server_id"]) or d["server_id"]
        out.append(d)
        if len(out) >= limit:
            break
    return out


def tick(now=None):
    """Called every minute by the web process. Never raises."""
    now = int(now or time.time())
    res = {}
    conn = mdb.connect()
    try:
        cfg = tuning.load(conn)
        for name, fn in (("aiops", aiops_tick), ("investigate", investigate_tick)):
            try:
                res[name] = fn(conn, cfg, now)
            except Exception as e:                            # noqa: BLE001
                print("autoai %s:" % name, type(e).__name__, e, flush=True)
                res[name] = {"error": type(e).__name__}
    finally:
        conn.close()
    try:
        import alerts
        res["notify_queue"] = len(alerts.flush_notify_queue(now))
    except Exception as e:                                    # noqa: BLE001
        print("autoai notify queue:", type(e).__name__, e, flush=True)
    return res
