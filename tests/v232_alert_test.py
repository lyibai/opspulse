# -*- coding: utf-8 -*-
"""2.32 alert acknowledgement and escalation tests; isolated database, no network delivery."""
import json
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v232alert_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "32" * 32})

# Start with the pre-2.32 alert tables to exercise the real migration.
raw = sqlite3.connect(DB)
raw.execute("""CREATE TABLE alert_state (
    server_id TEXT NOT NULL, key TEXT NOT NULL, level TEXT NOT NULL, message TEXT,
    since INTEGER NOT NULL, last_notified INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (server_id, key))""")
raw.execute("""CREATE TABLE alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, server_id TEXT NOT NULL, key TEXT NOT NULL,
    level TEXT NOT NULL, kind TEXT NOT NULL, message TEXT, silenced INTEGER NOT NULL DEFAULT 0)""")
raw.close()

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import alerts  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


mdb.init_db()
conn = mdb.connect()
cols = {r[1] for r in conn.execute("PRAGMA table_info(alert_state)")}
ecols = {r[1] for r in conn.execute("PRAGMA table_info(alert_events)")}
check("旧库自动补齐确认与升级字段", {"ack_at", "ack_by", "ack_note", "escalated_at"} <= cols and
      {"actor", "detail"} <= ecols, (cols, ecols))
now = int(time.time())
conn.execute("DELETE FROM servers")
conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,enabled,sort,notify,watch,created_at,updated_at) "
             "VALUES('srv','测试服务器','local','',22,'root',1,1,1,'{}',?,?)", (now, now))
conn.execute("INSERT INTO oncall(name,role,contact,start,end) VALUES('值班甲','一线','值班 <duty@example.com> 10086',0,0)")
conn.commit()
conn.close()


def snapshot(ts, cpu):
    conn = mdb.connect()
    conn.execute("INSERT INTO snapshots(ts,server_id,ok,data,error) VALUES(?,?,?,?, '')",
                 (ts, "srv", 1, json.dumps({"cpu_pct": cpu, "mem_pct": 10, "disk_pct": 10, "load1": 0, "cpus": 2})))
    conn.commit()
    conn.close()


def settings(**esc):
    conn = mdb.connect()
    data = {"enabled": True, "levels": ["crit", "warn"], "repeat_minutes": 60, "recovery": True,
            "email": {"enabled": True, "host": "smtp.invalid", "to": ["normal@example.com"], "sender": "monitor@example.com"},
            "webhook": {"enabled": False},
            "escalation": dict({"enabled": True, "after_minutes": 5, "levels": ["crit"],
                                "to": ["escalate@example.com"], "include_oncall": True}, **esc)}
    cfg = alerts.clean_notify(alerts.DEFAULT_NOTIFY, data)
    mdb.set_meta(conn, "notify_settings", json.dumps(cfg))
    conn.commit()
    conn.close()


SENT = []
ORIGINAL_SEND = alerts.send


def capture(ncfg, title, lines, stamp, only=None):
    SENT.append({"cfg": ncfg, "title": title, "lines": lines})
    return []


alerts.send = capture
try:
    settings()
    snapshot(now - 120, 98)                     # 2.50: CPU 默认连续 2 次超限才告警
    check("第一次超限只观察不通知", not alerts.run_notifications(now - 110) and not SENT, SENT)
    snapshot(now, 98)
    events = alerts.run_notifications(now)
    check("首次严重告警正常通知", [(e[0], e[2]["key"]) for e in events] == [("fire", "cpu")], events)
    check("首次告警未确认未升级", len(SENT) == 1 and SENT[0]["cfg"]["email"]["to"] == ["normal@example.com"], SENT)

    events = alerts.run_notifications(now + 6 * 60)
    check("超时未确认触发一次升级", [(e[0], e[2]["key"]) for e in events] == [("escalate", "cpu")], events)
    check("升级追加指定与当前值班邮箱并去重", len(SENT) == 2 and
          SENT[-1]["cfg"]["email"]["to"] == ["escalate@example.com", "duty@example.com"] and
          "告警升级" in SENT[-1]["title"], SENT[-1] if SENT else None)
    check("普通通知接收人不混入升级地址", SENT[0]["cfg"]["email"]["to"] == ["normal@example.com"])
    check("已升级后不反复升级", not alerts.run_notifications(now + 7 * 60))

    conn = mdb.connect()
    st = alerts.acknowledge(conn, "srv", "cpu", "operator", "已接手处理", now + 8 * 60)
    check("确认记录处理人、时间与备注", st["ack_by"] == "operator" and st["ack_at"] == now + 8 * 60 and
          st["ack_note"] == "已接手处理", st)
    try:
        alerts.acknowledge(conn, "srv", "cpu", "other", "重复", now + 9 * 60)
        check("同一告警不能重复确认", False)
    except mdb.ValidationError:
        check("同一告警不能重复确认", True)
    row = conn.execute("SELECT actor,detail FROM alert_events WHERE kind='ack'").fetchone()
    check("确认写入独立历史事件", row["actor"] == "operator" and row["detail"] == "已接手处理", dict(row))
    conn.close()
    check("确认后到期重复提醒被抑制", not alerts.run_notifications(now + 70 * 60))

    snapshot(now + 71 * 60, 90)
    events = alerts.run_notifications(now + 71 * 60)
    conn = mdb.connect()
    st = conn.execute("SELECT * FROM alert_state WHERE server_id='srv' AND key='cpu'").fetchone()
    conn.close()
    check("级别变化清除旧确认并重新通知", any(e[0] == "change" for e in events) and not st["ack_at"] and
          not st["ack_by"] and not st["escalated_at"], (events, dict(st)))

    conn = mdb.connect()
    alerts.acknowledge(conn, "srv", "cpu", "operator", "警告已确认", now + 72 * 60)
    conn.close()
    snapshot(now + 73 * 60, 99)
    events = alerts.run_notifications(now + 73 * 60)
    conn = mdb.connect()
    st = conn.execute("SELECT * FROM alert_state WHERE server_id='srv' AND key='cpu'").fetchone()
    conn.close()
    check("警告升严重需重新确认且当轮不重复升级", any(e[0] == "change" for e in events) and
          not any(e[0] == "escalate" for e in events) and not st["ack_at"], (events, dict(st)))
    events = alerts.run_notifications(now + 74 * 60)
    check("严重级别后续仍可按策略升级", any(e[0] == "escalate" for e in events), events)
    conn = mdb.connect()
    esc_event = conn.execute("SELECT actor,detail FROM alert_events WHERE kind='escalate' ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    check("升级动作写入告警历史", esc_event and esc_event["actor"] == "system" and esc_event["detail"] == "超时未确认",
          dict(esc_event) if esc_event else None)

    conn = mdb.connect()
    alerts.acknowledge(conn, "srv", "cpu", "operator", "最终确认", now + 75 * 60)
    conn.close()
    snapshot(now + 76 * 60, 10)
    events = alerts.run_notifications(now + 76 * 60)
    conn = mdb.connect()
    remaining = conn.execute("SELECT COUNT(*) FROM alert_state WHERE server_id='srv' AND key='cpu'").fetchone()[0]
    kinds = [r[0] for r in conn.execute("SELECT kind FROM alert_events WHERE server_id='srv' AND key='cpu' ORDER BY id")]
    conn.close()
    check("恢复清除活动状态且保留确认与恢复历史", remaining == 0 and "ack" in kinds and kinds[-1] == "resolve" and
          any(e[0] == "resolve" for e in events), (remaining, kinds, events))

    for data, label in (({"escalation": {"after_minutes": 1}}, "升级等待时间下限"),
                        ({"escalation": {"levels": []}}, "升级级别不能为空"),
                        ({"escalation": {"to": ["bad"]}}, "升级邮箱校验")):
        try:
            base = alerts.clean_notify(alerts.DEFAULT_NOTIFY, {
                "email": {"enabled": True, "host": "smtp.invalid", "sender": "monitor@example.com", "to": ["ok@example.com"]},
                "escalation": {"enabled": True, "to": ["ok@example.com"]}})
            alerts.clean_notify(base, data)
            check(label, False)
        except mdb.ValidationError:
            check(label, True)
    check("默认配置不启用升级，保持升级前行为", alerts.DEFAULT_NOTIFY["escalation"]["enabled"] is False)
finally:
    alerts.send = ORIGINAL_SEND

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
