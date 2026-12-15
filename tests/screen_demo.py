#!/usr/bin/env python3
"""Demo data for the 1.4.0 big screens (sandbox only): 13 servers / devices in 4 groups with 24 h of trend data,
websites with checks, alerts, tickets with timelines and on-call shifts.

  python3 tests/screen_demo.py /tmp/demo.db
"""
import json
import math
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def build(db):
    os.environ["MONITOR_DB"] = db
    import monitor_db as mdb
    mdb.DB_PATH = db
    if os.path.exists(db):
        os.remove(db)
    mdb.init_db()
    import tickets
    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    now = int(time.time())
    random.seed(18)
    groups = [(1, "北京机房"), (2, "新加坡节点"), (3, "布里斯班总部"), (4, "网络与安全设备")]
    for gid, name in groups:
        conn.execute("INSERT INTO groups(id,name,parent_id,sort,created_at,updated_at) VALUES(?,?,NULL,?,?,?)", (gid, name, gid * 10, now, now))
    # id, name, conn_type, group, base cpu, base mem, disk, watch services
    S = [("erp-app-01", "ERP 应用服务器", "ssh", 1, 46, 68, 61, ["nginx.service", "erp-api.service"]),
         ("erp-db-01", "ERP 数据库", "ssh", 1, 71, 83, 77, ["mysqld.service"]),
         ("mes-app-01", "MES 应用服务器", "ssh", 1, 38, 57, 52, ["mes-core.service", "redis.service"]),
         ("bpm-app", "BPM 流程平台", "ssh", 1, 29, 49, 44, ["bpm.service"]),
         ("web-portal", "门户网站", "ssh", 2, 22, 41, 35, ["nginx.service"]),
         ("sg-vpn", "新加坡 VPN 网关", "ssh", 2, 18, 33, 28, ["ocserv.service"]),
         ("mail-gw", "邮件网关", "ssh", 2, 15, 37, 46, ["postfix.service"]),
         ("file-srv", "文件服务器", "windows", 3, 12, 52, 88, ["LanmanServer"]),
         ("ad-dc01", "域控制器", "windows", 3, 9, 44, 39, ["NTDS", "DNS"]),
         ("print-srv", "打印服务器", "windows", 3, 6, 28, 31, []),
         ("sw-core-1", "核心交换机", "snmp", 4, 21, 46, None, []),
         ("fw-edge", "边界防火墙", "snmp", 4, 34, 58, None, []),
         ("ups-01", "机房 UPS", "device", 4, None, None, None, [])]
    for i, (sid, name, ct, gid, cpu, mem, disk, svcs) in enumerate(S):
        watch = json.dumps({"services": svcs, "containers": []})
        conn.execute("INSERT OR REPLACE INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,watch,group_id) "
                     "VALUES(?,?,?,?,22,'root','',1,?,'',?,?,?,?)", (sid, name, ct, "10.0.%d.%d" % (gid, i + 10), (i + 1) * 10, now, now, watch, gid))
    conn.execute("DELETE FROM servers WHERE id='local'")
    rows = []
    start = now - 86400
    for i, (sid, name, ct, gid, cpu, mem, disk, svcs) in enumerate(S):
        t = start
        while t <= now:
            h = ((t - start) / 3600.0)
            wave = math.sin((h + i) / 24 * 2 * math.pi) * 12 + math.sin(h * 1.7 + i) * 4
            c = None if cpu is None else max(1, min(99, cpu + wave + random.uniform(-3, 3) + (25 if sid == "erp-db-01" and h > 23.4 else 0)))
            m = None if mem is None else max(1, min(99, mem + wave * .4 + random.uniform(-1.5, 1.5)))
            rx = (2.5e6 if gid != 4 else 18e6) * (1.4 + math.sin(h / 24 * 2 * math.pi - 1)) * random.uniform(.85, 1.15)
            tx = rx * random.uniform(.45, .75)
            d = {"cpu_pct": round(c, 1) if c is not None else None, "mem_pct": round(m, 1) if m is not None else None,
                 "net_rx_rate": round(rx), "net_tx_rate": round(tx), "load1": round((c or 10) / 40, 2), "cpus": 4}
            if disk is not None:
                d["disk_pct"] = "%d%%" % disk
            d = {k: v for k, v in d.items() if v is not None}
            last = t > now - 300
            ok = not (sid == "print-srv" and t > now - 1800)
            if last and ok:
                full = dict(d)
                if disk is not None:
                    full["disks"] = [{"mount": "/" if ct == "ssh" else "C:", "pct": "%d%%" % disk, "size": "200G", "used": "%dG" % (2 * disk)}]
                    if sid in ("erp-db-01", "file-srv"):
                        full["disks"].append({"mount": "/data" if ct == "ssh" else "D:", "pct": "%d%%" % min(97, disk + 6),
                                              "size": "2.0T", "used": "%.1fT" % (2 * min(97, disk + 6) / 100)})
                full["watch"] = [{"kind": "svc", "name": s, "state": "failed" if s == "erp-api.service" else "active"} for s in svcs]
                if ct == "device":
                    full["kind"] = "device"
                rows.append((t, sid, 1, json.dumps(full), None, mdb.trend_metrics(full)))
            elif ok:
                rows.append((t, sid, 1, None, None, mdb.trend_metrics(d)))
            else:
                rows.append((t, sid, 0, None, "Timeout", None))
            t += 300
    conn.executemany("INSERT INTO snapshots(ts,server_id,ok,data,error,m) VALUES(?,?,?,?,?,?)", rows)
    for sid, key, lv, msg, ago in (("erp-db-01", "cpu", "crit", "CPU 使用率 96.2%（阈值 95%）", 900),
                                   ("erp-app-01", "svc:erp-api.service", "crit", "服务 erp-api 未运行（状态：failed）", 1500),
                                   ("file-srv", "disk:D:", "crit", "磁盘 D: 使用率 94%（阈值 90%）", 7200),
                                   ("print-srv", "offline", "crit", "采集失败：Timeout", 1700)):
        conn.execute("INSERT OR REPLACE INTO alert_state(server_id,key,level,message,since,last_notified) VALUES(?,?,?,?,?,?)",
                     (sid, key, lv, msg, now - ago, now - ago))
    for i in range(46):
        sid = random.choice([s[0] for s in S])
        ts = now - random.randint(0, 86000)
        lv = "crit" if random.random() < .3 else "warn"
        conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     (ts, sid, "cpu", lv, "fire", "CPU 使用率超过阈值"))
        conn.execute("INSERT INTO alert_events(ts,server_id,key,level,kind,message,silenced) VALUES(?,?,?,?,?,?,0)",
                     (ts + random.randint(120, 1800), sid, "cpu", lv, "resolve", "CPU 使用率超过阈值"))
    sites = [("门户网站", "https://www.example.com", 182, 99.98), ("BPM 流程平台", "https://bpm.example.com", 264, 99.91),
             ("邮件 Webmail", "https://mail.example.com", 431, 99.6), ("供应商门户", "https://supplier.example.com", 0, 97.2)]
    for i, (name, url, ms, up) in enumerate(sites):
        conn.execute("INSERT INTO sites(id,name,url,enabled,notify,cert_warn,cert_crit,keyword,sort,created_at,updated_at,group_id) "
                     "VALUES(?,?,?,1,1,21,7,'',?,?,?,2)", (i + 1, name, url, (i + 1) * 10, now, now))
        t = now - 86400
        while t <= now:
            down = ms == 0 and t > now - 2400
            conn.execute("INSERT INTO site_checks(ts,site_id,ok,status,ms,cert_expiry,error) VALUES(?,?,?,?,?,?,?)",
                         (t, i + 1, 0 if down or random.random() > up / 100 else 1, 0 if down else 200,
                          None if down else int((ms or 300) * random.uniform(.8, 1.3)), now + (12 + i * 40) * 86400, "Timeout" if down else None))
            t += 600
    conn.commit()
    ppl = [("张伟", "SRE", "0412 000 101", "admin"), ("李娜", "中间件", "0412 000 102", ""), ("王强", "应用支持", "0412 000 103", ""),
           ("陈静", "系统", "0412 000 104", ""), ("赵磊", "DBA", "0412 000 105", "")]
    for name, role, phone, user in ppl:
        tickets.save_shift(conn, None, {"name": name, "role": role, "contact": phone, "username": user, "start": now - 3600 * 6,
                                        "end": now + 3600 * 6})
    tickets.save_shift(conn, None, {"name": "孙悦", "role": "SRE", "contact": "0412 000 106", "start": now + 3600 * 6, "end": now + 3600 * 18})
    T = [("ERP 数据库 CPU 持续超过 95%，订单查询变慢", "P1", "processing", "张伟", "erp-db-01", 900),
         ("ERP 接口服务 erp-api 停止，单据同步失败", "P1", "new", "", "erp-app-01", 1500),
         ("文件服务器 D 盘空间不足 6%", "P2", "processing", "陈静", "file-srv", 7200),
         ("打印服务器离线，二楼打印机无法打印", "P2", "new", "", "print-srv", 1700),
         ("供应商门户访问超时", "P2", "processing", "王强", "site:4", 2400),
         ("新员工笔记本开通 VPN 权限", "P3", "pending", "李娜", "", 20000),
         ("MES 报表导出缓慢", "P3", "new", "", "mes-app-01", 40000),
         ("邮件网关证书 30 天后到期，安排续期", "P4", "new", "赵磊", "mail-gw", 60000)]
    for title, pri, st, who, tgt, ago in T:
        r = tickets.create(conn, {"title": title, "priority": pri, "target": tgt, "assignee": who,
                                  "descr": "演示数据"}, "admin", source="alert" if tgt and ago < 8000 else "manual", push=False)
        conn.execute("UPDATE tickets SET created_at=?, updated_at=?, respond_due=?, resolve_due=? WHERE id=?",
                     (now - ago, now - ago + 60, now - ago + 900, now - ago + {"P1": 4, "P2": 8, "P3": 24, "P4": 72}[pri] * 3600, r["id"]))
        conn.execute("UPDATE ticket_events SET ts=? WHERE ticket_id=?", (now - ago, r["id"]))
        if st != "new":
            tickets.update(conn, r["id"], {"status": st}, who or "admin", push=False)
    first = tickets.get(conn, 1)
    steps = [("assign", "处理人：未分配 → 张伟", 780), ("comment", "确认慢查询来自月结报表任务，已暂停报表调度", 600),
             ("comment", "数据库连接池扩容 200 → 400，CPU 回落到 82%", 360), ("comment", "持续观察 30 分钟，准备输出根因报告", 120)]
    for kind, text, ago in steps:
        conn.execute("INSERT INTO ticket_events(ticket_id,ts,username,kind,text) VALUES(?,?,?,?,?)", (first["id"], now - ago, "张伟", kind, text))
    for i in range(14):
        r = tickets.create(conn, {"title": "历史工单 %d" % (i + 1), "priority": random.choice(["P2", "P3", "P3", "P4"])}, "admin", push=False)
        c = now - random.randint(2, 25) * 86400
        res = c + random.randint(20, 900) * 60
        conn.execute("UPDATE tickets SET created_at=?, updated_at=?, status='closed', resolved_at=?, closed_at=?, resolve_due=? WHERE id=?",
                     (c, res, res, res, c + 8 * 3600, r["id"]))
        conn.execute("UPDATE ticket_events SET ts=? WHERE ticket_id=?", (c, r["id"]))
    seed_clouds(conn, now)
    conn.commit()
    conn.close()


CLOUD_ACCOUNTS = [("阿里云 · 生产（华东）", "aliyun", 3600), ("腾讯云 · 华南业务", "tencent", 2800), ("AWS · Global", "aws", 1500),
                  ("Azure · 业务虚拟机", "azure", 900), ("百度智能云 · AI 推理", "baidu", 1000)]


def seed_clouds(conn, now):
    """1.6.3: simulated cloud accounts (cred_ref demo:, no network) with 24 h of metrics and 6 months of bills."""
    import json as _json
    import cloudmon
    import clouds
    DAY = 86400
    cloudmon.ensure_schema(conn)
    for name, prov, budget in CLOUD_ACCOUNTS:
        aid = conn.execute("INSERT INTO cloud_accounts(name,provider,cred_ref,interval,budget,created_at,created_by,updated_at) "
                           "VALUES(?,?,'demo:',300,?,?,'admin',?)", (name, prov, budget, now - 60 * DAY, now - 60 * DAY)).lastrowid
        ad = clouds.make(cloudmon.get_account(conn, aid))
        for r in ad.list_resources():
            cloudmon._upsert_res(conn, aid, r["id"], r, ad.get_metrics(r) or {}, now)
            if r["status"] == "running":
                for t in range(now - DAY, now, 1800):
                    mm = ad.get_metrics(r, at=t)
                    conn.execute("INSERT INTO cloud_metrics(account_id,res_id,ts,cpu,mem,net_in,net_out) VALUES(?,?,?,?,?,?,?)",
                                 (aid, r["id"], t, mm["cpu"], mm["mem"], mm["net_in"], mm["net_out"]))
        for back in range(6):
            p = cloudmon._month(now, back)
            b = ad.list_billing(p)
            if b:
                conn.execute("INSERT INTO cloud_billing(account_id,period,currency,amount,items,updated_at) VALUES(?,?,?,?,?,?)",
                             (aid, p, b["currency"], b["amount"] * (0.5 if back == 0 else 1), _json.dumps(b["items"], ensure_ascii=False), now))
        conn.execute("UPDATE cloud_accounts SET last_run=?, last_ok=?, billing_at=? WHERE id=?", (now, now, now, aid))


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "/tmp/demo.db")
    print("ok")
