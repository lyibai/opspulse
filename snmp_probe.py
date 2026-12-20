"""Running the SNMP poller (snmp_poll.py) for a network device and turning its answer into a snapshot (v2.10).

The poller runs on the monitoring server when the device is reachable directly, or on the probe - a monitored
Linux server (ssh / local) in the device's network - by sending the poller source over SSH to its python3
(or python 2.7). Nothing is installed on the probe.
"""
import json
import os
import sys

import monitor_db as mdb

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR_LABEL = {"h3c": "H3C", "huawei": "华为", "cisco": "Cisco", "fortinet": "飞塔 FortiGate", "other": "其他"}
PHYS_TYPES = (6, 62, 69, 117)


def _source(with_db=False):
    with open(os.path.join(HERE, "snmp_poll.py"), encoding="utf-8") as f:
        src = f.read()
    if with_db:                                                 # 1.6.7: database protocols, same standalone rules
        with open(os.path.join(HERE, "db_poll.py"), encoding="utf-8") as f:
            src += "\n" + f.read().replace("from __future__", "# from __future__")
    with open(os.path.join(HERE, "snmpv3.py"), encoding="utf-8") as f:   # 2.37.0: USM，探针上不需要装任何文件
        src += "\n" + f.read()
    return src


def _snmp_params(sn):
    """v2c 团体字或 v3 用户 / 认证 / 加密参数（2.37.0）。凭据随源码走 stdin，从不进命令行。"""
    return {"version": sn.get("version") or "2c", "community": sn.get("community", ""),
            "v3_user": sn.get("v3_user") or "", "auth_proto": sn.get("auth_proto") or "",
            "auth_key": sn.get("auth_key") or "", "priv_proto": sn.get("priv_proto") or "",
            "priv_key": sn.get("priv_key") or ""}


def poll_server(server, quick=False):
    """Returns (ok, poll_result_dict, error_message)."""
    sn = mdb.snmp_of(server)
    params = dict(_snmp_params(sn), host=server["host"], port=server["port"],
                  vendor=sn.get("vendor", ""), timeout=2, retries=1 if quick else 2)
    return run_poller(server, params, quick)


def _ticks_s(t):
    try:
        return int(t) // 100
    except (TypeError, ValueError):
        return None


def run_poller(server, params, quick=False):
    """Run snmp_poll.py with params here or on the server's probe. Returns (ok, result, error)."""
    sn = mdb.snmp_of(server)
    script = _source(bool(params.get("db_items"))) + "\nmain(json.loads(%r))\n" % json.dumps(params)
    probe_id = sn.get("probe") or ""
    probe = None
    if probe_id:
        conn = mdb.connect()
        try:
            probe = mdb.get_server(conn, probe_id)
        finally:
            conn.close()
        if not probe or not probe["enabled"] or probe["conn_type"] not in ("ssh", "local"):
            return False, {}, "探针服务器 %s 不存在、已停用或不是 Linux" % probe_id
    timeout = 45 if quick else 150
    # 1.6.7: the script (with community / passwords) goes through stdin, never through any command line
    if probe is None or probe["conn_type"] == "local":
        rc, out, err = mdb.run([sys.executable, "-"], timeout=timeout, input=script.encode("utf-8"))
    else:
        remote = ('P=$(command -v python3 || command -v python); '
                  'if [ -z "$P" ]; then cat >/dev/null; echo "@@SNMP@@{\\"ok\\": false, \\"error\\": \\"NOPY\\"}"; exit 0; fi; '
                  'exec "$P" -')
        rc, out, err = mdb.run(mdb.ssh_cmd(probe, remote), timeout=timeout, input=script.encode("utf-8"))
    if "@@SNMP@@" not in out:
        msg = mdb.explain_ssh_error(err) if probe and probe["conn_type"] != "local" and err.strip() else (err or out).strip()[-300:]
        return False, {}, ("探针 %s：" % probe["name"] if probe else "") + (msg or "无输出")
    try:
        d = json.loads(out.split("@@SNMP@@", 1)[1].splitlines()[0])
    except (ValueError, IndexError):
        return False, {}, "SNMP 结果无法解析"
    if not d.get("ok"):
        e = d.get("error") or "未知错误"
        if e == "NOPY":
            e = "探针 %s 上没有 python3 / python" % probe["name"]
        return False, d, (("经探针 %s：" % probe["name"]) if probe else "") + e
    return True, d, ""


def pretty_ticks(t):
    if not isinstance(t, int):
        return ""
    s = t // 100
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    parts = []
    if d:
        parts.append("%d day%s" % (d, "s" if d != 1 else ""))
    if h:
        parts.append("%d hour%s" % (h, "s" if h != 1 else ""))
    if m or not parts:
        parts.append("%d minute%s" % (m, "s" if m != 1 else ""))
    return "up " + ", ".join(parts)


def to_snapshot(server, d):
    """Poll result → snapshot data (same field names as Linux where they mean the same thing)."""
    ifs = d.get("ifs") or []
    rx = tx = 0
    have = False
    for x in ifs:
        if x.get("type") in PHYS_TYPES and isinstance(x.get("in_oct"), int) and isinstance(x.get("out_oct"), int):
            rx += x["in_oct"]
            tx += x["out_oct"]
            have = True
    data = {"kind": "net", "vendor": d.get("vendor") or "other", "hostname": d.get("sys_name") or "",
            "os": (d.get("sys_descr") or "").splitlines()[0][:120] if d.get("sys_descr") else "",
            "sys_descr": d.get("sys_descr") or "", "sys_oid": d.get("sys_oid") or "", "location": d.get("location") or "",
            "contact": d.get("contact") or "", "uptime": pretty_ticks(d.get("uptime_ticks")), "rtt_ms": d.get("rtt_ms"),
            "uptime_s": _ticks_s(d.get("uptime_ticks")),
            "ifs": ifs, "if_total": len(ifs),
            "if_up": sum(1 for x in ifs if x.get("oper") == "up"),
            "if_down": sum(1 for x in ifs if x.get("admin") == "up" and x.get("oper") != "up" and x.get("type") in PHYS_TYPES)}
    if d.get("cpu") is not None:
        data["cpu_pct"] = float(d["cpu"])
    if d.get("mem") is not None:
        data["mem_pct"] = float(d["mem"])
    if have:
        data["net_rx_bytes"], data["net_tx_bytes"] = rx, tx
    if d.get("fgt"):
        data["fgt"] = d["fgt"]
        if d["fgt"].get("disk_pct") is not None:
            data["disks"] = [{"mount": "disk", "pct": "%g%%" % d["fgt"]["disk_pct"], "size": "", "used": ""}]
    w = mdb.watch_of(server)
    by_name = {}
    for x in ifs:
        by_name.setdefault(x.get("name"), x)
    watch = [{"kind": "if", "name": n, "state": (by_name[n]["oper"] if n in by_name else "missing")} for n in w["ifaces"]]
    vpn = {v["name"]: v["state"] for v in (d.get("fgt") or {}).get("vpn", [])}
    watch += [{"kind": "vpn", "name": n, "state": vpn.get(n, "missing")} for n in w["vpns"]]
    data["watch"] = watch
    return data


def collect(server):
    if server["conn_type"] == "device":
        return collect_device(server)
    ok, d, err = poll_server(server)
    if not ok:
        return False, None, err
    return True, to_snapshot(server, d), None


# ------------------------------------------------------------------ generic devices + templates (v2.12)
MAX_ROWS = 64


def _load_template(tid):
    if not tid:
        return None
    conn = mdb.connect()
    try:
        return mdb.get_template(conn, tid)
    finally:
        conn.close()


def http_base(server):
    sn = mdb.snmp_of(server)
    if sn.get("http_base"):
        return sn["http_base"].rstrip("/")
    u = (sn.get("http") or {}).get("url") or ""
    if u:
        parts = u.split("/")
        return "/".join(parts[:3])
    return "http://%s" % server["host"]


def selected_items(tpl, sn):
    """1.6.7: the template items this object monitors (items_on = chosen metrics; empty = all)."""
    on = set(sn.get("items_on") or [])
    return [it for it in (tpl or {}).get("items") or [] if not on or it["key"] in on]


def device_params(server, tpl, quick=False):
    sn = mdb.snmp_of(server)
    gets, walks, http_items, mb_items, cmd_items, db_items = [], [], [], [], [], []
    db = sn.get("db") or {}
    base = http_base(server)
    for it in selected_items(tpl, sn):
        proto = it.get("proto") or "snmp"
        if proto in ("sql", "redis", "memcached", "meta"):
            db_items.append({k: it.get(k) for k in ("key", "query", "parse", "expr")})
            continue
        if proto == "snmp":
            if not sn.get("snmp_on"):
                continue
            for o in (it.get("oid"), it.get("label_oid"), it.get("pct_of")):
                target = walks if it.get("table") else gets
                if o and o not in target:
                    target.append(o)
        elif proto == "http":
            url = it["path"] if it["path"].lower().startswith("http") else base + it["path"]
            for k2 in ("database", "user"):
                url = url.replace("{%s}" % k2, str(db.get(k2) or ""))
            http_items.append({"key": it["key"], "url": url, "parse": it.get("parse"), "expr": it.get("expr"),
                               "verify": it.get("verify", True) and not db,
                               "body": (it.get("body") or "").replace("{database}", str(db.get("database") or "")),
                               "hdr": it.get("hdr") or ""})
        elif proto == "modbus":
            mb_items.append({k: it.get(k) for k in ("key", "fc", "addr", "dtype", "order")})
        elif proto == "command":
            cmd_items.append({k: it.get(k) for k in ("key", "cmd", "parse", "expr", "timeout")})
    mb = dict(sn.get("modbus") or {"port": 502, "unit": 1}, items=mb_items)
    auth = sn.get("auth") or {}
    if db and not auth.get("user") and (db.get("user") or db.get("password")):        # HTTP / command items of a database
        auth = {"user": db.get("user") or "", "password": db.get("password") or ""}
        if db.get("scheme"):
            auth["scheme"] = db["scheme"]
    out = dict(_snmp_params(sn), mode="device", host=server["host"], port=server["port"],
               snmp_on=bool(sn.get("snmp_on")), ping=bool(sn.get("ping")), tcp=sn.get("tcp") or [],
               http=sn.get("http") or None, dns=sn.get("dns") or "", ntp=bool(sn.get("ntp")),
               auth=auth, modbus=mb, http_items=http_items, cmd_items=cmd_items,
               get=gets, walk=walks, timeout=2, retries=1 if quick else 2,
               subst={"port": db.get("port") or "", "database": db.get("database") or "", "user": db.get("user") or ""})
    if db_items:
        out["db_items"] = db_items
        out["db"] = {"proto": db.get("proto"), "host": server["host"], "port": db.get("port"), "user": db.get("user") or "",
                     "password": db.get("password") or "", "database": db.get("database") or "", "tls": bool(db.get("tls")),
                     "timeout": 5 if quick else 8}
    return out


def _idx_key(k):
    return [int(x) if x.isdigit() else 0 for x in str(k).split(".")]


def _numeric(v):
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return v
    try:
        return float(str(v).strip().split()[0])
    except (ValueError, IndexError):
        return None


def _calc(it, raw, div):
    """Raw SNMP value → displayed value for one item / row (counters stay raw; rates are added later)."""
    t = it.get("type")
    if t == "text":
        return {"value": "" if raw is None else str(raw)[:200]}
    if t == "status":
        if raw is None:
            return {"value": None}
        k = ("1" if raw else "0") if isinstance(raw, bool) else str(raw)
        return {"value": k, "text": (it.get("map") or {}).get(k, k)}
    n = _numeric(raw)
    if n is None:
        return {"value": None}
    if t == "counter":
        return {"raw": n, "value": None}
    if it.get("pct_of"):
        d = _numeric(div)
        if n < 0 or not d or d <= 0:
            return {"value": None}
        return {"value": round(n * 100.0 / d, 2)}
    return {"value": round(n * float(it.get("scale") or 1), 4)}


def items_from(tpl, sn, vals=None):
    """Template + answers (SNMP, and {key: value} for HTTP / Modbus / command) → item list for the snapshot."""
    out = []
    get, walk = sn.get("get") or {}, sn.get("walk") or {}
    vals = vals or {}
    for it in selected_items(tpl, sn.get("_cfg") or {}):
        proto = it.get("proto") or "snmp"
        x = {"key": it["key"], "name": it["name"], "type": it["type"], "unit": it.get("unit", ""), "proto": proto}
        if proto != "snmp":
            v = vals.get(it["key"])
            if isinstance(v, dict):
                x.update(value=None, error=v.get("error") or "取值失败", missing=True)
            elif v is None and it["key"] not in vals:
                x.update(value=None, missing=True)
            else:
                x.update(_calc(it, True if v is True else v, None))
        elif not sn.get("ok"):
            x.update(value=None, missing=True)
        elif it.get("table"):
            col = walk.get(it["oid"]) or {}
            labels = walk.get(it.get("label_oid")) or {}
            divs = walk.get(it.get("pct_of")) or {}
            rows = []
            for idx in sorted(col, key=_idx_key)[:MAX_ROWS]:
                r = {"idx": idx, "label": str(labels.get(idx) or "#" + idx)[:60]}
                r.update(_calc(it, col[idx], divs.get(idx)))
                rows.append(r)
            x["rows"] = rows
            if not col:
                x["missing"] = True
        else:
            raw = get.get(it["oid"])
            x.update(_calc(it, raw, get.get(it.get("pct_of"))))
            if raw is None:
                x["missing"] = True
        out.append(x)
    return out


def device_snapshot(server, d, tpl):
    sn = d.get("snmp") or {}
    data = {"kind": "device", "hostname": sn.get("sys_name") or "",
            "os": (sn.get("sys_descr") or "").splitlines()[0][:120] if sn.get("sys_descr") else "",
            "sys_descr": sn.get("sys_descr") or "", "sys_oid": sn.get("sys_oid") or "", "location": sn.get("location") or "",
            "contact": sn.get("contact") or "", "uptime": pretty_ticks(sn.get("uptime_ticks")), "rtt_ms": sn.get("rtt_ms"),
            "uptime_s": _ticks_s(sn.get("uptime_ticks"))}
    if "snmp" in d:
        data["snmp_ok"] = bool(sn.get("ok"))
        if not sn.get("ok"):
            data["snmp_error"] = sn.get("error") or "SNMP 无响应"
    cfg = mdb.snmp_of(server)
    if tpl:
        data["template"], data["template_name"] = tpl["id"], tpl["name"]
        data["items"] = items_from(tpl, dict(sn, _cfg=cfg), d.get("values"))
        thr = cfg.get("thr") or {}                               # 1.6.7: thresholds chosen for this object
        data["_tpl"] = [dict(it, warn=thr[it["key"]][0], crit=thr[it["key"]][1]) if it["key"] in thr else it
                        for it in selected_items(tpl, cfg)]
    if "db" in d:                                                # 1.6.7 database connection
        db = d["db"] or {}
        data["db"] = {"ok": bool(db.get("ok")), "error": db.get("error") or "", "conn_ms": db.get("conn_ms"),
                      "version": db.get("version") or "", "engine": (cfg.get("db") or {}).get("engine", "")}
        if db.get("ok"):
            data["os"] = data.get("os") or db.get("version") or ""
            if data.get("rtt_ms") is None:
                data["rtt_ms"] = db.get("conn_ms")
    if "ping" in d:
        data["ping"] = d["ping"]
        if data.get("rtt_ms") is None and d["ping"].get("rtt_ms") is not None:
            data["rtt_ms"] = d["ping"]["rtt_ms"]
    for k in ("tcp", "http", "dns", "ntp"):
        if k in d:
            data[k] = d[k]
    return data


def collect_device(server, tpl=None):
    sn = mdb.snmp_of(server)
    if tpl is None and sn.get("template"):
        tpl = _load_template(sn.get("template"))
        if sn.get("template") and not tpl:
            return False, None, "监控模板 %s 不存在" % sn.get("template")
    ok, d, err = run_poller(server, device_params(server, tpl))
    if not ok:
        return False, None, err
    return True, device_snapshot(server, d, tpl), None


def _grade(v, it):
    if not isinstance(v, (int, float)):
        return ""
    w, c, lo = it.get("warn"), it.get("crit"), it.get("cmp") == "<"
    bad = (lambda t: v <= t) if lo else (lambda t: v >= t)
    if c is not None and bad(c):
        return "crit"
    if w is not None and bad(w):
        return "warn"
    return ""


def grade(data):
    """Status of each item / row from the template thresholds (after counter rates are known)."""
    spec = {it["key"]: it for it in data.pop("_tpl", None) or []}
    for x in data.get("items") or []:
        it = spec.get(x["key"])
        if not it:
            continue
        for r in x.get("rows") or [x]:
            if it["type"] == "status":
                r["lv"] = "" if r.get("value") is None or r["value"] in (it.get("ok") or []) else it.get("level", "warn")
            else:
                r["lv"] = _grade(r.get("value"), it)
            if it.get("warn") is not None or it.get("crit") is not None:
                x["thr"] = [it.get("warn"), it.get("crit"), it.get("cmp", ">")]


def add_counter_rates(prev, data, dt):
    """Counter items: per-second rate × scale, from the previous snapshot."""
    old = {x["key"]: x for x in prev.get("items") or []}
    spec = {it["key"]: it for it in data.get("_tpl") or []}
    for x in data.get("items") or []:
        scale = float((spec.get(x["key"]) or {}).get("scale") or 1)
        if x.get("type") != "counter" or x["key"] not in old:
            continue
        p = old[x["key"]]
        prow = {r.get("idx"): r for r in p.get("rows") or []}
        for r in x.get("rows") or [x]:
            q = prow.get(r.get("idx")) if "rows" in x else p
            if not q:
                continue
            a, b = q.get("raw"), r.get("raw")
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and b >= a:
                r["value"] = round((b - a) / dt * scale, 4)


def test_device(server, tpl=None):
    """Connection test for the server form: which checks answered."""
    sn = mdb.snmp_of(server)
    if tpl is None and sn.get("template"):
        tpl = _load_template(sn.get("template"))
    ok, d, err = run_poller(server, device_params(server, tpl, quick=True), quick=True)
    if not ok and not d:
        return False, err
    parts = []
    s = d.get("snmp")
    if s is not None:
        parts.append("SNMP 正常（%s，响应 %d ms）" % (s.get("sys_name") or "-", s.get("rtt_ms") or 0) if s.get("ok")
                     else "SNMP 失败：" + (s.get("error") or ""))
    p = d.get("ping")
    if p is not None:
        parts.append("Ping 正常（丢包 %g%%%s）" % (p.get("loss") or 0, "，%s ms" % p["rtt_ms"] if p.get("rtt_ms") is not None else "")
                     if p.get("ok") else "Ping 不通" + ("（%s）" % p["error"] if p.get("error") else ""))
    for t in d.get("tcp") or []:
        parts.append("TCP %d %s" % (t["port"], "正常（%d ms）" % t.get("ms", 0) if t["ok"] else "不通（%s）" % t.get("error", "")))
    for k, label in (("http", "HTTP"), ("dns", "DNS"), ("ntp", "NTP")):
        r = d.get(k)
        if r is not None:
            parts.append("%s %s" % (label, ("正常（%s）" % ("HTTP %s，%s ms" % (r.get("status"), r.get("ms")) if k == "http" else
                                                       "偏差 %s ms" % r.get("offset_ms") if k == "ntp" else "%s ms" % r.get("ms")))
                                    if r.get("ok") else "失败（%s）" % r.get("error", "")))
    db = d.get("db")
    if db is not None:
        parts.append("数据库连接正常（%s，%s ms）" % (db.get("version") or "-", db.get("conn_ms")) if db.get("ok")
                     else "数据库连接失败：%s" % (db.get("error") or ""))
        if db.get("ok") and db.get("error"):
            parts.append(db["error"])
    vals = d.get("values") or {}
    if vals:
        bad = [k for k, v in vals.items() if isinstance(v, dict)]
        parts.append("模板取值 %d / %d 项成功%s" % (len(vals) - len(bad), len(vals),
                                                  "（失败：%s）" % "、".join("%s：%s" % (k, vals[k].get("error")) for k in bad[:3]) if bad else ""))
    return bool(d.get("ok")), "；".join(parts) or err


def run_tool(server, mode, extra, host=None):
    """Read-only helper polls for the AI assistant: discover / http / modbus. server may be a probe-only stub."""
    params = dict(extra, mode=mode, host=host or server["host"])
    return run_poller(server, params, quick=True)


def walk(server, base, limit=100):
    """Read-only walk of one subtree on a device (SNMP must be configured). Returns (ok, rows, error)."""
    sn = mdb.snmp_of(server)
    if server["conn_type"] == "device" and not sn.get("snmp_on"):
        return False, [], "该设备没有开启 SNMP"
    params = dict(_snmp_params(sn), mode="walk", host=server["host"], port=server["port"],
                  base=base, limit=max(1, min(int(limit or 100), 300)), timeout=2, retries=1)
    ok, d, err = run_poller(server, params, quick=True)
    return ok, d.get("rows") or [], err
