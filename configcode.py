#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.35 配置即代码：不含凭据的配置导出、差异预览与整体回滚导入。

为什么单独做一层
  对象、分组、模板、阈值、通知策略、值班、大屏这些配置是客户的运维经验，比监控数据更值得进 Git、
  更需要在新建环境里原样复现。但配置里混着 SNMP 团体字、邮箱密码、Webhook 地址等凭据，直接导出
  会泄露。所以这里把"可交换的配置"和"凭据"分开：导出文件永远不含凭据，导入时凭据保持原值。

边界（写清楚，避免被当成完整备份）
  * 只导出配置：对象、分组、监控模板（非内置）、阈值、通知策略、工单 SLA / 自动建单、值班、大屏；
  * 不导出：用户与密码、会话、审计、监控数据、告警历史、对外 API 令牌、通知凭据、SNMP 团体字、
    设备密码、数据库密码、内置模板（程序自带）、分享链接（含令牌与密码）；
  * 不删除对象：文件里没有的现有对象保持原样，避免一次导入删掉别人刚加的对象；
  * 阈值 / 通知 / SLA 是"整段配置"，以文件为准整体替换；
  * 失败整体回滚：应用前逐条记录被改行的原值，出错按逆序还原，并报告失败位置。

格式 opspulse-config/1
  {"format","product","version","created_at","created_by",
   "checksum": "sha256:<hex>",        # 对 sections 的规范化 JSON 求 sha256
   "secrets_stripped": [...],          # 导出时被去掉的凭据路径（提示导入后补填）
   "warnings": [...],
   "sections": {"groups":[],"servers":[],"sites":[],"templates":[],"thresholds":{},
                "notify":{},"tickets":{},"oncall":[],"screens":[]}}
  校验和只用于发现文件损坏或被手工改动（例如把明文密码塞回去），它不是签名，也不提供来源证明。

命令行
  python3 configcode.py export --out config.json
  python3 configcode.py diff config.json
  python3 configcode.py apply config.json --yes

Python 3.6+，仅标准库。
"""
import argparse
import hashlib
import json
import sys
import time

import alerts
import groups as grp
import logstore
import monitor_db as mdb
import screens
import sites as sitesmod
import tickets

FORMAT = "opspulse-config/1"
PRODUCT = "server-monitor"
MAX_BYTES = 3 * 1024 * 1024          # 单个配置文件上限（webapp 读取时同样使用）
MAX_SECTION = 5000                   # 单个分段的条目上限
MAX_PREVIEW_ITEMS = 200              # 预览里每段最多列出的条目
SECRET_KEYS = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "access_key",
               "private_key", "community", "auth_password", "client_secret", "auth_key", "priv_key")
SECTIONS = ("groups", "servers", "sites", "templates", "thresholds", "notify", "tickets", "oncall", "screens")
DICT_SECTIONS = ("thresholds", "notify", "tickets")
SERVER_FIELDS = ("name", "conn_type", "host", "port", "user", "jump", "enabled", "notify", "note", "sort",
                 "group", "snmp")
SITE_FIELDS = ("name", "url", "enabled", "notify", "cert_warn", "cert_crit", "keyword", "sort", "group")
LOGO_MAX = 200 * 1024


# ------------------------------------------------------------------ 通用
def _plain(v):
    """JSON 往返归一化：浏览器 JSON.parse 会把 80.0 变成 80，校验和必须对两种写法一致。"""
    if isinstance(v, bool):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    return v


def _canon(v):
    return json.dumps(_plain(v), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def checksum(sections):
    return "sha256:" + hashlib.sha256(_canon(sections).encode("utf-8")).hexdigest()


def _norm(v):
    """比较用的归一化：true/1 视为相同，None 与空串视为相同，字典按键排序。"""
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, dict):
        return {str(k): _norm(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if v is None:
        return ""
    return v


def _same(a, b):
    return _canon(_norm(a)) == _canon(_norm(b))


def _text(v, n):
    return str(v if v is not None else "").strip()[:n]


def _int(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _strip(v, prefix="", lost=None):
    """递归去掉凭据字段，返回副本；被去掉的路径写进 lost（用于提示导入后补填）。"""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if str(k).lower() in SECRET_KEYS:
                if lost is not None:
                    lost.append(prefix + str(k))
                continue
            out[k] = _strip(x, prefix + str(k) + ".", lost)
        return out
    if isinstance(v, list):
        return [_strip(x, prefix, lost) for x in v]
    return v


def _group_paths(conn):
    rows = [dict(r) for r in conn.execute("SELECT id, name, parent_id FROM groups").fetchall()]
    by = {r["id"]: r for r in rows}

    def path(gid):
        out, seen = [], set()
        while gid and gid in by and gid not in seen:
            seen.add(gid)
            out.append(by[gid]["name"])
            gid = by[gid]["parent_id"]
        return list(reversed(out))

    return {r["id"]: path(r["id"]) for r in rows}


def _group_id(conn, path):
    parent = 0
    for name in [str(x).strip() for x in (path or []) if str(x).strip()]:
        r = conn.execute("SELECT id FROM groups WHERE COALESCE(parent_id, 0)=? AND name=?", (parent, name)).fetchone()
        if not r:
            raise mdb.ValidationError("对象引用的分组不存在：%s（分组分段应在同一文件里）" % "/".join(path or []))
        parent = r["id"]
    return parent or None


# ------------------------------------------------------------------ 导出
def _export_groups(conn):
    paths = _group_paths(conn)
    out = []
    for r in conn.execute("SELECT id, note, sort FROM groups ORDER BY id").fetchall():
        out.append({"path": paths.get(r["id"]) or [], "note": r["note"] or "", "sort": r["sort"] or 100})
    return out


def _export_servers(conn, lost):
    paths = _group_paths(conn)
    out = []
    for s in mdb.list_servers(conn):
        out.append({"id": s["id"], "name": s["name"], "conn_type": s["conn_type"], "host": s["host"],
                    "port": s["port"], "user": s["user"], "jump": s["jump"],
                    "enabled": int(s.get("enabled") or 0), "notify": int(s.get("notify", 1) or 0),
                    "note": s.get("note") or "", "sort": s.get("sort") or 100,
                    "group": paths.get(s.get("group_id")) or [],
                    "snmp": _strip(mdb.snmp_of(s), "servers.%s.snmp." % s["id"], lost)})
    return out


def _export_sites(conn):
    paths = _group_paths(conn)
    out = []
    for r in conn.execute("SELECT * FROM sites ORDER BY id").fetchall():
        out.append({"name": r["name"], "url": r["url"], "enabled": int(r["enabled"] or 0),
                    "notify": int(r["notify"] if r["notify"] is not None else 1),
                    "cert_warn": r["cert_warn"], "cert_crit": r["cert_crit"], "keyword": r["keyword"] or "",
                    "sort": r["sort"] or 100, "group": paths.get(r["group_id"]) or []})
    return out


def _export_templates(conn, warn):
    out = []
    for t in mdb.list_templates(conn):
        if t.get("builtin"):
            continue
        blob = json.dumps(t.get("items") or [], ensure_ascii=False)
        if logstore.redact(blob) != blob:                  # 监控项里写了明文凭据：宁可不导出
            warn.append("模板 %s 的监控项里含疑似凭据，未导出（请改成凭据文件或环境变量）" % t["id"])
            continue
        try:                                              # 按校验后的规范形式导出，保证再次导出可对比
            t = mdb.clean_template({"id": t["id"], "name": t["name"], "descr": t.get("descr") or "",
                                    "items": t.get("items") or []}, existing_id=t["id"])
        except mdb.ValidationError as e:
            warn.append("模板 %s 校验不通过，未导出：%s" % (_text(t["id"], 32), _text(e, 120)))
            continue
        out.append({"id": t["id"], "name": t["name"], "descr": t.get("descr") or "",
                    "items": t.get("items") or []})
    return out


def _export_thresholds(conn):
    cfg, _ = alerts.load_settings(conn)
    overrides = {}
    for sid, o in (cfg.get("overrides") or {}).items():
        if isinstance(o, dict):
            overrides[sid] = {k: v for k, v in o.items() if k in alerts.METRIC_KEYS + ("off", "offline_after")}
    keys = alerts.METRIC_KEYS + ("offline_after",)
    return {"defaults": {k: cfg["defaults"].get(k) for k in keys}, "overrides": overrides}


def _export_notify(conn, lost):
    _, n = alerts.load_settings(conn)
    e = n.get("email") or {}
    w = n.get("webhook") or {}
    esc = n.get("escalation") or {}
    lost.extend(["notify.email.password", "notify.webhook.url"])
    return {"enabled": bool(n.get("enabled")), "levels": list(n.get("levels") or []),
            "repeat_minutes": n.get("repeat_minutes"), "recovery": bool(n.get("recovery")),
            "site_url": n.get("site_url") or "",
            "email": {k: e.get(k) for k in ("enabled", "host", "port", "security", "username", "sender", "to")},
            "webhook": {"enabled": bool(w.get("enabled")), "type": w.get("type")},
            "escalation": {k: esc.get(k) for k in ("enabled", "after_minutes", "levels", "to", "include_oncall")}}


def _export_tickets(conn):
    cfg = tickets.load_settings(conn)
    return {"sla": cfg.get("sla") or {}, "auto": cfg.get("auto") or {}}


def _export_oncall(conn):
    out = []
    for r in conn.execute("SELECT * FROM oncall WHERE source<>'api' ORDER BY start, id").fetchall():
        out.append({"name": r["name"], "role": r["role"] or "", "contact": r["contact"] or "",
                    "username": r["username"] or "", "start": r["start"] or 0, "end": r["end"] or 0,
                    "note": r["note"] or ""})
    return out


def _export_screens(conn, warn):
    out = []
    for s in screens.list_screens(conn):
        cfg = dict(s.get("cfg") or {})
        logo = str(cfg.get("logo") or "")
        if len(logo) > LOGO_MAX:                            # 大屏 Logo 是图片，过大的不带进配置文件
            cfg["logo"] = ""
            warn.append("大屏 %s 的 Logo 超过 200 KB，未导出，请在目标环境重新上传" % s["id"])
        out.append({"id": s["id"], "name": s["name"], "sort": s["sort"], "builtin": bool(s.get("builtin")),
                    "cfg": cfg})
    return out


def export_bundle(conn, username=""):
    lost, warn = [], []
    sections = {
        "groups": _export_groups(conn),
        "servers": _export_servers(conn, lost),
        "sites": _export_sites(conn),
        "templates": _export_templates(conn, warn),
        "thresholds": _export_thresholds(conn),
        "notify": _export_notify(conn, lost),
        "tickets": _export_tickets(conn),
        "oncall": _export_oncall(conn),
        "screens": _export_screens(conn, warn),
    }
    return {"format": FORMAT, "product": PRODUCT, "version": mdb.VERSION, "created_at": int(time.time()),
            "created_by": _text(username, 40), "checksum": checksum(sections),
            "secrets_stripped": sorted(set(lost)), "warnings": warn, "sections": sections}


def json_bytes(pkg):
    return json.dumps(pkg, ensure_ascii=False, indent=2).encode("utf-8")


# ------------------------------------------------------------------ 校验
def _rows(sec, name):
    v = sec.get(name)
    return v if isinstance(v, list) else []


def _clean_bundle(pkg):
    if not isinstance(pkg, dict) or pkg.get("format") != FORMAT:
        raise mdb.ValidationError("不是本系统的配置文件（format 应为 %s）" % FORMAT)
    sec = pkg.get("sections")
    if not isinstance(sec, dict):
        raise mdb.ValidationError("配置文件缺少 sections")
    if str(pkg.get("checksum") or "") != checksum(sec):
        raise mdb.ValidationError("校验和不匹配：文件被手工修改或传输损坏，请重新导出后再试")
    for name in sec:
        if name not in SECTIONS:
            raise mdb.ValidationError("配置文件里有未知分段：%s" % _text(name, 40))
    for name in SECTIONS:
        if name not in sec:
            continue
        v = sec[name]
        if name in DICT_SECTIONS:
            if not isinstance(v, dict):
                raise mdb.ValidationError("%s 分段应为对象" % name)
            continue
        if not isinstance(v, list):
            raise mdb.ValidationError("%s 分段应为数组" % name)
        if len(v) > MAX_SECTION:
            raise mdb.ValidationError("%s 分段超过 %d 条" % (name, MAX_SECTION))
        for i, x in enumerate(v):
            if not isinstance(x, dict):
                raise mdb.ValidationError("%s 第 %d 条格式错误" % (name, i + 1))
    return sec


# ------------------------------------------------------------------ 预览
def _diff_list(incoming, existing, keyfn, fields, skip=None):
    items, add, upd, same, skipped = [], 0, 0, 0, 0
    for rec in incoming:
        key = keyfn(rec)
        old = existing.get(key)
        if skip and skip(key, old):
            skipped += 1
            if len(items) < MAX_PREVIEW_ITEMS:
                items.append({"key": key, "action": "skip", "fields": []})
            continue
        if old is None:
            action, changed = "add", list(fields)
        else:
            changed = [f for f in fields if not _same(rec.get(f), old.get(f))]
            action = "update" if changed else "same"
        if action == "add":
            add += 1
        elif action == "update":
            upd += 1
        else:
            same += 1
        if len(items) < MAX_PREVIEW_ITEMS:
            items.append({"key": key, "action": action, "fields": changed})
    total = len(incoming)
    return {"add": add, "update": upd, "same": same, "skip": skipped, "total": total,
            "items": items, "more": max(0, total - len(items))}


def _project(inc, cur):
    """只比较文件里出现的键：现有配置多出来的键（例如凭据、历史字段）不参与差异。"""
    if isinstance(inc, dict) and isinstance(cur, dict):
        return {k: _project(v, cur[k]) for k, v in inc.items() if k in cur}
    return cur


def _diff_dict(incoming, existing):
    existing = _project(incoming, existing)
    items, add, upd, same = [], 0, 0, 0
    for k in sorted(set(incoming) | set(existing)):
        if k not in incoming:
            continue                                        # 文件里没有的键保持原值
        if k not in existing:
            action, changed = "add", [k]
        elif _same(incoming[k], existing[k]):
            action, changed = "same", []
        else:
            action, changed = "update", [k]
        add += 1 if action == "add" else 0
        upd += 1 if action == "update" else 0
        same += 1 if action == "same" else 0
        items.append({"key": k, "action": action, "fields": changed})
    return {"add": add, "update": upd, "same": same, "skip": 0, "total": len(incoming),
            "items": items, "more": 0}


def _existing_servers(conn):
    paths = _group_paths(conn)
    out = {}
    for s in mdb.list_servers(conn):
        snmp = _strip(mdb.snmp_of(s))
        out[s["id"]] = {"name": s["name"], "conn_type": s["conn_type"], "host": s["host"], "port": s["port"],
                        "user": s["user"], "jump": s["jump"], "enabled": int(s.get("enabled") or 0),
                        "notify": int(s.get("notify", 1) or 0), "note": s.get("note") or "",
                        "sort": s.get("sort") or 100, "group": paths.get(s.get("group_id")) or [],
                        "snmp": snmp}
    return out


def _existing_sites(conn):
    paths = _group_paths(conn)
    out = {}
    for r in conn.execute("SELECT * FROM sites ORDER BY id").fetchall():
        out[r["url"]] = {"name": r["name"], "url": r["url"], "enabled": int(r["enabled"] or 0),
                         "notify": int(r["notify"] if r["notify"] is not None else 1),
                         "cert_warn": r["cert_warn"], "cert_crit": r["cert_crit"],
                         "keyword": r["keyword"] or "", "sort": r["sort"] or 100,
                         "group": paths.get(r["group_id"]) or []}
    return out


def preview(conn, pkg):
    sec = _clean_bundle(pkg)
    paths = _group_paths(conn)
    groups_cur = {"/".join(paths.get(r["id"]) or []): {"note": r["note"] or "", "sort": r["sort"] or 100}
                  for r in conn.execute("SELECT id, note, sort FROM groups").fetchall()}
    tpl_cur = {r["id"]: _tpl_norm(r) for r in conn.execute("SELECT * FROM templates").fetchall()}
    builtin_tpl = {r["id"] for r in conn.execute("SELECT id FROM templates WHERE builtin=1").fetchall()}
    scr_cur = {s["id"]: {"name": s["name"], "sort": s["sort"], "cfg": s.get("cfg") or {}} for s in screens.list_screens(conn)}
    oncall_cur = {"%s|%d|%d|%s" % (r["name"], r["start"] or 0, r["end"] or 0, r["contact"] or ""):
                  {"role": r["role"] or "", "username": r["username"] or "", "note": r["note"] or ""}
                  for r in conn.execute("SELECT * FROM oncall").fetchall()}
    ta, _ = alerts.load_settings(conn)
    tk = tickets.load_settings(conn)

    def tpl_skip(tid, old):
        return tid in builtin_tpl

    out = {
        "groups": _diff_list(_rows(sec, "groups"), groups_cur,
                             lambda r: "/".join([str(x) for x in (r.get("path") or [])]), ("note", "sort")),
        "servers": _diff_list(_rows(sec, "servers"), _existing_servers(conn),
                              lambda r: _text(r.get("id"), 64), SERVER_FIELDS),
        "sites": _diff_list(_rows(sec, "sites"), _existing_sites(conn),
                            lambda r: _text(r.get("url"), 500), SITE_FIELDS),
        "templates": _diff_list(_rows(sec, "templates"), tpl_cur,
                                lambda r: _text(r.get("id"), 64), ("name", "descr", "items"), skip=tpl_skip),
        "oncall": _diff_list(_rows(sec, "oncall"), oncall_cur,
                             lambda r: "%s|%d|%d|%s" % (_text(r.get("name"), 40), _int(r.get("start"), 0, 0, 1 << 40),
                                                        _int(r.get("end"), 0, 0, 1 << 40), _text(r.get("contact"), 60)),
                             ("role", "username", "note")),
        "screens": _diff_list(_rows(sec, "screens"), scr_cur,
                              lambda r: _text(r.get("id"), 32), ("name", "sort", "cfg")),
        "thresholds": _diff_dict(sec.get("thresholds") or {}, {"defaults": ta["defaults"],
                                                               "overrides": ta.get("overrides") or {}}),
        # 现有通知设置含凭据，只比较导出文件里出现的键（凭据键本来就不在文件里）
        "notify": _diff_dict(sec.get("notify") or {}, _strip(alerts.load_settings(conn)[1])),
        "tickets": _diff_dict(sec.get("tickets") or {}, {"sla": tk.get("sla") or {}, "auto": tk.get("auto") or {}}),
    }

    totals = {"add": 0, "update": 0, "same": 0, "skip": 0}
    for part in out.values():
        for k in totals:
            totals[k] += part.get(k, 0)
    warnings = list(pkg.get("warnings") or [])
    warnings.append("导入不会删除现有对象：文件里没有的对象、分组、模板会保持原样")
    return {"ok": True, "format": FORMAT, "version": _text(pkg.get("version"), 20),
            "created_at": pkg.get("created_at"), "created_by": _text(pkg.get("created_by"), 40),
            "checksum": pkg.get("checksum"), "sections": out, "totals": totals,
            "secrets_stripped": list(pkg.get("secrets_stripped") or []), "warnings": warnings}


# ------------------------------------------------------------------ 应用与回滚
def _remember(conn, journal, table, key_col, key):
    row = conn.execute("SELECT * FROM %s WHERE %s=?" % (table, key_col), (key,)).fetchone()
    journal.append((table, key_col, key, dict(row) if row else None))


def _meta_set(conn, meta_journal, key, value):
    if key not in [k for k, _ in meta_journal]:
        row = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        meta_journal.append((key, row["v"] if row else None))
    mdb.set_meta(conn, key, value)


def _undo(conn, journal, meta_journal):
    for table, key_col, key, before in reversed(journal):
        if before is None:
            conn.execute("DELETE FROM %s WHERE %s=?" % (table, key_col), (key,))
        else:
            cols = list(before)
            conn.execute("UPDATE %s SET %s WHERE %s=?" % (table, ", ".join("%s=?" % c for c in cols), key_col),
                         [before[c] for c in cols] + [key])
    for key, raw in reversed(meta_journal):
        if raw is None:
            conn.execute("DELETE FROM meta WHERE k=?", (key,))
        else:
            conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (key, raw))
    conn.commit()


def _apply_groups(conn, rows, journal):
    add = upd = same = 0
    index = {(r["parent_id"] or 0, r["name"]): dict(r) for r in conn.execute("SELECT * FROM groups").fetchall()}
    for rec in sorted(rows, key=lambda r: len(r.get("path") or [])):
        path = [str(x).strip() for x in (rec.get("path") or []) if str(x).strip()]
        if not path or len(path) > grp.MAX_DEPTH:
            raise mdb.ValidationError("分组路径无效：%s" % _text("/".join(path) or rec, 80))
        note, sort = _text(rec.get("note"), 200), _int(rec.get("sort"), 100, 1, 10000)
        parent = 0
        for i, name in enumerate(path):
            leaf = i == len(path) - 1
            cur = index.get((parent, name))
            if cur:
                gid = cur["id"]
                if leaf and (cur["note"] != note or cur["sort"] != sort):
                    _remember(conn, journal, "groups", "id", gid)
                    conn.execute("UPDATE groups SET note=?, sort=?, updated_at=? WHERE id=?",
                                 (note, sort, int(time.time()), gid))
                    cur.update(note=note, sort=sort)
                    upd += 1
                elif leaf:
                    same += 1
            else:
                g = grp.clean_group(conn, {"name": name, "note": note if leaf else "", "parent_id": parent or None})
                now = int(time.time())
                gid = conn.execute("INSERT INTO groups(name, parent_id, note, sort, created_at, updated_at) "
                                   "VALUES(?, ?, ?, ?, ?, ?)",
                                   (g["name"], g["parent_id"], g["note"], sort if leaf else 100, now, now)).lastrowid
                journal.append(("groups", "id", gid, None))
                index[(parent, name)] = {"id": gid, "parent_id": parent or None, "name": name,
                                         "note": g["note"], "sort": sort if leaf else 100}
                add += 1
            parent = gid
    return {"add": add, "update": upd, "same": same, "skip": 0}


def _basic_server(rec):
    """凭据不导出时，SNMP / 设备类新对象无法走完整性校验，这里只做必要字段校验。"""
    sid = str(rec.get("id") or "").strip().lower()
    if not mdb.RE_ID.match(sid):
        raise mdb.ValidationError("对象 ID 无效：%s" % _text(sid, 32))
    name = _text(rec.get("name"), 40)
    if not name:
        raise mdb.ValidationError("对象 %s 缺少显示名称" % sid)
    ct = str(rec.get("conn_type") or "snmp")
    if ct not in mdb.CONN_TYPES:
        raise mdb.ValidationError("对象 %s 的连接方式无效" % sid)
    host = str(rec.get("host") or "").strip()
    if ct != "agent" and not mdb.RE_HOST.match(host):
        raise mdb.ValidationError("对象 %s 的地址格式不正确" % sid)
    snmp = rec.get("snmp") if isinstance(rec.get("snmp"), dict) else {}
    return {"id": sid, "name": name, "conn_type": ct, "host": host,
            "port": _int(rec.get("port"), 161 if ct in mdb.PROBED_TYPES else 22, 1, 65535),
            "user": "", "jump": "", "enabled": 1 if rec.get("enabled", 1) else 0,
            "notify": 1 if rec.get("notify", 1) else 0, "note": _text(rec.get("note"), 200),
            "snmp": json.dumps(snmp, ensure_ascii=False) if snmp else ""}   # 无凭据，保留探针 / 厂商 / 模板


def _apply_servers(conn, rows, journal, warnings):
    add = upd = same = 0
    for rec in rows:
        sid = str(rec.get("id") or "").strip().lower()
        old = mdb.get_server(conn, sid)
        data = {"id": sid, "name": rec.get("name"), "conn_type": rec.get("conn_type") or "ssh",
                "host": rec.get("host"), "port": rec.get("port"), "user": rec.get("user"),
                "jump": rec.get("jump"), "enabled": rec.get("enabled", 1), "notify": rec.get("notify", 1),
                "note": rec.get("note"), "snmp": rec.get("snmp") if isinstance(rec.get("snmp"), dict) else {}}
        if old:
            data["_old_snmp"] = old.get("snmp") or ""         # 团体字 / 密码留空时沿用已保存的
        try:
            s = mdb.clean_server(data, existing_id=sid)
        except mdb.ValidationError as e:
            if "团体字" not in str(e):
                raise
            s = _basic_server(rec)                        # 凭据不在文件里：保留其余配置
            if old:
                s["snmp"] = old.get("snmp") or ""          # 已保存的团体字 / 密码保持不变
                s["user"] = old.get("user") or s["user"]
                s["jump"] = old.get("jump") or s["jump"]
                warnings.append("对象 %s 的团体字 / 密码不在配置文件中，已保留该环境原来的值" % sid)
            else:
                warnings.append("对象 %s 是 SNMP / 设备类型，凭据不导出；导入后请在对象详情重新填写团体字或密码" % sid)
        s["group_id"] = _group_id(conn, rec.get("group") or [])
        sort = _int(rec.get("sort"), 100, 1, 10000)
        now = int(time.time())
        if old:
            fields = ("name", "conn_type", "host", "port", "user", "jump", "enabled", "note", "notify", "snmp")
            changed = [f for f in fields
                       if not _same(mdb.snmp_of(old) if f == "snmp" else old.get(f),
                                    mdb.snmp_of(s) if f == "snmp" else s.get(f))]
            changed += [] if _same(old.get("group_id"), s["group_id"]) else ["group"]
            changed += [] if _same(old.get("sort"), sort) else ["sort"]
            if not changed:
                same += 1
                continue
            _remember(conn, journal, "servers", "id", sid)
            conn.execute("UPDATE servers SET name=?, conn_type=?, host=?, port=?, user=?, jump=?, enabled=?, "
                         "sort=?, note=?, notify=?, snmp=?, group_id=?, updated_at=? WHERE id=?",
                         (s["name"], s["conn_type"], s["host"], s["port"], s["user"], s["jump"], s["enabled"],
                          sort, s["note"], s["notify"], s["snmp"], s["group_id"], now, sid))
            upd += 1
        else:
            journal.append(("servers", "id", sid, None))
            conn.execute("INSERT INTO servers(id, name, conn_type, host, port, user, jump, enabled, sort, note, "
                         "notify, snmp, group_id, created_at, updated_at) "
                         "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (s["id"], s["name"], s["conn_type"], s["host"], s["port"], s["user"], s["jump"],
                          s["enabled"], sort, s["note"], s["notify"], s["snmp"], s["group_id"], now, now))
            add += 1
    return {"add": add, "update": upd, "same": same, "skip": 0}


def _apply_sites(conn, rows, journal):
    add = upd = same = 0
    for rec in rows:
        st = sitesmod.clean_site(rec)
        gid = _group_id(conn, rec.get("group") or [])
        sort = _int(rec.get("sort"), 100, 1, 10000)
        old = conn.execute("SELECT * FROM sites WHERE url=?", (st["url"],)).fetchone()
        now = int(time.time())
        if old:
            fields = ("name", "enabled", "notify", "cert_warn", "cert_crit", "keyword")
            changed = [f for f in fields if not _same(old[f], st.get(f))]
            changed += [] if _same(old["group_id"], gid) else ["group"]
            changed += [] if _same(old["sort"], sort) else ["sort"]
            if not changed:
                same += 1
                continue
            _remember(conn, journal, "sites", "id", old["id"])
            conn.execute("UPDATE sites SET name=?, url=?, enabled=?, notify=?, cert_warn=?, cert_crit=?, "
                         "keyword=?, sort=?, group_id=?, updated_at=? WHERE id=?",
                         (st["name"], st["url"], st["enabled"], st["notify"], st["cert_warn"], st["cert_crit"],
                          st["keyword"], sort, gid, now, old["id"]))
            upd += 1
        else:
            new_id = conn.execute("INSERT INTO sites(name, url, enabled, notify, cert_warn, cert_crit, keyword, "
                                  "sort, group_id, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                  (st["name"], st["url"], st["enabled"], st["notify"], st["cert_warn"],
                                   st["cert_crit"], st["keyword"], sort, gid, now, now)).lastrowid
            journal.append(("sites", "id", new_id, None))
            add += 1
    return {"add": add, "update": upd, "same": same, "skip": 0}


def _tpl_norm(row):
    """模板按校验后的规范形式比较：库里存的是原始监控项，导出的是补全默认值后的形式。"""
    try:
        items = json.loads(row["items"] or "[]")
    except (ValueError, TypeError):
        items = []
    try:
        t = mdb.clean_template({"id": row["id"], "name": row["name"], "descr": row["descr"] or "",
                                "items": items}, existing_id=row["id"])
        return {"name": t["name"], "descr": t["descr"], "items": t["items"]}
    except mdb.ValidationError:
        return {"name": row["name"], "descr": row["descr"] or "", "items": items}


def _apply_templates(conn, rows, journal, warnings, username=""):
    add = upd = same = 0
    builtin = {r["id"] for r in conn.execute("SELECT id FROM templates WHERE builtin=1").fetchall()}
    for rec in rows:
        tid = str(rec.get("id") or "").strip().lower()
        if tid in builtin:
            warnings.append("内置模板 %s 由程序自带，未覆盖" % _text(tid, 32))
            continue
        t = mdb.clean_template({"id": tid, "name": rec.get("name"), "descr": rec.get("descr"),
                                "items": rec.get("items")}, existing_id=tid)
        items = json.dumps(t["items"], ensure_ascii=False)
        old = conn.execute("SELECT * FROM templates WHERE id=?", (tid,)).fetchone()
        now = int(time.time())
        if old:
            before = _tpl_norm(old)
            if _same(before["name"], t["name"]) and _same(before["descr"], t["descr"]) \
                    and _same(before["items"], t["items"]):
                same += 1
                continue
            _remember(conn, journal, "templates", "id", tid)
            conn.execute("UPDATE templates SET name=?, descr=?, items=?, updated_at=? WHERE id=?",
                         (t["name"], t["descr"], items, now, tid))
            upd += 1
        else:
            journal.append(("templates", "id", tid, None))
            conn.execute("INSERT INTO templates(id, name, descr, items, builtin, created_by, created_at, updated_at) "
                         "VALUES(?, ?, ?, ?, 0, ?, ?, ?)",
                         (tid, t["name"], t["descr"], items, username or "import", now, now))
            add += 1
    return {"add": add, "update": upd, "same": same, "skip": 0}


def _apply_thresholds(conn, sec, meta_journal):
    if not isinstance(sec, dict):
        raise mdb.ValidationError("thresholds 分段应为对象")
    cur, _ = alerts.load_settings(conn)
    defaults = alerts.clean_alert_block(sec.get("defaults") or {})
    known = {s["id"] for s in mdb.list_servers(conn)}
    overrides = {}
    for sid, o in (sec.get("overrides") or {}).items():
        if sid in known and isinstance(o, dict):
            o = alerts.clean_alert_block(o, partial=True)
            if o:
                overrides[sid] = o
    if _same(cur["defaults"], defaults) and _same(cur.get("overrides") or {}, overrides):
        return {"add": 0, "update": 0, "same": 1, "skip": 0}
    _meta_set(conn, meta_journal, "alert_settings", json.dumps({"defaults": defaults, "overrides": overrides},
                                                               ensure_ascii=False))
    return {"add": 0, "update": 1, "same": 0, "skip": 0}


def _apply_notify(conn, sec, meta_journal, warnings):
    if not isinstance(sec, dict):
        raise mdb.ValidationError("notify 分段应为对象")
    _, cur = alerts.load_settings(conn)
    payload = dict(sec)
    if isinstance(payload.get("webhook"), dict) and not cur.get("webhook", {}).get("url") \
            and payload["webhook"].get("enabled"):
        payload["webhook"] = dict(payload["webhook"], enabled=False)
        warnings.append("Webhook 地址属于凭据、不进入配置文件；已按停用导入，请在该环境补填地址后再启用")
    new = alerts.clean_notify(cur, payload)
    if _same(_strip(cur), _strip(new)):
        return {"add": 0, "update": 0, "same": 1, "skip": 0}
    _meta_set(conn, meta_journal, "notify_settings", json.dumps(new, ensure_ascii=False))
    return {"add": 0, "update": 1, "same": 0, "skip": 0}


def _apply_tickets(conn, sec, meta_journal):
    if not isinstance(sec, dict):
        raise mdb.ValidationError("tickets 分段应为对象")
    before = tickets.public_settings(tickets.load_settings(conn))
    row = conn.execute("SELECT v FROM meta WHERE k='tickets'").fetchone()
    before_raw = row["v"] if row else None
    data = {}
    if isinstance(sec.get("sla"), dict):
        data["sla"] = sec["sla"]
    if isinstance(sec.get("auto"), dict):
        data["auto"] = sec["auto"]
    if not data:
        return {"add": 0, "update": 0, "same": 1, "skip": 0}
    after = tickets.public_settings(tickets.save_settings(conn, data))
    if _same({"sla": before["sla"], "auto": before["auto"]}, {"sla": after["sla"], "auto": after["auto"]}):
        return {"add": 0, "update": 0, "same": 1, "skip": 0}
    meta_journal.append(("tickets", before_raw))
    return {"add": 0, "update": 1, "same": 0, "skip": 0}


def _apply_oncall(conn, rows, journal, warnings):
    add = same = 0
    cur = {"%s|%d|%d|%s" % (r["name"], r["start"] or 0, r["end"] or 0, r["contact"] or "")
           for r in conn.execute("SELECT * FROM oncall").fetchall()}
    total = conn.execute("SELECT COUNT(*) FROM oncall").fetchone()[0]
    for rec in rows:
        d = tickets.clean_shift(rec)
        key = "%s|%d|%d|%s" % (d["name"], d["start"], d["end"], d["contact"])
        if key in cur:
            same += 1
            continue
        if total >= 500:
            warnings.append("值班记录已达 500 条上限，剩余 %d 条未导入" % (len(rows) - add - same))
            break
        new_id = conn.execute("INSERT INTO oncall(name, role, contact, username, start, end, note, source, created_at) "
                              "VALUES(?, ?, ?, ?, ?, ?, ?, 'import', ?)",
                              (d["name"], d["role"], d["contact"], d["username"], d["start"], d["end"], d["note"],
                               int(time.time()))).lastrowid
        journal.append(("oncall", "id", new_id, None))
        cur.add(key)
        total += 1
        add += 1
    return {"add": add, "update": 0, "same": same, "skip": 0}


def _apply_screens(conn, rows, journal, username):
    add = upd = same = 0
    for rec in rows:
        sid = _text(rec.get("id"), 32)
        cfg = screens.clean_screen(dict(rec.get("cfg") or {}, name=rec.get("name") or sid))
        old = screens.get_screen(conn, sid) if sid else None
        sort = _int(rec.get("sort"), 100, 1, 10000)
        old_sort = conn.execute("SELECT sort FROM screens WHERE id=?", (sid,)).fetchone() if old else None
        if old and _same(old.get("cfg"), cfg) and _same(old_sort["sort"], sort):
            same += 1
            continue
        if old:
            _remember(conn, journal, "screens", "id", old["id"])
            keep = old["id"]
        else:
            keep = sid or None
        new_sid = screens.save_screen(conn, keep, cfg, username or "import")
        if old is None:
            journal.append(("screens", "id", new_sid, None))
        conn.execute("UPDATE screens SET sort=? WHERE id=?", (sort, new_sid))
        upd += 1 if old else 0
        add += 0 if old else 1
    return {"add": add, "update": upd, "same": same, "skip": 0}


def _licence_check(conn, rows):
    """2.52.1：商业版按许可证限制已启用对象数；导入会新增的已启用对象超出余量时整体拒绝（开源版无此模块）。"""
    try:
        import licensing
    except ImportError:
        return
    new = 0
    for rec in rows:
        sid = str(rec.get("id") or "").strip().lower()
        if rec.get("enabled", 1) and sid and not mdb.get_server(conn, sid):
            new += 1
    if new:
        ok, msg = licensing.can_add(conn, new)
        if not ok:
            raise mdb.ValidationError("配置文件会新增 %d 个已启用对象：%s" % (new, msg))


def apply(conn, pkg, username=""):
    sec = _clean_bundle(pkg)
    _licence_check(conn, _rows(sec, "servers"))
    journal, meta_journal, warnings = [], [], list(pkg.get("warnings") or [])
    counts = {}
    try:
        counts["groups"] = _apply_groups(conn, _rows(sec, "groups"), journal)
        counts["servers"] = _apply_servers(conn, _rows(sec, "servers"), journal, warnings)
        counts["sites"] = _apply_sites(conn, _rows(sec, "sites"), journal)
        counts["templates"] = _apply_templates(conn, _rows(sec, "templates"), journal, warnings, username)
        counts["thresholds"] = _apply_thresholds(conn, sec.get("thresholds") or {}, meta_journal)
        counts["notify"] = _apply_notify(conn, sec.get("notify") or {}, meta_journal, warnings)
        counts["tickets"] = _apply_tickets(conn, sec.get("tickets") or {}, meta_journal)
        counts["oncall"] = _apply_oncall(conn, _rows(sec, "oncall"), journal, warnings)
        counts["screens"] = _apply_screens(conn, _rows(sec, "screens"), journal, username)
        conn.commit()
    except Exception as e:                                   # noqa: BLE001 —— 任何失败都要整体回滚
        try:
            _undo(conn, journal, meta_journal)
        except Exception as e2:                              # noqa: BLE001
            raise mdb.ValidationError("导入失败且回滚未完成（%s）：%s，请立即从备份恢复" % (_text(e2, 120), _text(e, 200)))
        raise mdb.ValidationError("导入失败，已回滚：%s" % _text(e, 200))
    totals = {"add": 0, "update": 0, "same": 0}
    for part in counts.values():
        for k in totals:
            totals[k] += part.get(k, 0)
    return {"ok": True, "counts": counts, "totals": totals, "warnings": warnings,
            "applied_at": int(time.time())}


# ------------------------------------------------------------------ 命令行
def main(argv=None):
    ap = argparse.ArgumentParser(description="配置即代码：导出 / 预览 / 导入（不含凭据）")
    ap.add_argument("action", choices=("export", "diff", "apply"))
    ap.add_argument("file", nargs="?", help="配置文件（diff / apply 必填）")
    ap.add_argument("--out", default="", help="export 的输出文件，默认打印到标准输出")
    ap.add_argument("--yes", action="store_true", help="apply 时确认写入")
    a = ap.parse_args(argv)
    mdb.init_db()
    conn = mdb.connect()
    try:
        if a.action == "export":
            pkg = export_bundle(conn)
            data = json_bytes(pkg)
            if a.out:
                with open(a.out, "wb") as f:
                    f.write(data)
                print("已导出 %s（%d 字节，校验和 %s）" % (a.out, len(data), pkg["checksum"]))
            else:
                sys.stdout.write(data.decode("utf-8") + "\n")
            return 0
        if not a.file:
            print("请指定配置文件", file=sys.stderr)
            return 2
        with open(a.file, "rb") as f:
            pkg = json.loads(f.read().decode("utf-8"))
        if a.action == "diff":
            out = preview(conn, pkg)
            for name, part in out["sections"].items():
                print("%-10s 新增 %-3d 变更 %-3d 未变 %-3d 跳过 %-3d" % (
                    name, part["add"], part["update"], part["same"], part.get("skip", 0)))
            for w in out["warnings"]:
                print("提示：" + w)
            for s in out["secrets_stripped"]:
                print("凭据未导出：" + s)
            return 0
        if not a.yes:
            print("导入会写入配置，确认请加 --yes", file=sys.stderr)
            return 2
        out = apply(conn, pkg)
        print("已导入：新增 %d，变更 %d，未变 %d" % (out["totals"]["add"], out["totals"]["update"], out["totals"]["same"]))
        for w in out["warnings"]:
            print("提示：" + w)
        return 0
    except (mdb.ValidationError, ValueError, IOError) as e:
        print("失败：%s" % e, file=sys.stderr)
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
