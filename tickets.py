# -*- coding: utf-8 -*-
"""
Tickets and on-call (1.4.0): a small built-in ticket system that also syncs with an external one.

  * tickets           number (INC-20261206-001), title, description, category, priority P1–P4, status
                      new → processing → pending → resolved → closed, assignee, target (server / site), source
                      (manual / alert / api / ai), external_id / external_url when it came from or was pushed to another
                      system, SLA due times from the priority
  * ticket_events     the timeline: created, comments, status / assignee / priority changes, sync results
  * oncall            on-call shifts (name, role, contact, start, end); "now" = start <= now < end (end 0 = open-ended)
  * settings (meta "tickets")
      sla        response / resolution targets in minutes per priority
      auto       create a ticket when an alert fires (levels, priority per level), resolve "new" tickets on recovery
      inbound    API token for an external ticket system: POST/GET /api/ext/v1/tickets, /api/ext/v1/oncall
      outbound   webhook URL + HMAC secret: every change made here is POSTed (X-Monitor-Signature: sha256=…)
Changes that arrive through the inbound API are not pushed back (no loops).
Python 3.6, standard library only.
"""
import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
import urllib.request

import monitor_db as mdb

CATEGORIES = {"incident": ("INC", "故障"), "request": ("REQ", "服务请求"), "change": ("CHG", "变更"), "problem": ("PRB", "问题")}
PRIORITIES = {"P1": "紧急", "P2": "高", "P3": "中", "P4": "低"}
STATUSES = {"new": "待处理", "processing": "处理中", "pending": "挂起", "resolved": "已解决", "closed": "已关闭"}
OPEN = ("new", "processing", "pending")
SOURCES = {"manual": "手工", "alert": "告警", "api": "外部系统", "ai": "AI 助手", "aiops": "AI 巡检"}
DEFAULT_SLA = {"P1": [15, 240], "P2": [30, 480], "P3": [120, 1440], "P4": [480, 4320]}   # minutes: response, resolution
EVENTS_OUT = ("created", "updated", "commented", "resolved", "closed")
TOKEN_RE = re.compile(r"^tkt_([0-9a-f]{12})_([A-Za-z0-9_-]{30,80})$")
RE_NO = re.compile(r"^[A-Z]{3}-\d{8}-\d{3,5}$")
RE_EXT = re.compile(r"^[\w.:#/@+-]{1,80}$")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
CALLS_PER_MIN = 120
_calls = {}
_lock = threading.Lock()
_no_lock = threading.Lock()


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, no TEXT NOT NULL UNIQUE, title TEXT NOT NULL, descr TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT 'incident', priority TEXT NOT NULL DEFAULT 'P3', status TEXT NOT NULL DEFAULT 'new',
        target TEXT NOT NULL DEFAULT '', assignee TEXT NOT NULL DEFAULT '', reporter TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'manual', external_id TEXT NOT NULL DEFAULT '', external_url TEXT NOT NULL DEFAULT '',
        alert_key TEXT NOT NULL DEFAULT '', resolution TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, responded_at INTEGER NOT NULL DEFAULT 0, resolved_at INTEGER NOT NULL DEFAULT 0,
        closed_at INTEGER NOT NULL DEFAULT 0, respond_due INTEGER NOT NULL DEFAULT 0, resolve_due INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status, priority)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_ext ON tickets(external_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_alert ON tickets(alert_key, status)")
    conn.execute("""CREATE TABLE IF NOT EXISTS ticket_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id INTEGER NOT NULL, ts INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL, text TEXT NOT NULL DEFAULT '')""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_events ON ticket_events(ticket_id, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_events_ts ON ticket_events(ts)")
    conn.execute("""CREATE TABLE IF NOT EXISTS oncall (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '', start INTEGER NOT NULL DEFAULT 0, end INTEGER NOT NULL DEFAULT 0,
        note TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', created_at INTEGER)""")


# ------------------------------------------------------------------ settings
def load_settings(conn):
    try:
        raw = json.loads(mdb.get_meta(conn, "tickets") or "{}")
    except ValueError:
        raw = {}
    sla = {}
    for p, d in DEFAULT_SLA.items():
        v = (raw.get("sla") or {}).get(p) or d
        try:
            sla[p] = [max(1, min(100000, int(v[0]))), max(1, min(100000, int(v[1])))]
        except (TypeError, ValueError, IndexError):
            sla[p] = list(d)
    a = raw.get("auto") or {}
    pm = a.get("priority") or {}
    auto = {"enabled": bool(a.get("enabled", False)),
            "levels": [x for x in (a.get("levels") or ["crit"]) if x in ("crit", "warn")] or ["crit"],
            "priority": {"crit": pm.get("crit") if pm.get("crit") in PRIORITIES else "P2",
                         "warn": pm.get("warn") if pm.get("warn") in PRIORITIES else "P3"},
            "auto_resolve": bool(a.get("auto_resolve", True)), "assignee": str(a.get("assignee") or "")[:40]}
    i = raw.get("inbound") or {}
    inbound = {"enabled": bool(i.get("enabled")), "token_id": str(i.get("token_id") or ""), "token_hash": str(i.get("token_hash") or ""),
               "token_hint": str(i.get("token_hint") or ""), "created_at": int(i.get("created_at") or 0),
               "last_used": int(i.get("last_used") or 0)}
    o = raw.get("outbound") or {}
    outbound = {"enabled": bool(o.get("enabled")), "url": str(o.get("url") or ""), "secret": str(o.get("secret") or ""),
                "events": [x for x in (o.get("events") or list(EVENTS_OUT)) if x in EVENTS_OUT],
                "verify": bool(o.get("verify", True)), "last_status": str(o.get("last_status") or ""),
                "last_at": int(o.get("last_at") or 0)}
    return {"sla": sla, "auto": auto, "inbound": inbound, "outbound": outbound}


def _store(conn, cfg):
    mdb.set_meta(conn, "tickets", json.dumps(cfg, ensure_ascii=False))
    conn.commit()


def public_settings(cfg):
    i, o = cfg["inbound"], cfg["outbound"]
    return {"sla": cfg["sla"], "auto": cfg["auto"],
            "inbound": {"enabled": i["enabled"], "has_token": bool(i["token_hash"]), "token_hint": i["token_hint"],
                        "created_at": i["created_at"], "last_used": i["last_used"]},
            "outbound": {"enabled": o["enabled"], "url": o["url"], "has_secret": bool(o["secret"]), "events": o["events"],
                         "verify": o["verify"], "last_status": o["last_status"], "last_at": o["last_at"]},
            "options": {"categories": {k: v[1] for k, v in CATEGORIES.items()}, "priorities": PRIORITIES,
                        "statuses": STATUSES, "sources": SOURCES, "events": list(EVENTS_OUT)}}


def clean_url(url):
    url = str(url or "").strip()
    if not url:
        return ""
    if not re.match(r"^https?://[^\s/$.?#][^\s]{1,500}$", url):
        raise mdb.ValidationError("推送地址必须以 http:// 或 https:// 开头")
    return url


def save_settings(conn, data):
    """Admin settings form. The inbound token is created / revoked through token_action(), never here."""
    cfg = load_settings(conn)
    if "sla" in data and isinstance(data["sla"], dict):
        for p in PRIORITIES:
            v = data["sla"].get(p)
            if isinstance(v, list) and len(v) == 2:
                try:
                    r, s = int(v[0]), int(v[1])
                except (TypeError, ValueError):
                    raise mdb.ValidationError("%s 的 SLA 时间必须是整数（分钟）" % p)
                if not (1 <= r <= 100000 and 1 <= s <= 100000) or r > s:
                    raise mdb.ValidationError("%s 的 SLA：响应时间与解决时间为 1–100000 分钟，且响应不能晚于解决" % p)
                cfg["sla"][p] = [r, s]
    if isinstance(data.get("auto"), dict):
        a = data["auto"]
        au = cfg["auto"]
        if "enabled" in a:
            au["enabled"] = bool(a["enabled"])
        if "levels" in a:
            lv = [x for x in a["levels"] or [] if x in ("crit", "warn")]
            au["levels"] = lv or ["crit"]
        if isinstance(a.get("priority"), dict):
            for k in ("crit", "warn"):
                if a["priority"].get(k) in PRIORITIES:
                    au["priority"][k] = a["priority"][k]
        if "auto_resolve" in a:
            au["auto_resolve"] = bool(a["auto_resolve"])
        if "assignee" in a:
            au["assignee"] = _text(a["assignee"], 40, "默认处理人")
    if isinstance(data.get("inbound"), dict) and "enabled" in data["inbound"]:
        cfg["inbound"]["enabled"] = bool(data["inbound"]["enabled"])
        if cfg["inbound"]["enabled"] and not cfg["inbound"]["token_hash"]:
            raise mdb.ValidationError("请先生成对接令牌")
    if isinstance(data.get("outbound"), dict):
        o, ob = data["outbound"], cfg["outbound"]
        if "url" in o:
            ob["url"] = clean_url(o["url"])
        if o.get("secret"):
            s = str(o["secret"])
            if len(s) < 16 or len(s) > 200:
                raise mdb.ValidationError("签名密钥为 16–200 个字符")
            ob["secret"] = s
        if o.get("clear_secret"):
            ob["secret"] = ""
        if "events" in o:
            ob["events"] = [x for x in o["events"] or [] if x in EVENTS_OUT]
        if "verify" in o:
            ob["verify"] = bool(o["verify"])
        if "enabled" in o:
            ob["enabled"] = bool(o["enabled"])
        if ob["enabled"] and not ob["url"]:
            raise mdb.ValidationError("请填写推送地址")
    _store(conn, cfg)
    return cfg


def token_action(conn, action):
    """'create' returns the new token (shown once); 'revoke' removes it."""
    cfg = load_settings(conn)
    if action == "revoke":
        cfg["inbound"].update({"token_id": "", "token_hash": "", "token_hint": "", "enabled": False, "created_at": 0})
        _store(conn, cfg)
        return None
    tid, sec = secrets.token_hex(6), secrets.token_urlsafe(32)
    token = "tkt_%s_%s" % (tid, sec)
    cfg["inbound"].update({"token_id": tid, "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                           "token_hint": token[-4:], "created_at": int(time.time()), "enabled": True})
    _store(conn, cfg)
    return token


def authenticate(conn, header, ip=""):
    """Inbound API: 'Bearer tkt_…'. Returns True or raises mdb.ValidationError('…') with code in .code."""
    m = re.match(r"^Bearer\s+(\S+)$", str(header or ""))
    tok = m.group(1) if m else ""
    cfg = load_settings(conn)
    i = cfg["inbound"]
    if not TOKEN_RE.match(tok) or not i["enabled"] or not i["token_hash"] or \
            not hmac.compare_digest(hashlib.sha256(tok.encode()).hexdigest(), i["token_hash"]):
        return False
    try:                                              # 2.28: 对外 API 总开关与来源限制
        import apiadmin
        ok, why = apiadmin.allowed(conn, ip)
        if not ok:
            raise mdb.ValidationError(why)
    except mdb.ValidationError:
        raise
    except Exception:
        pass
    now = int(time.time())
    with _lock:
        if len(_calls) > 256:                     # 2.51.2：清掉早已过窗口的计数
            for k in [k for k, v in _calls.items() if now - v[0] > 120]:
                _calls.pop(k, None)
        w = _calls.get(i["token_id"])
        if not w or now - w[0] >= 60:
            w = _calls[i["token_id"]] = [now, 0]
        w[1] += 1
        if w[1] > CALLS_PER_MIN:
            raise mdb.ValidationError("调用过于频繁（每分钟最多 %d 次）" % CALLS_PER_MIN)
    if now - i["last_used"] > 60:
        cfg["inbound"]["last_used"] = now
        _store(conn, cfg)
    return True


# ------------------------------------------------------------------ tickets
def _text(v, n, what, required=False):
    s = _CTRL.sub("", str(v if v is not None else "")).strip()
    if required and not s:
        raise mdb.ValidationError("请填写%s" % what)
    if len(s) > n:
        raise mdb.ValidationError("%s不能超过 %d 个字" % (what, n))
    return s


def _long(v, n, what):
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(v if v is not None else "")).strip()
    if len(s) > n:
        raise mdb.ValidationError("%s不能超过 %d 个字" % (what, n))
    return s


def _row(r, public=False):
    d = dict(r)
    if public:
        for k in ("descr", "resolution", "external_url", "reporter"):
            d.pop(k, None)
    d["open"] = d["status"] in OPEN
    now = time.time()
    d["overdue"] = bool(d["open"] and d["resolve_due"] and now > d["resolve_due"])
    d["respond_overdue"] = bool(d["status"] == "new" and d["respond_due"] and now > d["respond_due"])
    return d


def get(conn, ref):
    ensure_schema(conn)
    if isinstance(ref, int) or str(ref).isdigit():
        r = conn.execute("SELECT * FROM tickets WHERE id=?", (int(ref),)).fetchone()
    else:
        r = conn.execute("SELECT * FROM tickets WHERE no=?", (str(ref),)).fetchone()
    return r


def visible(scope, r, servers=None):
    """Scoped accounts see tickets without a target, and tickets about servers / sites they can see."""
    if scope is None or getattr(scope, "everything", False):
        return True
    if not r["target"]:
        return not getattr(scope, "strict", False)                   # group screens: only tickets about their objects
    if servers is None:
        return True
    return r["target"] in servers


def _next_no(conn, category, now):
    prefix = "%s-%s-" % (CATEGORIES[category][0], time.strftime("%Y%m%d", time.localtime(now)))
    r = conn.execute("SELECT no FROM tickets WHERE no LIKE ? ORDER BY no DESC LIMIT 1", (prefix + "%",)).fetchone()
    n = int(r["no"].rsplit("-", 1)[1]) + 1 if r else 1
    return prefix + "%03d" % n


def _event(conn, tid, username, kind, text, now=None):
    conn.execute("INSERT INTO ticket_events(ticket_id, ts, username, kind, text) VALUES(?,?,?,?,?)",
                 (tid, int(now or time.time()), username or "", kind, str(text or "")[:4000]))


def clean_fields(data, partial=False):
    out = {}
    if "title" in data or not partial:
        out["title"] = _text(data.get("title"), 120, "工单标题", required=True)
    if "descr" in data:
        out["descr"] = _long(data.get("descr"), 8000, "问题描述")
    for k, opts, what in (("category", CATEGORIES, "类别"), ("priority", PRIORITIES, "优先级"), ("status", STATUSES, "状态")):
        if k in data and data[k] not in (None, ""):
            if data[k] not in opts:
                raise mdb.ValidationError("%s无效：%s（可选 %s）" % (what, str(data[k])[:20], "、".join(opts)))
            out[k] = data[k]
    for k, n, what in (("assignee", 40, "处理人"), ("target", 64, "关联对象")):
        if k in data:
            out[k] = _text(data.get(k), n, what)
    if "resolution" in data:
        out["resolution"] = _long(data.get("resolution"), 4000, "处理结果")
    if "external_id" in data:
        v = str(data.get("external_id") or "").strip()
        if v and not RE_EXT.match(v):
            raise mdb.ValidationError("external_id 只能包含字母、数字和 . : # / @ + - _（最多 80 个字符）")
        out["external_id"] = v
    if "external_url" in data:
        v = str(data.get("external_url") or "").strip()
        if v and not re.match(r"^https?://\S{1,500}$", v):
            raise mdb.ValidationError("external_url 必须是 http(s) 地址")
        out["external_url"] = v
    return out


def create(conn, data, username, source="manual", alert_key="", push=True):
    ensure_schema(conn)
    f = clean_fields(data)
    cfg = load_settings(conn)
    now = int(time.time())
    cat = f.get("category") or "incident"
    pri = f.get("priority") or "P3"
    status = f.get("status") or "new"
    sla = cfg["sla"][pri]
    with _no_lock:
        no = _next_no(conn, cat, now)
        cur = conn.execute(
            "INSERT INTO tickets(no,title,descr,category,priority,status,target,assignee,reporter,source,external_id,"
            "external_url,alert_key,resolution,created_at,updated_at,responded_at,resolved_at,closed_at,respond_due,resolve_due) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (no, f["title"], f.get("descr", ""), cat, pri, status, f.get("target", ""), f.get("assignee", ""), username,
             source, f.get("external_id", ""), f.get("external_url", ""), alert_key, f.get("resolution", ""), now, now,
             now if status != "new" else 0, now if status in ("resolved", "closed") else 0,
             now if status == "closed" else 0, now + sla[0] * 60, now + sla[1] * 60))
        tid = cur.lastrowid
        _event(conn, tid, username, "created", "%s创建工单（%s %s）" % (SOURCES.get(source, source) + "：" if source != "manual" else "",
                                                                  pri, CATEGORIES[cat][1]), now)
        if data.get("comment"):
            _event(conn, tid, username, "comment", _long(data["comment"], 4000, "备注"), now)
        conn.commit()
    r = get(conn, tid)
    if push and source != "api":
        push_event(conn, "created", r, {})
    return r


def update(conn, ref, data, username, source="manual", push=True):
    """Change fields and / or add a comment. Returns (row, changes)."""
    ensure_schema(conn)
    r = get(conn, ref)
    if not r:
        raise mdb.ValidationError("工单不存在")
    f = clean_fields(data, partial=True)
    now = int(time.time())
    changes, sets = {}, {}
    for k, v in f.items():
        if v != r[k]:
            changes[k] = [r[k], v]
            sets[k] = v
    if "priority" in sets:
        sla = load_settings(conn)["sla"][sets["priority"]]
        sets["respond_due"], sets["resolve_due"] = r["created_at"] + sla[0] * 60, r["created_at"] + sla[1] * 60
    st = sets.get("status")
    if st:
        if st != "new" and not r["responded_at"]:
            sets["responded_at"] = now
        if st in ("resolved", "closed") and not r["resolved_at"]:
            sets["resolved_at"] = now
        if st == "closed":
            sets["closed_at"] = now
        if st in OPEN:
            sets["resolved_at"], sets["closed_at"] = 0, 0
    elif ("assignee" in sets or data.get("comment")) and r["status"] == "new" and not r["responded_at"] and source != "alert":
        sets["responded_at"] = now                       # first human touch counts as the response
    comment = _long(data.get("comment"), 4000, "备注") if data.get("comment") else ""
    if not sets and not comment:
        return r, {}
    if sets:
        sets["updated_at"] = now
        conn.execute("UPDATE tickets SET %s WHERE id=?" % ", ".join("%s=?" % k for k in sets), list(sets.values()) + [r["id"]])
    for k, (a, b) in changes.items():
        if k == "status":
            _event(conn, r["id"], username, "status", "状态：%s → %s" % (STATUSES.get(a, a), STATUSES.get(b, b)), now)
        elif k == "assignee":
            _event(conn, r["id"], username, "assign", "处理人：%s → %s" % (a or "未分配", b or "未分配"), now)
        elif k == "priority":
            _event(conn, r["id"], username, "priority", "优先级：%s → %s" % (a, b), now)
        elif k in ("title", "descr", "category", "target", "resolution"):
            _event(conn, r["id"], username, "edit", "修改了%s" % {"title": "标题", "descr": "描述", "category": "类别",
                                                              "target": "关联对象", "resolution": "处理结果"}[k], now)
        elif k in ("external_id", "external_url"):
            _event(conn, r["id"], username, "sync", "外部系统编号：%s" % (f.get("external_id") or r["external_id"]), now)
    if comment:
        _event(conn, r["id"], username, "comment", comment, now)
        if not sets:
            conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (now, r["id"]))
    conn.commit()
    r2 = get(conn, r["id"])
    if push and source != "api":
        ev = "closed" if st == "closed" else "resolved" if st == "resolved" else "updated" if changes else "commented"
        push_event(conn, ev, r2, dict({k: v for k, v in changes.items() if k != "descr"}, **({"comment": comment} if comment else {})))
    return r2, changes


def delete(conn, ref):
    r = get(conn, ref)
    if not r:
        return 0
    conn.execute("DELETE FROM ticket_events WHERE ticket_id=?", (r["id"],))
    conn.execute("DELETE FROM tickets WHERE id=?", (r["id"],))
    conn.commit()
    return 1


def events_of(conn, tid):
    return [dict(e) for e in conn.execute("SELECT ts, username, kind, text FROM ticket_events WHERE ticket_id=? ORDER BY ts, id",
                                          (tid,))]


def list_tickets(conn, status="open", q="", priority="", assignee=None, limit=200, since=0, scope=None, servers=None):
    ensure_schema(conn)
    where, args = [], []
    if status == "open":
        where.append("status IN ('new','processing','pending')")
    elif status in STATUSES:
        where.append("status=?")
        args.append(status)
    if priority in PRIORITIES:
        where.append("priority=?")
        args.append(priority)
    if assignee is not None:
        where.append("assignee=?")
        args.append(assignee)
    if since:
        where.append("updated_at>=?")
        args.append(int(since))
    if q:                                                             # 2.52.1：% 和 _ 按字面匹配
        where.append("(no LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR external_id LIKE ? ESCAPE '\\' OR assignee LIKE ? ESCAPE '\\')")
        lk = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        args += [lk] * 4
    sql = "SELECT * FROM tickets" + (" WHERE " + " AND ".join(where) if where else "") + \
        " ORDER BY CASE WHEN status IN ('new','processing','pending') THEN 0 ELSE 1 END, priority, created_at DESC LIMIT ?"
    rows = conn.execute(sql, args + [max(1, min(int(limit), 1000))]).fetchall()
    return [_row(r) for r in rows if visible(scope, r, servers)]


def counts(conn, scope=None, servers=None):
    """2.52.1：按可见范围计数（原来是全库计数，分组管理员的状态按钮数字比列表多）。"""
    ensure_schema(conn)
    if scope is None or getattr(scope, "everything", False):
        return {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) AS n FROM tickets GROUP BY status")}
    out = {}
    for r in conn.execute("SELECT status, target, COUNT(*) AS n FROM tickets GROUP BY status, target"):
        if visible(scope, r, servers):
            out[r["status"]] = out.get(r["status"], 0) + r["n"]
    return out


def summary(conn, scope=None, public=False):
    """Ticket figures for the big screens."""
    ensure_schema(conn)
    now = int(time.time())
    servers = None
    if scope is not None and not getattr(scope, "everything", False):
        import groups as grp
        servers = set(grp.visible_server_ids(conn, scope)) | {"site:%d" % i for i in grp.visible_site_ids(conn, scope)}
    rows = [r for r in conn.execute("SELECT * FROM tickets WHERE status IN ('new','processing','pending') OR updated_at>=?",
                                    (now - 30 * 86400,)) if visible(scope, r, servers)]
    by_status = {k: 0 for k in STATUSES}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    lt = time.localtime(now)
    today = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
    done = [r for r in rows if r["resolved_at"] and r["resolved_at"] >= now - 30 * 86400]
    mttr = round(sum(r["resolved_at"] - r["created_at"] for r in done) / len(done) / 60.0, 1) if done else None
    sla = {}
    for p in PRIORITIES:
        ds = [r for r in done if r["priority"] == p]
        if ds:
            sla[p] = round(100.0 * sum(1 for r in ds if not r["resolve_due"] or r["resolved_at"] <= r["resolve_due"]) / len(ds), 1)
    all_ok = [r for r in done]
    sla_all = round(100.0 * sum(1 for r in all_ok if not r["resolve_due"] or r["resolved_at"] <= r["resolve_due"]) / len(all_ok), 1) \
        if all_ok else None
    open_ = sorted([r for r in rows if r["status"] in OPEN], key=lambda r: (r["priority"], -r["created_at"]))
    top = open_[0] if open_ else None
    timeline = []
    if top:
        timeline = [{"ts": e["ts"], "kind": e["kind"], "user": "" if public else e["username"], "text": e["text"]}
                    for e in conn.execute("SELECT * FROM ticket_events WHERE ticket_id=? ORDER BY ts, id", (top["id"],))][-12:]
    return {"open": len(open_), "by_status": by_status, "today": sum(1 for r in rows if r["created_at"] >= today),
            "resolved_today": sum(1 for r in rows if r["resolved_at"] >= today), "mttr": mttr, "sla": sla, "sla_all": sla_all,
            "overdue": sum(1 for r in open_ if r["resolve_due"] and now > r["resolve_due"]),
            "unassigned": sum(1 for r in open_ if not r["assignee"]),
            "items": [_brief(r, public) for r in open_[:40]],
            "recent": [_brief(r, public) for r in sorted(rows, key=lambda r: -r["updated_at"])[:40]],
            "top": dict(_brief(top, public), timeline=timeline) if top else None}


def _brief(r, public):
    now = time.time()
    return {"no": r["no"], "title": r["title"], "priority": r["priority"], "status": r["status"], "category": r["category"],
            "assignee": r["assignee"], "target": r["target"], "source": r["source"], "created_at": r["created_at"],
            "updated_at": r["updated_at"], "overdue": bool(r["status"] in OPEN and r["resolve_due"] and now > r["resolve_due"])}


def recent_events(conn, since, limit, public, targets=None, strict=False):
    """targets: ids the viewer may see (None = everything); strict: leave out tickets without a target."""
    ensure_schema(conn)
    out = []
    for e in conn.execute("SELECT e.ts, e.kind, e.text, e.username, t.no, t.title, t.priority, t.target FROM ticket_events e "
                          "JOIN tickets t ON t.id=e.ticket_id WHERE e.ts>=? AND e.kind IN ('created','status','assign') "
                          "ORDER BY e.ts DESC LIMIT ?", (since, limit * 5)):
        if targets is not None and (e["target"] not in targets if (e["target"] or strict) else False):
            continue
        if len(out) >= limit:
            break
        out.append({"ts": e["ts"], "lv": "ticket", "kind": "ticket", "target": e["no"],
                    "t": "%s · %s" % (e["title"][:40], e["text"][:80]), "title": e["title"][:40], "text": e["text"][:80]})
    return out


# ------------------------------------------------------------------ alerts → tickets
def from_alerts(fired, resolved, names):
    """Called by alerts.run_notifications after each cycle.
    fired: [(sid, key, lv, text, silenced)], resolved: [(sid, key, text)]."""
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        cfg = load_settings(conn)
        a = cfg["auto"]
        if not a["enabled"]:
            return 0
        n = 0
        for sid, key, lv, text, silenced in fired:
            if silenced or lv not in a["levels"]:
                continue
            ak = "%s|%s" % (sid, key)
            if conn.execute("SELECT 1 FROM tickets WHERE alert_key=? AND status IN ('new','processing','pending')", (ak,)).fetchone():
                continue
            name = names.get(sid, sid)
            create(conn, {"title": ("[%s] %s" % (name, text))[:120], "descr": "告警自动生成。\n对象：%s（%s）\n告警：%s" % (name, sid, text),
                          "priority": a["priority"].get(lv, "P3"), "category": "incident", "target": sid,
                          "assignee": a["assignee"]}, "system", source="alert", alert_key=ak)
            n += 1
        for sid, key, text in resolved:
            ak = "%s|%s" % (sid, key)
            for r in conn.execute("SELECT * FROM tickets WHERE alert_key=? AND status IN ('new','processing','pending')", (ak,)).fetchall():
                if a["auto_resolve"] and r["status"] == "new":
                    update(conn, r["id"], {"status": "resolved", "resolution": "告警已恢复，系统自动解决",
                                           "comment": "告警已恢复：%s" % text}, "system", source="alert")
                else:
                    update(conn, r["id"], {"comment": "告警已恢复：%s（工单仍在处理，请确认后关闭）" % text}, "system", source="alert")
        return n
    finally:
        conn.close()


# ------------------------------------------------------------------ outbound webhook
def payload(event, r, changes, site=""):
    t = {k: r[k] for k in ("no", "title", "descr", "category", "priority", "status", "target", "assignee", "reporter", "source",
                           "external_id", "external_url", "resolution", "created_at", "updated_at", "resolved_at", "closed_at",
                           "respond_due", "resolve_due")}
    return {"event": "ticket." + event, "ts": int(time.time()), "platform": site, "ticket": t, "changes": changes}


def sign(secret, body):
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


SITE = [""]


def push_event(conn, event, r, changes):
    cfg = load_settings(conn)["outbound"]
    if not cfg["enabled"] or not cfg["url"] or event not in cfg["events"] or not r:
        return False
    body = json.dumps(payload(event, r, changes, SITE[0]), ensure_ascii=False).encode("utf-8")
    threading.Thread(target=_send, args=(cfg, event, body, r["id"]), daemon=True).start()
    return True


def _send(cfg, event, body, tid):
    ok, status = post(cfg, event, body)
    conn = mdb.connect()
    try:
        c = load_settings(conn)
        c["outbound"]["last_status"] = status
        c["outbound"]["last_at"] = int(time.time())
        _store(conn, c)
        if not ok:
            _event(conn, tid, "system", "sync", "推送到外部工单系统失败：%s" % status)
            conn.commit()
    finally:
        conn.close()


def post(cfg, event, body, timeout=8):
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "server-monitor/%s" % mdb.VERSION,
               "X-Monitor-Event": "ticket." + event}
    if cfg.get("secret"):
        headers["X-Monitor-Signature"] = sign(cfg["secret"], body)
    req = urllib.request.Request(cfg["url"], data=body, headers=headers, method="POST")
    ctx = None
    if cfg["url"].startswith("https://") and not cfg.get("verify", True):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return 200 <= resp.status < 300, "HTTP %d" % resp.status
    except urllib.error.HTTPError as e:
        return False, "HTTP %d" % e.code
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, str(e)[:120])


def test_push(conn):
    cfg = load_settings(conn)["outbound"]
    if not cfg["url"]:
        return False, "请先填写推送地址"
    body = json.dumps({"event": "ticket.test", "ts": int(time.time()), "platform": SITE[0],
                       "ticket": {"no": "TEST-00000000-000", "title": "推送测试", "status": "new"}, "changes": {}},
                      ensure_ascii=False).encode("utf-8")
    ok, status = post(cfg, "test", body)
    c = load_settings(conn)
    c["outbound"]["last_status"], c["outbound"]["last_at"] = status, int(time.time())
    _store(conn, c)
    return ok, status


# ------------------------------------------------------------------ on-call
def clean_shift(data):
    out = {"name": _text(data.get("name"), 40, "值班人员", required=True), "role": _text(data.get("role"), 40, "岗位"),
           "contact": _text(data.get("contact"), 60, "联系方式"), "username": _text(data.get("username"), 64, "平台账号"),
           "note": _text(data.get("note"), 200, "备注")}
    try:
        out["start"] = int(data.get("start") or 0)
        out["end"] = int(data.get("end") or 0)
    except (TypeError, ValueError):
        raise mdb.ValidationError("开始 / 结束时间无效")
    if out["end"] and out["start"] and out["end"] <= out["start"]:
        raise mdb.ValidationError("结束时间必须晚于开始时间")
    return out


def list_oncall(conn, include_past=False):
    ensure_schema(conn)
    now = int(time.time())
    q = "SELECT * FROM oncall" + ("" if include_past else " WHERE end=0 OR end>?") + " ORDER BY start, id"
    rows = conn.execute(q, () if include_past else (now,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["now"] = (not r["start"] or r["start"] <= now) and (not r["end"] or now < r["end"])
        out.append(d)
    return out


def save_shift(conn, sid, data, source="manual"):
    ensure_schema(conn)
    d = clean_shift(data)
    if sid:
        n = conn.execute("UPDATE oncall SET name=?, role=?, contact=?, username=?, start=?, end=?, note=? WHERE id=?",
                         (d["name"], d["role"], d["contact"], d["username"], d["start"], d["end"], d["note"], int(sid))).rowcount
        if not n:
            raise mdb.ValidationError("值班记录不存在")
    else:
        if conn.execute("SELECT COUNT(*) FROM oncall").fetchone()[0] >= 500:
            raise mdb.ValidationError("值班记录最多 500 条，请先删除过期记录")
        sid = conn.execute("INSERT INTO oncall(name,role,contact,username,start,end,note,source,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                           (d["name"], d["role"], d["contact"], d["username"], d["start"], d["end"], d["note"], source,
                            int(time.time()))).lastrowid
    conn.commit()
    return sid


def delete_shift(conn, sid):
    n = conn.execute("DELETE FROM oncall WHERE id=?", (int(sid),)).rowcount
    conn.commit()
    return n


def replace_api_roster(conn, items):
    """Inbound API: replace every shift that came from the external system."""
    ensure_schema(conn)
    if not isinstance(items, list) or len(items) > 200:
        raise mdb.ValidationError("items 必须是列表（最多 200 条）")
    clean = [clean_shift(x if isinstance(x, dict) else {}) for x in items]
    conn.execute("DELETE FROM oncall WHERE source='api'")
    now = int(time.time())
    for d in clean:
        conn.execute("INSERT INTO oncall(name,role,contact,username,start,end,note,source,created_at) VALUES(?,?,?,?,?,?,?,'api',?)",
                     (d["name"], d["role"], d["contact"], d["username"], d["start"], d["end"], d["note"], now))
    conn.commit()
    return len(clean)


def oncall_now(conn, contacts=True):
    """Who is on duty now, plus the open ticket each one is handling (for the big screens)."""
    ensure_schema(conn)
    now = int(time.time())
    people = [r for r in list_oncall(conn) if r["now"]]
    out = []
    for r in people:
        keys = [k for k in (r["username"], r["name"]) if k]
        t = None
        if keys:
            t = conn.execute("SELECT no, title, priority, status FROM tickets WHERE assignee IN (%s) AND status IN "
                             "('new','processing','pending') ORDER BY priority, created_at LIMIT 1" % ",".join("?" * len(keys)),
                             keys).fetchone()
        out.append({"name": r["name"], "role": r["role"], "contact": r["contact"] if contacts else "",
                    "end": r["end"], "ticket": dict(t) if t else None})
    upcoming = [{"name": r["name"], "role": r["role"], "start": r["start"]} for r in list_oncall(conn)
                if not r["now"] and r["start"] > now][:5]
    return {"now": out, "upcoming": upcoming}


def cleanup(conn, days):
    """Retention: closed tickets older than `days` (storage.py)."""
    ensure_schema(conn)
    cut = int(time.time()) - days * 86400
    ids = [r[0] for r in conn.execute("SELECT id FROM tickets WHERE status='closed' AND closed_at<?", (cut,))]
    for i in ids:
        conn.execute("DELETE FROM ticket_events WHERE ticket_id=?", (i,))
    conn.execute("DELETE FROM tickets WHERE status='closed' AND closed_at<?", (cut,))
    conn.execute("DELETE FROM oncall WHERE end>0 AND end<?", (cut,))
    return len(ids)
