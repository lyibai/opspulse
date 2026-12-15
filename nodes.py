# -*- coding: utf-8 -*-
"""
2.0: remote collector nodes (central side).

A collector node is a small service (node.py) installed at a site or network segment. It collects the objects
assigned to it with the same collector code as the central server and uploads the results over HTTPS; when the link
is down it keeps them in a local spool and uploads them in order once the link is back. The central server no longer
connects to those objects itself.

  servers.node            id of the node that collects the object ("" = the central collector)
  collector_nodes         id, name, token hash (SHA-256), enabled, last contact, IP, version, backlog, public key ...

Node API (token in "Authorization: Bearer <token>", HTTPS through Nginx):
  GET  /api/node/assignments   objects of this node (full rows incl. SNMP / device secrets) and device templates
  POST /api/node/results       {"version", "backlog", "pubkey", "hostkeys": {sid: fingerprint}, "results": [...]}
                               every result: {"sid", "ts", "ok", "data", "error"}; gzip request bodies accepted

Tokens are shown once when a node is created or its token is renewed; only their SHA-256 is stored.
Standard library only.
"""
import hashlib
import hmac
import json
import re
import secrets
import time

import monitor_db as mdb

ONLINE_SECS = 180             # a node is online when it reported within the last 3 minutes
RE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
MAX_RESULTS = 5000            # per upload
MAX_DATA = 512 * 1024         # per result (JSON text)


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS collector_nodes (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '', created_at INTEGER, last_seen INTEGER NOT NULL DEFAULT 0, last_ip TEXT NOT NULL DEFAULT '',
        version TEXT NOT NULL DEFAULT '', backlog INTEGER NOT NULL DEFAULT 0, pubkey TEXT NOT NULL DEFAULT '',
        received INTEGER NOT NULL DEFAULT 0, hostkeys TEXT NOT NULL DEFAULT '{}')""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(servers)").fetchall()]
    if "node" not in cols:
        conn.execute("ALTER TABLE servers ADD COLUMN node TEXT NOT NULL DEFAULT ''")


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token():
    return "opn_" + secrets.token_urlsafe(32)


def clean_id(v):
    v = str(v or "").strip().lower()
    if not RE_ID.match(v):
        raise mdb.ValidationError("节点 ID 只能用小写字母、数字和短横线，1–32 个字符，以字母或数字开头")
    return v


def create(conn, nid, name, note=""):
    nid = clean_id(nid)
    name = str(name or "").strip()[:60] or nid
    if conn.execute("SELECT 1 FROM collector_nodes WHERE id=?", (nid,)).fetchone():
        raise mdb.ValidationError("节点 %s 已存在" % nid)
    tok = new_token()
    conn.execute("INSERT INTO collector_nodes(id, name, token_hash, enabled, note, created_at) VALUES(?,?,?,?,?,?)",
                 (nid, name, _hash(tok), 1, str(note or "")[:200], int(time.time())))
    return nid, tok


def rotate(conn, nid):
    tok = new_token()
    n = conn.execute("UPDATE collector_nodes SET token_hash=? WHERE id=?", (_hash(tok), nid)).rowcount
    if not n:
        raise mdb.ValidationError("节点不存在")
    return tok


def update(conn, nid, data):
    row = get(conn, nid)
    if not row:
        raise mdb.ValidationError("节点不存在")
    name = str(data.get("name", row["name"]) or "").strip()[:60] or nid
    note = str(data.get("note", row["note"]) or "")[:200]
    enabled = 1 if data.get("enabled", bool(row["enabled"])) in (True, 1, "1", "true") else 0
    conn.execute("UPDATE collector_nodes SET name=?, note=?, enabled=? WHERE id=?", (name, note, enabled, nid))


def delete(conn, nid):
    """Removes the node; its objects go back to the central collector."""
    conn.execute("UPDATE servers SET node='' WHERE node=?", (nid,))
    return conn.execute("DELETE FROM collector_nodes WHERE id=?", (nid,)).rowcount


def get(conn, nid):
    r = conn.execute("SELECT * FROM collector_nodes WHERE id=?", (nid,)).fetchone()
    return dict(r) if r else None


def authenticate(conn, token):
    """The enabled node owning this token, or None (constant-time comparison of the hashes)."""
    if not token or not token.startswith("opn_"):
        return None
    h = _hash(token)
    for r in conn.execute("SELECT * FROM collector_nodes WHERE enabled=1").fetchall():
        if hmac.compare_digest(r["token_hash"], h):
            return dict(r)
    return None


def is_online(row, now=None):
    return bool(row and row.get("enabled") and (int(now or time.time()) - int(row.get("last_seen") or 0)) <= ONLINE_SECS)


def list_nodes(conn, now=None):
    now = int(now or time.time())
    counts = {r[0]: r[1] for r in conn.execute("SELECT node, COUNT(*) FROM servers WHERE node<>'' GROUP BY node")}
    out = []
    for r in conn.execute("SELECT * FROM collector_nodes ORDER BY id").fetchall():
        d = dict(r)
        d.pop("token_hash", None)
        try:
            d["hostkeys"] = json.loads(d.get("hostkeys") or "{}")
        except ValueError:
            d["hostkeys"] = {}
        d["objects"] = counts.get(d["id"], 0)
        d["online"] = is_online(d, now)
        out.append(d)
    return out


def offline_map(conn, now=None):
    """{node id: node name} of nodes that are enabled but have not reported within ONLINE_SECS (never-seen nodes too)."""
    now = int(now or time.time())
    return {r["id"]: r["name"] for r in conn.execute("SELECT id, name, enabled, last_seen FROM collector_nodes").fetchall()
            if r["enabled"] and now - int(r["last_seen"] or 0) > ONLINE_SECS}


def check_node(conn, nid):
    nid = str(nid or "").strip()
    if not nid:
        return ""
    if not conn.execute("SELECT 1 FROM collector_nodes WHERE id=?", (nid,)).fetchone():
        raise mdb.ValidationError("采集节点不存在：%s" % nid)
    return nid


def assignments(conn, node, allowed):
    """Rows the node needs to collect: full server rows (secrets included - the node must reach the devices) of the
    enabled objects assigned to it that the licence allows, and the device templates they use."""
    servers = [s for s in allowed if (s.get("node") or "") == node["id"]]
    tids = set()
    for s in servers:
        try:
            t = json.loads(s.get("snmp") or "{}").get("template")
        except ValueError:
            t = None
        if t:
            tids.add(t)
    templates = []
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(templates)").fetchall()]
        if cols and tids:
            q = "SELECT * FROM templates WHERE id IN (%s)" % ",".join("?" * len(tids))
            templates = [dict(r) for r in conn.execute(q, sorted(tids)).fetchall()]
    except Exception:
        templates = []
    keep = ("id", "name", "conn_type", "host", "port", "user", "jump", "enabled", "sort", "note", "notify", "snmp",
            "group_id", "watch", "created_at", "updated_at")
    out = []
    for s in servers:
        row = {k: s.get(k) for k in keep}
        if row.get("snmp"):                    # 2.0.2: SNMP community / device password are sealed at rest (vault.key stays
            row["snmp"] = json.dumps(mdb.snmp_of(s), ensure_ascii=False)   # on the central server); the node gets them opened
        out.append(row)
    return {"node": node["id"], "servers": out, "templates": templates,
            "interval": 300, "now": int(time.time())}


def ingest(conn, node, body, ip=""):
    """Store uploaded results of this node. Returns (stored, rejected). Results for objects that are not (or no longer)
    assigned to the node are rejected, so a node can never write data for other objects."""
    mine = {r[0] for r in conn.execute("SELECT id FROM servers WHERE node=? AND enabled=1", (node["id"],)).fetchall()}
    results = body.get("results") or []
    if not isinstance(results, list) or len(results) > MAX_RESULTS:
        raise mdb.ValidationError("results 必须是列表，每次最多 %d 条" % MAX_RESULTS)
    now = int(time.time())
    stored, rejected, latest = 0, 0, 0
    for x in results:
        if not isinstance(x, dict):
            rejected += 1
            continue
        sid = str(x.get("sid") or "")
        try:
            ts = int(x.get("ts") or 0)
        except (TypeError, ValueError):
            ts = 0
        if sid not in mine or not (now - 40 * 86400 < ts <= now + 300):
            rejected += 1
            continue
        ok = 1 if x.get("ok") else 0
        data = x.get("data") if ok else None
        if data is not None and not isinstance(data, dict):
            rejected += 1
            continue
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) if data else None
        if text and len(text) > MAX_DATA:
            rejected += 1
            continue
        err = None if ok else str(x.get("error") or "采集失败")[:500]
        conn.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)",
                     (ts, sid, ok, text, err, mdb.trend_metrics(data) if data else None))
        stored += 1
        latest = max(latest, ts)
    hk = body.get("hostkeys") if isinstance(body.get("hostkeys"), dict) else None
    try:
        backlog = max(0, int(body.get("backlog") or 0))
    except (TypeError, ValueError):
        backlog = 0
    sets = ["last_seen=?", "last_ip=?", "version=?", "backlog=?", "received=received+?"]
    args = [now, str(ip)[:64], str(body.get("version") or "")[:20], backlog, stored]
    if body.get("pubkey"):
        sets.append("pubkey=?")
        args.append(str(body["pubkey"])[:800])
    if hk is not None:
        sets.append("hostkeys=?")
        args.append(json.dumps({str(k)[:64]: str(v)[:200] for k, v in list(hk.items())[:20000]}))
    conn.execute("UPDATE collector_nodes SET %s WHERE id=?" % ", ".join(sets), args + [node["id"]])
    if stored:
        mdb.set_meta(conn, "last_cycle", str(now))
    return stored, rejected
