#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Monitor web console: login, monitoring APIs, server management, account management, audit log.

Roles
  admin   everything, incl. the full interactive web terminal (when enabled)
  viewer  read-only monitoring (latest / history / service detail), read-only terminal commands (when enabled),
          and changing their own password

Bootstrap
  When the users table is empty, the account MONITOR_USER / MONITOR_PASS (environment) is created as admin.
  After that the environment password is no longer used; manage accounts in the console.
  Session signing key: MONITOR_SECRET, or a random key generated once into secret.key (mode 600).

Compatibility: Python 3.6+ standard library only.
"""
import base64
import zlib
from collections import OrderedDict
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, unquote, urlsplit

import agentapi
import apiadmin
import licensing
import ai
import aiops
import autoai
import alerts
import analysis
import apicache
import baseline
import branding
import secscan
import secsched
import storage
import screens
import tickets
import groups as grp
import history
import appdiscover
import customize
import diag
import guide
import hostagent
import dbtemplates
import snmp_probe
import mfa
import nodes
import aifiles
import aigrants
import clouds
import clouds.base
import cloudmon
import demo
import sso
import saml
import ldapauth
import radius
import reports
import rollup
import twin
import vault
import sites as sitesmod
import slo
import webauthn
import logstore
import pdfreport
import reportdefs
import configcode
import restorecheck
import scim
import ha
import traces
import tuning
import tenants
import monitor_db as mdb
import netcli
import netdiscover
import services
import terminal
import upgrade
import uploads

TENANT_ADMIN_READ = ("/api/admin/servers", "/api/admin/sites", "/api/admin/users", "/api/admin/groups",
                     "/api/admin/audit", "/api/admin/reports", "/api/admin/maintenance", "/api/admin/slo",
                     "/api/admin/templates", "/api/admin/db-engines", "/api/admin/traces", "/api/admin/logs")
TENANT_ADMIN_WRITE = ("/api/admin/servers", "/api/admin/sites", "/api/admin/users", "/api/admin/groups",
                      "/api/admin/reports", "/api/admin/maintenance", "/api/admin/collect-now", "/api/admin/slo",
                      "/api/admin/traces")


def enforce_tenant_admin(user, path, method):
    """租户管理员只能进入本租户资源接口，平台级设置不随 role=admin 下放。"""
    if user.get("role") != "admin" or int(user.get("tenant_id") or 0) == 0 or not path.startswith("/api/admin/"):
        return
    allowed = TENANT_ADMIN_READ if method == "GET" else TENANT_ADMIN_WRITE
    if not any(path == p or path.startswith(p + "/") for p in allowed):
        raise HttpError(403, "平台级设置仅平台管理员可用")


STATIC_DIR = os.path.join(mdb.BASE_DIR, "static")
STATIC_CACHE = {}                       # path -> ((mtime, size), bytes, gzip bytes, etag)
# 2.50: /api/latest 短缓存（按可见范围分别缓存）+ ETag。任何修改类请求都会清空；多副本部署时最多晚 LATEST_TTL 秒。
LATEST_CACHE = {}                       # scope key -> (expires, body bytes, etag)；有效期沿用下方 LATEST_TTL
LATEST_LOCK = threading.Lock()


def latest_cache_clear():
    with LATEST_LOCK:
        LATEST_CACHE.clear()
GZIP_MIN = 1024
RE_STATIC_REF = re.compile(rb'((?:src|href)=")/static/([A-Za-z0-9_][A-Za-z0-9_.-]{0,80})(")')
HTML_CACHE = {}                         # 2.51.1: html etag -> (fingerprint key, bytes, gzip bytes, etag)


def static_entry(path, ext):
    """(bytes, gzip bytes, etag) of a static file, read and compressed once per (mtime, size)."""
    st = os.stat(path)
    ent = STATIC_CACHE.get(path)
    if not ent or ent[0] != (st.st_mtime, st.st_size):        # v2.13: read and compress each file once
        with open(path, "rb") as f:
            raw = f.read()
        etag = '"%s"' % hashlib.sha1(raw).hexdigest()[:16]
        gz = gzip.compress(raw, 9) if ext in (".js", ".css", ".html", ".svg") and len(raw) > GZIP_MIN else None
        ent = STATIC_CACHE[path] = ((st.st_mtime, st.st_size), raw, gz, etag)
    return ent[1], ent[2], ent[3]


def static_version(name):
    """Content fingerprint of static/<name>, or "" when it is not a plain static file."""
    try:
        name = name.decode() if isinstance(name, bytes) else name
        ext = os.path.splitext(name)[1].lower()
        path = os.path.join(STATIC_DIR, name)
        if ext not in STATIC_TYPES or ext == ".html" or not os.path.isfile(path):
            return ""
        return static_entry(path, ext)[2].strip('"')
    except (OSError, UnicodeDecodeError):
        return ""


def versioned_html(raw):
    """2.51.1: /static/x.js in a page becomes /static/x.js?v=<fingerprint>; such URLs are cached for a year, and a
    deployment changes the fingerprint, so the browser no longer re-checks every file on each visit."""
    refs = sorted(set(m.group(2) for m in RE_STATIC_REF.finditer(raw)))
    vers = [(r, static_version(r)) for r in refs]
    key = (hashlib.sha1(raw).hexdigest(), tuple(vers))
    ent = HTML_CACHE.get(key[0])
    if ent and ent[0] == key:
        return ent[1], ent[2], ent[3]
    vmap = dict(vers)

    def sub(m):
        v = vmap.get(m.group(2))
        return m.group(1) + b"/static/" + m.group(2) + ((b"?v=" + v.encode()) if v else b"") + m.group(3)
    out = RE_STATIC_REF.sub(sub, raw)
    gz = gzip.compress(out, 9) if len(out) > GZIP_MIN else None
    etag = '"%s"' % hashlib.sha1(out).hexdigest()[:16]
    if len(HTML_CACHE) > 64:
        HTML_CACHE.clear()
    HTML_CACHE[key[0]] = (key, out, gz, etag)
    return out, gz, etag
GZIP_TYPES = ("application/json", "text/html", "text/css", "application/javascript", "text/javascript", "image/svg+xml",
              "text/plain")
SECRET_FILE = os.path.join(mdb.BASE_DIR, "secret.key")
PORT = int(os.environ.get("MONITOR_PORT", "8899"))
SESSION_COOKIE = "monitor_session"
SESSION_TTL = 12 * 3600
MAX_BODY = 64 * 1024
BRANDING_MAX_BODY = 320 * 1024          # logo (200 KB) as base64 in JSON
AI_FILE_MAX_BODY = 900 * 1024          # 1.3.2: one 600 KB piece of an AI attachment as base64 in JSON
SHARE_TTL = 30 * 86400                 # 1.4.0: a wall display stays unlocked for 30 days after entering the share password
AGENT_MAX_BODY = 1900 * 1024          # v2.17: import_config carries a whole configuration (Nginx allows 2 MB)
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml",
                ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".json": "application/json; charset=utf-8",
                ".txt": "text/plain; charset=utf-8"}
# 1.6.2: the digital twin display lives in static/twinx/ (fonts/, demo/ below it)
RE_STATIC = re.compile(r"^(twinx/(fonts/|demo/)?)?[A-Za-z0-9_-][A-Za-z0-9_.-]{0,80}$")
CSP_BASE = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; %s; base-uri 'none'; form-action 'self'")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": CSP_BASE % "frame-ancestors 'none'; frame-src 'self'",
}
TWIN_VIEW_HEADERS = {                    # the twin display may be framed by this site only (console tab, big screens)
    "X-Frame-Options": "SAMEORIGIN",
    "Content-Security-Policy": CSP_BASE % "frame-ancestors 'self'",
}


def load_secret():
    s = os.environ.get("MONITOR_SECRET", "")
    if s:
        return s
    if os.path.isfile(SECRET_FILE):
        with open(SECRET_FILE) as f:
            s = f.read().strip()
        if s:
            return s
    s = secrets.token_hex(32)
    fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(s)
    return s


SECRET = ""


def bootstrap_admin():
    conn = mdb.connect()
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        user = os.environ.get("MONITOR_USER", "admin")
        pw = os.environ.get("MONITOR_PASS", "")
        if not pw:
            raise SystemExit("账号表为空：请设置环境变量 MONITOR_PASS 作为初始管理员密码后再启动")
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) "
                     "VALUES(?,?,?,1,1,?,?)",
                     (user, mdb.hash_password(pw), "admin", "初始管理员（由环境变量创建）", int(time.time())))
        conn.commit()
        print("bootstrap admin created: %s" % user, flush=True)
    finally:
        conn.close()


# ------------------------------------------------------------------ sessions
def make_token(username, ver, sid):
    """v2.5: the token names a server-side session (table sessions), so a session can be revoked on its own."""
    expiry = str(int(time.time()) + SESSION_TTL)
    payload = "%s|%s|%s|%s" % (username, expiry, ver, sid)
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode((payload + "|" + sig).encode()).decode()


def device_label(ua):
    """Short browser · OS label from a User-Agent (for the session list and new-device notices)."""
    ua = ua or ""
    os_ = ("iPhone / iPad" if re.search(r"iPhone|iPad|iOS", ua) else "Android" if "Android" in ua else
           "Windows" if "Windows" in ua else "macOS" if "Mac OS X" in ua or "Macintosh" in ua else
           "Linux" if "Linux" in ua else "未知系统")
    br = ("Edge" if "Edg/" in ua else "微信" if "MicroMessenger" in ua else "Firefox" if "Firefox/" in ua else
          "Chrome" if "Chrome/" in ua or "CriOS" in ua else "Safari" if "Safari/" in ua else
          "命令行 / 脚本" if re.search(r"curl|python|wget", ua, re.I) else "未知浏览器")
    return "%s · %s" % (br, os_)


def read_token(token):
    """Return the user row (dict) for a valid token, else None."""
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        username, expiry, ver, sid, sig = raw.rsplit("|", 4)       # pre-v2.5 tokens (no session id) are rejected
        payload = "%s|%s|%s|%s" % (username, expiry, ver, sid)
        expected = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected) or int(expiry) < time.time():
            return None
    except Exception:
        return None
    now = int(time.time())
    conn = mdb.connect()
    try:
        ses = conn.execute("SELECT revoked, expires, last_seen FROM sessions WHERE id=? AND username=?",
                           (sid, username)).fetchone()
        if not ses or ses["revoked"] or ses["expires"] < now:
            return None
        if now - ses["last_seen"] >= 60:
            conn.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, sid))
            conn.commit()
        row = conn.execute("SELECT username, role, enabled, session_ver, totp_enabled, lang, ui_theme, tenant_id, "
                           "(SELECT COUNT(*) FROM webauthn_credentials w WHERE w.username=users.username) AS passkeys, "
                           "CASE WHEN tenant_id=0 THEN 1 ELSE COALESCE((SELECT enabled FROM tenants t WHERE t.id=users.tenant_id),0) "
                           "END AS tenant_enabled FROM users WHERE username=?", (username,)).fetchone()
        policy = mfa.load_policy(conn)["mfa"] if row else ""
    finally:
        conn.close()
    if not row or not row["enabled"] or not row["tenant_enabled"] or str(row["session_ver"]) != ver:
        return None
    if mfa.required_for(policy, row["role"]) and not (row["totp_enabled"] or row["passkeys"]):
        return None                       # policy now requires two-step verification: sign in again to enrol
    u = dict(row)
    u["mfa_policy"] = policy
    u["sid"] = sid
    return u


MFA_TTL = 300


def make_mfa_token(username, ver, via=""):
    """Short-lived token between the first step (password, directory, external account) and the code step
    (never accepted as a session). v2.17: `via` records the first step for the session list."""
    via = re.sub(r"[|]", "", str(via or ""))[:40]
    payload = "%s|%d|%s" % (username, int(time.time()) + MFA_TTL, ver) + ("|" + via if via else "")
    sig = hmac.new((SECRET + "|mfa").encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode((payload + "|" + sig).encode()).decode()


def read_mfa_token(token):
    try:
        raw = base64.urlsafe_b64decode(str(token).encode()).decode()
        parts = raw.split("|")
        if len(parts) not in (4, 5):
            return None
        username, expiry, ver, sig = parts[0], parts[1], parts[2], parts[-1]
        payload = "|".join(parts[:-1])
        expected = hmac.new((SECRET + "|mfa").encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected) or int(expiry) < time.time():
            return None
    except Exception:
        return None
    return username, ver


LAST_SITE = [""]
AUTH_LABEL = {"local": "本地密码", "ldap": "域账号（AD / LDAP）", "radius": "RADIUS"}
RE_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")


def user_auth_fields(data, row=None):
    """v2.17: e-mail, sign-in source and directory name of an account (admin forms)."""
    out = {}
    if "email" in data or row is None:
        e = str(data.get("email", "") or "").strip()
        if e and not RE_EMAIL.match(e):
            raise HttpError(400, "邮箱格式不正确")
        out["email"] = e
    if "auth_source" in data or row is None:
        a = str(data.get("auth_source") or "local")
        if a not in AUTH_LABEL:
            raise HttpError(400, "登录方式无效")
        out["auth_source"] = a
    if "ext_name" in data or row is None:
        x = str(data.get("ext_name", "") or "").strip()
        if len(x) > 200 or re.search(r"[\x00-\x1f]", x):
            raise HttpError(400, "目录登录名无效")
        out["ext_name"] = x
    return out


def mfa_token_via(token):
    try:
        parts = base64.urlsafe_b64decode(str(token).encode()).decode().split("|")
        return parts[3] if len(parts) == 5 else ""
    except Exception:
        return ""


def password_ok(row, password):
    """Re-check the user's own password for sensitive actions, against the account's sign-in source (v2.17)."""
    src = row["auth_source"] if "auth_source" in row.keys() else "local"
    if src == "local":
        return mdb.check_password(password, row["pw_hash"])
    conn = mdb.connect()
    try:
        lcfg, rcfg = ldapauth.load(conn), radius.load(conn)
    finally:
        conn.close()
    try:
        if src == "ldap":
            return lcfg["enabled"] and bool(ldapauth.authenticate(lcfg, row["ext_name"] or row["username"], password))
        if src == "radius":
            return rcfg["enabled"] and radius.authenticate(rcfg, row["ext_name"] or row["username"], password)[0] == "accept"
    except (ldapauth.LDAPError, radius.RadiusError):
        return False
    return False


def cookie_header(token, max_age):
    return "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict" % (SESSION_COOKIE, token, max_age)


# ------------------------------------------------------------------ login throttling
class Throttle:
    """5 failed logins per IP or per username within 15 minutes → locked for 15 minutes.
    2.52.1 安全：只为真正失败过的键保留记录，并定期清理过期键（以前每个随机用户名都会留下一条，内存只增不减）。"""
    LIMIT, WINDOW = 5, 15 * 60
    MAX_KEYS = 50000

    def __init__(self, limit=None, window=None):
        self.fails = {}
        self.lock = threading.Lock()
        if limit:
            self.LIMIT = limit
        if window:
            self.WINDOW = window
        self._swept = time.time()

    def _sweep(self, now):
        if now - self._swept < 60 and len(self.fails) < self.MAX_KEYS:
            return
        self._swept = now
        for k in [k for k, v in self.fails.items() if not v or now - v[-1] >= self.WINDOW]:
            self.fails.pop(k, None)
        if len(self.fails) >= self.MAX_KEYS:            # still full: drop the keys whose last failure is oldest
            for k in sorted(self.fails, key=lambda k: self.fails[k][-1])[:len(self.fails) - self.MAX_KEYS // 2]:
                self.fails.pop(k, None)

    def _recent(self, key, now, create=False):
        lst = [t for t in self.fails.get(key, ()) if now - t < self.WINDOW]
        if lst or create:
            self.fails[key] = lst
        else:
            self.fails.pop(key, None)
        return lst

    def blocked(self, *keys):
        now = time.time()
        with self.lock:
            waits = [self.WINDOW - (now - lst[0]) for lst in (self._recent(k, now) for k in keys)
                     if len(lst) >= self.LIMIT]
        return int(max(waits)) + 1 if waits else 0

    def fail(self, *keys):
        now = time.time()
        with self.lock:
            self._sweep(now)
            for k in keys:
                self._recent(k, now, True).append(now)

    def reset(self, *keys):
        with self.lock:
            for k in keys:
                self.fails.pop(k, None)


THROTTLE = Throttle()
SSO_RATE = Throttle(30, 60)     # 2.52.1 安全：每个来源 IP 每分钟最多发起 30 次第三方登录（防止刷满登录状态表挤掉正常用户）


# ------------------------------------------------------------------ monitoring data
def latest_rows(conn, ids, cols="server_id, ts, ok, data, error"):
    """Latest snapshot per server: one indexed lookup each (v2.13; the old GROUP BY scanned the whole table)."""
    out = {}
    for sid in ids:
        r = conn.execute("SELECT %s FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1" % cols, (sid,)).fetchone()
        if r:
            out[sid] = r
    return out


LATEST_TTL = 5          # 1.7.0: seconds the overview result is shared between requests
HISTORY_TTL = 60
SUMMARY_TTL = 300
READER = os.environ.get("MONITOR_ROLE") == "reader"   # 2.0: read worker (only GET of READER_PATHS)
READER_PATHS = ("/api/latest", "/api/history", "/api/trend", "/api/groups", "/api/twins", "/api/sites")


def _latest_all():
    conn = mdb.connect()
    try:
        maint = history.active_map(conn)
        servers = mdb.list_servers(conn, enabled_only=True)
        snap = latest_rows(conn, [s["id"] for s in servers])
        last_ok = {}
        for sid, r in snap.items():                       # a failed cycle must not hide the last known values
            if not r["ok"] or not r["data"]:
                row = conn.execute("SELECT ts, data FROM snapshots WHERE server_id=? AND ok=1 ORDER BY id DESC LIMIT 1",
                                   (sid,)).fetchone()
                if row and row["data"]:
                    last_ok[sid] = row
        cfg, _ = alerts.load_settings(conn)
        node_down = nodes.offline_map(conn)                 # 2.0: collector nodes that stopped reporting
        streaks, active = alerts.load_rule_state(conn)
    finally:
        conn.close()
    now = time.time()
    out = {}
    for s in servers:
        r = snap.get(s["id"])
        item = {
            "id": s["id"], "name": s["name"], "sort": s["sort"], "conn_type": s["conn_type"], "group_id": s.get("group_id"),
            "tenant_id": int(s.get("tenant_id") or 0), "ts": r["ts"] if r else 0, "ok": r["ok"] if r else None,
            "data": json.loads(r["data"]) if r and r["data"] else {},
            "error": (r["error"] or "") if r else "",
        }
        if s["id"] in last_ok:
            item["last_ok"] = {"ts": last_ok[s["id"]]["ts"], "data": json.loads(last_ok[s["id"]]["data"])}
        thr = alerts.thresholds_for(cfg, s["id"])
        item["thr"] = {k: thr[k] for k in alerts.METRIC_KEYS}
        item["alerts"] = alerts.apply_rules(alerts.evaluate(s, item if r else None, thr, now), item if r else None, thr,
                                            streaks.get(s["id"]), active.get(s["id"]))
        item["watch"] = mdb.watch_of(s)
        item["maint"] = maint.get(s["id"]) or maint.get("*")
        item["parent"] = s.get("parent") or ""
        item["node"] = s.get("node") or ""
        if item["node"] and item["node"] in node_down:      # 2.0: no data because its collector node is offline
            item["node_down"] = node_down[item["node"]]
            for a in item["alerts"]:
                if a.get("key") in ("stale", "offline"):
                    a["t"] += "（采集节点 %s 离线）" % node_down[item["node"]]
        out[s["id"]] = item
    byid = {s["id"]: s for s in servers}
    for sid, item in out.items():                       # 1.7.0: offline because the upstream object is down
        if item["ok"] == 0 and item["parent"]:
            up = alerts.upstream_down(byid, {k: {"ok": v["ok"]} for k, v in out.items()}, sid)
            if up:
                item["upstream_down"] = up
                for a in item["alerts"]:
                    if a.get("key") == "offline":
                        a["t"] += "（上游 %s 不可达，已抑制通知）" % up
    return out


class Encoded(object):
    """2.0: a response encoded once and shared - JSON bytes plus their gzip form (made on first use)."""
    __slots__ = ("raw", "_gz", "_lock")

    def __init__(self, raw):
        self.raw, self._gz, self._lock = raw, None, threading.Lock()

    def gz(self):
        with self._lock:
            if self._gz is None:
                self._gz = gzip.compress(self.raw, 5)
            return self._gz


def _dumps(v):
    return Encoded(json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


_BUILDS = OrderedDict()            # 2.0: build id -> {sid: revision} of the last builds (for incremental refresh)
_BUILDS_LOCK = threading.Lock()
BUILDS_KEPT = 60                   # 60 builds x 5 s = the last 5 minutes


def _latest_built():
    """2.0: the overview built once per LATEST_TTL - items, their JSON text and a revision per item."""
    def compute():
        items = _latest_all()
        ser = {sid: json.dumps(v, ensure_ascii=False, separators=(",", ":")) for sid, v in items.items()}
        revs = {sid: zlib.crc32(t.encode("utf-8")) for sid, t in ser.items()}
        bid = "%x" % int(time.time() * 1000)
        with _BUILDS_LOCK:
            _BUILDS[bid] = revs
            while len(_BUILDS) > BUILDS_KEPT:
                _BUILDS.popitem(last=False)
        return {"build": bid, "items": items, "ser": ser, "revs": revs}
    return apicache.get("latest", LATEST_TTL, compute)


def get_latest(scope=None):
    """Latest snapshot of every enabled server the user may see (servers without data yet are included with ts=0).
    1.7.0: computed once every LATEST_TTL seconds for everyone and filtered per user."""
    allv = _latest_built()["items"]
    return {k: dict(v) for k, v in allv.items() if scope is None or scope.sees(v)}


def latest_delta(since, scope=None):
    """2.0: GET /api/latest?since=<build> - only the objects that changed since that build (all of them when the build
    is unknown or older than ~5 minutes). Assembled from the cached JSON text, so 5,000 objects cost no re-encoding."""
    b = _latest_built()
    with _BUILDS_LOCK:
        old = _BUILDS.get(since) if since else None
    if old is None and scope is None:                 # the full answer for administrators: built once per build
        return apicache.get("latest-full:" + b["build"], LATEST_TTL * 2, lambda: Encoded(_latest_text(b, list(b["items"]), [], True)))
    vis = [sid for sid, v in b["items"].items() if scope is None or scope.sees(v)]
    if old is None:
        ids, removed, full = vis, [], True
    else:
        ids = [sid for sid in vis if old.get(sid) != b["revs"][sid]]
        cur = set(vis)
        removed = [sid for sid in old if sid not in cur]
        full = False
    return _latest_text(b, ids, removed, full)


def _latest_text(b, ids, removed, full):
    parts = ",".join("%s:%s" % (json.dumps(sid), b["ser"][sid]) for sid in ids)
    return ('{"build":%s,"full":%s,"items":{%s},"removed":%s}' % (
        json.dumps(b["build"]), "true" if full else "false", parts, json.dumps(removed))).encode("utf-8")


def get_sites(scope=None):
    """Websites with their latest check, 24 h / 7 d availability, a 24 h response-time series and alerts."""
    now = int(time.time())
    conn = mdb.connect()
    try:
        cfg, _ = alerts.load_settings(conn)
        off_after = alerts.thresholds_for(cfg, "")["offline_after"]
        last = sitesmod.latest(conn)
        maint = history.active_map(conn)
        out = []
        for st in sitesmod.list_sites(conn):
            if scope is not None and not scope.sees(st):
                continue
            l = last.get(st["id"])
            fails = sitesmod.consecutive_failures(conn, st["id"], off_after)
            series = [[r["ts"], r["ok"], r["ms"]] for r in conn.execute(
                "SELECT ts, ok, ms FROM site_checks WHERE site_id=? AND ts>=? ORDER BY ts", (st["id"], now - 86400))]
            out.append({"id": st["id"], "name": st["name"], "url": st["url"], "enabled": st["enabled"],
                        "notify": st["notify"], "cert_warn": st["cert_warn"], "cert_crit": st["cert_crit"],
                        "keyword": st["keyword"], "last": l, "series": series, "group_id": st.get("group_id"),
                        "tenant_id": int(st.get("tenant_id") or 0),
                        "maint": maint.get("site:%d" % st["id"]) or maint.get("*"),
                        "up24": sitesmod.uptime(conn, st["id"], now - 86400),
                        "up7d": sitesmod.uptime(conn, st["id"], now - 7 * 86400),
                        "alerts": sitesmod.evaluate(st, l, fails, off_after, now) if st["enabled"] else []})
        tenant_opts = tenants.options(conn) if scope is not None and getattr(scope, "platform_admin", False) else []
    finally:
        conn.close()
    return {"sites": out, "ts": now, "tenants": tenant_opts}


def _history_point(ts, ok, d):
    return {"ts": ts, "ok": ok, "mem_pct": d.get("mem_pct", 0), "load1": d.get("load1", 0), "disk_pct": d.get("disk_pct", "?"),
            # v2.1 additions (absent in older snapshots)
            "cpu_pct": d.get("cpu_pct"), "net_rx_rate": d.get("net_rx_rate"),
            "net_tx_rate": d.get("net_tx_rate"), "tcp_est": d.get("tcp_est")}


def _history_rows(conn, since, server_id=None):
    cols = "server_id, ts, ok, m, CASE WHEN m IS NULL THEN data END AS data"   # old rows: full JSON
    if server_id:
        return conn.execute("SELECT %s FROM snapshots WHERE server_id=? AND ts>=? ORDER BY ts" % cols,
                            (server_id, since)).fetchall()
    return conn.execute("SELECT %s FROM snapshots WHERE ts>=? ORDER BY ts" % cols, (since,)).fetchall()


def _history_all(hours):
    """Every enabled server. 1.7.0: spans longer than HISTORY_RAW_HOURS use the hourly summaries for the older part
    (one point per hour) and raw samples only after the last summarised hour - the overview sparklines of 1,000
    objects over 72 hours were ~860,000 points, now ~75,000."""
    now = int(time.time())
    since = now - hours * 3600
    conn = mdb.connect()
    try:
        enabled = {s["id"] for s in mdb.list_servers(conn, enabled_only=True)}
        raw_from = since
        out = {}
        if hours > HISTORY_RAW_HOURS:
            upto = int(mdb.get_meta(conn, "rollup_h") or 0)
            if upto > since:
                raw_from = max(since, min(upto, now - 3600))
                for r in conn.execute("SELECT obj, ts, n, ok, v FROM rollups WHERE kind='s' AND res=3600 AND ts>=? AND ts<? "
                                      "ORDER BY ts", (since, raw_from)):
                    if r["obj"] not in enabled:
                        continue
                    try:
                        v = json.loads(r["v"] or "{}")
                    except ValueError:
                        v = {}
                    d = {k: x[0] for k, x in v.items() if isinstance(x, list) and x}
                    ok = 1 if r["ok"] and r["ok"] * 2 >= (r["n"] or 1) else 0
                    out.setdefault(r["obj"], []).append(_history_point(r["ts"], ok, d))
        rows = _history_rows(conn, raw_from)
    finally:
        conn.close()
    loads = json.loads
    for r in rows:
        sid = r["server_id"]
        if sid not in enabled:
            continue
        raw = r["m"] or r["data"]
        out.setdefault(sid, []).append(_history_point(r["ts"], r["ok"], loads(raw) if raw else {}))
    return out


HISTORY_RAW_HOURS = 6


def _sample_series(series, limit):
    """2.49: evenly sample a history series, keeping a representative point per bucket (prefer offline) and the last point."""
    n = len(series)
    if limit < 2 or n <= limit:
        return series
    # 2.52.1：按小数步长分段，正好返回 limit 个点。原来整数步长在 n 略大于 limit 时
    # （如 24 小时 5 分钟桶因首尾不对齐得到 289 个）会变成每 2 个取 1 个，只剩一半精度。
    out = []
    for i in range(limit):
        bucket = series[i * n // limit:(i + 1) * n // limit]
        if not bucket:
            continue
        off = next((p for p in bucket if p.get("ok") == 0), None)
        out.append(off or bucket[0])
    if out and out[-1] is not series[-1]:
        out[-1] = series[-1]
    return out


def _history_buckets(conn, ids, since, now, res):
    """2.50: overview history per time bucket with the average and the peak of every field (rollup accumulators).
    Buckets of an hour or more read the hourly summaries (plus the not yet summarised edges); shorter ones read raw."""
    out = {}
    for (sid, ts), a in sorted(rollup._collect(conn, "s", ids, since, now + 1, res).items(), key=lambda x: (x[0][0], x[0][1])):
        vals = a.values()
        p = {"ts": ts, "ok": 1 if a.ok else 0, "av": round(100.0 * a.ok / a.n, 1) if a.n else None, "mx": {}}
        for k, (avg, peak) in vals.items():
            p[k] = avg
            p["mx"][k] = peak
        p.setdefault("mem_pct", 0)
        p.setdefault("load1", 0)
        p.setdefault("disk_pct", "?")
        out.setdefault(sid, []).append(p)
    return out


def _history_res(tune, hours, mp):
    res = max(60, int(tune["collect_interval"]), -(-hours * 3600 // mp))
    res = -(-res // 60) * 60
    if tune["history_fast"] and hours > 24:
        res = max(res, 3600)
    if res > 3600:
        res = -(-res // 3600) * 3600
    return res


def _history_buckets_all(hours, res):
    now = int(time.time())
    conn = mdb.connect()
    try:
        ids = sorted(s["id"] for s in mdb.list_servers(conn, enabled_only=True))
        return _history_buckets(conn, ids, now - hours * 3600, now, res)
    finally:
        conn.close()


def get_history(hours=72, server_id=None, scope=None, max_points=0):
    """2.50: with max_points >= 2 and "保留峰值" on, buckets carry average and peak; otherwise the series is sampled."""
    data = _get_history(hours, server_id, scope, max_points)
    mp = int(max_points or 0)
    if mp >= 2:
        data = {k: _sample_series(v, mp) for k, v in data.items()}
    return data


def _get_history(hours=72, server_id=None, scope=None, max_points=0):
    hours = max(1, min(int(hours), 24 * storage.snapshot_days()))
    mp = int(max_points or 0)
    tune = tuning.cached() if mp >= 2 else None
    bucketed = bool(tune and tune["history_peak"])
    if not server_id:
        if bucketed:
            res = _history_res(tune, hours, mp)
            allv = apicache.get("historyb:%d:%d" % (hours, res), HISTORY_TTL if hours > 1 else 15,
                                lambda: _history_buckets_all(hours, res))
        else:
            allv = apicache.get("history:%d" % hours, HISTORY_TTL if hours > 1 else 15, lambda: _history_all(hours))
        if scope is None:
            return allv
        conn = mdb.connect()
        try:
            vis = {s["id"] for s in mdb.list_servers(conn, enabled_only=True) if scope.sees(s)}
        finally:
            conn.close()
        return {k: v for k, v in allv.items() if k in vis}
    now = int(time.time())
    since = now - hours * 3600
    conn = mdb.connect()
    try:
        enabled = {s["id"] for s in mdb.list_servers(conn, enabled_only=True) if scope is None or scope.sees(s)}
        if bucketed:
            ids = [server_id] if server_id in enabled else []
            return _history_buckets(conn, ids, since, now, _history_res(tune, hours, mp))
        rows = _history_rows(conn, since, server_id)
    finally:
        conn.close()
    loads = json.loads
    out = {}
    for r in rows:
        sid = r["server_id"]
        if sid not in enabled:
            continue
        raw = r["m"] or r["data"]
        out.setdefault(sid, []).append(_history_point(r["ts"], r["ok"], loads(raw) if raw else {}))
    return out


def _span(q, now):
    """from / to (epoch seconds) of a trend request; defaults to the last 72 hours."""
    try:
        end = int(q.get("to") or now)
        start = int(q.get("from") or end - 72 * 3600)
    except ValueError:
        raise HttpError(400, "时间范围无效")
    end = min(end, now + 60)
    start = max(start, end - 11 * 366 * 86400)
    if start >= end:
        raise HttpError(400, "开始时间必须早于结束时间")
    return start, end


def _alert_counts(conn, start, end):
    out = {}
    for r in conn.execute("SELECT server_id, level, COUNT(*) AS n FROM alert_events WHERE kind='fire' AND silenced=0 "
                          "AND ts>=? AND ts<? GROUP BY server_id, level", (start, end)):
        c = out.setdefault(r["server_id"], {"crit": 0, "warn": 0})
        if r["level"] in c:
            c[r["level"]] += r["n"]
    return out


def get_trend(q, scope=None):
    """1.5.0: one server's or website's trend over any span, at a resolution picked for the span, with its summary."""
    now = int(time.time())
    start, end = _span(q, now)
    kind = "w" if q.get("kind") == "site" else "s"
    oid = (q.get("id") or q.get("server") or "").strip()
    conn = mdb.connect()
    try:
        if kind == "s":
            if not oid or (scope is not None and oid not in grp.visible_server_ids(conn, scope)):
                raise HttpError(404, "监控对象不存在或无权查看")
            target = oid
        else:
            try:
                sid = int(oid)
            except ValueError:
                raise HttpError(404, "网站不存在或无权查看")
            if not conn.execute("SELECT 1 FROM sites WHERE id=?", (sid,)).fetchone() or \
                    (scope is not None and sid not in grp.visible_site_ids(conn, scope)):
                raise HttpError(404, "网站不存在或无权查看")
            oid, target = str(sid), "site:%d" % sid
        cfg = storage.current(conn)
        out = rollup.series(conn, kind, oid, start, end, now, cfg) if q.get("points") != "0" else {"res": None, "points": []}
        summ = rollup.summary(conn, kind, [oid], start, end, now, cfg).get(oid) or {"n": 0, "av": None, "v": {}}
        summ["alerts"] = _alert_counts(conn, start, end).get(target, {"crit": 0, "warn": 0})
        out.update({"from": start, "to": end, "summary": summ, "oldest": rollup.oldest(conn), "fy_start": cfg["fy_start"],
                    "kept": {"raw_days": cfg["snapshot_days"], "hourly_days": cfg["hourly_days"],
                             "daily_years": cfg["daily_years"]}})
    finally:
        conn.close()
    return out


def _analysis_objects(conn, scope):
    servers = [s for s in mdb.list_servers(conn) if scope is None or scope.sees(s)]
    sites = [dict(r) for r in conn.execute("SELECT id, name, url, group_id, enabled, tenant_id FROM sites ORDER BY id")]
    if scope is not None:
        sites = [x for x in sites if scope.sees(x)]
    gnames = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM groups")}
    return servers, sites, gnames


def _scope_key(scope):
    """2.52: the analysis summary depends on which objects a user sees; users with the same view share one result."""
    if scope is None or (scope.platform_admin or (scope.tenant_id == 0 and scope.all_view)):
        return "all"
    if scope.is_admin or scope.all_view:
        return "t%d:all" % scope.tenant_id
    return "t%d:%s" % (scope.tenant_id, ",".join(str(g) for g in sorted(scope.view)))


def _raw_source(now):
    """2.52: per-object rollups of every object for a span, computed once per 5-minute-aligned span and shared by all
    users; analysis.summarize filters them to the objects each user sees."""
    def source(kind, a, b):
        def calc():
            conn = mdb.connect()
            try:
                cfg = storage.current(conn)
                if kind == "s":
                    ids = [s["id"] for s in mdb.list_servers(conn)]
                else:
                    ids = [str(r["id"]) for r in conn.execute("SELECT id FROM sites")]
                return rollup.summary_raw(conn, kind, ids, a, b, now, cfg)
            finally:
                conn.close()
        return apicache.get("rsum:%s:%d:%d" % (kind, a // 300 * 300, (b + 299) // 300 * 300), SUMMARY_TTL, calc)
    return source


def _summary(start, end, now, scope, compare=True):
    conn = mdb.connect()
    try:
        cfg = storage.current(conn)
        servers, sites, gnames = _analysis_objects(conn, scope)
        return analysis.summarize(conn, servers, sites, gnames, start, end, now, cfg, compare=compare,
                                  source=_raw_source(now))
    finally:
        conn.close()


def get_trend_summary(q, scope=None):
    """1.5.0: availability, average and peak of every visible server and website over a span (the analysis page).
    1.7.0: computed once per 5-minute-aligned span and shared by users with the same view.
    2.52: with the previous span of the same length, incident handling (MTTR / MTTA), daily availability, groups and
    insights - see analysis.py."""
    now = int(time.time())
    start, end = _span(q, now)
    compare = q.get("compare") != "0"
    a, b = start // 300 * 300, (end + 299) // 300 * 300
    key = "summary:%d:%d:%d:%s" % (a, b, int(compare), _scope_key(scope))
    return apicache.get(key, SUMMARY_TTL, lambda: _summary(start, end, now, scope, compare))


def ai_analysis(start, end, scope=None):
    """2.52: the analysis page's data for “AI 分析” (same numbers as the page, compacted)."""
    now = int(time.time())
    end = min(int(end), now + 60)
    start = max(int(start), end - 11 * 366 * 86400)
    if start >= end:
        return {"error": "时间范围无效"}
    return analysis.ai_brief(_summary(start, end, now, scope))


ai.register(latest=lambda scope=None: get_latest(scope), sites=lambda scope=None: get_sites(scope), analysis=ai_analysis)
screens.register(latest=lambda scope=None: get_latest(scope), sites=lambda scope=None: get_sites(scope))
twin.register(latest=lambda scope=None: get_latest(scope))


def server_status_map(conn):
    rows = latest_rows(conn, [s["id"] for s in mdb.list_servers(conn)], "server_id, ts, ok, error")
    return {k: {"ts": r["ts"], "ok": r["ok"], "error": r["error"] or ""} for k, r in rows.items()}


# ------------------------------------------------------------------ HTTP
class HttpError(Exception):
    def __init__(self, code, msg):
        Exception.__init__(self, msg)
        self.code, self.msg = code, msg


class AgentReplied(Exception):
    """The agent endpoint already sent its response (401 with WWW-Authenticate)."""


class Handler(BaseHTTPRequestHandler):
    server_version = "Monitor/2.3"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    # ---- helpers
    def client_ip(self):
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1"):     # behind Nginx on the same host
            # 2.52.1 安全：X-Forwarded-For 第一项可由访问者伪造，只取 Nginx 追加的最后一项
            ip = ((self.headers.get("X-Real-IP") or "").strip() or
                  (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip() or ip)
        return ip[:64]

    def agent_base_url(self):
        """控制台对外地址，用于生成安装命令（Nginx 后面的 X-Forwarded-*）。"""
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(",")[0].strip()
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if proto not in ("http", "https"):
            proto = "http" if re.match(r"^(127\.0\.0\.1|localhost)(:|$)", host) else "https"
        return ("%s://%s" % (proto, host)).rstrip("/") if host else ""

    def raw_body(self, limit=hostagent.MAX_BODY_READ):
        """Agent 上报的原始请求体（不要求 X-Requested-With，支持 gzip），只在这个接口使用。"""
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise HttpError(413, "请求过大")
        raw = self.rfile.read(n) if n else b""
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(limit + 1)
            except (OSError, EOFError):
                raise HttpError(400, "压缩数据损坏")
            if len(raw) > limit:
                raise HttpError(413, "请求过大")
        return raw

    def agent_download(self, name):
        if name == "offline.tar.gz":
            data = hostagent.offline_package(self.agent_base_url())
            return self.send(200, data, "application/gzip", cache="no-cache", headers={
                "Content-Disposition": 'attachment; filename="monitor-agent-offline.tar.gz"'})
        if name.startswith("python/"):                       # 2.52.7: Mac 独立版 Python（文件较大，流式发送避免占内存）
            path = hostagent.runtime_path(name[len("python/"):])
            if not path:
                raise HttpError(404, "not found")
            ctype = "text/plain; charset=utf-8" if path.endswith(".sha256") else "application/gzip"
            return self.send_file(path, ctype, cache="no-cache")
        data = hostagent.agent_file(name)
        if data is None:
            raise HttpError(404, "not found")
        headers = {}
        if name.endswith(".ps1"):
            headers["Content-Disposition"] = 'inline; filename="%s"' % name
        return self.send(200, data, "text/plain; charset=utf-8", headers=headers, cache="no-cache")

    def agent_enroll(self):
        try:
            body = json.loads(self.raw_body(64 * 1024).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "请求格式错误")
        if not isinstance(body, dict):
            raise HttpError(400, "请求格式错误")
        conn = mdb.connect()
        try:
            r = hostagent.enroll(conn, body.get("token"), body, self.client_ip())
        except hostagent.AgentError as e:
            raise HttpError(e.code, e.message)
        finally:
            conn.close()
        mdb.audit("agent", self.client_ip(), "agent_enroll", r["server_id"],
                  "Agent %s（%s）" % (r["name"], body.get("os") or "未知系统"))
        return self.send(200, r)

    def agent_report(self):
        auth = self.headers.get("Authorization")
        try:
            body = json.loads(self.raw_body().decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "请求格式错误")
        if not isinstance(body, dict):
            raise HttpError(400, "请求格式错误")
        conn = mdb.connect()
        try:
            agent, server = hostagent.authenticate(conn, auth)
            out = hostagent.report(conn, agent, server, body, self.client_ip())
        except hostagent.AgentError as e:
            raise HttpError(e.code, e.message)
        finally:
            conn.close()
        return self.send(200, out)

    def agent_config(self):
        try:
            body = json.loads(self.raw_body(64 * 1024).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "请求格式错误")
        if not isinstance(body, dict):
            raise HttpError(400, "请求格式错误")
        conn = mdb.connect()
        try:
            agent, server = hostagent.authenticate(conn, self.headers.get("Authorization"))
            out = hostagent.pull_config(agent, server, conn)
        except hostagent.AgentError as e:
            raise HttpError(e.code, e.message)
        finally:
            conn.close()
        return self.send(200, out)

    def hostagent_admin_post(self, u, path, data):
        if u["role"] != "admin":
            raise HttpError(403, "需要管理员权限")
        conn = mdb.connect()
        try:
            if path == "/api/admin/hostagent/tokens":
                r = hostagent.issue_token(conn, data.get("name"), data.get("hours") or 24, data.get("uses") or 1,
                                          u["username"])
                self.audit(u, "agent_token_create", r["id"], "%s，可用 %d 次" % (r["name"], r["uses"]))
                return self.send(200, {"ok": True, "token": r, "install": hostagent.install_commands(self.agent_base_url())})
            m = re.match(r"^/api/admin/hostagent/tokens/([0-9a-f]{12})/(revoke|delete)$", path)
            if m:
                try:
                    if m.group(2) == "revoke":
                        hostagent.revoke_token(conn, m.group(1))
                    else:
                        hostagent.delete_token(conn, m.group(1))
                except hostagent.AgentError as e:
                    raise HttpError(e.code, e.message)
                self.audit(u, "agent_token_" + m.group(2), m.group(1))
                return self.send(200, {"ok": True})
            m = re.match(r"^/api/admin/hostagent/agents/([0-9a-f]{16})/(revoke|delete)$", path)
            if m:
                try:
                    if m.group(2) == "revoke":
                        hostagent.revoke_agent(conn, m.group(1))
                    else:
                        hostagent.delete_agent(conn, m.group(1))
                except hostagent.AgentError as e:
                    raise HttpError(e.code, e.message)
                self.audit(u, "agent_" + m.group(2), m.group(1))
                return self.send(200, {"ok": True})
            if path == "/api/admin/hostagent/urls":             # 2.52.7: 备用上报地址
                try:
                    urls = hostagent.set_alt_urls(conn, data.get("urls"))
                except hostagent.AgentError as e:
                    raise HttpError(e.code, e.message)
                self.audit(u, "agent_alt_urls", "", "、".join(urls) or "清空")
                return self.send(200, {"ok": True, "alt_urls": urls})
            m = re.match(r"^/api/admin/hostagent/agents/([0-9a-f]{16})/device$", path)
            if m:                                             # 2.52.7: 手工指定终端设备 / 服务器
                value = str(data.get("device") or "")
                try:
                    hostagent.set_device_override(conn, m.group(1), "" if value == "auto" else value)
                except hostagent.AgentError as e:
                    raise HttpError(e.code, e.message)
                self.audit(u, "agent_device", m.group(1), value or "auto")
                return self.send(200, {"ok": True})
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def throttle_keys(self, username):
        """Per-username always; per-IP only when the real client IP is known
        (if Nginx does not pass X-Real-IP every visitor looks like 127.0.0.1, and an IP lock would lock out everyone)."""
        keys = [] if demo.is_demo_user(username) else ["user:" + username.lower()]   # 1.4.1: nobody can lock the shared demo account
        ip = self.client_ip()
        if ip not in ("127.0.0.1", "::1") or os.environ.get("MONITOR_TRUST_LOCAL_IP") == "1":
            keys.append("ip:" + ip)
        return keys

    def wants_gzip(self):
        return "gzip" in (self.headers.get("Accept-Encoding") or "").lower()

    def send(self, code, body, ctype="application/json; charset=utf-8", headers=None, cache="no-store", gz=None):
        if self.command in ("POST", "PUT", "DELETE") and 200 <= code < 300 and (self.path or "").startswith("/api/admin/"):
            apicache.bump()                                  # 1.7.0: configuration changes drop cached views
        if isinstance(body, Encoded):                            # 2.0: shared, already encoded (and compressed once)
            if len(body.raw) > GZIP_MIN and self.wants_gzip():
                gz = body.gz()
            body = body.raw
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        enc = None
        if gz is not None and self.wants_gzip():                 # pre-compressed static file
            body, enc = gz, "gzip"
        elif len(body) > GZIP_MIN and self.wants_gzip() and ctype.split(";")[0] in GZIP_TYPES:
            body, enc = gzip.compress(body, 5), "gzip"           # v2.13: JSON is highly repetitive (~5-40x smaller)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if enc:
            self.send_header("Content-Encoding", enc)
        if ctype.split(";")[0] in GZIP_TYPES:
            self.send_header("Vary", "Accept-Encoding")
        headers = headers or {}
        for k, v in SECURITY_HEADERS.items():
            if k not in headers:                                  # 1.6.2: a response may override a security header
                self.send_header(k, v)
        for k, v in headers.items():
            if v is not None:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_file(self, path, ctype, cache="no-cache", headers=None):
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", cache)
        headers = headers or {}
        for k, v in SECURITY_HEADERS.items():
            if k not in headers:
                self.send_header(k, v)
        for k, v in headers.items():
            if v is not None:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            with open(path, "rb") as f:
                shutil.copyfileobj(f, self.wfile, 65536)

    def send_latest(self, u, sc):
        """2.50: overview data with a short per-scope cache and ETag (switch: 运行与智能 → 概览接口缓存)."""
        scope_arg = None if sc.platform_admin else sc
        if not tuning.cached().get("api_cache"):
            return self.send(200, get_latest(scope_arg))
        key = "*" if sc.platform_admin else u["username"] + "|" + json.dumps(sc.summary(), sort_keys=True, default=str)
        now = time.time()
        with LATEST_LOCK:
            ent = LATEST_CACHE.get(key)
        if not ent or ent[0] < now:
            body = json.dumps(get_latest(scope_arg), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ent = (now + LATEST_TTL, body, '"%s"' % hashlib.sha1(body).hexdigest()[:20])
            with LATEST_LOCK:
                if len(LATEST_CACHE) > 500:
                    LATEST_CACHE.clear()
                LATEST_CACHE[key] = ent
        _, body, etag = ent
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-cache")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            return
        return self.send(200, body, headers={"ETag": etag}, cache="private, no-cache")

    def current_user(self):
        cookies = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
        return read_token(cookies.get(SESSION_COOKIE, ""))

    def require(self, admin=False):
        u = self.current_user()
        if not u:
            raise HttpError(401, "unauthorized")
        if admin and u["role"] != "admin":
            raise HttpError(403, "需要管理员权限")
        return u

    def scope(self, u):
        """Access scope of the signed-in user (cached for this request)."""
        sc = getattr(self, "_scope", None)
        if sc is None or sc.username != u["username"]:
            conn = mdb.connect()
            try:
                sc = grp.scope_for(conn, u)
            finally:
                conn.close()
            self._scope = sc
        return sc

    def visible_server(self, u, sid):
        """Server row if it exists and the user may see it; 404 otherwise (does not reveal hidden servers)."""
        conn = mdb.connect()
        try:
            s = mdb.get_server(conn, sid)
        finally:
            conn.close()
        if not s or not self.scope(u).sees(s):
            raise HttpError(404, "服务器不存在或已停用")
        return s

    def alert_target(self, conn, target):
        target = str(target or "")
        try:
            if target.startswith("trace:"):
                row = conn.execute("SELECT * FROM trace_rules WHERE id=?", (int(target[6:]),)).fetchone()
                return {"id": target, "name": "Trace " + row["name"], "tenant_id": row["tenant_id"]} if row else None
            if target.startswith("site:"):
                row = conn.execute("SELECT * FROM sites WHERE id=?", (int(target[5:]),)).fetchone()
                return dict(row) if row else None
            if target.startswith("cloud:"):
                row = conn.execute("SELECT * FROM cloud_accounts WHERE id=?", (int(target[6:]),)).fetchone()
                return dict(row) if row else None
        except (TypeError, ValueError):
            return None
        return mdb.get_server(conn, target)

    # ---- 2.33 AI 原生运维（AIOps）与 SLO
    def aiops_visible(self, sc, sids, tids, target):
        """采集节点与平台级发现只对全局管理员可见；其余按分组可见性。"""
        target = str(target or "")
        if target.startswith(("node:", "_")):
            return bool(sc.platform_admin)
        return grp.target_visible(target.split("|", 1)[0], sids, tids)

    def aiops_scope(self, conn, sc):
        """None 表示不限（全局管理员）；否则返回按分组过滤的判定函数。"""
        if sc.everything and sc.is_admin:
            return None
        sids, tids = grp.visible_server_ids(conn, sc), grp.visible_site_ids(conn, sc)
        return lambda target: self.aiops_visible(sc, sids, tids, target)

    def aiops_get(self, u, sc, path, q):
        conn = mdb.connect()
        try:
            aiops.ensure_schema(conn)
            keep = self.aiops_scope(conn, sc)
            if path == "/api/aiops/digest":
                return self.send(200, aiops.digest(conn, keep=keep))
            status = str(q.get("status") or "live")
            if status == "all":
                status = ""
            if status not in ("", "live", "open", "acked", "resolved", "dismissed"):
                status = "live"
            try:
                limit = max(1, min(int(q.get("limit") or 200), 1000))
            except ValueError:
                limit = 200
            items = aiops.list_findings(conn, status=status, kind=str(q.get("kind") or ""), limit=limit)
            if keep is not None:
                items = [f for f in items if keep(f["target"])]
            try:
                ai_cfg = ai.load_settings(conn)
                ai_ready = bool(u["role"] == "admin" and ai.available_for(ai_cfg, u["role"]))
            except Exception:
                ai_ready = False
            invs = autoai.list_investigations(conn, keep=keep, limit=30)
            return self.send(200, {"findings": items, "digest": aiops.digest(conn, keep=keep), "ai_ready": ai_ready,
                                   "investigations": invs, "auto": tuning.public(tuning.load(conn)) if u["role"] == "admin" else None,
                                   "kinds": [{"id": k, "name": v} for k, v in aiops.KIND_LABEL.items()],
                                   "levels": [{"id": k, "name": v} for k, v in aiops.LEVEL_LABEL.items()],
                                   "statuses": [{"id": k, "name": v} for k, v in aiops.STATUS_LABEL.items()]})
        finally:
            conn.close()

    def slo_get(self, u, sc, q):
        conn = mdb.connect()
        try:
            targets = slo.list_targets(conn)
            servers = [s for s in mdb.list_servers(conn) if sc.platform_admin or sc.sees(s)]
            sites = [dict(r) for r in conn.execute("SELECT id, name, group_id FROM sites ORDER BY id")]
            if sc.platform_admin:
                visible_sites = sites
            else:
                sids, tids = grp.visible_server_ids(conn, sc), grp.visible_site_ids(conn, sc)
                visible_sites = [x for x in sites if "site:%d" % x["id"] in tids]
                targets = [t for t in targets
                           if grp.target_visible(str(t["obj"]) if t["kind"] == "s" else "site:%s" % t["obj"], sids, tids)]
            items = slo.evaluate(conn, targets=targets)
            return self.send(200, {"targets": items, "summary": slo.summary(items), "windows": list(slo.WINDOWS),
                                   "objects": {"servers": [{"id": s["id"], "name": s["name"]} for s in servers],
                                               "sites": [{"id": str(x["id"]), "name": x["name"]} for x in visible_sites]},
                                   "can_edit": u["role"] == "admin"})
        finally:
            conn.close()

    def aiops_ai_start(self, u, conn, findings, lang, audit):
        """2.47: hand selected findings to the AI assistant (approvals still apply to every change)."""
        msg_text = aiops.handle_prompt(findings, lang)
        audit("aiops_ai_request", ",".join(str(f["id"]) for f in findings), "%d 项发现交给 AI 处理" % len(findings))
        cid = ai.start(u["username"], u["role"], u["sid"], lang, "", msg_text, "aiops", audit)
        aiops.mark_ai(conn, [f["id"] for f in findings], cid)
        return cid

    def aiops_post(self, u, path, data):
        sc = self.scope(u)
        lang = "en" if data.get("lang") == "en" else "zh"
        audit = lambda action, target="", detail="": self.audit(u, action, target, detail)
        conn = mdb.connect()
        try:
            aiops.ensure_schema(conn)
            if path == "/api/aiops/scan":
                if u["role"] != "admin":
                    raise HttpError(403, "只有管理员可以触发 AI 巡检")
                items = aiops.scan(conn)
                keep = self.aiops_scope(conn, sc)
                if keep is not None:
                    items = [f for f in items if keep(f["target"])]
                live = [f for f in items if f["status"] in ("open", "acked")]
                auto_chat, auto_count, auto_note = "", 0, ""
                if data.get("ai_auto"):
                    new_live = [f for f in live if not int(f.get("ai_at") or 0)][:8]
                    if new_live:
                        try:
                            auto_chat = self.aiops_ai_start(u, conn, new_live, lang, audit)
                            auto_count = len(new_live)
                        except mdb.ValidationError as e:
                            auto_note = str(e)
                self.audit(u, "aiops_scan", "", {"findings": len(items), "live": len(live), "ai": auto_count})
                out = {"ok": True, "findings": items[:200], "digest": aiops.digest(conn, keep=keep),
                       "ai_chat": auto_chat, "ai_count": auto_count}
                if auto_note:
                    out["ai_note"] = auto_note
                return self.send(200, out)
            if path == "/api/aiops/ai-handle":
                if u["role"] != "admin":
                    raise HttpError(403, "只有管理员可以使用 AI 处理")
                raw_ids = data.get("ids")
                if not isinstance(raw_ids, list) or not raw_ids:
                    raise HttpError(400, "请选择要交给 AI 处理的发现")
                ids = []
                for x in raw_ids:
                    try:
                        x = int(x)
                    except (TypeError, ValueError):
                        continue
                    if x not in ids:
                        ids.append(x)
                picks = []
                for fid in ids[:20]:
                    f = aiops.get(conn, fid)
                    if not f:
                        continue
                    base = f["target"].split("|", 1)[0]
                    if base.startswith(("node:", "_")) and not sc.is_admin:
                        continue
                    obj = self.alert_target(conn, base)
                    if not obj or not sc.sees(obj):
                        continue
                    picks.append(f)
                if not picks:
                    raise HttpError(404, "发现不存在或无权访问")
                try:
                    cid = self.aiops_ai_start(u, conn, picks, lang, audit)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                return self.send(200, {"ok": True, "chat_id": cid, "count": len(picks)})
            if path not in ("/api/aiops/status", "/api/aiops/ticket"):
                raise HttpError(404, "接口不存在")
            try:
                fid = int(data.get("id") or 0)
            except (TypeError, ValueError):
                raise HttpError(400, "发现编号无效")
            f = aiops.get(conn, fid)
            base = (f or {}).get("target", "").split("|", 1)[0]
            if not f or (base.startswith(("node:", "_")) and not sc.is_admin):
                raise HttpError(404, "发现不存在或无权访问")
            obj = self.alert_target(conn, base)
            if not obj or not sc.sees(obj):
                raise HttpError(404, "发现不存在或无权访问")
            if not sc.manages(obj):
                raise HttpError(403, "只有管理员或该分组的管理员可以处理")
            if path == "/api/aiops/status":
                try:
                    out = aiops.set_status(conn, fid, str(data.get("status") or ""), u["username"], data.get("note") or "")
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                self.audit(u, "aiops_status", f["target"], {"id": fid, "status": out["status"], "note": out["note"]})
                return self.send(200, {"ok": True, "finding": out})
            descr = "\n".join(["AI 巡检发现：%s" % f["title"],
                              "对象：%s" % (f["target_name"] or f["target"]),
                              "证据："] + ["- %s" % x for x in f["evidence"]] +
                             (["根因候选："] + ["- %s" % x for x in f["causes"]] if f["causes"] else []) +
                             (["建议动作："] + ["- %s" % x for x in f["actions"]] if f["actions"] else []))
            try:
                t = tickets.create(conn, {"title": f["title"][:120], "descr": descr[:4000],
                                          "priority": str(data.get("priority") or "P3"),
                                          "target": f["target"][:64], "category": "incident"},
                                   u["username"], source="aiops")
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            aiops.attach_ticket(conn, fid, t["no"])
            self.audit(u, "aiops_ticket", f["target"], {"id": fid, "ticket": t["no"]})
            return self.send(200, {"ok": True, "ticket": {"no": t["no"], "title": t["title"]}})
        finally:
            conn.close()

    def slo_admin_post(self, u, path, data):
        sc = self.scope(u)
        conn = mdb.connect()
        try:
            m = re.match(r"^/api/admin/slo/(\d+)$", path)
            deleting = bool(m and (self.command == "DELETE" or str(data.get("action") or "") == "delete"))
            existing = slo.get(conn, int(m.group(1))) if m else None
            targets = ([existing] if existing else []) + ([] if deleting else [data])
            for target in targets:
                kind, obj = str(target.get("kind") or "s"), str(target.get("obj") or "")
                monitored = self.alert_target(conn, obj if kind == "s" else "site:" + obj)
                if not monitored or not sc.sees(monitored):
                    raise HttpError(404, "监控对象不存在或无权访问")
                if not sc.manages(monitored):
                    raise HttpError(403, "只能管理本租户或本分组中的 SLO")
            if deleting:
                n = slo.delete(conn, int(m.group(1)))
                self.audit(u, "slo_delete", m.group(1), "")
                return self.send(200, {"ok": True, "deleted": n})
            sid = int(m.group(1)) if m else None
            try:
                row = slo.save(conn, data, sid)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            self.audit(u, "slo_save", str(row["id"]), {"name": row["name"], "objective": row["objective"],
                                                       "window_days": row["window_days"]})
            return self.send(200, {"ok": True, "slo": row})
        finally:
            conn.close()

    # ---- 2.34 结构化日志接入与检索
    def logs_allowed(self, conn, sc):
        """None 表示管理员不限；否则按分组可见对象集合过滤（服务器 ID / site:<id>）。"""
        if sc.everything and sc.is_admin:
            return None
        sids, tids = grp.visible_server_ids(conn, sc), grp.visible_site_ids(conn, sc)
        return set(sids) | {"site:%d" % i for i in tids}

    def logs_get(self, u, sc, q):
        conn = mdb.connect()
        try:
            logstore.ensure_schema(conn)
            allowed = self.logs_allowed(conn, sc)
            tenant_scope = None if sc.platform_admin else sc.tenant_id
            try:
                hours = max(1, min(int(q.get("hours") or 24), 24 * 90))
            except ValueError:
                hours = 24
            out = logstore.search(conn, q, allowed=allowed, tenant_id=tenant_scope)
            out["stats"] = logstore.stats(conn, allowed=allowed, hours=hours, tenant_id=tenant_scope)
            out["sources"] = logstore.sources(conn, allowed=allowed, tenant_id=tenant_scope)
            out["levels"] = [{"id": k, "name": v} for k, v in logstore.LEVEL_LABEL.items()]
            out["can_edit"] = sc.platform_admin
            out["platform_admin"] = sc.platform_admin
            if sc.platform_admin:
                out["settings"] = logstore.load_settings(conn)
                out["rules"] = logstore.list_rules(conn)
                out["targets"] = logstore.list_targets(conn)
                out["servers"] = [{"id": s["id"], "name": s["name"]} for s in mdb.list_servers(conn)]
            return self.send(200, out)
        finally:
            conn.close()

    def log_correlate(self, sc, q):
        conn = mdb.connect()
        try:
            logstore.ensure_schema(conn)
            allowed = self.logs_allowed(conn, sc)
            out = logstore.correlate(conn, q.get("id"), allowed=allowed,
                                     tenant_id=None if sc.platform_admin else sc.tenant_id)
            if not out:
                raise HttpError(404, "日志不存在或无权访问")
            return self.send(200, out)
        finally:
            conn.close()

    def logs_admin_post(self, u, path, data):
        sc = self.scope(u)
        if not sc.platform_admin:
            raise HttpError(403, "日志接入与采集规则仅平台管理员可修改")
        conn = mdb.connect()
        try:
            logstore.ensure_schema(conn)
            if path in ("/api/admin/logs", "/api/admin/logs/trim"):
                if not sc.platform_admin:
                    raise HttpError(403, "全局日志设置仅平台管理员可修改")
                if path == "/api/admin/logs":
                    try:
                        cfg = logstore.save_settings(conn, data)
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                    self.audit(u, "log_settings", "", cfg)
                    return self.send(200, {"ok": True, "settings": cfg})
                n = logstore.trim(conn, force=True)
                self.audit(u, "log_trim", "", "%d 条" % n)
                return self.send(200, {"ok": True, "removed": n})
            m = re.match(r"^/api/admin/logs/rules(?:/(\d+))?$", path)
            if m:
                rid = int(m.group(1)) if m.group(1) else None
                existing = conn.execute("SELECT * FROM log_rules WHERE id=?", (rid,)).fetchone() if rid else None
                if rid and (not existing or (not sc.platform_admin and int(existing["tenant_id"] or 0) != sc.tenant_id)):
                    raise HttpError(404, "日志规则不存在或无权访问")
                if rid and (self.command == "DELETE" or str(data.get("action") or "") == "delete"):
                    n = logstore.delete_rule(conn, rid)
                    self.audit(u, "log_rule_delete", str(rid), "")
                    return self.send(200, {"ok": True, "deleted": n})
                merged = dict(existing) if existing else {}
                merged.update(data)
                merged["tenant_id"] = self.tenant_arg(u, conn, merged, dict(existing) if existing else None)
                try:
                    row = logstore.save_rule(conn, merged, rid)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                self.audit(u, "log_rule_save", str(row["id"]),
                           {"name": row["name"], "window_sec": row["window_sec"], "threshold": row["threshold"],
                            "tenant_id": row["tenant_id"]})
                return self.send(200, {"ok": True, "rule": row})
            m = re.match(r"^/api/admin/logs/targets(?:/(\d+))?$", path)
            if m:
                tid = int(m.group(1)) if m.group(1) else None
                existing = conn.execute("""SELECT t.*, s.tenant_id AS server_tenant_id FROM log_targets t
                                           LEFT JOIN servers s ON s.id=t.server_id WHERE t.id=?""", (tid,)).fetchone() if tid else None
                if tid and (not existing or not sc.platform_admin and int(existing["server_tenant_id"] or 0) != sc.tenant_id):
                    raise HttpError(404, "日志采集规则不存在或无权访问")
                if tid and (self.command == "DELETE" or str(data.get("action") or "") == "delete"):
                    n = logstore.delete_target(conn, tid)
                    self.audit(u, "log_target_delete", str(tid), "")
                    return self.send(200, {"ok": True, "deleted": n})
                merged = dict(existing) if existing else {}
                merged.update(data)
                server = mdb.get_server(conn, str(merged.get("server_id") or ""))
                if not server or not sc.sees(server):
                    raise HttpError(404, "服务器不存在或无权访问")
                try:
                    row = logstore.save_target(conn, merged, tid)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                self.audit(u, "log_target_save", str(row["id"]),
                           {"name": row["name"], "server_id": row["server_id"], "kind": row["kind"]})
                return self.send(200, {"ok": True, "target": row})
            raise HttpError(404, "接口不存在")
        finally:
            conn.close()

    def agent_logs(self):
        """日志上报：Bearer smk_ 令牌 + ingest 权限，沿用对外 API 总开关、来源白名单与限速。"""
        try:
            ctx = self.agent_ctx()
        except AgentReplied:
            return
        if "ingest" not in ctx.get("scopes", []):
            raise HttpError(403, "令牌没有日志上报权限")
        try:
            body = json.loads(self.raw_body(logstore.MAX_BYTES).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "请求格式错误：JSON")
        events = body.get("events") if isinstance(body, dict) else body
        if not isinstance(events, list):
            raise HttpError(400, "请求格式：{\"events\": [{\"source\": \"web1\", \"level\": \"error\", \"message\": \"...\"}]}")
        conn = mdb.connect()
        try:
            try:
                out = logstore.ingest(conn, events, actor=ctx["account"])
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        mdb.audit(ctx["account"], self.client_ip(), "logs_ingest", "",
                  {"token": ctx["token_name"], "accepted": out["accepted"], "skipped": out["skipped"]})
        return self.send(200, {"ok": True, "accepted": out["accepted"], "skipped": out["skipped"],
                               "retention_days": out["retention_days"]})

    def config_admin_post(self, u, path, data):
        """2.35 配置即代码：导出（不含凭据）、差异预览、确认导入（失败整体回滚）。"""
        if path not in ("/api/admin/config/export", "/api/admin/config/preview", "/api/admin/config/apply"):
            raise HttpError(404, "接口不存在")
        conn = mdb.connect()
        try:
            if path.endswith("/export"):
                pkg = configcode.export_bundle(conn, u["username"])
                sec = pkg["sections"]
                self.audit(u, "config_export", "", {"servers": len(sec["servers"]), "sites": len(sec["sites"]),
                                                    "templates": len(sec["templates"]), "screens": len(sec["screens"]),
                                                    "checksum": pkg["checksum"]})
                return self.send(200, {"ok": True, "bundle": pkg,
                                       "filename": "opspulse-config-%s.json" % time.strftime("%Y%m%d-%H%M")})
            if path.endswith("/preview"):
                try:
                    return self.send(200, configcode.preview(conn, data.get("bundle")))
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            try:
                out = configcode.apply(conn, data.get("bundle"), u["username"])
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        self.audit(u, "config_import", "", {"totals": out["totals"], "checksum": (data.get("bundle") or {}).get("checksum")})
        return self.send(200, out)

    def report_allowed(self, u, definition):
        sc = self.scope(u)
        return bool(definition and (sc.platform_admin or int(definition.get("tenant_id") or 0) == sc.tenant_id))

    def reports_get(self, u, path, q):
        """2.36 自定义报表：列表、预览、导出（CSV / PDF / 打印页）。PDF 依赖缺失时明确返回 503。"""
        sc = self.scope(u)
        conn = mdb.connect()
        try:
            if path == "/api/admin/reports":
                reportdefs.ensure_schema(conn)
                groups = [{"id": g["id"], "name": g.get("name") or str(g["id"]), "parent": g.get("parent_id")}
                          for g in grp.list_groups(conn)]
                return self.send(200, {"defs": reportdefs.list_defs(conn, None if sc.platform_admin else sc.tenant_id), "groups": groups,
                                       "components": [{"id": c, "label": l} for c, l in reportdefs.COMPONENTS],
                                       "freqs": reportdefs.FREQS, "formats": reportdefs.FORMATS,
                                       "weekdays": reportdefs.WEEKDAYS, "pdf": pdfreport.status(),
                                       "pdf_job": secscan.tool_job("reportlab"),
                                       "pdf_running": ("tool:reportlab" in SEC_JOBS)})
            m = re.match(r"^/api/admin/reports/(\d+)/(preview|export)$", path)
            if not m:
                raise HttpError(404, "接口不存在")
            d = reportdefs.get_def(conn, int(m.group(1)))
            if not self.report_allowed(u, d):
                raise HttpError(404, "报表不存在")
            result = reportdefs.render(conn, d)
            if m.group(2) == "preview":
                return self.send(200, {"report": result, "lines": reportdefs.text_lines(result), "def": d})
            fmt = str(q.get("format") or "csv").lower()
            name = "report-%d-%s" % (d["id"], time.strftime("%Y%m%d-%H%M"))
            if fmt == "csv":
                blob, ctype, ext = reportdefs.csv_bytes(result), "text/csv; charset=utf-8", "csv"
            elif fmt == "html":
                blob, ctype, ext = reportdefs.html_bytes(result), "text/html; charset=utf-8", "html"
            elif fmt == "pdf":
                try:
                    blob = pdfreport.render(result)
                except pdfreport.PdfUnavailable as e:
                    raise HttpError(503, str(e))
                ctype, ext = "application/pdf", "pdf"
            else:
                raise HttpError(400, "导出格式只支持 csv / html / pdf")
            self.audit(u, "report_export", d["name"],
                       {"format": fmt, "days": d["days"], "components": d["components"], "groups": d["groups"]})
            disp = "inline" if fmt == "html" else "attachment"      # 打印页直接在新标签打开，便于 Ctrl+P 另存为 PDF
            return self.send(200, blob, ctype, headers={
                "Content-Disposition": '%s; filename="%s.%s"' % (disp, name, ext)})
        finally:
            conn.close()

    def reports_admin_post(self, u, path, data):
        """2.36 自定义报表：保存 / 删除 / 立即发送。"""
        sc = self.scope(u)
        if path == "/api/admin/reports/pdf-dep":
            action = str(data.get("action") or "").strip()
            if action not in ("install", "uninstall"):
                raise HttpError(400, "操作无效")
            ok, job = start_tool_job("reportlab", action)
            if not ok:
                raise HttpError(429, job)
            self.audit(u, "report_pdf_dep", action, "")
            return self.send(200, {"started": True, "job": job})
        conn = mdb.connect()
        try:
            if path == "/api/admin/reports/save":
                rid = data.get("id")
                existing = reportdefs.get_def(conn, int(rid or 0)) if rid else None
                if rid and not self.report_allowed(u, existing):
                    raise HttpError(404, "报表不存在")
                tenant_id = existing["tenant_id"] if existing else self.tenant_arg(u, conn, data)
                try:
                    row = reportdefs.save_def(conn, data, int(rid) if rid else None, u["username"], tenant_id=tenant_id)
                except (TypeError, ValueError):
                    raise HttpError(400, "报表 ID 无效")
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                self.audit(u, "report_save", row["name"],
                           {"days": row["days"], "components": row["components"], "groups": row["groups"],
                            "enabled": row["enabled"], "schedule": row["schedule"], "formats": row["formats"]})
                return self.send(200, {"ok": True, "report": row})
            rid = data.get("id")
            if path == "/api/admin/reports/delete":
                d = reportdefs.get_def(conn, rid or 0)
                if not self.report_allowed(u, d):
                    raise HttpError(404, "报表不存在")
                reportdefs.delete_def(conn, d["id"])
                self.audit(u, "report_delete", d["name"], "")
                return self.send(200, {"ok": True})
            if path == "/api/admin/reports/run":
                d = reportdefs.get_def(conn, rid or 0)
                if not self.report_allowed(u, d):
                    raise HttpError(404, "报表不存在")
                try:
                    result, res = reportdefs.run(conn, d, only=data.get("channel") or None)
                except RuntimeError as e:
                    raise HttpError(400, str(e))
                self.audit(u, "report_run", d["name"],
                           [r["channel"] + ("：成功" if r["ok"] else "：失败") for r in res])
                if not res:
                    raise HttpError(400, "没有启用的通知通道。请先在「告警与通知」里配置 Webhook 或邮件")
                return self.send(200, {"ok": True, "results": res, "title": result["title"]})
            raise HttpError(404, "接口不存在")
        finally:
            conn.close()

    def tenants_get(self, u):
        if not self.scope(u).platform_admin:
            raise HttpError(403, "只有平台管理员可以管理租户")
        conn = mdb.connect()
        try:
            return self.send(200, {"tenants": tenants.list_tenants(conn), "platform": tenants.usage(conn, 0)})
        finally:
            conn.close()

    def tenants_admin_post(self, u, path, data):
        if not self.scope(u).platform_admin:
            raise HttpError(403, "只有平台管理员可以管理租户")
        conn = mdb.connect()
        try:
            try:
                if path == "/api/admin/tenants":
                    row = tenants.save(conn, data)
                    action = "tenant_create"
                else:
                    m = re.match(r"^/api/admin/tenants/(\d+)/(update|delete)$", path)
                    if not m:
                        raise HttpError(404, "接口不存在")
                    tid, operation = int(m.group(1)), m.group(2)
                    if operation == "delete":
                        row = tenants.get(conn, tid)
                        tenants.delete(conn, tid)
                        action = "tenant_delete"
                    else:
                        row = tenants.save(conn, data, tid)
                        action = "tenant_update"
            except tenants.TenantError as e:
                raise HttpError(e.status, e.message)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        self.audit(u, action, str(row["id"]), {"name": row["name"], "quota": row["quota"],
                                               "enabled": row["enabled"], "notify_email": row["notify_email"]})
        return self.send(200, {"ok": True, "tenant": row})

    def restore_get(self, u, path, q):
        """2.38 恢复演练：备份列表、演练历史、报告查看与下载。报告里只有计数与结论，没有明文密钥。"""
        if path == "/api/admin/restore":
            return self.send(200, {"backups": restorecheck.list_backups(), "reports": restorecheck.list_reports(),
                                   "backend": mdb.db_backend(), "version": mdb.VERSION,
                                   "has_vault_key": restorecheck.has_server_key()})
        m = re.match(r"^/api/admin/restore/report/(drill-[0-9]{14}-[a-z0-9]{4})$", path)
        if not m:
            raise HttpError(404, "接口不存在")
        try:
            r = restorecheck.get_report(m.group(1))
        except restorecheck.RestoreError as e:
            raise HttpError(404, str(e))
        if str(q.get("download") or "") == "1":
            blob = json.dumps(r, ensure_ascii=False, indent=2).encode("utf-8")
            return self.send(200, blob, "application/json; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="%s.json"' % m.group(1)})
        return self.send(200, {"report": r})

    def restore_admin_post(self, u, path, data):
        """2.38：预检只读；演练在隔离目录恢复副本，不碰生产库。vault.key 只用于当次校验，不写日志、不入库。"""
        name = str(data.get("backup") or "")
        key = str(data.get("vault_key") or "")
        try:
            if path == "/api/admin/restore/precheck":
                r = restorecheck.precheck(name, key)
                self.audit(u, "restore_precheck", name, {"ok": r["ok"], "blocking": r["blocking"]})
                return self.send(200, {"report": r})
            if path == "/api/admin/restore/drill":
                r = restorecheck.drill(name, key, by=u["username"])
                self.audit(u, "restore_drill", name, {"id": r.get("id"), "ok": r.get("ok")})
                return self.send(200, {"report": r})
        except restorecheck.RestoreError as e:
            raise HttpError(400, str(e))
        raise HttpError(404, "接口不存在")

    def tenant_arg(self, u, conn, data, current=None):
        try:
            return tenants.assignment(conn, u, data, current)
        except tenants.TenantError as e:
            raise HttpError(e.status, e.message)

    def group_arg(self, u, data, current=None):
        """(given, group_id) from a form. Managers must keep objects inside the groups they manage."""
        if "group_id" not in data:
            if current is None and u["role"] != "admin":
                raise HttpError(400, "请选择分组")
            return False, current
        v = data.get("group_id")
        try:
            gid = int(v) if v not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            raise HttpError(400, "分组无效")
        sc = self.scope(u)
        if gid is not None:
            conn = mdb.connect()
            try:
                if not conn.execute("SELECT 1 FROM groups WHERE id=?", (gid,)).fetchone():
                    raise HttpError(400, "分组不存在")
            finally:
                conn.close()
        if not sc.is_admin and (gid is None or not sc.manages_group(gid)):
            raise HttpError(403, "只能放在你管理的分组中")
        return True, gid

    def body(self, limit=MAX_BODY):
        # CSRF defence: JSON body + custom header (cannot be sent cross-site without CORS) + SameSite=Strict cookie
        if self.headers.get("X-Requested-With") != "monitor":
            raise HttpError(403, "请求来源无效")
        length = int(self.headers.get("Content-Length") or 0)
        if length > limit:
            raise HttpError(413, "请求过大")
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw or "{}")
        except ValueError:
            raise HttpError(400, "请求格式错误")
        if not isinstance(data, dict):
            raise HttpError(400, "请求格式错误")
        return data

    def audit(self, user, action, target="", detail=""):
        mdb.audit(user["username"] if user else "", self.client_ip(), action, target, detail)

    # ---- routing
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.upgraded = False
        if self.path.startswith("/scim/"):                    # 2.39: SCIM 走 Bearer 令牌，不走控制台会话
            return self.scim_request("GET")
        try:
            self.route_get()
        except HttpError as e:
            if not self.upgraded:
                self.send(e.code, {"error": e.msg})
        except vault.VaultError as e:              # 1.6.3: missing / wrong vault.key -> say so instead of a bare 500
            if not self.upgraded:
                self.send(503, {"error": "加密密钥不可用：%s" % e})
        except Exception as e:
            if self.upgraded:                      # already a WebSocket: never write an HTTP response into it
                print("terminal error:", type(e).__name__, e, flush=True)
            else:
                self.send(500, {"error": "服务器内部错误：%s" % type(e).__name__})

    def do_POST(self):
        if READER:
            return self.send(405, {"error": "read worker"})
        latest_cache_clear()                    # 2.50: any change may affect the overview
        if self.path.startswith("/scim/"):
            return self.scim_request("POST")
        try:
            self.route_post()
        except HttpError as e:
            self.send(e.code, {"error": e.msg})
        except vault.VaultError as e:
            self.send(503, {"error": "加密密钥不可用：%s" % e})
        except Exception as e:
            self.send(500, {"error": "服务器内部错误：%s" % type(e).__name__})

    def do_PUT(self):
        if self.path.startswith("/scim/"):
            return self.scim_request("PUT")
        self.send(404, {"error": "接口不存在"})

    def do_PATCH(self):
        if self.path.startswith("/scim/"):
            return self.scim_request("PATCH")
        self.send(404, {"error": "接口不存在"})

    def do_DELETE(self):
        if self.path.startswith("/scim/"):
            return self.scim_request("DELETE")
        self.send(404, {"error": "接口不存在"})

    def scim_request(self, method):
        """2.39 SCIM 2.0：Bearer 令牌认证，响应统一 application/scim+json。"""
        try:
            name = scim.token_name(self.headers.get("Authorization") or "")
            if not name:
                return self.send(401, scim.error(401, "需要 Authorization: Bearer <SCIM 令牌>"), scim.CTYPE)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            u = urlsplit(self.path)
            status, obj, hdrs = scim.handle(method, u.path, parse_qs(u.query), raw,
                                            "scim:" + name, self.client_ip(), self.headers)
            self.send(status, "" if status == 204 else obj, scim.CTYPE, headers=hdrs)
        except Exception as e:
            self.send(500, scim.error(500, "SCIM 处理失败：%s" % type(e).__name__), scim.CTYPE)

    def serve_static(self, name, headers=None):
        if not RE_STATIC.match(name) or ".." in name:
            raise HttpError(404, "not found")
        ext = os.path.splitext(name)[1].lower()
        if ext not in STATIC_TYPES:
            raise HttpError(404, "not found")
        path = os.path.realpath(os.path.join(STATIC_DIR, name))
        if not path.startswith(os.path.realpath(STATIC_DIR) + os.sep) or not os.path.isfile(path):
            raise HttpError(404, "not found")
        raw, gz, etag = static_entry(path, ext)
        cache = "no-cache"
        if ext == ".html":                                          # 2.51.1: 页面里的静态文件带内容指纹
            raw, gz, etag = versioned_html(raw)
        else:
            v = parse_qs(urlsplit(self.path).query).get("v", [""])[0]
            if v and v == etag.strip('"'):                         # 指纹与当前内容一致：浏览器长期缓存，不再每次确认
                cache = "public, max-age=31536000, immutable"
        # otherwise revalidate every time (no-cache) so a deployment is picked up at once; unchanged files answer 304
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache)
            for k, v in dict(SECURITY_HEADERS, **(headers or {})).items():
                self.send_header(k, v)
            self.end_headers()
            return
        self.send(200, raw, STATIC_TYPES[ext], headers=dict(headers or {}, ETag=etag), cache=cache, gz=gz)

    def twin_view(self, path):
        """1.6.2: the full-screen digital twin display for a site (layout page from static/twinx/)."""
        m = re.match(r"^/twin-view/s/([A-Za-z0-9_-]{20,64})/?$", path)
        conn = mdb.connect()
        try:
            if m:
                r = screens.share_by_token(conn, m.group(1))
                if not r:
                    raise HttpError(404, "分享链接无效、已停用或已过期")
                q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
                ids = json.loads(r["screens"] or "[]")
                want = q.get("screen") or next((i for i in ids if str(i).startswith(twin.SCREEN_PREFIX)), "")
                site = twin.site_for_screen(conn, want) if want in ids else None
            else:
                m = re.match(r"^/twin-view/([a-z0-9]{2,20})/?$", path)
                if not m:
                    raise HttpError(404, "not found")
                if not self.current_user():
                    return self.send(302, b"", "text/plain", headers={"Location": "/#/twin?site=" + m.group(1)})
                site = twin.get_site(conn, m.group(1))
        finally:
            conn.close()
        layout = ((site or {}).get("cfg") or {}).get("layout") or "custom"
        if not site or layout not in twin.LAYOUTS or layout == "custom":
            raise HttpError(404, "这个站点没有设置展示布局")
        return self.serve_static("twinx/%s.html" % layout, headers=TWIN_VIEW_HEADERS)

    def route_get(self):
        if READER:                                   # 2.0: read workers answer only the read-only monitoring APIs
            p = urlsplit(self.path).path
            if not any(p == x or p.startswith(x + "/") for x in READER_PATHS):
                raise HttpError(404, "not found")
        if self.headers.get("Host"):
            LAST_SITE[0] = self.site_name() or LAST_SITE[0]   # v2.17: callback URLs shown to the AI assistant
        url = urlsplit(self.path)
        path = unquote(url.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}

        if path == "/api/node/assignments":                # 2.0: collector nodes (token, no session)
            return self.node_assignments()
        # public: page shell and static assets (no data in them)
        if path == "/healthz":                                      # 2.40: LB 存活检查（进程活着）
            return self.send(200, {"ok": True, "version": mdb.VERSION})
        if path == "/readyz":                                       # 2.40: 就绪检查（能读写数据库才接流量）
            try:
                conn = mdb.connect()
                try:
                    conn.execute("SELECT 1")
                    conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('readyz_probe',?)", (str(int(time.time())),))
                    conn.commit()
                finally:
                    conn.close()
                return self.send(200, {"ok": True, "db": "rw"})
            except Exception as e:
                return self.send(503, {"ok": False, "error": "数据库不可读写：%s" % type(e).__name__})
        if path in ("/", "/index.html"):
            return self.serve_static("index.html")
        if path.startswith("/static/"):
            return self.serve_static(path[len("/static/"):])
        if path.startswith("/twin-view/"):                               # 1.6.2: digital twin display layouts
            return self.twin_view(path)
        if path == "/favicon.ico":
            return self.serve_static("favicon.ico")              # browsers that do not use the SVG icon ask for this
        if path.startswith("/agent/"):                       # 1.7: agent program and installers (no secret inside)
            return self.agent_download(path[len("/agent/"):])
        if path == "/api/agent/pull":                        # 1.7: pull-mode config (Bearer agent key)
            conn = mdb.connect()
            try:
                agent, server = hostagent.authenticate(conn, self.headers.get("Authorization"))
            except hostagent.AgentError as e:
                raise HttpError(e.code, e.message)
            finally:
                conn.close()
            return self.send(200, hostagent.pull_config(agent, server))

        if path == "/api/version":
            return self.send(200, {"version": mdb.VERSION})
        if path == "/api/branding":                          # public: the sign-in page needs it
            conn = mdb.connect()
            try:
                b = branding.public(conn)
                b["licensee"] = licensing.licensee_line(conn)   # 1.6.2: shown on the sign-in page
                b["sso"] = sso.public(sso.load(conn))         # v2.17: external sign-in buttons
            finally:
                conn.close()
            return self.send(200, b)
        m = re.match(r"^/api/sso/callback/([a-z0-9]+)$", path)
        if m:                                                # v2.17: provider redirects back here (GET)
            return self.sso_callback(m.group(1), q)
        if path == "/api/saml/metadata":
            conn = mdb.connect()
            try:
                cfg = sso.load(conn)
            finally:
                conn.close()
            return self.send(200, saml.metadata(cfg["providers"]["saml"], self.sso_base(cfg)),
                             "application/samlmetadata+xml; charset=utf-8")
        if path == "/mcp":                                   # v2.16: Streamable HTTP without a server-sent stream
            return self.send(405, {"error": "use POST"}, headers={"Allow": "POST"})
        if path == "/api/agent/v1/tools":
            try:
                ctx = self.agent_ctx()
            except AgentReplied:
                return
            return self.send(200, {"tools": agentapi.tools_for(ctx), "account": ctx["account"], "scopes": ctx["scopes"]})
        if path == "/api/agent/v1/metrics":
            try:
                ctx = self.agent_ctx()
            except AgentReplied:
                return
            if "read" not in ctx.get("scopes", []):
                raise HttpError(403, "令牌没有读取权限")
            conn = mdb.connect()
            try:
                text = diag.prometheus(conn)
            finally:
                conn.close()
            return self.send(200, text, "text/plain; version=0.0.4; charset=utf-8")
        if path in ("/screen", "/screen/") or re.match(r"^/screen/[a-z0-9-]{2,32}$", path) or \
                re.match(r"^/s/[A-Za-z0-9_-]{20,64}$", path):                    # 1.4.0: big screens (page shell only)
            return self.serve_static("screen.html")
        m = re.match(r"^/api/share/([A-Za-z0-9_-]{20,64})(/data)?$", path)
        if m:
            return self.share_get(m.group(1), bool(m.group(2)), q)
        if path.startswith("/api/ext/v1/"):                                       # 1.4.0: external ticket system
            return self.ext_api("GET", path, q)
        if path in ("/api/session", "/api/login"):
            u = self.current_user()
            term, ai_on, sc, lic, brand, trend_view = "", False, None, None, None, None
            tune = tuning.DEFAULTS
            if u:
                conn = mdb.connect()
                try:
                    brand = branding.private(conn)
                    term = terminal.mode_for(terminal.load_settings(conn), u["role"])
                    ai_cfg = ai.load_settings(conn)
                    ai_on = ai.available_for(ai_cfg, u["role"])
                    me = conn.execute("SELECT auth_source, ai_name FROM users WHERE username=?", (u["username"],)).fetchone()
                    st = licensing.status(conn)
                    lic = {"edition": st["edition"], "label": st["edition_label"], "licensee": licensing.licensee_line(conn)}
                    sto = storage.load_settings(conn)
                    trend_view = {"view": sto["view_default"], "fy_start": sto["fy_start"]}
                    if u["role"] == "admin" and (st["over"] or st["expired"] or st["error"] or st.get("grace_days_left") or 0 <= st.get("days_left", 99) <= 30):
                        lic["warn"] = st["error"] or st.get("warn") or ("已启用 %d 台，超过%s允许的 %d 台，超出部分不会采集。价格与订购方式见“系统设置 → 许可证”" % (st["used"], st["edition_label"], st["max_nodes"])
                                                      if st["over"] else "许可证将在 %d 天后到期" % st["days_left"])
                    tune = tuning.load(conn)
                finally:
                    conn.close()
                sc = self.scope(u).summary()
            return self.send(200, {"auth": bool(u), "version": mdb.VERSION, "terminal": term, "ai": ai_on, "branding": brand, "license": lic,
                                   "collect_interval": int(tune["collect_interval"]), "ai_stream": bool(tune["ai_stream"]),
                                   "user": {"username": u["username"], "role": u["role"], "mfa": bool(u["totp_enabled"] or u["passkeys"]),
                                            "totp": bool(u["totp_enabled"]), "passkeys": u["passkeys"],
                                            "mfa_policy": u["mfa_policy"], "lang": u.get("lang") or "", "theme": u.get("ui_theme") or "",
                                            "scope": sc, "tenant_id": (sc or {}).get("tenant_id", 0),
                                            "platform_admin": bool((sc or {}).get("platform_admin")),
                                            "auth_source": me["auth_source"] if me else "local",
                                            "ai_name": (me["ai_name"] if me else "") or ai_cfg.get("name", ""),
                                            "ai_name_own": me["ai_name"] if me else "",
                                            "ai_name_default": ai_cfg.get("name", ""), "trend": trend_view} if u else None})
        if path == "/api/logout":
            return self.logout()

        if path == "/api/openapi.json":                     # 1.12: 令牌或管理员会话都可读取
            return self.openapi_doc()

        u = self.require()
        msg = demo.get_denied(u["username"], path)
        if msg:
            raise HttpError(403, msg)
        sc = self.scope(u)
        enforce_tenant_admin(u, path, "GET")
        if path == "/api/guide":                            # 2.24: 使用说明（所有登录用户可看）
            return self.send(200, guide.public())
        if path == "/api/me/identities":                    # v2.17
            conn = mdb.connect()
            try:
                cfg = sso.load(conn)
                src = conn.execute("SELECT auth_source FROM users WHERE username=?", (u["username"],)).fetchone()[0]
                bound = sso.identities(conn, u["username"])
            finally:
                conn.close()
            return self.send(200, {"available": sso.public(cfg), "bound": [{k: b[k] for k in ("provider", "email", "name",
                                   "created_at", "last_used")} for b in bound], "auth_source": src})
        if path == "/api/latest":
            if "since" in q:                                         # 2.0: incremental refresh
                return self.send(200, latest_delta(q.get("since") or "", None if sc.platform_admin else sc))
            return self.send_latest(u, sc)
        if path == "/api/screens" or path.startswith("/api/screens/"):
            return self.screens_get(u, sc, path, q)
        if path in ("/api/tickets", "/api/oncall") or path.startswith("/api/tickets/"):
            return self.tickets_get(u, path, q)
        if path.startswith("/api/admin/screens") or path.startswith("/api/admin/tickets"):
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.screens_admin_get(u, path) if path.startswith("/api/admin/screens") else self.tickets_admin_get(u, path)
        if path == "/api/groups":
            conn = mdb.connect()
            try:
                return self.send(200, {"groups": grp.tree_view(conn, sc), "scope": sc.summary()})
            finally:
                conn.close()
        if path == "/api/twins" or path.startswith("/api/twins/"):   # 1.6.0: digital twin
            return self.twins_get(u, sc, path)
        if path == "/api/trend":                                     # 1.5.0: long-term trends
            return self.send(200, get_trend(q, None if sc.platform_admin else sc))
        if path == "/api/trend/summary":
            return self.send(200, get_trend_summary(q, None if sc.platform_admin else sc))
        if path == "/api/history":
            try:
                hours = int(q.get("hours", "72"))
                max_points = int(q.get("max_points") or 0)
            except ValueError:
                raise HttpError(400, "hours 参数无效")
            data = get_history(hours, q.get("server") or None, None if sc.platform_admin else sc, max_points)
            return self.send(200, data)
        if path == "/api/service":
            return self.service_detail(u, q)
        if path == "/api/me/mfa":
            return self.my_mfa_status(u)
        if path == "/api/sites":
            return self.send(200, get_sites(None if sc.platform_admin else sc))
        if path == "/api/cloud" or path.startswith("/api/cloud/"):    # 1.6.2
            return self.cloud_get(u, path, q, sc)
        if path == "/api/alerts/history":
            try:
                days = max(1, min(int(q.get("days") or 7), 3650))
            except ValueError:
                days = 7
            conn = mdb.connect()
            try:
                items = history.incidents(conn, int(time.time()) - days * 86400, server=q.get("server", ""),
                                          level=q.get("level", ""), status=q.get("status", ""))
                names = history.target_names(conn)
                first = conn.execute("SELECT MIN(ts) FROM alert_events").fetchone()[0]
                if not sc.platform_admin:
                    sids, tids = grp.visible_server_ids(conn, sc), grp.visible_site_ids(conn, sc)
                    items = [i for i in items if (i["server_id"].startswith("trace:") and
                                                  int(i.get("tenant_id") or 0) == sc.tenant_id) or
                             (not i["server_id"].startswith("trace:") and i["server_id"] != "_collector" and
                              grp.target_visible(i["server_id"], sids, tids))]
                    visible_targets = {i["server_id"] for i in items}
                    names = {k: v for k, v in names.items() if k in visible_targets or grp.target_visible(k, sids, tids)}
                manageable = set()
                if sc.is_manager and not sc.is_admin:
                    cloudmon.ensure_schema(conn)
                    manageable = {s["id"] for s in mdb.list_servers(conn) if sc.manages(s)}
                    manageable |= {"site:%d" % r["id"] for r in conn.execute("SELECT * FROM sites") if sc.manages(dict(r))}
                    manageable |= {"cloud:%d" % r["id"] for r in conn.execute("SELECT * FROM cloud_accounts") if sc.manages(dict(r))}
                for item in items:
                    item["can_ack"] = bool(item["end"] is None and not item.get("ack_at") and
                                           (sc.is_admin or item["server_id"] in manageable))
            finally:
                conn.close()
            return self.send(200, {"incidents": items, "summary": history.summary(items), "days": days,
                                   "targets": [{"id": k, "name": v} for k, v in names.items() if k != "*"],
                                   "since_first_event": first})
        if path == "/api/aiops" or path == "/api/aiops/digest":          # 2.33: AI 原生运维
            return self.aiops_get(u, sc, path, q)
        if path == "/api/slo":                                          # 2.33: SLO 与错误预算
            return self.slo_get(u, sc, q)
        if path == "/api/logs":                                         # 2.34: 结构化日志检索
            return self.logs_get(u, sc, q)
        if path == "/api/logs/correlate":                              # 2.45: 日志关联调用链、告警与快照
            return self.log_correlate(sc, q)
        if path == "/api/admin/tenants":                                  # 2.42: 租户管理仅平台管理员
            return self.tenants_get(u)
        if path == "/api/admin/reports" or path.startswith("/api/admin/reports/"):   # 2.36: 自定义报表
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.reports_get(u, path, q)
        if path == "/api/admin/restore" or path.startswith("/api/admin/restore/"):   # 2.38: 恢复预检与演练
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.restore_get(u, path, q)
        if path == "/api/admin/scim/tokens":                            # 2.39: SCIM 令牌（只列元信息，不回显令牌）
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.send(200, {"tokens": scim.list_tokens()})
        if path == "/api/admin/ha":                                     # 2.40: 采集器主备状态
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.send(200, ha.cluster_status())
        if path == "/api/traces/overview":                              # 2.41–2.47: 调用链、APM 与 OTLP Metrics
            tenant_scope = None if sc.platform_admin else sc.tenant_id
            service = q.get("service") or ""
            hours = q.get("hours") or 24
            data = traces.overview(hours, service, tenant_id=tenant_scope)
            data["stats"] = traces.stats(tenant_id=tenant_scope)
            data["otlp_metrics"] = traces.metric_overview(hours, service, tenant_id=tenant_scope)
            data["can_edit"] = u["role"] == "admin"
            if u["role"] == "admin":
                data["rules"] = traces.list_rules(tenant_id=tenant_scope)
            return self.send(200, data)
        if path == "/api/traces/metrics":
            return self.send(200, traces.metric_overview(q.get("hours") or 24, q.get("service") or "",
                                                         tenant_id=None if sc.platform_admin else sc.tenant_id))
        if path == "/api/traces/list":
            return self.send(200, {"traces": traces.list_traces(q.get("service") or "", q.get("hours") or 24,
                                                                q.get("limit") or 50, q.get("error") == "1",
                                                                tenant_id=None if sc.platform_admin else sc.tenant_id)})
        if path == "/api/traces/errors":
            return self.send(200, {"errors": traces.errors(q.get("hours") or 24, q.get("service") or "",
                                                           tenant_id=None if sc.platform_admin else sc.tenant_id)})
        m = re.match(r"^/api/traces/detail/([0-9a-fA-F]{16,32})$", path)
        if m:
            try:
                return self.send(200, traces.trace_detail(m.group(1), tenant_id=None if sc.platform_admin else sc.tenant_id))
            except traces.TraceError as e:
                raise HttpError(e.status, e.message)
        if path == "/api/admin/traces/tokens":
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.send(200, {"tokens": traces.list_tokens(tenant_id=None if sc.platform_admin else sc.tenant_id)})
        if path == "/api/maintenance":
            conn = mdb.connect()
            try:
                wins, names = history.windows(conn), history.target_names(conn)
                if not sc.platform_admin:
                    sids, tids = grp.visible_server_ids(conn, sc), grp.visible_site_ids(conn, sc)
                    wins = [w for w in wins if grp.target_visible(w["target"], sids, tids)]
                    names = {k: v for k, v in names.items() if grp.target_visible(k, sids, tids)}
                if not sc.is_admin:                    # targets offered in the form: what this user may change
                    conn2 = mdb.connect()
                    try:
                        msids = {s["id"] for s in mdb.list_servers(conn2) if sc.manages(s)}
                        mtids = {r["id"] for r in conn2.execute("SELECT id, group_id FROM sites") if sc.manages(dict(r))}
                    finally:
                        conn2.close()
                    names = {k: v for k, v in names.items() if k != "*" and grp.target_visible(k, msids, mtids)} if sc.is_manager else {}
                return self.send(200, {"windows": wins, "targets": [{"id": k, "name": v} for k, v in names.items()]})
            finally:
                conn.close()
        if path == "/api/me/sessions":
            items = self.list_sessions(u["username"], u["sid"])
            if demo.is_demo_user(u["username"]):                   # other visitors' devices and addresses stay private
                items = [x for x in items if x.get("current")]
            return self.send(200, {"sessions": items})
        if path == "/api/terminal/ws":
            return self.terminal_ws(u, q)
        if path == "/api/ai/pending":                                   # 1.6.7: everything the AI is waiting on
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            conn = mdb.connect()
            try:
                items = ai.pending_list(conn, u["username"])
                fixes = [{"id": r["id"], "kind": r["kind"], "title": (r["plan"] or {}).get("title") or r.get("reason") or "",
                          "summary": (r["plan"] or {}).get("summary") or "", "created_by": r.get("created_by") or r.get("token_name") or "",
                          "reason": r.get("reason") or "", "created_at": r.get("created_at") or 0,
                          "servers": len((r["plan"] or {}).get("servers") or [])}
                         for r in agentapi.list_requests(conn, 100, "pending")]
            finally:
                conn.close()
            for it in items:
                it["fresh_verify"] = ai_needs_fresh(it["id"])
            return self.send(200, {"items": items, "fixes": fixes, "stepup_ok": ai_stepup_ok(u)})
        if path == "/api/ai/decided":                                   # 2.52.1: 待审批页的处理记录
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            try:
                days = max(1, min(int(q.get("days") or 30), 365))
            except ValueError:
                days = 30
            conn = mdb.connect()
            try:
                items = ai.decided_list(conn, u["username"], days=days)
                since = int(time.time()) - days * 86400
                fixes = [{"id": r["id"], "kind": r["kind"], "title": (r["plan"] or {}).get("title") or r.get("reason") or "",
                          "created_by": r.get("created_by") or r.get("token_name") or "", "decided_by": r.get("decided_by") or "",
                          "decided_at": r.get("decided_at") or 0, "created_at": r.get("created_at") or 0,
                          "status": r["status"], "status_label": r.get("status_label") or r["status"],
                          "summary": str((r.get("result") or {}).get("summary") or "")[:300],
                          "servers": len((r["plan"] or {}).get("servers") or [])}
                         for r in agentapi.list_requests(conn, 500, "")
                         if r["status"] != "pending" and max(r.get("decided_at") or 0, r.get("created_at") or 0) >= since][:200]
            finally:
                conn.close()
            return self.send(200, {"items": items, "fixes": fixes, "days": days})
        if path == "/api/ai/grants":                                    # 1.6.2: "confirm once" grants
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            conn = mdb.connect()
            try:
                rows = aigrants.list_active(conn, u["username"])
            finally:
                conn.close()
            for g in rows:
                g["scope_text"] = aigrants.scope_text(g, "en" if q.get("lang") == "en" else "zh")
            return self.send(200, {"grants": rows, "max_days": aigrants.MAX_DAYS})
        if path == "/api/ai/chats":
            conn = mdb.connect()
            try:
                cfg = ai.load_settings(conn)
                p = ai.active_profile(cfg)
                return self.send(200, {"enabled": ai.available_for(cfg, u["role"]), "chats": ai.list_chats(conn, u["username"]),
                                       "model": "%s · %s" % (p["name"], p["model"]) if p else "",
                                       "vision": bool(p and p.get("vision")), "accept": aifiles.ACCEPT,
                                       "write": u["role"] == "admin" and cfg.get("write", True)})
            finally:
                conn.close()
        m = re.match(r"^/api/ai/files/([0-9a-f]{24})/raw$", path)
        if m:                                                # v2.17.2: attached picture (owner only)
            conn = mdb.connect()
            try:
                img = aifiles.get_image(conn, m.group(1), u["username"])
            finally:
                conn.close()
            if not img:
                raise HttpError(404, "图片不存在")
            self.send_response(200)
            self.send_header("Content-Type", img[0])
            self.send_header("Content-Length", str(len(img[1])))
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("Content-Disposition", "inline")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(img[1])
            return None
        m = re.match(r"^/api/ai/chats/([0-9a-f]{16})(/export)?$", path)
        if m:
            conn = mdb.connect()
            try:
                chat = ai.get_chat(conn, m.group(1), u["username"])
                if not chat:
                    raise HttpError(404, "会话不存在")
                ai.heal(conn, chat)                                     # 1.6.8: no worker left -> error + retry
                if m.group(2):                                          # 1.6.8: download the conversation
                    body = ai.export_md(conn, chat, "en" if q.get("lang") == "en" else "zh").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/markdown; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Content-Disposition", "attachment; filename=\"ai-chat-%s.md\"" % chat["id"])
                    for k, v in SECURITY_HEADERS.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                    return None
                out = ai.view(conn, chat)
            finally:
                conn.close()
            out["stepup_ok"] = ai_stepup_ok(u)
            return self.send(200, out)

        if u["role"] != "admin":
            return self.manager_get(u, sc, path, q)
        if path == "/api/admin/custom/skill.zip":            # 2.24: 定制 skill 下载
            data = customize.skill_zip()
            return self.send(200, data, "application/zip", cache="no-cache", headers={
                "Content-Disposition": 'attachment; filename="twin-screen-designer.zip"'})
        if path == "/api/admin/upgrade/status":              # 1.12: 系统升级
            conn = mdb.connect()
            try:
                return self.send(200, upgrade.status(conn))
            finally:
                conn.close()
        if path == "/api/admin/upgrade/log":
            return self.send(200, upgrade.log_tail(int(q.get("lines") or 300)))
        if path == "/api/admin/upgrade/check":
            conn = mdb.connect()
            try:
                return self.send(200, upgrade.online_check(conn))
            finally:
                conn.close()
        if path == "/api/admin/support/bundle":              # 1.12: 获取支持（日志打包下载）
            days = int(q["days"]) if re.match(r"^\d{1,2}$", q.get("days") or "") else 3
            conn = mdb.connect()
            try:
                name, blob = diag.bundle(conn, q.get("note", ""), u["username"],
                                         with_metrics=q.get("metrics", "") in ("1", "true", "yes"),
                                         days=days)
            finally:
                conn.close()
            self.audit(u, "support_bundle", "", "%s（%.1f MB）" % (name, len(blob) / 1048576.0))
            return self.send(200, blob, "application/zip", cache="no-cache", headers={
                "Content-Disposition": 'attachment; filename="%s"' % name})
        if path == "/api/admin/api":                         # 1.12: 对外 API 管理
            conn = mdb.connect()
            try:
                out = apiadmin.overview(conn)
            finally:
                conn.close()
            out["base_url"] = self.agent_base_url()
            return self.send(200, out)
        if path == "/api/admin/api/catalog":
            return self.send(200, {"groups": apiadmin.catalog()})
        if path.startswith("/api/admin/discover/"):          # 2.25/2.26: 内网扫描
            return self.discover_admin_get(u, path, q)
        if path == "/api/admin/nodes":                                   # 2.0: collector nodes
            return self.nodes_admin(u, path)
        if path.startswith("/api/admin/agent"):
            return self.agent_admin_get(u, path)
        if path.startswith("/api/admin/hostagent"):          # 1.7: installed agents and access tokens
            conn = mdb.connect()
            try:
                return self.send(200, hostagent.overview(conn, self.agent_base_url()))
            finally:
                conn.close()
        if path == "/api/admin/license":
            conn = mdb.connect()
            try:
                rev = mdb.get_meta(conn, "license_revocations")
                try:
                    rev = licensing.parse_revocations(rev) if rev else None
                except mdb.ValidationError:
                    rev = None
                return self.send(200, dict(licensing.status(conn), free_nodes=licensing.FREE_NODES, showroom=demo.status(),
                                            version=mdb.VERSION, developer=licensing.DEVELOPER, release_date=licensing.RELEASE_DATE,
                                            request_code=licensing.request_code(conn), install_id=licensing.install_identity(conn)[0],
                                            last_release_code=mdb.get_meta(conn, "license_release_code") or "",
                                            revocations={"count": rev["count"], "issued": rev["issued"]} if rev else None,
                                            grace_days=licensing.GRACE_DAYS))
            finally:
                conn.close()
        if path == "/api/admin/templates":
            conn = mdb.connect()
            try:
                tpls = mdb.list_templates(conn)
                for t in tpls:
                    t["users"] = mdb.template_users(conn, t["id"])
            finally:
                conn.close()
            return self.send(200, {"templates": tpls})
        if path == "/api/admin/db-engines":                            # 1.6.7 database monitoring catalogue
            return self.send(200, dbtemplates.catalogue())
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/discover$", path)
        if m:
            return self.server_discover(sc, m.group(1))
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/db-locks$", path)       # 2.51: 锁链与长事务（只读）
        if m:
            return self.server_db_locks(u, sc, m.group(1))
        if path == "/api/admin/servers":
            return self.admin_servers(sc)
        if path == "/api/admin/users":
            conn = mdb.connect()
            try:
                sql = ("SELECT username, role, enabled, note, created_at, last_login, totp_enabled AS totp, email, auth_source, ext_name, tenant_id, "
                       "(SELECT group_concat(provider) FROM user_identities i WHERE i.username=users.username) AS identities, "
                       "(SELECT COUNT(*) FROM webauthn_credentials w WHERE w.username=users.username) AS passkeys FROM users")
                if not sc.platform_admin:
                    sql += " WHERE tenant_id=%d" % sc.tenant_id
                rows = [dict(r) for r in conn.execute(sql + " ORDER BY username")]
            finally:
                conn.close()
            conn = mdb.connect()
            try:
                reqs = {r2["k"][len(mfa.RESET_KEY):]: r2["v"] for r2 in conn.execute(
                    "SELECT k, v FROM meta WHERE k LIKE ?", (mfa.RESET_KEY + "%",))}
            finally:
                conn.close()
            for r in rows:
                r["mfa"] = 1 if (r["totp"] or r["passkeys"]) else 0
                if r["username"] in reqs:                 # 1.6.8: asked for a reset of two-step verification
                    try:
                        r["mfa_reset_req"] = json.loads(reqs[r["username"]])
                    except ValueError:
                        pass
            conn = mdb.connect()
            try:
                p = grp.paths(grp.list_groups(conn))
                mem = {}
                for m in conn.execute("SELECT username, group_id, level FROM group_members"):
                    mem.setdefault(m["username"], []).append({"group_id": m["group_id"], "level": m["level"],
                                                             "path": p.get(m["group_id"], "?")})
                allg = {r2["username"]: r2["all_groups"] for r2 in conn.execute("SELECT username, all_groups FROM users")}
                tenant_opts = tenants.options(conn) if sc.platform_admin else []
            finally:
                conn.close()
            for r in rows:
                r["groups"] = sorted(mem.get(r["username"], []), key=lambda x: x["path"])
                r["all_groups"] = 1 if r["role"] == "admin" else allg.get(r["username"], 1)
            return self.send(200, {"users": rows, "me": u["username"], "tenants": tenant_opts})
        if path == "/api/admin/tuning":                    # 2.50: 运行与智能设置
            conn = mdb.connect()
            try:
                cfg = tuning.load(conn)
                out = tuning.public(cfg)
                try:
                    import devbase
                    out["devbase_status"] = devbase.status(conn, cfg["devbase"])     # 2.51: 每类识别到的设备数
                except Exception as e:                                             # noqa
                    out["devbase_status"] = []
                    print("devbase status:", type(e).__name__, e, flush=True)
                return self.send(200, out)
            finally:
                conn.close()
        if path == "/api/admin/settings":
            conn = mdb.connect()
            try:
                cfg, ncfg = alerts.load_settings(conn)
                servers = [{"id": s["id"], "name": s["name"], "notify": s["notify"]} for s in mdb.list_servers(conn)]
                term = terminal.load_settings(conn)
                security = mfa.load_policy(conn)
                report = reports.load_settings(conn)
            finally:
                conn.close()
            conn = mdb.connect()
            try:
                ai_cfg = ai.public_settings(ai.load_settings(conn))
                ai_admins = [r2[0] for r2 in conn.execute("SELECT username FROM users WHERE role='admin' AND enabled=1 ORDER BY username")]
            finally:
                conn.close()
            return self.send(200, {"alerts": cfg, "notify": alerts.public_notify(ncfg), "servers": servers,
                                   "ai": ai_cfg, "ai_presets": ai.PRESETS, "ai_admins": ai_admins,
                                   "ai_always_confirm": ai.ALWAYS_CONFIRM_TEXT,
                                   "defaults": alerts.DEFAULT_ALERTS, "terminal": term,
                                   "terminal_sessions": terminal.active_sessions(), "security": security, "report": report,
                                   "client_ip": self.client_ip(), "client_ip_known": self.ip_known()})
        if path == "/api/admin/sessions":
            return self.send(200, {"sessions": self.list_sessions(None, u["sid"])})
        if path == "/api/admin/term-hosts":
            conn = mdb.connect()
            try:
                return self.send(200, {"hosts": terminal.load_ext_hosts(conn), "public_key": mdb.public_key(),
                                       "jumps": ["%s@%s:%d" % (s["user"], s["host"], s["port"])
                                                 for s in mdb.list_servers(conn) if s["conn_type"] == "ssh"]})
            finally:
                conn.close()
        if path == "/api/admin/uploads":
            conn = mdb.connect()
            try:
                return self.send(200, {"uploads": uploads.recent(conn), "max_size": uploads.MAX_SIZE,
                                       "chunk": uploads.CHUNK, "default_dir": uploads.DEFAULT_DIR,
                                       "stepup_ok": ai.stepup_valid(u["sid"]),
                                       "servers": [{"id": s["id"], "name": s["name"], "user": s["user"],
                                                    "local": s["conn_type"] == "local"}
                                                   for s in mdb.list_servers(conn, enabled_only=True)]})
            finally:
                conn.close()
        if path == "/api/admin/baseline":
            conn = mdb.connect()
            try:
                out = [{"id": s["id"], "name": s["name"], "result": baseline.last(conn, s["id"])}
                       for s in mdb.list_servers(conn, enabled_only=True)]
            finally:
                conn.close()
            return self.send(200, {"servers": out})
        if path == "/api/admin/security":
            conn = mdb.connect()
            try:
                assets = secscan.assets(conn)
                vulns, vtotal = secscan.vuln_summary(conn)
                cfg = secscan.load_settings(conn)
                exp = secscan._meta_json(conn, "exposure") or {}
                fixed = secscan.fixed_log(conn, None, 30)
                decided = secscan.decisions(conn)
                ignored = secscan.ignored(conn)
                ilog = secscan.ignore_log(conn, None, 200)
            finally:
                conn.close()
            conn = mdb.connect()
            try:
                linux, linux_targets = [], []
                for s in mdb.list_servers(conn, enabled_only=True):
                    if s["conn_type"] == "ssh":
                        linux.append({"id": s["id"], "name": s["name"]})
                    if s["conn_type"] in ("ssh", "local"):
                        linux_targets.append({"id": s["id"], "name": s["name"], "conn_type": s["conn_type"]})
            finally:
                conn.close()
            conn = mdb.connect()
            try:
                policy = secsched.load_policy(conn)
                gl = grp.list_groups(conn)
                gpaths = grp.paths(gl)
            finally:
                conn.close()
            return self.send(200, {"assets": assets, "vulns": vulns, "vuln_total": vtotal, "settings": cfg, "linux": linux,
                                   "linux_targets": linux_targets,
                                   "next": secscan.schedule_preview(cfg), "policy": policy,
                                   "groups": [{"id": g["id"], "path": gpaths.get(g["id"], g["name"])} for g in gl],
                                   "tools": secscan.tool_status(), "running": sorted(j for j in SEC_JOBS if j != "storage"),
                                   "batch": dict(BASELINE_ALL),
                                   "exposure": {"ts": exp.get("ts"), "hosts": exp.get("hosts") or [], "sites": exp.get("sites") or []},
                                   "fixed": fixed, "decisions": decided, "ignored": ignored, "ignore_log": ilog})
        if path == "/api/admin/security/asset":
            aid = str(q.get("id") or "")
            conn = mdb.connect()
            try:
                if not (aid.startswith("site:") or mdb.get_server(conn, aid)):
                    raise HttpError(404, "对象不存在")
                d = secscan.detail(conn, aid)
            finally:
                conn.close()
            d["running"] = sorted(k for k in SEC_JOBS if k.endswith(":" + aid) or k == "exposure")
            if not aid.startswith("site:"):
                conn = mdb.connect()
                try:
                    pol = secsched.load_policy(conn)
                    srv = mdb.get_server(conn, aid)
                    gby = {g["id"]: g for g in grp.list_groups(conn)}
                finally:
                    conn.close()
                d["policy"] = {k: dict(zip(("value", "source"), secsched.effective(pol, srv, gby, k))) for k in secsched.POLICY_KINDS}
            return self.send(200, d)
        if path == "/api/admin/auth":                        # v2.17: sign-in methods
            return self.send(200, self.auth_overview())
        if path == "/api/admin/branding":
            conn = mdb.connect()
            try:
                b = branding.load(conn)
            finally:
                conn.close()
            return self.send(200, {"branding": b, "defaults": branding.DEFAULTS, "limits": branding.TEXT_LIMITS,
                                   "logo_max": branding.LOGO_MAX})
        if path == "/api/admin/storage":
            conn = mdb.connect()
            try:
                cfg = storage.load_settings(conn)
                use = storage.usage(conn)
                last = storage._meta_json(conn, "storage_last")
                low = mdb.get_meta(conn, "storage_low") == "1"
            finally:
                conn.close()
            return self.send(200, {"settings": cfg, "defaults": storage.DEFAULTS, "limits": storage.LIMITS, "usage": use,
                                   "views": list(storage.VIEWS),
                                   "last": last, "low_disk": low, "running": "storage" in SEC_JOBS})
        if path == "/api/admin/report/preview":
            title, lines, data = reports.build()
            return self.send(200, {"title": title, "lines": lines, "data": data})
        if path in ("/api/admin/audit", "/api/admin/audit/export.csv"):
            export = path.endswith("/export.csv")
            try:
                filters = history.audit_filters(q, export=export)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn = mdb.connect()
            try:
                rows, total = history.audit_search(conn, filters, tenant_id=None if sc.platform_admin else sc.tenant_id)
                facets = None if export else history.audit_facets(conn, tenant_id=None if sc.platform_admin else sc.tenant_id)
            finally:
                conn.close()
            if demo.is_demo_user(u["username"]):
                for r in rows:
                    r["ip"] = demo.mask_ip(r["ip"])
            if not export:
                return self.send(200, {"items": rows, "total": total, "filters": filters, "facets": facets})
            blob = history.audit_csv(rows)
            truncated = len(rows) < total
            safe_filters = {"days": filters["days"], "q": bool(filters["q"]),
                            "username": bool(filters["username"]), "action": bool(filters["action"]),
                            "limit": filters["limit"]}
            self.audit(u, "audit_export", "", {"filters": safe_filters, "count": len(rows),
                                                "total": total, "truncated": truncated})
            name = "audit-%s.csv" % time.strftime("%Y%m%d-%H%M%S")
            return self.send(200, blob, "text/csv; charset=utf-8", headers={
                "Content-Disposition": 'attachment; filename="%s"' % name,
                "X-Audit-Total": str(total), "X-Audit-Exported": str(len(rows)),
                "X-Audit-Truncated": "true" if truncated else "false"})
        raise HttpError(404, "not found")

    def route_post(self):
        path = unquote(urlsplit(self.path).path)
        if path == "/api/node/results":                    # 2.0: collector nodes (token, no session)
            return self.node_results()
        if path == "/mcp":
            return self.mcp_post()
        if path == "/api/agent/v1/call":
            return self.agent_call()
        if path == "/api/agent/v1/logs":                     # 2.34: 结构化日志上报（Bearer 令牌）
            return self.agent_logs()
        if path in ("/v1/traces", "/v1/metrics"):           # 2.41–2.47: OTLP/HTTP JSON 接入（Bearer 令牌）
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > traces.MAX_BODY:
                    raise traces.TraceError(413, "OTLP 请求体过大")
                raw = self.rfile.read(length) if length > 0 else b""
                out = traces.ingest(raw, self.headers.get("Authorization")) if path == "/v1/traces" else \
                    traces.ingest_metrics(raw, self.headers.get("Authorization"))
                return self.send(200, out)
            except traces.TraceError as e:
                return self.send(e.status, {"error": e.message})
        if path == "/api/agent/enroll":                      # 2.23: one-time token -> agent id + key
            return self.agent_enroll()
        if path == "/api/agent/report":                      # 1.7: snapshot push (Bearer agent key)
            return self.agent_report()
        if path == "/api/agent/config":                      # 2.45: 主动同步采集周期、关注清单与日志规则
            return self.agent_config()
        m = re.match(r"^/api/share/([A-Za-z0-9_-]{20,64})/unlock$", path)
        if m:
            return self.share_unlock(m.group(1))
        if path.startswith("/api/ext/v1/"):
            return self.ext_api("POST", path, {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})
        if path == "/api/login":
            return self.login()
        m = re.match(r"^/api/sso/callback/([a-z0-9]+)$", path)
        if m:                                                # v2.17: Apple posts the result (form_post)
            return self.sso_callback(m.group(1), self.form_body())
        if path == "/api/saml/acs":
            return self.sso_callback("saml", self.form_body())
        if path == "/api/sso/start":
            return self.sso_start()
        if path == "/api/login/sso":
            return self.login_sso()
        if path == "/api/login/radius":
            return self.login_radius()
        if path == "/api/login/mfa":
            return self.login_mfa("code")
        m = re.match(r"^/api/login/mfa/(setup|enable|passkey-begin|passkey-finish|passkey-register-begin|"
                     r"passkey-register-finish|reset-request)$", path)
        if m:
            return self.login_mfa(m.group(1))
        m = re.match(r"^/api/login/passkey/(begin|finish)$", path)
        if m:
            return self.login_passkey(m.group(1))
        if demo.DEMO:                                                  # 1.4.1: visitors' allow-list (data checks follow later)
            cu = self.current_user()
            msg = cu and demo.post_denied(cu["username"], path, None)
            if msg:
                raise HttpError(403, msg)
        if path == "/api/me/stepup/begin":
            return self.stepup_begin()
        if path == "/api/me/sessions/revoke-others":
            u = self.require()
            self.body()
            n = self.revoke_sessions(u, u["username"], keep=u["sid"])
            self.audit(u, "session_revoke_others", u["username"], "%d 个" % n)
            return self.send(200, {"ok": True, "revoked": n})
        m = re.match(r"^/api/me/sessions/([0-9a-f]{24})/revoke$", path)
        if m:
            u = self.require()
            self.body()
            if not self.revoke_sessions(u, u["username"], only=m.group(1)):
                raise HttpError(404, "会话不存在或已结束")
            self.audit(u, "session_revoke", u["username"], m.group(1)[:8])
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/me/mfa/(setup|enable|disable|recovery|rebind|passkey-begin|passkey-finish|reset-request)$", path)
        if m:
            return self.my_mfa(m.group(1))
        m = re.match(r"^/api/me/passkeys/([A-Za-z0-9_-]{1,400})/(rename|delete)$", path)
        if m:
            return self.my_mfa("passkey-" + m.group(2), m.group(1))
        if path == "/api/logout":
            return self.logout()
        if path == "/api/me/password":
            return self.change_own_password()
        if path == "/api/me/sso/unbind":
            u = self.require()
            prov = str(self.body().get("provider", ""))
            conn = mdb.connect()
            try:
                n = sso.unbind(conn, u["username"], prov)
            finally:
                conn.close()
            if not n:
                raise HttpError(404, "没有绑定这个账号")
            self.audit(u, "sso_unbind", u["username"], prov)
            return self.send(200, {"ok": True})
        if path == "/api/me/ai-name":                       # v2.17: each user may give the assistant a nickname
            u = self.require()
            name = str(self.body().get("name", "")).strip()
            if len(name) > 20 or re.search(r"[<>\n\r]", name):
                raise HttpError(400, "昵称最多 20 个字")
            conn = mdb.connect()
            try:
                conn.execute("UPDATE users SET ai_name=? WHERE username=?", (name, u["username"]))
                conn.commit()
            finally:
                conn.close()
            return self.send(200, {"ok": True, "name": name})
        if path == "/api/terminal/ticket":
            return self.terminal_ticket()
        if path == "/api/me/theme":                         # per-user interface style ("" = platform default)
            u = self.require()
            theme = str(self.body().get("theme", ""))
            if theme not in branding.THEMES and theme != "":
                raise HttpError(400, "界面风格无效")
            conn = mdb.connect()
            try:
                conn.execute("UPDATE users SET ui_theme=? WHERE username=?", (theme, u["username"]))
                conn.commit()
            finally:
                conn.close()
            return self.send(200, {"ok": True, "theme": theme})
        if path == "/api/me/lang":
            u = self.require()
            lang = str(self.body().get("lang", ""))
            if lang not in ("zh", "en"):
                raise HttpError(400, "语言无效")
            conn = mdb.connect()
            try:
                conn.execute("UPDATE users SET lang=? WHERE username=?", (lang, u["username"]))
                conn.commit()
            finally:
                conn.close()
            return self.send(200, {"ok": True})
        if path.startswith("/api/ai/"):
            return self.ai_post(path)
        if path == "/api/admin/upgrade/package":            # 1.12: 离线升级包（原始二进制，先于 JSON 解析）
            return self.upgrade_upload()

        m = re.match(r"^/api/admin/uploads/([0-9a-f]{16})/chunk$", path)
        if m:
            return self.upload_chunk(m.group(1), {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})
        u = self.require()
        enforce_tenant_admin(u, path, "POST")
        admin = u["role"] == "admin"
        big = admin and (path in ("/api/admin/branding", "/api/admin/auth") or path.startswith("/api/admin/screens")
                         or path.startswith("/api/admin/twins") or path.startswith("/api/admin/custom"))
        limit = configcode.MAX_BYTES if (admin and path.startswith("/api/admin/config")) \
            else BRANDING_MAX_BODY if big else MAX_BODY
        data = self.body(limit)
        msg = demo.post_denied(u["username"], path, data)               # 1.4.1: demo visitors
        if msg:
            raise HttpError(403, msg)
        if path.startswith("/api/tickets"):
            return self.tickets_post(u, path, data)
        if path.startswith("/api/cloud/"):                               # 1.6.2
            return self.cloud_post(u, path, data)
        if path.startswith("/api/admin/agent/"):
            return self.agent_admin_post(u, path, data)
        if path.startswith("/api/admin/hostagent"):
            return self.hostagent_admin_post(u, path, data)
        if path == "/api/admin/license":
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            conn = mdb.connect()
            try:
                if data.get("remove"):
                    licensing.remove(conn)
                    self.audit(u, "license_remove", "")
                elif data.get("release"):                       # 1.6.2: give the licence up, return a release code
                    self.verify_again(u, data)
                    try:
                        code, lid = licensing.release(conn)
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                    self.audit(u, "license_release", lid, "已释放，生成释放码")
                    return self.send(200, dict(licensing.status(conn), ok=True, release_code=code, free_nodes=licensing.FREE_NODES,
                                               request_code=licensing.request_code(conn)))
                elif data.get("revocations"):                   # 1.6.2: vendor-signed revocation list
                    try:
                        r = licensing.import_revocations(conn, data.get("revocations"))
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                    self.audit(u, "license_revocations", "", "%d 个编号，签发于 %s" % (r["count"], r["issued"]))
                else:
                    try:
                        p = licensing.install(conn, data.get("text"))
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                    self.audit(u, "license_install", p.get("id", ""), "%s，%s，%s 台，到期 %s" % (
                        p.get("licensee", ""), licensing.EDITIONS.get(p["edition"]), p.get("max_nodes") or "不限",
                        p.get("expires") or "永久"))
                return self.send(200, dict(licensing.status(conn), ok=True, free_nodes=licensing.FREE_NODES))
            finally:
                conn.close()
        if path.startswith("/api/admin/groups"):
            return self.groups_post(u, path, data)
        if path == "/api/alerts/ack":                       # 2.32: admins and group managers acknowledge visible alerts
            sc = self.scope(u)
            sid, key = str(data.get("server_id") or ""), str(data.get("key") or "")
            conn = mdb.connect()
            try:
                obj = self.alert_target(conn, sid)
                if not obj or not sc.sees(obj):
                    raise HttpError(404, "告警对象不存在或无权访问")
                if not sc.manages(obj):
                    raise HttpError(403, "只有管理员或该分组的管理员可以确认告警")
                try:
                    ack = alerts.acknowledge(conn, sid, key, u["username"], data.get("note") or "")
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "alert_ack", sid, {"key": key, "note": ack["ack_note"]})
            return self.send(200, {"ok": True, "ack": ack})
        if path.startswith("/api/aiops/"):                              # 2.33: 巡检 / 处置 / 转工单
            return self.aiops_post(u, path, data)
        if path.startswith("/api/admin/slo"):                           # 2.33: SLO 配置仅管理员
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.slo_admin_post(u, path, data)
        if path.startswith("/api/admin/logs"):                          # 2.34: 日志接入设置与规则仅管理员
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.logs_admin_post(u, path, data)
        if path.startswith("/api/admin/config"):                        # 2.35: 配置即代码（导出 / 预览 / 导入）
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.config_admin_post(u, path, data)
        if path == "/api/admin/tenants" or re.match(r"^/api/admin/tenants/\d+/(update|delete)$", path):
            return self.tenants_admin_post(u, path, data)
        if path.startswith("/api/admin/reports"):                       # 2.36: 自定义报表定义与发送
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.reports_admin_post(u, path, data)
        if path.startswith("/api/admin/restore"):                       # 2.38: 恢复预检与演练
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.restore_admin_post(u, path, data)
        if path.startswith("/api/admin/scim/tokens"):                   # 2.39: SCIM 令牌管理
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            try:
                if path == "/api/admin/scim/tokens":
                    name = str(data.get("name") or "").strip()
                    days = data.get("expires_days", 30)
                    tok = scim.create_token(name, u["username"], days)
                    self.audit(u, "scim_token_create", name, {"expires_days": days})
                    return self.send(200, {"name": name, "token": tok, "note": "令牌只显示这一次，请立即保存"})
                if path == "/api/admin/scim/tokens/rotate":
                    name = str(data.get("name") or "").strip()
                    days = data.get("expires_days", 30)
                    tok = scim.rotate_token(name, u["username"], days)
                    self.audit(u, "scim_token_rotate", name, {"expires_days": days})
                    return self.send(200, {"name": name, "token": tok, "note": "旧令牌已失效；新令牌只显示这一次"})
                if path == "/api/admin/scim/tokens/delete":
                    scim.delete_token(str(data.get("name") or ""))
                    self.audit(u, "scim_token_delete", str(data.get("name") or ""))
                    return self.send(200, {"ok": True})
            except scim.ScimError as e:
                raise HttpError(e.status, e.detail)
            raise HttpError(404, "接口不存在")
        if path.startswith("/api/admin/traces/"):                       # 2.41–2.47: 遥测令牌、规则与采样
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            sc = self.scope(u)
            tenant_scope = None if sc.platform_admin else sc.tenant_id
            try:
                if path == "/api/admin/traces/tokens":
                    data = dict(data)
                    conn = mdb.connect()
                    try:
                        data["tenant_id"] = self.tenant_arg(u, conn, data)
                    finally:
                        conn.close()
                    tok = traces.create_token(str(data.get("name") or "").strip(), u["username"], data["tenant_id"])
                    self.audit(u, "trace_token_create", str(data.get("name") or ""), {"tenant_id": data["tenant_id"]})
                    return self.send(200, {"token": tok, "tenant_id": data["tenant_id"], "note": "令牌只显示这一次，请立即保存"})
                if path == "/api/admin/traces/tokens/delete":
                    traces.delete_token(str(data.get("name") or ""), tenant_id=tenant_scope)
                    self.audit(u, "trace_token_delete", str(data.get("name") or ""))
                    return self.send(200, {"ok": True})
                if path == "/api/admin/traces/sampling":
                    policy = traces.configure_sampling(str(data.get("name") or ""), tenant_scope, data.get("policy"))
                    self.audit(u, "trace_sampling", str(data.get("name") or ""), policy)
                    return self.send(200, {"ok": True, "policy": policy})
                if path == "/api/admin/traces/rules":
                    data = dict(data)
                    current = None
                    if data.get("id") not in (None, ""):
                        try:
                            rid = int(data["id"])
                        except (TypeError, ValueError):
                            raise traces.TraceError(400, "规则 ID 无效")
                        sql, args = "SELECT * FROM trace_rules WHERE id=?", [rid]
                        if tenant_scope is not None:
                            sql += " AND tenant_id=?"
                            args.append(tenant_scope)
                        conn = mdb.connect()
                        try:
                            traces.ensure_schema(conn)
                            row = conn.execute(sql, args).fetchone()
                            current = dict(row) if row else None
                        finally:
                            conn.close()
                        if not current:
                            raise traces.TraceError(404, "告警规则不存在")
                    conn = mdb.connect()
                    try:
                        data["tenant_id"] = self.tenant_arg(u, conn, data, current)
                    finally:
                        conn.close()
                    row = traces.save_rule(data, tenant_id=tenant_scope)
                    self.audit(u, "trace_rule_save", str(row["id"]), {"name": row["name"], "tenant_id": row["tenant_id"]})
                    return self.send(200, {"ok": True, "rule": row})
                if path == "/api/admin/traces/rules/delete":
                    traces.delete_rule(data.get("id"), tenant_id=tenant_scope)
                    self.audit(u, "trace_rule_delete", str(data.get("id") or ""))
                    return self.send(200, {"ok": True})
            except traces.TraceError as e:
                raise HttpError(e.status, e.message)
            raise HttpError(404, "接口不存在")
        if u["role"] != "admin":
            return self.manager_post(u, path, data)
        return self.admin_post(u, path, data)

    def admin_post(self, u, path, data):
        msg = demo.post_denied(u["username"], path, data)               # also for changes approved in the AI chat
        if msg:
            raise HttpError(403, msg)
        enforce_tenant_admin(u, path, "POST")
        if path == "/api/admin/nodes" or path.startswith("/api/admin/nodes/"):   # 2.0: collector nodes
            if u["role"] != "admin":
                raise HttpError(403, "需要管理员权限")
            return self.nodes_admin(u, path, data)
        if path.startswith("/api/admin/upgrade/"):                       # 2.28: 应用 / 回滚 / 设置
            return self.upgrade_admin_post(u, path, data)
        if path.startswith("/api/admin/api"):                            # 1.12: 对外 API 管理
            return self.api_admin_post(u, path, data)
        if path.startswith("/api/admin/discover/"):                      # 2.25: 内网扫描添加
            return self.discover_admin_post(u, path, data)
        if path.startswith("/api/admin/custom"):                         # 2.24: 定制大屏与数字孪生
            return self.custom_admin_post(u, path, data)
        if path.startswith("/api/admin/screens"):
            return self.screens_admin_post(u, path, data)
        if path.startswith("/api/admin/twins"):                          # 1.6.0: digital twin
            return self.twins_admin_post(u, path, data)
        if path.startswith("/api/admin/tickets") or path.startswith("/api/admin/oncall"):
            return self.tickets_admin_post(u, path, data)
        if path == "/api/admin/auth":
            return self.auth_save(u, data)
        if path == "/api/admin/auth/test":
            return self.auth_test(u, data)
        """Administrator POST routes. Also used by InternalCall for AI-proposed changes approved by an admin."""
        if path.startswith("/api/admin/uploads"):
            return self.upload_post(u, path, data)
        if path.startswith("/api/admin/term-hosts"):
            return self.term_hosts_post(u, path, data)
        if path == "/api/admin/collect-now":
            conn = mdb.connect()
            try:
                mdb.request_collect(conn)
            finally:
                conn.close()
            self.audit(u, "collect_now")
            return self.send(200, {"ok": True, "message": "已通知采集器，约 10 秒内开始采集"})
        if path == "/api/admin/tuning":
            conn = mdb.connect()
            try:
                cur = tuning.load(conn)
                try:
                    new = tuning.clean(cur, data)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if new["aiops_auto"]["ai_handle"] or new["ai_investigate"]["enabled"]:
                    new["run_as"] = u["username"]      # 2.50: automatic AI chats run as the administrator who enabled them
                tuning.save(conn, new)
                conn.commit()
            finally:
                conn.close()
            changed = sorted(k for k in new if new[k] != cur.get(k))
            self.audit(u, "tuning_save", "", "、".join(changed) or "无变化")
            return self.send(200, {"ok": True, "tuning": tuning.public(new)})
        if path == "/api/admin/settings":
            return self.save_settings(u, data)
        if path.startswith("/api/admin/templates"):
            return self.templates_post(u, path, data)
        m = re.match(r"^/api/admin/sessions/([0-9a-f]{24})/revoke$", path)
        if m:
            conn = mdb.connect()
            try:
                row = conn.execute("SELECT username FROM sessions WHERE id=?", (m.group(1),)).fetchone()
            finally:
                conn.close()
            if not row or not self.revoke_sessions(u, row["username"], only=m.group(1)):
                raise HttpError(404, "会话不存在或已结束")
            self.audit(u, "session_revoke", row["username"], m.group(1)[:8])
            return self.send(200, {"ok": True})
        if path == "/api/admin/maintenance":
            conn = mdb.connect()
            try:
                w = history.clean_window(conn, data)
                cur = conn.execute("INSERT INTO maintenance(target, start, end, reason, created_by, created_at) "
                                   "VALUES(?,?,?,?,?,?)", (w["target"], w["start"], w["end"], w["reason"], u["username"],
                                                          int(time.time())))
                conn.commit()
                names = history.target_names(conn)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "maint_create", w["target"], "%s：%s – %s，%s" % (
                names.get(w["target"]), time.strftime("%d/%m %H:%M", time.localtime(w["start"])),
                time.strftime("%d/%m %H:%M", time.localtime(w["end"])), w["reason"]))
            return self.send(200, {"ok": True, "id": cur.lastrowid})
        m = re.match(r"^/api/admin/maintenance/(\d+)/end$", path)
        if m:
            now = int(time.time())
            conn = mdb.connect()
            try:
                row = conn.execute("SELECT * FROM maintenance WHERE id=?", (int(m.group(1)),)).fetchone()
                if not row or row["end"] <= now:
                    raise HttpError(404, "维护窗口不存在或已结束")
                conn.execute("UPDATE maintenance SET end=?, start=MIN(start, ?), ended_by=? WHERE id=?",
                             (now, now, u["username"], row["id"]))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "maint_end", row["target"], row["reason"])
            return self.send(200, {"ok": True})
        if path == "/api/admin/service-action":
            return self.service_action(u, data)
        if path == "/api/admin/sites":
            return self.site_save(u, None, data)
        m = re.match(r"^/api/admin/sites/(\d+)/(update|delete|check)$", path)
        if m:
            return self.site_action(u, int(m.group(1)), m.group(2), data)
        m = re.match(r"^/api/admin/baseline/([a-z0-9-]+)/run$", path)
        if m:
            return self.baseline_run(u, m.group(1))
        if path == "/api/admin/branding":
            conn = mdb.connect()
            try:
                changed = branding.save(conn, data, int(time.time()))
                b = branding.load(conn)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "branding_update", "", {"reset": True} if data.get("reset") else {"changed": changed})
            return self.send(200, {"ok": True, "branding": b})
        if path == "/api/admin/storage":
            try:
                cfg = storage.clean_settings(data)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn = mdb.connect()
            try:
                mdb.set_meta(conn, "storage", json.dumps(cfg))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "storage_settings", "", json.dumps(cfg))
            return self.send(200, {"ok": True, "settings": cfg})
        if path == "/api/admin/storage/run":
            with SEC_LOCK:
                if "storage" in SEC_JOBS:
                    raise HttpError(429, "清理正在进行")
                SEC_JOBS.add("storage")

            def work():
                try:
                    res = storage.run(force=True)
                    self.audit(u, "storage_run", "", "释放 %d 字节" % res.get("freed", 0))
                except Exception as e:
                    print("storage maintenance error:", e, flush=True)
                finally:
                    with SEC_LOCK:
                        SEC_JOBS.discard("storage")
            threading.Thread(target=work, daemon=True).start()
            return self.send(200, {"started": True})
        if path == "/api/admin/security/run":
            return self.security_run(u, data)
        if path == "/api/admin/security/tools":
            tool = str(data.get("tool") or "").strip()
            action = str(data.get("action") or "").strip()
            if tool not in secscan.TOOL_NAMES or action not in ("install", "uninstall"):
                raise HttpError(400, "参数不完整")
            servers = None
            if tool == "openscap":
                raw_targets = data.get("servers")
                if not isinstance(raw_targets, list) or not raw_targets:
                    raise HttpError(400, "请选择要操作的 Linux 服务器")
                servers = [str(x) for x in raw_targets][:64]
            ok, job = start_tool_job(tool, action, servers)
            if not ok:
                raise HttpError(429, job)
            self.audit(u, "security_tool", tool, action + (" on %d servers" % len(servers) if servers else ""))
            return self.send(200, {"started": True, "job": job})
        if path == "/api/admin/security/state":
            aid, key = str(data.get("asset") or ""), str(data.get("key") or "")[:200]
            if not aid or not key:
                raise HttpError(400, "参数不完整")
            try:
                secscan.set_state(aid, key, str(data.get("state") or ""), data.get("note"), u["username"],
                                  data.get("title") or "", int(data.get("days") or 0))
            except (mdb.ValidationError, ValueError) as e:
                raise HttpError(400, str(e))
            self.audit(u, "security_state", aid, "%s → %s %s" % (key, data.get("state") or "重新打开",
                                                                   str(data.get("note") or "")[:200]))
            return self.send(200, {"ok": True})
        if path == "/api/admin/security/policy":
            target = str(data.get("target") or "")
            conn = mdb.connect()
            try:
                kind, _, key = target.partition(":")
                ok = (kind == "server" and mdb.get_server(conn, key)) or (kind == "group" and key.isdigit() and
                      conn.execute("SELECT 1 FROM groups WHERE id=?", (int(key),)).fetchone())
                if not ok:
                    raise HttpError(404, "对象不存在")
                try:
                    vals = secsched.clean_policy(data)
                    secsched.set_policy(conn, target, vals)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "security_policy", target, json.dumps(vals, ensure_ascii=False))
            return self.send(200, {"ok": True, "policy": vals})
        if path == "/api/admin/security/settings":
            try:
                cfg = secscan.clean_settings(data)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn = mdb.connect()
            try:
                mdb.set_meta(conn, "secscan", json.dumps(cfg))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "security_settings", "", json.dumps(cfg, ensure_ascii=False))
            return self.send(200, {"ok": True, "settings": cfg})
        if path == "/api/admin/report/send-now":
            res = reports.send_now()
            self.audit(u, "report_send", "", [r["channel"] + ("：成功" if r["ok"] else "：失败") for r in res])
            if not res:
                raise HttpError(400, "没有启用的通知通道。请先在本页配置并启用 Webhook 或邮件")
            return self.send(200, {"results": res})
        if path == "/api/admin/settings/test-notify":
            return self.test_notify(u, data)
        if path == "/api/admin/servers":
            return self.create_server(u, data)
        if path == "/api/admin/servers/reorder":
            return self.reorder_servers(u, data)
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/watch$", path)
        if m:
            return self.server_watch(u, m.group(1), data)
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/agent$", path)          # 2.24: 给已有对象接入 Agent
        if m:
            return self.server_agent(u, m.group(1), data)
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/(update|delete|test|deploy|trust-hostkey|sqlite-scan)$", path)
        if m:
            return self.server_action(u, m.group(1), m.group(2), data)
        if path == "/api/admin/snmp-autoconf":                         # 1.6.7 configure SNMP over SSH
            return self.snmp_autoconf(u, data)
        if path == "/api/admin/users":
            return self.create_user(u, data)
        m = re.match(r"^/api/admin/users/([A-Za-z0-9_.-]+)/(update|reset-password|reset-mfa|revoke-sessions|delete|sso-unbind)$", path)
        if m:
            return self.user_action(u, m.group(1), m.group(2), data)
        raise HttpError(404, "not found")

    # ---- service detail (read-only, any signed-in user)
    # ------------------------------------------------------------------ 1.4.0 big screens
    def screen_branding(self, conn):
        b = branding.load(conn)
        return {"name": b["name"] or branding.DEFAULTS["name"], "name_en": b["name_en"], "tagline": b["tagline"] or branding.DEFAULTS["tagline"],
                "logo": b["logo"], "theme_default": b["theme_default"]}

    def screens_get(self, u, sc, path, q):
        conn = mdb.connect()
        try:
            if path == "/api/screens":
                items = screens.list_screens(conn)
                return self.send(200, {"screens": items, "catalog": screens.catalog(), "themes": screens.THEME_LABEL,
                                       "twins": [{"id": twin.screen_id(x), "name": x["name"]} for x in twin.list_sites(conn)],
                                       "branding": self.screen_branding(conn), "can_edit": u["role"] == "admin",
                                       "cols": screens.COLS, "help": screens.SCHEMA_HELP})
            if path == "/api/screens/catalog":
                return self.send(200, {"catalog": screens.catalog(), "help": screens.SCHEMA_HELP, "themes": screens.THEME_LABEL})
            m = re.match(r"^/api/screens/([a-z0-9-]{2,32})(/data)?$", path)
            if not m:
                raise HttpError(404, "not found")
            site = twin.site_for_screen(conn, m.group(1))                  # 1.6.0: a digital twin site as a screen
            if site is not None:
                scope = None if sc.platform_admin else sc
                if scope is not None and not twin.visible_sites(scope, [site]):
                    raise HttpError(404, "站点不存在或无权查看")
                if m.group(2):
                    return self.send(200, twin.screen_data(scope, site, cache_key="u:" + u["username"]))
                return self.send(200, {"screen": twin.as_screen(dict(site, cfg=twin.live_cfg(site["cfg"], scope is None))),
                                       "branding": self.screen_branding(conn), "catalog": screens.catalog(),
                                       "themes": screens.THEME_LABEL, "can_edit": False, "cols": screens.COLS,
                                       "tabs": [{"id": twin.screen_id(x), "name": x["name"]} for x in twin.visible_sites(scope, twin.list_sites(conn))],
                                       "help": "", "user": u["username"], "groups": []})
            s = screens.get_screen(conn, m.group(1))
            if not s:
                raise HttpError(404, "大屏不存在")
            if m.group(2):
                cfgs = [s["cfg"]]
            else:
                return self.send(200, {"screen": s, "branding": self.screen_branding(conn), "catalog": screens.catalog(),
                                       "themes": screens.THEME_LABEL, "can_edit": u["role"] == "admin", "cols": screens.COLS,
                                       "tabs": [{"id": x["id"], "name": x["name"]} for x in screens.list_screens(conn)],
                                       "help": screens.SCHEMA_HELP, "user": u["username"], "groups": screens.groups_list(conn)})
        finally:
            conn.close()
        gid = cfgs[0].get("group") or 0
        if gid:
            conn = mdb.connect()
            try:
                sc2 = screens.group_scope(conn, None if sc.everything else sc, gid)
            finally:
                conn.close()
        else:
            sc2 = None if sc.everything else sc
        data = screens.collect(sc2, screens.sources_of(cfgs), cache_key="u:%s:g%s" % (u["username"], gid))
        return self.send(200, data)

    def screens_admin_get(self, u, path):
        conn = mdb.connect()
        try:
            if path == "/api/admin/screens/shares":
                return self.send(200, {"shares": screens.list_shares(conn, self.public_base())})
            if path == "/api/admin/screens/ai-design":
                latest = screens.PROVIDERS["latest"](None)
                sites = screens.PROVIDERS["sites"](None)
                ctx = screens.design_context(conn, latest, sites)
                cfg = ai.load_settings(conn)
                return self.send(200, {"prompt": screens.design_prompt(ctx), "templates": screens.design_templates(),
                                       "themes": screens.THEME_LABEL,
                                       "ai": {"enabled": ai.available_for(cfg, u["role"]), "write": bool(cfg.get("write", True)),
                                              "config": bool(cfg.get("config", True))}})
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def public_base(self):
        host = self.site_name()
        return ("https://" + host) if host else ""

    # ---- 1.6.0: digital twin
    def twins_get(self, u, sc, path):
        scope = None if sc.platform_admin else sc
        conn = mdb.connect()
        try:
            sites = twin.list_sites(conn)
            if path == "/api/twins":
                vis = twin.visible_sites(scope, sites)
                return self.send(200, {"sites": twin.overview(scope, vis), "can_edit": u["role"] == "admin", "layouts": twin.LAYOUTS,
                                       "kinds": twin.KINDS, "room_kinds": twin.ROOM_KINDS})
            m = re.match(r"^/api/twins/([a-z0-9]{2,20})(/data)?$", path)
            if not m:
                raise HttpError(404, "not found")
            site = next((x for x in sites if x["id"] == m.group(1)), None)
            if not site or (scope is not None and site not in twin.visible_sites(scope, [site])):
                raise HttpError(404, "站点不存在或无权查看")
            if m.group(2):
                return self.send(200, twin.data(scope, site, cache_key="u:" + u["username"]))
            cfg = site["cfg"]
            if scope is not None:                                  # leave out objects the viewer may not see
                seen = {s["id"] for s in mdb.list_servers(conn) if scope.sees(s)}
                cfg = dict(cfg, racks=[dict(k, items=[i for i in k.get("items") or [] if i["obj"] in seen]) for k in cfg.get("racks") or []],
                           items=[i for i in cfg.get("items") or [] if not i.get("obj") or i["obj"] in seen])
            cfg = twin.live_cfg(cfg, scope is None)                # 1.6.2: polled cloud inventory (multi-cloud layout)
            out = {"site": dict(site, cfg=cfg), "kinds": twin.KINDS, "room_kinds": twin.ROOM_KINDS, "can_edit": u["role"] == "admin",
                   "tabs": [{"id": x["id"], "name": x["name"]} for x in twin.visible_sites(scope, sites)]}
            if u["role"] == "admin":
                out["catalog"] = twin.catalog(conn)
                out["groups"] = twin.groups_list(conn)
            return self.send(200, out)
        finally:
            conn.close()

    def twins_admin_post(self, u, path, data):
        conn = mdb.connect()
        try:
            try:
                if path == "/api/admin/twins":
                    sid = twin.save_site(conn, data, u["username"])
                    self.audit(u, "twin_create", sid, str(data.get("name") or "")[:40])
                    return self.send(200, {"ok": True, "id": sid})
                if path == "/api/admin/twins/generate":
                    ids = twin.generate(conn, u["username"], replace=bool(data.get("replace")))
                    self.audit(u, "twin_generate", "", "%d 个站点%s" % (len(ids), "（覆盖）" if data.get("replace") else ""))
                    return self.send(200, {"ok": True, "ids": ids})
                if path == "/api/admin/twins/order":
                    twin.reorder(conn, data.get("ids") or [])
                    return self.send(200, {"ok": True})
                m = re.match(r"^/api/admin/twins/([a-z0-9]{2,20})(/delete|/copy)?$", path)
                if not m:
                    raise HttpError(404, "not found")
                if m.group(2) == "/copy":                                     # 2.51.1: 复制站点
                    src = twin.get_site(conn, m.group(1))
                    if not src:
                        raise HttpError(404, "站点不存在")
                    name = (str(data.get("name") or "").strip() or src["name"] + " 副本")[:40]
                    sid = twin.save_site(conn, {"name": name, "cfg": src["cfg"]}, u["username"])
                    self.audit(u, "twin_create", sid, "复制自 %s：%s" % (m.group(1), name))
                    return self.send(200, {"ok": True, "id": sid})
                if m.group(2):
                    if not twin.get_site(conn, m.group(1)):
                        raise HttpError(404, "站点不存在")
                    self.verify_again(u, data, fresh=True)                    # 2.51.1: 删除站点每次都要验证码 / 通行密钥
                    if not twin.delete_site(conn, m.group(1)):
                        raise HttpError(404, "站点不存在")
                    self.audit(u, "twin_delete", m.group(1), "")
                    return self.send(200, {"ok": True})
                twin.save_site(conn, data, u["username"], m.group(1))
                self.audit(u, "twin_update", m.group(1), str(data.get("name") or "")[:40])
                return self.send(200, {"ok": True, "id": m.group(1)})
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()

    def screens_admin_post(self, u, path, data):
        conn = mdb.connect()
        try:
            try:
                if path == "/api/admin/screens":
                    src = None
                    if data.get("copy_from"):
                        src = screens.get_screen(conn, str(data["copy_from"]))
                        if not src:
                            raise HttpError(404, "要复制的大屏不存在")
                    cfg = dict(src["cfg"]) if src else {"widgets": [], "theme": "auto"}
                    cfg.update({k: v for k, v in data.items() if k in ("name", "title", "subtitle", "logo", "theme", "accent",
                                                                       "refresh", "ticker", "rows", "widgets")})
                    cfg = screens.clean_screen(cfg, branding.check_logo)
                    sid = screens.save_screen(conn, str(data.get("id") or ""), cfg, u["username"])
                    self.audit(u, "screen_create", sid, "%s（%d 个组件）%s" % (cfg["name"], len(cfg["widgets"]),
                                                                          "，复制自 " + src["id"] if src else ""))
                    return self.send(200, {"ok": True, "id": sid})
                if path == "/api/admin/screens/reorder":
                    screens.reorder(conn, [str(x) for x in data.get("ids") or []])
                    return self.send(200, {"ok": True})
                if path == "/api/admin/screens/shares":
                    shid = screens.create_share(conn, data, data.get("password"), u["username"])
                    r = conn.execute("SELECT * FROM screen_shares WHERE id=?", (shid,)).fetchone()
                    item = screens.public_share(r, self.public_base())
                    self.audit(u, "screen_share_create", shid, "%s：%s，%s%s" % (item["name"] or "分享", "、".join(item["screens"]),
                                                                              "有访问密码" if item["password"] else "无密码",
                                                                              "，有效期至 " + time.strftime("%d/%m/%Y %H:%M", time.localtime(item["expires"])) if item["expires"] else ""))
                    return self.send(200, {"ok": True, "share": item})
                m = re.match(r"^/api/admin/screens/shares/([0-9a-f]{12})/(update|delete)$", path)
                if m:
                    if m.group(2) == "delete":
                        if not screens.delete_share(conn, m.group(1)):
                            raise HttpError(404, "分享链接不存在")
                        self.audit(u, "screen_share_delete", m.group(1))
                        return self.send(200, {"ok": True})
                    screens.update_share(conn, m.group(1), data, data.get("password"), bool(data.get("clear_password")),
                                         bool(data.get("new_token")))
                    r = conn.execute("SELECT * FROM screen_shares WHERE id=?", (m.group(1),)).fetchone()
                    self.audit(u, "screen_share_update", m.group(1), "、".join(k for k in ("screens", "name", "password", "clear_password",
                                                                                           "new_token", "expires", "enabled", "theme",
                                                                                           "rotate", "show_contact") if k in data))
                    return self.send(200, {"ok": True, "share": screens.public_share(r, self.public_base())})
                m = re.match(r"^/api/admin/screens/([a-z0-9-]{2,32})/(update|delete)$", path)
                if m:
                    sid = m.group(1)
                    old = screens.get_screen(conn, sid)
                    if not old:
                        raise HttpError(404, "大屏不存在")
                    if m.group(2) == "delete":
                        screens.delete_screen(conn, sid)
                        self.audit(u, "screen_delete", sid, old["name"])
                        return self.send(200, {"ok": True})
                    cfg = dict(old["cfg"])
                    cfg.update({k: v for k, v in data.items() if k in ("name", "title", "subtitle", "logo", "theme", "accent",
                                                                       "refresh", "ticker", "rows", "widgets")})
                    cfg = screens.clean_screen(cfg, branding.check_logo)
                    screens.save_screen(conn, sid, cfg, u["username"])
                    self.audit(u, "screen_update", sid, "%s（%d 个组件）" % (cfg["name"], len(cfg["widgets"])))
                    return self.send(200, {"ok": True, "id": sid, "cfg": cfg})
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def share_cookie_name(self, shid):
        return "msh_" + shid

    def share_sig(self, r, exp):
        return hmac.new(SECRET.encode(), ("share|%s|%s|%s|%d" % (r["id"], r["token"], r["pw_hash"], exp)).encode(),
                        hashlib.sha256).hexdigest()

    def share_unlocked(self, r):
        if not r["pw_hash"]:
            return True
        cookies = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
        v = cookies.get(self.share_cookie_name(r["id"]), "")
        exp, _, sig = v.partition(".")
        try:
            exp = int(exp)
        except ValueError:
            return False
        return exp > time.time() and hmac.compare_digest(sig, self.share_sig(r, exp))

    def share_get(self, token, data_part, q):
        conn = mdb.connect()
        try:
            r = screens.share_by_token(conn, token)
            if not r:
                raise HttpError(404, "分享链接无效、已停用或已过期")
            owner = conn.execute("SELECT username, role FROM users WHERE username=? AND enabled=1", (r["created_by"],)).fetchone()
            if not owner or owner["role"] != "admin":
                raise HttpError(410, "创建这个分享链接的管理员账号已停用，链接已失效")
            br = self.screen_branding(conn)
            if not self.share_unlocked(r):
                return self.send(401 if data_part else 200, {"need_password": True, "name": r["name"],
                                                             "branding": {"logo": br["logo"], "theme_default": br["theme_default"]}})
            ids = json.loads(r["screens"] or "[]")
            items = []
            for i in ids:                                                  # 1.6.0: screens and digital twin sites
                t = twin.site_for_screen(conn, i)
                x = (twin.as_screen(dict(t, cfg=twin.live_cfg(t["cfg"], owner["role"] == "admin"))) if t else None) \
                    if str(i).startswith(twin.SCREEN_PREFIX) else screens.get_screen(conn, i)
                if x:
                    if t:
                        x["_site"] = t
                    items.append(x)
            if not items:
                raise HttpError(404, "分享的大屏已被删除")
            if not data_part:
                conn.execute("UPDATE screen_shares SET views=views+1, last_used=? WHERE id=?", (int(time.time()), r["id"]))
                conn.commit()
                return self.send(200, {"share": {"name": r["name"], "rotate": r["rotate"], "theme": r["theme"]},
                                       "screens": [{"id": s["id"], "name": s["name"], "cfg": s["cfg"]} for s in items],
                                       "branding": br, "catalog": screens.catalog(), "themes": screens.THEME_LABEL})
            want = q.get("screen") or items[0]["id"]
            s = next((x for x in items if x["id"] == want), None)
            if not s:
                raise HttpError(404, "这个分享链接不包含该大屏")
            sc = grp.scope_for(conn, {"username": owner["username"], "role": owner["role"]})
            if s.get("_site"):
                site = s["_site"]
                return self.send(200, twin.screen_data(None if sc.everything else sc, site, cache_key="s:%s" % r["id"], public=True))
            sc = screens.group_scope(conn, None if sc.everything else sc, s["cfg"].get("group") or 0)
        finally:
            conn.close()
        data = screens.collect(sc, screens.sources_of([s["cfg"]]), public=True,
                               show_contact=bool(r["show_contact"]), cache_key="s:%s:%s" % (r["id"], s["id"]))
        return self.send(200, data)

    def share_unlock(self, token):
        data = self.body()
        keys = ["share:" + token[:12]]
        ip = self.client_ip()
        if ip not in ("127.0.0.1", "::1"):
            keys.append("ip:" + ip)
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        conn = mdb.connect()
        try:
            r = screens.share_by_token(conn, token)
            if not r:
                raise HttpError(404, "分享链接无效、已停用或已过期")
            if r["pw_hash"] and not mdb.check_password(str(data.get("password") or ""), r["pw_hash"]):
                THROTTLE.fail(*keys)
                mdb.audit("", ip, "screen_share_fail", r["id"], "访问密码错误")
                raise HttpError(403, "访问密码不正确")
        finally:
            conn.close()
        THROTTLE.reset(*keys)
        exp = int(time.time()) + SHARE_TTL
        if r["expires"]:
            exp = min(exp, int(r["expires"]))
        cookie = "%s=%d.%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict" % (
            self.share_cookie_name(r["id"]), exp, self.share_sig(r, exp), max(60, exp - int(time.time())))
        return self.send(200, {"ok": True}, headers={"Set-Cookie": cookie})

    # ------------------------------------------------------------------ v1.12 upgrade / support / API admin
    def openapi_doc(self):
        """OpenAPI 3.1 文档：Bearer 令牌（opk_）或管理员会话。"""
        auth = (self.headers.get("Authorization") or "").strip()
        conn = mdb.connect()
        try:
            docs_on = apiadmin.load(conn).get("docs_enabled", True)
        finally:
            conn.close()
        if not docs_on:
            raise HttpError(404, "接口文档已关闭")
        if auth:
            try:
                ctx = agentapi.authenticate(auth, self.client_ip())
            except agentapi.AuthError as e:
                raise HttpError(e.code, e.msg)
            if "read" not in ctx.get("scopes", []):
                raise HttpError(403, "令牌没有读取权限")
        else:
            self.require(admin=True)
        return self.send(200, apiadmin.openapi(self.agent_base_url()))

    def upgrade_upload(self):
        """管理员上传离线升级包（原始二进制请求体，不经过 JSON 解析）。"""
        if self.headers.get("X-Requested-With") != "monitor":       # 与其他写接口相同的 CSRF 校验
            raise HttpError(403, "请求来源无效")
        u = self.require(admin=True)
        raw = self.raw_body(upgrade.MAX_PACKAGE)
        name = self.headers.get("X-Filename") or "upgrade.tar.gz"
        conn = mdb.connect()
        try:
            try:
                out = upgrade.save_package(conn, raw, unquote(name))
            except upgrade.UpgradeError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        self.audit(u, "upgrade_upload", out["package"],
                   "版本 %s，%d 个文件" % (out["manifest"].get("version", "?"), out["file_count"]))
        return self.send(200, out)

    def upgrade_admin_post(self, u, path, data):
        if path == "/api/admin/upgrade/apply":
            self.verify_again(u, data, fresh=True)
            conn = mdb.connect()
            try:
                try:
                    st = upgrade.apply(conn, u["username"])
                except upgrade.UpgradeError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "upgrade_apply", st.get("to", ""), "从 %s 升级，服务将重启" % st.get("from", ""))
            return self.send(200, {"ok": True, "status": st,
                                   "message": "升级已开始，服务约 10~30 秒内重启，页面会自动刷新"})
        if path == "/api/admin/upgrade/rollback":
            self.verify_again(u, data, fresh=True)
            conn = mdb.connect()
            try:
                try:
                    st = upgrade.rollback(conn, u["username"], data.get("backup"), data.get("db_backup", ""))
                except upgrade.UpgradeError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "upgrade_rollback", str(data.get("backup") or ""),
                       "恢复代码备份并重启" + ("，同时恢复数据库 %s" % data.get("db_backup") if data.get("db_backup") else ""))
            return self.send(200, {"ok": True, "status": st, "message": "回滚已开始，服务将重启"})
        if path == "/api/admin/upgrade/settings":
            conn = mdb.connect()
            try:
                try:
                    cfg = upgrade.save_settings(conn, data)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "upgrade_settings", "",
                       "允许未签名包=%s，在线检查=%s" % (cfg.get("allow_unsigned"), cfg.get("online_enabled")))
            return self.send(200, {"ok": True, "settings": cfg})
        if path == "/api/admin/upgrade/online":
            conn = mdb.connect()
            try:
                try:
                    out = upgrade.download_online(conn)
                except upgrade.UpgradeError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "upgrade_online_download", out["package"],
                       "版本 %s，%d 个文件" % (out["manifest"].get("version", "?"), out["file_count"]))
            return self.send(200, out)
        raise HttpError(404, "not found")

    def api_admin_post(self, u, path, data):
        if path == "/api/admin/api/settings":
            conn = mdb.connect()
            try:
                try:
                    cfg = apiadmin.save(conn, data)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "api_settings", "", "启用=%s，限速=%s/分，来源=%s" % (
                cfg["enabled"], cfg["rate_limit"], cfg["allow_ips"] or "不限"))
            return self.send(200, {"ok": True, "settings": cfg})
        if path == "/api/admin/api/tokens":
            self.verify_again(u, data)
            conn = mdb.connect()
            try:
                try:
                    row, token = agentapi.create_token(conn, data, u["username"])
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "api_token_create", row["name"], "账号 %s，范围 %s" % (row["account"], "/".join(row["scopes"])))
            return self.send(200, {"ok": True, "token": token, "item": row})
        m = re.match(r"^/api/admin/api/tokens/([0-9a-f]{12})/revoke$", path)
        if m:
            conn = mdb.connect()
            try:
                ok = agentapi.revoke_token(conn, m.group(1))
            finally:
                conn.close()
            if not ok:
                raise HttpError(404, "令牌不存在或已吊销")
            self.audit(u, "api_token_revoke", m.group(1))
            return self.send(200, {"ok": True})
        if path == "/api/admin/api/ticket-token":
            action = str(data.get("action") or "create")
            if action == "create":
                self.verify_again(u, data)
            conn = mdb.connect()
            try:
                token = tickets.token_action(conn, "revoke" if action == "revoke" else "create")
            finally:
                conn.close()
            self.audit(u, "ticket_token_" + ("revoke" if action == "revoke" else "create"), "",
                       "" if action == "revoke" else "末四位 " + token[-4:])
            return self.send(200, {"ok": True, "token": token})
        raise HttpError(404, "not found")

    # ------------------------------------------------------------------ 1.4.0 tickets and on-call
    def ticket_scope_servers(self, u):
        sc = self.scope(u)
        if sc.platform_admin:
            return None
        conn = mdb.connect()
        try:
            return set(grp.visible_server_ids(conn, sc)) | {"site:%d" % i for i in grp.visible_site_ids(conn, sc)}
        finally:
            conn.close()

    def tickets_get(self, u, path, q):
        servers = self.ticket_scope_servers(u)
        conn = mdb.connect()
        try:
            tickets.ensure_schema(conn)
            if path == "/api/oncall":
                return self.send(200, {"items": tickets.list_oncall(conn, include_past=q.get("past") == "1"),
                                       "now": int(time.time())})
            if path == "/api/tickets":
                try:
                    limit = int(q.get("limit") or 200)
                except ValueError:
                    limit = 200
                assignee = u["username"] if q.get("mine") == "1" else None
                items = tickets.list_tickets(conn, q.get("status", "open"), q.get("q", "")[:60], q.get("priority", ""),
                                             assignee, limit, scope=self.scope(u), servers=servers)
                cfg = tickets.load_settings(conn)
                return self.send(200, {"items": items, "counts": tickets.counts(conn, self.scope(u), servers), "limit": max(1, min(limit, 1000)),
                                       "options": tickets.public_settings(cfg)["options"], "sla": cfg["sla"],
                                       "can_manage": u["role"] == "admin" or bool(self.scope(u).manage),
                                       "users": [r[0] for r in conn.execute("SELECT username FROM users WHERE enabled=1 ORDER BY username")],
                                       "targets": self.ticket_targets(conn, servers)})
            m = re.match(r"^/api/tickets/([A-Z]{3}-\d{8}-\d{3,5})$", path)
            if m:
                r = tickets.get(conn, m.group(1))
                if not r or not tickets.visible(self.scope(u), r, servers):
                    raise HttpError(404, "工单不存在")
                return self.send(200, {"ticket": tickets._row(r), "events": tickets.events_of(conn, r["id"]),
                                       "can_edit": self.ticket_can_edit(u, r)})
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def ticket_targets(self, conn, servers):
        out = [{"id": s["id"], "name": s["name"]} for s in mdb.list_servers(conn) if servers is None or s["id"] in servers]
        out += [{"id": "site:%d" % r["id"], "name": "网站 " + r["name"]} for r in conn.execute("SELECT id, name FROM sites")
                if servers is None or "site:%d" % r["id"] in servers]
        return out

    def ticket_can_edit(self, u, r):
        return u["role"] == "admin" or bool(self.scope(u).manage) or u["username"] in (r["assignee"], r["reporter"])

    def tickets_post(self, u, path, data):
        servers = self.ticket_scope_servers(u)
        tickets.SITE[0] = self.site_name() or tickets.SITE[0]
        conn = mdb.connect()
        try:
            try:
                if path == "/api/tickets":
                    tgt = str(data.get("target") or "")
                    if tgt and servers is not None and tgt not in servers:
                        raise HttpError(403, "不能为你看不到的对象创建工单")
                    src = "ai" if self.client_ip() == "AI" else "manual"
                    r = tickets.create(conn, data, u["username"], source=src)
                    self.audit(u, "ticket_create", r["no"], "%s %s" % (r["priority"], r["title"][:100]))
                    return self.send(200, {"ok": True, "ticket": tickets._row(r)})
                m = re.match(r"^/api/tickets/([A-Z]{3}-\d{8}-\d{3,5})/(update|delete)$", path)
                if m:
                    r = tickets.get(conn, m.group(1))
                    if not r or not tickets.visible(self.scope(u), r, servers):
                        raise HttpError(404, "工单不存在")
                    if m.group(2) == "delete":
                        if u["role"] != "admin":
                            raise HttpError(403, "需要管理员权限")
                        tickets.delete(conn, r["id"])
                        self.audit(u, "ticket_delete", r["no"], r["title"][:100])
                        return self.send(200, {"ok": True})
                    fields = [k for k in data if k not in ("comment",)]
                    if fields and not self.ticket_can_edit(u, r):
                        raise HttpError(403, "只有处理人、提交人、分组管理员或管理员可以修改工单；你可以添加备注")
                    tgt = data.get("target")
                    if tgt and servers is not None and tgt not in servers:
                        raise HttpError(403, "不能关联你看不到的对象")
                    r2, changes = tickets.update(conn, r["id"], data, u["username"])
                    if changes or data.get("comment"):
                        self.audit(u, "ticket_update", r["no"], "、".join(sorted(changes)) + ("（备注）" if data.get("comment") else ""))
                    return self.send(200, {"ok": True, "ticket": tickets._row(r2), "events": tickets.events_of(conn, r2["id"])})
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def tickets_admin_get(self, u, path):
        conn = mdb.connect()
        try:
            if path == "/api/admin/tickets/settings":
                return self.send(200, dict(tickets.public_settings(tickets.load_settings(conn)), base=self.public_base()))
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def tickets_admin_post(self, u, path, data):
        tickets.SITE[0] = self.site_name() or tickets.SITE[0]
        conn = mdb.connect()
        try:
            try:
                if path == "/api/admin/tickets/settings":
                    cfg = tickets.save_settings(conn, data)
                    self.audit(u, "ticket_settings", "", "、".join(k for k in ("sla", "auto", "inbound", "outbound") if k in data))
                    return self.send(200, dict(tickets.public_settings(cfg), ok=True))
                if path == "/api/admin/tickets/token":
                    if data.get("action") == "revoke":
                        tickets.token_action(conn, "revoke")
                        self.audit(u, "ticket_token_revoke", "")
                        return self.send(200, {"ok": True})
                    self.verify_again(u, data)
                    token = tickets.token_action(conn, "create")
                    self.audit(u, "ticket_token_create", "", "末四位 " + token[-4:])
                    return self.send(200, {"ok": True, "token": token})
                if path == "/api/admin/tickets/test-push":
                    ok, status = tickets.test_push(conn)
                    self.audit(u, "ticket_push_test", "", status)
                    return self.send(200, {"ok": ok, "status": status})
                if path == "/api/admin/oncall":
                    sid = tickets.save_shift(conn, None, data)
                    self.audit(u, "oncall_add", str(sid), "%s %s" % (data.get("name", ""), data.get("role", "")))
                    return self.send(200, {"ok": True, "id": sid})
                m = re.match(r"^/api/admin/oncall/(\d+)/(update|delete)$", path)
                if m:
                    if m.group(2) == "delete":
                        if not tickets.delete_shift(conn, m.group(1)):
                            raise HttpError(404, "值班记录不存在")
                        self.audit(u, "oncall_delete", m.group(1))
                        return self.send(200, {"ok": True})
                    tickets.save_shift(conn, m.group(1), data)
                    self.audit(u, "oncall_update", m.group(1), "%s %s" % (data.get("name", ""), data.get("role", "")))
                    return self.send(200, {"ok": True})
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def ext_api(self, method, path, q):
        """Inbound API for an external ticket system (Bearer tkt_… token, JSON, no cookies)."""
        conn = mdb.connect()
        try:
            try:
                if not tickets.authenticate(conn, self.headers.get("Authorization"), self.client_ip()):
                    mdb.audit("api:tickets", self.client_ip(), "ticket_api_denied", path[:80])
                    raise HttpError(401, "invalid or disabled token")
            except mdb.ValidationError as e:
                code = 429 if "频繁" in str(e) else 403
                raise HttpError(code, str(e))
            data = {}
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    raise HttpError(413, "request too large")
                try:
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}") if length else {}
                except ValueError:
                    raise HttpError(400, "invalid JSON")
                if not isinstance(data, dict):
                    raise HttpError(400, "JSON object expected")
            who, ip = "api:tickets", self.client_ip()
            try:
                if path == "/api/ext/v1/tickets" and method == "GET":
                    try:
                        since, limit = int(q.get("since") or 0), int(q.get("limit") or 100)
                    except ValueError:
                        raise HttpError(400, "since / limit must be integers")
                    items = tickets.list_tickets(conn, q.get("status", "all"), q.get("q", "")[:60], q.get("priority", ""),
                                                 None, limit, since)
                    return self.send(200, {"items": [tickets.payload("sync", r, {})["ticket"] for r in items],
                                           "ts": int(time.time())})
                if path == "/api/ext/v1/tickets" and method == "POST":
                    ext = str(data.get("external_id") or "")
                    r = conn.execute("SELECT * FROM tickets WHERE external_id=? AND external_id<>''", (ext,)).fetchone() if ext else None
                    if r:
                        r2, changes = tickets.update(conn, r["id"], {k: v for k, v in data.items() if k != "external_id"}, who, source="api")
                        mdb.audit(who, ip, "ticket_api_update", r2["no"], "、".join(sorted(changes)))
                        return self.send(200, {"ok": True, "created": False, "ticket": tickets.payload("sync", r2, {})["ticket"]})
                    r = tickets.create(conn, data, who, source="api")
                    mdb.audit(who, ip, "ticket_api_create", r["no"], r["title"][:100])
                    return self.send(200, {"ok": True, "created": True, "ticket": tickets.payload("sync", r, {})["ticket"]})
                m = re.match(r"^/api/ext/v1/tickets/([A-Za-z0-9._:#@+-]{1,80})$", path)
                if m:
                    ref = m.group(1)
                    r = tickets.get(conn, ref) if tickets.RE_NO.match(ref) else \
                        conn.execute("SELECT * FROM tickets WHERE external_id=?", (ref,)).fetchone()
                    if not r:
                        raise HttpError(404, "ticket not found")
                    if method == "GET":
                        return self.send(200, {"ticket": tickets.payload("sync", r, {})["ticket"],
                                               "events": tickets.events_of(conn, r["id"])})
                    r2, changes = tickets.update(conn, r["id"], data, who, source="api")
                    mdb.audit(who, ip, "ticket_api_update", r2["no"], "、".join(sorted(changes)))
                    return self.send(200, {"ok": True, "ticket": tickets.payload("sync", r2, {})["ticket"]})
                if path == "/api/ext/v1/oncall":
                    if method == "GET":
                        return self.send(200, {"items": tickets.list_oncall(conn)})
                    n = tickets.replace_api_roster(conn, data.get("items"))
                    mdb.audit(who, ip, "oncall_api_sync", "", "%d 条" % n)
                    return self.send(200, {"ok": True, "count": n})
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def service_detail(self, u, q):
        conn = mdb.connect()
        try:
            server = mdb.get_server(conn, q.get("server", ""))
        finally:
            conn.close()
        if server and not self.scope(u).sees(server):
            server = None
        if not server or not server["enabled"]:
            raise HttpError(404, "服务器不存在或已停用")
        if server["conn_type"] not in ("ssh", "local"):
            raise HttpError(400, "服务详情目前只支持 Linux 服务器")
        if not SERVICE_SLOTS.acquire(timeout=20):
            raise HttpError(429, "查询繁忙，请稍后再试")
        try:
            if q.get("kind") == "container":
                data = services.container_detail(server, q.get("name", ""))
            else:
                data = services.service_detail(server, q.get("name", ""))
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        finally:
            SERVICE_SLOTS.release()
        data.update({"server": server["id"], "name": q.get("name", ""), "kind": q.get("kind") or "service",
                     "ts": int(time.time())})
        return self.send(200, data)

    # ---- v2.4: watched services, service actions, websites, security baseline
    def server_watch(self, u, sid, data):
        kind, name, on = data.get("kind"), str(data.get("name", "")), bool(data.get("on"))
        rx = {"container": mdb.RE_WATCH_CTR, "service": mdb.RE_WATCH_SVC, "iface": mdb.RE_WATCH_IF,
              "vpn": mdb.RE_WATCH_IF}.get(kind)
        if not rx or not rx.match(name):
            raise HttpError(400, "服务名无效" if kind in ("service", "container") else "接口 / 隧道名称无效")
        conn = mdb.connect()
        try:
            server = mdb.get_server(conn, sid)
            sc = self.scope(u)
            if not server or not sc.sees(server):
                raise HttpError(404, "服务器不存在")
            if not sc.manages(server):
                raise HttpError(403, "只能管理本租户或本分组中的服务器")
            w = mdb.watch_of(server)
            lst = w[{"container": "containers", "service": "services", "iface": "ifaces", "vpn": "vpns"}[kind]]
            if on and name not in lst:
                if len(lst) >= (100 if kind == "iface" else 50):
                    raise HttpError(400, "每台服务器最多监控 50 个" if kind != "iface" else "每台设备最多监控 100 个接口")
                lst.append(name)
            elif not on and name in lst:
                lst.remove(name)
            conn.execute("UPDATE servers SET watch=? WHERE id=?", (json.dumps(w), sid))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "watch_add" if on else "watch_remove", sid, "%s %s" % ({"container": "容器", "service": "服务",
                   "iface": "接口", "vpn": "VPN 隧道"}[kind], name))
        return self.send(200, {"ok": True, "watch": w})

    def service_action(self, u, data):
        kind = "container" if data.get("kind") == "container" else "service"
        name, action = str(data.get("name", "")), str(data.get("action", ""))
        conn = mdb.connect()
        try:
            server = mdb.get_server(conn, str(data.get("server", "")))
        finally:
            conn.close()
        if not server or not server["enabled"]:
            raise HttpError(404, "服务器不存在或已停用")
        if server["conn_type"] not in ("ssh", "local"):
            raise HttpError(400, "服务操作目前只支持 Linux 服务器")
        if action == "stop" and str(data.get("confirm", "")) != name:
            raise HttpError(400, "停止操作需要输入名称确认")
        try:
            res = services.service_action(server, name, kind, action)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        label = {"start": "启动", "stop": "停止", "restart": "重启", "reload": "重载"}[action]
        self.audit(u, "service_action", server["id"], "%s %s %s：%s" % (
            label, "容器" if kind == "container" else "服务", name,
            "成功（%s）" % (res.get("state") or "-") if res["ok"] else
            ("配置检查未通过，已取消" if res.get("precheck") == "fail" else "失败（rc=%s，状态 %s）" % (res.get("rc"), res.get("state")))))
        return self.send(200, res)

    def site_save(self, u, site_id, data):
        try:
            st = sitesmod.clean_site(data)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        current = None
        if site_id is not None:
            conn = mdb.connect()
            try:
                r = conn.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
                current = dict(r) if r else None
            finally:
                conn.close()
            sc = self.scope(u)
            if not current or not sc.sees(current):
                raise HttpError(404, "网站不存在")
            if not sc.manages(current):
                raise HttpError(403, "只能管理本租户或本分组中的网站")
        _, st["group_id"] = self.group_arg(u, data, current.get("group_id") if current is not None else None)
        now = int(time.time())
        conn = mdb.connect()
        try:
            st["tenant_id"] = self.tenant_arg(u, conn, data, current)
            try:
                tenants.check_quota(conn, st["tenant_id"], current=current,
                                    changing=bool(current and st["tenant_id"] != int(current.get("tenant_id") or 0)))
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            if site_id is None:
                if conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0] >= sitesmod.MAX_SITES:
                    raise HttpError(400, "最多 %d 个网站" % sitesmod.MAX_SITES)
                cur = conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,created_at,updated_at,group_id,tenant_id) "
                                   "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (st["name"], st["url"], st["enabled"], st["notify"],
                                                                   st["cert_warn"], st["cert_crit"], st["keyword"], now, now,
                                                                   st["group_id"], st["tenant_id"]))
                site_id = cur.lastrowid
                action = "site_create"
            else:
                n = conn.execute("UPDATE sites SET name=?,url=?,enabled=?,notify=?,cert_warn=?,cert_crit=?,keyword=?,group_id=?,tenant_id=?,updated_at=? "
                                 "WHERE id=?", (st["name"], st["url"], st["enabled"], st["notify"], st["cert_warn"],
                                                st["cert_crit"], st["keyword"], st["group_id"], st["tenant_id"], now, site_id)).rowcount
                if not n:
                    raise HttpError(404, "网站不存在")
                action = "site_update"
            conn.commit()
        finally:
            conn.close()
        self.audit(u, action, str(site_id), st)
        if action == "site_create" and not demo.DEMO:
            self.check_site_now(site_id)
        return self.send(200, {"ok": True, "id": site_id})

    def check_site_now(self, site_id):
        conn = mdb.connect()
        try:
            st = conn.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
        finally:
            conn.close()
        if not st:
            raise HttpError(404, "网站不存在")
        r = sitesmod.check_url(st["url"], st["keyword"])
        conn = mdb.connect()
        try:
            conn.execute("INSERT INTO site_checks(ts, site_id, ok, status, ms, cert_expiry, error) VALUES(?,?,?,?,?,?,?)",
                         (int(time.time()), site_id, r["ok"], r["status"], r["ms"], r["cert_expiry"], r["error"][:300]))
            conn.commit()
        finally:
            conn.close()
        return r

    def site_action(self, u, site_id, action, data):
        if action == "update":
            return self.site_save(u, site_id, data)
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
            sc = self.scope(u)
            if not row or not sc.sees(dict(row)):
                raise HttpError(404, "网站不存在")
            if not sc.manages(dict(row)):
                raise HttpError(403, "只能管理本租户或本分组中的网站")
        finally:
            conn.close()
        if action == "check":
            return self.send(200, self.check_site_now(site_id))
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT name FROM sites WHERE id=?", (site_id,)).fetchone()
            conn.execute("DELETE FROM sites WHERE id=?", (site_id,))
            conn.execute("DELETE FROM site_checks WHERE site_id=?", (site_id,))
            conn.execute("DELETE FROM alert_state WHERE server_id=?", ("site:%d" % site_id,))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "site_delete", str(site_id), row["name"])
        return self.send(200, {"ok": True})

    def security_run(self, u, data):
        """Start a scan in the background (deep scans take minutes); the page polls /api/admin/security."""
        kind, aid = str(data.get("kind") or ""), str(data.get("asset") or "")
        if kind == "baseline-all":
            ok, job = start_baseline_all()
            if not ok:
                raise HttpError(429, job)
            self.audit(u, "security_scan", "all", "baseline-all")
            return self.send(200, {"started": job, "total": BASELINE_ALL["total"]})
        if kind not in ("baseline", "lynis", "vuln", "exposure", "all", "kev", "db", "node"):
            raise HttpError(400, "未知的扫描类型")
        server = None
        if kind in ("baseline", "lynis", "vuln", "all"):
            conn = mdb.connect()
            try:
                server = mdb.get_server(conn, aid)
            finally:
                conn.close()
            if not server or not server["enabled"]:
                raise HttpError(404, "服务器不存在或已停用")
            if kind in ("lynis", "vuln") and server["conn_type"] not in ("ssh", "local"):
                raise HttpError(400, "深度审计和漏洞扫描仅支持 Linux 服务器")
        ok, job = start_scan_job(kind, server, aid)
        if not ok:
            raise HttpError(429, job)
        self.audit(u, "security_scan", aid or kind, kind)
        return self.send(200, {"started": job})

    def baseline_run(self, u, sid):
        conn = mdb.connect()
        try:
            server = mdb.get_server(conn, sid)
        finally:
            conn.close()
        if not server or not server["enabled"]:
            raise HttpError(404, "服务器不存在或已停用")
        if server["conn_type"] not in baseline.SUPPORTED:
            raise HttpError(400, "此类对象不支持安全检查")
        if not BASELINE_SLOTS.acquire(timeout=5):
            raise HttpError(429, "已有检查在进行，请稍后")
        try:
            res = baseline.run(server)
            secscan.after_scan(server["id"])
        finally:
            BASELINE_SLOTS.release()
        self.audit(u, "baseline_run", sid, res.get("summary") or res.get("error"))
        return self.send(200, res)

    # ---- web terminal
    def terminal_ticket(self):
        u = self.require()
        data = self.body()
        conn = mdb.connect()
        try:
            cfg = terminal.load_settings(conn)
            mode = terminal.mode_for(cfg, u["role"])
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            ext = None
            sid = str(data.get("server", ""))
            if sid.startswith("ext:") or data.get("adhoc"):        # v2.9: a server outside the monitoring list
                if u["role"] != "admin" or mode != "full":
                    raise HttpError(403, "只有管理员的完整终端可以连接其他服务器")
                if data.get("adhoc"):
                    try:
                        h = terminal.clean_ext_host(data["adhoc"], keep_id="00000000")
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                    h["name"] = h["name"] or h["host"]
                else:
                    h = next((x for x in terminal.load_ext_hosts(conn) if "ext:" + x["id"] == sid), None)
                    if not h:
                        raise HttpError(404, "该服务器已从列表中删除")
                ext = terminal.ext_server(h)
                if data.get("adhoc"):
                    ext["id"] = "ext:adhoc"
                server = ext
            else:
                server = mdb.get_server(conn, sid)
                if server and not self.scope(u).sees(server):
                    server = None
        finally:
            conn.close()
        if not mode:
            raise HttpError(403, "终端功能未开启（或已到期），或你的账号没有终端权限")
        if not server or not server["enabled"]:
            raise HttpError(404, "服务器不存在或已停用")
        if server["conn_type"] in mdb.PROBED_TYPES:
            raise HttpError(400, "网络设备请在“终端 → 其他服务器”中添加管理地址，用 SSH 账号登录")
        if server["conn_type"] == "windows" and mode != "full":
            raise HttpError(403, "Windows 服务器不支持只读命令行")
        self.check_terminal_ip(cfg)
        keys = self.throttle_keys(u["username"])
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "密码错误次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        if not row or not password_ok(row, str(data.get("password", ""))):
            THROTTLE.fail(*keys)
            self.audit(u, "term_auth_failed", server["id"])
            raise HttpError(403, "控制台密码不正确")
        conn = mdb.connect()
        try:
            try:
                self.step_up(conn, u, row, data, keys)
            except HttpError:
                self.audit(u, "term_auth_failed", server["id"], "二次验证失败")
                raise
            conn.commit()
        finally:
            conn.close()
        THROTTLE.reset(*keys)
        who = "root@本机" if server["conn_type"] == "local" else "%s@%s" % (server["user"], server["host"])
        return self.send(200, {"ticket": terminal.issue_ticket(u["username"], u["role"], server["id"], ext),
                               "mode": mode, "ttl": terminal.TICKET_TTL, "who": who if mode == "full" else ""})

    def check_terminal_ip(self, cfg):
        if not cfg.get("allow_ips"):
            return
        if not self.ip_known():
            raise HttpError(403, "已设置终端来源 IP 白名单，但取不到访问者的真实 IP（请确认 Nginx 传递 X-Real-IP）")
        if not terminal.ip_allowed(cfg["allow_ips"], self.client_ip()):
            self.audit(self.current_user(), "term_ip_denied", "", self.client_ip())
            raise HttpError(403, "当前网络（%s）不在终端来源 IP 白名单内" % self.client_ip())

    def origin_ok(self):
        origin = self.headers.get("Origin") or ""
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        if not origin or not host:
            return False
        return urlsplit(origin).netloc.lower() == host.split(",")[0].strip().lower()

    def terminal_ws(self, u, q):
        if (self.headers.get("Upgrade") or "").lower() != "websocket" or not self.headers.get("Sec-WebSocket-Key"):
            raise HttpError(400, "需要 WebSocket 连接（如经 Nginx 代理，请确认已配置 Upgrade 转发）")
        if not self.origin_ok():
            raise HttpError(403, "请求来源无效")
        t = terminal.take_ticket(q.get("ticket", ""))
        if not t or t["user"] != u["username"]:
            raise HttpError(403, "终端票据无效或已过期，请重新输入密码")
        conn = mdb.connect()
        try:
            cfg = terminal.load_settings(conn)
            server = t.get("server") or mdb.get_server(conn, t["sid"])
        finally:
            conn.close()
        mode = terminal.mode_for(cfg, u["role"])
        if not mode or not server or not server["enabled"] or (server.get("external") and mode != "full"):
            raise HttpError(403, "终端功能未开启或服务器不可用")
        self.check_terminal_ip(cfg)
        slot, err = terminal.session_slot(u["username"])
        if not slot:
            raise HttpError(429, err)
        try:
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", terminal.accept_key(self.headers["Sec-WebSocket-Key"].strip()))
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            self.upgraded = True
            ws = terminal.WebSocket(self.connection)
            started = time.time()
            self.audit(u, "term_open", server["id"], ("其他服务器 %s（%s）" % (terminal.ext_label(server),
                       "密码" if server.get("auth") != "key" else "监控密钥")) if server.get("external")
                       else ("完整终端" if mode == "full" else "只读命令"))

            def log(action, detail):
                mdb.audit(u["username"], self.client_ip(), action, server["id"], detail)

            fn = terminal.bridge_admin if mode == "full" else terminal.bridge_readonly
            reason = fn(ws, server, u, int(cfg["idle_minutes"]) * 60, log)
            self.audit(u, "term_close", server["id"], "%s，时长 %d 秒" % (reason, time.time() - started))
        finally:
            terminal.release_slot(slot)

    # ---- auth
    def login(self):
        data = self.body()
        username = str(data.get("username", "")).strip()[:64]
        password = str(data.get("password", ""))
        ip = self.client_ip()
        keys = self.throttle_keys(username)
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "登录失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row and username:                    # v2.17: directory accounts may type their directory name
                row = conn.execute("SELECT * FROM users WHERE auth_source<>'local' AND ext_name<>'' AND "
                                   "lower(ext_name)=lower(?)", (username,)).fetchone()
            lcfg, rcfg = ldapauth.load(conn), radius.load(conn)
        finally:
            conn.close()

        def fail(msg="用户名或密码错误", detail=""):
            THROTTLE.fail(*keys)
            mdb.audit(username, ip, "login_fail", "", detail)
            raise HttpError(401, msg)

        src = row["auth_source"] if row else ("ldap" if lcfg["enabled"] and lcfg["auto_create"] else "local")
        if src == "local":
            # 2.52.1 安全：已停用账号同样校验一次密码，响应时间与正常账号一致，避免据此判断账号是否存在或已停用
            ok = mdb.check_password(password, row["pw_hash"]) if row else False
            ok = ok and bool(row["enabled"])
            if not row:
                mdb.check_password(password, mdb.hash_password("x" * 12))   # equalise timing
            if not ok:
                fail()
            return self.after_primary(row, "密码", False, keys)
        if src == "ldap":
            if not lcfg["enabled"]:
                fail("域账号登录未启用，请联系管理员", "目录登录未启用")
            try:
                info = ldapauth.authenticate(lcfg, (row["ext_name"] or row["username"]) if row else username, password)
            except ldapauth.LDAPError as e:
                fail(str(e) if "密码错误" not in str(e) else "用户名或密码错误", "域账号：%s" % e)
            row = self.directory_user(row, info, lcfg, fail)
            if not row["enabled"]:
                fail()
            return self.after_primary(row, "域账号", lcfg["mfa"] == "skip", keys)
        if src == "radius":
            if not rcfg["enabled"]:
                fail("RADIUS 登录未启用，请联系管理员", "RADIUS 未启用")
            if not row["enabled"]:
                fail()
            try:
                res, msg, st = radius.authenticate(rcfg, row["ext_name"] or row["username"], password)
            except radius.RadiusError as e:
                fail(str(e), "RADIUS：%s" % e)
            if res == "challenge":
                tk = sso.new_ticket({"radius": True, "username": row["username"], "state": st.hex()})
                return self.send(200, {"ok": True, "radius": "challenge", "message": msg, "radius_token": tk})
            if res != "accept":
                fail(msg or "用户名或密码错误", "RADIUS 拒绝")
            return self.after_primary(row, "RADIUS", rcfg["mfa"] == "skip", keys)
        fail()

    def after_primary(self, row, how, skip_code, keys):
        """First factor done (password, directory, RADIUS or an external account): ask for the platform's second
        factor when required, otherwise start the session. skip_code: the administrator trusts the first factor
        (e.g. RADIUS with a one-time code) - accounts that must enrol still have to enrol."""
        conn = mdb.connect()
        try:
            if int(row["tenant_id"] or 0):
                tenant = tenants.get(conn, row["tenant_id"])
                if not tenant or not tenant["enabled"]:
                    raise HttpError(403, "所属租户已停用，请联系平台管理员")
            policy = mfa.load_policy(conn)["mfa"]
            fx = mfa.factors(conn, row)
        finally:
            conn.close()
        username = row["username"]
        if fx["enrolled"] and mfa.allowed(policy) and not skip_code:
            return self.send(200, {"ok": True, "mfa": "verify", "mfa_token": make_mfa_token(username, row["session_ver"], how),
                                   "methods": {"totp": fx["totp"], "passkey": fx["passkeys"] > 0}})
        if mfa.required_for(policy, row["role"]) and not fx["enrolled"]:
            return self.send(200, {"ok": True, "mfa": "setup", "mfa_token": make_mfa_token(username, row["session_ver"], how)})
        THROTTLE.reset("user:" + username.lower())
        conn = mdb.connect()
        try:
            conn.execute("UPDATE users SET last_login=? WHERE username=?", (int(time.time()), username))
            conn.commit()
        finally:
            conn.close()
        mdb.audit(username, self.client_ip(), "login", "", "" if how == "密码" else how)
        return self.session_reply(username, row["role"], how=how)

    def directory_user(self, row, info, lcfg, fail):
        """v2.17: after a successful directory sign-in - create the account (auto create) and keep the role in step
        with the group mapping."""
        mapped = bool(lcfg["admin_group"] or lcfg["viewer_group"])
        if mapped and not info["role"] and (not row or lcfg["sync_role"]):
            fail("你的域账号不在允许登录本平台的组中", "域账号不在映射组中")
        conn = mdb.connect()
        try:
            if not row:
                if not lcfg["auto_create"]:
                    fail()
                name = ldapauth.username_for(info)
                base, n = name, 1
                while conn.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)", (name,)).fetchone():
                    n += 1
                    name = (base[:29] + str(n))
                conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,"
                             "email,auth_source,ext_name) VALUES(?,?,?,1,1,?,?,1,?,?,?)",
                             (name, mdb.hash_password(secrets.token_urlsafe(24)), info["role"] or "viewer",
                              "域账号自动开通：%s" % (info["name"] or info["login"]), int(time.time()),
                              (info["email"] or "")[:200], "ldap", info["login"][:200]))
                conn.commit()
                mdb.audit(name, self.client_ip(), "user_create", name, "域账号首次登录自动开通（%s）" % (info["role"] or "viewer"))
            else:
                name = row["username"]
                if mapped and lcfg["sync_role"] and info["role"] and info["role"] != row["role"]:
                    others = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1 AND username<>? AND tenant_id=?",
                                          (name, int(row["tenant_id"] or 0))).fetchone()[0]
                    if not (row["role"] == "admin" and others == 0):
                        conn.execute("UPDATE users SET role=? WHERE username=?", (info["role"], name))
                        if info["role"] == "admin":
                            conn.execute("DELETE FROM group_members WHERE username=?", (name,))
                        mdb.audit(name, self.client_ip(), "user_update", name, "按域组同步角色：%s" % info["role"])
                if info["email"] and not row["email"]:
                    conn.execute("UPDATE users SET email=? WHERE username=?", (info["email"][:200], name))
                conn.commit()
            return conn.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
        finally:
            conn.close()

    def login_radius(self):
        """Answer to a RADIUS Access-Challenge (one-time code)."""
        data = self.body()
        t = sso.take_ticket(data.get("radius_token"))
        if not t or not t.get("radius"):
            raise HttpError(401, "登录已超时，请重新输入用户名和密码")
        username = t["username"]
        keys = self.throttle_keys(username)
        if THROTTLE.blocked(*keys):
            raise HttpError(429, "失败次数过多，请稍后再试")
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            rcfg = radius.load(conn)
        finally:
            conn.close()
        if not row or not row["enabled"]:
            raise HttpError(401, "账号已停用")
        try:
            res, msg, st = radius.authenticate(rcfg, row["ext_name"] or username, str(data.get("code", "")).strip(),
                                               bytes.fromhex(t["state"]))
        except radius.RadiusError as e:
            raise HttpError(502, str(e))
        if res == "challenge":
            tk = sso.new_ticket({"radius": True, "username": username, "state": st.hex()})
            return self.send(200, {"ok": True, "radius": "challenge", "message": msg, "radius_token": tk})
        if res != "accept":
            THROTTLE.fail(*keys)
            mdb.audit(username, self.client_ip(), "login_fail", "", "RADIUS 验证码错误")
            raise HttpError(401, msg or "验证码不正确")
        return self.after_primary(row, "RADIUS", rcfg["mfa"] == "skip", keys)

    # ---- v2.17 external accounts (OAuth / OpenID Connect / SAML)
    def form_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 256 * 1024:
            raise HttpError(413, "请求过大")
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def sso_base(self, cfg):
        site = self.site_name() or LAST_SITE[0]
        return cfg["base_url"] or ("https://" + (site or "localhost"))

    def sso_rate(self):
        if self.ip_known():
            k = "sso:" + self.client_ip()
            if SSO_RATE.blocked(k):
                raise HttpError(429, "操作过于频繁，请稍后再试")
            SSO_RATE.fail(k)

    def sso_start(self):
        data = self.body()
        self.sso_rate()
        p, mode = str(data.get("provider", "")), "bind" if data.get("mode") == "bind" else "login"
        conn = mdb.connect()
        try:
            cfg = sso.load(conn)
            if p not in sso.active(cfg):
                raise HttpError(400, "这种登录方式未启用")
            if mode == "bind":
                u = self.require()
                keys = self.throttle_keys(u["username"])
                if THROTTLE.blocked(*keys):
                    raise HttpError(429, "失败次数过多，请稍后再试")
                row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
                if mfa.factors(conn, row)["enrolled"] and mfa.allowed(u["mfa_policy"]):
                    self.step_up(conn, u, row, data, keys)
                    conn.commit()
                elif not password_ok(row, str(data.get("password", ""))):
                    THROTTLE.fail(*keys)
                    raise HttpError(403, "控制台密码不正确")
                st, state = sso.new_state(p, "bind", u["username"], row["session_ver"])
            else:
                st, state = sso.new_state(p, "login")
        finally:
            conn.close()
        base = self.sso_base(cfg)
        if p == "saml":
            state["request_id"] = saml.new_request_id()
            url = saml.authn_request_url(cfg["providers"]["saml"], base, st, state["request_id"])
        else:
            url = sso.authorize_url(cfg, p, base + "/api/sso/callback/" + p, st, state)
        return self.send(200, {"url": url})

    def sso_callback(self, p, params):
        """The provider sends the browser back here; whatever happens, the browser goes on to the console with a
        one-time ticket that the page exchanges at /api/login/sso (the session cookie is set by that same-site
        request, so SameSite=Strict keeps working)."""
        ip = self.client_ip()
        self.sso_rate()
        try:
            if p not in sso.PROVIDERS:
                raise sso.SSOError("不支持的登录方式")
            state = sso.take_state(params.get("RelayState") if p == "saml" else params.get("state"), p)
            conn = mdb.connect()
            try:
                cfg = sso.load(conn)
            finally:
                conn.close()
            if p not in sso.active(cfg):
                raise sso.SSOError("这种登录方式已停用")
            base = self.sso_base(cfg)
            if p == "saml":
                ident = saml.process_response(cfg["providers"]["saml"], base, params.get("SAMLResponse", ""),
                                              state.get("request_id"))
            else:
                ident = sso.identity(cfg, p, params, base + "/api/sso/callback/" + p, state)
            ticket = self.sso_complete(cfg, p, state, ident)
        except sso.SSOError as e:
            mdb.audit("", ip, "sso_login_fail", p[:20], str(e)[:300])
            ticket = sso.new_ticket({"error": str(e)})
        except Exception as e:
            mdb.audit("", ip, "sso_login_fail", p[:20], "内部错误：%s" % type(e).__name__)
            ticket = sso.new_ticket({"error": "登录处理出错（%s），请稍后再试" % type(e).__name__})
        self.send_response(303)
        self.send_header("Location", "/#sso=" + ticket)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()

    def sso_complete(self, cfg, p, state, ident):
        label = sso.label(cfg, p)
        who = ident.get("email") or ident.get("name") or ""
        conn = mdb.connect()
        try:
            if state["mode"] == "bind":
                row = conn.execute("SELECT * FROM users WHERE username=?", (state["username"],)).fetchone()
                if not row or not row["enabled"] or str(row["session_ver"]) != state["ver"]:
                    raise sso.SSOError("账号状态已变化，请重新登录后再绑定")
                sso.bind(conn, row["username"], p, ident)
                mdb.audit(row["username"], self.client_ip(), "sso_bind", row["username"], "%s %s" % (label, who))
                return sso.new_ticket({"mode": "bind", "message": "已绑定%s账号 %s" % (label, who)})
            username, _ = sso.find_user(conn, p, ident["subjects"])
            if not username and sso.auto_link_ok(cfg, p, ident):
                cand = sso.auto_link_user(conn, ident)
                if cand and not conn.execute("SELECT 1 FROM user_identities WHERE username=? AND provider=?",
                                             (cand, p)).fetchone():
                    sso.bind(conn, cand, p, ident)
                    mdb.audit(cand, self.client_ip(), "sso_autolink", cand, "%s %s（邮箱一致自动绑定）" % (label, who))
                    username = cand
            if not username:
                raise sso.SSOError("这个%s账号（%s）还没有绑定平台账号。请先用用户名和密码登录，在“个人设置 → 第三方账号”中绑定"
                                   % (label, who or "未知"))
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row or not row["enabled"]:
                raise sso.SSOError("账号已停用")
            conn.execute("UPDATE user_identities SET last_used=? WHERE username=? AND provider=?",
                         (int(time.time()), username, p))
            conn.commit()
        finally:
            conn.close()
        return sso.new_ticket({"mode": "login", "username": username, "how": label, "skip": cfg["mfa"] == "skip"})

    def login_sso(self):
        data = self.body()
        t = sso.take_ticket(data.get("ticket"))
        if not t or t.get("radius"):
            raise HttpError(401, "登录结果已过期，请重新登录")
        if t.get("error"):
            raise HttpError(401, t["error"])
        if t["mode"] == "bind":
            return self.send(200, {"ok": True, "bind": True, "message": t["message"]})
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (t["username"],)).fetchone()
        finally:
            conn.close()
        if not row or not row["enabled"]:
            raise HttpError(401, "账号已停用")
        return self.after_primary(row, t["how"], t["skip"], self.throttle_keys(row["username"]))

    # ---- v2.17 administrator: sign-in methods
    def auth_overview(self):
        conn = mdb.connect()
        try:
            cfg, lcfg, rcfg = sso.load(conn), ldapauth.load(conn), radius.load(conn)
            counts = {r[0]: r[1] for r in conn.execute("SELECT provider, COUNT(*) FROM user_identities GROUP BY provider")}
            sources = {r[0]: r[1] for r in conn.execute("SELECT auth_source, COUNT(*) FROM users GROUP BY auth_source")}
            policy = mfa.load_policy(conn)["mfa"]
        finally:
            conn.close()
        return {"sso": sso.admin_view(cfg, self.sso_base(cfg)), "ldap": ldapauth.view(lcfg), "radius": radius.view(rcfg),
                "bound": counts, "sources": sources, "mfa_policy": policy, "site": self.site_name()}

    def auth_save(self, u, data):
        conn = mdb.connect()
        changed = []
        try:
            if isinstance(data.get("sso"), dict):
                sso.save(conn, data["sso"])
                changed.append("第三方 / SAML")
            if isinstance(data.get("ldap"), dict):
                ldapauth.save(conn, data["ldap"])
                changed.append("AD / LDAP")
            if isinstance(data.get("radius"), dict):
                radius.save(conn, data["radius"])
                changed.append("RADIUS")
        except (sso.SSOError, ldapauth.LDAPError, radius.RadiusError) as e:
            raise HttpError(400, str(e))
        finally:
            conn.close()
        self.audit(u, "auth_config_update", "", "、".join(changed))
        return self.send(200, dict(self.auth_overview(), ok=True))

    def auth_test(self, u, data):
        kind = data.get("kind")
        conn = mdb.connect()
        try:
            cfg, lcfg, rcfg = sso.load(conn), ldapauth.load(conn), radius.load(conn)
        finally:
            conn.close()
        try:
            if kind == "ldap":
                info = ldapauth.authenticate(lcfg, str(data.get("username", "")), data.get("password") or None)
                role = {"admin": "管理员", "viewer": "只读用户"}.get(info["role"], "不在映射组中")
                msg = "找到 %s（%s），邮箱 %s，角色：%s" % (info["name"] or info["login"], info["dn"], info["email"] or "无", role)
                if data.get("password"):
                    msg = "密码正确。" + msg
            elif kind == "radius":
                res, m, _ = radius.authenticate(rcfg, str(data.get("username", "")), str(data.get("password", "")))
                msg = {"accept": "认证通过", "reject": "被拒绝", "challenge": "服务器要求输入验证码"}[res] + (
                    "：%s" % m if m else "")
            elif kind == "provider":
                msg = sso.reach(cfg, str(data.get("provider", "")))
            else:
                raise HttpError(400, "未知测试")
        except (ldapauth.LDAPError, radius.RadiusError, sso.SSOError) as e:
            self.audit(u, "auth_test", str(kind), str(e)[:200])
            return self.send(200, {"ok": False, "message": str(e)})
        self.audit(u, "auth_test", str(kind), msg[:200])
        return self.send(200, {"ok": True, "message": msg})

    def issue(self, username, ver, how=""):
        """Create a server-side session and return its token; note sign-ins from a new device."""
        now = int(time.time())
        sid = secrets.token_hex(12)
        ua = (self.headers.get("User-Agent") or "")[:300]
        dev, ip = device_label(ua), self.client_ip()
        conn = mdb.connect()
        try:
            conn.execute("INSERT INTO sessions(id, username, created_at, last_seen, expires, ip, ua, device, how, ver) "
                         "VALUES(?,?,?,?,?,?,?,?,?,?)", (sid, username, now, now, now + SESSION_TTL, ip, ua, dev, how, ver))
            known = conn.execute("SELECT device FROM known_devices WHERE username=?", (username,)).fetchall()
            is_new = dev not in [k[0] for k in known]
            conn.execute("INSERT OR REPLACE INTO known_devices(username, device, first_seen, last_seen, last_ip) VALUES(?,?,"
                         "COALESCE((SELECT first_seen FROM known_devices WHERE username=? AND device=?), ?),?,?)",
                         (username, dev, username, dev, now, now, ip))
            conn.execute("DELETE FROM sessions WHERE expires<?", (now - 7 * 86400,))
            conn.commit()
            notify = known and is_new and mfa.load_policy(conn).get("new_device_notify", True)
            _, ncfg = alerts.load_settings(conn) if notify else (None, None)
        finally:
            conn.close()
        if known and is_new:                         # the very first sign-in of an account sets the baseline silently
            mdb.audit(username, ip, "login_new_device", username, "%s（IP %s）" % (dev, ip))
            if notify and ncfg and ncfg["enabled"]:
                lines = ["账号：%s" % username, "设备：%s" % dev, "IP：%s" % ip,
                         "时间：%s" % time.strftime("%d/%m/%Y %H:%M", time.localtime(now)), "",
                         "如果不是本人操作，请立即在“账号管理 → 当前登录会话”中强制下线并修改密码。"]
                threading.Thread(target=alerts.send, args=(ncfg, "【OpsPulse】新设备登录：%s" % username, lines,
                                                           time.strftime("%d/%m/%Y %H:%M", time.localtime(now))),
                                 daemon=True).start()
        self._last_sid = sid
        return make_token(username, ver, sid)

    def list_sessions(self, username, current_sid):
        now = int(time.time())
        conn = mdb.connect()
        try:
            sql = ("SELECT s.id, s.username, s.created_at, s.last_seen, s.expires, s.ip, s.device, s.how FROM sessions s "
                   "JOIN users u ON u.username=s.username AND u.session_ver=s.ver WHERE s.revoked=0 AND s.expires>?")
            args = [now]
            if username:
                sql += " AND s.username=?"
                args.append(username)
            rows = [dict(r) for r in conn.execute(sql + " ORDER BY s.last_seen DESC", args)]
        finally:
            conn.close()
        for r in rows:
            r["current"] = r["id"] == current_sid
        return rows

    def revoke_sessions(self, u, username, only=None, keep=None):
        conn = mdb.connect()
        try:
            sql, args = "UPDATE sessions SET revoked=1, revoked_by=?, revoked_at=? WHERE username=? AND revoked=0", \
                [u["username"], int(time.time()), username]
            if only:
                sql += " AND id=?"
                args.append(only)
            if keep:
                sql += " AND id<>?"
                args.append(keep)
            n = conn.execute(sql, args).rowcount
            conn.commit()
        finally:
            conn.close()
        return n

    def site_name(self):
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(",")[0].strip()
        host = host.split(":")[0].lower()
        return host if re.match(r"^[a-z0-9.-]{1,100}$", host) and host not in ("127.0.0.1",) else ""

    def ip_known(self):
        return self.client_ip() not in ("127.0.0.1", "::1") or os.environ.get("MONITOR_TRUST_LOCAL_IP") == "1"

    def rp_id(self):
        rp = self.site_name()
        if not rp or re.match(r"^[0-9.]+$", rp):
            raise HttpError(400, "通行密钥需要通过域名访问（如 https://monitor.example.com）")
        return rp

    def session_reply(self, username, role, extra=None, how="", fresh_mfa=False):
        """fresh_mfa (1.6.8): the second factor was just proven or added - for 15 minutes this session may add a factor or
        issue new recovery codes with the password alone (fixes "closed the recovery codes and can't add anything")."""
        body = {"ok": True, "user": {"username": username, "role": role}}
        body.update(extra or {})
        conn = mdb.connect()
        try:
            ver = conn.execute("SELECT session_ver FROM users WHERE username=?", (username,)).fetchone()[0]
        finally:
            conn.close()
        tok = self.issue(username, ver, how)
        if fresh_mfa:
            mfa.grace_mark(self._last_sid)
        return self.send(200, body, headers={"Set-Cookie": cookie_header(tok, SESSION_TTL)})

    # ---- sign-in with a passkey alone (passwordless; the authenticator must verify the user)
    def login_passkey(self, step):
        data = self.body()
        ip = self.client_ip()
        # 2.52.1 安全：去掉所有人共用的 "passkey" 计数键（任何人连续提交 5 次无效凭据就能让全站通行密钥登录锁定 15 分钟）；
        # 通行密钥无法被猜中，只按来源 IP 计数
        keys = ["ip:" + ip] if self.ip_known() else []
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        if step == "begin":
            return self.send(200, {"options": webauthn.authentication_options("login", "", self.rp_id(), [], "required")})
        conn = mdb.connect()
        try:
            try:
                username, cred = webauthn.finish_authentication(conn, data.get("credential"), "login", True)
            except webauthn.WebAuthnError as e:
                THROTTLE.fail(*keys)
                mdb.audit("", ip, "login_passkey_fail", "", str(e))
                raise HttpError(401, str(e))
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row or not row["enabled"]:
                raise HttpError(401, "账号已停用")
            conn.execute("UPDATE users SET last_login=? WHERE username=?", (int(time.time()), username))
            conn.commit()
        finally:
            conn.close()
        mdb.audit(username, ip, "login", "", "通行密钥（%s）" % cred["name"])
        return self.session_reply(username, row["role"], how="通行密钥", fresh_mfa=True)

    # ---- second step after the password, and enrolment during sign-in
    def login_mfa(self, step):
        data = self.body()
        t = read_mfa_token(data.get("mfa_token", ""))
        if not t:
            raise HttpError(401, "登录已超时，请重新输入用户名和密码")
        username, ver = t
        keys = self.throttle_keys(username)
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        ip = self.client_ip()
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row or not row["enabled"] or str(row["session_ver"]) != ver:
                raise HttpError(401, "登录已超时，请重新输入用户名和密码")
            policy = mfa.load_policy(conn)["mfa"]
            fx = mfa.factors(conn, row)
            if step == "reset-request":                  # 1.6.8: lost phone and no recovery codes
                if not fx["enrolled"]:
                    raise HttpError(400, "该账号未开启二次验证，请重新登录")
                return self.mfa_reset_request(conn, username, ip)
            if step in ("setup", "enable", "passkey-register-begin", "passkey-register-finish"):
                if fx["enrolled"]:
                    raise HttpError(400, "该账号已设置二次验证，请重新登录")
                if step == "setup":
                    info = mfa.start_enrolment(conn, username, self.site_name())
                    conn.commit()
                    return self.send(200, info)
                if step == "passkey-register-begin":
                    return self.send(200, {"options": webauthn.registration_options(username, self.rp_id(), [])})
                if step == "passkey-register-finish":
                    try:
                        rec = webauthn.finish_registration(data.get("credential"), username)
                    except webauthn.WebAuthnError as e:
                        raise HttpError(400, str(e))
                    webauthn.store_credential(conn, username, rec, str(data.get("name") or "通行密钥").strip() or "通行密钥")
                    codes = mfa.ensure_recovery_codes(conn, row) or []
                    detail = "登录时设置：通行密钥"
                else:
                    codes = mfa.finish_enrolment(conn, row, str(data.get("code", "")))
                    if not codes:
                        THROTTLE.fail(*keys)
                        raise HttpError(400, "验证码不正确。请确认手机时间为自动设置，并输入 App 中当前显示的 6 位数字")
                    detail = "登录时设置：验证器 App"
                conn.execute("UPDATE users SET last_login=? WHERE username=?", (int(time.time()), username))
                conn.commit()
                THROTTLE.reset("user:" + username.lower())
                mdb.audit(username, ip, "mfa_enable", username, detail)
                mdb.audit(username, ip, "login", "", "二次验证")
                return self.session_reply(username, row["role"], {"recovery_codes": codes}, how="密码 + 首次设置", fresh_mfa=True)
            if not (fx["enrolled"] and mfa.allowed(policy)):
                raise HttpError(400, "该账号未开启二次验证，请重新登录")
            if step == "passkey-begin":
                ids, others = webauthn.site_ids(conn, username, self.rp_id())
                if not ids:
                    raise HttpError(400, webauthn.elsewhere_msg(self.rp_id(), others) if others else "该账号没有登记通行密钥")
                return self.send(200, {"options": webauthn.authentication_options("mfa", username, self.rp_id(), ids,
                                                                                 "preferred")})
            left = None
            if step == "passkey-finish":
                try:
                    _, cred = webauthn.finish_authentication(conn, data.get("credential"), "mfa", False, username)
                except webauthn.WebAuthnError as e:
                    THROTTLE.fail(*keys)
                    mdb.audit(username, ip, "login_mfa_fail", "", str(e))
                    raise HttpError(401, str(e))
                how = "通行密钥（%s）" % cred["name"]
            else:
                kind = mfa.verify_user(conn, row, str(data.get("code", "")))
                if not kind:
                    THROTTLE.fail(*keys)
                    mdb.audit(username, ip, "login_mfa_fail")
                    raise HttpError(401, "验证码不正确或已使用过")
                if kind == "recovery":
                    left = mfa.recovery_left(conn.execute("SELECT totp_recovery FROM users WHERE username=?",
                                                          (username,)).fetchone()[0])
                    how = "恢复码（剩余 %d 个）" % left
                else:
                    how = "二次验证"
            conn.execute("UPDATE users SET last_login=? WHERE username=?", (int(time.time()), username))
            conn.commit()
        finally:
            conn.close()
        THROTTLE.reset("user:" + username.lower())
        mdb.audit(username, ip, "login", "", how)
        via = mfa_token_via(data.get("mfa_token", "")) or "密码"
        return self.session_reply(username, row["role"], {"recovery_left": left},
                                  how=via + " + " + ("通行密钥" if how.startswith("通行密钥") else "恢复码" if left is not None else "验证码"),
                                  fresh_mfa=True)

    # ---- step-up: confirm a sensitive action with the second factor (code, recovery code or passkey)
    def step_up(self, conn, u, row, data, keys, audit_target=""):
        """Raises unless the request carries a valid second factor (only when the user has one)."""
        if not mfa.factors(conn, row)["enrolled"] or not mfa.allowed(u["mfa_policy"]):
            return "none"
        if data.get("assertion"):
            try:
                _, cred = webauthn.finish_authentication(conn, data["assertion"], "stepup", False, u["username"])
                return "passkey"
            except webauthn.WebAuthnError as e:
                THROTTLE.fail(*keys)
                raise HttpError(403, "通行密钥验证失败：%s" % e)
        kind = mfa.verify_user(conn, row, str(data.get("code", "")))
        if not kind:
            THROTTLE.fail(*keys)
            conn.commit()
            raise HttpError(403, "验证码不正确或已使用过（也可以改用通行密钥）")
        return kind

    def mfa_reset_request(self, conn, username, ip):
        """1.6.8: the account proved its password but has no working second factor and no recovery code left: tell the
        administrators (audit log, a badge on the account list, the notification channels). Nothing is reset here."""
        dev = device_label((self.headers.get("User-Agent") or "")[:300])
        ok, wait = mfa.request_reset(conn, username, ip, dev)
        conn.commit()
        if not ok:
            return self.send(200, {"ok": True, "already": True, "wait_min": max(1, (wait + 59) // 60)})
        mdb.audit(username, ip, "mfa_reset_request", username, "%s（IP %s）" % (dev, ip))
        _, ncfg = alerts.load_settings(conn)
        if ncfg and ncfg.get("enabled"):
            stamp = time.strftime("%d/%m/%Y %H:%M")
            lines = ["账号：%s" % username, "设备：%s" % dev, "IP：%s" % ip, "时间：%s" % stamp, "",
                     "该账号已输入正确的密码，但验证器和恢复码都无法使用。请先通过电话等方式确认是本人，",
                     "再到“账号管理”中对该账号点“重置二次验证”。如果不是本人申请，请修改该账号的密码。"]
            threading.Thread(target=alerts.send, args=(ncfg, "【OpsPulse】申请重置二次验证：%s" % username, lines, stamp),
                             daemon=True).start()
        return self.send(200, {"ok": True})

    def stepup_begin(self):
        u = self.require()
        self.body()
        conn = mdb.connect()
        try:
            ids, others = webauthn.site_ids(conn, u["username"], self.rp_id())
        finally:
            conn.close()
        if not ids:
            raise HttpError(400, webauthn.elsewhere_msg(self.rp_id(), others) if others else "你还没有登记通行密钥")
        return self.send(200, {"options": webauthn.authentication_options("stepup", u["username"], self.rp_id(), ids,
                                                                         "preferred")})

    # ---- own account: authenticator app, passkeys, recovery codes
    def my_mfa_status(self, u):
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            fx = mfa.factors(conn, row)
            creds = webauthn.user_credentials(conn, u["username"])
        finally:
            conn.close()
        for c in creds:
            c["alg"] = {-7: "ES256", -8: "EdDSA", -257: "RS256"}.get(c["alg"], str(c["alg"]))
        conn = mdb.connect()
        try:
            req = mfa.reset_requested(conn, u["username"])
        finally:
            conn.close()
        return self.send(200, {"enabled": fx["enrolled"], "totp": fx["totp"], "passkeys": creds,
                               "recovery_left": mfa.recovery_left(row["totp_recovery"]),
                               "grace_left": mfa.grace_left(u["sid"]), "reset_requested": req,
                               "policy": u["mfa_policy"], "required": mfa.required_for(u["mfa_policy"], u["role"])})

    def my_mfa(self, action, cred_id=None):
        u = self.require()
        data = self.body()
        keys = self.throttle_keys(u["username"])
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            fx = mfa.factors(conn, row)
            required = mfa.required_for(u["mfa_policy"], u["role"])

            def need_password():
                if not password_ok(row, str(data.get("password", ""))):
                    THROTTLE.fail(*keys)
                    raise HttpError(400, "控制台密码不正确")

            if not mfa.allowed(u["mfa_policy"]) and action in ("setup", "passkey-begin"):
                raise HttpError(400, "管理员已关闭二次验证功能")
            if action == "reset-request":                # 1.6.8: signed in, but no working factor and no recovery code
                if not fx["enrolled"]:
                    raise HttpError(400, "尚未开启二次验证")
                need_password()
                return self.mfa_reset_request(conn, u["username"], self.client_ip())
            grace = mfa.grace_left(u["sid"]) > 0         # 1.6.8: factor proven / added in the last 15 minutes
            # adding a factor: password, plus an existing factor if there is one
            if action in ("setup", "passkey-begin", "rebind"):
                need_password()
                if action == "setup" and fx["totp"]:
                    raise HttpError(400, "已开启验证器 App；换手机请用“重新绑定”")
                if action == "rebind" and not fx["totp"]:
                    raise HttpError(400, "尚未开启验证器 App")
                if not grace:
                    self.step_up(conn, u, row, data, keys)
                conn.commit()
                if action == "passkey-begin":
                    ids, _ = webauthn.site_ids(conn, u["username"], self.rp_id())    # 2.52.6: only this address's keys
                    return self.send(200, {"options": webauthn.registration_options(u["username"], self.rp_id(), ids)})
                info = mfa.start_enrolment(conn, u["username"], self.site_name())
                conn.commit()
                return self.send(200, info)
            if action == "passkey-finish":
                try:
                    rec = webauthn.finish_registration(data.get("credential"), u["username"])
                except webauthn.WebAuthnError as e:
                    raise HttpError(400, str(e))
                name = str(data.get("name") or "").strip() or ("通行密钥" if rec["backup"] else "安全密钥")
                webauthn.store_credential(conn, u["username"], rec, name)
                codes = mfa.ensure_recovery_codes(conn, row)
                conn.commit()
                mfa.grace_mark(u["sid"])
                self.audit(u, "passkey_add", u["username"], "%s（%s）" % (name[:60], rec["alg_name"]))
                return self.send(200, {"ok": True, "recovery_codes": codes})
            if action == "enable":
                if fx["totp"] and not row["totp_pending"]:
                    raise HttpError(400, "已开启验证器 App")
                rebind = fx["totp"]
                had_codes = mfa.recovery_left(row["totp_recovery"]) > 0
                codes = mfa.finish_enrolment(conn, row, str(data.get("code", "")))
                if not codes:
                    THROTTLE.fail(*keys)
                    raise HttpError(400, "验证码不正确。请确认手机时间为自动设置，并输入 App 中当前显示的 6 位数字")
                if had_codes and not rebind and fx["passkeys"]:
                    conn.execute("UPDATE users SET totp_recovery=? WHERE username=?", (row["totp_recovery"], u["username"]))
                    codes = None                                      # keep the codes issued with the passkey
                conn.commit()
                self.audit(u, "mfa_rebind" if rebind else "mfa_enable", u["username"])
                return self.session_reply(u["username"], u["role"], {"recovery_codes": codes}, fresh_mfa=True)
            # everything else changes existing factors: password + a second factor
            if not fx["enrolled"]:
                raise HttpError(400, "尚未开启二次验证")
            if action == "passkey-rename":
                name = str(data.get("name") or "").strip()[:60]
                if not name:
                    raise HttpError(400, "名称不能为空")
                n = conn.execute("UPDATE webauthn_credentials SET name=? WHERE id=? AND username=?",
                                 (name, cred_id, u["username"])).rowcount
                conn.commit()
                if not n:
                    raise HttpError(404, "通行密钥不存在")
                return self.send(200, {"ok": True})
            need_password()
            if not (grace and action == "recovery"):     # removing a factor always needs the factor itself
                self.step_up(conn, u, row, data, keys)
            if action == "disable":
                if required and not fx["passkeys"]:
                    raise HttpError(400, "管理员要求你的账号必须使用二次验证，不能关闭唯一的验证方式。换手机请用“重新绑定”")
                mfa.disable_totp(conn, u["username"]) if fx["passkeys"] else mfa.clear(conn, u["username"])
                conn.commit()
                self.audit(u, "mfa_disable", u["username"])
                return self.session_reply(u["username"], u["role"])
            if action == "passkey-delete":
                exists = conn.execute("SELECT name FROM webauthn_credentials WHERE id=? AND username=?",
                                      (cred_id, u["username"])).fetchone()
                if not exists:
                    raise HttpError(404, "通行密钥不存在")
                if required and not fx["totp"] and fx["passkeys"] <= 1:
                    raise HttpError(400, "这是你唯一的二次验证方式，管理员要求必须保留。请先添加另一个通行密钥或开启验证器 App")
                conn.execute("DELETE FROM webauthn_credentials WHERE id=? AND username=?", (cred_id, u["username"]))
                if not fx["totp"] and fx["passkeys"] <= 1:
                    mfa.clear(conn, u["username"])                     # no factor left: drop recovery codes too
                conn.commit()
                self.audit(u, "passkey_delete", u["username"], exists["name"])
                return self.send(200, {"ok": True})
            # recovery: issue a fresh set
            codes = mfa.new_recovery_codes()
            conn.execute("UPDATE users SET totp_recovery=? WHERE username=?", (mfa.hash_recovery_codes(codes), u["username"]))
            conn.commit()
            self.audit(u, "mfa_recovery_regen", u["username"], "刚完成验证后 15 分钟内，仅凭密码" if grace else "")
            return self.send(200, {"ok": True, "recovery_codes": codes})
        finally:
            conn.close()

    def logout(self):
        u = self.current_user()
        if u:
            conn = mdb.connect()
            try:
                conn.execute("UPDATE sessions SET revoked=1, revoked_by=?, revoked_at=? WHERE id=?",
                             (u["username"], int(time.time()), u["sid"]))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "logout")
        self.send(200, {"ok": True}, headers={"Set-Cookie": cookie_header("", 0)})

    def change_own_password(self):
        u = self.require()
        data = self.body()
        old, new = str(data.get("old_password", "")), str(data.get("new_password", ""))
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            if row["auth_source"] != "local":
                raise HttpError(400, "你的账号使用%s登录，请在%s上修改密码" % (AUTH_LABEL[row["auth_source"]],
                                                                       AUTH_LABEL[row["auth_source"]]))
            keys = self.throttle_keys(u["username"])        # 2.52.1 安全：当前密码错误计入失败次数，防止借已登录会话反复猜密码
            wait = THROTTLE.blocked(*keys)
            if wait:
                raise HttpError(429, "密码错误次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
            if not mdb.check_password(old, row["pw_hash"]):
                THROTTLE.fail(*keys)
                self.audit(u, "password_change_fail", u["username"])
                raise HttpError(400, "当前密码不正确")
            if new == old:                                     # 2.52.1
                raise HttpError(400, "新密码不能与当前密码相同")
            problem = mdb.password_problem(new, u["username"])
            if problem:
                raise HttpError(400, problem)
            ver = row["session_ver"] + 1
            conn.execute("UPDATE users SET pw_hash=?, session_ver=? WHERE username=?",
                         (mdb.hash_password(new), ver, u["username"]))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "password_change", u["username"])
        # other sessions of this user are invalidated; this browser gets a fresh cookie
        self.send(200, {"ok": True}, headers={"Set-Cookie": cookie_header(self.issue(u["username"], ver, "修改密码后"), SESSION_TTL)})

    # ---- servers
    # ---- 2.0: collector nodes
    NODE_MAX_BODY = 64 * 1024 * 1024

    def node_auth(self):
        ip = self.client_ip()
        keys = ("node-ip:" + ip,)
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "尝试过多，请 %d 秒后再试" % wait)
        h = self.headers.get("Authorization") or ""
        token = h[7:].strip() if h.lower().startswith("bearer ") else ""
        conn = mdb.connect()
        try:
            node = nodes.authenticate(conn, token)
        finally:
            conn.close()
        if not node:
            THROTTLE.fail(*keys)
            raise HttpError(401, "采集节点令牌无效或节点已停用")
        return node

    def node_assignments(self):
        node = self.node_auth()
        conn = mdb.connect()
        try:
            allowed = licensing.allowed(mdb.list_servers(conn, enabled_only=True), conn)
            out = nodes.assignments(conn, node, allowed)
            conn.execute("UPDATE collector_nodes SET last_seen=?, last_ip=? WHERE id=?",
                         (int(time.time()), self.client_ip()[:64], node["id"]))
            conn.commit()
        finally:
            conn.close()
        return self.send(200, out)

    def node_results(self):
        node = self.node_auth()
        length = int(self.headers.get("Content-Length") or 0)
        if length > self.NODE_MAX_BODY:
            raise HttpError(413, "请求过大")
        raw = self.rfile.read(length) if length else b"{}"
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except (OSError, EOFError):
                raise HttpError(400, "压缩数据无效")
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise HttpError(400, "请求格式错误")
        if not isinstance(body, dict):
            raise HttpError(400, "请求格式错误")
        conn = mdb.connect()
        try:
            try:
                stored, rejected = nodes.ingest(conn, node, body, self.client_ip())
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn.commit()
        finally:
            conn.close()
        return self.send(200, {"ok": True, "stored": stored, "rejected": rejected})

    def nodes_admin(self, u, path, data=None):
        """GET /api/admin/nodes · POST /api/admin/nodes (create) · /api/admin/nodes/<id>/update|token|delete|assign"""
        conn = mdb.connect()
        try:
            if data is None:
                return self.send(200, {"nodes": nodes.list_nodes(conn), "online_secs": nodes.ONLINE_SECS})
            if path == "/api/admin/nodes":
                try:
                    nid, tok = nodes.create(conn, data.get("id"), data.get("name"), data.get("note", ""))
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                conn.commit()
                self.audit(u, "node_create", nid, {"name": data.get("name", "")})
                return self.send(200, {"ok": True, "id": nid, "token": tok})
            m = re.match(r"^/api/admin/nodes/([a-z0-9-]{1,32})/(update|token|delete|assign)$", path)
            if not m:
                raise HttpError(404, "not found")
            nid, act = m.group(1), m.group(2)
            if not nodes.get(conn, nid):
                raise HttpError(404, "节点不存在")
            if act == "update":
                nodes.update(conn, nid, data)
                out = {"ok": True}
            elif act == "token":
                out = {"ok": True, "token": nodes.rotate(conn, nid)}
            elif act == "delete":
                out = {"ok": True, "released": conn.execute("SELECT COUNT(*) FROM servers WHERE node=?", (nid,)).fetchone()[0]}
                nodes.delete(conn, nid)
            else:                                              # assign: objects (ids) or a whole group
                ids = [str(x) for x in (data.get("servers") or [])][:20000]
                gid = data.get("group_id")
                target = "" if data.get("release") else nid
                n = 0
                if ids:
                    for sid in ids:
                        n += conn.execute("UPDATE servers SET node=? WHERE id=? AND conn_type<>'local'", (target, sid)).rowcount
                if gid:
                    sub = grp.descendants(int(gid), grp.children_map(grp.list_groups(conn)))
                    q = "UPDATE servers SET node=? WHERE conn_type<>'local' AND group_id IN (%s)" % ",".join("?" * len(sub))
                    n += conn.execute(q, [target] + list(sub)).rowcount
                out = {"ok": True, "assigned": n}
            conn.commit()
            self.audit(u, "node_" + act, nid, {k: v for k, v in (data or {}).items() if k in ("name", "enabled", "group_id", "release")})
            return self.send(200, out)
        finally:
            conn.close()

    def create_server(self, u, data):
        try:
            s = mdb.clean_server(data)
            if isinstance(data.get("thr"), dict):
                alerts.clean_alert_block(dict(data["thr"], off=list(data["thr"].get("off") or [])), partial=True)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        if s["conn_type"] == "agent":
            is_agent = True
        else:
            is_agent = False
        _, s["group_id"] = self.group_arg(u, data)
        password = str(data.get("password", ""))
        steps = []
        conn = mdb.connect()
        try:
            sc = self.scope(u)
            if not sc.platform_admin and s["conn_type"] == "local":
                raise HttpError(403, "本机采集对象仅平台管理员可以添加或设置")
            if sc.is_admin:
                self._ref_ok(sc, conn, data)
            if mdb.get_server(conn, s["id"]):
                raise HttpError(400, "服务器 ID %s 已存在" % s["id"])
            if s["enabled"]:
                ok, msg = licensing.can_add(conn)
                if not ok:
                    raise HttpError(403, msg)
            s["tenant_id"] = self.tenant_arg(u, conn, data)
            try:
                tenants.check_quota(conn, s["tenant_id"])
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        conn = mdb.connect()
        try:
            try:
                s["node"] = nodes.check_node(conn, s.get("node", ""))
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
        finally:
            conn.close()
        if not s["node"]:
            self.check_probe(s)
        if is_agent:
            steps.append({"step": "创建 Agent 接入对象", "ok": True,
                          "message": "已创建；安装 Agent 后自动上线（不需要 SSH 账号）"})
        elif demo.DEMO:                                                # 1.4.1: nothing is contacted; the simulator fills in data
            steps.append({"step": "演示环境：不连接设备，数据由模拟器生成", "ok": True, "message": ""})
        elif s["conn_type"] in mdb.SSH_TYPES:
            if password:
                ok, msg = mdb.deploy_key(s, password)
                steps.append({"step": "部署监控公钥", "ok": ok, "message": msg})
                if not ok:
                    self.audit(u, "server_create_failed", s["id"], {"host": s["host"], "reason": msg})
                    return self.send(200, {"ok": False, "steps": steps})
            ok, msg = mdb.test_connection(s)
            steps.append({"step": "测试连接（监控密钥）", "ok": ok, "message": msg})
            if not ok and not data.get("save_anyway"):
                return self.send(200, {"ok": False, "steps": steps})
        elif s["conn_type"] in mdb.PROBED_TYPES:
            ok, msg = mdb.test_connection(s)
            steps.append({"step": "SNMP 测试" if s["conn_type"] == "snmp" else "设备测试", "ok": ok, "message": msg})
            if not ok and not data.get("save_anyway"):
                return self.send(200, {"ok": False, "steps": steps})
        else:
            ok, msg = mdb.test_connection(s)
            steps.append({"step": "本机采集测试", "ok": ok, "message": msg})
        now = int(time.time())
        conn = mdb.connect()
        try:
            sort = (conn.execute("SELECT MAX(sort) FROM servers").fetchone()[0] or 0) + 10
            try:
                parent = mdb.check_parent(conn, s["id"], s.get("parent", ""))
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn.execute("""INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp,group_id,tenant_id,parent,node)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (s["id"], s["name"], s["conn_type"], s["host"], s["port"], s["user"], s["jump"],
                          s["enabled"], sort, s["note"], now, now, s["notify"], s["snmp"], s["group_id"], s["tenant_id"], parent, s["node"]))
            if isinstance(data.get("thr"), dict):
                self.save_server_thr(conn, s["id"], data["thr"])
            mdb.request_collect(conn)
        finally:
            conn.close()
        steps.append({"step": "保存并通知采集", "ok": True, "message": "已加入监控，约 10 秒后出现首次数据"})
        agent_info = None
        if is_agent:                                        # 2.24: 生成绑定这台对象的一次性安装命令
            conn = mdb.connect()
            try:
                tok = hostagent.attach(conn, s, data.get("agent_mode"), data.get("pull_port"), u["username"])
            finally:
                conn.close()
            agent_info = {"token": tok["token"], "mode": tok["mode"], "pull_port": tok["pull_port"],
                          "commands": hostagent.commands_for(self.agent_base_url(), tok["token"],
                                                             tok["mode"], tok["pull_port"])}
            steps.append({"step": "生成 Agent 安装命令", "ok": True,
                          "message": "安装命令只显示这一次，请复制到服务器上执行"})
        self.audit(u, "server_create", s["id"], dict({k: s[k] for k in ("name", "conn_type", "host", "port", "user", "jump")},
                                                     **({k: v for k, v in mdb.snmp_of(s).items() if k in ("probe", "template", "ping", "tcp", "snmp_on")}
                                                        if s["snmp"] else {})))
        self.send(200, {"ok": True, "steps": steps, "agent": agent_info})

    # ---- groups and delegated management (v2.13)
    def admin_servers(self, sc):
        conn = mdb.connect()
        try:
            servers = [s for s in mdb.list_servers(conn) if sc.manages(s)]
            status = server_status_map(conn)
            last_cycle = mdb.get_meta(conn, "last_cycle")
        finally:
            conn.close()
        servers = [mdb.public_server(s) for s in servers]
        conn = mdb.connect()
        try:
            acfg, _ = alerts.load_settings(conn)
            agents = {}
            now = int(time.time())
            for r in conn.execute("SELECT server_id, id, os, arch, agent_version, mode, last_seen, revoked, device_type, "
                                  "device_override FROM agents"):
                a = dict(r)
                a["online"] = bool(a["last_seen"] and now - a["last_seen"] <= hostagent.stale_after() and not a["revoked"])
                a["endpoint"] = hostagent.is_endpoint(a.pop("device_type") or "", a.pop("device_override") or "")
                a["asleep"] = bool(a["endpoint"] and not a["online"] and a["last_seen"] and not a["revoked"]
                                   and now - a["last_seen"] <= tuning.endpoint_offline_after())
                a["lite"] = hostagent.is_lite(a.get("agent_version"))
                a["outdated"] = (not a["revoked"]) and hostagent.is_outdated(a.get("agent_version"))
                a["ago"] = (now - a["last_seen"]) if a["last_seen"] else None
                agents[a["server_id"]] = a
            tenant_opts = tenants.options(conn) if sc.platform_admin else []
        finally:
            conn.close()
        for s in servers:
            s["last"] = status.get(s["id"])
            s["thr"] = acfg["overrides"].get(s["id"]) or {}               # 1.6.7: chosen metrics / own thresholds
            if s["conn_type"] == "agent":
                s["agent"] = agents.get(s["id"]) or {}
        return self.send(200, {"servers": servers, "public_key": mdb.public_key(), "last_cycle": int(last_cycle or 0),
                               "tenants": tenant_opts,
                               "thr_defaults": {k: acfg["defaults"][k] for k in alerts.METRIC_KEYS}})

    def discover_admin_get(self, u, path, q):
        """2.25/2.26: 扫描历史、对比、配置、变更与任务进度。"""
        if path == "/api/admin/discover/networks":
            return self.send(200, {"subnets": netdiscover.local_subnets()})
        conn = mdb.connect()
        try:
            netdiscover.ensure_schema(conn)
            if path == "/api/admin/discover/history":
                return self.send(200, {"scans": netdiscover.list_scans(conn, int(q.get("limit") or 20))})
            m = re.match(r"^/api/admin/discover/history/([0-9a-f]{16})(/diff|/export\.csv)?$", path)
            if m:
                sid, tail = m.group(1), m.group(2) or ""
                if tail == "/diff":
                    return self.send(200, netdiscover.scan_diff(conn, sid, str(q.get("against") or "")))
                scan = netdiscover.get_scan(conn, sid)
                if tail == "/export.csv":
                    return self.send(200, netdiscover.scan_csv(scan), "text/csv; charset=utf-8", cache="no-cache",
                                     headers={"Content-Disposition": 'attachment; filename="discovery-%s.csv"' % sid})
                return self.send(200, scan)
            if path == "/api/admin/discover/profiles":
                return self.send(200, {"profiles": netdiscover.list_profiles(conn)})
            if path == "/api/admin/discover/changes":
                return self.send(200, {"changes": netdiscover.list_changes(conn, int(q.get("limit") or 50),
                                                                           q.get("unseen") in ("1", "true")),
                                       "unseen": netdiscover.changes_summary(conn)})
            m = re.match(r"^/api/admin/discover/jobs/([0-9a-f]{12})$", path)
            if m:
                return self.send(200, netdiscover.get_job(m.group(1)))
        finally:
            conn.close()
        raise HttpError(404, "接口不存在")

    def discover_admin_post(self, u, path, data):
        """2.25: 内网扫描与批量接入（先扫描识别，确认后再写入）。"""
        if u.get("role") != "admin":
            raise HttpError(403, "需要管理员权限")
        try:
            if path == "/api/admin/discover/jobs":
                j = netdiscover.start_job(data.get("cidr"), str(data.get("scope") or "standard"),
                                          str(data.get("community") or ""), str(data.get("exclude") or ""),
                                          u["username"])
                return self.send(200, j)
            m = re.match(r"^/api/admin/discover/jobs/([0-9a-f]{12})/cancel$", path)
            if m:
                return self.send(200, netdiscover.cancel_job(m.group(1)))
            if path == "/api/admin/discover/profiles":
                conn = mdb.connect()
                try:
                    netdiscover.ensure_schema(conn)
                    pid = netdiscover.save_profile(conn, data, u["username"])
                finally:
                    conn.close()
                self.audit(u, "discovery_profile", pid, {"name": data.get("name"), "cidr": data.get("cidr"),
                                                         "interval": data.get("interval_hours"),
                                                         "enabled": bool(data.get("enabled", True))})
                return self.send(200, {"ok": True, "id": pid})
            m = re.match(r"^/api/admin/discover/profiles/([0-9a-f]{12})/(delete|run)$", path)
            if m:
                conn = mdb.connect()
                try:
                    netdiscover.ensure_schema(conn)
                    if m.group(2) == "delete":
                        netdiscover.delete_profile(conn, m.group(1))
                        self.audit(u, "discovery_profile_delete", m.group(1), {})
                        return self.send(200, {"ok": True})
                    return self.send(200, netdiscover.run_profile(conn, m.group(1), u["username"]))
                finally:
                    conn.close()
            if path == "/api/admin/discover/changes/seen":
                conn = mdb.connect()
                try:
                    netdiscover.ensure_schema(conn)
                    netdiscover.mark_changes_seen(conn, data.get("ids"))
                finally:
                    conn.close()
                return self.send(200, {"ok": True})
            if path.endswith("/scan"):
                r = netdiscover.scan(data.get("cidr"), str(data.get("scope") or "standard"),
                                     str(data.get("community") or ""))
                conn = mdb.connect()
                try:
                    known = {}
                    for s in conn.execute("SELECT id,name,host,conn_type FROM servers"):
                        known[str(s["host"]).lower()] = {"id": s["id"], "name": s["name"], "conn_type": s["conn_type"]}
                finally:
                    conn.close()
                for h in r["hosts"]:
                    ex = known.get(h["host"].lower())
                    h["exists"] = ex or None
                return self.send(200, r)
            if path.endswith("/apply"):
                _, gid = self.group_arg(u, data)
                r = netdiscover.apply_targets(data.get("targets"), data, gid, self.agent_base_url(),
                                              username=u["username"])
                self.audit(u, "server_discover", "batch", {
                    "mode": data.get("mode") or "auto", "total": r["total"], "added": r["added"],
                    "hosts": [x.get("host") for x in r["results"] if x.get("ok")][:50]})
                return self.send(200, r)
        except netdiscover.ScanError as e:
            raise HttpError(e.code, e.message)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        raise HttpError(404, "接口不存在")

    def snmp_autoconf(self, u, data):
        """1.6.7: preview, then apply, a read-only SNMP community on a network device with the administrator's SSH
        account (typed once, never stored)."""
        if u.get("role") != "admin":
            raise HttpError(403, "需要管理员权限")
        try:
            c = netcli.clean(data)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        probe = None
        if c["probe"]:
            conn = mdb.connect()
            try:
                probe = mdb.get_server(conn, c["probe"])
            finally:
                conn.close()
            if not probe or probe["conn_type"] not in ("ssh", "local") or not probe["enabled"]:
                raise HttpError(400, "探针须为已启用的 Linux 服务器")
        if not data.get("apply"):
            return self.send(200, {"ok": True, "commands": netcli.preview(c), "note": netcli.notes(c["vendor"])})
        ok, msg, out = netcli.apply(c, str(data.get("password") or ""), probe)
        self.audit(u, "snmp_autoconf", c["host"], {"vendor": c["vendor"], "ssh_port": c["ssh_port"], "user": c["user"],
                                                   "sources": c["sources"], "probe": c["probe"], "ok": ok, "message": msg})
        return self.send(200, {"ok": ok, "message": msg, "output": out})

    def scan_sqlite_files(self, s):
        """2.27: run the read-only SQLite file scan on an SSH / local host; returns [{path,size,tables,...}]."""
        script = appdiscover.SQLITE_SCAN_PY.encode("utf-8")
        if s["conn_type"] == "local":
            rc, out, err = mdb.run([sys.executable, "-"], timeout=45, input=script)
        else:
            rc, out, err = mdb.run(mdb.ssh_cmd(s, "python3 -"), timeout=45, input=script)
        if rc != 0:
            raise HttpError(400, "扫描 SQLite 文件失败：" + (err or out or "").strip()[:200])
        lines = [x for x in (out or "").strip().splitlines() if x.strip()]
        if not lines:
            return []
        try:
            data = json.loads(lines[-1])
        except ValueError:
            raise HttpError(500, "扫描结果无法解析")
        return data if isinstance(data, list) else []

    def server_db_locks(self, u, sc, sid):
        """2.51: 数据库锁链与长事务（只读查询，语句字面量已脱敏），15 秒内重复打开用缓存。"""
        import dblocks
        conn = mdb.connect()
        try:
            s = mdb.get_server(conn, sid)
            if not s or not sc.manages(s):
                raise HttpError(404, "服务器不存在")
        finally:
            conn.close()
        res = dblocks.lock_chain(s)
        self.audit(u, "db_locks_view", sid, "阻塞 %d 条、长事务 %d 条" % (len(res.get("waits") or []), len(res.get("trx") or [])))
        return self.send(200, res)

    def server_discover(self, sc, sid):
        """1.6.7: databases / web servers / services / containers found on a host, to monitor them separately."""
        conn = mdb.connect()
        try:
            s = mdb.get_server(conn, sid)
            if not s or not sc.manages(s):
                raise HttpError(404, "服务器不存在")
            r = conn.execute("SELECT ts, ok, data FROM snapshots WHERE server_id=? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
            servers = mdb.list_servers(conn)
            sites_ = [dict(x) for x in conn.execute("SELECT url FROM sites")]
        finally:
            conn.close()
        if not r or not r["ok"]:
            return self.send(200, {"ready": False, "items": []})
        try:
            data = json.loads(r["data"] or "{}")
        except ValueError:
            data = {}
        return self.send(200, {"ready": True, "ts": r["ts"], "items": appdiscover.suggest(s, data, servers, sites_)})

    @staticmethod
    def save_server_thr(conn, sid, t):
        """1.6.7: metrics switched off + own thresholds of one server, from the add / edit form (per-server overrides)."""
        if not isinstance(t, dict):
            return None
        o = alerts.clean_alert_block(dict(t, off=list(t.get("off") or [])), partial=True)
        a = json.loads(mdb.get_meta(conn, "alert_settings") or "{}")
        ov = a.get("overrides") or {}
        keep = {k: v for k, v in (ov.get(sid) or {}).items() if k == "offline_after"}
        keep.update(o)
        if keep:
            ov[sid] = keep
        else:
            ov.pop(sid, None)
        a["overrides"] = ov
        mdb.set_meta(conn, "alert_settings", json.dumps(a))
        return keep

    def manager_get(self, u, sc, path, q):
        """GET routes open to group administrators (non-admin accounts with 'manage' on some group)."""
        if not sc.is_manager:
            raise HttpError(403, "需要管理员权限")
        if path == "/api/admin/servers":
            return self.admin_servers(sc)
        m = re.match(r"^/api/admin/servers/([a-z0-9-]+)/discover$", path)
        if m:
            return self.server_discover(sc, m.group(1))
        if path == "/api/admin/templates":
            conn = mdb.connect()
            try:
                return self.send(200, {"templates": [dict(t, users=[]) for t in mdb.list_templates(conn)]})
            finally:
                conn.close()
        if path == "/api/admin/users":                 # candidates for read-only membership
            conn = mdb.connect()
            try:
                rows = [{"username": r["username"], "role": r["role"], "enabled": r["enabled"]}
                        for r in conn.execute("SELECT username, role, enabled FROM users WHERE role='viewer' AND tenant_id=? ORDER BY username",
                                              (sc.tenant_id,))]
            finally:
                conn.close()
            return self.send(200, {"users": rows, "me": u["username"]})
        raise HttpError(403, "需要管理员权限")

    def _ref_ok(self, sc, conn, data, current=None):
        """Jump host / probe referenced by a manager's server form must be a server they manage."""
        jump = str(data.get("jump", (current or {}).get("jump", "")) or "").strip()
        if jump:
            m = mdb.RE_JUMP.match(jump)
            hosts = [x for x in mdb.list_servers(conn) if m and x["host"] == m.group(2)]
            if not any(sc.manages(x) for x in hosts):
                raise HttpError(403, "跳板机必须是你管理的分组中的服务器")
        sn = data.get("snmp") if isinstance(data.get("snmp"), dict) else (mdb.snmp_of(current) if current else {})
        probe = (sn or {}).get("probe") or ""
        if probe:
            p = mdb.get_server(conn, probe)
            if not p or not sc.manages(p):
                raise HttpError(403, "探针必须是你管理的分组中的服务器")

    def manager_post(self, u, path, data):
        """Group administrators: only objects inside the groups they manage; everything else needs a global admin."""
        sc = self.scope(u)
        if not sc.is_manager:
            raise HttpError(403, "需要管理员权限")
        conn = mdb.connect()
        try:
            if path == "/api/admin/collect-now":
                pass
            elif path == "/api/admin/servers":
                if str(data.get("conn_type", "ssh")) == "local":
                    raise HttpError(403, "“本机”类型只有管理员可以添加")
                self._ref_ok(sc, conn, data)
            elif re.match(r"^/api/admin/servers/([a-z0-9-]+)/(update|delete|test|deploy|trust-hostkey|watch)$", path):
                sid = path.split("/")[4]
                cur = mdb.get_server(conn, sid)
                if not cur or not sc.manages(cur):
                    raise HttpError(404 if not cur or not sc.sees(cur) else 403,
                                    "服务器不存在" if not cur or not sc.sees(cur) else "只能管理你负责的分组中的服务器")
                if path.endswith("/update"):
                    if str(data.get("conn_type", cur["conn_type"])) == "local" and cur["conn_type"] != "local":
                        raise HttpError(403, "“本机”类型只有管理员可以设置")
                    self._ref_ok(sc, conn, data, cur)
            elif path == "/api/admin/maintenance":
                t = str(data.get("target", ""))
                if t == "*":
                    raise HttpError(403, "全局维护窗口只有管理员可以设置")
                self._target_managed(sc, conn, t)
            elif re.match(r"^/api/admin/maintenance/(\d+)/end$", path):
                row = conn.execute("SELECT target FROM maintenance WHERE id=?", (int(path.split("/")[4]),)).fetchone()
                if not row:
                    raise HttpError(404, "维护窗口不存在")
                self._target_managed(sc, conn, row["target"])
            elif path == "/api/admin/sites":
                pass                                       # group_arg in site_save requires a managed group
            elif re.match(r"^/api/admin/sites/(\d+)/(update|delete|check)$", path):
                row = conn.execute("SELECT id, group_id, tenant_id FROM sites WHERE id=?", (int(path.split("/")[4]),)).fetchone()
                if not row or not sc.manages(dict(row)):
                    raise HttpError(403, "只能管理你负责的分组中的网站")
            else:
                raise HttpError(403, "需要管理员权限")
        finally:
            conn.close()
        return self.admin_post(u, path, data)

    def group_assign(self, u, sc, conn, g0, path_, data):
        """Set which servers / devices and websites are directly in this group. Objects taken out go to the parent
        group (or to "ungrouped" when there is none); group administrators can only move what they manage."""
        gid = g0["id"]
        if not sc.manages_group(gid):
            raise HttpError(403, "只有这个分组的管理员可以调整其中的设备")
        want_srv = {str(x) for x in (data.get("servers") or []) if isinstance(x, (str, int))}
        want_site = set()
        for x in data.get("sites") or []:
            try:
                want_site.add(int(x))
            except (TypeError, ValueError):
                raise HttpError(400, "网站无效")
        servers = {s["id"]: s for s in mdb.list_servers(conn)}
        sites = {r["id"]: dict(r) for r in conn.execute("SELECT id, name, group_id, tenant_id FROM sites")}
        unknown = [x for x in want_srv if x not in servers] + [str(x) for x in want_site if x not in sites]
        if unknown:
            raise HttpError(400, "对象不存在：%s" % "、".join(unknown))
        parent = g0["parent_id"]
        if not sc.is_admin and (parent is None or not sc.manages_group(parent)):
            out_target_ok = False
        else:
            out_target_ok = True
        moves = []                                      # (kind, id, name, from, to)
        for sid, s in servers.items():
            cur = s.get("group_id")
            if sid in want_srv and cur != gid:
                if not sc.manages(s):
                    raise HttpError(403, "不能移动你不负责的服务器：%s" % s["name"])
                moves.append(("server", sid, s["name"], cur, gid))
            elif sid not in want_srv and cur == gid:
                if not sc.manages(s):
                    raise HttpError(403, "不能移动你不负责的服务器：%s" % s["name"])
                if not out_target_ok:
                    raise HttpError(403, "移出后会超出你的管理范围：%s（请移到你管理的其他分组）" % s["name"])
                moves.append(("server", sid, s["name"], cur, parent))
        for tid, t in sites.items():
            cur = t.get("group_id")
            if tid in want_site and cur != gid:
                if not sc.manages(t):
                    raise HttpError(403, "不能移动你不负责的网站：%s" % t["name"])
                moves.append(("site", tid, t["name"], cur, gid))
            elif tid not in want_site and cur == gid:
                if not sc.manages(t):
                    raise HttpError(403, "不能移动你不负责的网站：%s" % t["name"])
                if not out_target_ok:
                    raise HttpError(403, "移出后会超出你的管理范围：%s（请移到你管理的其他分组）" % t["name"])
                moves.append(("site", tid, t["name"], cur, parent))
        now = int(time.time())
        for kind, oid, _, _, to in moves:
            conn.execute("UPDATE %s SET group_id=?, updated_at=? WHERE id=?" % ("servers" if kind == "server" else "sites"),
                         (to, now, oid))
        conn.commit()
        if moves:
            p = grp.paths(grp.list_groups(conn))
            name = lambda g: p.get(g, "未分组") if g else "未分组"          # noqa: E731
            self.audit(u, "group_assign", str(gid), "%s：%s" % (path_, "；".join(
                "%s %s → %s" % (n, name(f), name(t)) for _, _, n, f, t in moves[:30])))
        return self.send(200, {"ok": True, "moved": len(moves)})

    def _target_managed(self, sc, conn, target):
        if str(target).startswith("site:"):
            try:
                row = conn.execute("SELECT id, group_id, tenant_id FROM sites WHERE id=?", (int(target[5:]),)).fetchone()
            except ValueError:
                row = None
        else:
            row = conn.execute("SELECT id, group_id, tenant_id FROM servers WHERE id=?", (target,)).fetchone()
        if not row or not sc.manages(dict(row)):
            raise HttpError(403, "只能为你负责的分组中的对象设置维护")

    def groups_post(self, u, path, data):
        sc = self.scope(u)
        conn = mdb.connect()
        try:
            if path == "/api/admin/groups":
                try:
                    g = grp.clean_group(conn, data)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if not sc.is_admin and (g["parent_id"] is None or not sc.manages_group(g["parent_id"])):
                    raise HttpError(403, "只能在你管理的分组下建立子分组")
                now = int(time.time())
                cur = conn.execute("INSERT INTO groups(name, parent_id, note, created_at, updated_at) VALUES(?,?,?,?,?)",
                                   (g["name"], g["parent_id"], g["note"], now, now))
                conn.commit()
                gid = cur.lastrowid
                path_ = grp.paths(grp.list_groups(conn)).get(gid, g["name"])
                self.audit(u, "group_create", str(gid), path_)
                return self.send(200, {"ok": True, "id": gid})
            m = re.match(r"^/api/admin/groups/(\d+)/(update|delete|members|assign)$", path)
            if not m:
                raise HttpError(404, "接口不存在")
            gid, action = int(m.group(1)), m.group(2)
            row = conn.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
            if not row or not sc.sees_group(gid):
                raise HttpError(404, "分组不存在")
            g0 = dict(row)
            before = grp.paths(grp.list_groups(conn)).get(gid, "")
            can_edit = sc.is_admin or (g0["parent_id"] is not None and sc.manages_group(g0["parent_id"]))
            if action == "update":
                if not can_edit:
                    raise HttpError(403, "只有上级分组的管理员可以修改这个分组")
                try:
                    g = grp.clean_group(conn, data, g0)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if not sc.is_admin and (g["parent_id"] is None or not sc.manages_group(g["parent_id"])):
                    raise HttpError(403, "只能移到你管理的分组下")
                conn.execute("UPDATE groups SET name=?, parent_id=?, note=?, updated_at=? WHERE id=?",
                             (g["name"], g["parent_id"], g["note"], int(time.time()), gid))
                conn.commit()
                after = grp.paths(grp.list_groups(conn)).get(gid, "")
                self.audit(u, "group_update", str(gid), before if before == after else "%s → %s" % (before, after))
                return self.send(200, {"ok": True})
            if action == "delete":
                if not can_edit:
                    raise HttpError(403, "只有上级分组的管理员可以删除这个分组")
                ns, nt, ng = grp.group_usage(conn, gid)
                if ns or nt or ng:
                    raise HttpError(400, "分组里还有 %d 台服务器 / 设备、%d 个网站、%d 个子分组，请先移走" % (ns, nt, ng))
                conn.execute("DELETE FROM group_members WHERE group_id=?", (gid,))
                conn.execute("DELETE FROM groups WHERE id=?", (gid,))
                conn.commit()
                self.audit(u, "group_delete", str(gid), before)
                return self.send(200, {"ok": True})
            if action == "assign":
                return self.group_assign(u, sc, conn, g0, before, data)
            # members
            if not sc.manages_group(gid):
                raise HttpError(403, "只有这个分组的管理员可以设置成员")
            username = str(data.get("username", ""))
            level = str(data.get("level", "view"))
            member_user = conn.execute("SELECT tenant_id FROM users WHERE username=?", (username,)).fetchone()
            if member_user and not sc.platform_admin and int(member_user["tenant_id"] or 0) != sc.tenant_id:
                raise HttpError(404, "账号不存在或不属于本租户")
            cur = conn.execute("SELECT level FROM group_members WHERE group_id=? AND username=?", (gid, username)).fetchone()
            if not sc.is_admin:
                if username == u["username"]:
                    raise HttpError(400, "不能修改自己的权限")
                if level == "manage" or (cur and cur["level"] == "manage"):
                    raise HttpError(403, "分组管理员只能由全局管理员指定")
            if data.get("remove"):
                conn.execute("DELETE FROM group_members WHERE group_id=? AND username=?", (gid, username))
                conn.commit()
                self.audit(u, "group_member_remove", str(gid), "%s：%s" % (before, username))
                return self.send(200, {"ok": True})
            try:
                grp.set_member(conn, gid, username, level, u["username"])
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            if data.get("restrict") and sc.is_admin:     # admin: limit this account to its groups from now on
                conn.execute("UPDATE users SET all_groups=0 WHERE username=?", (username,))
            conn.commit()
            self.audit(u, "group_member_set", str(gid), "%s：%s（%s）" % (before, username, "管理" if level == "manage" else "只读"))
            return self.send(200, {"ok": True})
        finally:
            conn.close()

    # ---- monitoring templates (v2.12)
    def templates_post(self, u, path, data):
        if path == "/api/admin/templates":
            try:
                t = mdb.clean_template(data)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            now = int(time.time())
            conn = mdb.connect()
            try:
                if mdb.get_template(conn, t["id"]):
                    raise HttpError(400, "模板 ID %s 已存在" % t["id"])
                conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                             "VALUES(?,?,?,?,0,?,?,?)", (t["id"], t["name"], t["descr"], json.dumps(t["items"], ensure_ascii=False),
                                                       u["username"], now, now))
                conn.commit()
            finally:
                conn.close()
            self.audit(u, "template_create", t["id"], "%s，%d 个监控项" % (t["name"], len(t["items"])))
            return self.send(200, {"ok": True, "id": t["id"]})
        m = re.match(r"^/api/admin/templates/([a-z0-9-]{2,32})/(update|delete|test)$", path)
        if not m:
            raise HttpError(404, "接口不存在")
        tid, action = m.group(1), m.group(2)
        conn = mdb.connect()
        try:
            old = mdb.get_template(conn, tid)
            if not old and action != "test":
                raise HttpError(404, "模板不存在")
            users = mdb.template_users(conn, tid) if old else []
            if action == "delete":
                if users:
                    raise HttpError(400, "模板正被设备使用（%s），请先给这些设备换模板" % "、".join(users))
                conn.execute("DELETE FROM templates WHERE id=?", (tid,))
                conn.commit()
                self.audit(u, "template_delete", tid, old["name"])
                return self.send(200, {"ok": True})
            if action == "update":
                try:
                    t = mdb.clean_template(data, existing_id=tid)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                conn.execute("UPDATE templates SET name=?, descr=?, items=?, updated_at=? WHERE id=?",
                             (t["name"], t["descr"], json.dumps(t["items"], ensure_ascii=False), int(time.time()), tid))
                if users:
                    mdb.request_collect(conn)
                conn.commit()
                ok_keys, new_keys = {i["key"] for i in old["items"]}, {i["key"] for i in t["items"]}
                self.audit(u, "template_update", tid, "%s；监控项 %d → %d%s%s" % (
                    t["name"], len(old["items"]), len(t["items"]),
                    "；新增 " + "、".join(sorted(new_keys - ok_keys)) if new_keys - ok_keys else "",
                    "；删除 " + "、".join(sorted(ok_keys - new_keys)) if ok_keys - new_keys else ""))
                return self.send(200, {"ok": True})
            server = mdb.get_server(conn, str(data.get("server_id") or ""))
        finally:
            conn.close()
        # test: poll one device with the (possibly unsaved) template, nothing is stored
        if not server or server["conn_type"] != "device":
            raise HttpError(400, "请选择一台通用设备")
        try:
            t = mdb.clean_template(data.get("template") or old or {}, existing_id=tid)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        ok, d, err = snmp_probe.collect_device(server, t)
        if not ok:
            return self.send(200, {"ok": False, "error": err})
        snmp_probe.grade(d)
        return self.send(200, {"ok": True, "items": d.get("items") or [], "snmp_error": d.get("snmp_error", "")})

    def check_probe(self, s):
        """An SNMP device's probe must be an enabled Linux server (ssh / local) that is not the device itself."""
        if s["conn_type"] not in mdb.PROBED_TYPES:
            return
        tid = mdb.snmp_of(s).get("template")
        if tid:
            conn = mdb.connect()
            try:
                if not mdb.get_template(conn, tid):
                    raise HttpError(400, "监控模板 %s 不存在" % tid)
            finally:
                conn.close()
        pid = mdb.snmp_of(s).get("probe")
        if not pid:
            return
        conn = mdb.connect()
        try:
            p = mdb.get_server(conn, pid)
        finally:
            conn.close()
        if not p or not p["enabled"] or p["conn_type"] not in ("ssh", "local") or pid == s["id"]:
            raise HttpError(400, "探针须为已启用的 Linux 服务器（SSH 或本机）")

    def reorder_servers(self, u, data):
        ids = data.get("ids") or []
        if not isinstance(ids, list):
            raise HttpError(400, "参数错误")
        conn = mdb.connect()
        try:
            sc = self.scope(u)
            for i, sid in enumerate(ids):
                server = mdb.get_server(conn, str(sid))
                if not server or not sc.manages(server):
                    raise HttpError(404, "服务器不存在或无权管理：%s" % sid)
                conn.execute("UPDATE servers SET sort=?, updated_at=? WHERE id=?", ((i + 1) * 10, int(time.time()), str(sid)))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "server_reorder", "", {"ids": ids})
        self.send(200, {"ok": True})

    def server_action(self, u, sid, action, data):
        conn = mdb.connect()
        try:
            s = mdb.get_server(conn, sid)
            sc = self.scope(u)
            if not s or not sc.sees(s):
                raise HttpError(404, "服务器不存在")
            if not sc.manages(s):
                raise HttpError(403, "只能管理本租户或本分组中的服务器")
            if action == "update":
                try:
                    new = mdb.clean_server(dict(s, _old_snmp=s.get("snmp"), **{k: v for k, v in data.items()
                                                                                 if k != "_old_snmp"}), existing_id=sid)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if s["conn_type"] == "agent" and new["conn_type"] != "agent":
                    raise HttpError(400, "Agent 接入的服务器不能改成其他采集方式；如需改用 SSH，请先删除这台监控对象再添加")
                if not sc.platform_admin and new["conn_type"] == "local" and s["conn_type"] != "local":
                    raise HttpError(403, "本机采集对象仅平台管理员可以添加或设置")
                if sc.is_admin:
                    self._ref_ok(sc, conn, data, s)
                self.check_probe(new)
                gset, new["group_id"] = self.group_arg(u, data, s.get("group_id"))
                if new["enabled"] and not s["enabled"]:
                    ok, msg = licensing.can_add(conn)
                    if not ok:
                        raise HttpError(403, msg)
                new["tenant_id"] = self.tenant_arg(u, conn, data, s)
                try:
                    tenants.check_quota(conn, new["tenant_id"], current=s,
                                        changing=new["tenant_id"] != int(s.get("tenant_id") or 0))
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if not new["enabled"] and s["enabled"]:
                    users = mdb.jump_users_of(conn, s) + mdb.probe_users_of(conn, s)
                    if users:
                        raise HttpError(400, "%s 正被用作跳板机或探针（%s），不能停用" % (sid, "、".join(users)))
                try:
                    parent = mdb.check_parent(conn, sid, new.get("parent", ""))
                    new["node"] = nodes.check_node(conn, new.get("node", ""))
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if isinstance(data.get("thr"), dict):
                    try:
                        thr_new = self.save_server_thr(conn, sid, data["thr"])
                    except mdb.ValidationError as e:
                        raise HttpError(400, str(e))
                else:
                    thr_new = None
                conn.execute("""UPDATE servers SET name=?,conn_type=?,host=?,port=?,user=?,jump=?,enabled=?,note=?,notify=?,snmp=?,group_id=?,tenant_id=?,parent=?,node=?,updated_at=?
                                WHERE id=?""", (new["name"], new["conn_type"], new["host"], new["port"], new["user"],
                                                new["jump"], new["enabled"], new["note"], new["notify"], new["snmp"],
                                                new["group_id"], new["tenant_id"], parent, new["node"], int(time.time()), sid))
                if new["enabled"] and not s["enabled"]:
                    mdb.request_collect(conn)
                conn.commit()
                changed = {k: [s.get(k), new[k]] for k in ("name", "conn_type", "host", "port", "user", "jump", "enabled", "note", "notify", "group_id", "tenant_id", "parent", "node")
                           if s.get(k) != new[k]}
                if (s.get("snmp") or "") != new["snmp"]:
                    o, n = mdb.snmp_of(s), mdb.snmp_of(new)
                    changed["snmp"] = {k: [o.get(k, ""), n.get(k, "")] for k in ("version", "probe", "vendor", "template", "snmp_on", "ping", "tcp", "v3_user")
                                       if o.get(k, "") != n.get(k, "")}
                    if o.get("community") != n.get("community"):
                        changed["snmp"]["community"] = "已修改"
                    for k in ("auth_key", "priv_key"):                    # 2.37.0: 只记录"变了"，不记录值
                        if o.get(k) != n.get(k):
                            changed["snmp"][k] = "已修改"
                    for k in ("items_on", "thr"):
                        if o.get(k) != n.get(k):
                            changed["snmp"][k] = [o.get(k) or [], n.get(k) or []]
                    od, nd = o.get("db") or {}, n.get("db") or {}
                    if {k: v for k, v in od.items() if k != "password"} != {k: v for k, v in nd.items() if k != "password"}:
                        changed["snmp"]["db"] = [{k: v for k, v in od.items() if k != "password"}, {k: v for k, v in nd.items() if k != "password"}]
                    if od.get("password") != nd.get("password"):
                        changed["snmp"]["db_password"] = "已修改"
                if thr_new is not None:
                    changed["thr"] = thr_new
                self.audit(u, "server_update", sid, changed)
                return self.send(200, {"ok": True})
            if action == "delete":
                users = mdb.jump_users_of(conn, s) + mdb.probe_users_of(conn, s)
                if users:
                    raise HttpError(400, "%s 正被用作跳板机或探针（%s），请先修改这些服务器" % (sid, "、".join(users)))
        finally:
            conn.close()

        if action == "test":
            ok, msg = mdb.test_connection(s)
            self.audit(u, "server_test", sid, {"ok": ok})
            return self.send(200, {"ok": ok, "message": msg})
        if action == "deploy":
            if s["conn_type"] not in mdb.SSH_TYPES:
                raise HttpError(400, "本机采集无需部署公钥" if s["conn_type"] == "local" else "网络设备不需要部署公钥")
            password = str(data.get("password", ""))
            if not password:
                raise HttpError(400, "请输入目标服务器密码")
            ok, msg = mdb.deploy_key(s, password)
            steps = [{"step": "部署监控公钥", "ok": ok, "message": msg}]
            if ok:
                ok2, msg2 = mdb.test_connection(s)
                steps.append({"step": "测试连接（监控密钥）", "ok": ok2, "message": msg2})
                ok = ok2
            self.audit(u, "server_deploy_key", sid, {"ok": ok})
            return self.send(200, {"ok": ok, "steps": steps})
        if action == "trust-hostkey":
            if s["conn_type"] not in mdb.SSH_TYPES:
                raise HttpError(400, "本机采集不涉及主机指纹" if s["conn_type"] == "local" else "SNMP 不涉及主机指纹")
            ok, msg = mdb.trust_host_key(s)
            self.audit(u, "server_trust_hostkey", sid, {"ok": ok, "message": msg})
            return self.send(200, {"ok": ok, "message": msg})
        if action == "sqlite-scan":                     # 2.27: file databases have no port, scan the host instead
            if s["conn_type"] not in ("ssh", "local"):
                raise HttpError(400, "当前采集方式无法读取服务器文件，请用 Linux（SSH）或本机对象扫描")
            files = self.scan_sqlite_files(s)
            conn = mdb.connect()
            try:
                servers = mdb.list_servers(conn)
            finally:
                conn.close()
            items = appdiscover.sqlite_items(s, files, servers)
            self.audit(u, "server_sqlite_scan", sid, {"found": len(files), "suggested": len(items)})
            return self.send(200, {"ok": True, "files": files, "items": items})
        if action == "delete":
            steps = []
            if data.get("remove_key") and s["conn_type"] in mdb.SSH_TYPES:
                ok, msg = mdb.remove_key(s)
                steps.append({"step": "移除目标服务器上的监控公钥", "ok": ok, "message": msg})
            conn = mdb.connect()
            try:
                conn.execute("DELETE FROM servers WHERE id=?", (sid,))
                conn.execute("DELETE FROM alert_state WHERE server_id=?", (sid,))
                # 1.7/2.47.2: 监控对象删了，关联的 Agent 记录和绑定接入令牌一并清掉
                conn.execute("DELETE FROM agents WHERE server_id=?", (sid,))
                conn.execute("DELETE FROM agent_tokens WHERE server_id=?", (sid,))
                n = 0
                if data.get("purge_history"):
                    n = conn.execute("DELETE FROM snapshots WHERE server_id=?", (sid,)).rowcount
                conn.commit()
            finally:
                conn.close()
            steps.append({"step": "删除服务器", "ok": True,
                          "message": "已删除" + ("，并清除 %d 条历史数据" % n if data.get("purge_history") else "，历史数据保留至自然过期")})
            self.audit(u, "server_delete", sid, {"remove_key": bool(data.get("remove_key")),
                                                 "purge_history": bool(data.get("purge_history"))})
            return self.send(200, {"ok": True, "steps": steps})

    def server_agent(self, u, sid, data):
        """2.24: 从一个已有的监控对象接入 Agent —— 生成绑定该对象的一次性命令，必要时用现有 SSH 直接推送安装。
        安装成功前这台对象仍按原方式采集，不会因为推送失败而中断监控。"""
        conn = mdb.connect()
        try:
            s = mdb.get_server(conn, sid)
            sc = self.scope(u)
            if not s or not sc.sees(s):
                raise HttpError(404, "服务器不存在")
            if not sc.manages(s):
                raise HttpError(403, "只能管理本租户或本分组中的服务器")
            if s["conn_type"] in ("snmp", "device"):
                raise HttpError(400, "网络设备、数据库等对象不能用 Agent 接入；请选择 Linux / Windows 服务器")
            mode = "pull" if data.get("mode") == "pull" else "push"
            port = data.get("pull_port") or 9100
            tok = hostagent.attach(conn, s, mode, port, u["username"])
        finally:
            conn.close()
        cmds = hostagent.commands_for(self.agent_base_url(), tok["token"], mode, port)
        steps = [{"step": "生成一次性接入令牌", "ok": True,
                  "message": "令牌只显示这一次，安装完成后自动作废"}]
        if data.get("install"):
            if s["conn_type"] != "ssh":
                steps.append({"step": "自动推送安装", "ok": False,
                              "message": "这台对象不是 Linux（SSH）类型，无法自动推送，请按下面的命令手动安装"})
            else:
                ok, msg, out = hostagent.push_install(s, self.agent_base_url(), tok["token"], mode, port)
                steps.append({"step": "自动推送并安装 Agent", "ok": ok, "message": msg, "output": out})
        ok = all(x.get("ok") for x in steps)
        self.audit(u, "server_agent_attach", sid, {"mode": mode, "pull_port": port, "install": bool(data.get("install")), "ok": ok})
        return self.send(200, {"ok": ok, "server_id": sid, "mode": mode, "pull_port": port,
                               "token": tok["token"], "commands": cmds, "steps": steps})

    # ---- 2.24 customization package
    def custom_admin_post(self, u, path, data):
        try:
            if path == "/api/admin/custom/export":
                ids = data.get("ids") if isinstance(data.get("ids"), list) else None
                conn = mdb.connect()
                try:
                    pkg = customize.export_package(conn, ids, bool(data.get("screen", True)),
                                                   bool(data.get("twin", True)), str(data.get("title") or "")[:60],
                                                   str(data.get("theme") or "auto"), data.get("refresh") or 30,
                                                   data.get("request") if isinstance(data.get("request"), dict) else {},
                                                   u["username"],
                                                   screen_ids=data.get("screen_ids") if isinstance(data.get("screen_ids"), list) else None,
                                                   twin_ids=data.get("twin_ids") if isinstance(data.get("twin_ids"), list) else None)
                finally:
                    conn.close()
                self.audit(u, "custom_export", "", {"servers": len(pkg["servers"]), "screens": len(pkg["screens"]),
                                                    "twins": len(pkg["twins"])})
                return self.send(200, {"ok": True, "package": pkg,
                                       "filename": "opspulse-custom-%s.json" % time.strftime("%Y%m%d-%H%M")})
            if path == "/api/admin/custom/preview":
                conn = mdb.connect()
                try:
                    out = customize.preview(data.get("package"), conn)
                finally:
                    conn.close()
                return self.send(200, out)
            if path == "/api/admin/custom/apply":
                conn = mdb.connect()
                try:
                    out = customize.apply(conn, data.get("package"), u["username"])
                finally:
                    conn.close()
                self.audit(u, "custom_apply", "", {"screens": [x["id"] for x in out["screens"]],
                                                   "twins": [x["id"] for x in out["twins"]]})
                return self.send(200, out)
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))
        raise HttpError(404, "not found")

    # ---- alert & notification settings
    def save_settings(self, u, data):
        conn = mdb.connect()
        try:
            cfg, ncfg = alerts.load_settings(conn)
            changes = {}
            try:
                if "alerts" in data:
                    a = data["alerts"] or {}
                    defaults = alerts.clean_alert_block(a.get("defaults") or {}, cur=cfg["defaults"])
                    overrides = {}
                    known = {s["id"] for s in mdb.list_servers(conn)}
                    for sid, o in (a.get("overrides") or {}).items():
                        if sid in known and isinstance(o, dict):
                            o = alerts.clean_alert_block(o, partial=True)
                            if o:
                                overrides[sid] = o
                    mdb.set_meta(conn, "alert_settings", json.dumps({"defaults": defaults, "overrides": overrides}))
                    changes["alerts"] = {"defaults": defaults, "overrides": overrides}
                if "notify" in data:
                    new = alerts.clean_notify(ncfg, data["notify"] or {})
                    mdb.set_meta(conn, "notify_settings", json.dumps(new))
                    changes["notify"] = alerts.public_notify(new)
                if "security" in data:
                    sec_in = data["security"] or {}
                    pol = str(sec_in.get("mfa", mfa.load_policy(conn)["mfa"]))
                    if pol not in mfa.POLICIES:
                        raise mdb.ValidationError("二次验证策略无效")
                    me = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
                    cur_pol = mfa.load_policy(conn)["mfa"]          # 1.6.3: only when the policy changes (other fields stay editable)
                    if pol != cur_pol and mfa.required_for(pol, "admin") and not mfa.factors(conn, me)["enrolled"]:
                        raise mdb.ValidationError("请先在“个人设置”中为自己开启二次验证，再要求管理员使用")
                    cur_sec = mfa.load_policy(conn)
                    new_sec = {"mfa": pol, "new_device_notify": bool(sec_in.get("new_device_notify",
                                                                                cur_sec.get("new_device_notify", True)))}
                    if new_sec != cur_sec:
                        mdb.set_meta(conn, "security", json.dumps(new_sec))
                        changes["security"] = new_sec
                if "report" in data:
                    r = reports.clean_settings(data["report"] or {})
                    mdb.set_meta(conn, "report", json.dumps(r))
                    changes["report"] = r
                if "ai" in data:
                    admins = [r2[0] for r2 in conn.execute("SELECT username FROM users WHERE role='admin' AND enabled=1")]
                    new_ai = ai.clean_settings(data["ai"], ai.load_settings(conn), admins)
                    mdb.set_meta(conn, "ai", json.dumps(new_ai))
                    changes["ai"] = ai.public_settings(new_ai)
                if "terminal" in data:
                    t = terminal.clean_settings(data["terminal"], terminal.load_settings(conn))
                    mdb.set_meta(conn, "terminal", json.dumps(t))
                    changes["terminal"] = t
                if "server_notify" in data:
                    for sid, on in (data["server_notify"] or {}).items():
                        conn.execute("UPDATE servers SET notify=? WHERE id=?", (1 if on else 0, str(sid)))
                    changes["server_notify"] = data["server_notify"]
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "settings_update", "", changes)          # secrets are masked by public_notify
        self.send(200, {"ok": True})

    # ---- v2.16 AI agent access: Bearer token (no cookies, no CSRF header), see agentapi.py
    def agent_ctx(self):
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc != (self.headers.get("Host") or ""):
            raise HttpError(403, "不允许从网页跨站调用")          # DNS-rebinding / browser misuse
        ip = self.client_ip()
        wait = THROTTLE.blocked("agent:" + ip)
        if wait:
            raise HttpError(429, "认证失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        try:
            return agentapi.authenticate(self.headers.get("Authorization"), ip)
        except agentapi.AuthError as e:
            if e.code == 401:
                THROTTLE.fail("agent:" + ip)
                self.send(401, {"error": e.msg}, headers={"WWW-Authenticate": 'Bearer realm="opspulse"'})
                raise AgentReplied()
            raise HttpError(e.code, e.msg)

    def agent_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > AGENT_MAX_BODY:
            raise HttpError(413, "请求过大")
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def mcp_post(self):
        try:
            ctx = self.agent_ctx()
        except AgentReplied:
            return
        data = self.agent_json()
        if data is None:
            return self.send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        if isinstance(data, list):
            out = [r for r in (agentapi.handle_mcp(ctx, m) for m in data[:20]) if r is not None]
        else:
            out = agentapi.handle_mcp(ctx, data)
        if not out:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            return
        return self.send(200, out)

    def agent_call(self):
        try:
            ctx = self.agent_ctx()
        except AgentReplied:
            return
        data = self.agent_json()
        if not isinstance(data, dict):
            raise HttpError(400, "请求格式：{\"tool\": \"...\", \"arguments\": {...}}")
        good, res = agentapi.call_tool(ctx, str(data.get("tool") or ""), data.get("arguments") or {})
        return self.send(200, {"ok": True, "result": res} if good else {"ok": False, "error": res})

    def agent_admin_get(self, u, path):
        conn = mdb.connect()
        try:
            if path == "/api/admin/agent":
                host = self.headers.get("Host") or "localhost"
                proto = "http" if self.headers.get("X-Forwarded-Proto") == "http" else "https"
                return self.send(200, {
                    "tokens": agentapi.list_tokens(conn), "requests": agentapi.list_requests(conn, 50),
                    "accounts": [dict(r) for r in conn.execute("SELECT username, role FROM users WHERE enabled=1 ORDER BY username")],
                    "mcp_url": "%s://%s/mcp" % (proto, host), "base_url": "%s://%s" % (proto, host),
                    "stepup_ok": ai.stepup_valid(u["sid"])})
            if path == "/api/admin/agent/skill.zip":
                return self.send(200, agent_skill_zip(self.headers.get("Host") or ""), ctype="application/zip",
                                 headers={"Content-Disposition": 'attachment; filename="opspulse-skill.zip"'})
            m = re.match(r"^/api/admin/agent/fixes/([A-Za-z0-9-]{4,20})(/report\.md)?$", path)
            if m:
                r = agentapi.get_request(conn, m.group(1))
                if not r:
                    raise HttpError(404, "修复申请不存在")
                if m.group(2):
                    text = r["report"] or agentapi._plan_markdown(r)
                    return self.send(200, text, ctype="text/markdown; charset=utf-8", headers={
                        "Content-Disposition": 'attachment; filename="%s-%s.md"' % (r["id"], "report" if r["report"] else "plan")})
                r["plan_markdown"] = agentapi._plan_markdown(r)
                r["stepup_ok"] = ai.stepup_valid(u["sid"])
                return self.send(200, r)
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def agent_admin_post(self, u, path, data):
        if u["role"] != "admin":
            raise HttpError(403, "需要管理员权限")
        if path == "/api/admin/agent/tokens":
            self.verify_again(u, data)
            conn = mdb.connect()
            try:
                row, token = agentapi.create_token(conn, data, u["username"])
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            finally:
                conn.close()
            self.audit(u, "agent_token_create", row["name"], "账号 %s，权限 %s%s，%s" % (
                row["account"], "、".join(agentapi.SCOPE_LABEL[s] for s in row["scopes"]),
                "，允许对话中确认" if row["chat_confirm"] else "",
                "有效期至 " + time.strftime("%d/%m/%Y", time.localtime(row["expires_at"])) if row["expires_at"] else "不过期"))
            return self.send(200, {"ok": True, "token": token, "item": row})
        m = re.match(r"^/api/admin/agent/tokens/([0-9a-f]{12})/revoke$", path)
        if m:
            conn = mdb.connect()
            try:
                ok = agentapi.revoke_token(conn, m.group(1))
            finally:
                conn.close()
            if not ok:
                raise HttpError(404, "令牌不存在或已吊销")
            self.audit(u, "agent_token_revoke", m.group(1))
            return self.send(200, {"ok": True})
        if path == "/api/admin/agent/fixes/approve-batch":
            ids = [str(x) for x in (data.get("ids") or [])][:agentapi.MAX_BATCH]
            if not ids:
                raise HttpError(400, "请选择要确认的申请")
            self.verify_again(u, data)
            done, errors = [], []
            for rid in dict.fromkeys(ids):
                try:
                    agentapi.approve(rid, u["username"], "控制台批量确认（已再次验证，%d 个）" % len(ids), self.client_ip())
                    done.append(rid)
                except mdb.ValidationError as e:
                    errors.append("%s：%s" % (rid, e))
            return self.send(200, {"ok": True, "approved": done, "errors": errors})
        m = re.match(r"^/api/admin/agent/fixes/([A-Za-z0-9-]{4,20})/(approve|reject)$", path)
        if m:
            try:
                if m.group(2) == "approve":
                    self.verify_again(u, data)
                    agentapi.approve(m.group(1), u["username"], "控制台确认（已再次验证）", self.client_ip())
                else:
                    agentapi.reject(m.group(1), u["username"], self.client_ip(), data.get("note"))
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            return self.send(200, {"ok": True})
        raise HttpError(404, "not found")

    def verify_again(self, u, data, fresh=False):
        """Re-verification for sensitive actions (AI command approval, file upload): code / passkey, or the password
        for accounts without two-step verification. Valid for 10 minutes per sign-in session; fresh=True (1.6.2,
        stopping or rebooting a cloud server) always asks again."""
        if ai.stepup_valid(u["sid"]) and not fresh:
            return
        keys = self.throttle_keys(u["username"])
        wait = THROTTLE.blocked(*keys)
        if wait:
            raise HttpError(429, "失败次数过多，请 %d 分钟后再试" % max(1, (wait + 59) // 60))
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            if mfa.factors(conn, row)["enrolled"] and mfa.allowed(u["mfa_policy"]):
                self.step_up(conn, u, row, data, keys)
                conn.commit()
            elif not password_ok(row, str(data.get("password", ""))):
                THROTTLE.fail(*keys)
                raise HttpError(403, "控制台密码不正确")
        finally:
            conn.close()
        THROTTLE.reset(*keys)
        ai.stepup_mark(u["sid"])

    def ai_verify(self, u, data, fresh=False):
        """1.6.8: verification for confirming AI changes, as the administrators' confirmation policy says.
        fresh items (account / two-step changes, cloud stop / reboot) always verify."""
        conn = mdb.connect()
        try:
            ap = ai.approval(ai.load_settings(conn))
            row = conn.execute("SELECT * FROM users WHERE username=?", (u["username"],)).fetchone()
            has_mfa = mfa.factors(conn, row)["enrolled"] and mfa.allowed(u["mfa_policy"])
        finally:
            conn.close()
        if ap["factor"] == "mfa" and not has_mfa:
            raise HttpError(403, "确认 AI 的操作需要验证码或通行密钥：请先在“个人设置”中绑定验证器 App 或通行密钥")
        if ap["verify"] == "none" and not fresh:
            return
        self.verify_again(u, data, fresh=fresh or ap["verify"] == "every")

    # ---- cloud resources (1.6.2)
    def cloud_get(self, u, path, q, sc):
        if not sc.everything:
            raise HttpError(403, "云资源只对能查看全部对象的账号开放")
        admin = u["role"] == "admin"
        conn = mdb.connect()
        try:
            cloudmon.ensure_schema(conn)
            if path == "/api/cloud":
                accs = cloudmon.list_accounts(conn)
                if not admin:
                    for a in accs:
                        a.pop("cred_ref", None)
                        a.pop("endpoint", None)
                return self.send(200, {"overview": cloudmon.overview(conn), "accounts": accs, "admin": admin,
                                       "providers": [{"key": k, "zh": v["zh"], "en": v["en"], "cred": clouds.CRED_FIELDS.get(k, ""),
                                                      "cred_en": clouds.CRED_FIELDS_EN.get(k, ""), "spec": clouds.CRED_SPEC.get(k, [])}
                                                     for k, v in clouds.PROVIDERS.items()],
                                       "cred_dir": clouds.base.cloud_dir(), "demo": demo.DEMO,
                                       "templates": cloudmon.list_templates(conn) if admin else []})
            if path == "/api/cloud/overlap":                                # 1.6.3: asked by the server / website forms
                if not admin:
                    raise HttpError(403, "需要管理员权限")
                return self.send(200, {"items": cloudmon.overlap_for(conn, str(q.get("host") or "")[:255], str(q.get("name") or "")[:120],
                                                                     str(q.get("url") or "")[:500])})
            if path == "/api/cloud/resources":
                aid = int(q.get("account") or 0)
                return self.send(200, {"resources": cloudmon.resources(conn, aid or None)})
            if path == "/api/cloud/billing":
                return self.send(200, cloudmon.billing(conn, max(1, min(int(q.get("months") or 6), 24))))
            if path == "/api/cloud/trend":
                return self.send(200, {"points": cloudmon.trend(conn, int(q.get("account") or 0), q.get("res", ""),
                                                                max(1, min(int(q.get("hours") or 24), 192)))})
            if not admin:
                raise HttpError(403, "需要管理员权限")
            if path == "/api/cloud/ops":
                return self.send(200, {"ops": cloudmon.ops(conn)})
            m = re.match(r"^/api/cloud/templates/(builtin/([a-z]+)|(\d+))$", path)
            if m:
                if m.group(2):
                    if m.group(2) not in clouds.BUILTIN:
                        raise HttpError(404, "没有这个内置模板")
                    return self.send(200, {"id": 0, "provider": m.group(2), "body": clouds.BUILTIN[m.group(2)], "origin": "builtin"})
                r = conn.execute("SELECT * FROM cloud_templates WHERE id=?", (int(m.group(3)),)).fetchone()
                if not r:
                    raise HttpError(404, "模板不存在")
                return self.send(200, {"id": r["id"], "provider": r["provider"], "name": r["name"], "origin": r["origin"],
                                       "note": r["note"], "body": json.loads(r["body"])})
        except ValueError:
            raise HttpError(400, "参数无效")
        finally:
            conn.close()
        raise HttpError(404, "not found")

    def cloud_post(self, u, path, data):
        if u["role"] != "admin":
            raise HttpError(403, "需要管理员权限")
        for k in ("cred_ref", "endpoint"):
            if k in data and isinstance(data[k], str) and len(data[k]) > 40 and not data[k].startswith(("env:", "file:", "https://", "http://")):
                raise HttpError(400, "密钥请填在密钥栏（会加密保存），不要填在凭据引用里")
        conn = mdb.connect()
        try:
            cloudmon.ensure_schema(conn)
            if path == "/api/cloud/accounts":
                aid = cloudmon.save_account(conn, data, u["username"])
                a = cloudmon.get_account(conn, aid)
                self.audit(u, "cloud_account_save", a["name"], "%s，%s，地域 %s，凭据引用 %s" % (
                    clouds.PROVIDERS[a["provider"]]["zh"], "新建" if not data.get("id") else "修改", a["regions"] or "默认",
                    a["cred_ref"].split(":", 1)[0] + ":"))
                return self.send(200, {"ok": True, "id": aid})
            m = re.match(r"^/api/cloud/accounts/(\d+)/(delete|refresh)$", path)
            if m:
                aid = int(m.group(1))
                a = cloudmon.get_account(conn, aid)
                if not a:
                    raise HttpError(404, "云账号不存在")
                if m.group(2) == "delete":
                    self.verify_again(u, data)
                    cloudmon.delete_account(conn, aid)
                    self.audit(u, "cloud_account_delete", a["name"])
                    return self.send(200, {"ok": True})
                conn.close()
                conn = None
                r = cloudmon.poll_account(aid, billing=True, full=True)    # 1.6.5: a manual refresh sweeps every region
                return self.send(200, r)
            if path == "/api/cloud/monitor":                               # 1.6.3: choose resources, settle overlaps
                r = cloudmon.set_monitor(conn, data.get("items"), u["username"])
                self.audit(u, "cloud_monitor_set", "", "监控 %d，不监控 %d，替换手动对象 %d（%s），两者保留 %d" % (
                    r["on"], r["off"], r["replaced"], "、".join(r["replaced_names"])[:300], r["both"]))
                return self.send(200, r)
            if path == "/api/cloud/test":
                return self.send(200, cloudmon.test_account(conn, data))
            if path == "/api/cloud/templates/preview":
                return self.send(200, cloudmon.preview_template(data.get("body"), data.get("sample")))
            if path == "/api/cloud/templates":
                origin = data.get("origin") if data.get("origin") in ("builtin_copy", "ai_generated") else "manual"
                tid = cloudmon.save_template(conn, data, u["username"], origin)
                self.audit(u, "cloud_template_save", str(data.get("name") or ""), "模板 #%d（%s）" % (tid, origin))
                return self.send(200, {"ok": True, "id": tid})
            m = re.match(r"^/api/cloud/templates/(\d+)/delete$", path)
            if m:
                cloudmon.delete_template(conn, int(m.group(1)))
                self.audit(u, "cloud_template_delete", m.group(1))
                return self.send(200, {"ok": True})
            if path == "/api/cloud/action":
                what = str(data.get("action") or "")
                if what not in clouds.WRITE_ACTIONS:
                    raise HttpError(400, "不支持的操作")
                if data.get("confirm") is not True:
                    raise HttpError(400, "云上操作需要确认")
                self.verify_again(u, data, fresh=what in clouds.HIGH_RISK)
                r = cloudmon.do_action(conn, int(data.get("account_id") or 0), str(data.get("res_id") or ""), what,
                                       u["username"], data.get("via") or "console")
                self.audit(u, "cloud_action", "%s/%s" % (data.get("account_id"), data.get("res_id")),
                           "%s %s：%s" % (cloudmon.ACTION_ZH[what], r["resource"], r["message"]))
                return self.send(200 if r["ok"] else 502, r)
        except (cloudmon.ValidationError, mdb.ValidationError) as e:
            raise HttpError(400, str(e))
        except ValueError:
            raise HttpError(400, "参数无效")
        finally:
            if conn:
                conn.close()
        raise HttpError(404, "not found")

    # ---- other servers for the terminal (v2.9)
    def term_hosts_post(self, u, path, data):
        conn = mdb.connect()
        try:
            hosts = terminal.load_ext_hosts(conn)
            if path == "/api/admin/term-hosts":
                old = next((h for h in hosts if h["id"] == data.get("id")), None)
                try:
                    h = terminal.clean_ext_host(data, keep_id=old["id"] if old else None)
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                if not old and len(hosts) >= terminal.MAX_EXT_HOSTS:
                    raise HttpError(400, "最多保存 %d 台" % terminal.MAX_EXT_HOSTS)
                hosts = [h if x["id"] == h["id"] else x for x in hosts] if old else hosts + [h]
                mdb.set_meta(conn, "term_hosts", json.dumps(hosts, ensure_ascii=False))
                conn.commit()
                self.audit(u, "term_host_update" if old else "term_host_create", "ext:" + h["id"],
                           "%s %s（%s）" % (h["name"], terminal.ext_label(h), "密码" if h["auth"] == "password" else "监控密钥"))
                return self.send(200, {"ok": True, "host": h})
            if path == "/api/admin/term-hosts/forget-key":
                try:
                    h = terminal.clean_ext_host(data, keep_id="00000000")
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
                removed = terminal.forget_ext_host_key(h["host"], h["port"])
                self.audit(u, "term_host_forget_key", "%s:%d" % (h["host"], h["port"]), "已清除" if removed else "无记录")
                return self.send(200, {"ok": True, "removed": removed})
            m = re.match(r"^/api/admin/term-hosts/([a-f0-9]{8})/delete$", path)
            if not m:
                raise HttpError(404, "not found")
            h = next((x for x in hosts if x["id"] == m.group(1)), None)
            if not h:
                raise HttpError(404, "该服务器已从列表中删除")
            mdb.set_meta(conn, "term_hosts", json.dumps([x for x in hosts if x["id"] != h["id"]], ensure_ascii=False))
            conn.commit()
            self.audit(u, "term_host_delete", "ext:" + h["id"], "%s %s" % (h["name"], terminal.ext_label(h)))
            return self.send(200, {"ok": True})
        finally:
            conn.close()

    # ---- file upload (v2.7)
    def upload_chunk(self, uid, q):
        u = self.require(admin=True)
        if self.headers.get("X-Requested-With") != "monitor":
            raise HttpError(403, "请求来源无效")
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > uploads.CHUNK:
            raise HttpError(413, "分片大小无效")
        try:
            offset = int(q.get("offset", ""))
        except ValueError:
            raise HttpError(400, "offset 无效")
        body = self.rfile.read(length)
        if len(body) != length:
            raise HttpError(400, "分片不完整")
        try:
            got = uploads.write_chunk(uid, offset, body)
        except mdb.ValidationError as e:
            raise HttpError(409, str(e))
        return self.send(200, {"received": got})

    def upload_post(self, u, path, data):
        audit = lambda action, target="", detail="": self.audit(u, action, target, detail)
        try:
            if path == "/api/admin/uploads":
                self.verify_again(u, data)
                conn = mdb.connect()
                try:
                    r = uploads.create(conn, u["username"], data)
                finally:
                    conn.close()
                self.audit(u, "upload_start", ",".join(str(x) for x in data.get("targets") or []),
                           "%s（%d 字节）→ %s%s" % (data.get("filename"), int(data.get("size") or 0),
                                                 uploads.clean_dir(data.get("dir")), "，覆盖" if data.get("overwrite") else ""))
                return self.send(200, r)
            m = re.match(r"^/api/admin/uploads/([0-9a-f]{16})/(finish|retry|cancel)$", path)
            if not m:
                raise HttpError(404, "not found")
            uid, act = m.groups()
            if act == "finish":
                return self.send(200, {"ok": True, "sha256": uploads.finish(uid, audit)})
            if act == "retry":
                self.verify_again(u, data)
                uploads.retry(uid, audit)
                self.audit(u, "upload_retry", uid)
                return self.send(200, {"ok": True})
            row = uploads.cancel(uid)
            self.audit(u, "upload_cancel", "", row["filename"])
            return self.send(200, {"ok": True})
        except mdb.ValidationError as e:
            raise HttpError(400, str(e))

    # ---- AI assistant
    def ai_post(self, path):
        u = self.require()
        data = self.body(AI_FILE_MAX_BODY if path == "/api/ai/files" else MAX_BODY)
        lang = "en" if data.get("lang") == "en" else "zh"
        audit = lambda action, target="", detail="": self.audit(u, action, target, detail)
        if path == "/api/ai/maintenance":                    # 2.48: AI 维护期间的进入/结束/暂不提醒
            self.require(admin=True)
            chat_id, server_id = str(data.get("chat_id") or ""), str(data.get("server_id") or "")
            action = str(data.get("action") or "")
            if not re.match(r"^[0-9a-f]{16}$", chat_id) or not server_id:
                raise HttpError(400, "参数不完整")
            try:
                res = ai.maint_apply(chat_id, server_id, action, u["username"], data.get("minutes"))
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            if action == "start" and not res.get("reused"):
                audit("maint_create", server_id, "AI 维护（会话 %s）：%s" % (chat_id, res.get("reason") or ""))
            elif action == "end" and not res.get("already"):
                audit("maint_end", server_id, "AI 维护结束（会话 %s）" % chat_id)
            elif action == "dismiss":
                audit("ai_maint_dismiss", server_id, "暂不进入维护状态（会话 %s）" % chat_id)
            return self.send(200, res)
        if path == "/api/ai/test":
            self.require(admin=True)
            conn = mdb.connect()
            try:
                cfg = ai.load_settings(conn)
                try:
                    prof = ai.clean_profile(data.get("profile") or {}, {p["id"]: p for p in cfg["profiles"]})
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            try:
                res = ai.test_profile(prof)
            except ai.AIError as e:
                res = {"ok": False, "message": str(e)}
            self.audit(u, "ai_test", prof["name"], {"ok": res["ok"], "model": prof["model"]})
            return self.send(200, res)
        if path == "/api/ai/models":                         # 1.6.8: ask the provider which models it serves
            self.require(admin=True)
            conn = mdb.connect()
            try:
                cfg = ai.load_settings(conn)
                try:
                    prof = ai.listing_profile(data.get("profile") or {}, {p["id"]: p for p in cfg["profiles"]})
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            try:
                names = ai.list_models(prof)
            except ai.AIError as e:
                return self.send(200, {"ok": False, "message": str(e), "models": []})
            return self.send(200, {"ok": True, "models": names})
        if path == "/api/ai/files":                          # v2.17.2: attach a document or picture to a question
            conn = mdb.connect()
            try:
                if not ai.available_for(ai.load_settings(conn), u["role"]):
                    raise HttpError(403, "AI 助手未开启，或你的账号无权使用")
                busy = conn.execute("SELECT COUNT(*), COALESCE(SUM(size),0) FROM ai_files WHERE username=? AND chat_id='' "
                                    "AND created_at > ?", (u["username"], int(time.time()) - 86400)).fetchone()
                if busy[0] >= 30 or busy[1] > 100 * 1024 * 1024:
                    raise HttpError(429, "未发送的附件太多，请先发送或稍后再试")
                try:
                    info = aifiles.receive(conn, u["username"], data)
                except aifiles.FileError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            if info.get("done"):
                self.audit(u, "ai_file_upload", info["name"][:80], "%s %d 字节" % (info["kind"], info["size"]))
            return self.send(200, dict(info, ok=True))
        if path == "/api/ai/ask":
            try:
                cid = ai.start(u["username"], u["role"], u["sid"], lang, str(data.get("chat_id") or ""),
                               data.get("message"), data.get("ctx"), audit, data.get("files") or None,
                               skip_pending=data.get("skip_pending") is True,
                               form=data.get("form") if isinstance(data.get("form"), dict) else None)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            return self.send(200, {"ok": True, "chat_id": cid})
        if path == "/api/ai/grants/revoke":                             # 1.6.2: one grant or all of mine
            self.require(admin=True)
            conn = mdb.connect()
            try:
                gid = data.get("id")
                n = aigrants.revoke(conn, u["username"], None if data.get("all") is True else int(gid or 0))
                conn.commit()
            except (TypeError, ValueError):
                raise HttpError(400, "参数错误")
            finally:
                conn.close()
            self.audit(u, "ai_grant_revoke", "all" if data.get("all") is True else str(gid), "撤销 %d 项" % n)
            return self.send(200, {"ok": True, "revoked": n})
        m = re.match(r"^/api/ai/chats/([0-9a-f]{16})/resolve$", path)   # 1.6.3: [[secret#N]] -> value, for a form in my browser
        if m:
            conn = mdb.connect()
            try:
                if not ai.get_chat(conn, m.group(1), u["username"]):
                    raise HttpError(404, "会话不存在")
                vals = data.get("values") if isinstance(data.get("values"), dict) else {}
                try:
                    out = ai.resolve_placeholders(conn, m.group(1), {str(k)[:80]: v for k, v in list(vals.items())[:60]})
                except mdb.ValidationError as e:
                    raise HttpError(400, str(e))
            finally:
                conn.close()
            return self.send(200, {"values": out})
        m = re.match(r"^/api/ai/chats/([0-9a-f]{16})/retry$", path)    # 1.6.8: run the last turn again
        if m:
            try:
                ai.retry(u["username"], u["role"], u["sid"], lang, m.group(1), audit)
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/ai/chats/([0-9a-f]{16})/(stop|delete)$", path)
        if m:
            conn = mdb.connect()
            try:
                fn = ai.stop if m.group(2) == "stop" else ai.delete_chat
                if not fn(conn, m.group(1), u["username"]):
                    raise HttpError(404, "会话不存在")
            finally:
                conn.close()
            return self.send(200, {"ok": True})
        if path == "/api/ai/approve-all":                               # 1.6.7: one verification, every selected item
            self.require(admin=True)
            ids = [int(x) for x in (data.get("ids") or []) if str(x).isdigit()][:200]
            fix_ids = [str(x) for x in (data.get("fix_ids") or []) if re.match(r"^[A-Za-z0-9-]{4,20}$", str(x))][:agentapi.MAX_BATCH]
            if not ids and not fix_ids:
                raise HttpError(400, "没有选择要确认的申请")
            scope = str(data.get("chat_id") or "")
            if scope and not re.match(r"^[0-9a-f]{16}$", scope):
                raise HttpError(400, "会话编号无效")
            conn = mdb.connect()
            try:
                mine = {it["id"]: it for it in ai.pending_list(conn, u["username"])
                        if not scope or it["chat_id"] == scope}
            finally:
                conn.close()
            self.ai_verify(u, data, fresh=any(ai_needs_fresh(i) for i in ids if i in mine))
            done, failed, skipped = [], [], []
            for i in dict.fromkeys(ids):
                it = mine.get(i)
                if not it:
                    skipped.append({"id": i, "why": "已处理过或不属于你"})
                    continue
                if it["needs_input"]:
                    skipped.append({"id": i, "why": "需要在单独的确认对话框中输入密码或团体字"})
                    continue
                try:
                    ai.decide(i, u["username"], u["sid"], lang, True, audit)
                    done.append(i)
                except mdb.ValidationError as e:
                    failed.append({"id": i, "why": str(e)})
            fdone = []
            for rid in dict.fromkeys(fix_ids):
                try:
                    agentapi.approve(rid, u["username"], "控制台一键确认（已再次验证，%d 个）" % (len(ids) + len(fix_ids)), self.client_ip())
                    fdone.append(rid)
                except mdb.ValidationError as e:
                    failed.append({"id": rid, "why": str(e)})
            conn = mdb.connect()
            try:
                bad = {r["id"]: r["output"] for r in conn.execute(
                    "SELECT id, output FROM ai_actions WHERE status='failed' AND id IN (%s)" % ",".join("?" * len(done)), done)} if done else {}
            finally:
                conn.close()
            for i in list(bad):
                done.remove(i)
                failed.append({"id": i, "why": (bad[i] or "执行失败")[:300]})
            self.audit(u, "ai_approve_all", "", "AI 助手 %d 项、外部 AI 申请 %d 项；失败 %d、跳过 %d" % (len(done), len(fdone), len(failed), len(skipped)))
            return self.send(200, {"ok": True, "approved": done, "fixes": fdone, "failed": failed, "skipped": skipped})
        m = re.match(r"^/api/ai/actions/(\d+)/(approve|reject)$", path)
        if m:
            approve = m.group(2) == "approve"
            if approve:
                self.require(admin=True)
                self.ai_verify(u, data, fresh=ai_needs_fresh(int(m.group(1))))
            try:
                secrets = data.get("secret") if isinstance(data.get("secret"), dict) else {}
                rem = data.get("remember") if approve and isinstance(data.get("remember"), dict) else None
                if rem:
                    try:
                        rem = {"scope": str(rem.get("scope") or ""), "days": int(rem.get("days") or 0)}
                    except (TypeError, ValueError):
                        rem = None
                res = ai.decide(int(m.group(1)), u["username"], u["sid"], lang, approve, audit,
                                {k: str(v)[:8000] for k, v in secrets.items() if k in AI_SECRET_KEYS and v}, rem,
                                background=approve)            # 1.6.8: long commands run after the reply
            except mdb.ValidationError as e:
                raise HttpError(400, str(e))
            return self.send(200, res)
        raise HttpError(404, "not found")

    def test_notify(self, u, data):
        channel = data.get("channel")
        if channel not in ("email", "webhook"):
            raise HttpError(400, "请选择要测试的通道")
        conn = mdb.connect()
        try:
            _, ncfg = alerts.load_settings(conn)
        finally:
            conn.close()
        stamp = time.strftime("%d/%m/%Y %H:%M")
        res = alerts.send(ncfg, "【OpsPulse】测试通知", ["这是一条测试消息，由 %s 在监控控制台发送。" % u["username"]], stamp, only=channel)
        self.audit(u, "notify_test", channel, {"ok": res[0]["ok"] if res else False})
        r = res[0] if res else {"ok": False, "message": "通道未配置"}
        self.send(200, {"ok": r["ok"], "message": r["message"]})

    # ---- users
    def create_user(self, u, data):
        username = str(data.get("username", "")).strip()
        role = str(data.get("role", "viewer"))
        password = str(data.get("password", ""))
        note = str(data.get("note", "") or "").strip()[:200]
        if not mdb.RE_USERNAME.match(username):
            raise HttpError(400, "用户名 3~32 位，只能用字母、数字、点、下划线和连字符")
        if role not in mdb.ROLES:
            raise HttpError(400, "角色无效")
        af = user_auth_fields(data)
        if af["auth_source"] == "local":
            problem = mdb.password_problem(password, username)
            if problem:
                raise HttpError(400, problem)
        else:
            password = secrets.token_urlsafe(24)        # never used: the directory / RADIUS checks the password
        conn = mdb.connect()
        try:
            if conn.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)", (username,)).fetchone():
                raise HttpError(400, "用户名已存在")
            tenant_id = self.tenant_arg(u, conn, data)
            conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups,email,"
                         "auth_source,ext_name,tenant_id) VALUES(?,?,?,1,1,?,?,?,?,?,?,?)",
                         (username, mdb.hash_password(password), role, note, int(time.time()),
                          0 if data.get("all_groups") in (False, 0, "0") else 1, af["email"], af["auth_source"],
                          af["ext_name"], tenant_id))
            conn.commit()
        finally:
            conn.close()
        self.audit(u, "user_create", username, {"role": role, "auth": af["auth_source"], "tenant_id": tenant_id})
        self.send(200, {"ok": True})

    def user_action(self, u, username, action, data):
        conn = mdb.connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if not row:
                raise HttpError(404, "账号不存在")
            sc = self.scope(u)
            if not sc.platform_admin and int(row["tenant_id"] or 0) != sc.tenant_id:
                raise HttpError(404, "账号不存在")
            other_admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1 AND username<>? AND tenant_id=?",
                                        (username, int(row["tenant_id"] or 0))).fetchone()[0]
            if action == "update":
                role = str(data.get("role", row["role"]))
                enabled = 1 if data.get("enabled", bool(row["enabled"])) in (True, 1, "1", "true") else 0
                note = str(data.get("note", row["note"]) or "").strip()[:200]
                if role not in mdb.ROLES:
                    raise HttpError(400, "角色无效")
                if username == u["username"] and (role != "admin" or not enabled):
                    raise HttpError(400, "不能降级或停用自己的账号")
                if row["role"] == "admin" and (role != "admin" or not enabled) and other_admins == 0:
                    raise HttpError(400, "至少需要保留一个启用的管理员")
                ver = row["session_ver"] + (1 if (not enabled and row["enabled"]) else 0)
                allg = row["all_groups"] if "all_groups" not in data else (0 if data.get("all_groups") in (False, 0, "0") else 1)
                af = user_auth_fields(data, row)
                if af.get("auth_source", row["auth_source"]) != row["auth_source"]:
                    ver += 1                               # changing how the account signs in ends its sessions
                tenant_id = self.tenant_arg(u, conn, data, dict(row))
                if username == u["username"] and tenant_id != int(row["tenant_id"] or 0):
                    raise HttpError(400, "不能修改自己的租户归属")
                if tenant_id != int(row["tenant_id"] or 0):
                    ver += 1
                conn.execute("UPDATE users SET role=?, enabled=?, note=?, session_ver=?, all_groups=?, email=?, auth_source=?, "
                             "ext_name=?, tenant_id=? WHERE username=?",
                             (role, enabled, note, ver, allg, af.get("email", row["email"]),
                              af.get("auth_source", row["auth_source"]), af.get("ext_name", row["ext_name"]), tenant_id, username))
                if role == "admin":
                    conn.execute("DELETE FROM group_members WHERE username=?", (username,))
                conn.commit()
                self.audit(u, "user_update", username, dict({"role": role, "enabled": enabled, "all_groups": allg,
                                                              "tenant_id": tenant_id}, **af))
                return self.send(200, {"ok": True})
            if action == "sso-unbind":
                prov = str(data.get("provider", ""))
                if not sso.unbind(conn, username, prov):
                    raise HttpError(404, "没有绑定这个账号")
                self.audit(u, "sso_unbind", username, prov)
                return self.send(200, {"ok": True})
            if action == "reset-password":
                if row["auth_source"] != "local":
                    raise HttpError(400, "这个账号使用%s登录，密码由%s管理" % (AUTH_LABEL[row["auth_source"]],
                                                                    AUTH_LABEL[row["auth_source"]]))
                password = str(data.get("password", ""))
                problem = mdb.password_problem(password, username)
                if problem:
                    raise HttpError(400, problem)
                conn.execute("UPDATE users SET pw_hash=?, session_ver=session_ver+1 WHERE username=?",
                             (mdb.hash_password(password), username))
                conn.commit()
                self.audit(u, "user_reset_password", username)
                return self.send(200, {"ok": True})
            if action == "revoke-sessions":
                if username == u["username"]:
                    raise HttpError(400, "自己的会话请在“个人设置”中管理")
                n = self.revoke_sessions(u, username)
                self.audit(u, "user_revoke_sessions", username, "%d 个" % n)
                return self.send(200, {"ok": True, "revoked": n})
            if action == "reset-mfa":
                if username == u["username"]:
                    raise HttpError(400, "自己的二次验证请在“个人设置”中管理")
                mfa.clear(conn, username)
                conn.commit()
                self.audit(u, "user_reset_mfa", username)
                return self.send(200, {"ok": True})
            if action == "delete":
                if username == u["username"]:
                    raise HttpError(400, "不能删除自己的账号")
                if row["role"] == "admin" and other_admins == 0:
                    raise HttpError(400, "至少需要保留一个启用的管理员")
                mdb.delete_user(conn, username)
                conn.commit()
                self.audit(u, "user_delete", username)
                return self.send(200, {"ok": True})
        finally:
            conn.close()


SERVICE_SLOTS = threading.BoundedSemaphore(4)
BASELINE_SLOTS = threading.BoundedSemaphore(3)
SEC_JOBS, SEC_LOCK = set(), threading.Lock()


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ------------------------------------------------------------------ AI-proposed platform changes (v2.11)
class InternalCall(Handler):
    """Runs an admin route in-process (no socket) so an approved AI proposal goes through exactly the same
    validation, side effects and audit as the web page. Audit entries are marked as AI-proposed."""
    def __init__(self, ip="AI"):                          # noqa: super().__init__ would start serving a socket
        self.client_address = (ip, 0)
        self.headers = {}
        self.path = ""
        self.result = None

    def send(self, code, body, ctype=None, headers=None):
        self.result = (code, body)

    def audit(self, user, action, target="", detail=""):
        tag = "AI 提议，%s 确认" % (user["username"] if user else "")
        if isinstance(detail, dict):
            detail = dict(detail, via=tag)
        else:
            detail = ("%s（%s）" % (detail, tag)) if detail else tag
        mdb.audit(user["username"] if user else "", "AI", action, target, detail)


AI_SECRET_KEYS = ("password", "community", "client_secret", "app_secret", "private_key", "alipay_public_key",
                  "bind_password", "radius_secret", "smtp_password", "webhook_url", "outbound_secret", "user_password",
                  "db_password", "cli_password", "auth_key", "priv_key")
SSO_FIELDS = ("enabled", "client_id", "tenant", "team_id", "key_id", "app_id", "label", "idp_metadata", "idp_entity_id",
              "idp_sso_url", "idp_cert", "sp_entity_id", "email_attr")
LDAP_FIELDS = ("enabled", "servers", "security", "verify_tls", "ca_cert", "base_dn", "bind_dn", "login_attr", "upn_suffix",
               "auto_create", "admin_group", "viewer_group", "sync_role", "mfa", "timeout")
RADIUS_FIELDS = ("enabled", "servers", "nas_id", "timeout", "require_ma", "mfa")


def _apply_auth(h, u, tool, a, secrets):
    """v2.17: AI-proposed sign-in changes; secrets come from the approval dialog only."""
    if tool == "configure_login_provider":
        p = str(a.get("provider", ""))
        if p not in sso.PROVIDERS:
            return False, "未知的登录方式：%s" % p
        d = {k: a[k] for k in SSO_FIELDS if k in a}
        for k in ("client_secret", "app_secret", "private_key", "alipay_public_key"):
            if secrets.get(k):
                d[k] = secrets[k]
        h.admin_post(u, "/api/admin/auth", {"sso": {"providers": {p: d}}})
        st = h.result[1]["sso"]["providers"][p]
        return True, "已保存%s登录设置（%s，%s）。回调地址：%s" % (sso.PROVIDERS[p]["label"], "已启用" if st["enabled"] else "未启用",
                                                       "配置完整" if st["configured"] else "还缺必填项", st["callback"])
    if tool == "configure_ldap":
        d = {k: a[k] for k in LDAP_FIELDS if k in a}
        if secrets.get("bind_password"):
            d["bind_password"] = secrets["bind_password"]
        h.admin_post(u, "/api/admin/auth", {"ldap": d})
        return True, "已保存 AD / LDAP 登录设置（%s）" % ("已启用" if h.result[1]["ldap"]["enabled"] else "未启用")
    if tool == "configure_radius":
        d = {k: a[k] for k in RADIUS_FIELDS if k in a}
        if secrets.get("radius_secret"):
            d["secret"] = secrets["radius_secret"]
        h.admin_post(u, "/api/admin/auth", {"radius": d})
        return True, "已保存 RADIUS 登录设置（%s）" % ("已启用" if h.result[1]["radius"]["enabled"] else "未启用")
    if tool == "set_login_policy":
        d = {k: a[k] for k in ("auto_link", "base_url", "proxy") if k in a}
        if "sso_mfa" in a:
            d["mfa"] = a["sso_mfa"]
        h.admin_post(u, "/api/admin/auth", {"sso": d})
        return True, "已修改登录规则：%s" % "、".join(sorted(d))
    if tool == "set_user_login":
        name = str(a.get("username", ""))
        d = {k: a[k] for k in ("auth_source", "ext_name", "email") if k in a}
        h.admin_post(u, "/api/admin/users/%s/update" % name, d)
        return True, "已修改账号 %s 的登录设置" % name
    return None


def ai_auth_overview():
    h = InternalCall()
    ov = h.auth_overview()
    ov.pop("site", None)
    return ov


def ai_auth_test(args):
    h = InternalCall()
    h.auth_test({"username": "AI"}, {"kind": args.get("kind"), "username": args.get("username", ""),
                                     "provider": args.get("provider", "")})
    return h.result[1] if h.result else {"ok": False}


def _steps_text(r):
    return "；".join("%s：%s%s" % (x.get("step"), "成功" if x.get("ok") else "失败", "（%s）" % x["message"] if x.get("message") else "")
                    for x in (r.get("steps") or []))


def apply_config(username, tool, args, secrets):
    """Apply one approved AI proposal. Returns (ok, message). Secrets come from the approval dialog only."""
    conn = mdb.connect()
    try:
        row = conn.execute("SELECT username, role, tenant_id FROM users WHERE username=? AND enabled=1", (username,)).fetchone()
        if not row or row["role"] != "admin":
            return False, "需要管理员权限"
        cfg, _ = alerts.load_settings(conn)
    finally:
        conn.close()
    u = {"username": row["username"], "role": "admin", "tenant_id": int(row["tenant_id"] or 0), "sid": ""}
    h = InternalCall()
    a = dict(args)
    try:
        res = _apply_auth(h, u, tool, a, secrets)
        if res is not None:
            return res
        if tool == "add_server":
            data = {k: a[k] for k in ("id", "name", "conn_type", "host", "port", "user", "jump", "note") if k in a}
            if data.get("conn_type") == "snmp":
                data["snmp"] = {"community": secrets.get("community", ""), "probe": a.get("probe", ""), "vendor": a.get("vendor", "")}
            elif data.get("conn_type") == "device":
                data["snmp"] = device_settings(a, {"_host": a.get("host", "")}, secrets)
            elif secrets.get("password"):
                data["password"] = secrets["password"]
            h.admin_post(u, "/api/admin/servers", data)
            body = h.result[1] if h.result else {}
            return bool(body.get("ok")), _steps_text(body) or "已添加"
        if tool == "update_server":
            sid = str(a.get("server_id", ""))
            conn = mdb.connect()
            try:
                cur = mdb.get_server(conn, sid)
            finally:
                conn.close()
            if not cur:
                return False, "服务器不存在：%s" % sid
            data = {k: a[k] for k in ("name", "note", "enabled", "notify", "host", "port", "user", "jump") if k in a}
            if cur["conn_type"] == "device":
                data["snmp"] = device_settings(a, dict(mdb.snmp_of(cur), _host=a.get("host", cur["host"])), secrets)
            elif cur["conn_type"] == "snmp" and ("probe" in a or "vendor" in a or secrets.get("community")):
                old = mdb.snmp_of(cur)
                data["snmp"] = {"community": secrets.get("community", ""), "probe": a.get("probe", old.get("probe", "")),
                                "vendor": a.get("vendor", old.get("vendor", ""))}
            h.admin_post(u, "/api/admin/servers/%s/update" % sid, data)
            return True, "已修改 %s：%s" % (sid, "、".join(sorted(data)) or "无变化")
        if tool == "delete_server":
            sid = str(a.get("server_id", ""))
            h.admin_post(u, "/api/admin/servers/%s/delete" % sid, {"purge_history": bool(a.get("purge_history")),
                                                                   "remove_key": False})
            return True, _steps_text(h.result[1]) if h.result else "已删除"
        if tool == "set_watch":
            sid = str(a.get("server_id", ""))
            h.admin_post(u, "/api/admin/servers/%s/watch" % sid, {"kind": a.get("kind"), "name": a.get("name"),
                                                                  "on": bool(a.get("on"))})
            return True, "%s %s：%s" % ("已监控" if a.get("on") else "已取消监控", sid, a.get("name"))
        if tool == "add_maintenance":
            h.admin_post(u, "/api/admin/maintenance", {"target": a.get("target"), "minutes": a.get("minutes"),
                                                       "reason": a.get("reason")})
            return True, "已安排维护窗口（%s 分钟）" % a.get("minutes")
        if tool == "end_maintenance":
            h.admin_post(u, "/api/admin/maintenance/%d/end" % int(a.get("id") or 0), {})
            return True, "维护已结束"
        if tool == "add_site":
            h.admin_post(u, "/api/admin/sites", {k: a[k] for k in ("name", "url", "keyword", "cert_warn", "cert_crit") if k in a})
            return True, "已添加网站检查：%s" % a.get("url")
        if tool == "apply_customization":               # 2.24: AI 一次性生成大屏 + 数字孪生
            want_screen = bool(a.get("screen", True))
            want_twin = bool(a.get("twin", True))
            if not want_screen and not want_twin:
                want_screen = True
            conn = mdb.connect()
            try:
                pkg = customize.export_package(conn, a.get("servers") if isinstance(a.get("servers"), list) else None,
                                               want_screen, want_twin, str(a.get("title") or ""),
                                               str(a.get("theme") or "auto"), a.get("refresh") or 30, {}, username)
                res = customize.apply(conn, pkg, username)
            finally:
                conn.close()
            return True, "已生成 %d 块大屏（%s）、%d 个数字孪生站点（%s）" % (
                len(res["screens"]), "、".join(x["name"] for x in res["screens"]) or "无",
                len(res["twins"]), "、".join(x["name"] for x in res["twins"]) or "无")
        if tool == "save_screen":                       # 1.4.0
            sid = str(a.get("id") or "")
            body = {k: a[k] for k in ("name", "title", "subtitle", "theme", "accent", "refresh", "ticker", "rows", "widgets") if k in a}
            conn = mdb.connect()
            try:
                exists = bool(sid and screens.get_screen(conn, sid))
            finally:
                conn.close()
            if exists:
                h.admin_post(u, "/api/admin/screens/%s/update" % sid, body)
            else:
                h.admin_post(u, "/api/admin/screens", dict(body, id=sid))
                sid = h.result[1]["id"]
            return True, "已%s大屏「%s」（%d 个组件），打开：/screen/%s" % ("更新" if exists else "创建", a.get("name"),
                                                               len(a.get("widgets") or []), sid)
        if tool == "save_cloud_template":               # 1.6.2: stored as AI-drafted, used only when an admin picks it
            body = {k: a[k] for k in ("id", "name", "note", "provider", "body") if k in a}
            h.cloud_post(u, "/api/cloud/templates", dict(body, origin="ai_generated"))
            return True, "已保存云管理模板「%s」（#%d，标记为 AI 起草）。在 云资源 → 云账号 中选择它后才会使用" % (a.get("name"), h.result[1]["id"])
        if tool == "configure_cloud_account":
            body = {k: a[k] for k in ("id", "name", "provider", "cred_ref", "secret", "regions", "template_id", "interval", "budget",
                                      "cpu_warn", "endpoint", "enabled", "notify", "note") if k in a}
            h.cloud_post(u, "/api/cloud/accounts", body)
            return True, "已%s云账号「%s」（#%d），稍后开始采集；可在 云资源 → 云账号 中测试连接" % (
                "修改" if a.get("id") else "添加", a.get("name"), h.result[1]["id"])
        if tool == "cloud_action":                      # identity was verified again at approval (fresh for stop / reboot)
            what = str(a.get("action") or "")
            conn = mdb.connect()
            try:
                if what not in clouds.WRITE_ACTIONS:
                    return False, "不支持的操作"
                r = cloudmon.do_action(conn, int(a.get("account_id") or 0), str(a.get("res_id") or ""), what, u["username"], "ai")
            finally:
                conn.close()
            h.audit(u, "cloud_action", "%s/%s" % (a.get("account_id"), a.get("res_id")),
                    "%s %s：%s" % (cloudmon.ACTION_ZH[what], r["resource"], r["message"]))
            return r["ok"], r["message"] + "（%s）" % r["resource"]
        if tool == "save_twin":                         # 1.6.0
            sid = str(a.get("id") or "")
            body = {"name": a.get("name"), "cfg": {k: a[k] for k in ("w", "h", "group", "rooms", "racks", "items", "layout", "spec") if k in a}}
            conn = mdb.connect()
            try:
                exists = bool(sid and twin.get_site(conn, sid))
            finally:
                conn.close()
            if exists:
                h.admin_post(u, "/api/admin/twins/%s" % sid, body)
            else:
                h.admin_post(u, "/api/admin/twins", body)
                sid = h.result[1]["id"]
            return True, "已%s数字孪生站点「%s」（%d 个机柜、%d 台现场设备），打开：/#/twin?site=%s" % (
                "更新" if exists else "创建", a.get("name"), len(a.get("racks") or []), len(a.get("items") or []), sid)
        if tool == "generate_twins":
            h.admin_post(u, "/api/admin/twins/generate", {"replace": bool(a.get("replace"))})
            return True, "已按分组生成 %d 个数字孪生站点" % len(h.result[1]["ids"])
        if tool == "create_ticket":
            h.tickets_post(u, "/api/tickets", {k: a[k] for k in ("title", "descr", "priority", "category", "target", "assignee")
                                               if k in a})
            t = h.result[1]["ticket"]
            return True, "已创建工单 %s（%s）" % (t["no"], t["priority"])
        if tool == "update_ticket":
            no = str(a.get("no") or "")
            if not tickets.RE_NO.match(no):
                return False, "工单编号格式不对：%s" % no
            h.tickets_post(u, "/api/tickets/%s/update" % no, {k: a[k] for k in ("status", "priority", "assignee", "resolution",
                                                                               "comment") if k in a})
            return True, "已修改工单 %s" % no
        if tool == "delete_site":
            h.admin_post(u, "/api/admin/sites/%d/delete" % int(a.get("site_id") or 0), {})
            return True, "已删除网站检查"
        if tool == "save_template":
            tid = str(a.get("id") or "")
            conn = mdb.connect()
            try:
                exists = bool(mdb.get_template(conn, tid))
            finally:
                conn.close()
            body = {k: a[k] for k in ("id", "name", "descr", "items") if k in a}
            if exists and not a.get("replace"):
                return False, "模板 %s 已存在（如需覆盖请注明 replace）" % tid
            h.admin_post(u, "/api/admin/templates/%s/update" % tid if exists else "/api/admin/templates", body)
            return True, "已%s监控模板 %s（%d 个监控项）" % ("更新" if exists else "创建", tid, len(a.get("items") or []))
        if tool == "delete_template":
            h.admin_post(u, "/api/admin/templates/%s/delete" % str(a.get("id") or ""), {})
            return True, "已删除监控模板 %s" % a.get("id")
        if tool == "set_thresholds":
            sid = str(a.get("server_id", ""))
            new = {k: a[k] for k in alerts.METRIC_KEYS if a.get(k) not in (None, "", [])}
            defaults, overrides = dict(cfg["defaults"]), dict(cfg.get("overrides") or {})
            if sid == "default":
                defaults.update(new)
            elif a.get("clear"):
                overrides.pop(sid, None)
            else:
                o = dict(overrides.get(sid) or {})
                o.update(new)
                overrides[sid] = o
            h.admin_post(u, "/api/admin/settings", {"alerts": {"defaults": defaults, "overrides": overrides}})
            return True, "已修改告警阈值（%s）" % ("全局默认" if sid == "default" else sid)
        res = _apply_steward(h, u, tool, a, secrets)       # 1.6.3: the remaining settings pages
        if res is not None:
            return res
        return False, "未知操作"
    except HttpError as e:
        return False, e.msg
    except mdb.ValidationError as e:
        return False, str(e)
    except Exception as e:
        return False, "内部错误：%s" % type(e).__name__


# ------------------------------------------------------------------ 1.6.3 AI steward: remaining settings pages
def _sec(a, secrets, k):
    """A secret from the approval dialog, else a [[secret#N]] placeholder already resolved into the arguments."""
    v = secrets.get(k) or a.get(k) or ""
    return "" if ai.RE_PH.search(str(v)) else str(v)


def _ts(v, what):
    v = str(v or "").strip()
    if not v:
        return 0
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return int(time.mktime(time.strptime(v, fmt)))
        except ValueError:
            pass
    raise mdb.ValidationError("%s时间格式应为 YYYY-MM-DD HH:MM" % what)


def _ok(h):
    code, body = h.result if h.result else (500, {})
    return code == 200 and (not isinstance(body, dict) or body.get("ok", True) is not False), body if isinstance(body, dict) else {}


def _apply_steward(h, u, tool, a, secrets):
    pick = lambda keys: {k: a[k] for k in keys if k in a}            # noqa: E731
    if tool == "configure_notifications":
        n = pick(("enabled", "levels", "repeat_minutes", "recovery", "site_url"))
        if isinstance(a.get("email"), dict):
            n["email"] = {k: v for k, v in a["email"].items() if k in ("enabled", "host", "port", "security", "username", "sender", "to")}
        if isinstance(a.get("webhook"), dict):
            n["webhook"] = {k: v for k, v in a["webhook"].items() if k in ("enabled", "type")}
        pw, url = _sec(a, secrets, "smtp_password"), _sec(a, secrets, "webhook_url")
        if pw:
            n.setdefault("email", {})["password"] = pw
        if url:
            n.setdefault("webhook", {})["url"] = url
        h.admin_post(u, "/api/admin/settings", {"notify": n})
        msg = "已保存告警通知设置"
        if a.get("send_test") in ("email", "webhook"):
            h.admin_post(u, "/api/admin/settings/test-notify", {"channel": a["send_test"]})
            r = h.result[1] if h.result else {}
            msg += "；测试%s：%s" % ("邮件" if a["send_test"] == "email" else " Webhook", ("成功" if r.get("ok") else "失败 " + str(r.get("message", ""))[:200]))
        return True, msg
    conn = mdb.connect()
    try:
        if tool == "set_weekly_report":
            cur = reports.load_settings(conn)
            cur.update(pick(("enabled", "weekday", "hour")))
            data = {"report": cur}
        elif tool == "set_retention":
            cur = storage.load_settings(conn)
            cur.update(pick(tuple(storage.DEFAULTS) + ("view_default",)))
            data = cur
        elif tool == "set_terminal":
            cur = terminal.load_settings(conn)
            t = {"enabled": cur.get("enabled"), "viewer": cur.get("viewer"), "idle_minutes": cur.get("idle_minutes"),
                 "allow_ips": cur.get("allow_ips", ""), "hours": ""}
            t.update(pick(("enabled", "viewer", "idle_minutes", "allow_ips", "hours")))
            data = {"terminal": t}
        elif tool == "set_security_policy":
            cur = mfa.load_policy(conn)
            data = {"security": dict(cur, **pick(("mfa", "new_device_notify")))}
        elif tool == "manage_group" and a.get("action") == "add_objects":
            gid = int(a.get("group_id") or 0)
            srv = {s["id"] for s in mdb.list_servers(conn) if s.get("group_id") == gid}
            st = {r[0] for r in conn.execute("SELECT id FROM sites WHERE group_id=?", (gid,))}
            data = {"servers": sorted(srv | {str(x) for x in a.get("servers") or []}),
                    "sites": sorted(st | {int(x) for x in a.get("sites") or [] if str(x).isdigit()})}
        else:
            data = None
    finally:
        conn.close()
    if tool in ("set_weekly_report", "set_terminal", "set_security_policy"):
        h.admin_post(u, "/api/admin/settings", data)
        return True, "已保存%s" % ai.CONFIG_LABEL.get(tool, tool).replace("修改", "").replace("设置", "") + "设置"
    if tool == "set_retention":
        h.admin_post(u, "/api/admin/storage", data)
        return True, "已保存数据保留设置"
    if tool == "set_branding":
        b = pick(tuple(branding.TEXT_LIMITS) + ("theme_default", "login_neutral", "cookie_notice", "reset"))
        b.pop("logo", None)
        h.admin_post(u, "/api/admin/branding", b)
        return True, "已保存品牌外观"
    if tool == "configure_ticket_integration":
        t = pick(("sla", "auto", "inbound"))
        if isinstance(a.get("outbound"), dict):
            t["outbound"] = {k: v for k, v in a["outbound"].items() if k in ("url", "events", "verify", "enabled")}
        sec = _sec(a, secrets, "outbound_secret")
        if sec:
            t.setdefault("outbound", {})["secret"] = sec
        h.admin_post(u, "/api/admin/tickets/settings", t)
        return True, "已保存工单设置"
    if tool == "manage_group":
        act, gid = a.get("action"), int(a.get("group_id") or 0)

        def gpost(path, body):                                     # same demo-visitor rule as the web page (admin_post has it)
            msg = demo.post_denied(u["username"], path, body)
            if msg:
                raise HttpError(403, msg)
            h.groups_post(u, path, body)
        if act == "create":
            gpost("/api/admin/groups", pick(("name", "parent_id", "note")))
            return True, "已新建分组「%s」（#%s）" % (a.get("name"), (h.result[1] or {}).get("id"))
        if not gid:
            return False, "缺少 group_id"
        path = "/api/admin/groups/%d/%s" % (gid, {"update": "update", "delete": "delete", "member": "members", "add_objects": "assign"}.get(act, "x"))
        body = data if act == "add_objects" else pick(("name", "parent_id", "note")) if act == "update" else \
            pick(("username", "level", "remove")) if act == "member" else {}
        gpost(path, body)
        return True, {"update": "已修改分组", "delete": "已删除分组", "member": "已设置分组成员", "add_objects": "已把对象移入分组"}.get(act, "完成")
    if tool == "manage_user":
        act, who = a.get("action"), str(a.get("username") or "")
        if act == "create":
            body = pick(("username", "role", "note", "email", "auth_source", "all_groups"))
            body["password"] = _sec(a, secrets, "user_password")
            if body.get("auth_source", "local") == "local" and not body["password"]:
                return False, "本地账号需要在确认对话框里填写初始密码"
            h.admin_post(u, "/api/admin/users", body)
            return True, "已创建账号 %s" % who
        if act == "reset_password":
            pw = _sec(a, secrets, "user_password")
            if not pw:
                return False, "请在确认对话框里填写新密码"
            h.admin_post(u, "/api/admin/users/%s/reset-password" % who, {"password": pw})
            return True, "已重置 %s 的密码" % who
        route = {"update": "update", "reset_mfa": "reset-mfa", "revoke_sessions": "revoke-sessions", "delete": "delete"}.get(act)
        if not route or not mdb.RE_USERNAME.match(who):
            return False, "账号或操作无效"
        h.admin_post(u, "/api/admin/users/%s/%s" % (who, route), pick(("role", "enabled", "note", "email", "all_groups")) if act == "update" else {})
        return True, {"update": "已修改账号 %s", "reset_mfa": "已清除 %s 的二次验证", "revoke_sessions": "已结束 %s 的会话",
                      "delete": "已删除账号 %s"}[act] % who
    if tool == "manage_oncall":
        act = a.get("action")
        if act == "delete":
            h.admin_post(u, "/api/admin/oncall/%d/delete" % int(a.get("shift_id") or 0), {})
            return True, "已删除值班记录"
        body = pick(("name", "role", "contact", "username", "note"))
        body["start"], body["end"] = _ts(a.get("start"), "开始"), _ts(a.get("end"), "结束")
        if act == "update":
            h.admin_post(u, "/api/admin/oncall/%d/update" % int(a.get("shift_id") or 0), body)
            return True, "已修改值班记录"
        h.admin_post(u, "/api/admin/oncall", body)
        return True, "已添加值班：%s" % body.get("name", "")
    return None


def settings_overview(section=""):
    """1.6.3: get_settings for the AI steward (no secrets: only whether they are set)."""
    conn = mdb.connect()
    try:
        out = {}
        want = lambda k: not section or section == k            # noqa: E731
        if want("notify"):
            out["notify"] = alerts.public_notify(alerts.load_settings(conn)[1])
        if want("report"):
            out["report"] = reports.load_settings(conn)
        if want("storage"):
            out["storage"] = dict(storage.load_settings(conn), limits=storage.LIMITS, views=list(storage.VIEWS))
        if want("tickets"):
            t = tickets.public_settings(tickets.load_settings(conn))
            t.pop("options", None)
            out["tickets"] = t
        if want("oncall"):
            out["oncall"] = [{k: r.get(k) for k in ("id", "name", "role", "contact", "username", "note", "now")} for r in tickets.list_oncall(conn)]
            for r, x in zip(out["oncall"], tickets.list_oncall(conn)):
                r["start"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(x["start"])) if x["start"] else ""
                r["end"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(x["end"])) if x["end"] else ""
        if want("groups"):
            gs = grp.list_groups(conn)
            pth = grp.paths(gs)
            mem = {}
            for r in conn.execute("SELECT group_id, username, level FROM group_members"):
                mem.setdefault(r[0], []).append({"username": r[1], "level": r[2]})
            srv = {}
            for s in mdb.list_servers(conn):
                srv.setdefault(s.get("group_id"), []).append(s["id"])
            out["groups"] = [{"id": g["id"], "name": g["name"], "path": pth.get(g["id"], g["name"]), "parent_id": g["parent_id"],
                              "note": g.get("note", ""), "members": mem.get(g["id"], []), "servers": srv.get(g["id"], [])} for g in gs]
        if want("users"):
            out["users"] = [dict(r) for r in conn.execute(
                "SELECT username, role, enabled, note, email, auth_source, all_groups, totp_enabled AS totp, last_login FROM users ORDER BY username")]
        if want("branding"):
            b = branding.load(conn)
            b["logo_set"] = bool(b.pop("logo", ""))
            out["branding"] = b
        if want("security"):
            out["security"] = mfa.load_policy(conn)
        if want("terminal"):
            out["terminal"] = terminal.load_settings(conn)
        return out
    finally:
        conn.close()


def device_settings(a, old, secrets):
    """AI proposal arguments (+ dialog secrets) → device settings for clean_device; unspecified fields keep old ones."""
    old = dict(old or {})
    oh = old.get("http") or {}
    v = {"snmp_on": a.get("snmp_on", old.get("snmp_on", False)), "community": secrets.get("community", ""),
         "probe": a.get("probe", old.get("probe", "")), "template": a.get("template", old.get("template", "")),
         "ping": a.get("ping", old.get("ping", False)), "tcp": a.get("tcp_ports", old.get("tcp", [])),
         "http_base": a.get("http_base", old.get("http_base", "")), "dns": a.get("dns_name", old.get("dns", "")),
         "ntp": a.get("ntp", old.get("ntp", False))}
    url = a.get("http_url", oh.get("url", ""))
    v["http"] = {"url": url, "status": a.get("http_status", oh.get("status", 0)), "keyword": a.get("http_keyword", oh.get("keyword", "")),
                 "verify": a.get("http_verify", oh.get("verify", True))} if url else {}
    om = old.get("modbus") or {}
    if "modbus_port" in a or "modbus_unit" in a or om:
        v["modbus"] = {"port": a.get("modbus_port", om.get("port", 502)), "unit": a.get("modbus_unit", om.get("unit", 1))}
    oa = old.get("auth") or {}
    user = a.get("auth_user", oa.get("user", ""))
    v["auth"] = {"user": user, "password": secrets.get("password", "")} if user else {}
    od = old.get("db") or {}
    eng = a.get("db_engine") or od.get("engine")
    if eng:                                                              # 1.6.7 database monitor
        e = dbtemplates.engine(str(eng))
        if not e:
            raise mdb.ValidationError("未知的数据库类型：%s（可选：%s）" % (eng, ", ".join(x["id"] for x in dbtemplates.ENGINES)))
        port = a.get("db_port") or (od.get("port") if od.get("engine") == eng else 0) or e.get("port") or 0
        v["db"] = {"engine": e["id"], "proto": e["proto"], "port": port,
                   "user": a.get("db_user", od.get("user", "")), "password": secrets.get("db_password", ""),
                   "database": a.get("db_database", od.get("database", "")), "tls": a.get("db_tls", od.get("tls", bool(e.get("tls")))),
                   "scheme": e.get("scheme", "")}
        if not a.get("template") and not old.get("template"):
            v["template"] = dbtemplates.template_id(e["id"])
        host = a.get("host") or old.get("_host") or ""
        if e["proto"] == "http" and not v.get("http_base") and port and host:
            sch = "https" if v["db"]["tls"] or int(port) == 443 else "http"
            v["http_base"] = "%s://%s%s" % (sch, host, "" if int(port) in (80, 443) else ":%s" % port)
        if e["proto"] in ("http", "command") and not v.get("tcp") and port:
            v["tcp"] = [int(port)]
    for k, src in (("items_on", "items_on"), ("thr", "thresholds")):     # 1.6.7 chosen metrics / per-object thresholds
        if src in a:
            v[k] = a[src]
    return v


def config_overview():
    conn = mdb.connect()
    try:
        servers = [{k: v for k, v in mdb.public_server(s).items() if k in ("id", "name", "conn_type", "host", "port", "user",
                    "jump", "enabled", "notify", "note", "snmp")} for s in mdb.list_servers(conn)]
        for s in servers:
            sn = s.get("snmp") or {}
            s["snmp"] = {k: v for k, v in sn.items() if k in ("probe", "vendor", "snmp_on", "template", "ping", "tcp", "http",
                                                            "http_base", "dns", "ntp", "modbus", "items_on", "thr")}
            if (sn.get("db") or {}).get("engine"):
                s["snmp"]["db"] = {k: v for k, v in sn["db"].items() if k in ("engine", "port", "user", "database", "tls")}
            if (sn.get("auth") or {}).get("user"):
                s["snmp"]["auth_user"] = sn["auth"]["user"]
            s["watch"] = mdb.watch_of(mdb.get_server(conn, s["id"]))
        cfg, _ = alerts.load_settings(conn)
        sites_ = [dict(r) for r in conn.execute("SELECT id, name, url, keyword, cert_warn, cert_crit, enabled FROM sites")]
        now = int(time.time())
        maint = [dict(r) for r in conn.execute("SELECT id, target, start, end, reason, created_by FROM maintenance "
                                               "WHERE end > ? ORDER BY start", (now,))]
        used = {mdb.snmp_of(s).get("template") for s in mdb.list_servers(conn)}
        tpls = [{k: t[k] for k in ("id", "name", "descr", "items", "builtin")} if not t["id"].startswith("db-") or t["id"] in used
                else {"id": t["id"], "name": t["name"], "builtin": t["builtin"], "item_keys": [i["key"] for i in t["items"]]}
                for t in mdb.list_templates(conn)]       # 1.6.7: unused database templates as a short list
    finally:
        conn.close()
    return {"servers": servers, "sites": sites_, "thresholds": {"defaults": cfg["defaults"], "overrides": cfg.get("overrides") or {}},
            "maintenance": maint, "templates": tpls}


def ai_stepup_ok(u):
    """1.6.8: whether the confirmation dialog can skip the code / passkey field (policy "none", or verified recently)."""
    conn = mdb.connect()
    try:
        ap = ai.approval(ai.load_settings(conn))
    finally:
        conn.close()
    if ap["verify"] == "none":
        return True
    return ap["verify"] == "session" and ai.stepup_valid(u["sid"])


def ai_notify(subject, lines):
    conn = mdb.connect()
    try:
        _, ncfg = alerts.load_settings(conn)
    finally:
        conn.close()
    if ncfg and ncfg.get("enabled"):
        alerts.send(ncfg, subject, lines, time.strftime("%d/%m/%Y %H:%M"))


def ai_needs_fresh(action_id):
    """1.6.2: stopping / rebooting a cloud server asks for the password / code again even inside the 10-minute window."""
    conn = mdb.connect()
    try:
        r = conn.execute("SELECT command, args FROM ai_actions WHERE id=?", (action_id,)).fetchone()
    finally:
        conn.close()
    if r and r["command"] != "cloud_action":                  # 1.6.3: accounts and two-factor policy
        try:
            return ai.needs_fresh(r["command"], json.loads(r["args"] or "{}"))
        except ValueError:
            return True
    if not r:
        return False
    try:
        return json.loads(r["args"] or "{}").get("action") in clouds.HIGH_RISK
    except ValueError:
        return True


ai.register(notify=lambda subject, lines: threading.Thread(target=ai_notify, args=(subject, lines), daemon=True).start())
ai.register(config=apply_config, get_config=config_overview, get_settings=settings_overview, get_auth_config=ai_auth_overview, test_auth=ai_auth_test)


SKILL_DIR = os.path.join(mdb.BASE_DIR, "integrations", "opspulse-skill")


def agent_skill_zip(host):
    """The skill folder as a zip (SKILL.md inside one folder), with this console's address filled in."""
    import io
    import zipfile
    if not os.path.isdir(SKILL_DIR):
        raise HttpError(404, "安装目录中没有 integrations/opspulse-skill（请用新版安装脚本升级）")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(SKILL_DIR):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for f in sorted(files):
                full = os.path.join(root, f)
                z.write(full, os.path.join("opspulse", os.path.relpath(full, SKILL_DIR)))
        if re.match(r"^[A-Za-z0-9.:\[\]-]{1,200}$", host):
            z.writestr("opspulse/config.example.env",
                       "# 复制为 config.env（或设为环境变量）。令牌在控制台“AI 接入”新建，不要提交到代码仓库。\n"
                       "MONITOR_URL=https://%s\nMONITOR_TOKEN=opk_xxxxxxxxxxxx_xxxxxxxx\n" % host)
    return buf.getvalue()


def start_tool_job(tool, action, servers=None):
    """2.48: install / uninstall an optional tool or dependency in the background."""
    job = "tool:" + tool
    with SEC_LOCK:
        if job in SEC_JOBS:
            return False, "这项操作正在进行"
        if len(SEC_JOBS) >= 4:
            return False, "同时进行的任务较多，请稍后"
        SEC_JOBS.add(job)

    def work():
        try:
            res = secscan.manage_tool(tool, action, servers)
            if not isinstance(res, dict):
                res = {"ok": False, "msg": "未知结果"}
        except Exception as e:
            res = {"ok": False, "msg": "%s: %s" % (type(e).__name__, str(e)[:300])}
        try:
            secscan.save_tool_job(tool, action, res)
        except Exception as e:
            print("security tool job save error:", e, flush=True)
        finally:
            with SEC_LOCK:
                SEC_JOBS.discard(job)
    threading.Thread(target=work, daemon=True).start()
    return True, job


def start_scan_job(kind, server, aid):
    """Start a security scan in the background. Returns (True, job) or (False, reason)."""
    job = kind if kind in ("exposure", "kev", "db", "node") else "%s:%s" % (kind, aid)
    with SEC_LOCK:
        if job in SEC_JOBS:
            return False, "这项扫描正在进行"
        if len(SEC_JOBS) >= 4:
            return False, "同时进行的扫描较多，请稍后"
        SEC_JOBS.add(job)

    def work():
        try:
            if kind == "kev":
                secscan.refresh_kev(force=True)
            elif kind == "db":
                secscan.update_db()
            elif kind == "node":
                secscan.node_status(refresh=True)
            else:
                secscan.scan(server, kind)
        except Exception as e:
            print("security scan error:", e, flush=True)
        finally:
            with SEC_LOCK:
                SEC_JOBS.discard(job)
    threading.Thread(target=work, daemon=True).start()
    return True, job


BASELINE_ALL = {"total": 0, "done": 0, "failed": 0, "started": 0}


def start_baseline_all(workers=2):
    """2.52.1：“全部重新检查”改为一个后台批任务，按 2 路并发逐台跑基线。
    原来前端同时为每台服务器各发一个请求，超过 4 个并发上限的全部被拒（429），页面却提示“已开始”，大多数服务器其实没查。"""
    job = "baseline:all"
    with SEC_LOCK:
        if job in SEC_JOBS:
            return False, "全部重新检查正在进行（%d / %d）" % (BASELINE_ALL["done"], BASELINE_ALL["total"])
        if len(SEC_JOBS) > 4 - workers:
            return False, "同时进行的扫描较多，请稍后"
        SEC_JOBS.add(job)
    conn = mdb.connect()
    try:
        todo = [s for s in mdb.list_servers(conn, enabled_only=True) if s["conn_type"] in baseline.SUPPORTED]
    finally:
        conn.close()
    BASELINE_ALL.update(total=len(todo), done=0, failed=0, started=int(time.time()))
    q_lock = threading.Lock()

    def worker():
        while True:
            with q_lock:
                if not todo:
                    return
                s = todo.pop(0)
            key = "baseline:" + s["id"]
            with SEC_LOCK:
                busy = key in SEC_JOBS
                if not busy:
                    SEC_JOBS.add(key)
            ok = True
            if not busy:                                   # 这台正被单独检查：不重复跑，计为完成
                try:
                    ok = bool((secscan.scan(s, "baseline").get("baseline") or {}).get("ok"))
                except Exception as e:  # noqa: BLE001
                    ok = False
                    print("baseline-all error:", s["id"], e, flush=True)
                finally:
                    with SEC_LOCK:
                        SEC_JOBS.discard(key)
            with q_lock:
                BASELINE_ALL["done"] += 1
                if not ok:
                    BASELINE_ALL["failed"] += 1

    def run():
        try:
            ts = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, workers))]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        finally:
            with SEC_LOCK:
                SEC_JOBS.discard(job)
    threading.Thread(target=run, daemon=True).start()
    return True, job


def agent_scan(kind, server, aid):
    if server is not None and (not server["enabled"] or (kind in ("lynis", "vuln") and server["conn_type"] not in ("ssh", "local"))):
        return False, "深度审计和漏洞扫描仅支持已启用的 Linux 服务器"
    return start_scan_job(kind, server, aid)


agentapi.register(config=apply_config, scan=agent_scan)


def watchdog():
    """Every minute: notify if the collector has stopped producing data (it cannot report itself).
    2.52: with several web replicas only the holder of the web_tasks lease runs the shared jobs (checks, AI
    inspections, notifications, log rules); local file cleanup still runs on every replica."""
    n = 0
    leader = ha.Leader("web_tasks", 150)
    while True:
        time.sleep(60)
        n += 1
        if n % 60 == 1:
            terminal.cleanup_logs()
            try:
                uploads.cleanup()
            except Exception as e:
                print("upload cleanup error:", e, flush=True)
        if not leader.held():
            continue
        try:
            alerts.watchdog_check()
        except Exception as e:
            print("watchdog error:", e, flush=True)
        autoai.tick()                                         # 2.50: 定时巡检、告警自动调查、合并通知补发（内部不抛异常）
        try:                                                  # 2.34: 日志保留清理与关键字规则
            conn = mdb.connect()
            try:
                logstore.ensure_schema(conn)
                logstore.trim(conn)
                logstore.run_rules(conn)
            finally:
                conn.close()
        except Exception as e:
            print("log store error:", e, flush=True)


def main():
    global SECRET
    if READER:
        SECRET = load_secret()
        host = os.environ.get("MONITOR_BIND", "127.0.0.1")
        server = ThreadedHTTPServer((host, PORT), Handler)
        print("webapp read worker listening on %s:%d" % (host, PORT), flush=True)
        server.serve_forever()
        return
    mdb.init_db()
    bootstrap_admin()
    conn = mdb.connect()
    try:
        ai.reset_stale(conn)
        uploads.reset_stale(conn)
        agentapi.reset_stale(conn)
        netdiscover.ensure_schema(conn)
        logstore.ensure_schema(conn)
    finally:
        conn.close()
    SECRET = load_secret()
    t = threading.Thread(target=watchdog, daemon=True)
    t.start()
    netdiscover.start_scheduler()
    host = os.environ.get("MONITOR_BIND", "127.0.0.1")
    server = ThreadedHTTPServer((host, PORT), Handler)
    print("webapp listening on %s:%d" % (host, PORT), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
