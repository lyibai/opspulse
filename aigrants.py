# -*- coding: utf-8 -*-
"""
1.6.2: "confirm once" for the AI assistant's platform changes.

After an administrator approves a change and chooses to remember it, later requests for the same kind of work run
without another confirmation card:

  fingerprint = tool + normalised arguments
      free text (reason, note, description, title, comment, ...) is ignored, other strings are kept (trimmed, lower
      case), numbers become "#" - so the same tool on the same object with different numbers (a threshold 85 -> 90,
      a refresh 2 s -> 3 s, the same twin site with moved racks) matches; another object, another tool or another
      scope does not.

  scope    session        until the administrator's sign-in session ends
           day            until midnight (server time)
           persistent     until a date the administrator picks (1-30 days)

Never remembered (always one confirmation each): deletions, sign-in / authorisation changes, anything with a risk
note on its card, requests from which password-like fields were dropped, and terminal commands (they are not platform
changes). A fingerprint that failed or was rejected after its grant was made stops being remembered. Grants belong to
one administrator; another account never uses them. Every automatic run is written to ai_actions with dedup_of = the
action the administrator approved, and to the audit log.

Standard library only.
"""
import hashlib
import json
import time

SCOPES = ("session", "day", "persistent")
MAX_DAYS = 30
FREE_TEXT = {"reason", "note", "description", "title", "subtitle", "comment", "resolution", "body", "name", "descr",
             "ticker", "summary", "message", "label"}
NEVER = {"cloud_action", "configure_cloud_account", "delete_server", "delete_site", "delete_template", "configure_login_provider", "configure_ldap",
         "configure_radius", "set_login_policy", "set_user_login",
         "configure_notifications", "configure_ticket_integration", "manage_user", "set_security_policy", "set_terminal"}   # 1.6.3: credentials, access
SCOPE_LABEL = {"session": "本次登录期间", "day": "今天", "persistent": "到 %s"}


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS ai_grants (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, tool TEXT NOT NULL, fingerprint TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL, sid TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, source_action INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0,
        last_used INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0, revoked_by TEXT NOT NULL DEFAULT '')""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_grants_fp ON ai_grants(username, fingerprint)")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(ai_actions)").fetchall()]
    for col, ddl in (("fingerprint", "TEXT NOT NULL DEFAULT ''"), ("dedup_of", "INTEGER NOT NULL DEFAULT 0"),
                     ("grant_id", "INTEGER NOT NULL DEFAULT 0")):
        if col not in cols:
            conn.execute("ALTER TABLE ai_actions ADD COLUMN %s %s" % (col, ddl))


def _norm(v, key=""):
    if key in FREE_TEXT:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return "#"
    if isinstance(v, str):
        return v.strip().lower()
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {k: _norm(x, k) for k, x in sorted(v.items()) if k not in FREE_TEXT}
    return None


def fingerprint(tool, args):
    body = json.dumps(_norm(args or {}), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return tool + "|" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:32]


def can_remember(tool, risk="", dropped=None):
    """Whether this request may be covered by a grant (and offered "remember" on its card)."""
    return tool not in NEVER and not risk and not dropped


def _expiry(scope, days, now):
    if scope == "session":
        return now + 12 * 3600                       # ends earlier when the session ends (checked by sid)
    if scope == "day":
        lt = time.localtime(now)
        return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + 1, 0, 0, 0, 0, 0, -1)))
    d = max(1, min(MAX_DAYS, int(days or 7)))
    return now + d * 86400


def create(conn, username, tool, fp, scope, days, sid, source_action, summary=""):
    if scope not in SCOPES:
        raise ValueError("scope")
    now = int(time.time())
    exp = _expiry(scope, days, now)
    cur = conn.execute("INSERT INTO ai_grants(username, tool, fingerprint, summary, scope, sid, created_at, expires_at, "
                       "source_action) VALUES(?,?,?,?,?,?,?,?,?)",
                       (username, tool, fp, str(summary)[:200], scope, sid if scope == "session" else "", now, exp,
                        int(source_action or 0)))
    return {"id": cur.lastrowid, "scope": scope, "expires_at": exp}


def _session_alive(conn, sid):
    try:
        r = conn.execute("SELECT 1 FROM sessions WHERE id=? AND revoked=0 AND expires>?", (sid, int(time.time()))).fetchone()
        return bool(r)
    except Exception:
        return True                                   # no session table here: the 12-hour limit still applies


def match(conn, username, tool, fp, sid, now=None):
    """A valid grant for this administrator and fingerprint, or None."""
    now = int(now or time.time())
    for g in conn.execute("SELECT * FROM ai_grants WHERE username=? AND fingerprint=? AND revoked_at=0 AND expires_at>? "
                          "ORDER BY id DESC", (username, fp, now)).fetchall():
        g = dict(g)
        if g["scope"] == "session" and (g["sid"] != sid or not _session_alive(conn, sid)):
            continue
        # a failure or rejection of this kind of work since the grant was made ends it
        bad = conn.execute("SELECT 1 FROM ai_actions WHERE username=? AND fingerprint=? AND status IN ('failed','rejected') "
                           "AND COALESCE(decided_at, created_at) >= ? LIMIT 1", (username, fp, g["created_at"])).fetchone()
        if bad:
            revoke(conn, username, g["id"], "system")
            continue
        return g
    return None


def used(conn, gid):
    conn.execute("UPDATE ai_grants SET uses=uses+1, last_used=? WHERE id=?", (int(time.time()), gid))


def block(conn, username, fp, who="system"):
    """End every grant of this fingerprint (after a failure or a rejection)."""
    return conn.execute("UPDATE ai_grants SET revoked_at=?, revoked_by=? WHERE username=? AND fingerprint=? AND revoked_at=0",
                        (int(time.time()), who, username, fp)).rowcount


def revoke(conn, username, gid=None, who=None):
    """Revoke one grant (gid) or all of this administrator's grants (gid None)."""
    now = int(time.time())
    if gid is None:
        return conn.execute("UPDATE ai_grants SET revoked_at=?, revoked_by=? WHERE username=? AND revoked_at=0",
                            (now, who or username, username)).rowcount
    return conn.execute("UPDATE ai_grants SET revoked_at=?, revoked_by=? WHERE id=? AND username=? AND revoked_at=0",
                        (now, who or username, int(gid), username)).rowcount


def list_active(conn, username, now=None):
    now = int(now or time.time())
    return [dict(r) for r in conn.execute("SELECT id, tool, summary, scope, created_at, expires_at, uses, last_used, "
                                          "source_action FROM ai_grants WHERE username=? AND revoked_at=0 AND expires_at>? "
                                          "ORDER BY id DESC", (username, now)).fetchall()]


def scope_text(g, lang="zh"):
    if lang == "en":
        if g["scope"] == "session":
            return "this sign-in session"
        if g["scope"] == "day":
            return "today"
        return "until " + time.strftime("%d/%m/%Y", time.localtime(g["expires_at"]))
    if g["scope"] == "persistent":
        return SCOPE_LABEL["persistent"] % time.strftime("%d/%m/%Y", time.localtime(g["expires_at"]))
    return SCOPE_LABEL[g["scope"]]
