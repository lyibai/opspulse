#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Two-step verification (v2.3): TOTP per RFC 6238 — works with Microsoft Authenticator, Google Authenticator,
Authy and other authenticator apps (SHA-1, 6 digits, 30 s — the settings every app supports).

  policy        off | optional | admins | all      (meta "security"; default "all" = everyone must use it)
  per user      users.totp_secret / totp_enabled / totp_last (replay guard) / totp_recovery (hashed one-time codes)
                users.totp_pending holds a secret during enrolment until the first code is confirmed

Standard library only, Python 3.6 compatible.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from urllib.parse import quote

import monitor_db as mdb
import vault

ISSUER = "OpsPulse"
DIGITS = 6
PERIOD = 30
WINDOW = 1                    # accept one step before / after (clock drift up to ±30 s)
RECOVERY_COUNT = 8
POLICIES = ("off", "optional", "admins", "all")
DEFAULT_SECURITY = {"mfa": "all", "new_device_notify": True}
RE_CODE = re.compile(r"^\d{6}$")
RE_RECOVERY = re.compile(r"^[a-z0-9]{5}-?[a-z0-9]{5}$")


# ------------------------------------------------------------------ settings
def load_policy(conn):
    raw = mdb.get_meta(conn, "security")
    cfg = dict(DEFAULT_SECURITY)
    if raw:
        try:
            cfg.update({k: v for k, v in json.loads(raw).items() if k in DEFAULT_SECURITY})
        except ValueError:
            pass
    if cfg["mfa"] not in POLICIES:
        cfg["mfa"] = DEFAULT_SECURITY["mfa"]
    return cfg


def required_for(policy, role):
    return policy == "all" or (policy == "admins" and role == "admin")


def allowed(policy):
    return policy != "off"


# ------------------------------------------------------------------ TOTP
def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret):
    s = secret.upper().replace(" ", "")
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret, step):
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    num = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % (10 ** DIGITS)).zfill(DIGITS)


def check_code(secret, code, last_step=0, now=None):
    """Return the matched time step (> last_step, so a code cannot be reused) or None."""
    code = re.sub(r"\s", "", str(code or ""))
    if not secret or not RE_CODE.match(code):
        return None
    cur = int((now if now is not None else time.time()) // PERIOD)
    for step in range(cur - WINDOW, cur + WINDOW + 1):
        if step > (last_step or 0) and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def otpauth_uri(username, secret, site=""):
    label = "%s:%s" % (ISSUER, username + ("@" + site if site else ""))
    return "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d" % (
        quote(label, safe=""), secret, quote(ISSUER, safe=""), DIGITS, PERIOD)


def pretty_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


# ------------------------------------------------------------------ recovery codes
def new_recovery_codes():
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"           # no 0/o/1/l/i
    codes = ["".join(secrets.choice(alphabet) for _ in range(10)) for _ in range(RECOVERY_COUNT)]
    return [c[:5] + "-" + c[5:] for c in codes]


def _hash_recovery(code):
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def hash_recovery_codes(codes):
    return json.dumps([_hash_recovery(c) for c in codes])


def use_recovery_code(stored_json, code):
    """Return the remaining JSON if `code` matches one unused code, else None."""
    code = re.sub(r"\s", "", str(code or "")).lower()
    if not RE_RECOVERY.match(code):
        return None
    try:
        hashes = json.loads(stored_json or "[]")
    except ValueError:
        return None
    h = _hash_recovery(code)
    for i, x in enumerate(hashes):
        if hmac.compare_digest(x, h):
            return json.dumps(hashes[:i] + hashes[i + 1:])
    return None


def recovery_left(stored_json):
    try:
        return len(json.loads(stored_json or "[]"))
    except ValueError:
        return 0


# ------------------------------------------------------------------ verification against a user row
def passkey_count(conn, username):
    return conn.execute("SELECT COUNT(*) FROM webauthn_credentials WHERE username=?", (username,)).fetchone()[0]


def factors(conn, row):
    """Second factors a user has: {"totp": bool, "passkeys": n}; enrolled = either."""
    n = passkey_count(conn, row["username"])
    return {"totp": bool(row["totp_enabled"]), "passkeys": n, "enrolled": bool(row["totp_enabled"]) or n > 0}


def ensure_recovery_codes(conn, row):
    """Give a user recovery codes when they register their first second factor. Returns new codes or None."""
    if recovery_left(row["totp_recovery"]) > 0:
        return None
    codes = new_recovery_codes()
    conn.execute("UPDATE users SET totp_recovery=? WHERE username=?", (hash_recovery_codes(codes), row["username"]))
    return codes


def verify_user(conn, row, code):
    """Check a TOTP or recovery code for an enrolled user and record its use.
    Returns 'totp', 'recovery' or None. Caller commits."""
    if not row:
        return None
    step = check_code(vault.safe_unseal(row["totp_secret"]), code, row["totp_last"]) if row["totp_enabled"] else None   # 1.6.3: sealed
    if step:
        conn.execute("UPDATE users SET totp_last=? WHERE username=?", (step, row["username"]))
        return "totp"
    rest = use_recovery_code(row["totp_recovery"], code)
    if rest is not None:
        conn.execute("UPDATE users SET totp_recovery=? WHERE username=?", (rest, row["username"]))
        return "recovery"
    return None


def start_enrolment(conn, username, site=""):
    """Create a pending secret; returns what the page needs to show (QR + manual key)."""
    import qr
    secret = new_secret()
    conn.execute("UPDATE users SET totp_pending=? WHERE username=?", (vault.seal(secret), username))
    uri = otpauth_uri(username, secret, site)
    return {"secret": pretty_secret(secret), "uri": uri, "qr_svg": qr.svg(uri, scale=5), "issuer": ISSUER,
            "account": username + ("@" + site if site else "")}


def disable_totp(conn, username):
    """Remove only the authenticator app (passkeys and recovery codes stay)."""
    conn.execute("UPDATE users SET totp_secret='', totp_enabled=0, totp_last=0, totp_pending='', "
                 "session_ver=session_ver+1 WHERE username=?", (username,))


def finish_enrolment(conn, row, code):
    """Confirm the pending secret with a code. Returns the new recovery codes or None. Caller commits."""
    pending = vault.safe_unseal(row["totp_pending"])
    step = check_code(pending, code)
    if not pending or not step:
        return None
    codes = new_recovery_codes()
    conn.execute("UPDATE users SET totp_secret=?, totp_enabled=1, totp_last=?, totp_pending='', totp_recovery=?, "
                 "session_ver=session_ver+1 WHERE username=?",
                 (vault.seal(pending), step, hash_recovery_codes(codes), row["username"]))
    return codes


def clear(conn, username):
    """Remove every second factor (authenticator app, passkeys, recovery codes) of an account."""
    conn.execute("DELETE FROM webauthn_credentials WHERE username=?", (username,))
    conn.execute("UPDATE users SET totp_secret='', totp_enabled=0, totp_last=0, totp_pending='', totp_recovery='[]', "
                 "session_ver=session_ver+1 WHERE username=?", (username,))
    conn.execute("DELETE FROM meta WHERE k=?", (RESET_KEY + username,))     # 1.6.8: request handled


# ------------------------------------------------------------------ 1.6.8: lost factor, no recovery codes
RESET_KEY = "mfa_reset_req:"
RESET_EVERY = 3600            # one request per account per hour
GRACE = 900                   # after a second factor was just proven / added: own factors need only the password
_grace = {}                   # session id -> expiry (in memory: a restart simply ends the window)


def grace_mark(sid):
    now = time.time()
    _grace[sid] = now + GRACE
    for k in [k for k, v in _grace.items() if v < now]:
        _grace.pop(k, None)


def grace_left(sid):
    return max(0, int(_grace.get(sid, 0) - time.time()))


def reset_requested(conn, username):
    """Time of an open "please reset my two-step verification" request (0 = none)."""
    v = conn.execute("SELECT v FROM meta WHERE k=?", (RESET_KEY + username,)).fetchone()
    try:
        return int(json.loads(v[0]).get("at") or 0) if v else 0
    except (ValueError, AttributeError, TypeError):
        return 0


def request_reset(conn, username, ip, device):
    """Record a reset request (the account proved its password). Returns (recorded, seconds to wait). Caller commits."""
    at = reset_requested(conn, username)
    now = int(time.time())
    if at and now - at < RESET_EVERY:
        return False, RESET_EVERY - (now - at)
    conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)",
                 (RESET_KEY + username, json.dumps({"at": now, "ip": ip, "device": device}, ensure_ascii=False)))
    return True, 0
