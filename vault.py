# -*- coding: utf-8 -*-
"""
1.6.3: encryption at rest for secrets kept in the database (cloud API keys, AI API key, notification webhooks and SMTP
password, single sign-on / LDAP / RADIUS secrets, SNMP community and device passwords, keys pasted into AI chats).

Authenticated encryption from the standard library (Python 3.6, no third-party package): a 256-bit master key, separate
encryption and MAC keys derived with HMAC-SHA256, a keystream from HMAC-SHA256 in counter mode over a random 128-bit
nonce, and an HMAC-SHA256 tag over version + nonce + ciphertext (encrypt-then-MAC, checked in constant time).
Values look like "enc1:<base64url>"; anything without that prefix is treated as an old plain value and returned as is,
so existing data keeps working and is sealed on its next save (and by migrate_meta() at start-up).

Master key: MONITOR_VAULT_KEY (64 hex characters) or the file vault.key next to the database (created once, mode 600).
Back it up with the database: without it the sealed secrets cannot be read (they would have to be entered again).
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import threading

PREFIX = "enc1:"
_lock = threading.Lock()
_keys = {}
_no_create = {}                               # key path -> reason: the database already holds sealed data


def refuse_create(reason):
    """Called by init_db when vault.key is missing but sealed values exist: never mint a new key then."""
    _no_create[key_path()] = reason


class VaultError(Exception):
    pass


def key_path():
    db = os.environ.get("MONITOR_DB") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitor.db")
    return os.path.join(os.path.dirname(os.path.abspath(db)), "vault.key")


def _master():
    env = os.environ.get("MONITOR_VAULT_KEY", "").strip()
    if env:
        try:
            k = binascii.unhexlify(env)
        except (binascii.Error, ValueError):
            raise VaultError("MONITOR_VAULT_KEY 必须是 64 个十六进制字符")
        if len(k) != 32:
            raise VaultError("MONITOR_VAULT_KEY 必须是 64 个十六进制字符")
        return k
    p = key_path()
    with _lock:
        if not os.path.isfile(p) and p in _no_create:
            raise VaultError(_no_create[p])
        if not os.path.isfile(p):
            k = os.urandom(32)
            try:
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(binascii.hexlify(k).decode("ascii"))
                return k
            except FileExistsError:            # another process created it first
                pass
        with open(p) as f:
            raw = f.read().strip()
    try:
        k = binascii.unhexlify(raw)
    except (binascii.Error, ValueError):
        raise VaultError("vault.key 已损坏")
    if len(k) != 32:
        raise VaultError("vault.key 已损坏")
    return k


def _subkeys():
    p = os.environ.get("MONITOR_VAULT_KEY", "") or key_path()
    if p not in _keys:
        m = _master()
        _keys[p] = (hmac.new(m, b"opspulse-vault-enc-v1", hashlib.sha256).digest(),
                    hmac.new(m, b"opspulse-vault-mac-v1", hashlib.sha256).digest())
    return _keys[p]


def _stream(k, nonce, n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hmac.new(k, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def seal(text):
    """str -> "enc1:…" (already sealed values and empty strings are returned unchanged)."""
    if text is None or text == "" or is_sealed(text):
        return text
    ek, mk = _subkeys()
    data = str(text).encode("utf-8")
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(data, _stream(ek, nonce, len(data))))
    tag = hmac.new(mk, b"v1" + nonce + ct, hashlib.sha256).digest()
    return PREFIX + base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii").rstrip("=")


def unseal(value):
    """"enc1:…" -> str; plain values pass through. Raises VaultError on a wrong key or tampering."""
    if not is_sealed(value):
        return value
    raw = value[len(PREFIX):]
    try:
        blob = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError):
        raise VaultError("加密数据已损坏")
    if len(blob) < 48:
        raise VaultError("加密数据已损坏")
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    ek, mk = _subkeys()
    if not hmac.compare_digest(tag, hmac.new(mk, b"v1" + nonce + ct, hashlib.sha256).digest()):
        raise VaultError("无法解密（vault.key 与加密时不同，或数据被改动）")
    return bytes(a ^ b for a, b in zip(ct, _stream(ek, nonce, len(ct)))).decode("utf-8")


def is_sealed(v):
    return isinstance(v, str) and v.startswith(PREFIX)


def seal_json(obj):
    return seal(json.dumps(obj, ensure_ascii=False, sort_keys=True))


def unseal_json(value, default=None):
    if not value:
        return default
    try:
        return json.loads(unseal(value))
    except ValueError:
        return default


def safe_unseal(value, default=""):
    """For readers that must keep working when a secret cannot be decrypted (it then counts as not set)."""
    try:
        return unseal(value)
    except VaultError:
        return default


# meta keys whose whole JSON value is sealed (transparent in monitor_db.get_meta / set_meta)
SEALED_META = ("ai", "notify_settings", "tickets", "sso", "ldap", "radius")
