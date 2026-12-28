#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Passkeys and security keys (WebAuthn / FIDO2), v2.4 — server side, standard library only (Python 3.6+).

  registration   verify clientDataJSON (type, challenge, origin) and authenticatorData (RP ID hash, flags),
                 take the credential public key (COSE). Attestation is not requested ("none"): we trust the
                 signed-in user who registers the key, as Google / Microsoft do for passkeys.
  authentication verify the assertion signature over authenticatorData || SHA-256(clientDataJSON),
                 signature counter (cloned-key detection), user presence, and user verification when required.

Algorithms: ES256 (ECDSA P-256, used by iPhone / Android / Windows Hello / most keys), RS256 (some Windows Hello),
EdDSA (Ed25519, some YubiKeys). Signature *verification* only — no secrets are handled here, so a plain
big-integer implementation is safe (no timing side channel to protect).
"""
import base64
import hashlib
import json
import secrets
import struct
import threading
import time

import monitor_db as mdb

RP_NAME = "OpsPulse"
CHALLENGE_TTL = 300
ALGS = (-7, -8, -257)            # ES256, EdDSA, RS256 — order = preference

_lock = threading.Lock()
_challenges = {}                 # challenge(b64url) -> {purpose, username, exp, rp_id}


class WebAuthnError(Exception):
    pass


# ------------------------------------------------------------------ encoding helpers
def b64u(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_dec(s):
    s = str(s or "")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        raise WebAuthnError("数据格式错误")


def cbor_decode(data):
    """Minimal CBOR decoder (RFC 8949): everything WebAuthn uses. Returns (value, bytes_consumed)."""
    def item(i):
        if i >= len(data):
            raise WebAuthnError("CBOR 数据不完整")
        ib = data[i]
        mt, ai = ib >> 5, ib & 0x1F
        i += 1
        if ai < 24:
            val = ai
        elif ai == 24:
            val = data[i]
            i += 1
        elif ai == 25:
            val = struct.unpack(">H", data[i:i + 2])[0]
            i += 2
        elif ai == 26:
            val = struct.unpack(">I", data[i:i + 4])[0]
            i += 4
        elif ai == 27:
            val = struct.unpack(">Q", data[i:i + 8])[0]
            i += 8
        else:
            raise WebAuthnError("不支持的 CBOR 编码")
        if mt == 0:
            return val, i
        if mt == 1:
            return -1 - val, i
        if mt == 2:
            if i + val > len(data):
                raise WebAuthnError("CBOR 数据不完整")
            return data[i:i + val], i + val
        if mt == 3:
            return data[i:i + val].decode("utf-8"), i + val
        if mt == 4:
            out = []
            for _ in range(val):
                v, i = item(i)
                out.append(v)
            return out, i
        if mt == 5:
            out = {}
            for _ in range(val):
                k, i = item(i)
                v, i = item(i)
                out[k] = v
            return out, i
        if mt == 6:
            return item(i)
        if mt == 7:
            return {20: False, 21: True, 22: None}.get(ai, None), i
        raise WebAuthnError("不支持的 CBOR 类型")
    return item(0)


# ------------------------------------------------------------------ signature verification
# P-256 (secp256r1)
_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_A = _P - 3
_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _inv(x, m):
    return pow(x, m - 2, m)          # m is prime (3.6 has no pow(x, -1, m))


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0]:
        if (p1[1] + p2[1]) % _P == 0:
            return None
        lam = (3 * p1[0] * p1[0] + _A) * _inv(2 * p1[1], _P) % _P
    else:
        lam = (p2[1] - p1[1]) * _inv(p2[0] - p1[0], _P) % _P
    x = (lam * lam - p1[0] - p2[0]) % _P
    return x, (lam * (p1[0] - x) - p1[1]) % _P


def _ec_mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _ec_add(out, pt)
        pt = _ec_add(pt, pt)
        k >>= 1
    return out


def _der_sig(sig):
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } → (r, s)."""
    try:
        if sig[0] != 0x30:
            raise ValueError
        i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7F)
        out = []
        for _ in range(2):
            if sig[i] != 0x02:
                raise ValueError
            ln = sig[i + 1]
            out.append(int.from_bytes(sig[i + 2:i + 2 + ln], "big"))
            i += 2 + ln
        return out[0], out[1]
    except (IndexError, ValueError):
        raise WebAuthnError("签名格式错误")


def verify_es256(x, y, msg, sig):
    q = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    if (q[1] * q[1] - (q[0] ** 3 + _A * q[0] + _B)) % _P != 0:
        return False                                  # not on the curve
    r, s = _der_sig(sig)
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = _inv(s, _N)
    pt = _ec_add(_ec_mul(z * w % _N, _G), _ec_mul(r * w % _N, q))
    return pt is not None and pt[0] % _N == r


_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def verify_rs256(n, e, msg, sig):
    n_int, e_int = int.from_bytes(n, "big"), int.from_bytes(e, "big")
    k = len(n.lstrip(b"\x00"))
    if len(sig) != k or n_int.bit_length() < 2048:
        return False
    em = pow(int.from_bytes(sig, "big"), e_int, n_int).to_bytes(k, "big")
    t = _SHA256_DIGESTINFO + hashlib.sha256(msg).digest()
    return em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


# Ed25519 (RFC 8032 reference arithmetic, verification only)
_EP = 2 ** 255 - 19
_EL = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * _inv(121666, _EP) % _EP
_EI = pow(2, (_EP - 1) // 4, _EP)


def _ed_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _EP
    b = (y1 + x1) * (y2 + x2) % _EP
    c = t1 * 2 * _ED * t2 % _EP
    d = z1 * 2 * z2 % _EP
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _EP, g * h % _EP, f * g % _EP, e * h % _EP


def _ed_mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        s >>= 1
    return q


def _ed_decompress(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _EP:
        return None
    x2 = (y * y - 1) * _inv(_ED * y * y + 1, _EP)
    x = pow(x2, (_EP + 3) // 8, _EP)
    if (x * x - x2) % _EP:
        x = x * _EI % _EP
    if (x * x - x2) % _EP:
        return None
    if (x & 1) != sign:
        x = _EP - x
    return x, y, 1, x * y % _EP


_EGY = 4 * _inv(5, _EP) % _EP
_EG = _ed_decompress(_EGY.to_bytes(32, "little"))


def verify_ed25519(pub, msg, sig):
    if len(sig) != 64:
        return False
    a = _ed_decompress(pub)
    r = _ed_decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _EL:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EL
    left = _ed_mul(s, _EG)
    right = _ed_add(r, _ed_mul(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % _EP == 0 and (left[1] * right[2] - right[1] * left[2]) % _EP == 0


def cose_info(cose):
    """Validate a COSE public key (dict) and return (alg, description)."""
    kty, alg = cose.get(1), cose.get(3)
    if kty == 2 and alg == -7 and cose.get(-1) == 1 and len(cose.get(-2, b"")) == 32 and len(cose.get(-3, b"")) == 32:
        return -7, "ES256"
    if kty == 3 and alg == -257 and cose.get(-1) and cose.get(-2):
        return -257, "RS256"
    if kty == 1 and alg == -8 and cose.get(-1) == 6 and len(cose.get(-2, b"")) == 32:
        return -8, "EdDSA"
    raise WebAuthnError("不支持的密钥类型（需要 ES256 / RS256 / EdDSA）")


def verify_signature(cose, msg, sig):
    alg, _ = cose_info(cose)
    if alg == -7:
        return verify_es256(cose[-2], cose[-3], msg, sig)
    if alg == -257:
        return verify_rs256(cose[-1], cose[-2], msg, sig)
    return verify_ed25519(cose[-2], msg, sig)


# ------------------------------------------------------------------ challenges
def new_challenge(purpose, username, rp_id):
    ch = b64u(secrets.token_bytes(32))
    now = time.time()
    with _lock:
        for k in [k for k, v in _challenges.items() if v["exp"] < now]:
            del _challenges[k]
        _challenges[ch] = {"purpose": purpose, "username": username, "rp_id": rp_id, "exp": now + CHALLENGE_TTL}
    return ch


def _take_challenge(ch, purpose):
    with _lock:
        v = _challenges.pop(ch, None)
    if not v or v["exp"] < time.time() or v["purpose"] != purpose:
        raise WebAuthnError("验证已超时，请重试")
    return v


# ------------------------------------------------------------------ client data / authenticator data
def _origin_ok(origin, rp_id):
    from urllib.parse import urlsplit
    u = urlsplit(origin or "")
    host = (u.hostname or "").lower()
    if host != rp_id:
        return False
    return u.scheme == "https" or (u.scheme == "http" and rp_id == "localhost")


def _client_data(raw, typ, purpose):
    try:
        cd = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise WebAuthnError("客户端数据格式错误")
    if cd.get("type") != typ:
        raise WebAuthnError("客户端数据类型错误")
    ch = _take_challenge(cd.get("challenge", ""), purpose)
    if not _origin_ok(cd.get("origin"), ch["rp_id"]):
        raise WebAuthnError("来源网址不匹配（%s）" % str(cd.get("origin"))[:80])
    return ch


def _auth_data(ad, rp_id):
    if len(ad) < 37:
        raise WebAuthnError("认证器数据过短")
    if ad[:32] != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("RP ID 不匹配")
    flags = ad[32]
    return {"up": bool(flags & 0x01), "uv": bool(flags & 0x04), "be": bool(flags & 0x08), "bs": bool(flags & 0x10),
            "at": bool(flags & 0x40), "count": struct.unpack(">I", ad[33:37])[0], "rest": ad[37:]}


# ------------------------------------------------------------------ options for the browser
def registration_options(username, rp_id, existing_ids):
    return {
        "challenge": new_challenge("register", username, rp_id),
        "rp": {"id": rp_id, "name": RP_NAME},
        "user": {"id": b64u(hashlib.sha256(("monitor-user:" + username).encode()).digest()[:16]),
                 "name": username, "displayName": username},
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in ALGS],
        "authenticatorSelection": {"residentKey": "preferred", "requireResidentKey": False, "userVerification": "preferred"},
        "excludeCredentials": [{"type": "public-key", "id": c} for c in existing_ids],
        "attestation": "none",
        "timeout": CHALLENGE_TTL * 1000,
    }


def authentication_options(purpose, username, rp_id, allow_ids, uv):
    return {
        "challenge": new_challenge(purpose, username, rp_id),
        "rpId": rp_id,
        "allowCredentials": [{"type": "public-key", "id": c} for c in allow_ids],
        "userVerification": uv,
        "timeout": CHALLENGE_TTL * 1000,
    }


# ------------------------------------------------------------------ registration / authentication
def finish_registration(cred, username):
    """Verify a navigator.credentials.create() result. Returns the record to store."""
    resp = (cred or {}).get("response") or {}
    ch = _client_data(b64u_dec(resp.get("clientDataJSON")), "webauthn.create", "register")
    if ch["username"] != username:
        raise WebAuthnError("验证会话不匹配，请重试")
    att, _ = cbor_decode(b64u_dec(resp.get("attestationObject")))
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes):
        raise WebAuthnError("注册数据格式错误")
    ad = _auth_data(att["authData"], ch["rp_id"])
    if not ad["up"] or not ad["at"]:
        raise WebAuthnError("认证器未确认用户在场")
    rest = ad["rest"]
    if len(rest) < 18:
        raise WebAuthnError("注册数据不完整")
    cid_len = struct.unpack(">H", rest[16:18])[0]
    cred_id = rest[18:18 + cid_len]
    cose_raw = rest[18 + cid_len:]
    cose, used = cbor_decode(cose_raw)
    cose_raw = cose_raw[:used]                     # extensions (ED flag) may follow the key
    if not isinstance(cose, dict):
        raise WebAuthnError("公钥格式错误")
    alg, alg_name = cose_info(cose)
    if b64u(cred_id) != cred.get("id"):
        raise WebAuthnError("凭据 ID 不一致")
    transports = [t for t in (cred.get("transports") or []) if t in ("usb", "nfc", "ble", "internal", "hybrid", "smart-card")]
    return {"id": b64u(cred_id), "public_key": b64u(cose_raw),
            "cose": cose, "alg": alg, "alg_name": alg_name, "sign_count": ad["count"], "uv": ad["uv"],
            "backup": ad["be"], "transports": transports, "rp_id": ch["rp_id"]}


def store_credential(conn, username, rec, name):
    now = int(time.time())
    kind = "passkey" if rec["backup"] or "internal" in rec["transports"] or "hybrid" in rec["transports"] else "key"
    conn.execute("INSERT INTO webauthn_credentials(id, username, public_key, alg, sign_count, name, transports, kind, "
                 "rp_id, created_at, last_used) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
                 (rec["id"], username, rec["public_key"], rec["alg"], rec["sign_count"], name[:60],
                  ",".join(rec["transports"]), kind, rec["rp_id"], now))


def finish_authentication(conn, cred, purpose, require_uv, username=None):
    """Verify a navigator.credentials.get() result. Returns (username, credential row). Updates the counter."""
    resp = (cred or {}).get("response") or {}
    cd_raw = b64u_dec(resp.get("clientDataJSON"))
    ch = _client_data(cd_raw, "webauthn.get", purpose)
    row = conn.execute("SELECT * FROM webauthn_credentials WHERE id=?", (str(cred.get("id", "")),)).fetchone()
    if not row:
        raise WebAuthnError("这个通行密钥未在本系统登记（可能已被删除）")
    if ch["username"] and row["username"] != ch["username"]:
        raise WebAuthnError("通行密钥不属于当前账号")
    if username and row["username"] != username:
        raise WebAuthnError("通行密钥不属于当前账号")
    if row["rp_id"] != ch["rp_id"]:
        raise WebAuthnError("通行密钥是在其他网址下登记的")
    ad_raw = b64u_dec(resp.get("authenticatorData"))
    ad = _auth_data(ad_raw, ch["rp_id"])
    if not ad["up"]:
        raise WebAuthnError("认证器未确认用户在场")
    if require_uv and not ad["uv"]:
        raise WebAuthnError("该密钥未验证你的身份（PIN / 指纹 / 面容），不能用于免密码登录")
    cose, _ = cbor_decode(b64u_dec(row["public_key"]))
    msg = ad_raw + hashlib.sha256(cd_raw).digest()
    if not verify_signature(cose, msg, b64u_dec(resp.get("signature"))):
        raise WebAuthnError("签名校验失败")
    if ad["count"] and row["sign_count"] and ad["count"] <= row["sign_count"]:
        raise WebAuthnError("签名计数异常：该安全密钥可能已被复制，已拒绝")
    conn.execute("UPDATE webauthn_credentials SET sign_count=?, last_used=? WHERE id=?",
                 (ad["count"], int(time.time()), row["id"]))
    return row["username"], row


def user_credentials(conn, username):
    return [dict(r) for r in conn.execute(
        "SELECT id, name, kind, alg, transports, rp_id, created_at, last_used FROM webauthn_credentials WHERE username=? "
        "ORDER BY created_at", (username,))]


def site_ids(conn, username, rp_id):
    """2.52.6: a passkey only works at the address (rp_id) it was registered at. Returns (ids usable here,
    other addresses the account has passkeys for)."""
    creds = user_credentials(conn, username)
    return ([c["id"] for c in creds if c["rp_id"] == rp_id],
            sorted({c["rp_id"] for c in creds if c["rp_id"] != rp_id}))


def elsewhere_msg(rp_id, others):
    return ("这个账号的通行密钥是在 %s 下登记的，在当前网址 %s 不能使用。请从原网址登录，或改用验证码 / 恢复码；"
            "登录后可在“个人设置 → 二次验证与通行密钥”为当前网址再添加一个。" % ("、".join(others[:3]), rp_id))
