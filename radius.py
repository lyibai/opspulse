"""v2.17 sign-in against a RADIUS server (PAP, RFC 2865) - standard library only.

- Every request carries Message-Authenticator (RFC 3579 HMAC-MD5) as its first attribute, and by default the
  answer must carry a valid one too (BlastRADIUS / CVE-2024-3596 mitigation); the Response Authenticator is
  always checked.
- Access-Challenge (e.g. a one-time code from FortiAuthenticator / NPS with an OTP extension) is passed to the
  sign-in page, which asks the user for the answer and sends it back with the State attribute.
- Primary and backup servers, a few retries, a short timeout.
"""
import hashlib
import hmac
import json
import os
import socket
import struct

import monitor_db as mdb

META_KEY = "radius"
DEFAULTS = {"enabled": False, "servers": "", "secret": "", "nas_id": "monitor", "timeout": 5, "require_ma": True,
            "mfa": "require"}
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE = 1, 2, 3, 11
A_USER_NAME, A_USER_PASSWORD, A_REPLY_MESSAGE, A_STATE, A_NAS_ID, A_MSG_AUTH = 1, 2, 18, 24, 32, 80


class RadiusError(Exception):
    pass


def load(conn):
    cfg = dict(DEFAULTS)
    raw = mdb.get_meta(conn, META_KEY)
    if raw:
        try:
            cfg.update({k: v for k, v in json.loads(raw).items() if k in DEFAULTS})
        except ValueError:
            pass
    return cfg


def view(cfg):
    v = {k: cfg[k] for k in DEFAULTS if k != "secret"}
    v["secret_set"] = bool(cfg["secret"])
    return v


def save(conn, data):
    cfg = load(conn)
    for k in ("enabled", "require_ma"):
        if k in data:
            cfg[k] = bool(data[k])
    if "servers" in data:
        cfg["servers"] = str(data["servers"] or "").strip()[:300]
    if data.get("secret"):
        if len(str(data["secret"])) > 128:
            raise RadiusError("共享密钥太长")
        cfg["secret"] = str(data["secret"])
    if "nas_id" in data:
        cfg["nas_id"] = str(data["nas_id"] or "").strip()[:64] or "monitor"
    if "timeout" in data:
        try:
            cfg["timeout"] = max(1, min(30, int(data["timeout"])))
        except (TypeError, ValueError):
            raise RadiusError("超时时间无效")
    if "mfa" in data:
        cfg["mfa"] = "skip" if data["mfa"] == "skip" else "require"
    if cfg["enabled"] and (not servers(cfg) or not cfg["secret"]):
        raise RadiusError("请填写 RADIUS 服务器地址和共享密钥")
    mdb.set_meta(conn, META_KEY, json.dumps(cfg, ensure_ascii=False))
    conn.commit()
    return cfg


def servers(cfg):
    out = []
    for s in cfg["servers"].replace(",", " ").split():
        host, _, port = s.rpartition(":") if s.count(":") == 1 else (s, "", "")
        if not host:
            host, port = s, ""
        out.append((host, int(port) if port.isdigit() else 1812))
    return out


def _attr(t, v):
    if len(v) > 253:
        raise RadiusError("属性过长")
    return struct.pack("BB", t, len(v) + 2) + v


def _pap(password, secret, auth):
    p = password + b"\x00" * (-len(password) % 16 or (0 if password else 16))
    out, prev = b"", auth
    for i in range(0, len(p), 16):
        h = hashlib.md5(secret + prev).digest()
        block = bytes(a ^ b for a, b in zip(p[i:i + 16], h))
        out += block
        prev = block
    return out


def _parse_attrs(b):
    out, i = [], 0
    while i + 2 <= len(b):
        t, ln = b[i], b[i + 1]
        if ln < 2 or i + ln > len(b):
            raise RadiusError("RADIUS 应答格式无效")
        out.append((t, b[i + 2:i + ln]))
        i += ln
    return out


def build_request(cfg, username, password, state, ident, auth):
    secret = cfg["secret"].encode()
    pw = password.encode("utf-8")
    if len(pw) > 128:
        raise RadiusError("密码过长")
    attrs = (_attr(A_MSG_AUTH, b"\x00" * 16) + _attr(A_USER_NAME, username.encode("utf-8")) +
             _attr(A_USER_PASSWORD, _pap(pw, secret, auth)) + _attr(A_NAS_ID, cfg["nas_id"].encode("utf-8")) +
             (_attr(A_STATE, state) if state else b""))
    pkt = struct.pack("!BBH", ACCESS_REQUEST, ident, 20 + len(attrs)) + auth + attrs
    ma = hmac.new(secret, pkt, hashlib.md5).digest()
    return pkt[:22] + ma + pkt[38:]                       # Message-Authenticator is the first attribute (offset 20+2)


def check_reply(cfg, data, ident, auth):
    secret = cfg["secret"].encode()
    if len(data) < 20:
        raise RadiusError("RADIUS 应答过短")
    code, rid, ln = struct.unpack("!BBH", data[:4])
    if rid != ident or ln > len(data) or ln < 20:
        raise RadiusError("RADIUS 应答不匹配")
    data = data[:ln]
    if hashlib.md5(data[:4] + auth + data[20:] + secret).digest() != data[4:20]:
        raise RadiusError("RADIUS 应答校验失败（共享密钥不一致？）")
    attrs = _parse_attrs(data[20:])
    mas = [i for i, (t, _) in enumerate(attrs) if t == A_MSG_AUTH]
    if mas:
        off, i = 20, 0
        for idx, (t, v) in enumerate(attrs):
            if idx == mas[0]:
                break
            off += len(v) + 2
        zeroed = data[:4] + auth + data[20:off + 2] + b"\x00" * 16 + data[off + 18:]
        if not hmac.compare_digest(hmac.new(secret, zeroed, hashlib.md5).digest(), attrs[mas[0]][1]):
            raise RadiusError("RADIUS 应答的 Message-Authenticator 校验失败")
    elif cfg["require_ma"] and code in (ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE):
        raise RadiusError("RADIUS 应答缺少 Message-Authenticator（可在设置里关闭“要求应答签名”，但不建议）")
    return code, attrs


def authenticate(cfg, username, password, state=None):
    """Returns ("accept", msg, None) / ("reject", msg, None) / ("challenge", msg, state)."""
    if not username or not password:
        return "reject", "用户名或密码错误", None
    errors = []
    for host, port in servers(cfg):
        try:
            addr = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)[0]
        except OSError:
            errors.append("%s：无法解析" % host)
            continue
        s = socket.socket(addr[0], socket.SOCK_DGRAM)
        s.settimeout(cfg["timeout"])
        try:
            for _ in range(2):
                ident, auth = os.urandom(1)[0], os.urandom(16)
                s.sendto(build_request(cfg, username, password, state, ident, auth), addr[4])
                try:
                    while True:
                        data, _ = s.recvfrom(4096)
                        try:
                            code, attrs = check_reply(cfg, data, ident, auth)
                            break
                        except RadiusError as e:
                            if "不匹配" in str(e):
                                continue
                            raise
                except socket.timeout:
                    continue
                msg = " ".join(v.decode("utf-8", "replace") for t, v in attrs if t == A_REPLY_MESSAGE).strip()
                if code == ACCESS_ACCEPT:
                    return "accept", msg, None
                if code == ACCESS_CHALLENGE:
                    st = next((v for t, v in attrs if t == A_STATE), b"")
                    return "challenge", msg or "请输入验证码", st
                return "reject", msg or "用户名或密码错误", None
            errors.append("%s：无响应" % host)
        except RadiusError as e:
            errors.append("%s：%s" % (host, e))
        finally:
            s.close()
    raise RadiusError("RADIUS 认证失败：" + "；".join(errors or ["没有配置服务器"]))
