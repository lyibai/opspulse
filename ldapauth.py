"""v2.17 sign-in against Active Directory / LDAP (standard library only: a minimal LDAPv3 client).

- LDAPS (636) or StartTLS (389) with certificate checks (a private CA certificate can be pasted in);
  plain LDAP is allowed for labs only and is marked as unsafe in the settings page.
- With a service account the user is found by sAMAccountName / userPrincipalName (or uid for OpenLDAP) and then
  authenticated by binding as that user; without one the user binds directly as name@UPN-suffix.
- Filters are built as BER structures, never from strings, so a user name cannot inject filter syntax.
- Optional group mapping: members (also nested, AD "in chain" rule) of the administrator / viewer groups get that
  role; with "auto create" an account is created on first sign-in.
"""
import json
import secrets
import socket
import ssl
import time

import monitor_db as mdb

META_KEY = "ldap"
DEFAULTS = {"enabled": False, "servers": "", "security": "ldaps", "verify_tls": True, "ca_cert": "", "base_dn": "",
            "bind_dn": "", "bind_password": "", "login_attr": "sAMAccountName", "upn_suffix": "", "auto_create": False,
            "admin_group": "", "viewer_group": "", "sync_role": True, "mfa": "require", "timeout": 8}
LOGIN_ATTRS = ("sAMAccountName", "userPrincipalName", "uid", "mail")
LIMITS = {"servers": 400, "ca_cert": 8000, "base_dn": 300, "bind_dn": 300, "bind_password": 200, "upn_suffix": 100,
          "admin_group": 400, "viewer_group": 400}
IN_CHAIN = "1.2.840.113556.1.4.1941"
STARTTLS_OID = "1.3.6.1.4.1.1466.20037"


class LDAPError(Exception):
    pass


# ------------------------------------------------------------------ settings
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
    v = {k: cfg[k] for k in DEFAULTS if k != "bind_password"}
    v["bind_password_set"] = bool(cfg["bind_password"])
    return v


def save(conn, data):
    cfg = load(conn)
    for k in ("enabled", "verify_tls", "auto_create", "sync_role"):
        if k in data:
            cfg[k] = bool(data[k])
    for k, n in LIMITS.items():
        if k in data:
            v = str(data[k] or "").strip()
            if len(v) > n:
                raise LDAPError("%s 太长" % k)
            if k == "bind_password" and not v and not data.get("bind_password_clear"):
                continue
            cfg[k] = v
    if data.get("bind_password_clear"):
        cfg["bind_password"] = ""
    if "security" in data:
        if data["security"] not in ("ldaps", "starttls", "plain"):
            raise LDAPError("连接方式无效")
        cfg["security"] = data["security"]
    if "login_attr" in data:
        if data["login_attr"] not in LOGIN_ATTRS:
            raise LDAPError("登录名属性无效")
        cfg["login_attr"] = data["login_attr"]
    if "mfa" in data:
        cfg["mfa"] = "skip" if data["mfa"] == "skip" else "require"
    if "timeout" in data:
        try:
            cfg["timeout"] = max(2, min(30, int(data["timeout"])))
        except (TypeError, ValueError):
            raise LDAPError("超时时间无效")
    if cfg["enabled"]:
        if not servers(cfg):
            raise LDAPError("请填写域控制器地址")
        if not cfg["base_dn"]:
            raise LDAPError("请填写搜索起点（Base DN），例如 DC=corp,DC=example,DC=com")
        if not cfg["bind_dn"] and not cfg["upn_suffix"]:
            raise LDAPError("没有服务账号时，请填写 UPN 后缀（例如 corp.example.com）")
        if cfg["auto_create"] and not (cfg["admin_group"] or cfg["viewer_group"]):
            raise LDAPError("自动开通账号需要至少填写一个对应角色的组")
    mdb.set_meta(conn, META_KEY, json.dumps(cfg, ensure_ascii=False))
    conn.commit()
    return cfg


def servers(cfg):
    out = []
    for s in cfg["servers"].replace(",", " ").split():
        s = s.strip()
        if "://" in s:
            s = s.split("://", 1)[1]
        s = s.rstrip("/")
        host, _, port = s.rpartition(":") if s.count(":") == 1 else (s, "", "")
        if not host:
            host, port = s, ""
        out.append((host, int(port) if port.isdigit() else (636 if cfg["security"] == "ldaps" else 389)))
    return out


# ------------------------------------------------------------------ BER
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def ber_int(n, tag=0x02):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return tlv(tag, b)


def ostr(s, tag=0x04):
    return tlv(tag, s.encode("utf-8") if isinstance(s, str) else s)


def seq(*items, tag=0x30):
    return tlv(tag, b"".join(items))


def f_and(*fs):
    return seq(*fs, tag=0xA0)


def f_or(*fs):
    return seq(*fs, tag=0xA1)


def f_eq(attr, value):
    return seq(ostr(attr), ostr(value), tag=0xA3)


def f_present(attr):
    return ostr(attr, 0x87)


def f_ext(rule, attr, value):
    return seq(ostr(rule, 0x81), ostr(attr, 0x82), ostr(value, 0x83), tag=0xA9)


def _read_tlv(buf, i):
    tag = buf[i]
    ln = buf[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[j:j + n], "big")
        j += n
    return tag, buf[j:j + ln], j + ln


def _items(buf):
    out, i = [], 0
    while i < len(buf):
        tag, val, i = _read_tlv(buf, i)
        out.append((tag, val))
    return out


# ------------------------------------------------------------------ connection
class Conn:
    def __init__(self, cfg):
        self.cfg, self.mid, self.sock, self.buf = cfg, 0, None, b""
        errors = []
        for host, port in servers(cfg):
            try:
                s = socket.create_connection((host, port), timeout=cfg["timeout"])
                if cfg["security"] == "ldaps":
                    s = self._wrap(s, host)
                self.sock = s
                if cfg["security"] == "starttls":
                    self.starttls(host)
                return
            except LDAPError as e:
                errors.append("%s：%s" % (host, e))
            except ssl.SSLError as e:
                errors.append("%s：TLS 握手失败（%s）" % (host, getattr(e, "reason", None) or e))
            except OSError as e:
                errors.append("%s：无法连接（%s）" % (host, type(e).__name__))
            self.close()
        raise LDAPError("连接域控制器失败：" + "；".join(errors or ["没有配置服务器"]))

    def _wrap(self, s, host):
        ctx = ssl.create_default_context()
        if self.cfg["ca_cert"].strip():
            ctx.load_verify_locations(cadata=self.cfg["ca_cert"])
            if hasattr(ssl, "VERIFY_X509_STRICT"):           # private CAs often lack key-usage extensions
                ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if not self.cfg["verify_tls"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(s, server_hostname=host)

    def close(self):
        if self.sock:
            try:
                self.sock.sendall(seq(ber_int(self.mid + 1), tlv(0x42, b"")))
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def send(self, op):
        self.mid += 1
        self.sock.sendall(seq(ber_int(self.mid), op))
        return self.mid

    def recv(self):
        while True:
            if len(self.buf) >= 2:
                ln = self.buf[1]
                hdr = 2
                if ln & 0x80:
                    n = ln & 0x7F
                    if len(self.buf) >= 2 + n:
                        ln = int.from_bytes(self.buf[2:2 + n], "big")
                        hdr = 2 + n
                    else:
                        ln = None
                if ln is not None and len(self.buf) >= hdr + ln:
                    msg, self.buf = self.buf[:hdr + ln], self.buf[hdr + ln:]
                    _, body, _ = _read_tlv(msg, 0)
                    parts = _items(body)
                    return int.from_bytes(parts[0][1], "big"), parts[1][0], parts[1][1]
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise LDAPError("域控制器响应超时")
            if not chunk:
                raise LDAPError("域控制器断开了连接")
            self.buf += chunk
            if len(self.buf) > 4 << 20:
                raise LDAPError("域控制器返回的数据过大")

    @staticmethod
    def result(val):
        parts = _items(val)
        code = int.from_bytes(parts[0][1], "big")
        diag = parts[2][1].decode("utf-8", "replace") if len(parts) > 2 else ""
        return code, diag

    def starttls(self, host):
        self.send(tlv(0x77, ostr(STARTTLS_OID, 0x80)))
        _, tag, val = self.recv()
        code, diag = self.result(val)
        if tag != 0x78 or code != 0:
            raise LDAPError("域控制器不支持 StartTLS（%s）" % (diag or code))
        self.sock = self._wrap(self.sock, host)

    def bind(self, dn, password):
        if not password:
            raise LDAPError("密码不能为空")              # an empty password would be an anonymous bind
        self.send(seq(ber_int(3), ostr(dn), ostr(password, 0x80), tag=0x60))
        _, tag, val = self.recv()
        code, diag = self.result(val)
        return code, diag

    def search(self, base, scope, flt, attrs, limit=5):
        self.send(seq(ostr(base), tlv(0x0A, bytes([scope])), tlv(0x0A, b"\x00"), ber_int(limit), ber_int(self.cfg["timeout"]),
                      tlv(0x01, b"\x00"), flt, seq(*[ostr(a) for a in attrs]), tag=0x63))
        entries = []
        while True:
            _, tag, val = self.recv()
            if tag == 0x64:
                parts = _items(val)
                dn = parts[0][1].decode("utf-8", "replace")
                at = {}
                for _, a in _items(parts[1][1]):
                    t, vs = _items(a)
                    at[t[1].decode("utf-8", "replace").lower()] = [v.decode("utf-8", "replace") for _, v in _items(vs[1])]
                entries.append((dn, at))
            elif tag == 0x65:
                code, diag = self.result(val)
                if code not in (0, 4):                     # 4 = size limit exceeded (we asked for a few)
                    raise LDAPError("目录查询失败（%s）" % (diag or code))
                return entries
            elif tag == 0x73:
                continue


def _bind_error(code, diag):
    if code == 49:
        if "data 533" in diag:
            return "目录账号已停用"
        if "data 775" in diag:
            return "目录账号已锁定"
        if "data 532" in diag or "data 773" in diag:
            return "目录账号密码已过期，请先在电脑上修改密码"
        return "用户名或密码错误"
    return "目录服务拒绝登录（%s）" % (diag or code)


def _dn_eq(a, b):
    return a.replace(" ", "").lower() == b.replace(" ", "").lower()


def _in_chain(c, dn, group):
    """Nested membership (Active Directory's LDAP_MATCHING_RULE_IN_CHAIN); other directories answer with an
    error or nothing, which counts as "not a member" (direct memberOf values were checked already)."""
    try:
        return bool(c.search(dn, 0, f_ext(IN_CHAIN, "memberOf", group), ["cn"], 1))
    except LDAPError:
        return False


def authenticate(cfg, login, password):
    """Returns {"dn", "login", "email", "name", "role"} (role None when no group mapping matches).
    password=None: look the user up with the service account only (settings page test)."""
    login = (login or "").strip()
    lookup = password is None
    if lookup and not cfg["bind_dn"]:
        raise LDAPError("只查找用户需要配置服务账号；没有服务账号时请同时输入该用户的密码测试")
    if not login or (not lookup and (not password or len(password) > 256)):
        raise LDAPError("用户名或密码错误")
    c = Conn(cfg)
    try:
        if cfg["bind_dn"]:
            code, diag = c.bind(cfg["bind_dn"], cfg["bind_password"])
            if code:
                raise LDAPError("服务账号登录目录失败（%s），请联系管理员" % (diag or code))
        else:
            principal = login if "@" in login else login + "@" + cfg["upn_suffix"]
            code, diag = c.bind(principal, password)
            if code:
                raise LDAPError(_bind_error(code, diag))
        la = cfg["login_attr"]
        alts = [f_eq(la, login)]
        if la == "sAMAccountName" and "@" in login:
            alts.append(f_eq("userPrincipalName", login))
        flt = f_and(f_eq("objectClass", "person"), alts[0] if len(alts) == 1 else f_or(*alts))
        found = c.search(cfg["base_dn"], 2, flt, ["sAMAccountName", "userPrincipalName", "uid", "mail", "displayName",
                                                  "cn", "memberOf"])
        if len(found) != 1:
            raise LDAPError("用户名或密码错误")
        dn, at = found[0]
        if cfg["bind_dn"] and not lookup:
            code, diag = c.bind(dn, password)
            if code:
                raise LDAPError(_bind_error(code, diag))
        role = None
        member_of = at.get("memberof", [])
        for r, g in (("admin", cfg["admin_group"]), ("viewer", cfg["viewer_group"])):
            if not g:
                continue
            if any(_dn_eq(m, g) for m in member_of) or _in_chain(c, dn, g):
                role = r
                break
        first = lambda k: (at.get(k.lower()) or [""])[0]
        return {"dn": dn, "login": first("sAMAccountName") or first("uid") or first("userPrincipalName") or login,
                "email": first("mail") or (first("userPrincipalName") if "@" in first("userPrincipalName") else ""),
                "name": first("displayName") or first("cn"), "role": role}
    finally:
        c.close()


def username_for(info):
    import re
    base = info["login"].split("@")[0].split("\\")[-1].lower()
    base = re.sub(r"[^a-z0-9_.-]", "", base)[:32]
    return base if len(base) >= 3 else (base + "_" + secrets.token_hex(2))[:32]
