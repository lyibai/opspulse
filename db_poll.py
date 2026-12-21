# -*- coding: utf-8 -*-
"""Read-only database probes (1.6.7), appended to snmp_poll.py when a monitored object has database items.

Standalone like snmp_poll.py: standard library only, Python 2.7 / 3.x, runs on the monitoring server or on a probe.
Native wire protocols, so nothing is installed anywhere:
  mysql      MySQL / MariaDB / TiDB / OceanBase (MySQL mode) / TDSQL / GoldenDB / GBase 8a / Doris / StarRocks ...
             mysql_native_password, caching_sha2_password (fast path, TLS, or RSA with the server's public key)
  pg         PostgreSQL / TimescaleDB / pgvector / Redshift / openGauss with md5 ...: cleartext, md5, SCRAM-SHA-256
  redis      INFO (AUTH with password or ACL user)
  memcached  stats
Only the statements written in the templates are sent (SELECT / SHOW / INFO / stats). The password never appears in
the output.

db_values(params) -> {item key: value or {"error": ...}}, plus "_db": {"ok", "error", "conn_ms", "version"}.
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import time

try:
    import ssl
except ImportError:                     # pragma: no cover
    ssl = None


class DbError(Exception):
    pass


class NoData(DbError):
    """The statement worked but there is nothing to report (no replica, no maxmemory, no traffic yet): no value, no error."""


def _b(s):
    return s if isinstance(s, bytes) else s.encode("utf-8")


def _u(b):
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else b


def _xor(a, b):
    a, b = bytearray(a), bytearray(b)
    return bytes(bytearray(x ^ b[i % len(b)] for i, x in enumerate(a)))


def _tls_wrap(sock, host):
    if ssl is None:
        raise DbError("本机 Python 没有 ssl 模块")
    ctx = ssl.SSLContext(getattr(ssl, "PROTOCOL_TLS", ssl.PROTOCOL_SSLv23))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # monitoring account, read-only; servers often use self-signed certs
    return ctx.wrap_socket(sock, server_hostname=host)


def _recv(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise DbError("连接被服务器关闭")
        buf += part
    return buf


# ------------------------------------------------------------------ RSA (MySQL caching_sha2 full authentication)
def _der(data, i):
    tag = bytearray(data[i:i + 1])[0]
    ln = bytearray(data[i + 1:i + 2])[0]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = 0
        for c in bytearray(data[i:i + n]):
            ln = (ln << 8) | c
        i += n
    return tag, data[i:i + ln], i + ln


def _int_from(b):
    n = 0
    for c in bytearray(b):
        n = (n << 8) | c
    return n


def rsa_public_key(pem):
    body = "".join(x for x in _u(pem).strip().splitlines() if x and not x.startswith("-----"))
    der = base64.b64decode(body)
    tag, seq, _ = _der(der, 0)
    t1, first, nxt = _der(seq, 0)
    if t1 == 0x30:                                   # SubjectPublicKeyInfo: algorithm, BIT STRING(PKCS#1)
        t2, bits, _ = _der(seq, nxt)
        tag, seq, _ = _der(bits[1:], 0)
        t1, first, nxt = _der(seq, 0)
    _, e, _ = _der(seq, nxt)
    return _int_from(first), _int_from(e)


def _mgf1(seed, n):
    out, c = b"", 0
    while len(out) < n:
        out += hashlib.sha1(seed + struct.pack(">I", c)).digest()
        c += 1
    return out[:n]


def rsa_oaep_encrypt(pem, msg):
    n, e = rsa_public_key(pem)
    k = (n.bit_length() + 7) // 8
    h = hashlib.sha1(b"").digest()
    if len(msg) > k - 2 * len(h) - 2:
        raise DbError("密码太长")
    db = h + b"\x00" * (k - len(msg) - 2 * len(h) - 2) + b"\x01" + msg
    seed = os.urandom(len(h))
    mdb_ = _xor(db, _mgf1(seed, k - len(h) - 1))
    mseed = _xor(seed, _mgf1(mdb_, len(h)))
    c = pow(_int_from(b"\x00" + mseed + mdb_), e, n)
    out = bytearray()
    for _ in range(k):
        out.insert(0, c & 0xFF)
        c >>= 8
    return bytes(out)


# ------------------------------------------------------------------ MySQL protocol
CLIENT_LONG_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_PROTOCOL_41 = 0x1, 0x8, 0x200
CLIENT_SSL, CLIENT_TRANSACTIONS, CLIENT_SECURE_CONNECTION = 0x800, 0x2000, 0x8000
CLIENT_MULTI_RESULTS, CLIENT_PLUGIN_AUTH = 0x20000, 0x80000


def _native_pw(pw, nonce):
    if not pw:
        return b""
    a = hashlib.sha1(pw).digest()
    return _xor(a, hashlib.sha1(nonce + hashlib.sha1(a).digest()).digest())


def _sha2_pw(pw, nonce):
    if not pw:
        return b""
    a = hashlib.sha256(pw).digest()
    return _xor(a, hashlib.sha256(hashlib.sha256(a).digest() + nonce).digest())


class MySQL(object):
    def __init__(self, host, port, user, password, database="", tls=False, timeout=8):
        self.seq = 0
        self.tls = False
        t0 = time.time()
        self.sock = socket.create_connection((host, int(port)), timeout)
        self.sock.settimeout(timeout)
        pkt = self._read()
        if bytearray(pkt[:1])[0] == 0xFF:
            raise DbError(self._err(pkt))
        if bytearray(pkt[:1])[0] != 10:
            raise DbError("不是 MySQL 协议（握手版本 %d）" % bytearray(pkt[:1])[0])
        i = pkt.index(b"\x00", 1)
        self.version = _u(pkt[1:i])
        i += 1 + 4
        nonce = pkt[i:i + 8]
        i += 9
        caps = struct.unpack("<H", pkt[i:i + 2])[0]
        i += 2 + 1 + 2
        caps |= struct.unpack("<H", pkt[i:i + 2])[0] << 16
        i += 2
        alen = bytearray(pkt[i:i + 1])[0]
        i += 1 + 10
        if caps & CLIENT_SECURE_CONNECTION:
            n2 = max(13, alen - 8)
            nonce += pkt[i:i + n2].rstrip(b"\x00")
            i += n2
        plugin = "mysql_native_password"
        if caps & CLIENT_PLUGIN_AUTH and i < len(pkt):
            plugin = _u(pkt[i:].split(b"\x00")[0]) or plugin
        self.nonce = nonce[:20]
        flags = (CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION |
                 CLIENT_MULTI_RESULTS | CLIENT_PLUGIN_AUTH)
        if database:
            flags |= CLIENT_CONNECT_WITH_DB
        if tls:
            if not caps & CLIENT_SSL:
                raise DbError("服务器没有开启 TLS")
            flags |= CLIENT_SSL
            self._write(struct.pack("<IIB", flags, 1 << 24, 33) + b"\x00" * 23)
            self.sock = _tls_wrap(self.sock, host)
            self.tls = True
        pw = _b(password or "")
        if plugin == "caching_sha2_password":
            auth = _sha2_pw(pw, self.nonce)
        elif plugin == "sha256_password":
            auth = (pw + b"\x00") if tls else b"\x01"      # TLS: cleartext; else ask for the server's RSA key
        else:
            auth = _native_pw(pw, self.nonce)
        body = struct.pack("<IIB", flags, 1 << 24, 33) + b"\x00" * 23 + _b(user) + b"\x00"
        body += struct.pack("B", len(auth)) + auth
        if database:
            body += _b(database) + b"\x00"
        body += _b(plugin) + b"\x00"
        self._write(body)
        self._auth(plugin, pw)
        self.conn_ms = int((time.time() - t0) * 1000)

    def _read(self):
        h = _recv(self.sock, 4)
        ln = struct.unpack("<I", h[:3] + b"\x00")[0]
        self.seq = (bytearray(h[3:4])[0] + 1) & 0xFF
        return _recv(self.sock, ln)

    def _write(self, data):
        self.sock.sendall(struct.pack("<I", len(data))[:3] + struct.pack("B", self.seq) + data)
        self.seq = (self.seq + 1) & 0xFF

    @staticmethod
    def _err(pkt):
        code = struct.unpack("<H", pkt[1:3])[0]
        msg = pkt[3:]
        if msg[:1] == b"#":
            msg = msg[6:]
        text = _u(msg)[:300]
        hint = {1045: "（账号或密码不正确，或该账号不允许从监控服务器 / 探针的地址登录）",
                1130: "（数据库不允许这个来源 IP 连接，请检查账号的 host 与防火墙）",
                1044: "（账号没有访问该库的权限，监控账号只需要 PROCESS、REPLICATION CLIENT）",
                2061: "（认证要求安全连接：请勾选“使用 TLS / HTTPS”，或让服务器提供 RSA 公钥）",
                3159: "（服务器要求 TLS，请勾选“使用 TLS / HTTPS”）"}.get(code)
        return "MySQL 错误 %d：%s%s" % (code, text, hint or "")

    def _auth(self, plugin, pw):
        for _ in range(6):
            pkt = self._read()
            k = bytearray(pkt[:1])[0]
            if k == 0x00:
                return
            if k == 0xFF:
                raise DbError(self._err(pkt))
            if k == 0xFE:                                        # auth switch
                parts = pkt[1:].split(b"\x00", 1)
                plugin = _u(parts[0])
                if len(parts) > 1 and parts[1]:
                    self.nonce = parts[1].rstrip(b"\x00")[:20]
                if plugin == "mysql_native_password":
                    self._write(_native_pw(pw, self.nonce))
                elif plugin == "caching_sha2_password":
                    self._write(_sha2_pw(pw, self.nonce))
                elif plugin == "sha256_password":
                    self._write((pw + b"\x00") if self.tls else b"\x01")
                elif plugin == "mysql_clear_password":
                    if not self.tls:
                        raise DbError("服务器要求明文密码认证，请开启 TLS")
                    self._write(pw + b"\x00")
                else:
                    raise DbError("不支持的认证方式 %s（请为监控账号使用 mysql_native_password、caching_sha2_password 或 sha256_password）" % plugin)
                continue
            if k == 0x01 and plugin == "caching_sha2_password":
                st = bytearray(pkt[1:2])[0] if len(pkt) > 1 else 0
                if st == 3:                                      # fast auth ok, OK packet follows
                    continue
                if st == 4:                                      # full authentication
                    if self.tls:
                        self._write(pw + b"\x00")
                    else:
                        self._write(b"\x02")                     # ask for the public key
                        key = self._read()
                        if bytearray(key[:1])[0] == 0xFF:
                            raise DbError(self._err(key))
                        self._write(rsa_oaep_encrypt(key[1:], _xor(pw + b"\x00", self.nonce)))
                    continue
            if k == 0x01 and plugin == "sha256_password":        # server sent its RSA public key
                self._write(rsa_oaep_encrypt(pkt[1:], _xor(pw + b"\x00", self.nonce)))
                continue
            raise DbError("认证过程收到意外的数据（插件 %s）" % plugin)
        raise DbError("认证没有完成")

    @staticmethod
    def _lenenc(pkt, i):
        c = bytearray(pkt[i:i + 1])[0]
        if c < 0xFB:
            return c, i + 1
        if c == 0xFB:
            return None, i + 1
        if c == 0xFC:
            return struct.unpack("<H", pkt[i + 1:i + 3])[0], i + 3
        if c == 0xFD:
            return struct.unpack("<I", pkt[i + 1:i + 4] + b"\x00")[0], i + 4
        return struct.unpack("<Q", pkt[i + 1:i + 9])[0], i + 9

    def _str(self, pkt, i):
        n, i = self._lenenc(pkt, i)
        if n is None:
            return None, i
        return _u(pkt[i:i + n]), i + n

    def query(self, sql, limit=5000):
        """-> (column names, rows as lists of str / None)."""
        self.seq = 0
        self._write(b"\x03" + _b(sql))
        pkt = self._read()
        k = bytearray(pkt[:1])[0]
        if k == 0xFF:
            raise DbError(self._err(pkt))
        if k == 0x00:
            return [], []
        n, _ = self._lenenc(pkt, 0)
        cols = []
        for _ in range(n):
            c = self._read()
            i = 0
            vals = []
            for _f in range(6):
                v, i = self._str(c, i)
                vals.append(v)
            cols.append(vals[4] or "")
        pkt = self._read()                                       # EOF after the column definitions
        rows = []
        while True:
            pkt = self._read()
            k = bytearray(pkt[:1])[0]
            if k == 0xFE and len(pkt) < 9:
                break
            if k == 0xFF:
                raise DbError(self._err(pkt))
            if len(rows) < limit:
                i, row = 0, []
                for _ in range(n):
                    v, i = self._str(pkt, i)
                    row.append(v)
                rows.append(row)
        return cols, rows

    def close(self):
        try:
            self.seq = 0
            self._write(b"\x01")
        except Exception:                                        # noqa
            pass
        try:
            self.sock.close()
        except Exception:                                        # noqa
            pass


# ------------------------------------------------------------------ PostgreSQL protocol
class PG(object):
    def __init__(self, host, port, user, password, database="", tls=False, timeout=8):
        t0 = time.time()
        self.sock = socket.create_connection((host, int(port)), timeout)
        self.sock.settimeout(timeout)
        if tls:
            self.sock.sendall(struct.pack(">II", 8, 80877103))
            if _recv(self.sock, 1) != b"S":
                raise DbError("服务器没有开启 TLS")
            self.sock = _tls_wrap(self.sock, host)
        body = struct.pack(">I", 196608)
        for k, v in (("user", user), ("database", database or user), ("application_name", "opspulse-monitor"),
                     ("client_encoding", "UTF8")):
            body += _b(k) + b"\x00" + _b(v) + b"\x00"
        body += b"\x00"
        self.sock.sendall(struct.pack(">I", len(body) + 4) + body)
        pw = _b(password or "")
        self.version = ""
        while True:
            t, m = self._msg()
            if t == b"E":
                raise DbError(self._err(m))
            if t == b"R":
                code = struct.unpack(">I", m[:4])[0]
                if code == 0:
                    continue
                if code == 3:
                    self._send(b"p", pw + b"\x00")
                elif code == 5:
                    inner = hashlib.md5(pw + _b(user)).hexdigest()
                    self._send(b"p", b"md5" + _b(hashlib.md5(_b(inner) + m[4:8]).hexdigest()) + b"\x00")
                elif code == 10:
                    mechs = [_u(x) for x in m[4:].split(b"\x00") if x]
                    if "SCRAM-SHA-256" not in mechs:
                        raise DbError("服务器使用的认证方式不受支持（openGauss / GaussDB 默认 sha256：请为监控账号改用 md5，"
                                      "或改用命令方式）")
                    self._scram(user, pw)
                else:
                    raise DbError("不支持的认证方式（代码 %d），请在 pg_hba.conf 中为监控账号使用 scram-sha-256 或 md5" % code)
            elif t == b"S":
                k, v = (m.split(b"\x00") + [b"", b""])[:2]
                if k == b"server_version":
                    self.version = _u(v)
            elif t == b"Z":
                break
        self.conn_ms = int((time.time() - t0) * 1000)

    def _msg(self):
        h = _recv(self.sock, 5)
        ln = struct.unpack(">I", h[1:5])[0]
        return h[:1], _recv(self.sock, ln - 4)

    def _send(self, t, body):
        self.sock.sendall(t + struct.pack(">I", len(body) + 4) + body)

    @staticmethod
    def _err(m):
        f = {}
        for part in m.split(b"\x00"):
            if part:
                f[part[:1]] = _u(part[1:])
        return "PostgreSQL 错误 %s：%s" % (f.get(b"C", ""), f.get(b"M", "")[:300])

    def _scram(self, user, pw):
        nonce = base64.b64encode(os.urandom(18)).decode("ascii")
        first_bare = "n=,r=" + nonce
        first = _b("n,," + first_bare)
        self._send(b"p", b"SCRAM-SHA-256\x00" + struct.pack(">I", len(first)) + first)
        t, m = self._msg()
        if t == b"E":
            raise DbError(self._err(m))
        server_first = _u(m[4:])
        f = dict(x.split("=", 1) for x in server_first.split(",") if "=" in x)
        if not f.get("r", "").startswith(nonce):
            raise DbError("SCRAM 握手失败")
        salted = hashlib.pbkdf2_hmac("sha256", pw, base64.b64decode(f["s"]), int(f["i"]))
        ck = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        final_wo = "c=biws,r=" + f["r"]
        msg = _b(first_bare + "," + server_first + "," + final_wo)
        proof = _xor(ck, hmac.new(hashlib.sha256(ck).digest(), msg, hashlib.sha256).digest())
        self._send(b"p", _b(final_wo + ",p=" + base64.b64encode(proof).decode("ascii")))
        t, m = self._msg()
        if t == b"E":
            raise DbError(self._err(m))

    def query(self, sql, limit=5000):
        self._send(b"Q", _b(sql) + b"\x00")
        cols, rows, err = [], [], None
        while True:
            t, m = self._msg()
            if t == b"T":
                n = struct.unpack(">H", m[:2])[0]
                i = 2
                for _ in range(n):
                    j = m.index(b"\x00", i)
                    cols.append(_u(m[i:j]))
                    i = j + 1 + 18
            elif t == b"D":
                if len(rows) >= limit:
                    continue
                n = struct.unpack(">H", m[:2])[0]
                i, row = 2, []
                for _ in range(n):
                    ln = struct.unpack(">i", m[i:i + 4])[0]
                    i += 4
                    if ln < 0:
                        row.append(None)
                    else:
                        row.append(_u(m[i:i + ln]))
                        i += ln
                rows.append(row)
            elif t == b"E":
                err = self._err(m)
            elif t == b"Z":
                break
        if err:
            raise DbError(err)
        return cols, rows

    def close(self):
        try:
            self._send(b"X", b"")
            self.sock.close()
        except Exception:                                        # noqa
            pass


# ------------------------------------------------------------------ Redis / Memcached
class Redis(object):
    def __init__(self, host, port, user, password, database="", tls=False, timeout=8):
        t0 = time.time()
        self.sock = socket.create_connection((host, int(port)), timeout)
        self.sock.settimeout(timeout)
        if tls:
            self.sock = _tls_wrap(self.sock, host)
        self.buf = b""
        if password:
            r = self.cmd("AUTH", user, password) if user else self.cmd("AUTH", password)
            if isinstance(r, DbError):
                raise DbError("Redis 认证失败：%s" % r)
        if database not in ("", None, "0"):
            self.cmd("SELECT", str(database))
        info = self.cmd("INFO", "server")
        if isinstance(info, DbError):
            raise info
        self.version = _parse_info(info).get("redis_version", "")
        self.conn_ms = int((time.time() - t0) * 1000)

    def _line(self):
        while b"\r\n" not in self.buf:
            part = self.sock.recv(65536)
            if not part:
                raise DbError("连接被服务器关闭")
            self.buf += part
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _bulk(self, n):
        while len(self.buf) < n + 2:
            part = self.sock.recv(65536)
            if not part:
                raise DbError("连接被服务器关闭")
            self.buf += part
        data, self.buf = self.buf[:n], self.buf[n + 2:]
        return data

    def _reply(self):
        line = self._line()
        t, rest = line[:1], line[1:]
        if t == b"+":
            return _u(rest)
        if t == b"-":
            return DbError(_u(rest)[:200])
        if t == b":":
            return int(rest)
        if t == b"$":
            n = int(rest)
            return None if n < 0 else _u(self._bulk(n))
        if t == b"*":
            n = int(rest)
            return [self._reply() for _ in range(max(n, 0))]
        raise DbError("不是 Redis 协议")

    def cmd(self, *args):
        out = _b("*%d\r\n" % len(args))
        for a in args:
            a = _b(a)
            out += _b("$%d\r\n" % len(a)) + a + b"\r\n"
        self.sock.sendall(out)
        return self._reply()

    def query(self, what, limit=5000):
        parts = what.split()
        r = self.cmd(*parts) if parts else None
        if isinstance(r, DbError):
            raise DbError("Redis：%s" % r)
        if parts and parts[0].upper() in ("INFO", "CLUSTER") and isinstance(r, str):
            return ["name", "value"], [[k, v] for k, v in _parse_info(r).items()]
        if isinstance(r, list):
            return ["value"], [[_u(x) if not isinstance(x, int) else str(x)] for x in r[:limit]]
        return ["value"], [[str(r)]]

    def close(self):
        try:
            self.sock.close()
        except Exception:                                        # noqa
            pass


def _parse_info(text):
    out = {}
    keys = 0
    for line in (text or "").splitlines():
        if ":" not in line or line.startswith("#"):
            continue
        k, v = line.split(":", 1)
        out[k] = v
        if k.startswith("db") and "keys=" in v:
            try:
                keys += int(v.split("keys=")[1].split(",")[0])
            except (ValueError, IndexError):
                pass
    out["keys_total"] = str(keys)
    try:
        h, m = int(out.get("keyspace_hits", 0)), int(out.get("keyspace_misses", 0))
        if h + m:
            out["hit_rate"] = "%.2f" % (h * 100.0 / (h + m))
    except ValueError:
        pass
    try:
        mx = int(out.get("maxmemory", 0))
        if mx:
            out["mem_pct"] = "%.2f" % (int(out.get("used_memory", 0)) * 100.0 / mx)
    except ValueError:
        pass
    return out


class Memcached(object):
    def __init__(self, host, port, user, password, database="", tls=False, timeout=8):
        t0 = time.time()
        self.sock = socket.create_connection((host, int(port)), timeout)
        self.sock.settimeout(timeout)
        self.stats = self._stats()
        self.version = self.stats.get("version", "")
        self.conn_ms = int((time.time() - t0) * 1000)

    def _stats(self):
        self.sock.sendall(b"stats\r\n")
        buf = b""
        while not buf.endswith(b"END\r\n"):
            part = self.sock.recv(65536)
            if not part:
                break
            buf += part
            if buf.startswith(b"ERROR") or buf.startswith(b"CLIENT_ERROR"):
                raise DbError("Memcached：" + _u(buf.strip())[:100])
        out = {}
        for line in _u(buf).splitlines():
            p = line.split(" ", 2)
            if len(p) == 3 and p[0] == "STAT":
                out[p[1]] = p[2]
        try:
            h, m = int(out.get("get_hits", 0)), int(out.get("get_misses", 0))
            if h + m:
                out["hit_rate"] = "%.2f" % (h * 100.0 / (h + m))
            mx = int(out.get("limit_maxbytes", 0))
            if mx:
                out["mem_pct"] = "%.2f" % (int(out.get("bytes", 0)) * 100.0 / mx)
        except ValueError:
            pass
        return out

    def query(self, what, limit=5000):
        return ["name", "value"], [[k, v] for k, v in self.stats.items()]

    def close(self):
        try:
            self.sock.sendall(b"quit\r\n")
            self.sock.close()
        except Exception:                                        # noqa
            pass


CLIENTS = {"mysql": MySQL, "pg": PG, "redis": Redis, "memcached": Memcached}


def _num(v):
    try:
        return float(str(v).strip().split()[0].rstrip("%"))
    except (ValueError, IndexError, AttributeError):
        return None


def pick(cols, rows, parse, expr):
    """One value out of a result: value (first row; column `expr` if given), kv (row whose first column is `expr`),
    count (number of rows), sum (sum of column `expr` / the last column)."""
    if parse == "count":
        return len(rows)
    if parse == "table":                                         # 2.51: 锁链 / 长事务明细（最多 20 行，单元格最长 300 字）
        return {"cols": [str(c) for c in cols], "rows": [[None if v is None else (v if isinstance(v, (int, float)) else str(v)[:300])
                                                          for v in r] for r in rows[:20]]}
    lc = [c.lower() for c in cols]
    if parse == "kv":
        want = (expr or "").lower()
        for r in rows:
            if r and str(r[0]).lower() == want:
                return r[1] if len(r) > 1 else None
        raise NoData("结果里没有 %s" % expr)
    if parse == "countif":                                       # column=value / column!=value
        neg = "!=" in expr
        col, _, val = expr.partition("!=" if neg else "=")
        ci = lc.index(col.strip().lower()) if col.strip().lower() in lc else 0
        hit = [r for r in rows if (str(r[ci]).strip().lower() == val.strip().lower()) != neg]
        return len(hit)
    if parse == "max":
        ci = lc.index(expr.lower()) if expr and expr.lower() in lc else -1
        nums = [n for n in (_num(r[ci]) for r in rows) if n is not None]
        if not nums:
            raise DbError("没有可比较的数值")
        return max(nums)
    if parse == "sum":
        ci = lc.index(expr.lower()) if expr and expr.lower() in lc else -1
        return sum(_num(r[ci]) or 0 for r in rows)
    if not rows:
        raise NoData("查询没有返回数据")
    if expr and expr.lower() in lc:
        return rows[0][lc.index(expr.lower())]
    return rows[0][0]


def db_values(params):
    """Connect once, run each distinct statement once, pick the item values."""
    out = {}
    db = params.get("db") or {}
    items = params.get("db_items") or []
    meta = {"ok": False, "error": "", "conn_ms": None, "version": ""}
    out["_db"] = meta
    if not items:
        return out
    cls = CLIENTS.get(db.get("proto"))
    if not cls:
        meta["error"] = "未知的数据库协议"
        return out
    def connect(use_tls):
        return cls(db.get("host") or params.get("host"), db.get("port"), db.get("user") or "",
                   db.get("password") or "", db.get("database") or "", use_tls, float(db.get("timeout") or 8))

    def err_text(e):
        msg = str(e) or type(e).__name__
        if isinstance(e, socket.timeout):
            msg = "连接超时"
        elif isinstance(e, socket.error) and not isinstance(e, DbError):
            msg = "无法连接：%s" % (getattr(e, "strerror", "") or e)
        return msg[:300]

    want_tls = bool(db.get("tls"))
    try:
        c = connect(want_tls)
    except Exception as e:                                       # noqa
        msg = err_text(e)
        # MySQL 8 with caching_sha2_password may require TLS unless the server publishes an RSA key. Retry once.
        low = msg.lower()
        if (db.get("proto") in ("mysql", "mariadb") and not want_tls
                and ("secure connection" in low or "requires secure" in low or "3159" in low or "2061" in low)):
            try:
                c = connect(True)
                meta["tls_auto"] = True
            except Exception as e2:                              # noqa
                meta["error"] = "%s；自动改用 TLS 仍失败：%s" % (msg, err_text(e2))
                return out
        else:
            meta["error"] = msg
            return out
    meta.update(ok=True, conn_ms=c.conn_ms, version=getattr(c, "version", "") or "")
    cache = {}
    try:
        for it in items:
            try:
                if it.get("parse") == "meta":
                    out[it["key"]] = {"conn_ms": c.conn_ms, "version": meta["version"], "up": 1}.get(it.get("expr") or "up")
                    continue
                q = it.get("query") or ""
                if q not in cache:
                    try:
                        cache[q] = c.query(q)
                    except Exception as e:                       # noqa
                        alt = ""
                        uq = q.strip().upper()
                        if uq.startswith("SHOW SLAVE STATUS"):
                            alt = q.replace("SHOW SLAVE STATUS", "SHOW REPLICA STATUS")   # MySQL 8.4+
                        elif uq.startswith("SHOW REPLICA STATUS"):
                            alt = q.replace("SHOW REPLICA STATUS", "SHOW SLAVE STATUS")   # MariaDB / older MySQL
                        try:
                            cache[q] = c.query(alt) if alt else DbError(str(e)[:300] or type(e).__name__)
                        except Exception:                        # noqa
                            cache[q] = DbError(str(e)[:300] or type(e).__name__)
                r = cache[q]
                if isinstance(r, DbError):
                    raise r
                out[it["key"]] = pick(r[0], r[1], it.get("parse") or "value", it.get("expr") or "")
            except NoData:
                pass                                             # shown as "no data", not as a failure
            except Exception as e:                               # noqa
                out[it["key"]] = {"error": str(e)[:200] or type(e).__name__}
    finally:
        c.close()
    bad = [k for k, v in out.items() if k != "_db" and isinstance(v, dict) and v.get("error")]
    if bad and len(bad) == len([k for k in out if k != "_db"]):
        meta["error"] = "数据库已连接，但监控项查询全部失败：%s" % out[bad[0]]["error"]
    return out


if __name__ == "__main__" and os.environ.get("DB_POLL_SELFTEST"):          # manual check: DB_POLL_SELFTEST='{...}'
    print(json.dumps(db_values(json.loads(os.environ["DB_POLL_SELFTEST"])), ensure_ascii=False))
