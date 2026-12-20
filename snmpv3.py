# -*- coding: utf-8 -*-
"""SNMP v3（USM）只读客户端：noAuthNoPriv / authNoPriv / authPriv（v2.37.0）。

与 snmp_poll.py 相同的约束：自包含、只用标准库、兼容 Python 2.7 / 3.x、只读（GET / GETBULK）。
采集器要么在本机执行，要么把源码连同 snmp_poll.py 一起通过 SSH 送到探针执行，所以本文件不 import 同目录模块。

认证：HMAC-MD5-96 / HMAC-SHA-96（RFC 3414），口令按 RFC 3414 附录 A.2 本地化到设备引擎 ID；
加密：DES-CBC（RFC 3414）/ AES-128-CFB（RFC 3826），DES 与 AES 都在本文件内实现（标准库没有）；
引擎发现：发一个空引擎 ID、空用户名的 noAuthNoPriv 请求，从设备的 Report 取引擎 ID / 启动次数 / 引擎时间；
时间窗：引擎时间与设备相差超过 150 秒时设备会返回 notInTimeWindows，重新发现一次再试；
错误：未知用户名、摘要不匹配、时间窗、安全级别不支持、解密失败分别给出可读原因。

接口与 snmp_poll.Client 一致：get(oids) / walk(base, limit) / close()，以及 requests 计数。
"""
import hashlib
import hmac
import random
import socket
import struct
import time

# ------------------------------------------------------------------ BER
# 与 snmp_poll.py 里的同名功能一致，但用不同的名字，避免两个文件被拼进同一段源码时互相覆盖。
def _blen(n):
    if n < 0x80:
        return bytearray([n])
    b = bytearray()
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytearray([0x80 | len(b)]) + b


def _btlv(tag, body):
    body = bytearray(body)
    return bytearray([tag]) + _blen(len(body)) + body


def _bint(v):
    b = bytearray()
    while True:
        b.insert(0, v & 0xFF)
        v >>= 8
        if (v == 0 and not b[0] & 0x80) or (v == -1 and b[0] & 0x80):
            break
    return _btlv(0x02, b)


def _boid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    b = bytearray([p[0] * 40 + p[1]])
    for n in p[2:]:
        chunk = bytearray([n & 0x7F])
        n >>= 7
        while n:
            chunk.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        b += chunk
    return _btlv(0x06, b)


def _bread(buf, i):
    """解开一个 TLV：返回 (tag, body, 下一个偏移, body 起始偏移)。"""
    if not isinstance(buf, bytearray):
        buf = bytearray(buf)
    tag = buf[i]
    i += 1
    n = buf[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = 0
        for _ in range(k):
            n = (n << 8) | buf[i]
            i += 1
    return tag, buf[i:i + n], i + n, i


def _boid_str(b):
    b = bytearray(b)
    if not b:
        return ""
    p = [b[0] // 40, b[0] % 40]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(str(x) for x in p)


def _buint(b):
    v = 0
    for x in bytearray(b):
        v = (v << 8) | x
    return v


def _bval(tag, b):
    if tag == 0x02:
        v = _buint(b)
        if len(b) and bytearray(b)[0] & 0x80:
            v -= 1 << (8 * len(b))
        return v
    if tag == 0x04:
        return bytes(bytearray(b))
    if tag == 0x06:
        return _boid_str(b)
    if tag == 0x40:
        return ".".join(str(x) for x in bytearray(b))
    if tag in (0x41, 0x42, 0x43, 0x46):
        return _buint(b)
    if tag in (0x80, 0x81, 0x82):
        return None
    return bytes(bytearray(b))


class V3Error(Exception):
    """v3 取数失败。消息已经是给人看的中文原因（超时、认证失败、时间窗、解密失败等）。"""

    def __init__(self, msg, code=""):
        Exception.__init__(self, msg)
        self.code = code


# ------------------------------------------------------------------ DES（只做加解密一块，用于 DES-CBC）
_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
      16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
        60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
        29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_DES_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _permute(v, table, n):
    out = 0
    for pos in table:
        out = (out << 1) | ((v >> (n - pos)) & 1)
    return out


def _des_subkeys(key):
    k = _permute(_buint(bytearray(key)), _PC1, 64)
    c, d = (k >> 28) & 0x0FFFFFFF, k & 0x0FFFFFFF
    out = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFF
        out.append(_permute((c << 28) | d, _PC2, 56))
    return out


def _des_f(r, sk):
    x = _permute(r, _E, 32) ^ sk
    out = 0
    for i in range(8):
        chunk = (x >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0x20) >> 4) | (chunk & 1)
        col = (chunk >> 1) & 0xF
        out = (out << 4) | _DES_SBOX[i][row * 16 + col]
    return _permute(out, _P, 32)


def des_block(key, block, decrypt=False):
    """DES 加解密一个 8 字节块（key / block 都是 8 字节）。"""
    keys = _des_subkeys(key)
    if decrypt:
        keys = keys[::-1]
    v = _permute(_buint(bytearray(block)), _IP, 64)
    l, r = v >> 32, v & 0xFFFFFFFF
    for sk in keys:
        l, r = r, l ^ _des_f(r, sk)
    return struct.pack("!Q", _permute((r << 32) | l, _FP, 64))


def des_cbc_encrypt(key, iv, data):
    out = bytearray()
    prev = bytearray(iv)
    data = bytearray(data)
    for i in range(0, len(data), 8):
        blk = bytearray(data[i:i + 8])
        blk = bytearray([blk[j] ^ prev[j] for j in range(8)])
        prev = bytearray(des_block(key, bytes(blk)))
        out += prev
    return bytes(out)


def des_cbc_decrypt(key, iv, data):
    out = bytearray()
    prev = bytearray(iv)
    data = bytearray(data)
    for i in range(0, len(data), 8):
        blk = bytearray(data[i:i + 8])
        plain = bytearray(des_block(key, bytes(blk), decrypt=True))
        out += bytearray([plain[j] ^ prev[j] for j in range(8)])
        prev = blk
    return bytes(out)


# ------------------------------------------------------------------ AES-128（只做加密块，AES-128-CFB 只需要它）
_AES_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_AES_RC = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes_keys(key):
    key = bytearray(key)
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_AES_SBOX[b] for b in t]
            t[0] ^= _AES_RC[i // 4]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def _aes_xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _aes_mix(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _aes_xt(a[0]) ^ (_aes_xt(a[1]) ^ a[1]) ^ a[2] ^ a[3]
        s[4 * c + 1] = a[0] ^ _aes_xt(a[1]) ^ (_aes_xt(a[2]) ^ a[2]) ^ a[3]
        s[4 * c + 2] = a[0] ^ a[1] ^ _aes_xt(a[2]) ^ (_aes_xt(a[3]) ^ a[3])
        s[4 * c + 3] = (_aes_xt(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _aes_xt(a[3])


def aes_block(key, block):
    """AES-128 加密一个 16 字节块。"""
    rk = _aes_keys(key)
    s = [bytearray(block)[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        for row in range(1, 4):                                  # ShiftRows
            col = [s[4 * c + row] for c in range(4)]
            col = col[row:] + col[:row]
            for c in range(4):
                s[4 * c + row] = col[c]
        if r != 10:
            _aes_mix(s)
        s = [s[i] ^ rk[r][i] for i in range(16)]
    return bytes(bytearray(s))


def aes_cfb_encrypt(key, iv, data):
    out = bytearray()
    prev = bytearray(iv)
    data = bytearray(data)
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        ks = bytearray(aes_block(key, bytes(prev)))
        c = bytearray([blk[j] ^ ks[j] for j in range(len(blk))])
        out += c
        if len(c) == 16:
            prev = c
    return bytes(out)


def aes_cfb_decrypt(key, iv, data):
    out = bytearray()
    prev = bytearray(iv)
    data = bytearray(data)
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        ks = bytearray(aes_block(key, bytes(prev)))
        out += bytearray([blk[j] ^ ks[j] for j in range(len(blk))])
        if len(blk) == 16:
            prev = blk
    return bytes(out)


# ------------------------------------------------------------------ USM 密钥
def password_key(proto, password):
    """RFC 3414 A.2：口令重复到 1 MB 再摘要（Ku）。"""
    if isinstance(password, bytes):
        p = password
    else:
        p = password.encode("utf-8")
    if not p:
        raise V3Error("SNMPv3 密钥为空")
    buf = (p * (1048576 // len(p) + 1))[:1048576]
    h = hashlib.sha1 if proto == "sha" else hashlib.md5
    return h(buf).digest()


def localize(proto, password, engine_id):
    """RFC 3414 A.2：Kul = H(Ku || engineID || Ku)（普通摘要，不是 HMAC）。"""
    ku = password_key(proto, password)
    h = hashlib.sha1 if proto == "sha" else hashlib.md5
    return h(ku + bytes(engine_id) + ku).digest()


def _hmac(proto, key, data):
    h = hashlib.sha1 if proto == "sha" else hashlib.md5
    return hmac.new(bytes(key), bytes(data), h).digest()


def _proto(v, allow):
    v = str(v or "").strip().lower()
    if v in ("sha1", "sha-1"):
        v = "sha"
    if v in ("aes128", "aes-128"):
        v = "aes"
    if v not in allow:
        raise V3Error("不支持的安全协议：%s（支持 %s）" % (v, "、".join(x for x in allow if x)))
    return v


USER_OID = "1.3.6.1.2.1.1.1.0"
# usmStats 计数器 OID → 给人看的原因；时间窗单列，需要重新发现
REPORTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "设备不支持该安全级别：检查该用户是否启用了认证 / 加密",
    "1.3.6.1.6.3.15.1.1.3.0": "未知用户名：设备上没有这个 SNMPv3 用户（或用户名大小写不一致）",
    "1.3.6.1.6.3.15.1.1.4.0": "引擎 ID 未知：设备拒绝发现请求，检查访问控制列表",
    "1.3.6.1.6.3.15.1.1.5.0": "认证失败：认证协议或认证密钥与设备不一致",
    "1.3.6.1.6.3.15.1.1.6.0": "解密失败：加密协议或加密密钥与设备不一致",
}
NOT_IN_TIME_WINDOW = "1.3.6.1.6.3.15.1.1.2.0"


class _TimeWindow(Exception):
    """设备说时间窗不同步：重新发现引擎时间后重试一次。"""


class V3Client(object):
    """一次只读会话。auth_proto / priv_proto 为空表示不认证 / 不加密。"""

    def __init__(self, host, port=161, user="", auth_proto="", auth_key="", priv_proto="", priv_key="",
                 timeout=2.0, retries=2, context=""):
        self.host = host
        self.timeout, self.retries = timeout, retries
        self.requests = 0
        info = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM)[0]
        self.addr = info[4]
        self.sock = socket.socket(info[0], socket.SOCK_DGRAM)
        self.auth_proto = _proto(auth_proto, ("", "md5", "sha"))
        self.priv_proto = _proto(priv_proto, ("", "des", "aes"))
        if self.priv_proto and not self.auth_proto:
            raise V3Error("SNMPv3 加密必须同时启用认证（先选 MD5 或 SHA）")
        self._auth_pw = auth_key or ""
        self._priv_pw = priv_key or ""
        if self.auth_proto and not self._auth_pw:
            raise V3Error("选择了认证协议但没有填写认证密钥")
        if self.priv_proto and not self._priv_pw:
            raise V3Error("选择了加密协议但没有填写加密密钥")
        if self.auth_proto and len(self._auth_pw) < 8:
            raise V3Error("认证密钥至少 8 个字符（RFC 3414 要求）")
        if self.priv_proto and len(self._priv_pw) < 8:
            raise V3Error("加密密钥至少 8 个字符（RFC 3414 要求）")
        self.user = user.encode("utf-8") if not isinstance(user, bytes) else user
        self.ctx_name = context.encode("utf-8") if not isinstance(context, bytes) else context
        self.engine_id = b""
        self.ctx_engine = b""
        self.boots, self.etime, self.ts = 0, 0, time.time()
        self.auth_key = b""
        self.priv_key = b""
        self.msg_id = random.randint(1, 0x7FFFFFFF)
        self._salt = random.randint(0, 0xFFFFFFFF)
        self._salt_hi = random.randint(0, 0xFFFFFFFF)
        self.discovered = False

    # -------------------------------------------------------------- 报文
    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _engine_time(self):
        return self.etime + int(time.time() - self.ts) if self.ts else self.etime

    def _next_salt(self, boots):
        """RFC 3414：DES 的 salt 是「启动次数 + 本地计数」；AES 用 64 位计数，随机起点避免重启后重复。"""
        self._salt = (self._salt + 1) & 0xFFFFFFFF
        if self.priv_proto == "des":
            return struct.pack("!I", boots & 0xFFFFFFFF) + struct.pack("!I", self._salt)
        return struct.pack("!I", self._salt_hi) + struct.pack("!I", self._salt)

    def _encrypt(self, data, boots, etime, salt):
        if self.priv_proto == "des":
            iv = bytearray([self.priv_key[8 + i] ^ salt[i] for i in range(8)])
            pad = (8 - len(data) % 8) % 8
            return des_cbc_encrypt(self.priv_key[:8], iv, bytes(bytearray(data) + bytearray(pad)))
        iv = struct.pack("!I", boots & 0xFFFFFFFF) + struct.pack("!I", etime & 0xFFFFFFFF) + salt
        return aes_cfb_encrypt(self.priv_key[:16], iv, data)

    def _decrypt(self, data, boots, etime, salt):
        if self.priv_proto == "des":
            if len(salt) != 8:
                raise V3Error("DES 加密参数长度不正确")
            iv = bytearray([self.priv_key[8 + i] ^ salt[i] for i in range(8)])
            return des_cbc_decrypt(self.priv_key[:8], iv, data)
        if len(salt) != 8:
            raise V3Error("AES 加密参数长度不正确")
        iv = struct.pack("!I", boots & 0xFFFFFFFF) + struct.pack("!I", etime & 0xFFFFFFFF) + salt
        return aes_cfb_decrypt(self.priv_key[:16], iv, data)

    def _build(self, pdu, engine_id, boots, etime, reportable=True):
        flags = 0x04 if reportable else 0
        if self.auth_proto:
            flags |= 0x01
        if self.priv_proto:
            flags |= 0x02
        data = _btlv(0x30, _btlv(0x04, self.ctx_engine or engine_id) + _btlv(0x04, self.ctx_name) + pdu)
        salt = b""
        if flags & 0x02:
            salt = self._next_salt(boots)
            data = _btlv(0x04, self._encrypt(data, boots, etime, salt))
        auth = b"\x00" * 12 if flags & 0x01 else b""
        usm = _btlv(0x30, _btlv(0x04, engine_id) + _bint(boots) + _bint(etime) +
                    _btlv(0x04, self.user) + _btlv(0x04, auth) + _btlv(0x04, salt))
        hdr = _btlv(0x30, _bint(self.msg_id) + _bint(65507) + _btlv(0x04, bytearray([flags])) + _bint(3))
        msg = bytearray(_btlv(0x30, _bint(3) + hdr + _btlv(0x04, usm) + data))
        if flags & 0x01:
            pos = self._parse_msg(msg)["auth_pos"]
            mac = _hmac(self.auth_proto, self.auth_key, bytes(msg))[:12]
            for i in range(12):
                msg[pos + i] = mac[i]
        return bytes(msg)

    def _parse_msg(self, data):
        data = bytearray(data)
        _, msg, _, msg_pos = _bread(data, 0)
        _, ver, i, _ = _bread(msg, 0)
        if _buint(ver) != 3:
            raise V3Error("响应不是 SNMPv3（版本 %d）" % _buint(ver))
        _, hdr, i, _ = _bread(msg, i)
        _, mid, j, _ = _bread(hdr, 0)
        _, _, j, _ = _bread(hdr, j)                              # msgMaxSize
        _, fl, j, _ = _bread(hdr, j)
        _, sec, i, sec_pos = _bread(msg, i)
        _, usm, _, usm_pos = _bread(sec, 0)
        p = 0
        _, eid, p, _ = _bread(usm, p)
        _, boots, p, _ = _bread(usm, p)
        _, etime, p, _ = _bread(usm, p)
        _, _, p, _ = _bread(usm, p)                              # msgUserName
        _, auth, p, auth_pos = _bread(usm, p)
        _, priv, p, _ = _bread(usm, p)
        t, _, nxt, _ = _bread(msg, i)                            # msgData：scoped PDU 或加密后的 OCTET STRING
        return {"msg_id": _buint(mid), "flags": bytearray(fl)[0] if len(fl) else 0,
                "engine_id": bytes(bytearray(eid)), "boots": _buint(boots), "etime": _buint(etime),
                "auth": bytes(bytearray(auth)), "priv": bytes(bytearray(priv)), "data_tag": t,
                "data": bytes(msg[i:nxt]), "auth_pos": msg_pos + sec_pos + usm_pos + auth_pos}

    def _check_auth(self, data, info):
        if not info["flags"] & 0x01:
            return                                               # 无认证的响应（通常是 Report）
        if len(info["auth"]) != 12:
            raise V3Error("响应缺少认证字段，可能不是 SNMPv3 USM 响应")
        buf = bytearray(data)
        for i in range(12):
            buf[info["auth_pos"] + i] = 0
        if _hmac(self.auth_proto, self.auth_key, bytes(buf))[:12] != info["auth"]:
            raise V3Error("响应摘要校验失败：设备的认证协议或认证密钥与本机配置不一致")

    def _vbs(self, buf):
        out = []
        i = 0
        while i < len(buf):
            _, vb, i, _ = _bread(buf, i)
            _, ob, j, _ = _bread(vb, 0)
            t, vv, _, _ = _bread(vb, j)
            out.append((_boid_str(ob), _bval(t, vv)))
        return out

    def _pdu(self, info):
        tag, body, _, _ = _bread(info["data"], 0)
        if tag == 0x04:                                          # 加密的 scoped PDU
            try:
                plain = self._decrypt(bytes(bytearray(body)), info["boots"], info["etime"], info["priv"])
            except V3Error:
                raise
            except Exception:                                     # noqa: BLE001 - 解密失败一律给出可读原因
                raise V3Error("解密失败：加密协议或加密密钥与设备不一致")
            tag, body, _, _ = _bread(plain, 0)
        if tag != 0x30:
            raise V3Error("scoped PDU 格式不正确（0x%02x）" % tag)
        _, _, i, _ = _bread(body, 0)                             # contextEngineID
        _, _, i, _ = _bread(body, i)                             # contextName
        tag, body, _, _ = _bread(body, i)
        _, _, i, _ = _bread(body, 0)                             # request-id
        _, es, i, _ = _bread(body, i)
        _, ei, i, _ = _bread(body, i)
        _, vbl, i, _ = _bread(body, i)
        rows = self._vbs(vbl)
        if tag == 0xA8:                                          # Report
            oid = rows[0][0] if rows else ""
            if oid == NOT_IN_TIME_WINDOW:
                raise _TimeWindow()
            raise V3Error(REPORTS.get(oid) or ("设备返回错误报告（%s）" % (oid or "无明细")))
        if tag != 0xA2:
            raise V3Error("响应类型不正确（0x%02x）" % tag)
        if _buint(es):
            raise V3Error("设备返回错误状态 %d（第 %d 个变量）" % (_buint(es), _buint(ei)))
        return rows

    def discover(self):
        """RFC 3414 4.：空引擎 ID + 空用户名的 noAuthNoPriv 请求，从 Report 取引擎参数。"""
        self.msg_id = random.randint(1, 0x7FFFFFFF)
        vbs = _btlv(0x30, _boid(USER_OID) + bytearray([0x05, 0x00]))
        pdu = _btlv(0xA0, _bint(self.msg_id) + _bint(0) + _bint(0) + _btlv(0x30, vbs))
        data = _btlv(0x30, _btlv(0x04, b"") + _btlv(0x04, b"") + pdu)
        usm = _btlv(0x30, _btlv(0x04, b"") + _bint(0) + _bint(0) + _btlv(0x04, b"") +
                    _btlv(0x04, b"") + _btlv(0x04, b""))
        hdr = _btlv(0x30, _bint(self.msg_id) + _bint(65507) + _btlv(0x04, bytearray([0x04])) + _bint(3))
        msg = bytes(_btlv(0x30, _bint(3) + hdr + _btlv(0x04, usm) + data))
        for _ in range(self.retries + 1):
            self.sock.sendto(msg, self.addr)
            self.requests += 1
            end = time.time() + self.timeout
            while True:
                left = end - time.time()
                if left <= 0:
                    break
                self.sock.settimeout(left)
                try:
                    info = self._parse_msg(bytearray(self.sock.recv(65535)))
                except socket.timeout:
                    break
                except V3Error:
                    raise
                except (IndexError, ValueError):
                    continue
                if info["msg_id"] != self.msg_id or not info["engine_id"]:
                    continue
                self.engine_id = info["engine_id"]
                self.ctx_engine = info["engine_id"]
                self.boots, self.etime, self.ts = info["boots"], info["etime"], time.time()
                self.auth_key = localize(self.auth_proto, self._auth_pw, self.engine_id) if self.auth_proto else b""
                self.priv_key = localize(self.priv_proto, self._priv_pw, self.engine_id) if self.priv_proto else b""
                self.discovered = True
                return
        raise V3Error("引擎发现失败：设备没有返回引擎 ID（检查地址、端口、ACL 与 UDP 161 是否放行）")

    def _exchange(self, rid, pdu_tag, oids, a, b):
        self.msg_id = rid
        vbs = bytearray()
        for o in oids:
            vbs += _btlv(0x30, _boid(o) + bytearray([0x05, 0x00]))
        pdu = _btlv(pdu_tag, _bint(rid) + _bint(a) + _bint(b) + _btlv(0x30, vbs))
        msg = self._build(pdu, self.engine_id, self.boots, self._engine_time())
        for _ in range(self.retries + 1):
            self.sock.sendto(msg, self.addr)
            self.requests += 1
            end = time.time() + self.timeout
            while True:
                left = end - time.time()
                if left <= 0:
                    break
                self.sock.settimeout(left)
                try:
                    data = bytearray(self.sock.recv(65535))
                except socket.timeout:
                    break
                try:
                    info = self._parse_msg(data)
                except V3Error:
                    raise
                except (IndexError, ValueError):
                    continue
                if info["msg_id"] != rid:
                    continue
                self._check_auth(data, info)
                return self._pdu(info)
        raise V3Error("请求超时：设备无响应（检查地址、UDP 161、ACL 与引擎 ID）")

    def _request(self, pdu_tag, oids, a=0, b=0):
        if not self.discovered:
            self.discover()
        try:
            return self._exchange(random.randint(1, 0x7FFFFFFF), pdu_tag, oids, a, b)
        except _TimeWindow:
            self.discovered = False
            self.discover()
            try:
                return self._exchange(random.randint(1, 0x7FFFFFFF), pdu_tag, oids, a, b)
            except _TimeWindow:
                raise V3Error("时间窗持续不同步：请检查设备与监控端的时间（NTP）是否一致")

    def get(self, oids):
        res = {}
        for o, v in self._request(0xA0, oids):
            if v is not None:
                res[o] = v
        return res

    def walk(self, base, limit=2048):
        """{index_suffix: value}：GETBULK 遍历一列 / 一棵子树，与 v2c 的 Client.walk 行为一致。"""
        base = base.strip(".")
        pre = base + "."
        res, cur = {}, base
        while len(res) < limit:
            rows = self._request(0xA5, [cur], 0, 25)
            if not rows:
                break
            done = False
            for o, v in rows:
                if not o.startswith(pre) or v is None:
                    done = True
                    break
                res[o[len(pre):]] = v
                cur = o
            if done:
                break
        return res
