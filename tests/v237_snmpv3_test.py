#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.37 SNMPv3（USM）：RFC / NIST 向量、与 mock 代理互通（MD5/DES、SHA/AES、noAuthNoPriv）、
错误区分（未知用户、摘要错误、时间窗、安全级别、解密失败）、时间窗重新发现、配置校验与 vault 加密、
探针参数注入、HTTP 保存与掩码回显。
Run: python3 -W ignore tests/v237_snmpv3_test.py
"""
import binascii
import contextlib
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="v237_snmpv3_")
DB = os.path.join(WORK, "monitor.db")
os.environ.update({"MONITOR_DB": DB, "MONITOR_TMP": WORK, "MONITOR_VAULT_KEY": "37" * 32})
os.environ.pop("MONITOR_DB_URL", None)

import monitor_db as mdb  # noqa: E402

mdb.DB_PATH = DB
import snmp_poll  # noqa: E402
import snmp_probe  # noqa: E402
import snmpv3 as V  # noqa: E402
import webapp  # noqa: E402

R = []
ENGINE = b"\x80\x00\x1f\x88\x80\x01\x02\x03\x04"
RPT = {"1": "1.3.6.1.6.3.15.1.1.1.0", "2": "1.3.6.1.6.3.15.1.1.2.0", "3": "1.3.6.1.6.3.15.1.1.3.0",
       "4": "1.3.6.1.6.3.15.1.1.4.0", "5": "1.3.6.1.6.3.15.1.1.5.0", "6": "1.3.6.1.6.3.15.1.1.6.0"}
VALUES = {
    "1.3.6.1.2.1.1.1.0": "TestSNMP agent v3", "1.3.6.1.2.1.1.2.0": "1.3.6.1.4.1.9.1.1",
    "1.3.6.1.2.1.1.3.0": 123456789, "1.3.6.1.2.1.1.4.0": "noc@example.test",
    "1.3.6.1.2.1.1.5.0": "sw-lab", "1.3.6.1.2.1.1.6.0": "机房 A",
    "1.3.6.1.2.1.2.2.1.2.1": "Gi0/1", "1.3.6.1.2.1.2.2.1.2.2": "Gi0/2", "1.3.6.1.2.1.2.2.1.2.3": "Gi0/3",
    "1.3.6.1.2.1.2.2.1.3.1": 6, "1.3.6.1.2.1.2.2.1.3.2": 6, "1.3.6.1.2.1.2.2.1.3.3": 6,
    "1.3.6.1.2.1.2.2.1.7.1": 1, "1.3.6.1.2.1.2.2.1.8.1": 1,
}


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + str(info)[:500]))


def hexs(b):
    return binascii.hexlify(b).decode()


def sv(v):
    """snmpv3 与 v2c 客户端一致：OCTET STRING 返回 bytes，比较前解码。"""
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else v


def _oid_key(oid):
    return [int(x) for x in oid.split(".")]


def _parse(data):
    """独立的报文解析（与客户端实现无关），用于 mock 代理取字段与认证字段位置。"""
    data = bytearray(data)
    _, msg, _, msg_pos = V._bread(data, 0)
    _, _, i, _ = V._bread(msg, 0)
    _, hdr, i, _ = V._bread(msg, i)
    _, mid, j, _ = V._bread(hdr, 0)
    _, _, j, _ = V._bread(hdr, j)
    _, fl, j, _ = V._bread(hdr, j)
    _, sec, i, sec_pos = V._bread(msg, i)
    _, usm, _, usm_pos = V._bread(sec, 0)
    p = 0
    _, eid, p, _ = V._bread(usm, p)
    _, boots, p, _ = V._bread(usm, p)
    _, et, p, _ = V._bread(usm, p)
    _, user, p, _ = V._bread(usm, p)
    _, auth, p, auth_pos = V._bread(usm, p)
    _, priv, p, _ = V._bread(usm, p)
    t, _, nxt, _ = V._bread(msg, i)
    return {"msg_id": V._buint(mid), "flags": bytearray(fl)[0],
            "engine_id": bytes(bytearray(eid)), "boots": V._buint(boots), "etime": V._buint(et),
            "user": bytes(bytearray(user)), "auth": bytes(bytearray(auth)), "priv": bytes(bytearray(priv)),
            "auth_pos": msg_pos + sec_pos + usm_pos + auth_pos, "data_tag": t, "data": bytes(msg[i:nxt])}


def _encode(rows):
    out = bytearray()
    for oid, val in rows:
        if val is None:
            body = bytearray([0x80, 0x00])
        elif isinstance(val, str):
            body = V._btlv(0x04, bytearray(val.encode("utf-8")))
        else:
            body = V._btlv(0x41, bytearray([(int(val) >> 8) & 0xFF, int(val) & 0xFF]))
        out += V._btlv(0x30, V._boid(oid) + body)
    return out


class Agent(threading.Thread):
    """只读 mock 代理：真实校验引擎发现、用户名、摘要、时间窗与解密，按 USM 规则回 Report。"""

    def __init__(self, user="", auth_proto="", auth_pw="", priv_proto="", priv_pw="",
                 boots=7, etime=1000, report_etime=None, always_wrong=False, values=None):
        threading.Thread.__init__(self)
        self.daemon = True
        self.user = user.encode("utf-8")
        self.auth_proto, self.priv_proto = auth_proto, priv_proto
        self.auth_key = V.localize(auth_proto, auth_pw, ENGINE) if auth_proto else b""
        self.priv_key = V.localize(priv_proto, priv_pw, ENGINE) if priv_proto else b""
        self.boots, self.etime = boots, etime
        self.report_etime = etime if report_etime is None else report_etime
        self.always_wrong = always_wrong
        self.values = dict(VALUES, **(values or {}))
        self.discoveries = 0
        self.bad_sign = False
        self.salt = 0
        self.sock = None
        self.running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass

    def run(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except Exception:                                        # noqa: BLE001 - 超时或已关闭
                continue
            try:
                out = self.handle(bytearray(data))
            except Exception:                                        # noqa: BLE001 - mock 里出错就当没收到
                out = None
            if out:
                try:
                    self.sock.sendto(out, addr)
                except OSError:
                    pass

    def report(self, rid, code):
        rows = [(RPT[code], 0)]
        return self.reply(rid, 0, rows, 0, b"", b"", tag=0xA8)

    def handle(self, data):
        info = _parse(data)
        rid = info["msg_id"]
        if not info["engine_id"]:
            self.discoveries += 1
            et = self.report_etime if (self.always_wrong or self.discoveries == 1) else self.etime
            return self.reply(rid, 0, [(RPT["4"], 0)], 0, b"", b"", tag=0xA8, etime=et)
        if info["user"] != self.user:
            return self.report(rid, "3")
        if abs(info["etime"] - self.etime) > 150:
            return self.report(rid, "2")
        if info["flags"] & 0x01:
            if not self.auth_proto:
                return self.report(rid, "1")
            buf = bytearray(data)
            for i in range(12):
                buf[info["auth_pos"] + i] = 0
            if V._hmac(self.auth_proto, self.auth_key, bytes(buf))[:12] != info["auth"]:
                return self.report(rid, "5")
        scoped = info["data"]
        if info["flags"] & 0x02:
            if not self.priv_proto:
                return self.report(rid, "1")
            try:
                scoped = self.decrypt(self._ct(info), info)
                tag, body, _, _ = V._bread(scoped, 0)
                if tag != 0x30:
                    raise ValueError("bad scoped pdu")
            except Exception:                                        # noqa: BLE001 - 密钥不对就是解不开
                return self.report(rid, "6")
        else:
            _, body, _, _ = V._bread(scoped, 0)
        _, _, k, _ = V._bread(body, 0)                               # contextEngineID
        _, _, k, _ = V._bread(body, k)                               # contextName
        tag, pdu, _, _ = V._bread(body, k)
        return self.answer(rid, info, tag, pdu)

    def _ct(self, info):
        _, body, _, _ = V._bread(info["data"], 0)
        return bytes(bytearray(body))

    def decrypt(self, ct, info):
        salt = info["priv"]
        if self.priv_proto == "des":
            iv = bytearray([self.priv_key[8 + i] ^ salt[i] for i in range(8)])
            return V.des_cbc_decrypt(self.priv_key[:8], iv, ct)
        iv = struct.pack("!I", info["boots"]) + struct.pack("!I", info["etime"]) + salt
        return V.aes_cfb_decrypt(self.priv_key[:16], iv, ct)

    def encrypt(self, plain, info):
        self.salt += 1
        if self.priv_proto == "des":
            salt = struct.pack("!I", self.boots) + struct.pack("!I", self.salt)
            iv = bytearray([self.priv_key[8 + i] ^ salt[i] for i in range(8)])
            pad = (8 - len(plain) % 8) % 8
            return salt, V.des_cbc_encrypt(self.priv_key[:8], iv, bytes(bytearray(plain) + bytearray(pad)))
        salt = b"\x00\x00\x00\x09" + struct.pack("!I", self.salt)
        iv = struct.pack("!I", self.boots) + struct.pack("!I", self.etime) + salt
        return salt, V.aes_cfb_encrypt(self.priv_key[:16], iv, plain)

    def answer(self, rid, info, tag, body):
        _, _, i, _ = V._bread(body, 0)                               # request-id
        _, _, i, _ = V._bread(body, i)                               # error-status / non-repeaters
        _, _, i, _ = V._bread(body, i)                               # error-index / max-repetitions
        _, vbl, i, _ = V._bread(body, i)
        want, k = [], 0
        while k < len(vbl):
            _, vb, k, _ = V._bread(vbl, k)
            _, ob, j, _ = V._bread(vb, 0)
            want.append(V._boid_str(ob))
        rows = []
        if tag == 0xA5 and want:
            keys = sorted(self.values, key=_oid_key)
            after = [x for x in keys if _oid_key(x) > _oid_key(want[0])]
            rows = [(x, self.values[x]) for x in after[:25]]
        else:
            rows = [(x, self.values.get(x)) for x in want]
        return self.reply(rid, info["flags"], rows, info["boots"], info["user"], info["priv"])

    def reply(self, rid, flags, rows, boots, user, priv, tag=0xA2, etime=None):
        flags = flags & 0x03
        pdu = V._btlv(tag, V._bint(rid) + V._bint(0) + V._bint(0) + V._btlv(0x30, _encode(rows)))
        scoped = V._btlv(0x30, V._btlv(0x04, ENGINE) + V._btlv(0x04, b"") + pdu)
        salt = b""
        if flags & 0x02:
            salt, scoped = self.encrypt(scoped, {"boots": boots, "etime": etime if etime is not None else self.etime,
                                                 "priv": priv})
            scoped = V._btlv(0x04, scoped)
        auth = b"\x00" * 12 if flags & 0x01 else b""
        usm = V._btlv(0x30, V._btlv(0x04, ENGINE) + V._bint(self.boots) +
                      V._bint(self.etime if etime is None else etime) + V._btlv(0x04, user) +
                      V._btlv(0x04, auth) + V._btlv(0x04, salt))
        hdr = V._btlv(0x30, V._bint(rid) + V._bint(65507) + V._btlv(0x04, bytearray([flags])) + V._bint(3))
        msg = bytearray(V._btlv(0x30, V._bint(3) + hdr + V._btlv(0x04, usm) + scoped))
        if flags & 0x01:
            pos = _parse(bytes(msg))["auth_pos"]
            key = self.auth_key
            if self.bad_sign:
                key = V.localize(self.auth_proto, "another-password", ENGINE)
            mac = V._hmac(self.auth_proto, key, bytes(msg))[:12]
            for i in range(12):
                msg[pos + i] = mac[i]
        return bytes(msg)


def client_for(agent, user="monitor", auth_proto="", auth_pw="", priv_proto="", priv_pw="", **kw):
    return V.V3Client("127.0.0.1", agent.port, user, auth_proto, auth_pw, priv_proto, priv_pw,
                      timeout=1, retries=1, **kw)


def t_crypto():
    k = binascii.unhexlify("0123456789ABCDEF")
    c = V.des_block(k, binascii.unhexlify("4E6F772069732074"))
    check("DES 单块向量（FIPS 81）", hexs(c) == "3fa40e8a984d4815", hexs(c))
    check("DES 解密还原", hexs(V.des_block(k, c, decrypt=True)) == "4e6f772069732074")
    k2 = binascii.unhexlify("0123456789abcdef")
    iv = binascii.unhexlify("1234567890abcdef")
    plain = b"snmp v3 des-cbc payload"
    pad = b"\x00" * ((8 - len(plain) % 8) % 8)
    check("DES-CBC 往返", V.des_cbc_decrypt(k2, iv, V.des_cbc_encrypt(k2, iv, plain + pad))[:len(plain)] == plain)
    ak = binascii.unhexlify("000102030405060708090a0b0c0d0e0f")
    check("AES-128 单块向量（FIPS-197）",
          hexs(V.aes_block(ak, binascii.unhexlify("00112233445566778899aabbccddeeff"))) == "69c4e0d86a7b0430d8cdb78070b4c55a")
    ck = binascii.unhexlify("2b7e151628aed2a6abf7158809cf4f3c")
    iv2 = binascii.unhexlify("000102030405060708090a0b0c0d0e0f")
    pt = binascii.unhexlify("6bc1bee22e409f96e93d7e117393172a")
    ct = V.aes_cfb_encrypt(ck, iv2, pt)
    check("AES-128-CFB 向量（NIST SP800-38A）", hexs(ct) == "3b3fd92eb72dad20333449f8e83cfb4a", hexs(ct))
    check("AES-128-CFB 解密还原", V.aes_cfb_decrypt(ck, iv2, ct) == pt)
    eid = binascii.unhexlify("000000000000000000000002")
    check("RFC 3414 MD5 Ku", hexs(V.password_key("md5", "maplesyrup")) == "9faf3283884e92834ebc9847d8edd963")
    check("RFC 3414 MD5 Kul", hexs(V.localize("md5", "maplesyrup", eid)) == "526f5eed9fcce26f8964c2930787d82b",
          hexs(V.localize("md5", "maplesyrup", eid)))
    check("RFC 3414 SHA Ku", hexs(V.password_key("sha", "maplesyrup")) == "9fb5cc0381497b3793528939ff788d5d79145211")
    check("RFC 3414 SHA Kul", hexs(V.localize("sha", "maplesyrup", eid)) == "6695febc9288e36282235fc7151f128497b38f3f",
          hexs(V.localize("sha", "maplesyrup", eid)))


def t_client():
    a = Agent("monitor", "md5", "authpass123", "des", "privpass123")
    a.start()
    c = client_for(a, "monitor", "md5", "authpass123", "des", "privpass123")
    try:
        g = c.get(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"])
        check("authPriv + MD5/DES 取值", sv(g.get("1.3.6.1.2.1.1.5.0")) == "sw-lab", g)
        w = c.walk("1.3.6.1.2.1.2.2.1.2")
        check("GETBULK 走完 3 个接口", len(w) == 3 and sv(w.get("2")) == "Gi0/2", w)
        check("请求计数与引擎发现", c.requests >= 3 and a.discoveries == 1, (c.requests, a.discoveries))
    finally:
        c.close()
        a.stop()

    a = Agent("monitor", "sha", "authpass123", "aes", "privpass123")
    a.start()
    c = client_for(a, "monitor", "sha", "authpass123", "aes", "privpass123")
    try:
        g = c.get(["1.3.6.1.2.1.1.1.0"])
        check("authPriv + SHA/AES 取值", sv(g.get("1.3.6.1.2.1.1.1.0")) == "TestSNMP agent v3", g)
    finally:
        c.close()
        a.stop()

    a = Agent("monitor", "sha", "authpass123")
    a.start()
    c = client_for(a, "monitor", "sha", "authpass123")
    try:
        g = c.get(["1.3.6.1.2.1.1.5.0"])
        check("authNoPriv 取值", sv(g.get("1.3.6.1.2.1.1.5.0")) == "sw-lab", g)
    finally:
        c.close()
        a.stop()

    a = Agent("probe")
    a.start()
    c = client_for(a, "probe")
    try:
        g = c.get(["1.3.6.1.2.1.1.5.0"])
        check("noAuthNoPriv 取值", sv(g.get("1.3.6.1.2.1.1.5.0")) == "sw-lab", g)
    finally:
        c.close()
        a.stop()


def t_errors():
    a = Agent("monitor", "md5", "authpass123", "des", "privpass123")
    a.start()
    try:
        c = client_for(a, "nobody", "md5", "authpass123")
        try:
            c.get(["1.3.6.1.2.1.1.1.0"])
            check("未知用户名给出明确原因", False, "没有报错")
        except V.V3Error as e:
            check("未知用户名给出明确原因", "未知用户名" in str(e), str(e))
        finally:
            c.close()
        c = client_for(a, "monitor", "md5", "wrongpass123")
        try:
            c.get(["1.3.6.1.2.1.1.1.0"])
            check("认证密钥错误给出明确原因", False, "没有报错")
        except V.V3Error as e:
            check("认证密钥错误给出明确原因", "认证失败" in str(e), str(e))
        finally:
            c.close()
        c = client_for(a, "monitor", "md5", "authpass123", "des", "wrongpass123")
        try:
            c.get(["1.3.6.1.2.1.1.1.0"])
            check("加密密钥错误给出明确原因", False, "没有报错")
        except V.V3Error as e:
            check("加密密钥错误给出明确原因", "解密失败" in str(e), str(e))
        finally:
            c.close()
        a.bad_sign = True
        c = client_for(a, "monitor", "md5", "authpass123")
        try:
            c.get(["1.3.6.1.2.1.1.1.0"])
            check("响应摘要错误被拒绝", False, "没有报错")
        except V.V3Error as e:
            check("响应摘要错误被拒绝", "摘要校验失败" in str(e), str(e))
        finally:
            c.close()
            a.bad_sign = False
    finally:
        a.stop()

    a = Agent("monitor")                                             # 设备没有为这个用户开认证
    a.start()
    try:
        c = client_for(a, "monitor", "md5", "authpass123")
        try:
            c.get(["1.3.6.1.2.1.1.1.0"])
            check("安全级别不支持给出明确原因", False, "没有报错")
        except V.V3Error as e:
            check("安全级别不支持给出明确原因", "安全级别" in str(e), str(e))
        finally:
            c.close()
    finally:
        a.stop()

    for name, kw in (("加密没有认证被拒绝", {"priv_proto": "aes", "priv_key": "privpass123"}),
                     ("认证密钥太短被拒绝", {"auth_proto": "md5", "auth_key": "short"})):
        try:
            V.V3Client("127.0.0.1", 161, "monitor", **kw)
            check(name, False, "没有报错")
        except V.V3Error as e:
            check(name, "认证" in str(e) or "加密" in str(e), str(e))

    c = V.V3Client("127.0.0.1", 161, "monitor", "md5", "authpass123", timeout=0.2, retries=0)
    t0 = time.time()
    try:
        c.get(["1.3.6.1.2.1.1.1.0"])
        check("不可达设备超时并给出原因", False, "没有报错")
    except V.V3Error as e:
        check("不可达设备超时并给出原因", "引擎发现失败" in str(e) and time.time() - t0 < 5, str(e))
    finally:
        c.close()


def t_timewindow():
    a = Agent("monitor", "sha", "authpass123", report_etime=200)      # 首次发现给错的引擎时间
    a.start()
    c = client_for(a, "monitor", "sha", "authpass123")
    try:
        g = c.get(["1.3.6.1.2.1.1.5.0"])
        check("时间窗不同步时重新发现并重试成功", sv(g.get("1.3.6.1.2.1.1.5.0")) == "sw-lab" and a.discoveries == 2,
              (g, a.discoveries))
    finally:
        c.close()
        a.stop()

    a = Agent("monitor", "sha", "authpass123", etime=2000, report_etime=1000, always_wrong=True)
    a.start()
    c = client_for(a, "monitor", "sha", "authpass123")
    try:
        c.get(["1.3.6.1.2.1.1.5.0"])
        check("时间窗异常持续时报错", False, "没有报错")
    except V.V3Error as e:
        check("时间窗异常持续时报错", "时间窗" in str(e), str(e))
    finally:
        c.close()
        a.stop()


def t_poll_integration():
    a = Agent("monitor", "md5", "authpass123", "des", "privpass123")
    a.start()
    try:
        out = snmp_poll.poll({"host": "127.0.0.1", "port": a.port, "version": "3", "v3_user": "monitor",
                              "auth_proto": "md5", "auth_key": "authpass123",
                              "priv_proto": "des", "priv_key": "privpass123", "timeout": 1, "retries": 1})
        check("poll() 走 v3 通道取到系统信息", out.get("ok") and out.get("sys_name") == "sw-lab", out.get("error"))
        check("poll() 识别厂商与接口数", out.get("vendor") == "cisco" and len(out.get("ifs") or []) >= 1,
              (out.get("vendor"), len(out.get("ifs") or [])))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            snmp_poll.main({"host": "127.0.0.1", "port": a.port, "version": "3", "v3_user": "monitor",
                            "auth_proto": "md5", "auth_key": "wrongpass123", "timeout": 1, "retries": 1})
        printed = buf.getvalue()
        res = json.loads(printed.split("@@SNMP@@", 1)[1]) if "@@SNMP@@" in printed else {}
        check("main() 把 v3 错误转成可读原因", res.get("ok") is False and "SNMPv3 失败" in (res.get("error") or ""), printed[-200:])
    finally:
        a.stop()

    a = Agent("monitor")
    a.start()
    try:
        out = snmp_poll.device({"host": "127.0.0.1", "port": a.port, "version": "3", "v3_user": "nobody",
                                "snmp_on": True, "ping": False, "timeout": 1, "retries": 0})
        err = (out.get("snmp") or {}).get("error", "")
        check("device() 的 v3 失败原因写进快照", out.get("ok") is False and "SNMPv3 失败" in err, err)
    finally:
        a.stop()


def t_config():
    js = mdb.clean_snmp({"version": "3", "v3_user": "monitor", "auth_proto": "sha", "auth_key": "authpass123",
                         "priv_proto": "aes", "priv_key": "privpass123", "vendor": "cisco"}, None)
    raw = json.loads(js)
    check("v3 配置不写团体字", raw.get("community", "") == "" and raw.get("version") == "3", raw)
    check("v3 认证与加密密钥加密入库", "authpass123" not in js and "privpass123" not in js, js[:120])
    sn = mdb.snmp_of({"snmp": js})
    check("读取时解封 v3 密钥", sn.get("auth_key") == "authpass123" and sn.get("priv_key") == "privpass123", sn)
    js2 = mdb.clean_snmp({"version": "3", "v3_user": "monitor", "auth_proto": "sha", "priv_proto": "aes"}, js)
    check("密钥留空沿用已保存的值", mdb.snmp_of({"snmp": js2}).get("priv_key") == "privpass123")
    js3 = mdb.clean_snmp({"version": "3", "v3_user": "monitor", "auth_proto": "", "auth_key": "",
                          "priv_proto": "", "priv_key": ""}, js)
    sn3 = mdb.snmp_of({"snmp": js3})
    check("可以降级到 noAuthNoPriv 且清空旧密钥", sn3.get("auth_key") == "" and sn3.get("priv_key") == ""
          and sn3.get("auth_proto") == "", sn3)
    check("改一个字段时协议沿用旧值",
          mdb.snmp_of({"snmp": mdb.clean_snmp({"v3_user": "monitor2"}, js)}).get("auth_proto") == "sha")

    def bad(name, payload, expect, old=None):
        try:
            mdb.clean_snmp(payload, old)
            check(name, False, "没有报错")
        except mdb.ValidationError as e:
            check(name, expect in str(e), str(e))

    bad("v3 必须有用户名", {"version": "3", "auth_proto": ""}, "用户名")
    bad("v3 用户名不允许空格", {"version": "3", "v3_user": "a b"}, "用户名")
    bad("加密必须同时认证", {"version": "3", "v3_user": "monitor", "priv_proto": "aes", "priv_key": "privpass123"},
        "必须同时启用认证")
    bad("认证密钥至少 8 位", {"version": "3", "v3_user": "monitor", "auth_proto": "md5", "auth_key": "short"},
        "至少 8 个字符")
    bad("填了密钥没选协议", {"version": "3", "v3_user": "monitor", "auth_key": "authpass123"}, "选择认证协议")
    bad("认证协议取值受限", {"version": "3", "v3_user": "monitor", "auth_proto": "sha256"}, "MD5 或 SHA")
    bad("加密协议取值受限", {"version": "3", "v3_user": "monitor", "auth_proto": "md5",
                             "auth_key": "authpass123", "priv_proto": "3des"}, "DES 或 AES")
    bad("v2c 仍要求团体字", {"version": "2c"}, "团体字")

    p = mdb.public_server({"snmp": js})
    check("列表接口不回传 v3 密钥", p["snmp"].get("auth_key") == "" and p["snmp"].get("priv_key") == ""
          and p["snmp"].get("has_auth_key") and p["snmp"].get("has_priv_key"), p["snmp"])
    check("列表接口保留用户名与协议", p["snmp"].get("v3_user") == "monitor" and p["snmp"].get("auth_proto") == "sha")

    dv = mdb.clean_device({"snmp_on": True, "version": "3", "v3_user": "monitor", "auth_proto": "md5",
                           "auth_key": "authpass123", "priv_proto": "", "priv_key": "", "ping": True}, None)
    check("通用设备也能配 v3", mdb.snmp_of({"snmp": dv}).get("v3_user") == "monitor")
    dv2 = mdb.clean_device({"snmp_on": False, "ping": True}, dv)
    check("关掉 SNMP 时保留 v3 配置", mdb.snmp_of({"snmp": dv2}).get("auth_key") == "authpass123")
    dv3 = mdb.clean_device({"snmp_on": True, "version": "2c", "community": "public", "ping": True}, dv)
    check("切回 v2c 后不再保留 v3 密钥", "auth_key" not in mdb.snmp_of({"snmp": dv3}))


def t_probe():
    src = snmp_probe._source()
    check("探针脚本内联 v3 客户端", "class V3Client(object)" in src and "def discover(self)" in src)
    srv = {"id": "sw1", "host": "10.0.0.2", "port": 161, "conn_type": "snmp", "snmp": mdb.clean_snmp(
        {"version": "3", "v3_user": "monitor", "auth_proto": "sha", "auth_key": "authpass123",
         "priv_proto": "aes", "priv_key": "privpass123", "vendor": "cisco"}, None)}
    got = {}
    old = snmp_probe.run_poller
    snmp_probe.run_poller = lambda server, params, quick=False: (got.update(params) or (True, {"ok": True}, ""))
    try:
        snmp_probe.poll_server(srv)
    finally:
        snmp_probe.run_poller = old
    check("采集参数带上版本与 v3 凭据", got.get("version") == "3" and got.get("v3_user") == "monitor"
          and got.get("auth_key") == "authpass123" and got.get("priv_proto") == "aes", got)

    dev = {"id": "ups1", "host": "10.0.0.3", "port": 161, "conn_type": "device",
           "snmp": mdb.clean_device({"snmp_on": True, "version": "3", "v3_user": "monitor", "auth_proto": "md5",
                                     "auth_key": "authpass123", "ping": True}, None)}
    d = snmp_probe.device_params(dev, None)
    check("通用设备模板参数也带 v3", d.get("version") == "3" and d.get("v3_user") == "monitor", d.get("version"))

    got2 = {}
    old = snmp_probe.run_poller
    snmp_probe.run_poller = lambda server, params, quick=False: (got2.update(params) or (True, {"rows": []}, ""))
    try:
        snmp_probe.walk(srv, "1.3.6.1.2.1.1")
    finally:
        snmp_probe.run_poller = old
    check("AI 走查子树时也带 v3", got2.get("version") == "3" and got2.get("v3_user") == "monitor", got2.get("version"))


class Client(object):
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, method, path, body=None):
        import http.client
        headers = {"X-Requested-With": "monitor"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, payload, headers)
            r = conn.getresponse()
            raw, hdrs = r.read(), {k.lower(): v for k, v in r.getheaders()}
            if hdrs.get("set-cookie"):
                self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return r.status, raw, hdrs
        finally:
            conn.close()


def t_http():
    mdb.init_db()
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "security", json.dumps({"mfa": "off", "new_device_notify": False}))
        conn.execute("INSERT OR REPLACE INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) "
                     "VALUES(?,?,?,1,1,'',?,1)", ("admin", mdb.hash_password("Passw0rd!x"), "admin", int(time.time())))
        conn.commit()
    finally:
        conn.close()
    server = webapp.ThreadedHTTPServer(("127.0.0.1", 0), webapp.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    agent = Agent("monitor", "sha", "authpass123", "aes", "privpass123")
    agent.start()
    try:
        admin = Client(port)
        admin.req("POST", "/api/login", {"username": "admin", "password": "Passw0rd!x"})
        st, raw, _ = admin.req("POST", "/api/admin/servers", {
            "id": "sw-v3", "name": "核心交换机 v3", "conn_type": "snmp", "host": "127.0.0.1",
            "port": agent.port, "snmp": {"version": "3", "v3_user": "monitor", "auth_proto": "sha",
                                         "auth_key": "authpass123", "priv_proto": "aes",
                                         "priv_key": "privpass123", "vendor": "cisco", "probe": ""}})
        body = json.loads(raw.decode("utf-8")) if raw else {}
        check("HTTP 保存 v3 网络设备", st == 200 and body.get("ok"), (st, raw[:200]))
        st, raw, _ = admin.req("GET", "/api/admin/servers")
        rows = (json.loads(raw.decode("utf-8")) or {}).get("servers") or []
        row = [x for x in rows if x["id"] == "sw-v3"]
        sn = (row[0].get("snmp") or {}) if row else {}
        check("列表回显 v3 用户名与协议", sn.get("v3_user") == "monitor" and sn.get("auth_proto") == "sha", sn)
        check("列表不回传 v3 密钥", sn.get("auth_key") == "" and sn.get("priv_key") == ""
              and sn.get("has_auth_key") and sn.get("has_priv_key"), sn)
        conn = mdb.connect()
        try:
            stored = conn.execute("SELECT snmp FROM servers WHERE id='sw-v3'").fetchone()["snmp"]
        finally:
            conn.close()
        check("数据库里没有 v3 密钥明文", "authpass123" not in stored and "privpass123" not in stored, stored[:160])
        st, raw, _ = admin.req("POST", "/api/admin/servers", {
            "id": "sw-bad", "name": "错误配置", "conn_type": "snmp", "host": "10.0.0.10", "port": 161,
            "snmp": {"version": "3", "v3_user": "monitor", "auth_proto": "", "priv_proto": "aes",
                     "priv_key": "privpass123"}})
        check("HTTP 拒绝加密但未认证的配置", st == 400 and "认证" in json.loads(raw.decode("utf-8")).get("error", ""),
              (st, raw[:200]))
        st, raw, _ = admin.req("POST", "/api/admin/servers/sw-v3/update", {"name": "核心交换机 v3 改"})
        check("HTTP 更新时不带密钥也保留原配置", st == 200, (st, raw[:150]))
        conn = mdb.connect()
        try:
            row = mdb.snmp_of(mdb.get_server(conn, "sw-v3"))
        finally:
            conn.close()
        check("更新后 v3 密钥仍在", row.get("auth_key") == "authpass123" and row.get("v3_user") == "monitor", row)
    finally:
        server.shutdown()
        server.server_close()
        agent.stop()


def main():
    t_crypto()
    t_client()
    t_errors()
    t_timewindow()
    t_poll_integration()
    t_config()
    t_probe()
    t_http()
    ok = sum(1 for x in R if x)
    print("%d/%d passed" % (ok, len(R)))
    return 0 if ok == len(R) else 1


if __name__ == "__main__":
    sys.exit(main())
