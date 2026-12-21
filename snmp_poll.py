# -*- coding: utf-8 -*-
"""SNMP v2c / v3 poller for network devices (v2.10, v3 in 2.37.0).

Standalone on purpose: the collector either runs it on the monitoring server (device reachable directly) or sends
its source over SSH to a monitored Linux server in the device's network (the "probe") and runs it there with
python3 (or python 2.7). Standard library only; Python 2.7 / 3.x compatible; read-only (GET / GETNEXT / GETBULK).

Usage from the collector: source + "\\nmain(PARAMS)\\n", where PARAMS = {"host", "port", "community", "vendor"}
(v3 instead: "version": "3", "v3_user", "auth_proto", "auth_key", "priv_proto", "priv_key").
Prints one line "@@SNMP@@" + JSON.
"""
import json
import random
import socket
import struct
import sys
import time

try:                                                       # 本机执行时直接导入；探针上由 snmp_probe 注入源码
    from snmpv3 import V3Client, V3Error
except ImportError:
    V3Client = None

    class V3Error(Exception):
        """snmpv3.py 未注入时的占位，保证下面的 except 子句在任何环境下都能解析。"""


def _client(params):
    """按 version 返回只读客户端（v3 与 v2c 的 get / walk / close 接口一致）。"""
    if str(params.get("version") or "2c") == "3":
        if V3Client is None:
            raise SnmpError("缺少 SNMPv3 支持模块（snmpv3.py）")
        return V3Client(params["host"], params.get("port", 161), params.get("v3_user") or "",
                        auth_proto=params.get("auth_proto") or "", auth_key=params.get("auth_key") or "",
                        priv_proto=params.get("priv_proto") or "", priv_key=params.get("priv_key") or "",
                        timeout=float(params.get("timeout", 2)), retries=int(params.get("retries", 2)))
    return Client(params["host"], params.get("port", 161), params.get("community", "public"),
                  timeout=float(params.get("timeout", 2)), retries=int(params.get("retries", 2)))


# ------------------------------------------------------------------ BER
def _len(n):
    if n < 0x80:
        return bytearray([n])
    b = bytearray()
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytearray([0x80 | len(b)]) + b


def _tlv(tag, body):
    body = bytearray(body)
    return bytearray([tag]) + _len(len(body)) + body


def _int(v):
    b = bytearray()
    while True:
        b.insert(0, v & 0xFF)
        v >>= 8
        if (v == 0 and not b[0] & 0x80) or (v == -1 and b[0] & 0x80):
            break
    return _tlv(0x02, b)


def _oid_enc(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    b = bytearray([p[0] * 40 + p[1]])
    for n in p[2:]:
        chunk = bytearray([n & 0x7F])
        n >>= 7
        while n:
            chunk.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        b += chunk
    return _tlv(0x06, b)


def _read(buf, i):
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
    return tag, buf[i:i + n], i + n


def _oid_dec(b):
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


def _uint(b):
    v = 0
    for x in b:
        v = (v << 8) | x
    return v


def _value(tag, b):
    if tag == 0x02:
        v = _uint(b)
        if b and b[0] & 0x80:
            v -= 1 << (8 * len(b))
        return v
    if tag == 0x04:
        return bytes(b)
    if tag == 0x06:
        return _oid_dec(b)
    if tag == 0x40:
        return ".".join(str(x) for x in b)
    if tag in (0x41, 0x42, 0x43, 0x46):
        return _uint(b)
    if tag in (0x80, 0x81, 0x82):
        return None                                     # noSuchObject / noSuchInstance / endOfMibView
    return bytes(b)


class SnmpError(Exception):
    pass


class Client(object):
    def __init__(self, host, port=161, community="public", timeout=2.0, retries=2):
        self.addr = (host, int(port))
        self.community = community.encode("utf-8") if not isinstance(community, bytes) else community
        self.timeout, self.retries = timeout, retries
        info = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM)[0]
        self.addr = info[4]
        self.sock = socket.socket(info[0], socket.SOCK_DGRAM)
        self.requests = 0

    def close(self):
        self.sock.close()

    def _request(self, pdu_tag, oids, a=0, b=0):
        rid = random.randint(1, 0x7FFFFFFF)
        vbs = bytearray()
        for o in oids:
            vbs += _tlv(0x30, _oid_enc(o) + bytearray([0x05, 0x00]))
        pdu = _tlv(pdu_tag, _int(rid) + _int(a) + _int(b) + _tlv(0x30, vbs))
        msg = bytes(_tlv(0x30, _int(1) + _tlv(0x04, self.community) + pdu))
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
                    out = self._parse(data, rid)
                except (IndexError, ValueError):
                    continue
                if out is not None:
                    return out
        raise SnmpError("timeout")

    def _parse(self, data, rid):
        _, msg, _ = _read(data, 0)
        _, _, i = _read(msg, 0)                         # version
        _, _, i = _read(msg, i)                         # community
        tag, pdu, _ = _read(msg, i)
        if tag != 0xA2:
            return None
        _, r, j = _read(pdu, 0)
        if _uint(r) != rid:
            return None
        _, es, j = _read(pdu, j)
        _, _, j = _read(pdu, j)
        if _uint(es):
            raise SnmpError("error-status %d" % _uint(es))
        _, vbl, _ = _read(pdu, j)
        out, k = [], 0
        while k < len(vbl):
            _, vb, k = _read(vbl, k)
            _, ob, m = _read(vb, 0)
            t, vv, _ = _read(vb, m)
            out.append((_oid_dec(ob), _value(t, vv)))
        return out

    def get(self, oids):
        res = {}
        for o, v in self._request(0xA0, oids):
            if v is not None:
                res[o] = v
        return res

    def walk(self, base, limit=2048):
        """{index_suffix: value} for a column / subtree, using GETBULK."""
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


# ------------------------------------------------------------------ device data
SYS = {"descr": "1.3.6.1.2.1.1.1.0", "oid": "1.3.6.1.2.1.1.2.0", "uptime": "1.3.6.1.2.1.1.3.0",
       "contact": "1.3.6.1.2.1.1.4.0", "name": "1.3.6.1.2.1.1.5.0", "location": "1.3.6.1.2.1.1.6.0"}
ENTERPRISE = (("1.3.6.1.4.1.25506.", "h3c"), ("1.3.6.1.4.1.2011.10.", "h3c"), ("1.3.6.1.4.1.2011.", "huawei"),
              ("1.3.6.1.4.1.9.", "cisco"), ("1.3.6.1.4.1.12356.", "fortinet"))
# (cpu column, mem column) per vendor; tried in order, first non-empty wins
ENTITY = {
    "h3c": [("1.3.6.1.4.1.25506.2.6.1.1.1.1.6", "1.3.6.1.4.1.25506.2.6.1.1.1.1.8"),
            ("1.3.6.1.4.1.2011.10.2.6.1.1.1.1.6", "1.3.6.1.4.1.2011.10.2.6.1.1.1.1.8")],
    "huawei": [("1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5", "1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7"),
               ("1.3.6.1.4.1.2011.6.3.4.1.2", "")],
}
PHYS_TYPES = (6, 62, 69, 117)                           # ethernet-like; LAG / VLAN / loopback excluded from totals


def _s(v):
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return v.decode("latin-1")
    return "" if v is None else str(v)


def _maxpos(d):
    vals = [int(v) for v in d.values() if isinstance(v, int) and 0 < v <= 100]
    return max(vals) if vals else None


def vendor_of(sys_oid, descr):
    d = descr.lower()
    if "fortigate" in d or "fortios" in d:
        return "fortinet"
    if "h3c" in d or "comware" in d:
        return "h3c"
    for pre, v in ENTERPRISE:
        if sys_oid.startswith(pre):
            return v
    if "huawei" in d or "vrp" in d:
        return "huawei"
    if "cisco" in d:
        return "cisco"
    return "other"


def cpu_mem(c, vendor):
    if vendor == "fortinet":
        g = c.get(["1.3.6.1.4.1.12356.101.4.1.3.0", "1.3.6.1.4.1.12356.101.4.1.4.0"])
        return g.get("1.3.6.1.4.1.12356.101.4.1.3.0"), g.get("1.3.6.1.4.1.12356.101.4.1.4.0")
    if vendor == "cisco":
        cpu = c.walk("1.3.6.1.4.1.9.9.109.1.1.1.1.8")                     # cpmCPUTotal5minRev
        if not cpu:
            cpu = c.walk("1.3.6.1.4.1.9.9.109.1.1.1.1.5")                 # cpmCPUTotal5min (old)
        cpu_v = int(round(sum(cpu.values()) / float(len(cpu)))) if cpu else None
        used = c.walk("1.3.6.1.4.1.9.9.109.1.1.1.1.12")
        free = c.walk("1.3.6.1.4.1.9.9.109.1.1.1.1.13")
        if not used:
            used, free = c.walk("1.3.6.1.4.1.9.9.48.1.1.1.5"), c.walk("1.3.6.1.4.1.9.9.48.1.1.1.6")
        mem = None
        tu, tf = sum(used.values()), sum(free.values())
        if tu + tf > 0:
            mem = round(tu * 100.0 / (tu + tf), 1)
        return cpu_v, mem
    for cpu_col, mem_col in ENTITY.get(vendor, []):
        cpu = _maxpos(c.walk(cpu_col))
        mem = _maxpos(c.walk(mem_col)) if mem_col else None
        if cpu is not None or mem is not None:
            return cpu, mem
    # generic: HOST-RESOURCES-MIB
    load = c.walk("1.3.6.1.2.1.25.3.3.1.2")
    cpu = int(round(sum(load.values()) / float(len(load)))) if load else None
    mem = None
    types = c.walk("1.3.6.1.2.1.25.2.3.1.2")
    for idx, t in types.items():
        if t == "1.3.6.1.2.1.25.2.1.2":                                   # hrStorageRam
            g = c.get(["1.3.6.1.2.1.25.2.3.1.5." + idx, "1.3.6.1.2.1.25.2.3.1.6." + idx])
            size, used = g.get("1.3.6.1.2.1.25.2.3.1.5." + idx), g.get("1.3.6.1.2.1.25.2.3.1.6." + idx)
            if size:
                mem = round(used * 100.0 / size, 1)
            break
    return cpu, mem


def interfaces(c, limit=512):
    cols = {"descr": "1.3.6.1.2.1.2.2.1.2", "type": "1.3.6.1.2.1.2.2.1.3", "speed": "1.3.6.1.2.1.2.2.1.5",
            "admin": "1.3.6.1.2.1.2.2.1.7", "oper": "1.3.6.1.2.1.2.2.1.8", "in_err": "1.3.6.1.2.1.2.2.1.14",
            "out_err": "1.3.6.1.2.1.2.2.1.20", "name": "1.3.6.1.2.1.31.1.1.1.1", "in": "1.3.6.1.2.1.31.1.1.1.6",
            "out": "1.3.6.1.2.1.31.1.1.1.10", "hspeed": "1.3.6.1.2.1.31.1.1.1.15", "alias": "1.3.6.1.2.1.31.1.1.1.18"}
    t = {}
    for k, o in cols.items():
        t[k] = c.walk(o, limit)
    if not t["in"]:                                                       # no 64-bit counters (old devices)
        t["in"], t["out"] = c.walk("1.3.6.1.2.1.2.2.1.10", limit), c.walk("1.3.6.1.2.1.2.2.1.16", limit)
    out = []
    for idx in sorted(t["descr"], key=lambda x: int(x) if x.isdigit() else 0)[:limit]:
        sp = t["hspeed"].get(idx)
        speed = int(sp) if sp else int((t["speed"].get(idx) or 0) // 1000000)
        out.append({"idx": int(idx) if idx.isdigit() else idx, "name": _s(t["name"].get(idx) or t["descr"].get(idx)),
                    "descr": _s(t["descr"].get(idx)), "alias": _s(t["alias"].get(idx)),
                    "type": t["type"].get(idx, 0), "admin": "up" if t["admin"].get(idx) == 1 else "down",
                    "oper": {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "notPresent",
                             7: "lowerLayerDown"}.get(t["oper"].get(idx), "unknown"),
                    "speed": speed, "in_oct": t["in"].get(idx), "out_oct": t["out"].get(idx),
                    "in_err": t["in_err"].get(idx), "out_err": t["out_err"].get(idx)})
    return out


def fortigate(c):
    base = "1.3.6.1.4.1.12356.101.4.1."
    g = c.get([base + "1.0", base + "6.0", base + "7.0", base + "8.0"])
    names = c.walk("1.3.6.1.4.1.12356.101.12.2.2.1.3")                   # fgVpnTunEntPhase1Name
    p2 = c.walk("1.3.6.1.4.1.12356.101.12.2.2.1.4")                      # fgVpnTunEntPhase2Name
    st = c.walk("1.3.6.1.4.1.12356.101.12.2.2.1.20")                     # fgVpnTunEntStatus 1 down 2 up
    vpn = {}
    for idx, n in names.items():                                          # one phase-1 may have several phase-2
        name = _s(n)
        up = st.get(idx) == 2
        vpn[name] = vpn.get(name, False) or up
    disk_used, disk_cap = g.get(base + "6.0"), g.get(base + "7.0")
    return {"version": _s(g.get(base + "1.0")), "sessions": g.get(base + "8.0"),
            "disk_pct": round(disk_used * 100.0 / disk_cap, 1) if disk_used is not None and disk_cap else None,
            "vpn": [{"name": k, "state": "up" if v else "down"} for k, v in sorted(vpn.items())],
            "phase2": len(p2)}


def poll(params):
    c = _client(params)
    try:
        t0 = time.time()
        g = c.get(list(SYS.values()))
        rtt = int((time.time() - t0) * 1000)
        if not g:
            raise SnmpError("no response")
        sysd = dict((k, g.get(o)) for k, o in SYS.items())
        vendor = params.get("vendor") or vendor_of(_s(sysd["oid"]), _s(sysd["descr"]))
        cpu, mem = cpu_mem(c, vendor)
        out = {"ok": True, "rtt_ms": rtt, "vendor": vendor, "sys_descr": _s(sysd["descr"])[:300],
               "sys_oid": _s(sysd["oid"]), "sys_name": _s(sysd["name"]), "location": _s(sysd["location"]),
               "contact": _s(sysd["contact"]), "uptime_ticks": sysd["uptime"], "cpu": cpu, "mem": mem,
               "ifs": interfaces(c)}
        if vendor == "fortinet":
            out["fgt"] = fortigate(c)
        out["requests"] = c.requests
        return out
    finally:
        c.close()


# ------------------------------------------------------------------ generic devices (v2.12)
def _jv(v):
    """JSON-safe value: ints stay ints; printable text as str; other bytes as hex."""
    if isinstance(v, bytes):
        try:
            t = v.decode("utf-8").rstrip("\x00")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in t) if hasattr(t, "isprintable") else True:
                return t.strip("\x00").strip()
        except UnicodeDecodeError:
            pass
        return "0x" + "".join("%02x" % x for x in bytearray(v))
    return v


def ping(host, count=3):
    import re
    import subprocess
    cmd = ["ping", "-c", str(count), "-W", "1", host]
    if ":" in host:
        cmd[0] = "ping6"
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.communicate()[0].decode("utf-8", "replace")
    except OSError:
        return {"ok": False, "error": "ping 命令不可用"}
    m = re.search(r"([\d.]+)% packet loss", out)
    loss = float(m.group(1)) if m else 100.0
    m = re.search(r"= [\d.]+/([\d.]+)/", out)
    r = {"ok": loss < 100, "loss": loss, "rtt_ms": round(float(m.group(1)), 1) if m else None}
    if not m and loss >= 100 and "packet loss" not in out:
        r["error"] = (out.strip().splitlines() or ["ping 失败"])[-1][:200]
    return r


def tcp_check(host, port, timeout=3.0):
    t0 = time.time()
    try:
        s = socket.create_connection((host, int(port)), timeout)
        s.close()
        return {"port": int(port), "ok": True, "ms": int((time.time() - t0) * 1000)}
    except socket.timeout:
        return {"port": int(port), "ok": False, "error": "超时"}
    except Exception as e:                                                # noqa
        return {"port": int(port), "ok": False, "error": str(e)[:120] or type(e).__name__}


def _jpath(obj, path):
    """a.b[0].c / a.b.0.c / $.a.b on parsed JSON."""
    import re
    for part in [x for x in re.split(r"\.|\[|\]", path.lstrip("$")) if x != ""]:
        if isinstance(obj, list):
            obj = obj[int(part)]
        elif isinstance(obj, dict):
            obj = obj[part]
        else:
            raise KeyError(part)
    return obj


def _jvals(obj, parts):
    """All values at a path with * wildcards (missing keys give nothing)."""
    if not parts:
        return [obj]
    p, rest = parts[0], parts[1:]
    if p == "*":
        kids = obj if isinstance(obj, list) else list(obj.values()) if isinstance(obj, dict) else []
        out = []
        for k in kids:
            out += _jvals(k, rest)
        return out
    if isinstance(obj, list):
        try:
            return _jvals(obj[int(p)], rest)
        except (ValueError, IndexError):
            return []
    if isinstance(obj, dict) and p in obj:
        return _jvals(obj[p], rest)
    return []


def _jagg(obj, expr):
    """1.6.7: sum|avg|max|min|count:path.*.x  and  countif:path.*.x==v / !=v over JSON."""
    import re
    agg, path = expr.split(":", 1)
    cond = None
    if agg == "countif":
        m = re.match(r"^(.*?)(==|!=)(.*)$", path)
        if not m:
            raise ValueError("countif 需要 ==值 或 !=值")
        path, cond = m.group(1), (m.group(2), m.group(3))
    vals = _jvals(obj, [x for x in re.split(r"\.|\[|\]", path.lstrip("$")) if x != ""])
    if agg == "count":
        return len(vals)
    if agg == "countif":
        same = lambda v: str(v).lower() == cond[1].lower()                     # noqa: E731
        return len([v for v in vals if (same(v) if cond[0] == "==" else not same(v))])
    nums = []
    for v in vals:
        try:
            nums.append(float(str(v).strip().rstrip("%").split()[0]))
        except (ValueError, IndexError):
            pass
    if not nums:
        return 0 if agg == "sum" else None
    return {"sum": sum(nums), "avg": round(sum(nums) / len(nums), 4), "max": max(nums), "min": min(nums)}[agg]


def _extract(text, parse, expr):
    import re
    if parse == "json":
        if re.match(r"^(sum|avg|max|min|count|countif):", expr or ""):
            return _jagg(json.loads(text), expr)
        v = _jpath(json.loads(text), expr or "")
        return v if isinstance(v, (int, float, bool)) or v is None else str(v)[:200]
    if parse == "regex":
        m = re.search(expr, text, re.M)
        if not m:
            raise ValueError("正则未匹配")
        return m.group(1) if m.groups() else m.group(0)
    if parse == "lines":
        return len([x for x in text.splitlines() if x.strip()])
    if parse == "prom":
        return _prom(text, expr or "")
    if parse == "jcount":                                       # number of elements at a JSON path (list / object)
        v = _jpath(json.loads(text), expr or "")
        return len(v) if isinstance(v, (list, dict)) else 0
    t = text.strip()
    return t[:200]


def _prom(text, expr):
    """Prometheus text exposition: [sum|avg|max|min|count:]metric[{label="v",...}] (1.6.7)."""
    import re
    agg, _, rest = expr.partition(":") if re.match(r"^(sum|avg|max|min|count):", expr) else ("sum", "", expr)
    m = re.match(r"^([A-Za-z_:][A-Za-z0-9_:]*)(\{(.*)\})?$", rest.strip())
    if not m:
        raise ValueError("指标名格式不正确")
    name, want = m.group(1), dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', m.group(3) or ""))
    vals = []
    for line in text.splitlines():
        if not line.startswith(name) or line.startswith("#"):
            continue
        mm = re.match(r"^([A-Za-z_:][A-Za-z0-9_:]*)(\{([^}]*)\})?\s+(\S+)", line)
        if not mm or mm.group(1) != name:
            continue
        labels = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', mm.group(3) or ""))
        if any(labels.get(k) != v for k, v in want.items()):
            continue
        try:
            vals.append(float(mm.group(4)))
        except ValueError:
            pass
    if not vals:
        raise ValueError("没有指标 %s" % rest)
    return {"sum": sum(vals), "avg": round(sum(vals) / len(vals), 4), "max": max(vals), "min": min(vals), "count": len(vals)}[agg]


def http_get(url, auth=None, verify=True, timeout=10, maxlen=1048576, body=None, hdr=None):
    import base64
    import ssl
    try:
        import urllib.request as ur
        import urllib.error as ue
    except ImportError:                                                   # Python 2.7
        import urllib2 as ur  # novermin
        ue = ur
    req = ur.Request(url, headers={"User-Agent": "monitor/2.12", "Accept": "application/json, text/plain, */*"},
                     data=body.encode("utf-8") if body else None)
    if body:
        req.add_header("Content-Type", "application/json" if body.lstrip()[:1] in "{[" else "text/plain")
    if hdr and ":" in hdr:                                      # one extra, non-secret header of the item
        req.add_header(hdr.split(":", 1)[0].strip(), hdr.split(":", 1)[1].strip())
    sch = (auth or {}).get("scheme") or ""
    if sch in ("bearer", "token") and (auth or {}).get("password"):
        req.add_header("Authorization", ("Bearer " if sch == "bearer" else "Token ") + auth["password"])
    elif sch.startswith("header:") and (auth or {}).get("password"):
        req.add_header(sch[7:], auth["password"])
    elif auth and auth.get("user"):
        tok = base64.b64encode(("%s:%s" % (auth["user"], auth.get("password", ""))).encode("utf-8")).decode("ascii")
        req.add_header("Authorization", "Basic " + tok)
    kw = {}
    if url.startswith("https") and not verify:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            kw["context"] = ctx
        except AttributeError:
            pass
    t0 = time.time()
    try:
        r = ur.urlopen(req, timeout=timeout, **kw)
        code, body = r.getcode(), r.read(maxlen)
    except ue.HTTPError as e:
        code, body = e.code, e.read(65536) if hasattr(e, "read") else b""
    ms = int((time.time() - t0) * 1000)
    return code, body.decode("utf-8", "replace"), ms


def http_check(c, auth):
    try:
        code, body, ms = http_get(c["url"], auth, c.get("verify", True), timeout=10)
    except Exception as e:                                                # noqa
        return {"ok": False, "error": str(getattr(e, "reason", "") or e)[:200]}
    want = c.get("status") or 0
    ok = (code == int(want)) if want else 200 <= code < 400
    r = {"ok": ok, "status": code, "ms": ms}
    if not ok:
        r["error"] = "HTTP %d" % code
    if ok and c.get("keyword") and c["keyword"] not in body:
        r.update(ok=False, error="页面不含关键字")
    return r


def dns_check(host, name, timeout=3.0):
    """A query to the device (as a DNS server)."""
    tid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in name.strip(".").split("."):
        q += struct.pack("B", len(part)) + part.encode("ascii")
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.sendto(q, (host, 53))
        data = s.recv(2048)
    except socket.timeout:
        return {"ok": False, "error": "超时"}
    except Exception as e:                                                # noqa
        return {"ok": False, "error": str(e)[:120]}
    finally:
        s.close()
    rid, flags, _, an = struct.unpack(">HHHH", data[:8])
    rcode = flags & 0xF
    ok = rid == tid and rcode == 0 and an > 0
    r = {"ok": ok, "ms": int((time.time() - t0) * 1000), "answers": an}
    if not ok:
        r["error"] = "rcode %d，%d 个结果" % (rcode, an)
    return r


def ntp_check(host, timeout=3.0):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", (host, 123))
        data = s.recv(512)
        t1 = time.time()
    except socket.timeout:
        return {"ok": False, "error": "超时"}
    except Exception as e:                                                # noqa
        return {"ok": False, "error": str(e)[:120]}
    finally:
        s.close()
    secs, frac = struct.unpack(">II", data[40:48])
    stratum = bytearray(data)[1]
    t = secs - 2208988800 + frac / 4294967296.0
    off = t - (t0 + t1) / 2
    ok = 0 < stratum < 16
    r = {"ok": ok, "offset_ms": round(off * 1000, 1), "stratum": stratum, "ms": int((t1 - t0) * 1000)}
    if not ok:
        r["error"] = "stratum %d（未同步）" % stratum
    return r


MODBUS_REGS = {"u16": 1, "i16": 1, "u32": 2, "i32": 2, "f32": 2, "bool": 1}


def modbus_read(host, port, unit, fc, addr, count, timeout=3.0):
    """Modbus TCP read (function 1-4 only). Returns list of register values (or bits)."""
    if fc not in (1, 2, 3, 4):
        raise ValueError("只允许读功能码 1~4")
    tid = random.randint(0, 65535)
    pdu = struct.pack(">BHH", fc, addr, count)
    msg = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu
    s = socket.create_connection((host, int(port)), timeout)
    try:
        s.settimeout(timeout)
        s.sendall(msg)
        buf = b""
        while len(buf) < 9:
            chunk = s.recv(260)
            if not chunk:
                break
            buf += chunk
        if len(buf) < 9:
            raise ValueError("无响应")
        n = struct.unpack(">H", buf[4:6])[0]
        while len(buf) < 6 + n:
            chunk = s.recv(260)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    rfc = bytearray(buf)[7]
    if rfc & 0x80:
        raise ValueError("Modbus 异常码 %d" % bytearray(buf)[8])
    data = bytearray(buf[9:9 + bytearray(buf)[8]])
    if fc in (1, 2):
        return [(data[i // 8] >> (i % 8)) & 1 for i in range(count)]
    return [(data[i] << 8) | data[i + 1] for i in range(0, len(data) - 1, 2)]


def modbus_value(regs, dtype, order="big"):
    if dtype in ("u16", "bool"):
        return regs[0]
    if dtype == "i16":
        return regs[0] - 65536 if regs[0] & 0x8000 else regs[0]
    hi, lo = (regs[0], regs[1]) if order != "little" else (regs[1], regs[0])
    raw = struct.pack(">HH", hi, lo)
    return {"u32": struct.unpack(">I", raw)[0], "i32": struct.unpack(">i", raw)[0],
            "f32": round(struct.unpack(">f", raw)[0], 4)}[dtype]


def run_command(cmd, auth, timeout=30):
    import os
    import subprocess
    env = dict(os.environ, MON_USER=(auth or {}).get("user", ""), MON_PASSWORD=(auth or {}).get("password", ""),
               IPMI_PASSWORD=(auth or {}).get("password", ""), LC_ALL="C")
    import signal
    p = subprocess.Popen(["/bin/sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    try:                                    # 2.51.2：边等边读，输出多也不会卡住；超时结束整个进程组并回收
        raw = p.communicate(timeout=timeout)[0]
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise ValueError("命令超时（%d 秒）" % timeout)
    out = raw[:262144].decode("utf-8", "replace")
    if p.returncode != 0:
        raise ValueError("退出码 %d：%s" % (p.returncode, out.strip()[-200:]))
    return out


def values(params):
    """HTTP / Modbus / command items: {key: value} or {key: {"error": ...}}."""
    out = {}
    auth = params.get("auth") or {}
    cache = {}
    for it in params.get("http_items") or []:
        try:
            k = (it["url"], bool(it.get("verify", True)), it.get("body") or "", it.get("hdr") or "")
            if k not in cache:
                try:
                    cache[k] = http_get(it["url"], auth, it.get("verify", True), timeout=10, body=it.get("body") or None,
                                        hdr=it.get("hdr") or None)
                except Exception as e:                          # noqa  one failure per distinct request
                    cache[k] = e
            if isinstance(cache[k], Exception):
                raise cache[k]
            code, body, ms = cache[k]
            if it.get("parse") == "status":
                out[it["key"]] = code
            elif it.get("parse") == "time":
                out[it["key"]] = ms
            else:
                if code >= 400:
                    raise ValueError("HTTP %d" % code)
                out[it["key"]] = _extract(body, it.get("parse"), it.get("expr"))
        except Exception as e:                                            # noqa
            out[it["key"]] = {"error": str(getattr(e, "reason", "") or e)[:200] or type(e).__name__}
    mb = params.get("modbus") or {}
    for it in mb.get("items") or []:
        try:
            dt = it.get("dtype", "u16")
            fc = int(it.get("fc", 3))
            regs = modbus_read(params["host"], mb.get("port", 502), int(mb.get("unit", 1)), fc, int(it["addr"]),
                               1 if fc in (1, 2) else MODBUS_REGS.get(dt, 1))
            out[it["key"]] = regs[0] if fc in (1, 2) else modbus_value(regs, dt, it.get("order", "big"))
        except Exception as e:                                            # noqa
            out[it["key"]] = {"error": str(e)[:200] or type(e).__name__}
    sub = dict(params.get("subst") or {}, host=params["host"])
    for it in params.get("cmd_items") or []:
        try:
            cmd = it["cmd"]
            for k2, v2 in sub.items():                          # {host} {port} {database} {user}; never the password
                cmd = cmd.replace("{%s}" % k2, str(v2))
            if cmd not in cache:                                # one run per distinct command (1.6.7)
                try:
                    cache[cmd] = run_command(cmd, auth, int(it.get("timeout", 30)))
                except Exception as e:                          # noqa
                    cache[cmd] = e
            if isinstance(cache[cmd], Exception):
                raise cache[cmd]
            out[it["key"]] = _extract(cache[cmd], it.get("parse") or "number", it.get("expr"))
        except Exception as e:                                            # noqa
            out[it["key"]] = {"error": str(e)[:200] or type(e).__name__}
    return out


def discover(params):
    """Read-only reconnaissance of one host for the AI assistant: ping, common ports, HTTP banners."""
    host = params["host"]
    out = {"ok": True, "host": host, "ping": ping(host, 2)}
    ports = params.get("ports") or [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 443, 445, 502, 623, 1883, 3306, 3389,
                                    5432, 5900, 8080, 8443, 9100, 10050, 47808]
    opened = []
    for p in ports[:40]:
        if p in (161, 623, 47808):          # UDP services: reported by name only, not scanned
            continue
        r = tcp_check(host, p, 1.5)
        if r["ok"]:
            opened.append(p)
    out["tcp_open"] = opened
    web = []
    not_web = (21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 502, 1883, 3306, 3389, 5432, 5900, 10050)
    for p in [x for x in opened if x not in not_web][:8]:
        url = ("https" if p in (443, 8443, 4443, 9443) else "http") + "://%s:%d/" % (host, p)
        try:
            code, body, ms = http_get(url, None, False, timeout=6, maxlen=65536)
            import re
            m = re.search(r"<title[^>]*>([^<]{0,120})", body, re.I)
            web.append({"url": url, "status": code, "title": (m.group(1).strip() if m else ""), "ms": ms})
        except Exception as e:                                            # noqa
            web.append({"url": url, "error": str(e)[:120]})
    out["http"] = web
    if 502 in opened:
        try:
            out["modbus_unit1"] = modbus_read(host, 502, 1, 3, 0, 4)
        except Exception as e:                                            # noqa
            out["modbus_unit1"] = {"error": str(e)[:120]}
    return out


def device(params):
    """SNMP GET / walk of the template OIDs plus Ping and TCP checks; ok if any check answered."""
    out = {"ok": False}
    errs = []
    if params.get("snmp_on"):
        sn = {"ok": False}
        try:
            c = _client(params)
            try:
                t0 = time.time()
                g = c.get(list(SYS.values()))
                if not g:
                    raise SnmpError("no response")
                sn["rtt_ms"] = int((time.time() - t0) * 1000)
                sysd = dict((k, g.get(o)) for k, o in SYS.items())
                sn.update(ok=True, sys_descr=_s(sysd["descr"])[:300], sys_oid=_s(sysd["oid"]), sys_name=_s(sysd["name"]),
                          location=_s(sysd["location"]), contact=_s(sysd["contact"]), uptime_ticks=sysd["uptime"])
                gets = [o for o in params.get("get") or [] if o]
                vals = {}
                for i in range(0, len(gets), 20):
                    for o, v in c.get(gets[i:i + 20]).items():
                        vals[o] = _jv(v)
                sn["get"] = vals
                walks = {}
                for base in params.get("walk") or []:
                    walks[base] = dict((k, _jv(v)) for k, v in c.walk(base, limit=int(params.get("walk_limit", 256))).items())
                sn["walk"] = walks
                sn["requests"] = c.requests
            finally:
                c.close()
        except V3Error as e:
            sn["error"] = "SNMPv3 失败：%s" % e
        except SnmpError as e:
            sn["error"] = "SNMP 无响应（%s）：检查地址、团体字、ACL 和 UDP 161 是否放行" % e
        except socket.gaierror:
            sn["error"] = "设备地址无法解析"
        out["snmp"] = sn
        if sn["ok"]:
            out["ok"] = True
        else:
            errs.append(sn["error"])
    if params.get("ping"):
        out["ping"] = ping(params["host"])
        if out["ping"]["ok"]:
            out["ok"] = True
        else:
            errs.append("Ping 不通" + ("（%s）" % out["ping"]["error"] if out["ping"].get("error") else ""))
    if params.get("tcp"):
        out["tcp"] = [tcp_check(params["host"], p) for p in params["tcp"]]
        if any(x["ok"] for x in out["tcp"]):
            out["ok"] = True
        else:
            errs.append("TCP 端口均不通（%s）" % "、".join(str(x["port"]) for x in out["tcp"]))
    if params.get("http"):
        out["http"] = http_check(params["http"], params.get("auth"))
        if out["http"]["ok"]:
            out["ok"] = True
        else:
            errs.append("HTTP 检查失败（%s）" % out["http"].get("error", ""))
    if params.get("dns"):
        out["dns"] = dns_check(params["host"], params["dns"])
        if out["dns"]["ok"]:
            out["ok"] = True
        else:
            errs.append("DNS 查询失败（%s）" % out["dns"].get("error", ""))
    if params.get("ntp"):
        out["ntp"] = ntp_check(params["host"])
        if out["ntp"]["ok"]:
            out["ok"] = True
        else:
            errs.append("NTP 查询失败（%s）" % out["ntp"].get("error", ""))
    if params.get("http_items") or (params.get("modbus") or {}).get("items") or params.get("cmd_items"):
        out["values"] = values(params)
        good = [v for v in out["values"].values() if not isinstance(v, dict)]
        if good:
            out["ok"] = True
        elif out["values"]:
            errs.append("监控项均取值失败（%s）" % list(out["values"].values())[0].get("error", ""))
    if params.get("db_items"):                                  # 1.6.7 native database protocols (db_poll.py)
        dv = globals()["db_values"](params) if "db_values" in globals() else {"_db": {"ok": False, "error": "缺少数据库探测模块"}}
        meta = dv.pop("_db", {}) or {}
        out["db"] = meta
        out.setdefault("values", {}).update(dv)
        if meta.get("ok"):
            out["ok"] = True
            real = [x["key"] for x in params["db_items"] if x.get("parse") != "meta"]
            bad = [k for k in real if isinstance(dv.get(k), dict) and dv[k].get("error")]
            if real and len(bad) == len(real):
                out["ok"] = False
                errs.append("数据库已连接，但监控项查询全部失败：%s" % (dv[bad[0]].get("error") or "未知错误"))
        else:
            errs.append("数据库连接失败：%s" % (meta.get("error") or "未知错误"))
    if not out["ok"]:
        out["error"] = "；".join(errs) or "未配置检测方式"
    return out


def walk_only(params):
    """Read-only subtree walk for building templates (used by the AI assistant)."""
    c = _client(params)
    try:
        base = params["base"].strip(".")
        rows = c.walk(base, limit=int(params.get("limit", 100)))
        if not rows:
            g = c.get([base])
            rows = dict(("", v) for v in g.values())
        keys = sorted(rows, key=lambda k: [int(x) for x in k.split(".") if x.isdigit()])
        return {"ok": True, "rows": [[base + ("." + k if k else ""), _jv(rows[k])] for k in keys]}
    finally:
        c.close()


def main(params):
    try:
        mode = params.get("mode")
        if mode == "device":
            out = device(params)
        elif mode == "walk":
            out = walk_only(params)
        elif mode == "discover":
            out = discover(params)
        elif mode == "http":
            code, body, ms = http_get(params["url"], params.get("auth"), params.get("verify", True), timeout=10, maxlen=262144)
            out = {"ok": True, "status": code, "ms": ms, "body": body[:int(params.get("limit", 6000))]}
        elif mode == "modbus":
            out = {"ok": True, "regs": modbus_read(params["host"], params.get("port", 502), int(params.get("unit", 1)),
                                                   int(params.get("fc", 3)), int(params["addr"]), int(params.get("count", 10)))}
        else:
            out = poll(params)
    except V3Error as e:
        out = {"ok": False, "error": "SNMPv3 失败：%s" % e}
    except SnmpError as e:
        out = {"ok": False, "error": "SNMP 无响应（%s）：检查设备地址、团体字、ACL 和 UDP 161 是否放行" % e}
    except socket.gaierror:
        out = {"ok": False, "error": "设备地址无法解析"}
    except Exception as e:                                                # noqa
        out = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    sys.stdout.write("@@SNMP@@" + json.dumps(out) + "\n")
    sys.stdout.flush()
