#!/usr/bin/env python3
"""Mock SNMP v2c agent for the v2.10 tests (sandbox only).

  python3 mock_snmp.py <port> <profile> [community]
profile: h3c | huawei | cisco | fortinet | generic | ups | printer (v2.12; UPS values can be overridden by a JSON
file named in env MOCK_UPS_STATE, e.g. {"battery": 3, "charge": 15, "source": 5}). Answers GET / GETNEXT / GETBULK; wrong community → no answer
(like a real device). Interface octet counters grow with time (10 MB/s in, 2 MB/s out on port 1) so rates can be
checked; interface 3 is down.
"""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from snmp_poll import _tlv, _int, _oid_enc, _read, _oid_dec, _uint   # noqa: E402

PORT, PROFILE = int(sys.argv[1]), sys.argv[2]
COMMUNITY = (sys.argv[3] if len(sys.argv) > 3 else "public").encode()
T0 = time.time()
I, S, O, C32, G32, TT, C64 = 0x02, 0x04, 0x06, 0x41, 0x42, 0x43, 0x46

SYSOID = {"h3c": "1.3.6.1.4.1.25506.1.2", "huawei": "1.3.6.1.4.1.2011.2.23.1", "cisco": "1.3.6.1.4.1.9.1.2134",
          "fortinet": "1.3.6.1.4.1.12356.101.1.6005", "generic": "1.3.6.1.4.1.8072.3.2.10",
          "ups": "1.3.6.1.4.1.318.1.3.27", "printer": "1.3.6.1.4.1.11.2.3.9.1"}
DESCR = {"h3c": "H3C Comware Platform Software, Software Version 7.1.064, S5130S-28S-EI",
         "huawei": "Huawei Versatile Routing Platform Software VRP (R) software, Version 5.170 S5735-L24T4S-A",
         "cisco": "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8",
         "fortinet": "FortiGate-100F v7.2.8,build1639", "generic": "Linux probe 5.15",
         "ups": "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6) Smart-UPS 3000", "printer": "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT"}
IFNAMES = {"h3c": ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2", "GigabitEthernet1/0/3", "Vlan-interface1"],
           "huawei": ["GigabitEthernet0/0/1", "GigabitEthernet0/0/2", "GigabitEthernet0/0/3", "Vlanif1"],
           "cisco": ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3", "Vl1"],
           "fortinet": ["wan1", "lan", "dmz", "ssl.root"], "generic": ["eth0", "eth1", "eth2", "lo"],
           "ups": ["eth0", "eth1", "eth2", "lo"], "printer": ["eth0", "eth1", "eth2", "lo"]}


def mib():
    el = time.time() - T0
    m = {"1.3.6.1.2.1.1.1.0": (S, DESCR[PROFILE].encode()), "1.3.6.1.2.1.1.2.0": (O, SYSOID[PROFILE]),
         "1.3.6.1.2.1.1.3.0": (TT, int(123456 + el * 100)), "1.3.6.1.2.1.1.4.0": (S, b"it@example"),
         "1.3.6.1.2.1.1.5.0": (S, ("core-" + PROFILE).encode()), "1.3.6.1.2.1.1.6.0": (S, b"HQ IDF1")}
    for n, name in enumerate(IFNAMES[PROFILE], 1):
        i = str(n)
        typ = 136 if n == 4 else 6
        if PROFILE == "fortinet" and n == 4:
            typ = 131
        oper = 2 if n == 3 else 1
        m["1.3.6.1.2.1.2.2.1.2." + i] = (S, name.encode())
        m["1.3.6.1.2.1.2.2.1.3." + i] = (I, typ)
        m["1.3.6.1.2.1.2.2.1.5." + i] = (G32, 1000000000)
        m["1.3.6.1.2.1.2.2.1.7." + i] = (I, 1)
        m["1.3.6.1.2.1.2.2.1.8." + i] = (I, oper)
        m["1.3.6.1.2.1.2.2.1.14." + i] = (C32, 0)
        m["1.3.6.1.2.1.2.2.1.20." + i] = (C32, 5 if n == 2 else 0)
        m["1.3.6.1.2.1.31.1.1.1.1." + i] = (S, name.encode())
        rate_in, rate_out = (10 * 1048576, 2 * 1048576) if n == 1 else (0, 0)
        m["1.3.6.1.2.1.31.1.1.1.6." + i] = (C64, int(5 * 2 ** 32 + rate_in * el))
        m["1.3.6.1.2.1.31.1.1.1.10." + i] = (C64, int(3 * 2 ** 32 + rate_out * el))
        m["1.3.6.1.2.1.31.1.1.1.15." + i] = (G32, 1000)
        m["1.3.6.1.2.1.31.1.1.1.18." + i] = (S, ("上联-核心" if n == 1 else "").encode())
    if PROFILE == "h3c":
        for idx, cpu, mem in (("1", 0, 0), ("2", 0, 0), ("3", 23, 41)):
            m["1.3.6.1.4.1.25506.2.6.1.1.1.1.6." + idx] = (I, cpu)
            m["1.3.6.1.4.1.25506.2.6.1.1.1.1.8." + idx] = (I, mem)
    elif PROFILE == "huawei":
        for idx, cpu, mem in (("16842753", 0, 0), ("16842754", 17, 55)):
            m["1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5." + idx] = (I, cpu)
            m["1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7." + idx] = (I, mem)
    elif PROFILE == "cisco":
        m["1.3.6.1.4.1.9.9.109.1.1.1.1.8.1"] = (G32, 12)
        m["1.3.6.1.4.1.9.9.109.1.1.1.1.12.1"] = (G32, 300000)
        m["1.3.6.1.4.1.9.9.109.1.1.1.1.13.1"] = (G32, 700000)
    elif PROFILE == "fortinet":
        b = "1.3.6.1.4.1.12356.101.4.1."
        m[b + "1.0"] = (S, b"v7.2.8,build1639,240313 (GA.M)")
        m[b + "3.0"] = (G32, 9)
        m[b + "4.0"] = (G32, 63)
        m[b + "6.0"] = (G32, 2000)
        m[b + "7.0"] = (G32, 8000)
        m[b + "8.0"] = (G32, 1234)
        v = "1.3.6.1.4.1.12356.101.12.2.2.1."
        for idx, p1, p2, st in (("1", b"to-HQ", b"to-HQ-p2", 2), ("2", b"to-Sydney", b"to-Sydney-p2", 1)):
            m[v + "3." + idx] = (S, p1)
            m[v + "4." + idx] = (S, p2)
            m[v + "20." + idx] = (I, st)
    elif PROFILE == "ups":
        st = {"battery": 2, "charge": 100, "runtime": 42, "temp": 28, "source": 3, "load": 37, "alarms": 0}
        f = os.environ.get("MOCK_UPS_STATE")
        if f and os.path.exists(f):
            import json
            st.update(json.load(open(f)))
        u = "1.3.6.1.2.1.33.1."
        m[u + "1.1.0"] = (S, b"APC")
        m[u + "1.2.0"] = (S, b"Smart-UPS 3000")
        m[u + "2.1.0"] = (I, st["battery"])
        m[u + "2.3.0"] = (I, st["runtime"])
        m[u + "2.4.0"] = (I, st["charge"])
        m[u + "2.7.0"] = (I, st["temp"])
        m[u + "3.3.1.3.1"] = (I, 238)
        m[u + "4.1.0"] = (I, st["source"])
        m[u + "4.4.1.5.1"] = (I, st["load"])
        m[u + "6.1.0"] = (G32, st["alarms"])
        m["1.3.6.1.4.1.318.1.1.1.2.2.1.0"] = (G32, st["charge"])           # APC PowerNet: upsAdvBatteryCapacity
        m["1.3.6.1.4.1.318.1.1.1.4.2.3.0"] = (G32, st["load"])             # upsAdvOutputLoad
    elif PROFILE == "printer":
        m["1.3.6.1.2.1.25.3.2.1.5.1"] = (I, 2)
        m["1.3.6.1.2.1.25.3.5.1.1.1"] = (I, 3)
        p = "1.3.6.1.2.1.43.11.1.1."
        for idx, name, mx, lv in (("1.1", b"Black Cartridge HP 58A", 3000, 2400), ("1.2", b"Imaging Drum", 100, 4),
                                  ("1.3", b"Waste Toner", 100, -3)):
            m[p + "6." + idx] = (S, name)
            m[p + "8." + idx] = (I, mx)
            m[p + "9." + idx] = (I, lv)
        m["1.3.6.1.2.1.43.10.2.1.4.1.1"] = (C32, int(15230 + el))
    else:
        m["1.3.6.1.2.1.25.3.3.1.2.196608"] = (I, 30)
        m["1.3.6.1.2.1.25.3.3.1.2.196609"] = (I, 10)
        m["1.3.6.1.2.1.25.2.3.1.2.1"] = (O, "1.3.6.1.2.1.25.2.1.2")
        m["1.3.6.1.2.1.25.2.3.1.5.1"] = (I, 1000)
        m["1.3.6.1.2.1.25.2.3.1.6.1"] = (I, 250)
    return m


def key(o):
    return [int(x) for x in o.split(".")]


def enc(tag, v):
    if tag == I:
        return _int(v)
    if tag == O:
        return _oid_enc(v)
    if tag in (C32, G32, TT, C64):
        b = bytearray()
        while True:
            b.insert(0, v & 0xFF)
            v >>= 8
            if v == 0:
                break
        if b[0] & 0x80:
            b.insert(0, 0)
        return _tlv(tag, b)
    return _tlv(S, v)


def vb(o, tag, v):
    return _tlv(0x30, _oid_enc(o) + (enc(tag, v) if tag is not None else bytearray([v, 0])))


def handle(data):
    _, msg, _ = _read(data, 0)
    _, ver, i = _read(msg, 0)
    _, com, i = _read(msg, i)
    if bytes(com) != COMMUNITY:
        return None
    tag, pdu, _ = _read(msg, i)
    _, rid, j = _read(pdu, 0)
    _, a, j = _read(pdu, j)
    _, b, j = _read(pdu, j)
    _, vbl, _ = _read(pdu, j)
    oids, k = [], 0
    while k < len(vbl):
        _, one, k = _read(vbl, k)
        _, ob, _ = _read(one, 0)
        oids.append(_oid_dec(ob))
    m = mib()
    keys = sorted(m, key=key)
    out = bytearray()
    for o in oids:
        if tag == 0xA0:
            out += vb(o, *m[o]) if o in m else vb(o, None, 0x81)
        else:
            reps = 1 if tag == 0xA1 else max(1, _uint(b))
            cur = o
            for _ in range(reps):
                nxt = next((x for x in keys if key(x) > key(cur)), None)
                if nxt is None:
                    out += vb(cur, None, 0x82)
                    break
                out += vb(nxt, *m[nxt])
                cur = nxt
    resp = _tlv(0xA2, _tlv(0x02, rid) + _int(0) + _int(0) + _tlv(0x30, out))
    return bytes(_tlv(0x30, _int(1) + _tlv(0x04, com) + resp))


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", PORT))
while True:
    data, addr = s.recvfrom(65535)
    try:
        r = handle(bytearray(data))
    except Exception as e:                       # noqa
        sys.stderr.write("mock error %s\n" % e)
        r = None
    if r:
        s.sendto(r, addr)
