# -*- coding: utf-8 -*-
"""内网扫描添加（2.25）：输入网段，自动识别设备并按选定方式批量接入。

参考主流做法（Zabbix network discovery / PRTG auto-discovery / SolarWinds NPM）：
  1. 只做轻量探测：对常见端口发起 TCP 连接，可选读取 SSH 标识、HTTP 响应头和 SNMP sysDescr；
  2. 不做漏洞扫描、不猜密码、不抓包；默认最多 1024 个地址、并发 64、单端口 0.3 秒超时；
  3. 识别结果先给管理员确认，确认后才写入监控对象；密码只在这一次请求里使用，不保存。

接入方式（每个对象可单独指定，也可跟随全局）：
  ssh        Linux 服务器：部署监控公钥后按 SSH 采集
  windows    Windows 服务器：OpenSSH + PowerShell
  agent      安装 Agent：有 SSH 口令时直接推送安装，否则生成一次性安装命令
  snmp       网络设备：用团体字采集；填了设备管理员账号可先自动配置只读 SNMP
  device     其他设备：Ping / TCP / HTTP 组合探测（打印机、UPS、NAS、BMC 等）

Python 3.6+，仅标准库。
"""
import csv
import io
import ipaddress
import json
import re
import secrets
import socket
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

import hostagent
import monitor_db as mdb
import netcli
import vault

MAX_HOSTS = 1024
MAX_TARGETS = 200
WORKERS = 64
CONNECT_TIMEOUT = 0.3
SCAN_BUDGET = 90

STD_PORTS = (22, 80, 443, 135, 139, 445, 3389, 5985, 631, 9100, 8080, 8443)
DEEP_PORTS = STD_PORTS + (21, 23, 25, 53, 110, 143, 515, 3306, 5432, 6379, 9200, 27017)
KIND_LABEL = {"linux": "Linux 服务器", "windows": "Windows 服务器", "network": "网络设备", "printer": "打印 / 外设",
              "device": "其他设备", "unknown": "未知设备"}
METHOD_LABEL = {"ssh": "无 Agent（Linux SSH）", "windows": "无 Agent（Windows）", "agent": "安装 Agent",
                "snmp": "SNMP 采集", "device": "通用设备探测"}
VENDOR_KEYS = (
    ("fortinet", ("fortigate", "fortios", "fortinet")),
    ("huawei", ("huawei", "vrp", "quidway")), ("h3c", ("h3c", "comware", "hp comware")),
    ("juniper", ("juniper", "junos")), ("ruijie", ("ruijie", "rgos")), ("arista", ("arista", "eos")),
    ("cisco", ("cisco", "ios", "nx-os", "catalyst")),
    ("aruba", ("aruba", "arubaos")), ("netgear", ("netgear",)), ("tp-link", ("tp-link", "tplink")),
)
NETWORK_MARKS = ("switch", "router", "firewall", "ethernet switch", "routing", "gateway", "access point", "wireless")
PRINTER_MARKS = ("printer", "jetdirect", "laserjet", "officejet", "epson", "lexmark", "kyocera", "ricoh", "canon")
RE_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_RE_LOCK = threading.Lock()
_LAST_SCAN = [0.0]
MAX_EXCLUDES = 50
KEEP_SCANS = 50
KEEP_CHANGES = 500
OUI = {
    "000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C42": "Parallels",
    "00155D": "Hyper-V", "0050F2": "Microsoft", "001DD8": "Microsoft",
    "001B21": "Intel", "3C970E": "Intel", "8C1645": "Intel", "A4BB6D": "Intel",
    "0025B3": "Huawei", "00259E": "Huawei", "00E0FC": "Huawei", "48AD08": "Huawei", "70B3D5": "Huawei",
    "0023F8": "H3C", "0026F2": "H3C", "3C8C40": "H3C", "5CDD70": "H3C",
    "00000C": "Cisco", "0001C7": "Cisco", "001A2F": "Cisco", "2C3F38": "Cisco", "F4CFE2": "Cisco",
    "00090F": "Fortinet", "085B0E": "Fortinet", "90B1E0": "Fortinet",
    "001BC0": "Juniper", "2C6BF5": "Juniper", "3C8AB0": "Juniper",
    "001AEB": "Ruijie", "3090AB": "Ruijie", "508A0F": "Ruijie",
    "001C73": "Arista", "289989": "Arista", "7483EF": "Arista",
    "001A1E": "Aruba", "24DEC6": "Aruba", "6CF37F": "Aruba",
    "3C2C30": "Dell", "B083FE": "Dell", "F8BC12": "Dell",
    "001F29": "HP", "002655": "HP", "3C4A92": "HP", "B0A732": "HP",
    "AC1F6B": "Supermicro", "003048": "Supermicro",
    "B827EB": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "001F5B": "Apple", "3C15C2": "Apple", "F0DBF8": "Apple",
    "002454": "Samsung", "34AA8B": "Samsung",
    "1C61B4": "TP-Link", "50C7BF": "TP-Link", "A42BB0": "TP-Link",
    "0024E4": "Lenovo", "68F728": "Lenovo",
}
_JOBS = {}
_JOBS_LOCK = threading.Lock()
_ACTIVE = [None]                          # 正在运行的扫描任务 ID
_SCAN_LOCK = threading.Lock()             # 同一时间只跑一个扫描


class ScanError(Exception):
    """带 HTTP 状态码的扫描错误，由 webapp 转成 JSON。"""

    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


# ------------------------------------------------------------------ 网段范围
def parse_range(text):
    """接受 192.168.1.0/24、192.168.1.10-50、单个 IP；返回 (hosts, description)。"""
    raw = str(text or "").strip()
    if not raw:
        raise ScanError(400, "请填写要扫描的网段，例如 192.168.1.0/24")
    if "," in raw or "，" in raw:
        out, desc = [], []
        for part in re.split(r"[,，\s]+", raw):
            if part:
                hosts, d = parse_range(part)
                out += hosts
                desc.append(d)
        seen, uniq = set(), []
        for h in out:
            if h not in seen:
                seen.add(h)
                uniq.append(h)
        if len(uniq) > MAX_HOSTS:
            raise ScanError(400, "一次最多扫描 %d 个地址，请缩小范围" % MAX_HOSTS)
        return uniq, "、".join(desc)
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3})$", raw)
    if m:
        base = m.group(1).rsplit(".", 1)[0]
        a, b = int(m.group(1).rsplit(".", 1)[1]), int(m.group(2))
        if not (0 <= a <= b <= 255):
            raise ScanError(400, "地址范围不正确")
        return ["%s.%d" % (base, i) for i in range(a, b + 1)], raw
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
        elif RE_IP.match(raw):
            net = ipaddress.ip_network(raw + "/32")
        else:
            raise ValueError
    except ValueError:
        raise ScanError(400, "网段格式不正确，请用 192.168.1.0/24 或 192.168.1.10-50")
    if net.version != 4:
        raise ScanError(400, "目前只支持 IPv4 网段")
    hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    if len(hosts) > MAX_HOSTS:
        raise ScanError(400, "一次最多扫描 %d 个地址（当前 %d 个），请缩小网段" % (MAX_HOSTS, len(hosts)))
    return hosts, str(net)


def local_subnets():
    """平台所在服务器上的 IPv4 网段，用于页面预填（跳过 docker / 容器 / 隧道等虚拟网卡）。"""
    out = []
    virtual = ("docker", "br-", "veth", "virbr", "tun", "tap", "cni", "flannel", "cali", "tailscale", "wg", "lo")
    try:
        rc, txt, _ = mdb.run(["ip", "-4", "-o", "addr", "show"], timeout=5)
        if rc == 0:
            for line in txt.splitlines():
                m = re.match(r"\d+:\s+([^:@\s]+)", line)
                name = m.group(1) if m else ""
                if name.startswith(virtual):
                    continue
                m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                if not m:
                    continue
                ip, plen = m.group(1), int(m.group(2))
                if ip.startswith("127.") or ip.startswith("169.254.") or plen >= 31:
                    continue
                if ip.startswith("100."):                 # CGNAT / Tailscale 常用段
                    continue
                try:
                    net = (ipaddress.ip_network(ip + "/24", strict=False) if plen < 22
                           else ipaddress.ip_interface(ip + "/" + str(plen)).network)
                    out.append(str(net))
                except ValueError:
                    pass
    except Exception:
        pass
    if not out:
        try:
            ip = socket.gethostbyname(socket.gethostname())
            if not ip.startswith("127."):
                out.append(str(ipaddress.ip_network(ip + "/24", strict=False)))
        except Exception:
            pass
    return sorted(set(out))


# ------------------------------------------------------------------ 轻量探测
def _tcp(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def _read_banner(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        data = s.recv(255)
        return data.decode("latin-1", "replace").strip()
    except OSError:
        return ""
    finally:
        s.close()


def _http_info(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.sendall(("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ops-monitor-discovery\r\nConnection: close\r\n\r\n" % host).encode())
        chunks, size = [], 0
        while size < 8192:
            buf = s.recv(2048)
            if not buf:
                break
            chunks.append(buf)
            size += len(buf)
        text = b"".join(chunks).decode("latin-1", "replace")
        server = ""
        m = re.search(r"(?im)^server:\s*(.+)$", text)
        if m:
            server = m.group(1).strip()[:80]
        title = ""
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
        if m:
            title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()[:120]
        return {"server": server, "status": text.split("\r\n", 1)[0][:80], "title": title}
    except OSError:
        return {}
    finally:
        s.close()


# ------------------------------------------------------------------ SNMP v2c GET（sysDescr / sysName / sysObjectID）
def _ber_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, val):
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(n):
    if n == 0:
        b = b"\x00"
    else:
        b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return _tlv(0x02, b)


def _ber_oid(oid):
    parts = [int(x) for x in str(oid).split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(enc))
    return _tlv(0x06, out)


def _parse_tlv(buf, i):
    tag = buf[i]
    i += 1
    ln = buf[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def snmp_get(host, community, oids, timeout=0.8):
    """返回 {oid: 文本}；失败返回空字典。只读、单次请求，不重试。"""
    if not community:
        return {}
    rid = secrets.randbelow(0x7FFFFFFF) + 1
    vbs = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _ber_int(rid) + _ber_int(0) + _ber_int(0) + _tlv(0x30, vbs))
    msg = _tlv(0x30, _ber_int(1) + _tlv(0x04, community.encode("utf-8")) + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, (host, 161))
        data, _ = s.recvfrom(4096)
    except OSError:
        return {}
    finally:
        s.close()
    try:
        tag, body, _ = _parse_tlv(data, 0)
        if tag != 0x30:
            return {}
        i = 0
        _t, _v, i = _parse_tlv(body, i)              # version
        _t, _v, i = _parse_tlv(body, i)              # community
        tag, pdu_body, _ = _parse_tlv(body, i)
        if tag != 0xA2:
            return {}
        j = 0
        _t, _v, j = _parse_tlv(pdu_body, j)          # request-id
        _t, err, j = _parse_tlv(pdu_body, j)         # error-status
        if err and err != b"\x00":
            return {}
        _t, _v, j = _parse_tlv(pdu_body, j)          # error-index
        _t, vbl, j = _parse_tlv(pdu_body, j)
        out, k = {}, 0
        while k < len(vbl):
            _t, vb, k = _parse_tlv(vbl, k)
            m = 0
            _t, oid_b, m = _parse_tlv(vb, m)
            tag, val, m = _parse_tlv(vb, m)
            oid = _oid_text(oid_b)
            if tag == 0x04:
                out[oid] = val.decode("utf-8", "replace").strip()
            elif tag == 0x06:
                out[oid] = _oid_text(val)
        return out
    except (IndexError, ValueError):
        return {}


def _oid_text(b):
    if not b:
        return ""
    first = b[0]
    parts = [str(first // 40), str(first % 40)]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


OID_DESCR = "1.3.6.1.2.1.1.1.0"
OID_OBJECT = "1.3.6.1.2.1.1.2.0"
OID_NAME = "1.3.6.1.2.1.1.5.0"
OID_LOCATION = "1.3.6.1.2.1.1.6.0"
OID_CONTACT = "1.3.6.1.2.1.1.4.0"


def mac_vendor(mac):
    key = re.sub(r"[^0-9A-Fa-f]", "", str(mac or "")).upper()[:6]
    return OUI.get(key, "")


def arp_table():
    """本机 ARP / 邻居表里的 IP → MAC；跨网段时为空，不影响识别。"""
    out = {}
    try:
        with open("/proc/net/arp", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and RE_IP.match(parts[0]) and parts[3] != "00:00:00:00:00:00":
                    out[parts[0]] = parts[3].upper()
    except OSError:
        pass
    if not out:
        try:
            rc, txt, _ = mdb.run(["ip", "neigh"], timeout=5)
            if rc == 0:
                for line in txt.splitlines():
                    m = re.match(r"(\d+\.\d+\.\d+\.\d+).*lladdr ([0-9a-f:]{17})", line, re.I)
                    if m:
                        out[m.group(1)] = m.group(2).upper()
        except Exception:
            pass
    return out


def _vendor_of(text, obj_id=""):
    t = (text + " " + obj_id).lower()
    for key, marks in VENDOR_KEYS:
        if any(m in t for m in marks):
            return key
    return ""


def _net_vendor(vendor):
    return vendor if vendor in ("huawei", "h3c", "cisco", "fortinet") else ("other" if vendor else "")


# ------------------------------------------------------------------ 单机识别
def probe_host(host, ports, community="", timeout=CONNECT_TIMEOUT):
    open_ports = []
    for p in ports:
        if _tcp(host, p, timeout):
            open_ports.append(p)
    info = {"host": host, "ports": open_ports, "ssh": "", "http": {}, "snmp": {}, "vendor": "", "sys_name": "",
            "sys_descr": "", "sys_location": "", "sys_contact": "", "mac": "", "mac_vendor": "",
            "kind": "unknown", "suggested": "agent", "name": "", "note": ""}
    if not open_ports and not community:
        return None
    if 22 in open_ports:
        info["ssh"] = _read_banner(host, 22, max(0.5, timeout + 0.3))
    if 80 in open_ports or 8080 in open_ports:
        info["http"] = _http_info(host, 80 if 80 in open_ports else 8080, max(0.5, timeout + 0.3))
    if community:
        sn = snmp_get(host, community, (OID_DESCR, OID_NAME, OID_OBJECT, OID_LOCATION, OID_CONTACT))
        info["snmp"] = sn
        info["sys_descr"] = sn.get(OID_DESCR, "")
        info["sys_name"] = sn.get(OID_NAME, "")
        info["sys_location"] = sn.get(OID_LOCATION, "")
        info["sys_contact"] = sn.get(OID_CONTACT, "")
    if not open_ports and not info["snmp"]:
        return None
    text = " ".join([info["ssh"], info["http"].get("server", ""), info["http"].get("title", ""), info["sys_descr"],
                     info["sys_name"], info["sys_location"]]).lower()
    vendor = _vendor_of(text, (info["snmp"] or {}).get(OID_OBJECT, ""))
    info["vendor"] = vendor
    kind = "unknown"
    if any(m in text for m in PRINTER_MARKS) or (631 in open_ports or 9100 in open_ports or 515 in open_ports):
        kind = "printer"
    elif vendor or any(m in text for m in NETWORK_MARKS):
        kind = "network"
    elif "windows" in text or any(p in open_ports for p in (3389, 5985, 135)):
        kind = "windows"
    elif info["sys_descr"] and any(m in text for m in ("linux", "unix", "bsd")):
        kind = "linux"
    elif "openssh" in text or 22 in open_ports:
        kind = "linux"
    elif open_ports:
        kind = "device"
    elif info["snmp"]:
        kind = "network"
    info["kind"] = kind
    info["suggested"] = {"linux": "ssh", "windows": "windows", "network": "snmp", "printer": "device",
                         "device": "device"}.get(kind, "agent")
    title = ""
    if info["http"].get("title"):
        title = info["http"]["title"]
    elif info["http"].get("server"):
        title = info["http"]["server"]
    info["name"] = (info["sys_name"] or title or KIND_LABEL[kind])[:40]
    return info


def parse_excludes(text):
    """排除地址：逗号或换行分隔的 IP / CIDR，最多 50 条。"""
    if not text:
        return []
    parts = [x for x in re.split(r"[\s,，;；]+", str(text)) if x]
    if len(parts) > MAX_EXCLUDES:
        raise ScanError(400, "排除地址最多 %d 条" % MAX_EXCLUDES)
    nets = []
    for x in parts:
        try:
            nets.append(ipaddress.ip_network(x if "/" in x else x + "/32", strict=False))
        except ValueError:
            raise ScanError(400, "排除地址格式不正确：%s" % x)
    return nets


def _excluded(host, nets):
    if not nets:
        return False
    ip = ipaddress.ip_address(host)
    return any(ip in n for n in nets)


def _scan_hosts(hosts, desc, ports, community, timeout=CONNECT_TIMEOUT, progress=None, cancel=None, exclude=None):
    """主机列表 → 识别结果；progress(done,total) 用于前台进度，cancel() 返回 True 时尽快停止。"""
    total = len(hosts)
    started = time.time()
    results, errors, done = [], 0, 0
    futs = {}
    ex = ThreadPoolExecutor(max_workers=min(WORKERS, max(4, len(hosts))))
    try:
        for h in hosts:
            if _excluded(h, exclude):
                done += 1
                continue
            futs[ex.submit(probe_host, h, ports, community, timeout)] = h
        pending = set(futs)
        cancelled = False
        while pending:
            if cancel and cancel():
                cancelled = True
                for f in pending:
                    f.cancel()
                break
            if time.time() - started > SCAN_BUDGET:
                errors += 1
                break
            _done, pending = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            for f in _done:
                done += 1
                try:
                    r = f.result()
                    if r:
                        results.append(r)
                except Exception:
                    errors += 1
                if progress:
                    progress(done, total)
            if not _done and pending:
                continue
    finally:
        ex.shutdown(wait=False)
    if progress:
        progress(min(total, done), total)
    results.sort(key=lambda x: tuple(int(p) for p in x["host"].split(".")))
    arp = arp_table()
    for r in results:
        mac = arp.get(r["host"], "")
        if mac:
            r["mac"] = mac
            r["mac_vendor"] = mac_vendor(mac)
            if r["name"] in (KIND_LABEL.get(r["kind"]), "") and r["mac_vendor"]:
                r["name"] = (r["mac_vendor"] + " " + KIND_LABEL[r["kind"]])[:40]
    return {"ok": True, "range": desc, "scanned": total, "found": len(results), "elapsed": round(time.time() - started, 1),
            "truncated": errors > 0, "cancelled": cancelled, "hosts": results, "ports": list(ports),
            "deep": len(ports) > len(STD_PORTS)}


def scan(cidr, scope="standard", community="", timeout=CONNECT_TIMEOUT, exclude=""):
    """同步扫描（保留给脚本和测试）；页面使用异步任务。"""
    hosts, desc = parse_range(cidr)
    now = time.time()
    with _RE_LOCK:
        if now - _LAST_SCAN[0] < 3:
            raise ScanError(429, "扫描太频繁，请稍后再试")
        _LAST_SCAN[0] = now
    ports = DEEP_PORTS if scope == "deep" else STD_PORTS
    return _scan_hosts(hosts, desc, ports, community, timeout, exclude=parse_excludes(exclude))


# ------------------------------------------------------------------ 批量写入
def _slug(host):
    return ("disc-" + host.replace(".", "-"))[:32]


def _unique_id(conn, host):
    base = _slug(host)
    sid, n = base, 2
    while conn.execute("SELECT 1 FROM servers WHERE id=?", (sid,)).fetchone():
        suffix = "-%d" % n
        sid = base[:32 - len(suffix)] + suffix
        n += 1
    return sid


def _valid_group(conn, gid):
    try:
        gid = int(gid or 0)
    except (TypeError, ValueError):
        return None
    if gid <= 0:
        return None
    return gid if conn.execute("SELECT 1 FROM groups WHERE id=?", (gid,)).fetchone() else None


def _save(conn, s, enabled, note):
    sort = (conn.execute("SELECT MAX(sort) FROM servers").fetchone()[0] or 0) + 10
    now = int(time.time())
    conn.execute("""INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,notify,snmp,watch,group_id)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (s["id"], s["name"], s["conn_type"], s["host"], s["port"], s["user"], s.get("jump", ""),
                  1 if enabled else 0, sort, note[:200], now, now, s["notify"], s["snmp"], "{}", s.get("group_id")))
    conn.commit()


def _method_for(t, mode, has_password):
    kind = t.get("kind") or "unknown"
    if t.get("method") in METHOD_LABEL:
        return t["method"]
    if mode == "agent":
        return "agent"
    if mode == "agentless":
        return {"windows": "windows", "network": "snmp", "printer": "device", "device": "device"}.get(kind, "ssh")
    if mode == "snmp":
        return "snmp" if kind in ("network", "printer", "device", "unknown") else ("windows" if kind == "windows" else "ssh")
    # auto：服务器优先无 Agent；没有口令时改为 Agent 待安装；网络设备有团体字走 SNMP，否则通用设备探测
    if kind == "windows":
        return "windows"
    if kind == "network":
        return "snmp" if t.get("has_snmp") else "device"
    if kind == "printer":
        return "device"
    if kind == "linux":
        return "ssh" if has_password else "agent"
    if kind == "device":
        return "device"
    return "agent"


def apply_targets(targets, opts, group_id, base_url, probe=None, username="", force=False):
    """把选中的识别结果写成监控对象；返回每个地址的结果。"""
    targets = targets if isinstance(targets, list) else []
    if not targets:
        raise ScanError(400, "请选择要添加的对象")
    if len(targets) > MAX_TARGETS:
        raise ScanError(400, "一次最多添加 %d 个对象" % MAX_TARGETS)
    mode = str(opts.get("mode") or "auto")
    if mode not in ("auto", "agentless", "agent", "snmp"):
        raise ScanError(400, "接入方式无效")
    ssh_user = str(opts.get("ssh_user") or "root").strip()[:64]
    ssh_pass = str(opts.get("ssh_password") or "")
    try:
        ssh_port = int(opts.get("ssh_port") or 22)
    except (TypeError, ValueError):
        ssh_port = 22
    if not 1 <= ssh_port <= 65535:
        ssh_port = 22
    community = str(opts.get("community") or "").strip()
    prefix = str(opts.get("prefix") or "").strip()[:20]
    autoconf = bool(opts.get("snmp_autoconf"))
    dev_user = str(opts.get("snmp_user") or ssh_user).strip()[:64]
    dev_pass = str(opts.get("snmp_password") or "")
    dev_vendor = str(opts.get("snmp_vendor") or "auto")
    out = []
    conn = mdb.connect()
    try:
        gid = _valid_group(conn, group_id)
        probe_id = str(opts.get("probe") or "")
        probe_srv = None
        if probe_id:
            probe_srv = mdb.get_server(conn, probe_id)
            if not probe_srv or probe_srv["conn_type"] not in ("ssh", "local") or not probe_srv["enabled"]:
                raise ScanError(400, "探针须为已启用的 Linux 服务器")
        for t in targets[:MAX_TARGETS]:
            ip = str(t.get("host") or "").strip()
            if not RE_IP.match(ip) or any(int(x) > 255 for x in ip.split(".")):
                out.append({"host": ip, "ok": False, "message": "地址格式不正确"})
                continue
            dup = conn.execute("SELECT id,name FROM servers WHERE lower(host)=?", (ip.lower(),)).fetchone()
            if dup and not force:
                out.append({"host": ip, "ok": False, "skip": True,
                            "message": "已存在监控对象：%s（%s），未重复添加" % (dup["name"], dup["id"])})
                continue
            try:
                out.append(_apply_one(conn, t, ip, mode, ssh_user, ssh_pass, ssh_port, community, prefix,
                                      autoconf, dev_user, dev_pass, dev_vendor, gid, probe_id, probe_srv,
                                      base_url, username))
            except (mdb.ValidationError, ScanError) as e:
                out.append({"host": ip, "ok": False, "message": str(e)})
            except Exception as e:                       # 单台失败不影响其他对象
                out.append({"host": ip, "ok": False, "message": "添加失败：%s" % e})
        mdb.request_collect(conn)
    finally:
        conn.close()
    okn = len([x for x in out if x.get("ok")])
    return {"ok": okn > 0, "total": len(out), "added": okn, "results": out}


def _apply_one(conn, t, ip, mode, ssh_user, ssh_pass, ssh_port, community, prefix, autoconf,
               dev_user, dev_pass, dev_vendor, gid, probe_id, probe_srv, base_url, username):
    kind = t.get("kind") if t.get("kind") in KIND_LABEL else "unknown"
    t = dict(t, kind=kind, has_snmp=bool(community or t.get("snmp")))
    method = _method_for(t, mode, bool(ssh_pass))
    name = (prefix + (str(t.get("name") or "").strip() or (KIND_LABEL[kind] + " " + ip)))[:40]
    note = "内网扫描自动添加（%s）" % METHOD_LABEL.get(method, method)
    sid = _unique_id(conn, ip)
    if method == "agent":
        s = {"id": sid, "name": name, "conn_type": "agent", "host": ip, "port": 22, "user": "", "jump": "",
             "notify": 1, "snmp": "", "group_id": gid}
        _save(conn, s, True, note)
        tok = hostagent.attach(conn, s, "push", 9100, username)
        pushed, pmsg = False, "未提供 SSH 口令，已生成安装命令"
        can_ssh = bool(ssh_pass)
        if not can_ssh:
            try:
                can_ssh = mdb.test_connection(dict(s, conn_type="ssh", user=ssh_user, port=ssh_port))[0]
            except Exception:
                can_ssh = False
        if can_ssh:
            tmp = dict(s, conn_type="ssh", user=ssh_user, port=ssh_port)
            if ssh_pass:
                okk, m = mdb.deploy_key(tmp, ssh_pass)
                if not okk:
                    can_ssh = False
                    pmsg = m
            if can_ssh:
                pushed, pmsg, _o = hostagent.push_install(tmp, base_url, tok["token"], tok["mode"], tok["pull_port"])
        cmds = hostagent.commands_for(base_url, tok["token"], tok["mode"], tok["pull_port"])
        return {"host": ip, "ok": True, "id": sid, "name": name, "method": method,
                "message": ("已推送并安装 Agent" if pushed else ("已加入，等待安装 Agent：" + pmsg)),
                "agent": {"pushed": pushed, "commands": cmds, "mode": tok["mode"], "pull_port": tok["pull_port"]}}
    if method in ("ssh", "windows"):
        srv = {"id": sid, "name": name, "conn_type": method, "host": ip, "port": ssh_port,
               "user": ssh_user if method == "ssh" else (ssh_user if ssh_user != "root" else "Administrator"),
               "jump": "", "enabled": 1, "notify": 1, "snmp": "", "group_id": gid}
        s = mdb.clean_server(srv)
        ok, msg = False, "未提供登录口令，已先添加为停用，补录账号后启用"
        if ssh_pass:
            d_ok, d_msg = mdb.deploy_key(s, ssh_pass)
            if not d_ok:
                msg = "公钥部署失败：" + d_msg
            else:
                ok, msg = mdb.test_connection(s)
        elif mdb.test_connection(s)[0]:
            ok, msg = True, "监控公钥可用"
        _save(conn, s, ok, note if ok else note + "；" + msg)
        return {"host": ip, "ok": True, "id": sid, "name": name, "method": method, "enabled": ok,
                "message": ("已添加并测试通过：" if ok else "已添加为停用：") + msg}
    if method == "snmp":
        comm = community
        used_auto = False
        if autoconf and dev_pass and (dev_vendor != "auto" or t.get("vendor")):
            vendor = dev_vendor if dev_vendor != "auto" else (t.get("vendor") or "")
            vendor = vendor if vendor in netcli.VENDORS else ""
            if vendor:
                comm = comm or secrets.token_hex(8)
                src = _source_ip(ip)
                if probe_srv:
                    try:
                        src = socket.gethostbyname(probe_srv["host"])
                    except OSError:
                        pass
                c = netcli.clean({"vendor": vendor, "host": ip, "ssh_port": ssh_port, "user": dev_user,
                                  "community": comm, "sources": [src], "probe": probe_id})
                aok, amsg, _out = netcli.apply(c, dev_pass, probe_srv)
                if not aok:
                    return {"host": ip, "ok": False, "method": method,
                            "message": "自动配置 SNMP 失败：" + amsg + "；可改用已有团体字重试"}
                used_auto = True
        if not comm:
            return {"host": ip, "ok": False, "method": method,
                    "message": "缺少 SNMP 团体字；可填写团体字，或提供设备管理员账号自动配置"}
        srv = {"id": sid, "name": name, "conn_type": "snmp", "host": ip, "port": 161, "user": "",
               "snmp": {"community": comm, "probe": probe_id, "vendor": _net_vendor(t.get("vendor") or "")},
               "enabled": 1, "notify": 1, "group_id": gid}
        s = mdb.clean_server(srv)
        ok, msg = mdb.test_connection(s)
        _save(conn, s, ok, note + ("；已自动配置只读 SNMP" if used_auto else ""))
        return {"host": ip, "ok": True, "id": sid, "name": name, "method": method, "enabled": ok,
                "message": ("已添加并测试通过：" if ok else "已添加为停用：") + msg}
    # 通用设备
    ports = [int(x) for x in (t.get("ports") or []) if str(x).isdigit() and 1 <= int(x) <= 65535][:10]
    tcp = [p for p in ports if p not in (80, 443, 8080, 8443, 22)][:10]
    http = {}
    if 80 in ports or 8080 in ports:
        http = {"url": "http://%s%s/" % (ip, "" if 80 in ports else ":8080")}
    sn = {"ping": True, "tcp": tcp, "http": http, "snmp_on": bool(community), "community": community,
          "probe": probe_id, "template": "", "vendor": ""}
    srv = {"id": sid, "name": name, "conn_type": "device", "host": ip, "port": 161, "user": "",
           "snmp": sn, "enabled": 1, "notify": 1, "group_id": gid}
    s = mdb.clean_server(srv)
    ok, msg = mdb.test_connection(s)
    _save(conn, s, ok, note)
    return {"host": ip, "ok": True, "id": sid, "name": name, "method": method, "enabled": ok,
            "message": ("已添加并测试通过：" if ok else "已添加为停用：") + msg}


def _source_ip(host):
    """本机到目标地址使用的源 IP（不发包），用于 SNMP ACL。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 161))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


# ------------------------------------------------------------------ 数据表
def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS discovery_scans (
        id TEXT PRIMARY KEY, cidr TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'standard',
        started INTEGER, finished INTEGER, total INTEGER NOT NULL DEFAULT 0, found INTEGER NOT NULL DEFAULT 0,
        results TEXT NOT NULL DEFAULT '{}', profile_id TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS discovery_profiles (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, cidr TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'standard',
        exclude TEXT NOT NULL DEFAULT '', community_enc TEXT NOT NULL DEFAULT '', interval_hours INTEGER NOT NULL DEFAULT 24,
        enabled INTEGER NOT NULL DEFAULT 1, prefix TEXT NOT NULL DEFAULT '', group_id INTEGER, probe TEXT NOT NULL DEFAULT '',
        last_run INTEGER, last_scan_id TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER, updated_at INTEGER)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS discovery_changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, profile_id TEXT NOT NULL, scan_id TEXT NOT NULL,
        host TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', change TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        created_at INTEGER, seen INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_disc_scans_started ON discovery_scans(started)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_disc_changes_seen ON discovery_changes(seen, created_at)")
    conn.commit()


def _unseal(v):
    try:
        return vault.safe_unseal(v) if v else ""
    except Exception:
        return ""


# ------------------------------------------------------------------ 扫描记录与对比
def _persist_scan(conn, res, cidr, scope, username, profile_id="", started=None, finished=None):
    sid = secrets.token_hex(8)
    payload = {k: res.get(k) for k in ("hosts", "ports", "deep", "range", "cancelled", "truncated")}
    conn.execute("INSERT INTO discovery_scans(id,cidr,scope,started,finished,total,found,results,profile_id,created_by) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (sid, cidr, scope, int(started or time.time()), int(finished or time.time()),
                  int(res.get("scanned") or 0), int(res.get("found") or 0),
                  json.dumps(payload, ensure_ascii=False, separators=(",", ":")), profile_id, username or ""))
    conn.execute("DELETE FROM discovery_scans WHERE id NOT IN "
                 "(SELECT id FROM discovery_scans ORDER BY started DESC LIMIT ?)", (KEEP_SCANS,))
    conn.commit()
    return sid


def _scan_public(r):
    return {"id": r["id"], "cidr": r["cidr"], "scope": r["scope"], "started": r["started"], "finished": r["finished"],
            "total": r["total"], "found": r["found"], "profile_id": r["profile_id"] or "",
            "created_by": r["created_by"] or ""}


def list_scans(conn, limit=20):
    limit = max(1, min(100, int(limit or 20)))
    return [_scan_public(r) for r in conn.execute(
        "SELECT * FROM discovery_scans ORDER BY started DESC LIMIT ?", (limit,)).fetchall()]


def get_scan(conn, sid):
    r = conn.execute("SELECT * FROM discovery_scans WHERE id=?", (str(sid or ""),)).fetchone()
    if not r:
        raise ScanError(404, "扫描记录不存在")
    out = _scan_public(r)
    try:
        data = json.loads(r["results"] or "{}")
    except ValueError:
        data = {}
    out.update(data if isinstance(data, dict) else {})
    return out


def diff_hosts(old_hosts, new_hosts):
    old = {h["host"]: h for h in (old_hosts or [])}
    new = {h["host"]: h for h in (new_hosts or [])}
    added = [new[h] for h in new if h not in old]
    gone = [old[h] for h in old if h not in new]
    changed = []
    for h in new:
        if h not in old:
            continue
        a, b = old[h], new[h]
        bits = []
        if a.get("kind") != b.get("kind"):
            bits.append("类型 %s → %s" % (KIND_LABEL.get(a.get("kind"), a.get("kind")),
                                         KIND_LABEL.get(b.get("kind"), b.get("kind"))))
        if sorted(a.get("ports") or []) != sorted(b.get("ports") or []):
            bits.append("端口 %s → %s" % (",".join(str(x) for x in a.get("ports") or []),
                                        ",".join(str(x) for x in b.get("ports") or [])))
        if (a.get("vendor") or "") != (b.get("vendor") or ""):
            bits.append("厂商 %s → %s" % (a.get("vendor") or "-", b.get("vendor") or "-"))
        if bits:
            changed.append(dict(b, detail="；".join(bits)))
    return {"available": True, "new": added, "gone": gone, "changed": changed,
            "counts": {"new": len(added), "gone": len(gone), "changed": len(changed)}}


def scan_diff(conn, sid, against=""):
    cur = get_scan(conn, sid)
    if against:
        old = get_scan(conn, against)
    else:
        r = conn.execute("SELECT * FROM discovery_scans WHERE cidr=? AND id<>? AND started<=? "
                         "ORDER BY started DESC, rowid DESC LIMIT 1",
                         (cur["cidr"], sid, cur["started"])).fetchone()
        old = get_scan(conn, r["id"]) if r else None
    if not old:
        return {"available": False, "reason": "这是该网段的第一次扫描，暂无可对比记录",
                "counts": {"new": 0, "gone": 0, "changed": 0}, "new": [], "gone": [], "changed": []}
    d = diff_hosts(old.get("hosts"), cur.get("hosts"))
    d["against"] = {"id": old["id"], "started": old["started"], "found": old.get("found") or 0}
    return d


def scan_csv(scan):
    out = io.StringIO()
    w = csv.writer(out)
    import history                                      # 2.52.1：HTTP 标题、SNMP 位置来自被扫设备，导出时防公式注入
    wr = lambda row: w.writerow(history.csv_row(row))
    wr(["地址", "识别类型", "建议接入", "开放端口", "厂商", "名称", "MAC", "MAC 厂商",
                "HTTP 标题", "SNMP 位置", "已存在对象"])
    for h in scan.get("hosts") or []:
        wr([h.get("host", ""), KIND_LABEL.get(h.get("kind"), h.get("kind", "")),
                    METHOD_LABEL.get(h.get("suggested"), h.get("suggested", "")),
                    " ".join(str(x) for x in (h.get("ports") or [])), h.get("vendor", ""), h.get("name", ""),
                    h.get("mac", ""), h.get("mac_vendor", ""), (h.get("http") or {}).get("title", ""),
                    h.get("sys_location", ""), (h.get("exists") or {}).get("id", "") if h.get("exists") else ""])
    return "\ufeff" + out.getvalue()


# ------------------------------------------------------------------ 异步任务
def _job_public(j):
    out = {"id": j["id"], "state": j["state"], "progress": j["progress"], "total": j["total"],
           "done": j["done"], "found": j["found"], "started": j["started"], "finished": j["finished"],
           "range": j["range"], "error": j["error"], "scan_id": j.get("scan_id", "")}
    if j["state"] in ("done", "cancelled") and j.get("result"):
        out["result"] = j["result"]
    return out


def _previous_scan(conn, cidr, before, profile_id=""):
    if profile_id:
        r = conn.execute("SELECT * FROM discovery_scans WHERE cidr=? AND profile_id=? AND started<=? "
                         "ORDER BY started DESC, rowid DESC LIMIT 1", (cidr, profile_id, before)).fetchone()
    else:
        r = conn.execute("SELECT * FROM discovery_scans WHERE cidr=? AND started<=? "
                         "ORDER BY started DESC, rowid DESC LIMIT 1", (cidr, before)).fetchone()
    return get_scan(conn, r["id"]) if r else None


def start_job(cidr, scope="standard", community="", exclude="", created_by="", profile_id="", timeout=CONNECT_TIMEOUT):
    """创建后台扫描任务，立即返回任务信息；同一时间只允许一个扫描。"""
    hosts, desc = parse_range(cidr)
    nets = parse_excludes(exclude)
    pool = sum(1 for h in hosts if not _excluded(h, nets))
    with _SCAN_LOCK:
        with _JOBS_LOCK:
            act = _JOBS.get(_ACTIVE[0]) if _ACTIVE[0] else None
            if act and act["state"] == "running":
                raise ScanError(429, "已有扫描任务在运行，请等它结束后再试")
        ports = DEEP_PORTS if scope == "deep" else STD_PORTS
        jid = secrets.token_hex(6)
        job = {"id": jid, "state": "running", "total": pool, "done": 0, "found": 0, "progress": 0,
               "range": desc, "started": int(time.time()), "finished": None, "error": "",
               "cancel": False, "result": None, "scan_id": ""}
        with _JOBS_LOCK:
            _JOBS[jid] = job
            _ACTIVE[0] = jid
            old = sorted(_JOBS.items(), key=lambda kv: kv[1]["started"])[:-20]
            for k, v in old:
                if v["state"] != "running":
                    _JOBS.pop(k, None)
    t = threading.Thread(target=_job_run, name="discovery-scan-" + jid, daemon=True,
                         args=(job, hosts, desc, ports, community, timeout, nets, created_by, profile_id, scope, cidr))
    t.start()
    return _job_public(job)


def _job_run(job, hosts, desc, ports, community, timeout, nets, created_by, profile_id, scope, cidr):
    conn = None
    try:
        conn = mdb.connect()
        ensure_schema(conn)
        conn.close()
        conn = None

        def progress(done, total):
            job["done"], job["total"] = done, total
            job["progress"] = int(done * 100 / total) if total else 100

        res = _scan_hosts(hosts, desc, ports, community, timeout, progress=progress,
                         cancel=lambda: job["cancel"], exclude=nets)
        conn = mdb.connect()
        ensure_schema(conn)
        prev = _previous_scan(conn, desc, int(time.time()), profile_id)
        res["diff"] = diff_hosts(prev.get("hosts"), res["hosts"]) if prev else {
            "available": False, "counts": {"new": 0, "gone": 0, "changed": 0}, "new": [], "gone": [], "changed": []}
        sid = _persist_scan(conn, res, desc, scope, created_by, profile_id, job["started"])
        res["scan_id"] = sid
        job["scan_id"] = sid
        job["found"] = res["found"]
        if profile_id:
            profile = conn.execute("SELECT * FROM discovery_profiles WHERE id=?", (profile_id,)).fetchone()
            if profile:
                _finish_profile(conn, profile, sid, res, res["diff"])
        job["state"] = "cancelled" if res.get("cancelled") else "done"
        job["result"] = res
    except Exception as e:
        job["error"] = str(e)
        job["state"] = "error"
    finally:
        job["finished"] = int(time.time())
        job["progress"] = 100
        if conn:
            conn.close()
        with _JOBS_LOCK:
            if _ACTIVE[0] == job["id"]:
                _ACTIVE[0] = None


def get_job(jid):
    with _JOBS_LOCK:
        j = _JOBS.get(str(jid or ""))
        if not j:
            raise ScanError(404, "扫描任务不存在或已过期")
        return _job_public(j)


def cancel_job(jid):
    with _JOBS_LOCK:
        j = _JOBS.get(str(jid or ""))
        if not j:
            raise ScanError(404, "扫描任务不存在或已过期")
        if j["state"] == "running":
            j["cancel"] = True
        return _job_public(j)


# ------------------------------------------------------------------ 定时扫描配置
def list_profiles(conn):
    out = []
    for r in conn.execute("SELECT * FROM discovery_profiles ORDER BY name"):
        out.append({"id": r["id"], "name": r["name"], "cidr": r["cidr"], "scope": r["scope"],
                    "exclude": r["exclude"], "interval_hours": r["interval_hours"], "enabled": bool(r["enabled"]),
                    "prefix": r["prefix"], "group_id": r["group_id"], "probe": r["probe"],
                    "last_run": r["last_run"], "last_scan_id": r["last_scan_id"] or "",
                    "has_community": bool(r["community_enc"]), "created_by": r["created_by"]})
    return out


def save_profile(conn, data, username=""):
    pid = str((data or {}).get("id") or "").strip()
    now = int(time.time())
    name = str(data.get("name") or "").strip()[:40]
    if not name:
        raise ScanError(400, "请填写配置名称")
    cidr = str(data.get("cidr") or "").strip()
    parse_range(cidr)
    nets = parse_excludes(data.get("exclude"))
    scope = "deep" if data.get("scope") == "deep" else "standard"
    try:
        interval = int(data.get("interval_hours") or 24)
    except (TypeError, ValueError):
        interval = 0
    if not 1 <= interval <= 168:
        raise ScanError(400, "扫描周期需为 1~168 小时")
    prefix = str(data.get("prefix") or "").strip()[:20]
    try:
        gid = int(data.get("group_id") or 0) or None
    except (TypeError, ValueError):
        gid = None
    probe = str(data.get("probe") or "").strip()[:32]
    enabled = 1 if data.get("enabled", True) in (True, 1, "1", "true") else 0
    old = conn.execute("SELECT * FROM discovery_profiles WHERE id=?", (pid,)).fetchone() if pid else None
    if pid and not old:
        raise ScanError(404, "配置不存在")
    community = str(data.get("community") or "").strip()
    if community:
        try:
            enc = vault.seal(community)
        except Exception as e:
            raise ScanError(500, "无法加密保存 SNMP 团体字：%s" % e)
    else:
        enc = old["community_enc"] if old else ""
    if not pid:
        pid = secrets.token_hex(6)
        conn.execute("INSERT INTO discovery_profiles(id,name,cidr,scope,exclude,community_enc,interval_hours,enabled,"
                     "prefix,group_id,probe,last_run,last_scan_id,created_by,created_at,updated_at) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?,?,0,'',?,?,?)",
                     (pid, name, cidr, scope, str(data.get("exclude") or ""), enc, interval, enabled, prefix, gid,
                      probe, username or "", now, now))
    else:
        conn.execute("UPDATE discovery_profiles SET name=?,cidr=?,scope=?,exclude=?,community_enc=?,interval_hours=?,"
                     "enabled=?,prefix=?,group_id=?,probe=?,updated_at=? WHERE id=?",
                     (name, cidr, scope, str(data.get("exclude") or ""), enc, interval, enabled, prefix, gid, probe,
                      now, pid))
    conn.commit()
    return pid


def delete_profile(conn, pid):
    conn.execute("DELETE FROM discovery_profiles WHERE id=?", (str(pid or ""),))
    conn.execute("DELETE FROM discovery_changes WHERE profile_id=?", (str(pid or ""),))
    conn.commit()


def run_profile(conn, pid, username=""):
    r = conn.execute("SELECT * FROM discovery_profiles WHERE id=?", (str(pid or ""),)).fetchone()
    if not r:
        raise ScanError(404, "配置不存在")
    return start_job(r["cidr"], r["scope"], _unseal(r["community_enc"]), r["exclude"], username or r["created_by"],
                     r["id"])


def _finish_profile(conn, profile, scan_id, res, diff):
    now = int(time.time())
    conn.execute("UPDATE discovery_profiles SET last_run=?, last_scan_id=?, updated_at=? WHERE id=?",
                 (now, scan_id, now, profile["id"]))
    changes = []
    for h in (diff or {}).get("new") or []:
        changes.append((h, "new", "发现新设备：" + KIND_LABEL.get(h.get("kind"), h.get("kind", ""))))
    for h in (diff or {}).get("gone") or []:
        changes.append((h, "gone", "设备不再响应"))
    for h in (diff or {}).get("changed") or []:
        changes.append((h, "changed", h.get("detail") or "识别结果发生变化"))
    for h, kind, detail in changes[:200]:
        conn.execute("INSERT INTO discovery_changes(profile_id,scan_id,host,kind,change,detail,created_at,seen) "
                     "VALUES(?,?,?,?,?,?,?,0)",
                     (profile["id"], scan_id, h.get("host", ""), h.get("kind", ""), kind, detail, now))
    conn.execute("DELETE FROM discovery_changes WHERE id NOT IN "
                 "(SELECT id FROM discovery_changes ORDER BY created_at DESC LIMIT ?)", (KEEP_CHANGES,))
    conn.commit()
    if changes:
        _notify(conn, profile, diff, changes)


def _notify(conn, profile, diff, changes):
    try:
        import alerts
        _a, ncfg = alerts.load_settings(conn)
        if not ((ncfg.get("email") or {}).get("enabled") or (ncfg.get("webhook") or {}).get("enabled")):
            return
        c = (diff or {}).get("counts") or {}
        lines = ["新增 %d 台｜消失 %d 台｜变化 %d 台" % (c.get("new", 0), c.get("gone", 0), c.get("changed", 0))]
        for h, kind, detail in changes[:8]:
            lines.append("%s %s（%s）" % ({"new": "＋", "gone": "－", "changed": "△"}[kind], h.get("host", ""), detail))
        if len(changes) > 8:
            lines.append("……共 %d 项，请登录查看" % len(changes))
        import branding
        alerts.send(ncfg, "【%s】内网扫描发现变化：%s" % (branding.DEFAULTS["notify_tag"], profile["name"]), lines,
                    time.strftime("%Y-%m-%d %H:%M %Z"))
    except Exception:
        pass


def list_changes(conn, limit=50, unseen_only=False):
    sql = ("SELECT c.*, p.name AS profile_name FROM discovery_changes c LEFT JOIN discovery_profiles p ON p.id=c.profile_id "
           + ("WHERE c.seen=0 " if unseen_only else "") + "ORDER BY c.created_at DESC, c.id DESC LIMIT ?")
    return [dict(r) for r in conn.execute(sql, (max(1, min(200, int(limit or 50))),)).fetchall()]


def mark_changes_seen(conn, ids=None):
    if ids:
        marks = ",".join("?" for _ in ids)
        conn.execute("UPDATE discovery_changes SET seen=1 WHERE id IN (%s)" % marks, [int(x) for x in ids])
    else:
        conn.execute("UPDATE discovery_changes SET seen=1 WHERE seen=0")
    conn.commit()


# ------------------------------------------------------------------ 定时调度
_SCHED = [False]


def start_scheduler():
    """由 webapp 启动时调用；每 5 分钟检查一次是否有到期的扫描配置。"""
    if _SCHED[0]:
        return
    _SCHED[0] = True
    t = threading.Thread(target=_scheduler_loop, name="discovery-scheduler", daemon=True)
    t.start()


def _scheduler_loop():
    import ha
    leader = ha.Leader("discovery_scheduler", 900)      # 2.52: 多个网页副本时只由一个执行定时发现
    time.sleep(30)
    while True:
        try:
            if leader.held():
                scheduler_tick()
        except Exception as e:                       # 2.51.2：定时发现出错要留日志，不能静默
            print("discovery scheduler:", type(e).__name__, e, flush=True)
        time.sleep(300)


def scheduler_tick(now=None):
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        rows = conn.execute("SELECT * FROM discovery_profiles WHERE enabled=1 ORDER BY last_run ASC").fetchall()
        for r in rows:
            if r["last_run"] and now - r["last_run"] < max(1, int(r["interval_hours"])) * 3600:
                continue
            with _JOBS_LOCK:
                act = _JOBS.get(_ACTIVE[0]) if _ACTIVE[0] else None
                if act and act["state"] == "running":
                    return 0
            try:
                start_job(r["cidr"], r["scope"], _unseal(r["community_enc"]), r["exclude"],
                          r["created_by"] or "scheduler", r["id"])
                return 1
            except ScanError:
                return 0
        return 0
    finally:
        conn.close()


def changes_summary(conn):
    r = conn.execute("SELECT COUNT(*) FROM discovery_changes WHERE seen=0").fetchone()
    return int(r[0] if r else 0)

