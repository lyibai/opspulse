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
import ipaddress
import re
import secrets
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import hostagent
import monitor_db as mdb
import netcli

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
        s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: ops-monitor-discovery\r\n\r\n" % host).encode())
        data = s.recv(2048)
        text = data.decode("latin-1", "replace")
        server = ""
        m = re.search(r"(?im)^server:\s*(.+)$", text)
        if m:
            server = m.group(1).strip()[:80]
        return {"server": server, "status": text.split("\r\n", 1)[0][:80]}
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
            "sys_descr": "", "kind": "unknown", "suggested": "agent", "name": "", "note": ""}
    if not open_ports and not community:
        return None
    if 22 in open_ports:
        info["ssh"] = _read_banner(host, 22, max(0.5, timeout + 0.3))
    if 80 in open_ports or 8080 in open_ports:
        info["http"] = _http_info(host, 80 if 80 in open_ports else 8080, max(0.5, timeout + 0.3))
    if community:
        sn = snmp_get(host, community, (OID_DESCR, OID_NAME, OID_OBJECT))
        info["snmp"] = sn
        info["sys_descr"] = sn.get(OID_DESCR, "")
        info["sys_name"] = sn.get(OID_NAME, "")
    if not open_ports and not info["snmp"]:
        return None
    text = " ".join([info["ssh"], info["http"].get("server", ""), info["sys_descr"], info["sys_name"]]).lower()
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
    if info["http"].get("server"):
        title = info["http"]["server"]
    info["name"] = (info["sys_name"] or title or KIND_LABEL[kind])[:40]
    return info


def scan(cidr, scope="standard", community="", timeout=CONNECT_TIMEOUT):
    """扫描网段并返回识别结果；同一时间只允许一个扫描任务。"""
    hosts, desc = parse_range(cidr)
    now = time.time()
    with _RE_LOCK:
        if now - _LAST_SCAN[0] < 3:
            raise ScanError(429, "扫描太频繁，请稍后再试")
        _LAST_SCAN[0] = now
    ports = DEEP_PORTS if scope == "deep" else STD_PORTS
    started = time.time()
    results, errors = [], 0
    with ThreadPoolExecutor(max_workers=min(WORKERS, max(4, len(hosts)))) as ex:
        futs = {ex.submit(probe_host, h, ports, community, timeout): h for h in hosts}
        for f in futs:
            left = SCAN_BUDGET - (time.time() - started)
            if left <= 0:
                errors += 1
                continue
            try:
                r = f.result(timeout=max(0.1, left))
                if r:
                    results.append(r)
            except Exception:
                errors += 1
    results.sort(key=lambda x: tuple(int(p) for p in x["host"].split(".")))
    return {"ok": True, "range": desc, "scanned": len(hosts), "found": len(results), "elapsed": round(time.time() - started, 1),
            "truncated": errors > 0, "hosts": results, "ports": list(ports), "deep": scope == "deep"}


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
