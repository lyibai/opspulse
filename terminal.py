#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web terminal (v2.2).

  admin   full interactive shell: PTY + `ssh -tt` with the monitor key, as the server's monitoring account
          (local servers: /bin/bash -l). High-risk command lines are held until the user confirms in the browser.
  viewer  read-only command line: each line is checked against a whitelist (check_readonly), every argument is
          shell-quoted, and the command runs with a timeout. No PTY, no shell features.

Safeguards: feature switch (default off), console password re-entered for a one-time 60 s ticket, Origin check,
per-user / global session limits, idle timeout and maximum session length, every command line and every refusal
written to the audit log, raw session output kept in term_logs/ (mode 600, 30 days).

WebSocket (RFC 6455) is implemented here with the standard library. Python 3.6 compatible.
"""
import base64
import codecs
import fcntl
import hashlib
import json
import os
import posixpath
import pty
import re
import secrets
import select
import shlex
import signal
import socket
import struct
import subprocess
import termios
import threading
import time

import monitor_db as mdb

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LOG_DIR = os.environ.get("MONITOR_TERM_LOGS") or os.path.join(mdb.BASE_DIR, "term_logs")
LOG_MAX = 5 * 1024 * 1024
LOG_KEEP_DAYS = 30
TICKET_TTL = 60
MAX_PER_USER = 3
MAX_TOTAL = 10
MAX_SESSION = 4 * 3600
RO_TIMEOUT = 20
RO_MAX_OUT = 256 * 1024
MAX_FRAME = 256 * 1024

DEFAULT_TERM = {"enabled": False, "viewer": True, "idle_minutes": 15, "until": 0, "allow_ips": ""}

_lock = threading.Lock()
_tickets = {}          # ticket -> {user, role, sid, exp}
_sessions = {}         # id -> {user, sid, role, started}


# ------------------------------------------------------------------ settings
def load_settings(conn):
    cfg = dict(DEFAULT_TERM)
    raw = mdb.get_meta(conn, "terminal")
    if raw:
        try:
            cfg.update({k: v for k, v in json.loads(raw).items() if k in DEFAULT_TERM})
        except ValueError:
            pass
    return cfg


def clean_settings(data, prev=None):
    """hours: "" = keep the current expiry, 0 = no expiry, N = switch off automatically after N hours."""
    if not isinstance(data, dict):
        raise mdb.ValidationError("终端设置格式错误")
    prev = prev or DEFAULT_TERM
    try:
        idle = int(data.get("idle_minutes", DEFAULT_TERM["idle_minutes"]))
    except (TypeError, ValueError):
        raise mdb.ValidationError("空闲超时须为整数分钟")
    if not 1 <= idle <= 120:
        raise mdb.ValidationError("空闲超时须在 1–120 分钟之间")
    enabled = bool(data.get("enabled"))
    hours = data.get("hours", "")
    if not enabled:
        until = 0
    elif hours in ("", None):
        until = prev.get("until", 0) if prev.get("enabled") else 0
    else:
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            raise mdb.ValidationError("开启时长无效")
        if not 0 <= hours <= 720:
            raise mdb.ValidationError("开启时长须在 0–720 小时之间")
        until = int(time.time()) + hours * 3600 if hours else 0
    return {"enabled": enabled, "viewer": bool(data.get("viewer")), "idle_minutes": idle, "until": until,
            "allow_ips": clean_ips(data.get("allow_ips", ""))}


def clean_ips(text):
    import ipaddress
    out = []
    for part in re.split(r"[\s,，;；]+", str(text or "")):
        if not part:
            continue
        try:
            out.append(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            raise mdb.ValidationError("来源 IP 格式不正确：%s（示例：203.0.113.8 或 203.0.113.0/24）" % part)
    if len(out) > 50:
        raise mdb.ValidationError("来源 IP 最多 50 条")
    return "\n".join(out)


def ip_allowed(allow, ip):
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in (allow or "").split():
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def mode_for(cfg, role):
    if not cfg.get("enabled"):
        return ""
    if cfg.get("until") and cfg["until"] < time.time():
        return ""
    if role == "admin":
        return "full"
    return "readonly" if cfg.get("viewer") else ""


# ------------------------------------------------------------------ tickets / sessions
def issue_ticket(username, role, sid, server=None):
    """server: a pseudo-server dict for hosts outside the monitoring list (v2.9), else None."""
    now = time.time()
    t = secrets.token_urlsafe(24)
    with _lock:
        for k in [k for k, v in _tickets.items() if v["exp"] < now]:
            del _tickets[k]
        _tickets[t] = {"user": username, "role": role, "sid": sid, "server": server, "exp": now + TICKET_TTL}
    return t


# ------------------------------------------------------------------ other servers (not monitored), v2.9
EXT_KNOWN_HOSTS = os.environ.get("MONITOR_TERM_KNOWN_HOSTS") or (mdb.KNOWN_HOSTS + ".terminal")
MAX_EXT_HOSTS = 100
RE_EXT_ID = re.compile(r"^[a-f0-9]{8}$")


def clean_ext_host(data, keep_id=None):
    """Validate a host that is reached only through the terminal. auth: password (typed in the terminal, never
    stored) or key (the monitoring key)."""
    if not isinstance(data, dict):
        raise mdb.ValidationError("格式错误")
    s = mdb.clean_server({"id": "ext-host", "name": data.get("name") or data.get("host") or "", "conn_type": "ssh",
                          "host": data.get("host"), "port": data.get("port") or 22, "user": data.get("user") or "root",
                          "jump": data.get("jump") or "", "note": data.get("note") or ""})
    auth = str(data.get("auth") or "password")
    if auth not in ("password", "key"):
        raise mdb.ValidationError("登录方式无效")
    hid = keep_id or str(data.get("id") or "")
    if not RE_EXT_ID.match(hid):
        hid = secrets.token_hex(4)
    return {"id": hid, "name": s["name"], "host": s["host"], "port": s["port"], "user": s["user"], "jump": s["jump"],
            "note": s["note"], "auth": auth}


def load_ext_hosts(conn):
    try:
        v = json.loads(mdb.get_meta(conn, "term_hosts") or "[]")
        return [h for h in v if isinstance(h, dict) and RE_EXT_ID.match(str(h.get("id", "")))]
    except ValueError:
        return []


def ext_server(h):
    """Pseudo-server for PtySession / audit."""
    return {"id": "ext:" + h.get("id", "adhoc"), "name": h.get("name") or h["host"], "conn_type": "ssh",
            "host": h["host"], "port": int(h["port"]), "user": h["user"], "jump": h.get("jump") or "", "enabled": 1,
            "external": True, "auth": h.get("auth", "password")}


def ext_label(server):
    return "%s@%s:%d" % (server["user"], server["host"], server["port"])


def ext_argv(server):
    """Interactive ssh to a host outside the monitoring list. Unknown host keys are asked in the terminal
    (StrictHostKeyChecking=ask, separate known_hosts file); a changed key is refused by ssh."""
    argv = [mdb.SSH_BIN, "-tt", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15",
            "-o", "StrictHostKeyChecking=ask", "-o", "UserKnownHostsFile=" + EXT_KNOWN_HOSTS,
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "NumberOfPasswordPrompts=3", "-p", str(server["port"])]
    if server.get("auth") == "key":
        argv += ["-o", "IdentitiesOnly=yes", "-i", mdb.KEY_PATH, "-o", "PreferredAuthentications=publickey"]
    else:
        argv += ["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=keyboard-interactive,password"]
    if server.get("jump"):                      # jump host: monitoring key + the monitoring known_hosts (must be trusted)
        ju, jh, jp = mdb._jump_parts(server["jump"])
        proxy = " ".join([shlex.quote(mdb.SSH_BIN), "-i", shlex.quote(mdb.KEY_PATH), "-o", "IdentitiesOnly=yes",
                          "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                          "-o", "UserKnownHostsFile=" + shlex.quote(mdb.KNOWN_HOSTS), "-o", "ConnectTimeout=15",
                          "-p", str(jp), "-W", "%h:%p", shlex.quote("%s@%s" % (ju, jh))])
        argv += ["-o", "ProxyCommand=" + proxy]
    argv.append("%s@%s" % (server["user"], server["host"]))
    return argv


def forget_ext_host_key(host, port):
    """Remove a saved host key (after a reinstall). Returns True if something was removed."""
    if not os.path.exists(EXT_KNOWN_HOSTS):
        return False
    name = host if int(port) == 22 else "[%s]:%d" % (host, int(port))
    rc, out, err = mdb.run([mdb.SSH_KEYGEN, "-R", name, "-f", EXT_KNOWN_HOSTS], timeout=15)
    for f in (EXT_KNOWN_HOSTS + ".old",):
        try:
            os.remove(f)
        except OSError:
            pass
    return rc == 0 and "updated" in (out + err).lower()


def take_ticket(t):
    with _lock:
        v = _tickets.pop(t or "", None)
    if not v or v["exp"] < time.time():
        return None
    return v


def session_slot(username):
    """Reserve a session slot; returns id or an error string."""
    with _lock:
        if len(_sessions) >= MAX_TOTAL:
            return None, "终端会话总数已达上限（%d），请稍后再试" % MAX_TOTAL
        if sum(1 for s in _sessions.values() if s["user"] == username) >= MAX_PER_USER:
            return None, "你已打开 %d 个终端，请先关闭不用的终端" % MAX_PER_USER
        sid = secrets.token_hex(6)
        _sessions[sid] = {"user": username, "started": time.time()}
        return sid, ""


def release_slot(sid):
    with _lock:
        _sessions.pop(sid, None)


def active_sessions():
    with _lock:
        return [dict(v, id=k) for k, v in _sessions.items()]


# ------------------------------------------------------------------ WebSocket framing
def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


class WsClosed(Exception):
    pass


class WebSocket(object):
    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(120)                 # only applies inside a frame; idle waits use select()
        self.buf = b""
        self.wlock = threading.Lock()
        self.closed = False

    def _read(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except (OSError, socket.timeout):
                raise WsClosed()
            if not chunk:
                raise WsClosed()
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, timeout=None):
        """Return (opcode, payload) for a complete message; handles ping/pong/close and fragmentation.
        Raises socket.timeout if no frame starts within `timeout` seconds."""
        parts, first_op = [], None
        while True:
            if timeout is not None and not self.buf and not parts:
                r, _, _ = select.select([self.sock], [], [], timeout)
                if not r:
                    raise socket.timeout()
            h = self._read(2)
            fin, op = h[0] & 0x80, h[0] & 0x0F
            masked, ln = h[1] & 0x80, h[1] & 0x7F
            if not masked:
                raise WsClosed()                      # clients must mask
            if ln == 126:
                ln = struct.unpack("!H", self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read(8))[0]
            if ln > MAX_FRAME:
                raise WsClosed()
            mask = self._read(4)
            data = bytearray(self._read(ln))
            for i in range(ln):
                data[i] ^= mask[i % 4]
            data = bytes(data)
            if op == 0x8:
                self.close()
                raise WsClosed()
            if op == 0x9:
                self.send(data, 0xA)
                continue
            if op == 0xA:
                continue
            if op in (0x1, 0x2):
                first_op, parts = op, [data]
            elif op == 0x0 and first_op is not None:
                parts.append(data)
                if sum(len(p) for p in parts) > MAX_FRAME:
                    raise WsClosed()
            else:
                raise WsClosed()
            if fin:
                return first_op, b"".join(parts)

    def send(self, data, op=0x2):
        if isinstance(data, str):
            data = data.encode("utf-8")
        n = len(data)
        if n < 126:
            head = struct.pack("!BB", 0x80 | op, n)
        elif n < 65536:
            head = struct.pack("!BBH", 0x80 | op, 126, n)
        else:
            head = struct.pack("!BBQ", 0x80 | op, 127, n)
        with self.wlock:
            if self.closed and op != 0x8:
                raise WsClosed()
            try:
                self.sock.sendall(head + data)
            except OSError:
                self.closed = True
                raise WsClosed()

    def ctl(self, **kw):
        self.send(json.dumps(kw, ensure_ascii=False), 0x1)

    def close(self, code=1000):
        if self.closed:
            return
        try:
            self.send(struct.pack("!H", code), 0x8)
        except WsClosed:
            pass
        self.closed = True


# ------------------------------------------------------------------ session log (raw output, for forensics)
class SessionLog(object):
    def __init__(self, server_id, username):
        self.f, self.size = None, 0
        try:
            os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
            name = "%s_%s_%s.log" % (time.strftime("%Y%m%d-%H%M%S"), re.sub(r"[^A-Za-z0-9_.-]", "_", username),
                                     re.sub(r"[^A-Za-z0-9_.-]", "_", server_id))
            fd = os.open(os.path.join(LOG_DIR, name), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.f = os.fdopen(fd, "ab")
            self.name = name
        except OSError:
            self.f = None
            self.name = ""

    def write(self, data):
        if not self.f or self.size > LOG_MAX:
            return
        self.f.write(data)
        self.size += len(data)
        if self.size > LOG_MAX:
            self.f.write("\n[记录已达 %d MB 上限，后续输出未保存]\n".encode("utf-8") % (LOG_MAX // 1048576))

    def close(self):
        if self.f:
            try:
                self.f.close()
            except OSError:
                pass


def cleanup_logs():
    try:
        import storage
        conn = mdb.connect()
        try:
            cfg = storage.effective(storage.load_settings(conn), mdb.get_meta(conn, "storage_low") == "1")
        finally:
            conn.close()
        keep = max(cfg["term_days"], 1)
    except Exception:
        keep = LOG_KEEP_DAYS
    cut = time.time() - keep * 86400
    try:
        for n in os.listdir(LOG_DIR):
            p = os.path.join(LOG_DIR, n)
            if n.endswith(".log") and os.path.getmtime(p) < cut:
                os.remove(p)
    except OSError:
        pass


# ------------------------------------------------------------------ high-risk lines (admin confirmation)
# 2.48: commands are matched at the command position (start of the line, or after ; && || |), so reading a path
# such as /var/run/reboot-required.pkgs or a grep pattern is no longer mistaken for a high-risk command.
_CMD = r"(?:^|[;&|]\s*)(?:sudo\s+)?"
HIGH_RISK = [
    (re.compile(_CMD + r"docker\s+(rm|rmi|system\s+prune|volume\s+rm|stop|kill)\b"), "删除或停止容器"),
    (re.compile(_CMD + r"rm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rRf][a-zA-Z]*\b"), "递归/强制删除（rm -r / -f）"),
    (re.compile(r"\b(mkfs(\.\w+)?|mke2fs|wipefs|fdisk|sfdisk|parted|gdisk)\b"), "磁盘分区或格式化"),
    (re.compile(r"\bdd\b.*\bof="), "dd 写入设备或文件"),
    (re.compile(_CMD + r"(?:shutdown|reboot|poweroff|halt)\b|\binit\s+[06]\b|\bsystemctl\s+(reboot|poweroff|halt|kexec)\b"),
     "关机或重启"),
    (re.compile(r"\bsystemctl\s+(stop|disable|mask|kill)\b"), "停止或禁用服务"),
    (re.compile(r"\b(iptables|ip6tables)\s+(-F|--flush|-X|-P\s+\w+\s+DROP)\b|\bfirewall-cmd\b.*--(remove|panic-on)"),
     "修改防火墙规则"),
    (re.compile(_CMD + r"(?:userdel|chpasswd|usermod)\b|" + _CMD + r"passwd\b(?!\s+(-S|--status)(\s|$))"),
     "修改系统账号或密码"),
    (re.compile(r"\bchmod\s+(-R\s+)?[0-7]*777\b|\bchown\s+-R\b|\bchmod\s+-R\b"), "批量修改权限或属主"),
    (re.compile(r"(^|[;&|]\s*)(kill|pkill|killall)\b.*(-9|-KILL)\b"), "强制结束进程"),
    (re.compile(r">\s*/dev/(sd|vd|nvme|xvd)"), "写入块设备"),
    (re.compile(r":\(\)\s*\{"), "fork 炸弹"),
    (re.compile(r"\b(sshd_config|authorized_keys)\b.*(>|sed\s+-i|tee)|(>|tee)\s*\S*(sshd_config|authorized_keys)"),
     "修改 SSH 登录配置或授权密钥"),
    (re.compile(r"\bcrontab\s+-r\b"), "删除全部定时任务"),
    (re.compile(_CMD + r"(?:yum|dnf|apt|apt-get)\s+(remove|erase|purge|autoremove)\b"), "卸载软件包"),
]


def risk_of(line):
    for rx, why in HIGH_RISK:
        if rx.search(line or ""):
            return why
    return ""


# ------------------------------------------------------------------ read-only command checker (viewer)
RO_READ_PREFIXES = ("/var/log/", "/proc/", "/etc/nginx/", "/www/server/panel/vhost/nginx/", "/www/wwwlogs/",
                    "/var/run/", "/run/", "/etc/ssh/sshd_config.d/")
RO_READ_FILES = {"/etc/os-release", "/etc/redhat-release", "/etc/centos-release", "/etc/hostname", "/etc/hosts",
                 "/etc/resolv.conf", "/etc/fstab", "/etc/timezone", "/etc/issue", "/etc/ocserv/ocserv.conf",
                 "/etc/ssh/sshd_config"}
RO_DENY_PATH = re.compile(r"(shadow|gshadow|passwd|secret|token|credential|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa|"
                          r"id_ed25519|id_ecdsa|\.env$|htpasswd|ocpasswd|\.sock$|/proc/\d+/(environ|mem|cmdline)|/proc/self|"
                          r"/proc/kcore|/proc/kmsg)", re.I)
# Arguments are tokenised with shlex and re-quoted before execution, so quotes / brackets / regex characters are safe.
SAFE_ARG = re.compile(r"^[^\x00-\x1f\x7f]{0,500}$")


class Denied(Exception):
    pass


def _path_ok(p):
    if not p.startswith("/"):
        raise Denied("只允许绝对路径：%s" % p)
    n = posixpath.normpath(p)
    if not (n in RO_READ_FILES or any(n.startswith(x) or n + "/" == x for x in RO_READ_PREFIXES)):
        raise Denied("只读账号不能读取该文件：%s（允许 /var/log、/proc 及少量系统信息文件）" % p)
    if RO_DENY_PATH.search(n):
        raise Denied("该文件可能含敏感信息，已拒绝：%s" % p)


def _opts(args):
    return [a for a in args if a.startswith("-")]


def _pos(args):
    return [a for a in args if not a.startswith("-")]


def _deny_opts(cmd, args, bad):
    for a in args:
        if a.startswith("--"):
            if a.split("=", 1)[0] in bad:
                raise Denied("%s 不允许使用 %s" % (cmd, a))
        elif a.startswith("-") and len(a) > 1:
            for ch in a[1:]:
                if "-" + ch in bad:
                    raise Denied("%s 不允许使用 -%s" % (cmd, ch))


def _sub(cmd, args, allowed, need=True):
    p = _pos(args)
    if not p:
        if need:
            raise Denied("%s 需要子命令，允许：%s" % (cmd, "、".join(sorted(allowed))))
        return ""
    if p[0] not in allowed:
        raise Denied("%s %s 不是只读子命令，允许：%s" % (cmd, p[0], "、".join(sorted(allowed))))
    return p[0]


def _files_reader(cmd, args, first_is_pattern=False, bad=()):
    _deny_opts(cmd, args, set(bad))
    pos = _pos(args)
    has_e = any(a == "-e" or a.startswith("--regexp") for a in args)
    if first_is_pattern and pos and not has_e:
        pos = pos[1:]
    for p in pos:
        _path_ok(p)


def _num_args_only(cmd, args, maxn=60):
    for a in _pos(args):
        if not a.isdigit() or int(a) > maxn:
            raise Denied("%s 只允许数字参数（间隔/次数不超过 %d）" % (cmd, maxn))


def _c_simple(*bad):
    def f(cmd, args):
        _deny_opts(cmd, args, set(bad))
    return f


def _c_none(cmd, args):
    if args:
        raise Denied("%s 在只读模式下不允许带参数" % cmd)


def _c_hostname(cmd, args):
    if _pos(args) or any(a not in ("-I", "-i", "-f", "-s", "-d", "--fqdn", "--all-ip-addresses") for a in args):
        raise Denied("hostname 只允许 -I/-i/-f/-s/-d（不能修改主机名）")


def _c_date(cmd, args):
    for a in args:
        if not (a.startswith("+") or a in ("-u", "-R", "--utc", "-I", "--iso-8601")):
            raise Denied("date 只允许显示格式参数（不能修改时间）")


def _c_top(cmd, args):
    if "-b" not in args:
        raise Denied("top 请用批处理模式，例如：top -b -n 1")
    _deny_opts(cmd, args, set())
    _num_args_only(cmd, args, 5)


def _c_ss(cmd, args):
    _deny_opts(cmd, args, {"-K", "--kill", "-D", "--diag", "-F", "--filter"})


def _c_ip(cmd, args):
    p = _pos(args)
    if not p or p[0] not in ("addr", "a", "address", "route", "r", "link", "l", "neigh", "n", "rule", "-s", "maddr"):
        raise Denied("ip 只允许 addr / route / link / neigh / rule 的查看")
    if len(p) > 1 and p[1] not in ("show", "list", "ls", "get", "s"):
        if not (p[0] in ("addr", "a", "address", "link", "l") and p[1] == "dev"):
            raise Denied("ip 只允许 show / list 查看，不能修改网络配置")


def _c_ping(cmd, args):
    c = None
    for i, a in enumerate(args):
        if a == "-c" and i + 1 < len(args):
            c = args[i + 1]
        elif a.startswith("-c") and len(a) > 2:
            c = a[2:]
    if not c or not c.isdigit() or not 1 <= int(c) <= 5:
        raise Denied("ping 须指定次数 -c 1~5，例如：ping -c 4 8.8.8.8")
    _deny_opts(cmd, args, {"-f", "-s", "-l", "-p"})


def _c_systemctl(cmd, args):
    _deny_opts(cmd, args, {"-H", "--host", "-M", "--machine", "--runtime", "--force", "-f", "--now", "--root"})
    _sub(cmd, args, {"status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "list-timers",
                     "list-sockets", "list-dependencies", "show", "--failed"}, need=False)


def _c_journalctl(cmd, args):
    for a in args:
        k = a.split("=", 1)[0]
        if k in ("-f", "--follow", "--rotate", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var",
                 "--setup-keys", "--update-catalog", "-D", "--directory", "--file", "-M", "--machine", "--root") \
                or k.startswith("--vacuum"):
            raise Denied("journalctl 不允许 %s（只读、不跟随）" % a)
        if a.startswith("-") and not a.startswith("--") and "f" in a[1:] and not a.startswith("-o"):
            raise Denied("journalctl 不允许 -f（跟随输出）")


def _c_docker(cmd, args):
    sub = _sub(cmd, args, {"ps", "stats", "images", "logs", "top", "version", "info", "port", "network", "volume",
                           "system", "container", "image"})
    rest = args[args.index(sub) + 1:]
    if sub == "stats" and "--no-stream" not in rest:
        raise Denied("docker stats 请加 --no-stream")
    if sub == "logs":
        _deny_opts(cmd, rest, {"-f", "--follow"})
    if sub in ("network", "volume", "image", "container", "system"):
        p = _pos(rest)
        if not p or p[0] not in ("ls", "list", "df"):
            raise Denied("docker %s 只允许 ls / df" % sub)


def _c_nginx(cmd, args):
    if not args or any(a not in ("-t", "-v", "-V", "-q") for a in args):
        raise Denied("nginx 只允许 -t（检查配置）、-v、-V")


def _c_passwd(cmd, args):
    """passwd -S / --status only reports account status; changing passwords stays denied."""
    if not args or args[0] not in ("-S", "--status") or len(args) > 2:
        raise Denied("只读模式只允许 passwd -S [用户]（只查看状态，不能修改密码）")
    if len(args) == 2 and not re.match(r"^[A-Za-z0-9_.-]+$", args[1]):
        raise Denied("用户名格式不正确")


def _c_dpkg(cmd, args):
    allowed = {"-l", "--list", "-s", "--status", "-L", "--listfiles", "-W", "--show"}
    for a in args:
        if a.startswith("-") and a not in allowed:
            raise Denied("%s 只读模式只允许 -l / -s / -L / -W" % cmd)


def _c_dpkg_query(cmd, args):
    allowed = {"-W", "--show", "-s", "--status", "-l", "--list", "-L", "--listfiles"}
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("-f", "--showformat"):
            skip = True
            continue
        if a.startswith("-") and a not in allowed and not a.startswith("--showformat="):
            raise Denied("dpkg-query 只读模式只允许 -W / -s / -l / -L")


def _c_apt_get(cmd, args):
    """Only simulation (-s / --simulate) is read-only: apt-get can otherwise install or remove packages."""
    sim = any(a in ("-s", "--simulate") or (a.startswith("-") and not a.startswith("--") and "s" in a[1:]) for a in args)
    if not sim:
        raise Denied("%s 只读模式只允许模拟（如 %s -s upgrade），不能实际安装或修改系统" % (cmd, cmd))
    _deny_opts(cmd, args, {"-o", "--option", "-c", "--config-file", "-y", "--yes", "--assume-yes"})
    p = _pos(args)
    if not p or p[0] not in ("install", "upgrade", "dist-upgrade", "full-upgrade", "update", "check",
                             "remove", "purge", "autoremove"):
        raise Denied("%s 模拟模式只允许 install / upgrade / update 等查询子命令" % cmd)


def _c_apt_cache(cmd, args):
    _deny_opts(cmd, args, {"-o", "--option", "-c", "--config-file"})
    p = _pos(args)
    if not p or p[0] not in ("policy", "show", "depends", "rdepends", "search", "pkgnames", "showsrc", "madison"):
        raise Denied("apt-cache 只允许 policy / show / depends / search")


def _c_apt(cmd, args):
    _deny_opts(cmd, args, {"-o", "--option", "-c", "--config-file"})
    p = _pos(args)
    if not p or p[0] not in ("list", "show", "policy", "search", "depends", "rdepends"):
        raise Denied("apt 只允许 list / show / policy / search 查询")


def _c_sshd(cmd, args):
    if any(a not in ("-T", "-t") for a in args):
        raise Denied("sshd 只允许 -T（显示生效配置）或 -t（测试配置）")


def _c_chronyc(cmd, args):
    opts = {"-n", "-v", "-4", "-6", "-a"}
    p = []
    for a in args:
        if a in opts:
            continue
        if a.startswith("-"):
            raise Denied("chronyc 不允许选项 %s" % a)
        p.append(a)
    if not p or p[0] not in ("tracking", "sources", "sourcestats", "activity", "ntpdata", "selectdata", "waitsync"):
        raise Denied("chronyc 只允许 tracking / sources / sourcestats / activity / ntpdata")


def _c_occtl(cmd, args):
    p = [a for a in args if a not in ("-j", "--json", "-n", "--no-pager")]
    if not p or p[0] != "show":
        raise Denied("occtl 只允许 show（如：occtl show status / occtl show users）")


def _c_fail2ban(cmd, args):
    if not args or args[0] not in ("status", "ping", "version", "banned"):
        raise Denied("fail2ban-client 只允许 status / banned / ping / version")


def _c_tailscale(cmd, args):
    if not args or args[0] not in ("status", "ip", "version", "netcheck", "ping"):
        raise Denied("tailscale 只允许 status / ip / version / netcheck / ping")


def _c_firewall(cmd, args):
    if not args or any(not (a == "--state" or a.startswith("--list-") or a.startswith("--get-") or
                            a.startswith("--query-") or a.startswith("--zone=") or a == "--permanent")
                       for a in args):
        raise Denied("firewall-cmd 只允许 --state / --list-* / --get-* / --query-*")


def _c_dmesg(cmd, args):
    _deny_opts(cmd, args, {"-c", "-C", "-D", "-E", "-n", "--clear", "--read-clear", "--console-off", "--console-on",
                           "--console-level", "-w", "--follow", "-W", "--follow-new"})


def _c_timectl(cmd, args):
    if args and _pos(args)[:1] not in ([], ["status"], ["show"], ["list-timezones"], ["timesync-status"]):
        raise Denied("%s 只允许 status / show" % cmd)


def _c_tail(cmd, args):
    for a in args:
        if a in ("-f", "-F", "--follow", "--retry") or (a.startswith("-") and not a.startswith("--") and
                                                          ("f" in a[1:] or "F" in a[1:])):
            raise Denied("tail 不允许 -f（跟随输出），可用 tail -n 100 文件")
    _files_reader(cmd, _strip_num_opts(args))


def _strip_num_opts(args):
    out, skip = [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a in ("-n", "-c", "--lines", "--bytes", "-m", "--max-count", "-A", "-B", "-C"):
            skip = True
            continue
        out.append(a)
    return out


def _c_reader(cmd, args):
    _files_reader(cmd, _strip_num_opts(args), bad=("--files0-from",))


def _c_grep(cmd, args):
    _files_reader(cmd, _strip_num_opts(args), first_is_pattern=True, bad=("-f", "--file", "-r", "-R", "--recursive",
                                                                           "--dereference-recursive"))


def _c_filter(*bad):
    def f(cmd, args):
        _deny_opts(cmd, args, set(bad))
        if _pos(_strip_num_opts(args)):
            raise Denied("%s 在只读模式下只能用于管道（不带文件名）" % cmd)
    return f


def _c_lsof(cmd, args):
    if any(a.startswith("+r") or a.startswith("-r") or a.startswith("+D") for a in args):
        raise Denied("lsof 不允许重复模式 / 递归目录扫描")


def _c_sort(cmd, args):
    _deny_opts(cmd, args, {"-o", "--output", "-T", "--temporary-directory", "--compress-program", "--files0-from"})
    for p in [a for a in args if not a.startswith("-")]:
        if not re.match(r"^\d+(,\d+)?[a-zA-Z]*$", p) and not re.match(r"^.$", p):
            _path_ok(p)


def _c_fuser(cmd, args):
    _deny_opts(cmd, args, {"-k", "--kill", "-i", "--interactive", "-K", "--send-signal", "-S", "--signal"})
    if not _pos(args):
        raise Denied("fuser 需要指定文件或端口，例如：fuser -v /var/lib/dpkg/lock-frontend")


def _c_apt_mark(cmd, args):
    p = _pos(args)
    if not p or p[0] not in ("showhold", "showauto", "showmanual"):
        raise Denied("apt-mark 只允许 showhold / showauto / showmanual")


def _c_needrestart(cmd, args):
    if any(a not in ("-b", "--batch", "-l", "--list", "-r", "l") for a in args):
        raise Denied("needrestart 只允许 -b（批量只读报告）")


RO_COMMANDS = {
    "uptime": _c_simple(), "uname": _c_simple(), "whoami": _c_none, "id": _c_simple(), "w": _c_simple(),
    "who": _c_simple(), "last": _c_simple("-f"), "lastlog": _c_simple("-C", "--clear", "-S", "--set"),
    "hostname": _c_hostname, "date": _c_date, "df": _c_simple(), "free": _c_simple("-s", "--seconds"),
    "lsblk": _c_simple(), "lscpu": _c_simple(), "nproc": _c_simple(), "arch": _c_none, "findmnt": _c_simple(),
    "lsmod": _c_simple(), "lslocks": _c_simple(), "lsns": _c_simple(), "sestatus": _c_simple(),
    "getenforce": _c_none,
    "ps": _c_simple(), "pstree": _c_simple(), "top": _c_top, "pgrep": _c_simple(), "fuser": _c_fuser,
    "vmstat": lambda c, a: _num_args_only(c, a, 10), "iostat": lambda c, a: _num_args_only(c, a, 10),
    "mpstat": lambda c, a: _num_args_only(c, a, 10), "sar": lambda c, a: _num_args_only(c, a, 10),
    "ss": _c_ss, "netstat": _c_simple(), "ip": _c_ip, "ping": _c_ping, "lsof": _c_lsof,
    "systemctl": _c_systemctl, "journalctl": _c_journalctl, "docker": _c_docker, "nginx": _c_nginx,
    "occtl": _c_occtl, "fail2ban-client": _c_fail2ban, "tailscale": _c_tailscale, "firewall-cmd": _c_firewall,
    "passwd": _c_passwd, "dpkg": _c_dpkg, "dpkg-query": _c_dpkg_query, "needrestart": _c_needrestart,
    "apt-get": _c_apt_get, "apt-cache": _c_apt_cache, "apt": _c_apt, "apt-mark": _c_apt_mark,
    "sshd": _c_sshd, "chronyc": _c_chronyc,
    "dmesg": _c_dmesg, "timedatectl": _c_timectl, "hostnamectl": _c_timectl,
    "ls": _c_simple(), "du": _c_simple("--files0-from"), "stat": _c_simple(),
    "cat": _c_reader, "head": _c_reader, "tail": _c_tail, "wc": _c_reader, "grep": _c_grep, "egrep": _c_grep,
    "zcat": _c_reader, "zgrep": _c_grep,
    "sort": _c_sort, "uniq": _c_filter(), "cut": _c_filter(), "tr": _c_filter(),
    "which": _c_simple(), "echo": _c_simple(),
}
RO_HELP = ("只读模式可用命令：" + " ".join(sorted(RO_COMMANDS)) +
           "\r\n支持用 | 连接多个命令，也可用 ; 或 && 分多条只读命令、可丢弃输出（2>/dev/null）；"
           "不支持 $()、重定向到文件等写法；读取文件仅限 /var/log、/proc、/var/run 等。")


def _strip_fd(buf):
    """Trailing file descriptor number of a redirect (e.g. the '2' in '2>/dev/null'); default stdout."""
    m = re.search(r"(?:^|\s)([12])$", buf)
    if m:
        return buf[:m.start(1)], m.group(1)
    return buf, "1"


def _safe_redirect(line, i, buf):
    """Consume a harmless redirect at line[i] ('>') such as 2>/dev/null, >/dev/null, 2>&1.
    Returns (new_index, new_buf) or None when it would write to a file."""
    if line[i] != ">":
        return None
    buf2, fd = _strip_fd(buf)
    op = ">>" if line.startswith(">>", i) else ">"
    j = i + len(op)
    while j < len(line) and line[j] in " \t":
        j += 1
    if j >= len(line):
        return None
    if line.startswith("&1", j) or line.startswith("&2", j):
        if op != ">" or fd not in ("1", "2"):
            return None
        return j + 2, buf2.rstrip()
    if line.startswith("/dev/null", j):
        end = j + len("/dev/null")
        if end < len(line) and line[end] not in " \t;|&":
            return None
        if fd not in ("1", "2"):
            return None
        return end, buf2.rstrip()
    return None


def _parse_readonly(line):
    """Split a read-only command line into [(separator, [argv, ...]), ...], honouring quotes.
    Quoted text may contain | ; ( ) etc. without being treated as shell syntax."""
    cmds, pipe, buf, quote, sep = [], [], [], "", ";"
    i, n = 0, len(line)

    def flush_seg(required=False):
        seg = "".join(buf).strip()
        buf[:] = []
        if not seg:
            if required:
                raise Denied("管道两侧不能为空")
            return
        try:
            argv = shlex.split(seg)
        except ValueError:
            raise Denied("引号不匹配")
        if not argv:
            if required:
                raise Denied("空命令")
            return
        pipe.append(argv)

    def flush_cmd(new_sep, has_more=False):
        nonlocal sep
        if not pipe and not "".join(buf).strip():
            if has_more:
                raise Denied("命令格式不正确（多余的分隔符）")
            return
        flush_seg()
        if pipe:
            cmds.append([sep, list(pipe)])
            del pipe[:]
        sep = new_sep

    while i < n:
        ch = line[i]
        if quote:
            if ch in "\n\r":
                raise Denied("命令不能包含换行")
            buf.append(ch)
            if ch == quote:
                quote = ""
            elif quote == '"' and ch in "$`":
                raise Denied("只读模式不支持变量或命令替换（$、`）")
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in " \t":
            buf.append(ch)
            i += 1
            continue
        if ch in "\n\r":
            raise Denied("命令不能包含换行")
        if ch == "\\":
            raise Denied("只读模式不支持反斜杠转义")
        if ch in "$`(){}!":
            raise Denied("只读模式不支持 $ ` ( ) { } ! 等 shell 符号")
        if ch == ">":
            got = _safe_redirect(line, i, "".join(buf))
            if not got:
                raise Denied("只读模式不支持重定向到文件（只允许 2>/dev/null、>/dev/null 或 2>&1）")
            end, nb = got
            buf[:] = list(nb)
            i = end
            continue
        if ch == "<":
            raise Denied("只读模式不支持输入重定向")
        if ch == "|":
            if line.startswith("||", i):
                flush_cmd("||", True)
                i += 2
            else:
                flush_seg(required=True)
                i += 1
            continue
        if ch == ";":
            flush_cmd(";", True)
            i += 1
            continue
        if ch == "&":
            if line.startswith("&&", i):
                flush_cmd("&&", True)
                i += 2
            else:
                raise Denied("只读模式不支持后台执行 &")
            continue
        buf.append(ch)
        i += 1
    if quote:
        raise Denied("引号不匹配")
    flush_cmd(";")
    if not cmds:
        raise Denied("空命令")
    if sum(len(p) for _, p in cmds) > 6:
        raise Denied("命令太多（最多 6 段）")
    return cmds


def _validate_argv(argv):
    cmd, args = argv[0], argv[1:]
    if "/" in cmd:
        raise Denied("请直接写命令名（不带路径）：%s" % cmd)
    check = RO_COMMANDS.get(cmd)
    if not check:
        raise Denied("只读账号不能执行 %s。输入 help 查看可用命令" % cmd)
    for a in args:
        if not SAFE_ARG.match(a):
            raise Denied("参数含不允许的字符：%s" % a[:40])
    check(cmd, args)
    return " ".join(shlex.quote(a) for a in argv)


def check_readonly(line):
    """Validate a read-only command line. Returns the shell string to run (every argument quoted) or raises Denied."""
    line = (line or "").strip()
    if not line:
        raise Denied("空命令")
    if len(line) > 1000:
        raise Denied("命令过长")
    parsed = _parse_readonly(line)
    parts = []
    for k, (sep, pipe) in enumerate(parsed):
        rendered = " | ".join("timeout %d %s" % (RO_TIMEOUT, _validate_argv(argv)) for argv in pipe)
        if k:
            parts.append(" %s " % sep)
        parts.append(rendered)
    # each segment gets the timeout wrapper; LC_ALL keeps output parseable but UTF-8 safe
    return "".join(parts)


def run_readonly(server, shell_line):
    remote = "export LANG=en_US.UTF-8 TERM=dumb COLUMNS=160; " + shell_line
    if server["conn_type"] == "local":
        argv = ["/bin/bash", "-c", remote]
    else:
        argv = mdb.ssh_cmd(server, remote)
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    out, deadline, truncated = b"", time.time() + RO_TIMEOUT + 10, False
    try:
        while True:
            left = deadline - time.time()
            if left <= 0:
                break
            r, _, _ = select.select([p.stdout], [], [], min(left, 1))
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    break
                if len(out) < RO_MAX_OUT:
                    out += chunk
                else:
                    truncated = True
    finally:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
        p.wait()
    return p.returncode, out[:RO_MAX_OUT], truncated


# ------------------------------------------------------------------ interactive PTY (admin)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>78DEHMc]")


class PtySession(object):
    def __init__(self, server, cols, rows):
        self.master, slave = pty.openpty()
        self.resize(cols, rows)
        env = {"TERM": "xterm-256color", "LANG": os.environ.get("LANG", "en_US.UTF-8"),
               "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "HOME": os.environ.get("HOME", "/root")}
        if server.get("external"):
            argv = ext_argv(server)
        elif server["conn_type"] == "local":
            argv = ["/bin/bash", "-l"]
        else:
            argv = mdb.ssh_cmd(server, "")
            argv = argv[:-1]                                      # no remote command → login shell
            argv.insert(1, "-tt")

        def ctty():
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                                     start_new_session=True, preexec_fn=ctty, close_fds=True)
        os.close(slave)

    def resize(self, cols, rows):
        cols = max(20, min(int(cols or 80), 400))
        rows = max(5, min(int(rows or 24), 200))
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def write(self, data):
        while data:
            n = os.write(self.master, data)
            data = data[n:]

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGHUP)
        except OSError:
            pass
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass
            self.proc.wait()
        try:
            os.close(self.master)
        except OSError:
            pass


class LineTracker(object):
    """Approximate the command line being typed (for audit and high-risk confirmation).
    Exact when the user types or pastes; after history/arrow/tab editing the browser's screen line is used.
    A line whose first characters were never echoed back (password prompts) is not written to the audit log;
    the high-risk check still applies to it."""

    def __init__(self):
        self.buf, self.dirty, self.alt = "", False, False
        self.total, self.off, self.mark = "", 0, 0      # rolling output (escapes stripped) and its absolute offset
        self._dec = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def output(self, data):
        if re.search(rb"\x1b\[\?(1049|1047|47)h", data):
            self.alt = True
        if re.search(rb"\x1b\[\?(1049|1047|47)l", data):
            self.alt = False
        t = self._dec.decode(ANSI.sub(b"", data))
        self.off += len(t)
        self.total = (self.total + t)[-8000:]

    def seen_since(self, mark, needle):
        start = mark - (self.off - len(self.total))
        return bool(needle) and needle in self.total[max(0, start):]

    def reset(self):
        self.buf, self.dirty = "", False

    def feed(self, text):
        """Feed typed input; yields the index of every Enter. Caller reads .buf/.dirty/.mark, then the line resets."""
        i, n = 0, len(text)
        while i < n:
            ch = text[i]
            if ch in "\r\n":
                yield i
                self.reset()
            elif ch in ("\x7f", "\x08"):
                self.buf = self.buf[:-1]
            elif ch in ("\x03", "\x15"):
                self.reset()
            elif ch == "\x1b":
                self.dirty = True
                j = i + 1
                if j < n and text[j] in "[O":
                    j += 1
                    while j < n and not ("@" <= text[j] <= "~"):
                        j += 1
                i = j
            elif ch == "\t" or ord(ch) < 32:
                self.dirty = True
            else:
                if not self.buf:
                    self.mark = self.off
                self.buf += ch
            i += 1


HIDDEN = "[未回显的输入（如密码），内容不记录]"
ECHO_WAIT = 0.6


def bridge_admin(ws, server, user, idle_seconds, audit):
    """Run a full interactive session until either side closes."""
    log = SessionLog(server["id"], user["username"])
    sess = None
    try:
        first = _wait_hello(ws)
        sess = PtySession(server, first.get("c"), first.get("r"))
    except Exception as e:
        ws.ctl(t="err", msg="无法启动终端：%s" % type(e).__name__)
        log.close()
        return "start-failed"
    ws.ctl(t="ready", mode="full", log=log.name)
    tracker = LineTracker()
    state = {"last": time.time(), "reason": "", "pending": None}
    stop = threading.Event()

    def pump():
        try:
            while not stop.is_set():
                r, _, _ = select.select([sess.master], [], [], 1)
                if not r:
                    if sess.proc.poll() is not None:
                        break
                    continue
                try:
                    data = os.read(sess.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                tracker.output(data)
                log.write(data)
                ws.send(data, 0x2)
        except WsClosed:
            pass
        finally:
            if not state["reason"]:
                state["reason"] = "shell-exit"
            stop.set()
            try:
                ws.ctl(t="exit", msg="远程会话已结束")
            except WsClosed:
                pass
            ws.close()

    def log_line(line, mark):
        """Audit after a short delay, once the remote echo (if any) has arrived."""
        def done():
            visible = tracker.seen_since(mark, line.strip()[:3])
            audit("term_cmd", line[:500] if visible else HIDDEN)
        threading.Timer(ECHO_WAIT, done).start()

    def handle(text, screen):
        """Forward keystrokes; log each submitted command line; hold a high-risk line until confirmed."""
        sent = 0
        for pos in tracker.feed(text):
            if tracker.alt:
                continue                                   # inside vim/top/less: Enter is not a command
            if tracker.dirty:                              # history / completion used: take the line from the screen
                line, mark = _strip_prompt(screen), None
            else:
                line, mark = tracker.buf, tracker.mark
            if not line.strip():
                continue
            why = risk_of(line)
            if why:
                sess.write(text[sent:pos].encode("utf-8"))
                shown = line
                if mark is not None:
                    time.sleep(0.3)                        # let the echo arrive before deciding what to display
                    if not tracker.seen_since(mark, line.strip()[:3]):
                        shown = "（输入未回显，内容不显示）"
                state["pending"] = {"line": shown, "why": why, "rest": text[pos:]}
                ws.ctl(t="confirm", why=why, line=shown[:500])
                return
            if mark is None:
                audit("term_cmd", line[:500])
            else:
                log_line(line, mark)
        sess.write(text[sent:].encode("utf-8"))

    th = threading.Thread(target=pump, daemon=True)
    th.start()
    started = time.time()
    try:
        while not stop.is_set():
            try:
                op, payload = ws.recv(timeout=30)
            except socket.timeout:
                now = time.time()
                if now - state["last"] > idle_seconds:
                    state["reason"] = "idle"
                    ws.ctl(t="exit", msg="空闲超过 %d 分钟，已自动断开" % (idle_seconds // 60))
                    break
                if now - started > MAX_SESSION:
                    state["reason"] = "max-duration"
                    ws.ctl(t="exit", msg="会话已达最长 %d 小时，已自动断开" % (MAX_SESSION // 3600))
                    break
                ws.send(b"", 0x9)
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except ValueError:
                continue
            t = msg.get("t")
            if t == "r":
                try:
                    sess.resize(msg.get("c"), msg.get("r"))
                except (TypeError, ValueError, OSError):
                    pass
                continue
            if t == "ping":
                continue
            state["last"] = time.time()
            if t == "confirm":
                p = state["pending"]
                state["pending"] = None
                tracker.reset()
                if not p:
                    continue
                if msg.get("ok"):
                    audit("term_confirm", "%s：%s" % (p["why"], p["line"][:300]))
                    audit("term_cmd", p["line"][:500] if p["line"] != "（输入未回显，内容不显示）" else HIDDEN)
                    sess.write(p["rest"][:1].encode("utf-8"))
                    handle(p["rest"][1:], "")
                else:
                    audit("term_cancel", "%s：%s" % (p["why"], p["line"][:300]))
                    sess.write(b"\x03")
                continue
            if t != "i":
                continue
            if state["pending"]:
                continue                                   # waiting for confirmation; ignore keystrokes
            handle(str(msg.get("d", ""))[:65536], str(msg.get("line", ""))[:1000])
    except WsClosed:
        if not state["reason"]:
            state["reason"] = "client-closed"
    finally:
        stop.set()
        if sess:
            sess.kill()
        th.join(timeout=3)
        log.close()
        ws.close()
    return state["reason"] or "closed"


def _strip_prompt(s):
    s = (s or "").rstrip()
    m = re.search(r"[#$>]\s(.*)$", s)
    return (m.group(1) if m else s).strip()


def _wait_hello(ws):
    op, payload = ws.recv(timeout=15)
    msg = json.loads(payload.decode("utf-8"))
    if msg.get("t") != "hello":
        raise ValueError("expected hello")
    return msg


def bridge_readonly(ws, server, user, idle_seconds, audit):
    try:
        _wait_hello(ws)
    except Exception:
        return "start-failed"
    ws.ctl(t="ready", mode="readonly", help=RO_HELP)
    last, started, reason = time.time(), time.time(), ""
    try:
        while True:
            try:
                op, payload = ws.recv(timeout=30)
            except socket.timeout:
                if time.time() - last > idle_seconds:
                    ws.ctl(t="exit", msg="空闲超过 %d 分钟，已自动断开" % (idle_seconds // 60))
                    return "idle"
                if time.time() - started > MAX_SESSION:
                    ws.ctl(t="exit", msg="会话已达最长时长，已自动断开")
                    return "max-duration"
                ws.send(b"", 0x9)
                continue
            try:
                msg = json.loads(payload.decode("utf-8"))
            except ValueError:
                continue
            if msg.get("t") != "cmd":
                continue
            last = time.time()
            line = str(msg.get("d", ""))[:1000].strip()
            if not line:
                ws.ctl(t="done", rc=0)
                continue
            if line in ("help", "?"):
                ws.send((RO_HELP + "\r\n").encode("utf-8"))
                ws.ctl(t="done", rc=0)
                continue
            try:
                shell = check_readonly(line)
            except Denied as e:
                audit("term_denied", "%s ← %s" % (line[:300], e))
                ws.send(("\x1b[31m已拒绝：%s\x1b[0m\r\n" % e).encode("utf-8"))
                ws.ctl(t="done", rc=126)
                continue
            audit("term_cmd", line[:500])
            ws.ctl(t="busy")
            rc, out, trunc = run_readonly(server, shell)
            text = out.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            for i in range(0, len(text), 32768):
                ws.send(text[i:i + 32768])
            if trunc:
                ws.send("\r\n\x1b[33m[输出过长，仅显示前 %d KB]\x1b[0m\r\n".encode("utf-8") % (RO_MAX_OUT // 1024))
            if rc == 124 or rc == -9:
                ws.send("\x1b[33m[命令超过 %d 秒，已停止]\x1b[0m\r\n".encode("utf-8") % RO_TIMEOUT)
            ws.ctl(t="done", rc=rc)
    except WsClosed:
        reason = "client-closed"
    finally:
        ws.close()
    return reason or "closed"
