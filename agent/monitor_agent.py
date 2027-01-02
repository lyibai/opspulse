#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务器监控 Agent（被监控服务器上运行的采集程序）。

特点
  * 只依赖 Python 3.6+ 标准库，Linux / macOS / Windows / FreeBSD / OpenBSD / NetBSD / Solaris / illumos 通用；
    AIX 已适配，未实机验证。
  * 默认主动推送：把采集结果用 HTTPS POST 给监控平台；失败时本地暂存，网络恢复后补发。
  * 也可以“平台拉取”：本程序在 9100 端口提供一个只读接口（Bearer 密钥），平台每 5 分钟来取一次，
    适合服务器不能主动外连的网络。配置 tls_cert / tls_key 后该接口走 HTTPS。
  * 采集操作系统、CPU、内存、Swap、负载、磁盘与磁盘 IO、网络、进程、服务、端口、容器、Web 服务、
    应用与数据库；不需要平台登录，也不需要管理员或只读账号。
  * 数据库发现：按进程、监听端口和协议探测（MySQL 握手 / Redis INFO / Memcached stats / MongoDB /
    PostgreSQL / ClickHouse / Elasticsearch）。能免密读到内部指标就读（root 本机、debian.cnf、
    ~/.my.cnf、未设密码的 Redis），读不到只报告“需要认证”，不会尝试口令。
  * SQLite 发现：SQLite 是文件数据库，没有进程和端口，按配置目录（默认 /opt、/srv、/data、/var/lib、
    /var/www、/www、/home）查找 .db / .sqlite / .sqlite3，校验文件头后只读打开统计表数量，
    不上报文件内容，也不会修改数据库。
  * 只用固定的命令白名单，不经过 shell；不记录任何口令。

用法
  monitor_agent.py enroll --server https://monitor.example.com --token agt_xxx [--mode pull]
  monitor_agent.py run                      # 常驻，按周期采集上报
  monitor_agent.py once [--push]            # 采一次，打印 JSON 或立即上报
  monitor_agent.py discover                 # 只看发现了哪些应用和数据库
  monitor_agent.py status
  monitor_agent.py install-service | uninstall-service
  monitor_agent.py version
"""
import argparse
import calendar
import ctypes
import gzip
import hashlib
import hmac
import http.server
import io
import json
import os
import platform
import re
import socket
import socketserver
try:
    import sqlite3
except ImportError:                 # 极简系统可能裁掉了 sqlite3 模块，此时只上报文件不打开
    sqlite3 = None
import ssl
import struct
import subprocess
import sys
import time
from urllib import error as urlerror
from urllib import request as urlrequest

VERSION = "2.52.8"
IS_WIN = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"
IS_BSD = "bsd" in sys.platform or IS_MAC
IS_FREEBSD = sys.platform.startswith("freebsd")
IS_OPENBSD = sys.platform.startswith("openbsd")
IS_NETBSD = sys.platform.startswith("netbsd")
IS_SUN = sys.platform.startswith("sunos")          # 2.52.7: Solaris / illumos（OmniOS、OpenIndiana、SmartOS）
IS_AIX = sys.platform.startswith("aix")            # 2.52.7: AIX（未实机验证）
PS_ALL = "-e" if (IS_SUN or IS_AIX) else "-ax"     # 列出全部进程：Solaris / AIX 用 -e，macOS / BSD 用 -ax
MAX_REPORT = 8 * 1024 * 1024
MIN_INTERVAL, MAX_INTERVAL = 60, 3600
LOG_MAX_LINES = 1000
LOG_MAX_BYTES = 512 * 1024
LOG_FILE_MAX_BYTES = 256 * 1024
LOG_DOCKER_SEEN = 1000
SERVICE_NAME = "monitor-agent"

PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
             "/opt/homebrew/bin", "/usr/local/etc/rc.d")
_BIN = {}
_PROBE_CACHE = {}


# ------------------------------------------------------------------ 基础工具
def now():
    return int(time.time())


def run(argv, timeout=8, env=None, text=True):
    """执行一个固定命令（argv 列表，不经过 shell），返回 (返回码, 标准输出, 标准错误)。"""
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env,
                             start_new_session=(os.name != "nt"))
    except (OSError, ValueError) as e:
        return 127, "", str(e)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:                                   # 2.52.0：结束整个进程组并回收，不留僵尸进程和管道
            if os.name != "nt":
                os.killpg(p.pid, 9)
            else:
                p.kill()
        except OSError:
            pass
        try:
            p.communicate(timeout=5)
        except Exception:                      # noqa: BLE001
            pass
        return 124, "", "timeout"
    if text:
        return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    return p.returncode, out, err


def which(name):
    if name in _BIN:
        return _BIN[name]
    found = ""
    if os.path.isabs(name) and os.path.isfile(name):
        found = name
    elif IS_WIN:
        for ext in (".exe", ".bat", ".cmd", ""):
            p = _which_path(name + ext)
            if p:
                found = p
                break
    else:
        found = _which_path(name)
    _BIN[name] = found
    return found


def _which_path(name):
    for d in PATH_DIRS + tuple(os.environ.get("PATH", "").split(os.pathsep)):
        if not d:
            continue
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return ""


def read_file(path, limit=65536):
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except (IOError, OSError):
        return ""


def read_bytes(path, limit=65536):
    try:
        with io.open(path, "rb") as f:
            return f.read(limit)
    except (IOError, OSError):
        return b""


def num(v, default=0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def human_kb(kb):
    kb = float(kb or 0)
    for unit in ("K", "M", "G", "T"):
        if kb < 1024 or unit == "T":
            return ("%.0f%s" % (kb, unit)) if kb >= 10 or unit == "K" else ("%.1f%s" % (kb, unit))
        kb /= 1024.0
    return "%.0fT" % kb


def human_bytes(n):
    n = float(n or 0)
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return "%.0f%s" % (n, unit)
        n /= 1024.0
    return "%.0fT" % n


def pct(part, total):
    return round(part * 100.0 / total, 1) if total else 0.0


def clip(v, lo, hi):
    return max(lo, min(hi, v))


# ------------------------------------------------------------------ 配置
def default_config_path():
    env = os.environ.get("MONITOR_AGENT_CONFIG")
    if env:
        return env
    if IS_WIN:
        base = os.environ.get("ProgramData") or "C:\\ProgramData"
        return os.path.join(base, "MonitorAgent", "agent.json")
    return "/etc/monitor-agent/agent.json"


def default_state_dir():
    if IS_WIN:
        base = os.environ.get("ProgramData") or "C:\\ProgramData"
        return os.path.join(base, "MonitorAgent", "state")
    return "/var/lib/monitor-agent"


def load_config(path=None):
    path = path or default_config_path()
    try:
        with io.open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (IOError, OSError):
        raise SystemExit("找不到配置文件 %s，请先执行 enroll" % path)
    except ValueError as e:
        raise SystemExit("配置文件格式错误：%s" % e)
    if not isinstance(cfg, dict) or not cfg.get("agent_id") or not cfg.get("secret"):
        raise SystemExit("配置文件缺少 agent_id / secret，请重新 enroll")
    cfg.setdefault("interval", 300)
    cfg.setdefault("mode", "push")
    cfg.setdefault("state_dir", default_state_dir())
    return cfg


def save_config(path, cfg):
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        os.makedirs(d)
    tmp = path + ".tmp"
    out = dict((k, v) for k, v in cfg.items() if k not in ("_path", "_no_bg"))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    if os.path.exists(path):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    os.replace(tmp, path) if sys.version_info >= (3, 3) else os.rename(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def state_dir(cfg):
    d = cfg.get("state_dir") or default_state_dir()
    if not os.path.isdir(d):
        try:
            os.makedirs(d)
        except OSError:
            pass
    return d


# ------------------------------------------------------------------ 身份信息
def os_name():
    if IS_WIN:
        try:
            return platform.platform().replace("Windows-", "Windows ").replace("-", " ")[:80]
        except Exception:
            return "Windows"
    if IS_LINUX:
        txt = read_file("/etc/os-release")
        m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', txt or "", re.M)
        if m:
            return m.group(1)[:80]
        txt = read_file("/etc/issue")
        return txt.strip().splitlines()[0][:80] if txt.strip() else "Linux"
    if IS_MAC:
        rc, out, _ = run(["/usr/bin/sw_vers", "-productVersion"])
        return ("macOS " + out.strip()) if rc == 0 else "macOS"
    if IS_SUN:                                     # “Oracle Solaris 11.4 X86” / “OmniOS v11 r151060”
        first = (read_file("/etc/release") or "").strip().splitlines()
        if first and first[0].strip():
            return re.sub(r"\s+", " ", first[0].strip())[:80]
    if IS_AIX:
        rc, out, _ = run(["/usr/bin/oslevel", "-s"], timeout=10)
        if rc == 0 and out.strip():
            return ("AIX " + out.strip())[:80]
    rc, out, _ = run(["/usr/bin/uname", "-sr"])
    if rc != 0:
        rc, out, _ = run(["/bin/uname", "-sr"])
    return out.strip()[:80] or platform.system()


def kernel():
    try:
        return platform.release()[:80]
    except Exception:
        return ""


def arch():
    try:
        return platform.machine()[:20]
    except Exception:
        return ""


def hostname():
    try:
        return socket.gethostname()[:64]
    except Exception:
        return ""


def primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return ""


def identity():
    return {"hostname": hostname(), "os": os_name(), "arch": arch(), "kernel": kernel(), "version": VERSION}


# ------------------------------------------------------------------ 操作系统指标
def _linux_cpu_times():
    parts = read_file("/proc/stat").splitlines()[0].split()
    vals = [int(x) for x in parts[1:9]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return sum(vals), idle


_MAC_HOST = []


def _mac_cpu_times():
    """2.52.7: macOS 累计 CPU 节拍（user, system, idle, nice），取自 host_statistics(HOST_CPU_LOAD_INFO)。"""
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    if not _MAC_HOST:
        lib.mach_host_self.restype = ctypes.c_uint
        _MAC_HOST.append(lib.mach_host_self())         # 只取一次，避免每次采集泄漏一个端口
    arr = (ctypes.c_uint * 4)()
    cnt = ctypes.c_uint(4)
    if lib.host_statistics(ctypes.c_uint(_MAC_HOST[0]), 3, ctypes.byref(arr), ctypes.byref(cnt)) != 0:
        raise OSError("host_statistics")
    return sum(arr), arr[2]


def parse_cp_time(text):
    """FreeBSD / OpenBSD / NetBSD 的 kern.cp_time：各状态累计节拍，最后一项是 idle。"""
    vals = [int(x) for x in re.findall(r"\d+", text or "")]
    if len(vals) < 4:
        raise ValueError("cp_time")
    return sum(vals), vals[-1]


def parse_kstat_cpu(text):
    """Solaris / illumos：kstat -p cpu_stat:::idle 等 → (总节拍, 空闲节拍)，所有 CPU 求和；iowait 按空闲算（与 Linux 一致）。"""
    tot = {"idle": 0, "user": 0, "kernel": 0, "wait": 0}
    seen = False
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) == 2 and p[1].isdigit():
            k = p[0].rsplit(":", 1)[-1]
            if k in tot:
                tot[k] += int(p[1])
                seen = True
    if not seen:
        raise ValueError("kstat cpu")
    return sum(tot.values()), tot["idle"] + tot["wait"]


def parse_vmstat_idle(text):
    """vmstat 1 2 的最后一行 → CPU 使用率（100 - id）；按表头找 id 列（Solaris、AIX 都适用）。"""
    head, last = None, None
    for line in (text or "").splitlines():
        p = line.split()
        if "id" in p and ("us" in p or "sy" in p):
            head = p
        elif head and p and all(re.match(r"^-?[\d.]+$", x) for x in p):
            last = p
    if not head or not last:
        raise ValueError("vmstat")
    off = len(last) - len(head)                    # 两行列数可能不同时从右对齐
    return round(max(0.0, min(100.0, 100.0 - float(last[head.index("id") + off]))), 1)


def _win_cpu_times():
    class FT(ctypes.Structure):
        _fields_ = [("low", ctypes.c_ulong), ("high", ctypes.c_ulong)]
    idle, kern, user = FT(), FT(), FT()
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user)):
        raise OSError("GetSystemTimes failed")
    i = (idle.high << 32) | idle.low
    k = (kern.high << 32) | kern.low
    u = (user.high << 32) | user.low
    return k + u, i


def cpu_times():
    """累计 CPU 节拍 (总数, 空闲)；平台据此计算两次上报之间的平均使用率。不支持的系统抛异常。"""
    if IS_LINUX:
        return _linux_cpu_times()
    if IS_MAC:
        return _mac_cpu_times()
    if IS_WIN:
        return _win_cpu_times()
    if IS_BSD:
        rc, out, _ = run([which("sysctl") or "/sbin/sysctl", "-n", "kern.cp_time"], timeout=6)
        return parse_cp_time(out if rc == 0 else "")
    if IS_SUN:
        rc, out, _ = run(["kstat", "-p", "cpu_stat:::idle", "cpu_stat:::user", "cpu_stat:::kernel",
                          "cpu_stat:::wait"], timeout=8)
        return parse_kstat_cpu(out if rc == 0 else "")
    raise OSError("unsupported")


def cpu_pct():
    if IS_LINUX or IS_BSD or IS_SUN:
        try:
            t1, i1 = cpu_times()
            time.sleep(0.4)
            t2, i2 = cpu_times()
            dt = t2 - t1
            if dt > 0:
                return round(max(0.0, min(100.0, (dt - (i2 - i1)) * 100.0 / dt)), 1)
        except Exception:
            if IS_LINUX:
                return 0.0
    if IS_WIN:
        try:
            class FT(ctypes.Structure):
                _fields_ = [("low", ctypes.c_ulong), ("high", ctypes.c_ulong)]

            def ft(v):
                return (v.high << 32) | v.low
            idle, kern, user = FT(), FT(), FT()
            k32 = ctypes.windll.kernel32
            if not k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user)):
                return 0.0
            i1, k1, u1 = ft(idle), ft(kern), ft(user)
            time.sleep(0.4)
            k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user))
            di, dk, du = ft(idle) - i1, ft(kern) - k1, ft(user) - u1
            total = dk + du
            return round((total - di) * 100.0 / total, 1) if total > 0 else 0.0
        except Exception:
            return 0.0
    if IS_AIX or IS_SUN:
        try:
            rc, out, _ = run(["vmstat", "1", "2"], timeout=8)
            return parse_vmstat_idle(out)
        except Exception:
            pass
    rc, out, _ = run(["ps", "-A", "-o", "pcpu="], timeout=6)      # 拿不到累计节拍时的兜底：进程占比之和 / 核数
    total = sum(num(x) for x in (out or "").split())
    return round(min(100.0, total / max(1, os.cpu_count() or 1)), 1)


def cpus():
    try:
        return int(os.cpu_count() or os.environ.get("NUMBER_OF_PROCESSORS") or 1)
    except Exception:
        return 1


def load_avg():
    try:
        l1, l5, l15 = os.getloadavg()
        return round(l1, 2), round(l5, 2), round(l15, 2)
    except (OSError, AttributeError):
        return 0.0, 0.0, 0.0


def uptime_seconds():
    if IS_LINUX:
        try:
            return int(float(read_file("/proc/uptime").split()[0]))
        except Exception:
            return 0
    if IS_WIN:
        try:
            return int(ctypes.windll.kernel32.GetTickCount64() / 1000)
        except Exception:
            return 0
    if IS_SUN:
        rc, out, _ = run(["kstat", "-p", "unix:0:system_misc:boot_time"], timeout=6)
        m = re.search(r"\s(\d{9,})\s*$", out or "")
        if m:
            return max(0, now() - int(m.group(1)))
    if IS_BSD:
        rc, out, _ = run(["/usr/sbin/sysctl", "-n", "kern.boottime"])
        if rc != 0:
            rc, out, _ = run(["/sbin/sysctl", "-n", "kern.boottime"])
        m = re.search(r"sec\s*=\s*(\d+)", out or "") or re.match(r"^\s*(\d{9,})\s*$", out or "")   # OpenBSD 直接给秒数
        if m:
            return max(0, now() - int(m.group(1)))
    rc, out, _ = run(["ps", "-o", "etime=", "-p", "1"], timeout=6)        # 通用兜底：1 号进程的运行时长
    return parse_etime(out)


def parse_etime(text):
    """ps -o etime 格式 [[dd-]hh:]mm:ss → 秒。"""
    m = re.match(r"^\s*(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)\s*$", text or "")
    if not m:
        return 0
    d, h, mi, se = (int(x or 0) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


def pretty_uptime(sec):
    if not sec:
        return ""
    d, rem = divmod(int(sec), 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return "%d 天 %d 小时" % (d, h)
    if h:
        return "%d 小时 %d 分钟" % (h, m)
    return "%d 分钟" % max(1, m)


def parse_vm_stat(text):
    """vm_stat 输出 → {键: 页数}，并带 page_size。"""
    out = {"page_size": 4096}
    m = re.search(r"page size of (\d+) bytes", text or "")
    if m:
        out["page_size"] = int(m.group(1))
    for k, v in re.findall(r'^"?([A-Za-z][^:"]*)"?:\s+(\d+)\.?\s*$', text or "", re.M):
        out[k.strip()] = int(v)
    return out


def mac_used_mb(text):
    """2.52.7: 与“活动监视器”一致的已用内存 = App 内存（匿名页 - 可清除页）+ 联动内存 + 被压缩内存。
    旧版把“非活跃”页当作空闲，数值偏低。"""
    v = parse_vm_stat(text)
    anon = v.get("Anonymous pages")
    if anon is None:                                     # 很老的 macOS 没有匿名页统计，退回 active + wired
        pages = v.get("Pages active", 0) + v.get("Pages wired down", 0)
    else:
        pages = max(0, anon - v.get("Pages purgeable", 0)) + v.get("Pages wired down", 0) + \
            v.get("Pages occupied by compressor", 0)
    return int(pages * v["page_size"] // (1024 * 1024))


def mac_mem_pressure():
    """内存压力：normal / warn / critical（kern.memorystatus_vm_pressure_level 1 / 2 / 4）。"""
    rc, out, _ = run(["/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"], timeout=5)
    return {"1": "normal", "2": "warn", "4": "critical"}.get((out or "").strip(), "") if rc == 0 else ""


def memory():
    """返回 (总内存 MB, 已用 MB, 空闲 MB, Swap 总 MB, Swap 已用 MB)。"""
    if IS_LINUX:
        info = {}
        for line in read_file("/proc/meminfo").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                info[k] = int(num(v.strip().split()[0]))
        total = info.get("MemTotal", 0) // 1024
        avail = info.get("MemAvailable")
        if avail is None:
            avail = info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0)
        avail //= 1024
        swap = info.get("SwapTotal", 0) // 1024
        swap_used = swap - info.get("SwapFree", 0) // 1024
        return total, max(0, total - avail), avail, swap, max(0, swap_used)
    if IS_WIN:
        try:
            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MS()
            m.dwLength = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            mb = 1024 * 1024
            total = int(m.ullTotalPhys // mb)
            used = int((m.ullTotalPhys - m.ullAvailPhys) // mb)
            swap = max(0, int((m.ullTotalPageFile - m.ullTotalPhys) // mb))
            swap_used = max(0, int(((m.ullTotalPageFile - m.ullTotalPhys) - (m.ullAvailPageFile - m.ullAvailPhys)) // mb))
            return total, used, total - used, swap, swap_used
        except Exception:
            return 0, 0, 0, 0, 0
    if IS_MAC:
        rc, out, _ = run(["/usr/sbin/sysctl", "-n", "hw.memsize"])
        total = int(num(out.strip()) // (1024 * 1024))
        rc, vm, _ = run(["/usr/bin/vm_stat"])
        used_mb = mac_used_mb(vm)
        free_mb = max(0, total - used_mb)
        swap = swap_used = 0
        rc, sw, _ = run(["/usr/sbin/sysctl", "-n", "vm.swapusage"])
        m = re.search(r"total\s*=\s*([\d.]+)([MG])", sw or "")
        if m:
            swap = int(float(m.group(1)) * (1024 if m.group(2) == "G" else 1))
        m = re.search(r"used\s*=\s*([\d.]+)([MG])", sw or "")
        if m:
            swap_used = int(float(m.group(1)) * (1024 if m.group(2) == "G" else 1))
        return total, min(total, used_mb), free_mb, swap, swap_used
    if IS_FREEBSD:
        rc, out, _ = run(["/sbin/sysctl", "-n", "hw.physmem", "hw.pagesize", "vm.stats.vm.v_free_count",
                          "vm.stats.vm.v_inactive_count", "vm.stats.vm.v_cache_count"], timeout=6)
        if rc != 0:
            rc, out, _ = run(["/usr/sbin/sysctl", "-n", "hw.physmem", "hw.pagesize", "vm.stats.vm.v_free_count",
                              "vm.stats.vm.v_inactive_count", "vm.stats.vm.v_cache_count"], timeout=6)
        vals = [num(x) for x in (out or "").split()] if rc == 0 else []
        if len(vals) >= 3:
            total = int(vals[0] // (1024 * 1024))
            psize = vals[1] or 4096
            free = int((vals[2] + (vals[3] if len(vals) > 3 else 0)) * psize // (1024 * 1024))
            swap = swap_used = 0
            rc, sw, _ = run(["/sbin/swapinfo", "-k"], timeout=6)
            for line in (sw or "").splitlines()[1:]:
                p = line.split()
                if len(p) >= 3 and p[0] != "Total":
                    swap += int(num(p[1]))
                    swap_used += int(num(p[2]))
            return total, max(0, total - free), free, swap // 1024, swap_used // 1024
    if IS_OPENBSD or IS_NETBSD:
        return bsd_memory()
    if IS_SUN:
        return sun_memory()
    if IS_AIX:
        return aix_memory()
    return 0, 0, 0, 0, 0


def parse_vmstat_s(text):
    """OpenBSD / NetBSD vmstat -s → {page_size, managed, free, inactive}（页数）。"""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(.+?)\s*$", line)
        if not m:
            continue
        v, k = int(m.group(1)), m.group(2)
        if k == "bytes per page":
            out["page_size"] = v
        elif k in ("pages managed", "pages free", "pages inactive"):
            out[k.split()[1]] = v
    return out


def parse_swapctl(text):
    """swapctl -sk：total: N 1K-blocks allocated, M used, K available → (总 KB, 已用 KB)。"""
    m = re.search(r"total:\s*(\d+)\s+1K-blocks allocated,\s*(\d+)\s+used", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def bsd_memory():
    rc, out, _ = run(["vmstat", "-s"], timeout=6)
    v = parse_vmstat_s(out)
    ps = v.get("page_size") or 4096
    total = 0
    for oid in ("hw.physmem64", "hw.physmem"):
        rc, o, _ = run(["/sbin/sysctl", "-n", oid], timeout=5)
        if rc == 0 and o.strip().isdigit():
            total = int(o.strip()) // (1024 * 1024)
            break
    if not total:
        total = v.get("managed", 0) * ps // (1024 * 1024)
    free = (v.get("free", 0) + v.get("inactive", 0)) * ps // (1024 * 1024)
    rc, sw, _ = run(["/sbin/swapctl", "-sk"], timeout=6)
    swap, swap_used = parse_swapctl(sw)
    return total, max(0, total - free), min(free, total), swap // 1024, swap_used // 1024


def parse_sun_swap(text):
    """Solaris swap -s：total: 123k bytes allocated + 45k reserved = 168k used, 789k available → (总 KB, 已用 KB)。"""
    m = re.search(r"=\s*(\d+)k used,\s*(\d+)k available", text or "")
    if not m:
        return 0, 0
    used, avail = int(m.group(1)), int(m.group(2))
    return used + avail, used


def sun_memory():
    """Solaris / illumos：空闲 = freemem 页；ZFS ARC 占用的内存计入已用（系统需要时会释放）。"""
    try:
        ps = os.sysconf("SC_PAGESIZE")
        total = os.sysconf("SC_PHYS_PAGES") * ps // (1024 * 1024)
    except (ValueError, OSError, AttributeError):
        ps, total = 4096, 0
    rc, out, _ = run(["kstat", "-p", "unix:0:system_pages:freemem"], timeout=6)
    m = re.search(r"\s(\d+)\s*$", out or "")
    free = int(m.group(1)) * ps // (1024 * 1024) if m else 0
    rc, sw, _ = run(["/usr/sbin/swap", "-s"], timeout=6)
    swap, swap_used = parse_sun_swap(sw)
    return total, max(0, total - free), min(free, total), swap // 1024, swap_used // 1024


def aix_memory():
    """AIX（未实机验证）：总量 lsattr realmem（KB），空闲 vmstat -v free pages（4 KB 页），分页空间 lsps -s。"""
    rc, out, _ = run(["/usr/sbin/lsattr", "-El", "sys0", "-a", "realmem"], timeout=8)
    m = re.search(r"realmem\s+(\d+)", out or "")
    total = int(m.group(1)) // 1024 if m else 0
    rc, out, _ = run(["/usr/bin/vmstat", "-v"], timeout=8)
    m = re.search(r"^\s*(\d+)\s+free pages", out or "", re.M)
    free = int(m.group(1)) * 4 // 1024 if m else 0
    rc, out, _ = run(["/usr/sbin/lsps", "-s"], timeout=8)
    m = re.search(r"^\s*(\d+)MB\s+(\d+)%", out or "", re.M)
    swap = int(m.group(1)) if m else 0
    swap_used = swap * int(m.group(2)) // 100 if m else 0
    return total, max(0, total - free), min(free, total), swap, swap_used


FS_OK = ("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "ufs", "apfs", "hfs", "ntfs", "ntfs3", "vfat",
         "exfat", "fuseblk", "nfs", "nfs4", "cifs", "smbfs", "fuse.sshfs")


def disks():
    out = []
    if IS_WIN:
        try:
            k32 = ctypes.windll.kernel32
            mask = k32.GetLogicalDrives()
            free = ctypes.c_ulonglong()
            total = ctypes.c_ulonglong()
            for i in range(26):
                if not (mask >> i) & 1:
                    continue
                root = "%s:\\" % chr(65 + i)
                if not k32.GetDiskFreeSpaceExW(ctypes.c_wchar_p(root), ctypes.byref(free), ctypes.byref(total), None):
                    continue
                if total.value <= 0:
                    continue
                used = total.value - free.value
                out.append({"mount": root[:2], "size": human_bytes(total.value), "used": human_bytes(used),
                            "pct": "%d%%" % round(pct(used, total.value))})
        except Exception:
            pass
        return out[:24]
    if IS_LINUX:
        seen = set()
        for line in read_file("/proc/mounts", 200000).splitlines():
            p = line.split()
            if len(p) < 3:
                continue
            dev, mnt, fs = p[0], p[1].replace("\\040", " "), p[2]
            if fs not in FS_OK or mnt in seen:
                continue
            if re.search(r"/(docker|overlay2|snap|proc|sys|dev)", mnt):
                continue
            try:
                st = os.statvfs(mnt)
            except OSError:
                continue
            total = st.f_blocks * st.f_frsize
            if total <= 0:
                continue
            used = (st.f_blocks - st.f_bfree) * st.f_frsize
            real = (st.f_blocks - st.f_bavail) * st.f_frsize
            seen.add(mnt)
            out.append({"mount": mnt, "size": human_bytes(total), "used": human_bytes(real),
                        "pct": "%d%%" % round(pct(real, total)), "avail": human_bytes(total - real)})
        return out[:24]
    rc, text = 1, ""
    cmds = [["/bin/df", "-kP"], ["/usr/bin/df", "-kP"]]
    if IS_SUN:                                     # Solaris 的 POSIX 版 df 在 /usr/xpg4/bin；都没有时用 df -k（列相同）
        cmds = [["/usr/xpg4/bin/df", "-kP"]] + cmds + [["/usr/bin/df", "-k"]]
    for df in cmds:
        rc, text, _ = run(df, timeout=8)
        if rc == 0 and text.strip():
            break
    if IS_MAC:
        return mac_disks(text)
    if IS_AIX and rc != 0:
        rc, text, _ = run(["/usr/bin/df", "-k"], timeout=8)
        return unix_disks(parse_df_aix(text))
    return unix_disks(parse_df(text))


PSEUDO_FS = ("proc", "procfs", "kernfs", "ptyfs", "devfs", "fdescfs", "linprocfs", "tmpfs", "mfs", "swap",
             "mnttab", "objfs", "sharefs", "ctfs", "fd", "devices", "/proc", "dev")
PSEUDO_MOUNT = ("/dev", "/proc", "/kern", "/system/", "/etc/", "/platform/", "/lib/", "/System/Volumes/")


def parse_df_aix(text):
    """AIX df -k：Filesystem 1024-blocks Free %Used Iused %Iused Mounted on → [(设备, 总 KB, 已用 KB, 可用 KB, 挂载点)]。"""
    rows = []
    for line in (text or "").splitlines()[1:]:
        p = line.split()
        if len(p) >= 7 and p[1].isdigit() and p[2].isdigit():
            total_k, free_k = int(p[1]), int(p[2])
            rows.append((p[0], total_k, max(0, total_k - free_k), free_k, p[-1]))
    return rows


def _zfs_pool(dev, mount):
    """ZFS 数据集（如 rpool/ROOT/solaris、zroot/var）→ 池名；不是数据集返回空。"""
    if "/" in dev and not dev.startswith("/") and ":" not in dev:
        return dev.split("/", 1)[0]
    return dev if mount == "/" + dev and "/" not in dev and not dev.startswith("/") else ""


def unix_disks(rows):
    """FreeBSD / OpenBSD / NetBSD / Solaris / AIX：去掉伪文件系统和系统挂载点。
    同一个 ZFS 池的各数据集共享空间，只列一项（优先 /），已用按池计算（总量 - 可用）。"""
    out, pools = [], {}
    for dev, total_k, used_k, avail_k, mount in rows:
        if total_k <= 0 or dev in PSEUDO_FS or mount.startswith(PSEUDO_MOUNT):
            continue
        pool = _zfs_pool(dev, mount)
        if pool:
            used_k = max(0, total_k - avail_k)
        item = {"mount": mount, "size": human_kb(total_k), "used": human_kb(used_k),
                "avail": human_kb(max(0, avail_k)), "pct": "%d%%" % round(pct(used_k, total_k))}
        if pool:
            if pool in pools:
                if mount == "/":                         # / 排在后面时整体替换为根数据集容量，避免沿用带配额子数据集的数值
                    out[pools[pool]] = item
                continue
            pools[pool] = len(out)
        out.append(item)
    out.sort(key=lambda x: x["mount"] != "/")              # / 放第一
    return out[:24]



RE_DF = re.compile(r"^(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(/.*)$")


def parse_df(text):
    """df -kP → [(设备, 总 KB, 已用 KB, 可用 KB, 挂载点)]；挂载点可以含空格。"""
    rows = []
    for line in (text or "").splitlines()[1:]:
        m = RE_DF.match(line.strip())
        if m:
            rows.append((m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(6)))
    return rows


def mac_disks(text):
    """2.52.7: APFS 下系统卷只读、用户数据在 /System/Volumes/Data，同一容器内各卷共享空间。
    “/” 按容器计算：总量 = 容器大小，已用 = 总量 - 可用（含数据卷），与“关于本机 → 储存空间”一致。
    只列 / 和 /Volumes 下的外接卷，不列 VM、Preboot、Update、模拟器、时间机器快照等系统卷。"""
    rows = parse_df(text)
    by_mount = dict((r[4], r) for r in rows)
    out = []
    root = by_mount.get("/System/Volumes/Data") or by_mount.get("/")
    if root and root[1] > 0:
        total_k, avail_k = root[1], root[3]
        used_k = max(0, total_k - avail_k)
        out.append({"mount": "/", "size": human_kb(total_k), "used": human_kb(used_k), "avail": human_kb(avail_k),
                    "pct": "%d%%" % round(pct(used_k, total_k))})
    for dev, total_k, used_k, avail_k, mount in rows:
        if not mount.startswith("/Volumes/") or total_k <= 0 or "com.apple." in mount:
            continue
        out.append({"mount": mount, "size": human_kb(total_k), "used": human_kb(used_k), "avail": human_kb(avail_k),
                    "pct": "%d%%" % round(pct(used_k, total_k))})
    return out[:24]


def parse_ioreg_io(text):
    """ioreg IOBlockStorageDriver 的 Statistics → 累计读写字节。"""
    r = sum(int(x) for x in re.findall(r'"Bytes \(Read\)"\s*=\s*(\d+)', text or ""))
    w = sum(int(x) for x in re.findall(r'"Bytes \(Write\)"\s*=\s*(\d+)', text or ""))
    return {"read_bytes": r, "write_bytes": w}


def parse_iostat_totals(text, rkey, wkey, unit=1024, skip=("cd", "pass", "md")):
    """按表头取累计读写列：FreeBSD iostat -Ix（kr/i、kw/i，KB），AIX iostat -d（Kb_read、Kb_wrtn，KB）。"""
    head, r, w = None, 0, 0
    for line in (text or "").splitlines():
        p = line.split()
        if rkey in p and wkey in p:
            head = p
            continue
        if not head or not p or p[0].startswith(skip):
            continue
        off = len(p) - len(head)
        try:
            r += float(p[head.index(rkey) + off])
            w += float(p[head.index(wkey) + off])
        except (ValueError, IndexError):
            continue
    return None if head is None else {"read_bytes": int(r * unit), "write_bytes": int(w * unit)}


def parse_kstat_disk(text):
    """Solaris / illumos：kstat -p -c disk 的 nread / nwritten（字节，按整盘统计，不含分区）。"""
    r = sum(int(x) for x in re.findall(r":nread\s+(\d+)", text or ""))
    w = sum(int(x) for x in re.findall(r":nwritten\s+(\d+)", text or ""))
    return {"read_bytes": r, "write_bytes": w}


def disk_io():
    if IS_MAC:
        rc, out, _ = run(["/usr/sbin/ioreg", "-r", "-c", "IOBlockStorageDriver", "-w0", "-k", "Statistics"], timeout=8)
        return parse_ioreg_io(out) if rc == 0 and "Bytes (Read)" in (out or "") else None
    if IS_FREEBSD:
        rc, out, _ = run(["/usr/sbin/iostat", "-I", "-x"], timeout=8)
        return parse_iostat_totals(out, "kr/i", "kw/i") if rc == 0 else None
    if IS_SUN:
        rc, out, _ = run(["kstat", "-p", "-c", "disk"], timeout=8)
        return parse_kstat_disk(out) if rc == 0 and ":nread" in (out or "") else None
    if IS_AIX:
        rc, out, _ = run(["/usr/bin/iostat", "-d"], timeout=8)
        return parse_iostat_totals(out, "Kb_read", "Kb_wrtn") if rc == 0 else None
    if not IS_LINUX:
        return None
    read_b = write_b = 0
    for line in read_file("/proc/diskstats", 200000).splitlines():
        p = line.split()
        if len(p) < 10:
            continue
        name = p[2]
        if not re.match(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+)$", name):
            continue
        read_b += int(num(p[5])) * 512
        write_b += int(num(p[9])) * 512
    return {"read_bytes": read_b, "write_bytes": write_b}


VIRTUAL_IF = ("lo", "docker", "veth", "ifb", "br-", "virbr", "cni", "flannel", "tailscale", "tun", "wg",
              "vnet", "kube", "utun", "awdl", "llw", "bridge")


def NETSTAT():
    """netstat 的位置：macOS 在 /usr/sbin，FreeBSD 在 /usr/bin，OpenBSD 在 /usr/bin，部分系统在 /bin。"""
    return which("netstat") or "netstat"


BSD_VIRTUAL_IF = VIRTUAL_IF + ("gif", "stf", "anpi", "ap1", "pflog", "pfsync", "enc", "lo")


def parse_netstat_ib(text):
    """netstat -ibn（macOS / BSD）→ (累计接收字节, 累计发送字节, 网卡列表)。
    同一网卡有 <Link#N> 行和每个 IP 地址各一行，只取 <Link> 行（没有时取第一行）；跳过回环与虚拟网卡。"""
    header, per = None, {}
    for line in (text or "").splitlines():
        p = line.split()
        if not p:
            continue
        if "Ibytes" in line and "Obytes" in line:
            header = p
            continue
        name = p[0].rstrip("*")
        if not header or len(p) < len(header) - 1 or name.startswith(BSD_VIRTUAL_IF):
            continue
        try:                                      # 从右往左对齐：没有 MAC 地址的网卡行少一列
            off = len(p) - len(header)
            ib, ob = int(p[header.index("Ibytes") + off]), int(p[header.index("Obytes") + off])
        except (ValueError, IndexError):
            continue
        link = len(p) > 2 and p[2].startswith("<Link")
        if name not in per or (link and not per[name][2]):
            per[name] = (ib, ob, link)
    rx = sum(v[0] for v in per.values())
    tx = sum(v[1] for v in per.values())
    return rx, tx, list(per)[:20]


def net_counters():
    rx = tx = 0
    ifaces = []
    if IS_LINUX:
        for line in read_file("/proc/net/dev").splitlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            p = rest.split()
            if len(p) < 9 or name.startswith(VIRTUAL_IF):
                continue
            rx += int(num(p[0]))
            tx += int(num(p[8]))
            ifaces.append(name)
        return rx, tx, ifaces[:20]
    if IS_WIN:
        rc, out, _ = run(["netstat", "-e"], timeout=8)
        for line in (out or "").splitlines():
            p = line.split()
            if len(p) >= 4 and p[0].lower() == "bytes":
                try:
                    return int(p[1]), int(p[2]), ["*"]
                except ValueError:
                    pass
        return 0, 0, []
    if IS_SUN:
        rc, out, _ = run(["kstat", "-p", "-c", "net", ":::rbytes64", ":::obytes64"], timeout=8)
        return parse_kstat_net(out)
    rc, out, _ = run([NETSTAT(), "-ibn"], timeout=8)
    return parse_netstat_ib(out)


def parse_kstat_net(text):
    """Solaris / illumos kstat 网络计数 → (接收字节, 发送字节, 网卡)。同一块网卡在驱动模块（e1000g:0:e1000g0）
    和 link 模块（link:0:net0）各有一份，有 link 模块时只用它，避免重复计数；跳过回环。"""
    rows = []
    for line in (text or "").splitlines():
        p = line.split()
        if len(p) != 2 or not p[1].isdigit():
            continue
        parts = p[0].split(":")
        if len(parts) != 4 or parts[3] not in ("rbytes64", "obytes64"):
            continue
        rows.append((parts[0], parts[2], parts[3], int(p[1])))
    use_link = any(r[0] == "link" for r in rows)
    rx = tx = 0
    names = []
    for mod, name, stat, v in rows:
        if (use_link and mod != "link") or name.startswith("lo"):
            continue
        if stat == "rbytes64":
            rx += v
            if name not in names:
                names.append(name)
        else:
            tx += v
    return rx, tx, names[:20]


def tcp_established():
    if IS_LINUX:
        n = 0
        for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in read_file(fn, 500000).splitlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[3] == "01":
                    n += 1
        return n
    if IS_WIN:
        rc, out, _ = run(["netstat", "-an"], timeout=12)
        return sum(1 for line in (out or "").splitlines() if "ESTABLISHED" in line)
    if IS_SUN:
        rc, out, _ = run([NETSTAT(), "-an", "-P", "tcp"], timeout=8)
    elif IS_NETBSD or IS_AIX:                       # NetBSD 的 -p tcp 输出的是协议统计，不是连接列表
        rc, out, _ = run([NETSTAT(), "-an"], timeout=8)
    else:
        rc, out, _ = run([NETSTAT(), "-an", "-p", "tcp"], timeout=8)
    n = 0
    for line in (out or "").splitlines():
        p = line.split()
        if p and p[-1] == "ESTABLISHED" and (IS_SUN or p[0].lower().startswith("tcp")):
            n += 1
    return n


def process_count():
    if IS_LINUX:
        try:
            return sum(1 for p in os.listdir("/proc") if p.isdigit())
        except OSError:
            return 0
    if IS_WIN:
        rc, out, _ = run(["tasklist", "/fo", "csv", "/nh"], timeout=12)
        return len([x for x in (out or "").splitlines() if x.strip()])
    rc, out, _ = run(["/bin/ps", "-A"], timeout=8)
    if rc != 0:
        rc, out, _ = run(["ps", "-A"], timeout=8)
    return max(0, len((out or "").splitlines()) - 1)


# ------------------------------------------------------------------ 进程
def list_processes():
    """返回 [{pid, name, cmdline}]，Linux 读 /proc，其他系统用 ps，Windows 用 tasklist。"""
    procs = []
    if IS_LINUX:
        try:
            names = os.listdir("/proc")
        except OSError:
            return procs
        for d in names:
            if not d.isdigit():
                continue
            comm = read_file("/proc/%s/comm" % d, 200).strip()
            cmd = read_bytes("/proc/%s/cmdline" % d, 4096).replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            procs.append({"pid": d, "name": comm, "cmdline": cmd})
            if len(procs) > 3000:
                break
        return procs
    if IS_WIN:
        rc, out, _ = run(["tasklist", "/fo", "csv", "/nh"], timeout=12)
        for line in (out or "").splitlines():
            p = [x.strip('"') for x in line.split('","')]
            if len(p) >= 2:
                procs.append({"pid": p[1], "name": p[0].replace(".exe", ""), "cmdline": ""})
        return procs
    # 2.52.7: macOS 的 comm 是完整路径，可能含空格（如 Google Chrome Helper），分两次取，按 PID 合并
    ps = "/bin/ps" if os.path.exists("/bin/ps") else "ps"
    rc, out, _ = run([ps, PS_ALL, "-o", "pid=", "-o", "comm="], timeout=8)   # FreeBSD 要求每个字段单独 -o
    rc2, out2, _ = run([ps, PS_ALL, "-o", "pid=", "-o", "args="], timeout=8)
    args = {}
    for line in (out2 or "").splitlines():
        p = line.strip().split(None, 1)
        if p and p[0].isdigit():
            args[p[0]] = p[1] if len(p) > 1 else ""
    for line in (out or "").splitlines():
        p = line.strip().split(None, 1)
        if len(p) < 2 or not p[0].isdigit():
            continue
        procs.append({"pid": p[0], "name": os.path.basename(p[1].strip()), "cmdline": args.get(p[0], "")})
        if len(procs) > 3000:
            break
    return procs


def _hex_ip(h):
    try:
        if len(h) == 8:
            b = bytes(bytearray.fromhex(h))[::-1]
            return ".".join(str(x) for x in b)
        return "[::]" if h.strip("0") == "" else "[::1]" if h.endswith("00000000000000000000000000000001") else "[::]"
    except Exception:
        return "?"


def listening_ports(procs):
    """监听中的 TCP 端口与进程名。Linux 直接读 /proc，不依赖 ss / netstat。"""
    if IS_LINUX:
        inodes = {}
        for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in read_file(fn, 2000000).splitlines()[1:]:
                p = line.split()
                if len(p) < 10 or p[3] != "0A":
                    continue
                try:
                    addr, port = p[1].rsplit(":", 1)
                    inodes[p[9]] = (_hex_ip(addr), int(port, 16))
                except (ValueError, IndexError):
                    continue
        owners = {}
        if inodes:
            for pr in procs:
                try:
                    fds = os.listdir("/proc/%s/fd" % pr["pid"])
                except OSError:
                    continue
                for fd in fds:
                    try:
                        t = os.readlink("/proc/%s/fd/%s" % (pr["pid"], fd))
                    except OSError:
                        continue
                    if t.startswith("socket:["):
                        ino = t[8:-1]
                        if ino in inodes and ino not in owners:
                            owners[ino] = pr["name"]
        out, seen = [], set()
        for ino, (addr, port) in inodes.items():
            key = (addr, port)
            if key in seen:
                continue
            seen.add(key)
            out.append({"addr": "%s:%d" % (addr, port), "proc": owners.get(ino, "")})
        return out[:300]
    if IS_WIN:
        rc, out, _ = run(["netstat", "-ano"], timeout=15)
        names = dict((p["pid"], p["name"]) for p in procs)
        rows, seen = [], set()
        for line in (out or "").splitlines():
            p = line.split()
            if len(p) >= 5 and p[0].upper().startswith("TCP") and p[3].upper() == "LISTENING":
                key = p[1]
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"addr": p[1], "proc": names.get(p[4], "")})
        return rows[:300]
    if IS_MAC:
        rows = mac_listen_ports()
        if rows:
            return rows[:300]
    if IS_FREEBSD or IS_NETBSD:
        rc, out, _ = run(["/usr/bin/sockstat", "-46l", "-P", "tcp"] if IS_FREEBSD else ["/usr/bin/sockstat", "-ln"], timeout=8)
        rows = parse_sockstat(out)
        if rows:
            return rows[:300]
    if IS_SUN:                                     # Solaris 11.4 起 netstat -u 带进程名；旧版本没有 -u 时只取地址
        rc, out, _ = run([NETSTAT(), "-anu", "-P", "tcp"], timeout=10)
        if rc != 0:
            rc, out, _ = run([NETSTAT(), "-an", "-P", "tcp"], timeout=10)
    elif IS_AIX:
        rc, out, _ = run([NETSTAT(), "-an", "-f", "inet"], timeout=10)
    elif IS_NETBSD:
        rc, out, _ = run([NETSTAT(), "-an"], timeout=10)
    else:
        rc, out, _ = run([NETSTAT(), "-an", "-p", "tcp"], timeout=8)
    return parse_netstat_listen(out)[:300]


def parse_netstat_listen(text):
    """netstat 里状态为 LISTEN 的 TCP 端口 → [{addr, proc}]，按地址去重。
    BSD / AIX 行以 tcp 开头、本地地址在第 4 列；Solaris 行以本地地址开头，带 -u 时表头有 Command 列。"""
    rows, seen, cmd_col = [], set(), None
    for line in (text or "").splitlines():
        if "Local Address" in line and "Command" in line:
            cmd_col = 4                            # Local Address / Remote Address / User / Pid / Command
            continue
        p = line.split()
        if len(p) < 2 or p[-1] not in ("LISTEN", "LISTENING"):
            continue
        if p[0].lower().startswith("tcp"):
            addr = p[3] if len(p) > 4 else ""
            proc = ""
        else:
            addr = p[0]
            proc = p[cmd_col] if cmd_col is not None and len(p) > cmd_col + 1 else ""
        if addr and addr not in seen:
            seen.add(addr)
            rows.append({"addr": addr, "proc": proc})
    return rows


def parse_sockstat(text):
    """FreeBSD sockstat -l：USER COMMAND PID FD PROTO LOCAL-ADDRESS FOREIGN-ADDRESS。按表头找列，按地址去重。
    2.52.7 修正：旧版把用户名当进程名、把协议拼进地址。"""
    lines = (text or "").splitlines()
    if not lines:
        return []
    head = lines[0].split()
    try:
        ip, ic = head.index("PROTO"), head.index("COMMAND")
    except ValueError:
        ip, ic = 4, 1
    rows, seen = [], set()
    for line in lines[1:]:
        p = line.split()
        if len(p) > ip + 1 and p[ip].startswith("tcp"):
            addr = p[ip + 1]
            if addr not in seen:
                seen.add(addr)
                rows.append({"addr": addr, "proc": p[ic]})
    return rows


def parse_lsof_listen(text):
    """lsof -F pcn 输出（p=PID、c=进程名、n=地址）→ [{addr, proc}]，按地址去重。"""
    rows, seen, cmd = [], set(), ""
    for line in (text or "").splitlines():
        if line.startswith("c"):
            cmd = line[1:]
        elif line.startswith("n"):
            addr = line[1:]
            if "->" in addr or addr in seen:
                continue
            seen.add(addr)
            rows.append({"addr": addr, "proc": cmd})
    return rows


def mac_listen_ports():
    p = which("lsof") or "/usr/sbin/lsof"
    rc, out, _ = run([p, "-nP", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"], timeout=10)
    return parse_lsof_listen(out)


def top_processes(procs, meminfo):
    total_mb = meminfo[0] or 1
    if IS_LINUX or IS_BSD or IS_SUN or IS_AIX:
        rc, out, _ = run(["/bin/ps", "-eo", "pid,comm,pcpu,pmem,rss", "--sort=-pcpu", "--no-headers"], timeout=8)
        if rc != 0:
            rc, out, _ = run(["ps", "-eo", "pid,comm,pcpu,pmem,rss", "--sort=-pcpu", "--no-headers"], timeout=8)
        rows = []
        for line in (out or "").splitlines()[:20]:
            p = line.split()
            if len(p) >= 5:
                rows.append({"pid": p[0], "name": p[1], "cpu": p[2], "mem": p[3]})
        if rows:
            return rows[:10]
        rc, out, _ = run(["ps", PS_ALL, "-o", "pid=", "-o", "pcpu=", "-o", "pmem=", "-o", "comm="], timeout=8)   # comm 放最后：路径可含空格
        rows = []
        for line in (out or "").splitlines():
            p = line.split(None, 3)
            if len(p) >= 4:
                rows.append({"pid": p[0], "name": os.path.basename(p[3].strip()), "cpu": p[1], "mem": p[2]})
        rows.sort(key=lambda x: num(x["cpu"]), reverse=True)
        if rows:
            return rows[:10]
    if IS_WIN:
        rc, out, _ = run(["tasklist", "/fo", "csv", "/nh"], timeout=15)
        rows = []
        for line in (out or "").splitlines():
            p = [x.strip('"') for x in line.split('","')]
            if len(p) < 5:
                continue
            mem_kb = int(num(p[4].replace(",", "").replace(" K", "").replace("K", "")))
            rows.append({"name": p[0], "pid": p[1], "mem_kb": mem_kb})
        rows.sort(key=lambda x: x["mem_kb"], reverse=True)
        return [{"pid": x["pid"], "name": x["name"], "cpu": "0.0",
                 "mem": "%.1f" % pct(x["mem_kb"] / 1024.0, total_mb)} for x in rows[:10]]
    return []


def logged_in_users():
    if IS_WIN:
        rc, out, _ = run(["quser"], timeout=8)
        return [{"raw": line.strip()[:120]} for line in (out or "").splitlines()[1:12] if line.strip()]
    rc, out, _ = run(["/usr/bin/who"], timeout=6)
    if rc != 0:
        rc, out, _ = run(["/bin/who"], timeout=6)
    return [{"raw": line.strip()[:120]} for line in (out or "").splitlines()[:20] if line.strip()]


# ------------------------------------------------------------------ 服务 / 容器 / 端口
def running_services():
    if IS_LINUX:
        p = which("systemctl")
        if p:
            rc, out, _ = run([p, "list-units", "--type=service", "--state=running", "--no-pager",
                              "--no-legend", "--plain"], timeout=10)
            names = [line.split()[0] for line in (out or "").splitlines() if line.strip()]
            if names:
                return names[:300]
        p = which("rc-status")
        if p:
            rc, out, _ = run([p, "-s"], timeout=10)
            return [line.split("[")[0].strip() for line in (out or "").splitlines()
                    if "started" in line][:300]
        return []
    if IS_WIN:
        rc, out, _ = run(["sc", "query", "type=", "service", "state=", "all"], timeout=20)
        names, cur = [], ""
        for line in (out or "").splitlines():
            line = line.strip()
            up = line.upper()
            if "SERVICE_NAME" in up and ":" in line:
                cur = line.split(":", 1)[1].strip()
            elif "RUNNING" in up and cur:                   # 不依赖语言：RUNNING 在各语言版本里都保留
                names.append(cur)
                cur = ""
        return names[:300]
    if IS_MAC:
        rc, out, _ = run(["/bin/launchctl", "list"], timeout=10)
        return parse_launchctl_list(out)[:300]
    # FreeBSD：没有统一的“运行中服务”清单，只列 watch 里明确关注的服务
    return []


def parse_launchctl_list(text):
    """launchctl list（PID / Status / Label）→ 正在运行的非系统服务标签。系统自带的 com.apple.* 不列。"""
    names = []
    for line in (text or "").splitlines()[1:]:
        p = line.split("\t") if "\t" in line else line.split()
        if len(p) >= 3 and p[0].strip().isdigit() and not p[2].strip().startswith("com.apple."):
            names.append(p[2].strip())
    return sorted(set(names))


def mac_service_state(name):
    """launchd 服务状态；只写短名时也试 Homebrew 的 homebrew.mxcl.<名字>。"""
    for label in ([name] if "." in name else [name, "homebrew.mxcl." + name]):
        rc, out, _ = run(["/bin/launchctl", "list", label], timeout=6)
        if rc == 0:
            return "active" if re.search(r'"PID"\s*=\s*\d+', out or "") else "inactive"
    return "missing"


def service_state(name):
    if IS_MAC:
        return mac_service_state(name)
    if IS_WIN:
        rc, out, _ = run(["sc", "query", name], timeout=8)
        text = (out or "").upper()
        if "1060" in text or "DOES NOT EXIST" in text:
            return "missing"
        if "RUNNING" in text:
            return "active"
        if "STOPPED" in text:
            return "inactive"
        if "START_PENDING" in text or "CONTINUE_PENDING" in text:
            return "activating"
        if "STOP_PENDING" in text:
            return "deactivating"
        return "unknown"
    if IS_SUN:
        return sun_service_state(name)
    if IS_AIX:
        return aix_service_state(name)
    if IS_OPENBSD and which("rcctl"):
        rc, out, err = run([which("rcctl"), "check", name], timeout=8)
        if rc == 0:
            return "active"
        return "missing" if "does not exist" in ((out or "") + (err or "")) else "inactive"
    p = which("systemctl")
    if p:
        rc, out, _ = run([p, "is-active", name], timeout=6)
        state = (out or "").strip().splitlines()[0] if (out or "").strip() else ""
        if state in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
            return state
    if IS_NETBSD and os.path.exists("/etc/rc.d/" + name):
        rc, out, _ = run(["/etc/rc.d/" + name, "onestatus"], timeout=8)
        return "active" if rc == 0 else "inactive"
    p = which("service")
    if p:
        rc, out, _ = run([p, name, "onestatus" if IS_BSD and not IS_MAC else "status"], timeout=8)
        if rc == 0:
            return "active"
        if "not found" in (out or "").lower() or "unrecognized" in (out or "").lower():
            return "missing"
        return "inactive"
    return "unknown"


SMF_STATE = {"online": "active", "disabled": "inactive", "offline": "inactive", "maintenance": "failed",
             "degraded": "failed", "uninitialized": "activating", "legacy_run": "active"}


def sun_service_state(name):
    """Solaris / illumos SMF：svcs -H -o state（online / disabled / maintenance …）。"""
    rc, out, _ = run(["/usr/bin/svcs", "-H", "-o", "state", name], timeout=8)
    if rc != 0:
        return "missing"
    lines = (out or "").split()
    if not lines:
        return "missing"
    if "online" in lines:                         # 同名多个实例时，有一个在线就算在运行
        return "active"
    return SMF_STATE.get(lines[0], "unknown")


def aix_service_state(name):
    """AIX 系统资源控制器（未实机验证）：lssrc -s 名称 → active / inoperative。"""
    rc, out, err = run(["/usr/bin/lssrc", "-s", name], timeout=8)
    text = (out or "") + (err or "")
    if rc != 0 or "not on file" in text:
        return "missing"
    if re.search(r"\sactive\s*$", text, re.M):
        return "active"
    return "inactive" if "inoperative" in text else "unknown"


def containers():
    p = which("docker") or which("podman")
    if not p:
        return []
    rc, out, _ = run([p, "ps", "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"], timeout=12)
    rows = []
    for line in (out or "").splitlines()[:100]:
        parts = line.split("|")
        if len(parts) >= 2:
            rows.append({"name": parts[0], "status": parts[1], "ports": parts[2] if len(parts) > 2 else ""})
    return rows


def container_state(name):
    p = which("docker") or which("podman")
    if not p:
        return "unknown"
    rc, out, _ = run([p, "inspect", "-f", "{{.State.Status}}", name], timeout=8)
    if rc != 0:
        return "missing"
    return (out or "").strip() or "unknown"


def failed_services():
    p = which("systemctl")
    if not p or not IS_LINUX:
        return []
    rc, out, _ = run([p, "list-units", "--type=service", "--state=failed", "--no-pager", "--no-legend",
                      "--plain"], timeout=10)
    return [line.split()[0] for line in (out or "").splitlines() if line.strip()][:60]


def reboot_pending():
    if IS_WIN:
        p = which("reg")
        if not p:
            return False
        rc1, _, _ = run([p, "query",
                         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"],
                        timeout=8)
        rc2, _, _ = run([p, "query",
                         r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"],
                        timeout=8)
        return rc1 == 0 or rc2 == 0
    return os.path.exists("/var/run/reboot-required") or os.path.exists("/boot/nextboot.conf")


def ssh_state():
    if IS_WIN:
        return service_state("sshd")
    if IS_MAC:                     # “远程登录”开启时 launchd 载入 com.openssh.sshd，按需启动，平时没有常驻进程
        rc, _, _ = run(["/bin/launchctl", "list", "com.openssh.sshd"], timeout=6)
        return "active" if rc == 0 else "inactive"
    for name in ("sshd", "ssh"):
        st = service_state(name)
        if st != "missing":
            return st
    return "unknown"


def watch_states(cfg):
    w = cfg.get("watch") or {}
    out = []
    for name in (w.get("services") or [])[:50]:
        out.append({"kind": "svc", "name": name, "state": service_state(name)})
    for name in (w.get("containers") or [])[:50]:
        out.append({"kind": "ctr", "name": name, "state": container_state(name)})
    return out


# ------------------------------------------------------------------ 应用发现
APP_LABELS = {
    "nginx": "Nginx", "httpd": "Apache", "apache2": "Apache", "php-fpm": "PHP-FPM", "haproxy": "HAProxy",
    "caddy": "Caddy", "traefik": "Traefik", "tomcat": "Tomcat", "java": "Java", "node": "Node.js",
    "gunicorn": "Gunicorn", "uwsgi": "uWSGI", "postfix": "Postfix", "dovecot": "Dovecot",
    "vsftpd": "vsftpd", "jenkins": "Jenkins", "rabbitmq-server": "RabbitMQ", "kafka": "Kafka",
    "zookeeper": "ZooKeeper", "prometheus": "Prometheus", "grafana-server": "Grafana", "dockerd": "Docker",
    "containerd": "containerd", "sshd": "OpenSSH", "redis-server": "Redis", "mysqld": "MySQL",
    "mariadbd": "MariaDB", "postgres": "PostgreSQL", "mongod": "MongoDB", "memcached": "Memcached",
    "clickhouse-server": "ClickHouse", "elasticsearch": "Elasticsearch", "nginx.conf": "Nginx",
}
VERSION_ARGS = {
    "nginx": ["-v"], "httpd": ["-v"], "apache2": ["-v"], "php-fpm": ["-v"], "caddy": ["version"],
    "haproxy": ["-v"], "redis-server": ["--version"], "mysqld": ["--version"], "mariadbd": ["--version"],
    "mongod": ["--version"], "postgres": ["--version"], "memcached": ["-h"], "sshd": ["-V"],
}
RE_VERSION = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def _proc_binary(pid):
    if IS_LINUX:
        try:
            return os.readlink("/proc/%s/exe" % pid)
        except OSError:
            return ""
    return ""


def _app_version(path, name):
    key = (path, name)
    if key in _PROBE_CACHE:
        return _PROBE_CACHE[key]
    ver = ""
    args = VERSION_ARGS.get(name)
    if path and args:
        rc, out, err = run([path] + args, timeout=5)
        m = RE_VERSION.search((out or "") + " " + (err or ""))
        if m:
            ver = m.group(1)
    _PROBE_CACHE[key] = ver
    return ver


def discover_apps(procs, ports):
    port_by_proc = {}
    for x in ports:
        if x.get("proc") and x["proc"] not in port_by_proc:
            try:
                port_by_proc[x["proc"]] = int(str(x.get("addr", "")).rsplit(":", 1)[1])
            except (ValueError, IndexError):
                pass
    seen, out = set(), []
    for pr in procs:
        name = (pr.get("name") or "").lower()
        if name.endswith(".exe"):
            name = name[:-4]
        label = APP_LABELS.get(name)
        if not label or name in seen:
            continue
        seen.add(name)
        path = _proc_binary(pr.get("pid")) or which(name)
        m = re.search(r"--port[= ](\d+)", pr.get("cmdline") or "")
        port = port_by_proc.get(name) or (int(m.group(1)) if m else 0)
        out.append({"name": label, "proc": name, "pid": pr.get("pid"), "port": port,
                    "version": _app_version(path, name)})
        if len(out) >= 60:
            break
    return out


# ------------------------------------------------------------------ 数据库发现
DB_PROC = {
    "mysqld": "mysql", "mariadbd": "mariadb", "postgres": "postgresql", "postmaster": "postgresql",
    "redis-server": "redis", "memcached": "memcached", "mongod": "mongodb", "tnslsnr": "oracle",
    "sqlservr": "sqlserver", "clickhouse-server": "clickhouse", "clickhouse": "clickhouse",
    "elasticsearch": "elasticsearch", "influxd": "influxdb", "prometheus": "prometheus",
}
DB_LABEL = {"mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL", "redis": "Redis",
            "memcached": "Memcached", "mongodb": "MongoDB", "oracle": "Oracle", "sqlserver": "SQL Server",
            "clickhouse": "ClickHouse", "elasticsearch": "Elasticsearch", "influxdb": "InfluxDB",
            "prometheus": "Prometheus"}
DB_PORT = {"mysql": 3306, "mariadb": 3306, "postgresql": 5432, "redis": 6379, "memcached": 11211,
           "mongodb": 27017, "oracle": 1521, "sqlserver": 1433, "clickhouse": 8123, "elasticsearch": 9200,
           "influxdb": 8086, "prometheus": 9090}
# 只按端口推断常见数据库；监控类服务（Prometheus、InfluxDB 等）必须有进程才认定，避免误报
PORT_DB = {3306: "mysql", 3307: "mysql", 5432: "postgresql", 6379: "redis", 11211: "memcached",
           27017: "mongodb", 1521: "oracle", 1433: "sqlserver", 8123: "clickhouse", 9200: "elasticsearch"}


def _local_only(addr):
    a = str(addr or "")
    return a.startswith("127.") or a.startswith("[::1]") or a.startswith("::1")


def _probe_mysql(host, port, entry, cfg_dbs):
    # 1) 握手包里的版本号，不需要账号
    version = ""
    sock_path = entry.get("socket") or ""
    try:
        s = socket.create_connection((host, port), 3)
        s.settimeout(3)
        head = b""
        while len(head) < 4:
            chunk = s.recv(4 - len(head))
            if not chunk:
                break
            head += chunk
        if len(head) == 4:
            n = struct.unpack("<I", head[:3] + b"\x00")[0]
            body = b""
            while len(body) < min(n, 4096):
                chunk = s.recv(min(n, 4096) - len(body))
                if not chunk:
                    break
                body += chunk
            if body[:1] == b"\x0a":
                version = body[1:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        s.close()
    except Exception:
        version = ""
    if version:
        entry["version"] = version
    client = which("mysql") or which("mariadb")
    if not client:
        return
    sql = ("SELECT 'version', VERSION();"
           "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected','Threads_running',"
           "'Queries','Slow_queries','Aborted_connects','Innodb_buffer_pool_reads');")
    attempts = []
    conf = next((d for d in cfg_dbs if d.get("engine") in ("mysql", "mariadb")
                 and (not d.get("port") or int(d.get("port")) == int(port))), None)
    if conf and conf.get("user"):
        env = dict(os.environ)
        env["MYSQL_PWD"] = str(conf.get("password") or "")
        attempts.append(([client, "-h", host, "-P", str(port), "-u", str(conf["user"]), "-N", "-B",
                          "--connect-timeout=3", "-e", sql], env, "readonly"))
    base = [client, "-N", "-B", "--connect-timeout=3"]
    if sock_path:
        base = [client, "-N", "-B", "--socket=" + sock_path]
    attempts.append((base + ["-e", sql], None, "none"))
    if os.path.isfile("/etc/mysql/debian.cnf"):
        attempts.append(([client, "--defaults-file=/etc/mysql/debian.cnf", "-N", "-B", "--connect-timeout=3",
                          "-e", sql], None, "none"))
    if os.path.isfile("/root/.my.cnf"):
        attempts.append(([client, "--defaults-file=/root/.my.cnf", "-N", "-B", "--connect-timeout=3",
                          "--socket=" + sock_path, "-e", sql] if sock_path else
                         [client, "--defaults-file=/root/.my.cnf", "-h", host, "-P", str(port), "-N", "-B",
                          "--connect-timeout=3", "-e", sql], None, "none"))
    last_err = ""
    for argv, env, how in attempts:
        rc, out, err = run(argv, timeout=8, env=env)
        if rc != 0:
            last_err = (err or out).strip().splitlines()[-1][:200] if (err or out).strip() else "命令失败"
            continue
        metrics = {}
        for line in (out or "").splitlines():
            p = line.split("\t")
            if len(p) >= 2:
                metrics[p[0].strip().lower()] = p[1].strip()
        if metrics:
            entry["metrics"] = metrics
            entry["version"] = entry.get("version") or metrics.get("version", "")
            entry["auth"] = how
            entry["ok"] = True
            entry["error"] = ""
            return
    if not entry.get("metrics"):
        entry["auth"] = "required"
        entry["error"] = last_err or "需要监控账号（没有可免密读取的本地配置）"


def _redis_reader(f):
    line = f.readline()
    if not line:
        raise IOError("连接已关闭")
    t, rest = line[:1], line[1:].strip()
    if t == b"+":
        return rest.decode("utf-8", "replace")
    if t == b"-":
        raise RuntimeError(rest.decode("utf-8", "replace"))
    if t == b":":
        return int(rest)
    if t == b"$":
        n = int(rest)
        if n < 0:
            return None
        data = f.read(n + 2)
        return data[:-2].decode("utf-8", "replace")
    if t == b"*":
        return [_redis_reader(f) for _ in range(int(rest))]
    raise RuntimeError("无法识别的响应")


def _redis_cmd(f, *args):
    buf = ("*%d\r\n" % len(args)).encode()
    for a in args:
        b = str(a).encode("utf-8")
        buf += b"$%d\r\n" % len(b) + b + b"\r\n"
    f.write(buf)
    f.flush()
    return _redis_reader(f)


def _probe_redis(host, port, entry, cfg_dbs):
    s = socket.create_connection((host, port), 3)
    s.settimeout(3)
    f = s.makefile("rwb")
    conf = next((d for d in cfg_dbs if d.get("engine") == "redis"
                 and (not d.get("port") or int(d.get("port")) == int(port))), None)
    try:
        try:
            info = _redis_cmd(f, "INFO")
        except RuntimeError as e:
            if "NOAUTH" not in str(e) and "AUTH" not in str(e).upper():
                raise
            if not (conf and conf.get("password")):
                entry["auth"] = "required"
                entry["error"] = "Redis 需要密码，请在 Agent 配置的 databases 中填写只读账号"
                return
            _redis_cmd(f, "AUTH", conf["password"])
            info = _redis_cmd(f, "INFO")
            entry["auth"] = "readonly"
        metrics = {}
        for line in str(info or "").splitlines():
            if ":" in line and not line.startswith("#"):
                k, v = line.split(":", 1)
                metrics[k.strip()] = v.strip()
        keep = ("redis_version", "redis_mode", "uptime_in_seconds", "connected_clients", "blocked_clients",
                "used_memory_human", "used_memory", "used_memory_peak_human", "maxmemory",
                "instantaneous_ops_per_sec", "keyspace_hits", "keyspace_misses", "evicted_keys",
                "rejected_connections", "expired_keys", "total_connections_received", "role")
        entry["metrics"] = dict((k, metrics[k]) for k in keep if k in metrics)
        if metrics.get("redis_version"):
            entry["version"] = metrics["redis_version"]
        entry["ok"] = True
        entry["error"] = ""
        if not entry.get("auth"):
            entry["auth"] = "none"
    finally:
        try:
            f.close()
            s.close()
        except Exception:
            pass


def _probe_memcached(host, port, entry):
    s = socket.create_connection((host, port), 3)
    s.settimeout(3)
    try:
        s.sendall(b"stats\r\n")
        data = b""
        while b"END\r\n" not in data and len(data) < 65536:
            chunk = s.recv(8192)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    metrics = {}
    for line in data.decode("utf-8", "replace").splitlines():
        p = line.split()
        if len(p) >= 3 and p[0] == "STAT":
            metrics[p[1]] = p[2]
    if not metrics:
        entry["error"] = "Memcached 没有返回 stats"
        return
    keep = ("version", "uptime", "curr_connections", "total_connections", "cmd_get", "cmd_set", "get_hits",
            "get_misses", "evictions", "bytes", "limit_maxbytes", "curr_items", "total_items",
            "rejected_connections")
    entry["metrics"] = dict((k, metrics[k]) for k in keep if k in metrics)
    entry["version"] = metrics.get("version") or entry.get("version", "")
    entry["ok"] = True
    entry["auth"] = "none"
    entry["error"] = ""


def _probe_mongo(host, port, entry, cfg_dbs):
    client = which("mongosh") or which("mongo")
    if not client:
        entry["error"] = "未安装 mongosh / mongo，只能识别到进程与端口"
        return
    conf = next((d for d in cfg_dbs if d.get("engine") == "mongodb"
                 and (not d.get("port") or int(d.get("port")) == int(port))), None)
    argv = [client, "--quiet", "--host", host, "--port", str(port)]
    if conf and conf.get("user"):
        argv += ["--username", str(conf["user"]), "--password", str(conf.get("password") or ""),
                 "--authenticationDatabase", str(conf.get("database") or "admin")]
    try:
        rc, out, err = run(argv + ["--eval", "JSON.stringify(db.serverStatus())"], timeout=12)
        if rc != 0 or "{" not in (out or ""):
            rc2, ver, err2 = run(argv + ["--eval", "db.version()"], timeout=10)
            if rc2 == 0 and (ver or "").strip():
                entry["version"] = (ver or "").strip().splitlines()[-1][:40]
                entry["auth"] = "readonly" if (conf and conf.get("user")) else "required"
                entry["error"] = "需要只读账号才能读取内部指标"
            else:
                entry["auth"] = "required"
                entry["error"] = (err or err2 or "需要认证").strip().splitlines()[-1][:200]
            return
        body = json.loads((out or "").strip().splitlines()[-1])
        m = {"connections.current": (body.get("connections") or {}).get("current"),
             "connections.available": (body.get("connections") or {}).get("available"),
             "uptime": body.get("uptime"),
             "mem.resident": (body.get("mem") or {}).get("resident"),
             "opcounters.query": (body.get("opcounters") or {}).get("query"),
             "opcounters.insert": (body.get("opcounters") or {}).get("insert"),
             "opcounters.update": (body.get("opcounters") or {}).get("update"),
             "opcounters.delete": (body.get("opcounters") or {}).get("delete")}
        entry["metrics"] = dict((k, v) for k, v in m.items() if v is not None)
        entry["ok"] = True
        entry["auth"] = "readonly" if (conf and conf.get("user")) else "none"
        entry["error"] = ""
        rc2, ver, _ = run(argv + ["--eval", "db.version()"], timeout=10)
        if rc2 == 0 and (ver or "").strip():
            entry["version"] = (ver or "").strip().splitlines()[-1][:40]
    except Exception as e:
        entry["auth"] = "required"
        entry["error"] = "无法读取内部指标：%s" % e


def _probe_pg(host, port, entry, cfg_dbs):
    # 用启动包判断是否需要认证（不提交任何账号密码）
    try:
        s = socket.create_connection((host, port), 3)
        s.settimeout(3)
        s.sendall(struct.pack("!ii", 8, 80877103))
        resp = s.recv(1)
        if resp != b"S":
            payload = b"user\x00postgres\x00database\x00postgres\x00\x00"
            s.sendall(struct.pack("!i", len(payload) + 4) + payload)
            head = s.recv(5)
            if len(head) == 5 and head[:1] == b"R":
                entry["auth"] = "required"
            elif len(head) == 5 and head[:1] == b"E":
                msg = s.recv(4096).decode("utf-8", "replace")
                entry["auth"] = "required" if "authentication" in msg or "pg_hba" in msg else "none"
                m = re.search(r"server version ([0-9.]+)", msg)
                if m:
                    entry["version"] = m.group(1)
        s.close()
    except Exception:
        pass
    client = which("psql")
    if not client:
        if not entry.get("error"):
            entry["error"] = "未安装 psql，只能识别到进程与端口"
        return
    conf = next((d for d in cfg_dbs if d.get("engine") == "postgresql"
                 and (not d.get("port") or int(d.get("port")) == int(port))), None)
    env = dict(os.environ)
    env["PGCONNECT_TIMEOUT"] = "3"
    argv = [client, "-h", host, "-p", str(port), "-At", "-c",
            "select version(); select count(*) from pg_stat_activity;"]
    if conf and conf.get("user"):
        argv[1:1] = ["-U", str(conf["user"]), "-d", str(conf.get("database") or "postgres")]
        env["PGPASSWORD"] = str(conf.get("password") or "")
    else:
        argv[1:1] = ["-U", "postgres", "-d", "postgres"]
    rc, out, err = run(argv, timeout=10, env=env)
    lines = [x.strip() for x in (out or "").splitlines() if x.strip()]
    if rc == 0 and len(lines) >= 2:
        m = re.search(r"PostgreSQL ([0-9.]+)", lines[0]) or re.match(r"([0-9.]+)", lines[0])
        entry["version"] = m.group(1) if m else ""
        entry["metrics"] = {"connections": lines[-1]}
        entry["ok"] = True
        entry["auth"] = "readonly" if (conf and conf.get("user")) else "none"
        entry["error"] = ""
    elif not entry.get("error"):
        entry["auth"] = "required"
        entry["error"] = (err or out or "需要认证").strip().splitlines()[-1][:200] if (err or out).strip() else "需要认证"


def _http_json(url, timeout=4):
    req = urlrequest.Request(url, headers={"User-Agent": "monitor-agent/" + VERSION})
    with urlrequest.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(200000).decode("utf-8", "replace"))


def _probe_http_db(host, port, entry, engine):
    base = "http://%s:%d" % (host, port)
    try:
        if engine == "elasticsearch":
            info = _http_json(base + "/")
            entry["version"] = str((info.get("version") or {}).get("number") or "")
            m = {}
            try:
                health = _http_json(base + "/_cluster/health")
                m["status"] = health.get("status")
                m["number_of_nodes"] = health.get("number_of_nodes")
                m["active_shards"] = health.get("active_shards")
                m["unassigned_shards"] = health.get("unassigned_shards")
            except Exception:
                pass
            entry["metrics"] = dict((k, v) for k, v in m.items() if v is not None)
            entry["ok"] = True
            entry["auth"] = "none"
            entry["error"] = ""
            return
        if engine == "clickhouse":
            req = urlrequest.Request(base + "/?query=SELECT%20version()",
                                     headers={"User-Agent": "monitor-agent/" + VERSION})
            with urlrequest.urlopen(req, timeout=4) as r:
                entry["version"] = r.read(200).decode("utf-8", "replace").strip()
            entry["ok"] = True
            entry["auth"] = "none"
            entry["error"] = ""
    except Exception as e:
        entry["error"] = "HTTP 探测失败：%s" % e


def discover_databases(procs, ports, cfg):
    cfg_dbs = cfg.get("databases") if isinstance(cfg.get("databases"), list) else []
    found = {}
    ports_of_proc = {}
    for x in ports:
        name = (x.get("proc") or "").lower()
        if name.endswith(".exe"):
            name = name[:-4]
        try:
            p = int(str(x.get("addr", "")).rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        ports_of_proc.setdefault(name, [])
        if p not in ports_of_proc[name]:
            ports_of_proc[name].append(p)
    for pr in procs:
        name = (pr.get("name") or "").lower()
        if name not in DB_PROC:
            continue
        engine = DB_PROC[name]
        cmd = pr.get("cmdline") or ""
        m = re.search(r"--port[= ](\d+)", cmd) or re.search(r"-p\s*(\d+)", cmd)
        cmd_port = int(m.group(1)) if m else 0
        plist = [p for p in ports_of_proc.get(name, []) if not (engine == "mysql" and p == 33060)]
        preferred = DB_PORT.get(engine, 0)
        port = cmd_port or (preferred if preferred in plist else (plist[0] if plist else preferred))
        key = (engine, port)
        if key in found:
            continue
        entry = {"engine": engine, "label": DB_LABEL.get(engine, engine), "port": port,
                 "host": "127.0.0.1", "version": "", "auth": "", "ok": None, "error": "",
                 "local": True, "proc": name, "metrics": {}}
        ms = re.search(r"--socket[= ](\S+)", cmd)
        if ms and engine in ("mysql", "mariadb"):
            entry["socket"] = ms.group(1).strip("'\"")
        found[key] = entry
    for x in ports:
        try:
            port = int(str(x.get("addr", "")).rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        engine = PORT_DB.get(port)
        if not engine:
            continue
        key = (engine, port)
        if key in found:
            found[key]["local"] = found[key]["local"] and _local_only(x.get("addr"))
            continue
        found[key] = {"engine": engine, "label": DB_LABEL.get(engine, engine), "port": port,
                      "host": "127.0.0.1", "version": "", "auth": "", "ok": None, "error": "",
                      "local": _local_only(x.get("addr")), "proc": x.get("proc") or "", "metrics": {}}
    local_by_port = {}
    for x in ports:
        try:
            p_no = int(str(x.get("addr", "")).rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        local_by_port.setdefault(p_no, []).append(_local_only(x.get("addr")))
    for entry in found.values():
        if entry["port"] in local_by_port:
            entry["local"] = all(local_by_port[entry["port"]])
    out = []
    for (engine, port), entry in list(found.items())[:40]:
        try:
            if engine in ("mysql", "mariadb"):
                _probe_mysql("127.0.0.1", port, entry, cfg_dbs)
            elif engine == "redis":
                _probe_redis("127.0.0.1", port, entry, cfg_dbs)
            elif engine == "memcached":
                _probe_memcached("127.0.0.1", port, entry)
            elif engine == "mongodb":
                _probe_mongo("127.0.0.1", port, entry, cfg_dbs)
            elif engine == "postgresql":
                _probe_pg("127.0.0.1", port, entry, cfg_dbs)
            elif engine in ("elasticsearch", "clickhouse"):
                _probe_http_db("127.0.0.1", port, entry, engine)
        except Exception as e:
            entry["error"] = "%s: %s" % (type(e).__name__, e)
            entry["ok"] = None if entry.get("ok") is None else entry["ok"]
        out.append(entry)
    return out


# ------------------------------------------------------------------ SQLite 文件发现
SQLITE_SUFFIX = (".db", ".sqlite", ".sqlite3")
SQLITE_SKIP = {"node_modules", ".git", ".svn", ".hg", "__pycache__", "proc", "sys", "dev",
               "run", "snap", "docker", "containers", "overlay2", "lost+found"}
SQLITE_MAX_FILES = 60
SQLITE_MAX_DEPTH = 4
SQLITE_RESCAN = 1800                       # 默认半小时扫一次，避免每轮采集都遍历目录
_sqlite_cache = {"ts": 0.0, "dirs": (), "files": []}


def _sqlite_dirs(cfg):
    want = cfg.get("sqlite_dirs") if isinstance(cfg.get("sqlite_dirs"), list) else []
    want = [str(x).strip() for x in want if str(x).strip()]
    if want:
        return want
    if IS_WIN:
        return [r"C:\ProgramData", r"C:\inetpub", r"C:\Users"]
    return ["/opt", "/srv", "/data", "/var/lib", "/var/www", "/www", "/home"]


def _sqlite_entry(path):
    entry = {"engine": "sqlite", "label": "SQLite", "path": path, "size": 0, "wal": 0, "shm": 0,
             "mtime": 0, "tables": 0, "ok": None, "error": ""}
    try:
        st = os.stat(path)
        entry["size"], entry["mtime"] = int(st.st_size), int(st.st_mtime)
        for suffix, key in (("-wal", "wal"), ("-shm", "shm")):
            try:
                entry[key] = int(os.stat(path + suffix).st_size)
            except OSError:
                entry[key] = 0
    except OSError as e:
        entry["error"] = str(e)
        return entry
    if sqlite3 is None:
        entry["error"] = "Python 缺少 sqlite3 模块"
        return entry
    try:
        from urllib.request import pathname2url
        conn = sqlite3.connect("file:%s?mode=ro" % pathname2url(path), uri=True, timeout=2)
        try:
            row = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()
            entry["tables"] = int(row[0]) if row else 0
            entry["ok"] = True
        finally:
            conn.close()
    except Exception as e:                      # 打不开只记录原因（权限、加密库等）
        entry["ok"] = False
        entry["error"] = "%s: %s" % (type(e).__name__, e)
    return entry


def discover_sqlite(cfg=None, limit=SQLITE_MAX_FILES):
    """文件型数据库没有进程和端口，按目录找 SQLite 文件；只读打开，不上报内容。"""
    cfg = cfg or {}
    roots = _sqlite_dirs(cfg)
    try:
        ttl = int(cfg.get("sqlite_interval") or SQLITE_RESCAN)
    except (TypeError, ValueError):
        ttl = SQLITE_RESCAN
    ttl = max(60, min(86400, ttl))
    now = time.time()
    if _sqlite_cache["dirs"] == tuple(roots) and now - _sqlite_cache["ts"] < ttl:
        return [dict(x) for x in _sqlite_cache["files"]][:limit]
    out, seen = [], set()
    for root in roots:
        if len(out) >= limit or not os.path.isdir(root):
            continue
        base = os.path.abspath(root).rstrip(os.sep)
        for cur, subdirs, files in os.walk(root, followlinks=False):
            depth = cur.rstrip(os.sep).count(os.sep) - base.count(os.sep)
            subdirs[:] = sorted(x for x in subdirs if x.lower() not in SQLITE_SKIP and not x.startswith("."))
            if depth >= SQLITE_MAX_DEPTH:
                subdirs[:] = []
            for fn in sorted(files):
                if not fn.lower().endswith(SQLITE_SUFFIX):
                    continue
                path = os.path.abspath(os.path.join(cur, fn))
                if path in seen:
                    continue
                seen.add(path)
                try:
                    if not os.path.isfile(path):
                        continue
                    with open(path, "rb") as f:             # 防止把普通文件当成数据库
                        if f.read(16) != b"SQLite format 3\x00":
                            continue
                except OSError:
                    continue
                out.append(_sqlite_entry(path))
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
    _sqlite_cache.update({"ts": now, "dirs": tuple(roots), "files": [dict(x) for x in out]})
    return out


# ------------------------------------------------------------------ 采集入口
# ------------------------------------------------------------------ macOS 专属信息（2.52.7）
def parse_pmset_batt(text):
    """pmset -g batt → {percent, state, source, remaining}；没有电池时返回 None。"""
    m = re.search(r"InternalBattery[^\n]*?(\d+)%;\s*([^;]+);\s*([^\n]*)", text or "")
    if not m:
        return None
    src = re.search(r"drawing from '([^']+)'", text or "")
    rem = re.search(r"(\d+:\d+) remaining", m.group(3))
    return {"percent": int(m.group(1)), "state": m.group(2).strip(), "source": src.group(1) if src else "",
            "remaining": rem.group(1) if rem else ""}


def parse_battery_health(text):
    """ioreg AppleSmartBattery → {cycles, health_pct, condition}。Apple 芯片的 MaxCapacity 是百分比，真实容量在 AppleRawMaxCapacity。"""
    def val(key):
        m = re.search(r'"%s"\s*=\s*(\d+)' % key, text or "")
        return int(m.group(1)) if m else None
    out = {}
    cyc = val("CycleCount")
    if cyc is not None:
        out["cycles"] = cyc
    design = val("DesignCapacity")
    raw = val("AppleRawMaxCapacity")
    mx = val("MaxCapacity")
    full = raw if raw else (mx if mx and mx > 100 else None)
    if design and full:
        out["health_pct"] = min(100, int(round(full * 100.0 / design)))
    elif mx is not None and mx <= 100:
        out["health_pct"] = mx
    m = re.search(r'"PermanentFailureStatus"\s*=\s*(\d+)', text or "")
    if m and m.group(1) != "0":
        out["condition"] = "failure"
    return out


def parse_pmset_therm(text):
    """pmset -g therm → {speed_limit, warning}；speed_limit < 100 表示因过热降频。"""
    out = {}
    m = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", text or "")
    if m:
        out["speed_limit"] = int(m.group(1))
    out["warning"] = bool(re.search(r"(thermal|performance) warning level set to", text or "", re.I))
    return out


def _cmd_first_line(argv, timeout=8):
    rc, out, err = run(argv, timeout=timeout)
    return ((out or err or "").strip().splitlines() or [""])[0][:200] if rc != 127 else ""


def _onoff(text, on_words, off_words):
    t = (text or "").lower()
    if any(w in t for w in off_words):
        return "off"
    if any(w in t for w in on_words):
        return "on"
    return ""


def parse_softwareupdate(text):
    """softwareupdate -l → 待安装更新标题列表。"""
    titles = re.findall(r"Title:\s*([^,\n]+)", text or "")
    if not titles:
        titles = re.findall(r"^\s*\*\s*(?:Label:\s*)?(.+)$", text or "", re.M)
    return [t.strip()[:120] for t in titles][:30]


import threading

_UPD_THREAD = []
_UPD_LOCK = threading.Lock()


def _mac_updates_refresh(path):
    rc, out, err = run(["/usr/sbin/softwareupdate", "-l"], timeout=300)
    if rc == 0:
        res = {"ts": now(), "pending": parse_softwareupdate((out or "") + "\n" + (err or ""))}
    else:
        # 断网或超时等错误不覆盖为“无更新”，缩短到 1 小时后重试
        res = {"ts": now() - 86400 + 3600, "error": "timeout" if rc == 124 else ("rc=%d" % rc)}
    tmp = path + ".tmp"
    try:
        with io.open(tmp, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False)
        os.replace(tmp, path) if sys.version_info >= (3, 3) else os.rename(tmp, path)
    except OSError:
        _rm(tmp)


def mac_updates(cfg):
    """待安装的系统更新，每天查一次。查询要联网、可能要几十秒，放在后台线程里做，采集只读缓存，
    不拖慢上报，也不让平台拉取模式超时（2.52.7）。"""
    path = os.path.join(state_dir(cfg), "mac_updates.json")
    try:
        with io.open(path, encoding="utf-8") as f:
            cached = json.load(f)
    except (OSError, ValueError):
        cached = {}
    if not cfg.get("_no_bg") and now() - int(cached.get("ts", 0) or 0) >= 86400:
        with _UPD_LOCK:
            if not (_UPD_THREAD and _UPD_THREAD[0].is_alive()):
                t = threading.Thread(target=_mac_updates_refresh, args=(path,), name="mac-updates")
                t.daemon = True
                t.start()
                _UPD_THREAD[:] = [t]
    return cached


def mac_info(cfg):
    """电池、温控、机型与安全设置。全部只读，不需要“完全磁盘访问权限”，不采集序列号和 Wi-Fi 名称。"""
    info = {}
    rc, out, _ = run(["/usr/sbin/sysctl", "-n", "hw.model"], timeout=5)
    info["model"] = (out or "").strip()[:60]
    rc, out, _ = run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], timeout=5)
    info["chip"] = (out or "").strip()[:80]
    rc, out, _ = run(["/usr/bin/sw_vers", "-buildVersion"], timeout=5)
    info["build"] = (out or "").strip()[:20]
    rc, out, _ = run(["/usr/bin/pmset", "-g", "batt"], timeout=6)
    batt = parse_pmset_batt(out)
    if batt:
        rc, out, _ = run(["/usr/sbin/ioreg", "-rn", "AppleSmartBattery", "-w0"], timeout=8)
        batt.update(parse_battery_health(out))
        info["battery"] = batt
    rc, out, _ = run(["/usr/bin/pmset", "-g", "therm"], timeout=6)
    info["thermal"] = parse_pmset_therm(out)
    sec = {}
    sec["filevault"] = _onoff(_cmd_first_line(["/usr/bin/fdesetup", "status"]), ["filevault is on"], ["filevault is off"])
    sec["firewall"] = _onoff(_cmd_first_line(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]),
                             ["enabled", "state = 1", "state = 2"], ["disabled", "state = 0"])
    sec["sip"] = _onoff(_cmd_first_line(["/usr/bin/csrutil", "status"]), ["status: enabled"], ["status: disabled"])
    sec["gatekeeper"] = _onoff(_cmd_first_line(["/usr/sbin/spctl", "--status"]), ["assessments enabled"],
                               ["assessments disabled"])
    info["security"] = sec
    upd = mac_updates(cfg)
    if "pending" in upd:
        info["updates"] = {"count": len(upd["pending"]), "titles": upd["pending"][:10], "checked": upd.get("ts")}
    return info


def device_type():
    """laptop / desktop / server，平台据此决定离线是否按宕机告警。Mac 有内置电池即笔记本。"""
    if IS_MAC:
        rc, out, _ = run(["/usr/bin/pmset", "-g", "batt"], timeout=6)
        return "laptop" if parse_pmset_batt(out) else "desktop"
    if IS_WIN:
        try:
            reg = which("reg")
            if reg:
                rc, out, _ = run([reg, "query", r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
                                  "/v", "ProductType"], timeout=6)
                if rc == 0 and re.search(r"\bWINNT\b", out or "", re.I):
                    class SPS(ctypes.Structure):
                        _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                                    ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                                    ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
                    sps = SPS()
                    if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(sps)):
                        flag = sps.BatteryFlag & 0xFF
                        return "laptop" if flag not in (128, 255) else "desktop"
                    return "desktop"
        except Exception:
            pass
    return "server"


def collect(cfg=None):
    cfg = cfg or {}
    t0 = time.time()
    d = {"kind": "agent", "os": os_name(), "hostname": hostname(), "kernel": kernel(), "arch": arch(),
         "ip": primary_ip(), "agent": {"version": VERSION, "mode": cfg.get("mode") or "push",
                                       "interval": cfg.get("interval") or 300}}
    try:
        l1, l5, l15 = load_avg()
        d["load1"], d["load5"], d["load15"] = l1, l5, l15
        d["cpus"] = cpus()
        d["cpu_pct"] = cpu_pct()
        try:                                            # 2.50: 累计计数，平台据此算两次上报之间的平均使用率；2.52.7 起含 macOS / BSD
            d["cpu_ticks"] = list(cpu_times())
        except Exception:
            pass
        up = uptime_seconds()
        d["uptime_sec"] = up
        d["uptime"] = pretty_uptime(up)
        total, used, free, swap, swap_used = memory()
        d["mem_total"], d["mem_used"], d["mem_free"] = total, used, free
        d["mem_pct"] = pct(used, total)
        d["swap_total"], d["swap_used"] = swap, swap_used
        d["swap_pct"] = pct(swap_used, swap)
        if IS_MAC:
            d["mem_pressure"] = mac_mem_pressure()
        d["disks"] = disks()
        if d["disks"]:
            sysd = d["disks"][0]
            d["disk_total"], d["disk_used"], d["disk_pct"] = sysd.get("size"), sysd.get("used"), sysd.get("pct")
        else:
            d["disk_pct"] = "?"
        io = disk_io()
        if io:
            d["disk_io"] = io
        rx, tx, ifaces = net_counters()
        d["net_rx_bytes"], d["net_tx_bytes"] = rx, tx
        d["net_ifaces"] = ifaces
        d["tcp_est"] = tcp_established()
        d["procs"] = process_count()
        procs = list_processes()
        d["top_procs"] = top_processes(procs, (total, used, free))
        d["users"] = logged_in_users()
        d["services"] = running_services()
        d["failed_services"] = failed_services()
        d["ssh"] = ssh_state()
        ports = listening_ports(procs)
        d["ports"] = ports
        d["containers"] = containers()
        d["apps"] = discover_apps(procs, ports)
        d["databases"] = discover_databases(procs, ports, cfg)
        d["sqlite"] = discover_sqlite(cfg)
        d["watch"] = watch_states(cfg)
        d["reboot_pending"] = reboot_pending()
        d["stopped_auto"] = []
        d["device_type"] = device_type()
        if IS_MAC:
            try:
                d["mac"] = mac_info(cfg)
            except Exception as e:              # Mac 附加信息失败不影响基础指标
                d["mac"] = {"error": "%s: %s" % (type(e).__name__, e)}
    except Exception as e:
        d["collect_error"] = "%s: %s" % (type(e).__name__, e)
    d["collect_ms"] = int((time.time() - t0) * 1000)
    return d


# ------------------------------------------------------------------ 文件 / 容器日志
_LOG_LEVELS = {"trace": "debug", "debug": "debug", "verbose": "debug", "info": "info", "notice": "info",
               "warn": "warn", "warning": "warn", "err": "error", "error": "error", "exception": "error",
               "fatal": "crit", "critical": "crit", "crit": "crit", "alert": "crit", "emerg": "crit",
               "emergency": "crit", "panic": "crit"}
_LOG_LEVEL_RE = re.compile(r"(?i)(?:\b(?:level|severity)\s*[:=]\s*|\[|\b)(trace|debug|verbose|info|notice|warn|warning|"
                           r"err|error|exception|fatal|critical|crit|alert|emerg|emergency|panic)\b")
_DOCKER_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})\s+(.*)$")
_AGENT_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def detect_log_level(message):
    match = _LOG_LEVEL_RE.search(str(message or "")[:300])
    return _LOG_LEVELS.get(match.group(1).lower(), "info") if match else "info"


def _agent_target(target):
    """再次校验平台下发的规则，畸形规则不会触发文件读取或 Docker 命令。"""
    if not isinstance(target, dict) or not target.get("enabled", True):
        return None
    kind = str(target.get("kind") or "")
    name = str(target.get("name") or "").strip()[:61]
    if kind not in ("file", "container") or not name or len(name) > 60 or re.search(r"[\x00-\x1f/\\]", name):
        return None
    try:
        target_id = int(target.get("id", target.get("target_id")))
        max_lines = int(target.get("max_lines") or 200)
    except (TypeError, ValueError):
        return None
    if target_id <= 0:
        return None
    out = {"id": target_id, "name": name, "kind": kind, "max_lines": max(1, min(2000, max_lines)),
           "include": str(target.get("include") or "")[:200], "exclude": str(target.get("exclude") or "")[:200],
           "server_id": str(target.get("server_id") or "")[:64], "source": str(target.get("source") or "")[:64],
           "path": "", "container": ""}
    if kind == "file":
        path = str(target.get("path") or "").strip()
        if len(path) > 512 or not re.match(r"^(?:/|[A-Za-z]:[\\/]|\\\\)", path):
            return None
        if re.search(r"[\x00-\x1f\x7f<>\"'`|;&$*?]", path) or ".." in re.split(r"[\\/]+", path):
            return None
        out["path"] = path
    else:
        container = str(target.get("container") or "").strip()
        if not _AGENT_CONTAINER_RE.match(container):
            return None
        out["container"] = container
    try:
        if out["include"]:
            re.compile(out["include"])
        if out["exclude"]:
            re.compile(out["exclude"])
    except re.error:
        return None
    if not out["source"] and out["server_id"]:
        out["source"] = out["server_id"] + "/" + name
    return out


def _log_state_path(cfg):
    return os.path.join(state_dir(cfg), "log-state.json")


def load_log_state(cfg):
    try:
        with io.open(_log_state_path(cfg), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("targets"), dict):
            return data
    except (IOError, OSError, ValueError):
        pass
    return {"targets": {}}


def save_log_state(cfg, state):
    path = _log_state_path(cfg)
    tmp = path + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(state, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, path) if sys.version_info >= (3, 3) else os.rename(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except (IOError, OSError):
        pass


def _log_filters(target):
    include = re.compile(target["include"]) if target.get("include") else None
    exclude = re.compile(target["exclude"]) if target.get("exclude") else None
    return include, exclude


def _log_event(target, message, ts):
    attrs = {"container": target["container"]} if target["kind"] == "container" else {"path": target["path"]}
    return {"target_id": target["id"], "name": target["name"], "source": target.get("source") or "",
            "ts": int(ts), "level": detect_log_level(message), "message": message, "attrs": attrs}


def tail_file(target, state, byte_limit=LOG_FILE_MAX_BYTES, ts=None):
    """从持久化 offset 增量读取；inode 变化、截断或内容锚点变化时从头读。"""
    target = _agent_target(target)
    if target is None or byte_limit <= 0:
        return []
    state = state if isinstance(state, dict) else {}
    path = target["path"]
    try:
        f = open(path, "rb")
    except (IOError, OSError):
        return []
    events, consumed, read_lines = [], 0, 0
    try:
        info = os.fstat(f.fileno())
        identity = "%d:%d" % (getattr(info, "st_dev", 0), getattr(info, "st_ino", 0))
        size = int(info.st_size)
        try:
            offset = max(0, int(state.get("offset") or 0))
        except (TypeError, ValueError):
            offset = 0
        if (state.get("identity") and state.get("identity") != identity) or size < offset:
            offset = 0
        if offset and state.get("head"):
            sample_size = min(offset, 1024, size)
            f.seek(0)
            digest = hashlib.sha256(f.read(sample_size)).hexdigest()
            if digest != state.get("head"):
                offset = 0
        f.seek(offset)
        raw = f.read(min(int(byte_limit), LOG_FILE_MAX_BYTES))
        parts = raw.splitlines(True)
        include, exclude = _log_filters(target)
        stamp = int(ts or now())
        for part in parts:
            if read_lines >= target["max_lines"]:
                break
            read_lines += 1
            complete = part.endswith((b"\n", b"\r")) or offset + consumed + len(part) >= size
            if not complete and read_lines > 1:
                break
            consumed += len(part)
            message = part.rstrip(b"\r\n").decode("utf-8", "replace")
            if not message:
                continue
            if include and not include.search(message):
                continue
            if exclude and exclude.search(message):
                continue
            events.append(_log_event(target, message, stamp))
        new_offset = offset + consumed
        f.seek(0)
        head_size = min(new_offset, 1024, size)
        head = hashlib.sha256(f.read(head_size)).hexdigest() if head_size else ""
        state.update({"offset": new_offset, "identity": identity, "head": head, "_last_bytes": consumed})
    except (IOError, OSError):
        return []
    finally:
        f.close()
    return events


def _docker_timestamp(line, default):
    match = _DOCKER_TS_RE.match(line)
    if not match:
        return int(default), ""
    try:
        base = calendar.timegm(time.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S"))
        zone = match.group(2)
        offset = 0
        if zone != "Z":
            offset = (int(zone[1:3]) * 3600 + int(zone[-2:]) * 60) * (1 if zone[0] == "+" else -1)
        return int(base - offset), line[:match.start(3)].strip()
    except (ValueError, OverflowError):
        return int(default), ""


def tail_container(target, state, runner=None, byte_limit=LOG_FILE_MAX_BYTES, ts=None):
    """docker logs 只读采集；--since 可能重复返回边界行，因此另存内容摘要去重。"""
    target = _agent_target(target)
    if target is None or byte_limit <= 0:
        return []
    state = state if isinstance(state, dict) else {}
    include, exclude = _log_filters(target)
    runner = runner or run
    docker = which("docker") or "docker"
    cmd = [docker, "logs", "--timestamps"]
    since = str(state.get("since") or "")[:64]
    if since:
        cmd += ["--since", since]
    cmd += ["--tail", str(target["max_lines"]), target["container"]]
    rc, out, err = runner(cmd, timeout=20)
    if rc != 0:
        return []
    raw = str(out or "") + (("\n" + str(err)) if err else "")
    encoded = raw.encode("utf-8", "replace")
    if len(encoded) > byte_limit:
        encoded = encoded[-int(byte_limit):]
        raw = encoded.decode("utf-8", "replace")
        if "\n" in raw:
            raw = raw.split("\n", 1)[1]
    lines = raw.splitlines()[-target["max_lines"]:]
    stamp_now = int(ts or now())
    old_seen = [str(x) for x in (state.get("seen") or []) if isinstance(x, str)][-LOG_DOCKER_SEEN:]
    seen = set(old_seen)
    new_seen = []
    events = []
    for line in lines:
        if not line:
            continue
        digest = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
        stamp, timestamp = _docker_timestamp(line, stamp_now)
        if timestamp:
            state["since"] = timestamp
        if digest in seen:
            continue
        seen.add(digest)
        new_seen.append(digest)
        matched = _DOCKER_TS_RE.match(line)
        message = matched.group(3) if matched else line
        if include and not include.search(message):
            continue
        if exclude and exclude.search(message):
            continue
        events.append(_log_event(target, message, stamp))
    state["seen"] = (old_seen + new_seen)[-LOG_DOCKER_SEEN:]
    state["_last_bytes"] = min(len(encoded), int(byte_limit))
    return events


def collect_logs(cfg, targets=None, runner=None):
    """按平台规则采集一轮；无规则时不读文件、不执行任何命令，也不创建状态文件。"""
    rules = cfg.get("log_targets") if targets is None else targets
    if not isinstance(rules, list) or not rules:
        return []
    state = load_log_state(cfg)
    events, bytes_left = [], LOG_MAX_BYTES
    for raw_target in rules:
        if len(events) >= LOG_MAX_LINES or bytes_left <= 0:
            break
        target = _agent_target(raw_target)
        if target is None:
            continue
        target["max_lines"] = min(target["max_lines"], LOG_MAX_LINES - len(events))
        key = str(target["id"])
        target_state = state["targets"].get(key)
        if not isinstance(target_state, dict):
            target_state = {}
            state["targets"][key] = target_state
        target_state.pop("_last_bytes", None)
        if target["kind"] == "file":
            found = tail_file(target, target_state, byte_limit=min(LOG_FILE_MAX_BYTES, bytes_left))
        else:
            found = tail_container(target, target_state, runner=runner, byte_limit=min(LOG_FILE_MAX_BYTES, bytes_left))
        events.extend(found)
        used = int(target_state.pop("_last_bytes", 0) or 0)
        bytes_left = max(0, bytes_left - used)
    save_log_state(cfg, state)
    return events[:LOG_MAX_LINES]


# ------------------------------------------------------------------ 上报
RE_URL = re.compile(r"^https?://[A-Za-z0-9._:\[\]-]{3,200}(/[A-Za-z0-9._~/-]{0,100})?$")


def clean_urls(values, limit=5):
    """备用上报地址：http(s):// 开头，去掉末尾斜杠，去重，最多 limit 个。"""
    out = []
    for v in values or []:
        for u in str(v or "").split(","):
            u = u.strip().rstrip("/")
            if u and RE_URL.match(u) and u not in out:
                out.append(u)
    return out[:limit]


def mask_url(u):
    """隐藏 URL 中的用户名与口令（scheme://user:pass@host → scheme://***@host）。"""
    return re.sub(r"(https?://)[^/\s@]+@", r"\1***@", str(u or ""), flags=re.I)


def _http_json_request(url, payload, headers=None, timeout=25, insecure=False, ca_file="", proxy=""):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    h = {"Content-Type": "application/json", "User-Agent": "monitor-agent/" + VERSION,
         "Accept": "application/json"}
    h.update(headers or {})
    if len(body) > 1024:
        body = gzip.compress(body, 6)
        h["Content-Encoding"] = "gzip"
    req = urlrequest.Request(url, data=body, headers=h)
    ctx = None
    if url.lower().startswith("https"):
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if ca_file and os.path.isfile(ca_file):
            ctx.load_verify_locations(cafile=ca_file)
    try:
        if proxy:          # 2.52.7: 显式代理（direct = 不走任何代理）；不配置时沿用环境变量和 macOS 系统代理
            ph = urlrequest.ProxyHandler({} if proxy == "direct" else {"http": proxy, "https": proxy})
            opener = urlrequest.build_opener(ph, urlrequest.HTTPSHandler(context=ctx)) if ctx else urlrequest.build_opener(ph)
            r = opener.open(req, timeout=timeout)
        else:
            r = urlrequest.urlopen(req, timeout=timeout, context=ctx)
        raw = r.read(2 * 1024 * 1024)
        return r.status if hasattr(r, "status") else r.getcode(), raw
    except urlerror.HTTPError as e:
        raw = b""
        try:
            raw = e.read(8192)
        except Exception:
            pass
        return e.code, raw
    except urlerror.URLError as e:
        return 0, mask_url(getattr(e, "reason", e)).encode("utf-8", "replace")
    except Exception as e:
        return 0, mask_url("%s: %s" % (type(e).__name__, e)).encode("utf-8", "replace")


def _json_or_text(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"error": raw.decode("utf-8", "replace")[:300]}


def auth_header(cfg):
    return {"Authorization": "Bearer %s.%s" % (cfg["agent_id"], cfg["secret"])}


def server_candidates(cfg):
    """上报地址的尝试顺序：上次连通的地址、主地址、安装时本地指定的备用地址、平台下发的备用地址（2.52.7）。"""
    return clean_urls([cfg.get("_active_url"), cfg.get("server_url")]
                      + list(cfg.get("local_server_urls") or [])
                      + list(cfg.get("server_urls") or []), limit=7)


def _reached(code):
    """连到了平台（含 4xx 业务错误）；0 = 网络不通，502 / 503 / 504 = 代理或网关后面的平台不可用，换下一个地址。"""
    return code != 0 and code not in (502, 503, 504)


def post_platform(cfg, path, payload, timeout=30):
    """依次尝试各个上报地址，记住连通的那个，下次先用它。内网地址不通时自动改用公网地址，反之亦然。"""
    code, raw = 0, b"no server"
    for base in server_candidates(cfg):
        code, raw = _http_json_request(base + path, payload, headers=auth_header(cfg), timeout=timeout,
                                       insecure=bool(cfg.get("insecure")), ca_file=cfg.get("ca_file") or "",
                                       proxy=cfg.get("proxy") or "")
        if _reached(code):
            if cfg.get("_active_url") != base:
                if cfg.get("_active_url"):
                    print("上报地址切换为 %s" % base, flush=True)
                cfg["_active_url"] = base
                if cfg.get("_path"):                     # 记下来，重启后先用它；status 也能看到
                    try:
                        save_config(cfg["_path"], cfg)
                    except OSError:
                        pass
            return code, raw
    return code, raw


def send_report(cfg, payload):
    code, raw = post_platform(cfg, "/api/agent/report", payload)
    return code, _json_or_text(raw)


def fetch_config(cfg):
    """POST /api/agent/config；与上报共用 TLS、Bearer 鉴权和 JSON/gzip 实现。"""
    payload = {"agent_id": cfg["agent_id"], "ts": now(), "version": VERSION}
    code, raw = post_platform(cfg, "/api/agent/config", payload)
    return code, _json_or_text(raw)


def spool_save(cfg, payload):
    d = os.path.join(state_dir(cfg), "spool")
    if not os.path.isdir(d):
        try:
            os.makedirs(d)
        except OSError:
            return
    files = sorted(x for x in os.listdir(d) if x.endswith(".json.gz"))
    while len(files) >= 200:
        try:
            os.remove(os.path.join(d, files.pop(0)))
        except OSError:
            break
    name = os.path.join(d, "%d-%s.json.gz" % (int(payload.get("ts") or now()), cfg["agent_id"][:6]))
    try:
        with gzip.open(name, "wb") as f:
            f.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        try:
            os.chmod(name, 0o600)
        except OSError:
            pass
    except (IOError, OSError):
        pass


def spool_list(cfg):
    d = os.path.join(state_dir(cfg), "spool")
    if not os.path.isdir(d):
        return []
    return sorted(os.path.join(d, x) for x in os.listdir(d) if x.endswith(".json.gz"))


def spool_flush(cfg, limit=3):
    sent = 0
    for path in spool_list(cfg)[:limit]:
        try:
            with gzip.open(path, "rb") as f:
                payload = json.loads(f.read().decode("utf-8"))
        except Exception:
            try:
                os.remove(path)
            except OSError:
                pass
            continue
        code, body = send_report(cfg, payload)
        if code == 200:
            sent += 1
            try:
                os.remove(path)
            except OSError:
                pass
        elif code in (401, 403, 410):
            print("上报被拒绝：%s" % (body.get("error") or code), flush=True)
            return sent
        else:
            break
    return sent


def write_last(cfg, ok, message):
    path = os.path.join(state_dir(cfg), "last.json")
    try:
        with io.open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"ts": now(), "ok": ok, "message": message}, ensure_ascii=False))
        os.chmod(path, 0o600)
    except (IOError, OSError):
        pass


def read_last(cfg):
    try:
        with io.open(os.path.join(state_dir(cfg), "last.json"), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def apply_server_config(cfg, body):
    """把平台返回的上报周期和关注清单更新到本地配置（只有这几项，其他以本地为准）。"""
    changed = False
    iv = body.get("interval")
    if isinstance(iv, int) and MIN_INTERVAL <= iv <= MAX_INTERVAL and iv != cfg.get("interval"):
        cfg["interval"] = iv
        changed = True
    w = body.get("watch")
    if isinstance(w, dict) and w != cfg.get("watch"):
        cfg["watch"] = {"services": [str(x)[:120] for x in (w.get("services") or [])][:50],
                        "containers": [str(x)[:120] for x in (w.get("containers") or [])][:50]}
        changed = True
    raw_targets = body.get("log_targets")
    if raw_targets is None and isinstance(body.get("logs"), list):
        raw_targets = body.get("logs")
    if isinstance(raw_targets, list):
        targets = []
        for raw in raw_targets[:100]:
            target = _agent_target(raw)
            if target is not None:
                targets.append(target)
        if targets != cfg.get("log_targets", []):
            cfg["log_targets"] = targets
            changed = True
    if isinstance(body.get("server_urls"), list):          # 2.52.7: 平台下发的备用上报地址
        alts = [u for u in clean_urls(body["server_urls"]) if u != (cfg.get("server_url") or "").rstrip("/")]
        if alts != (cfg.get("server_urls") or []):
            cfg["server_urls"] = alts
            changed = True
    if changed:
        save_config(cfg.get("_path") or default_config_path(), cfg)
    return changed


def cmd_run(cfg_path):
    cfg = load_config(cfg_path)
    cfg["_path"] = cfg_path or default_config_path()
    if (cfg.get("mode") or "push") == "pull":
        return serve_pull(cfg)
    interval = clip(int(cfg.get("interval") or 300), MIN_INTERVAL, MAX_INTERVAL)
    print("监控 Agent %s 已启动：推送模式，每 %d 秒上报；平台 %s" % (VERSION, interval, cfg["server_url"]), flush=True)
    try:
        code, body = fetch_config(cfg)                  # 启动即同步日志规则，无需等首轮上报结束
        if code == 200:
            apply_server_config(cfg, body)
            interval = clip(int(cfg.get("interval") or interval), MIN_INTERVAL, MAX_INTERVAL)
    except Exception as e:
        print("配置同步失败，将沿用本地规则：%s" % e, flush=True)
    failures = 0
    while True:
        started = time.time()
        try:
            cfg = load_config(cfg_path)
            cfg["_path"] = cfg_path or default_config_path()
            spool_flush(cfg)
            data = collect(cfg)
            logs = collect_logs(cfg)
            payload = {"agent_id": cfg["agent_id"], "ts": now(), "version": VERSION,
                       "hostname": data.get("hostname"), "os": data.get("os"), "arch": data.get("arch"),
                       "kernel": data.get("kernel"), "data": data, "logs": logs}
            code, body = send_report(cfg, payload)
            if code == 200:
                failures = 0
                write_last(cfg, True, "上报成功")
                apply_server_config(cfg, body)
                interval = clip(int(cfg.get("interval") or interval), MIN_INTERVAL, MAX_INTERVAL)
                if body.get("stored") is False:
                    print("已上报（平台按去重规则未重复入库）", flush=True)
            elif code in (401, 403, 410):
                write_last(cfg, False, body.get("error") or str(code))
                print("上报被拒绝：%s。请检查 Agent 是否已吊销，必要时重新生成接入令牌并安装。" %
                      (body.get("error") or code), flush=True)
            else:
                failures += 1
                msg = body.get("error") or str(code) or "网络不可达"
                write_last(cfg, False, msg)
                spool_save(cfg, payload)
                print("上报失败（第 %d 次）：%s，已本地暂存，下一轮重试" % (failures, msg), flush=True)
        except KeyboardInterrupt:
            print("已停止", flush=True)
            return 0
        except Exception as e:
            print("采集或上报出错：%s: %s" % (type(e).__name__, e), flush=True)
        elapsed = time.time() - started
        time.sleep(max(5, interval - elapsed))


# ------------------------------------------------------------------ 拉取模式
_CACHE = {"ts": 0, "data": None}


def serve_pull(cfg):
    port = clip(int(cfg.get("pull_port") or 9100), 1024, 65535)
    secret = "%s.%s" % (cfg["agent_id"], cfg["secret"])

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "monitor-agent/" + VERSION
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json; charset=utf-8", gz=False):
            if isinstance(body, dict):
                body = json.dumps(body, ensure_ascii=False).encode("utf-8")
            if gz and len(body) > 1024:
                body = gzip.compress(body, 5)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if gz and len(body) > 1024:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/health":
                return self._send(200, {"ok": True, "version": VERSION, "hostname": hostname()})
            if path != "/metrics":
                return self._send(404, {"error": "not found"})
            got = self.headers.get("Authorization") or ""
            if not got.lower().startswith("bearer ") or not hmac.compare_digest(got[7:].strip(), secret):
                return self._send(401, {"error": "unauthorized"})
            if _CACHE["data"] is None or time.time() - _CACHE["ts"] > 5:
                cfg2 = load_config(cfg.get("_path"))
                cfg2["_path"] = cfg.get("_path")
                _CACHE["data"] = collect(cfg2)
                _CACHE["ts"] = time.time()
            body = {"agent_id": cfg["agent_id"], "ts": now(), "version": VERSION, "data": _CACHE["data"]}
            accept = (self.headers.get("Accept-Encoding") or "").lower()
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            return self._send(200, raw, gz=("gzip" in accept))

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    httpd = Server(("0.0.0.0", port), Handler)
    cert, key = cfg.get("tls_cert"), cfg.get("tls_key")
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            print("监控 Agent %s：拉取模式（HTTPS :%d）" % (VERSION, port), flush=True)
        except Exception as e:
            print("加载证书失败，退回 HTTP：%s" % e, flush=True)
    if not (cert and key):
        print("监控 Agent %s：拉取模式（HTTP :%d），请只在可信网络或 VPN 内使用；"
              "平台地址 %s" % (VERSION, port, cfg["server_url"]), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


# ------------------------------------------------------------------ 服务安装
def _unit_linux(cfg_path, user=""):
    return """[Unit]
Description=Server Monitor Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
%sExecStart=%s %s --config %s run
Restart=always
RestartSec=15
Nice=10
# 只读采集：不监听端口（推送模式），不修改被监控的系统
ProtectHome=read-only
NoNewPrivileges=no

[Install]
WantedBy=multi-user.target
""" % (("User=%s\n" % user) if user else "", sys.executable, os.path.abspath(__file__), cfg_path)


def install_service(cfg_path, user=""):
    cfg_path = cfg_path or default_config_path()
    py = sys.executable
    script = os.path.abspath(__file__)
    if IS_WIN:
        cmd = '"%s" "%s" --config "%s" run' % (py.replace("python.exe", "pythonw.exe"), script, cfg_path)
        rc, out, err = run(["schtasks", "/Create", "/TN", "MonitorAgent", "/TR", cmd, "/SC", "ONSTART",
                            "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"], timeout=30)
        if rc != 0:
            return False, (err or out).strip()[:300]
        run(["schtasks", "/Run", "/TN", "MonitorAgent"], timeout=20)
        return True, "已创建计划任务 MonitorAgent（开机启动，SYSTEM 账号）"
    if IS_LINUX and (os.path.isdir("/run/systemd/system") or os.path.exists("/etc/systemd/system")):
        unit = "/etc/systemd/system/%s.service" % SERVICE_NAME
        with io.open(unit, "w", encoding="utf-8") as f:
            f.write(_unit_linux(cfg_path, user))
        run(["systemctl", "daemon-reload"], timeout=30)
        run(["systemctl", "enable", SERVICE_NAME], timeout=30)
        rc, out, err = run(["systemctl", "restart", SERVICE_NAME], timeout=60)
        if rc != 0:
            return False, (err or out).strip()[:300]
        return True, "已安装并启动 systemd 服务 %s" % SERVICE_NAME
    if IS_LINUX:
        init = "/etc/init.d/%s" % SERVICE_NAME
        body = """#!/sbin/openrc-run
name="monitor-agent"
description="Server Monitor Agent"
command="%s"
command_args="%s --config %s run"
command_user="%s"
command_background=true
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/monitor-agent.log"
error_log="/var/log/monitor-agent.log"
depend() { need net; after firewall; }
""" % (py, script, cfg_path, user or "root")
        with io.open(init, "w", encoding="utf-8") as f:
            f.write(body)
        os.chmod(init, 0o755)
        run(["rc-update", "add", SERVICE_NAME, "default"], timeout=30)
        rc, out, err = run(["rc-service", SERVICE_NAME, "restart"], timeout=60)
        return rc == 0, (out or err).strip()[:300] or "已安装 OpenRC 服务"
    if IS_OPENBSD:
        return _install_openbsd(py, script, cfg_path, user)
    if IS_NETBSD:
        return _install_netbsd(py, script, cfg_path, user)
    if IS_SUN:
        return _install_smf(py, script, cfg_path, user)
    if IS_AIX:
        return _install_aix(py, script, cfg_path, user)
    if IS_BSD and not IS_MAC:
        init = "/usr/local/etc/rc.d/monitor_agent"
        uflag = ('-u "%s" ' % user) if (user and user != "root") else ""
        body = """#!/bin/sh
# PROVIDE: monitor_agent
# REQUIRE: NETWORKING
# KEYWORD: shutdown
. /etc/rc.subr
name="monitor_agent"
rcvar="monitor_agent_enable"
pidfile="/var/run/monitor_agent.pid"
command="/usr/sbin/daemon"
command_args="-f -p ${pidfile} %s-o /var/log/monitor-agent.log %s %s --config %s run"
procname="%s"
load_rc_config $name
: ${monitor_agent_enable:="YES"}
run_rc_command "$1"
""" % (uflag, py, script, cfg_path, py)
        with io.open(init, "w", encoding="utf-8") as f:
            f.write(body)
        os.chmod(init, 0o755)
        run(["sysrc", "monitor_agent_enable=YES"], timeout=20)
        rc, out, err = run(["service", "monitor_agent", "restart"], timeout=60)
        return rc == 0, (out or err).strip()[:300] or "已安装 rc.d 服务"
    if IS_MAC:
        plist = "/Library/LaunchDaemons/com.monitor.agent.plist"
        user_xml = ("  <key>UserName</key><string>%s</string>\n" % _xml(user)) if (user and user != "root") else ""
        body = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.monitor.agent</string>
%s  <key>ProgramArguments</key><array><string>%s</string><string>%s</string><string>--config</string><string>%s</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
""" % (user_xml, _xml(py), _xml(script), _xml(cfg_path))
        with io.open(plist, "w", encoding="utf-8") as f:
            f.write(body)
        run(["launchctl", "unload", plist], timeout=20)
        rc, out, err = run(["launchctl", "load", plist], timeout=30)
        return rc == 0, (out or err).strip()[:300] or "已安装 launchd 服务"
    return False, "无法识别系统，请用 run 命令自行拉起"


def _write_exec(path, body):
    with io.open(path, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(path, 0o755)


def _install_openbsd(py, script, cfg_path, user=""):
    uline = ('daemon_user="%s"\n' % user) if (user and user != "root") else ""
    _write_exec("/etc/rc.d/monitor_agent", """#!/bin/ksh
daemon="%s"
daemon_flags="%s --config %s run"
%s. /etc/rc.d/rc.subr
rc_bg=YES
rc_reload=NO
rc_cmd $1
""" % (py, script, cfg_path, uline))
    run(["rcctl", "enable", "monitor_agent"], timeout=20)
    rc, out, err = run(["rcctl", "restart", "monitor_agent"], timeout=60)
    return rc == 0, (out or err).strip()[:300] or "已安装 rcctl 服务 monitor_agent"


def _install_netbsd(py, script, cfg_path, user=""):
    uline = ('monitor_agent_user="%s"\n' % user) if (user and user != "root") else ""
    _write_exec("/etc/rc.d/monitor_agent", """#!/bin/sh
# PROVIDE: monitor_agent
# REQUIRE: NETWORKING
$_rc_subr_loaded . /etc/rc.subr
name="monitor_agent"
rcvar=$name
command_interpreter="%s"
command="%s"
command_args="--config %s run >>/var/log/monitor-agent.log 2>&1 &"
%sload_rc_config $name
run_rc_command "$1"
""" % (py, script, cfg_path, uline))
    conf = read_file("/etc/rc.conf", 200000)
    if not re.search(r"^monitor_agent=", conf, re.M):
        with io.open("/etc/rc.conf", "a", encoding="utf-8") as f:
            f.write("\nmonitor_agent=YES\n")
    rc, out, err = run(["/etc/rc.d/monitor_agent", "restart"], timeout=60)
    return rc == 0, (out or err).strip()[:300] or "已安装 rc.d 服务 monitor_agent"


SMF_FMRI = "svc:/site/monitor-agent:default"
SMF_MANIFEST = "/var/svc/manifest/site/monitor-agent.xml"


def _xml(v):
    return v.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def _install_smf(py, script, cfg_path, user=""):
    """Solaris / illumos：SMF 清单，duration=child（进程退出后由 SMF 自动拉起），日志在 /var/svc/log/。"""
    if not os.path.isdir(os.path.dirname(SMF_MANIFEST)):
        os.makedirs(os.path.dirname(SMF_MANIFEST))
    ctx_xml = ('    <method_context><method_credential user="%s"/></method_context>\n' % _xml(user)) if (user and user != "root") else ""
    body = """<?xml version="1.0"?>
<!DOCTYPE service_bundle SYSTEM "/usr/share/lib/xml/dtd/service_bundle.dtd.1">
<service_bundle type="manifest" name="monitor-agent">
  <service name="site/monitor-agent" type="service" version="1">
    <create_default_instance enabled="true"/>
    <single_instance/>
    <dependency name="network" grouping="require_all" restart_on="none" type="service">
      <service_fmri value="svc:/milestone/network:default"/>
    </dependency>
%s    <exec_method type="method" name="start" exec="&quot;%s&quot; &quot;%s&quot; --config &quot;%s&quot; run" timeout_seconds="60"/>
    <exec_method type="method" name="stop" exec=":kill" timeout_seconds="60"/>
    <property_group name="startd" type="framework">
      <propval name="duration" type="astring" value="child"/>
    </property_group>
    <stability value="Unstable"/>
  </service>
</service_bundle>
""" % (ctx_xml, _xml(py), _xml(script), _xml(cfg_path))
    with io.open(SMF_MANIFEST, "w", encoding="utf-8") as f:
        f.write(body)
    rc, out, err = run(["/usr/sbin/svccfg", "import", SMF_MANIFEST], timeout=60)
    if rc != 0:
        return False, (err or out).strip()[:300]
    run(["/usr/sbin/svcadm", "enable", SMF_FMRI], timeout=30)
    rc, out, err = run(["/usr/sbin/svcadm", "restart", SMF_FMRI], timeout=30)
    return rc == 0, (out or err).strip()[:300] or "已安装 SMF 服务 site/monitor-agent"


def _install_aix(py, script, cfg_path, user=""):
    """AIX（未实机验证）：注册为 SRC 子系统，异常退出自动重启；inittab 开机启动。"""
    uid = "0"
    if user and user != "root":
        try:
            import pwd
            uid = str(pwd.getpwnam(user).pw_uid)
        except Exception:
            uid = "0"
    run(["/usr/bin/stopsrc", "-s", "monitor_agent"], timeout=30)
    run(["/usr/bin/rmssys", "-s", "monitor_agent"], timeout=30)
    rc, out, err = run(["/usr/bin/mkssys", "-s", "monitor_agent", "-p", py, "-a", "%s --config %s run" % (script, cfg_path),
                        "-u", uid, "-S", "-n", "15", "-f", "9", "-R", "-o", "/var/log/monitor-agent.log",
                        "-e", "/var/log/monitor-agent.log"], timeout=30)
    if rc != 0:
        return False, (err or out).strip()[:300]
    rc0, _, _ = run(["/usr/sbin/lsitab", "monitor_agent"], timeout=10)
    if rc0 != 0:
        run(["/usr/sbin/mkitab", "monitor_agent:2:once:/usr/bin/startsrc -s monitor_agent >/dev/console 2>&1"], timeout=10)
    rc, out, err = run(["/usr/bin/startsrc", "-s", "monitor_agent"], timeout=30)
    return rc == 0, (out or err).strip()[:300] or "已注册 SRC 子系统 monitor_agent"


def uninstall_service():
    if IS_OPENBSD and os.path.exists("/etc/rc.d/monitor_agent"):
        run(["rcctl", "stop", "monitor_agent"], timeout=40)
        run(["rcctl", "disable", "monitor_agent"], timeout=20)
        _rm("/etc/rc.d/monitor_agent")
        return True, "已停止并删除 rcctl 服务"
    if IS_NETBSD and os.path.exists("/etc/rc.d/monitor_agent"):
        run(["/etc/rc.d/monitor_agent", "stop"], timeout=40)
        _rm("/etc/rc.d/monitor_agent")
        conf = read_file("/etc/rc.conf", 200000)
        if re.search(r"^monitor_agent=", conf, re.M):
            with io.open("/etc/rc.conf", "w", encoding="utf-8") as f:
                f.write(re.sub(r"^monitor_agent=.*\n?", "", conf, flags=re.M))
        return True, "已停止并删除 rc.d 服务"
    if IS_SUN and os.path.exists(SMF_MANIFEST):
        run(["/usr/sbin/svcadm", "disable", "-s", SMF_FMRI], timeout=60)
        run(["/usr/sbin/svccfg", "delete", "site/monitor-agent"], timeout=30)
        _rm(SMF_MANIFEST)
        return True, "已停止并删除 SMF 服务"
    if IS_AIX:
        rc, _, _ = run(["/usr/bin/lssrc", "-s", "monitor_agent"], timeout=10)
        if rc == 0:
            run(["/usr/bin/stopsrc", "-s", "monitor_agent"], timeout=30)
            run(["/usr/bin/rmssys", "-s", "monitor_agent"], timeout=30)
            run(["/usr/sbin/rmitab", "monitor_agent"], timeout=10)
            return True, "已停止并删除 SRC 子系统"
    if IS_WIN:
        run(["schtasks", "/End", "/TN", "MonitorAgent"], timeout=20)
        rc, out, err = run(["schtasks", "/Delete", "/TN", "MonitorAgent", "/F"], timeout=20)
        return rc == 0, (out or err).strip()[:300]
    if IS_LINUX and os.path.exists("/etc/systemd/system/%s.service" % SERVICE_NAME):
        run(["systemctl", "stop", SERVICE_NAME], timeout=40)
        run(["systemctl", "disable", SERVICE_NAME], timeout=30)
        try:
            os.remove("/etc/systemd/system/%s.service" % SERVICE_NAME)
        except OSError:
            pass
        run(["systemctl", "daemon-reload"], timeout=20)
        return True, "已停止并删除 systemd 服务"
    if IS_LINUX and os.path.exists("/etc/init.d/%s" % SERVICE_NAME):
        run(["rc-service", SERVICE_NAME, "stop"], timeout=40)
        run(["rc-update", "del", SERVICE_NAME, "default"], timeout=20)
        try:
            os.remove("/etc/init.d/%s" % SERVICE_NAME)
        except OSError:
            pass
        return True, "已停止并删除 OpenRC 服务"
    if IS_BSD and not IS_MAC and os.path.exists("/usr/local/etc/rc.d/monitor_agent"):
        run(["service", "monitor_agent", "stop"], timeout=40)
        run(["sysrc", "monitor_agent_enable=NO"], timeout=20)
        try:
            os.remove("/usr/local/etc/rc.d/monitor_agent")
        except OSError:
            pass
        return True, "已停止并删除 rc.d 服务"
    if IS_MAC and os.path.exists("/Library/LaunchDaemons/com.monitor.agent.plist"):
        run(["launchctl", "unload", "/Library/LaunchDaemons/com.monitor.agent.plist"], timeout=30)
        try:
            os.remove("/Library/LaunchDaemons/com.monitor.agent.plist")
        except OSError:
            pass
        return True, "已停止并删除 launchd 服务"
    return False, "没有找到已安装的服务"


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass


# ------------------------------------------------------------------ 命令行
def cmd_enroll(args):
    server = (args.server or "").strip().rstrip("/")
    if not RE_URL.match(server):
        raise SystemExit("--server 需要完整地址，如 https://monitor.example.com")
    if not re.match(r"^agt_[A-Za-z0-9_-]{20,80}$", args.token or ""):
        raise SystemExit("--token 格式不正确，请从控制台“监控 Agent”页复制完整命令")
    mode = args.mode if args.mode in ("push", "pull") else "push"
    payload = identity()
    payload.update({"token": args.token, "mode": mode, "pull_port": clip(args.pull_port, 1024, 65535)})
    alts = [u for u in clean_urls(args.server_alt or []) if u != server]
    proxy = (args.proxy or "").strip()
    if proxy and proxy != "direct" and not re.match(r"^https?://[^\s]{3,200}$", proxy):
        raise SystemExit("--proxy 需要完整地址，如 http://proxy.example.com:3128，或 direct 表示不走代理")
    code, raw, reached_base = 0, b"", ""
    for base in [server] + alts:                         # 注册时也按顺序尝试，哪个通用哪个
        code, raw = _http_json_request(base + "/api/agent/enroll", payload, timeout=30, insecure=args.insecure,
                                       ca_file=args.ca_file or "", proxy=proxy)
        if _reached(code):
            reached_base = base
            break
    body = _json_or_text(raw)
    if code != 200:
        raise SystemExit("接入失败（%s）：%s" % (code, body.get("error") or raw[:200]))
    cfg_path = args.config or default_config_path()
    cfg = {"server_url": server, "agent_id": body["agent_id"], "secret": body["secret"], "server_id": body.get("server_id") or "",
           "mode": mode, "interval": clip(args.interval or body.get("interval") or 300, MIN_INTERVAL, MAX_INTERVAL),
           "pull_port": clip(args.pull_port, 1024, 65535), "insecure": bool(args.insecure),
           "watch": body.get("watch") or {"services": [], "containers": []},
           "log_targets": body.get("log_targets") or [],
           "state_dir": args.state_dir or default_state_dir(), "databases": []}
    if args.ca_file:
        cfg["ca_file"] = args.ca_file
    srv_alts = [u for u in clean_urls(body.get("server_urls") or []) if u != server]
    local_alts = [u for u in alts if u not in srv_alts]
    if local_alts:
        cfg["local_server_urls"] = local_alts
    if srv_alts:
        cfg["server_urls"] = srv_alts
    if reached_base and reached_base != server:
        cfg["_active_url"] = reached_base
    if proxy:
        cfg["proxy"] = proxy
    save_config(cfg_path, cfg)
    print("接入成功：")
    print("  监控对象   %s（%s）" % (body.get("name"), body.get("server_id")))
    print("  配置文件   %s（权限 600）" % cfg_path)
    print("  上报方式   %s，每 %d 秒" % ("平台拉取（监听 %d）" % cfg["pull_port"] if mode == "pull" else "主动推送",
                                   cfg["interval"]))
    if args.no_service:
        print("未安装开机服务，可手动运行：\n  %s %s --config %s run" % (sys.executable, os.path.abspath(__file__), cfg_path))
        return 0
    ok, msg = install_service(cfg_path, args.user)
    print(("  开机服务   " + msg) if ok else ("  开机服务未安装：" + msg))
    if not ok:
        print("  可手动运行：%s %s --config %s run" % (sys.executable, os.path.abspath(__file__), cfg_path))
        return 1
    return 0


def cmd_once(args):
    cfg = load_config(args.config)
    cfg["_path"] = args.config or default_config_path()
    cfg["_no_bg"] = True
    data = collect(cfg)
    if not args.push:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    logs = collect_logs(cfg)
    payload = {"agent_id": cfg["agent_id"], "ts": now(), "version": VERSION,
               "hostname": data.get("hostname"), "os": data.get("os"), "arch": data.get("arch"),
               "kernel": data.get("kernel"), "data": data, "logs": logs}
    code, body = send_report(cfg, payload)
    if code == 200:
        apply_server_config(cfg, body)
    elif code not in (401, 403, 410):
        spool_save(cfg, payload)
    print("上报结果：%s %s" % (code, body.get("error") or body.get("stored", "")))
    return 0 if code == 200 else 1


def cmd_discover(args):
    cfg = {}
    try:
        cfg = load_config(args.config)
    except SystemExit:
        pass
    procs = list_processes()
    ports = listening_ports(procs)
    apps = discover_apps(procs, ports)
    dbs = discover_databases(procs, ports, cfg)
    sqlite_files = discover_sqlite(cfg)
    if args.json:
        print(json.dumps({"apps": apps, "databases": dbs, "sqlite": sqlite_files, "ports": ports[:100]},
                         ensure_ascii=False, indent=2))
        return 0
    print("应用：")
    for a in apps:
        print("  %-14s %-10s 端口 %-6s 进程 %s" % (a["name"], a["version"] or "-", a["port"] or "-", a["proc"]))
    if not apps:
        print("  没有识别到常见应用")
    print("数据库：")
    for d in dbs:
        print("  %-12s 端口 %-6s 版本 %-12s 认证 %-9s %s" % (
            d["label"], d["port"], d["version"] or "-", d["auth"] or "-",
            "" if d.get("ok") else (d.get("error") or "")))
    if not dbs:
        print("  没有识别到数据库")
    print("SQLite 文件：")
    for d in sqlite_files:
        print("  %-60s %8.1f MB  表 %-4s %s" % (d["path"], d["size"] / 1048576.0, d["tables"] or "-",
                                                d["error"] or ("正常" if d["ok"] else "")))
    if not sqlite_files:
        print("  没有找到 SQLite 文件")
    return 0


def cmd_status(args):
    cfg = load_config(args.config)
    last = read_last(cfg)
    print("监控 Agent %s" % VERSION)
    print("  平台       %s" % cfg["server_url"])
    alts = [u for u in clean_urls(list(cfg.get("local_server_urls") or []) + list(cfg.get("server_urls") or []))
            if u != (cfg.get("server_url") or "").rstrip("/")]
    if alts:
        print("  备用地址   %s" % "、".join(alts))
    if cfg.get("_active_url") and cfg["_active_url"] != cfg["server_url"]:
        print("  上次连通   %s" % cfg["_active_url"])
    if cfg.get("proxy"):
        print("  代理       %s" % mask_url(cfg["proxy"]))
    print("  监控对象   %s" % cfg["agent_id"])
    print("  方式       %s，每 %d 秒" % ("平台拉取 :%d" % cfg.get("pull_port", 9100)
                                        if (cfg.get("mode") or "push") == "pull" else "主动推送", cfg.get("interval", 300)))
    print("  配置文件   %s" % (args.config or default_config_path()))
    print("  待补发     %d 条" % len(spool_list(cfg)))
    if last:
        print("  最近上报   %s %s（%s）" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last.get("ts") or 0)),
                                          "成功" if last.get("ok") else "失败", last.get("message") or ""))
    else:
        print("  最近上报   -")
    print("  系统       %s / %s / Python %s" % (os_name(), arch(), platform.python_version()))
    return 0


def cmd_install(args):
    cfg = load_config(args.config)
    del cfg
    ok, msg = install_service(args.config or default_config_path(), args.user)
    print(msg)
    return 0 if ok else 1


def cmd_uninstall(args):
    ok, msg = uninstall_service()
    print(msg)
    return 0 if ok else 1


def utf8_stdio():
    """2.52.8: Python 3.6 在没有设置语言环境（C / POSIX，常见于开机服务、精简系统、cron）时标准输出是 ASCII，
    打印中文会 UnicodeEncodeError 直接退出；3.7 起会自动按 UTF-8 处理。这里统一改成 UTF-8，写不出的字符用替代符。
    Windows 保留原编码，只改为不报错。"""
    for name in ("stdout", "stderr"):
        s = getattr(sys, name, None)
        if s is None or not hasattr(s, "buffer"):
            continue
        enc = (getattr(s, "encoding", "") or "").lower().replace("-", "").replace("_", "")
        if enc == "utf8":
            continue
        target_enc = s.encoding if (os.name == "nt" and s.encoding) else "utf-8"
        try:
            if hasattr(s, "reconfigure"):
                s.reconfigure(encoding=target_enc, errors="replace", line_buffering=True)
                continue
            s.flush()
            raw = s.detach()
            setattr(sys, name, io.TextIOWrapper(raw, encoding=target_enc, errors="replace", line_buffering=True))
        except Exception:  # noqa: BLE001
            pass


def main(argv=None):
    utf8_stdio()
    ap = argparse.ArgumentParser(description="服务器监控 Agent")
    ap.add_argument("--config", default="", help="配置文件路径，默认 %s" % default_config_path())
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("enroll", help="用接入令牌注册并安装开机服务")
    p.add_argument("--server", required=True)
    p.add_argument("--token", required=True)
    p.add_argument("--mode", default="push", choices=("push", "pull"))
    p.add_argument("--interval", type=int, default=0)
    p.add_argument("--pull-port", dest="pull_port", type=int, default=9100)
    p.add_argument("--state-dir", dest="state_dir", default="")
    p.add_argument("--ca-file", dest="ca_file", default="")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--server-alt", dest="server_alt", action="append", default=[],
                   help="备用上报地址（可多次指定或用逗号分隔），主地址不通时自动改用")
    p.add_argument("--proxy", default="", help="HTTP 代理，如 http://proxy:3128；direct = 不走代理；默认沿用环境变量与系统代理")
    p.add_argument("--no-service", action="store_true")
    p.add_argument("--user", default="", help="以哪个账号运行服务（默认 root / SYSTEM）")
    p.set_defaults(func=cmd_enroll)

    p = sub.add_parser("run", help="常驻采集并上报")
    p.set_defaults(func=lambda a: cmd_run(a.config))

    p = sub.add_parser("once", help="采集一次，打印 JSON 或立即上报")
    p.add_argument("--push", action="store_true")
    p.set_defaults(func=cmd_once)

    p = sub.add_parser("discover", help="列出识别到的应用与数据库")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("status", help="查看配置与最近上报")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("install-service", help="安装开机服务")
    p.add_argument("--user", default="")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("uninstall-service", help="停止并删除开机服务")
    p.set_defaults(func=cmd_uninstall)

    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
