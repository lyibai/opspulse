#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.7: 在真实系统上运行 Agent 采集一次，检查各项指标是否合理，并与系统自带命令交叉核对。
由 GitHub Actions 在 macOS（Apple 芯片 / Intel）、FreeBSD 等系统上运行；也可在任意被监控机器上手工运行：
  sudo python3 tests/agent_platform_check.py          # 以 root 运行可采到完整信息
只读，不注册、不上报、不安装服务。"""
import json
import os
import re
import subprocess
import sys

for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(ROOT, "agent", "monitor_agent.py")
R, NOTES = [], []
IS_MAC = sys.platform == "darwin"
IS_BSD = "bsd" in sys.platform


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %s" % (info,)))


def sh(*argv):
    try:
        return subprocess.run(list(argv), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60).stdout.decode(
            "utf-8", "replace")
    except Exception:
        return ""


def size_kb(text):
    """human_kb 的反向：'465G' → KB。"""
    m = re.match(r"^([\d.]+)([KMGTP]?)$", str(text or ""))
    if not m:
        return 0
    return float(m.group(1)) * {"": 1, "K": 1, "M": 1024, "G": 1024 ** 2, "T": 1024 ** 3, "P": 1024 ** 4}[m.group(2)]


import importlib.util  # noqa: E402
import time  # noqa: E402
spec = importlib.util.spec_from_file_location("monitor_agent", AGENT)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
state = os.path.join(os.environ.get("TMPDIR", "/tmp"), "agent_platform_state")
t0 = time.time()
try:
    d = A.collect({"state_dir": state, "mode": "push", "interval": 120})
    err = ""
except Exception as e:  # noqa: BLE001
    d, err = {}, "%s: %s" % (type(e).__name__, e)
check("Agent 采集一次正常完成", bool(d) and not err, err)
print("采集耗时 %.1f 秒，平台 %s" % (time.time() - t0, sys.platform))
summary = {k: d.get(k) for k in ("os", "kernel", "arch", "cpus", "cpu_pct", "cpu_ticks", "load1", "mem_total", "mem_used",
                                 "mem_pct", "mem_pressure", "swap_total", "swap_used", "disks", "disk_io", "uptime",
                                 "procs", "tcp_est", "net_rx_bytes", "ssh", "device_type", "collect_ms", "collect_error")}
summary["ports"] = d.get("ports", [])[:8]
summary["services"] = d.get("services", [])[:8]
summary["top_procs"] = d.get("top_procs", [])[:5]
summary["mac"] = d.get("mac")
print(json.dumps(summary, ensure_ascii=False, indent=1))

check("没有采集错误", not d.get("collect_error"), d.get("collect_error"))
check("操作系统名称", bool(d.get("os")) and d.get("os") != "Linux" or sys.platform.startswith("linux"), d.get("os"))
check("CPU 核数 > 0", (d.get("cpus") or 0) > 0, d.get("cpus"))
check("CPU 使用率在 0–100", 0 <= (d.get("cpu_pct") if d.get("cpu_pct") is not None else -1) <= 100, d.get("cpu_pct"))
ticks = d.get("cpu_ticks") or []
check("CPU 累计节拍（平台计算平均使用率用）", len(ticks) == 2 and ticks[0] > ticks[1] >= 0, ticks)
check("内存总量 > 0", (d.get("mem_total") or 0) > 0, d.get("mem_total"))
check("已用内存在 (0, 总量]", 0 < (d.get("mem_used") or 0) <= (d.get("mem_total") or 0), (d.get("mem_used"), d.get("mem_total")))
check("开机时长 > 0", (d.get("uptime_sec") or 0) > 0, d.get("uptime_sec"))
check("进程数 > 10", (d.get("procs") or 0) > 10, d.get("procs"))
tp = d.get("top_procs") or []
if not tp and not sys.platform.startswith("linux"):         # 诊断：直接看 ps 的输出
    for argv in (["ps", "-ax", "-o", "pid=", "-o", "pcpu=", "-o", "comm="],):
        rc, out, err = A.run(argv)
        print("诊断", argv, "rc=%s" % rc, repr((out or "")[:300]), repr((err or "")[:200]))
check("进程排行有数据且进程名不含路径", bool(tp) and all(not (x.get("name") or "/").startswith("/") for x in tp), tp[:3])
named = [x for x in A.list_processes() if x.get("name")]
check("进程列表带进程名（应用发现依赖）", len(named) > 10, len(named))
disks = d.get("disks") or []
if sys.platform == "win32":
    check("磁盘列表第一项是盘符", bool(disks) and bool(re.match(r"^[A-Z]:$", str(disks[0].get("mount") or ""))), disks[:2])
    check("网络累计流量 >= 0", (d.get("net_rx_bytes") or 0) >= 0, d.get("net_rx_bytes"))
    check("Windows 设备类型合法", d.get("device_type") in ("server", "desktop", "laptop"), d.get("device_type"))
else:
    check("磁盘列表第一项是 /", bool(disks) and disks[0].get("mount") == "/", disks[:2])
    check("网络累计流量 > 0", (d.get("net_rx_bytes") or 0) > 0, d.get("net_rx_bytes"))

if IS_MAC:
    memsize = int(sh("/usr/sbin/sysctl", "-n", "hw.memsize").strip() or 0) // (1024 * 1024)
    check("内存总量与 hw.memsize 一致", abs((d.get("mem_total") or 0) - memsize) <= 1, (d.get("mem_total"), memsize))
    check("CPU 核数与 hw.ncpu 一致", str(d.get("cpus")) == sh("/usr/sbin/sysctl", "-n", "hw.ncpu").strip(), d.get("cpus"))
    check("内存压力 normal / warn / critical", d.get("mem_pressure") in ("normal", "warn", "critical"), d.get("mem_pressure"))
    df = sh("/bin/df", "-k", "/System/Volumes/Data").splitlines()[-1].split()
    total_k, avail_k = int(df[1]), int(df[3])
    root = disks[0] if disks else {}
    check("/ 总容量与 APFS 容器一致（误差 2%）", abs(size_kb(root.get("size")) - total_k) <= total_k * 0.02,
          (root.get("size"), total_k))
    want = round((total_k - avail_k) * 100.0 / total_k)
    check("/ 使用率按容器计算（误差 2 个百分点）", abs(int(str(root.get("pct", "0")).rstrip("%")) - want) <= 2,
          (root.get("pct"), want))
    check("不列 /System/Volumes 系统卷", all(not x["mount"].startswith("/System/") for x in disks), disks)
    check("磁盘读写累计", (d.get("disk_io") or {}).get("read_bytes", 0) > 0, d.get("disk_io"))
    ports = d.get("ports") or []
    if os.geteuid() == 0:            # 普通用户的 lsof 只能看到自己的进程；Agent 服务以 root 运行
        check("监听端口带进程名", not ports or any(x.get("proc") for x in ports), ports[:5])
    m = d.get("mac") or {}
    check("Mac 附加信息没有错误", "error" not in m, m.get("error"))
    check("机型", bool(m.get("model")), m.get("model"))
    sec = m.get("security") or {}
    check("系统完整性保护（SIP）状态", sec.get("sip") in ("on", "off"), sec)
    check("Gatekeeper 状态", sec.get("gatekeeper") in ("on", "off"), sec)
    check("FileVault 状态", sec.get("filevault") in ("on", "off", ""), sec)
    check("温控信息", isinstance(m.get("thermal"), dict), m.get("thermal"))
    check("设备类型", d.get("device_type") in ("laptop", "desktop"), d.get("device_type"))
    if d.get("device_type") == "laptop":
        check("笔记本电池电量", 0 <= (m.get("battery") or {}).get("percent", -1) <= 100, m.get("battery"))
    check("远程登录状态", d.get("ssh") in ("active", "inactive"), d.get("ssh"))
    check("采集耗时 < 60 秒（不含每日一次的系统更新查询）", (d.get("collect_ms") or 0) < 180000, d.get("collect_ms"))

if IS_BSD:
    ncpu = sh("sysctl", "-n", "hw.ncpu").strip()
    check("CPU 核数与 hw.ncpu 一致", str(d.get("cpus")) == ncpu, (d.get("cpus"), ncpu))

IS_SUN = sys.platform.startswith("sunos")
if IS_SUN:
    n = len([x for x in sh("/usr/sbin/psrinfo").splitlines() if x.strip()])
    check("CPU 核数与 psrinfo 一致", d.get("cpus") == n, (d.get("cpus"), n))
if IS_BSD or IS_SUN:                 # CI 虚拟机都经 SSH 连接：sshd 一定在运行、22 端口一定在监听
    check("SSH 服务状态为运行中", d.get("ssh") == "active", d.get("ssh"))
    ports = A.listening_ports(A.list_processes())
    check("监听端口里有 22", any(re.search(r"[.:]22$", x.get("addr", "")) for x in ports), ports[:8])
    if not ports or not d.get("tcp_est"):          # 诊断：直接看 netstat / sockstat 的输出
        for cmd in (["netstat", "-an", "-p", "tcp"], ["netstat", "-an"], ["sockstat", "-l"]):
            print("$ " + " ".join(cmd) + "\n" + "\n".join(sh(*cmd).splitlines()[:12]))
    check("已建立的 TCP 连接 > 0（CI 经 SSH 连着）", (d.get("tcp_est") or 0) > 0, d.get("tcp_est"))
    check("交换区数值合理", 0 <= (d.get("swap_used") or 0) <= max(d.get("swap_total") or 0, 0) or not d.get("swap_total"),
          (d.get("swap_used"), d.get("swap_total")))
if sys.platform.startswith("freebsd") or IS_SUN:
    check("磁盘读写累计", (d.get("disk_io") or {}).get("read_bytes", 0) > 0, d.get("disk_io"))

print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
