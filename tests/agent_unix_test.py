#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.52.7: Agent 在 macOS / BSD 上的解析逻辑（用典型命令输出离线验证，不需要真实 Mac）。
真实系统上的端到端检查见 tests/agent_platform_check.py（由 GitHub Actions 在 macOS / BSD 上运行）。"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("monitor_agent", os.path.join(ROOT, "agent", "monitor_agent.py"))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  -> %r" % (info,)))


VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                3891.
Pages active:                            256019.
Pages inactive:                          251532.
Pages speculative:                         4390.
Pages throttled:                              0.
Pages wired down:                        128833.
Pages purgeable:                          11208.
"Translation faults":                1859324553.
Pages copy-on-write:                   61243587.
Pages zero filled:                    842034612.
Pages reactivated:                     12049811.
Pages purged:                           4567721.
File-backed pages:                       201327.
Anonymous pages:                         310614.
Pages stored in compressor:              688113.
Pages occupied by compressor:            216466.
Decompressions:                        24129071.
Compressions:                          32108740.
Pageins:                               21094419.
Pageouts:                                304422.
Swapins:                                 951201.
Swapouts:                               1163432.
"""
v = A.parse_vm_stat(VM_STAT)
check("vm_stat 页大小 16384", v["page_size"] == 16384, v.get("page_size"))
check("vm_stat 带引号的键", v.get("Translation faults") == 1859324553, v)
used = A.mac_used_mb(VM_STAT)
expect = (310614 - 11208 + 128833 + 216466) * 16384 // (1024 * 1024)
check("已用内存 = App + 联动 + 压缩（与活动监视器一致）", used == expect, (used, expect))

DF = """Filesystem     1024-blocks      Used Available Capacity  Mounted on
/dev/disk3s1s1   482797652  10464216  236520372     5%    /
devfs                  203       203         0   100%    /dev
/dev/disk3s6     482797652   2097172  236520372     1%    /System/Volumes/VM
/dev/disk3s2     482797652   6290660  236520372     3%    /System/Volumes/Preboot
/dev/disk3s4     482797652      3344  236520372     1%    /System/Volumes/Update
/dev/disk1s2        512000      6008    490348     2%    /System/Volumes/xarts
/dev/disk3s5     482797652 223000000  236520372    49%    /System/Volumes/Data
map auto_home            0         0         0   100%    /System/Volumes/Data/home
/dev/disk9s1      30000000   1000000  29000000     4%    /Library/Developer/CoreSimulator/Volumes/iOS_21A
/dev/disk5s1     976000000 500000000 476000000    52%    /Volumes/My Passport
/dev/disk6s1        100000     50000     50000    50%    /Volumes/com.apple.TimeMachine.localsnapshots
"""
d = A.mac_disks(DF)
check("macOS 磁盘只列 / 和外接卷", [x["mount"] for x in d] == ["/", "/Volumes/My Passport"], d)
check("/ 按 APFS 容器计算：已用 = 总量 - 可用（约 51%）", d[0]["pct"] == "51%", d[0])
check("挂载点含空格", d[1]["mount"] == "/Volumes/My Passport" and d[1]["pct"] == "51%", d[1])

IOREG = '''+-o IOBlockStorageDriver  <class IOBlockStorageDriver>
    {
      "Statistics" = {"Operations (Write)"=4512345,"Latency Time (Write)"=0,"Bytes (Read)"=123456789012,"Errors (Write)"=0,"Bytes (Write)"=98765432100}
    }
+-o IOBlockStorageDriver  <class IOBlockStorageDriver>
    {
      "Statistics" = {"Bytes (Read)"=1000,"Bytes (Write)"=2000}
    }
'''
check("ioreg 磁盘读写累计", A.parse_ioreg_io(IOREG) == {"read_bytes": 123456790012, "write_bytes": 98765434100},
      A.parse_ioreg_io(IOREG))

LSOF = "p88\ncControlCenter\nn*:7000\nn*:5000\np412\ncpostgres\nn127.0.0.1:5432\nn[::1]:5432\np99\ncGoogle Chrome Helper\nn127.0.0.1:9222\nn*:7000\n"
ports = A.parse_lsof_listen(LSOF)
check("lsof 监听端口与完整进程名", {"addr": "127.0.0.1:9222", "proc": "Google Chrome Helper"} in ports
      and len(ports) == 5, ports)

LCTL = "PID\tStatus\tLabel\n-\t0\tcom.apple.SafariHistoryServiceAgent\n512\t0\tcom.apple.Finder\n733\t0\thomebrew.mxcl.nginx\n-\t78\tcom.docker.vmnetd\n801\t0\tcom.docker.helper\n"
check("launchctl 只列运行中的非系统服务", A.parse_launchctl_list(LCTL) == ["com.docker.helper", "homebrew.mxcl.nginx"],
      A.parse_launchctl_list(LCTL))

BATT = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=24838243)\t76%; discharging; 5:42 remaining present: true\n"
b = A.parse_pmset_batt(BATT)
check("pmset 电池电量与状态", b == {"percent": 76, "state": "discharging", "source": "Battery Power", "remaining": "5:42"}, b)
check("台式机没有电池", A.parse_pmset_batt("Now drawing from 'AC Power'\n") is None)
BATT2 = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n"
check("接电源已充满", A.parse_pmset_batt(BATT2)["state"] == "charged")

AS = '"CycleCount" = 213\n"DesignCapacity" = 4563\n"AppleRawMaxCapacity" = 4012\n"MaxCapacity" = 100\n"PermanentFailureStatus" = 0\n'
h = A.parse_battery_health(AS)
check("Apple 芯片电池健康按 AppleRawMaxCapacity / DesignCapacity（88%）", h == {"cycles": 213, "health_pct": 88}, h)
INTEL = '"CycleCount" = 801\n"DesignCapacity" = 6669\n"MaxCapacity" = 5002\n'
check("Intel 电池健康按 MaxCapacity / DesignCapacity（75%）", A.parse_battery_health(INTEL)["health_pct"] == 75,
      A.parse_battery_health(INTEL))

check("温控正常", A.parse_pmset_therm("Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\n")
      == {"warning": False})
check("过热降频", A.parse_pmset_therm("CPU_Scheduler_Limit \t= 100\nCPU_Available_CPUs \t= 8\nCPU_Speed_Limit \t= 72\n")
      == {"speed_limit": 72, "warning": False})

SU = """Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
	Title: macOS Sequoia 15.2, Version: 15.2, Size: 3257652KiB, Recommended: YES, Action: restart,
* Label: Safari18.2VenturaAuto-18.2
	Title: Safari, Version: 18.2, Size: 158592KiB, Recommended: YES,
"""
check("softwareupdate 待安装更新", A.parse_softwareupdate(SU) == ["macOS Sequoia 15.2", "Safari"], A.parse_softwareupdate(SU))
check("没有待安装更新", A.parse_softwareupdate("Software Update Tool\n\nFinding available software\nNo new software available.\n") == [])

check("安全状态：FileVault 开启", A._onoff("FileVault is On.", ["filevault is on"], ["filevault is off"]) == "on")
check("安全状态：防火墙关闭", A._onoff("Firewall is disabled. (State = 0)", ["enabled", "state = 1"], ["disabled", "state = 0"]) == "off")

check("FreeBSD kern.cp_time", A.parse_cp_time("1234 5 678 9 100000") == (101926, 100000))
check("OpenBSD kern.cp_time（逗号分隔）", A.parse_cp_time("1234,5,678,9,0,100000") == (101926, 100000))

SOCK = """USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd        812  4   tcp6   *:22                  *:*
root     sshd        812  5   tcp4   *:22                  *:*
www      nginx      1001  6   tcp4   *:80                  *:*
"""
check("FreeBSD sockstat 端口与进程名", A.parse_sockstat(SOCK) == [{"addr": "*:22", "proc": "sshd"}, {"addr": "*:80", "proc": "nginx"}],
      A.parse_sockstat(SOCK))

NETSTAT_MAC = """Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                        81262     0   13456789    81262     0   13456789     0
lo0        16384 127           127.0.0.1         81262     -   13456789    81262     -   13456789     -
en0        1500  <Link#6>    a4:83:e7:11:22:33  9054321     0 9876543210  4012345     0  987654321     0
en0        1500  fe80::1c2b:3 fe80:6::1c2b:3a  9054321     - 9876500000  4012345     -  987600000     -
en0        1500  192.168.1     192.168.1.23      9054321     - 9876511111  4012345     -  987611111     -
utun3      1380  <Link#20>                          123     0      45678      456     0      78901     0
en5        1500  <Link#9>                          1000     0     200000      500     0     100000     0
"""
rx, tx, ifs = A.parse_netstat_ib(NETSTAT_MAC)
check("netstat -ibn 每块网卡只算 <Link> 行，跳过回环和 utun，无 MAC 行对齐", (rx, tx, ifs) == (9876743210, 987754321, ["en0", "en5"]),
      (rx, tx, ifs))

print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
