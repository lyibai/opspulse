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

# ---------------- Solaris / illumos / AIX / OpenBSD / NetBSD（2.52.7）
KSTAT_CPU = """cpu_stat:0:cpu_stat0:idle\t1000
cpu_stat:1:cpu_stat1:idle\t2000
cpu_stat:0:cpu_stat0:user\t300
cpu_stat:1:cpu_stat1:user\t100
cpu_stat:0:cpu_stat0:kernel\t200
cpu_stat:0:cpu_stat0:wait\t50
"""
check("Solaris kstat CPU 节拍：所有 CPU 求和，iowait 算空闲", A.parse_kstat_cpu(KSTAT_CPU) == (3650, 3050), A.parse_kstat_cpu(KSTAT_CPU))

VMSTAT_SUN = """ kthr      memory            page            disk          faults      cpu
 r b w   swap  free  re  mf pi po fr de sr s0 s1 -- --   in   sy   cs us sy id
 0 0 0 1922044 1167400 5 26  0  0  0  0  1  1  0  0  0  466  356  267  1  1 98
 0 0 0 1838824 1080440 0  8  0  0  0  0  0  0  0  0  0  441  245  224  2  3 95
"""
VMSTAT_AIX = """
System configuration: lcpu=2 mem=4096MB

kthr    memory              page              faults        cpu
----- ----------- ------------------------ ------------ -----------
 r  b   avm   fre  re  pi  po  fr   sr  cy  in   sy  cs us sy id wa
 1  0 213456 12345   0   0   0   0    0   0  10  200 150  3  2 94  1
 0  0 213456 12345   0   0   0   0    0   0  12  180 140  7  3 88  2
"""
check("vmstat 取最后一行 id 列（Solaris / AIX）", A.parse_vmstat_idle(VMSTAT_SUN) == 5.0 and A.parse_vmstat_idle(VMSTAT_AIX) == 12.0,
      (A.parse_vmstat_idle(VMSTAT_SUN), A.parse_vmstat_idle(VMSTAT_AIX)))
check("ps etime 转秒", (A.parse_etime("12-03:04:05\n"), A.parse_etime(" 03:04:05"), A.parse_etime("04:05"), A.parse_etime("x"))
      == (1047845, 11045, 245, 0))

VMSTAT_S = """     4096 bytes per page
   256982 pages managed
   180000 pages free
    30000 pages active
    20000 pages inactive
       10 pages being paged out
"""
check("OpenBSD / NetBSD vmstat -s", A.parse_vmstat_s(VMSTAT_S) == {"page_size": 4096, "managed": 256982, "free": 180000,
                                                                  "inactive": 20000}, A.parse_vmstat_s(VMSTAT_S))
check("swapctl -sk", A.parse_swapctl("total: 1048576 1K-blocks allocated, 1024 used, 1047552 available") == (1048576, 1024))
check("Solaris swap -s", A.parse_sun_swap("total: 120000k bytes allocated + 30000k reserved = 150000k used, 850000k available")
      == (1000000, 150000))

DF_AIX = """Filesystem    1024-blocks      Free %Used    Iused %Iused Mounted on
/dev/hd4           524288    300000   43%     5000     7% /
/dev/hd2          4194304   1000000   77%    40000     4% /usr
/proc                   -         -    -         -     -  /proc
"""
rows = A.unix_disks(A.parse_df_aix(DF_AIX))
check("AIX df -k：已用 = 总量 - 空闲，跳过 /proc", [(d["mount"], d["pct"]) for d in rows] == [("/", "43%"), ("/usr", "76%")], rows)
DF_SUN = """Filesystem 1024-blocks Used Available Capacity Mounted on
rpool/ROOT/solaris 20000000 5000000 15000000 25% /
/devices 0 0 0 0% /devices
proc 0 0 0 0% /proc
ctfs 0 0 0 0% /system/contract
mnttab 0 0 0 0% /etc/mnttab
swap 2000000 1000 1999000 1% /system/volatile
/usr/lib/libc/libc_hwcap1.so.1 20000000 5000000 15000000 25% /lib/libc.so.1
swap 2000000 100 1999900 1% /tmp
rpool/export/home 15000000 200000 15000000 2% /export/home
"""
rows = A.unix_disks(A.parse_df(DF_SUN))
check("Solaris df：同一 ZFS 池只列 /，已用按池计算；跳过 /devices、/proc、swap、libc 挂载",
      [(d["mount"], d["used"]) for d in rows] == [("/", A.human_kb(5000000))], rows)
DF_ZFS2 = """Filesystem 1024-blocks Used Available Capacity Mounted on
zroot/var/log 100000000 1000 60000000 1% /var/log
zroot/ROOT/default 100000000 30000000 60000000 34% /
zroot 100000000 100 60000000 1% /zroot
/dev/ada1p1 50000000 10000000 40000000 20% /data
"""
rows = A.unix_disks(A.parse_df(DF_ZFS2))
check("FreeBSD ZFS：/ 排在数据集后面时也合并为一项并排第一，普通分区照常列出",
      [(d["mount"], d["pct"]) for d in rows] == [("/", "40%"), ("/data", "20%")], rows)
KSTAT_NET = """e1000g:0:e1000g0:rbytes64\t1000
e1000g:0:e1000g0:obytes64\t500
link:0:net0:rbytes64\t1000
link:0:net0:obytes64\t500
lo:0:lo0:rbytes64\t99999
"""
check("Solaris kstat 网络：有 link 模块时只算它，跳过回环", A.parse_kstat_net(KSTAT_NET) == (1000, 500, ["net0"]), A.parse_kstat_net(KSTAT_NET))
check("illumos 没有 link 模块时用驱动模块", A.parse_kstat_net("vioif:0:vioif0:rbytes64\t7\nvioif:0:vioif0:obytes64\t3\n") == (7, 3, ["vioif0"]))

IOSTAT_FBSD = """                        extended device statistics
device       r/i         w/i         kr/i         kw/i  qlen  tsvc_t/i      sb/i
ada0     10000.0     20000.0     400000.0     800000.0     0     100.0      50.0
cd0          5.0         0.0         10.0          0.0     0       0.1       0.1
pass0        1.0         0.0          0.0          0.0     0       0.0       0.0
"""
check("FreeBSD iostat -Ix 累计读写（跳过光驱与 pass 设备）",
      A.parse_iostat_totals(IOSTAT_FBSD, "kr/i", "kw/i") == {"read_bytes": 409600000, "write_bytes": 819200000})
IOSTAT_AIX = """
System configuration: lcpu=2 drives=2 paths=2 vdisks=0

Disks:        % tm_act     Kbps      tps    Kb_read   Kb_wrtn
hdisk0           1.0      20.5       3.2    1000000   2000000
hdisk1           0.0       0.0       0.0        512         0
"""
check("AIX iostat -d 累计读写", A.parse_iostat_totals(IOSTAT_AIX, "Kb_read", "Kb_wrtn") == {"read_bytes": 1024524288, "write_bytes": 2048000000})
check("Solaris kstat 整盘读写", A.parse_kstat_disk("sd:0:sd0:nread\t1048576\nsd:0:sd0:nwritten\t2097152\nsd:0:sd0:class\tdisk\n")
      == {"read_bytes": 1048576, "write_bytes": 2097152})

NETSTAT_OBSD = """Active Internet connections (including servers)
Proto   Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp          0      0  *.22                   *.*                    LISTEN
tcp          0      0  127.0.0.1.25           *.*                    LISTEN
tcp          0      0  10.0.0.5.22            10.0.0.9.51234         ESTABLISHED
tcp          0      0  *.22                   *.*                    LISTEN
"""
check("BSD netstat LISTEN（去重、不含已建立连接）", A.parse_netstat_listen(NETSTAT_OBSD) == [{"addr": "*.22", "proc": ""}, {"addr": "127.0.0.1.25", "proc": ""}],
      A.parse_netstat_listen(NETSTAT_OBSD))
NETSTAT_SUN_U = """
TCP: IPv4
   Local Address        Remote Address      User    Pid      Command       Swind Send-Q Rwind Recv-Q    State
-------------------- -------------------- -------- ------ ------------- ------- ------ ------- ------ -----------
      *.22                 *.*            root      612   sshd               0      0  128000      0 LISTEN
127.0.0.1.4999             *.*            root      700   svc.configd        0      0  128000      0 LISTEN
"""
NETSTAT_SUN = """
TCP: IPv4
   Local Address        Remote Address    Swind Send-Q Rwind Recv-Q    State
-------------------- -------------------- ----- ------ ----- ------ -----------
      *.22                 *.*                0      0 128000      0 LISTEN
"""
check("Solaris netstat -u 带进程名", A.parse_netstat_listen(NETSTAT_SUN_U) == [{"addr": "*.22", "proc": "sshd"}, {"addr": "127.0.0.1.4999", "proc": "svc.configd"}],
      A.parse_netstat_listen(NETSTAT_SUN_U))
check("Solaris netstat 无 -u 时只取地址", A.parse_netstat_listen(NETSTAT_SUN) == [{"addr": "*.22", "proc": ""}])

# ---------------- 2.52.8: 标准输出为 ASCII 时（Python 3.6 + C 语言环境）打印中文不退出
import subprocess  # noqa: E402
_env = dict(os.environ, PYTHONIOENCODING="ascii:strict", LC_ALL="C", LANG="C")
_env.pop("PYTHONUTF8", None)
for _args in (["--help"], ["--config", os.path.join(ROOT, "no-such-agent.json"), "status"]):
    _p = subprocess.run([sys.executable, os.path.join(ROOT, "agent", "monitor_agent.py")] + _args, env=_env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    _err = _p.stderr.decode("utf-8", "replace")
    check("ASCII 输出下 %s 不报编码错误" % " ".join(_args[-1:]), "UnicodeEncodeError" not in _err and "Traceback" not in _err,
          _err[-300:])

# ---------------- R2 / R6 / R11 回归
check("代理地址脱敏隐藏口令", A.mask_url("http://alice:secret@proxy.corp:3128") == "http://***@proxy.corp:3128"
      and A.mask_url("http://proxy.corp:3128") == "http://proxy.corp:3128")

import gc, io as _io, json as _json, shutil as _shutil, tempfile as _tempfile  # noqa: E402
_td = _tempfile.mkdtemp(prefix="agent_unix_")
try:
    _cfg_p = os.path.join(_td, "agent.json")
    A.save_config(_cfg_p, {"server_url": "https://m.example.com", "agent_id": "0123456789abcdef", "secret": "s" * 32,
                           "mode": "push", "interval": 120, "state_dir": _td, "_path": _cfg_p,
                           "proxy": "http://u:my_secret_pw@proxy.example:3128"})
    _saved = _json.loads(open(_cfg_p, encoding="utf-8").read())
    check("save_config 不写入运行期 _path", "_path" not in _saved, list(_saved))
    _buf = _io.StringIO()
    _old_out = sys.stdout
    sys.stdout = _buf
    try:
        class _Args:
            config = _cfg_p
        A.cmd_status(_Args())
    finally:
        sys.stdout = _old_out
    _sout = _buf.getvalue()
    check("status 输出脱敏代理密码", "my_secret_pw" not in _sout and "http://***@proxy.example:3128" in _sout, _sout)

    _raw = _io.BytesIO()
    _s1 = _io.TextIOWrapper(_raw, encoding="ascii")
    _old_out = sys.stdout
    sys.stdout = _s1
    try:
        A.utf8_stdio()
        del _s1
        gc.collect()
        sys.stdout.write("中文\n")
        sys.stdout.flush()
        _utf8_ok = True
    except Exception as _e:
        _utf8_ok = str(_e)
    finally:
        sys.stdout = _old_out
    check("utf8_stdio 包装后旧流回收不关闭底层 buffer", _utf8_ok is True, _utf8_ok)

    _orig_run = A.run
    _up_path = os.path.join(_td, "mac_updates.json")
    A.run = lambda argv, timeout=8, **kw: (1, "", "Can't connect")
    try:
        A._mac_updates_refresh(_up_path)
    finally:
        A.run = _orig_run
    _up_res = _json.loads(open(_up_path, encoding="utf-8").read())
    check("Mac 系统更新非零退出时不误缓存为空列表", "pending" not in _up_res and _up_res.get("error") == "rc=1", _up_res)
finally:
    _shutil.rmtree(_td, ignore_errors=True)

_zfs_quota = [
    ("zroot/var", 10485760, 2097152, 8388608, "/var"),
    ("zroot/ROOT/default", 524288000, 104857600, 419430400, "/"),
]
_zrows = A.unix_disks(_zfs_quota)
check("ZFS 池子数据集带配额排在 / 前时采用 / 的容量", len(_zrows) == 1 and _zrows[0]["mount"] == "/"
      and _zrows[0]["size"] == A.human_kb(524288000), _zrows)

_win_netstat = "\n  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    892\n  TCP    127.0.0.1:3306    0.0.0.0:0    LISTENING    4120\n"
_ow, _ol, _or = A.IS_WIN, A.IS_LINUX, A.run
A.IS_WIN, A.IS_LINUX = True, False
A.run = lambda argv, timeout=8, **kw: (0, _win_netstat, "")
try:
    _wp = A.listening_ports([{"pid": "4120", "name": "mysqld"}])
finally:
    A.IS_WIN, A.IS_LINUX, A.run = _ow, _ol, _or
check("Windows netstat -ano 解析监听端口与进程", _wp == [{"addr": "0.0.0.0:135", "proc": ""}, {"addr": "127.0.0.1:3306", "proc": "mysqld"}], _wp)

print("\n%d 项通过，%d 项失败" % (sum(R), len(R) - sum(R)))
sys.exit(0 if all(R) else 1)
