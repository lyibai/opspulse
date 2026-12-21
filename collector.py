#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Server health collector for the monitor service.
Runs on the monitoring server. Every cycle it reads the enabled servers from the database
(managed in the web console), SSHes into each with the dedicated monitor key (in parallel),
collects metrics / logged-in users / running apps, and writes snapshots to SQLite.

Remote side uses only POSIX shell commands so CentOS 7 and Ubuntu both work.
Host keys are verified (StrictHostKeyChecking=yes); new hosts are trusted when they are added in the console.
"""
import base64
import json
import os
import re
import shlex
import sys
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime

import alerts
import baseline
import ha
import hostagent
import secscan
import storage
import snmp_probe
import reports
import sites
import licensing
import monitor_db as mdb
import tuning

INTERVAL = tuning.DEFAULTS["collect_interval"]   # 2.50: default; the live value comes from tuning (UI)
POLL = 5            # how often to check for a "collect now" request
MAX_WORKERS = 8     # minimum pool size; 1.7.0: grows with the number of objects (see worker_count)
MAX_POOL = 96       # upper bound of the automatic pool size
TIMEOUT = 120       # seconds per object (SSH / PowerShell)
BACKOFF_EVERY = 3   # 1.7.0: objects that keep failing are tried every 3rd round (always on "collect now")
FLUSH_SECS = 2      # results are written in batches at most this often


def _env_int(name, default, lo, hi):
    try:
        v = int(os.environ.get(name) or default)
    except ValueError:
        v = default
    return max(lo, min(hi, v))


def worker_count(n):
    """1.7.0: pool size. MONITOR_COLLECT_WORKERS fixes it; otherwise about one worker per 20 objects (8..96)."""
    fixed = _env_int("MONITOR_COLLECT_WORKERS", 0, 0, 256)
    if fixed:
        return fixed
    return max(MAX_WORKERS, min(MAX_POOL, (n + 19) // 20))


def collect_timeout():
    return _env_int("MONITOR_COLLECT_TIMEOUT", TIMEOUT, 15, 600)


VIRTUAL_IF = ("docker", "veth", "ifb", "br-", "virbr", "cni", "flannel", "tailscale", "tun", "wg", "vnet", "kube")

# Pure-shell collector. Emits key=value lines with section markers.
REMOTE_SCRIPT = r'''
echo "@@BEGIN@@"
echo "KV|hostname|$(hostname 2>/dev/null)"
echo "KV|os|$( (. /etc/os-release 2>/dev/null && echo $PRETTY_NAME) || uname -s )"
echo "KV|uptime|$(uptime -p 2>/dev/null || uptime)"
echo "KV|load|$(cat /proc/loadavg 2>/dev/null | awk '{print $1","$2","$3}')"
echo "KV|cpus|$(nproc 2>/dev/null || echo 1)"
echo "KV|mem|$(free -m 2>/dev/null | awk '/^Mem:/{print $2","$3","$4","$6}')"
echo "KV|disk|$(df -h / 2>/dev/null | awk 'NR==2{print $2","$3","$5}')"
echo "KV|procs|$(ps -e --no-headers 2>/dev/null | wc -l)"
echo "KV|ip|$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "KV|ssh|$(systemctl is-active sshd 2>/dev/null || systemctl is-active ssh 2>/dev/null || service sshd status 2>/dev/null | head -1 || echo unknown)"
echo "KV|auth|$(sshd -T 2>/dev/null | grep -Ei '^(passwordauthentication|pubkeyauthentication)' | tr '\n' ';' || echo unknown)"
c1=$(head -1 /proc/stat 2>/dev/null); sleep 1; c2=$(head -1 /proc/stat 2>/dev/null)
echo "KV|cpu1|$c1"
echo "KV|cpu2|$c2"
echo "KV|swap|$(free -m 2>/dev/null | awk '/^Swap:/{print $2","$3}')"
echo "KV|tcp|$(ss -tan state established 2>/dev/null | tail -n +2 | wc -l)"
echo "@@NET@@"
tail -n +3 /proc/net/dev 2>/dev/null
echo "@@DISKS@@"
df -hP -x tmpfs -x devtmpfs -x overlay -x squashfs -x iso9660 2>/dev/null | tail -n +2 | head -20
echo "@@USERS@@"
who 2>/dev/null | head -20
echo "@@LAST@@"
last -n 8 2>/dev/null
echo "@@SERVICES@@"
systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | head -200
echo "@@DOCKER@@"
docker ps --format '{{.Names}}|{{.Status}}|{{.Ports}}' 2>/dev/null | head -100
echo "@@PORTS@@"
if command -v ss >/dev/null 2>&1; then ss -tlnp 2>/dev/null | head -200
elif command -v netstat >/dev/null 2>&1; then netstat -tlnp 2>/dev/null | head -200
fi
echo "@@TOP@@"
ps -eo pid,comm,pcpu,pmem --sort=-pcpu --no-headers 2>/dev/null | head -8
echo "@@END@@"
'''


def parse_remote(text):
    """Parse the shell output into a structured dict."""
    if "@@BEGIN@@" not in text or "@@END@@" not in text:
        return None
    body = text.split("@@BEGIN@@", 1)[1].split("@@END@@", 1)[0]
    sections = {}
    current = "kv"
    sections[current] = []
    for line in body.splitlines():
        line = line.rstrip()
        if line.startswith("@@") and line.endswith("@@"):
            current = line.strip("@").lower()
            sections[current] = []
        else:
            sections.setdefault(current, []).append(line)

    data = {}
    for line in sections.get("kv", []):
        if not line.startswith("KV|"):
            continue
        parts = line.split("|", 2)
        if len(parts) < 3:
            continue
        key, value = parts[1], parts[2]
        if key == "mem":
            p = value.split(",")
            if len(p) >= 3:
                data["mem_total"] = num(p[0]); data["mem_used"] = num(p[1])
                data["mem_free"] = num(p[2])
                data["mem_pct"] = round(data["mem_used"] / data["mem_total"] * 100, 1) if data["mem_total"] else 0
        elif key == "disk":
            p = value.split(",")
            if len(p) >= 3:
                data["disk_total"] = p[0]; data["disk_used"] = p[1]; data["disk_pct"] = p[2]
        elif key == "load":
            p = value.split(",")
            data["load1"] = num(p[0]) if len(p) > 0 else 0
            data["load5"] = num(p[1]) if len(p) > 1 else 0
            data["load15"] = num(p[2]) if len(p) > 2 else 0
        elif key in ("cpus", "procs", "tcp"):
            data[key if key != "tcp" else "tcp_est"] = int(num(value, 0))
        elif key in ("cpu1", "cpu2"):
            data["_" + key] = [num(x) for x in value.split()[1:9]]
        elif key == "swap":
            p = value.split(",")
            if len(p) >= 2:
                data["swap_total"] = num(p[0]); data["swap_used"] = num(p[1])
                data["swap_pct"] = round(data["swap_used"] / data["swap_total"] * 100, 1) if data["swap_total"] else 0
        else:
            data[key] = value
    data.setdefault("mem_total", 0); data.setdefault("mem_used", 0)
    data.setdefault("mem_pct", 0); data.setdefault("disk_pct", "?")
    data.setdefault("load1", 0); data.setdefault("load5", 0); data.setdefault("load15", 0)

    # CPU usage from two /proc/stat samples one second apart: user nice system idle iowait irq softirq steal
    a, b = data.pop("_cpu1", None), data.pop("_cpu2", None)
    if a and b and len(a) >= 5 and len(b) >= 5:
        dt = sum(b) - sum(a)
        if dt > 0:
            idle = (b[3] + b[4]) - (a[3] + a[4])
            data["cpu_pct"] = round(max(0.0, min(100.0, (1 - idle / dt) * 100)), 1)
            data["cpu_iowait"] = round(max(0.0, (b[4] - a[4]) / dt * 100), 1)
            data["cpu_now"] = data["cpu_pct"]                       # 2.50: 1-second value; the average is set in add_rates
            data["cpu_ticks"] = [sum(b), b[3] + b[4]]               # cumulative jiffies (total, idle + iowait)

    # network: cumulative bytes of physical-looking interfaces (virtual ones would double count)
    rx = tx = 0
    ifaces = []
    for l in sections.get("net", []):
        if ":" not in l:
            continue
        name, rest = l.split(":", 1)
        name = name.strip()
        f = rest.split()
        if len(f) < 9 or name == "lo" or name.startswith(VIRTUAL_IF):
            continue
        rx += int(num(f[0])); tx += int(num(f[8])); ifaces.append(name)
    if ifaces:
        data["net_rx_bytes"], data["net_tx_bytes"], data["net_ifaces"] = rx, tx, ifaces[:8]

    disks = []
    for l in sections.get("disks", []):
        p = l.split()
        if len(p) >= 6 and p[4].endswith("%"):
            disks.append({"mount": " ".join(p[5:]), "size": p[1], "used": p[2], "pct": p[4]})
    if disks:
        data["disks"] = disks[:12]

    data["users"] = [{"raw": l} for l in sections.get("users", []) if l.strip()][:20]
    data["last_logins"] = [l for l in sections.get("last", []) if l.strip()][:8]
    data["services"] = [l.split()[0] for l in sections.get("services", []) if l.split()][:200]

    containers = []
    for l in sections.get("docker", []):
        p = l.split("|")
        if len(p) >= 2:
            containers.append({"name": p[0], "status": p[1], "ports": p[2] if len(p) > 2 else ""})
    data["containers"] = containers[:100]

    ports = []
    for l in sections.get("ports", [])[1:]:
        p = l.split()
        if len(p) < 4:
            continue
        # ss prints either "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",...))"
        # or, with the Netid column, "tcp LISTEN 0 4096 0.0.0.0:22 ...".
        # netstat prints "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 1234/sshd".
        netstat = p[0] in ("tcp", "tcp6") and len(p) > 5 and p[5] == "LISTEN"
        ai = 3 if (p[0] == "LISTEN" or netstat) else 4
        if len(p) <= ai:
            continue
        m = re.search(r'users:\(\("([^"]+)"', l)
        proc = m.group(1) if m else ""
        if not proc and netstat and "/" in p[-1]:
            proc = p[-1].split("/", 1)[1]
        ports.append({"addr": p[ai], "proc": proc})
    data["ports"] = ports[:200]

    top = []
    for l in sections.get("top", []):
        p = l.split()
        if len(p) >= 4:
            top.append({"pid": p[0], "name": p[1], "cpu": p[2], "mem": p[3]})
    data["top_procs"] = top
    watch = []
    for l in sections.get("watch", []):
        p = l.split("|")
        if len(p) == 3 and p[0] in ("svc", "ctr"):
            watch.append({"kind": p[0], "name": p[1], "state": p[2].strip() or "unknown"})
    data["watch"] = watch
    return data


def num(s, default=0):
    try:
        return float(s)
    except Exception:
        return default


def watch_script(server):
    """v2.4: check each watched service / container by name (not limited to the top-60 running list)."""
    w = mdb.watch_of(server)
    lines = ['echo "@@WATCH@@"']
    for name in w["services"]:
        q = shlex.quote(name)
        lines.append('echo "svc|%s|$(systemctl is-active %s 2>/dev/null || true)"' % (name, q))
    for name in w["containers"]:
        q = shlex.quote(name)
        lines.append('echo "ctr|%s|$(docker inspect -f \'{{.State.Status}}\' %s 2>/dev/null || echo missing)"' % (name, q))
    return "\n".join(lines) + "\n"


SSH_REUSE = [0]                     # 2.50: idle seconds to keep SSH connections for reuse, 0 = off (set each cycle)


def ssh_collect(server):
    """Run the remote collector on one server and parse its output."""
    script = REMOTE_SCRIPT.replace('echo "@@END@@"', watch_script(server) + 'echo "@@END@@"')
    if server["conn_type"] == "local":
        rc, out, err = mdb.run(["/bin/bash", "-c", script], timeout=collect_timeout())
    else:
        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
        remote_cmd = "echo %s | base64 -d | /bin/bash" % encoded
        rc, out, err = mdb.run(mdb.ssh_cmd(server, remote_cmd, reuse=SSH_REUSE[0]), timeout=collect_timeout())
    data = parse_remote(out)
    if data:
        return True, data, None
    return False, None, mdb.explain_ssh_error(err) if err.strip() else (out or "无输出")[:500]


# ------------------------------------------------------------------ Windows (OpenSSH + PowerShell 5.1+), v2.10
WIN_SCRIPT = r"""
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$os=Get-CimInstance Win32_OperatingSystem
$cs=Get-CimInstance Win32_ComputerSystem
$o.hostname=$env:COMPUTERNAME
$o.os=(($os.Caption -replace 'Microsoft ','') + ' (' + $os.Version + ')')
$o.boot_s=[int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
$o.cpus=[int]$cs.NumberOfLogicalProcessors
$o.cpu=[double](Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$o.mem_total_kb=[double]$os.TotalVisibleMemorySize
$o.mem_free_kb=[double]$os.FreePhysicalMemory
$pf=@(Get-CimInstance Win32_PageFileUsage)
$o.swap_total_mb=[double]($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum
$o.swap_used_mb=[double]($pf | Measure-Object -Property CurrentUsage -Sum).Sum
$o.disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [ordered]@{m=$_.DeviceID; size=[double]$_.Size; free=[double]$_.FreeSpace} })
$pr=@(Get-Process)
$o.procs=$pr.Count
$o.tcp=@(Get-NetTCPConnection -State Established).Count
$n=@(Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface | Where-Object { $_.Name -notmatch 'isatap|Teredo|Loopback|Pseudo' })
$o.rx=[double]($n | Measure-Object -Property BytesReceivedPersec -Sum).Sum
$o.tx=[double]($n | Measure-Object -Property BytesSentPersec -Sum).Sum
$o.ifs=@($n | Select-Object -First 8 | ForEach-Object { $_.Name })
$o.ip=(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
$names=@{}; foreach($p in $pr){ $names[[int]$p.Id]=$p.ProcessName }
$o.top=@($pr | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { [ordered]@{pid=$_.Id; name=$_.ProcessName; ws=[double]$_.WorkingSet64; cpu_s=[math]::Round([double]$_.CPU,1)} })
$o.services=@(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 200 | ForEach-Object { $_.Name })
$o.stopped_auto=@(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Select-Object -First 30 | ForEach-Object { $_.Name })
$o.users=@((quser 2>$null) | Select-Object -Skip 1 | ForEach-Object { $_.Trim() })
$o.ports=@(Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | Select-Object -First 200 | ForEach-Object { [ordered]@{a=($_.LocalAddress + ':' + $_.LocalPort); p=$names[[int]$_.OwningProcess]} })
$o.reboot=[bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
$o.sshd=[string](Get-Service sshd).Status
$w=[ordered]@{}
foreach($x in @(__WATCH__)){ $sv=Get-Service -Name $x; if($sv){ $w[$x]=[string]$sv.Status } else { $w[$x]='missing' } }
$o.watch=$w
Write-Output ('@@WIN@@' + ($o | ConvertTo-Json -Compress -Depth 4))
"""


def _gb(n):
    return ("%.0fG" % (n / 1073741824.0)) if n >= 10 * 1073741824 else ("%.1fG" % (n / 1073741824.0))


def _pretty_secs(sec):
    return snmp_probe.pretty_ticks(int(sec) * 100) if sec else ""


WIN_STATE = {"Running": "active", "Stopped": "inactive", "StartPending": "activating", "StopPending": "deactivating",
             "Paused": "inactive", "missing": "missing"}


def parse_windows(out, server):
    if "@@WIN@@" not in out:
        return None
    try:
        w = json.loads(out.split("@@WIN@@", 1)[1].strip().splitlines()[0])
    except (ValueError, IndexError):
        return None
    lst = lambda v: v if isinstance(v, list) else ([] if v in (None, "") else [v])   # PS 5.1 unwraps 1-item arrays
    data = {"kind": "windows", "hostname": w.get("hostname") or "", "os": w.get("os") or "Windows",
            "uptime": _pretty_secs(w.get("boot_s")), "cpus": int(w.get("cpus") or 1), "ip": w.get("ip") or "",
            "procs": int(w.get("procs") or 0), "tcp_est": int(w.get("tcp") or 0), "ssh": (w.get("sshd") or "").lower()}
    if w.get("cpu") is not None:
        data["cpu_pct"] = round(float(w["cpu"]), 1)
    tot, free = float(w.get("mem_total_kb") or 0), float(w.get("mem_free_kb") or 0)
    data["mem_total"], data["mem_used"] = int(tot / 1024), int((tot - free) / 1024)
    data["mem_free"] = int(free / 1024)
    data["mem_pct"] = round((tot - free) / tot * 100, 1) if tot else 0
    st, su = float(w.get("swap_total_mb") or 0), float(w.get("swap_used_mb") or 0)
    data["swap_total"], data["swap_used"] = int(st), int(su)
    data["swap_pct"] = round(su / st * 100, 1) if st else 0
    disks = []
    for x in lst(w.get("disks")):
        size, fr = float(x.get("size") or 0), float(x.get("free") or 0)
        if size <= 0:
            continue
        disks.append({"mount": x.get("m") or "?", "size": _gb(size), "used": _gb(size - fr),
                      "pct": "%d%%" % round((size - fr) / size * 100)})
    data["disks"] = disks[:12]
    sysd = next((x for x in disks if x["mount"].upper() == "C:"), disks[0] if disks else None)
    if sysd:
        data["disk_total"], data["disk_used"], data["disk_pct"] = sysd["size"], sysd["used"], sysd["pct"]
    else:
        data["disk_pct"] = "?"
    data["load1"] = data["load5"] = data["load15"] = 0
    if w.get("rx") is not None and w.get("tx") is not None:
        data["net_rx_bytes"], data["net_tx_bytes"] = int(w["rx"]), int(w["tx"])
        data["net_ifaces"] = lst(w.get("ifs"))[:8]
    data["services"] = lst(w.get("services"))[:200]
    data["stopped_auto"] = lst(w.get("stopped_auto"))[:30]
    data["users"] = [{"raw": u} for u in lst(w.get("users")) if u][:20]
    data["ports"] = [{"addr": p.get("a"), "proc": p.get("p") or ""} for p in lst(w.get("ports"))][:200]
    memtot = tot * 1024 or 1
    data["top_procs"] = [{"pid": str(p.get("pid")), "name": p.get("name"), "cpu": "%ss" % p.get("cpu_s"),
                          "mem": "%.1f" % (float(p.get("ws") or 0) / memtot * 100)} for p in lst(w.get("top"))]
    data["containers"] = []
    data["reboot_pending"] = bool(w.get("reboot"))
    data["watch"] = [{"kind": "svc", "name": k, "state": WIN_STATE.get(v, str(v).lower())}
                     for k, v in (w.get("watch") or {}).items()]
    return data


def win_collect(server):
    names = mdb.watch_of(server)["services"]
    script = WIN_SCRIPT.replace("__WATCH__", ",".join("'%s'" % n.replace("'", "") for n in names))
    rc, out, err = mdb.run_input(mdb.ssh_cmd(server, mdb.PS_STDIN, reuse=SSH_REUSE[0]), script.encode("utf-8"), timeout=collect_timeout())
    data = parse_windows(out, server)
    if data:
        return True, data, None
    return False, None, mdb.explain_ssh_error(err) if err.strip() else ("PowerShell 无输出：" + out.strip()[:300] if out.strip() else "无输出")


def collect_one(server):
    try:
        if server["conn_type"] == "agent":                  # 1.7: pull mode only; push agents write their own snapshots
            return hostagent.poll_agent(server)
        if server["conn_type"] == "windows":
            return win_collect(server)
        if server["conn_type"] in mdb.PROBED_TYPES:
            return snmp_probe.collect(server)
        return ssh_collect(server)
    except Exception as e:
        return False, None, "%s: %s" % (type(e).__name__, e)


def due_servers():
    """Objects the central collector collects: enabled, within the licence, not assigned to a collector node (2.0);
    pushed agents write their own snapshots, so they are not dispatched."""
    conn = mdb.connect()
    try:
        tune = tuning.load(conn)                        # 2.50: SSH connection reuse is read once per round
        SSH_REUSE[0] = int(tune["ssh_persist"]) if tune["ssh_reuse"] else 0
        servers = mdb.list_servers(conn, enabled_only=True)
        servers = licensing.allowed(servers, conn)
        modes = hostagent.modes(conn) if any(s["conn_type"] == "agent" for s in servers) else {}
        return [x for x in servers if not x.get("node")
                and (x["conn_type"] != "agent" or modes.get(x["id"]) == "pull")]
    finally:
        conn.close()


def mark_pushed_agents(ts):
    """超过 2 个周期没有上报的推送模式 Agent 记一次失败快照，离线告警照常工作。"""
    conn = mdb.connect()
    try:
        servers = [s for s in licensing.allowed(mdb.list_servers(conn, enabled_only=True), conn)
                   if s["conn_type"] == "agent"]
        if not servers:
            return
        modes = hostagent.modes(conn)
        c = conn.cursor()
        for s in servers:
            if modes.get(s["id"]) == "pull":
                continue
            try:
                msg = hostagent.maybe_mark_offline(c, s, ts)
            except Exception as e:
                print("agent check error:", e, flush=True)
                continue
            if msg:
                print("[%s] %s FAIL %s" % (datetime.fromtimestamp(ts).strftime("%H:%M:%S"), s["id"], msg), flush=True)
        conn.commit()
    finally:
        conn.close()


HA_NODE = None                                              # 2.52: loop() 中的主备状态（单次运行时为 None）


def write_results(results):
    """results: [(server, ts, (ok, data, error))] - one transaction per batch (1.7.0)."""
    if not results:
        return
    try:
        cpu_mode = tuning.load()["cpu_mode"]            # 2.50: CPU averaged over the interval unless switched off
    except Exception:
        cpu_mode = "avg"
    conn = mdb.connect()
    try:                                                # 2.51.2：写入出错时也关闭连接，不占着写锁
        c = conn.cursor()
        for s, ts, (ok, data, error) in results:
            if ok and data:
                add_rates(c, s["id"], ts, data, cpu_mode)
                if data.get("kind") == "device":
                    snmp_probe.grade(data)
            c.execute("INSERT INTO snapshots(ts, server_id, ok, data, error, m) VALUES(?,?,?,?,?,?)",
                      (ts, s["id"], 1 if ok else 0,
                       json.dumps(data, ensure_ascii=False, separators=(",", ":")) if data else None, error,
                       mdb.trend_metrics(data) if data else None))
            if not QUIET:
                print("[%s] %s %s" % (datetime.fromtimestamp(ts).strftime("%H:%M:%S"),
                                      s["id"], "OK" if ok else "FAIL " + str(error)), flush=True)
        mdb.set_meta(conn, "last_cycle", str(int(time.time())))
        conn.commit()
    finally:
        conn.close()


QUIET = os.environ.get("MONITOR_COLLECT_QUIET") == "1"


class Scheduler(object):
    """1.7.0: rounds are dispatched to a long-lived pool and written as results arrive, so one slow or hung object
    no longer holds back everything else; an object still running from an earlier round is not started twice;
    objects that keep failing are tried every BACKOFF_EVERY rounds (always when someone asks to collect now)."""

    def __init__(self):
        self.pool, self.size = None, 0
        self.running = {}            # sid -> future
        self.fails = {}              # sid -> consecutive failures
        self.done = []               # finished results waiting to be written
        self.lock = threading.Lock()
        self.round_no = 0
        self.round_futs = []
        self.round_ts = 0
        self.backoff_after = 3

    def _ensure_pool(self, n):
        want = worker_count(n)
        if self.pool is None or want != self.size:
            if self.pool is not None:
                self.pool.shutdown(wait=False)
            self.pool, self.size = ThreadPoolExecutor(max_workers=want), want

    def _run(self, server, ts):
        res = collect_one(server)
        with self.lock:
            self.done.append((server, ts, res))
            self.running.pop(server["id"], None)
            self.fails[server["id"]] = 0 if res[0] else self.fails.get(server["id"], 0) + 1
        return res

    def start_round(self, forced=False):
        servers = due_servers()
        try:
            conn = mdb.connect()
            try:
                cfg, _ = alerts.load_settings(conn)
                self.backoff_after = max(3, int(alerts.thresholds_for(cfg, "")["offline_after"]))
            finally:
                conn.close()
        except Exception:
            self.backoff_after = 3
        self._ensure_pool(len(servers))
        self.round_no += 1
        ts = int(time.time())
        try:
            mark_pushed_agents(ts)
        except Exception as e:
            print("agent check error:", e, flush=True)
        self.round_ts, self.round_futs = ts, []
        skipped = 0
        for s in servers:
            sid = s["id"]
            with self.lock:
                if sid in self.running:
                    skipped += 1
                    continue
                if not forced and self.fails.get(sid, 0) >= self.backoff_after and self.round_no % BACKOFF_EVERY:
                    skipped += 1
                    continue
                f = self.pool.submit(self._run, s, ts)
                self.running[sid] = f
            self.round_futs.append(f)
        return len(self.round_futs), skipped

    def flush(self):
        with self.lock:
            batch, self.done = self.done, []
        if batch and HA_NODE is not None and not HA_NODE.active:   # 2.52：已失去租约（备机已接管），不写入，避免重复数据
            print("lease lost, %d result(s) of this node discarded" % len(batch), flush=True)
            return 0
        write_results(batch)
        return len(batch)

    def round_finished(self):
        return all(f.done() for f in self.round_futs)

    def wait_round(self, timeout=None):
        """Block until the current round has finished (used by collect_all and tools); writes as it goes."""
        end = time.time() + (timeout if timeout is not None else 10 ** 9)
        while time.time() < end:
            pending = [f for f in self.round_futs if not f.done()]
            if not pending:
                break
            wait(pending, timeout=min(FLUSH_SECS, max(0.05, end - time.time())))
            self.flush()
        self.flush()


SCHED = Scheduler()


def collect_all():
    """One complete round (dispatch, wait, write). Kept for tools and tests; the service uses loop()."""
    SCHED.start_round(forced=True)
    SCHED.wait_round()


def cpu_average(prev, data):
    """2.50: average CPU usage between two snapshots from cumulative /proc/stat jiffies; None when not computable
    (first sample, counters reset after a reboot, or a gap longer than an hour)."""
    a, b = prev.get("cpu_ticks"), data.get("cpu_ticks")
    try:
        dt, didle = float(b[0]) - float(a[0]), float(b[1]) - float(a[1])
    except (TypeError, ValueError, IndexError, KeyError):
        return None
    if dt <= 0 or didle < 0 or didle > dt:
        return None
    return round(max(0.0, min(100.0, (1 - didle / dt) * 100)), 1)


def add_rates(c, sid, ts, data, cpu_mode=None):
    """Network throughput (bytes/s) from the previous successful snapshot of the same server;
    v2.10: also per interface for network devices (in_bps / out_bps, bytes per second);
    2.50: CPU usage averaged over the whole interval (cpu_mode "avg"), the 1-second value stays in cpu_now."""
    if "net_rx_bytes" not in data and not data.get("ifs") and not data.get("items") and not data.get("cpu_ticks"):
        return
    row = c.execute("SELECT ts, data FROM snapshots WHERE server_id=? AND ok=1 ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    if not row:
        return
    try:
        prev = json.loads(row["data"] or "{}")
    except ValueError:
        return
    dt = ts - row["ts"]
    if not (0 < dt <= 3600):
        return
    if data.get("cpu_ticks"):
        if cpu_mode is None:
            try:
                cpu_mode = tuning.load()["cpu_mode"]
            except Exception:
                cpu_mode = "avg"
        avg = cpu_average(prev, data) if cpu_mode == "avg" else None
        if avg is not None:
            if data.get("cpu_pct") is not None:
                data.setdefault("cpu_now", data["cpu_pct"])
            data["cpu_pct"] = avg
            data["cpu_avg"] = 1
    if data.get("items") and prev.get("items"):                       # v2.12 template counters
        snmp_probe.add_counter_rates(prev, data, dt)
    if data.get("ifs") and prev.get("ifs"):
        old = {x.get("idx"): x for x in prev["ifs"]}
        for x in data["ifs"]:
            p = old.get(x.get("idx"))
            if not p:
                continue
            for k, r in (("in_oct", "in_bps"), ("out_oct", "out_bps")):
                a, b = p.get(k), x.get(k)
                if isinstance(a, int) and isinstance(b, int) and b >= a:
                    x[r] = int((b - a) / dt)
    if "net_rx_bytes" not in prev or "net_rx_bytes" not in data:
        return
    drx, dtx = data["net_rx_bytes"] - prev["net_rx_bytes"], data["net_tx_bytes"] - prev["net_tx_bytes"]
    if drx >= 0 and dtx >= 0:                      # negative = counters reset (reboot)
        data["net_rx_rate"], data["net_tx_rate"] = int(drx / dt), int(dtx / dt)


def collect_requested(since):
    conn = mdb.connect()
    try:
        v = mdb.get_meta(conn, "collect_now")
    finally:
        conn.close()
    return v is not None and int(v) > since


_baseline_thread = None


def start_baseline():
    """Daily security baseline runs in the background so it never delays collection or alerts."""
    global _baseline_thread
    if _baseline_thread and _baseline_thread.is_alive():
        return

    def work():
        try:
            done = secscan.run_due()                  # v2.15.2: every security check by its own schedule
            if done:
                print("security scans: %s" % ", ".join(done), flush=True)
        except Exception as e:
            print("security scan error:", e, flush=True)
        try:
            res = storage.run_due()                   # v2.15: retention, compaction, database space reclaim (hourly)
            if res and (res.get("freed") or res.get("low_disk")):
                print("storage: freed %d bytes%s" % (res["freed"], ", LOW DISK" if res["low_disk"] else ""), flush=True)
        except Exception as e:
            print("storage maintenance error:", e, flush=True)
        try:
            import traces
            removed = traces.prune()                  # 2.41: spans retention (default 7 days)
            if removed:
                print("traces: pruned %d span(s)" % removed, flush=True)
        except Exception as e:
            print("trace prune error:", e, flush=True)
    _baseline_thread = threading.Thread(target=work, daemon=True)
    _baseline_thread.start()


def maintain_traces(now=None, evaluate_rules=False):
    """每个短周期完成采样决策；告警评估由调用方限制为每分钟一次。"""
    import traces
    now = int(now or time.time())
    sampled = traces.flush_sampling(now)
    events = traces.run_rules(now) if evaluate_rules else []
    return sampled, events


def loop():
    """1.7.0 async rounds (Scheduler) combined with 2.40 HA lease, 2.47 trace maintenance and 2.36 custom reports."""
    last, open_round, last_flush, last_trace_rules = 0, False, 0, 0
    interval, interval_at = INTERVAL, 0
    global HA_NODE
    node = ha.CollectorHA()                               # 2.40: 主备。同一批对象只由持租约的节点采集
    HA_NODE = node
    node.start_keepalive()                                # 2.52: 后台续租，长时间的一轮采集不会丢失租约
    try:
        while True:
            now = time.time()
            try:
                active = node.tick()
            except Exception as e:
                print("ha lease error:", e, flush=True)
                active = node.active if node.last_beat else True   # 租约异常时保持角色；首轮维持单实例行为
            if not active:
                open_round = False                        # 2.52: 已由备机接管；本节点仍在跑的采集结果陆续丢弃
                try:
                    SCHED.flush()
                except Exception as e:
                    print("write error:", e, flush=True)
                time.sleep(POLL)
                continue
            try:
                evaluate = now - last_trace_rules >= 60
                sampled, events = maintain_traces(now, evaluate)  # 2.47: 采样独立于五分钟的指标采集
                if evaluate:
                    last_trace_rules = now
                if sampled["kept"] or sampled["dropped"]:
                    print("traces: kept %d, dropped %d" % (sampled["kept"], sampled["dropped"]), flush=True)
                if events:
                    print("trace alerts: %d event(s)" % len(events), flush=True)
            except Exception as e:
                print("trace maintenance error:", e, flush=True)
            if now - interval_at >= 30:                   # 2.50: the cycle length is chosen in the UI (tuning)
                try:
                    interval = tuning.collect_interval()
                except Exception as e:
                    print("tuning read error:", e, flush=True)
                interval_at = now
            forced = collect_requested(int(last))
            if not open_round and (now - last >= interval or forced):
                last = time.time()
                try:
                    n, skipped = SCHED.start_round(forced=forced)
                    print("round %d: %d object(s) started, %d skipped (still running / backing off), pool %d"
                          % (SCHED.round_no, n, skipped, SCHED.size), flush=True)
                    open_round = True
                except Exception as e:
                    print("collect error:", e, flush=True)
            if now - last_flush >= FLUSH_SECS:
                last_flush = now
                try:
                    SCHED.flush()
                except Exception as e:
                    print("write error:", e, flush=True)
            if open_round and (SCHED.round_finished() or time.time() - last >= interval * 0.9):
                open_round = False
                try:
                    SCHED.flush()
                except Exception as e:
                    print("write error:", e, flush=True)
                try:
                    sites.check_all()
                except Exception as e:
                    print("site check error:", e, flush=True)
                start_baseline()
                try:
                    reports.send_if_due()
                except Exception as e:
                    print("report error:", e, flush=True)
                try:
                    import reportdefs
                    reportdefs.run_due(now)
                except Exception as e:
                    print("custom report error:", e, flush=True)
                try:
                    events = alerts.run_notifications()
                    if events:
                        print("alerts: %d event(s)" % len(events), flush=True)
                except Exception as e:
                    print("notify error:", e, flush=True)
            time.sleep(1 if open_round else POLL)
    finally:
        node.stop()                                       # 正常退出时释放租约，备机立即接管


if __name__ == "__main__":
    mdb.init_db()
    try:
        import cloudmon                                 # 1.6.2: cloud accounts, own thread, isolated per account
        cloudmon.start_thread()
    except Exception as e:
        print("cloud monitor not started:", e, flush=True)
    import demo
    if demo.DEMO:                                       # 1.4.1: demo installation, simulated data only
        demo.loop()
    print("collector started, interval=%ds" % tuning.collect_interval(), flush=True)
    import signal
    signal.signal(signal.SIGTERM, lambda *_a: sys.exit(0))   # 2.52: systemctl stop 时走 finally 释放租约，备机立即接管
    loop()
