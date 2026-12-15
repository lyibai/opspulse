#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Security baseline check per server (v2.4; v2.15 adds Windows, network devices, OS end-of-life and a score). READ-ONLY: only reads configuration and state, never changes anything.
Runs automatically once a day from the collector and on demand from the console. Results are kept in
meta "baseline:<server id>" (latest run only). Findings carry an industry-practice recommendation; whether to
change a server is the administrator's decision (and goes through change control).

Python 3.6, standard library only.
"""
import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor

import monitor_db as mdb

INTERVAL = 24 * 3600
RISKY_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
               11211: "Memcached", 2375: "Docker API（无加密）", 2379: "etcd", 5984: "CouchDB", 8086: "InfluxDB",
               9000: "PHP-FPM / 管理端口", 8888: "宝塔面板（默认端口）", 3389: "远程桌面", 23: "Telnet", 21: "FTP",
               445: "SMB", 111: "rpcbind", 5900: "VNC"}

SCRIPT = r'''
echo "@@BEGIN@@"
echo "@@SSHD@@"
sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|maxauthtries|x11forwarding|kbdinteractiveauthentication|challengeresponseauthentication) '
echo "@@FW@@"
echo "firewalld|$(systemctl is-active firewalld 2>/dev/null)"
echo "ufw|$(ufw status 2>/dev/null | head -1)"
echo "iptables|$(iptables -S 2>/dev/null | grep -cv '^-P')"
echo "nft|$(nft list ruleset 2>/dev/null | grep -c 'rule\|accept\|drop')"
echo "@@F2B@@"
echo "$(systemctl is-active fail2ban 2>/dev/null)"
echo "@@UPDATES@@"
if command -v yum >/dev/null 2>&1; then
  echo "pm|yum"
  echo "sec|$(timeout 60 yum -q -C updateinfo list security 2>/dev/null | grep -c . )"
  echo "all|$(timeout 60 yum -q -C check-update 2>/dev/null | grep -c '^[A-Za-z0-9]')"
  command -v needs-restarting >/dev/null 2>&1 && { needs-restarting -r >/dev/null 2>&1; echo "reboot|$?"; }
elif command -v apt-get >/dev/null 2>&1; then
  echo "pm|apt"
  echo "sec|$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst.*-security')"
  echo "all|$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst')"
  [ -f /var/run/reboot-required ] && echo "reboot|1" || echo "reboot|0"
fi
echo "@@UID0@@"
awk -F: '$3==0{print $1}' /etc/passwd 2>/dev/null
echo "@@EMPTYPW@@"
awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
echo "@@SHADOW@@"
stat -c '%a' /etc/shadow 2>/dev/null
echo "@@PORTS@@"
command -v ss >/dev/null 2>&1 || echo "NOSS"
ss -tulnpH 2>/dev/null | awk '{print $1"|"$5"|"$7}' | head -80
echo "@@TIME@@"
timedatectl 2>/dev/null | grep -Ei 'synchronized|NTP service|NTP enabled'
echo "@@SELINUX@@"
(getenforce 2>/dev/null || (aa-status --enabled 2>/dev/null && echo apparmor) || echo none) | head -1
echo "@@FAILED@@"
(journalctl -u sshd -u ssh --since "24 hours ago" --no-pager 2>/dev/null; grep -h 'Failed password' /var/log/secure /var/log/auth.log 2>/dev/null | tail -5000) | grep -c 'Failed password'
echo "@@OSREL@@"
. /etc/os-release 2>/dev/null; echo "$ID|$VERSION_ID|$PRETTY_NAME"
echo "@@KEYS@@"
grep -c . /root/.ssh/authorized_keys 2>/dev/null || echo 0
echo "@@END@@"
'''


def _sections(text):
    if "@@BEGIN@@" not in text or "@@END@@" not in text:
        return None
    body = text.split("@@BEGIN@@", 1)[1].split("@@END@@", 1)[0]
    out, cur = {}, None
    for line in body.splitlines():
        if line.startswith("@@") and line.endswith("@@"):
            cur = line.strip("@").lower()
            out[cur] = []
        elif cur:
            out[cur].append(line.strip())
    return out


def _kv(lines, sep="|"):
    d = {}
    for l in lines:
        if sep in l:
            k, v = l.split(sep, 1)
            d[k.strip().lower()] = v.strip()
    return d


def _int(v, default=0):
    try:
        return int(str(v).strip().split()[0])
    except (ValueError, IndexError):
        return default


def analyse(text):
    """Turn the script output into findings: [{id, title, lv: ok|info|warn|crit, detail, advice}]."""
    sec = _sections(text)
    if sec is None:
        return None
    f = []

    def add(i, title, lv, detail, advice=""):
        f.append({"id": i, "title": title, "lv": lv, "detail": detail, "advice": advice})

    ssh = {}
    for l in sec.get("sshd", []):
        p = l.split(None, 1)
        if len(p) == 2:
            ssh[p[0].lower()] = p[1].lower()
    if not ssh:
        add("ssh", "SSH 配置", "info", "无法读取 sshd 配置（需要 root）")
    else:
        pw = ssh.get("passwordauthentication") == "yes"
        root = ssh.get("permitrootlogin", "")
        if root == "yes" and pw:
            add("ssh_root", "root 远程登录", "crit", "允许 root 用密码登录（PermitRootLogin yes + PasswordAuthentication yes）",
                "行业通行做法：PermitRootLogin prohibit-password（root 仅允许密钥），或改用普通账号 + sudo。监控平台使用密钥登录，不受影响。")
        elif root == "yes":
            add("ssh_root", "root 远程登录", "warn", "PermitRootLogin yes（当前密码登录已关闭，风险较低）",
                "建议改为 prohibit-password，防止日后误开密码登录。")
        else:
            add("ssh_root", "root 远程登录", "ok", "PermitRootLogin %s" % (root or "未知"))
        if pw:
            add("ssh_pw", "SSH 密码登录", "warn", "PasswordAuthentication yes：可被暴力破解",
                "行业通行做法：确认所有管理员已用密钥登录后，设为 PasswordAuthentication no。按变更流程执行，并保留一个已登录的会话以便回退。")
        else:
            add("ssh_pw", "SSH 密码登录", "ok", "已关闭，仅允许密钥")
        if ssh.get("permitemptypasswords") == "yes":
            add("ssh_empty", "空密码登录", "crit", "PermitEmptyPasswords yes", "设为 no。")
        port = ssh.get("port", "")
        add("ssh_port", "SSH 端口", "info", "端口 %s%s" % (port, "（默认端口，扫描较多）" if port == "22" else ""))
        tries = _int(ssh.get("maxauthtries"), 6)
        if tries > 6:
            add("ssh_tries", "SSH 最大尝试次数", "warn", "MaxAuthTries %d" % tries, "建议 3–6。")
        if ssh.get("x11forwarding") == "yes":
            add("ssh_x11", "X11 转发", "info", "X11Forwarding yes", "服务器通常不需要，可设为 no。")

    fw = _kv(sec.get("fw", []))
    active = []
    if fw.get("firewalld") == "active":
        active.append("firewalld")
    if "active" in fw.get("ufw", "").lower() and "inactive" not in fw.get("ufw", "").lower():
        active.append("ufw")
    if _int(fw.get("iptables")) > 0:
        active.append("iptables（%s 条规则）" % _int(fw.get("iptables")))
    if _int(fw.get("nft")) > 0 and not active:
        active.append("nftables")
    if active:
        add("firewall", "主机防火墙", "ok", "已启用：" + "、".join(active))
    else:
        add("firewall", "主机防火墙", "warn", "未发现启用的主机防火墙规则",
            "云服务器通常还有安全组。行业通行做法是安全组 + 主机防火墙两层，只放行必要端口。")

    f2b = (sec.get("f2b") or [""])[0]
    if f2b == "active":
        add("fail2ban", "登录防暴力破解（fail2ban）", "ok", "运行中")
    else:
        lv = "warn" if ssh.get("passwordauthentication") == "yes" else "info"
        add("fail2ban", "登录防暴力破解（fail2ban）", lv, "未运行",
            "允许密码登录时建议启用 fail2ban；已仅用密钥时为可选项。")

    up = _kv(sec.get("updates", []))
    if up.get("pm"):
        s, a = _int(up.get("sec")), _int(up.get("all"))
        if s:
            add("updates", "待装安全更新", "warn", "%d 个安全更新（共 %d 个可更新）" % (s, a),
                "按维护窗口安装并验证业务；内核更新需重启。")
        else:
            add("updates", "待装安全更新", "ok" if a == 0 else "info",
                "无安全更新" + ("，另有 %d 个普通更新" % a if a else "") +
                ("（基于本机已缓存的软件源信息）" if up.get("pm") == "yum" else ""))
        if up.get("reboot") == "1":
            add("reboot", "待重启", "warn", "系统更新后尚未重启（新内核 / 库未生效）", "安排维护窗口重启。")

    uid0 = [u for u in sec.get("uid0", []) if u and u != "root"]
    if uid0:
        add("uid0", "额外的 root 级账号", "crit", "UID 为 0 的账号：" + "、".join(uid0), "核实用途，非必要请删除。")
    else:
        add("uid0", "额外的 root 级账号", "ok", "只有 root")
    empty = [u for u in sec.get("emptypw", []) if u]
    if empty:
        add("emptypw", "空密码账号", "crit", "无密码的账号：" + "、".join(empty[:10]), "为这些账号设置密码或锁定（passwd -l）。")
    mode = (sec.get("shadow") or [""])[0]
    if mode and mode not in ("0", "000", "400", "600", "640"):
        add("shadow", "密码文件权限", "crit", "/etc/shadow 权限为 %s，其他用户可读" % mode, "改为 000 或 640。")

    public, risky = [], []
    if "NOSS" in sec.get("ports", []):
        add("ports", "对外监听端口", "info", "无法读取（服务器缺少 ss 命令，iproute 软件包）")
    for l in [x for x in sec.get("ports", []) if x != "NOSS"]:
        p = l.split("|")
        if len(p) < 2:
            continue
        addr = p[1]
        host, _, port = addr.rpartition(":")
        if host.strip("[]") in ("127.0.0.1", "::1", "localhost") or host.startswith("127.") or "%lo" in host:
            continue
        port = _int(port, -1)
        proc = p[2].split('"')[1] if len(p) > 2 and '"' in p[2] else ""
        public.append("%s/%d%s" % (p[0], port, "（%s）" % proc if proc else ""))
        if port in RISKY_PORTS:
            risky.append("%d %s%s" % (port, RISKY_PORTS[port], "（%s）" % proc if proc else ""))
    if risky:
        add("risky_ports", "高风险端口对外监听", "crit", "监听在所有网卡：" + "；".join(sorted(set(risky))),
            "数据库 / 缓存 / 管理端口应只监听 127.0.0.1 或内网，并用安全组限制来源。注意：安全组已拦截时实际风险较低，请一并核对。")
    if "NOSS" not in sec.get("ports", []):
        add("ports", "对外监听端口", "info", "、".join(sorted(set(public))[:40]) or "无",
            "核对每个端口是否必要；不需要对外的服务改为只监听 127.0.0.1。")

    tl = " ".join(sec.get("time", [])).lower()
    if "synchronized: yes" in tl:
        add("time", "时间同步", "ok", "已同步（二次验证依赖准确时间）")
    elif tl:
        add("time", "时间同步", "warn", "未同步", "启用 chronyd / systemd-timesyncd；时间偏差会导致验证码失败、日志时间错乱。")
    se = (sec.get("selinux") or ["none"])[0].lower()
    add("mac", "强制访问控制（SELinux / AppArmor）", "info", {"enforcing": "SELinux 强制模式", "permissive": "SELinux 宽容模式",
                                                         "disabled": "SELinux 已关闭", "apparmor": "AppArmor 已启用"}.get(se, "未启用"))
    failed = _int((sec.get("failed") or ["0"])[-1])
    if failed > 200 and f2b != "active":
        add("failed", "SSH 暴力破解尝试", "warn", "近 24 小时约 %d 次密码失败" % failed, "建议关闭密码登录或启用 fail2ban。")
    else:
        add("failed", "SSH 暴力破解尝试", "info", "近 24 小时约 %d 次密码失败" % failed)
    osr = (sec.get("osrel") or [""])[0].split("|")
    if len(osr) >= 2 and osr[0]:
        eol_check(add, osr[0].lower(), osr[1], osr[2] if len(osr) > 2 else osr[0])
    add("keys", "root 授权密钥", "info", "/root/.ssh/authorized_keys 中有 %d 个公钥" % _int((sec.get("keys") or ["0"])[0]),
        "定期核对，删除离职人员或不再使用的密钥（监控平台的公钥注释为 monitor）。")
    return f


# Public end-of-support dates (vendor lifecycle pages). Linux: end of standard / free security updates.
OS_EOL = {("centos", "6"): "2020-11-30", ("centos", "7"): "2024-06-30", ("centos", "8"): "2021-12-31",
          ("rhel", "7"): "2024-06-30", ("rhel", "8"): "2029-05-31", ("rhel", "9"): "2032-05-31",
          ("rocky", "8"): "2029-05-31", ("rocky", "9"): "2032-05-31", ("almalinux", "8"): "2029-03-01",
          ("almalinux", "9"): "2032-05-31", ("ubuntu", "16.04"): "2021-04-30", ("ubuntu", "18.04"): "2023-05-31",
          ("ubuntu", "20.04"): "2025-05-31", ("ubuntu", "22.04"): "2027-06-30", ("ubuntu", "24.04"): "2029-06-30",
          ("debian", "9"): "2022-06-30", ("debian", "10"): "2024-06-30", ("debian", "11"): "2026-08-31",
          ("debian", "12"): "2028-06-30", ("alinux", "2"): "2024-03-31", ("anolis", "7"): "2024-06-30"}
WIN_EOL = [("2008", "2020-01-14"), ("2012", "2023-10-10"), ("2016", "2027-01-12"), ("2019", "2029-01-09"),
           ("2022", "2031-10-14"), ("2025", "2034-10-10"), ("Windows 7", "2020-01-14"), ("Windows 8", "2023-01-10"),
           ("Windows 10", "2025-10-14")]


def _eol_add(add, name, eol):
    days = int((time.mktime(time.strptime(eol, "%Y-%m-%d")) - time.time()) // 86400)
    if days < 0:
        add("eol", "系统生命周期", "crit", "%s 已于 %s 停止安全更新" % (name, _dmy(eol)),
            "停止支持的系统不再有官方安全补丁，新漏洞无法修复。行业通行做法：规划迁移到仍受支持的版本"
            "（如 Rocky / AlmaLinux / Ubuntu LTS / 新版 Windows Server），迁移前加强访问限制。")
    elif days < 180:
        add("eol", "系统生命周期", "warn", "%s 将于 %s 停止安全更新（剩 %d 天）" % (name, _dmy(eol), days), "尽早规划升级。")
    else:
        add("eol", "系统生命周期", "ok", "%s 支持至 %s" % (name, _dmy(eol)))


def _dmy(iso):
    y, m, d = iso.split("-")
    return "%s/%s/%s" % (d, m, y)


def eol_check(add, os_id, version, pretty):
    major = version if os_id == "ubuntu" else version.split(".")[0]
    eol = OS_EOL.get((os_id, major))
    if eol:
        _eol_add(add, pretty, eol)
    else:
        add("eol", "系统生命周期", "info", "%s（生命周期表中没有此版本，请自行核对）" % pretty)


def win_eol(add, caption):
    for key, eol in WIN_EOL:
        if key in caption:
            return _eol_add(add, caption, eol)
    if "Windows 11" not in caption:
        add("eol", "系统生命周期", "info", "%s（请自行核对微软生命周期）" % caption)


def score(findings):
    """0–100: 100 minus weighted findings (crit 20, warn 6, info that carries advice 1, capped)."""
    c = summarize(findings or [])
    return max(0, 100 - 20 * c.get("crit", 0) - 6 * c.get("warn", 0))


def summarize(findings):
    c = {"crit": 0, "warn": 0, "info": 0, "ok": 0}
    for x in findings:
        c[x["lv"]] = c.get(x["lv"], 0) + 1
    return c


# ------------------------------------------------------------------ Windows (v2.15), read-only PowerShell
WIN_SEC = r"""
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$os=Get-CimInstance Win32_OperatingSystem
$o.caption=($os.Caption -replace 'Microsoft ','')
$o.build=$os.Version
$mp=Get-MpComputerStatus
if($mp){$o.av=[ordered]@{on=[bool]$mp.AntivirusEnabled;rt=[bool]$mp.RealTimeProtectionEnabled;age=[int]$mp.AntivirusSignatureAge}}
else{$o.av3=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object {$_.displayName})}
$o.fw=@(Get-NetFirewallProfile | ForEach-Object {[ordered]@{n=[string]$_.Name;on=[bool]$_.Enabled}})
$hf=Get-HotFix | Where-Object {$_.InstalledOn} | Sort-Object InstalledOn -Descending | Select-Object -First 1
if($hf){$o.last_kb=[string]$hf.HotFixID;$o.last_kb_days=[int]((Get-Date)-$hf.InstalledOn).TotalDays}
try{$us=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$us.Online=$false
 $r=$us.Search("IsInstalled=0 and Type='Software' and IsHidden=0");$sec=0
 foreach($u in $r.Updates){if($u.MsrcSeverity -or ($u.Categories | Where-Object {$_.Name -eq 'Security Updates'})){$sec++}}
 $o.upd=[ordered]@{all=[int]$r.Updates.Count;sec=$sec}}catch{}
$o.reboot=[bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
$smb=Get-SmbServerConfiguration
if($smb){$o.smb1=[bool]$smb.EnableSMB1Protocol;$o.smb_sign=[bool]$smb.RequireSecuritySignature}
$ts=Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$rdp=Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$o.rdp=[ordered]@{on=($ts.fDenyTSConnections -eq 0);nla=($rdp.UserAuthentication -eq 1);port=[int]$rdp.PortNumber}
$o.admins=@(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object {[string]$_.Name})
$o.guest=[bool](Get-LocalUser | Where-Object {$_.SID -like '*-501'}).Enabled
$o.admin500=[bool](Get-LocalUser | Where-Object {$_.SID -like '*-500'}).Enabled
$o.uac=((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA -eq 1)
$o.pol=@(net accounts 2>$null | Where-Object {$_ -match ':'})
$bl=Get-BitLockerVolume -MountPoint $env:SystemDrive
if($bl){$o.bitlocker=[string]$bl.ProtectionStatus}
$o.listen=@(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalAddress -notmatch '^(127\.|::1)'} | ForEach-Object {
  [string]$_.LocalPort + '|' + (Get-Process -Id $_.OwningProcess).ProcessName} | Sort-Object -Unique)
$cfg="$env:ProgramData\ssh\sshd_config"
if(Test-Path $cfg){$o.sshd_pw=@(Select-String -Path $cfg -Pattern '^\s*PasswordAuthentication\s+(\S+)' | ForEach-Object {$_.Matches[0].Groups[1].Value})}
$o.failed=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 3000).Count
'@@WSEC@@' + ($o | ConvertTo-Json -Depth 4 -Compress)
"""

WIN_RISKY = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL",
             5900: "VNC", 6379: "Redis", 27017: "MongoDB", 5985: "WinRM（HTTP）", 135: "RPC", 139: "NetBIOS"}


def analyse_windows(text):
    if "@@WSEC@@" not in (text or ""):
        return None
    try:
        w = json.loads(text.split("@@WSEC@@", 1)[1].strip().splitlines()[0])
    except (ValueError, IndexError):
        return None
    f = []

    def add(i, title, lv, detail, advice=""):
        f.append({"id": i, "title": title, "lv": lv, "detail": detail, "advice": advice})

    cap = str(w.get("caption") or "Windows")
    win_eol(add, cap + (" (%s)" % w["build"] if w.get("build") else ""))
    av = w.get("av")
    if isinstance(av, dict):
        if not av.get("on") or not av.get("rt"):
            add("av", "防病毒（Microsoft Defender）", "crit", "防病毒%s，实时保护%s" % ("已开启" if av.get("on") else "未开启",
                                                                       "已开启" if av.get("rt") else "未开启"),
                "开启实时保护；如使用第三方防病毒软件，请确认其正常运行。")
        elif _int(av.get("age")) > 7:
            add("av", "防病毒（Microsoft Defender）", "warn", "病毒库 %d 天未更新" % _int(av.get("age")), "检查 Windows 更新或 WSUS 是否正常。")
        else:
            add("av", "防病毒（Microsoft Defender）", "ok", "实时保护开启，病毒库 %d 天内" % max(1, _int(av.get("age"))))
    elif w.get("av3"):
        add("av", "防病毒", "info", "第三方：" + "、".join(str(x) for x in w["av3"][:3]))
    else:
        add("av", "防病毒", "warn", "未检测到防病毒软件状态", "确认已安装并启用防病毒软件。")
    fw = [x for x in (w.get("fw") or []) if isinstance(x, dict)]
    off = [x.get("n") for x in fw if not x.get("on")]
    if not fw:
        add("firewall", "Windows 防火墙", "info", "无法读取")
    elif off:
        add("firewall", "Windows 防火墙", "warn", "以下配置文件已关闭：" + "、".join(str(x) for x in off),
            "行业通行做法：域 / 专用 / 公用三个配置文件全部开启，只放行必要端口。")
    else:
        add("firewall", "Windows 防火墙", "ok", "全部配置文件已开启")
    upd = w.get("upd")
    if isinstance(upd, dict):
        if _int(upd.get("sec")):
            add("updates", "待装安全更新", "warn", "%d 个安全更新（共 %d 个）" % (_int(upd.get("sec")), _int(upd.get("all"))),
                "按维护窗口安装并重启验证。")
        else:
            add("updates", "待装安全更新", "ok" if not _int(upd.get("all")) else "info",
                "无安全更新" + ("，另有 %d 个更新" % _int(upd.get("all")) if _int(upd.get("all")) else "") + "（基于本机上次检查更新的结果）")
    if w.get("last_kb_days") is not None:
        d = _int(w.get("last_kb_days"))
        add("patch_age", "最近一次补丁", "warn" if d > 60 else "ok", "%s，%d 天前安装" % (w.get("last_kb") or "?", d),
            "超过两个月未安装补丁，请确认更新机制是否正常。" if d > 60 else "")
    if w.get("reboot"):
        add("reboot", "待重启", "warn", "更新安装后尚未重启", "安排维护窗口重启。")
    if w.get("smb1"):
        add("smb1", "SMBv1 协议", "crit", "SMBv1 已开启（永恒之蓝 / WannaCry 利用的协议）",
            "关闭：Set-SmbServerConfiguration -EnableSMB1Protocol $false，并卸载 SMB1 功能；先确认没有老设备依赖。")
    elif "smb1" in w:
        add("smb1", "SMBv1 协议", "ok", "已关闭")
    rdp = w.get("rdp") or {}
    if rdp.get("on"):
        if not rdp.get("nla"):
            add("rdp", "远程桌面", "crit", "远程桌面已开启但未要求网络级身份验证（NLA），端口 %s" % rdp.get("port"),
                "开启 NLA；远程桌面只对 VPN / 堡垒机地址开放，不要直接暴露到公网。")
        else:
            add("rdp", "远程桌面", "info", "已开启，要求 NLA，端口 %s" % rdp.get("port"), "确认安全组只允许管理地址访问。")
    admins = [str(x) for x in (w.get("admins") or [])]
    if admins:
        add("admins", "本地管理员组", "warn" if len(admins) > 4 else "info", "、".join(admins[:12]),
            "定期核对，删除不再需要的账号。")
    if w.get("guest"):
        add("guest", "来宾账户", "crit", "Guest 账户已启用", "禁用 Guest 账户。")
    if w.get("admin500"):
        add("admin500", "内置 Administrator", "info", "内置 Administrator 账户已启用", "行业通行做法：重命名或禁用，改用具名管理员账号。")
    if w.get("uac") is False:
        add("uac", "用户账户控制（UAC）", "warn", "UAC 已关闭", "开启 EnableLUA。")
    pol = {}
    for line in w.get("pol") or []:
        k, _, v = str(line).partition(":")
        pol[k.strip().lower()] = v.strip()
    ml = next((v for k, v in pol.items() if "minimum password length" in k or "密码长度最小值" in k), None)
    lt = next((v for k, v in pol.items() if "lockout threshold" in k or "锁定阈值" in k), None)
    if ml is not None:
        n = _int(ml)
        add("pwlen", "密码最小长度", "warn" if n < 8 else "ok", "%d 位" % n, "建议不少于 12 位（行业通行做法）。" if n < 8 else "")
    if lt is not None:
        never = not any(ch.isdigit() for ch in lt) or _int(lt) == 0
        add("lockout", "账户锁定策略", "warn" if never else "ok", "从不锁定" if never else "失败 %s 次后锁定" % lt,
            "设置锁定阈值（如 10 次）防止暴力破解。" if never else "")
    if w.get("bitlocker") is not None:
        add("bitlocker", "系统盘加密（BitLocker）", "info", "已开启" if str(w.get("bitlocker")) in ("1", "On") else "未开启",
            "云服务器通常由云平台提供磁盘加密；本地 / 笔记本建议开启。")
    risky, ports = [], []
    for item in w.get("listen") or []:
        port, _, proc = str(item).partition("|")
        port = _int(port, -1)
        ports.append("%d%s" % (port, "（%s）" % proc if proc else ""))
        if port in WIN_RISKY:
            risky.append("%d %s" % (port, WIN_RISKY[port]))
    if risky:
        add("risky_ports", "高风险端口监听", "warn", "；".join(sorted(set(risky))),
            "确认安全组 / 防火墙已限制来源；不需要的服务请停用。")
    if ports:
        add("ports", "监听端口", "info", "、".join(sorted(set(ports))[:40]), "核对每个端口是否必要。")
    pw = [str(x).lower() for x in (w.get("sshd_pw") or [])]
    if pw and pw[-1] != "no" or (not pw and "sshd_pw" in w):
        add("ssh_pw", "OpenSSH 密码登录", "warn", "未关闭密码登录", "确认管理员已用密钥后，设 PasswordAuthentication no。")
    failed = _int(w.get("failed"))
    add("failed", "登录失败（24 小时）", "warn" if failed > 200 else "info", "约 %d 次" % failed,
        "大量失败通常是暴力破解，请检查远程桌面 / SSH 是否暴露到公网。" if failed > 200 else "")
    return f


# ------------------------------------------------------------------ network devices (v2.15), SNMP read-only
WEAK_COMMUNITIES = ("public", "private", "community", "snmp", "cisco", "admin", "manager", "monitor", "123456")
PSIRT = {"cisco": "https://sec.cloudapps.cisco.com/security/center/publicationListing.x",
         "fortinet": "https://www.fortiguard.com/psirt", "huawei": "https://www.huawei.com/en/psirt/security-advisories"}


def _uptime_days(data):
    if data.get("uptime_s") is not None:
        return _int(data.get("uptime_s")) // 86400
    t = str(data.get("uptime") or "")
    for sep in ("天", " day", "d"):
        if sep in t:
            return _int(t.split(sep)[0].strip().split()[-1], -1)
    return -1


def analyse_network(server, data, accepts_default=None):
    """Findings for an SNMP network device / generic device from its latest snapshot (no extra traffic except
    the optional default-community test, done by the caller)."""
    f = []

    def add(i, title, lv, detail, advice=""):
        f.append({"id": i, "title": title, "lv": lv, "detail": detail, "advice": advice})

    sn = mdb.snmp_of(server)
    snmp_on = server["conn_type"] == "snmp" or sn.get("snmp_on")
    if snmp_on:
        com = str(sn.get("community") or "")
        if com.lower() in WEAK_COMMUNITIES:
            add("community", "SNMP 团体字", "crit", "使用默认 / 常见团体字",
                "改为足够长的随机团体字，并在设备上用 ACL 只允许监控探针地址访问。")
        elif len(com) < 8:
            add("community", "SNMP 团体字", "warn", "团体字过短（少于 8 位）", "改为足够长的随机团体字。")
        else:
            add("community", "SNMP 团体字", "ok", "非默认团体字")
        if accepts_default:
            add("community_default", "默认团体字", "crit", "设备还接受默认团体字 %s" % accepts_default,
                "在设备上删除默认团体字（只保留监控使用的团体字），并配置 ACL。")
        elif accepts_default is False:
            add("community_default", "默认团体字", "ok", "不接受 public / private")
        add("snmp_ver", "SNMP 版本", "info", "SNMP v2c：团体字明文传输",
            "行业通行做法：改用 SNMPv3（认证 + 加密），或至少用 ACL 限制只允许监控地址访问。")
    days = _uptime_days(data or {})
    if days >= 365:
        add("uptime", "持续运行时间", "warn", "已连续运行 %d 天未重启" % days,
            "网络设备升级固件通常需要重启，长期不重启往往意味着未打补丁。请对照厂商安全公告确认当前版本。")
    elif days >= 0:
        add("uptime", "持续运行时间", "ok" if days < 180 else "info", "已连续运行 %d 天" % days)
    descr = str((data or {}).get("sys_descr") or (data or {}).get("os") or "").strip()
    vendor = str((data or {}).get("vendor") or "").lower()
    if descr:
        add("firmware", "固件 / 系统版本", "info", descr.splitlines()[0][:200],
            "开源工具无法可靠判断网络设备固件漏洞，请对照厂商安全公告核对此版本" +
            ("：" + PSIRT[vendor] if vendor in PSIRT else "。"))
    if server["conn_type"] == "device":
        url = str(sn.get("http") or (sn.get("http_base") or ""))
        if url.startswith("http://"):
            add("http_mgmt", "管理页面加密", "warn", "管理 / 状态页面使用 HTTP 明文：" + url[:120],
                "如设备支持，改用 HTTPS 并关闭 HTTP 管理。")
    return f


def default_community(server):
    """Does the device answer SNMP with a well-known community it was not configured with? read-only GET."""
    import snmp_probe
    sn = mdb.snmp_of(server)
    if not (server["conn_type"] == "snmp" or sn.get("snmp_on")):
        return None
    mine = str(sn.get("community") or "")
    for com in ("public", "private"):
        if com == mine:
            continue
        params = {"mode": "walk", "host": server["host"], "port": server["port"], "community": com,
                  "base": "1.3.6.1.2.1.1.1", "limit": 1, "timeout": 2, "retries": 0}
        ok, d, _ = snmp_probe.run_poller(server, params, quick=True)
        if ok and d.get("rows"):
            return com
    return False


def _latest_data(server):
    conn = mdb.connect()
    try:
        r = conn.execute("SELECT data FROM snapshots WHERE server_id=? AND ok=1 ORDER BY id DESC LIMIT 1",
                         (server["id"],)).fetchone()
    finally:
        conn.close()
    try:
        return json.loads(r["data"]) if r and r["data"] else {}
    except ValueError:
        return {}


SUPPORTED = ("ssh", "local", "windows", "snmp", "device")


def run(server):
    ct = server["conn_type"]
    err = ""
    if ct == "local":
        rc, out, err = mdb.run(["/bin/bash", "-c", SCRIPT], timeout=150)
        findings = analyse(out)
    elif ct == "ssh":
        enc = base64.b64encode(SCRIPT.encode("utf-8")).decode("ascii")
        rc, out, err = mdb.run(mdb.ssh_cmd(server, "echo %s | base64 -d | /bin/bash" % enc), timeout=150)
        findings = analyse(out)
    elif ct == "windows":
        rc, out, err = mdb.run_input(mdb.ssh_cmd(server, mdb.PS_STDIN), WIN_SEC.encode("utf-8"), timeout=180)
        findings = analyse_windows(out)
    else:
        try:
            dflt = default_community(server)
        except Exception:
            dflt = None
        findings = analyse_network(server, _latest_data(server), dflt)
    now = int(time.time())
    if findings is None:
        res = {"ts": now, "ok": 0, "error": mdb.explain_ssh_error(err) if (err or "").strip() else "无输出", "findings": []}
    else:
        res = {"ts": now, "ok": 1, "error": "", "findings": findings, "summary": summarize(findings),
               "score": score(findings)}
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, "baseline:" + server["id"], json.dumps(res, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()
    return res


def last(conn, sid):
    raw = mdb.get_meta(conn, "baseline:" + sid)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def run_due(now=None):
    """Called by the collector each cycle; runs servers whose last check is older than a day."""
    now = now or time.time()
    conn = mdb.connect()
    try:
        due = []
        for s in mdb.list_servers(conn, enabled_only=True):
            if s["conn_type"] not in SUPPORTED:
                continue
            prev = last(conn, s["id"])
            if not prev or now - prev.get("ts", 0) >= INTERVAL:
                due.append(s)
    finally:
        conn.close()
    if due:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(run, due))
    return [s["id"] for s in due]
