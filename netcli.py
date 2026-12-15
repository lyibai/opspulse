# -*- coding: utf-8 -*-
"""Configure SNMP v2c on a switch / router / firewall over SSH with the administrator's account (1.6.7).

The administrator types the device's SSH account once in the add-monitor form. We log in (directly or through the
probe server as a jump host), apply a read-only community restricted to the monitoring source addresses by an ACL,
save the configuration and log out. The password goes to ssh through SSH_ASKPASS (never on a command line) and is not
stored or logged; the community is shown masked in the command preview and scrubbed from the device output.
The commands are always shown to the administrator for confirmation first: this is a change on a network device.
"""
import ipaddress
import os
import re
import tempfile

import monitor_db as mdb

ACL_NUM = "2999"                      # basic ACL number for Huawei / H3C, standard ACL name for the others
ACL_NAME = "OPSPULSE-SNMP"
VENDORS = {
    "huawei": "华为 VRP", "h3c": "H3C Comware", "cisco": "Cisco IOS / IOS-XE", "ruijie": "锐捷", "arista": "Arista EOS",
    "fortinet": "飞塔 FortiGate", "juniper": "Juniper Junos",
}
RE_COMMUNITY = re.compile(r"^[A-Za-z0-9_.@#%+=-]{8,32}$")
ERROR_MARKS = ("% invalid", "% unknown", "% incomplete", "% ambiguous", "error:", "unrecognized command", "wrong parameter",
               "command fail", "unknown command", "syntax error", "command parse error", "permission denied")


def commands(vendor, community, sources):
    """Lines typed into the device CLI, in order."""
    src = [str(ipaddress.ip_address(s)) for s in sources]
    if vendor == "huawei":
        return (["system-view", "snmp-agent", "snmp-agent sys-info version v2c", "acl number %s" % ACL_NUM]
                + ["rule permit source %s 0" % s for s in src] + ["quit",
                   "snmp-agent community read cipher %s acl %s" % (community, ACL_NUM), "return", "save", "y"])
    if vendor == "h3c":
        return (["system-view", "snmp-agent", "snmp-agent sys-info version v2c", "acl basic %s" % ACL_NUM]
                + ["rule permit source %s 0" % s for s in src] + ["quit",
                   "snmp-agent community read %s acl %s" % (community, ACL_NUM), "return", "save force"])
    if vendor in ("cisco", "ruijie", "arista"):
        acl = ["ip access-list standard %s" % ACL_NAME] + ["permit host %s" % s for s in src] + ["exit"]
        ro = "snmp-server community %s ro %s" % (community, ACL_NAME) if vendor != "cisco" else \
            "snmp-server community %s RO %s" % (community, ACL_NAME)
        return (["terminal length 0", "configure terminal"] + acl + [ro, "end",
                "write memory" if vendor != "ruijie" else "write"])
    if vendor == "fortinet":
        out = ["config system snmp community", "edit 0", "set name %s" % community, "config hosts"]
        for s in src:
            out += ["edit 0", "set ip %s 255.255.255.255" % s, "next"]
        return out + ["end", "next", "end"]
    if vendor == "juniper":
        return (["configure", "set snmp community %s authorization read-only" % community]
                + ["set snmp community %s clients %s/32" % (community, s) for s in src] + ["commit and-quit"])
    raise mdb.ValidationError("不支持的厂商：%s" % vendor)


def notes(vendor):
    return {
        "fortinet": "FortiGate 还需在接口的“管理访问”里勾选 SNMP（config system interface → set allowaccess … snmp），本工具不改接口。",
        "juniper": "Junos 提交失败时会自动回滚，不影响现网配置。",
        "huawei": "命令执行后会保存配置（save → y）。",
        "h3c": "命令执行后会保存配置（save force）。",
    }.get(vendor, "命令执行后会保存配置。")


def clean(d):
    vendor = str(d.get("vendor") or "")
    if vendor not in VENDORS:
        raise mdb.ValidationError("请选择设备厂商（自动配置支持：%s）" % "、".join(VENDORS.values()))
    host = str(d.get("host") or "").strip()
    if not host or not mdb.RE_HOST.match(host):
        raise mdb.ValidationError("设备管理地址格式不正确")
    try:
        port = int(d.get("ssh_port") or 22)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise mdb.ValidationError("SSH 端口必须在 1~65535 之间")
    user = str(d.get("user") or "").strip()
    if not user or len(user) > 64 or not re.match(r"^[A-Za-z0-9_.@-]+$", user):
        raise mdb.ValidationError("请填写设备管理员账号")
    community = str(d.get("community") or "")
    if not RE_COMMUNITY.match(community):
        raise mdb.ValidationError("团体字需 8~32 位，只含字母、数字和 _.@#%+=-（留空会自动生成）")
    src = d.get("sources") or []
    if isinstance(src, str):
        src = [x for x in re.split(r"[\s,，]+", src) if x]
    try:
        src = [str(ipaddress.ip_address(x)) for x in src][:8]
    except ValueError:
        raise mdb.ValidationError("允许查询的来源地址须为 IP 地址（逗号分隔）")
    if not src:
        raise mdb.ValidationError("请填写允许查询 SNMP 的来源 IP（监控服务器或探针的地址），团体字只对这些地址生效")
    return {"vendor": vendor, "host": host, "ssh_port": port, "user": user, "community": community, "sources": src,
            "probe": str(d.get("probe") or "")}


def preview(c):
    lines = commands(c["vendor"], c["community"], c["sources"])
    mask = c["community"][:2] + "*" * (len(c["community"]) - 2)
    return [x.replace(c["community"], mask) for x in lines]


def _scrub(text, *secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "******")
    return text


def apply(c, password, probe=None):
    """Log in, type the commands, save. Returns (ok, message, scrubbed output)."""
    if not password or len(password) > 128 or any(ch in password for ch in "\r\n\x00"):
        return False, "请填写设备管理员密码", ""
    lines = commands(c["vendor"], c["community"], c["sources"]) + ["quit" if c["vendor"] in ("huawei", "h3c") else "exit"]
    target = {"host": c["host"], "port": c["ssh_port"], "user": c["user"], "jump": ""}
    if probe and probe.get("conn_type") == "ssh":
        target["jump"] = "%s@%s:%s" % (probe["user"], probe["host"], probe["port"])
    fd, askpass = tempfile.mkstemp(prefix="monitor-askpass-", dir=os.environ.get("MONITOR_TMP") or None)
    try:
        with os.fdopen(fd, "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$MONITOR_DEV_PW"\n')
        os.chmod(askpass, 0o700)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": os.environ.get("HOME", "/root"),
               "DISPLAY": ":0", "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "MONITOR_DEV_PW": password}
        base = mdb.ssh_cmd(target, "", use_key=False, strict=False, timeout=15)[:-1]   # no remote command: the CLI
        auth = ["-tt", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=keyboard-interactive,password",
                "-o", "NumberOfPasswordPrompts=1"]
        legacy = ["-o", "KexAlgorithms=+diffie-hellman-group14-sha1", "-o", "HostKeyAlgorithms=+ssh-rsa"]   # older switches
        data = ("\n".join(lines) + "\n").encode()
        rc, out, err = mdb.run(base[:1] + auth + legacy + base[1:], timeout=90, env=env, new_session=True, input=data)
        if rc == 255 and ("bad configuration option" in err.lower() or "unsupported" in err.lower() or "bad key types" in err.lower()):
            rc, out, err = mdb.run(base[:1] + auth + base[1:], timeout=90, env=env, new_session=True, input=data)
    finally:
        try:
            os.remove(askpass)
        except OSError:
            pass
    text = _scrub(out + "\n" + err, password, c["community"])[-4000:]
    low = (out or "").lower()
    if "permission denied" in (err or "").lower() or "authentication failed" in (err or "").lower():
        return False, "登录被拒绝：账号或密码错误，或设备不允许该账号 SSH 登录", text
    if not out.strip():
        return False, mdb.explain_ssh_error(err) or "设备没有返回内容", text
    bad = [m for m in ERROR_MARKS if m in low]
    if bad:
        return False, "设备拒绝了部分命令（%s），请查看输出；可能需要更高权限或命令格式与该型号不同" % bad[0], text
    return True, "已在设备上配置只读团体字（仅允许 %s 查询）并保存" % "、".join(c["sources"]), text
