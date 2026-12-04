#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
On-demand runtime detail for one service or container on a monitored server (read-only).

service_detail()   systemd state, processes in the unit's cgroup (all instances / workers), listening ports,
                   recent journal lines, plus service-specific extras (nginx, ocserv, docker, fail2ban, tailscale,
                   firewalld, sshd, redis, mysql, cron)
container_detail() docker inspect / stats / top / logs for one container

Names are validated and shell-quoted; every command is read-only. Python 3.6 compatible.
"""
import re
import shlex

import monitor_db as mdb

RE_SERVICE = re.compile(r"^[A-Za-z0-9@._:\\-]{1,120}$")
RE_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_EXTRA = 20000

SERVICE_SCRIPT = r'''
svc=__NAME__
base=$(echo "$svc" | sed 's/\.service$//; s/@.*$//')
echo "@@BEGIN@@"
echo "@@SHOW@@"
systemctl show "$svc" -p Id -p Description -p LoadState -p ActiveState -p SubState -p UnitFileState -p MainPID \
  -p ExecMainStartTimestamp -p ActiveEnterTimestamp -p NRestarts -p MemoryCurrent -p TasksCurrent -p FragmentPath \
  -p ControlGroup -p Result 2>&1
echo "@@PIDS@@"
cg=$(systemctl show "$svc" -p ControlGroup 2>/dev/null | cut -d= -f2-)
pids=""
if [ -n "$cg" ]; then
  for f in "/sys/fs/cgroup/systemd$cg/cgroup.procs" "/sys/fs/cgroup$cg/cgroup.procs" "/sys/fs/cgroup/unified$cg/cgroup.procs"; do
    if [ -r "$f" ]; then pids=$(tr '\n' ',' < "$f" | sed 's/,$//'); [ -n "$pids" ] && break; fi
  done
fi
load=$(systemctl show "$svc" -p LoadState 2>/dev/null | cut -d= -f2)
if [ -z "$pids" ] && { [ "$load" = "not-found" ] || [ -z "$load" ]; }; then pids=$(pgrep -x "$base" 2>/dev/null | head -60 | tr '\n' ',' | sed 's/,$//'); [ -n "$pids" ] && echo "BYNAME|1"; fi
if [ -z "$pids" ]; then mp=$(systemctl show "$svc" -p MainPID 2>/dev/null | cut -d= -f2); [ -n "$mp" ] && [ "$mp" != "0" ] && pids=$mp; fi
echo "PIDS|$pids"
[ -n "$pids" ] && ps -o pid=,ppid=,user=,pcpu=,pmem=,rss=,etime=,args= -p "$pids" 2>/dev/null | head -80
echo "@@PORTS@@"
[ -n "$pids" ] && ss -tulnp 2>/dev/null | tail -n +2 | grep -E "pid=($(echo "$pids" | tr ',' '|'))," | head -40
echo "@@LOG@@"
journalctl -u "$svc" -n 40 --no-pager -o short-iso 2>&1 | tail -40
echo "@@EXTRA@@"
case "$base" in
  nginx|openresty|tengine)
    NG=$(command -v nginx || ls /www/server/nginx/sbin/nginx 2>/dev/null || command -v openresty || echo nginx)
    echo "### 配置检查"; $NG -t 2>&1 | tail -3
    echo "### 版本"; $NG -v 2>&1
    echo "### 站点（出现次数 server_name / listen）"
    $NG -T 2>/dev/null | grep -E '^[[:space:]]*(server_name|listen)[[:space:]]' | sed 's/^[[:space:]]*//' | sort | uniq -c | sort -rn | head -40 ;;
  ocserv)
    echo "### 服务状态（occtl show status）"; occtl show status 2>&1 | head -40
    echo "### 在线用户（occtl show users）"; occtl show users 2>&1 | head -60 ;;
  docker|containerd)
    echo "### 容器"; docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' 2>&1 | head -40
    echo "### 资源占用"; docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}' 2>&1 | head -40 ;;
  fail2ban)
    fail2ban-client status 2>&1
    for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
      echo "### $j"; fail2ban-client status "$j" 2>&1 | tail -n +2 | head -12; done ;;
  tailscaled|tailscale) echo "### tailscale status"; tailscale status 2>&1 | head -40 ;;
  firewalld) echo "### firewall-cmd --list-all"; firewall-cmd --list-all 2>&1 ;;
  sshd|ssh)
    echo "### 当前登录"; who 2>&1
    echo "### 关键配置"; sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|allowusers) ' ;;
  redis|redis-server) echo "### redis-cli"; redis-cli ping 2>&1; redis-cli info clients 2>&1 | head -8 ;;
  mysqld|mysql|mariadb) echo "### mysqladmin status"; mysqladmin --connect-timeout=3 status 2>&1 | head -3 ;;
  crond|cron) echo "### root 的定时任务（crontab -l）"; crontab -l 2>&1 | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | head -30 ;;
esac
echo "@@END@@"
'''

CONTAINER_SCRIPT = r'''
c=__NAME__
echo "@@BEGIN@@"
echo "@@INSPECT@@"
docker inspect --format '{{.State.Status}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.Config.Image}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.HostConfig.RestartPolicy.Name}}|{{range $p, $b := .NetworkSettings.Ports}}{{$p}}{{range $b}}->{{.HostIp}}:{{.HostPort}}{{end}} {{end}}|{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}' "$c" 2>&1
echo "@@STATS@@"
docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}' "$c" 2>&1
echo "@@TOP@@"
docker top "$c" -eo pid,user,pcpu,pmem,etime,args 2>&1 | head -40
echo "@@LOG@@"
docker logs --tail 40 "$c" 2>&1 | tail -40
echo "@@END@@"
'''


def _run(server, script, timeout=40):
    if server["conn_type"] == "local":
        return mdb.run(["/bin/bash", "-c", script], timeout=timeout)
    import base64
    enc = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return mdb.run(mdb.ssh_cmd(server, "echo %s | base64 -d | /bin/bash" % enc), timeout=timeout)


def _sections(text):
    if "@@BEGIN@@" not in text:
        return None
    body = text.split("@@BEGIN@@", 1)[1].split("@@END@@", 1)[0]
    out, cur = {}, None
    for line in body.splitlines():
        if line.startswith("@@") and line.endswith("@@"):
            cur = line.strip("@").lower()
            out[cur] = []
        elif cur:
            out[cur].append(line.rstrip())
    return out


def _bytes(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    if n <= 0 or n >= 2 ** 63 - 1:
        return None
    return n


def parse_service(text):
    sec = _sections(text)
    if sec is None:
        return None
    show = {}
    for l in sec.get("show", []):
        if "=" in l:
            k, v = l.split("=", 1)
            show[k] = v
    systemd_ok = bool(show.get("Id")) and not any("System has not been booted" in l or "Failed to connect to bus" in l
                                                  for l in sec.get("show", []))
    procs = []
    for l in sec.get("pids", []):
        if l.startswith("PIDS|") or l.startswith("BYNAME|"):
            continue
        p = l.split(None, 7)
        if len(p) >= 7 and p[0].isdigit():
            procs.append({"pid": p[0], "ppid": p[1], "user": p[2], "cpu": p[3], "mem": p[4],
                          "rss_kb": p[5], "etime": p[6], "args": p[7] if len(p) > 7 else ""})
    ports = []
    for l in sec.get("ports", []):
        p = l.split()
        if len(p) >= 5:
            ports.append({"proto": p[0], "addr": p[4], "proc": p[-1] if len(p) >= 7 else ""})
    extra = "\n".join(sec.get("extra", [])).strip()
    return {
        "systemd": systemd_ok,
        "by_name": any(l.startswith("BYNAME|") for l in sec.get("pids", [])),
        "unit": {
            "id": show.get("Id", ""), "description": show.get("Description", ""),
            "load": show.get("LoadState", ""), "active": show.get("ActiveState", ""), "sub": show.get("SubState", ""),
            "enabled": show.get("UnitFileState", ""), "main_pid": show.get("MainPID", ""),
            "since": show.get("ActiveEnterTimestamp") or show.get("ExecMainStartTimestamp", ""),
            "restarts": show.get("NRestarts", ""), "memory": _bytes(show.get("MemoryCurrent")),
            "tasks": show.get("TasksCurrent", "") if show.get("TasksCurrent", "").isdigit() else "",
            "path": show.get("FragmentPath", ""), "result": show.get("Result", ""),
        },
        "processes": procs,
        "ports": ports,
        "log": [l for l in sec.get("log", []) if l.strip()][-40:],
        "extra": extra[:MAX_EXTRA],
        "raw_show": [] if systemd_ok else sec.get("show", [])[:5],
    }


def parse_container(text):
    sec = _sections(text)
    if sec is None:
        return None
    ins = (sec.get("inspect") or [""])[0].split("|")
    info = {}
    if len(ins) >= 8:
        info = {"status": ins[0], "started": ins[1], "restarts": ins[2], "image": ins[3], "health": ins[4],
                "restart_policy": ins[5], "ports": ins[6].strip(), "mounts": ins[7].strip()}
    else:
        info = {"error": " ".join(sec.get("inspect") or [])[:300]}
    st = (sec.get("stats") or [""])[0].split("|")
    stats = dict(zip(("cpu", "mem_usage", "mem_pct", "net_io", "block_io", "pids"), st)) if len(st) >= 6 else {}
    return {"info": info, "stats": stats, "top": sec.get("top", [])[:40],
            "log": [l for l in sec.get("log", []) if l.strip()][-40:]}


def service_detail(server, name):
    if not RE_SERVICE.match(name or ""):
        raise mdb.ValidationError("服务名无效")
    rc, out, err = _run(server, SERVICE_SCRIPT.replace("__NAME__", shlex.quote(name)))
    data = parse_service(out)
    if data is None:
        raise mdb.ValidationError("无法获取服务信息：" + mdb.explain_ssh_error(err))
    return data


def container_detail(server, name):
    if not RE_CONTAINER.match(name or ""):
        raise mdb.ValidationError("容器名无效")
    rc, out, err = _run(server, CONTAINER_SCRIPT.replace("__NAME__", shlex.quote(name)))
    data = parse_container(out)
    if data is None:
        raise mdb.ValidationError("无法获取容器信息：" + mdb.explain_ssh_error(err))
    return data


# ------------------------------------------------------------------ v2.4: service / container actions (admin)
SERVICE_ACTIONS = ("start", "stop", "restart", "reload")
CONTAINER_ACTIONS = ("start", "stop", "restart")
NEVER_STOP = re.compile(r"^(sshd?|systemd-.*|dbus|network|NetworkManager|systemd-networkd|firewalld|crond?|"
                        r"opspulse(-[a-z0-9-]+)?-(webapp|collector))(\.service)?$")
OWN_SERVICES = re.compile(r"^opspulse(-[a-z0-9-]+)?-(webapp|collector)(\.service)?$")
NGINX = re.compile(r"^(nginx|openresty|tengine)(\.service)?$")

ACTION_SCRIPT = r'''
svc=__NAME__; act=__ACTION__
echo "@@BEGIN@@"
if [ "$act" = "reload" ] || [ "$act" = "restart" ]; then
  case "$svc" in nginx|nginx.service|openresty|openresty.service|tengine|tengine.service)
    NG=$(command -v nginx || ls /www/server/nginx/sbin/nginx 2>/dev/null || command -v openresty || echo nginx)
    if ! out=$($NG -t 2>&1); then echo "PRECHECK|fail"; echo "$out" | tail -5; echo "@@END@@"; exit 0; fi
    echo "PRECHECK|ok";;
  esac
fi
out=$(timeout 60 systemctl "$act" "$svc" 2>&1); rc=$?
echo "RC|$rc"
echo "$out" | tail -8
sleep 1
echo "STATE|$(systemctl is-active "$svc" 2>/dev/null)"
echo "@@LOG@@"
journalctl -u "$svc" -n 8 --no-pager -o short-iso 2>/dev/null | tail -8
echo "@@END@@"
'''

CONTAINER_ACTION_SCRIPT = r'''
c=__NAME__; act=__ACTION__
echo "@@BEGIN@@"
out=$(timeout 90 docker "$act" "$c" 2>&1); rc=$?
echo "RC|$rc"
echo "$out" | tail -5
echo "STATE|$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null)"
echo "@@END@@"
'''


def check_action(server, name, kind, action):
    """Validate an action request; returns a short warning to show (or raises ValidationError)."""
    if kind == "container":
        if not RE_CONTAINER.match(name or ""):
            raise mdb.ValidationError("容器名无效")
        if action not in CONTAINER_ACTIONS:
            raise mdb.ValidationError("容器操作只能是启动 / 停止 / 重启")
        return ""
    if not RE_SERVICE.match(name or "") or "\\" in name:
        raise mdb.ValidationError("服务名无效")
    if action not in SERVICE_ACTIONS:
        raise mdb.ValidationError("操作只能是启动 / 停止 / 重启 / 重载")
    if action == "stop" and NEVER_STOP.match(name):
        raise mdb.ValidationError("为防止服务器失联或监控中断，不能在页面上停止 %s；如确需操作请用终端" % name)
    if server["conn_type"] == "local" and OWN_SERVICES.match(name):
        raise mdb.ValidationError("不能在页面上操作监控平台自身的服务（会中断当前页面）；请在服务器上执行")
    return ""


def service_action(server, name, kind, action):
    """Run the action and report {ok, rc, state, output, log, precheck}."""
    check_action(server, name, kind, action)
    tpl = CONTAINER_ACTION_SCRIPT if kind == "container" else ACTION_SCRIPT
    script = tpl.replace("__NAME__", shlex.quote(name)).replace("__ACTION__", shlex.quote(action))
    if server["conn_type"] == "local" and kind == "service" and NGINX.match(name) and action == "restart":
        # the console itself is served through this nginx: check the config now, then restart detached so the
        # reply can still be delivered
        pre = "NG=$(command -v nginx || ls /www/server/nginx/sbin/nginx 2>/dev/null || echo nginx); $NG -t 2>&1"
        prc, pout, _ = _run(server, pre, timeout=30)
        if prc != 0:
            return {"ok": False, "rc": None, "state": "", "precheck": "fail", "log": [],
                    "output": "nginx 配置检查未通过，已取消重启：\n" + "\n".join(pout.strip().splitlines()[-5:])}
        script = "nohup bash -c %s >/dev/null 2>&1 &\necho '@@BEGIN@@'; echo 'RC|0'; echo 'DETACHED|1'; echo '@@END@@'" % \
                 shlex.quote("sleep 2; " + script)
    rc, out, err = _run(server, script, timeout=150)
    sec = _sections(out)
    if sec is None:
        raise mdb.ValidationError("操作未完成：" + mdb.explain_ssh_error(err))
    body = "\n".join(out.split("@@BEGIN@@", 1)[1].split("@@LOG@@", 1)[0].split("@@END@@", 1)[0].splitlines())
    kv, output = {}, []
    for l in body.splitlines():
        if "|" in l and l.split("|", 1)[0] in ("RC", "STATE", "PRECHECK", "DETACHED"):
            k, v = l.split("|", 1)
            kv[k] = v.strip()
        elif l.strip():
            output.append(l)
    if kv.get("PRECHECK") == "fail":
        return {"ok": False, "rc": None, "state": "", "precheck": "fail",
                "output": "nginx 配置检查未通过，已取消%s：\n" % {"reload": "重载", "restart": "重启"}[action] + "\n".join(output),
                "log": []}
    rc_v = int(kv.get("RC", "1") or 1)
    state = kv.get("STATE", "")
    if kv.get("DETACHED"):
        return {"ok": True, "rc": 0, "state": "restarting", "precheck": "ok", "detached": True,
                "output": "已安排在 2 秒后重启（本控制台经此 nginx 访问，页面可能短暂断开）", "log": []}
    expect = {"start": ("active", "running"), "restart": ("active", "running"), "reload": ("active",),
              "stop": ("inactive", "exited", "failed", "")}[action]
    return {"ok": rc_v == 0 and state in expect, "rc": rc_v, "state": state, "precheck": kv.get("PRECHECK", ""),
            "output": "\n".join(output)[-3000:], "log": sec.get("log", [])[-8:]}
