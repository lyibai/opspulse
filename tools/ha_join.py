#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把已有监控安装编排为共享数据库的 HA 备机。

plan/dry-run 不连接远端；apply 需要 --yes。数据库 URL 只能来自权限为 600/400 的
本机文件或环境变量，通过 SSH stdin 写入备机，绝不出现在命令行、计划或日志中。
当前版本只升级已有备机安装；目录不完整时明确失败，不伪装成全新安装成功。
"""
import argparse
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from urllib.parse import urlsplit


class JoinError(Exception):
    pass


class SSHRunner(object):
    """真实 SSH 执行器。测试可注入具有相同 run() 签名的 fake runner。"""

    def run(self, target, command, input_data=None):
        if isinstance(input_data, str):
            input_data = input_data.encode("utf-8")
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", target, command]
        try:
            return subprocess.run(argv, input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=600)
        except OSError as e:
            raise JoinError("无法启动 SSH：%s" % type(e).__name__)
        except subprocess.TimeoutExpired:
            raise JoinError("SSH 命令执行超时：%s" % target)


def _node(value):
    value = str(value or "").strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", value):
        raise JoinError("节点名需为 1–64 位字母、数字、点、下划线或连字符")
    return value


def _path(value, label):
    value = str(value or "").strip()
    if not value.startswith("/") or value == "/" or any(c in value for c in "\x00\r\n"):
        raise JoinError("%s必须是非根目录的绝对路径" % label)
    return os.path.normpath(value)


def _target(value, label):
    value = str(value or "").strip()
    if not value or value.startswith("-") or not re.match(r"^[A-Za-z0-9_.@\[\]:-]+$", value):
        raise JoinError("%s SSH 目标无效" % label)
    return value


def _python(value):
    value = str(value or "").strip()
    if not value or any(c in value for c in "\x00\r\n"):
        raise JoinError("Python 解释器路径无效")
    return value


def _read_secret_file(path):
    path = os.path.abspath(path)
    try:
        info = os.lstat(path)
    except OSError:
        raise JoinError("数据库配置文件不存在或不可读取：%s" % path)
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise JoinError("数据库配置文件必须是普通文件，不能是符号链接")
    if info.st_mode & 0o077:
        raise JoinError("数据库配置文件权限过宽，请执行 chmod 600 后重试")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise JoinError("数据库配置文件必须属于当前用户")
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read(65537)
    except (OSError, UnicodeError):
        raise JoinError("数据库配置文件读取失败：%s" % path)
    if len(text) > 65536:
        raise JoinError("数据库配置文件过大")
    return path, text


def load_db_config(db_url_file=None, db_url_env="MONITOR_DB_URL", db_password_env="MONITOR_DB_PASSWORD",
                   environ=None):
    """返回仅供 apply 使用的秘密配置；调用方不得把返回值直接打印或写入计划。"""
    environ = os.environ if environ is None else environ
    url, password, source = "", "", ""
    if db_url_file:
        path, text = _read_secret_file(db_url_file)
        values = {}
        for line in text.splitlines():
            if line.startswith("MONITOR_DB_URL="):
                values["url"] = line.split("=", 1)[1].strip()
            elif line.startswith("MONITOR_DB_PASSWORD="):
                values["password"] = line.split("=", 1)[1]
        url = values.get("url") or (text.strip() if "MONITOR_DB_URL=" not in text else "")
        password = values.get("password", "")
        source = "file:%s" % path
    else:
        if not db_url_env or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", db_url_env):
            raise JoinError("数据库 URL 环境变量名无效")
        url = str(environ.get(db_url_env) or "").strip()
        source = "environment:%s" % db_url_env
    if not password and db_password_env:
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", db_password_env):
            raise JoinError("数据库密码环境变量名无效")
        password = str(environ.get(db_password_env) or "")
    if not url:
        raise JoinError("未提供共享数据库 URL；请使用 --db-url-file 或 --db-url-env")
    if any(c in url for c in "\x00\r\n") or any(c in password for c in "\x00\r\n"):
        raise JoinError("数据库 URL / 密码不能包含换行或 NUL")
    return {"url": url, "password": password, "source": source}


def _database_metadata(url):
    raw = str(url or "").strip()
    if any(c in raw for c in "\x00\r\n"):
        raise JoinError("共享数据库 URL 不能包含换行或 NUL")
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        backend = {"postgres": "postgres", "postgresql": "postgres", "mysql": "mysql",
                   "mariadb": "mysql"}.get(scheme)
        if not backend or not parsed.hostname:
            raise JoinError("HA 需要 postgres:// 或 mysql:// 共享数据库 URL，不能使用 SQLite")
        port = parsed.port or (5432 if backend == "postgres" else 3306)
        name = (parsed.path or "/").lstrip("/") or "monitor"
        if not name or any(c in name for c in "\x00\r\n"):
            raise JoinError("共享数据库名称无效")
        return {"backend": backend, "host": parsed.hostname, "port": port, "name": name}
    except (TypeError, ValueError, UnicodeError):
        raise JoinError("共享数据库 URL 格式无效")


def build_plan(node, install_dir, primary, standby, db_url, etc_dir="/etc/opspulse", python="python3",
               source="environment:MONITOR_DB_URL"):
    """构造完全可序列化且不含秘密的编排计划，不执行任何远端操作。"""
    node = _node(node)
    install_dir = _path(install_dir, "安装目录")
    etc_dir = _path(etc_dir, "配置目录")
    primary = _target(primary, "主节点")
    standby = _target(standby, "备机")
    if primary == standby:
        raise JoinError("主节点与备机 SSH 目标不能相同")
    python = _python(python)
    database = _database_metadata(db_url)
    database["source"] = str(source or "unknown")
    env_file = os.path.join(etc_dir, "monitor.env")
    return {"node": node, "install_dir": install_dir, "etc_dir": etc_dir,
            "python": python, "primary": primary, "standby": standby,
            "database": database, "environment_file": env_file,
            "requires_existing_install": True,
            "steps": [{"id": "primary-preflight", "target": primary,
                       "description": "校验主节点 Python、现有目录、systemd 与共享库配置"},
                      {"id": "standby-preflight", "target": standby,
                       "description": "校验备机 Python、现有目录与 systemd"},
                      {"id": "write-environment", "target": standby,
                       "description": "通过 stdin 原子写入 %s（模式 600）" % env_file},
                      {"id": "upgrade-standby", "target": standby,
                       "description": "调用既有 deploy/install.sh --upgrade --rewrite-units"},
                      {"id": "verify-services", "target": standby,
                       "description": "确认节点标识与 opspulse-webapp/opspulse-collector 服务已启动"}]}


def render_environment(plan, db_url, db_password=""):
    """生成远端 env 内容。此返回值含秘密，只能传给 runner 的 stdin。"""
    expected = {k: plan["database"][k] for k in ("backend", "host", "port", "name")}
    if _database_metadata(db_url) != expected:
        raise JoinError("apply 的数据库配置与 plan 不一致")
    if any(c in str(db_password or "") for c in "\x00\r\n"):
        raise JoinError("数据库密码不能包含换行或 NUL")
    lines = ["MONITOR_ETC=%s" % plan["etc_dir"], "MONITOR_NODE_ID=%s" % plan["node"],
             "MONITOR_DB_URL=%s" % str(db_url).strip()]
    if db_password:
        lines.append("MONITOR_DB_PASSWORD=%s" % db_password)
    return "\n".join(lines) + "\n"


def _remote_python(plan):
    return shlex.quote(plan["python"])


def _preflights(plan, role):
    target = plan[role]
    directory = plan["install_dir"]
    py = _remote_python(plan)
    checks = [("python", "%s -c %s" % (py, shlex.quote(
        "import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)"))),
              ("directory", "test -d %s && test -f %s && test -f %s" % (
                  shlex.quote(directory), shlex.quote(os.path.join(directory, "webapp.py")),
                  shlex.quote(os.path.join(directory, "deploy", "install.sh")))),
              ("systemd", "test -d /run/systemd/system && command -v systemctl >/dev/null 2>&1")]
    if role == "standby":
        checks.append(("environment", "test -f %s" % shlex.quote(plan["environment_file"])))
    else:
        script = ("import json,sys; from urllib.parse import urlsplit; paths=sys.argv[1:3]; url=''\n"
                  "try:\n"
                  " lines=open(paths[0]).read().splitlines(); url=next((x.split('=',1)[1].strip() "
                  "for x in lines if x.startswith('MONITOR_DB_URL=')), '')\n"
                  "except IOError: pass\n"
                  "if not url:\n"
                  " try: url=str(json.load(open(paths[1])).get('url') or '')\n"
                  " except (IOError,ValueError): pass\n"
                  "try:\n"
                  " p=urlsplit(url); be={'postgres':'postgres','postgresql':'postgres','mysql':'mysql','mariadb':'mysql'}.get(p.scheme.lower())\n"
                  " actual={'backend':be,'host':p.hostname,'port':p.port or (5432 if be=='postgres' else 3306),"
                  "'name':(p.path or '/').lstrip('/') or 'monitor'}\n"
                  " expected=json.loads(sys.argv[3]); sys.exit(0 if be and actual==expected else 1)\n"
                  "except (TypeError,ValueError): sys.exit(1)")
        expected = {k: plan["database"][k] for k in ("backend", "host", "port", "name")}
        checks.append(("shared-database", "%s -c %s %s %s %s" % (
            py, shlex.quote(script), shlex.quote(plan["environment_file"]),
            shlex.quote(os.path.join(plan["etc_dir"], "db.json")),
            shlex.quote(json.dumps(expected, sort_keys=True)))))
    return target, checks


def _execute(runner, target, command, label, input_data=None):
    try:
        result = runner.run(target, command, input_data=input_data)
    except JoinError:
        raise
    except Exception as e:
        raise JoinError("%s执行失败：%s" % (label, type(e).__name__))
    rc = getattr(result, "returncode", None)
    if rc is None and isinstance(result, dict):
        rc = result.get("returncode")
    if rc != 0:
        # 不回显远端 stdout/stderr：配置或驱动错误可能含连接串。
        raise JoinError("%s失败（%s，退出码 %s）" % (label, target, rc))


def _write_environment_command(plan):
    # 旧配置仅保留非 HA 管理项；秘密从新进程的 stdin 读取，绝不嵌入命令字符串。
    script = """import os,sys,tempfile
p=sys.argv[1]
d=os.path.dirname(p)
if not os.path.isdir(d): os.makedirs(d,0o700)
os.chmod(d,0o700)
try: old=open(p).read().splitlines()
except IOError: old=[]
managed=('MONITOR_ETC=','MONITOR_NODE_ID=','MONITOR_DB_URL=','MONITOR_DB_PASSWORD=')
lines=[x for x in old if not x.startswith(managed)]
lines.extend(sys.stdin.read().splitlines())
fd,tmp=tempfile.mkstemp(prefix='.ha-env-',dir=d)
try:
 with os.fdopen(fd,'w') as f: f.write('\\n'.join(lines)+'\\n')
 os.chmod(tmp,0o600)
 os.rename(tmp,p)
except Exception:
 try: os.unlink(tmp)
 except OSError: pass
 raise
"""
    return "%s -c %s %s" % (_remote_python(plan), shlex.quote(script),
                            shlex.quote(plan["environment_file"]))


def apply_plan(plan, runner, db_url, db_password="", yes=False):
    """执行计划。任一步失败立即抛错；只有全部真实命令返回 0 才返回 ok=True。"""
    if not yes:
        raise JoinError("apply 会修改备机并重启服务，必须显式指定 --yes")
    environment = render_environment(plan, db_url, db_password)
    completed = []
    for role, label in (("primary", "主节点"), ("standby", "备机")):
        target, checks = _preflights(plan, role)
        for name, command in checks:
            _execute(runner, target, command, "%s %s 校验" % (label, name))
        completed.append(role + "-preflight")
    target = plan["standby"]
    _execute(runner, target, _write_environment_command(plan), "备机环境写入", input_data=environment)
    completed.append("write-environment")
    command = "MON_ETC=%s REQUIRE_ROOT=1 bash %s --upgrade --dir %s --python %s --rewrite-units --yes" % (
        shlex.quote(plan["etc_dir"]), shlex.quote(os.path.join(plan["install_dir"], "deploy", "install.sh")),
        shlex.quote(plan["install_dir"]), _remote_python(plan))
    _execute(runner, target, command, "既有 install.sh 备机升级")
    completed.append("upgrade-standby")
    verify_node = "import sys; p,n=sys.argv[1:]; sys.exit(0 if 'MONITOR_NODE_ID='+n in open(p).read().splitlines() else 1)"
    command = "%s -c %s %s %s && systemctl is-active --quiet opspulse-webapp && systemctl is-active --quiet opspulse-collector" % (
        _remote_python(plan), shlex.quote(verify_node), shlex.quote(plan["environment_file"]),
        shlex.quote(plan["node"]))
    _execute(runner, target, command, "备机服务验收")
    completed.append("verify-services")
    return {"ok": True, "node": plan["node"], "standby": target, "completed_steps": completed}


def parser():
    p = argparse.ArgumentParser(description="OpsPulse 共享数据库 HA 备机编排（要求备机已有安装）")
    p.add_argument("command", nargs="?", choices=("plan", "apply"), default="plan")
    p.add_argument("--node", "--node-name", required=True, help="备机 MONITOR_NODE_ID")
    p.add_argument("--install-dir", "--dir", required=True, help="主备相同的已有安装目录")
    p.add_argument("--primary", "--primary-ssh", required=True, help="主节点 SSH 目标，如 ops@10.0.0.1")
    p.add_argument("--standby", "--standby-ssh", required=True, help="备机 SSH 目标")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--db-url-file", help="600/400 本机文件：裸 URL 或 monitor.env")
    source.add_argument("--db-url-env", default="MONITOR_DB_URL", help="URL 环境变量名（默认 MONITOR_DB_URL）")
    p.add_argument("--db-password-env", default="MONITOR_DB_PASSWORD", help="可选密码环境变量名，不接收明文参数")
    p.add_argument("--etc-dir", default="/etc/opspulse", help="远端配置目录（默认 /etc/opspulse）")
    p.add_argument("--python", default="python3", help="远端 Python 3.6+ 解释器")
    p.add_argument("--dry-run", action="store_true", help="只输出计划，apply 也不连接远端")
    p.add_argument("-y", "--yes", action="store_true", help="确认 apply 修改备机并重启服务")
    return p


def main(argv=None, runner=None, environ=None):
    args = parser().parse_args(argv)
    try:
        config = load_db_config(args.db_url_file, args.db_url_env, args.db_password_env, environ=environ)
        plan = build_plan(args.node, args.install_dir, args.primary, args.standby, config["url"],
                          etc_dir=args.etc_dir, python=args.python, source=config["source"])
        if args.command == "apply" and not args.dry_run:
            result = apply_plan(plan, runner or SSHRunner(), config["url"], config["password"], yes=args.yes)
            result["dry_run"] = False
        else:
            result = {"planned": True, "dry_run": True, "plan": plan}
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    except JoinError as e:
        print("HA 编排失败：%s" % str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
