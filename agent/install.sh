#!/bin/sh
# 服务器监控 Agent · Linux / macOS / FreeBSD / OpenBSD / NetBSD / Solaris / illumos / AIX 安装脚本
#
# 在线安装（推荐）：
#   curl -fsSL https://监控平台地址/agent/install.sh | sh -s -- --server https://监控平台地址 --token 接入令牌
# 平台拉取模式（Agent 监听 9100，平台每 5 分钟来取）：
#   curl -fsSL https://监控平台地址/agent/install.sh | sh -s -- --server https://监控平台地址 --token 接入令牌 --mode pull
# 离线安装：
#   tar xzf offline.tar.gz && cd monitor-agent && sh agent-install.sh --server https://监控平台地址 --token 接入令牌 --offline-dir .
#
# 其他参数：
#   --interval 秒        上报周期，默认 300
#   --pull-port 端口     拉取模式监听端口，默认 9100
#   --dir 目录           配置文件目录，默认 /etc/monitor-agent
#   --user 账号          以该账号运行服务（默认 root，普通账号采集到的指标会少一些）
#   --python 路径        指定 python3（默认自动查找 3.6 及以上；macOS 上没有时自动下载平台提供的独立版 Python）
#   --insecure           不校验平台 HTTPS 证书（自签证书时临时使用）
#   --ca-file 文件       用指定 CA 校验平台证书
#   --server-alt 地址    备用上报地址（可多次指定或逗号分隔），主地址不通时自动改用，如内网平台 + 公网入口
#   --proxy 地址         通过 HTTP 代理访问平台，如 http://proxy:3128；direct = 不走代理
#   --no-service         只安装和注册，不装开机服务
#   --upgrade            原地升级已安装的 Agent 程序（保留配置与本地暂存，无需 --token）
#   --uninstall          停止并删除 Agent（保留配置；加 --purge 一并删除）
#
# 脚本只用 POSIX sh 和系统自带命令，不经过 shell 执行远端内容，不会记录令牌。

set -eu

SERVER=""
TOKEN=""
MODE="push"
INTERVAL=""
PULL_PORT="9100"
CONF_DIR="/etc/monitor-agent"
RUN_USER=""
PYTHON=""
INSECURE="0"
CA_FILE=""
NO_SERVICE="0"
UPGRADE="0"
UNINSTALL="0"
PURGE="0"
OFFLINE_DIR=""
SOURCE=""
SERVER_ALT=""
PROXY=""

PROGRAM_DIR="/usr/local/lib/monitor-agent"
STATE_DIR="/var/lib/monitor-agent"

say() { printf '%s\n' "$*"; }
err() { printf '错误：%s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

usage() {
  sed -n '2,30p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || say "用法见脚本开头说明"
}

need_value() {
  [ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要参数"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --server) need_value "$@"; SERVER="$2"; shift 2 ;;
    --server=*) SERVER="${1#*=}"; shift ;;
    --token) need_value "$@"; TOKEN="$2"; shift 2 ;;
    --token=*) TOKEN="${1#*=}"; shift ;;
    --mode) need_value "$@"; MODE="$2"; shift 2 ;;
    --interval) need_value "$@"; INTERVAL="$2"; shift 2 ;;
    --pull-port|--port) need_value "$@"; PULL_PORT="$2"; shift 2 ;;
    --dir) need_value "$@"; CONF_DIR="$2"; shift 2 ;;
    --user) need_value "$@"; RUN_USER="$2"; shift 2 ;;
    --python) need_value "$@"; PYTHON="$2"; shift 2 ;;
    --ca-file) need_value "$@"; CA_FILE="$2"; shift 2 ;;
    --server-alt) need_value "$@"; SERVER_ALT="${SERVER_ALT:+$SERVER_ALT,}$2"; shift 2 ;;
    --server-alt=*) SERVER_ALT="${SERVER_ALT:+$SERVER_ALT,}${1#*=}"; shift ;;
    --proxy) need_value "$@"; PROXY="$2"; shift 2 ;;
    --offline-dir) need_value "$@"; OFFLINE_DIR="$2"; shift 2 ;;
    --source) need_value "$@"; SOURCE="$2"; shift 2 ;;
    --insecure) INSECURE="1"; shift ;;
    --no-service) NO_SERVICE="1"; shift ;;
    --upgrade) UPGRADE="1"; shift ;;
    --uninstall) UNINSTALL="1"; shift ;;
    --purge) PURGE="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "不认识的参数：$1（用 --help 查看用法）" ;;
  esac
done

SERVER="${SERVER%/}"
CONFIG="$CONF_DIR/agent.json"
# curl / wget 都读这两个环境变量；direct 表示不走代理
if [ -n "$PROXY" ] && [ "$PROXY" != "direct" ]; then
  http_proxy="$PROXY"; https_proxy="$PROXY"; export http_proxy https_proxy
elif [ "$PROXY" = "direct" ]; then
  unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY 2>/dev/null || true
fi

find_python() {
  if [ -n "$PYTHON" ]; then
    [ -x "$PYTHON" ] || die "指定的 Python 不可执行：$PYTHON"
    printf '%s' "$PYTHON"
    return
  fi
  for c in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6; do
    p=$(command -v "$c" 2>/dev/null || true)
    [ -n "$p" ] || continue
    # macOS 没装命令行工具时 /usr/bin/python3 只是占位程序，一运行就弹安装窗口，跳过
    if [ "$(uname -s)" = "Darwin" ] && [ "$p" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
      continue
    fi
    if "$p" -c 'import sys; assert sys.version_info[:2] >= (3, 6)' >/dev/null 2>&1; then
      printf '%s' "$p"
      return
    fi
  done
  # 上次安装时下载的独立版 Python
  if [ -x "$PROGRAM_DIR/python/bin/python3" ] && "$PROGRAM_DIR/python/bin/python3" -c 'import sys' >/dev/null 2>&1; then
    printf '%s' "$PROGRAM_DIR/python/bin/python3"
    return
  fi
  return 1
}

# 下载到文件：dl URL 输出文件
dl() {
  if command -v curl >/dev/null 2>&1; then
    if [ "$INSECURE" = "1" ]; then
      curl -fsSkL --connect-timeout 15 "$1" -o "$2"
    elif [ -n "$CA_FILE" ]; then
      curl -fsSL --connect-timeout 15 --cacert "$CA_FILE" "$1" -o "$2"
    else
      curl -fsSL --connect-timeout 15 "$1" -o "$2"
    fi
  elif command -v wget >/dev/null 2>&1; then
    if [ "$INSECURE" = "1" ]; then
      wget --no-check-certificate -T 15 -qO "$2" "$1"
    elif [ -n "$CA_FILE" ]; then
      wget --ca-certificate="$CA_FILE" -T 15 -qO "$2" "$1"
    else
      wget -T 15 -qO "$2" "$1"
    fi
  elif [ -n "${PY:-}" ]; then
    # 没有 curl / wget（AIX 等常见）：用已找到的 Python 下载；代理沿用 http_proxy / https_proxy
    "$PY" - "$1" "$2" "$INSECURE" "$CA_FILE" <<'PYDL'
import os, ssl, sys
try:
    from urllib.request import urlopen
except ImportError:
    from urllib2 import urlopen
ctx = ssl.create_default_context()
if sys.argv[3] == "1":
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
elif len(sys.argv) > 4 and sys.argv[4] and os.path.isfile(sys.argv[4]):
    ctx.load_verify_locations(cafile=sys.argv[4])
data = urlopen(sys.argv[1], timeout=60, context=ctx).read() if sys.argv[1].startswith("https") else urlopen(sys.argv[1], timeout=60).read()
open(sys.argv[2], "wb").write(data)
PYDL
  else
    die "系统里没有 curl 或 wget，无法下载。请用离线包安装：--offline-dir 目录"
  fi
}

trim_url() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s#/*$##'
}

# macOS 上没有 Python 3.6 及以上时，使用平台提供的独立版 Python（python-build-standalone，PSF 许可）
bundled_python() {
  [ "$(uname -s)" = "Darwin" ] || return 1
  case "$(uname -m)" in arm64|aarch64) arch="arm64" ;; x86_64) arch="x86_64" ;; *) return 1 ;; esac
  f="python-macos-$arch.tar.gz"
  work=$(mktemp -d 2>/dev/null || mktemp -d -t monitor-agent-py)
  got=""
  if [ -n "$OFFLINE_DIR" ] && [ -f "$OFFLINE_DIR/$f" ]; then
    cp "$OFFLINE_DIR/$f" "$work/$f"
    [ -f "$OFFLINE_DIR/$f.sha256" ] && cp "$OFFLINE_DIR/$f.sha256" "$work/$f.sha256"
    got="1"
  else
    OLD_IFS="$IFS"; IFS=","
    for base in $SERVER $SERVER_ALT; do
      IFS="$OLD_IFS"
      base=$(trim_url "$base")
      [ -n "$base" ] || continue
      say "本机没有 Python 3.6 及以上，下载独立版 Python：$base/agent/python/macos-$arch.tar.gz" >&2
      if dl "$base/agent/python/macos-$arch.tar.gz" "$work/$f" && dl "$base/agent/python/macos-$arch.tar.gz.sha256" "$work/$f.sha256"; then
        got="1"; break
      fi
    done
    IFS="$OLD_IFS"
  fi
  if [ -z "$got" ]; then
    rm -rf "$work"
    return 1
  fi
  if [ -f "$work/$f.sha256" ]; then
    want=$(awk '{print $1}' "$work/$f.sha256")
    have=$(shasum -a 256 "$work/$f" | awk '{print $1}')
    if [ "$want" != "$have" ]; then
      rm -rf "$work"
      die "独立版 Python 校验失败（下载不完整或被篡改），请重试"
    fi
  fi
  mkdir -p "$work/x" && tar xzf "$work/$f" -C "$work/x" || { rm -rf "$work"; die "独立版 Python 解压失败"; }
  [ -x "$work/x/python/bin/python3" ] || { rm -rf "$work"; die "独立版 Python 文件不完整"; }
  mkdir -p "$PROGRAM_DIR"
  rm -rf "$PROGRAM_DIR/python"
  mv "$work/x/python" "$PROGRAM_DIR/python"
  rm -rf "$work"
  printf '%s' "$PROGRAM_DIR/python/bin/python3"
}

uninstall_agent() {
  PY=$(find_python 2>/dev/null || true)
  if [ -x "$PROGRAM_DIR/monitor_agent.py" ] && [ -n "$PY" ]; then
    "$PY" "$PROGRAM_DIR/monitor_agent.py" --config "$CONFIG" uninstall-service >/dev/null 2>&1 || true
    "$PY" "$PROGRAM_DIR/monitor_agent.py" uninstall-service >/dev/null 2>&1 || true
  fi
  if [ -f /etc/systemd/system/monitor-agent.service ]; then
    systemctl stop monitor-agent >/dev/null 2>&1 || true
    systemctl disable monitor-agent >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/monitor-agent.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if [ -f /etc/init.d/monitor-agent ] && command -v rc-service >/dev/null 2>&1; then
    rc-service monitor-agent stop >/dev/null 2>&1 || true
    rc-update del monitor-agent default >/dev/null 2>&1 || true
    rm -f /etc/init.d/monitor-agent
  fi
  if [ -f /usr/local/etc/rc.d/monitor_agent ] && command -v service >/dev/null 2>&1; then
    service monitor_agent stop >/dev/null 2>&1 || true
    sysrc monitor_agent_enable=NO >/dev/null 2>&1 || true
    rm -f /usr/local/etc/rc.d/monitor_agent
  fi
  if [ -f /etc/rc.d/monitor_agent ]; then
    if command -v rcctl >/dev/null 2>&1; then
      rcctl stop monitor_agent >/dev/null 2>&1 || true
      rcctl disable monitor_agent >/dev/null 2>&1 || true
    else
      /etc/rc.d/monitor_agent stop >/dev/null 2>&1 || true
    fi
    rm -f /etc/rc.d/monitor_agent
  fi
  if [ -f /var/svc/manifest/site/monitor-agent.xml ]; then
    /usr/sbin/svcadm disable -s svc:/site/monitor-agent:default >/dev/null 2>&1 || true
    /usr/sbin/svccfg delete site/monitor-agent >/dev/null 2>&1 || true
    rm -f /var/svc/manifest/site/monitor-agent.xml
  fi
  if command -v lssrc >/dev/null 2>&1 && lssrc -s monitor_agent >/dev/null 2>&1; then
    /usr/bin/stopsrc -s monitor_agent >/dev/null 2>&1 || true
    /usr/bin/rmssys -s monitor_agent >/dev/null 2>&1 || true
    /usr/sbin/rmitab monitor_agent >/dev/null 2>&1 || true
  fi
  if [ -f /Library/LaunchDaemons/com.monitor.agent.plist ]; then
    launchctl unload /Library/LaunchDaemons/com.monitor.agent.plist >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/com.monitor.agent.plist
  fi
  if [ "$PURGE" = "1" ]; then
    rm -rf "$PROGRAM_DIR" "$CONF_DIR" "$STATE_DIR"
    rm -f /usr/local/bin/monitor-agent /var/log/monitor-agent.log
    say "已卸载监控 Agent，并删除配置与本地暂存。"
  else
    rm -rf "$PROGRAM_DIR"
    rm -f /usr/local/bin/monitor-agent
    say "已卸载监控 Agent，配置 $CONFIG 和本地暂存 $STATE_DIR 保留（重新安装后可直接复用）。"
    say "如需彻底删除：sh $0 --uninstall --purge"
  fi
}

UID_NOW=$(id -u 2>/dev/null || /usr/xpg4/bin/id -u 2>/dev/null || echo "")   # 部分 Solaris 的 /usr/bin/id 不支持 -u
[ "$UID_NOW" = "0" ] || die "需要 root 权限安装（sudo sh $0 ...）"

if [ "$UNINSTALL" = "1" ]; then
  uninstall_agent
  exit 0
fi

restart_service() {
  if [ -f /etc/systemd/system/monitor-agent.service ] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart monitor-agent >/dev/null 2>&1 || return 1
    say "  已重启 systemd 服务 monitor-agent"
  elif [ -f /etc/init.d/monitor-agent ] && command -v rc-service >/dev/null 2>&1; then
    rc-service monitor-agent restart >/dev/null 2>&1 || return 1
    say "  已重启 OpenRC 服务 monitor-agent"
  elif [ -f /Library/LaunchDaemons/com.monitor.agent.plist ]; then
    launchctl unload /Library/LaunchDaemons/com.monitor.agent.plist >/dev/null 2>&1 || true
    launchctl load /Library/LaunchDaemons/com.monitor.agent.plist >/dev/null 2>&1 || return 1
    say "  已重启 launchd 服务 com.monitor.agent"
  elif [ -f /usr/local/etc/rc.d/monitor_agent ] && command -v service >/dev/null 2>&1; then
    service monitor_agent restart >/dev/null 2>&1 || return 1
    say "  已重启 FreeBSD 服务 monitor_agent"
  elif [ -f /etc/rc.d/monitor_agent ]; then
    if command -v rcctl >/dev/null 2>&1; then
      rcctl restart monitor_agent >/dev/null 2>&1 || return 1
      say "  已重启 OpenBSD 服务 monitor_agent"
    else
      /etc/rc.d/monitor_agent restart >/dev/null 2>&1 || return 1
      say "  已重启 NetBSD 服务 monitor_agent"
    fi
  elif [ -f /var/svc/manifest/site/monitor-agent.xml ]; then
    /usr/sbin/svcadm restart svc:/site/monitor-agent:default >/dev/null 2>&1 || return 1
    say "  已重启 SMF 服务 svc:/site/monitor-agent:default"
  elif command -v lssrc >/dev/null 2>&1 && lssrc -s monitor_agent >/dev/null 2>&1; then
    /usr/bin/stopsrc -s monitor_agent >/dev/null 2>&1 || true
    /usr/bin/startsrc -s monitor_agent >/dev/null 2>&1 || return 1
    say "  已重启 AIX SRC 子系统 monitor_agent"
  else
    say "  未检测到已安装的开机服务，请按原启动方式重启 Agent"
  fi
}

[ -n "$SERVER" ] || die "请用 --server 指定监控平台地址，如 https://monitor.example.com"
case "$SERVER" in
  http://*|https://*) ;;
  *) die "--server 需要以 http:// 或 https:// 开头" ;;
esac

if [ "$UPGRADE" = "1" ]; then
  [ -f "$CONFIG" ] || die "未找到已有配置文件 ${CONFIG}，请先执行正常安装"
  PY=$(find_python) || PY=$(bundled_python) || die "没有找到 Python 3.6 及以上，请用 --python 指定路径"
  say "使用 Python：${PY}（$("$PY" -c 'import platform; print(platform.python_version())')）"
  TMP=$(mktemp -d 2>/dev/null || mktemp -d -t monitor-agent 2>/dev/null || { d="/tmp/monitor-agent.$$"; mkdir -m 700 "$d" && echo "$d"; })
  trap 'rm -rf "$TMP"' EXIT INT TERM
  SRC="$TMP/monitor_agent.py"
  if [ -n "$OFFLINE_DIR" ]; then
    [ -f "$OFFLINE_DIR/monitor_agent.py" ] || die "离线目录里没有 monitor_agent.py：$OFFLINE_DIR"
    cp "$OFFLINE_DIR/monitor_agent.py" "$SRC"
  elif [ -n "$SOURCE" ] && [ -f "$SOURCE" ]; then
    cp "$SOURCE" "$SRC"
  else
    GOT=""
    OLD_IFS="$IFS"; IFS=","
    for base in $SERVER $SERVER_ALT; do
      IFS="$OLD_IFS"
      base=$(trim_url "$base")
      [ -n "$base" ] || continue
      say "下载新版 Agent：$base/agent/monitor_agent.py"
      if dl "$base/agent/monitor_agent.py" "$SRC"; then GOT="1"; break; fi
      say "  $base 不可用，尝试下一个地址"
    done
    IFS="$OLD_IFS"
    [ -n "$GOT" ] || die "所有平台地址都无法下载 Agent，请检查网络、代理或防火墙"
  fi
  grep -q "MONITOR_AGENT" "$SRC" 2>/dev/null || grep -q "服务器监控 Agent" "$SRC" 2>/dev/null || die "获取的文件不像是 Agent 程序，请检查平台地址或安装来源"
  "$PY" -m py_compile "$SRC" || die "Agent 程序无法运行（Python 版本过低或文件损坏）"
  mkdir -p "$PROGRAM_DIR"
  cp "$SRC" "$PROGRAM_DIR/monitor_agent.py"
  chmod 755 "$PROGRAM_DIR/monitor_agent.py"
  NEW_VER=$("$PY" -c 'import re,sys; m=re.search(r"^VERSION\s*=\s*\"([^\"]+)\"", open(sys.argv[1], encoding="utf-8").read(), re.M); print(m.group(1) if m else "?")' "$PROGRAM_DIR/monitor_agent.py" 2>/dev/null || echo "?")
  restart_service || say "  服务重启返回异常，请手动检查状态"
  say "升级完成（版本 ${NEW_VER}），配置 $CONFIG 与本地暂存已保留。"
  exit 0
fi

[ -n "$TOKEN" ] || die "请用 --token 指定接入令牌（在控制台“监控 Agent”页生成）"
case "$MODE" in push|pull) ;; *) die "--mode 只能是 push 或 pull" ;; esac

PY=$(find_python) || PY=$(bundled_python) || die "没有找到 Python 3.6 及以上。请先安装 python3（Debian/Ubuntu: apt install python3；CentOS: yum install python3；FreeBSD: pkg install python3；macOS: 平台管理员运行 tools/fetch_agent_python.py 准备独立版 Python，或执行 xcode-select --install），或用 --python 指定路径"
say "使用 Python：${PY}（$("$PY" -c 'import platform; print(platform.python_version())')）"

TMP=$(mktemp -d 2>/dev/null || mktemp -d -t monitor-agent 2>/dev/null || { d="/tmp/monitor-agent.$$"; mkdir -m 700 "$d" && echo "$d"; })
trap 'rm -rf "$TMP"' EXIT INT TERM
SRC="$TMP/monitor_agent.py"

if [ -n "$OFFLINE_DIR" ]; then
  [ -f "$OFFLINE_DIR/monitor_agent.py" ] || die "离线目录里没有 monitor_agent.py：$OFFLINE_DIR"
  cp "$OFFLINE_DIR/monitor_agent.py" "$SRC"
elif [ -n "$SOURCE" ] && [ -f "$SOURCE" ]; then
  # 自动推送已经把程序上传到本机；本地路径直接复制，不能交给 curl / wget 当 URL。
  say "使用已上传的 Agent：$SOURCE"
  cp "$SOURCE" "$SRC"
else
  fetch() {
    case "$1" in
      http://*|https://*) ;;
      *) die "Agent 来源不存在或不是 HTTP(S) 地址：$1" ;;
    esac
    say "下载 Agent：$1"
    dl "$1" "$SRC"
  }
  if [ -n "$SOURCE" ]; then
    fetch "$SOURCE" || die "下载失败：$SOURCE"
  else
    GOT=""
    OLD_IFS="$IFS"; IFS=","
    for base in $SERVER $SERVER_ALT; do       # 主地址不通时依次尝试备用地址
      IFS="$OLD_IFS"
      base=$(trim_url "$base")
      [ -n "$base" ] || continue
      if fetch "$base/agent/monitor_agent.py"; then GOT="1"; break; fi
      say "  $base 不可用，尝试下一个地址"
    done
    IFS="$OLD_IFS"
    [ -n "$GOT" ] || die "所有平台地址都无法下载 Agent，请检查网络、代理或防火墙"
  fi
fi
grep -q "MONITOR_AGENT" "$SRC" 2>/dev/null || grep -q "服务器监控 Agent" "$SRC" 2>/dev/null || die "获取的文件不像是 Agent 程序，请检查平台地址或安装来源"
"$PY" -m py_compile "$SRC" || die "Agent 程序无法运行（Python 版本过低或文件损坏）"

mkdir -p "$PROGRAM_DIR" "$CONF_DIR" "$STATE_DIR" /var/log
cp "$SRC" "$PROGRAM_DIR/monitor_agent.py"
chmod 755 "$PROGRAM_DIR/monitor_agent.py"
chmod 700 "$CONF_DIR" "$STATE_DIR"

if [ "$MODE" = "pull" ] && [ -n "$RUN_USER" ] && [ "$RUN_USER" != "root" ] && [ "$PULL_PORT" -lt 1024 ] 2>/dev/null; then
  die "用普通账号运行时拉取端口不能小于 1024"
fi

if [ -z "$RUN_USER" ]; then
  RUN_USER="root"
else
  if ! id "$RUN_USER" >/dev/null 2>&1; then
    say "创建运行账号：$RUN_USER"
    if command -v useradd >/dev/null 2>&1; then
      useradd -r -s /usr/sbin/nologin -d "$STATE_DIR" "$RUN_USER" 2>/dev/null || \
        useradd -r -s /sbin/nologin -d "$STATE_DIR" "$RUN_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -H -s /sbin/nologin "$RUN_USER"
    elif command -v pw >/dev/null 2>&1; then
      pw useradd "$RUN_USER" -s /usr/sbin/nologin -d "$STATE_DIR" -c "Monitor Agent"
    else
      die "无法创建账号 ${RUN_USER}，请手动创建或改用 root 运行"
    fi
  fi
  chown -R "$RUN_USER" "$CONF_DIR" "$STATE_DIR" 2>/dev/null || true
fi

# 方便手工排错：monitor-agent status
mkdir -p /usr/local/bin
cat > /usr/local/bin/monitor-agent <<EOF
#!/bin/sh
exec "$PY" "$PROGRAM_DIR/monitor_agent.py" --config "$CONFIG" "\$@"
EOF
chmod 755 /usr/local/bin/monitor-agent

set -- --server "$SERVER" --token "$TOKEN" --mode "$MODE" --pull-port "$PULL_PORT"
[ -n "$INTERVAL" ] && set -- "$@" --interval "$INTERVAL"
[ -n "$CA_FILE" ] && set -- "$@" --ca-file "$CA_FILE"
[ -n "$SERVER_ALT" ] && set -- "$@" --server-alt "$SERVER_ALT"
[ -n "$PROXY" ] && set -- "$@" --proxy "$PROXY"
[ "$INSECURE" = "1" ] && set -- "$@" --insecure
[ "$NO_SERVICE" = "1" ] && set -- "$@" --no-service
[ "$RUN_USER" != "root" ] && set -- "$@" --user "$RUN_USER"

say "注册到监控平台…"
if ! "$PY" "$PROGRAM_DIR/monitor_agent.py" --config "$CONFIG" enroll "$@"; then
  err "接入失败，请检查："
  err "  1) 令牌是否已过期、已吊销或已用完（控制台“监控 Agent”页重新生成）"
  err "  2) 服务器能否访问 ${SERVER}（curl -I ${SERVER}/api/version）"
  err "  3) 系统时间是否准确（令牌有效期依赖时间）"
  exit 1
fi

if [ "$RUN_USER" != "root" ]; then
  chown "$RUN_USER" "$CONFIG" 2>/dev/null || true
  chown -R "$RUN_USER" "$STATE_DIR" 2>/dev/null || true
fi

if [ "$MODE" = "pull" ]; then
  say ""
  say "拉取模式：Agent 在 ${PULL_PORT} 端口提供只读接口，请确认防火墙允许监控平台访问该端口。"
  say "接口使用 Bearer 密钥，建议只在可信网络 / VPN 内使用，或在配置里设置 tls_cert / tls_key 启用 HTTPS。"
fi
say ""
say "完成。常用命令："
say "  monitor-agent status      查看配置与最近上报"
say "  monitor-agent once --push 立即上报一次"
say "  monitor-agent discover    查看识别到的应用和数据库"
if [ -f /var/log/monitor-agent.log ]; then
  say "  日志：/var/log/monitor-agent.log"
elif command -v journalctl >/dev/null 2>&1; then
  say "  日志：journalctl -u monitor-agent -n 100 --no-pager"
fi
