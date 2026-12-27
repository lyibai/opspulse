#!/usr/bin/env bash
# =====================================================================================================================
#  OpsPulse — one-step installer / upgrader / uninstaller
#
#  Fresh install (the domain must already resolve to this server; ports 80 and 443 open in the cloud security group):
#      sudo bash deploy/install.sh --domain monitor.example.com --email admin@example.com
#  Upgrade an existing install in place (keeps the database, accounts, settings, keys; does not touch Nginx):
#      sudo bash deploy/install.sh --upgrade [--dir /www/wwwroot/monitor.example.com]
#  Remove the services and the Nginx site (data is kept unless --purge):
#      sudo bash deploy/install.sh --uninstall [--purge]
#  Preview every step without changing anything:   add --dry-run          Full help:  --help
#
#  Adapts to: RHEL / CentOS 7–9 / Rocky / AlmaLinux / Oracle / Anolis / Alibaba Cloud Linux / OpenCloudOS / TencentOS,
#  Debian 10+ / Ubuntu 18.04+; BT panel (宝塔) Nginx, distribution Nginx, or no web server yet (Nginx is installed);
#  firewalld / ufw; SELinux. Requires systemd and Python 3.6+.
#  Certificates: Let's Encrypt through acme.sh (HTTP-01 webroot; an existing acme.sh install is reused), an existing
#  certificate (--ssl existing --cert --key), or none. If issuing fails, a temporary self-signed certificate keeps
#  the site reachable and the summary says how to retry (--renew-cert).
#  Secrets: the initial administrator password is generated (or taken from --admin-pass), written only to
#  /etc/opspulse/initial-admin.txt (mode 600) and never printed.
# =====================================================================================================================
set -Eeuo pipefail
umask 022

VERSION_SCRIPT="1.0"
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DEFAULT="$(cd "$SELF/.." && pwd)"

# ---- paths (overridable for tests) ---------------------------------------------------------------------------------
MON_ETC_SET="${MON_ETC:-}"
MON_ETC="${MON_ETC:-/etc/opspulse}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
BT_ROOT="${BT_ROOT:-/www/server}"
NGINX_ETC="${NGINX_ETC:-/etc/nginx}"
WEBROOT_BASE="${WEBROOT_BASE:-/var/www}"
SSH_DIR="${SSH_DIR:-/root/.ssh}"
ACME_HOME="${ACME_HOME:-$HOME/.acme.sh}"
LOG_FILE="${LOG_FILE:-/var/log/opspulse-install.log}"
OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
SKIP_PKG="${SKIP_PKG:-0}"                 # tests: do not call the package manager
REQUIRE_ROOT="${REQUIRE_ROOT:-1}"

# ---- options --------------------------------------------------------------------------------------------------------
ACTION="install"; DOMAIN=""; EMAIL=""; DIR=""; PORT="8899"; ADMIN="admin"; ADMIN_PASS=""; WEB="auto"; SSL="auto"
CERT=""; KEY=""; SRC="$SRC_DEFAULT"; DRY=0; ASSUME_YES=0; FIREWALL=1; FORCE=0; PURGE=0; REWRITE_UNITS=0; RECONF_WEB=0
PYTHON=""; INSTANCE=""; PORT_SET=0
DB_BACKEND="sqlite"; DB_URL=""; DB_HOST=""; DB_PORT=""; DB_NAME="monitor"; DB_USER=""; DB_PASS=""; DB_SET=0; READERS=""

usage() {
  cat <<'EOF'
OpsPulse installer

  install.sh --domain DOMAIN [options]      fresh install (default action)
  install.sh --upgrade [--dir DIR]          upgrade code in place, keep data
  install.sh --renew-cert --domain DOMAIN   issue / re-issue the certificate and reload Nginx
  install.sh --uninstall [--purge]          remove services and Nginx site (--purge also deletes data)

Options
  --domain D          site domain, e.g. monitor.example.com (required for install / renew)
  --email E           e-mail for the Let's Encrypt account (recommended)
  --readers N|auto    2.0: extra read-worker processes for the monitoring APIs (auto: 4+ CPUs -> CPUs-1, at most 4)
  --dir PATH          install folder (default: BT panel /www/wwwroot/DOMAIN, otherwise /opt/opspulse)
  --port N            local port of the web service (default 8899, or 8900 with --instance; only Nginx talks to it)
  --instance NAME     a second, independent copy on the same server (e.g. sg): its own services
                      opspulse-NAME-webapp / -collector, /etc/opspulse-NAME, /opt/opspulse-NAME, SSH key
                      opspulse-NAME_ed25519; leaves an existing default copy (or a standby) untouched.
                      Use the same --instance for --upgrade / --renew-cert / --uninstall.
  --admin NAME        first administrator account (default admin)
  --admin-pass P      its password (default: generated; saved to /etc/opspulse/initial-admin.txt, never printed)
  --web MODE          auto | bt | nginx | none      (auto: BT panel Nginx > installed Nginx > install Nginx)
  --ssl MODE          auto | acme | existing | none (auto = acme with a self-signed fallback)
  --cert F --key F    certificate files for --ssl existing
  --source PATH       code to install (default: the repository this script is in)
  --python PATH       Python 3.6+ interpreter (default: python3 from PATH)
  --db TYPE           平台数据存储：sqlite（默认）| postgres | mysql。外部库会校验连通性、
                      建表并写入运行时配置（/etc/opspulse/db.json 与 monitor.env，600），重启后生效
  --db-url URL        直接给连接地址：postgres://user:pass@host:5432/monitor
  --db-host H --db-port N --db-name DB --db-user U --db-pass P
                      分开填写连接参数（不写 --db-url 时用它们拼装）
  --no-firewall       do not open 80/443 in firewalld / ufw
  --rewrite-units     on --upgrade, also rewrite the systemd units
  --reconfigure-web   on --upgrade, also rewrite the Nginx site
  --force             continue although another Nginx site already uses the domain; on --upgrade, also
                      allow installing an older version or a lower product line
  --dry-run           show what would be done, change nothing
  -y, --yes           do not ask questions
  -h, --help          this help
  After install / upgrade: bash deploy/verify.sh [--instance NAME]  部署后自检（只读）
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --dir) DIR="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; PORT_SET=1; shift 2 ;;
    --instance) INSTANCE="${2:-}"; shift 2 ;;
    --admin) ADMIN="${2:-}"; shift 2 ;;
    --admin-pass) ADMIN_PASS="${2:-}"; shift 2 ;;
    --web) WEB="${2:-}"; shift 2 ;;
    --ssl) SSL="${2:-}"; shift 2 ;;
    --cert) CERT="${2:-}"; shift 2 ;;
    --key) KEY="${2:-}"; shift 2 ;;
    --source) SRC="${2:-}"; shift 2 ;;
    --python) PYTHON="${2:-}"; shift 2 ;;
    --db) DB_BACKEND="${2:-}"; DB_SET=1; shift 2 ;;
    --db-url) DB_URL="${2:-}"; DB_SET=1; shift 2 ;;
    --db-host) DB_HOST="${2:-}"; DB_SET=1; shift 2 ;;
    --db-port) DB_PORT="${2:-}"; DB_SET=1; shift 2 ;;
    --db-name) DB_NAME="${2:-}"; DB_SET=1; shift 2 ;;
    --db-user) DB_USER="${2:-}"; DB_SET=1; shift 2 ;;
    --db-pass) DB_PASS="${2:-}"; DB_SET=1; shift 2 ;;
    --upgrade) ACTION="upgrade"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    --renew-cert) ACTION="renew"; shift ;;
    --purge) PURGE=1; shift ;;
    --no-firewall) FIREWALL=0; shift ;;
    --rewrite-units) REWRITE_UNITS=1; shift ;;
    --reconfigure-web) RECONF_WEB=1; shift ;;
    --readers) READERS="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

# ---- instance naming (v2.16.3) -------------------------------------------------------------------------------------
if [ -n "$INSTANCE" ]; then
  echo "$INSTANCE" | grep -Eq '^[a-z0-9][a-z0-9-]{0,15}$' || { echo "--instance 只能用小写字母、数字和 -（1–16 位）" >&2; exit 2; }
  SVC="opspulse-$INSTANCE"; KEY_NAME="opspulse-${INSTANCE}_ed25519"; KH_NAME="opspulse-${INSTANCE}_known_hosts"
  [ -n "$MON_ETC_SET" ] || MON_ETC="/etc/opspulse-$INSTANCE"
  [ "$PORT_SET" = 1 ] || PORT="8900"
  DEFAULT_DIR="/opt/opspulse-$INSTANCE"
else
  SVC="opspulse"; KEY_NAME="opspulse_ed25519"; KH_NAME="known_hosts"; DEFAULT_DIR="/opt/opspulse"
fi
WEB_SVC="$SVC-webapp"; COL_SVC="$SVC-collector"

# ---- output helpers -------------------------------------------------------------------------------------------------
if [ -t 1 ]; then C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_B=""; C_0=""; fi
_log() { if [ "$DRY" = 0 ] && [ -w "$(dirname "$LOG_FILE")" ]; then printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE"; fi; }
step() { printf '\n%s==> %s%s\n' "$C_B" "$*" "$C_0"; _log "STEP $*"; }
info() { printf '    %s\n' "$*"; _log "  $*"; }
ok()   { printf '    %s✔ %s%s\n' "$C_OK" "$*" "$C_0"; _log "  OK $*"; }
warn() { printf '    %s! %s%s\n' "$C_WARN" "$*" "$C_0"; _log "  WARN $*"; WARNINGS+=("$*"); }
die()  { printf '\n%s✘ %s%s\n' "$C_ERR" "$*" "$C_0" >&2; _log "FAIL $*"; exit 1; }
WARNINGS=()
trap 'die "第 $LINENO 行出错（命令：$BASH_COMMAND）。日志：$LOG_FILE"' ERR

run() {                      # run a changing command (printed only in --dry-run)
  if [ "$DRY" = 1 ]; then printf '    %s[dry-run] %s%s\n' "$C_DIM" "$*" "$C_0"; return 0; fi
  _log "  RUN $*"
  "$@"
}
write_file() {               # write_file PATH MODE  (content on stdin)
  local path="$1" mode="$2" tmp
  if [ "$DRY" = 1 ]; then
    printf '    %s[dry-run] write %s (mode %s):%s\n' "$C_DIM" "$path" "$mode" "$C_0"
    sed 's/^/        | /' | head -60
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  tmp="$(mktemp "$(dirname "$path")/.tmp.XXXXXX")"
  cat > "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
  _log "  WROTE $path"
}
ask() {                      # ask "question" -> 0 yes / 1 no
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || return 0
  local a; read -r -p "    $1 [Y/n] " a || true
  case "$a" in n|N|no|NO) return 1 ;; *) return 0 ;; esac
}
have() { command -v "$1" >/dev/null 2>&1; }
line_of() {   # 产品线：按代码目录中的专属模块识别（五千台版有 nodes.py，千台版有 apicache.py）
  if [ -f "$1/nodes.py" ]; then echo 5000; elif [ -f "$1/apicache.py" ]; then echo 1000; else echo standard; fi
}
line_rank() { case "$1" in 5000) echo 3 ;; 1000) echo 2 ;; *) echo 1 ;; esac; }
line_name() { case "$1" in 5000) echo "五千台版" ;; 1000) echo "千台版" ;; *) echo "标准版" ;; esac; }
line_arg()  { case "$1" in 5000) echo 5000 ;; 1000) echo 1000 ;; *) echo standard ;; esac; }
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }   # ver_ge A B: A >= B

# ---- 1. environment -------------------------------------------------------------------------------------------------
detect_os() {
  OS_ID=""; OS_VER=""; OS_LIKE=""; OS_NAME=""
  if [ -r "$OS_RELEASE" ]; then
    # shellcheck disable=SC1090
    . "$OS_RELEASE"
    OS_ID="${ID:-}"; OS_VER="${VERSION_ID:-}"; OS_LIKE="${ID_LIKE:-}"; OS_NAME="${PRETTY_NAME:-$OS_ID}"
  fi
  FAMILY="unknown"
  case " $OS_ID $OS_LIKE " in
    *" debian "*|*" ubuntu "*) FAMILY="debian" ;;
    *" rhel "*|*" centos "*|*" fedora "*|*" rocky "*|*" almalinux "*|*" ol "*|*" anolis "*|*" alinux "*|*" opencloudos "*|*" tencentos "*|*" amzn "*) FAMILY="rhel" ;;
  esac
  PKG=""
  if [ "$FAMILY" = "debian" ]; then PKG="apt-get"
  elif [ "$FAMILY" = "rhel" ]; then if have dnf; then PKG="dnf"; else PKG="yum"; fi
  fi
}

pkg_install() {              # pkg_install pkg...   (names already mapped for the family)
  [ $# -eq 0 ] && return 0
  if [ "$SKIP_PKG" = 1 ]; then info "跳过安装软件包（测试模式）：$*"; return 0; fi
  [ -n "$PKG" ] || die "无法识别的系统（$OS_NAME）：请先手动安装 $*，再加 --force 重试"
  info "安装：$*"
  if [ "$PKG" = "apt-get" ]; then
    run env DEBIAN_FRONTEND=noninteractive apt-get update -qq || warn "apt-get update 失败，继续尝试安装"
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  else
    run "$PKG" install -y "$@"
  fi
}

ensure_base_tools() {
  local need=()
  have curl || need+=("curl")
  have tar || need+=("tar")
  have openssl || need+=("openssl")
  have ssh || need+=("$([ "$FAMILY" = debian ] && echo openssh-client || echo openssh-clients)")
  have ssh-keygen || true
  if [ "$SSL" = "auto" ] || [ "$SSL" = "acme" ]; then
    have crontab || need+=("$([ "$FAMILY" = debian ] && echo cron || echo cronie)")
  fi
  if [ ${#need[@]} -gt 0 ]; then pkg_install "${need[@]}"; fi
}

ensure_python() {
  local py="${PYTHON:-}"
  [ -n "$py" ] || py="$(command -v python3 || true)"
  if [ -z "$py" ]; then
    pkg_install python3
    py="$(command -v python3 || true)"
  fi
  [ -n "$py" ] || { [ "$DRY" = 1 ] && py="/usr/bin/python3"; } || die "找不到 python3"
  if [ "$DRY" = 0 ] || [ -x "$py" ]; then
    local v; v="$("$py" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo 0)"
    ver_ge "$v" "3.6" || die "需要 Python 3.6 或更高版本（当前 $py 为 $v）"
    "$py" -c 'import sqlite3, ssl, json' 2>/dev/null || die "$py 缺少 sqlite3 / ssl 模块"
    ok "Python $v（$py）"
  fi
  PYTHON="$py"
}

detect_web() {
  BT=0; NGINX_BIN=""; NGINX_CONF_MAIN=""; NGINX_SITE_DIR=""
  if [ -x "$BT_ROOT/nginx/sbin/nginx" ]; then
    BT=1
    NGINX_BIN="$BT_ROOT/nginx/sbin/nginx"
    NGINX_CONF_MAIN="$BT_ROOT/nginx/conf/nginx.conf"
    NGINX_SITE_DIR="$BT_ROOT/panel/vhost/nginx"
  elif have nginx || [ -x /usr/sbin/nginx ]; then
    NGINX_BIN="$(command -v nginx || echo /usr/sbin/nginx)"
    NGINX_CONF_MAIN="$NGINX_ETC/nginx.conf"
    NGINX_SITE_DIR="$NGINX_ETC/conf.d"
  fi
  if [ "$WEB" = "auto" ]; then
    if [ "$BT" = 1 ]; then WEB="bt"
    elif [ -n "$NGINX_BIN" ]; then WEB="nginx"
    else
      if have ss && ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq '[:.](80|443)$'; then
        die "80 / 443 端口已被其他程序占用（不是 Nginx，可能是 Apache / Caddy / 宝塔 Apache）。请改用 Nginx，或用 --web none 后自行配置反向代理到 127.0.0.1:$PORT"
      fi
      WEB="nginx"
    fi
  fi
  case "$WEB" in
    bt) [ "$BT" = 1 ] || die "--web bt：未找到宝塔 Nginx（$BT_ROOT/nginx/sbin/nginx）。如果宝塔用的是 Apache，请在宝塔里改装 Nginx 或用 --web none" ;;
    nginx) BT=0
           if [ -z "$NGINX_BIN" ] || [ "$NGINX_BIN" = "$BT_ROOT/nginx/sbin/nginx" ]; then
             NGINX_BIN="/usr/sbin/nginx"; NGINX_CONF_MAIN="$NGINX_ETC/nginx.conf"; NGINX_SITE_DIR="$NGINX_ETC/conf.d"
           fi ;;
    none) ;;
    *) die "--web 只能是 auto / bt / nginx / none" ;;
  esac
}

nginx_t() {
  if [ "$WEB" = "bt" ]; then "$NGINX_BIN" -t -c "$NGINX_CONF_MAIN" 2>&1; else "$NGINX_BIN" -t 2>&1; fi
}
nginx_reload() {
  if [ "$WEB" = "bt" ]; then run "$NGINX_BIN" -s reload -c "$NGINX_CONF_MAIN"
  elif have systemctl && systemctl is-active --quiet nginx 2>/dev/null; then run systemctl reload nginx
  else run "$NGINX_BIN" -s reload 2>/dev/null || run systemctl restart nginx; fi
}
reload_cmd_string() {
  if [ "$WEB" = "bt" ]; then echo "$NGINX_BIN -s reload -c $NGINX_CONF_MAIN"; else echo "systemctl reload nginx || $NGINX_BIN -s reload"; fi
}

ensure_nginx() {
  [ "$WEB" = "nginx" ] || return 0
  if [ ! -x "$NGINX_BIN" ] && ! have nginx; then
    if [ "$FAMILY" = "rhel" ] && [ "${OS_VER%%.*}" = "7" ]; then pkg_install epel-release || true; fi
    pkg_install nginx
    NGINX_BIN="$(command -v nginx || echo /usr/sbin/nginx)"
    run systemctl enable --now nginx
  fi
  mkdir_p "$NGINX_SITE_DIR"
  if [ "$DRY" = 0 ] && [ -f "$NGINX_CONF_MAIN" ] && ! grep -Eq 'include[[:space:]]+[^;]*conf\.d/\*\.conf' "$NGINX_CONF_MAIN"; then
    warn "$NGINX_CONF_MAIN 没有 include conf.d/*.conf，站点文件可能不会生效，请检查"
  fi
}

mkdir_p() { if [ "$DRY" = 1 ]; then printf '    %s[dry-run] mkdir -p %s%s\n' "$C_DIM" "$*" "$C_0"; else mkdir -p "$@"; fi; }

nginx_version() { "$NGINX_BIN" -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p' | head -1; }

# ---- 2. code, environment, key, services ----------------------------------------------------------------------------

copy_code() {
  [ -f "$SRC/webapp.py" ] && [ -f "$SRC/monitor_db.py" ] && [ -d "$SRC/static" ] || die "代码目录不完整：$SRC"
  mkdir_p "$DIR"
  if [ "$DRY" = 1 ]; then info "[dry-run] 复制代码 $SRC → $DIR（不含 tests / .git / 数据）"; return 0; fi
  # the file list is expanded inside the source folder (not where the script was started from)
  ( cd "$SRC" && set -- ./*.py && for d in static i18n tools integrations clouds agent skills docs; do [ -d "$d" ] && set -- "$@" "$d"; done
    tar --exclude='__pycache__' --exclude='*.pyc' -cf - "$@" ) | ( cd "$DIR" && tar -xf - )
  find "$DIR" -maxdepth 1 -name '*.py' -exec chmod 644 {} +
  find "$DIR/static" "$DIR/i18n" "$DIR/tools" "$DIR/clouds" "$DIR/agent" "$DIR/skills" -type f -exec chmod 644 {} + 2>/dev/null || true
  chmod 755 "$DIR/agent/install.sh" 2>/dev/null || true
  mkdir -p "$DIR/logs"
  ok "代码已复制到 $DIR（版本 $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/monitor_db.py")）"
}

backup_code() {
  local ts; ts="$(date +%Y%m%d%H%M%S)"
  local bdir="$DIR/backups"
  mkdir_p "$bdir"
  if [ "$DRY" = 1 ]; then info "[dry-run] 备份当前代码到 $bdir/code-$ts.tar.gz"; return 0; fi
  ( cd "$DIR" && set -- ./*.py && for d in static i18n tools integrations clouds agent skills docs; do [ -d "$d" ] && set -- "$@" "$d"; done
    tar --exclude='__pycache__' -czf "$bdir/code-$ts.tar.gz" "$@" )
  chmod 600 "$bdir/code-$ts.tar.gz"
  # keep the 5 newest
  find "$bdir" -maxdepth 1 -name 'code-*.tar.gz' -printf '%T@ %p\n' 2>/dev/null | sort -rn | tail -n +6 | cut -d' ' -f2- | xargs -r rm -f
  ok "旧代码已备份：$bdir/code-$ts.tar.gz（保留最近 5 份）"
  BACKUP_FILE="$bdir/code-$ts.tar.gz"
}

gen_password() { "$PYTHON" -c 'import secrets,string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(14))+secrets.choice("ABCDEFGHJK")+secrets.choice("23456789")+secrets.choice("!#%+=@"))'; }

write_env() {
  mkdir_p "$MON_ETC"
  [ "$DRY" = 1 ] || chmod 700 "$MON_ETC"
  local pw="$ADMIN_PASS"
  if [ -f "$MON_ETC/monitor.env" ]; then
    # keep existing settings; a database that no longer exists needs a bootstrap password again
    if [ ! -f "$DIR/monitor.db" ] && ! grep -q '^MONITOR_PASS=' "$MON_ETC/monitor.env"; then
      [ -n "$pw" ] || pw="$( [ "$DRY" = 1 ] && echo '[generated]' || gen_password )"
      if [ "$DRY" = 1 ]; then info "[dry-run] 在 $MON_ETC/monitor.env 中补充初始管理员密码"
      else printf 'MONITOR_PASS=%s\n' "$pw" >> "$MON_ETC/monitor.env"; fi
      write_admin_note "$pw"
    else
      info "保留现有 $MON_ETC/monitor.env"
    fi
    PORT="$(sed -n 's/^MONITOR_PORT=//p' "$MON_ETC/monitor.env" 2>/dev/null | head -1)"; PORT="${PORT:-8899}"
    if [ "$DRY" != 1 ] && ! grep -q '^MONITOR_ETC=' "$MON_ETC/monitor.env"; then     # 1.6.2: cloud credential files
      printf 'MONITOR_ETC=%s\n' "$MON_ETC" >> "$MON_ETC/monitor.env"
    fi
    cloud_dir
    return 0
  fi
  [ -n "$pw" ] || pw="$( [ "$DRY" = 1 ] && echo '[generated]' || gen_password )"
  printf 'MONITOR_USER=%s\nMONITOR_PASS=%s\nMONITOR_PORT=%s\nMONITOR_BIND=127.0.0.1\nMONITOR_KEY=%s/%s\nMONITOR_KNOWN_HOSTS=%s/%s\nMONITOR_ETC=%s\n' \
    "$ADMIN" "$pw" "$PORT" "$SSH_DIR" "$KEY_NAME" "$SSH_DIR" "$KH_NAME" "$MON_ETC" | write_file "$MON_ETC/monitor.env" 600
  write_admin_note "$pw"
  cloud_dir
}

ensure_cloud_env() {           # 1.6.2: existing installations get MONITOR_ETC and the cloud credential folder on upgrade
  [ -f "$MON_ETC/monitor.env" ] || return 0
  if [ "$DRY" = 1 ]; then info "[dry-run] monitor.env 补充 MONITOR_ETC=$MON_ETC（如缺少），创建 $MON_ETC/cloud（700）"; return 0; fi
  grep -q '^MONITOR_ETC=' "$MON_ETC/monitor.env" || printf 'MONITOR_ETC=%s\n' "$MON_ETC" >> "$MON_ETC/monitor.env"
  cloud_dir
}

cloud_dir() {                  # 1.6.2: credential files for cloud accounts (file:/…/cloud/NAME.json, mode 600)
  if [ "$DRY" = 1 ]; then info "[dry-run] mkdir -m 700 $MON_ETC/cloud"; return 0; fi
  mkdir -p "$MON_ETC/cloud" && chmod 700 "$MON_ETC/cloud"
}

configure_db() {               # 1.12: 部署时选择平台数据库；2.30 起写入运行时配置并真正切换外部库
  [ "$DB_SET" = 1 ] || [ "$DB_BACKEND" = "sqlite" ] || return 0
  step "数据存储"
  if [ "$DB_BACKEND" = "sqlite" ]; then
    info "使用 SQLite（默认单文件数据库）：$DIR/monitor.db"
    if [ "$DB_SET" = 1 ] && [ "$DRY" != 1 ]; then
      rm -f "$MON_ETC/db.json"                                   # 2.30: 明确切回 SQLite
      if [ -f "$MON_ETC/monitor.env" ]; then
        "$PYTHON" - "$MON_ETC/monitor.env" <<'PY'
import sys
p = sys.argv[1]
try:
    lines = open(p).read().splitlines()
except OSError:
    lines = []
lines = [l for l in lines if not l.startswith("MONITOR_DB_URL=")]
open(p, "w").write("\n".join(lines) + "\n")
PY
      fi
      ok "已切回 SQLite（外部库中的数据不会被删除）"
    fi
    return 0
  fi
  case "$DB_BACKEND" in postgres|mysql) ;; *) die "--db 只能是 sqlite / postgres / mysql" ;; esac
  [ -n "$DB_HOST" ] || DB_HOST="127.0.0.1"
  if [ -z "$DB_PORT" ]; then
    if [ "$DB_BACKEND" = "postgres" ]; then DB_PORT=5432; else DB_PORT=3306; fi
  fi
  [ -n "$DB_USER" ] || die "外部数据库需要用 --db-user 指定账号（或用 --db-url 给完整地址）"
  local url="$DB_URL"
  if [ -z "$url" ]; then
    url="$DB_BACKEND://$DB_USER@$DB_HOST:$DB_PORT/$DB_NAME"
  fi
  if [ "$DRY" = 1 ]; then info "[dry-run] 校验数据库连接并写入运行时配置 $MON_ETC/db.json（600）"; return 0; fi
  if [ -n "$DB_PASS" ]; then
    # 把密码（URL 编码）写入连接地址，否则仅保存的密码在运行时无法使用
    url="$("$PYTHON" - "$url" "$DB_PASS" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit, quote
url, pw = sys.argv[1], sys.argv[2]
u = urlsplit(url)
if u.password:
    print(url)
else:
    netloc = "%s:%s@%s" % (quote(u.username or "", safe=""), quote(pw, safe=""), u.hostname or "")
    if u.port:
        netloc += ":%d" % u.port
    print(urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment)))
PY
)" || die "无法把数据库密码写入连接地址"
  fi
  mkdir_p "$MON_ETC"
  printf '%s\n' "$url" | write_file "$MON_ETC/db-target" 600
  if MONITOR_DB_PASSWORD="$DB_PASS" "$PYTHON" "$DIR/dbstore.py" test --url "$url"; then
    ok "数据库连接正常：$DB_BACKEND://$DB_HOST:$DB_PORT/$DB_NAME（完整地址见 $MON_ETC/db-target）"
  else
    die "数据库连接失败。请检查库是否已创建、账号权限与网络后重跑；运行时可继续用默认 SQLite（--db sqlite）"
  fi
  if [ -f "$DIR/monitor.db" ]; then
    info "把现有 SQLite 数据复制到 $DB_BACKEND（可重复执行；会按行数校验）"
    MONITOR_DB_PASSWORD="$DB_PASS" "$PYTHON" "$DIR/dbstore.py" migrate --url "$url" || warn "迁移有失败项，详见上面的输出"
  else
    info "新安装还没有数据；首次启动后执行：MONITOR_DB_PASSWORD=… python3 $DIR/dbstore.py migrate --url $url"
  fi
  if grep -q '^MONITOR_DB_BACKEND=' "$MON_ETC/monitor.env" 2>/dev/null; then
    sed -i "s/^MONITOR_DB_BACKEND=.*/MONITOR_DB_BACKEND=$DB_BACKEND/" "$MON_ETC/monitor.env"
  else
    printf 'MONITOR_DB_BACKEND=%s\n' "$DB_BACKEND" >> "$MON_ETC/monitor.env"
  fi
  # 2.30：写入运行时配置（db.json 600 + monitor.env），重启服务后真正使用外部库
  ( cd "$DIR" && MONITOR_ETC="$MON_ETC" MONITOR_DB_PASSWORD="$DB_PASS" "$PYTHON" - "$url" <<'PY'
import sys
import dbstore
print("运行时配置：%s" % dbstore.save_runtime(sys.argv[1]))
PY
  ) || die "写入运行时数据库配置失败"
  "$PYTHON" - "$MON_ETC/monitor.env" "$url" <<'PY'
import sys
p, url = sys.argv[1], sys.argv[2]
try:
    lines = open(p).read().splitlines()
except OSError:
    lines = []
lines = [l for l in lines if not l.startswith("MONITOR_DB_URL=")]
lines.append("MONITOR_DB_URL=%s" % url)
open(p, "w").write("\n".join(lines) + "\n")
PY
  chmod 600 "$MON_ETC/monitor.env" "$MON_ETC/db.json" 2>/dev/null
  ok "运行时已配置为 $DB_BACKEND（重启服务后生效）"
}

write_admin_note() {
  printf 'OpsPulse 初始管理员\n网址：%s\n账号：%s\n密码：%s\n\n首次登录后会要求设置二次验证。请把密码保存到密码管理器，然后删除本文件：rm %s\n' \
    "$(site_url)" "$ADMIN" "$1" "$MON_ETC/initial-admin.txt" | write_file "$MON_ETC/initial-admin.txt" 600
  ok "初始管理员 $ADMIN 的密码已写入 $MON_ETC/initial-admin.txt（仅 root 可读，不在屏幕显示）"
}

strip_bootstrap_pass() {       # once the account exists the password is no longer needed in the service environment
  [ "$DRY" = 1 ] && return 0
  [ -f "$MON_ETC/monitor.env" ] || return 0
  if grep -q '^MONITOR_PASS=' "$MON_ETC/monitor.env" && [ -f "$DIR/monitor.db" ]; then
    local n; n="$("$PYTHON" - "$DIR/monitor.db" <<'PY' 2>/dev/null || echo 0
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("SELECT COUNT(*) FROM users").fetchone()[0])
PY
)"
    if [ "${n:-0}" -gt 0 ]; then
      sed -i '/^MONITOR_PASS=/d' "$MON_ETC/monitor.env"
      ok "管理员账号已创建，已从服务环境文件中删除初始密码"
    fi
  fi
}

ensure_ssh_key() {
  mkdir_p "$SSH_DIR"
  [ "$DRY" = 1 ] || chmod 700 "$SSH_DIR"
  [ -f "$SSH_DIR/$KH_NAME" ] || [ "$DRY" = 1 ] || { : > "$SSH_DIR/$KH_NAME"; chmod 600 "$SSH_DIR/$KH_NAME"; }
  if [ -f "$SSH_DIR/$KEY_NAME" ]; then info "沿用监控密钥 $SSH_DIR/$KEY_NAME"; return 0; fi
  run ssh-keygen -q -t ed25519 -N "" -C "opspulse${INSTANCE:+-$INSTANCE}@$(hostname -s 2>/dev/null || echo host)" -f "$SSH_DIR/$KEY_NAME"
  ok "已生成监控专用 SSH 密钥：$SSH_DIR/$KEY_NAME（公钥 .pub 需加到被监控服务器）"
}

write_units() {
  local py="$PYTHON"
  for svc in webapp collector; do
    write_file "$SYSTEMD_DIR/$SVC-$svc.service" 644 <<EOF
# generated by deploy/install.sh — server monitor${INSTANCE:+ ($INSTANCE)} $svc
[Unit]
Description=OpsPulse${INSTANCE:+ ($INSTANCE)} $( [ $svc = webapp ] && echo "Web console" || echo "Collector" )
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
EnvironmentFile=$MON_ETC/monitor.env
Environment=PYTHONUNBUFFERED=1
ExecStart=$py $DIR/$svc.py
Restart=always
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  done
  run systemctl daemon-reload
  run systemctl enable "$WEB_SVC" "$COL_SVC"
  ok "已写入并启用 systemd 服务 $WEB_SVC / $COL_SVC"
}

# ---- 2.0: read workers ------------------------------------------------------------------------------------------------
resolve_readers() {           # READERS from the option, else from monitor.env, else 0; "auto" by CPU count
  if [ -z "$READERS" ] && [ -f "$MON_ETC/monitor.env" ]; then
    READERS="$(sed -n 's/^MONITOR_READERS=//p' "$MON_ETC/monitor.env" 2>/dev/null | head -1)"
  fi
  [ -n "$READERS" ] || READERS=0
  if [ "$READERS" = auto ]; then
    local n; n="$(nproc 2>/dev/null || echo 1)"
    if [ "$n" -ge 4 ]; then READERS=$((n - 1)); [ "$READERS" -gt 4 ] && READERS=4; else READERS=0; fi
  fi
  echo "$READERS" | grep -Eq '^[0-8]$' || die "--readers 取值 0–8 或 auto"
}

reader_ports() { local i; for i in $(seq 1 "${READERS:-0}"); do echo $((PORT + i)); done; }

write_reader_units() {
  local unit="$SYSTEMD_DIR/$SVC-reader@.service" i
  if [ "$READERS" -gt 0 ]; then
    write_file "$unit" 644 <<UNIT
# generated by deploy/install.sh — OpsPulse${INSTANCE:+ ($INSTANCE)} read worker on port %i (2.0)
[Unit]
Description=OpsPulse${INSTANCE:+ ($INSTANCE)} read worker %i
After=network-online.target $WEB_SVC.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
EnvironmentFile=$MON_ETC/monitor.env
Environment=PYTHONUNBUFFERED=1
Environment=MONITOR_ROLE=reader
Environment=MONITOR_PORT=%i
ExecStart=$PYTHON $DIR/webapp.py
Restart=always
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
  fi
  if [ -f "$MON_ETC/monitor.env" ] && [ "$DRY" = 0 ]; then
    sed -i '/^MONITOR_READERS=/d' "$MON_ETC/monitor.env"; echo "MONITOR_READERS=$READERS" >> "$MON_ETC/monitor.env"
  fi
  run systemctl daemon-reload
  for i in $(seq 1 8); do                         # stop workers beyond the wanted number
    [ "$i" -le "$READERS" ] && continue
    run systemctl disable --now "$SVC-reader@$((PORT + i)).service" 2>/dev/null || true
  done
  for i in $(reader_ports); do run systemctl enable "$SVC-reader@$i.service"; done
  if [ "$READERS" -gt 0 ]; then ok "读取进程：$READERS 个（端口 $(reader_ports | tr '\n' ' ')）"; fi
  return 0
}

restart_services() {
  run systemctl restart "$WEB_SVC"
  run systemctl restart "$COL_SVC"
  local r; for r in $(reader_ports); do run systemctl restart "$SVC-reader@$r.service"; done
  [ "$DRY" = 1 ] && return 0
  local _ v=""
  for _ in $(seq 1 30); do
    v="$(curl -fsS --noproxy "*" --max-time 2 "http://127.0.0.1:$PORT/api/version" 2>/dev/null || true)"
    [ -n "$v" ] && break
    sleep 1
  done
  [ -n "$v" ] || die "Web 服务没有在 127.0.0.1:$PORT 响应。查看：journalctl -u $WEB_SVC -n 50"
  ok "服务已启动：$v"
  for f in "$DIR/monitor.db" "$DIR/secret.key" "$DIR/vault.key"; do [ -f "$f" ] && chmod 600 "$f"; done
  return 0
}

# ---- 3. web site and certificate ------------------------------------------------------------------------------------
site_url() { if [ "$SSL" = "none" ]; then echo "http://$DOMAIN"; else echo "https://$DOMAIN"; fi; }
safe_name() { printf '%s' "$1" | tr -c 'A-Za-z0-9.-' '_'; }

site_file() {
  if [ "$WEB" = "bt" ]; then echo "$NGINX_SITE_DIR/$DOMAIN.conf"; else echo "$NGINX_SITE_DIR/opspulse-$(safe_name "$DOMAIN").conf"; fi
}
webroot() { if [ "$WEB" = "bt" ]; then echo "$DIR/.acme-webroot"; else echo "$WEBROOT_BASE/opspulse-acme"; fi; }
cert_dir() { echo "$MON_ETC/ssl"; }

check_domain_conflict() {
  [ "$DRY" = 1 ] && [ ! -d "$NGINX_SITE_DIR" ] && return 0
  local mine; mine="$(site_file)"
  # only files Nginx actually loads: *.conf in the site folder, everything in sites-enabled except backups
  local hits; hits="$( { grep -rlsE --include='*.conf' "server_name[^;]*[[:space:]]$DOMAIN([[:space:]]|;)" "$NGINX_SITE_DIR" 2>/dev/null
                         grep -rlsE "server_name[^;]*[[:space:]]$DOMAIN([[:space:]]|;)" "$NGINX_ETC/sites-enabled" 2>/dev/null \
                           | grep -vE '\.(bak|removed)-[0-9]+$'; } | grep -vxF "$mine" || true)"
  if [ -n "$hits" ]; then
    if [ "$FORCE" = 1 ]; then warn "以下 Nginx 配置已使用 $DOMAIN（--force 继续）：$hits"
    else die "以下 Nginx 配置已使用域名 $DOMAIN：
$hits
宝塔面板请先在面板里删除同名网站（或改用其他域名），再重试；确认无误可加 --force"; fi
  fi
}

ipv6_listen() { [ -f /proc/net/if_inet6 ] && echo "    listen [::]:$1${2:+ $2};"; return 0; }

render_site() {               # render_site with_ssl(0/1)
  local with_ssl="$1" wr crt key zone http2_listen="" http2_line="" nv
  wr="$(webroot)"; crt="$(cert_dir)/$DOMAIN.crt"; key="$(cert_dir)/$DOMAIN.key"
  zone="mon_$(safe_name "$DOMAIN" | tr '.-' '__' | cut -c1-40)"
  nv="$(nginx_version 2>/dev/null || true)"
  if [ -n "$nv" ] && ver_ge "$nv" "1.25.1"; then http2_line="    http2 on;"
  elif [ -n "$nv" ] && ver_ge "$nv" "1.9.5"; then http2_listen=" http2"; fi
  local proxy_common="        proxy_pass http://127.0.0.1:$PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;"
  local readers_loc="" i
  if [ "${READERS:-0}" -gt 0 ]; then
    readers_loc="
    # 2.0: read-only monitoring APIs are answered by the read workers (sign-in and every change stay on the main process)
    location ~ ^/api/(latest|history|trend|groups|twins|sites)(/|\$) {
        proxy_pass http://${zone}_read;
        proxy_next_upstream error timeout http_502 http_503;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 300s;
    }
"
  fi
  local locations="    location ^~ /.well-known/acme-challenge/ {
        root $wr;
        default_type text/plain;
    }
$readers_loc
    # web terminal (WebSocket): Upgrade headers and Host are required
    location /api/terminal/ws {
$proxy_common
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \"upgrade\";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    location / {
$proxy_common
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }"
  echo "# OpsPulse — $DOMAIN (generated by deploy/install.sh $VERSION_SCRIPT; rewritten by --reconfigure-web)"
  if [ "${READERS:-0}" -gt 0 ]; then
    echo "upstream ${zone}_read {"
    echo "    least_conn;"
    for i in $(reader_ports); do echo "    server 127.0.0.1:$i;"; done
    echo "    server 127.0.0.1:$PORT backup;"
    echo "}"
  fi
  echo "server {"
  echo "    listen 80;"
  ipv6_listen 80
  echo "    server_name $DOMAIN;"
  echo "    server_tokens off;"
  echo "    client_max_body_size 2m;   # uploads are sent in 896 KB pieces"
  if [ "$with_ssl" = 1 ]; then
    echo "    location ^~ /.well-known/acme-challenge/ {"
    echo "        root $wr;"
    echo "        default_type text/plain;"
    echo "    }"
    echo "    location / { return 301 https://\$host\$request_uri; }"
    echo "}"
    echo ""
    echo "server {"
    echo "    listen 443 ssl$http2_listen;"
    ipv6_listen 443 "ssl$http2_listen"
    [ -n "$http2_line" ] && echo "$http2_line"
    echo "    server_name $DOMAIN;"
    echo "    server_tokens off;"
    echo "    client_max_body_size 2m;"
    echo "    ssl_certificate $crt;"
    echo "    ssl_certificate_key $key;"
    echo "    ssl_protocols TLSv1.2 TLSv1.3;"
    echo "    ssl_prefer_server_ciphers off;"
    echo "    ssl_session_cache shared:$zone:10m;"
    echo "    ssl_session_timeout 1d;"
    echo "    gzip on;"
    echo "    gzip_vary on;"
    echo "    gzip_proxied any;"
    echo "    gzip_comp_level 5;"
    echo "    gzip_min_length 1024;"
    echo "    gzip_types text/plain text/css application/json application/javascript text/xml application/xml application/xml+rss text/javascript image/svg+xml;"
    echo "    add_header Strict-Transport-Security \"max-age=31536000\" always;"
    echo ""
  fi
  echo "$locations"
  echo "}"
}

apply_site() {                # apply_site with_ssl
  local f; f="$(site_file)"
  local bak=""
  if [ -f "$f" ] && [ "$DRY" = 0 ]; then bak="$f.bak-$(date +%Y%m%d%H%M%S)"; cp -a "$f" "$bak"; fi
  mkdir_p "$(webroot)/.well-known/acme-challenge"
  render_site "$1" | write_file "$f" 644
  [ "$DRY" = 1 ] && return 0
  local out
  if ! out="$(nginx_t)"; then
    if [ -n "$bak" ]; then mv -f "$bak" "$f"; else rm -f "$f"; fi
    die "Nginx 配置检查未通过，已恢复原配置：
$out"
  fi
  nginx_reload
  [ -n "$bak" ] && info "原站点配置备份：$bak"
  ok "Nginx 站点：$f"
}

acme_bin() { if [ -x "$ACME_HOME/acme.sh" ]; then echo "$ACME_HOME/acme.sh"; elif [ -x /root/.acme.sh/acme.sh ]; then echo /root/.acme.sh/acme.sh; fi; }

issue_cert() {
  local acme; acme="$(acme_bin)"
  if [ -z "$acme" ]; then
    info "安装 acme.sh（证书自动续期工具）"
    if [ "$DRY" = 1 ]; then info "[dry-run] curl https://get.acme.sh | sh"; acme="$ACME_HOME/acme.sh"
    elif curl -fsSL --max-time 60 https://get.acme.sh | sh -s ${EMAIL:+email=$EMAIL} >>"$LOG_FILE" 2>&1; then acme="$(acme_bin)"
    else return 1; fi
    [ -n "$acme" ] || return 1
  else
    info "沿用已安装的 acme.sh：$acme"
  fi
  mkdir_p "$(cert_dir)"
  [ "$DRY" = 1 ] || chmod 700 "$(cert_dir)"
  if [ -n "$EMAIL" ]; then run "$acme" --register-account -m "$EMAIL" --server letsencrypt >>"$LOG_FILE" 2>&1 || true; fi
  # ec-384: acme.sh 3.1.8 refuses ec-256 without --force, before it contacts the CA.
  # rc 2 = certificate already valid and not due for renewal
  local rc=0
  run "$acme" --issue -d "$DOMAIN" -w "$(webroot)" --server letsencrypt --keylength ec-384 >>"$LOG_FILE" 2>&1 || rc=$?
  [ "$rc" = 0 ] || [ "$rc" = 2 ] || return 1
  run "$acme" --install-cert -d "$DOMAIN" --ecc --key-file "$(cert_dir)/$DOMAIN.key" \
      --fullchain-file "$(cert_dir)/$DOMAIN.crt" --reloadcmd "$(reload_cmd_string)" >>"$LOG_FILE" 2>&1 || return 1
  [ "$DRY" = 1 ] || chmod 600 "$(cert_dir)/$DOMAIN.key"
  ok "已签发 Let's Encrypt 证书，acme.sh 每天自动检查续期"
}

self_signed() {
  mkdir_p "$(cert_dir)"
  run openssl req -x509 -nodes -newkey rsa:2048 -days 30 -subj "/CN=$DOMAIN" \
      -addext "subjectAltName=DNS:$DOMAIN" -keyout "$(cert_dir)/$DOMAIN.key" -out "$(cert_dir)/$DOMAIN.crt" >/dev/null 2>&1 \
  || run openssl req -x509 -nodes -newkey rsa:2048 -days 30 -subj "/CN=$DOMAIN" \
      -keyout "$(cert_dir)/$DOMAIN.key" -out "$(cert_dir)/$DOMAIN.crt" >/dev/null 2>&1
  [ "$DRY" = 1 ] || chmod 600 "$(cert_dir)/$DOMAIN.key"
}

setup_site() {
  [ "$WEB" = "none" ] && { warn "未配置 Web 服务器（--web none）：请把 $DOMAIN 反向代理到 http://127.0.0.1:$PORT，并为 /api/terminal/ws 转发 Upgrade 头和 Host"; return 0; }
  check_domain_conflict
  case "$SSL" in
    none)
      apply_site 0 ;;
    existing)
      [ -f "$CERT" ] && [ -f "$KEY" ] || die "--ssl existing 需要 --cert 和 --key 指向已有文件"
      mkdir_p "$(cert_dir)"
      run install -m 644 "$CERT" "$(cert_dir)/$DOMAIN.crt"
      run install -m 600 "$KEY" "$(cert_dir)/$DOMAIN.key"
      apply_site 1 ;;
    auto|acme)
      check_dns
      apply_site 0                             # HTTP first, so Let's Encrypt can reach the challenge folder
      if issue_cert; then apply_site 1
      elif [ "$SSL" = "acme" ]; then die "证书签发失败（详见 $LOG_FILE）。请确认域名解析到本机、安全组放行 80 端口后重试：--renew-cert"
      else
        warn "证书签发失败（详见 $LOG_FILE），已先用 30 天的自签名证书启用 HTTPS（浏览器会提示不安全）。确认域名解析和 80 端口后执行：bash $0 --renew-cert --domain $DOMAIN"
        self_signed
        apply_site 1
      fi ;;
    *) die "--ssl 只能是 auto / acme / existing / none" ;;
  esac
}

check_dns() {
  local ips; ips="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)"
  if [ -z "$ips" ]; then warn "域名 $DOMAIN 目前解析不到地址，证书签发可能失败（请先添加 DNS 记录）"
  else info "$DOMAIN 解析到：$ips"; fi
}

open_firewall() {
  [ "$FIREWALL" = 1 ] || return 0
  [ "$WEB" = "none" ] && return 0
  if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    run firewall-cmd -q --permanent --add-service=http
    run firewall-cmd -q --permanent --add-service=https
    run firewall-cmd -q --reload
    ok "firewalld 已放行 80 / 443"
  elif have ufw && ufw status 2>/dev/null | grep -q "Status: active"; then
    run ufw allow 80/tcp >/dev/null
    run ufw allow 443/tcp >/dev/null
    ok "ufw 已放行 80 / 443"
  else
    info "未检测到启用中的 firewalld / ufw"
  fi
  info "云服务器还需在控制台的安全组中放行 80 / 443（入方向）"
}

selinux_fix() {
  if have getenforce && [ "$(getenforce 2>/dev/null)" = "Enforcing" ] && [ "$WEB" = "nginx" ]; then
    run setsebool -P httpd_can_network_connect 1
    ok "SELinux：已允许 Nginx 反向代理到本机端口"
  fi
}

final_check() {
  [ "$DRY" = 1 ] && return 0
  [ "$WEB" = "none" ] && return 0
  local scheme port; if [ "$SSL" = "none" ]; then scheme=http; port=80; else scheme=https; port=443; fi
  local v; v="$(curl -fsSk --noproxy "*" --max-time 8 --resolve "$DOMAIN:$port:127.0.0.1" "$scheme://$DOMAIN/api/version" 2>/dev/null || true)"
  if [ -n "$v" ]; then ok "经 Nginx 访问正常：$scheme://$DOMAIN/api/version → $v"
  else warn "经 Nginx 本机访问 $scheme://$DOMAIN 未成功，请检查 Nginx 错误日志"; fi
}

# ---- 4. actions -----------------------------------------------------------------------------------------------------
find_existing_dir() {
  [ -n "$DIR" ] && return 0
  local f
  for f in "$SYSTEMD_DIR/$WEB_SVC.service" "/etc/systemd/system/$WEB_SVC.service"; do
    if [ -f "$f" ]; then DIR="$(sed -n 's/^WorkingDirectory=//p' "$f" | head -1)"; [ -n "$DIR" ] && return 0; fi
  done
  [ -n "$INSTANCE" ] && { [ -f "$DEFAULT_DIR/webapp.py" ] && DIR="$DEFAULT_DIR" && return 0; return 1; }
  for f in /opt/opspulse /www/wwwroot/*/; do
    f="${f%/}"; if [ -f "$f/webapp.py" ] && [ -f "$f/monitor_db.py" ]; then DIR="$f"; return 0; fi
  done
  return 1
}

do_install() {
  [ -n "$DOMAIN" ] || { if [ -t 0 ] && [ "$ASSUME_YES" = 0 ]; then read -r -p "    网站域名（如 monitor.example.com）: " DOMAIN; fi; }
  [ -n "$DOMAIN" ] || die "请用 --domain 指定网站域名"
  echo "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' || die "域名格式不正确：$DOMAIN"
  echo "$PORT" | grep -Eq '^[0-9]{2,5}$' || die "端口不正确：$PORT"
  echo "$ADMIN" | grep -Eq '^[A-Za-z0-9._-]{2,32}$' || die "管理员账号只能用字母、数字和 . _ -（2–32 位）"

  step "检查系统"
  detect_os
  info "系统：${OS_NAME:-未知}（$FAMILY，软件包管理：${PKG:-无}）"
  [ "$FAMILY" != "unknown" ] || [ "$FORCE" = 1 ] || die "暂不支持的系统：$OS_NAME（支持 RHEL / CentOS / Rocky / Alma / Debian / Ubuntu 系）；确认依赖已装好可加 --force"
  if [ "${SKIP_SYSTEMD_CHECK:-0}" != 1 ] && [ ! -d /run/systemd/system ]; then die "需要 systemd"; fi
  detect_web
  if [ -z "$DIR" ]; then if [ "$WEB" = "bt" ]; then DIR="/www/wwwroot/$DOMAIN"; else DIR="$DEFAULT_DIR"; fi; fi
  [ -z "$INSTANCE" ] || info "实例：$INSTANCE（服务 $WEB_SVC / $COL_SVC，配置 $MON_ETC，监控密钥 $SSH_DIR/$KEY_NAME）"
  info "Web：$( case $WEB in bt) echo "宝塔面板 Nginx（$NGINX_BIN）";; nginx) echo "系统 Nginx";; none) echo "不配置";; esac )"
  info "安装目录：$DIR，本地端口：$PORT"
  if [ -f "$DIR/monitor.db" ] && [ -f "$DIR/webapp.py" ]; then
    warn "$DIR 已经装过（有数据库）。将按升级处理：保留数据，只更新代码"
    ACTION="upgrade"; do_upgrade; return
  fi
  if have ss && ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$PORT\$"; then die "本地端口 $PORT 已被占用，请用 --port 换一个"; fi
  ask "开始安装？" || die "已取消"

  step "安装依赖"
  ensure_base_tools
  ensure_python
  ensure_nginx

  step "部署程序"
  copy_code
  write_env
  configure_db
  ensure_ssh_key
  write_units
  resolve_readers
  write_reader_units
  restart_services
  strip_bootstrap_pass

  step "配置网站与证书"
  selinux_fix
  setup_site
  open_firewall
  final_check
  summary
}

do_upgrade() {
  step "升级"
  detect_os
  find_existing_dir || die "找不到已安装的目录，请用 --dir 指定"
  [ -f "$DIR/webapp.py" ] || die "$DIR 不是本平台的安装目录"
  local old; old="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/monitor_db.py" 2>/dev/null || echo "?")"
  local new; new="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/monitor_db.py")"
  info "安装目录：$DIR；$old → $new"
  if [ "$old" != "?" ] && [ -n "$new" ] && ! ver_ge "$new" "$old"; then
    [ "$FORCE" = 1 ] || die "要安装的代码（$new）比已安装的（$old）旧。回退请用升级时生成的代码备份（见升级文档）；确认要换成旧版本可加 --force"
    warn "按 --force 安装旧版本：$old → $new"
  fi
  local oline nline; oline="$(line_of "$DIR")"; nline="$(line_of "$SRC")"
  info "产品线：$(line_name "$oline") → $(line_name "$nline")"
  if [ "$(line_rank "$nline")" -lt "$(line_rank "$oline")" ]; then
    [ "$FORCE" = 1 ] || die "已安装$(line_name "$oline")，要安装的代码是$(line_name "$nline")，换成低一级产品线会失去该产品线的调度、缓存或采集节点能力。请用对应产品线升级（一键部署加 --line $(line_arg "$oline")）；确认要换可加 --force"
    warn "按 --force 换成低一级产品线：$(line_name "$oline") → $(line_name "$nline")"
  fi
  ensure_python
  if [ -f "$MON_ETC/monitor.env" ]; then
    PORT="$(sed -n 's/^MONITOR_PORT=//p' "$MON_ETC/monitor.env" | head -1)"; PORT="${PORT:-8899}"
  fi
  ask "备份并升级？" || die "已取消"
  backup_code
  copy_code
  if [ "$DB_SET" = 1 ]; then configure_db; fi
  if [ "$REWRITE_UNITS" = 1 ]; then write_env; write_units; fi
  local readers_opt="$READERS"
  resolve_readers
  write_reader_units
  if [ -n "$readers_opt" ] && [ "$RECONF_WEB" = 0 ]; then
    if [ -n "$DOMAIN" ]; then RECONF_WEB=1
    else warn "读取进程已更新；要让 Nginx 使用它们，请加 --domain <域名> --reconfigure-web 再运行一次"; fi
  fi
  ensure_cloud_env
  restart_services
  if [ "$RECONF_WEB" = 1 ]; then
    [ -n "$DOMAIN" ] || die "--reconfigure-web 需要 --domain"
    detect_web; [ "$SSL" = "auto" ] && SSL="existing-keep"
    if [ "$SSL" = "existing-keep" ]; then
      if [ -f "$(cert_dir)/$DOMAIN.crt" ]; then apply_site 1; else SSL=auto; setup_site; fi
    else setup_site; fi
    final_check
  fi
  ok "升级完成：$old → $new。回退：tar -xzf ${BACKUP_FILE:-<备份>} -C $DIR && systemctl restart $WEB_SVC $COL_SVC"
  [ -f "$SELF/verify.sh" ] && info "部署后自检：bash $SELF/verify.sh${INSTANCE:+ --instance $INSTANCE}"
  print_warnings
}

do_renew() {
  [ -n "$DOMAIN" ] || die "请用 --domain 指定域名"
  step "签发证书"
  detect_os; detect_web
  find_existing_dir || true
  [ -n "$DIR" ] || DIR="$DEFAULT_DIR"
  if [ -f "$MON_ETC/monitor.env" ]; then PORT="$(sed -n 's/^MONITOR_PORT=//p' "$MON_ETC/monitor.env" | head -1)"; PORT="${PORT:-8899}"; fi
  SSL=acme
  setup_site
  final_check
  print_warnings
}

do_uninstall() {
  step "卸载"
  detect_os; detect_web
  find_existing_dir || true
  ask "停止并删除服务 $WEB_SVC / $COL_SVC$( [ -n "$DOMAIN" ] && echo " 和 $DOMAIN 的 Nginx 站点" )？" || die "已取消"
  run systemctl disable --now "$WEB_SVC" "$COL_SVC" 2>/dev/null || true
  if [ -f "$MON_ETC/monitor.env" ] && [ "$PORT_SET" = 0 ]; then
    PORT="$(sed -n 's/^MONITOR_PORT=//p' "$MON_ETC/monitor.env" | head -1)"; PORT="${PORT:-8899}"
  fi
  local i; for i in $(seq 1 8); do run systemctl disable --now "$SVC-reader@$((PORT + i)).service" 2>/dev/null || true; done
  run rm -f "$SYSTEMD_DIR/$WEB_SVC.service" "$SYSTEMD_DIR/$COL_SVC.service" "$SYSTEMD_DIR/$SVC-reader@.service"
  run systemctl daemon-reload
  if [ -n "$DOMAIN" ] && [ "$WEB" != "none" ] && [ -f "$(site_file)" ]; then
    run mv -f "$(site_file)" "$(site_file).removed-$(date +%Y%m%d%H%M%S)"
    nginx_reload
    ok "已停用 Nginx 站点（原文件改名保留）"
  fi
  if [ "$PURGE" = 1 ]; then
    [ "$ASSUME_YES" = 1 ] || ask "同时删除全部数据（$DIR、$MON_ETC）？此操作不可恢复" || die "已取消"
    [ -n "$DIR" ] && [ "$DIR" != "/" ] && run rm -rf "$DIR"
    run rm -rf "$MON_ETC"
    ok "已删除程序与数据"
  else
    ok "已删除服务；数据保留在 ${DIR:-安装目录} 和 $MON_ETC（加 --purge 可一并删除）"
  fi
}

print_warnings() {
  if [ ${#WARNINGS[@]} -gt 0 ]; then
    printf '\n%s需要留意：%s\n' "$C_WARN" "$C_0"
    local w; for w in "${WARNINGS[@]}"; do printf '  - %s\n' "$w"; done
  fi
}

summary() {
  printf '\n%s安装完成%s\n' "$C_OK$C_B" "$C_0"
  printf '  网址：        %s\n' "$(site_url)"
  printf '  管理员：      %s（密码见 %s，仅 root 可读）\n' "$ADMIN" "$MON_ETC/initial-admin.txt"
  printf '  程序目录：    %s\n' "$DIR"
  printf '  数据存储：    %s\n' "$( [ "$DB_BACKEND" = "sqlite" ] && echo "SQLite（$DIR/monitor.db）" || echo "$DB_BACKEND（配置见 $MON_ETC/db.json）" )"
  printf '  服务：        systemctl status %s %s\n' "$WEB_SVC" "$COL_SVC"
  [ -f "$SELF/verify.sh" ] && printf '  自检：        bash %s%s\n' "$SELF/verify.sh" "${INSTANCE:+ --instance $INSTANCE}"
  printf '  监控公钥：    %s/%s.pub（加到被监控服务器的 authorized_keys，或在控制台“服务器管理”里一键部署）\n' "$SSH_DIR" "$KEY_NAME"
  printf '  升级：        bash %s --upgrade%s\n' "$0" "${INSTANCE:+ --instance $INSTANCE}"
  printf '  可选：        安全检查用的 Lynis / Trivy 见 docs/zh/installation.md 第 4 节\n'
  print_warnings
}

main() {
  if [ "$REQUIRE_ROOT" = 1 ] && [ "$(id -u)" != 0 ]; then die "请用 root 运行（sudo bash $0 ...）"; fi
  [ "$DRY" = 1 ] && printf '%s预览模式：只显示步骤，不做任何修改%s\n' "$C_WARN" "$C_0"
  [ "$DRY" = 1 ] || { mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true; _log "==== install.sh $VERSION_SCRIPT $ACTION $*"; }
  case "$ACTION" in
    install) do_install ;;
    upgrade) do_upgrade ;;
    renew) do_renew ;;
    uninstall) do_uninstall ;;
  esac
}

main "$@"
