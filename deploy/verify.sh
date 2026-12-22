#!/usr/bin/env bash
# =====================================================================================================================
#  OpsPulse post-deployment self-check / 部署后自检
#  Read-only: checks services, HTTP endpoints, database and recent logs; changes nothing.
#
#      bash deploy/verify.sh [--instance NAME] [--dir DIR] [--etc DIR] [--port N] [--domain DOMAIN]
#                            [--python PATH] [--skip-services] [--skip-http] [--skip-db] [--skip-logs]
#                            [--verbose]
#
#  Exit code: 0 = no failed check, 1 = at least one check failed.
#  Defaults come from the installation: services <svc>-webapp / <svc>-collector, /etc/opspulse[-NAME],
#  MONITOR_PORT in monitor.env (or 8899 / 8900 with --instance), and the Nginx site when --domain is given.
# =====================================================================================================================
set -uo pipefail

SVC_NAME="opspulse"
ETC_DEFAULT="/etc/opspulse"
DIR_DEFAULT="/opt/opspulse"
INSTANCE=""; DIR=""; ETC=""; ETC_SET="${MON_ETC:-}"; DOMAIN=""; PORT=""; PORT_SET=0
PY="${PYTHON:-}"; SKIP_SERVICES=0; SKIP_HTTP=0; SKIP_DB=0; SKIP_LOGS=0; VERBOSE=0
PASS=0; FAIL=0; WARN=0

usage() {
  cat <<'EOF'
OpsPulse post-deployment self-check / 部署后自检（只读，不改动任何文件）

  bash deploy/verify.sh [options]

Options
  --instance NAME     check the independent copy installed with --instance NAME (e.g. sg)
  --dir PATH          install folder (default: WorkingDirectory from the systemd unit)
  --etc DIR           configuration folder (default: /etc/opspulse, or /etc/opspulse-NAME)
  --port N            local port of the web service (default: MONITOR_PORT in monitor.env)
  --domain D          also check https://D/api/version through Nginx (local resolution)
  --python PATH       Python 3.6+ interpreter used for database checks (default: python3)
  --skip-services     do not check systemd services / listening port
  --skip-http         do not check /healthz, /api/version and the site
  --skip-db           do not check SQLite / external database
  --skip-logs         do not scan the last 15 minutes of logs
  --verbose           print matching log lines (truncated) when the log check finds errors
  -h, --help          this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --instance) INSTANCE="${2:-}"; shift 2 ;;
    --dir) DIR="${2:-}"; shift 2 ;;
    --etc) ETC_SET="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; PORT_SET=1; shift 2 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --python) PY="${2:-}"; shift 2 ;;
    --skip-services) SKIP_SERVICES=1; shift ;;
    --skip-http) SKIP_HTTP=1; shift ;;
    --skip-db) SKIP_DB=1; shift ;;
    --skip-logs) SKIP_LOGS=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

say()  { printf '%s\n' "$*"; }
die()  { printf '错误 / error: %s\n' "$*" >&2; exit 2; }
pass() { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$*"; }
warn() { WARN=$((WARN + 1)); printf '  [WARN] %s\n' "$*"; }
section() { printf '\n==> %s\n' "$*"; }

[ "$(id -u)" = 0 ] || die "请用 root 运行（sudo）/ run as root"

if [ -n "$INSTANCE" ]; then
  printf '%s' "$INSTANCE" | grep -Eq '^[a-z0-9][a-z0-9-]{0,15}$' || die "--instance 只能用小写字母、数字和 -（1–16 位）"
  SVC="$SVC_NAME-$INSTANCE"
  ETC_DEFAULT="/etc/opspulse-$INSTANCE"
  DIR_DEFAULT="/opt/opspulse-$INSTANCE"
  PORT_DEFAULT=8900
else
  SVC="$SVC_NAME"
  PORT_DEFAULT=8899
fi
WEB_SVC="$SVC-webapp"; COL_SVC="$SVC-collector"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
ETC="${ETC_SET:-$ETC_DEFAULT}"

# 安装目录：优先命令行，其次 systemd 单元的 WorkingDirectory，最后默认路径
if [ -z "$DIR" ]; then
  for f in "$SYSTEMD_DIR/$WEB_SVC.service" "/etc/systemd/system/$WEB_SVC.service"; do
    if [ -f "$f" ]; then
      DIR="$(sed -n 's/^WorkingDirectory=//p' "$f" | head -1)"
      [ -n "$DIR" ] && break
    fi
  done
fi
[ -n "$DIR" ] || DIR="$DIR_DEFAULT"

# 端口：命令行 > monitor.env（只读取需要的键，不 source 文件）
if [ "$PORT_SET" = 0 ]; then
  if [ -f "$ETC/monitor.env" ]; then
    PORT="$(sed -n 's/^MONITOR_PORT=//p' "$ETC/monitor.env" 2>/dev/null | head -1)"
  fi
  PORT="${PORT:-$PORT_DEFAULT}"
fi
printf '%s' "$PORT" | grep -Eq '^[0-9]{2,5}$' || die "端口不正确 / invalid port: $PORT"
if [ -z "$PY" ]; then PY="$(command -v python3 || true)"; fi

say "自检对象：实例 ${INSTANCE:-默认}；目录 $DIR；配置 $ETC；端口 $PORT"

# ---------------------------------------------------------------- 代码目录
section "代码目录 / code"
CODE_VER=""
if [ -f "$DIR/webapp.py" ] && [ -f "$DIR/monitor_db.py" ]; then
  CODE_VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DIR/monitor_db.py" | head -1)"
  if [ -n "$CODE_VER" ]; then pass "代码目录 $DIR（版本 $CODE_VER）"; else fail "无法从 $DIR/monitor_db.py 读取版本"; fi
else
  fail "代码目录不完整：$DIR（缺少 webapp.py 或 monitor_db.py；可用 --dir 指定）"
fi

# ---------------------------------------------------------------- 服务与端口
if [ "$SKIP_SERVICES" = 0 ]; then
  section "服务状态 / services"
  if ! command -v systemctl >/dev/null 2>&1; then
    fail "找不到 systemctl，无法检查服务（非 systemd 环境可加 --skip-services）"
  else
    for svc in "$WEB_SVC" "$COL_SVC"; do
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        pass "服务 $svc 运行中"
      else
        fail "服务 $svc 未运行（查看：systemctl status $svc）"
      fi
    done
  fi
  if command -v ss >/dev/null 2>&1; then
    if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$PORT\$"; then
      pass "本地端口 $PORT 已监听"
    else
      fail "本地端口 $PORT 未监听（服务未启动或 MONITOR_PORT 不一致）"
    fi
  else
    warn "找不到 ss，跳过端口监听检查"
  fi
fi

# ---------------------------------------------------------------- HTTP 接口
if [ "$SKIP_HTTP" = 0 ]; then
  section "本机接口 / HTTP $PORT"
  if ! command -v curl >/dev/null 2>&1; then
    fail "找不到 curl，无法检查接口"
  else
    H="$(curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$PORT/healthz" 2>/dev/null || true)"
    case "$H" in
      *'"ok":true'*|*'"ok": true'*) pass "/healthz 正常" ;;
      *) fail "/healthz 无响应或异常（http://127.0.0.1:$PORT/healthz）" ;;
    esac
    V="$(curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$PORT/api/version" 2>/dev/null || true)"
    LIVE_VER="$(printf '%s' "$V" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
    if [ -z "$LIVE_VER" ]; then
      fail "/api/version 无响应或格式异常（http://127.0.0.1:$PORT/api/version）"
    elif [ -n "$CODE_VER" ] && [ "$LIVE_VER" != "$CODE_VER" ]; then
      fail "/api/version 返回 $LIVE_VER，与代码版本 $CODE_VER 不一致（可能需要 systemctl restart $WEB_SVC）"
    else
      pass "/api/version 返回 $LIVE_VER"
    fi
    if [ -n "$DOMAIN" ]; then
      S="$(curl -fsSk --noproxy '*' --max-time 8 --resolve "$DOMAIN:443:127.0.0.1" \
            "https://$DOMAIN/api/version" 2>/dev/null || true)"
      SV="$(printf '%s' "$S" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
      if [ -z "$SV" ]; then
        fail "HTTPS 站点 https://$DOMAIN 无法访问（检查 Nginx 站点与证书，或 --renew-cert）"
      elif [ -n "$CODE_VER" ] && [ "$SV" != "$CODE_VER" ]; then
        fail "HTTPS $DOMAIN/api/version 返回 $SV，与代码版本 $CODE_VER 不一致"
      else
        pass "HTTPS 站点 https://$DOMAIN 正常（版本 $SV）"
      fi
    fi
  fi
fi

# ---------------------------------------------------------------- 数据库
if [ "$SKIP_DB" = 0 ]; then
  section "数据库 / database"
  EXT_DB=0
  [ -s "$ETC/db.json" ] && EXT_DB=1
  if [ -f "$ETC/monitor.env" ] && grep -q '^MONITOR_DB_URL=.' "$ETC/monitor.env" 2>/dev/null; then EXT_DB=1; fi
  if [ "$EXT_DB" = 1 ]; then
    if [ -z "$PY" ] || [ ! -f "$DIR/dbstore.py" ]; then
      warn "使用外部数据库，但缺少 python3 或 $DIR/dbstore.py，跳过连接检查"
    else
      ENV_URL="$(sed -n 's/^MONITOR_DB_URL=//p' "$ETC/monitor.env" 2>/dev/null | head -1 || true)"
      OUT="$( cd "$DIR" && MONITOR_ETC="$ETC" MONITOR_DB_URL="$ENV_URL" "$PY" - <<'PY' 2>&1
import os, sys
sys.path.insert(0, os.getcwd())
try:
    import dbstore
    url = dbstore.runtime_url()
    if not url:
        print("ERR 未能读取运行时数据库配置（db.json / MONITOR_DB_URL）")
        sys.exit(2)
    r = dbstore.test(url)
    if r.get("ok"):
        print("OK " + str(r.get("message") or ""))
        sys.exit(0)
    print("ERR " + str(r.get("message") or "连接失败"))
    sys.exit(1)
except Exception as e:
    print("ERR " + str(e)[:300])
    sys.exit(2)
PY
)"
      case "$OUT" in
        OK\ *) pass "外部数据库可用：${OUT#OK }" ;;
        *) fail "外部数据库检查失败：${OUT#ERR }（旧配置缺少密码时可重跑 install.sh --upgrade --db … --db-pass …）" ;;
      esac
    fi
  elif [ -f "$DIR/monitor.db" ]; then
    if [ -z "$PY" ]; then
      fail "找不到 python3，无法检查 SQLite（可用 --python 指定）"
    else
      OUT="$(MONITOR_DB="$DIR/monitor.db" "$PY" - <<'PY' 2>&1
import os, sqlite3, sys
p = os.environ["MONITOR_DB"]
try:
    c = sqlite3.connect(p, timeout=10)
    chk = c.execute("PRAGMA integrity_check").fetchone()[0]
    counts = []
    for t in ("users", "servers", "sites"):
        try:
            counts.append("%s=%d" % (t, c.execute("SELECT COUNT(*) FROM %s" % t).fetchone()[0]))
        except sqlite3.Error:
            counts.append("%s=?" % t)
    c.close()
    print("%s|%s" % (chk, " ".join(counts)))
except Exception as e:
    print("ERR " + str(e)[:300])
    sys.exit(2)
PY
)"
      case "$OUT" in
        ERR\ *) fail "SQLite 检查失败：${OUT#ERR }" ;;
        *\|*)
          IFS='|' read -r CHK COUNTS <<<"$OUT"
          if [ "$CHK" = "ok" ]; then pass "SQLite integrity_check = ok（$COUNTS）"; else fail "SQLite 完整性检查失败：$CHK"; fi
          ;;
        *) fail "SQLite 检查输出异常：$OUT" ;;
      esac
    fi
  else
    fail "找不到 SQLite 数据库：$DIR/monitor.db"
  fi
fi

# ---------------------------------------------------------------- 最近日志
if [ "$SKIP_LOGS" = 0 ]; then
  section "最近日志 / logs"
  if ! command -v journalctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    warn "journalctl 或 systemd 不可用，跳过日志检查（可加 --skip-logs 忽略）"
  else
    LOGS="$(journalctl -u "$WEB_SVC" -u "$COL_SVC" --since "15 minutes ago" --no-pager -q 2>/dev/null || true)"
    if [ -z "$LOGS" ]; then
      pass "最近 15 分钟没有服务日志输出"
    else
      PATTERN='Traceback \(most recent call last\)|database is locked|CRITICAL|ERROR'
      HITS="$(printf '%s\n' "$LOGS" | grep -Ec "$PATTERN" || true)"
      if [ "${HITS:-0}" -eq 0 ]; then
        pass "最近 15 分钟日志无 Traceback / database is locked / CRITICAL / ERROR"
      else
        if [ "$VERBOSE" = 1 ]; then
          printf '%s\n' "$LOGS" | grep -E "$PATTERN" | tail -5 | cut -c1-200
        fi
        fail "最近 15 分钟日志出现 ${HITS} 行异常关键字（查看：journalctl -u $WEB_SVC -u $COL_SVC --since '15 minutes ago' --no-pager）"
      fi
    fi
  fi
fi

# ---------------------------------------------------------------- 汇总
section "结果 / summary"
printf '  通过 %d / 失败 %d / 注意 %d\n' "$PASS" "$FAIL" "$WARN"
if [ "$FAIL" -gt 0 ]; then
  printf '自检未通过：请按上面 [FAIL] 项排查，常见原因见 docs/zh/installation.md“常见问题”。\n' >&2
  exit 1
fi
printf '自检通过。\n'
