#!/usr/bin/env bash
# =====================================================================================================================
#  OpsPulse one-command deployment / 一键部署
#  Developed by Lyibai.com
#
#  New installation / 新安装（不带参数时会提示输入域名和邮箱）:
#      curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
#      curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
#           --domain monitor.example.com --email admin@example.com [--line standard|1000|5000]
#  Upgrade / 升级:        ... | sudo bash -s -- --upgrade [--instance NAME]   (keeps the installed product line / 自动沿用已安装的产品线)
#  Uninstall / 卸载:      ... | sudo bash -s -- --uninstall [--purge]
#  Offline / 离线:        sudo bash get.sh --package opspulse-<line>-<version>.tar.gz --domain ...
#  Preview / 预览:        add --dry-run
#
#  Options of this script / 本脚本参数:
#    --line L        product line: standard (main, up to ~200 objects), 1000 (scale-1000, up to 1,000),
#                    5000 (scale-5000, 1,000-5,000, collector nodes, standby). Default: standard (main);
#                    on --upgrade, the product line already installed.
#    --ref R         a branch, tag or commit to install instead of the line's latest version
#    --package F     install from a release package on this server (no download); checked with F.sha256 if present
#    --url U         download the code from this address instead of GitHub (a mirror of the release package)
#    --sha256 H      expected SHA-256 of the downloaded or local package
#    --keep N        source folders kept under /root/opspulse-src for rollback (default 3)
#    -h, --help      show this help
#  Every other option goes to deploy/install.sh (run it with --help), e.g. --dir, --instance, --ssl, -y.
#  Inside a git clone of this repository, without --package / --url / --ref / --line, the current checkout is used.
#  Otherwise the code is unpacked into a new, empty folder under /root/opspulse-src/; nothing else is touched.
# =====================================================================================================================
set -Eeuo pipefail

LINE="release/1.6"                  # 产品线标识：release/1.6（标准版，main）| scale-1000 | scale-5000
BRANCH="main"                       # 对应默认下载分支：标准版为 main；千台 / 五千台版为各自规模分支
REPO="${OPSPULSE_REPO:-lyibai/opspulse}"
REF=""
LINE_SET=0; REF_SET=0
PKG=""
URL="${OPSPULSE_URL:-}"
SHA=""
KEEP=3
ARGS=()
ACTION="install"; DOMAIN=""; EMAIL=""; DRY=0; YES=0; NODE=0; INSTANCE=""

say()  { printf '%s\n' "$*"; }
die()  { printf '错误 / error: %s\n' "$*" >&2; exit 1; }
warn() { printf '注意 / note: %s\n' "$*" >&2; }

usage() {
  cat <<'USAGE'
OpsPulse one-command deployment / 一键部署

  curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash
  curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/main/deploy/get.sh | sudo bash -s -- \
       --domain monitor.example.com --email admin@example.com [--line standard|1000|5000]
  Upgrade / 升级:     ... | sudo bash -s -- --upgrade [--instance NAME]   (keeps the installed product line / 自动沿用已安装的产品线)
  Uninstall / 卸载:   ... | sudo bash -s -- --uninstall [--purge]
  Offline / 离线:     sudo bash get.sh --package opspulse-<line>-<version>.tar.gz --domain ...
  Preview / 预览:     add --dry-run
  Inside a git clone / 仓库克隆目录内: sudo bash deploy/get.sh --domain ...（直接使用当前克隆）

Options of this script / 本脚本参数:
  --line L        product line: standard (main, up to ~200 objects), 1000 (scale-1000, up to 1,000),
                  5000 (scale-5000, 1,000-5,000, collector nodes, standby). Default: standard (main);
                  on --upgrade, the product line already installed.
  --ref R         a branch, tag or commit to install instead of the line's latest version
  --package F     install from a release package on this server (no download); checked with F.sha256 if present
  --url U         download the code from this address instead of GitHub (a mirror of the release package)
  --sha256 H      expected SHA-256 of the downloaded or local package
  --keep N        source folders kept under /root/opspulse-src for rollback (default 3)
  -h, --help      show this help
Every other option goes to deploy/install.sh (run it with --help), e.g. --dir, --instance, --ssl, -y.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --line)
      case "${2:-}" in
        standard|1.6|release/1.6) LINE="release/1.6"; BRANCH="main" ;;
        1000|1.7|scale-1000) LINE="scale-1000"; BRANCH="scale-1000" ;;
        5000|2.0|scale-5000) LINE="scale-5000"; BRANCH="scale-5000" ;;
        *) die "--line 取值 standard / 1000 / 5000" ;;
      esac; LINE_SET=1; shift 2 ;;
    --ref) REF="${2:?--ref needs a value}"; REF_SET=1; shift 2 ;;
    --package) PKG="${2:?--package needs a file}"; shift 2 ;;
    --url) URL="${2:?--url needs a value}"; shift 2 ;;
    --sha256) SHA="${2:?--sha256 needs a value}"; shift 2 ;;
    --keep) KEEP="${2:?--keep needs a number}"; shift 2 ;;
    --domain) DOMAIN="${2:-}"; ARGS+=("$1" "${2:-}"); shift 2 ;;
    --email) EMAIL="${2:-}"; ARGS+=("$1" "${2:-}"); shift 2 ;;
    --upgrade) ACTION="upgrade"; ARGS+=("$1"); shift ;;
    --uninstall) ACTION="uninstall"; ARGS+=("$1"); shift ;;
    --renew-cert) ACTION="renew"; ARGS+=("$1"); shift ;;
    --node) NODE=1; ARGS+=("$1"); shift ;;
    --instance) INSTANCE="${2:-}"; ARGS+=("$1" "${2:-}"); shift 2 ;;
    --dry-run) DRY=1; ARGS+=("$1"); shift ;;
    -y|--yes) YES=1; ARGS+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
REF="${REF:-$BRANCH}"
echo "$KEEP" | grep -Eq '^[1-9][0-9]?$' || die "--keep 取值 1–99"

# ---------------------------------------------------------------- checks before anything is downloaded / 预检查
[ "$(id -u)" = 0 ] || die "请用 root 运行（sudo）/ run as root"
[ "$(uname -s)" = Linux ] || die "只支持 Linux / Linux only"
command -v systemctl >/dev/null || die "需要 systemd / systemd is required"
for c in tar sha256sum; do command -v "$c" >/dev/null || die "缺少 $c / $c is required"; done
[ -n "$PKG" ] || command -v curl >/dev/null || die "缺少 curl（或用 --package 离线安装）/ curl is required"
free_mb() { df -Pm "$1" 2>/dev/null | awk 'NR==2{print $4}'; }
mem_mb() { awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0; }
[ "$(free_mb /root || echo 0)" -ge 500 ] || die "/root 可用空间不足 500 MB / less than 500 MB free under /root"
if [ "$ACTION" = install ] && [ "$NODE" = 0 ]; then
  for d in /opt /www; do [ -d "$d" ] || continue
    [ "$(free_mb "$d" || echo 0)" -ge 2048 ] || warn "$d 可用空间不足 2 GB，数据库会随监控对象增长 / less than 2 GB free on $d"; done
  need=1800; case "$LINE" in scale-1000|scale-5000) need=7000 ;; esac
  [ "$(mem_mb)" -ge "$need" ] || warn "内存 $(mem_mb) MB，低于该产品线建议值（标准版 2 GB，千台 / 五千台版 8 GB）/ below the recommended memory"
fi

# ---------------------------------------------------------------- questions for a fresh install / 新安装时提问
ask() {   # ask "prompt" -> answer from the terminal even when the script itself comes through a pipe
  local a=""
  if [ -r /dev/tty ]; then read -r -p "$1" a </dev/tty || true; fi
  printf '%s' "$a"
}
if [ "$ACTION" = install ] && [ "$NODE" = 0 ] && [ -z "$DOMAIN" ] && [ "$YES" = 0 ]; then
  if [ -z "$INSTANCE" ] && [ -f /etc/opspulse/monitor.env ]; then
    say "这台服务器已经装有 OpsPulse。升级请加 --upgrade；再装一套独立的平台请加 --instance <名称> --domain <域名>。"
    say "OpsPulse is already installed here: add --upgrade, or --instance NAME --domain DOMAIN for a second copy."
    exit 1
  fi
  DOMAIN="$(ask '网站域名 / domain (e.g. monitor.example.com): ')"
  [ -n "$DOMAIN" ] || die "需要域名（--domain）/ a domain is required"
  EMAIL="$(ask '证书通知邮箱 / e-mail for certificate notices (Enter to skip): ')"
  ARGS+=(--domain "$DOMAIN"); [ -n "$EMAIL" ] && ARGS+=(--email "$EMAIL")
fi
if [ -n "$DOMAIN" ] && [ "$ACTION" = install ]; then
  printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' || die "域名格式不正确 / invalid domain: $DOMAIN"
fi

# ---------------------------------------------------------------- 在仓库克隆目录内：直接使用当前克隆
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || true)"
if [ "$LINE_SET" = 0 ] && [ "$REF_SET" = 0 ] && [ -z "$PKG" ] && [ -z "$URL" ] && [ "$NODE" = 0 ] \
   && [ -n "$REPO_ROOT" ] && [ -d "$REPO_ROOT/.git" ] && [ -f "$SCRIPT_DIR/install.sh" ] && [ -f "$REPO_ROOT/monitor_db.py" ]; then
  VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$REPO_ROOT/monitor_db.py" | head -1)"
  say "使用当前仓库克隆 / using local checkout: $REPO_ROOT（版本 $VER）"
  exec bash "$SCRIPT_DIR/install.sh" ${ARGS[@]+"${ARGS[@]}"}
fi

# ---------------------------------------------------------------- 升级时沿用已安装的产品线
# 不指定 --line / --ref / --package / --url 时，按已安装目录里的专属模块识别产品线（五千台版 nodes.py、千台版 apicache.py），
# 避免用标准版入口命令把千台版 / 五千台版换成标准版。
if [ "$ACTION" = upgrade ] && [ "$LINE_SET" = 0 ] && [ "$REF_SET" = 0 ] && [ -z "$PKG" ] && [ -z "$URL" ] && [ "$NODE" = 0 ]; then
  IDIR=""; prev=""
  for a in ${ARGS[@]+"${ARGS[@]}"}; do [ "$prev" = "--dir" ] && IDIR="$a"; prev="$a"; done
  if [ -z "$IDIR" ]; then
    unit="${SYSTEMD_DIR:-/etc/systemd/system}/opspulse${INSTANCE:+-$INSTANCE}-webapp.service"
    [ -f "$unit" ] && IDIR="$(sed -n 's/^WorkingDirectory=//p' "$unit" | head -1)"
  fi
  if [ -n "$IDIR" ] && [ -f "$IDIR/monitor_db.py" ]; then
    if [ -f "$IDIR/nodes.py" ]; then GOT="scale-5000"; elif [ -f "$IDIR/apicache.py" ]; then GOT="scale-1000"; else GOT="release/1.6"; fi
    if [ "$GOT" != "$LINE" ]; then
      LINE="$GOT"; case "$GOT" in release/1.6) BRANCH="main" ;; *) BRANCH="$GOT" ;; esac; REF="$BRANCH"
    fi
    case "$LINE" in scale-5000) NAME="五千台版" ;; scale-1000) NAME="千台版" ;; *) NAME="标准版" ;; esac
    say "已安装$NAME（$IDIR），按$NAME升级 / upgrading the installed line: $BRANCH"
  fi
fi

# ---------------------------------------------------------------- get the code / 获取代码
BASE="/root/opspulse-src"
SAFE_REF="$(printf '%s' "${PKG:+pkg}${PKG:-$REF}" | sed 's#.*/##; s#\.tar\.gz$##' | tr '/: ' '---')"
DEST="$BASE/$SAFE_REF-$(date +%Y%m%d%H%M%S)"
[ -e "$DEST" ] && die "目标目录已存在 / exists: $DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -n "$PKG" ]; then
  [ -f "$PKG" ] || die "找不到发布包 / package not found: $PKG"
  [ -z "$SHA" ] && [ -f "$PKG.sha256" ] && SHA="$(awk '{print $1; exit}' "$PKG.sha256")"
  cp "$PKG" "$TMP/src.tar.gz"
  say "使用本地发布包 / using package $PKG"
else
  [ -n "$URL" ] || URL="https://codeload.github.com/$REPO/tar.gz/$REF"
  say "下载 / downloading $URL ..."
  curl -fsSL --retry 3 --retry-delay 3 --connect-timeout 20 --max-time 600 "$URL" -o "$TMP/src.tar.gz" \
    || die "下载失败。服务器无法访问 GitHub 时，请把发布包传到服务器后用 --package，或用 --url 指定镜像地址 / download failed: use --package or --url"
fi
if [ -n "$SHA" ]; then
  got="$(sha256sum "$TMP/src.tar.gz" | awk '{print $1}')"
  [ "$got" = "$SHA" ] || die "SHA-256 不一致，停止 / checksum mismatch ($got)"
  say "SHA-256 校验通过 / checksum OK"
fi
tar -tzf "$TMP/src.tar.gz" >/dev/null 2>&1 || die "发布包损坏或不完整 / damaged package"
mkdir -p "$DEST"
tar -xzf "$TMP/src.tar.gz" -C "$DEST" --strip-components=1
[ -f "$DEST/deploy/install.sh" ] && [ -f "$DEST/monitor_db.py" ] || { rm -rf "$DEST"; die "内容不完整 / incomplete code"; }
rm -rf "$DEST/vendor" "$DEST/tests"         # never ship a vendor key or test fixtures into a customer installation
chmod 700 "$BASE"
VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DEST/monitor_db.py" | head -1)"
say "OpsPulse $VER → $DEST"

# keep the newest KEEP source folders (the one just unpacked included) / 只保留最近 KEEP 份源码
if [ "$DRY" = 0 ]; then
  ls -1dt "$BASE"/*/ 2>/dev/null | tail -n +"$((KEEP + 1))" | while read -r old; do
    [ "${old%/}" = "$DEST" ] || rm -rf "${old%/}"
  done
fi

# ---------------------------------------------------------------- install / 安装
rm -rf "$TMP"; trap - EXIT
if [ "$NODE" = 1 ]; then
  [ -f "$DEST/deploy/install-node.sh" ] || die "采集节点只在五千台版（--line 5000）提供 / collector nodes need the 5000 line"
  exec bash "$DEST/deploy/install-node.sh" ${ARGS[@]+"${ARGS[@]}"}
fi
exec bash "$DEST/deploy/install.sh" ${ARGS[@]+"${ARGS[@]}"}          # the installer uses its own folder as the source
