#!/usr/bin/env bash
# =====================================================================================================================
#  OpsPulse one-command deployment — downloads THIS product line and runs deploy/install.sh
#  Developed by Lyibai.com
#
#  New installation / 新安装:
#      curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- \
#           --domain monitor.example.com --email admin@example.com
#  Upgrade an existing installation / 升级已有安装:
#      curl -fsSL https://raw.githubusercontent.com/lyibai/opspulse/scale-5000/deploy/get.sh | sudo bash -s -- --upgrade
#  Preview only / 只预览:  add --dry-run      Pin a commit or tag / 指定版本:  --ref <commit|tag>
#
#  Every other option is passed to deploy/install.sh (see its --help). The code is unpacked into a new, empty folder
#  under /root/opspulse-src/ and kept there for rollback; nothing else on the server is touched by this script.
# =====================================================================================================================
set -Eeuo pipefail

LINE="scale-5000"                  # product line of this branch: release/1.6 | scale-1000 | scale-5000
REPO="${OPSPULSE_REPO:-lyibai/opspulse}"
REF="$LINE"
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="${2:?--ref needs a value}"; shift 2 ;;
    *) ARGS+=("$1"); shift ;;
  esac
done

[ "$(id -u)" = 0 ] || { echo "请用 root 运行（sudo）/ run as root" >&2; exit 1; }
for c in curl tar; do command -v "$c" >/dev/null || { echo "缺少 $c / $c is required" >&2; exit 1; }; done

BASE="/root/opspulse-src"
SAFE_REF="$(printf '%s' "$REF" | tr '/:' '--')"
DEST="$BASE/$SAFE_REF-$(date +%Y%m%d%H%M%S)"
[ -e "$DEST" ] && { echo "目标目录已存在，停止：$DEST" >&2; exit 1; }
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

URL="https://codeload.github.com/$REPO/tar.gz/$REF"
echo "下载 / downloading $REPO@$REF ..."
curl -fsSL --retry 3 --max-time 300 "$URL" -o "$TMP/src.tar.gz"
tar -xzf "$TMP/src.tar.gz" -C "$DEST" --strip-components=1
[ -f "$DEST/deploy/install.sh" ] || { echo "下载内容不完整 / incomplete download" >&2; exit 1; }
rm -rf "$DEST/vendor"                       # never ship a vendor key into a customer installation
VER="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DEST/monitor_db.py" | head -1)"
echo "OpsPulse $VER ($LINE) → $DEST"
for a in ${ARGS[@]+"${ARGS[@]}"}; do
  if [ "$a" = "--node" ]; then exec bash "$DEST/deploy/install-node.sh" ${ARGS[@]+"${ARGS[@]}"}; fi
done
exec bash "$DEST/deploy/install.sh" ${ARGS[@]+"${ARGS[@]}"}          # the installer uses its own folder as the source
