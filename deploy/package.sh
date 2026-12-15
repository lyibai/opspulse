#!/usr/bin/env bash
# =====================================================================================================================
#  Build a release package of this product line for offline installation / 生成离线安装用的发布包
#  Developed by Lyibai.com
#
#      bash deploy/package.sh [--ref COMMIT|TAG] [--out DIR]
#
#  Writes opspulse-<line>-<version>.tar.gz and .sha256 (default: ./dist). The package holds only what an
#  installation needs (files marked export-ignore in .gitattributes, such as tests, are left out). Install it with:
#      sudo bash get.sh --package opspulse-<line>-<version>.tar.gz --domain monitor.example.com
#  or unpack it into an empty folder and run: sudo bash deploy/install.sh --domain monitor.example.com
# =====================================================================================================================
set -Eeuo pipefail
REF="HEAD"; OUT="dist"
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
done
cd "$(dirname "$0")/.."
git rev-parse --verify -q "$REF^{commit}" >/dev/null || { echo "unknown ref $REF" >&2; exit 1; }
VER="$(git show "$REF:monitor_db.py" | sed -n 's/^VERSION = "\(.*\)"/\1/p' | head -1)"
LINE="$(git show "$REF:deploy/get.sh" | sed -n 's/^LINE="\([^"]*\)".*/\1/p' | head -1)"
case "$LINE" in release/1.6) NAME=standard ;; scale-1000) NAME=1000 ;; scale-5000) NAME=5000 ;; *) NAME=custom ;; esac
mkdir -p "$OUT"
FILE="$OUT/opspulse-$NAME-$VER.tar.gz"
git -c core.autocrlf=false archive --format=tar.gz --prefix="opspulse-$NAME-$VER/" -o "$FILE" "$REF"
( cd "$OUT" && sha256sum "$(basename "$FILE")" > "$(basename "$FILE").sha256" )
cp deploy/get.sh "$OUT/get.sh"
echo "$FILE"
cat "$FILE.sha256"
