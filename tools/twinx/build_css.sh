#!/usr/bin/env bash
# Developer tool (not needed to install or run OpsPulse): rebuild static/twinx/<layout>.css from tools/twinx/<layout>.src.css
# with the Tailwind CSS v4 CLI. The compiled CSS is committed, so the product has no build step and loads nothing from
# the internet.
#   Usage:  mkdir /tmp/tw && cd /tmp/tw && npm i @tailwindcss/cli@4 tailwindcss@4
#           TWDIR=/tmp/tw tools/twinx/build_css.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TWDIR="${TWDIR:?set TWDIR to a folder with node_modules/@tailwindcss/cli}"
for f in "$HERE"/*.src.css; do
  lay="$(basename "${f%.src.css}")"
  tmp="$TWDIR/.twinx-$lay.css"
  sed -e "s#\.\./\.\./static/#$ROOT/static/#g" "$f" > "$tmp"
  (cd "$TWDIR" && node_modules/.bin/tailwindcss -i "$tmp" -o "$ROOT/static/twinx/$lay.css" --minify >/dev/null 2>&1)
  rm -f "$tmp"
  echo "static/twinx/$lay.css $(wc -c < "$ROOT/static/twinx/$lay.css") bytes"
done
