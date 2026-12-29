#!/bin/sh
# 2.52.7: 在 BSD / Solaris / illumos 虚拟机里找到 Python 3，跑解析测试和真机检查（GitHub Actions 用）。
set -e
PY=""
for d in /usr/local/bin /usr/pkg/bin /usr/bin /opt/local/bin /opt/ooce/bin; do
  for f in "$d/python3" "$d"/python3.[0-9]*; do
    case "$f" in *-config|*\*) continue ;; esac
    if [ -x "$f" ] && "$f" -c 'import sys; assert sys.version_info[:2] >= (3, 6)' >/dev/null 2>&1; then
      PY="$f"; break 2
    fi
  done
done
[ -n "$PY" ] || { echo "没有找到 Python 3.6 及以上"; exit 1; }
uname -a
"$PY" --version
"$PY" tests/agent_unix_test.py
"$PY" tests/agent_platform_check.py
