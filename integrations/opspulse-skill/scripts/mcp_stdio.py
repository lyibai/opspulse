#!/usr/bin/env python3
"""stdio <-> HTTP bridge for MCP clients that only start local (stdio) servers, such as desktop AI applications.

Reads one JSON-RPC message per line from stdin, POSTs it to <MONITOR_URL>/mcp with the Bearer token and writes the
reply as one line to stdout. Standard library only (Python 3.6+). Configuration: MONITOR_URL and MONITOR_TOKEN
environment variables (or config.env next to SKILL.md). Diagnostics go to stderr; nothing secret is printed.

Example MCP client configuration (JSON):
  {"mcpServers": {"opspulse": {"command": "python3", "args": ["/path/to/scripts/mcp_stdio.py"],
                   "env": {"MONITOR_URL": "https://monitor.example.com", "MONITOR_TOKEN": "opk_..."}}}}
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from monitor import _config  # noqa: E402


def forward(url, token, line):
    req = urllib.request.Request(url + "/mcp", data=line.encode("utf-8"), method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream", "User-Agent": "opspulse-mcp-stdio/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.read().decode("utf-8").strip()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            msg = json.loads(body).get("error") or body
        except ValueError:
            msg = body
        return _error(line, "HTTP %d: %s" % (e.code, str(msg)[:300]))
    except urllib.error.URLError as e:
        return _error(line, "cannot reach %s: %s" % (url, e.reason))


def _error(line, message):
    try:
        mid = json.loads(line).get("id")
    except (ValueError, AttributeError):
        mid = None
    if mid is None:
        sys.stderr.write(message + "\n")
        return ""
    return json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": message}}, ensure_ascii=False)


def main():
    url, token = _config()
    stdin = open(sys.stdin.fileno(), encoding="utf-8", errors="replace", closefd=False)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        out = forward(url, token, line)
        if out:
            sys.stdout.write(out.replace("\n", " ") + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
