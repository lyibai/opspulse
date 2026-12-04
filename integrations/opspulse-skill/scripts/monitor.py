#!/usr/bin/env python3
"""Command-line client for the server monitoring platform's AI agent API (standard library only, Python 3.6+).

Configuration (never put the token on the command line or in chat):
  environment variables MONITOR_URL (e.g. https://monitor.example.com) and MONITOR_TOKEN (opk_...),
  or a file config.env next to SKILL.md with the same two lines.

Usage:
  python3 monitor.py tools                         list the tools this token may use
  python3 monitor.py call <tool> ['<json args>']   call one tool, print the JSON result
  python3 monitor.py call <tool> @args.json        arguments from a file
  python3 monitor.py report weekly|security [--days N] [--out FILE.md]
  python3 monitor.py fix-report <request_id> [--out FILE.md]
  python3 monitor.py wait <request_id> [--timeout 3600]   poll a confirmed fix request until it finishes
Exit code 0 on success, 1 when the tool returned an error, 2 on configuration / connection problems.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def _config():
    cfg = {}
    for path in (os.path.join(HERE, "..", "config.env"), os.path.join(HERE, "config.env")):
        if os.path.isfile(path):
            for line in open(path, encoding="utf-8"):
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    url = (os.environ.get("MONITOR_URL") or cfg.get("MONITOR_URL") or "").rstrip("/")
    token = os.environ.get("MONITOR_TOKEN") or cfg.get("MONITOR_TOKEN") or ""
    if not url or not token or "xxxx" in token:
        sys.stderr.write("未配置 MONITOR_URL / MONITOR_TOKEN（环境变量或 config.env）。令牌在监控控制台“AI 接入”新建。\n")
        sys.exit(2)
    if url.endswith("/mcp"):
        url = url[:-4]
    return url, token


def request(method, path, body=None):
    url, token = _config()
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url + path, data=data, method=method, headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "opspulse-skill/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode("utf-8")).get("error")
        except Exception:
            msg = ""
        sys.stderr.write("HTTP %d：%s\n" % (e.code, msg or e.reason))
        sys.exit(2)
    except urllib.error.URLError as e:
        sys.stderr.write("无法连接 %s：%s\n" % (url, e.reason))
        sys.exit(2)


def call(tool, args):
    r = request("POST", "/api/agent/v1/call", {"tool": tool, "arguments": args})
    if not r.get("ok"):
        sys.stderr.write("错误：%s\n" % r.get("error"))
        sys.exit(1)
    return r["result"]


def _out(text, path):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("已保存：%s" % path)
    else:
        print(text)


def _opt(argv, name, default=None):
    if name in argv:
        i = argv.index(name)
        if i + 1 < len(argv):
            v = argv[i + 1]
            del argv[i:i + 2]
            return v
    return default


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    out = _opt(rest, "--out")
    if cmd == "tools":
        r = request("GET", "/api/agent/v1/tools")
        print("账号：%s；权限：%s" % (r["account"], "、".join(r["scopes"])))
        for t in r["tools"]:
            print("- %s：%s" % (t["name"], t["description"]))
        return 0
    if cmd == "call" and rest:
        raw = rest[1] if len(rest) > 1 else "{}"
        if raw.startswith("@"):
            raw = open(raw[1:], encoding="utf-8").read()
        try:
            args = json.loads(raw)
        except ValueError as e:
            sys.stderr.write("参数不是有效的 JSON：%s\n" % e)
            return 2
        res = call(rest[0], args)
        _out(res if isinstance(res, str) else json.dumps(res, ensure_ascii=False, indent=1), out)
        return 0
    if cmd == "report" and rest:
        res = call("generate_report", {"kind": rest[0], "days": int(_opt(rest, "--days", "7"))})
        _out(res["report_markdown"], out)
        return 0
    if cmd == "fix-report" and rest:
        res = call("get_change_report", {"request_id": rest[0]})
        if not res.get("report_markdown"):
            print(res.get("note") or res.get("status_label"))
            return 1
        _out(res["report_markdown"], out)
        return 0
    if cmd == "wait" and rest:
        deadline = time.time() + int(_opt(rest, "--timeout", "3600"))
        last = None
        while time.time() < deadline:
            r = call("get_change_request", {"request_id": rest[0]})
            line = "%s %s" % (r["status_label"], r.get("progress") or "")
            if line != last:
                print(time.strftime("%H:%M:%S"), line)
                sys.stdout.flush()
                last = line
            if r["status"] not in ("pending", "approved", "running"):
                return 0 if r["status"] == "done" else 1
            time.sleep(15)
        print("等待超时")
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
