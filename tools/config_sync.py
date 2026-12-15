#!/usr/bin/env python3
"""Copy monitored objects between two platforms (v2.17). Run on the server, as root, from the install folder.

  export                                  print this platform's configuration as JSON (no secrets)
      python3 tools/config_sync.py export > /root/monitor-config.json
  import FILE [options]                   preview (default) or apply an export from another platform
      python3 tools/config_sync.py import /root/monitor-config.json
      python3 tools/config_sync.py import /root/monitor-config.json --apply
  pull --url URL --token-file FILE [options]
                                          fetch the export from another platform's AI access API (a token of an
                                          administrator account; "read" is enough) and preview / apply it
      python3 tools/config_sync.py pull --url https://monitor.example.com --token-file /etc/opspulse-sg/source.token --apply

Options for import / pull:
  --apply                  write the changes (without it: preview only, nothing is written)
  --no-update              only add new objects; leave existing ones as they are
  --local ID=USER@HOST:PORT
                           a server that is "this machine" on the source becomes an SSH server here (repeatable)
  --skip ID                do not import this server (repeatable)
  --thresholds             also copy the global default alert thresholds
  --json                   print the full report as JSON

Environment: the same MONITOR_* variables as the service (MONITOR_DB etc.); for a second instance run it with
  set -a; . /etc/opspulse-NAME/monitor.env; set +a
or simply from that instance's folder (the database is monitor.db next to the program).
"""
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import configsync  # noqa: E402
import monitor_db as mdb  # noqa: E402


def _opts(argv):
    o = {"apply": False, "update": True, "local_map": {}, "skip": [], "thresholds": False, "json": False}
    i = 0
    rest = []
    while i < len(argv):
        a = argv[i]
        if a == "--apply":
            o["apply"] = True
        elif a == "--no-update":
            o["update"] = False
        elif a == "--thresholds":
            o["thresholds"] = True
        elif a == "--json":
            o["json"] = True
        elif a in ("--local", "--skip", "--url", "--token-file") and i + 1 < len(argv):
            v = argv[i + 1]
            i += 1
            if a == "--skip":
                o["skip"].append(v)
            elif a == "--local":
                m = re.match(r"^([a-z0-9-]+)=(?:([^@]+)@)?([^:]+)(?::(\d+))?$", v)
                if not m:
                    sys.exit("--local 格式：ID=账号@地址:端口，如 hq-01=root@203.0.113.10:22")
                o["local_map"][m.group(1)] = {"user": m.group(2) or "root", "host": m.group(3), "port": int(m.group(4) or 22)}
            else:
                o[a[2:].replace("-", "_")] = v
        else:
            rest.append(a)
        i += 1
    return o, rest


def _print(rep, o):
    if o["json"]:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return
    print(("已写入：" if rep["applied"] else "预览（未写入，加 --apply 才会写入）：") + configsync.summary(rep))
    for k, label in (("created", "新增服务器"), ("updated", "更新服务器")):
        if rep["servers"][k]:
            print("  %s：%s" % (label, "、".join(rep["servers"][k])))
    for x in rep["servers"]["skipped"]:
        print("  跳过 %s：%s" % (x["id"], x["why"]))
    if rep["sites"]["created"]:
        print("  新增网站：%s" % "、".join(rep["sites"]["created"]))
    for x in rep["need_secret"]:
        print("  需在控制台补填 %s：%s" % (x["id"], x["what"]))
    for e in rep["errors"]:
        print("  错误：" + e)
    if rep["keys"]:
        print("\n以下服务器需要信任本平台的监控公钥（%s.pub）才能采集：" % mdb.KEY_PATH)
        for k in rep["keys"]:
            print("  - %s（%s）%s%s" % (k["id"], k["target"], "，经跳板机 " + k["jump"] if k["jump"] else "", "，Windows" if k["type"] == "windows" else ""))


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[0]
    o, rest = _opts(argv[1:])
    if cmd == "export":
        conn = mdb.connect()
        try:
            print(json.dumps(configsync.export_config(conn), ensure_ascii=False, indent=1))
        finally:
            conn.close()
        return 0
    if cmd == "import" and rest:
        data = json.load(open(rest[0], encoding="utf-8"))
    elif cmd == "pull" and o.get("url") and o.get("token_file"):
        token = open(o["token_file"], encoding="utf-8").read().strip()
        req = urllib.request.Request(o["url"].rstrip("/") + "/api/agent/v1/call", method="POST",
                                     data=json.dumps({"tool": "export_config", "arguments": {}}).encode(),
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            res = json.loads(r.read().decode("utf-8"))
        if not res.get("ok"):
            sys.exit("源平台返回错误：%s" % res.get("error"))
        data = res["result"]
    else:
        print(__doc__)
        return 2
    mdb.init_db()
    conn = mdb.connect()
    try:
        rep = configsync.import_config(conn, data, o)
    except mdb.ValidationError as e:
        sys.exit("导入失败：%s" % e)
    finally:
        conn.close()
    if rep["applied"]:
        mdb.audit("cli", "", "config_import", cmd, configsync.summary(rep))
    _print(rep, o)
    return 1 if rep["errors"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
