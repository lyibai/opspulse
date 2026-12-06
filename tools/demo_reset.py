#!/usr/bin/env python3
"""Rebuild the demo data of a demo installation (MONITOR_DEMO=1). Run nightly by a systemd timer, and once after install.

  python3 tools/demo_reset.py [--licence FILE] [--show-demo-password]

Keeps the vendor's own accounts, their sessions and AI chats, the licence, AI model, branding, sign-in methods, terminal and
notification settings, and the audit log; everything else (objects, history, alerts, tickets, on-call, screens, share links,
templates, groups, the demo account and its sessions) is recreated. --licence installs a licence file at the same time.
The demo password is shown on the sign-in page; --show-demo-password prints it (it is public by design).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import demo  # noqa: E402


def main(argv):
    if not demo.DEMO:
        sys.exit("这不是演示环境：monitor.env 里没有 MONITOR_DEMO=1，已停止（不会改动任何数据）")
    lic = None
    if "--licence" in argv:
        path = argv[argv.index("--licence") + 1]
        with open(path) as f:
            lic = f.read()
    pw = demo.reset(licence_text=lic)
    if "--show-demo-password" in argv:
        print("demo password: %s" % pw)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
