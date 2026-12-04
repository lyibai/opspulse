#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Emergency tool, run on the monitoring server as root, when an administrator has lost both the phone and the
recovery codes and no other administrator can reset it in the console.

  cd <安装目录>              # e.g. /opt/opspulse or /www/wwwroot/<domain>
  python3 tools/mfa_reset.py <username>      # clear that account's authenticator app, passkeys and recovery codes
  python3 tools/mfa_reset.py --status        # show every account's two-step verification state and the policy

The action is written to the audit log as user "system". Python 3.6, standard library only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the application folder

import mfa
import monitor_db as mdb


def main(argv):
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    mdb.init_db()
    conn = mdb.connect()
    try:
        if argv[1] == "--status":
            print("policy:", mfa.load_policy(conn)["mfa"])
            for r in conn.execute("SELECT username, role, enabled, totp_enabled, totp_recovery FROM users ORDER BY username"):
                print("%-20s %-6s %s  authenticator app: %s  passkeys: %d  recovery codes left: %d" % (
                    r["username"], r["role"], "enabled " if r["enabled"] else "disabled",
                    "on " if r["totp_enabled"] else "off", mfa.passkey_count(conn, r["username"]),
                    mfa.recovery_left(r["totp_recovery"])))
            return 0
        user = argv[1]
        if not conn.execute("SELECT 1 FROM users WHERE username=?", (user,)).fetchone():
            print("no such account:", user)
            return 1
        mfa.clear(conn, user)
        conn.commit()
    finally:
        conn.close()
    mdb.audit("system", "", "user_reset_mfa", user, "服务器命令行 tools/mfa_reset.py")
    print("two-step verification cleared for %s; they will set it up again at next sign-in." % user)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
