#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Emergency tool, run on the monitoring server as root, when an administrator has forgotten the password and no other
administrator can reset it under "Accounts".

  cd <install folder>                    # e.g. /opt/opspulse, /opt/opspulse-<name> or /www/wwwroot/<domain>
  set -a; . /etc/opspulse/monitor.env; set +a      # the instance's env file (/etc/opspulse-<name>/monitor.env for --instance)
  python3 tools/password_reset.py <username>       # type the new password twice (not shown, not stored in shell history)
  python3 tools/password_reset.py <username> --temp  # generate a random temporary password and print it once

The account's other sessions are signed out; two-step verification is left as it is (use tools/mfa_reset.py for that).
The action is written to the audit log as user "system". Change a temporary password at once under "My account → Change password".
Python 3.6, standard library only.
"""
import getpass
import os
import secrets
import string
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the application folder

import monitor_db as mdb


def temp_password():
    a = string.ascii_letters + string.digits
    return "Tmp-" + "".join(secrets.choice(a) for _ in range(14)) + "9z"


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("-")]
    if len(args) != 1 or "-h" in argv or "--help" in argv:
        print(__doc__)
        return 2
    user, temp = args[0], "--temp" in argv
    mdb.init_db()
    conn = mdb.connect()
    try:
        if not conn.execute("SELECT 1 FROM users WHERE username=?", (user,)).fetchone():
            print("no such account:", user)
            return 1
        if temp:
            pw = temp_password()
        else:
            pw = getpass.getpass("new password for %s: " % user)
            if pw != getpass.getpass("repeat: "):
                print("the passwords do not match; nothing changed")
                return 1
        problem = mdb.password_problem(pw, user)
        if problem:
            print("password rejected:", problem)
            return 1
        conn.execute("UPDATE users SET pw_hash=?, session_ver=session_ver+1 WHERE username=?", (mdb.hash_password(pw), user))
        conn.commit()
    finally:
        conn.close()
    mdb.audit("system", "", "user_reset_password", user, "服务器命令行 tools/password_reset.py")
    print("password reset for %s; other sessions signed out." % user)
    if temp:
        print("temporary password (shown once, change it after signing in):", pw)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
