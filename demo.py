# -*- coding: utf-8 -*-
"""
Showroom hook (1.5.0). The commercial package contains no showroom code or data: every function here is a no-op.

A vendor showroom installs a separately distributed add-on into addons/demo/ and sets MONITOR_DEMO=1 in monitor.env;
only then are the functions below replaced by the add-on's (simulated collection, visitor restrictions, nightly
reset). Without the add-on the setting is ignored. Python 3.6, standard library only.
"""
import os
import sys

DEMO = False
DEMO_USERS = set()
ADDON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "addons", "demo")
INSTALLED = os.path.isfile(os.path.join(ADDON_DIR, "demo_addon.py"))
WANTED = os.environ.get("MONITOR_DEMO") == "1"


def is_demo_user(username):
    return False


def post_denied(username, path, data):
    return None


def get_denied(username, path):
    return None


def mask_ip(ip):
    return ip


def loop():
    raise RuntimeError("showroom add-on is not installed")


if INSTALLED and WANTED:
    sys.path.insert(0, ADDON_DIR)
    from demo_addon import *  # noqa: F401,F403  (DEMO, DEMO_USERS, is_demo_user, post_denied, get_denied, mask_ip, loop, reset ...)
    import demo_addon as _impl
    DEMO = _impl.DEMO
elif WANTED:
    print("MONITOR_DEMO=1 is set but the showroom add-on is not installed (addons/demo/); running as a normal installation",
          file=sys.stderr, flush=True)


def status():
    """For the administrator's system page."""
    return {"installed": INSTALLED, "on": bool(DEMO), "wanted": WANTED}
