#!/usr/bin/env python3
"""AI big-screen design helpers and UI wiring (isolated SQLite, no model calls).

  python3 tests/v231_screen_ai_test.py
"""
import json
import os
import sqlite3
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import screens

R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:500]))


def main():
    templates = screens.design_templates()
    check("four design templates", [t["id"] for t in templates] == ["overview", "resources", "cloud", "command"], templates)
    for t in templates:
        try:
            cleaned = screens.clean_screen(t["cfg"])
            check("template is complete and valid: " + t["id"], cleaned == t["cfg"] and t["cfg"]["name"] == t["name"], cleaned)
        except Exception as e:
            check("template is complete and valid: " + t["id"], False, e)

    with tempfile.TemporaryDirectory(prefix="v231_screen_ai_") as work:
        conn = sqlite3.connect(os.path.join(work, "screen-ai.db"))
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL, parent_id INTEGER, sort INTEGER NOT NULL DEFAULT 100)")
        conn.executemany("INSERT INTO groups(id,name,sort) VALUES(?,?,?)", [(1, "核心生产", 10), (2, "灾备中心", 20)])
        latest = {
            "web-01": {"id": "web-01", "name": "生产门户", "conn_type": "ssh", "group_id": 1, "sort": 10, "ts": 100, "ok": 1,
                       "alerts": [{"key": "cpu", "lv": "warn", "t": "CPU warning"}],
                       "host": "private-host", "user": "ssh-account", "password": "ssh-password", "token": "server-token-secret"},
            "db-01": {"id": "db-01", "name": "订单数据库", "conn_type": "ssh", "group_id": 1, "sort": 20, "ts": 100, "ok": 0,
                      "alerts": [{"key": "offline", "lv": "crit", "t": "private failure detail"}], "api_key": "sk-private-key"},
            "sw-01": {"id": "sw-01", "name": "灾备交换机", "conn_type": "snmp", "group_id": 2, "sort": 30, "ts": 0, "ok": None,
                      "alerts": [], "community": "snmp-community-secret"},
        }
        site_data = {"sites": [
            {"id": 7, "name": "官网", "url": "https://site-account:site-password@example.com:8443/check?token=url-token-secret#api_key=fragment-secret",
             "enabled": 1, "last": {"ok": 1}, "alerts": [], "password": "site-password"},
            {"id": 8, "name": "离线网站", "url": "http://down.example.com/health", "enabled": 1, "last": {"ok": 0},
             "alerts": [{"key": "down", "lv": "crit", "t": "private website error"}]},
            {"id": 9, "name": "停用网站", "url": "http://disabled.example.com", "enabled": 0, "last": {"ok": 1}, "alerts": []},
        ]}
        try:
            ctx = screens.design_context(conn, latest, site_data)
            prompt = screens.design_prompt(ctx)
            required = ("生产门户", "web-01", "ssh", "核心生产", "订单数据库", "db-01", "灾备交换机", "snmp", "灾备中心",
                        "官网", "https://example.com:8443/check", "离线网站", "对象共 3 个", "在线 1", "离线 1", "待采集 1",
                        "网站共 2 个")
            check("default prompt uses real objects, groups and websites", all(x in prompt for x in required), prompt)
            secrets = ("private-host", "ssh-account", "ssh-password", "server-token-secret", "sk-private-key", "snmp-community-secret",
                       "site-account", "site-password", "url-token-secret", "fragment-secret", "private failure detail", "private website error")
            raw = json.dumps(ctx, ensure_ascii=False) + prompt
            check("context and prompt contain no credentials or secret values", not any(x in raw for x in secrets), raw)
            check("website URL drops userinfo, query and fragment", ctx["sites"][0]["url"] == "https://example.com:8443/check", ctx["sites"][0])
            check("disabled websites are excluded", len(ctx["sites"]) == 2 and all(x["name"] != "停用网站" for x in ctx["sites"]), ctx["sites"])
            empty = screens.design_context(conn, {}, {"sites": []})
            empty_prompt = screens.design_prompt(empty)
            check("empty monitoring inventory is usable", empty["summary"]["objects"] == 0 and empty["summary"]["sites"] == 0
                  and "当前没有监控对象或网站" in empty_prompt and "不要填入演示对象" in empty_prompt, empty_prompt)
        finally:
            conn.close()

    for rel in ("screens.py", "webapp.py", "tests/v231_screen_ai_test.py"):
        path = os.path.join(ROOT, rel)
        try:
            with open(path, encoding="utf-8") as f:
                compile(f.read(), path, "exec")
            check("Python syntax: " + rel, True)
        except SyntaxError as e:
            check("Python syntax: " + rel, False, e)

    with open(os.path.join(ROOT, "static", "bigscreen.js"), encoding="utf-8") as f:
        js = f.read()
    with open(os.path.join(ROOT, "webapp.py"), encoding="utf-8") as f:
        web = f.read()
    check("admin AI-design buttons use the shared dialog", 'id="scAiNew"' in js and 'data-ai="${esc(s.id)}"' in js
          and 'function aiDesign' in js and 'M.dialog' in js and 'href="#/ai?q=' not in js)
    check("dialog loads safe design data and starts an inventory chat", '/api/admin/screens/ai-design' in js
          and '/api/ai/ask' in js and "ctx:'inventory'" in js and "JSON.stringify(style.cfg)" in js and "#/ai?c=" in js)
    check("admin GET route exposes AI design data", 'if path == "/api/admin/screens/ai-design"' in web
          and '"templates": screens.design_templates()' in web and '"prompt": screens.design_prompt(ctx)' in web)
    print("\n%d/%d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
