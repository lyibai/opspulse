"""1.6.3 AI steward: every settings page can be changed by an approved AI proposal (same routes, validation and audit as
the page); secrets only from the approval dialog or [[secret#N]] placeholders; sensitive changes are never "remembered"
and ask for the password / code again. Run: python3 tests/steward_test.py"""
import json
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WORK = tempfile.mkdtemp(prefix="steward_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "stw-" + "s" * 30})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import ai  # noqa: E402
import aigrants  # noqa: E402
import webapp  # noqa: E402

R = []


def check(name, ok, info=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %r" % (info,)))


def apply(tool, args, secrets=None, who="admin"):
    return webapp.apply_config(who, tool, dict(args, reason="test"), secrets or {})


def main():
    now = int(time.time())
    conn = mdb.connect()
    for u, role in (("admin", "admin"), ("boss", "admin"), ("v1", "viewer")):
        conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES(?,?,?,1,1,'',?,1)",
                     (u, mdb.hash_password("Pass-%s-12345" % u), role, now))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) "
                 "VALUES('web1','web1','ssh','10.0.0.1',22,'r','',1,1,'',?,?)", (now, now))
    conn.commit()
    conn.close()

    # ---------------- every page has a tool, the page and the server list the same ones
    names = {t["function"]["name"] for t in ai.CONFIG_TOOLS}
    new = {"get_settings", "configure_notifications", "set_weekly_report", "set_retention", "configure_ticket_integration",
           "manage_group", "manage_user", "manage_oncall", "set_branding", "set_security_policy", "set_terminal"}
    check("steward tools offered to administrators", new <= names and new <= {t["function"]["name"] for t in ai.tools_for({}, "admin")})
    check("not offered to read-only users", not (new & {t["function"]["name"] for t in ai.tools_for({"viewer": True}, "viewer")}))
    js = open(os.path.join(ROOT, "static", "ai.js"), encoding="utf-8").read()
    block = re.search(r"const CONFIG_TOOLS = \{(.*?)\};", js, re.S).group(1)
    page = set(re.findall(r"(\w+):'", block))
    check("page and server list the same platform-change actions", page == set(ai.CONFIG_NAMES), sorted(page ^ set(ai.CONFIG_NAMES)))
    check("every action has a label", all(n in ai.CONFIG_LABEL for n in ai.CONFIG_NAMES), sorted(set(ai.CONFIG_NAMES) - set(ai.CONFIG_LABEL)))
    check("credential-bearing arguments are secrets", all(ai.is_secret_arg(k) for k in ("smtp_password", "webhook_url", "outbound_secret", "user_password"))
          and not ai.is_secret_arg("site_url") and not ai.is_secret_arg("http_url"))
    check("accounts / two-factor never remembered", all(n in aigrants.NEVER for n in ("manage_user", "set_security_policy", "configure_notifications",
                                                                                      "configure_ticket_integration", "set_terminal")))
    check("password / code asked again for account changes", ai.needs_fresh("manage_user", {"action": "delete"}) and
          ai.needs_fresh("manage_user", {"action": "update", "role": "admin"}) and ai.needs_fresh("set_security_policy", {}) and
          not ai.needs_fresh("manage_user", {"action": "update", "note": "x"}) and not ai.needs_fresh("set_retention", {}))
    check("risk shown for deletions and lower security", "不可恢复" in ai.config_risk("manage_user", {"action": "delete", "username": "v1"})
          and ai.config_risk("set_security_policy", {"mfa": "off"}) and ai.config_risk("set_retention", {"snapshot_days": 7}))
    for k in ("smtp_password", "webhook_url", "outbound_secret", "user_password"):
        check("approval dialog accepts %s" % k, k in webapp.AI_SECRET_KEYS)

    # ---------------- notifications (secrets from the dialog, sealed at rest, masked when read back)
    ok, msg = apply("configure_notifications", {"enabled": True, "levels": ["crit"], "repeat_minutes": 30,
                                                "email": {"enabled": True, "host": "smtp.example.com", "port": 465, "security": "ssl",
                                                          "username": "mon@example.com", "sender": "mon@example.com", "to": ["ops@example.com"]},
                                                "webhook": {"enabled": True, "type": "wecom"}},
                    {"smtp_password": "Smtp-Pa55", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcdef0123456789"})
    check("notifications saved", ok, msg)
    conn = mdb.connect()
    raw = conn.execute("SELECT v FROM meta WHERE k='notify_settings'").fetchone()[0]
    conn.close()
    check("notification secrets sealed at rest", raw.startswith("enc1:") and "Smtp-Pa55" not in raw)
    st = webapp.settings_overview("notify")["notify"]
    check("read back without secrets", st["email"]["password_set"] and st["webhook"]["url_set"] and "Smtp-Pa55" not in json.dumps(st)
          and "abcdef0123456789" not in json.dumps(st) and st["levels"] == ["crit"] and st["repeat_minutes"] == 30, st)
    ok, msg = apply("configure_notifications", {"repeat_minutes": 60})
    st = webapp.settings_overview("notify")["notify"]
    check("partial change keeps the rest and the secrets", ok and st["repeat_minutes"] == 60 and st["email"]["password_set"] and st["email"]["host"] == "smtp.example.com", st)
    ok, msg = apply("configure_notifications", {"webhook": {"enabled": True, "type": "bogus"}})
    check("invalid value refused with the page's message", not ok and "Webhook" in msg, msg)
    ok, msg = apply("configure_notifications", {"repeat_minutes": 5}, who="v1")
    check("read-only account cannot apply", not ok)

    # ---------------- weekly report, retention, terminal, security, branding
    ok, msg = apply("set_weekly_report", {"enabled": True, "weekday": 0, "hour": 8})
    check("weekly report", ok and webapp.settings_overview("report")["report"] == {"enabled": True, "weekday": 0, "hour": 8}, msg)
    ok, msg = apply("set_retention", {"snapshot_days": 60, "view_default": "7d"})
    s = webapp.settings_overview("storage")["storage"]
    check("retention: only the given fields change", ok and s["snapshot_days"] == 60 and s["view_default"] == "7d" and s["audit_days"] == 180, s)
    ok, msg = apply("set_retention", {"detail_days": 90})
    check("retention limits enforced", not ok and "取值超出范围" in msg, msg)
    ok, msg = apply("set_terminal", {"enabled": True, "hours": 2, "idle_minutes": 10, "allow_ips": "10.0.0.0/8"})
    t = webapp.settings_overview("terminal")["terminal"]
    check("terminal", ok and t["enabled"] and t["idle_minutes"] == 10 and t["allow_ips"] == "10.0.0.0/8" and t["until"] > now, t)
    ok, msg = apply("set_security_policy", {"new_device_notify": False})
    check("security policy", ok and webapp.settings_overview("security")["security"]["new_device_notify"] is False, msg)
    ok, msg = apply("set_security_policy", {"mfa": "optional"})
    check("two-factor policy lowered", ok and webapp.settings_overview("security")["security"]["mfa"] == "optional", msg)
    ok, msg = apply("set_security_policy", {"mfa": "admins"})
    check("two-factor required for admins refused while the approver has none (same rule as the page)", not ok and "二次验证" in msg, msg)
    ok, msg = apply("set_branding", {"name": "运维中心", "tagline": "IT 监控", "theme_default": "light", "logo": "data:image/png;base64,AAAA"})
    b = webapp.settings_overview("branding")["branding"]
    check("branding (logo is not changed by the AI)", ok and b["name"] == "运维中心" and b["theme_default"] == "light" and not b["logo_set"], b)

    # ---------------- tickets
    ok, msg = apply("configure_ticket_integration", {"sla": {"P1": [10, 120]}, "auto": {"enabled": True, "levels": ["crit", "warn"]},
                                                     "outbound": {"url": "https://itsm.example.com/hook", "events": ["created", "closed"], "enabled": True}},
                    {"outbound_secret": "sign-secret-0123456789"})
    t = webapp.settings_overview("tickets")["tickets"]
    check("ticket SLA, auto tickets and push", ok and t["sla"]["P1"] == [10, 120] and t["auto"]["enabled"] and t["outbound"]["has_secret"]
          and t["outbound"]["events"] == ["created", "closed"] and "sign-secret" not in json.dumps(t), [msg, t])
    ok, msg = apply("configure_ticket_integration", {"inbound": {"enabled": True}})
    check("inbound needs a token made on the page", not ok and "令牌" in msg, msg)

    # ---------------- groups, accounts, on-call
    ok, msg = apply("manage_group", {"action": "create", "name": "生产", "note": "产线"})
    gid = int(re.search(r"#(\d+)", msg).group(1)) if ok else 0
    check("group created", ok and gid, msg)
    ok, msg = apply("manage_group", {"action": "add_objects", "group_id": gid, "servers": ["web1"]})
    g = [x for x in webapp.settings_overview("groups")["groups"] if x["id"] == gid][0]
    check("objects moved into the group", ok and g["servers"] == ["web1"], [msg, g])
    ok, msg = apply("manage_group", {"action": "member", "group_id": gid, "username": "v1", "level": "view"})
    g = [x for x in webapp.settings_overview("groups")["groups"] if x["id"] == gid][0]
    check("member set", ok and g["members"] == [{"username": "v1", "level": "view"}], [msg, g])
    ok, msg = apply("manage_group", {"action": "delete", "group_id": gid})
    check("non-empty group not deleted (page rule)", not ok and "请先移走" in msg, msg)
    ok, msg = apply("manage_user", {"action": "create", "username": "zhang", "role": "viewer", "email": "zhang@example.com"})
    check("local account without a password from the dialog refused", not ok and "初始密码" in msg, msg)
    ok, msg = apply("manage_user", {"action": "create", "username": "zhang", "role": "viewer"}, {"user_password": "Zhang-Pass-2026!"})
    conn = mdb.connect()
    row = conn.execute("SELECT * FROM users WHERE username='zhang'").fetchone()
    conn.close()
    check("account created with the dialog password", ok and row and mdb.check_password("Zhang-Pass-2026!", row["pw_hash"]), msg)
    us = webapp.settings_overview("users")["users"]
    check("account list carries no password hashes", "pw_hash" not in json.dumps(us) and "pbkdf2" not in json.dumps(us))
    ok, msg = apply("manage_user", {"action": "update", "username": "admin", "role": "viewer"})
    check("approver cannot downgrade themself (page rule)", not ok and "自己" in msg, msg)
    ok, msg = apply("manage_user", {"action": "update", "username": "zhang", "enabled": False, "note": "离职"})
    conn = mdb.connect()
    row = conn.execute("SELECT enabled, note FROM users WHERE username='zhang'").fetchone()
    conn.close()
    check("account disabled", ok and row[0] == 0 and row[1] == "离职", msg)
    ok, msg = apply("manage_user", {"action": "reset_password", "username": "zhang"})
    check("password reset needs the dialog", not ok and "新密码" in msg, msg)
    ok, msg = apply("manage_user", {"action": "delete", "username": "zhang"})
    check("account deleted", ok, msg)
    day = time.strftime("%Y-%m-%d", time.localtime(time.time() + 86400))       # tomorrow: the overview lists upcoming shifts
    ok, msg = apply("manage_oncall", {"action": "add", "name": "王工", "role": "网络", "contact": "分机 8001",
                                      "start": day + " 08:00", "end": day + " 20:00"})
    oc = webapp.settings_overview("oncall")["oncall"]
    check("on-call added from readable times", ok and oc and oc[0]["name"] == "王工" and oc[0]["start"] == day + " 08:00", [msg, oc])
    ok, msg = apply("manage_oncall", {"action": "add", "name": "x", "start": "14/12/2026"})
    check("bad time format explained", not ok and "YYYY-MM-DD" in msg, msg)
    ok, msg = apply("manage_oncall", {"action": "delete", "shift_id": oc[0]["id"]})
    check("on-call deleted", ok and not webapp.settings_overview("oncall")["oncall"], msg)

    # ---------------- redaction hardening (chat)
    leaks = {"百度云 AK 3f8a9c0d1e2b4a5f6c7d8e9f0a1b2c3d SK 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d": ["3f8a9c0d", "9a8b7c6d"],
             "the password is Hunter2x!": ["Hunter2x"], "root 密码 Abc@1234": ["Abc@1234"], "登录 admin/P@ssw0rd99 试试": ["P@ssw0rd99"],
             "jdbc mysql://app:S3cretPw@10.0.0.5:3306/db": ["S3cretPw"], "snmp community s3cretComm": ["s3cretComm"],
             "Azure client secret: abc8Q~xYz12345678901234567890abcdEFGH": ["xYz1234567"],
             "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": ["eyJzdWIi"],
             "华为云 AK ABCDEFGHIJ1234567890 SK abcdefghijABCDEFGHIJ1234567890abcdefghij": ["ABCDEFGHIJ1234567890", "abcdefghijABCD"]}
    for text, bad in leaks.items():
        out = ai.redact_secrets(text, [])
        check("redacted: " + text[:28], not any(b in out for b in bad) and "[[secret#" in out, out)
    keep = ["commit 029e5ea1b2c3d4e5f60718293a4b5c6d7e8f9012 is fine", "请帮我看看 password policy 设置和 /etc/monitor/cloud 目录",
            "用户 ops 登录 https://mon.example.com/api/v2/servers 失败，磁盘 /dev/sda1 满了，CPU 95%",
            "容器 ID 3f8a9c0d1e2b4a5f6c7d8e9f0a1b2c3d 重启了", "接口 key 设置在 /opt/app/config.yaml 里，版本 v2.22.0"]
    for text in keep:
        check("left alone: " + text[:28], ai.redact_secrets(text, []) == text, ai.redact_secrets(text, []))

    # ---------------- get_settings through the tool layer, and the audit trail
    out = ai.tool_data("get_settings", {})
    check("get_settings returns every section", set(out) == {"notify", "report", "storage", "tickets", "oncall", "groups", "users", "branding",
                                                            "security", "terminal"}, sorted(out))
    dump = json.dumps(out, ensure_ascii=False)
    check("get_settings carries no secrets", not any(x in dump for x in ("Smtp-Pa55", "abcdef0123456789", "sign-secret", "pbkdf2")))
    conn = mdb.connect()
    acts = [r[0] for r in conn.execute("SELECT detail FROM audit_log WHERE action IN ('settings_update','user_create','group_create','oncall_add')")]
    conn.close()
    check("changes audited as AI-proposed", acts and all("AI 提议" in a for a in acts), acts[:3])
    print("\n%d / %d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
