#!/usr/bin/env python3
"""1.6.3 AI steward: secret redaction, fill_form, placeholder resolution, cloud key fields (sandbox only).

  * secrets pasted into a chat (AccessKey / SecretKey / JSON / key=value / PEM / bearer tokens) never reach the model:
    the model sees [[secret#N]], the stored message is redacted, the values are sealed in ai_chats.secrets
  * the same value gets the same placeholder; ordinary words / ids / hostnames are left alone
  * fill_form is answered in the browser: the tool item carries the values, nothing is written server-side
  * resolve_placeholders: unknown number / older than 24 h -> clear error; /resolve only for the chat owner
  * configure_cloud_account with secret {"access_key_secret": "[[secret#2]]"} stores the real value sealed (vault:)
  * console form description: secret fields only report "set", other values are redacted too
  * front end: aiassist.js wired into index.html and M.dialog, cloud account dialog uses the provider key spec

  python3 tests/v163_test.py
"""
import json
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v218_test import check, R  # noqa: E402

WORK = tempfile.mkdtemp(prefix="v163_")
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_TMP": WORK, "MONITOR_SECRET": "v163-" + "s" * 30})
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import ai  # noqa: E402
import vault  # noqa: E402
import cloudmon  # noqa: E402
import webapp  # noqa: E402,F401

AK = "LTAI5tQ8vKpZ3mW9xYbN2cRd"
SK = "Zx9Kq2Lm7Pw4Rt8Vb3Nc6Hj1Df5Gs0Ae"
TOKEN = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


class FakeModel(object):
    def __init__(self):
        self.queue, self.seen = [], []

    def __call__(self, profile, msgs, tools, on_delta=None):
        self.seen.append(json.dumps(msgs, ensure_ascii=False))
        step = self.queue.pop(0) if self.queue else {"content": "好的。"}
        if "tool" in step:
            return {"content": "", "tool_calls": [{"id": "c%d" % len(self.seen), "type": "function",
                                                   "function": {"name": step["tool"], "arguments": json.dumps(step["args"])}}]}, {}
        return {"content": step["content"]}, {}


def wait(cid, want=("idle", "waiting", "error"), secs=20):
    for _ in range(int(secs * 20)):
        conn = mdb.connect()
        try:
            c = ai.get_chat(conn, cid, "admin")
        finally:
            conn.close()
        if c and c["status"] in want and cid not in ai._running:
            return c
        time.sleep(0.05)
    return None


def main():
    # ---------------- redaction unit
    st = []
    t = ai.redact_secrets('阿里云 AccessKey ID: %s AccessKey Secret: %s 主机 web-01.example.com 实例 i-bp1abc' % (AK, SK), st)
    check("AK and SK replaced by placeholders", AK not in t and SK not in t and "[[secret#1]]" in t and "[[secret#2]]" in t, t)
    check("hostnames and instance ids left alone", "web-01.example.com" in t and "i-bp1abc" in t, t)
    t2 = ai.redact_secrets("再说一次 %s" % SK, st)
    check("same value -> same placeholder", "[[secret#2]]" in t2 and len(st) == 2, t2)
    j = ai.redact_secrets('{"secret_id":"TestOnlyFakeSecretId00000000000000","secret_key":"%s"}' % SK, st)
    check("JSON key material redacted", "TestOnlyFakeSecretId" not in j and SK not in j, j)
    kv = ai.redact_secrets("password=Hunter2-Xy9 token: %s" % TOKEN, [])
    check("key=value and bearer tokens redacted", "Hunter2-Xy9" not in kv and TOKEN not in kv, kv)
    pem = ai.redact_secrets("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----", [])
    check("PEM private key redacted", "MIIEvQ" not in pem, pem)
    plain = "请帮我把 CPU 阈值改成 85%，检查 nginx 和 mysql-prod-01 的状态"
    check("ordinary sentence untouched", ai.redact_secrets(plain, []) == plain)

    # ---------------- end to end
    conn = mdb.connect()
    now = int(time.time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('admin',?,'admin',1,1,'',?,1)",
                 (mdb.hash_password("Pass-admin-12345"), now))
    conn.execute("INSERT INTO sessions(id, username, created_at, last_seen, expires, ver) VALUES('sessA','admin',?,?,?,1)", (now, now, now + 3600))
    conn.commit()
    conn.close()
    model = FakeModel()
    ai.chat_completion = model
    ai.available_for = lambda cfg, role: True
    ai.active_profile = lambda cfg: {"id": "p", "name": "fake", "model": "fake", "vision": False}
    audit = lambda *a, **k: None  # noqa: E731

    form = {"page": "云资源", "title": "添加云账号", "help": "选择云厂商并填写密钥",
            "fields": [{"id": "ca_name", "label": "名称", "type": "text", "value": ""},
                       {"id": "ca_prov", "label": "云厂商", "type": "select", "value": "aliyun",
                        "options": [{"value": "aliyun", "label": "阿里云"}, {"value": "tencent", "label": "腾讯云"}]},
                       {"id": "cak_access_key_id", "label": "AccessKey ID", "type": "text", "value": ""},
                       {"id": "cak_access_key_secret", "label": "AccessKey Secret", "type": "password", "secret": True, "set": False},
                       {"id": "ca_note", "label": "备注", "type": "text", "value": "token=" + TOKEN}]}
    model.queue = [{"tool": "fill_form", "args": {"values": {"ca_name": "阿里云-生产", "cak_access_key_id": "[[secret#1]]",
                                                             "cak_access_key_secret": "[[secret#2]]"}, "note": "已填写"}},
                   {"content": "已经帮你填好了，请检查后保存。建议配置完成后删除这条对话。"}]
    msg = "帮我填一下，AccessKey ID: %s AccessKey Secret: %s" % (AK, SK)
    cid = ai.start("admin", "admin", "sessA", "zh", "", msg, None, audit, form=form)
    c = wait(cid)
    check("chat finished", c is not None and c["status"] == "idle", c and c["status"])
    sent = "\n".join(model.seen)
    check("model never saw the keys (message, form or note)", AK not in sent and SK not in sent and TOKEN not in sent)
    check("model saw the placeholders and the form", "[[secret#1]]" in sent and "cak_access_key_secret" in sent, sent[-1500:])
    conn = mdb.connect()
    try:
        raw = conn.execute("SELECT items, secrets FROM ai_chats WHERE id=?", (cid,)).fetchone() if "items" in [r[1] for r in conn.execute("PRAGMA table_info(ai_chats)")] else None
        dump = "\n".join(str(x) for r in conn.execute("SELECT * FROM ai_chats WHERE id=?", (cid,)) for x in r)
        dump += "\n".join(str(x) for r in conn.execute("SELECT * FROM ai_messages WHERE chat_id=?", (cid,)) for x in r) if conn.execute(
            "SELECT name FROM sqlite_master WHERE name='ai_messages'").fetchone() else ""
        sec = conn.execute("SELECT secrets FROM ai_chats WHERE id=?", (cid,)).fetchone()[0]
        check("stored chat has no plain key", AK not in dump and SK not in dump)
        check("secrets column sealed", vault.is_sealed(sec))
        check("stash holds both values", sorted(x["v"] for x in ai.chat_stash(conn, cid)) == sorted([AK, SK]))
        v = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    finally:
        conn.close()
    items = v["items"]
    ff = [it for it in items if it.get("t") == "tool" and it.get("name") == "fill_form"]
    check("fill_form item done with the values", ff and ff[0].get("state") == "done" and (ff[0].get("fill") or {}).get("ca_name") == "阿里云-生产", ff)
    um = [it for it in items if it.get("t") == "user"]
    check("user item marked redacted (2)", um and um[0].get("redacted") == 2, um and um[0].get("redacted"))
    check("view reports secrets count", v.get("secrets") == 2, v.get("secrets"))

    conn = mdb.connect()
    try:
        r = ai.resolve_placeholders(conn, cid, {"a": "[[secret#1]]", "b": ["x[[secret#2]]"]})
        check("resolve_placeholders str / list", r == {"a": AK, "b": ["x" + SK]}, r)
        try:
            ai.resolve_placeholders(conn, cid, "[[secret#9]]")
            check("unknown placeholder refused", False)
        except mdb.ValidationError as e:
            check("unknown placeholder refused", "#9" in str(e))
        st = ai.chat_stash(conn, cid)
        st[0]["ts"] -= 90000
        ai.save_stash(conn, cid, st)
        conn.commit()
        try:
            ai.resolve_placeholders(conn, cid, "[[secret#%d]]" % st[0]["n"])
            check("expired placeholder refused", False)
        except mdb.ValidationError as e:
            check("expired placeholder refused", "24" in str(e))
        st[0]["ts"] += 90000
        ai.save_stash(conn, cid, st)
        conn.commit()
    finally:
        conn.close()

    # ---------------- configure_cloud_account with placeholders
    model.queue = [{"tool": "configure_cloud_account", "args": {"name": "阿里云-AI", "provider": "aliyun",
                    "secret": {"access_key_id": "[[secret#1]]", "access_key_secret": "[[secret#2]]"}, "reason": "按用户提供的密钥"}},
                   {"content": "已提交，等待你确认。"}]
    ai.start("admin", "admin", "sessA", "zh", cid, "用这对密钥添加阿里云账号", None, audit)
    c = wait(cid, ("waiting", "idle", "error"))
    conn = mdb.connect()
    try:
        vv = ai.view(conn, ai.get_chat(conn, cid, "admin"))
    finally:
        conn.close()
    pend = [it for it in vv["items"] if it.get("t") == "tool" and it.get("name") == "configure_cloud_account"]
    check("configure_cloud_account waits for confirmation", pend and pend[-1].get("state") == "pending", pend and pend[-1].get("state"))
    shown = json.dumps(pend[-1], ensure_ascii=False) if pend else ""
    check("pending card shows placeholders, not keys; nothing dropped; no remember",
          AK not in shown and SK not in shown and "[[secret#2]]" in shown and not pend[-1].get("dropped") and not pend[-1].get("can_remember"), shown)
    aid = pend[-1].get("action") or pend[-1].get("action_id") or pend[-1].get("id")
    try:
        ai.decide(aid, "admin", "sessA", "zh", True, audit)
    except Exception as e:  # noqa: BLE001
        check("decide ran", False, repr(e))
    wait(cid)
    conn = mdb.connect()
    try:
        cloudmon.ensure_schema(conn)
        row = conn.execute("SELECT cred_ref, secret_enc FROM cloud_accounts WHERE name='阿里云-AI'").fetchone()
        check("cloud account saved as vault:", row is not None and row[0] == "vault:", row and row[0])
        if row:
            sec = vault.unseal_json(row[1], {})
            check("real keys sealed in secret_enc", sec.get("access_key_id") == AK and sec.get("access_key_secret") == SK and AK not in row[1])
        acc = [a for a in cloudmon.list_accounts(conn) if a["name"] == "阿里云-AI"]
        check("account list exposes field names only", acc and sorted(acc[0].get("secret_fields") or []) == ["access_key_id", "access_key_secret"]
              and AK not in json.dumps(acc, ensure_ascii=False))
    finally:
        conn.close()

    # ---------------- which resources to monitor, overlap with manual objects
    conn = mdb.connect()
    try:
        cloudmon.ensure_schema(conn)
        conn.execute("INSERT INTO cloud_accounts(name,provider,cred_ref,created_at,auto_monitor,cpu_warn,last_ok) VALUES('acc-m','aliyun','env:X',?,0,80,?)", (now, now))
        am = conn.execute("SELECT id FROM cloud_accounts WHERE name='acc-m'").fetchone()[0]
        for rid, name, ip, cpu in (("i-1", "web-01", "47.0.0.1", 99.0), ("i-2", "db-01", "10.0.0.2", 99.0), ("i-3", "app-03", "8.8.8.3", 99.0)):
            conn.execute("INSERT INTO cloud_resources(account_id,res_id,type,name,status,ip_public,cpu,updated_at,first_seen) VALUES(?,?,'ecs',?,'running',?,?,?,?)",
                         (am, rid, name, ip, cpu, now, now))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('m1','Web 主机','ssh','47.0.0.1',22,'r','',1,1,'',?,?)", (now, now))
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('m2','db-01','ssh','192.168.9.9',22,'r','',1,1,'',?,?)", (now, now))
        conn.execute("INSERT INTO sites(name,url,created_at,updated_at) VALUES('App','https://8.8.8.3/health',?,?)", (now, now))
        conn.commit()
        res = {r["res_id"]: r for r in cloudmon.resources(conn, am)}
        check("auto_monitor=0: nothing monitored until chosen", not any(r["mon"] for r in res.values()))
        check("overlap by IP (server), by name (server), by URL host (site)",
              res["i-1"]["dup"]["key"] == "server:m1" and res["i-2"]["dup"]["by"] == "name" and res["i-3"]["dup"]["kind"] == "site", {k: v["dup"] for k, v in res.items()})
        check("undecided overlaps are flagged", all(r["dup_open"] for r in res.values()))
        tg = [t for t in cloudmon.alert_targets(conn, now) if t[0] == "cloud:%d" % am][0]
        check("unmonitored resources raise no alerts", not [x for x in tg[3] if x["key"].startswith("res:")], tg[3])
        r = cloudmon.set_monitor(conn, [{"account_id": am, "res_id": "i-1", "monitored": True, "dup": "replace"},
                                        {"account_id": am, "res_id": "i-2", "monitored": True, "dup": "both"},
                                        {"account_id": am, "res_id": "i-3", "monitored": False}])
        check("set_monitor summary", r["on"] == 2 and r["off"] == 1 and r["replaced"] == 1 and r["both"] == 1, r)
        check("replace disables (not deletes) the manual server", conn.execute("SELECT enabled FROM servers WHERE id='m1'").fetchone()[0] == 0)
        check("keep both leaves the manual server alone", conn.execute("SELECT enabled FROM servers WHERE id='m2'").fetchone()[0] == 1)
        res = {r["res_id"]: r for r in cloudmon.resources(conn, am)}
        check("decided overlaps no longer flagged; undecided still flagged", not res["i-1"]["dup_open"] and not res["i-2"]["dup_open"] and res["i-3"]["dup_open"])
        tg = [t for t in cloudmon.alert_targets(conn, now) if t[0] == "cloud:%d" % am][0]
        keys = sorted(x["key"] for x in tg[3] if x["key"].startswith("res:"))
        check("alerts only for monitored resources", keys == ["res:i-1:cpu", "res:i-2:cpu"], keys)
        conn.execute("UPDATE servers SET name='db-01 新' WHERE id='m2'")
        conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at) VALUES('m3','x','ssh','8.8.8.3',22,'r','',1,1,'',?,?)", (now, now))
        conn.commit()
        res = {r["res_id"]: r for r in cloudmon.resources(conn, am)}
        check("a manual object added later is asked about again", res["i-3"]["dup"]["key"] in ("server:m3", "site:1") and res["i-3"]["dup_open"])
        feed = json.dumps(cloudmon.twin_feed(conn), ensure_ascii=False)
        check("twin feed shows only monitored resources", "web-01" in feed and "app-03" not in feed)
        ov = cloudmon.overlap_for(conn, host="47.0.0.1")
        check("overlap_for: new server by IP finds the cloud instance", [o["res_id"] for o in ov] == ["i-1"] and ov[0]["mon"] and ov[0]["account"] == "acc-m", ov)
        ov = cloudmon.overlap_for(conn, url="https://8.8.8.3:8443/x")
        check("overlap_for: website by URL host", [o["res_id"] for o in ov] == ["i-3"], ov)
        check("overlap_for: by instance name; nothing for unrelated", [o["res_id"] for o in cloudmon.overlap_for(conn, name="DB-01")] == ["i-2"]
              and cloudmon.overlap_for(conn, host="10.9.9.9", name="nope") == [] and cloudmon.overlap_for(conn) == [])
        try:
            cloudmon.clean_secret("aliyun", {"access_key_id": "LTAIxx", "access_key_secret": "[[secret#3]]"}, {})
            check("chat placeholder never saved as a key", False)
        except cloudmon.ValidationError:
            check("chat placeholder never saved as a key", True)
        conn.execute("UPDATE cloud_accounts SET cred_ref='vault:', secret_enc=? WHERE id=?", (vault.seal_json({"access_key_id": "a", "access_key_secret": "b"}), am))
        cur = dict(conn.execute("SELECT * FROM cloud_accounts WHERE id=?", (am,)).fetchone())
        out = cloudmon.clean_account({"cred_ref": "env:ALI_KEYS"}, cur)
        check("switching vault: -> env: drops the stored key", out.get("secret_enc") == "" and out["cred_ref"] == "env:ALI_KEYS", sorted(out))
    finally:
        conn.close()

    # ---------------- clean_form
    f = ai.clean_form(form)
    check("clean_form: secret field reports set only", [x for x in f["fields"] if x["id"] == "cak_access_key_secret"][0] == {
        "id": "cak_access_key_secret", "label": "AccessKey Secret", "type": "password", "secret": True, "set": False})
    check("clean_form: secrets in ordinary values redacted", TOKEN not in json.dumps(f, ensure_ascii=False))

    # ---------------- front end wiring
    idx = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
    app = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
    aj = open(os.path.join(ROOT, "static", "aiassist.js"), encoding="utf-8").read()
    cj = open(os.path.join(ROOT, "static", "cloud.js"), encoding="utf-8").read()
    check("index.html loads aiassist.js and has the dialog AI button", "/static/aiassist.js" in idx and 'id="dlgAi"' in idx)
    check("M.dialog hooks the assistant", "aiAssist.onDialog(d, opt)" in app)
    check("assistant: password fields send only set, uses resolve endpoint, offers delete",
          "f.set = " in aj and "/resolve'" in aj and "/delete'" in aj and "fill_form" in aj)
    check("cloud dialog: per-provider key inputs, saved indicator, JSON paste, reference mode",
          "pickDialog" in cj and "/api/cloud/monitor" in cj and "cardLabels" in cj and ".spec)" in cj and "已保存，留空不修改" in cj and "ca_json" in cj and "name=\"ca_mode\"" in cj and "cred_ref = 'vault:'" in cj)
    check("no inline handlers / eval in new script", not re.search(r"\bon[a-z]+=\"|eval\(|new Function", aj))
    print("\n%d/%d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
