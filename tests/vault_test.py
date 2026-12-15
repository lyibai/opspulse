#!/usr/bin/env python3
"""1.6.3 encryption at rest: vault round trip / tamper / wrong key, transparent meta sealing, migration of old plain
settings and SNMP / device secrets, readers keep working.   python3 tests/vault_test.py"""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
W = tempfile.mkdtemp(prefix="vault_")
os.environ.update({"MONITOR_DB": os.path.join(W, "monitor.db"), "MONITOR_TMP": W})
os.environ.pop("MONITOR_VAULT_KEY", None)
from v218_test import check, R  # noqa: E402
import vault  # noqa: E402
import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]


def main():
    s = vault.seal("pa55-word-秘密")
    check("sealed form", s.startswith("enc1:") and "pa55" not in s)
    check("round trip (unicode)", vault.unseal(s) == "pa55-word-秘密")
    check("fresh nonce each time", vault.seal("x") != vault.seal("x"))
    check("key file created mode 600", oct(os.stat(vault.key_path()).st_mode & 0o777) == "0o600")
    check("plain value passes through", vault.unseal("plain") == "plain" and vault.seal("") == "")
    bad = s[:-3] + ("A" if s[-3] != "A" else "B") + s[-2:]
    try:
        vault.unseal(bad)
        check("tampering detected", False)
    except vault.VaultError:
        check("tampering detected", True)
    os.environ["MONITOR_VAULT_KEY"] = "11" * 32
    vault._keys.clear()
    try:
        vault.unseal(s)
        check("wrong key detected", False)
    except vault.VaultError:
        check("wrong key detected", True)
    check("safe_unseal falls back", vault.safe_unseal(s, "?") == "?")
    os.environ.pop("MONITOR_VAULT_KEY")
    vault._keys.clear()

    # old plain data, then start-up migration
    mdb.init_db()
    conn = mdb.connect()
    conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ai', ?)", (json.dumps({"profiles": [{"api_key": "sk-plain-123456"}]}),))
    conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('alert_settings', ?)", ('{"cpu": 90}',))
    conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,snmp) "
                 "VALUES('sw1','sw1','snmp','10.0.0.1',161,'','',1,1,'',0,0,?)", (json.dumps({"community": "c0mmun1ty", "probe": "", "vendor": "h3c"}),))
    conn.commit()
    conn.close()
    mdb.init_db()
    conn = mdb.connect()
    raw = dict(conn.execute("SELECT k, v FROM meta").fetchall())
    check("settings with secrets sealed by migration", raw["ai"].startswith("enc1:") and "sk-plain" not in raw["ai"])
    check("other settings untouched", raw["alert_settings"] == '{"cpu": 90}')
    check("get_meta transparent", json.loads(mdb.get_meta(conn, "ai"))["profiles"][0]["api_key"] == "sk-plain-123456")
    row = conn.execute("SELECT * FROM servers WHERE id='sw1'").fetchone()
    check("SNMP community sealed", "c0mmun1ty" not in row["snmp"] and json.loads(row["snmp"])["community"].startswith("enc1:"))
    check("snmp_of returns the plain community", mdb.snmp_of(dict(row))["community"] == "c0mmun1ty")
    mdb.set_meta(conn, "notify_settings", json.dumps({"smtp_password": "Sm7p"}))
    conn.commit()
    v = conn.execute("SELECT v FROM meta WHERE k='notify_settings'").fetchone()[0]
    check("set_meta seals", v.startswith("enc1:") and json.loads(mdb.get_meta(conn, "notify_settings"))["smtp_password"] == "Sm7p")
    j = mdb.clean_snmp({"community": "", "probe": "", "vendor": "h3c"}, row["snmp"])
    check("editing without retyping keeps the sealed community", mdb.snmp_of({"snmp": j})["community"] == "c0mmun1ty")
    check("migration idempotent", mdb.migrate_secrets(conn) == 0)
    conn.close()
    # two-factor seeds sealed (enrolment, sign-in check, migration of plain seeds)
    import mfa
    conn = mdb.connect()
    now = int(__import__("time").time())
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at,all_groups) VALUES('t1','x','viewer',1,1,'',?,1)", (now,))
    info = mfa.start_enrolment(conn, "t1")
    raw = conn.execute("SELECT totp_pending FROM users WHERE username='t1'").fetchone()[0]
    sec = info["secret"].replace(" ", "")
    check("pending two-factor seed sealed", raw.startswith("enc1:") and sec not in raw)
    row = conn.execute("SELECT * FROM users WHERE username='t1'").fetchone()
    codes = mfa.finish_enrolment(conn, row, mfa.code_at(sec, now // mfa.PERIOD))
    row = conn.execute("SELECT * FROM users WHERE username='t1'").fetchone()
    check("enrolled seed sealed", codes and row["totp_secret"].startswith("enc1:") and sec not in row["totp_secret"])
    conn.execute("UPDATE users SET totp_last=0 WHERE username='t1'")
    row = conn.execute("SELECT * FROM users WHERE username='t1'").fetchone()
    check("sign-in code checked against the sealed seed", mfa.verify_user(conn, row, mfa.code_at(sec, now // mfa.PERIOD)) == "totp")
    conn.execute("UPDATE users SET totp_secret=? WHERE username='t1'", (sec,))
    check("plain seeds from older versions sealed by migration", mdb.migrate_secrets(conn) >= 1 and
          conn.execute("SELECT totp_secret FROM users WHERE username='t1'").fetchone()[0].startswith("enc1:"))
    conn.commit()
    conn.close()
    # 1.6.3 review: a lost vault.key must not be silently replaced while sealed data exists
    kp = vault.key_path()
    if not os.environ.get("MONITOR_VAULT_KEY") and os.path.isfile(kp):
        os.rename(kp, kp + ".bak")
        vault._keys.clear()
        mdb.init_db()
        check("missing vault.key with sealed data: no new key created", not os.path.isfile(kp))
        try:
            vault.seal("x")
            check("sealing refused with a recovery hint", False)
        except vault.VaultError as e:
            check("sealing refused with a recovery hint", "备份恢复 vault.key" in str(e))
        os.rename(kp + ".bak", kp)
        vault._keys.clear()
        conn = mdb.connect()
        check("restored key reads the secrets again", json.loads(mdb.get_meta(conn, "ai"))["profiles"][0]["api_key"] == "sk-plain-123456")
        conn.close()
    print("\n%d / %d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
