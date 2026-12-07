"""OpsPulse licensing.

A licence is a small signed text block issued by the vendor (tools/license_tool.py issue ...):

    -----BEGIN OPSPULSE LICENSE-----
    <base64url(JSON payload)>.<base64url(RSA-SHA256 signature)>
    -----END OPSPULSE LICENSE-----

payload: {"id", "licensee", "email", "edition", "max_nodes" (0 = unlimited), "issued", "expires" ("" = perpetual),
          "support_until"}

It is verified offline against the vendor public key below (RSA PKCS#1 v1.5 + SHA-256, standard library only) and
stored in the database (meta "license"). Without a valid licence — or after it expires — the platform runs as the
Free edition: everything works, but at most FREE_NODES servers / devices are monitored.
"""
import base64
import datetime
import hashlib
import json
import re

import monitor_db as mdb

FREE_NODES = 5
EDITIONS = {"free": "免费版", "pro": "专业版", "enterprise": "企业版"}
DEVELOPER = "Lyibai.com"                      # shown on the licence page and in the documents

# Vendor public key (RSA-2048). The matching private key is kept by the vendor only and is never part of the source.
PUBLIC_N = int(
    "2170128346539835461786515975718388071140286247208557689892576885025155036597292995496316908013030437"
    "0933232747525598115700726274026381898671066237155642823518980391174184680420409446513006880357720890"
    "6561931078516660864910507084407861207730331171954749826164408210624417738439426770939080330824174212"
    "5280467010500954307444906414260201640478570055021639450482803417342563567549391692261156891375455673"
    "0022765327878421301553553181256786261866075183831373414305889956371604796574503370123041526315435612"
    "0669961013660166821347661730653853496731035609397098522505328227497291558609134876165172070383986766"
    "87493380320214767")
PUBLIC_E = 65537

_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_BLOCK = re.compile(r"-----BEGIN OPSPULSE LICENSE-----\s*([A-Za-z0-9_\-=.\s]+?)\s*-----END OPSPULSE LICENSE-----")


def _b64d(s):
    s = re.sub(r"\s+", "", s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _emsa(message, k):
    h = _DIGESTINFO_SHA256 + hashlib.sha256(message).digest()
    return b"\x00\x01" + b"\xff" * (k - len(h) - 3) + b"\x00" + h


def verify_signature(message, signature, n=None, e=None):
    n, e = n or PUBLIC_N, e or PUBLIC_E
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    m = pow(int.from_bytes(signature, "big"), e, n)
    try:
        em = m.to_bytes(k, "big")
    except OverflowError:
        return False
    import hmac
    return hmac.compare_digest(em, _emsa(message, k))


def sign(message, n, d):
    """Vendor side (tools/license_tool.py)."""
    k = (n.bit_length() + 7) // 8
    return pow(int.from_bytes(_emsa(message, k), "big"), d, n).to_bytes(k, "big")


def encode(payload, n, d):
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = sign(body, n, d)
    text = _b64e(body) + "." + _b64e(sig)
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "-----BEGIN OPSPULSE LICENSE-----\n" + "\n".join(lines) + "\n-----END OPSPULSE LICENSE-----\n"


def parse(text, n=None, e=None):
    """Licence text -> payload dict. Raises mdb.ValidationError."""
    m = _BLOCK.search(str(text or ""))
    if not m:
        raise mdb.ValidationError("不是有效的 OpsPulse 许可证（缺少 BEGIN / END 行）")
    raw = re.sub(r"\s+", "", m.group(1))
    if raw.count(".") != 1:
        raise mdb.ValidationError("许可证内容不完整")
    b, s = raw.split(".")
    try:
        body, sig = _b64d(b), _b64d(s)
    except (ValueError, TypeError):
        raise mdb.ValidationError("许可证内容已损坏")
    if not verify_signature(body, sig, n, e):
        raise mdb.ValidationError("许可证签名无效（内容被修改，或不是本产品的许可证）")
    try:
        p = json.loads(body.decode("utf-8"))
    except ValueError:
        raise mdb.ValidationError("许可证内容已损坏")
    if p.get("edition") not in EDITIONS or p.get("edition") == "free":
        raise mdb.ValidationError("许可证版本无效")
    return p


def _date(s):
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%d").date() if s else None
    except (TypeError, ValueError):
        return None


def node_count(conn):
    return conn.execute("SELECT COUNT(*) FROM servers WHERE enabled=1").fetchone()[0]


def status(conn, today=None):
    """Effective licence: {"edition", "edition_label", "max_nodes" (0 = unlimited), "used", "licensee", ...}."""
    today = today or datetime.date.today()
    out = {"edition": "free", "edition_label": EDITIONS["free"], "max_nodes": FREE_NODES, "licensee": "", "expires": "",
           "support_until": "", "id": "", "installed": False, "expired": False, "error": "", "used": node_count(conn)}
    text = mdb.get_meta(conn, "license")
    if text:
        out["installed"] = True
        try:
            p = parse(text)
        except mdb.ValidationError as e:
            out["error"] = str(e)
            p = None
        if p:
            exp = _date(p.get("expires"))
            out.update(licensee=p.get("licensee", ""), email=p.get("email", ""), id=p.get("id", ""),
                       expires=p.get("expires", ""), support_until=p.get("support_until", ""), issued=p.get("issued", ""))
            if exp and exp < today:
                out["expired"] = True
                out["error"] = "许可证已于 %s 到期，已按免费版运行（最多 %d 台）" % (exp.strftime("%d/%m/%Y"), FREE_NODES)
            else:
                out.update(edition=p["edition"], edition_label=EDITIONS[p["edition"]],
                           max_nodes=int(p.get("max_nodes") or 0))
                if exp:
                    out["days_left"] = (exp - today).days
    out["over"] = bool(out["max_nodes"]) and out["used"] > out["max_nodes"]
    return out


def can_add(conn, n=1):
    st = status(conn)
    if st["max_nodes"] and st["used"] + n > st["max_nodes"]:
        return False, ("已达到%s允许的监控数量（%d 台，当前已启用 %d 台）。请在“告警与通知 → 许可证”中导入许可证，"
                       "或停用不再需要的对象" % (st["edition_label"], st["max_nodes"], st["used"]))
    return True, ""


def allowed(servers, conn):
    """Collector: the first max_nodes enabled servers (by display order) are monitored."""
    st = status(conn)
    return servers if not st["max_nodes"] else servers[:st["max_nodes"]]


def install(conn, text):
    p = parse(text)
    mdb.set_meta(conn, "license", str(text).strip() + "\n")
    conn.commit()
    return p


def remove(conn):
    conn.execute("DELETE FROM meta WHERE k='license'")
    conn.commit()
