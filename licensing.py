"""OpsPulse licensing.

Licence v1 (1.0 – 1.6.1) — a signed text block, not tied to a machine:

    -----BEGIN OPSPULSE LICENSE-----
    <base64url(JSON payload)>.<base64url(RSA-SHA256 signature)>
    -----END OPSPULSE LICENSE-----

Licence v2 (1.6.2+) — bound offline to one installation (no activation server, nothing is sent anywhere):

  1. The licence page shows an activation request code ("OPREQ2-..."): this installation's random ID, hashes of three
     machine factors (machine-id, network card addresses, system disk UUID), a hash of a per-installation secret,
     the software version and the number of monitored objects. Nothing else.
  2. The vendor signs a licence for that request (server-monitor #/licissue):

        -----BEGIN OPSPULSE LICENSE V2-----
        <base64url(JSON payload)>.<base64url(RSA-SHA256 signature over "OPSPULSE-LICENSE-V2\n" + payload)>
        -----END OPSPULSE LICENSE V2-----

     payload: v1 fields + {"v": 2, "install", "factors": [3 hashes], "term": "subscription" | "perpetual",
     "updates_until"}. The different header means releases before 1.6.2 cannot read it.
  3. The licence works only on that installation, with at least 2 of the 3 machine factors matching (one hardware
     change is tolerated). When the installation matches but the machine changed more, the licence keeps working for
     GRACE_DAYS with a warning so a planned hardware change can be re-licensed. Anything else — another
     installation, expired, revoked, a perpetual licence older than this release — runs as the Open-source edition:
     monitoring continues (first FREE_NODES objects) and no data is touched.
  4. Moving to another server: "Release" removes the licence here and gives a release code ("OPREL2-...") that
     proves this installation gave it up; the vendor records it and signs a licence for the new server's request.
  5. Revocation: licence IDs in REVOKED_BUILTIN (shipped with each release) or in an imported vendor-signed
     revocation list stop working.

v1 licences keep working until they expire; they are shown as "not bound to this server".
"""
import base64
import datetime
import hashlib
import json
import os
import re
import secrets
import time

import monitor_db as mdb

FREE_NODES = 20
RELEASE_DATE = "2027-01-02"                   # date of this release: perpetual licences cover releases up to updates_until
GRACE_DAYS = 14
REVOKED_BUILTIN = set()                       # licence IDs revoked by the vendor, updated with each release
V2_DOMAIN = b"OPSPULSE-LICENSE-V2\n"
REVOKE_DOMAIN = b"OPSPULSE-REVOCATIONS-V1\n"
EDITIONS = {"free": "开源版", "pro": "专业版", "enterprise": "企业版"}
# 2.52.3: where the licence page and the limit messages send administrators to see prices and order.
PRICING_URL = {"zh": "https://www.lyb-world.com/pricing/?lang=zh",
               "en": "https://www.lyb-world.com/pricing/?lang=en"}
SALES_EMAIL = "wwfu@outlook.com"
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
_BLOCK2 = re.compile(r"-----BEGIN OPSPULSE LICENSE V2-----\s*([A-Za-z0-9_\-=.\s]+?)\s*-----END OPSPULSE LICENSE V2-----")
_BLOCKR = re.compile(r"-----BEGIN OPSPULSE REVOCATIONS-----\s*([A-Za-z0-9_\-=.\s]+?)\s*-----END OPSPULSE REVOCATIONS-----")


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


def _split_block(raw):
    raw = re.sub(r"\s+", "", raw)
    if raw.count(".") != 1:
        raise mdb.ValidationError("许可证内容不完整")
    b, s = raw.split(".")
    try:
        return _b64d(b), _b64d(s)
    except (ValueError, TypeError):
        raise mdb.ValidationError("许可证内容已损坏")


def parse(text, n=None, e=None):
    """Licence text (v1 or v2) -> payload dict (v2 payloads have "v": 2). Raises mdb.ValidationError."""
    text = str(text or "")
    m2 = _BLOCK2.search(text)
    m = m2 or _BLOCK.search(text)
    if not m:
        raise mdb.ValidationError("不是有效的 OpsPulse 许可证（缺少 BEGIN / END 行）")
    body, sig = _split_block(m.group(1))
    if not verify_signature((V2_DOMAIN + body) if m2 else body, sig, n, e):
        raise mdb.ValidationError("许可证签名无效（内容被修改，或不是本产品的许可证）")
    try:
        p = json.loads(body.decode("utf-8"))
    except ValueError:
        raise mdb.ValidationError("许可证内容已损坏")
    if p.get("edition") not in EDITIONS or p.get("edition") == "free":
        raise mdb.ValidationError("许可证版本无效")
    if m2:
        if p.get("v") != 2 or not p.get("install") or not isinstance(p.get("factors"), list):
            raise mdb.ValidationError("许可证内容不完整")
    else:
        p.pop("v", None)
    return p


def _date(s):
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%d").date() if s else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ installation identity
def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except (OSError, UnicodeDecodeError):
        return ""


def _macs():
    out = []
    base = "/sys/class/net"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return ""
    for nm in names:
        if nm == "lo" or nm.startswith(("docker", "veth", "virbr", "br-", "tun", "tap", "wg", "cni", "flannel", "cali", "vnet", "kube")):
            continue
        if not os.path.exists(os.path.join(base, nm, "device")):      # physical / virtio cards only
            continue
        mac = _read(os.path.join(base, nm, "address")).lower()
        if mac and mac != "00:00:00:00:00:00":
            out.append(mac)
    return ",".join(sorted(out))


def _root_uuid():
    dev = ""
    for line in _read("/proc/mounts").splitlines():
        f = line.split()
        if len(f) > 1 and f[1] == "/":
            dev = f[0]
    if dev.startswith("UUID="):
        return dev[5:].lower()
    try:
        real = os.path.realpath(dev) if dev.startswith("/dev/") else ""
        d = "/dev/disk/by-uuid"
        for nm in sorted(os.listdir(d)):
            if real and os.path.realpath(os.path.join(d, nm)) == real:
                return nm.lower()
    except OSError:
        pass
    return ""


def machine_factors():
    """Three hashed machine factors; an empty string when a factor cannot be read (containers etc.)."""
    if os.environ.get("MONITOR_LICENSE_FACTORS"):                    # tests and unusual hosts: "a,b,c"
        raw = (os.environ["MONITOR_LICENSE_FACTORS"].split(",") + ["", "", ""])[:3]
    else:
        raw = [_read("/etc/machine-id") or _read("/var/lib/dbus/machine-id"), _macs(), _root_uuid()]
    names = ("machine-id", "mac", "disk")
    return [hashlib.sha256((names[i] + ":" + raw[i]).encode("utf-8")).hexdigest()[:20] if raw[i] else "" for i in range(3)]


def install_identity(conn):
    """(install_id, install_secret), created once per installation and kept in the database."""
    iid, sec = mdb.get_meta(conn, "install_id"), mdb.get_meta(conn, "install_secret")
    if not iid or not sec:
        iid = "OPI-" + secrets.token_hex(10).upper()
        sec = secrets.token_hex(24)
        mdb.set_meta(conn, "install_id", iid)
        mdb.set_meta(conn, "install_secret", sec)
        conn.commit()
    return iid, sec


def _secret_hash(sec):
    return hashlib.sha256(("opspulse-install:" + sec).encode("ascii")).hexdigest()[:32]


def _code(prefix, obj):
    body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    chk = hashlib.sha256(body).hexdigest()[:8]
    return prefix + _b64e(body) + "." + chk


def decode_code(text, prefix):
    """Request / release code -> dict. Raises ValidationError on a typo."""
    t = re.sub(r"\s+", "", str(text or ""))
    if not t.startswith(prefix) or t.count(".") != 1:
        raise mdb.ValidationError("代码格式不对，请完整复制（以 %s 开头）" % prefix)
    b, chk = t[len(prefix):].split(".")
    try:
        body = _b64d(b)
        obj = json.loads(body.decode("utf-8"))
    except (ValueError, TypeError):
        raise mdb.ValidationError("代码内容已损坏，请重新复制")
    if hashlib.sha256(body).hexdigest()[:8] != chk:
        raise mdb.ValidationError("代码校验失败，请重新完整复制")
    return obj


def request_code(conn):
    iid, sec = install_identity(conn)
    return _code("OPREQ2-", {"install": iid, "factors": machine_factors(), "sh": _secret_hash(sec),
                             "version": mdb.VERSION, "nodes": node_count(conn)})


def factors_match(lic, here):
    """Number of matching factors, and the number needed (2 of 3, or all that both sides have if fewer)."""
    pairs = [(a, b) for a, b in zip(lic or [], here) if a and b]
    same = sum(1 for a, b in pairs if a == b)
    return same, min(2, len(pairs)) if pairs else 1


# ------------------------------------------------------------------ revocation
def revoked_ids(conn):
    out = set(REVOKED_BUILTIN)
    text = mdb.get_meta(conn, "license_revocations")
    if text:
        try:
            out |= set(parse_revocations(text)["ids"])
        except mdb.ValidationError:
            pass
    return out


def parse_revocations(text, n=None, e=None):
    m = _BLOCKR.search(str(text or ""))
    if not m:
        raise mdb.ValidationError("不是有效的吊销清单（缺少 BEGIN / END 行）")
    body, sig = _split_block(m.group(1))
    if not verify_signature(REVOKE_DOMAIN + body, sig, n, e):
        raise mdb.ValidationError("吊销清单签名无效")
    try:
        p = json.loads(body.decode("utf-8"))
        ids = [str(x) for x in p.get("ids") or []]
    except (ValueError, TypeError, AttributeError):
        raise mdb.ValidationError("吊销清单内容已损坏")
    return {"ids": ids, "issued": str(p.get("issued") or ""), "count": len(ids)}


def import_revocations(conn, text):
    r = parse_revocations(text)
    old = mdb.get_meta(conn, "license_revocations")
    if old:
        try:
            if parse_revocations(old)["issued"] > r["issued"]:
                raise mdb.ValidationError("这份吊销清单比已导入的旧（%s）" % parse_revocations(old)["issued"])
        except mdb.ValidationError as e:
            if "比已导入的旧" in str(e):
                raise
    mdb.set_meta(conn, "license_revocations", str(text).strip() + "\n")
    conn.commit()
    return r


# ------------------------------------------------------------------ status
def node_count(conn):
    return conn.execute("SELECT COUNT(*) FROM servers WHERE enabled=1").fetchone()[0]


ENDPOINT_WHERE = ("EXISTS (SELECT 1 FROM agents a WHERE a.server_id=servers.id AND a.revoked=0 AND "
                  "(a.device_override='endpoint' OR (a.device_override='' AND a.device_type IN ('laptop','desktop'))))")


def endpoint_ids(conn):
    """2.52.7: 已启用的终端设备（笔记本 / 台式机）对象 ID。没有 agents 表时为空。"""
    try:
        return set(r[0] for r in conn.execute("SELECT id FROM servers WHERE enabled=1 AND " + ENDPOINT_WHERE))
    except Exception:  # noqa: BLE001
        return set()


def _binding(conn, p, now):
    """v2: (ok, error, grace_days_left)."""
    iid, _sec = install_identity(conn)
    if p.get("install") != iid:
        return False, "许可证不是签发给这个安装的（可能是从其他服务器复制来的），已按开源版运行。请用本页的激活请求码向供应商申请", None
    same, need = factors_match(p.get("factors"), machine_factors())
    if same >= need:
        if mdb.get_meta(conn, "license_mismatch_since"):
            conn.execute("DELETE FROM meta WHERE k='license_mismatch_since'")
            conn.commit()
        return True, "", None
    since = mdb.get_meta(conn, "license_mismatch_since")
    if not since:
        since = str(int(now))
        mdb.set_meta(conn, "license_mismatch_since", since)
        conn.commit()
    left = GRACE_DAYS - int((now - int(since)) // 86400)
    if left > 0:
        return True, "这台服务器的硬件信息与许可证不一致（更换了硬件或迁移了服务器）。许可证还能继续使用 %d 天，请尽快用新的激活请求码向供应商换发" % left, left
    return False, "这台服务器的硬件信息与许可证不一致，宽限期已过，已按开源版运行。请用本页的激活请求码向供应商换发许可证", 0


def status(conn, today=None, now=None):
    """Effective licence: {"edition", "edition_label", "max_nodes" (0 = unlimited), "used", "licensee", ...}."""
    today = today or datetime.date.today()
    now = now or time.time()
    out = {"edition": "free", "edition_label": EDITIONS["free"], "max_nodes": FREE_NODES, "licensee": "", "expires": "",
           "support_until": "", "id": "", "installed": False, "expired": False, "error": "", "warn": "",
           "used": node_count(conn), "format": 0, "bound": False, "term": "", "updates_until": "",
           "pricing_url": PRICING_URL, "sales_email": SALES_EMAIL}
    text = mdb.get_meta(conn, "license")
    if text:
        out["installed"] = True
        try:
            p = parse(text)
        except mdb.ValidationError as e:
            out["error"] = str(e)
            p = None
        if p:
            v2 = p.get("v") == 2
            exp, upd = _date(p.get("expires")), _date(p.get("updates_until"))
            out.update(licensee=p.get("licensee", ""), email=p.get("email", ""), id=p.get("id", ""), format=2 if v2 else 1,
                       expires=p.get("expires", ""), support_until=p.get("support_until", ""), issued=p.get("issued", ""),
                       term=p.get("term", "subscription" if exp else "perpetual"), updates_until=p.get("updates_until", ""))
            ok, err = True, ""
            if p.get("id") in revoked_ids(conn):
                ok, err = False, "许可证 %s 已被供应商吊销，已按开源版运行（最多 %d 台）" % (p.get("id"), FREE_NODES)
            elif exp and exp < today:
                out["expired"] = True
                ok, err = False, "许可证已于 %s 到期，已按开源版运行（最多 %d 台）" % (exp.strftime("%d/%m/%Y"), FREE_NODES)
            elif upd and _date(RELEASE_DATE) > upd:
                ok, err = False, ("许可证的免费更新期截至 %s，不包含这个版本（%s 发布）。已按开源版运行；请续订更新服务，"
                                  "或继续使用更新期内发布的版本" % (upd.strftime("%d/%m/%Y"), _date(RELEASE_DATE).strftime("%d/%m/%Y")))
            elif v2:
                ok, err, grace = _binding(conn, p, now)
                out["bound"] = ok and grace is None
                if ok and grace:
                    out["warn"], err = err, ""
                    out["grace_days_left"] = grace
            else:
                out["warn"] = "这是旧版许可证，没有绑定服务器。可免费换发为绑定本机的新版许可证"
            if ok:
                out.update(edition=p["edition"], edition_label=EDITIONS[p["edition"]], max_nodes=int(p.get("max_nodes") or 0))
                if p.get("max_endpoints") is not None:       # 2.52.7: 许可证单独给出终端设备数量时，终端设备不占监控对象数（0 = 不限）
                    ends = len(endpoint_ids(conn))
                    out.update(max_endpoints=int(p.get("max_endpoints") or 0), endpoints_used=ends,
                               used=max(0, out["used"] - ends))
                if exp:
                    out["days_left"] = (exp - today).days
            else:
                out["error"] = err
    out["over"] = bool(out["max_nodes"]) and out["used"] > out["max_nodes"]
    if out.get("max_endpoints"):
        out["endpoints_over"] = out["endpoints_used"] > out["max_endpoints"]
        out["over"] = out["over"] or out["endpoints_over"]
    return out


def licensee_line(conn):
    """'授权给 XX' for headers, sign-in page, reports and notifications ('' for the Open-source edition)."""
    try:
        st = status(conn)
    except Exception:
        return ""
    return ("授权给 %s" % st["licensee"]) if st["edition"] != "free" and st["licensee"] else ""


def can_add(conn, n=1):
    st = status(conn)
    if st["max_nodes"] and st["used"] + n > st["max_nodes"]:
        return False, ("已达到%s允许的监控数量（%d 台，当前已启用 %d 台）。请在“系统设置 → 许可证”中导入许可证，"
                       "或停用不再需要的对象。价格与订购方式见“系统设置 → 许可证”" % (st["edition_label"], st["max_nodes"], st["used"]))
    return True, ""


def allowed(servers, conn):
    """Collector: the first max_nodes enabled servers (by display order) are monitored."""
    st = status(conn)
    if "max_endpoints" not in st:
        return servers if not st["max_nodes"] else servers[:st["max_nodes"]]
    ends = endpoint_ids(conn)                     # 2.52.7: 服务器与终端设备分别按各自的数量限制
    srv = [s for s in servers if s["id"] not in ends]
    eps = [s for s in servers if s["id"] in ends]
    srv = srv if not st["max_nodes"] else srv[:st["max_nodes"]]
    eps = eps if not st["max_endpoints"] else eps[:st["max_endpoints"]]
    keep = set(s["id"] for s in srv + eps)
    return [s for s in servers if s["id"] in keep]


def install(conn, text):
    p = parse(text)
    if p.get("id") in revoked_ids(conn):
        raise mdb.ValidationError("许可证 %s 已被供应商吊销" % p.get("id"))
    released = set((mdb.get_meta(conn, "license_released") or "").split())
    if p.get("id") in released:
        raise mdb.ValidationError("许可证 %s 已在本机释放过，不能再次导入。请向供应商申请新的许可证" % p.get("id"))
    if p.get("v") == 2:
        iid, _sec = install_identity(conn)
        if p.get("install") != iid:
            raise mdb.ValidationError("这份许可证是签发给另一个安装的（%s），不能在本机使用。请用本页的激活请求码申请" % p.get("install"))
        same, need = factors_match(p.get("factors"), machine_factors())
        if same < need:
            raise mdb.ValidationError("这份许可证与本机硬件信息不一致。请用本页最新的激活请求码向供应商换发")
    conn.execute("DELETE FROM meta WHERE k='license_mismatch_since'")
    mdb.set_meta(conn, "license", str(text).strip() + "\n")
    conn.commit()
    return p


def release(conn):
    """Give the licence up on this installation (moving to another server). Returns the release code."""
    text = mdb.get_meta(conn, "license")
    if not text:
        raise mdb.ValidationError("没有已导入的许可证")
    try:
        p = parse(text)
    except mdb.ValidationError:
        p = {}
    iid, sec = install_identity(conn)
    lid = p.get("id") or ""
    code = _code("OPREL2-", {"id": lid, "install": iid, "secret": sec, "at": time.strftime("%Y-%m-%d")})
    released = (mdb.get_meta(conn, "license_released") or "").split()
    if lid and lid not in released:
        released.append(lid)
    mdb.set_meta(conn, "license_released", " ".join(released[-50:]))
    # a new secret: the released code cannot be reproduced to "release" again, and later requests prove a new state
    mdb.set_meta(conn, "install_secret", secrets.token_hex(24))
    mdb.set_meta(conn, "license_release_code", code)
    conn.execute("DELETE FROM meta WHERE k IN ('license','license_mismatch_since')")
    conn.commit()
    return code, lid


def verify_release(code, secret_hash, install_id=None, licence_id=None):
    """Vendor side: does this release code prove that the install which made request `secret_hash` gave it up?"""
    r = decode_code(code, "OPREL2-")
    if _secret_hash(str(r.get("secret") or "")) != secret_hash:
        raise mdb.ValidationError("释放码与签发记录不匹配（不是这个安装生成的）")
    if install_id and r.get("install") != install_id:
        raise mdb.ValidationError("释放码的安装编号与签发记录不一致")
    if licence_id and r.get("id") != licence_id:
        raise mdb.ValidationError("释放码对应的许可证编号是 %s" % r.get("id"))
    return r


def remove(conn):
    conn.execute("DELETE FROM meta WHERE k IN ('license','license_mismatch_since')")
    conn.commit()
