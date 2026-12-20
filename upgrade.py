# -*- coding: utf-8 -*-
"""1.12 系统升级：离线升级包上传、校验、应用与回滚。

为什么这样做（参考 Zabbix / Grafana / Checkmk 的通行做法）
  * 升级包是一个完整代码包（tar.gz），不是“补丁片段”：安装脚本按目录整体覆盖，版本号、依赖与静态资源保持一致。
  * 包内 manifest.json 列出每个文件的 sha256 与大小，manifest.sig 是对 manifest.json 的 RSA-SHA256 签名。
    平台只用内置公钥（或运维指定的公钥文件）验签，不执行包内任何脚本，避免“升级包”变成任意代码执行入口。
  * 应用升级时先备份数据库与代码，再解压到 staging，最后交给 deploy/install.sh --upgrade 完成复制与重启；
    整个过程在一个独立 systemd 临时单元里跑，不受 webapp 自身重启影响，状态写入 upgrades/status.json。
  * 在线升级只预留接口（GET /api/admin/upgrade/check），默认关闭；打开后也只返回“有新版本”的信息，下载与安装仍走离线包。

包格式
    monitor-<version>.tar.gz
      manifest.json
      manifest.sig
      webapp.py, monitor_db.py, static/…（完整代码树）

Compatibility: Python 3.6+ standard library only.
"""
import base64
import binascii
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit

import monitor_db as mdb

ROOT = os.environ.get("MONITOR_UPGRADES", os.path.join(mdb.BASE_DIR, "upgrades"))
INCOMING = os.path.join(ROOT, "incoming")
STAGING = os.path.join(ROOT, "staging")
STATUS_FILE = os.path.join(ROOT, "status.json")
HISTORY_FILE = os.path.join(ROOT, "history.json")
MAX_PACKAGE = 64 * 1024 * 1024          # 64 MB，代码包通常 1~3 MB
MAX_FILES = 4000
MAX_UNPACKED = 256 * 1024 * 1024
KEEP_PACKAGES = 5
REQUIRED = ("webapp.py", "monitor_db.py", "static/index.html")
VER_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){1,3}([-+][A-Za-z0-9.]+)?$")
SAFE_PATH = re.compile(r"^\w[\w./-]{0,199}$", re.UNICODE)  # 允许中文文档名；禁止反斜杠、控制符、绝对路径与空格

# 对外发布包的公钥（私钥由厂商离线保管，不在仓库、不在服务器上）。
# 运维自建包时：把公钥文件放到 /etc/opspulse/upgrade-pub.pem，或设置 MONITOR_UPGRADE_PUBKEY 指向它。
PUBKEY_PEM = """-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAurfmC5zD1FfewF+VdA2y
QEg8loh4lD2CP0Nq+X7+r2mDxM/s2MpxAfZLVvsyckSk3DQBJRrqa3gKtl9nmz3b
h7YJCWr2uXQPZkgfJNLjhRDJn8wPpuPAuLME7CYTpgkLRAGHp5Mlcs0TZLksdouL
fwzYAhB2DmENWfto72JTWrUmHlFN5cCZbTSgzqWiX/31z8+J9M/Tr+IJpgr7b2UQ
ZBlsTCL/qyP6Yirm6kxp7yjXXby1Sx0ZgJlvrFob9jYWbJZMkgM2sluE6OLOZ9Jn
1T4k1oOz6pX4zd/aOtgs7Cmhx77jyWMBcjfVCNje6VZ9ktygqd0C2BVq98vxvMQQ
ciW0z5WpLXExhwxyC6OmGiMYhrj25oof+RkmQxObGRK9a1eGhH6/uuD7SIKdOnxu
7WA9GTnkWSKctAamTI6VJwI0XLuOA7dES6bMVLLC1jwVdxDOom+wni3IM6pn3koZ
CRi/kt4uLmveKyNDYEsyDxHN2eCJTUdHj7a2Xc5X2DNVAgMBAAE=
-----END PUBLIC KEY-----"""

# 2.29：发布公钥环。产品内置多把公钥，manifest 可在 files 之外带 kid；
# 不带 kid 时按顺序尝试，任意一把通过即可。这样单把私钥丢失/轮换不会阻断发布。
RELEASE_PUBKEYS = [
    ("release-legacy", PUBKEY_PEM),
    ("release-2026a", """-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAminTrJ+26pgX4cH2P3Qm
wn/BU70FOTHYlnfAap1Ojlx7FNkL4H2SOd83GF2+yeaOf5K/wq46F8jo0+sZv9Kg
vYgTKAHFuNKMSQJGE+Gjr85XhOBimhf1Ddr6FgYaJ1OQRalMXTlaOoHWkf8iravT
D5I36Y7oK3GejUsdmi8KY+9VMGqAWX94iNJKolE0BmHCE4QZ/rJDi/CRSeeQlbec
4TPKlBCZzu9fLqT/M20lukfL1S+DZsootT5+X5EcQQMRhiOhxSj5zsLsbiiIpDmZ
RzEmWl43/3v6c8jrigIqaGScHKYdxX3rr6LmWCk2CnJoDs8b0VFhxy0GLJN7r6P4
wN+TVBIguznsyL2mc0lVlGMs0fBTyoP4M+XYazOHVIOU78BBVGX8juZEJoOmBnYq
XqPTuACYZmkwEq3TZhsamwjcSy45dX+eAp5ELf5/n6gXs600cZEqX4ynlJuNC1Yp
lkLaADpX7RS1cV2mAH3AE8wcM7RcYKdhrKWl49AsrlUNAgMBAAE=
-----END PUBLIC KEY-----"""),
    ("release-2026b", """-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAzfATXz9OL51btKf3nH2S
+UWcx6y29TdaNn+2XGnm2dD8pjzxOG4xGLpUxDWJKd08fZsLdzW6eu8mR38TCoBO
C0v8WmG5rfTjqv0SoHSPxpouCtv1dDTM4h4y28oW3xYNJlcv40qUTggmyp6JhyzD
6KI7hIV8K64YwRACzDE9sXZjEO4WfJudhxbXRbGxXVq5EWg6/AXLXM/fU9B/5Qrt
Jaea/0ayf+6aaxpiSgY7Zc3xDx2a0YERw4wfl8jen2z0e7Jw0cFU8sc0ZoIK50y2
vx/e7GEvvvvOAnt/Q4txmjTPP05zeCF6R7ntpy89I10OKyEsE8x6hvDJZzZM1Y85
m1lmKvIIKIJEzKCm+oI2/QLMltzcX3Ag0UcHDBb5hIeTdROd+/UqXM7vNyQ6FkbZ
DGqT3xOvvRPublBwjCeaawLlRBfzSJ+2V6VS8UluESXDq20WRyYqdBmZ2P9PBmes
o8ktWhQLVvjz9Ydt02C5y1Y+oS0PcchLFVsNZe8Pq9hTAgMBAAE=
-----END PUBLIC KEY-----"""),
]
# 分发服务给 latest.json 签名用的公钥（与升级包签名分开）
FEED_PUBKEYS = [
    ("dist-2026a", """-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAwshM0n//32DZYcvYN64C
6TB0Or+zQBzfSo8QI2nI/CXsgUoKNMbAEsV19BjxvsFQGyoQIV3vnFvRTSZIVbu/
epZNavYrmUqFomboS1ItMvJT25W/qfwn2E/40+UgJuGesK4ocgn8mlOX9jDS/Wk1
xTTzBhiEhJWTxP4KEvWdnvtD+d8NVHc7SQPNWcX7upnpCe5KrkHiu3oygGtTVUE3
Omtt5afhLKeQekncLGzXm8A8PMi9yZnZ7nWCRHHIeGThObCjeEQsP+NHEXMIti60
jOXWTAb6tN7DUEBRTYNAsSrxZp/EQceutMvtJTOYcSNQwSricZLAPUIdrBBln/L1
Gxo/IdnI3UmlQFXzp0L3kBIF0fk+SbIrvF2tnxkVxe+2RMt0Z1GdK2b4S3xu51oa
MLRrp/ka0RcmtEhLjjiXfI31phnmwSlQlW6OxD53ilK0S6mw1SJk1ZU+JCnJBfay
6AtgPdUif51V9kbedTNcG2xklhrejt/hsNZXtjNr70UNAgMBAAE=
-----END PUBLIC KEY-----"""),
    ("dist-2026b", """-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAjBnIw8VFiAN2KmPMuJl4
OKG1YsT4SJWCuiOy9bkjiHU+K3ZJ+eOntgp2B8ndZgSQlEfBSS+MFKfegjn0hHPM
jvgQcuZ7TevbS/3TFDaTGGlzwOjrlkbkyOu0msGXOO361vYp8gZZHf2v9oW0XQqv
ban3WXQp9HI1hPZCoItgGYWLFVB9MSpSGTOt9g/6TVP2QzHd0F6DzoRStkLCHcF6
6W8tayndqGM6zQqKkpRl37c9QeSNbbDGcLrvPvA1LriniwoDSmAub7S+YHK3pEYw
RvnLjeL6wqFVnGO7xhCOAx30zZFYLFQtMz1OR4z4GwhXqdPwcYvvWXnges9T+pUB
REeNOeL0LHoJ56dItjaMuL55xj9yfB4UzvZ2JbTfCHrJOSeXvZbrFFu5HBQkTyRq
9BWELKVgwv1noc6UHxq129MdN1lEaTj4r/u/H6sfrRXILlVF4cygl5KqOiuL5kDm
TT6MDVGgNtqPS0C2jrNuWWzQoyAlc5ly6/m5ubrjbxLpAgMBAAE=
-----END PUBLIC KEY-----"""),
]


class UpgradeError(Exception):
    pass


# ------------------------------------------------------------------ 签名校验（纯标准库 RSA PKCS#1 v1.5）
def _b64(text):
    return base64.b64decode(re.sub(r"-----[^-]+-----|\s", "", text))


def _der(buf, i=0):
    """读一个 DER 元素，返回 (tag, payload, next_offset)。"""
    if i + 2 > len(buf):
        raise UpgradeError("公钥格式错误")
    tag, n = buf[i], buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or i + k > len(buf):
            raise UpgradeError("公钥格式错误")
        n = int(binascii.hexlify(buf[i:i + k]), 16)
        i += k
    if i + n > len(buf):
        raise UpgradeError("公钥格式错误")
    return tag, buf[i:i + n], i + n


def _pub_numbers(pem):
    """PEM -> (n, e)。支持 SubjectPublicKeyInfo（BEGIN PUBLIC KEY）和 PKCS#1（BEGIN RSA PUBLIC KEY）。"""
    tag, spki, _ = _der(_b64(pem), 0)
    if tag != 0x30:
        raise UpgradeError("公钥格式错误")
    tag, first, off = _der(spki, 0)
    if tag == 0x30:                                   # SPKI：AlgorithmIdentifier + BIT STRING
        tag, bits, _ = _der(spki, off)
        if tag != 0x03 or not bits or bits[0] != 0:
            raise UpgradeError("公钥格式错误")
        tag, rsa, _ = _der(bits[1:], 0)
        if tag != 0x30:
            raise UpgradeError("公钥格式错误")
        body = rsa
    else:                                             # PKCS#1：直接是 SEQUENCE { n, e }
        _der(spki, off)
        body = spki
    tag, n, off = _der(body, 0)
    tag2, e, _ = _der(body, off)
    if tag != 0x02 or tag2 != 0x02:
        raise UpgradeError("公钥格式错误")
    return int(binascii.hexlify(n), 16), int(binascii.hexlify(e), 16)


_SHA256_DIGEST_INFO = binascii.unhexlify("3031300d060960864801650304020105000420")


def verify_rsa(pem, data, signature):
    """RSA PKCS#1 v1.5 + SHA-256 验签（不依赖 openssl，CentOS 7 的 OpenSSL 1.0.2 也能用）。"""
    try:
        n, e = _pub_numbers(pem)
    except (binascii.Error, ValueError):
        raise UpgradeError("公钥读取失败")
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int(binascii.hexlify(signature), 16)
    if s >= n:
        return False
    em = binascii.unhexlify(("%0*x" % (2 * k, pow(s, e, n))))
    t = _SHA256_DIGEST_INFO + hashlib.sha256(data).digest()
    if len(em) < len(t) + 11 or em[:2] != b"\x00\x01":
        return False
    pad = k - len(t) - 3
    return em[2:2 + pad] == b"\xff" * pad and em[2 + pad] == 0 and em[3 + pad:] == t


def public_pem():
    """兼容旧调用：返回一把内置公钥（发布密钥环的第一把）。"""
    return PUBKEY_PEM


def _pem_file(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def _etc_dir():
    """商业版配置目录：优先 MONITOR_ETC（安装脚本写入服务环境），默认 /etc/opspulse。"""
    return os.environ.get("MONITOR_ETC") or "/etc/opspulse"


def public_pems():
    """发布公钥环：环境变量/文件优先，其次是内置的 legacy 与两把新密钥。"""
    out = []
    p = os.environ.get("MONITOR_UPGRADE_PUBKEY") or ""
    for cand in (p, os.path.join(_etc_dir(), "upgrade-pub.pem")):
        if cand and os.path.isfile(cand):
            out.append(_pem_file(cand))
            break
    out.extend([pem for _kid, pem in RELEASE_PUBKEYS])
    return [x for x in out if x]


def feed_pems():
    out = []
    p = os.environ.get("MONITOR_FEED_PUBKEY") or ""
    for cand in (p, os.path.join(_etc_dir(), "feed-pub.pem")):
        if cand and os.path.isfile(cand):
            out.append(_pem_file(cand))
            break
    out.extend([pem for _kid, pem in FEED_PUBKEYS])
    return [x for x in out if x]


def verify_any(pems, data, signature):
    """任意一把公钥验签通过即可（返回匹配的索引，失败 -1）。"""
    for i, pem in enumerate(pems):
        try:
            if verify_rsa(pem, data, signature):
                return i
        except UpgradeError:
            continue
    return -1


# ------------------------------------------------------------------ 设置与状态
DEFAULT_SETTINGS = {"allow_unsigned": False, "online_enabled": False, "online_url": ""}


def load_settings(conn):
    raw = mdb.get_meta(conn, "upgrade_settings")
    out = dict(DEFAULT_SETTINGS)
    if raw:
        try:
            out.update(json.loads(raw))
        except ValueError:
            pass
    return out


def save_settings(conn, data):
    cur = load_settings(conn)
    for k in ("allow_unsigned", "online_enabled"):
        if k in data:
            cur[k] = bool(data[k])
    if "online_url" in data:
        url = str(data["online_url"] or "").strip()
        if url and not re.match(r"^https://[A-Za-z0-9.-]{1,200}(/[\w./-]{0,200})?$", url):
            raise mdb.ValidationError("在线升级地址必须是 https:// 开头的地址")
        cur["online_url"] = url
    mdb.set_meta(conn, "upgrade_settings", json.dumps(cur, ensure_ascii=False))
    conn.commit()
    return cur


def _ensure_dirs():
    for d in (ROOT, INCOMING, STAGING):
        if not os.path.isdir(d):
            os.makedirs(d)
    try:
        os.chmod(ROOT, 0o700)
    except OSError:
        pass


def product_line():
    return (os.environ.get("MONITOR_PRODUCT_LINE") or "").strip() or "opspulse"


def _write_status(obj):
    _ensure_dirs()
    tmp = STATUS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATUS_FILE)


def read_status():
    try:
        with open(STATUS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _history_add(obj):
    rows = []
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            rows = json.load(f) or []
    except (OSError, ValueError):
        rows = []
    rows.insert(0, obj)
    tmp = HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rows[:20], f, ensure_ascii=False, indent=2)
    os.replace(tmp, HISTORY_FILE)


def status(conn):
    st = read_status() or {}
    packages = []
    try:
        for name in sorted(os.listdir(INCOMING), reverse=True)[:10]:
            p = os.path.join(INCOMING, name)
            if os.path.isfile(p):
                packages.append({"name": name, "size": os.path.getsize(p),
                                 "mtime": int(os.path.getmtime(p))})
    except OSError:
        pass
    backups = []
    bdir = os.path.join(mdb.BASE_DIR, "backups")
    try:
        for name in sorted(os.listdir(bdir), reverse=True):
            p = os.path.join(bdir, name)
            if os.path.isfile(p) and re.match(r"^(code|db)-[0-9]{8,14}\.", name):
                backups.append({"name": name, "size": os.path.getsize(p),
                                "mtime": int(os.path.getmtime(p))})
    except OSError:
        pass
    return {"current": mdb.VERSION, "line": product_line(), "root": ROOT,
            "settings": load_settings(conn), "last": st, "packages": packages,
            "backups": backups[:10], "python": "%d.%d.%d" % sys.version_info[:3]}


# ------------------------------------------------------------------ 包校验
def _safe_member(m):
    name = m.name
    if not name or name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
        raise UpgradeError("包内有非法路径：%s" % name[:80])
    if not (m.isfile() or m.isdir()):
        raise UpgradeError("包内只允许普通文件和目录：%s" % name[:80])
    if m.isfile() and not SAFE_PATH.match(name):
        raise UpgradeError("包内有不允许的文件名：%s" % name[:80])
    return name


def _read_manifest(tf):
    names = {m.name for m in tf.getmembers()}
    for need in ("manifest.json", "manifest.sig"):
        if need not in names:
            raise UpgradeError("升级包缺少 %s" % need)
    mf = tf.extractfile("manifest.json").read(4 * 1024 * 1024)
    sig = tf.extractfile("manifest.sig").read(16 * 1024)
    return mf, sig, names


def validate_manifest(mf, sig, names, allow_unsigned=False):
    """返回 manifest；签名或内容不合法时抛 UpgradeError。"""
    try:
        man = json.loads(mf.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise UpgradeError("manifest.json 不是合法的 JSON")
    if not isinstance(man, dict) or man.get("format") != 1:
        raise UpgradeError("升级包格式版本不支持（需要 format=1）")
    ver = str(man.get("version") or "")
    if not VER_RE.match(ver):
        raise UpgradeError("升级包版本号不合法")
    line = str(man.get("line") or "any")
    if line not in ("any", product_line()):
        raise UpgradeError("升级包属于“%s”产品线，当前是“%s”" % (line, product_line()))
    files = man.get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        raise UpgradeError("manifest 的文件列表不合法")
    total = 0
    listed = set()
    for it in files:
        p = str((it or {}).get("path") or "")
        if p not in names or p in ("manifest.json", "manifest.sig"):
            raise UpgradeError("manifest 列出的文件不在包内：%s" % p[:80])
        if not SAFE_PATH.match(p) or ".." in p.split("/"):
            raise UpgradeError("manifest 里有非法路径：%s" % p[:80])
        if not re.match(r"^[0-9a-f]{64}$", str(it.get("sha256") or "")):
            raise UpgradeError("manifest 里的 sha256 不合法：%s" % p[:80])
        total += int(it.get("size") or 0)
        listed.add(p)
    if total > MAX_UNPACKED:
        raise UpgradeError("升级包解压后过大")
    missing = [x for x in REQUIRED if x not in listed]
    if missing:
        raise UpgradeError("升级包不完整，缺少：%s" % "、".join(missing))
    if not allow_unsigned:
        if verify_any(public_pems(), mf, sig) < 0:
            raise UpgradeError("升级包签名校验失败（包可能被改动，或不是本产品线发布的包）")
    elif len(sig) and verify_any(public_pems(), mf, sig) < 0:
        raise UpgradeError("升级包签名校验失败")
    return man


def _extract_verified(tar_bytes, man):
    """把 manifest 列出的文件解到 staging（先解到临时目录再逐个校验哈希）。"""
    _ensure_dirs()
    work = tempfile.mkdtemp(prefix="upg-", dir=ROOT)
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            members = tf.getmembers()
            for m in members:
                _safe_member(m)
            by_name = {m.name: m for m in members if m.isfile()}
            for it in man["files"]:
                m = by_name.get(it["path"])
                if not m:
                    raise UpgradeError("包内缺少文件：%s" % it["path"])
                src = tf.extractfile(m)
                dst = os.path.join(work, it["path"])
                d = os.path.dirname(dst)
                if d and not os.path.isdir(d):
                    os.makedirs(d)
                h = hashlib.sha256()
                size = 0
                with open(dst, "wb") as out:
                    while True:
                        chunk = src.read(256 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > MAX_UNPACKED:
                            raise UpgradeError("文件过大：%s" % it["path"])
                        h.update(chunk)
                        out.write(chunk)
                if h.hexdigest() != it["sha256"] or size != int(it.get("size") or 0):
                    raise UpgradeError("文件校验失败：%s（包可能损坏）" % it["path"])
        if os.path.isdir(STAGING):
            shutil.rmtree(STAGING)
        os.makedirs(STAGING)
        for name in os.listdir(work):
            shutil.move(os.path.join(work, name), os.path.join(STAGING, name))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return STAGING


def save_package(conn, raw, filename):
    """上传：验签、校验、解到 staging。返回 {manifest, staging, precheck}。"""
    if not raw:
        raise UpgradeError("没有收到文件")
    if len(raw) > MAX_PACKAGE:
        raise UpgradeError("升级包不能超过 %d MB" % (MAX_PACKAGE // 1024 // 1024))
    _ensure_dirs()
    ts = time.strftime("%Y%m%d%H%M%S")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename or "upgrade.tar.gz"))[:80]
    if not name.endswith(".tar.gz"):
        name = "upgrade-%s.tar.gz" % ts
    path = os.path.join(INCOMING, "%s-%s" % (ts, name))
    with open(path, "wb") as f:
        f.write(raw)
    try:
        os.chmod(path, 0o600)
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                mf, sig, names = _read_manifest(tf)
        except tarfile.TarError:
            raise UpgradeError("升级包不是有效的 tar.gz 文件")
        allow = bool(load_settings(conn).get("allow_unsigned"))
        man = validate_manifest(mf, sig, names, allow)
        _extract_verified(raw, man)
    except (UpgradeError, tarfile.TarError, OSError) as e:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise UpgradeError(str(e))
    # 只保留最近 5 个包
    try:
        old = sorted(os.listdir(INCOMING))
        for n in old[:-KEEP_PACKAGES]:
            os.unlink(os.path.join(INCOMING, n))
    except OSError:
        pass
    pre = precheck(man)
    _write_status({"state": "verified", "to": man["version"], "from": mdb.VERSION,
                   "package": os.path.basename(path), "at": int(time.time()),
                   "message": "升级包已校验，可应用", "signature": "ok",
                   "notes": str(man.get("notes") or "")[:4000]})
    return {"manifest": {k: man.get(k) for k in ("version", "line", "min_from", "created_at", "notes")},
            "package": os.path.basename(path), "precheck": pre,
            "file_count": len(man["files"])}


def precheck(man):
    """应用前检查：目录可写、Python 版本、磁盘空间、服务是否存在。"""
    out = {"ok": True, "items": []}
    def add(ok, text):
        out["items"].append({"ok": bool(ok), "text": text})
        if not ok:
            out["ok"] = False
    add(os.access(mdb.BASE_DIR, os.W_OK), "安装目录可写：%s" % mdb.BASE_DIR)
    py = "%d.%d" % (sys.version_info[0], sys.version_info[1])
    add(sys.version_info >= (3, 6), "Python 版本 %s（需要 3.6+）" % py)
    add(os.path.isdir(os.path.join(mdb.BASE_DIR, "static")), "静态资源目录存在")
    add(_systemctl_units() != [], "找到 systemd 服务（否则需手动重启）")
    try:
        st = os.statvfs(ROOT)
        free = st.f_bavail * st.f_frsize
        add(free > 100 * 1024 * 1024, "升级分区剩余空间 %.0f MB" % (free / 1024.0 / 1024.0))
    except OSError:
        add(True, "磁盘空间检查跳过")
    return out


# ------------------------------------------------------------------ 应用与回滚
def _systemctl_units():
    """本安装目录对应的 monitor*-webapp / -collector 单元名。"""
    out = []
    d = "/etc/systemd/system"
    try:
        names = os.listdir(d)
    except OSError:
        return out
    base = os.path.realpath(mdb.BASE_DIR)
    for n in names:
        if not re.match(r"^(monitor|opspulse)[\w.-]*-(webapp|collector)\.service$", n):
            continue
        try:
            with open(os.path.join(d, n), encoding="utf-8", errors="replace") as f:
                body = f.read()
        except OSError:
            continue
        if base in body or os.path.basename(base) in body:
            out.append(n[: -len(".service")])
    return sorted(out)


def _install_script():
    for p in (os.path.join(mdb.BASE_DIR, "deploy", "install.sh"),
              os.path.join(os.path.dirname(os.path.realpath(__file__)), "deploy", "install.sh")):
        if os.path.isfile(p):
            return p
    return ""


def _spawn(cmd, logpath):
    """在独立 systemd 临时单元里执行，webapp 重启不会打断它。"""
    _ensure_dirs()
    try:
        os.chmod(logpath, 0o600)
    except OSError:
        pass
    unit = "monitor-upgrade-%d" % int(time.time())
    if shutil.which("systemd-run"):
        p = subprocess.run(["systemd-run", "--unit=" + unit, "--collect", "--quiet", "--same-dir",
                            "bash", "-lc", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode == 0:
            return True
    with open(logpath, "ab") as log:
        subprocess.Popen(["bash", "-lc", cmd], stdout=log, stderr=subprocess.STDOUT,
                         start_new_session=True, cwd=mdb.BASE_DIR)
    return True


def _backup_db():
    """用 SQLite 的在线备份接口（WAL 下也一致），返回备份文件路径。"""
    ts = time.strftime("%Y%m%d%H%M%S")
    bdir = os.path.join(mdb.BASE_DIR, "backups")
    if not os.path.isdir(bdir):
        os.makedirs(bdir)
    dst = os.path.join(bdir, "db-%s.sqlite" % ts)
    import sqlite3
    src = sqlite3.connect(mdb.DB_PATH, timeout=20)
    out = sqlite3.connect(dst)
    try:
        src.backup(out)
    finally:
        out.close()
        src.close()
    os.chmod(dst, 0o600)
    return dst


def _runner_python():
    return shutil.which("python3") or sys.executable


def apply(conn, username):
    """把 staging 交给安装脚本执行。返回状态字典（真正的执行在后台）。"""
    if not os.path.isdir(STAGING) or not os.path.isfile(os.path.join(STAGING, "webapp.py")):
        raise UpgradeError("没有已校验的升级包，请先上传")
    new = _source_version(os.path.join(STAGING, "monitor_db.py"))
    st = read_status() or {}
    if st.get("state") == "running":
        raise UpgradeError("已有升级正在执行，请等待完成")
    _ensure_dirs()
    try:
        db_backup = _backup_db()
    except Exception as e:                       # 数据库不能备份时不允许升级
        raise UpgradeError("数据库备份失败，已取消升级：%s" % e)
    ts = time.strftime("%Y%m%d%H%M%S")
    logpath = os.path.join(ROOT, "apply-%s.log" % ts)
    inst = _install_script()
    old = mdb.VERSION
    status_obj = {"state": "running", "from": old, "to": new, "started": int(time.time()),
                  "by": username, "log": os.path.basename(logpath), "db_backup": os.path.basename(db_backup),
                  "message": "正在执行安装脚本，服务会短暂重启"}
    _write_status(status_obj)
    if inst:
        main = 'bash "%s" --upgrade --dir "%s" --source "%s" -y' % (inst, mdb.BASE_DIR, STAGING)
    else:
        main = 'bash "%s"' % _fallback_script(ts)
    finish = _write_finish_script(ts)
    script = "\n".join([
        "#!/bin/sh",
        "sleep 3",
        'echo "== %s upgrade start: %s -> %s" >> "%s"' % (ts, old, new, logpath),
        '%s >> "%s" 2>&1; rc=$?' % (main, logpath),
        'echo "== install rc=$rc" >> "%s"' % logpath,
        '"%s" "%s" "$rc" >> "%s" 2>&1' % (_runner_python(), finish, logpath),
        ""])
    spath = os.path.join(ROOT, "apply-%s.sh" % ts)
    with open(spath, "w") as f:
        f.write(script)
    os.chmod(spath, 0o700)
    _spawn('sh "%s"' % spath, logpath)
    _history_add({"action": "apply", "from": old, "to": new, "by": username,
                  "at": int(time.time()), "db_backup": os.path.basename(db_backup)})
    return status_obj


def _write_finish_script(ts):
    """安装脚本退出后写 status.json 的小工具（放在 upgrades 目录，随升级保留）。"""
    p = os.path.join(ROOT, "finish-%s.py" % ts)
    body = '''# -*- coding: utf-8 -*-
import json, os, re, sys
base, status_file = %r, %r
rc = int(sys.argv[1]) if len(sys.argv) > 1 else 1
try:
    src = open(os.path.join(base, "monitor_db.py")).read()
    now = re.search(r'VERSION = "([^"]+)"', src).group(1)
except Exception:
    now = ""
status = {}
try:
    status = json.load(open(status_file))
except Exception:
    pass
status.update({"state": "done" if rc == 0 else "failed", "finished": int(__import__("time").time()),
               "now": now, "rc": rc,
               "message": "升级完成" if rc == 0 else "安装脚本返回 %%d，请查看日志" %% rc})
json.dump(status, open(status_file, "w"), ensure_ascii=False, indent=2)
''' % (mdb.BASE_DIR, STATUS_FILE)
    with open(p, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(p, 0o700)
    return p


def _source_version(path):
    try:
        with open(path, encoding="utf-8") as f:
            m = re.search(r'VERSION = "([^"]+)"', f.read())
        return m.group(1) if m else ""
    except OSError:
        return ""


def _fallback_script(ts):
    """安装目录里没有 deploy/install.sh 时的最小升级脚本：备份代码 → 复制 → 重启服务。"""
    bdir = os.path.join(mdb.BASE_DIR, "backups")
    if not os.path.isdir(bdir):
        os.makedirs(bdir)
    lines = ["#!/bin/sh", "set -e", 'cd "%s"' % mdb.BASE_DIR,
             '( set -- ./*.py; for d in static i18n tools integrations clouds agent skills docs; do [ -d "$d" ] && set -- "$@" "$d"; done; '
             'tar --exclude=__pycache__ -czf "%s/code-%s.tar.gz" "$@" )' % (bdir, ts),
             'tar -cf - -C "%s" . | tar -xf - -C "%s"' % (STAGING, mdb.BASE_DIR),
             'find "%s" -maxdepth 1 -name "*.py" -exec chmod 644 {} +' % mdb.BASE_DIR]
    units = _systemctl_units()
    if units:
        lines.append("systemctl restart %s" % " ".join(units))
    lines.append("exit 0")
    p = os.path.join(ROOT, "fallback-%s.sh" % ts)
    with open(p, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(p, 0o700)
    return p


def rollback(conn, username, name, db_name=""):
    """用代码备份（可选同时用数据库备份）回到升级前。"""
    bdir = os.path.join(mdb.BASE_DIR, "backups")
    name = os.path.basename(str(name or ""))
    if not re.match(r"^code-[0-9]{8,14}\.tar\.gz$", name):
        raise UpgradeError("请选择代码备份文件")
    db_name = os.path.basename(str(db_name or ""))
    if db_name and not re.match(r"^db-[0-9]{8,14}\.sqlite$", db_name):
        raise UpgradeError("请选择数据库备份文件")
    path = os.path.join(bdir, name)
    if not os.path.isfile(path):
        raise UpgradeError("备份不存在：%s" % name)
    db_path = ""
    if db_name:
        db_path = os.path.join(bdir, db_name)
        if not os.path.isfile(db_path):
            raise UpgradeError("数据库备份不存在：%s" % db_name)
        try:                                     # 覆盖前先把当前数据库再备份一份
            safety = _backup_db()
        except Exception as e:
            raise UpgradeError("回滚前备份当前数据库失败：%s" % e)
    ts = time.strftime("%Y%m%d%H%M%S")
    logpath = os.path.join(ROOT, "rollback-%s.log" % ts)
    status_obj = {"state": "rolling_back", "from": mdb.VERSION, "backup": name,
                  "db_backup": db_name, "db_safety": os.path.basename(safety) if db_name else "",
                  "started": int(time.time()), "by": username, "log": os.path.basename(logpath),
                  "message": "正在恢复备份并重启服务" + ("（含数据库）" if db_name else "")}
    _write_status(status_obj)
    units = _systemctl_units()
    cmd = 'tar -xzf "%s" -C "%s"' % (path, mdb.BASE_DIR)
    if db_path:
        cmd += ' && cp -p "%s" "%s" && rm -f "%s-wal" "%s-shm"' % (db_path, mdb.DB_PATH, mdb.DB_PATH, mdb.DB_PATH)
    if units:
        cmd += " && systemctl restart %s" % " ".join(units)
    cmd += " && true"
    script = '#!/bin/sh\nsleep 3\necho "== rollback %s start" >> "%s"\n%s >> "%s" 2>&1; rc=$?\necho "== rollback rc=$rc" >> "%s"\n' % (
        ts, logpath, cmd, logpath, logpath)
    spath = os.path.join(ROOT, "rollback-%s.sh" % ts)
    with open(spath, "w") as f:
        f.write(script)
    os.chmod(spath, 0o700)
    _spawn('sh "%s"' % spath, logpath)
    _history_add({"action": "rollback", "backup": name, "db_backup": db_name, "by": username,
                  "at": int(time.time())})
    return status_obj


def log_tail(lines=300):
    st = read_status() or {}
    name = os.path.basename(str(st.get("log") or ""))
    if not name:
        return {"text": "", "state": st.get("state")}
    p = os.path.join(ROOT, name)
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            text = f.read()
        return {"text": "\n".join(text.splitlines()[-int(lines):]), "state": st.get("state"),
                "file": name}
    except OSError:
        return {"text": "", "state": st.get("state"), "file": name}


def _ver_tuple(v):
    out = []
    for part in re.split(r"[.+-]", str(v or "")):
        if part.isdigit():
            out.append(int(part))
        else:
            break
    return tuple(out or [0])


def _http_get(url, limit, timeout=20):
    """只允许 https（测试环境可用 127.0.0.1 或 MONITOR_UPGRADE_ALLOW_HTTP=1）。"""
    url = str(url or "").strip()
    ok_http = re.match(r"^http://(127\.0\.0\.1|localhost)(:\d+)?/", url) or \
        os.environ.get("MONITOR_UPGRADE_ALLOW_HTTP") == "1"
    if not url.startswith("https://") and not ok_http:
        raise UpgradeError("在线升级地址必须是 https://")
    req = urllib.request.Request(url, headers={"User-Agent": "monitor-upgrade/%s" % mdb.VERSION})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(limit + 1)
    except Exception as e:
        raise UpgradeError("获取在线升级信息失败：%s" % str(e)[:200])
    if len(data) > limit:
        raise UpgradeError("在线升级响应过大")
    return data


def online_check(conn):
    """在线检查：拉取并验签 latest.json，只报告新版本，不自动安装。"""
    cfg = load_settings(conn)
    if not cfg.get("online_enabled") or not cfg.get("online_url"):
        return {"enabled": False, "message": "在线升级未启用（离线包升级可正常使用）"}
    base = str(cfg["online_url"]).rstrip("/")
    raw = _http_get(base + "/latest.json", 64 * 1024)
    try:
        feed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise UpgradeError("latest.json 不是合法的 JSON")
    rel = {"version": str(feed.get("version") or ""), "url": str(feed.get("url") or ""),
           "sha256": str(feed.get("sha256") or ""), "line": str(feed.get("line") or "any"),
           "notes": str(feed.get("notes") or "")[:2000]}
    if not VER_RE.match(rel["version"]) or not re.match(r"^[0-9a-f]{64}$", rel["sha256"]) or not rel["url"]:
        raise UpgradeError("在线升级信息不完整或格式不正确")
    if rel["line"] not in ("any", product_line()):
        raise UpgradeError("在线版本属于“%s”产品线，当前是“%s”" % (rel["line"], product_line()))
    try:
        sig = base64.b64decode(str(feed.get("sig") or ""))
    except (binascii.Error, ValueError):
        raise UpgradeError("在线升级签名格式不正确")
    payload = json.dumps(rel, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if verify_any(feed_pems(), payload, sig) < 0:
        raise UpgradeError("在线升级信息签名校验失败")
    if not rel["url"].startswith("http"):
        rel["url"] = base + "/" + rel["url"].lstrip("/")
    newer = _ver_tuple(rel["version"]) > _ver_tuple(mdb.VERSION)
    return {"enabled": True, "current": mdb.VERSION, "latest": rel["version"], "newer": newer,
            "line": rel["line"], "notes": rel["notes"], "url": rel["url"], "sha256": rel["sha256"],
            "message": ("发现新版本 %s" % rel["version"]) if newer else "已是最新版本（%s）" % mdb.VERSION}


def download_online(conn):
    """下载并校验在线升级包；安装仍需管理员在页面确认。"""
    info = online_check(conn)
    if not info.get("enabled"):
        raise UpgradeError(info.get("message") or "在线升级未启用")
    if not info.get("newer"):
        raise UpgradeError("已经是最新版本")
    raw = _http_get(info["url"], MAX_PACKAGE, timeout=120)
    if hashlib.sha256(raw).hexdigest() != info["sha256"]:
        raise UpgradeError("下载的升级包 sha256 与 latest.json 不一致")
    fname = os.path.basename(urlsplit(info["url"]).path) or "online-%s.tar.gz" % info["latest"]
    out = save_package(conn, raw, fname)
    out["online"] = True
    return out
