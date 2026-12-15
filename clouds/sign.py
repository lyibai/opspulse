# -*- coding: utf-8 -*-
"""Request signing for the cloud adapters (Python 3.6 standard library only).

  aliyun_rpc     Alibaba Cloud RPC style (HMAC-SHA1, SignatureVersion 1.0)
  tc3            Tencent Cloud TC3-HMAC-SHA256
  bce            Baidu AI Cloud bce-auth-v1
  sigv4          AWS Signature Version 4 (also Volcengine, algorithm name "HMAC-SHA256")
  oci            Oracle Cloud HTTP signature (RSA-SHA256), PEM private key (PKCS#1 / unencrypted PKCS#8)

Each function takes the secret values only for the duration of the call and returns headers / query strings; nothing
here logs, stores or returns a secret.
"""
import base64
import datetime
import hashlib
import hmac
import re
import time
import uuid
from urllib.parse import quote


def _q(s, safe="-_.~"):
    return quote(str(s), safe=safe)


def _h(key, msg, hexout=False, algo=hashlib.sha256):
    d = hmac.new(key if isinstance(key, bytes) else key.encode("utf-8"), msg.encode("utf-8"), algo)
    return d.hexdigest() if hexout else d.digest()


def sha256hex(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ Alibaba Cloud
def aliyun_rpc(params, key_id, secret, method="GET", now=None, nonce=None):
    """Signed query string for an RPC-style OpenAPI call (params include Action and Version)."""
    p = {"Format": "JSON"}
    p.update(params)
    p.update({"AccessKeyId": key_id, "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0",
              "SignatureNonce": nonce or uuid.uuid4().hex,
              "Timestamp": (now or datetime.datetime.utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")})
    canon = "&".join("%s=%s" % (_q(k), _q(p[k])) for k in sorted(p))
    sts = "%s&%s&%s" % (method, _q("/"), _q(canon))
    sig = base64.b64encode(_h(secret + "&", sts, algo=hashlib.sha1)).decode("ascii")
    return canon + "&Signature=" + _q(sig)


# ------------------------------------------------------------------ Tencent Cloud
def tc3(service, host, action, version, region, payload, secret_id, secret_key, ts=None):
    """Headers for a TC3-HMAC-SHA256 POST (JSON payload as bytes)."""
    ts = int(ts or time.time())                       # epoch seconds; never a naive datetime (local time zone)
    date = datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
    ctype = "application/json; charset=utf-8"
    canonical = "POST\n/\n\ncontent-type:%s\nhost:%s\n\ncontent-type;host\n%s" % (ctype, host, sha256hex(payload))
    scope = "%s/%s/tc3_request" % (date, service)
    sts = "TC3-HMAC-SHA256\n%d\n%s\n%s" % (ts, scope, sha256hex(canonical))
    k = _h(_h(_h(("TC3" + secret_key).encode("utf-8"), date), service), "tc3_request")
    sig = hmac.new(k, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    h = {"Content-Type": ctype, "Host": host, "X-TC-Action": action, "X-TC-Version": version, "X-TC-Timestamp": str(ts),
         "Authorization": "TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=content-type;host, Signature=%s" % (secret_id, scope, sig)}
    if region:
        h["X-TC-Region"] = region
    return h


# ------------------------------------------------------------------ Baidu AI Cloud
def bce(method, host, path, query, ak, sk, now=None, expire=1800, body=b""):
    """Headers for bce-auth-v1 (signs host and x-bce-date)."""
    t = (now or datetime.datetime.utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")
    prefix = "bce-auth-v1/%s/%s/%d" % (ak, t, expire)
    skey = _h(sk, prefix, hexout=True)
    cq = "&".join("%s=%s" % (_q(k), _q(v)) for k, v in sorted((query or {}).items()))
    headers = {"host": host, "x-bce-date": t}
    if body:
        headers["x-bce-content-sha256"] = sha256hex(body)
    ch = "\n".join("%s:%s" % (_q(k.lower()), _q(str(v).strip())) for k, v in sorted(headers.items()))
    canonical = "%s\n%s\n%s\n%s" % (method.upper(), _q(path, safe="/-_.~"), cq, ch)
    sig = _h(skey, canonical, hexout=True)
    out = {"Host": host, "x-bce-date": t, "Authorization": "%s/%s/%s" % (prefix, ";".join(sorted(headers)), sig)}
    if body:
        out["x-bce-content-sha256"] = headers["x-bce-content-sha256"]
    return out


# ------------------------------------------------------------------ AWS SigV4 / Volcengine
def sigv4(method, host, path, query, body, region, service, key_id, secret, token=None, extra=None, now=None,
          algo="AWS4-HMAC-SHA256", prefix="AWS4", term="aws4_request", date_header="X-Amz-Date",
          sha_header="X-Amz-Content-Sha256", token_header="X-Amz-Security-Token"):
    """Headers for a SigV4-style request. Volcengine: algo="HMAC-SHA256", prefix="", term="request",
    date_header="X-Date", sha_header="X-Content-Sha256"."""
    t = now or datetime.datetime.utcnow()
    amzdate, date = t.strftime("%Y%m%dT%H%M%SZ"), t.strftime("%Y%m%d")
    body = body or b""
    ph = sha256hex(body)
    headers = {"host": host, date_header.lower(): amzdate}
    if sha_header:
        headers[sha_header.lower()] = ph
    if token:
        headers[token_header.lower()] = token
    for k, v in (extra or {}).items():
        headers[k.lower()] = v
    signed = ";".join(sorted(headers))
    cq = "&".join("%s=%s" % (_q(k), _q(v)) for k, v in sorted((query or {}).items()))
    ch = "".join("%s:%s\n" % (k, re.sub(r"\s+", " ", str(headers[k]).strip())) for k in sorted(headers))
    canonical = "\n".join([method.upper(), _q(path, safe="/-_.~"), cq, ch, signed, ph])
    scope = "%s/%s/%s/%s" % (date, region, service, term)
    sts = "\n".join([algo, amzdate, scope, sha256hex(canonical)])
    k = _h(_h(_h(_h((prefix + secret).encode("utf-8"), date), region), service), term)
    sig = hmac.new(k, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {k2: v for k2, v in headers.items() if k2 != "host"}
    out["Authorization"] = "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (algo, key_id, scope, signed, sig)
    return out


def volc(method, host, path, query, body, region, service, key_id, secret, now=None):
    return sigv4(method, host, path, query, body, region, service, key_id, secret, now=now, algo="HMAC-SHA256", prefix="",
                 term="request", date_header="X-Date", sha_header="X-Content-Sha256", token_header="X-Security-Token")


# ------------------------------------------------------------------ Oracle Cloud (RSA)
_DIGEST_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def _der(b, i):
    tag = b[i]
    n = b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, b[i:i + n], i + n


def _seq_items(b):
    out, i = [], 0
    while i < len(b):
        tag, val, i = _der(b, i)
        out.append((tag, val))
    return out


def rsa_key(pem):
    """(n, d) from an unencrypted PKCS#1 or PKCS#8 PEM private key."""
    if "ENCRYPTED" in pem:
        raise ValueError("encrypted private keys are not supported; use an unencrypted key file readable only by the service")
    body = re.sub(r"-----[^-]+-----|\s", "", pem)
    der = base64.b64decode(body)
    tag, seq, _ = _der(der, 0)
    items = _seq_items(seq)
    if len(items) >= 3 and items[1][0] == 0x30 and items[2][0] == 0x04:      # PKCS#8 -> inner PKCS#1
        tag, seq, _ = _der(items[2][1], 0)
        items = _seq_items(seq)
    ints = [int.from_bytes(v, "big") for t, v in items if t == 0x02]
    if len(ints) < 4:
        raise ValueError("not an RSA private key")
    return ints[1], ints[3]


def rsa_sign(message, n, d):
    k = (n.bit_length() + 7) // 8
    h = _DIGEST_SHA256 + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(h) - 3) + b"\x00" + h
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def oci(method, host, path_query, body, key_id, n, d, now=None):
    """Headers for an OCI request (HTTP Signatures draft, rsa-sha256)."""
    date = (now or datetime.datetime.utcnow()).strftime("%a, %d %b %Y %H:%M:%S GMT")
    h = {"date": date, "host": host, "(request-target)": "%s %s" % (method.lower(), path_query)}
    names = ["date", "(request-target)", "host"]
    if method.upper() in ("POST", "PUT", "PATCH"):
        body = body or b""
        h["x-content-sha256"] = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        h["content-type"] = "application/json"
        h["content-length"] = str(len(body))
        names += ["x-content-sha256", "content-type", "content-length"]
    sts = "\n".join("%s: %s" % (k, h[k]) for k in names)
    sig = base64.b64encode(rsa_sign(sts.encode("utf-8"), n, d)).decode("ascii")
    out = {k: v for k, v in h.items() if k not in ("(request-target)", "host")}
    out["Authorization"] = ('Signature version="1",keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"'
                            % (key_id, " ".join(names), sig))
    return out
