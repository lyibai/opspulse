"""v2.17 SAML 2.0 service provider (SP-initiated, HTTP-Redirect request, HTTP-POST response).

Standard library only. The security-critical part is the XML signature check, so it is deliberately strict:
- no DOCTYPE (no entity tricks), exactly one Assertion and it must be a direct child of the Response root,
  every ID attribute in the document is unique, the signature must sit inside the element it signs and that
  element must be the Response root or that one Assertion - the data is then read from that very node
  (protects against XML signature wrapping);
- exclusive canonicalisation 1.0 (with or without an InclusiveNamespaces prefix list), RSA-SHA256/SHA-1/SHA-512;
- the key comes from the IdP certificate configured by the administrator, never from the message;
- Issuer, Audience, Recipient, InResponseTo, NotBefore / NotOnOrAfter (3 minutes skew) and one-time use.
Encrypted assertions are not supported (turn assertion encryption off at the IdP).
"""
import base64
import calendar
import hashlib
import re
import secrets
import threading
import time
import urllib.parse
import zlib
from xml.dom import minidom

import sso

NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_XMLNS = "http://www.w3.org/2000/xmlns/"
NS_XML = "http://www.w3.org/XML/1998/namespace"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
EXC_C14N_C = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
SIG_ALGS = {"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": "sha256",
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1": "sha1",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": "sha512"}
DIGEST_ALGS = {"http://www.w3.org/2001/04/xmlenc#sha256": "sha256", "http://www.w3.org/2000/09/xmldsig#sha1": "sha1",
               "http://www.w3.org/2001/04/xmlenc#sha512": "sha512"}
DIGEST_INFO = {"sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
               "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
               "sha512": bytes.fromhex("3051300d060960864801650304020305000440")}
SKEW = 180
EMAIL_ATTRS = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "email", "mail", "Email",
               "urn:oid:0.9.2342.19200300.100.1.3", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
NAME_ATTRS = ("http://schemas.microsoft.com/identity/claims/displayname", "displayName", "name",
              "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241")

_SEEN, _SEEN_LOCK = {}, threading.Lock()


class SAMLError(sso.SSOError):
    pass


# ------------------------------------------------------------------ SP side
def sp_entity_id(c, base):
    return c.get("sp_entity_id") or base + "/api/saml/metadata"


def acs_url(base):
    return base + "/api/saml/acs"


def metadata(c, base):
    eid, acs = sp_entity_id(c, base), acs_url(base)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<md:EntityDescriptor xmlns:md="%s" entityID="%s">'
            '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
            'protocolSupportEnumeration="%s">'
            '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>'
            '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s" index="0" isDefault="true"/>'
            '</md:SPSSODescriptor></md:EntityDescriptor>\n') % (NS_MD, _attr(eid), NS_SAMLP, _attr(acs))


def _attr(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")


def authn_request_url(c, base, relay_state, request_id):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    xml = ('<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" '
           'Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
           '<saml:Issuer>%s</saml:Issuer>'
           '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" AllowCreate="true"/>'
           '</samlp:AuthnRequest>') % (NS_SAMLP, NS_SAML, request_id, now, _attr(c["idp_sso_url"]), _attr(acs_url(base)),
                                       _attr(sp_entity_id(c, base)))
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = co.compress(xml.encode()) + co.flush()
    q = urllib.parse.urlencode({"SAMLRequest": base64.b64encode(raw).decode(), "RelayState": relay_state})
    return c["idp_sso_url"] + ("&" if "?" in c["idp_sso_url"] else "?") + q


def new_request_id():
    return "_" + secrets.token_hex(20)


# ------------------------------------------------------------------ IdP metadata / certificate
def parse_idp_metadata(text):
    doc = _parse(text)
    ed = [e for e in _all(doc.documentElement, NS_MD, "EntityDescriptor")] or [doc.documentElement]
    ed = ed[0]
    out = {"idp_entity_id": ed.getAttribute("entityID"), "idp_sso_url": "", "idp_cert": ""}
    for idp in _all(ed, NS_MD, "IDPSSODescriptor"):
        for s in _all(idp, NS_MD, "SingleSignOnService"):
            if s.getAttribute("Binding").endswith("HTTP-Redirect"):
                out["idp_sso_url"] = s.getAttribute("Location")
        certs = []
        for kd in _all(idp, NS_MD, "KeyDescriptor"):
            if kd.getAttribute("use") in ("", "signing"):
                for x in _all(kd, NS_DS, "X509Certificate"):
                    certs.append(_pem(_text(x)))
        out["idp_cert"] = "\n".join(dict.fromkeys(certs))
    if not out["idp_entity_id"] or not out["idp_sso_url"] or not out["idp_cert"]:
        raise SAMLError("元数据里没有找到 entityID、HTTP-Redirect 登录地址或签名证书")
    return out


def _pem(b64):
    b = "".join(b64.split())
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE-----"


def cert_keys(text):
    """All RSA public keys in the configured certificate(s) (several are allowed during IdP certificate rollover)."""
    keys = []
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text or "", re.S)
    if not blocks and (text or "").strip():
        blocks = [text]
    for blk in blocks:
        der = base64.b64decode("".join(blk.split()))
        keys.append(_cert_rsa(der))
    if not keys:
        raise SAMLError("没有可用的 IdP 证书")
    return keys


def _cert_rsa(b):
    _, s, e = sso._der(b)
    tbs = sso._children(b, s, e)[0]
    kids = sso._children(b, tbs[1], tbs[2])
    i = 1 if kids[0][0] == 0xA0 else 0                     # [0] version is optional
    spki = kids[i + 5]
    alg, bits = sso._children(b, spki[1], spki[2])
    if b[sso._children(b, alg[1], alg[2])[0][1]:sso._children(b, alg[1], alg[2])[0][2]] != sso.OID_RSA:
        raise SAMLError("只支持 RSA 签名证书")
    inner = b[bits[1] + 1:bits[2]]
    _, s2, e2 = sso._der(inner)
    k = sso._children(inner, s2, e2)
    return {"n": sso._int(inner, k[0]), "e": sso._int(inner, k[1])}


# ------------------------------------------------------------------ XML helpers
def _parse(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise SAMLError("SAML 响应包含不允许的 DOCTYPE")
    try:
        return minidom.parseString(text.encode("utf-8"))
    except Exception:
        raise SAMLError("SAML 响应不是有效的 XML")


def _all(node, ns, local):
    return [e for e in node.getElementsByTagNameNS(ns, local)]


def _kids(node, ns=None, local=None):
    return [e for e in node.childNodes if e.nodeType == e.ELEMENT_NODE and
            (ns is None or (e.namespaceURI == ns and e.localName == local))]


def _one(node, ns, local, what):
    k = _kids(node, ns, local)
    if len(k) != 1:
        raise SAMLError("SAML 响应缺少或重复了 %s" % what)
    return k[0]


def _text(node):
    return "".join(t.data for t in node.childNodes if t.nodeType in (t.TEXT_NODE, t.CDATA_SECTION_NODE)).strip()


def _ts(s):
    s = str(s).strip()
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s)
    if not m:
        raise SAMLError("SAML 时间格式无效")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))


# ------------------------------------------------------------------ exclusive XML canonicalisation 1.0
def _esc_text(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _esc_attr(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
            .replace("\t", "&#x9;").replace("\n", "&#xA;").replace("\r", "&#xD;"))


def _in_scope(node, prefix):
    """Namespace URI bound to prefix at node in the whole document ('' prefix = default namespace)."""
    name = "xmlns:" + prefix if prefix else "xmlns"
    n = node
    while n is not None and n.nodeType == n.ELEMENT_NODE:
        if n.hasAttribute(name):
            return n.getAttribute(name)
        n = n.parentNode
    return None


def c14n(node, inclusive=(), skip=None, comments=False):
    out = []
    _c14n_el(node, out, {"": ""}, set(inclusive), skip, comments)
    return "".join(out).encode("utf-8")


def _c14n_el(el, out, rendered, inclusive, skip, comments):
    prefix = el.prefix or ""
    used = {prefix: el.namespaceURI or ""}
    attrs = []
    for i in range(el.attributes.length):
        a = el.attributes.item(i)
        if a.namespaceURI == NS_XMLNS or a.name == "xmlns" or a.name.startswith("xmlns:"):
            continue
        if a.prefix and a.prefix != "xml":
            used[a.prefix] = a.namespaceURI
        attrs.append(a)
    for p in inclusive:
        p = "" if p == "#default" else p
        if p not in used:
            uri = _in_scope(el, p)
            if uri is not None:
                used[p] = uri
    decls = []
    new = dict(rendered)
    for p, uri in used.items():
        if p == "xml":
            continue
        if rendered.get(p) != uri:
            if p == "" and uri == "" and rendered.get("", "") == "":
                continue
            decls.append((p, uri))
            new[p] = uri
    decls.sort(key=lambda d: d[0])
    attrs.sort(key=lambda a: ((a.namespaceURI or "") if a.prefix else "", a.localName or a.name))
    out.append("<" + el.tagName)
    for p, uri in decls:
        out.append(' xmlns%s="%s"' % ((":" + p) if p else "", _esc_attr(uri)))
    for a in attrs:
        out.append(' %s="%s"' % (a.name, _esc_attr(a.value)))
    out.append(">")
    for ch in el.childNodes:
        if ch is skip:
            continue
        t = ch.nodeType
        if t == ch.ELEMENT_NODE:
            _c14n_el(ch, out, new, inclusive, skip, comments)
        elif t in (ch.TEXT_NODE, ch.CDATA_SECTION_NODE):
            out.append(_esc_text(ch.data))
        elif t == ch.COMMENT_NODE and comments:
            out.append("<!--%s-->" % ch.data)
        elif t == ch.PROCESSING_INSTRUCTION_NODE:
            out.append("<?%s%s?>" % (ch.target, (" " + ch.data) if ch.data else ""))
    out.append("</%s>" % el.tagName)


# ------------------------------------------------------------------ signature check
def _verify_rsa(keys, alg, data, sig):
    h = getattr(hashlib, alg)(data).digest()
    t = DIGEST_INFO[alg] + h
    for k in keys:
        n = (k["n"].bit_length() + 7) // 8
        if len(sig) != n:
            continue
        em = pow(int.from_bytes(sig, "big"), k["e"], k["n"]).to_bytes(n, "big")
        if em == b"\x00\x01" + b"\xff" * (n - len(t) - 3) + b"\x00" + t:
            return True
    return False


def _transforms(ref):
    tr = _kids(ref, NS_DS, "Transforms")
    algs, incl = [], ()
    if tr:
        for t in _kids(tr[0], NS_DS, "Transform"):
            algs.append(t.getAttribute("Algorithm"))
            for inc in t.childNodes:
                if inc.nodeType == inc.ELEMENT_NODE and inc.localName == "InclusiveNamespaces":
                    incl = tuple(inc.getAttribute("PrefixList").split())
    return algs, incl


def check_signature(sig, signed, keys):
    """sig = the ds:Signature element (a direct child of `signed`); raises unless it is valid for `signed`."""
    si = _one(sig, NS_DS, "SignedInfo", "SignedInfo")
    cm = _one(si, NS_DS, "CanonicalizationMethod", "CanonicalizationMethod").getAttribute("Algorithm")
    sm = _one(si, NS_DS, "SignatureMethod", "SignatureMethod").getAttribute("Algorithm")
    if cm not in (EXC_C14N, EXC_C14N_C) or sm not in SIG_ALGS:
        raise SAMLError("不支持的签名算法：%s / %s" % (cm, sm))
    refs = _kids(si, NS_DS, "Reference")
    if len(refs) != 1:
        raise SAMLError("签名必须只引用一个元素")
    ref = refs[0]
    if ref.getAttribute("URI") != "#" + signed.getAttribute("ID") or not signed.getAttribute("ID"):
        raise SAMLError("签名引用的不是被签名的元素")
    algs, incl = _transforms(ref)
    if not algs or algs[0] != ENVELOPED or any(a not in (ENVELOPED, EXC_C14N, EXC_C14N_C) for a in algs) or len(algs) > 2:
        raise SAMLError("不支持的签名转换")
    dm = _one(ref, NS_DS, "DigestMethod", "DigestMethod").getAttribute("Algorithm")
    if dm not in DIGEST_ALGS:
        raise SAMLError("不支持的摘要算法")
    digest = base64.b64decode(_text(_one(ref, NS_DS, "DigestValue", "DigestValue")))
    data = c14n(signed, incl, skip=sig, comments=EXC_C14N_C in algs)
    if getattr(hashlib, DIGEST_ALGS[dm])(data).digest() != digest:
        raise SAMLError("SAML 签名校验失败（内容被修改）")
    si_incl = ()
    for inc in _one(si, NS_DS, "CanonicalizationMethod", "CanonicalizationMethod").childNodes:
        if inc.nodeType == inc.ELEMENT_NODE and inc.localName == "InclusiveNamespaces":
            si_incl = tuple(inc.getAttribute("PrefixList").split())
    sv = base64.b64decode("".join(_text(_one(sig, NS_DS, "SignatureValue", "SignatureValue")).split()))
    if not _verify_rsa(keys, SIG_ALGS[sm], c14n(si, si_incl, comments=cm == EXC_C14N_C), sv):
        raise SAMLError("SAML 签名校验失败（证书不匹配）")


# ------------------------------------------------------------------ response processing
def process_response(c, base, saml_response_b64, expected_request_id):
    try:
        xml = base64.b64decode(saml_response_b64)
    except Exception:
        raise SAMLError("SAML 响应编码无效")
    doc = _parse(xml)
    root = doc.documentElement
    if root.namespaceURI != NS_SAMLP or root.localName != "Response":
        raise SAMLError("不是 SAML Response")
    ids = [e.getAttribute("ID") for e in root.getElementsByTagName("*") if e.hasAttribute("ID")]
    ids.append(root.getAttribute("ID"))
    if len(ids) != len(set(ids)):
        raise SAMLError("SAML 响应里有重复的 ID")
    if _all(root, NS_SAML, "EncryptedAssertion"):
        raise SAMLError("暂不支持加密断言，请在 IdP 上关闭断言加密")
    if len(_all(root, NS_SAML, "Assertion")) != 1:
        raise SAMLError("SAML 响应必须只包含一个断言")
    assertion = _one(root, NS_SAML, "Assertion", "Assertion")       # direct child of the root only
    keys = cert_keys(c["idp_cert"])
    signed_ok = False
    for holder in (root, assertion):
        sigs = _kids(holder, NS_DS, "Signature")
        if len(sigs) > 1:
            raise SAMLError("签名重复")
        if sigs:
            check_signature(sigs[0], holder, keys)
            signed_ok = True
    if not signed_ok:
        raise SAMLError("SAML 响应没有签名（请在 IdP 上开启断言签名）")
    status = _one(root, NS_SAMLP, "Status", "Status")
    code = _one(status, NS_SAMLP, "StatusCode", "StatusCode").getAttribute("Value")
    if not code.endswith(":Success"):
        raise SAMLError("IdP 拒绝了登录：%s" % code.rsplit(":", 1)[-1])
    if root.getAttribute("InResponseTo") and root.getAttribute("InResponseTo") != expected_request_id:
        raise SAMLError("SAML 响应与本次登录请求不匹配")
    if root.getAttribute("Destination") and root.getAttribute("Destination") != acs_url(base):
        raise SAMLError("SAML 响应的目标地址不是本站")
    now = time.time()
    issuer = _text(_one(assertion, NS_SAML, "Issuer", "Issuer"))
    if issuer != c["idp_entity_id"]:
        raise SAMLError("断言签发方与配置的 IdP 标识不符")
    subj = _one(assertion, NS_SAML, "Subject", "Subject")
    name_id = _text(_one(subj, NS_SAML, "NameID", "NameID"))
    if not name_id:
        raise SAMLError("断言里没有用户标识（NameID）")
    ok_conf = False
    for sc in _kids(subj, NS_SAML, "SubjectConfirmation"):
        if not sc.getAttribute("Method").endswith(":bearer"):
            continue
        for d in _kids(sc, NS_SAML, "SubjectConfirmationData"):
            if d.getAttribute("Recipient") != acs_url(base):
                continue
            if d.getAttribute("InResponseTo") != expected_request_id:
                continue
            if not d.getAttribute("NotOnOrAfter") or _ts(d.getAttribute("NotOnOrAfter")) + SKEW < now:
                continue
            ok_conf = True
    if not ok_conf:
        raise SAMLError("断言的接收方、请求编号或有效期校验失败")
    cond = _one(assertion, NS_SAML, "Conditions", "Conditions")
    if cond.getAttribute("NotBefore") and _ts(cond.getAttribute("NotBefore")) - SKEW > now:
        raise SAMLError("断言尚未生效（请检查服务器时间）")
    if cond.getAttribute("NotOnOrAfter") and _ts(cond.getAttribute("NotOnOrAfter")) + SKEW < now:
        raise SAMLError("断言已过期")
    auds = [_text(a) for ar in _kids(cond, NS_SAML, "AudienceRestriction") for a in _kids(ar, NS_SAML, "Audience")]
    if sp_entity_id(c, base) not in auds:
        raise SAMLError("断言的受众不是本站（请核对 SP 标识）")
    aid = assertion.getAttribute("ID")
    with _SEEN_LOCK:
        for k in [k for k, v in _SEEN.items() if v < now]:
            _SEEN.pop(k, None)
        if aid in _SEEN:
            raise SAMLError("这个断言已经使用过")
        _SEEN[aid] = now + 600
    attrs = {}
    for st in _kids(assertion, NS_SAML, "AttributeStatement"):
        for a in _kids(st, NS_SAML, "Attribute"):
            vals = [_text(v) for v in _kids(a, NS_SAML, "AttributeValue")]
            if vals:
                attrs[a.getAttribute("Name")] = vals
                if a.getAttribute("FriendlyName"):
                    attrs.setdefault(a.getAttribute("FriendlyName"), vals)
    want = [c.get("email_attr")] if c.get("email_attr") else []
    email = next((attrs[k][0] for k in want + list(EMAIL_ATTRS) if k in attrs), "")
    if not email and "@" in name_id:
        email = name_id
    name = next((attrs[k][0] for k in NAME_ATTRS if k in attrs), "") or email or name_id
    return {"subjects": [name_id], "email": email, "email_verified": bool(email), "name": name}
