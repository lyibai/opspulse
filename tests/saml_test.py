"""SAML signature / validation tests. Signatures are produced by signxml + lxml (test-only dependencies,
pip install signxml) so the platform's own canonicalisation is checked against an independent implementation."""
import base64, os, subprocess, sys, tempfile, time, copy
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lxml import etree
from signxml import XMLSigner, methods
import saml

W = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", W + "/k.pem", "-out", W + "/c.pem",
                "-days", "2", "-subj", "/CN=idp-test"], check=True, capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", W + "/k2.pem", "-out", W + "/c2.pem",
                "-days", "2", "-subj", "/CN=other"], check=True, capture_output=True)
KEY, CERT = open(W + "/k.pem").read(), open(W + "/c.pem").read()
KEY2, CERT2 = open(W + "/k2.pem").read(), open(W + "/c2.pem").read()
BASE = "https://monitor.example.com"
CFG = {"idp_entity_id": "https://sts.example.net/tenant/", "idp_sso_url": "https://login.example.net/saml2",
       "idp_cert": CERT, "sp_entity_id": "", "email_attr": ""}
REQ = "_req123"
T = lambda d: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + d))
P = S = 0
def check(name, ok, info=""):
    global P, S
    P += 1; S += bool(ok); print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %s" % info))

def assertion_xml(style, aid="_a1", name_id="kai@example.com", recipient=None, inresp=REQ, aud=None, nooa=600):
    pfx = "saml:" if style == "prefixed" else ""
    ns = 'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"' if style == "prefixed" else 'xmlns="urn:oasis:names:tc:SAML:2.0:assertion"'
    return ('<{p}Assertion {ns} ID="{aid}" Version="2.0" IssueInstant="{now}">'
            '<{p}Issuer>{iss}</{p}Issuer>'
            '<{p}Subject><{p}NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{nid}</{p}NameID>'
            '<{p}SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            '<{p}SubjectConfirmationData InResponseTo="{ir}" NotOnOrAfter="{nooa}" Recipient="{rcp}"/></{p}SubjectConfirmation></{p}Subject>'
            '<{p}Conditions NotBefore="{nb}" NotOnOrAfter="{nooa}"><{p}AudienceRestriction><{p}Audience>{aud}</{p}Audience></{p}AudienceRestriction></{p}Conditions>'
            '<{p}AttributeStatement><{p}Attribute Name="http://schemas.microsoft.com/identity/claims/displayname">'
            '<{p}AttributeValue>Kai &amp; Co</{p}AttributeValue></{p}Attribute></{p}AttributeStatement>'
            '<{p}AuthnStatement AuthnInstant="{now}"><{p}AuthnContext><{p}AuthnContextClassRef>urn:x</{p}AuthnContextClassRef></{p}AuthnContext></{p}AuthnStatement>'
            '</{p}Assertion>').format(p=pfx, ns=ns, aid=aid, now=T(0), iss=CFG["idp_entity_id"], nid=name_id, ir=inresp,
                                       nooa=T(nooa), rcp=recipient or BASE + "/api/saml/acs", nb=T(-60),
                                       aud=aud or BASE + "/api/saml/metadata")

def response(style="prefixed", sign="assertion", key=KEY, cert=CERT, mutate=None, inclusive=False, **kw):
    a = assertion_xml(style, **kw)
    signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
    if inclusive:
        signer.excise_empty_xmlns_declarations = True
    ael = etree.fromstring(a)
    if sign == "assertion":
        ael = signer.sign(ael, key=key, cert=cert, reference_uri=ael.get("ID"))
    resp = etree.fromstring('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0" '
                            'IssueInstant="%s" Destination="%s/api/saml/acs" InResponseTo="%s">'
                            '<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">%s</saml:Issuer>'
                            '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
                            '</samlp:Response>' % (T(0), BASE, REQ, CFG["idp_entity_id"]))
    resp.append(ael)
    if sign == "response":
        resp = signer.sign(resp, key=key, cert=cert, reference_uri="_r1")
    if sign == "both":
        resp = signer.sign(resp, key=key, cert=cert, reference_uri="_r1")
    xml = etree.tostring(resp)
    if mutate:
        xml = mutate(xml)
    return base64.b64encode(xml).decode()

def run(name, b64, expect_ok, cfg=CFG, req=REQ, want=None):
    try:
        r = saml.process_response(cfg, BASE, b64, req)
        ok = expect_ok and (want is None or want(r))
        check(name, ok, "accepted: %r" % (r,))
    except saml.SAMLError as e:
        check(name, not expect_ok, "rejected: %s" % e)

run("前缀写法，签名断言", response("prefixed"), True, want=lambda r: r["subjects"] == ["kai@example.com"] and r["name"] == "Kai & Co")
run("默认命名空间写法（Entra ID 风格），签名断言", response("default", aid="_a2"), True)
run("签名整个响应", response("prefixed", sign="response", aid="_a3"), True)
saml.cert_keys(CERT)
run("同一断言第二次使用被拒绝", response("prefixed", aid="_a1"), False)
run("签名后修改 NameID 被拒绝", response("prefixed", aid="_a4", mutate=lambda x: x.replace(b"kai@example.com", b"admin@example.com")), False)
run("其他证书签名被拒绝", response("prefixed", aid="_a5", key=KEY2, cert=CERT2), False)
run("没有签名被拒绝", response("prefixed", sign="none", aid="_a6"), False)
def wrap(x):          # XSW: keep the signed assertion, add an unsigned evil one
    evil = assertion_xml("prefixed", aid="_evil", name_id="admin@example.com").encode()
    return x.replace(b"</samlp:Response>", evil + b"</samlp:Response>")
run("签名包装攻击（多一个断言）被拒绝", response("prefixed", aid="_a7", mutate=wrap), False)
def wrap2(x):         # XSW: signed assertion moved under an Extensions element, evil one in its place
    a_start = x.index(b"<saml:Assertion"); a_end = x.index(b"</saml:Assertion>") + len(b"</saml:Assertion>")
    signed = x[a_start:a_end]
    evil = assertion_xml("prefixed", aid="_evil2", name_id="admin@example.com").encode()
    return x[:a_start] + b"<samlp:Extensions>" + signed + b"</samlp:Extensions>" + evil + x[a_end:]
run("签名包装攻击（签名断言藏到 Extensions）被拒绝", response("prefixed", aid="_a8", mutate=wrap2), False)
run("受众不符被拒绝", response("prefixed", aid="_a9", aud="https://other/"), False)
run("接收方不符被拒绝", response("prefixed", aid="_a10", recipient="https://evil/acs"), False)
run("请求编号不符被拒绝", response("prefixed", aid="_a11"), False, req="_other")
run("过期断言被拒绝", response("prefixed", aid="_a12", nooa=-400), False)
run("DOCTYPE 被拒绝", base64.b64encode(b'<!DOCTYPE x [<!ENTITY a "b">]>' + base64.b64decode(response("prefixed", aid="_a13"))).decode(), False)
cfg2 = dict(CFG, idp_cert=CERT2 + "\n" + CERT)
run("配置两张证书（轮换期）可用", response("prefixed", aid="_a14"), True, cfg=cfg2)
run("签发方不符被拒绝", response("prefixed", aid="_a15"), False, cfg=dict(CFG, idp_entity_id="https://other-idp/"))
run("签名后在 NameID 里插注释：签名仍有效，但取值是完整文本（不会被截断）",
    response("prefixed", aid="_a16", name_id="kai@example.com.evil.net",
             mutate=lambda x: x.replace(b">kai@example.com.evil.net<", b">kai@example.com<!---->.evil.net<", 1)), True,
    want=lambda r: r["subjects"] == ["kai@example.com.evil.net"])
run("响应和断言都签名", response("default", sign="both", aid="_a17"), True)
md = ('<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp/x">'
      '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
      '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>'
      % "".join(CERT.splitlines()[1:-1]))
m = saml.parse_idp_metadata(md)
check("解析 IdP 元数据", m["idp_entity_id"] == "https://idp/x" and m["idp_sso_url"] == "https://idp/sso" and saml.cert_keys(m["idp_cert"]))
u = saml.authn_request_url(CFG, BASE, "st", "_id1")
import zlib, urllib.parse
q = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
check("AuthnRequest 可解码", b"_id1" in zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15) and q["RelayState"] == ["st"])
print("%d / %d passed" % (S, P))
sys.exit(0 if S == P else 1)
