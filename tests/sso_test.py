"""v2.17 sign-in methods, end to end against local fakes: OAuth / OIDC providers (Google, Microsoft, M365, Apple,
WeChat, Alipay), a SAML IdP (signatures by signxml), OpenLDAP (slapd, LDAPS + StartTLS + memberOf) and a RADIUS
server. Run: python3 tests/sso_test.py   (needs: pip install signxml; apt install slapd ldap-utils)"""
import base64, hashlib, hmac, json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time, zlib
import urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
W = tempfile.mkdtemp(prefix="ssot_")
P = S = 0
FAILS = []


def check(name, ok, info=""):
    global P, S
    P += 1
    S += bool(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %s" % (info,)))
    if not ok:
        FAILS.append(name)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def sh(*a, **kw):
    return subprocess.run(list(a), check=True, capture_output=True, text=True, **kw)


# ------------------------------------------------------------------ keys
sh("openssl", "genrsa", "-out", W + "/app.pem", "2048")                       # Alipay app key (we sign with it)
sh("openssl", "rsa", "-in", W + "/app.pem", "-pubout", "-out", W + "/app_pub.pem")
sh("openssl", "genrsa", "-out", W + "/ali.pem", "2048")                       # Alipay platform key (signs answers)
sh("openssl", "rsa", "-in", W + "/ali.pem", "-pubout", "-out", W + "/ali_pub.pem")
sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", W + "/apple_ec.pem")
sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", W + "/apple_ec.pem", "-out", W + "/apple.p8")
sh("openssl", "ec", "-in", W + "/apple_ec.pem", "-pubout", "-out", W + "/apple_pub.pem")
sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", W + "/idp.key", "-out", W + "/idp.crt", "-days", "2",
   "-subj", "/CN=idp")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
ALI_PRIV = serialization.load_pem_private_key(open(W + "/ali.pem", "rb").read(), None)
APP_PUB = serialization.load_pem_public_key(open(W + "/app_pub.pem", "rb").read())
APPLE_PUB = serialization.load_pem_public_key(open(W + "/apple_pub.pem", "rb").read())

# ------------------------------------------------------------------ fake OAuth providers
NEXT = {"google": {}, "ms": {}, "apple": {}, "wechat": {}, "alipay": {}}
CODES = {}
SEEN = {"alipay_sign_ok": None, "apple_secret_ok": None}


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(claims):
    return b64u(b'{"alg":"RS256"}') + "." + b64u(json.dumps(claims).encode()) + "." + b64u(b"sig")


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json", headers=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def redirect_back(self, q, kind, code_key="code"):
        code = "c" + os.urandom(6).hex()
        CODES[code] = {"kind": kind, "nonce": q.get("nonce", ""), "ident": dict(NEXT[kind]),
                       "challenge": q.get("code_challenge", ""), "redirect": q.get("redirect_uri")}
        sep = "&" if "?" in q["redirect_uri"] else "?"
        extra = {"app_id": q.get("app_id")} if kind == "alipay" else {}
        loc = q["redirect_uri"] + sep + urllib.parse.urlencode(dict({code_key: code, "state": q["state"]}, **extra))
        self.reply(302, "", headers={"Location": loc})

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/google/auth":
            return self.redirect_back(q, "google")
        if u.path.endswith("/oauth2/v2.0/authorize"):
            NEXT["ms"]["_tenant_path"] = u.path.split("/")[1]
            return self.redirect_back(q, "ms")
        if u.path == "/wechat/qr":
            return self.redirect_back(q, "wechat")
        if u.path == "/alipay/auth":
            return self.redirect_back(q, "alipay", "auth_code")
        if u.path == "/wechat/token":
            c = CODES.pop(q.get("code"), None)
            if not c or q.get("secret") != "wx-secret":
                return self.reply(200, json.dumps({"errcode": 40029, "errmsg": "invalid code"}))
            return self.reply(200, json.dumps({"access_token": "at", "openid": c["ident"]["openid"],
                                               "unionid": c["ident"].get("unionid", "")}))
        if u.path == "/wechat/user":
            return self.reply(200, json.dumps({"nickname": "微信小明"}))
        if u.path.endswith("openid-configuration"):
            tenant = u.path.split("/")[1]
            return self.reply(200, json.dumps({"issuer": "http://127.0.0.1:%d/%s/v2.0" % (FAKE_PORT, TENANT_ID)}))
        self.reply(404, "{}")

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        f = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        if u.path == "/google/token":
            c = CODES.pop(f.get("code"), None)
            ok = c and f.get("client_secret") == "g-secret" and \
                b64u(hashlib.sha256(f.get("code_verifier", "").encode()).digest()) == c["challenge"]
            if not ok:
                return self.reply(400, json.dumps({"error": "invalid_grant"}))
            i = c["ident"]
            return self.reply(200, json.dumps({"id_token": jwt({"iss": "https://accounts.google.com", "aud": "g-client",
                              "exp": time.time() + 600, "nonce": c["nonce"], "sub": i["sub"], "email": i.get("email", ""),
                              "email_verified": i.get("verified", True), "name": i.get("name", "")})}))
        if u.path.endswith("/oauth2/v2.0/token"):
            c = CODES.pop(f.get("code"), None)
            if not c or f.get("client_secret") != "ms-secret":
                return self.reply(400, json.dumps({"error": "invalid_grant"}))
            i = c["ident"]
            tid = i["tid"]
            return self.reply(200, json.dumps({"id_token": jwt({"iss": "http://127.0.0.1:%d/%s/v2.0" % (FAKE_PORT, tid),
                              "aud": f["client_id"], "exp": time.time() + 600, "nonce": c["nonce"], "sub": i["sub"],
                              "oid": i.get("oid", ""), "tid": tid, "preferred_username": i.get("email", ""),
                              "name": i.get("name", "")})}))
        if u.path == "/apple/token":
            c = CODES.pop(f.get("code"), None)
            sec = f.get("client_secret", "")
            try:
                h, b, sg = sec.split(".")
                raw_sig = base64.urlsafe_b64decode(sg + "==")
                APPLE_PUB.verify(encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")),
                                 (h + "." + b).encode(), ec.ECDSA(hashes.SHA256()))
                cl = json.loads(base64.urlsafe_b64decode(b + "=="))
                SEEN["apple_secret_ok"] = cl["iss"] == "TEAM123456" and cl["sub"] == "com.example.web" and \
                    json.loads(base64.urlsafe_b64decode(h + "=="))["kid"] == "KEY1234567"
            except Exception as e:
                SEEN["apple_secret_ok"] = False
            if not c or not SEEN["apple_secret_ok"]:
                return self.reply(400, json.dumps({"error": "invalid_client"}))
            i = c["ident"]
            return self.reply(200, json.dumps({"id_token": jwt({"iss": "https://appleid.apple.com", "aud": "com.example.web",
                              "exp": time.time() + 600, "nonce": c["nonce"], "sub": i["sub"], "email": i.get("email", ""),
                              "email_verified": "true"})}))
        if u.path == "/alipay/gw":
            content = "&".join("%s=%s" % (k, f[k]) for k in sorted(f) if k != "sign" and f[k] != "")
            try:
                APP_PUB.verify(base64.b64decode(f["sign"]), content.encode(), padding.PKCS1v15(), hashes.SHA256())
                SEEN["alipay_sign_ok"] = True
            except Exception:
                SEEN["alipay_sign_ok"] = False
                return self.reply(200, json.dumps({"error_response": {"code": "40002", "sub_msg": "invalid sign"}}))
            c = CODES.pop(f.get("code"), None)
            if not c:
                return self.reply(200, json.dumps({"error_response": {"code": "40002", "sub_msg": "invalid code"}}))
            node = json.dumps({"user_id": c["ident"]["uid"], "access_token": "x"}, separators=(",", ":"))
            if NEXT["alipay"].get("tamper"):
                sig = base64.b64encode(ALI_PRIV.sign(b"other", padding.PKCS1v15(), hashes.SHA256())).decode()
            else:
                sig = base64.b64encode(ALI_PRIV.sign(node.encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
            return self.reply(200, '{"alipay_system_oauth_token_response":%s,"sign":"%s"}' % (node, sig))
        self.reply(404, "{}")


class TS(ThreadingMixIn, HTTPServer):
    daemon_threads = True


FAKE_PORT = free_port()
TENANT_ID = "11111111-2222-3333-4444-555555555555"
fake = TS(("127.0.0.1", FAKE_PORT), Fake)
threading.Thread(target=fake.serve_forever, daemon=True).start()
F = "http://127.0.0.1:%d" % FAKE_PORT
ENDPOINTS = {"google_auth": F + "/google/auth", "google_token": F + "/google/token", "ms_base": F,
             "apple_auth": F + "/apple/auth", "apple_token": F + "/apple/token", "wechat_auth": F + "/wechat/qr",
             "wechat_token": F + "/wechat/token", "wechat_user": F + "/wechat/user", "alipay_auth": F + "/alipay/auth",
             "alipay_gateway": F + "/alipay/gw"}

# ------------------------------------------------------------------ fake RADIUS
RAD_PORT = free_port()
RAD = {"secret": b"rad-secret", "send_ma": True, "users": {"ruser": "Rad-Pass-1"}, "otp": "123456"}


def radius_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", RAD_PORT))
    while True:
        data, addr = s.recvfrom(4096)
        code, ident, ln = struct.unpack("!BBH", data[:4])
        auth = data[4:20]
        attrs, i = {}, 20
        while i < ln:
            t, l = data[i], data[i + 1]
            attrs.setdefault(t, data[i + 2:i + l])
            i += l
        # request Message-Authenticator must be valid
        off = data.index(bytes([80, 18]), 20)
        z = data[:off + 2] + b"\x00" * 16 + data[off + 18:]
        if hmac.new(RAD["secret"], z, hashlib.md5).digest() != attrs.get(80):
            continue
        enc, prev, pw = attrs[2], auth, b""
        for j in range(0, len(enc), 16):
            h = hashlib.md5(RAD["secret"] + prev).digest()
            pw += bytes(a ^ b for a, b in zip(enc[j:j + 16], h))
            prev = enc[j:j + 16]
        pw = pw.rstrip(b"\x00").decode()
        user = attrs[1].decode()
        out_attrs = b""
        if 24 in attrs:
            rc = 2 if pw == RAD["otp"] else 3
        elif RAD["users"].get(user) == pw:
            if user == "otpuser":
                rc = 11
                out_attrs += bytes([24, 2 + 4]) + b"st01" + bytes([18, 2 + len("请输入令牌".encode())]) + "请输入令牌".encode()
            else:
                rc = 2
        else:
            rc = 3
        if RAD["send_ma"]:
            out_attrs = bytes([80, 18]) + b"\x00" * 16 + out_attrs
        pkt = struct.pack("!BBH", rc, ident, 20 + len(out_attrs)) + auth + out_attrs
        if RAD["send_ma"]:
            ma = hmac.new(RAD["secret"], pkt, hashlib.md5).digest()
            pkt = pkt[:22] + ma + pkt[38:]
        resp_auth = hashlib.md5(pkt[:4] + auth + pkt[20:] + RAD["secret"]).digest()
        s.sendto(pkt[:4] + resp_auth + pkt[20:], addr)


RAD["users"]["otpuser"] = "Otp-Pass-1"
threading.Thread(target=radius_server, daemon=True).start()

# ------------------------------------------------------------------ OpenLDAP
LDAP_PORT, LDAPS_PORT = free_port(), free_port()
L = W + "/ldap"
os.makedirs(L + "/db")
sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", L + "/ca.key", "-out", L + "/ca.crt", "-days", "2",
   "-subj", "/CN=Test CA")
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", L + "/srv.key", "-out", L + "/srv.csr", "-subj", "/CN=localhost")
open(L + "/ext.cnf", "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                                "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                                "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n")
sh("openssl", "x509", "-req", "-in", L + "/srv.csr", "-CA", L + "/ca.crt", "-CAkey", L + "/ca.key", "-CAcreateserial",
   "-out", L + "/srv.crt", "-days", "2", "-extfile", L + "/ext.cnf")
pw = sh("slappasswd", "-s", "Admin-Pass-1").stdout.strip()
open(L + "/slapd.conf", "w").write("""
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload memberof
pidfile {L}/slapd.pid
TLSCertificateFile {L}/srv.crt
TLSCertificateKeyFile {L}/srv.key
database mdb
suffix "dc=corp,dc=test"
rootdn "cn=admin,dc=corp,dc=test"
rootpw {pw}
directory {L}/db
overlay memberof
""".format(L=L, pw=pw))
slapd = subprocess.Popen(["/usr/sbin/slapd", "-d", "0", "-f", L + "/slapd.conf", "-h",
                          "ldap://127.0.0.1:%d/ ldaps://127.0.0.1:%d/" % (LDAP_PORT, LDAPS_PORT)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", LDAP_PORT), 1).close()
        break
    except OSError:
        time.sleep(0.2)
ldif = """dn: dc=corp,dc=test
objectClass: dcObject
objectClass: organization
o: corp
dc: corp

dn: ou=people,dc=corp,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=corp,dc=test
objectClass: organizationalUnit
ou: groups

dn: cn=svc,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
cn: svc
sn: svc
uid: svc
userPassword: Svc-Pass-1

dn: uid=alice,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
cn: Alice Admin
sn: A
uid: alice
mail: alice@corp.test
displayName: Alice Admin
userPassword: Alice-Pass-1

dn: uid=bob,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
cn: Bob
sn: B
uid: bob
mail: bob@corp.test
userPassword: Bob-Pass-1

dn: uid=carol,ou=people,dc=corp,dc=test
objectClass: inetOrgPerson
cn: Carol
sn: C
uid: carol
userPassword: Carol-Pass-1

dn: cn=mon-admins,ou=groups,dc=corp,dc=test
objectClass: groupOfNames
cn: mon-admins
member: uid=alice,ou=people,dc=corp,dc=test

dn: cn=mon-viewers,ou=groups,dc=corp,dc=test
objectClass: groupOfNames
cn: mon-viewers
member: uid=bob,ou=people,dc=corp,dc=test
"""
open(L + "/init.ldif", "w").write(ldif)
sh("ldapadd", "-x", "-H", "ldap://127.0.0.1:%d" % LDAP_PORT, "-D", "cn=admin,dc=corp,dc=test", "-w", "Admin-Pass-1",
   "-f", L + "/init.ldif")

# ------------------------------------------------------------------ the console
WEB_PORT = free_port()
DB = W + "/m.db"
ENV = dict(os.environ, MONITOR_DB=DB, MONITOR_TMP=W, MONITOR_PASS="Bootstrap-Pass-1", MONITOR_PORT=str(WEB_PORT),
           MONITOR_SSO_ENDPOINTS=json.dumps(ENDPOINTS))
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    ENV.pop(k, None)
os.environ.update(ENV)
import monitor_db as mdb
import mfa as mfamod
mdb.init_db()
c = mdb.connect()
mdb.set_meta(c, "security", '{"mfa": "optional"}')
if not c.execute("select 1 from users where username='admin'").fetchone():
    c.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES('admin',?,'admin',1,'',?)",
              (mdb.hash_password("Bootstrap-Pass-1"), int(time.time())))
c.execute("UPDATE users SET pw_hash=? WHERE username='admin'", (mdb.hash_password("Bootstrap-Pass-1"),))
for name, role in (("kai", "viewer"), ("lee", "viewer")):
    c.execute("INSERT INTO users(username,pw_hash,role,enabled,note,created_at) VALUES(?,?,?,1,'',?)",
              (name, mdb.hash_password("User-Pass-123"), role, int(time.time())))
c.commit()
c.close()
web = subprocess.Popen([sys.executable, "webapp.py"], cwd=ROOT, env=ENV, stdout=open(W + "/web.log", "w"),
                       stderr=subprocess.STDOUT)
for _ in range(60):
    try:
        socket.create_connection(("127.0.0.1", WEB_PORT), 1).close()
        break
    except OSError:
        time.sleep(0.2)
BASE = "http://127.0.0.1:%d" % WEB_PORT


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))


def http(method, url, body=None, cookie="", form=None):
    headers = {"X-Requested-With": "monitor"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url if url.startswith("http") else BASE + url, data=data, method=method, headers=headers)
    try:
        r = OPENER.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    raw = r.read().decode("utf-8", "replace")
    try:
        j = json.loads(raw) if raw else {}
    except ValueError:
        j = {"_raw": raw}
    ck = r.headers.get("Set-Cookie", "")
    return r.status if hasattr(r, "status") else r.code, j, r.headers, ck.split(";")[0] if ck else ""


def login(user, pw):
    st, j, h, ck = http("POST", "/api/login", {"username": user, "password": pw})
    return st, j, ck


st, j, ADM = login("admin", "Bootstrap-Pass-1")
check("管理员密码登录", st == 200 and ADM, j)


def sso_flow(provider, mode="login", cookie="", extra=None, apple_user=None, fake_fn=None):
    """start → provider → callback → ticket → /api/login/sso. Returns (status, json, cookie)."""
    body = dict({"provider": provider}, **(extra or {}))
    if mode == "bind":
        body["mode"] = "bind"
    st, j, h, _ = http("POST", "/api/sso/start", body, cookie)
    if st != 200:
        return st, j, ""
    url = j["url"]
    if provider == "apple":                              # Apple posts back (form_post)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        code = "c" + os.urandom(6).hex()
        CODES[code] = {"kind": "apple", "nonce": q["nonce"], "ident": dict(NEXT["apple"])}
        form = {"code": code, "state": q["state"]}
        if apple_user:
            form["user"] = json.dumps(apple_user)
        st, j, h, _ = http("POST", "/api/sso/callback/apple", form=form)
    elif provider == "saml":
        st, j, h, _ = fake_fn(url)
    else:
        st, j, h, _ = http("GET", url)
        loc = h.get("Location")
        st, j, h, _ = http("GET", loc[len(BASE):] if loc.startswith(BASE) else loc)
    loc = h.get("Location", "")
    if st != 303 or not loc.startswith("/#sso="):
        return st, {"error": "no ticket", "loc": loc, "j": j}, ""
    st, j, h, ck = http("POST", "/api/login/sso", {"ticket": loc.split("=", 1)[1]}, cookie)
    return st, j, ck


# ---- configuration
cfg = {"sso": {"base_url": BASE, "providers": {
    "google": {"enabled": True, "client_id": "g-client", "client_secret": "g-secret"},
    "microsoft": {"enabled": True, "client_id": "ms-client", "client_secret": "ms-secret"},
    "m365": {"enabled": True, "client_id": "ms-client", "client_secret": "ms-secret", "tenant": TENANT_ID},
    "apple": {"enabled": True, "client_id": "com.example.web", "team_id": "TEAM123456", "key_id": "KEY1234567",
              "private_key": open(W + "/apple.p8").read()},
    "wechat": {"enabled": True, "app_id": "wx123", "app_secret": "wx-secret"},
    "alipay": {"enabled": True, "app_id": "2021000", "private_key": open(W + "/app.pem").read(),
               "alipay_public_key": "".join(open(W + "/ali_pub.pem").read().splitlines()[1:-1])},
    "saml": {"enabled": True, "label": "Company SSO", "idp_entity_id": "https://idp.test/", "idp_sso_url": F + "/saml/sso",
             "idp_cert": open(W + "/idp.crt").read()}}}}
st, j, _, _ = http("POST", "/api/admin/auth", cfg, ADM)
check("保存第三方 / SAML 设置", st == 200 and j.get("ok"), j)
check("密钥不回传（只显示已设置）", st == 200 and "g-secret" not in json.dumps(j) and j["sso"]["providers"]["google"]["client_secret_set"]
      and "BEGIN" not in json.dumps(j["sso"]["providers"]["apple"]), "")
st, j, _, _ = http("POST", "/api/admin/auth", {"sso": {"providers": {"google": {"enabled": True, "client_id": "g-client"}}}}, ADM)
check("密钥留空保持原值", st == 200 and j["sso"]["providers"]["google"]["client_secret_set"], j)
st, j, _, _ = http("POST", "/api/admin/auth", {"sso": {"providers": {"apple": {"private_key": "not a key"}}}}, ADM)
check("无效私钥被拒绝", st == 400, j)
st, j, _, _ = http("POST", "/api/admin/auth", {"sso": {"providers": {"wechat": {"enabled": True, "app_secret_clear": True}}}}, ADM)
check("启用但缺必填项被拒绝", st == 400 and "必填" in j.get("error", ""), j)
st, j, _, _ = http("GET", "/api/branding")
check("登录页列出已启用的登录方式", [p["id"] for p in j.get("sso", [])] == ["saml", "google", "microsoft", "m365", "apple", "wechat", "alipay"]
      and j["sso"][0]["label"] == "Company SSO", j.get("sso"))

# ---- Google
NEXT["google"] = {"sub": "g-1001", "email": "kai@gmail.test", "name": "Kai G"}
st, j, ck = sso_flow("google")
check("未绑定的 Google 账号不能登录", st == 401 and "还没有绑定" in j.get("error", ""), j)
st, j, _ = sso_flow("google", "bind", ADM)
check("绑定需要再次输入密码", st == 403, j)
st, j, KAI = login("kai", "User-Pass-123")
st, j, _ = sso_flow("google", "bind", KAI, {"password": "User-Pass-123"})
check("kai 绑定 Google", st == 200 and j.get("bind") and "kai@gmail.test" in j.get("message", ""), j)
st, j, ck = sso_flow("google")
check("用 Google 登录到 kai", st == 200 and j.get("user", {}).get("username") == "kai" and ck, j)
st, js, _, _ = http("GET", "/api/me/sessions" if False else "/api/session", None, ck)
check("会话有效", js.get("auth") and js["user"]["username"] == "kai", js)
st, j, LEE = login("lee", "User-Pass-123")
st, j, _ = sso_flow("google", "bind", LEE, {"password": "User-Pass-123"})
check("同一 Google 账号不能再绑定给别人", st == 401 and "其他平台账号" in j.get("error", ""), j)
st, j, _, _ = http("GET", "/api/me/identities", None, KAI)
check("个人设置列出已绑定账号", [b["provider"] for b in j.get("bound", [])] == ["google"], j)

# state tampering / replay
st, j, h, _ = http("POST", "/api/sso/start", {"provider": "google"})
st2, j2, h2, _ = http("GET", j["url"])
loc = h2["Location"].replace("state=", "state=x")
st3, j3, h3, _ = http("GET", loc[len(BASE):])
st4, j4, _, _ = http("POST", "/api/login/sso", {"ticket": h3["Location"].split("=", 1)[1]})
check("伪造 state 被拒绝", st4 == 401 and "过期或无效" in j4.get("error", ""), j4)
st5, j5, h5, _ = http("GET", h2["Location"][len(BASE):])
st6, j6, h6, _ = http("GET", h2["Location"][len(BASE):])
st7, j7, _, _ = http("POST", "/api/login/sso", {"ticket": h6["Location"].split("=", 1)[1]})
check("同一回调重放被拒绝", st7 == 401, j7)

# ---- two-step verification after an external sign-in
c = mdb.connect()
secret = mfamod.new_secret()
c.execute("UPDATE users SET totp_secret=?, totp_enabled=1 WHERE username='kai'", (secret,))
c.commit()
c.close()
st, j, ck = sso_flow("google")
check("已开二次验证：第三方登录后仍要验证码（默认）", st == 200 and j.get("mfa") == "verify" and not ck, j)
code = mfamod.totp_now(secret) if hasattr(mfamod, "totp_now") else None
if code is None:
    import hmac as _h
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", int(time.time()) // 30)
    hs = _h.new(key, msg, hashlib.sha1).digest()
    o = hs[-1] & 15
    code = "%06d" % ((struct.unpack(">I", hs[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
st, j2, _, ck = http("POST", "/api/login/mfa", {"mfa_token": j["mfa_token"], "code": code})
check("输入验证码后登录成功", st == 200 and ck, j2)
st, j, _, _ = http("POST", "/api/admin/auth", {"sso": {"mfa": "skip"}}, ADM)
st, j, ck = sso_flow("google")
check("管理员设为跳过：第三方登录直接进入", st == 200 and j.get("user") and ck, j)
http("POST", "/api/admin/auth", {"sso": {"mfa": "require"}}, ADM)

# ---- auto link by e-mail
c = mdb.connect()
c.execute("UPDATE users SET email='lee@corp.test' WHERE username='lee'")
c.commit()
c.close()
NEXT["google"] = {"sub": "g-2002", "email": "lee@corp.test", "name": "Lee"}
st, j, ck = sso_flow("google")
check("自动匹配关闭时不会按邮箱登录", st == 401, j)
http("POST", "/api/admin/auth", {"sso": {"auto_link": True}}, ADM)
NEXT["google"] = {"sub": "g-2002", "email": "lee@corp.test", "name": "Lee", "verified": False}
st, j, ck = sso_flow("google")
check("邮箱未验证时不自动匹配", st == 401, j)
NEXT["google"] = {"sub": "g-2002", "email": "LEE@corp.test", "name": "Lee"}
st, j, ck = sso_flow("google")
check("自动匹配开启：邮箱一致自动绑定并登录", st == 200 and j.get("user", {}).get("username") == "lee", j)
NEXT["wechat"] = {"openid": "o-1", "unionid": ""}
http("POST", "/api/admin/auth", {"sso": {"auto_link": False}}, ADM)

# ---- Microsoft personal / M365
st, j, LEE = login("lee", "User-Pass-123")
NEXT["ms"] = {"sub": "ms-p-1", "tid": "9188040d-6c67-4c5b-b112-36a304b66dad", "email": "lee@outlook.test", "name": "Lee"}
st, j, _ = sso_flow("microsoft", "bind", LEE, {"password": "User-Pass-123"})
check("绑定个人 Microsoft 账号", st == 200 and j.get("bind"), j)
st, j, ck = sso_flow("microsoft")
check("个人 Microsoft 账号登录", st == 200 and j.get("user", {}).get("username") == "lee", j)
NEXT["ms"] = {"sub": "w-1", "oid": "oid-1", "tid": "99999999-0000-0000-0000-000000000000", "email": "x@other.test"}
st, j, ck = sso_flow("m365")
check("M365：其他组织的账号被拒绝", st == 401 and "不属于允许登录的组织" in j.get("error", ""), j)
NEXT["ms"] = {"sub": "w-1", "oid": "oid-kai", "tid": TENANT_ID, "email": "kai@corp.test"}
st, j, _ = sso_flow("m365", "bind", KAI, {"code": code}) if False else (None, None, None)
c = mdb.connect()
c.execute("UPDATE users SET totp_enabled=0 WHERE username='kai'")
c.commit()
c.close()
st, j, _ = sso_flow("m365", "bind", KAI, {"password": "User-Pass-123"})
check("绑定 M365 工作账号", st == 200 and j.get("bind"), j)
st, j, ck = sso_flow("m365")
check("M365 工作账号登录", st == 200 and j.get("user", {}).get("username") == "kai", j)
NEXT["ms"] = {"sub": "w-2", "oid": "oid-2", "tid": "9188040d-6c67-4c5b-b112-36a304b66dad"}
st, j, ck = sso_flow("m365")
check("M365 按钮不接受个人账号", st == 401 and "工作或学校账号" in j.get("error", ""), j)

# ---- Apple
NEXT["apple"] = {"sub": "apple-001", "email": "abc@privaterelay.appleid.com"}
st, j, _ = sso_flow("apple", "bind", KAI, {"password": "User-Pass-123"}, apple_user={"name": {"firstName": "Kai", "lastName": "Fu"}})
check("Apple 绑定（ES256 客户端密钥校验通过）", st == 200 and j.get("bind") and SEEN["apple_secret_ok"], (j, SEEN))
st, j, ck = sso_flow("apple")
check("Apple 登录", st == 200 and j.get("user", {}).get("username") == "kai", j)

# ---- WeChat
NEXT["wechat"] = {"openid": "o-kai", "unionid": "u-kai"}
st, j, _ = sso_flow("wechat", "bind", KAI, {"password": "User-Pass-123"})
check("微信绑定（取得 unionid 与昵称）", st == 200 and j.get("bind") and "微信小明" in j.get("message", ""), j)
st, j, ck = sso_flow("wechat")
check("微信登录", st == 200 and j.get("user", {}).get("username") == "kai", j)

# ---- Alipay
NEXT["alipay"] = {"uid": "2088000001"}
st, j, _ = sso_flow("alipay", "bind", KAI, {"password": "User-Pass-123"})
check("支付宝绑定（RSA2 请求签名被支付宝侧验证通过）", st == 200 and j.get("bind") and SEEN["alipay_sign_ok"], (j, SEEN))
st, j, ck = sso_flow("alipay")
check("支付宝登录（应答签名校验通过）", st == 200 and j.get("user", {}).get("username") == "kai", j)
NEXT["alipay"] = {"uid": "2088000001", "tamper": True}
st, j, ck = sso_flow("alipay")
check("支付宝应答签名不符被拒绝", st == 401 and "签名" in j.get("error", ""), j)

# ---- SAML
from lxml import etree
from signxml import XMLSigner, methods
IDP_KEY, IDP_CERT = open(W + "/idp.key").read(), open(W + "/idp.crt").read()


def saml_idp(name_id, email="", tamper=False):
    def go(url):
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        req = zlib.decompress(base64.b64decode(q["SAMLRequest"]), -15).decode()
        rid = req.split('ID="')[1].split('"')[0]
        T = lambda d: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + d))
        a = ('<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a%s" Version="2.0" IssueInstant="%s">'
             '<Issuer>https://idp.test/</Issuer><Subject><NameID>%s</NameID><SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
             '<SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s/api/saml/acs"/></SubjectConfirmation></Subject>'
             '<Conditions NotBefore="%s" NotOnOrAfter="%s"><AudienceRestriction><Audience>%s/api/saml/metadata</Audience></AudienceRestriction></Conditions>'
             '<AttributeStatement><Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><AttributeValue>%s</AttributeValue></Attribute></AttributeStatement>'
             '</Assertion>') % (os.urandom(8).hex(), T(0), name_id, rid, T(300), BASE, T(-60), T(300), BASE, email)
        el = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                       c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(etree.fromstring(a), key=IDP_KEY,
                                                                                       cert=IDP_CERT, reference_uri=None)
        resp = ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r%s" Version="2.0" IssueInstant="%s" '
                'Destination="%s/api/saml/acs" InResponseTo="%s"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
                '</samlp:Status>%s</samlp:Response>') % (os.urandom(8).hex(), T(0), BASE, rid, etree.tostring(el).decode())
        if tamper:
            resp = resp.replace(name_id, "admin")
        return http("POST", "/api/saml/acs", form={"SAMLResponse": base64.b64encode(resp.encode()).decode(),
                                                   "RelayState": q["RelayState"]})
    return go


st, j, _, _ = http("GET", "/api/saml/metadata")
check("SP 元数据可下载", "AssertionConsumerService" in j.get("_raw", "") and BASE + "/api/saml/acs" in j.get("_raw", ""), j)
st, j, _ = sso_flow("saml", "bind", LEE, {"password": "User-Pass-123"}, fake_fn=saml_idp("lee@corp.test", "lee@corp.test"))
check("SAML 绑定", st == 200 and j.get("bind"), j)
st, j, ck = sso_flow("saml", fake_fn=saml_idp("lee@corp.test", "lee@corp.test"))
check("SAML 登录", st == 200 and j.get("user", {}).get("username") == "lee", j)
st, j, ck = sso_flow("saml", fake_fn=saml_idp("lee@corp.test", "lee@corp.test", tamper=True))
check("SAML 断言被篡改时拒绝", st == 401 and "签名" in j.get("error", ""), j)

# ---- unbind
st, j, _, _ = http("POST", "/api/me/sso/unbind", {"provider": "wechat"}, KAI)
NEXT["wechat"] = {"openid": "o-kai", "unionid": "u-kai"}
st2, j2, ck = sso_flow("wechat")
check("解绑后不能再用微信登录", st == 200 and st2 == 401, (j, j2))
st, j, _, _ = http("POST", "/api/admin/users/kai/sso-unbind", {"provider": "apple"}, ADM)
st2, j2, _, _ = http("GET", "/api/admin/users", None, ADM)
kai = [u for u in j2.get("users", j2 if isinstance(j2, list) else []) if u.get("username") == "kai"] if isinstance(j2, dict) else []
check("管理员解绑并在账号列表看到剩余绑定", st == 200 and kai and "apple" not in (kai[0].get("identities") or ""), (j, kai))

# ---- RADIUS
st, j, _, _ = http("POST", "/api/admin/auth", {"radius": {"enabled": True, "servers": "127.0.0.1:%d" % RAD_PORT,
                                                           "secret": "rad-secret", "timeout": 2}}, ADM)
check("保存 RADIUS 设置（密钥不回传）", st == 200 and j["radius"]["secret_set"] and "rad-secret" not in json.dumps(j), j)
st, j, _, _ = http("POST", "/api/admin/users", {"username": "ruser", "role": "viewer", "auth_source": "radius"}, ADM)
check("新建 RADIUS 账号不需要平台密码", st == 200, j)
st, j, ck = login("ruser", "Rad-Pass-1")
check("RADIUS 登录", st == 200 and ck, j)
st, j, ck = login("ruser", "wrong")
check("RADIUS 密码错误被拒绝", st == 401, j)
st, j, _, _ = http("POST", "/api/admin/users", {"username": "otpuser", "role": "viewer", "auth_source": "radius"}, ADM)
st, j, ck = login("otpuser", "Otp-Pass-1")
check("RADIUS Access-Challenge 转为输入验证码", st == 200 and j.get("radius") == "challenge" and "令牌" in j.get("message", ""), j)
st, j2, _, ck = http("POST", "/api/login/radius", {"radius_token": j["radius_token"], "code": "123456"})
check("回答 Challenge 后登录成功", st == 200 and ck, j2)
RAD["send_ma"] = False
st, j, ck = login("ruser", "Rad-Pass-1")
check("应答缺少 Message-Authenticator 时拒绝（BlastRADIUS 防护）", st == 401 and "Message-Authenticator" in j.get("error", ""), j)
RAD["send_ma"] = True
RAD["secret"] = b"other"
st, j, ck = login("ruser", "Rad-Pass-1")
check("共享密钥不一致时拒绝", st == 401, j)
RAD["secret"] = b"rad-secret"
st, j, _, _ = http("POST", "/api/admin/users/ruser/reset-password", {"password": "Xyz-Pass-12345"}, ADM)
check("RADIUS 账号不能在平台重置密码", st == 400, j)
st, j, _, _ = http("POST", "/api/admin/auth/test", {"kind": "radius", "username": "ruser", "password": "Rad-Pass-1"}, ADM)
check("设置页测试 RADIUS", j.get("ok") and "认证通过" in j.get("message", ""), j)

# ---- LDAP
ldap_cfg = {"enabled": True, "servers": "localhost:%d" % LDAPS_PORT, "security": "ldaps", "ca_cert": open(L + "/ca.crt").read(),
            "base_dn": "dc=corp,dc=test", "bind_dn": "cn=svc,ou=people,dc=corp,dc=test", "bind_password": "Svc-Pass-1",
            "login_attr": "uid", "auto_create": True, "admin_group": "cn=mon-admins,ou=groups,dc=corp,dc=test",
            "viewer_group": "cn=mon-viewers,ou=groups,dc=corp,dc=test"}
st, j, _, _ = http("POST", "/api/admin/auth", {"ldap": ldap_cfg}, ADM)
check("保存 LDAP 设置（服务账号密码不回传）", st == 200 and j["ldap"]["bind_password_set"] and "Svc-Pass-1" not in json.dumps(j), j)
st, j, _, _ = http("POST", "/api/admin/auth/test", {"kind": "ldap", "username": "alice"}, ADM)
check("设置页按服务账号查找用户和角色", j.get("ok") and "管理员" in j.get("message", ""), j)
st, j, ck = login("alice", "Alice-Pass-1")
check("LDAPS：管理员组成员首次登录自动开通为管理员", st == 200 and j.get("user", {}).get("role") == "admin", j)
st, j, ck = login("bob", "Bob-Pass-1")
check("只读组成员自动开通为只读用户", st == 200 and j.get("user", {}).get("role") == "viewer", j)
st, j, ck = login("carol", "Carol-Pass-1")
check("不在映射组中的域账号不能登录", st == 401 and "组" in j.get("error", ""), j)
st, j, ck = login("alice", "wrong")
check("域密码错误被拒绝", st == 401 and "用户名或密码错误" in j.get("error", ""), j)
st, j, ck = login("bob)(uid=*", "x")
check("用户名里的过滤器语法不会被注入", st == 401, j)
http("POST", "/api/admin/auth", {"ldap": {"security": "starttls", "servers": "localhost:%d" % LDAP_PORT}}, ADM)
st, j, ck = login("bob", "Bob-Pass-1")
check("StartTLS 登录", st == 200, j)
http("POST", "/api/admin/auth", {"ldap": {"ca_cert": ""}}, ADM)
st, j, ck = login("bob", "Bob-Pass-1")
check("证书不受信任时拒绝连接", st == 401 and ("TLS" in j.get("error", "") or "证书" in j.get("error", "")), j)
http("POST", "/api/admin/auth", {"ldap": {"ca_cert": open(L + "/ca.crt").read()}}, ADM)
st, j, BOB = login("bob", "Bob-Pass-1")
st, j, _, _ = http("POST", "/api/me/password", {"old_password": "Bob-Pass-1", "new_password": "New-Pass-12345"}, BOB)
check("域账号不能在平台改密码", st == 400 and "域账号" in j.get("error", ""), j)
st, j, _, _ = http("POST", "/api/me/ai-name", {"name": "小U"}, BOB)
st2, j2, _, _ = http("GET", "/api/session", None, BOB)
check("给 AI 助手起昵称", st == 200 and j2["user"]["ai_name"] == "小U", j2)
st, j, _, _ = http("POST", "/api/me/ai-name", {"name": "<b>x</b>"}, BOB)
check("昵称不允许尖括号", st == 400, j)
st, j, _, _ = http("GET", "/api/admin/auth", None, BOB)
check("非管理员不能读取登录设置", st == 403, j)

# ---- AI assistant applying a proposal (in-process)
os.environ["MONITOR_DB"] = DB
import webapp
ok, msg = webapp.apply_config("admin", "configure_radius", {"nas_id": "mon-ai", "reason": "t"}, {"radius_secret": "rad-secret"})
c = mdb.connect()
import radius as rmod
rc = rmod.load(c)
c.close()
check("AI 提议：配置 RADIUS（密钥来自确认对话框）", ok and rc["nas_id"] == "mon-ai" and rc["secret"] == "rad-secret", msg)
ok, msg = webapp.apply_config("admin", "configure_login_provider", {"provider": "google", "client_id": "g2", "reason": "t"},
                              {"client_secret": "g-secret-2"})
check("AI 提议：配置 Google 登录，返回回调地址", ok and "/api/sso/callback/google" in msg, msg)
ok, msg = webapp.apply_config("admin", "set_user_login", {"username": "lee", "email": "lee2@corp.test", "reason": "t"}, {})
check("AI 提议：修改账号邮箱", ok, msg)
ok, msg = webapp.apply_config("kai", "configure_radius", {"reason": "t"}, {})
check("非管理员的 AI 提议被拒绝", not ok, msg)
ov = webapp.ai_auth_overview()
check("AI 读取登录配置不含密钥", "g-secret" not in json.dumps(ov) and "rad-secret" not in json.dumps(ov), "")

# ---- browser: sign-in page buttons, external sign-in round trip, RADIUS challenge, binding from "My account"
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
if sync_playwright and os.path.exists("/usr/bin/google-chrome"):
    http("POST", "/api/admin/auth", {"sso": {"providers": {"google": {"client_id": "g-client", "client_secret": "g-secret"}}}}, ADM)
    with sync_playwright() as pw:
        br = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = br.new_context()
        pg = ctx.new_page()
        errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(BASE + "/")
        pg.wait_for_selector("#ssoBtns [data-sso=google]")
        check("界面：登录页显示第三方登录按钮", pg.locator("#ssoBtns [data-sso]").count() >= 6)
        NEXT["google"] = {"sub": "g-1001", "email": "kai@gmail.test", "name": "Kai G"}
        pg.click("#ssoBtns [data-sso=google]")
        try:
            pg.wait_for_selector("#shell:not([hidden])", timeout=15000)
        except Exception:
            print("DEBUG url", pg.url, "err", pg.inner_text("#loginErr"), errs)
            raise
        check("界面：Google 登录往返后进入控制台", "kai" in pg.inner_text("body"))
        ctx.close()
        ctx = br.new_context()
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(BASE + "/")
        NEXT["google"] = {"sub": "g-unknown", "email": "nobody@gmail.test"}
        pg.wait_for_selector("#ssoBtns [data-sso=google]")
        pg.click("#ssoBtns [data-sso=google]")
        for _ in range(60):
            if pg.locator("#loginErr").inner_text().strip():
                break
            pg.wait_for_timeout(250)
        check("界面：未绑定的账号在登录页提示先绑定", "绑定" in pg.inner_text("#loginErr"))
        pg.fill("#u", "otpuser")
        pg.fill("#p", "Otp-Pass-1")
        pg.click("#loginBtn")
        pg.wait_for_selector("#stepRadius:not([hidden])", timeout=10000)
        check("界面：RADIUS 挑战显示验证码输入框和服务器提示", "令牌" in pg.inner_text("#radiusMsg"))
        pg.fill("#radiusCode", "123456")
        pg.click("#loginBtn")
        pg.wait_for_selector("#shell:not([hidden])", timeout=10000)
        check("界面：输入验证码后进入控制台", True)
        ctx.close()
        ctx = br.new_context()
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(BASE + "/")
        pg.fill("#u", "lee")
        pg.fill("#p", "User-Pass-123")
        pg.click("#loginBtn")
        pg.wait_for_selector("#shell:not([hidden])")
        pg.goto(BASE + "/#/account")
        pg.wait_for_selector("#ssoPanel [data-bind=wechat]", timeout=10000)
        NEXT["wechat"] = {"openid": "o-lee", "unionid": "u-lee"}
        pg.click("#ssoPanel [data-bind=wechat]")
        pg.fill("#sb_pw", "User-Pass-123")
        pg.click(".modal-foot .primary")
        pg.wait_for_selector("#ssoPanel [data-unbind=wechat]", timeout=15000)
        check("界面：个人设置里绑定微信（跳转后回到个人设置）", "#/account" in pg.url)
        pg.fill("#a_ainame", "小U")
        pg.click("#a_ainame_save")
        pg.wait_for_timeout(500)
        pg.goto(BASE + "/#/ai")
        pg.wait_for_timeout(1500)
        check("界面：AI 页面使用昵称", "小U" in pg.inner_text("body") or "AI 助手未开启" in pg.inner_text("body"))
        check("界面：无脚本错误", not errs, errs)
        br.close()

web.terminate()
slapd.terminate()
fake.shutdown()
print("%d / %d passed" % (S, P))
sys.exit(0 if S == P else 1)
