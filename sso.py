"""v2.17 sign-in with external accounts (Google, Microsoft personal, Microsoft 365 / Entra ID, Apple, WeChat, Alipay).

Design
- Only the standard library: OAuth 2.0 / OpenID Connect authorisation-code flow over urllib; the few signatures
  the providers need (Apple ES256 client secret, Alipay RSA2 request signing) are done in pure Python below.
- An external account can only sign in to a platform account it has been bound to. Binding happens from
  "My account" after a normal sign-in, or - when the administrator turns it on - automatically when the
  provider vouches for an e-mail address that matches exactly one platform account (see auto_link_ok()).
- Two-step verification still applies after an external sign-in unless the administrator sets mfa="skip".
- ID tokens are taken straight from the provider's token endpoint over verified TLS, which OpenID Connect
  Core 3.1.3.7 accepts in place of checking the token signature; issuer, audience, expiry and nonce are checked.
- Client secrets and private keys stay on the server and are only ever shown as "set".
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import monitor_db as mdb

META_KEY = "sso"
STATE_TTL = 600          # seconds a user has to finish at the provider
TICKET_TTL = 300         # seconds between the callback and the page picking up the result (also RADIUS challenges)
HTTP_TIMEOUT = 15

# order = order of the buttons on the sign-in page
PROVIDERS = {
    "google":    {"label": "Google", "fields": ["client_id", "client_secret"], "email": True},
    "microsoft": {"label": "Microsoft", "fields": ["client_id", "client_secret"], "email": False},
    "m365":      {"label": "Microsoft 365", "fields": ["client_id", "client_secret", "tenant"], "email": True},
    "apple":     {"label": "Apple", "fields": ["client_id", "team_id", "key_id", "private_key"], "email": True},
    "wechat":    {"label": "微信", "fields": ["app_id", "app_secret"], "email": False},
    "alipay":    {"label": "支付宝", "fields": ["app_id", "private_key", "alipay_public_key"], "email": False},
    "saml":      {"label": "企业单点登录", "fields": ["label", "idp_entity_id", "idp_sso_url", "idp_cert", "sp_entity_id",
                                                "email_attr"], "email": True},
}
ORDER = ["saml", "google", "microsoft", "m365", "apple", "wechat", "alipay"]
SECRET_FIELDS = ("client_secret", "private_key", "app_secret")
REQUIRED = {"google": ["client_id", "client_secret"], "microsoft": ["client_id", "client_secret"],
            "m365": ["client_id", "client_secret"], "apple": ["client_id", "team_id", "key_id", "private_key"],
            "wechat": ["app_id", "app_secret"], "alipay": ["app_id", "private_key"],
            "saml": ["idp_entity_id", "idp_sso_url", "idp_cert"]}
FIELD_MAX = {"client_id": 200, "client_secret": 400, "tenant": 100, "team_id": 20, "key_id": 20,
             "private_key": 4000, "app_id": 64, "app_secret": 200, "alipay_public_key": 1000, "label": 30,
             "idp_entity_id": 300, "idp_sso_url": 500, "idp_cert": 12000, "sp_entity_id": 300, "email_attr": 200}
DEFAULTS = {"mfa": "require", "auto_link": False, "base_url": "", "proxy": "", "providers": {}}

MS_CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"
ENDPOINTS = {
    "google_auth": "https://accounts.google.com/o/oauth2/v2/auth",
    "google_token": "https://oauth2.googleapis.com/token",
    "ms_base": "https://login.microsoftonline.com",
    "apple_auth": "https://appleid.apple.com/auth/authorize",
    "apple_token": "https://appleid.apple.com/auth/token",
    "wechat_auth": "https://open.weixin.qq.com/connect/qrconnect",
    "wechat_token": "https://api.weixin.qq.com/sns/oauth2/access_token",
    "wechat_user": "https://api.weixin.qq.com/sns/userinfo",
    "alipay_auth": "https://openauth.alipay.com/oauth2/publicAppAuthorize.htm",
    "alipay_gateway": "https://openapi.alipay.com/gateway.do",
}
if os.environ.get("MONITOR_SSO_ENDPOINTS"):          # automated tests only: point the flows at a local fake provider
    ENDPOINTS.update(json.loads(os.environ["MONITOR_SSO_ENDPOINTS"]))


class SSOError(Exception):
    pass


# ------------------------------------------------------------------ settings
def load(conn):
    raw = mdb.get_meta(conn, META_KEY)
    cfg = json.loads(json.dumps(DEFAULTS))
    if raw:
        try:
            got = json.loads(raw)
            for k in DEFAULTS:
                if k in got:
                    cfg[k] = got[k]
        except ValueError:
            pass
    if cfg["mfa"] not in ("require", "skip"):
        cfg["mfa"] = "require"
    provs = {}
    for p in ORDER:
        src = (cfg.get("providers") or {}).get(p) or {}
        d = {"enabled": bool(src.get("enabled"))}
        for f in PROVIDERS[p]["fields"]:
            d[f] = str(src.get(f) or "")
        provs[p] = d
    cfg["providers"] = provs
    return cfg


def configured(cfg, p):
    c = cfg["providers"][p]
    return all(c.get(f) for f in REQUIRED[p])


def active(cfg):
    """Providers that show on the sign-in page."""
    return [p for p in ORDER if cfg["providers"][p]["enabled"] and configured(cfg, p)]


def label(cfg, p):
    if p == "saml":
        return cfg["providers"]["saml"].get("label") or PROVIDERS["saml"]["label"]
    return PROVIDERS[p]["label"]


def public(cfg):
    return [{"id": p, "label": label(cfg, p), "custom": p == "saml" and bool(cfg["providers"]["saml"].get("label"))}
            for p in active(cfg)]


def mask(v):
    return "" if not v else ("已设置（%d 个字符）" % len(v))


def admin_view(cfg, callback_base):
    out = {"mfa": cfg["mfa"], "auto_link": cfg["auto_link"], "base_url": cfg["base_url"], "proxy": cfg["proxy"],
           "callback_base": callback_base, "providers": {}}
    for p in ORDER:
        c = cfg["providers"][p]
        d = {"enabled": c["enabled"], "name": PROVIDERS[p]["label"], "configured": configured(cfg, p),
             "callback": callback_base + ("/api/saml/acs" if p == "saml" else "/api/sso/callback/" + p),
             "email": PROVIDERS[p]["email"]}
        if p == "saml":
            d["metadata_url"] = callback_base + "/api/saml/metadata"
            d["sp_entity_default"] = callback_base + "/api/saml/metadata"
        for f in PROVIDERS[p]["fields"]:
            if f in SECRET_FIELDS:
                d[f + "_set"] = bool(c[f])
                d[f + "_hint"] = mask(c[f])
            else:
                d[f] = c[f]
        out["providers"][p] = d
    return out


def save(conn, data):
    """Merge the administrator's changes; secret fields left blank keep their stored value."""
    cfg = load(conn)
    if "mfa" in data:
        if data["mfa"] not in ("require", "skip"):
            raise SSOError("二次验证设置无效")
        cfg["mfa"] = data["mfa"]
    if "auto_link" in data:
        cfg["auto_link"] = bool(data["auto_link"])
    if "base_url" in data:
        b = str(data["base_url"] or "").strip().rstrip("/")
        if b and not (b.startswith("https://") or b.startswith("http://")) or len(b) > 200 or " " in b:
            raise SSOError("站点地址应以 https:// 开头，例如 https://monitor.example.com")
        cfg["base_url"] = b
    if "proxy" in data:
        px = str(data["proxy"] or "").strip()
        if px and not (px.startswith("http://") or px.startswith("https://")) or len(px) > 200 or " " in px:
            raise SSOError("出站代理应写成 http://主机:端口")
        cfg["proxy"] = px
    for p, src in (data.get("providers") or {}).items():
        if p not in PROVIDERS or not isinstance(src, dict):
            continue
        c = cfg["providers"][p]
        if p == "saml" and str(src.get("idp_metadata") or "").strip():
            import saml
            src = dict(src, **saml.parse_idp_metadata(str(src["idp_metadata"])))
        if "enabled" in src:
            c["enabled"] = bool(src["enabled"])
        for f in PROVIDERS[p]["fields"]:
            if src.get(f + "_clear"):
                c[f] = ""
                continue
            if f not in src:
                continue
            v = str(src[f] or "").strip()
            if f in SECRET_FIELDS and not v:
                continue                               # blank = keep the stored secret
            if len(v) > FIELD_MAX[f]:
                raise SSOError("%s 的 %s 太长" % (PROVIDERS[p]["label"], f))
            if f == "idp_cert" and v:
                import saml
                try:
                    saml.cert_keys(v)
                except Exception:
                    raise SSOError("IdP 证书格式无法识别（需要 PEM 或 Base64 的 X.509 证书）")
            if f in ("idp_sso_url",) and v and not v.startswith("https://") and not os.environ.get("MONITOR_SSO_ENDPOINTS"):
                raise SSOError("IdP 登录地址应以 https:// 开头")
            if f in ("private_key", "alipay_public_key") and v:
                try:
                    (load_ec_private if p == "apple" else load_rsa_private if f == "private_key"
                     else load_rsa_public)(v)
                except Exception:
                    raise SSOError("%s 的 %s 格式无法识别" % (PROVIDERS[p]["label"],
                                                           "私钥" if f == "private_key" else "支付宝公钥"))
            c[f] = v
        if c["enabled"] and not configured(cfg, p):
            raise SSOError("%s 还缺少必填项：%s" % (PROVIDERS[p]["label"],
                                               "、".join(f for f in REQUIRED[p] if not c.get(f))))
    mdb.set_meta(conn, META_KEY, json.dumps(cfg, ensure_ascii=False))
    conn.commit()
    return cfg


# ------------------------------------------------------------------ identities
def identities(conn, username):
    return [dict(r) for r in conn.execute(
        "SELECT provider, subject, email, name, created_at, last_used FROM user_identities WHERE username=? "
        "ORDER BY created_at", (username,))]


def find_user(conn, provider, subjects):
    for s in subjects:
        r = conn.execute("SELECT username FROM user_identities WHERE provider=? AND subject=?", (provider, s)).fetchone()
        if r:
            return r[0], s
    return None, None


def bind(conn, username, provider, ident):
    owner, _ = find_user(conn, provider, ident["subjects"])
    if owner and owner != username:
        raise SSOError("这个%s账号已绑定到其他平台账号" % PROVIDERS[provider]["label"].replace("企业单点登录", "企业单点登录"))
    if owner == username:
        return False
    if conn.execute("SELECT 1 FROM user_identities WHERE username=? AND provider=?", (username, provider)).fetchone():
        raise SSOError("你已经绑定了一个%s账号，请先解绑" % PROVIDERS[provider]["label"])
    now = int(time.time())
    conn.execute("INSERT INTO user_identities(provider, subject, username, email, name, created_at, last_used) "
                 "VALUES(?,?,?,?,?,?,?)", (provider, ident["subjects"][0], username, ident.get("email", "")[:200],
                                            ident.get("name", "")[:100], now, 0))
    conn.commit()
    return True


def unbind(conn, username, provider):
    n = conn.execute("DELETE FROM user_identities WHERE username=? AND provider=?", (username, provider)).rowcount
    conn.commit()
    return n


def auto_link_ok(cfg, provider, ident):
    """The provider must vouch for the address. Microsoft personal accounts, WeChat and Alipay do not;
    a work account (M365) only counts when the tenant is pinned (a multi-tenant app would accept any tenant,
    whose administrator can put any address on an account)."""
    if not cfg["auto_link"] or not ident.get("email") or not ident.get("email_verified"):
        return False
    if provider == "m365":
        return tenant_pinned(cfg["providers"]["m365"]["tenant"])
    return provider in ("google", "apple", "saml")


def auto_link_user(conn, ident):
    rows = conn.execute("SELECT username FROM users WHERE enabled=1 AND email<>'' AND lower(email)=?",
                        (ident["email"].strip().lower(),)).fetchall()
    return rows[0][0] if len(rows) == 1 else None


def tenant_pinned(t):
    return bool(t) and t.lower() not in ("common", "organizations", "consumers")


# ------------------------------------------------------------------ flow state (memory; a restart only voids sign-ins in progress)
_LOCK = threading.Lock()
_STATES = {}
_TICKETS = {}


def _sweep(d, ttl):
    now = time.time()
    for k in [k for k, v in d.items() if now - v["t"] > ttl]:
        d.pop(k, None)
    if len(d) > 2000:
        for k in sorted(d, key=lambda k: d[k]["t"])[:len(d) - 2000]:
            d.pop(k, None)


def new_state(provider, mode, username="", ver="", **extra):
    st = secrets.token_urlsafe(24)
    with _LOCK:
        _sweep(_STATES, STATE_TTL)
        _STATES[st] = dict(extra, t=time.time(), provider=provider, mode=mode, username=username, ver=str(ver),
                           nonce=secrets.token_urlsafe(16), verifier=secrets.token_urlsafe(48))
        return st, _STATES[st]


def take_state(st, provider):
    with _LOCK:
        _sweep(_STATES, STATE_TTL)
        s = _STATES.pop(str(st or ""), None)
    if not s or s["provider"] != provider:
        raise SSOError("登录请求已过期或无效，请重新开始")
    return s


def new_ticket(data):
    k = secrets.token_urlsafe(24)
    with _LOCK:
        _sweep(_TICKETS, TICKET_TTL)
        _TICKETS[k] = dict(data, t=time.time())
    return k


def take_ticket(k):
    with _LOCK:
        _sweep(_TICKETS, TICKET_TTL)
        return _TICKETS.pop(str(k or ""), None)


# ------------------------------------------------------------------ HTTP
def _opener(cfg):
    handlers = []
    if cfg.get("proxy"):
        handlers.append(urllib.request.ProxyHandler({"http": cfg["proxy"], "https": cfg["proxy"]}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def http(cfg, url, form=None, method=None):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data is not None else "GET"),
                                 headers={"Accept": "application/json", "User-Agent": "monitor-sso/1"})
    if data is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
    try:
        with _opener(cfg).open(req, timeout=HTTP_TIMEOUT) as r:
            raw = r.read(1 << 20).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read(1 << 16).decode("utf-8", "replace")
        try:
            j = json.loads(raw)
            msg = j.get("error_description") or j.get("error") or raw[:200]
        except ValueError:
            msg = raw[:200]
        raise SSOError("身份提供方返回错误（HTTP %d）：%s" % (e.code, msg))
    except Exception as e:
        raise SSOError("无法连接身份提供方：%s（服务器访问不到时，请在设置里填写出站代理）" % type(e).__name__)
    try:
        return raw, json.loads(raw)
    except ValueError:
        raise SSOError("身份提供方返回的内容无法识别")


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url_dec(s):
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_claims(tok):
    try:
        return json.loads(b64url_dec(str(tok).split(".")[1]).decode("utf-8"))
    except Exception:
        raise SSOError("身份令牌格式无效")


def check_claims(c, iss, aud, nonce):
    now = time.time()
    if iss is not None and c.get("iss") not in (iss if isinstance(iss, (list, tuple)) else [iss]):
        raise SSOError("身份令牌签发方不符")
    a = c.get("aud")
    if aud not in (a if isinstance(a, list) else [a]):
        raise SSOError("身份令牌不是发给本站的")
    if not c.get("exp") or float(c["exp"]) < now - 120:
        raise SSOError("身份令牌已过期")
    if nonce is not None and c.get("nonce") != nonce:
        raise SSOError("身份令牌校验失败（nonce）")


def truthy(v):
    return v is True or str(v).lower() == "true"


# ------------------------------------------------------------------ authorise URL per provider
def ms_tenant(p, cfg):
    return "consumers" if p == "microsoft" else (cfg["providers"]["m365"]["tenant"] or "organizations")


def authorize_url(cfg, p, redirect, state, st):
    c = cfg["providers"][p]
    challenge = b64url(hashlib.sha256(st["verifier"].encode()).digest())
    if p == "google":
        q = {"client_id": c["client_id"], "redirect_uri": redirect, "response_type": "code",
             "scope": "openid email profile", "state": state, "nonce": st["nonce"], "prompt": "select_account",
             "code_challenge": challenge, "code_challenge_method": "S256"}
        return ENDPOINTS["google_auth"] + "?" + urllib.parse.urlencode(q)
    if p in ("microsoft", "m365"):
        q = {"client_id": c["client_id"], "redirect_uri": redirect, "response_type": "code", "response_mode": "query",
             "scope": "openid email profile", "state": state, "nonce": st["nonce"], "prompt": "select_account",
             "code_challenge": challenge, "code_challenge_method": "S256"}
        return "%s/%s/oauth2/v2.0/authorize?%s" % (ENDPOINTS["ms_base"], urllib.parse.quote(ms_tenant(p, cfg)),
                                                    urllib.parse.urlencode(q))
    if p == "apple":
        q = {"client_id": c["client_id"], "redirect_uri": redirect, "response_type": "code",
             "response_mode": "form_post", "scope": "name email", "state": state, "nonce": st["nonce"]}
        return ENDPOINTS["apple_auth"] + "?" + urllib.parse.urlencode(q)
    if p == "wechat":
        q = [("appid", c["app_id"]), ("redirect_uri", redirect), ("response_type", "code"),
             ("scope", "snsapi_login"), ("state", state)]
        return ENDPOINTS["wechat_auth"] + "?" + urllib.parse.urlencode(q) + "#wechat_redirect"
    if p == "alipay":
        q = {"app_id": c["app_id"], "scope": "auth_user", "redirect_uri": redirect, "state": state}
        return ENDPOINTS["alipay_auth"] + "?" + urllib.parse.urlencode(q)
    raise SSOError("不支持的登录方式")


# ------------------------------------------------------------------ callback: code -> identity
def identity(cfg, p, params, redirect, st):
    """Returns {"subjects": [primary, alternates...], "email", "email_verified", "name"}."""
    err = params.get("error") or params.get("errcode")
    if err:
        if err in ("access_denied", "user_cancelled_authorize", "user_cancelled_login"):
            raise SSOError("已取消登录")
        raise SSOError("身份提供方返回：%s" % (params.get("error_description") or err))
    code = params.get("auth_code") if p == "alipay" else params.get("code")
    if not code:
        raise SSOError("已取消登录")
    c = cfg["providers"][p]
    if p == "google":
        _, tok = http(cfg, ENDPOINTS["google_token"], {"code": code, "client_id": c["client_id"],
                      "client_secret": c["client_secret"], "redirect_uri": redirect,
                      "grant_type": "authorization_code", "code_verifier": st["verifier"]})
        cl = jwt_claims(tok.get("id_token"))
        check_claims(cl, ["https://accounts.google.com", "accounts.google.com"], c["client_id"], st["nonce"])
        return {"subjects": [cl["sub"]], "email": cl.get("email", ""), "email_verified": truthy(cl.get("email_verified")),
                "name": cl.get("name") or cl.get("email", "")}
    if p in ("microsoft", "m365"):
        tenant = ms_tenant(p, cfg)
        _, tok = http(cfg, "%s/%s/oauth2/v2.0/token" % (ENDPOINTS["ms_base"], urllib.parse.quote(tenant)),
                      {"code": code, "client_id": c["client_id"], "client_secret": c["client_secret"],
                       "redirect_uri": redirect, "grant_type": "authorization_code", "code_verifier": st["verifier"],
                       "scope": "openid email profile"})
        cl = jwt_claims(tok.get("id_token"))
        tid = str(cl.get("tid") or "")
        check_claims(cl, "%s/%s/v2.0" % (ENDPOINTS["ms_base"], tid), c["client_id"], st["nonce"])
        if p == "microsoft":
            if tid != MS_CONSUMER_TENANT:
                raise SSOError("请使用个人 Microsoft 账号（工作或学校账号请选“Microsoft 365”）")
            return {"subjects": [cl["sub"]], "email": cl.get("email", ""), "email_verified": False,
                    "name": cl.get("name") or cl.get("email", "")}
        if tid == MS_CONSUMER_TENANT:
            raise SSOError("请使用工作或学校账号（个人账号请选“Microsoft”）")
        want = c["tenant"]
        if tenant_pinned(want) and "." not in want and tid.lower() != want.lower():
            raise SSOError("这个账号不属于允许登录的组织")
        if tenant_pinned(want) and "." in want:            # tenant given as a domain: compare with its discovery document
            _, disc = http(cfg, "%s/%s/v2.0/.well-known/openid-configuration" % (ENDPOINTS["ms_base"],
                                                                                urllib.parse.quote(want)))
            if str(disc.get("issuer", "")).rstrip("/") != cl.get("iss", "").rstrip("/"):
                raise SSOError("这个账号不属于允许登录的组织")
        oid = cl.get("oid") or cl.get("sub")
        email = cl.get("email") or cl.get("preferred_username") or ""
        return {"subjects": ["%s:%s" % (tid, oid)], "email": email, "email_verified": tenant_pinned(want),
                "name": cl.get("name") or email}
    if p == "apple":
        _, tok = http(cfg, ENDPOINTS["apple_token"], {"code": code, "client_id": c["client_id"],
                      "client_secret": apple_client_secret(c), "redirect_uri": redirect,
                      "grant_type": "authorization_code"})
        cl = jwt_claims(tok.get("id_token"))
        check_claims(cl, "https://appleid.apple.com", c["client_id"], st["nonce"])
        name = ""
        try:                                           # Apple sends the name only on the very first authorisation
            u = json.loads(params.get("user") or "{}").get("name") or {}
            name = ("%s %s" % (u.get("firstName", ""), u.get("lastName", ""))).strip()
        except ValueError:
            pass
        return {"subjects": [cl["sub"]], "email": cl.get("email", ""), "email_verified": truthy(cl.get("email_verified")),
                "name": name or cl.get("email", "")}
    if p == "wechat":
        _, tok = http(cfg, ENDPOINTS["wechat_token"] + "?" + urllib.parse.urlencode(
            {"appid": c["app_id"], "secret": c["app_secret"], "code": code, "grant_type": "authorization_code"}))
        if tok.get("errcode"):
            raise SSOError("微信返回错误：%s %s" % (tok.get("errcode"), tok.get("errmsg", "")))
        openid, unionid = tok.get("openid", ""), tok.get("unionid", "")
        if not openid:
            raise SSOError("微信没有返回用户标识")
        name = ""
        try:
            _, ui = http(cfg, ENDPOINTS["wechat_user"] + "?" + urllib.parse.urlencode(
                {"access_token": tok.get("access_token", ""), "openid": openid}))
            name = ui.get("nickname", "")
            unionid = unionid or ui.get("unionid", "")
        except SSOError:
            pass
        subs = (["union:" + unionid] if unionid else []) + ["open:" + openid]
        return {"subjects": subs, "email": "", "email_verified": False, "name": name or "微信用户"}
    if p == "alipay":
        if params.get("app_id") and params["app_id"] != c["app_id"]:
            raise SSOError("支付宝回调的应用不符")
        res = alipay_call(cfg, c, "alipay.system.oauth.token", {"grant_type": "authorization_code", "code": code})
        uid, oid = res.get("user_id", ""), res.get("open_id", "")
        if not (uid or oid):
            raise SSOError("支付宝没有返回用户标识")
        subs = (["uid:" + uid] if uid else []) + (["open:" + oid] if oid else [])
        return {"subjects": subs, "email": "", "email_verified": False, "name": "支付宝用户"}
    raise SSOError("不支持的登录方式")


# ------------------------------------------------------------------ Alipay gateway (RSA2 = SHA256withRSA)
def alipay_call(cfg, c, method, biz):
    params = {"app_id": c["app_id"], "method": method, "format": "JSON", "charset": "utf-8", "sign_type": "RSA2",
              "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + 8 * 3600)), "version": "1.0"}
    params.update(biz)
    content = "&".join("%s=%s" % (k, params[k]) for k in sorted(params) if params[k] != "")
    params["sign"] = base64.b64encode(rsa_sign_sha256(load_rsa_private(c["private_key"]), content.encode())).decode()
    raw, j = http(cfg, ENDPOINTS["alipay_gateway"], params)
    node = method.replace(".", "_") + "_response"
    if "error_response" in j:
        e = j["error_response"]
        raise SSOError("支付宝返回错误：%s" % (e.get("sub_msg") or e.get("msg") or e.get("code")))
    res = j.get(node)
    if not isinstance(res, dict):
        raise SSOError("支付宝返回的内容无法识别")
    if c.get("alipay_public_key") and j.get("sign"):
        signed = _json_member(raw, node)
        if not signed or not rsa_verify_sha256(load_rsa_public(c["alipay_public_key"]), signed.encode(),
                                               base64.b64decode(j["sign"])):
            raise SSOError("支付宝返回内容的签名校验失败")
    return res


def _json_member(raw, key):
    """The exact text of the object value of `key` (Alipay signs the raw text, not a re-serialisation)."""
    i = raw.find('"%s"' % key)
    if i < 0:
        return ""
    i = raw.find("{", i)
    depth, j, in_str, esc = 0, i, False, False
    while j < len(raw):
        ch = raw[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return raw[i:j + 1]
        j += 1
    return ""


# ------------------------------------------------------------------ keys: minimal DER reader
def _pem_der(text):
    t = str(text).strip()
    if "-----BEGIN" in t:
        t = "".join(l for l in t.splitlines() if l and not l.startswith("-----"))
    return base64.b64decode("".join(t.split()))


def _der(b, i=0):
    """Return (tag, content_start, content_end) of the element at i."""
    tag = b[i]
    ln = b[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[j:j + n], "big")
        j += n
    return tag, j, j + ln


def _children(b, start, end):
    out, i = [], start
    while i < end:
        tag, s, e = _der(b, i)
        out.append((tag, s, e))
        i = e
    return out


def _int(b, el):
    return int.from_bytes(b[el[1]:el[2]], "big")


OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_EC = bytes.fromhex("2a8648ce3d0201")
OID_P256 = bytes.fromhex("2a8648ce3d030107")


def load_rsa_private(text):
    """PKCS#1 ("BEGIN RSA PRIVATE KEY") or PKCS#8 ("BEGIN PRIVATE KEY", the Alipay tool's default), PEM or bare base64."""
    b = _pem_der(text)
    tag, s, e = _der(b)
    kids = _children(b, s, e)
    if len(kids) == 3 and kids[1][0] == 0x30:                # PKCS#8 wrapper
        alg = _children(b, kids[1][1], kids[1][2])
        if b[alg[0][1]:alg[0][2]] != OID_RSA:
            raise ValueError("not an RSA key")
        inner = b[kids[2][1]:kids[2][2]]
        return load_rsa_private_der(inner)
    return load_rsa_private_der(b)


def load_rsa_private_der(b):
    tag, s, e = _der(b)
    k = _children(b, s, e)
    n, d = _int(b, k[1]), _int(b, k[3])
    if n.bit_length() < 1024:
        raise ValueError("key too short")
    return {"n": n, "d": d}


def load_rsa_public(text):
    b = _pem_der(text)
    tag, s, e = _der(b)
    kids = _children(b, s, e)
    if kids[0][0] == 0x30:                                    # SubjectPublicKeyInfo
        bits = b[kids[1][1] + 1:kids[1][2]]
        tag, s, e = _der(bits)
        k = _children(bits, s, e)
        return {"n": _int(bits, k[0]), "e": _int(bits, k[1])}
    return {"n": _int(b, kids[0]), "e": _int(b, kids[1])}     # PKCS#1 RSAPublicKey


SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _emsa(msg, nbytes):
    t = SHA256_PREFIX + hashlib.sha256(msg).digest()
    return b"\x00\x01" + b"\xff" * (nbytes - len(t) - 3) + b"\x00" + t


def rsa_sign_sha256(key, msg):
    k = (key["n"].bit_length() + 7) // 8
    m = int.from_bytes(_emsa(msg, k), "big")
    return pow(m, key["d"], key["n"]).to_bytes(k, "big")


def rsa_verify_sha256(key, msg, sig):
    k = (key["n"].bit_length() + 7) // 8
    if len(sig) != k:
        return False
    m = pow(int.from_bytes(sig, "big"), key["e"], key["n"]).to_bytes(k, "big")
    return hmac.compare_digest(m, _emsa(msg, k))


# ------------------------------------------------------------------ Apple: ES256 client secret (P-256 ECDSA, RFC 6979)
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _inv(x, m):
    return pow(x, m - 2, m)                                   # m is prime


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] + A) * _inv(2 * p1[1], P) % P
    else:
        lam = (p2[1] - p1[1]) * _inv(p2[0] - p1[0], P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return x, (lam * (p1[0] - x) - p1[1]) % P


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def load_ec_private(text):
    """Apple's .p8 file (PKCS#8, P-256)."""
    b = _pem_der(text)
    tag, s, e = _der(b)
    kids = _children(b, s, e)
    if len(kids) >= 3 and kids[1][0] == 0x30:
        alg = _children(b, kids[1][1], kids[1][2])
        if b[alg[0][1]:alg[0][2]] != OID_EC or (len(alg) > 1 and b[alg[1][1]:alg[1][2]] != OID_P256):
            raise ValueError("not a P-256 key")
        inner = b[kids[2][1]:kids[2][2]]
    else:
        inner = b                                              # SEC1 "BEGIN EC PRIVATE KEY"
    tag, s, e = _der(inner)
    k = _children(inner, s, e)
    d = int.from_bytes(inner[k[1][1]:k[1][2]], "big")
    if not 0 < d < N:
        raise ValueError("bad key")
    return d


def _rfc6979_k(d, h1):
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 0 < k < N:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def es256_sign(d, msg):
    h1 = hashlib.sha256(msg).digest()
    z = int.from_bytes(h1, "big")
    while True:
        k = _rfc6979_k(d, h1)
        r = _mul(k, G)[0] % N
        s = _inv(k, N) * (z + r * d) % N
        if r and s:
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        h1 = hashlib.sha256(h1).digest()


def apple_client_secret(c):
    now = int(time.time())
    head = b64url(json.dumps({"alg": "ES256", "kid": c["key_id"]}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"iss": c["team_id"], "iat": now, "exp": now + 300, "aud": "https://appleid.apple.com",
                              "sub": c["client_id"]}, separators=(",", ":")).encode())
    sig = es256_sign(load_ec_private(c["private_key"]), (head + "." + body).encode())
    return head + "." + body + "." + b64url(sig)


def reach(cfg, p):
    """Settings page: can this server reach the provider (directly or through the proxy)?"""
    urls = {"google": "https://accounts.google.com/.well-known/openid-configuration",
            "microsoft": ENDPOINTS["ms_base"] + "/consumers/v2.0/.well-known/openid-configuration",
            "m365": ENDPOINTS["ms_base"] + "/%s/v2.0/.well-known/openid-configuration" % urllib.parse.quote(ms_tenant("m365", cfg)),
            "apple": "https://appleid.apple.com/.well-known/openid-configuration",
            "wechat": ENDPOINTS["wechat_token"], "alipay": ENDPOINTS["alipay_gateway"],
            "saml": cfg["providers"]["saml"].get("idp_sso_url") or ""}
    url = urls.get(p)
    if not url:
        raise SSOError("请先填写 IdP 登录地址" if p == "saml" else "未知的登录方式")
    t = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": "monitor-sso/1"})
    try:
        with _opener(cfg).open(req, timeout=HTTP_TIMEOUT) as r:
            code = r.status if hasattr(r, "status") else r.getcode()
    except urllib.error.HTTPError as e:
        code = e.code                                   # an HTTP answer still proves the server is reachable
    except Exception as e:
        raise SSOError("连不上 %s（%s）。%s" % (urllib.parse.urlsplit(url).netloc, type(e).__name__,
                       "已经通过出站代理，请检查代理。" if cfg.get("proxy") else "如果服务器访问不了外网，请填写出站代理。"))
    return "可以连通 %s（HTTP %d，%d 毫秒%s）" % (urllib.parse.urlsplit(url).netloc, code, (time.time() - t) * 1000,
                                         "，经过代理" if cfg.get("proxy") else "")
