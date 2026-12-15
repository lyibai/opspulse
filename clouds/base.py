# -*- coding: utf-8 -*-
"""Cloud adapter base: credential references, HTTP, template field paths, normalised records.

Credentials are never stored or passed around in clear. An account holds a reference:
    env:NAME            environment variable of the OpsPulse services (monitor.env), value JSON or "id:secret"
    file:/path.json     a JSON file readable only by the service account (mode 600/400), under MONITOR_ETC/cloud
    role:               the instance role / managed identity of the server OpsPulse runs on (AWS, Azure, Alibaba Cloud)
    demo:               demonstration data (demo installations only)
The secret is read at the moment of the call and dropped afterwards; errors are scrubbed before they are stored,
returned by the API or shown to the AI assistant.

Normalised records
    resource  {"id", "name", "type", "region", "zone", "status" (running|stopped|starting|stopping|error|unknown),
               "spec", "cpus", "mem_gb", "ip_private", "ip_public", "created", "expires", "raw_status"}
    metrics   {"cpu": %, "mem": %, "net_in": B/s, "net_out": B/s}  (missing keys = not offered by the cloud)
    billing   {"period": "YYYY-MM", "amount", "currency", "items": [{"service", "amount"}]}
"""
import json
import os
import re
import socket
import ssl
import stat
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPSHandler, HTTPHandler

ETC = os.environ.get("MONITOR_ETC") or "/etc/opspulse"
RE_REF = re.compile(r"^(env:[A-Z][A-Z0-9_]{1,63}|file:/[A-Za-z0-9._/-]{1,200}\.json|role:|demo:|vault:)$")
TIMEOUT = 20


class CloudError(Exception):
    """A cloud call failed; the message is safe to show (no secrets)."""


def valid_ref(ref):
    return bool(RE_REF.match(str(ref or "")))


def cloud_dir():
    return os.path.join(ETC, "cloud")


def resolve(ref):
    """Credential reference -> dict (kept in memory for one call only)."""
    ref = str(ref or "")
    if not valid_ref(ref):
        raise CloudError("凭据引用格式不对（env:变量名 / file:/路径.json / role: / demo:）")
    if ref.startswith("env:"):
        v = os.environ.get(ref[4:], "")
        if not v:
            raise CloudError("环境变量 %s 未设置（在 monitor.env 中设置后重启服务）" % ref[4:])
        v = v.strip()
        if v.startswith("{"):
            try:
                return json.loads(v)
            except ValueError:
                raise CloudError("环境变量 %s 不是有效的 JSON" % ref[4:])
        if ":" in v:
            a, b = v.split(":", 1)
            return {"id": a, "secret": b}
        raise CloudError("环境变量 %s 的格式应为 JSON 或 “id:secret”" % ref[4:])
    if ref.startswith("file:"):
        path = os.path.realpath(ref[5:])
        base = os.path.realpath(cloud_dir())
        if not path.startswith(base + os.sep):
            raise CloudError("凭据文件必须放在 %s 下" % base)
        try:
            st = os.stat(path)
        except OSError:
            raise CloudError("找不到凭据文件 %s" % ref[5:])
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise CloudError("凭据文件 %s 权限过宽，请改为 600" % ref[5:])
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            raise CloudError("凭据文件 %s 无法读取或不是 JSON" % ref[5:])
    if ref == "role:":
        return {"role": True}
    return {"demo": True}


def pick(c, *names):
    for n in names:
        if c.get(n):
            return str(c[n])
    return ""


# ------------------------------------------------------------------ HTTP
_SCRUB = [re.compile(r"(Signature|signature|AccessKeyId|Credential|secret|token|password|client_secret)=[^&\s\"']+"),
          re.compile(r"(Authorization:?\s*)\S+.*", re.I)]


def scrub(msg, secrets=()):
    s = str(msg)
    for x in secrets:
        if x and len(str(x)) >= 6:
            s = s.replace(str(x), "***")
    for r in _SCRUB:
        s = r.sub(lambda m: m.group(1) + ("=***" if not m.group(1).lower().startswith("authorization") else "***"), s)
    return s[:400]


def http(method, url, headers=None, body=None, timeout=TIMEOUT, secrets=(), raw=False):
    """-> parsed JSON (or text when raw / not JSON). Raises CloudError with a scrubbed message."""
    data = body if isinstance(body, (bytes, type(None))) else (json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else str(body).encode("utf-8"))
    req = Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data is not None and "Content-Type" not in (headers or {}) and "content-type" not in (headers or {}):
        req.add_header("Content-Type", "application/json")
    opener = build_opener(HTTPHandler(), HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
    except HTTPError as e:
        try:
            detail = e.read().decode("utf-8", "replace")
        except Exception:
            detail = ""
        raise CloudError(scrub("HTTP %d %s" % (e.code, _err_detail(detail)), secrets))
    except (URLError, socket.timeout, ssl.SSLError, ConnectionError, OSError) as e:
        raise CloudError(scrub("连接失败：%s" % getattr(e, "reason", e), secrets))
    if raw:
        return text
    t = text.strip()
    if t.startswith("{") or t.startswith("["):
        try:
            return json.loads(t)
        except ValueError:
            pass
    return text


def _err_detail(text):
    t = (text or "").strip()
    try:
        j = json.loads(t)
        for path in ("Message", "message", "Response.Error.Message", "error.message", "ResponseMetadata.Error.Message",
                     "Error.Message", "error_description", "code"):
            v = get(j, path)
            if v:
                return str(v)[:200]
    except ValueError:
        m = re.search(r"<Message>(.*?)</Message>", t)
        if m:
            return m.group(1)[:200]
    return t[:200]


# ------------------------------------------------------------------ field paths (templates)
def get(obj, path, default=None):
    """'a.b.0.c' / 'a.b[].c' (list map) / 'a.b|join' (list -> 'x, y')."""
    if path in (None, ""):
        return default
    join = False
    if path.endswith("|join"):
        path, join = path[:-5], True
    cur = [obj]
    multi = False
    for part in path.split("."):
        nxt = []
        for c in cur:
            if part.endswith("[]"):
                v = c.get(part[:-2]) if isinstance(c, dict) else None
                if isinstance(v, list):
                    nxt.extend(v)
                multi = True
            elif isinstance(c, dict):
                if part in c:
                    nxt.append(c[part])
            elif isinstance(c, list) and part.isdigit() and int(part) < len(c):
                nxt.append(c[int(part)])
        cur = nxt
    if not cur:
        return default
    if multi or join:
        if join:
            flat = []
            for v in cur:
                flat.extend(v if isinstance(v, list) else [v])
            cur = flat
        vals = [v for v in cur if v not in (None, "")]
        return ", ".join(str(v) for v in vals) if join else vals
    return cur[0]


STATUS_MAP = {"running": "running", "run": "running", "active": "running", "poweredon": "running", "vm running": "running",
              "stopped": "stopped", "stop": "stopped", "shutoff": "stopped", "deallocated": "stopped", "vm deallocated": "stopped",
              "vm stopped": "stopped", "terminated": "stopped", "stopping": "stopping", "starting": "starting", "pending": "starting",
              "provisioning": "starting", "rebooting": "starting", "expired": "stopped", "error": "error", "failed": "error",
              "launch_failed": "error", "creating": "starting"}


def norm_status(v):
    s = str(v or "").strip().lower().replace("powerstate/", "").replace("_", " ").replace("-", " ")
    return STATUS_MAP.get(s, STATUS_MAP.get(s.replace(" ", ""), "unknown"))


def num(v):
    try:
        f = float(v)
        return f if f == f else None
    except (TypeError, ValueError):
        return None


def map_resource(item, fields, rtype, region):
    """Template field map -> normalised resource."""
    out = {"type": rtype, "region": region}
    for k in ("id", "name", "zone", "spec", "cpus", "mem_gb", "ip_private", "ip_public", "created", "expires", "raw_status"):
        f = fields.get(k)
        if f:
            v = get(item, f)
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v if x not in (None, ""))
            out[k] = v
    if "mem_mb" in fields and out.get("mem_gb") in (None, ""):
        mb = num(get(item, fields["mem_mb"]))
        out["mem_gb"] = round(mb / 1024, 1) if mb else None
    out["status"] = norm_status(out.get("raw_status"))
    out["id"] = str(out.get("id") or "")
    out["name"] = str(out.get("name") or out["id"])[:120]
    return out


class Adapter(object):
    """One cloud account. Subclasses implement the provider calls; the template supplies field paths and API names."""
    provider = "base"
    write_actions = ("start", "stop", "reboot")

    def __init__(self, account, template):
        self.acc = account
        self.tpl = template or {}
        self.regions = [r.strip() for r in str(account.get("regions") or "").split(",") if r.strip()] or [self.default_region()]
        self.endpoint = (account.get("endpoint") or "").rstrip("/")
        self._cred = None

    def default_region(self):
        return ""

    def cred(self):
        if self._cred is None:
            if self.acc.get("cred_ref") == "vault:":          # 1.6.3: keys entered in the console, stored encrypted
                c = self.acc.get("_secret")
                if not isinstance(c, dict) or not c:
                    raise CloudError("这个云账号还没有保存密钥（或密钥无法解密），请在“编辑云账号”中重新填写")
                self._cred = dict(c)
            else:
                self._cred = resolve(self.acc.get("cred_ref"))
        return self._cred

    def secrets(self):
        c = self._cred or {}
        return [v for k, v in c.items() if isinstance(v, str) and k not in ("region", "tenant", "tenant_id", "subscription", "subscription_id")]

    def base(self, default):
        """Endpoint override (tests, private regions)."""
        return self.endpoint or default

    def rtypes(self):
        return [r for r in self.tpl.get("resources") or [] if isinstance(r, dict)]

    # interface ----------------------------------------------------------
    def test_connection(self):
        raise NotImplementedError

    def list_resources(self):
        raise NotImplementedError

    def get_metrics(self, res):
        return {}

    def metric_error(self, res, key, err):
        """1.6.4: a failed monitoring call is kept (first one per resource type + metric) so the account shows *why* a
        resource has no CPU / memory (no monitoring permission, metric name not offered, plug-in missing ...)."""
        errs = self.__dict__.setdefault("metric_errors", {})
        k = (str(res.get("type") or "-"), str(key))
        if k not in errs and len(errs) < 20:
            errs[k] = str(err)[:200]

    def list_billing(self, period):
        return None

    def action(self, res, what):
        raise CloudError("这家云暂不支持该操作")

    def close(self):
        self._cred = None


def period_bounds(period):
    """'YYYY-MM' -> (first day 'YYYY-MM-01', first day of next month)."""
    y, m = [int(x) for x in period.split("-")]
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    return "%04d-%02d-01" % (y, m), "%04d-%02d-01" % (ny, nm)


def utc_iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def qs(d):
    return urlencode(d)
