# -*- coding: utf-8 -*-
"""Provider adapters. Every call: resolve credential reference -> sign -> request -> map with the template.

Python 3.6 standard library only; no cloud SDK is required. (If an operator prefers an official SDK, the "generic"
adapter plus a small local gateway is the supported route; the built-in adapters never import one.)
"""
import datetime
import json
import math
import random
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit

from . import sign
from .base import (Adapter, CloudError, get, http, map_resource, norm_status, num, period_bounds, pick, qs, resolve,
                   utc_iso, cloud_dir)

MAX_PAGES = 20
PARALLEL = 8                  # 1.6.5: region x resource-type calls at a time


def _fill(v, **kw):
    if isinstance(v, str):
        for k, x in kw.items():
            v = v.replace("{%s}" % k, str(x))
        return v
    if isinstance(v, dict):
        return {k: _fill(x, **kw) for k, x in v.items()}
    if isinstance(v, list):
        return [_fill(x, **kw) for x in v]
    return v


BENIGN = ("not available in region", "unsupportedregion", "invalidregion", "invalid region", "region is not supported",
          "not supported in", "notopen", "not open", "serviceunavailable in region", "unsupported operation in region",
          "invalidparameter.region", "opt-in", "authfailure.unauthorizedoperation.region", "nosuchregion", "regionid",
          "service not activated", "未开通", "invalidaction.notfound", "endpoint", "name or service not known",
          "nodename nor servname")


def benign(msg):
    """Errors that only mean "this product / region does not apply to this account" (skipped quietly)."""
    m = str(msg).lower()
    return any(b in m for b in BENIGN)


def _items(obj, path):
    if not path:
        return obj if isinstance(obj, list) else []
    v = get(obj, path)
    if isinstance(v, dict):
        return [v]
    return v if isinstance(v, list) else []


class _Signed(Adapter):
    """Common pieces for the signed REST/RPC adapters."""

    def target(self, host):
        if self.endpoint:
            return self.endpoint, urlsplit(self.endpoint).netloc
        return "https://" + host, host

    def default_region(self):
        return self.tpl.get("default_region") or ""

    def _resources(self, fetch_page):
        """Every region x resource type on its own: one failing region / product (not offered there, not activated,
        no permission) is a warning, never the end of the account's poll. Fails only when nothing at all worked.
        1.6.5: the calls run in parallel (PARALLEL at a time); results keep region / type order."""
        jobs = [(region, _fill(rt, region=region)) for region in self.regions for rt in self.rtypes()]

        def one(job):
            region, t = job
            try:
                return region, t, fetch_page(t, region), None
            except CloudError as e:
                return region, t, None, e
        if len(jobs) > 1:
            with ThreadPoolExecutor(max_workers=min(PARALLEL, len(jobs))) as ex:
                done = list(ex.map(one, jobs))
        else:
            done = [one(j) for j in jobs]
        out, errors, ok, quiet = [], [], 0, []
        self.warnings = []
        for region, t, items, err in done:
            if err is not None:
                msg = str(err)
                if benign(msg):
                    quiet.append(err)
                else:
                    errors.append(err)
                    self.warnings.append("%s / %s：%s" % (region or "-", t.get("type"), msg[:160]))
                continue
            ok += 1
            for item in items:
                r = map_resource(item, t.get("fields") or {}, t.get("type"), region)
                sm = t.get("status_map")
                if sm and str(r.get("raw_status")) in sm:
                    r["status"] = sm[str(r["raw_status"])]
                if t.get("console_url"):
                    r["console_url"] = _fill(t["console_url"], id=r["id"], region=region)
                if r["id"]:
                    out.append(r)
        if not ok and (errors or quiet):
            raise (errors or quiet)[0]
        return out

    def discover_regions(self):
        """All regions the account can use, from the template's "regions" calls (union). [] = keep the current list."""
        found = []
        for spec in self.tpl.get("regions") or []:
            if not isinstance(spec, dict):
                continue
            if spec.get("static"):
                found += [x for x in spec["static"] if x not in found]
                continue
            try:
                j = self.region_call(_fill(spec, region=self.default_region()))
            except CloudError:
                continue
            for it in _items(j, spec.get("items")):
                v = it.get(spec.get("field") or "RegionId") if isinstance(it, dict) else it
                if spec.get("state") and isinstance(it, dict) and str(it.get(spec["state"]) or "").upper() not in ("AVAILABLE", "READY", ""):
                    continue
                if v and str(v) not in found:
                    found.append(str(v))
        return found

    def region_call(self, spec):
        raise CloudError("no region discovery")

    def _rt(self, res):
        for rt in self.rtypes():
            if rt.get("type") == res.get("type"):
                out = _fill(rt, region=res.get("region") or self.regions[0])
                off = getattr(self, "metrics_off", None)            # 1.6.7: metrics switched off for the account
                if off and isinstance(out.get("metrics"), dict) and isinstance(out["metrics"].get("names"), dict):
                    out = dict(out, metrics=dict(out["metrics"], names={k: v for k, v in out["metrics"]["names"].items() if k not in off}))
                    if not out["metrics"]["names"]:
                        out["metrics"] = {}
                return out
        return {}


# ------------------------------------------------------------------ Alibaba Cloud
class Aliyun(_Signed):
    provider = "aliyun"

    def _keys(self):
        c = self.cred()
        if c.get("role"):
            base = "http://100.100.100.200/latest/meta-data/ram/security-credentials/"
            name = str(http("GET", base, raw=True, timeout=3)).strip().splitlines()[0]
            j = http("GET", base + name, timeout=3)
            return j.get("AccessKeyId"), j.get("AccessKeySecret"), j.get("SecurityToken")
        return pick(c, "access_key_id", "AccessKeyId", "id"), pick(c, "access_key_secret", "AccessKeySecret", "secret"), None

    def call(self, host, version, action, params=None):
        kid, sec, tok = self._keys()
        p = dict(params or {})
        p.update({"Action": action, "Version": version})
        if tok:
            p["SecurityToken"] = tok
        base, _ = self.target(host)
        return http("GET", base + "/?" + sign.aliyun_rpc(p, kid, sec), secrets=self.secrets() + [sec or "", tok or ""])

    def test_connection(self):
        t = _fill(self.tpl.get("test") or {}, region=self.regions[0])
        self.call(t["host"], t["version"], t["action"], {"RegionId": self.regions[0]})
        return True

    def region_call(self, spec):
        return self.call(spec["host"], spec["version"], spec["action"], dict(spec.get("params") or {}))

    def list_resources(self):
        def pages(t, region):
            pg, n, total, out = t.get("page") or {}, 1, None, []
            while n <= MAX_PAGES:
                p = dict(t.get("params") or {})
                if pg.get("number"):
                    p[pg["number"]] = n
                j = self.call(t["host"], t["version"], t["action"], p)
                got = _items(j, t.get("items"))
                out.extend(got)
                total = num(get(j, pg.get("total"))) if pg.get("total") else None
                if not got or total is None or len(out) >= total:
                    break
                n += 1
            return out
        return self._resources(pages)

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        out = {}
        for key, name in (m.get("names") or {}).items():
            try:
                j = self.call(m["host"], m["version"], m["action"], {
                    "Namespace": m["namespace"], "MetricName": name, "Dimensions": json.dumps([{m["dim"]: res["id"]}])})
                dps = j.get("Datapoints")
                if isinstance(dps, str):
                    dps = json.loads(dps or "[]")
                if dps:
                    out[key] = num(dps[-1].get(m.get("value") or "Average"))
            except (CloudError, ValueError) as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        j = self.call(b["host"], b["version"], b["action"], {b.get("period_param") or "BillingCycle": period})
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, b.get("currency") or "CNY")

    def action(self, res, what):
        a = self._rt(res).get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        rt = self._rt(res)
        self.call(rt["host"], rt["version"], a[what], {a.get("id_param") or "InstanceId": res["id"], "RegionId": res.get("region")})
        return True


# ------------------------------------------------------------------ Tencent Cloud
class Tencent(_Signed):
    provider = "tencent"

    def call(self, service, host, version, action, region, body):
        c = self.cred()
        sid, sk = pick(c, "secret_id", "SecretId", "id"), pick(c, "secret_key", "SecretKey", "secret")
        payload = json.dumps(body or {}).encode("utf-8")
        base, shost = self.target(host)
        h = sign.tc3(service, shost, action, version, region, payload, sid, sk)
        j = http("POST", base + "/", headers=h, body=payload, secrets=self.secrets())
        err = get(j, "Response.Error.Message")
        if err:
            raise CloudError("%s：%s" % (get(j, "Response.Error.Code") or "Error", err))
        return j

    def test_connection(self):
        t = self.tpl.get("test") or {}
        self.call(t["service"], t["host"], t["version"], t["action"], self.regions[0], {})
        return True

    def region_call(self, spec):
        return self.call(spec["service"], spec["host"], spec["version"], spec["action"], spec.get("region") or self.default_region(), {})

    def list_resources(self):
        def pages(t, region):
            pg, off, out = t.get("page") or {}, 0, []
            for _ in range(MAX_PAGES):
                p = dict(t.get("params") or {})
                p[pg.get("offset") or "Offset"] = off
                j = self.call(t["service"], t["host"], t["version"], t["action"], region, p)
                got = _items(j, t.get("items"))
                out.extend(got)
                total = num(get(j, pg.get("total") or "Response.TotalCount"))
                off += len(got)
                if not got or total is None or off >= total:
                    break
            return out
        return self._resources(pages)

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        out, now = {}, int(time.time())
        for key, name in (m.get("names") or {}).items():
            try:
                j = self.call(m["service"], m["host"], m["version"], m["action"], res.get("region"), {
                    "Namespace": m["namespace"], "MetricName": name, "Period": 300,
                    "StartTime": _cst(now - 1800), "EndTime": _cst(now),
                    "Instances": [{"Dimensions": [{"Name": m["dim"], "Value": res["id"]}]}]})
                vals = get(j, "Response.DataPoints.0.Values") or []
                if vals:
                    out[key] = num(vals[-1])
            except CloudError as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        start, end = period_bounds(period)
        last = (datetime.date(*[int(x) for x in end.split("-")]) - datetime.timedelta(days=1)).isoformat()
        j = self.call(b["service"], b["host"], b["version"], b["action"], "", {
            "BeginTime": start + " 00:00:00", "EndTime": last + " 23:59:59"})
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, b.get("currency") or "CNY")

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        self.call(rt["service"], rt["host"], rt["version"], a[what], res.get("region"), {a.get("id_param") or "InstanceIds": [res["id"]]})
        return True


def _cst(ts):
    return datetime.datetime.utcfromtimestamp(ts + 8 * 3600).strftime("%Y-%m-%dT%H:%M:%S+08:00")


# ------------------------------------------------------------------ Baidu AI Cloud
class Baidu(_Signed):
    provider = "baidu"

    def call(self, method, host, path, query=None, body=None):
        c = self.cred()
        ak, sk = pick(c, "access_key", "ak", "id"), pick(c, "secret_key", "sk", "secret")
        data = json.dumps(body).encode("utf-8") if body is not None else b""
        base, shost = self.target(host)
        h = sign.bce(method, shost, path, query or {}, ak, sk, body=data)
        if data:
            h["Content-Type"] = "application/json"
        q = ("?" + "&".join("%s=%s" % (quote(str(k), safe=""), quote(str(v), safe="")) for k, v in sorted((query or {}).items()))) if query else ""
        return http(method, base + quote(path, safe="/-_.~") + q, headers=h, body=data or (b"" if method in ("PUT", "POST") else None),
                    secrets=self.secrets())

    def test_connection(self):
        t = _fill(self.tpl.get("test") or {}, region=self.regions[0])
        self.call("GET", t["host"], t["path"], t.get("params"))
        return True

    def list_resources(self):
        def pages(t, region):
            pg, marker, out = t.get("page") or {}, None, []
            for _ in range(MAX_PAGES):
                q = dict(t.get("params") or {})
                if marker:
                    q[pg.get("marker") or "marker"] = marker
                j = self.call("GET", t["host"], t["path"], q)
                out.extend(_items(j, t.get("items")))
                marker = get(j, pg.get("next") or "nextMarker")
                if not marker or not j.get("isTruncated", True):
                    break
            return out
        return self._resources(pages)

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        user = pick(self.cred(), "user_id", "userId")
        if not m or not user:
            return {}
        out, now = {}, int(time.time())
        for key, name in (m.get("names") or {}).items():
            try:
                path = _fill(m["path"], user=user, metric=name)
                j = self.call("GET", m["host"], path, {"dimensions": "%s:%s" % (m.get("dim") or "InstanceId", res["id"]),
                                                       "statistics[]": m.get("value") or "average", "periodInSecond": 300,
                                                       "startTime": utc_iso(now - 1800), "endTime": utc_iso(now)})
                dps = j.get("dataPoints") or []
                if dps:
                    out[key] = num(dps[-1].get(m.get("value") or "average"))
            except CloudError as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        j = self.call("GET", b["host"], b["path"], {b.get("period_param") or "month": period})
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, "CNY")

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        self.call("PUT", rt["host"], "/v2/instance/" + res["id"], {a[what]: ""}, body={})
        return True


# ------------------------------------------------------------------ Volcengine
class Volcengine(_Signed):
    provider = "volcengine"

    def call(self, service, host, version, action, region, params=None, body=None):
        c = self.cred()
        kid, sk = pick(c, "access_key_id", "AccessKeyId", "id"), pick(c, "secret_access_key", "SecretAccessKey", "secret")
        q = {"Action": action, "Version": version}
        if body is None:
            q.update({k: v for k, v in (params or {}).items()})
        data = json.dumps(body).encode("utf-8") if body is not None else b""
        base, shost = self.target(host)
        h = sign.volc("POST" if data else "GET", shost, "/", q, data, region or "cn-beijing", service, kid, sk)
        if data:
            h["Content-Type"] = "application/json"
        j = http("POST" if data else "GET", base + "/?" + "&".join("%s=%s" % (quote(str(k), safe="-_.~"), quote(str(v), safe="-_.~"))
                                                                     for k, v in sorted(q.items())),
                 headers=h, body=data or None, secrets=self.secrets())
        err = get(j, "ResponseMetadata.Error.Message")
        if err:
            raise CloudError("%s：%s" % (get(j, "ResponseMetadata.Error.Code") or "Error", err))
        return j

    def test_connection(self):
        t = self.tpl.get("test") or {}
        self.call(t["service"], t["host"], t["version"], t["action"], self.regions[0])
        return True

    def region_call(self, spec):
        return self.call(spec["service"], spec["host"], spec["version"], spec["action"], self.default_region(), {"MaxResults": 100})

    def list_resources(self):
        def pages(t, region):
            pg, token, out = t.get("page") or {}, None, []
            for _ in range(MAX_PAGES):
                p = dict(t.get("params") or {})
                if token:
                    p[pg.get("token") or "NextToken"] = token
                j = self.call(t["service"], t["host"], t["version"], t["action"], region, p)
                out.extend(_items(j, t.get("items")))
                token = get(j, pg.get("next") or "Result.NextToken")
                if not token:
                    break
            return out
        return self._resources(pages)

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        out, now = {}, int(time.time())
        for key, name in (m.get("names") or {}).items():
            try:
                j = self.call(m["service"], m["host"], m["version"], m["action"], res.get("region"), body={
                    "Namespace": m["namespace"], "SubNamespace": m.get("sub") or "Instance", "MetricName": name,
                    "StartTime": now - 1800, "EndTime": now, "Period": "5m",
                    "Instances": [{"Dimensions": [{"Name": m.get("dim") or "ResourceID", "Value": res["id"]}]}]})
                dps = get(j, "Result.Data.MetricDataResults.0.DataPoints") or []
                if dps:
                    out[key] = num(dps[-1].get("Value"))
            except CloudError as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        items, off = [], 0
        for _ in range(MAX_PAGES):                  # ListBillOverviewByProd: Offset and Limit are required
            j = self.call(b["service"], b["host"], b["version"], b["action"], b.get("region") or "cn-beijing",
                          {b.get("period_param") or "BillPeriod": period, "Limit": 100, "Offset": off})
            got = _items(j, b.get("items"))
            items.extend(got)
            off += len(got)
            total = num(get(j, b.get("total") or "Result.Total"))
            if not got or total is None or off >= total:
                break
        return _bill(period, items, b.get("fields") or {}, "CNY")

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        self.call(rt["service"], rt["host"], rt["version"], a[what], res.get("region"), {a.get("id_param") or "InstanceId": res["id"]})
        return True


# ------------------------------------------------------------------ AWS
def xml2obj(text):
    """EC2/RDS/CloudWatch query-API XML -> dict; <item>/<member> lists and Plural/Singular lists become lists."""
    def strip(t):
        return t.split("}", 1)[-1]

    def conv(e):
        kids = list(e)
        if not kids:
            return (e.text or "").strip()
        names = [strip(k.tag) for k in kids]
        tag = strip(e.tag)
        if all(n in ("item", "member") for n in names) or (len(set(names)) == 1 and tag in (names[0] + "s", names[0] + "Set", names[0] + "List")):
            return [conv(k) for k in kids]
        d = {}
        for k, n in zip(kids, names):
            d[n] = conv(k)
        return d
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise CloudError("云接口返回了无法解析的 XML")
    if strip(root.tag) in ("ErrorResponse", "Response") and root.find(".//{*}Message") is not None:
        raise CloudError((root.find(".//{*}Code").text or "Error") + "：" + (root.find(".//{*}Message").text or ""))
    return conv(root)


class AWS(_Signed):
    provider = "aws"

    def _keys(self):
        c = self.cred()
        if c.get("role"):
            tok = str(http("PUT", "http://169.254.169.254/latest/api/token", headers={"X-aws-ec2-metadata-token-ttl-seconds": "300"},
                           body=b"", raw=True, timeout=3)).strip()
            h = {"X-aws-ec2-metadata-token": tok}
            base = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
            name = str(http("GET", base, headers=h, raw=True, timeout=3)).strip().splitlines()[0]
            j = http("GET", base + name, headers=h, timeout=3)
            return j.get("AccessKeyId"), j.get("SecretAccessKey"), j.get("Token")
        return (pick(c, "access_key_id", "AccessKeyId", "id"), pick(c, "secret_access_key", "SecretAccessKey", "secret"),
                pick(c, "session_token", "SessionToken") or None)

    def query(self, service, host, region, version, action, params=None):
        kid, sec, tok = self._keys()
        p = {"Action": action, "Version": version}
        p.update(params or {})
        body = qs(p).encode("utf-8")
        base, shost = self.target(host)
        h = sign.sigv4("POST", shost, "/", {}, body, region, service, kid, sec, token=tok,
                       extra={"content-type": "application/x-www-form-urlencoded; charset=utf-8"})
        h["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        text = http("POST", base + "/", headers=h, body=body, raw=True, secrets=self.secrets() + [sec or "", tok or ""])
        return xml2obj(text)

    def test_connection(self):
        t = self.tpl.get("test") or {}
        self.query(t["service"], t["host"], t.get("region") or "us-east-1", t["version"], t["action"])
        return True

    def jcall(self, service, host, region, target, body):
        """AWS JSON 1.1 protocol (Lightsail, Cost Explorer)."""
        kid, sec, tok = self._keys()
        data = json.dumps(body or {}).encode("utf-8")
        base, shost = self.target(host)
        ct = "application/x-amz-json-1.1"
        h = sign.sigv4("POST", shost, "/", {}, data, region, service, kid, sec, token=tok, extra={"content-type": ct, "x-amz-target": target})
        h["Content-Type"] = ct
        return http("POST", base + "/", headers=h, body=data, secrets=self.secrets() + [sec or "", tok or ""])

    def region_call(self, spec):
        return self.query(spec["service"], spec["host"], spec.get("region") or "us-east-1", spec["version"], spec["action"])

    def list_resources(self):
        def pages(t, region):
            pg, token, out = t.get("page") or {}, None, []
            if t.get("target"):                       # JSON protocol (Lightsail)
                for _ in range(MAX_PAGES):
                    j = self.jcall(t["service"], t["host"], region, t["target"], {"pageToken": token} if token else {})
                    out.extend(x for x in _items(j, t.get("items")) if isinstance(x, dict))
                    token = get(j, pg.get("next") or "nextPageToken")
                    if not token:
                        break
                return out
            for _ in range(MAX_PAGES):
                p = dict(t.get("params") or {})
                if token:
                    p[pg.get("token") or "NextToken"] = token
                j = self.query(t["service"], t["host"], region, t["version"], t["action"], p)
                for it in _items(j, t.get("items")):
                    if isinstance(it, dict):
                        for tag in it.get("tagSet") or []:
                            if isinstance(tag, dict) and tag.get("key"):
                                it["tag:" + tag["key"]] = tag.get("value")
                        out.append(it)
                token = get(j, pg.get("next")) if pg.get("next") else None
                if not token:
                    break
            return out
        return self._resources(pages)

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        out, now = {}, int(time.time())
        for key, name in (m.get("names") or {}).items():
            try:
                j = self.query(m["service"], m["host"], res.get("region"), "2010-08-01", "GetMetricStatistics", {
                    "Namespace": m["namespace"], "MetricName": name, "Dimensions.member.1.Name": m["dim"],
                    "Dimensions.member.1.Value": res["id"], "StartTime": utc_iso(now - 1800), "EndTime": utc_iso(now),
                    "Period": 300, "Statistics.member.1": "Average"})
                dps = get(j, "GetMetricStatisticsResult.Datapoints") or []
                dps = [d for d in dps if isinstance(d, dict)]
                if dps:
                    last = sorted(dps, key=lambda d: d.get("Timestamp") or "")[-1]
                    v = num(last.get("Average"))
                    out[key] = round(v / 300.0, 1) if (v is not None and key.startswith("net")) else v
            except CloudError as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        kid, sec, tok = self._keys()
        start, end = period_bounds(period)
        body = json.dumps({"TimePeriod": {"Start": start, "End": end}, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"],
                           "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}]}).encode("utf-8")
        base, shost = self.target(b["host"])
        ct = "application/x-amz-json-1.1"
        h = sign.sigv4("POST", shost, "/", {}, body, b.get("region") or "us-east-1", b["service"], kid, sec, token=tok,
                       extra={"content-type": ct, "x-amz-target": b["target"]})
        h["Content-Type"] = ct
        j = http("POST", base + "/", headers=h, body=body, secrets=self.secrets() + [sec or "", tok or ""])
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, "USD")

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        if rt.get("target"):
            pre = rt["target"].split(".")[0]
            self.jcall(rt["service"], rt["host"], res.get("region"), pre + "." + a[what], {a.get("id_param") or "instanceName": res["id"]})
            return True
        self.query(rt["service"], rt["host"], res.get("region"), rt["version"], a[what], {a.get("id_param") or "InstanceId.1": res["id"]})
        return True


# ------------------------------------------------------------------ Azure
class Azure(_Signed):
    provider = "azure"
    ARM = "https://management.azure.com"

    def __init__(self, account, template):
        _Signed.__init__(self, account, template)
        self._tok = None

    def arm(self):
        return self.endpoint or self.ARM

    def sub(self):
        s = pick(self.cred(), "subscription_id", "subscription")
        if not s:
            raise CloudError("凭据中缺少 subscription_id")
        return s

    def token(self):
        if self._tok:
            return self._tok
        c = self.cred()
        if c.get("role"):
            j = http("GET", (self.endpoint or "http://169.254.169.254") + "/metadata/identity/oauth2/token?api-version=2018-02-01&resource="
                     + quote(self.ARM + "/", safe=""), headers={"Metadata": "true"}, timeout=3)
        else:
            tenant, cid, csec = pick(c, "tenant_id", "tenant"), pick(c, "client_id", "id"), pick(c, "client_secret", "secret")
            body = qs({"grant_type": "client_credentials", "client_id": cid, "client_secret": csec,
                       "scope": self.ARM + "/.default"}).encode("utf-8")
            login = self.endpoint or "https://login.microsoftonline.com"
            j = http("POST", "%s/%s/oauth2/v2.0/token" % (login, quote(tenant, safe="")), body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"}, secrets=self.secrets())
        self._tok = j.get("access_token") if isinstance(j, dict) else None
        if not self._tok:
            raise CloudError("未能取得 Azure 访问令牌")
        return self._tok

    def call(self, method, path_or_url, params=None, body=None):
        url = path_or_url if path_or_url.startswith("http") else self.arm() + path_or_url
        if params:
            url += ("&" if "?" in url else "?") + qs(params)
        tok = self.token()
        return http(method, url, headers={"Authorization": "Bearer " + tok}, body=body if body is not None else (b"" if method == "POST" else None),
                    secrets=self.secrets() + [tok])

    def close(self):
        self._tok = None
        Adapter.close(self)

    def test_connection(self):
        t = self.tpl.get("test") or {}
        self.call("GET", _fill(t["path"], subscription=self.sub()), t.get("params"))
        return True

    def list_resources(self):
        out, ok, errors = [], 0, []
        self.warnings = []
        for rt in self.rtypes():                                   # 1.6.3: each type isolated (provider not registered, no access ...)
            try:
                out += self._list_type(rt)
                ok += 1
            except CloudError as e:
                errors.append(e)
                self.warnings.append("%s：%s" % (rt.get("type"), str(e)[:160]))
        if not ok and errors:
            raise errors[0]
        return out

    def _list_type(self, rt):
        out = []
        url, params = _fill(rt["path"], subscription=self.sub()), dict(rt.get("params") or {})
        sm = rt.get("status_map") or {}
        for _ in range(MAX_PAGES):
            j = self.call("GET", url, params)
            for it in _items(j, rt.get("items")):
                codes = get(it, "properties.instanceView.statuses[].code") or []
                power = [c for c in codes if str(c).startswith("PowerState/")]
                region = it.get("location") or ""
                if self.acc.get("regions") and region not in self.regions:
                    continue
                r = map_resource(it, rt.get("fields") or {}, rt.get("type"), region)
                if power or codes:                                 # virtual machines: power state from the instance view
                    r["raw_status"] = power[0] if power else ", ".join(codes)
                    r["status"] = norm_status(power[0]) if power else "unknown"
                elif str(r.get("raw_status")) in sm:              # disks, IPs, databases: the template's own state field
                    r["status"] = sm[str(r["raw_status"])]
                if rt.get("console_url"):
                    r["console_url"] = _fill(rt["console_url"], id=r["id"])
                out.append(r)
            nxt = get(j, (rt.get("page") or {}).get("next") or "nextLink")
            if not nxt:
                break
            url, params = nxt, None
        return out

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        now = int(time.time())
        names = m.get("names") or {}
        try:
            j = self.call("GET", res["id"] + "/providers/Microsoft.Insights/metrics", {
                "api-version": m.get("api_version") or "2018-01-01", "metricnames": ",".join(names.values()),
                "timespan": "%s/%s" % (utc_iso(now - 1800), utc_iso(now)), "interval": "PT5M", "aggregation": "Average"})
        except CloudError as e:
            self.metric_error(res, "*", e)
            return {}
        rev = {v: k for k, v in names.items()}
        out = {}
        for v in _items(j, "value"):
            key = rev.get(get(v, "name.value"))
            data = [d for d in (get(v, "timeseries.0.data") or []) if d.get("average") is not None]
            if key and data:
                x = num(data[-1]["average"])
                out[key] = round(x / 300.0, 1) if (x is not None and key.startswith("net")) else x
        return out

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b:
            return None
        start, end = period_bounds(period)
        body = {"type": "ActualCost", "timeframe": "Custom", "timePeriod": {"from": start + "T00:00:00Z", "to": end + "T00:00:00Z"},
                "dataset": {"granularity": "None", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
                            "grouping": [{"type": "Dimension", "name": b.get("group_by") or "ServiceName"}]}}
        j = self.call("POST", _fill(b["path"], subscription=self.sub()), {"api-version": b.get("api_version") or "2023-03-01"}, body)
        cols = [c.get("name") for c in (get(j, "properties.columns") or [])]
        items, cur = [], "USD"
        for row in get(j, "properties.rows") or []:
            d = dict(zip(cols, row))
            cur = d.get("Currency") or cur
            items.append({"service": d.get(b.get("group_by") or "ServiceName"), "amount": num(d.get("Cost"))})
        return _bill(period, items, {"service": "service", "amount": "amount"}, cur)

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        self.call("POST", res["id"] + "/" + a[what], {"api-version": a.get("api_version") or "2023-03-01"}, b"")
        return True


# ------------------------------------------------------------------ Oracle Cloud
class OCI(_Signed):
    provider = "oci"

    def _key(self):
        c = self.cred()
        pem = c.get("private_key") if isinstance(c.get("private_key"), str) and "PRIVATE KEY" in c.get("private_key", "") else None
        if not pem:
            kf = pick(c, "key_file")
            if not kf:
                raise CloudError("凭据中缺少 API 私钥（private_key）或 key_file（PEM 私钥文件路径）")
            pem = resolve_pem(kf)
        try:
            n, d = sign.rsa_key(pem)
        except ValueError as e:
            raise CloudError(str(e))
        return "%s/%s/%s" % (pick(c, "tenancy"), pick(c, "user"), pick(c, "fingerprint")), n, d

    def comp(self):
        c = self.cred()
        return pick(c, "compartment", "compartment_id", "tenancy")

    def call(self, method, host, path, query=None, body=None):
        kid, n, d = self._key()
        pq = path + (("?" + qs(query)) if query else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        base, shost = self.target(host)
        h = sign.oci(method, shost, pq, data, kid, n, d)
        return http(method, base + pq, headers=h, body=data if data is not None else (b"" if method == "POST" else None), secrets=self.secrets())

    def test_connection(self):
        t = _fill(self.tpl.get("test") or {}, region=self.regions[0], tenancy=pick(self.cred(), "tenancy"))
        self.call("GET", t["host"], t["path"])
        return True

    def region_call(self, spec):
        sp = _fill(spec, tenancy=pick(self.cred(), "tenancy"))
        return self.call("GET", sp["host"], sp["path"])

    def list_resources(self):
        def page(t, region):
            q = _fill(dict(t.get("params") or {}), compartment=self.comp())
            return _items(self.call("GET", t["host"], t["path"], q), t.get("items"))
        return [r for r in self._resources(page) if str(r.get("raw_status")).upper() != "TERMINATED"]

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m:
            return {}
        out, now = {}, int(time.time())
        for key, name in (m.get("names") or {}).items():
            try:
                j = self.call("POST", m["host"], "/20180401/metrics/actions/summarizeMetricsData", {"compartmentId": self.comp()}, {
                    "namespace": m["namespace"], "query": '%s[5m]{resourceId = "%s"}.mean()' % (name, res["id"]),
                    "startTime": utc_iso(now - 1800), "endTime": utc_iso(now)})
                dps = get(j, "0.aggregatedDatapoints") or []
                if dps:
                    out[key] = num(dps[-1].get("value"))
            except CloudError as e:
                self.metric_error(res, key, e)
                continue
        return out

    def list_billing(self, period):
        b = _fill(self.tpl.get("billing") or {}, region=self.regions[0])
        if not b:
            return None
        start, end = period_bounds(period)
        j = self.call("POST", b["host"], b["path"], None, {
            "tenantId": pick(self.cred(), "tenancy"), "timeUsageStarted": start + "T00:00:00Z", "timeUsageEnded": end + "T00:00:00Z",
            "granularity": "MONTHLY", "queryType": "COST", "groupBy": ["service"]})
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, "USD")

    def action(self, res, what):
        rt = self._rt(res)
        a = rt.get("actions") or {}
        if what not in a:
            raise CloudError("该资源类型不支持此操作")
        self.call("POST", rt["host"], "/20160918/instances/" + res["id"], {"action": a[what]})
        return True


def resolve_pem(path):
    """PEM key file: same rules as file: credential references (under MONITOR_ETC/cloud, mode 600/400)."""
    import os
    import stat as st
    p = os.path.realpath(path)
    base = os.path.realpath(cloud_dir())
    if not p.startswith(base + os.sep):
        raise CloudError("私钥文件必须放在 %s 下" % base)
    try:
        if st.S_IMODE(os.stat(p).st_mode) & 0o077:
            raise CloudError("私钥文件权限过宽，请改为 600")
        with open(p, encoding="ascii") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        raise CloudError("私钥文件无法读取")


# ------------------------------------------------------------------ Generic (template-only)
class Generic(_Signed):
    provider = "generic"

    def baseurl(self):
        b = self.endpoint or self.tpl.get("base_url") or ""
        if not b.startswith(("http://", "https://")):
            raise CloudError("通用云需要在账号或模板中填写 API 地址（base_url）")
        return b.rstrip("/")

    def headers(self):
        c, a = self.cred(), self.tpl.get("auth") or {}
        t = a.get("type") or "bearer"
        if t == "bearer":
            return {"Authorization": "Bearer " + pick(c, a.get("cred_field") or "token", "token", "secret")}
        if t == "basic":
            import base64
            raw = "%s:%s" % (pick(c, "user", "id"), pick(c, "password", "secret"))
            return {"Authorization": "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")}
        if t == "header":
            return {a.get("header") or "X-API-Key": pick(c, a.get("cred_field") or "token", "token", "secret")}
        return {}

    def call(self, method, path, params=None, body=None):
        url = self.baseurl() + path + (("?" + qs(params)) if params else "")
        return http(method, url, headers=self.headers(), body=body, secrets=self.secrets())

    def test_connection(self):
        t = self.tpl.get("test") or {}
        self.call("GET", t.get("path") or "/", t.get("params"))
        return True

    def list_resources(self):
        out = []
        for rt in self.rtypes():
            j = self.call(rt.get("method") or "GET", rt.get("path") or "/", rt.get("params"))
            for it in _items(j, rt.get("items")):
                r = map_resource(it, rt.get("fields") or {}, rt.get("type"), it.get("region") or "") if isinstance(it, dict) else None
                if r and r["id"]:
                    out.append(r)
        return out

    def get_metrics(self, res):
        m = self._rt(res).get("metrics")
        if not m or not m.get("path"):
            return {}
        try:
            j = self.call("GET", _fill(m["path"], id=quote(res["id"], safe="")))
        except CloudError as e:
            self.metric_error(res, "*", e)
            return {}
        return {k: num(get(j, p)) for k, p in (m.get("fields") or {}).items() if num(get(j, p)) is not None}

    def list_billing(self, period):
        b = self.tpl.get("billing")
        if not b or not b.get("path"):
            return None
        j = self.call("GET", b["path"], {b.get("period_param") or "month": period})
        return _bill(period, _items(j, b.get("items")), b.get("fields") or {}, "CNY")

    def action(self, res, what):
        a = (self._rt(res).get("actions") or {}).get(what)
        if not a:
            raise CloudError("模板未定义此操作")
        self.call("POST", _fill(a, id=quote(res["id"], safe="")), body={})
        return True


# ------------------------------------------------------------------ Demo
class Demo(Adapter):
    """Deterministic demonstration data; actions change an in-memory state so demos can show the full flow."""
    provider = "demo"
    STATE = {}
    REGIONS = {"aliyun": ["cn-hangzhou", "cn-beijing"], "tencent": ["ap-guangzhou", "ap-shanghai"], "baidu": ["bj"],
               "volcengine": ["cn-beijing"], "aws": ["ap-southeast-2", "us-east-1"], "azure": ["australiaeast"],
               "oci": ["ap-singapore-1"], "generic": ["dc-1"]}
    SPECS = {"aliyun": ["ecs.c7.xlarge", "ecs.g7.2xlarge", "ecs.r7.xlarge"], "tencent": ["S5.LARGE8", "SA3.2XLARGE16"],
             "baidu": ["bcc.g5.c4m16"], "volcengine": ["ecs.g3i.xlarge"], "aws": ["t3.large", "m6i.xlarge", "c6g.2xlarge"],
             "azure": ["Standard_D4s_v5", "Standard_B2ms"], "oci": ["VM.Standard.E4.Flex"], "generic": ["m1.large"]}
    PRICE = {"aliyun": ("CNY", 3200), "tencent": ("CNY", 2600), "baidu": ("CNY", 900), "volcengine": ("CNY", 700),
             "aws": ("USD", 1450), "azure": ("USD", 820), "oci": ("USD", 260), "generic": ("CNY", 0)}
    ROLES = ["web", "api", "db", "cache", "mq", "bastion", "etl", "gpu", "k8s-node", "nat"]

    COUNT = {"aliyun": 9, "tencent": 7, "volcengine": 4, "aws": 8, "azure": 4, "baidu": 4, "oci": 3, "generic": 5}

    def __init__(self, account, template):
        Adapter.__init__(self, account, template)
        self.kind = account.get("provider") or "aliyun"
        self.seed = "%s:%s" % (self.kind, account.get("id"))

    def test_connection(self):
        return True

    def list_resources(self):
        self.rng = random.Random(self.seed)                   # same inventory on every poll
        regs = self.REGIONS.get(self.kind, ["region-1"])
        rt = (self.tpl.get("resources") or [{"type": "vm"}])[0].get("type") or "vm"
        n = int(self.acc.get("demo_count") or self.COUNT.get(self.kind, 5))
        state = self._state()
        out = []
        for i in range(n):
            region = regs[i % len(regs)]
            rid = "%s-%s%05d" % ({"aws": "i", "azure": "vm", "oci": "ocid1.instance"}.get(self.kind, rt), self.kind[:2], 1000 + i * 37)
            key = "%s/%s" % (self.acc.get("id"), rid)
            default = "stopped" if i == n - 1 else "running"
            st = state.get(key, default)
            spec = self.SPECS.get(self.kind, ["vm"])[i % len(self.SPECS.get(self.kind, ["vm"]))]
            out.append({"id": rid, "name": "%s-%s-%02d" % (self.ROLES[i % len(self.ROLES)], region.split("-")[-1], i + 1), "type": rt,
                        "region": region, "zone": region + "-a", "status": st, "raw_status": st, "spec": spec,
                        "cpus": [2, 4, 8, 16][i % 4], "mem_gb": [4, 8, 16, 32][(i + 1) % 4],
                        "ip_private": "10.%d.%d.%d" % (self.rng.randint(0, 31), i, 10 + i), "ip_public": "" if i % 3 else "203.0.113.%d" % (20 + i),
                        "created": "2026-%02d-%02dT02:00:00Z" % (1 + i % 11, 1 + i % 27),
                        "expires": "2027-%02d-01T00:00:00Z" % (1 + (i * 5) % 12) if self.kind in ("aliyun", "tencent", "baidu") else ""})
        return out

    def get_metrics(self, res, at=None):
        if res.get("status") != "running":
            return {"cpu": 0.0, "mem": 0.0, "net_in": 0.0, "net_out": 0.0}
        h = sum(ord(c) for c in res["id"])
        t = (at or time.time()) / 600.0
        base = 6 + (h % 11) * 6
        idle = "nat" in res.get("name", "") or "bastion" in res.get("name", "")
        cpu = 1.2 + (h % 3) * 0.4 if idle else max(1, min(97, base + 18 * math.sin(t + h)))
        return {"cpu": round(cpu, 1), "mem": round(min(95, 30 + (h % 7) * 8 + 6 * math.sin(t / 2 + h)), 1),
                "net_in": round((h % 50) * 1200 * (1.3 + math.sin(t + h)), 1), "net_out": round((h % 30) * 900 * (1.3 + math.cos(t + h)), 1)}

    def list_billing(self, period):
        cur, base = self.PRICE.get(self.kind, ("CNY", 500))
        if not base:
            return None
        y, m = [int(x) for x in period.split("-")]
        f = 1 + 0.06 * math.sin(y * 12 + m) + 0.01 * (m % 4)
        names = {"aliyun": ["云服务器 ECS", "云数据库 RDS", "对象存储 OSS", "CDN"], "tencent": ["云服务器", "云数据库 MySQL", "对象存储", "负载均衡"],
                 "aws": ["Amazon EC2", "Amazon RDS", "Amazon S3", "AWS Data Transfer"], "azure": ["Virtual Machines", "Storage", "Bandwidth"]}
        svcs = names.get(self.kind, ["Compute", "Storage", "Network"])
        weights = [0.55, 0.25, 0.12, 0.08][:len(svcs)]
        s = sum(weights)
        items = [{"service": n, "amount": round(base * f * w / s, 2)} for n, w in zip(svcs, weights)]
        return {"period": period, "currency": cur, "amount": round(sum(i["amount"] for i in items), 2), "items": items}

    @classmethod
    def _state(cls):
        """Start / stop state shared by the web and collector processes (meta "cloud_demo_state")."""
        try:
            import monitor_db as mdb
            conn = mdb.connect()
            try:
                return json.loads(mdb.get_meta(conn, "cloud_demo_state") or "{}")
            finally:
                conn.close()
        except Exception:
            return dict(cls.STATE)

    def action(self, res, what):
        key = "%s/%s" % (self.acc.get("id"), res["id"])
        val = {"start": "running", "stop": "stopped", "reboot": "running"}[what]
        self.STATE[key] = val
        try:
            import monitor_db as mdb
            conn = mdb.connect()
            try:
                st = json.loads(mdb.get_meta(conn, "cloud_demo_state") or "{}")
                st[key] = val
                mdb.set_meta(conn, "cloud_demo_state", json.dumps(st))
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass
        return True


def _bill(period, items, fields, currency):
    out, cur = [], currency
    for it in items:
        if not isinstance(it, dict):
            continue
        amt = num(get(it, fields.get("amount") or "amount"))
        if amt is None:
            continue
        svc = get(it, fields.get("service") or "service") or "-"
        if fields.get("currency") and get(it, fields["currency"]):
            cur = get(it, fields["currency"])
        out.append({"service": str(svc)[:80], "amount": round(amt, 2)})
    merged = {}
    for i in out:
        merged[i["service"]] = round(merged.get(i["service"], 0) + i["amount"], 2)
    items = sorted(({"service": k, "amount": v} for k, v in merged.items()), key=lambda x: -x["amount"])
    return {"period": period, "currency": cur, "amount": round(sum(i["amount"] for i in items), 2), "items": items[:50]}


ADAPTERS = {"aliyun": Aliyun, "tencent": Tencent, "baidu": Baidu, "volcengine": Volcengine, "aws": AWS, "azure": Azure,
            "oci": OCI, "generic": Generic}
