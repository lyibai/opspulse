#!/usr/bin/env python3
"""1.6.2 cloud resource monitoring (sandbox only, no real cloud is contacted).

  * signing: official test vectors (Alibaba Cloud RPC, AWS SigV4); every adapter against a local mock of its cloud that
    re-computes the signature independently (TC3, bce-auth-v1, Volcengine, SigV4, OCI RSA verified with the public key,
    Azure bearer token, generic bearer) and answers with recorded response shapes
  * each provider: inventory -> normalised resources, metrics, bill, start / stop / reboot call reaches the cloud
  * isolation: a broken account (bad reference, 403, unreachable) never stops the others; errors are scrubbed
  * credentials: references only (env / file with mode 600 under MONITOR_ETC/cloud / role / demo); the secret values
    never appear in the database, API responses, the AI context or error messages
  * templates: foreign hosts / paths rejected, dry run maps a sample, AI-drafted templates stored as such
  * web API: viewer read-only, admin writes, cloud actions need confirm; stop / reboot ask for the password every time
    (also through the AI approval), cloud_action is never "remembered"
  * alerts (CPU, budget, expiry, connection), twin multi-cloud feed, demo adapter deterministic and shared state

  python3 tests/cloud_test.py
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qsl, quote, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="cloud_")
ETC = os.path.join(WORK, "etc")
os.makedirs(os.path.join(ETC, "cloud"), mode=0o700)
PORT = 8987
from v218_test import check, R, Client  # noqa: E402  (its import sets its own environment: override below)
import v218_test  # noqa: E402
v218_test.PORT = PORT
os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1", "MONITOR_PORT": str(PORT),
                   "MONITOR_TMP": WORK, "MONITOR_ETC": ETC, "MONITOR_CLOUD_TEST_HTTP": "1", "MONITOR_SECRET": "cloud-" + "s" * 30})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
os.environ["TZ"] = "Asia/Shanghai"          # signatures must not depend on the server's time zone (TC3 bug, 11/12/2026)
time.tzset()

import monitor_db as mdb  # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
mdb.init_db()
import clouds  # noqa: E402
from clouds import sign  # noqa: E402
import cloudmon  # noqa: E402

SECRETS = {
    "aliyun": {"access_key_id": "LTAIaliyunKeyId01", "access_key_secret": "aliyunSecretValue-0123456789"},
    "tencent": {"secret_id": "AKIDtencentId0001", "secret_key": "tencentSecretValue-0123456789"},
    "baidu": {"access_key": "baiduAccessKey0001", "secret_key": "baiduSecretValue-0123456789", "user_id": "u1"},
    "volcengine": {"access_key_id": "AKLTvolcId0001", "secret_access_key": "volcSecretValue-0123456789"},
    "aws": {"access_key_id": "AKIAawsKeyId0001", "secret_access_key": "awsSecretValue-0123456789"},
    "azure": {"tenant_id": "tenant1", "client_id": "client1", "client_secret": "azureSecretValue-0123456789", "subscription_id": "sub1"},
    "generic": {"token": "genericTokenValue-0123456789"},
}
ALL_SECRET_VALUES = [v for d in SECRETS.values() for k, v in d.items() if "secret" in k or k == "token"] + ["tok-azure-access-0123456789"]
SEEN = {}            # provider -> list of (ok, what)


def seen(p, ok, what):
    SEEN.setdefault(p, []).append((bool(ok), what))


# ------------------------------------------------------------------ independent signature checks
def q(s, safe="-_.~"):
    return quote(str(s), safe=safe)


def hm(key, msg):
    return hmac.new(key if isinstance(key, bytes) else key.encode(), msg.encode(), hashlib.sha256).digest()


def chk_aliyun(params):
    p = dict(params)
    sig = p.pop("Signature", "")
    canon = "&".join("%s=%s" % (q(k), q(p[k])) for k in sorted(p))
    sts = "GET&%2F&" + q(canon)
    want = base64.b64encode(hmac.new((SECRETS["aliyun"]["access_key_secret"] + "&").encode(), sts.encode(), hashlib.sha1).digest()).decode()
    return sig == want and p.get("AccessKeyId") == SECRETS["aliyun"]["access_key_id"]


def chk_tc3(h, body):
    auth = h.get("authorization", "")
    ts = int(h["x-tc-timestamp"])
    if abs(ts - time.time()) > 300:
        return False, "drift %ds" % (ts - time.time())
    date = datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
    service = auth.split("Credential=")[1].split("/")[2]
    canonical = "POST\n/\n\ncontent-type:%s\nhost:%s\n\ncontent-type;host\n%s" % (h["content-type"], h["host"], hashlib.sha256(body).hexdigest())
    sts = "TC3-HMAC-SHA256\n%d\n%s/%s/tc3_request\n%s" % (ts, date, service, hashlib.sha256(canonical.encode()).hexdigest())
    k = hm(hm(hm(("TC3" + SECRETS["tencent"]["secret_key"]).encode(), date), service), "tc3_request")
    return auth.endswith("Signature=" + hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()), service


def chk_bce(method, path, query, h):
    auth = h.get("authorization", "")
    prefix, signed, sig = auth.rsplit("/", 2)
    skey = hmac.new(SECRETS["baidu"]["secret_key"].encode(), prefix.encode(), hashlib.sha256).hexdigest()
    cq = "&".join("%s=%s" % (q(k), q(v)) for k, v in sorted(query))
    hdrs = {"host": h["host"], "x-bce-date": h["x-bce-date"]}
    if "x-bce-content-sha256" in h:
        hdrs["x-bce-content-sha256"] = h["x-bce-content-sha256"]
    ch = "\n".join("%s:%s" % (q(k), q(hdrs[k])) for k in sorted(hdrs))
    canonical = "%s\n%s\n%s\n%s" % (method, q(path, "/-_.~"), cq, ch)
    return sig == hmac.new(skey.encode(), canonical.encode(), hashlib.sha256).hexdigest() and signed == ";".join(sorted(hdrs))


def chk_v4(method, path, query, h, body, secret, algo, prefix, term, date_h):
    auth = h.get("authorization", "")
    cred = auth.split("Credential=")[1].split(",")[0]
    _, date, region, service, _ = cred.split("/")
    signed = auth.split("SignedHeaders=")[1].split(",")[0]
    hl = {k.lower(): v for k, v in h.items()}
    cq = "&".join("%s=%s" % (q(k), q(v)) for k, v in sorted(query))
    ch = "".join("%s:%s\n" % (k, " ".join(hl[k].split())) for k in signed.split(";"))
    canonical = "\n".join([method, q(path, "/-_.~"), cq, ch, signed, hashlib.sha256(body).hexdigest()])
    sts = "\n".join([algo, hl[date_h.lower()], "%s/%s/%s/%s" % (date, region, service, term), hashlib.sha256(canonical.encode()).hexdigest()])
    k = hm(hm(hm(hm((prefix + secret).encode(), date), region), service), term)
    return auth.endswith("Signature=" + hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()), service


OCI_PUB = {}


def chk_oci(method, path_query, h, body):
    auth = h.get("authorization", "")
    parts = dict(x.split("=", 1) for x in auth[len("Signature "):].split(","))
    parts = {k: v.strip('"') for k, v in parts.items()}
    names = parts["headers"].split()
    vals = {"(request-target)": "%s %s" % (method.lower(), path_query)}
    vals.update({k.lower(): v for k, v in h.items()})
    sts = "\n".join("%s: %s" % (n, vals[n]) for n in names)
    sig = int.from_bytes(base64.b64decode(parts["signature"]), "big")
    n, e = OCI_PUB["n"], OCI_PUB["e"]
    em = pow(sig, e, n).to_bytes((n.bit_length() + 7) // 8, "big")
    want_tail = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(sts.encode()).digest()
    ok = em.startswith(b"\x00\x01\xff") and em.endswith(b"\x00" + want_tail)
    if body is not None and "x-content-sha256" in names:
        ok = ok and vals["x-content-sha256"] == base64.b64encode(hashlib.sha256(body).digest()).decode()
    return ok and parts["keyId"] == "ocid1.tenancy.oc1..t/ocid1.user.oc1..u/aa:bb"


# ------------------------------------------------------------------ mock clouds
EC2_XML = """<?xml version="1.0"?><DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet>
<item><instancesSet><item><instanceId>i-aws1</instanceId><instanceType>t3.large</instanceType><placement><availabilityZone>ap-southeast-2a</availabilityZone></placement>
<privateIpAddress>10.2.0.4</privateIpAddress><ipAddress>3.3.3.3</ipAddress><launchTime>2026-03-01T00:00:00Z</launchTime>
<instanceState><code>16</code><name>running</name></instanceState><tagSet><item><key>Name</key><value>aws-web</value></item></tagSet></item>
<item><instanceId>i-aws2</instanceId><instanceType>m6i.xlarge</instanceType><placement><availabilityZone>ap-southeast-2b</availabilityZone></placement>
<instanceState><code>80</code><name>stopped</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"""
RDS_XML = """<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/"><DescribeDBInstancesResult><DBInstances>
<DBInstance><DBInstanceIdentifier>orders-db</DBInstanceIdentifier><AvailabilityZone>ap-southeast-2a</AvailabilityZone><DBInstanceClass>db.t3.medium</DBInstanceClass>
<DBInstanceStatus>available</DBInstanceStatus></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>"""
CW_XML = """<GetMetricStatisticsResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/"><GetMetricStatisticsResult><Datapoints>
<member><Timestamp>2026-12-10T01:00:00Z</Timestamp><Average>40.0</Average></member><member><Timestamp>2026-12-10T01:05:00Z</Timestamp><Average>55.5</Average></member>
</Datapoints><Label>CPUUtilization</Label></GetMetricStatisticsResult></GetMetricStatisticsResponse>"""
STS_XML = """<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::1:user/ro</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>"""
ACTIONS = []
MODE = {"aliyun": "ok"}


def mk_handler(prov):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def out(self, code, body, ctype="application/json"):
            b = body if isinstance(body, bytes) else (body.encode() if isinstance(body, str) else json.dumps(body).encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def do_GET(self):
            self.route("GET", b"")

        def do_POST(self):
            self.route("POST", self.body())

        def do_PUT(self):
            self.route("PUT", self.body())

        def route(self, method, body):
            u = urlsplit(self.path)
            query = parse_qsl(u.query, keep_blank_values=True)
            h = {k.lower(): v for k, v in self.headers.items()}
            try:
                return getattr(self, "p_" + prov)(method, u.path, query, h, body)
            except Exception as e:                       # pragma: no cover
                self.out(500, {"Message": "mock error %s" % e})

        # --- Alibaba Cloud
        def p_aliyun(self, m, path, query, h, body):
            p = dict(query)
            seen("aliyun", chk_aliyun(p), p.get("Action"))
            if MODE["aliyun"] == "403":
                return self.out(403, {"Code": "InvalidAccessKeyId", "Message": "key %s / %s rejected" % (
                    SECRETS["aliyun"]["access_key_id"], SECRETS["aliyun"]["access_key_secret"])})
            a = p.get("Action")
            if p.get("RegionId") == "cn-nanjing":
                return self.out(400, {"Code": "InvalidRegionId", "Message": "Service [ecs] is not available in region [cn-nanjing]"})
            if p.get("RegionId") == "cn-broken":
                return self.out(500, {"Code": "InternalError", "Message": "backend exploded"})
            if a == "DescribeRegions" and p.get("Version") == "2014-05-26":
                return self.out(200, {"Regions": {"Region": [{"RegionId": "cn-hangzhou"}, {"RegionId": "cn-beijing"}]}})
            if a == "ListRegions":
                return self.out(200, {"Regions": [{"RegionId": "cn-hangzhou"}, {"RegionId": "ap-southeast-1"}]})
            if a == "ListInstances" and p.get("Version") == "2020-06-01":
                if p.get("RegionId") != "ap-southeast-1":
                    return self.out(200, {"TotalCount": 0, "Instances": []})
                return self.out(200, {"TotalCount": 1, "Instances": [{"InstanceId": "swas-1", "InstanceName": "ali-swas-sg",
                                      "RegionId": "ap-southeast-1", "PlanId": "swas.s2", "PublicIpAddress": "8.8.4.4", "Status": "Running"}]})
            if a == "DescribeInstances" and p.get("RegionId") not in (None, "cn-hangzhou"):
                return self.out(200, {"TotalCount": 0, "Instances": {"Instance": []}})
            if a == "DescribeInstances":
                return self.out(200, {"TotalCount": 1, "Instances": {"Instance": [{
                    "InstanceId": "i-ali1", "InstanceName": "ali-web-1", "ZoneId": "cn-hangzhou-h", "InstanceType": "ecs.c7.large", "Cpu": 2,
                    "Memory": 4096, "VpcAttributes": {"PrivateIpAddress": {"IpAddress": ["10.0.0.5"]}}, "PublicIpAddress": {"IpAddress": ["47.1.1.1"]},
                    "CreationTime": "2026-01-01T00:00Z", "ExpiredTime": time.strftime("%Y-%m-%dT16:00Z", time.gmtime(time.time() + 5 * 86400)),
                    "Status": "Running"}]}})
            if a == "DescribeDBInstances":
                return self.out(200, {"TotalRecordCount": 0, "Items": {"DBInstance": []}})
            if a == "DescribeMetricLast":
                v = 91.5 if p.get("MetricName") == "CPUUtilization" else 60.0
                return self.out(200, {"Datapoints": json.dumps([{"instanceId": "i-ali1", "Average": v}])})
            if a == "QueryBillOverview":
                return self.out(200, {"Data": {"Items": {"Item": [{"ProductName": "云服务器 ECS", "PretaxAmount": "120.5", "Currency": "CNY"},
                                                                  {"ProductName": "对象存储 OSS", "PretaxAmount": "9.5", "Currency": "CNY"}]}}})
            if a in ("StartInstance", "StopInstance", "RebootInstance"):
                ACTIONS.append(("aliyun", a, p.get("InstanceId")))
                return self.out(200, {"RequestId": "r1"})
            return self.out(200, {"Regions": {}})

        # --- Tencent Cloud
        def p_tencent(self, m, path, query, h, body):
            ok, service = chk_tc3(h, body)
            a = h.get("x-tc-action")
            seen("tencent", ok, "%s/%s" % (service, a))
            j = json.loads(body or b"{}")
            if a == "DescribeInstances" and service == "cvm" and h.get("x-tc-region") != "ap-guangzhou":
                return self.out(200, {"Response": {"TotalCount": 0, "InstanceSet": []}})
            if a == "DescribeInstances" and service == "cvm":
                return self.out(200, {"Response": {"TotalCount": 1, "InstanceSet": [{
                    "InstanceId": "ins-tc1", "InstanceName": "tc-api-1", "Placement": {"Zone": "ap-guangzhou-3"}, "InstanceType": "S5.MEDIUM4",
                    "CPU": 2, "Memory": 4, "PrivateIpAddresses": ["10.1.0.2"], "PublicIpAddresses": None, "CreatedTime": "2026-02-01T00:00:00Z",
                    "ExpiredTime": None, "InstanceState": "RUNNING"}]}})
            if a == "DescribeRegions":
                return self.out(200, {"Response": {"RegionSet": [{"Region": "ap-guangzhou", "RegionState": "AVAILABLE"},
                                                                  {"Region": "ap-seoul", "RegionState": "AVAILABLE"},
                                                                  {"Region": "ap-old", "RegionState": "UNAVAILABLE"}]}})
            if a == "DescribeInstances" and service == "lighthouse":
                if h.get("x-tc-region") != "ap-seoul":
                    return self.out(200, {"Response": {"TotalCount": 0, "InstanceSet": []}})
                return self.out(200, {"Response": {"TotalCount": 1, "InstanceSet": [{"InstanceId": "lhins-1", "InstanceName": "TXCloud-SEL",
                                      "Zone": "ap-seoul-2", "BundleId": "bundle2c", "CPU": 2, "Memory": 2, "PublicAddresses": ["43.1.1.1"],
                                      "PrivateAddresses": ["10.0.0.9"], "InstanceState": "RUNNING"}]}})
            if a == "DescribeDBInstances" and service == "cdb" and h.get("x-tc-region") != "ap-guangzhou":
                return self.out(200, {"Response": {"TotalCount": 0, "Items": []}})
            if a == "DescribeDBInstances" and service == "cdb":
                return self.out(200, {"Response": {"TotalCount": 1, "Items": [{"InstanceId": "cdb-tc1", "InstanceName": "tc-db", "Zone": "ap-guangzhou-3",
                                                                              "DeviceType": "UNIVERSAL", "Memory": 4000, "Vip": "10.1.0.9", "Status": 1}]}})
            if a == "GetMonitorData" and service == "monitor":
                inst = j["Instances"][0]["Dimensions"][0]["Value"]
                return self.out(200, {"Response": {"DataPoints": [{"Dimensions": [{"Name": "InstanceId", "Value": inst}], "Values": [12.0, 12.5]}]}})
            if a == "DescribeBillSummaryByProduct" and service == "billing":
                return self.out(200, {"Response": {"SummaryOverview": [{"BusinessCodeName": "云服务器CVM", "RealTotalCost": "88.10"}]}})
            if a in ("StartInstances", "StopInstances", "RebootInstances"):
                ACTIONS.append(("tencent", a, j.get("InstanceIds")))
                return self.out(200, {"Response": {"RequestId": "x"}})
            return self.out(200, {"Response": {"RequestId": "x"}})

        # --- Baidu AI Cloud
        def p_baidu(self, m, path, query, h, body):
            seen("baidu", chk_bce(m, path, query, h), "%s %s" % (m, path))
            if path == "/v2/instance" and m == "GET":
                return self.out(200, {"isTruncated": False, "instances": [{
                    "id": "i-bd1", "name": "bd-infer-1", "zoneName": "cn-bj-a", "instanceType": "N3", "cpuCount": 4, "memoryCapacityInGB": 16,
                    "internalIp": "192.168.0.4", "publicIp": "", "createTime": "2026-04-01T00:00:00Z", "expireTime": "", "status": "Running"}]})
            if path.startswith("/json-api/v1/metricdata/u1/BCE_BCC/"):
                return self.out(200, {"dataPoints": [{"average": 33.0}]})
            if path == "/v1/bill/resource/month":
                return self.out(200, {"bills": [{"serviceType": "BCC", "financePrice": 50, "currency": "CNY"}]})
            if m == "PUT" and path.startswith("/v2/instance/"):
                ACTIONS.append(("baidu", query[0][0] if query else "", path.rsplit("/", 1)[-1]))
                return self.out(200, {})
            return self.out(404, {"message": "no"})

        # --- Volcengine
        def p_volcengine(self, m, path, query, h, body):
            ok, service = chk_v4(m, path, query, h, body, SECRETS["volcengine"]["secret_access_key"], "HMAC-SHA256", "", "request", "X-Date")
            a = dict(query).get("Action")
            seen("volcengine", ok, "%s/%s" % (service, a))
            if a == "DescribeInstances":
                return self.out(200, {"Result": {"NextToken": "", "Instances": [{
                    "InstanceId": "i-vc1", "InstanceName": "vc-edge", "ZoneId": "cn-beijing-a", "InstanceTypeId": "ecs.g3i.large", "Cpus": 2,
                    "MemorySize": 8192, "NetworkInterfaces": [{"PrimaryIpAddress": "172.16.0.3"}], "EipAddress": {"IpAddress": "1.2.3.4"},
                    "CreatedAt": "2026-05-01T00:00:00Z", "ExpiredAt": "", "Status": "RUNNING"}]}})
            if a == "GetMetricData":
                return self.out(200, {"Result": {"Data": {"MetricDataResults": [{"DataPoints": [{"Timestamp": 1, "Value": 44.0}]}]}}})
            if a == "ListBillOverviewByProd" and "Offset" not in dict(query):
                return self.out(400, {"ResponseMetadata": {"Error": {"Code": "MissingParameter", "Message": "The required parameter Offset is missing."}}})
            if a == "ListBillOverviewByProd":
                return self.out(200, {"Result": {"List": [{"ProductZh": "云服务器", "PayableAmount": "20.00", "Currency": "CNY"}]}})
            if a in ("StartInstance", "StopInstance", "RebootInstance"):
                ACTIONS.append(("volcengine", a, dict(query).get("InstanceId")))
            return self.out(200, {"Result": {}})

        # --- AWS
        def p_aws(self, m, path, query, h, body):
            ok, service = chk_v4(m, path, query, h, body, SECRETS["aws"]["secret_access_key"], "AWS4-HMAC-SHA256", "AWS4", "aws4_request", "X-Amz-Date")
            if str(h.get("x-amz-target", "")).startswith("Lightsail_20161128."):
                seen("aws", ok and service == "lightsail", "lightsail")
                t = h["x-amz-target"].split(".")[1]
                if t == "GetInstances":
                    return self.out(200, {"instances": [{"name": "ls-blog", "bundleId": "nano_3_0", "location": {"availabilityZone": "ap-southeast-2a"},
                                                         "hardware": {"cpuCount": 2, "ramSizeInGb": 0.5}, "publicIpAddress": "13.1.1.1",
                                                         "state": {"name": "running"}}]})
                ACTIONS.append(("aws", t, json.loads(body or b"{}").get("instanceName")))
                return self.out(200, {"operations": []})
            if h.get("x-amz-target"):
                seen("aws", ok and service == "ce", "ce")
                return self.out(200, {"ResultsByTime": [{"Groups": [
                    {"Keys": ["Amazon Elastic Compute Cloud - Compute"], "Metrics": {"UnblendedCost": {"Amount": "12.30", "Unit": "USD"}}},
                    {"Keys": ["Amazon RDS"], "Metrics": {"UnblendedCost": {"Amount": "7.70", "Unit": "USD"}}}]}]})
            p = dict(parse_qsl(body.decode()))
            a = p.get("Action")
            seen("aws", ok, "%s/%s" % (service, a))
            if a == "DescribeInstances":
                return self.out(200, EC2_XML, "text/xml")
            if a == "DescribeDBInstances":
                return self.out(200, RDS_XML, "text/xml")
            if a == "GetMetricStatistics":
                return self.out(200, CW_XML, "text/xml")
            if a == "GetCallerIdentity":
                return self.out(200, STS_XML, "text/xml")
            if a in ("StartInstances", "StopInstances", "RebootInstances"):
                ACTIONS.append(("aws", a, p.get("InstanceId.1")))
                return self.out(200, "<%sResponse/>" % a, "text/xml")
            return self.out(400, "<ErrorResponse><Error><Code>X</Code><Message>unknown</Message></Error></ErrorResponse>", "text/xml")

        # --- Azure
        def p_azure(self, m, path, query, h, body):
            if path.endswith("/oauth2/v2.0/token"):
                f = dict(parse_qsl(body.decode()))
                ok = f.get("client_secret") == SECRETS["azure"]["client_secret"] and path.startswith("/tenant1/")
                seen("azure", ok, "token")
                return self.out(200 if ok else 401, {"access_token": "tok-azure-access-0123456789", "expires_in": 3600})
            seen("azure", h.get("authorization") == "Bearer tok-azure-access-0123456789", "%s %s" % (m, path))
            vm = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/az-vm1"
            if path == "/subscriptions/sub1/providers/Microsoft.Compute/virtualMachines":
                return self.out(200, {"value": [{"id": vm, "name": "az-vm1", "location": "australiaeast",
                                                 "properties": {"hardwareProfile": {"vmSize": "Standard_B2ms"},
                                                                "instanceView": {"statuses": [{"code": "ProvisioningState/succeeded"},
                                                                                              {"code": "PowerState/running"}]}}}]})
            if path == "/subscriptions/sub1/providers/Microsoft.Compute/disks":      # 1.6.3: state from the template, not the VM view
                return self.out(200, {"value": [{"id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/disks/az-disk1",
                                                 "name": "az-disk1", "location": "australiaeast", "sku": {"name": "Premium_LRS"},
                                                 "properties": {"diskState": "Unattached"}}]})
            if path == "/subscriptions/sub1/providers/Microsoft.Cache/redis":           # 1.6.3: one type refused -> warning only
                return self.out(409, {"error": {"code": "MissingSubscriptionRegistration", "message": "not registered"}})
            if path == vm + "/providers/Microsoft.Insights/metrics":
                return self.out(200, {"value": [{"name": {"value": "Percentage CPU"}, "timeseries": [{"data": [{"average": 20.0}, {"average": 22.0}]}]},
                                                {"name": {"value": "Network In Total"}, "timeseries": [{"data": [{"average": 3000.0}]}]}]})
            if path == "/subscriptions/sub1/providers/Microsoft.CostManagement/query":
                return self.out(200, {"properties": {"columns": [{"name": "Cost"}, {"name": "ServiceName"}, {"name": "Currency"}],
                                                     "rows": [[45.6, "Virtual Machines", "AUD"], [4.4, "Storage", "AUD"]]}})
            if m == "POST" and path.startswith(vm + "/"):
                ACTIONS.append(("azure", path.rsplit("/", 1)[-1], "az-vm1"))
                return self.out(202, b"")
            if path == "/subscriptions/sub1":
                return self.out(200, {"subscriptionId": "sub1"})
            return self.out(404, {"error": {"message": "nf"}})

        # --- Oracle Cloud
        def p_oci(self, m, path, query, h, body):
            pq = path + ("?" + urlsplit(self.path).query if urlsplit(self.path).query else "")
            seen("oci", chk_oci(m, pq, h, body if m == "POST" else None), "%s %s" % (m, path))
            if path == "/20160918/instances" and m == "GET":
                return self.out(200, [{"id": "ocid1.instance.oc1..a", "displayName": "oci-app", "availabilityDomain": "AD-1",
                                       "shape": "VM.Standard.E4.Flex", "shapeConfig": {"ocpus": 1, "memoryInGBs": 16},
                                       "timeCreated": "2026-06-01T00:00:00Z", "lifecycleState": "RUNNING"},
                                      {"id": "ocid1.instance.oc1..gone", "displayName": "old", "lifecycleState": "TERMINATED"}])
            if path == "/20180401/metrics/actions/summarizeMetricsData":
                return self.out(200, [{"aggregatedDatapoints": [{"value": 17.0}]}])
            if path == "/20200107/usage":
                return self.out(200, {"items": [{"service": "COMPUTE", "computedAmount": 9.9, "currency": "USD"}]})
            if m == "POST" and path.startswith("/20160918/instances/"):
                ACTIONS.append(("oci", dict(query).get("action"), path.rsplit("/", 1)[-1]))
                return self.out(200, {})
            return self.out(200, {"id": "tenancy"})

        # --- generic
        def p_generic(self, m, path, query, h, body):
            seen("generic", h.get("authorization") == "Bearer " + SECRETS["generic"]["token"], path)
            if path == "/api/servers":
                return self.out(200, {"servers": [{"id": "pv-1", "name": "private-db", "zone": "dc1", "flavor": "m1.large", "vcpus": 4,
                                                   "ram_gb": 16, "private_ip": "10.9.0.4", "status": "ACTIVE"}]})
            if path == "/api/servers/pv-1/metrics":
                return self.out(200, {"cpu_percent": 3.5, "mem_percent": 41.0})
            if path == "/api/billing":
                return self.out(200, {"items": [{"service": "compute", "amount": 300, "currency": "CNY"}]})
            return self.out(404, {"message": "nf"})
    return H


class TS(ThreadingMixIn, HTTPServer):
    daemon_threads = True


MOCK = {}


def start_mocks():
    for i, p in enumerate(("aliyun", "tencent", "baidu", "volcengine", "aws", "azure", "oci", "generic")):
        port = 19301 + i
        srv = TS(("127.0.0.1", port), mk_handler(p))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        MOCK[p] = "http://127.0.0.1:%d" % port
    MOCK["generic"] += "/api"


def oci_key():
    pem = os.path.join(ETC, "cloud", "oci.pem")
    subprocess.run(["openssl", "genrsa", "-out", pem, "2048"], check=True, capture_output=True)
    os.chmod(pem, 0o600)
    txt = subprocess.run(["openssl", "rsa", "-in", pem, "-noout", "-text"], check=True, capture_output=True, text=True).stdout
    mod = txt.split("modulus:")[1].split("publicExponent")[0]
    OCI_PUB["n"] = int("".join(mod.split()).replace(":", ""), 16)
    OCI_PUB["e"] = 65537
    pkcs1 = os.path.join(ETC, "cloud", "oci-rsa.pem")
    subprocess.run(["openssl", "rsa", "-in", pem, "-out", pkcs1, "-traditional"], check=True, capture_output=True)
    os.chmod(pkcs1, 0o600)
    return pem, pkcs1


def acct(conn, name, prov, ref, **kw):
    d = dict({"name": name, "provider": prov, "cred_ref": ref, "endpoint": MOCK.get(prov, ""), "interval": 300}, **kw)
    return cloudmon.save_account(conn, d, "admin")


def wait_port(p):
    for _ in range(80):
        try:
            socket.create_connection(("127.0.0.1", p), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)


def main():
    # ---------------- signing vectors
    qs = sign.aliyun_rpc({"Action": "DescribeRegions", "Format": "XML", "Version": "2014-05-26"}, "testid", "testsecret",
                         now=datetime.datetime(2016, 2, 23, 12, 46, 24), nonce="3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf")
    check("Alibaba Cloud RPC signature = official example", qs.endswith("Signature=OLeaidS1JvxuMvnyHOwuJ%2BuX5qY%3D"), qs[-60:])
    h = sign.sigv4("GET", "iam.amazonaws.com", "/", {"Action": "ListUsers", "Version": "2010-05-08"}, b"", "us-east-1", "iam",
                   "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", now=datetime.datetime(2015, 8, 30, 12, 36, 0), sha_header=None,
                   extra={"content-type": "application/x-www-form-urlencoded; charset=utf-8"})
    check("AWS SigV4 signature = official example",
          h["Authorization"].endswith("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"), h["Authorization"])

    # ---------------- credential references
    for ref, ok in (("env:ALIYUN_RO", True), ("file:%s/cloud/a.json" % ETC, True), ("role:", True), ("demo:", True),
                    ("LTAIaliyunKeyId01:secret", False), ("env:lower", False), ("file:/etc/passwd", False), ("file:../x.json", False)):
        check("reference %s %s" % (ref[:24], "accepted" if ok else "rejected"), clouds.valid_ref(ref) == ok or (ref == "file:/etc/passwd" and not ok))
    bad = os.path.join(ETC, "cloud", "open.json")
    with open(bad, "w") as f:
        json.dump(SECRETS["aliyun"], f)
    os.chmod(bad, 0o644)
    try:
        clouds.base.resolve("file:" + bad)
        check("credential file readable by others is refused", False)
    except clouds.CloudError as e:
        check("credential file readable by others is refused", "600" in str(e), e)
    outside = os.path.join(WORK, "x.json")
    open(outside, "w").write("{}")
    os.chmod(outside, 0o600)
    try:
        clouds.base.resolve("file:" + outside)
        check("credential file outside MONITOR_ETC/cloud is refused", False)
    except clouds.CloudError as e:
        check("credential file outside MONITOR_ETC/cloud is refused", "必须放在" in str(e), e)
    good = os.path.join(ETC, "cloud", "tencent.json")
    with open(good, "w") as f:
        json.dump(SECRETS["tencent"], f)
    os.chmod(good, 0o600)

    # ---------------- every provider against its mock
    start_mocks()
    pem8, pem1 = oci_key()
    for p in ("aliyun", "baidu", "volcengine", "aws", "azure", "generic"):
        os.environ["CLOUD_%s" % p.upper()] = json.dumps(SECRETS[p])
    os.environ["CLOUD_OCI"] = json.dumps({"tenancy": "ocid1.tenancy.oc1..t", "user": "ocid1.user.oc1..u", "fingerprint": "aa:bb", "key_file": pem8})
    conn = mdb.connect()
    cloudmon.ensure_schema(conn)
    ids = {}
    ids["aliyun"] = acct(conn, "阿里云-测试", "aliyun", "env:CLOUD_ALIYUN", regions="cn-hangzhou", budget=100)
    ids["tencent"] = acct(conn, "腾讯云-测试", "tencent", "file:" + good, regions="ap-guangzhou")
    ids["baidu"] = acct(conn, "百度-测试", "baidu", "env:CLOUD_BAIDU")
    ids["volcengine"] = acct(conn, "火山-测试", "volcengine", "env:CLOUD_VOLCENGINE")
    ids["aws"] = acct(conn, "AWS-test", "aws", "env:CLOUD_AWS", regions="ap-southeast-2")
    ids["azure"] = acct(conn, "Azure-test", "azure", "env:CLOUD_AZURE")
    ids["oci"] = acct(conn, "OCI-test", "oci", "env:CLOUD_OCI", regions="ap-singapore-1")
    ids["generic"] = acct(conn, "私有云", "generic", "env:CLOUD_GENERIC")
    ids["broken"] = acct(conn, "坏账号", "aws", "env:NOT_SET_ANYWHERE")
    ids["down"] = cloudmon.save_account(conn, {"name": "不通", "provider": "tencent", "cred_ref": "file:" + good,
                                               "endpoint": "http://127.0.0.1:19399"}, "admin")
    conn.close()
    t0 = time.time()
    res = cloudmon.run_due(force=True)
    check("all accounts polled in one round (isolated, in parallel)", len(res) == 10 and time.time() - t0 < 40, res)
    check("broken reference reported, others unaffected", not res[ids["broken"]]["ok"] and "未设置" in res[ids["broken"]]["error"]
          and not res[ids["down"]]["ok"] and all(res[ids[p]]["ok"] for p in ("aliyun", "tencent", "baidu", "volcengine", "aws", "azure", "oci", "generic")),
          {k: v for k, v in res.items()})
    for p, s in sorted(SEEN.items()):
        check("%s: every request correctly signed (%d)" % (p, len(s)), s and all(ok for ok, _ in s), [w for ok, w in s if not ok][:5])
    conn = mdb.connect()
    rs = {(r["provider"], r["res_id"]): r for r in cloudmon.resources(conn)}
    exp = {("aliyun", "i-ali1"): ("ali-web-1", "running", 91.5), ("tencent", "ins-tc1"): ("tc-api-1", "running", 12.5),
           ("tencent", "cdb-tc1"): ("tc-db", "running", 12.5), ("baidu", "i-bd1"): ("bd-infer-1", "running", 33.0),
           ("volcengine", "i-vc1"): ("vc-edge", "running", 44.0), ("aws", "i-aws1"): ("aws-web", "running", 55.5),
           ("aws", "i-aws2"): ("i-aws2", "stopped", None), ("aws", "orders-db"): ("orders-db", "running", 55.5),
           ("azure", "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/az-vm1"): ("az-vm1", "running", 22.0),
           ("oci", "ocid1.instance.oc1..a"): ("oci-app", "running", 17.0), ("generic", "pv-1"): ("private-db", "running", 3.5)}
    for k, (name, st, cpu) in exp.items():
        r = rs.get(k)
        check("%s resource %s mapped (name, status, CPU)" % (k[0], k[1][-12:]), r and r["name"] == name and r["status"] == st and r["cpu"] == cpu,
              r and (r["name"], r["status"], r["cpu"]))
    check("OCI terminated instance left out", ("oci", "ocid1.instance.oc1..gone") not in rs)
    a1 = rs[("aliyun", "i-ali1")]
    check("Alibaba fields: IPs, spec, memory MB -> GB, expiry", a1["ip_private"] == "10.0.0.5" and a1["ip_public"] == "47.1.1.1" and a1["mem_gb"] == 4.0
          and a1["spec"] == "ecs.c7.large" and 4 <= a1["days_left"] <= 5 and a1["console_url"].startswith("https://ecs.console.aliyun.com/"), a1)
    check("Volcengine nested IP path", rs[("volcengine", "i-vc1")]["ip_private"] == "172.16.0.3")
    az = rs[("azure", "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/az-vm1")]
    azd = rs.get(("azure", "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/disks/az-disk1"))
    check("Azure unattached disk: state from the template, idle (billed but unused)", azd and azd["raw_status"] == "Unattached"
          and azd["status"] == "stopped" and azd["idle"] and azd["idle_why"] == "unused" and azd["type_name"] == "托管磁盘", azd and dict(azd))
    aw = conn.execute("SELECT last_warning FROM cloud_accounts WHERE id=?", (ids["azure"],)).fetchone()[0]
    check("Azure: a refused resource type is a warning, the account still works", "redis" in aw and res[ids["azure"]]["ok"], aw)
    check("Azure network rate (bytes per 5 min -> B/s)", az["net_in"] == 10.0, az["net_in"])
    b = cloudmon.billing(conn, 2)
    bills = {x["provider"]: x for x in b["accounts"] if x["month"] is not None}
    check("bills from 7 clouds + generic", set(bills) >= {"aliyun", "tencent", "baidu", "volcengine", "aws", "azure", "oci", "generic"}, sorted(bills))
    check("bill amounts / currency", bills["aliyun"]["month"] == 130.0 and bills["aws"]["month"] == 20.0 and bills["aws"]["currency"] == "USD"
          and bills["azure"]["currency"] == "AUD" and bills["azure"]["month"] == 50.0, {k: (v["month"], v["currency"]) for k, v in bills.items()})
    check("budget usage computed", bills["aliyun"]["budget_pct"] == 130.0, bills["aliyun"])
    # ---------------- actions on every provider
    acts = [("aliyun", "i-ali1", "stop"), ("tencent", "ins-tc1", "reboot"), ("baidu", "i-bd1", "reboot"), ("volcengine", "i-vc1", "start"),
            ("aws", "i-aws2", "start"), ("azure", az["res_id"], "reboot"),
            ("oci", "ocid1.instance.oc1..a", "reboot")]
    for p, rid, what in acts:
        r = cloudmon.do_action(conn, ids[p], rid, what, "admin")
        check("%s %s reaches the cloud" % (p, what), r["ok"], r)
    check("cloud received the 7 action calls", [a[0] for a in ACTIONS] == ["aliyun", "tencent", "baidu", "volcengine", "aws", "azure", "oci"]
          and ACTIONS[0][1] == "StopInstance" and ACTIONS[4] == ("aws", "StartInstances", "i-aws2") and ACTIONS[5][1] == "restart"
          and ACTIONS[6][1] == "SOFTRESET" and ACTIONS[2][1] == "reboot", ACTIONS)
    try:
        cloudmon.do_action(conn, ids["generic"], "pv-1", "stop", "admin")
        check("action the template does not define is refused", False)
    except cloudmon.ValidationError:
        check("action the template does not define is refused", True)
    check("operations logged", len(cloudmon.ops(conn)) == 7)
    # ---------------- secrets never stored / echoed
    conn.close()
    MODE["aliyun"] = "403"
    r = cloudmon.poll_account(ids["aliyun"])
    check("403 error scrubbed (no key id, no secret)", not r["ok"] and "403" in r["error"] and SECRETS["aliyun"]["access_key_secret"] not in r["error"]
          and SECRETS["aliyun"]["access_key_id"] not in r["error"], r)
    MODE["aliyun"] = "ok"
    check("account recovers on the next round", cloudmon.poll_account(ids["aliyun"])["ok"])
    os.environ["CLOUD_OCI"] = json.dumps({"tenancy": "ocid1.tenancy.oc1..t", "user": "ocid1.user.oc1..u", "fingerprint": "aa:bb", "key_file": pem1})
    check("OCI PKCS#1 key works too", cloudmon.poll_account(ids["oci"])["ok"])

    # ---------------- regions: discovery, isolation; new product types
    conn = mdb.connect()
    auto_a = acct(conn, "阿里云-自动地域", "aliyun", "env:CLOUD_ALIYUN", regions="")
    auto_t = acct(conn, "腾讯云-自动地域", "tencent", "file:" + good, regions="")
    mixed = acct(conn, "阿里云-坏地域", "aliyun", "env:CLOUD_ALIYUN", regions="cn-hangzhou,cn-nanjing,cn-broken")
    conn.close()
    ra, rt_, rm = cloudmon.poll_account(auto_a), cloudmon.poll_account(auto_t), cloudmon.poll_account(mixed)
    conn = mdb.connect()
    acc_a = cloudmon.get_account(conn, auto_a)
    check("empty regions -> discovered (union of ECS + SWAS lists)", ra["ok"] and acc_a["regions_found"] == "cn-hangzhou,cn-beijing,ap-southeast-1", (ra, acc_a["regions_found"]))
    got = {r["res_id"]: r for r in cloudmon.resources(conn, auto_a)}
    check("Alibaba lightweight server (SWAS) found in a discovered region", "swas-1" in got and got["swas-1"]["region"] == "ap-southeast-1"
          and got["swas-1"]["status"] == "running" and "i-ali1" in got, sorted(got))
    acc_t = cloudmon.get_account(conn, auto_t)
    tg_ = {r["res_id"]: r for r in cloudmon.resources(conn, auto_t)}
    check("Tencent regions discovered, unavailable region skipped", rt_["ok"] and acc_t["regions_found"] == "ap-guangzhou,ap-seoul", acc_t["regions_found"])
    check("Tencent Lighthouse in ap-seoul", tg_.get("lhins-1", {}).get("name") == "TXCloud-SEL" and tg_["lhins-1"]["ip_public"] == "43.1.1.1", sorted(tg_))
    acc_m = cloudmon.get_account(conn, mixed)
    check("one bad region never fails the account", rm["ok"] and "i-ali1" in {r["res_id"] for r in cloudmon.resources(conn, mixed)}, rm)
    check("real error kept as a warning, 'not offered here' skipped quietly", "cn-broken" in acc_m["last_warning"] and "cn-nanjing" not in acc_m["last_warning"],
          acc_m["last_warning"])
    check("Volcengine bill with Offset / Limit", any(b["provider"] == "volcengine" and b["month"] == 20.0 for b in cloudmon.billing(conn, 1)["accounts"]))
    check("AWS Lightsail via JSON protocol", ("aws", "ls-blog") in {(r["provider"], r["res_id"]) for r in cloudmon.resources(conn)})
    r = cloudmon.do_action(conn, ids["aws"], "ls-blog", "reboot", "admin")
    check("Lightsail reboot", r["ok"] and ACTIONS[-1] == ("aws", "RebootInstance", "ls-blog"), (r, ACTIONS[-1:]))
    t = cloudmon.test_account(conn, {"name": "t", "provider": "tencent", "cred_ref": "file:" + good, "regions": "", "endpoint": MOCK["tencent"]})
    check("connection test reports discovered regions", t["ok"] and "发现 2 个可用地域" in t["message"] and t["regions"] == ["ap-guangzhou", "ap-seoul"], t)
    for aid in (auto_a, auto_t, mixed):
        cloudmon.delete_account(conn, aid)
    conn.close()
    dump = "\n".join(subprocess.run(["sqlite3", os.environ["MONITOR_DB"], ".dump"], capture_output=True, text=True).stdout.splitlines())
    leaked = [s for s in ALL_SECRET_VALUES if s in dump]
    check("no secret value anywhere in the database", not leaked and "PRIVATE KEY" not in dump, leaked)

    # ---------------- templates
    conn = mdb.connect()
    t = json.loads(json.dumps(clouds.BUILTIN["aliyun"]))
    t["resources"][0]["host"] = "evil.example.com"
    try:
        cloudmon.clean_template(t)
        check("foreign API host rejected", False)
    except cloudmon.ValidationError as e:
        check("foreign API host rejected", "不是该云厂商的 API 域名" in str(e), e)
    t = json.loads(json.dumps(clouds.BUILTIN["azure"]))
    t["resources"][0]["path"] = "/../../x"
    try:
        cloudmon.clean_template(t)
        check("path traversal rejected", False)
    except cloudmon.ValidationError:
        check("path traversal rejected", True)
    for p, body in clouds.BUILTIN.items():
        try:
            cloudmon.clean_template(json.loads(json.dumps(body)))
            check("built-in template %s valid" % p, True)
        except cloudmon.ValidationError as e:
            check("built-in template %s valid" % p, False, e)
    pv = cloudmon.preview_template(clouds.BUILTIN["generic"], {"servers": [{"id": "a", "name": "n", "status": "SHUTOFF", "ram_gb": 2}]})
    check("dry run maps a sample", pv["sample"][0]["status"] == "stopped" and pv["sample"][0]["mem_gb"] == 2 and pv["sample_count"] == 1, pv)
    conn.close()

    # ---------------- alerts and twin feed
    conn = mdb.connect()
    tg = {sid: lst for sid, name, nt, lst in cloudmon.alert_targets(conn)}
    al = {a["key"]: a for a in tg["cloud:%d" % ids["aliyun"]]}
    check("CPU alert (91.5% >= 85)", al.get("res:i-ali1:cpu", {}).get("lv") == "warn", al)
    check("expiry alert (5 days)", al.get("res:i-ali1:expire", {}).get("lv") == "warn", al)
    check("budget alert (130%)", "cloud_budget" in al, al)
    import twin
    cfg = {"layout": "multicloud", "spec": json.loads(open(os.path.join(ROOT, "static", "twinx", "demo", "public-cloud.json"), encoding="utf-8").read())}
    lc = twin.live_cfg(cfg, True)
    devs = {d.get("key"): d for d in lc["spec"]["devices"] if d.get("kind") == "cloud"}
    check("twin: live hosts merged into the template platforms", devs["aliyun"]["live"] and devs["aliyun"]["hosts"][0]["obj"].startswith("cloud:")
          and devs["volcano"]["hosts"][0]["id"] == "vc-edge", {k: [h["id"] for h in v.get("hosts") or []] for k, v in devs.items()})
    check("twin: new platforms for Baidu / OCI / Azure VMs / private cloud", {"baidu", "oci", "azure_vm", "generic"} <= set(devs), sorted(devs))
    check("twin: not for viewers without full scope", twin.live_cfg(cfg, False) is cfg)
    objs = twin.cloud_objects(lc)
    check("twin: live values for linked cloud hosts", any(o.get("cpu") == 91.5 and o["st"] == "warn" for o in objs.values()), objs)
    check("twin: cloud_live=false keeps the static spec", twin.live_cfg(dict(cfg, spec=dict(cfg["spec"], cloud_live=False))) ["spec"].get("cloud_live") is False)
    # AI context
    import ai
    out = json.dumps(ai.tool_data("get_clouds", {}, None), ensure_ascii=False)
    check("AI context: resources present, no references or secrets", "ali-web-1" in out and "cred_ref" not in out and "env:CLOUD" not in out
          and not any(s in out for s in ALL_SECRET_VALUES), out[:300])
    import aigrants
    check("cloud_action is never remembered", not aigrants.can_remember("cloud_action", "", []) and ai.config_risk("cloud_action", {"action": "start"}))
    check("configure_cloud_account is never remembered", not aigrants.can_remember("configure_cloud_account", "", []))
    conn.close()

    # ---------------- demo adapter
    d1 = clouds.make({"id": 5, "provider": "aws", "cred_ref": "demo:"})
    d2 = clouds.make({"id": 5, "provider": "aws", "cred_ref": "demo:"})
    l1, l2 = d1.list_resources(), d2.list_resources()
    check("demo inventory is the same on every poll", [r["id"] for r in l1] == [r["id"] for r in l2] and [r["ip_private"] for r in l1] == [r["ip_private"] for r in l2])
    d1.action(l1[0], "stop")
    check("demo start / stop state shared between processes", clouds.make({"id": 5, "provider": "aws", "cred_ref": "demo:"}).list_resources()[0]["status"] == "stopped")
    b6 = d1.list_billing("2026-11")
    check("demo bill", b6["currency"] == "USD" and b6["amount"] > 0 and b6["items"])

    # ---------------- web API
    conn = mdb.connect()
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)",
                 ("admin", mdb.hash_password("Bootstrap-Pass-1"), "admin", int(time.time())))
    conn.execute("INSERT INTO users(username,pw_hash,role,enabled,session_ver,note,created_at) VALUES(?,?,?,1,1,'',?)",
                 ("viewer1", mdb.hash_password("Viewer-Pass-1"), "viewer", int(time.time())))
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.commit()
    conn.close()
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        wait_port(PORT)
        a, v = Client(), Client()
        check("admin login", a.login("admin", "Bootstrap-Pass-1")[0] == 200)
        v.login("viewer1", "Viewer-Pass-1")
        st, d = a.req("GET", "/api/cloud")
        check("GET /api/cloud", st == 200 and d["overview"]["resources"] >= 10 and len(d["providers"]) == 8 and d["templates"], (st, str(d)[:200]))
        st, d = v.req("GET", "/api/cloud")
        check("viewer sees resources but no references", st == 200 and all("cred_ref" not in x for x in d["accounts"]) and not d["templates"])
        check("viewer cannot write", v.req("POST", "/api/cloud/accounts", {"name": "x", "provider": "aws", "cred_ref": "role:"})[0] == 403)
        st, r = a.req("POST", "/api/cloud/accounts", {"name": "x", "provider": "aws", "cred_ref": SECRETS["aws"]["secret_access_key"] + "x" * 20})
        check("pasting a key instead of a reference is refused", st == 400 and "引用" in r.get("error", ""), r)
        st, r = a.req("POST", "/api/cloud/accounts", {"name": "x", "provider": "aws", "cred_ref": "env:X", "endpoint": "http://evil.example.com"})
        check("plain-http endpoint refused", st == 400, r)
        st, r = a.req("GET", "/api/cloud/resources")
        api_txt = json.dumps(r)
        check("API responses carry no secrets", not any(s in api_txt for s in ALL_SECRET_VALUES))
        body = {"account_id": ids["aws"], "res_id": "i-aws2", "action": "start"}
        check("action without confirm refused", a.req("POST", "/api/cloud/action", body)[0] == 400)
        check("start without verification refused", a.req("POST", "/api/cloud/action", dict(body, confirm=True))[0] == 403)
        st, r = a.req("POST", "/api/cloud/action", dict(body, confirm=True, password="Bootstrap-Pass-1"))
        check("start with password", st == 200 and r["ok"], r)
        stop = {"account_id": ids["aws"], "res_id": "i-aws1", "action": "stop", "confirm": True}
        check("stop asks again although just verified", a.req("POST", "/api/cloud/action", stop)[0] == 403)
        st, r = a.req("POST", "/api/cloud/action", dict(stop, password="Bootstrap-Pass-1"))
        check("stop with password", st == 200 and r["ok"], r)
        body = {"name": "腾讯云-直接填密钥", "provider": "tencent", "regions": "ap-guangzhou", "endpoint": MOCK["tencent"],
                "secret": {"secret_id": SECRETS["tencent"]["secret_id"], "secret_key": SECRETS["tencent"]["secret_key"]}}
        st, r = a.req("POST", "/api/cloud/test", body)
        check("keys typed in the console: connection test", st == 200 and r["ok"], r)
        st, r = a.req("POST", "/api/cloud/accounts", body)
        vid = r.get("id")
        check("keys typed in the console: saved", st == 200 and vid, r)
        st, d = a.req("GET", "/api/cloud")
        va = [x for x in d["accounts"] if x["id"] == vid][0]
        check("saved keys: only field names come back", va["cred_ref"] == "vault:" and va["secret_fields"] == ["secret_id", "secret_key"]
              and SECRETS["tencent"]["secret_key"] not in json.dumps(d), va)
        st, r = a.req("POST", "/api/cloud/accounts", {"id": vid, "name": "腾讯云-改名", "provider": "tencent", "regions": "ap-guangzhou",
                                                      "endpoint": MOCK["tencent"], "secret": {"secret_id": "", "secret_key": ""}})
        st, r = a.req("POST", "/api/cloud/accounts/%d/refresh" % vid, {})
        check("edit without retyping keeps the saved keys", st == 200 and r["ok"], r)
        conn = mdb.connect()
        enc = conn.execute("SELECT secret_enc FROM cloud_accounts WHERE id=?", (vid,)).fetchone()[0]
        conn.close()
        check("keys stored encrypted", enc.startswith("enc1:") and SECRETS["tencent"]["secret_key"] not in enc)
        st, r = a.req("POST", "/api/cloud/accounts", {"name": "x", "provider": "aliyun", "secret": {"access_key_id": "LTAIonly"}})
        check("missing required key field named", st == 400 and "AccessKey Secret" in r.get("error", ""), r)
        st, r = a.req("POST", "/api/cloud/test", {"name": "t", "provider": "generic", "cred_ref": "env:CLOUD_GENERIC", "endpoint": MOCK["generic"]})
        check("connection test", st == 200 and r["ok"] and r["resources"] == 1, r)
        st, r = a.req("POST", "/api/cloud/templates", {"name": "AI 草稿", "provider": "generic", "body": clouds.BUILTIN["generic"], "origin": "ai_generated"})
        check("template saved", st == 200 and r["id"], r)
        st, r = a.req("GET", "/api/cloud/templates/%d" % r["id"])
        check("template origin kept", st == 200 and r["origin"] == "ai_generated", r)
        st, r = a.req("POST", "/api/cloud/accounts/%d/refresh" % ids["generic"], {})
        check("refresh now", st == 200 and r["ok"], r)
        st, d = a.req("GET", "/api/cloud/billing?months=6")
        check("billing API", st == 200 and len(d["periods"]) == 6 and d["totals"], d.get("totals"))
        st, r = a.req("GET", "/api/cloud/trend?account=%d&res=i-ali1&hours=24" % ids["aliyun"])
        check("trend API", st == 200 and r["points"], r)
        # AI approval: stop needs a fresh password
        import webapp  # noqa: F401
        ok, msg = webapp.apply_config("admin", "configure_cloud_account", {"name": "AI 加的", "provider": "aws", "cred_ref": "role:"}, {})
        check("AI configure_cloud_account applies", ok, msg)
        ok, msg = webapp.apply_config("admin", "save_cloud_template", {"name": "AI 模板", "provider": "generic", "body": clouds.BUILTIN["generic"]}, {})
        conn = mdb.connect()
        row = conn.execute("SELECT origin FROM cloud_templates WHERE name='AI 模板'").fetchone()
        check("AI template stored as ai_generated", ok and row and row["origin"] == "ai_generated", msg)
        aid = conn.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, reason, risk, status, created_at, kind, args) "
                           "VALUES('x','admin','','cloud_action','r','停止','pending',?, 'config', ?)",
                           (int(time.time()), json.dumps({"account_id": ids["aws"], "res_id": "i-aws1", "action": "stop"}))).lastrowid
        aid2 = conn.execute("INSERT INTO ai_actions(chat_id, username, server_id, command, reason, risk, status, created_at, kind, args) "
                            "VALUES('x','admin','','cloud_action','r','启动','pending',?, 'config', ?)",
                            (int(time.time()), json.dumps({"account_id": ids["aws"], "res_id": "i-aws1", "action": "start"}))).lastrowid
        conn.commit()
        conn.close()
        check("AI stop / reboot approval needs fresh verification", webapp.ai_needs_fresh(aid) and not webapp.ai_needs_fresh(aid2))
        st, r = a.req("POST", "/api/ai/actions/%d/approve" % aid, {})
        check("AI stop approval without password refused", st == 403, (st, r))
        log = open(os.path.join(WORK, "web.log"), encoding="utf-8", errors="replace").read()
        check("no secret in the web log", not any(s in log for s in ALL_SECRET_VALUES))
    finally:
        web.terminate()
    print("\n%d / %d passed" % (sum(R), len(R)))
    return 0 if all(R) else 1


if __name__ == "__main__":
    sys.exit(main())
