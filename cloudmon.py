# -*- coding: utf-8 -*-
"""
1.6.2: cloud resource monitoring.

Accounts on Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure, Oracle Cloud or any HTTP API
(generic template) are polled in the background: inventory (instances / databases), CPU / memory / network metrics,
monthly bills, expiry dates. Each account runs in isolation (one failing account never delays another), with its own
interval, and keeps its last error (scrubbed) for the console.

Credentials are references only (env: / file: / role: / demo:, see clouds/base.py); nothing secret is written to the
database, logs, API responses or the AI assistant's context.

Writes on the cloud (start / stop / reboot) always need an explicit confirmation; stop and reboot also need the
administrator's password (and second factor) again. They are never covered by the AI assistant's "confirm once".

Templates (schema 1.0) describe API calls and field paths; administrators can copy a built-in template and edit it,
or let the AI assistant draft one (stored with origin "ai_generated", inactive until an administrator applies it to
an account). Template hosts must belong to the provider's own API domain (no requests to arbitrary hosts).

Standard library only.
"""
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import clouds
from clouds.base import CloudError, scrub, get as fget

MAX_ACCOUNTS = 100
MAX_METRIC_RES = 200          # resources per account that get metrics each round
METRIC_KEEP_DAYS = 8
MIN_INTERVAL, MAX_INTERVAL = 60, 86400
IDLE_CPU = 3.0                # % average over the last 24 h
EXPIRE_WARN, EXPIRE_CRIT = 15, 3
RE_REGION = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
HOST_DOMAINS = {"aliyun": ("aliyuncs.com",), "tencent": ("tencentcloudapi.com",), "baidu": ("baidubce.com",),
                "volcengine": ("volcengineapi.com",), "aws": ("amazonaws.com",), "azure": (),
                "oci": ("oraclecloud.com", "oci.oraclecloud.com")}
ORIGINS = ("manual", "ai_generated", "builtin_copy")
STATUS_ZH = {"running": "运行中", "stopped": "已停止", "starting": "启动中", "stopping": "停止中", "error": "异常", "unknown": "未知"}
ACTION_ZH = {"start": "启动", "stop": "停止", "reboot": "重启"}


class ValidationError(Exception):
    pass


def _mdb():
    import monitor_db
    return monitor_db


# ------------------------------------------------------------------ schema
def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, provider TEXT NOT NULL, cred_ref TEXT NOT NULL,
        regions TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '', template_id INTEGER NOT NULL DEFAULT 0,
        interval INTEGER NOT NULL DEFAULT 300, enabled INTEGER NOT NULL DEFAULT 1, notify INTEGER NOT NULL DEFAULT 1,
        budget REAL NOT NULL DEFAULT 0, cpu_warn REAL NOT NULL DEFAULT 85, note TEXT NOT NULL DEFAULT '',
        created_at INTEGER, created_by TEXT NOT NULL DEFAULT '', updated_at INTEGER,
        last_run INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
        last_ms INTEGER NOT NULL DEFAULT 0, billing_at INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_resources (
        account_id INTEGER NOT NULL, res_id TEXT NOT NULL, type TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
        region TEXT NOT NULL DEFAULT '', zone TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'unknown',
        raw_status TEXT NOT NULL DEFAULT '', spec TEXT NOT NULL DEFAULT '', cpus REAL, mem_gb REAL,
        ip_private TEXT NOT NULL DEFAULT '', ip_public TEXT NOT NULL DEFAULT '', created TEXT NOT NULL DEFAULT '',
        expires TEXT NOT NULL DEFAULT '', console_url TEXT NOT NULL DEFAULT '', cpu REAL, mem REAL, net_in REAL,
        net_out REAL, metrics_at INTEGER NOT NULL DEFAULT 0, first_seen INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0, gone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (account_id, res_id))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_metrics (
        account_id INTEGER NOT NULL, res_id TEXT NOT NULL, ts INTEGER NOT NULL, cpu REAL, mem REAL, net_in REAL, net_out REAL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cloud_metrics ON cloud_metrics(account_id, res_id, ts)")
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_billing (
        account_id INTEGER NOT NULL, period TEXT NOT NULL, currency TEXT NOT NULL DEFAULT '', amount REAL NOT NULL DEFAULT 0,
        items TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (account_id, period))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_templates (
        id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, name TEXT NOT NULL, body TEXT NOT NULL,
        origin TEXT NOT NULL DEFAULT 'manual', note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER, updated_at INTEGER)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_ops (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, account_id INTEGER NOT NULL, res_id TEXT NOT NULL,
        action TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', via TEXT NOT NULL DEFAULT 'console', ok INTEGER NOT NULL,
        message TEXT NOT NULL DEFAULT '')""")


# ------------------------------------------------------------------ validation
def _demo_install():
    try:
        import demo
        return bool(demo.DEMO)
    except Exception:
        return False


def clean_account(d, cur=None):
    cur = cur or {}
    out = {}
    name = str(d.get("name", cur.get("name", "")) or "").strip()
    if not name or len(name) > 60:
        raise ValidationError("账号名称必填，最多 60 个字符")
    out["name"] = name.replace("<", "‹").replace(">", "›")
    prov = str(d.get("provider", cur.get("provider", "")) or "")
    if prov not in clouds.PROVIDERS:
        raise ValidationError("云厂商不支持：%s" % prov)
    out["provider"] = prov
    ref = str(d.get("cred_ref", cur.get("cred_ref", "")) or "").strip()
    if not clouds.valid_ref(ref):
        raise ValidationError("凭据引用格式不对：只填引用（env:变量名 / file:/etc/monitor/cloud/xx.json / role: / demo:），不要填密钥本身")
    if ref == "demo:" and not _demo_install():
        raise ValidationError("demo: 仅用于演示安装")
    if ref == "role:" and prov not in ("aliyun", "aws", "azure"):
        raise ValidationError("role:（实例角色 / 托管标识）只适用于阿里云、AWS、Azure")
    out["cred_ref"] = ref
    regions = [r.strip() for r in str(d.get("regions", cur.get("regions", "")) or "").split(",") if r.strip()]
    if len(regions) > 20 or any(not RE_REGION.match(r) for r in regions):
        raise ValidationError("地域格式不对（逗号分隔，最多 20 个，例如 cn-hangzhou,cn-beijing）")
    out["regions"] = ",".join(regions)
    ep = str(d.get("endpoint", cur.get("endpoint", "")) or "").strip().rstrip("/")
    if ep:
        import os
        if not (ep.startswith("https://") or (os.environ.get("MONITOR_CLOUD_TEST_HTTP") == "1" and ep.startswith("http://127.0.0.1:"))):
            raise ValidationError("自定义接口地址必须是 https://")
        if len(ep) > 200 or re.search(r"[\s<>\"']", ep):
            raise ValidationError("自定义接口地址格式不对")
    if prov == "generic" and not ep:
        pass                                   # base_url may come from the template
    out["endpoint"] = ep
    for k, lo, hi, dv in (("interval", MIN_INTERVAL, MAX_INTERVAL, 300), ("budget", 0, 1e9, 0), ("cpu_warn", 10, 100, 85)):
        v = d.get(k, cur.get(k, dv))
        try:
            v = float(v)
        except (TypeError, ValueError):
            raise ValidationError("%s 必须是数字" % k)
        if not lo <= v <= hi:
            raise ValidationError("%s 超出范围（%s–%s）" % (k, lo, int(hi)))
        out[k] = int(v) if k == "interval" else v
    out["template_id"] = int(d.get("template_id", cur.get("template_id", 0)) or 0)
    for k in ("enabled", "notify"):
        out[k] = 1 if d.get(k, cur.get(k, 1)) in (1, True, "1", "true", "on") else 0
    out["note"] = str(d.get("note", cur.get("note", "")) or "")[:200].replace("<", "‹").replace(">", "›")
    return out


def _host_ok(prov, host):
    if not isinstance(host, str) or not host:
        return False
    h = host.replace("{region}", "region").lower()
    if not re.match(r"^[a-z0-9.-]{3,120}$", h):
        return False
    return any(h == dmn or h.endswith("." + dmn) for dmn in HOST_DOMAINS.get(prov, ()))


def clean_template(body, provider=None):
    """Validate a template (dict or JSON text). Hosts must be the provider's own API domain; paths must be relative."""
    if isinstance(body, str):
        if len(body) > 65536:
            raise ValidationError("模板超过 64 KB")
        try:
            body = json.loads(body)
        except ValueError as e:
            raise ValidationError("模板不是有效的 JSON：%s" % e)
    if not isinstance(body, dict):
        raise ValidationError("模板必须是 JSON 对象")
    if len(json.dumps(body)) > 65536:
        raise ValidationError("模板超过 64 KB")
    prov = body.get("provider") or provider
    if prov not in clouds.PROVIDERS:
        raise ValidationError("模板的 provider 不支持：%s" % prov)
    body["provider"] = prov
    body["version"] = str(body.get("version") or clouds.SCHEMA)
    res = body.get("resources")
    if not isinstance(res, list) or not 1 <= len(res) <= 12:
        raise ValidationError("resources 需要 1–12 个资源类型")
    problems = []

    def chk_host(where, h):
        if h is None:
            return
        if prov == "generic":
            problems.append("%s：通用模板不使用 host，请用 base_url + path" % where)
        elif not _host_ok(prov, h):
            problems.append("%s：host “%s” 不是该云厂商的 API 域名" % (where, h))

    def chk_path(where, p):
        if p is not None and (not isinstance(p, str) or not p.startswith("/") or ".." in p or "//" in p or len(p) > 300):
            problems.append("%s：path 必须以 / 开头、不含 ..，最长 300" % where)

    types = set()
    for i, r in enumerate(res):
        if not isinstance(r, dict):
            problems.append("resources[%d] 必须是对象" % i)
            continue
        t = str(r.get("type") or "")
        if not re.match(r"^[a-z0-9_-]{1,30}$", t) or t in types:
            problems.append("resources[%d].type 必须是唯一的小写标识" % i)
        types.add(t)
        if not isinstance(r.get("fields"), dict) or not r["fields"].get("id"):
            problems.append("resources[%d].fields 至少要有 id" % i)
        chk_host("resources[%d]" % i, r.get("host"))
        chk_path("resources[%d]" % i, r.get("path"))
        m = r.get("metrics")
        if isinstance(m, dict):
            chk_host("resources[%d].metrics" % i, m.get("host"))
            chk_path("resources[%d].metrics" % i, m.get("path"))
        a = r.get("actions")
        if a is not None and (not isinstance(a, dict) or any(k not in clouds.WRITE_ACTIONS + ("id_param", "api_version") for k in a)):
            problems.append("resources[%d].actions 只允许 start / stop / reboot" % i)
        cu = r.get("console_url")
        if cu and not str(cu).startswith("https://"):
            problems.append("resources[%d].console_url 必须是 https://" % i)
    for key in ("billing", "test"):
        b = body.get(key)
        if isinstance(b, dict):
            chk_host(key, b.get("host"))
            chk_path(key, b.get("path"))
    if prov == "generic":
        bu = str(body.get("base_url") or "")
        if bu and (not bu.startswith("https://") or len(bu) > 200):
            problems.append("base_url 必须是 https://")
        au = body.get("auth") or {}
        if au and au.get("type") not in ("bearer", "basic", "header", "none"):
            problems.append("auth.type 只能是 bearer / basic / header / none")
    if problems:
        raise ValidationError("；".join(problems[:6]))
    return body


def preview_template(body, sample=None):
    """Dry run for administrators and the AI assistant: validate, then map a sample API response (no network)."""
    tpl = clean_template(body)
    out = {"ok": True, "provider": tpl["provider"], "types": [r["type"] for r in tpl["resources"]],
           "metrics": sorted({k for r in tpl["resources"] for k in ((r.get("metrics") or {}).get("names") or
                                                                    (r.get("metrics") or {}).get("fields") or {})}),
           "billing": bool(tpl.get("billing")), "actions": sorted({k for r in tpl["resources"] for k in (r.get("actions") or {})
                                                                    if k in clouds.WRITE_ACTIONS})}
    if sample is not None:
        if isinstance(sample, str):
            try:
                sample = json.loads(sample)
            except ValueError:
                raise ValidationError("示例响应不是 JSON")
        from clouds.base import map_resource
        from clouds.providers import _items
        rt = tpl["resources"][0]
        mapped = [map_resource(it, rt.get("fields") or {}, rt["type"], "") for it in _items(sample, rt.get("items"))[:5] if isinstance(it, dict)]
        out["sample"] = mapped
        out["sample_count"] = len(_items(sample, rt.get("items")))
    return out


# ------------------------------------------------------------------ accounts / templates
ACC_PUBLIC = ("id", "name", "provider", "cred_ref", "regions", "endpoint", "template_id", "interval", "enabled", "notify",
              "budget", "cpu_warn", "note", "created_at", "created_by", "updated_at", "last_run", "last_ok", "last_error",
              "last_ms")


def list_accounts(conn):
    ensure_schema(conn)
    out = []
    for r in conn.execute("SELECT * FROM cloud_accounts ORDER BY id"):
        a = {k: r[k] for k in ACC_PUBLIC}
        a["provider_name"] = clouds.PROVIDERS.get(a["provider"], {}).get("zh", a["provider"])
        a["health"] = _health(a)
        out.append(a)
    return out


def _health(a, now=None):
    now = now or time.time()
    if not a.get("enabled"):
        return "disabled"
    if not a.get("last_run"):
        return "pending"
    if a.get("last_error") and (not a.get("last_ok") or a["last_ok"] < a["last_run"]):
        return "error"
    if a.get("last_ok") and now - a["last_ok"] > 3 * max(int(a.get("interval") or 300), 60) + 120:
        return "stale"
    return "ok"


def get_account(conn, aid):
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM cloud_accounts WHERE id=?", (int(aid),)).fetchone()
    return dict(r) if r else None


def save_account(conn, data, user):
    ensure_schema(conn)
    aid = int(data.get("id") or 0)
    cur = get_account(conn, aid) if aid else None
    if aid and not cur:
        raise ValidationError("云账号不存在")
    a = clean_account(data, cur)
    if a["template_id"]:
        t = conn.execute("SELECT provider FROM cloud_templates WHERE id=?", (a["template_id"],)).fetchone()
        if not t or t["provider"] != a["provider"]:
            raise ValidationError("模板不存在或不属于该云厂商")
    now = int(time.time())
    cols = ("name", "provider", "cred_ref", "regions", "endpoint", "template_id", "interval", "enabled", "notify", "budget",
            "cpu_warn", "note")
    if cur:
        reset = any(str(cur[k]) != str(a[k]) for k in ("provider", "cred_ref", "regions", "endpoint", "template_id"))
        conn.execute("UPDATE cloud_accounts SET %s, updated_at=?%s WHERE id=?" % (
            ", ".join("%s=?" % c for c in cols), ", last_run=0" if reset else ""), [a[c] for c in cols] + [now, aid])
    else:
        if conn.execute("SELECT COUNT(*) FROM cloud_accounts").fetchone()[0] >= MAX_ACCOUNTS:
            raise ValidationError("最多 %d 个云账号" % MAX_ACCOUNTS)
        c = conn.execute("INSERT INTO cloud_accounts(%s, created_at, created_by, updated_at) VALUES(%s,?,?,?)" % (
            ", ".join(cols), ",".join("?" * len(cols))), [a[c] for c in cols] + [now, user or "", now])
        aid = c.lastrowid
    conn.commit()
    return aid


def delete_account(conn, aid):
    ensure_schema(conn)
    for t in ("cloud_resources", "cloud_metrics", "cloud_billing"):
        conn.execute("DELETE FROM %s WHERE account_id=?" % t, (int(aid),))
    n = conn.execute("DELETE FROM cloud_accounts WHERE id=?", (int(aid),)).rowcount
    conn.commit()
    return n


def list_templates(conn):
    ensure_schema(conn)
    out = [{"id": 0, "provider": p, "name": "%s（内置）" % t["name_zh"], "origin": "builtin", "builtin": True,
            "types": [r["type"] for r in t["resources"]]} for p, t in clouds.BUILTIN.items()]
    for r in conn.execute("SELECT * FROM cloud_templates ORDER BY id"):
        try:
            b = json.loads(r["body"])
        except ValueError:
            b = {}
        used = conn.execute("SELECT COUNT(*) FROM cloud_accounts WHERE template_id=?", (r["id"],)).fetchone()[0]
        out.append({"id": r["id"], "provider": r["provider"], "name": r["name"], "origin": r["origin"], "note": r["note"],
                    "created_by": r["created_by"], "updated_at": r["updated_at"], "used_by": used,
                    "types": [x.get("type") for x in b.get("resources") or [] if isinstance(x, dict)]})
    return out


def get_template(conn, tid, provider=None):
    if not tid:
        return json.loads(json.dumps(clouds.BUILTIN.get(provider) or {}))
    ensure_schema(conn)
    r = conn.execute("SELECT * FROM cloud_templates WHERE id=?", (int(tid),)).fetchone()
    if not r:
        return None
    t = json.loads(r["body"])
    return t


def save_template(conn, data, user, origin="manual"):
    ensure_schema(conn)
    tid = int(data.get("id") or 0)
    body = clean_template(data.get("body"), data.get("provider"))
    name = str(data.get("name") or "").strip()[:60].replace("<", "‹").replace(">", "›")
    if not name:
        raise ValidationError("模板名称必填")
    origin = origin if origin in ORIGINS else "manual"
    now = int(time.time())
    text = json.dumps(body, ensure_ascii=False, sort_keys=True)
    note = str(data.get("note") or "")[:300].replace("<", "‹").replace(">", "›")
    if tid:
        cur = conn.execute("SELECT origin FROM cloud_templates WHERE id=?", (tid,)).fetchone()
        if not cur:
            raise ValidationError("模板不存在")
        conn.execute("UPDATE cloud_templates SET provider=?, name=?, body=?, note=?, updated_at=? WHERE id=?",
                     (body["provider"], name, text, note, now, tid))
    else:
        tid = conn.execute("INSERT INTO cloud_templates(provider,name,body,origin,note,created_by,created_at,updated_at) "
                           "VALUES(?,?,?,?,?,?,?,?)", (body["provider"], name, text, origin, note, user or "", now, now)).lastrowid
    conn.commit()
    return tid


def delete_template(conn, tid):
    ensure_schema(conn)
    if conn.execute("SELECT COUNT(*) FROM cloud_accounts WHERE template_id=?", (int(tid),)).fetchone()[0]:
        raise ValidationError("还有云账号在用这个模板，先把账号改回内置模板")
    n = conn.execute("DELETE FROM cloud_templates WHERE id=?", (int(tid),)).rowcount
    conn.commit()
    return n


def adapter_for(conn, acc):
    tpl = get_template(conn, acc.get("template_id"), acc.get("provider"))
    if tpl is None:
        raise CloudError("账号引用的模板已不存在")
    return clouds.make(acc, tpl)


# ------------------------------------------------------------------ polling
def _month(ts=None, back=0):
    t = time.gmtime(ts or time.time())
    y, m = t.tm_year, t.tm_mon - back
    while m <= 0:
        y, m = y - 1, m + 12
    return "%04d-%02d" % (y, m)


def poll_account(aid, now=None, billing=None):
    """One round for one account. Returns {"ok", "resources", "error"}; never raises."""
    mdb = _mdb()
    now = int(now or time.time())
    conn = mdb.connect()
    t0 = time.time()
    ad = None
    try:
        ensure_schema(conn)
        acc = get_account(conn, aid)
        if not acc:
            return {"ok": False, "error": "账号不存在"}
        conn.execute("UPDATE cloud_accounts SET last_run=? WHERE id=?", (now, aid))
        conn.commit()
        try:
            ad = adapter_for(conn, acc)
            res = ad.list_resources()
            seen = set()
            for r in res:
                rid = str(r.get("id") or "")[:200]
                if not rid or rid in seen:
                    continue
                seen.add(rid)
                m = {}
                if r.get("status") == "running" and len(seen) <= MAX_METRIC_RES:
                    try:
                        m = ad.get_metrics(r) or {}
                    except CloudError:
                        m = {}
                _upsert_res(conn, aid, rid, r, m, now)
            if seen:
                conn.execute("UPDATE cloud_resources SET gone=1 WHERE account_id=? AND updated_at<?", (aid, now))
            else:
                conn.execute("UPDATE cloud_resources SET gone=1 WHERE account_id=?", (aid,))
            want_bill = billing if billing is not None else (now - int(acc.get("billing_at") or 0) >= 6 * 3600)
            if want_bill:
                periods = [_month(now)] + ([_month(now, 1)] if time.gmtime(now).tm_mday <= 5 or not acc.get("billing_at") else [])
                for p in periods:
                    try:
                        b = ad.list_billing(p)
                    except CloudError as e:
                        b = None
                        print("cloud billing %s: %s" % (aid, e), flush=True)
                    if b:
                        conn.execute("DELETE FROM cloud_billing WHERE account_id=? AND period=?", (aid, p))
                        conn.execute("INSERT INTO cloud_billing(account_id,period,currency,amount,items,updated_at) VALUES(?,?,?,?,?,?)",
                                     (aid, p, str(b.get("currency") or "")[:8], float(b.get("amount") or 0),
                                      json.dumps(b.get("items") or [], ensure_ascii=False)[:20000], now))
                conn.execute("UPDATE cloud_accounts SET billing_at=? WHERE id=?", (now, aid))
            conn.execute("UPDATE cloud_accounts SET last_ok=?, last_error='', last_ms=? WHERE id=?",
                         (now, int((time.time() - t0) * 1000), aid))
            conn.execute("DELETE FROM cloud_metrics WHERE account_id=? AND ts<?", (aid, now - METRIC_KEEP_DAYS * 86400))
            conn.commit()
            return {"ok": True, "resources": len(seen)}
        except CloudError as e:
            msg = scrub(str(e), ad.secrets() if ad else ())
        except Exception as e:                                   # adapter bug or unexpected response: isolate it
            msg = scrub("%s: %s" % (type(e).__name__, e), ad.secrets() if ad else ())
        conn.rollback()
        conn.execute("UPDATE cloud_accounts SET last_error=?, last_ms=? WHERE id=?", (msg[:400], int((time.time() - t0) * 1000), aid))
        conn.commit()
        return {"ok": False, "error": msg}
    finally:
        if ad:
            ad.close()
        conn.close()


def _upsert_res(conn, aid, rid, r, m, now):
    def s(k, n=200):
        v = r.get(k)
        return "" if v is None else str(v)[:n]
    cols = {"type": s("type", 30), "name": s("name", 120), "region": s("region", 40), "zone": s("zone", 60),
            "status": r.get("status") or "unknown", "raw_status": s("raw_status", 60), "spec": s("spec", 60),
            "cpus": _f(r.get("cpus")), "mem_gb": _f(r.get("mem_gb")), "ip_private": s("ip_private"), "ip_public": s("ip_public"),
            "created": s("created", 40), "expires": s("expires", 40), "console_url": s("console_url", 400), "updated_at": now, "gone": 0}
    if m:
        cols.update({"cpu": _f(m.get("cpu")), "mem": _f(m.get("mem")), "net_in": _f(m.get("net_in")), "net_out": _f(m.get("net_out")),
                     "metrics_at": now})
        conn.execute("INSERT INTO cloud_metrics(account_id,res_id,ts,cpu,mem,net_in,net_out) VALUES(?,?,?,?,?,?,?)",
                     (aid, rid, now, cols["cpu"], cols["mem"], cols["net_in"], cols["net_out"]))
    elif cols["status"] != "running":
        cols.update({"cpu": None, "mem": None, "net_in": None, "net_out": None})
    ex = conn.execute("SELECT 1 FROM cloud_resources WHERE account_id=? AND res_id=?", (aid, rid)).fetchone()
    if ex:
        conn.execute("UPDATE cloud_resources SET %s WHERE account_id=? AND res_id=?" % ", ".join("%s=?" % k for k in cols),
                     list(cols.values()) + [aid, rid])
    else:
        cols.update({"account_id": aid, "res_id": rid, "first_seen": now})
        conn.execute("INSERT INTO cloud_resources(%s) VALUES(%s)" % (", ".join(cols), ",".join("?" * len(cols))), list(cols.values()))


def _f(v):
    try:
        x = float(v)
        return x if x == x else None
    except (TypeError, ValueError):
        return None


_lock = threading.Lock()
_running = set()


def run_due(now=None, force=False):
    """Poll every enabled account whose interval has passed (4 at a time, each isolated)."""
    mdb = _mdb()
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        due = [r["id"] for r in conn.execute("SELECT id, interval, last_run FROM cloud_accounts WHERE enabled=1")
               if force or now - int(r["last_run"] or 0) >= int(r["interval"] or 300)]
    finally:
        conn.close()
    with _lock:
        due = [a for a in due if a not in _running]
        _running.update(due)
    if not due:
        return {}
    out = {}
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            for aid, res in zip(due, ex.map(lambda a: poll_account(a, now), due)):
                out[aid] = res
    finally:
        with _lock:
            _running.difference_update(due)
    return out


_thread = None


def start_thread(poll=30):
    """Background poller (collector process; also in demo installations)."""
    global _thread
    if _thread and _thread.is_alive():
        return

    def work():
        while True:
            try:
                r = run_due()
                bad = [k for k, v in r.items() if not v.get("ok")]
                if r:
                    print("cloud: %d account(s) polled%s" % (len(r), ", errors: %s" % bad if bad else ""), flush=True)
            except Exception as e:
                print("cloud poll error:", type(e).__name__, e, flush=True)
            time.sleep(poll)
    _thread = threading.Thread(target=work, name="cloudmon", daemon=True)
    _thread.start()


# ------------------------------------------------------------------ reads
def _days_left(expires, now):
    if not expires:
        return None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", str(expires))
    if not m:
        return None
    import calendar
    ts = calendar.timegm((int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, 0, 0))
    return int((ts - now) // 86400)


def resources(conn, aid=None, include_gone=False, now=None):
    ensure_schema(conn)
    now = int(now or time.time())
    q = "SELECT * FROM cloud_resources WHERE 1=1"
    args = []
    if aid:
        q += " AND account_id=?"
        args.append(int(aid))
    if not include_gone:
        q += " AND gone=0"
    idle = _idle(conn, now)
    accs = {a["id"]: a for a in list_accounts(conn)}
    out = []
    for r in conn.execute(q + " ORDER BY account_id, region, name", args):
        d = dict(r)
        a = accs.get(d["account_id"]) or {}
        d["account"] = a.get("name", "")
        d["provider"] = a.get("provider", "")
        d["days_left"] = _days_left(d["expires"], now)
        d["idle"] = (d["account_id"], d["res_id"]) in idle and d["status"] == "running"
        d["can"] = _actions_for(conn, a, d)
        out.append(d)
    return out


def _actions_for(conn, acc, res):
    if not acc:
        return []
    try:
        tpl = get_template(conn, acc.get("template_id"), acc.get("provider")) or {}
    except ValueError:
        return []
    if acc.get("cred_ref") == "demo:":
        return list(clouds.WRITE_ACTIONS)
    for rt in tpl.get("resources") or []:
        if isinstance(rt, dict) and rt.get("type") == res.get("type"):
            return [k for k in (rt.get("actions") or {}) if k in clouds.WRITE_ACTIONS]
    return []


def _idle(conn, now):
    rows = conn.execute("SELECT account_id, res_id, AVG(cpu) a, MAX(cpu) mx, COUNT(*) n FROM cloud_metrics WHERE ts>=? AND cpu IS NOT NULL "
                        "GROUP BY account_id, res_id", (now - 86400,)).fetchall()
    return {(r["account_id"], r["res_id"]) for r in rows if r["n"] >= 3 and r["a"] is not None and r["a"] < IDLE_CPU and (r["mx"] or 0) < 15}


def trend(conn, aid, rid, hours=24):
    ensure_schema(conn)
    since = int(time.time()) - int(hours) * 3600
    return [dict(r) for r in conn.execute("SELECT ts, cpu, mem, net_in, net_out FROM cloud_metrics WHERE account_id=? AND res_id=? AND ts>=? "
                                          "ORDER BY ts", (int(aid), str(rid), since))]


def billing(conn, months=6):
    ensure_schema(conn)
    periods = [_month(None, i) for i in range(months)][::-1]
    accs = {a["id"]: a for a in list_accounts(conn)}
    rows = {}
    for r in conn.execute("SELECT * FROM cloud_billing WHERE period>=?", (periods[0],)):
        rows.setdefault(r["account_id"], {})[r["period"]] = {"amount": r["amount"], "currency": r["currency"],
                                                              "items": json.loads(r["items"] or "[]")}
    out = []
    for aid, a in accs.items():
        per = rows.get(aid, {})
        cur = per.get(periods[-1]) or {}
        prev = per.get(periods[-2]) if len(periods) > 1 else None
        out.append({"account_id": aid, "account": a["name"], "provider": a["provider"], "budget": a["budget"],
                    "currency": cur.get("currency") or next((v["currency"] for v in per.values()), ""),
                    "month": cur.get("amount"), "prev": (prev or {}).get("amount"), "items": (cur.get("items") or [])[:12],
                    "series": [per.get(p, {}).get("amount") for p in periods],
                    "budget_pct": round(100.0 * cur["amount"] / a["budget"], 1) if a["budget"] and cur.get("amount") is not None else None})
    totals = {}
    for b in out:
        if b["month"] is not None and b["currency"]:
            totals[b["currency"]] = round(totals.get(b["currency"], 0) + b["month"], 2)
    return {"periods": periods, "accounts": out, "totals": totals}


def overview(conn, now=None):
    now = int(now or time.time())
    accs = list_accounts(conn)
    res = resources(conn, now=now)
    by_status, by_prov = {}, {}
    for r in res:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
        p = by_prov.setdefault(r["provider"], {"provider": r["provider"], "name": clouds.PROVIDERS.get(r["provider"], {}).get("zh", r["provider"]),
                                               "resources": 0, "running": 0, "regions": set()})
        p["resources"] += 1
        p["running"] += r["status"] == "running"
        p["regions"].add(r["region"])
    for p in by_prov.values():
        p["regions"] = sorted(x for x in p["regions"] if x)
    bill = billing(conn, 2)
    expiring = sorted([{"account": r["account"], "name": r["name"], "res_id": r["res_id"], "days_left": r["days_left"]}
                       for r in res if r["days_left"] is not None and r["days_left"] <= 30], key=lambda x: x["days_left"])[:20]
    idle = [{"account": r["account"], "name": r["name"], "res_id": r["res_id"], "spec": r["spec"], "cpu": r["cpu"]} for r in res if r["idle"]][:20]
    hot = sorted([r for r in res if (r["cpu"] or 0) >= 70], key=lambda r: -(r["cpu"] or 0))[:10]
    return {"accounts": len(accs), "accounts_bad": sum(1 for a in accs if a["health"] in ("error", "stale")),
            "resources": len(res), "status": by_status, "providers": sorted(by_prov.values(), key=lambda p: -p["resources"]),
            "month_totals": bill["totals"], "over_budget": [b for b in bill["accounts"] if (b["budget_pct"] or 0) >= 90],
            "expiring": expiring, "idle": idle,
            "hot": [{"account": r["account"], "name": r["name"], "res_id": r["res_id"], "cpu": r["cpu"], "mem": r["mem"]} for r in hot],
            "health": [{"id": a["id"], "name": a["name"], "provider": a["provider"], "health": a["health"], "error": a["last_error"],
                        "last_ok": a["last_ok"]} for a in accs]}


# ------------------------------------------------------------------ alerts (pseudo-servers "cloud:<id>")
def alert_targets(conn, now=None):
    """[(server_id, display name, notify, [alerts])] for alerts.run_notifications."""
    now = int(now or time.time())
    out = []
    try:
        accs = list_accounts(conn)
    except Exception:
        return out
    res = resources(conn, now=now)
    bill = {b["account_id"]: b for b in billing(conn, 1)["accounts"]}
    for a in accs:
        if not a["enabled"]:
            continue
        lst = []
        if a["health"] == "error" and now - (a["last_ok"] or a["created_at"] or now) > 2 * max(a["interval"], 60):
            lst.append({"key": "cloud_conn", "lv": "crit", "t": "云账号连接失败：%s" % (a["last_error"] or "")[:120]})
        elif a["health"] == "stale":
            lst.append({"key": "cloud_stale", "lv": "warn", "t": "云账号数据超过 %d 分钟未更新" % (3 * a["interval"] // 60)})
        b = bill.get(a["id"]) or {}
        if b.get("budget_pct") is not None and b["budget_pct"] >= 100:
            lst.append({"key": "cloud_budget", "lv": "warn", "t": "本月费用 %.2f %s，已超出预算 %.0f" % (b["month"], b["currency"], a["budget"])})
        for r in res:
            if r["account_id"] != a["id"]:
                continue
            if r["status"] == "running" and r["cpu"] is not None and r["cpu"] >= a["cpu_warn"]:
                lst.append({"key": "res:%s:cpu" % r["res_id"][:80], "lv": "crit" if r["cpu"] >= 95 else "warn",
                            "t": "%s CPU %.1f%%（阈值 %.0f%%）" % (r["name"], r["cpu"], a["cpu_warn"])})
            if r["days_left"] is not None and r["days_left"] <= EXPIRE_WARN:
                lst.append({"key": "res:%s:expire" % r["res_id"][:80], "lv": "crit" if r["days_left"] <= EXPIRE_CRIT else "warn",
                            "t": "%s 将在 %d 天后到期" % (r["name"], max(0, r["days_left"]))})
            if r["status"] == "error":
                lst.append({"key": "res:%s:status" % r["res_id"][:80], "lv": "crit", "t": "%s 状态异常（%s）" % (r["name"], r["raw_status"])})
        out.append(("cloud:%d" % a["id"], "云账号 " + a["name"], a["notify"], lst))
    return out


# ------------------------------------------------------------------ writes on the cloud
def do_action(conn, aid, rid, what, user, via="console"):
    """Start / stop / reboot. The caller has already checked the administrator's confirmation (and password for
    stop / reboot). Returns {"ok", "message"}; logged to cloud_ops."""
    if what not in clouds.WRITE_ACTIONS:
        raise ValidationError("不支持的操作")
    acc = get_account(conn, aid)
    if not acc:
        raise ValidationError("云账号不存在")
    r = conn.execute("SELECT * FROM cloud_resources WHERE account_id=? AND res_id=?", (int(aid), str(rid))).fetchone()
    if not r:
        raise ValidationError("资源不存在（先刷新一次）")
    res = dict(r)
    res["id"] = res["res_id"]
    if what not in _actions_for(conn, acc, res):
        raise ValidationError("这个资源类型不支持%s" % ACTION_ZH[what])
    ad = None
    ok, msg = False, ""
    try:
        ad = adapter_for(conn, acc)
        ad.action(res, what)
        ok, msg = True, "已提交%s" % ACTION_ZH[what]
        conn.execute("UPDATE cloud_resources SET status=? WHERE account_id=? AND res_id=?",
                     ({"start": "starting", "stop": "stopping", "reboot": "starting"}[what], int(aid), str(rid)))
        if acc.get("cred_ref") == "demo:":
            conn.execute("UPDATE cloud_resources SET status=? WHERE account_id=? AND res_id=?",
                         ({"start": "running", "stop": "stopped", "reboot": "running"}[what], int(aid), str(rid)))
    except CloudError as e:
        msg = scrub(str(e), ad.secrets() if ad else ())
    finally:
        if ad:
            ad.close()
    conn.execute("INSERT INTO cloud_ops(ts,account_id,res_id,action,username,via,ok,message) VALUES(?,?,?,?,?,?,?,?)",
                 (int(time.time()), int(aid), str(rid), what, user or "", via, 1 if ok else 0, msg[:300]))
    conn.commit()
    return {"ok": ok, "message": msg, "resource": res["name"], "action": what}


def ops(conn, limit=50):
    ensure_schema(conn)
    return [dict(r) for r in conn.execute("SELECT * FROM cloud_ops ORDER BY id DESC LIMIT ?", (int(limit),))]


def test_account(conn, data):
    """Connection test with unsaved settings (credential reference resolved for this call only)."""
    a = clean_account(data, get_account(conn, int(data.get("id") or 0)) if data.get("id") else None)
    a["id"] = int(data.get("id") or 0)
    ad = None
    try:
        ad = adapter_for(conn, a)
        ad.test_connection()
        n = len(ad.list_resources())
        return {"ok": True, "resources": n, "message": "连接成功，发现 %d 个资源" % n}
    except CloudError as e:
        return {"ok": False, "message": scrub(str(e), ad.secrets() if ad else ())}
    except Exception as e:
        return {"ok": False, "message": scrub("%s: %s" % (type(e).__name__, e), ad.secrets() if ad else ())}
    finally:
        if ad:
            ad.close()


# ------------------------------------------------------------------ AI context and twin feed
def ai_summary(conn):
    """Compact, secret-free view for the AI assistant (no credential references)."""
    ov = overview(conn)
    accs = [{"id": a["id"], "name": a["name"], "provider": a["provider"], "regions": a["regions"], "health": a["health"],
             "error": (a["last_error"] or "")[:120], "interval": a["interval"], "budget": a["budget"],
             "template": a["template_id"] or "builtin"} for a in list_accounts(conn)]
    res = [{"account_id": r["account_id"], "id": r["res_id"], "name": r["name"], "type": r["type"], "region": r["region"],
            "status": r["status"], "spec": r["spec"], "cpu": r["cpu"], "mem": r["mem"], "days_left": r["days_left"],
            "idle": r["idle"]} for r in resources(conn)[:300]]
    return {"accounts": accs, "resources": res, "month_totals": ov["month_totals"], "over_budget": ov["over_budget"],
            "expiring": ov["expiring"], "idle": ov["idle"], "providers": [{"key": k, "zh": v["zh"], "en": v["en"]}
                                                                         for k, v in clouds.PROVIDERS.items()]}


def twin_feed(conn):
    """Inventory for the multi-cloud twin layout: providers -> regions -> hosts with live status / CPU."""
    out = {}
    for r in resources(conn):
        p = out.setdefault(r["provider"], {"provider": r["provider"], "name_zh": clouds.PROVIDERS.get(r["provider"], {}).get("zh", ""),
                                           "name_en": clouds.PROVIDERS.get(r["provider"], {}).get("en", ""), "regions": {}})
        reg = p["regions"].setdefault(r["region"] or "-", [])
        if len(reg) < 24:
            reg.append({"id": "%d:%s" % (r["account_id"], r["res_id"]), "name": r["name"], "status": r["status"],
                        "cpu": r["cpu"], "mem": r["mem"], "spec": r["spec"], "idle": r["idle"]})
    bill = billing(conn, 1)
    for b in bill["accounts"]:
        p = out.get(b["provider"])
        if p and b["month"] is not None:
            p.setdefault("spend", {})
            p["spend"][b["currency"]] = round(p["spend"].get(b["currency"], 0) + b["month"], 2)
    return [dict(p, regions=[{"region": k, "hosts": v} for k, v in sorted(p["regions"].items())]) for p in out.values()]
