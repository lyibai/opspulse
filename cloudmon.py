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
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import clouds
import vault
from clouds.base import CloudError, scrub, get as fget

MAX_ACCOUNTS = 100
LOG = logging.getLogger("opspulse.cloud")
REGION_TTL = 86400            # auto-discovered regions are refreshed daily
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
def _add_cols(conn, table, cols):
    have = {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
    for name, decl in cols:
        if name not in have:
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, decl))


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, provider TEXT NOT NULL, cred_ref TEXT NOT NULL,
        regions TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '', template_id INTEGER NOT NULL DEFAULT 0,
        interval INTEGER NOT NULL DEFAULT 300, enabled INTEGER NOT NULL DEFAULT 1, notify INTEGER NOT NULL DEFAULT 1,
        budget REAL NOT NULL DEFAULT 0, cpu_warn REAL NOT NULL DEFAULT 85, note TEXT NOT NULL DEFAULT '',
        created_at INTEGER, created_by TEXT NOT NULL DEFAULT '', updated_at INTEGER,
        last_run INTEGER NOT NULL DEFAULT 0, last_ok INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '',
        last_ms INTEGER NOT NULL DEFAULT 0, billing_at INTEGER NOT NULL DEFAULT 0)""")
    _add_cols(conn, "cloud_accounts", (("regions_found", "TEXT NOT NULL DEFAULT ''"), ("regions_at", "INTEGER NOT NULL DEFAULT 0"),
                                       ("last_warning", "TEXT NOT NULL DEFAULT ''"), ("secret_enc", "TEXT NOT NULL DEFAULT ''"),
                                       ("auto_monitor", "INTEGER NOT NULL DEFAULT 1"),
                                       ("poll_until", "INTEGER NOT NULL DEFAULT 0"),       # 1.6.5: one poll per account at a time
                                       ("regions_active", "TEXT NOT NULL DEFAULT ''"),     # 1.6.5: discovered regions holding resources
                                       ("sweep_at", "INTEGER NOT NULL DEFAULT 0"),         # 1.6.5: last sweep of every discovered region
                                       ("metrics_off", "TEXT NOT NULL DEFAULT ''")))       # 1.6.7: metrics not collected (cpu,mem,...)
    conn.execute("""CREATE TABLE IF NOT EXISTS cloud_resources (
        account_id INTEGER NOT NULL, res_id TEXT NOT NULL, type TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
        region TEXT NOT NULL DEFAULT '', zone TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'unknown',
        raw_status TEXT NOT NULL DEFAULT '', spec TEXT NOT NULL DEFAULT '', cpus REAL, mem_gb REAL,
        ip_private TEXT NOT NULL DEFAULT '', ip_public TEXT NOT NULL DEFAULT '', created TEXT NOT NULL DEFAULT '',
        expires TEXT NOT NULL DEFAULT '', console_url TEXT NOT NULL DEFAULT '', cpu REAL, mem REAL, net_in REAL,
        net_out REAL, metrics_at INTEGER NOT NULL DEFAULT 0, first_seen INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0, gone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (account_id, res_id))""")
    _add_cols(conn, "cloud_resources", (("monitored", "INTEGER NOT NULL DEFAULT -1"),     # 1.6.3: -1 = follow the account default
                                         ("dup_choice", "TEXT NOT NULL DEFAULT ''"),        # '' | replace | both
                                         ("dup_key", "TEXT NOT NULL DEFAULT ''")))          # the manual object the choice was made for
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


def _old_secret(cur):
    try:
        return vault.unseal_json(cur.get("secret_enc"), {}) or {}
    except vault.VaultError:
        return {}


def clean_secret(prov, raw, cur):
    """Keys typed in the console (dict, or JSON text for any provider). Blank fields keep the saved value.
    None = nothing entered (keep the current credential source)."""
    if raw in (None, "", {}):
        return None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raise ValidationError("密钥 JSON 格式不对")
    if not isinstance(raw, dict) or len(raw) > 20:
        raise ValidationError("密钥格式不对")
    old = _old_secret(cur) if cur.get("cred_ref") == "vault:" else {}
    out = dict(old)
    for k, v in raw.items():
        k = str(k).strip()
        if not re.match(r"^[A-Za-z][A-Za-z0-9_]{0,40}$", k):
            raise ValidationError("密钥字段名不对：%s" % k[:40])
        v = "" if v is None else str(v).strip() if not str(v).startswith("-----") else str(v).strip() + "\n"
        if len(v) > 8000:
            raise ValidationError("%s 太长" % k)
        if v and ("[密钥已隐藏" in v or re.search(r"\[\[secret#\d{1,3}\]\]", v)):
            raise ValidationError("%s 是聊天里的占位符，请在这里直接填写密钥" % k)
        if v:
            out[k] = v
    spec = clouds.CRED_SPEC.get(prov) or []
    missing = [f["zh"] for f in spec if f["required"] and not out.get(f["key"])]
    if missing:
        raise ValidationError("还缺：%s" % "、".join(missing))
    if prov == "generic" and not (out.get("token") or (out.get("user") and out.get("password"))):
        raise ValidationError("通用云需要 API 令牌，或用户名 + 密码")
    return out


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
    sec = clean_secret(prov, d.get("secret"), cur if cur.get("provider") == prov else {})
    if sec is not None:
        ref = "vault:"
        out["secret_enc"] = vault.seal_json(sec) if sec else ""
        out["_secret"] = sec
    elif ref == "vault:":
        old = _old_secret(cur) if cur.get("provider") == prov else {}
        if not old:
            raise ValidationError("请填写 %s 的 API 密钥" % clouds.PROVIDERS[prov]["zh"])
        out["_secret"] = old
    if not ref:
        raise ValidationError("请填写 API 密钥")
    if not clouds.valid_ref(ref):
        raise ValidationError("凭据引用格式不对：只填引用（env:变量名 / file:/etc/opspulse/cloud/xx.json / role: / demo:），不要填密钥本身")
    if ref == "demo:" and not _demo_install():
        raise ValidationError("demo: 仅用于演示安装")
    if ref == "role:" and prov not in ("aliyun", "aws", "azure"):
        raise ValidationError("role:（实例角色 / 托管标识）只适用于阿里云、AWS、Azure")
    out["cred_ref"] = ref
    if ref != "vault:" and cur.get("secret_enc"):
        out["secret_enc"] = ""                 # 1.6.3: switched to env: / file: / role:, drop the stored key
    regions = [r.strip() for r in str(d.get("regions", cur.get("regions", "")) or "").split(",") if r.strip()]
    if len(regions) > 40 or any(not RE_REGION.match(r) for r in regions):
        raise ValidationError("地域格式不对（逗号分隔，最多 40 个，留空 = 自动发现全部地域）")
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
    if "auto_monitor" in d:
        out["auto_monitor"] = 1 if d.get("auto_monitor") in (1, True, "1", "true", "on") else 0
    if "metrics_off" in d:                                       # 1.6.7: chosen metrics
        mo = d.get("metrics_off") or []
        if isinstance(mo, str):
            mo = mo.split(",")
        out["metrics_off"] = ",".join(k for k in CLOUD_METRICS if k in [str(x).strip() for x in mo])
    return out


CLOUD_METRICS = ("cpu", "mem", "net_in", "net_out")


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
    for i, rg in enumerate(body.get("regions") or []):
        if isinstance(rg, dict) and not rg.get("static"):
            chk_host("regions[%d]" % i, rg.get("host"))
            chk_path("regions[%d]" % i, rg.get("path"))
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
ACC_PUBLIC = ("id", "name", "provider", "cred_ref", "regions", "regions_found", "last_warning", "auto_monitor", "endpoint",
              "template_id", "interval", "enabled", "notify",
              "budget", "cpu_warn", "note", "created_at", "created_by", "updated_at", "last_run", "last_ok", "last_error",
              "last_ms", "metrics_off")


def list_accounts(conn):
    ensure_schema(conn)
    out = []
    for r in conn.execute("SELECT * FROM cloud_accounts ORDER BY id"):
        a = {k: r[k] for k in ACC_PUBLIC}
        a["secret_fields"] = sorted(_old_secret(dict(r)).keys()) if r["cred_ref"] == "vault:" else []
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



def _id_arg(data):
    """2.52.1：请求里的 id 类型不对时返回“参数无效”，不再报服务器内部错误。"""
    v = data.get("id") if isinstance(data, dict) else None
    if v in (None, "", 0):
        return 0
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise ValidationError("id 无效")
    try:
        return int(v)
    except ValueError:
        raise ValidationError("id 无效")

def save_account(conn, data, user):
    ensure_schema(conn)
    aid = _id_arg(data)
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
            "cpu_warn", "note") + (("secret_enc",) if "secret_enc" in a else ()) + (("auto_monitor",) if "auto_monitor" in a else ()) \
        + (("metrics_off",) if "metrics_off" in a else ())
    if cur:
        reset = any(str(cur[k]) != str(a[k]) for k in ("provider", "cred_ref", "regions", "endpoint", "template_id")) or "secret_enc" in a
        conn.execute("UPDATE cloud_accounts SET %s, updated_at=?%s WHERE id=?" % (
            ", ".join("%s=?" % c for c in cols), ", last_run=0, regions_at=0, last_warning='', sweep_at=0, regions_active=''" if reset else ""), [a[c] for c in cols] + [now, aid])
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
    return fill_from_builtin(t, provider or r["provider"])


FILL_KEYS = ("metrics", "thresholds", "status_map", "idle_status")


def fill_from_builtin(t, provider):
    """1.6.4: a custom template that lists a resource type the built-in template also knows (same provider, same API
    host) inherits what it leaves out: monitoring (CPU / memory), thresholds, status mapping, idle states and missing
    field paths. Copies made before a type gained metrics (e.g. Tencent Lighthouse) then get CPU / memory without
    editing the template. Write actions are never inherited; whatever the custom template sets wins."""
    b = clouds.BUILTIN.get(provider or (t or {}).get("provider")) or {}
    by = {x.get("type"): x for x in b.get("resources") or [] if isinstance(x, dict)}
    for rt in (t or {}).get("resources") or []:
        if not isinstance(rt, dict):
            continue
        src = by.get(rt.get("type"))
        if not src or (rt.get("host") and src.get("host") and rt["host"] != src["host"]):
            continue
        for k in FILL_KEYS:
            if k not in rt and k in src:
                rt[k] = json.loads(json.dumps(src[k]))
        if isinstance(rt.get("fields"), dict) and isinstance(src.get("fields"), dict):
            for k, v in src["fields"].items():
                rt["fields"].setdefault(k, v)
    return t


def save_template(conn, data, user, origin="manual"):
    ensure_schema(conn)
    tid = _id_arg(data)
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
    if acc.get("cred_ref") == "vault:" and "_secret" not in acc:
        acc = dict(acc, _secret=_old_secret(acc))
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


def regions_for(conn, acc, ad, now, store=True, full=False):
    """Account without regions = every region the account can use (discovered, cached a day). Returns the
    discovered list ([] when the account names its regions or discovery found nothing).

    1.6.5: a sweep of every discovered region runs on the first poll, once a day and on a manual refresh (full=True);
    it records which regions hold resources, and the polls in between only query those (ad.sweep says which kind ran).
    Leaving the regions blank is then as fast as naming them, and a new region in use is picked up within a day."""
    ad.sweep = False
    if acc.get("regions") or not hasattr(ad, "discover_regions"):
        return []
    found = [r for r in str(acc.get("regions_found") or "").split(",") if r]
    if not found or now - int(acc.get("regions_at") or 0) > REGION_TTL:
        try:
            fresh = ad.discover_regions()
        except CloudError as e:
            LOG.warning("cloud regions %s: %s", acc.get("id"), scrub(str(e), ad.secrets()))
            fresh = []
        if fresh:
            found = fresh[:80]
            if store and acc.get("id"):
                conn.execute("UPDATE cloud_accounts SET regions_found=?, regions_at=? WHERE id=?", (",".join(found), now, acc["id"]))
    if found:
        active = [r for r in str(acc.get("regions_active") or "").split(",") if r in found]
        swept = int(acc.get("sweep_at") or 0)
        if full or not store or not swept or now - swept > REGION_TTL:
            ad.regions, ad.sweep = found, True
        else:
            ad.regions = active or found[:1]
    return found


def _active_regions(res):
    out = []
    for r in res:
        g = str(r.get("region") or "")
        if g and g not in out:
            out.append(g)
    return out


POLL_LEASE = 900              # seconds a poll may hold its account before another process may take over
JOIN_WAIT = 300               # how long a refresh waits for a round another process is already running


def _claim(conn, aid, now):
    """1.6.5: one poll per account across processes (collector + web refresh). True = this caller polls."""
    c = conn.execute("UPDATE cloud_accounts SET poll_until=?, last_run=? WHERE id=? AND poll_until<?",
                     (int(time.time()) + POLL_LEASE, now, aid, int(time.time())))
    conn.commit()
    return c.rowcount == 1


def _join(conn, aid):
    """Wait for the round another process is running, then report its outcome."""
    t_end = time.time() + JOIN_WAIT
    while time.time() < t_end:
        row = conn.execute("SELECT poll_until, last_error FROM cloud_accounts WHERE id=?", (aid,)).fetchone()
        if not row or not row["poll_until"] or row["poll_until"] < time.time():
            break
        time.sleep(1)
    row = conn.execute("SELECT poll_until, last_error FROM cloud_accounts WHERE id=?", (aid,)).fetchone()
    if not row:
        return {"ok": False, "error": "账号不存在"}
    n = conn.execute("SELECT COUNT(*) FROM cloud_resources WHERE account_id=? AND gone=0", (aid,)).fetchone()[0]
    if row["poll_until"] and row["poll_until"] >= time.time():
        return {"ok": True, "joined": True, "running": True, "resources": n}
    if row["last_error"]:
        return {"ok": False, "joined": True, "error": row["last_error"]}
    return {"ok": True, "joined": True, "resources": n}


def poll_account(aid, now=None, billing=None, full=False):
    """One round for one account. Returns {"ok", "resources", "error"}; never raises.

    1.6.5: everything that waits for the cloud (regions, inventory, metrics, bills) runs first, with no write transaction
    open; the results are then written in one short transaction. A poll used to keep the database write lock for the
    whole round, so saving any form (e.g. a second account of the same cloud) waited and failed with "database is locked"."""
    mdb = _mdb()
    now = int(now or time.time())
    conn = mdb.connect()
    t0 = time.time()
    ad = None
    claimed = False
    try:
        ensure_schema(conn)
        acc = get_account(conn, aid)
        if not acc:
            return {"ok": False, "error": "账号不存在"}
        if not _claim(conn, aid, now):
            return _join(conn, aid)
        claimed = True
        try:
            ad = adapter_for(conn, acc)
            regions_for(conn, acc, ad, now, full=full)
            conn.commit()                                        # discovered regions: written and released at once
            res = ad.list_resources()
            warn = "；".join(getattr(ad, "warnings", None) or [])[:600]
            seen, nodata, rows = set(), {}, []
            mo_off = [k for k in str(acc.get("metrics_off") or "").split(",") if k]
            ad.metrics_off = set(mo_off)
            for r in res:
                rid = str(r.get("id") or "")[:200]
                if not rid or rid in seen:
                    continue
                seen.add(rid)
                m = {}
                if r.get("status") == "running" and len(seen) <= MAX_METRIC_RES and _is_monitored(conn, acc, aid, rid):
                    try:
                        m = ad.get_metrics(r) or {}
                    except CloudError as e:
                        ad.metric_error(r, "*", e)
                        m = {}
                    _note_nodata(ad, r, m, nodata)
                    for k in mo_off:                             # 1.6.7: metrics switched off for this account
                        m.pop(k, None)
                rows.append((rid, r, m))
            warn = "；".join(x for x in [warn, _metric_warning(ad, nodata)] if x)[:600]
            want_bill = billing if billing is not None else (now - int(acc.get("billing_at") or 0) >= 6 * 3600)
            bills = []
            if want_bill:
                periods = [_month(now)] + ([_month(now, 1)] if time.gmtime(now).tm_mday <= 5 or not acc.get("billing_at") else [])
                for p in periods:
                    try:
                        b = ad.list_billing(p)
                    except CloudError as e:
                        b = None
                        LOG.warning("cloud billing %s %s: %s", aid, p, scrub(str(e), ad.secrets()))
                    if b:
                        bills.append((p, b))
            # ---- write phase: one short transaction
            for rid, r, m in rows:
                _upsert_res(conn, aid, rid, r, m, now)
            conn.execute("UPDATE cloud_accounts SET last_warning=? WHERE id=?", (scrub(warn, ad.secrets()), aid))
            if getattr(ad, "sweep", False):
                conn.execute("UPDATE cloud_accounts SET regions_active=?, sweep_at=? WHERE id=?", (",".join(_active_regions(res)), now, aid))
            if acc.get("regions") or getattr(ad, "sweep", False) or not hasattr(ad, "discover_regions"):
                conn.execute("UPDATE cloud_resources SET gone=1 WHERE account_id=? AND updated_at<?", (aid, now))
            else:                                                # narrowed poll: only the regions it asked
                q = list(ad.regions)
                conn.execute("UPDATE cloud_resources SET gone=1 WHERE account_id=? AND updated_at<? AND region IN (%s)"
                             % ",".join("?" * len(q)), [aid, now] + q)
            for p, b in bills:
                conn.execute("DELETE FROM cloud_billing WHERE account_id=? AND period=?", (aid, p))
                conn.execute("INSERT INTO cloud_billing(account_id,period,currency,amount,items,updated_at) VALUES(?,?,?,?,?,?)",
                             (aid, p, str(b.get("currency") or "")[:8], float(b.get("amount") or 0),
                              json.dumps(b.get("items") or [], ensure_ascii=False)[:20000], now))
            if want_bill:
                conn.execute("UPDATE cloud_accounts SET billing_at=? WHERE id=?", (now, aid))
            conn.execute("UPDATE cloud_accounts SET last_ok=?, last_error='', last_ms=?, poll_until=0 WHERE id=?",
                         (now, int((time.time() - t0) * 1000), aid))
            conn.execute("DELETE FROM cloud_metrics WHERE account_id=? AND ts<?", (aid, now - METRIC_KEEP_DAYS * 86400))
            conn.commit()
            return {"ok": True, "resources": len(seen)}
        except CloudError as e:
            msg = scrub(str(e), ad.secrets() if ad else ())
        except Exception as e:                                   # adapter bug or unexpected response: isolate it
            msg = scrub("%s: %s" % (type(e).__name__, e), ad.secrets() if ad else ())
        conn.rollback()
        conn.execute("UPDATE cloud_accounts SET last_error=?, last_ms=?, poll_until=0 WHERE id=?",
                     (msg[:400], int((time.time() - t0) * 1000), aid))
        conn.commit()
        return {"ok": False, "error": msg}
    finally:
        if claimed:                                              # never leave the lease behind (crash inside the round)
            try:
                conn.rollback()
                conn.execute("UPDATE cloud_accounts SET poll_until=0 WHERE id=?", (aid,))
                conn.commit()
            except Exception:
                pass
        if ad:
            ad.close()
        conn.close()


METRIC_ZH = {"cpu": "CPU", "mem": "内存", "net_in": "入流量", "net_out": "出流量", "*": "监控数据"}


def _note_nodata(ad, r, m, nodata):
    """Metrics the template asks for that came back without a data point and without an error."""
    try:
        want = ((ad._rt(r) if hasattr(ad, "_rt") else {}).get("metrics") or {}).get("names") or {}
    except Exception:
        return
    errs = getattr(ad, "metric_errors", None) or {}
    for k in want:
        if k not in m and (r.get("type"), k) not in errs and (r.get("type"), "*") not in errs:
            nodata.setdefault((str(r.get("type") or "-"), k), r.get("name") or r.get("id"))


def _metric_warning(ad, nodata):
    """1.6.4: why resources have no CPU / memory, shown with the account (health stays OK: the inventory works)."""
    out = []
    for (t, k), msg in sorted((getattr(ad, "metric_errors", None) or {}).items()):
        out.append("监控 %s / %s 取数失败：%s" % (t, METRIC_ZH.get(k, k), msg[:120]))
    for (t, k), name in sorted(nodata.items()):
        hint = "（内存一般要在主机里装云监控插件）" if k == "mem" else "（刚开机或云监控尚未出数）"
        out.append("监控 %s / %s 无数据，如 %s%s" % (t, METRIC_ZH.get(k, k), str(name)[:40], hint))
    return "；".join(out[:8])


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
    meta = type_meta(conn, accs.values())
    dups = find_dups(conn)
    out = []
    for r in conn.execute(q + " ORDER BY account_id, region, name", args):
        d = dict(r)
        a = accs.get(d["account_id"]) or {}
        d["account"] = a.get("name", "")
        d["provider"] = a.get("provider", "")
        d["days_left"] = _days_left(d["expires"], now)
        tm = meta.get((d["account_id"], d["type"])) or {}
        d["type_name"], d["type_name_en"] = tm.get("zh") or d["type"], tm.get("en") or d["type"]
        d["has_metrics"] = bool(tm.get("metrics")) or d["cpu"] is not None or a.get("cred_ref") == "demo:"
        unused = d["raw_status"] in tm.get("idle", ())
        d["idle"] = ((d["account_id"], d["res_id"]) in idle and d["status"] == "running") or unused
        d["idle_why"] = "unused" if unused else "cpu" if d["idle"] else ""
        d["can"] = _actions_for(conn, a, d)
        d["mon"] = bool(d["monitored"] if d.get("monitored", -1) >= 0 else a.get("auto_monitor", 1))
        dup = dups.get((d["account_id"], d["res_id"]))
        d["dup"] = dup
        d["dup_open"] = bool(dup and (d.get("dup_choice") == "" or d.get("dup_key") != dup["key"]))
        out.append(d)
    return out


# ------------------------------------------------------------------ 1.6.3: which resources to monitor, overlap with manual objects
def _is_monitored(conn, acc, aid, rid):
    row = conn.execute("SELECT monitored FROM cloud_resources WHERE account_id=? AND res_id=?", (aid, rid)).fetchone()
    if row and row[0] is not None and row[0] >= 0:
        return bool(row[0])
    return bool(acc.get("auto_monitor", 1))


def _host_of(url):
    m = re.match(r"^[a-z]+://(\[[^\]]+\]|[^/:?#]+)", url or "", re.I)
    return (m.group(1).strip("[]").lower() if m else "")


def find_dups(conn, rows=None):
    """{(account_id, res_id): {"kind": "server"|"site", "id", "name", "key", "enabled", "by"}} — a manual monitoring object
    that watches the same machine (same IP / host name / instance name)."""
    srv = [dict(r) for r in conn.execute("SELECT id, name, host, enabled, conn_type FROM servers")]
    try:
        sites = [dict(r) for r in conn.execute("SELECT id, name, url, enabled FROM sites")]
    except Exception:
        sites = []
    by_host, by_name = {}, {}
    for x in srv:
        h = (x["host"] or "").strip().lower()
        if h:
            by_host.setdefault(h, ("server", x))
        n = (x["name"] or "").strip().lower()
        if n:
            by_name.setdefault(n, ("server", x))
    for x in sites:
        h = _host_of(x["url"])
        if h:
            by_host.setdefault(h, ("site", x))
    rows = rows if rows is not None else [dict(r) for r in conn.execute("SELECT * FROM cloud_resources WHERE gone=0")]
    out = {}
    for r in rows:
        hit, by = None, ""
        for k in ("ip_public", "ip_private"):
            for ip in re.split(r"[,\s;]+", (r.get(k) or "").lower()):
                if ip and ip in by_host:
                    hit, by = by_host[ip], k
                    break
            if hit:
                break
        if not hit:
            for k in ("name", "res_id"):
                v = (r.get(k) or "").strip().lower()
                if v and (v in by_host or v in by_name):
                    hit, by = by_host.get(v) or by_name.get(v), k
                    break
        if hit:
            kind, x = hit
            out[(r["account_id"], r["res_id"])] = {"kind": kind, "id": str(x["id"]), "name": x["name"], "key": "%s:%s" % (kind, x["id"]),
                                                   "enabled": bool(x["enabled"]), "by": by,
                                                   "what": x.get("host") if kind == "server" else x.get("url")}
    return out


def overlap_for(conn, host="", name="", url=""):
    """1.6.3: cloud resources that are the same machine as a manual object about to be added / changed (IP, host name,
    instance name, website host) -> [{account_id, res_id, name, provider, account, region, ip, mon, choice}]. Used by the
    server and website forms to ask: keep both, or monitor only one of them."""
    ensure_schema(conn)
    keys = set()
    for v in (host, _host_of(url)):
        v = (v or "").strip().lower()
        if v:
            keys.add(v)
    nm = (name or "").strip().lower()
    if not keys and not nm:
        return []
    accs = {a["id"]: a for a in list_accounts(conn)}
    out = []
    for r in conn.execute("SELECT * FROM cloud_resources WHERE gone=0 ORDER BY account_id, name"):
        r = dict(r)
        ips = {ip for k in ("ip_public", "ip_private") for ip in re.split(r"[,\s;]+", (r.get(k) or "").lower()) if ip}
        rn, rid = (r.get("name") or "").strip().lower(), (r.get("res_id") or "").strip().lower()
        if not ((keys & ips) or (keys & {rn, rid}) or (nm and nm in (rn, rid))):
            continue
        a = accs.get(r["account_id"]) or {}
        mon = bool(r["monitored"] if (r.get("monitored") is not None and r["monitored"] >= 0) else a.get("auto_monitor", 1))
        out.append({"account_id": r["account_id"], "res_id": r["res_id"], "name": r["name"], "provider": a.get("provider", ""),
                    "provider_name": clouds.PROVIDERS.get(a.get("provider"), {}).get("zh", a.get("provider", "")),
                    "account": a.get("name", ""), "region": r["region"], "ip": r.get("ip_public") or r.get("ip_private") or "",
                    "type": r["type"], "mon": mon, "choice": r.get("dup_choice") or ""})
        if len(out) >= 10:
            break
    return out


def set_monitor(conn, items, user=""):
    """items: [{"account_id", "res_id", "monitored": bool, "dup": "replace"|"both"|""}] -> summary.
    replace: the matching manual server / site is disabled (not deleted) so the cloud metrics take over; both: keep both
    and stop asking for this pair."""
    ensure_schema(conn)
    if not isinstance(items, list) or len(items) > 5000:
        raise ValidationError("资源列表格式不对")
    dups = find_dups(conn)
    n_on = n_off = n_rep = n_both = 0
    replaced = []
    for it in items:
        if not isinstance(it, dict):
            continue
        aid, rid = int(it.get("account_id") or 0), str(it.get("res_id") or "")[:200]
        if not conn.execute("SELECT 1 FROM cloud_resources WHERE account_id=? AND res_id=?", (aid, rid)).fetchone():
            continue
        if "monitored" in it:
            on = 1 if it.get("monitored") else 0
            conn.execute("UPDATE cloud_resources SET monitored=? WHERE account_id=? AND res_id=?", (on, aid, rid))
            n_on += on
            n_off += 1 - on
        choice = str(it.get("dup") or "")
        d = dups.get((aid, rid))
        if d and choice in ("replace", "both"):
            conn.execute("UPDATE cloud_resources SET dup_choice=?, dup_key=? WHERE account_id=? AND res_id=?", (choice, d["key"], aid, rid))
            if choice == "replace":
                if d["kind"] == "server":
                    conn.execute("UPDATE servers SET enabled=0, updated_at=? WHERE id=?", (int(time.time()), d["id"]))
                else:
                    conn.execute("UPDATE sites SET enabled=0, updated_at=? WHERE id=?", (int(time.time()), int(d["id"])))
                conn.execute("UPDATE cloud_resources SET monitored=1 WHERE account_id=? AND res_id=?", (aid, rid))
                replaced.append(d["name"])
                n_rep += 1
            else:
                n_both += 1
    conn.commit()
    return {"ok": True, "on": n_on, "off": n_off, "replaced": n_rep, "both": n_both, "replaced_names": replaced[:50]}


def type_meta(conn, accs):
    """1.6.3: (account id, resource type) -> {"zh", "en", "idle": raw states that mean "paid for but unused"} from the
    account's template (unattached disks, unbound elastic IPs ...)."""
    out, cache = {}, {}
    for a in accs:
        key = (a.get("template_id"), a.get("provider"))
        if key not in cache:
            try:
                cache[key] = get_template(conn, a.get("template_id"), a.get("provider")) or {}
            except ValueError:
                cache[key] = {}
        for rt in cache[key].get("resources") or []:
            if isinstance(rt, dict) and rt.get("type"):
                out[(a["id"], rt["type"])] = {"zh": rt.get("name_zh") or rt["type"], "en": rt.get("name_en") or rt["type"],
                                              "idle": tuple(str(x) for x in rt.get("idle_status") or ()),
                                              "metrics": bool(rt.get("metrics"))}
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
    idle = [{"account": r["account"], "name": r["name"], "res_id": r["res_id"], "spec": r["spec"], "cpu": r["cpu"], "idle_why": r["idle_why"],
             "type_name": r["type_name"], "type_name_en": r["type_name_en"]} for r in res if r["idle"]][:20]
    hot = sorted([r for r in res if (r["cpu"] or 0) >= 70], key=lambda r: -(r["cpu"] or 0))[:10]
    return {"accounts": len(accs), "accounts_bad": sum(1 for a in accs if a["health"] in ("error", "stale")),
            "resources": len(res), "status": by_status, "providers": sorted(by_prov.values(), key=lambda p: -p["resources"]),
            "month_totals": bill["totals"], "over_budget": [b for b in bill["accounts"] if (b["budget_pct"] or 0) >= 90],
            "expiring": expiring, "idle": idle,
            "hot": [{"account": r["account"], "name": r["name"], "res_id": r["res_id"], "cpu": r["cpu"], "mem": r["mem"]} for r in hot],
            "health": [{"id": a["id"], "name": a["name"], "provider": a["provider"], "health": a["health"], "error": a["last_error"], "warning": a.get("last_warning") or "",
                        "last_ok": a["last_ok"]} for a in accs]}


def screen_feed(conn, public=False, now=None):
    """1.6.3: everything the cloud big-screen widgets need (monitored resources only; no keys, no IPs when public)."""
    now = int(now or time.time())
    ensure_schema(conn)
    accs = list_accounts(conn)
    if not accs:
        return None
    allres = resources(conn, now=now)
    res = [r for r in allres if r["mon"]]
    bill = billing(conn, 6)
    prov = {}
    for r in res:
        p = prov.setdefault(r["provider"], {"provider": r["provider"], "zh": clouds.PROVIDERS.get(r["provider"], {}).get("zh", r["provider"]),
                                            "en": clouds.PROVIDERS.get(r["provider"], {}).get("en", r["provider"]),
                                            "total": 0, "running": 0, "stopped": 0, "error": 0, "regions": set(), "spend": {}})
        p["total"] += 1
        if r["status"] in ("running", "stopped", "error"):
            p[r["status"]] += 1
        if r["region"]:
            p["regions"].add(r["region"])
    for b in bill["accounts"]:
        if b["month"] is not None and b["currency"]:
            p = prov.setdefault(b["provider"], {"provider": b["provider"], "zh": clouds.PROVIDERS.get(b["provider"], {}).get("zh", b["provider"]),
                                                "en": clouds.PROVIDERS.get(b["provider"], {}).get("en", b["provider"]),
                                                "total": 0, "running": 0, "stopped": 0, "error": 0, "regions": set(), "spend": {}})
            p["spend"][b["currency"]] = round(p["spend"].get(b["currency"], 0) + b["month"], 2)
    for p in prov.values():
        p["regions"] = len(p["regions"])
    by_type, by_region, tnames = {}, {}, {}
    for r in res:
        by_type[r["type"] or "-"] = by_type.get(r["type"] or "-", 0) + 1
        tnames.setdefault(r["type"] or "-", (r.get("type_name") or r["type"] or "-", r.get("type_name_en") or r["type"] or "-"))
        k = (r["provider"], r["region"] or "-")
        g = by_region.setdefault(k, {"provider": r["provider"], "region": k[1], "total": 0, "running": 0, "cpu": []})
        g["total"] += 1
        g["running"] += r["status"] == "running"
        if r["cpu"] is not None:
            g["cpu"].append(r["cpu"])
    for g in by_region.values():
        g["cpu"] = round(sum(g["cpu"]) / len(g["cpu"]), 1) if g["cpu"] else None
    series = {}                                                    # month spend per currency, oldest first
    for b in bill["accounts"]:
        if not b["currency"]:
            continue
        cur = series.setdefault(b["currency"], [None] * len(bill["periods"]))
        for i, v in enumerate(b["series"]):
            if v is not None:
                cur[i] = round((cur[i] or 0) + v, 2)
    # 24 h hourly averages over monitored resources
    ids = {(r["account_id"], r["res_id"]) for r in res}
    start = now - 24 * 3600
    start -= start % 3600
    buckets = [[[], []] for _ in range(24)]
    for m in conn.execute("SELECT account_id, res_id, ts, cpu, mem FROM cloud_metrics WHERE ts>=?", (start,)):
        if (m["account_id"], m["res_id"]) not in ids:
            continue
        i = int((m["ts"] - start) // 3600)
        if 0 <= i < 24:
            if m["cpu"] is not None:
                buckets[i][0].append(m["cpu"])
            if m["mem"] is not None:
                buckets[i][1].append(m["mem"])
    av = lambda v: round(sum(v) / len(v), 1) if v else None      # noqa: E731
    run = [r for r in res if r["status"] == "running"]
    cpus = [r["cpu"] for r in run if r["cpu"] is not None]
    mems = [r["mem"] for r in run if r["mem"] is not None]
    alerts = 0
    for a in accs:
        if a["health"] == "error":
            alerts += 1
    for r in res:
        if (r["status"] == "running" and r["cpu"] is not None and r["cpu"] >= (next((a["cpu_warn"] for a in accs if a["id"] == r["account_id"]), 85))) \
                or r["status"] == "error" or (r["days_left"] is not None and r["days_left"] <= EXPIRE_WARN):
            alerts += 1

    def item(r):
        d = {"id": "%d:%s" % (r["account_id"], r["res_id"]), "name": r["name"], "res_id": r["res_id"], "type": r["type"],
             "type_name": r.get("type_name"), "type_name_en": r.get("type_name_en"), "provider": r["provider"], "account": r["account"], "region": r["region"], "zone": r["zone"], "status": r["status"],
             "raw_status": r["raw_status"], "spec": r["spec"], "cpus": r["cpus"], "mem_gb": r["mem_gb"], "cpu": r["cpu"],
             "mem": r["mem"], "net_in": r["net_in"], "net_out": r["net_out"], "days_left": r["days_left"], "expires": r["expires"],
             "idle": r["idle"], "idle_why": r["idle_why"], "metrics_at": r["metrics_at"], "first_seen": r["first_seen"],
             "metric": bool(r.get("has_metrics"))}
        if not public:
            d.update({"ip_private": r["ip_private"], "ip_public": r["ip_public"]})
        return d
    return {"ts": now,
            "accounts": [dict({"id": a["id"], "name": a["name"], "provider": a["provider"], "health": a["health"], "last_ok": a["last_ok"],
                               "interval": a["interval"], "resources": sum(1 for r in allres if r["account_id"] == a["id"]),
                               "monitored": sum(1 for r in res if r["account_id"] == a["id"]),
                               "budget": a["budget"] if not public else None,
                               "regions": len([x for x in (a.get("regions_found") or a.get("regions") or "").split(",") if x])},
                              **({} if public else {"error": (a["last_error"] or "")[:160], "warning": (a.get("last_warning") or "")[:160]}))
                         for a in accs],
            "total": len(allres), "monitored": len(res), "running": len(run),
            "hosts": sum(1 for r in res if r.get("has_metrics")), "hosts_running": sum(1 for r in run if r.get("has_metrics")),
            "stopped": sum(1 for r in res if r["status"] == "stopped"), "error": sum(1 for r in res if r["status"] == "error"),
            "idle": sum(1 for r in res if r["idle"]), "expiring": sum(1 for r in res if r["days_left"] is not None and r["days_left"] <= 30),
            "alerts": alerts, "cpu": av(cpus), "mem": av(mems), "regions": len({(r["provider"], r["region"]) for r in res if r["region"]}),
            "providers": sorted(prov.values(), key=lambda p: (-p["total"], p["provider"])),
            "by_type": [[t, n, tnames[t][0], tnames[t][1]] for t, n in sorted(by_type.items(), key=lambda x: -x[1])],
            "by_region": sorted(by_region.values(), key=lambda g: -g["total"])[:24],
            "spend": {"periods": bill["periods"], "totals": bill["totals"], "series": series,
                      "prev": {c: round(sum(b["prev"] or 0 for b in bill["accounts"] if b["currency"] == c), 2) for c in bill["totals"]},
                      "budget": [] if public else [{"account": b["account"], "provider": b["provider"], "pct": b["budget_pct"], "month": b["month"],
                                                    "budget": b["budget"], "currency": b["currency"]} for b in bill["accounts"] if b["budget"]],
                      "items": [] if public else sorted([dict(i, provider=b["provider"], currency=b["currency"]) for b in bill["accounts"] for i in (b["items"] or [])
                                                         if isinstance(i, dict) and i.get("amount") is not None],
                                                        key=lambda i: -float(i.get("amount") or 0))[:10]},
            "trend": {"start": start, "step": 3600, "cpu": [av(b[0]) for b in buckets], "mem": [av(b[1]) for b in buckets],
                      "cpu_max": [round(max(b[0]), 1) if b[0] else None for b in buckets]},
            "resources": [item(r) for r in sorted(res, key=lambda r: (r["status"] != "error", -(r["cpu"] or 0)))[:300]]}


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
            if r["account_id"] != a["id"] or not r["mon"]:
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
    a = clean_account(data, get_account(conn, _id_arg(data)) if data.get("id") else None)
    a["id"] = int(data.get("id") or 0)
    ad = None
    try:
        ad = adapter_for(conn, a)
        ad.test_connection()
        found = regions_for(conn, a, ad, int(time.time()), store=False)
        if found:                    # 1.6.5: blank regions — check the key and list the regions, the sweep runs after saving
            return {"ok": True, "resources": None, "regions": found, "warnings": [],
                    "message": "连接成功，密钥可用，发现 %d 个可用地域。保存后会在后台把这些地域查一遍（并行，通常 1 分钟内），"
                               "之后只查有资源的地域，每天再全查一次。" % len(found)}
        n = len(ad.list_resources())
        msg = "连接成功，发现 %d 个资源" % n
        if found:
            msg += "（自动发现 %d 个地域）" % len(found)
        elif a.get("regions"):
            msg += "（只查询了 %d 个地域；资源在其他地域时把地域留空即可自动发现）" % len(ad.regions)
        return {"ok": True, "resources": n, "message": msg, "regions": found or ad.regions,
                "warnings": getattr(ad, "warnings", [])[:10]}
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
        if not r["mon"]:
            continue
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
