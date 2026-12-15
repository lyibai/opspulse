#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Website availability and SSL certificate checks (v2.4), run by the collector every cycle from the monitoring server.

  check_url()   one request: final status code (redirects followed), response time, optional keyword in the page,
                and for https the certificate's expiry (a separate TLS handshake with full verification)
  evaluate()    alerts per site: "down" (after N consecutive failures, same as servers) and "cert"
Standard library only, Python 3.6 compatible.
"""
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPSHandler

import monitor_db as mdb

TIMEOUT = 15
MAX_SITES = 50
UA = "Mozilla/5.0 (compatible; ServerMonitor/2.4; +uptime-check)"
RE_URL = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?(/[^\s]*)?$")


def clean_site(data):
    name = str(data.get("name", "")).strip()[:60]
    url = str(data.get("url", "")).strip()
    if not name:
        raise mdb.ValidationError("请填写名称")
    if not RE_URL.match(url) or len(url) > 500:
        raise mdb.ValidationError("网址须以 http:// 或 https:// 开头，如 https://www.example.com/")
    try:
        warn, crit = int(data.get("cert_warn", 21)), int(data.get("cert_crit", 7))
    except (TypeError, ValueError):
        raise mdb.ValidationError("证书提醒天数须为整数")
    if not (1 <= crit <= warn <= 120) and (warn, crit) != (0, 0):      # 0 / 0 (1.6.7): expiry reminders off
        raise mdb.ValidationError("证书提醒天数：1 ≤ 严重 ≤ 警告 ≤ 120")
    keyword = str(data.get("keyword", "") or "").strip()[:100]
    return {"name": name, "url": url, "cert_warn": warn, "cert_crit": crit, "keyword": keyword,
            "enabled": 1 if data.get("enabled", True) else 0, "notify": 1 if data.get("notify", True) else 0}


def cert_expiry(host, port):
    """Return (expiry_ts, error). Full verification (chain + hostname) like a browser."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        return int(ssl.cert_time_to_seconds(cert["notAfter"])), ""
    except ssl.SSLError as e:
        reason = getattr(e, "verify_message", "") or getattr(e, "reason", "") or str(e)
        return None, "证书校验失败：%s" % reason
    except (OSError, KeyError, ValueError) as e:
        return None, "TLS 连接失败：%s" % e


def check_url(url, keyword=""):
    """Return {ok, status, ms, cert_expiry, error}."""
    u = urlsplit(url)
    out = {"ok": 0, "status": None, "ms": None, "cert_expiry": None, "error": ""}
    if u.scheme == "https":
        out["cert_expiry"], err = cert_expiry(u.hostname, u.port or 443)
        if err:
            out["error"] = err
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()))
    req = Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    t0 = time.time()
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            body = r.read(512 * 1024) if keyword else b""
            out["status"] = r.status if hasattr(r, "status") else r.getcode()
    except HTTPError as e:
        out["status"] = e.code
        body = b""
    except (URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        out["error"] = out["error"] or "无法访问：%s" % reason
        out["ms"] = int((time.time() - t0) * 1000)
        return out
    out["ms"] = int((time.time() - t0) * 1000)
    if out["status"] and out["status"] >= 400:
        out["error"] = "HTTP %d" % out["status"]
    elif keyword and keyword.encode("utf-8") not in body:
        out["error"] = "页面中没有找到关键字“%s”" % keyword
    elif not out["error"]:
        out["ok"] = 1
    return out


def list_sites(conn, enabled_only=False):
    sql = "SELECT * FROM sites" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY sort, id"
    return [dict(r) for r in conn.execute(sql)]


def check_all(now=None):
    now = int(now or time.time())
    conn = mdb.connect()
    try:
        sites = list_sites(conn, enabled_only=True)
    finally:
        conn.close()
    if not sites:
        return []
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda s: check_url(s["url"], s["keyword"]), sites))
    conn = mdb.connect()
    try:
        for s, r in zip(sites, results):
            conn.execute("INSERT INTO site_checks(ts, site_id, ok, status, ms, cert_expiry, error) VALUES(?,?,?,?,?,?,?)",
                         (now, s["id"], r["ok"], r["status"], r["ms"], r["cert_expiry"], r["error"][:300]))
        conn.commit()
    finally:
        conn.close()
    return list(zip(sites, results))


def latest(conn):
    out = {}
    for (sid,) in conn.execute("SELECT id FROM sites").fetchall():               # v2.13: indexed lookup per site
        r = conn.execute("SELECT * FROM site_checks WHERE site_id=? ORDER BY ts DESC, id DESC LIMIT 1", (sid,)).fetchone()
        if r:
            out[sid] = dict(r)
    return out


def consecutive_failures(conn, site_id, n):
    c = 0
    for r in conn.execute("SELECT ok FROM site_checks WHERE site_id=? ORDER BY id DESC LIMIT ?", (site_id, n)):
        if r["ok"]:
            break
        c += 1
    return c


def uptime(conn, site_id, since):
    r = conn.execute("SELECT COUNT(*) AS n, SUM(ok) AS ok, AVG(CASE WHEN ok=1 THEN ms END) AS ms FROM site_checks "
                     "WHERE site_id=? AND ts>=?", (site_id, since)).fetchone()
    return {"checks": r["n"], "pct": round(100.0 * (r["ok"] or 0) / r["n"], 2) if r["n"] else None,
            "avg_ms": int(r["ms"]) if r["ms"] else None}


def evaluate(site, last, fails, offline_after, now=None):
    """Alerts for one site: [{key, lv, t}]. `fails` = consecutive failed checks."""
    now = now or time.time()
    out = []
    if not last:
        return [{"key": "pending", "lv": "info", "t": "等待首次检查"}]
    if not last["ok"]:
        lv = "crit" if fails >= offline_after else "warn"
        out.append({"key": "down", "lv": lv, "t": "网站异常：%s" % (last["error"] or "HTTP %s" % last["status"])})
    exp = last.get("cert_expiry")
    if exp:
        days = (exp - now) / 86400.0
        if days < 0:
            out.append({"key": "cert", "lv": "crit", "t": "SSL 证书已过期 %d 天" % int(-days)})
        elif not site["cert_warn"]:
            pass                                                # 1.6.7: expiry reminders switched off
        elif days <= site["cert_crit"]:
            out.append({"key": "cert", "lv": "crit", "t": "SSL 证书 %d 天后到期" % int(days)})
        elif days <= site["cert_warn"]:
            out.append({"key": "cert", "lv": "warn", "t": "SSL 证书 %d 天后到期" % int(days)})
    elif (last.get("error") or "").startswith("证书校验失败"):
        out.append({"key": "cert", "lv": "crit", "t": last["error"]})
    return out
