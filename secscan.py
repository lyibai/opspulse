#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Security scanning (v2.15). Everything here is READ-ONLY towards the monitored servers and devices.

  * baseline   — daily configuration checks for Linux / Windows / network devices (baseline.py)
  * lynis      — deep host audit with CISOfy Lynis (Linux). The platform copies the Lynis directory that the
                 administrator placed under the tools folder to /var/tmp/monitor-lynis on the server, runs
                 "lynis audit system" (audit only, changes nothing) and reads the report.
  * vuln       — CVE scan. The platform reads the installed package list over SSH, builds a CycloneDX SBOM and
                 matches it with ONE local copy of Trivy and its database on the monitoring server; nothing is
                 installed on the scanned servers. CISA "Known Exploited Vulnerabilities" are flagged first.
  * exposure   — what the internet sees: open TCP ports on public addresses, TLS versions / security headers of
                 websites, SSH algorithms. Runs from the monitoring server.
  * state      — per finding: plan (to fix) / accept (risk accepted, reason required) / fixed (verified by rescan).

Engines (1.6.2), chosen by the administrator; the built-in / earlier scheme stays the default:
  * vuln       trivy (default) | grype (Anchore Grype) | both (merged by CVE + package) | auto (whatever is present)
  * audit      lynis (default) | openscap (OpenSCAP + SCAP Security Guide installed on the server, oscap xccdf eval,
               read-only) | both
  * exposure   builtin (default: the common-port list, TLS, SSH algorithms) | nmap (Nmap top 1000 ports from the
               monitoring server, when installed) | both
An engine that is not installed falls back to the default one and says so in the result. The open-source tools are
separate programs the administrator installs; OpsPulse only runs them (see THIRD_PARTY_NOTICES.md).

Heavy work (lynis / vuln) runs once a day inside a night window, one server at a time, at low priority, and is
skipped when the monitoring server is short of memory. Python 3.6+, standard library only.
"""
import base64
import fcntl
import gzip
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import baseline
import secsched
import toolmgr
import monitor_db as mdb

TOOLS_DIR = os.environ.get("MONITOR_SECTOOLS", os.path.join(mdb.BASE_DIR, "sectools"))
DAY = 24 * 3600
DEFAULTS = {"lynis": False, "vuln": True, "exposure": True, "auto_db": False, "kev_auto": True,
            "window_start": 2, "window_end": 6, "local_public": "", "min_mem_mb": 1536,
            "scan_node": "", "node_dir": "/opt/opspulse-sectools"}
ENGINES = {"vuln": ("trivy", "grype", "both", "auto"), "audit": ("lynis", "openscap", "both"), "exposure": ("builtin", "nmap", "both")}
ENGINE_DEFAULT = {"vuln": "trivy", "audit": "lynis", "exposure": "builtin"}


def clean_engines(raw, strict=False):
    out = dict(ENGINE_DEFAULT)
    for k, choices in ENGINES.items():
        v = (raw or {}).get(k) if isinstance(raw, dict) else None
        if v is None:
            continue
        if v not in choices:
            if strict:
                raise mdb.ValidationError("扫描引擎选择无效：%s" % k)
            continue
        out[k] = v
    return out


# cisa.gov answers 403 to some networks (seen from some cloud regions); the GitHub mirror is the same data
KEV_URLS = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"]
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
VULN_MAX = 2000
STATES = ("plan", "accept", "ignore", "fixed")

_heavy = threading.Lock()                   # one lynis / vuln job at a time inside this process


# ------------------------------------------------------------------ schema & settings
def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS sec_state(asset TEXT NOT NULL, key TEXT NOT NULL, state TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '',
                    at INTEGER NOT NULL, until INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(asset, key))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sec_history(asset TEXT NOT NULL, day TEXT NOT NULL, score INTEGER NOT NULL,
                    crit INTEGER NOT NULL, warn INTEGER NOT NULL, PRIMARY KEY(asset, day))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sec_ignore_log(id INTEGER PRIMARY KEY AUTOINCREMENT, asset TEXT NOT NULL,
                    key TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
                    by_user TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sec_ignore_log_at ON sec_ignore_log(at)")


def load_settings(conn):
    try:
        raw = json.loads(mdb.get_meta(conn, "secscan") or "{}")
    except ValueError:
        raw = {}
    out = dict(DEFAULTS)
    out.update({k: v for k, v in raw.items() if k in DEFAULTS})
    out["schedule"] = secsched.schedule_from(raw)
    out["blackout"] = raw.get("blackout") if isinstance(raw.get("blackout"), list) else []
    out["skip_maint"] = bool(raw.get("skip_maint", True))
    out["engines"] = clean_engines(raw.get("engines"))
    _sync_switches(out)
    return out


def _sync_switches(cfg):
    """The v2.15.0 switches follow the schedule (other code and older pages still read them)."""
    sch = cfg["schedule"]
    cfg["lynis"] = sch["lynis"]["mode"] != "manual"
    cfg["vuln"] = sch["vuln"]["mode"] != "manual"
    cfg["exposure"] = sch["exposure"]["mode"] != "manual"
    cfg["window_start"], cfg["window_end"] = sch["vuln"]["start"], sch["vuln"]["end"]


def clean_settings(data):
    out = dict(DEFAULTS)
    for k in ("lynis", "vuln", "exposure", "auto_db", "kev_auto"):
        if k in data:
            out[k] = bool(data[k])
    for k, lo, hi in (("window_start", 0, 23), ("window_end", 1, 24), ("min_mem_mb", 512, 16000)):
        try:
            v = int(data.get(k, out[k]))
        except (TypeError, ValueError):
            raise mdb.ValidationError("数值格式不正确")
        if not lo <= v <= hi:
            raise mdb.ValidationError("取值超出范围")
        out[k] = v
    if out["window_start"] >= out["window_end"] and not isinstance(data.get("schedule"), dict):
        raise mdb.ValidationError("夜间扫描时段：开始时间须早于结束时间")
    lp = str(data.get("local_public") or "").strip()
    if lp and not re.match(r"^[A-Za-z0-9.:-]{1,253}$", lp):
        raise mdb.ValidationError("本机公网地址格式不正确")
    out["local_public"] = lp
    node = str(data.get("scan_node") or "").strip()
    if node:
        conn = mdb.connect()
        try:
            srv = mdb.get_server(conn, node)
        finally:
            conn.close()
        if not srv or srv["conn_type"] not in ("ssh", "local"):
            raise mdb.ValidationError("扫描节点须为已添加的 Linux 服务器")
        if srv["conn_type"] == "local":
            node = ""
    out["scan_node"] = node
    nd = str(data.get("node_dir") or DEFAULTS["node_dir"]).strip()
    if not re.match(r"^/[A-Za-z0-9._/-]{1,200}$", nd) or ".." in nd:
        raise mdb.ValidationError("扫描节点目录须为绝对路径")
    out["node_dir"] = nd.rstrip("/")
    out["schedule"] = secsched.clean_schedule(data["schedule"]) if isinstance(data.get("schedule"), dict) \
        else secsched.schedule_from(data)
    out["blackout"] = secsched.clean_blackout(data.get("blackout"))
    out["skip_maint"] = bool(data.get("skip_maint", True))
    out["engines"] = clean_engines(data.get("engines"), strict=True)
    _sync_switches(out)
    return out


def _meta_json(conn, key):
    try:
        raw = mdb.get_meta(conn, key)
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def _save_meta(key, value):
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, key, json.dumps(value, ensure_ascii=False))
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ tools on the monitoring server
def lynis_dir():
    """The folder holding the 'lynis' script next to its 'include' folder (tarball extracted under tools/lynis)."""
    base = os.path.join(TOOLS_DIR, "lynis")
    for root, dirs, files in os.walk(base):
        if "lynis" in files and "include" in dirs:
            return root
        if root.count(os.sep) - base.count(os.sep) >= 2:
            dirs[:] = []
    return None


def lynis_version(d):
    try:
        with open(os.path.join(d, "lynis"), encoding="utf-8", errors="replace") as f:
            m = re.search(r'PROGRAM_VERSION="([^"]+)"', f.read(20000))
            return m.group(1) if m else "?"
    except OSError:
        return None


def node_target(cfg):
    """(server dict, folder) of the vulnerability-scan node: another Linux server, or this monitoring server."""
    if cfg.get("scan_node"):
        conn = mdb.connect()
        try:
            srv = mdb.get_server(conn, cfg["scan_node"])
        finally:
            conn.close()
        if srv and srv["enabled"] and srv["conn_type"] in ("ssh", "local"):
            return srv, (TOOLS_DIR if srv["conn_type"] == "local" else cfg["node_dir"])
        return None, cfg["node_dir"]
    return {"id": "", "conn_type": "local", "name": "本机"}, TOOLS_DIR


_RUNNER = None


def node_call(cfg, req, timeout=1200):
    """Run scan_node.py on the scan node with a JSON request; returns its JSON answer (or {"error": ...})."""
    global _RUNNER
    srv, folder = node_target(cfg)
    if srv is None:
        return {"error": "nonode"}
    if _RUNNER is None:
        with open(os.path.join(mdb.BASE_DIR, "scan_node.py"), encoding="utf-8") as f:
            _RUNNER = base64.b64encode(f.read().encode("utf-8")).decode("ascii")
    script = ('P=$(command -v python3 || true); if [ -z "$P" ]; then echo \'@@SCAN@@{"error":"nopy"}\'; exit 0; fi\n'
              'exec "$P" -c "$(echo %s | base64 -d)" %s\n' % (_RUNNER, shlex_quote(folder)))
    rc, out, err = _exec_script(srv, script, json.dumps(req).encode("utf-8"), timeout=timeout)
    if "@@SCAN@@" not in out:
        return {"error": "ssh", "detail": mdb.explain_ssh_error(err) if (err or "").strip() else (out or "").strip()[-300:]}
    try:
        return json.loads(out.split("@@SCAN@@", 1)[1].splitlines()[0])
    except (ValueError, IndexError):
        return {"error": "runner", "detail": "无法解析扫描节点的回复"}


def shlex_quote(s):
    import shlex
    return shlex.quote(s)


NODE_ERR = {"notrivy": "扫描节点上未放置 Trivy（%s/trivy）", "nodb": "扫描节点上没有 Trivy 漏洞库（%s/trivy-cache/db）",
            "nogrype": "扫描节点上未放置 Grype（%s/grype）", "nogrypedb": "扫描节点上没有 Grype 漏洞库（%s/grype-db）",
            "grype": "Grype 执行失败：%s", "engines": "所选的扫描引擎都没有运行成功：%s",
            "nopy": "扫描节点上没有 python3", "busy": "扫描节点上另一个漏洞扫描正在进行", "nonode": "扫描节点不存在或已停用",
            "update": "漏洞库更新失败：%s", "trivy": "Trivy 执行失败：%s", "runner": "扫描节点执行出错：%s", "ssh": "连接扫描节点失败：%s",
            "kev": "无法下载 KEV 清单", "install": "安装失败：%s", "unsupported": "不支持：%s",
            "download": "下载失败：%s", "extract": "解压失败：%s"}


def node_error(res, folder=""):
    e = res.get("error") or "runner"
    if e == "lowmem":
        return "扫描节点可用内存 %s MB，低于所需的 %s MB（共 %s MB），已跳过本次漏洞扫描，没有启动 Trivy" % (
            res.get("mem_avail"), res.get("need"), res.get("mem_total"))
    if e == "killed":
        return "Trivy 超出内存上限（%s MB）被终止，服务器其他服务不受影响；请改用内存更大的扫描节点" % res.get("cap")
    t = NODE_ERR.get(e, "扫描节点执行出错：%s")
    return t % (folder if "%s/" in t else (res.get("detail") or "")) if "%s" in t else t


_NODE_REFRESH = threading.Lock()


def _node_refresh_bg():
    """2.50.3: refresh the scan-node status in the background (one at a time)."""
    if not _NODE_REFRESH.acquire(False):
        return

    def run():
        try:
            node_status(refresh=True)
        except Exception:
            pass
        finally:
            _NODE_REFRESH.release()
    threading.Thread(target=run, name="scan-node-status", daemon=True).start()


def node_status(refresh=False):
    """Cached status of the scan node (Trivy version, database date, memory); refreshed at most every 10 minutes.
    2.50.3: an expired cache is returned at once and refreshed in the background, so opening the security page
    never waits for an SSH round trip to the scan node; only the very first check (no cache yet) waits."""
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
        cached = _meta_json(conn, "scan_node_status")
    finally:
        conn.close()
    key = "%s|%s" % (cfg["scan_node"], cfg["node_dir"])
    if cached and cached.get("key") == key and not refresh:
        if time.time() - cached.get("ts", 0) >= 600:
            _node_refresh_bg()
        return cached
    res = node_call(cfg, {"mode": "status", "min_mem": cfg["min_mem_mb"]}, timeout=60)
    srv, folder = node_target(cfg)
    res.update(key=key, ts=int(time.time()), node=cfg["scan_node"] or "", node_name=(srv or {}).get("name", cfg["scan_node"]),
               folder=folder)
    if res.get("db") and res["db"].get("updated"):
        res["db"]["updated_ts"] = _iso_ts(res["db"]["updated"])
    if res.get("error"):
        res["message"] = node_error(res, folder)
    _save_meta("scan_node_status", res)
    return res


def _iso_ts(v):
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", str(v or ""))
    if not m:
        return None
    import calendar
    return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))


def db_status():
    st = node_status()
    db = st.get("db") or {}
    ts = db.get("updated_ts")
    return {"present": bool(db.get("present")), "updated": ts, "age_days": int((time.time() - ts) // DAY) if ts else None,
            "size_mb": db.get("size_mb")}


_kev_cache = {"mtime": 0, "data": {}}


def kev_path():
    return os.path.join(TOOLS_DIR, "kev.json")


def kev():
    """{CVE: {name, added, ransomware}} from the CISA KEV JSON feed file (cached by mtime)."""
    p = kev_path()
    try:
        mt = os.path.getmtime(p)
    except OSError:
        return {}
    if mt != _kev_cache["mtime"]:
        try:
            with open(p, encoding="utf-8") as f:
                raw = json.load(f)
            data = {}
            for v in raw.get("vulnerabilities") or []:
                cid = str(v.get("cveID") or "")
                if cid:
                    data[cid] = {"name": str(v.get("vulnerabilityName") or "")[:160], "added": v.get("dateAdded") or "",
                                 "ransomware": str(v.get("knownRansomwareCampaignUse") or "") == "Known"}
            _kev_cache.update(mtime=mt, data=data)
        except (OSError, ValueError):
            return _kev_cache["data"]
    return _kev_cache["data"]


def kev_status():
    p = kev_path()
    if not os.path.isfile(p):
        return {"present": False}
    return {"present": True, "updated": int(os.path.getmtime(p)), "count": len(kev())}


def _write_kev(vulns):
    os.makedirs(TOOLS_DIR, exist_ok=True)
    tmp = kev_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"vulnerabilities": vulns}, f, ensure_ascii=False)
    os.replace(tmp, kev_path())


def refresh_kev(force=False):
    """Download the KEV feed weekly: cisa.gov, then the GitHub mirror, then through the scan node. Silent on failure."""
    conn = mdb.connect()
    try:
        last = int(mdb.get_meta(conn, "kev_try") or 0)
        if not force and time.time() - last < 7 * DAY and os.path.isfile(kev_path()):
            return False
        mdb.set_meta(conn, "kev_try", str(int(time.time())))
        conn.commit()
        cfg = load_settings(conn)
    finally:
        conn.close()
    for url in KEV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "opspulse"})
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read(40 * 1024 * 1024)
            if r.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            v = json.loads(body.decode("utf-8")).get("vulnerabilities") or []
            if v:
                _write_kev([{k: x.get(k) for k in ("cveID", "vulnerabilityName", "dateAdded", "knownRansomwareCampaignUse")}
                            for x in v])
                return True
        except Exception:
            continue
    if cfg.get("scan_node"):
        res = node_call(cfg, {"mode": "kev", "urls": KEV_URLS}, timeout=120)
        if res.get("ok") and res.get("vulnerabilities"):
            _write_kev(res["vulnerabilities"])
            return True
    return False


def nmap_bin():
    import shutil
    p = os.path.join(TOOLS_DIR, "nmap")
    return p if os.access(p, os.X_OK) else shutil.which("nmap")


_NMAP_VER = {"ts": 0, "bin": None, "v": None}


def nmap_version():
    """2.50.3: cached for 10 minutes (was a new process on every security page load)."""
    b = nmap_bin()
    if _NMAP_VER["bin"] == b and time.time() - _NMAP_VER["ts"] < 600:
        return _NMAP_VER["v"]
    v = _nmap_version()
    _NMAP_VER.update(ts=time.time(), bin=b, v=v)
    return v


def _nmap_version():
    b = nmap_bin()
    if not b:
        return None
    try:
        out = subprocess.run([b, "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15).stdout.decode("utf-8", "replace")
        m = re.search(r"Nmap version (\S+)", out)
        return m.group(1) if m else "?"
    except (OSError, subprocess.SubprocessError):
        return None


TOOL_NAMES = ("lynis", "trivy", "grype", "nmap", "openscap", "reportlab", "pdftotext")


def tool_jobs():
    """最近一次安装 / 卸载操作的结果（内存任务结束后落盘到 meta，供刷新后的页面显示成功或失败原因）。"""
    conn = mdb.connect()
    try:
        out = {}
        for name in TOOL_NAMES:
            rec = _meta_json(conn, "tooljob:" + name)
            if rec:
                out[name] = rec
        return out
    finally:
        conn.close()


def tool_job(name):
    conn = mdb.connect()
    try:
        return _meta_json(conn, "tooljob:" + name)
    finally:
        conn.close()


def save_tool_job(tool, action, res):
    """保存后台安装 / 卸载任务的结果（只保留简短信息，不保存任何凭据）。"""
    rec = {"tool": tool, "action": action, "ok": bool(res.get("ok")), "msg": str(res.get("msg") or "")[:600],
           "ts": int(time.time())}
    if res.get("servers"):
        rec["servers"] = [{"id": str(x.get("id") or ""), "name": str(x.get("name") or "")[:120],
                           "ok": bool(x.get("ok")), "msg": str(x.get("msg") or "")[:200]} for x in res["servers"][:100]]
    _save_meta("tooljob:" + tool, rec)
    return rec


def tool_status(refresh=False):
    d = lynis_dir()
    st = node_status(refresh)
    gdb = st.get("grype_db") or {}
    out = {"dir": TOOLS_DIR, "lynis": {"present": bool(d), "version": lynis_version(d) if d else None},
           "node": st, "trivy": {"present": bool(st.get("trivy")), "version": st.get("version")}, "db": db_status(),
           "grype": {"present": bool(st.get("grype")), "version": st.get("grype_version"), "db": bool(gdb.get("present")),
                     "updated": _iso_ts(gdb.get("updated")), "size_mb": gdb.get("size_mb")},
           "nmap": {"present": bool(nmap_bin()), "version": nmap_version()},
           "openscap": {"where": "target", "note": "openscap-scanner + scap-security-guide on each Linux server"},
           "kev": kev_status(), "mem_mb": mem_available_mb()}
    out["jobs"] = tool_jobs()
    try:
        out["deps"] = toolmgr.deps_status()
    except Exception:
        out["deps"] = {}
    return out


# ------------------------------------------------------------------ 2.48: tool install / uninstall from the page
def _safe_extract_tar(archive, dest):
    """解压 tar.gz 到 dest，拒绝绝对路径、.. 与指向目录外的链接。"""
    root = os.path.realpath(dest)
    with tarfile.open(archive, "r:gz") as tf:
        for m in tf.getmembers():
            p = os.path.realpath(os.path.join(dest, m.name))
            if p != root and not p.startswith(root + os.sep):
                raise RuntimeError("压缩包包含非法路径")
            if m.issym() or m.islnk():
                tgt = os.path.realpath(os.path.join(os.path.dirname(p), m.linkname))
                if not tgt.startswith(root + os.sep):
                    raise RuntimeError("压缩包包含非法链接")
            if m.isdir() or m.isfile() or m.issym() or m.islnk():
                tf.extract(m, dest)


def lynis_install():
    """下载官方 Lynis 发布包并解压到 TOOLS_DIR/lynis（随时可卸载）。"""
    os.makedirs(TOOLS_DIR, exist_ok=True)
    base = os.path.join(TOOLS_DIR, "lynis")
    tmp = tempfile.mkdtemp(prefix=".lynis-install-", dir=TOOLS_DIR)
    try:
        tag = toolmgr.latest_release_tag("CISOfy/lynis")
        url = "https://github.com/CISOfy/lynis/archive/refs/tags/%s.tar.gz" % tag
        arc = os.path.join(tmp, "lynis.tar.gz")
        toolmgr.download(url, arc, timeout=180)
        ex = os.path.join(tmp, "x")
        os.makedirs(ex)
        _safe_extract_tar(arc, ex)
        found = None
        for root, dirs, files in os.walk(ex):
            if "lynis" in files and "include" in dirs:
                found = root
                break
        if not found:
            raise RuntimeError("发布包结构不正确（没有找到 lynis 与 include）")
        new = os.path.join(TOOLS_DIR, ".lynis.new")
        old = os.path.join(TOOLS_DIR, ".lynis.old")
        for p in (new, old):
            if os.path.exists(p):
                shutil.rmtree(p, ignore_errors=True)
        shutil.copytree(found, new, symlinks=True)
        try:
            os.chmod(os.path.join(new, "lynis"), 0o755)
        except OSError:
            pass
        if os.path.exists(base):
            os.replace(base, old)
        os.replace(new, base)
        shutil.rmtree(old, ignore_errors=True)
        d = lynis_dir()
        if not d:
            raise RuntimeError("安装后没有找到 Lynis 目录")
        return {"ok": True, "msg": "Lynis %s 已安装" % (lynis_version(d) or tag)}
    except Exception as e:
        return {"ok": False, "msg": "安装 Lynis 失败：%s" % str(e)[:300]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def lynis_uninstall():
    base = os.path.join(TOOLS_DIR, "lynis")
    try:
        if os.path.islink(base) or os.path.isfile(base):
            os.remove(base)
        elif os.path.isdir(base):
            shutil.rmtree(base)
    except OSError as e:
        return {"ok": False, "msg": "卸载 Lynis 失败：%s" % e}
    return {"ok": True, "msg": "Lynis 已卸载"}


def nmap_manage(action):
    """安装 / 卸载 Nmap：优先由系统包管理器安装；TOOLS_DIR/nmap 存在时直接删除该文件。"""
    local = os.path.join(TOOLS_DIR, "nmap")
    if action == "install":
        if nmap_bin():
            return {"ok": True, "msg": "Nmap 已安装（%s）" % nmap_bin()}
        ok, out = toolmgr.pkg_install(["nmap"], timeout=900)
        if nmap_bin():
            return {"ok": True, "msg": "Nmap %s 已安装" % (nmap_version() or "")}
        return {"ok": False, "msg": "安装 Nmap 失败：%s" % (toolmgr._tail(out) or "包管理器没有安装成功")}
    try:
        if os.path.islink(local) or os.path.isfile(local):
            os.remove(local)
    except OSError as e:
        return {"ok": False, "msg": "卸载 Nmap 失败：%s" % e}
    if shutil.which("nmap") and shutil.which("nmap") != local:
        ok, out = toolmgr.pkg_remove(["nmap"], timeout=300)
        if nmap_bin():
            return {"ok": False, "msg": "卸载 Nmap 失败：%s" % (toolmgr._tail(out) or "系统中仍存在 nmap")}
    if nmap_bin():
        return {"ok": False, "msg": "卸载 Nmap 后仍检测到：%s" % nmap_bin()}
    return {"ok": True, "msg": "Nmap 已卸载"}


def _node_tool_manage(tool, action):
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
    finally:
        conn.close()
    srv, folder = node_target(cfg)
    if action == "install":
        res = node_call(cfg, {"mode": "install", "tool": tool}, timeout=1200)
        if not res.get("ok"):
            return {"ok": False, "msg": node_error(res, folder)}
        msg = "%s %s 已安装" % (tool.capitalize(), res.get("version") or "")
        upd = node_call(cfg, {"mode": "update"}, timeout=1800)
        node_status(refresh=True)
        if not upd.get("ok"):
            msg += "；漏洞库更新失败：%s（可稍后点“立即更新漏洞库”重试）" % (
                upd.get("detail") or node_error(upd, folder))
        else:
            msg += "，漏洞库已更新"
        return {"ok": True, "msg": msg}
    res = node_call(cfg, {"mode": "uninstall", "tool": tool}, timeout=180)
    node_status(refresh=True)
    if not res.get("ok"):
        return {"ok": False, "msg": node_error(res, folder)}
    return {"ok": True, "msg": "%s 已卸载（含漏洞库缓存）" % tool.capitalize()}


OSCAP_INSTALL_SCRIPT = r'''
export DEBIAN_FRONTEND=noninteractive
LOG=/tmp/monitor-oscap-pkg.log
if command -v apt-get >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends openscap-scanner ssg-debderived >"$LOG" 2>&1
  if ! command -v oscap >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1
    apt-get install -y --no-install-recommends openscap-scanner ssg-debderived >"$LOG" 2>&1
  fi
  if ! command -v oscap >/dev/null 2>&1; then
    apt-get install -y --no-install-recommends openscap-scanner scap-security-guide >>"$LOG" 2>&1
  fi
  if ! command -v oscap >/dev/null 2>&1; then
    apt-get install -y --no-install-recommends libopenscap8 ssg-debderived >>"$LOG" 2>&1
  fi
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y openscap-scanner scap-security-guide >"$LOG" 2>&1
elif command -v yum >/dev/null 2>&1; then
  yum install -y openscap-scanner scap-security-guide >"$LOG" 2>&1
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache openscap-scanner >"$LOG" 2>&1
else
  echo "no package manager" >"$LOG"
fi
if command -v oscap >/dev/null 2>&1; then
  echo "@@OSCAP@@ok $(oscap --version 2>/dev/null | head -1)"
  exit 0
fi
echo "@@OSCAP@@fail $(tail -3 "$LOG" 2>/dev/null | tr '\n' ' ' | cut -c1-260)"
exit 1
'''
OSCAP_UNINSTALL_SCRIPT = r'''
export DEBIAN_FRONTEND=noninteractive
LOG=/tmp/monitor-oscap-pkg.log
if command -v apt-get >/dev/null 2>&1; then
  apt-get remove -y openscap-scanner libopenscap8 scap-security-guide ssg-debderived >"$LOG" 2>&1
elif command -v dnf >/dev/null 2>&1; then
  dnf remove -y openscap-scanner scap-security-guide openscap >"$LOG" 2>&1
elif command -v yum >/dev/null 2>&1; then
  yum remove -y openscap-scanner scap-security-guide openscap >"$LOG" 2>&1
elif command -v apk >/dev/null 2>&1; then
  apk del openscap-scanner openscap >"$LOG" 2>&1
else
  echo "no package manager" >"$LOG"
fi
if command -v oscap >/dev/null 2>&1; then
  echo "@@OSCAP@@fail 卸载后仍检测到 oscap"
  exit 1
fi
echo "@@OSCAP@@ok 已卸载"
exit 0
'''


def _oscap_manage_server(server, action):
    if server["conn_type"] not in ("ssh", "local"):
        return {"ok": False, "msg": "OpenSCAP 仅支持 Linux 服务器"}
    script = OSCAP_INSTALL_SCRIPT if action == "install" else OSCAP_UNINSTALL_SCRIPT
    try:
        rc, out, err = _exec_script(server, script, b"", timeout=1200)
    except Exception as e:
        return {"ok": False, "msg": "执行失败：%s" % str(e)[:200]}
    text = (out or "").strip()
    line = ""
    for x in text.splitlines():
        if x.startswith("@@OSCAP@@"):
            line = x[len("@@OSCAP@@"):].strip()
    ok = rc == 0 and line.lower().startswith("ok")
    if line.lower().startswith("ok"):
        msg = line[3:].strip()
    elif line.lower().startswith("fail"):
        msg = line[5:].strip()
    elif (err or "").strip():
        msg = mdb.explain_ssh_error(err)
    else:
        msg = "命令返回 %s（无输出）" % rc
    return {"ok": ok, "msg": (msg or ("成功" if ok else "失败"))[:260]}


def oscap_manage(action, servers):
    ids = [str(x) for x in (servers or [])][:64]
    if not ids:
        return {"ok": False, "msg": "请选择要操作的 Linux 服务器"}
    conn = mdb.connect()
    try:
        targets = {s["id"]: s for s in mdb.list_servers(conn, enabled_only=True)
                   if s["conn_type"] in ("ssh", "local")}
    finally:
        conn.close()
    chosen = [targets[i] for i in ids if i in targets]
    if not chosen:
        return {"ok": False, "msg": "所选服务器不存在、已停用或不是 Linux 服务器"}
    results = []
    for s in chosen:
        r = _oscap_manage_server(s, action)
        results.append({"id": s["id"], "name": s["name"], "ok": bool(r.get("ok")), "msg": r.get("msg") or ""})
        try:
            _save_meta("toolstate:openscap:" + s["id"], {"ok": bool(r.get("ok")), "action": action,
                                                         "msg": (r.get("msg") or "")[:260], "ts": int(time.time())})
        except Exception:
            pass
    bad = [x for x in results if not x["ok"]]
    verb = "安装" if action == "install" else "卸载"
    msg = "OpenSCAP %s完成：成功 %d 台" % (verb, len(results) - len(bad))
    if bad:
        msg += "，失败 %d 台（%s）" % (len(bad), "；".join("%s：%s" % (x["name"], x["msg"]) for x in bad[:4]))
    return {"ok": not bad, "msg": msg[:600], "servers": results}


def manage_tool(tool, action, servers=None):
    """后台任务统一入口：install/uninstall 安全工具或依赖；返回 {"ok", "msg", "servers"?}。"""
    if tool not in TOOL_NAMES:
        return {"ok": False, "msg": "未知工具：%s" % tool}
    if action not in ("install", "uninstall"):
        return {"ok": False, "msg": "未知操作：%s" % action}
    if tool in ("reportlab", "pdftotext"):
        return toolmgr.manage(tool, action)
    if tool == "lynis":
        return lynis_install() if action == "install" else lynis_uninstall()
    if tool == "nmap":
        return nmap_manage(action)
    if tool in ("trivy", "grype"):
        return _node_tool_manage(tool, action)
    if tool == "openscap":
        return oscap_manage(action, servers)
    return {"ok": False, "msg": "未知工具：%s" % tool}


def mem_available_mb():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


# ------------------------------------------------------------------ remote execution helpers
def _exec_script(server, script, stdin=b"", timeout=900):
    """Run a bash script on a Linux server (or here for 'local'); optional stdin bytes."""
    if server["conn_type"] == "local":
        argv = ["/bin/bash", "-c", script]
    else:
        enc = base64.b64encode(script.encode("utf-8")).decode("ascii")
        argv = mdb.ssh_cmd(server, 'bash -c "$(echo %s | base64 -d)"' % enc)
    return mdb.run_input(argv, stdin, timeout=timeout)


def _store_failure(kind, sid, msg):
    """A failed run keeps the last good result (marked with the failure) so the findings do not disappear."""
    conn = mdb.connect()
    try:
        prev = _meta_json(conn, "%s:%s" % (kind, sid))
    finally:
        conn.close()
    now = int(time.time())
    if prev and prev.get("ok"):
        prev.update(error=msg, failed_ts=now)
        _save_meta("%s:%s" % (kind, sid), prev)
        return {"ts": now, "ok": 0, "error": msg, "kept": prev.get("ts")}
    res = {"ts": now, "ok": 0, "error": msg}
    _save_meta("%s:%s" % (kind, sid), res)
    return res


# ------------------------------------------------------------------ Lynis
LYNIS_RUN = r'''
D=/var/tmp/monitor-lynis; V=__V__
if [ "$(cat "$D/.v" 2>/dev/null)" != "$V" ]; then
  rm -rf "$D"; mkdir -p "$D" && chmod 700 "$D" && tar xzf - -C "$D" --no-same-owner && echo "$V" > "$D/.v" || { echo "@@ERR@@unpack"; exit 3; }
else
  cat > /dev/null
fi
cd "$D/lynis" || { echo "@@ERR@@nodir"; exit 3; }
nice -n 19 ./lynis audit system --cronjob --report-file "$D/report.dat" --logfile "$D/lynis.log" > /dev/null 2>&1
echo "@@LYNIS@@"
cat "$D/report.dat" 2>/dev/null
rm -f "$D/lynis.log" "$D/report.dat"
'''


def lynis_package(d):
    """gzip tarball of the Lynis folder as 'lynis/...' owned by root with the permissions Lynis insists on."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for root, dirs, files in os.walk(d):
            dirs[:] = [x for x in dirs if x not in (".git", ".github", "tests", "extras")]
            rel = os.path.relpath(root, d)
            arc_dir = "lynis" if rel == "." else "lynis/" + rel.replace(os.sep, "/")
            ti = tarfile.TarInfo(arc_dir)
            ti.type, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = tarfile.DIRTYPE, 0o750, 0, 0, "root", "root"
            tar.addfile(ti)
            for fn in sorted(files):
                p = os.path.join(root, fn)
                if not os.path.isfile(p) or os.path.islink(p):
                    continue
                ti = tarfile.TarInfo(arc_dir + "/" + fn)
                ti.size, ti.uid, ti.gid, ti.uname, ti.gname = os.path.getsize(p), 0, 0, "root", "root"
                ti.mode = 0o750 if (rel == "." and fn == "lynis") else 0o640
                with open(p, "rb") as f:
                    tar.addfile(ti, f)
    return buf.getvalue()


def _tree_sig(d):
    import hashlib
    h = hashlib.sha1()
    for root, dirs, files in os.walk(d):
        dirs[:] = sorted(x for x in dirs if x not in (".git", ".github", "tests", "extras"))
        for fn in sorted(files):
            p = os.path.join(root, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            h.update(("%s|%d|%d;" % (os.path.relpath(p, d), st.st_size, int(st.st_mtime))).encode("utf-8"))
    return h.hexdigest()[:10]


def parse_lynis(text):
    if "@@LYNIS@@" not in (text or ""):
        return None
    rep = {"warnings": [], "suggestions": [], "vulnerable": [], "index": None, "version": "", "tests": None}
    for line in text.split("@@LYNIS@@", 1)[1].splitlines():
        k, _, v = line.partition("=")
        if k in ("warning[]", "suggestion[]"):
            p = (v.split("|") + ["", "", "", ""])[:4]
            item = {"id": p[0], "text": p[1][:300], "details": "" if p[2] == "-" else p[2][:200],
                    "solution": "" if p[3] == "-" else p[3][:300]}
            rep["warnings" if k == "warning[]" else "suggestions"].append(item)
        elif k == "vulnerable_package[]":
            rep["vulnerable"].append(v[:120])
        elif k == "hardening_index":
            try:
                rep["index"] = int(v)
            except ValueError:
                pass
        elif k == "lynis_version":
            rep["version"] = v[:20]
        elif k == "lynis_tests_done":
            try:
                rep["tests"] = int(v)
            except ValueError:
                pass
    if rep["index"] is None and not rep["warnings"] and not rep["suggestions"]:
        return None
    rep["suggestions"] = rep["suggestions"][:200]
    return rep


def lynis_run(server):
    if server["conn_type"] not in ("ssh", "local"):
        return _store_failure("lynis", server["id"], "深度审计仅支持 Linux 服务器")
    d = lynis_dir()
    if not d:
        return _store_failure("lynis", server["id"], "监控服务器上未放置 Lynis（%s/lynis）" % TOOLS_DIR)
    ver = re.sub(r"[^0-9A-Za-z.-]", "", lynis_version(d) or "x")
    pkg = lynis_package(d)
    with _heavy:
        rc, out, err = _exec_script(server, LYNIS_RUN.replace("__V__", ver + "-" + _tree_sig(d)), pkg, timeout=1200)
    rep = parse_lynis(out)
    if rep is None:
        msg = "解压失败（/var/tmp 不可写？）" if "@@ERR@@" in out else (
            mdb.explain_ssh_error(err) if (err or "").strip() else "Lynis 没有生成报告")
        return _store_failure("lynis", server["id"], msg)
    rep.update(ts=int(time.time()), ok=1, error="")
    _save_meta("lynis:" + server["id"], rep)
    after_scan(server["id"])
    return rep


# ------------------------------------------------------------------ 1.6.2: OpenSCAP (on the server, read-only evaluation)
OSCAP_RUN = r'''
command -v oscap >/dev/null 2>&1 || { echo "@@ERR@@nooscap"; exit 0; }
. /etc/os-release 2>/dev/null
M=${VERSION_ID%%.*}; F=$(echo "$VERSION_ID" | tr -d .)
DS=""
for d in /usr/share/xml/scap/ssg/content /usr/share/scap-security-guide /usr/share/xml/scap/ssg; do
  for c in "$d/ssg-$ID$M-ds.xml" "$d/ssg-$ID$F-ds.xml" "$d/ssg-rhel$M-ds.xml" "$d/ssg-centos$M-ds.xml"; do
    [ -f "$c" ] && { DS="$c"; break 2; }
  done
done
[ -n "$DS" ] || { echo "@@ERR@@nossg"; exit 0; }
P=__PROFILE__
if [ -z "$P" ]; then
  L=$(oscap info --profiles "$DS" 2>/dev/null | cut -d: -f1)
  for want in _standard _cis_server_l1 _cis_level1_server _cis _anssi_bp28_minimal; do
    P=$(echo "$L" | grep -m1 -- "$want\$" || true); [ -n "$P" ] && break
  done
  [ -n "$P" ] || P=$(echo "$L" | head -1)
fi
T=$(mktemp -d /tmp/monitor-oscap.XXXXXX) || { echo "@@ERR@@tmp"; exit 0; }
nice -n 19 oscap xccdf eval --profile "$P" --results-arf "$T/arf.xml" "$DS" >/dev/null 2>"$T/err"
echo "@@OSCAP@@$P|$DS"
gzip -c "$T/arf.xml" 2>/dev/null | base64 | tr -d '\n'
echo
tail -c 300 "$T/err" | tr '\n' ' '
rm -rf "$T"
'''
OSCAP_ERR = {"nooscap": "服务器上没有 oscap（安装 openscap-scanner 后再试：dnf / yum install openscap-scanner scap-security-guide，"
                        "Debian / Ubuntu: apt install libopenscap8 ssg-debderived 或 openscap-scanner）",
             "nossg": "服务器上没有与该系统匹配的 SCAP Security Guide 内容（安装 scap-security-guide）",
             "tmp": "无法在 /tmp 创建临时目录"}
OSCAP_SEV = {"high": "warn", "medium": "info", "low": "info", "unknown": "info"}


def parse_oscap(arf_xml):
    """ARF results -> {"profile", "score", "pass", "fail", "failed": [{id, title, severity}]}"""
    import xml.etree.ElementTree as ET
    titles, sev = {}, {}
    res = []
    score = None
    profile = ""
    for ev, el in ET.iterparse(io.BytesIO(arf_xml), events=("end",)):
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "Rule":
            rid = el.get("id")
            t = next((c.text for c in el if c.tag.rsplit("}", 1)[-1] == "title"), "")
            titles[rid] = (t or "").strip()[:200]
            sev[rid] = el.get("severity") or "unknown"
            el.clear()
        elif tag == "rule-result":
            r = next((c.text for c in el if c.tag.rsplit("}", 1)[-1] == "result"), "")
            res.append((el.get("idref"), (r or "").strip(), el.get("severity")))
            el.clear()
        elif tag == "score" and score is None:
            try:
                score = round(float(el.text), 1)
            except (TypeError, ValueError):
                pass
        elif tag == "profile" and el.get("idref"):
            profile = el.get("idref")
    failed = []
    n_pass = n_fail = 0
    for rid, r, sv in res:
        if r == "pass":
            n_pass += 1
        elif r in ("fail", "error"):
            n_fail += 1
            short = re.sub(r"^xccdf_[a-z0-9.]+?content_rule_", "", rid or "")
            failed.append({"id": short[:120], "title": titles.get(rid) or short, "severity": (sv or sev.get(rid) or "unknown").lower()})
    order = {"high": 0, "medium": 1, "low": 2, "unknown": 3}
    failed.sort(key=lambda x: (order.get(x["severity"], 9), x["id"]))
    return {"profile": profile, "score": score, "pass": n_pass, "fail": n_fail, "failed": failed[:300]}


def oscap_run(server):
    if server["conn_type"] not in ("ssh", "local"):
        return _store_failure("oscap", server["id"], "OpenSCAP 仅支持 Linux 服务器")
    with _heavy:
        rc, out, err = _exec_script(server, OSCAP_RUN.replace("__PROFILE__", ""), b"", timeout=1800)
    if "@@ERR@@" in (out or ""):
        code = out.split("@@ERR@@", 1)[1].split()[0]
        return _store_failure("oscap", server["id"], OSCAP_ERR.get(code, code))
    if "@@OSCAP@@" not in (out or ""):
        return _store_failure("oscap", server["id"], mdb.explain_ssh_error(err) if (err or "").strip() else "OpenSCAP 没有输出结果")
    head, _, rest = out.split("@@OSCAP@@", 1)[1].partition("\n")
    b64, _, tail = rest.partition("\n")
    try:
        arf = gzip.decompress(base64.b64decode(b64.strip()))
        rep = parse_oscap(arf)
    except Exception:
        return _store_failure("oscap", server["id"], "无法解析 OpenSCAP 结果：%s" % tail.strip()[:200])
    prof, _, ds = head.partition("|")
    rep.update(profile=rep["profile"] or prof.strip(), content=os.path.basename(ds.strip()), ts=int(time.time()), ok=1, error="")
    _save_meta("oscap:" + server["id"], rep)
    after_scan(server["id"])
    return rep


def _audit_run(server):
    """Deep audit with the engine(s) the administrator chose (Lynis, OpenSCAP or both). Returns the Lynis-shaped result
    for callers that expect it, with "oscap" attached."""
    conn = mdb.connect()
    try:
        eng = load_settings(conn)["engines"]["audit"]
    finally:
        conn.close()
    out = {}
    if eng in ("lynis", "both"):
        out = lynis_run(server)
    if eng in ("openscap", "both"):
        o = oscap_run(server)
        if eng == "openscap":
            out = {"ok": o.get("ok"), "error": o.get("error"), "index": o.get("score"), "warnings": [], "engine": "openscap"}
        out["oscap"] = {"ok": o.get("ok"), "error": o.get("error"), "score": o.get("score"), "fail": o.get("fail")}
    return out


# ------------------------------------------------------------------ vulnerabilities (SBOM + Trivy / Grype + KEV)
INVENTORY = r'''
. /etc/os-release 2>/dev/null
echo "@@OS@@"; echo "$ID|$VERSION_ID|$PRETTY_NAME"
echo "@@PKG@@"
if command -v dpkg-query >/dev/null 2>&1; then
  echo "#deb"
  dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}|${Architecture}|${source:Package}|${source:Version}\n' 2>/dev/null | grep '^ii'
elif command -v rpm >/dev/null 2>&1; then
  echo "#rpm"
  rpm -qa --qf '%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}\n' 2>/dev/null
fi
echo "@@END@@"
'''
_SRPM = re.compile(r"^(.+)-([^-]+)-([^-]+)\.src\.rpm$")


def parse_inventory(text):
    if "@@OS@@" not in (text or "") or "@@PKG@@" not in text:
        return None
    osl = text.split("@@OS@@", 1)[1].split("@@PKG@@", 1)[0].strip().splitlines()
    p = ((osl[0] if osl else "") + "||").split("|")
    inv = {"os_id": p[0].strip().lower(), "os_version": p[1].strip(), "os_name": p[2].strip() or p[0], "kind": "", "pkgs": []}
    body = text.split("@@PKG@@", 1)[1].split("@@END@@", 1)[0].strip().splitlines()
    for line in body:
        if line.startswith("#"):
            inv["kind"] = line[1:].strip()
            continue
        f = line.split("|")
        if inv["kind"] == "deb" and len(f) >= 6:
            name, ver, arch = f[1], f[2], f[3]
            src = (f[4] or name).split(" ")[0]
            sver = f[5] or ver
            epoch = ""
            if ":" in ver:
                epoch, ver = ver.split(":", 1)
            if ":" in sver:
                sver = sver.split(":", 1)[1]
            inv["pkgs"].append({"name": name, "epoch": epoch, "version": ver, "release": "", "arch": arch,
                                "src": src, "src_version": sver, "src_release": ""})
        elif inv["kind"] == "rpm" and len(f) >= 6:
            name, epoch, ver, rel, arch, srpm = f[:6]
            epoch = "" if epoch in ("(none)", "0") else epoch
            m = _SRPM.match(srpm)
            inv["pkgs"].append({"name": name, "epoch": epoch, "version": ver, "release": rel, "arch": arch,
                                "src": m.group(1) if m else name, "src_version": m.group(2) if m else ver,
                                "src_release": m.group(3) if m else rel})
    return inv


def build_sbom(server, inv):
    """CycloneDX 1.5 document in the shape Trivy reads for OS packages (OS component + package purls)."""
    fam = {"rhel": "redhat", "ol": "oracle"}.get(inv["os_id"], inv["os_id"])
    os_ref = "os-" + fam
    comps = [{"bom-ref": os_ref, "type": "operating-system", "name": fam, "version": inv["os_version"],
              "properties": [{"name": "aquasecurity:trivy:Type", "value": fam},
                             {"name": "aquasecurity:trivy:Class", "value": "os-pkgs"}]}]
    deps = []
    distro = "%s-%s" % (fam, inv["os_version"])
    for i, p in enumerate(inv["pkgs"]):
        ver = p["version"] + ("-" + p["release"] if p["release"] else "")
        q = ["arch=" + p["arch"]] + (["epoch=" + p["epoch"]] if p["epoch"] else []) + ["distro=" + distro]
        purl = "pkg:%s/%s/%s@%s?%s" % (inv["kind"], fam, p["name"], ver.replace("+", "%2B").replace("~", "%7E"), "&".join(q))
        ref = "pkg-%d" % i
        props = [{"name": "aquasecurity:trivy:PkgType", "value": fam},
                 {"name": "aquasecurity:trivy:SrcName", "value": p["src"]},
                 {"name": "aquasecurity:trivy:SrcVersion", "value": p["src_version"]}]
        if p["src_release"]:
            props.append({"name": "aquasecurity:trivy:SrcRelease", "value": p["src_release"]})
        if p["epoch"]:
            props.append({"name": "aquasecurity:trivy:SrcEpoch", "value": p["epoch"]})
        comps.append({"bom-ref": ref, "type": "library", "name": p["name"], "version": ver, "purl": purl,
                      "properties": props})
        deps.append(ref)
    root = "host-" + server["id"]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         "component": {"bom-ref": root, "type": "application", "name": server["id"]}},
            "components": comps,
            "dependencies": [{"ref": root, "dependsOn": [os_ref]}, {"ref": os_ref, "dependsOn": deps}]}


def parse_trivy(doc, kev_map):
    vulns, meta_os = [], (doc.get("Metadata") or {}).get("OS") or {}
    seen = set()
    for r in doc.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            cid = str(v.get("VulnerabilityID") or "")
            key = (cid, v.get("PkgName"))
            if not cid or key in seen:
                continue
            seen.add(key)
            k = kev_map.get(cid)
            vulns.append({"id": cid, "pkg": str(v.get("PkgName") or "")[:80],
                          "installed": str(v.get("InstalledVersion") or "")[:60],
                          "fixed": str(v.get("FixedVersion") or "")[:80], "status": str(v.get("Status") or ""),
                          "sev": str(v.get("Severity") or "UNKNOWN").upper(), "title": str(v.get("Title") or "")[:200],
                          "url": str(v.get("PrimaryURL") or "")[:200], "kev": bool(k),
                          "ransomware": bool(k and k.get("ransomware"))})
    vulns.sort(key=lambda x: (not x["kev"], SEV_ORDER.get(x["sev"], 9), not x["fixed"], x["id"]))
    counts = {s: 0 for s in SEV_ORDER}
    for v in vulns:
        counts[v["sev"] if v["sev"] in counts else "UNKNOWN"] += 1
    return {"vulns": vulns[:VULN_MAX], "total": len(vulns), "counts": counts, "kev": sum(1 for v in vulns if v["kev"]),
            "fixable": sum(1 for v in vulns if v["fixed"]), "eosl": bool(meta_os.get("EOSL"))}


def _vuln_run(server, force=True):
    if server["conn_type"] not in ("ssh", "local"):
        return _store_failure("vuln", server["id"], "漏洞扫描仅支持 Linux 服务器（Windows 以“待装安全更新”为准）")
    rc, out, err = _exec_script(server, INVENTORY, b"", timeout=180)
    inv = parse_inventory(out)
    if not inv or not inv["pkgs"]:
        return _store_failure("vuln", server["id"], mdb.explain_ssh_error(err) if (err or "").strip() and not inv
                              else "读取不到软件包清单（仅支持 rpm / dpkg 系统）")
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
    finally:
        conn.close()
    srv, folder = node_target(cfg)
    import hashlib
    inv_hash = hashlib.sha1(json.dumps([inv["os_id"], inv["os_version"], sorted(
        "%s|%s|%s|%s" % (p["name"], p["epoch"], p["version"], p["release"]) for p in inv["pkgs"])]).encode("utf-8")).hexdigest()
    conn = mdb.connect()
    try:
        prev = _meta_json(conn, "vuln:" + server["id"])
    finally:
        conn.close()
    kev_mt = int(os.path.getmtime(kev_path())) if os.path.isfile(kev_path()) else 0
    db_now = db_status().get("updated")
    if (not force and prev and prev.get("ok") and not prev.get("error") and prev.get("inv_hash") == inv_hash
            and prev.get("db") == db_now and prev.get("kev_mtime") == kev_mt
            and prev.get("engine_choice", "trivy") == cfg["engines"]["vuln"]):
        prev.update(ts=int(time.time()), reused=True)        # nothing changed: same packages, database and KEV list
        _save_meta("vuln:" + server["id"], prev)
        after_scan(server["id"])
        return prev
    with _heavy:
        res = node_call(cfg, {"mode": "scan", "sbom": build_sbom(server, inv), "kev": sorted(kev()), "min_mem": cfg["min_mem_mb"],
                              "max": VULN_MAX, "engine": cfg["engines"]["vuln"]})
    if not res.get("ok"):
        return _store_failure("vuln", server["id"], node_error(res, folder))
    km = kev()
    for v in res["vulns"]:
        k = km.get(v["id"])
        v["ransomware"] = bool(k and k.get("ransomware"))
    eol = _eol_state(inv)
    out = {"vulns": res["vulns"], "total": res["total"], "counts": res["counts"], "kev": res["kev"], "fixable": res["fixable"],
           "eosl": eol, "ts": int(time.time()), "ok": 1, "error": "", "os": inv["os_name"], "packages": len(inv["pkgs"]),
           "db": _iso_ts(res.get("db")) or db_now, "node": (srv or {}).get("name") or cfg["scan_node"], "seconds": res.get("seconds"),
           "trivy": res.get("version"), "capped": res.get("scoped"), "inv_hash": inv_hash, "kev_mtime": kev_mt,
           "reused": False, "engines": res.get("engines") or ["trivy"], "engine_choice": cfg["engines"]["vuln"],
           "grype": res.get("grype_version"), "grype_db": _iso_ts(res.get("grype_db")),
           "only_trivy": res.get("only_trivy"), "only_grype": res.get("only_grype")}
    _save_meta("vuln:" + server["id"], out)
    after_scan(server["id"])
    return out


def _eol_state(inv):
    """Whether the scanned OS is past end of support (same lifecycle table as the baseline check)."""
    major = inv["os_version"] if inv["os_id"] == "ubuntu" else inv["os_version"].split(".")[0]
    eol = baseline.OS_EOL.get((inv["os_id"], major))
    return bool(eol and time.mktime(time.strptime(eol, "%Y-%m-%d")) < time.time())


def _update_db():
    """Let Trivy on the scan node download its database (the node needs access to Trivy's registry)."""
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
    finally:
        conn.close()
    res = node_call(cfg, {"mode": "update"}, timeout=1500)
    node_status(refresh=True)
    return bool(res.get("ok")), res.get("detail") or res.get("error") or ""


# ------------------------------------------------------------------ exposure (from the monitoring server)
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 873, 993, 995, 1433, 1521,
              2049, 2375, 2376, 2379, 3000, 3306, 3389, 5000, 5432, 5601, 5900, 5984, 5985, 6379, 6443, 7001, 8000,
              8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 10250, 11211, 27017]
PORT_RISK = {23: ("crit", "Telnet（明文）"), 2375: ("crit", "Docker API（无加密，可直接控制主机）"),
             6379: ("crit", "Redis"), 27017: ("crit", "MongoDB"), 9200: ("crit", "Elasticsearch"),
             11211: ("crit", "Memcached"), 3306: ("crit", "MySQL"), 5432: ("crit", "PostgreSQL"),
             1433: ("crit", "SQL Server"), 1521: ("crit", "Oracle"), 2379: ("crit", "etcd"), 445: ("crit", "SMB"),
             5984: ("crit", "CouchDB"), 10250: ("crit", "Kubelet"), 9300: ("warn", "Elasticsearch 集群端口"),
             3389: ("warn", "远程桌面"), 5900: ("warn", "VNC"), 5985: ("warn", "WinRM（HTTP）"), 21: ("warn", "FTP（明文）"),
             135: ("warn", "Windows RPC"), 139: ("warn", "NetBIOS"), 111: ("warn", "rpcbind"), 873: ("warn", "rsync"),
             2049: ("warn", "NFS"), 8888: ("warn", "宝塔面板默认端口"), 5601: ("warn", "Kibana"),
             6443: ("info", "Kubernetes API"), 9090: ("info", "管理 / 监控界面"), 7001: ("warn", "WebLogic")}
WEAK_SSH = {"kex": ("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"),
            "hostkey": ("ssh-dss",), "cipher": ("3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc",
                                                "cast128-cbc", "arcfour", "arcfour128", "arcfour256"),
            "mac": ("hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "umac-64@openssh.com")}


def _public_ip(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except (OSError, ValueError):
            return None, "无法解析"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        return None, "内网地址（不在公网暴露面范围）"
    return str(ip), ""


def nmap_ports(ip, timeout=420):
    """Open TCP ports seen by Nmap (top 1000 ports, no ping, no DNS). None when Nmap is not installed or fails."""
    b = nmap_bin()
    if not b:
        return None
    try:
        p = subprocess.run(["nice", "-n", "10", b, "-Pn", "-n", "-T4", "--open", "--top-ports", "1000", "-oX", "-", ip],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return sorted({int(m.group(1)) for m in re.finditer(r'<port protocol="tcp" portid="(\d+)"><state state="open"',
                                                        p.stdout.decode("utf-8", "replace"))})


def port_scan(ip, ports, timeout=1.5):
    def probe(p):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return p
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=16) as pool:
        return sorted(p for p in pool.map(probe, ports) if p)


def _ssh_string_lists(payload):
    # SSH_MSG_KEXINIT: byte 20, 16-byte cookie, then 10 name-lists
    if not payload or payload[0] != 20:
        return None
    pos, lists = 17, []
    for _ in range(10):
        if pos + 4 > len(payload):
            return None
        n = struct.unpack(">I", payload[pos:pos + 4])[0]
        lists.append(payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(","))
        pos += 4 + n
    return {"kex": lists[0], "hostkey": lists[1], "cipher": sorted(set(lists[2] + lists[3])),
            "mac": sorted(set(lists[4] + lists[5]))}


def ssh_audit(ip, port, timeout=5):
    """Read the server banner and KEXINIT (no authentication is attempted)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = b""
            while b"\n" not in data and len(data) < 2048:
                chunk = s.recv(512)
                if not chunk:
                    break
                data += chunk
            banner = data.split(b"\n", 1)[0].decode("ascii", "replace").strip()
            if not banner.startswith("SSH-"):
                return None
            rest = data.split(b"\n", 1)[1] if b"\n" in data else b""
            s.sendall(b"SSH-2.0-MonitorAudit\r\n")
            while len(rest) < 5:
                chunk = s.recv(4096)
                if not chunk:
                    break
                rest += chunk
            if len(rest) < 5:
                return {"banner": banner}
            plen = struct.unpack(">I", rest[:4])[0]
            if plen > 65536:
                return {"banner": banner}
            while len(rest) < 4 + plen:
                chunk = s.recv(4096)
                if not chunk:
                    break
                rest += chunk
            pad = rest[4]
            algos = _ssh_string_lists(rest[5:4 + plen - pad])
            out = {"banner": banner}
            if algos:
                out["algos"] = algos
            return out
    except OSError:
        return None


def _tls_ctx(name):
    if hasattr(ssl, "TLSVersion"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        v = getattr(ssl.TLSVersion, {"TLSv1": "TLSv1", "TLSv1.1": "TLSv1_1", "TLSv1.2": "TLSv1_2",  # novermin
                                     "TLSv1.3": "TLSv1_3"}[name])
        if name in ("TLSv1", "TLSv1.1"):
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        ctx.minimum_version = v  # novermin
        ctx.maximum_version = v  # novermin
        return ctx
    proto = {"TLSv1": "PROTOCOL_TLSv1", "TLSv1.1": "PROTOCOL_TLSv1_1", "TLSv1.2": "PROTOCOL_TLSv1_2"}.get(name)
    if not proto or not hasattr(ssl, proto):
        raise ValueError("unsupported here")
    ctx = ssl.SSLContext(getattr(ssl, proto))
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tls_versions(host, port, sni, timeout=5):
    """{version: True (accepted) / False (refused) / None (cannot be tested from here)}."""
    out = {}
    for name in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
        try:
            ctx = _tls_ctx(name)
        except (ValueError, ssl.SSLError, AttributeError):
            out[name] = None
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni):
                    out[name] = True
        except ssl.SSLError as e:
            msg = str(e).upper()
            out[name] = None if ("NO_PROTOCOLS_AVAILABLE" in msg or "NO_CIPHERS_AVAILABLE" in msg) else False
        except (OSError, ValueError):
            out[name] = None
    return out


def http_headers(url, timeout=8):
    import http.client
    u = urlsplit(url)
    try:
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
        else:
            c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
        c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "opspulse"})
        r = c.getresponse()
        h = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, h
    except (OSError, http.client.HTTPException, ValueError):
        return None, {}


def site_findings(url):
    f = []

    def add(i, title, lv, detail, advice=""):
        f.append({"id": i, "title": title, "lv": lv, "detail": detail, "advice": advice})

    u = urlsplit(url)
    if u.scheme != "https":
        add("https", "HTTPS", "warn", "网站使用 HTTP 明文", "启用 HTTPS，并把 HTTP 跳转到 HTTPS。")
    else:
        tv = tls_versions(u.hostname, u.port or 443, u.hostname)
        old = [k for k in ("TLSv1", "TLSv1.1") if tv.get(k)]
        if old:
            add("tls_old", "旧版 TLS 协议", "warn", "仍接受 " + "、".join(old),
                "行业通行做法：只保留 TLS 1.2 / 1.3（Nginx：ssl_protocols TLSv1.2 TLSv1.3;）。")
        elif any(v is False for k, v in tv.items() if k in ("TLSv1", "TLSv1.1")):
            add("tls_old", "旧版 TLS 协议", "ok", "不接受 TLS 1.0 / 1.1")
        if tv.get("TLSv1.3") is False and tv.get("TLSv1.2"):
            add("tls13", "TLS 1.3", "info", "未启用 TLS 1.3", "可选：启用 TLS 1.3 以提升安全性和性能。")
    status, h = http_headers(url)
    if status is None:
        add("headers", "HTTP 安全响应头", "info", "无法获取网站响应")
        return f
    srv = h.get("server", "")
    if re.search(r"\d", srv) or h.get("x-powered-by"):
        add("server_ver", "版本信息泄露", "info", "响应头暴露版本：" + "；".join(x for x in (srv, h.get("x-powered-by", "")) if x)[:120],
            "隐藏版本号（Nginx：server_tokens off;；PHP：expose_php = Off）。")
    if u.scheme == "https":
        if "strict-transport-security" not in h:
            add("hsts", "HSTS", "warn", "未设置 Strict-Transport-Security",
                "添加 Strict-Transport-Security: max-age=31536000（确认全站已 HTTPS 后再加 includeSubDomains）。")
        else:
            add("hsts", "HSTS", "ok", h["strict-transport-security"][:80])
    miss = [n for n, k in (("X-Content-Type-Options", "x-content-type-options"), ("Referrer-Policy", "referrer-policy"))
            if k not in h]
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        miss.append("X-Frame-Options / frame-ancestors")
    if miss:
        add("headers", "HTTP 安全响应头", "info", "缺少：" + "、".join(miss), "在 Web 服务器上补充这些响应头，防止点击劫持和 MIME 嗅探。")
    else:
        add("headers", "HTTP 安全响应头", "ok", "常用安全响应头齐全")
    if "content-security-policy" not in h:
        add("csp", "内容安全策略（CSP）", "info", "未设置 Content-Security-Policy", "可选：按网站实际资源来源配置 CSP。")
    return f


def host_findings(ip, ports, ssh_port=None, expected=(), full=False):
    f = []

    def add(i, title, lv, detail, advice=""):
        f.append({"id": i, "title": title, "lv": lv, "detail": detail, "advice": advice})

    for p in ports:
        if p in PORT_RISK and p not in expected:
            lv, name = PORT_RISK[p]
            add("port_%d" % p, "公网开放端口 %d" % p, lv, "%s 可从公网访问" % name,
                "在安全组 / 防火墙中关闭，或只允许指定来源 IP；数据库和缓存应只监听内网。")
    add("ports", "公网开放端口", "info", "、".join(str(p) for p in ports) or ("无（Nmap 前 1000 个常用端口）" if full else "无（在探测的常见端口中）"),
        "核对每个端口是否必要。" + ("已用 Nmap 扫描前 1000 个常用端口。" if full else "注意：探测只覆盖常见端口。"))
    if ssh_port and ssh_port in ports:
        a = ssh_audit(ip, ssh_port)
        if a:
            if a.get("algos"):
                weak = {k: [x for x in a["algos"].get(k, []) if x in v] for k, v in WEAK_SSH.items()}
                weak = {k: v for k, v in weak.items() if v}
                if weak:
                    add("ssh_algo", "SSH 弱加密算法", "warn",
                        "；".join("%s：%s" % (k, "、".join(v)) for k, v in weak.items())[:300],
                        "在 sshd_config 中用 KexAlgorithms / Ciphers / MACs 去掉这些算法（改前备份，用 sshd -t 校验）。")
                else:
                    add("ssh_algo", "SSH 加密算法", "ok", "未发现弱算法")
            add("ssh_banner", "SSH 版本标识", "info", a.get("banner", "")[:80],
                "版本号仅供参考：发行版常把安全补丁回补到旧版本号上，以漏洞扫描结果为准。")
    return f


def _exposure_run():
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
        servers = mdb.list_servers(conn, enabled_only=True)
        site_rows = [dict(r) for r in conn.execute("SELECT id, name, url FROM sites WHERE enabled=1")]
    finally:
        conn.close()
    targets = {}                                   # host -> {servers, ssh_port, expected}
    for s in servers:
        host = cfg["local_public"] if s["conn_type"] == "local" else s["host"]
        if not host:
            continue
        t = targets.setdefault(host, {"servers": [], "ssh_port": None, "expected": set()})
        t["servers"].append(s["id"])
        if s["conn_type"] in ("ssh", "local", "windows"):
            t["ssh_port"] = int(s["port"] or 22)
            t["expected"].add(t["ssh_port"])
    hosts = []
    for host, t in sorted(targets.items()):
        ip, why = _public_ip(host)
        if not ip:
            hosts.append({"host": host, "ip": "", "skipped": why, "servers": t["servers"], "ports": [], "findings": []})
            continue
        eng = cfg["engines"]["exposure"]
        used = []
        ports = set()
        if eng in ("builtin", "both") or (eng == "nmap" and not nmap_bin()):
            ports |= set(port_scan(ip, sorted(set(SCAN_PORTS) | ({t["ssh_port"]} if t["ssh_port"] else set()))))
            used.append("builtin")
        if eng in ("nmap", "both"):
            nm = nmap_ports(ip)
            if nm is not None:
                ports |= set(nm)
                used.append("nmap")
            elif "builtin" not in used:
                ports |= set(port_scan(ip, sorted(set(SCAN_PORTS) | ({t["ssh_port"]} if t["ssh_port"] else set()))))
                used.append("builtin")
        ports = sorted(ports)
        hosts.append({"host": host, "ip": ip, "skipped": "", "servers": t["servers"], "ports": ports, "engines": used,
                      "fallback": eng != "builtin" and "nmap" not in used,
                      "findings": host_findings(ip, ports, t["ssh_port"], t["expected"], full="nmap" in used)})
    sites_out = []
    for r in site_rows:
        sites_out.append({"id": r["id"], "name": r["name"], "url": r["url"], "findings": site_findings(r["url"])})
    res = {"ts": int(time.time()), "ok": 1, "hosts": hosts, "sites": sites_out}
    _save_meta("exposure", res)
    for h in hosts:
        for sid in h["servers"]:
            after_scan(sid)
    for x in sites_out:
        after_scan("site:%d" % x["id"])
    return res


# ------------------------------------------------------------------ assets, issues, states, history
def _states(conn, asset=None):
    q = "SELECT * FROM sec_state" + (" WHERE asset=?" if asset else "")
    rows = conn.execute(q, (asset,) if asset else ()).fetchall()
    now = time.time()
    out = {}
    for r in rows:
        d = dict(r)
        if d["state"] == "accept" and d["until"] and d["until"] < now:
            continue                                     # acceptance expired: open again
        out[(d["asset"], d["key"])] = d
    return out


def asset_issues(conn, asset, server=None, exposure=None, kev_map=None):
    """Unified, scored list for one asset. Each issue: key, src, lv, title, detail, advice (+ cve fields)."""
    issues = []
    if not asset.startswith("site:"):
        b = baseline.last(conn, asset)
        if b and b.get("ok"):
            for x in b.get("findings") or []:
                issues.append(dict(x, key="b:" + x["id"], src="baseline"))
        ly = _meta_json(conn, "lynis:" + asset)
        if ly and ly.get("ok"):
            for w in ly.get("warnings") or []:
                issues.append({"key": "l:" + w["id"], "src": "lynis", "lv": "warn", "id": w["id"], "title": w["text"],
                               "detail": w.get("details") or w["id"], "advice": w.get("solution") or ""})
        os_ = _meta_json(conn, "oscap:" + asset)
        if os_ and os_.get("ok"):
            mid = []
            for f in os_.get("failed") or []:
                if f["severity"] == "high":
                    issues.append({"key": "o:" + f["id"], "src": "oscap", "lv": "warn", "id": f["id"], "title": f["title"],
                                   "detail": "OpenSCAP · %s · 高" % (os_.get("profile") or "").split("_profile_")[-1],
                                   "advice": "按 SCAP Security Guide 对该规则的说明加固；修改前备份配置，改完重新评估。"})
                elif f["severity"] == "medium":
                    mid.append(f)
            if mid:
                issues.append({"key": "o:medium", "src": "oscap", "lv": "info", "title": "OpenSCAP 中危不合规项",
                               "detail": "%d 项，例如 %s" % (len(mid), "；".join(x["title"] for x in mid[:3]))[:300],
                               "advice": "在服务器详情中查看完整清单，按业务影响分批加固。"})
        vu = _meta_json(conn, "vuln:" + asset)
        if vu and vu.get("ok"):
            for v in vu.get("vulns") or []:
                if v.get("kev"):
                    issues.append({"key": "v:%s:%s" % (v["id"], v["pkg"]), "src": "vuln", "lv": "crit", "id": v["id"],
                                   "title": "%s（%s）已被在野利用" % (v["id"], v["pkg"]),
                                   "detail": "%s · 已装 %s%s" % (v["sev"], v["installed"],
                                                                "，修复版本 " + v["fixed"] if v["fixed"] else "，暂无修复版本"),
                                   "advice": "列入 CISA 已被利用漏洞清单，优先处理：升级该软件包或采取缓解措施。",
                                   "cve": v["id"], "pkg": v["pkg"], "fixed": v["fixed"]})
            crit_fix = [v for v in vu.get("vulns") or [] if v["sev"] == "CRITICAL" and v["fixed"] and not v["kev"]]
            high_fix = [v for v in vu.get("vulns") or [] if v["sev"] == "HIGH" and v["fixed"] and not v["kev"]]
            if crit_fix:
                issues.append({"key": "v:critical", "src": "vuln", "lv": "warn", "title": "严重漏洞（有修复版本）",
                               "detail": "%d 个，涉及 %s" % (len(crit_fix), "、".join(sorted({v["pkg"] for v in crit_fix})[:8])),
                               "advice": "按维护窗口升级相关软件包，升级后重启相关服务并复查。"})
            if high_fix:
                issues.append({"key": "v:high", "src": "vuln", "lv": "info", "title": "高危漏洞（有修复版本）",
                               "detail": "%d 个" % len(high_fix), "advice": "随常规更新一并处理。"})
            if vu.get("eosl"):
                issues.append({"key": "v:eosl", "src": "vuln", "lv": "info", "title": "漏洞库判定系统已停止支持",
                               "detail": "大量漏洞将不再有官方修复（共 %d 个，%d 个无修复版本）" % (
                                   vu.get("total", 0), vu.get("total", 0) - vu.get("fixable", 0)),
                               "advice": "见“系统生命周期”。"})
    exp = exposure if exposure is not None else (_meta_json(conn, "exposure") or {})
    if asset.startswith("site:"):
        for x in exp.get("sites") or []:
            if "site:%d" % x["id"] == asset:
                for f in x["findings"]:
                    issues.append(dict(f, key="x:" + f["id"], src="exposure"))
    else:
        for h in exp.get("hosts") or []:
            if asset in h.get("servers", []):
                for f in h["findings"]:
                    issues.append(dict(f, key="x:" + f["id"], src="exposure"))
    st = _states(conn, asset)
    for it in issues:
        s = st.get((asset, it["key"]))
        it["state"] = s["state"] if s and s["state"] in ("plan", "accept", "ignore") else ""
        if s and s["state"] == "accept":
            it["state_note"], it["state_by"], it["state_until"], it["state_at"] = s["note"], s["by_user"], s["until"], s["at"]
        elif s and s["state"] == "ignore":
            it["state_note"], it["state_by"], it["state_at"] = s["note"], s["by_user"], s["at"]
        elif s and s["state"] == "plan":
            it["state_by"], it["state_at"] = s["by_user"], s["at"]
    return issues


def score_of(issues):
    # 忽略（ignore）与接受风险一样不参与评分；一旦恢复（删除记录）重新计入
    open_ = [i for i in issues if i["lv"] in ("crit", "warn") and i.get("state") not in ("accept", "ignore")]
    crit = sum(1 for i in open_ if i["lv"] == "crit")
    warn = sum(1 for i in open_ if i["lv"] == "warn")
    return max(0, 100 - 20 * crit - 6 * min(warn, 10) - max(0, warn - 10)), crit, warn


def after_scan(asset):
    """Record today's score and mark planned fixes that no longer show up as fixed."""
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        issues = asset_issues(conn, asset)
        sc, crit, warn = score_of(issues)
        day = time.strftime("%Y-%m-%d")
        conn.execute("INSERT OR REPLACE INTO sec_history(asset, day, score, crit, warn) VALUES(?,?,?,?,?)",
                     (asset, day, sc, crit, warn))
        live = {i["key"] for i in issues if i["lv"] in ("crit", "warn")}
        now = int(time.time())
        for r in conn.execute("SELECT key FROM sec_state WHERE asset=? AND state='plan' AND at<=?", (asset, now)).fetchall():
            if r["key"] not in live and _covered(conn, asset, r["key"]):
                conn.execute("UPDATE sec_state SET state='fixed', at=? WHERE asset=? AND key=?", (now, asset, r["key"]))
        conn.commit()
    finally:
        conn.close()


def _covered(conn, asset, key):
    """Only call a planned item fixed when the scan that produces it actually ran successfully."""
    src = {"b": "baseline:", "l": "lynis:", "v": "vuln:"}.get(key[:1])
    if src:
        res = _meta_json(conn, src + asset)
        return bool(res and res.get("ok"))
    return bool(_meta_json(conn, "exposure"))


def _ignore_log(conn, asset, key, action, note, title, user, now=None):
    conn.execute("INSERT INTO sec_ignore_log(asset, key, title, action, note, by_user, at) VALUES(?,?,?,?,?,?,?)",
                 (asset, key, str(title or key)[:200], action, str(note or "")[:500], user, int(now or time.time())))


def set_state(asset, key, state, note, user, title="", days=0):
    if state not in ("", "plan", "accept", "ignore"):
        raise mdb.ValidationError("未知的处置状态")
    note = str(note or "").strip()[:500]
    if state == "accept" and len(note) < 4:
        raise mdb.ValidationError("接受风险须填写理由（至少 4 个字）")
    now = int(time.time())
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        if not state:
            prev = conn.execute("SELECT * FROM sec_state WHERE asset=? AND key=?", (asset, key)).fetchone()
            conn.execute("DELETE FROM sec_state WHERE asset=? AND key=?", (asset, key))
            if prev and prev["state"] == "ignore":                    # 恢复忽略：保留操作记录，重新参与评分
                _ignore_log(conn, asset, key, "restore", prev["note"], prev["title"] or title, user, now)
        else:
            until = int(now + int(days) * DAY) if state == "accept" and days else 0
            conn.execute("INSERT OR REPLACE INTO sec_state(asset, key, state, note, title, by_user, at, until) "
                         "VALUES(?,?,?,?,?,?,?,?)", (asset, key, state, note, str(title)[:200], user, now, until))
            if state == "ignore":
                _ignore_log(conn, asset, key, "ignore", note, title, user, now)
        conn.commit()
    finally:
        conn.close()
    after_scan(asset)


def assets(conn):
    """All scannable assets with their state for the security page."""
    ensure_schema(conn)
    exp = _meta_json(conn, "exposure") or {}
    out = []
    for s in mdb.list_servers(conn, enabled_only=True):
        if s["conn_type"] not in baseline.SUPPORTED:
            continue
        issues = asset_issues(conn, s["id"], exposure=exp)
        sc, crit, warn = score_of(issues)
        b = baseline.last(conn, s["id"]) or {}
        ly = _meta_json(conn, "lynis:" + s["id"]) or {}
        vu = _meta_json(conn, "vuln:" + s["id"]) or {}
        out.append({"id": s["id"], "name": s["name"], "kind": s["conn_type"], "group_id": s.get("group_id"),
                    "score": sc, "crit": crit, "warn": warn,
                    "plan": sum(1 for i in issues if i.get("state") == "plan"),
                    "accepted": sum(1 for i in issues if i.get("state") == "accept"),
                    "ignored": sum(1 for i in issues if i.get("state") == "ignore"),
                    "baseline": {"ts": b.get("ts"), "ok": b.get("ok"), "error": b.get("error", "")} if b else None,
                    "lynis": {"ts": ly.get("ts"), "ok": ly.get("ok"), "error": ly.get("error", ""), "index": ly.get("index"),
                              "warnings": len(ly.get("warnings") or [])} if ly else None,
                    "vuln": {"ts": vu.get("ts"), "ok": vu.get("ok"), "error": vu.get("error", ""), "counts": vu.get("counts"), "eosl": vu.get("eosl"),
                             "kev": vu.get("kev"), "total": vu.get("total"), "fixable": vu.get("fixable")} if vu else None})
    for r in conn.execute("SELECT id, name, url, group_id FROM sites WHERE enabled=1"):
        aid = "site:%d" % r["id"]
        issues = asset_issues(conn, aid, exposure=exp)
        sc, crit, warn = score_of(issues)
        out.append({"id": aid, "name": r["name"], "kind": "site", "url": r["url"], "group_id": r["group_id"],
                    "score": sc, "crit": crit, "warn": warn,
                    "plan": sum(1 for i in issues if i.get("state") == "plan"),
                    "accepted": sum(1 for i in issues if i.get("state") == "accept"),
                    "ignored": sum(1 for i in issues if i.get("state") == "ignore")})
    return out


def history(conn, asset, days=60):
    ensure_schema(conn)
    since = time.strftime("%Y-%m-%d", time.localtime(time.time() - days * DAY))
    return [dict(r) for r in conn.execute("SELECT day, score, crit, warn FROM sec_history WHERE asset=? AND day>=? "
                                          "ORDER BY day", (asset, since))]


def fixed_log(conn, asset=None, limit=50):
    ensure_schema(conn)
    q = "SELECT asset, key, title, by_user, at FROM sec_state WHERE state='fixed'" + (" AND asset=?" if asset else "")
    return [dict(r) for r in conn.execute(q + " ORDER BY at DESC LIMIT %d" % limit, (asset,) if asset else ())]


def decisions(conn):
    ensure_schema(conn)
    now = time.time()
    return [dict(r) for r in conn.execute("SELECT asset, key, state, note, title, by_user, at, until FROM sec_state "
                                          "WHERE state IN ('plan','accept') ORDER BY at DESC LIMIT 300")
            if not (r["state"] == "accept" and r["until"] and r["until"] < now)]


def ignored(conn, asset=None, limit=500):
    ensure_schema(conn)
    q = ("SELECT asset, key, title, note, by_user, at FROM sec_state WHERE state='ignore'"
         + (" AND asset=?" if asset else "") + " ORDER BY at DESC LIMIT %d" % int(limit))
    return [dict(r) for r in conn.execute(q, (asset,) if asset else ())]


def ignore_log(conn, asset=None, limit=300):
    ensure_schema(conn)
    q = ("SELECT asset, key, title, action, note, by_user, at FROM sec_ignore_log"
         + (" WHERE asset=?" if asset else "") + " ORDER BY id DESC LIMIT %d" % int(limit))
    return [dict(r) for r in conn.execute(q, (asset,) if asset else ())]


def detail(conn, asset):
    ensure_schema(conn)
    exp = _meta_json(conn, "exposure") or {}
    d = {"id": asset, "issues": asset_issues(conn, asset, exposure=exp), "history": history(conn, asset),
         "fixed": fixed_log(conn, asset, 20), "ignore_log": ignore_log(conn, asset, 50)}
    if not asset.startswith("site:"):
        d["baseline"] = baseline.last(conn, asset)
        d["lynis"] = _meta_json(conn, "lynis:" + asset)
        d["oscap"] = _meta_json(conn, "oscap:" + asset)
        d["vuln"] = _meta_json(conn, "vuln:" + asset)
        d["exposure"] = [h for h in exp.get("hosts") or [] if asset in h.get("servers", [])]
    else:
        d["exposure"] = [x for x in exp.get("sites") or [] if "site:%d" % x["id"] == asset]
    d["score"] = score_of(d["issues"])[0]
    return d


def vuln_summary(conn, limit=300):
    """CVEs across all servers: one row per CVE with the servers it affects."""
    rows = {}
    for s in mdb.list_servers(conn, enabled_only=True):
        vu = _meta_json(conn, "vuln:" + s["id"])
        if not vu or not vu.get("ok"):
            continue
        for v in vu.get("vulns") or []:
            r = rows.setdefault(v["id"], {"id": v["id"], "sev": v["sev"], "kev": v["kev"], "ransomware": v.get("ransomware"),
                                          "title": v["title"], "url": v["url"], "pkgs": set(), "servers": [], "fixable": False})
            r["pkgs"].add(v["pkg"])
            if s["id"] not in r["servers"]:
                r["servers"].append(s["id"])
            r["fixable"] = r["fixable"] or bool(v["fixed"])
    out = sorted(rows.values(), key=lambda x: (not x["kev"], SEV_ORDER.get(x["sev"], 9), -len(x["servers"]), x["id"]))
    for r in out:
        r["pkgs"] = sorted(r["pkgs"])[:6]
    return out[:limit], len(out)


# ------------------------------------------------------------------ scheduling (collector thread)
def _in_window(cfg, now=None):
    h = time.localtime(now or time.time()).tm_hour
    return cfg["window_start"] <= h < cfg["window_end"]


def run_due(now=None, force_window=False):
    """Automatic checks by schedule (v2.15.2): baseline / exposure / Lynis / CVE scan, each only inside its own time
    window and frequency, outside blackout dates and maintenance windows, honouring per-server / per-group policy.
    Heavy work stays one server at a time; Lynis and the CVE scan of the same server are never run back to back.
    force_window=True (tests) treats every schedule as open."""
    now = now or time.time()
    conn = mdb.connect()
    try:
        ensure_schema(conn)
        cfg = load_settings(conn)
        if force_window:
            cfg = dict(cfg, schedule={k: dict(v, mode="daily" if v["mode"] != "manual" else "manual", start=0, end=24,
                                              days=secsched.ALL_DAYS) for k, v in cfg["schedule"].items()},
                       blackout=[])
        servers = mdb.list_servers(conn, enabled_only=True)
        policy = secsched.load_policy(conn)
        try:
            groups_by_id = {g["id"]: dict(g) for g in conn.execute("SELECT id, parent_id FROM groups")}
        except Exception:
            groups_by_id = {}
        maint = secsched.maint_targets(conn, now)
        exp = _meta_json(conn, "exposure")
        last = {}
        for s in servers:
            for k in ("lynis", "vuln"):
                last[(k, s["id"])] = _meta_json(conn, "%s:%s" % (k, s["id"]))
            last[("baseline", s["id"])] = baseline.last(conn, s["id"])
        last_db = int(mdb.get_meta(conn, "trivy_db_try") or 0)
        conn.commit()
    finally:
        conn.close()
    done = []
    if cfg["kev_auto"]:
        refresh_kev()
    # baseline: light, several at a time
    due_b = [s for s in servers if s["conn_type"] in baseline.SUPPORTED and
             secsched.due("baseline", s, last.get(("baseline", s["id"])), cfg, policy, groups_by_id, now, maint)]
    if due_b:
        from concurrent.futures import ThreadPoolExecutor as _Pool
        def one(s):
            baseline.run(s)
            after_scan(s["id"])
        with _Pool(max_workers=4) as pool:
            list(pool.map(one, due_b))
        done += ["baseline:" + s["id"] for s in due_b]
    if secsched.due("exposure", None, exp, cfg, policy, groups_by_id, now, set()):
        exposure_run()
        done.append("exposure")
    vuln_open = secsched.slot_open(cfg["schedule"]["vuln"], now) and not secsched.in_blackout(cfg["blackout"], now)
    if vuln_open and cfg["auto_db"] and now - last_db >= DAY:
        _save_meta_raw("trivy_db_try", str(int(now)))
        update_db()
    for s in servers:
        if s["conn_type"] not in ("ssh", "local"):
            continue
        todo = [k for k in ("vuln", "lynis")
                if secsched.due(k, s, last.get((k, s["id"])), cfg, policy, groups_by_id, now, maint)]
        if not todo:
            continue
        kind = todo[0]                                   # one heavy check per server per pass
        other = last.get(("lynis" if kind == "vuln" else "vuln", s["id"])) or {}
        if other.get("ok") and not other.get("error") and not other.get("reused") and \
                now - other.get("ts", 0) < secsched.GAP_SAME_SERVER:
            continue                                     # the other heavy check just ran on this server
        try:
            if kind == "vuln":
                vuln_run(s, force=False)
            else:
                audit_run(s)
            done.append("%s:%s" % (kind, s["id"]))
        except Exception as e:
            _store_failure(kind, s["id"], "%s: %s" % (type(e).__name__, e))
    return done


def schedule_preview(cfg, now=None):
    now = now or time.time()
    return {k: secsched.next_slot(cfg["schedule"][k], cfg["blackout"], now) for k in secsched.KINDS}


def _save_meta_raw(key, value):
    conn = mdb.connect()
    try:
        mdb.set_meta(conn, key, value)
        conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ one entry point for manual / AI rescans
def scan(server_or_site, kind):
    """kind: baseline | lynis | vuln | exposure | all. Returns {kind: short result}."""
    out = {}
    s = server_or_site
    kinds = ["baseline", "lynis", "vuln", "exposure"] if kind == "all" else [kind]
    conn = mdb.connect()
    try:
        cfg = load_settings(conn)
    finally:
        conn.close()
    for k in kinds:
        if k == "baseline" and s:
            r = baseline.run(s)
            after_scan(s["id"])
            out[k] = {"ok": r.get("ok"), "error": r.get("error"), "summary": r.get("summary")}
        elif k == "lynis" and s and s["conn_type"] in ("ssh", "local") and (cfg["lynis"] or kind == "lynis"):
            r = audit_run(s)
            out[k] = {"ok": r.get("ok"), "error": r.get("error"), "index": r.get("index"),
                      "warnings": len(r.get("warnings") or []), "engine": cfg["engines"]["audit"]}
            if r.get("oscap"):
                out[k]["oscap"] = r["oscap"]
        elif k == "vuln" and s and s["conn_type"] in ("ssh", "local"):
            r = vuln_run(s)
            out[k] = {"ok": r.get("ok"), "error": r.get("error"), "counts": r.get("counts"), "kev": r.get("kev")}
        elif k == "exposure":
            r = exposure_run()
            out[k] = {"ok": 1, "hosts": len(r["hosts"]), "sites": len(r["sites"])}
    return out


# ------------------------------------------------------------------ 1.6.5: one run at a time across processes
BUSY = "这项检查正在进行（定时任务或其他操作已在运行），完成后会自动更新结果"
LEASE_TTL = 3600                 # longest a heavy check may hold its lease if the process dies mid-run


def _exclusive(name, fn, *a, **kw):
    """Scheduled checks run in the collector, manual ones in the web console: without a shared lease both could scan
    the same server at once (double load, results overwriting each other)."""
    tok = mdb.try_lease(name, LEASE_TTL)
    if not tok:
        return {"ok": 0, "error": BUSY, "busy": True}
    try:
        return fn(*a, **kw)
    finally:
        mdb.release_lease(name, tok)


def vuln_run(server, force=True):
    return _exclusive("vuln:%s" % server["id"], _vuln_run, server, force=force)


def audit_run(server):
    return _exclusive("lynis:%s" % server["id"], _audit_run, server)


def exposure_run():
    return _exclusive("exposure", _exposure_run)


def update_db():
    return _exclusive("trivy_db", _update_db)
