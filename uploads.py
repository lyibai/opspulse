"""File upload to servers (v2.7).

Flow:
  1. create   - administrator picks a file, one or more servers and a directory; the name, directory and size are
                validated, targets are pre-checked over SSH (exists? writable?), a staging file is reserved on the
                monitoring server.
  2. chunks   - the browser sends the file in pieces of CHUNK bytes (below Nginx's default 1 MB body limit, so no
                Nginx change is needed); each piece is appended at its offset (retries are idempotent).
  3. finish   - size is checked, SHA-256 computed, then a background thread pushes the file to every target over SSH
                (stdin → temp file → optional backup of the old file → chmod → rename) and compares the remote SHA-256.
Staged files are deleted once every target succeeded, on cancel, or 24 h after the last activity.
Standard library only, Python 3.6 compatible.
"""
import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import subprocess
import threading
import time

import monitor_db as mdb

CHUNK = 896 * 1024
MAX_SIZE = int(os.environ.get("MONITOR_UPLOAD_MAX_MB") or 2048) * 1024 * 1024
FREE_MARGIN = 512 * 1024 * 1024           # keep this much free on the monitoring server
MAX_TARGETS = 20
MAX_ACTIVE = 3                            # uploads in progress at the same time
STAGE_TTL = 24 * 3600
DEFAULT_DIR = "/root/uploads"
STAGE_DIR = os.path.join(os.environ.get("MONITOR_TMP") or "/tmp", "monitor-uploads")

# directories that must be changed through the terminal / change control, not by dropping files in
DENY_PREFIX = ("/proc", "/sys", "/dev", "/boot", "/etc", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin",
               "/usr/lib", "/usr/lib64", "/usr/libexec", "/var/lib", "/run", "/var/run")
RE_NAME_BAD = re.compile(r"[/\\\x00-\x1f\x7f]")

_lock = threading.Lock()
_file_locks = {}


def _flock(uid):
    with _lock:
        return _file_locks.setdefault(uid, threading.Lock())


def clean_name(name):
    name = str(name or "").strip()
    if not name or name in (".", "..") or RE_NAME_BAD.search(name) or len(name.encode("utf-8")) > 200:
        raise mdb.ValidationError("文件名无效（不能含 / \\ 或控制字符，最长 200 字节）")
    if name.startswith("-"):
        raise mdb.ValidationError("文件名不能以 - 开头")
    return name


def clean_dir(d):
    """Absolute path or ~/... (home of the server's login account). Returns the normalised path."""
    d = str(d or "").strip() or DEFAULT_DIR
    if re.search(r"[\\\x00-\x1f\x7f]", d) or len(d) > 300:
        raise mdb.ValidationError("目录无效")
    home = d == "~" or d.startswith("~/")
    if not home and not d.startswith("/"):
        raise mdb.ValidationError("目录须为绝对路径（如 /root/uploads）或 ~/ 开头")
    rest = d[1:] if home else d
    if any(p == ".." for p in rest.split("/")):
        raise mdb.ValidationError("目录不能包含 ..")
    norm = posixpath.normpath("/" + rest.lstrip("/"))
    if not home:
        if norm == "/":
            raise mdb.ValidationError("不能上传到根目录 /")
        for p in DENY_PREFIX:
            if norm == p or norm.startswith(p + "/"):
                raise mdb.ValidationError("不允许上传到系统目录 %s（请用终端按变更流程操作）" % p)
    if "/.ssh/" in norm + "/":
        raise mdb.ValidationError("不允许上传到 .ssh 目录")
    return ("~" + norm if norm != "/" else "~") if home else norm


def _dir_expr(d):
    """Shell expression for the directory (quotes everything except $HOME)."""
    if d == "~":
        return '"$HOME"'
    if d.startswith("~/"):
        return '"$HOME"/' + shlex.quote(d[2:])
    return shlex.quote(d)


def _argv(server, script):
    if server["conn_type"] == "local":
        return ["/bin/bash", "-c", script]
    return mdb.ssh_cmd(server, "/bin/bash -c " + shlex.quote(script))


def precheck(server, d, name):
    """Returns (status, message): status in ok / exists / error."""
    script = ("D=%s; F=%s; P=\"$D/$F\"\n"
              "if [ -d \"$P\" ]; then echo ISDIR; exit 0; fi\n"
              "if [ -e \"$P\" ]; then echo EXISTS; fi\n"
              "T=\"$D\"; while [ ! -e \"$T\" ]; do T=$(dirname \"$T\"); done\n"
              "if [ -w \"$T\" ]; then echo WRITABLE; else echo READONLY; fi\n") % (_dir_expr(d), shlex.quote(name))
    rc, out, err = mdb.run(_argv(server, script), timeout=25)
    if rc != 0:
        return "error", mdb.explain_ssh_error(err) or (err.strip()[:200] or "rc=%s" % rc)
    if "ISDIR" in out:
        return "error", "目标是一个目录"
    if "READONLY" in out:
        return "error", "登录账号对该目录没有写权限"
    return ("exists" if "EXISTS" in out else "ok"), ""


PUSH = r"""set -e
umask 022
D=%(dir)s; F=%(name)s; P="$D/$F"; OW=%(ow)d
mkdir -p "$D"
if [ -e "$P" ] && [ "$OW" != 1 ]; then echo "UPLOAD_EXISTS" >&2; exit 17; fi
T="$D/.$F.uploading.$$"
trap 'rm -f "$T"' EXIT
cat > "$T"
B=""
if [ -e "$P" ]; then B="$P.bak.$(date +%%Y%%m%%d%%H%%M%%S)"; cp -p "$P" "$B"; fi
chmod %(mode)s "$T"
mv -f "$T" "$P"
H=$( (sha256sum "$P" 2>/dev/null || shasum -a 256 "$P") | cut -d' ' -f1)
echo "SHA=$H"
echo "PATH=$P"
echo "BAK=$B"
"""


def push(server, staged, d, name, overwrite, mode, size):
    script = PUSH % {"dir": _dir_expr(d), "name": shlex.quote(name), "ow": 1 if overwrite else 0, "mode": mode}
    timeout = 120 + size // (256 * 1024)                     # allow ~256 KB/s
    with open(staged, "rb") as f:
        p = subprocess.Popen(_argv(server, script), stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
            return False, "传输超时（%d 秒）" % timeout, {}
    out, err = out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    info = dict(l.split("=", 1) for l in out.splitlines() if "=" in l and l.split("=", 1)[0] in ("SHA", "PATH", "BAK"))
    if p.returncode == 17 or "UPLOAD_EXISTS" in err:
        return False, "目标文件已存在（勾选“覆盖”可替换，原文件会自动备份）", info
    if p.returncode != 0:
        return False, mdb.explain_ssh_error(err) or (err.strip()[-300:] or "rc=%s" % p.returncode), info
    return True, "", info


# ------------------------------------------------------------------ records
def _staged(uid):
    return os.path.join(STAGE_DIR, uid + ".part")


def _row(conn, uid):
    r = conn.execute("SELECT * FROM uploads WHERE id=?", (uid,)).fetchone()
    return dict(r) if r else None


def public(conn, u):
    t = [dict(r) for r in conn.execute("SELECT * FROM upload_targets WHERE upload_id=? ORDER BY id", (u["id"],))]
    names = {s["id"]: s["name"] for s in mdb.list_servers(conn)}
    for x in t:
        x["server_name"] = names.get(x["server_id"], x["server_id"])
    out = {k: u[k] for k in ("id", "username", "filename", "size", "received", "sha256", "dir", "overwrite", "mode",
                             "status", "created_at", "updated_at")}
    out["targets"] = t
    out["staged"] = os.path.exists(_staged(u["id"]))
    return out


def recent(conn, limit=50):
    return [public(conn, dict(r)) for r in conn.execute("SELECT * FROM uploads ORDER BY created_at DESC LIMIT ?", (limit,))]


def create(conn, username, data):
    name = clean_name(data.get("filename"))
    d = clean_dir(data.get("dir"))
    try:
        size = int(data.get("size"))
    except (TypeError, ValueError):
        raise mdb.ValidationError("文件大小无效")
    if size <= 0:
        raise mdb.ValidationError("不能上传空文件")
    if size > MAX_SIZE:
        raise mdb.ValidationError("文件过大：单个文件最多 %d MB" % (MAX_SIZE // 1048576))
    ids = data.get("targets") or []
    if not isinstance(ids, list) or not ids or len(ids) > MAX_TARGETS:
        raise mdb.ValidationError("请选择 1–%d 台目标服务器" % MAX_TARGETS)
    servers = []
    for sid in dict.fromkeys(str(x) for x in ids):
        s = mdb.get_server(conn, sid)
        if not s or not s["enabled"]:
            raise mdb.ValidationError("服务器不存在或已停用：%s" % sid)
        if s["conn_type"] not in ("ssh", "local"):
            raise mdb.ValidationError("%s 不是 Linux 服务器，暂不支持上传" % s["name"])
        servers.append(s)
    active = conn.execute("SELECT COUNT(*) FROM uploads WHERE status IN ('uploading','transferring')").fetchone()[0]
    if active >= MAX_ACTIVE:
        raise mdb.ValidationError("同时进行的上传已达 %d 个，请稍后再试" % MAX_ACTIVE)
    os.makedirs(STAGE_DIR, mode=0o700, exist_ok=True)
    reserved = sum(r[0] - r[1] for r in conn.execute(
        "SELECT size, received FROM uploads WHERE status='uploading'"))
    if shutil.disk_usage(STAGE_DIR).free < size + reserved + FREE_MARGIN:
        raise mdb.ValidationError("监控服务器磁盘空间不足，无法暂存该文件")
    overwrite = bool(data.get("overwrite"))
    mode = "755" if data.get("exec") else "644"
    # pre-check targets in parallel so a big upload is not wasted
    res = {}

    def chk(s):
        try:
            res[s["id"]] = precheck(s, d, name)
        except Exception as e:
            res[s["id"]] = ("error", type(e).__name__)
    ths = [threading.Thread(target=chk, args=(s,)) for s in servers]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    problems = []
    for s in servers:
        st, msg = res.get(s["id"], ("error", ""))
        if st == "error":
            problems.append("%s：%s" % (s["name"], msg))
        elif st == "exists" and not overwrite:
            problems.append("%s：目标文件已存在（勾选“覆盖”可替换，原文件会自动备份）" % s["name"])
    if problems:
        raise mdb.ValidationError("；".join(problems))
    uid = secrets.token_hex(8)
    now = int(time.time())
    with open(_staged(uid), "wb"):
        pass
    os.chmod(_staged(uid), 0o600)
    conn.execute("INSERT INTO uploads(id, username, filename, size, received, sha256, dir, overwrite, mode, status, "
                 "created_at, updated_at) VALUES(?,?,?,?,0,'',?,?,?,'uploading',?,?)",
                 (uid, username, name, size, d, 1 if overwrite else 0, mode, now, now))
    for s in servers:
        conn.execute("INSERT INTO upload_targets(upload_id, server_id, status, message) VALUES(?,?,'waiting','')",
                     (uid, s["id"]))
    conn.commit()
    return {"id": uid, "chunk": CHUNK, "existing": [s["id"] for s in servers if res[s["id"]][0] == "exists"]}


def write_chunk(uid, offset, body):
    """Append one piece at `offset`. Returns bytes received so far."""
    with _flock(uid):
        conn = mdb.connect()
        try:
            u = _row(conn, uid)
            if not u or u["status"] != "uploading":
                raise mdb.ValidationError("上传不存在或已结束")
            if offset > u["received"]:
                raise mdb.ValidationError("分片顺序错误（期望位置 %d）" % u["received"])
            end = offset + len(body)
            if end > u["size"]:
                raise mdb.ValidationError("数据超出声明的文件大小")
            if end > u["received"]:                         # offset < received: retried piece, only the new tail
                with open(_staged(uid), "r+b") as f:
                    f.seek(offset)
                    f.write(body)
                conn.execute("UPDATE uploads SET received=?, updated_at=? WHERE id=?", (end, int(time.time()), uid))
                conn.commit()
                return end
            return u["received"]
        finally:
            conn.close()


def finish(uid, audit):
    with _flock(uid):
        conn = mdb.connect()
        try:
            u = _row(conn, uid)
            if not u or u["status"] != "uploading":
                raise mdb.ValidationError("上传不存在或已结束")
            path = _staged(uid)
            if u["received"] != u["size"] or os.path.getsize(path) != u["size"]:
                raise mdb.ValidationError("文件未完整上传（已收到 %d / %d 字节）" % (u["received"], u["size"]))
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(block)
            conn.execute("UPDATE uploads SET sha256=?, status='transferring', updated_at=? WHERE id=?",
                         (h.hexdigest(), int(time.time()), uid))
            conn.commit()
        finally:
            conn.close()
    threading.Thread(target=_transfer, args=(uid, None, audit), daemon=True).start()
    return h.hexdigest()


def retry(uid, audit):
    conn = mdb.connect()
    try:
        u = _row(conn, uid)
        if not u or u["status"] not in ("failed", "partial"):
            raise mdb.ValidationError("只有失败的上传可以重试")
        if not os.path.exists(_staged(uid)):
            raise mdb.ValidationError("暂存文件已清理（超过 24 小时），请重新上传")
        ids = [r[0] for r in conn.execute("SELECT server_id FROM upload_targets WHERE upload_id=? AND status='failed'",
                                          (uid,))]
        conn.execute("UPDATE upload_targets SET status='waiting', message='' WHERE upload_id=? AND status='failed'", (uid,))
        conn.execute("UPDATE uploads SET status='transferring', updated_at=? WHERE id=?", (int(time.time()), uid))
        conn.commit()
    finally:
        conn.close()
    threading.Thread(target=_transfer, args=(uid, ids, audit), daemon=True).start()


def cancel(uid):
    conn = mdb.connect()
    try:
        u = _row(conn, uid)
        if not u or u["status"] not in ("uploading", "failed", "partial"):
            raise mdb.ValidationError("该上传无法取消")
        conn.execute("UPDATE uploads SET status='cancelled', updated_at=? WHERE id=?", (int(time.time()), uid))
        conn.execute("UPDATE upload_targets SET status='cancelled' WHERE upload_id=? AND status IN ('waiting','failed')",
                     (uid,))
        conn.commit()
    finally:
        conn.close()
    _drop(uid)
    return u


def _drop(uid):
    try:
        os.remove(_staged(uid))
    except OSError:
        pass
    with _lock:
        _file_locks.pop(uid, None)


def _transfer(uid, only, audit):
    conn = mdb.connect()
    try:
        u = _row(conn, uid)
        rows = [dict(r) for r in conn.execute("SELECT * FROM upload_targets WHERE upload_id=? AND status='waiting'",
                                              (uid,))]
        if only is not None:
            rows = [r for r in rows if r["server_id"] in only]
    finally:
        conn.close()

    def one(t):
        c = mdb.connect()
        try:
            s = mdb.get_server(c, t["server_id"])
            c.execute("UPDATE upload_targets SET status='running', started_at=? WHERE id=?", (int(time.time()), t["id"]))
            c.commit()
            if not s or not s["enabled"]:
                ok, msg, info = False, "服务器不存在或已停用", {}
            else:
                try:
                    ok, msg, info = push(s, _staged(uid), u["dir"], u["filename"], u["overwrite"], u["mode"], u["size"])
                except Exception as e:
                    ok, msg, info = False, "内部错误：%s" % type(e).__name__, {}
            if ok and info.get("SHA") != u["sha256"]:
                ok, msg = False, "校验失败：目标文件 SHA-256 不一致（%s）" % (info.get("SHA") or "无法计算")
            c.execute("UPDATE upload_targets SET status=?, message=?, path=?, backup=?, finished_at=? WHERE id=?",
                      ("done" if ok else "failed", msg, info.get("PATH", ""), info.get("BAK", ""), int(time.time()),
                       t["id"]))
            c.commit()
        finally:
            c.close()
        audit("upload_done" if ok else "upload_failed", t["server_id"],
              "%s → %s%s" % (u["filename"], info.get("PATH") or u["dir"],
                             ("（原文件备份为 %s）" % info["BAK"]) if ok and info.get("BAK") else ("" if ok else "：" + msg)))

    sem = threading.Semaphore(4)

    def guarded(t):
        with sem:
            one(t)
    ths = [threading.Thread(target=guarded, args=(t,)) for t in rows]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    conn = mdb.connect()
    try:
        st = [r[0] for r in conn.execute("SELECT status FROM upload_targets WHERE upload_id=?", (uid,))]
        final = "done" if all(x == "done" for x in st) else ("failed" if not any(x == "done" for x in st) else "partial")
        conn.execute("UPDATE uploads SET status=?, updated_at=? WHERE id=?", (final, int(time.time()), uid))
        conn.commit()
    finally:
        conn.close()
    if final == "done":
        _drop(uid)


def cleanup(now=None):
    """Delete staged files of uploads idle for 24 h (failed / abandoned); mark abandoned uploads."""
    now = now or time.time()
    conn = mdb.connect()
    try:
        rows = conn.execute("SELECT id, status FROM uploads WHERE updated_at < ? AND status IN "
                            "('uploading','failed','partial')", (int(now - STAGE_TTL),)).fetchall()
        for r in rows:
            if r["status"] == "uploading":
                conn.execute("UPDATE uploads SET status='cancelled' WHERE id=?", (r["id"],))
                conn.execute("UPDATE upload_targets SET status='cancelled' WHERE upload_id=? AND status='waiting'",
                             (r["id"],))
            _drop(r["id"])
        conn.commit()
    finally:
        conn.close()
    if os.path.isdir(STAGE_DIR):                   # orphans (e.g. database restored from backup)
        conn = mdb.connect()
        try:
            known = {r[0] for r in conn.execute("SELECT id FROM uploads WHERE status IN ('uploading','failed','partial',"
                                                "'transferring')")}
        finally:
            conn.close()
        with _lock:                                # 2.51.2：不再进行中的上传不保留锁对象
            for k in [k for k, v in _file_locks.items() if k not in known and not v.locked()]:
                _file_locks.pop(k, None)
        for f in os.listdir(STAGE_DIR):
            uid = f[:-5] if f.endswith(".part") else f
            p = os.path.join(STAGE_DIR, f)
            if uid not in known and now - os.path.getmtime(p) > 3600:
                try:
                    os.remove(p)
                except OSError:
                    pass


def reset_stale(conn):
    """After a restart no transfer thread is alive."""
    conn.execute("UPDATE upload_targets SET status='failed', message='服务已重启，传输被中断，可重试' "
                 "WHERE status IN ('running','waiting') AND upload_id IN (SELECT id FROM uploads WHERE status='transferring')")
    conn.execute("UPDATE uploads SET status=CASE WHEN EXISTS(SELECT 1 FROM upload_targets t WHERE t.upload_id=uploads.id "
                 "AND t.status='done') THEN 'partial' ELSE 'failed' END WHERE status='transferring'")
    conn.commit()
