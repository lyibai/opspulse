#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""下载 macOS 版独立 Python（python-build-standalone，PSF 许可），供 Mac 上没有可用 Python 时安装 Agent。

在平台服务器上运行一次（需要能访问 github.com；不能访问时在别的电脑下载后用 --from-dir 导入）：
    python3 tools/fetch_agent_python.py
    python3 tools/fetch_agent_python.py --from-dir /path/to/downloads     # 离线导入

文件放到数据库同目录的 agent-runtime/ 下（可用 --dir 指定），平台在
/agent/python/macos-arm64.tar.gz 与 /agent/python/macos-x86_64.tar.gz 提供下载，
安装脚本在 Mac 上找不到 Python 3.6 及以上时自动使用。

每个文件都按发布页的 SHA256SUMS 校验，校验不通过不写入。
"""
import argparse
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request

REPO = "astral-sh/python-build-standalone"
ARCHES = {"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}
UA = {"User-Agent": "agent-runtime-fetch", "Accept": "application/vnd.github+json"}


def default_dir():
    db = os.environ.get("MONITOR_DB") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "monitor.db")
    return os.path.join(os.path.dirname(os.path.abspath(db)), "agent-runtime")


def get(url, timeout=60):
    h = dict(UA)
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok and url.startswith("https://api.github.com/"):       # 可选：避免匿名访问的频率限制
        h["Authorization"] = "Bearer " + tok
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def version_key(name):
    m = re.match(r"cpython-(\d+)\.(\d+)\.(\d+)\+", name)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def pick_assets(assets, minor):
    """每个架构选该小版本的最新补丁版，优先 install_only_stripped。"""
    out = {}
    for arch, triple in ARCHES.items():
        best = None
        for kind in ("install_only_stripped", "install_only"):
            pat = re.compile(r"^cpython-%s\.\d+\+\d+-%s-%s\.tar\.gz$" % (re.escape(minor), re.escape(triple), kind))
            cands = [a for a in assets if pat.match(a["name"])]
            if cands:
                best = max(cands, key=lambda a: version_key(a["name"]))
                break
        if best:
            out[arch] = best
    return out


def parse_sums(text):
    sums = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and re.match(r"^[0-9a-f]{64}$", parts[0]):
            sums[parts[1].lstrip("*")] = parts[0]
    return sums


def check_tar(data):
    """确认是独立 Python 的目录结构：python/bin/python3，并拒绝路径穿越、逃逸链接与特殊文件。"""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        members = t.getmembers()
    names = []
    for m in members:
        n = m.name
        names.append(n)
        if n.startswith("/") or ".." in n.split("/"):
            raise SystemExit("压缩包里有不安全的路径：%s" % n)
        if m.isdev() or m.isfifo():
            raise SystemExit("压缩包里有不安全的文件类型：%s" % n)
        if m.issym() or m.islnk():
            target = m.linkname or ""
            if target.startswith("/"):
                raise SystemExit("压缩包里有不安全的链接：%s -> %s" % (n, target))
            base = "" if m.islnk() else os.path.dirname(n)
            resolved = os.path.normpath(os.path.join(base, target))
            if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
                raise SystemExit("压缩包里有逃逸目录的链接：%s -> %s" % (n, target))
    if "python/bin/python3" not in names:
        raise SystemExit("压缩包里没有 python/bin/python3，不是预期的独立 Python")


def _write_atomic(path, content, binary=False):
    tmp = path + ".tmp"
    if binary:
        with open(tmp, "wb") as f:
            f.write(content)
    else:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
    os.replace(tmp, path)


def install(target, arch, name, data, sha, tag):
    os.makedirs(target, exist_ok=True)
    base = "python-macos-%s.tar.gz" % arch
    _write_atomic(os.path.join(target, base), data, binary=True)
    _write_atomic(os.path.join(target, base + ".sha256"), sha + "  " + base + "\n", binary=False)
    m = re.match(r"cpython-([\d.]+)\+", name)
    return {"file": base, "source": name, "release": tag, "python": m.group(1) if m else "", "sha256": sha,
            "size": len(data)}


def utf8_stdio():
    """2.52.8: Python 3.6 在没有设置语言环境（C / POSIX，常见于开机服务、精简系统、cron）时标准输出是 ASCII，
    打印中文会 UnicodeEncodeError 直接退出；3.7 起会自动按 UTF-8 处理。这里统一改成 UTF-8，写不出的字符用替代符。
    Windows 保留原编码，只改为不报错。"""
    for name in ("stdout", "stderr"):
        s = getattr(sys, name, None)
        if s is None or not hasattr(s, "buffer"):
            continue
        enc = (getattr(s, "encoding", "") or "").lower().replace("-", "").replace("_", "")
        if enc == "utf8":
            continue
        target_enc = s.encoding if (os.name == "nt" and s.encoding) else "utf-8"
        try:
            if hasattr(s, "reconfigure"):
                s.reconfigure(encoding=target_enc, errors="replace", line_buffering=True)
                continue
            s.flush()
            raw = s.detach()
            setattr(sys, name, io.TextIOWrapper(raw, encoding=target_enc, errors="replace", line_buffering=True))
        except Exception:  # noqa: BLE001
            pass


def main():
    utf8_stdio()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default="", help="保存目录，默认数据库同目录的 agent-runtime/")
    ap.add_argument("--python", default="3.12", help="Python 小版本，默认 3.12")
    ap.add_argument("--tag", default="", help="发布页版本号（日期），默认最新")
    ap.add_argument("--from-dir", dest="from_dir", default="",
                    help="离线导入：目录里放好两个 macOS 压缩包和 SHA256SUMS（从发布页下载）")
    args = ap.parse_args()
    if not re.match(r"^3\.\d{1,2}$", args.python):
        raise SystemExit("--python 写小版本，如 3.12")
    target = args.dir or default_dir()
    staged = []

    if args.from_dir:
        files = os.listdir(args.from_dir)
        if "SHA256SUMS" not in files:
            raise SystemExit("目录里没有 SHA256SUMS（从同一个发布页下载）")
        with open(os.path.join(args.from_dir, "SHA256SUMS"), encoding="utf-8") as f:
            sums = parse_sums(f.read())
        picked = pick_assets([{"name": n} for n in files], args.python)
        for arch, a in sorted(picked.items()):
            with open(os.path.join(args.from_dir, a["name"]), "rb") as f:
                data = f.read()
            sha = hashlib.sha256(data).hexdigest()
            if sums.get(a["name"]) != sha:
                raise SystemExit("校验失败：%s" % a["name"])
            check_tar(data)
            tag = a["name"].split("+")[1].split("-")[0]
            staged.append((arch, a["name"], data, sha, tag))
    else:
        rel_url = "https://api.github.com/repos/%s/releases/%s" % (REPO, ("tags/" + args.tag) if args.tag else "latest")
        rel = json.loads(get(rel_url).decode("utf-8"))
        tag = rel.get("tag_name") or ""
        assets = rel.get("assets") or []
        picked = pick_assets(assets, args.python)
        sums_asset = [a for a in assets if a["name"] == "SHA256SUMS"]
        if not picked or not sums_asset:
            raise SystemExit("发布页 %s 里没有找到 Python %s 的 macOS 文件或 SHA256SUMS" % (tag, args.python))
        sums = parse_sums(get(sums_asset[0]["browser_download_url"]).decode("utf-8"))
        for arch, a in sorted(picked.items()):
            print("下载 %s（%.1f MB）…" % (a["name"], a.get("size", 0) / 1048576.0), flush=True)
            data = get(a["browser_download_url"], timeout=600)
            sha = hashlib.sha256(data).hexdigest()
            if sums.get(a["name"]) != sha:
                raise SystemExit("校验失败：%s（下载内容与发布页 SHA256SUMS 不一致）" % a["name"])
            check_tar(data)
            staged.append((arch, a["name"], data, sha, tag))

    have_arches = {x[0] for x in staged}
    missing = [a for a in ARCHES if a not in have_arches]
    if missing:
        raise SystemExit("缺少架构：%s" % ", ".join(missing))
    meta = {}
    for arch, name, data, sha, tag in staged:
        meta[arch] = install(target, arch, name, data, sha, tag)
    _write_atomic(os.path.join(target, "python-macos.json"), json.dumps(meta, ensure_ascii=False, indent=2), binary=False)
    for arch, m in sorted(meta.items()):
        print("已就绪 %-7s Python %s（%s，sha256 %s…）" % (arch, m["python"], m["release"], m["sha256"][:12]))
    print("保存在 %s" % target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
