#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""1.12 制作离线升级包（厂商 / 运维自建包都用它）。

用法
    python3 tools/build_upgrade.py --version 1.12.0 --key /path/to/signing-key.pem \
        --notes "本次修复……" [--line community] [--out dist]

产出
    dist/monitor-<version>.tar.gz      上传到“系统设置 → 系统升级”
    dist/monitor-<version>.tar.gz.sha256

签名
    用 RSA 私钥对 manifest.json 做 SHA-256 签名（openssl dgst -sha256 -sign）。
    平台内置的是配套公钥；自建包需要把公钥放到 /etc/opspulse/upgrade-pub.pem，
    或在“系统升级 → 允许未签名包”中明确打开（仅建议在受控环境使用）。
"""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INCLUDE_DIRS = ("static", "i18n", "tools", "integrations", "clouds", "agent", "skills", "docs")
INCLUDE_FILES = ("deploy/requirements-otlp.txt", "deploy/monitor-otlp-grpc.service")
EXCLUDE = ("__pycache__", ".pyc", ".git", "monitor.db", ".db", ".sqlite", ".log")


def collect():
    files = [os.path.join(ROOT, name) for name in INCLUDE_FILES if os.path.isfile(os.path.join(ROOT, name))]
    for name in sorted(os.listdir(ROOT)):
        p = os.path.join(ROOT, name)
        if os.path.isfile(p) and name.endswith(".py"):
            files.append(p)
    for d in INCLUDE_DIRS:
        base = os.path.join(ROOT, d)
        if not os.path.isdir(base):
            continue
        for cur, dirs, names in os.walk(base):
            dirs[:] = sorted(x for x in dirs if x not in EXCLUDE)
            for n in sorted(names):
                if any(x in n for x in EXCLUDE) or n.endswith(".pyc"):
                    continue
                files.append(os.path.join(cur, n))
    return files


def main():
    ap = argparse.ArgumentParser(description="制作离线升级包")
    ap.add_argument("--version", required=True, help="包版本号，例如 1.12.0")
    ap.add_argument("--key", required=True, help="RSA 私钥文件（PEM）")
    ap.add_argument("--line", default="opspulse", help="产品线：community / any / 其他（需与平台一致）")
    ap.add_argument("--notes", default="", help="更新说明（显示在升级页面）")
    ap.add_argument("--min-from", default="2.0.0", help="最低可升级版本")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"), help="输出目录")
    ap.add_argument("--feed", action="store_true", help="同时生成在线升级用的 latest.json（含签名）")
    ap.add_argument("--base-url", default="", help="--feed 时的下载根地址，如 https://dl.example.com/monitor")
    args = ap.parse_args()

    ver_file = os.path.join(ROOT, "monitor_db.py")
    with open(ver_file, encoding="utf-8") as f:
        m = re.search(r'VERSION = "([^"]+)"', f.read())
    if not m or m.group(1) != args.version:
        sys.exit("版本不一致：monitor_db.py 是 %s，--version 是 %s" % (m.group(1) if m else "?", args.version))
    if not os.path.isfile(args.key):
        sys.exit("找不到私钥：%s" % args.key)

    entries = []
    data = {}
    for p in collect():
        rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
        with open(p, "rb") as f:
            blob = f.read()
        data[rel] = blob
        entries.append({"path": rel, "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)})
    for need in ("webapp.py", "monitor_db.py", "static/index.html"):
        if need not in data:
            sys.exit("源码树不完整，缺少 %s" % need)

    manifest = {"format": 1, "version": args.version, "line": args.line,
                "min_from": args.min_from, "created_at": int(time.time()),
                "notes": args.notes, "files": entries}
    mbytes = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")

    os.makedirs(args.out, exist_ok=True)
    tmpdir = os.path.join(args.out, ".sign-%d" % os.getpid())
    os.makedirs(tmpdir, exist_ok=True)
    mpath = os.path.join(tmpdir, "manifest.json")
    spath = os.path.join(tmpdir, "manifest.sig")
    with open(mpath, "wb") as f:
        f.write(mbytes)
    r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", args.key, "-out", spath, mpath],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        sys.exit("签名失败：%s" % r.stderr.decode("utf-8", "replace")[:300])
    with open(spath, "rb") as f:
        sig = f.read()

    name = "monitor-%s.tar.gz" % args.version
    out = os.path.join(args.out, name)
    with tarfile.open(out, "w:gz") as tf:
        for fname, blob in (("manifest.json", mbytes), ("manifest.sig", sig)):
            ti = tarfile.TarInfo(fname)
            ti.size, ti.mtime, ti.mode = len(blob), int(time.time()), 0o644
            tf.addfile(ti, io.BytesIO(blob))
        for rel in sorted(data):
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mtime, ti.mode = len(data[rel]), int(time.time()), 0o644
            tf.addfile(ti, io.BytesIO(data[rel]))
    digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
    with open(out + ".sha256", "w") as f:
        f.write("%s  %s\n" % (digest, name))
    if args.feed:
        if not args.base_url:
            sys.exit("--feed 需要同时给出 --base-url（包的下载根地址）")
        rel = {"version": args.version, "url": args.base_url.rstrip("/") + "/" + name,
               "sha256": digest, "line": args.line, "notes": args.notes}
        payload = json.dumps(rel, ensure_ascii=False, sort_keys=True).encode("utf-8")
        fp = os.path.join(args.out, "latest.payload.json")
        with open(fp, "wb") as f:
            f.write(payload)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", args.key, "-out", fp + ".sig", fp],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            sys.exit("latest.json 签名失败：%s" % r.stderr.decode("utf-8", "replace")[:300])
        with open(fp + ".sig", "rb") as f:
            sig = base64.b64encode(f.read()).decode()
        feed = dict(rel, sig=sig)
        feed_path = os.path.join(args.out, "latest.json")
        with open(feed_path, "w", encoding="utf-8") as f:
            json.dump(feed, f, ensure_ascii=False, indent=2)
        os.unlink(fp)
        os.unlink(fp + ".sig")
        print("在线升级信息：%s（与包一起上传到 base-url 目录）" % feed_path)
    for p in (mpath, spath):
        os.unlink(p)
    os.rmdir(tmpdir)
    print("已生成：%s（%d 个文件，%.1f MB）" % (out, len(entries), os.path.getsize(out) / 1048576.0))
    print("sha256：%s" % digest)
    print("上传位置：控制台 → 系统设置 → 系统升级 → 上传升级包")


if __name__ == "__main__":
    main()
