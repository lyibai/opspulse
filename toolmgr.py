#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
可选运行依赖的安装 / 卸载（管理后台“工具与设置”与自定义报表页面调用）。

  * reportlab  — 服务端 PDF 报表导出（安装到运行本服务的 Python）
  * pdftotext  — AI 附件 PDF 文字提取（系统包 poppler-utils）

安全工具（Lynis / Trivy / Grype / Nmap / OpenSCAP）的编排在 secscan.py 与 scan_node.py；
这里提供它们共用的包管理器调用、GitHub 最新版本解析与下载辅助函数。
所有命令参数都由本模块固定构造，不拼接用户输入；返回结果给后台任务线程记入 meta。
"""
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pdfreport

UA = "monitor-toolmgr/1.0"
MAX_DOWNLOAD = 600 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def latest_release_tag(repo, timeout=30, base="https://github.com"):
    """GitHub 仓库最新 release 标签（如 v0.77.0 / 3.1.7）；只读取 /releases/latest 的重定向，不调用 API，避免限流。"""
    url = "%s/%s/releases/latest" % (base.rstrip("/"), repo)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
    loc = ""
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            loc = r.headers.get("Location") or r.geturl() or ""
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") or ""
    m = re.search(r"/releases/tag/([^/?#]+)", loc or "")
    if not m:
        raise RuntimeError("无法解析 %s 的最新版本（%s）" % (repo, loc or "没有重定向"))
    return m.group(1)


def download(url, dst, timeout=600, retries=2, max_bytes=MAX_DOWNLOAD):
    """下载 url 到 dst（先写 .part 再原子替换），返回字节数；失败抛 RuntimeError。"""
    part = dst + ".part"
    last = None
    for _ in range(max(1, retries)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            total = 0
            with urllib.request.urlopen(req, timeout=timeout) as r:
                with open(part, "wb") as f:
                    while True:
                        chunk = r.read(256 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_bytes:
                            raise RuntimeError("下载文件超过 %d MB 上限" % (max_bytes // (1024 * 1024)))
                        f.write(chunk)
            os.replace(part, dst)
            return total
        except Exception as e:
            last = e
            try:
                os.remove(part)
            except OSError:
                pass
    raise RuntimeError("下载失败：%s（%s）" % (url, str(last)[:200]))


def _tail(out, lines=4, width=240):
    parts = [x.strip() for x in (out or "").splitlines() if x.strip()]
    return " | ".join(parts[-lines:])[-width:]


def _run(argv, timeout=600, env=None):
    """运行命令并合并 stdout/stderr（单独成函数便于测试替换）。返回 (returncode, 文本输出)。"""
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=env)
        return p.returncode, (p.stdout or b"").decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "命令执行超时（%s 秒）" % timeout
    except OSError as e:
        return 127, str(e)


def pkg_manager():
    for name in ("apt-get", "dnf", "yum", "apk"):
        if shutil.which(name):
            return name
    return None


def _pkg_env(pm):
    env = dict(os.environ)
    if pm == "apt-get":
        env["DEBIAN_FRONTEND"] = "noninteractive"
    return env


def pkg_install(names, timeout=900):
    """用系统包管理器安装软件包，返回 (ok, 输出文本)。"""
    pm = pkg_manager()
    if not pm:
        return False, "系统没有可用的包管理器（apt-get / dnf / yum / apk）"
    env = _pkg_env(pm)
    if pm == "apt-get":
        argv = ["apt-get", "install", "-y", "--no-install-recommends", "-o", "DPkg::Lock::Timeout=60"] + list(names)
        rc, out = _run(argv, timeout=timeout, env=env)
        if rc != 0:
            _run(["apt-get", "update", "-qq"], timeout=300, env=env)
            rc, out = _run(argv, timeout=timeout, env=env)
    elif pm == "dnf":
        rc, out = _run(["dnf", "install", "-y"] + list(names), timeout=timeout, env=env)
    elif pm == "yum":
        rc, out = _run(["yum", "install", "-y"] + list(names), timeout=timeout, env=env)
    else:
        rc, out = _run(["apk", "add", "--no-cache"] + list(names), timeout=timeout, env=env)
    return rc == 0, out


def pkg_remove(names, timeout=300):
    """用系统包管理器卸载软件包，返回 (ok, 输出文本)。"""
    pm = pkg_manager()
    if not pm:
        return False, "系统没有可用的包管理器（apt-get / dnf / yum / apk）"
    env = _pkg_env(pm)
    if pm == "apt-get":
        rc, out = _run(["apt-get", "remove", "-y", "-o", "DPkg::Lock::Timeout=60"] + list(names), timeout=timeout, env=env)
    elif pm in ("dnf", "yum"):
        rc, out = _run([pm, "remove", "-y"] + list(names), timeout=timeout, env=env)
    else:
        rc, out = _run(["apk", "del"] + list(names), timeout=timeout, env=env)
    return rc == 0, out


def _pip(args, timeout=300):
    cmd = [sys.executable, "-m", "pip"] + list(args)
    return _run(cmd, timeout=timeout)


def _pip_retry(args, out, timeout=300):
    """处理 PEP 668（externally-managed-environment）与缺少 pip 两种常见失败，返回 (rc, out, 附加命令说明)。"""
    if "externally-managed-environment" in out or "PEP 668" in out or "externally managed" in out:
        return _pip(args[:1] + ["--break-system-packages"] + args[1:], timeout=timeout) + ("",)
    if "No module named pip" in out or "No module named 'pip'" in out:
        ok, pout = pkg_install(["python3-pip"], timeout=timeout)
        if ok:
            return _pip(args, timeout=timeout) + ("",)
        return 1, out + "\n" + pout, "（本机没有 pip，尝试安装 python3-pip 也失败）"
    return None


def manage_reportlab(action):
    """安装 / 卸载 PDF 报表依赖 reportlab（当前服务 Python），并刷新字体与导入缓存。"""
    if action == "install":
        spec = 'reportlab>=3.5,<4' if sys.version_info < (3, 8) else 'reportlab>=3.5'
        args = ["install", "--disable-pip-version-check", "--no-input", spec]
        rc, out = _pip(args)
        if rc != 0:
            retry = _pip_retry(args, out)
            if retry:
                rc, out, extra = retry
                if extra:
                    out = extra + "\n" + out
        pdfreport.invalidate()
        st = pdfreport.status()
        if rc == 0 and st.get("available"):
            return {"ok": True, "msg": "PDF 报表依赖（reportlab）已安装"}
        if rc == 0:
            return {"ok": False, "msg": "pip 安装完成但仍无法导入 reportlab：%s" % (st.get("message") or "未知原因")}
        return {"ok": False, "msg": "安装 reportlab 失败：%s" % _tail(out)}
    rc, out = _pip(["uninstall", "-y", "reportlab"])
    pdfreport.invalidate()
    if pdfreport.status().get("available"):
        return {"ok": False, "msg": "卸载后仍能导入 reportlab（可能安装在系统包或其他 Python 环境中）"}
    if rc != 0:
        return {"ok": False, "msg": "卸载 reportlab 失败：%s" % _tail(out)}
    return {"ok": True, "msg": "PDF 报表依赖（reportlab）已卸载"}


_PDFTOTEXT = {"ts": 0, "path": None, "v": None}


def pdftotext_status():
    b = shutil.which("pdftotext")
    if not b:
        return {"present": False, "version": "", "path": ""}
    if _PDFTOTEXT["path"] == b and time.time() - _PDFTOTEXT["ts"] < 600:      # 2.50.3：10 分钟内不重复启动进程
        return {"present": True, "version": _PDFTOTEXT["v"], "path": b}
    st = _pdftotext_probe(b)
    _PDFTOTEXT.update(ts=time.time(), path=b, v=st["version"])
    return st


def _pdftotext_probe(b):
    ver = ""
    rc, out = _run([b, "-v"], timeout=15)
    m = re.search(r"pdftotext version ([^\s]+)", out or "", re.I)
    if m:
        ver = m.group(1)
    return {"present": True, "version": ver, "path": b}


def manage_pdftotext(action):
    """安装 / 卸载 AI 附件 PDF 文字提取依赖 pdftotext（poppler-utils 系统包）。"""
    if action == "install":
        ok, out = pkg_install(["poppler-utils"], timeout=600)
        if not ok:
            return {"ok": False, "msg": "安装 poppler-utils（pdftotext）失败：%s" % _tail(out)}
        if not shutil.which("pdftotext"):
            return {"ok": False, "msg": "poppler-utils 安装完成，但系统仍找不到 pdftotext 命令"}
        return {"ok": True, "msg": "AI 附件 PDF 解析依赖（pdftotext）已安装"}
    ok, out = pkg_remove(["poppler-utils"], timeout=300)
    if shutil.which("pdftotext"):
        return {"ok": False, "msg": "卸载 poppler-utils 后仍检测到 pdftotext：%s" % _tail(out)}
    if not ok:
        return {"ok": False, "msg": "卸载 poppler-utils 失败：%s" % _tail(out)}
    return {"ok": True, "msg": "AI 附件 PDF 解析依赖（pdftotext）已卸载"}


def manage(name, action):
    """统一入口：name=reportlab|pdftotext；action=install|uninstall；返回 {"ok": bool, "msg": str}。"""
    if name not in ("reportlab", "pdftotext"):
        return {"ok": False, "msg": "未知依赖：%s" % name}
    if action not in ("install", "uninstall"):
        return {"ok": False, "msg": "未知操作：%s" % action}
    if name == "reportlab":
        return manage_reportlab(action)
    return manage_pdftotext(action)


def deps_status():
    """给“工具与设置”与报表页面用：PDF 导出、AI 附件 PDF 解析依赖的状态。"""
    try:
        rl = pdfreport.status()
    except Exception as e:
        rl = {"available": False, "message": str(e), "font": "", "embedded": False}
    return {"reportlab": {"present": bool(rl.get("available")), "message": rl.get("message") or "",
                          "font": rl.get("font") or "", "embedded": bool(rl.get("embedded"))},
            "pdftotext": pdftotext_status()}
