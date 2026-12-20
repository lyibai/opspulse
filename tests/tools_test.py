#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests for the optional tool / dependency install-uninstall feature (2.48):
  * toolmgr: GitHub redirect parsing, download, package-manager selection, pdftotext / reportlab
  * secscan: Lynis install/uninstall, Nmap install/uninstall, OpenSCAP batch install/uninstall, job meta
  * scan_node: Trivy / Grype install and uninstall
  * static pages and routes wiring
No real package manager, pip, GitHub or SSH is used.
  python3 tests/tools_test.py
"""
import http.server
import io
import os
import shutil
import socketserver
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pdfreport
import scan_node
import secscan
import toolmgr


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class _Payload(http.server.BaseHTTPRequestHandler):
    payload = b"hello-tool"
    redirect = None

    def do_HEAD(self):
        if self.redirect:
            self.send_response(302)
            self.send_header("Location", self.redirect)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/latest"):
            self.send_response(302)
            self.send_header("Location", self.redirect or "/other/releases/tag/v9.9.9")
            self.end_headers()
            return
        if self.path.startswith("/404"):
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, *args):
        pass


def _serve():
    srv = _Server(("127.0.0.1", 0), _Payload)
    t = threading.Thread(target=srv.serve_forever)
    t.daemon = True
    t.start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def _tar_with(path, files):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for name, data, mode in files:
            if data is None:
                ti = tarfile.TarInfo(name)
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                b = data.encode("utf-8") if isinstance(data, str) else data
                ti = tarfile.TarInfo(name)
                ti.size = len(b)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(b))


class ToolMgrTest(unittest.TestCase):
    def test_latest_tag_via_redirect_and_download(self):
        srv, base = _serve()
        try:
            _Payload.redirect = "/aquasecurity/trivy/releases/tag/v0.77.0"
            self.assertEqual(toolmgr.latest_release_tag("aquasecurity/trivy", timeout=5, base=base), "v0.77.0")
            dst = os.path.join(tempfile.mkdtemp(prefix="dl_"), "x.bin")
            try:
                n = toolmgr.download(base + "/latest", dst, timeout=5, retries=1)
                self.assertEqual(n, len(b"hello-tool"))
                with open(dst, "rb") as f:
                    self.assertEqual(f.read(), b"hello-tool")
                with self.assertRaises(RuntimeError):
                    toolmgr.download(base + "/404", dst + ".fail", timeout=5, retries=1)
                self.assertFalse(os.path.exists(dst + ".fail.part"))
            finally:
                shutil.rmtree(os.path.dirname(dst), ignore_errors=True)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_package_manager_commands_and_fallback(self):
        calls = []

        def fake_which(name):
            return "/usr/bin/" + name if name in ("apt-get", "yum") else None

        def fake_run(argv, timeout=600, env=None):
            calls.append((list(argv), dict(env or {})))
            if argv[:2] == ["apt-get", "install"] and not any(x[:2] == ["apt-get", "update"] for x, _ in calls):
                return 100, "E: Unable to locate package"
            return 0, "done"

        old_which, old_run = toolmgr.shutil.which, toolmgr._run
        toolmgr.shutil.which, toolmgr._run = fake_which, fake_run
        try:
            ok, out = toolmgr.pkg_install(["nmap"])
            self.assertTrue(ok, out)
            self.assertEqual(calls[0][0][:2], ["apt-get", "install"])
            self.assertEqual(calls[0][1].get("DEBIAN_FRONTEND"), "noninteractive")
            self.assertEqual(calls[1][0][:2], ["apt-get", "update"])
            self.assertEqual(calls[2][0][:2], ["apt-get", "install"])
            calls[:] = []
            self.assertTrue(toolmgr.pkg_remove(["poppler-utils"])[0])
            self.assertEqual(calls[0][0][:3], ["apt-get", "remove", "-y"])
            old_which("yum")
            toolmgr.shutil.which = lambda name: "/usr/bin/yum" if name == "yum" else None
            calls[:] = []
            self.assertTrue(toolmgr.pkg_install(["nmap"])[0])
            self.assertEqual(calls[0][0][:3], ["yum", "install", "-y"])
            self.assertTrue(toolmgr.pkg_remove(["nmap"])[0])
            self.assertEqual(calls[1][0][:3], ["yum", "remove", "-y"])
        finally:
            toolmgr.shutil.which, toolmgr._run = old_which, old_run

    def test_pdftotext_manage(self):
        state = {"installed": False}

        def fake_install(names, timeout=600):
            state["installed"] = True
            return True, "ok"

        def fake_remove(names, timeout=300):
            state["installed"] = False
            return True, "ok"

        def fake_which(name):
            return "/usr/bin/pdftotext" if name == "pdftotext" and state["installed"] else None

        with mock.patch.object(toolmgr, "pkg_install", fake_install), \
                mock.patch.object(toolmgr, "pkg_remove", fake_remove), \
                mock.patch.object(toolmgr.shutil, "which", fake_which), \
                mock.patch.object(toolmgr, "_run", lambda *a, **k: (0, "pdftotext version 24.02.0")):
            self.assertFalse(toolmgr.pdftotext_status()["present"])
            r = toolmgr.manage("pdftotext", "install")
            self.assertTrue(r["ok"], r)
            self.assertEqual(toolmgr.pdftotext_status()["version"], "24.02.0")
            r = toolmgr.manage("pdftotext", "uninstall")
            self.assertTrue(r["ok"], r)
            self.assertFalse(toolmgr.pdftotext_status()["present"])
            self.assertFalse(toolmgr.manage("nope", "install")["ok"])

    def test_reportlab_manage_and_invalidate(self):
        calls = []
        st = {"available": False, "message": "未安装", "font": "", "embedded": False}

        def fake_pip(args, timeout=300):
            calls.append(list(args))
            if args[:1] == ["install"]:
                if "--break-system-packages" not in args and len([c for c in calls if c[:1] == ["install"]]) == 1:
                    return 1, "error: externally-managed-environment"
                st["available"] = True
                return 0, "Successfully installed reportlab"
            st["available"] = False
            return 0, "Successfully uninstalled reportlab"

        with mock.patch.object(toolmgr, "_pip", fake_pip), \
                mock.patch.object(pdfreport, "status", lambda: dict(st)), \
                mock.patch.object(pdfreport, "invalidate") as inv:
            r = toolmgr.manage("reportlab", "install")
            self.assertTrue(r["ok"], r)
            self.assertEqual(inv.call_count, 1)
            self.assertTrue(any("reportlab>=3.5" in x for x in calls[-1]))
            self.assertIn("--break-system-packages", calls[-1])
            self.assertTrue(toolmgr.deps_status()["reportlab"]["present"])
            r = toolmgr.manage("reportlab", "uninstall")
            self.assertTrue(r["ok"], r)
            self.assertFalse(toolmgr.deps_status()["reportlab"]["present"])


class SecurityToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tools_")
        self.old_dir = secscan.TOOLS_DIR
        secscan.TOOLS_DIR = self.tmp

    def tearDown(self):
        secscan.TOOLS_DIR = self.old_dir
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lynis_install_uninstall(self):
        arc_path = os.path.join(self.tmp, "lynis.tar.gz")
        _tar_with(arc_path, [
            ("lynis-3.1.7/", None, 0),
            ("lynis-3.1.7/include/", None, 0),
            ("lynis-3.1.7/include/osdetection", "x", 0o644),
            ("lynis-3.1.7/lynis", '#!/bin/sh\nPROGRAM_VERSION="3.1.7"\n', 0o755),
        ])

        def fake_dl(url, dst, timeout=600, retries=2):
            self.assertIn("CISOfy/lynis", url)
            shutil.copy2(arc_path, dst)
            return os.path.getsize(dst)

        with mock.patch.object(toolmgr, "latest_release_tag", lambda repo, **k: "3.1.7"), \
                mock.patch.object(toolmgr, "download", fake_dl):
            r = secscan.manage_tool("lynis", "install")
            self.assertTrue(r["ok"], r)
            self.assertIn("3.1.7", r["msg"])
            self.assertTrue(os.path.isfile(os.path.join(self.tmp, "lynis", "lynis")))
            self.assertIsNotNone(secscan.lynis_dir())
            r = secscan.manage_tool("lynis", "uninstall")
            self.assertTrue(r["ok"], r)
            self.assertIsNone(secscan.lynis_dir())

    def test_nmap_manage(self):
        with mock.patch.object(secscan.shutil, "which", lambda name: os.path.join(self.tmp, "nmap") if name == "nmap" and os.path.exists(os.path.join(self.tmp, "nmap")) else None):
            def fake_install(names, timeout=900):
                p = os.path.join(self.tmp, "nmap")
                with open(p, "w") as f:
                    f.write('#!/bin/sh\necho "Nmap version 7.95"\n')
                os.chmod(p, 0o755)
                return True, "installed"
            with mock.patch.object(toolmgr, "pkg_install", fake_install):
                r = secscan.manage_tool("nmap", "install")
                self.assertTrue(r["ok"], r)
                self.assertIn("7.95", r["msg"])
            removed = []

            def fake_remove(names, timeout=300):
                removed.append(names)
                return True, "removed"

            with mock.patch.object(toolmgr, "pkg_remove", fake_remove):
                r = secscan.manage_tool("nmap", "uninstall")
                self.assertTrue(r["ok"], r)
                self.assertEqual(removed, [])
                self.assertIsNone(secscan.nmap_bin())

    def test_scan_node_install_and_uninstall(self):
        old = (scan_node.DIR, scan_node.TRIVY, scan_node.GRYPE, scan_node.CACHE, scan_node.GRYPE_CACHE)
        scan_node.DIR = self.tmp
        scan_node.TRIVY = os.path.join(self.tmp, "trivy")
        scan_node.GRYPE = os.path.join(self.tmp, "grype")
        scan_node.CACHE = os.path.join(self.tmp, "trivy-cache")
        scan_node.GRYPE_CACHE = os.path.join(self.tmp, "grype-db")
        try:
            arc = os.path.join(self.tmp, "fake.tar.gz")
            _tar_with(arc, [("trivy", '#!/bin/sh\necho "Version: 0.77.0"\n', 0o755)])

            def fake_dl(url, dst, timeout=900, retries=2):
                self.assertIn("trivy_0.77.0_Linux-", url)
                shutil.copy2(arc, dst)
                return os.path.getsize(dst)

            with mock.patch.object(scan_node, "latest_tag", lambda repo, **k: "v0.77.0"), \
                    mock.patch.object(scan_node, "download", fake_dl):
                r = scan_node.install_tool({"tool": "trivy"})
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r["version"], "0.77.0")
                self.assertTrue(os.access(scan_node.TRIVY, os.X_OK))
            os.makedirs(os.path.join(scan_node.CACHE, "db"))
            r = scan_node.uninstall_tool({"tool": "trivy"})
            self.assertTrue(r.get("ok"), r)
            self.assertFalse(os.path.exists(scan_node.TRIVY))
            self.assertFalse(os.path.exists(scan_node.CACHE))
            self.assertEqual(scan_node.install_tool({"tool": "other"}).get("error"), "unsupported")
        finally:
            (scan_node.DIR, scan_node.TRIVY, scan_node.GRYPE, scan_node.CACHE, scan_node.GRYPE_CACHE) = old

    def test_openscap_batch_and_job_meta(self):
        saved = {}

        class FakeConn(object):
            def close(self):
                pass

        servers = [{"id": "1", "name": "a", "conn_type": "ssh", "enabled": 1},
                   {"id": "2", "name": "b", "conn_type": "local", "enabled": 1}]

        def fake_exec(server, script, stdin=b"", timeout=900):
            if server["id"] == "2":
                return 1, "@@OSCAP@@fail no package manager\n", ""
            return 0, "@@OSCAP@@ok OpenSCAP 1.3.10\n", ""

        with mock.patch.object(secscan.mdb, "connect", lambda: FakeConn()), \
                mock.patch.object(secscan.mdb, "list_servers", lambda conn, **k: servers), \
                mock.patch.object(secscan, "_exec_script", fake_exec), \
                mock.patch.object(secscan, "_save_meta", lambda k, v: saved.__setitem__(k, v)), \
                mock.patch.object(secscan, "_meta_json", lambda conn, k: saved.get(k)):
            r = secscan.manage_tool("openscap", "install", ["1", "2"])
            self.assertFalse(r["ok"])
            self.assertEqual(len(r["servers"]), 2)
            self.assertTrue(r["servers"][0]["ok"])
            self.assertFalse(r["servers"][1]["ok"])
            secscan.save_tool_job("openscap", "install", r)
            jobs = secscan.tool_jobs()
            self.assertIn("openscap", jobs)
            self.assertFalse(jobs["openscap"]["ok"])
            self.assertFalse(secscan.manage_tool("openscap", "install", [])["ok"])
            self.assertFalse(secscan.manage_tool("openscap", "install", ["999"])["ok"])

    def test_pages_and_routes_wiring(self):
        sec = open(os.path.join(ROOT, "static", "security.js"), encoding="utf-8").read()
        for token in ("data-act=\"tool-install\"", "data-act=\"tool-uninstall\"", "openscap-install",
                      "其他可选依赖", "depBtns('reportlab'", "depBtns('pdftotext'",
                      "/api/admin/security/tools"):
            self.assertIn(token, sec)
        adm = open(os.path.join(ROOT, "static", "admin.js"), encoding="utf-8").read()
        for token in ("data-pdf-act=\"install\"", "data-pdf-act=\"uninstall\"", "/api/admin/reports/pdf-dep"):
            self.assertIn(token, adm)
        app = open(os.path.join(ROOT, "webapp.py"), encoding="utf-8").read()
        for token in ("/api/admin/security/tools", "/api/admin/reports/pdf-dep", "start_tool_job", "pdf_running"):
            self.assertIn(token, app)


if __name__ == "__main__":
    unittest.main(verbosity=2)
