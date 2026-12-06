#!/usr/bin/env python3
"""v2.17.2 AI assistant attachments (sandbox only): text extraction (text / GBK / Word / Excel / PowerPoint / PDF with
pdftotext and with the built-in reader / zip bomb / binary), chunked upload through the API (multi-piece file, wrong
offset, size limit, other users), pictures sent as image parts only to a vision model, note to non-vision models,
documents appended to the question, picture download (owner only), chat deletion and clean-up.

  python3 tests/aifiles_test.py      (uses tests/mock_llm.py; LibreOffice and pdftotext are used when installed)
"""
import base64
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aif_")
PORT, LLM = 8946, 18646

os.environ.update({"MONITOR_DB": os.path.join(WORK, "monitor.db"), "MONITOR_PASS": "Bootstrap-Pass-1",
                   "MONITOR_PORT": str(PORT), "MONITOR_TMP": WORK})
for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
    os.environ.pop(k, None)
import monitor_db as mdb      # noqa: E402
mdb.DB_PATH = os.environ["MONITOR_DB"]
import aifiles                # noqa: E402



class Client(object):
    def __init__(self):
        self.cookie = ""

    def req(self, method, path, body=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
        h = {"X-Requested-With": "monitor", "Content-Type": "application/json"}
        if self.cookie:
            h["Cookie"] = self.cookie
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("Set-Cookie")
        if sc and "monitor_session=" in sc:
            self.cookie = sc.split(";")[0]
        try:
            return r.status, json.loads(data.decode("utf-8"))
        except ValueError:
            return r.status, data

    def login(self, u, p):
        return self.req("POST", "/api/login", {"username": u, "password": p})


R = []


def check(name, cond, info=""):
    R.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else "  <- " + str(info)[:400]))


def png(w=8, h=8):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def office(kind, parts):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, x in parts.items():
            z.writestr(n, x)
    return b.getvalue()


DOCX = office("docx", {"word/document.xml": '<?xml version="1.0"?><w:document xmlns:w="x"><w:body>'
                       '<w:p><w:r><w:t>磁盘告警处理步骤</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">第一步 &amp; 清理 /var/log</w:t>'
                       '</w:r></w:p></w:body></w:document>'})
XLSX = office("xlsx", {"xl/sharedStrings.xml": '<sst><si><t>主机</t></si><si><t>CPU</t></si><si><t>web-01</t></si></sst>',
                       "xl/worksheets/sheet1.xml": '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c>'
                       '</row><row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>93.5</v></c></row></sheetData></worksheet>'})
PPTX = office("pptx", {"ppt/slides/slide2.xml": '<p:sld><a:p><a:r><a:t>第二页</a:t></a:r></a:p></p:sld>',
                       "ppt/slides/slide1.xml": '<p:sld><a:p><a:r><a:t>网络拓扑</a:t></a:r></a:p></p:sld>'})


def simple_pdf(text):
    stream = zlib.compress(("BT /F1 12 Tf 72 720 Td (%s) Tj ET" % text).encode("latin-1"))
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)


def unit():
    k, _, t, _, n = aifiles.extract("a.log", "2026-12-06 nginx: upstream timed out\n".encode())
    check("文本日志：原样读取", k == "doc" and "upstream timed out" in t and not n, t)
    k, _, t, _, _ = aifiles.extract("gbk.txt", "中文日志：磁盘已满".encode("gbk"))
    check("GBK 编码的文本自动识别", "磁盘已满" in t, t)
    k, _, t, _, _ = aifiles.extract("x.docx", DOCX)
    check("Word：段落文字和转义字符", "磁盘告警处理步骤" in t and "第一步 & 清理 /var/log" in t, t)
    k, _, t, _, _ = aifiles.extract("x.xlsx", XLSX)
    check("Excel：共享字符串与数字按行输出", "主机\tCPU" in t and "web-01\t93.5" in t, t)
    k, _, t, _, _ = aifiles.extract("x.pptx", PPTX)
    check("PowerPoint：按页顺序", t.index("网络拓扑") < t.index("第二页") and "幻灯片 1" in t, t)
    pdf = simple_pdf("Disk usage 97 percent on web-01")
    old = shutil.which
    aifiles.shutil.which = lambda n: None
    try:
        k, _, t, _, n = aifiles.extract("r.pdf", pdf)
    finally:
        aifiles.shutil.which = old
    check("PDF（内置读取器）", "Disk usage 97 percent on web-01" in t and "pdftotext" in n, (t, n))
    if shutil.which("pdftotext"):
        k, _, t, _, n = aifiles.extract("r.pdf", pdf)
        check("PDF（pdftotext）", "Disk usage 97 percent" in t and not n, (t, n))
    if shutil.which("soffice"):
        d = tempfile.mkdtemp()
        open(d + "/doc.txt", "w", encoding="utf-8").write("真实 Word 文件：交换机端口 Gi1/0/24 down\n")
        subprocess.run(["soffice", "--headless", "--convert-to", "docx", "--outdir", d, d + "/doc.txt"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        if os.path.exists(d + "/doc.docx"):
            k, _, t, _, _ = aifiles.extract("doc.docx", open(d + "/doc.docx", "rb").read())
            check("LibreOffice 生成的真实 Word 文件", "交换机端口 Gi1/0/24 down" in t, t)
    k, m, _, img, _ = aifiles.extract("p.png", png())
    check("图片按内容识别类型", k == "image" and m == "image/png" and img, m)
    try:
        aifiles.extract("x.exe", b"MZ\x00\x00binary")
        ok = False
    except aifiles.FileError as e:
        ok = "不支持" in str(e)
    check("不支持的文件被拒绝", ok)
    try:
        aifiles.extract("x.txt", b"abc\x00\x01\x02" * 100)
        ok = False
    except aifiles.FileError:
        ok = True
    check("伪装成文本的二进制被拒绝", ok)
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:t>a</w:t>" + " " * (60 * 1024 * 1024))
    try:
        aifiles.extract("bomb.docx", bomb.getvalue())
        ok = False
    except aifiles.FileError as e:
        ok = "过大" in str(e)
    check("压缩炸弹被拒绝", ok)
    k, _, t, _, n = aifiles.extract("big.log", ("x" * 100 + "\n").encode() * 1000)
    check("超长文本截断并说明", len(t) == aifiles.TEXT_CAP and "只读取了前" in n, n)


def upload(c, name, data, piece=aifiles.CHUNK):
    uid, off, r = "", 0, None
    while True:
        part = data[off:off + piece]
        st, r = c.req("POST", "/api/ai/files", {"id": uid, "name": name, "size": len(data), "offset": off,
                                                 "data": base64.b64encode(part).decode()})
        if st != 200:
            return st, r
        uid = r.get("id")
        off += len(part)
        if r.get("done") or off >= len(data):
            return st, r


def requests():
    p = os.path.join(WORK, "requests.jsonl")
    return [json.loads(x) for x in open(p).read().splitlines()] if os.path.exists(p) else []


def wait_chat(c, cid):
    for _ in range(100):
        st, r = c.req("GET", "/api/ai/chats/" + cid)
        if r.get("status") in ("idle", "error"):
            return r
        time.sleep(0.3)
    return r


def main():
    unit()
    mdb.init_db()
    conn = mdb.connect()
    mdb.set_meta(conn, "security", '{"mfa": "optional"}')
    conn.commit()
    conn.close()
    llm = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_llm.py"), str(LLM), WORK])
    web = subprocess.Popen([sys.executable, os.path.join(ROOT, "webapp.py")], stdout=open(os.path.join(WORK, "web.log"), "w"),
                           stderr=subprocess.STDOUT, env=dict(os.environ))
    try:
        for p in (PORT, LLM):
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", p), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.2)
        a = Client()
        a.login("admin", "Bootstrap-Pass-1")
        a.req("POST", "/api/admin/users", {"username": "viewer1", "password": "Viewer-Pass-1", "role": "viewer"})
        v = Client()
        v.login("viewer1", "Viewer-Pass-1")
        st, r = upload(a, "a.txt", b"hello")
        check("AI 未开启时不能上传", st == 403, (st, r))
        prof = {"kind": "local", "name": "本地", "base_url": "http://127.0.0.1:%d/v1" % LLM, "model": "mock-1",
                "api_key": "test-key-123", "vision": False}
        st, r = a.req("POST", "/api/admin/settings", {"ai": {"enabled": True, "profiles": [prof], "viewer": True}})
        check("保存 AI 设置（不支持图片）", st == 200, r)
        st, r = a.req("GET", "/api/ai/chats")
        check("对话列表返回能否看图与可选的文件类型", r.get("vision") is False and ".docx" in r.get("accept", ""), r)

        big = ("2026-12-06 12:00:%02d kernel: EXT4-fs error (device sda1)\n" % 7).encode() * 30000   # ~1.6 MB, 3 pieces
        st, r = upload(a, "kern.log", big)
        check("大文件分片上传（多片）并提取文本", st == 200 and r.get("done") and r["kind"] == "doc" and "只读取了前" in r["note"], r)
        st, r2 = a.req("POST", "/api/ai/files", {"id": "", "name": "x.txt", "size": 100, "offset": 50,
                                                  "data": base64.b64encode(b"x" * 50).decode()})
        check("错误的分片偏移被拒绝", st == 400, (st, r2))
        st, r3 = a.req("POST", "/api/ai/files", {"name": "x.bin", "size": 11 * 1024 * 1024, "offset": 0, "data": ""})
        check("超过 10 MB 被拒绝", st == 400 and "10 MB" in r3.get("error", ""), r3)
        st, d1 = upload(a, "步骤.docx", DOCX)
        st, im = upload(a, "截图.png", png())
        check("图片上传", st == 200 and im.get("kind") == "image", im)
        st, vf = upload(v, "v.txt", b"viewer file")

        open(os.path.join(WORK, "queue.json"), "w").write(json.dumps([{"content": "看到了"}]))
        st, r = a.req("POST", "/api/ai/ask", {"message": "帮我看看", "files": [d1["id"], im["id"], vf["id"]]})
        check("不能使用别人上传的附件", st == 400 and "附件" in r.get("error", ""), r)
        st, r = a.req("POST", "/api/ai/ask", {"message": "", "files": [d1["id"], im["id"]]})
        check("只发附件也可以提问", st == 200, r)
        cid = r["chat_id"]
        ch = wait_chat(a, cid)
        req = requests()[-1]["body"]["messages"]
        user = [m for m in req if m["role"] == "user"][-1]
        check("文档内容附在问题里", isinstance(user["content"], str) and "磁盘告警处理步骤" in user["content"]
              and "[附件 1：步骤.docx" in user["content"], user)
        check("模型不支持图片：不发送图片，并提示模型告诉用户", "image_url" not in json.dumps(user) and "不能查看图片" in user["content"], user)
        items = [i for i in ch["items"] if i["t"] == "user"]
        check("对话里显示附件（名称、类型）", [f["name"] for f in items[0]["files"]] == ["步骤.docx", "截图.png"], items)

        prof["vision"] = True
        a.req("POST", "/api/admin/settings", {"ai": {"enabled": True, "profiles": [prof], "viewer": True}})
        open(os.path.join(WORK, "queue.json"), "w").write(json.dumps([{"content": "图片里是红色方块"}]))
        st, im2 = upload(a, "图2.png", png(16, 16))
        st, r = a.req("POST", "/api/ai/ask", {"chat_id": cid, "message": "这张呢", "files": [im2["id"]]})
        wait_chat(a, cid)
        msgs = requests()[-1]["body"]["messages"]
        users = [m for m in msgs if m["role"] == "user"]
        last = users[-1]["content"]
        check("模型支持图片：以 image_url 发送", isinstance(last, list) and last[0]["type"] == "text"
              and last[1]["image_url"]["url"].startswith("data:image/png;base64,"), str(last)[:300])
        check("之前的图片也一并发送", isinstance(users[0]["content"], list) and len(users[0]["content"]) == 2, str(users[0])[:200])

        c = __import__("http.client").client.HTTPConnection("127.0.0.1", PORT)
        c.request("GET", "/api/ai/files/%s/raw" % im["id"], headers={"Cookie": a.cookie})
        resp = c.getresponse()
        body = resp.read()
        check("本人可以查看自己的图片", resp.status == 200 and resp.getheader("Content-Type") == "image/png" and body == png(),
              resp.status)
        st, _ = v.req("GET", "/api/ai/files/%s/raw" % im["id"])
        check("别人看不到", st == 404)
        st, logs = a.req("GET", "/api/admin/audit")
        check("上传写入操作日志", "ai_file_upload" in json.dumps(logs, ensure_ascii=False), str(logs)[:200])

        a.req("POST", "/api/ai/chats/%s/delete" % cid, {})
        conn = mdb.connect()
        left = conn.execute("SELECT COUNT(*) FROM ai_files WHERE chat_id=?", (cid,)).fetchone()[0]
        conn.execute("UPDATE ai_files SET created_at=created_at-90000 WHERE chat_id=''")
        conn.commit()
        n = aifiles.cleanup(conn)
        orphan = conn.execute("SELECT COUNT(*) FROM ai_files").fetchone()[0]
        conn.close()
        check("删除对话时附件一起删除；一天未使用的上传被清理", left == 0 and n >= 1 and orphan == 0, (left, n, orphan))
    finally:
        web.terminate()
        llm.terminate()
    print("%d / %d passed" % (sum(R), len(R)))
    sys.exit(0 if all(R) else 1)


if __name__ == "__main__":
    main()
