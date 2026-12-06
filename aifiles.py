"""v2.17.2 attachments for the built-in AI assistant: documents and pictures the user hands to the assistant.

Standard library only.
- Pictures (PNG / JPEG / WebP / GIF; the page scales them to at most 1600 px first) are stored as they are and sent
  to the model as image parts when the model profile says it can see pictures ("vision").
- Documents become plain text on upload: text, logs, configuration, CSV, JSON, code; Word (.docx), Excel (.xlsx),
  PowerPoint (.pptx) read from their XML without an XML parser (no entity expansion); PDF with poppler's
  `pdftotext` when it is installed, otherwise a small built-in reader for ordinary text PDFs.
- Limits: 10 MB per file, 5 files per question, 30 000 characters of text per document; unused uploads are
  removed after a day, attached ones together with their chat.
"""
import base64
import html
import io
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
import zlib

import monitor_db as mdb

MAX_FILE = 10 * 1024 * 1024
MAX_IMAGE = 5 * 1024 * 1024
MAX_FILES = 5
TEXT_CAP = 30000
UNZIP_CAP = 40 * 1024 * 1024           # total uncompressed bytes read from an Office file (zip-bomb guard)
IMAGE_TYPES = {b"\x89PNG": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF8": "image/gif"}
TEXT_EXT = {"txt", "log", "md", "csv", "tsv", "json", "yaml", "yml", "xml", "conf", "cfg", "ini", "toml", "sh", "bash",
            "ps1", "py", "js", "ts", "sql", "html", "htm", "css", "env", "properties", "service", "out", "err", "diff",
            "patch", "rules", "list", "text", "nginx"}
OFFICE = {"docx": ("word/document.xml",), "pptx": ("ppt/slides/slide",), "xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet")}
ACCEPT = ".png,.jpg,.jpeg,.webp,.gif,.pdf,.docx,.xlsx,.pptx," + ",".join("." + e for e in sorted(TEXT_EXT))


class FileError(Exception):
    pass


def _ext(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _image_mime(b):
    for sig, mime in IMAGE_TYPES.items():
        if b.startswith(sig):
            return mime
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
        return "image/webp"
    return ""


def _decode(b):
    if b.startswith(b"\xef\xbb\xbf"):
        return b[3:].decode("utf-8", "replace")
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return b.decode("utf-16", "replace")
    for enc in ("utf-8", "gb18030"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def _looks_binary(b):
    sample = b[:4096]
    return b"\x00" in sample and not sample.startswith((b"\xff\xfe", b"\xfe\xff"))


def _xml_text(x, para_tag, text_tag):
    x = re.sub(r"<!DOCTYPE[^>]*>", "", x)
    x = re.sub(r"</%s>" % para_tag, "\n", x)
    x = re.sub(r"<w:tab/>|<a:tab/>", "\t", x)
    parts = re.findall(r"<%s(?:\s[^>]*)?>([^<]*)</%s>|(\n)" % (text_tag, text_tag), x)
    return html.unescape("".join(a or b for a, b in parts))


def _office(b, kind):
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
    except zipfile.BadZipFile:
        raise FileError("文件已损坏或不是 %s 格式" % kind.upper())
    budget = [UNZIP_CAP]

    def read(n):
        info = z.getinfo(n)
        if info.file_size > budget[0]:
            raise FileError("文件解压后过大")
        budget[0] -= info.file_size
        return z.read(n).decode("utf-8", "replace")

    names = z.namelist()
    num = lambda n: int(re.sub(r"\D", "", n) or 0)          # noqa: E731
    if kind == "docx":
        if "word/document.xml" not in names:
            raise FileError("不是有效的 Word 文件")
        return _xml_text(read("word/document.xml"), "w:p", "w:t")
    if kind == "pptx":
        slides = sorted([n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n)], key=num)
        out = []
        for i, n in enumerate(slides, 1):
            out.append("--- 幻灯片 %d ---\n%s" % (i, _xml_text(read(n), "a:p", "a:t").strip()))
        return "\n".join(out)
    # xlsx: shared strings + each sheet's cells, one row per line, tab separated
    shared = []
    if "xl/sharedStrings.xml" in names:
        for si in re.findall(r"<si>(.*?)</si>", read("xl/sharedStrings.xml"), re.S):
            shared.append(html.unescape("".join(re.findall(r"<t(?:\s[^>]*)?>([^<]*)</t>", si))))
    sheets = sorted([n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n)], key=num)
    out = []
    for i, n in enumerate(sheets, 1):
        rows = []
        for row in re.findall(r"<row[^>]*>(.*?)</row>", read(n), re.S):
            cells = []
            for attrs, body in re.findall(r"<c([^>]*)>(.*?)</c>", row, re.S):
                v = re.search(r"<v>([^<]*)</v>", body)
                t = re.search(r'\st="([^"]+)"', attrs)
                if t and t.group(1) == "s" and v:
                    try:
                        cells.append(shared[int(v.group(1))])
                    except (ValueError, IndexError):
                        cells.append("")
                elif t and t.group(1) == "inlineStr":
                    cells.append(html.unescape("".join(re.findall(r"<t[^>]*>([^<]*)</t>", body))))
                else:
                    cells.append(html.unescape(v.group(1)) if v else "")
            rows.append("\t".join(cells))
        out.append("--- 工作表 %d ---\n%s" % (i, "\n".join(rows)))
    return "\n".join(out)


def _pdf_builtin(b):
    """Text from ordinary PDFs (Flate streams, literal strings). Scanned PDFs and CID fonts give little or nothing."""
    out = []
    for m in re.finditer(rb"<<(.{0,400}?)>>\s*stream\r?\n", b, re.S):
        start = m.end()
        end = b.find(b"endstream", start)
        if end < 0:
            continue
        raw = b[start:end]
        if b"FlateDecode" in m.group(1):
            try:
                raw = zlib.decompressobj().decompress(raw, 8 * 1024 * 1024)
            except zlib.error:
                continue
        elif b"Filter" in m.group(1):
            continue
        if b"BT" not in raw:
            continue
        for bt in re.findall(rb"BT(.*?)ET", raw, re.S):
            line = []
            for tok in re.finditer(rb"\((?:\\.|[^\\)])*\)|\[(?:[^\]]*)\]\s*TJ|T\*|Td|TD|'", bt):
                s = tok.group(0)
                if s in (b"T*", b"Td", b"TD", b"'"):
                    line.append("\n")
                    continue
                for lit in re.findall(rb"\((?:\\.|[^\\)])*\)", s):
                    t = lit[1:-1]
                    t = re.sub(rb"\\([nrtbf()\\])", lambda x: {b"n": b"\n", b"r": b"", b"t": b"\t", b"b": b"", b"f": b""}.get(
                        x.group(1), x.group(1)), t)
                    t = re.sub(rb"\\([0-7]{1,3})", lambda x: bytes([int(x.group(1), 8) & 0xFF]), t)
                    line.append(t.decode("latin-1"))
            out.append("".join(line))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out))


def _pdf(b):
    tool = shutil.which("pdftotext")
    if tool:
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "in.pdf")
            with open(src, "wb") as f:
                f.write(b)
            try:
                r = subprocess.run([tool, "-layout", "-enc", "UTF-8", src, "-"], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=30)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout.decode("utf-8", "replace"), ""
            except (subprocess.TimeoutExpired, OSError):
                pass
    text = _pdf_builtin(b)
    note = "" if tool else "服务器未安装 pdftotext，PDF 文字提取能力有限"
    return text, note


def extract(name, b):
    """Returns (kind, mime, text, image_bytes, note)."""
    if not b:
        raise FileError("文件是空的")
    if len(b) > MAX_FILE:
        raise FileError("文件不能超过 10 MB")
    ext = _ext(name)
    mime = _image_mime(b)
    if mime:
        if len(b) > MAX_IMAGE:
            raise FileError("图片不能超过 5 MB")
        return "image", mime, "", b, ""
    if ext in ("docx", "xlsx", "pptx"):
        text, note = _office(b, ext), ""
    elif ext == "pdf" or b.startswith(b"%PDF"):
        if not b.startswith(b"%PDF"):
            raise FileError("不是有效的 PDF 文件")
        text, note = _pdf(b)
    elif ext in TEXT_EXT or not ext:
        if _looks_binary(b):
            raise FileError("看起来不是文本文件")
        text, note = _decode(b), ""
    else:
        raise FileError("不支持这种文件。可以上传图片、PDF、Word、Excel、PowerPoint 和文本类文件（日志、配置、CSV、JSON 等）")
    text = text.replace("\r\n", "\n").replace("\x00", "")
    text = re.sub(r"[ \t]+\n", "\n", text).strip()
    if not text:
        note = note or "没有读到文字（可能是扫描件或图片型文档，可以截图后上传图片）"
    if len(text) > TEXT_CAP:
        note = ("只读取了前 %d 个字（共 %d 个字）" % (TEXT_CAP, len(text))) + ("；" + note if note else "")
        text = text[:TEXT_CAP]
    return "doc", "text/plain", text, None, note


CHUNK = 600 * 1024                     # raw bytes per request: stays under Nginx's default 1 MB body limit
_PENDING, _PLOCK = {}, threading.Lock()


def receive(conn, username, data):
    """Chunked upload: {name, size, offset, data(base64)[, id]}. Returns {"id", "received"} until the last piece,
    then the saved file's info (with "done": True)."""
    try:
        piece = base64.b64decode(str(data.get("data") or ""), validate=False)
        size, offset = int(data.get("size") or 0), int(data.get("offset") or 0)
    except (ValueError, TypeError):
        raise FileError("文件数据已损坏")
    if size <= 0:
        raise FileError("文件是空的")
    if size > MAX_FILE:
        raise FileError("文件不能超过 10 MB")
    if len(piece) > CHUNK + 16:
        raise FileError("分片过大")
    now = time.time()
    with _PLOCK:
        for k in [k for k, v in _PENDING.items() if now - v["t"] > 600]:
            _PENDING.pop(k, None)
        uid = str(data.get("id") or "")
        if offset == 0 and not uid:
            if sum(1 for v in _PENDING.values() if v["user"] == username) >= 3:
                raise FileError("同时上传的文件太多，请稍候")
            uid = secrets.token_hex(12)
            _PENDING[uid] = {"user": username, "name": str(data.get("name") or ""), "size": size, "buf": bytearray(), "t": now}
        p = _PENDING.get(uid)
        if not p or p["user"] != username or p["size"] != size or len(p["buf"]) != offset:
            _PENDING.pop(uid, None)
            raise FileError("上传中断，请重新选择文件")
        p["buf"] += piece
        p["t"] = now
        if len(p["buf"]) > size:
            _PENDING.pop(uid, None)
            raise FileError("文件大小不符")
        if len(p["buf"]) < size:
            return {"id": uid, "received": len(p["buf"])}
        _PENDING.pop(uid, None)
    return dict(save(conn, username, p["name"], bytes(p["buf"])), done=True)


def save(conn, username, name, b):
    name = re.sub(r"[\\/\x00-\x1f]", "_", str(name or "").strip())[-120:] or "file"
    kind, mime, text, img, note = extract(name, b)
    fid = secrets.token_hex(12)
    conn.execute("INSERT INTO ai_files(id, username, chat_id, name, kind, mime, size, text, data, note, created_at) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (fid, username, "", name, kind, mime, len(b), text, img, note,
                                                   int(time.time())))
    conn.commit()
    return {"id": fid, "name": name, "kind": kind, "size": len(b), "chars": len(text), "note": note}


def claim(conn, username, chat_id, ids):
    """Attach the user's uploads to a chat; returns their rows in the given order."""
    ids = [str(i) for i in (ids or []) if re.match(r"^[0-9a-f]{24}$", str(i))][:MAX_FILES + 1]
    if len(ids) > MAX_FILES:
        raise FileError("一次最多 %d 个附件" % MAX_FILES)
    rows = []
    for i in ids:
        r = conn.execute("SELECT * FROM ai_files WHERE id=? AND username=? AND chat_id IN ('', ?)",
                         (i, username, chat_id)).fetchone()
        if not r:
            raise FileError("附件不存在或已过期，请重新上传")
        rows.append(r)
    for r in rows:
        conn.execute("UPDATE ai_files SET chat_id=? WHERE id=?", (chat_id, r["id"]))
    return rows


def size_text(n):
    return "%d B" % n if n < 1024 else "%.0f KB" % (n / 1024) if n < 1024 * 1024 else "%.1f MB" % (n / 1048576)


def prompt_block(rows, lang):
    """Text appended to the user message for the model."""
    out = []
    for i, r in enumerate(rows, 1):
        if r["kind"] == "image":
            out.append(("[附件 %d：图片 %s（%s）——见随附图片]" if lang == "zh" else "[Attachment %d: picture %s (%s) - see the attached image]")
                       % (i, r["name"], size_text(r["size"])))
            continue
        head = ("[附件 %d：%s（%s）%s]" if lang == "zh" else "[Attachment %d: %s (%s)%s]") % (
            i, r["name"], size_text(r["size"]), ("，" + r["note"] if lang == "zh" else "; " + r["note"]) if r["note"] else "")
        out.append(head + "\n" + (r["text"] or ("（无文字内容）" if lang == "zh" else "(no text)")) +
                   ("\n[附件 %d 结束]" % i if lang == "zh" else "\n[end of attachment %d]" % i))
    return "\n\n".join(out)


def image_parts(conn, ids):
    parts = []
    for i in ids:
        r = conn.execute("SELECT mime, data FROM ai_files WHERE id=?", (i,)).fetchone()
        if r and r["data"]:
            parts.append({"type": "image_url", "image_url": {"url": "data:%s;base64,%s" % (
                r["mime"], base64.b64encode(r["data"]).decode())}})
    return parts


def get_image(conn, fid, username, admin=False):
    r = conn.execute("SELECT username, mime, data FROM ai_files WHERE id=? AND kind='image'", (fid,)).fetchone()
    if not r or (r["username"] != username and not admin):
        return None
    return r["mime"], bytes(r["data"] or b"")


def cleanup(conn, now=None):
    now = now or int(time.time())
    n = conn.execute("DELETE FROM ai_files WHERE chat_id='' AND created_at < ?", (now - 86400,)).rowcount
    n += conn.execute("DELETE FROM ai_files WHERE chat_id<>'' AND chat_id NOT IN (SELECT id FROM ai_chats)").rowcount
    return n
