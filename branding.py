# -*- coding: utf-8 -*-
"""
Branding (OpsPulse 1.1): platform name, subtitles, sign-in page text, notification tag and logo, set by an administrator
under "系统设置 → 品牌与外观".

Only the sign-in fields and the logo are public (/api/branding); the platform name and subtitle are sent after
sign-in (/api/session). Customers who expose the console to the internet can make the sign-in page neutral here. Stored in meta "branding" as JSON; a blank field means "use the built-in default",
so the default wording keeps being translated by the console's i18n.

The logo is kept as a data: URL (PNG / JPEG / WebP, at most 200 KB), which the page's CSP already allows (img-src data:).
Python 3.6, standard library only.
"""
import base64
import json
import re

import monitor_db as mdb

KEY = "branding"
DEFAULTS = {                       # what the console shows when a field is blank
    "name": "OpsPulse",
    "tagline": "",
    "login_title": "OpsPulse",
    "login_sub": "服务器监控 · 安全检查 · AI 运维",
    "login_note": "",
    "notify_tag": "OpsPulse",
}
THEMES = ("dark", "light")          # 界面风格：深色（默认）/ 浅色玻璃
TEXT_LIMITS = {"name": 40, "name_en": 40, "tagline": 60, "tagline_en": 60, "login_title": 40, "login_title_en": 40,
               "login_sub": 80, "login_sub_en": 80,
               "login_note": 300, "login_note_en": 300, "notify_tag": 20}
LABELS = {"name": "平台名称", "name_en": "平台名称（英文）", "tagline": "侧边栏副标题", "tagline_en": "侧边栏副标题（英文）",
          "login_title": "登录页标题", "login_title_en": "登录页标题（英文）", "login_sub": "登录页副标题", "login_sub_en": "登录页副标题（英文）", "login_note": "登录页提示",
          "login_note_en": "登录页提示（英文）", "notify_tag": "通知标签"}
LOGO_MAX = 200 * 1024
_MAGIC = {"png": b"\x89PNG\r\n\x1a\n", "jpeg": b"\xff\xd8\xff", "webp": b"RIFF"}
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def load(conn):
    try:
        b = json.loads(mdb.get_meta(conn, KEY) or "{}")
    except ValueError:
        b = {}
    out = {k: str(b.get(k) or "") for k in TEXT_LIMITS}
    out["logo"] = b.get("logo") or ""
    out["login_neutral"] = bool(b.get("login_neutral"))
    out["cookie_notice"] = bool(b.get("cookie_notice", True))   # 2.52.4: Cookie notice on the sign-in page (on unless turned off)
    out["theme_default"] = b.get("theme_default") if b.get("theme_default") in THEMES else "dark"
    out["updated"] = int(b.get("updated") or 0)
    return out


PUBLIC = ("login_title", "login_title_en", "login_sub", "login_sub_en", "login_note", "login_note_en", "logo", "login_neutral", "theme_default", "cookie_notice")


def public(conn):
    """What the sign-in page may show (no sign-in needed)."""
    b = load(conn)
    out = {k: b[k] for k in PUBLIC}
    out["defaults"] = {k: DEFAULTS[k] for k in ("login_title", "login_sub")}
    return out


def private(conn):
    """Everything, for signed-in users."""
    b = load(conn)
    b["defaults"] = dict(DEFAULTS)
    return b


def _text(key, v):
    v = str(v if v is not None else "")
    v = v.replace("\r\n", "\n").strip()
    if key != "login_note" and key != "login_note_en":
        v = v.replace("\n", " ")
    if _CTRL.search(v):
        raise mdb.ValidationError("%s含有不可见的控制字符" % LABELS[key])
    if len(v) > TEXT_LIMITS[key]:
        raise mdb.ValidationError("%s最多 %d 个字" % (LABELS[key], TEXT_LIMITS[key]))
    if key == "notify_tag" and re.search(r"[【】\[\]]", v):
        raise mdb.ValidationError("通知标签不需要加括号，系统会自动加【】")
    return v


def check_logo(data_url):
    """Return a normalised data: URL or raise ValidationError."""
    m = re.match(r"^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=\s]+)$", data_url or "")
    if not m:
        raise mdb.ValidationError("Logo 只支持 PNG、JPG、WebP 图片")
    kind = m.group(1)
    try:
        raw = base64.b64decode(re.sub(r"\s", "", m.group(2)), validate=True)
    except (ValueError, TypeError):
        raise mdb.ValidationError("Logo 图片数据已损坏")
    if len(raw) > LOGO_MAX:
        raise mdb.ValidationError("Logo 图片不能超过 200 KB")
    if not raw.startswith(_MAGIC[kind]) or (kind == "webp" and raw[8:12] != b"WEBP"):
        raise mdb.ValidationError("Logo 文件内容与图片格式不符")
    return "data:image/%s;base64,%s" % (kind, base64.b64encode(raw).decode("ascii"))


def save(conn, data, now):
    """data: text fields (blank = default); "logo": data URL to replace, "" to restore the default, absent to keep;
    "reset": true restores everything. Returns the list of changed field names."""
    old = load(conn)
    if data.get("reset"):
        new = {k: "" for k in TEXT_LIMITS}
        new["logo"] = ""
        new["login_neutral"] = False
        new["theme_default"] = "dark"
        new["cookie_notice"] = True
    else:
        new = {k: (_text(k, data[k]) if k in data else old[k]) for k in TEXT_LIMITS}
        if "logo" not in data or data["logo"] is None:
            new["logo"] = old["logo"]
        elif data["logo"] == "":
            new["logo"] = ""
        else:
            new["logo"] = check_logo(data["logo"])
        new["login_neutral"] = bool(data["login_neutral"]) if "login_neutral" in data else old["login_neutral"]
        new["cookie_notice"] = bool(data["cookie_notice"]) if "cookie_notice" in data else old["cookie_notice"]
        td = data.get("theme_default", old["theme_default"])
        if td not in THEMES:
            raise mdb.ValidationError("界面风格无效")
        new["theme_default"] = td
    changed = [k for k in list(TEXT_LIMITS) + ["logo", "login_neutral", "theme_default", "cookie_notice"] if new[k] != old[k]]
    new["updated"] = now
    mdb.set_meta(conn, KEY, json.dumps(new, ensure_ascii=False))
    conn.commit()
    return changed


def tag_title(title):
    """Notification titles start with 【<default tag>】; swap in the custom tag when one is set."""
    head = "【%s】" % DEFAULTS["notify_tag"]
    if not title.startswith(head):
        return title
    try:
        conn = mdb.connect()
        try:
            tag = load(conn)["notify_tag"]
        finally:
            conn.close()
    except Exception:
        return title
    return "【%s】%s" % (tag, title[len(head):]) if tag else title
