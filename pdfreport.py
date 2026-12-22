#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
报表 PDF 导出（v2.36.0，可选依赖 reportlab）。

为什么单独成模块：本项目其余部分只用标准库；PDF 需要一套排版与中文字体能力，自己实现等于重写一个排版引擎，
不稳定。所以这里把 reportlab 作为**可选依赖**：
  - 已安装：服务端直接生成 PDF（中文优先嵌入本机 TTF/TTC 字体，找不到时退化为 reportlab 自带的 CID 字体，
    此时文件更小但依赖阅读器带 Adobe 中文字体）；
  - 未安装：抛 PdfUnavailable，接口返回明确提示，控制台的 CSV / 打印页照常可用，不会拿 HTML 冒充 PDF。
装法：pip3 install "reportlab>=3.5"；自定义字体路径：环境变量 MONITOR_PDF_FONT 指向 .ttf / .ttc / .otf。

Python 3.6+（reportlab 3.5+ 支持 3.6；更高版本 reportlab 需要更高 Python）。
"""
import io
import os
import threading

FONT_ENV = "MONITOR_PDF_FONT"
FONT_NAME = "ReportCJK"
CANDIDATES = [
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/arphic/uming.ttc",
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
    "/System/Library/Fonts/PingFang.ttc",
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/simhei.ttf",
]
LOCK = threading.Lock()
FONT = {}                      # {"name": str, "embedded": bool, "source": str}


class PdfUnavailable(RuntimeError):
    """没有可用的 PDF 生成能力（未安装 reportlab）。"""


def _reportlab():
    try:
        import reportlab                                                    # noqa: F401
    except ImportError:
        raise PdfUnavailable('未安装 reportlab，无法在服务端生成 PDF。安装：pip3 install "reportlab>=3.5"；'
                             '或改用「打印页」在浏览器里另存为 PDF')
    return True


def _register_font():
    if FONT:
        return FONT
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    paths = ([os.environ.get(FONT_ENV)] if os.environ.get(FONT_ENV) else []) + CANDIDATES
    for path in paths:
        if not path or not os.path.isfile(path):
            continue
        try:
            pdfmetrics.registerFont(TTFont(FONT_NAME, path, subfontIndex=0))
        except Exception:
            continue
        FONT.update({"name": FONT_NAME, "embedded": True, "source": os.path.basename(path)})
        return FONT
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont           # 兜底：不嵌入，靠阅读器自带中文字体
    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    FONT.update({"name": "STSong-Light", "embedded": False, "source": "内置 CID 字体"})
    return FONT


def invalidate():
    """pip 安装 / 卸载 reportlab 后刷新导入缓存与字体缓存（控制台可在页面直接安装 / 卸载依赖）。"""
    import sys
    import importlib
    with LOCK:
        FONT.clear()
    for name in list(sys.modules):
        if name == "reportlab" or name.startswith("reportlab."):
            sys.modules.pop(name, None)
    importlib.invalidate_caches()


def _font_guess():
    """2.50.3：只看字体文件在不在，不加载字体（加载大号中文字体要几秒，首次打开安全检查页会卡）。"""
    paths = ([os.environ.get(FONT_ENV)] if os.environ.get(FONT_ENV) else []) + CANDIDATES
    for path in paths:
        if path and os.path.isfile(path):
            return {"name": FONT_NAME, "embedded": True, "source": os.path.basename(path)}
    return {"name": "STSong-Light", "embedded": False, "source": "内置 CID 字体"}


def status():
    """给控制台用：能不能出 PDF、用的是哪个字体。"""
    try:
        _reportlab()
    except PdfUnavailable as e:
        return {"available": False, "message": str(e), "font": "", "embedded": False}
    with LOCK:
        f = dict(FONT) if FONT else _font_guess()        # 已生成过 PDF 时用实际注册的字体
    note = "" if f["embedded"] else "未找到可嵌入的中文字体，已退化为内置 CID 字体（依赖阅读器自带中文字体）；" \
                                    "可用环境变量 %s 指定 .ttf/.ttc 字体文件" % FONT_ENV
    return {"available": True, "message": note, "font": f["source"], "embedded": f["embedded"]}


def _esc(v):
    return (str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def render(result, brand=None):
    """把 reportdefs.render() 的结果排成 PDF，返回 bytes。brand 默认取结果里的品牌名称（2.52.1）。"""
    if not brand:
        import branding
        brand = result.get("brand") or branding.DEFAULTS["name"]
    _reportlab()
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

    with LOCK:
        f = _register_font()
    font = f["name"]
    title_style = ParagraphStyle("t", fontName=font, fontSize=15, leading=19, spaceAfter=2,
                                 textColor=colors.HexColor("#1f2328"))
    meta_style = ParagraphStyle("m", fontName=font, fontSize=8.5, leading=12, textColor=colors.HexColor("#5a6472"))
    head_style = ParagraphStyle("h", fontName=font, fontSize=10.5, leading=14, spaceBefore=8, spaceAfter=4,
                                textColor=colors.HexColor("#1b4bb8"))
    cell_style = ParagraphStyle("c", fontName=font, fontSize=8, leading=10.5)
    note_style = ParagraphStyle("n", fontName=font, fontSize=8, leading=11, textColor=colors.HexColor("#5a6472"),
                                spaceBefore=3)

    import time
    start = time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["start"]))
    end = time.strftime("%Y-%m-%d %H:%M", time.localtime(result["period"]["end"]))
    made = time.strftime("%Y-%m-%d %H:%M", time.localtime(result["generated_at"]))
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=14 * mm,
                            title=result["title"], author=brand, subject="运维报表")
    width = A4[0] - 24 * mm

    def footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont(font, 7.5)
        canvas.setFillColor(colors.HexColor("#8a94a1"))
        canvas.drawString(12 * mm, 8 * mm, "%s · 生成于 %s" % (brand, made))
        canvas.drawRightString(A4[0] - 12 * mm, 8 * mm, "第 %d 页" % canvas.getPageNumber())
        canvas.restoreState()

    story = [Paragraph(_esc(result["title"]), title_style),
             Paragraph("统计周期 %s – %s（%d 天）" % (_esc(start), _esc(end), result["days"]), meta_style),
             Spacer(1, 6)]
    for sec in result["sections"]:
        block = [Paragraph(_esc(sec["title"]), head_style)]
        if sec["rows"]:
            ncol = max(1, len(sec["columns"]))
            data = [[Paragraph("<b>%s</b>" % _esc(c), cell_style) for c in sec["columns"]]]
            for row in sec["rows"]:
                cells = [Paragraph(_esc(v if v is not None else ""), cell_style) for v in row]
                while len(cells) < ncol:
                    cells.append(Paragraph("", cell_style))
                data.append(cells[:ncol])
            table = Table(data, colWidths=[width / ncol] * ncol, repeatRows=1)
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d5dae1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f2f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]))
            block.append(table)
        else:
            block.append(Paragraph("（本块没有数据）", note_style))
        if sec.get("note"):
            block.append(Paragraph(_esc(sec["note"]), note_style))
        story.append(KeepTogether(block))
    story.append(Spacer(1, 8))
    story.append(Paragraph("数据与控制台同一份来源；PDF 由服务端生成。", note_style))
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
