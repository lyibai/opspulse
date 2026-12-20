#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.50.1 “✦ AI”悬浮抽屉与 AI 对话页能力一致（附件、语音输入、朗读 / 自动朗读），两边共用 static/aikit.js。

静态检查，不需要浏览器：
  python3 tests/v2501_aid_test.py
浏览器验证（手机与桌面视口：抽屉上传附件、语音输入、朗读、自动朗读，对话页回归）另见版本说明。
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R = []


def check(name, ok, extra=""):
    R.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- %s" % (extra,)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


index = read("static", "index.html")
kit = read("static", "aikit.js")
aid = read("static", "aiassist.js")
page = read("static", "ai.js")
css = read("static", "style.css")

scripts = re.findall(r'<script src="/static/([\w-]+\.js)"', index)
check("aikit.js 在页面中加载", "aikit.js" in scripts, scripts)
check("aikit.js 先于抽屉与对话页加载", "aikit.js" in scripts and scripts.index("aikit.js") < scripts.index("aiassist.js")
      and scripts.index("aikit.js") < scripts.index("ai.js"), scripts)
check("aikit.js 晚于 app.js（需要 window.Mon）", "app.js" in scripts and scripts.index("app.js") < scripts.index("aikit.js"), scripts)

for name in ("speak", "stopSpeak", "speakButton", "listen", "stopListening", "setAuto", "autoSpeak", "arm", "addFiles", "filesHtml",
             "meta", "setMeta", "pasted", "micButton", "autoButton"):
    check("aikit 导出 %s" % name, re.search(r"M\.aiKit = \{[^}]*\b%s\b" % name, kit), name)
check("附件走同一个上传接口", "'/api/ai/files'" in kit)
check("自动朗读设置两边共用（mon_ai_autospeak）", kit.count("mon_ai_autospeak") >= 2)

# 抽屉
for el in ("aidAttach", "aidFile", "aidMic", "aidAuto", "aidFiles"):
    check("抽屉有 #%s" % el, 'id="%s"' % el in aid, el)
check("抽屉回复带朗读按钮", 'class="ai-speak" data-speak' in aid and "K.speakButton(sp)" in aid)
check("抽屉朗读完整回复（长回复取展开后的全文）", aid.count("data-speak-src") >= 2)
check("抽屉发送附件", "skip_pending: true, files}" in aid)
check("附件上传中不允许发送", "附件还在上传" in aid)
check("只有附件、没有文字也能发送", "(!text && !files.length)" in aid)
check("抽屉支持粘贴与拖入附件", "K.pasted(e)" in aid and "'drop'" in aid)
check("抽屉语音输入写入输入框", "K.listen(el.querySelector('#aidText')" in aid)
check("抽屉回复完成后自动朗读", "K.arm(S, r.chat_id)" in aid and "K.autoSpeak(S, S.data)" in aid)
check("关闭抽屉时停止录音与朗读", re.search(r"function close\(\)\{[^}]*K\.stopListening\(\)[^}]*K\.stopSpeak\(\)", aid))
check("抽屉显示已发送消息的附件", "function userFiles(it)" in aid and "${userFiles(it)}" in aid)
check("抽屉按浏览器能力显示语音按钮", "el.classList.toggle('voice-stt', V.stt)" in aid and "el.classList.toggle('voice-tts', V.tts)" in aid)

# 对话页改为共用实现，不再保留第二份
check("对话页使用 aikit", "const K = M.aiKit;" in page)
check("对话页不再有自己的语音识别实现", "new SR(" not in page and "SpeechSynthesisUtterance" not in page)
check("对话页不再有自己的分片上传", "'/api/ai/files'" not in page and "function shrinkImage" not in page)
check("对话页回复完成后自动朗读", "K.arm(A, r.chat_id)" in page and "K.autoSpeak(A, A.data)" in page)
check("对话页把附件能力（accept / vision）告诉 aikit", "K.setMeta(r)" in page)

# 配置类工具卡片（steward / v162 一致性）
check("对话页识别 apply_customization 平台配置操作", "apply_customization:'定制大屏与数字孪生'" in page)

# 样式
check("抽屉输入区样式", ".aid-row{" in css and ".aid-compose{flex-direction:column" in css)
check("抽屉回复为朗读按钮留位置", ".voice-tts .aid-msg.ai{position:relative" in css)

print("%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
