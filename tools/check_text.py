#!/usr/bin/env python3
"""Text standard check (see CONTRIBUTING.md, section 1). Run before every commit:

    python3 tools/check_text.py

1. Every tracked text file: no names from the restricted product list. The list is stored encoded so that the
   names themselves never appear in the repository.
2. Customer-facing files (docs/, README*, LICENSE, COMMERCIAL-LICENSE.md, SECURITY.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md): no
   unfinished wording such as placeholders, "draft" banners or review notes.
Exit code 0 = clean, 1 = findings (file:line printed).
"""
import base64
import re
import subprocess
import sys

_RESTRICTED = "Y2xhdWRlfGNoYXRncHR8b3BlbmNsYXd8d29ya2J1ZGR5fGNvcGlsb3R8Y29kZXg="
NAMES = re.compile(r"(?i)\b(?:%s)" % base64.b64decode(_RESTRICTED).decode())
UNFINISHED = re.compile(r"待补充|待律师|律师审阅|草稿|即将推出|敬请期待|\bTBD\b|\bTODO\b|\bDRAFT\b"
                        r"|(?i:to be confirmed|to be reviewed|lawyer|coming soon|placeholder text)")
PUBLIC = re.compile(r"^(docs/|README|LICENSE$|COMMERCIAL-LICENSE\.md$|SECURITY\.md$|CHANGELOG\.md$|THIRD_PARTY_NOTICES\.md$)")
SKIP = re.compile(r"\.(png|ico|gz|zip|skill|woff2?|ttf|jpg|jpeg|gif|pdf)$")


def main():
    files = subprocess.check_output(["git", "ls-files"], universal_newlines=True).split("\n")
    bad = []
    for f in files:
        if not f or SKIP.search(f) or f in ("CONTRIBUTING.md", "tools/check_text.py"):
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                lines = fh.read().split("\n")
        except (OSError, UnicodeDecodeError):
            continue
        public = bool(PUBLIC.match(f))
        for n, line in enumerate(lines, 1):
            if NAMES.search(line):
                bad.append("%s:%d: restricted product name" % (f, n))
            if public and UNFINISHED.search(line):
                bad.append("%s:%d: unfinished wording: %s" % (f, n, UNFINISHED.search(line).group(0)))
    for b in bad:
        print(b)
    print("check_text: %s" % ("%d finding(s)" % len(bad) if bad else "clean"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
