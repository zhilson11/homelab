#!/usr/bin/env python3
"""Verify that relative Markdown links resolve to real files.

Checks README.md, every docs/**/*.md, iac/**/*.md and scripts/**/*.md.
External links (http, https, mailto) and pure anchors are skipped; anchors on
relative links are stripped before checking.

Usage: python3 .github/scripts/check_md_links.py [ROOT]
"""
from __future__ import annotations

import glob
import os
import re
import sys
from urllib.parse import unquote

LINK = re.compile(r"!?" + r"\[[^\]]*\]\(\s*<?([^\s)>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
SKIP_PREFIX = ("http://", "https://", "mailto:", "#", "tel:")


def md_files(root: str) -> list[str]:
    files = []
    top = os.path.join(root, "README.md")
    if os.path.exists(top):
        files.append(top)
    for sub in ("docs", "iac", "scripts"):
        files.extend(sorted(glob.glob(os.path.join(root, sub, "**", "*.md"), recursive=True)))
    return files


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    broken = []
    checked = 0
    files = md_files(root)
    for path in files:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        # ignore fenced code blocks
        text = re.sub(r"```.*?\n```", "", text, flags=re.S)
        for target in LINK.findall(text):
            if target.lower().startswith(SKIP_PREFIX):
                continue
            checked += 1
            clean = unquote(target.split("#", 1)[0])
            if not clean:
                continue
            base = root if clean.startswith("/") else os.path.dirname(path)
            resolved = os.path.normpath(os.path.join(base, clean.lstrip("/")))
            if not os.path.exists(resolved):
                broken.append((os.path.relpath(path, root), target))
    if broken:
        print(f"Markdown link check FAILED: {len(broken)} broken link(s)")
        for f, t in broken:
            print(f"  {f}: {t}")
        return 1
    print(f"Markdown link check passed: {checked} relative link(s) in {len(files)} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
