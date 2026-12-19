#!/usr/bin/env python3
"""Homelab sanitization guard.

Fails CI if repository files contain identifiers that must never be published:
real internal addresses, tailnet names, private keys, MAC addresses, personal
e-mail addresses, or obvious hard-coded credentials.

Patterns are assembled from fragments so this file never matches itself.

Usage: python3 .github/scripts/sanitize_guard.py [ROOT]
"""
from __future__ import annotations

import os
import re
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".gz", ".zip", ".zst", ".ico"}

# (name, regex, optional allowlist of exact matched strings that are safe)
D = r"\."
RULES = [
    ("internal LAN address (10.10.x)", re.compile(r"\b10" + D + r"10" + D + r"\d{1,3}" + D + r"\d{1,3}\b"), set()),
    ("storage network address (172.31.x)", re.compile(r"\b172" + D + r"31" + D + r"\d{1,3}" + D + r"\d{1,3}\b"), set()),
    # Tailscale/CGNAT host addresses; the bare range 100.64.0.0 (firewall drop rule) is allowed.
    ("Tailscale/CGNAT host address", re.compile(r"\b100" + D + r"(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])" + D + r"\d{1,3}" + D + r"\d{1,3}\b"), {"100.64.0.0"}),
    ("tailnet name", re.compile(r"tail" + "cf[0-9a-z]*", re.I), set()),
    ("tailnet DNS name", re.compile(r"\b[a-z0-9-]+" + D + "ts" + D + r"net\b", re.I), set()),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIV" + "ATE KEY-----"), set()),
    ("MAC address", re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}\b"), set()),
    ("personal e-mail", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|grok" + r"bot)\.[A-Za-z.]{2,}\b", re.I), set()),
    ("agent mail domain", re.compile("grok" + "bot" + D + "com", re.I), set()),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), set()),
    ("cloud access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), set()),
    ("hard-coded credential", re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?(?!\$|<|\{|os\.|None|\"?\"?$|''$)[A-Za-z0-9/+_\-]{12,}"), set()),
]


def iter_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if os.path.splitext(name)[1].lower() in BINARY_EXT or os.path.islink(path):
                continue
            yield path


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    findings = []
    scanned = 0
    for path in iter_files(root):
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for lineno, line in enumerate(lines, 1):
            for name, rx, allow in RULES:
                for m in rx.finditer(line):
                    if m.group(0) in allow:
                        continue
                    findings.append((os.path.relpath(path, root), lineno, name, m.group(0)))
    if findings:
        print(f"Sanitization guard FAILED: {len(findings)} finding(s)")
        for f, ln, name, val in findings:
            print(f"  {f}:{ln}: {name}: {val}")
        return 1
    print(f"Sanitization guard passed: {scanned} files scanned, 0 findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
