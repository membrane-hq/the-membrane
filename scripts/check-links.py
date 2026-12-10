#!/usr/bin/env python3
"""Check that relative links in tracked Markdown files resolve to real files.

Standard library only. Skips external URLs (any scheme), pure anchors and
mailto:. Resolves each relative link against the linking file's directory,
ignoring any #fragment. Exits 1 and prints file:line for every broken link.

Run from anywhere inside the repository:  python3 scripts/check-links.py
"""
import os
import re
import subprocess
import sys
import urllib.parse

LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
REFDEF = re.compile(r"^\s*\[(?!\^)[^\]]+\]:\s*(\S+)")  # link refs, not footnotes


def tracked_markdown(root):
    out = subprocess.run(
        ["git", "ls-files", "*.md"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return [line for line in out.stdout.splitlines() if line]


def main():
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    broken = 0
    for rel in tracked_markdown(root):
        path = os.path.join(root, rel)
        with open(path, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                targets = [m.group(1) for m in LINK.finditer(line)]
                ref = REFDEF.match(line)
                if ref:
                    targets.append(ref.group(1))
                for target in targets:
                    target = target.strip("<>")
                    if not target or target.startswith("#"):
                        continue
                    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                        continue  # http:, https:, mailto:, nostr:, ...
                    decoded = urllib.parse.unquote(target.split("#", 1)[0])
                    if not decoded:
                        continue
                    resolved = os.path.normpath(
                        os.path.join(os.path.dirname(path), decoded)
                    )
                    if not os.path.exists(resolved):
                        print(f"{rel}:{lineno}: broken link -> {target}")
                        broken += 1
    if broken:
        print(f"{broken} broken link(s)")
        return 1
    print("all relative markdown links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
