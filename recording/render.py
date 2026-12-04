#!/usr/bin/env python3
"""Render an asciinema v2 cast as a static terminal SVG."""

import json
import pathlib
import re
import sys
from xml.sax.saxutils import escape


def main() -> None:
    cast = pathlib.Path(sys.argv[1])
    output = pathlib.Path(sys.argv[2])
    rows = cast.read_text(encoding="utf-8").splitlines()
    header = json.loads(rows[0])
    if header.get("version") != 2:
        raise SystemExit("asciinema v2 cast required")
    stream = "".join(json.loads(row)[2] for row in rows[1:] if json.loads(row)[1] == "o")
    stream = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", stream).replace("\r", "")
    lines = stream.rstrip().split("\n")
    width = max(700, max(map(len, lines), default=0) * 9 + 36)
    height = 56 + len(lines) * 23
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" rx="10" fill="#10151d"/>',
        f'<rect width="{width}" height="32" rx="10" fill="#253041"/>',
        '<circle cx="18" cy="16" r="5" fill="#ea6a69"/>',
        '<circle cx="35" cy="16" r="5" fill="#e7bc57"/>',
        '<circle cx="52" cy="16" r="5" fill="#69c980"/>',
    ]
    for i, line in enumerate(lines):
        parts.append(f'<text x="18" y="{58 + i * 23}" fill="#d7e4f2" font-family="monospace" font-size="16">{escape(line)}</text>')
    parts.append('</svg>')
    output.write_text("\n".join(parts) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
