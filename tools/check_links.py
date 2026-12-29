#!/usr/bin/env python3
"""Gate: every internal link/src in report/*.html must resolve to a real file.
Fails (exit 1) if any local href/src points to a missing file. Ignores external
URLs, anchors, query strings, and anything inside <script>/<style> blocks
(those hrefs are built dynamically at runtime)."""
import sys, re, pathlib
root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "report")
strip = re.compile(r'<(script|style)\b.*?</\1>', re.I | re.S)
pat = re.compile(r'(?:href|src)\s*=\s*"([^"]+)"', re.I)
missing = []
html_files = sorted(root.glob("*.html"))
for f in html_files:
    text = strip.sub("", f.read_text(encoding="utf-8", errors="ignore"))
    for ref in pat.findall(text):
        r = ref.strip()
        if not r or r.startswith(("http://","https://","mailto:","tel:","#","data:","//")):
            continue
        # skip anything that looks like a JS/templating expression
        if any(c in r for c in "+${}`<>") or " " in r:
            continue
        local = r.split("#",1)[0].split("?",1)[0]
        if not local:
            continue
        if not (f.parent / local).resolve().exists():
            missing.append(f"{f.name}: -> {r}")
print(f"Checked {len(html_files)} HTML files in {root}/")
if missing:
    print("BROKEN internal links:")
    for m in missing: print("  " + m)
    sys.exit(1)
print("All internal links resolve. OK")
