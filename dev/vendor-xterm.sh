#!/usr/bin/env bash
# Fetches the terminal the console draws with (xterm.js) into the control
# plane's sources, at a pinned version, with two small changes.
#
# The console's pages may not carry styles written into the page itself (its
# content security policy forbids that, so that injected markup cannot restyle
# anything). xterm.js does two things this forbids, and both are changed here
# rather than loosening the policy:
#   - it creates <style> elements: they are given the page's nonce;
#   - it writes "style" attributes: it sets the same through the style object.
# The script fails if either place is no longer where it was, so an upgrade
# cannot silently lose a change.
set -euo pipefail
cd "$(dirname "$0")/.."

XTERM=5.5.0
FIT=0.10.0
OUT=crates/fyrtal-core/ui/vendor
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

(cd "$TMP" && npm pack --silent "@xterm/xterm@$XTERM" "@xterm/addon-fit@$FIT" >/dev/null)
mkdir "$TMP/xterm" "$TMP/fit"
tar xzf "$TMP/xterm-xterm-$XTERM.tgz" -C "$TMP/xterm"
tar xzf "$TMP/xterm-addon-fit-$FIT.tgz" -C "$TMP/fit"

python3 - "$TMP/xterm/package/lib/xterm.js" "$OUT/xterm.js" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8", newline="").read()
changes = [
    ('this._document.createElement("style")',
     'Object.assign(this._document.createElement("style"),{nonce:(this._document.querySelector("link[nonce]")||{}).nonce||""})', 2),
    ('_addStyle(e,t){e.setAttribute("style",`${e.getAttribute("style")||""}${t};`)}',
     '_addStyle(e,t){e.style.cssText+=`${t};`}', 1),
]
for old, new, times in changes:
    if source.count(old) != times:
        sys.exit(f"xterm.js changed: expected {times} of {old!r}, found {source.count(old)}")
    source = source.replace(old, new)
if 'setAttribute("style"' in source or 'createElement("style")' not in source:
    sys.exit("xterm.js changed: styles are applied somewhere new")
source = "\n".join(l for l in source.split("\n") if not l.startswith("//# sourceMappingURL")).rstrip("\n") + "\n"
open(sys.argv[2], "w", encoding="utf-8", newline="").write(source)
PY
grep -v '^//# sourceMappingURL' "$TMP/fit/package/lib/addon-fit.js" > "$OUT/addon-fit.js"
cp "$TMP/xterm/package/css/xterm.css" "$OUT/xterm.css"
# Whatever was changed, a browser must still be able to read both files.
node --check "$OUT/xterm.js"
node --check "$OUT/addon-fit.js"
{
  echo "xterm.js $XTERM and its fit addon $FIT, from https://github.com/xtermjs/xterm.js"
  echo "Fetched and changed by dev/vendor-xterm.sh; see there for what was changed and why."
  echo
  cat "$TMP/xterm/package/LICENSE"
} > "$OUT/LICENSE"
echo "vendored xterm.js $XTERM into $OUT"
