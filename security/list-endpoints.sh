#!/usr/bin/env bash
# Gate 2 — inventory the routes this release exposes and compare to the approved list.
# Heuristic across common frameworks; TAILOR the grep patterns to your stack.
set -euo pipefail
APPROVED="${1:-security/approved-endpoints.txt}"
OUT="${2:-security-reports}"; ROOT="${3:-.}"; mkdir -p "$OUT"
EXCL='--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build'
{
  # Express/Flask/Spring/.NET style route declarations -> extract the path
  grep -rhoEi $EXCL '(app|router)\.(get|post|put|delete|patch)\(\s*["'\''][^"'\'' ]+' "$ROOT" 2>/dev/null | grep -oE '/[^"'\'' ]*'
  grep -rhoE $EXCL '@(Get|Post|Put|Delete|Request|Patch)Mapping\(\s*["'\''][^"'\'' ]+' "$ROOT" 2>/dev/null | grep -oE '/[^"'\'' ]*'
  grep -rhoE $EXCL '@app\.route\(\s*["'\''][^"'\'' ]+' "$ROOT" 2>/dev/null | grep -oE '/[^"'\'' ]*'
  grep -rhoE $EXCL '\[Route\(\s*"[^"]+' "$ROOT" 2>/dev/null | grep -oE '/[^" ]*'
} | sort -u > "$OUT/endpoints.txt" || true
echo "Discovered $(wc -l < "$OUT/endpoints.txt") route(s) -> $OUT/endpoints.txt"
touch "$APPROVED"
comm -23 "$OUT/endpoints.txt" <(sort -u "$APPROVED" | grep -vE '^\s*#|^\s*$') > "$OUT/unapproved-endpoints.txt" || true
if [ -s "$OUT/unapproved-endpoints.txt" ]; then
  echo "FAIL (Gate 2): endpoints not on the approved list:"; cat "$OUT/unapproved-endpoints.txt"; exit 1
fi
echo "Gate 2 OK: no unapproved endpoints."
