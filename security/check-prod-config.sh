#!/usr/bin/env bash
# Gate 7 — debug OFF, no verbose error exposure, TLS 1.2+ (no weak protocols).
set -euo pipefail
ROOT="${1:-.}"
EXCL='--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build'
fail=0
dbg=$(grep -rInE $EXCL 'DEBUG[[:space:]]*=[[:space:]]*True|debug[[:space:]]*[:=][[:space:]]*true|FLASK_ENV[[:space:]]*=[[:space:]]*development' "$ROOT" 2>/dev/null || true)
[ -z "$dbg" ] || { echo "FAIL (Gate 7): debug mode enabled:"; echo "$dbg"; fail=1; }
tls=$(grep -rInE $EXCL 'TLSv1(\.0|\.1)?[^.]|SSLv3|PROTOCOL_TLSv1_1|ssl_version[[:space:]]*=[[:space:]]*["'\'']?TLSv1' "$ROOT" 2>/dev/null || true)
[ -z "$tls" ] || { echo "FAIL (Gate 7): weak TLS/SSL protocol referenced:"; echo "$tls"; fail=1; }
[ "$fail" = "0" ] && echo "Gate 7 OK: debug off, no weak TLS references." || exit 1
