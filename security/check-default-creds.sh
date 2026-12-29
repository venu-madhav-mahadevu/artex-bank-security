#!/usr/bin/env bash
# Gate 3a — fail on vendor/default credentials left in the code or config.
set -euo pipefail
ROOT="${1:-.}"
EXCL='--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build'
hits=$(grep -rInE $EXCL \
  'admin[:=/ ]+admin|root[:=/ ]+root|password[[:space:]]*[:=][[:space:]]*["'\'']?(admin|password|changeme|123456|root)["'\'']?|user[:=]admin.*pass' \
  "$ROOT" 2>/dev/null || true)
if [ -n "$hits" ]; then echo "FAIL (Gate 3a): default/vendor credentials found:"; echo "$hits"; exit 1; fi
echo "Gate 3a OK: no default credentials."
