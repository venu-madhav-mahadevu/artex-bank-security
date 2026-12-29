#!/usr/bin/env bash
# Gate 3b — admin routes must be behind an MFA/step-up guard.
# Heuristic: if admin routes exist, require an mfa/2fa/step-up reference nearby.
# TAILOR to your auth middleware names. Exits 1 if admin routes exist with no MFA reference anywhere.
set -euo pipefail
ROOT="${1:-.}"
EXCL='--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build'
admin=$(grep -rIlE $EXCL '/admin|AdminController|is_admin|requireAdmin' "$ROOT" 2>/dev/null || true)
if [ -z "$admin" ]; then echo "Gate 3b OK: no admin surface detected."; exit 0; fi
mfa=$(grep -rIlE $EXCL 'mfa|2fa|totp|step[_-]?up|otp' "$ROOT" 2>/dev/null || true)
if [ -z "$mfa" ]; then
  echo "FAIL (Gate 3b): admin surface found but no MFA/step-up reference anywhere. Verify admin access requires MFA."; exit 1
fi
echo "Gate 3b OK: admin surface has an MFA/step-up reference (verify it actually guards admin)."
