#!/usr/bin/env bash
# Gate 6 — fail on wildcard / full-access IAM in cloud policy (Terraform/CFN/JSON/YAML).
set -euo pipefail
ROOT="${1:-.}"
EXCL='--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor'
hits=$(grep -rInE $EXCL \
  '"Action"[[:space:]]*:[[:space:]]*"\*"|"Resource"[[:space:]]*:[[:space:]]*"\*"|Action[[:space:]]*=[[:space:]]*\[?[[:space:]]*"\*"|roles/owner|AdministratorAccess' \
  "$ROOT" 2>/dev/null || true)
if [ -n "$hits" ]; then echo "FAIL (Gate 6): wildcard / full-access grants found:"; echo "$hits"; exit 1; fi
echo "Gate 6 OK: no wildcard/full-access grants."
