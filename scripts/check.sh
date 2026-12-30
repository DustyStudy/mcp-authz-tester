#!/usr/bin/env bash
# The fast checks (about 2 minutes or less) that define "done" for this repo.
# CI (the `check` job in .github/workflows/ci.yml) and the Claude Stop hook both run this.
# Quiet on success: print details for failures only, because the hook shows just the last
# 60 lines. Slow checks belong in CI only.
# Tools: list the install command here, e.g. pip install --require-hashes -r requirements-ci.txt,
# and put the same command in the cloud environment's setup script.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

failures=()

run() {
  local name=$1 out; shift
  if ! out=$("$@" 2>&1); then
    failures+=("$name")
    printf '== %s\n%s\n' "$name" "$out"
  fi
}

# --- Add this repo's checks below. Examples: ---------------------------------------------
# Terraform:
#   run "terraform fmt" terraform fmt -check -recursive
#   for d in envs/*/; do run "validate $d" terraform -chdir="$d" validate; done  # after init -backend=false
# Python (tools from a hash-pinned requirements file):
#   run "ruff" ruff check .
#   run "pytest" python3 -m pytest tests -q
# ----------------------------------------------------------------------------------------
run "check.sh syntax" bash -n scripts/check.sh

if ((${#failures[@]})); then
  echo
  echo "FAILED (${#failures[@]}):"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
