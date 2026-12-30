#!/usr/bin/env bash
# The fast checks (about 2 minutes or less) that define "done" for this repo.
# CI (the `check` job in .github/workflows/ci.yml) and the Claude Stop hook both run this.
# Quiet on success: print details for failures only, because the hook shows just the last
# 60 lines. Slow checks belong in CI only.
# Tools (also for the cloud environment's setup script):
#   pip install --require-hashes -r requirements-dev.txt
#   pip install --no-deps --no-build-isolation .
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
PATH="$PWD/.venv/bin:$PWD/.venv/Scripts:$PATH" # a local .venv, on Linux and macOS or on Windows

failures=()

run() {
  local name=$1 out; shift
  if ! out=$("$@" 2>&1); then
    failures+=("$name")
    printf '== %s\n%s\n' "$name" "$out"
  fi
}

run "check.sh syntax" bash -n scripts/check.sh
run "ruff check" ruff check .
run "ruff format" ruff format --check .
run "pytest" pytest -q --tb=short

if ((${#failures[@]})); then
  echo
  echo "FAILED (${#failures[@]}):"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
