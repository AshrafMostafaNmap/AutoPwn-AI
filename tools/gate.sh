#!/usr/bin/env bash
# The local exit gate: lint, layer contract, tests. Run in WSL from the repository root.
#   tools/gate.sh [pytest arguments]
# Uses the Python in $VENV (default ~/.venvs/autopwn). Set AUTOPWN_TEST_PG and
# AUTOPWN_TEST_REDIS to include the tests that need PostgreSQL and Redis.
set -euo pipefail
cd "$(dirname "$0")/.."
bin="${VENV:-$HOME/.venvs/autopwn}/bin"
"$bin/ruff" check autopwn tests tools
if lint_out="$("$bin/lint-imports" --no-cache 2>&1)"; then
  printf '%s\n' "$lint_out" | tail -n 12
else
  printf '%s\n' "$lint_out" >&2
  exit 1
fi
"$bin/python" -m pytest -q -p no:cacheprovider "$@"
