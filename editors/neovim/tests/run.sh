#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NVIM_BIN="${NVIM_BIN:-nvim}"

exec "$NVIM_BIN" --headless -u NONE -c "luafile ${SCRIPT_DIR}/run_tests.lua"
