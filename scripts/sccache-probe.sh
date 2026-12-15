#!/usr/bin/env bash
# GitHub Actions step: use sccache for later steps only when a server answers.
#
# `sccache --show-stats` exits 0 with empty counters when no server is running, so
# liveness is read from its JSON output: `effective_cache_mode` is null unless the
# stats came from a server. Clear inherited wrappers on failure so a missing
# or failed sccache server cannot block the checks.
set -euo pipefail

sccache_live() {
    sccache --show-stats --stats-format=json 2>/dev/null | grep '"effective_cache_mode":"' > /dev/null
}

if command -v sccache >/dev/null 2>&1 &&
    { sccache_live || { sccache --start-server >/dev/null 2>&1 && sccache_live; }; }; then
    echo "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"
    if [[ -z "${CC:-}" ]] && { [[ -n "${SCCACHE_DIR:-}" ]] || [[ "${SCCACHE_GHA_ENABLED:-}" == "on" && "$(uname -s)" == "Linux" ]]; }; then
        echo "CC=sccache cc" >> "$GITHUB_ENV"
    fi
    echo "enabled=true" >> "$GITHUB_OUTPUT"
else
    echo "sccache: no live server; building without a wrapper"
    echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    echo "CARGO_BUILD_RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    echo "enabled=false" >> "$GITHUB_OUTPUT"
fi
