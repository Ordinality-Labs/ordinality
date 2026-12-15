#!/usr/bin/env bash
# Container entrypoint for run.sh --warm-cache. Stdin is a tar archive of main.
set -euo pipefail

repo="${1:?repository name required}"
# Match the Actions runner's checkout path for sccache's absolute path keys.
export GITHUB_WORKSPACE="/home/runner/work/$repo/$repo"
mkdir -p "$GITHUB_WORKSPACE"
cd "$GITHUB_WORKSPACE"
tar -xf -

export CI=true GITHUB_ACTIONS=true CARGO_INCREMENTAL=0
export RUSTC_WRAPPER=sccache CC="sccache cc"
: "${SCCACHE_DIR:?cache mount required}"
sccache --start-server
trap 'sccache --stop-server || true' EXIT

cargo fetch --locked
cargo deny fetch db
scripts/check.sh --compile-only
sccache --show-stats
