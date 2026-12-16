#!/usr/bin/env bash
# Validate an immutable verifier/admission checkpoint packet against an exact freeze tree.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 1 && $# -ne 3 ]]; then
  echo "usage: scripts/verifier-admission-checkpoint.sh <packet.json> [commit-sha1 tree-sha1]" >&2
  exit 2
fi
packet=$1
if [[ $# -eq 3 ]]; then
  commit=$2
  tree=$3
else
  if [[ -n $(git status --porcelain) ]]; then
    echo "verifier/admission checkpoint requires a clean exact freeze tree; pass explicit object IDs or clean the working copy first" >&2
    exit 1
  fi
  commit=$(git rev-parse HEAD)
  tree=$(git rev-parse 'HEAD^{tree}')
fi
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify-verifier-admission --commit "$commit" --tree "$tree" "$packet"
