#!/usr/bin/env bash
# Validate an immutable final unresolved-items register packet against an exact freeze tree.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 1 && $# -ne 3 ]]; then
  echo "usage: scripts/final-unresolved-items-register.sh <packet.json> [commit-sha1 tree-sha1]" >&2
  exit 2
fi
packet=$1
if [[ $# -eq 3 ]]; then
  commit=$2
  tree=$3
else
  if [[ -n $(git status --porcelain) ]]; then
    echo "final unresolved-items register validation requires a clean exact freeze tree; pass explicit object IDs or clean the working copy first" >&2
    exit 1
  fi
  commit=$(git rev-parse HEAD)
  tree=$(git rev-parse 'HEAD^{tree}')
fi
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify-final-unresolved-register --commit "$commit" --tree "$tree" "$packet"
