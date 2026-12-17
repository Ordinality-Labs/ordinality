#!/usr/bin/env bash
# Validate an immutable independent acceptance evidence packet against an exact freeze tree.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 1 && $# -ne 3 ]]; then
  echo "usage: scripts/independent-acceptance.sh <packet.json> [commit-sha1 tree-sha1]" >&2
  exit 2
fi
packet=$1
if [[ $# -eq 3 ]]; then
  commit=$2
  tree=$3
else
  if [[ -n $(git status --porcelain) ]]; then
    echo "independent acceptance validation requires a clean exact freeze tree; pass explicit object IDs or clean the working copy first" >&2
    exit 1
  fi
  commit=$(git rev-parse HEAD)
  tree=$(git rev-parse 'HEAD^{tree}')
fi
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify-independent-acceptance --commit "$commit" --tree "$tree" "$packet"
