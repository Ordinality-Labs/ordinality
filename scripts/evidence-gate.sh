#!/usr/bin/env bash
# Validate immutable Linux/Windows evidence artifacts against this exact clean freeze tree.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 1 && $# -ne 3 ]]; then
  echo "usage: scripts/evidence-gate.sh <artifact-dir> [commit-sha1 tree-sha1]" >&2
  exit 2
fi
artifact_dir=$1
if [[ $# -eq 3 ]]; then
  commit=$2
  tree=$3
else
  if [[ -n $(git status --porcelain) ]]; then
    echo "evidence gate requires a clean exact freeze tree; commit or clean the working copy first" >&2
    exit 1
  fi
  commit=$(git rev-parse HEAD)
  tree=$(git rev-parse 'HEAD^{tree}')
fi
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- verify --commit "$commit" --tree "$tree" "$artifact_dir"
