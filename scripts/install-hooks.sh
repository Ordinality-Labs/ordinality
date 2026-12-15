#!/usr/bin/env bash
# Configures Git to use the repository's tracked hooks in .githooks and verifies
# that hook scripts are present and executable.
#
# Usage (from anywhere inside the repository):
#   scripts/install-hooks.sh
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd -P)"
repo_root="$(git -C "$script_dir/.." rev-parse --show-toplevel)"
cd "$repo_root"

hooks=(pre-commit pre-push)
for hook in "${hooks[@]}"; do
    hook_path=".githooks/$hook"
    if [[ ! -f "$hook_path" ]]; then
        printf 'install-hooks: missing hook script: %s\n' "$hook_path" >&2
        exit 1
    fi
    chmod +x "$hook_path"
    if [[ ! -x "$hook_path" ]]; then
        printf 'install-hooks: hook script is not executable: %s\n' "$hook_path" >&2
        exit 1
    fi
done

git config core.hooksPath .githooks

configured="$(git config --get core.hooksPath)"
if [[ "$configured" != ".githooks" ]]; then
    printf 'install-hooks: expected core.hooksPath=.githooks, got: %s\n' "$configured" >&2
    exit 1
fi

printf 'Configured Git hooks: core.hooksPath=%s\n' "$configured"
printf 'Active hooks: .githooks/pre-commit, .githooks/pre-push\n'

if ! command -v cargo-deny >/dev/null 2>&1; then
    printf 'Note: cargo-deny is not on PATH; pre-commit will require it. Install with:\n' >&2
    printf '  cargo install --locked cargo-deny --version 0.22.3\n' >&2
fi
