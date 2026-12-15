#!/usr/bin/env bash
# GitHub Actions step: decide whether the changed files can affect the Rust checks.
# Fail open (rust=true) when the diff cannot be classified, so a checkout or history
# problem never becomes a silent skipped check.
set -euo pipefail

rust=true
if [[ "${EVENT_NAME:-}" == "pull_request" ]]; then
    if ! changed="$(git diff --name-only "$BASE_SHA...$HEAD_SHA" 2>/dev/null)" || [[ -z "$changed" ]]; then
        rust=true
    else
        rust=false
        while IFS= read -r path; do
            [[ -z "$path" ]] && continue
            case "$path" in
                .github/workflows/check.yml) rust=true ;;
                docs/*|*.md|.kiro/*|scripts/automation/*|scripts/ci-runner/*|LICENSE*|.gitignore) ;;
                *) rust=true ;;
            esac
        done <<< "$changed"
    fi
fi

echo "Changed scope: rust=$rust"
echo "rust=$rust" >> "$GITHUB_OUTPUT"
