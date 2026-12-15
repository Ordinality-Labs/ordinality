#!/usr/bin/env bash
# GitHub Actions step: decide whether the changed files can affect the Rust checks.
# Fail open (rust=true) when the diff cannot be classified, so a checkout or history
# problem never becomes a silent skipped check.
set -euo pipefail

rust=true
if [[ "${EVENT_NAME:-}" == "pull_request" ]]; then
    changed=""
    if [[ -n "${BASE_SHA:-}" && -n "${HEAD_SHA:-}" ]]; then
        changed="$(git diff --name-only "$BASE_SHA...$HEAD_SHA" 2>/dev/null || true)"
    fi

    # A shallow pull_request checkout normally cannot resolve the three-dot diff.
    # Ask GitHub for the comparison between the event's exact base and head commits;
    # unlike the pull-request files endpoint, this cannot drift to a newer head on rerun.
    if [[ -z "$changed" ]]; then
        repo="${GH_REPO:-${GITHUB_REPOSITORY:-}}"
        if [[ -n "$repo" && -n "${BASE_SHA:-}" && -n "${HEAD_SHA:-}" ]] && command -v gh >/dev/null 2>&1; then
            if api_files="$(gh api "repos/${repo}/compare/${BASE_SHA}...${HEAD_SHA}" --jq '.files[].filename' 2>/dev/null)" && [[ -n "$api_files" ]]; then
                file_count="$(printf '%s\n' "$api_files" | grep -c . || true)"
                # The compare endpoint truncates its file list at 300 entries. Treat the
                # ceiling as unknown rather than risk classifying a partial list.
                if [[ "$file_count" -gt 0 && "$file_count" -lt 300 ]]; then
                    changed="$api_files"
                fi
            fi
        fi
    fi

    if [[ -z "$changed" ]]; then
        rust=true
    else
        rust=false
        while IFS= read -r path; do
            [[ -z "$path" ]] && continue
            case "$path" in
                .github/workflows/check.yml) rust=true ;;
                .github/workflows/*|docs/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|scripts/automation/*|scripts/ci-runner/*|LICENSE*|NOTICE|.gitignore|.mergify.yml) ;;
                *) rust=true ;;
            esac
        done <<< "$changed"
    fi
fi

echo "Changed scope: rust=$rust"
echo "rust=$rust" >> "$GITHUB_OUTPUT"
