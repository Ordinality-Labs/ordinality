#!/usr/bin/env bash
# Path-scoping classifier shared by GitHub Actions and local Git hooks.
# Decides whether changed files can affect Rust checks (rust) or dependency /
# build-firewall / policy checks (deps). Fails open when the diff cannot be
# read or classified so a checkout or history problem never becomes a silent
# skipped check.
#
# Modes:
#   scripts/ci-scope.sh                 GitHub Actions mode (writes rust=<bool> to GITHUB_OUTPUT)
#   scripts/ci-scope.sh --classify-stdin
#                                       Reads newline-delimited paths from stdin and prints
#                                       rust=<bool> and deps=<bool> to stdout.
set -euo pipefail

classify_paths() {
    local changed="$1"
    rust=true
    deps=true

    if [[ -z "$changed" ]]; then
        return 0
    fi

    local saw_path=false
    rust=false
    deps=false
    while IFS= read -r path; do
        path="${path%$'\r'}"
        [[ -z "$path" ]] && continue
        saw_path=true
        case "$path" in
            .github/workflows/check.yml) rust=true ;;
            .github/workflows/*|docs/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|scripts/automation/*|scripts/ci-runner/*|LICENSE*|NOTICE|.gitignore|.mergify.yml) ;;
            *) rust=true ;;
        esac
        case "$path" in
            Cargo.toml|*/Cargo.toml|Cargo.lock|deny.toml|supply-chain/*|crates/pqvcs-build-firewall/*|rust-toolchain.toml|.cargo/*|.github/workflows/check.yml)
                deps=true
                ;;
        esac
    done <<< "$changed"

    if [[ "$saw_path" != true ]]; then
        rust=true
        deps=true
    fi
}

if [[ "${1:-}" == "--classify-stdin" ]]; then
    if [[ $# -ne 1 ]]; then
        printf 'Usage: %s [--classify-stdin]\n' "$0" >&2
        exit 2
    fi
    if input="$(cat)"; then
        classify_paths "$input"
    else
        rust=true
        deps=true
    fi
    printf 'rust=%s\ndeps=%s\n' "$rust" "$deps"
    exit 0
elif [[ $# -gt 0 ]]; then
    printf 'Usage: %s [--classify-stdin]\n' "$0" >&2
    exit 2
fi

rust=true
deps=true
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
        classify_paths "$changed"
    fi
fi

echo "Changed scope: rust=$rust"
echo "rust=$rust" >> "$GITHUB_OUTPUT"
