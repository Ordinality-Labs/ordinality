#!/usr/bin/env bash
# Runs strict ShellCheck across tracked shell scripts (scripts/, .githooks/,
# actions/) and strict actionlint across tracked GitHub Actions workflows
# (.github/workflows/). Fails closed if either linter is missing.
set -euo pipefail

cd "$(dirname "$0")/.."

missing=0
if ! command -v shellcheck >/dev/null 2>&1; then
    printf 'ERROR: shellcheck is required for shell script linting but was not found on PATH.\n' >&2
    printf 'Install shellcheck (for example: sudo apt-get install -y shellcheck or brew install shellcheck).\n' >&2
    missing=1
fi
if ! command -v actionlint >/dev/null 2>&1; then
    printf 'ERROR: actionlint is required for GitHub Actions workflow linting but was not found on PATH.\n' >&2
    printf 'Install actionlint (for example: brew install actionlint or download from https://github.com/rhysd/actionlint/releases).\n' >&2
    missing=1
fi
if [[ "$missing" -ne 0 ]]; then
    exit 1
fi

is_shell_script() {
    local path="$1" first_line=""
    case "$path" in
        *.sh) return 0 ;;
    esac
    IFS= read -r first_line < "$path" || true
    case "$first_line" in
        '#!'*'/sh'|'#!'*'/sh '[!]*|'#!'*'/sh '*|'#!'*'/bash'|'#!'*'/bash '*|'#!'*'/dash'|'#!'*'/dash '*|'#!'*'env sh'|'#!'*'env sh '*|'#!'*'env bash'|'#!'*'env bash '*|'#!'*'env -S bash'*)
            return 0
            ;;
    esac
    return 1
}

shell_scripts=()
while IFS= read -r -d '' path; do
    [[ -f "$path" ]] || continue
    if is_shell_script "$path"; then
        shell_scripts+=("$path")
    fi
done < <(git ls-files -z -- scripts .githooks actions)

if [[ "${#shell_scripts[@]}" -eq 0 ]]; then
    printf 'ERROR: no tracked shell scripts found under scripts/, .githooks/, or actions/.\n' >&2
    exit 1
fi

workflow_files=()
while IFS= read -r -d '' path; do
    [[ -f "$path" ]] || continue
    workflow_files+=("$path")
done < <(git ls-files -z -- '.github/workflows/*.yml' '.github/workflows/*.yaml')

if [[ "${#workflow_files[@]}" -eq 0 ]]; then
    printf 'ERROR: no tracked workflow files found under .github/workflows/.\n' >&2
    exit 1
fi

printf 'Running shellcheck -x on %d tracked shell scripts...\n' "${#shell_scripts[@]}"
shellcheck -x -- "${shell_scripts[@]}"

printf 'Running actionlint on %d tracked workflow files...\n' "${#workflow_files[@]}"
actionlint -- "${workflow_files[@]}"

printf 'ShellCheck and actionlint passed (%d shell scripts, %d workflow files).\n' \
    "${#shell_scripts[@]}" "${#workflow_files[@]}"
