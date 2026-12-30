# shellcheck shell=bash
# Regression checks for harness environment variables (e.g. filter-branch
# warning squelching). Sourced by scripts/experiment-2/selftest-perf.sh.

filter_branch_squelch_warning_checks() {
    local dir="$tmp/filter-branch-squelch"
    mkdir -p "$dir/work/rows/commands" "$dir/bin" "$dir/base-colocated/.ord" "$dir/base-plain"
    cat > "$dir/bin/fake-ord" <<'SH'
#!/bin/sh
exit 0
SH
    chmod +x "$dir/bin/fake-ord"
    (
        unset FILTER_BRANCH_SQUELCH_WARNING
        export E2E_WORK="$dir/work"
        export E2E_GIT_BIN="${ORD_GIT:-$(command -v git)}"
        export E2E_ORD_BIN="$dir/bin/fake-ord"
        e2e_prepare_environment "$dir/work"
        [ "${FILTER_BRANCH_SQUELCH_WARNING:-}" = "1" ] || exit 1
        [ "$(bash -c 'printf "%s" "${FILTER_BRANCH_SQUELCH_WARNING:-}"')" = "1" ] || exit 1

        git init -q --template= -b main "$dir/base-colocated"
        printf 'hello\n' > "$dir/base-colocated/README.md"
        printf 'marker\n' > "$dir/base-colocated/.ord/state"
        mkdir -p "$dir/base-colocated/.git/info"
        printf '/.ord/\n' >> "$dir/base-colocated/.git/info/exclude"
        git -C "$dir/base-colocated" add README.md
        git -C "$dir/base-colocated" commit -q -m 'base'
        cp -a "$dir/base-colocated/." "$dir/base-plain/"
        e2e_strip_ord_from_plain "$dir/base-plain"

        E2E_BASE_COLOCATED="$dir/base-colocated"
        E2E_BASE_PLAIN="$dir/base-plain"
        export E2E_BASE_COLOCATED E2E_BASE_PLAIN
        e2e_capture_base_fingerprints || exit 1

        local filter_row
        filter_row="$(awk -F'\t' '$1 == "filter-branch" { print; exit }' "$(e2e_commands_file)")"
        [ -n "$filter_row" ] || exit 1

        E2E_COMMAND_RESULTS=()
        E2E_COMMAND_SAME_OR_DOCUMENTED=0
        E2E_COMMAND_FAILURES=0

        local start_s="$SECONDS"
        E2E_SCENARIO_TIMEOUT=8 e2e_run_command_row "$filter_row" 1
        local elapsed_s=$((SECONDS - start_s))
        [ "$elapsed_s" -lt 8 ] || exit 1
        [ "$E2E_COMMAND_FAILURES" -eq 0 ] || exit 1
        [ "$E2E_COMMAND_SAME_OR_DOCUMENTED" -eq 1 ] || exit 1
        [ "$(cat "$dir/work/rows/commands/001-filter-branch/colocated.code")" = "0" ] || exit 1
        [ "$(cat "$dir/work/rows/commands/001-filter-branch/plain.code")" = "0" ] || exit 1
        ! grep -Fq 'FILTER_BRANCH_SQUELCH_WARNING' "$dir/work/rows/commands/001-filter-branch/colocated.err" || exit 1
        ! grep -Fq 'FILTER_BRANCH_SQUELCH_WARNING' "$dir/work/rows/commands/001-filter-branch/plain.err" || exit 1
    )
}
check 'e2e_prepare_environment exports FILTER_BRANCH_SQUELCH_WARNING=1 and filter-branch passes without sleeping' filter_branch_squelch_warning_checks
