# shellcheck shell=bash
# Additional regression checks for parallel pair preparation and filter-branch
# warning squelching, split from scripts/experiment-2/selftest-perf.sh to stay
# within the file-size ratchet limit. Sourced by selftest-perf.sh.

parallel_prepare_pair_checks() {
    local dir="$tmp/prepare-pair"
    mkdir -p "$dir/base-colocated/.ord" "$dir/base-plain"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        git init -q --template= -b main "$dir/base-colocated"
        git -C "$dir/base-colocated" config user.name 'Selftest'
        git -C "$dir/base-colocated" config user.email 'selftest@example.invalid'
        printf 'hello\n' > "$dir/base-colocated/README.md"
        printf 'marker\n' > "$dir/base-colocated/.ord/state"
        git -C "$dir/base-colocated" add README.md
        git -C "$dir/base-colocated" commit -q -m 'base'
        cp -a "$dir/base-colocated/." "$dir/base-plain/"
        e2e_strip_ord_from_plain "$dir/base-plain"
        git clone -q --bare "$dir/base-colocated" "$dir/base-remote.git"

        E2E_BASE_COLOCATED="$dir/base-colocated"
        E2E_BASE_PLAIN="$dir/base-plain"
        E2E_BASE_REMOTE="$dir/base-remote.git"
        export E2E_BASE_COLOCATED E2E_BASE_PLAIN E2E_BASE_REMOTE

        # 1. Parallel base + remote copy succeeds and configures origin on both sides
        e2e_prepare_pair "$dir/row-ok" - 1 || exit 1
        [ -f "$dir/row-ok/colocated/README.md" ] && [ -d "$dir/row-ok/colocated/.ord" ] || exit 1
        [ -f "$dir/row-ok/plain/README.md" ] && [ ! -d "$dir/row-ok/plain/.ord" ] || exit 1
        [ -d "$dir/row-ok/remote-colocated.git" ] && [ -d "$dir/row-ok/remote-plain.git" ] || exit 1
        [ "$(git -C "$dir/row-ok/colocated" remote get-url origin)" = "$dir/row-ok/remote-colocated.git" ] || exit 1
        [ "$(git -C "$dir/row-ok/plain" remote get-url origin)" = "$dir/row-ok/remote-plain.git" ] || exit 1

        # 2. Failure in colocated copy propagates non-zero when plain copy succeeds
        ! E2E_BASE_COLOCATED="$dir/does-not-exist" e2e_prepare_pair "$dir/row-fail-c" - 0 2>/dev/null || exit 1

        # 3. Failure in plain copy propagates non-zero when colocated copy succeeds
        mkdir -p "$dir/row-fail-p"
        printf 'blocker\n' > "$dir/row-fail-p/plain"
        ! e2e_prepare_pair "$dir/row-fail-p" - 0 2>/dev/null || exit 1

        # 4. Failure in parallel remote copy propagates non-zero
        mkdir -p "$dir/row-fail-r"
        printf 'blocker\n' > "$dir/row-fail-r/remote-plain.git"
        ! e2e_prepare_pair "$dir/row-fail-r" - 1 2>/dev/null || exit 1
    )
}
check 'e2e_prepare_pair overlaps base/remote copies and propagates copy failures' parallel_prepare_pair_checks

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
