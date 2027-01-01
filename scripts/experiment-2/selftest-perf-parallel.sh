# shellcheck shell=bash
# Regression checks for parallel postchecks, parallel pair preparation, and
# filter-branch warning suppression. Sourced by
# scripts/experiment-2/selftest-perf.sh.

parallel_postchecks_order_and_notes() {
    local dir="$tmp/postchecks-parallel"
    mkdir -p "$dir/bin" "$dir/row-fail/colocated/.ord" "$dir/row-fail/plain" \
        "$dir/row-undoc/colocated" "$dir/row-undoc/plain" \
        "$dir/row-doc/colocated" "$dir/row-doc/plain"
    cat > "$dir/bin/fake-git" <<'SH'
#!/bin/sh
repo=""
if [ "${1:-}" = "-C" ]; then repo="$2"; shift 2; fi
[ "${1:-}" = "fsck" ] || exit 0
case "$repo" in
    */colocated)
        sleep 0.1
        printf 'fsck-c-out\n'
        printf 'fsck-c-err\n' >&2
        [ -n "${ORDER_LOG:-}" ] && printf 'fsck-c-done\n' >> "$ORDER_LOG"
        exit "${FSCK_C_RC:-0}"
        ;;
    */plain)
        printf 'fsck-p-out\n'
        printf 'fsck-p-err\n' >&2
        exit "${FSCK_P_RC:-0}"
        ;;
esac
SH
    cat > "$dir/bin/fake-ord" <<'SH'
#!/bin/sh
case "$*" in
    "git sync")
        [ -n "${ORDER_LOG:-}" ] && printf 'ord-sync-start\n' >> "$ORDER_LOG"
        printf 'sync-out\n'
        printf 'sync-err\n' >&2
        [ -n "${ORDER_LOG:-}" ] && printf 'ord-sync-done\n' >> "$ORDER_LOG"
        exit "${ORD_SYNC_RC:-0}"
        ;;
    status)
        [ -n "${ORDER_LOG:-}" ] && printf 'ord-status-start\n' >> "$ORDER_LOG"
        sleep 0.1
        printf 'status-out\n'
        printf 'status-err\n' >&2
        exit "${ORD_STATUS_RC:-0}"
        ;;
    verify)
        [ -n "${ORDER_LOG:-}" ] && printf 'ord-verify-start\n' >> "$ORDER_LOG"
        printf 'verify-out\n'
        printf 'verify-err\n' >&2
        exit "${ORD_VERIFY_RC:-0}"
        ;;
esac
exit 9
SH
    chmod +x "$dir/bin/fake-git" "$dir/bin/fake-ord"
    (
        export E2E_GIT_BIN="$dir/bin/fake-git" E2E_ORD_BIN="$dir/bin/fake-ord"
        # 1. All 5 checks fail in reverse completion order -> deterministic E2E_ROW_PROBLEMS order & preserved artifacts
        E2E_ROW_PROBLEMS=() E2E_ROW_NOTES=()
        ORDER_LOG="$dir/row-fail/order.log" FSCK_C_RC=1 FSCK_P_RC=1 ORD_SYNC_RC=2 ORD_STATUS_RC=3 ORD_VERIFY_RC=4 \
            e2e_run_postchecks "$dir/row-fail" "$dir/row-fail/colocated" "$dir/row-fail/plain" change - -
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 5 ] || exit 1
        [[ "${E2E_ROW_PROBLEMS[0]}" == *"fsck --strict failed in the colocated repository: fsck-c-err" ]] || exit 1
        [[ "${E2E_ROW_PROBLEMS[1]}" == *"fsck --strict failed in the plain repository: fsck-p-err" ]] || exit 1
        [[ "${E2E_ROW_PROBLEMS[2]}" == *"ord git sync failed"*"sync-err" ]] || exit 1
        [[ "${E2E_ROW_PROBLEMS[3]}" == *"ord status failed"*"status-err" ]] || exit 1
        [[ "${E2E_ROW_PROBLEMS[4]}" == *"ord verify failed"*"verify-err" ]] || exit 1
        [ "$(cat "$dir/row-fail/fsck-colocated.out")" = "fsck-c-out" ] && [ "$(cat "$dir/row-fail/fsck-plain.out")" = "fsck-p-out" ] || exit 1
        [ "$(cat "$dir/row-fail/ord-sync.out")" = "sync-out" ] && [ "$(cat "$dir/row-fail/ord-status.out")" = "status-out" ] && [ "$(cat "$dir/row-fail/ord-verify.out")" = "verify-out" ] || exit 1
        # Verify ord git sync ran after fsck-colocated and before ord status/verify
        [ "$(sed -n '1p' "$dir/row-fail/order.log")" = "fsck-c-done" ] || exit 1
        [ "$(sed -n '2p' "$dir/row-fail/order.log")" = "ord-sync-start" ] || exit 1
        [ "$(sed -n '3p' "$dir/row-fail/order.log")" = "ord-sync-done" ] || exit 1

        # 2. Missing .ord with guide='-' records problem and skips ord postchecks
        E2E_ROW_PROBLEMS=() E2E_ROW_NOTES=()
        e2e_run_postchecks "$dir/row-undoc" "$dir/row-undoc/colocated" "$dir/row-undoc/plain" change - -
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] && [ "${#E2E_ROW_NOTES[@]}" -eq 0 ] || exit 1
        [[ "${E2E_ROW_PROBLEMS[0]}" == *"removed .ord unexpectedly"* ]] || exit 1
        [ ! -e "$dir/row-undoc/ord-sync.out" ] || exit 1

        # 3. Missing .ord with documented guide records note and skips ord postchecks
        E2E_ROW_PROBLEMS=() E2E_ROW_NOTES=()
        e2e_run_postchecks "$dir/row-doc" "$dir/row-doc/colocated" "$dir/row-doc/plain" change '#doc' -
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] && [ "${#E2E_ROW_NOTES[@]}" -eq 1 ] || exit 1
        [[ "${E2E_ROW_NOTES[0]}" == *".ord was removed by the documented scenario"* ]] || exit 1
        [ ! -e "$dir/row-doc/ord-sync.out" ] || exit 1
    )
}
check 'e2e_run_postchecks preserves deterministic problem order, sync ordering, and .ord removal notes' parallel_postchecks_order_and_notes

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

cached_setup_fixtures_parity() {
    local dir="$tmp/setup-cache-parity"
    mkdir -p "$dir/work" "$dir/root/scripts/experiment-2" "$dir/base-colocated/.ord" "$dir/base-plain"
    (
        export E2E_WORK="$dir/work"
        export E2E_ROOT="$dir/root"
        export E2E_GIT_BIN="${ORD_GIT:-$(command -v git)}"
        export E2E_JOBS=1
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        export GIT_AUTHOR_DATE='1700000000 +0000'
        export GIT_COMMITTER_DATE='1700000000 +0000'
        : > "$GIT_CONFIG_GLOBAL"

        git init -q --template= -b main "$dir/base-colocated"
        git -C "$dir/base-colocated" config user.name 'Selftest'
        git -C "$dir/base-colocated" config user.email 'selftest@example.invalid'
        printf 'line one\n' > "$dir/base-colocated/README.md"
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

        # Build an uncached reference pair for prepare_topic.
        e2e_prepare_pair "$dir/ref-topic" prepare_topic 0 || exit 1
        e2e_capture_state "$dir/ref-topic/colocated" "$dir/ref-topic-c.state" || exit 1
        e2e_capture_state "$dir/ref-topic/plain" "$dir/ref-topic-p.state" || exit 1

        # Matrix with repeated prepare_topic (2x) and single-use prepare_tag (1x).
        cat > "$E2E_ROOT/scripts/experiment-2/commands.tsv" <<'TSV'
command	category	setup	scenario	expected	guide
diff	inspect	prepare_topic	git log --oneline -1 topic	0	-
status	inspect	prepare_topic	git log --oneline -1 topic	0	-
describe	inspect	prepare_tag	git describe --tags	0	-
TSV
        e2e_command_available() { return 0; }
        E2E_COMMAND_RESULTS=()
        E2E_COMMAND_SAME_OR_DOCUMENTED=0
        E2E_COMMAND_FAILURES=0

        e2e_run_command_matrix >/dev/null || exit 1
        [ "$E2E_COMMAND_FAILURES" -eq 0 ] || exit 1
        [ "$E2E_COMMAND_SAME_OR_DOCUMENTED" -eq 3 ] || exit 1

        # Repeated setup was cached; single-use setup was not cached.
        [ -d "$E2E_WORK/setup-cache/prepare_topic/colocated" ] || exit 1
        [ -d "$E2E_WORK/setup-cache/prepare_topic/plain" ] || exit 1
        [ ! -d "$E2E_WORK/setup-cache/prepare_tag" ] || exit 1

        # Cached rows did not run per-row setup.out and match uncached reference byte for byte.
        [ ! -e "$E2E_WORK/rows/commands/001-diff/setup.out" ] || exit 1
        [ ! -e "$E2E_WORK/rows/commands/002-status/setup.out" ] || exit 1
        [ -e "$E2E_WORK/rows/commands/003-describe/setup.out" ] || exit 1
        cmp -s "$dir/ref-topic-c.state" "$E2E_WORK/rows/commands/001-diff/state-colocated" || exit 1
        cmp -s "$dir/ref-topic-p.state" "$E2E_WORK/rows/commands/001-diff/state-plain" || exit 1
        cmp -s "$dir/ref-topic-c.state" "$E2E_WORK/rows/commands/002-status/state-colocated" || exit 1
        cmp -s "$dir/ref-topic-p.state" "$E2E_WORK/rows/commands/002-status/state-plain" || exit 1

        # If cache creation fails, e2e_prepare_pair falls back to per-row setup cleanly.
        rm -rf "$E2E_WORK/setup-cache"
        ! E2E_BASE_COLOCATED="$dir/does-not-exist" e2e_build_setup_cache_entry prepare_topic 2>/dev/null || exit 1
        [ ! -d "$E2E_WORK/setup-cache/prepare_topic" ] || exit 1
        e2e_prepare_pair "$dir/fallback-row" prepare_topic 0 || exit 1
        [ -e "$dir/fallback-row/setup.out" ] || exit 1
        e2e_capture_state "$dir/fallback-row/colocated" "$dir/fallback-c.state" || exit 1
        e2e_capture_state "$dir/fallback-row/plain" "$dir/fallback-p.state" || exit 1
        cmp -s "$dir/ref-topic-c.state" "$dir/fallback-c.state" || exit 1
        cmp -s "$dir/ref-topic-p.state" "$dir/fallback-p.state" || exit 1
    )
}
check 'repeated pure setups are cached once with byte-identical parity and fallback on cache failure' cached_setup_fixtures_parity

compare_files_short_circuit_and_batched_mkdir() {
    local dir="$tmp/compare-and-mkdir"
    mkdir -p "$dir/work"
    (
        : > "$dir/empty-a"
        : > "$dir/empty-b"
        printf 'x\n' > "$dir/nonempty"
        printf 'x\n' > "$dir/nonempty-copy"
        printf 'x' > "$dir/nonempty-no-nl"
        printf 'y\n' > "$dir/nonempty-diff"

        # Same path, empty-pair, empty-vs-nonempty, and small text comparisons succeed without invoking cmp.
        cmp() { echo "unexpected cmp" >&2; return 99; }
        E2E_ROW_PROBLEMS=()
        e2e_compare_files same "$dir/nonempty" "$dir/nonempty"
        e2e_compare_files empty "$dir/empty-a" "$dir/empty-b"
        e2e_compare_files small-match "$dir/nonempty" "$dir/nonempty-copy"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] || exit 1
        e2e_compare_files small-diff "$dir/nonempty" "$dir/nonempty-diff"
        e2e_compare_files trailing-nl "$dir/nonempty" "$dir/nonempty-no-nl"
        e2e_compare_files empty-vs-nonempty "$dir/empty-a" "$dir/nonempty"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 3 ] || exit 1
        unset -f cmp

        # Missing file still reports a problem.
        E2E_ROW_PROBLEMS=()
        e2e_compare_files missing "$dir/does-not-exist" "$dir/does-not-exist"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1

        # Binary (NUL-byte) files fall back to cmp -s and detect post-NUL differences.
        printf 'head\0tail-a\n' > "$dir/bin-a"
        printf 'head\0tail-a\n' > "$dir/bin-a-copy"
        printf 'head\0tail-b\n' > "$dir/bin-b"
        E2E_ROW_PROBLEMS=()
        e2e_compare_files bin-same "$dir/bin-a" "$dir/bin-a-copy"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] || exit 1
        e2e_compare_files bin-diff "$dir/bin-a" "$dir/bin-b"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1

        # Large (> 64 KiB) files fall back to cmp -s and detect differences past byte 65537.
        awk 'BEGIN { for (i = 0; i < 4200; i++) printf "0123456789abcdef\n" }' > "$dir/large-a"
        cp "$dir/large-a" "$dir/large-a-copy"
        cp "$dir/large-a" "$dir/large-b"
        printf 'tail-a\n' >> "$dir/large-a"
        printf 'tail-a\n' >> "$dir/large-a-copy"
        printf 'tail-b\n' >> "$dir/large-b"
        E2E_ROW_PROBLEMS=()
        e2e_compare_files large-same "$dir/large-a" "$dir/large-a-copy"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ] || exit 1
        e2e_compare_files large-diff "$dir/large-a" "$dir/large-b"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1

        # Batched row directory creation in e2e_run_command_matrix and e2e_run_drift_matrix.
        export E2E_WORK="$dir/work" E2E_ROOT="$dir/root" E2E_JOBS=1
        mkdir -p "$E2E_ROOT/scripts/experiment-2"
        printf 'command\tcategory\tsetup\tscenario\texpected\tguide\nstatus\tinspect\t-\ttrue\t0\t-\n' > "$E2E_ROOT/scripts/experiment-2/commands.tsv"
        printf 'case\texpected\tsteps\nd1\tretained\ttrue\n' > "$E2E_ROOT/scripts/experiment-2/drift.tsv"
        e2e_command_available() { return 0; }
        e2e_run_command_row() {
            [ -d "$E2E_WORK/rows/commands/001-status" ] || exit 1
            [ "${E2E_SKIP_TEMP_CLEANUP:-0}" = "1" ] || exit 1
        }
        e2e_run_drift_row() { [ -d "$E2E_WORK/rows/drift/001-d1" ] || exit 1; }
        e2e_run_command_matrix >/dev/null || exit 1
        e2e_run_drift_matrix >/dev/null || exit 1
    )
}
check 'e2e_compare_files short-circuits empty/identical/small text pairs, falls back for binary/large files, and matrices batch-create row directories' compare_files_short_circuit_and_batched_mkdir
