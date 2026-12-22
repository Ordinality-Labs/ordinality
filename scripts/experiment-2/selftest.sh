#!/usr/bin/env bash
# Self-test for the Experiment 2 harness's scenario supervision: a scenario
# that never started must not count as a result, and a rejected `timeout`
# must stop the harness before any row. Needs only bash and coreutils.
# Usage (from anywhere):  scripts/experiment-2/selftest.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
E2E_ROOT="$PWD"
export E2E_ROOT
# shellcheck source=scripts/experiment-2/lib.sh
source scripts/experiment-2/lib.sh

tmp="$(mktemp -d)"
slow_pid=""
cleanup() {
    if [ -n "$slow_pid" ]; then
        kill "$slow_pid" 2>/dev/null || true
        wait "$slow_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
failures=0
check() {
    local name="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n' "$name"
        failures=$((failures + 1))
    fi
}

# A `timeout` like BusyBox's that rejects --kill-after.
mkdir -p "$tmp/rejecting" "$tmp/repo"
if command -v timeout >/dev/null 2>&1; then
    # Start the 1-second timeout check early so it overlaps with the other
    # checks, using dedicated output/error files to avoid racing on $tmp/out.
    E2E_SCENARIO_TIMEOUT=1 e2e_run_eval "$tmp/repo" 'sleep 10' "$tmp/slow.out" "$tmp/slow.err" "" "$tmp" "" >"$tmp/slow.code" &
    slow_pid=$!
fi
cat > "$tmp/rejecting/timeout" <<'SH'
#!/bin/sh
echo "timeout: unrecognized option '$1'" >&2
exit 125
SH
chmod +x "$tmp/rejecting/timeout"
rejecting_path="$tmp/rejecting:$PATH"

supervisor_rejects() {
    ! PATH="$rejecting_path" e2e_validate_supervisor 2>/dev/null
}
check 'a timeout that rejects its options stops the harness' supervisor_rejects

duration_rejected() {
    ! E2E_SCENARIO_TIMEOUT="$1" e2e_validate_supervisor 2>/dev/null
}
check 'a non-numeric duration stops the harness' duration_rejected 2m
check 'a zero duration stops the harness' duration_rejected 00

run_eval() {
    e2e_run_eval "$tmp/repo" "$1" "$tmp/out" "$tmp/err" "" "$tmp" ""
}

never_started() {
    local code
    code="$(PATH="$rejecting_path" run_eval 'git --version')"
    e2e_launch_failed "$code"
}
check 'a rejected launch is reported as launch-failed' never_started

matching_launch_failures_fail() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes launch-failed:125 launch-failed:125 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ]
}
check 'matching launch failures are a row problem' matching_launch_failures_fail

one_sided_launch_failure_fails() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 0 launch-failed:126 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ]
}
check 'a one-sided launch failure is a row problem' one_sided_launch_failure_fails

matching_statuses_pass() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 1 1 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ]
}
check 'matching scenario statuses are not a problem' matching_statuses_pass

timeouts_fail() {
    E2E_ROW_PROBLEMS=()
    e2e_check_scenario_codes 124 124 "$tmp/err" "$tmp/err"
    [ "${#E2E_ROW_PROBLEMS[@]}" -ge 1 ]
}
check 'matching timeouts are a row problem' timeouts_fail

if command -v timeout >/dev/null 2>&1; then
    check 'the system timeout passes validation' e2e_validate_supervisor
    scenario_status() {
        [ "$(run_eval "$1")" = "$2" ] && [ ! -e "$tmp/out.started" ]
    }
    check 'a scenario exit status passes through' scenario_status 'exit 3' 3
    check 'a successful scenario reports 0' scenario_status 'true' 0
    unset_variable_fails() {
        local code
        code="$(run_eval 'echo "$experiment_selftest_unset"')"
        ! e2e_launch_failed "$code" && [ "$code" != 0 ]
    }
    check 'scenarios run with set -u' unset_variable_fails
fi

missing_fault_binary_fails() {
    local code=0
    E2E_SOR_FAULT_BIN='' sor_fault index-done "$tmp/fault" save 2>/dev/null || code=$?
    [ "$code" = 90 ]
}
check 'fault rows fail without a fault-injection ord binary' missing_fault_binary_fails

if [ -n "$slow_pid" ]; then
    slow_scenario_times_out() {
        local rc=0 code
        wait "$slow_pid" || rc=$?
        slow_pid=""
        code="$(cat "$tmp/slow.code" 2>/dev/null || true)"
        [ "$rc" -eq 0 ] && [ "$code" = 124 ] && [ ! -e "$tmp/slow.out.started" ]
    }
    check 'a slow scenario times out with 124' slow_scenario_times_out
fi

if [ "$failures" -ne 0 ]; then
    printf 'experiment-2 self-test: %s failure(s)\n' "$failures" >&2
    exit 1
fi
printf 'experiment-2 self-test: all checks passed\n'
