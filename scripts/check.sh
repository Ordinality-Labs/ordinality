#!/usr/bin/env bash
# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Linux and macOS counterpart of scripts/check.ps1; keep the two
# in step. Usage (from anywhere):  scripts/check.sh [--compile-only] [features]
#
#   features   extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   --worker <nextest args...>  local static checks plus targeted tests, not full CI

set -euo pipefail
cd "$(dirname "$0")/.."

compile_only=
worker_tests=()
nextest=(cargo nextest run --locked)
if [[ "${1:-}" = --worker ]]; then
    shift
    if [[ $# -eq 0 ]] || ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "Worker checks require cargo-nextest and explicit test arguments (e.g. -p pqvcs-cli -E 'test(prop_verify)')." >&2
        exit 2
    fi
    worker_tests=("$@")
    shift "$#"
elif [[ "${1:-}" = --compile-only ]]; then
    compile_only=1
    nextest+=(--no-run)
    shift
fi
feature_args=()
if [[ $# -gt 0 && -n "$1" ]]; then
    feature_args=(--features "pqvcs-kernel/$1")
fi

# Use mold when installed on x86-64 Linux without breaking hosts that lack it.
# Probe a link through the effective linker driver first: older compilers (for
# example unpatched GCC 11) reject -fuse-ld=mold, so keep the default linker
# when the probe fails.
mold_link_works() {
    local driver="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-cc}" dir rc=0
    dir="$(mktemp -d)" || return 1
    printf 'int main(void) { return 0; }\n' >"$dir/probe.c"
    "$driver" -fuse-ld=mold "$dir/probe.c" -o "$dir/probe" >/dev/null 2>&1 || rc=$?
    rm -rf "$dir"
    return "$rc"
}
if [[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 && -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" ]] \
    && command -v mold >/dev/null 2>&1 && mold_link_works; then
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=mold"
fi

# sccache bypasses caching when Cargo enables incremental compilation.
if [[ -z "${CARGO_INCREMENTAL:-}" && "${RUSTC_WRAPPER:-}" == *sccache* ]]; then
    export CARGO_INCREMENTAL=0
fi

if [[ -n "${CI:-}" ]]; then
    nextest+=(--profile ci)
fi

step() {
    local name="$1"
    shift
    printf '\033[36m==> %s\033[0m\n' "$name"
    if ! "$@"; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        exit 1
    fi
}

# Runs a test command while proving at least one test passed. `cargo test`
# exits zero for a mistyped filter that matches nothing, and older nextest
# configurations could be told to pass empty selections; both failure modes
# must not become silent check-script success. Output still streams live.
step_tests() {
    local name="$1" log rc total line
    shift
    log="$(mktemp)" || exit 1
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" 2>&1 | tee "$log"; then
        rc=0
    else
        rc=$?
    fi

    total=0
    # Piped cargo output is normally plain already; strip CSI sequences anyway
    # so a caller-forced color mode cannot hide the passed-test count.
    while IFS= read -r line; do
        if [[ "$line" =~ ([0-9]+)[[:space:]]+passed ]]; then
            total=$((total + BASH_REMATCH[1]))
        fi
    done < <(sed -E 's/\x1B\[[0-9;?]*[A-Za-z]//g' "$log")
    rm -f "$log"

    if [[ "$rc" -ne 0 ]]; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        exit "$rc"
    fi
    if [[ "$total" -eq 0 ]]; then
        printf '\033[31mFAILED: %s (no tests passed; empty filter or skipped run)\033[0m\n' "$name"
        exit 1
    fi
}

if [[ -z "$compile_only" ]]; then
    step "cargo fmt --check" cargo fmt --all -- --check
fi
step "locked dependency qualification and build firewall" cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .
if (( ${#worker_tests[@]} )); then
    step "cargo check (default features)" cargo check --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo check (no default features)" cargo check --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features
fi
step "cargo clippy" cargo clippy --locked --workspace --all-targets ${feature_args[@]+"${feature_args[@]}"} -- -D warnings
step "cargo clippy (fault injection)" cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings
# The interim (no context-string) backend must keep building and linting
# in the kernel, the signing tool (on-ramp Requirement 1.7), the ord CLI
# (M2 Requirement 1.6) and the key-file crate (M2 task 4.1).
# Run all four packages in one Cargo invocation so dependency features unify
# instead of rebuilding aws-lc-sys and syn per crate.
step "cargo clippy (no default features)" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --all-targets --no-default-features -- -D warnings
if (( ${#worker_tests[@]} )); then
    step_tests "worker: targeted nextest" "${nextest[@]}" "${worker_tests[@]}"
    # Separate selection so a misspelled worker filter still fails on its own.
    python=python3
    if ! command -v python3 >/dev/null 2>&1; then python=python; fi
    review=$("$python" scripts/automation/review_check.py)
    if [[ -n "$review" ]]; then
        printf '%s\n' "$review"
        step_tests "worker: M4 binding, retry and durability regressions" "${nextest[@]}" \
            -p pqvcs-server-core -p pqvcs-server-sim --lib --test integration \
            -E 'test(/^proof_composition::tests::(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)'
    fi
    printf 'Worker checks passed (targeted tests only; full CI still required).\n'
    exit 0
fi
# The interim build reruns only the tests whose behavior depends on the active
# signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
# module named `backend_tests` (unit tests) or `backend_*` (modules of
# tests/integration/main.rs). Both runners match `backend_` anywhere in the
# test's path.
interim=(-p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features)
if command -v cargo-nextest >/dev/null 2>&1; then
    if [[ -n "$compile_only" ]]; then
        step "cargo nextest run (compile only)" "${nextest[@]}" --workspace ${feature_args[@]+"${feature_args[@]}"}
        step "cargo nextest run (compile only, no default features)" "${nextest[@]}" "${interim[@]}" -E 'test(backend_)'
        step "cargo nextest run (compile only, fault injection)" "${nextest[@]}" -p pqvcs-cli --features fault-injection -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env) | test(fault::process)'
    else
        # Extra caller-selected features are outside the canonical qualification matrix.
        if [[ ${#feature_args[@]} -gt 0 ]]; then
            step_tests "cargo nextest run (extra features)" "${nextest[@]}" --workspace --exclude pqvcs-server-core ${feature_args[@]+"${feature_args[@]}"}
        fi
        step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- ${feature_args[@]+"${feature_args[@]}"}
        step "cargo test --doc" cargo test --locked --doc --workspace ${feature_args[@]+"${feature_args[@]}"}
        # The adapter is the execution lane for the canonical default, backend,
        # fault-injection and production-refusal selectors; running those lanes
        # separately would duplicate the full test matrix.
        step "feature qualification exact-selector execution comparison" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
            step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        fi
    fi
elif [[ -n "$compile_only" ]]; then
    step "cargo test --no-run" cargo test --locked --no-run --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test --no-run (no default features)" cargo test --locked --no-run "${interim[@]}"
    step "cargo test --no-run (fault injection)" cargo test --locked --no-run -p pqvcs-cli --features fault-injection
else
    printf '\033[33m==> cargo-nextest not found; falling back to cargo test\033[0m\n'
    step_tests "cargo test" cargo test --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step_tests "cargo test (no default features, backend_ tests)" cargo test --locked "${interim[@]}" backend_
    step_tests "cargo test (checkout crash safety)" cargo test --locked -p pqvcs-cli --features fault-injection --test integration prop_checkout_safety
    step_tests "cargo test (bridge crash safety)" cargo test --locked -p pqvcs-cli --features fault-injection --test integration backend_prop_git_crash
    step_tests "cargo test (export fault injection)" cargo test --locked -p pqvcs-cli --features fault-injection --test integration export_fault_env
    step_tests "cargo test (export fault points)" cargo test --locked -p pqvcs-cli --features fault-injection --lib fault::process
fi
if [[ -n "$compile_only" ]]; then
    step "cargo build (pqvcs-e5-test-adapter)" cargo build --locked -p pqvcs-e5-test-adapter
    step "cargo test --doc (compile only)" cargo test --locked --doc --workspace ${feature_args[@]+"${feature_args[@]}"} -- --list
    exit 0
fi
step "experiment-2 harness self-test" bash scripts/experiment-2/selftest.sh
step "cargo deny check" cargo deny --locked --all-features check

printf '\033[32mAll checks passed.\033[0m\n'
