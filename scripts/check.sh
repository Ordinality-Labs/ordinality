#!/usr/bin/env bash
# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Linux and macOS counterpart of scripts/check.ps1; keep the two
# in step. Usage (from anywhere):  scripts/check.sh [--compile-only] [features]
#
#   features   extra Cargo features for pqvcs-kernel (for example "mldsa-context")

set -euo pipefail
cd "$(dirname "$0")/.."

compile_only=
nextest=(cargo nextest run)
if [[ "${1:-}" = --compile-only ]]; then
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

if [[ -z "$compile_only" ]]; then
    step "cargo fmt --check" cargo fmt --all -- --check
fi
step "cargo clippy" cargo clippy --workspace --all-targets ${feature_args[@]+"${feature_args[@]}"} -- -D warnings
step "cargo clippy (fault injection)" cargo clippy -p pqvcs-cli --all-targets --features fault-injection -- -D warnings
# The interim (no context-string) backend must keep building and linting
# in the kernel, the signing tool (on-ramp Requirement 1.7), the ord CLI
# (M2 Requirement 1.6) and the key-file crate (M2 task 4.1).
# Run all four packages in one Cargo invocation so dependency features unify
# instead of rebuilding aws-lc-sys and syn per crate.
step "cargo clippy (no default features)" cargo clippy -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --all-targets --no-default-features -- -D warnings
step "build firewall" cargo run -q --locked -p pqvcs-build-firewall -- .
# The interim build reruns only the tests whose behavior depends on the active
# signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
# module named `backend_tests` (unit tests) or `backend_*` (modules of
# tests/integration/main.rs). Both runners match `backend_` anywhere in the
# test's path.
interim=(-p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features)
if command -v cargo-nextest >/dev/null 2>&1; then
    step "cargo nextest run" "${nextest[@]}" --workspace ${feature_args[@]+"${feature_args[@]}"}
    if [[ -z "$compile_only" ]]; then
        step "cargo test --doc" cargo test --doc --workspace ${feature_args[@]+"${feature_args[@]}"}
    fi
    step "cargo nextest run (no default features, backend_ tests)" "${nextest[@]}" "${interim[@]}" -E 'test(backend_)'
    step "cargo nextest run (checkout, bridge and export fault injection)" "${nextest[@]}" -p pqvcs-cli --features fault-injection -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env) | test(fault::process)'
elif [[ -n "$compile_only" ]]; then
    step "cargo test --no-run" cargo test --no-run --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test --no-run (no default features)" cargo test --no-run "${interim[@]}"
    step "cargo test --no-run (fault injection)" cargo test --no-run -p pqvcs-cli --features fault-injection
else
    printf '\033[33m==> cargo-nextest not found; falling back to cargo test\033[0m\n'
    step "cargo test" cargo test --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test (no default features, backend_ tests)" cargo test "${interim[@]}" backend_
    step "cargo test (checkout crash safety)" cargo test -p pqvcs-cli --features fault-injection --test integration prop_checkout_safety
    step "cargo test (bridge crash safety)" cargo test -p pqvcs-cli --features fault-injection --test integration backend_prop_git_crash
    step "cargo test (export fault injection)" cargo test -p pqvcs-cli --features fault-injection --test integration export_fault_env
    step "cargo test (export fault points)" cargo test -p pqvcs-cli --features fault-injection --lib fault::process
fi
[[ -n "$compile_only" ]] && exit 0
step "experiment-2 harness self-test" bash scripts/experiment-2/selftest.sh
step "cargo deny check" cargo deny check

printf '\033[32mAll checks passed.\033[0m\n'
