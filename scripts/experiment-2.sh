#!/usr/bin/env bash
# Runs Experiment 2: every command listed by `git --list-cmds=main` in a
# colocated repository and a plain Git repository, the drift matrix, and any
# captured IDE command replays. Writes docs/m3/experiment-2.md and exits 1
# when a matrix row fails. Usage (from anywhere):
#
#   scripts/experiment-2.sh [--git <path>] [--jobs <N>] [--list-only] [--keep-work]
#
#   --git <path>  use this Git binary for the matrix and for ord through ORD_GIT
#   --jobs <N>    run up to N matrix rows concurrently (default: E2E_JOBS or nproc, fallback 4)
#   --list-only   print the planned command, drift and IDE rows without
#                 building ord or touching docs/m3/experiment-2.md
#   --keep-work   keep the temporary fixture and row evidence directory
#
# ORD_EXPERIMENT_2_BIN may name an existing ord binary; otherwise the harness
# builds the release ord binary in the active Cargo target directory. The
# export fault rows also need an ord built with `--features fault-injection`:
# ORD_EXPERIMENT_2_FAULT_BIN may name one; otherwise the harness builds it
# when it builds ord (only pqvcs-cli recompiles). With ORD_EXPERIMENT_2_BIN
# set and no fault binary, those rows fail. E2E_SCENARIO_TIMEOUT (whole
# seconds, default 120) bounds each scenario; the harness checks that
# `timeout` accepts it before running any row.
set -euo pipefail
cd "$(dirname "$0")/.."
E2E_ROOT="$PWD"
export E2E_ROOT
# shellcheck source=scripts/experiment-2/lib.sh
source scripts/experiment-2/lib.sh

# Internal merge mode used by scripts/windows-experiment-2.sh after copying a
# laptop report back: replace only one platform section in the combined report.
if [ "${1:-}" = "--merge-platform" ]; then
    [ $# -eq 3 ] || [ $# -eq 4 ] || {
        echo 'usage: scripts/experiment-2.sh --merge-platform <linux|windows> <incoming-report> [report]' >&2
        exit 2
    }
    e2e_merge_platform_report "$2" "$3" "${4:-$E2E_ROOT/docs/m3/experiment-2.md}"
    exit $?
fi

usage() {
    cat <<'USAGE'
usage: scripts/experiment-2.sh [--git <path>] [--jobs <N>] [--list-only] [--keep-work]

Run Experiment 2 and write docs/m3/experiment-2.md.

  --git <path>  use this Git binary for the matrix and for ord through ORD_GIT
  --jobs <N>    run up to N matrix rows concurrently (default: E2E_JOBS or nproc, fallback 4)
  --list-only   print the planned rows without building or running them
  --keep-work   keep the temporary row evidence directory
  --help        show this usage text
USAGE
}

git_bin="${ORD_GIT:-git}"
jobs="${E2E_JOBS:-}"
list_only=0
keep_work=0
while [ $# -gt 0 ]; do
    case "$1" in
        --git)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            git_bin="$2"
            shift 2
            ;;
        --jobs)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            jobs="$2"
            shift 2
            ;;
        --jobs=*)
            jobs="${1#--jobs=}"
            shift
            ;;
        --list-only)
            list_only=1
            shift
            ;;
        --keep-work)
            keep_work=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

e2e_validate_jobs "$jobs" || exit 2

if [[ "$git_bin" == */* ]]; then
    [ -x "$git_bin" ] || { e2e_error "Git binary is not executable: $git_bin"; exit 2; }
else
    command -v "$git_bin" >/dev/null 2>&1 || { e2e_error "Git binary is not on PATH: $git_bin"; exit 2; }
fi
# Resolve once to an absolute path: the fixtures change directory, and ord
# reads ORD_GIT as a file path without searching PATH.
if [[ "$git_bin" == */* ]]; then
    git_bin="$(cd "$(dirname "$git_bin")" && pwd)/$(basename "$git_bin")" || { e2e_error "could not resolve Git binary: $git_bin"; exit 2; }
else
    git_bin="$(type -P "$git_bin")" || { e2e_error "could not resolve Git binary on PATH: $git_bin"; exit 2; }
fi
E2E_GIT_BIN="$git_bin"
export E2E_GIT_BIN

if ! e2e_validate_tables; then
    exit 1
fi
if [ "$list_only" -eq 1 ]; then
    e2e_list_planned_rows
    exit 0
fi

e2e_validate_supervisor || exit 2

tmp="$(mktemp -d)"
cleanup() {
    e2e_cleanup_workers
    if [ "$keep_work" -eq 0 ]; then
        rm -rf "$tmp" 2>/dev/null || e2e_error "warning: could not remove $tmp"
    else
        e2e_log "keeping row evidence in $tmp"
    fi
}
trap cleanup EXIT
trap 'e2e_cleanup_workers; exit 130' INT
trap 'e2e_cleanup_workers; exit 143' TERM

absolute() {
    case "$1" in
        /*|[A-Za-z]:[/\\]*) printf '%s' "$1" ;;
        *) printf '%s' "$E2E_ROOT/$1" ;;
    esac
}

release_ord() {
    local target_dir path
    target_dir="${CARGO_TARGET_DIR:-$E2E_ROOT/target}"
    # Git for Windows bash: turn a native C:\ target directory into /c/...
    if command -v cygpath >/dev/null 2>&1 && printf '%s' "$target_dir" | grep -q '^[A-Za-z]:[/\\]'; then
        target_dir="$(cygpath "$target_dir")"
    fi
    target_dir="$(absolute "$target_dir")"
    path="$target_dir/release/ord"
    if [ ! -x "$path" ] && [ -x "$path.exe" ]; then
        path="$path.exe"
    fi
    [ -x "$path" ] || { e2e_error "no release ord binary at $path"; return 1; }
    printf '%s' "$path"
}

ord_bin="${ORD_EXPERIMENT_2_BIN:-}"
fault_bin="${ORD_EXPERIMENT_2_FAULT_BIN:-}"
if [ -n "$fault_bin" ]; then
    [ -x "$fault_bin" ] || { e2e_error "ORD_EXPERIMENT_2_FAULT_BIN is not executable: $fault_bin"; exit 2; }
    # Copy it out first: it may be Cargo's release output, which the plain
    # build below would overwrite.
    mkdir -p "$tmp/fault-bin"
    cp "$fault_bin" "$tmp/fault-bin/$(basename "$fault_bin")" || exit 2
    fault_bin="$tmp/fault-bin/$(basename "$fault_bin")"
fi
if [ -n "$ord_bin" ]; then
    [ -x "$ord_bin" ] || { e2e_error "ORD_EXPERIMENT_2_BIN is not executable: $ord_bin"; exit 2; }
    [ -n "$fault_bin" ] || e2e_error 'warning: ORD_EXPERIMENT_2_FAULT_BIN is not set; the export fault rows will fail'
else
    if [ -z "$fault_bin" ]; then
        # Build the fault-injection binary first and copy it out, so the plain
        # release build below is the one left in the target directory.
        e2e_log 'building ord --release --features fault-injection'
        cargo build --release --locked -p pqvcs-cli --features fault-injection
        built="$(release_ord)" || exit 1
        mkdir -p "$tmp/fault-bin"
        fault_bin="$tmp/fault-bin/$(basename "$built")"
        cp "$built" "$fault_bin"
    fi
    e2e_log 'building ord --release'
    cargo build --release --locked -p pqvcs-cli
    ord_bin="$(release_ord)" || exit 1
fi
E2E_ORD_BIN="$(absolute "$ord_bin")"
export E2E_ORD_BIN
E2E_ORD_FAULT_BIN=""
[ -z "$fault_bin" ] || E2E_ORD_FAULT_BIN="$(absolute "$fault_bin")"
export E2E_ORD_FAULT_BIN

set +e
e2e_run_all "$tmp" "$E2E_GIT_BIN" "$E2E_ORD_BIN" "$E2E_ROOT/docs/m3/experiment-2.md"
code=$?
set -e
exit "$code"
