#!/usr/bin/env bash
# Cargo wrapper used by `cargo-nextest nextest archive` when active-unit
# recording is enabled. For `cargo [global-opts] test ...`, streams stdout
# verbatim to cargo-nextest while appending JSON lines to ORD_ACTIVE_UNITS_FILE,
# leaves stderr inherited, and preserves Cargo's exit code. All other
# subcommands (such as `metadata`) are forwarded directly to ORD_REAL_CARGO.

set -euo pipefail

real_cargo="${ORD_REAL_CARGO:-}"
if [[ -z "$real_cargo" ]]; then
    echo "cargo-tee-active-units.sh: ORD_REAL_CARGO is not set" >&2
    exit 2
fi

cargo_subcommand=""
skip_next=0
for arg in "$@"; do
    if [[ "$skip_next" -eq 1 ]]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        --)
            break
            ;;
        --color|-C|--config|-Z)
            skip_next=1
            ;;
        +*|-*)
            ;;
        *)
            cargo_subcommand="$arg"
            break
            ;;
    esac
done

active_units_file="${ORD_ACTIVE_UNITS_FILE:-}"
if [[ "$cargo_subcommand" == "test" && -n "$active_units_file" ]]; then
    mkdir -p "$(dirname "$active_units_file")"
    rc=0
    "$real_cargo" "$@" | tee -a "$active_units_file" || rc=$?
    exit "$rc"
fi

exec "$real_cargo" "$@"
