#!/usr/bin/env bash
# Shared release build script for the Ordinality self-hosted governance
# appliance binaries. Invoked by both deploy/appliance/Dockerfile and the
# linux_appliance_container CI job so Cargo flags, features, and binary
# targets remain aligned.
set -euo pipefail

target_dir="${CARGO_TARGET_DIR:-target}"
out_dir="/out"
active_units_file=""

while (($# > 0)); do
    case "$1" in
        --target-dir)
            if (($# < 2)); then
                echo "Missing value for --target-dir" >&2
                exit 2
            fi
            target_dir="$2"
            shift 2
            ;;
        --out-dir)
            if (($# < 2)); then
                echo "Missing value for --out-dir" >&2
                exit 2
            fi
            out_dir="$2"
            shift 2
            ;;
        --active-units-file)
            if (($# < 2)); then
                echo "Missing value for --active-units-file" >&2
                exit 2
            fi
            active_units_file="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

export LC_ALL=C
export CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$target_dir"

if [[ -n "${RUSTUP_TOOLCHAIN:-}" ]]; then
    export RUSTUP_TOOLCHAIN
elif [[ -n "${RUST_VERSION:-}" ]]; then
    export RUSTUP_TOOLCHAIN="${RUST_VERSION}"
fi

cargo_args=(
    build
    --release
    --locked
    -p pqvcs-m8-production-service --features postgres --bin pqvcs-m8-production-service
    -p pqvcs-hosted-service --features postgres
    --bin pqvcs-hosted-service
    --bin pqvcs-appliance
)

if [[ -n "$active_units_file" ]]; then
    cargo "${cargo_args[@]}" --message-format=json-render-diagnostics > "$active_units_file"
else
    cargo "${cargo_args[@]}"
fi

install -Dm0755 "${target_dir}/release/pqvcs-m8-production-service" "${out_dir}/pqvcs-m8-production-service"
install -Dm0755 "${target_dir}/release/pqvcs-hosted-service" "${out_dir}/pqvcs-hosted-service"
install -Dm0755 "${target_dir}/release/pqvcs-appliance" "${out_dir}/pqvcs-appliance"
