#!/usr/bin/env bash
# Resolve source-build cache keys, build stamp, local binary hit status, and
# optional pinned Rust toolchain path for Ordinality composite actions.
#
# Security rules:
# - INPUT_KEY, PQVCS_SIGNING_KEY, and ACTIONS_ID_TOKEN_REQUEST_TOKEN are
#   immediately unset and never used here.
# - deps-env-hash covers compiler/Cargo environment variables, Cargo.toml, and
#   optional .cargo/config.toml and is ALWAYS included in build-stamp so stale
#   local binaries are never reused across differing build environments.
#
# Usage:
#   actions/resolve-source-build-cache-keys.sh \
#     --target-dir <dir> \
#     --binary <ord|pqvcs-sign> \
#     [--feature-tag <tag>] \
#     [--resolve-toolchain] \
#     [--build-profile <release|release-dist>] \
#     -- <crate-dir>...
set -euo pipefail

unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN

fail() {
    echo "::error::$*" >&2
    exit 1
}

if command -v sha256sum >/dev/null 2>&1; then
    sha_cmd=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
    sha_cmd=(shasum -a 256)
else
    fail "neither sha256sum nor shasum is installed"
fi

sha256_file() {
    "${sha_cmd[@]}" "$1" | awk '{print $1}'
}

sha256_stdin() {
    "${sha_cmd[@]}" | awk '{print $1}'
}

target_dir=""
binary_name=""
feature_tag=""
resolve_toolchain="false"
build_profile="${INPUT_BUILD_PROFILE:-release}"
crate_dirs=()

while [ "$#" -gt 0 ]; do
    case "$1" in
    --target-dir)
        [ "$#" -ge 2 ] || fail "--target-dir requires an argument"
        target_dir="$2"
        shift 2
        ;;
    --binary)
        [ "$#" -ge 2 ] || fail "--binary requires an argument"
        binary_name="$2"
        shift 2
        ;;
    --feature-tag)
        [ "$#" -ge 2 ] || fail "--feature-tag requires an argument"
        feature_tag="$2"
        shift 2
        ;;
    --resolve-toolchain)
        resolve_toolchain="true"
        shift
        ;;
    --build-profile)
        [ "$#" -ge 2 ] || fail "--build-profile requires an argument"
        build_profile="$2"
        shift 2
        ;;
    --)
        shift
        crate_dirs=("$@")
        break
        ;;
    *)
        fail "unknown option: $1"
        ;;
    esac
done

case "$build_profile" in
release | release-dist) ;;
*) fail "build-profile must be release or release-dist, not '$build_profile'" ;;
esac

case "$binary_name" in
ord | pqvcs-sign) ;;
*) fail "unsupported binary name: '$binary_name' (expected ord or pqvcs-sign)" ;;
esac

[ -n "$target_dir" ] || fail "--target-dir is required"
[ "${#crate_dirs[@]}" -gt 0 ] || fail "at least one crate directory must be provided after --"

action_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

toolchain_dir=""
toolchain_installed="false"
if [ "$resolve_toolchain" = "true" ]; then
    rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
    channel="$(tr -d '\r' < "$action_repo/rust-toolchain.toml" | sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*["'\'']([^"'\'']+)["'\''].*/\1/p' | head -n 1)"
    host="$(cd "${RUNNER_TEMP:-/tmp}" && rustc -vV 2>/dev/null | tr -d '\r' | sed -n 's/^host: //p' || true)"
    if [[ -z "$host" ]]; then
        host="x86_64-unknown-linux-gnu"
    fi
    if [[ -n "$channel" ]]; then
        toolchain_dir="${rustup_home}/toolchains/${channel}-${host}"
        if [[ -x "${toolchain_dir}/bin/rustc" && -x "${toolchain_dir}/bin/cargo" ]]; then
            toolchain_installed="true"
        fi
    fi
fi

toolchain_hash="$(sha256_file "$action_repo/rust-toolchain.toml")"
cargo_lock_hash="$(sha256_file "$action_repo/Cargo.lock")"
cargo_toml_hash="$(sha256_file "$action_repo/Cargo.toml")"
cargo_config_hash=""
if [[ -f "$action_repo/.cargo/config.toml" ]]; then
    cargo_config_hash="$(sha256_file "$action_repo/.cargo/config.toml")"
fi

deps_env_hash="$(
    {
        printf 'RUSTFLAGS=%s\n' "${RUSTFLAGS-}"
        printf 'CARGO_ENCODED_RUSTFLAGS=%s\n' "${CARGO_ENCODED_RUSTFLAGS-}"
        printf 'RUSTC_WRAPPER=%s\n' "${RUSTC_WRAPPER-}"
        printf 'CARGO_BUILD_RUSTC_WRAPPER=%s\n' "${CARGO_BUILD_RUSTC_WRAPPER-}"
        while IFS= read -r var_name; do
            [[ -n "$var_name" ]] || continue
            printf '%s=%s\n' "$var_name" "${!var_name-}"
        done < <((compgen -e || true) | LC_ALL=C grep -E '^(CARGO_TARGET_.*_RUSTFLAGS|AWS_LC_SYS_.*)$' | LC_ALL=C sort || true)
        printf 'Cargo.toml=%s\n' "$cargo_toml_hash"
        printf '.cargo/config.toml=%s\n' "$cargo_config_hash"
    } | sha256_stdin
)"

source_hash="$(
    cd "$action_repo"
    LC_ALL=C find Cargo.toml "${crate_dirs[@]}" \
        \( \( -path 'crates/*/tests' -o -path 'crates/*/benches' -o -path 'crates/*/examples' \) -a ! -path 'crates/*/src/*' \) -prune -o \
        -type f \( -name 'Cargo.toml' -o -name '*.rs' -o -name 'build.rs' \) -print \
        | LC_ALL=C sort \
        | xargs "${sha_cmd[@]}" \
        | sha256_stdin
)"

bin_name="$binary_name"
if [[ "${RUNNER_OS:-}" == "Windows" ]]; then
    bin_name="${binary_name}.exe"
fi
bin="${target_dir%/}/$build_profile/$bin_name"
if [[ ! -x "$bin" && -x "${bin}.exe" ]]; then
    bin="${bin}.exe"
fi
stamp_file="${target_dir%/}/$build_profile/${binary_name}.cache-stamp"
if [[ -n "$feature_tag" ]]; then
    build_stamp="${build_profile}:${feature_tag}:${toolchain_hash}:${cargo_lock_hash}:${source_hash}:${deps_env_hash}"
else
    build_stamp="${build_profile}:${toolchain_hash}:${cargo_lock_hash}:${source_hash}:${deps_env_hash}"
fi
local_bin_hit="false"
if [[ -x "$bin" && -f "$stamp_file" && "$(cat "$stamp_file")" == "$build_stamp" ]]; then
    local_bin_hit="true"
fi

if [[ -n "${GITHUB_OUTPUT-}" ]]; then
    {
        echo "bin-name=$bin_name"
        echo "build-profile=$build_profile"
        if [ "$resolve_toolchain" = "true" ]; then
            echo "toolchain-dir=$toolchain_dir"
            echo "toolchain-installed=$toolchain_installed"
        fi
        echo "toolchain-hash=$toolchain_hash"
        echo "deps-env-hash=$deps_env_hash"
        echo "cargo-lock-hash=$cargo_lock_hash"
        echo "source-hash=$source_hash"
        echo "build-stamp=$build_stamp"
        echo "local-bin-hit=$local_bin_hit"
    } >> "$GITHUB_OUTPUT"
fi
