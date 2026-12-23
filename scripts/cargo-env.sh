#!/usr/bin/env sh
# Shared POSIX-compatible Cargo environment helper. Source from scripts/check.sh
# and .githooks/pre-commit so both use identical linker and sccache settings and
# preserve Cargo build fingerprints across commits and full checks.

# Use mold when installed on x86-64 Linux without breaking hosts that lack it.
# Probe a link through the effective linker driver first: older compilers (for
# example unpatched GCC 11) reject -fuse-ld=mold, so keep the default linker
# when the probe fails.
_cargo_env_mold_link_works() (
    driver="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-cc}"
    dir="$(mktemp -d)" || exit 1
    rc=0
    printf 'int main(void) { return 0; }\n' >"$dir/probe.c"
    "$driver" -fuse-ld=mold "$dir/probe.c" -o "$dir/probe" >/dev/null 2>&1 || rc=$?
    rm -rf "$dir"
    exit "$rc"
)

_cargo_env_os="$(uname -s 2>/dev/null || printf '%s' "${OS:-}")"
_cargo_env_arch="$(uname -m 2>/dev/null || true)"

case "$_cargo_env_os" in
    Linux)
        if [ "$_cargo_env_arch" = "x86_64" ] \
            && [ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}" ] \
            && command -v mold >/dev/null 2>&1 \
            && _cargo_env_mold_link_works; then
            export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=mold"
        fi
        # Keep DWARF line tables in sidecar .dwo files on Linux so the linker skips
        # merging .debug_* sections into binaries while RUST_BACKTRACE=1 still
        # resolves file:line:col frames. Set CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off
        # or CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off (or CARGO_PROFILE_DEV_DEBUG=2)
        # in the shell to override for a local debugger session.
        if [ -z "${CARGO_PROFILE_DEV_SPLIT_DEBUGINFO:-}" ]; then
            export CARGO_PROFILE_DEV_SPLIT_DEBUGINFO="unpacked"
        fi
        if [ -z "${CARGO_PROFILE_TEST_SPLIT_DEBUGINFO:-}" ]; then
            export CARGO_PROFILE_TEST_SPLIT_DEBUGINFO="unpacked"
        fi
        ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT)
        if [ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER:-}" ]; then
            if command -v lld-link >/dev/null 2>&1; then
                export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="lld-link"
            elif command -v rustc >/dev/null 2>&1; then
                if _cargo_env_sysroot="$(rustc --print sysroot 2>/dev/null)"; then
                    _cargo_env_cr="$(printf '\r')"
                    _cargo_env_sysroot="${_cargo_env_sysroot%"$_cargo_env_cr"}"
                    if [ -n "$_cargo_env_sysroot" ]; then
                        _cargo_env_sysroot_bin="$_cargo_env_sysroot/lib/rustlib/x86_64-pc-windows-msvc/bin"
                        if [ -f "$_cargo_env_sysroot_bin/gcc-ld/lld-link.exe" ]; then
                            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$_cargo_env_sysroot_bin/gcc-ld/lld-link.exe"
                        elif [ -f "$_cargo_env_sysroot_bin/rust-lld.exe" ]; then
                            export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$_cargo_env_sysroot_bin/rust-lld.exe"
                        fi
                    fi
                fi
            fi
        fi
        ;;
esac

# sccache bypasses caching when Cargo enables incremental compilation.
if [ -z "${CARGO_INCREMENTAL:-}" ]; then
    case "${RUSTC_WRAPPER:-}:${CARGO_BUILD_RUSTC_WRAPPER:-}" in
        *sccache*)
            export CARGO_INCREMENTAL=0
            ;;
    esac
fi

# Skip aws-lc-sys CPU jitter entropy initialization in dev and test builds
# invoked by local hooks and check scripts; release builds do not source this
# helper. Set AWS_LC_SYS_NO_JITTER_ENTROPY=0 in the shell to keep default
# jitter entropy.
if [ -z "${AWS_LC_SYS_NO_JITTER_ENTROPY:-}" ]; then
    export AWS_LC_SYS_NO_JITTER_ENTROPY=1
fi

unset _cargo_env_os _cargo_env_arch _cargo_env_sysroot _cargo_env_cr _cargo_env_sysroot_bin
unset -f _cargo_env_mold_link_works
