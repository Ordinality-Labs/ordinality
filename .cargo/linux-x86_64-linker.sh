#!/bin/sh
# Repo-local Linux (x86-64 and ARM64) linker wrapper configured via .cargo/config.toml.
# Selects mold when available on PATH and supported by the C compiler driver,
# falls back to lld when ld.lld is available, and otherwise uses the default
# C compiler driver. Keeping linker selection here avoids splitting RUSTFLAGS
# between bare `cargo`, Git hooks, `scripts/check.sh`, and CI jobs.
set -eu

driver="${ORD_LINUX_LINKER_DRIVER:-cc}"

if [ "${ORD_DISABLE_MOLD:-0}" != "1" ] && command -v mold >/dev/null 2>&1; then
    rc=0
    "$driver" "$@" -fuse-ld=mold || rc=$?
    if [ "$rc" -eq 0 ]; then
        exit 0
    fi
    # Only fall back if the compiler driver itself rejects -fuse-ld=mold
    # (e.g. unpatched GCC 11) or cannot locate ld.mold; never mask real link errors.
    probe_out="$("$driver" -fuse-ld=mold -Wl,--version 2>&1 || true)"
    case "$probe_out" in
        *"unrecognized"*"-fuse-ld=mold"*|*"invalid"*"-fuse-ld=mold"*|*"unsupported"*"-fuse-ld=mold"*|*"cannot find 'ld.mold'"*|*"cannot find \`ld.mold'"*)
            ;;
        *)
            exit "$rc"
            ;;
    esac
fi

if command -v ld.lld >/dev/null 2>&1; then
    exec "$driver" "$@" -fuse-ld=lld
fi

exec "$driver" "$@"
