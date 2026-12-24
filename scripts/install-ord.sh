#!/usr/bin/env bash
# Installs Ordinality's ord without overwriting or shadowing an unrelated ord.
#
# Usage: scripts/install-ord.sh [--bin PATH] [--prefix DIR] [--alias-only] [--upgrade]
#
# The default builds target/release-dist/ord and installs it as both <prefix>/ord
# and <prefix>/ordinality. `ordinality` is the explicit, collision-free way to
# invoke Ordinality's CLI. If another ord already wins PATH resolution, the
# default mode refuses before writing anything; --alias-only installs only
# <prefix>/ordinality. Existing files are never overwritten unless --upgrade is
# given and the existing file positively identifies itself as Ordinality's ord
# through `ord version --json`.
#
# Exit codes: 0 success, 1 install or collision failure, 2 usage error.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/install-ord.sh [--bin PATH] [--prefix DIR] [--alias-only] [--upgrade]

Options:
  --bin PATH     Install this already-built ord binary instead of building.
  --prefix DIR   Installation directory (default: ~/.local/bin).
  --alias-only   Install only the explicit `ordinality` command, not `ord`.
  --upgrade      Replace existing files only when they positively identify as
                 Ordinality's ord. Never replaces an unrelated or unidentified file.
  -h, --help     Show this help.
USAGE
}

fail() {
    printf 'install-ord: %s\n' "$*" >&2
    exit 1
}

usage_error() {
    printf 'install-ord: %s\n' "$*" >&2
    usage >&2
    exit 2
}

prefix="$HOME/.local/bin"
source_bin=""
alias_only=0
upgrade=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin)
            [ "$#" -ge 2 ] || usage_error "--bin needs a path"
            source_bin="$2"
            shift
            ;;
        --prefix)
            [ "$#" -ge 2 ] || usage_error "--prefix needs a directory"
            prefix="$2"
            shift
            ;;
        --alias-only)
            alias_only=1
            ;;
        --upgrade)
            upgrade=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage_error "unknown option: $1"
            ;;
    esac
    shift
done

root="$(cd "$(dirname "$0")/.." && pwd -P)"

resolve_file() {
    local path="$1" dir base
    [ -e "$path" ] || return 1
    dir="$(cd "$(dirname "$path")" 2>/dev/null && pwd -P)" || return 1
    base="$(basename "$path")"
    printf '%s/%s\n' "$dir" "$base"
}

if [ -z "$source_bin" ]; then
    (
        cd "$root"
        if [ "$(uname -s)" = "Linux" ] && [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ] && command -v cc >/dev/null 2>&1; then
            relr_probe="$(mktemp "${TMPDIR:-/tmp}/ord-relr-probe.XXXXXX")"
            if printf 'int main(void) { return 0; }\n' | cc -x c - -Wl,-z,pack-relative-relocs -o "$relr_probe" >/dev/null 2>&1 && "$relr_probe" >/dev/null 2>&1; then
                export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-Wl,-z,pack-relative-relocs"
            fi
            rm -f "$relr_probe"
        fi
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" cargo build --profile release-dist --locked -p pqvcs-cli --target-dir "$root/target"
    )
    source_bin="$root/target/release-dist/ord"
    if [ ! -x "$source_bin" ] && [ -x "$source_bin.exe" ]; then
        source_bin="$source_bin.exe"
    fi
fi
[ -x "$source_bin" ] || fail "ord binary is not executable: $source_bin"
source_bin="$(resolve_file "$source_bin")" || fail "could not resolve ord binary: $source_bin"

ord_json_is_ordinality() {
    case "$1" in
        *'"schema":"ordinality.cli.v1"'*'"command":"version"'*'"ok":true'*'"product":"Ordinality"'*'"binary":"ord"'*)
            return 0
            ;;
    esac
    return 1
}

binary_is_ordinality() {
    local candidate="$1" output
    [ -x "$candidate" ] || return 1
    output="$("$candidate" version --json 2>/dev/null)" || return 1
    ord_json_is_ordinality "$output"
}

binary_is_ordinality "$source_bin" || fail "the selected binary does not identify as Ordinality's ord: $source_bin"

case "$(basename "$source_bin")" in
    *.exe) exe_ext=".exe" ;;
    *) exe_ext="" ;;
esac
ord_target_name="ord$exe_ext"
alias_target_name="ordinality$exe_ext"

mkdir -p "$prefix" || fail "could not create installation directory: $prefix"
[ -d "$prefix" ] && [ ! -L "$prefix" ] || fail "installation directory is not a real directory: $prefix"
prefix="$(cd "$prefix" && pwd -P)"
ord_target="$prefix/$ord_target_name"
alias_target="$prefix/$alias_target_name"

path_ord="$(command -v ord 2>/dev/null || true)"
path_collision=""
if [ -n "$path_ord" ] && ! binary_is_ordinality "$path_ord"; then
    path_collision="$path_ord"
fi

if [ -n "$path_collision" ] && [ "$alias_only" -eq 0 ]; then
    cat >&2 <<EOF2
install-ord: detected an unrelated ord on PATH at $path_collision
install-ord: refusing to install over or shadow it; rerun with --alias-only and invoke Ordinality as 'ordinality'
EOF2
    exit 1
fi
if [ -n "$path_collision" ]; then
    printf 'install-ord: detected an unrelated ord on PATH at %s; not installing an ord name\n' "$path_collision" >&2
fi

check_target() {
    local target="$1"
    if [ ! -e "$target" ] && [ ! -L "$target" ]; then
        return 0
    fi
    if cmp -s "$source_bin" "$target" 2>/dev/null; then
        return 0
    fi
    if binary_is_ordinality "$target"; then
        if [ "$upgrade" -eq 1 ]; then
            return 0
        fi
        fail "$target is already an Ordinality ord; pass --upgrade to replace it"
    fi
    fail "refusing to overwrite unrelated or unidentified file: $target"
}

write_target() {
    local target="$1" name tmp replace
    name="$(basename "$target")"
    tmp="$prefix/.${name}.new.$$"
    replace=0
    if [ -e "$target" ] || [ -L "$target" ]; then
        if cmp -s "$source_bin" "$target" 2>/dev/null; then
            printf 'install-ord: already installed: %s\n' "$target"
            return 0
        fi
        replace=1
    fi
    rm -f "$tmp" 2>/dev/null || true
    if ! (set -C; cat "$source_bin" > "$tmp") 2>/dev/null; then
        fail "could not create temporary install file: $tmp"
    fi
    chmod 755 "$tmp" || {
        rm -f "$tmp" 2>/dev/null || true
        fail "could not mark temporary install file executable: $tmp"
    }
    if [ "$replace" -eq 1 ]; then
        if mv -f "$tmp" "$target" 2>/dev/null; then
            printf 'install-ord: upgraded Ordinality ord: %s\n' "$target"
        else
            rm -f "$tmp" 2>/dev/null || true
            fail "could not replace $target"
        fi
    elif ln "$tmp" "$target" 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null || true
        printf 'install-ord: installed: %s\n' "$target"
    else
        rm -f "$tmp" 2>/dev/null || true
        fail "refusing to overwrite existing file: $target"
    fi
}

# Preflight every target before writing either one, so a collision does not
# leave a half-completed install.
if [ "$alias_only" -eq 0 ]; then
    check_target "$ord_target"
fi
check_target "$alias_target"

if [ "$alias_only" -eq 0 ]; then
    write_target "$ord_target"
fi
write_target "$alias_target"

printf 'install-ord: explicit Ordinality invocation: %s\n' "$alias_target"
