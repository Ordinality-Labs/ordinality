#!/usr/bin/env bash
# Installs Ordinality's ord without overwriting or shadowing an unrelated ord.
#
# Usage: scripts/install-ord.sh [--bin PATH] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH]
#
# The default builds target/release/ord and installs it as both <prefix>/ord
# and <prefix>/ordinality. `ordinality` is the explicit, collision-free way to
# invoke Ordinality's CLI. If another ord already wins PATH resolution, the
# default mode refuses before writing anything; --alias-only installs only
# <prefix>/ordinality. Existing files are never overwritten unless --upgrade is
# given and the existing file positively identifies itself as Ordinality's ord
# through `ord version --json` (or `pqvcs-sign --version --json` for pqvcs-sign).
#
# Exit codes: 0 success, 1 install or collision failure, 2 usage error.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/install-ord.sh [--bin PATH] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH]

Options:
  --bin PATH       Install this already-built ord binary instead of building.
  --prefix DIR     Installation directory (default: ~/.local/bin).
  --alias-only     Install only the explicit `ordinality` command, not `ord`.
  --upgrade        Replace existing files only when they positively identify as
                   Ordinality's ord or pqvcs-sign. Never replaces an unrelated
                   or unidentified file.
  --with-sign      Also install `pqvcs-sign` alongside `ord`/`ordinality`.
  --sign-bin PATH  Install this already-built pqvcs-sign binary (implies --with-sign).
  -h, --help       Show this help.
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
source_sign_bin=""
with_sign=0
alias_only=0
upgrade=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin)
            [ "$#" -ge 2 ] || usage_error "--bin needs a path"
            source_bin="$2"
            shift
            ;;
        --sign-bin)
            [ "$#" -ge 2 ] || usage_error "--sign-bin needs a path"
            source_sign_bin="$2"
            with_sign=1
            shift
            ;;
        --with-sign)
            with_sign=1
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
    build_pkgs=(-p pqvcs-cli)
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        build_pkgs+=(-p pqvcs-sign)
    fi
    (
        cd "$root"
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" cargo build --release --locked "${build_pkgs[@]}" --target-dir "$root/target"
    )
    source_bin="$root/target/release/ord"
    if [ ! -x "$source_bin" ] && [ -x "$source_bin.exe" ]; then
        source_bin="$source_bin.exe"
    fi
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        source_sign_bin="$root/target/release/pqvcs-sign"
        if [ ! -x "$source_sign_bin" ] && [ -x "$source_sign_bin.exe" ]; then
            source_sign_bin="$source_sign_bin.exe"
        fi
    fi
fi
[ -x "$source_bin" ] || fail "ord binary is not executable: $source_bin"
source_bin="$(resolve_file "$source_bin")" || fail "could not resolve ord binary: $source_bin"

if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
    sibling_dir="$(dirname "$source_bin")"
    if [ -x "$sibling_dir/pqvcs-sign" ]; then
        source_sign_bin="$sibling_dir/pqvcs-sign"
    elif [ -x "$sibling_dir/pqvcs-sign.exe" ]; then
        source_sign_bin="$sibling_dir/pqvcs-sign.exe"
    else
        (
            cd "$root"
            CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" cargo build --release --locked -p pqvcs-sign --target-dir "$root/target"
        )
        source_sign_bin="$root/target/release/pqvcs-sign"
        if [ ! -x "$source_sign_bin" ] && [ -x "$source_sign_bin.exe" ]; then
            source_sign_bin="$source_sign_bin.exe"
        fi
    fi
fi
if [ "$with_sign" -eq 1 ]; then
    [ -x "$source_sign_bin" ] || fail "pqvcs-sign binary is not executable: $source_sign_bin"
    source_sign_bin="$(resolve_file "$source_sign_bin")" || fail "could not resolve pqvcs-sign binary: $source_sign_bin"
fi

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

sign_json_is_ordinality() {
    case "$1" in
        *'"schema":"ordinality.sign.v1"'*'"command":"version"'*'"ok":true'*'"product":"pqvcs-sign"'*)
            return 0
            ;;
    esac
    return 1
}

binary_is_pqvcs_sign() {
    local candidate="$1" output
    [ -x "$candidate" ] || return 1
    output="$("$candidate" --version --json 2>/dev/null)" || return 1
    sign_json_is_ordinality "$output"
}

binary_matches_kind() {
    local kind="$1" candidate="$2"
    case "$kind" in
        ord) binary_is_ordinality "$candidate" ;;
        pqvcs-sign) binary_is_pqvcs_sign "$candidate" ;;
        *) return 1 ;;
    esac
}

binary_is_ordinality "$source_bin" || fail "the selected binary does not identify as Ordinality's ord: $source_bin"
if [ "$with_sign" -eq 1 ]; then
    binary_is_pqvcs_sign "$source_sign_bin" || fail "the selected binary does not identify as Ordinality's pqvcs-sign: $source_sign_bin"
fi

case "$(basename "$source_bin")" in
    *.exe) exe_ext=".exe" ;;
    *) exe_ext="" ;;
esac
ord_target_name="ord$exe_ext"
alias_target_name="ordinality$exe_ext"
sign_target=""
if [ "$with_sign" -eq 1 ]; then
    case "$(basename "$source_sign_bin")" in
        *.exe) sign_exe_ext=".exe" ;;
        *) sign_exe_ext="" ;;
    esac
    sign_target_name="pqvcs-sign$sign_exe_ext"
fi

mkdir -p "$prefix" || fail "could not create installation directory: $prefix"
[ -d "$prefix" ] && [ ! -L "$prefix" ] || fail "installation directory is not a real directory: $prefix"
prefix="$(cd "$prefix" && pwd -P)"
ord_target="$prefix/$ord_target_name"
alias_target="$prefix/$alias_target_name"
if [ "$with_sign" -eq 1 ]; then
    sign_target="$prefix/$sign_target_name"
fi

dir_on_path() {
    local want="$1" entry resolved
    local IFS=':'
    for entry in ${PATH:-}; do
        [ -n "$entry" ] || entry="."
        if [ "$entry" = "$want" ]; then
            return 0
        fi
        if [ -d "$entry" ]; then
            resolved="$(cd "$entry" 2>/dev/null && pwd -P)" || continue
            if [ "$resolved" = "$want" ]; then
                return 0
            fi
        fi
    done
    return 1
}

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
    local src="$1" target="$2" kind="$3"
    if [ ! -e "$target" ] && [ ! -L "$target" ]; then
        return 0
    fi
    if cmp -s "$src" "$target" 2>/dev/null; then
        return 0
    fi
    if binary_matches_kind "$kind" "$target"; then
        if [ "$upgrade" -eq 1 ]; then
            return 0
        fi
        fail "$target is already an Ordinality $kind; pass --upgrade to replace it"
    fi
    fail "refusing to overwrite unrelated or unidentified file: $target"
}

write_target() {
    local src="$1" target="$2" kind="$3" name tmp replace
    name="$(basename "$target")"
    tmp="$prefix/.${name}.new.$$"
    replace=0
    if [ -e "$target" ] || [ -L "$target" ]; then
        if cmp -s "$src" "$target" 2>/dev/null; then
            printf 'install-ord: already installed: %s\n' "$target"
            return 0
        fi
        replace=1
    fi
    rm -f "$tmp" 2>/dev/null || true
    if ! (set -C; cat "$src" > "$tmp") 2>/dev/null; then
        fail "could not create temporary install file: $tmp"
    fi
    chmod 755 "$tmp" || {
        rm -f "$tmp" 2>/dev/null || true
        fail "could not mark temporary install file executable: $tmp"
    }
    if [ "$replace" -eq 1 ]; then
        if mv -f "$tmp" "$target" 2>/dev/null; then
            printf 'install-ord: upgraded Ordinality %s: %s\n' "$kind" "$target"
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

# Preflight every target before writing any of them, so a collision does not
# leave a half-completed install.
if [ "$alias_only" -eq 0 ]; then
    check_target "$source_bin" "$ord_target" "ord"
fi
check_target "$source_bin" "$alias_target" "ord"
if [ "$with_sign" -eq 1 ]; then
    check_target "$source_sign_bin" "$sign_target" "pqvcs-sign"
fi

if [ "$alias_only" -eq 0 ]; then
    write_target "$source_bin" "$ord_target" "ord"
fi
write_target "$source_bin" "$alias_target" "ord"
if [ "$with_sign" -eq 1 ]; then
    write_target "$source_sign_bin" "$sign_target" "pqvcs-sign"
fi

printf 'install-ord: explicit Ordinality invocation: %s\n' "$alias_target"
if ! dir_on_path "$prefix"; then
    printf 'install-ord: warning: %s is not on PATH; add it to PATH or invoke %s directly\n' "$prefix" "$alias_target" >&2
fi
