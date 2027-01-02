#!/usr/bin/env bash
# Installs Ordinality's ord without overwriting or shadowing an unrelated ord.
#
# Usage: scripts/install-ord.sh [--bin PATH | --from-source] [--version TAG] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH] [--with-tui] [--tui-bin PATH] [--with-mcp] [--mcp-bin PATH] [--no-assets] [--skip-attestation]
#
# By default, downloads the matching prebuilt GitHub Release archive, verifies
# its SHA-256 digest against SHA256SUMS and its GitHub build provenance
# attestation via `gh attestation verify`, checks `ord version --json`, and
# installs it as both <prefix>/ord and <prefix>/ordinality. Pass --from-source
# to compile target/release-dist/ord locally, or --bin PATH to install an
# existing local binary. `ordinality` is the explicit, collision-free way to
# invoke Ordinality's CLI. If another ord already wins PATH resolution, the
# default mode refuses before writing anything; --alias-only installs only
# <prefix>/ordinality. Existing files are never overwritten unless --upgrade is
# given and the existing file positively identifies itself as Ordinality's ord
# through `ord version --json` (or `pqvcs-sign --version --json` / `ord-tui --version --json` / `ord-mcp --version --json`).
#
# Exit codes: 0 success, 1 install or collision failure, 2 usage error.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/install-ord.sh [--bin PATH | --from-source] [--version TAG] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH] [--with-tui] [--tui-bin PATH] [--with-mcp] [--mcp-bin PATH] [--no-assets] [--skip-attestation]

Options:
  --bin PATH          Install this already-built ord binary instead of downloading.
  --from-source       Compile pqvcs-cli (plus pqvcs-sign with --with-sign,
                      ord-tui with --with-tui, and ord-mcp with --with-mcp) from
                      the local repository instead of downloading a prebuilt
                      GitHub Release archive.
  --version TAG       Release tag to download (default: latest).
  --prefix DIR        Installation directory (default: ~/.local/bin).
  --alias-only        Install only the explicit `ordinality` command, not `ord`.
  --upgrade           Replace existing files only when they positively identify as
                      Ordinality's ord, pqvcs-sign, ord-tui, or ord-mcp. Never
                      replaces an unrelated or unidentified file.
  --with-sign         Also install `pqvcs-sign` alongside `ord`/`ordinality`.
  --sign-bin PATH     Install this already-built pqvcs-sign binary (implies --with-sign).
  --with-tui          Also install `ord-tui` alongside `ord`/`ordinality`.
  --tui-bin PATH      Install this already-built ord-tui binary (implies --with-tui).
  --with-mcp          Also install `ord-mcp` alongside `ord`/`ordinality`.
  --mcp-bin PATH      Install this already-built ord-mcp binary (implies --with-mcp).
  --no-assets         Install binaries only; skip bundled shell completions and man pages.
  --skip-attestation  Bypass `gh attestation verify` build provenance checks for
                      prebuilt downloads (SHA-256 verification still applies).
  -h, --help          Show this help.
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
prefix_explicit=0
source_bin=""
source_sign_bin=""
source_tui_bin=""
source_mcp_bin=""
with_sign=0
with_tui=0
with_mcp=0
from_source=0
release_version="latest"
alias_only=0
upgrade=0
no_assets=0
skip_attestation=0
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
        --tui-bin)
            [ "$#" -ge 2 ] || usage_error "--tui-bin needs a path"
            source_tui_bin="$2"
            with_tui=1
            shift
            ;;
        --with-tui)
            with_tui=1
            ;;
        --mcp-bin)
            [ "$#" -ge 2 ] || usage_error "--mcp-bin needs a path"
            source_mcp_bin="$2"
            with_mcp=1
            shift
            ;;
        --with-mcp)
            with_mcp=1
            ;;
        --from-source)
            from_source=1
            ;;
        --version)
            [ "$#" -ge 2 ] || usage_error "--version needs a release tag"
            release_version="$2"
            shift
            ;;
        --prefix)
            [ "$#" -ge 2 ] || usage_error "--prefix needs a directory"
            prefix="$2"
            prefix_explicit=1
            shift
            ;;
        --alias-only)
            alias_only=1
            ;;
        --upgrade)
            upgrade=1
            ;;
        --no-assets)
            no_assets=1
            ;;
        --skip-attestation)
            skip_attestation=1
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

if [ -n "$source_bin" ] && [ "$from_source" -eq 1 ]; then
    usage_error "--bin and --from-source cannot be used together"
fi

script_dir="$0"
case "$script_dir" in
    */*)
        script_dir="${script_dir%/*}"
        script_dir="${script_dir:-/}"
        ;;
    *)
        script_dir="."
        ;;
esac
root="$(cd "$script_dir/.." && pwd -P)"
download_stage=""
cleanup_download_stage() {
    if [ -n "$download_stage" ]; then
        rm -rf -- "$download_stage"
    fi
}
trap cleanup_download_stage EXIT

resolve_file() {
    local path="$1" dir base
    [ -e "$path" ] || return 1
    while [ "${#path}" -gt 1 ] && [ "${path%/}" != "$path" ]; do
        path="${path%/}"
    done
    case "$path" in
        */*)
            dir="${path%/*}"
            dir="${dir:-/}"
            base="${path##*/}"
            ;;
        *)
            dir="."
            base="$path"
            ;;
    esac
    dir="$(cd "$dir" 2>/dev/null && pwd -P)" || return 1
    printf '%s/%s\n' "$dir" "$base"
}

sha256_file() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$file" | awk '{print tolower($1)}'
    else
        fail "neither sha256sum nor shasum is installed"
    fi
}

release_target=""
release_archive_ext=""
release_exe_ext=""
release_tag=""
release_repo=""
release_base_url=""
release_sums_path=""
downloaded_tool_bin=""

init_release_download_context() {
    local os arch effective_url

    if [ -n "$release_sums_path" ]; then
        return 0
    fi

    os="$(uname -s 2>/dev/null || true)"
    arch="$(uname -m 2>/dev/null || true)"
    case "$os" in
        Linux)
            case "$arch" in
                x86_64 | amd64)
                    release_target="x86_64-unknown-linux-gnu"
                    release_archive_ext="tar.gz"
                    release_exe_ext=""
                    ;;
                aarch64 | arm64)
                    release_target="aarch64-unknown-linux-gnu"
                    release_archive_ext="tar.gz"
                    release_exe_ext=""
                    ;;
                *)
                    fail "no prebuilt release for Linux/$arch; rerun with --from-source or --bin PATH"
                    ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                x86_64 | amd64)
                    release_target="x86_64-apple-darwin"
                    release_archive_ext="tar.gz"
                    release_exe_ext=""
                    ;;
                arm64 | aarch64)
                    release_target="aarch64-apple-darwin"
                    release_archive_ext="tar.gz"
                    release_exe_ext=""
                    ;;
                *)
                    fail "no prebuilt release for macOS/$arch; rerun with --from-source or --bin PATH"
                    ;;
            esac
            ;;
        MINGW* | MSYS* | CYGWIN*)
            case "$arch" in
                x86_64 | amd64)
                    release_target="x86_64-pc-windows-msvc"
                    release_archive_ext="zip"
                    release_exe_ext=".exe"
                    ;;
                aarch64 | arm64)
                    release_target="aarch64-pc-windows-msvc"
                    release_archive_ext="zip"
                    release_exe_ext=".exe"
                    ;;
                *)
                    fail "no prebuilt release for Windows/$arch; rerun with --from-source or --bin PATH"
                    ;;
            esac
            ;;
        *)
            fail "no prebuilt release for $os/$arch; rerun with --from-source or --bin PATH"
            ;;
    esac

    command -v curl >/dev/null 2>&1 || fail "curl is required to download prebuilt releases; rerun with --from-source or --bin PATH"

    release_repo="${ORD_RELEASE_REPO:-Ordinality-Labs/ordinality}"
    if [ -n "${ORD_RELEASE_BASE_URL-}" ]; then
        if [ -z "$release_version" ] || [ "$release_version" = "latest" ]; then
            fail "ORD_RELEASE_BASE_URL requires an explicit --version TAG"
        fi
        release_tag="$release_version"
        release_base_url="${ORD_RELEASE_BASE_URL%/}"
    else
        if [ -z "$release_version" ] || [ "$release_version" = "latest" ]; then
            effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${release_repo}/releases/latest")" \
                || fail "could not resolve latest GitHub Release for ${release_repo}; rerun with --from-source or --bin PATH"
            release_tag="${effective_url##*/}"
            if [ -z "$release_tag" ] || [ "$release_tag" = "releases" ] || [ "$release_tag" = "latest" ]; then
                fail "no published GitHub Release found for ${release_repo}; rerun with --from-source or --bin PATH"
            fi
        else
            release_tag="$release_version"
        fi
        release_base_url="https://github.com/${release_repo}/releases/download/${release_tag}"
    fi

    download_stage="$(mktemp -d "${TMPDIR:-/tmp}/install-ord.XXXXXX")"
    release_sums_path="$download_stage/SHA256SUMS"
    curl -fsSL "${release_base_url}/SHA256SUMS" -o "$release_sums_path" \
        || fail "failed to download SHA256SUMS from ${release_base_url}/SHA256SUMS"
}

verify_archive_attestation() {
    local archive_path="$1" archive_name="$2" signer_workflow
    [ "$skip_attestation" -eq 1 ] && return 0
    command -v gh >/dev/null 2>&1 || fail "gh CLI is required for build provenance attestation verification; install gh (https://cli.github.com/), rerun with --from-source, or pass --skip-attestation to bypass provenance checks"
    case "$release_tag" in
        v0.1.0-preview.*) signer_workflow="${release_repo}/.github/workflows/preview-release.yml" ;;
        *) signer_workflow="${release_repo}/.github/workflows/release.yml" ;;
    esac
    if ! env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN gh attestation verify "$archive_path" --repo "$release_repo" --signer-workflow "$signer_workflow" >&2; then
        fail "GitHub build provenance attestation verification failed for ${archive_name}"
    fi
}

download_prebuilt_tool() {
    local tool="$1"
    local archive_name archive_path expected_sha actual_sha extract_dir bin_path

    init_release_download_context

    archive_name="${tool}-${release_tag}-${release_target}.${release_archive_ext}"
    archive_path="$download_stage/$archive_name"

    curl -fsSL "${release_base_url}/${archive_name}" -o "$archive_path" \
        || fail "failed to download ${archive_name} from ${release_base_url}/${archive_name}"

    expected_sha="$(awk -v name="$archive_name" '{
        f = $2
        sub(/^\*/, "", f)
        if (f == name) {
            print tolower($1)
            exit
        }
    }' "$release_sums_path")"
    if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
        fail "SHA256SUMS does not contain a valid SHA-256 digest for ${archive_name}"
    fi

    actual_sha="$(sha256_file "$archive_path")"
    if [ "$actual_sha" != "$expected_sha" ]; then
        fail "SHA-256 checksum mismatch for ${archive_name}: expected ${expected_sha}, got ${actual_sha}"
    fi

    verify_archive_attestation "$archive_path" "$archive_name"

    extract_dir="$download_stage/extract-${tool}"
    mkdir -p "$extract_dir"
    if [ "$release_archive_ext" = "tar.gz" ]; then
        tar -xzf "$archive_path" -C "$extract_dir"
    else
        command -v unzip >/dev/null 2>&1 || fail "unzip is required to extract ${archive_name}"
        unzip -q "$archive_path" -d "$extract_dir"
    fi

    bin_path="$extract_dir/${tool}${release_exe_ext}"
    [ -f "$bin_path" ] || fail "archive ${archive_name} did not contain ${tool}${release_exe_ext}"
    chmod 755 "$bin_path"
    downloaded_tool_bin="$bin_path"
}

build_release_dist() {
    (
        cd "$root"
        if [ "$(uname -s)" = "Linux" ] && [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ] && command -v cc >/dev/null 2>&1; then
            relr_probe="$(mktemp "${TMPDIR:-/tmp}/ord-relr-probe.XXXXXX")"
            if printf 'int main(void) { return 0; }\n' | cc -x c - -Wl,-z,pack-relative-relocs -o "$relr_probe" >/dev/null 2>&1 && "$relr_probe" >/dev/null 2>&1; then
                export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-Wl,-z,pack-relative-relocs"
            else
                case "$(uname -m)" in
                    x86_64)
                        if [ -z "${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS+x}" ]; then
                            if command -v ld.lld >/dev/null 2>&1; then
                                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=lld"
                            else
                                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=""
                            fi
                        fi
                        ;;
                    aarch64|arm64)
                        if [ -z "${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS+x}" ]; then
                            export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS=""
                        fi
                        ;;
                esac
            fi
            rm -f "$relr_probe"
        fi
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" cargo build --profile release-dist --locked "$@" --target-dir "$root/target"
    )
}

build_sidecar_release() {
    local sidecar="$1"
    (
        cd "$root"
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" cargo build --release --locked --manifest-path "$root/sidecars/$sidecar/Cargo.toml"
    )
}

resolve_exe_candidate() {
    local base="$1"
    if [ ! -x "$base" ] && [ -x "$base.exe" ]; then printf '%s.exe\n' "$base"; else printf '%s\n' "$base"; fi
}

if [ "$from_source" -eq 1 ]; then
    build_pkgs=(-p pqvcs-cli)
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        build_pkgs+=(-p pqvcs-sign --features pqvcs-sign/https-transport)
    fi
    build_release_dist "${build_pkgs[@]}"
    source_bin="$(resolve_exe_candidate "$root/target/release-dist/ord")"
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        source_sign_bin="$(resolve_exe_candidate "$root/target/release-dist/pqvcs-sign")"
    fi
    if [ "$with_tui" -eq 1 ] && [ -z "$source_tui_bin" ]; then
        build_sidecar_release "ord-tui"
        source_tui_bin="$(resolve_exe_candidate "$root/sidecars/ord-tui/target/release/ord-tui")"
    fi
    if [ "$with_mcp" -eq 1 ] && [ -z "$source_mcp_bin" ]; then
        build_sidecar_release "ord-mcp"
        source_mcp_bin="$(resolve_exe_candidate "$root/sidecars/ord-mcp/target/release/ord-mcp")"
    fi
elif [ -z "$source_bin" ]; then
    download_prebuilt_tool "ord"; source_bin="$downloaded_tool_bin"
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then download_prebuilt_tool "pqvcs-sign"; source_sign_bin="$downloaded_tool_bin"; fi
    if [ "$with_tui" -eq 1 ] && [ -z "$source_tui_bin" ]; then download_prebuilt_tool "ord-tui"; source_tui_bin="$downloaded_tool_bin"; fi
    if [ "$with_mcp" -eq 1 ] && [ -z "$source_mcp_bin" ]; then download_prebuilt_tool "ord-mcp"; source_mcp_bin="$downloaded_tool_bin"; fi
fi
[ -x "$source_bin" ] || fail "ord binary is not executable: $source_bin"
source_bin="$(resolve_file "$source_bin")" || fail "could not resolve ord binary: $source_bin"

resolve_companion_source() {
    local tool="$1" current="$2" sibling_dir
    if [ -z "$current" ]; then
        sibling_dir="${source_bin%/*}"; sibling_dir="${sibling_dir:-/}"
        if [ -x "$sibling_dir/$tool" ]; then current="$sibling_dir/$tool"
        elif [ -x "$sibling_dir/$tool.exe" ]; then current="$sibling_dir/$tool.exe"
        else download_prebuilt_tool "$tool"; current="$downloaded_tool_bin"; fi
    fi
    [ -x "$current" ] || fail "$tool binary is not executable: $current"
    resolved_companion="$(resolve_file "$current")" || fail "could not resolve $tool binary: $current"
}

if [ "$with_sign" -eq 1 ]; then resolve_companion_source "pqvcs-sign" "$source_sign_bin"; source_sign_bin="$resolved_companion"; fi
if [ "$with_tui" -eq 1 ]; then resolve_companion_source "ord-tui" "$source_tui_bin"; source_tui_bin="$resolved_companion"; fi
if [ "$with_mcp" -eq 1 ]; then resolve_companion_source "ord-mcp" "$source_mcp_bin"; source_mcp_bin="$resolved_companion"; fi

ord_json_is_ordinality() {
    case "$1" in
        *'"schema":"ordinality.cli.v1"'*'"command":"version"'*'"ok":true'*'"product":"Ordinality"'*'"binary":"ord"'*) return 0 ;;
    esac
    return 1
}

binary_is_ordinality() {
    local candidate="$1" output
    [ -x "$candidate" ] || return 1
    output="$("$candidate" version --json 2>/dev/null)" || return 1
    ord_json_is_ordinality "$output"
}

binary_is_companion() {
    local schema="$1" product="$2" candidate="$3" output
    [ -x "$candidate" ] || return 1
    output="$("$candidate" --version --json 2>/dev/null)" || return 1
    case "$output" in
        *"\"schema\":\"$schema\""*'"command":"version"'*'"ok":true'*"\"product\":\"$product\""*) return 0 ;;
    esac
    return 1
}

binary_matches_kind() {
    local kind="$1" candidate="$2"
    case "$kind" in
        ord) binary_is_ordinality "$candidate" ;;
        pqvcs-sign) binary_is_companion "ordinality.sign.v1" "pqvcs-sign" "$candidate" ;;
        ord-tui) binary_is_companion "ordinality.tui.v1" "ord-tui" "$candidate" ;;
        ord-mcp) binary_is_companion "ordinality.mcp.v1" "ord-mcp" "$candidate" ;;
        *) return 1 ;;
    esac
}

binary_is_ordinality "$source_bin" || fail "the selected binary does not identify as Ordinality's ord: $source_bin"
if [ "$with_sign" -eq 1 ]; then binary_matches_kind "pqvcs-sign" "$source_sign_bin" || fail "the selected binary does not identify as Ordinality's pqvcs-sign: $source_sign_bin"; fi
if [ "$with_tui" -eq 1 ]; then binary_matches_kind "ord-tui" "$source_tui_bin" || fail "the selected binary does not identify as Ordinality's ord-tui: $source_tui_bin"; fi
if [ "$with_mcp" -eq 1 ]; then binary_matches_kind "ord-mcp" "$source_mcp_bin" || fail "the selected binary does not identify as Ordinality's ord-mcp: $source_mcp_bin"; fi

bin_exe_ext() { case "${1##*/}" in *.exe) printf '.exe' ;; esac; }
exe_ext="$(bin_exe_ext "$source_bin")"
ord_target_name="ord$exe_ext"
alias_target_name="ordinality$exe_ext"
sign_target=""
tui_target=""
mcp_target=""

mkdir -p "$prefix" || fail "could not create installation directory: $prefix"
[ -d "$prefix" ] && [ ! -L "$prefix" ] || fail "installation directory is not a real directory: $prefix"
prefix="$(cd "$prefix" && pwd -P)"
ord_target="$prefix/$ord_target_name"
alias_target="$prefix/$alias_target_name"
if [ "$with_sign" -eq 1 ]; then sign_target="$prefix/pqvcs-sign$(bin_exe_ext "$source_sign_bin")"; fi
if [ "$with_tui" -eq 1 ]; then tui_target="$prefix/ord-tui$(bin_exe_ext "$source_tui_bin")"; fi
if [ "$with_mcp" -eq 1 ]; then mcp_target="$prefix/ord-mcp$(bin_exe_ext "$source_mcp_bin")"; fi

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
    name="${target##*/}"
    tmp="$prefix/.${name}.new.$$"
    replace=0
    if [ -e "$target" ] || [ -L "$target" ]; then
        if cmp -s "$src" "$target" 2>/dev/null; then
            printf 'install-ord: already installed: %s\n' "$target"
            return 0
        fi
        replace=1
    fi
    if [ -e "$tmp" ] || [ -L "$tmp" ]; then
        rm -f "$tmp" 2>/dev/null || true
    fi
    set -C
    if ! cat "$src" > "$tmp" 2>/dev/null; then
        set +C
        fail "could not create temporary install file: $tmp"
    fi
    set +C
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
if [ "$with_tui" -eq 1 ]; then
    check_target "$source_tui_bin" "$tui_target" "ord-tui"
fi
if [ "$with_mcp" -eq 1 ]; then
    check_target "$source_mcp_bin" "$mcp_target" "ord-mcp"
fi

if [ "$alias_only" -eq 0 ]; then
    write_target "$source_bin" "$ord_target" "ord"
fi
write_target "$source_bin" "$alias_target" "ord"
if [ "$with_sign" -eq 1 ]; then
    write_target "$source_sign_bin" "$sign_target" "pqvcs-sign"
fi
if [ "$with_tui" -eq 1 ]; then
    write_target "$source_tui_bin" "$tui_target" "ord-tui"
fi
if [ "$with_mcp" -eq 1 ]; then
    write_target "$source_mcp_bin" "$mcp_target" "ord-mcp"
fi

resolve_share_dir() {
    local parent
    if [ "$prefix_explicit" -eq 0 ]; then
        printf '%s\n' "${XDG_DATA_HOME:-$HOME/.local/share}"
    elif [ "${prefix##*/}" = "bin" ]; then
        parent="${prefix%/*}"
        printf '%s/share\n' "$parent"
    else
        printf '%s/share\n' "$prefix"
    fi
}

install_asset_batch() {
    local i=0 src dst dst_dir dst_name tmp replace
    local batch_srcs=() batch_dsts=() batch_tmps=() batch_replaces=()
    local stale_tmps=() created_tmps=() cleanup_tmps=()

    while [ "$#" -ge 2 ]; do
        src="$1"
        dst="$2"
        shift 2
        [ -f "$src" ] || continue
        replace=0
        if [ -e "$dst" ] || [ -L "$dst" ]; then
            if cmp -s "$src" "$dst" 2>/dev/null; then
                continue
            fi
            if [ "$upgrade" -eq 0 ]; then
                printf 'install-ord: skipping existing asset (pass --upgrade to replace): %s\n' "$dst" >&2
                continue
            fi
            replace=1
        fi
        dst_dir="${dst%/*}"
        dst_dir="${dst_dir:-/}"
        dst_name="${dst##*/}"
        tmp="$dst_dir/.${dst_name}.new.$$"
        if [ -e "$tmp" ] || [ -L "$tmp" ]; then
            stale_tmps+=("$tmp")
        fi
        batch_srcs+=("$src")
        batch_dsts+=("$dst")
        batch_tmps+=("$tmp")
        batch_replaces+=("$replace")
    done

    if [ "${#batch_tmps[@]}" -eq 0 ]; then
        return 0
    fi

    if [ "${#stale_tmps[@]}" -gt 0 ]; then
        rm -f "${stale_tmps[@]}" 2>/dev/null || true
    fi

    set -C
    i=0
    while [ "$i" -lt "${#batch_srcs[@]}" ]; do
        src="${batch_srcs[$i]}"
        tmp="${batch_tmps[$i]}"
        if ! cat "$src" > "$tmp" 2>/dev/null; then
            set +C
            if [ "${#created_tmps[@]}" -gt 0 ]; then
                rm -f "${created_tmps[@]}" 2>/dev/null || true
            fi
            fail "could not create temporary asset file: $tmp"
        fi
        created_tmps+=("$tmp")
        i=$((i + 1))
    done
    set +C

    if ! chmod 644 "${batch_tmps[@]}"; then
        rm -f "${batch_tmps[@]}" 2>/dev/null || true
        fail "could not set permissions on asset file: ${batch_tmps[0]}"
    fi

    i=0
    while [ "$i" -lt "${#batch_tmps[@]}" ]; do
        tmp="${batch_tmps[$i]}"
        dst="${batch_dsts[$i]}"
        replace="${batch_replaces[$i]}"
        if [ "$replace" -eq 1 ]; then
            if ! mv -f "$tmp" "$dst"; then
                while [ "$i" -lt "${#batch_tmps[@]}" ]; do
                    cleanup_tmps+=("${batch_tmps[$i]}")
                    i=$((i + 1))
                done
                if [ "${#cleanup_tmps[@]}" -gt 0 ]; then
                    rm -f "${cleanup_tmps[@]}" 2>/dev/null || true
                fi
                fail "could not replace asset file: $dst"
            fi
        elif ln "$tmp" "$dst" 2>/dev/null; then
            cleanup_tmps+=("$tmp")
        else
            cleanup_tmps+=("$tmp")
            printf 'install-ord: skipping existing asset (pass --upgrade to replace): %s\n' "$dst" >&2
        fi
        i=$((i + 1))
    done

    if [ "${#cleanup_tmps[@]}" -gt 0 ]; then
        rm -f "${cleanup_tmps[@]}" 2>/dev/null || true
    fi
}

install_bundled_assets_for_name() {
    local assets_root="$1" cmd_name="$2" share_dir="$3"
    local comp_dir="$assets_root/completions" man_src="$assets_root/share/man/man1"
    local man_dst="$share_dir/man/man1"
    local page
    local missing_dirs=() pairs=()

    if [ -d "$comp_dir" ]; then
        if [ -f "$comp_dir/${cmd_name}.bash" ]; then
            [ -d "$share_dir/bash-completion/completions" ] || missing_dirs+=("$share_dir/bash-completion/completions")
            pairs+=("$comp_dir/${cmd_name}.bash" "$share_dir/bash-completion/completions/${cmd_name}")
        fi
        if [ -f "$comp_dir/_${cmd_name}" ]; then
            [ -d "$share_dir/zsh/site-functions" ] || missing_dirs+=("$share_dir/zsh/site-functions")
            pairs+=("$comp_dir/_${cmd_name}" "$share_dir/zsh/site-functions/_${cmd_name}")
        fi
        if [ -f "$comp_dir/${cmd_name}.fish" ]; then
            [ -d "$share_dir/fish/vendor_completions.d" ] || missing_dirs+=("$share_dir/fish/vendor_completions.d")
            pairs+=("$comp_dir/${cmd_name}.fish" "$share_dir/fish/vendor_completions.d/${cmd_name}.fish")
        fi
        if [ -f "$comp_dir/_${cmd_name}.ps1" ]; then
            [ -d "$share_dir/powershell/completions" ] || missing_dirs+=("$share_dir/powershell/completions")
            pairs+=("$comp_dir/_${cmd_name}.ps1" "$share_dir/powershell/completions/_${cmd_name}.ps1")
        fi
    fi

    if [ -d "$man_src" ]; then
        local has_man=0
        if [ -f "$man_src/${cmd_name}.1" ]; then
            has_man=1
            pairs+=("$man_src/${cmd_name}.1" "$man_dst/${cmd_name}.1")
        fi
        shopt -s nullglob
        for page in "$man_src/${cmd_name}-"*.1; do
            if [ -f "$page" ]; then
                has_man=1
                pairs+=("$page" "$man_dst/${page##*/}")
            fi
        done
        shopt -u nullglob
        if [ "$has_man" -eq 1 ] && [ ! -d "$man_dst" ]; then
            missing_dirs+=("$man_dst")
        fi
    fi

    if [ "${#missing_dirs[@]}" -gt 0 ]; then
        mkdir -p "${missing_dirs[@]}" || fail "could not create asset directory: ${missing_dirs[0]}"
    fi

    if [ "${#pairs[@]}" -gt 0 ]; then
        install_asset_batch "${pairs[@]}"
    fi
}

if [ "$no_assets" -eq 0 ]; then
    share_dir="$(resolve_share_dir)"
    ord_assets_dir="${source_bin%/*}"
    ord_assets_dir="${ord_assets_dir:-/}"
    if [ -d "$ord_assets_dir/completions" ] || [ -d "$ord_assets_dir/share/man/man1" ]; then
        if [ "$alias_only" -eq 0 ]; then
            install_bundled_assets_for_name "$ord_assets_dir" "ord" "$share_dir"
        fi
        install_bundled_assets_for_name "$ord_assets_dir" "ordinality" "$share_dir"
    fi
    if [ "$with_sign" -eq 1 ]; then
        sign_assets_dir="${source_sign_bin%/*}"
        sign_assets_dir="${sign_assets_dir:-/}"
        if [ -d "$sign_assets_dir/completions" ] || [ -d "$sign_assets_dir/share/man/man1" ]; then
            install_bundled_assets_for_name "$sign_assets_dir" "pqvcs-sign" "$share_dir"
        fi
    fi
fi

printf 'install-ord: explicit Ordinality invocation: %s\n' "$alias_target"
if ! dir_on_path "$prefix"; then
    printf 'install-ord: warning: %s is not on PATH; add it to PATH or invoke %s directly\n' "$prefix" "$alias_target" >&2
fi
