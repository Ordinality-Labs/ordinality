#!/usr/bin/env bash
# Installs Ordinality's ord without overwriting or shadowing an unrelated ord.
#
# Usage: scripts/install-ord.sh [--bin PATH | --from-source] [--version TAG] [--prerelease] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH] [--skip-attestation]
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
# through `ord version --json` (or `pqvcs-sign --version --json` for pqvcs-sign).
#
# Exit codes: 0 success, 1 install or collision failure, 2 usage error.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/install-ord.sh [--bin PATH | --from-source] [--version TAG] [--prerelease] [--prefix DIR] [--alias-only] [--upgrade] [--with-sign] [--sign-bin PATH] [--skip-attestation]

Options:
  --bin PATH          Install this already-built ord binary instead of downloading.
  --from-source       Compile pqvcs-cli (and pqvcs-sign with --with-sign) from the
                      local repository instead of downloading a prebuilt GitHub
                      Release archive.
  --version TAG       Release tag to download (default: latest).
  --prerelease        Resolve the newest non-draft GitHub Release (including
                      prereleases) when --version is latest/omitted.
  --prefix DIR        Installation directory (default: ~/.local/bin).
  --alias-only        Install only the explicit `ordinality` command, not `ord`.
  --upgrade           Replace existing files only when they positively identify as
                      Ordinality's ord or pqvcs-sign. Never replaces an unrelated
                      or unidentified file.
  --with-sign         Also install `pqvcs-sign` alongside `ord`/`ordinality`.
  --sign-bin PATH     Install this already-built pqvcs-sign binary (implies --with-sign).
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
source_bin=""
source_sign_bin=""
with_sign=0
from_source=0
release_version="latest"
include_prerelease=0
alias_only=0
upgrade=0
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
        --from-source)
            from_source=1
            ;;
        --version)
            [ "$#" -ge 2 ] || usage_error "--version needs a release tag"
            release_version="$2"
            shift
            ;;
        --prerelease)
            include_prerelease=1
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

root="$(cd "$(dirname "$0")/.." && pwd -P)"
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
    dir="$(cd "$(dirname "$path")" 2>/dev/null && pwd -P)" || return 1
    base="$(basename "$path")"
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

extract_first_non_draft_tag() {
    local json_file="$1"
    if command -v jq >/dev/null 2>&1; then
        jq -r 'if type == "array" then ([.[] | select(.draft != true and (.tag_name | type == "string") and (.tag_name | length > 0))][0].tag_name // "") elif type == "object" then (if .draft != true and (.tag_name | type == "string") then .tag_name else "" end) else "" end' "$json_file" 2>/dev/null || true
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$json_file" <<'PY' 2>/dev/null || true
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
if isinstance(data, dict):
    data = [data]
if isinstance(data, list):
    for item in data:
        if isinstance(item, dict) and not item.get("draft"):
            tag = item.get("tag_name")
            if isinstance(tag, str) and tag:
                print(tag)
                break
PY
        return 0
    fi
    awk '
        /"tag_name"[[:space:]]*:/ {
            line = $0
            sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "", line)
            sub(/".*/, "", line)
            tag = line
        }
        /"draft"[[:space:]]*:[[:space:]]*true/ { draft = 1 }
        /"draft"[[:space:]]*:[[:space:]]*false/ { draft = 0 }
        /\}/ {
            if (tag != "" && draft == 0) {
                print tag
                exit
            }
            tag = ""
            draft = 0
        }
    ' "$json_file" 2>/dev/null || true
}

resolve_newest_non_draft_tag() {
    local repo="$1"
    local api_base="${ORD_GITHUB_API_URL:-https://api.github.com}"
    local url tmp_json http_code tag
    local -a curl_headers=(-H "Accept: application/vnd.github+json" -H "User-Agent: ordinality-install-ord")
    api_base="${api_base%/}"
    if [ -n "${GH_TOKEN-}" ] && [[ "$api_base" == https://api.github.com* ]]; then
        curl_headers+=(-H "Authorization: Bearer ${GH_TOKEN}")
    fi
    url="${api_base}/repos/${repo}/releases?per_page=20"
    tmp_json="$(mktemp "${TMPDIR:-/tmp}/install-ord-releases.XXXXXX")"
    http_code="$(curl -sSL --connect-timeout 15 --max-time 30 "${curl_headers[@]}" -o "$tmp_json" -w '%{http_code}' "$url" || echo "000")"
    if [ "$http_code" != "200" ]; then
        rm -f "$tmp_json"
        if [ "$http_code" = "404" ]; then
            return 1
        fi
        fail "could not query GitHub Releases for ${repo} (HTTP ${http_code}); rerun with --from-source or --bin PATH"
    fi
    tag="$(extract_first_non_draft_tag "$tmp_json")"
    rm -f "$tmp_json"
    if [ -z "$tag" ]; then
        return 1
    fi
    release_tag="$tag"
    return 0
}

resolve_release_tag() {
    local repo="$1"
    local api_base effective_url tmp_json http_code tag
    local -a curl_headers=(-H "Accept: application/vnd.github+json" -H "User-Agent: ordinality-install-ord")

    if [ "$include_prerelease" -eq 1 ]; then
        if resolve_newest_non_draft_tag "$repo"; then
            return 0
        fi
        fail "no published GitHub Release (including prereleases) found for ${repo}; rerun with --from-source or --bin PATH"
    fi

    if [ -n "${ORD_GITHUB_API_URL-}" ]; then
        api_base="${ORD_GITHUB_API_URL%/}"
        tmp_json="$(mktemp "${TMPDIR:-/tmp}/install-ord-latest.XXXXXX")"
        http_code="$(curl -sSL --connect-timeout 15 --max-time 30 "${curl_headers[@]}" -o "$tmp_json" -w '%{http_code}' "${api_base}/repos/${repo}/releases/latest" || echo "000")"
        if [ "$http_code" = "200" ]; then
            tag="$(extract_first_non_draft_tag "$tmp_json")"
            rm -f "$tmp_json"
            if [ -n "$tag" ]; then
                release_tag="$tag"
                return 0
            fi
        else
            rm -f "$tmp_json"
            if [ "$http_code" != "404" ]; then
                fail "could not resolve latest GitHub Release for ${repo} (HTTP ${http_code}); rerun with --from-source or --bin PATH"
            fi
        fi
    else
        effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest" 2>/dev/null || true)"
        tag="${effective_url##*/}"
        if [ -n "$tag" ] && [ "$tag" != "releases" ] && [ "$tag" != "latest" ]; then
            release_tag="$tag"
            return 0
        fi
    fi

    if resolve_newest_non_draft_tag "$repo"; then
        return 0
    fi
    fail "no published GitHub Release found for ${repo}; rerun with --from-source or --bin PATH"
}

init_release_download_context() {
    local os arch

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
            if [ -n "${ORD_GITHUB_API_URL-}" ]; then
                resolve_release_tag "$release_repo"
            else
                fail "ORD_RELEASE_BASE_URL requires an explicit --version TAG"
            fi
        else
            release_tag="$release_version"
        fi
        release_base_url="${ORD_RELEASE_BASE_URL%/}"
    else
        if [ -z "$release_version" ] || [ "$release_version" = "latest" ]; then
            resolve_release_tag "$release_repo"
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
    local archive_path="$1" archive_name="$2"
    if [ "$skip_attestation" -eq 1 ]; then
        return 0
    fi
    if ! command -v gh >/dev/null 2>&1; then
        fail "gh CLI is required for build provenance attestation verification; install gh (https://cli.github.com/), rerun with --from-source, or pass --skip-attestation to bypass provenance checks"
    fi
    if ! env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN gh attestation verify "$archive_path" --repo "$release_repo" >&2; then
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

if [ "$from_source" -eq 1 ]; then
    build_pkgs=(-p pqvcs-cli)
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        build_pkgs+=(-p pqvcs-sign)
    fi
    build_release_dist "${build_pkgs[@]}"
    source_bin="$root/target/release-dist/ord"
    if [ ! -x "$source_bin" ] && [ -x "$source_bin.exe" ]; then
        source_bin="$source_bin.exe"
    fi
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        source_sign_bin="$root/target/release-dist/pqvcs-sign"
        if [ ! -x "$source_sign_bin" ] && [ -x "$source_sign_bin.exe" ]; then
            source_sign_bin="$source_sign_bin.exe"
        fi
    fi
elif [ -z "$source_bin" ]; then
    download_prebuilt_tool "ord"
    source_bin="$downloaded_tool_bin"
    if [ "$with_sign" -eq 1 ] && [ -z "$source_sign_bin" ]; then
        download_prebuilt_tool "pqvcs-sign"
        source_sign_bin="$downloaded_tool_bin"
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
        download_prebuilt_tool "pqvcs-sign"
        source_sign_bin="$downloaded_tool_bin"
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
