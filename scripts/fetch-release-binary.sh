#!/usr/bin/env bash
# Downloads and verifies a prebuilt Ordinality release binary (`ord` or
# `pqvcs-sign`) from GitHub Releases (or ORD_RELEASE_BASE_URL for tests/mirrors).
#
# Usage:
#   scripts/fetch-release-binary.sh --tool <ord|pqvcs-sign> --dest <dir> \
#     [--version <tag|latest>] [--repo <owner/repo>] \
#     [--verify-attestation <true|false>]
#
# Security:
#   - Unsets INPUT_KEY and PQVCS_SIGNING_KEY immediately so signing secrets can
#     never leak into network or verification subprocesses.
#   - Fails closed if the archive is missing from SHA256SUMS, if the SHA-256
#     digest does not match, or if attestation verification fails when enabled.
#
# Prints the absolute path to the extracted executable binary on stdout.
set -euo pipefail

unset INPUT_KEY PQVCS_SIGNING_KEY

fail() {
    printf 'fetch-release-binary: %s\n' "$*" >&2
    exit 1
}

tool=""
dest=""
version="latest"
repo="${ORD_RELEASE_REPO:-Ordinality-Labs/ordinality}"
verify_attestation="true"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --tool)
            [ "$#" -ge 2 ] || fail "--tool requires a value"
            tool="$2"
            shift
            ;;
        --dest)
            [ "$#" -ge 2 ] || fail "--dest requires a directory"
            dest="$2"
            shift
            ;;
        --version)
            [ "$#" -ge 2 ] || fail "--version requires a value"
            version="$2"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || fail "--repo requires a value"
            repo="$2"
            shift
            ;;
        --verify-attestation)
            [ "$#" -ge 2 ] || fail "--verify-attestation requires true or false"
            verify_attestation="$2"
            shift
            ;;
        *)
            fail "unknown option: $1"
            ;;
    esac
    shift
done

case "$tool" in
    ord | pqvcs-sign) ;;
    *) fail "--tool must be 'ord' or 'pqvcs-sign', got '$tool'" ;;
esac
[ -n "$dest" ] || fail "--dest is required"
case "$verify_attestation" in
    true | false) ;;
    *) fail "--verify-attestation must be true or false, got '$verify_attestation'" ;;
esac

detect_target() {
    local os arch
    os="$(uname -s 2>/dev/null || true)"
    arch="$(uname -m 2>/dev/null || true)"
    case "$os" in
        Linux)
            case "$arch" in
                x86_64 | amd64)
                    target="x86_64-unknown-linux-gnu"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                *)
                    fail "unsupported Linux architecture '$arch'; pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64 | aarch64)
                    target="aarch64-apple-darwin"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                *)
                    fail "unsupported macOS architecture '$arch' (only Apple Silicon arm64 is published); pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        MINGW* | MSYS* | CYGWIN*)
            case "$arch" in
                x86_64 | amd64)
                    target="x86_64-pc-windows-msvc"
                    archive_ext="zip"
                    exe_ext=".exe"
                    ;;
                *)
                    fail "unsupported Windows architecture '$arch'; pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        *)
            fail "unsupported operating system '$os'; pass --from-source or build-from-source: true"
            ;;
    esac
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

resolve_latest_tag() {
    local effective_url tag
    effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest")" \
        || fail "could not resolve latest release for ${repo}"
    tag="${effective_url##*/}"
    if [ -z "$tag" ] || [ "$tag" = "releases" ] || [ "$tag" = "latest" ]; then
        fail "no published GitHub Release found for ${repo}; pass --from-source or build-from-source: true"
    fi
    printf '%s\n' "$tag"
}

detect_target

if [ -n "${ORD_RELEASE_BASE_URL-}" ]; then
    if [ -z "$version" ] || [ "$version" = "latest" ]; then
        fail "ORD_RELEASE_BASE_URL requires an explicit --version tag"
    fi
    tag="$version"
    base_url="${ORD_RELEASE_BASE_URL%/}"
else
    if [ -z "$version" ] || [ "$version" = "latest" ]; then
        tag="$(resolve_latest_tag)"
    else
        tag="$version"
    fi
    base_url="https://github.com/${repo}/releases/download/${tag}"
fi

archive_name="${tool}-${tag}-${target}.${archive_ext}"
bin_name="${tool}${exe_ext}"

mkdir -p "$dest"
dest="$(cd "$dest" && pwd -P)"

stage="$(mktemp -d "${TMPDIR:-/tmp}/ordinality-fetch.XXXXXX")"
cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT

archive_path="$stage/$archive_name"
sums_path="$stage/SHA256SUMS"

curl_args=(-fsSL)
if [ -n "${GH_TOKEN-}" ] && [[ "$base_url" == https://github.com/* || "$base_url" == https://api.github.com/* ]]; then
    curl_args+=(-H "Authorization: Bearer ${GH_TOKEN}")
fi

curl "${curl_args[@]}" "${base_url}/SHA256SUMS" -o "$sums_path" \
    || fail "failed to download SHA256SUMS from ${base_url}/SHA256SUMS"
curl "${curl_args[@]}" "${base_url}/${archive_name}" -o "$archive_path" \
    || fail "failed to download ${archive_name} from ${base_url}/${archive_name}"

expected_sha="$(awk -v name="$archive_name" '{
    f = $2
    sub(/^\*/, "", f)
    if (f == name) {
        print tolower($1)
        exit
    }
}' "$sums_path")"

if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
    fail "SHA256SUMS does not contain a valid SHA-256 digest for ${archive_name}"
fi

actual_sha="$(sha256_file "$archive_path")"
if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 checksum mismatch for ${archive_name}: expected ${expected_sha}, got ${actual_sha}"
fi

if [ "$verify_attestation" = "true" ]; then
    command -v gh >/dev/null 2>&1 || fail "gh CLI is required for build provenance attestation verification"
    if ! env -u PQVCS_SIGNING_KEY -u INPUT_KEY gh attestation verify "$archive_path" --repo "$repo" >&2; then
        fail "GitHub build provenance attestation verification failed for ${archive_name}"
    fi
fi

extract_dir="$stage/extract"
mkdir -p "$extract_dir"
if [ "$archive_ext" = "tar.gz" ]; then
    tar -xzf "$archive_path" -C "$extract_dir"
else
    if command -v unzip >/dev/null 2>&1; then
        unzip -q "$archive_path" -d "$extract_dir"
    else
        fail "unzip is required to extract ${archive_name}"
    fi
fi

extracted_bin="$extract_dir/$bin_name"
[ -f "$extracted_bin" ] || fail "archive ${archive_name} did not contain ${bin_name}"

out_bin="$dest/$bin_name"
cp "$extracted_bin" "$out_bin"
chmod 755 "$out_bin"

printf '%s\n' "$out_bin"
