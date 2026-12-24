#!/usr/bin/env bash
# Downloads and SHA-384 verifies a pinned prebuilt pqvcs-sign binary.
# Outputs `prebuilt-hit=true` and `bin=<path>` to GITHUB_OUTPUT when a verified
# binary is installed, or `prebuilt-hit=false` to fall back to `cargo build`.
# Fails closed (exit 1) if a downloaded binary fails SHA-384 verification.
set -euo pipefail

unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN PQVCS_OIDC_TOKEN

emit_output() {
    if [ -n "${GITHUB_OUTPUT-}" ]; then
        printf '%s\n' "$1" >> "$GITHUB_OUTPUT"
    fi
}

fallback() {
    echo "$1"
    emit_output "prebuilt-hit=false"
    exit 0
}

sha384_file() {
    if command -v sha384sum >/dev/null 2>&1; then
        sha384sum -- "$1" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 384 -- "$1" | awk '{print tolower($1)}'
    else
        echo "::error::neither sha384sum nor shasum is installed" >&2
        exit 1
    fi
}

os="${RUNNER_OS:-$(uname -s)}"
arch="${RUNNER_ARCH:-$(uname -m)}"
case "$os:$arch" in
    Linux:X64 | Linux:x86_64)
        asset="pqvcs-sign-x86_64-unknown-linux-gnu"
        ;;
    Linux:ARM64 | Linux:aarch64)
        asset="pqvcs-sign-aarch64-unknown-linux-gnu"
        ;;
    macOS:ARM64 | Darwin:arm64 | Darwin:aarch64)
        asset="pqvcs-sign-aarch64-apple-darwin"
        ;;
    macOS:X64 | Darwin:x86_64)
        asset="pqvcs-sign-x86_64-apple-darwin"
        ;;
    *)
        fallback "No prebuilt pqvcs-sign binary target for ${os}/${arch}; falling back to source build."
        ;;
esac

version="${INPUT_BINARY_VERSION-}"
expected_sha384="$(printf '%s' "${INPUT_BINARY_SHA384-}" | tr '[:upper:]' '[:lower:]')"
url="${INPUT_BINARY_URL-}"
checksums_file="${PREBUILT_CHECKSUMS_FILE:-${GITHUB_ACTION_PATH:-$(dirname "$0")}/prebuilt-checksums.txt}"

if [ -z "$expected_sha384" ] && [ -n "$version" ] && [ -f "$checksums_file" ]; then
    while read -r row_ver row_asset row_sha _rest; do
        case "$row_ver" in
            "" | \#*) continue ;;
        esac
        if [ "$row_ver" = "$version" ] && [ "$row_asset" = "$asset" ]; then
            expected_sha384="$(printf '%s' "$row_sha" | tr '[:upper:]' '[:lower:]')"
            break
        fi
    done < "$checksums_file"
fi

if [ -z "$expected_sha384" ]; then
    fallback "No pinned SHA-384 prebuilt pqvcs-sign binary configured for ${os}/${arch}; falling back to source build."
fi

if [[ ! "$expected_sha384" =~ ^[0-9a-f]{96}$ ]]; then
    echo "::error::invalid binary-sha384 '$expected_sha384' (expected 96 lowercase hex characters)" >&2
    exit 1
fi

if [ -z "$url" ]; then
    if [ -z "$version" ]; then
        fallback "binary-version is unset and binary-url is empty; falling back to source build."
    fi
    release_repo="${INPUT_BINARY_REPO:-Ordinality-Labs/ordinality}"
    server="${GITHUB_SERVER_URL:-https://github.com}"
    url="${server%/}/${release_repo}/releases/download/${version}/${asset}"
fi

target="${RUNNER_TEMP:-/tmp}/pqvcs-sign-target/release"
dest="$target/pqvcs-sign"
mkdir -p -- "$target"
tmp_bin="$(mktemp "$target/.pqvcs-sign.download.XXXXXX")"
trap 'rm -f -- "$tmp_bin"' EXIT

if ! curl -fsSL --retry 2 --connect-timeout 15 --output "$tmp_bin" -- "$url"; then
    fallback "Prebuilt pqvcs-sign binary not available at ${url}; falling back to source build."
fi

actual_sha384="$(sha384_file "$tmp_bin")"
if [ "$actual_sha384" != "$expected_sha384" ]; then
    echo "::error::prebuilt pqvcs-sign SHA-384 mismatch: expected ${expected_sha384}, got ${actual_sha384}" >&2
    exit 1
fi

chmod 755 -- "$tmp_bin"
mv -f -- "$tmp_bin" "$dest"
trap - EXIT

echo "Verified prebuilt pqvcs-sign binary (sha384:${actual_sha384}) at ${dest}"
emit_output "prebuilt-hit=true"
emit_output "bin=${dest}"
emit_output "binary-sha384=${actual_sha384}"
