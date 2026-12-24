#!/usr/bin/env bash
# Download and strictly SHA-256 verify a prebuilt Ordinality preview binary
# (`ord` or `pqvcs-sign`) from the matching `v0.1.0-preview.N` GitHub Prerelease.
#
# Security rules:
# - INPUT_KEY and PQVCS_SIGNING_KEY are immediately unset and never used here.
# - Checksum mismatches or missing SHA256SUMS.txt entries abort immediately
#   (exit 1, fail closed) and NEVER silently fall back to a source build.
# - Clean fallback (`used-binary=false`, exit 0) happens only when:
#     * `INPUT_BUILD_FROM_SOURCE=true`,
#     * the runner OS/arch is not Linux x86_64,
#     * no `v0.1.0-preview.N` tag matches the action ref/commit, or
#     * the prerelease asset returns HTTP 404 (not yet published).
#
# Usage:
#   actions/fetch-preview-binary.sh --binary <ord|pqvcs-sign> --dest <dir>
set -euo pipefail

unset INPUT_KEY PQVCS_SIGNING_KEY

fail() {
    echo "::error::$*" >&2
    exit 1
}

emit_output() {
    local used="$1"
    local bin_path="$2"
    local tag_val="$3"
    if [ -n "${GITHUB_OUTPUT-}" ]; then
        {
            echo "used-binary=$used"
            echo "bin=$bin_path"
            echo "release-tag=$tag_val"
        } >> "$GITHUB_OUTPUT"
    fi
}

binary_name=""
dest_dir=""
while [ "$#" -gt 0 ]; do
    case "$1" in
    --binary)
        [ "$#" -ge 2 ] || fail "--binary requires an argument"
        binary_name="$2"
        shift 2
        ;;
    --dest)
        [ "$#" -ge 2 ] || fail "--dest requires an argument"
        dest_dir="$2"
        shift 2
        ;;
    *)
        fail "unknown option: $1"
        ;;
    esac
done

case "$binary_name" in
ord | pqvcs-sign) ;;
*) fail "unsupported binary name: '$binary_name' (expected ord or pqvcs-sign)" ;;
esac
[ -n "$dest_dir" ] || fail "--dest is required"

build_from_source="${INPUT_BUILD_FROM_SOURCE:-false}"
case "$build_from_source" in
true | false) ;;
*) fail "build-from-source must be true or false, not '$build_from_source'" ;;
esac

if [ "$build_from_source" = "true" ]; then
    echo "build-from-source=true requested; falling back to pinned Rust source build."
    emit_output "false" "" ""
    exit 0
fi

# Only Linux x86_64 prebuilt binaries are supported by the composite actions.
os_name="${RUNNER_OS:-$(uname -s)}"
arch_name="${RUNNER_ARCH:-$(uname -m)}"
case "$os_name" in
Linux | linux) ;;
*)
    echo "Prebuilt preview binaries in GitHub Actions are only supported on Linux x86_64 (got OS='$os_name'); falling back to source build."
    emit_output "false" "" ""
    exit 0
    ;;
esac
case "$arch_name" in
X64 | x86_64 | amd64) ;;
*)
    echo "Prebuilt preview binaries in GitHub Actions are only supported on Linux x86_64 (got arch='$arch_name'); falling back to source build."
    emit_output "false" "" ""
    exit 0
    ;;
esac

action_repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
action_repo_slug="${GITHUB_ACTION_REPOSITORY:-Ordinality-Labs/ordinality}"
if [[ ! "$action_repo_slug" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    fail "invalid GITHUB_ACTION_REPOSITORY value: '$action_repo_slug'"
fi

api_url="${GITHUB_API_URL:-https://api.github.com}"
server_url="${GITHUB_SERVER_URL:-https://github.com}"
tag=""

if [ -n "${ORDINALITY_RELEASE_TAG-}" ]; then
    tag="$ORDINALITY_RELEASE_TAG"
elif [[ "${GITHUB_ACTION_REF-}" =~ ^v0\.1\.0-preview\.[0-9]+$ ]]; then
    tag="$GITHUB_ACTION_REF"
elif [[ "${GITHUB_ACTION_REF-}" =~ ^[0-9a-f]{40}$ ]]; then
    # Resolve a pinned 40-char commit SHA to its matching v0.1.0-preview.N tag.
    curl_args=(-fsSL --connect-timeout 15 --max-time 30 -H "Accept: application/vnd.github+json")
    if [ -n "${GITHUB_TOKEN-}" ]; then
        curl_args+=(-H "Authorization: Bearer $GITHUB_TOKEN")
    fi
    tags_json="$(curl "${curl_args[@]}" "${api_url}/repos/${action_repo_slug}/tags?per_page=100" 2>/dev/null || true)"
    if [ -n "$tags_json" ]; then
        tag="$(printf '%s\n' "$tags_json" | jq -r --arg sha "$GITHUB_ACTION_REF" '
            [ .[] | select(.commit.sha == $sha and (.name | test("^v0\\.1\\.0-preview\\.[0-9]+$"))) | .name ]
            | first // empty
        ' 2>/dev/null || true)"
    fi
elif [ -d "$action_repo_root/.git" ] || [ -f "$action_repo_root/.git" ]; then
    tag="$(git -C "$action_repo_root" tag --points-at HEAD 'v0.1.0-preview.*' 2>/dev/null | LC_ALL=C sort -V | tail -n 1 || true)"
fi

if [ -z "$tag" ]; then
    echo "No matching v0.1.0-preview.N tag found for action ref '${GITHUB_ACTION_REF:-local}'; falling back to source build."
    emit_output "false" "" ""
    exit 0
fi

if [[ ! "$tag" =~ ^v0\.1\.0-preview\.[0-9]+$ ]]; then
    fail "resolved preview release tag '$tag' does not match v0.1.0-preview.<N>"
fi

archive_name="ordinality-${tag}-x86_64-unknown-linux-gnu.tar.gz"
base_url="${ORDINALITY_RELEASE_BASE_URL:-${server_url}/${action_repo_slug}/releases/download/${tag}}"
base_url="${base_url%/}"

tmp_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/ord-preview-fetch.XXXXXX")"
cleanup() {
    rm -rf -- "$tmp_dir"
}
trap cleanup EXIT

sums_file="$tmp_dir/SHA256SUMS.txt"
archive_file="$tmp_dir/$archive_name"

fetch_file() {
    local url="$1"
    local out_path="$2"
    local http_code
    http_code="$(curl -sSL --connect-timeout 15 --max-time 120 -o "$out_path" -w '%{http_code}' "$url" || echo "000")"
    printf '%s' "$http_code"
}

sums_code="$(fetch_file "${base_url}/SHA256SUMS.txt" "$sums_file")"
if [ "$sums_code" = "404" ]; then
    echo "Preview release checksums not published yet at ${base_url}/SHA256SUMS.txt (HTTP 404); falling back to source build."
    emit_output "false" "" ""
    exit 0
fi
if [ "$sums_code" != "200" ]; then
    fail "failed to download ${base_url}/SHA256SUMS.txt (HTTP $sums_code)"
fi

archive_code="$(fetch_file "${base_url}/${archive_name}" "$archive_file")"
if [ "$archive_code" = "404" ]; then
    echo "Preview release archive not published yet at ${base_url}/${archive_name} (HTTP 404); falling back to source build."
    emit_output "false" "" ""
    exit 0
fi
if [ "$archive_code" != "200" ]; then
    fail "failed to download ${base_url}/${archive_name} (HTTP $archive_code)"
fi

# Strictly parse SHA256SUMS.txt for the exact archive filename.
expected_sha="$(awk -v target="$archive_name" '
    {
        line = $0
        sub(/\r$/, "", line)
        if (match(line, /^[0-9A-Fa-f]{64}[ \t]+[*]?/)) {
            hash = tolower(substr(line, 1, 64))
            file = substr(line, RLENGTH + 1)
            if (file == target) {
                print hash
                found = 1
                exit 0
            }
        }
    }
    END { if (!found) exit 1 }
' "$sums_file" || true)"

if [ -z "$expected_sha" ]; then
    fail "SHA256SUMS.txt for $tag does not contain a valid SHA-256 entry for $archive_name"
fi

actual_sha="$(sha256sum -- "$archive_file" | awk '{print tolower($1)}')"
if [ "$actual_sha" != "$expected_sha" ]; then
    rm -f -- "$archive_file"
    fail "SHA-256 checksum mismatch for $archive_name (expected $expected_sha, got $actual_sha); refusing to execute or fall back"
fi

extract_dir="$tmp_dir/extract"
mkdir -p -- "$extract_dir"
tar -xzf "$archive_file" -C "$extract_dir"

extracted_bin="$extract_dir/ordinality-${tag}-x86_64-unknown-linux-gnu/${binary_name}"
if [ -L "$extracted_bin" ] || [ ! -f "$extracted_bin" ]; then
    fail "verified archive $archive_name did not contain expected regular file ordinality-${tag}-x86_64-unknown-linux-gnu/${binary_name}"
fi

mkdir -p -- "$dest_dir"
dest_bin="${dest_dir%/}/${binary_name}"
install -m 0755 "$extracted_bin" "$dest_bin"

echo "Verified and installed preview binary ${binary_name} (${tag}, sha256:${actual_sha}) to ${dest_bin}"
emit_output "true" "$dest_bin" "$tag"
