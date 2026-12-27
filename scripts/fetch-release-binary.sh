#!/usr/bin/env bash
# Downloads and verifies a prebuilt Ordinality release binary (`ord` or
# `pqvcs-sign`) from GitHub Releases (or ORD_RELEASE_BASE_URL for tests/mirrors).
#
# Usage:
#   scripts/fetch-release-binary.sh --tool <ord|pqvcs-sign> --dest <dir> \
#     [--version <tag|latest>] [--prerelease] [--repo <owner/repo>] \
#     [--verify-attestation <true|false>] [--allow-fallback]
#
# Security:
#   - Unsets INPUT_KEY, PQVCS_SIGNING_KEY, and ACTIONS_ID_TOKEN_REQUEST_TOKEN
#     immediately so signing secrets can never leak into network or
#     verification subprocesses.
#   - Fails closed if the archive is missing from SHA256SUMS, if the SHA-256
#     digest does not match, or if attestation verification fails when enabled.
#     These verification failures ALWAYS exit 1 even when --allow-fallback is
#     enabled.
#   - When --allow-fallback is passed, unsupported runner OS/architectures or
#     missing/unpublished releases (HTTP 404 or no published latest release)
#     emit `used-binary=false` to GITHUB_OUTPUT and exit 0 so composite actions
#     can cleanly fall back to a pinned source build.
#
# Prints the absolute path to the extracted executable binary on stdout.
set -euo pipefail

unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN

fail() {
    printf 'fetch-release-binary: %s\n' "$*" >&2
    exit 1
}

emit_output() {
    local used="$1"
    local bin_path="$2"
    local tag_val="$3"
    if [ -n "${GITHUB_OUTPUT-}" ]; then
        {
            printf 'used-binary=%s\n' "$used"
            printf 'bin=%s\n' "$bin_path"
            printf 'release-tag=%s\n' "$tag_val"
        } >> "$GITHUB_OUTPUT"
    fi
}

fallback_or_fail() {
    if [ "$allow_fallback" = "true" ]; then
        printf 'fetch-release-binary: %s; falling back to source build.\n' "$*" >&2
        emit_output "false" "" ""
        exit 0
    fi
    fail "$*"
}

tool=""
dest=""
version="latest"
include_prerelease="false"
repo="${ORD_RELEASE_REPO:-Ordinality-Labs/ordinality}"
verify_attestation="true"
allow_fallback="false"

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
        --prerelease)
            include_prerelease="true"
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
        --allow-fallback)
            allow_fallback="true"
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
    os="${RUNNER_OS:-$(uname -s 2>/dev/null || true)}"
    arch="${RUNNER_ARCH:-$(uname -m 2>/dev/null || true)}"
    case "$os" in
        Linux | linux)
            case "$arch" in
                X64 | x86_64 | amd64)
                    target="x86_64-unknown-linux-gnu"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                ARM64 | aarch64 | arm64)
                    target="aarch64-unknown-linux-gnu"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                *)
                    fallback_or_fail "unsupported Linux architecture '$arch'; pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        Darwin | macOS | macos)
            case "$arch" in
                X64 | x86_64 | amd64)
                    target="x86_64-apple-darwin"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                ARM64 | arm64 | aarch64)
                    target="aarch64-apple-darwin"
                    archive_ext="tar.gz"
                    exe_ext=""
                    ;;
                *)
                    fallback_or_fail "unsupported macOS architecture '$arch'; pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        Windows | windows | MINGW* | MSYS* | CYGWIN*)
            case "$arch" in
                X64 | x86_64 | amd64)
                    target="x86_64-pc-windows-msvc"
                    archive_ext="zip"
                    exe_ext=".exe"
                    ;;
                ARM64 | aarch64 | arm64)
                    target="aarch64-pc-windows-msvc"
                    archive_ext="zip"
                    exe_ext=".exe"
                    ;;
                *)
                    fallback_or_fail "unsupported Windows architecture '$arch'; pass --from-source or build-from-source: true"
                    ;;
            esac
            ;;
        *)
            fallback_or_fail "unsupported operating system '$os'; pass --from-source or build-from-source: true"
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
    local api_base="${ORD_GITHUB_API_URL:-https://api.github.com}"
    local url tmp_json http_code tag
    local -a curl_headers=(-H "Accept: application/vnd.github+json" -H "User-Agent: ordinality-fetch-release-binary")
    api_base="${api_base%/}"
    if [ -n "${GH_TOKEN-}" ] && [[ "$api_base" == https://api.github.com* ]]; then
        curl_headers+=(-H "Authorization: Bearer ${GH_TOKEN}")
    fi
    url="${api_base}/repos/${repo}/releases?per_page=20"
    tmp_json="$(mktemp "${TMPDIR:-/tmp}/ordinality-releases.XXXXXX")"
    http_code="$(curl -sSL --connect-timeout 15 --max-time 30 "${curl_headers[@]}" -o "$tmp_json" -w '%{http_code}' "$url" || echo "000")"
    if [ "$http_code" != "200" ]; then
        rm -f "$tmp_json"
        if [ "$http_code" = "404" ]; then
            return 1
        fi
        fail "could not query GitHub Releases for ${repo} (HTTP ${http_code})"
    fi
    tag="$(extract_first_non_draft_tag "$tmp_json")"
    rm -f "$tmp_json"
    if [ -z "$tag" ]; then
        return 1
    fi
    resolved_tag="$tag"
    return 0
}

resolve_latest_tag() {
    local latest_url api_base meta http_code effective_url tag tmp_json
    local -a curl_headers=(-H "Accept: application/vnd.github+json" -H "User-Agent: ordinality-fetch-release-binary")

    if [ "$include_prerelease" = "true" ]; then
        if resolve_newest_non_draft_tag; then
            return 0
        fi
        fallback_or_fail "no published GitHub Release (including prereleases) found for ${repo}; pass --from-source or build-from-source: true"
    fi

    if [ -n "${ORD_GITHUB_API_URL-}" ]; then
        api_base="${ORD_GITHUB_API_URL%/}"
        tmp_json="$(mktemp "${TMPDIR:-/tmp}/ordinality-latest.XXXXXX")"
        http_code="$(curl -sSL --connect-timeout 15 --max-time 30 "${curl_headers[@]}" -o "$tmp_json" -w '%{http_code}' "${api_base}/repos/${repo}/releases/latest" || echo "000")"
        if [ "$http_code" = "200" ]; then
            tag="$(extract_first_non_draft_tag "$tmp_json")"
            rm -f "$tmp_json"
            if [ -n "$tag" ]; then
                resolved_tag="$tag"
                return 0
            fi
        else
            rm -f "$tmp_json"
            if [ "$http_code" != "404" ]; then
                fail "could not resolve latest release for ${repo} (HTTP ${http_code})"
            fi
        fi
    else
        latest_url="https://github.com/${repo}/releases/latest"
        meta="$(curl -sSL --connect-timeout 15 --max-time 30 -o /dev/null -w '%{http_code}\n%{url_effective}' "$latest_url")" \
            || fail "could not resolve latest release for ${repo}"
        http_code="${meta%%$'\n'*}"
        effective_url="${meta#*$'\n'}"
        if [ "$http_code" = "200" ]; then
            tag="${effective_url##*/}"
            if [ -n "$tag" ] && [ "$tag" != "releases" ] && [ "$tag" != "latest" ]; then
                resolved_tag="$tag"
                return 0
            fi
        elif [ "$http_code" != "404" ]; then
            fail "could not resolve latest release for ${repo} (HTTP ${http_code})"
        fi
    fi

    if resolve_newest_non_draft_tag; then
        return 0
    fi
    fallback_or_fail "no published GitHub Release found for ${repo}; pass --from-source or build-from-source: true"
}

download_release_file() {
    local url="$1"
    local out_path="$2"
    local label="$3"
    local http_code rc
    if [[ "$url" == file://* ]]; then
        rc=0
        curl "${curl_args[@]}" "$url" -o "$out_path" || rc=$?
        if [ "$rc" -eq 37 ]; then
            fallback_or_fail "release asset ${label} not found at ${url}"
        elif [ "$rc" -ne 0 ]; then
            fail "failed to download ${label} from ${url}"
        fi
        return 0
    fi
    http_code="$(curl -sSL --connect-timeout 15 --max-time 120 "${auth_args[@]}" -o "$out_path" -w '%{http_code}' "$url" || echo "000")"
    if [ "$http_code" = "404" ]; then
        fallback_or_fail "release asset ${label} not published at ${url} (HTTP 404)"
    fi
    if [ "$http_code" != "200" ]; then
        fail "failed to download ${label} from ${url} (HTTP ${http_code})"
    fi
}

detect_target

if [ -n "${ORD_RELEASE_BASE_URL-}" ]; then
    if [ -z "$version" ] || [ "$version" = "latest" ]; then
        if [ -n "${ORD_GITHUB_API_URL-}" ]; then
            resolved_tag=""
            resolve_latest_tag
            tag="$resolved_tag"
        else
            fail "ORD_RELEASE_BASE_URL requires an explicit --version tag"
        fi
    else
        tag="$version"
    fi
    base_url="${ORD_RELEASE_BASE_URL%/}"
else
    if [ -z "$version" ] || [ "$version" = "latest" ]; then
        resolved_tag=""
        resolve_latest_tag
        tag="$resolved_tag"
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
auth_args=()
if [ -n "${GH_TOKEN-}" ] && [[ "$base_url" == https://github.com/* || "$base_url" == https://api.github.com/* ]]; then
    curl_args+=(-H "Authorization: Bearer ${GH_TOKEN}")
    auth_args+=(-H "Authorization: Bearer ${GH_TOKEN}")
fi

download_release_file "${base_url}/SHA256SUMS" "$sums_path" "SHA256SUMS"
download_release_file "${base_url}/${archive_name}" "$archive_path" "$archive_name"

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
    if ! env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN gh attestation verify "$archive_path" --repo "$repo" >&2; then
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

emit_output "true" "$out_bin" "$tag"
printf '%s\n' "$out_bin"
