#!/usr/bin/env bash
# GitHub Actions step: use sccache for later steps only when a server answers.
#
# `sccache --show-stats` exits 0 with empty counters when no server is running, so
# liveness is read from its JSON output: `effective_cache_mode` is null unless the
# stats came from a server. Clear inherited wrappers on failure so a missing
# or failed sccache server cannot block the checks.
set -euo pipefail

disable_sccache() {
    local reason="${1:-no live server}"
    local rate_limited="${2:-false}"
    echo "sccache: ${reason}; building without a wrapper"
    echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    echo "CARGO_BUILD_RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    local cc_cmd="${CC:-}"
    cc_cmd="${cc_cmd#"${cc_cmd%%[![:space:]]*}"}"
    cc_cmd="${cc_cmd%%[[:space:]]*}"
    case "$cc_cmd" in
        sccache | */sccache)
            echo "CC=" >> "$GITHUB_ENV"
            ;;
    esac
    local aws_lc_cc_cmd="${AWS_LC_SYS_CC:-}"
    aws_lc_cc_cmd="${aws_lc_cc_cmd#"${aws_lc_cc_cmd%%[![:space:]]*}"}"
    aws_lc_cc_cmd="${aws_lc_cc_cmd%%[[:space:]]*}"
    case "$aws_lc_cc_cmd" in
        sccache | */sccache)
            echo "AWS_LC_SYS_CC=" >> "$GITHUB_ENV"
            ;;
    esac
    if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" || -n "${SCCACHE_GHA_RW_MODE:-}" ]]; then
        echo "SCCACHE_GHA_ENABLED=" >> "$GITHUB_ENV"
        echo "SCCACHE_GHA_RW_MODE=" >> "$GITHUB_ENV"
    fi
    if [[ "$rate_limited" == "true" ]]; then
        echo "GHA_CACHE_RATE_LIMITED=true" >> "$GITHUB_ENV"
        echo "rate_limited=true" >> "$GITHUB_OUTPUT"
    else
        echo "rate_limited=false" >> "$GITHUB_OUTPUT"
    fi
    echo "enabled=false" >> "$GITHUB_OUTPUT"
    exit 0
}

gha_cache_probe_is_rate_limited() {
    local probe_url=""
    local method="GET"
    local body=""
    local content_type=""
    local accept_header=""
    local timeout_secs="${SCCACHE_GHA_PROBE_TIMEOUT_SECS:-5}"

    if [[ -n "${ACTIONS_RESULTS_URL:-}" ]]; then
        probe_url="${ACTIONS_RESULTS_URL%/}/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL"
        method="POST"
        content_type="application/json"
        body='{"key":"sccache-health-probe","restore_keys":[],"version":"0000000000000000000000000000000000000000000000000000000000000000"}'
    elif [[ -n "${ACTIONS_CACHE_URL:-}" ]]; then
        probe_url="${ACTIONS_CACHE_URL%/}/_apis/artifactcache/cache?keys=sccache-health-probe&version=0000000000000000000000000000000000000000000000000000000000000000"
        method="GET"
        accept_header="application/json;api-version=6.0-preview.1"
    else
        return 1
    fi

    local http_code=""
    if command -v curl >/dev/null 2>&1; then
        local curl_args=(
            --silent
            --show-error
            --output /dev/null
            --write-out '%{http_code}'
            --connect-timeout 2
            --max-time "$timeout_secs"
            --request "$method"
            -K -
        )
        if [[ -n "$content_type" ]]; then
            curl_args+=(--header "Content-Type: ${content_type}")
        fi
        if [[ -n "$accept_header" ]]; then
            curl_args+=(--header "Accept: ${accept_header}")
        fi
        if [[ -n "$body" ]]; then
            curl_args+=(--data "$body")
        fi
        http_code="$(
            printf 'header = "Authorization: Bearer %s"\n' "$ACTIONS_RUNTIME_TOKEN" \
                | curl "${curl_args[@]}" "$probe_url" 2>/dev/null || true
        )"
    elif command -v python3 >/dev/null 2>&1; then
        http_code="$(
            PROBE_URL="$probe_url" \
            PROBE_METHOD="$method" \
            PROBE_BODY="$body" \
            PROBE_CONTENT_TYPE="$content_type" \
            PROBE_ACCEPT="$accept_header" \
            PROBE_TIMEOUT="$timeout_secs" \
            python3 -c '
import os, sys, urllib.error, urllib.request
headers = {"Authorization": "Bearer " + os.environ.get("ACTIONS_RUNTIME_TOKEN", "")}
if os.environ.get("PROBE_CONTENT_TYPE"):
    headers["Content-Type"] = os.environ["PROBE_CONTENT_TYPE"]
if os.environ.get("PROBE_ACCEPT"):
    headers["Accept"] = os.environ["PROBE_ACCEPT"]
body = os.environ.get("PROBE_BODY", "").encode("utf-8") or None
req = urllib.request.Request(
    os.environ["PROBE_URL"],
    data=body,
    headers=headers,
    method=os.environ.get("PROBE_METHOD", "GET"),
)
try:
    with urllib.request.urlopen(req, timeout=float(os.environ.get("PROBE_TIMEOUT", "5"))) as resp:
        sys.stdout.write(str(resp.status))
except urllib.error.HTTPError as exc:
    sys.stdout.write(str(exc.code))
except Exception:
    pass
' 2>/dev/null || true
        )"
    fi

    [[ "$http_code" == "429" ]]
}

# Unset empty GHA cache variables so sccache sees them as absent rather than empty strings.
[[ -z "${SCCACHE_GHA_ENABLED:-}" ]] && unset SCCACHE_GHA_ENABLED
[[ -z "${SCCACHE_GHA_RW_MODE:-}" ]] && unset SCCACHE_GHA_RW_MODE

if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" ]]; then
    if [[ -z "${ACTIONS_RUNTIME_TOKEN:-}" ]] || { [[ -z "${ACTIONS_RESULTS_URL:-}" ]] && [[ -z "${ACTIONS_CACHE_URL:-}" ]]; }; then
        disable_sccache "GitHub Actions cache runtime environment unavailable"
    fi
    if gha_cache_probe_is_rate_limited; then
        disable_sccache "GitHub Actions cache service returned HTTP 429" "true"
    fi
fi

# Locate sccache in common tool install directories if not already on PATH.
if ! command -v sccache >/dev/null 2>&1; then
    for candidate_dir in "${HOME:-}/.cargo/bin" "${HOME:-}/.install-action/bin"; do
        if [[ -n "$candidate_dir" && -x "$candidate_dir/sccache" ]]; then
            export PATH="$candidate_dir:$PATH"
            if [[ -n "${GITHUB_PATH:-}" ]]; then
                echo "$candidate_dir" >> "$GITHUB_PATH"
            fi
            break
        fi
    done
fi

sccache_live() {
    local stats
    stats="$(sccache --show-stats --stats-format=json 2>/dev/null)" || return 1
    [[ -n "$stats" ]] || return 1
    if command -v jq >/dev/null 2>&1; then
        printf '%s\n' "$stats" | jq -e 'type == "object" and (.effective_cache_mode | type == "string" and length > 0)' >/dev/null 2>&1
    elif command -v python3 >/dev/null 2>&1; then
        printf '%s\n' "$stats" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
mode = data.get("effective_cache_mode") if isinstance(data, dict) else None
sys.exit(0 if isinstance(mode, str) and len(mode) > 0 else 1)
' >/dev/null 2>&1
    else
        return 1
    fi
}

if command -v sccache >/dev/null 2>&1 &&
    { sccache_live || { sccache --start-server >/dev/null 2>&1 && sccache_live; }; }; then
    echo "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"
    if [[ "${SCCACHE_GHA_ENABLED:-}" == "true" ]]; then
        echo "SCCACHE_GHA_ENABLED=true" >> "$GITHUB_ENV"
        if [[ -n "${SCCACHE_GHA_RW_MODE:-}" ]]; then
            echo "SCCACHE_GHA_RW_MODE=${SCCACHE_GHA_RW_MODE}" >> "$GITHUB_ENV"
        fi
    else
        if [[ -z "${CC:-}" ]] && command -v cc >/dev/null 2>&1; then
            echo "CC=sccache cc" >> "$GITHUB_ENV"
        fi
        if [[ -z "${AWS_LC_SYS_CC+x}" ]]; then
            if [[ -n "${CC:-}" ]]; then
                cc_cmd="${CC}"
                cc_cmd="${cc_cmd#"${cc_cmd%%[![:space:]]*}"}"
                cc_cmd="${cc_cmd%%[[:space:]]*}"
                case "$cc_cmd" in
                    sccache | */sccache)
                        echo "AWS_LC_SYS_CC=${CC}" >> "$GITHUB_ENV"
                        ;;
                    *)
                        echo "AWS_LC_SYS_CC=sccache ${CC}" >> "$GITHUB_ENV"
                        ;;
                esac
            elif command -v cc >/dev/null 2>&1; then
                echo "AWS_LC_SYS_CC=sccache cc" >> "$GITHUB_ENV"
            fi
        fi
    fi
    echo "rate_limited=false" >> "$GITHUB_OUTPUT"
    echo "enabled=true" >> "$GITHUB_OUTPUT"
else
    disable_sccache "no live server"
fi
